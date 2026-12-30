use crate::arena::{
    is_in_reentrancy, real_current_pid_fast, refresh_module_alloc_ranges, CudaDriverCallGuard,
    ReentrancyGuard,
};
use crate::iocp::{translate_real_tid_to_virtual, translate_restored_tid};
use crate::ledger::check_quiesce_barrier;
use minhook::MinHook;
use ntcr_format::{
    locate_section_file_span, GpuCheckpointState, GpuContextRecord, GpuEventMeta, GpuGlobalVarMeta,
    GpuModuleMeta, GpuStreamMeta, GpuSubAllocRecord, GpuVmmExtentMeta, GpuVramChunkMeta,
    VerifiedImage, CUDA_VMM_ARENA_BASE, CUDA_VMM_ARENA_END, GPU_CHUNK_BYTES,
};
use ntcr_ipc::{
    ParentGpuExtentHint, ParentGpuHintsEnvelope, SharedGpuExtentSpec, SharedGpuHandleKind,
    ENV_GPU_SHARED_EXTENTS_FILE, ENV_GPU_SHARED_EXTENTS_INLINE,
};
use ntcr_sys::csprng_bytes;
use std::collections::HashMap;
use std::ffi::{c_char, c_int, c_uint, c_void, CStr, CString};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::windows::ffi::OsStrExt;
use std::path::PathBuf;
use std::ptr::null_mut;
use std::sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use windows::core::{s, w, PCSTR};
use windows::Win32::Foundation::{
    CloseHandle, DuplicateHandle, DUPLICATE_SAME_ACCESS, HANDLE, HMODULE, WAIT_ABANDONED,
    WAIT_OBJECT_0,
};
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress, LoadLibraryW};
use windows::Win32::System::Memory::{
    VirtualQuery, MEMORY_BASIC_INFORMATION, MEM_COMMIT, PAGE_GUARD, PAGE_NOACCESS,
};
use windows::Win32::System::Threading::{
    CreateMutexW, GetCurrentProcess, GetCurrentThreadId, ReleaseMutex, Sleep,
    WaitForSingleObject,
};

const CUDA_SUCCESS: i32 = 0;
const CUDA_ERROR_INVALID_VALUE: i32 = 1;
const CUDA_ERROR_OUT_OF_MEMORY: i32 = 2;
const CUDA_ERROR_NOT_INITIALIZED: i32 = 3;
const CUDA_ERROR_INVALID_CONTEXT: i32 = 201;
const CUDA_ERROR_INVALID_HANDLE: i32 = 400;
const CUDA_ERROR_NOT_FOUND: i32 = 500;
const CUDA_ERROR_NOT_READY: i32 = 600;
const CUDA_ERROR_NOT_SUPPORTED: i32 = 801;

const CU_MEM_ALLOCATION_TYPE_PINNED: i32 = 1;
const CU_MEM_LOCATION_TYPE_DEVICE: i32 = 1;
const CU_MEM_HANDLE_TYPE_NONE: i32 = 0;
const CU_MEM_HANDLE_TYPE_WIN32: i32 = 2;
const CU_MEM_HANDLE_TYPE_WIN32_KMT: i32 = 4;
const CU_MEM_ALLOC_GRANULARITY_MINIMUM: i32 = 0;
const CU_MEM_ACCESS_FLAGS_PROT_READ: i32 = 1;
const CU_MEM_ACCESS_FLAGS_PROT_READWRITE: i32 = 3;

const CU_DEVICE_ATTRIBUTE_COMPUTE_CAPABILITY_MAJOR: i32 = 75;
const CU_DEVICE_ATTRIBUTE_COMPUTE_CAPABILITY_MINOR: i32 = 76;
const CU_DEVICE_ATTRIBUTE_VIRTUAL_MEMORY_MANAGEMENT_SUPPORTED: i32 = 102;

const CANON_CTX_PREFIX: u64 = 0x4E54_4358_0000_0000;
const CANON_MOD_PREFIX: u64 = 0x4E54_4D44_0000_0000;
const CANON_FN_PREFIX: u64 = 0x4E54_464E_0000_0000;
const CANON_STREAM_PREFIX: u64 = 0x4E54_5354_0000_0000;
const CANON_EVENT_PREFIX: u64 = 0x4E54_4556_0000_0000;
const CANON_MASK: u64 = 0xFFFF_FFFF_0000_0000;

const SUBALLOC_ALIGN: u64 = 256;
const PITCH_ALIGN: usize = 512;
const STREAM_IO_SCRATCH_BYTES: usize = 2 * 1024 * 1024;
const CU_STREAM_PER_THREAD_RAW: usize = 2;

#[repr(C)]
#[derive(Clone, Copy)]
struct CuMemLocation {
    loc_type: i32,
    id: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CuMemAccessDesc {
    location: CuMemLocation,
    flags: i32,
}

#[repr(C, align(8))]
#[derive(Clone, Copy)]
struct CuMemAllocationPropRaw {
    bytes: [u8; 128],
}

impl CuMemAllocationPropRaw {
    fn device_pinned(device_ordinal: i32, handle_type: i32) -> Self {
        let mut bytes = [0u8; 128];
        bytes[0..4].copy_from_slice(&CU_MEM_ALLOCATION_TYPE_PINNED.to_le_bytes());
        bytes[4..8].copy_from_slice(&handle_type.to_le_bytes());
        bytes[8..12].copy_from_slice(&CU_MEM_LOCATION_TYPE_DEVICE.to_le_bytes());
        bytes[12..16].copy_from_slice(&device_ordinal.to_le_bytes());
        Self { bytes }
    }
}

pub type LdrLoadDllFn =
    unsafe extern "system" fn(*const u16, *const u32, *const c_void, *mut *mut c_void) -> i32;

type CuGetProcAddressFn =
    unsafe extern "system" fn(*const c_char, *mut *mut c_void, c_int, u64) -> i32;
type CuGetProcAddressV2Fn =
    unsafe extern "system" fn(*const c_char, *mut *mut c_void, c_int, u64, *mut c_int) -> i32;
type CuInitFn = unsafe extern "system" fn(c_uint) -> i32;
type CuDriverGetVersionFn = unsafe extern "system" fn(*mut c_int) -> i32;
type CuDeviceGetFn = unsafe extern "system" fn(*mut c_int, c_int) -> i32;
type CuDeviceGetNameFn = unsafe extern "system" fn(*mut c_char, c_int, c_int) -> i32;
type CuDeviceGetUuidFn = unsafe extern "system" fn(*mut [u8; 16], c_int) -> i32;
type CuDeviceGetAttributeFn = unsafe extern "system" fn(*mut c_int, c_int, c_int) -> i32;

type CuDevicePrimaryCtxRetainFn = unsafe extern "system" fn(*mut *mut c_void, c_int) -> i32;
type CuDevicePrimaryCtxReleaseFn = unsafe extern "system" fn(c_int) -> i32;
type CuDevicePrimaryCtxResetFn = unsafe extern "system" fn(c_int) -> i32;
type CuCtxCreateV2Fn = unsafe extern "system" fn(*mut *mut c_void, c_uint, c_int) -> i32;
type CuCtxCreateV3Fn =
    unsafe extern "system" fn(*mut *mut c_void, *mut c_void, c_int, c_uint, c_int) -> i32;
type CuCtxCreateV4Fn =
    unsafe extern "system" fn(*mut *mut c_void, *mut c_void, c_uint, c_int) -> i32;
type CuCtxDestroyV2Fn = unsafe extern "system" fn(*mut c_void) -> i32;
type CuCtxSetCurrentFn = unsafe extern "system" fn(*mut c_void) -> i32;
type CuCtxGetCurrentFn = unsafe extern "system" fn(*mut *mut c_void) -> i32;
type CuCtxGetDeviceFn = unsafe extern "system" fn(*mut c_int) -> i32;
type CuCtxPushCurrentV2Fn = unsafe extern "system" fn(*mut c_void) -> i32;
type CuCtxPopCurrentV2Fn = unsafe extern "system" fn(*mut *mut c_void) -> i32;
type CuCtxSynchronizeFn = unsafe extern "system" fn() -> i32;

type CuMemAllocV2Fn = unsafe extern "system" fn(*mut u64, usize) -> i32;
type CuMemAllocPitchV2Fn =
    unsafe extern "system" fn(*mut u64, *mut usize, usize, usize, c_uint) -> i32;
type CuMemFreeV2Fn = unsafe extern "system" fn(u64) -> i32;
type CuMemGetAddressRangeV2Fn = unsafe extern "system" fn(*mut u64, *mut usize, u64) -> i32;
type CuMemGetAllocationGranularityFn =
    unsafe extern "system" fn(*mut usize, *const CuMemAllocationPropRaw, c_int) -> i32;
type CuMemAddressReserveFn =
    unsafe extern "system" fn(*mut u64, usize, usize, u64, u64) -> i32;
type CuMemAddressFreeFn = unsafe extern "system" fn(u64, usize) -> i32;
type CuMemCreateFn =
    unsafe extern "system" fn(*mut u64, usize, *const CuMemAllocationPropRaw, u64) -> i32;
type CuMemReleaseFn = unsafe extern "system" fn(u64) -> i32;
type CuMemMapFn = unsafe extern "system" fn(u64, usize, usize, u64, u64) -> i32;
type CuMemUnmapFn = unsafe extern "system" fn(u64, usize) -> i32;
type CuMemSetAccessFn =
    unsafe extern "system" fn(u64, usize, *const CuMemAccessDesc, usize) -> i32;
type CuMemImportFromShareableHandleFn =
    unsafe extern "system" fn(*mut u64, *mut c_void, c_int) -> i32;

type CuMemcpyHtoDV2Fn = unsafe extern "system" fn(u64, *const c_void, usize) -> i32;
type CuMemcpyDtoHV2Fn = unsafe extern "system" fn(*mut c_void, u64, usize) -> i32;
type CuMemcpyDtoDV2Fn = unsafe extern "system" fn(u64, u64, usize) -> i32;
type CuMemcpyFn = unsafe extern "system" fn(u64, u64, usize) -> i32;
type CuMemsetD8V2Fn = unsafe extern "system" fn(u64, u8, usize) -> i32;
type CuMemsetD32V2Fn = unsafe extern "system" fn(u64, u32, usize) -> i32;
type CuMemcpyHtoDAsyncV2Fn =
    unsafe extern "system" fn(u64, *const c_void, usize, *mut c_void) -> i32;
type CuMemcpyDtoHAsyncV2Fn =
    unsafe extern "system" fn(*mut c_void, u64, usize, *mut c_void) -> i32;
type CuMemcpyDtoDAsyncV2Fn = unsafe extern "system" fn(u64, u64, usize, *mut c_void) -> i32;
type CuMemsetD8AsyncFn = unsafe extern "system" fn(u64, u8, usize, *mut c_void) -> i32;
type CuMemsetD32AsyncFn = unsafe extern "system" fn(u64, u32, usize, *mut c_void) -> i32;

type CuModuleLoadDataFn = unsafe extern "system" fn(*mut *mut c_void, *const c_void) -> i32;
type CuModuleLoadDataExFn = unsafe extern "system" fn(
    *mut *mut c_void,
    *const c_void,
    c_uint,
    *mut c_int,
    *mut *mut c_void,
) -> i32;
type CuModuleLoadFatBinaryFn =
    unsafe extern "system" fn(*mut *mut c_void, *const c_void) -> i32;
type CuModuleLoadFn = unsafe extern "system" fn(*mut *mut c_void, *const c_char) -> i32;
type CuModuleUnloadFn = unsafe extern "system" fn(*mut c_void) -> i32;
type CuModuleGetFunctionFn =
    unsafe extern "system" fn(*mut *mut c_void, *mut c_void, *const c_char) -> i32;
type CuModuleGetGlobalV2Fn =
    unsafe extern "system" fn(*mut u64, *mut usize, *mut c_void, *const c_char) -> i32;

type CuFuncGetAttributeFn = unsafe extern "system" fn(*mut c_int, c_int, *mut c_void) -> i32;
type CuFuncSetAttributeFn = unsafe extern "system" fn(*mut c_void, c_int, c_int) -> i32;
type CuFuncSetCacheConfigFn = unsafe extern "system" fn(*mut c_void, c_int) -> i32;
type CuOccupancyMaxActiveBlocksFn =
    unsafe extern "system" fn(*mut c_int, *mut c_void, c_int, usize) -> i32;
type CuOccupancyMaxActiveBlocksWithFlagsFn =
    unsafe extern "system" fn(*mut c_int, *mut c_void, c_int, usize, c_uint) -> i32;

type CuStreamCreateFn = unsafe extern "system" fn(*mut *mut c_void, c_uint) -> i32;
type CuStreamCreateWithPriorityFn =
    unsafe extern "system" fn(*mut *mut c_void, c_uint, c_int) -> i32;
type CuStreamDestroyV2Fn = unsafe extern "system" fn(*mut c_void) -> i32;
type CuStreamSynchronizeFn = unsafe extern "system" fn(*mut c_void) -> i32;
type CuStreamQueryFn = unsafe extern "system" fn(*mut c_void) -> i32;
type CuStreamWaitEventFn = unsafe extern "system" fn(*mut c_void, *mut c_void, c_uint) -> i32;
type CuStreamGetFlagsFn = unsafe extern "system" fn(*mut c_void, *mut c_uint) -> i32;
type CuStreamGetPriorityFn = unsafe extern "system" fn(*mut c_void, *mut c_int) -> i32;
type CuStreamGetCtxFn = unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> i32;
type CuStreamAddCallbackFn =
    unsafe extern "system" fn(*mut c_void, *const c_void, *mut c_void, c_uint) -> i32;
type CuLaunchHostFuncFn =
    unsafe extern "system" fn(*mut c_void, *const c_void, *mut c_void) -> i32;

type CuEventCreateFn = unsafe extern "system" fn(*mut *mut c_void, c_uint) -> i32;
type CuEventDestroyV2Fn = unsafe extern "system" fn(*mut c_void) -> i32;
type CuEventRecordFn = unsafe extern "system" fn(*mut c_void, *mut c_void) -> i32;
type CuEventRecordWithFlagsFn =
    unsafe extern "system" fn(*mut c_void, *mut c_void, c_uint) -> i32;
type CuEventSynchronizeFn = unsafe extern "system" fn(*mut c_void) -> i32;
type CuEventQueryFn = unsafe extern "system" fn(*mut c_void) -> i32;
type CuEventElapsedTimeFn =
    unsafe extern "system" fn(*mut f32, *mut c_void, *mut c_void) -> i32;

type CuLaunchKernelFn = unsafe extern "system" fn(
    *mut c_void,
    c_uint,
    c_uint,
    c_uint,
    c_uint,
    c_uint,
    c_uint,
    c_uint,
    *mut c_void,
    *mut *mut c_void,
    *mut *mut c_void,
) -> i32;

type CuMemAllocManagedFn = unsafe extern "system" fn(*mut u64, usize, c_uint) -> i32;
type CuMemAllocAsyncFn = unsafe extern "system" fn(*mut u64, usize, *mut c_void) -> i32;
type CuMemAllocFromPoolAsyncFn =
    unsafe extern "system" fn(*mut u64, usize, *mut c_void, *mut c_void) -> i32;
type CuMemHostAllocFn = unsafe extern "system" fn(*mut *mut c_void, usize, c_uint) -> i32;
type CuMemAllocHostV2Fn = unsafe extern "system" fn(*mut *mut c_void, usize) -> i32;
type CuMemHostRegisterV2Fn = unsafe extern "system" fn(*mut c_void, usize, c_uint) -> i32;
type CuGraphInstantiateLegacyFn = unsafe extern "system" fn(
    *mut *mut c_void,
    *mut c_void,
    *mut *mut c_void,
    *mut c_char,
    usize,
) -> i32;
type CuGraphInstantiateWithFlagsFn =
    unsafe extern "system" fn(*mut *mut c_void, *mut c_void, u64) -> i32;
type CuGraphInstantiateWithParamsFn =
    unsafe extern "system" fn(*mut *mut c_void, *mut c_void, *mut c_void) -> i32;

pub static ORIG_LDR_LOAD_DLL: AtomicPtr<c_void> = AtomicPtr::new(null_mut());

static CUDA_INSTALL_LOCK: AtomicU32 = AtomicU32::new(0);
static CUDA_HOOKS_INSTALLED: AtomicBool = AtomicBool::new(false);
static CUDA_REQUIRED_HOOKS_OK: AtomicBool = AtomicBool::new(false);
static GPU_QUIESCED: AtomicBool = AtomicBool::new(false);
static INFLIGHT_GPU_OPS: AtomicU32 = AtomicU32::new(0);
static STAGE_FILE_SEQ: AtomicU64 = AtomicU64::new(1);

static ORIG_CU_GET_PROC_ADDRESS: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_CU_GET_PROC_ADDRESS_V2: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_CU_INIT: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_CU_DRIVER_GET_VERSION: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_CU_DEVICE_GET: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_CU_DEVICE_GET_NAME: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_CU_DEVICE_GET_UUID: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_CU_DEVICE_GET_ATTRIBUTE: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_CU_PRIMARY_CTX_RETAIN: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_CU_PRIMARY_CTX_RELEASE: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_CU_PRIMARY_CTX_RESET: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_CU_CTX_CREATE_V2: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_CU_CTX_CREATE_V3: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_CU_CTX_CREATE_V4: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_CU_CTX_DESTROY_V2: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_CU_CTX_SET_CURRENT: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_CU_CTX_GET_CURRENT: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_CU_CTX_GET_DEVICE: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_CU_CTX_PUSH_CURRENT_V2: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_CU_CTX_POP_CURRENT_V2: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_CU_CTX_SYNCHRONIZE: AtomicPtr<c_void> = AtomicPtr::new(null_mut());

static ORIG_CU_MEM_ALLOC_V2: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_CU_MEM_ALLOC_PITCH_V2: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_CU_MEM_FREE_V2: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_CU_MEM_GET_ADDR_RANGE_V2: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_CU_MEM_GET_GRANULARITY: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_CU_MEM_ADDRESS_RESERVE: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_CU_MEM_ADDRESS_FREE: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_CU_MEM_CREATE: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_CU_MEM_RELEASE: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_CU_MEM_MAP: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_CU_MEM_UNMAP: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_CU_MEM_SET_ACCESS: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_CU_MEM_IMPORT_SHAREABLE: AtomicPtr<c_void> = AtomicPtr::new(null_mut());

static ORIG_CU_MEMCPY_HTOD_V2: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_CU_MEMCPY_HTOD_V2_PTDS: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_CU_MEMCPY_DTOH_V2: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_CU_MEMCPY_DTOH_V2_PTDS: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_CU_MEMCPY_DTOD_V2: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_CU_MEMCPY_DTOD_V2_PTDS: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_CU_MEMCPY: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_CU_MEMCPY_PTDS: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_CU_MEMSET_D8_V2: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_CU_MEMSET_D8_V2_PTDS: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_CU_MEMSET_D32_V2: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_CU_MEMSET_D32_V2_PTDS: AtomicPtr<c_void> = AtomicPtr::new(null_mut());

static ORIG_CU_MEMCPY_HTOD_ASYNC_V2: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_CU_MEMCPY_DTOH_ASYNC_V2: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_CU_MEMCPY_DTOD_ASYNC_V2: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_CU_MEMCPY_ASYNC: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_CU_MEMSET_D8_ASYNC: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_CU_MEMSET_D32_ASYNC: AtomicPtr<c_void> = AtomicPtr::new(null_mut());

static ORIG_CU_MODULE_LOAD_DATA: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_CU_MODULE_LOAD_DATA_EX: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_CU_MODULE_LOAD_FAT_BINARY: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_CU_MODULE_LOAD: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_CU_MODULE_UNLOAD: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_CU_MODULE_GET_FUNCTION: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_CU_MODULE_GET_GLOBAL_V2: AtomicPtr<c_void> = AtomicPtr::new(null_mut());

static ORIG_CU_FUNC_GET_ATTRIBUTE: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_CU_FUNC_SET_ATTRIBUTE: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_CU_FUNC_SET_CACHE_CONFIG: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_CU_OCCUPANCY_MAX_BLOCKS: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_CU_OCCUPANCY_MAX_BLOCKS_FLAGS: AtomicPtr<c_void> = AtomicPtr::new(null_mut());

static ORIG_CU_STREAM_CREATE: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_CU_STREAM_CREATE_WITH_PRIO: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_CU_STREAM_DESTROY_V2: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_CU_STREAM_SYNCHRONIZE: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_CU_STREAM_QUERY: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_CU_STREAM_WAIT_EVENT: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_CU_STREAM_GET_FLAGS: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_CU_STREAM_GET_PRIORITY: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_CU_STREAM_GET_CTX: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_CU_STREAM_ADD_CALLBACK: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_CU_LAUNCH_HOST_FUNC: AtomicPtr<c_void> = AtomicPtr::new(null_mut());

static ORIG_CU_EVENT_CREATE: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_CU_EVENT_DESTROY_V2: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_CU_EVENT_RECORD: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_CU_EVENT_RECORD_FLAGS: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_CU_EVENT_SYNCHRONIZE: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_CU_EVENT_QUERY: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_CU_EVENT_ELAPSED_TIME: AtomicPtr<c_void> = AtomicPtr::new(null_mut());

static ORIG_CU_LAUNCH_KERNEL: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_CU_MEM_ALLOC_MANAGED: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_CU_MEM_ALLOC_ASYNC: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_CU_MEM_ALLOC_FROM_POOL_ASYNC: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_CU_MEM_HOST_ALLOC: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_CU_MEM_ALLOC_HOST_V2: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_CU_MEM_HOST_REGISTER_V2: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_CU_GRAPH_INSTANTIATE_V2: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_CU_GRAPH_INSTANTIATE_FLAGS: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_CU_GRAPH_INSTANTIATE_PARAMS: AtomicPtr<c_void> = AtomicPtr::new(null_mut());

struct TrackedContext {
    canonical_ctx: u64,
    real_ctx: usize,
    device_ordinal: i32,
    is_primary: bool,
    flags: u32,
    primary_refcount: u32,
}

struct TrackedExtent {
    extent_id: u32,
    canonical_ctx: u64,
    device_ordinal: i32,
    dptr: u64,
    size: u64,
    phys_handle: u64,
    immutable_sealed: bool,
    is_slab: bool,
    lineage_id: [u8; 16],
}

struct TrackedSubAlloc {
    user_dptr: u64,
    user_size: u64,
    alloc_span: u64,
    extent_id: u32,
    offset_in_extent: u64,
}

struct TrackedModule {
    canonical_mod: u64,
    canonical_ctx: u64,
    real_mod: usize,
    image_bytes: Vec<u8>,
    functions: Vec<(u64, usize, String)>,
    globals: Vec<(String, u64)>,
}

struct TrackedStream {
    canonical_stream: u64,
    canonical_ctx: u64,
    real_stream: usize,
    flags: u32,
    priority: i32,
}

struct TrackedEvent {
    canonical_event: u64,
    canonical_ctx: u64,
    real_event: usize,
    flags: u32,
    ever_recorded: bool,
}

struct CudaRuntimeLedger {
    initialized: bool,
    session_lineage_id: [u8; 16],
    vmm_granularity: u64,
    vmm_arena_cursor: u64,
    free_vmm_ranges: Vec<(u64, u64)>,
    next_ctx_seq: u64,
    next_extent_id: u32,
    next_mod_seq: u64,
    next_fn_seq: u64,
    next_stream_seq: u64,
    next_event_seq: u64,
    active_canonical_ctx: u64,
    thread_ctx_stacks: Option<HashMap<u32, Vec<u64>>>,
    contexts: Vec<TrackedContext>,
    extents: Vec<TrackedExtent>,
    suballocations: Vec<TrackedSubAlloc>,
    modules: Vec<TrackedModule>,
    streams: Vec<TrackedStream>,
    events: Vec<TrackedEvent>,
    unsupported_reason: Option<String>,
    staged_file: Option<String>,
    staged_payload_file: Option<String>,
    staged_shm_name: Option<String>,
    staged_shm_handle: usize,
    staged_shm_meta_len: usize,
    staged_shm_payload_len: usize,
}

static SEALED_EXPORT_SHM_HANDLE: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

impl CudaRuntimeLedger {
    const fn new() -> Self {
        Self {
            initialized: false,
            session_lineage_id: [0u8; 16],
            vmm_granularity: 0,
            vmm_arena_cursor: CUDA_VMM_ARENA_BASE,
            free_vmm_ranges: Vec::new(),
            next_ctx_seq: 1,
            next_extent_id: 1,
            next_mod_seq: 1,
            next_fn_seq: 1,
            next_stream_seq: 1,
            next_event_seq: 1,
            active_canonical_ctx: 0,
            thread_ctx_stacks: None,
            contexts: Vec::new(),
            extents: Vec::new(),
            suballocations: Vec::new(),
            modules: Vec::new(),
            streams: Vec::new(),
            events: Vec::new(),
            unsupported_reason: None,
            staged_file: None,
            staged_payload_file: None,
            staged_shm_name: None,
            staged_shm_handle: 0,
            staged_shm_meta_len: 0,
            staged_shm_payload_len: 0,
        }
    }

    fn ensure_session_lineage(&mut self) {
        if self.session_lineage_id == [0u8; 16] {
            let _ = csprng_bytes(&mut self.session_lineage_id);
            if self.session_lineage_id == [0u8; 16] {
                self.session_lineage_id[0] = 1;
            }
        }
    }

    fn current_vtid() -> u32 {
        let rtid = unsafe { GetCurrentThreadId() };
        translate_real_tid_to_virtual(rtid)
    }

    fn thread_top_ctx(&self) -> u64 {
        let vtid = Self::current_vtid();
        if let Some(ref map) = self.thread_ctx_stacks {
            if let Some(stack) = map.get(&vtid) {
                if let Some(&top) = stack.last() {
                    return top;
                }
            }
        }
        self.active_canonical_ctx
    }

    fn set_thread_top_ctx(&mut self, canon: u64) {
        let vtid = Self::current_vtid();
        let stack = self
            .thread_ctx_stacks
            .get_or_insert_with(HashMap::new)
            .entry(vtid)
            .or_default();
        if canon == 0 {
            let _ = stack.pop();
        } else if let Some(last) = stack.last_mut() {
            *last = canon;
        } else {
            stack.push(canon);
        }
        self.active_canonical_ctx = canon;
    }

    fn push_thread_ctx(&mut self, canon: u64) {
        let vtid = Self::current_vtid();
        self.thread_ctx_stacks
            .get_or_insert_with(HashMap::new)
            .entry(vtid)
            .or_default()
            .push(canon);
        self.active_canonical_ctx = canon;
    }

    fn pop_thread_ctx(&mut self) -> u64 {
        let vtid = Self::current_vtid();
        let next_top = if let Some(ref mut map) = self.thread_ctx_stacks {
            if let Some(stack) = map.get_mut(&vtid) {
                let _ = stack.pop();
                stack.last().copied().unwrap_or(0)
            } else {
                0
            }
        } else {
            0
        };
        self.active_canonical_ctx = next_top;
        next_top
    }

    fn insert_free_vmm_range(&mut self, base: u64, size: u64) {
        if size == 0 || base < CUDA_VMM_ARENA_BASE || base.saturating_add(size) > CUDA_VMM_ARENA_END
        {
            return;
        }
        self.free_vmm_ranges.push((base, size));
        self.free_vmm_ranges.sort_unstable_by_key(|r| r.0);
        let mut merged: Vec<(u64, u64)> = Vec::with_capacity(self.free_vmm_ranges.len());
        for (b, s) in self.free_vmm_ranges.drain(..) {
            if let Some(last) = merged.last_mut() {
                if last.0 + last.1 == b {
                    last.1 += s;
                    continue;
                }
            }
            merged.push((b, s));
        }
        if let Some(&(lb, ls)) = merged.last() {
            if lb + ls == self.vmm_arena_cursor {
                self.vmm_arena_cursor = lb;
                let _ = merged.pop();
            }
        }
        self.free_vmm_ranges = merged;
    }

    fn take_free_vmm_range(&mut self, aligned_size: u64, gran: u64) -> Option<u64> {
        for i in 0..self.free_vmm_ranges.len() {
            let (b, s) = self.free_vmm_ranges[i];
            let aligned_b = b.div_ceil(gran) * gran;
            let lead = aligned_b.saturating_sub(b);
            if s >= lead.saturating_add(aligned_size) {
                self.free_vmm_ranges.remove(i);
                if lead > 0 {
                    self.free_vmm_ranges.push((b, lead));
                }
                let rem = s - lead - aligned_size;
                if rem > 0 {
                    self.free_vmm_ranges.push((aligned_b + aligned_size, rem));
                }
                self.free_vmm_ranges.sort_unstable_by_key(|r| r.0);
                return Some(aligned_b);
            }
        }
        None
    }

    fn purge_context_resources(&mut self, removed_canon: u64) {
        let mut removed_extent_ids = Vec::new();
        let mut freed_ranges = Vec::new();
        self.extents.retain(|e| {
            if e.canonical_ctx == removed_canon {
                removed_extent_ids.push(e.extent_id);
                freed_ranges.push((e.dptr, e.size));
                false
            } else {
                true
            }
        });
        for (b, s) in freed_ranges {
            self.insert_free_vmm_range(b, s);
        }
        self.suballocations
            .retain(|s| !removed_extent_ids.contains(&s.extent_id));
        self.modules.retain(|m| m.canonical_ctx != removed_canon);
        self.streams.retain(|s| s.canonical_ctx != removed_canon);
        self.events.retain(|e| e.canonical_ctx != removed_canon);
        if let Some(ref mut map) = self.thread_ctx_stacks {
            for stack in map.values_mut() {
                stack.retain(|&c| c != removed_canon);
            }
        }
        if self.active_canonical_ctx == removed_canon {
            self.active_canonical_ctx = self
                .contexts
                .last()
                .map(|c| c.canonical_ctx)
                .unwrap_or(0);
        }
    }
}

static CUDA_LEDGER: Mutex<CudaRuntimeLedger> = Mutex::new(CudaRuntimeLedger::new());

pub fn snapshot_active_vmm_va_ranges() -> Vec<(u64, u64)> {
    let _g = ReentrancyGuard::force_enter();
    let Ok(led) = CUDA_LEDGER.lock() else {
        return Vec::new();
    };
    led.extents
        .iter()
        .filter_map(|e| {
            (e.dptr != 0 && e.size != 0).then_some((e.dptr, e.dptr.saturating_add(e.size)))
        })
        .collect()
}

pub fn purge_exited_thread_ctx_stack(tid_a: u32, tid_b: u32) {
    if !CUDA_HOOKS_INSTALLED.load(Ordering::Acquire) {
        return;
    }
    let _g = ReentrancyGuard::force_enter();
    if let Ok(mut led) = CUDA_LEDGER.lock() {
        if let Some(ref mut map) = led.thread_ctx_stacks {
            let va = translate_real_tid_to_virtual(tid_a);
            let vb = translate_real_tid_to_virtual(tid_b);
            map.remove(&tid_a);
            map.remove(&tid_b);
            map.remove(&va);
            map.remove(&vb);
        }
    }
}

struct GpuInflightGuard {
    _vm_tag: CudaDriverCallGuard,
}

impl GpuInflightGuard {
    fn enter_quiesce_aware() -> Self {
        loop {
            while GPU_QUIESCED.load(Ordering::SeqCst) {
                check_quiesce_barrier();
                unsafe {
                    Sleep(1);
                }
            }
            INFLIGHT_GPU_OPS.fetch_add(1, Ordering::SeqCst);
            if !GPU_QUIESCED.load(Ordering::SeqCst) {
                break;
            }
            INFLIGHT_GPU_OPS.fetch_sub(1, Ordering::SeqCst);
        }
        Self {
            _vm_tag: CudaDriverCallGuard::enter(),
        }
    }
}

impl Drop for GpuInflightGuard {
    fn drop(&mut self) {
        INFLIGHT_GPU_OPS.fetch_sub(1, Ordering::SeqCst);
    }
}

fn acquire_install_lock() {
    while CUDA_INSTALL_LOCK
        .compare_exchange_weak(0, 1, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        std::hint::spin_loop();
    }
}

fn release_install_lock() {
    CUDA_INSTALL_LOCK.store(0, Ordering::Release);
}

fn record_unsupported_reason(msg: &str) {
    let _g = ReentrancyGuard::force_enter();
    if let Ok(mut led) = CUDA_LEDGER.lock() {
        if led.unsupported_reason.is_none() {
            led.unsupported_reason = Some(msg.to_string());
        }
    }
}

fn overlaps_sealed_extent(led: &CudaRuntimeLedger, dst_dptr: u64, byte_len: usize) -> bool {
    if byte_len == 0 {
        return false;
    }
    let end = dst_dptr.saturating_add(byte_len as u64);
    led.extents
        .iter()
        .any(|e| e.immutable_sealed && dst_dptr < e.dptr.saturating_add(e.size) && end > e.dptr)
}

unsafe fn create_nvcuda_hook_deferred(
    hmod: HMODULE,
    symbol: PCSTR,
    detour: *mut c_void,
    orig_slot: &AtomicPtr<c_void>,
) -> bool {
    let Some(target_fn) = GetProcAddress(hmod, symbol) else {
        return false;
    };
    let target = target_fn as *mut c_void;
    match MinHook::create_hook(target, detour) {
        Ok(orig) => {
            orig_slot.store(orig, Ordering::Release);
            true
        }
        Err(_) => false,
    }
}

unsafe fn resolve_unhooked_nvcuda(
    hmod: HMODULE,
    symbol: &str,
    orig_slot: &AtomicPtr<c_void>,
) {
    if !orig_slot.load(Ordering::Acquire).is_null() {
        return;
    }
    let Ok(cs) = CString::new(symbol) else {
        return;
    };
    if let Some(p) = GetProcAddress(hmod, PCSTR(cs.as_ptr() as *const u8)) {
        orig_slot.store(p as *mut c_void, Ordering::Release);
        return;
    }
    let gpa_v2 = ORIG_CU_GET_PROC_ADDRESS_V2.load(Ordering::Acquire);
    if !gpa_v2.is_null() {
        let f: CuGetProcAddressV2Fn = std::mem::transmute(gpa_v2);
        let mut out: *mut c_void = null_mut();
        let mut status: c_int = 0;
        if f(cs.as_ptr(), &mut out, 12000, 0, &mut status) == CUDA_SUCCESS && !out.is_null() {
            orig_slot.store(out, Ordering::Release);
            return;
        }
    }
    let gpa = ORIG_CU_GET_PROC_ADDRESS.load(Ordering::Acquire);
    if !gpa.is_null() {
        let f: CuGetProcAddressFn = std::mem::transmute(gpa);
        let mut out: *mut c_void = null_mut();
        if f(cs.as_ptr(), &mut out, 11030, 0) == CUDA_SUCCESS && !out.is_null() {
            orig_slot.store(out, Ordering::Release);
        }
    }
}

unsafe fn install_nvcuda_hooks(nvcuda: HMODULE) {
    if CUDA_HOOKS_INSTALLED.load(Ordering::Acquire) {
        return;
    }
    acquire_install_lock();
    if CUDA_HOOKS_INSTALLED.load(Ordering::Acquire) {
        release_install_lock();
        return;
    }

    resolve_unhooked_nvcuda(nvcuda, "cuDriverGetVersion", &ORIG_CU_DRIVER_GET_VERSION);
    resolve_unhooked_nvcuda(nvcuda, "cuDeviceGet", &ORIG_CU_DEVICE_GET);
    resolve_unhooked_nvcuda(nvcuda, "cuDeviceGetName", &ORIG_CU_DEVICE_GET_NAME);
    resolve_unhooked_nvcuda(nvcuda, "cuDeviceGetUuid", &ORIG_CU_DEVICE_GET_UUID);
    resolve_unhooked_nvcuda(nvcuda, "cuDeviceGetAttribute", &ORIG_CU_DEVICE_GET_ATTRIBUTE);
    resolve_unhooked_nvcuda(
        nvcuda,
        "cuMemGetAllocationGranularity",
        &ORIG_CU_MEM_GET_GRANULARITY,
    );
    resolve_unhooked_nvcuda(nvcuda, "cuMemAddressReserve", &ORIG_CU_MEM_ADDRESS_RESERVE);
    resolve_unhooked_nvcuda(nvcuda, "cuMemAddressFree", &ORIG_CU_MEM_ADDRESS_FREE);
    resolve_unhooked_nvcuda(nvcuda, "cuMemCreate", &ORIG_CU_MEM_CREATE);
    resolve_unhooked_nvcuda(nvcuda, "cuMemRelease", &ORIG_CU_MEM_RELEASE);
    resolve_unhooked_nvcuda(nvcuda, "cuMemMap", &ORIG_CU_MEM_MAP);
    resolve_unhooked_nvcuda(nvcuda, "cuMemUnmap", &ORIG_CU_MEM_UNMAP);
    resolve_unhooked_nvcuda(nvcuda, "cuMemSetAccess", &ORIG_CU_MEM_SET_ACCESS);
    resolve_unhooked_nvcuda(
        nvcuda,
        "cuMemImportFromShareableHandle",
        &ORIG_CU_MEM_IMPORT_SHAREABLE,
    );

    if let Some(p) = GetProcAddress(nvcuda, s!("cuCtxCreate_v3")) {
        EXP_CU_CTX_CREATE_V3.store(p as *mut c_void, Ordering::Release);
    }
    if let Some(p) = GetProcAddress(nvcuda, s!("cuCtxCreate_v4")) {
        EXP_CU_CTX_CREATE_V4.store(p as *mut c_void, Ordering::Release);
    }
    if let Some(p) = GetProcAddress(nvcuda, s!("cuGraphInstantiate_v2")) {
        EXP_CU_GRAPH_INST_V2.store(p as *mut c_void, Ordering::Release);
    }
    if let Some(p) = GetProcAddress(nvcuda, s!("cuGraphInstantiateWithFlags")) {
        EXP_CU_GRAPH_INST_FLAGS.store(p as *mut c_void, Ordering::Release);
    }
    if let Some(p) = GetProcAddress(nvcuda, s!("cuGraphInstantiateWithParams")) {
        EXP_CU_GRAPH_INST_PARAMS.store(p as *mut c_void, Ordering::Release);
    }

    let ok_init = create_nvcuda_hook_deferred(
        nvcuda,
        s!("cuInit"),
        hook_cu_init as *mut c_void,
        &ORIG_CU_INIT,
    );
    let _ = create_nvcuda_hook_deferred(
        nvcuda,
        s!("cuDevicePrimaryCtxRetain"),
        hook_cu_device_primary_ctx_retain as *mut c_void,
        &ORIG_CU_PRIMARY_CTX_RETAIN,
    );
    if !create_nvcuda_hook_deferred(
        nvcuda,
        s!("cuDevicePrimaryCtxRelease_v2"),
        hook_cu_device_primary_ctx_release as *mut c_void,
        &ORIG_CU_PRIMARY_CTX_RELEASE,
    ) {
        let _ = create_nvcuda_hook_deferred(
            nvcuda,
            s!("cuDevicePrimaryCtxRelease"),
            hook_cu_device_primary_ctx_release as *mut c_void,
            &ORIG_CU_PRIMARY_CTX_RELEASE,
        );
    }
    if !create_nvcuda_hook_deferred(
        nvcuda,
        s!("cuDevicePrimaryCtxReset_v2"),
        hook_cu_device_primary_ctx_reset as *mut c_void,
        &ORIG_CU_PRIMARY_CTX_RESET,
    ) {
        let _ = create_nvcuda_hook_deferred(
            nvcuda,
            s!("cuDevicePrimaryCtxReset"),
            hook_cu_device_primary_ctx_reset as *mut c_void,
            &ORIG_CU_PRIMARY_CTX_RESET,
        );
    }
    let ok_ctx_create = create_nvcuda_hook_deferred(
        nvcuda,
        s!("cuCtxCreate_v2"),
        hook_cu_ctx_create_v2 as *mut c_void,
        &ORIG_CU_CTX_CREATE_V2,
    );
    let _ = create_nvcuda_hook_deferred(
        nvcuda,
        s!("cuCtxCreate_v3"),
        hook_cu_ctx_create_v3 as *mut c_void,
        &ORIG_CU_CTX_CREATE_V3,
    );
    let _ = create_nvcuda_hook_deferred(
        nvcuda,
        s!("cuCtxCreate_v4"),
        hook_cu_ctx_create_v4 as *mut c_void,
        &ORIG_CU_CTX_CREATE_V4,
    );
    let _ = create_nvcuda_hook_deferred(
        nvcuda,
        s!("cuCtxDestroy_v2"),
        hook_cu_ctx_destroy_v2 as *mut c_void,
        &ORIG_CU_CTX_DESTROY_V2,
    );
    let ok_ctx_set = create_nvcuda_hook_deferred(
        nvcuda,
        s!("cuCtxSetCurrent"),
        hook_cu_ctx_set_current as *mut c_void,
        &ORIG_CU_CTX_SET_CURRENT,
    );
    let ok_ctx_get = create_nvcuda_hook_deferred(
        nvcuda,
        s!("cuCtxGetCurrent"),
        hook_cu_ctx_get_current as *mut c_void,
        &ORIG_CU_CTX_GET_CURRENT,
    );
    let _ = create_nvcuda_hook_deferred(
        nvcuda,
        s!("cuCtxGetDevice"),
        hook_cu_ctx_get_device as *mut c_void,
        &ORIG_CU_CTX_GET_DEVICE,
    );
    let _ = create_nvcuda_hook_deferred(
        nvcuda,
        s!("cuCtxPushCurrent_v2"),
        hook_cu_ctx_push_current_v2 as *mut c_void,
        &ORIG_CU_CTX_PUSH_CURRENT_V2,
    );
    let _ = create_nvcuda_hook_deferred(
        nvcuda,
        s!("cuCtxPopCurrent_v2"),
        hook_cu_ctx_pop_current_v2 as *mut c_void,
        &ORIG_CU_CTX_POP_CURRENT_V2,
    );
    let ok_ctx_sync = create_nvcuda_hook_deferred(
        nvcuda,
        s!("cuCtxSynchronize"),
        hook_cu_ctx_synchronize as *mut c_void,
        &ORIG_CU_CTX_SYNCHRONIZE,
    );

    let ok_alloc = create_nvcuda_hook_deferred(
        nvcuda,
        s!("cuMemAlloc_v2"),
        hook_cu_mem_alloc_v2 as *mut c_void,
        &ORIG_CU_MEM_ALLOC_V2,
    );
    let _ = create_nvcuda_hook_deferred(
        nvcuda,
        s!("cuMemAllocPitch_v2"),
        hook_cu_mem_alloc_pitch_v2 as *mut c_void,
        &ORIG_CU_MEM_ALLOC_PITCH_V2,
    );
    let ok_free = create_nvcuda_hook_deferred(
        nvcuda,
        s!("cuMemFree_v2"),
        hook_cu_mem_free_v2 as *mut c_void,
        &ORIG_CU_MEM_FREE_V2,
    );
    let _ = create_nvcuda_hook_deferred(
        nvcuda,
        s!("cuMemGetAddressRange_v2"),
        hook_cu_mem_get_address_range_v2 as *mut c_void,
        &ORIG_CU_MEM_GET_ADDR_RANGE_V2,
    );

    let ok_htod = create_nvcuda_hook_deferred(
        nvcuda,
        s!("cuMemcpyHtoD_v2"),
        hook_cu_memcpy_htod_v2 as *mut c_void,
        &ORIG_CU_MEMCPY_HTOD_V2,
    );
    let _ = create_nvcuda_hook_deferred(
        nvcuda,
        s!("cuMemcpyHtoD_v2_ptds"),
        hook_cu_memcpy_htod_v2_ptds as *mut c_void,
        &ORIG_CU_MEMCPY_HTOD_V2_PTDS,
    );
    let ok_dtoh = create_nvcuda_hook_deferred(
        nvcuda,
        s!("cuMemcpyDtoH_v2"),
        hook_cu_memcpy_dtoh_v2 as *mut c_void,
        &ORIG_CU_MEMCPY_DTOH_V2,
    );
    let _ = create_nvcuda_hook_deferred(
        nvcuda,
        s!("cuMemcpyDtoH_v2_ptds"),
        hook_cu_memcpy_dtoh_v2_ptds as *mut c_void,
        &ORIG_CU_MEMCPY_DTOH_V2_PTDS,
    );
    let _ = create_nvcuda_hook_deferred(
        nvcuda,
        s!("cuMemcpyDtoD_v2"),
        hook_cu_memcpy_dtod_v2 as *mut c_void,
        &ORIG_CU_MEMCPY_DTOD_V2,
    );
    let _ = create_nvcuda_hook_deferred(
        nvcuda,
        s!("cuMemcpyDtoD_v2_ptds"),
        hook_cu_memcpy_dtod_v2_ptds as *mut c_void,
        &ORIG_CU_MEMCPY_DTOD_V2_PTDS,
    );
    let _ = create_nvcuda_hook_deferred(
        nvcuda,
        s!("cuMemcpy"),
        hook_cu_memcpy as *mut c_void,
        &ORIG_CU_MEMCPY,
    );
    let _ = create_nvcuda_hook_deferred(
        nvcuda,
        s!("cuMemcpy_ptds"),
        hook_cu_memcpy_ptds as *mut c_void,
        &ORIG_CU_MEMCPY_PTDS,
    );
    let _ = create_nvcuda_hook_deferred(
        nvcuda,
        s!("cuMemsetD8_v2"),
        hook_cu_memset_d8_v2 as *mut c_void,
        &ORIG_CU_MEMSET_D8_V2,
    );
    let _ = create_nvcuda_hook_deferred(
        nvcuda,
        s!("cuMemsetD8_v2_ptds"),
        hook_cu_memset_d8_v2_ptds as *mut c_void,
        &ORIG_CU_MEMSET_D8_V2_PTDS,
    );
    let _ = create_nvcuda_hook_deferred(
        nvcuda,
        s!("cuMemsetD32_v2"),
        hook_cu_memset_d32_v2 as *mut c_void,
        &ORIG_CU_MEMSET_D32_V2,
    );
    let _ = create_nvcuda_hook_deferred(
        nvcuda,
        s!("cuMemsetD32_v2_ptds"),
        hook_cu_memset_d32_v2_ptds as *mut c_void,
        &ORIG_CU_MEMSET_D32_V2_PTDS,
    );

    let _ = create_nvcuda_hook_deferred(
        nvcuda,
        s!("cuMemcpyHtoDAsync_v2"),
        hook_cu_memcpy_htod_async_v2 as *mut c_void,
        &ORIG_CU_MEMCPY_HTOD_ASYNC_V2,
    );
    let _ = create_nvcuda_hook_deferred(
        nvcuda,
        s!("cuMemcpyDtoHAsync_v2"),
        hook_cu_memcpy_dtoh_async_v2 as *mut c_void,
        &ORIG_CU_MEMCPY_DTOH_ASYNC_V2,
    );
    let _ = create_nvcuda_hook_deferred(
        nvcuda,
        s!("cuMemcpyDtoDAsync_v2"),
        hook_cu_memcpy_dtod_async_v2 as *mut c_void,
        &ORIG_CU_MEMCPY_DTOD_ASYNC_V2,
    );
    let _ = create_nvcuda_hook_deferred(
        nvcuda,
        s!("cuMemcpyAsync"),
        hook_cu_memcpy_async as *mut c_void,
        &ORIG_CU_MEMCPY_ASYNC,
    );
    let _ = create_nvcuda_hook_deferred(
        nvcuda,
        s!("cuMemsetD8Async"),
        hook_cu_memset_d8_async as *mut c_void,
        &ORIG_CU_MEMSET_D8_ASYNC,
    );
    let _ = create_nvcuda_hook_deferred(
        nvcuda,
        s!("cuMemsetD32Async"),
        hook_cu_memset_d32_async as *mut c_void,
        &ORIG_CU_MEMSET_D32_ASYNC,
    );

    let ok_mod_load = create_nvcuda_hook_deferred(
        nvcuda,
        s!("cuModuleLoadData"),
        hook_cu_module_load_data as *mut c_void,
        &ORIG_CU_MODULE_LOAD_DATA,
    );
    let _ = create_nvcuda_hook_deferred(
        nvcuda,
        s!("cuModuleLoadDataEx"),
        hook_cu_module_load_data_ex as *mut c_void,
        &ORIG_CU_MODULE_LOAD_DATA_EX,
    );
    let _ = create_nvcuda_hook_deferred(
        nvcuda,
        s!("cuModuleLoadFatBinary"),
        hook_cu_module_load_fat_binary as *mut c_void,
        &ORIG_CU_MODULE_LOAD_FAT_BINARY,
    );
    let _ = create_nvcuda_hook_deferred(
        nvcuda,
        s!("cuModuleLoad"),
        hook_cu_module_load as *mut c_void,
        &ORIG_CU_MODULE_LOAD,
    );
    let _ = create_nvcuda_hook_deferred(
        nvcuda,
        s!("cuModuleUnload"),
        hook_cu_module_unload as *mut c_void,
        &ORIG_CU_MODULE_UNLOAD,
    );
    let ok_mod_fn = create_nvcuda_hook_deferred(
        nvcuda,
        s!("cuModuleGetFunction"),
        hook_cu_module_get_function as *mut c_void,
        &ORIG_CU_MODULE_GET_FUNCTION,
    );
    let _ = create_nvcuda_hook_deferred(
        nvcuda,
        s!("cuModuleGetGlobal_v2"),
        hook_cu_module_get_global_v2 as *mut c_void,
        &ORIG_CU_MODULE_GET_GLOBAL_V2,
    );

    let _ = create_nvcuda_hook_deferred(
        nvcuda,
        s!("cuFuncGetAttribute"),
        hook_cu_func_get_attribute as *mut c_void,
        &ORIG_CU_FUNC_GET_ATTRIBUTE,
    );
    let _ = create_nvcuda_hook_deferred(
        nvcuda,
        s!("cuFuncSetAttribute"),
        hook_cu_func_set_attribute as *mut c_void,
        &ORIG_CU_FUNC_SET_ATTRIBUTE,
    );
    let _ = create_nvcuda_hook_deferred(
        nvcuda,
        s!("cuFuncSetCacheConfig"),
        hook_cu_func_set_cache_config as *mut c_void,
        &ORIG_CU_FUNC_SET_CACHE_CONFIG,
    );
    let _ = create_nvcuda_hook_deferred(
        nvcuda,
        s!("cuOccupancyMaxActiveBlocksPerMultiprocessor"),
        hook_cu_occupancy_max_blocks as *mut c_void,
        &ORIG_CU_OCCUPANCY_MAX_BLOCKS,
    );
    let _ = create_nvcuda_hook_deferred(
        nvcuda,
        s!("cuOccupancyMaxActiveBlocksPerMultiprocessorWithFlags"),
        hook_cu_occupancy_max_blocks_flags as *mut c_void,
        &ORIG_CU_OCCUPANCY_MAX_BLOCKS_FLAGS,
    );

    let _ = create_nvcuda_hook_deferred(
        nvcuda,
        s!("cuStreamCreate"),
        hook_cu_stream_create as *mut c_void,
        &ORIG_CU_STREAM_CREATE,
    );
    let _ = create_nvcuda_hook_deferred(
        nvcuda,
        s!("cuStreamCreateWithPriority"),
        hook_cu_stream_create_with_priority as *mut c_void,
        &ORIG_CU_STREAM_CREATE_WITH_PRIO,
    );
    let _ = create_nvcuda_hook_deferred(
        nvcuda,
        s!("cuStreamDestroy_v2"),
        hook_cu_stream_destroy_v2 as *mut c_void,
        &ORIG_CU_STREAM_DESTROY_V2,
    );
    let _ = create_nvcuda_hook_deferred(
        nvcuda,
        s!("cuStreamSynchronize"),
        hook_cu_stream_synchronize as *mut c_void,
        &ORIG_CU_STREAM_SYNCHRONIZE,
    );
    let _ = create_nvcuda_hook_deferred(
        nvcuda,
        s!("cuStreamQuery"),
        hook_cu_stream_query as *mut c_void,
        &ORIG_CU_STREAM_QUERY,
    );
    let _ = create_nvcuda_hook_deferred(
        nvcuda,
        s!("cuStreamWaitEvent"),
        hook_cu_stream_wait_event as *mut c_void,
        &ORIG_CU_STREAM_WAIT_EVENT,
    );
    let _ = create_nvcuda_hook_deferred(
        nvcuda,
        s!("cuStreamGetFlags"),
        hook_cu_stream_get_flags as *mut c_void,
        &ORIG_CU_STREAM_GET_FLAGS,
    );
    let _ = create_nvcuda_hook_deferred(
        nvcuda,
        s!("cuStreamGetPriority"),
        hook_cu_stream_get_priority as *mut c_void,
        &ORIG_CU_STREAM_GET_PRIORITY,
    );
    if !create_nvcuda_hook_deferred(
        nvcuda,
        s!("cuStreamGetCtx"),
        hook_cu_stream_get_ctx as *mut c_void,
        &ORIG_CU_STREAM_GET_CTX,
    ) {
        let _ = create_nvcuda_hook_deferred(
            nvcuda,
            s!("cuStreamGetCtx_v2"),
            hook_cu_stream_get_ctx as *mut c_void,
            &ORIG_CU_STREAM_GET_CTX,
        );
    }
    let _ = create_nvcuda_hook_deferred(
        nvcuda,
        s!("cuStreamAddCallback"),
        hook_cu_stream_add_callback as *mut c_void,
        &ORIG_CU_STREAM_ADD_CALLBACK,
    );
    let _ = create_nvcuda_hook_deferred(
        nvcuda,
        s!("cuLaunchHostFunc"),
        hook_cu_launch_host_func as *mut c_void,
        &ORIG_CU_LAUNCH_HOST_FUNC,
    );

    let _ = create_nvcuda_hook_deferred(
        nvcuda,
        s!("cuEventCreate"),
        hook_cu_event_create as *mut c_void,
        &ORIG_CU_EVENT_CREATE,
    );
    let _ = create_nvcuda_hook_deferred(
        nvcuda,
        s!("cuEventDestroy_v2"),
        hook_cu_event_destroy_v2 as *mut c_void,
        &ORIG_CU_EVENT_DESTROY_V2,
    );
    let _ = create_nvcuda_hook_deferred(
        nvcuda,
        s!("cuEventRecord"),
        hook_cu_event_record as *mut c_void,
        &ORIG_CU_EVENT_RECORD,
    );
    let _ = create_nvcuda_hook_deferred(
        nvcuda,
        s!("cuEventRecordWithFlags"),
        hook_cu_event_record_with_flags as *mut c_void,
        &ORIG_CU_EVENT_RECORD_FLAGS,
    );
    let _ = create_nvcuda_hook_deferred(
        nvcuda,
        s!("cuEventSynchronize"),
        hook_cu_event_synchronize as *mut c_void,
        &ORIG_CU_EVENT_SYNCHRONIZE,
    );
    let _ = create_nvcuda_hook_deferred(
        nvcuda,
        s!("cuEventQuery"),
        hook_cu_event_query as *mut c_void,
        &ORIG_CU_EVENT_QUERY,
    );
    if !create_nvcuda_hook_deferred(
        nvcuda,
        s!("cuEventElapsedTime"),
        hook_cu_event_elapsed_time as *mut c_void,
        &ORIG_CU_EVENT_ELAPSED_TIME,
    ) {
        let _ = create_nvcuda_hook_deferred(
            nvcuda,
            s!("cuEventElapsedTime_v2"),
            hook_cu_event_elapsed_time as *mut c_void,
            &ORIG_CU_EVENT_ELAPSED_TIME,
        );
    }

    let ok_launch = create_nvcuda_hook_deferred(
        nvcuda,
        s!("cuLaunchKernel"),
        hook_cu_launch_kernel as *mut c_void,
        &ORIG_CU_LAUNCH_KERNEL,
    );

    let _ = create_nvcuda_hook_deferred(
        nvcuda,
        s!("cuMemAllocManaged"),
        hook_cu_mem_alloc_managed as *mut c_void,
        &ORIG_CU_MEM_ALLOC_MANAGED,
    );
    let _ = create_nvcuda_hook_deferred(
        nvcuda,
        s!("cuMemAllocAsync"),
        hook_cu_mem_alloc_async as *mut c_void,
        &ORIG_CU_MEM_ALLOC_ASYNC,
    );
    let _ = create_nvcuda_hook_deferred(
        nvcuda,
        s!("cuMemAllocFromPoolAsync"),
        hook_cu_mem_alloc_from_pool_async as *mut c_void,
        &ORIG_CU_MEM_ALLOC_FROM_POOL_ASYNC,
    );
    if !create_nvcuda_hook_deferred(
        nvcuda,
        s!("cuMemHostAlloc"),
        hook_cu_mem_host_alloc as *mut c_void,
        &ORIG_CU_MEM_HOST_ALLOC,
    ) {
        let _ = create_nvcuda_hook_deferred(
            nvcuda,
            s!("cuMemHostAlloc_v2"),
            hook_cu_mem_host_alloc as *mut c_void,
            &ORIG_CU_MEM_HOST_ALLOC,
        );
    }
    let _ = create_nvcuda_hook_deferred(
        nvcuda,
        s!("cuMemAllocHost_v2"),
        hook_cu_mem_alloc_host_v2 as *mut c_void,
        &ORIG_CU_MEM_ALLOC_HOST_V2,
    );
    let _ = create_nvcuda_hook_deferred(
        nvcuda,
        s!("cuMemHostRegister_v2"),
        hook_cu_mem_host_register_v2 as *mut c_void,
        &ORIG_CU_MEM_HOST_REGISTER_V2,
    );
    let _ = create_nvcuda_hook_deferred(
        nvcuda,
        s!("cuGraphInstantiate_v2"),
        hook_cu_graph_instantiate_legacy as *mut c_void,
        &ORIG_CU_GRAPH_INSTANTIATE_V2,
    );
    let _ = create_nvcuda_hook_deferred(
        nvcuda,
        s!("cuGraphInstantiateWithFlags"),
        hook_cu_graph_instantiate_with_flags as *mut c_void,
        &ORIG_CU_GRAPH_INSTANTIATE_FLAGS,
    );
    let _ = create_nvcuda_hook_deferred(
        nvcuda,
        s!("cuGraphInstantiateWithParams"),
        hook_cu_graph_instantiate_with_params as *mut c_void,
        &ORIG_CU_GRAPH_INSTANTIATE_PARAMS,
    );

    let _ = create_nvcuda_hook_deferred(
        nvcuda,
        s!("cuGetProcAddress_v2"),
        hook_cu_get_proc_address_v2 as *mut c_void,
        &ORIG_CU_GET_PROC_ADDRESS_V2,
    );
    let _ = create_nvcuda_hook_deferred(
        nvcuda,
        s!("cuGetProcAddress"),
        hook_cu_get_proc_address as *mut c_void,
        &ORIG_CU_GET_PROC_ADDRESS,
    );

    let mut batch_res = MinHook::enable_all_hooks();
    if batch_res.is_err() {
        for _ in 0..4 {
            Sleep(5);
            batch_res = MinHook::enable_all_hooks();
            if batch_res.is_ok() {
                break;
            }
        }
    }
    let batch_enabled = batch_res.is_ok();
    let vmm_syms_ok = !ORIG_CU_MEM_ADDRESS_RESERVE.load(Ordering::Acquire).is_null()
        && !ORIG_CU_MEM_CREATE.load(Ordering::Acquire).is_null()
        && !ORIG_CU_MEM_MAP.load(Ordering::Acquire).is_null()
        && !ORIG_CU_MEM_UNMAP.load(Ordering::Acquire).is_null()
        && !ORIG_CU_MEM_RELEASE.load(Ordering::Acquire).is_null()
        && !ORIG_CU_MEM_ADDRESS_FREE.load(Ordering::Acquire).is_null()
        && !ORIG_CU_MEM_SET_ACCESS.load(Ordering::Acquire).is_null();

    let all_required_ok = batch_enabled
        && ok_init
        && ok_ctx_create
        && ok_ctx_set
        && ok_ctx_get
        && ok_ctx_sync
        && ok_alloc
        && ok_free
        && ok_htod
        && ok_dtoh
        && ok_mod_load
        && ok_mod_fn
        && ok_launch
        && vmm_syms_ok;

    CUDA_REQUIRED_HOOKS_OK.store(all_required_ok, Ordering::Release);
    if !all_required_ok {
        record_unsupported_reason(&format!(
            "nvcuda hook failure: batch={batch_res:?} init={ok_init} ctx={ok_ctx_create}/{ok_ctx_set}/{ok_ctx_get}/{ok_ctx_sync} mem={ok_alloc}/{ok_free}/{ok_htod}/{ok_dtoh} mod={ok_mod_load}/{ok_mod_fn}/{ok_launch} vmm={vmm_syms_ok}"
        ));
    }
    CUDA_HOOKS_INSTALLED.store(true, Ordering::Release);
    release_install_lock();
}

pub unsafe fn try_install_if_nvcuda_present() {
    if CUDA_HOOKS_INSTALLED.load(Ordering::Acquire) {
        return;
    }
    if let Ok(hmod) = GetModuleHandleW(w!("nvcuda.dll")) {
        if !hmod.is_invalid() && !hmod.0.is_null() {
            let _g = ReentrancyGuard::force_enter();
            refresh_module_alloc_ranges();
            install_nvcuda_hooks(hmod);
        }
    }
}

#[repr(C)]
struct LdrUnicodeStringRaw {
    length: u16,
    max_length: u16,
    buffer: *const u16,
}

unsafe fn dll_name_looks_nvidia(dll_name: *const c_void) -> bool {
    if dll_name.is_null() {
        return false;
    }
    let us = &*(dll_name as *const LdrUnicodeStringRaw);
    if us.buffer.is_null() || us.length < 8 {
        return false;
    }
    let words = std::slice::from_raw_parts(us.buffer, (us.length as usize) / 2);
    for needle in [&b"nvcuda"[..], &b"nvml"[..], &b"nvapi"[..], &b"cudart"[..]] {
        if words.len() >= needle.len() {
            for win in words.windows(needle.len()) {
                if win
                    .iter()
                    .zip(needle.iter())
                    .all(|(&w, &b)| w <= 0x7F && (w as u8).to_ascii_lowercase() == b)
                {
                    return true;
                }
            }
        }
    }
    false
}

pub unsafe extern "system" fn hook_ldr_load_dll(
    search_path: *const u16,
    dll_characteristics: *const u32,
    dll_name: *const c_void,
    base_address: *mut *mut c_void,
) -> i32 {
    let is_nv = dll_name_looks_nvidia(dll_name);
    let _nv_tag = if is_nv {
        Some(CudaDriverCallGuard::enter())
    } else {
        None
    };
    let orig: LdrLoadDllFn = std::mem::transmute(ORIG_LDR_LOAD_DLL.load(Ordering::Acquire));
    let st = orig(search_path, dll_characteristics, dll_name, base_address);
    if st >= 0 {
        if is_nv {
            let _g = ReentrancyGuard::force_enter();
            refresh_module_alloc_ranges();
        }
        if !CUDA_HOOKS_INSTALLED.load(Ordering::Acquire) {
            try_install_if_nvcuda_present();
        }
    }
    st
}

static EXP_CU_CTX_CREATE_V3: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static EXP_CU_CTX_CREATE_V4: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static EXP_CU_GRAPH_INST_V2: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static EXP_CU_GRAPH_INST_FLAGS: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static EXP_CU_GRAPH_INST_PARAMS: AtomicPtr<c_void> = AtomicPtr::new(null_mut());

#[inline]
fn store_fallback_if_null(slot: &AtomicPtr<c_void>, raw: *mut c_void) {
    let _ = slot.compare_exchange(null_mut(), raw, Ordering::AcqRel, Ordering::Acquire);
}

unsafe fn intercept_cu_proc_symbol(
    sym_name: &str,
    cuda_version: c_int,
    flags: u64,
    raw_fn: *mut c_void,
) -> Option<*mut c_void> {
    let want_ptds = (flags & 0x02) != 0;
    match sym_name {
        "cuGetProcAddress_v2" => {
            store_fallback_if_null(&ORIG_CU_GET_PROC_ADDRESS_V2, raw_fn);
            Some(hook_cu_get_proc_address_v2 as *mut c_void)
        }
        "cuGetProcAddress" => {
            if cuda_version >= 12000 {
                store_fallback_if_null(&ORIG_CU_GET_PROC_ADDRESS_V2, raw_fn);
                Some(hook_cu_get_proc_address_v2 as *mut c_void)
            } else {
                store_fallback_if_null(&ORIG_CU_GET_PROC_ADDRESS, raw_fn);
                Some(hook_cu_get_proc_address as *mut c_void)
            }
        }
        "cuInit" => {
            store_fallback_if_null(&ORIG_CU_INIT, raw_fn);
            Some(hook_cu_init as *mut c_void)
        }
        "cuDevicePrimaryCtxRetain" => {
            store_fallback_if_null(&ORIG_CU_PRIMARY_CTX_RETAIN, raw_fn);
            Some(hook_cu_device_primary_ctx_retain as *mut c_void)
        }
        "cuDevicePrimaryCtxRelease" | "cuDevicePrimaryCtxRelease_v2" => {
            store_fallback_if_null(&ORIG_CU_PRIMARY_CTX_RELEASE, raw_fn);
            Some(hook_cu_device_primary_ctx_release as *mut c_void)
        }
        "cuDevicePrimaryCtxReset" | "cuDevicePrimaryCtxReset_v2" => {
            store_fallback_if_null(&ORIG_CU_PRIMARY_CTX_RESET, raw_fn);
            Some(hook_cu_device_primary_ctx_reset as *mut c_void)
        }
        "cuCtxCreate" => {
            let exp_v4 = EXP_CU_CTX_CREATE_V4.load(Ordering::Acquire);
            let exp_v3 = EXP_CU_CTX_CREATE_V3.load(Ordering::Acquire);
            if (!raw_fn.is_null() && raw_fn == exp_v4) || (raw_fn.is_null() && cuda_version >= 12050)
            {
                store_fallback_if_null(&ORIG_CU_CTX_CREATE_V4, raw_fn);
                Some(hook_cu_ctx_create_v4 as *mut c_void)
            } else if !raw_fn.is_null() && raw_fn == exp_v3 {
                store_fallback_if_null(&ORIG_CU_CTX_CREATE_V3, raw_fn);
                Some(hook_cu_ctx_create_v3 as *mut c_void)
            } else {
                store_fallback_if_null(&ORIG_CU_CTX_CREATE_V2, raw_fn);
                Some(hook_cu_ctx_create_v2 as *mut c_void)
            }
        }
        "cuCtxCreate_v2" => {
            store_fallback_if_null(&ORIG_CU_CTX_CREATE_V2, raw_fn);
            Some(hook_cu_ctx_create_v2 as *mut c_void)
        }
        "cuCtxCreate_v3" => {
            store_fallback_if_null(&ORIG_CU_CTX_CREATE_V3, raw_fn);
            Some(hook_cu_ctx_create_v3 as *mut c_void)
        }
        "cuCtxCreate_v4" => {
            store_fallback_if_null(&ORIG_CU_CTX_CREATE_V4, raw_fn);
            Some(hook_cu_ctx_create_v4 as *mut c_void)
        }
        "cuCtxDestroy" | "cuCtxDestroy_v2" => {
            store_fallback_if_null(&ORIG_CU_CTX_DESTROY_V2, raw_fn);
            Some(hook_cu_ctx_destroy_v2 as *mut c_void)
        }
        "cuCtxSetCurrent" => {
            store_fallback_if_null(&ORIG_CU_CTX_SET_CURRENT, raw_fn);
            Some(hook_cu_ctx_set_current as *mut c_void)
        }
        "cuCtxGetCurrent" => {
            store_fallback_if_null(&ORIG_CU_CTX_GET_CURRENT, raw_fn);
            Some(hook_cu_ctx_get_current as *mut c_void)
        }
        "cuCtxGetDevice" => {
            store_fallback_if_null(&ORIG_CU_CTX_GET_DEVICE, raw_fn);
            Some(hook_cu_ctx_get_device as *mut c_void)
        }
        "cuCtxPushCurrent" | "cuCtxPushCurrent_v2" => {
            store_fallback_if_null(&ORIG_CU_CTX_PUSH_CURRENT_V2, raw_fn);
            Some(hook_cu_ctx_push_current_v2 as *mut c_void)
        }
        "cuCtxPopCurrent" | "cuCtxPopCurrent_v2" => {
            store_fallback_if_null(&ORIG_CU_CTX_POP_CURRENT_V2, raw_fn);
            Some(hook_cu_ctx_pop_current_v2 as *mut c_void)
        }
        "cuCtxSynchronize" => {
            store_fallback_if_null(&ORIG_CU_CTX_SYNCHRONIZE, raw_fn);
            Some(hook_cu_ctx_synchronize as *mut c_void)
        }
        "cuMemAlloc" | "cuMemAlloc_v2" => {
            store_fallback_if_null(&ORIG_CU_MEM_ALLOC_V2, raw_fn);
            Some(hook_cu_mem_alloc_v2 as *mut c_void)
        }
        "cuMemAllocPitch" | "cuMemAllocPitch_v2" => {
            store_fallback_if_null(&ORIG_CU_MEM_ALLOC_PITCH_V2, raw_fn);
            Some(hook_cu_mem_alloc_pitch_v2 as *mut c_void)
        }
        "cuMemFree" | "cuMemFree_v2" => {
            store_fallback_if_null(&ORIG_CU_MEM_FREE_V2, raw_fn);
            Some(hook_cu_mem_free_v2 as *mut c_void)
        }
        "cuMemGetAddressRange" | "cuMemGetAddressRange_v2" => {
            store_fallback_if_null(&ORIG_CU_MEM_GET_ADDR_RANGE_V2, raw_fn);
            Some(hook_cu_mem_get_address_range_v2 as *mut c_void)
        }
        "cuMemcpyHtoD" | "cuMemcpyHtoD_v2" => {
            if want_ptds {
                store_fallback_if_null(&ORIG_CU_MEMCPY_HTOD_V2_PTDS, raw_fn);
                Some(hook_cu_memcpy_htod_v2_ptds as *mut c_void)
            } else {
                store_fallback_if_null(&ORIG_CU_MEMCPY_HTOD_V2, raw_fn);
                Some(hook_cu_memcpy_htod_v2 as *mut c_void)
            }
        }
        "cuMemcpyHtoD_v2_ptds" => {
            store_fallback_if_null(&ORIG_CU_MEMCPY_HTOD_V2_PTDS, raw_fn);
            Some(hook_cu_memcpy_htod_v2_ptds as *mut c_void)
        }
        "cuMemcpyDtoH" | "cuMemcpyDtoH_v2" => {
            if want_ptds {
                store_fallback_if_null(&ORIG_CU_MEMCPY_DTOH_V2_PTDS, raw_fn);
                Some(hook_cu_memcpy_dtoh_v2_ptds as *mut c_void)
            } else {
                store_fallback_if_null(&ORIG_CU_MEMCPY_DTOH_V2, raw_fn);
                Some(hook_cu_memcpy_dtoh_v2 as *mut c_void)
            }
        }
        "cuMemcpyDtoH_v2_ptds" => {
            store_fallback_if_null(&ORIG_CU_MEMCPY_DTOH_V2_PTDS, raw_fn);
            Some(hook_cu_memcpy_dtoh_v2_ptds as *mut c_void)
        }
        "cuMemcpyDtoD" | "cuMemcpyDtoD_v2" => {
            if want_ptds {
                store_fallback_if_null(&ORIG_CU_MEMCPY_DTOD_V2_PTDS, raw_fn);
                Some(hook_cu_memcpy_dtod_v2_ptds as *mut c_void)
            } else {
                store_fallback_if_null(&ORIG_CU_MEMCPY_DTOD_V2, raw_fn);
                Some(hook_cu_memcpy_dtod_v2 as *mut c_void)
            }
        }
        "cuMemcpyDtoD_v2_ptds" => {
            store_fallback_if_null(&ORIG_CU_MEMCPY_DTOD_V2_PTDS, raw_fn);
            Some(hook_cu_memcpy_dtod_v2_ptds as *mut c_void)
        }
        "cuMemcpy" => {
            if want_ptds {
                store_fallback_if_null(&ORIG_CU_MEMCPY_PTDS, raw_fn);
                Some(hook_cu_memcpy_ptds as *mut c_void)
            } else {
                store_fallback_if_null(&ORIG_CU_MEMCPY, raw_fn);
                Some(hook_cu_memcpy as *mut c_void)
            }
        }
        "cuMemcpy_ptds" => {
            store_fallback_if_null(&ORIG_CU_MEMCPY_PTDS, raw_fn);
            Some(hook_cu_memcpy_ptds as *mut c_void)
        }
        "cuMemsetD8" | "cuMemsetD8_v2" => {
            if want_ptds {
                store_fallback_if_null(&ORIG_CU_MEMSET_D8_V2_PTDS, raw_fn);
                Some(hook_cu_memset_d8_v2_ptds as *mut c_void)
            } else {
                store_fallback_if_null(&ORIG_CU_MEMSET_D8_V2, raw_fn);
                Some(hook_cu_memset_d8_v2 as *mut c_void)
            }
        }
        "cuMemsetD8_v2_ptds" => {
            store_fallback_if_null(&ORIG_CU_MEMSET_D8_V2_PTDS, raw_fn);
            Some(hook_cu_memset_d8_v2_ptds as *mut c_void)
        }
        "cuMemsetD32" | "cuMemsetD32_v2" => {
            if want_ptds {
                store_fallback_if_null(&ORIG_CU_MEMSET_D32_V2_PTDS, raw_fn);
                Some(hook_cu_memset_d32_v2_ptds as *mut c_void)
            } else {
                store_fallback_if_null(&ORIG_CU_MEMSET_D32_V2, raw_fn);
                Some(hook_cu_memset_d32_v2 as *mut c_void)
            }
        }
        "cuMemsetD32_v2_ptds" => {
            store_fallback_if_null(&ORIG_CU_MEMSET_D32_V2_PTDS, raw_fn);
            Some(hook_cu_memset_d32_v2_ptds as *mut c_void)
        }
        "cuMemcpyHtoDAsync" | "cuMemcpyHtoDAsync_v2" => {
            store_fallback_if_null(&ORIG_CU_MEMCPY_HTOD_ASYNC_V2, raw_fn);
            Some(if want_ptds {
                hook_cu_memcpy_htod_async_v2_ptsz as *mut c_void
            } else {
                hook_cu_memcpy_htod_async_v2 as *mut c_void
            })
        }
        "cuMemcpyHtoDAsync_v2_ptsz" => {
            store_fallback_if_null(&ORIG_CU_MEMCPY_HTOD_ASYNC_V2, raw_fn);
            Some(hook_cu_memcpy_htod_async_v2_ptsz as *mut c_void)
        }
        "cuMemcpyDtoHAsync" | "cuMemcpyDtoHAsync_v2" => {
            store_fallback_if_null(&ORIG_CU_MEMCPY_DTOH_ASYNC_V2, raw_fn);
            Some(if want_ptds {
                hook_cu_memcpy_dtoh_async_v2_ptsz as *mut c_void
            } else {
                hook_cu_memcpy_dtoh_async_v2 as *mut c_void
            })
        }
        "cuMemcpyDtoHAsync_v2_ptsz" => {
            store_fallback_if_null(&ORIG_CU_MEMCPY_DTOH_ASYNC_V2, raw_fn);
            Some(hook_cu_memcpy_dtoh_async_v2_ptsz as *mut c_void)
        }
        "cuMemcpyDtoDAsync" | "cuMemcpyDtoDAsync_v2" => {
            store_fallback_if_null(&ORIG_CU_MEMCPY_DTOD_ASYNC_V2, raw_fn);
            Some(if want_ptds {
                hook_cu_memcpy_dtod_async_v2_ptsz as *mut c_void
            } else {
                hook_cu_memcpy_dtod_async_v2 as *mut c_void
            })
        }
        "cuMemcpyDtoDAsync_v2_ptsz" => {
            store_fallback_if_null(&ORIG_CU_MEMCPY_DTOD_ASYNC_V2, raw_fn);
            Some(hook_cu_memcpy_dtod_async_v2_ptsz as *mut c_void)
        }
        "cuMemcpyAsync" => {
            store_fallback_if_null(&ORIG_CU_MEMCPY_ASYNC, raw_fn);
            Some(if want_ptds {
                hook_cu_memcpy_async_ptsz as *mut c_void
            } else {
                hook_cu_memcpy_async as *mut c_void
            })
        }
        "cuMemcpyAsync_ptsz" => {
            store_fallback_if_null(&ORIG_CU_MEMCPY_ASYNC, raw_fn);
            Some(hook_cu_memcpy_async_ptsz as *mut c_void)
        }
        "cuMemsetD8Async" => {
            store_fallback_if_null(&ORIG_CU_MEMSET_D8_ASYNC, raw_fn);
            Some(if want_ptds {
                hook_cu_memset_d8_async_ptsz as *mut c_void
            } else {
                hook_cu_memset_d8_async as *mut c_void
            })
        }
        "cuMemsetD8Async_ptsz" => {
            store_fallback_if_null(&ORIG_CU_MEMSET_D8_ASYNC, raw_fn);
            Some(hook_cu_memset_d8_async_ptsz as *mut c_void)
        }
        "cuMemsetD32Async" => {
            store_fallback_if_null(&ORIG_CU_MEMSET_D32_ASYNC, raw_fn);
            Some(if want_ptds {
                hook_cu_memset_d32_async_ptsz as *mut c_void
            } else {
                hook_cu_memset_d32_async as *mut c_void
            })
        }
        "cuMemsetD32Async_ptsz" => {
            store_fallback_if_null(&ORIG_CU_MEMSET_D32_ASYNC, raw_fn);
            Some(hook_cu_memset_d32_async_ptsz as *mut c_void)
        }
        "cuModuleLoadData" => {
            store_fallback_if_null(&ORIG_CU_MODULE_LOAD_DATA, raw_fn);
            Some(hook_cu_module_load_data as *mut c_void)
        }
        "cuModuleLoadDataEx" => {
            store_fallback_if_null(&ORIG_CU_MODULE_LOAD_DATA_EX, raw_fn);
            Some(hook_cu_module_load_data_ex as *mut c_void)
        }
        "cuModuleLoadFatBinary" => {
            store_fallback_if_null(&ORIG_CU_MODULE_LOAD_FAT_BINARY, raw_fn);
            Some(hook_cu_module_load_fat_binary as *mut c_void)
        }
        "cuModuleLoad" => {
            store_fallback_if_null(&ORIG_CU_MODULE_LOAD, raw_fn);
            Some(hook_cu_module_load as *mut c_void)
        }
        "cuModuleUnload" => {
            store_fallback_if_null(&ORIG_CU_MODULE_UNLOAD, raw_fn);
            Some(hook_cu_module_unload as *mut c_void)
        }
        "cuModuleGetFunction" => {
            store_fallback_if_null(&ORIG_CU_MODULE_GET_FUNCTION, raw_fn);
            Some(hook_cu_module_get_function as *mut c_void)
        }
        "cuModuleGetGlobal" | "cuModuleGetGlobal_v2" => {
            store_fallback_if_null(&ORIG_CU_MODULE_GET_GLOBAL_V2, raw_fn);
            Some(hook_cu_module_get_global_v2 as *mut c_void)
        }
        "cuFuncGetAttribute" => {
            store_fallback_if_null(&ORIG_CU_FUNC_GET_ATTRIBUTE, raw_fn);
            Some(hook_cu_func_get_attribute as *mut c_void)
        }
        "cuFuncSetAttribute" => {
            store_fallback_if_null(&ORIG_CU_FUNC_SET_ATTRIBUTE, raw_fn);
            Some(hook_cu_func_set_attribute as *mut c_void)
        }
        "cuFuncSetCacheConfig" => {
            store_fallback_if_null(&ORIG_CU_FUNC_SET_CACHE_CONFIG, raw_fn);
            Some(hook_cu_func_set_cache_config as *mut c_void)
        }
        "cuOccupancyMaxActiveBlocksPerMultiprocessor" => {
            store_fallback_if_null(&ORIG_CU_OCCUPANCY_MAX_BLOCKS, raw_fn);
            Some(hook_cu_occupancy_max_blocks as *mut c_void)
        }
        "cuOccupancyMaxActiveBlocksPerMultiprocessorWithFlags" => {
            store_fallback_if_null(&ORIG_CU_OCCUPANCY_MAX_BLOCKS_FLAGS, raw_fn);
            Some(hook_cu_occupancy_max_blocks_flags as *mut c_void)
        }
        "cuStreamCreate" => {
            store_fallback_if_null(&ORIG_CU_STREAM_CREATE, raw_fn);
            Some(hook_cu_stream_create as *mut c_void)
        }
        "cuStreamCreateWithPriority" => {
            store_fallback_if_null(&ORIG_CU_STREAM_CREATE_WITH_PRIO, raw_fn);
            Some(hook_cu_stream_create_with_priority as *mut c_void)
        }
        "cuStreamDestroy" | "cuStreamDestroy_v2" => {
            store_fallback_if_null(&ORIG_CU_STREAM_DESTROY_V2, raw_fn);
            Some(hook_cu_stream_destroy_v2 as *mut c_void)
        }
        "cuStreamSynchronize" => {
            store_fallback_if_null(&ORIG_CU_STREAM_SYNCHRONIZE, raw_fn);
            Some(if want_ptds {
                hook_cu_stream_synchronize_ptsz as *mut c_void
            } else {
                hook_cu_stream_synchronize as *mut c_void
            })
        }
        "cuStreamSynchronize_ptsz" => {
            store_fallback_if_null(&ORIG_CU_STREAM_SYNCHRONIZE, raw_fn);
            Some(hook_cu_stream_synchronize_ptsz as *mut c_void)
        }
        "cuStreamQuery" => {
            store_fallback_if_null(&ORIG_CU_STREAM_QUERY, raw_fn);
            Some(if want_ptds {
                hook_cu_stream_query_ptsz as *mut c_void
            } else {
                hook_cu_stream_query as *mut c_void
            })
        }
        "cuStreamQuery_ptsz" => {
            store_fallback_if_null(&ORIG_CU_STREAM_QUERY, raw_fn);
            Some(hook_cu_stream_query_ptsz as *mut c_void)
        }
        "cuStreamWaitEvent" => {
            store_fallback_if_null(&ORIG_CU_STREAM_WAIT_EVENT, raw_fn);
            Some(if want_ptds {
                hook_cu_stream_wait_event_ptsz as *mut c_void
            } else {
                hook_cu_stream_wait_event as *mut c_void
            })
        }
        "cuStreamWaitEvent_ptsz" => {
            store_fallback_if_null(&ORIG_CU_STREAM_WAIT_EVENT, raw_fn);
            Some(hook_cu_stream_wait_event_ptsz as *mut c_void)
        }
        "cuStreamGetFlags" | "cuStreamGetFlags_ptsz" => {
            store_fallback_if_null(&ORIG_CU_STREAM_GET_FLAGS, raw_fn);
            Some(hook_cu_stream_get_flags as *mut c_void)
        }
        "cuStreamGetPriority" | "cuStreamGetPriority_ptsz" => {
            store_fallback_if_null(&ORIG_CU_STREAM_GET_PRIORITY, raw_fn);
            Some(hook_cu_stream_get_priority as *mut c_void)
        }
        "cuStreamGetCtx" | "cuStreamGetCtx_v2" | "cuStreamGetCtx_ptsz" | "cuStreamGetCtx_v2_ptsz" => {
            store_fallback_if_null(&ORIG_CU_STREAM_GET_CTX, raw_fn);
            Some(hook_cu_stream_get_ctx as *mut c_void)
        }
        "cuStreamAddCallback" | "cuStreamAddCallback_ptsz" => {
            store_fallback_if_null(&ORIG_CU_STREAM_ADD_CALLBACK, raw_fn);
            Some(hook_cu_stream_add_callback as *mut c_void)
        }
        "cuLaunchHostFunc" | "cuLaunchHostFunc_ptsz" => {
            store_fallback_if_null(&ORIG_CU_LAUNCH_HOST_FUNC, raw_fn);
            Some(hook_cu_launch_host_func as *mut c_void)
        }
        "cuEventCreate" => {
            store_fallback_if_null(&ORIG_CU_EVENT_CREATE, raw_fn);
            Some(hook_cu_event_create as *mut c_void)
        }
        "cuEventDestroy" | "cuEventDestroy_v2" => {
            store_fallback_if_null(&ORIG_CU_EVENT_DESTROY_V2, raw_fn);
            Some(hook_cu_event_destroy_v2 as *mut c_void)
        }
        "cuEventRecord" => {
            store_fallback_if_null(&ORIG_CU_EVENT_RECORD, raw_fn);
            Some(if want_ptds {
                hook_cu_event_record_ptsz as *mut c_void
            } else {
                hook_cu_event_record as *mut c_void
            })
        }
        "cuEventRecord_ptsz" => {
            store_fallback_if_null(&ORIG_CU_EVENT_RECORD, raw_fn);
            Some(hook_cu_event_record_ptsz as *mut c_void)
        }
        "cuEventRecordWithFlags" => {
            store_fallback_if_null(&ORIG_CU_EVENT_RECORD_FLAGS, raw_fn);
            Some(if want_ptds {
                hook_cu_event_record_with_flags_ptsz as *mut c_void
            } else {
                hook_cu_event_record_with_flags as *mut c_void
            })
        }
        "cuEventRecordWithFlags_ptsz" => {
            store_fallback_if_null(&ORIG_CU_EVENT_RECORD_FLAGS, raw_fn);
            Some(hook_cu_event_record_with_flags_ptsz as *mut c_void)
        }
        "cuEventSynchronize" => {
            store_fallback_if_null(&ORIG_CU_EVENT_SYNCHRONIZE, raw_fn);
            Some(hook_cu_event_synchronize as *mut c_void)
        }
        "cuEventQuery" => {
            store_fallback_if_null(&ORIG_CU_EVENT_QUERY, raw_fn);
            Some(hook_cu_event_query as *mut c_void)
        }
        "cuEventElapsedTime" | "cuEventElapsedTime_v2" => {
            store_fallback_if_null(&ORIG_CU_EVENT_ELAPSED_TIME, raw_fn);
            Some(hook_cu_event_elapsed_time as *mut c_void)
        }
        "cuLaunchKernel" => {
            store_fallback_if_null(&ORIG_CU_LAUNCH_KERNEL, raw_fn);
            Some(if want_ptds {
                hook_cu_launch_kernel_ptsz as *mut c_void
            } else {
                hook_cu_launch_kernel as *mut c_void
            })
        }
        "cuLaunchKernel_ptsz" => {
            store_fallback_if_null(&ORIG_CU_LAUNCH_KERNEL, raw_fn);
            Some(hook_cu_launch_kernel_ptsz as *mut c_void)
        }
        "cuMemAllocManaged" => {
            store_fallback_if_null(&ORIG_CU_MEM_ALLOC_MANAGED, raw_fn);
            Some(hook_cu_mem_alloc_managed as *mut c_void)
        }
        "cuMemAllocAsync" | "cuMemAllocAsync_ptsz" => {
            store_fallback_if_null(&ORIG_CU_MEM_ALLOC_ASYNC, raw_fn);
            Some(hook_cu_mem_alloc_async as *mut c_void)
        }
        "cuMemAllocFromPoolAsync" | "cuMemAllocFromPoolAsync_ptsz" => {
            store_fallback_if_null(&ORIG_CU_MEM_ALLOC_FROM_POOL_ASYNC, raw_fn);
            Some(hook_cu_mem_alloc_from_pool_async as *mut c_void)
        }
        "cuMemHostAlloc" | "cuMemHostAlloc_v2" => {
            store_fallback_if_null(&ORIG_CU_MEM_HOST_ALLOC, raw_fn);
            Some(hook_cu_mem_host_alloc as *mut c_void)
        }
        "cuMemAllocHost" | "cuMemAllocHost_v2" => {
            store_fallback_if_null(&ORIG_CU_MEM_ALLOC_HOST_V2, raw_fn);
            Some(hook_cu_mem_alloc_host_v2 as *mut c_void)
        }
        "cuMemHostRegister" | "cuMemHostRegister_v2" => {
            store_fallback_if_null(&ORIG_CU_MEM_HOST_REGISTER_V2, raw_fn);
            Some(hook_cu_mem_host_register_v2 as *mut c_void)
        }
        "cuGraphInstantiate" => {
            let exp_flags = EXP_CU_GRAPH_INST_FLAGS.load(Ordering::Acquire);
            let exp_params = EXP_CU_GRAPH_INST_PARAMS.load(Ordering::Acquire);
            let exp_v2 = EXP_CU_GRAPH_INST_V2.load(Ordering::Acquire);
            if !raw_fn.is_null() && raw_fn == exp_flags {
                store_fallback_if_null(&ORIG_CU_GRAPH_INSTANTIATE_FLAGS, raw_fn);
                Some(hook_cu_graph_instantiate_with_flags as *mut c_void)
            } else if !raw_fn.is_null() && raw_fn == exp_params {
                store_fallback_if_null(&ORIG_CU_GRAPH_INSTANTIATE_PARAMS, raw_fn);
                Some(hook_cu_graph_instantiate_with_params as *mut c_void)
            } else if !raw_fn.is_null() && raw_fn == exp_v2 {
                store_fallback_if_null(&ORIG_CU_GRAPH_INSTANTIATE_V2, raw_fn);
                Some(hook_cu_graph_instantiate_legacy as *mut c_void)
            } else if cuda_version >= 12000 {
                store_fallback_if_null(&ORIG_CU_GRAPH_INSTANTIATE_FLAGS, raw_fn);
                Some(hook_cu_graph_instantiate_with_flags as *mut c_void)
            } else {
                store_fallback_if_null(&ORIG_CU_GRAPH_INSTANTIATE_V2, raw_fn);
                Some(hook_cu_graph_instantiate_legacy as *mut c_void)
            }
        }
        "cuGraphInstantiate_v2" => {
            store_fallback_if_null(&ORIG_CU_GRAPH_INSTANTIATE_V2, raw_fn);
            Some(hook_cu_graph_instantiate_legacy as *mut c_void)
        }
        "cuGraphInstantiateWithFlags" => {
            store_fallback_if_null(&ORIG_CU_GRAPH_INSTANTIATE_FLAGS, raw_fn);
            Some(hook_cu_graph_instantiate_with_flags as *mut c_void)
        }
        "cuGraphInstantiateWithParams" => {
            store_fallback_if_null(&ORIG_CU_GRAPH_INSTANTIATE_PARAMS, raw_fn);
            Some(hook_cu_graph_instantiate_with_params as *mut c_void)
        }
        _ => None,
    }
}

unsafe extern "system" fn hook_cu_get_proc_address(
    symbol: *const c_char,
    pfn: *mut *mut c_void,
    cuda_version: c_int,
    flags: u64,
) -> i32 {
    let orig: CuGetProcAddressFn =
        std::mem::transmute(ORIG_CU_GET_PROC_ADDRESS.load(Ordering::Acquire));
    let rc = orig(symbol, pfn, cuda_version, flags);
    if rc == CUDA_SUCCESS && !is_in_reentrancy() && !symbol.is_null() && !pfn.is_null() {
        let raw_fn = *pfn;
        if !raw_fn.is_null() {
            if let Ok(name) = CStr::from_ptr(symbol).to_str() {
                if let Some(detour) = intercept_cu_proc_symbol(name, cuda_version, flags, raw_fn) {
                    *pfn = detour;
                }
            }
        }
    }
    rc
}

unsafe extern "system" fn hook_cu_get_proc_address_v2(
    symbol: *const c_char,
    pfn: *mut *mut c_void,
    cuda_version: c_int,
    flags: u64,
    symbol_status: *mut c_int,
) -> i32 {
    let orig: CuGetProcAddressV2Fn =
        std::mem::transmute(ORIG_CU_GET_PROC_ADDRESS_V2.load(Ordering::Acquire));
    let rc = orig(symbol, pfn, cuda_version, flags, symbol_status);
    if rc == CUDA_SUCCESS && !is_in_reentrancy() && !symbol.is_null() && !pfn.is_null() {
        let raw_fn = *pfn;
        if !raw_fn.is_null() {
            if let Ok(name) = CStr::from_ptr(symbol).to_str() {
                if let Some(detour) = intercept_cu_proc_symbol(name, cuda_version, flags, raw_fn) {
                    *pfn = detour;
                }
            }
        }
    }
    rc
}

unsafe extern "system" fn hook_cu_init(flags: c_uint) -> i32 {
    let _vm_tag = CudaDriverCallGuard::enter();
    let orig: CuInitFn = std::mem::transmute(ORIG_CU_INIT.load(Ordering::Acquire));
    let mut rc = orig(flags);
    if rc == CUDA_ERROR_OUT_OF_MEMORY {
        for attempt in 0..8u32 {
            Sleep(20 + attempt * 15);
            rc = orig(flags);
            if rc != CUDA_ERROR_OUT_OF_MEMORY {
                break;
            }
        }
    }
    if rc == CUDA_SUCCESS && !is_in_reentrancy() {
        let _g = ReentrancyGuard::force_enter();
        if let Ok(mut led) = CUDA_LEDGER.lock() {
            led.initialized = true;
            led.ensure_session_lineage();
        }
    }
    rc
}

unsafe fn memcpy_htod_impl(
    slot: &AtomicPtr<c_void>,
    fallback: &AtomicPtr<c_void>,
    dst_device: u64,
    src_host: *const c_void,
    byte_count: usize,
) -> i32 {
    let p = slot.load(Ordering::Acquire);
    let eff = if !p.is_null() {
        p
    } else {
        fallback.load(Ordering::Acquire)
    };
    let orig: CuMemcpyHtoDV2Fn = std::mem::transmute(eff);
    if is_in_reentrancy() {
        return orig(dst_device, src_host, byte_count);
    }
    let _op = GpuInflightGuard::enter_quiesce_aware();
    let _g = ReentrancyGuard::force_enter();
    if let Ok(mut led) = CUDA_LEDGER.lock() {
        let _ = ensure_thread_current_real_ctx(&mut led);
        if overlaps_sealed_extent(&led, dst_device, byte_count) {
            return CUDA_ERROR_INVALID_VALUE;
        }
    }
    orig(dst_device, src_host, byte_count)
}

unsafe extern "system" fn hook_cu_memcpy_htod_v2(
    dst_device: u64,
    src_host: *const c_void,
    byte_count: usize,
) -> i32 {
    memcpy_htod_impl(
        &ORIG_CU_MEMCPY_HTOD_V2,
        &ORIG_CU_MEMCPY_HTOD_V2,
        dst_device,
        src_host,
        byte_count,
    )
}

unsafe extern "system" fn hook_cu_memcpy_htod_v2_ptds(
    dst_device: u64,
    src_host: *const c_void,
    byte_count: usize,
) -> i32 {
    memcpy_htod_impl(
        &ORIG_CU_MEMCPY_HTOD_V2_PTDS,
        &ORIG_CU_MEMCPY_HTOD_V2,
        dst_device,
        src_host,
        byte_count,
    )
}

unsafe fn memcpy_dtoh_impl(
    slot: &AtomicPtr<c_void>,
    fallback: &AtomicPtr<c_void>,
    dst_host: *mut c_void,
    src_device: u64,
    byte_count: usize,
) -> i32 {
    let p = slot.load(Ordering::Acquire);
    let eff = if !p.is_null() {
        p
    } else {
        fallback.load(Ordering::Acquire)
    };
    let orig: CuMemcpyDtoHV2Fn = std::mem::transmute(eff);
    if is_in_reentrancy() {
        return orig(dst_host, src_device, byte_count);
    }
    let _op = GpuInflightGuard::enter_quiesce_aware();
    let _g = ReentrancyGuard::force_enter();
    if let Ok(mut led) = CUDA_LEDGER.lock() {
        let _ = ensure_thread_current_real_ctx(&mut led);
    }
    orig(dst_host, src_device, byte_count)
}

unsafe extern "system" fn hook_cu_memcpy_dtoh_v2(
    dst_host: *mut c_void,
    src_device: u64,
    byte_count: usize,
) -> i32 {
    memcpy_dtoh_impl(
        &ORIG_CU_MEMCPY_DTOH_V2,
        &ORIG_CU_MEMCPY_DTOH_V2,
        dst_host,
        src_device,
        byte_count,
    )
}

unsafe extern "system" fn hook_cu_memcpy_dtoh_v2_ptds(
    dst_host: *mut c_void,
    src_device: u64,
    byte_count: usize,
) -> i32 {
    memcpy_dtoh_impl(
        &ORIG_CU_MEMCPY_DTOH_V2_PTDS,
        &ORIG_CU_MEMCPY_DTOH_V2,
        dst_host,
        src_device,
        byte_count,
    )
}

unsafe fn memcpy_dtod_or_gen_impl(
    slot: &AtomicPtr<c_void>,
    fallback: &AtomicPtr<c_void>,
    dst: u64,
    src: u64,
    byte_count: usize,
) -> i32 {
    let p = slot.load(Ordering::Acquire);
    let eff = if !p.is_null() {
        p
    } else {
        fallback.load(Ordering::Acquire)
    };
    let orig: CuMemcpyDtoDV2Fn = std::mem::transmute(eff);
    if is_in_reentrancy() {
        return orig(dst, src, byte_count);
    }
    let _op = GpuInflightGuard::enter_quiesce_aware();
    let _g = ReentrancyGuard::force_enter();
    if let Ok(mut led) = CUDA_LEDGER.lock() {
        let _ = ensure_thread_current_real_ctx(&mut led);
        if overlaps_sealed_extent(&led, dst, byte_count) {
            return CUDA_ERROR_INVALID_VALUE;
        }
    }
    orig(dst, src, byte_count)
}

unsafe extern "system" fn hook_cu_memcpy_dtod_v2(dst: u64, src: u64, byte_count: usize) -> i32 {
    memcpy_dtod_or_gen_impl(
        &ORIG_CU_MEMCPY_DTOD_V2,
        &ORIG_CU_MEMCPY_DTOD_V2,
        dst,
        src,
        byte_count,
    )
}

unsafe extern "system" fn hook_cu_memcpy_dtod_v2_ptds(dst: u64, src: u64, byte_count: usize) -> i32 {
    memcpy_dtod_or_gen_impl(
        &ORIG_CU_MEMCPY_DTOD_V2_PTDS,
        &ORIG_CU_MEMCPY_DTOD_V2,
        dst,
        src,
        byte_count,
    )
}

unsafe extern "system" fn hook_cu_memcpy(dst: u64, src: u64, byte_count: usize) -> i32 {
    let orig: CuMemcpyFn = std::mem::transmute(ORIG_CU_MEMCPY.load(Ordering::Acquire));
    if is_in_reentrancy() {
        return orig(dst, src, byte_count);
    }
    let _op = GpuInflightGuard::enter_quiesce_aware();
    let _g = ReentrancyGuard::force_enter();
    if let Ok(mut led) = CUDA_LEDGER.lock() {
        let _ = ensure_thread_current_real_ctx(&mut led);
        if overlaps_sealed_extent(&led, dst, byte_count) {
            return CUDA_ERROR_INVALID_VALUE;
        }
    }
    orig(dst, src, byte_count)
}

unsafe extern "system" fn hook_cu_memcpy_ptds(dst: u64, src: u64, byte_count: usize) -> i32 {
    memcpy_dtod_or_gen_impl(&ORIG_CU_MEMCPY_PTDS, &ORIG_CU_MEMCPY, dst, src, byte_count)
}

unsafe extern "system" fn hook_cu_memset_d8_v2(dst_device: u64, uc: u8, n: usize) -> i32 {
    let orig: CuMemsetD8V2Fn = std::mem::transmute(ORIG_CU_MEMSET_D8_V2.load(Ordering::Acquire));
    if is_in_reentrancy() {
        return orig(dst_device, uc, n);
    }
    let _op = GpuInflightGuard::enter_quiesce_aware();
    let _g = ReentrancyGuard::force_enter();
    if let Ok(mut led) = CUDA_LEDGER.lock() {
        let _ = ensure_thread_current_real_ctx(&mut led);
        if overlaps_sealed_extent(&led, dst_device, n) {
            return CUDA_ERROR_INVALID_VALUE;
        }
    }
    orig(dst_device, uc, n)
}

unsafe extern "system" fn hook_cu_memset_d8_v2_ptds(dst_device: u64, uc: u8, n: usize) -> i32 {
    let p = ORIG_CU_MEMSET_D8_V2_PTDS.load(Ordering::Acquire);
    let eff = if !p.is_null() {
        p
    } else {
        ORIG_CU_MEMSET_D8_V2.load(Ordering::Acquire)
    };
    let orig: CuMemsetD8V2Fn = std::mem::transmute(eff);
    if is_in_reentrancy() {
        return orig(dst_device, uc, n);
    }
    let _op = GpuInflightGuard::enter_quiesce_aware();
    let _g = ReentrancyGuard::force_enter();
    if let Ok(mut led) = CUDA_LEDGER.lock() {
        let _ = ensure_thread_current_real_ctx(&mut led);
        if overlaps_sealed_extent(&led, dst_device, n) {
            return CUDA_ERROR_INVALID_VALUE;
        }
    }
    orig(dst_device, uc, n)
}

unsafe extern "system" fn hook_cu_memset_d32_v2(dst_device: u64, ui: u32, n: usize) -> i32 {
    let orig: CuMemsetD32V2Fn = std::mem::transmute(ORIG_CU_MEMSET_D32_V2.load(Ordering::Acquire));
    if is_in_reentrancy() {
        return orig(dst_device, ui, n);
    }
    let _op = GpuInflightGuard::enter_quiesce_aware();
    let _g = ReentrancyGuard::force_enter();
    if let Ok(mut led) = CUDA_LEDGER.lock() {
        let _ = ensure_thread_current_real_ctx(&mut led);
        if overlaps_sealed_extent(&led, dst_device, n.saturating_mul(4)) {
            return CUDA_ERROR_INVALID_VALUE;
        }
    }
    orig(dst_device, ui, n)
}

unsafe extern "system" fn hook_cu_memset_d32_v2_ptds(dst_device: u64, ui: u32, n: usize) -> i32 {
    let p = ORIG_CU_MEMSET_D32_V2_PTDS.load(Ordering::Acquire);
    let eff = if !p.is_null() {
        p
    } else {
        ORIG_CU_MEMSET_D32_V2.load(Ordering::Acquire)
    };
    let orig: CuMemsetD32V2Fn = std::mem::transmute(eff);
    if is_in_reentrancy() {
        return orig(dst_device, ui, n);
    }
    let _op = GpuInflightGuard::enter_quiesce_aware();
    let _g = ReentrancyGuard::force_enter();
    if let Ok(mut led) = CUDA_LEDGER.lock() {
        let _ = ensure_thread_current_real_ctx(&mut led);
        if overlaps_sealed_extent(&led, dst_device, n.saturating_mul(4)) {
            return CUDA_ERROR_INVALID_VALUE;
        }
    }
    orig(dst_device, ui, n)
}

unsafe fn ensure_thread_current_real_ctx(led: &mut CudaRuntimeLedger) -> Option<(u64, i32)> {
    let get_ptr = ORIG_CU_CTX_GET_CURRENT.load(Ordering::Acquire);
    let set_ptr = ORIG_CU_CTX_SET_CURRENT.load(Ordering::Acquire);
    if get_ptr.is_null() || set_ptr.is_null() {
        return None;
    }
    let orig_get: CuCtxGetCurrentFn = std::mem::transmute(get_ptr);
    let orig_set: CuCtxSetCurrentFn = std::mem::transmute(set_ptr);
    let mut cur_real: *mut c_void = null_mut();
    let _ = orig_get(&mut cur_real);
    if !cur_real.is_null() {
        if let Some(tc) = led
            .contexts
            .iter()
            .find(|c| c.real_ctx == (cur_real as usize))
        {
            return Some((tc.canonical_ctx, tc.device_ordinal));
        }
    }
    let wanted_canon = led.thread_top_ctx();
    if wanted_canon != 0 {
        if let Some(tc) = led.contexts.iter().find(|c| c.canonical_ctx == wanted_canon) {
            if orig_set(tc.real_ctx as *mut c_void) == CUDA_SUCCESS {
                return Some((tc.canonical_ctx, tc.device_ordinal));
            }
        }
    }
    None
}

unsafe fn query_vmm_granularity_for_device(dev: i32) -> Result<u64, i32> {
    let gran_ptr = ORIG_CU_MEM_GET_GRANULARITY.load(Ordering::Acquire);
    if gran_ptr.is_null() {
        return Err(CUDA_ERROR_NOT_INITIALIZED);
    }
    let orig_gran: CuMemGetAllocationGranularityFn = std::mem::transmute(gran_ptr);
    let prop = CuMemAllocationPropRaw::device_pinned(dev, CU_MEM_HANDLE_TYPE_NONE);
    let mut gran: usize = 0;
    let rc = orig_gran(&mut gran, &prop, CU_MEM_ALLOC_GRANULARITY_MINIMUM);
    if rc != CUDA_SUCCESS || gran == 0 {
        return Err(if rc != CUDA_SUCCESS {
            rc
        } else {
            CUDA_ERROR_INVALID_VALUE
        });
    }
    Ok(gran as u64)
}

unsafe extern "system" fn hook_cu_device_primary_ctx_retain(
    pctx: *mut *mut c_void,
    dev: c_int,
) -> i32 {
    let orig: CuDevicePrimaryCtxRetainFn =
        std::mem::transmute(ORIG_CU_PRIMARY_CTX_RETAIN.load(Ordering::Acquire));
    if is_in_reentrancy() {
        return orig(pctx, dev);
    }
    if pctx.is_null() {
        return CUDA_ERROR_INVALID_VALUE;
    }
    let _op = GpuInflightGuard::enter_quiesce_aware();
    let _g = ReentrancyGuard::force_enter();
    let mut real_ctx: *mut c_void = null_mut();
    let rc = orig(&mut real_ctx, dev);
    if rc != CUDA_SUCCESS {
        return rc;
    }
    let Ok(mut led) = CUDA_LEDGER.lock() else {
        *pctx = real_ctx;
        return CUDA_SUCCESS;
    };
    led.initialized = true;
    led.ensure_session_lineage();
    if let Some(existing) = led
        .contexts
        .iter_mut()
        .find(|c| c.is_primary && c.device_ordinal == dev)
    {
        existing.real_ctx = real_ctx as usize;
        existing.primary_refcount = existing.primary_refcount.saturating_add(1);
        *pctx = existing.canonical_ctx as usize as *mut c_void;
    } else {
        let canon = CANON_CTX_PREFIX | led.next_ctx_seq;
        led.next_ctx_seq += 1;
        led.contexts.push(TrackedContext {
            canonical_ctx: canon,
            real_ctx: real_ctx as usize,
            device_ordinal: dev,
            is_primary: true,
            flags: 0,
            primary_refcount: 1,
        });
        if led.active_canonical_ctx == 0 {
            led.active_canonical_ctx = canon;
        }
        *pctx = canon as usize as *mut c_void;
    }
    CUDA_SUCCESS
}

unsafe extern "system" fn hook_cu_device_primary_ctx_release(dev: c_int) -> i32 {
    let orig: CuDevicePrimaryCtxReleaseFn =
        std::mem::transmute(ORIG_CU_PRIMARY_CTX_RELEASE.load(Ordering::Acquire));
    if is_in_reentrancy() {
        return orig(dev);
    }
    let _op = GpuInflightGuard::enter_quiesce_aware();
    wait_for_sealed_export_pin_clear();
    let _g = ReentrancyGuard::force_enter();
    let rc = orig(dev);
    if rc == CUDA_SUCCESS {
        if let Ok(mut led) = CUDA_LEDGER.lock() {
            if let Some(pos) = led
                .contexts
                .iter()
                .position(|c| c.is_primary && c.device_ordinal == dev)
            {
                if led.contexts[pos].primary_refcount > 1 {
                    led.contexts[pos].primary_refcount -= 1;
                } else {
                    let removed_canon = led.contexts[pos].canonical_ctx;
                    led.contexts.remove(pos);
                    led.purge_context_resources(removed_canon);
                }
            }
        }
    }
    rc
}

unsafe extern "system" fn hook_cu_device_primary_ctx_reset(dev: c_int) -> i32 {
    let orig: CuDevicePrimaryCtxResetFn =
        std::mem::transmute(ORIG_CU_PRIMARY_CTX_RESET.load(Ordering::Acquire));
    if is_in_reentrancy() {
        return orig(dev);
    }
    let _op = GpuInflightGuard::enter_quiesce_aware();
    wait_for_sealed_export_pin_clear();
    let _g = ReentrancyGuard::force_enter();
    let rc = orig(dev);
    if rc == CUDA_SUCCESS {
        if let Ok(mut led) = CUDA_LEDGER.lock() {
            if let Some(pos) = led
                .contexts
                .iter()
                .position(|c| c.is_primary && c.device_ordinal == dev)
            {
                let removed_canon = led.contexts[pos].canonical_ctx;
                led.contexts.remove(pos);
                led.purge_context_resources(removed_canon);
            }
        }
    }
    rc
}

unsafe extern "system" fn hook_cu_ctx_create_v2(
    pctx: *mut *mut c_void,
    flags: c_uint,
    dev: c_int,
) -> i32 {
    let orig: CuCtxCreateV2Fn =
        std::mem::transmute(ORIG_CU_CTX_CREATE_V2.load(Ordering::Acquire));
    if is_in_reentrancy() {
        return orig(pctx, flags, dev);
    }
    if pctx.is_null() {
        return CUDA_ERROR_INVALID_VALUE;
    }
    let _op = GpuInflightGuard::enter_quiesce_aware();
    let _g = ReentrancyGuard::force_enter();
    let mut real_ctx: *mut c_void = null_mut();
    let rc = orig(&mut real_ctx, flags, dev);
    if rc != CUDA_SUCCESS {
        return rc;
    }
    let Ok(mut led) = CUDA_LEDGER.lock() else {
        *pctx = real_ctx;
        return CUDA_SUCCESS;
    };
    led.initialized = true;
    led.ensure_session_lineage();
    let canon = CANON_CTX_PREFIX | led.next_ctx_seq;
    led.next_ctx_seq += 1;
    led.contexts.push(TrackedContext {
        canonical_ctx: canon,
        real_ctx: real_ctx as usize,
        device_ordinal: dev,
        is_primary: false,
        flags,
        primary_refcount: 0,
    });
    led.push_thread_ctx(canon);
    *pctx = canon as usize as *mut c_void;
    CUDA_SUCCESS
}

unsafe extern "system" fn hook_cu_ctx_create_v3(
    pctx: *mut *mut c_void,
    params: *mut c_void,
    num_params: c_int,
    flags: c_uint,
    dev: c_int,
) -> i32 {
    if !is_in_reentrancy() {
        if num_params == 0 && params.is_null() && !ORIG_CU_CTX_CREATE_V2.load(Ordering::Acquire).is_null() {
            return hook_cu_ctx_create_v2(pctx, flags, dev);
        }
        record_unsupported_reason("cuCtxCreate_v3 execution affinity parameters are unsupported");
    }
    let p = ORIG_CU_CTX_CREATE_V3.load(Ordering::Acquire);
    if p.is_null() {
        return CUDA_ERROR_NOT_SUPPORTED;
    }
    let orig: CuCtxCreateV3Fn = std::mem::transmute(p);
    orig(pctx, params, num_params, flags, dev)
}

unsafe extern "system" fn hook_cu_ctx_create_v4(
    pctx: *mut *mut c_void,
    params: *mut c_void,
    flags: c_uint,
    dev: c_int,
) -> i32 {
    if !is_in_reentrancy() {
        if params.is_null() && !ORIG_CU_CTX_CREATE_V2.load(Ordering::Acquire).is_null() {
            return hook_cu_ctx_create_v2(pctx, flags, dev);
        }
        record_unsupported_reason("cuCtxCreate_v4 green/CIG context parameters are unsupported");
    }
    let p = ORIG_CU_CTX_CREATE_V4.load(Ordering::Acquire);
    if p.is_null() {
        return CUDA_ERROR_NOT_SUPPORTED;
    }
    let orig: CuCtxCreateV4Fn = std::mem::transmute(p);
    orig(pctx, params, flags, dev)
}

unsafe extern "system" fn hook_cu_ctx_destroy_v2(ctx: *mut c_void) -> i32 {
    let orig: CuCtxDestroyV2Fn =
        std::mem::transmute(ORIG_CU_CTX_DESTROY_V2.load(Ordering::Acquire));
    if is_in_reentrancy() {
        return orig(ctx);
    }
    let _op = GpuInflightGuard::enter_quiesce_aware();
    wait_for_sealed_export_pin_clear();
    let _g = ReentrancyGuard::force_enter();
    let raw_val = ctx as u64;
    let mut real_to_destroy = ctx;
    let mut removed_canon_opt = None;
    if let Ok(led) = CUDA_LEDGER.lock() {
        if let Some(tc) = led
            .contexts
            .iter()
            .find(|c| c.canonical_ctx == raw_val || c.real_ctx == (ctx as usize))
        {
            real_to_destroy = tc.real_ctx as *mut c_void;
            removed_canon_opt = Some(tc.canonical_ctx);
        } else if (raw_val & CANON_MASK) == CANON_CTX_PREFIX {
            return CUDA_ERROR_INVALID_CONTEXT;
        }
    }
    let rc = orig(real_to_destroy);
    if rc == CUDA_SUCCESS {
        if let Some(removed_canon) = removed_canon_opt {
            if let Ok(mut led) = CUDA_LEDGER.lock() {
                led.contexts.retain(|c| c.canonical_ctx != removed_canon);
                led.purge_context_resources(removed_canon);
            }
        }
    }
    rc
}

unsafe extern "system" fn hook_cu_ctx_set_current(ctx: *mut c_void) -> i32 {
    let orig: CuCtxSetCurrentFn =
        std::mem::transmute(ORIG_CU_CTX_SET_CURRENT.load(Ordering::Acquire));
    if is_in_reentrancy() {
        return orig(ctx);
    }
    let _op = GpuInflightGuard::enter_quiesce_aware();
    let _g = ReentrancyGuard::force_enter();
    if ctx.is_null() {
        let rc = orig(null_mut());
        if rc == CUDA_SUCCESS {
            if let Ok(mut led) = CUDA_LEDGER.lock() {
                led.set_thread_top_ctx(0);
            }
        }
        return rc;
    }
    let raw_val = ctx as u64;
    let mut real_target = ctx;
    let mut matched_canon = 0u64;
    if let Ok(led) = CUDA_LEDGER.lock() {
        if let Some(tc) = led
            .contexts
            .iter()
            .find(|c| c.canonical_ctx == raw_val || c.real_ctx == (ctx as usize))
        {
            real_target = tc.real_ctx as *mut c_void;
            matched_canon = tc.canonical_ctx;
        } else if (raw_val & CANON_MASK) == CANON_CTX_PREFIX {
            return CUDA_ERROR_INVALID_CONTEXT;
        }
    }
    let rc = orig(real_target);
    if rc == CUDA_SUCCESS && matched_canon != 0 {
        if let Ok(mut led) = CUDA_LEDGER.lock() {
            led.set_thread_top_ctx(matched_canon);
        }
    }
    rc
}

unsafe extern "system" fn hook_cu_ctx_get_current(pctx: *mut *mut c_void) -> i32 {
    let orig: CuCtxGetCurrentFn =
        std::mem::transmute(ORIG_CU_CTX_GET_CURRENT.load(Ordering::Acquire));
    if is_in_reentrancy() {
        return orig(pctx);
    }
    if pctx.is_null() {
        return CUDA_ERROR_INVALID_VALUE;
    }
    let _g = ReentrancyGuard::force_enter();
    let mut real_cur: *mut c_void = null_mut();
    let rc = orig(&mut real_cur);
    if rc != CUDA_SUCCESS {
        return rc;
    }
    if let Ok(mut led) = CUDA_LEDGER.lock() {
        if !real_cur.is_null() {
            if let Some(tc) = led
                .contexts
                .iter()
                .find(|c| c.real_ctx == (real_cur as usize))
            {
                *pctx = tc.canonical_ctx as usize as *mut c_void;
                return CUDA_SUCCESS;
            }
        } else if led.thread_top_ctx() != 0 {
            if let Some((canon, _)) = ensure_thread_current_real_ctx(&mut led) {
                *pctx = canon as usize as *mut c_void;
                return CUDA_SUCCESS;
            }
        }
    }
    *pctx = real_cur;
    CUDA_SUCCESS
}

unsafe extern "system" fn hook_cu_ctx_get_device(device: *mut c_int) -> i32 {
    let orig: CuCtxGetDeviceFn =
        std::mem::transmute(ORIG_CU_CTX_GET_DEVICE.load(Ordering::Acquire));
    if is_in_reentrancy() {
        return orig(device);
    }
    if device.is_null() {
        return CUDA_ERROR_INVALID_VALUE;
    }
    let _op = GpuInflightGuard::enter_quiesce_aware();
    let _g = ReentrancyGuard::force_enter();
    if let Ok(mut led) = CUDA_LEDGER.lock() {
        if let Some((_, ord)) = ensure_thread_current_real_ctx(&mut led) {
            *device = ord;
            return CUDA_SUCCESS;
        }
    }
    orig(device)
}

unsafe extern "system" fn hook_cu_ctx_push_current_v2(ctx: *mut c_void) -> i32 {
    let orig: CuCtxPushCurrentV2Fn =
        std::mem::transmute(ORIG_CU_CTX_PUSH_CURRENT_V2.load(Ordering::Acquire));
    if is_in_reentrancy() {
        return orig(ctx);
    }
    let _op = GpuInflightGuard::enter_quiesce_aware();
    let _g = ReentrancyGuard::force_enter();
    let raw_val = ctx as u64;
    let mut real_target = ctx;
    let mut matched_canon = 0u64;
    if let Ok(led) = CUDA_LEDGER.lock() {
        if let Some(tc) = led
            .contexts
            .iter()
            .find(|c| c.canonical_ctx == raw_val || c.real_ctx == (ctx as usize))
        {
            real_target = tc.real_ctx as *mut c_void;
            matched_canon = tc.canonical_ctx;
        } else if (raw_val & CANON_MASK) == CANON_CTX_PREFIX {
            return CUDA_ERROR_INVALID_CONTEXT;
        }
    }
    let rc = orig(real_target);
    if rc == CUDA_SUCCESS && matched_canon != 0 {
        if let Ok(mut led) = CUDA_LEDGER.lock() {
            led.push_thread_ctx(matched_canon);
        }
    }
    rc
}

unsafe extern "system" fn hook_cu_ctx_pop_current_v2(pctx: *mut *mut c_void) -> i32 {
    let orig: CuCtxPopCurrentV2Fn =
        std::mem::transmute(ORIG_CU_CTX_POP_CURRENT_V2.load(Ordering::Acquire));
    if is_in_reentrancy() {
        return orig(pctx);
    }
    let _op = GpuInflightGuard::enter_quiesce_aware();
    let _g = ReentrancyGuard::force_enter();
    let mut popped_real: *mut c_void = null_mut();
    let rc = orig(&mut popped_real);
    if rc != CUDA_SUCCESS {
        return rc;
    }
    let mut out_ptr = popped_real;
    if let Ok(mut led) = CUDA_LEDGER.lock() {
        if let Some(tc) = led
            .contexts
            .iter()
            .find(|c| c.real_ctx == (popped_real as usize))
        {
            out_ptr = tc.canonical_ctx as usize as *mut c_void;
        }
        let _ = led.pop_thread_ctx();
    }
    if !pctx.is_null() {
        *pctx = out_ptr;
    }
    CUDA_SUCCESS
}

unsafe extern "system" fn hook_cu_ctx_synchronize() -> i32 {
    let orig: CuCtxSynchronizeFn =
        std::mem::transmute(ORIG_CU_CTX_SYNCHRONIZE.load(Ordering::Acquire));
    if is_in_reentrancy() {
        return orig();
    }
    let _op = GpuInflightGuard::enter_quiesce_aware();
    let _g = ReentrancyGuard::force_enter();
    if let Ok(mut led) = CUDA_LEDGER.lock() {
        let _ = ensure_thread_current_real_ctx(&mut led);
    }
    orig()
}

unsafe fn vmm_reserve_and_map_at_cursor(
    led: &mut CudaRuntimeLedger,
    canonical_ctx: u64,
    dev: i32,
    aligned_size: u64,
    gran: u64,
    is_slab: bool,
) -> Result<u32, i32> {
    let res_ptr = ORIG_CU_MEM_ADDRESS_RESERVE.load(Ordering::Acquire);
    let free_ptr = ORIG_CU_MEM_ADDRESS_FREE.load(Ordering::Acquire);
    let create_ptr = ORIG_CU_MEM_CREATE.load(Ordering::Acquire);
    let rel_ptr = ORIG_CU_MEM_RELEASE.load(Ordering::Acquire);
    let map_ptr = ORIG_CU_MEM_MAP.load(Ordering::Acquire);
    let unmap_ptr = ORIG_CU_MEM_UNMAP.load(Ordering::Acquire);
    let acc_ptr = ORIG_CU_MEM_SET_ACCESS.load(Ordering::Acquire);
    let memset_ptr = ORIG_CU_MEMSET_D8_V2.load(Ordering::Acquire);
    if res_ptr.is_null()
        || free_ptr.is_null()
        || create_ptr.is_null()
        || rel_ptr.is_null()
        || map_ptr.is_null()
        || unmap_ptr.is_null()
        || acc_ptr.is_null()
    {
        return Err(CUDA_ERROR_NOT_INITIALIZED);
    }
    let orig_reserve: CuMemAddressReserveFn = std::mem::transmute(res_ptr);
    let orig_addr_free: CuMemAddressFreeFn = std::mem::transmute(free_ptr);
    let orig_create: CuMemCreateFn = std::mem::transmute(create_ptr);
    let orig_release: CuMemReleaseFn = std::mem::transmute(rel_ptr);
    let orig_map: CuMemMapFn = std::mem::transmute(map_ptr);
    let orig_unmap: CuMemUnmapFn = std::mem::transmute(unmap_ptr);
    let orig_access: CuMemSetAccessFn = std::mem::transmute(acc_ptr);

    let mut reserved_dptr = 0u64;
    let mut from_freelist = false;
    while let Some(reused_cand) = led.take_free_vmm_range(aligned_size, gran) {
        let mut got = 0u64;
        let rc = orig_reserve(&mut got, aligned_size as usize, gran as usize, reused_cand, 0);
        if rc == CUDA_SUCCESS && got == reused_cand {
            reserved_dptr = got;
            from_freelist = true;
            break;
        }
        if rc == CUDA_SUCCESS && got != 0 {
            let _ = orig_addr_free(got, aligned_size as usize);
        }
    }

    let prev_cursor = led.vmm_arena_cursor;
    if reserved_dptr == 0 {
        let mut candidate = led.vmm_arena_cursor.div_ceil(gran) * gran;
        let mut step_idx = 0u32;
        while candidate.saturating_add(aligned_size) <= CUDA_VMM_ARENA_END {
            let mut got = 0u64;
            let rc = orig_reserve(&mut got, aligned_size as usize, gran as usize, candidate, 0);
            if rc == CUDA_SUCCESS
                && got >= candidate
                && got.saturating_add(aligned_size) <= CUDA_VMM_ARENA_END
            {
                reserved_dptr = got;
                let gap = got - candidate;
                if gap == 0 {
                    led.vmm_arena_cursor = got + aligned_size;
                } else if gap <= 64 * 1024 * 1024 {
                    led.vmm_arena_cursor = got + aligned_size;
                    led.insert_free_vmm_range(candidate, gap);
                }
                break;
            }
            if rc == CUDA_SUCCESS && got != 0 {
                let _ = orig_addr_free(got, aligned_size as usize);
            }
            let stride = if step_idx < 32 {
                gran
            } else {
                gran.max(64 * 1024 * 1024)
            };
            step_idx = step_idx.saturating_add(1);
            candidate = candidate.saturating_add(stride);
        }
    }
    if reserved_dptr == 0 {
        return Err(CUDA_ERROR_OUT_OF_MEMORY);
    }

    let rollback_va = |led_ref: &mut CudaRuntimeLedger| {
        let _ = orig_addr_free(reserved_dptr, aligned_size as usize);
        if from_freelist {
            led_ref.insert_free_vmm_range(reserved_dptr, aligned_size);
        } else if led_ref.vmm_arena_cursor == reserved_dptr + aligned_size {
            led_ref.vmm_arena_cursor = prev_cursor;
        } else {
            led_ref.insert_free_vmm_range(reserved_dptr, aligned_size);
        }
    };

    let prop = CuMemAllocationPropRaw::device_pinned(dev, CU_MEM_HANDLE_TYPE_NONE);
    let mut phys = 0u64;
    let crc = orig_create(&mut phys, aligned_size as usize, &prop, 0);
    if crc != CUDA_SUCCESS {
        rollback_va(led);
        return Err(crc);
    }
    let mrc = orig_map(reserved_dptr, aligned_size as usize, 0, phys, 0);
    if mrc != CUDA_SUCCESS {
        let _ = orig_release(phys);
        rollback_va(led);
        return Err(mrc);
    }
    let acc = CuMemAccessDesc {
        location: CuMemLocation {
            loc_type: CU_MEM_LOCATION_TYPE_DEVICE,
            id: dev,
        },
        flags: CU_MEM_ACCESS_FLAGS_PROT_READWRITE,
    };
    let arc = orig_access(reserved_dptr, aligned_size as usize, &acc, 1);
    if arc != CUDA_SUCCESS {
        let _ = orig_unmap(reserved_dptr, aligned_size as usize);
        let _ = orig_release(phys);
        rollback_va(led);
        return Err(arc);
    }
    if !memset_ptr.is_null() {
        let orig_memset: CuMemsetD8V2Fn = std::mem::transmute(memset_ptr);
        let _ = orig_memset(reserved_dptr, 0, aligned_size as usize);
        let sync_ptr = ORIG_CU_CTX_SYNCHRONIZE.load(Ordering::Acquire);
        if !sync_ptr.is_null() {
            let orig_sync: CuCtxSynchronizeFn = std::mem::transmute(sync_ptr);
            let _ = orig_sync();
        }
    }

    let mut lineage_id = [0u8; 16];
    let _ = csprng_bytes(&mut lineage_id);
    if lineage_id == [0u8; 16] {
        lineage_id[0] = (led.next_extent_id & 0xFF) as u8 | 1;
    }

    let extent_id = led.next_extent_id;
    led.next_extent_id += 1;
    led.extents.push(TrackedExtent {
        extent_id,
        canonical_ctx,
        device_ordinal: dev,
        dptr: reserved_dptr,
        size: aligned_size,
        phys_handle: phys,
        immutable_sealed: false,
        is_slab,
        lineage_id,
    });
    Ok(extent_id)
}

fn find_slab_free_offset(
    slab_size: u64,
    alloc_span: u64,
    subs: &[TrackedSubAlloc],
    extent_id: u32,
) -> Option<u64> {
    let mut used: Vec<(u64, u64)> = subs
        .iter()
        .filter(|s| s.extent_id == extent_id)
        .map(|s| (s.offset_in_extent, s.offset_in_extent + s.alloc_span))
        .collect();
    used.sort_unstable_by_key(|r| r.0);
    let mut cursor = 0u64;
    for (s, e) in used {
        if s >= cursor + alloc_span {
            return Some(cursor);
        }
        if e > cursor {
            cursor = e.div_ceil(SUBALLOC_ALIGN) * SUBALLOC_ALIGN;
        }
    }
    if cursor + alloc_span <= slab_size {
        Some(cursor)
    } else {
        None
    }
}

unsafe fn alloc_vmm_device_bytes_locked(
    led: &mut CudaRuntimeLedger,
    byte_size: usize,
) -> Result<u64, i32> {
    let Some((canonical_ctx, dev)) = ensure_thread_current_real_ctx(led) else {
        return Err(CUDA_ERROR_INVALID_CONTEXT);
    };
    led.ensure_session_lineage();
    if led.vmm_granularity == 0 {
        led.vmm_granularity = query_vmm_granularity_for_device(dev)?;
    }
    let gran = led.vmm_granularity;
    let req_size = byte_size as u64;

    if req_size < gran {
        let alloc_span = req_size.div_ceil(SUBALLOC_ALIGN) * SUBALLOC_ALIGN;
        if alloc_span <= gran {
            let mut chosen: Option<(u32, u64, u64)> = None;
            let slab_candidates: Vec<(u32, u64, u64)> = led
                .extents
                .iter()
                .filter(|e| e.canonical_ctx == canonical_ctx && e.is_slab && !e.immutable_sealed)
                .map(|e| (e.extent_id, e.dptr, e.size))
                .collect();
            for (eid, edptr, esize) in slab_candidates {
                if let Some(off) =
                    find_slab_free_offset(esize, alloc_span, &led.suballocations, eid)
                {
                    chosen = Some((eid, edptr, off));
                    break;
                }
            }
            if chosen.is_none() {
                let eid =
                    vmm_reserve_and_map_at_cursor(led, canonical_ctx, dev, gran, gran, true)?;
                let edptr = led
                    .extents
                    .iter()
                    .find(|e| e.extent_id == eid)
                    .map(|e| e.dptr)
                    .unwrap_or(0);
                chosen = Some((eid, edptr, 0));
            }
            let (eid, edptr, off) = chosen.unwrap();
            let user_dptr = edptr + off;
            let memset_ptr = ORIG_CU_MEMSET_D8_V2.load(Ordering::Acquire);
            if !memset_ptr.is_null() {
                let orig_memset: CuMemsetD8V2Fn = std::mem::transmute(memset_ptr);
                let _ = orig_memset(user_dptr, 0, alloc_span as usize);
                let sync_ptr = ORIG_CU_CTX_SYNCHRONIZE.load(Ordering::Acquire);
                if !sync_ptr.is_null() {
                    let orig_sync: CuCtxSynchronizeFn = std::mem::transmute(sync_ptr);
                    let _ = orig_sync();
                }
            }
            led.suballocations.push(TrackedSubAlloc {
                user_dptr,
                user_size: req_size,
                alloc_span,
                extent_id: eid,
                offset_in_extent: off,
            });
            return Ok(user_dptr);
        }
    }

    let aligned_size = req_size.div_ceil(gran) * gran;
    let eid =
        vmm_reserve_and_map_at_cursor(led, canonical_ctx, dev, aligned_size, gran, false)?;
    let edptr = led
        .extents
        .iter()
        .find(|e| e.extent_id == eid)
        .map(|e| e.dptr)
        .unwrap_or(0);
    led.suballocations.push(TrackedSubAlloc {
        user_dptr: edptr,
        user_size: req_size,
        alloc_span: aligned_size,
        extent_id: eid,
        offset_in_extent: 0,
    });
    Ok(edptr)
}

unsafe extern "system" fn hook_cu_mem_alloc_v2(dptr: *mut u64, byte_size: usize) -> i32 {
    let orig: CuMemAllocV2Fn =
        std::mem::transmute(ORIG_CU_MEM_ALLOC_V2.load(Ordering::Acquire));
    if is_in_reentrancy() {
        return orig(dptr, byte_size);
    }
    if dptr.is_null() || byte_size == 0 {
        return CUDA_ERROR_INVALID_VALUE;
    }
    let _op = GpuInflightGuard::enter_quiesce_aware();
    let _g = ReentrancyGuard::force_enter();
    let Ok(mut led) = CUDA_LEDGER.lock() else {
        return orig(dptr, byte_size);
    };
    match alloc_vmm_device_bytes_locked(&mut led, byte_size) {
        Ok(addr) => {
            *dptr = addr;
            CUDA_SUCCESS
        }
        Err(rc) => rc,
    }
}

unsafe extern "system" fn hook_cu_mem_alloc_pitch_v2(
    dptr: *mut u64,
    p_pitch: *mut usize,
    width_in_bytes: usize,
    height: usize,
    element_size_bytes: c_uint,
) -> i32 {
    let p = ORIG_CU_MEM_ALLOC_PITCH_V2.load(Ordering::Acquire);
    if is_in_reentrancy() && !p.is_null() {
        let orig: CuMemAllocPitchV2Fn = std::mem::transmute(p);
        return orig(dptr, p_pitch, width_in_bytes, height, element_size_bytes);
    }
    if dptr.is_null()
        || p_pitch.is_null()
        || width_in_bytes == 0
        || height == 0
        || !matches!(element_size_bytes, 4 | 8 | 16)
    {
        return CUDA_ERROR_INVALID_VALUE;
    }
    let pitch = width_in_bytes.div_ceil(PITCH_ALIGN) * PITCH_ALIGN;
    let Some(total_bytes) = pitch.checked_mul(height) else {
        return CUDA_ERROR_OUT_OF_MEMORY;
    };
    let _op = GpuInflightGuard::enter_quiesce_aware();
    let _g = ReentrancyGuard::force_enter();
    let Ok(mut led) = CUDA_LEDGER.lock() else {
        return CUDA_ERROR_NOT_INITIALIZED;
    };
    match alloc_vmm_device_bytes_locked(&mut led, total_bytes) {
        Ok(addr) => {
            *dptr = addr;
            *p_pitch = pitch;
            CUDA_SUCCESS
        }
        Err(rc) => rc,
    }
}

unsafe extern "system" fn hook_cu_mem_free_v2(dptr: u64) -> i32 {
    let orig: CuMemFreeV2Fn = std::mem::transmute(ORIG_CU_MEM_FREE_V2.load(Ordering::Acquire));
    if is_in_reentrancy() {
        return orig(dptr);
    }
    if dptr == 0 {
        return CUDA_SUCCESS;
    }
    let _op = GpuInflightGuard::enter_quiesce_aware();
    wait_for_sealed_export_pin_clear();
    let _g = ReentrancyGuard::force_enter();
    let Ok(mut led) = CUDA_LEDGER.lock() else {
        return orig(dptr);
    };
    let _ = ensure_thread_current_real_ctx(&mut led);
    if let Some(spos) = led.suballocations.iter().position(|s| s.user_dptr == dptr) {
        let extent_id = led.suballocations[spos].extent_id;
        let still_referenced = led
            .suballocations
            .iter()
            .enumerate()
            .any(|(idx, s)| idx != spos && s.extent_id == extent_id);
        if !still_referenced {
            if let Some(epos) = led.extents.iter().position(|e| e.extent_id == extent_id) {
                let unmap_ptr = ORIG_CU_MEM_UNMAP.load(Ordering::Acquire);
                let rel_ptr = ORIG_CU_MEM_RELEASE.load(Ordering::Acquire);
                let free_ptr = ORIG_CU_MEM_ADDRESS_FREE.load(Ordering::Acquire);
                if unmap_ptr.is_null() || rel_ptr.is_null() || free_ptr.is_null() {
                    return CUDA_ERROR_NOT_INITIALIZED;
                }
                let orig_unmap: CuMemUnmapFn = std::mem::transmute(unmap_ptr);
                let orig_rel: CuMemReleaseFn = std::mem::transmute(rel_ptr);
                let orig_free: CuMemAddressFreeFn = std::mem::transmute(free_ptr);
                let sync_ptr = ORIG_CU_CTX_SYNCHRONIZE.load(Ordering::Acquire);
                if !sync_ptr.is_null() {
                    let orig_sync: CuCtxSynchronizeFn = std::mem::transmute(sync_ptr);
                    let _ = orig_sync();
                }
                let edptr = led.extents[epos].dptr;
                let esize = led.extents[epos].size;
                let ephys = led.extents[epos].phys_handle;
                let urc = orig_unmap(edptr, esize as usize);
                if urc != CUDA_SUCCESS {
                    return urc;
                }
                if ephys != 0 {
                    let rrc = orig_rel(ephys);
                    if rrc != CUDA_SUCCESS {
                        return rrc;
                    }
                }
                let frc = orig_free(edptr, esize as usize);
                if frc != CUDA_SUCCESS {
                    return frc;
                }
                led.suballocations.remove(spos);
                led.extents.remove(epos);
                led.insert_free_vmm_range(edptr, esize);
                return CUDA_SUCCESS;
            }
        }
        led.suballocations.remove(spos);
        return CUDA_SUCCESS;
    }
    orig(dptr)
}

unsafe extern "system" fn hook_cu_mem_get_address_range_v2(
    pbase: *mut u64,
    psize: *mut usize,
    dptr: u64,
) -> i32 {
    let orig: CuMemGetAddressRangeV2Fn =
        std::mem::transmute(ORIG_CU_MEM_GET_ADDR_RANGE_V2.load(Ordering::Acquire));
    if is_in_reentrancy() {
        return orig(pbase, psize, dptr);
    }
    let _g = ReentrancyGuard::force_enter();
    if let Ok(led) = CUDA_LEDGER.lock() {
        if let Some(sub) = led
            .suballocations
            .iter()
            .find(|s| dptr >= s.user_dptr && dptr < s.user_dptr + s.user_size.max(1))
        {
            if !pbase.is_null() {
                *pbase = sub.user_dptr;
            }
            if !psize.is_null() {
                *psize = sub.user_size as usize;
            }
            return CUDA_SUCCESS;
        }
    }
    orig(pbase, psize, dptr)
}

fn translate_stream_locked(
    led: &CudaRuntimeLedger,
    hstream: *mut c_void,
    ptsz_default: bool,
) -> Result<*mut c_void, i32> {
    let raw = hstream as u64;
    if raw == 0 && ptsz_default {
        return Ok(CU_STREAM_PER_THREAD_RAW as *mut c_void);
    }
    if raw <= 2 {
        return Ok(hstream);
    }
    if let Some(ts) = led
        .streams
        .iter()
        .find(|s| s.canonical_stream == raw || s.real_stream == (hstream as usize))
    {
        return Ok(ts.real_stream as *mut c_void);
    }
    if (raw & CANON_MASK) == CANON_STREAM_PREFIX {
        return Err(CUDA_ERROR_INVALID_HANDLE);
    }
    Ok(hstream)
}

fn translate_event_locked(led: &CudaRuntimeLedger, hevent: *mut c_void) -> Result<(*mut c_void, u64), i32> {
    let raw = hevent as u64;
    if let Some(te) = led
        .events
        .iter()
        .find(|e| e.canonical_event == raw || e.real_event == (hevent as usize))
    {
        return Ok((te.real_event as *mut c_void, te.canonical_event));
    }
    if (raw & CANON_MASK) == CANON_EVENT_PREFIX {
        return Err(CUDA_ERROR_INVALID_HANDLE);
    }
    Ok((hevent, 0))
}

fn translate_func_locked(led: &CudaRuntimeLedger, f: *mut c_void) -> Result<*mut c_void, i32> {
    let raw_fn = f as u64;
    for m in &led.modules {
        if let Some(&(_, rfn, _)) = m
            .functions
            .iter()
            .find(|&&(cfn, rfn, _)| cfn == raw_fn || rfn == (f as usize))
        {
            return Ok(rfn as *mut c_void);
        }
    }
    if (raw_fn & CANON_MASK) == CANON_FN_PREFIX {
        return Err(CUDA_ERROR_INVALID_HANDLE);
    }
    Ok(f)
}

unsafe fn memcpy_htod_async_impl(
    dst_device: u64,
    src_host: *const c_void,
    byte_count: usize,
    hstream: *mut c_void,
    ptsz: bool,
) -> i32 {
    let orig: CuMemcpyHtoDAsyncV2Fn =
        std::mem::transmute(ORIG_CU_MEMCPY_HTOD_ASYNC_V2.load(Ordering::Acquire));
    if is_in_reentrancy() {
        return orig(dst_device, src_host, byte_count, hstream);
    }
    let _op = GpuInflightGuard::enter_quiesce_aware();
    let _g = ReentrancyGuard::force_enter();
    let real_stream = if let Ok(mut led) = CUDA_LEDGER.lock() {
        let _ = ensure_thread_current_real_ctx(&mut led);
        if overlaps_sealed_extent(&led, dst_device, byte_count) {
            return CUDA_ERROR_INVALID_VALUE;
        }
        match translate_stream_locked(&led, hstream, ptsz) {
            Ok(s) => s,
            Err(rc) => return rc,
        }
    } else {
        hstream
    };
    orig(dst_device, src_host, byte_count, real_stream)
}

unsafe extern "system" fn hook_cu_memcpy_htod_async_v2(
    dst_device: u64,
    src_host: *const c_void,
    byte_count: usize,
    hstream: *mut c_void,
) -> i32 {
    memcpy_htod_async_impl(dst_device, src_host, byte_count, hstream, false)
}

unsafe extern "system" fn hook_cu_memcpy_htod_async_v2_ptsz(
    dst_device: u64,
    src_host: *const c_void,
    byte_count: usize,
    hstream: *mut c_void,
) -> i32 {
    memcpy_htod_async_impl(dst_device, src_host, byte_count, hstream, true)
}

unsafe fn memcpy_dtoh_async_impl(
    dst_host: *mut c_void,
    src_device: u64,
    byte_count: usize,
    hstream: *mut c_void,
    ptsz: bool,
) -> i32 {
    let orig: CuMemcpyDtoHAsyncV2Fn =
        std::mem::transmute(ORIG_CU_MEMCPY_DTOH_ASYNC_V2.load(Ordering::Acquire));
    if is_in_reentrancy() {
        return orig(dst_host, src_device, byte_count, hstream);
    }
    let _op = GpuInflightGuard::enter_quiesce_aware();
    let _g = ReentrancyGuard::force_enter();
    let real_stream = if let Ok(mut led) = CUDA_LEDGER.lock() {
        let _ = ensure_thread_current_real_ctx(&mut led);
        match translate_stream_locked(&led, hstream, ptsz) {
            Ok(s) => s,
            Err(rc) => return rc,
        }
    } else {
        hstream
    };
    orig(dst_host, src_device, byte_count, real_stream)
}

unsafe extern "system" fn hook_cu_memcpy_dtoh_async_v2(
    dst_host: *mut c_void,
    src_device: u64,
    byte_count: usize,
    hstream: *mut c_void,
) -> i32 {
    memcpy_dtoh_async_impl(dst_host, src_device, byte_count, hstream, false)
}

unsafe extern "system" fn hook_cu_memcpy_dtoh_async_v2_ptsz(
    dst_host: *mut c_void,
    src_device: u64,
    byte_count: usize,
    hstream: *mut c_void,
) -> i32 {
    memcpy_dtoh_async_impl(dst_host, src_device, byte_count, hstream, true)
}

unsafe fn memcpy_dtod_async_impl(
    orig_slot: &AtomicPtr<c_void>,
    dst_device: u64,
    src_device: u64,
    byte_count: usize,
    hstream: *mut c_void,
    ptsz: bool,
) -> i32 {
    let orig: CuMemcpyDtoDAsyncV2Fn = std::mem::transmute(orig_slot.load(Ordering::Acquire));
    if is_in_reentrancy() {
        return orig(dst_device, src_device, byte_count, hstream);
    }
    let _op = GpuInflightGuard::enter_quiesce_aware();
    let _g = ReentrancyGuard::force_enter();
    let real_stream = if let Ok(mut led) = CUDA_LEDGER.lock() {
        let _ = ensure_thread_current_real_ctx(&mut led);
        if overlaps_sealed_extent(&led, dst_device, byte_count) {
            return CUDA_ERROR_INVALID_VALUE;
        }
        match translate_stream_locked(&led, hstream, ptsz) {
            Ok(s) => s,
            Err(rc) => return rc,
        }
    } else {
        hstream
    };
    orig(dst_device, src_device, byte_count, real_stream)
}

unsafe extern "system" fn hook_cu_memcpy_dtod_async_v2(
    dst_device: u64,
    src_device: u64,
    byte_count: usize,
    hstream: *mut c_void,
) -> i32 {
    memcpy_dtod_async_impl(
        &ORIG_CU_MEMCPY_DTOD_ASYNC_V2,
        dst_device,
        src_device,
        byte_count,
        hstream,
        false,
    )
}

unsafe extern "system" fn hook_cu_memcpy_dtod_async_v2_ptsz(
    dst_device: u64,
    src_device: u64,
    byte_count: usize,
    hstream: *mut c_void,
) -> i32 {
    memcpy_dtod_async_impl(
        &ORIG_CU_MEMCPY_DTOD_ASYNC_V2,
        dst_device,
        src_device,
        byte_count,
        hstream,
        true,
    )
}

unsafe extern "system" fn hook_cu_memcpy_async(
    dst: u64,
    src: u64,
    byte_count: usize,
    hstream: *mut c_void,
) -> i32 {
    memcpy_dtod_async_impl(&ORIG_CU_MEMCPY_ASYNC, dst, src, byte_count, hstream, false)
}

unsafe extern "system" fn hook_cu_memcpy_async_ptsz(
    dst: u64,
    src: u64,
    byte_count: usize,
    hstream: *mut c_void,
) -> i32 {
    memcpy_dtod_async_impl(&ORIG_CU_MEMCPY_ASYNC, dst, src, byte_count, hstream, true)
}

unsafe fn memset_d8_async_impl(
    dst_device: u64,
    uc: u8,
    n: usize,
    hstream: *mut c_void,
    ptsz: bool,
) -> i32 {
    let orig: CuMemsetD8AsyncFn =
        std::mem::transmute(ORIG_CU_MEMSET_D8_ASYNC.load(Ordering::Acquire));
    if is_in_reentrancy() {
        return orig(dst_device, uc, n, hstream);
    }
    let _op = GpuInflightGuard::enter_quiesce_aware();
    let _g = ReentrancyGuard::force_enter();
    let real_stream = if let Ok(mut led) = CUDA_LEDGER.lock() {
        let _ = ensure_thread_current_real_ctx(&mut led);
        if overlaps_sealed_extent(&led, dst_device, n) {
            return CUDA_ERROR_INVALID_VALUE;
        }
        match translate_stream_locked(&led, hstream, ptsz) {
            Ok(s) => s,
            Err(rc) => return rc,
        }
    } else {
        hstream
    };
    orig(dst_device, uc, n, real_stream)
}

unsafe extern "system" fn hook_cu_memset_d8_async(
    dst_device: u64,
    uc: u8,
    n: usize,
    hstream: *mut c_void,
) -> i32 {
    memset_d8_async_impl(dst_device, uc, n, hstream, false)
}

unsafe extern "system" fn hook_cu_memset_d8_async_ptsz(
    dst_device: u64,
    uc: u8,
    n: usize,
    hstream: *mut c_void,
) -> i32 {
    memset_d8_async_impl(dst_device, uc, n, hstream, true)
}

unsafe fn memset_d32_async_impl(
    dst_device: u64,
    ui: u32,
    n: usize,
    hstream: *mut c_void,
    ptsz: bool,
) -> i32 {
    let orig: CuMemsetD32AsyncFn =
        std::mem::transmute(ORIG_CU_MEMSET_D32_ASYNC.load(Ordering::Acquire));
    if is_in_reentrancy() {
        return orig(dst_device, ui, n, hstream);
    }
    let _op = GpuInflightGuard::enter_quiesce_aware();
    let _g = ReentrancyGuard::force_enter();
    let real_stream = if let Ok(mut led) = CUDA_LEDGER.lock() {
        let _ = ensure_thread_current_real_ctx(&mut led);
        if overlaps_sealed_extent(&led, dst_device, n.saturating_mul(4)) {
            return CUDA_ERROR_INVALID_VALUE;
        }
        match translate_stream_locked(&led, hstream, ptsz) {
            Ok(s) => s,
            Err(rc) => return rc,
        }
    } else {
        hstream
    };
    orig(dst_device, ui, n, real_stream)
}

unsafe extern "system" fn hook_cu_memset_d32_async(
    dst_device: u64,
    ui: u32,
    n: usize,
    hstream: *mut c_void,
) -> i32 {
    memset_d32_async_impl(dst_device, ui, n, hstream, false)
}

unsafe extern "system" fn hook_cu_memset_d32_async_ptsz(
    dst_device: u64,
    ui: u32,
    n: usize,
    hstream: *mut c_void,
) -> i32 {
    memset_d32_async_impl(dst_device, ui, n, hstream, true)
}

unsafe fn readable_bytes_from(ptr: *const u8, max_cap: usize) -> usize {
    let start = ptr as usize;
    if start < 0x10000 {
        return 0;
    }
    let mut cur = start;
    let limit = start.saturating_add(max_cap);
    while cur < limit {
        let mut mbi: MEMORY_BASIC_INFORMATION = std::mem::zeroed();
        if VirtualQuery(
            Some(cur as *const c_void),
            &mut mbi,
            std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
        ) == 0
        {
            break;
        }
        if mbi.State != MEM_COMMIT || (mbi.Protect.0 & (PAGE_GUARD.0 | PAGE_NOACCESS.0)) != 0 {
            break;
        }
        let rend = (mbi.BaseAddress as usize).saturating_add(mbi.RegionSize);
        if rend <= cur {
            break;
        }
        cur = rend.min(limit);
    }
    cur.saturating_sub(start)
}

unsafe fn extract_cuda_module_image_bytes(image: *const c_void) -> Option<Vec<u8>> {
    if image.is_null() {
        return None;
    }
    let ptr = image as *const u8;
    let avail = readable_bytes_from(ptr, 256 * 1024 * 1024);
    if avail < 4 {
        return None;
    }
    let magic = u32::from_le_bytes([*ptr, *ptr.add(1), *ptr.add(2), *ptr.add(3)]);

    if magic == 0x4662_43B1 && avail >= 16 {
        let inner_ptr = *((ptr.add(8)) as *const *const c_void);
        if !inner_ptr.is_null() && inner_ptr != image {
            return extract_cuda_module_image_bytes(inner_ptr);
        }
    }

    if magic == 0xBA55_ED50 && avail >= 16 {
        let hdr_sz = u16::from_le_bytes([*ptr.add(6), *ptr.add(7)]) as usize;
        let fat_sz = u64::from_le_bytes([
            *ptr.add(8),
            *ptr.add(9),
            *ptr.add(10),
            *ptr.add(11),
            *ptr.add(12),
            *ptr.add(13),
            *ptr.add(14),
            *ptr.add(15),
        ]) as usize;
        let total = hdr_sz.checked_add(fat_sz)?;
        if total >= 16 && total <= avail {
            return Some(std::slice::from_raw_parts(ptr, total).to_vec());
        }
    }

    if *ptr == 0x7F
        && *ptr.add(1) == b'E'
        && *ptr.add(2) == b'L'
        && *ptr.add(3) == b'F'
        && avail >= 64
        && *ptr.add(4) == 2
    {
        let phoff =
            u64::from_le_bytes(std::slice::from_raw_parts(ptr.add(32), 8).try_into().ok()?)
                as usize;
        let shoff =
            u64::from_le_bytes(std::slice::from_raw_parts(ptr.add(40), 8).try_into().ok()?)
                as usize;
        let phent = u16::from_le_bytes([*ptr.add(54), *ptr.add(55)]) as usize;
        let phnum = u16::from_le_bytes([*ptr.add(56), *ptr.add(57)]) as usize;
        let shent = u16::from_le_bytes([*ptr.add(58), *ptr.add(59)]) as usize;
        let shnum = u16::from_le_bytes([*ptr.add(60), *ptr.add(61)]) as usize;
        let mut max_end = 64usize;
        if phnum > 0 && phent >= 56 {
            let ph_table_end = phoff.checked_add(phent.checked_mul(phnum)?)?;
            if ph_table_end <= avail {
                max_end = max_end.max(ph_table_end);
                for i in 0..phnum {
                    let base = phoff + i * phent;
                    let p_off = u64::from_le_bytes(
                        std::slice::from_raw_parts(ptr.add(base + 8), 8).try_into().ok()?,
                    ) as usize;
                    let p_filesz = u64::from_le_bytes(
                        std::slice::from_raw_parts(ptr.add(base + 32), 8).try_into().ok()?,
                    ) as usize;
                    max_end = max_end.max(p_off.saturating_add(p_filesz));
                }
            }
        }
        if shnum > 0 && shent >= 64 {
            let sh_table_end = shoff.checked_add(shent.checked_mul(shnum)?)?;
            if sh_table_end <= avail {
                max_end = max_end.max(sh_table_end);
                for i in 0..shnum {
                    let base = shoff + i * shent;
                    let sh_type = u32::from_le_bytes(
                        std::slice::from_raw_parts(ptr.add(base + 4), 4).try_into().ok()?,
                    );
                    if sh_type != 8 {
                        let sh_off = u64::from_le_bytes(
                            std::slice::from_raw_parts(ptr.add(base + 24), 8).try_into().ok()?,
                        ) as usize;
                        let sh_sz = u64::from_le_bytes(
                            std::slice::from_raw_parts(ptr.add(base + 32), 8).try_into().ok()?,
                        ) as usize;
                        max_end = max_end.max(sh_off.saturating_add(sh_sz));
                    }
                }
            }
        }
        if max_end <= avail {
            return Some(std::slice::from_raw_parts(ptr, max_end).to_vec());
        }
    }

    let ptx_scan_cap = avail.min(16 * 1024 * 1024);
    let mut nul_pos = None;
    for off in 0..ptx_scan_cap {
        let b = *ptr.add(off);
        if b == 0 {
            nul_pos = Some(off);
            break;
        }
    }
    if let Some(np) = nul_pos {
        if np > 0 {
            let slice = std::slice::from_raw_parts(ptr, np + 1);
            if std::str::from_utf8(&slice[..np])
                .map(|s| s.contains(".version") || s.contains(".target"))
                .unwrap_or(false)
            {
                return Some(slice.to_vec());
            }
        }
    }
    None
}

fn discover_module_global_names(image_bytes: &[u8]) -> Vec<String> {
    let mut names = Vec::new();
    let trimmed = if image_bytes.ends_with(&[0]) {
        &image_bytes[..image_bytes.len() - 1]
    } else {
        image_bytes
    };
    if let Ok(ptx_str) = std::str::from_utf8(trimmed) {
        for raw_line in ptx_str.lines() {
            let line = raw_line.trim();
            if !line.contains(".global") || line.starts_with('.') && !line.contains(' ') {
                if !line.contains(".global") {
                    continue;
                }
            }
            let stmt_end = line.find(['=', ';', '[']).unwrap_or(line.len());
            let head = line[..stmt_end].trim();
            if let Some(last_tok) = head.split_whitespace().last() {
                let clean = last_tok.trim_matches(|c: char| !c.is_alphanumeric() && c != '_' && c != '$');
                if !clean.is_empty()
                    && !clean.starts_with('.')
                    && !names.iter().any(|x| x == clean)
                {
                    names.push(clean.to_string());
                }
            }
        }
        return names;
    }

    if image_bytes.len() >= 64 && image_bytes.starts_with(b"\x7fELF") && image_bytes[4] == 2 {
        let shoff = u64::from_le_bytes(image_bytes[40..48].try_into().unwrap_or([0; 8])) as usize;
        let shent = u16::from_le_bytes([image_bytes[58], image_bytes[59]]) as usize;
        let shnum = u16::from_le_bytes([image_bytes[60], image_bytes[61]]) as usize;
        if shnum > 0 && shent >= 64 && shoff.saturating_add(shent.saturating_mul(shnum)) <= image_bytes.len() {
            for i in 0..shnum {
                let sb = shoff + i * shent;
                let sh_type = u32::from_le_bytes(image_bytes[sb + 4..sb + 8].try_into().unwrap_or([0; 4]));
                if sh_type != 2 {
                    continue;
                }
                let str_idx = u32::from_le_bytes(image_bytes[sb + 40..sb + 44].try_into().unwrap_or([0; 4])) as usize;
                if str_idx >= shnum {
                    continue;
                }
                let sym_off = u64::from_le_bytes(image_bytes[sb + 24..sb + 32].try_into().unwrap_or([0; 8])) as usize;
                let sym_sz = u64::from_le_bytes(image_bytes[sb + 32..sb + 40].try_into().unwrap_or([0; 8])) as usize;
                let str_sb = shoff + str_idx * shent;
                let str_off = u64::from_le_bytes(image_bytes[str_sb + 24..str_sb + 32].try_into().unwrap_or([0; 8])) as usize;
                let str_sz = u64::from_le_bytes(image_bytes[str_sb + 32..str_sb + 40].try_into().unwrap_or([0; 8])) as usize;
                if sym_off.saturating_add(sym_sz) > image_bytes.len()
                    || str_off.saturating_add(str_sz) > image_bytes.len()
                {
                    continue;
                }
                let strtab = &image_bytes[str_off..str_off + str_sz];
                let mut cur = sym_off;
                while cur + 24 <= sym_off + sym_sz {
                    let st_name = u32::from_le_bytes(image_bytes[cur..cur + 4].try_into().unwrap_or([0; 4])) as usize;
                    let st_info = image_bytes[cur + 4];
                    let st_shndx = u16::from_le_bytes([image_bytes[cur + 6], image_bytes[cur + 7]]);
                    let st_size = u64::from_le_bytes(image_bytes[cur + 16..cur + 24].try_into().unwrap_or([0; 8]));
                    if (st_info & 0x0F) == 1 && st_shndx != 0 && st_size > 0 && st_name < strtab.len() {
                        let tail = &strtab[st_name..];
                        let nul = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
                        if let Ok(sym) = std::str::from_utf8(&tail[..nul]) {
                            if !sym.is_empty() && !names.iter().any(|x| x == sym) {
                                names.push(sym.to_string());
                            }
                        }
                    }
                    cur += 24;
                }
            }
        }
    }
    names
}

unsafe fn register_loaded_module(
    led: &mut CudaRuntimeLedger,
    canonical_ctx: u64,
    real_mod: *mut c_void,
    image_bytes: Option<Vec<u8>>,
) -> *mut c_void {
    let Some(bytes) = image_bytes else {
        if led.unsupported_reason.is_none() {
            led.unsupported_reason = Some(
                "unable to extract in-memory CUDA module binary image for deterministic replay"
                    .into(),
            );
        }
        return real_mod;
    };
    let mut globals = Vec::new();
    let glob_ptr = ORIG_CU_MODULE_GET_GLOBAL_V2.load(Ordering::Acquire);
    if !glob_ptr.is_null() {
        let orig_glob: CuModuleGetGlobalV2Fn = std::mem::transmute(glob_ptr);
        for cand_sym in discover_module_global_names(&bytes) {
            if let Ok(cs) = CString::new(cand_sym.as_str()) {
                let mut gptr = 0u64;
                let mut gsz = 0usize;
                if orig_glob(&mut gptr, &mut gsz, real_mod, cs.as_ptr()) == CUDA_SUCCESS
                    && gptr != 0
                    && gsz > 0
                {
                    globals.push((cand_sym, gsz as u64));
                }
            }
        }
    }

    let canon_mod = CANON_MOD_PREFIX | led.next_mod_seq;
    led.next_mod_seq += 1;
    led.modules.push(TrackedModule {
        canonical_mod: canon_mod,
        canonical_ctx,
        real_mod: real_mod as usize,
        image_bytes: bytes,
        functions: Vec::new(),
        globals,
    });
    canon_mod as usize as *mut c_void
}

unsafe extern "system" fn hook_cu_module_load_data(
    module: *mut *mut c_void,
    image: *const c_void,
) -> i32 {
    let orig: CuModuleLoadDataFn =
        std::mem::transmute(ORIG_CU_MODULE_LOAD_DATA.load(Ordering::Acquire));
    if is_in_reentrancy() {
        return orig(module, image);
    }
    if module.is_null() || image.is_null() {
        return CUDA_ERROR_INVALID_VALUE;
    }
    let _op = GpuInflightGuard::enter_quiesce_aware();
    let _g = ReentrancyGuard::force_enter();
    let mut led = match CUDA_LEDGER.lock() {
        Ok(g) => g,
        Err(_) => return orig(module, image),
    };
    let Some((canonical_ctx, _)) = ensure_thread_current_real_ctx(&mut led) else {
        return CUDA_ERROR_INVALID_CONTEXT;
    };
    let mut real_mod: *mut c_void = null_mut();
    let rc = orig(&mut real_mod, image);
    if rc != CUDA_SUCCESS {
        return rc;
    }
    let img_bytes = extract_cuda_module_image_bytes(image);
    *module = register_loaded_module(&mut led, canonical_ctx, real_mod, img_bytes);
    CUDA_SUCCESS
}

unsafe extern "system" fn hook_cu_module_load_data_ex(
    module: *mut *mut c_void,
    image: *const c_void,
    num_options: c_uint,
    options: *mut c_int,
    option_values: *mut *mut c_void,
) -> i32 {
    let orig: CuModuleLoadDataExFn =
        std::mem::transmute(ORIG_CU_MODULE_LOAD_DATA_EX.load(Ordering::Acquire));
    if is_in_reentrancy() {
        return orig(module, image, num_options, options, option_values);
    }
    if module.is_null() || image.is_null() {
        return CUDA_ERROR_INVALID_VALUE;
    }
    let _op = GpuInflightGuard::enter_quiesce_aware();
    let _g = ReentrancyGuard::force_enter();
    let mut led = match CUDA_LEDGER.lock() {
        Ok(g) => g,
        Err(_) => return orig(module, image, num_options, options, option_values),
    };
    let Some((canonical_ctx, _)) = ensure_thread_current_real_ctx(&mut led) else {
        return CUDA_ERROR_INVALID_CONTEXT;
    };
    let mut real_mod: *mut c_void = null_mut();
    let rc = orig(&mut real_mod, image, num_options, options, option_values);
    if rc != CUDA_SUCCESS {
        return rc;
    }
    let img_bytes = extract_cuda_module_image_bytes(image);
    *module = register_loaded_module(&mut led, canonical_ctx, real_mod, img_bytes);
    CUDA_SUCCESS
}

unsafe extern "system" fn hook_cu_module_load_fat_binary(
    module: *mut *mut c_void,
    fat_cubin: *const c_void,
) -> i32 {
    let orig: CuModuleLoadFatBinaryFn =
        std::mem::transmute(ORIG_CU_MODULE_LOAD_FAT_BINARY.load(Ordering::Acquire));
    if is_in_reentrancy() {
        return orig(module, fat_cubin);
    }
    if module.is_null() || fat_cubin.is_null() {
        return CUDA_ERROR_INVALID_VALUE;
    }
    let _op = GpuInflightGuard::enter_quiesce_aware();
    let _g = ReentrancyGuard::force_enter();
    let mut led = match CUDA_LEDGER.lock() {
        Ok(g) => g,
        Err(_) => return orig(module, fat_cubin),
    };
    let Some((canonical_ctx, _)) = ensure_thread_current_real_ctx(&mut led) else {
        return CUDA_ERROR_INVALID_CONTEXT;
    };
    let mut real_mod: *mut c_void = null_mut();
    let rc = orig(&mut real_mod, fat_cubin);
    if rc != CUDA_SUCCESS {
        return rc;
    }
    let img_bytes = extract_cuda_module_image_bytes(fat_cubin);
    *module = register_loaded_module(&mut led, canonical_ctx, real_mod, img_bytes);
    CUDA_SUCCESS
}

unsafe extern "system" fn hook_cu_module_load(
    module: *mut *mut c_void,
    fname: *const c_char,
) -> i32 {
    let orig: CuModuleLoadFn =
        std::mem::transmute(ORIG_CU_MODULE_LOAD.load(Ordering::Acquire));
    if is_in_reentrancy() {
        return orig(module, fname);
    }
    if module.is_null() || fname.is_null() {
        return CUDA_ERROR_INVALID_VALUE;
    }
    let _op = GpuInflightGuard::enter_quiesce_aware();
    let _g = ReentrancyGuard::force_enter();
    let mut led = match CUDA_LEDGER.lock() {
        Ok(g) => g,
        Err(_) => return orig(module, fname),
    };
    let Some((canonical_ctx, _)) = ensure_thread_current_real_ctx(&mut led) else {
        return CUDA_ERROR_INVALID_CONTEXT;
    };
    let mut real_mod: *mut c_void = null_mut();
    let rc = orig(&mut real_mod, fname);
    if rc != CUDA_SUCCESS {
        return rc;
    }
    let file_bytes = CStr::from_ptr(fname)
        .to_str()
        .ok()
        .and_then(|p| std::fs::read(p).ok())
        .map(|mut b| {
            if !b.starts_with(b"\x7fELF")
                && (b.len() < 4
                    || u32::from_le_bytes([b[0], b[1], b[2], b[3]]) != 0xBA55_ED50)
                && !b.ends_with(&[0])
            {
                b.push(0);
            }
            b
        });
    *module = register_loaded_module(&mut led, canonical_ctx, real_mod, file_bytes);
    CUDA_SUCCESS
}

unsafe extern "system" fn hook_cu_module_unload(hmod: *mut c_void) -> i32 {
    let orig: CuModuleUnloadFn =
        std::mem::transmute(ORIG_CU_MODULE_UNLOAD.load(Ordering::Acquire));
    if is_in_reentrancy() {
        return orig(hmod);
    }
    let _op = GpuInflightGuard::enter_quiesce_aware();
    let _g = ReentrancyGuard::force_enter();
    let mut real_mod = hmod;
    let raw = hmod as u64;
    let mut matched_canon = None;
    if let Ok(mut led) = CUDA_LEDGER.lock() {
        let _ = ensure_thread_current_real_ctx(&mut led);
        if let Some(tm) = led
            .modules
            .iter()
            .find(|m| m.canonical_mod == raw || m.real_mod == (hmod as usize))
        {
            real_mod = tm.real_mod as *mut c_void;
            matched_canon = Some(tm.canonical_mod);
        } else if (raw & CANON_MASK) == CANON_MOD_PREFIX {
            return CUDA_ERROR_INVALID_HANDLE;
        }
    }
    let rc = orig(real_mod);
    if rc == CUDA_SUCCESS {
        if let Some(cm) = matched_canon {
            if let Ok(mut led) = CUDA_LEDGER.lock() {
                led.modules.retain(|m| m.canonical_mod != cm);
            }
        }
    }
    rc
}

unsafe extern "system" fn hook_cu_module_get_function(
    hfunc: *mut *mut c_void,
    hmod: *mut c_void,
    name: *const c_char,
) -> i32 {
    let orig: CuModuleGetFunctionFn =
        std::mem::transmute(ORIG_CU_MODULE_GET_FUNCTION.load(Ordering::Acquire));
    if is_in_reentrancy() {
        return orig(hfunc, hmod, name);
    }
    if hfunc.is_null() || name.is_null() {
        return CUDA_ERROR_INVALID_VALUE;
    }
    let _op = GpuInflightGuard::enter_quiesce_aware();
    let _g = ReentrancyGuard::force_enter();
    let Ok(mut led) = CUDA_LEDGER.lock() else {
        return orig(hfunc, hmod, name);
    };
    let _ = ensure_thread_current_real_ctx(&mut led);
    let raw_mod = hmod as u64;
    let Some(mpos) = led
        .modules
        .iter()
        .position(|m| m.canonical_mod == raw_mod || m.real_mod == (hmod as usize))
    else {
        if (raw_mod & CANON_MASK) == CANON_MOD_PREFIX {
            return CUDA_ERROR_INVALID_HANDLE;
        }
        return orig(hfunc, hmod, name);
    };
    let Ok(fn_name) = CStr::from_ptr(name).to_str() else {
        return CUDA_ERROR_INVALID_VALUE;
    };
    let real_mod = led.modules[mpos].real_mod as *mut c_void;
    let mut real_fn: *mut c_void = null_mut();
    let rc = orig(&mut real_fn, real_mod, name);
    if rc != CUDA_SUCCESS {
        return rc;
    }
    if let Some(existing) = led.modules[mpos]
        .functions
        .iter_mut()
        .find(|(_, _, n)| n == fn_name)
    {
        existing.1 = real_fn as usize;
        *hfunc = existing.0 as usize as *mut c_void;
        return CUDA_SUCCESS;
    }
    let canon_fn = CANON_FN_PREFIX | led.next_fn_seq;
    led.next_fn_seq += 1;
    led.modules[mpos]
        .functions
        .push((canon_fn, real_fn as usize, fn_name.to_string()));
    *hfunc = canon_fn as usize as *mut c_void;
    CUDA_SUCCESS
}

unsafe extern "system" fn hook_cu_module_get_global_v2(
    dptr: *mut u64,
    bytes: *mut usize,
    hmod: *mut c_void,
    name: *const c_char,
) -> i32 {
    let orig: CuModuleGetGlobalV2Fn =
        std::mem::transmute(ORIG_CU_MODULE_GET_GLOBAL_V2.load(Ordering::Acquire));
    if is_in_reentrancy() {
        return orig(dptr, bytes, hmod, name);
    }
    if name.is_null() {
        return CUDA_ERROR_INVALID_VALUE;
    }
    let _op = GpuInflightGuard::enter_quiesce_aware();
    let _g = ReentrancyGuard::force_enter();
    let Ok(mut led) = CUDA_LEDGER.lock() else {
        return orig(dptr, bytes, hmod, name);
    };
    let _ = ensure_thread_current_real_ctx(&mut led);
    let raw_mod = hmod as u64;
    let Some(mpos) = led
        .modules
        .iter()
        .position(|m| m.canonical_mod == raw_mod || m.real_mod == (hmod as usize))
    else {
        if (raw_mod & CANON_MASK) == CANON_MOD_PREFIX {
            return CUDA_ERROR_INVALID_HANDLE;
        }
        return orig(dptr, bytes, hmod, name);
    };
    let real_mod = led.modules[mpos].real_mod as *mut c_void;
    let mut local_ptr = 0u64;
    let mut local_sz = 0usize;
    let rc = orig(&mut local_ptr, &mut local_sz, real_mod, name);
    if rc != CUDA_SUCCESS {
        return rc;
    }
    if !dptr.is_null() {
        *dptr = local_ptr;
    }
    if !bytes.is_null() {
        *bytes = local_sz;
    }
    if let Ok(sym_str) = CStr::from_ptr(name).to_str() {
        if local_sz > 0
            && !led.modules[mpos]
                .globals
                .iter()
                .any(|(s, _)| s == sym_str)
        {
            led.modules[mpos]
                .globals
                .push((sym_str.to_string(), local_sz as u64));
        }
    }
    CUDA_SUCCESS
}

unsafe extern "system" fn hook_cu_func_get_attribute(
    pi: *mut c_int,
    attrib: c_int,
    hfunc: *mut c_void,
) -> i32 {
    let orig: CuFuncGetAttributeFn =
        std::mem::transmute(ORIG_CU_FUNC_GET_ATTRIBUTE.load(Ordering::Acquire));
    if is_in_reentrancy() {
        return orig(pi, attrib, hfunc);
    }
    let _op = GpuInflightGuard::enter_quiesce_aware();
    let _g = ReentrancyGuard::force_enter();
    let real_fn = if let Ok(mut led) = CUDA_LEDGER.lock() {
        let _ = ensure_thread_current_real_ctx(&mut led);
        match translate_func_locked(&led, hfunc) {
            Ok(f) => f,
            Err(rc) => return rc,
        }
    } else {
        hfunc
    };
    orig(pi, attrib, real_fn)
}

unsafe extern "system" fn hook_cu_func_set_attribute(
    hfunc: *mut c_void,
    attrib: c_int,
    value: c_int,
) -> i32 {
    let orig: CuFuncSetAttributeFn =
        std::mem::transmute(ORIG_CU_FUNC_SET_ATTRIBUTE.load(Ordering::Acquire));
    if is_in_reentrancy() {
        return orig(hfunc, attrib, value);
    }
    let _op = GpuInflightGuard::enter_quiesce_aware();
    let _g = ReentrancyGuard::force_enter();
    let real_fn = if let Ok(mut led) = CUDA_LEDGER.lock() {
        let _ = ensure_thread_current_real_ctx(&mut led);
        match translate_func_locked(&led, hfunc) {
            Ok(f) => f,
            Err(rc) => return rc,
        }
    } else {
        hfunc
    };
    orig(real_fn, attrib, value)
}

unsafe extern "system" fn hook_cu_func_set_cache_config(
    hfunc: *mut c_void,
    config: c_int,
) -> i32 {
    let orig: CuFuncSetCacheConfigFn =
        std::mem::transmute(ORIG_CU_FUNC_SET_CACHE_CONFIG.load(Ordering::Acquire));
    if is_in_reentrancy() {
        return orig(hfunc, config);
    }
    let _op = GpuInflightGuard::enter_quiesce_aware();
    let _g = ReentrancyGuard::force_enter();
    let real_fn = if let Ok(mut led) = CUDA_LEDGER.lock() {
        let _ = ensure_thread_current_real_ctx(&mut led);
        match translate_func_locked(&led, hfunc) {
            Ok(f) => f,
            Err(rc) => return rc,
        }
    } else {
        hfunc
    };
    orig(real_fn, config)
}

unsafe extern "system" fn hook_cu_occupancy_max_blocks(
    num_blocks: *mut c_int,
    func: *mut c_void,
    block_size: c_int,
    dynamic_smem_size: usize,
) -> i32 {
    let orig: CuOccupancyMaxActiveBlocksFn =
        std::mem::transmute(ORIG_CU_OCCUPANCY_MAX_BLOCKS.load(Ordering::Acquire));
    if is_in_reentrancy() {
        return orig(num_blocks, func, block_size, dynamic_smem_size);
    }
    let _op = GpuInflightGuard::enter_quiesce_aware();
    let _g = ReentrancyGuard::force_enter();
    let real_fn = if let Ok(mut led) = CUDA_LEDGER.lock() {
        let _ = ensure_thread_current_real_ctx(&mut led);
        match translate_func_locked(&led, func) {
            Ok(f) => f,
            Err(rc) => return rc,
        }
    } else {
        func
    };
    orig(num_blocks, real_fn, block_size, dynamic_smem_size)
}

unsafe extern "system" fn hook_cu_occupancy_max_blocks_flags(
    num_blocks: *mut c_int,
    func: *mut c_void,
    block_size: c_int,
    dynamic_smem_size: usize,
    flags: c_uint,
) -> i32 {
    let orig: CuOccupancyMaxActiveBlocksWithFlagsFn =
        std::mem::transmute(ORIG_CU_OCCUPANCY_MAX_BLOCKS_FLAGS.load(Ordering::Acquire));
    if is_in_reentrancy() {
        return orig(num_blocks, func, block_size, dynamic_smem_size, flags);
    }
    let _op = GpuInflightGuard::enter_quiesce_aware();
    let _g = ReentrancyGuard::force_enter();
    let real_fn = if let Ok(mut led) = CUDA_LEDGER.lock() {
        let _ = ensure_thread_current_real_ctx(&mut led);
        match translate_func_locked(&led, func) {
            Ok(f) => f,
            Err(rc) => return rc,
        }
    } else {
        func
    };
    orig(num_blocks, real_fn, block_size, dynamic_smem_size, flags)
}

unsafe extern "system" fn hook_cu_stream_create(
    phstream: *mut *mut c_void,
    flags: c_uint,
) -> i32 {
    let orig: CuStreamCreateFn =
        std::mem::transmute(ORIG_CU_STREAM_CREATE.load(Ordering::Acquire));
    if is_in_reentrancy() {
        return orig(phstream, flags);
    }
    if phstream.is_null() {
        return CUDA_ERROR_INVALID_VALUE;
    }
    let _op = GpuInflightGuard::enter_quiesce_aware();
    let _g = ReentrancyGuard::force_enter();
    let Ok(mut led) = CUDA_LEDGER.lock() else {
        return orig(phstream, flags);
    };
    let Some((canonical_ctx, _)) = ensure_thread_current_real_ctx(&mut led) else {
        return CUDA_ERROR_INVALID_CONTEXT;
    };
    let mut real_st: *mut c_void = null_mut();
    let rc = orig(&mut real_st, flags);
    if rc != CUDA_SUCCESS {
        return rc;
    }
    let canon_st = CANON_STREAM_PREFIX | led.next_stream_seq;
    led.next_stream_seq += 1;
    led.streams.push(TrackedStream {
        canonical_stream: canon_st,
        canonical_ctx,
        real_stream: real_st as usize,
        flags,
        priority: 0,
    });
    *phstream = canon_st as usize as *mut c_void;
    CUDA_SUCCESS
}

unsafe extern "system" fn hook_cu_stream_create_with_priority(
    phstream: *mut *mut c_void,
    flags: c_uint,
    priority: c_int,
) -> i32 {
    let orig: CuStreamCreateWithPriorityFn =
        std::mem::transmute(ORIG_CU_STREAM_CREATE_WITH_PRIO.load(Ordering::Acquire));
    if is_in_reentrancy() {
        return orig(phstream, flags, priority);
    }
    if phstream.is_null() {
        return CUDA_ERROR_INVALID_VALUE;
    }
    let _op = GpuInflightGuard::enter_quiesce_aware();
    let _g = ReentrancyGuard::force_enter();
    let Ok(mut led) = CUDA_LEDGER.lock() else {
        return orig(phstream, flags, priority);
    };
    let Some((canonical_ctx, _)) = ensure_thread_current_real_ctx(&mut led) else {
        return CUDA_ERROR_INVALID_CONTEXT;
    };
    let mut real_st: *mut c_void = null_mut();
    let rc = orig(&mut real_st, flags, priority);
    if rc != CUDA_SUCCESS {
        return rc;
    }
    let canon_st = CANON_STREAM_PREFIX | led.next_stream_seq;
    led.next_stream_seq += 1;
    led.streams.push(TrackedStream {
        canonical_stream: canon_st,
        canonical_ctx,
        real_stream: real_st as usize,
        flags,
        priority,
    });
    *phstream = canon_st as usize as *mut c_void;
    CUDA_SUCCESS
}

unsafe extern "system" fn hook_cu_stream_destroy_v2(hstream: *mut c_void) -> i32 {
    let orig: CuStreamDestroyV2Fn =
        std::mem::transmute(ORIG_CU_STREAM_DESTROY_V2.load(Ordering::Acquire));
    if is_in_reentrancy() {
        return orig(hstream);
    }
    let _op = GpuInflightGuard::enter_quiesce_aware();
    let _g = ReentrancyGuard::force_enter();
    let mut real_st = hstream;
    let raw = hstream as u64;
    let mut matched_canon = None;
    if let Ok(mut led) = CUDA_LEDGER.lock() {
        let _ = ensure_thread_current_real_ctx(&mut led);
        if let Some(ts) = led
            .streams
            .iter()
            .find(|s| s.canonical_stream == raw || s.real_stream == (hstream as usize))
        {
            real_st = ts.real_stream as *mut c_void;
            matched_canon = Some(ts.canonical_stream);
        } else if (raw & CANON_MASK) == CANON_STREAM_PREFIX {
            return CUDA_ERROR_INVALID_HANDLE;
        }
    }
    let rc = orig(real_st);
    if rc == CUDA_SUCCESS {
        if let Some(cs) = matched_canon {
            if let Ok(mut led) = CUDA_LEDGER.lock() {
                led.streams.retain(|s| s.canonical_stream != cs);
            }
        }
    }
    rc
}

unsafe fn stream_sync_impl(hstream: *mut c_void, ptsz: bool) -> i32 {
    let orig: CuStreamSynchronizeFn =
        std::mem::transmute(ORIG_CU_STREAM_SYNCHRONIZE.load(Ordering::Acquire));
    if is_in_reentrancy() {
        return orig(hstream);
    }
    let _op = GpuInflightGuard::enter_quiesce_aware();
    let _g = ReentrancyGuard::force_enter();
    let real_st = if let Ok(mut led) = CUDA_LEDGER.lock() {
        let _ = ensure_thread_current_real_ctx(&mut led);
        match translate_stream_locked(&led, hstream, ptsz) {
            Ok(s) => s,
            Err(rc) => return rc,
        }
    } else {
        hstream
    };
    orig(real_st)
}

unsafe extern "system" fn hook_cu_stream_synchronize(hstream: *mut c_void) -> i32 {
    stream_sync_impl(hstream, false)
}

unsafe extern "system" fn hook_cu_stream_synchronize_ptsz(hstream: *mut c_void) -> i32 {
    stream_sync_impl(hstream, true)
}

unsafe fn stream_query_impl(hstream: *mut c_void, ptsz: bool) -> i32 {
    let orig: CuStreamQueryFn =
        std::mem::transmute(ORIG_CU_STREAM_QUERY.load(Ordering::Acquire));
    if is_in_reentrancy() {
        return orig(hstream);
    }
    let _op = GpuInflightGuard::enter_quiesce_aware();
    let _g = ReentrancyGuard::force_enter();
    let real_st = if let Ok(mut led) = CUDA_LEDGER.lock() {
        let _ = ensure_thread_current_real_ctx(&mut led);
        match translate_stream_locked(&led, hstream, ptsz) {
            Ok(s) => s,
            Err(rc) => return rc,
        }
    } else {
        hstream
    };
    orig(real_st)
}

unsafe extern "system" fn hook_cu_stream_query(hstream: *mut c_void) -> i32 {
    stream_query_impl(hstream, false)
}

unsafe extern "system" fn hook_cu_stream_query_ptsz(hstream: *mut c_void) -> i32 {
    stream_query_impl(hstream, true)
}

unsafe fn stream_wait_event_impl(hstream: *mut c_void, hevent: *mut c_void, flags: c_uint, ptsz: bool) -> i32 {
    let orig: CuStreamWaitEventFn =
        std::mem::transmute(ORIG_CU_STREAM_WAIT_EVENT.load(Ordering::Acquire));
    if is_in_reentrancy() {
        return orig(hstream, hevent, flags);
    }
    let _op = GpuInflightGuard::enter_quiesce_aware();
    let _g = ReentrancyGuard::force_enter();
    let (real_st, real_ev) = if let Ok(mut led) = CUDA_LEDGER.lock() {
        let _ = ensure_thread_current_real_ctx(&mut led);
        let rs = match translate_stream_locked(&led, hstream, ptsz) {
            Ok(s) => s,
            Err(rc) => return rc,
        };
        let (re, _) = match translate_event_locked(&led, hevent) {
            Ok(pair) => pair,
            Err(rc) => return rc,
        };
        (rs, re)
    } else {
        (hstream, hevent)
    };
    orig(real_st, real_ev, flags)
}

unsafe extern "system" fn hook_cu_stream_wait_event(
    hstream: *mut c_void,
    hevent: *mut c_void,
    flags: c_uint,
) -> i32 {
    stream_wait_event_impl(hstream, hevent, flags, false)
}

unsafe extern "system" fn hook_cu_stream_wait_event_ptsz(
    hstream: *mut c_void,
    hevent: *mut c_void,
    flags: c_uint,
) -> i32 {
    stream_wait_event_impl(hstream, hevent, flags, true)
}

unsafe extern "system" fn hook_cu_stream_get_flags(
    hstream: *mut c_void,
    flags: *mut c_uint,
) -> i32 {
    let orig: CuStreamGetFlagsFn =
        std::mem::transmute(ORIG_CU_STREAM_GET_FLAGS.load(Ordering::Acquire));
    if is_in_reentrancy() {
        return orig(hstream, flags);
    }
    let _op = GpuInflightGuard::enter_quiesce_aware();
    let _g = ReentrancyGuard::force_enter();
    let real_st = if let Ok(mut led) = CUDA_LEDGER.lock() {
        let _ = ensure_thread_current_real_ctx(&mut led);
        match translate_stream_locked(&led, hstream, false) {
            Ok(s) => s,
            Err(rc) => return rc,
        }
    } else {
        hstream
    };
    orig(real_st, flags)
}

unsafe extern "system" fn hook_cu_stream_get_priority(
    hstream: *mut c_void,
    priority: *mut c_int,
) -> i32 {
    let orig: CuStreamGetPriorityFn =
        std::mem::transmute(ORIG_CU_STREAM_GET_PRIORITY.load(Ordering::Acquire));
    if is_in_reentrancy() {
        return orig(hstream, priority);
    }
    let _op = GpuInflightGuard::enter_quiesce_aware();
    let _g = ReentrancyGuard::force_enter();
    let real_st = if let Ok(mut led) = CUDA_LEDGER.lock() {
        let _ = ensure_thread_current_real_ctx(&mut led);
        match translate_stream_locked(&led, hstream, false) {
            Ok(s) => s,
            Err(rc) => return rc,
        }
    } else {
        hstream
    };
    orig(real_st, priority)
}

unsafe extern "system" fn hook_cu_stream_get_ctx(
    hstream: *mut c_void,
    pctx: *mut *mut c_void,
) -> i32 {
    let orig: CuStreamGetCtxFn =
        std::mem::transmute(ORIG_CU_STREAM_GET_CTX.load(Ordering::Acquire));
    if is_in_reentrancy() {
        return orig(hstream, pctx);
    }
    if pctx.is_null() {
        return CUDA_ERROR_INVALID_VALUE;
    }
    let _op = GpuInflightGuard::enter_quiesce_aware();
    let _g = ReentrancyGuard::force_enter();
    let real_st = if let Ok(mut led) = CUDA_LEDGER.lock() {
        let raw = hstream as u64;
        if raw > 2 {
            if let Some(ts) = led
                .streams
                .iter()
                .find(|s| s.canonical_stream == raw || s.real_stream == (hstream as usize))
            {
                *pctx = ts.canonical_ctx as usize as *mut c_void;
                return CUDA_SUCCESS;
            }
            if (raw & CANON_MASK) == CANON_STREAM_PREFIX {
                return CUDA_ERROR_INVALID_HANDLE;
            }
        } else if let Some((canon, _)) = ensure_thread_current_real_ctx(&mut led) {
            *pctx = canon as usize as *mut c_void;
            return CUDA_SUCCESS;
        }
        hstream
    } else {
        hstream
    };
    let mut real_ctx: *mut c_void = null_mut();
    let rc = orig(real_st, &mut real_ctx);
    if rc == CUDA_SUCCESS {
        if let Ok(led) = CUDA_LEDGER.lock() {
            if let Some(tc) = led
                .contexts
                .iter()
                .find(|c| c.real_ctx == (real_ctx as usize))
            {
                *pctx = tc.canonical_ctx as usize as *mut c_void;
                return CUDA_SUCCESS;
            }
        }
        *pctx = real_ctx;
    }
    rc
}

unsafe extern "system" fn hook_cu_stream_add_callback(
    hstream: *mut c_void,
    callback: *const c_void,
    user_data: *mut c_void,
    flags: c_uint,
) -> i32 {
    if !is_in_reentrancy() {
        record_unsupported_reason("cuStreamAddCallback host callbacks are unsupported across checkpoint");
    }
    let orig: CuStreamAddCallbackFn =
        std::mem::transmute(ORIG_CU_STREAM_ADD_CALLBACK.load(Ordering::Acquire));
    let real_st = CUDA_LEDGER
        .lock()
        .ok()
        .and_then(|led| translate_stream_locked(&led, hstream, false).ok())
        .unwrap_or(hstream);
    orig(real_st, callback, user_data, flags)
}

unsafe extern "system" fn hook_cu_launch_host_func(
    hstream: *mut c_void,
    fn_ptr: *const c_void,
    user_data: *mut c_void,
) -> i32 {
    if !is_in_reentrancy() {
        record_unsupported_reason("cuLaunchHostFunc host callbacks are unsupported across checkpoint");
    }
    let orig: CuLaunchHostFuncFn =
        std::mem::transmute(ORIG_CU_LAUNCH_HOST_FUNC.load(Ordering::Acquire));
    let real_st = CUDA_LEDGER
        .lock()
        .ok()
        .and_then(|led| translate_stream_locked(&led, hstream, false).ok())
        .unwrap_or(hstream);
    orig(real_st, fn_ptr, user_data)
}

unsafe extern "system" fn hook_cu_event_create(
    phevent: *mut *mut c_void,
    flags: c_uint,
) -> i32 {
    let orig: CuEventCreateFn =
        std::mem::transmute(ORIG_CU_EVENT_CREATE.load(Ordering::Acquire));
    if is_in_reentrancy() {
        return orig(phevent, flags);
    }
    if phevent.is_null() {
        return CUDA_ERROR_INVALID_VALUE;
    }
    let _op = GpuInflightGuard::enter_quiesce_aware();
    let _g = ReentrancyGuard::force_enter();
    let Ok(mut led) = CUDA_LEDGER.lock() else {
        return orig(phevent, flags);
    };
    let Some((canonical_ctx, _)) = ensure_thread_current_real_ctx(&mut led) else {
        return CUDA_ERROR_INVALID_CONTEXT;
    };
    let mut real_ev: *mut c_void = null_mut();
    let rc = orig(&mut real_ev, flags);
    if rc != CUDA_SUCCESS {
        return rc;
    }
    let canon_ev = CANON_EVENT_PREFIX | led.next_event_seq;
    led.next_event_seq += 1;
    led.events.push(TrackedEvent {
        canonical_event: canon_ev,
        canonical_ctx,
        real_event: real_ev as usize,
        flags,
        ever_recorded: false,
    });
    *phevent = canon_ev as usize as *mut c_void;
    CUDA_SUCCESS
}

unsafe extern "system" fn hook_cu_event_destroy_v2(hevent: *mut c_void) -> i32 {
    let orig: CuEventDestroyV2Fn =
        std::mem::transmute(ORIG_CU_EVENT_DESTROY_V2.load(Ordering::Acquire));
    if is_in_reentrancy() {
        return orig(hevent);
    }
    let _op = GpuInflightGuard::enter_quiesce_aware();
    let _g = ReentrancyGuard::force_enter();
    let mut real_ev = hevent;
    let raw = hevent as u64;
    let mut matched_canon = None;
    if let Ok(mut led) = CUDA_LEDGER.lock() {
        let _ = ensure_thread_current_real_ctx(&mut led);
        if let Some(te) = led
            .events
            .iter()
            .find(|e| e.canonical_event == raw || e.real_event == (hevent as usize))
        {
            real_ev = te.real_event as *mut c_void;
            matched_canon = Some(te.canonical_event);
        } else if (raw & CANON_MASK) == CANON_EVENT_PREFIX {
            return CUDA_ERROR_INVALID_HANDLE;
        }
    }
    let rc = orig(real_ev);
    if rc == CUDA_SUCCESS {
        if let Some(ce) = matched_canon {
            if let Ok(mut led) = CUDA_LEDGER.lock() {
                led.events.retain(|e| e.canonical_event != ce);
            }
        }
    }
    rc
}

unsafe fn event_record_impl(hevent: *mut c_void, hstream: *mut c_void, ptsz: bool) -> i32 {
    let orig: CuEventRecordFn =
        std::mem::transmute(ORIG_CU_EVENT_RECORD.load(Ordering::Acquire));
    if is_in_reentrancy() {
        return orig(hevent, hstream);
    }
    let _op = GpuInflightGuard::enter_quiesce_aware();
    let _g = ReentrancyGuard::force_enter();
    let (real_ev, real_st, ev_canon) = if let Ok(mut led) = CUDA_LEDGER.lock() {
        let _ = ensure_thread_current_real_ctx(&mut led);
        let (re, ec) = match translate_event_locked(&led, hevent) {
            Ok(pair) => pair,
            Err(rc) => return rc,
        };
        let rs = match translate_stream_locked(&led, hstream, ptsz) {
            Ok(s) => s,
            Err(rc) => return rc,
        };
        (re, rs, ec)
    } else {
        (hevent, hstream, 0)
    };
    let rc = orig(real_ev, real_st);
    if rc == CUDA_SUCCESS && ev_canon != 0 {
        if let Ok(mut led) = CUDA_LEDGER.lock() {
            if let Some(te) = led.events.iter_mut().find(|e| e.canonical_event == ev_canon) {
                te.ever_recorded = true;
            }
        }
    }
    rc
}

unsafe extern "system" fn hook_cu_event_record(
    hevent: *mut c_void,
    hstream: *mut c_void,
) -> i32 {
    event_record_impl(hevent, hstream, false)
}

unsafe extern "system" fn hook_cu_event_record_ptsz(
    hevent: *mut c_void,
    hstream: *mut c_void,
) -> i32 {
    event_record_impl(hevent, hstream, true)
}

unsafe fn event_record_flags_impl(
    hevent: *mut c_void,
    hstream: *mut c_void,
    flags: c_uint,
    ptsz: bool,
) -> i32 {
    let orig: CuEventRecordWithFlagsFn =
        std::mem::transmute(ORIG_CU_EVENT_RECORD_FLAGS.load(Ordering::Acquire));
    if is_in_reentrancy() {
        return orig(hevent, hstream, flags);
    }
    let _op = GpuInflightGuard::enter_quiesce_aware();
    let _g = ReentrancyGuard::force_enter();
    let (real_ev, real_st, ev_canon) = if let Ok(mut led) = CUDA_LEDGER.lock() {
        let _ = ensure_thread_current_real_ctx(&mut led);
        let (re, ec) = match translate_event_locked(&led, hevent) {
            Ok(pair) => pair,
            Err(rc) => return rc,
        };
        let rs = match translate_stream_locked(&led, hstream, ptsz) {
            Ok(s) => s,
            Err(rc) => return rc,
        };
        (re, rs, ec)
    } else {
        (hevent, hstream, 0)
    };
    let rc = orig(real_ev, real_st, flags);
    if rc == CUDA_SUCCESS && ev_canon != 0 {
        if let Ok(mut led) = CUDA_LEDGER.lock() {
            if let Some(te) = led.events.iter_mut().find(|e| e.canonical_event == ev_canon) {
                te.ever_recorded = true;
            }
        }
    }
    rc
}

unsafe extern "system" fn hook_cu_event_record_with_flags(
    hevent: *mut c_void,
    hstream: *mut c_void,
    flags: c_uint,
) -> i32 {
    event_record_flags_impl(hevent, hstream, flags, false)
}

unsafe extern "system" fn hook_cu_event_record_with_flags_ptsz(
    hevent: *mut c_void,
    hstream: *mut c_void,
    flags: c_uint,
) -> i32 {
    event_record_flags_impl(hevent, hstream, flags, true)
}

unsafe extern "system" fn hook_cu_event_synchronize(hevent: *mut c_void) -> i32 {
    let orig: CuEventSynchronizeFn =
        std::mem::transmute(ORIG_CU_EVENT_SYNCHRONIZE.load(Ordering::Acquire));
    if is_in_reentrancy() {
        return orig(hevent);
    }
    let _op = GpuInflightGuard::enter_quiesce_aware();
    let _g = ReentrancyGuard::force_enter();
    let real_ev = if let Ok(mut led) = CUDA_LEDGER.lock() {
        let _ = ensure_thread_current_real_ctx(&mut led);
        match translate_event_locked(&led, hevent) {
            Ok((re, _)) => re,
            Err(rc) => return rc,
        }
    } else {
        hevent
    };
    orig(real_ev)
}

unsafe extern "system" fn hook_cu_event_query(hevent: *mut c_void) -> i32 {
    let orig: CuEventQueryFn =
        std::mem::transmute(ORIG_CU_EVENT_QUERY.load(Ordering::Acquire));
    if is_in_reentrancy() {
        return orig(hevent);
    }
    let _op = GpuInflightGuard::enter_quiesce_aware();
    let _g = ReentrancyGuard::force_enter();
    let real_ev = if let Ok(mut led) = CUDA_LEDGER.lock() {
        let _ = ensure_thread_current_real_ctx(&mut led);
        match translate_event_locked(&led, hevent) {
            Ok((re, _)) => re,
            Err(rc) => return rc,
        }
    } else {
        hevent
    };
    orig(real_ev)
}

unsafe extern "system" fn hook_cu_event_elapsed_time(
    p_ms: *mut f32,
    h_start: *mut c_void,
    h_end: *mut c_void,
) -> i32 {
    let orig: CuEventElapsedTimeFn =
        std::mem::transmute(ORIG_CU_EVENT_ELAPSED_TIME.load(Ordering::Acquire));
    if is_in_reentrancy() {
        return orig(p_ms, h_start, h_end);
    }
    let _op = GpuInflightGuard::enter_quiesce_aware();
    let _g = ReentrancyGuard::force_enter();
    let (rs, re) = if let Ok(mut led) = CUDA_LEDGER.lock() {
        let _ = ensure_thread_current_real_ctx(&mut led);
        let (s, _) = match translate_event_locked(&led, h_start) {
            Ok(p) => p,
            Err(rc) => return rc,
        };
        let (e, _) = match translate_event_locked(&led, h_end) {
            Ok(p) => p,
            Err(rc) => return rc,
        };
        (s, e)
    } else {
        (h_start, h_end)
    };
    orig(p_ms, rs, re)
}

#[allow(clippy::too_many_arguments)]
unsafe fn launch_kernel_impl(
    f: *mut c_void,
    grid_dim_x: c_uint,
    grid_dim_y: c_uint,
    grid_dim_z: c_uint,
    block_dim_x: c_uint,
    block_dim_y: c_uint,
    block_dim_z: c_uint,
    shared_mem_bytes: c_uint,
    hstream: *mut c_void,
    kernel_params: *mut *mut c_void,
    extra: *mut *mut c_void,
    ptsz: bool,
) -> i32 {
    let orig: CuLaunchKernelFn =
        std::mem::transmute(ORIG_CU_LAUNCH_KERNEL.load(Ordering::Acquire));
    if is_in_reentrancy() {
        return orig(
            f,
            grid_dim_x,
            grid_dim_y,
            grid_dim_z,
            block_dim_x,
            block_dim_y,
            block_dim_z,
            shared_mem_bytes,
            hstream,
            kernel_params,
            extra,
        );
    }
    let _op = GpuInflightGuard::enter_quiesce_aware();
    let _g = ReentrancyGuard::force_enter();
    let (real_fn, real_st) = if let Ok(mut led) = CUDA_LEDGER.lock() {
        let _ = ensure_thread_current_real_ctx(&mut led);
        let rf = match translate_func_locked(&led, f) {
            Ok(p) => p,
            Err(_) => return CUDA_ERROR_NOT_FOUND,
        };
        let rs = match translate_stream_locked(&led, hstream, ptsz) {
            Ok(s) => s,
            Err(rc) => return rc,
        };
        (rf, rs)
    } else {
        (f, hstream)
    };
    orig(
        real_fn,
        grid_dim_x,
        grid_dim_y,
        grid_dim_z,
        block_dim_x,
        block_dim_y,
        block_dim_z,
        shared_mem_bytes,
        real_st,
        kernel_params,
        extra,
    )
}

unsafe extern "system" fn hook_cu_launch_kernel(
    f: *mut c_void,
    grid_dim_x: c_uint,
    grid_dim_y: c_uint,
    grid_dim_z: c_uint,
    block_dim_x: c_uint,
    block_dim_y: c_uint,
    block_dim_z: c_uint,
    shared_mem_bytes: c_uint,
    hstream: *mut c_void,
    kernel_params: *mut *mut c_void,
    extra: *mut *mut c_void,
) -> i32 {
    launch_kernel_impl(
        f,
        grid_dim_x,
        grid_dim_y,
        grid_dim_z,
        block_dim_x,
        block_dim_y,
        block_dim_z,
        shared_mem_bytes,
        hstream,
        kernel_params,
        extra,
        false,
    )
}

unsafe extern "system" fn hook_cu_launch_kernel_ptsz(
    f: *mut c_void,
    grid_dim_x: c_uint,
    grid_dim_y: c_uint,
    grid_dim_z: c_uint,
    block_dim_x: c_uint,
    block_dim_y: c_uint,
    block_dim_z: c_uint,
    shared_mem_bytes: c_uint,
    hstream: *mut c_void,
    kernel_params: *mut *mut c_void,
    extra: *mut *mut c_void,
) -> i32 {
    launch_kernel_impl(
        f,
        grid_dim_x,
        grid_dim_y,
        grid_dim_z,
        block_dim_x,
        block_dim_y,
        block_dim_z,
        shared_mem_bytes,
        hstream,
        kernel_params,
        extra,
        true,
    )
}

unsafe extern "system" fn hook_cu_mem_alloc_managed(
    dptr: *mut u64,
    bytesize: usize,
    flags: c_uint,
) -> i32 {
    if !is_in_reentrancy() {
        record_unsupported_reason(
            "cuMemAllocManaged unified memory migration across processes is unsupported",
        );
    }
    let orig: CuMemAllocManagedFn =
        std::mem::transmute(ORIG_CU_MEM_ALLOC_MANAGED.load(Ordering::Acquire));
    orig(dptr, bytesize, flags)
}

unsafe extern "system" fn hook_cu_mem_alloc_async(
    dptr: *mut u64,
    bytesize: usize,
    hstream: *mut c_void,
) -> i32 {
    if !is_in_reentrancy() {
        record_unsupported_reason(
            "cuMemAllocAsync stream-ordered memory pools are unsupported; use cuMemAlloc_v2",
        );
    }
    let orig: CuMemAllocAsyncFn =
        std::mem::transmute(ORIG_CU_MEM_ALLOC_ASYNC.load(Ordering::Acquire));
    let real_st = CUDA_LEDGER
        .lock()
        .ok()
        .and_then(|led| translate_stream_locked(&led, hstream, false).ok())
        .unwrap_or(hstream);
    orig(dptr, bytesize, real_st)
}

unsafe extern "system" fn hook_cu_mem_alloc_from_pool_async(
    dptr: *mut u64,
    bytesize: usize,
    hpool: *mut c_void,
    hstream: *mut c_void,
) -> i32 {
    if !is_in_reentrancy() {
        record_unsupported_reason(
            "cuMemAllocFromPoolAsync memory pools are unsupported; use cuMemAlloc_v2",
        );
    }
    let orig: CuMemAllocFromPoolAsyncFn =
        std::mem::transmute(ORIG_CU_MEM_ALLOC_FROM_POOL_ASYNC.load(Ordering::Acquire));
    let real_st = CUDA_LEDGER
        .lock()
        .ok()
        .and_then(|led| translate_stream_locked(&led, hstream, false).ok())
        .unwrap_or(hstream);
    orig(dptr, bytesize, hpool, real_st)
}

unsafe extern "system" fn hook_cu_mem_host_alloc(
    pp: *mut *mut c_void,
    bytesize: usize,
    flags: c_uint,
) -> i32 {
    if !is_in_reentrancy() {
        record_unsupported_reason(
            "cuMemHostAlloc page-locked host DMA buffers are unsupported across checkpoint",
        );
    }
    let orig: CuMemHostAllocFn =
        std::mem::transmute(ORIG_CU_MEM_HOST_ALLOC.load(Ordering::Acquire));
    orig(pp, bytesize, flags)
}

unsafe extern "system" fn hook_cu_mem_alloc_host_v2(
    pp: *mut *mut c_void,
    bytesize: usize,
) -> i32 {
    if !is_in_reentrancy() {
        record_unsupported_reason(
            "cuMemAllocHost page-locked host DMA buffers are unsupported across checkpoint",
        );
    }
    let orig: CuMemAllocHostV2Fn =
        std::mem::transmute(ORIG_CU_MEM_ALLOC_HOST_V2.load(Ordering::Acquire));
    orig(pp, bytesize)
}

unsafe extern "system" fn hook_cu_mem_host_register_v2(
    p: *mut c_void,
    bytesize: usize,
    flags: c_uint,
) -> i32 {
    if !is_in_reentrancy() {
        record_unsupported_reason(
            "cuMemHostRegister pinned host DMA registrations are unsupported across checkpoint",
        );
    }
    let orig: CuMemHostRegisterV2Fn =
        std::mem::transmute(ORIG_CU_MEM_HOST_REGISTER_V2.load(Ordering::Acquire));
    orig(p, bytesize, flags)
}

unsafe extern "system" fn hook_cu_graph_instantiate_legacy(
    ph_graph_exec: *mut *mut c_void,
    h_graph: *mut c_void,
    ph_error_node: *mut *mut c_void,
    log_buffer: *mut c_char,
    buffer_size: usize,
) -> i32 {
    if !is_in_reentrancy() {
        record_unsupported_reason("instantiated CUDA Graphs are unsupported across checkpoint");
    }
    let p = ORIG_CU_GRAPH_INSTANTIATE_V2.load(Ordering::Acquire);
    if p.is_null() {
        return CUDA_ERROR_NOT_SUPPORTED;
    }
    let orig: CuGraphInstantiateLegacyFn = std::mem::transmute(p);
    orig(ph_graph_exec, h_graph, ph_error_node, log_buffer, buffer_size)
}

unsafe extern "system" fn hook_cu_graph_instantiate_with_flags(
    ph_graph_exec: *mut *mut c_void,
    h_graph: *mut c_void,
    flags: u64,
) -> i32 {
    if !is_in_reentrancy() {
        record_unsupported_reason("instantiated CUDA Graphs are unsupported across checkpoint");
    }
    let p = ORIG_CU_GRAPH_INSTANTIATE_FLAGS.load(Ordering::Acquire);
    if p.is_null() {
        return CUDA_ERROR_NOT_SUPPORTED;
    }
    let orig: CuGraphInstantiateWithFlagsFn = std::mem::transmute(p);
    orig(ph_graph_exec, h_graph, flags)
}

unsafe extern "system" fn hook_cu_graph_instantiate_with_params(
    ph_graph_exec: *mut *mut c_void,
    h_graph: *mut c_void,
    params: *mut c_void,
) -> i32 {
    if !is_in_reentrancy() {
        record_unsupported_reason("instantiated CUDA Graphs are unsupported across checkpoint");
    }
    let p = ORIG_CU_GRAPH_INSTANTIATE_PARAMS.load(Ordering::Acquire);
    if p.is_null() {
        return CUDA_ERROR_NOT_SUPPORTED;
    }
    let orig: CuGraphInstantiateWithParamsFn = std::mem::transmute(p);
    orig(ph_graph_exec, h_graph, params)
}

pub unsafe fn seal_immutable_vmm_extent(dptr: u64) -> i32 {
    try_install_if_nvcuda_present();
    let _op = GpuInflightGuard::enter_quiesce_aware();
    let _g = ReentrancyGuard::force_enter();
    let Ok(mut led) = CUDA_LEDGER.lock() else {
        return CUDA_ERROR_INVALID_VALUE;
    };
    let _ = ensure_thread_current_real_ctx(&mut led);
    let Some(epos) = led
        .extents
        .iter()
        .position(|e| e.dptr == dptr && !e.is_slab)
    else {
        return CUDA_ERROR_INVALID_VALUE;
    };
    let sync_ptr = ORIG_CU_CTX_SYNCHRONIZE.load(Ordering::Acquire);
    let acc_ptr = ORIG_CU_MEM_SET_ACCESS.load(Ordering::Acquire);
    let set_ctx_ptr = ORIG_CU_CTX_SET_CURRENT.load(Ordering::Acquire);
    if sync_ptr.is_null() || acc_ptr.is_null() || set_ctx_ptr.is_null() {
        return CUDA_ERROR_NOT_INITIALIZED;
    }
    let canon_ctx = led.extents[epos].canonical_ctx;
    if let Some(tc) = led.contexts.iter().find(|c| c.canonical_ctx == canon_ctx) {
        let orig_set: CuCtxSetCurrentFn = std::mem::transmute(set_ctx_ptr);
        let _ = orig_set(tc.real_ctx as *mut c_void);
    }
    let orig_sync: CuCtxSynchronizeFn = std::mem::transmute(sync_ptr);
    let orig_acc: CuMemSetAccessFn = std::mem::transmute(acc_ptr);
    let rc1 = orig_sync();
    if rc1 != CUDA_SUCCESS {
        return rc1;
    }
    let acc = CuMemAccessDesc {
        location: CuMemLocation {
            loc_type: CU_MEM_LOCATION_TYPE_DEVICE,
            id: led.extents[epos].device_ordinal,
        },
        flags: CU_MEM_ACCESS_FLAGS_PROT_READ,
    };
    let rc2 = orig_acc(
        led.extents[epos].dptr,
        led.extents[epos].size as usize,
        &acc,
        1,
    );
    if rc2 != CUDA_SUCCESS {
        return rc2;
    }
    let rc3 = orig_sync();
    if rc3 != CUDA_SUCCESS {
        return rc3;
    }
    led.extents[epos].immutable_sealed = true;
    CUDA_SUCCESS
}

pub fn current_gpu_snapshot_fields() -> (
    Option<String>,
    Option<String>,
    Option<String>,
    usize,
    usize,
    Option<String>,
) {
    let _g = ReentrancyGuard::force_enter();
    let Ok(led) = CUDA_LEDGER.lock() else {
        return (None, None, None, 0, 0, None);
    };
    (
        led.staged_file.clone(),
        led.staged_payload_file.clone(),
        led.staged_shm_name.clone(),
        led.staged_shm_meta_len,
        led.staged_shm_payload_len,
        led.unsupported_reason.clone(),
    )
}

static SEALED_EXPORT_PIN_COUNT: AtomicU32 = AtomicU32::new(0);

struct SealedExportPinGuard;

impl SealedExportPinGuard {
    fn enter() -> Self {
        SEALED_EXPORT_PIN_COUNT.fetch_add(1, Ordering::AcqRel);
        Self
    }
}

impl Drop for SealedExportPinGuard {
    fn drop(&mut self) {
        SEALED_EXPORT_PIN_COUNT.fetch_sub(1, Ordering::AcqRel);
    }
}

#[inline]
unsafe fn wait_for_sealed_export_pin_clear() {
    while SEALED_EXPORT_PIN_COUNT.load(Ordering::Acquire) > 0 {
        Sleep(1);
    }
}

pub fn release_exported_sealed_gpu_shm() {
    let prev_sealed = SEALED_EXPORT_SHM_HANDLE.swap(0, Ordering::AcqRel);
    if prev_sealed != 0 {
        unsafe {
            let _ = CloseHandle(HANDLE(prev_sealed as *mut c_void));
        }
    }
}

pub unsafe fn read_parent_gpu_hints_from_shm(
    shm_name: &str,
    shm_len: usize,
) -> Result<Vec<ParentGpuExtentHint>, String> {
    use windows::Win32::System::Memory::{
        MapViewOfFile, OpenFileMappingW, UnmapViewOfFile, FILE_MAP_READ,
    };
    if shm_len == 0 {
        return Ok(Vec::new());
    }
    let wide: Vec<u16> = std::ffi::OsStr::new(shm_name)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let h_map = OpenFileMappingW(FILE_MAP_READ.0, false, windows::core::PCWSTR(wide.as_ptr()))
        .map_err(|e| format!("OpenFileMappingW({shm_name}) failed: {e}"))?;
    if h_map.is_invalid() || h_map.0.is_null() {
        return Err(format!("OpenFileMappingW({shm_name}) returned invalid handle"));
    }
    let view = MapViewOfFile(h_map, FILE_MAP_READ, 0, 0, shm_len.max(4096));
    if view.Value.is_null() {
        let _ = CloseHandle(h_map);
        return Err(format!("MapViewOfFile({shm_name}) returned null"));
    }
    let slice = std::slice::from_raw_parts(view.Value as *const u8, shm_len).to_vec();
    let _ = UnmapViewOfFile(view);
    let _ = CloseHandle(h_map);
    bincode::deserialize(&slice)
        .map_err(|e| format!("deserializing parent GPU hints SHM failed: {e}"))
}

pub fn resume_after_checkpoint() {
    let _g = ReentrancyGuard::force_enter();
    GPU_QUIESCED.store(false, Ordering::SeqCst);
    release_exported_sealed_gpu_shm();
    if let Ok(mut led) = CUDA_LEDGER.lock() {
        if let Some(old_file) = led.staged_file.take() {
            let _ = std::fs::remove_file(old_file);
        }
        if let Some(old_pfile) = led.staged_payload_file.take() {
            let _ = std::fs::remove_file(old_pfile);
        }
        led.staged_shm_name = None;
        led.staged_shm_meta_len = 0;
        led.staged_shm_payload_len = 0;
        if led.staged_shm_handle != 0 {
            let raw_h = led.staged_shm_handle;
            led.staged_shm_handle = 0;
            unsafe {
                let _ = CloseHandle(HANDLE(raw_h as *mut c_void));
            }
        }
    }
}

unsafe fn create_ram_shm_with_meta_and_payload(
    prefix: &str,
    meta_bytes: &[u8],
    payload_bytes: &[u8],
) -> Result<(String, usize), String> {
    use windows::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows::Win32::System::Memory::{
        CreateFileMappingW, MapViewOfFile, UnmapViewOfFile, FILE_MAP_WRITE, PAGE_READWRITE,
    };

    let pid = real_current_pid_fast();
    let seq = STAGE_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let shm_name = format!(r"Local\{prefix}_{pid}_{seq}");
    let wide: Vec<u16> = std::ffi::OsStr::new(&shm_name)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let total = meta_bytes
        .len()
        .checked_add(payload_bytes.len())
        .ok_or_else(|| "GPU SHM size overflow".to_string())?
        .max(4096);
    let h_map = CreateFileMappingW(
        INVALID_HANDLE_VALUE,
        None,
        PAGE_READWRITE,
        ((total as u64) >> 32) as u32,
        (total as u64 & 0xFFFF_FFFF) as u32,
        windows::core::PCWSTR(wide.as_ptr()),
    )
    .map_err(|e| format!("CreateFileMappingW({shm_name}) failed: {e}"))?;
    if h_map.is_invalid() || h_map.0.is_null() {
        return Err(format!("CreateFileMappingW({shm_name}) returned invalid handle"));
    }
    let view = MapViewOfFile(h_map, FILE_MAP_WRITE, 0, 0, total);
    if view.Value.is_null() {
        let _ = CloseHandle(h_map);
        return Err(format!("MapViewOfFile({shm_name}) failed"));
    }
    let dst = view.Value as *mut u8;
    if !meta_bytes.is_empty() {
        std::ptr::copy_nonoverlapping(meta_bytes.as_ptr(), dst, meta_bytes.len());
    }
    if !payload_bytes.is_empty() {
        std::ptr::copy_nonoverlapping(
            payload_bytes.as_ptr(),
            dst.add(meta_bytes.len()),
            payload_bytes.len(),
        );
    }
    let _ = UnmapViewOfFile(view);
    Ok((shm_name, h_map.0 as usize))
}

pub fn is_portable_ptx_image(bytes: &[u8]) -> bool {
    if bytes.is_empty() || bytes.starts_with(b"\x7fELF") {
        return false;
    }
    let text = String::from_utf8_lossy(bytes);
    text.contains(".version") && text.contains(".target")
}

pub unsafe fn export_sealed_gpu_weights_to_shm(
) -> Result<(bool, Option<String>, usize, usize), String> {
    let _g = ReentrancyGuard::force_enter();
    let _vm_tag = CudaDriverCallGuard::enter();
    let _pin = SealedExportPinGuard::enter();
    if !CUDA_HOOKS_INSTALLED.load(Ordering::Acquire) {
        if GetModuleHandleW(w!("nvcuda.dll")).is_ok() {
            return Err(
                "CUDA live migration blocked (fail-closed): nvcuda.dll loaded without hooks".into(),
            );
        }
        return Ok((false, None, 0, 0));
    }
    if !CUDA_REQUIRED_HOOKS_OK.load(Ordering::Acquire) {
        return Err(
            "CUDA live migration blocked (fail-closed): required nvcuda.dll hooks failed".into(),
        );
    }

    let (
        session_lineage_id,
        vmm_granularity,
        vmm_arena_cursor,
        active_canonical_ctx,
        contexts_snap,
        sealed_snap,
        modules_snap,
        primary_ord,
    ) = {
        let mut led = CUDA_LEDGER
            .lock()
            .map_err(|_| "CUDA ledger mutex poisoned".to_string())?;
        if let Some(ref reason) = led.unsupported_reason {
            return Err(format!("CUDA live migration blocked (fail-closed): {reason}"));
        }
        if led.contexts.is_empty() {
            return Ok((false, None, 0, 0));
        }
        led.ensure_session_lineage();
        let p_ord = led.contexts[0].device_ordinal;
        if led.contexts.iter().any(|c| c.device_ordinal != p_ord) {
            return Err("multi-GPU contexts within a single process are unsupported".into());
        }
        if led.vmm_granularity == 0 {
            led.vmm_granularity = query_vmm_granularity_for_device(p_ord)
                .map_err(|rc| format!("cuMemGetAllocationGranularity failed: {rc}"))?;
        }
        let ctxs: Vec<(u64, usize, i32, bool, u32, u32)> = led
            .contexts
            .iter()
            .map(|c| {
                (
                    c.canonical_ctx,
                    c.real_ctx,
                    c.device_ordinal,
                    c.is_primary,
                    c.flags,
                    c.primary_refcount,
                )
            })
            .collect();
        let sealed: Vec<(u32, u64, u64, u64, bool, [u8; 16])> = led
            .extents
            .iter()
            .filter(|e| e.immutable_sealed)
            .map(|e| (e.extent_id, e.canonical_ctx, e.dptr, e.size, e.is_slab, e.lineage_id))
            .collect();
        let mods: Vec<GpuModuleMeta> = led
            .modules
            .iter()
            .map(|m| GpuModuleMeta {
                canonical_mod: m.canonical_mod,
                canonical_ctx: m.canonical_ctx,
                image_bytes: m.image_bytes.clone(),
                functions: m
                    .functions
                    .iter()
                    .map(|(cf, _, nm)| (*cf, nm.clone()))
                    .collect(),
                globals: Vec::new(),
            })
            .collect();
        (
            led.session_lineage_id,
            led.vmm_granularity,
            led.vmm_arena_cursor,
            led.active_canonical_ctx,
            ctxs,
            sealed,
            mods,
            p_ord,
        )
    };

    let set_ctx_ptr = ORIG_CU_CTX_SET_CURRENT.load(Ordering::Acquire);
    let get_ctx_ptr = ORIG_CU_CTX_GET_CURRENT.load(Ordering::Acquire);
    let dtoh_ptr = ORIG_CU_MEMCPY_DTOH_V2.load(Ordering::Acquire);
    let drv_ver_ptr = ORIG_CU_DRIVER_GET_VERSION.load(Ordering::Acquire);
    let dev_get_ptr = ORIG_CU_DEVICE_GET.load(Ordering::Acquire);
    let dev_name_ptr = ORIG_CU_DEVICE_GET_NAME.load(Ordering::Acquire);
    let dev_uuid_ptr = ORIG_CU_DEVICE_GET_UUID.load(Ordering::Acquire);
    let dev_attr_ptr = ORIG_CU_DEVICE_GET_ATTRIBUTE.load(Ordering::Acquire);
    if set_ctx_ptr.is_null()
        || dtoh_ptr.is_null()
        || drv_ver_ptr.is_null()
        || dev_get_ptr.is_null()
        || dev_name_ptr.is_null()
        || dev_uuid_ptr.is_null()
        || dev_attr_ptr.is_null()
    {
        return Err("missing required nvcuda.dll driver symbols for GPU sealed export".into());
    }
    let orig_set_ctx: CuCtxSetCurrentFn = std::mem::transmute(set_ctx_ptr);
    let orig_dtoh: CuMemcpyDtoHV2Fn = std::mem::transmute(dtoh_ptr);
    let orig_drv_ver: CuDriverGetVersionFn = std::mem::transmute(drv_ver_ptr);
    let orig_dev_get: CuDeviceGetFn = std::mem::transmute(dev_get_ptr);
    let orig_dev_name: CuDeviceGetNameFn = std::mem::transmute(dev_name_ptr);
    let orig_dev_uuid: CuDeviceGetUuidFn = std::mem::transmute(dev_uuid_ptr);
    let orig_dev_attr: CuDeviceGetAttributeFn = std::mem::transmute(dev_attr_ptr);

    let mut saved_caller_ctx: *mut c_void = null_mut();
    if !get_ctx_ptr.is_null() {
        let orig_get_ctx: CuCtxGetCurrentFn = std::mem::transmute(get_ctx_ptr);
        let _ = orig_get_ctx(&mut saved_caller_ctx);
    }

    let mut cu_dev: c_int = 0;
    if orig_dev_get(&mut cu_dev, primary_ord) != CUDA_SUCCESS {
        return Err(format!("cuDeviceGet({primary_ord}) failed"));
    }
    let mut name_buf = [0u8; 128];
    let _ = orig_dev_name(name_buf.as_mut_ptr() as *mut c_char, 128, cu_dev);
    let nul = name_buf.iter().position(|&b| b == 0).unwrap_or(name_buf.len());
    let device_name = String::from_utf8_lossy(&name_buf[..nul]).to_string();
    let mut device_uuid = [0u8; 16];
    let _ = orig_dev_uuid(&mut device_uuid, cu_dev);
    let mut compute_major = 0;
    let mut compute_minor = 0;
    let _ = orig_dev_attr(
        &mut compute_major,
        CU_DEVICE_ATTRIBUTE_COMPUTE_CAPABILITY_MAJOR,
        cu_dev,
    );
    let _ = orig_dev_attr(
        &mut compute_minor,
        CU_DEVICE_ATTRIBUTE_COMPUTE_CAPABILITY_MINOR,
        cu_dev,
    );
    let mut driver_version = 0;
    let _ = orig_drv_ver(&mut driver_version);

    let total_sealed_bytes: usize = sealed_snap.iter().map(|e| e.3 as usize).sum();
    let mut payload_buf: Vec<u8> = Vec::with_capacity(total_sealed_bytes);
    let mut scratch = vec![0u8; STREAM_IO_SCRATCH_BYTES];
    let mut extent_metas = Vec::with_capacity(sealed_snap.len());

    for &(extent_id, canonical_ctx, dptr, size, is_slab, lineage_id) in &sealed_snap {
        let still_sealed = CUDA_LEDGER
            .lock()
            .ok()
            .map(|led| {
                led.extents.iter().any(|e| {
                    e.extent_id == extent_id
                        && e.dptr == dptr
                        && e.size == size
                        && e.immutable_sealed
                        && e.lineage_id == lineage_id
                })
            })
            .unwrap_or(false);
        if !still_sealed {
            continue;
        }
        if let Some(&(_, real_ctx, _, _, _, _)) =
            contexts_snap.iter().find(|c| c.0 == canonical_ctx)
        {
            let _ = orig_set_ctx(real_ctx as *mut c_void);
        }
        let expected_chunks = (size as usize).div_ceil(GPU_CHUNK_BYTES);
        let mut chunks = Vec::with_capacity(expected_chunks);
        let mut ext_off = 0u64;
        while ext_off < size {
            let win_len = ((size - ext_off) as usize).min(STREAM_IO_SCRATCH_BYTES);
            let drc = orig_dtoh(scratch.as_mut_ptr() as *mut c_void, dptr + ext_off, win_len);
            if drc != CUDA_SUCCESS {
                let _ = orig_set_ctx(saved_caller_ctx);
                return Err(format!(
                    "cuMemcpyDtoH_v2 failed during Round-0 sealed GPU export at 0x{:x}: {drc}",
                    dptr + ext_off
                ));
            }
            let mut sub_off = 0usize;
            while sub_off < win_len {
                let clen = (win_len - sub_off).min(GPU_CHUNK_BYTES);
                let slice = &scratch[sub_off..sub_off + clen];
                let digest = *blake3::hash(slice).as_bytes();
                let poff = payload_buf.len() as u64;
                payload_buf.extend_from_slice(slice);
                chunks.push(GpuVramChunkMeta {
                    offset: ext_off + sub_off as u64,
                    len: clen as u32,
                    blake3: digest,
                    payload_offset: Some(poff),
                });
                sub_off += clen;
            }
            ext_off += win_len as u64;
        }
        extent_metas.push(GpuVmmExtentMeta {
            extent_id,
            canonical_ctx,
            dptr,
            size,
            immutable_sealed: true,
            is_slab,
            lineage_id,
            chunks,
        });
    }
    let _ = orig_set_ctx(saved_caller_ctx);

    let ctx_records: Vec<GpuContextRecord> = contexts_snap
        .iter()
        .map(|&(canonical_ctx, _, device_ordinal, is_primary, flags, primary_refcount)| {
            GpuContextRecord {
                canonical_ctx,
                device_ordinal,
                is_primary,
                flags,
                primary_refcount,
            }
        })
        .collect();

    let state = GpuCheckpointState {
        device_name,
        device_uuid,
        compute_major,
        compute_minor,
        driver_version,
        vmm_granularity,
        vmm_arena_cursor,
        active_canonical_ctx,
        session_lineage_id,
        free_vmm_ranges: Vec::new(),
        thread_ctx_stacks: Vec::new(),
        contexts: ctx_records,
        extents: extent_metas,
        suballocations: Vec::new(),
        modules: modules_snap,
        streams: Vec::new(),
        events: Vec::new(),
        gpu_payload_section_id: None,
        dtoh_bytes_transferred: payload_buf.len() as u64,
        immutable_bytes_skipped_dtoh: 0,
    };
    let meta_bytes =
        bincode::serialize(&state).map_err(|e| format!("serializing sealed GPU state: {e}"))?;
    let (shm_name, shm_handle) =
        create_ram_shm_with_meta_and_payload("ntcr_gpu_sealed", &meta_bytes, &payload_buf)?;
    let prev = SEALED_EXPORT_SHM_HANDLE.swap(shm_handle, Ordering::AcqRel);
    if prev != 0 {
        let _ = CloseHandle(HANDLE(prev as *mut c_void));
    }
    Ok((true, Some(shm_name), meta_bytes.len(), payload_buf.len()))
}

pub unsafe fn quiesce_and_stage_gpu_snapshot_to_shm(
    parent_hints: &[ParentGpuExtentHint],
) -> Result<Option<(String, usize, usize)>, String> {
    match quiesce_and_stage_gpu_snapshot_inner(parent_hints, None, true)? {
        Some(GpuStageOutput::Ram {
            meta_bytes,
            payload_bytes,
        }) => {
            let (shm_name, shm_h) = create_ram_shm_with_meta_and_payload(
                "ntcr_gpu_cut",
                &meta_bytes,
                &payload_bytes,
            )?;
            if let Ok(mut led) = CUDA_LEDGER.lock() {
                if led.staged_shm_handle != 0 {
                    let _ = CloseHandle(HANDLE(led.staged_shm_handle as *mut c_void));
                }
                led.staged_shm_name = Some(shm_name.clone());
                led.staged_shm_handle = shm_h;
                led.staged_shm_meta_len = meta_bytes.len();
                led.staged_shm_payload_len = payload_bytes.len();
            }
            Ok(Some((shm_name, meta_bytes.len(), payload_bytes.len())))
        }
        _ => Ok(None),
    }
}

enum GpuStageOutput {
    Disk(String),
    Ram {
        meta_bytes: Vec<u8>,
        payload_bytes: Vec<u8>,
    },
}

enum GpuPayloadSink {
    Disk {
        file: File,
        payload_path: PathBuf,
        meta_path: PathBuf,
    },
    Ram(Vec<u8>),
}

impl GpuPayloadSink {
    fn write_chunk(&mut self, slice: &[u8]) -> Result<(), String> {
        match self {
            Self::Disk { file, .. } => file
                .write_all(slice)
                .map_err(|e| format!("writing staged GPU chunk failed: {e}")),
            Self::Ram(buf) => {
                buf.extend_from_slice(slice);
                Ok(())
            }
        }
    }

    fn cleanup_on_err(self) {
        if let Self::Disk {
            file, payload_path, ..
        } = self
        {
            drop(file);
            let _ = std::fs::remove_file(payload_path);
        }
    }
}

pub unsafe fn quiesce_and_stage_gpu_snapshot(
    inline_parent_hints: &[ParentGpuExtentHint],
    parent_hints_file: Option<&str>,
) -> Result<Option<String>, String> {
    match quiesce_and_stage_gpu_snapshot_inner(inline_parent_hints, parent_hints_file, false)? {
        Some(GpuStageOutput::Disk(p)) => Ok(Some(p)),
        _ => Ok(None),
    }
}

unsafe fn quiesce_and_stage_gpu_snapshot_inner(
    inline_parent_hints: &[ParentGpuExtentHint],
    parent_hints_file: Option<&str>,
    to_ram: bool,
) -> Result<Option<GpuStageOutput>, String> {
    let _g = ReentrancyGuard::force_enter();
    let loaded_envelope: Option<ParentGpuHintsEnvelope> = if let Some(hpath) = parent_hints_file {
        let raw = std::fs::read(hpath)
            .map_err(|e| format!("reading parent GPU hints file {hpath}: {e}"))?;
        let _ = std::fs::remove_file(hpath);
        Some(
            bincode::deserialize(&raw)
                .map_err(|e| format!("deserializing parent GPU hints file: {e}"))?,
        )
    } else {
        None
    };

    if !CUDA_HOOKS_INSTALLED.load(Ordering::Acquire) {
        if GetModuleHandleW(w!("nvcuda.dll")).is_ok() {
            return Err(
                "CUDA checkpoint blocked (fail-closed): nvcuda.dll is loaded without runtime hooks"
                    .into(),
            );
        }
        return Ok(None);
    }
    if !CUDA_REQUIRED_HOOKS_OK.load(Ordering::Acquire) {
        return Err(
            "CUDA checkpoint blocked (fail-closed): required nvcuda.dll hooks failed installation"
                .into(),
        );
    }

    GPU_QUIESCED.store(true, Ordering::SeqCst);
    let wait_t0 = Instant::now();
    while INFLIGHT_GPU_OPS.load(Ordering::SeqCst) > 0 {
        if wait_t0.elapsed() > Duration::from_secs(3) {
            GPU_QUIESCED.store(false, Ordering::SeqCst);
            return Err("timed out draining in-flight CUDA Driver API submissions".into());
        }
        Sleep(1);
    }

    let mut led = CUDA_LEDGER
        .lock()
        .map_err(|_| "CUDA ledger mutex poisoned".to_string())?;
    if let Some(ref reason) = led.unsupported_reason {
        return Err(format!("CUDA checkpoint blocked (fail-closed): {reason}"));
    }
    if led.contexts.is_empty() {
        return Ok(None);
    }
    led.ensure_session_lineage();

    let parent_session_matches = loaded_envelope
        .as_ref()
        .map(|env| {
            env.session_lineage_id != [0u8; 16]
                && env.session_lineage_id == led.session_lineage_id
        })
        .unwrap_or(!inline_parent_hints.is_empty());
    let parent_hints: &[ParentGpuExtentHint] = if let Some(ref env) = loaded_envelope {
        &env.extents
    } else {
        inline_parent_hints
    };

    let set_ctx_ptr = ORIG_CU_CTX_SET_CURRENT.load(Ordering::Acquire);
    let get_ctx_ptr = ORIG_CU_CTX_GET_CURRENT.load(Ordering::Acquire);
    let sync_ptr = ORIG_CU_CTX_SYNCHRONIZE.load(Ordering::Acquire);
    let dtoh_ptr = ORIG_CU_MEMCPY_DTOH_V2.load(Ordering::Acquire);
    let drv_ver_ptr = ORIG_CU_DRIVER_GET_VERSION.load(Ordering::Acquire);
    let dev_get_ptr = ORIG_CU_DEVICE_GET.load(Ordering::Acquire);
    let dev_name_ptr = ORIG_CU_DEVICE_GET_NAME.load(Ordering::Acquire);
    let dev_uuid_ptr = ORIG_CU_DEVICE_GET_UUID.load(Ordering::Acquire);
    let dev_attr_ptr = ORIG_CU_DEVICE_GET_ATTRIBUTE.load(Ordering::Acquire);
    let glob_ptr = ORIG_CU_MODULE_GET_GLOBAL_V2.load(Ordering::Acquire);
    let ev_query_ptr = ORIG_CU_EVENT_QUERY.load(Ordering::Acquire);
    let st_sync_ptr = ORIG_CU_STREAM_SYNCHRONIZE.load(Ordering::Acquire);

    if set_ctx_ptr.is_null()
        || sync_ptr.is_null()
        || dtoh_ptr.is_null()
        || drv_ver_ptr.is_null()
        || dev_get_ptr.is_null()
        || dev_name_ptr.is_null()
        || dev_uuid_ptr.is_null()
        || dev_attr_ptr.is_null()
    {
        return Err("missing required nvcuda.dll driver symbols for GPU checkpoint".into());
    }

    let orig_set_ctx: CuCtxSetCurrentFn = std::mem::transmute(set_ctx_ptr);
    let orig_sync: CuCtxSynchronizeFn = std::mem::transmute(sync_ptr);
    let orig_dtoh: CuMemcpyDtoHV2Fn = std::mem::transmute(dtoh_ptr);
    let orig_drv_ver: CuDriverGetVersionFn = std::mem::transmute(drv_ver_ptr);
    let orig_dev_get: CuDeviceGetFn = std::mem::transmute(dev_get_ptr);
    let orig_dev_name: CuDeviceGetNameFn = std::mem::transmute(dev_name_ptr);
    let orig_dev_uuid: CuDeviceGetUuidFn = std::mem::transmute(dev_uuid_ptr);
    let orig_dev_attr: CuDeviceGetAttributeFn = std::mem::transmute(dev_attr_ptr);

    let mut saved_caller_ctx: *mut c_void = null_mut();
    if !get_ctx_ptr.is_null() {
        let orig_get_ctx: CuCtxGetCurrentFn = std::mem::transmute(get_ctx_ptr);
        let _ = orig_get_ctx(&mut saved_caller_ctx);
    }

    let primary_ord = led.contexts[0].device_ordinal;
    if led.contexts.iter().any(|c| c.device_ordinal != primary_ord) {
        let _ = orig_set_ctx(saved_caller_ctx);
        return Err("multi-GPU contexts within a single process are unsupported".into());
    }

    if !st_sync_ptr.is_null() {
        let orig_st_sync: CuStreamSynchronizeFn = std::mem::transmute(st_sync_ptr);
        for ts in &led.streams {
            if let Some(tc) = led.contexts.iter().find(|c| c.canonical_ctx == ts.canonical_ctx) {
                let _ = orig_set_ctx(tc.real_ctx as *mut c_void);
                let src = orig_st_sync(ts.real_stream as *mut c_void);
                if src != CUDA_SUCCESS {
                    let _ = orig_set_ctx(saved_caller_ctx);
                    return Err(format!("cuStreamSynchronize failed during GPU quiesce: {src}"));
                }
            }
        }
    }

    for tc in &led.contexts {
        let rc_set = orig_set_ctx(tc.real_ctx as *mut c_void);
        if rc_set != CUDA_SUCCESS {
            let _ = orig_set_ctx(saved_caller_ctx);
            return Err(format!("cuCtxSetCurrent failed during GPU quiesce: {rc_set}"));
        }
        let rc_sync = orig_sync();
        if rc_sync != CUDA_SUCCESS {
            let _ = orig_set_ctx(saved_caller_ctx);
            return Err(format!("cuCtxSynchronize failed during GPU quiesce: {rc_sync}"));
        }
    }

    let mut cu_dev: c_int = 0;
    if orig_dev_get(&mut cu_dev, primary_ord) != CUDA_SUCCESS {
        let _ = orig_set_ctx(saved_caller_ctx);
        return Err(format!("cuDeviceGet({primary_ord}) failed"));
    }
    let mut name_buf = [0u8; 128];
    let _ = orig_dev_name(name_buf.as_mut_ptr() as *mut c_char, 128, cu_dev);
    let nul = name_buf
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(name_buf.len());
    let device_name = String::from_utf8_lossy(&name_buf[..nul]).to_string();
    let mut device_uuid = [0u8; 16];
    let _ = orig_dev_uuid(&mut device_uuid, cu_dev);
    let mut compute_major = 0;
    let mut compute_minor = 0;
    let _ = orig_dev_attr(
        &mut compute_major,
        CU_DEVICE_ATTRIBUTE_COMPUTE_CAPABILITY_MAJOR,
        cu_dev,
    );
    let _ = orig_dev_attr(
        &mut compute_minor,
        CU_DEVICE_ATTRIBUTE_COMPUTE_CAPABILITY_MINOR,
        cu_dev,
    );
    let mut driver_version = 0;
    let _ = orig_drv_ver(&mut driver_version);

    if led.vmm_granularity == 0 {
        led.vmm_granularity = query_vmm_granularity_for_device(primary_ord)
            .map_err(|rc| format!("cuMemGetAllocationGranularity failed: {rc}"))?;
    }

    let mut sink = if to_ram {
        GpuPayloadSink::Ram(Vec::new())
    } else {
        let seq = STAGE_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = real_current_pid_fast();
        let payload_stage_path =
            std::env::temp_dir().join(format!("ntcr_gpu_payload_{pid}_{seq}.bin"));
        let meta_stage_path = std::env::temp_dir().join(format!("ntcr_gpu_stage_{pid}_{seq}.meta"));
        let payload_file = File::create(&payload_stage_path)
            .map_err(|e| format!("creating staged GPU payload file failed: {e}"))?;
        GpuPayloadSink::Disk {
            file: payload_file,
            payload_path: payload_stage_path,
            meta_path: meta_stage_path,
        }
    };
    let mut payload_cursor: u64 = 0;
    let mut scratch = vec![0u8; STREAM_IO_SCRATCH_BYTES];

    let mut dtoh_bytes_transferred: u64 = 0;
    let mut immutable_bytes_skipped_dtoh: u64 = 0;
    let mut extent_metas: Vec<GpuVmmExtentMeta> = Vec::with_capacity(led.extents.len());

    for ext in &led.extents {
        let expected_chunks = (ext.size as usize).div_ceil(GPU_CHUNK_BYTES);
        let hint_opt = if parent_session_matches && ext.lineage_id != [0u8; 16] {
            parent_hints.iter().find(|h| {
                h.lineage_id == ext.lineage_id
                    && h.extent_id == ext.extent_id
                    && h.dptr == ext.dptr
                    && h.size == ext.size
                    && h.chunk_digests.len() == expected_chunks
            })
        } else {
            None
        };

        if ext.immutable_sealed {
            if let Some(hint) = hint_opt {
                if hint.immutable_sealed {
                    let mut chunks = Vec::with_capacity(expected_chunks);
                    for (ci, digest) in hint.chunk_digests.iter().enumerate() {
                        let off = (ci * GPU_CHUNK_BYTES) as u64;
                        let clen = ((ext.size - off) as usize).min(GPU_CHUNK_BYTES) as u32;
                        chunks.push(GpuVramChunkMeta {
                            offset: off,
                            len: clen,
                            blake3: *digest,
                            payload_offset: None,
                        });
                    }
                    immutable_bytes_skipped_dtoh += ext.size;
                    extent_metas.push(GpuVmmExtentMeta {
                        extent_id: ext.extent_id,
                        canonical_ctx: ext.canonical_ctx,
                        dptr: ext.dptr,
                        size: ext.size,
                        immutable_sealed: true,
                        is_slab: ext.is_slab,
                        lineage_id: ext.lineage_id,
                        chunks,
                    });
                    continue;
                }
            }
        }

        if let Some(tc) = led.contexts.iter().find(|c| c.canonical_ctx == ext.canonical_ctx) {
            let _ = orig_set_ctx(tc.real_ctx as *mut c_void);
        }

        let mut chunks = Vec::with_capacity(expected_chunks);
        let mut ext_off: u64 = 0;
        let mut chunk_idx: usize = 0;
        while ext_off < ext.size {
            let win_len = ((ext.size - ext_off) as usize).min(STREAM_IO_SCRATCH_BYTES);
            let drc = orig_dtoh(
                scratch.as_mut_ptr() as *mut c_void,
                ext.dptr + ext_off,
                win_len,
            );
            if drc != CUDA_SUCCESS {
                let _ = orig_set_ctx(saved_caller_ctx);
                sink.cleanup_on_err();
                return Err(format!(
                    "cuMemcpyDtoH_v2 failed for extent 0x{:x}+0x{:x} (len={win_len}): {drc}",
                    ext.dptr, ext_off
                ));
            }
            dtoh_bytes_transferred += win_len as u64;

            for slice in scratch[..win_len].chunks(GPU_CHUNK_BYTES) {
                let c_off = (chunk_idx * GPU_CHUNK_BYTES) as u64;
                let digest = *blake3::hash(slice).as_bytes();
                let unchanged = hint_opt
                    .and_then(|h| h.chunk_digests.get(chunk_idx))
                    .map(|prev| *prev == digest)
                    .unwrap_or(false);
                let payload_offset = if unchanged {
                    None
                } else {
                    let poff = payload_cursor;
                    if let Err(e) = sink.write_chunk(slice) {
                        let _ = orig_set_ctx(saved_caller_ctx);
                        sink.cleanup_on_err();
                        return Err(e);
                    }
                    payload_cursor += slice.len() as u64;
                    Some(poff)
                };
                chunks.push(GpuVramChunkMeta {
                    offset: c_off,
                    len: slice.len() as u32,
                    blake3: digest,
                    payload_offset,
                });
                chunk_idx += 1;
            }
            ext_off += win_len as u64;
        }

        extent_metas.push(GpuVmmExtentMeta {
            extent_id: ext.extent_id,
            canonical_ctx: ext.canonical_ctx,
            dptr: ext.dptr,
            size: ext.size,
            immutable_sealed: ext.immutable_sealed,
            is_slab: ext.is_slab,
            lineage_id: ext.lineage_id,
            chunks,
        });
    }

    let mut module_metas: Vec<GpuModuleMeta> = Vec::with_capacity(led.modules.len());
    for tm in &led.modules {
        if let Some(tc) = led.contexts.iter().find(|c| c.canonical_ctx == tm.canonical_ctx) {
            let _ = orig_set_ctx(tc.real_ctx as *mut c_void);
        }
        let mut globals_out = Vec::with_capacity(tm.globals.len());
        if !tm.globals.is_empty() {
            if glob_ptr.is_null() {
                let _ = orig_set_ctx(saved_caller_ctx);
                sink.cleanup_on_err();
                return Err("missing cuModuleGetGlobal_v2 during GPU module global capture".into());
            }
            let orig_glob: CuModuleGetGlobalV2Fn = std::mem::transmute(glob_ptr);
            for (sym, expected_sz) in &tm.globals {
                let cs = CString::new(sym.as_str()).map_err(|_| {
                    let _ = orig_set_ctx(saved_caller_ctx);
                    format!("invalid CUDA global symbol {sym}")
                })?;
                let mut gptr = 0u64;
                let mut gsz = 0usize;
                let grc = orig_glob(&mut gptr, &mut gsz, tm.real_mod as *mut c_void, cs.as_ptr());
                if grc != CUDA_SUCCESS || gptr == 0 || gsz == 0 {
                    let _ = orig_set_ctx(saved_caller_ctx);
                    sink.cleanup_on_err();
                    return Err(format!(
                        "cuModuleGetGlobal_v2({sym}) failed during GPU capture: {grc}"
                    ));
                }
                if (*expected_sz as usize) != 0 && gsz != (*expected_sz as usize) {
                    let _ = orig_set_ctx(saved_caller_ctx);
                    sink.cleanup_on_err();
                    return Err(format!(
                        "CUDA global {sym} size changed ({gsz} != {expected_sz})"
                    ));
                }
                let mut gbytes = vec![0u8; gsz];
                let drc = orig_dtoh(gbytes.as_mut_ptr() as *mut c_void, gptr, gsz);
                if drc != CUDA_SUCCESS {
                    let _ = orig_set_ctx(saved_caller_ctx);
                    sink.cleanup_on_err();
                    return Err(format!(
                        "cuMemcpyDtoH_v2(global {sym}) failed during GPU capture: {drc}"
                    ));
                }
                dtoh_bytes_transferred += gsz as u64;
                globals_out.push(GpuGlobalVarMeta {
                    symbol: sym.clone(),
                    size: gsz as u64,
                    bytes: gbytes,
                });
            }
        }
        module_metas.push(GpuModuleMeta {
            canonical_mod: tm.canonical_mod,
            canonical_ctx: tm.canonical_ctx,
            image_bytes: tm.image_bytes.clone(),
            functions: tm
                .functions
                .iter()
                .map(|(cfn, _, name)| (*cfn, name.clone()))
                .collect(),
            globals: globals_out,
        });
    }

    let stream_metas: Vec<GpuStreamMeta> = led
        .streams
        .iter()
        .map(|s| GpuStreamMeta {
            canonical_stream: s.canonical_stream,
            canonical_ctx: s.canonical_ctx,
            flags: s.flags,
            priority: s.priority,
        })
        .collect();

    let mut event_metas: Vec<GpuEventMeta> = Vec::with_capacity(led.events.len());
    for ev in &led.events {
        let mut recorded_complete = ev.ever_recorded;
        if !ev_query_ptr.is_null() {
            let orig_ev_q: CuEventQueryFn = std::mem::transmute(ev_query_ptr);
            let qrc = orig_ev_q(ev.real_event as *mut c_void);
            if qrc == CUDA_ERROR_NOT_READY {
                let _ = orig_set_ctx(saved_caller_ctx);
                sink.cleanup_on_err();
                return Err("CUDA event still not ready after context synchronization".into());
            }
            if qrc == CUDA_SUCCESS && ev.ever_recorded {
                recorded_complete = true;
            }
        }
        event_metas.push(GpuEventMeta {
            canonical_event: ev.canonical_event,
            canonical_ctx: ev.canonical_ctx,
            flags: ev.flags,
            recorded_complete,
        });
    }

    let ctx_records: Vec<GpuContextRecord> = led
        .contexts
        .iter()
        .map(|c| GpuContextRecord {
            canonical_ctx: c.canonical_ctx,
            device_ordinal: c.device_ordinal,
            is_primary: c.is_primary,
            flags: c.flags,
            primary_refcount: c.primary_refcount,
        })
        .collect();

    let sub_records: Vec<GpuSubAllocRecord> = led
        .suballocations
        .iter()
        .map(|s| GpuSubAllocRecord {
            user_dptr: s.user_dptr,
            user_size: s.user_size,
            extent_id: s.extent_id,
            offset_in_extent: s.offset_in_extent,
        })
        .collect();

    let thread_ctx_stacks: Vec<(u32, Vec<u64>)> = led
        .thread_ctx_stacks
        .as_ref()
        .map(|m| {
            let mut v: Vec<(u32, Vec<u64>)> = m
                .iter()
                .filter(|(_, st)| !st.is_empty())
                .map(|(&t, st)| (t, st.clone()))
                .collect();
            v.sort_unstable_by_key(|x| x.0);
            v
        })
        .unwrap_or_default();

    let _ = orig_set_ctx(saved_caller_ctx);

    let state = GpuCheckpointState {
        device_name,
        device_uuid,
        compute_major,
        compute_minor,
        driver_version,
        vmm_granularity: led.vmm_granularity,
        vmm_arena_cursor: led.vmm_arena_cursor,
        active_canonical_ctx: led.active_canonical_ctx,
        session_lineage_id: led.session_lineage_id,
        free_vmm_ranges: led.free_vmm_ranges.clone(),
        thread_ctx_stacks,
        contexts: ctx_records,
        extents: extent_metas,
        suballocations: sub_records,
        modules: module_metas,
        streams: stream_metas,
        events: event_metas,
        gpu_payload_section_id: None,
        dtoh_bytes_transferred,
        immutable_bytes_skipped_dtoh,
    };

    let meta_bytes = bincode::serialize(&state)
        .map_err(|e| format!("serializing staged GPU metadata failed: {e}"))?;

    match sink {
        GpuPayloadSink::Ram(payload_bytes) => Ok(Some(GpuStageOutput::Ram {
            meta_bytes,
            payload_bytes,
        })),
        GpuPayloadSink::Disk {
            mut file,
            payload_path,
            meta_path,
        } => {
            let _ = file.flush();
            drop(file);
            if let Err(e) = std::fs::write(&meta_path, &meta_bytes) {
                let _ = std::fs::remove_file(&payload_path);
                return Err(format!("writing staged GPU metadata failed: {e}"));
            }
            let meta_str = meta_path.display().to_string();
            let payload_str = payload_path.display().to_string();
            if let Some(prev) = led.staged_file.replace(meta_str.clone()) {
                let _ = std::fs::remove_file(prev);
            }
            if let Some(prev_p) = led.staged_payload_file.replace(payload_str) {
                let _ = std::fs::remove_file(prev_p);
            }
            Ok(Some(GpuStageOutput::Disk(meta_str)))
        }
    }
}

pub unsafe fn relocate_shared_gpu_nt_handles_above_watermark(
    max_pinned_slot: u64,
    local_spacers: &mut Vec<HANDLE>,
    shm_inline_override: Option<&[u8]>,
) -> Result<Vec<SharedGpuExtentSpec>, String> {
    let _g = ReentrancyGuard::force_enter();
    let raw = if let Some(ovr) = shm_inline_override.filter(|b| !b.is_empty()) {
        ovr.to_vec()
    } else if let Ok(inline) = std::env::var(ENV_GPU_SHARED_EXTENTS_INLINE) {
        if inline.trim().is_empty() {
            return Ok(Vec::new());
        }
        inline.into_bytes()
    } else if let Ok(path) = std::env::var(ENV_GPU_SHARED_EXTENTS_FILE) {
        if path.trim().is_empty() {
            return Ok(Vec::new());
        }
        let b = std::fs::read(&path)
            .map_err(|e| format!("reading shared GPU extent spec file {path} failed: {e}"))?;
        let _ = std::fs::remove_file(&path);
        b
    } else {
        return Ok(Vec::new());
    };
    let mut specs: Vec<SharedGpuExtentSpec> = serde_json::from_slice(&raw)
        .map_err(|e| format!("parsing shared GPU extent specs failed: {e}"))?;
    for spec in &mut specs {
        if let SharedGpuHandleKind::Win32NtHandle {
            ref mut duplicated_handle_value,
        } = spec.handle
        {
            let orig_val = *duplicated_handle_value;
            if orig_val != 0 && orig_val <= max_pinned_slot {
                let mut relocated = 0u64;
                for _ in 0..512 {
                    let mut dup = HANDLE::default();
                    let ok = DuplicateHandle(
                        GetCurrentProcess(),
                        HANDLE(orig_val as usize as *mut c_void),
                        GetCurrentProcess(),
                        &mut dup,
                        0,
                        false,
                        DUPLICATE_SAME_ACCESS,
                    )
                    .is_ok();
                    if !ok || dup.is_invalid() {
                        break;
                    }
                    let dval = dup.0 as u64;
                    if dval > max_pinned_slot {
                        relocated = dval;
                        break;
                    }
                    local_spacers.push(dup);
                }
                if relocated != 0 {
                    let _ = CloseHandle(HANDLE(orig_val as usize as *mut c_void));
                    *duplicated_handle_value = relocated;
                }
            }
        }
    }
    Ok(specs)
}

unsafe fn stream_extent_from_chain_to_vram(
    chain: &[(PathBuf, VerifiedImage)],
    open_files: &mut [Option<(File, u64, u64)>],
    target_ext: &GpuVmmExtentMeta,
    orig_htod: CuMemcpyHtoDV2Fn,
    dst_dptr: u64,
    scratch: &mut Vec<u8>,
) -> Result<(), String> {
    let mut cursor = 0u64;
    for chunk in &target_ext.chunks {
        if chunk.offset != cursor {
            return Err(format!(
                "non-contiguous GPU VRAM chunk offset {} (expected {}) in extent {}",
                chunk.offset, cursor, target_ext.extent_id
            ));
        }
        let clen = chunk.len as usize;
        let end = chunk
            .offset
            .checked_add(chunk.len as u64)
            .ok_or_else(|| "GPU chunk offset overflow".to_string())?;
        if end > target_ext.size {
            return Err(format!(
                "GPU chunk exceeds extent {} size {}",
                target_ext.extent_id, target_ext.size
            ));
        }
        if scratch.len() < clen {
            scratch.resize(clen, 0);
        }

        let mut found = false;
        for idx in (0..chain.len()).rev() {
            let (ref img_path, ref img) = chain[idx];
            let Some(ref gs) = img.metadata.gpu_state else {
                continue;
            };
            let Some(anc_ext) = gs
                .extents
                .iter()
                .find(|e| e.extent_id == target_ext.extent_id && e.dptr == target_ext.dptr)
            else {
                continue;
            };
            let Some(anc_chunk) = anc_ext.chunks.iter().find(|c| c.offset == chunk.offset) else {
                continue;
            };
            let Some(poff) = anc_chunk.payload_offset else {
                continue;
            };
            let Some(sec_id) = gs.gpu_payload_section_id else {
                return Err(format!(
                    "missing gpu_payload_section_id in {}",
                    img_path.display()
                ));
            };
            if open_files[idx].is_none() {
                let (sec_off, sec_len) = locate_section_file_span(&img.toc, sec_id)
                    .map_err(|e| format!("locating GpuVramPayload in {}: {e}", img_path.display()))?;
                let f = File::open(img_path)
                    .map_err(|e| format!("opening {} for GPU restore: {e}", img_path.display()))?;
                open_files[idx] = Some((f, sec_off, sec_len));
            }
            let (ref mut f, sec_off, sec_len) = *open_files[idx].as_mut().unwrap();
            if poff.saturating_add(chunk.len as u64) > sec_len {
                return Err(format!(
                    "truncated GpuVramPayload chunk in {}",
                    img_path.display()
                ));
            }
            f.seek(SeekFrom::Start(sec_off + poff))
                .map_err(|e| format!("seeking GpuVramPayload in {}: {e}", img_path.display()))?;
            let slice = &mut scratch[..clen];
            f.read_exact(slice)
                .map_err(|e| format!("reading GpuVramPayload in {}: {e}", img_path.display()))?;
            if *blake3::hash(slice).as_bytes() != chunk.blake3 {
                return Err(format!(
                    "BLAKE3 integrity mismatch on GPU VRAM chunk at extent 0x{:x}+0x{:x}",
                    target_ext.dptr, chunk.offset
                ));
            }
            let urc = orig_htod(
                dst_dptr + chunk.offset,
                slice.as_ptr() as *const c_void,
                clen,
            );
            if urc != CUDA_SUCCESS {
                return Err(format!(
                    "cuMemcpyHtoD_v2 failed at 0x{:x}+0x{:x}: {urc}",
                    dst_dptr, chunk.offset
                ));
            }
            found = true;
            break;
        }
        if !found {
            return Err(format!(
                "missing backing payload in checkpoint chain for GPU extent 0x{:x}+0x{:x}",
                target_ext.dptr, chunk.offset
            ));
        }
        cursor += chunk.len as u64;
    }
    if cursor != target_ext.size {
        return Err(format!(
            "incomplete GPU VRAM chunk coverage ({} != {}) for extent 0x{:x}",
            cursor, target_ext.size, target_ext.dptr
        ));
    }
    Ok(())
}

struct RehydrateGateGuard {
    handle: Option<HANDLE>,
    owned: bool,
}

impl RehydrateGateGuard {
    unsafe fn acquire() -> Self {
        let Ok(mtx) = CreateMutexW(None, false, w!(r"Local\ntcr_cuda_rehydrate_gate")) else {
            return Self {
                handle: None,
                owned: false,
            };
        };
        let rc = WaitForSingleObject(mtx, 45_000);
        let owned = rc == WAIT_OBJECT_0 || rc == WAIT_ABANDONED;
        Self {
            handle: Some(mtx),
            owned,
        }
    }
}

impl Drop for RehydrateGateGuard {
    fn drop(&mut self) {
        if let Some(h) = self.handle.take() {
            unsafe {
                if self.owned {
                    let _ = ReleaseMutex(h);
                }
                let _ = CloseHandle(h);
            }
        }
    }
}

unsafe fn stream_extent_from_blob_to_vram(
    payload_blob: &[u8],
    target_ext: &GpuVmmExtentMeta,
    orig_htod: CuMemcpyHtoDV2Fn,
    dst_dptr: u64,
) -> Result<(), String> {
    let mut cursor = 0u64;
    for chunk in &target_ext.chunks {
        if chunk.offset != cursor {
            return Err(format!(
                "non-contiguous GPU VRAM chunk offset {} (expected {}) in extent {}",
                chunk.offset, cursor, target_ext.extent_id
            ));
        }
        let clen = chunk.len as usize;
        let end = chunk
            .offset
            .checked_add(chunk.len as u64)
            .ok_or_else(|| "GPU chunk offset overflow".to_string())?;
        if end > target_ext.size {
            return Err(format!(
                "GPU chunk exceeds extent {} size {}",
                target_ext.extent_id, target_ext.size
            ));
        }
        let Some(poff) = chunk.payload_offset else {
            return Err(format!(
                "missing in-memory payload offset for GPU extent 0x{:x}+0x{:x}",
                target_ext.dptr, chunk.offset
            ));
        };
        let pstart = poff as usize;
        let pend = pstart
            .checked_add(clen)
            .ok_or_else(|| "GPU payload slice overflow".to_string())?;
        if pend > payload_blob.len() {
            return Err(format!(
                "truncated in-memory GPU payload for extent 0x{:x}+0x{:x}",
                target_ext.dptr, chunk.offset
            ));
        }
        let slice = &payload_blob[pstart..pend];
        if *blake3::hash(slice).as_bytes() != chunk.blake3 {
            return Err(format!(
                "BLAKE3 integrity mismatch on migrated GPU VRAM chunk at 0x{:x}+0x{:x}",
                target_ext.dptr, chunk.offset
            ));
        }
        let urc = orig_htod(
            dst_dptr + chunk.offset,
            slice.as_ptr() as *const c_void,
            clen,
        );
        if urc != CUDA_SUCCESS {
            return Err(format!(
                "cuMemcpyHtoD_v2 failed at 0x{:x}+0x{:x}: {urc}",
                dst_dptr, chunk.offset
            ));
        }
        cursor += chunk.len as u64;
    }
    if cursor != target_ext.size {
        return Err(format!(
            "incomplete migrated GPU extent 0x{:x}: restored {cursor} of {} bytes",
            target_ext.dptr, target_ext.size
        ));
    }
    Ok(())
}

pub unsafe fn rehydrate_cuda_state_inproc(
    chain: &[(PathBuf, VerifiedImage)],
    shared_specs: &[SharedGpuExtentSpec],
) -> Result<(usize, u64), String> {
    let Some((_, leaf_img)) = chain.last() else {
        return Ok((0, 0));
    };
    let Some(ref gs) = leaf_img.metadata.gpu_state else {
        return Ok((0, 0));
    };
    rehydrate_cuda_state_core(gs, Some(chain), None, shared_specs)
}

pub unsafe fn rehydrate_cuda_state_inproc_from_memory(
    gs: &GpuCheckpointState,
    mutable_payload: &[u8],
    shared_specs: &[SharedGpuExtentSpec],
) -> Result<(usize, u64), String> {
    rehydrate_cuda_state_core(gs, None, Some(mutable_payload), shared_specs)
}

unsafe fn rehydrate_cuda_state_core(
    gs: &GpuCheckpointState,
    chain_opt: Option<&[(PathBuf, VerifiedImage)]>,
    mem_payload_opt: Option<&[u8]>,
    shared_specs: &[SharedGpuExtentSpec],
) -> Result<(usize, u64), String> {

    let _g = ReentrancyGuard::force_enter();
    let _vm_tag = CudaDriverCallGuard::enter();
    let _rehydrate_gate = RehydrateGateGuard::acquire();
    let nvcuda = LoadLibraryW(w!(r"C:\Windows\System32\nvcuda.dll"))
        .or_else(|_| LoadLibraryW(w!("nvcuda.dll")))
        .map_err(|e| format!("unable to load nvcuda.dll for GPU restore: {e}"))?;
    if nvcuda.is_invalid() || nvcuda.0.is_null() {
        return Err("nvcuda.dll returned invalid module handle during GPU restore".into());
    }
    refresh_module_alloc_ranges();
    install_nvcuda_hooks(nvcuda);
    if !CUDA_REQUIRED_HOOKS_OK.load(Ordering::Acquire) {
        let detail = CUDA_LEDGER
            .lock()
            .ok()
            .and_then(|g| g.unsupported_reason.clone())
            .unwrap_or_else(|| "unknown hook error".into());
        return Err(format!(
            "failed installing required nvcuda.dll hooks during GPU restore ({detail})"
        ));
    }

    let init_ptr = ORIG_CU_INIT.load(Ordering::Acquire);
    let dev_get_ptr = ORIG_CU_DEVICE_GET.load(Ordering::Acquire);
    let dev_uuid_ptr = ORIG_CU_DEVICE_GET_UUID.load(Ordering::Acquire);
    let dev_attr_ptr = ORIG_CU_DEVICE_GET_ATTRIBUTE.load(Ordering::Acquire);
    let prim_ret_ptr = ORIG_CU_PRIMARY_CTX_RETAIN.load(Ordering::Acquire);
    let ctx_create_ptr = ORIG_CU_CTX_CREATE_V2.load(Ordering::Acquire);
    let ctx_set_ptr = ORIG_CU_CTX_SET_CURRENT.load(Ordering::Acquire);
    let ctx_sync_ptr = ORIG_CU_CTX_SYNCHRONIZE.load(Ordering::Acquire);
    let res_ptr = ORIG_CU_MEM_ADDRESS_RESERVE.load(Ordering::Acquire);
    let free_ptr = ORIG_CU_MEM_ADDRESS_FREE.load(Ordering::Acquire);
    let create_ptr = ORIG_CU_MEM_CREATE.load(Ordering::Acquire);
    let rel_ptr = ORIG_CU_MEM_RELEASE.load(Ordering::Acquire);
    let map_ptr = ORIG_CU_MEM_MAP.load(Ordering::Acquire);
    let unmap_ptr = ORIG_CU_MEM_UNMAP.load(Ordering::Acquire);
    let acc_ptr = ORIG_CU_MEM_SET_ACCESS.load(Ordering::Acquire);
    let imp_ptr = ORIG_CU_MEM_IMPORT_SHAREABLE.load(Ordering::Acquire);
    let htod_ptr = ORIG_CU_MEMCPY_HTOD_V2.load(Ordering::Acquire);
    let mod_load_ptr = ORIG_CU_MODULE_LOAD_DATA.load(Ordering::Acquire);
    let mod_fn_ptr = ORIG_CU_MODULE_GET_FUNCTION.load(Ordering::Acquire);
    let mod_glob_ptr = ORIG_CU_MODULE_GET_GLOBAL_V2.load(Ordering::Acquire);
    let st_prio_ptr = ORIG_CU_STREAM_CREATE_WITH_PRIO.load(Ordering::Acquire);
    let ev_create_ptr = ORIG_CU_EVENT_CREATE.load(Ordering::Acquire);
    let ev_rec_ptr = ORIG_CU_EVENT_RECORD.load(Ordering::Acquire);
    let ev_sync_ptr = ORIG_CU_EVENT_SYNCHRONIZE.load(Ordering::Acquire);

    if init_ptr.is_null()
        || dev_get_ptr.is_null()
        || dev_uuid_ptr.is_null()
        || dev_attr_ptr.is_null()
        || ctx_create_ptr.is_null()
        || ctx_set_ptr.is_null()
        || ctx_sync_ptr.is_null()
        || res_ptr.is_null()
        || free_ptr.is_null()
        || create_ptr.is_null()
        || rel_ptr.is_null()
        || map_ptr.is_null()
        || unmap_ptr.is_null()
        || acc_ptr.is_null()
        || htod_ptr.is_null()
        || mod_load_ptr.is_null()
        || mod_fn_ptr.is_null()
    {
        return Err("missing required nvcuda.dll VMM symbols for GPU restore".into());
    }

    let orig_init: CuInitFn = std::mem::transmute(init_ptr);
    let orig_dev_get: CuDeviceGetFn = std::mem::transmute(dev_get_ptr);
    let orig_dev_uuid: CuDeviceGetUuidFn = std::mem::transmute(dev_uuid_ptr);
    let orig_dev_attr: CuDeviceGetAttributeFn = std::mem::transmute(dev_attr_ptr);
    let orig_ctx_create: CuCtxCreateV2Fn = std::mem::transmute(ctx_create_ptr);
    let orig_ctx_set: CuCtxSetCurrentFn = std::mem::transmute(ctx_set_ptr);
    let orig_ctx_sync: CuCtxSynchronizeFn = std::mem::transmute(ctx_sync_ptr);
    let orig_reserve: CuMemAddressReserveFn = std::mem::transmute(res_ptr);
    let orig_addr_free: CuMemAddressFreeFn = std::mem::transmute(free_ptr);
    let orig_mem_create: CuMemCreateFn = std::mem::transmute(create_ptr);
    let orig_mem_rel: CuMemReleaseFn = std::mem::transmute(rel_ptr);
    let orig_mem_map: CuMemMapFn = std::mem::transmute(map_ptr);
    let orig_mem_unmap: CuMemUnmapFn = std::mem::transmute(unmap_ptr);
    let orig_mem_acc: CuMemSetAccessFn = std::mem::transmute(acc_ptr);
    let orig_htod: CuMemcpyHtoDV2Fn = std::mem::transmute(htod_ptr);
    let orig_mod_load: CuModuleLoadDataFn = std::mem::transmute(mod_load_ptr);
    let orig_mod_fn: CuModuleGetFunctionFn = std::mem::transmute(mod_fn_ptr);

    let mut irc = orig_init(0);
    if irc == CUDA_ERROR_OUT_OF_MEMORY {
        for attempt in 0..8u32 {
            Sleep(20 + attempt * 15);
            irc = orig_init(0);
            if irc != CUDA_ERROR_OUT_OF_MEMORY {
                break;
            }
        }
    }
    if irc != CUDA_SUCCESS {
        return Err(format!("cuInit(0) failed during GPU restore: {irc}"));
    }

    let mut led = CUDA_LEDGER
        .lock()
        .map_err(|_| "CUDA ledger poisoned during restore".to_string())?;
    *led = CudaRuntimeLedger::new();
    led.initialized = true;
    led.session_lineage_id = gs.session_lineage_id;
    led.ensure_session_lineage();
    led.vmm_granularity = gs.vmm_granularity;
    led.vmm_arena_cursor = gs.vmm_arena_cursor.max(CUDA_VMM_ARENA_BASE);
    led.free_vmm_ranges = gs
        .free_vmm_ranges
        .iter()
        .copied()
        .filter(|&(b, s)| {
            s > 0 && b >= CUDA_VMM_ARENA_BASE && b.saturating_add(s) <= CUDA_VMM_ARENA_END
        })
        .collect();

    let mut ctx_real_by_canon: HashMap<u64, (usize, i32)> = HashMap::new();
    for crec in &gs.contexts {
        let mut cu_dev: c_int = 0;
        let drc = orig_dev_get(&mut cu_dev, crec.device_ordinal);
        if drc != CUDA_SUCCESS {
            return Err(format!(
                "cuDeviceGet({}) failed during restore: {drc}",
                crec.device_ordinal
            ));
        }
        let mut vmm_sup = 0;
        let _ = orig_dev_attr(
            &mut vmm_sup,
            CU_DEVICE_ATTRIBUTE_VIRTUAL_MEMORY_MANAGEMENT_SUPPORTED,
            cu_dev,
        );
        if vmm_sup == 0 {
            return Err("target GPU does not support CUDA Virtual Memory Management".into());
        }
        if gs.device_uuid != [0u8; 16] {
            let mut cur_uuid = [0u8; 16];
            if orig_dev_uuid(&mut cur_uuid, cu_dev) == CUDA_SUCCESS && cur_uuid != gs.device_uuid {
                let portable_ok = std::env::var(ntcr_ipc::ENV_ALLOW_PORTABLE_CUDA)
                    .map(|v| v == "1")
                    .unwrap_or(false)
                    && gs
                        .modules
                        .iter()
                        .all(|m| is_portable_ptx_image(&m.image_bytes));
                if !portable_ok {
                    return Err("host GPU UUID does not match checkpointed GPU UUID".into());
                }
            }
        }

        let target_refcount = if crec.is_primary {
            crec.primary_refcount.max(1)
        } else {
            0
        };
        let mut real_ctx: *mut c_void = null_mut();
        let crc = if crec.is_primary && !prim_ret_ptr.is_null() {
            let orig_prim: CuDevicePrimaryCtxRetainFn = std::mem::transmute(prim_ret_ptr);
            let mut r = CUDA_SUCCESS;
            for _ in 0..target_refcount {
                r = orig_prim(&mut real_ctx, cu_dev);
                if r != CUDA_SUCCESS {
                    break;
                }
            }
            if r == CUDA_SUCCESS {
                let _ = orig_ctx_set(real_ctx);
            }
            r
        } else {
            orig_ctx_create(&mut real_ctx, crec.flags, cu_dev)
        };
        if crc != CUDA_SUCCESS || real_ctx.is_null() {
            return Err(format!("recreating CUDA context failed: {crc}"));
        }

        let seq = crec.canonical_ctx & !CANON_MASK;
        if seq >= led.next_ctx_seq {
            led.next_ctx_seq = seq + 1;
        }
        ctx_real_by_canon.insert(crec.canonical_ctx, (real_ctx as usize, cu_dev));
        led.contexts.push(TrackedContext {
            canonical_ctx: crec.canonical_ctx,
            real_ctx: real_ctx as usize,
            device_ordinal: cu_dev,
            is_primary: crec.is_primary,
            flags: crec.flags,
            primary_refcount: target_refcount,
        });
    }

    let dev0 = led.contexts.first().map(|c| c.device_ordinal).unwrap_or(0);
    let host_gran = query_vmm_granularity_for_device(dev0)
        .map_err(|rc| format!("cuMemGetAllocationGranularity failed: {rc}"))?;
    let gran = if gs.vmm_granularity != 0 {
        if host_gran != 0 && (gs.vmm_granularity % host_gran != 0) {
            for ext in &gs.extents {
                if ext.size % host_gran != 0 || ext.dptr % host_gran != 0 {
                    return Err(format!(
                        "GPU extent 0x{:x} (size=0x{:x}) incompatible with destination VMM granularity 0x{:x}",
                        ext.dptr, ext.size, host_gran
                    ));
                }
            }
        }
        gs.vmm_granularity.max(host_gran)
    } else {
        host_gran
    };
    led.vmm_granularity = gran;

    let chain_len = chain_opt.map(|c| c.len()).unwrap_or(0);
    let mut open_files: Vec<Option<(File, u64, u64)>> =
        (0..chain_len).map(|_| None).collect();
    let mut scratch = vec![0u8; GPU_CHUNK_BYTES];
    let mut shared_imported_extents = 0usize;
    let mut shared_imported_bytes = 0u64;

    for ext in &gs.extents {
        let Some(&(real_ctx, dev_ord)) = ctx_real_by_canon.get(&ext.canonical_ctx) else {
            return Err(format!(
                "missing context 0x{:x} for GPU extent {}",
                ext.canonical_ctx, ext.extent_id
            ));
        };
        let src = orig_ctx_set(real_ctx as *mut c_void);
        if src != CUDA_SUCCESS {
            return Err(format!("cuCtxSetCurrent failed before VMM map: {src}"));
        }

        let mut got_dptr = 0u64;
        let rrc = orig_reserve(
            &mut got_dptr,
            ext.size as usize,
            gran as usize,
            ext.dptr,
            0,
        );
        if rrc != CUDA_SUCCESS || got_dptr != ext.dptr {
            if rrc == CUDA_SUCCESS && got_dptr != 0 {
                let _ = orig_addr_free(got_dptr, ext.size as usize);
            }
            return Err(format!(
                "exact GPUVA reservation collision at 0x{:x} (rc={rrc}, got=0x{got_dptr:x})",
                ext.dptr
            ));
        }

        let shared_opt = shared_specs
            .iter()
            .find(|s| s.extent_id == ext.extent_id && s.dptr == ext.dptr && s.size == ext.size);

        let phys = if let Some(shared) = shared_opt {
            if imp_ptr.is_null() {
                let _ = orig_addr_free(got_dptr, ext.size as usize);
                return Err("missing cuMemImportFromShareableHandle for shared GPU fork".into());
            }
            let orig_import: CuMemImportFromShareableHandleFn = std::mem::transmute(imp_ptr);
            let mut imported_phys = 0u64;
            let imp_rc = match shared.handle {
                SharedGpuHandleKind::Win32NtHandle {
                    duplicated_handle_value,
                } => {
                    let rc = orig_import(
                        &mut imported_phys,
                        duplicated_handle_value as usize as *mut c_void,
                        CU_MEM_HANDLE_TYPE_WIN32,
                    );
                    let _ = CloseHandle(HANDLE(duplicated_handle_value as usize as *mut c_void));
                    rc
                }
                SharedGpuHandleKind::Win32KmtHandle { kmt_handle } => orig_import(
                    &mut imported_phys,
                    kmt_handle as usize as *mut c_void,
                    CU_MEM_HANDLE_TYPE_WIN32_KMT,
                ),
            };
            if imp_rc != CUDA_SUCCESS {
                let _ = orig_addr_free(got_dptr, ext.size as usize);
                return Err(format!(
                    "cuMemImportFromShareableHandle failed for shared extent 0x{:x}: {imp_rc}",
                    ext.dptr
                ));
            }
            let mrc = orig_mem_map(got_dptr, ext.size as usize, 0, imported_phys, 0);
            if mrc != CUDA_SUCCESS {
                let _ = orig_mem_rel(imported_phys);
                let _ = orig_addr_free(got_dptr, ext.size as usize);
                return Err(format!("cuMemMap(shared) failed at 0x{:x}: {mrc}", ext.dptr));
            }
            let ro_acc = CuMemAccessDesc {
                location: CuMemLocation {
                    loc_type: CU_MEM_LOCATION_TYPE_DEVICE,
                    id: dev_ord,
                },
                flags: CU_MEM_ACCESS_FLAGS_PROT_READ,
            };
            let arc = orig_mem_acc(got_dptr, ext.size as usize, &ro_acc, 1);
            if arc != CUDA_SUCCESS {
                let _ = orig_mem_unmap(got_dptr, ext.size as usize);
                let _ = orig_mem_rel(imported_phys);
                let _ = orig_addr_free(got_dptr, ext.size as usize);
                return Err(format!(
                    "cuMemSetAccess(PROT_READ shared) failed at 0x{:x}: {arc}",
                    ext.dptr
                ));
            }
            let s_rc = orig_ctx_sync();
            if s_rc != CUDA_SUCCESS {
                let _ = orig_mem_unmap(got_dptr, ext.size as usize);
                let _ = orig_mem_rel(imported_phys);
                let _ = orig_addr_free(got_dptr, ext.size as usize);
                return Err(format!("cuCtxSynchronize(shared) failed: {s_rc}"));
            }
            shared_imported_extents += 1;
            shared_imported_bytes += ext.size;
            imported_phys
        } else {
            let prop = CuMemAllocationPropRaw::device_pinned(dev_ord, CU_MEM_HANDLE_TYPE_NONE);
            let mut new_phys = 0u64;
            let crc = orig_mem_create(&mut new_phys, ext.size as usize, &prop, 0);
            if crc != CUDA_SUCCESS {
                let _ = orig_addr_free(got_dptr, ext.size as usize);
                return Err(format!("cuMemCreate failed at 0x{:x}: {crc}", ext.dptr));
            }
            let mrc = orig_mem_map(got_dptr, ext.size as usize, 0, new_phys, 0);
            if mrc != CUDA_SUCCESS {
                let _ = orig_mem_rel(new_phys);
                let _ = orig_addr_free(got_dptr, ext.size as usize);
                return Err(format!("cuMemMap failed at 0x{:x}: {mrc}", ext.dptr));
            }
            let rw_acc = CuMemAccessDesc {
                location: CuMemLocation {
                    loc_type: CU_MEM_LOCATION_TYPE_DEVICE,
                    id: dev_ord,
                },
                flags: CU_MEM_ACCESS_FLAGS_PROT_READWRITE,
            };
            let arc = orig_mem_acc(got_dptr, ext.size as usize, &rw_acc, 1);
            if arc != CUDA_SUCCESS {
                let _ = orig_mem_unmap(got_dptr, ext.size as usize);
                let _ = orig_mem_rel(new_phys);
                let _ = orig_addr_free(got_dptr, ext.size as usize);
                return Err(format!("cuMemSetAccess(RW) failed at 0x{:x}: {arc}", ext.dptr));
            }

            let stream_res = if let Some(blob) = mem_payload_opt {
                stream_extent_from_blob_to_vram(blob, ext, orig_htod, got_dptr)
            } else if let Some(chain) = chain_opt {
                stream_extent_from_chain_to_vram(
                    chain,
                    &mut open_files,
                    ext,
                    orig_htod,
                    got_dptr,
                    &mut scratch,
                )
            } else {
                Err("no GPU payload source supplied".into())
            };
            if let Err(e) = stream_res {
                let _ = orig_mem_unmap(got_dptr, ext.size as usize);
                let _ = orig_mem_rel(new_phys);
                let _ = orig_addr_free(got_dptr, ext.size as usize);
                return Err(e);
            }
            let sync1 = orig_ctx_sync();
            if sync1 != CUDA_SUCCESS {
                let _ = orig_mem_unmap(got_dptr, ext.size as usize);
                let _ = orig_mem_rel(new_phys);
                let _ = orig_addr_free(got_dptr, ext.size as usize);
                return Err(format!("cuCtxSynchronize after HtoD failed: {sync1}"));
            }
            if ext.immutable_sealed {
                let ro_acc = CuMemAccessDesc {
                    location: CuMemLocation {
                        loc_type: CU_MEM_LOCATION_TYPE_DEVICE,
                        id: dev_ord,
                    },
                    flags: CU_MEM_ACCESS_FLAGS_PROT_READ,
                };
                let ro_rc = orig_mem_acc(got_dptr, ext.size as usize, &ro_acc, 1);
                if ro_rc != CUDA_SUCCESS {
                    let _ = orig_mem_unmap(got_dptr, ext.size as usize);
                    let _ = orig_mem_rel(new_phys);
                    let _ = orig_addr_free(got_dptr, ext.size as usize);
                    return Err(format!(
                        "cuMemSetAccess(PROT_READ) failed at 0x{:x}: {ro_rc}",
                        ext.dptr
                    ));
                }
                let sync2 = orig_ctx_sync();
                if sync2 != CUDA_SUCCESS {
                    let _ = orig_mem_unmap(got_dptr, ext.size as usize);
                    let _ = orig_mem_rel(new_phys);
                    let _ = orig_addr_free(got_dptr, ext.size as usize);
                    return Err(format!("cuCtxSynchronize after PROT_READ failed: {sync2}"));
                }
            }
            new_phys
        };

        if ext.extent_id >= led.next_extent_id {
            led.next_extent_id = ext.extent_id + 1;
        }
        led.vmm_arena_cursor = led.vmm_arena_cursor.max(ext.dptr + ext.size);
        let mut lin = ext.lineage_id;
        if lin == [0u8; 16] {
            let _ = csprng_bytes(&mut lin);
        }
        led.extents.push(TrackedExtent {
            extent_id: ext.extent_id,
            canonical_ctx: ext.canonical_ctx,
            device_ordinal: dev_ord,
            dptr: ext.dptr,
            size: ext.size,
            phys_handle: phys,
            immutable_sealed: ext.immutable_sealed,
            is_slab: ext.is_slab,
            lineage_id: lin,
        });
    }

    if shared_imported_extents != shared_specs.len() {
        return Err(format!(
            "imported {} of {} brokered shared GPU extents",
            shared_imported_extents,
            shared_specs.len()
        ));
    }

    for sub in &gs.suballocations {
        let is_slab = led
            .extents
            .iter()
            .find(|e| e.extent_id == sub.extent_id)
            .map(|e| e.is_slab)
            .unwrap_or(true);
        let span = if is_slab {
            sub.user_size.div_ceil(SUBALLOC_ALIGN) * SUBALLOC_ALIGN
        } else {
            sub.user_size.div_ceil(gran) * gran
        };
        led.suballocations.push(TrackedSubAlloc {
            user_dptr: sub.user_dptr,
            user_size: sub.user_size,
            alloc_span: span,
            extent_id: sub.extent_id,
            offset_in_extent: sub.offset_in_extent,
        });
    }

    for mmeta in &gs.modules {
        let Some(&(real_ctx, _)) = ctx_real_by_canon.get(&mmeta.canonical_ctx) else {
            return Err(format!(
                "missing context 0x{:x} for CUDA module 0x{:x}",
                mmeta.canonical_ctx, mmeta.canonical_mod
            ));
        };
        let _ = orig_ctx_set(real_ctx as *mut c_void);
        let mut real_mod: *mut c_void = null_mut();
        let lrc = orig_mod_load(&mut real_mod, mmeta.image_bytes.as_ptr() as *const c_void);
        if lrc != CUDA_SUCCESS || real_mod.is_null() {
            return Err(format!("cuModuleLoadData failed during GPU restore: {lrc}"));
        }
        let mseq = mmeta.canonical_mod & !CANON_MASK;
        if mseq >= led.next_mod_seq {
            led.next_mod_seq = mseq + 1;
        }
        let mut fns_restored = Vec::with_capacity(mmeta.functions.len());
        for (canon_fn, fname) in &mmeta.functions {
            let cs = CString::new(fname.as_str())
                .map_err(|_| format!("invalid CUDA function name {fname}"))?;
            let mut real_fn: *mut c_void = null_mut();
            let frc = orig_mod_fn(&mut real_fn, real_mod, cs.as_ptr());
            if frc != CUDA_SUCCESS || real_fn.is_null() {
                return Err(format!(
                    "cuModuleGetFunction({fname}) failed during GPU restore: {frc}"
                ));
            }
            let fseq = *canon_fn & !CANON_MASK;
            if fseq >= led.next_fn_seq {
                led.next_fn_seq = fseq + 1;
            }
            fns_restored.push((*canon_fn, real_fn as usize, fname.clone()));
        }

        let mut globs_restored = Vec::with_capacity(mmeta.globals.len());
        if !mmeta.globals.is_empty() {
            if mod_glob_ptr.is_null() {
                return Err("missing cuModuleGetGlobal_v2 during GPU restore".into());
            }
            let orig_glob: CuModuleGetGlobalV2Fn = std::mem::transmute(mod_glob_ptr);
            for gv in &mmeta.globals {
                let cs = CString::new(gv.symbol.as_str())
                    .map_err(|_| format!("invalid CUDA global symbol {}", gv.symbol))?;
                let mut gptr = 0u64;
                let mut gsz = 0usize;
                let grc = orig_glob(&mut gptr, &mut gsz, real_mod, cs.as_ptr());
                if grc != CUDA_SUCCESS || gptr == 0 {
                    return Err(format!(
                        "cuModuleGetGlobal_v2({}) failed during GPU restore: {grc}",
                        gv.symbol
                    ));
                }
                if gsz != gv.bytes.len() {
                    return Err(format!(
                        "CUDA global {} restored size mismatch ({gsz} != {})",
                        gv.symbol,
                        gv.bytes.len()
                    ));
                }
                if !gv.bytes.is_empty() {
                    let wrc = orig_htod(gptr, gv.bytes.as_ptr() as *const c_void, gsz);
                    if wrc != CUDA_SUCCESS {
                        return Err(format!(
                            "cuMemcpyHtoD_v2(global {}) failed during GPU restore: {wrc}",
                            gv.symbol
                        ));
                    }
                }
                globs_restored.push((gv.symbol.clone(), gv.size));
            }
        }

        led.modules.push(TrackedModule {
            canonical_mod: mmeta.canonical_mod,
            canonical_ctx: mmeta.canonical_ctx,
            real_mod: real_mod as usize,
            image_bytes: mmeta.image_bytes.clone(),
            functions: fns_restored,
            globals: globs_restored,
        });
    }

    if !st_prio_ptr.is_null() {
        let orig_st_prio: CuStreamCreateWithPriorityFn = std::mem::transmute(st_prio_ptr);
        for smeta in &gs.streams {
            let Some(&(real_ctx, _)) = ctx_real_by_canon.get(&smeta.canonical_ctx) else {
                return Err("missing context for restored CUDA stream".into());
            };
            let _ = orig_ctx_set(real_ctx as *mut c_void);
            let mut real_st: *mut c_void = null_mut();
            let src = orig_st_prio(&mut real_st, smeta.flags, smeta.priority);
            if src != CUDA_SUCCESS || real_st.is_null() {
                return Err(format!("cuStreamCreateWithPriority failed during restore: {src}"));
            }
            let sseq = smeta.canonical_stream & !CANON_MASK;
            if sseq >= led.next_stream_seq {
                led.next_stream_seq = sseq + 1;
            }
            led.streams.push(TrackedStream {
                canonical_stream: smeta.canonical_stream,
                canonical_ctx: smeta.canonical_ctx,
                real_stream: real_st as usize,
                flags: smeta.flags,
                priority: smeta.priority,
            });
        }
    }

    if !ev_create_ptr.is_null() {
        let orig_ev_create: CuEventCreateFn = std::mem::transmute(ev_create_ptr);
        for emeta in &gs.events {
            let Some(&(real_ctx, _)) = ctx_real_by_canon.get(&emeta.canonical_ctx) else {
                return Err("missing context for restored CUDA event".into());
            };
            let _ = orig_ctx_set(real_ctx as *mut c_void);
            let mut real_ev: *mut c_void = null_mut();
            let erc = orig_ev_create(&mut real_ev, emeta.flags);
            if erc != CUDA_SUCCESS || real_ev.is_null() {
                return Err(format!("cuEventCreate failed during restore: {erc}"));
            }
            if emeta.recorded_complete && !ev_rec_ptr.is_null() && !ev_sync_ptr.is_null() {
                let orig_ev_rec: CuEventRecordFn = std::mem::transmute(ev_rec_ptr);
                let orig_ev_sync: CuEventSynchronizeFn = std::mem::transmute(ev_sync_ptr);
                let rec_rc = orig_ev_rec(real_ev, null_mut());
                if rec_rc != CUDA_SUCCESS {
                    return Err(format!("cuEventRecord failed during restore: {rec_rc}"));
                }
                let syn_rc = orig_ev_sync(real_ev);
                if syn_rc != CUDA_SUCCESS {
                    return Err(format!("cuEventSynchronize failed during restore: {syn_rc}"));
                }
            }
            let eseq = emeta.canonical_event & !CANON_MASK;
            if eseq >= led.next_event_seq {
                led.next_event_seq = eseq + 1;
            }
            led.events.push(TrackedEvent {
                canonical_event: emeta.canonical_event,
                canonical_ctx: emeta.canonical_ctx,
                real_event: real_ev as usize,
                flags: emeta.flags,
                ever_recorded: emeta.recorded_complete,
            });
        }
    }

    let mut restored_stacks = HashMap::new();
    for (orig_vtid, stack) in &gs.thread_ctx_stacks {
        let mapped_tid = translate_restored_tid(*orig_vtid);
        restored_stacks.insert(*orig_vtid, stack.clone());
        if mapped_tid != *orig_vtid {
            restored_stacks.insert(mapped_tid, stack.clone());
        }
    }
    let cur_vtid = CudaRuntimeLedger::current_vtid();
    let final_canon = restored_stacks
        .get(&cur_vtid)
        .and_then(|s| s.last().copied())
        .or_else(|| {
            if gs.active_canonical_ctx != 0 {
                Some(gs.active_canonical_ctx)
            } else {
                gs.contexts.first().map(|c| c.canonical_ctx)
            }
        })
        .unwrap_or(0);
    led.thread_ctx_stacks = Some(restored_stacks);
    if let Some(&(real_ctx, _)) = ctx_real_by_canon.get(&final_canon) {
        let _ = orig_ctx_set(real_ctx as *mut c_void);
        let _ = orig_ctx_sync();
        led.active_canonical_ctx = final_canon;
        led.thread_ctx_stacks
            .get_or_insert_with(HashMap::new)
            .entry(cur_vtid)
            .or_insert_with(|| vec![final_canon]);
    }

    Ok((shared_imported_extents, shared_imported_bytes))
}

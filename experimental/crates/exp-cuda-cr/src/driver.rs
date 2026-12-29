use anyhow::{bail, Result};
use std::ffi::{c_char, c_int, c_uint, c_void, CString};
use std::sync::OnceLock;
use windows::core::{w, PCSTR};
use windows::Win32::Foundation::HMODULE;
use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

pub const CUDA_SUCCESS: i32 = 0;
pub const CUDA_ERROR_NOT_READY: i32 = 600;
pub const CUDA_ERROR_NOT_SUPPORTED: i32 = 801;

pub const CU_MEM_ALLOCATION_TYPE_PINNED: i32 = 1;
pub const CU_MEM_LOCATION_TYPE_DEVICE: i32 = 1;
pub const CU_MEM_HANDLE_TYPE_NONE: i32 = 0;
pub const CU_MEM_HANDLE_TYPE_WIN32: i32 = 2;
pub const CU_MEM_HANDLE_TYPE_WIN32_KMT: i32 = 4;
pub const CU_MEM_ALLOC_GRANULARITY_MINIMUM: i32 = 0;
pub const CU_MEM_ALLOC_GRANULARITY_RECOMMENDED: i32 = 1;
pub const CU_MEM_ACCESS_FLAGS_PROT_READ: i32 = 1;
pub const CU_MEM_ACCESS_FLAGS_PROT_READWRITE: i32 = 3;

pub const CU_DEVICE_ATTRIBUTE_COMPUTE_CAPABILITY_MAJOR: i32 = 75;
pub const CU_DEVICE_ATTRIBUTE_COMPUTE_CAPABILITY_MINOR: i32 = 76;
pub const CU_DEVICE_ATTRIBUTE_VIRTUAL_MEMORY_MANAGEMENT_SUPPORTED: i32 = 102;
pub const CU_DEVICE_ATTRIBUTE_HANDLE_TYPE_WIN32_HANDLE_SUPPORTED: i32 = 104;
pub const CU_DEVICE_ATTRIBUTE_HANDLE_TYPE_WIN32_KMT_HANDLE_SUPPORTED: i32 = 105;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct CuMemLocation {
    pub loc_type: i32,
    pub id: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct CuMemAccessDesc {
    pub location: CuMemLocation,
    pub flags: i32,
}

#[repr(C, align(8))]
#[derive(Clone, Copy)]
pub struct CuMemAllocationPropRaw {
    pub bytes: [u8; 128],
}

impl CuMemAllocationPropRaw {
    pub fn device_pinned(device_ordinal: i32, handle_type: i32) -> Self {
        let mut bytes = [0u8; 128];
        bytes[0..4].copy_from_slice(&CU_MEM_ALLOCATION_TYPE_PINNED.to_le_bytes());
        bytes[4..8].copy_from_slice(&handle_type.to_le_bytes());
        bytes[8..12].copy_from_slice(&CU_MEM_LOCATION_TYPE_DEVICE.to_le_bytes());
        bytes[12..16].copy_from_slice(&device_ordinal.to_le_bytes());
        Self { bytes }
    }
}

type CuInitFn = unsafe extern "system" fn(c_uint) -> i32;
type CuDriverGetVersionFn = unsafe extern "system" fn(*mut c_int) -> i32;
type CuDeviceGetFn = unsafe extern "system" fn(*mut c_int, c_int) -> i32;
type CuDeviceGetNameFn = unsafe extern "system" fn(*mut c_char, c_int, c_int) -> i32;
type CuDeviceGetUuidFn = unsafe extern "system" fn(*mut [u8; 16], c_int) -> i32;
type CuDeviceTotalMemV2Fn = unsafe extern "system" fn(*mut usize, c_int) -> i32;
type CuDeviceGetAttributeFn = unsafe extern "system" fn(*mut c_int, c_int, c_int) -> i32;
type CuCheckpointProcessGetStateFn = unsafe extern "system" fn(u32, *mut c_int) -> i32;

type CuCtxCreateV2Fn = unsafe extern "system" fn(*mut *mut c_void, c_uint, c_int) -> i32;
type CuCtxDestroyV2Fn = unsafe extern "system" fn(*mut c_void) -> i32;
type CuCtxSetCurrentFn = unsafe extern "system" fn(*mut c_void) -> i32;
type CuCtxSynchronizeFn = unsafe extern "system" fn() -> i32;
type CuMemGetInfoV2Fn = unsafe extern "system" fn(*mut usize, *mut usize) -> i32;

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
type CuMemExportToShareableHandleFn =
    unsafe extern "system" fn(*mut c_void, u64, c_int, u64) -> i32;
type CuMemImportFromShareableHandleFn =
    unsafe extern "system" fn(*mut u64, *mut c_void, c_int) -> i32;

type CuModuleLoadDataFn = unsafe extern "system" fn(*mut *mut c_void, *const c_void) -> i32;
type CuModuleUnloadFn = unsafe extern "system" fn(*mut c_void) -> i32;
type CuModuleGetFunctionFn =
    unsafe extern "system" fn(*mut *mut c_void, *mut c_void, *const c_char) -> i32;
type CuModuleGetGlobalV2Fn =
    unsafe extern "system" fn(*mut u64, *mut usize, *mut c_void, *const c_char) -> i32;

type CuMemcpyHtoDV2Fn = unsafe extern "system" fn(u64, *const c_void, usize) -> i32;
type CuMemcpyDtoHV2Fn = unsafe extern "system" fn(*mut c_void, u64, usize) -> i32;
type CuMemsetD8V2Fn = unsafe extern "system" fn(u64, u8, usize) -> i32;

type CuStreamCreateWithPriorityFn =
    unsafe extern "system" fn(*mut *mut c_void, c_uint, c_int) -> i32;
type CuStreamSynchronizeFn = unsafe extern "system" fn(*mut c_void) -> i32;
type CuStreamQueryFn = unsafe extern "system" fn(*mut c_void) -> i32;
type CuStreamDestroyV2Fn = unsafe extern "system" fn(*mut c_void) -> i32;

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

pub struct CudaDriverApi {
    _module: HMODULE,
    pub cu_init: CuInitFn,
    pub cu_driver_get_version: CuDriverGetVersionFn,
    pub cu_device_get: CuDeviceGetFn,
    pub cu_device_get_name: CuDeviceGetNameFn,
    pub cu_device_get_uuid: CuDeviceGetUuidFn,
    pub cu_device_total_mem: CuDeviceTotalMemV2Fn,
    pub cu_device_get_attribute: CuDeviceGetAttributeFn,
    pub cu_checkpoint_get_state: Option<CuCheckpointProcessGetStateFn>,
    pub cu_ctx_create: CuCtxCreateV2Fn,
    pub cu_ctx_destroy: CuCtxDestroyV2Fn,
    pub cu_ctx_set_current: CuCtxSetCurrentFn,
    pub cu_ctx_synchronize: CuCtxSynchronizeFn,
    pub cu_mem_get_info: CuMemGetInfoV2Fn,
    pub cu_mem_get_granularity: CuMemGetAllocationGranularityFn,
    pub cu_mem_address_reserve: CuMemAddressReserveFn,
    pub cu_mem_address_free: CuMemAddressFreeFn,
    pub cu_mem_create: CuMemCreateFn,
    pub cu_mem_release: CuMemReleaseFn,
    pub cu_mem_map: CuMemMapFn,
    pub cu_mem_unmap: CuMemUnmapFn,
    pub cu_mem_set_access: CuMemSetAccessFn,
    pub cu_mem_export_shareable: CuMemExportToShareableHandleFn,
    pub cu_mem_import_shareable: CuMemImportFromShareableHandleFn,
    pub cu_module_load_data: CuModuleLoadDataFn,
    pub cu_module_unload: CuModuleUnloadFn,
    pub cu_module_get_function: CuModuleGetFunctionFn,
    pub cu_module_get_global: CuModuleGetGlobalV2Fn,
    pub cu_memcpy_htod: CuMemcpyHtoDV2Fn,
    pub cu_memcpy_dtoh: CuMemcpyDtoHV2Fn,
    pub cu_memset_d8: CuMemsetD8V2Fn,
    pub cu_stream_create_with_priority: CuStreamCreateWithPriorityFn,
    pub cu_stream_synchronize: CuStreamSynchronizeFn,
    pub cu_stream_query: CuStreamQueryFn,
    pub cu_stream_destroy: CuStreamDestroyV2Fn,
    pub cu_launch_kernel: CuLaunchKernelFn,
}

unsafe fn load_sym<T>(hmod: HMODULE, name: &str) -> Result<T> {
    let cs = CString::new(name)?;
    let proc = GetProcAddress(hmod, PCSTR(cs.as_ptr() as *const u8))
        .ok_or_else(|| anyhow::anyhow!("missing nvcuda.dll export {name}"))?;
    Ok(std::mem::transmute_copy(&proc))
}

impl CudaDriverApi {
    pub fn load() -> Result<Option<Self>> {
        let hmod = match unsafe { LoadLibraryW(w!(r"C:\Windows\System32\nvcuda.dll")) }
            .or_else(|_| unsafe { LoadLibraryW(w!("nvcuda.dll")) })
        {
            Ok(m) if !m.is_invalid() => m,
            _ => return Ok(None),
        };
        unsafe {
            let cu_init: CuInitFn = load_sym(hmod, "cuInit")?;
            let rc = cu_init(0);
            if rc != CUDA_SUCCESS {
                return Ok(None);
            }
            let ckpt_sym = CString::new("cuCheckpointProcessGetState")
                .ok()
                .and_then(|cs| GetProcAddress(hmod, PCSTR(cs.as_ptr() as *const u8)))
                .map(|p| std::mem::transmute_copy(&p));

            Ok(Some(Self {
                _module: hmod,
                cu_init,
                cu_driver_get_version: load_sym(hmod, "cuDriverGetVersion")?,
                cu_device_get: load_sym(hmod, "cuDeviceGet")?,
                cu_device_get_name: load_sym(hmod, "cuDeviceGetName")?,
                cu_device_get_uuid: load_sym(hmod, "cuDeviceGetUuid")?,
                cu_device_total_mem: load_sym(hmod, "cuDeviceTotalMem_v2")?,
                cu_device_get_attribute: load_sym(hmod, "cuDeviceGetAttribute")?,
                cu_checkpoint_get_state: ckpt_sym,
                cu_ctx_create: load_sym(hmod, "cuCtxCreate_v2")?,
                cu_ctx_destroy: load_sym(hmod, "cuCtxDestroy_v2")?,
                cu_ctx_set_current: load_sym(hmod, "cuCtxSetCurrent")?,
                cu_ctx_synchronize: load_sym(hmod, "cuCtxSynchronize")?,
                cu_mem_get_info: load_sym(hmod, "cuMemGetInfo_v2")?,
                cu_mem_get_granularity: load_sym(hmod, "cuMemGetAllocationGranularity")?,
                cu_mem_address_reserve: load_sym(hmod, "cuMemAddressReserve")?,
                cu_mem_address_free: load_sym(hmod, "cuMemAddressFree")?,
                cu_mem_create: load_sym(hmod, "cuMemCreate")?,
                cu_mem_release: load_sym(hmod, "cuMemRelease")?,
                cu_mem_map: load_sym(hmod, "cuMemMap")?,
                cu_mem_unmap: load_sym(hmod, "cuMemUnmap")?,
                cu_mem_set_access: load_sym(hmod, "cuMemSetAccess")?,
                cu_mem_export_shareable: load_sym(hmod, "cuMemExportToShareableHandle")?,
                cu_mem_import_shareable: load_sym(hmod, "cuMemImportFromShareableHandle")?,
                cu_module_load_data: load_sym(hmod, "cuModuleLoadData")?,
                cu_module_unload: load_sym(hmod, "cuModuleUnload")?,
                cu_module_get_function: load_sym(hmod, "cuModuleGetFunction")?,
                cu_module_get_global: load_sym(hmod, "cuModuleGetGlobal_v2")?,
                cu_memcpy_htod: load_sym(hmod, "cuMemcpyHtoD_v2")?,
                cu_memcpy_dtoh: load_sym(hmod, "cuMemcpyDtoHV2")
                    .or_else(|_| load_sym(hmod, "cuMemcpyDtoH_v2"))?,
                cu_memset_d8: load_sym(hmod, "cuMemsetD8_v2")?,
                cu_stream_create_with_priority: load_sym(hmod, "cuStreamCreateWithPriority")?,
                cu_stream_synchronize: load_sym(hmod, "cuStreamSynchronize")?,
                cu_stream_query: load_sym(hmod, "cuStreamQuery")?,
                cu_stream_destroy: load_sym(hmod, "cuStreamDestroy_v2")?,
                cu_launch_kernel: load_sym(hmod, "cuLaunchKernel")?,
            }))
        }
    }
}

#[repr(C)]
struct NvmlMemory {
    total: u64,
    free: u64,
    used: u64,
}

type NvmlInitFn = unsafe extern "system" fn() -> i32;
type NvmlGetHandleByIndexFn = unsafe extern "system" fn(u32, *mut *mut c_void) -> i32;
type NvmlGetHandleByUuidFn = unsafe extern "system" fn(*const c_char, *mut *mut c_void) -> i32;
type NvmlGetMemFn = unsafe extern "system" fn(*mut c_void, *mut NvmlMemory) -> i32;

struct CachedNvml {
    _hmod: usize,
    get_by_index: NvmlGetHandleByIndexFn,
    get_by_uuid: Option<NvmlGetHandleByUuidFn>,
    get_mem: NvmlGetMemFn,
}

static NVML_CACHE: OnceLock<Option<CachedNvml>> = OnceLock::new();

fn format_nvml_uuid(uuid: &[u8; 16]) -> String {
    format!(
        "GPU-{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        uuid[0], uuid[1], uuid[2], uuid[3],
        uuid[4], uuid[5],
        uuid[6], uuid[7],
        uuid[8], uuid[9],
        uuid[10], uuid[11], uuid[12], uuid[13], uuid[14], uuid[15]
    )
}

pub fn query_nvml_global_vram_by_uuid(device_uuid: &[u8; 16], fallback_index: u32) -> Option<(u64, u64)> {
    let nvml = NVML_CACHE
        .get_or_init(|| unsafe {
            let hmod = LoadLibraryW(w!(r"C:\Windows\System32\nvml.dll"))
                .or_else(|_| LoadLibraryW(w!("nvml.dll")))
                .ok()?;
            if hmod.is_invalid() {
                return None;
            }
            let init_fn: NvmlInitFn = load_sym(hmod, "nvmlInit_v2").ok()?;
            if init_fn() != 0 {
                return None;
            }
            let get_by_index: NvmlGetHandleByIndexFn =
                load_sym(hmod, "nvmlDeviceGetHandleByIndex_v2").ok()?;
            let get_by_uuid: Option<NvmlGetHandleByUuidFn> =
                load_sym(hmod, "nvmlDeviceGetHandleByUUID").ok();
            let get_mem: NvmlGetMemFn = load_sym(hmod, "nvmlDeviceGetMemoryInfo").ok()?;
            Some(CachedNvml {
                _hmod: hmod.0 as usize,
                get_by_index,
                get_by_uuid,
                get_mem,
            })
        })
        .as_ref()?;

    unsafe {
        let mut dev: *mut c_void = std::ptr::null_mut();
        let mut resolved = false;
        if let Some(by_uuid) = nvml.get_by_uuid {
            if let Ok(cs) = CString::new(format_nvml_uuid(device_uuid)) {
                if by_uuid(cs.as_ptr(), &mut dev) == 0 && !dev.is_null() {
                    resolved = true;
                }
            }
        }
        if !resolved && (nvml.get_by_index)(fallback_index, &mut dev) != 0 {
            return None;
        }
        let mut mem = NvmlMemory {
            total: 0,
            free: 0,
            used: 0,
        };
        if (nvml.get_mem)(dev, &mut mem) != 0 {
            return None;
        }
        Some((mem.free, mem.total))
    }
}

#[inline]
pub fn cu_check(rc: i32, op: &str) -> Result<()> {
    if rc != CUDA_SUCCESS {
        bail!("CUDA Driver API {op} failed with code {rc}");
    }
    Ok(())
}

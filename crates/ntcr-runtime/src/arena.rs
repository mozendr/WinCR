use ntcr_format::{
    align_up_64k, in_heap_arena, in_runtime_private, BootstrapHeapChunk, HEAP_ARENA_BASE,
    HEAP_ARENA_END, VALLOC_ARENA_BASE, VALLOC_ARENA_END,
};
use ntcr_ipc::{ENV_VIRTUAL_PID, ENV_VIRTUAL_PPID};
use ntcr_sys::{
    nt_ok, virtual_alloc_in_range, LdrLockLoaderLock, LdrUnlockLoaderLock, MemExtendedParameter,
    NtQueryInformationProcess, NtQueryInformationThread, NtUnmapViewOfSection,
    ProcessBasicInformation, STATUS_SUCCESS,
};
use std::ffi::c_void;
use std::ptr::{addr_of, addr_of_mut, copy_nonoverlapping, null_mut, write_bytes};
use std::sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, AtomicU64, AtomicU8, Ordering};
use std::sync::Mutex;
use windows::Win32::Foundation::HANDLE;
use windows::Win32::System::Memory::{
    GetProcessHeap, HeapLock, HeapUnlock, HeapWalk, VirtualAlloc, VirtualFree, VirtualQuery,
    MEMORY_BASIC_INFORMATION, MEM_COMMIT, MEM_DECOMMIT, MEM_MAPPED, MEM_RELEASE, MEM_RESERVE,
    PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY, PAGE_NOACCESS, PAGE_READWRITE, PAGE_WRITECOPY,
    PROCESS_HEAP_ENTRY, VIRTUAL_ALLOCATION_TYPE,
};

const MEM_WRITE_WATCH: VIRTUAL_ALLOCATION_TYPE = VIRTUAL_ALLOCATION_TYPE(0x0020_0000);
const MEM_RESET_MASK: u32 = 0x0008_0000 | 0x0100_0000;
const PROCESS_HEAP_ENTRY_BUSY_FLAG: u16 = 0x0004;
const LDR_LOCK_TRY_ONLY: u32 = 0x0000_0002;
const LDR_LOCK_ACQUIRED: u32 = 1;

const HEADER_BYTES: usize = 64;
const MAGIC_LIVE: u64 = 0x4E54_4352_4C49_5600;
const MAGIC_FREE: u64 = 0x4E54_4352_4652_4545;
const MAGIC_MASK: u64 = 0xFFFF_FFFF_FFFF_FF00;
const CLASS_LARGE: u8 = 0xFE;
const NUM_CLASSES: usize = 11;
const SMALL_SLAB_BYTES: usize = 1024 * 1024;
const HEAP_ZERO_MEMORY_FLAG: u32 = 0x0000_0008;
const HEAP_REALLOC_IN_PLACE_ONLY_FLAG: u32 = 0x0000_0010;
const MAX_EXTENTS: usize = 4096;
const REENTRANT_BUCKETS: usize = 64;
const REENTRANT_WAYS: usize = 8;
const REENTRANT_PRIMARY_SLOTS: usize = REENTRANT_BUCKETS * REENTRANT_WAYS;
const REENTRANT_OVERFLOW_SLOTS: usize = 64;
const REENTRANT_TOTAL_SLOTS: usize = REENTRANT_PRIMARY_SLOTS + REENTRANT_OVERFLOW_SLOTS;
const MAX_MODULE_RANGES: usize = 256;
const MAX_FUTEX_WAITERS: usize = 64;
const MAX_KNOWN_PROCESS_HEAPS: usize = 64;
const MAX_FROZEN_NATIVE_HEAPS: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuntimeInitMode {
    LaunchFresh,
    RestoreInstrumented,
    RestoreLateAttach { saved_process_cookie: u32 },
}

struct FrozenBlockTable {
    addrs: Box<[u64]>,
    sizes: Box<[AtomicU64]>,
    states: Box<[AtomicU8]>,
}

struct FrozenRangeTable {
    ranges: Box<[(u64, u64)]>,
}

const CLASS_SIZES: [usize; NUM_CLASSES] = [
    64, 128, 256, 512, 1024, 2048, 4096, 8192, 16384, 32768, 65536,
];

#[repr(C, align(64))]
pub struct ArenaControlBlock {
    pub initialized_magic: u64,
    pub lock: AtomicU32,
    pub slab_cursor: usize,
    pub slab_limit: usize,
    pub free_lists: [usize; NUM_CLASSES],
    pub heap_extent_count: usize,
    pub heap_extents: [(u64, u64); MAX_EXTENTS],
    pub valloc_lock: AtomicU32,
    pub valloc_extent_count: usize,
    pub valloc_extents: [(u64, u64); MAX_EXTENTS],
    pub futex_tids: [AtomicU32; MAX_FUTEX_WAITERS],
    pub futex_addrs: [AtomicU64; MAX_FUTEX_WAITERS],
    pub known_process_heap_count: usize,
    pub known_process_heaps: [u64; MAX_KNOWN_PROCESS_HEAPS],
    pub canonical_process_cookie: u32,
    pub next_extent_gen: AtomicU64,
    pub heap_extent_gens: [u64; MAX_EXTENTS],
    pub valloc_extent_gens: [u64; MAX_EXTENTS],
}

#[repr(C, align(64))]
struct BlockHeader {
    magic_and_class: u64,
    requested_size: usize,
    capacity: usize,
    extent_base: usize,
    next_free: usize,
    _pad: [u64; 3],
}

static REENTRANT_TIDS: [AtomicU32; REENTRANT_TOTAL_SLOTS] =
    [const { AtomicU32::new(0) }; REENTRANT_TOTAL_SLOTS];
static REENTRANT_OVERFLOW_ACTIVE: AtomicU32 = AtomicU32::new(0);
static RANGE_TABLE_LOCK: AtomicU32 = AtomicU32::new(0);
static RANGE_SEQ: AtomicU32 = AtomicU32::new(0);
static ALLOW_MOD_STARTS: [AtomicU64; MAX_MODULE_RANGES] =
    [const { AtomicU64::new(0) }; MAX_MODULE_RANGES];
static ALLOW_MOD_ENDS: [AtomicU64; MAX_MODULE_RANGES] =
    [const { AtomicU64::new(0) }; MAX_MODULE_RANGES];
static ALLOW_MOD_COUNT: AtomicU32 = AtomicU32::new(0);
static BYPASS_MOD_STARTS: [AtomicU64; MAX_MODULE_RANGES] =
    [const { AtomicU64::new(0) }; MAX_MODULE_RANGES];
static BYPASS_MOD_ENDS: [AtomicU64; MAX_MODULE_RANGES] =
    [const { AtomicU64::new(0) }; MAX_MODULE_RANGES];
static BYPASS_MOD_COUNT: AtomicU32 = AtomicU32::new(0);
static DATA_MOD_STARTS: [AtomicU64; MAX_MODULE_RANGES] =
    [const { AtomicU64::new(0) }; MAX_MODULE_RANGES];
static DATA_MOD_ENDS: [AtomicU64; MAX_MODULE_RANGES] =
    [const { AtomicU64::new(0) }; MAX_MODULE_RANGES];
static DATA_MOD_COUNT: AtomicU32 = AtomicU32::new(0);
const MAX_NV_MOD_RANGES: usize = 64;
static NV_MOD_STARTS: [AtomicU64; MAX_NV_MOD_RANGES] =
    [const { AtomicU64::new(0) }; MAX_NV_MOD_RANGES];
static NV_MOD_ENDS: [AtomicU64; MAX_NV_MOD_RANGES] =
    [const { AtomicU64::new(0) }; MAX_NV_MOD_RANGES];
static NV_MOD_COUNT: AtomicU32 = AtomicU32::new(0);
const CUDA_CALL_SLOTS: usize = 512;
static CUDA_CALL_TIDS: [AtomicU32; CUDA_CALL_SLOTS] =
    [const { AtomicU32::new(0) }; CUDA_CALL_SLOTS];
const NV_BG_CACHE_SLOTS: usize = 256;
static NV_BG_CACHE: [AtomicU64; NV_BG_CACHE_SLOTS] =
    [const { AtomicU64::new(0) }; NV_BG_CACHE_SLOTS];
static HOOKS_ACTIVE: AtomicBool = AtomicBool::new(false);
static ARENAS_LOCKED_FOR_CKPT: AtomicBool = AtomicBool::new(false);

static ARENA_CTRL_PTR: AtomicPtr<ArenaControlBlock> =
    AtomicPtr::new(HEAP_ARENA_BASE as usize as *mut ArenaControlBlock);
static FROZEN_BLOCKS_PTR: AtomicPtr<FrozenBlockTable> = AtomicPtr::new(null_mut());
static FROZEN_RANGES_PTR: AtomicPtr<FrozenRangeTable> = AtomicPtr::new(null_mut());
static FROZEN_HEAPS_COUNT: AtomicU32 = AtomicU32::new(0);
static FROZEN_HEAPS_LOCAL: [AtomicU64; MAX_FROZEN_NATIVE_HEAPS] =
    [const { AtomicU64::new(0) }; MAX_FROZEN_NATIVE_HEAPS];
static KNOWN_HEAPS_COUNT: AtomicU32 = AtomicU32::new(0);
static KNOWN_HEAPS_LOCAL: [AtomicU64; MAX_KNOWN_PROCESS_HEAPS] =
    [const { AtomicU64::new(0) }; MAX_KNOWN_PROCESS_HEAPS];
static CANONICAL_PROCESS_COOKIE: AtomicU32 = AtomicU32::new(0);
const MAX_REBASED_MODULES: usize = 512;
static REBASED_MOD_COUNT: AtomicU32 = AtomicU32::new(0);
static REBASED_OLD_STARTS: [AtomicU64; MAX_REBASED_MODULES] =
    [const { AtomicU64::new(0) }; MAX_REBASED_MODULES];
static REBASED_OLD_ENDS: [AtomicU64; MAX_REBASED_MODULES] =
    [const { AtomicU64::new(0) }; MAX_REBASED_MODULES];
static REBASED_DELTAS: [AtomicU64; MAX_REBASED_MODULES] =
    [const { AtomicU64::new(0) }; MAX_REBASED_MODULES];
static CROSS_BUILD_EXPORT_MAP_PTR: AtomicPtr<(u64, u64)> = AtomicPtr::new(null_mut());
static CROSS_BUILD_EXPORT_MAP_LEN: AtomicU32 = AtomicU32::new(0);

pub static ORIG_RTL_ALLOCATE_HEAP: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_RTL_FREE_HEAP: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_RTL_REALLOCATE_HEAP: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_RTL_SIZE_HEAP: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_RTL_VALIDATE_HEAP: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_RTL_DESTROY_HEAP: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_RTL_ENCODE_POINTER: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_RTL_DECODE_POINTER: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_RTL_DELETE_CRITICAL_SECTION: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_NT_ALLOCATE_VM: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_NT_ALLOCATE_VM_EX: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_NT_FREE_VM: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_NT_PROTECT_VM: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_GET_CURRENT_PID_KBASE: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_GET_CURRENT_PID_K32: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_GET_CURRENT_TID_KBASE: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_GET_CURRENT_TID_K32: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_DISCARD_VM_KBASE: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_DISCARD_VM_K32: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_NT_QUERY_INFO_PROC: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static VIRTUAL_PID: AtomicU32 = AtomicU32::new(0);
static VIRTUAL_PPID: AtomicU32 = AtomicU32::new(0);
static RESTORED_COW_LIST: Mutex<Vec<(u64, u64)>> = Mutex::new(Vec::new());
static DECOMMITTED_COW_RANGES: Mutex<Vec<(u64, u64)>> = Mutex::new(Vec::new());
static MIRROR_MAPPED_RANGES: Mutex<Vec<(u64, u64)>> = Mutex::new(Vec::new());

pub type DiscardVirtualMemoryFn = unsafe extern "system" fn(*mut c_void, usize) -> u32;

pub type NtQueryInformationProcessFn = unsafe extern "system" fn(
    *mut c_void,
    u32,
    *mut c_void,
    u32,
    *mut u32,
) -> i32;

pub type RtlAllocateHeapFn = unsafe extern "system" fn(*mut c_void, u32, usize) -> *mut c_void;
pub type RtlFreeHeapFn = unsafe extern "system" fn(*mut c_void, u32, *mut c_void) -> u8;
pub type RtlReAllocateHeapFn =
    unsafe extern "system" fn(*mut c_void, u32, *mut c_void, usize) -> *mut c_void;
pub type RtlSizeHeapFn = unsafe extern "system" fn(*mut c_void, u32, *const c_void) -> usize;
pub type RtlValidateHeapFn = unsafe extern "system" fn(*mut c_void, u32, *const c_void) -> u8;
pub type RtlDestroyHeapFn = unsafe extern "system" fn(*mut c_void) -> *mut c_void;

pub type NtAllocateVirtualMemoryFn = unsafe extern "system" fn(
    *mut c_void,
    *mut *mut c_void,
    usize,
    *mut usize,
    u32,
    u32,
) -> i32;

pub type NtAllocateVirtualMemoryExFn = unsafe extern "system" fn(
    *mut c_void,
    *mut *mut c_void,
    *mut usize,
    u32,
    u32,
    *mut MemExtendedParameter,
    u32,
) -> i32;

pub type NtFreeVirtualMemoryFn =
    unsafe extern "system" fn(*mut c_void, *mut *mut c_void, *mut usize, u32) -> i32;

pub type NtProtectVirtualMemoryFn =
    unsafe extern "system" fn(*mut c_void, *mut *mut c_void, *mut usize, u32, *mut u32) -> i32;

pub struct ReentrancyGuard {
    slot_idx: Option<usize>,
}

#[inline]
pub(crate) unsafe fn current_tid_fast() -> u32 {
    let tid: u32;
    std::arch::asm!("mov {:e}, gs:[0x48]", out(reg) tid, options(nostack, preserves_flags));
    tid
}

#[inline]
pub unsafe fn real_current_pid_fast() -> u32 {
    let pid: u32;
    std::arch::asm!("mov {:e}, gs:[0x40]", out(reg) pid, options(nostack, preserves_flags));
    pid
}

pub fn refresh_virtual_pid_from_env() {
    let _g = ReentrancyGuard::force_enter();
    let vpid = std::env::var(ENV_VIRTUAL_PID)
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
        .unwrap_or(0);
    let vppid = std::env::var(ENV_VIRTUAL_PPID)
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
        .unwrap_or(0);
    VIRTUAL_PID.store(vpid, Ordering::Release);
    VIRTUAL_PPID.store(vppid, Ordering::Release);
}

pub fn active_virtual_pid() -> u32 {
    VIRTUAL_PID.load(Ordering::Acquire)
}

pub fn canonical_process_cookie() -> u32 {
    CANONICAL_PROCESS_COOKIE.load(Ordering::Acquire)
}

pub unsafe extern "system" fn hook_get_current_process_id() -> u32 {
    if !is_in_reentrancy() {
        let v = VIRTUAL_PID.load(Ordering::Acquire);
        if v != 0 {
            return v;
        }
    }
    real_current_pid_fast()
}

pub unsafe extern "system" fn hook_nt_query_information_process(
    process_handle: *mut c_void,
    info_class: u32,
    info: *mut c_void,
    info_len: u32,
    ret_len: *mut u32,
) -> i32 {
    let orig_ptr = ORIG_NT_QUERY_INFO_PROC.load(Ordering::Acquire);
    let st = if !orig_ptr.is_null() {
        let orig: NtQueryInformationProcessFn = std::mem::transmute(orig_ptr);
        orig(process_handle, info_class, info, info_len, ret_len)
    } else {
        NtQueryInformationProcess(process_handle, info_class, info, info_len, ret_len)
    };
    if nt_ok(st)
        && info_class == 0
        && !is_in_reentrancy()
        && !info.is_null()
        && (info_len as usize) >= std::mem::size_of::<ProcessBasicInformation>()
    {
        let pbi = &mut *(info as *mut ProcessBasicInformation);
        if (process_handle as isize == -1) || pbi.UniqueProcessId == (real_current_pid_fast() as usize)
        {
            let v = VIRTUAL_PID.load(Ordering::Acquire);
            if v != 0 {
                pbi.UniqueProcessId = v as usize;
            }
            let vp = VIRTUAL_PPID.load(Ordering::Acquire);
            if vp != 0 {
                pbi.InheritedFromUniqueProcessId = vp as usize;
            }
        }
    }
    st
}

#[inline]
fn reentrant_bucket_base(tid: u32) -> usize {
    (((tid as usize).wrapping_mul(2654435761) >> 26) & (REENTRANT_BUCKETS - 1)) * REENTRANT_WAYS
}

#[inline]
unsafe fn tid_is_marked(tid: u32) -> bool {
    if tid == 0 {
        return false;
    }
    let base = reentrant_bucket_base(tid);
    for way in 0..REENTRANT_WAYS {
        if REENTRANT_TIDS[base + way].load(Ordering::Acquire) == tid {
            return true;
        }
    }
    if REENTRANT_OVERFLOW_ACTIVE.load(Ordering::Acquire) != 0 {
        for idx in REENTRANT_PRIMARY_SLOTS..REENTRANT_TOTAL_SLOTS {
            if REENTRANT_TIDS[idx].load(Ordering::Acquire) == tid {
                return true;
            }
        }
    }
    false
}

#[inline]
unsafe fn tid_try_mark(tid: u32) -> Option<usize> {
    if tid == 0 || tid_is_marked(tid) {
        return None;
    }
    let base = reentrant_bucket_base(tid);
    for way in 0..REENTRANT_WAYS {
        let idx = base + way;
        if REENTRANT_TIDS[idx]
            .compare_exchange(0, tid, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            return Some(idx);
        }
    }
    for idx in REENTRANT_PRIMARY_SLOTS..REENTRANT_TOTAL_SLOTS {
        if REENTRANT_TIDS[idx]
            .compare_exchange(0, tid, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            REENTRANT_OVERFLOW_ACTIVE.fetch_add(1, Ordering::AcqRel);
            return Some(idx);
        }
    }
    None
}

impl ReentrancyGuard {
    #[inline]
    pub fn enter() -> Option<Self> {
        let tid = unsafe { current_tid_fast() };
        let idx = unsafe { tid_try_mark(tid) }?;
        Some(Self {
            slot_idx: Some(idx),
        })
    }

    #[inline]
    pub fn force_enter() -> Self {
        let tid = unsafe { current_tid_fast() };
        let slot_idx = unsafe { tid_try_mark(tid) };
        Self { slot_idx }
    }
}

impl Drop for ReentrancyGuard {
    #[inline]
    fn drop(&mut self) {
        if let Some(idx) = self.slot_idx {
            REENTRANT_TIDS[idx].store(0, Ordering::Release);
            if idx >= REENTRANT_PRIMARY_SLOTS {
                REENTRANT_OVERFLOW_ACTIVE.fetch_sub(1, Ordering::AcqRel);
            }
        }
    }
}

#[inline]
pub fn is_in_reentrancy() -> bool {
    unsafe { tid_is_marked(current_tid_fast()) }
}

pub struct CudaDriverCallGuard {
    slot: Option<usize>,
}

impl CudaDriverCallGuard {
    #[inline]
    pub fn enter() -> Self {
        let tid = unsafe { current_tid_fast() };
        if tid == 0 {
            return Self { slot: None };
        }
        for s in &CUDA_CALL_TIDS {
            if s.load(Ordering::Acquire) == tid {
                return Self { slot: None };
            }
        }
        for (i, s) in CUDA_CALL_TIDS.iter().enumerate() {
            if s.compare_exchange(0, tid, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return Self { slot: Some(i) };
            }
        }
        Self { slot: None }
    }
}

impl Drop for CudaDriverCallGuard {
    #[inline]
    fn drop(&mut self) {
        if let Some(i) = self.slot {
            CUDA_CALL_TIDS[i].store(0, Ordering::Release);
        }
    }
}

#[inline]
pub fn is_in_cuda_driver_call() -> bool {
    let tid = unsafe { current_tid_fast() };
    if tid == 0 {
        return false;
    }
    for s in &CUDA_CALL_TIDS {
        if s.load(Ordering::Acquire) == tid {
            return true;
        }
    }
    false
}

pub fn invalidate_nv_bg_tid_cache(tid: u32) {
    if tid == 0 {
        return;
    }
    let idx = ((tid as usize).wrapping_mul(2654435761) >> 24) & (NV_BG_CACHE_SLOTS - 1);
    let cur = NV_BG_CACHE[idx].load(Ordering::Acquire);
    if ((cur >> 8) as u32) == tid {
        let _ = NV_BG_CACHE[idx].compare_exchange(cur, 0, Ordering::AcqRel, Ordering::Acquire);
    }
}

unsafe fn is_current_thread_nvidia_bg() -> bool {
    let nv_cnt = (NV_MOD_COUNT.load(Ordering::Acquire) as usize).min(MAX_NV_MOD_RANGES);
    if nv_cnt == 0 {
        return false;
    }
    let tid = current_tid_fast();
    if tid == 0 {
        return false;
    }
    let idx = ((tid as usize).wrapping_mul(2654435761) >> 24) & (NV_BG_CACHE_SLOTS - 1);
    let cached = NV_BG_CACHE[idx].load(Ordering::Acquire);
    if ((cached >> 8) as u32) == tid {
        let f = (cached & 0xFF) as u8;
        if f != 0 {
            return f == 2;
        }
    }
    let mut start_va: usize = 0;
    let st = NtQueryInformationThread(
        -2isize as *mut c_void,
        9,
        &mut start_va as *mut usize as *mut c_void,
        std::mem::size_of::<usize>() as u32,
        null_mut(),
    );
    if !nt_ok(st) || start_va == 0 {
        return false;
    }
    let sva = start_va as u64;
    let mut is_nv = false;
    for i in 0..nv_cnt {
        let s = NV_MOD_STARTS[i].load(Ordering::Relaxed);
        let e = NV_MOD_ENDS[i].load(Ordering::Relaxed);
        if sva >= s && sva < e {
            is_nv = true;
            break;
        }
    }
    let packed = ((tid as u64) << 8) | if is_nv { 2u64 } else { 1u64 };
    NV_BG_CACHE[idx].store(packed, Ordering::Release);
    is_nv
}

#[inline]
unsafe fn current_process_heap_fast() -> u64 {
    let peb: usize;
    std::arch::asm!("mov {}, gs:[0x60]", out(reg) peb, options(nostack, preserves_flags));
    *((peb + 0x30) as *const u64)
}

fn ascii_eq_ignore_case_u16(words: &[u16], ascii_lower: &[u8]) -> bool {
    if words.len() != ascii_lower.len() {
        return false;
    }
    for (&w, &b) in words.iter().zip(ascii_lower.iter()) {
        if w > 0x7F {
            return false;
        }
        let wl = (w as u8).to_ascii_lowercase();
        if wl != b {
            return false;
        }
    }
    true
}

fn u16_contains_ascii_ci(words: &[u16], needle_lower: &[u8]) -> bool {
    if needle_lower.is_empty() || words.len() < needle_lower.len() {
        return false;
    }
    for win in words.windows(needle_lower.len()) {
        if ascii_eq_ignore_case_u16(win, needle_lower) {
            return true;
        }
    }
    false
}

fn u16_starts_with_ascii_ci(words: &[u16], prefix_lower: &[u8]) -> bool {
    words.len() >= prefix_lower.len()
        && ascii_eq_ignore_case_u16(&words[..prefix_lower.len()], prefix_lower)
}

fn is_nvidia_or_cuda_module(full_path_words: &[u16], basename: &[u16]) -> bool {
    ascii_eq_ignore_case_u16(basename, b"nvcuda.dll")
        || ascii_eq_ignore_case_u16(basename, b"nvcuda64.dll")
        || ascii_eq_ignore_case_u16(basename, b"nvml.dll")
        || ascii_eq_ignore_case_u16(basename, b"nvapi64.dll")
        || ascii_eq_ignore_case_u16(basename, b"nvcudart_hybrid64.dll")
        || u16_starts_with_ascii_ci(basename, b"cudart64_")
        || u16_starts_with_ascii_ci(basename, b"cublas")
        || u16_starts_with_ascii_ci(basename, b"cudnn")
        || u16_starts_with_ascii_ci(basename, b"nvrtc")
        || u16_starts_with_ascii_ci(basename, b"cufft")
        || u16_starts_with_ascii_ci(basename, b"curand")
        || u16_starts_with_ascii_ci(basename, b"cusolver")
        || u16_starts_with_ascii_ci(basename, b"cusparse")
        || u16_contains_ascii_ci(full_path_words, b"\\nvidia corporation\\")
        || u16_contains_ascii_ci(full_path_words, b"\\driverstore\\filerepository\\")
}

unsafe fn module_uses_app_heap(full_path_words: &[u16], is_first: bool) -> bool {
    if is_first {
        return true;
    }
    let mut base_start = 0usize;
    for (idx, &w) in full_path_words.iter().enumerate() {
        if w == b'\\' as u16 || w == b'/' as u16 {
            base_start = idx + 1;
        }
    }
    let basename = &full_path_words[base_start..];
    if ascii_eq_ignore_case_u16(basename, b"ntcr_runtime.dll")
        || ascii_eq_ignore_case_u16(basename, b"windhawk.dll")
        || is_nvidia_or_cuda_module(full_path_words, basename)
    {
        return false;
    }
    if ascii_eq_ignore_case_u16(basename, b"ucrtbase.dll")
        || ascii_eq_ignore_case_u16(basename, b"ucrtbased.dll")
        || ascii_eq_ignore_case_u16(basename, b"msvcrt.dll")
    {
        return true;
    }
    if u16_contains_ascii_ci(full_path_words, b":\\windows\\")
        || u16_contains_ascii_ci(full_path_words, b"\\windhawk\\")
        || u16_contains_ascii_ci(full_path_words, b"\\windows defender\\")
    {
        return false;
    }
    true
}

unsafe fn module_has_restored_data(full_path_words: &[u16], is_first: bool) -> bool {
    if is_first {
        return true;
    }
    let mut base_start = 0usize;
    for (idx, &w) in full_path_words.iter().enumerate() {
        if w == b'\\' as u16 || w == b'/' as u16 {
            base_start = idx + 1;
        }
    }
    let basename = &full_path_words[base_start..];
    if ascii_eq_ignore_case_u16(basename, b"ntcr_runtime.dll")
        || ascii_eq_ignore_case_u16(basename, b"ucrtbase.dll")
        || ascii_eq_ignore_case_u16(basename, b"ucrtbased.dll")
        || ascii_eq_ignore_case_u16(basename, b"msvcrt.dll")
        || ascii_eq_ignore_case_u16(basename, b"vcruntime140.dll")
        || ascii_eq_ignore_case_u16(basename, b"vcruntime140_1.dll")
        || ascii_eq_ignore_case_u16(basename, b"msvcp140.dll")
        || ascii_eq_ignore_case_u16(basename, b"windhawk.dll")
        || is_nvidia_or_cuda_module(full_path_words, basename)
    {
        return false;
    }
    if u16_contains_ascii_ci(full_path_words, b":\\windows\\")
        || u16_contains_ascii_ci(full_path_words, b"\\windhawk\\")
        || u16_contains_ascii_ci(full_path_words, b"\\windows defender\\")
    {
        return false;
    }
    true
}

pub unsafe fn refresh_module_alloc_ranges() {
    let mut disp = 0u32;
    let mut cookie = 0usize;
    let mut acquired = false;
    for attempt in 0..232 {
        let st = LdrLockLoaderLock(LDR_LOCK_TRY_ONLY, &mut disp, &mut cookie);
        if nt_ok(st) && disp == LDR_LOCK_ACQUIRED {
            acquired = true;
            break;
        }
        if attempt >= 200 {
            windows::Win32::System::Threading::Sleep(1);
        } else if attempt % 16 == 15 {
            windows::Win32::System::Threading::Sleep(0);
        } else {
            std::hint::spin_loop();
        }
    }
    if !acquired {
        return;
    }

    lock_spin(&RANGE_TABLE_LOCK);
    let seq_prev = RANGE_SEQ.load(Ordering::Relaxed);
    RANGE_SEQ.store(seq_prev.wrapping_add(1) | 1, Ordering::Release);

    let peb: usize;
    std::arch::asm!("mov {}, gs:[0x60]", out(reg) peb, options(nostack, preserves_flags));
    let ldr = *((peb + 0x18) as *const usize);
    if ldr != 0 {
        let head = ldr + 0x10;
        let mut cur = *(head as *const usize);
        let mut allow_n = 0usize;
        let mut bypass_n = 0usize;
        let mut data_n = 0usize;
        let mut nv_n = 0usize;
        let mut idx = 0usize;
        while cur != 0 && cur != head && idx < 512 {
            let base = *((cur + 0x30) as *const u64);
            let size = *((cur + 0x40) as *const u32) as u64;
            let byte_len = *((cur + 0x48) as *const u16) as usize;
            let buf_ptr = *((cur + 0x50) as *const *const u16);
            if base != 0 && size != 0 && !buf_ptr.is_null() && byte_len >= 2 {
                let words = std::slice::from_raw_parts(buf_ptr, byte_len / 2);
                let mut bstart = 0usize;
                for (wi, &w) in words.iter().enumerate() {
                    if w == b'\\' as u16 || w == b'/' as u16 {
                        bstart = wi + 1;
                    }
                }
                if is_nvidia_or_cuda_module(words, &words[bstart..]) && nv_n < MAX_NV_MOD_RANGES {
                    NV_MOD_STARTS[nv_n].store(base, Ordering::Relaxed);
                    NV_MOD_ENDS[nv_n].store(base + size, Ordering::Relaxed);
                    nv_n += 1;
                }
                if module_uses_app_heap(words, idx == 0) {
                    if allow_n < MAX_MODULE_RANGES {
                        ALLOW_MOD_STARTS[allow_n].store(base, Ordering::Relaxed);
                        ALLOW_MOD_ENDS[allow_n].store(base + size, Ordering::Relaxed);
                        allow_n += 1;
                    }
                } else if bypass_n < MAX_MODULE_RANGES {
                    BYPASS_MOD_STARTS[bypass_n].store(base, Ordering::Relaxed);
                    BYPASS_MOD_ENDS[bypass_n].store(base + size, Ordering::Relaxed);
                    bypass_n += 1;
                }
                if module_has_restored_data(words, idx == 0) && data_n < MAX_MODULE_RANGES {
                    DATA_MOD_STARTS[data_n].store(base, Ordering::Relaxed);
                    DATA_MOD_ENDS[data_n].store(base + size, Ordering::Relaxed);
                    data_n += 1;
                }
            }
            cur = *(cur as *const usize);
            idx += 1;
        }
        ALLOW_MOD_COUNT.store(allow_n as u32, Ordering::Release);
        BYPASS_MOD_COUNT.store(bypass_n as u32, Ordering::Release);
        DATA_MOD_COUNT.store(data_n as u32, Ordering::Release);
        NV_MOD_COUNT.store(nv_n as u32, Ordering::Release);
    }

    let odd = RANGE_SEQ.load(Ordering::Relaxed);
    RANGE_SEQ.store(odd.wrapping_add(1) & !1, Ordering::Release);
    unlock_spin(&RANGE_TABLE_LOCK);
    let _ = LdrUnlockLoaderLock(0, cookie);
}

#[inline]
fn lookup_range_table(caller_rip: u64) -> Option<bool> {
    for _ in 0..4 {
        let s1 = RANGE_SEQ.load(Ordering::Acquire);
        if (s1 & 1) != 0 {
            std::hint::spin_loop();
            continue;
        }
        let an = (ALLOW_MOD_COUNT.load(Ordering::Acquire) as usize).min(MAX_MODULE_RANGES);
        let mut matched: Option<bool> = None;
        for i in 0..an {
            let s = ALLOW_MOD_STARTS[i].load(Ordering::Relaxed);
            let e = ALLOW_MOD_ENDS[i].load(Ordering::Relaxed);
            if caller_rip >= s && caller_rip < e {
                matched = Some(true);
                break;
            }
        }
        if matched.is_none() {
            let bn = (BYPASS_MOD_COUNT.load(Ordering::Acquire) as usize).min(MAX_MODULE_RANGES);
            for i in 0..bn {
                let s = BYPASS_MOD_STARTS[i].load(Ordering::Relaxed);
                let e = BYPASS_MOD_ENDS[i].load(Ordering::Relaxed);
                if caller_rip >= s && caller_rip < e {
                    matched = Some(false);
                    break;
                }
            }
        }
        let s2 = RANGE_SEQ.load(Ordering::Acquire);
        if s1 == s2 {
            return matched;
        }
    }
    None
}

#[inline]
unsafe fn caller_should_use_arena(caller_rip: u64) -> bool {
    if caller_rip == 0 {
        return true;
    }
    if let Some(decision) = lookup_range_table(caller_rip) {
        return decision;
    }
    refresh_module_alloc_ranges();
    lookup_range_table(caller_rip).unwrap_or(false)
}

#[inline]
fn ctrl_ptr() -> *mut ArenaControlBlock {
    ARENA_CTRL_PTR.load(Ordering::Acquire)
}

#[inline]
fn lock_spin(atom: &AtomicU32) {
    while atom
        .compare_exchange_weak(0, 1, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        while atom.load(Ordering::Relaxed) != 0 {
            std::hint::spin_loop();
        }
    }
}

#[inline]
fn unlock_spin(atom: &AtomicU32) {
    atom.store(0, Ordering::Release);
}

pub unsafe fn snapshot_live_process_heap_chunks() -> Vec<(u64, u64)> {
    let mut out = snapshot_bootstrap_chunks();
    let Ok(proc_heap) = GetProcessHeap() else {
        return out;
    };
    if HeapLock(proc_heap).is_err() {
        return out;
    };
    let mut entry: PROCESS_HEAP_ENTRY = std::mem::zeroed();
    let mut steps = 0usize;
    while HeapWalk(proc_heap, &mut entry).is_ok() && steps < 4_000_000 {
        steps += 1;
        if (entry.wFlags & PROCESS_HEAP_ENTRY_BUSY_FLAG) != 0
            && !entry.lpData.is_null()
            && entry.cbData > 0
        {
            out.push((entry.lpData as u64, entry.cbData as u64));
        }
    }
    let _ = HeapUnlock(proc_heap);
    out.sort_unstable_by_key(|c| c.0);
    out.dedup_by_key(|c| c.0);
    out
}

pub unsafe fn init_arena_control(mode: RuntimeInitMode) -> Result<(), &'static str> {
    let is_restore = !matches!(mode, RuntimeInitMode::LaunchFresh);
    IS_RESTORED_PROCESS.store(is_restore, Ordering::Release);
    RESTORED_STACK_COUNT.store(0, Ordering::Release);
    REBASED_MOD_COUNT.store(0, Ordering::Release);
    CROSS_BUILD_EXPORT_MAP_LEN.store(0, Ordering::Release);
    CROSS_BUILD_EXPORT_MAP_PTR.store(null_mut(), Ordering::Release);
    for slot in &REENTRANT_TIDS {
        slot.store(0, Ordering::Release);
    }
    RANGE_TABLE_LOCK.store(0, Ordering::Release);
    RANGE_SEQ.store(0, Ordering::Release);
    ARENAS_LOCKED_FOR_CKPT.store(false, Ordering::Release);
    FROZEN_HEAPS_COUNT.store(0, Ordering::Release);
    FROZEN_RANGES_PTR.store(null_mut(), Ordering::Release);
    FROZEN_BLOCKS_PTR.store(null_mut(), Ordering::Release);
    refresh_module_alloc_ranges();

    let ctrl_size = align_up_64k(std::mem::size_of::<ArenaControlBlock>() as u64) as usize;
    match mode {
        RuntimeInitMode::LaunchFresh => {
            let ptr = VirtualAlloc(
                Some(HEAP_ARENA_BASE as usize as *const c_void),
                ctrl_size,
                MEM_RESERVE | MEM_COMMIT | MEM_WRITE_WATCH,
                PAGE_READWRITE,
            );
            if ptr.is_null() || ptr as u64 != HEAP_ARENA_BASE {
                return Err("VirtualAlloc(HEAP_ARENA_BASE) failed");
            }
            ARENA_CTRL_PTR.store(ptr as *mut ArenaControlBlock, Ordering::Release);
            write_bytes(ptr as *mut u8, 0, ctrl_size);
            let c = ptr as *mut ArenaControlBlock;
            addr_of_mut!((*c).initialized_magic).write(0x4E54_4352_4354_524C);
            (*addr_of!((*c).next_extent_gen)).store(2, Ordering::Release);
            (*addr_of_mut!((*c).heap_extents))[0] = (HEAP_ARENA_BASE, ctrl_size as u64);
            (*addr_of_mut!((*c).heap_extent_gens))[0] = 1;
            addr_of_mut!((*c).heap_extent_count).write(1);
            let mut proc_cookie = 0u32;
            let mut rlen = 0u32;
            let _ = NtQueryInformationProcess(
                -1isize as *mut c_void,
                36,
                &mut proc_cookie as *mut _ as *mut c_void,
                4,
                &mut rlen,
            );
            addr_of_mut!((*c).canonical_process_cookie).write(proc_cookie);
            CANONICAL_PROCESS_COOKIE.store(proc_cookie, Ordering::Release);
            KNOWN_HEAPS_COUNT.store(0, Ordering::Release);
            register_known_process_heap(current_process_heap_fast());
        }
        RuntimeInitMode::RestoreInstrumented => {
            ARENA_CTRL_PTR.store(
                HEAP_ARENA_BASE as usize as *mut ArenaControlBlock,
                Ordering::Release,
            );
            let c = ctrl_ptr();
            let magic = addr_of!((*c).initialized_magic).read();
            if magic != 0x4E54_4352_4354_524C {
                return Err("restored ArenaControlBlock magic mismatch");
            }
            (*addr_of!((*c).lock)).store(0, Ordering::Release);
            (*addr_of!((*c).valloc_lock)).store(0, Ordering::Release);
            let saved_cookie = addr_of!((*c).canonical_process_cookie).read();
            CANONICAL_PROCESS_COOKIE.store(saved_cookie, Ordering::Release);
            let saved_cnt = addr_of!((*c).known_process_heap_count)
                .read()
                .min(MAX_KNOWN_PROCESS_HEAPS);
            let saved_slice = std::slice::from_raw_parts(
                addr_of!((*c).known_process_heaps).cast::<u64>(),
                saved_cnt,
            );
            let mut local_n = 0usize;
            for &h in saved_slice {
                if h != 0 && local_n < MAX_KNOWN_PROCESS_HEAPS {
                    KNOWN_HEAPS_LOCAL[local_n].store(h, Ordering::Relaxed);
                    local_n += 1;
                }
            }
            KNOWN_HEAPS_COUNT.store(local_n as u32, Ordering::Release);
            register_known_process_heap(current_process_heap_fast());
        }
        RuntimeInitMode::RestoreLateAttach {
            saved_process_cookie,
        } => {
            let mut ptr = VirtualAlloc(
                Some(HEAP_ARENA_BASE as usize as *const c_void),
                ctrl_size,
                MEM_RESERVE | MEM_COMMIT | MEM_WRITE_WATCH,
                PAGE_READWRITE,
            );
            if ptr.is_null() {
                ptr = virtual_alloc_in_range(
                    HANDLE::default(),
                    HEAP_ARENA_BASE,
                    HEAP_ARENA_END,
                    ctrl_size,
                    (MEM_RESERVE | MEM_COMMIT | MEM_WRITE_WATCH).0,
                    PAGE_READWRITE.0,
                    0x10000,
                );
            }
            if ptr.is_null() {
                return Err("VirtualAlloc(ArenaControlBlock) failed in RestoreLateAttach");
            }
            ARENA_CTRL_PTR.store(ptr as *mut ArenaControlBlock, Ordering::Release);
            write_bytes(ptr as *mut u8, 0, ctrl_size);
            let c = ptr as *mut ArenaControlBlock;
            addr_of_mut!((*c).initialized_magic).write(0x4E54_4352_4354_524C);
            (*addr_of!((*c).next_extent_gen)).store(2, Ordering::Release);
            (*addr_of_mut!((*c).heap_extents))[0] = (ptr as u64, ctrl_size as u64);
            (*addr_of_mut!((*c).heap_extent_gens))[0] = 1;
            addr_of_mut!((*c).heap_extent_count).write(1);
            let eff_cookie = if saved_process_cookie != 0 {
                saved_process_cookie
            } else {
                let mut pc = 0u32;
                let mut rl = 0u32;
                let _ = NtQueryInformationProcess(
                    -1isize as *mut c_void,
                    36,
                    &mut pc as *mut _ as *mut c_void,
                    4,
                    &mut rl,
                );
                pc
            };
            addr_of_mut!((*c).canonical_process_cookie).write(eff_cookie);
            CANONICAL_PROCESS_COOKIE.store(eff_cookie, Ordering::Release);
            KNOWN_HEAPS_COUNT.store(0, Ordering::Release);
            register_known_process_heap(current_process_heap_fast());
        }
    }
    Ok(())
}

pub unsafe fn register_known_process_heap(heap_addr: u64) {
    if heap_addr == 0 {
        return;
    }
    let cur_n = (KNOWN_HEAPS_COUNT.load(Ordering::Acquire) as usize).min(MAX_KNOWN_PROCESS_HEAPS);
    for i in 0..cur_n {
        if KNOWN_HEAPS_LOCAL[i].load(Ordering::Relaxed) == heap_addr {
            return;
        }
    }
    if cur_n < MAX_KNOWN_PROCESS_HEAPS {
        KNOWN_HEAPS_LOCAL[cur_n].store(heap_addr, Ordering::Release);
        KNOWN_HEAPS_COUNT.store((cur_n + 1) as u32, Ordering::Release);
    }
    let c = ctrl_ptr();
    let lock_ref = &*addr_of!((*c).lock);
    lock_spin(lock_ref);
    let cnt = addr_of!((*c).known_process_heap_count)
        .read()
        .min(MAX_KNOWN_PROCESS_HEAPS);
    let slice =
        std::slice::from_raw_parts_mut(addr_of_mut!((*c).known_process_heaps).cast::<u64>(), MAX_KNOWN_PROCESS_HEAPS);
    if !slice[..cnt].contains(&heap_addr) && cnt < MAX_KNOWN_PROCESS_HEAPS {
        slice[cnt] = heap_addr;
        addr_of_mut!((*c).known_process_heap_count).write(cnt + 1);
    }
    unlock_spin(lock_ref);
}

#[inline]
unsafe fn is_known_process_heap(heap_addr: u64) -> bool {
    if heap_addr == 0 {
        return false;
    }
    if heap_addr == current_process_heap_fast() {
        return true;
    }
    let n = (KNOWN_HEAPS_COUNT.load(Ordering::Acquire) as usize).min(MAX_KNOWN_PROCESS_HEAPS);
    for i in 0..n {
        if KNOWN_HEAPS_LOCAL[i].load(Ordering::Relaxed) == heap_addr {
            return true;
        }
    }
    false
}

#[inline]
unsafe fn is_stale_process_heap(heap_addr: u64) -> bool {
    heap_addr != 0 && heap_addr != current_process_heap_fast() && is_known_process_heap(heap_addr)
}

pub unsafe fn lock_all_arenas_for_checkpoint() {
    if !ARENAS_LOCKED_FOR_CKPT.swap(true, Ordering::AcqRel) {
        let c = ctrl_ptr();
        lock_spin(&*addr_of!((*c).lock));
        lock_spin(&*addr_of!((*c).valloc_lock));
    }
}

pub unsafe fn unlock_all_arenas_after_checkpoint() {
    if ARENAS_LOCKED_FOR_CKPT.swap(false, Ordering::AcqRel) {
        let c = ctrl_ptr();
        unlock_spin(&*addr_of!((*c).valloc_lock));
        unlock_spin(&*addr_of!((*c).lock));
    }
}

pub unsafe fn set_hooks_active(active: bool) {
    HOOKS_ACTIVE.store(active, Ordering::Release);
}

pub unsafe fn futex_register_waiter(tid: u32, addr: u64) -> Option<usize> {
    if tid == 0 || addr == 0 {
        return None;
    }
    let c = ctrl_ptr();
    let tids = std::slice::from_raw_parts(
        addr_of!((*c).futex_tids).cast::<AtomicU32>(),
        MAX_FUTEX_WAITERS,
    );
    let addrs = std::slice::from_raw_parts(
        addr_of!((*c).futex_addrs).cast::<AtomicU64>(),
        MAX_FUTEX_WAITERS,
    );
    for i in 0..MAX_FUTEX_WAITERS {
        if tids[i]
            .compare_exchange(0, tid, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
        {
            addrs[i].store(addr, Ordering::Release);
            return Some(i);
        }
    }
    None
}

pub unsafe fn futex_update_waiter(slot: usize, tid: u32, addr: u64) {
    if slot >= MAX_FUTEX_WAITERS {
        return;
    }
    let c = ctrl_ptr();
    let tids = std::slice::from_raw_parts(
        addr_of!((*c).futex_tids).cast::<AtomicU32>(),
        MAX_FUTEX_WAITERS,
    );
    let addrs = std::slice::from_raw_parts(
        addr_of!((*c).futex_addrs).cast::<AtomicU64>(),
        MAX_FUTEX_WAITERS,
    );
    addrs[slot].store(addr, Ordering::Release);
    tids[slot].store(tid, Ordering::Release);
}

pub unsafe fn futex_clear_waiter(slot: usize) {
    if slot >= MAX_FUTEX_WAITERS {
        return;
    }
    let c = ctrl_ptr();
    let tids = std::slice::from_raw_parts(
        addr_of!((*c).futex_tids).cast::<AtomicU32>(),
        MAX_FUTEX_WAITERS,
    );
    let addrs = std::slice::from_raw_parts(
        addr_of!((*c).futex_addrs).cast::<AtomicU64>(),
        MAX_FUTEX_WAITERS,
    );
    addrs[slot].store(0, Ordering::Release);
    tids[slot].store(0, Ordering::Release);
}

pub unsafe fn futex_collect_waiters(addr: u64, max_wake: usize) -> Vec<u32> {
    let mut out = Vec::new();
    if addr == 0 || max_wake == 0 {
        return out;
    }
    let c = ctrl_ptr();
    let tids = std::slice::from_raw_parts(
        addr_of!((*c).futex_tids).cast::<AtomicU32>(),
        MAX_FUTEX_WAITERS,
    );
    let addrs = std::slice::from_raw_parts(
        addr_of!((*c).futex_addrs).cast::<AtomicU64>(),
        MAX_FUTEX_WAITERS,
    );
    for i in 0..MAX_FUTEX_WAITERS {
        let t = tids[i].load(Ordering::Acquire);
        if t != 0 && addrs[i].load(Ordering::Acquire) == addr {
            out.push(t);
            if out.len() >= max_wake {
                break;
            }
        }
    }
    out
}

pub unsafe fn install_frozen_heap_metadata(heaps: &[u64], ranges: &[(u64, u64)]) {
    let fresh_ph = current_process_heap_fast();
    let mut hn = 0usize;
    for &h in heaps {
        if h != 0 && h != fresh_ph && hn < MAX_FROZEN_NATIVE_HEAPS {
            let mut dup = false;
            for k in 0..hn {
                if FROZEN_HEAPS_LOCAL[k].load(Ordering::Relaxed) == h {
                    dup = true;
                    break;
                }
            }
            if !dup {
                FROZEN_HEAPS_LOCAL[hn].store(h, Ordering::Relaxed);
                hn += 1;
            }
        }
    }
    FROZEN_HEAPS_COUNT.store(hn as u32, Ordering::Release);

    if !ranges.is_empty() {
        let mut clean: Vec<(u64, u64)> = ranges
            .iter()
            .copied()
            .filter(|&(s, e)| s != 0 && e > s)
            .collect();
        clean.sort_unstable_by_key(|r| r.0);
        let mut merged: Vec<(u64, u64)> = Vec::with_capacity(clean.len());
        for (s, e) in clean {
            if let Some(last) = merged.last_mut() {
                if s <= last.1 {
                    last.1 = last.1.max(e);
                    continue;
                }
            }
            merged.push((s, e));
        }
        let tbl = Box::new(FrozenRangeTable {
            ranges: merged.into_boxed_slice(),
        });
        FROZEN_RANGES_PTR.store(Box::into_raw(tbl), Ordering::Release);
    }
}

pub fn snapshot_frozen_heap_metadata() -> (Vec<u64>, Vec<(u64, u64)>) {
    let hn = (FROZEN_HEAPS_COUNT.load(Ordering::Acquire) as usize).min(MAX_FROZEN_NATIVE_HEAPS);
    let mut heaps = Vec::with_capacity(hn);
    for i in 0..hn {
        let h = FROZEN_HEAPS_LOCAL[i].load(Ordering::Relaxed);
        if h != 0 {
            heaps.push(h);
        }
    }
    let rptr = FROZEN_RANGES_PTR.load(Ordering::Acquire);
    let ranges = if rptr.is_null() {
        Vec::new()
    } else {
        unsafe { (*rptr).ranges.to_vec() }
    };
    (heaps, ranges)
}

#[inline]
unsafe fn is_frozen_native_heap(heap_addr: u64) -> bool {
    if heap_addr == 0 || heap_addr == current_process_heap_fast() {
        return false;
    }
    let n = (FROZEN_HEAPS_COUNT.load(Ordering::Acquire) as usize).min(MAX_FROZEN_NATIVE_HEAPS);
    for i in 0..n {
        if FROZEN_HEAPS_LOCAL[i].load(Ordering::Relaxed) == heap_addr {
            return true;
        }
    }
    false
}

#[inline]
fn in_frozen_heap_ranges(addr: u64) -> bool {
    let rptr = FROZEN_RANGES_PTR.load(Ordering::Acquire);
    if rptr.is_null() {
        return false;
    }
    let slice = unsafe { &(*rptr).ranges };
    let idx = slice.partition_point(|&(s, _)| s <= addr);
    if idx == 0 {
        return false;
    }
    let (s, e) = slice[idx - 1];
    addr >= s && addr < e
}

pub unsafe fn install_bootstrap_chunks(chunks: &[BootstrapHeapChunk]) {
    if chunks.is_empty() {
        return;
    }
    let mut combined: Vec<(u64, u64)> = snapshot_bootstrap_chunks();
    combined.reserve(chunks.len());
    for c in chunks {
        if c.addr != 0 {
            combined.push((c.addr, c.size));
        }
    }
    combined.sort_unstable_by_key(|c| c.0);
    combined.dedup_by_key(|c| c.0);
    let mut addrs = Vec::with_capacity(combined.len());
    let mut sizes = Vec::with_capacity(combined.len());
    let mut states = Vec::with_capacity(combined.len());
    for (a, sz) in combined {
        addrs.push(a);
        sizes.push(AtomicU64::new(sz));
        states.push(AtomicU8::new(1));
    }
    let tbl = Box::new(FrozenBlockTable {
        addrs: addrs.into_boxed_slice(),
        sizes: sizes.into_boxed_slice(),
        states: states.into_boxed_slice(),
    });
    FROZEN_BLOCKS_PTR.store(Box::into_raw(tbl), Ordering::Release);
}

pub fn snapshot_bootstrap_chunks() -> Vec<(u64, u64)> {
    let ptr = FROZEN_BLOCKS_PTR.load(Ordering::Acquire);
    if ptr.is_null() {
        return Vec::new();
    }
    let tbl = unsafe { &*ptr };
    let mut out = Vec::new();
    for i in 0..tbl.addrs.len() {
        if tbl.states[i].load(Ordering::Acquire) == 1 {
            out.push((tbl.addrs[i], tbl.sizes[i].load(Ordering::Acquire)));
        }
    }
    out
}

#[inline]
fn frozen_block_size_exact(addr: u64) -> Option<u64> {
    let ptr = FROZEN_BLOCKS_PTR.load(Ordering::Acquire);
    if ptr.is_null() {
        return None;
    }
    let tbl = unsafe { &*ptr };
    let idx = tbl.addrs.binary_search(&addr).ok()?;
    if tbl.states[idx].load(Ordering::Acquire) == 1 {
        Some(tbl.sizes[idx].load(Ordering::Acquire))
    } else {
        None
    }
}

#[inline]
fn frozen_block_free_exact(addr: u64) -> Option<bool> {
    let ptr = FROZEN_BLOCKS_PTR.load(Ordering::Acquire);
    if ptr.is_null() {
        return None;
    }
    let tbl = unsafe { &*ptr };
    let idx = tbl.addrs.binary_search(&addr).ok()?;
    let prev = tbl.states[idx].swap(0, Ordering::AcqRel);
    Some(prev == 1)
}

#[inline]
fn frozen_block_shrink_exact(addr: u64, new_size: u64) -> bool {
    let ptr = FROZEN_BLOCKS_PTR.load(Ordering::Acquire);
    if ptr.is_null() {
        return false;
    }
    let tbl = unsafe { &*ptr };
    let Ok(idx) = tbl.addrs.binary_search(&addr) else {
        return false;
    };
    if tbl.states[idx].load(Ordering::Acquire) != 1 {
        return false;
    }
    tbl.sizes[idx].store(new_size, Ordering::Release);
    true
}

fn size_to_class(size: usize) -> Option<usize> {
    for (idx, &cap) in CLASS_SIZES.iter().enumerate() {
        if size <= cap {
            return Some(idx);
        }
    }
    None
}

#[inline]
unsafe fn alloc_next_extent_gen(c: *mut ArenaControlBlock) -> u64 {
    let g = (*addr_of!((*c).next_extent_gen)).fetch_add(1, Ordering::AcqRel);
    if g == 0 {
        (*addr_of!((*c).next_extent_gen)).fetch_add(1, Ordering::AcqRel).max(1)
    } else {
        g
    }
}

unsafe fn record_heap_extent_locked(c: *mut ArenaControlBlock, base: u64, len: u64) {
    let cnt = addr_of!((*c).heap_extent_count).read();
    if cnt < MAX_EXTENTS {
        let gen = alloc_next_extent_gen(c);
        (*addr_of_mut!((*c).heap_extents))[cnt] = (base, len);
        (*addr_of_mut!((*c).heap_extent_gens))[cnt] = gen;
        addr_of_mut!((*c).heap_extent_count).write(cnt + 1);
    }
}

unsafe fn remove_heap_extent_locked(c: *mut ArenaControlBlock, base: u64) {
    let cnt = addr_of!((*c).heap_extent_count).read();
    for i in 0..cnt {
        if (*addr_of!((*c).heap_extents))[i].0 == base {
            let last = cnt - 1;
            let tail = (*addr_of!((*c).heap_extents))[last];
            let tail_gen = (*addr_of!((*c).heap_extent_gens))[last];
            (*addr_of_mut!((*c).heap_extents))[i] = tail;
            (*addr_of_mut!((*c).heap_extent_gens))[i] = tail_gen;
            addr_of_mut!((*c).heap_extent_count).write(last);
            break;
        }
    }
}

unsafe fn record_valloc_extent_locked(c: *mut ArenaControlBlock, base: u64, len: u64) {
    let cnt = addr_of!((*c).valloc_extent_count).read();
    if cnt < MAX_EXTENTS {
        let gen = alloc_next_extent_gen(c);
        (*addr_of_mut!((*c).valloc_extents))[cnt] = (base, len);
        (*addr_of_mut!((*c).valloc_extent_gens))[cnt] = gen;
        addr_of_mut!((*c).valloc_extent_count).write(cnt + 1);
    }
}

unsafe fn remove_valloc_extent_locked(c: *mut ArenaControlBlock, base: u64) {
    let cnt = addr_of!((*c).valloc_extent_count).read();
    for i in 0..cnt {
        if (*addr_of!((*c).valloc_extents))[i].0 == base {
            let last = cnt - 1;
            let tail = (*addr_of!((*c).valloc_extents))[last];
            let tail_gen = (*addr_of!((*c).valloc_extent_gens))[last];
            (*addr_of_mut!((*c).valloc_extents))[i] = tail;
            (*addr_of_mut!((*c).valloc_extent_gens))[i] = tail_gen;
            addr_of_mut!((*c).valloc_extent_count).write(last);
            break;
        }
    }
}

pub unsafe fn bump_extent_gen_overlapping(range_start: u64, range_len: u64) {
    if range_start < 0x10000 || range_len == 0 || in_runtime_private(range_start) {
        return;
    }
    let c = ctrl_ptr();
    if addr_of!((*c).initialized_magic).read() != 0x4E54_4352_4354_524C {
        return;
    }
    let range_end = range_start.saturating_add(range_len);
    let already_locked = ARENAS_LOCKED_FOR_CKPT.load(Ordering::Acquire);
    let hlock = &*addr_of!((*c).lock);
    let vlock = &*addr_of!((*c).valloc_lock);

    if !already_locked {
        lock_spin(hlock);
    }
    let hcnt = addr_of!((*c).heap_extent_count).read().min(MAX_EXTENTS);
    for i in 0..hcnt {
        let (eb, el) = (*addr_of!((*c).heap_extents))[i];
        if eb != 0 && el != 0 && eb < range_end && range_start < eb.saturating_add(el) {
            (*addr_of_mut!((*c).heap_extent_gens))[i] = alloc_next_extent_gen(c);
        }
    }
    if !already_locked {
        unlock_spin(hlock);
    }

    if !already_locked {
        lock_spin(vlock);
    }
    let vcnt = addr_of!((*c).valloc_extent_count).read().min(MAX_EXTENTS);
    for i in 0..vcnt {
        let (eb, el) = (*addr_of!((*c).valloc_extents))[i];
        if eb != 0 && el != 0 && eb < range_end && range_start < eb.saturating_add(el) {
            (*addr_of_mut!((*c).valloc_extent_gens))[i] = alloc_next_extent_gen(c);
        }
    }
    if !already_locked {
        unlock_spin(vlock);
    }
}

pub fn register_restored_cow_extents(extents: Vec<(u64, u64)>) {
    let _g = ReentrancyGuard::force_enter();
    if let Ok(mut list) = RESTORED_COW_LIST.lock() {
        *list = extents;
    }
    if let Ok(mut dec) = DECOMMITTED_COW_RANGES.lock() {
        dec.clear();
    }
    if let Ok(mut mir) = MIRROR_MAPPED_RANGES.lock() {
        mir.clear();
    }
}

pub fn record_mirror_mapped_range(start: u64, end: u64) {
    let _g = ReentrancyGuard::force_enter();
    if let Ok(mut mir) = MIRROR_MAPPED_RANGES.lock() {
        mir.push((start, end));
    }
}

pub fn remove_mirror_mapped_range(addr: u64) {
    let _g = ReentrancyGuard::force_enter();
    if let Ok(mut mir) = MIRROR_MAPPED_RANGES.lock() {
        mir.retain(|&(s, _)| s != addr);
    }
}

pub fn snapshot_mirror_mapped_ranges() -> Vec<(u64, u64)> {
    let _g = ReentrancyGuard::force_enter();
    MIRROR_MAPPED_RANGES
        .lock()
        .map(|g| g.clone())
        .unwrap_or_default()
}

fn take_exact_restored_cow_base(addr: u64) -> bool {
    let _g = ReentrancyGuard::force_enter();
    let mut removed_span: Option<(u64, u64)> = None;
    if let Ok(mut list) = RESTORED_COW_LIST.lock() {
        if let Some(pos) = list.iter().position(|&(b, _)| b == addr) {
            let (b, sz) = list.swap_remove(pos);
            removed_span = Some((b, b.saturating_add(sz)));
        }
    }
    if let Some((rs, re)) = removed_span {
        if let Ok(mut dec) = DECOMMITTED_COW_RANGES.lock() {
            let mut next = Vec::with_capacity(dec.len());
            for &(ds, de) in dec.iter() {
                if de <= rs || ds >= re {
                    next.push((ds, de));
                } else {
                    if ds < rs {
                        next.push((ds, rs));
                    }
                    if de > re {
                        next.push((re, de));
                    }
                }
            }
            *dec = next;
        }
        true
    } else {
        false
    }
}

fn range_within_restored_cow_extent(start: u64, end: u64) -> bool {
    if end <= start {
        return false;
    }
    let _g = ReentrancyGuard::force_enter();
    let Ok(list) = RESTORED_COW_LIST.lock() else {
        return false;
    };
    list.iter()
        .any(|&(eb, esz)| start >= eb && end <= eb.saturating_add(esz))
}

fn mark_cow_range_decommitted(start: u64, end: u64) {
    if end <= start {
        return;
    }
    let _g = ReentrancyGuard::force_enter();
    if let Ok(mut dec) = DECOMMITTED_COW_RANGES.lock() {
        dec.push((start, end));
        dec.sort_by_key(|r| r.0);
        let mut merged: Vec<(u64, u64)> = Vec::with_capacity(dec.len());
        for (s, e) in dec.drain(..) {
            if let Some(last) = merged.last_mut() {
                if s <= last.1 {
                    last.1 = last.1.max(e);
                    continue;
                }
            }
            merged.push((s, e));
        }
        *dec = merged;
    }
}

fn take_decommitted_cow_overlaps(start: u64, end: u64) -> Vec<(u64, u64)> {
    let mut overlaps = Vec::new();
    if end <= start {
        return overlaps;
    }
    let _g = ReentrancyGuard::force_enter();
    if let Ok(mut dec) = DECOMMITTED_COW_RANGES.lock() {
        let mut remaining = Vec::with_capacity(dec.len());
        for &(ds, de) in dec.iter() {
            if de <= start || ds >= end {
                remaining.push((ds, de));
            } else {
                let ov_s = ds.max(start);
                let ov_e = de.min(end);
                if ov_e > ov_s {
                    overlaps.push((ov_s, ov_e));
                }
                if ds < start {
                    remaining.push((ds, start));
                }
                if de > end {
                    remaining.push((end, de));
                }
            }
        }
        *dec = remaining;
    }
    overlaps
}

unsafe fn free_os_extent(base: *mut c_void) {
    let mut mbi: MEMORY_BASIC_INFORMATION = std::mem::zeroed();
    if VirtualQuery(Some(base), &mut mbi, std::mem::size_of::<MEMORY_BASIC_INFORMATION>()) != 0
        && mbi.Type == MEM_MAPPED
    {
        let _ = take_exact_restored_cow_base(mbi.AllocationBase as u64);
        let _ = NtUnmapViewOfSection(-1isize as *mut c_void, mbi.AllocationBase);
    } else {
        let _ = VirtualFree(base, 0, MEM_RELEASE);
    }
}

unsafe fn arena_alloc(req_size: usize, zero: bool) -> *mut c_void {
    let effective = req_size.max(16);
    let c = ctrl_ptr();
    if let Some(cls) = size_to_class(effective) {
        let cap = CLASS_SIZES[cls];
        let total_block = HEADER_BYTES + cap;
        let lock_ref = &*addr_of!((*c).lock);
        lock_spin(lock_ref);

        let head = (*addr_of!((*c).free_lists))[cls];
        if head != 0 {
            let hdr = head as *mut BlockHeader;
            let next = addr_of!((*hdr).next_free).read();
            (*addr_of_mut!((*c).free_lists))[cls] = next;
            addr_of_mut!((*hdr).magic_and_class).write(MAGIC_LIVE | (cls as u64));
            addr_of_mut!((*hdr).requested_size).write(req_size);
            addr_of_mut!((*hdr).next_free).write(0);
            unlock_spin(lock_ref);
            let user_ptr = (head + HEADER_BYTES) as *mut u8;
            if zero {
                write_bytes(user_ptr, 0, cap);
            }
            return user_ptr as *mut c_void;
        }

        let cur_raw = addr_of!((*c).slab_cursor).read();
        let lim_raw = addr_of!((*c).slab_limit).read();
        let aligned_cur = (cur_raw + 63) & !63;
        if aligned_cur == 0 || aligned_cur + total_block > lim_raw {
            let ctrl_end =
                HEAP_ARENA_BASE + align_up_64k(std::mem::size_of::<ArenaControlBlock>() as u64);
            let slab = virtual_alloc_in_range(
                HANDLE::default(),
                ctrl_end,
                HEAP_ARENA_END,
                SMALL_SLAB_BYTES,
                (MEM_RESERVE | MEM_COMMIT | MEM_WRITE_WATCH).0,
                PAGE_READWRITE.0,
                0x10000,
            );
            if slab.is_null() {
                unlock_spin(lock_ref);
                return null_mut();
            }
            record_heap_extent_locked(c, slab as u64, SMALL_SLAB_BYTES as u64);
            addr_of_mut!((*c).slab_cursor).write(slab as usize);
            addr_of_mut!((*c).slab_limit).write(slab as usize + SMALL_SLAB_BYTES);
        }

        let block_addr = (addr_of!((*c).slab_cursor).read() + 63) & !63;
        addr_of_mut!((*c).slab_cursor).write(block_addr + total_block);
        let hdr = block_addr as *mut BlockHeader;
        addr_of_mut!((*hdr).magic_and_class).write(MAGIC_LIVE | (cls as u64));
        addr_of_mut!((*hdr).requested_size).write(req_size);
        addr_of_mut!((*hdr).capacity).write(cap);
        addr_of_mut!((*hdr).extent_base).write(0);
        addr_of_mut!((*hdr).next_free).write(0);
        unlock_spin(lock_ref);

        let user_ptr = (block_addr + HEADER_BYTES) as *mut u8;
        if zero {
            write_bytes(user_ptr, 0, cap);
        }
        user_ptr as *mut c_void
    } else {
        let total = align_up_64k((HEADER_BYTES + effective) as u64) as usize;
        let ctrl_end =
            HEAP_ARENA_BASE + align_up_64k(std::mem::size_of::<ArenaControlBlock>() as u64);
        let raw = virtual_alloc_in_range(
            HANDLE::default(),
            ctrl_end,
            HEAP_ARENA_END,
            total,
            (MEM_RESERVE | MEM_COMMIT | MEM_WRITE_WATCH).0,
            PAGE_READWRITE.0,
            0x10000,
        );
        if raw.is_null() {
            return null_mut();
        }
        let lock_ref = &*addr_of!((*c).lock);
        lock_spin(lock_ref);
        record_heap_extent_locked(c, raw as u64, total as u64);
        unlock_spin(lock_ref);

        let hdr = raw as *mut BlockHeader;
        addr_of_mut!((*hdr).magic_and_class).write(MAGIC_LIVE | (CLASS_LARGE as u64));
        addr_of_mut!((*hdr).requested_size).write(req_size);
        addr_of_mut!((*hdr).capacity).write(total - HEADER_BYTES);
        addr_of_mut!((*hdr).extent_base).write(raw as usize);
        addr_of_mut!((*hdr).next_free).write(0);
        (raw as usize + HEADER_BYTES) as *mut c_void
    }
}

unsafe fn arena_free(user_ptr: *mut c_void) -> u8 {
    if user_ptr.is_null() {
        return 1;
    }
    let addr = user_ptr as usize;
    if addr < HEADER_BYTES || (addr & (HEADER_BYTES - 1)) != 0 {
        return 1;
    }
    let hdr_addr = addr - HEADER_BYTES;
    let hdr = hdr_addr as *mut BlockHeader;
    let mc = addr_of!((*hdr).magic_and_class).read();
    if (mc & MAGIC_MASK) != MAGIC_LIVE {
        if mc == MAGIC_FREE {
            return 1;
        }
        return 0;
    }
    let cls = (mc & 0xFF) as u8;
    let c = ctrl_ptr();
    let lock_ref = &*addr_of!((*c).lock);
    if cls == CLASS_LARGE {
        let ext_base = addr_of!((*hdr).extent_base).read() as *mut c_void;
        addr_of_mut!((*hdr).magic_and_class).write(MAGIC_FREE);
        lock_spin(lock_ref);
        remove_heap_extent_locked(c, ext_base as u64);
        unlock_spin(lock_ref);
        free_os_extent(ext_base);
        1
    } else if (cls as usize) < NUM_CLASSES {
        let idx = cls as usize;
        lock_spin(lock_ref);
        addr_of_mut!((*hdr).magic_and_class).write(MAGIC_FREE);
        let prev_head = (*addr_of!((*c).free_lists))[idx];
        addr_of_mut!((*hdr).next_free).write(prev_head);
        (*addr_of_mut!((*c).free_lists))[idx] = hdr_addr;
        unlock_spin(lock_ref);
        1
    } else {
        0
    }
}

unsafe fn arena_size(user_ptr: *const c_void) -> usize {
    let addr = user_ptr as usize;
    if addr < HEADER_BYTES || (addr & (HEADER_BYTES - 1)) != 0 {
        return usize::MAX;
    }
    let hdr = (addr - HEADER_BYTES) as *const BlockHeader;
    let mc = addr_of!((*hdr).magic_and_class).read();
    if (mc & MAGIC_MASK) != MAGIC_LIVE {
        return usize::MAX;
    }
    addr_of!((*hdr).requested_size).read()
}

unsafe fn arena_realloc(user_ptr: *mut c_void, flags: u32, new_size: usize) -> *mut c_void {
    if user_ptr.is_null() {
        return arena_alloc(new_size, (flags & HEAP_ZERO_MEMORY_FLAG) != 0);
    }
    let addr = user_ptr as usize;
    if addr < HEADER_BYTES || (addr & (HEADER_BYTES - 1)) != 0 {
        return null_mut();
    }
    let hdr = (addr - HEADER_BYTES) as *mut BlockHeader;
    let mc = addr_of!((*hdr).magic_and_class).read();
    if (mc & MAGIC_MASK) != MAGIC_LIVE {
        return null_mut();
    }
    let old_req = addr_of!((*hdr).requested_size).read();
    let cap = addr_of!((*hdr).capacity).read();
    if new_size <= cap {
        if new_size > old_req && (flags & HEAP_ZERO_MEMORY_FLAG) != 0 {
            write_bytes((addr + old_req) as *mut u8, 0, new_size - old_req);
        }
        addr_of_mut!((*hdr).requested_size).write(new_size);
        return user_ptr;
    }
    if (flags & HEAP_REALLOC_IN_PLACE_ONLY_FLAG) != 0 {
        return null_mut();
    }
    let new_ptr = arena_alloc(new_size, (flags & HEAP_ZERO_MEMORY_FLAG) != 0);
    if new_ptr.is_null() {
        return null_mut();
    }
    copy_nonoverlapping(user_ptr as *const u8, new_ptr as *mut u8, old_req.min(new_size));
    let _ = arena_free(user_ptr);
    new_ptr
}

std::arch::global_asm!(
    ".global asm_hook_rtl_allocate_heap",
    "asm_hook_rtl_allocate_heap:",
    "mov r9, [rsp]",
    "jmp rust_rtl_allocate_heap_impl",
    ".global asm_hook_rtl_encode_pointer",
    "asm_hook_rtl_encode_pointer:",
    "mov rdx, [rsp]",
    "jmp rust_rtl_encode_pointer_impl",
    ".global asm_hook_rtl_decode_pointer",
    "asm_hook_rtl_decode_pointer:",
    "mov rdx, [rsp]",
    "jmp rust_rtl_decode_pointer_impl",
    ".global asm_hook_get_current_thread_id",
    "asm_hook_get_current_thread_id:",
    "mov rcx, [rsp]",
    "jmp rust_get_current_thread_id_impl"
);

extern "system" {
    pub fn asm_hook_rtl_allocate_heap(
        heap: *mut c_void,
        flags: u32,
        size: usize,
    ) -> *mut c_void;
    pub fn asm_hook_rtl_encode_pointer(ptr: *mut c_void) -> *mut c_void;
    pub fn asm_hook_rtl_decode_pointer(ptr: *mut c_void) -> *mut c_void;
    pub fn asm_hook_get_current_thread_id() -> u32;
}

type RtlPointerCodecFn = unsafe extern "system" fn(*mut c_void) -> *mut c_void;

#[inline]
unsafe fn caller_in_main_exe_fast(caller_rip: u64) -> bool {
    let peb: usize;
    std::arch::asm!("mov {}, gs:[0x60]", out(reg) peb, options(nostack, preserves_flags));
    if peb == 0 {
        return false;
    }
    let img_base = *((peb + 0x10) as *const u64);
    if img_base == 0 || caller_rip < img_base || caller_rip >= img_base.saturating_add(0x4000_0000)
    {
        return false;
    }
    if *(img_base as *const u16) != 0x5A4D {
        return false;
    }
    let lfanew = *((img_base + 0x3C) as *const u32) as u64;
    if lfanew == 0 || lfanew > 0x10_0000 {
        return false;
    }
    let size_of_image = *((img_base + lfanew + 24 + 56) as *const u32) as u64;
    caller_rip < img_base.saturating_add(size_of_image)
}

#[inline]
unsafe fn caller_has_restored_data(caller_rip: u64) -> bool {
    if caller_rip == 0 {
        return false;
    }
    if caller_in_main_exe_fast(caller_rip) {
        return true;
    }
    if lookup_range_table(caller_rip).is_none() {
        refresh_module_alloc_ranges();
    }
    let dn = (DATA_MOD_COUNT.load(Ordering::Acquire) as usize).min(MAX_MODULE_RANGES);
    for i in 0..dn {
        let s = DATA_MOD_STARTS[i].load(Ordering::Relaxed);
        let e = DATA_MOD_ENDS[i].load(Ordering::Relaxed);
        if caller_rip >= s && caller_rip < e {
            return true;
        }
    }
    false
}

const POST_RESTORE_PTR_TAG: u64 = 1u64 << 63;

#[no_mangle]
pub unsafe extern "system" fn rust_rtl_encode_pointer_impl(
    ptr: *mut c_void,
    caller_rip: u64,
) -> *mut c_void {
    let c0 = CANONICAL_PROCESS_COOKIE.load(Ordering::Acquire);
    if IS_RESTORED_PROCESS.load(Ordering::Acquire) && c0 != 0 && caller_has_restored_data(caller_rip)
    {
        let raw = ptr as u64;
        let tagged = if raw != 0 && (raw >> 48) == 0 {
            raw | POST_RESTORE_PTR_TAG
        } else {
            raw
        };
        let encoded = (tagged ^ (c0 as u64)).rotate_right(c0 & 0x3F);
        return encoded as usize as *mut c_void;
    }
    let orig: RtlPointerCodecFn =
        std::mem::transmute(ORIG_RTL_ENCODE_POINTER.load(Ordering::Acquire));
    orig(ptr)
}

#[no_mangle]
pub unsafe extern "system" fn rust_rtl_decode_pointer_impl(
    ptr: *mut c_void,
    caller_rip: u64,
) -> *mut c_void {
    let c0 = CANONICAL_PROCESS_COOKIE.load(Ordering::Acquire);
    if IS_RESTORED_PROCESS.load(Ordering::Acquire) && c0 != 0 && caller_has_restored_data(caller_rip)
    {
        let mut decoded = (ptr as u64).rotate_left(c0 & 0x3F) ^ (c0 as u64);
        if (decoded & POST_RESTORE_PTR_TAG) != 0 {
            return (decoded & !POST_RESTORE_PTR_TAG) as usize as *mut c_void;
        }
        let cb_len = CROSS_BUILD_EXPORT_MAP_LEN.load(Ordering::Acquire) as usize;
        let cb_ptr = CROSS_BUILD_EXPORT_MAP_PTR.load(Ordering::Acquire);
        if cb_len > 0 && !cb_ptr.is_null() {
            let slice = std::slice::from_raw_parts(cb_ptr, cb_len);
            if let Ok(idx) = slice.binary_search_by_key(&decoded, |p| p.0) {
                return slice[idx].1 as usize as *mut c_void;
            }
        }
        let rn = (REBASED_MOD_COUNT.load(Ordering::Acquire) as usize).min(MAX_REBASED_MODULES);
        for i in 0..rn {
            let s = REBASED_OLD_STARTS[i].load(Ordering::Relaxed);
            let e = REBASED_OLD_ENDS[i].load(Ordering::Relaxed);
            if decoded >= s && decoded < e {
                let d = REBASED_DELTAS[i].load(Ordering::Relaxed) as i64;
                decoded = (decoded as i64 + d) as u64;
                break;
            }
        }
        return decoded as usize as *mut c_void;
    }
    let orig: RtlPointerCodecFn =
        std::mem::transmute(ORIG_RTL_DECODE_POINTER.load(Ordering::Acquire));
    orig(ptr)
}

#[no_mangle]
pub unsafe extern "system" fn rust_get_current_thread_id_impl(caller_rip: u64) -> u32 {
    let real_tid = current_tid_fast();
    if IS_RESTORED_PROCESS.load(Ordering::Acquire)
        && !is_in_reentrancy()
        && caller_has_restored_data(caller_rip)
    {
        return crate::iocp::translate_real_tid_to_virtual(real_tid);
    }
    real_tid
}

type RtlDeleteCriticalSectionFn = unsafe extern "system" fn(*mut c_void) -> i32;

unsafe fn is_committed_readable_range(addr: usize, len: usize) -> bool {
    if addr < 0x10000 || (addr >> 47) != 0 {
        return false;
    }
    let mut mbi: MEMORY_BASIC_INFORMATION = std::mem::zeroed();
    if VirtualQuery(
        Some(addr as *const c_void),
        &mut mbi,
        std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
    ) == 0
    {
        return false;
    }
    if mbi.State != MEM_COMMIT || (mbi.Protect.0 & (0x01 | 0x100)) != 0 {
        return false;
    }
    let reg_end = (mbi.BaseAddress as usize).saturating_add(mbi.RegionSize);
    addr.saturating_add(len) <= reg_end
}

unsafe fn is_committed_writable_range(addr: usize, len: usize) -> bool {
    if addr < 0x10000 || (addr >> 47) != 0 {
        return false;
    }
    let mut mbi: MEMORY_BASIC_INFORMATION = std::mem::zeroed();
    if VirtualQuery(
        Some(addr as *const c_void),
        &mut mbi,
        std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
    ) == 0
    {
        return false;
    }
    let writable = PAGE_READWRITE.0
        | PAGE_WRITECOPY.0
        | PAGE_EXECUTE_READWRITE.0
        | PAGE_EXECUTE_WRITECOPY.0;
    if mbi.State != MEM_COMMIT
        || (mbi.Protect.0 & (0x01 | 0x100)) != 0
        || (mbi.Protect.0 & writable) == 0
    {
        return false;
    }
    let reg_end = (mbi.BaseAddress as usize).saturating_add(mbi.RegionSize);
    addr.saturating_add(len) <= reg_end
}

pub unsafe extern "system" fn hook_rtl_delete_critical_section(cs: *mut c_void) -> i32 {
    let orig: RtlDeleteCriticalSectionFn =
        std::mem::transmute(ORIG_RTL_DELETE_CRITICAL_SECTION.load(Ordering::Acquire));
    if IS_RESTORED_PROCESS.load(Ordering::Acquire) && !cs.is_null() {
        let cs_addr = cs as usize;
        if is_committed_writable_range(cs_addr, 40) {
            let dbg = *(cs_addr as *const usize);
            if dbg != 0 && dbg != usize::MAX {
                let entry_addr = dbg.wrapping_add(0x10);
                let mut valid_links = false;
                if is_committed_readable_range(dbg, 0x30) {
                    let flink = *(entry_addr as *const usize);
                    let blink = *((entry_addr + 8) as *const usize);
                    if is_committed_readable_range(flink, 16)
                        && is_committed_readable_range(blink, 16)
                        && *((flink + 8) as *const usize) == entry_addr
                        && *(blink as *const usize) == entry_addr
                    {
                        valid_links = true;
                    }
                }
                if !valid_links {
                    *(cs_addr as *mut usize) = usize::MAX;
                    *((cs_addr + 0x18) as *mut usize) = 0;
                }
            }
        }
    }
    orig(cs)
}

#[no_mangle]
pub unsafe extern "system" fn rust_rtl_allocate_heap_impl(
    heap: *mut c_void,
    flags: u32,
    size: usize,
    caller_rip: u64,
) -> *mut c_void {
    let heap_u64 = heap as u64;
    let frozen_heap = is_frozen_native_heap(heap_u64);
    let known_heap = is_known_process_heap(heap_u64) || frozen_heap;
    if !HOOKS_ACTIVE.load(Ordering::Acquire)
        || is_in_reentrancy()
        || !known_heap
        || !caller_should_use_arena(caller_rip)
    {
        let effective_heap = if is_stale_process_heap(heap_u64) || frozen_heap {
            current_process_heap_fast() as usize as *mut c_void
        } else {
            heap
        };
        let orig: RtlAllocateHeapFn =
            std::mem::transmute(ORIG_RTL_ALLOCATE_HEAP.load(Ordering::Acquire));
        return orig(effective_heap, flags, size);
    }

    let _guard = ReentrancyGuard::force_enter();
    let zero = (flags & HEAP_ZERO_MEMORY_FLAG) != 0 || size <= 4096;
    arena_alloc(size, zero)
}

static IS_RESTORED_PROCESS: AtomicBool = AtomicBool::new(false);
static RESTORED_STACK_COUNT: AtomicU32 = AtomicU32::new(0);
static RESTORED_STACK_LOWS: [AtomicU64; 256] = [const { AtomicU64::new(0) }; 256];
static RESTORED_STACK_HIGHS: [AtomicU64; 256] = [const { AtomicU64::new(0) }; 256];

pub fn register_restored_stack_ranges(ranges: &[(u64, u64)]) {
    let mut n = 0usize;
    for &(low, high) in ranges {
        if low != 0 && high > low && n < 256 {
            RESTORED_STACK_LOWS[n].store(low, Ordering::Relaxed);
            RESTORED_STACK_HIGHS[n].store(high, Ordering::Relaxed);
            n += 1;
        }
    }
    RESTORED_STACK_COUNT.store(n as u32, Ordering::Release);
}

pub fn register_rebased_modules(rebased: &[(u64, u64, i64)]) {
    let mut n = 0usize;
    for &(old_s, old_e, delta) in rebased {
        if old_s != 0 && old_e > old_s && delta != 0 && n < MAX_REBASED_MODULES {
            REBASED_OLD_STARTS[n].store(old_s, Ordering::Relaxed);
            REBASED_OLD_ENDS[n].store(old_e, Ordering::Relaxed);
            REBASED_DELTAS[n].store(delta as u64, Ordering::Relaxed);
            n += 1;
        }
    }
    REBASED_MOD_COUNT.store(n as u32, Ordering::Release);
}

pub fn register_cross_build_export_remaps(pairs: &[(u64, u64)]) {
    let _g = ReentrancyGuard::force_enter();
    let prev_len = CROSS_BUILD_EXPORT_MAP_LEN.swap(0, Ordering::AcqRel) as usize;
    let prev_ptr = CROSS_BUILD_EXPORT_MAP_PTR.swap(null_mut(), Ordering::AcqRel);
    if !prev_ptr.is_null() && prev_len > 0 {
        unsafe {
            let _ = Box::from_raw(std::ptr::slice_from_raw_parts_mut(prev_ptr, prev_len));
        }
    }
    if pairs.is_empty() {
        return;
    }
    let mut owned = pairs.to_vec();
    owned.sort_unstable_by_key(|p| p.0);
    owned.dedup_by_key(|p| p.0);
    let len = owned.len().min(u32::MAX as usize);
    owned.truncate(len);
    let boxed = owned.into_boxed_slice();
    let raw = Box::into_raw(boxed) as *mut (u64, u64);
    CROSS_BUILD_EXPORT_MAP_PTR.store(raw, Ordering::Release);
    CROSS_BUILD_EXPORT_MAP_LEN.store(len as u32, Ordering::Release);
}

#[inline]
unsafe fn is_non_heap_restored_addr(addr: u64) -> bool {
    if (addr & 0xF) != 0 || addr < 0x10000 || addr >= 0x0000_7FF0_0000_0000 {
        return true;
    }
    let stack_base: u64;
    let dealloc_stack: u64;
    std::arch::asm!(
        "mov {sb}, gs:[0x08]",
        "mov {ds}, gs:[0x1478]",
        sb = out(reg) stack_base,
        ds = out(reg) dealloc_stack,
        options(nostack, preserves_flags)
    );
    if dealloc_stack != 0 && addr >= dealloc_stack && addr < stack_base {
        return true;
    }
    let cnt = (RESTORED_STACK_COUNT.load(Ordering::Acquire) as usize).min(256);
    for i in 0..cnt {
        let low = RESTORED_STACK_LOWS[i].load(Ordering::Relaxed);
        let high = RESTORED_STACK_HIGHS[i].load(Ordering::Relaxed);
        if addr >= low && addr < high {
            return true;
        }
    }
    false
}

pub unsafe extern "system" fn hook_rtl_destroy_heap(heap: *mut c_void) -> *mut c_void {
    let hu = heap as u64;
    if hu != 0 && (is_frozen_native_heap(hu) || is_stale_process_heap(hu)) {
        let n = (FROZEN_HEAPS_COUNT.load(Ordering::Acquire) as usize).min(MAX_FROZEN_NATIVE_HEAPS);
        for i in 0..n {
            let _ = FROZEN_HEAPS_LOCAL[i].compare_exchange(hu, 0, Ordering::AcqRel, Ordering::Relaxed);
        }
        return null_mut();
    }
    let ptr = ORIG_RTL_DESTROY_HEAP.load(Ordering::Acquire);
    if ptr.is_null() {
        return null_mut();
    }
    let orig: RtlDestroyHeapFn = std::mem::transmute(ptr);
    orig(heap)
}

pub unsafe extern "system" fn hook_rtl_free_heap(
    heap: *mut c_void,
    flags: u32,
    ptr: *mut c_void,
) -> u8 {
    if ptr.is_null() {
        return 1;
    }
    let addr = ptr as u64;
    if in_heap_arena(addr) {
        let _guard = ReentrancyGuard::force_enter();
        return arena_free(ptr);
    }
    if let Some(was_live) = frozen_block_free_exact(addr) {
        return u8::from(was_live);
    }
    if in_frozen_heap_ranges(addr) {
        return 1;
    }
    if IS_RESTORED_PROCESS.load(Ordering::Acquire)
        && (is_frozen_native_heap(heap as u64)
            || is_stale_process_heap(heap as u64)
            || is_non_heap_restored_addr(addr))
    {
        return 1;
    }
    let orig: RtlFreeHeapFn = std::mem::transmute(ORIG_RTL_FREE_HEAP.load(Ordering::Acquire));
    orig(heap, flags, ptr)
}

pub unsafe extern "system" fn hook_rtl_reallocate_heap(
    heap: *mut c_void,
    flags: u32,
    ptr: *mut c_void,
    size: usize,
) -> *mut c_void {
    if ptr.is_null() {
        return rust_rtl_allocate_heap_impl(heap, flags, size, 0);
    }
    let addr = ptr as u64;
    if in_heap_arena(addr) {
        let _guard = ReentrancyGuard::force_enter();
        return arena_realloc(ptr, flags, size);
    }
    if let Some(old_sz) = frozen_block_size_exact(addr) {
        if (flags & HEAP_REALLOC_IN_PLACE_ONLY_FLAG) != 0 {
            if (size as u64) <= old_sz && frozen_block_shrink_exact(addr, size as u64) {
                return ptr;
            }
            return null_mut();
        }
        let _guard = ReentrancyGuard::force_enter();
        let zero = (flags & HEAP_ZERO_MEMORY_FLAG) != 0 || size <= 4096;
        let new_ptr = arena_alloc(size, zero);
        if new_ptr.is_null() {
            return null_mut();
        }
        let copy_len = (old_sz as usize).min(size);
        if copy_len > 0 {
            copy_nonoverlapping(ptr as *const u8, new_ptr as *mut u8, copy_len);
        }
        let _ = frozen_block_free_exact(addr);
        return new_ptr;
    }
    if in_frozen_heap_ranges(addr)
        || is_frozen_native_heap(heap as u64)
        || is_stale_process_heap(heap as u64)
    {
        return null_mut();
    }
    let orig: RtlReAllocateHeapFn =
        std::mem::transmute(ORIG_RTL_REALLOCATE_HEAP.load(Ordering::Acquire));
    orig(heap, flags, ptr, size)
}

pub unsafe extern "system" fn hook_rtl_size_heap(
    heap: *mut c_void,
    flags: u32,
    ptr: *const c_void,
) -> usize {
    if ptr.is_null() {
        return 0;
    }
    let addr = ptr as u64;
    if in_heap_arena(addr) {
        return arena_size(ptr);
    }
    if let Some(sz) = frozen_block_size_exact(addr) {
        return sz as usize;
    }
    if in_frozen_heap_ranges(addr)
        || is_frozen_native_heap(heap as u64)
        || is_stale_process_heap(heap as u64)
    {
        return usize::MAX;
    }
    let orig: RtlSizeHeapFn = std::mem::transmute(ORIG_RTL_SIZE_HEAP.load(Ordering::Acquire));
    orig(heap, flags, ptr)
}

pub unsafe extern "system" fn hook_rtl_validate_heap(
    heap: *mut c_void,
    flags: u32,
    ptr: *const c_void,
) -> u8 {
    if ptr.is_null() {
        if is_frozen_native_heap(heap as u64) || is_stale_process_heap(heap as u64) {
            return 1;
        }
        let orig: RtlValidateHeapFn =
            std::mem::transmute(ORIG_RTL_VALIDATE_HEAP.load(Ordering::Acquire));
        return orig(heap, flags, ptr);
    }
    let addr = ptr as u64;
    if in_heap_arena(addr) {
        return u8::from(arena_size(ptr) != usize::MAX);
    }
    if frozen_block_size_exact(addr).is_some() {
        return 1;
    }
    if in_frozen_heap_ranges(addr)
        || is_frozen_native_heap(heap as u64)
        || is_stale_process_heap(heap as u64)
    {
        return 0;
    }
    let orig: RtlValidateHeapFn =
        std::mem::transmute(ORIG_RTL_VALIDATE_HEAP.load(Ordering::Acquire));
    orig(heap, flags, ptr)
}

unsafe fn try_satisfy_cow_mapped_valloc(
    _process_handle: *mut c_void,
    req_base: *mut c_void,
    req_size: usize,
    base_address: *mut *mut c_void,
    region_size: *mut usize,
    allocation_type: u32,
    protect: u32,
) -> Option<i32> {
    let raw_addr = req_base as u64;
    if req_base.is_null()
        || req_size == 0
        || raw_addr < 0x10000
        || (raw_addr >> 47) != 0
        || in_runtime_private(raw_addr)
    {
        return None;
    }
    let page_start = (req_base as usize) & !0xFFF;
    let end_unaligned = (req_base as usize).checked_add(req_size)?;
    let page_end = end_unaligned.checked_add(0xFFF)? & !0xFFF;
    let aligned_len = page_end.checked_sub(page_start)?;
    if aligned_len == 0 {
        return None;
    }

    let is_reset_only =
        (allocation_type & MEM_RESET_MASK) != 0 && (allocation_type & !MEM_RESET_MASK) == 0;
    let is_commit_only =
        (allocation_type & MEM_COMMIT.0) != 0 && (allocation_type & MEM_RESERVE.0) == 0;
    if !is_reset_only && !is_commit_only {
        return None;
    }

    if is_reset_only {
        let mut cursor = page_start;
        while cursor < page_end {
            let mut mbi: MEMORY_BASIC_INFORMATION = std::mem::zeroed();
            if VirtualQuery(
                Some(cursor as *const c_void),
                &mut mbi,
                std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
            ) == 0
            {
                return None;
            }
            if mbi.State.0 == 0x10000 {
                return None;
            }
            let next = (mbi.BaseAddress as usize).saturating_add(mbi.RegionSize);
            if next <= cursor {
                return None;
            }
            cursor = next;
        }
        bump_extent_gen_overlapping(page_start as u64, aligned_len as u64);
        *base_address = page_start as *mut c_void;
        *region_size = aligned_len;
        return Some(STATUS_SUCCESS);
    }

    if !range_within_restored_cow_extent(page_start as u64, page_end as u64) {
        return None;
    }

    let mut cursor = page_start;
    while cursor < page_end {
        let mut mbi: MEMORY_BASIC_INFORMATION = std::mem::zeroed();
        if VirtualQuery(
            Some(cursor as *const c_void),
            &mut mbi,
            std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
        ) == 0
        {
            return None;
        }
        if mbi.Type != MEM_MAPPED || mbi.State != MEM_COMMIT {
            return None;
        }
        let next = (mbi.BaseAddress as usize).saturating_add(mbi.RegionSize);
        if next <= cursor {
            return None;
        }
        cursor = next;
    }

    let self_proc = -1isize as *mut c_void;
    let decommitted_subs = take_decommitted_cow_overlaps(page_start as u64, page_end as u64);
    for (sub_s, sub_e) in decommitted_subs {
        let sub_len = (sub_e - sub_s) as usize;
        if sub_len == 0 {
            continue;
        }
        let mut p_base = sub_s as usize as *mut c_void;
        let mut p_len = sub_len;
        let mut old_p = 0u32;
        let pst = hook_nt_protect_virtual_memory(
            self_proc,
            &mut p_base,
            &mut p_len,
            PAGE_WRITECOPY.0,
            &mut old_p,
        );
        if !nt_ok(pst) {
            return None;
        }
        write_bytes(sub_s as usize as *mut u8, 0, sub_len);
    }

    if protect != 0 {
        let mut p_base = page_start as *mut c_void;
        let mut p_len = aligned_len;
        let mut old_p = 0u32;
        let pst = hook_nt_protect_virtual_memory(
            self_proc,
            &mut p_base,
            &mut p_len,
            protect,
            &mut old_p,
        );
        if !nt_ok(pst) {
            return None;
        }
    }

    *base_address = page_start as *mut c_void;
    *region_size = aligned_len;
    Some(STATUS_SUCCESS)
}

pub unsafe extern "system" fn hook_discard_virtual_memory(
    virtual_address: *mut c_void,
    size: usize,
) -> u32 {
    if !virtual_address.is_null() && size > 0 && !is_in_reentrancy() {
        let _g = ReentrancyGuard::force_enter();
        bump_extent_gen_overlapping(virtual_address as u64, size as u64);
    }
    let ptr = ORIG_DISCARD_VM_KBASE.load(Ordering::Acquire);
    let eff = if !ptr.is_null() {
        ptr
    } else {
        ORIG_DISCARD_VM_K32.load(Ordering::Acquire)
    };
    if eff.is_null() {
        return 87;
    }
    let orig: DiscardVirtualMemoryFn = std::mem::transmute(eff);
    orig(virtual_address, size)
}

pub unsafe extern "system" fn hook_nt_allocate_virtual_memory(
    process_handle: *mut c_void,
    base_address: *mut *mut c_void,
    zero_bits: usize,
    region_size: *mut usize,
    allocation_type: u32,
    protect: u32,
) -> i32 {
    let orig: NtAllocateVirtualMemoryFn =
        std::mem::transmute(ORIG_NT_ALLOCATE_VM.load(Ordering::Acquire));

    let is_self = process_handle as isize == -1 || process_handle.is_null();
    let saved_base = if !base_address.is_null() {
        *base_address
    } else {
        null_mut()
    };
    let saved_size = if !region_size.is_null() {
        *region_size
    } else {
        0
    };

    if is_self
        && (allocation_type & MEM_RESERVE.0) != 0
        && (is_in_cuda_driver_call() || is_current_thread_nvidia_bg())
    {
        let st = orig(
            process_handle,
            base_address,
            zero_bits,
            region_size,
            allocation_type,
            protect,
        );
        if nt_ok(st)
            && !base_address.is_null()
            && !(*base_address).is_null()
            && !region_size.is_null()
        {
            let ab = *base_address as u64;
            let al = *region_size as u64;
            if !in_runtime_private(ab) && al > 0 {
                record_mirror_mapped_range(ab, ab.saturating_add(al));
            }
        }
        return st;
    }

    if HOOKS_ACTIVE.load(Ordering::Acquire)
        && !is_in_reentrancy()
        && is_self
        && !base_address.is_null()
        && !region_size.is_null()
        && saved_base.is_null()
        && zero_bits == 0
        && (allocation_type & MEM_RESERVE.0) != 0
    {
        let _guard = ReentrancyGuard::force_enter();
        let req_len = align_up_64k(saved_size as u64) as usize;
        let ptr = virtual_alloc_in_range(
            HANDLE::default(),
            VALLOC_ARENA_BASE,
            VALLOC_ARENA_END,
            req_len,
            allocation_type | MEM_WRITE_WATCH.0,
            protect,
            0x10000,
        );
        if !ptr.is_null() && !in_runtime_private(ptr as u64) {
            let c = ctrl_ptr();
            let vlock = &*addr_of!((*c).valloc_lock);
            lock_spin(vlock);
            record_valloc_extent_locked(c, ptr as u64, req_len as u64);
            unlock_spin(vlock);
            *base_address = ptr;
            *region_size = req_len;
            return STATUS_SUCCESS;
        }
    }

    let st = orig(
        process_handle,
        base_address,
        zero_bits,
        region_size,
        allocation_type,
        protect,
    );
    if nt_ok(st)
        && is_self
        && !saved_base.is_null()
        && saved_size > 0
        && (allocation_type & MEM_RESET_MASK) != 0
        && !is_in_reentrancy()
    {
        let _guard = ReentrancyGuard::force_enter();
        bump_extent_gen_overlapping(saved_base as u64, saved_size as u64);
    }
    if !nt_ok(st) && is_self && !base_address.is_null() && !region_size.is_null() {
        if let Some(cow_st) = try_satisfy_cow_mapped_valloc(
            process_handle,
            saved_base,
            saved_size,
            base_address,
            region_size,
            allocation_type,
            protect,
        ) {
            return cow_st;
        }
    }
    if nt_ok(st)
        && HOOKS_ACTIVE.load(Ordering::Acquire)
        && !is_in_reentrancy()
        && is_self
        && !base_address.is_null()
        && !(*base_address).is_null()
        && !region_size.is_null()
        && (allocation_type & MEM_RESERVE.0) != 0
    {
        let allocated_base = *base_address as u64;
        let allocated_len = *region_size as u64;
        if !in_runtime_private(allocated_base) && allocated_len > 0 {
            let _guard = ReentrancyGuard::force_enter();
            let c = ctrl_ptr();
            let vlock = &*addr_of!((*c).valloc_lock);
            lock_spin(vlock);
            record_valloc_extent_locked(c, allocated_base, allocated_len);
            unlock_spin(vlock);
        }
    }
    st
}

pub unsafe extern "system" fn hook_nt_allocate_virtual_memory_ex(
    process_handle: *mut c_void,
    base_address: *mut *mut c_void,
    region_size: *mut usize,
    allocation_type: u32,
    protect: u32,
    extended_parameters: *mut MemExtendedParameter,
    extended_parameter_count: u32,
) -> i32 {
    let orig: NtAllocateVirtualMemoryExFn =
        std::mem::transmute(ORIG_NT_ALLOCATE_VM_EX.load(Ordering::Acquire));

    let is_self = process_handle as isize == -1 || process_handle.is_null();
    let saved_base = if !base_address.is_null() {
        *base_address
    } else {
        null_mut()
    };
    let saved_size = if !region_size.is_null() {
        *region_size
    } else {
        0
    };

    if is_self
        && (allocation_type & MEM_RESERVE.0) != 0
        && (is_in_cuda_driver_call() || is_current_thread_nvidia_bg())
    {
        let st = orig(
            process_handle,
            base_address,
            region_size,
            allocation_type,
            protect,
            extended_parameters,
            extended_parameter_count,
        );
        if nt_ok(st)
            && !base_address.is_null()
            && !(*base_address).is_null()
            && !region_size.is_null()
        {
            let ab = *base_address as u64;
            let al = *region_size as u64;
            if !in_runtime_private(ab) && al > 0 {
                record_mirror_mapped_range(ab, ab.saturating_add(al));
            }
        }
        return st;
    }

    if HOOKS_ACTIVE.load(Ordering::Acquire)
        && !is_in_reentrancy()
        && is_self
        && !base_address.is_null()
        && !region_size.is_null()
        && saved_base.is_null()
        && extended_parameter_count == 0
        && (allocation_type & MEM_RESERVE.0) != 0
    {
        let _guard = ReentrancyGuard::force_enter();
        let req_len = align_up_64k(saved_size as u64) as usize;
        let ptr = virtual_alloc_in_range(
            HANDLE::default(),
            VALLOC_ARENA_BASE,
            VALLOC_ARENA_END,
            req_len,
            allocation_type | MEM_WRITE_WATCH.0,
            protect,
            0x10000,
        );
        if !ptr.is_null() && !in_runtime_private(ptr as u64) {
            let c = ctrl_ptr();
            let vlock = &*addr_of!((*c).valloc_lock);
            lock_spin(vlock);
            record_valloc_extent_locked(c, ptr as u64, req_len as u64);
            unlock_spin(vlock);
            *base_address = ptr;
            *region_size = req_len;
            return STATUS_SUCCESS;
        }
    }

    let st = orig(
        process_handle,
        base_address,
        region_size,
        allocation_type,
        protect,
        extended_parameters,
        extended_parameter_count,
    );
    if nt_ok(st)
        && is_self
        && !saved_base.is_null()
        && saved_size > 0
        && (allocation_type & MEM_RESET_MASK) != 0
        && !is_in_reentrancy()
    {
        let _guard = ReentrancyGuard::force_enter();
        bump_extent_gen_overlapping(saved_base as u64, saved_size as u64);
    }
    if !nt_ok(st)
        && is_self
        && extended_parameter_count == 0
        && !base_address.is_null()
        && !region_size.is_null()
    {
        if let Some(cow_st) = try_satisfy_cow_mapped_valloc(
            process_handle,
            saved_base,
            saved_size,
            base_address,
            region_size,
            allocation_type,
            protect,
        ) {
            return cow_st;
        }
    }
    if nt_ok(st)
        && HOOKS_ACTIVE.load(Ordering::Acquire)
        && !is_in_reentrancy()
        && is_self
        && !base_address.is_null()
        && !(*base_address).is_null()
        && !region_size.is_null()
        && (allocation_type & MEM_RESERVE.0) != 0
    {
        let allocated_base = *base_address as u64;
        let allocated_len = *region_size as u64;
        if !in_runtime_private(allocated_base) && allocated_len > 0 {
            let _guard = ReentrancyGuard::force_enter();
            let c = ctrl_ptr();
            let vlock = &*addr_of!((*c).valloc_lock);
            lock_spin(vlock);
            record_valloc_extent_locked(c, allocated_base, allocated_len);
            unlock_spin(vlock);
        }
    }
    st
}

pub unsafe extern "system" fn hook_nt_free_virtual_memory(
    process_handle: *mut c_void,
    base_address: *mut *mut c_void,
    region_size: *mut usize,
    free_type: u32,
) -> i32 {
    let is_self = process_handle as isize == -1 || process_handle.is_null();
    let mut deferred_mirror_release_addr: u64 = 0;
    if is_self && !base_address.is_null() && !(*base_address).is_null() {
        let addr = *base_address as u64;
        if !in_runtime_private(addr) {
            if (free_type & MEM_RELEASE.0) != 0 {
                let req_zero_len = region_size.is_null() || *region_size == 0;
                if req_zero_len {
                    deferred_mirror_release_addr = addr;
                }
                if req_zero_len && !is_in_reentrancy() {
                    let _guard = ReentrancyGuard::force_enter();
                    let c = ctrl_ptr();
                    if addr_of!((*c).initialized_magic).read() == 0x4E54_4352_4354_524C {
                        let vlock = &*addr_of!((*c).valloc_lock);
                        lock_spin(vlock);
                        remove_valloc_extent_locked(c, addr);
                        unlock_spin(vlock);
                    }
                }
                if req_zero_len {
                    let mut mbi: MEMORY_BASIC_INFORMATION = std::mem::zeroed();
                    if VirtualQuery(
                        Some(*base_address),
                        &mut mbi,
                        std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
                    ) != 0
                        && mbi.Type == MEM_MAPPED
                        && (mbi.AllocationBase as u64) == addr
                        && take_exact_restored_cow_base(addr)
                    {
                        let ust = NtUnmapViewOfSection(-1isize as *mut c_void, mbi.AllocationBase);
                        if nt_ok(ust) && deferred_mirror_release_addr != 0 {
                            remove_mirror_mapped_range(deferred_mirror_release_addr);
                        }
                        return ust;
                    }
                }
            } else if (free_type & MEM_DECOMMIT.0) != 0
                && !region_size.is_null()
                && *region_size > 0
            {
                if !is_in_reentrancy() {
                    let _guard = ReentrancyGuard::force_enter();
                    bump_extent_gen_overlapping(addr, *region_size as u64);
                }
                let page_start = (*base_address as usize) & !0xFFF;
                let end_unaligned = (*base_address as usize).saturating_add(*region_size);
                let page_end = end_unaligned.saturating_add(0xFFF) & !0xFFF;
                let aligned_len = page_end.saturating_sub(page_start);
                if aligned_len > 0
                    && range_within_restored_cow_extent(page_start as u64, page_end as u64)
                {
                    let mut mbi: MEMORY_BASIC_INFORMATION = std::mem::zeroed();
                    if VirtualQuery(
                        Some(*base_address),
                        &mut mbi,
                        std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
                    ) != 0
                        && mbi.Type == MEM_MAPPED
                        && mbi.State == MEM_COMMIT
                    {
                        let mut p_base = page_start as *mut c_void;
                        let mut p_len = aligned_len;
                        let mut old_p = 0u32;
                        let pst = hook_nt_protect_virtual_memory(
                            -1isize as *mut c_void,
                            &mut p_base,
                            &mut p_len,
                            PAGE_NOACCESS.0,
                            &mut old_p,
                        );
                        if nt_ok(pst) {
                            mark_cow_range_decommitted(page_start as u64, page_end as u64);
                            *base_address = p_base;
                            *region_size = p_len;
                            return STATUS_SUCCESS;
                        }
                    }
                }
            }
        }
    }

    let orig: NtFreeVirtualMemoryFn = std::mem::transmute(ORIG_NT_FREE_VM.load(Ordering::Acquire));
    let st = orig(process_handle, base_address, region_size, free_type);
    if nt_ok(st) && deferred_mirror_release_addr != 0 {
        remove_mirror_mapped_range(deferred_mirror_release_addr);
    }
    st
}

pub unsafe extern "system" fn hook_nt_protect_virtual_memory(
    process_handle: *mut c_void,
    base_address: *mut *mut c_void,
    region_size: *mut usize,
    new_protect: u32,
    old_protect: *mut u32,
) -> i32 {
    let orig: NtProtectVirtualMemoryFn =
        std::mem::transmute(ORIG_NT_PROTECT_VM.load(Ordering::Acquire));
    let status = orig(
        process_handle,
        base_address,
        region_size,
        new_protect,
        old_protect,
    );
    if nt_ok(status) || base_address.is_null() || (*base_address).is_null() {
        return status;
    }
    let fallback = if new_protect == PAGE_READWRITE.0 {
        Some(PAGE_WRITECOPY.0)
    } else if new_protect == PAGE_EXECUTE_READWRITE.0 {
        Some(PAGE_EXECUTE_WRITECOPY.0)
    } else {
        None
    };
    if let Some(alt_prot) = fallback {
        orig(
            process_handle,
            base_address,
            region_size,
            alt_prot,
            old_protect,
        )
    } else {
        status
    }
}

pub unsafe fn refresh_locked_arena_extents(
    heap: &mut Vec<(u64, u64)>,
    valloc: &mut Vec<(u64, u64)>,
    gens: &mut Vec<(u64, u64)>,
) {
    let c = ctrl_ptr();
    heap.clear();
    valloc.clear();
    gens.clear();

    let hcnt = addr_of!((*c).heap_extent_count).read().min(MAX_EXTENTS);
    let hslice = std::slice::from_raw_parts(addr_of!((*c).heap_extents).cast::<(u64, u64)>(), hcnt);
    let hgens = std::slice::from_raw_parts(addr_of!((*c).heap_extent_gens).cast::<u64>(), hcnt);
    if heap.capacity() >= hcnt {
        heap.extend_from_slice(hslice);
    }
    if gens.capacity() >= hcnt * 2 {
        for (&(b, _), &g) in hslice.iter().zip(hgens.iter()) {
            if b != 0 && g != 0 {
                gens.push((b, g));
            }
        }
    }

    let vcnt = addr_of!((*c).valloc_extent_count).read().min(MAX_EXTENTS);
    let vslice =
        std::slice::from_raw_parts(addr_of!((*c).valloc_extents).cast::<(u64, u64)>(), vcnt);
    let vgens = std::slice::from_raw_parts(addr_of!((*c).valloc_extent_gens).cast::<u64>(), vcnt);
    if valloc.capacity() >= vcnt {
        valloc.extend_from_slice(vslice);
    }
    if gens.capacity() >= gens.len() + vcnt {
        for (&(b, _), &g) in vslice.iter().zip(vgens.iter()) {
            if b != 0 && g != 0 {
                gens.push((b, g));
            }
        }
    }
}

pub unsafe fn snapshot_arena_extents() -> (Vec<(u64, u64)>, Vec<(u64, u64)>, Vec<(u64, u64)>) {
    let c = ctrl_ptr();
    let already_locked = ARENAS_LOCKED_FOR_CKPT.load(Ordering::Acquire);
    let hlock = &*addr_of!((*c).lock);
    let vlock = &*addr_of!((*c).valloc_lock);

    let mut heap = Vec::with_capacity(MAX_EXTENTS);
    let mut valloc = Vec::with_capacity(MAX_EXTENTS);
    let mut gens = Vec::with_capacity(MAX_EXTENTS * 2);

    if !already_locked {
        lock_spin(hlock);
    }
    let hcnt = addr_of!((*c).heap_extent_count).read().min(MAX_EXTENTS);
    let hslice = std::slice::from_raw_parts(addr_of!((*c).heap_extents).cast::<(u64, u64)>(), hcnt);
    heap.extend_from_slice(hslice);
    let hgens = std::slice::from_raw_parts(addr_of!((*c).heap_extent_gens).cast::<u64>(), hcnt);
    for (&(b, _), &g) in heap.iter().zip(hgens.iter()) {
        if b != 0 && g != 0 {
            gens.push((b, g));
        }
    }
    if !already_locked {
        unlock_spin(hlock);
    }

    if !already_locked {
        lock_spin(vlock);
    }
    let vcnt = addr_of!((*c).valloc_extent_count).read().min(MAX_EXTENTS);
    let vslice =
        std::slice::from_raw_parts(addr_of!((*c).valloc_extents).cast::<(u64, u64)>(), vcnt);
    valloc.extend_from_slice(vslice);
    let vgens = std::slice::from_raw_parts(addr_of!((*c).valloc_extent_gens).cast::<u64>(), vcnt);
    for (&(b, _), &g) in valloc.iter().zip(vgens.iter()) {
        if b != 0 && g != 0 {
            gens.push((b, g));
        }
    }
    if !already_locked {
        unlock_spin(vlock);
    }
    (heap, valloc, gens)
}

#![allow(non_snake_case, non_camel_case_types)]

use anyhow::{bail, Context, Result};
use std::ffi::c_void;
use std::mem::size_of;
use windows::Win32::Foundation::{CloseHandle, HANDLE, NTSTATUS};
use windows::Win32::System::Diagnostics::Debug::{ReadProcessMemory, CONTEXT};
use windows::Win32::System::Memory::{
    VirtualQueryEx, MEMORY_BASIC_INFORMATION, MEM_COMMIT,
};

pub const STATUS_SUCCESS: i32 = 0;
pub const STATUS_INFO_LENGTH_MISMATCH: i32 = -1073741820;
pub const STATUS_ACCESS_DENIED: i32 = -1073741790;
pub const CONTEXT_ALL_AMD64: u32 = 0x0010_001F;
pub const CONTEXT_XSTATE_AMD64: u32 = 0x0010_0040;
pub const XSTATE_AVX_FEATURE_ID: u32 = 2;
pub const XSTATE_MASK_AVX_BIT: u64 = 1u64 << 2;
pub const SECTION_ALL_ACCESS_MASK: u32 = 0x000F_001F;
pub const VIEW_UNMAP: u32 = 2;
pub const SEC_COMMIT_FLAG: u32 = 0x0800_0000;

#[repr(C, align(16))]
#[derive(Clone)]
pub struct AlignedContext(pub CONTEXT);

impl AlignedContext {
    pub fn zeroed() -> Self {
        Self(unsafe { std::mem::zeroed() })
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < size_of::<CONTEXT>() {
            bail!("context buffer too small: {} < {}", bytes.len(), size_of::<CONTEXT>());
        }
        let mut out = Self::zeroed();
        unsafe {
            std::ptr::copy_nonoverlapping(
                bytes.as_ptr(),
                &mut out.0 as *mut CONTEXT as *mut u8,
                size_of::<CONTEXT>(),
            );
        }
        Ok(out)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = vec![0u8; size_of::<CONTEXT>()];
        unsafe {
            std::ptr::copy_nonoverlapping(
                &self.0 as *const CONTEXT as *const u8,
                out.as_mut_ptr(),
                size_of::<CONTEXT>(),
            );
        }
        out
    }
}

#[repr(C)]
#[derive(Copy, Clone, Default)]
pub struct UnicodeString {
    pub Length: u16,
    pub MaximumLength: u16,
    pub Buffer: *mut u16,
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct ObjectAttributes {
    pub Length: u32,
    pub RootDirectory: *mut c_void,
    pub ObjectName: *mut UnicodeString,
    pub Attributes: u32,
    pub SecurityDescriptor: *mut c_void,
    pub SecurityQualityOfService: *mut c_void,
}

#[repr(C)]
#[derive(Copy, Clone, Default)]
pub struct IoStatusBlock {
    pub Status: isize,
    pub Information: usize,
}

#[repr(C)]
#[derive(Copy, Clone, Default)]
pub struct ProcessBasicInformation {
    pub ExitStatus: i32,
    pub PebBaseAddress: *mut c_void,
    pub AffinityMask: usize,
    pub BasePriority: i32,
    pub UniqueProcessId: usize,
    pub InheritedFromUniqueProcessId: usize,
}

#[repr(C)]
#[derive(Copy, Clone, Default)]
pub struct ClientId {
    pub UniqueProcess: *mut c_void,
    pub UniqueThread: *mut c_void,
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct ThreadBasicInformation {
    pub ExitStatus: i32,
    pub TebBaseAddress: *mut c_void,
    pub ClientId: ClientId,
    pub AffinityMask: usize,
    pub Priority: i32,
    pub BasePriority: i32,
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct MemAddressRequirements {
    pub LowestStartingAddress: *mut c_void,
    pub HighestEndingAddress: *mut c_void,
    pub Alignment: usize,
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct MemExtendedParameter {
    pub BitFlags: u64,
    pub Pointer: *mut c_void,
}

pub const MEM_EXTENDED_PARAMETER_ADDRESS_REQUIREMENTS: u64 = 1;

#[repr(C)]
#[derive(Copy, Clone, Default)]
pub struct SystemHandleTableEntryInfoEx {
    pub Object: *mut c_void,
    pub UniqueProcessId: usize,
    pub HandleValue: usize,
    pub GrantedAccess: u32,
    pub CreatorBackTraceIndex: u16,
    pub ObjectTypeIndex: u16,
    pub HandleAttributes: u32,
    pub Reserved: u32,
}

#[repr(C)]
#[derive(Copy, Clone, Default)]
pub struct EventBasicInformation {
    pub EventType: i32,
    pub EventState: i32,
}

#[repr(C)]
#[derive(Copy, Clone, Default)]
pub struct SemaphoreBasicInformation {
    pub CurrentCount: i32,
    pub MaximumCount: i32,
}

#[repr(C)]
#[derive(Copy, Clone, Default)]
pub struct MutantBasicInformation {
    pub CurrentCount: i32,
    pub OwnedByCaller: u8,
    pub AbandonedState: u8,
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct FileCompletionInformation {
    pub Port: *mut c_void,
    pub Key: *mut c_void,
}

#[repr(C)]
#[derive(Copy, Clone, Default)]
pub struct FileIoCompletionInformation {
    pub KeyContext: usize,
    pub ApcContext: usize,
    pub IoStatusBlock: IoStatusBlock,
}

#[repr(C)]
#[derive(Copy, Clone, Default)]
pub struct IoCompletionBasicInformation {
    pub Depth: u32,
}

#[repr(C)]
#[derive(Copy, Clone, Default)]
pub struct FileModeInformation {
    pub Mode: u32,
}

#[repr(C)]
#[derive(Copy, Clone, Default)]
pub struct TimerBasicInformation {
    pub RemainingTime: i64,
    pub TimerState: u8,
    pub _pad: [u8; 7],
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct SectionBasicInformation {
    pub BaseAddress: *mut c_void,
    pub AllocationAttributes: u32,
    pub _pad: u32,
    pub MaximumSize: i64,
}

impl Default for SectionBasicInformation {
    fn default() -> Self {
        Self {
            BaseAddress: std::ptr::null_mut(),
            AllocationAttributes: 0,
            _pad: 0,
            MaximumSize: 0,
        }
    }
}

#[link(name = "ntdll")]
extern "system" {
    pub fn NtQueryInformationProcess(
        ProcessHandle: *mut c_void,
        ProcessInformationClass: u32,
        ProcessInformation: *mut c_void,
        ProcessInformationLength: u32,
        ReturnLength: *mut u32,
    ) -> i32;

    pub fn NtQueryInformationThread(
        ThreadHandle: *mut c_void,
        ThreadInformationClass: u32,
        ThreadInformation: *mut c_void,
        ThreadInformationLength: u32,
        ReturnLength: *mut u32,
    ) -> i32;

    pub fn NtQuerySystemInformation(
        SystemInformationClass: u32,
        SystemInformation: *mut c_void,
        SystemInformationLength: u32,
        ReturnLength: *mut u32,
    ) -> i32;

    pub fn NtQueryObject(
        Handle: *mut c_void,
        ObjectInformationClass: u32,
        ObjectInformation: *mut c_void,
        ObjectInformationLength: u32,
        ReturnLength: *mut u32,
    ) -> i32;

    pub fn NtCompareObjects(
        FirstObjectHandle: *mut c_void,
        SecondObjectHandle: *mut c_void,
    ) -> i32;

    pub fn NtQueryEvent(
        EventHandle: *mut c_void,
        EventInformationClass: u32,
        EventInformation: *mut c_void,
        EventInformationLength: u32,
        ReturnLength: *mut u32,
    ) -> i32;

    pub fn NtQuerySemaphore(
        SemaphoreHandle: *mut c_void,
        SemaphoreInformationClass: u32,
        SemaphoreInformation: *mut c_void,
        SemaphoreInformationLength: u32,
        ReturnLength: *mut u32,
    ) -> i32;

    pub fn NtQueryMutant(
        MutantHandle: *mut c_void,
        MutantInformationClass: u32,
        MutantInformation: *mut c_void,
        MutantInformationLength: u32,
        ReturnLength: *mut u32,
    ) -> i32;

    pub fn NtQueryTimer(
        TimerHandle: *mut c_void,
        TimerInformationClass: u32,
        TimerInformation: *mut c_void,
        TimerInformationLength: u32,
        ReturnLength: *mut u32,
    ) -> i32;

    pub fn NtQuerySection(
        SectionHandle: *mut c_void,
        SectionInformationClass: u32,
        SectionInformation: *mut c_void,
        SectionInformationLength: usize,
        ReturnLength: *mut usize,
    ) -> i32;

    pub fn NtQueryVolumeInformationFile(
        FileHandle: *mut c_void,
        IoStatusBlock: *mut IoStatusBlock,
        FsInformation: *mut c_void,
        Length: u32,
        FsInformationClass: u32,
    ) -> i32;

    pub fn NtGetWriteWatch(
        ProcessHandle: *mut c_void,
        Flags: u32,
        BaseAddress: *mut c_void,
        RegionSize: usize,
        UserAddressArray: *mut *mut c_void,
        EntriesInUserAddressArray: *mut usize,
        Granularity: *mut u32,
    ) -> i32;

    pub fn NtResetWriteWatch(
        ProcessHandle: *mut c_void,
        BaseAddress: *mut c_void,
        RegionSize: usize,
    ) -> i32;

    pub fn NtCreateSection(
        SectionHandle: *mut *mut c_void,
        DesiredAccess: u32,
        ObjectAttributes: *mut ObjectAttributes,
        MaximumSize: *mut i64,
        SectionPageProtection: u32,
        AllocationAttributes: u32,
        FileHandle: *mut c_void,
    ) -> i32;

    pub fn NtMapViewOfSection(
        SectionHandle: *mut c_void,
        ProcessHandle: *mut c_void,
        BaseAddress: *mut *mut c_void,
        ZeroBits: usize,
        CommitSize: usize,
        SectionOffset: *mut i64,
        ViewSize: *mut usize,
        InheritDisposition: u32,
        AllocationType: u32,
        Win32Protect: u32,
    ) -> i32;

    pub fn NtUnmapViewOfSection(
        ProcessHandle: *mut c_void,
        BaseAddress: *mut c_void,
    ) -> i32;

    pub fn NtAllocateVirtualMemoryEx(
        ProcessHandle: *mut c_void,
        BaseAddress: *mut *mut c_void,
        RegionSize: *mut usize,
        AllocationType: u32,
        PageProtection: u32,
        ExtendedParameters: *mut MemExtendedParameter,
        ExtendedParameterCount: u32,
    ) -> i32;

    pub fn NtOpenFile(
        FileHandle: *mut *mut c_void,
        DesiredAccess: u32,
        ObjectAttributes: *mut ObjectAttributes,
        IoStatusBlock: *mut IoStatusBlock,
        ShareAccess: u32,
        OpenOptions: u32,
    ) -> i32;

    pub fn NtQueryInformationFile(
        FileHandle: *mut c_void,
        IoStatusBlock: *mut IoStatusBlock,
        FileInformation: *mut c_void,
        Length: u32,
        FileInformationClass: u32,
    ) -> i32;

    pub fn NtSetInformationFile(
        FileHandle: *mut c_void,
        IoStatusBlock: *mut IoStatusBlock,
        FileInformation: *mut c_void,
        Length: u32,
        FileInformationClass: u32,
    ) -> i32;

    pub fn NtCreateIoCompletion(
        IoCompletionHandle: *mut *mut c_void,
        DesiredAccess: u32,
        ObjectAttributes: *mut ObjectAttributes,
        Count: u32,
    ) -> i32;

    pub fn NtSetIoCompletion(
        IoCompletionHandle: *mut c_void,
        KeyContext: usize,
        ApcContext: usize,
        IoStatus: i32,
        IoStatusInformation: usize,
    ) -> i32;

    pub fn NtRemoveIoCompletion(
        IoCompletionHandle: *mut c_void,
        KeyContext: *mut usize,
        ApcContext: *mut usize,
        IoStatusBlock: *mut IoStatusBlock,
        Timeout: *mut i64,
    ) -> i32;

    pub fn NtRemoveIoCompletionEx(
        IoCompletionHandle: *mut c_void,
        IoCompletionInformation: *mut FileIoCompletionInformation,
        Count: u32,
        NumEntriesRemoved: *mut u32,
        Timeout: *mut i64,
        Alertable: u8,
    ) -> i32;

    pub fn NtQueryIoCompletion(
        IoCompletionHandle: *mut c_void,
        IoCompletionInformationClass: u32,
        IoCompletionInformation: *mut c_void,
        IoCompletionInformationLength: u32,
        ReturnLength: *mut u32,
    ) -> i32;

    pub fn NtCreateWaitCompletionPacket(
        WaitCompletionPacketHandle: *mut *mut c_void,
        DesiredAccess: u32,
        ObjectAttributes: *mut ObjectAttributes,
    ) -> i32;

    pub fn NtAssociateWaitCompletionPacket(
        WaitCompletionPacketHandle: *mut c_void,
        IoCompletionHandle: *mut c_void,
        TargetObjectHandle: *mut c_void,
        KeyContext: *mut c_void,
        ApcContext: *mut c_void,
        IoStatus: i32,
        IoStatusInformation: usize,
        AlreadySignaled: *mut u8,
    ) -> i32;

    pub fn NtCancelWaitCompletionPacket(
        WaitCompletionPacketHandle: *mut c_void,
        RemoveSignaledPacket: u8,
    ) -> i32;

    pub fn NtWaitForAlertByThreadId(
        Address: *mut c_void,
        Timeout: *mut i64,
    ) -> i32;

    pub fn NtAlertThreadByThreadId(
        ThreadId: usize,
    ) -> i32;

    pub fn RtlWaitOnAddress(
        Address: *const c_void,
        CompareAddress: *const c_void,
        AddressSize: usize,
        Timeout: *mut i64,
    ) -> i32;

    pub fn NtSuspendProcess(ProcessHandle: *mut c_void) -> i32;
    pub fn NtResumeProcess(ProcessHandle: *mut c_void) -> i32;

    pub fn LdrLockLoaderLock(Flags: u32, Disposition: *mut u32, Cookie: *mut usize) -> i32;
    pub fn LdrUnlockLoaderLock(Flags: u32, Cookie: usize) -> i32;

    pub fn RtlGetVersion(lpVersionInformation: *mut OsVersionInfoExW) -> i32;
}

#[link(name = "mincore")]
extern "system" {
    pub fn VirtualAlloc2(
        Process: *mut c_void,
        BaseAddress: *mut c_void,
        Size: usize,
        AllocationType: u32,
        PageProtection: u32,
        ExtendedParameters: *mut MemExtendedParameter,
        ParameterCount: u32,
    ) -> *mut c_void;
}

#[link(name = "kernel32")]
extern "system" {
    pub fn CreateWaitableTimerExW(
        lpTimerAttributes: *const c_void,
        lpTimerName: *const u16,
        dwFlags: u32,
        dwDesiredAccess: u32,
    ) -> *mut c_void;

    pub fn OpenWaitableTimerW(
        dwDesiredAccess: u32,
        bInheritHandle: i32,
        lpTimerName: *const u16,
    ) -> *mut c_void;

    pub fn SetWaitableTimer(
        hTimer: *mut c_void,
        lpDueTime: *const i64,
        lPeriod: i32,
        pfnCompletionRoutine: *const c_void,
        lpArgToCompletionRoutine: *const c_void,
        fResume: i32,
    ) -> i32;

    pub fn GetWriteWatch(
        dwFlags: u32,
        lpBaseAddress: *mut c_void,
        dwRegionSize: usize,
        lpAddresses: *mut *mut c_void,
        lpdwCount: *mut usize,
        lpdwGranularity: *mut u32,
    ) -> u32;

    pub fn GetEnabledXStateFeatures() -> u64;

    pub fn InitializeContext(
        Buffer: *mut c_void,
        ContextFlags: u32,
        Context: *mut *mut CONTEXT,
        ContextLength: *mut u32,
    ) -> i32;

    pub fn GetXStateFeaturesMask(Context: *const CONTEXT, FeatureMask: *mut u64) -> i32;

    pub fn SetXStateFeaturesMask(Context: *mut CONTEXT, FeatureMask: u64) -> i32;

    pub fn LocateXStateFeature(
        Context: *mut CONTEXT,
        FeatureId: u32,
        Length: *mut u32,
    ) -> *mut c_void;
}

#[repr(C)]
pub struct OsVersionInfoExW {
    pub dwOSVersionInfoSize: u32,
    pub dwMajorVersion: u32,
    pub dwMinorVersion: u32,
    pub dwBuildNumber: u32,
    pub dwPlatformId: u32,
    pub szCSDVersion: [u16; 128],
    pub wServicePackMajor: u16,
    pub wServicePackMinor: u16,
    pub wSuiteMask: u16,
    pub wProductType: u8,
    pub wReserved: u8,
}

pub fn query_os_version() -> (String, u32) {
    unsafe {
        let mut info: OsVersionInfoExW = std::mem::zeroed();
        info.dwOSVersionInfoSize = size_of::<OsVersionInfoExW>() as u32;
        if RtlGetVersion(&mut info) == 0 {
            (
                format!("{}.{}.{}", info.dwMajorVersion, info.dwMinorVersion, info.dwBuildNumber),
                info.dwBuildNumber,
            )
        } else {
            ("10.0.0".into(), 0)
        }
    }
}

pub fn virtual_alloc_in_range(
    process: HANDLE,
    low_inclusive: u64,
    high_exclusive: u64,
    size: usize,
    alloc_type: u32,
    protect: u32,
    alignment: usize,
) -> *mut c_void {
    let mut req = MemAddressRequirements {
        LowestStartingAddress: low_inclusive as usize as *mut c_void,
        HighestEndingAddress: (high_exclusive - 1) as usize as *mut c_void,
        Alignment: alignment,
    };
    let mut ext = MemExtendedParameter {
        BitFlags: MEM_EXTENDED_PARAMETER_ADDRESS_REQUIREMENTS,
        Pointer: &mut req as *mut _ as *mut c_void,
    };
    let proc_raw = if process.is_invalid() || process.0.is_null() {
        std::ptr::null_mut()
    } else {
        process.0
    };
    unsafe {
        VirtualAlloc2(
            proc_raw,
            std::ptr::null_mut(),
            size,
            alloc_type,
            protect,
            &mut ext,
            1,
        )
    }
}

pub fn query_peb_address(h_proc: HANDLE) -> Result<u64> {
    let mut pbi = ProcessBasicInformation::default();
    let mut ret_len = 0u32;
    let status = unsafe {
        NtQueryInformationProcess(
            h_proc.0,
            0,
            &mut pbi as *mut _ as *mut c_void,
            size_of::<ProcessBasicInformation>() as u32,
            &mut ret_len,
        )
    };
    if status != STATUS_SUCCESS || pbi.PebBaseAddress.is_null() {
        bail!("NtQueryInformationProcess(Basic) failed: 0x{:08x}", status as u32);
    }
    Ok(pbi.PebBaseAddress as u64)
}

pub fn query_teb_address(h_thread: HANDLE) -> Result<u64> {
    let mut tbi: ThreadBasicInformation = unsafe { std::mem::zeroed() };
    let mut ret_len = 0u32;
    let status = unsafe {
        NtQueryInformationThread(
            h_thread.0,
            0,
            &mut tbi as *mut _ as *mut c_void,
            size_of::<ThreadBasicInformation>() as u32,
            &mut ret_len,
        )
    };
    if status != STATUS_SUCCESS || tbi.TebBaseAddress.is_null() {
        bail!("NtQueryInformationThread(Basic) failed: 0x{:08x}", status as u32);
    }
    Ok(tbi.TebBaseAddress as u64)
}

pub fn read_remote_exact(h_proc: HANDLE, addr: u64, out: &mut [u8]) -> Result<()> {
    let mut read = 0usize;
    unsafe {
        ReadProcessMemory(
            h_proc,
            addr as usize as *const c_void,
            out.as_mut_ptr() as *mut c_void,
            out.len(),
            Some(&mut read),
        )
        .with_context(|| format!("ReadProcessMemory at 0x{addr:x} len={}", out.len()))?;
    }
    if read != out.len() {
        bail!("short ReadProcessMemory at 0x{addr:x}: {read} != {}", out.len());
    }
    Ok(())
}

pub fn read_remote_u64(h_proc: HANDLE, addr: u64) -> Result<u64> {
    let mut buf = [0u8; 8];
    read_remote_exact(h_proc, addr, &mut buf)?;
    Ok(u64::from_le_bytes(buf))
}

pub fn read_remote_u32(h_proc: HANDLE, addr: u64) -> Result<u32> {
    let mut buf = [0u8; 4];
    read_remote_exact(h_proc, addr, &mut buf)?;
    Ok(u32::from_le_bytes(buf))
}

pub fn read_remote_u16(h_proc: HANDLE, addr: u64) -> Result<u16> {
    let mut buf = [0u8; 2];
    read_remote_exact(h_proc, addr, &mut buf)?;
    Ok(u16::from_le_bytes(buf))
}

pub fn read_remote_utf16(h_proc: HANDLE, addr: u64, byte_len: usize) -> Result<String> {
    if addr == 0 || byte_len == 0 {
        return Ok(String::new());
    }
    let mut raw = vec![0u8; byte_len];
    read_remote_exact(h_proc, addr, &mut raw)?;
    let words: Vec<u16> = raw
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .take_while(|&w| w != 0)
        .collect();
    Ok(String::from_utf16_lossy(&words))
}

#[derive(Debug, Clone)]
pub struct PeModuleInspection {
    pub timestamp: u32,
    pub size_of_image: u32,
    pub security_cookie_va: Option<u64>,
    pub tls_index_va: Option<u64>,
    pub tls_template_len: usize,
}

pub fn inspect_remote_pe(h_proc: HANDLE, module_base: u64) -> Result<PeModuleInspection> {
    let mz = read_remote_u16(h_proc, module_base)?;
    if mz != 0x5A4D {
        bail!("invalid DOS signature at 0x{module_base:x}");
    }
    let e_lfanew = read_remote_u32(h_proc, module_base + 0x3C)? as u64;
    let nt_hdr = module_base + e_lfanew;
    let pe_sig = read_remote_u32(h_proc, nt_hdr)?;
    if pe_sig != 0x0000_4550 {
        bail!("invalid PE signature at 0x{nt_hdr:x}");
    }
    let timestamp = read_remote_u32(h_proc, nt_hdr + 8)?;
    let opt_hdr = nt_hdr + 24;
    let magic = read_remote_u16(h_proc, opt_hdr)?;
    if magic != 0x20B {
        bail!("not PE32+ at 0x{module_base:x}");
    }
    let size_of_image = read_remote_u32(h_proc, opt_hdr + 56)?;
    let num_rvas = read_remote_u32(h_proc, opt_hdr + 108)?;

    let mut security_cookie_va = None;
    if num_rvas > 10 {
        let load_cfg_rva = read_remote_u32(h_proc, opt_hdr + 112 + 10 * 8)? as u64;
        let load_cfg_sz = read_remote_u32(h_proc, opt_hdr + 112 + 10 * 8 + 4)?;
        if load_cfg_rva != 0 && load_cfg_sz >= 0x60 {
            let cookie_ptr = read_remote_u64(h_proc, module_base + load_cfg_rva + 0x58)?;
            if cookie_ptr >= module_base && cookie_ptr < module_base + size_of_image as u64 {
                security_cookie_va = Some(cookie_ptr);
            }
        }
    }

    let mut tls_index_va = None;
    let mut tls_template_len = 0usize;
    if num_rvas > 9 {
        let tls_rva = read_remote_u32(h_proc, opt_hdr + 112 + 9 * 8)? as u64;
        let tls_sz = read_remote_u32(h_proc, opt_hdr + 112 + 9 * 8 + 4)?;
        if tls_rva != 0 && tls_sz >= 0x28 {
            let tls_dir = module_base + tls_rva;
            let raw_start = read_remote_u64(h_proc, tls_dir)?;
            let raw_end = read_remote_u64(h_proc, tls_dir + 8)?;
            let idx_va = read_remote_u64(h_proc, tls_dir + 16)?;
            let zero_fill = read_remote_u32(h_proc, tls_dir + 32)? as usize;
            if idx_va != 0 && raw_end >= raw_start {
                tls_index_va = Some(idx_va);
                tls_template_len = (raw_end - raw_start) as usize + zero_fill;
            }
        }
    }

    Ok(PeModuleInspection {
        timestamp,
        size_of_image,
        security_cookie_va,
        tls_index_va,
        tls_template_len,
    })
}

pub unsafe fn inspect_local_pe_security_cookie(module_base: u64) -> Option<*mut u64> {
    if module_base == 0 {
        return None;
    }
    let mz = *(module_base as *const u16);
    if mz != 0x5A4D {
        return None;
    }
    let e_lfanew = *((module_base + 0x3C) as *const u32) as u64;
    let nt_hdr = module_base + e_lfanew;
    if *(nt_hdr as *const u32) != 0x0000_4550 {
        return None;
    }
    let opt_hdr = nt_hdr + 24;
    if *(opt_hdr as *const u16) != 0x20B {
        return None;
    }
    let size_of_image = *((opt_hdr + 56) as *const u32) as u64;
    let num_rvas = *((opt_hdr + 108) as *const u32);
    if num_rvas <= 10 {
        return None;
    }
    let load_cfg_rva = *((opt_hdr + 112 + 10 * 8) as *const u32) as u64;
    let load_cfg_sz = *((opt_hdr + 112 + 10 * 8 + 4) as *const u32);
    if load_cfg_rva == 0 || load_cfg_sz < 0x60 {
        return None;
    }
    let cookie_va = *((module_base + load_cfg_rva + 0x58) as *const u64);
    if cookie_va >= module_base && cookie_va < module_base + size_of_image {
        Some(cookie_va as *mut u64)
    } else {
        None
    }
}

pub unsafe fn inspect_local_pe_tls_index(module_base: u64) -> Option<(u32, usize)> {
    if module_base == 0 {
        return None;
    }
    let mz = *(module_base as *const u16);
    if mz != 0x5A4D {
        return None;
    }
    let e_lfanew = *((module_base + 0x3C) as *const u32) as u64;
    let nt_hdr = module_base + e_lfanew;
    if *(nt_hdr as *const u32) != 0x0000_4550 {
        return None;
    }
    let opt_hdr = nt_hdr + 24;
    if *(opt_hdr as *const u16) != 0x20B {
        return None;
    }
    let num_rvas = *((opt_hdr + 108) as *const u32);
    if num_rvas <= 9 {
        return None;
    }
    let tls_rva = *((opt_hdr + 112 + 9 * 8) as *const u32) as u64;
    let tls_sz = *((opt_hdr + 112 + 9 * 8 + 4) as *const u32);
    if tls_rva == 0 || tls_sz < 0x28 {
        return None;
    }
    let tls_dir = module_base + tls_rva;
    let raw_start = *(tls_dir as *const u64);
    let raw_end = *((tls_dir + 8) as *const u64);
    let idx_va = *((tls_dir + 16) as *const u64);
    let zero_fill = *((tls_dir + 32) as *const u32) as usize;
    if idx_va == 0 || raw_end < raw_start {
        return None;
    }
    let tls_idx = *(idx_va as *const u32);
    let len = (raw_end - raw_start) as usize + zero_fill;
    Some((tls_idx, len))
}

#[derive(Debug, Clone)]
pub struct RemoteModuleInfo {
    pub full_path: String,
    pub base: u64,
    pub size: u64,
}

pub fn walk_remote_peb_modules(h_proc: HANDLE) -> Result<Vec<RemoteModuleInfo>> {
    let peb = query_peb_address(h_proc)?;
    let ldr = read_remote_u64(h_proc, peb + 0x18)?;
    if ldr == 0 {
        return Ok(Vec::new());
    }
    let list_head = ldr + 0x20;
    let mut curr = read_remote_u64(h_proc, list_head)?;
    let mut out = Vec::new();
    let mut guard = 0usize;
    while curr != 0 && curr != list_head && guard < 1024 {
        guard += 1;
        let entry_base = curr - 0x10;
        let dll_base = read_remote_u64(h_proc, entry_base + 0x30).unwrap_or(0);
        let size_of_image = read_remote_u32(h_proc, entry_base + 0x40).unwrap_or(0) as u64;
        let name_len = read_remote_u16(h_proc, entry_base + 0x48).unwrap_or(0) as usize;
        let name_buf = read_remote_u64(h_proc, entry_base + 0x50).unwrap_or(0);
        if dll_base != 0 && size_of_image != 0 {
            let full_path = read_remote_utf16(h_proc, name_buf, name_len).unwrap_or_default();
            out.push(RemoteModuleInfo {
                full_path,
                base: dll_base,
                size: size_of_image,
            });
        }
        curr = match read_remote_u64(h_proc, curr) {
            Ok(next) => next,
            Err(_) => break,
        };
    }
    Ok(out)
}

pub fn read_remote_process_params(h_proc: HANDLE) -> Result<(String, String, Vec<(String, String)>)> {
    let peb = query_peb_address(h_proc)?;
    let params = read_remote_u64(h_proc, peb + 0x20)?;
    if params == 0 {
        return Ok((String::new(), String::new(), Vec::new()));
    }
    let wd_len = read_remote_u16(h_proc, params + 0x38).unwrap_or(0) as usize;
    let wd_ptr = read_remote_u64(h_proc, params + 0x40).unwrap_or(0);
    let working_dir = read_remote_utf16(h_proc, wd_ptr, wd_len).unwrap_or_default();

    let cmd_len = read_remote_u16(h_proc, params + 0x70).unwrap_or(0) as usize;
    let cmd_ptr = read_remote_u64(h_proc, params + 0x78).unwrap_or(0);
    let cmdline = read_remote_utf16(h_proc, cmd_ptr, cmd_len).unwrap_or_default();

    let env_ptr = read_remote_u64(h_proc, params + 0x80).unwrap_or(0);
    let env_size = read_remote_u64(h_proc, params + 0x3F0).unwrap_or(0) as usize;
    let mut env_pairs = Vec::new();
    if env_ptr != 0 {
        let cap = if env_size > 0 && env_size <= 1024 * 1024 {
            env_size
        } else {
            65536
        };
        let mut raw = Vec::new();
        let mut cursor = env_ptr;
        while raw.len() < cap {
            let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
            let got = unsafe {
                VirtualQueryEx(
                    h_proc,
                    Some(cursor as usize as *const c_void),
                    &mut mbi,
                    size_of::<MEMORY_BASIC_INFORMATION>(),
                )
            };
            if got == 0 || mbi.State != MEM_COMMIT {
                break;
            }
            let avail = ((mbi.BaseAddress as u64 + mbi.RegionSize as u64) - cursor) as usize;
            let to_read = avail.min(cap - raw.len());
            let mut chunk = vec![0u8; to_read];
            if read_remote_exact(h_proc, cursor, &mut chunk).is_err() {
                break;
            }
            raw.extend_from_slice(&chunk);
            cursor += to_read as u64;
        }
        let words: Vec<u16> = raw.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        let mut start = 0usize;
        while start < words.len() {
            if words[start] == 0 {
                break;
            }
            let mut end = start;
            while end < words.len() && words[end] != 0 {
                end += 1;
            }
            let entry = String::from_utf16_lossy(&words[start..end]);
            if let Some(eq) = entry.find('=') {
                if eq > 0 {
                    env_pairs.push((entry[..eq].to_string(), entry[eq + 1..].to_string()));
                }
            }
            start = end + 1;
        }
    }

    Ok((cmdline, working_dir, env_pairs))
}

pub struct AutoHandle(pub HANDLE);

impl Drop for AutoHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() && !self.0.0.is_null() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

pub fn nt_ok(status: i32) -> bool {
    NTSTATUS(status).is_ok()
}

pub fn capture_thread_ymm_high(h_thread: HANDLE) -> Vec<u8> {
    unsafe {
        if (GetEnabledXStateFeatures() & XSTATE_MASK_AVX_BIT) == 0 {
            return Vec::new();
        }
        let flags = CONTEXT_ALL_AMD64 | CONTEXT_XSTATE_AMD64;
        let mut needed = 0u32;
        let mut ctx_ptr: *mut CONTEXT = std::ptr::null_mut();
        let _ = InitializeContext(std::ptr::null_mut(), flags, &mut ctx_ptr, &mut needed);
        if needed == 0 || needed > 65536 {
            return Vec::new();
        }
        let mut backing = vec![0u8; needed as usize + 64];
        if InitializeContext(
            backing.as_mut_ptr() as *mut c_void,
            flags,
            &mut ctx_ptr,
            &mut needed,
        ) == 0
            || ctx_ptr.is_null()
        {
            return Vec::new();
        }
        if SetXStateFeaturesMask(ctx_ptr, XSTATE_MASK_AVX_BIT) == 0 {
            return Vec::new();
        }
        if windows::Win32::System::Diagnostics::Debug::GetThreadContext(h_thread, ctx_ptr).is_err()
        {
            return Vec::new();
        }
        let mut active_mask = 0u64;
        if GetXStateFeaturesMask(ctx_ptr, &mut active_mask) == 0
            || (active_mask & XSTATE_MASK_AVX_BIT) == 0
        {
            return Vec::new();
        }
        let mut feat_len = 0u32;
        let feat_ptr = LocateXStateFeature(ctx_ptr, XSTATE_AVX_FEATURE_ID, &mut feat_len);
        if feat_ptr.is_null() || feat_len < 256 {
            return Vec::new();
        }
        std::slice::from_raw_parts(feat_ptr as *const u8, 256).to_vec()
    }
}

pub fn build_xstate_context(base_ctx: &CONTEXT, ymm_high: &[u8]) -> Option<(Vec<u8>, usize)> {
    if ymm_high.len() < 256 {
        return None;
    }
    unsafe {
        if (GetEnabledXStateFeatures() & XSTATE_MASK_AVX_BIT) == 0 {
            return None;
        }
        let flags = CONTEXT_ALL_AMD64 | CONTEXT_XSTATE_AMD64;
        let mut needed = 0u32;
        let mut ctx_ptr: *mut CONTEXT = std::ptr::null_mut();
        let _ = InitializeContext(std::ptr::null_mut(), flags, &mut ctx_ptr, &mut needed);
        if needed == 0 || needed > 65536 {
            return None;
        }
        let mut backing = vec![0u8; needed as usize + 64];
        if InitializeContext(
            backing.as_mut_ptr() as *mut c_void,
            flags,
            &mut ctx_ptr,
            &mut needed,
        ) == 0
            || ctx_ptr.is_null()
        {
            return None;
        }
        let saved_flags = (*ctx_ptr).ContextFlags;
        std::ptr::copy_nonoverlapping(base_ctx as *const CONTEXT, ctx_ptr, 1);
        (*ctx_ptr).ContextFlags = saved_flags;
        if SetXStateFeaturesMask(ctx_ptr, XSTATE_MASK_AVX_BIT) == 0 {
            return None;
        }
        let mut feat_len = 0u32;
        let feat_ptr = LocateXStateFeature(ctx_ptr, XSTATE_AVX_FEATURE_ID, &mut feat_len);
        if feat_ptr.is_null() || feat_len < 256 {
            return None;
        }
        std::ptr::copy_nonoverlapping(ymm_high.as_ptr(), feat_ptr as *mut u8, 256);
        let offset = (ctx_ptr as usize) - (backing.as_ptr() as usize);
        Some((backing, offset))
    }
}

pub fn query_local_write_watch(base: u64, size: u64, reset: bool) -> Option<Vec<u64>> {
    query_remote_write_watch(HANDLE(-1isize as *mut c_void), base, size, reset)
}

pub fn query_remote_write_watch(
    h_proc: HANDLE,
    base: u64,
    size: u64,
    reset: bool,
) -> Option<Vec<u64>> {
    if size == 0 || (size % 4096) != 0 {
        return None;
    }
    let max_pages = ((size / 4096) as usize).max(1);
    let mut addrs: Vec<*mut c_void> = vec![std::ptr::null_mut(); max_pages];
    let mut count = max_pages;
    let mut gran = 0u32;
    let flags = if reset { 0x01 } else { 0x00 };
    let proc_raw = if h_proc.is_invalid() || h_proc.0.is_null() {
        -1isize as *mut c_void
    } else {
        h_proc.0
    };
    let st = unsafe {
        NtGetWriteWatch(
            proc_raw,
            flags,
            base as usize as *mut c_void,
            size as usize,
            addrs.as_mut_ptr(),
            &mut count,
            &mut gran,
        )
    };
    if !nt_ok(st) {
        return None;
    }
    Some(addrs[..count].iter().map(|&p| p as u64).collect())
}

pub fn reset_remote_write_watch(h_proc: HANDLE, base: u64, size: u64) -> bool {
    if size == 0 || (size % 4096) != 0 {
        return false;
    }
    let proc_raw = if h_proc.is_invalid() || h_proc.0.is_null() {
        -1isize as *mut c_void
    } else {
        h_proc.0
    };
    let st = unsafe {
        NtResetWriteWatch(
            proc_raw,
            base as usize as *mut c_void,
            size as usize,
        )
    };
    nt_ok(st)
}

#[link(name = "bcrypt")]
extern "system" {
    pub fn BCryptGenRandom(
        hAlgorithm: *mut c_void,
        pbBuffer: *mut u8,
        cbBuffer: u32,
        dwFlags: u32,
    ) -> i32;
}

pub fn csprng_bytes(out: &mut [u8]) -> Result<()> {
    if out.is_empty() {
        return Ok(());
    }
    let st = unsafe {
        BCryptGenRandom(
            std::ptr::null_mut(),
            out.as_mut_ptr(),
            out.len() as u32,
            0x0000_0002,
        )
    };
    if !nt_ok(st) {
        bail!("BCryptGenRandom failed: 0x{:08x}", st as u32);
    }
    Ok(())
}

pub fn csprng_u64_nonzero() -> Result<u64> {
    let mut buf = [0u8; 8];
    for _ in 0..8 {
        csprng_bytes(&mut buf)?;
        let val = u64::from_le_bytes(buf);
        if val != 0 {
            return Ok(val);
        }
    }
    Ok(1)
}

#[derive(Debug, Clone, Default)]
pub struct DelayImportDescriptorInfo {
    pub dll_name_lower: String,
    pub phmod_rva: u32,
    pub iat_rva: u32,
    pub int_rva: u32,
    pub slot_count: usize,
}

#[derive(Debug, Clone, Default)]
pub struct PeRelocInspection {
    pub size_of_image: u64,
    pub text_rva: u32,
    pub text_vsize: u32,
    pub text_blake3: [u8; 32],
    pub export_fn_rvas: Vec<u32>,
    pub named_exports: Vec<(u32, String)>,
    pub forwarded_exports: Vec<(String, String)>,
    pub primary_iat_rva: u32,
    pub primary_iat_size: u32,
    pub delay_imports: Vec<DelayImportDescriptorInfo>,
}

fn normalize_and_hash_pe_code_sections(
    mod_base: u64,
    image: &[u8],
    code_sections: &[(u32, u32)],
    reloc_rva: u32,
    reloc_size: u32,
    export_fn_rvas: &[u32],
) -> [u8; 32] {
    if code_sections.is_empty() {
        return [0u8; 32];
    }
    let mut relocs_64: Vec<usize> = Vec::new();
    let mut relocs_32: Vec<usize> = Vec::new();
    if reloc_rva != 0 && reloc_size >= 8 {
        let mut cur = reloc_rva as usize;
        let end = cur.saturating_add(reloc_size as usize).min(image.len());
        while cur + 8 <= end {
            let page_rva = u32::from_le_bytes([
                image[cur],
                image[cur + 1],
                image[cur + 2],
                image[cur + 3],
            ]);
            let block_sz = u32::from_le_bytes([
                image[cur + 4],
                image[cur + 5],
                image[cur + 6],
                image[cur + 7],
            ]) as usize;
            if block_sz < 8 || cur + block_sz > end {
                break;
            }
            let entries = (block_sz - 8) / 2;
            for ei in 0..entries {
                let eoff = cur + 8 + ei * 2;
                let entry = u16::from_le_bytes([image[eoff], image[eoff + 1]]);
                let rtype = entry >> 12;
                let roff = (entry & 0x0FFF) as u32;
                let target_rva = page_rva.saturating_add(roff) as usize;
                if rtype == 10 {
                    relocs_64.push(target_rva);
                } else if rtype == 3 {
                    relocs_32.push(target_rva);
                }
            }
            cur += block_sz;
        }
    }

    let mut hasher = blake3::Hasher::new();
    let mut any_hashed = false;
    for &(sec_rva, sec_vsize) in code_sections {
        let t_start = sec_rva as usize;
        let t_end = t_start.saturating_add(sec_vsize as usize).min(image.len());
        if t_start >= t_end {
            continue;
        }
        let mut text_buf = image[t_start..t_end].to_vec();
        let t_len = text_buf.len();

        for &target_rva in &relocs_64 {
            if target_rva >= t_start && target_rva + 8 <= t_start + t_len {
                let rel = target_rva - t_start;
                let raw = u64::from_le_bytes(text_buf[rel..rel + 8].try_into().unwrap());
                let norm = raw.wrapping_sub(mod_base);
                text_buf[rel..rel + 8].copy_from_slice(&norm.to_le_bytes());
            }
        }
        for &target_rva in &relocs_32 {
            if target_rva >= t_start && target_rva + 4 <= t_start + t_len {
                let rel = target_rva - t_start;
                let raw = u32::from_le_bytes(text_buf[rel..rel + 4].try_into().unwrap());
                let norm = raw.wrapping_sub(mod_base as u32);
                text_buf[rel..rel + 4].copy_from_slice(&norm.to_le_bytes());
            }
        }

        for &erva in export_fn_rvas {
            let e = erva as usize;
            let hotpatch_start = e.saturating_sub(5);
            let wipe_va_s = hotpatch_start.max(t_start);
            let wipe_va_e = e.saturating_add(16).min(t_start + t_len);
            if wipe_va_e > wipe_va_s {
                let rel_s = wipe_va_s - t_start;
                let rel_e = wipe_va_e - t_start;
                for b in &mut text_buf[rel_s..rel_e] {
                    *b = 0;
                }
            }
        }

        hasher.update(&(sec_rva).to_le_bytes());
        hasher.update(&(t_len as u32).to_le_bytes());
        hasher.update(&text_buf);
        any_hashed = true;
    }

    if !any_hashed {
        [0u8; 32]
    } else {
        *hasher.finalize().as_bytes()
    }
}

fn parse_pe_reloc_inspection_from_bytes(mod_base: u64, image: &[u8]) -> Option<PeRelocInspection> {
    if image.len() < 0x200 || u16::from_le_bytes([image[0], image[1]]) != 0x5A4D {
        return None;
    }
    let lfanew = u32::from_le_bytes([image[0x3C], image[0x3D], image[0x3E], image[0x3F]]) as usize;
    if lfanew == 0 || lfanew + 24 + 240 > image.len() {
        return None;
    }
    if u32::from_le_bytes([
        image[lfanew],
        image[lfanew + 1],
        image[lfanew + 2],
        image[lfanew + 3],
    ]) != 0x0000_4550
    {
        return None;
    }
    let num_sec = u16::from_le_bytes([image[lfanew + 6], image[lfanew + 7]]) as usize;
    let opt_sz = u16::from_le_bytes([image[lfanew + 20], image[lfanew + 21]]) as usize;
    let opt = lfanew + 24;
    if u16::from_le_bytes([image[opt], image[opt + 1]]) != 0x20B {
        return None;
    }
    let size_of_image = u32::from_le_bytes([
        image[opt + 56],
        image[opt + 57],
        image[opt + 58],
        image[opt + 59],
    ]) as u64;
    let num_rvas = u32::from_le_bytes([
        image[opt + 108],
        image[opt + 109],
        image[opt + 110],
        image[opt + 111],
    ]) as usize;

    let read_dd = |idx: usize| -> (u32, u32) {
        if idx >= num_rvas || opt + 112 + (idx + 1) * 8 > image.len() {
            return (0, 0);
        }
        let off = opt + 112 + idx * 8;
        let rva = u32::from_le_bytes([image[off], image[off + 1], image[off + 2], image[off + 3]]);
        let sz = u32::from_le_bytes([
            image[off + 4],
            image[off + 5],
            image[off + 6],
            image[off + 7],
        ]);
        (rva, sz)
    };

    let (exp_rva, exp_sz) = read_dd(0);
    let (reloc_rva, reloc_sz) = read_dd(5);
    let (primary_iat_rva, primary_iat_size) = read_dd(12);
    let (delay_rva, delay_sz) = read_dd(13);

    let sec_base = opt + opt_sz;
    if num_sec == 0 || num_sec > 96 || sec_base + num_sec * 40 > image.len() {
        return None;
    }
    let mut text_rva = 0u32;
    let mut text_vsize = 0u32;
    let mut code_sections: Vec<(u32, u32)> = Vec::new();
    for si in 0..num_sec {
        let s = &image[sec_base + si * 40..sec_base + (si + 1) * 40];
        let chars = u32::from_le_bytes([s[36], s[37], s[38], s[39]]);
        let vsize = u32::from_le_bytes([s[8], s[9], s[10], s[11]]);
        let rva = u32::from_le_bytes([s[12], s[13], s[14], s[15]]);
        let is_code = (chars & 0x2000_0000) != 0 || (chars & 0x0000_0020) != 0;
        if is_code && rva != 0 && vsize != 0 {
            code_sections.push((rva, vsize));
        }
        if s.starts_with(b".text\0") || (text_rva == 0 && is_code) {
            text_vsize = vsize;
            text_rva = rva;
        }
    }
    code_sections.sort_unstable_by_key(|c| c.0);
    code_sections.dedup();

    let mut export_fn_rvas = Vec::new();
    let mut named_exports = Vec::new();
    let mut forwarded_exports = Vec::new();
    if exp_rva != 0 && exp_sz >= 40 && (exp_rva as usize) + 40 <= image.len() {
        let e = exp_rva as usize;
        let ordinal_base =
            u32::from_le_bytes([image[e + 16], image[e + 17], image[e + 18], image[e + 19]]);
        let n_funcs =
            u32::from_le_bytes([image[e + 20], image[e + 21], image[e + 22], image[e + 23]])
                as usize;
        let n_names =
            u32::from_le_bytes([image[e + 24], image[e + 25], image[e + 26], image[e + 27]])
                as usize;
        let funcs_rva =
            u32::from_le_bytes([image[e + 28], image[e + 29], image[e + 30], image[e + 31]])
                as usize;
        let names_rva =
            u32::from_le_bytes([image[e + 32], image[e + 33], image[e + 34], image[e + 35]])
                as usize;
        let ords_rva =
            u32::from_le_bytes([image[e + 36], image[e + 37], image[e + 38], image[e + 39]])
                as usize;
        let read_cstr = |off: usize| -> Option<String> {
            if off == 0 || off >= image.len() {
                return None;
            }
            let mut end = off;
            while end < image.len() && end - off < 260 && image[end] != 0 {
                end += 1;
            }
            if end == off || end - off >= 260 {
                return None;
            }
            std::str::from_utf8(&image[off..end])
                .ok()
                .map(|s| s.to_string())
        };
        if funcs_rva != 0 && n_funcs <= 131_072 && funcs_rva + n_funcs * 4 <= image.len() {
            let mut has_name = vec![false; n_funcs];
            if names_rva != 0
                && ords_rva != 0
                && n_names <= 131_072
                && names_rva + n_names * 4 <= image.len()
                && ords_rva + n_names * 2 <= image.len()
            {
                for ni in 0..n_names {
                    let noff = names_rva + ni * 4;
                    let nrva = u32::from_le_bytes([
                        image[noff],
                        image[noff + 1],
                        image[noff + 2],
                        image[noff + 3],
                    ]) as usize;
                    let ooff = ords_rva + ni * 2;
                    let ord_idx = u16::from_le_bytes([image[ooff], image[ooff + 1]]) as usize;
                    if ord_idx >= n_funcs {
                        continue;
                    }
                    let Some(sym_name) = read_cstr(nrva) else {
                        continue;
                    };
                    has_name[ord_idx] = true;
                    let foff = funcs_rva + ord_idx * 4;
                    let rva = u32::from_le_bytes([
                        image[foff],
                        image[foff + 1],
                        image[foff + 2],
                        image[foff + 3],
                    ]);
                    if rva == 0 {
                        continue;
                    }
                    let is_fwd = rva >= exp_rva && rva < exp_rva.saturating_add(exp_sz);
                    if !is_fwd {
                        named_exports.push((rva, sym_name));
                    } else if let Some(fwd_target) = read_cstr(rva as usize) {
                        forwarded_exports.push((sym_name, fwd_target));
                    }
                }
            }
            for fi in 0..n_funcs {
                let foff = funcs_rva + fi * 4;
                let rva = u32::from_le_bytes([
                    image[foff],
                    image[foff + 1],
                    image[foff + 2],
                    image[foff + 3],
                ]);
                if rva == 0 {
                    continue;
                }
                let is_fwd = rva >= exp_rva && rva < exp_rva.saturating_add(exp_sz);
                if !is_fwd {
                    export_fn_rvas.push(rva);
                    if !has_name[fi] {
                        named_exports.push((
                            rva,
                            format!("#{}", ordinal_base.wrapping_add(fi as u32)),
                        ));
                    }
                } else if !has_name[fi] {
                    if let Some(fwd_target) = read_cstr(rva as usize) {
                        forwarded_exports.push((
                            format!("#{}", ordinal_base.wrapping_add(fi as u32)),
                            fwd_target,
                        ));
                    }
                }
            }
            export_fn_rvas.sort_unstable();
            export_fn_rvas.dedup();
            named_exports.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        }
    }

    let mut delay_imports = Vec::new();
    if delay_rva != 0 && delay_sz >= 32 {
        let mut dcur = delay_rva as usize;
        let dend = dcur.saturating_add(delay_sz as usize).min(image.len());
        while dcur + 32 <= dend {
            let dll_name_rva = u32::from_le_bytes([
                image[dcur + 4],
                image[dcur + 5],
                image[dcur + 6],
                image[dcur + 7],
            ]);
            let phmod_rva = u32::from_le_bytes([
                image[dcur + 8],
                image[dcur + 9],
                image[dcur + 10],
                image[dcur + 11],
            ]);
            let iat_rva = u32::from_le_bytes([
                image[dcur + 12],
                image[dcur + 13],
                image[dcur + 14],
                image[dcur + 15],
            ]);
            let int_rva = u32::from_le_bytes([
                image[dcur + 16],
                image[dcur + 17],
                image[dcur + 18],
                image[dcur + 19],
            ]);
            if dll_name_rva == 0 && iat_rva == 0 {
                break;
            }
            let mut dll_name_lower = String::new();
            let noff = dll_name_rva as usize;
            if noff > 0 && noff < image.len() {
                let mut nend = noff;
                while nend < image.len() && nend - noff < 260 && image[nend] != 0 {
                    nend += 1;
                }
                if let Ok(s) = std::str::from_utf8(&image[noff..nend]) {
                    dll_name_lower = s.to_ascii_lowercase();
                }
            }
            let mut slot_count = 0usize;
            let table_rva = if int_rva != 0 { int_rva } else { iat_rva } as usize;
            if table_rva > 0 && table_rva + 8 <= image.len() {
                while slot_count < 16384 && table_rva + (slot_count + 1) * 8 <= image.len() {
                    let qoff = table_rva + slot_count * 8;
                    let q = u64::from_le_bytes(image[qoff..qoff + 8].try_into().unwrap());
                    if q == 0 {
                        break;
                    }
                    slot_count += 1;
                }
            }
            if iat_rva != 0 && slot_count > 0 {
                delay_imports.push(DelayImportDescriptorInfo {
                    dll_name_lower,
                    phmod_rva,
                    iat_rva,
                    int_rva,
                    slot_count,
                });
            }
            dcur += 32;
        }
    }

    let text_blake3 = if !code_sections.is_empty() {
        normalize_and_hash_pe_code_sections(
            mod_base,
            image,
            &code_sections,
            reloc_rva,
            reloc_sz,
            &export_fn_rvas,
        )
    } else {
        [0u8; 32]
    };

    Some(PeRelocInspection {
        size_of_image,
        text_rva,
        text_vsize,
        text_blake3,
        export_fn_rvas,
        named_exports,
        forwarded_exports,
        primary_iat_rva,
        primary_iat_size,
        delay_imports,
    })
}

pub unsafe fn inspect_local_pe_reloc_metadata(mod_base: u64) -> Option<PeRelocInspection> {
    if mod_base < 0x10000 {
        return None;
    }
    let mut hdr_mbi: MEMORY_BASIC_INFORMATION = std::mem::zeroed();
    if windows::Win32::System::Memory::VirtualQuery(
        Some(mod_base as usize as *const c_void),
        &mut hdr_mbi,
        size_of::<MEMORY_BASIC_INFORMATION>(),
    ) == 0
        || hdr_mbi.State != MEM_COMMIT
    {
        return None;
    }
    if *(mod_base as *const u16) != 0x5A4D {
        return None;
    }
    let lfanew = *((mod_base + 0x3C) as *const u32) as u64;
    if lfanew == 0 || lfanew > 0x10_0000 {
        return None;
    }
    let nt = mod_base + lfanew;
    if *(nt as *const u32) != 0x0000_4550 {
        return None;
    }
    let size_of_image = *((nt + 24 + 56) as *const u32) as usize;
    if size_of_image < 0x1000 || size_of_image > 256 * 1024 * 1024 {
        return None;
    }
    let mut image = vec![0u8; size_of_image];
    let mut off = 0usize;
    while off < size_of_image {
        let mut mbi: MEMORY_BASIC_INFORMATION = std::mem::zeroed();
        let va = (mod_base as usize) + off;
        if windows::Win32::System::Memory::VirtualQuery(
            Some(va as *const c_void),
            &mut mbi,
            size_of::<MEMORY_BASIC_INFORMATION>(),
        ) == 0
        {
            break;
        }
        let step = mbi
            .RegionSize
            .saturating_sub(va.saturating_sub(mbi.BaseAddress as usize))
            .min(size_of_image - off);
        if step == 0 {
            break;
        }
        if mbi.State == MEM_COMMIT && (mbi.Protect.0 & (0x100 | 0x01)) == 0 {
            std::ptr::copy_nonoverlapping(va as *const u8, image[off..].as_mut_ptr(), step);
        }
        off += step;
    }
    parse_pe_reloc_inspection_from_bytes(mod_base, &image)
}

pub fn inspect_remote_pe_reloc_metadata(
    h_proc: HANDLE,
    mod_base: u64,
    mod_size_hint: u64,
) -> Option<PeRelocInspection> {
    if mod_base < 0x10000 {
        return None;
    }
    let mut hdr = [0u8; 0x1000];
    let mut got = 0usize;
    if unsafe {
        ReadProcessMemory(
            h_proc,
            mod_base as usize as *const c_void,
            hdr.as_mut_ptr() as *mut c_void,
            hdr.len(),
            Some(&mut got),
        )
    }
    .is_err()
        || got < 0x200
    {
        return None;
    }
    if u16::from_le_bytes([hdr[0], hdr[1]]) != 0x5A4D {
        return None;
    }
    let lfanew = u32::from_le_bytes([hdr[0x3C], hdr[0x3D], hdr[0x3E], hdr[0x3F]]) as usize;
    if lfanew == 0 || lfanew + 24 + 112 > got {
        return None;
    }
    let size_of_image = u32::from_le_bytes([
        hdr[lfanew + 24 + 56],
        hdr[lfanew + 24 + 57],
        hdr[lfanew + 24 + 58],
        hdr[lfanew + 24 + 59],
    ]) as usize;
    let total = size_of_image.max(mod_size_hint as usize);
    if total < 0x1000 || total > 256 * 1024 * 1024 {
        return None;
    }
    let mut image = vec![0u8; total];
    image[..got.min(total)].copy_from_slice(&hdr[..got.min(total)]);
    let mut off = 0x1000usize;
    while off < total {
        let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
        let va = (mod_base as usize) + off;
        if unsafe {
            VirtualQueryEx(
                h_proc,
                Some(va as *const c_void),
                &mut mbi,
                size_of::<MEMORY_BASIC_INFORMATION>(),
            )
        } == 0
        {
            break;
        }
        let step = mbi
            .RegionSize
            .saturating_sub(va.saturating_sub(mbi.BaseAddress as usize))
            .min(total - off);
        if step == 0 {
            break;
        }
        if mbi.State == MEM_COMMIT && (mbi.Protect.0 & (0x100 | 0x01)) == 0 {
            let mut r = 0usize;
            let _ = unsafe {
                ReadProcessMemory(
                    h_proc,
                    va as *const c_void,
                    image[off..off + step].as_mut_ptr() as *mut c_void,
                    step,
                    Some(&mut r),
                )
            };
        }
        off += step;
    }
    parse_pe_reloc_inspection_from_bytes(mod_base, &image)
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows::Win32::System::Memory::{VirtualFree, MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE};
    use windows::Win32::System::Threading::GetCurrentProcess;

    #[test]
    fn virtual_alloc_in_range_places_memory_in_requested_window() {
        let low = 0x0000_0180_0000_0000u64;
        let high = 0x0000_0184_0000_0000u64;
        let ptr = virtual_alloc_in_range(
            HANDLE::default(),
            low,
            high,
            0x10000,
            (MEM_RESERVE | MEM_COMMIT).0,
            PAGE_READWRITE.0,
            0x10000,
        );
        assert!(!ptr.is_null());
        let addr = ptr as u64;
        assert!(addr >= low && addr < high);
        assert_eq!(addr % 0x10000, 0);
        unsafe {
            VirtualFree(ptr, 0, MEM_RELEASE).unwrap();
        }
    }

    #[test]
    fn inspects_own_peb_and_modules() {
        let h = unsafe { GetCurrentProcess() };
        let modules = walk_remote_peb_modules(h).unwrap();
        assert!(!modules.is_empty());
        let pe = inspect_remote_pe(h, modules[0].base).unwrap();
        assert!(pe.size_of_image > 0);
    }

    #[test]
    fn xstate_context_roundtrip_preserves_avx_ymm_upper_halves() {
        unsafe {
            if (GetEnabledXStateFeatures() & XSTATE_MASK_AVX_BIT) == 0 {
                return;
            }
            let base = AlignedContext::zeroed();
            let pattern: Vec<u8> = (0..256).map(|i| (i as u8) ^ 0x5A).collect();
            let (mut buf, off) = build_xstate_context(&base.0, &pattern).unwrap();
            let ctx_ptr = buf.as_mut_ptr().add(off) as *mut CONTEXT;
            let mut mask = 0u64;
            assert_ne!(GetXStateFeaturesMask(ctx_ptr, &mut mask), 0);
            assert_ne!(mask & XSTATE_MASK_AVX_BIT, 0);
            let mut flen = 0u32;
            let fptr = LocateXStateFeature(ctx_ptr, XSTATE_AVX_FEATURE_ID, &mut flen);
            assert!(!fptr.is_null());
            assert!(flen >= 256);
            let read_back = std::slice::from_raw_parts(fptr as *const u8, 256);
            assert_eq!(read_back, pattern.as_slice());
        }
    }

    #[test]
    fn remote_write_watch_tracks_only_mutated_pages() {
        use windows::Win32::System::Memory::VIRTUAL_ALLOCATION_TYPE;
        use windows::Win32::System::Threading::{
            OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_VM_OPERATION,
        };
        let ptr = virtual_alloc_in_range(
            HANDLE::default(),
            0x0000_0190_0000_0000,
            0x0000_0191_0000_0000,
            0x10000,
            (MEM_RESERVE | MEM_COMMIT | VIRTUAL_ALLOCATION_TYPE(0x0020_0000)).0,
            PAGE_READWRITE.0,
            0x10000,
        );
        assert!(!ptr.is_null());
        let base = ptr as u64;
        let hp = AutoHandle(
            unsafe {
                OpenProcess(
                    PROCESS_VM_OPERATION | PROCESS_QUERY_INFORMATION,
                    false,
                    std::process::id(),
                )
            }
            .unwrap(),
        );
        unsafe {
            *(ptr as *mut u64) = 0xAA;
            *((ptr as usize + 0x5000) as *mut u64) = 0xBB;
        }
        let d1 = query_remote_write_watch(hp.0, base, 0x10000, false).unwrap();
        assert_eq!(d1, vec![base, base + 0x5000]);
        assert!(reset_remote_write_watch(hp.0, base, 0x10000));
        unsafe {
            *((ptr as usize + 0x9000) as *mut u64) = 0xCC;
        }
        let d2 = query_remote_write_watch(hp.0, base, 0x10000, false).unwrap();
        assert_eq!(d2, vec![base + 0x9000]);
        unsafe {
            VirtualFree(ptr, 0, MEM_RELEASE).unwrap();
        }
    }

    #[test]
    fn unnamed_create_pipe_ends_share_internal_index_number() {
        use windows::Win32::Storage::FileSystem::{
            GetFileInformationByHandle, WriteFile, BY_HANDLE_FILE_INFORMATION,
        };
        use windows::Win32::System::Pipes::CreatePipe;
        unsafe {
            let mut r1 = HANDLE::default();
            let mut w1 = HANDLE::default();
            CreatePipe(&mut r1, &mut w1, None, 4096).unwrap();
            let _ar1 = AutoHandle(r1);
            let _aw1 = AutoHandle(w1);

            let mut r2 = HANDLE::default();
            let mut w2 = HANDLE::default();
            CreatePipe(&mut r2, &mut w2, None, 4096).unwrap();
            let _ar2 = AutoHandle(r2);
            let _aw2 = AutoHandle(w2);

            let mut written = 0u32;
            WriteFile(w1, Some(b"hello_pipe"), Some(&mut written), None).unwrap();

            let query_idx = |h: HANDLE| -> (i32, u64) {
                let mut idx = 0u64;
                let mut iosb = IoStatusBlock::default();
                let st = NtQueryInformationFile(
                    h.0,
                    &mut iosb,
                    &mut idx as *mut _ as *mut c_void,
                    8,
                    6,
                );
                (st, idx)
            };
            let q_r1 = query_idx(r1);
            let q_w1 = query_idx(w1);
            let q_r2 = query_idx(r2);
            let q_w2 = query_idx(w2);
            assert_eq!(q_r1.0, 0);
            assert_eq!(q_w1.0, 0);
            assert_ne!(q_r1.1, 0);
            assert_eq!(q_r1.1, q_w1.1);
            assert_eq!(q_r2.1, q_w2.1);
            assert_ne!(q_r1.1, q_r2.1);

            let mut fi_r1 = BY_HANDLE_FILE_INFORMATION::default();
            let mut fi_w1 = BY_HANDLE_FILE_INFORMATION::default();
            assert!(GetFileInformationByHandle(r1, &mut fi_r1).is_ok());
            assert!(GetFileInformationByHandle(w1, &mut fi_w1).is_ok());
            assert_eq!(fi_r1.nFileIndexLow, fi_w1.nFileIndexLow);
        }
    }
}

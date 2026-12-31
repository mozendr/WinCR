use crate::handles::{
    capture_process_handles_with_probe, prescan_uninstrumented_afd_and_iocp_handles,
    KernelObjectDeduplicator,
};
use crate::locate_probe_dll;
use anyhow::{bail, Context, Result};
use ntcr_format::{
    align_up_4k, in_any_app_arena, in_runtime_private, load_and_verify,
    read_section_bytes, BootstrapHeapChunk, CowExtentInput, CrtFdRecord, DirtyPageInput,
    GpuCheckpointInput, GuardSpanMeta, ImageBuilder, ImageManifest, IncrementalParentRef,
    IocpAssociationRecord, ModuleRecord, ModuleTier, PendingAcceptExRecord, PendingWsaRecvRecord,
    PrivateAllocationInput, PrivateSpanInput, ProcessTreeManifest, QueuedIocpPacketRecord,
    StaticTlsEntry, SubPageProtection, ThreadRecord, TreeNodeEntry, WaitCompletionPacketRecord,
    ALLOC_GRANULARITY, HEAP_ARENA_BASE, HEAP_ARENA_END, IMAGE_VERSION, PAGE_SIZE,
    RUNTIME_PRIVATE_BASE, RUNTIME_PRIVATE_END,
};
use ntcr_ipc::{
    decode_frame, encode_frame, ControlRequest, ControlResponse, LateAttachProbeInput,
    LateAttachProbeReport, ParentGpuExtentHint, ParentGpuHintsEnvelope, ProbeCrtLayout,
    ProbeShmHeader, RuntimeStateSnapshot, PROBE_HEADER_BYTES, PROBE_MAX_SLABS, PROBE_SHM_MAGIC,
};
use ntcr_sys::{
    capture_thread_ymm_high, csprng_u64_nonzero, inspect_remote_pe, query_os_version,
    query_peb_address, query_remote_write_watch, read_remote_exact, read_remote_process_params,
    read_remote_u32, read_remote_u64, walk_remote_peb_modules, AutoHandle, NtResumeProcess,
    NtSuspendProcess, ProcessBasicInformation, CONTEXT_ALL_AMD64,
};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::c_void;
use std::fs;
use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    CloseHandle, ERROR_IO_PENDING, FILETIME, FreeLibrary, GENERIC_READ, GENERIC_WRITE,
    GetLastError, HANDLE, WAIT_OBJECT_0,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, ReadFile, WriteFile, FILE_ATTRIBUTE_NORMAL, FILE_FLAG_OVERLAPPED, FILE_SHARE_READ,
    FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows::Win32::System::Diagnostics::Debug::{
    GetThreadContext, ReadProcessMemory, WriteProcessMemory,
};
use windows::Win32::System::Diagnostics::ProcessSnapshotting::{
    PssCaptureSnapshot, PssFreeSnapshot, PssQuerySnapshot, PssWalkMarkerCreate, PssWalkMarkerFree,
    PssWalkSnapshot, HPSS, HPSSWALK, PSS_CAPTURE_FLAGS, PSS_CAPTURE_HANDLES, PSS_CAPTURE_THREADS,
    PSS_CAPTURE_THREAD_CONTEXT, PSS_CAPTURE_VA_CLONE, PSS_CAPTURE_VA_SPACE,
    PSS_QUERY_INFORMATION_CLASS, PSS_THREAD_ENTRY, PSS_WALK_THREADS,
};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, Thread32First, Thread32Next,
    PROCESSENTRY32W, TH32CS_SNAPPROCESS, TH32CS_SNAPTHREAD, THREADENTRY32,
};
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress, LoadLibraryW};
use windows::Win32::System::Memory::{
    CreateFileMappingW, MapViewOfFile, UnmapViewOfFile, VirtualAllocEx, VirtualFreeEx,
    VirtualQueryEx, FILE_MAP_ALL_ACCESS, MEMORY_BASIC_INFORMATION, MEMORY_MAPPED_VIEW_ADDRESS,
    MEM_COMMIT, MEM_IMAGE, MEM_MAPPED, MEM_PRIVATE, MEM_RELEASE, MEM_RESERVE, PAGE_EXECUTE,
    PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY, PAGE_GUARD, PAGE_NOACCESS,
    PAGE_READONLY, PAGE_READWRITE, PAGE_WRITECOPY,
};
use windows::Win32::System::Threading::{
    CreateEventW, CreateRemoteThread, GetCurrentProcess, GetThreadTimes, OpenProcess, OpenThread,
    QueryFullProcessImageNameW, ResetEvent, ResumeThread, SetEvent, SuspendThread,
    WaitForMultipleObjects, WaitForSingleObject, LPTHREAD_START_ROUTINE, PROCESS_CREATE_PROCESS,
    PROCESS_CREATE_THREAD, PROCESS_DUP_HANDLE, PROCESS_NAME_FORMAT, PROCESS_QUERY_INFORMATION,
    PROCESS_SUSPEND_RESUME, PROCESS_VM_OPERATION, PROCESS_VM_READ, PROCESS_VM_WRITE,
    THREAD_GET_CONTEXT, THREAD_QUERY_INFORMATION, THREAD_QUERY_LIMITED_INFORMATION,
    THREAD_SUSPEND_RESUME,
};

#[repr(C)]
struct PssVaCloneInfo {
    va_clone_handle: HANDLE,
}

static ACTIVE_CKPT_PIDS: Mutex<Option<HashSet<u32>>> = Mutex::new(None);

struct PidCheckpointGuard {
    pids: Vec<u32>,
}

impl PidCheckpointGuard {
    fn acquire(pids: &[u32]) -> Result<Self> {
        let mut guard = ACTIVE_CKPT_PIDS.lock().unwrap_or_else(|e| e.into_inner());
        let set = guard.get_or_insert_with(HashSet::new);
        for &p in pids {
            if set.contains(&p) {
                bail!("concurrent checkpoint already in progress for pid {p}");
            }
        }
        for &p in pids {
            set.insert(p);
        }
        Ok(Self {
            pids: pids.to_vec(),
        })
    }
}

impl Drop for PidCheckpointGuard {
    fn drop(&mut self) {
        let mut guard = ACTIVE_CKPT_PIDS.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(set) = guard.as_mut() {
            for p in &self.pids {
                set.remove(p);
            }
        }
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct CheckpointReceipt {
    pub pid: u32,
    pub output_path: String,
    pub image_id: String,
    pub file_bytes: u64,
    pub threads: usize,
    pub modules: usize,
    pub handles: usize,
    pub cow_extents: usize,
    pub private_allocations: usize,
    pub dirty_pages: usize,
    pub pages_scanned: usize,
    pub unmapped_extents: usize,
    pub incremental: bool,
    pub write_watch_accelerated: bool,
    pub runtime_instrumented: bool,
    #[serde(default)]
    pub has_cuda_gpu: bool,
    #[serde(default)]
    pub gpu_extents: usize,
    #[serde(default)]
    pub gpu_dtoh_bytes: u64,
    #[serde(default)]
    pub gpu_immutable_skipped_bytes: u64,
    pub suspend_freeze_us: u64,
    pub cooperative_pause_us: u64,
    pub total_capture_ms: u64,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct PredumpRoundReceipt {
    pub round: usize,
    pub is_base: bool,
    pub checkpoint: CheckpointReceipt,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct PredumpChainReceipt {
    pub pid: u32,
    pub out_dir: String,
    pub rounds_completed: usize,
    pub leaf_image_path: String,
    pub rounds: Vec<PredumpRoundReceipt>,
}

fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn query_control_pipe(pid: u32, req: &ControlRequest) -> Option<ControlResponse> {
    query_control_pipe_checked(pid, req).ok().flatten()
}

const CONTROL_PIPE_IO_TIMEOUT_MS: u32 = 15_000;

#[repr(C)]
struct ControlOverlappedIo {
    ov: OVERLAPPED,
    buf: Vec<u8>,
}

unsafe fn ctl_pipe_write_all_timed(pipe: HANDLE, src: &[u8], timeout_ms: u32) -> Result<()> {
    let deadline = Instant::now() + std::time::Duration::from_millis(timeout_ms as u64);
    let mut off = 0usize;
    while off < src.len() {
        let now = Instant::now();
        if now >= deadline {
            bail!("timed out writing control RPC frame");
        }
        let rem_ms = (deadline - now).as_millis().min(u32::MAX as u128).max(1) as u32;
        let chunk_len = (src.len() - off).min(64 * 1024);
        let ev = CreateEventW(None, true, false, None)
            .context("CreateEventW failed for control pipe WriteFile")?;
        let mut io_box = Box::new(ControlOverlappedIo {
            ov: OVERLAPPED {
                hEvent: ev,
                ..Default::default()
            },
            buf: src[off..off + chunk_len].to_vec(),
        });
        let mut written_now = 0u32;
        let wres = WriteFile(
            pipe,
            Some(&io_box.buf[..]),
            Some(&mut written_now),
            Some(&mut io_box.ov as *mut OVERLAPPED),
        );
        if wres.is_err() && GetLastError() != ERROR_IO_PENDING {
            let err = GetLastError().0;
            let _ = CloseHandle(ev);
            bail!("WriteFile on control pipe failed with Win32 error {err}");
        }
        let wrc = WaitForSingleObject(ev, rem_ms);
        if wrc != WAIT_OBJECT_0 {
            let _ = CancelIoEx(pipe, Some(&io_box.ov as *const OVERLAPPED));
            if WaitForSingleObject(ev, 500) == WAIT_OBJECT_0 {
                let mut dummy = 0u32;
                let _ = GetOverlappedResult(pipe, &io_box.ov, &mut dummy, false);
                let _ = CloseHandle(ev);
            } else {
                std::mem::forget(io_box);
            }
            bail!("timed out waiting for control pipe WriteFile");
        }
        let mut transferred = 0u32;
        let gor = GetOverlappedResult(pipe, &io_box.ov, &mut transferred, false);
        let _ = CloseHandle(ev);
        gor.context("GetOverlappedResult(WriteFile) failed on control pipe")?;
        if transferred == 0 {
            bail!("zero-byte WriteFile on control pipe");
        }
        off += transferred as usize;
    }
    Ok(())
}

unsafe fn ctl_pipe_read_exact_timed(pipe: HANDLE, dst: &mut [u8], timeout_ms: u32) -> Result<()> {
    let deadline = Instant::now() + std::time::Duration::from_millis(timeout_ms as u64);
    let mut off = 0usize;
    while off < dst.len() {
        let now = Instant::now();
        if now >= deadline {
            bail!("timed out reading control RPC response");
        }
        let rem_ms = (deadline - now).as_millis().min(u32::MAX as u128).max(1) as u32;
        let chunk_len = (dst.len() - off).min(64 * 1024);
        let ev = CreateEventW(None, true, false, None)
            .context("CreateEventW failed for control pipe ReadFile")?;
        let mut io_box = Box::new(ControlOverlappedIo {
            ov: OVERLAPPED {
                hEvent: ev,
                ..Default::default()
            },
            buf: vec![0u8; chunk_len],
        });
        let mut got_now = 0u32;
        let rres = ReadFile(
            pipe,
            Some(&mut io_box.buf[..]),
            Some(&mut got_now),
            Some(&mut io_box.ov as *mut OVERLAPPED),
        );
        if rres.is_err() && GetLastError() != ERROR_IO_PENDING {
            let err = GetLastError().0;
            let _ = CloseHandle(ev);
            bail!("ReadFile on control pipe failed with Win32 error {err}");
        }
        let wrc = WaitForSingleObject(ev, rem_ms);
        if wrc != WAIT_OBJECT_0 {
            let _ = CancelIoEx(pipe, Some(&io_box.ov as *const OVERLAPPED));
            if WaitForSingleObject(ev, 500) == WAIT_OBJECT_0 {
                let mut dummy = 0u32;
                let _ = GetOverlappedResult(pipe, &io_box.ov, &mut dummy, false);
                let _ = CloseHandle(ev);
            } else {
                std::mem::forget(io_box);
            }
            bail!("timed out waiting for control pipe ReadFile");
        }
        let mut transferred = 0u32;
        let gor = GetOverlappedResult(pipe, &io_box.ov, &mut transferred, false);
        let _ = CloseHandle(ev);
        gor.context("GetOverlappedResult(ReadFile) failed on control pipe")?;
        if transferred == 0 || (transferred as usize) > chunk_len {
            bail!("EOF or invalid byte count on control pipe ReadFile");
        }
        dst[off..off + transferred as usize].copy_from_slice(&io_box.buf[..transferred as usize]);
        off += transferred as usize;
    }
    Ok(())
}

fn query_control_pipe_checked(pid: u32, req: &ControlRequest) -> Result<Option<ControlResponse>> {
    let pipe_name = format!(r"\\.\pipe\ntcr_ctl_{pid}");
    let wide: Vec<u16> = std::ffi::OsStr::new(&pipe_name)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let frame = encode_frame(req)?;

    let mut opened = None;
    let mut saw_pipe_busy = false;
    for _ in 0..30 {
        match unsafe {
            CreateFileW(
                PCWSTR(wide.as_ptr()),
                (GENERIC_READ | GENERIC_WRITE).0,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                None,
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OVERLAPPED,
                None,
            )
        } {
            Ok(candidate) if !candidate.is_invalid() => {
                opened = Some(candidate);
                break;
            }
            Err(e) => {
                let raw_os = (e.code().0 as u32) & 0xFFFF;
                if raw_os == 2 {
                    break;
                }
                if raw_os == 231 {
                    saw_pipe_busy = true;
                }
            }
            _ => {}
        }
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
    let Some(h) = opened else {
        if saw_pipe_busy {
            bail!("control pipe busy timeout on instrumented pid {pid}");
        }
        return Ok(None);
    };
    let _auto = AutoHandle(h);

    unsafe {
        ctl_pipe_write_all_timed(h, &frame, CONTROL_PIPE_IO_TIMEOUT_MS)
            .with_context(|| format!("failed writing control RPC frame to pid {pid}"))?;
    }

    let mut len_buf = [0u8; 4];
    unsafe {
        ctl_pipe_read_exact_timed(h, &mut len_buf, CONTROL_PIPE_IO_TIMEOUT_MS)
            .with_context(|| format!("failed reading control RPC header from pid {pid}"))?;
    }
    let resp_len = u32::from_le_bytes(len_buf) as usize;
    if resp_len == 0 || resp_len > 256 * 1024 * 1024 {
        bail!("invalid control RPC response length {resp_len} from pid {pid}");
    }
    let mut payload = vec![0u8; resp_len];
    unsafe {
        ctl_pipe_read_exact_timed(h, &mut payload, CONTROL_PIPE_IO_TIMEOUT_MS)
            .with_context(|| format!("truncated control RPC response payload from pid {pid}"))?;
    }
    let decoded: ControlResponse = decode_frame(&payload)
        .with_context(|| format!("decoding control RPC response from pid {pid}"))?;
    if let ControlResponse::Error(msg) = decoded {
        bail!("runtime control RPC error from pid {pid}: {msg}");
    }
    Ok(Some(decoded))
}

fn classify_module_tier(full_path: &str, basename_lower: &str, is_first: bool) -> ModuleTier {
    if is_first || basename_lower.ends_with(".exe") {
        return ModuleTier::MainExe;
    }
    if basename_lower == "ntcr_runtime.dll" || basename_lower == "ntcr_probe.dll" {
        return ModuleTier::AgentRuntime;
    }
    if matches!(
        basename_lower,
        "ucrtbase.dll"
            | "ucrtbased.dll"
            | "msvcrt.dll"
            | "vcruntime140.dll"
            | "vcruntime140_1.dll"
            | "msvcp140.dll"
            | "windhawk.dll"
            | "nvcuda.dll"
            | "nvcuda64.dll"
            | "nvml.dll"
            | "nvapi64.dll"
            | "nvcudart_hybrid64.dll"
    ) || basename_lower.starts_with("cudart64_")
        || basename_lower.starts_with("cublas")
        || basename_lower.starts_with("cudnn")
        || basename_lower.starts_with("nvrtc")
        || basename_lower.starts_with("cufft")
        || basename_lower.starts_with("curand")
        || basename_lower.starts_with("cusolver")
        || basename_lower.starts_with("cusparse")
    {
        return ModuleTier::Substrate;
    }
    let lower_full = full_path.to_ascii_lowercase().replace('/', "\\");
    if lower_full.starts_with(r"c:\windows\")
        || lower_full.contains(r":\windows\")
        || lower_full.contains(r"\windhawk\")
        || lower_full.contains(r"\windows defender\")
        || lower_full.contains(r"\nvidia corporation\")
        || lower_full.contains(r"\driverstore\filerepository\")
    {
        return ModuleTier::Substrate;
    }
    ModuleTier::RuntimeOrApp
}

fn get_process_exe_path(h_proc: HANDLE) -> Result<String> {
    let mut buf = vec![0u16; 2048];
    let mut len = buf.len() as u32;
    unsafe {
        QueryFullProcessImageNameW(
            h_proc,
            PROCESS_NAME_FORMAT(0),
            PWSTR(buf.as_mut_ptr()),
            &mut len,
        )
        .context("QueryFullProcessImageNameW")?;
    }
    Ok(String::from_utf16_lossy(&buf[..len as usize]))
}

fn thread_creation_time(tid: u32) -> u64 {
    let Ok(h) = (unsafe { OpenThread(THREAD_QUERY_LIMITED_INFORMATION, false, tid) }) else {
        return u64::MAX;
    };
    let _auto = AutoHandle(h);
    let mut create = FILETIME::default();
    let mut exit = FILETIME::default();
    let mut krnl = FILETIME::default();
    let mut user = FILETIME::default();
    if unsafe { GetThreadTimes(h, &mut create, &mut exit, &mut krnl, &mut user) }.is_ok() {
        ((create.dwHighDateTime as u64) << 32) | (create.dwLowDateTime as u64)
    } else {
        u64::MAX
    }
}

struct ProcessSuspendGuard(HANDLE, bool);

impl ProcessSuspendGuard {
    fn new(h: HANDLE, active: bool) -> Self {
        Self(h, active)
    }
}

impl Drop for ProcessSuspendGuard {
    fn drop(&mut self) {
        if self.1 {
            unsafe {
                let _ = NtResumeProcess(self.0 .0);
            }
            self.1 = false;
        }
    }
}

struct ControlResumeGuard {
    pid: u32,
    armed: bool,
}

impl ControlResumeGuard {
    fn disarm_now(&mut self) {
        if self.armed {
            self.armed = false;
            let _ = query_control_pipe(self.pid, &ControlRequest::ResumeExecution);
        }
    }
}

impl Drop for ControlResumeGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = query_control_pipe(self.pid, &ControlRequest::ResumeExecution);
        }
    }
}

struct LateAttachProbeContext {
    probe_tid: u32,
    excluded_va_ranges: Vec<(u64, u64)>,
    report: LateAttachProbeReport,
}

struct LateAttachSession {
    h_proc: AutoHandle,
    process_suspended: bool,
    probe_thread: Option<AutoHandle>,
    probe_tid: u32,
    remote_probe_base: u64,
    remote_probe_size: u64,
    remote_arg_page: u64,
    _shm_map: AutoHandle,
    shm_view: *mut u8,
    go_ev: AutoHandle,
    done_ev: AutoHandle,
    exit_ev: AutoHandle,
    context: Option<LateAttachProbeContext>,
    cleaned_up: bool,
}

fn encode_wide_z(s: &str) -> Vec<u16> {
    std::ffi::OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn enumerate_process_tids(pid: u32, exclude_tid: u32) -> Vec<u32> {
    let mut out = Vec::new();
    let Ok(snap) = (unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) }) else {
        return out;
    };
    let _auto = AutoHandle(snap);
    let mut te: THREADENTRY32 = unsafe { std::mem::zeroed() };
    te.dwSize = size_of::<THREADENTRY32>() as u32;
    if unsafe { Thread32First(snap, &mut te) }.is_ok() {
        loop {
            if te.th32OwnerProcessID == pid && te.th32ThreadID != 0 && te.th32ThreadID != exclude_tid
            {
                out.push(te.th32ThreadID);
            }
            if unsafe { Thread32Next(snap, &mut te) }.is_err() {
                break;
            }
        }
    }
    out
}

fn local_ntdll_range_and_wait_alert() -> (u64, u64, u64) {
    unsafe {
        let Ok(ntdll) = GetModuleHandleW(windows::core::w!("ntdll.dll")) else {
            return (0, 0, 0);
        };
        let base = ntdll.0 as u64;
        let lfanew = *((base + 0x3C) as *const u32) as u64;
        let size = *((base + lfanew + 24 + 56) as *const u32) as u64;
        let wait_alert = GetProcAddress(ntdll, windows::core::s!("NtWaitForAlertByThreadId"))
            .map(|f| f as usize as u64)
            .unwrap_or(0);
        (base, base + size, wait_alert)
    }
}

fn threads_quiesced_outside_ntdll_internals(
    h_proc: HANDLE,
    tids: &[u32],
    ntdll_start: u64,
    ntdll_end: u64,
    wait_alert_va: u64,
    strict_critsec_check: bool,
) -> bool {
    if ntdll_start == 0 || ntdll_end <= ntdll_start {
        return true;
    }
    for &tid in tids {
        let Ok(th) =
            (unsafe { OpenThread(THREAD_GET_CONTEXT | THREAD_QUERY_INFORMATION, false, tid) })
        else {
            continue;
        };
        let _auto = AutoHandle(th);
        let mut ctx = ntcr_sys::AlignedContext::zeroed();
        ctx.0.ContextFlags =
            windows::Win32::System::Diagnostics::Debug::CONTEXT_FLAGS(CONTEXT_ALL_AMD64);
        if unsafe { GetThreadContext(th, &mut ctx.0) }.is_err() {
            continue;
        }
        let rip = ctx.0.Rip;
        if rip >= ntdll_start && rip < ntdll_end {
            let mut stub_bytes = [0u8; 26];
            let read_base = rip.saturating_sub(2);
            if read_remote_exact(h_proc, read_base, &mut stub_bytes).is_err() {
                return false;
            }
            let at_after_syscall = stub_bytes[0] == 0x0F && stub_bytes[1] == 0x05;
            let before_syscall = stub_bytes[2..].windows(2).any(|w| w == [0x0F, 0x05]);
            if !at_after_syscall && !before_syscall {
                return false;
            }
            if strict_critsec_check {
                let in_wait_alert =
                    wait_alert_va != 0 && rip >= wait_alert_va && rip <= wait_alert_va + 0x30;
                if !in_wait_alert && ctx.0.Rsp != 0 {
                    if let Ok(ret_addr) = read_remote_u64(h_proc, ctx.0.Rsp) {
                        if ret_addr >= ntdll_start && ret_addr < ntdll_end {
                            return false;
                        }
                    }
                }
            }
        }
    }
    true
}

fn resolve_local_probe_entry_rva(probe_dll: &Path) -> Result<u64> {
    let wide = encode_wide_z(&probe_dll.display().to_string());
    unsafe {
        let hmod = LoadLibraryW(PCWSTR(wide.as_ptr()))
            .with_context(|| format!("local LoadLibraryW({})", probe_dll.display()))?;
        let proc = GetProcAddress(hmod, windows::core::s!("ntcr_probe_entry"))
            .ok_or_else(|| anyhow::anyhow!("ntcr_probe_entry export missing"))?;
        let rva = (proc as usize as u64).saturating_sub(hmod.0 as u64);
        let _ = FreeLibrary(hmod);
        if rva == 0 {
            bail!("invalid ntcr_probe_entry RVA");
        }
        Ok(rva)
    }
}

impl LateAttachSession {
    fn attach_and_quiesce(pid: u32) -> Result<Self> {
        let probe_dll = locate_probe_dll()?;
        let entry_rva = resolve_local_probe_entry_rva(&probe_dll)?;

        let access = PROCESS_CREATE_THREAD
            | PROCESS_VM_OPERATION
            | PROCESS_VM_WRITE
            | PROCESS_VM_READ
            | PROCESS_QUERY_INFORMATION
            | PROCESS_SUSPEND_RESUME
            | PROCESS_DUP_HANDLE;
        let h_proc = AutoHandle(
            unsafe { OpenProcess(access, false, pid) }
                .with_context(|| format!("OpenProcess(late-attach, {pid}) failed"))?,
        );

        let (cand_afds, cand_iocps) = prescan_uninstrumented_afd_and_iocp_handles(h_proc.0, pid);
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let self_pid = std::process::id();
        let shm_name = format!(r"Local\ntcr_prb_shm_{self_pid}_{pid}_{nonce}");
        let go_name = format!(r"Local\ntcr_prb_go_{self_pid}_{pid}_{nonce}");
        let done_name = format!(r"Local\ntcr_prb_dn_{self_pid}_{pid}_{nonce}");
        let exit_name = format!(r"Local\ntcr_prb_ex_{self_pid}_{pid}_{nonce}");

        let shm_total: usize = 32 * 1024 * 1024;
        let shm_w = encode_wide_z(&shm_name);
        let go_w = encode_wide_z(&go_name);
        let done_w = encode_wide_z(&done_name);
        let exit_w = encode_wide_z(&exit_name);

        let shm_map = AutoHandle(
            unsafe {
                CreateFileMappingW(
                    windows::Win32::Foundation::INVALID_HANDLE_VALUE,
                    None,
                    PAGE_READWRITE,
                    0,
                    shm_total as u32,
                    PCWSTR(shm_w.as_ptr()),
                )
            }
            .context("CreateFileMappingW(probe shm)")?,
        );
        let view = unsafe { MapViewOfFile(shm_map.0, FILE_MAP_ALL_ACCESS, 0, 0, shm_total) };
        if view.Value.is_null() {
            bail!("MapViewOfFile(probe shm) failed");
        }
        let shm_view = view.Value as *mut u8;

        let go_ev = AutoHandle(unsafe { CreateEventW(None, false, false, PCWSTR(go_w.as_ptr())) }?);
        let done_ev =
            AutoHandle(unsafe { CreateEventW(None, true, false, PCWSTR(done_w.as_ptr())) }?);
        let exit_ev =
            AutoHandle(unsafe { CreateEventW(None, true, false, PCWSTR(exit_w.as_ptr())) }?);

        let input = LateAttachProbeInput {
            go_event_name: go_name,
            done_event_name: done_name,
            exit_event_name: exit_name,
            candidate_afd_handles: cand_afds,
            candidate_iocp_handles: cand_iocps,
        };
        let req_bytes = bincode::serialize(&input)?;
        let req_offset = PROBE_HEADER_BYTES;
        let resp_offset = ((req_offset + req_bytes.len() + 63) & !63).max(1024);
        unsafe {
            std::ptr::write_bytes(shm_view, 0, resp_offset);
            let hdr = &mut *(shm_view as *mut ProbeShmHeader);
            hdr.magic = PROBE_SHM_MAGIC;
            hdr.shm_total_bytes = shm_total as u64;
            hdr.req_offset = req_offset as u64;
            hdr.req_len = req_bytes.len() as u64;
            hdr.resp_offset = resp_offset as u64;
            std::ptr::copy_nonoverlapping(
                req_bytes.as_ptr(),
                shm_view.add(req_offset),
                req_bytes.len(),
            );
        }

        let mut sess = Self {
            h_proc,
            process_suspended: false,
            probe_thread: None,
            probe_tid: 0,
            remote_probe_base: 0,
            remote_probe_size: 0,
            remote_arg_page: 0,
            _shm_map: shm_map,
            shm_view,
            go_ev,
            done_ev,
            exit_ev,
            context: None,
            cleaned_up: false,
        };

        let remote_page = unsafe {
            VirtualAllocEx(
                sess.h_proc.0,
                None,
                0x1000,
                MEM_RESERVE | MEM_COMMIT,
                PAGE_READWRITE,
            )
        };
        if remote_page.is_null() {
            bail!("VirtualAllocEx(probe arg page) failed in pid {pid}");
        }
        sess.remote_arg_page = remote_page as u64;

        let dll_w = encode_wide_z(&probe_dll.display().to_string());
        if dll_w.len() * 2 > 2048 || shm_w.len() * 2 > 2048 {
            bail!("probe path or shm name exceeds 2048 bytes");
        }
        unsafe {
            WriteProcessMemory(
                sess.h_proc.0,
                remote_page,
                dll_w.as_ptr() as *const c_void,
                dll_w.len() * 2,
                None,
            )
            .context("writing probe dll path")?;
            WriteProcessMemory(
                sess.h_proc.0,
                (sess.remote_arg_page + 2048) as usize as *const c_void,
                shm_w.as_ptr() as *const c_void,
                shm_w.len() * 2,
                None,
            )
            .context("writing probe shm name")?;
        }

        let load_lib_fn: LPTHREAD_START_ROUTINE = unsafe {
            let k32 = GetModuleHandleW(windows::core::w!("kernel32.dll"))?;
            let p = GetProcAddress(k32, windows::core::s!("LoadLibraryW"))
                .ok_or_else(|| anyhow::anyhow!("GetProcAddress(LoadLibraryW) failed"))?;
            Some(std::mem::transmute::<
                _,
                unsafe extern "system" fn(*mut c_void) -> u32,
            >(p))
        };

        let loader_th = AutoHandle(
            unsafe {
                CreateRemoteThread(
                    sess.h_proc.0,
                    None,
                    0,
                    load_lib_fn,
                    Some(remote_page),
                    0,
                    None,
                )
            }
            .with_context(|| format!("CreateRemoteThread(LoadLibraryW) failed on pid {pid}"))?,
        );
        let lw = unsafe { WaitForSingleObject(loader_th.0, 10_000) };
        if lw.0 != 0 {
            bail!("timed out waiting for probe LoadLibraryW in pid {pid}");
        }

        let mods = walk_remote_peb_modules(sess.h_proc.0)?;
        let Some(probe_mod) = mods.iter().find(|m| {
            m.full_path
                .rsplit(['\\', '/'])
                .next()
                .unwrap_or(&m.full_path)
                .eq_ignore_ascii_case("ntcr_probe.dll")
        }) else {
            bail!(
                "ntcr_probe.dll could not load into pid {pid} (blocked by CIG, AppContainer, or PPL)"
            );
        };
        sess.remote_probe_base = probe_mod.base;
        sess.remote_probe_size = probe_mod.size;

        let remote_entry: LPTHREAD_START_ROUTINE = Some(unsafe {
            std::mem::transmute::<_, unsafe extern "system" fn(*mut c_void) -> u32>(
                (sess.remote_probe_base + entry_rva) as usize,
            )
        });
        let mut ptid = 0u32;
        let pth = AutoHandle(
            unsafe {
                CreateRemoteThread(
                    sess.h_proc.0,
                    None,
                    0,
                    remote_entry,
                    Some((sess.remote_arg_page + 2048) as usize as *const c_void),
                    0,
                    Some(&mut ptid),
                )
            }
            .context("CreateRemoteThread(ntcr_probe_entry) failed")?,
        );
        sess.probe_tid = ptid;
        sess.probe_thread = Some(pth);

        let hdr = unsafe { &*(sess.shm_view as *const ProbeShmHeader) };
        let pre_deadline = Instant::now() + std::time::Duration::from_secs(10);
        loop {
            let ph = hdr.phase.load(std::sync::atomic::Ordering::Acquire);
            if ph == 1 {
                break;
            }
            if ph == 99 {
                bail!("late-attach probe reported initialization error in pid {pid}");
            }
            if Instant::now() >= pre_deadline {
                bail!("timed out waiting for late-attach probe Phase 1 in pid {pid}");
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }

        let (ntdll_s, ntdll_e, wait_alert_va) = local_ntdll_range_and_wait_alert();
        let mut quiesced_ok = false;

        for attempt in 0..64 {
            let rc = unsafe { NtSuspendProcess(sess.h_proc.0 .0) };
            if rc != 0 {
                bail!("NtSuspendProcess({pid}) failed: 0x{:08x}", rc as u32);
            }
            sess.process_suspended = true;

            let app_tids = enumerate_process_tids(pid, sess.probe_tid);
            let strict_cs = attempt < 48;
            if attempt < 56
                && !threads_quiesced_outside_ntdll_internals(
                    sess.h_proc.0,
                    &app_tids,
                    ntdll_s,
                    ntdll_e,
                    wait_alert_va,
                    strict_cs,
                )
            {
                unsafe {
                    let _ = NtResumeProcess(sess.h_proc.0 .0);
                }
                sess.process_suspended = false;
                std::thread::sleep(std::time::Duration::from_millis(2));
                continue;
            }

            let mut bumped_threads: Vec<AutoHandle> = Vec::with_capacity(app_tids.len());
            for &tid in &app_tids {
                if let Ok(th) = unsafe { OpenThread(THREAD_SUSPEND_RESUME, false, tid) } {
                    if unsafe { SuspendThread(th) } != u32::MAX {
                        bumped_threads.push(AutoHandle(th));
                    } else {
                        unsafe {
                            let _ = windows::Win32::Foundation::CloseHandle(th);
                        }
                    }
                }
            }

            unsafe {
                let _ = ResetEvent(sess.done_ev.0);
                let _ = NtResumeProcess(sess.h_proc.0 .0);
            }
            sess.process_suspended = false;
            unsafe {
                let _ = SetEvent(sess.go_ev.0);
            }

            let pth_h = sess.probe_thread.as_ref().unwrap().0;
            let wait_pair = [sess.done_ev.0, pth_h];
            let dw = unsafe { WaitForMultipleObjects(&wait_pair, false, 15_000) };
            let cur_phase = hdr.phase.load(std::sync::atomic::Ordering::Acquire);
            if dw.0 == 1 && cur_phase != 3 {
                for th in &bumped_threads {
                    unsafe {
                        let _ = ResumeThread(th.0);
                    }
                }
                bail!("target pid {pid} exited during late-attach capture");
            }
            if dw.0 == 0 && cur_phase == 4 {
                for th in &bumped_threads {
                    unsafe {
                        let _ = ResumeThread(th.0);
                    }
                }
                std::thread::sleep(std::time::Duration::from_millis(2));
                continue;
            }

            if dw.0 != 0 || cur_phase != 3 {
                for th in &bumped_threads {
                    unsafe {
                        let _ = ResumeThread(th.0);
                    }
                }
                bail!(
                    "late-attach probe Phase 2 failed in pid {pid} (wait={}, phase={cur_phase})",
                    dw.0
                );
            }

            let rc2 = unsafe { NtSuspendProcess(sess.h_proc.0 .0) };
            for th in &bumped_threads {
                unsafe {
                    let _ = ResumeThread(th.0);
                }
            }
            if rc2 != 0 {
                bail!("NtSuspendProcess post-probe failed: 0x{:08x}", rc2 as u32);
            }
            sess.process_suspended = true;
            quiesced_ok = true;
            break;
        }

        if !quiesced_ok {
            bail!("unable to quiesce pid {pid} outside ntdll locks");
        }

        let resp_off = hdr.resp_offset as usize;
        let resp_len = hdr.resp_len.load(std::sync::atomic::Ordering::Acquire) as usize;
        if resp_len == 0 || resp_off.saturating_add(resp_len) > shm_total {
            bail!("invalid late-attach probe payload length {resp_len}");
        }
        let report_slice =
            unsafe { std::slice::from_raw_parts(sess.shm_view.add(resp_off), resp_len) };
        let report: LateAttachProbeReport =
            bincode::deserialize(report_slice).context("decoding LateAttachProbeReport")?;

        let mut excluded = Vec::new();
        if sess.remote_probe_base != 0 && sess.remote_probe_size != 0 {
            excluded.push((
                sess.remote_probe_base,
                sess.remote_probe_base + sess.remote_probe_size,
            ));
        }
        if sess.remote_arg_page != 0 {
            excluded.push((sess.remote_arg_page, sess.remote_arg_page + 0x10000));
        }
        let p_shm_b = hdr.probe_shm_base.load(std::sync::atomic::Ordering::Acquire);
        let p_shm_sz = hdr.probe_shm_size.load(std::sync::atomic::Ordering::Acquire);
        if p_shm_b != 0 && p_shm_sz != 0 {
            excluded.push((p_shm_b, p_shm_b + p_shm_sz));
        }
        let sc = (hdr.slab_count.load(std::sync::atomic::Ordering::Acquire) as usize)
            .min(PROBE_MAX_SLABS);
        for i in 0..sc {
            let sb = hdr.slab_bases[i].load(std::sync::atomic::Ordering::Acquire);
            let ssz = hdr.slab_sizes[i].load(std::sync::atomic::Ordering::Acquire);
            if sb != 0 && ssz != 0 {
                excluded.push((sb, sb + ssz));
            }
        }

        sess.context = Some(LateAttachProbeContext {
            probe_tid: sess.probe_tid,
            excluded_va_ranges: excluded,
            report,
        });
        Ok(sess)
    }

    fn finish_and_unload(&mut self) {
        if self.cleaned_up {
            return;
        }
        self.cleaned_up = true;

        if !self.shm_view.is_null() {
            unsafe {
                let hdr = &*(self.shm_view as *const ProbeShmHeader);
                if hdr.phase.load(std::sync::atomic::Ordering::Acquire) == 1 {
                    hdr.phase.store(98, std::sync::atomic::Ordering::Release);
                    let _ = SetEvent(self.go_ev.0);
                }
            }
        }

        if self.process_suspended {
            unsafe {
                let _ = NtResumeProcess(self.h_proc.0 .0);
            }
            self.process_suspended = false;
        }

        unsafe {
            let _ = SetEvent(self.exit_ev.0);
        }

        if let Some(pth) = self.probe_thread.take() {
            unsafe {
                let _ = WaitForSingleObject(pth.0, 5_000);
            }
        }

        if self.remote_arg_page != 0 {
            unsafe {
                let _ = VirtualFreeEx(
                    self.h_proc.0,
                    self.remote_arg_page as usize as *mut c_void,
                    0,
                    MEM_RELEASE,
                );
            }
            self.remote_arg_page = 0;
        }

        if self.remote_probe_base != 0 {
            unsafe {
                if let Ok(k32) = GetModuleHandleW(windows::core::w!("kernel32.dll")) {
                    if let Some(free_p) = GetProcAddress(k32, windows::core::s!("FreeLibrary")) {
                        let free_fn: LPTHREAD_START_ROUTINE = Some(std::mem::transmute::<
                            _,
                            unsafe extern "system" fn(*mut c_void) -> u32,
                        >(free_p));
                        if let Ok(fth) = CreateRemoteThread(
                            self.h_proc.0,
                            None,
                            0,
                            free_fn,
                            Some(self.remote_probe_base as usize as *const c_void),
                            0,
                            None,
                        ) {
                            let _auto = AutoHandle(fth);
                            let _ = WaitForSingleObject(fth, 5_000);
                        }
                    }
                }
            }
            self.remote_probe_base = 0;
        }

        if !self.shm_view.is_null() {
            unsafe {
                let _ = UnmapViewOfFile(MEMORY_MAPPED_VIEW_ADDRESS {
                    Value: self.shm_view as *mut c_void,
                });
            }
            self.shm_view = std::ptr::null_mut();
        }
    }
}

impl Drop for LateAttachSession {
    fn drop(&mut self) {
        self.finish_and_unload();
    }
}

fn read_remote_tls_bitmaps(clone: HANDLE, peb_addr: u64) -> (u64, Vec<u64>) {
    if peb_addr == 0 {
        return (0, Vec::new());
    }
    let low_ptr = read_remote_u64(clone, peb_addr + 0x68 + 8).unwrap_or(0);
    let low = if low_ptr != 0 {
        read_remote_u64(clone, low_ptr).unwrap_or(0)
    } else {
        read_remote_u64(clone, peb_addr + 0x70).unwrap_or(0)
    };

    let mut exp = Vec::new();
    let exp_bitmap_ptr = read_remote_u64(clone, peb_addr + 0x238).unwrap_or(0);
    if exp_bitmap_ptr != 0 {
        let bit_count = read_remote_u32(clone, exp_bitmap_ptr).unwrap_or(0) as usize;
        let buf_va = read_remote_u64(clone, exp_bitmap_ptr + 8).unwrap_or(0);
        if buf_va != 0 && bit_count > 0 && bit_count <= 4096 {
            let words = bit_count.div_ceil(64).min(16);
            let mut raw = vec![0u8; words * 8];
            if read_remote_exact(clone, buf_va, &mut raw).is_ok() {
                exp = raw
                    .chunks_exact(8)
                    .map(|c| u64::from_le_bytes(c.try_into().unwrap()))
                    .collect();
            }
        }
    } else {
        let inline_buf = read_remote_u64(clone, peb_addr + 0x240).unwrap_or(0);
        if inline_buf != 0 {
            let mut raw = vec![0u8; 16 * 8];
            if read_remote_exact(clone, inline_buf, &mut raw).is_ok() {
                exp = raw
                    .chunks_exact(8)
                    .map(|c| u64::from_le_bytes(c.try_into().unwrap()))
                    .collect();
            }
        }
    }
    (low, exp)
}

fn read_crt_fds_from_clone(
    clone: HANDLE,
    layouts: &[ProbeCrtLayout],
    valid_handles: &HashSet<u64>,
) -> Vec<CrtFdRecord> {
    let mut out = Vec::new();
    for lay in layouts {
        if lay.pioinfo_table_va == 0
            || (lay.block_bits != 5 && lay.block_bits != 6)
            || lay.stride < 0x30
            || lay.stride > 0x80
        {
            continue;
        }
        let per_block = 1usize << lay.block_bits;
        let stride = lay.stride as usize;
        let max_blocks = (lay.max_blocks as usize).min(128);

        for blk in 0..max_blocks {
            let Ok(block_va) = read_remote_u64(clone, lay.pioinfo_table_va + (blk as u64) * 8)
            else {
                break;
            };
            if block_va == 0 {
                continue;
            }
            let mut block_bytes = vec![0u8; per_block * stride];
            if read_remote_exact(clone, block_va, &mut block_bytes).is_err() {
                continue;
            }
            for idx in 0..per_block {
                let fd = (blk * per_block + idx) as i32;
                let base = idx * stride;
                let oh = lay.off_osfhnd as usize;
                let of = lay.off_osfile as usize;
                let ot = lay.off_textmode as usize;
                if base + oh + 8 > block_bytes.len() || base + of >= block_bytes.len() {
                    continue;
                }
                let raw_h = u64::from_le_bytes(
                    block_bytes[base + oh..base + oh + 8].try_into().unwrap(),
                );
                let osfile = block_bytes[base + of];
                let textmode = if ot < stride && base + ot < block_bytes.len() {
                    block_bytes[base + ot]
                } else {
                    0
                };
                if fd < 3
                    || (osfile & 0x01) == 0
                    || raw_h == 0
                    || raw_h == u64::MAX
                    || raw_h == (u64::MAX - 1)
                    || !valid_handles.contains(&raw_h)
                {
                    continue;
                }
                out.push(CrtFdRecord {
                    crt_module: lay.crt_module.clone(),
                    fd,
                    handle_value: raw_h,
                    osfile_flags: osfile,
                    text_mode: textmode,
                });
            }
        }
    }
    out
}

struct TempFileCleanupGuard(Option<PathBuf>);

impl Drop for TempFileCleanupGuard {
    fn drop(&mut self) {
        if let Some(ref p) = self.0 {
            let _ = fs::remove_file(p);
        }
    }
}

fn stage_parent_gpu_hints_file(
    target_pid: u32,
    parent_image_path: Option<&Path>,
) -> Result<(Option<String>, TempFileCleanupGuard)> {
    let Some(pp) = parent_image_path else {
        return Ok((None, TempFileCleanupGuard(None)));
    };
    let parent_img = load_and_verify(pp, false)?;
    let Some(ref gs) = parent_img.metadata.gpu_state else {
        return Ok((None, TempFileCleanupGuard(None)));
    };
    let env = ParentGpuHintsEnvelope {
        session_lineage_id: gs.session_lineage_id,
        extents: gs
            .extents
            .iter()
            .map(|ext| ParentGpuExtentHint {
                extent_id: ext.extent_id,
                dptr: ext.dptr,
                size: ext.size,
                immutable_sealed: ext.immutable_sealed,
                lineage_id: ext.lineage_id,
                chunk_digests: ext.chunks.iter().map(|c| c.blake3).collect(),
            })
            .collect(),
    };
    let raw = bincode::serialize(&env).context("serializing ParentGpuHintsEnvelope")?;
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let path = std::env::temp_dir().join(format!(
        "ntcr_gpu_hints_{}_{}_{}.bin",
        std::process::id(),
        target_pid,
        nonce
    ));
    fs::write(&path, &raw)?;
    let s = path.display().to_string();
    Ok((Some(s), TempFileCleanupGuard(Some(path))))
}

pub fn checkpoint_process(
    pid: u32,
    out_path: &Path,
    parent_image_path: Option<&Path>,
) -> Result<CheckpointReceipt> {
    checkpoint_process_with_pre_suspended(pid, out_path, parent_image_path, false)
}

pub fn checkpoint_process_guarded<FBeforeClone, FAfterClone, FWhileFrozen>(
    pid: u32,
    out_path: &Path,
    parent_image_path: Option<&Path>,
    mut before_clone: FBeforeClone,
    mut after_clone: FAfterClone,
    mut while_frozen: FWhileFrozen,
) -> Result<CheckpointReceipt>
where
    FBeforeClone: FnMut() -> Result<()>,
    FAfterClone: FnMut() -> Result<()>,
    FWhileFrozen: FnMut() -> Result<()>,
{
    let _pid_lock = PidCheckpointGuard::acquire(&[pid])?;
    let t_total = Instant::now();
    let t_coop = Instant::now();
    let (parent_gpu_hints_file, _hints_guard) =
        stage_parent_gpu_hints_file(pid, parent_image_path)?;
    let runtime_state = match query_control_pipe_checked(
        pid,
        &ControlRequest::PrepareCheckpoint {
            quiesce_workers: true,
            parent_gpu_hints: Vec::new(),
            parent_gpu_hints_file,
        },
    ) {
        Ok(Some(ControlResponse::Prepared(st))) | Ok(Some(ControlResponse::State(st))) => Some(st),
        Ok(_) => None,
        Err(e) => {
            let _ = query_control_pipe(pid, &ControlRequest::ResumeExecution);
            return Err(e);
        }
    };
    let mut ctl_guard = ControlResumeGuard {
        pid,
        armed: runtime_state.is_some(),
    };
    let mut dedup = KernelObjectDeduplicator::new();
    checkpoint_process_inner_hooks(
        pid,
        out_path,
        parent_image_path,
        runtime_state.as_ref(),
        false,
        None,
        &mut dedup,
        &mut ctl_guard,
        t_coop,
        t_total,
        &mut before_clone,
        &mut after_clone,
        &mut while_frozen,
    )
}

fn checkpoint_process_with_pre_suspended(
    pid: u32,
    out_path: &Path,
    parent_image_path: Option<&Path>,
    already_suspended: bool,
) -> Result<CheckpointReceipt> {
    let _pid_lock = if !already_suspended {
        Some(PidCheckpointGuard::acquire(&[pid])?)
    } else {
        None
    };
    let t_total = Instant::now();
    let t_coop = Instant::now();

    let runtime_state: Option<RuntimeStateSnapshot> = if already_suspended {
        None
    } else {
        let (parent_gpu_hints_file, _hints_guard) =
            stage_parent_gpu_hints_file(pid, parent_image_path)?;
        match query_control_pipe_checked(
            pid,
            &ControlRequest::PrepareCheckpoint {
                quiesce_workers: true,
                parent_gpu_hints: Vec::new(),
                parent_gpu_hints_file,
            },
        ) {
            Ok(Some(ControlResponse::Prepared(st))) | Ok(Some(ControlResponse::State(st))) => {
                Some(st)
            }
            Ok(_) => None,
            Err(e) => {
                let _ = query_control_pipe(pid, &ControlRequest::ResumeExecution);
                return Err(e);
            }
        }
    };

    let mut late_probe: Option<LateAttachSession> = if !already_suspended && runtime_state.is_none()
    {
        Some(LateAttachSession::attach_and_quiesce(pid)?)
    } else {
        None
    };

    let mut ctl_guard = ControlResumeGuard {
        pid,
        armed: runtime_state.is_some(),
    };
    let mut dedup = KernelObjectDeduplicator::new();
    let eff_suspended = already_suspended || late_probe.is_some();

    let res = checkpoint_process_inner_with_probe(
        pid,
        out_path,
        parent_image_path,
        runtime_state.as_ref(),
        late_probe.as_mut(),
        eff_suspended,
        None,
        &mut dedup,
        &mut ctl_guard,
        t_coop,
        t_total,
    );
    if let Some(mut lp) = late_probe {
        lp.finish_and_unload();
    }
    res
}

#[allow(clippy::too_many_arguments)]
fn checkpoint_process_inner_with_probe(
    pid: u32,
    out_path: &Path,
    parent_image_path: Option<&Path>,
    runtime_state: Option<&RuntimeStateSnapshot>,
    late_probe: Option<&mut LateAttachSession>,
    already_suspended: bool,
    tree_pids: Option<&HashSet<u32>>,
    dedup: &mut KernelObjectDeduplicator,
    ctl_guard: &mut ControlResumeGuard,
    t_coop: Instant,
    t_total: Instant,
) -> Result<CheckpointReceipt> {
    let mut noop_before = || Ok(());
    let mut noop_after = || Ok(());
    let mut noop_frozen = || Ok(());
    checkpoint_process_inner_hooks_ext(
        pid,
        out_path,
        parent_image_path,
        runtime_state,
        late_probe,
        already_suspended,
        tree_pids,
        dedup,
        ctl_guard,
        t_coop,
        t_total,
        &mut noop_before,
        &mut noop_after,
        &mut noop_frozen,
    )
}

#[allow(clippy::too_many_arguments)]
fn checkpoint_process_inner_hooks(
    pid: u32,
    out_path: &Path,
    parent_image_path: Option<&Path>,
    runtime_state: Option<&RuntimeStateSnapshot>,
    already_suspended: bool,
    tree_pids: Option<&HashSet<u32>>,
    dedup: &mut KernelObjectDeduplicator,
    ctl_guard: &mut ControlResumeGuard,
    t_coop: Instant,
    t_total: Instant,
    before_clone: &mut dyn FnMut() -> Result<()>,
    after_clone: &mut dyn FnMut() -> Result<()>,
    while_frozen: &mut dyn FnMut() -> Result<()>,
) -> Result<CheckpointReceipt> {
    checkpoint_process_inner_hooks_ext(
        pid,
        out_path,
        parent_image_path,
        runtime_state,
        None,
        already_suspended,
        tree_pids,
        dedup,
        ctl_guard,
        t_coop,
        t_total,
        before_clone,
        after_clone,
        while_frozen,
    )
}

#[allow(clippy::too_many_arguments)]
fn checkpoint_process_inner_hooks_ext(
    pid: u32,
    out_path: &Path,
    parent_image_path: Option<&Path>,
    runtime_state: Option<&RuntimeStateSnapshot>,
    mut late_probe: Option<&mut LateAttachSession>,
    already_suspended: bool,
    tree_pids: Option<&HashSet<u32>>,
    dedup: &mut KernelObjectDeduplicator,
    ctl_guard: &mut ControlResumeGuard,
    t_coop: Instant,
    t_total: Instant,
    before_clone: &mut dyn FnMut() -> Result<()>,
    after_clone: &mut dyn FnMut() -> Result<()>,
    while_frozen: &mut dyn FnMut() -> Result<()>,
) -> Result<CheckpointReceipt> {
    let access = PROCESS_VM_READ
        | PROCESS_VM_OPERATION
        | PROCESS_QUERY_INFORMATION
        | PROCESS_CREATE_PROCESS
        | PROCESS_DUP_HANDLE
        | PROCESS_SUSPEND_RESUME;
    let h_proc = AutoHandle(
        unsafe { OpenProcess(access, false, pid) }
            .with_context(|| format!("OpenProcess({pid}) failed"))?,
    );

    let exe_path = get_process_exe_path(h_proc.0)?;
    let exe_bytes = fs::read(&exe_path).with_context(|| format!("reading exe {exe_path}"))?;
    let exe_size = exe_bytes.len() as u64;
    let exe_blake3 = *blake3::hash(&exe_bytes).as_bytes();

    let t_freeze = Instant::now();
    if !already_suspended {
        unsafe {
            let rc = NtSuspendProcess(h_proc.0 .0);
            if rc != 0 {
                bail!("NtSuspendProcess failed: 0x{:08x}", rc as u32);
            }
        }
    }
    let suspend_guard = ProcessSuspendGuard::new(h_proc.0, !already_suspended);

    let peb_addr = query_peb_address(h_proc.0).unwrap_or(0);
    let saved_process_heap = if peb_addr != 0 {
        read_remote_u64(h_proc.0, peb_addr + 0x30).unwrap_or(0)
    } else {
        0
    };

    let (command_line, working_dir, environment_block) =
        read_remote_process_params(h_proc.0).unwrap_or_default();

    let probed_sockets = late_probe
        .as_deref()
        .and_then(|lp| lp.context.as_ref())
        .map(|c| c.report.winsock_sockets.as_slice())
        .unwrap_or(&[]);
    let handle_out = capture_process_handles_with_probe(
        h_proc.0,
        pid,
        runtime_state,
        probed_sockets,
        tree_pids,
        dedup,
    )?;
    let mut handles = handle_out.handles;
    let shared_sections = handle_out.shared_sections;
    let shared_section_views = handle_out.shared_section_views;
    let console_state = handle_out.console_state;
    let raw_modules = walk_remote_peb_modules(h_proc.0)?;

    if let Some(st) = runtime_state {
        if let Some(ref reason) = st.gpu_unsupported_reason {
            bail!("CUDA checkpoint blocked (fail-closed): {reason}");
        }
    } else if raw_modules.iter().any(|rm| {
        rm.full_path
            .rsplit(['\\', '/'])
            .next()
            .unwrap_or(&rm.full_path)
            .eq_ignore_ascii_case("nvcuda.dll")
    }) {
        bail!(
            "late-attach checkpointing of an already-running CUDA process is unsupported; launch CUDA workloads under WinCR launch"
        );
    }

    let mut claimed_gpu_payload_guard = TempFileCleanupGuard(None);
    let preloaded_gpu_checkpoint: Option<GpuCheckpointInput> = if let Some(st) = runtime_state {
        if let Some(ref stage_file) = st.gpu_staged_file {
            let raw = fs::read(stage_file)
                .with_context(|| format!("reading staged GPU snapshot {stage_file}"))?;
            let _ = fs::remove_file(stage_file);
            if let Some(ref pfile_str) = st.gpu_staged_payload_file {
                let state: ntcr_format::GpuCheckpointState =
                    bincode::deserialize(&raw).context("deserializing staged GPU state")?;
                let nonce = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_nanos();
                let claimed = std::env::temp_dir().join(format!(
                    "ntcr_gpu_claimed_{}_{}_{}.bin",
                    std::process::id(),
                    pid,
                    nonce
                ));
                fs::rename(pfile_str, &claimed).or_else(|_| {
                    fs::copy(pfile_str, &claimed)?;
                    let _ = fs::remove_file(pfile_str);
                    Ok::<(), std::io::Error>(())
                })?;
                claimed_gpu_payload_guard.0 = Some(claimed.clone());
                Some(GpuCheckpointInput {
                    state,
                    payload_blob: Vec::new(),
                    payload_file: Some(claimed),
                })
            } else {
                Some(bincode::deserialize(&raw).context("deserializing staged GPU snapshot")?)
            }
        } else {
            None
        }
    } else {
        None
    };

    let pss_flags = PSS_CAPTURE_FLAGS(
        PSS_CAPTURE_VA_CLONE.0
            | PSS_CAPTURE_VA_SPACE.0
            | PSS_CAPTURE_THREADS.0
            | PSS_CAPTURE_THREAD_CONTEXT.0
            | PSS_CAPTURE_HANDLES.0,
    );
    before_clone()?;
    let mut snap = HPSS::default();
    let pss_rc = unsafe { PssCaptureSnapshot(h_proc.0, pss_flags, CONTEXT_ALL_AMD64, &mut snap) };
    let after_clone_res = after_clone();
    if pss_rc != 0 {
        if let Err(ae) = after_clone_res {
            bail!("PssCaptureSnapshot failed with win32 code {pss_rc} (post-clone cleanup error: {ae})");
        }
        bail!("PssCaptureSnapshot failed with win32 code {pss_rc}");
    }
    if let Err(ae) = after_clone_res {
        unsafe {
            let _ = PssFreeSnapshot(GetCurrentProcess(), snap);
        }
        return Err(ae);
    }

    let mut suspend_opt = Some(suspend_guard);

    let build_res = (|| -> Result<CheckpointReceipt> {
        let mut clone_info = PssVaCloneInfo {
            va_clone_handle: HANDLE::default(),
        };
        let qrc = unsafe {
            PssQuerySnapshot(
                snap,
                PSS_QUERY_INFORMATION_CLASS(1),
                &mut clone_info as *mut _ as *mut c_void,
                size_of::<PssVaCloneInfo>() as u32,
            )
        };
        if qrc != 0 || clone_info.va_clone_handle.is_invalid() {
            bail!("PssQuerySnapshot(VA_CLONE) failed: {qrc}");
        }
        let clone_handle = clone_info.va_clone_handle;

        let mut modules: Vec<ModuleRecord> = Vec::with_capacity(raw_modules.len());
        for (idx, rm) in raw_modules.iter().enumerate() {
            let basename_lower = rm
                .full_path
                .rsplit(['\\', '/'])
                .next()
                .unwrap_or(&rm.full_path)
                .to_ascii_lowercase();
            if basename_lower == "ntcr_probe.dll" {
                continue;
            }
            let tier = classify_module_tier(&rm.full_path, &basename_lower, idx == 0);
            let pe = inspect_remote_pe(h_proc.0, rm.base)
                .or_else(|_| inspect_remote_pe(clone_handle, rm.base))
                .ok();
            let security_cookie_va = pe.as_ref().and_then(|p| p.security_cookie_va);
            let security_cookie_value = security_cookie_va.and_then(|va| {
                read_remote_u64(h_proc.0, va)
                    .or_else(|_| read_remote_u64(clone_handle, va))
                    .ok()
            });
            let file_size = fs::metadata(&rm.full_path).map(|m| m.len()).unwrap_or(0);
            let reloc_meta = ntcr_sys::inspect_remote_pe_reloc_metadata(h_proc.0, rm.base, rm.size)
                .or_else(|| {
                    ntcr_sys::inspect_remote_pe_reloc_metadata(clone_handle, rm.base, rm.size)
                });
            let text_blake3 = reloc_meta
                .as_ref()
                .map(|m| m.text_blake3)
                .unwrap_or([0u8; 32]);
            let named_exports = if tier == ModuleTier::Substrate {
                reloc_meta
                    .map(|m| m.named_exports)
                    .unwrap_or_default()
            } else {
                Vec::new()
            };

            modules.push(ModuleRecord {
                full_path: rm.full_path.clone(),
                basename_lower,
                base: rm.base,
                size: rm.size,
                pe_timestamp: pe.as_ref().map(|p| p.timestamp).unwrap_or(0),
                file_size,
                tier,
                security_cookie_va,
                security_cookie_value,
                tls_index_va: pe.as_ref().and_then(|p| p.tls_index_va),
                tls_template_len: pe.as_ref().map(|p| p.tls_template_len).unwrap_or(0),
                text_blake3,
                named_exports,
            });
        }

        let control_tid = runtime_state
            .map(|s| s.control_tid)
            .or_else(|| {
                late_probe
                    .as_deref()
                    .and_then(|lp| lp.context.as_ref())
                    .map(|c| c.probe_tid)
            })
            .unwrap_or(0);
        let (threads, excluded_stack_bases) =
            walk_pss_threads(snap, h_proc.0, clone_handle, control_tid, runtime_state, &modules)?;

        let saved_worker_tids: HashSet<u32> =
            threads.iter().skip(1).map(|t| t.tid).collect();
        handles.retain(|h| match &h.detail {
            ntcr_format::HandleDetail::WorkerThread { target_original_tid } => {
                saved_worker_tids.contains(target_original_tid)
            }
            _ => true,
        });

        while_frozen()?;

        let mut frozen_write_watch: HashMap<(u64, u64), Vec<u64>> = HashMap::new();
        let mut candidate_ww_epoch = 0u64;
        if let Some(st) = runtime_state {
            let ep = csprng_u64_nonzero()?;
            for &(ebase, esize) in st
                .heap_arena_extents
                .iter()
                .chain(st.valloc_arena_extents.iter())
            {
                let aligned_sz = align_up_4k(esize);
                if ebase != 0 && aligned_sz > 0 {
                    if let Some(dpages) =
                        query_remote_write_watch(h_proc.0, ebase, aligned_sz, true)
                    {
                        frozen_write_watch.insert((ebase, aligned_sz), dpages);
                    }
                }
            }
            if !frozen_write_watch.is_empty() {
                candidate_ww_epoch = ep;
            }
        }

        drop(suspend_opt.take());
        let probe_ctx_owned = late_probe.as_mut().and_then(|lp| {
            let ctx = lp.context.take();
            lp.finish_and_unload();
            ctx
        });
        let suspend_freeze_us = t_freeze.elapsed().as_micros() as u64;
        ctl_guard.disarm_now();
        let cooperative_pause_us = t_coop.elapsed().as_micros() as u64;

        if threads.is_empty() {
            bail!("captured zero eligible threads");
        }

        let thread_stack_bases: Vec<u64> = threads
            .iter()
            .filter_map(|t| {
                if t.deallocation_stack != 0 {
                    Some(t.deallocation_stack)
                } else {
                    None
                }
            })
            .collect();

        let (
            cow_extents,
            private_allocations,
            bootstrap_heap_chunks,
            dirty_pages,
            unmapped_extents,
            protection_updates,
            inc_parent,
            write_watch_accelerated,
            pages_scanned,
        ) = capture_va_from_clone(
            clone_handle,
            peb_addr,
            saved_process_heap,
            preloaded_gpu_checkpoint.is_some(),
            &threads,
            &excluded_stack_bases,
            &modules,
            &thread_stack_bases,
            runtime_state,
            probe_ctx_owned.as_ref(),
            &shared_section_views,
            parent_image_path,
            None,
            out_path,
            &frozen_write_watch,
        )?;

        let (tls_bitmap_low, tls_expansion_bitmap) = read_remote_tls_bitmaps(clone_handle, peb_addr);
        let process_cookie = runtime_state
            .map(|st| st.process_cookie)
            .filter(|&c| c != 0)
            .or_else(|| probe_ctx_owned.as_ref().map(|c| c.report.process_cookie))
            .unwrap_or(0);

        let (os_version, os_build) = query_os_version();
        let effective_original_pid = runtime_state
            .and_then(|st| {
                if st.virtual_pid != 0 {
                    Some(st.virtual_pid)
                } else {
                    None
                }
            })
            .unwrap_or(pid);
        let manifest = ImageManifest {
            schema_version: IMAGE_VERSION,
            os_version,
            os_build,
            arch: "x86_64".into(),
            exe_path,
            command_line,
            working_dir,
            environment_block,
            exe_size,
            exe_blake3,
            original_pid: effective_original_pid,
            saved_process_heap,
            captured_unix_ms: unix_ms(),
            runtime_instrumented: runtime_state.is_some(),
            heap_arena_cursor: 0,
            valloc_arena_cursor: 0,
            write_watch_epoch: candidate_ww_epoch,
            process_cookie,
            tls_bitmap_low,
            tls_expansion_bitmap,
        };

        let threads_len = threads.len();
        let modules_len = modules.len();
        let handles_len = handles.len();
        let cow_len = cow_extents.len();
        let priv_len = private_allocations.len();
        let dirty_len = dirty_pages.len();
        let unmapped_len = unmapped_extents.len();
        let is_inc = inc_parent.is_some();

        let saved_handle_values: HashSet<u64> =
            handles.iter().map(|h| h.handle_value).collect();

        let (
            iocp_associations,
            queued_iocp_packets,
            wait_completion_packets,
            pending_accept_ex,
            pending_wsa_recv,
        ) = if let Some(st) = runtime_state {
            (
                st.iocp_associations
                    .iter()
                    .filter(|a| {
                        saved_handle_values.contains(&a.iocp_handle)
                            && saved_handle_values.contains(&a.file_or_socket_handle)
                    })
                    .map(|a| IocpAssociationRecord {
                        file_or_socket_handle: a.file_or_socket_handle,
                        iocp_handle: a.iocp_handle,
                        completion_key: a.completion_key,
                        completion_notification_flags: a.completion_notification_flags,
                    })
                    .collect(),
                st.queued_iocp_packets
                    .iter()
                    .filter(|q| saved_handle_values.contains(&q.iocp_handle))
                    .map(|q| QueuedIocpPacketRecord {
                        iocp_handle: q.iocp_handle,
                        key_context: q.key_context,
                        apc_context: q.apc_context,
                        status: q.status,
                        information: q.information,
                    })
                    .collect(),
                st.wait_packets
                    .iter()
                    .filter(|w| {
                        w.iocp_handle != 0
                            && w.target_object_handle != 0
                            && saved_handle_values.contains(&w.iocp_handle)
                            && saved_handle_values.contains(&w.target_object_handle)
                    })
                    .map(|w| WaitCompletionPacketRecord {
                        packet_handle: w.packet_handle,
                        iocp_handle: w.iocp_handle,
                        target_object_handle: w.target_object_handle,
                        key_context: w.key_context,
                        apc_context: w.apc_context,
                        io_status: w.io_status,
                        io_status_information: w.io_status_information,
                        already_signaled: w.already_signaled,
                    })
                    .collect(),
                st.pending_accept_ex
                    .iter()
                    .map(|p| PendingAcceptExRecord {
                        listen_socket: p.listen_socket,
                        accept_socket: p.accept_socket,
                        output_buf_va: p.output_buf_va,
                        receive_data_len: p.receive_data_len,
                        local_addr_len: p.local_addr_len,
                        remote_addr_len: p.remote_addr_len,
                        overlapped_va: p.overlapped_va,
                    })
                    .collect(),
                st.pending_wsa_recv
                    .iter()
                    .map(|r| PendingWsaRecvRecord {
                        socket: r.socket,
                        buffers: r.buffers.clone(),
                        flags: r.flags,
                        overlapped_va: r.overlapped_va,
                    })
                    .collect(),
            )
        } else {
            let qpkts = probe_ctx_owned
                .as_ref()
                .map(|c| {
                    c.report
                        .queued_iocp_packets
                        .iter()
                        .filter(|q| saved_handle_values.contains(&q.iocp_handle))
                        .map(|q| QueuedIocpPacketRecord {
                            iocp_handle: q.iocp_handle,
                            key_context: q.key_context,
                            apc_context: q.apc_context,
                            status: q.status,
                            information: q.information,
                        })
                        .collect()
                })
                .unwrap_or_default();
            (Vec::new(), qpkts, Vec::new(), Vec::new(), Vec::new())
        };

        let crt_eligible_handles: HashSet<u64> = handles
            .iter()
            .filter(|h| {
                matches!(
                    h.detail,
                    ntcr_format::HandleDetail::File { .. }
                        | ntcr_format::HandleDetail::PipeChannel { .. }
                        | ntcr_format::HandleDetail::NamedPipeEndpoint { .. }
                )
            })
            .map(|h| h.handle_value)
            .collect();

        let (frozen_native_heaps, frozen_heap_ranges, crt_fds) = if let Some(st) = runtime_state {
            let cfds =
                read_crt_fds_from_clone(clone_handle, &st.crt_layouts, &crt_eligible_handles);
            (
                st.frozen_native_heaps.clone(),
                st.frozen_heap_ranges.clone(),
                cfds,
            )
        } else if let Some(ref pctx) = probe_ctx_owned {
            let cfds =
                read_crt_fds_from_clone(clone_handle, &pctx.report.crt_layouts, &crt_eligible_handles);
            (
                pctx.report.frozen_native_heaps.clone(),
                pctx.report.frozen_heap_ranges.clone(),
                cfds,
            )
        } else {
            (Vec::new(), Vec::new(), Vec::new())
        };

        let mut late_attach_warnings: Vec<String> = Vec::new();
        if runtime_state.is_none() {
            let has_iocp = handles
                .iter()
                .any(|h| matches!(h.detail, ntcr_format::HandleDetail::IoCompletion { .. }));
            let has_overlapped_io = handles.iter().any(|h| match &h.detail {
                ntcr_format::HandleDetail::File { overlapped, .. } => *overlapped,
                ntcr_format::HandleDetail::WinsockSocket { wsa_flags, .. } => {
                    (*wsa_flags & 0x01) != 0
                }
                _ => false,
            });
            if has_iocp && has_overlapped_io {
                late_attach_warnings.push(
                    "unlaunched target has both IoCompletion and overlapped handles whose pre-attach completion bindings cannot be queried from user mode".into(),
                );
            }
        }

        let gpu_checkpoint = preloaded_gpu_checkpoint;
        let has_cuda_gpu = gpu_checkpoint.is_some();
        let gpu_extents = gpu_checkpoint
            .as_ref()
            .map(|g| g.state.extents.len())
            .unwrap_or(0);
        let gpu_dtoh_bytes = gpu_checkpoint
            .as_ref()
            .map(|g| g.state.dtoh_bytes_transferred)
            .unwrap_or(0);
        let gpu_immutable_skipped_bytes = gpu_checkpoint
            .as_ref()
            .map(|g| g.state.immutable_bytes_skipped_dtoh)
            .unwrap_or(0);

        let builder = ImageBuilder {
            manifest,
            modules,
            threads,
            handles,
            bootstrap_heap_chunks,
            cow_extents,
            private_allocations,
            incremental_parent: inc_parent,
            dirty_pages,
            unmapped_extents,
            protection_updates,
            iocp_associations,
            queued_iocp_packets,
            wait_completion_packets,
            pending_accept_ex,
            pending_wsa_recv,
            shared_sections,
            shared_section_views,
            console_state,
            frozen_native_heaps,
            frozen_heap_ranges,
            crt_fds,
            late_attach_warnings,
            gpu_checkpoint,
            tree_manifest: None,
        };

        let hdr = builder.write_to_path(out_path)?;
        if runtime_state.is_some() && candidate_ww_epoch != 0 && !already_suspended {
            let _ = query_control_pipe_checked(
                pid,
                &ControlRequest::SetWriteWatchEpoch {
                    epoch: candidate_ww_epoch,
                },
            );
        }
        let file_bytes = fs::metadata(out_path).map(|m| m.len()).unwrap_or(0);
        let total_capture_ms = t_total.elapsed().as_millis() as u64;

        Ok(CheckpointReceipt {
            pid,
            output_path: out_path.display().to_string(),
            image_id: ntcr_format::hex_digest(&hdr.image_id),
            file_bytes,
            threads: threads_len,
            modules: modules_len,
            handles: handles_len,
            cow_extents: cow_len,
            private_allocations: priv_len,
            dirty_pages: dirty_len,
            pages_scanned,
            unmapped_extents: unmapped_len,
            incremental: is_inc,
            write_watch_accelerated,
            runtime_instrumented: runtime_state.is_some(),
            has_cuda_gpu,
            gpu_extents,
            gpu_dtoh_bytes,
            gpu_immutable_skipped_bytes,
            suspend_freeze_us,
            cooperative_pause_us,
            total_capture_ms,
        })
    })();

    drop(suspend_opt);
    drop(claimed_gpu_payload_guard);
    ctl_guard.disarm_now();
    unsafe {
        let _ = PssFreeSnapshot(GetCurrentProcess(), snap);
    }

    build_res
}

fn walk_pss_threads(
    snap: HPSS,
    live_proc: HANDLE,
    clone: HANDLE,
    exclude_tid: u32,
    runtime_state: Option<&RuntimeStateSnapshot>,
    modules: &[ModuleRecord],
) -> Result<(Vec<ThreadRecord>, Vec<u64>)> {
    let mut marker = HPSSWALK::default();
    let mrc = unsafe { PssWalkMarkerCreate(None, &mut marker) };
    if mrc != 0 {
        bail!("PssWalkMarkerCreate failed: {mrc}");
    }

    let excluded_mod_ranges: Vec<(u64, u64)> = modules
        .iter()
        .filter(|m| m.basename_lower == "ntdll.dll" || m.basename_lower == "windhawk.dll")
        .map(|m| (m.base, m.base + m.size))
        .collect();

    let record_excluded_stack = |teb: u64, out: &mut Vec<u64>| {
        if teb != 0 {
            if let Ok(ds) = read_remote_u64(live_proc, teb + 0x1478) {
                if ds != 0 && !out.contains(&ds) {
                    out.push(ds);
                }
            }
        }
    };

    let mut excluded_stacks = Vec::new();
    let mut raw_threads: Vec<(u64, u32, u64, u64, Vec<u8>)> = Vec::new();
    loop {
        let mut entry: PSS_THREAD_ENTRY = unsafe { std::mem::zeroed() };
        let buf = unsafe {
            std::slice::from_raw_parts_mut(
                &mut entry as *mut _ as *mut u8,
                size_of::<PSS_THREAD_ENTRY>(),
            )
        };
        let rc = unsafe { PssWalkSnapshot(snap, PSS_WALK_THREADS, marker, Some(buf)) };
        if rc == 259 {
            break;
        }
        if rc != 0 && rc != 234 {
            unsafe {
                let _ = PssWalkMarkerFree(marker);
            }
            bail!("PssWalkSnapshot(THREADS) failed: {rc}");
        }
        let teb_va = entry.TebBaseAddress as u64;
        let start_va = entry.Win32StartAddress as u64;
        if entry.ThreadId == exclude_tid && exclude_tid != 0 {
            record_excluded_stack(teb_va, &mut excluded_stacks);
            continue;
        }
        if excluded_mod_ranges
            .iter()
            .any(|&(ns, ne)| start_va >= ns && start_va < ne)
        {
            record_excluded_stack(teb_va, &mut excluded_stacks);
            continue;
        }
        if entry.ContextRecord.is_null() || entry.SizeOfContextRecord == 0 {
            record_excluded_stack(teb_va, &mut excluded_stacks);
            continue;
        }
        let ctx_bytes = unsafe {
            std::slice::from_raw_parts(
                entry.ContextRecord as *const u8,
                entry.SizeOfContextRecord as usize,
            )
            .to_vec()
        };
        let pss_ctime = ((entry.CreateTime.dwHighDateTime as u64) << 32)
            | (entry.CreateTime.dwLowDateTime as u64);
        let ctime = if pss_ctime != 0 {
            pss_ctime
        } else {
            thread_creation_time(entry.ThreadId)
        };
        raw_threads.push((ctime, entry.ThreadId, teb_va, start_va, ctx_bytes));
    }

    unsafe {
        let _ = PssWalkMarkerFree(marker);
    }

    raw_threads.sort_by_key(|t| (t.0, t.1));

    let mut filtered_threads: Vec<(u32, u64, Vec<u8>)> = Vec::with_capacity(raw_threads.len());
    for (idx, (_, tid, teb_va, start_va, ctx_bytes)) in raw_threads.into_iter().enumerate() {
        if idx > 0 {
            let is_tracked = runtime_state
                .map(|st| st.tracked_worker_tids.contains(&tid))
                .unwrap_or(false);
            if !is_tracked {
                let in_substrate_or_agent = modules.iter().any(|m| {
                    (m.tier == ModuleTier::Substrate || m.tier == ModuleTier::AgentRuntime)
                        && m.basename_lower != "ucrtbase.dll"
                        && m.basename_lower != "ucrtbased.dll"
                        && m.basename_lower != "msvcrt.dll"
                        && start_va >= m.base
                        && start_va < m.base + m.size
                });
                if in_substrate_or_agent {
                    record_excluded_stack(teb_va, &mut excluded_stacks);
                    continue;
                }
            }
        }
        filtered_threads.push((tid, teb_va, ctx_bytes));
    }

    let mut active_tls_modules: Vec<(u64, u32, usize)> = Vec::new();
    for m in modules {
        if m.tier != ModuleTier::MainExe && m.tier != ModuleTier::RuntimeOrApp {
            continue;
        }
        if let Some(idx_va) = m.tls_index_va {
            if m.tls_template_len > 0 {
                if let Ok(tls_idx) =
                    read_remote_u32(clone, idx_va).or_else(|_| read_remote_u32(live_proc, idx_va))
                {
                    active_tls_modules.push((m.base, tls_idx, m.tls_template_len));
                }
            }
        }
    }

    let mut out = Vec::with_capacity(filtered_threads.len());
    for (order, (tid, teb, ctx_bytes)) in filtered_threads.into_iter().enumerate() {
        let stack_base = if teb != 0 {
            read_remote_u64(live_proc, teb + 0x08).unwrap_or(0)
        } else {
            0
        };
        let stack_limit = if teb != 0 {
            read_remote_u64(live_proc, teb + 0x10).unwrap_or(0)
        } else {
            0
        };
        let deallocation_stack = if teb != 0 {
            read_remote_u64(live_proc, teb + 0x1478).unwrap_or(0)
        } else {
            0
        };

        let xstate_bytes = if let Ok(th) =
            unsafe { OpenThread(THREAD_GET_CONTEXT | THREAD_QUERY_INFORMATION, false, tid) }
        {
            let _auto = AutoHandle(th);
            capture_thread_ymm_high(th)
        } else {
            Vec::new()
        };

        let mut tls_slots = vec![0u64; 64];
        if teb != 0 {
            let mut raw_slots = [0u8; 512];
            if read_remote_exact(live_proc, teb + 0x1480, &mut raw_slots).is_ok() {
                for i in 0..64 {
                    tls_slots[i] =
                        u64::from_le_bytes(raw_slots[i * 8..i * 8 + 8].try_into().unwrap());
                }
            }
        }

        let mut tls_expansion_slots = Vec::new();
        if teb != 0 {
            let exp_ptr = read_remote_u64(live_proc, teb + 0x1780).unwrap_or(0);
            if exp_ptr != 0 {
                let mut exp_raw = vec![0u8; 1024 * 8];
                if read_remote_exact(clone, exp_ptr, &mut exp_raw)
                    .or_else(|_| read_remote_exact(live_proc, exp_ptr, &mut exp_raw))
                    .is_ok()
                {
                    tls_expansion_slots = exp_raw
                        .chunks_exact(8)
                        .map(|c| u64::from_le_bytes(c.try_into().unwrap()))
                        .collect();
                }
            }
        }

        let mut static_tls = Vec::new();
        if teb != 0 {
            let arr_ptr = read_remote_u64(live_proc, teb + 0x58).unwrap_or(0);
            if arr_ptr != 0 {
                for &(mod_base, tls_idx, tls_len) in &active_tls_modules {
                    if let Ok(block_ptr) = read_remote_u64(clone, arr_ptr + (tls_idx as u64) * 8)
                        .or_else(|_| read_remote_u64(live_proc, arr_ptr + (tls_idx as u64) * 8))
                    {
                        if block_ptr != 0 {
                            let mut bytes = vec![0u8; tls_len];
                            if read_remote_exact(clone, block_ptr, &mut bytes)
                                .or_else(|_| read_remote_exact(live_proc, block_ptr, &mut bytes))
                                .is_ok()
                            {
                                static_tls.push(StaticTlsEntry {
                                    module_base: mod_base,
                                    tls_index: tls_idx,
                                    bytes,
                                });
                            }
                        }
                    }
                }
            }
        }

        let virtual_tid = runtime_state
            .and_then(|st| {
                st.virtual_tid_map
                    .iter()
                    .find(|&&(real_t, _)| real_t == tid)
                    .map(|&(_, virt_t)| virt_t)
            })
            .unwrap_or(tid);

        let (at_nt_syscall_ret, at_nt_syscall_entry) =
            classify_ntdll_leaf_syscall_state(live_proc, clone, &ctx_bytes, modules);

        out.push(ThreadRecord {
            tid,
            virtual_tid,
            creation_order: order,
            teb_base: teb,
            stack_base,
            stack_limit,
            deallocation_stack,
            context_bytes: ctx_bytes,
            xstate_bytes,
            tls_slots,
            tls_expansion_slots,
            static_tls,
            at_nt_syscall_ret,
            at_nt_syscall_entry,
        });
    }

    Ok((out, excluded_stacks))
}

fn classify_ntdll_leaf_syscall_state(
    live_proc: HANDLE,
    clone: HANDLE,
    ctx_bytes: &[u8],
    modules: &[ModuleRecord],
) -> (bool, Option<String>) {
    let Ok(ctx) = ntcr_sys::AlignedContext::from_bytes(ctx_bytes) else {
        return (false, None);
    };
    let rip = ctx.0.Rip;
    let Some(nt_mod) = modules.iter().find(|m| m.basename_lower == "ntdll.dll") else {
        return (false, None);
    };
    if nt_mod.base == 0 || rip < nt_mod.base || rip >= nt_mod.base.saturating_add(nt_mod.size) {
        return (false, None);
    }
    if rip >= 2 {
        let mut b3 = [0u8; 3];
        if read_remote_exact(live_proc, rip - 2, &mut b3)
            .or_else(|_| read_remote_exact(clone, rip - 2, &mut b3))
            .is_ok()
            && b3[0] == 0x0F
            && b3[1] == 0x05
            && b3[2] == 0xC3
        {
            return (true, None);
        }
    }
    if nt_mod.named_exports.is_empty() {
        return (false, None);
    }
    let rva = (rip - nt_mod.base) as u32;
    let pos = nt_mod.named_exports.partition_point(|&(er, _)| er <= rva);
    if pos == 0 {
        return (false, None);
    }
    let exp_rva = nt_mod.named_exports[pos - 1].0;
    let off = rva.saturating_sub(exp_rva) as usize;
    if off > 0x20 {
        return (false, None);
    }
    let mut chosen: Option<&str> = None;
    let mut back = pos;
    while back > 0 && nt_mod.named_exports[back - 1].0 == exp_rva {
        let cand = nt_mod.named_exports[back - 1].1.as_str();
        if cand.starts_with("Nt") {
            chosen = Some(cand);
            break;
        }
        if cand.starts_with("Zw") && chosen.is_none() {
            chosen = Some(cand);
        }
        back -= 1;
    }
    let Some(sym_name) = chosen else {
        return (false, None);
    };
    let mut stub = [0u8; 0x24];
    let entry_va = nt_mod.base.saturating_add(exp_rva as u64);
    if read_remote_exact(live_proc, entry_va, &mut stub)
        .or_else(|_| read_remote_exact(clone, entry_va, &mut stub))
        .is_err()
    {
        return (false, None);
    }
    if stub[..off].windows(3).any(|w| w == [0x48, 0x83, 0xEC] || w == [0x48, 0x81, 0xEC]) {
        return (false, None);
    }
    if stub[off..].windows(3).any(|w| w == [0x0F, 0x05, 0xC3]) {
        return (false, Some(sym_name.to_string()));
    }
    (false, None)
}

fn canonical_or_abs_capture_path(p: &Path) -> PathBuf {
    if let Ok(c) = fs::canonicalize(p) {
        return c;
    }
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(p)
    }
}

fn load_parent_ancestry(
    leaf_parent: &Path,
) -> Result<Vec<(PathBuf, ntcr_format::VerifiedImage)>> {
    let mut chain: Vec<(PathBuf, ntcr_format::VerifiedImage)> = Vec::new();
    let mut cur = canonical_or_abs_capture_path(leaf_parent);
    let mut expected_id: Option<[u8; 32]> = None;
    let mut reached_root = false;

    for _ in 0..63 {
        let img = load_and_verify(&cur, false)?;
        if let Some(exp) = expected_id {
            if img.header.image_id != exp {
                bail!(
                    "incremental parent image_id mismatch at {}",
                    cur.display()
                );
            }
        }
        if chain.iter().any(|(_, prev)| prev.header.image_id == img.header.image_id) {
            bail!("incremental parent cycle detected at {}", cur.display());
        }
        let next_opt = img.metadata.incremental_parent.clone();
        chain.push((cur.clone(), img));
        if let Some(pref) = next_opt {
            expected_id = Some(pref.parent_image_id);
            cur = canonical_or_abs_capture_path(
                &cur.parent()
                    .unwrap_or_else(|| Path::new("."))
                    .join(&pref.parent_file_name),
            );
        } else {
            reached_root = true;
            break;
        }
    }
    if !reached_root {
        bail!("incremental ancestor chain exceeded maximum depth of 64 images");
    }
    chain.reverse();
    Ok(chain)
}

fn apply_protection_update_to_extents(
    extents: &mut HashMap<u64, (u64, u64, bool, Vec<SubPageProtection>)>,
    ubase: u64,
    ulen: u64,
    uprot: u32,
) {
    if ulen == 0 {
        return;
    }
    let uend = ubase.saturating_add(ulen);
    for (&ebase, (esz, _, is_exec, prots)) in extents.iter_mut() {
        let eend = ebase.saturating_add(*esz);
        if uend <= ebase || ubase >= eend {
            continue;
        }
        if (uprot & 0xF0) != 0 {
            *is_exec = true;
        }
        let rel_s = ubase.max(ebase) - ebase;
        let rel_e = uend.min(eend) - ebase;
        let mut next_prots = Vec::with_capacity(prots.len() + 2);
        for sp in prots.drain(..) {
            let sp_s = sp.offset;
            let sp_e = sp.offset.saturating_add(sp.size);
            if sp_e <= rel_s || sp_s >= rel_e {
                next_prots.push(sp);
                continue;
            }
            if sp_s < rel_s {
                next_prots.push(SubPageProtection {
                    offset: sp_s,
                    size: rel_s - sp_s,
                    protect: sp.protect,
                });
            }
            let mid_s = sp_s.max(rel_s);
            let mid_e = sp_e.min(rel_e);
            if mid_e > mid_s {
                next_prots.push(SubPageProtection {
                    offset: mid_s,
                    size: mid_e - mid_s,
                    protect: uprot,
                });
            }
            if sp_e > rel_e {
                next_prots.push(SubPageProtection {
                    offset: rel_e,
                    size: sp_e - rel_e,
                    protect: sp.protect,
                });
            }
        }
        *prots = next_prots;
    }
}

#[allow(clippy::too_many_arguments, clippy::type_complexity)]
fn capture_va_from_clone(
    clone: HANDLE,
    peb_addr: u64,
    _saved_process_heap: u64,
    _has_cuda_gpu: bool,
    threads: &[ThreadRecord],
    excluded_stack_bases: &[u64],
    modules: &[ModuleRecord],
    thread_stack_bases: &[u64],
    runtime_state: Option<&RuntimeStateSnapshot>,
    probe_ctx: Option<&LateAttachProbeContext>,
    shared_section_views: &[ntcr_format::SharedSectionViewRecord],
    parent_path: Option<&Path>,
    in_memory_parent: Option<&InMemoryMigrationParent>,
    out_path: &Path,
    frozen_write_watch: &HashMap<(u64, u64), Vec<u64>>,
) -> Result<(
    Vec<CowExtentInput>,
    Vec<PrivateAllocationInput>,
    Vec<BootstrapHeapChunk>,
    Vec<DirtyPageInput>,
    Vec<(u64, u64)>,
    Vec<(u64, u64, u32)>,
    Option<IncrementalParentRef>,
    bool,
    usize,
)> {
    let live_extent_gens: HashMap<u64, u64> = runtime_state
        .map(|st| st.extent_generations.iter().copied().collect())
        .unwrap_or_default();
    let mut parent_cow_hashes: HashMap<u64, [u8; 32]> = HashMap::new();
    let mut parent_cow_extents: HashMap<u64, (u64, u64, bool, Vec<SubPageProtection>)> =
        HashMap::new();
    let mut inc_ref = None;
    let mut ww_epoch_matches = false;

    if let Some(mem_p) = in_memory_parent {
        parent_cow_extents = mem_p.cow_extents.clone();
        parent_cow_hashes = mem_p.cow_page_hashes.clone();
        let cur_ep = runtime_state.map(|s| s.write_watch_epoch).unwrap_or(0);
        ww_epoch_matches = mem_p.write_watch_epoch != 0 && mem_p.write_watch_epoch == cur_ep;
    } else if let Some(pp) = parent_path {
        let ancestry = load_parent_ancestry(pp)?;
        let out_abs = canonical_or_abs_capture_path(out_path);
        for (anc_p, _) in &ancestry {
            if canonical_or_abs_capture_path(anc_p) == out_abs {
                bail!(
                    "output checkpoint path {} cannot overwrite ancestor image {}",
                    out_path.display(),
                    anc_p.display()
                );
            }
        }
        if let Some((last_path, last_img)) = ancestry.last() {
            let last_abs = canonical_or_abs_capture_path(last_path);
            let same_dir = last_abs.parent() == out_abs.parent();
            let parent_ref_str = if same_dir {
                last_abs
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("parent.ntcr")
                    .to_string()
            } else {
                last_abs.display().to_string()
            };
            inc_ref = Some(IncrementalParentRef {
                parent_image_id: last_img.header.image_id,
                parent_file_name: parent_ref_str,
            });
            let parent_ep = last_img.metadata.manifest.write_watch_epoch;
            let cur_ep = runtime_state.map(|s| s.write_watch_epoch).unwrap_or(0);
            ww_epoch_matches = parent_ep != 0 && parent_ep == cur_ep;
        }
        for (apath, aimg) in &ancestry {
            for &(ubase, usize_len) in &aimg.metadata.unmapped_extents {
                parent_cow_extents.remove(&ubase);
                let pages = align_up_4k(usize_len) / PAGE_SIZE;
                for pi in 0..pages {
                    parent_cow_hashes.remove(&(ubase + pi * PAGE_SIZE));
                }
            }
            for ext in &aimg.metadata.cow_extents {
                parent_cow_extents.insert(
                    ext.allocation_base,
                    (
                        ext.size,
                        ext.extent_gen,
                        ext.executable,
                        ext.sub_protections.clone(),
                    ),
                );
                let cur_gen = live_extent_gens
                    .get(&ext.allocation_base)
                    .copied()
                    .unwrap_or(0);
                if ww_epoch_matches
                    && ext.extent_gen != 0
                    && cur_gen == ext.extent_gen
                    && frozen_write_watch.contains_key(&(ext.allocation_base, ext.size))
                {
                    continue;
                }
                if let Ok(sec_bytes) = read_section_bytes(apath, &aimg.toc, ext.toc_section_id) {
                    for (pi, page) in sec_bytes.chunks(PAGE_SIZE as usize).enumerate() {
                        if page.len() == PAGE_SIZE as usize {
                            let pva = ext.allocation_base + (pi as u64) * PAGE_SIZE;
                            parent_cow_hashes.insert(pva, *blake3::hash(page).as_bytes());
                        }
                    }
                }
            }
            for &(ubase, ulen, uprot) in &aimg.metadata.protection_updates {
                apply_protection_update_to_extents(&mut parent_cow_extents, ubase, ulen, uprot);
            }
            if let Some(inc_sec) = aimg.metadata.incremental_payload_section_id {
                let any_non_ww_dirty = aimg.metadata.dirty_pages.iter().any(|dp| {
                    !ww_epoch_matches
                        || !parent_cow_extents.iter().any(|(&eb, &(esz, egen, _, _))| {
                            let cgen = live_extent_gens.get(&eb).copied().unwrap_or(0);
                            egen != 0
                                && cgen == egen
                                && dp.page_va >= eb
                                && dp.page_va < eb + esz
                                && frozen_write_watch.contains_key(&(eb, esz))
                        })
                });
                if any_non_ww_dirty {
                    if let Ok(inc_blob) = read_section_bytes(apath, &aimg.toc, inc_sec) {
                        for dp in &aimg.metadata.dirty_pages {
                            let s = dp.payload_offset as usize;
                            let e = s + PAGE_SIZE as usize;
                            if e <= inc_blob.len() {
                                parent_cow_hashes
                                    .insert(dp.page_va, *blake3::hash(&inc_blob[s..e]).as_bytes());
                            }
                        }
                    }
                }
            }
        }
    }

    let mut known_app_mapped_ranges: Vec<(u64, u64)> = Vec::new();
    if let Some(st) = runtime_state {
        for &(b, sz) in &st.heap_arena_extents {
            known_app_mapped_ranges.push((b, b.saturating_add(sz)));
        }
        for &(b, sz) in &st.valloc_arena_extents {
            known_app_mapped_ranges.push((b, b.saturating_add(sz)));
        }
        for &(fs, fe) in &st.frozen_heap_ranges {
            if fe > fs {
                known_app_mapped_ranges.push((fs, fe));
            }
        }
        for &(b, sz) in &st.bootstrap_chunks {
            let aligned_b = ntcr_format::align_down_64k(b);
            let aligned_end = ntcr_format::align_up_64k(b.saturating_add(sz).max(b + 1));
            known_app_mapped_ranges.push((aligned_b, aligned_end));
        }
    }
    if let Some(pctx) = probe_ctx {
        for &(fs, fe) in &pctx.report.frozen_heap_ranges {
            if fe > fs {
                known_app_mapped_ranges.push((fs, fe));
            }
        }
    }
    for &sb in thread_stack_bases {
        if sb != 0 {
            known_app_mapped_ranges.push((sb, sb.saturating_add(ALLOC_GRANULARITY)));
        }
    }
    for (&pbase, &(psz, _, _, _)) in &parent_cow_extents {
        known_app_mapped_ranges.push((pbase, pbase.saturating_add(psz)));
    }
    let mut active_shared_view_ranges: Vec<(u64, u64)> = Vec::new();
    for sv in shared_section_views {
        if sv.view_base != 0 && sv.view_size != 0 {
            active_shared_view_ranges
                .push((sv.view_base, sv.view_base.saturating_add(sv.view_size)));
        }
    }

    let mut grouped_private: BTreeMap<u64, Vec<MEMORY_BASIC_INFORMATION>> = BTreeMap::new();
    let mut image_writable: Vec<(u64, MEMORY_BASIC_INFORMATION)> = Vec::new();

    let runtime_mod_range = modules
        .iter()
        .find(|m| m.tier == ModuleTier::AgentRuntime)
        .map(|m| (m.base, m.base + m.size));

    let mut pe_writable_ranges: Vec<(u64, u64)> = Vec::new();
    for m in modules {
        if m.tier == ModuleTier::MainExe || m.tier == ModuleTier::RuntimeOrApp {
            pe_writable_ranges.extend(read_remote_pe_writable_sections(clone, m.base));
        }
    }

    let mut excluded_kernel_pages: Vec<(u64, u64)> = vec![(0x7FFE_0000, 0x8000_0000)];
    if peb_addr != 0 {
        let peb_64k = ntcr_format::align_down_64k(peb_addr);
        excluded_kernel_pages.push((peb_64k, peb_64k + ALLOC_GRANULARITY));
    }
    for t in threads {
        if t.teb_base != 0 {
            let teb_64k = ntcr_format::align_down_64k(t.teb_base);
            excluded_kernel_pages.push((teb_64k, teb_64k + ALLOC_GRANULARITY));
        }
    }

    let mut addr = 0usize;
    loop {
        let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
        let got = unsafe {
            VirtualQueryEx(
                clone,
                Some(addr as *const c_void),
                &mut mbi,
                size_of::<MEMORY_BASIC_INFORMATION>(),
            )
        };
        if got == 0 {
            break;
        }
        let base = mbi.BaseAddress as u64;
        let end = base.saturating_add(mbi.RegionSize as u64);
        if end <= addr as u64 {
            break;
        }
        addr = end as usize;

        if let Some(pctx) = probe_ctx {
            if pctx
                .excluded_va_ranges
                .iter()
                .any(|&(es, ee)| base < ee && end > es)
            {
                continue;
            }
        }
        if let Some(st) = runtime_state {
            if in_runtime_private(base) {
                continue;
            }
            if st
                .excluded_mirror_ranges
                .iter()
                .any(|&(ms, me)| base < me && end > ms)
            {
                continue;
            }
        } else if (mbi.State == MEM_COMMIT || mbi.State == MEM_RESERVE)
            && ((base < RUNTIME_PRIVATE_END && end > RUNTIME_PRIVATE_BASE)
                || (base < HEAP_ARENA_END && end > HEAP_ARENA_BASE))
        {
            bail!(
                "unlaunched target occupies WinCR reserved runtime VA range at 0x{:x}..0x{:x}",
                base,
                end
            );
        }
        if excluded_kernel_pages
            .iter()
            .any(|&(ks, ke)| base < ke && end > ks)
        {
            continue;
        }
        if let Some((rs, re)) = runtime_mod_range {
            if base >= rs && base < re {
                continue;
            }
        }
        if mbi.Type == MEM_MAPPED
            && active_shared_view_ranges
                .iter()
                .any(|&(ss, se)| base < se && end > ss)
        {
            continue;
        }

        let is_restored_cow_view = mbi.Type == MEM_MAPPED
            && mbi.State == MEM_COMMIT
            && (in_any_app_arena(base)
                || known_app_mapped_ranges
                    .iter()
                    .any(|&(ks, ke)| base >= ks && base < ke));

        if (mbi.Type == MEM_PRIVATE && (mbi.State == MEM_COMMIT || mbi.State == MEM_RESERVE))
            || is_restored_cow_view
        {
            grouped_private
                .entry(mbi.AllocationBase as u64)
                .or_default()
                .push(mbi);
        } else if mbi.Type == MEM_IMAGE && mbi.State == MEM_COMMIT {
            let cur_writable = (mbi.Protect.0 & (PAGE_READWRITE.0 | PAGE_WRITECOPY.0)) != 0;
            let cur_readonly = (mbi.Protect.0 & PAGE_READONLY.0) != 0;
            let cur_exec = (mbi.Protect.0
                & (PAGE_EXECUTE.0
                    | PAGE_EXECUTE_READ.0
                    | PAGE_EXECUTE_READWRITE.0
                    | PAGE_EXECUTE_WRITECOPY.0))
                != 0;
            let guarded = (mbi.Protect.0 & (PAGE_GUARD.0 | PAGE_NOACCESS.0)) != 0;
            let in_pe_writable = cur_readonly
                && pe_writable_ranges
                    .iter()
                    .any(|&(ws, we)| base < we && end > ws);
            if (cur_writable || in_pe_writable) && !cur_exec && !guarded {
                if let Some(owner) = modules
                    .iter()
                    .find(|m| base >= m.base && base < m.base + m.size)
                {
                    if owner.tier == ModuleTier::MainExe || owner.tier == ModuleTier::RuntimeOrApp {
                        image_writable.push((owner.base, mbi));
                    }
                }
            }
        }

        if addr == 0 {
            break;
        }
    }

    let mut cow_extents = Vec::new();
    let mut private_allocations = Vec::new();
    let mut bootstrap_chunks = Vec::new();
    if let Some(st) = runtime_state {
        for &(b, sz) in &st.bootstrap_chunks {
            bootstrap_chunks.push(BootstrapHeapChunk { addr: b, size: sz });
        }
    } else if let Some(pctx) = probe_ctx {
        for &(b, sz) in &pctx.report.bootstrap_chunks {
            bootstrap_chunks.push(BootstrapHeapChunk { addr: b, size: sz });
        }
    }
    let mut dirty_pages = Vec::new();
    let mut unmapped_extents = Vec::new();
    let mut protection_updates = Vec::new();
    let mut observed_cow_bases: HashSet<u64> = HashSet::new();
    let mut write_watch_used = false;
    let mut pages_scanned = 0usize;

    let writable_or_exec_flags = PAGE_READONLY.0
        | PAGE_READWRITE.0
        | PAGE_WRITECOPY.0
        | PAGE_EXECUTE.0
        | PAGE_EXECUTE_READ.0
        | PAGE_EXECUTE_READWRITE.0
        | PAGE_EXECUTE_WRITECOPY.0;

    let ntdll_base = modules
        .iter()
        .find(|m| m.basename_lower == "ntdll.dll")
        .map(|m| m.base)
        .unwrap_or(0x0000_7FFB_0000_0000);
    let system_trampoline_floor = ntdll_base.saturating_sub(0x8000_0000).min(0x0000_7FF8_0000_0000);

    for (alloc_base, regions) in grouped_private {
        if excluded_stack_bases.contains(&alloc_base) {
            continue;
        }
        let total_span: u64 = regions.iter().map(|r| r.RegionSize as u64).sum();
        let is_known_app_mapped = known_app_mapped_ranges
            .iter()
            .any(|&(ks, ke)| alloc_base >= ks && alloc_base < ke);
        if !is_known_app_mapped {
            if alloc_base >= system_trampoline_floor {
                continue;
            }
            if alloc_base >= 0x0000_7000_0000_0000 && total_span == 0x10000 {
                continue;
            }
        }
        if !in_any_app_arena(alloc_base) && !is_known_app_mapped {
            let ever_writable_or_exec = regions
                .iter()
                .any(|r| ((r.Protect.0 | r.AllocationProtect.0) & writable_or_exec_flags) != 0);
            if !ever_writable_or_exec {
                continue;
            }
        }
        let is_stack = thread_stack_bases.contains(&alloc_base);
        let all_committed_no_guard = regions.iter().all(|r| {
            r.State == MEM_COMMIT && (r.Protect.0 & (PAGE_GUARD.0 | PAGE_NOACCESS.0)) == 0
        });
        let eligible_cow = !is_stack
            && all_committed_no_guard
            && alloc_base % ALLOC_GRANULARITY == 0
            && (in_any_app_arena(alloc_base)
                || is_known_app_mapped
                || total_span >= ALLOC_GRANULARITY);

        if eligible_cow {
            let aligned_total = align_up_4k(total_span);
            let mut sub_prots = Vec::with_capacity(regions.len());
            let mut any_exec = false;
            for r in &regions {
                let off = r.BaseAddress as u64 - alloc_base;
                let exec = (r.Protect.0
                    & (PAGE_EXECUTE.0
                        | PAGE_EXECUTE_READ.0
                        | PAGE_EXECUTE_READWRITE.0
                        | PAGE_EXECUTE_WRITECOPY.0))
                    != 0;
                if exec {
                    any_exec = true;
                }
                sub_prots.push(SubPageProtection {
                    offset: off,
                    size: r.RegionSize as u64,
                    protect: r.Protect.0,
                });
            }

            let cur_extent_gen = live_extent_gens.get(&alloc_base).copied().unwrap_or(0);
            let ext_ww_valid = !in_memory_parent
                .map(|m| m.ww_invalidated_bases.contains(&alloc_base))
                .unwrap_or(false);
            if ww_epoch_matches && ext_ww_valid {
                if let Some((parent_sz, parent_gen, _, parent_prots)) =
                    parent_cow_extents.get(&alloc_base)
                {
                    if *parent_sz == aligned_total
                        && *parent_gen != 0
                        && cur_extent_gen == *parent_gen
                    {
                        if let Some(ww_dirty) =
                            frozen_write_watch.get(&(alloc_base, aligned_total))
                        {
                            observed_cow_bases.insert(alloc_base);
                            for sp in &sub_prots {
                                let same_prot = parent_prots.iter().any(|pp| {
                                    pp.offset == sp.offset
                                        && pp.size == sp.size
                                        && normalize_cow_prot(pp.protect)
                                            == normalize_cow_prot(sp.protect)
                                });
                                if !same_prot {
                                    protection_updates.push((
                                        alloc_base + sp.offset,
                                        sp.size,
                                        sp.protect,
                                    ));
                                }
                            }
                            write_watch_used = true;
                            for &raw_dva in ww_dirty {
                                let pva = raw_dva & !(PAGE_SIZE - 1);
                                if pva < alloc_base || pva >= alloc_base + aligned_total {
                                    continue;
                                }
                                let mut page_buf = vec![0u8; PAGE_SIZE as usize];
                                let mut read = 0usize;
                                let r_ok = unsafe {
                                    ReadProcessMemory(
                                        clone,
                                        pva as usize as *const c_void,
                                        page_buf.as_mut_ptr() as *mut c_void,
                                        PAGE_SIZE as usize,
                                        Some(&mut read),
                                    )
                                }
                                .is_ok();
                                if !r_ok || read != PAGE_SIZE as usize {
                                    bail!(
                                        "ReadProcessMemory failed on dirty write-watch page 0x{:x} (read={read})",
                                        pva
                                    );
                                }
                                pages_scanned += 1;
                                let rel = pva - alloc_base;
                                let prot = sub_prots
                                    .iter()
                                    .find(|sp| rel >= sp.offset && rel < sp.offset + sp.size)
                                    .map(|sp| sp.protect)
                                    .unwrap_or(PAGE_READWRITE.0);
                                dirty_pages.push(DirtyPageInput {
                                    page_va: pva,
                                    protect: prot,
                                    bytes: page_buf,
                                });
                            }
                            continue;
                        }
                    }
                }
            }

            let mut full_bytes = vec![0u8; aligned_total as usize];

            for r in &regions {
                let off = (r.BaseAddress as u64 - alloc_base) as usize;
                let len = r.RegionSize;
                let mut read = 0usize;
                let r_ok = unsafe {
                    ReadProcessMemory(
                        clone,
                        r.BaseAddress,
                        full_bytes[off..off + len].as_mut_ptr() as *mut c_void,
                        len,
                        Some(&mut read),
                    )
                }
                .is_ok();
                if !r_ok || read != len {
                    bail!(
                        "ReadProcessMemory failed on arena extent 0x{:x} region 0x{:x} (read={read}, expected={len})",
                        alloc_base,
                        r.BaseAddress as u64
                    );
                }
            }
            pages_scanned += full_bytes.len() / (PAGE_SIZE as usize);

            observed_cow_bases.insert(alloc_base);

            if let Some((parent_sz, _, _, parent_prots)) = parent_cow_extents.get(&alloc_base) {
                if *parent_sz == full_bytes.len() as u64 {
                    for sp in &sub_prots {
                        let same_prot = parent_prots.iter().any(|pp| {
                            pp.offset == sp.offset
                                && pp.size == sp.size
                                && normalize_cow_prot(pp.protect) == normalize_cow_prot(sp.protect)
                        });
                        if !same_prot {
                            protection_updates.push((
                                alloc_base + sp.offset,
                                sp.size,
                                sp.protect,
                            ));
                        }
                    }

                    for (pi, page) in full_bytes.chunks_exact(PAGE_SIZE as usize).enumerate() {
                        let pva = alloc_base + (pi as u64) * PAGE_SIZE;
                        let h = *blake3::hash(page).as_bytes();
                        if parent_cow_hashes.get(&pva) != Some(&h) {
                            let prot = sub_prots
                                .iter()
                                .find(|sp| {
                                    let rel = (pi as u64) * PAGE_SIZE;
                                    rel >= sp.offset && rel < sp.offset + sp.size
                                })
                                .map(|sp| sp.protect)
                                .unwrap_or(PAGE_READWRITE.0);
                            dirty_pages.push(DirtyPageInput {
                                page_va: pva,
                                protect: prot,
                                bytes: page.to_vec(),
                            });
                        }
                    }
                    continue;
                } else {
                    unmapped_extents.push((alloc_base, *parent_sz));
                }
            }

            cow_extents.push(CowExtentInput {
                allocation_base: alloc_base,
                extent_gen: cur_extent_gen,
                executable: any_exec,
                sub_protections: sub_prots,
                bytes: full_bytes,
            });
        } else {
            let mut guard_spans = Vec::new();
            let mut committed_spans = Vec::new();
            for r in &regions {
                let rbase = r.BaseAddress as u64;
                let rsize = r.RegionSize;
                if r.State != MEM_COMMIT {
                    continue;
                }
                if (r.Protect.0 & PAGE_GUARD.0) != 0 {
                    guard_spans.push(GuardSpanMeta {
                        base: rbase,
                        size: rsize as u64,
                        protect: r.Protect.0,
                    });
                    continue;
                }
                if (r.Protect.0 & PAGE_NOACCESS.0) != 0 {
                    if !is_stack && rsize <= 16 * 1024 * 1024 {
                        guard_spans.push(GuardSpanMeta {
                            base: rbase,
                            size: rsize as u64,
                            protect: PAGE_NOACCESS.0,
                        });
                    }
                    continue;
                }
                let mut buf = vec![0u8; rsize];
                let mut read = 0usize;
                if unsafe {
                    ReadProcessMemory(
                        clone,
                        r.BaseAddress,
                        buf.as_mut_ptr() as *mut c_void,
                        rsize,
                        Some(&mut read),
                    )
                }
                .is_ok()
                    && read > 0
                {
                    buf.truncate(read);
                    committed_spans.push(PrivateSpanInput {
                        base: rbase,
                        protect: r.Protect.0,
                        allocation_protect: r.AllocationProtect.0,
                        bytes: buf,
                    });
                }
            }
            if !committed_spans.is_empty()
                || !guard_spans.is_empty()
                || (is_known_app_mapped && total_span > 0)
            {
                private_allocations.push(PrivateAllocationInput {
                    allocation_base: alloc_base,
                    reserve_size: total_span,
                    is_image_data: false,
                    module_base: None,
                    guard_spans,
                    committed_spans,
                });
            }
        }
    }

    if inc_ref.is_some() || in_memory_parent.is_some() {
        for (&p_base, &(p_sz, _, _, _)) in &parent_cow_extents {
            if !observed_cow_bases.contains(&p_base) {
                unmapped_extents.push((p_base, p_sz));
            }
        }
    }

    let mut image_by_mod: BTreeMap<u64, Vec<PrivateSpanInput>> = BTreeMap::new();
    for (mod_base, mbi) in image_writable {
        let rsize = mbi.RegionSize;
        let mut buf = vec![0u8; rsize];
        let mut read = 0usize;
        if unsafe {
            ReadProcessMemory(
                clone,
                mbi.BaseAddress,
                buf.as_mut_ptr() as *mut c_void,
                rsize,
                Some(&mut read),
            )
        }
        .is_ok()
            && read > 0
        {
            buf.truncate(read);
            image_by_mod.entry(mod_base).or_default().push(PrivateSpanInput {
                base: mbi.BaseAddress as u64,
                protect: mbi.Protect.0,
                allocation_protect: mbi.AllocationProtect.0,
                bytes: buf,
            });
        }
    }

    for (mod_base, spans) in image_by_mod {
        let mod_size = modules
            .iter()
            .find(|m| m.base == mod_base)
            .map(|m| m.size)
            .unwrap_or(0);
        private_allocations.push(PrivateAllocationInput {
            allocation_base: mod_base,
            reserve_size: mod_size,
            is_image_data: true,
            module_base: Some(mod_base),
            guard_spans: Vec::new(),
            committed_spans: spans,
        });
    }

    Ok((
        cow_extents,
        private_allocations,
        bootstrap_chunks,
        dirty_pages,
        unmapped_extents,
        protection_updates,
        inc_ref,
        write_watch_used,
        pages_scanned,
    ))
}

#[inline]
fn normalize_cow_prot(prot: u32) -> u32 {
    if prot == PAGE_READWRITE.0 {
        PAGE_WRITECOPY.0
    } else if prot == PAGE_EXECUTE_READWRITE.0 {
        PAGE_EXECUTE_WRITECOPY.0
    } else {
        prot
    }
}

fn read_remote_pe_writable_sections(h_proc: HANDLE, mod_base: u64) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    if mod_base == 0 {
        return out;
    }
    let mut dos = [0u8; 64];
    if read_remote_exact(h_proc, mod_base, &mut dos).is_err() {
        return out;
    }
    if u16::from_le_bytes([dos[0], dos[1]]) != 0x5A4D {
        return out;
    }
    let lfanew = u32::from_le_bytes([dos[0x3C], dos[0x3D], dos[0x3E], dos[0x3F]]) as u64;
    if lfanew == 0 || lfanew > 0x10_0000 {
        return out;
    }
    let nt_addr = mod_base + lfanew;
    let mut nt_hdr = [0u8; 24];
    if read_remote_exact(h_proc, nt_addr, &mut nt_hdr).is_err() {
        return out;
    }
    if u32::from_le_bytes([nt_hdr[0], nt_hdr[1], nt_hdr[2], nt_hdr[3]]) != 0x0000_4550 {
        return out;
    }
    let num_sec = u16::from_le_bytes([nt_hdr[6], nt_hdr[7]]) as usize;
    let opt_sz = u16::from_le_bytes([nt_hdr[20], nt_hdr[21]]) as u64;
    if num_sec == 0 || num_sec > 96 {
        return out;
    }
    let sec_table_addr = nt_addr + 24 + opt_sz;
    let mut sec_bytes = vec![0u8; num_sec * 40];
    if read_remote_exact(h_proc, sec_table_addr, &mut sec_bytes).is_err() {
        return out;
    }
    for i in 0..num_sec {
        let s = &sec_bytes[i * 40..(i + 1) * 40];
        let vsz = u32::from_le_bytes([s[8], s[9], s[10], s[11]]) as u64;
        let vrva = u32::from_le_bytes([s[12], s[13], s[14], s[15]]) as u64;
        let rsz = u32::from_le_bytes([s[16], s[17], s[18], s[19]]) as u64;
        let chars = u32::from_le_bytes([s[36], s[37], s[38], s[39]]);
        if (chars & 0x8000_0000) != 0 && (chars & 0x2000_0000) == 0 {
            let span = align_up_4k(vsz.max(rsz));
            if vrva > 0 && span > 0 {
                out.push((mod_base + vrva, mod_base + vrva + span));
            }
        }
    }
    out
}

fn authoritative_parent_pid(pid: u32) -> Option<u32> {
    let h = unsafe { OpenProcess(PROCESS_QUERY_INFORMATION, false, pid) }.ok()?;
    let _auto = AutoHandle(h);
    let mut pbi = ProcessBasicInformation::default();
    let mut ret = 0u32;
    let st = unsafe {
        ntcr_sys::NtQueryInformationProcess(
            h.0,
            0,
            &mut pbi as *mut _ as *mut c_void,
            size_of::<ProcessBasicInformation>() as u32,
            &mut ret,
        )
    };
    if st == 0 {
        Some(pbi.InheritedFromUniqueProcessId as u32)
    } else {
        None
    }
}

pub fn collect_process_tree(root_pid: u32) -> Result<Vec<(u32, u32)>> {
    let snap = AutoHandle(unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }?);
    let mut pe: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    pe.dwSize = size_of::<PROCESSENTRY32W>() as u32;

    let mut children_map: HashMap<u32, Vec<u32>> = HashMap::new();
    if unsafe { Process32FirstW(snap.0, &mut pe) }.is_ok() {
        loop {
            let pid = pe.th32ProcessID;
            if pid != 0 {
                let ppid = authoritative_parent_pid(pid).unwrap_or(pe.th32ParentProcessID);
                children_map.entry(ppid).or_default().push(pid);
            }
            if unsafe { Process32NextW(snap.0, &mut pe) }.is_err() {
                break;
            }
        }
    }

    let mut ordered = vec![(root_pid, 0u32)];
    let mut idx = 0usize;
    while idx < ordered.len() {
        let cur = ordered[idx].0;
        if let Some(kids) = children_map.get(&cur) {
            for &k in kids {
                if !ordered.iter().any(|&(p, _)| p == k) {
                    ordered.push((k, cur));
                }
            }
        }
        idx += 1;
    }
    Ok(ordered)
}

pub fn checkpoint_tree(root_pid: u32, out_dir: &Path) -> Result<Vec<CheckpointReceipt>> {
    fs::create_dir_all(out_dir)?;
    let topology = collect_process_tree(root_pid)?;
    let tree_pid_vec: Vec<u32> = topology.iter().map(|&(p, _)| p).collect();
    let _tree_lock = PidCheckpointGuard::acquire(&tree_pid_vec)?;
    let tree_pids: HashSet<u32> = tree_pid_vec.into_iter().collect();

    let mut ctl_guards: Vec<ControlResumeGuard> = Vec::with_capacity(topology.len());
    let mut runtime_states: HashMap<u32, RuntimeStateSnapshot> = HashMap::new();
    for &(pid, _) in &topology {
        match query_control_pipe_checked(
            pid,
            &ControlRequest::PrepareCheckpoint {
                quiesce_workers: true,
                parent_gpu_hints: Vec::new(),
                parent_gpu_hints_file: None,
            },
        ) {
            Ok(Some(ControlResponse::Prepared(st))) | Ok(Some(ControlResponse::State(st))) => {
                runtime_states.insert(pid, st);
                ctl_guards.push(ControlResumeGuard { pid, armed: true });
            }
            Ok(_) => {}
            Err(e) => {
                let _ = query_control_pipe(pid, &ControlRequest::ResumeExecution);
                return Err(e);
            }
        }
    }

    let mut late_probes: HashMap<u32, LateAttachSession> = HashMap::new();
    for &(pid, _) in &topology {
        if !runtime_states.contains_key(&pid) {
            let lp = LateAttachSession::attach_and_quiesce(pid)?;
            late_probes.insert(pid, lp);
        }
    }

    let mut proc_handles: Vec<AutoHandle> = Vec::with_capacity(topology.len());
    let mut suspend_guards: Vec<ProcessSuspendGuard> = Vec::with_capacity(topology.len());
    for &(pid, _) in &topology {
        if late_probes.contains_key(&pid) {
            continue;
        }
        let hp = unsafe { OpenProcess(PROCESS_SUSPEND_RESUME, false, pid) }
            .with_context(|| format!("OpenProcess(SUSPEND, {pid}) failed in checkpoint_tree"))?;
        let rc = unsafe { NtSuspendProcess(hp.0) };
        if rc != 0 {
            unsafe {
                let _ = windows::Win32::Foundation::CloseHandle(hp);
            }
            bail!(
                "NtSuspendProcess({pid}) failed in checkpoint_tree: 0x{:08x}",
                rc as u32
            );
        }
        suspend_guards.push(ProcessSuspendGuard::new(hp, true));
        proc_handles.push(AutoHandle(hp));
    }

    let mut shared_dedup = KernelObjectDeduplicator::new();
    let mut receipts = Vec::new();
    let mut nodes = Vec::new();
    let mut pending_epochs: Vec<(u32, u64)> = Vec::new();

    for &(pid, ppid) in &topology {
        let file_name = format!("node_{pid}.ntcr");
        let node_path = out_path_join(out_dir, &file_name);
        let t_now = Instant::now();
        let mut dummy_ctl = ControlResumeGuard { pid, armed: false };
        let rec = checkpoint_process_inner_with_probe(
            pid,
            &node_path,
            None,
            runtime_states.get(&pid),
            late_probes.get_mut(&pid),
            true,
            Some(&tree_pids),
            &mut shared_dedup,
            &mut dummy_ctl,
            t_now,
            t_now,
        )?;
        let img = load_and_verify(&node_path, false)?;
        if runtime_states.contains_key(&pid) && img.metadata.manifest.write_watch_epoch != 0 {
            pending_epochs.push((pid, img.metadata.manifest.write_watch_epoch));
        }
        nodes.push(TreeNodeEntry {
            pid,
            parent_pid: ppid,
            image_file: file_name,
            exe_path: img.metadata.manifest.exe_path.clone(),
        });
        receipts.push(rec);
    }

    drop(suspend_guards);
    for (_, mut lp) in late_probes {
        lp.finish_and_unload();
    }
    for mut cg in ctl_guards {
        cg.disarm_now();
    }
    for (pid, ep) in pending_epochs {
        let _ = query_control_pipe_checked(pid, &ControlRequest::SetWriteWatchEpoch { epoch: ep });
    }

    let manifest = ProcessTreeManifest { root_pid, nodes };
    let manifest_json = serde_json::to_vec_pretty(&manifest)?;
    fs::write(out_dir.join("tree.json"), manifest_json)?;
    Ok(receipts)
}

fn out_path_join(dir: &Path, name: &str) -> PathBuf {
    dir.join(name)
}

pub fn predump_process(
    pid: u32,
    out_dir: &Path,
    rounds: usize,
    interval_ms: u64,
) -> Result<PredumpChainReceipt> {
    let total_rounds = rounds.max(1);
    fs::create_dir_all(out_dir)?;
    let mut round_receipts = Vec::with_capacity(total_rounds);
    let mut prev_path: Option<PathBuf> = None;

    for r in 0..total_rounds {
        if r > 0 && interval_ms > 0 {
            std::thread::sleep(std::time::Duration::from_millis(interval_ms));
        }
        let fname = format!("predump_{r:03}.ntcr");
        let cur_path = out_dir.join(&fname);
        let rec = checkpoint_process(pid, &cur_path, prev_path.as_deref())?;
        round_receipts.push(PredumpRoundReceipt {
            round: r,
            is_base: r == 0,
            checkpoint: rec,
        });
        prev_path = Some(cur_path);
    }

    let leaf_str = prev_path
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_default();

    Ok(PredumpChainReceipt {
        pid,
        out_dir: out_dir.display().to_string(),
        rounds_completed: round_receipts.len(),
        leaf_image_path: leaf_str,
        rounds: round_receipts,
    })
}

pub(crate) struct InMemoryMigrationParent {
    pub write_watch_epoch: u64,
    pub cow_extents: HashMap<u64, (u64, u64, bool, Vec<SubPageProtection>)>,
    pub cow_page_hashes: HashMap<u64, [u8; 32]>,
    pub ww_invalidated_bases: HashSet<u64>,
}

pub(crate) struct MigrationSourcePreflight {
    pub os_version: String,
    pub os_build: u32,
    pub exe_path: String,
    pub exe_size: u64,
    pub exe_blake3: [u8; 32],
    pub working_dir: String,
    pub modules: Vec<ModuleRecord>,
    pub app_module_hashes: Vec<(String, [u8; 32])>,
    pub has_cuda: bool,
}

pub(crate) struct MigrationRound0Capture {
    pub cow_extents: Vec<CowExtentInput>,
    pub baseline: InMemoryMigrationParent,
    pub sealed_gpu_state: Option<ntcr_format::GpuCheckpointState>,
    pub sealed_gpu_payload: Vec<u8>,
    pub parent_gpu_hints: Vec<ParentGpuExtentHint>,
}

pub(crate) struct MigrationPrecopyDelta {
    pub dirty_pages: Vec<DirtyPageInput>,
    pub unmapped_extents: Vec<(u64, u64)>,
}

pub(crate) struct MigrationCutoverCapture {
    pub metadata: ntcr_format::ImageMetadata,
    pub new_cow_extents: Vec<CowExtentInput>,
    pub final_dirty_pages: Vec<DirtyPageInput>,
    pub non_image_private_allocs: Vec<PrivateAllocationInput>,
    pub image_data_payload: Vec<u8>,
    pub gpu_mutable_payload: Vec<u8>,
}

pub(crate) struct FrozenMigrationSourceGuard {
    pid: u32,
    h_proc: AutoHandle,
    _pid_lock: PidCheckpointGuard,
    suspended: bool,
    ctl_armed: bool,
    retired: bool,
    commit_fenced: bool,
}

impl FrozenMigrationSourceGuard {
    pub(crate) fn fence_before_commit(&mut self) {
        self.commit_fenced = true;
    }

    pub(crate) fn abort_and_resume(&mut self) {
        if self.retired || self.commit_fenced {
            return;
        }
        if self.suspended {
            unsafe {
                let _ = NtResumeProcess(self.h_proc.0 .0);
            }
            self.suspended = false;
        }
        if self.ctl_armed {
            self.ctl_armed = false;
            let _ = query_control_pipe(self.pid, &ControlRequest::ResumeExecution);
        }
    }

    pub(crate) fn commit_and_retire(&mut self) -> Result<()> {
        if self.retired {
            return Ok(());
        }
        self.ctl_armed = false;
        self.suspended = false;
        self.retired = true;
        unsafe {
            windows::Win32::System::Threading::TerminateProcess(self.h_proc.0, 0)
                .with_context(|| format!("TerminateProcess({}) on migrated source failed", self.pid))?;
            let _ = WaitForSingleObject(self.h_proc.0, 5000);
        }
        Ok(())
    }
}

impl Drop for FrozenMigrationSourceGuard {
    fn drop(&mut self) {
        if !self.retired && !self.commit_fenced {
            self.abort_and_resume();
        }
    }
}

unsafe fn read_named_shm_meta_and_payload(
    shm_name: &str,
    meta_len: usize,
    payload_len: usize,
) -> Result<(ntcr_format::GpuCheckpointState, Vec<u8>)> {
    use windows::Win32::System::Memory::{OpenFileMappingW, FILE_MAP_READ};
    let total = meta_len
        .checked_add(payload_len)
        .ok_or_else(|| anyhow::anyhow!("GPU SHM total len overflow"))?
        .max(4096);
    let wide = encode_wide_z(shm_name);
    let h_map = OpenFileMappingW(FILE_MAP_READ.0, false, PCWSTR(wide.as_ptr()))
        .with_context(|| format!("OpenFileMappingW({shm_name}) failed"))?;
    let auto_map = AutoHandle(h_map);
    let mv = MapViewOfFile(auto_map.0, FILE_MAP_READ, 0, 0, total);
    if mv.Value.is_null() {
        bail!("MapViewOfFile({shm_name}) returned null");
    }
    let base = mv.Value as *const u8;
    let meta_vec = std::slice::from_raw_parts(base, meta_len).to_vec();
    let payload_vec = if payload_len > 0 {
        std::slice::from_raw_parts(base.add(meta_len), payload_len).to_vec()
    } else {
        Vec::new()
    };
    let _ = UnmapViewOfFile(mv);
    let state: ntcr_format::GpuCheckpointState =
        bincode::deserialize(&meta_vec).context("deserializing GPU SHM metadata")?;
    Ok((state, payload_vec))
}

pub(crate) fn preflight_inspect_migration_source(pid: u32) -> Result<MigrationSourcePreflight> {
    let _pid_lock = PidCheckpointGuard::acquire(&[pid])?;
    let access = PROCESS_VM_READ | PROCESS_QUERY_INFORMATION;
    let h_proc = AutoHandle(
        unsafe { OpenProcess(access, false, pid) }
            .with_context(|| format!("OpenProcess({pid}) failed in migration preflight"))?,
    );
    match query_control_pipe_checked(pid, &ControlRequest::QueryRuntimeState)? {
        Some(ControlResponse::State(_)) => {}
        None => bail!(
            "live migration requires a WinCR-instrumented target process (pid {pid} has no runtime control channel)"
        ),
        Some(other) => bail!("unexpected QueryRuntimeState response on pid {pid}: {other:?}"),
    }
    let exe_path = get_process_exe_path(h_proc.0)?;
    let exe_bytes = fs::read(&exe_path).with_context(|| format!("reading exe {exe_path}"))?;
    let exe_size = exe_bytes.len() as u64;
    let exe_blake3 = *blake3::hash(&exe_bytes).as_bytes();
    let (_, working_dir, _) = read_remote_process_params(h_proc.0).unwrap_or_default();
    let raw_modules = walk_remote_peb_modules(h_proc.0)?;
    let mut modules = Vec::with_capacity(raw_modules.len());
    let mut app_module_hashes = Vec::new();
    let mut has_cuda = false;
    for (idx, rm) in raw_modules.iter().enumerate() {
        let basename_lower = rm
            .full_path
            .rsplit(['\\', '/'])
            .next()
            .unwrap_or(&rm.full_path)
            .to_ascii_lowercase();
        if basename_lower == "ntcr_probe.dll" {
            continue;
        }
        if basename_lower == "nvcuda.dll" {
            has_cuda = true;
        }
        let tier = classify_module_tier(&rm.full_path, &basename_lower, idx == 0);
        let file_size = fs::metadata(&rm.full_path).map(|m| m.len()).unwrap_or(0);
        if tier == ModuleTier::RuntimeOrApp {
            if let Ok(mb) = fs::read(&rm.full_path) {
                app_module_hashes.push((basename_lower.clone(), *blake3::hash(&mb).as_bytes()));
            }
        }
        modules.push(ModuleRecord {
            full_path: rm.full_path.clone(),
            basename_lower,
            base: rm.base,
            size: rm.size,
            pe_timestamp: 0,
            file_size,
            tier,
            security_cookie_va: None,
            security_cookie_value: None,
            tls_index_va: None,
            tls_template_len: 0,
            text_blake3: [0u8; 32],
            named_exports: Vec::new(),
        });
    }
    let (os_version, os_build) = query_os_version();
    Ok(MigrationSourcePreflight {
        os_version,
        os_build,
        exe_path,
        exe_size,
        exe_blake3,
        working_dir,
        modules,
        app_module_hashes,
        has_cuda,
    })
}

pub(crate) fn capture_migration_round0_in_memory(pid: u32) -> Result<MigrationRound0Capture> {
    let _pid_lock = PidCheckpointGuard::acquire(&[pid])?;
    let access = PROCESS_VM_READ
        | PROCESS_VM_OPERATION
        | PROCESS_QUERY_INFORMATION
        | PROCESS_CREATE_PROCESS
        | PROCESS_DUP_HANDLE
        | PROCESS_SUSPEND_RESUME;
    let h_proc = AutoHandle(
        unsafe { OpenProcess(access, false, pid) }
            .with_context(|| format!("OpenProcess({pid}) failed in migration Round 0"))?,
    );

    let (sealed_gpu_state, sealed_gpu_payload, parent_gpu_hints) =
        match query_control_pipe_checked(pid, &ControlRequest::ExportSealedGpuShm)? {
            Some(ControlResponse::SealedGpuExported {
                has_cuda: true,
                shm_name: Some(shm),
                meta_len,
                payload_len,
                ..
            }) => {
                let copy_res =
                    unsafe { read_named_shm_meta_and_payload(&shm, meta_len, payload_len) };
                let _ = query_control_pipe(pid, &ControlRequest::ReleaseSealedGpuShm);
                let (gs, payload) = copy_res?;
                let hints: Vec<ParentGpuExtentHint> = gs
                    .extents
                    .iter()
                    .map(|e| ParentGpuExtentHint {
                        extent_id: e.extent_id,
                        dptr: e.dptr,
                        size: e.size,
                        immutable_sealed: e.immutable_sealed,
                        lineage_id: e.lineage_id,
                        chunk_digests: e.chunks.iter().map(|c| c.blake3).collect(),
                    })
                    .collect();
                (Some(gs), payload, hints)
            }
            Some(ControlResponse::SealedGpuExported { .. }) => {
                let _ = query_control_pipe(pid, &ControlRequest::ReleaseSealedGpuShm);
                (None, Vec::new(), Vec::new())
            }
            None => bail!(
                "live migration requires a WinCR-instrumented target process (pid {pid} has no runtime control channel)"
            ),
            Some(other) => bail!("unexpected Round-0 GPU export response: {other:?}"),
        };

    let runtime_state = match query_control_pipe_checked(pid, &ControlRequest::QueryRuntimeState)? {
        Some(ControlResponse::State(st)) => st,
        other => bail!("unexpected QueryRuntimeState response on pid {pid}: {other:?}"),
    };

    unsafe {
        let rc = NtSuspendProcess(h_proc.0 .0);
        if rc != 0 {
            bail!("NtSuspendProcess({pid}) failed in Round 0: 0x{:08x}", rc as u32);
        }
    }
    let mut suspend_guard = Some(ProcessSuspendGuard::new(h_proc.0, true));

    let peb_addr = query_peb_address(h_proc.0).unwrap_or(0);
    let saved_process_heap = if peb_addr != 0 {
        read_remote_u64(h_proc.0, peb_addr + 0x30).unwrap_or(0)
    } else {
        0
    };
    let raw_modules = walk_remote_peb_modules(h_proc.0)?;
    let mut snap = HPSS::default();
    let pss_flags = PSS_CAPTURE_FLAGS(
        PSS_CAPTURE_VA_CLONE.0
            | PSS_CAPTURE_VA_SPACE.0
            | PSS_CAPTURE_THREADS.0
            | PSS_CAPTURE_THREAD_CONTEXT.0,
    );
    let pss_rc = unsafe { PssCaptureSnapshot(h_proc.0, pss_flags, CONTEXT_ALL_AMD64, &mut snap) };
    if pss_rc != 0 {
        bail!("PssCaptureSnapshot failed in Round 0 with win32 code {pss_rc}");
    }

    let res = (|| -> Result<MigrationRound0Capture> {
        let mut clone_info = PssVaCloneInfo {
            va_clone_handle: HANDLE::default(),
        };
        let qrc = unsafe {
            PssQuerySnapshot(
                snap,
                PSS_QUERY_INFORMATION_CLASS(1),
                &mut clone_info as *mut _ as *mut c_void,
                size_of::<PssVaCloneInfo>() as u32,
            )
        };
        if qrc != 0 || clone_info.va_clone_handle.is_invalid() {
            bail!("PssQuerySnapshot(VA_CLONE) failed in Round 0: {qrc}");
        }
        let clone_handle = clone_info.va_clone_handle;

        let mut modules: Vec<ModuleRecord> = Vec::with_capacity(raw_modules.len());
        for (idx, rm) in raw_modules.iter().enumerate() {
            let basename_lower = rm
                .full_path
                .rsplit(['\\', '/'])
                .next()
                .unwrap_or(&rm.full_path)
                .to_ascii_lowercase();
            if basename_lower == "ntcr_probe.dll" {
                continue;
            }
            let tier = classify_module_tier(&rm.full_path, &basename_lower, idx == 0);
            let pe = inspect_remote_pe(h_proc.0, rm.base)
                .or_else(|_| inspect_remote_pe(clone_handle, rm.base))
                .ok();
            let security_cookie_va = pe.as_ref().and_then(|p| p.security_cookie_va);
            let security_cookie_value = security_cookie_va.and_then(|va| {
                read_remote_u64(h_proc.0, va)
                    .or_else(|_| read_remote_u64(clone_handle, va))
                    .ok()
            });
            let file_size = fs::metadata(&rm.full_path).map(|m| m.len()).unwrap_or(0);
            let reloc_meta =
                ntcr_sys::inspect_remote_pe_reloc_metadata(h_proc.0, rm.base, rm.size).or_else(
                    || ntcr_sys::inspect_remote_pe_reloc_metadata(clone_handle, rm.base, rm.size),
                );
            let text_blake3 = reloc_meta
                .as_ref()
                .map(|m| m.text_blake3)
                .unwrap_or([0u8; 32]);
            let named_exports = if tier == ModuleTier::Substrate {
                reloc_meta.map(|m| m.named_exports).unwrap_or_default()
            } else {
                Vec::new()
            };
            modules.push(ModuleRecord {
                full_path: rm.full_path.clone(),
                basename_lower,
                base: rm.base,
                size: rm.size,
                pe_timestamp: pe.as_ref().map(|p| p.timestamp).unwrap_or(0),
                file_size,
                tier,
                security_cookie_va,
                security_cookie_value,
                tls_index_va: pe.as_ref().and_then(|p| p.tls_index_va),
                tls_template_len: pe.as_ref().map(|p| p.tls_template_len).unwrap_or(0),
                text_blake3,
                named_exports,
            });
        }

        let (threads, excluded_stack_bases) = walk_pss_threads(
            snap,
            h_proc.0,
            clone_handle,
            runtime_state.control_tid,
            Some(&runtime_state),
            &modules,
        )?;

        let mut candidate_ww_epoch = 0u64;
        let ep = csprng_u64_nonzero()?;
        let mut any_ww = false;
        for &(ebase, esize) in runtime_state
            .heap_arena_extents
            .iter()
            .chain(runtime_state.valloc_arena_extents.iter())
        {
            let aligned_sz = align_up_4k(esize);
            if ebase != 0
                && aligned_sz > 0
                && query_remote_write_watch(h_proc.0, ebase, aligned_sz, true).is_some()
            {
                any_ww = true;
            }
        }
        if any_ww {
            candidate_ww_epoch = ep;
        }

        drop(suspend_guard.take());
        if candidate_ww_epoch != 0 {
            let _ = query_control_pipe_checked(
                pid,
                &ControlRequest::SetWriteWatchEpoch {
                    epoch: candidate_ww_epoch,
                },
            );
        }

        let thread_stack_bases: Vec<u64> = threads
            .iter()
            .filter_map(|t| {
                if t.deallocation_stack != 0 {
                    Some(t.deallocation_stack)
                } else {
                    None
                }
            })
            .collect();
        let mut dedup = KernelObjectDeduplicator::new();
        let shared_views = capture_process_handles_with_probe(
            clone_handle,
            pid,
            Some(&runtime_state),
            &[],
            None,
            &mut dedup,
        )
        .map(|ho| ho.shared_section_views)
        .unwrap_or_default();

        let (cow_extents, _, _, _, _, _, _, _, _) = capture_va_from_clone(
            clone_handle,
            peb_addr,
            saved_process_heap,
            sealed_gpu_state.is_some(),
            &threads,
            &excluded_stack_bases,
            &modules,
            &thread_stack_bases,
            Some(&runtime_state),
            None,
            &shared_views,
            None,
            None,
            Path::new("__in_memory_round0__"),
            &HashMap::new(),
        )?;

        let mut base_extents = HashMap::new();
        let mut base_hashes = HashMap::new();
        for ext in &cow_extents {
            let sz = align_up_4k(ext.bytes.len() as u64);
            base_extents.insert(
                ext.allocation_base,
                (
                    sz,
                    ext.extent_gen,
                    ext.executable,
                    ext.sub_protections.clone(),
                ),
            );
            for (pi, page) in ext.bytes.chunks(PAGE_SIZE as usize).enumerate() {
                if page.len() == PAGE_SIZE as usize {
                    let pva = ext.allocation_base + (pi as u64) * PAGE_SIZE;
                    base_hashes.insert(pva, *blake3::hash(page).as_bytes());
                }
            }
        }

        Ok(MigrationRound0Capture {
            cow_extents,
            baseline: InMemoryMigrationParent {
                write_watch_epoch: candidate_ww_epoch,
                cow_extents: base_extents,
                cow_page_hashes: base_hashes,
                ww_invalidated_bases: HashSet::new(),
            },
            sealed_gpu_state,
            sealed_gpu_payload,
            parent_gpu_hints,
        })
    })();

    unsafe {
        let _ = PssFreeSnapshot(GetCurrentProcess(), snap);
    }
    res
}

pub(crate) fn capture_migration_precopy_delta_in_memory(
    pid: u32,
    baseline: &mut InMemoryMigrationParent,
) -> Result<MigrationPrecopyDelta> {
    let _pid_lock = PidCheckpointGuard::acquire(&[pid])?;
    let access = PROCESS_VM_READ | PROCESS_VM_OPERATION | PROCESS_QUERY_INFORMATION;
    let h_proc = AutoHandle(
        unsafe { OpenProcess(access, false, pid) }
            .with_context(|| format!("OpenProcess({pid}) failed in pre-copy round"))?,
    );
    let st = match query_control_pipe_checked(pid, &ControlRequest::QueryRuntimeState)? {
        Some(ControlResponse::State(s)) => s,
        other => bail!("unexpected QueryRuntimeState response in pre-copy round: {other:?}"),
    };
    let live_gens: HashMap<u64, u64> = st.extent_generations.iter().copied().collect();
    let live_bases: HashSet<u64> = st
        .heap_arena_extents
        .iter()
        .chain(st.valloc_arena_extents.iter())
        .map(|&(b, _)| b)
        .collect();

    let mut unmapped_extents = Vec::new();
    let stale_bases: Vec<(u64, u64)> = baseline
        .cow_extents
        .iter()
        .filter_map(|(&b, &(sz, egen, _, _))| {
            if egen != 0 && (!live_bases.contains(&b) || live_gens.get(&b).copied() != Some(egen)) {
                Some((b, sz))
            } else {
                None
            }
        })
        .collect();
    for (sb, ssz) in stale_bases {
        baseline.cow_extents.remove(&sb);
        baseline.ww_invalidated_bases.remove(&sb);
        let pages = align_up_4k(ssz) / PAGE_SIZE;
        for pi in 0..pages {
            baseline.cow_page_hashes.remove(&(sb + pi * PAGE_SIZE));
        }
        unmapped_extents.push((sb, ssz));
    }

    let mut dirty_pages = Vec::new();
    if baseline.write_watch_epoch == 0 || st.write_watch_epoch != baseline.write_watch_epoch {
        return Ok(MigrationPrecopyDelta {
            dirty_pages,
            unmapped_extents,
        });
    }

    for &(ebase, esize) in st
        .heap_arena_extents
        .iter()
        .chain(st.valloc_arena_extents.iter())
    {
        let aligned_sz = align_up_4k(esize);
        let Some(&(bsz, bgen, _, _)) = baseline.cow_extents.get(&ebase) else {
            continue;
        };
        if bgen == 0 || bsz != aligned_sz || live_gens.get(&ebase).copied() != Some(bgen) {
            continue;
        }
        let Some(daddrs) = query_remote_write_watch(h_proc.0, ebase, aligned_sz, true) else {
            baseline.ww_invalidated_bases.insert(ebase);
            continue;
        };
        for pva in daddrs {
            if pva < ebase || pva + PAGE_SIZE > ebase + aligned_sz {
                continue;
            }
            let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
            if unsafe {
                VirtualQueryEx(
                    h_proc.0,
                    Some(pva as usize as *const c_void),
                    &mut mbi,
                    size_of::<MEMORY_BASIC_INFORMATION>(),
                )
            } == 0
                || mbi.State != MEM_COMMIT
                || (mbi.Protect.0 & (PAGE_GUARD.0 | PAGE_NOACCESS.0)) != 0
            {
                baseline.ww_invalidated_bases.insert(ebase);
                continue;
            }
            let mut page_buf = vec![0u8; PAGE_SIZE as usize];
            if read_remote_exact(h_proc.0, pva, &mut page_buf).is_ok() {
                let h = *blake3::hash(&page_buf).as_bytes();
                if baseline.cow_page_hashes.get(&pva) != Some(&h) {
                    baseline.cow_page_hashes.insert(pva, h);
                    dirty_pages.push(DirtyPageInput {
                        page_va: pva,
                        protect: mbi.Protect.0,
                        bytes: page_buf,
                    });
                }
            } else {
                baseline.ww_invalidated_bases.insert(ebase);
            }
        }
    }

    Ok(MigrationPrecopyDelta {
        dirty_pages,
        unmapped_extents,
    })
}

pub(crate) fn freeze_and_capture_migration_cutover_in_memory(
    pid: u32,
    baseline: &InMemoryMigrationParent,
    parent_gpu_hints: &[ParentGpuExtentHint],
    on_before_quiesce: &mut dyn FnMut() -> Result<()>,
    on_after_suspend: &mut dyn FnMut() -> Result<()>,
) -> Result<(MigrationCutoverCapture, FrozenMigrationSourceGuard)> {
    let pid_lock = PidCheckpointGuard::acquire(&[pid])?;
    let access = PROCESS_VM_READ
        | PROCESS_VM_OPERATION
        | PROCESS_QUERY_INFORMATION
        | PROCESS_CREATE_PROCESS
        | PROCESS_DUP_HANDLE
        | PROCESS_SUSPEND_RESUME
        | windows::Win32::System::Threading::PROCESS_TERMINATE
        | windows::Win32::System::Threading::PROCESS_SYNCHRONIZE;
    let h_proc = AutoHandle(
        unsafe { OpenProcess(access, false, pid) }
            .with_context(|| format!("OpenProcess({pid}) failed in migration cutover"))?,
    );

    on_before_quiesce()?;

    let mut hints_shm_guard: Option<AutoHandle> = None;
    let cutover_req = if !parent_gpu_hints.is_empty() {
        let encoded = bincode::serialize(parent_gpu_hints)
            .context("serializing parent GPU hints for cutover")?;
        if encoded.len() > 256 * 1024 {
            use windows::Win32::Foundation::INVALID_HANDLE_VALUE;
            use windows::Win32::System::Memory::{
                CreateFileMappingW, MapViewOfFile, UnmapViewOfFile, FILE_MAP_WRITE, PAGE_READWRITE,
            };
            let shm_name = format!(
                r"Local\ntcr_mig_hints_{}_{}",
                std::process::id(),
                unix_ms()
            );
            let wide = encode_wide_z(&shm_name);
            let total = encoded.len().max(4096);
            let h_map = unsafe {
                CreateFileMappingW(
                    INVALID_HANDLE_VALUE,
                    None,
                    PAGE_READWRITE,
                    ((total as u64) >> 32) as u32,
                    (total as u64 & 0xFFFF_FFFF) as u32,
                    PCWSTR(wide.as_ptr()),
                )
            }
            .context("CreateFileMappingW(parent_gpu_hints_shm)")?;
            let auto_h = AutoHandle(h_map);
            let mv = unsafe { MapViewOfFile(auto_h.0, FILE_MAP_WRITE, 0, 0, total) };
            if mv.Value.is_null() {
                bail!("MapViewOfFile(parent_gpu_hints_shm) returned null");
            }
            unsafe {
                std::ptr::copy_nonoverlapping(
                    encoded.as_ptr(),
                    mv.Value as *mut u8,
                    encoded.len(),
                );
                let _ = UnmapViewOfFile(mv);
            }
            hints_shm_guard = Some(auto_h);
            ControlRequest::PrepareMigrationCutoverShm {
                parent_gpu_hints: Vec::new(),
                parent_gpu_hints_shm: Some((shm_name, encoded.len())),
            }
        } else {
            ControlRequest::PrepareMigrationCutoverShm {
                parent_gpu_hints: parent_gpu_hints.to_vec(),
                parent_gpu_hints_shm: None,
            }
        }
    } else {
        ControlRequest::PrepareMigrationCutoverShm {
            parent_gpu_hints: Vec::new(),
            parent_gpu_hints_shm: None,
        }
    };

    let runtime_state = match query_control_pipe_checked(pid, &cutover_req)? {
        Some(ControlResponse::Prepared(st)) => st,
        None => bail!("target pid {pid} lost runtime control channel at cutover"),
        Some(other) => bail!("unexpected PrepareMigrationCutoverShm response: {other:?}"),
    };
    drop(hints_shm_guard);

    let mut frozen_guard = FrozenMigrationSourceGuard {
        pid,
        h_proc,
        _pid_lock: pid_lock,
        suspended: false,
        ctl_armed: true,
        retired: false,
        commit_fenced: false,
    };

    unsafe {
        let rc = NtSuspendProcess(frozen_guard.h_proc.0 .0);
        if rc != 0 {
            bail!("NtSuspendProcess({pid}) failed at cutover: 0x{:08x}", rc as u32);
        }
    }
    frozen_guard.suspended = true;

    on_after_suspend()?;

    if let Some(ref reason) = runtime_state.gpu_unsupported_reason {
        bail!("CUDA live migration blocked (fail-closed): {reason}");
    }

    let (gpu_state, gpu_mutable_payload) = if let Some(ref shm_name) = runtime_state.gpu_staged_shm_name
    {
        let (gs, payload) = unsafe {
            read_named_shm_meta_and_payload(
                shm_name,
                runtime_state.gpu_staged_shm_meta_len,
                runtime_state.gpu_staged_shm_payload_len,
            )?
        };
        (Some(gs), payload)
    } else {
        (None, Vec::new())
    };

    let exe_path = get_process_exe_path(frozen_guard.h_proc.0)?;
    let exe_bytes = fs::read(&exe_path).with_context(|| format!("reading exe {exe_path}"))?;
    let exe_size = exe_bytes.len() as u64;
    let exe_blake3 = *blake3::hash(&exe_bytes).as_bytes();

    let peb_addr = query_peb_address(frozen_guard.h_proc.0).unwrap_or(0);
    let saved_process_heap = if peb_addr != 0 {
        read_remote_u64(frozen_guard.h_proc.0, peb_addr + 0x30).unwrap_or(0)
    } else {
        0
    };
    let (command_line, working_dir, environment_block) =
        read_remote_process_params(frozen_guard.h_proc.0).unwrap_or_default();

    let mut dedup = KernelObjectDeduplicator::new();
    let handle_out = capture_process_handles_with_probe(
        frozen_guard.h_proc.0,
        pid,
        Some(&runtime_state),
        &[],
        None,
        &mut dedup,
    )?;
    let mut handles = handle_out.handles;
    let shared_sections = handle_out.shared_sections;
    let shared_section_views = handle_out.shared_section_views;
    let console_state = handle_out.console_state;
    let raw_modules = walk_remote_peb_modules(frozen_guard.h_proc.0)?;

    let pss_flags = PSS_CAPTURE_FLAGS(
        PSS_CAPTURE_VA_CLONE.0
            | PSS_CAPTURE_VA_SPACE.0
            | PSS_CAPTURE_THREADS.0
            | PSS_CAPTURE_THREAD_CONTEXT.0
            | PSS_CAPTURE_HANDLES.0,
    );
    let mut snap = HPSS::default();
    let pss_rc = unsafe {
        PssCaptureSnapshot(
            frozen_guard.h_proc.0,
            pss_flags,
            CONTEXT_ALL_AMD64,
            &mut snap,
        )
    };
    if pss_rc != 0 {
        bail!("PssCaptureSnapshot failed at cutover with win32 code {pss_rc}");
    }

    let cut_res = (|| -> Result<MigrationCutoverCapture> {
        let mut clone_info = PssVaCloneInfo {
            va_clone_handle: HANDLE::default(),
        };
        let qrc = unsafe {
            PssQuerySnapshot(
                snap,
                PSS_QUERY_INFORMATION_CLASS(1),
                &mut clone_info as *mut _ as *mut c_void,
                size_of::<PssVaCloneInfo>() as u32,
            )
        };
        if qrc != 0 || clone_info.va_clone_handle.is_invalid() {
            bail!("PssQuerySnapshot(VA_CLONE) failed at cutover: {qrc}");
        }
        let clone_handle = clone_info.va_clone_handle;

        let mut modules: Vec<ModuleRecord> = Vec::with_capacity(raw_modules.len());
        for (idx, rm) in raw_modules.iter().enumerate() {
            let basename_lower = rm
                .full_path
                .rsplit(['\\', '/'])
                .next()
                .unwrap_or(&rm.full_path)
                .to_ascii_lowercase();
            if basename_lower == "ntcr_probe.dll" {
                continue;
            }
            let tier = classify_module_tier(&rm.full_path, &basename_lower, idx == 0);
            let pe = inspect_remote_pe(frozen_guard.h_proc.0, rm.base)
                .or_else(|_| inspect_remote_pe(clone_handle, rm.base))
                .ok();
            let security_cookie_va = pe.as_ref().and_then(|p| p.security_cookie_va);
            let security_cookie_value = security_cookie_va.and_then(|va| {
                read_remote_u64(frozen_guard.h_proc.0, va)
                    .or_else(|_| read_remote_u64(clone_handle, va))
                    .ok()
            });
            let file_size = fs::metadata(&rm.full_path).map(|m| m.len()).unwrap_or(0);
            let reloc_meta = ntcr_sys::inspect_remote_pe_reloc_metadata(
                frozen_guard.h_proc.0,
                rm.base,
                rm.size,
            )
            .or_else(|| ntcr_sys::inspect_remote_pe_reloc_metadata(clone_handle, rm.base, rm.size));
            let text_blake3 = reloc_meta
                .as_ref()
                .map(|m| m.text_blake3)
                .unwrap_or([0u8; 32]);
            let named_exports = if tier == ModuleTier::Substrate {
                reloc_meta.map(|m| m.named_exports).unwrap_or_default()
            } else {
                Vec::new()
            };
            modules.push(ModuleRecord {
                full_path: rm.full_path.clone(),
                basename_lower,
                base: rm.base,
                size: rm.size,
                pe_timestamp: pe.as_ref().map(|p| p.timestamp).unwrap_or(0),
                file_size,
                tier,
                security_cookie_va,
                security_cookie_value,
                tls_index_va: pe.as_ref().and_then(|p| p.tls_index_va),
                tls_template_len: pe.as_ref().map(|p| p.tls_template_len).unwrap_or(0),
                text_blake3,
                named_exports,
            });
        }

        let (threads, excluded_stack_bases) = walk_pss_threads(
            snap,
            frozen_guard.h_proc.0,
            clone_handle,
            runtime_state.control_tid,
            Some(&runtime_state),
            &modules,
        )?;
        if threads.is_empty() {
            bail!("captured zero eligible threads at cutover");
        }
        let saved_worker_tids: HashSet<u32> = threads.iter().skip(1).map(|t| t.tid).collect();
        handles.retain(|h| match &h.detail {
            ntcr_format::HandleDetail::WorkerThread {
                target_original_tid,
            } => saved_worker_tids.contains(target_original_tid),
            _ => true,
        });

        let mut frozen_write_watch: HashMap<(u64, u64), Vec<u64>> = HashMap::new();
        for &(ebase, esize) in runtime_state
            .heap_arena_extents
            .iter()
            .chain(runtime_state.valloc_arena_extents.iter())
        {
            let aligned_sz = align_up_4k(esize);
            if ebase != 0 && aligned_sz > 0 {
                if let Some(dpages) =
                    query_remote_write_watch(frozen_guard.h_proc.0, ebase, aligned_sz, false)
                {
                    frozen_write_watch.insert((ebase, aligned_sz), dpages);
                }
            }
        }

        let thread_stack_bases: Vec<u64> = threads
            .iter()
            .filter_map(|t| {
                if t.deallocation_stack != 0 {
                    Some(t.deallocation_stack)
                } else {
                    None
                }
            })
            .collect();

        let (
            new_cow_extents,
            raw_private_allocs,
            bootstrap_heap_chunks,
            final_dirty_pages,
            unmapped_extents,
            protection_updates,
            _,
            _,
            _,
        ) = capture_va_from_clone(
            clone_handle,
            peb_addr,
            saved_process_heap,
            gpu_state.is_some(),
            &threads,
            &excluded_stack_bases,
            &modules,
            &thread_stack_bases,
            Some(&runtime_state),
            None,
            &shared_section_views,
            None,
            Some(baseline),
            Path::new("__in_memory_cutover__"),
            &frozen_write_watch,
        )?;

        let mut final_cow_metas: Vec<ntcr_format::CowExtentMeta> = Vec::new();
        for (&b, &(sz, egen, is_exec, ref subs)) in &baseline.cow_extents {
            if !unmapped_extents.iter().any(|&(ub, _)| ub == b) {
                final_cow_metas.push(ntcr_format::CowExtentMeta {
                    allocation_base: b,
                    size: sz,
                    extent_gen: egen,
                    executable: is_exec,
                    toc_section_id: 0,
                    file_offset: 0,
                    sub_protections: subs.clone(),
                    blake3: [0u8; 32],
                });
            }
        }
        for ext in &new_cow_extents {
            final_cow_metas.retain(|m| m.allocation_base != ext.allocation_base);
            final_cow_metas.push(ntcr_format::CowExtentMeta {
                allocation_base: ext.allocation_base,
                size: align_up_4k(ext.bytes.len() as u64),
                extent_gen: ext.extent_gen,
                executable: ext.executable,
                toc_section_id: 0,
                file_offset: 0,
                sub_protections: ext.sub_protections.clone(),
                blake3: *blake3::hash(&ext.bytes).as_bytes(),
            });
        }
        final_cow_metas.sort_by_key(|m| m.allocation_base);

        let mut non_image_private_allocs = Vec::new();
        let mut image_data_payload: Vec<u8> = Vec::new();
        let mut priv_metas: Vec<ntcr_format::PrivateAllocationMeta> = Vec::new();

        for pa in raw_private_allocs {
            if pa.is_image_data {
                let mut span_metas = Vec::with_capacity(pa.committed_spans.len());
                for sp in pa.committed_spans {
                    let poff = image_data_payload.len() as u64;
                    let digest = *blake3::hash(&sp.bytes).as_bytes();
                    let slen = sp.bytes.len() as u64;
                    image_data_payload.extend_from_slice(&sp.bytes);
                    span_metas.push(ntcr_format::CommittedSpanMeta {
                        base: sp.base,
                        size: slen,
                        protect: sp.protect,
                        allocation_protect: sp.allocation_protect,
                        payload_offset: poff,
                        blake3: digest,
                    });
                }
                priv_metas.push(ntcr_format::PrivateAllocationMeta {
                    allocation_base: pa.allocation_base,
                    reserve_size: pa.reserve_size,
                    is_image_data: true,
                    module_base: pa.module_base,
                    guard_spans: pa.guard_spans,
                    committed_spans: span_metas,
                });
            } else {
                let span_metas: Vec<ntcr_format::CommittedSpanMeta> = pa
                    .committed_spans
                    .iter()
                    .map(|sp| ntcr_format::CommittedSpanMeta {
                        base: sp.base,
                        size: sp.bytes.len() as u64,
                        protect: sp.protect,
                        allocation_protect: sp.allocation_protect,
                        payload_offset: 0,
                        blake3: *blake3::hash(&sp.bytes).as_bytes(),
                    })
                    .collect();
                priv_metas.push(ntcr_format::PrivateAllocationMeta {
                    allocation_base: pa.allocation_base,
                    reserve_size: pa.reserve_size,
                    is_image_data: false,
                    module_base: pa.module_base,
                    guard_spans: pa.guard_spans.clone(),
                    committed_spans: span_metas,
                });
                non_image_private_allocs.push(pa);
            }
        }

        let (tls_bitmap_low, tls_expansion_bitmap) =
            read_remote_tls_bitmaps(clone_handle, peb_addr);
        let (os_version, os_build) = query_os_version();
        let effective_original_pid = if runtime_state.virtual_pid != 0 {
            runtime_state.virtual_pid
        } else {
            pid
        };
        let manifest = ImageManifest {
            schema_version: IMAGE_VERSION,
            os_version,
            os_build,
            arch: "x86_64".into(),
            exe_path,
            command_line,
            working_dir,
            environment_block,
            exe_size,
            exe_blake3,
            original_pid: effective_original_pid,
            saved_process_heap,
            captured_unix_ms: unix_ms(),
            runtime_instrumented: true,
            heap_arena_cursor: 0,
            valloc_arena_cursor: 0,
            write_watch_epoch: 0,
            process_cookie: runtime_state.process_cookie,
            tls_bitmap_low,
            tls_expansion_bitmap,
        };

        let saved_handle_values: HashSet<u64> = handles.iter().map(|h| h.handle_value).collect();
        let iocp_associations: Vec<IocpAssociationRecord> = runtime_state
            .iocp_associations
            .iter()
            .filter(|a| {
                saved_handle_values.contains(&a.iocp_handle)
                    && saved_handle_values.contains(&a.file_or_socket_handle)
            })
            .map(|a| IocpAssociationRecord {
                file_or_socket_handle: a.file_or_socket_handle,
                iocp_handle: a.iocp_handle,
                completion_key: a.completion_key,
                completion_notification_flags: a.completion_notification_flags,
            })
            .collect();
        let queued_iocp_packets: Vec<QueuedIocpPacketRecord> = runtime_state
            .queued_iocp_packets
            .iter()
            .filter(|q| saved_handle_values.contains(&q.iocp_handle))
            .map(|q| QueuedIocpPacketRecord {
                iocp_handle: q.iocp_handle,
                key_context: q.key_context,
                apc_context: q.apc_context,
                status: q.status,
                information: q.information,
            })
            .collect();
        let wait_completion_packets: Vec<WaitCompletionPacketRecord> = runtime_state
            .wait_packets
            .iter()
            .filter(|w| {
                w.iocp_handle != 0
                    && w.target_object_handle != 0
                    && saved_handle_values.contains(&w.iocp_handle)
                    && saved_handle_values.contains(&w.target_object_handle)
            })
            .map(|w| WaitCompletionPacketRecord {
                packet_handle: w.packet_handle,
                iocp_handle: w.iocp_handle,
                target_object_handle: w.target_object_handle,
                key_context: w.key_context,
                apc_context: w.apc_context,
                io_status: w.io_status,
                io_status_information: w.io_status_information,
                already_signaled: w.already_signaled,
            })
            .collect();
        let pending_accept_ex: Vec<PendingAcceptExRecord> = runtime_state
            .pending_accept_ex
            .iter()
            .map(|p| PendingAcceptExRecord {
                listen_socket: p.listen_socket,
                accept_socket: p.accept_socket,
                output_buf_va: p.output_buf_va,
                receive_data_len: p.receive_data_len,
                local_addr_len: p.local_addr_len,
                remote_addr_len: p.remote_addr_len,
                overlapped_va: p.overlapped_va,
            })
            .collect();
        let pending_wsa_recv: Vec<PendingWsaRecvRecord> = runtime_state
            .pending_wsa_recv
            .iter()
            .map(|r| PendingWsaRecvRecord {
                socket: r.socket,
                buffers: r.buffers.clone(),
                flags: r.flags,
                overlapped_va: r.overlapped_va,
            })
            .collect();

        let crt_eligible_handles: HashSet<u64> = handles
            .iter()
            .filter(|h| {
                matches!(
                    h.detail,
                    ntcr_format::HandleDetail::File { .. }
                        | ntcr_format::HandleDetail::PipeChannel { .. }
                        | ntcr_format::HandleDetail::NamedPipeEndpoint { .. }
                )
            })
            .map(|h| h.handle_value)
            .collect();
        let crt_fds =
            read_crt_fds_from_clone(clone_handle, &runtime_state.crt_layouts, &crt_eligible_handles);

        let metadata = ntcr_format::ImageMetadata {
            manifest,
            modules,
            threads,
            handles,
            bootstrap_heap_chunks,
            cow_extents: final_cow_metas,
            private_allocations: priv_metas,
            private_payload_section_id: None,
            incremental_parent: None,
            dirty_pages: Vec::new(),
            incremental_payload_section_id: None,
            unmapped_extents,
            protection_updates,
            iocp_associations,
            queued_iocp_packets,
            wait_completion_packets,
            pending_accept_ex,
            pending_wsa_recv,
            shared_sections,
            shared_section_views,
            console_state,
            frozen_native_heaps: runtime_state.frozen_native_heaps.clone(),
            frozen_heap_ranges: runtime_state.frozen_heap_ranges.clone(),
            crt_fds,
            late_attach_warnings: Vec::new(),
            gpu_state,
            tree_manifest: None,
        };

        Ok(MigrationCutoverCapture {
            metadata,
            new_cow_extents,
            final_dirty_pages,
            non_image_private_allocs,
            image_data_payload,
            gpu_mutable_payload,
        })
    })();

    unsafe {
        let _ = PssFreeSnapshot(GetCurrentProcess(), snap);
    }
    let captured = cut_res?;
    Ok((captured, frozen_guard))
}

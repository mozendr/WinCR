use anyhow::{bail, Result};
use ntcr_format::{
    ConsoleStateRecord, HandleDetail, HandleRecord, SharedSectionBlobRecord,
    SharedSectionViewRecord, StdSlot, WaitCompletionPacketRecord,
};
use ntcr_ipc::{
    LedgerMappedSectionView, LedgerNamedPipe, LedgerObjectKind, LedgerWinsockSocket,
    RuntimeStateSnapshot,
};
use ntcr_sys::{
    nt_ok, query_peb_address, read_remote_u64, AutoHandle, CreateWaitableTimerExW,
    EventBasicInformation, FileModeInformation, IoStatusBlock, MutantBasicInformation,
    NtCompareObjects, NtCreateIoCompletion, NtOpenFile, NtQueryEvent, NtQueryInformationFile,
    NtQueryInformationThread, NtQueryMutant, NtQueryObject, NtQuerySection, NtQuerySemaphore,
    NtQuerySystemInformation, NtQueryTimer, NtQueryVolumeInformationFile, ObjectAttributes,
    OpenWaitableTimerW, SectionBasicInformation, SemaphoreBasicInformation, SetWaitableTimer,
    SystemHandleTableEntryInfoEx, ThreadBasicInformation, TimerBasicInformation, UnicodeString,
    STATUS_INFO_LENGTH_MISMATCH, STATUS_SUCCESS,
};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::ffi::c_void;
use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr::null_mut;
use std::sync::mpsc;
use std::time::Duration;
use windows::core::PCWSTR;
use windows::Win32::Foundation::{
    CloseHandle, DuplicateHandle, DUPLICATE_CLOSE_SOURCE, DUPLICATE_HANDLE_OPTIONS,
    DUPLICATE_SAME_ACCESS, HANDLE, INVALID_HANDLE_VALUE,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, GetFileType, GetFinalPathNameByHandleW, SetFilePointerEx, FILE_ATTRIBUTE_NORMAL,
    FILE_BEGIN, FILE_CURRENT, FILE_FLAGS_AND_ATTRIBUTES, FILE_FLAG_OVERLAPPED, FILE_GENERIC_READ,
    FILE_GENERIC_WRITE, FILE_NAME_NORMALIZED, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    FILE_TYPE_CHAR, FILE_TYPE_DISK, FILE_TYPE_PIPE, FILE_TYPE_UNKNOWN, OPEN_ALWAYS, OPEN_EXISTING,
    PIPE_ACCESS_DUPLEX,
};
use windows::Win32::System::Console::{
    GetConsoleMode, GetConsoleScreenBufferInfo, ReadConsoleOutputCharacterW, CONSOLE_MODE,
    CONSOLE_SCREEN_BUFFER_INFO, COORD,
};
use windows::Win32::System::Diagnostics::Debug::{ReadProcessMemory, WriteProcessMemory};
use windows::Win32::System::Memory::{
    CreateFileMappingW, MapViewOfFile, OpenFileMappingW, UnmapViewOfFile, VirtualQueryEx,
    FILE_MAP_ALL_ACCESS, FILE_MAP_READ, MEMORY_BASIC_INFORMATION, MEM_COMMIT, MEM_MAPPED,
    PAGE_PROTECTION_FLAGS, PAGE_READWRITE,
};
use windows::Win32::System::Pipes::{
    CreateNamedPipeW, CreatePipe, GetNamedPipeInfo, PeekNamedPipe, NAMED_PIPE_MODE,
    PIPE_READMODE_BYTE, PIPE_READMODE_MESSAGE, PIPE_TYPE_BYTE, PIPE_TYPE_MESSAGE, PIPE_WAIT,
};
use windows::Win32::System::Registry::{
    RegOpenKeyExW, HKEY, HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_READ,
};
use windows::Win32::System::Threading::{
    CreateEventW, CreateMutexW, CreateSemaphoreW, GetCurrentProcess, GetProcessId, OpenEventW,
    OpenMutexW, OpenSemaphoreW, ReleaseSemaphore, ResetEvent, SetEvent, EVENT_ALL_ACCESS,
    MUTEX_ALL_ACCESS, SEMAPHORE_ALL_ACCESS,
};

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct HandleRestoreReport {
    pub total_saved: usize,
    pub exact_restored: usize,
    pub aliased_restored: usize,
    pub approximated_timers: usize,
    pub failed_slots: Vec<u64>,
    #[serde(default)]
    pub socket_ephemeral_fallbacks: Vec<(u64, u16)>,
    #[serde(default)]
    pub iocp_failures: usize,
}

pub struct KernelObjectDeduplicator {
    seen: Vec<(u16, AutoHandle, u64)>,
    named_sections: HashMap<String, u64>,
    next_id: u64,
}

impl Default for KernelObjectDeduplicator {
    fn default() -> Self {
        Self::new()
    }
}

impl KernelObjectDeduplicator {
    pub fn new() -> Self {
        Self {
            seen: Vec::new(),
            named_sections: HashMap::new(),
            next_id: 1,
        }
    }

    pub fn alloc_synthetic_id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        id
    }

    pub fn resolve_named_section(&mut self, qualified_name: &str) -> u64 {
        let norm = qualified_section_dedup_key(qualified_name);
        if let Some(&existing) = self.named_sections.get(&norm) {
            return existing;
        }
        let id = self.alloc_synthetic_id();
        self.named_sections.insert(norm, id);
        id
    }

    pub fn resolve(&mut self, raw_obj: u64, type_idx: u16, dup: HANDLE) -> u64 {
        if raw_obj != 0 {
            return raw_obj;
        }
        for (seen_type, seen_h, assigned) in &self.seen {
            if *seen_type == type_idx
                && unsafe { NtCompareObjects(dup.0, seen_h.0 .0) } == STATUS_SUCCESS
            {
                return *assigned;
            }
        }
        let assigned = self.next_id;
        self.next_id += 1;
        let mut keep = HANDLE::default();
        let ok = unsafe {
            DuplicateHandle(
                GetCurrentProcess(),
                dup,
                GetCurrentProcess(),
                &mut keep,
                0,
                false,
                DUPLICATE_SAME_ACCESS,
            )
        }
        .is_ok();
        if ok && !keep.is_invalid() {
            self.seen.push((type_idx, AutoHandle(keep), assigned));
        }
        assigned
    }
}

#[derive(Default)]
pub struct PrebuiltTreeResources {
    pub shared_objects: HashMap<u64, AutoHandle>,
    pub pipe_endpoints: HashMap<(u32, u64), AutoHandle>,
}

unsafe impl Send for PrebuiltTreeResources {}
unsafe impl Sync for PrebuiltTreeResources {}

pub struct HandleCaptureOutput {
    pub handles: Vec<HandleRecord>,
    pub shared_sections: Vec<SharedSectionBlobRecord>,
    pub shared_section_views: Vec<SharedSectionViewRecord>,
    pub console_state: Option<ConsoleStateRecord>,
}

fn query_object_string_sync(h: HANDLE, info_class: u32) -> Option<String> {
    let mut buf = [0u8; 4096];
    let mut ret_len = 0u32;
    let status = unsafe {
        NtQueryObject(
            h.0,
            info_class,
            buf.as_mut_ptr() as *mut c_void,
            buf.len() as u32,
            &mut ret_len,
        )
    };
    if status != STATUS_SUCCESS || ret_len < size_of::<UnicodeString>() as u32 {
        return None;
    }
    let us = unsafe { &*(buf.as_ptr() as *const UnicodeString) };
    if us.Buffer.is_null() || us.Length == 0 {
        return Some(String::new());
    }
    let words = unsafe { std::slice::from_raw_parts(us.Buffer, (us.Length / 2) as usize) };
    Some(String::from_utf16_lossy(words))
}

fn strip_nt_prefix(s: &str) -> String {
    if let Some(r) = s.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{r}")
    } else if let Some(r) = s.strip_prefix(r"\??\UNC\") {
        format!(r"\\{r}")
    } else if let Some(r) = s.strip_prefix(r"\\?\") {
        r.to_string()
    } else if let Some(r) = s.strip_prefix(r"\??\") {
        r.to_string()
    } else {
        s.to_string()
    }
}

fn short_object_name(nt_name: &str) -> String {
    if nt_name.is_empty() {
        return String::new();
    }
    nt_name
        .rsplit('\\')
        .next()
        .unwrap_or(nt_name)
        .to_string()
}

fn qualified_section_win32_name(nt_name: &str) -> String {
    let clean = nt_name.trim().replace('/', "\\");
    if clean.is_empty() {
        return String::new();
    }
    let lower = clean.to_ascii_lowercase();
    if lower.starts_with("global\\") {
        return format!("Global\\{}", &clean[7..]);
    }
    if lower.starts_with("local\\") {
        return format!("Local\\{}", &clean[6..]);
    }
    if lower.starts_with("\\basenamedobjects\\") {
        let rest = &clean["\\basenamedobjects\\".len()..];
        if !rest.contains('\\') && !rest.is_empty() {
            return format!("Global\\{rest}");
        }
    }
    if let Some(pos) = lower.find("\\basenamedobjects\\") {
        let rest = &clean[pos + "\\basenamedobjects\\".len()..];
        if !rest.contains('\\') && !rest.is_empty() {
            return format!("Local\\{rest}");
        }
    }
    short_object_name(&clean)
}

fn qualified_section_dedup_key(name: &str) -> String {
    let q = qualified_section_win32_name(name);
    let lower = q.to_ascii_lowercase();
    if lower.starts_with("global\\") || lower.starts_with("local\\") {
        lower
    } else {
        format!("local\\{lower}")
    }
}

struct PipeInspection {
    channel_name: String,
    is_server_end: bool,
    can_read: bool,
    can_write: bool,
    is_message_mode: bool,
    buffer_size: u32,
    unread_bytes: Vec<u8>,
}

const PIPE_INSPECT_WORKERS: usize = 8;
type PipeInspectJob = (usize, u32, mpsc::SyncSender<Option<PipeInspection>>);

static PIPE_INSPECT_POOL: std::sync::Mutex<Option<(usize, Vec<mpsc::Sender<PipeInspectJob>>)>> =
    std::sync::Mutex::new(None);

fn spawn_pipe_inspector_worker() -> mpsc::Sender<PipeInspectJob> {
    let (tx, rx) = mpsc::channel::<PipeInspectJob>();
    std::thread::spawn(move || {
        while let Ok((raw_h, granted_access, reply_tx)) = rx.recv() {
            let h = HANDLE(raw_h as *mut c_void);
            let _auto = AutoHandle(h);
            let res = unsafe { inspect_pipe_on_worker(h, granted_access) };
            let _ = reply_tx.send(res);
        }
    });
    tx
}

fn acquire_pipe_inspector_sender() -> (usize, mpsc::Sender<PipeInspectJob>) {
    let mut guard = PIPE_INSPECT_POOL.lock().unwrap_or_else(|e| e.into_inner());
    let (rr, pool) = guard.get_or_insert_with(|| {
        let mut workers = Vec::with_capacity(PIPE_INSPECT_WORKERS);
        for _ in 0..PIPE_INSPECT_WORKERS {
            workers.push(spawn_pipe_inspector_worker());
        }
        (0, workers)
    });
    let idx = *rr % pool.len();
    *rr = rr.wrapping_add(1);
    (idx, pool[idx].clone())
}

fn replace_pipe_inspector_slot(slot: usize) -> mpsc::Sender<PipeInspectJob> {
    let mut guard = PIPE_INSPECT_POOL.lock().unwrap_or_else(|e| e.into_inner());
    let fresh = spawn_pipe_inspector_worker();
    if let Some((_, pool)) = guard.as_mut() {
        if slot < pool.len() {
            pool[slot] = fresh.clone();
        }
    }
    fresh
}

unsafe fn is_npfs_volume_handle(h: HANDLE) -> bool {
    let mut fs_buf = [0u8; 64];
    let mut iosb = IoStatusBlock::default();
    let st = NtQueryVolumeInformationFile(
        h.0,
        &mut iosb,
        fs_buf.as_mut_ptr() as *mut c_void,
        fs_buf.len() as u32,
        5,
    );
    if !nt_ok(st) {
        return false;
    }
    let name_bytes = u32::from_le_bytes(fs_buf[8..12].try_into().unwrap()) as usize;
    if name_bytes == 0 || 12 + name_bytes > fs_buf.len() {
        return false;
    }
    let words =
        std::slice::from_raw_parts(fs_buf[12..12 + name_bytes].as_ptr() as *const u16, name_bytes / 2);
    String::from_utf16_lossy(words).eq_ignore_ascii_case("NPFS")
}

unsafe fn inspect_pipe_on_worker(h: HANDLE, granted_access: u32) -> Option<PipeInspection> {
    if !is_npfs_volume_handle(h) {
        return None;
    }
    let mut flags = NAMED_PIPE_MODE(0);
    let mut out_sz = 0u32;
    let mut in_sz = 0u32;
    if GetNamedPipeInfo(
        h,
        Some(&mut flags),
        Some(&mut out_sz),
        Some(&mut in_sz),
        None,
    )
    .is_err()
    {
        return None;
    }

    let mut pipe_ccb_id = 0u64;
    let mut iosb = IoStatusBlock::default();
    let idx_st = NtQueryInformationFile(
        h.0,
        &mut iosb,
        &mut pipe_ccb_id as *mut _ as *mut c_void,
        size_of::<u64>() as u32,
        6,
    );
    if !nt_ok(idx_st) || pipe_ccb_id == 0 {
        return None;
    }

    let cname = format!("__anon_pipe_ccb_{pipe_ccb_id:016x}");
    let is_server_end = (flags.0 & 0x0001) != 0;
    let is_message_mode = (flags.0 & 0x0004) != 0;
    let buffer_size = out_sz.max(in_sz).max(4096);
    let can_read = (granted_access & (0x0001 | 0x8000_0000)) != 0;
    let can_write = (granted_access & (0x0002 | 0x4000_0000)) != 0;
    let mut unread_bytes = Vec::new();
    if can_read {
        let mut avail = 0u32;
        match PeekNamedPipe(h, None, 0, None, Some(&mut avail), None) {
            Ok(()) => {
                if avail > 0 {
                    let cap = (avail as usize).min(16 * 1024 * 1024);
                    let mut tmp = vec![0u8; cap];
                    let mut got = 0u32;
                    if PeekNamedPipe(
                        h,
                        Some(tmp.as_mut_ptr() as *mut c_void),
                        cap as u32,
                        Some(&mut got),
                        None,
                        None,
                    )
                    .is_ok()
                        && got > 0
                    {
                        tmp.truncate(got as usize);
                        unread_bytes = tmp;
                    }
                }
            }
            Err(e) => {
                let raw_err = (e.code().0 as u32) & 0xFFFF;
                if is_server_end && raw_err == 230 {
                    return None;
                }
            }
        }
    }
    Some(PipeInspection {
        channel_name: cname,
        is_server_end,
        can_read: can_read || (!can_read && !can_write),
        can_write,
        is_message_mode,
        buffer_size,
        unread_bytes,
    })
}

fn inspect_pipe_handle_nonblocking(
    h_source_proc: HANDLE,
    remote_val: u64,
    dup_same: HANDLE,
    granted_access: u32,
) -> Option<PipeInspection> {
    let mut worker_dup = HANDLE::default();
    let upgraded_ok = unsafe {
        DuplicateHandle(
            h_source_proc,
            HANDLE(remote_val as usize as *mut c_void),
            GetCurrentProcess(),
            &mut worker_dup,
            granted_access | 0x0080,
            false,
            DUPLICATE_HANDLE_OPTIONS(0),
        )
    }
    .is_ok();
    if !upgraded_ok || worker_dup.is_invalid() {
        let same_ok = unsafe {
            DuplicateHandle(
                GetCurrentProcess(),
                dup_same,
                GetCurrentProcess(),
                &mut worker_dup,
                0,
                false,
                DUPLICATE_SAME_ACCESS,
            )
        }
        .is_ok();
        if !same_ok || worker_dup.is_invalid() {
            return None;
        }
    }

    let raw_h = worker_dup.0 as usize;
    let (reply_tx, reply_rx) = mpsc::sync_channel::<Option<PipeInspection>>(1);
    let (slot, sender) = acquire_pipe_inspector_sender();
    if sender.send((raw_h, granted_access, reply_tx)).is_err() {
        let (retry_tx, retry_rx) = mpsc::sync_channel::<Option<PipeInspection>>(1);
        let fresh = replace_pipe_inspector_slot(slot);
        if fresh.send((raw_h, granted_access, retry_tx)).is_err() {
            unsafe {
                let _ = CloseHandle(HANDLE(raw_h as *mut c_void));
            }
            return None;
        }
        return match retry_rx.recv_timeout(Duration::from_millis(120)) {
            Ok(val) => val,
            Err(_) => {
                let _ = replace_pipe_inspector_slot(slot);
                None
            }
        };
    }
    match reply_rx.recv_timeout(Duration::from_millis(120)) {
        Ok(val) => val,
        Err(_) => {
            let _ = replace_pipe_inspector_slot(slot);
            None
        }
    }
}

fn capture_console_state_from_stdio(
    dup_stdin: Option<HANDLE>,
    dup_stdout: Option<HANDLE>,
) -> Option<ConsoleStateRecord> {
    let h_out = dup_stdout?;
    if unsafe { GetFileType(h_out) } != FILE_TYPE_CHAR {
        return None;
    }
    let mut out_mode = CONSOLE_MODE(0);
    if unsafe { GetConsoleMode(h_out, &mut out_mode) }.is_err() {
        return None;
    }
    let mut csbi = CONSOLE_SCREEN_BUFFER_INFO::default();
    if unsafe { GetConsoleScreenBufferInfo(h_out, &mut csbi) }.is_err() {
        return None;
    }
    let mut in_mode = CONSOLE_MODE(0);
    if let Some(h_in) = dup_stdin {
        if unsafe { GetFileType(h_in) } == FILE_TYPE_CHAR {
            let _ = unsafe { GetConsoleMode(h_in, &mut in_mode) };
        }
    }
    let width = csbi.dwSize.X.clamp(1, 240);
    let max_row = (csbi.dwCursorPosition.Y + 1).clamp(1, 60).min(csbi.dwSize.Y.max(1));
    let mut lines = Vec::with_capacity(max_row as usize);
    for row in 0..max_row {
        let mut row_buf = vec![0u16; width as usize];
        let mut read_chars = 0u32;
        if unsafe {
            ReadConsoleOutputCharacterW(
                h_out,
                &mut row_buf,
                COORD { X: 0, Y: row },
                &mut read_chars,
            )
        }
        .is_ok()
            && read_chars > 0
        {
            let s = String::from_utf16_lossy(&row_buf[..(read_chars as usize).min(row_buf.len())]);
            lines.push(s.trim_end_matches(' ').to_string());
        } else {
            lines.push(String::new());
        }
    }
    while lines.last().map(|l| l.is_empty()).unwrap_or(false) && lines.len() > 1 {
        lines.pop();
    }
    Some(ConsoleStateRecord {
        input_mode: in_mode.0,
        output_mode: out_mode.0,
        cursor_x: csbi.dwCursorPosition.X,
        cursor_y: csbi.dwCursorPosition.Y,
        attributes: csbi.wAttributes.0,
        width: csbi.dwSize.X,
        height: csbi.dwSize.Y,
        lines,
    })
}

static SYS_HANDLE_QUERY_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

pub fn capture_process_handles(
    h_proc: HANDLE,
    pid: u32,
    runtime_state: Option<&RuntimeStateSnapshot>,
) -> Result<Vec<HandleRecord>> {
    let mut dedup = KernelObjectDeduplicator::new();
    let out = capture_process_handles_ext(h_proc, pid, runtime_state, None, &mut dedup)?;
    Ok(out.handles)
}

pub fn prescan_uninstrumented_afd_and_iocp_handles(
    h_proc: HANDLE,
    pid: u32,
) -> (Vec<u64>, Vec<u64>) {
    let mut afds = Vec::new();
    let mut iocps = Vec::new();
    let mut buf_size = 4 * 1024 * 1024usize;
    let mut sys_buf: Vec<u8>;
    {
        let _qlock = SYS_HANDLE_QUERY_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        sys_buf = vec![0u8; buf_size];
        let mut attempts = 0usize;
        loop {
            let mut ret_len = 0u32;
            let status = unsafe {
                NtQuerySystemInformation(
                    64,
                    sys_buf.as_mut_ptr() as *mut c_void,
                    buf_size as u32,
                    &mut ret_len,
                )
            };
            if status == STATUS_SUCCESS {
                break;
            }
            if status == STATUS_INFO_LENGTH_MISMATCH
                || status == -1073741789
                || (status as u32) == 0x8000_0005
            {
                buf_size = (ret_len as usize).max(buf_size.saturating_mul(2)) + 262_144;
                sys_buf.resize(buf_size, 0);
                continue;
            }
            attempts += 1;
            if attempts >= 6 {
                return (afds, iocps);
            }
            std::thread::sleep(Duration::from_millis(4));
        }
    }
    if sys_buf.len() < 16 {
        return (afds, iocps);
    }
    let count = usize::from_le_bytes(sys_buf[0..8].try_into().unwrap());
    let entries_ptr = unsafe { sys_buf.as_ptr().add(16) as *const SystemHandleTableEntryInfoEx };
    let max_entries =
        (sys_buf.len().saturating_sub(16)) / size_of::<SystemHandleTableEntryInfoEx>();
    let entries = unsafe { std::slice::from_raw_parts(entries_ptr, count.min(max_entries)) };
    let mut type_cache: HashMap<u16, String> = HashMap::new();

    for entry in entries {
        if entry.UniqueProcessId != pid as usize {
            continue;
        }
        let hval = entry.HandleValue as u64;
        let mut dup = HANDLE::default();
        let ok = unsafe {
            DuplicateHandle(
                h_proc,
                HANDLE(hval as usize as *mut c_void),
                GetCurrentProcess(),
                &mut dup,
                0,
                false,
                DUPLICATE_SAME_ACCESS,
            )
        }
        .is_ok();
        if !ok || dup.is_invalid() {
            continue;
        }
        let _auto = AutoHandle(dup);
        let tname = if let Some(c) = type_cache.get(&entry.ObjectTypeIndex) {
            c.clone()
        } else if let Some(q) = query_object_string_sync(dup, 2) {
            type_cache.insert(entry.ObjectTypeIndex, q.clone());
            q
        } else {
            continue;
        };
        if tname == "IoCompletion" {
            iocps.push(hval);
        } else if tname == "File" && unsafe { GetFileType(dup) } == FILE_TYPE_UNKNOWN {
            if let Some(dev) = query_object_string_sync(dup, 1) {
                let low = dev.to_ascii_lowercase();
                if low.starts_with(r"\device\afd") && !low.contains("asyncconnecthlp") {
                    afds.push(hval);
                }
            }
        }
    }
    (afds, iocps)
}

pub fn capture_process_handles_ext(
    h_proc: HANDLE,
    pid: u32,
    runtime_state: Option<&RuntimeStateSnapshot>,
    tree_pids: Option<&HashSet<u32>>,
    dedup: &mut KernelObjectDeduplicator,
) -> Result<HandleCaptureOutput> {
    capture_process_handles_with_probe(h_proc, pid, runtime_state, &[], tree_pids, dedup)
}

pub fn capture_process_handles_with_probe(
    h_proc: HANDLE,
    pid: u32,
    runtime_state: Option<&RuntimeStateSnapshot>,
    probed_sockets: &[LedgerWinsockSocket],
    tree_pids: Option<&HashSet<u32>>,
    dedup: &mut KernelObjectDeduplicator,
) -> Result<HandleCaptureOutput> {
    let mut records = Vec::new();
    let mut stdio_map: HashMap<u64, StdSlot> = HashMap::new();

    if let Ok(peb) = query_peb_address(h_proc) {
        if let Ok(params) = read_remote_u64(h_proc, peb + 0x20) {
            if params != 0 {
                let h_in = read_remote_u64(h_proc, params + 0x20).unwrap_or(0);
                let h_out = read_remote_u64(h_proc, params + 0x28).unwrap_or(0);
                let h_err = read_remote_u64(h_proc, params + 0x30).unwrap_or(0);
                if h_in != 0 && h_in != u64::MAX {
                    stdio_map.insert(h_in, StdSlot::Stdin);
                }
                if h_out != 0 && h_out != u64::MAX {
                    stdio_map.insert(h_out, StdSlot::Stdout);
                }
                if h_err != 0 && h_err != u64::MAX {
                    stdio_map.insert(h_err, StdSlot::Stderr);
                }
            }
        }
    }

    let mut buf_size = 4 * 1024 * 1024usize;
    let mut sys_buf: Vec<u8>;
    {
        let _qlock = SYS_HANDLE_QUERY_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        sys_buf = vec![0u8; buf_size];
        let mut attempts = 0usize;
        loop {
            let mut ret_len = 0u32;
            let status = unsafe {
                NtQuerySystemInformation(
                    64,
                    sys_buf.as_mut_ptr() as *mut c_void,
                    buf_size as u32,
                    &mut ret_len,
                )
            };
            if status == STATUS_SUCCESS {
                break;
            }
            if status == STATUS_INFO_LENGTH_MISMATCH
                || status == -1073741789
                || (status as u32) == 0x8000_0005
            {
                buf_size = (ret_len as usize).max(buf_size.saturating_mul(2)) + 262_144;
                sys_buf.resize(buf_size, 0);
                continue;
            }
            attempts += 1;
            if attempts >= 12 {
                bail!(
                    "NtQuerySystemInformation(SystemExtendedHandleInformation) failed: 0x{:08x}",
                    status as u32
                );
            }
            std::thread::sleep(Duration::from_millis(8));
        }
    }

    let count = usize::from_le_bytes(sys_buf[0..8].try_into().unwrap());
    let entries_ptr = unsafe { sys_buf.as_ptr().add(16) as *const SystemHandleTableEntryInfoEx };
    let max_entries =
        (sys_buf.len().saturating_sub(16)) / size_of::<SystemHandleTableEntryInfoEx>();
    let entries = unsafe { std::slice::from_raw_parts(entries_ptr, count.min(max_entries)) };

    let mut handle_access_map: HashMap<u64, (u32, bool, u64, u16)> = HashMap::new();
    for entry in entries {
        if entry.UniqueProcessId == pid as usize {
            let hval = entry.HandleValue as u64;
            let inheritable = (entry.HandleAttributes & 0x02) != 0;
            handle_access_map.insert(
                hval,
                (
                    entry.GrantedAccess,
                    inheritable,
                    entry.Object as u64,
                    entry.ObjectTypeIndex,
                ),
            );
        }
    }

    let mut console_in_dup: Option<AutoHandle> = None;
    let mut console_out_dup: Option<AutoHandle> = None;

    for (&val, &slot) in &stdio_map {
        let mut backing_path = None;
        let mut offset = 0i64;
        let mut dup = HANDLE::default();
        let (granted, _, raw_obj, type_idx) = handle_access_map
            .get(&val)
            .copied()
            .unwrap_or((0xC000_0000, true, 0, 0));
        let mut emitted_pipe = false;

        if unsafe {
            DuplicateHandle(
                h_proc,
                HANDLE(val as usize as *mut c_void),
                GetCurrentProcess(),
                &mut dup,
                0,
                false,
                DUPLICATE_SAME_ACCESS,
            )
        }
        .is_ok()
            && !dup.is_invalid()
        {
            let ftype = unsafe { GetFileType(dup) };
            if ftype == FILE_TYPE_PIPE {
                if let Some(pinfo) = inspect_pipe_handle_nonblocking(h_proc, val, dup, granted) {
                    let obj_id = if type_idx != 0 {
                        dedup.resolve(raw_obj, type_idx, dup)
                    } else {
                        0
                    };
                    records.push(HandleRecord {
                        handle_value: val,
                        granted_access: granted,
                        inheritable: true,
                        kernel_object_id: obj_id,
                        detail: HandleDetail::PipeChannel {
                            channel_name: pinfo.channel_name,
                            is_server_end: pinfo.is_server_end,
                            can_read: pinfo.can_read,
                            can_write: pinfo.can_write,
                            is_message_mode: pinfo.is_message_mode,
                            buffer_size: pinfo.buffer_size,
                            std_slot: Some(slot),
                            unread_bytes: pinfo.unread_bytes,
                        },
                    });
                    emitted_pipe = true;
                }
                unsafe {
                    let _ = CloseHandle(dup);
                }
            } else if ftype == FILE_TYPE_DISK {
                let _auto = AutoHandle(dup);
                let mut wbuf = [0u16; 1024];
                let n = unsafe { GetFinalPathNameByHandleW(dup, &mut wbuf, FILE_NAME_NORMALIZED) };
                if n > 0 && (n as usize) < wbuf.len() {
                    backing_path =
                        Some(strip_nt_prefix(&String::from_utf16_lossy(&wbuf[..n as usize])));
                    let _ = unsafe { SetFilePointerEx(dup, 0, Some(&mut offset), FILE_CURRENT) };
                }
            } else if ftype == FILE_TYPE_CHAR {
                match slot {
                    StdSlot::Stdin => console_in_dup = Some(AutoHandle(dup)),
                    StdSlot::Stdout => console_out_dup = Some(AutoHandle(dup)),
                    StdSlot::Stderr => unsafe {
                        let _ = CloseHandle(dup);
                    },
                }
            } else {
                unsafe {
                    let _ = CloseHandle(dup);
                }
            }
        }

        if !emitted_pipe {
            records.push(HandleRecord {
                handle_value: val,
                granted_access: granted,
                inheritable: true,
                kernel_object_id: 0,
                detail: HandleDetail::StdStream {
                    slot,
                    backing_path,
                    offset,
                },
            });
        }
    }

    let console_state = capture_console_state_from_stdio(
        console_in_dup.as_ref().map(|a| a.0),
        console_out_dup.as_ref().map(|a| a.0),
    );
    drop(console_in_dup);
    drop(console_out_dup);

    let mut ledger_by_val = HashMap::new();
    let mut iocp_by_val: HashMap<u64, u32> = HashMap::new();
    let mut winsock_by_val: HashMap<u64, LedgerWinsockSocket> = HashMap::new();
    let mut pipes_by_val: HashMap<u64, LedgerNamedPipe> = HashMap::new();
    let mut wait_pkt_set: HashSet<u64> = HashSet::new();
    let mut control_pipe_set: HashSet<u64> = HashSet::new();
    let mut timer_periods_by_val: HashMap<u64, i32> = HashMap::new();
    let mut timer_manual_by_val: HashMap<u64, bool> = HashMap::new();
    let mapped_views: &[LedgerMappedSectionView] = runtime_state
        .map(|s| s.mapped_section_views.as_slice())
        .unwrap_or(&[]);

    for ps in probed_sockets {
        winsock_by_val.insert(ps.handle_value, ps.clone());
    }

    if let Some(st) = runtime_state {
        for obj in &st.sync_objects {
            ledger_by_val.insert(obj.handle_value, obj.clone());
        }
        for p in &st.iocp_ports {
            iocp_by_val.insert(p.handle_value, p.concurrent_threads);
        }
        for s in &st.winsock_sockets {
            winsock_by_val.insert(s.handle_value, s.clone());
        }
        for np in &st.named_pipes {
            pipes_by_val.insert(np.handle_value, np.clone());
        }
        for wp in &st.wait_packets {
            if wp.packet_handle != 0 {
                wait_pkt_set.insert(wp.packet_handle);
            }
        }
        for &ch in &st.control_pipe_handles {
            if ch != 0 {
                control_pipe_set.insert(ch);
            }
        }
        for &(th, per) in &st.timer_periods {
            timer_periods_by_val.insert(th, per);
        }
        for &(th, mr) in &st.timer_manual_reset {
            timer_manual_by_val.insert(th, mr);
        }
    }

    let mut type_cache: HashMap<u16, String> = HashMap::new();
    let mut section_blobs_by_id: HashMap<u64, SharedSectionBlobRecord> = HashMap::new();
    let mut section_handle_to_obj_id: HashMap<u64, u64> = HashMap::new();

    for entry in entries {
        if entry.UniqueProcessId != pid as usize {
            continue;
        }
        let hval = entry.HandleValue as u64;
        if stdio_map.contains_key(&hval) || wait_pkt_set.contains(&hval) {
            continue;
        }
        let inheritable = (entry.HandleAttributes & 0x02) != 0;

        if let Some(ws) = winsock_by_val.remove(&hval) {
            records.push(HandleRecord {
                handle_value: hval,
                granted_access: entry.GrantedAccess,
                inheritable,
                kernel_object_id: 0,
                detail: HandleDetail::WinsockSocket {
                    af: ws.af,
                    sock_type: ws.sock_type,
                    protocol: ws.protocol,
                    wsa_flags: ws.wsa_flags,
                    reuse_addr: ws.reuse_addr,
                    tcp_nodelay: ws.tcp_nodelay,
                    ipv6_v6only: ws.ipv6_v6only,
                    bound_sockaddr: ws.bound_sockaddr,
                    listening_backlog: ws.listening_backlog,
                    peer_sockaddr: ws.peer_sockaddr,
                    is_accepted_peer: ws.is_accepted_peer,
                    non_blocking: ws.non_blocking,
                    unread_recv_bytes: ws.unread_recv_bytes,
                    escrow_id: ws.escrow_id,
                },
            });
            continue;
        }

        let mut dup = HANDLE::default();
        let dup_ok = unsafe {
            DuplicateHandle(
                h_proc,
                HANDLE(hval as usize as *mut c_void),
                GetCurrentProcess(),
                &mut dup,
                0,
                false,
                DUPLICATE_SAME_ACCESS,
            )
        }
        .is_ok();
        if !dup_ok || dup.is_invalid() {
            if let Some(np) = pipes_by_val.remove(&hval) {
                records.push(HandleRecord {
                    handle_value: hval,
                    granted_access: entry.GrantedAccess,
                    inheritable,
                    kernel_object_id: 0,
                    detail: HandleDetail::NamedPipeEndpoint {
                        full_pipe_name: np.full_pipe_name,
                        is_server: np.is_server,
                        open_mode: np.open_mode,
                        pipe_mode: np.pipe_mode,
                        max_instances: np.max_instances,
                        out_buffer_size: np.out_buffer_size,
                        in_buffer_size: np.in_buffer_size,
                    },
                });
            }
            continue;
        }
        let _guard = AutoHandle(dup);

        if control_pipe_set.contains(&hval) {
            let tname = if let Some(cached) = type_cache.get(&entry.ObjectTypeIndex) {
                cached.clone()
            } else if let Some(queried) = query_object_string_sync(dup, 2) {
                type_cache.insert(entry.ObjectTypeIndex, queried.clone());
                queried
            } else {
                String::new()
            };
            if tname == "File" {
                continue;
            }
        }

        if let Some(conc) = iocp_by_val.remove(&hval) {
            let obj_id = dedup.resolve(entry.Object as u64, entry.ObjectTypeIndex, dup);
            records.push(HandleRecord {
                handle_value: hval,
                granted_access: entry.GrantedAccess,
                inheritable,
                kernel_object_id: obj_id,
                detail: HandleDetail::IoCompletion {
                    concurrent_threads: conc,
                },
            });
            continue;
        }

        if let Some(lobj) = ledger_by_val.remove(&hval) {
            let obj_id = dedup.resolve(entry.Object as u64, entry.ObjectTypeIndex, dup);
            match lobj.kind {
                LedgerObjectKind::Event => {
                    let mut info = EventBasicInformation::default();
                    let mut r = 0u32;
                    let signaled = if unsafe {
                        NtQueryEvent(
                            dup.0,
                            0,
                            &mut info as *mut _ as *mut c_void,
                            size_of::<EventBasicInformation>() as u32,
                            &mut r,
                        )
                    } == STATUS_SUCCESS
                    {
                        info.EventState != 0
                    } else {
                        lobj.initial_state != 0
                    };
                    records.push(HandleRecord {
                        handle_value: hval,
                        granted_access: entry.GrantedAccess,
                        inheritable,
                        kernel_object_id: obj_id,
                        detail: HandleDetail::Event {
                            object_name: short_object_name(&lobj.object_name),
                            manual_reset: lobj.manual_reset,
                            signaled,
                        },
                    });
                    continue;
                }
                LedgerObjectKind::Mutant => {
                    let mut info = MutantBasicInformation::default();
                    let mut r = 0u32;
                    let abandoned = unsafe {
                        NtQueryMutant(
                            dup.0,
                            0,
                            &mut info as *mut _ as *mut c_void,
                            size_of::<MutantBasicInformation>() as u32,
                            &mut r,
                        )
                    } == STATUS_SUCCESS
                        && info.AbandonedState != 0;
                    records.push(HandleRecord {
                        handle_value: hval,
                        granted_access: entry.GrantedAccess,
                        inheritable,
                        kernel_object_id: obj_id,
                        detail: HandleDetail::Mutant {
                            object_name: short_object_name(&lobj.object_name),
                            abandoned,
                        },
                    });
                    continue;
                }
                LedgerObjectKind::Semaphore => {
                    let mut info = SemaphoreBasicInformation::default();
                    let mut r = 0u32;
                    let (cur_c, max_c) = if unsafe {
                        NtQuerySemaphore(
                            dup.0,
                            0,
                            &mut info as *mut _ as *mut c_void,
                            size_of::<SemaphoreBasicInformation>() as u32,
                            &mut r,
                        )
                    } == STATUS_SUCCESS
                    {
                        (info.CurrentCount, info.MaximumCount)
                    } else {
                        (lobj.initial_state, lobj.max_count)
                    };
                    records.push(HandleRecord {
                        handle_value: hval,
                        granted_access: entry.GrantedAccess,
                        inheritable,
                        kernel_object_id: obj_id,
                        detail: HandleDetail::Semaphore {
                            object_name: short_object_name(&lobj.object_name),
                            current_count: cur_c,
                            maximum_count: max_c,
                        },
                    });
                    continue;
                }
                LedgerObjectKind::Section => {}
            }
        }

        let type_name = if let Some(cached) = type_cache.get(&entry.ObjectTypeIndex) {
            cached.clone()
        } else if let Some(queried) = query_object_string_sync(dup, 2) {
            type_cache.insert(entry.ObjectTypeIndex, queried.clone());
            queried
        } else {
            continue;
        };

        match type_name.as_str() {
            "IoCompletion" if runtime_state.is_none() => {
                let obj_id = dedup.resolve(entry.Object as u64, entry.ObjectTypeIndex, dup);
                records.push(HandleRecord {
                    handle_value: hval,
                    granted_access: entry.GrantedAccess,
                    inheritable,
                    kernel_object_id: obj_id,
                    detail: HandleDetail::IoCompletion {
                        concurrent_threads: 0,
                    },
                });
            }
            "File" => {
                let ftype = unsafe { GetFileType(dup) };
                if ftype == FILE_TYPE_PIPE {
                    if let Some(pinfo) =
                        inspect_pipe_handle_nonblocking(h_proc, hval, dup, entry.GrantedAccess)
                    {
                        let _ = pipes_by_val.remove(&hval);
                        let obj_id = dedup.resolve(entry.Object as u64, entry.ObjectTypeIndex, dup);
                        records.push(HandleRecord {
                            handle_value: hval,
                            granted_access: entry.GrantedAccess,
                            inheritable,
                            kernel_object_id: obj_id,
                            detail: HandleDetail::PipeChannel {
                                channel_name: pinfo.channel_name,
                                is_server_end: pinfo.is_server_end,
                                can_read: pinfo.can_read,
                                can_write: pinfo.can_write,
                                is_message_mode: pinfo.is_message_mode,
                                buffer_size: pinfo.buffer_size,
                                std_slot: None,
                                unread_bytes: pinfo.unread_bytes,
                            },
                        });
                    } else if let Some(np) = pipes_by_val.remove(&hval) {
                        records.push(HandleRecord {
                            handle_value: hval,
                            granted_access: entry.GrantedAccess,
                            inheritable,
                            kernel_object_id: 0,
                            detail: HandleDetail::NamedPipeEndpoint {
                                full_pipe_name: np.full_pipe_name,
                                is_server: np.is_server,
                                open_mode: np.open_mode,
                                pipe_mode: np.pipe_mode,
                                max_instances: np.max_instances,
                                out_buffer_size: np.out_buffer_size,
                                in_buffer_size: np.in_buffer_size,
                            },
                        });
                    }
                    continue;
                }
                if let Some(np) = pipes_by_val.remove(&hval) {
                    records.push(HandleRecord {
                        handle_value: hval,
                        granted_access: entry.GrantedAccess,
                        inheritable,
                        kernel_object_id: 0,
                        detail: HandleDetail::NamedPipeEndpoint {
                            full_pipe_name: np.full_pipe_name,
                            is_server: np.is_server,
                            open_mode: np.open_mode,
                            pipe_mode: np.pipe_mode,
                            max_instances: np.max_instances,
                            out_buffer_size: np.out_buffer_size,
                            in_buffer_size: np.in_buffer_size,
                        },
                    });
                    continue;
                }
                if ftype == FILE_TYPE_UNKNOWN {
                    if let Some(nt_dev) = query_object_string_sync(dup, 1) {
                        let lower_dev = nt_dev.to_ascii_lowercase();
                        if matches!(
                            lower_dev.as_str(),
                            r"\device\cng" | r"\device\ksecdd" | r"\device\nsi"
                        ) {
                            let obj_id =
                                dedup.resolve(entry.Object as u64, entry.ObjectTypeIndex, dup);
                            records.push(HandleRecord {
                                handle_value: hval,
                                granted_access: entry.GrantedAccess,
                                inheritable,
                                kernel_object_id: obj_id,
                                detail: HandleDetail::KernelDevice {
                                    nt_device_path: nt_dev,
                                },
                            });
                        }
                    }
                    continue;
                }
                if ftype != FILE_TYPE_DISK {
                    continue;
                }
                let mut wbuf = [0u16; 1024];
                let n = unsafe { GetFinalPathNameByHandleW(dup, &mut wbuf, FILE_NAME_NORMALIZED) };
                if n == 0 || (n as usize) >= wbuf.len() {
                    continue;
                }
                let path = strip_nt_prefix(&String::from_utf16_lossy(&wbuf[..n as usize]));
                let lower = path.to_ascii_lowercase().replace('/', "\\");
                if lower.ends_with(".dll")
                    || lower.ends_with(".exe")
                    || lower.ends_with(".nls")
                    || lower.ends_with(".mui")
                    || lower.ends_with(".diag.log")
                    || lower.contains(r":\windows\")
                    || lower.contains(r"\windhawk\")
                    || Path::new(&path).is_dir()
                {
                    continue;
                }
                let mut fmode = FileModeInformation::default();
                let mut iosb = IoStatusBlock::default();
                let mst = unsafe {
                    NtQueryInformationFile(
                        dup.0,
                        &mut iosb,
                        &mut fmode as *mut _ as *mut c_void,
                        size_of::<FileModeInformation>() as u32,
                        16,
                    )
                };
                let overlapped = nt_ok(mst) && (fmode.Mode & 0x0000_0030) == 0;
                let mut pos = 0i64;
                if !overlapped {
                    let _ = unsafe { SetFilePointerEx(dup, 0, Some(&mut pos), FILE_CURRENT) };
                }
                let append_only = (entry.GrantedAccess & 0x0000_0004) != 0
                    && (entry.GrantedAccess & 0x0000_0002) == 0;
                let obj_id = dedup.resolve(entry.Object as u64, entry.ObjectTypeIndex, dup);
                records.push(HandleRecord {
                    handle_value: hval,
                    granted_access: entry.GrantedAccess,
                    inheritable,
                    kernel_object_id: obj_id,
                    detail: HandleDetail::File {
                        win32_path: path,
                        offset: pos,
                        access: entry.GrantedAccess,
                        share_mode: (FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE).0,
                        append_only,
                        overlapped,
                    },
                });
            }
            "Process" => {
                if let Some(tpids) = tree_pids {
                    let target_pid = unsafe { GetProcessId(dup) };
                    if target_pid != 0 && target_pid != pid && tpids.contains(&target_pid) {
                        records.push(HandleRecord {
                            handle_value: hval,
                            granted_access: entry.GrantedAccess,
                            inheritable,
                            kernel_object_id: 0,
                            detail: HandleDetail::ChildProcess {
                                target_original_pid: target_pid,
                            },
                        });
                    }
                }
            }
            "Thread" => {
                let mut tbi: ThreadBasicInformation = unsafe { std::mem::zeroed() };
                let mut rlen = 0u32;
                let tst = unsafe {
                    NtQueryInformationThread(
                        dup.0,
                        0,
                        &mut tbi as *mut _ as *mut c_void,
                        size_of::<ThreadBasicInformation>() as u32,
                        &mut rlen,
                    )
                };
                if tst == STATUS_SUCCESS && (tbi.ClientId.UniqueProcess as u32) == pid {
                    let target_tid = tbi.ClientId.UniqueThread as u32;
                    if target_tid != 0 {
                        records.push(HandleRecord {
                            handle_value: hval,
                            granted_access: entry.GrantedAccess,
                            inheritable,
                            kernel_object_id: 0,
                            detail: HandleDetail::WorkerThread {
                                target_original_tid: target_tid,
                            },
                        });
                    }
                }
            }
            "Section" => {
                let mut sbi = SectionBasicInformation::default();
                let mut srlen = 0usize;
                let sq_ok = unsafe {
                    NtQuerySection(
                        dup.0,
                        0,
                        &mut sbi as *mut _ as *mut c_void,
                        size_of::<SectionBasicInformation>(),
                        &mut srlen,
                    )
                } == STATUS_SUCCESS;
                let true_size = if sq_ok && sbi.MaximumSize > 0 {
                    sbi.MaximumSize as u64
                } else {
                    0
                };
                let is_image_sec = sq_ok && (sbi.AllocationAttributes & 0x0100_0000) != 0;
                if is_image_sec || true_size == 0 || true_size > 256 * 1024 * 1024 {
                    continue;
                }
                let nt_name = query_object_string_sync(dup, 1).unwrap_or_default();
                let lower_s = nt_name.to_ascii_lowercase();
                if lower_s.ends_with(".dll")
                    || lower_s.ends_with(".exe")
                    || lower_s.ends_with(".nls")
                    || lower_s.contains("\\knowndlls\\")
                    || lower_s.contains("windhawk")
                    || lower_s.contains("wilerror")
                    || lower_s.contains("wilstaging")
                    || lower_s.contains("\\windows\\")
                    || lower_s.contains("windows_shell_global_counters")
                    || lower_s.contains("csrss")
                    || lower_s.contains("ntcr_")
                {
                    continue;
                }
                let qual_name = qualified_section_win32_name(&nt_name);
                let writable_access = (entry.GrantedAccess & 0x0002) != 0;
                let has_tracked_view = writable_access
                    && mapped_views
                        .iter()
                        .any(|v| v.section_handle == hval && (v.protect & (0x04 | 0x40)) != 0);
                let inheritable_shared =
                    inheritable && writable_access && tree_pids.map(|t| t.len() > 1).unwrap_or(false);
                if has_tracked_view || (!qual_name.is_empty() && writable_access) || inheritable_shared {
                    let obj_id = if !qual_name.is_empty() {
                        dedup.resolve_named_section(&qual_name)
                    } else {
                        dedup.resolve(entry.Object as u64, entry.ObjectTypeIndex, dup)
                    };
                    section_handle_to_obj_id.insert(hval, obj_id);
                    if !section_blobs_by_id.contains_key(&obj_id) {
                        let mapped = unsafe {
                            MapViewOfFile(dup, FILE_MAP_READ, 0, 0, true_size as usize)
                        };
                        if !mapped.Value.is_null() {
                            let bytes = unsafe {
                                std::slice::from_raw_parts(
                                    mapped.Value as *const u8,
                                    true_size as usize,
                                )
                                .to_vec()
                            };
                            unsafe {
                                let _ = UnmapViewOfFile(mapped);
                            }
                            section_blobs_by_id.insert(
                                obj_id,
                                SharedSectionBlobRecord {
                                    kernel_object_id: obj_id,
                                    object_name: qual_name.clone(),
                                    maximum_size: true_size,
                                    page_protect: PAGE_READWRITE.0,
                                    bytes,
                                },
                            );
                        }
                    }
                    records.push(HandleRecord {
                        handle_value: hval,
                        granted_access: entry.GrantedAccess,
                        inheritable,
                        kernel_object_id: obj_id,
                        detail: HandleDetail::Section {
                            object_name: qual_name,
                            maximum_size: true_size,
                            page_protect: PAGE_READWRITE.0,
                        },
                    });
                }
            }
            "Timer" | "IRTimer" => {
                if runtime_state.is_some() && (entry.GrantedAccess & 0x0010_0001) == 0 {
                    continue;
                }
                let name = query_object_string_sync(dup, 1).unwrap_or_default();
                let short = short_object_name(&name);
                let mut tinfo = TimerBasicInformation::default();
                let mut tr = 0u32;
                let (signaled, remaining_100ns) = if unsafe {
                    NtQueryTimer(
                        dup.0,
                        0,
                        &mut tinfo as *mut _ as *mut c_void,
                        size_of::<TimerBasicInformation>() as u32,
                        &mut tr,
                    )
                } == STATUS_SUCCESS
                {
                    (tinfo.TimerState != 0, tinfo.RemainingTime)
                } else {
                    (true, 0)
                };
                let period_ms = timer_periods_by_val.get(&hval).copied().unwrap_or(0);
                let default_manual = type_name != "IRTimer" && period_ms == 0;
                let manual_reset = timer_manual_by_val
                    .get(&hval)
                    .copied()
                    .unwrap_or(default_manual);
                let obj_id = dedup.resolve(entry.Object as u64, entry.ObjectTypeIndex, dup);
                records.push(HandleRecord {
                    handle_value: hval,
                    granted_access: entry.GrantedAccess,
                    inheritable,
                    kernel_object_id: obj_id,
                    detail: HandleDetail::WaitableTimer {
                        object_name: short,
                        manual_reset,
                        high_resolution: type_name == "IRTimer",
                        signaled,
                        remaining_100ns,
                        period_ms,
                    },
                });
            }
            "Event" => {
                let name = query_object_string_sync(dup, 1).unwrap_or_default();
                let short = short_object_name(&name);
                if short.starts_with("ntcr_") {
                    continue;
                }
                let inherited_tree_event =
                    inheritable && tree_pids.map(|t| t.len() > 1).unwrap_or(false);
                if runtime_state.is_none() || !short.is_empty() || inherited_tree_event {
                    let mut info = EventBasicInformation::default();
                    let mut r = 0u32;
                    let ok = unsafe {
                        NtQueryEvent(
                            dup.0,
                            0,
                            &mut info as *mut _ as *mut c_void,
                            size_of::<EventBasicInformation>() as u32,
                            &mut r,
                        )
                    } == STATUS_SUCCESS;
                    if ok {
                        let obj_id = dedup.resolve(entry.Object as u64, entry.ObjectTypeIndex, dup);
                        records.push(HandleRecord {
                            handle_value: hval,
                            granted_access: entry.GrantedAccess,
                            inheritable,
                            kernel_object_id: obj_id,
                            detail: HandleDetail::Event {
                                object_name: short,
                                manual_reset: info.EventType == 0,
                                signaled: info.EventState != 0,
                            },
                        });
                    }
                }
            }
            "Mutant" => {
                let name = query_object_string_sync(dup, 1).unwrap_or_default();
                let short = short_object_name(&name);
                if short.starts_with("ntcr_") {
                    continue;
                }
                let inherited_tree_mut =
                    inheritable && tree_pids.map(|t| t.len() > 1).unwrap_or(false);
                if runtime_state.is_none() || !short.is_empty() || inherited_tree_mut {
                    let mut info = MutantBasicInformation::default();
                    let mut r = 0u32;
                    let abandoned = unsafe {
                        NtQueryMutant(
                            dup.0,
                            0,
                            &mut info as *mut _ as *mut c_void,
                            size_of::<MutantBasicInformation>() as u32,
                            &mut r,
                        )
                    } == STATUS_SUCCESS
                        && info.AbandonedState != 0;
                    let obj_id = dedup.resolve(entry.Object as u64, entry.ObjectTypeIndex, dup);
                    records.push(HandleRecord {
                        handle_value: hval,
                        granted_access: entry.GrantedAccess,
                        inheritable,
                        kernel_object_id: obj_id,
                        detail: HandleDetail::Mutant {
                            object_name: short,
                            abandoned,
                        },
                    });
                }
            }
            "Semaphore" => {
                let name = query_object_string_sync(dup, 1).unwrap_or_default();
                let short = short_object_name(&name);
                let inherited_tree_sem =
                    inheritable && tree_pids.map(|t| t.len() > 1).unwrap_or(false);
                if runtime_state.is_none() || !short.is_empty() || inherited_tree_sem {
                    let mut info = SemaphoreBasicInformation::default();
                    let mut r = 0u32;
                    if unsafe {
                        NtQuerySemaphore(
                            dup.0,
                            0,
                            &mut info as *mut _ as *mut c_void,
                            size_of::<SemaphoreBasicInformation>() as u32,
                            &mut r,
                        )
                    } == STATUS_SUCCESS
                    {
                        let obj_id = dedup.resolve(entry.Object as u64, entry.ObjectTypeIndex, dup);
                        records.push(HandleRecord {
                            handle_value: hval,
                            granted_access: entry.GrantedAccess,
                            inheritable,
                            kernel_object_id: obj_id,
                            detail: HandleDetail::Semaphore {
                                object_name: short,
                                current_count: info.CurrentCount,
                                maximum_count: info.MaximumCount.max(1),
                            },
                        });
                    }
                }
            }
            "Key" if runtime_state.is_none() => {
                if let Some(nt_path) = query_object_string_sync(dup, 1) {
                    let low_k = nt_path.to_ascii_lowercase();
                    let is_os_internal_key = low_k == r"\registry\machine"
                        || low_k == r"\registry\user"
                        || low_k.contains(r"\control\nls")
                        || low_k.contains(r"\control\session manager")
                        || low_k.contains(r"\image file execution options")
                        || low_k.contains(r"\knowndlls")
                        || low_k.contains(r"\services\bam")
                        || low_k.contains(r"\appcompatflags")
                        || low_k.contains(r"\cryptography")
                        || low_k.contains(r"\timezoneinformation")
                        || low_k.contains(r"\international")
                        || low_k.contains(r"\muicache")
                        || low_k.contains(r"\windows nt\currentversion");
                    if !nt_path.is_empty() && !is_os_internal_key {
                        let obj_id = dedup.resolve(entry.Object as u64, entry.ObjectTypeIndex, dup);
                        records.push(HandleRecord {
                            handle_value: hval,
                            granted_access: entry.GrantedAccess,
                            inheritable,
                            kernel_object_id: obj_id,
                            detail: HandleDetail::RegistryKey {
                                nt_path,
                                access: entry.GrantedAccess,
                            },
                        });
                    }
                }
            }
            _ => {}
        }
    }

    let mut shared_section_views = Vec::new();
    for mv in mapped_views {
        if mv.view_base == 0 || mv.view_size == 0 {
            continue;
        }
        let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
        let got = unsafe {
            VirtualQueryEx(
                h_proc,
                Some(mv.view_base as usize as *const c_void),
                &mut mbi,
                size_of::<MEMORY_BASIC_INFORMATION>(),
            )
        };
        if got == 0
            || mbi.State != MEM_COMMIT
            || mbi.Type != MEM_MAPPED
            || (mbi.AllocationBase as u64) != mv.view_base
        {
            continue;
        }
        let actual_size = mv.view_size.max(mbi.RegionSize as u64);
        let eff_prot = if mv.protect != 0 {
            mv.protect
        } else {
            mbi.Protect.0
        };
        let is_writable_view = (eff_prot & (0x04 | 0x40)) != 0;
        if !is_writable_view {
            continue;
        }
        if let Some(&obj_id) = section_handle_to_obj_id.get(&mv.section_handle) {
            if section_blobs_by_id.contains_key(&obj_id) {
                shared_section_views.push(SharedSectionViewRecord {
                    kernel_object_id: obj_id,
                    section_handle_value: mv.section_handle,
                    view_base: mv.view_base,
                    view_size: actual_size,
                    file_offset: mv.file_offset,
                    protect: eff_prot,
                });
                continue;
            }
        }
        if actual_size <= 256 * 1024 * 1024 {
            let qual_sec_name = qualified_section_win32_name(&mv.section_name);
            let synth_id = if !qual_sec_name.is_empty() && mv.file_offset == 0 {
                dedup.resolve_named_section(&qual_sec_name)
            } else {
                dedup.alloc_synthetic_id()
            };
            let stored_name = if mv.file_offset == 0 {
                qual_sec_name
            } else {
                String::new()
            };
            if !section_blobs_by_id.contains_key(&synth_id) {
                let mut vbytes = vec![0u8; actual_size as usize];
                let mut r = 0usize;
                if unsafe {
                    ReadProcessMemory(
                        h_proc,
                        mv.view_base as usize as *const c_void,
                        vbytes.as_mut_ptr() as *mut c_void,
                        actual_size as usize,
                        Some(&mut r),
                    )
                }
                .is_ok()
                    && r == actual_size as usize
                {
                    section_blobs_by_id.insert(
                        synth_id,
                        SharedSectionBlobRecord {
                            kernel_object_id: synth_id,
                            object_name: stored_name,
                            maximum_size: actual_size,
                            page_protect: PAGE_READWRITE.0,
                            bytes: vbytes,
                        },
                    );
                }
            }
            if section_blobs_by_id.contains_key(&synth_id) {
                shared_section_views.push(SharedSectionViewRecord {
                    kernel_object_id: synth_id,
                    section_handle_value: 0,
                    view_base: mv.view_base,
                    view_size: actual_size,
                    file_offset: 0,
                    protect: eff_prot,
                });
            }
        }
    }

    let mut shared_sections: Vec<SharedSectionBlobRecord> =
        section_blobs_by_id.into_values().collect();
    shared_sections.sort_by_key(|s| s.kernel_object_id);

    Ok(HandleCaptureOutput {
        handles: records,
        shared_sections,
        shared_section_views,
        console_state,
    })
}

fn close_remote_handle(h_child: HANDLE, remote_val: u64) {
    let mut unused = HANDLE::default();
    unsafe {
        let _ = DuplicateHandle(
            h_child,
            HANDLE(remote_val as usize as *mut c_void),
            HANDLE::default(),
            &mut unused,
            0,
            false,
            DUPLICATE_CLOSE_SOURCE,
        );
    }
}

#[repr(C)]
#[derive(Default)]
struct ObjectBasicInformation {
    attributes: u32,
    granted_access: u32,
    handle_count: u32,
    pointer_count: u32,
    paged_pool_charge: u32,
    non_paged_pool_charge: u32,
    reserved: [u32; 3],
    name_info_size: u32,
    type_info_size: u32,
    security_descriptor_size: u32,
    creation_time: i64,
}

pub(crate) fn remote_slot_blocks_restore(h_child: HANDLE, remote_val: u64) -> bool {
    remote_slot_is_occupied(h_child, remote_val) && !can_displace_remote_slot(h_child, remote_val)
}

fn remote_slot_is_occupied(h_child: HANDLE, remote_val: u64) -> bool {
    let mut dup = HANDLE::default();
    let ok = unsafe {
        DuplicateHandle(
            h_child,
            HANDLE(remote_val as usize as *mut c_void),
            GetCurrentProcess(),
            &mut dup,
            0,
            false,
            DUPLICATE_SAME_ACCESS,
        )
    }
    .is_ok();
    if ok && !dup.is_invalid() {
        unsafe {
            let _ = CloseHandle(dup);
        }
        true
    } else {
        false
    }
}

fn can_displace_remote_slot(h_child: HANDLE, remote_val: u64) -> bool {
    let mut dup = HANDLE::default();
    let ok = unsafe {
        DuplicateHandle(
            h_child,
            HANDLE(remote_val as usize as *mut c_void),
            GetCurrentProcess(),
            &mut dup,
            0,
            false,
            DUPLICATE_SAME_ACCESS,
        )
    }
    .is_ok();
    if !ok || dup.is_invalid() {
        return false;
    }
    let _auto = AutoHandle(dup);

    let mut basic = ObjectBasicInformation::default();
    let mut ret_len = 0u32;
    let st = unsafe {
        NtQueryObject(
            dup.0,
            0,
            &mut basic as *mut _ as *mut c_void,
            size_of::<ObjectBasicInformation>() as u32,
            &mut ret_len,
        )
    };
    if st == STATUS_SUCCESS && (basic.attributes & 0x0000_0001) != 0 {
        return false;
    }

    if let Some(type_name) = query_object_string_sync(dup, 2) {
        if matches!(
            type_name.as_str(),
            "ALPC Port" | "TpWorkerFactory" | "IoCompletion"
        ) {
            return false;
        }
        if type_name != "File" {
            if let Some(obj_name) = query_object_string_sync(dup, 1) {
                if obj_name.contains("ntcr_") {
                    return false;
                }
            }
        }
    }
    true
}

fn dup_to_exact_slot(
    h_child: HANDLE,
    local_handle: HANDLE,
    desired_val: u64,
    inheritable: bool,
    spacers: &mut Vec<u64>,
) -> Option<u64> {
    if desired_val == 0 || desired_val > 0x10_0000 {
        return None;
    }

    if let Some(pos) = spacers.iter().position(|&x| x == desired_val) {
        spacers.swap_remove(pos);
        close_remote_handle(h_child, desired_val);
    } else if remote_slot_is_occupied(h_child, desired_val) {
        if can_displace_remote_slot(h_child, desired_val) {
            close_remote_handle(h_child, desired_val);
        } else {
            return None;
        }
    }

    for _ in 0..4096 {
        let mut got = HANDLE::default();
        let ok = unsafe {
            DuplicateHandle(
                GetCurrentProcess(),
                local_handle,
                h_child,
                &mut got,
                0,
                inheritable,
                DUPLICATE_SAME_ACCESS,
            )
        }
        .is_ok();
        if !ok {
            break;
        }
        let gval = got.0 as u64;
        if gval == desired_val {
            return Some(desired_val);
        }
        spacers.push(gval);
    }

    None
}

pub fn replace_remote_handle_slot(
    h_target_proc: HANDLE,
    local_handle: HANDLE,
    desired_val: u64,
    inheritable: bool,
) -> bool {
    close_remote_handle(h_target_proc, desired_val);
    let mut spacers = Vec::new();
    let ok = dup_to_exact_slot(
        h_target_proc,
        local_handle,
        desired_val,
        inheritable,
        &mut spacers,
    )
    .is_some();
    for sp in spacers {
        close_remote_handle(h_target_proc, sp);
    }
    ok
}

fn to_wide(s: &str) -> Vec<u16> {
    std::ffi::OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn load_overlay_tombstones(overlay_dir: &Path) -> BTreeSet<String> {
    let fname = overlay_dir
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("overlay");
    let tf = overlay_dir
        .parent()
        .unwrap_or(overlay_dir)
        .join(format!(".{fname}.ntcr_tombstones"));
    let Ok(txt) = std::fs::read_to_string(tf) else {
        return BTreeSet::new();
    };
    txt.lines()
        .map(|s| {
            s.trim_matches(['\\', '/'])
                .replace('/', "\\")
                .to_ascii_lowercase()
        })
        .filter(|s| !s.is_empty())
        .collect()
}

fn tombstone_covers_rel_path(tombstones: &BTreeSet<String>, rel_key: &str) -> bool {
    let mut cur = rel_key;
    loop {
        if tombstones.contains(cur) {
            return true;
        }
        match cur.rfind('\\') {
            Some(pos) if pos > 0 => cur = &cur[..pos],
            _ => return false,
        }
    }
}

fn resolve_overlay_file_path(
    win32_path: &str,
    workspace_root: Option<&Path>,
    overlay_root: Option<&Path>,
    replay_orig_workspace: Option<&Path>,
    needs_write: bool,
) -> String {
    let mut clean_p = strip_nt_prefix(win32_path).replace('/', "\\");
    if let (Some(orig_ws), Some(ws)) = (replay_orig_workspace, workspace_root) {
        let clean_orig = strip_nt_prefix(&orig_ws.to_string_lossy()).replace('/', "\\");
        let orig_prefix = if clean_orig.ends_with('\\') {
            clean_orig.to_ascii_lowercase()
        } else {
            format!("{}\\", clean_orig.to_ascii_lowercase())
        };
        if clean_p.to_ascii_lowercase().starts_with(&orig_prefix) {
            let rel = clean_p[orig_prefix.len()..].trim_start_matches('\\');
            clean_p = ws.join(rel).to_string_lossy().to_string();
        }
    }

    let (Some(ws), Some(ov)) = (workspace_root, overlay_root) else {
        return clean_p;
    };
    let clean_ws = strip_nt_prefix(&ws.to_string_lossy()).replace('/', "\\");
    let ws_prefix = if clean_ws.ends_with('\\') {
        clean_ws.to_ascii_lowercase()
    } else {
        format!("{}\\", clean_ws.to_ascii_lowercase())
    };
    if !clean_p.to_ascii_lowercase().starts_with(&ws_prefix) {
        return clean_p;
    }
    let rel = clean_p[ws_prefix.len()..].trim_start_matches('\\');
    if rel.is_empty() {
        return clean_p;
    }
    let tombstones = load_overlay_tombstones(ov);
    let rel_key = rel.to_ascii_lowercase();
    let dst = ov.join(rel);
    if tombstone_covers_rel_path(&tombstones, &rel_key) && !dst.exists() {
        return dst.to_string_lossy().to_string();
    }
    if needs_write {
        if let Some(parent) = dst.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if !dst.exists() && Path::new(&clean_p).is_file() {
            for attempt in 0..12 {
                if std::fs::copy(&clean_p, &dst).is_ok() {
                    break;
                }
                if attempt < 11 {
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
        }
        return dst.to_string_lossy().to_string();
    }
    if dst.exists() {
        dst.to_string_lossy().to_string()
    } else {
        clean_p
    }
}

pub fn open_local_for_detail(
    detail: &HandleDetail,
    workspace_root: Option<&Path>,
    overlay_root: Option<&Path>,
    replay_orig_workspace: Option<&Path>,
) -> Option<HANDLE> {
    match detail {
        HandleDetail::File {
            win32_path,
            offset,
            access,
            share_mode,
            append_only,
            overlapped,
        } => {
            const WRITE_MASK: u32 =
                0x0000_0002 | 0x0000_0004 | 0x0000_0100 | 0x4000_0000 | 0x1000_0000;
            let wants_write = (*access & WRITE_MASK) != 0 || *append_only;
            let effective_path = resolve_overlay_file_path(
                win32_path,
                workspace_root,
                overlay_root,
                replay_orig_workspace,
                wants_write,
            );
            let w = to_wide(&effective_path);
            let share = if *share_mode != 0 {
                windows::Win32::Storage::FileSystem::FILE_SHARE_MODE(*share_mode)
            } else {
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE
            };
            let desired = if *append_only {
                0x0000_0004 | FILE_GENERIC_READ.0
            } else if wants_write {
                (FILE_GENERIC_READ | FILE_GENERIC_WRITE).0
            } else {
                FILE_GENERIC_READ.0
            };
            let flags = if *overlapped {
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OVERLAPPED
            } else {
                FILE_ATTRIBUTE_NORMAL
            };
            let mut opened: Option<HANDLE> = None;
            for attempt in 0..15 {
                let try_open = |sh: windows::Win32::Storage::FileSystem::FILE_SHARE_MODE| {
                    unsafe {
                        CreateFileW(
                            PCWSTR(w.as_ptr()),
                            desired,
                            sh,
                            None,
                            OPEN_EXISTING,
                            flags,
                            None,
                        )
                    }
                    .or_else(|e| {
                        if wants_write {
                            unsafe {
                                CreateFileW(
                                    PCWSTR(w.as_ptr()),
                                    desired,
                                    sh,
                                    None,
                                    OPEN_ALWAYS,
                                    flags,
                                    None,
                                )
                            }
                        } else {
                            Err(e)
                        }
                    })
                };
                if let Ok(cand) =
                    try_open(share).or_else(|_| try_open(FILE_SHARE_READ | FILE_SHARE_WRITE))
                {
                    if !cand.is_invalid() {
                        opened = Some(cand);
                        break;
                    }
                }
                if attempt < 14 {
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
            let h = opened?;
            if !*overlapped || *offset != 0 {
                let _ = unsafe { SetFilePointerEx(h, *offset, None, FILE_BEGIN) };
            }
            Some(h)
        }
        HandleDetail::IoCompletion { concurrent_threads } => {
            let mut raw: *mut c_void = null_mut();
            let st = unsafe {
                NtCreateIoCompletion(&mut raw, 0x001F_0003, null_mut(), *concurrent_threads)
            };
            if nt_ok(st) && !raw.is_null() {
                Some(HANDLE(raw))
            } else {
                None
            }
        }
        HandleDetail::KernelDevice { nt_device_path } => {
            let mut w: Vec<u16> = nt_device_path.encode_utf16().collect();
            let byte_len = (w.len() * 2) as u16;
            let mut us = UnicodeString {
                Length: byte_len,
                MaximumLength: byte_len,
                Buffer: w.as_mut_ptr(),
            };
            let mut oa = ObjectAttributes {
                Length: size_of::<ObjectAttributes>() as u32,
                RootDirectory: null_mut(),
                ObjectName: &mut us,
                Attributes: 0x0000_0040,
                SecurityDescriptor: null_mut(),
                SecurityQualityOfService: null_mut(),
            };
            let mut iosb = IoStatusBlock::default();
            let mut raw: *mut c_void = null_mut();
            let mut st = unsafe { NtOpenFile(&mut raw, 0x0010_0003, &mut oa, &mut iosb, 7, 0) };
            if !nt_ok(st) || raw.is_null() {
                st = unsafe { NtOpenFile(&mut raw, 0x0010_0081, &mut oa, &mut iosb, 7, 0) };
            }
            if !nt_ok(st) || raw.is_null() {
                st = unsafe { NtOpenFile(&mut raw, 0x0010_0001, &mut oa, &mut iosb, 7, 0) };
            }
            if !nt_ok(st) || raw.is_null() {
                st = unsafe { NtOpenFile(&mut raw, 0x0010_0080, &mut oa, &mut iosb, 7, 0) };
            }
            if !nt_ok(st) || raw.is_null() {
                st = unsafe { NtOpenFile(&mut raw, 0x0010_0000, &mut oa, &mut iosb, 7, 0) };
            }
            if nt_ok(st) && !raw.is_null() {
                Some(HANDLE(raw))
            } else {
                None
            }
        }
        HandleDetail::NamedPipeEndpoint {
            full_pipe_name,
            is_server,
            open_mode,
            pipe_mode,
            max_instances,
            out_buffer_size,
            in_buffer_size,
        } => {
            if !*is_server {
                return None;
            }
            let w = to_wide(full_pipe_name);
            let h = unsafe {
                CreateNamedPipeW(
                    PCWSTR(w.as_ptr()),
                    FILE_FLAGS_AND_ATTRIBUTES(*open_mode),
                    NAMED_PIPE_MODE(*pipe_mode),
                    (*max_instances).clamp(1, 255),
                    *out_buffer_size,
                    *in_buffer_size,
                    0,
                    None,
                )
            };
            if !h.is_invalid() && !h.0.is_null() {
                Some(h)
            } else {
                None
            }
        }
        HandleDetail::Event {
            object_name,
            manual_reset,
            signaled,
        } => {
            if !object_name.is_empty() {
                let w = to_wide(object_name);
                if let Ok(h) = unsafe { OpenEventW(EVENT_ALL_ACCESS, false, PCWSTR(w.as_ptr())) } {
                    if !h.is_invalid() {
                        if *signaled {
                            let _ = unsafe { SetEvent(h) };
                        } else {
                            let _ = unsafe { ResetEvent(h) };
                        }
                        return Some(h);
                    }
                }
                let h =
                    unsafe { CreateEventW(None, *manual_reset, *signaled, PCWSTR(w.as_ptr())) }
                        .ok()?;
                Some(h)
            } else {
                let h =
                    unsafe { CreateEventW(None, *manual_reset, *signaled, PCWSTR::null()) }.ok()?;
                Some(h)
            }
        }
        HandleDetail::Mutant { object_name, .. } => {
            if !object_name.is_empty() {
                let w = to_wide(object_name);
                if let Ok(h) = unsafe { OpenMutexW(MUTEX_ALL_ACCESS, false, PCWSTR(w.as_ptr())) } {
                    if !h.is_invalid() {
                        return Some(h);
                    }
                }
                unsafe { CreateMutexW(None, false, PCWSTR(w.as_ptr())) }.ok()
            } else {
                unsafe { CreateMutexW(None, false, PCWSTR::null()) }.ok()
            }
        }
        HandleDetail::Semaphore {
            object_name,
            current_count,
            maximum_count,
        } => {
            let max_c = (*maximum_count).max(1);
            let cur_c = (*current_count).clamp(0, max_c);
            if !object_name.is_empty() {
                let w = to_wide(object_name);
                if let Ok(h) =
                    unsafe { OpenSemaphoreW(SEMAPHORE_ALL_ACCESS, false, PCWSTR(w.as_ptr())) }
                {
                    if !h.is_invalid() {
                        return Some(h);
                    }
                }
                unsafe { CreateSemaphoreW(None, cur_c, max_c, PCWSTR(w.as_ptr())) }.ok()
            } else {
                let h = unsafe { CreateSemaphoreW(None, 0, max_c, PCWSTR::null()) }.ok()?;
                if cur_c > 0 {
                    let _ = unsafe { ReleaseSemaphore(h, cur_c, None) };
                }
                Some(h)
            }
        }
        HandleDetail::WaitableTimer {
            object_name,
            manual_reset,
            high_resolution,
            signaled,
            remaining_100ns,
            period_ms,
        } => {
            const TIMER_ALL_ACCESS_MASK: u32 = 0x001F_0003;
            const FLAG_MANUAL_RESET: u32 = 0x0000_0001;
            const FLAG_HIGH_RES: u32 = 0x0000_0002;
            let base_flags = if *manual_reset { FLAG_MANUAL_RESET } else { 0 };
            let flags = base_flags | if *high_resolution { FLAG_HIGH_RES } else { 0 };
            let raw = if !object_name.is_empty() {
                let w = to_wide(object_name);
                let opened = unsafe { OpenWaitableTimerW(TIMER_ALL_ACCESS_MASK, 0, w.as_ptr()) };
                if !opened.is_null() {
                    opened
                } else {
                    let created = unsafe {
                        CreateWaitableTimerExW(
                            std::ptr::null(),
                            w.as_ptr(),
                            flags,
                            TIMER_ALL_ACCESS_MASK,
                        )
                    };
                    if !created.is_null() {
                        created
                    } else {
                        unsafe {
                            CreateWaitableTimerExW(
                                std::ptr::null(),
                                w.as_ptr(),
                                base_flags,
                                TIMER_ALL_ACCESS_MASK,
                            )
                        }
                    }
                }
            } else {
                let created = unsafe {
                    CreateWaitableTimerExW(
                        std::ptr::null(),
                        std::ptr::null(),
                        flags,
                        TIMER_ALL_ACCESS_MASK,
                    )
                };
                if !created.is_null() {
                    created
                } else {
                    unsafe {
                        CreateWaitableTimerExW(
                            std::ptr::null(),
                            std::ptr::null(),
                            base_flags,
                            TIMER_ALL_ACCESS_MASK,
                        )
                    }
                }
            };
            if raw.is_null() {
                return None;
            }
            let per = (*period_ms).max(0);
            if *signaled {
                let due_now: i64 = -10;
                let ok = unsafe {
                    SetWaitableTimer(
                        raw,
                        &due_now,
                        per,
                        std::ptr::null(),
                        std::ptr::null(),
                        0,
                    )
                };
                if ok == 0 {
                    unsafe {
                        let _ = CloseHandle(HANDLE(raw));
                    }
                    return None;
                }
            } else if *remaining_100ns > 0 && *remaining_100ns < 0x4000_0000_0000_0000 {
                let due_rem: i64 = -(*remaining_100ns);
                let ok = unsafe {
                    SetWaitableTimer(
                        raw,
                        &due_rem,
                        per,
                        std::ptr::null(),
                        std::ptr::null(),
                        0,
                    )
                };
                if ok == 0 {
                    unsafe {
                        let _ = CloseHandle(HANDLE(raw));
                    }
                    return None;
                }
            } else if per > 0 {
                let due_per: i64 = -(per as i64).saturating_mul(10_000);
                let ok = unsafe {
                    SetWaitableTimer(
                        raw,
                        &due_per,
                        per,
                        std::ptr::null(),
                        std::ptr::null(),
                        0,
                    )
                };
                if ok == 0 {
                    unsafe {
                        let _ = CloseHandle(HANDLE(raw));
                    }
                    return None;
                }
            }
            Some(HANDLE(raw))
        }
        HandleDetail::Section {
            object_name,
            maximum_size,
            page_protect,
        } => {
            let sz = (*maximum_size).max(4096);
            let prot = if *page_protect == 0 {
                PAGE_READWRITE
            } else {
                PAGE_PROTECTION_FLAGS(*page_protect)
            };
            if !object_name.is_empty() {
                let w = to_wide(object_name);
                if let Ok(h) =
                    unsafe { OpenFileMappingW(FILE_MAP_ALL_ACCESS.0, false, PCWSTR(w.as_ptr())) }
                {
                    if !h.is_invalid() {
                        return Some(h);
                    }
                }
                if let Ok(h) = unsafe {
                    CreateFileMappingW(
                        INVALID_HANDLE_VALUE,
                        None,
                        prot,
                        (sz >> 32) as u32,
                        (sz & 0xFFFF_FFFF) as u32,
                        PCWSTR(w.as_ptr()),
                    )
                } {
                    if !h.is_invalid() {
                        return Some(h);
                    }
                }
                let short = short_object_name(object_name);
                let w_local = to_wide(&format!("Local\\{short}"));
                unsafe {
                    CreateFileMappingW(
                        INVALID_HANDLE_VALUE,
                        None,
                        prot,
                        (sz >> 32) as u32,
                        (sz & 0xFFFF_FFFF) as u32,
                        PCWSTR(w_local.as_ptr()),
                    )
                }
                .ok()
            } else {
                unsafe {
                    CreateFileMappingW(
                        INVALID_HANDLE_VALUE,
                        None,
                        prot,
                        (sz >> 32) as u32,
                        (sz & 0xFFFF_FFFF) as u32,
                        PCWSTR::null(),
                    )
                }
                .ok()
            }
        }
        HandleDetail::RegistryKey { nt_path, .. } => {
            let upper = nt_path.to_ascii_uppercase();
            let (root, sub): (HKEY, &str) = if upper == r"\REGISTRY\MACHINE" {
                (HKEY_LOCAL_MACHINE, "")
            } else if upper == r"\REGISTRY\USER" {
                (HKEY_USERS, "")
            } else if let Some(r) = upper.strip_prefix(r"\REGISTRY\MACHINE\") {
                (HKEY_LOCAL_MACHINE, &nt_path[nt_path.len() - r.len()..])
            } else if let Some(r) = upper.strip_prefix(r"\REGISTRY\USER\") {
                (HKEY_USERS, &nt_path[nt_path.len() - r.len()..])
            } else {
                return None;
            };
            let w = to_wide(sub);
            let mut hk = HKEY::default();
            if unsafe { RegOpenKeyExW(root, PCWSTR(w.as_ptr()), 0, KEY_READ, &mut hk) }.is_ok()
                && !hk.is_invalid()
            {
                Some(HANDLE(hk.0))
            } else {
                None
            }
        }
        _ => None,
    }
}

pub fn reconstruct_handles_exact(
    h_child: HANDLE,
    saved: &[HandleRecord],
    wait_packets: &[WaitCompletionPacketRecord],
    workspace_root: Option<&Path>,
    overlay_root: Option<&Path>,
    replay_orig_workspace: Option<&Path>,
    strict_fidelity: bool,
) -> Result<HandleRestoreReport> {
    reconstruct_handles_exact_ext(
        h_child,
        0,
        true,
        false,
        saved,
        wait_packets,
        workspace_root,
        overlay_root,
        replay_orig_workspace,
        strict_fidelity,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn reconstruct_handles_exact_ext(
    h_child: HANDLE,
    original_pid: u32,
    runtime_instrumented: bool,
    is_tree_restore: bool,
    saved: &[HandleRecord],
    wait_packets: &[WaitCompletionPacketRecord],
    workspace_root: Option<&Path>,
    overlay_root: Option<&Path>,
    replay_orig_workspace: Option<&Path>,
    strict_fidelity: bool,
    prebuilt: Option<&PrebuiltTreeResources>,
) -> Result<HandleRestoreReport> {
    let mut spacers: Vec<u64> = Vec::new();
    let mut report = HandleRestoreReport {
        total_saved: saved.len(),
        ..Default::default()
    };

    let peb = query_peb_address(h_child).unwrap_or(0);
    let params = if peb != 0 {
        read_remote_u64(h_child, peb + 0x20).unwrap_or(0)
    } else {
        0
    };

    let mut fresh_stdio: HashMap<u64, AutoHandle> = HashMap::new();
    let mut orig_fresh_stdio_val: HashMap<u64, u64> = HashMap::new();
    if params != 0 {
        for off in [0x20u64, 0x28, 0x30] {
            let fval = read_remote_u64(h_child, params + off).unwrap_or(0);
            if fval != 0 && fval != u64::MAX {
                let mut local_dup = HANDLE::default();
                if unsafe {
                    DuplicateHandle(
                        h_child,
                        HANDLE(fval as usize as *mut c_void),
                        GetCurrentProcess(),
                        &mut local_dup,
                        0,
                        false,
                        DUPLICATE_SAME_ACCESS,
                    )
                }
                .is_ok()
                    && !local_dup.is_invalid()
                {
                    orig_fresh_stdio_val.insert(off, fval);
                    fresh_stdio.insert(off, AutoHandle(local_dup));
                }
            }
        }
    }
    let saved_slots: HashSet<u64> = saved
        .iter()
        .map(|r| r.handle_value)
        .chain(wait_packets.iter().map(|w| w.packet_handle))
        .filter(|&v| v != 0)
        .collect();
    let mut restored_stdio_val: HashMap<u64, u64> = HashMap::new();

    let mut sorted: Vec<&HandleRecord> = saved.iter().collect();
    sorted.sort_by_key(|r| r.handle_value);

    let mut stdio_pipe_channels: HashMap<String, u64> = HashMap::new();
    for rec in &sorted {
        if let HandleDetail::PipeChannel {
            channel_name,
            std_slot: Some(slot),
            ..
        } = &rec.detail
        {
            let norm = channel_name.trim_start_matches('\\').to_ascii_lowercase();
            if !norm.is_empty() {
                let param_off = match slot {
                    StdSlot::Stdin => 0x20u64,
                    StdSlot::Stdout => 0x28u64,
                    StdSlot::Stderr => 0x30u64,
                };
                stdio_pipe_channels.insert(norm, param_off);
            }
        }
    }

    let mut object_alias_pool: HashMap<u64, AutoHandle> = HashMap::new();

    for rec in sorted {
        if let HandleDetail::PipeChannel {
            channel_name,
            is_server_end,
            can_read,
            can_write,
            is_message_mode,
            buffer_size,
            std_slot,
            ..
        } = &rec.detail
        {
            if let Some(pre_h) =
                prebuilt.and_then(|pb| pb.pipe_endpoints.get(&(original_pid, rec.handle_value)))
            {
                if let Some(placed) = dup_to_exact_slot(
                    h_child,
                    pre_h.0,
                    rec.handle_value,
                    rec.inheritable || std_slot.is_some(),
                    &mut spacers,
                ) {
                    if let Some(slot) = std_slot {
                        if params != 0 {
                            let param_off = match slot {
                                StdSlot::Stdin => 0x20u64,
                                StdSlot::Stdout => 0x28u64,
                                StdSlot::Stderr => 0x30u64,
                            };
                            let bytes = placed.to_le_bytes();
                            unsafe {
                                let _ = WriteProcessMemory(
                                    h_child,
                                    (params + param_off) as usize as *const c_void,
                                    bytes.as_ptr() as *const c_void,
                                    8,
                                    None,
                                );
                            }
                            restored_stdio_val.insert(param_off, placed);
                        }
                    }
                    report.exact_restored += 1;
                } else {
                    report.failed_slots.push(rec.handle_value);
                }
                continue;
            }

            let norm_ch = channel_name.trim_start_matches('\\').to_ascii_lowercase();
            let matched_stdio_off = std_slot
                .map(|slot| match slot {
                    StdSlot::Stdin => 0x20u64,
                    StdSlot::Stdout => 0x28u64,
                    StdSlot::Stderr => 0x30u64,
                })
                .or_else(|| stdio_pipe_channels.get(&norm_ch).copied());

            if let Some(param_off) = matched_stdio_off {
                if let Some(saved_dup) = fresh_stdio.get(&param_off) {
                    let fresh_std = if params != 0 {
                        read_remote_u64(h_child, params + param_off).unwrap_or(0)
                    } else {
                        0
                    };
                    if std_slot.is_some()
                        && fresh_std == rec.handle_value
                        && remote_slot_is_occupied(h_child, rec.handle_value)
                    {
                        restored_stdio_val.insert(param_off, rec.handle_value);
                        report.exact_restored += 1;
                        continue;
                    }
                    if let Some(placed) = dup_to_exact_slot(
                        h_child,
                        saved_dup.0,
                        rec.handle_value,
                        rec.inheritable || std_slot.is_some(),
                        &mut spacers,
                    ) {
                        if std_slot.is_some() && params != 0 {
                            let bytes = placed.to_le_bytes();
                            unsafe {
                                let _ = WriteProcessMemory(
                                    h_child,
                                    (params + param_off) as usize as *const c_void,
                                    bytes.as_ptr() as *const c_void,
                                    8,
                                    None,
                                );
                            }
                            restored_stdio_val.insert(param_off, placed);
                        }
                        report.exact_restored += 1;
                        continue;
                    }
                }
            }

            if *is_server_end
                && !norm_ch.starts_with("win32pipes.")
                && !norm_ch.starts_with("__anon_pipe_ccb_")
            {
                let base_pipe_name = channel_name
                    .trim_start_matches('\\')
                    .split("#ccb_")
                    .next()
                    .unwrap_or("");
                if !base_pipe_name.is_empty() {
                    let full = format!(r"\\.\pipe\{base_pipe_name}");
                    let w = to_wide(&full);
                    let pmode = if *is_message_mode {
                        PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT
                    } else {
                        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT
                    };
                    let h_srv = unsafe {
                        CreateNamedPipeW(
                            PCWSTR(w.as_ptr()),
                            PIPE_ACCESS_DUPLEX,
                            pmode,
                            255,
                            *buffer_size,
                            *buffer_size,
                            0,
                            None,
                        )
                    };
                    if !h_srv.is_invalid() && !h_srv.0.is_null() {
                        let _auto = AutoHandle(h_srv);
                        if dup_to_exact_slot(
                            h_child,
                            h_srv,
                            rec.handle_value,
                            rec.inheritable,
                            &mut spacers,
                        )
                        .is_some()
                        {
                            report.exact_restored += 1;
                            continue;
                        }
                    }
                }
            }

            let mut hr = HANDLE::default();
            let mut hw = HANDLE::default();
            if unsafe { CreatePipe(&mut hr, &mut hw, None, (*buffer_size).max(4096)) }.is_ok() {
                let chosen = if *can_write && !*can_read {
                    unsafe {
                        let _ = CloseHandle(hr);
                    }
                    AutoHandle(hw)
                } else {
                    unsafe {
                        let _ = CloseHandle(hw);
                    }
                    AutoHandle(hr)
                };
                if let Some(placed) = dup_to_exact_slot(
                    h_child,
                    chosen.0,
                    rec.handle_value,
                    rec.inheritable || std_slot.is_some(),
                    &mut spacers,
                ) {
                    if let Some(slot) = std_slot {
                        if params != 0 {
                            let param_off = match slot {
                                StdSlot::Stdin => 0x20u64,
                                StdSlot::Stdout => 0x28u64,
                                StdSlot::Stderr => 0x30u64,
                            };
                            let bytes = placed.to_le_bytes();
                            unsafe {
                                let _ = WriteProcessMemory(
                                    h_child,
                                    (params + param_off) as usize as *const c_void,
                                    bytes.as_ptr() as *const c_void,
                                    8,
                                    None,
                                );
                            }
                            restored_stdio_val.insert(param_off, placed);
                        }
                    }
                    report.exact_restored += 1;
                } else {
                    report.failed_slots.push(rec.handle_value);
                }
            } else {
                report.failed_slots.push(rec.handle_value);
            }
            continue;
        }

        if let HandleDetail::StdStream {
            slot,
            backing_path,
            offset,
        } = &rec.detail
        {
            if params == 0 {
                continue;
            }
            let param_off = match slot {
                StdSlot::Stdin => 0x20u64,
                StdSlot::Stdout => 0x28u64,
                StdSlot::Stderr => 0x30u64,
            };
            let fresh_std = read_remote_u64(h_child, params + param_off).unwrap_or(0);
            let mut local_std = HANDLE::default();
            let got_fresh = if let Some(saved_dup) = fresh_stdio.get(&param_off) {
                unsafe {
                    DuplicateHandle(
                        GetCurrentProcess(),
                        saved_dup.0,
                        GetCurrentProcess(),
                        &mut local_std,
                        0,
                        false,
                        DUPLICATE_SAME_ACCESS,
                    )
                }
                .is_ok()
            } else {
                false
            };

            let local_src = if got_fresh {
                Some(local_std)
            } else if let Some(path) = backing_path {
                let access_bits = if *slot == StdSlot::Stdin {
                    FILE_GENERIC_READ.0
                } else {
                    (FILE_GENERIC_READ | FILE_GENERIC_WRITE).0
                };
                open_local_for_detail(
                    &HandleDetail::File {
                        win32_path: path.clone(),
                        offset: *offset,
                        access: access_bits,
                        share_mode: 7,
                        append_only: false,
                        overlapped: false,
                    },
                    workspace_root,
                    overlay_root,
                    replay_orig_workspace,
                )
            } else {
                None
            };

            if let Some(h_local) = local_src {
                let _auto = AutoHandle(h_local);
                if fresh_std == rec.handle_value
                    && remote_slot_is_occupied(h_child, rec.handle_value)
                {
                    restored_stdio_val.insert(param_off, rec.handle_value);
                    report.exact_restored += 1;
                } else if let Some(placed) =
                    dup_to_exact_slot(h_child, h_local, rec.handle_value, true, &mut spacers)
                {
                    let bytes = placed.to_le_bytes();
                    unsafe {
                        let _ = WriteProcessMemory(
                            h_child,
                            (params + param_off) as usize as *const c_void,
                            bytes.as_ptr() as *const c_void,
                            8,
                            None,
                        );
                    }
                    restored_stdio_val.insert(param_off, placed);
                    report.exact_restored += 1;
                }
            }
            continue;
        }

        if matches!(rec.detail, HandleDetail::ChildProcess { .. }) && !is_tree_restore {
            if strict_fidelity {
                report.failed_slots.push(rec.handle_value);
                continue;
            }
        }

        if matches!(
            rec.detail,
            HandleDetail::WorkerThread { .. }
                | HandleDetail::WinsockSocket { .. }
                | HandleDetail::ChildProcess { .. }
        ) {
            if let Ok(pin_ev) = unsafe { CreateEventW(None, true, false, PCWSTR::null()) } {
                let _auto = AutoHandle(pin_ev);
                if dup_to_exact_slot(h_child, pin_ev, rec.handle_value, false, &mut spacers)
                    .is_some()
                {
                    report.exact_restored += 1;
                } else {
                    report.failed_slots.push(rec.handle_value);
                }
            } else {
                report.failed_slots.push(rec.handle_value);
            }
            continue;
        }

        if let HandleDetail::WaitableTimer {
            signaled,
            remaining_100ns,
            ..
        } = &rec.detail
        {
            if !runtime_instrumented
                && !*signaled
                && *remaining_100ns > 0
                && *remaining_100ns < 0x4000_0000_0000_0000
            {
                report.approximated_timers += 1;
            }
        }

        if rec.kernel_object_id != 0 {
            if let Some(shared_master) =
                prebuilt.and_then(|pb| pb.shared_objects.get(&rec.kernel_object_id))
            {
                if dup_to_exact_slot(
                    h_child,
                    shared_master.0,
                    rec.handle_value,
                    rec.inheritable,
                    &mut spacers,
                )
                .is_some()
                {
                    report.exact_restored += 1;
                    report.aliased_restored += 1;
                } else {
                    report.failed_slots.push(rec.handle_value);
                }
                continue;
            }

            if let Some(existing_master) = object_alias_pool.get(&rec.kernel_object_id) {
                if dup_to_exact_slot(
                    h_child,
                    existing_master.0,
                    rec.handle_value,
                    rec.inheritable,
                    &mut spacers,
                )
                .is_some()
                {
                    report.exact_restored += 1;
                    report.aliased_restored += 1;
                } else {
                    report.failed_slots.push(rec.handle_value);
                }
                continue;
            }
        }

        if let Some(h_local) = open_local_for_detail(
            &rec.detail,
            workspace_root,
            overlay_root,
            replay_orig_workspace,
        ) {
            let placed_ok = dup_to_exact_slot(
                h_child,
                h_local,
                rec.handle_value,
                rec.inheritable,
                &mut spacers,
            )
            .is_some();
            if placed_ok {
                report.exact_restored += 1;
                if rec.kernel_object_id != 0 {
                    object_alias_pool.insert(rec.kernel_object_id, AutoHandle(h_local));
                } else {
                    let _auto = AutoHandle(h_local);
                }
            } else {
                let _auto = AutoHandle(h_local);
                report.failed_slots.push(rec.handle_value);
            }
        } else {
            report.failed_slots.push(rec.handle_value);
        }
    }

    for wp in wait_packets {
        if wp.packet_handle != 0 {
            if let Ok(pin_ev) = unsafe { CreateEventW(None, true, false, PCWSTR::null()) } {
                let _auto = AutoHandle(pin_ev);
                if dup_to_exact_slot(h_child, pin_ev, wp.packet_handle, false, &mut spacers)
                    .is_none()
                {
                    report.failed_slots.push(wp.packet_handle);
                }
            } else {
                report.failed_slots.push(wp.packet_handle);
            }
        }
    }

    for sp in spacers {
        close_remote_handle(h_child, sp);
    }

    if params != 0 {
        let mut shared_relocated: HashMap<u64, u64> = HashMap::new();
        for (&off, &placed_val) in &restored_stdio_val {
            if let Some(&orig_val) = orig_fresh_stdio_val.get(&off) {
                shared_relocated.entry(orig_val).or_insert(placed_val);
            }
        }
        for off in [0x20u64, 0x28, 0x30] {
            if restored_stdio_val.contains_key(&off) {
                continue;
            }
            let Some(&orig_val) = orig_fresh_stdio_val.get(&off) else {
                continue;
            };
            let cur_val = read_remote_u64(h_child, params + off).unwrap_or(0);
            let needs_reloc = cur_val == 0
                || saved_slots.contains(&cur_val)
                || !remote_slot_is_occupied(h_child, cur_val);
            if !needs_reloc {
                shared_relocated.entry(orig_val).or_insert(cur_val);
                continue;
            }
            let new_val = if let Some(&existing) = shared_relocated.get(&orig_val) {
                Some(existing)
            } else if let Some(saved_dup) = fresh_stdio.get(&off) {
                let mut new_h = HANDLE::default();
                let ok = unsafe {
                    DuplicateHandle(
                        GetCurrentProcess(),
                        saved_dup.0,
                        h_child,
                        &mut new_h,
                        0,
                        true,
                        DUPLICATE_SAME_ACCESS,
                    )
                }
                .is_ok();
                if ok && !new_h.is_invalid() && !new_h.0.is_null() {
                    let v = new_h.0 as u64;
                    shared_relocated.insert(orig_val, v);
                    Some(v)
                } else {
                    None
                }
            } else {
                None
            };
            if let Some(placed) = new_val {
                let bytes = placed.to_le_bytes();
                unsafe {
                    let _ = WriteProcessMemory(
                        h_child,
                        (params + off) as usize as *const c_void,
                        bytes.as_ptr() as *const c_void,
                        8,
                        None,
                    );
                }
            }
        }
    }

    if strict_fidelity && (!report.failed_slots.is_empty() || report.approximated_timers > 0) {
        let failed_details: Vec<String> = report
            .failed_slots
            .iter()
            .map(|slot| {
                saved
                    .iter()
                    .find(|r| r.handle_value == *slot)
                    .map(|r| format!("0x{:x}={:?}", slot, r.detail))
                    .unwrap_or_else(|| format!("0x{:x}=wait_packet", slot))
            })
            .collect();
        bail!(
            "strict handle fidelity violation: failed_slots={:x?} ({:?}), approximated_timers={}",
            report.failed_slots,
            failed_details,
            report.approximated_timers
        );
    }

    Ok(report)
}

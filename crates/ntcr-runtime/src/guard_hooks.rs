use crate::arena::{is_in_reentrancy, ReentrancyGuard};
use ntcr_format::hex_digest;
use ntcr_ipc::{
    decode_frame, encode_frame, GuardPolicy, GuardToRuntimeMsg, PathAction, RuntimeToGuardMsg,
    SyscallKind, ENV_GUARD_PIPE, ENV_GUARD_TOKEN, ENV_INBOX_PATH, ENV_OVERLAY_ROOT,
    ENV_POLICY_FILE, ENV_POLICY_HASH, ENV_REPLAY_ORIG_WORKSPACE, ENV_WORKSPACE_ROOT,
};
use ntcr_sys::{IoStatusBlock, NtQueryObject, ObjectAttributes, UnicodeString, STATUS_ACCESS_DENIED};
use std::collections::BTreeSet;
use std::ffi::c_void;
use std::fs;
use std::os::windows::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};
use std::ptr::null_mut;
use std::sync::atomic::{AtomicBool, AtomicPtr, Ordering};
use std::sync::{Mutex, RwLock};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{CloseHandle, GENERIC_READ, GENERIC_WRITE, HANDLE};
use windows::Win32::Networking::WinSock::{SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6, WSAEACCES};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, GetFinalPathNameByHandleW, ReadFile, WriteFile, FILE_ATTRIBUTE_NORMAL,
    FILE_NAME_NORMALIZED, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows::Win32::System::Threading::{GetCurrentThreadId, Sleep};

const STATUS_OBJECT_NAME_NOT_FOUND_CODE: i32 = -1073741772;
const STATUS_OBJECT_NAME_COLLISION_CODE: i32 = -1073741771;

#[link(name = "kernel32")]
extern "system" {
    fn GetLongPathNameW(
        lpszShortPath: *const u16,
        lpszLongPath: *mut u16,
        cchBuffer: u32,
    ) -> u32;
}

fn try_get_long_path(p: &Path) -> Option<PathBuf> {
    let wide: Vec<u16> = p.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    let mut buf = [0u16; 1024];
    let len = unsafe { GetLongPathNameW(wide.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
    if len > 0 && (len as usize) < buf.len() {
        Some(PathBuf::from(String::from_utf16_lossy(&buf[..len as usize])))
    } else {
        None
    }
}

pub type NtCreateFileFn = unsafe extern "system" fn(
    *mut *mut c_void,
    u32,
    *mut ObjectAttributes,
    *mut IoStatusBlock,
    *mut i64,
    u32,
    u32,
    u32,
    u32,
    *mut c_void,
    u32,
) -> i32;

pub type NtOpenFileFn = unsafe extern "system" fn(
    *mut *mut c_void,
    u32,
    *mut ObjectAttributes,
    *mut IoStatusBlock,
    u32,
    u32,
) -> i32;

pub type NtDeleteFileFn = unsafe extern "system" fn(*mut ObjectAttributes) -> i32;

pub type NtQueryAttributesFileFn =
    unsafe extern "system" fn(*mut ObjectAttributes, *mut c_void) -> i32;

pub type NtQueryFullAttributesFileFn =
    unsafe extern "system" fn(*mut ObjectAttributes, *mut c_void) -> i32;

pub type NtQueryInformationByNameFn = unsafe extern "system" fn(
    *mut ObjectAttributes,
    *mut IoStatusBlock,
    *mut c_void,
    u32,
    u32,
) -> i32;

pub type NtSetInformationFileFn = unsafe extern "system" fn(
    *mut c_void,
    *mut IoStatusBlock,
    *mut c_void,
    u32,
    u32,
) -> i32;

pub type NtSetValueKeyFn = unsafe extern "system" fn(
    *mut c_void,
    *mut UnicodeString,
    u32,
    u32,
    *mut c_void,
    u32,
) -> i32;

pub type NtDeleteKeyFn = unsafe extern "system" fn(*mut c_void) -> i32;

pub type NtCreateUserProcessFn = unsafe extern "system" fn(
    *mut *mut c_void,
    *mut *mut c_void,
    u32,
    u32,
    *mut ObjectAttributes,
    *mut ObjectAttributes,
    u32,
    u32,
    *mut c_void,
    *mut c_void,
    *mut c_void,
) -> i32;

pub type WsConnectFn = unsafe extern "system" fn(usize, *const SOCKADDR, i32) -> i32;

pub type WsWsaConnectFn = unsafe extern "system" fn(
    usize,
    *const SOCKADDR,
    i32,
    *mut c_void,
    *mut c_void,
    *mut c_void,
    *mut c_void,
) -> i32;

pub static ORIG_NT_CREATE_FILE: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_NT_OPEN_FILE: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_NT_DELETE_FILE: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_NT_QUERY_ATTR_FILE: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_NT_QUERY_FULL_ATTR_FILE: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_NT_QUERY_INFO_BY_NAME: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_NT_SET_INFO_FILE: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_NT_SET_VALUE_KEY: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_NT_DELETE_KEY: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_NT_CREATE_USER_PROCESS: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_WS_CONNECT: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_WS_WSACONNECT: AtomicPtr<c_void> = AtomicPtr::new(null_mut());

static GUARD_ACTIVE: AtomicBool = AtomicBool::new(false);
static VIOLATION_FREEZE_LATCH: AtomicBool = AtomicBool::new(false);
static OVERLAY_OP_LOCK: Mutex<()> = Mutex::new(());

#[derive(Clone, Default)]
pub struct GuardRuntimeConfig {
    pub policy: GuardPolicy,
    pub policy_hash: String,
    pub guard_pipe: Option<String>,
    pub auth_token: String,
    pub workspace_root: Option<String>,
    pub replay_orig_workspace: Option<String>,
    pub overlay_root: Option<PathBuf>,
    pub inbox_path: Option<PathBuf>,
}

static CONFIG: RwLock<Option<GuardRuntimeConfig>> = RwLock::new(None);

struct LastErrorPreserve(u32);

impl LastErrorPreserve {
    #[inline]
    unsafe fn capture() -> Self {
        let err: u32;
        std::arch::asm!("mov {:e}, gs:[0x68]", out(reg) err, options(nostack, preserves_flags));
        Self(err)
    }
}

impl Drop for LastErrorPreserve {
    #[inline]
    fn drop(&mut self) {
        unsafe {
            std::arch::asm!("mov gs:[0x68], {:e}", in(reg) self.0, options(nostack, preserves_flags));
        }
    }
}

#[inline]
fn check_violation_latch() {
    if VIOLATION_FREEZE_LATCH.load(Ordering::Acquire) {
        loop {
            unsafe {
                Sleep(1000);
            }
        }
    }
}

fn load_cfg_from_env_strict() -> Result<(GuardRuntimeConfig, bool), &'static str> {
    let policy_file = std::env::var(ENV_POLICY_FILE).ok();
    let expected_hash = std::env::var(ENV_POLICY_HASH).ok();
    let guard_pipe = std::env::var(ENV_GUARD_PIPE).ok();
    let auth_token = std::env::var(ENV_GUARD_TOKEN).unwrap_or_default();
    let workspace_root = std::env::var(ENV_WORKSPACE_ROOT)
        .ok()
        .map(|s| normalize_win32_path(&s));
    let replay_orig_workspace = std::env::var(ENV_REPLAY_ORIG_WORKSPACE)
        .ok()
        .map(|s| normalize_win32_path(&s));
    let overlay_root = std::env::var(ENV_OVERLAY_ROOT)
        .ok()
        .map(|s| PathBuf::from(normalize_win32_path(&s)));
    let inbox_path = std::env::var(ENV_INBOX_PATH).ok().map(PathBuf::from);

    let (mut policy, policy_hash) = if let Some(ref pf) = policy_file {
        let bytes = fs::read(pf).map_err(|_| "unable to read NTCR_POLICY_FILE")?;
        let digest = hex_digest(blake3::hash(&bytes).as_bytes());
        if let Some(ref exp) = expected_hash {
            if !exp.is_empty() && !exp.eq_ignore_ascii_case(&digest) {
                return Err("NTCR_POLICY_FILE digest mismatch against NTCR_POLICY_HASH");
            }
        }
        let parsed: GuardPolicy =
            serde_json::from_slice(&bytes).map_err(|_| "invalid JSON in NTCR_POLICY_FILE")?;
        (parsed, digest)
    } else {
        (
            GuardPolicy {
                policy_id: "unconfigured".into(),
                file_rules: Vec::new(),
                registry_rules: Vec::new(),
                allow_outbound_network: true,
                allowed_endpoints: Vec::new(),
                allow_child_processes: true,
                max_rollbacks: 0,
                cow_workspace: None,
            },
            String::new(),
        )
    };
    for rule in &mut policy.file_rules {
        if !rule.path_prefix.trim().is_empty() {
            rule.path_prefix = normalize_win32_path(&rule.path_prefix);
        }
    }
    if let Some(ref mut cw) = policy.cow_workspace {
        if !cw.as_os_str().is_empty() {
            *cw = PathBuf::from(normalize_win32_path(&cw.to_string_lossy()));
        }
    }

    let has_any = policy_file.is_some()
        || guard_pipe.is_some()
        || overlay_root.is_some()
        || replay_orig_workspace.is_some();
    Ok((
        GuardRuntimeConfig {
            policy,
            policy_hash,
            guard_pipe,
            auth_token,
            workspace_root,
            replay_orig_workspace,
            overlay_root,
            inbox_path,
        },
        has_any,
    ))
}

pub fn init_guard_from_env() -> Result<(), &'static str> {
    let _guard = ReentrancyGuard::force_enter();
    VIOLATION_FREEZE_LATCH.store(false, Ordering::Release);
    let (cfg, has_any) = load_cfg_from_env_strict()?;
    if let Ok(mut slot) = CONFIG.write() {
        *slot = Some(cfg);
    }
    GUARD_ACTIVE.store(has_any, Ordering::Release);
    Ok(())
}

pub fn reinit_guard_post_restore() -> Result<(), &'static str> {
    let _guard = ReentrancyGuard::force_enter();
    VIOLATION_FREEZE_LATCH.store(false, Ordering::Release);
    let (cfg, has_any) = load_cfg_from_env_strict()?;
    if let Ok(mut slot) = CONFIG.write() {
        *slot = Some(cfg);
    }
    GUARD_ACTIVE.store(has_any, Ordering::Release);
    Ok(())
}

pub fn policy_needs_network_hook() -> bool {
    let _guard = ReentrancyGuard::force_enter();
    if let Ok(guard) = CONFIG.read() {
        if let Some(cfg) = guard.as_ref() {
            return !cfg.policy.allow_outbound_network || !cfg.policy.allowed_endpoints.is_empty();
        }
    }
    std::env::var_os(ENV_POLICY_FILE).is_some()
}

pub fn current_cfg() -> GuardRuntimeConfig {
    if let Ok(guard) = CONFIG.read() {
        if let Some(cfg) = guard.as_ref() {
            return cfg.clone();
        }
    }
    match load_cfg_from_env_strict() {
        Ok((cfg, _)) => cfg,
        Err(_) => GuardRuntimeConfig::default(),
    }
}

pub fn normalize_win32_path(raw: &str) -> String {
    let mut s = raw.trim().replace('/', "\\");
    if let Some(rest) = s.strip_prefix(r"\??\UNC\") {
        s = format!(r"\\{rest}");
    } else if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        s = format!(r"\\{rest}");
    } else if let Some(rest) = s.strip_prefix(r"\??\") {
        s = rest.to_string();
    } else if let Some(rest) = s.strip_prefix(r"\\?\") {
        s = rest.to_string();
    }

    let path = Path::new(&s);
    let mut normalized = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => normalized.push(p.as_os_str()),
            Component::RootDir => normalized.push("\\"),
            Component::CurDir => {}
            Component::ParentDir => {
                let _ = normalized.pop();
            }
            Component::Normal(part) => normalized.push(part),
        }
    }
    let out = normalized.to_string_lossy().to_string();
    if !out.contains('~') {
        return out;
    }
    let _reent = ReentrancyGuard::force_enter();
    let _err_guard = unsafe { LastErrorPreserve::capture() };
    let mut tail = Vec::new();
    let mut cur = normalized.as_path();
    loop {
        if let Some(mut long_base) = try_get_long_path(cur) {
            for part in tail.into_iter().rev() {
                long_base.push(part);
            }
            return long_base.to_string_lossy().to_string();
        }
        let Some(name) = cur.file_name() else {
            break;
        };
        let Some(parent) = cur.parent() else {
            break;
        };
        tail.push(name.to_os_string());
        cur = parent;
        if !cur.to_string_lossy().contains('~') {
            break;
        }
    }
    out
}

fn path_matches_prefix(candidate: &str, prefix: &str) -> bool {
    let c = normalize_win32_path(candidate).to_ascii_lowercase();
    let p = normalize_win32_path(prefix).to_ascii_lowercase();
    if p.is_empty() {
        return false;
    }
    if c == p {
        return true;
    }
    let with_sep = if p.ends_with('\\') {
        p
    } else {
        format!("{p}\\")
    };
    c.starts_with(&with_sep)
}

fn translate_replay_workspace(cfg: &GuardRuntimeConfig, win32_path: &str) -> (String, bool) {
    if let (Some(orig_ws), Some(new_ws)) = (&cfg.replay_orig_workspace, &cfg.workspace_root) {
        if !orig_ws.eq_ignore_ascii_case(new_ws) && path_matches_prefix(win32_path, orig_ws) {
            let norm = normalize_win32_path(win32_path);
            if norm.len() == orig_ws.len() {
                return (new_ws.clone(), true);
            }
            let rel = norm[orig_ws.len()..].trim_start_matches('\\');
            return (format!("{}\\{rel}", new_ws.trim_end_matches('\\')), true);
        }
    }
    (win32_path.to_string(), false)
}

fn is_pipe_or_device_path(raw: &str) -> bool {
    let lower = raw.to_ascii_lowercase();
    lower.starts_with(r"\device\namedpipe")
        || lower.starts_with(r"\\.\pipe\")
        || lower.starts_with(r"\??\pipe\")
        || lower.starts_with(r"\device\afd")
        || lower.starts_with(r"\device\con")
        || lower.ends_with("conin$")
        || lower.ends_with("conout$")
        || lower.ends_with(r"\nul")
        || lower == "nul"
}

unsafe fn extract_oa_win32_path(oa: *mut ObjectAttributes) -> Option<String> {
    if oa.is_null() {
        return None;
    }
    let us = (*oa).ObjectName;
    if us.is_null() || (*us).Buffer.is_null() || (*us).Length == 0 {
        return None;
    }
    let slice = std::slice::from_raw_parts((*us).Buffer, ((*us).Length / 2) as usize);
    let rel_or_abs = String::from_utf16_lossy(slice);
    if is_pipe_or_device_path(&rel_or_abs) {
        return None;
    }
    if !(*oa).RootDirectory.is_null() {
        if let Some(root) = handle_to_win32_path((*oa).RootDirectory) {
            let joined = format!(
                "{}\\{}",
                root.trim_end_matches('\\'),
                rel_or_abs.trim_start_matches('\\')
            );
            return Some(normalize_win32_path(&joined));
        }
    }
    Some(normalize_win32_path(&rel_or_abs))
}

unsafe fn handle_to_win32_path(h: *mut c_void) -> Option<String> {
    if h.is_null() {
        return None;
    }
    let mut buf = [0u16; 1024];
    let len = GetFinalPathNameByHandleW(HANDLE(h), &mut buf, FILE_NAME_NORMALIZED);
    if len == 0 || len as usize >= buf.len() {
        return None;
    }
    let raw = String::from_utf16_lossy(&buf[..len as usize]);
    if is_pipe_or_device_path(&raw) {
        return None;
    }
    Some(normalize_win32_path(&raw))
}

pub fn send_guard_rpc(pipe_name: &str, msg: &RuntimeToGuardMsg) -> Option<GuardToRuntimeMsg> {
    let wide: Vec<u16> = std::ffi::OsStr::new(pipe_name)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let frame = encode_frame(msg).ok()?;

    let mut handle = HANDLE::default();
    for _ in 0..40 {
        if let Ok(h) = unsafe {
            CreateFileW(
                PCWSTR(wide.as_ptr()),
                (GENERIC_READ | GENERIC_WRITE).0,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                None,
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                None,
            )
        } {
            if !h.is_invalid() {
                handle = h;
                break;
            }
        }
        unsafe {
            Sleep(5);
        }
    }
    if handle.is_invalid() || handle.0.is_null() {
        return None;
    }

    let mut written = 0u32;
    let write_ok = unsafe { WriteFile(handle, Some(&frame), Some(&mut written), None) }.is_ok();
    if !write_ok || written as usize != frame.len() {
        unsafe {
            let _ = CloseHandle(handle);
        }
        return None;
    }

    let mut len_buf = [0u8; 4];
    let mut read = 0u32;
    let read_hdr = unsafe { ReadFile(handle, Some(&mut len_buf), Some(&mut read), None) }.is_ok();
    if !read_hdr || read != 4 {
        unsafe {
            let _ = CloseHandle(handle);
        }
        return None;
    }
    let resp_len = u32::from_le_bytes(len_buf) as usize;
    if resp_len > 4 * 1024 * 1024 {
        unsafe {
            let _ = CloseHandle(handle);
        }
        return None;
    }
    let mut payload = vec![0u8; resp_len];
    let mut offset = 0usize;
    while offset < resp_len {
        let mut got = 0u32;
        if unsafe { ReadFile(handle, Some(&mut payload[offset..]), Some(&mut got), None) }.is_err()
            || got == 0
        {
            unsafe {
                let _ = CloseHandle(handle);
            }
            return None;
        }
        offset += got as usize;
    }
    unsafe {
        let _ = CloseHandle(handle);
    }
    decode_frame(&payload).ok()
}

fn trap_violation_to_guard(cfg: &GuardRuntimeConfig, rule_id: &str, event: SyscallKind) -> i32 {
    if let Some(pipe) = &cfg.guard_pipe {
        let msg = RuntimeToGuardMsg::PreSyscallCheck {
            pid: unsafe { crate::arena::real_current_pid_fast() },
            tid: unsafe { GetCurrentThreadId() },
            rule_id: rule_id.to_string(),
            event,
            auth_token: cfg.auth_token.clone(),
        };
        if let Some(resp) = send_guard_rpc(pipe, &msg) {
            match resp {
                GuardToRuntimeMsg::Allow | GuardToRuntimeMsg::Ack => return 0,
                GuardToRuntimeMsg::Deny { ntstatus } => return ntstatus,
                GuardToRuntimeMsg::TrapAndFreeze { .. } => {
                    VIOLATION_FREEZE_LATCH.store(true, Ordering::Release);
                    loop {
                        unsafe {
                            Sleep(1000);
                        }
                    }
                }
                _ => {}
            }
        }
    }
    STATUS_ACCESS_DENIED
}

pub fn overlay_tombstone_file(overlay_dir: &Path) -> PathBuf {
    let fname = overlay_dir
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("overlay");
    overlay_dir
        .parent()
        .unwrap_or(overlay_dir)
        .join(format!(".{fname}.ntcr_tombstones"))
}

fn normalize_rel_key(rel: &str) -> String {
    rel.trim_matches(['\\', '/'])
        .replace('/', "\\")
        .to_ascii_lowercase()
}

fn load_tombstones_unlocked(overlay_dir: &Path) -> BTreeSet<String> {
    let tf = overlay_tombstone_file(overlay_dir);
    let Ok(txt) = fs::read_to_string(tf) else {
        return BTreeSet::new();
    };
    txt.lines()
        .map(normalize_rel_key)
        .filter(|s| !s.is_empty())
        .collect()
}

fn save_tombstones_unlocked(overlay_dir: &Path, set: &BTreeSet<String>) {
    let tf = overlay_tombstone_file(overlay_dir);
    if set.is_empty() {
        let _ = fs::remove_file(tf);
        return;
    }
    let mut body = String::new();
    for item in set {
        body.push_str(item);
        body.push('\n');
    }
    let _ = fs::write(tf, body);
}

fn is_rel_tombstoned(set: &BTreeSet<String>, rel: &str) -> bool {
    let k = normalize_rel_key(rel);
    if set.contains(&k) {
        return true;
    }
    let mut cur = k.as_str();
    while let Some((parent, _)) = cur.rsplit_once('\\') {
        if set.contains(parent) {
            return true;
        }
        cur = parent;
    }
    false
}

fn logical_rel_for_workspace_or_overlay(
    cfg: &GuardRuntimeConfig,
    win32_path: &str,
) -> Option<String> {
    let norm = normalize_win32_path(win32_path);
    if let Some(ov) = &cfg.overlay_root {
        let ov_norm = normalize_win32_path(&ov.to_string_lossy());
        if path_matches_prefix(&norm, &ov_norm) {
            if norm.len() <= ov_norm.len() {
                return Some(String::new());
            }
            return Some(norm[ov_norm.len()..].trim_start_matches('\\').to_string());
        }
    }
    if let Some(ws) = &cfg.workspace_root {
        if path_matches_prefix(&norm, ws) {
            if norm.len() <= ws.len() {
                return Some(String::new());
            }
            return Some(norm[ws.len()..].trim_start_matches('\\').to_string());
        }
    }
    None
}

fn sync_merged_dir_unlocked(
    ws_root: &Path,
    overlay_root: &Path,
    rel_dir: &str,
    tombstones: &BTreeSet<String>,
) -> PathBuf {
    let src_dir = if rel_dir.is_empty() {
        ws_root.to_path_buf()
    } else {
        ws_root.join(rel_dir)
    };
    let dst_dir = if rel_dir.is_empty() {
        overlay_root.to_path_buf()
    } else {
        overlay_root.join(rel_dir)
    };
    let _ = fs::create_dir_all(&dst_dir);
    if let Ok(rd) = fs::read_dir(&src_dir) {
        for entry in rd.flatten() {
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            let child_rel = if rel_dir.is_empty() {
                name_str.to_string()
            } else {
                format!("{rel_dir}\\{name_str}")
            };
            let dst_child = dst_dir.join(&name);
            if is_rel_tombstoned(tombstones, &child_rel) {
                if dst_child.is_file() {
                    let _ = fs::remove_file(&dst_child);
                } else if dst_child.is_dir() {
                    let _ = fs::remove_dir_all(&dst_child);
                }
                continue;
            }
            let src_child = entry.path();
            if src_child.is_dir() {
                let _ = fs::create_dir_all(&dst_child);
            } else if src_child.is_file() && !dst_child.exists() {
                let _ = fs::copy(&src_child, &dst_child);
            }
        }
    }
    dst_dir
}

fn compute_overlay_path(
    cfg: &GuardRuntimeConfig,
    win32_path: &str,
    is_write: bool,
    truncate_new: bool,
    must_already_exist: bool,
    is_directory_open: bool,
) -> Option<String> {
    let (translated, was_replay_mapped) = translate_replay_workspace(cfg, win32_path);
    let Some(ws) = cfg.workspace_root.as_ref() else {
        return if was_replay_mapped {
            Some(translated)
        } else {
            None
        };
    };
    let Some(overlay_dir) = cfg.overlay_root.as_ref() else {
        return if was_replay_mapped {
            Some(translated)
        } else {
            None
        };
    };
    if !path_matches_prefix(&translated, ws) {
        return if was_replay_mapped {
            Some(translated)
        } else {
            None
        };
    }

    let _ov_guard = OVERLAY_OP_LOCK.lock().ok()?;
    let norm = normalize_win32_path(&translated);
    let rel = if norm.len() <= ws.len() {
        ""
    } else {
        norm[ws.len()..].trim_start_matches('\\')
    };

    let mut tombstones = load_tombstones_unlocked(overlay_dir);
    let ws_path = Path::new(ws);

    if rel.is_empty() || (!is_write && (is_directory_open || Path::new(&norm).is_dir())) {
        if rel.is_empty() || !is_rel_tombstoned(&tombstones, rel) {
            if !tombstones.is_empty() || overlay_dir.join(rel).exists() {
                let synced = sync_merged_dir_unlocked(ws_path, overlay_dir, rel, &tombstones);
                return Some(synced.to_string_lossy().to_string());
            }
        }
        if !rel.is_empty() && is_rel_tombstoned(&tombstones, rel) {
            return Some(overlay_dir.join(rel).to_string_lossy().to_string());
        }
        return if was_replay_mapped {
            Some(translated)
        } else {
            None
        };
    }

    let target = overlay_dir.join(rel);
    let tombstoned = is_rel_tombstoned(&tombstones, rel);

    if is_write {
        if must_already_exist && tombstoned && !target.exists() {
            return Some(target.to_string_lossy().to_string());
        }
        if let Some(parent) = target.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if !target.exists() && !tombstoned && !truncate_new && Path::new(&norm).is_file() {
            let tmp_copy = target.with_extension(format!("cow_{}.tmp", unsafe { GetCurrentThreadId() }));
            if fs::copy(&norm, &tmp_copy).is_ok() {
                let _ = fs::rename(&tmp_copy, &target);
            } else {
                let _ = fs::remove_file(&tmp_copy);
                let _ = fs::copy(&norm, &target);
            }
        }
        if !must_already_exist || target.exists() {
            let key = normalize_rel_key(rel);
            if tombstones.remove(&key) {
                save_tombstones_unlocked(overlay_dir, &tombstones);
            }
        }
        return Some(target.to_string_lossy().to_string());
    }

    if target.exists() || tombstoned {
        return Some(target.to_string_lossy().to_string());
    }
    if was_replay_mapped {
        Some(translated)
    } else {
        None
    }
}

fn is_delete_intent(desired_access: u32, create_options: u32) -> bool {
    const DELETE_ACCESS: u32 = 0x0001_0000;
    const FILE_DELETE_ON_CLOSE: u32 = 0x0000_1000;
    (desired_access & DELETE_ACCESS) != 0 || (create_options & FILE_DELETE_ON_CLOSE) != 0
}

fn is_write_intent(desired_access: u32, create_disposition: u32, create_options: u32) -> bool {
    const WRITE_BITS: u32 =
        0x0000_0002 | 0x0000_0004 | 0x0000_0010 | 0x0000_0100 | 0x0004_0000 | 0x0008_0000
            | 0x4000_0000 | 0x1000_0000;
    const FILE_OPEN: u32 = 1;
    const FILE_OPEN_IF: u32 = 3;

    if is_delete_intent(desired_access, create_options) {
        return true;
    }
    if create_disposition != FILE_OPEN && create_disposition != FILE_OPEN_IF {
        return true;
    }
    (desired_access & WRITE_BITS) != 0
}

pub unsafe extern "system" fn hook_nt_create_file(
    file_handle: *mut *mut c_void,
    desired_access: u32,
    object_attributes: *mut ObjectAttributes,
    io_status_block: *mut IoStatusBlock,
    allocation_size: *mut i64,
    file_attributes: u32,
    share_access: u32,
    create_disposition: u32,
    create_options: u32,
    ea_buffer: *mut c_void,
    ea_length: u32,
) -> i32 {
    let orig: NtCreateFileFn = std::mem::transmute(ORIG_NT_CREATE_FILE.load(Ordering::Acquire));
    if !GUARD_ACTIVE.load(Ordering::Acquire) || is_in_reentrancy() {
        return orig(
            file_handle,
            desired_access,
            object_attributes,
            io_status_block,
            allocation_size,
            file_attributes,
            share_access,
            create_disposition,
            create_options,
            ea_buffer,
            ea_length,
        );
    }
    check_violation_latch();

    let _guard = ReentrancyGuard::force_enter();
    let _err_guard = LastErrorPreserve::capture();
    let Some(raw_win32_path) = extract_oa_win32_path(object_attributes) else {
        return orig(
            file_handle,
            desired_access,
            object_attributes,
            io_status_block,
            allocation_size,
            file_attributes,
            share_access,
            create_disposition,
            create_options,
            ea_buffer,
            ea_length,
        );
    };

    let cfg = current_cfg();
    let (win32_path, _) = translate_replay_workspace(&cfg, &raw_win32_path);
    let delete_intent = is_delete_intent(desired_access, create_options);
    let write_intent = is_write_intent(desired_access, create_disposition, create_options);
    if let Some(inbox) = &cfg.inbox_path {
        if (write_intent || delete_intent)
            && path_matches_prefix(&win32_path, &inbox.to_string_lossy())
        {
            return STATUS_ACCESS_DENIED;
        }
    }

    if delete_intent {
        for rule in &cfg.policy.file_rules {
            if path_matches_prefix(&win32_path, &rule.path_prefix) {
                match rule.delete_or_rename_action {
                    PathAction::Allow | PathAction::CowOverlay => break,
                    PathAction::Deny => return STATUS_ACCESS_DENIED,
                    PathAction::ProtectRollback => {
                        let rc = trap_violation_to_guard(
                            &cfg,
                            &rule.id,
                            SyscallKind::FileDelete {
                                path: win32_path.clone(),
                            },
                        );
                        if rc != 0 {
                            return rc;
                        }
                        break;
                    }
                }
            }
        }
    } else if write_intent {
        for rule in &cfg.policy.file_rules {
            if path_matches_prefix(&win32_path, &rule.path_prefix) {
                match rule.write_action {
                    PathAction::Allow => break,
                    PathAction::Deny => return STATUS_ACCESS_DENIED,
                    PathAction::ProtectRollback => {
                        let rc = trap_violation_to_guard(
                            &cfg,
                            &rule.id,
                            SyscallKind::FileWrite {
                                path: win32_path.clone(),
                                create_disposition,
                                access_mask: desired_access,
                            },
                        );
                        if rc != 0 {
                            return rc;
                        }
                        break;
                    }
                    PathAction::CowOverlay => break,
                }
            }
        }
    }

    let truncate_new = create_disposition == 0
        || create_disposition == 2
        || create_disposition == 4
        || create_disposition == 5;
    let must_exist = create_disposition == 1 || create_disposition == 4;
    let is_dir_open = (create_options & 0x0000_0001) != 0;

    if let Some(redirected) = compute_overlay_path(
        &cfg,
        &raw_win32_path,
        write_intent,
        truncate_new,
        must_exist,
        is_dir_open,
    ) {
        let nt_redir = format!(r"\??\{redirected}");
        let mut utf16: Vec<u16> = nt_redir.encode_utf16().collect();
        let byte_len = (utf16.len() * 2) as u16;
        let mut us = UnicodeString {
            Length: byte_len,
            MaximumLength: byte_len,
            Buffer: utf16.as_mut_ptr(),
        };
        let mut new_oa = *object_attributes;
        new_oa.RootDirectory = null_mut();
        new_oa.ObjectName = &mut us;
        return orig(
            file_handle,
            desired_access,
            &mut new_oa,
            io_status_block,
            allocation_size,
            file_attributes,
            share_access,
            create_disposition,
            create_options,
            ea_buffer,
            ea_length,
        );
    }

    orig(
        file_handle,
        desired_access,
        object_attributes,
        io_status_block,
        allocation_size,
        file_attributes,
        share_access,
        create_disposition,
        create_options,
        ea_buffer,
        ea_length,
    )
}

pub unsafe extern "system" fn hook_nt_open_file(
    file_handle: *mut *mut c_void,
    desired_access: u32,
    object_attributes: *mut ObjectAttributes,
    io_status_block: *mut IoStatusBlock,
    share_access: u32,
    open_options: u32,
) -> i32 {
    let orig: NtOpenFileFn = std::mem::transmute(ORIG_NT_OPEN_FILE.load(Ordering::Acquire));
    if !GUARD_ACTIVE.load(Ordering::Acquire) || is_in_reentrancy() {
        return orig(
            file_handle,
            desired_access,
            object_attributes,
            io_status_block,
            share_access,
            open_options,
        );
    }
    check_violation_latch();

    let _guard = ReentrancyGuard::force_enter();
    let _err_guard = LastErrorPreserve::capture();
    let Some(raw_win32_path) = extract_oa_win32_path(object_attributes) else {
        return orig(
            file_handle,
            desired_access,
            object_attributes,
            io_status_block,
            share_access,
            open_options,
        );
    };

    let cfg = current_cfg();
    let (win32_path, _) = translate_replay_workspace(&cfg, &raw_win32_path);
    let delete_intent = is_delete_intent(desired_access, open_options);
    let write_intent = is_write_intent(desired_access, 1, open_options);
    if let Some(inbox) = &cfg.inbox_path {
        if (write_intent || delete_intent)
            && path_matches_prefix(&win32_path, &inbox.to_string_lossy())
        {
            return STATUS_ACCESS_DENIED;
        }
    }
    if delete_intent {
        for rule in &cfg.policy.file_rules {
            if path_matches_prefix(&win32_path, &rule.path_prefix) {
                match rule.delete_or_rename_action {
                    PathAction::Allow | PathAction::CowOverlay => break,
                    PathAction::Deny => return STATUS_ACCESS_DENIED,
                    PathAction::ProtectRollback => {
                        let rc = trap_violation_to_guard(
                            &cfg,
                            &rule.id,
                            SyscallKind::FileDelete {
                                path: win32_path.clone(),
                            },
                        );
                        if rc != 0 {
                            return rc;
                        }
                        break;
                    }
                }
            }
        }
    } else if write_intent {
        for rule in &cfg.policy.file_rules {
            if path_matches_prefix(&win32_path, &rule.path_prefix) {
                match rule.write_action {
                    PathAction::Allow => break,
                    PathAction::Deny => return STATUS_ACCESS_DENIED,
                    PathAction::ProtectRollback => {
                        let rc = trap_violation_to_guard(
                            &cfg,
                            &rule.id,
                            SyscallKind::FileWrite {
                                path: win32_path.clone(),
                                create_disposition: 1,
                                access_mask: desired_access,
                            },
                        );
                        if rc != 0 {
                            return rc;
                        }
                        break;
                    }
                    PathAction::CowOverlay => break,
                }
            }
        }
    }

    let is_dir_open = (open_options & 0x0000_0001) != 0;
    if let Some(redirected) = compute_overlay_path(
        &cfg,
        &raw_win32_path,
        write_intent,
        false,
        true,
        is_dir_open,
    ) {
        let nt_redir = format!(r"\??\{redirected}");
        let mut utf16: Vec<u16> = nt_redir.encode_utf16().collect();
        let byte_len = (utf16.len() * 2) as u16;
        let mut us = UnicodeString {
            Length: byte_len,
            MaximumLength: byte_len,
            Buffer: utf16.as_mut_ptr(),
        };
        let mut new_oa = *object_attributes;
        new_oa.RootDirectory = null_mut();
        new_oa.ObjectName = &mut us;
        return orig(
            file_handle,
            desired_access,
            &mut new_oa,
            io_status_block,
            share_access,
            open_options,
        );
    }

    orig(
        file_handle,
        desired_access,
        object_attributes,
        io_status_block,
        share_access,
        open_options,
    )
}

pub unsafe extern "system" fn hook_nt_query_attributes_file(
    object_attributes: *mut ObjectAttributes,
    file_information: *mut c_void,
) -> i32 {
    let orig: NtQueryAttributesFileFn =
        std::mem::transmute(ORIG_NT_QUERY_ATTR_FILE.load(Ordering::Acquire));
    if !GUARD_ACTIVE.load(Ordering::Acquire) || is_in_reentrancy() {
        return orig(object_attributes, file_information);
    }
    check_violation_latch();
    let _guard = ReentrancyGuard::force_enter();
    let _err_guard = LastErrorPreserve::capture();
    if let Some(win32_path) = extract_oa_win32_path(object_attributes) {
        let cfg = current_cfg();
        if let Some(redirected) = compute_overlay_path(&cfg, &win32_path, false, false, true, false)
        {
            let nt_redir = format!(r"\??\{redirected}");
            let mut utf16: Vec<u16> = nt_redir.encode_utf16().collect();
            let byte_len = (utf16.len() * 2) as u16;
            let mut us = UnicodeString {
                Length: byte_len,
                MaximumLength: byte_len,
                Buffer: utf16.as_mut_ptr(),
            };
            let mut new_oa = *object_attributes;
            new_oa.RootDirectory = null_mut();
            new_oa.ObjectName = &mut us;
            return orig(&mut new_oa, file_information);
        }
    }
    orig(object_attributes, file_information)
}

pub unsafe extern "system" fn hook_nt_query_full_attributes_file(
    object_attributes: *mut ObjectAttributes,
    file_information: *mut c_void,
) -> i32 {
    let orig: NtQueryFullAttributesFileFn =
        std::mem::transmute(ORIG_NT_QUERY_FULL_ATTR_FILE.load(Ordering::Acquire));
    if !GUARD_ACTIVE.load(Ordering::Acquire) || is_in_reentrancy() {
        return orig(object_attributes, file_information);
    }
    check_violation_latch();
    let _guard = ReentrancyGuard::force_enter();
    let _err_guard = LastErrorPreserve::capture();
    if let Some(win32_path) = extract_oa_win32_path(object_attributes) {
        let cfg = current_cfg();
        if let Some(redirected) = compute_overlay_path(&cfg, &win32_path, false, false, true, false)
        {
            let nt_redir = format!(r"\??\{redirected}");
            let mut utf16: Vec<u16> = nt_redir.encode_utf16().collect();
            let byte_len = (utf16.len() * 2) as u16;
            let mut us = UnicodeString {
                Length: byte_len,
                MaximumLength: byte_len,
                Buffer: utf16.as_mut_ptr(),
            };
            let mut new_oa = *object_attributes;
            new_oa.RootDirectory = null_mut();
            new_oa.ObjectName = &mut us;
            return orig(&mut new_oa, file_information);
        }
    }
    orig(object_attributes, file_information)
}

pub unsafe extern "system" fn hook_nt_query_information_by_name(
    object_attributes: *mut ObjectAttributes,
    io_status_block: *mut IoStatusBlock,
    file_information: *mut c_void,
    length: u32,
    file_info_class: u32,
) -> i32 {
    let orig: NtQueryInformationByNameFn =
        std::mem::transmute(ORIG_NT_QUERY_INFO_BY_NAME.load(Ordering::Acquire));
    if !GUARD_ACTIVE.load(Ordering::Acquire) || is_in_reentrancy() {
        return orig(
            object_attributes,
            io_status_block,
            file_information,
            length,
            file_info_class,
        );
    }
    check_violation_latch();
    let _guard = ReentrancyGuard::force_enter();
    let _err_guard = LastErrorPreserve::capture();
    if let Some(win32_path) = extract_oa_win32_path(object_attributes) {
        let cfg = current_cfg();
        if let Some(redirected) = compute_overlay_path(&cfg, &win32_path, false, false, true, false)
        {
            let nt_redir = format!(r"\??\{redirected}");
            let mut utf16: Vec<u16> = nt_redir.encode_utf16().collect();
            let byte_len = (utf16.len() * 2) as u16;
            let mut us = UnicodeString {
                Length: byte_len,
                MaximumLength: byte_len,
                Buffer: utf16.as_mut_ptr(),
            };
            let mut new_oa = *object_attributes;
            new_oa.RootDirectory = null_mut();
            new_oa.ObjectName = &mut us;
            return orig(
                &mut new_oa,
                io_status_block,
                file_information,
                length,
                file_info_class,
            );
        }
    }
    orig(
        object_attributes,
        io_status_block,
        file_information,
        length,
        file_info_class,
    )
}

fn apply_overlay_delete(cfg: &GuardRuntimeConfig, logical_win32_path: &str) -> Option<i32> {
    let ws = cfg.workspace_root.as_ref()?;
    let overlay_dir = cfg.overlay_root.as_ref()?;
    if !path_matches_prefix(logical_win32_path, ws) {
        return None;
    }
    let norm = normalize_win32_path(logical_win32_path);
    if norm.len() <= ws.len() {
        return Some(STATUS_ACCESS_DENIED);
    }
    let rel = norm[ws.len()..].trim_start_matches('\\');
    if rel.is_empty() {
        return Some(STATUS_ACCESS_DENIED);
    }
    let _ov_guard = OVERLAY_OP_LOCK.lock().ok()?;
    let mut tombstones = load_tombstones_unlocked(overlay_dir);
    let target = overlay_dir.join(rel);
    let already_tomb = is_rel_tombstoned(&tombstones, rel);
    let exists_logically = target.exists() || (!already_tomb && Path::new(&norm).exists());
    if !exists_logically {
        return Some(STATUS_OBJECT_NAME_NOT_FOUND_CODE);
    }
    if target.is_file() {
        let _ = fs::remove_file(&target);
    } else if target.is_dir() {
        let _ = fs::remove_dir_all(&target);
    }
    tombstones.insert(normalize_rel_key(rel));
    save_tombstones_unlocked(overlay_dir, &tombstones);
    Some(0)
}

pub unsafe extern "system" fn hook_nt_delete_file(object_attributes: *mut ObjectAttributes) -> i32 {
    let orig: NtDeleteFileFn = std::mem::transmute(ORIG_NT_DELETE_FILE.load(Ordering::Acquire));
    if !GUARD_ACTIVE.load(Ordering::Acquire) || is_in_reentrancy() {
        return orig(object_attributes);
    }
    check_violation_latch();
    let _guard = ReentrancyGuard::force_enter();
    let _err_guard = LastErrorPreserve::capture();
    if let Some(raw_win32_path) = extract_oa_win32_path(object_attributes) {
        let cfg = current_cfg();
        let (win32_path, was_replay) = translate_replay_workspace(&cfg, &raw_win32_path);
        if let Some(inbox) = &cfg.inbox_path {
            if path_matches_prefix(&win32_path, &inbox.to_string_lossy()) {
                return STATUS_ACCESS_DENIED;
            }
        }
        for rule in &cfg.policy.file_rules {
            if path_matches_prefix(&win32_path, &rule.path_prefix) {
                match rule.delete_or_rename_action {
                    PathAction::Allow | PathAction::CowOverlay => break,
                    PathAction::Deny => return STATUS_ACCESS_DENIED,
                    PathAction::ProtectRollback => {
                        let rc = trap_violation_to_guard(
                            &cfg,
                            &rule.id,
                            SyscallKind::FileDelete {
                                path: win32_path.clone(),
                            },
                        );
                        if rc != 0 {
                            return rc;
                        }
                        break;
                    }
                }
            }
        }
        if let Some(rc) = apply_overlay_delete(&cfg, &win32_path) {
            return rc;
        }
        if was_replay {
            let nt_redir = format!(r"\??\{win32_path}");
            let mut utf16: Vec<u16> = nt_redir.encode_utf16().collect();
            let byte_len = (utf16.len() * 2) as u16;
            let mut us = UnicodeString {
                Length: byte_len,
                MaximumLength: byte_len,
                Buffer: utf16.as_mut_ptr(),
            };
            let mut new_oa = *object_attributes;
            new_oa.RootDirectory = null_mut();
            new_oa.ObjectName = &mut us;
            return orig(&mut new_oa);
        }
    }
    orig(object_attributes)
}

unsafe fn parse_rename_or_link_dst(info: *mut c_void, len: u32) -> Option<(String, bool)> {
    if info.is_null() || len < 22 {
        return None;
    }
    let replace_flag = (*(info as *const u8) & 1) != 0;
    let root_dir = *((info as usize + 8) as *const *mut c_void);
    let name_bytes = *((info as usize + 16) as *const u32) as usize;
    if 20 + name_bytes > len as usize || name_bytes == 0 {
        return None;
    }
    let words = std::slice::from_raw_parts((info as usize + 20) as *const u16, name_bytes / 2);
    let raw = String::from_utf16_lossy(words);
    if !root_dir.is_null() {
        if let Some(root) = handle_to_win32_path(root_dir) {
            let joined = format!(
                "{}\\{}",
                root.trim_end_matches('\\'),
                raw.trim_start_matches('\\')
            );
            return Some((normalize_win32_path(&joined), replace_flag));
        }
    }
    Some((normalize_win32_path(&raw), replace_flag))
}

pub unsafe extern "system" fn hook_nt_set_information_file(
    file_handle: *mut c_void,
    io_status_block: *mut IoStatusBlock,
    file_information: *mut c_void,
    length: u32,
    file_info_class: u32,
) -> i32 {
    let orig: NtSetInformationFileFn =
        std::mem::transmute(ORIG_NT_SET_INFO_FILE.load(Ordering::Acquire));
    if (file_info_class == 30 || file_info_class == 61) && !is_in_reentrancy() {
        let st = orig(
            file_handle,
            io_status_block,
            file_information,
            length,
            file_info_class,
        );
        if ntcr_sys::nt_ok(st)
            && !file_information.is_null()
            && (length as usize) >= std::mem::size_of::<ntcr_sys::FileCompletionInformation>()
        {
            let fci = &*(file_information as *const ntcr_sys::FileCompletionInformation);
            crate::iocp::record_iocp_association(
                file_handle as u64,
                fci.Port as u64,
                fci.Key as u64,
            );
        }
        return st;
    }
    if !GUARD_ACTIVE.load(Ordering::Acquire) || is_in_reentrancy() {
        return orig(
            file_handle,
            io_status_block,
            file_information,
            length,
            file_info_class,
        );
    }
    check_violation_latch();

    let is_delete = file_info_class == 13 || file_info_class == 64;
    let is_rename = file_info_class == 10 || file_info_class == 65;
    let is_link = file_info_class == 11 || file_info_class == 72;

    if is_delete || is_rename || is_link {
        let _guard = ReentrancyGuard::force_enter();
        let _err_guard = LastErrorPreserve::capture();
        let cfg = current_cfg();

        let raw_src_opt = handle_to_win32_path(file_handle);
        let src_logical_opt = raw_src_opt.as_ref().map(|raw_src| {
            if let Some(rel) = logical_rel_for_workspace_or_overlay(&cfg, raw_src) {
                if let Some(ws) = &cfg.workspace_root {
                    if rel.is_empty() {
                        return ws.clone();
                    }
                    return format!("{}\\{rel}", ws.trim_end_matches('\\'));
                }
            }
            translate_replay_workspace(&cfg, raw_src).0
        });

        let parsed_dst = if is_rename || is_link {
            parse_rename_or_link_dst(file_information, length)
        } else {
            None
        };
        let dst_logical_opt = parsed_dst
            .as_ref()
            .map(|(d, _)| translate_replay_workspace(&cfg, d).0);

        for rule in &cfg.policy.file_rules {
            let src_hit = src_logical_opt
                .as_ref()
                .map(|s| path_matches_prefix(s, &rule.path_prefix))
                .unwrap_or(false);
            let dst_hit = dst_logical_opt
                .as_ref()
                .map(|d| path_matches_prefix(d, &rule.path_prefix))
                .unwrap_or(false);

            if src_hit || dst_hit {
                match rule.delete_or_rename_action {
                    PathAction::Allow | PathAction::CowOverlay => break,
                    PathAction::Deny => return STATUS_ACCESS_DENIED,
                    PathAction::ProtectRollback => {
                        let ev = if is_delete {
                            SyscallKind::FileDelete {
                                path: src_logical_opt.clone().unwrap_or_default(),
                            }
                        } else if is_rename {
                            SyscallKind::FileRename {
                                src_path: src_logical_opt.clone().unwrap_or_default(),
                                dst_path: dst_logical_opt.clone().unwrap_or_default(),
                            }
                        } else {
                            SyscallKind::FileHardlink {
                                src_path: src_logical_opt.clone().unwrap_or_default(),
                                dst_path: dst_logical_opt.clone().unwrap_or_default(),
                            }
                        };
                        let rc = trap_violation_to_guard(&cfg, &rule.id, ev);
                        if rc != 0 {
                            return rc;
                        }
                        break;
                    }
                }
            }
        }

        if is_delete && !file_information.is_null() && length >= 1 {
            let wants_delete = if file_info_class == 13 {
                *(file_information as *const u8) != 0
            } else if length >= 4 {
                (*(file_information as *const u32) & 1) != 0
            } else {
                true
            };
            if wants_delete {
                if let (Some(ws), Some(ov), Some(raw_src)) =
                    (&cfg.workspace_root, &cfg.overlay_root, &raw_src_opt)
                {
                    if let Some(rel) = logical_rel_for_workspace_or_overlay(&cfg, raw_src) {
                        if !rel.is_empty() {
                            if let Ok(_ov_guard) = OVERLAY_OP_LOCK.lock() {
                                let mut tombstones = load_tombstones_unlocked(ov);
                                tombstones.insert(normalize_rel_key(&rel));
                                save_tombstones_unlocked(ov, &tombstones);
                            }
                            let ov_norm = normalize_win32_path(&ov.to_string_lossy());
                            if path_matches_prefix(raw_src, ws)
                                && !path_matches_prefix(raw_src, &ov_norm)
                            {
                                let ov_target = ov.join(&rel);
                                if ov_target.is_file() {
                                    let _ = fs::remove_file(&ov_target);
                                }
                                if !io_status_block.is_null() {
                                    (*io_status_block).Status = 0;
                                    (*io_status_block).Information = 0;
                                }
                                return 0;
                            }
                        }
                    }
                }
            }
        }

        if is_rename {
            if let (Some(ws), Some(ov), Some(raw_src), Some((_, replace_if_exists)), Some(dst_log)) = (
                &cfg.workspace_root,
                &cfg.overlay_root,
                &raw_src_opt,
                &parsed_dst,
                &dst_logical_opt,
            ) {
                let src_rel_opt = logical_rel_for_workspace_or_overlay(&cfg, raw_src);
                let dst_in_ws = path_matches_prefix(dst_log, ws) && dst_log.len() > ws.len();
                if src_rel_opt.is_some() || dst_in_ws {
                    if let Ok(_ov_guard) = OVERLAY_OP_LOCK.lock() {
                        let mut tombstones = load_tombstones_unlocked(ov);
                        let actual_src = if let Some(ref srel) = src_rel_opt {
                            let cand = ov.join(srel);
                            if cand.exists() {
                                cand
                            } else {
                                PathBuf::from(ws).join(srel)
                            }
                        } else {
                            PathBuf::from(raw_src)
                        };
                        let actual_dst = if dst_in_ws {
                            let drel = dst_log[ws.len()..].trim_start_matches('\\');
                            ov.join(drel)
                        } else {
                            PathBuf::from(dst_log)
                        };
                        if !*replace_if_exists && actual_dst.exists() {
                            return STATUS_OBJECT_NAME_COLLISION_CODE;
                        }
                        if let Some(parent) = actual_dst.parent() {
                            let _ = fs::create_dir_all(parent);
                        }
                        if fs::copy(&actual_src, &actual_dst).is_ok() {
                            if let Some(srel) = src_rel_opt {
                                if !srel.is_empty() {
                                    let ov_src = ov.join(&srel);
                                    if ov_src.is_file() && ov_src != actual_dst {
                                        let _ = fs::remove_file(&ov_src);
                                    }
                                    tombstones.insert(normalize_rel_key(&srel));
                                }
                            }
                            if dst_in_ws {
                                let drel = dst_log[ws.len()..].trim_start_matches('\\');
                                tombstones.remove(&normalize_rel_key(drel));
                            }
                            save_tombstones_unlocked(ov, &tombstones);
                            if !io_status_block.is_null() {
                                (*io_status_block).Status = 0;
                                (*io_status_block).Information = 0;
                            }
                            return 0;
                        }
                    }
                }
            }
        }
    }

    orig(
        file_handle,
        io_status_block,
        file_information,
        length,
        file_info_class,
    )
}

unsafe fn query_key_nt_path(key_handle: *mut c_void) -> Option<String> {
    if key_handle.is_null() {
        return None;
    }
    let mut buf = [0u8; 2048];
    let mut ret_len = 0u32;
    let status = NtQueryObject(
        key_handle,
        1,
        buf.as_mut_ptr() as *mut c_void,
        buf.len() as u32,
        &mut ret_len,
    );
    if status != 0 || ret_len < std::mem::size_of::<UnicodeString>() as u32 {
        return None;
    }
    let us = &*(buf.as_ptr() as *const UnicodeString);
    if us.Buffer.is_null() || us.Length == 0 {
        return None;
    }
    let slice = std::slice::from_raw_parts(us.Buffer, (us.Length / 2) as usize);
    Some(String::from_utf16_lossy(slice))
}

fn reg_key_matches(nt_key_path: &str, rule_prefix: &str) -> bool {
    let k = nt_key_path.trim().replace('/', "\\").to_ascii_lowercase();
    let p = rule_prefix.trim().replace('/', "\\").to_ascii_lowercase();
    if k.starts_with(&p) {
        return true;
    }
    if let Some(sub) = p
        .strip_prefix(r"hkcu\")
        .or_else(|| p.strip_prefix(r"hkey_current_user\"))
    {
        if let Some(after_user) = k.strip_prefix(r"\registry\user\") {
            if let Some((_, user_rel)) = after_user.split_once('\\') {
                return user_rel == sub || user_rel.starts_with(&format!("{sub}\\"));
            }
        }
    }
    if let Some(sub) = p
        .strip_prefix(r"hklm\")
        .or_else(|| p.strip_prefix(r"hkey_local_machine\"))
    {
        let target = format!(r"\registry\machine\{sub}");
        return k == target || k.starts_with(&format!("{target}\\"));
    }
    false
}

pub unsafe extern "system" fn hook_nt_set_value_key(
    key_handle: *mut c_void,
    value_name: *mut UnicodeString,
    title_index: u32,
    reg_type: u32,
    data: *mut c_void,
    data_size: u32,
) -> i32 {
    let orig: NtSetValueKeyFn =
        std::mem::transmute(ORIG_NT_SET_VALUE_KEY.load(Ordering::Acquire));
    if GUARD_ACTIVE.load(Ordering::Acquire) && !is_in_reentrancy() {
        check_violation_latch();
        let _guard = ReentrancyGuard::force_enter();
        if let Some(key_path) = query_key_nt_path(key_handle) {
            let val_str = if !value_name.is_null()
                && !(*value_name).Buffer.is_null()
                && (*value_name).Length > 0
            {
                let s = std::slice::from_raw_parts(
                    (*value_name).Buffer,
                    ((*value_name).Length / 2) as usize,
                );
                String::from_utf16_lossy(s)
            } else {
                String::new()
            };
            let cfg = current_cfg();
            for rule in &cfg.policy.registry_rules {
                if reg_key_matches(&key_path, &rule.key_prefix) {
                    match rule.action {
                        PathAction::Allow | PathAction::CowOverlay => break,
                        PathAction::Deny => return STATUS_ACCESS_DENIED,
                        PathAction::ProtectRollback => {
                            let rc = trap_violation_to_guard(
                                &cfg,
                                &rule.id,
                                SyscallKind::RegistryWrite {
                                    key_path,
                                    value_name: val_str,
                                },
                            );
                            if rc != 0 {
                                return rc;
                            }
                            break;
                        }
                    }
                }
            }
        }
    }
    orig(
        key_handle,
        value_name,
        title_index,
        reg_type,
        data,
        data_size,
    )
}

pub unsafe extern "system" fn hook_nt_delete_key(key_handle: *mut c_void) -> i32 {
    let orig: NtDeleteKeyFn = std::mem::transmute(ORIG_NT_DELETE_KEY.load(Ordering::Acquire));
    if GUARD_ACTIVE.load(Ordering::Acquire) && !is_in_reentrancy() {
        check_violation_latch();
        let _guard = ReentrancyGuard::force_enter();
        if let Some(key_path) = query_key_nt_path(key_handle) {
            let cfg = current_cfg();
            for rule in &cfg.policy.registry_rules {
                if reg_key_matches(&key_path, &rule.key_prefix) {
                    match rule.action {
                        PathAction::Allow | PathAction::CowOverlay => break,
                        PathAction::Deny => return STATUS_ACCESS_DENIED,
                        PathAction::ProtectRollback => {
                            let rc = trap_violation_to_guard(
                                &cfg,
                                &rule.id,
                                SyscallKind::RegistryDelete { key_path },
                            );
                            if rc != 0 {
                                return rc;
                            }
                            break;
                        }
                    }
                }
            }
        }
    }
    orig(key_handle)
}

unsafe fn read_process_param_unicode_string(pp_base: usize, field_offset: usize) -> String {
    if pp_base == 0 {
        return String::new();
    }
    let flags = *((pp_base + 0x08) as *const u32);
    let normalized = (flags & 0x0000_0001) != 0;
    let us = &*((pp_base + field_offset) as *const UnicodeString);
    if us.Buffer.is_null() || us.Length == 0 {
        return String::new();
    }
    let buf_ptr = if normalized || (us.Buffer as usize) >= pp_base {
        us.Buffer
    } else {
        (pp_base + (us.Buffer as usize)) as *mut u16
    };
    let slice = std::slice::from_raw_parts(buf_ptr, (us.Length / 2) as usize);
    String::from_utf16_lossy(slice)
}

#[repr(C)]
struct CfgCallTargetInfo {
    offset: usize,
    flags: usize,
}

type SetProcessValidCallTargetsFn = unsafe extern "system" fn(
    windows::Win32::Foundation::HANDLE,
    *mut c_void,
    usize,
    u32,
    *mut CfgCallTargetInfo,
) -> i32;

fn build_child_init_stub(
    dll_path_va: u64,
    load_library_va: u64,
    proc_name_va: u64,
    get_proc_addr_va: u64,
    orig_entry_va: u64,
) -> Vec<u8> {
    let mut code = Vec::with_capacity(144);
    code.extend_from_slice(&[
        0x50, 0x51, 0x52, 0x41, 0x50, 0x41, 0x51, 0x41, 0x52, 0x41, 0x53, 0x53, 0x55, 0x48, 0x89,
        0xE5, 0x48, 0x83, 0xE4, 0xF0, 0x48, 0x83, 0xEC, 0x20,
    ]);
    code.extend_from_slice(&[0x48, 0xB9]);
    code.extend_from_slice(&dll_path_va.to_le_bytes());
    code.extend_from_slice(&[0x48, 0xB8]);
    code.extend_from_slice(&load_library_va.to_le_bytes());
    code.extend_from_slice(&[0xFF, 0xD0, 0x48, 0x85, 0xC0, 0x74, 0x00]);
    let jz_load_disp_idx = code.len() - 1;
    code.extend_from_slice(&[0x48, 0x89, 0xC1]);
    code.extend_from_slice(&[0x48, 0xBA]);
    code.extend_from_slice(&proc_name_va.to_le_bytes());
    code.extend_from_slice(&[0x48, 0xB8]);
    code.extend_from_slice(&get_proc_addr_va.to_le_bytes());
    code.extend_from_slice(&[0xFF, 0xD0, 0x48, 0x85, 0xC0, 0x74, 0x00]);
    let jz_proc_disp_idx = code.len() - 1;
    code.extend_from_slice(&[0xFF, 0xD0, 0x85, 0xC0, 0x75, 0x00]);
    let jnz_init_disp_idx = code.len() - 1;
    code.extend_from_slice(&[
        0x48, 0x89, 0xEC, 0x5D, 0x5B, 0x41, 0x5B, 0x41, 0x5A, 0x41, 0x59, 0x41, 0x58, 0x5A, 0x59,
        0x58, 0xFF, 0x25, 0x00, 0x00, 0x00, 0x00,
    ]);
    code.extend_from_slice(&orig_entry_va.to_le_bytes());
    let fail_label_idx = code.len();
    code.extend_from_slice(&[0xB9, 0x62, 0x00, 0x00, 0x00, 0xCD, 0x29]);
    code[jz_load_disp_idx] = (fail_label_idx - (jz_load_disp_idx + 1)) as u8;
    code[jz_proc_disp_idx] = (fail_label_idx - (jz_proc_disp_idx + 1)) as u8;
    code[jnz_init_disp_idx] = (fail_label_idx - (jnz_init_disp_idx + 1)) as u8;
    code
}

unsafe fn try_inject_runtime_into_suspended_child(
    h_process: windows::Win32::Foundation::HANDLE,
    h_thread: windows::Win32::Foundation::HANDLE,
) -> bool {
    use ntcr_format::{RUNTIME_PRIVATE_BASE, RUNTIME_PRIVATE_END};
    use ntcr_ipc::ENV_RUNTIME_DLL;
    use ntcr_sys::{virtual_alloc_in_range, AlignedContext, CONTEXT_ALL_AMD64};
    use std::os::windows::ffi::OsStrExt;
    use windows::core::{s, w};
    use windows::Win32::Foundation::BOOL;
    use windows::Win32::System::Diagnostics::Debug::{
        GetThreadContext, SetThreadContext, WriteProcessMemory, CONTEXT_FLAGS,
    };
    use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
    use windows::Win32::System::Memory::{
        VirtualFreeEx, MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_EXECUTE_READWRITE, PAGE_READWRITE,
    };
    use windows::Win32::System::Threading::IsWow64Process;

    let Ok(dll_str) = std::env::var(ENV_RUNTIME_DLL) else {
        return false;
    };
    let dll_path = Path::new(&dll_str);
    if !dll_path.exists() {
        return false;
    }
    let mut is_wow64 = BOOL(0);
    if IsWow64Process(h_process, &mut is_wow64).is_err() || is_wow64.as_bool() {
        return false;
    }
    let Ok(h_k32) = GetModuleHandleW(w!("kernel32.dll")) else {
        return false;
    };
    let Some(load_lib_fn) = GetProcAddress(h_k32, s!("LoadLibraryW")) else {
        return false;
    };
    let Some(get_proc_fn) = GetProcAddress(h_k32, s!("GetProcAddress")) else {
        return false;
    };

    let remote_data = virtual_alloc_in_range(
        h_process,
        RUNTIME_PRIVATE_BASE,
        RUNTIME_PRIVATE_END,
        0x10000,
        (MEM_RESERVE | MEM_COMMIT).0,
        PAGE_READWRITE.0,
        0x10000,
    );
    if remote_data.is_null() {
        return false;
    }
    let remote_exec = virtual_alloc_in_range(
        h_process,
        RUNTIME_PRIVATE_BASE,
        RUNTIME_PRIVATE_END,
        0x10000,
        (MEM_RESERVE | MEM_COMMIT).0,
        PAGE_EXECUTE_READWRITE.0,
        0x10000,
    );
    if remote_exec.is_null() {
        let _ = VirtualFreeEx(h_process, remote_data, 0, MEM_RELEASE);
        return false;
    }

    let cleanup_remote = || {
        let _ = VirtualFreeEx(h_process, remote_exec, 0, MEM_RELEASE);
        let _ = VirtualFreeEx(h_process, remote_data, 0, MEM_RELEASE);
    };

    if let Ok(kbase) = GetModuleHandleW(w!("kernelbase.dll")) {
        if let Some(cfg_fn_raw) = GetProcAddress(kbase, s!("SetProcessValidCallTargets")) {
            let set_cfg: SetProcessValidCallTargetsFn =
                std::mem::transmute(cfg_fn_raw as *const c_void);
            let mut target = CfgCallTargetInfo {
                offset: 0,
                flags: 1,
            };
            let _ = set_cfg(h_process, remote_exec, 0x10000, 1, &mut target);
        }
    }

    let mut ctx = AlignedContext::zeroed();
    ctx.0.ContextFlags = CONTEXT_FLAGS(CONTEXT_ALL_AMD64);
    if GetThreadContext(h_thread, &mut ctx.0).is_err() || ctx.0.Rcx == 0 {
        cleanup_remote();
        return false;
    }

    let dll_w: Vec<u16> = dll_path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let dll_bytes: Vec<u8> = dll_w.iter().flat_map(|w| w.to_le_bytes()).collect();
    let sym_bytes = b"ntcr_runtime_init\0";

    let dll_va = remote_data as u64;
    let sym_va = dll_va + 1024;
    let exec_va = remote_exec as u64;
    let stub = build_child_init_stub(
        dll_va,
        load_lib_fn as usize as u64,
        sym_va,
        get_proc_fn as usize as u64,
        ctx.0.Rcx,
    );

    if WriteProcessMemory(
        h_process,
        dll_va as usize as *const c_void,
        dll_bytes.as_ptr() as *const c_void,
        dll_bytes.len(),
        None,
    )
    .is_err()
        || WriteProcessMemory(
            h_process,
            sym_va as usize as *const c_void,
            sym_bytes.as_ptr() as *const c_void,
            sym_bytes.len(),
            None,
        )
        .is_err()
        || WriteProcessMemory(
            h_process,
            exec_va as usize as *const c_void,
            stub.as_ptr() as *const c_void,
            stub.len(),
            None,
        )
        .is_err()
    {
        cleanup_remote();
        return false;
    }

    ctx.0.Rcx = exec_va;
    if SetThreadContext(h_thread, &mut ctx.0).is_err() {
        cleanup_remote();
        return false;
    }
    true
}

pub unsafe extern "system" fn hook_nt_create_user_process(
    process_handle: *mut *mut c_void,
    thread_handle: *mut *mut c_void,
    process_desired_access: u32,
    thread_desired_access: u32,
    process_object_attributes: *mut ObjectAttributes,
    thread_object_attributes: *mut ObjectAttributes,
    process_flags: u32,
    thread_flags: u32,
    process_parameters: *mut c_void,
    create_info: *mut c_void,
    attribute_list: *mut c_void,
) -> i32 {
    let orig: NtCreateUserProcessFn =
        std::mem::transmute(ORIG_NT_CREATE_USER_PROCESS.load(Ordering::Acquire));
    let guard_on = GUARD_ACTIVE.load(Ordering::Acquire);
    if guard_on && !is_in_reentrancy() {
        check_violation_latch();
        let _guard = ReentrancyGuard::force_enter();
        let cfg = current_cfg();
        if !cfg.policy.allow_child_processes {
            let pp = process_parameters as usize;
            let exe_path = if pp != 0 {
                normalize_win32_path(&read_process_param_unicode_string(pp, 0x60))
            } else {
                String::new()
            };
            let command_line = if pp != 0 {
                read_process_param_unicode_string(pp, 0x70)
            } else {
                String::new()
            };
            let rc = trap_violation_to_guard(
                &cfg,
                "child-process-policy",
                SyscallKind::ProcessSpawn {
                    exe_path,
                    command_line,
                },
            );
            if rc != 0 {
                return rc;
            }
            return STATUS_ACCESS_DENIED;
        }
    }

    let auto_propagate =
        !is_in_reentrancy() && !process_handle.is_null() && !thread_handle.is_null();
    let caller_suspended = (thread_flags & 0x0000_0001) != 0;
    let eff_thread_flags = if auto_propagate {
        thread_flags | 0x0000_0001
    } else {
        thread_flags
    };
    let eff_proc_access = if auto_propagate {
        process_desired_access | 0x0638
    } else {
        process_desired_access
    };
    let eff_thread_access = if auto_propagate {
        thread_desired_access | 0x001A
    } else {
        thread_desired_access
    };

    let st = orig(
        process_handle,
        thread_handle,
        eff_proc_access,
        eff_thread_access,
        process_object_attributes,
        thread_object_attributes,
        process_flags,
        eff_thread_flags,
        process_parameters,
        create_info,
        attribute_list,
    );

    if auto_propagate && st >= 0 {
        let _guard = ReentrancyGuard::force_enter();
        let hp = windows::Win32::Foundation::HANDLE(*process_handle);
        let ht = windows::Win32::Foundation::HANDLE(*thread_handle);
        if !hp.is_invalid() && !hp.0.is_null() && !ht.is_invalid() && !ht.0.is_null() {
            let _ = try_inject_runtime_into_suspended_child(hp, ht);
            if !caller_suspended {
                let _ = windows::Win32::System::Threading::ResumeThread(ht);
            }
        }
    }
    st
}

unsafe fn parse_sockaddr(name: *const SOCKADDR, namelen: i32) -> Option<(String, u16)> {
    if name.is_null() || namelen < 16 {
        return None;
    }
    let family = (*name).sa_family.0;
    if family == 2 {
        let sin = &*(name as *const SOCKADDR_IN);
        let port = u16::from_be(sin.sin_port);
        let bytes = sin.sin_addr.S_un.S_addr.to_ne_bytes();
        let ip = format!("{}.{}.{}.{}", bytes[0], bytes[1], bytes[2], bytes[3]);
        Some((ip, port))
    } else if family == 23 && namelen >= std::mem::size_of::<SOCKADDR_IN6>() as i32 {
        let sin6 = &*(name as *const SOCKADDR_IN6);
        let port = u16::from_be(sin6.sin6_port);
        let b = sin6.sin6_addr.u.Byte;
        let ip = format!(
            "{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}",
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
            b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
        );
        Some((ip, port))
    } else {
        None
    }
}

fn check_outbound_endpoint(ip: &str, port: u16) -> Result<(), ()> {
    let cfg = current_cfg();
    if cfg.policy.allow_outbound_network && cfg.policy.allowed_endpoints.is_empty() {
        return Ok(());
    }
    for allowed in &cfg.policy.allowed_endpoints {
        let ip_ok = allowed.host_or_ip == "*" || allowed.host_or_ip.eq_ignore_ascii_case(ip);
        let port_ok = allowed.port.map_or(true, |p| p == port);
        if ip_ok && port_ok {
            return Ok(());
        }
    }
    let _ = trap_violation_to_guard(
        &cfg,
        "egress-policy",
        SyscallKind::NetConnect {
            remote_ip: ip.to_string(),
            remote_port: port,
        },
    );
    Err(())
}

pub unsafe fn guard_allow_outbound_sockaddr(name: *const SOCKADDR, namelen: i32) -> bool {
    if GUARD_ACTIVE.load(Ordering::Acquire) && !is_in_reentrancy() {
        check_violation_latch();
        let _guard = ReentrancyGuard::force_enter();
        if let Some((ip, port)) = parse_sockaddr(name, namelen) {
            if check_outbound_endpoint(&ip, port).is_err() {
                return false;
            }
        }
    }
    true
}

pub unsafe extern "system" fn hook_ws_connect(
    s: usize,
    name: *const SOCKADDR,
    namelen: i32,
) -> i32 {
    if GUARD_ACTIVE.load(Ordering::Acquire) && !is_in_reentrancy() {
        check_violation_latch();
        let _guard = ReentrancyGuard::force_enter();
        if let Some((ip, port)) = parse_sockaddr(name, namelen) {
            if check_outbound_endpoint(&ip, port).is_err() {
                windows::Win32::Networking::WinSock::WSASetLastError(WSAEACCES.0);
                return -1;
            }
        }
    }
    let orig: WsConnectFn = std::mem::transmute(ORIG_WS_CONNECT.load(Ordering::Acquire));
    let rc = orig(s, name, namelen);
    if rc == 0 && !is_in_reentrancy() {
        crate::iocp::record_connected_socket_endpoints(s, false);
    }
    rc
}

pub unsafe extern "system" fn hook_ws_wsaconnect(
    s: usize,
    name: *const SOCKADDR,
    namelen: i32,
    caller_data: *mut c_void,
    callee_data: *mut c_void,
    sqos: *mut c_void,
    gqos: *mut c_void,
) -> i32 {
    if GUARD_ACTIVE.load(Ordering::Acquire) && !is_in_reentrancy() {
        check_violation_latch();
        let _guard = ReentrancyGuard::force_enter();
        if let Some((ip, port)) = parse_sockaddr(name, namelen) {
            if check_outbound_endpoint(&ip, port).is_err() {
                windows::Win32::Networking::WinSock::WSASetLastError(WSAEACCES.0);
                return -1;
            }
        }
    }
    let orig: WsWsaConnectFn = std::mem::transmute(ORIG_WS_WSACONNECT.load(Ordering::Acquire));
    let rc = orig(s, name, namelen, caller_data, callee_data, sqos, gqos);
    if rc == 0 && !is_in_reentrancy() {
        crate::iocp::record_connected_socket_endpoints(s, false);
    }
    rc
}

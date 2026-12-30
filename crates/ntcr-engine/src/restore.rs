use crate::absolutize_path;
use crate::cuda_broker::GpuWeightBroker;
use crate::handles::{
    open_local_for_detail, reconstruct_handles_exact_ext, replace_remote_handle_slot,
    HandleRestoreReport, PrebuiltTreeResources,
};
use crate::spawn::{
    spawn_suspended_cet_off, wire_entrypoint_and_resume, SpawnOptions, SuspendedChild,
};
use crate::tcp_escrow::send_escrow_control_rpc;
use crate::tcp_proxy::send_proxy_control_rpc;
use anyhow::{bail, Context, Result};
use ntcr_format::{
    load_and_verify, read_section_bytes, ConsoleStateRecord, HandleDetail, ModuleTier,
    ProcessTreeManifest, VerifiedImage, HEAP_ARENA_BASE, RUNTIME_PRIVATE_BASE, RUNTIME_PRIVATE_END,
};
use ntcr_ipc::{
    EscrowControlReq, EscrowControlResp, InprocFidelityReport, ProxyControlReq, ProxyControlResp,
    TcpReconnectAction, TcpReconnectDirective, WantedEscrowSocket, ENV_BRANCH_ID,
    ENV_GPU_SHARED_EXTENTS_FILE, ENV_INPROC_FIDELITY_FILE, ENV_OVERLAY_ROOT,
    ENV_REPLAY_ORIG_WORKSPACE, ENV_RESTORE_IMAGE, ENV_RESTORE_READY_EVENT, ENV_RUNTIME_DLL,
    ENV_STRICT_FIDELITY, ENV_TCP_ESCROW_PIPE, ENV_TCP_RECONNECT_FILE, ENV_TREE_THAW_EVENT,
    ENV_VIRTUAL_PID, ENV_VIRTUAL_PPID, ENV_WORKSPACE_ROOT,
};
use ntcr_sys::{
    csprng_bytes, nt_ok, query_os_version, query_peb_address, query_teb_address, AutoHandle,
    NtCreateSection, NtMapViewOfSection, NtUnmapViewOfSection, SEC_COMMIT_FLAG,
    SECTION_ALL_ACCESS_MASK,
};
use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::fs;
use std::mem::size_of;
use std::net::TcpListener;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr::{copy_nonoverlapping, null_mut};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{
    CloseHandle, DuplicateHandle, ERROR_ALREADY_EXISTS, GENERIC_EXECUTE, GENERIC_READ,
    GENERIC_WRITE, GetLastError, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
    DUPLICATE_SAME_ACCESS,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, GetFileType, WriteFile, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_SHARE_WRITE,
    FILE_TYPE_CHAR, OPEN_EXISTING, PIPE_ACCESS_DUPLEX,
};
use windows::Win32::System::Console::{
    GetStdHandle, SetConsoleCursorPosition, SetConsoleMode, SetConsoleTextAttribute, WriteConsoleW,
    CONSOLE_CHARACTER_ATTRIBUTES, CONSOLE_MODE, COORD, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
};
use windows::Win32::System::Diagnostics::Debug::WriteProcessMemory;
use windows::Win32::System::JobObjects::AssignProcessToJobObject;
use windows::Win32::System::Memory::{
    CreateFileMappingW, MapViewOfFile, UnmapViewOfFile, VirtualAllocEx, VirtualFreeEx,
    VirtualProtectEx, VirtualQueryEx, FILE_MAP_WRITE, MEMORY_BASIC_INFORMATION, MEM_COMMIT,
    MEM_IMAGE, MEM_RELEASE, MEM_RESERVE, PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY,
    PAGE_GUARD, PAGE_NOACCESS, PAGE_PROTECTION_FLAGS, PAGE_READONLY, PAGE_READWRITE,
    PAGE_WRITECOPY,
};
use windows::Win32::System::Pipes::{
    CreateNamedPipeW, CreatePipe, WaitNamedPipeW, PIPE_READMODE_BYTE, PIPE_READMODE_MESSAGE,
    PIPE_TYPE_BYTE, PIPE_TYPE_MESSAGE, PIPE_WAIT,
};
use windows::Win32::System::Threading::{
    CreateEventW, GetCurrentProcess, GetExitCodeProcess, SetEvent, TerminateProcess,
    WaitForMultipleObjects,
};

const VIEW_SHARE_INHERIT: u32 = 1;

static RESTORE_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone)]
pub struct RestoreOptions {
    pub image_path: PathBuf,
    pub runtime_dll: PathBuf,
    pub branch_id: String,
    pub extra_env: Vec<(String, String)>,
    pub workspace_root: Option<PathBuf>,
    pub overlay_root: Option<PathBuf>,
    pub replay_orig_workspace: Option<PathBuf>,
    pub stdout_log: Option<PathBuf>,
    pub stderr_log: Option<PathBuf>,
    pub pre_resume_job: Option<HANDLE>,
    pub strict_fidelity: bool,
    pub virtualize_pid: bool,
    pub tcp_proxy_pipe: Option<String>,
    pub tcp_escrow_pipe: Option<String>,
    pub gpu_weight_broker: Option<std::sync::Arc<GpuWeightBroker>>,
    pub restore_console: bool,
}

impl RestoreOptions {
    pub fn basic(image_path: PathBuf, runtime_dll: PathBuf, branch_id: String) -> Self {
        Self {
            image_path,
            runtime_dll,
            branch_id,
            extra_env: Vec::new(),
            workspace_root: None,
            overlay_root: None,
            replay_orig_workspace: None,
            stdout_log: None,
            stderr_log: None,
            pre_resume_job: None,
            strict_fidelity: false,
            virtualize_pid: false,
            tcp_proxy_pipe: None,
            tcp_escrow_pipe: None,
            gpu_weight_broker: None,
            restore_console: false,
        }
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct RestoreReceipt {
    pub restored_pid: u32,
    pub original_pid: u32,
    pub branch_id: String,
    pub image_id: String,
    pub image_path: String,
    pub cow_extents_mapped: usize,
    pub cow_bytes_shared: u64,
    pub private_spans_written: usize,
    pub handles_restored: usize,
    pub handle_fidelity: HandleRestoreReport,
    pub threads_restored: usize,
    #[serde(default)]
    pub cuda_gpu_restored: bool,
    #[serde(default)]
    pub gpu_extents_restored: usize,
    #[serde(default)]
    pub gpu_shared_imported_bytes: u64,
    #[serde(default)]
    pub gpu_shared_imported_extents: usize,
    pub elapsed_ms: u64,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ForkBranchResult {
    pub branch_id: String,
    pub pid: u32,
    pub overlay_dir: Option<String>,
    pub stdout_log: Option<String>,
    pub exit_code: Option<u32>,
    pub receipt: RestoreReceipt,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ForkMatrixReceipt {
    pub source_image: String,
    pub image_id: String,
    pub branch_count: usize,
    pub section_load_ms: u64,
    pub total_spawn_elapsed_ms: u64,
    #[serde(default)]
    pub gpu_shared_weights_bytes: u64,
    pub branches: Vec<ForkBranchResult>,
}

struct SectionChainEntry {
    path: PathBuf,
    image: VerifiedImage,
    section_handle: AutoHandle,
}

unsafe impl Sync for SectionChainEntry {}

struct TreeNodeRestoreContext<'a> {
    prebuilt: &'a PrebuiltTreeResources,
    thaw_event_name: &'a str,
    tcp_directives: &'a [TcpReconnectDirective],
}

fn to_wide_z(s: &str) -> Vec<u16> {
    std::ffi::OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn dup_local_handle(src: HANDLE) -> Option<AutoHandle> {
    let mut out = HANDLE::default();
    let ok = unsafe {
        DuplicateHandle(
            GetCurrentProcess(),
            src,
            GetCurrentProcess(),
            &mut out,
            0,
            false,
            DUPLICATE_SAME_ACCESS,
        )
    }
    .is_ok();
    if ok && !out.is_invalid() {
        Some(AutoHandle(out))
    } else {
        None
    }
}

fn generate_rendezvous_token(seed_a: u64, seed_b: u64) -> [u8; 16] {
    let mut out = [0u8; 16];
    if csprng_bytes(&mut out).is_ok() && out != [0u8; 16] {
        return out;
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let seq = RESTORE_SEQ.fetch_add(1, Ordering::Relaxed);
    let mut h = blake3::Hasher::new();
    h.update(&std::process::id().to_le_bytes());
    h.update(&seq.to_le_bytes());
    h.update(&seed_a.to_le_bytes());
    h.update(&seed_b.to_le_bytes());
    h.update(&nanos.to_le_bytes());
    let d = h.finalize();
    out.copy_from_slice(&d.as_bytes()[..16]);
    out
}

struct ProxyHandoffAbortGuard<'a> {
    pipe: Option<&'a str>,
    committed: bool,
}

impl<'a> ProxyHandoffAbortGuard<'a> {
    fn new(pipe: Option<&'a str>) -> Self {
        Self {
            pipe,
            committed: false,
        }
    }

    fn commit(&mut self) {
        self.committed = true;
    }
}

impl Drop for ProxyHandoffAbortGuard<'_> {
    fn drop(&mut self) {
        if !self.committed {
            if let Some(p) = self.pipe {
                let _ = send_proxy_control_rpc(p, &ProxyControlReq::AbortHandoff);
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct NormalizedSockEndpoint {
    is_loopback: bool,
    raw_ip: [u8; 16],
    port: u16,
}

fn parse_sockaddr_endpoint(sa: &[u8]) -> Option<NormalizedSockEndpoint> {
    if sa.len() < 8 {
        return None;
    }
    let family = u16::from_le_bytes([sa[0], sa[1]]);
    let port = u16::from_be_bytes([sa[2], sa[3]]);
    if port == 0 {
        return None;
    }
    if family == 2 && sa.len() >= 8 {
        let ip4 = [sa[4], sa[5], sa[6], sa[7]];
        let is_lo = ip4[0] == 127;
        let mut raw_ip = [0u8; 16];
        raw_ip[0..4].copy_from_slice(&ip4);
        Some(NormalizedSockEndpoint {
            is_loopback: is_lo,
            raw_ip,
            port,
        })
    } else if family == 23 && sa.len() >= 24 {
        let mut raw_ip = [0u8; 16];
        raw_ip.copy_from_slice(&sa[8..24]);
        let is_v6_lo = raw_ip[0..15] == [0u8; 15] && raw_ip[15] == 1;
        let is_v4_mapped_lo =
            raw_ip[0..10] == [0u8; 10] && raw_ip[10] == 0xFF && raw_ip[11] == 0xFF && raw_ip[12] == 127;
        if is_v6_lo || is_v4_mapped_lo {
            let mut norm_lo = [0u8; 16];
            norm_lo[0..4].copy_from_slice(&[127, 0, 0, 1]);
            Some(NormalizedSockEndpoint {
                is_loopback: true,
                raw_ip: norm_lo,
                port,
            })
        } else {
            Some(NormalizedSockEndpoint {
                is_loopback: false,
                raw_ip,
                port,
            })
        }
    } else {
        None
    }
}

fn endpoints_match(a: &NormalizedSockEndpoint, b: &NormalizedSockEndpoint) -> bool {
    if a.port != b.port {
        return false;
    }
    if a.is_loopback && b.is_loopback {
        return true;
    }
    a.raw_ip == b.raw_ip
}

pub(crate) fn build_prebuilt_resources_for_images(
    images: &[(u32, &VerifiedImage)],
    is_tree: bool,
) -> Result<PrebuiltTreeResources> {
    let mut prebuilt = PrebuiltTreeResources::default();

    for &(_, img) in images {
        for blob in &img.metadata.shared_sections {
            if blob.kernel_object_id == 0
                || prebuilt.shared_objects.contains_key(&blob.kernel_object_id)
            {
                continue;
            }
            let sz = blob.maximum_size.max(blob.bytes.len() as u64).max(4096);
            let prot = if blob.page_protect == 0 {
                PAGE_READWRITE
            } else {
                PAGE_PROTECTION_FLAGS(blob.page_protect)
            };
            let h_sec = if is_tree && !blob.object_name.is_empty() {
                let w = to_wide_z(&blob.object_name);
                let named_res = unsafe {
                    CreateFileMappingW(
                        INVALID_HANDLE_VALUE,
                        None,
                        prot,
                        (sz >> 32) as u32,
                        (sz & 0xFFFF_FFFF) as u32,
                        PCWSTR(w.as_ptr()),
                    )
                };
                match named_res {
                    Ok(h) if !h.is_invalid() => {
                        if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
                            unsafe {
                                let _ = CloseHandle(h);
                            }
                            unsafe {
                                CreateFileMappingW(
                                    INVALID_HANDLE_VALUE,
                                    None,
                                    prot,
                                    (sz >> 32) as u32,
                                    (sz & 0xFFFF_FFFF) as u32,
                                    PCWSTR::null(),
                                )
                            }?
                        } else {
                            h
                        }
                    }
                    _ => unsafe {
                        CreateFileMappingW(
                            INVALID_HANDLE_VALUE,
                            None,
                            prot,
                            (sz >> 32) as u32,
                            (sz & 0xFFFF_FFFF) as u32,
                            PCWSTR::null(),
                        )
                    }?,
                }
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
                }?
            };
            let auto_sec = AutoHandle(h_sec);
            if !blob.bytes.is_empty() {
                let mv =
                    unsafe { MapViewOfFile(auto_sec.0, FILE_MAP_WRITE, 0, 0, blob.bytes.len()) };
                if mv.Value.is_null() {
                    bail!(
                        "MapViewOfFile(FILE_MAP_WRITE) failed initializing shared section {}",
                        blob.kernel_object_id
                    );
                }
                unsafe {
                    copy_nonoverlapping(
                        blob.bytes.as_ptr(),
                        mv.Value as *mut u8,
                        blob.bytes.len(),
                    );
                    let _ = UnmapViewOfFile(mv);
                }
            }
            prebuilt.shared_objects.insert(blob.kernel_object_id, auto_sec);
        }
    }

    if is_tree {
        let mut obj_counts: HashMap<u64, usize> = HashMap::new();
        for &(_, img) in images {
            for h in &img.metadata.handles {
                if h.kernel_object_id != 0 {
                    *obj_counts.entry(h.kernel_object_id).or_insert(0) += 1;
                }
            }
        }
        for &(_, img) in images {
            for h in &img.metadata.handles {
                if h.kernel_object_id == 0
                    || prebuilt.shared_objects.contains_key(&h.kernel_object_id)
                {
                    continue;
                }
                if obj_counts.get(&h.kernel_object_id).copied().unwrap_or(0) < 2 {
                    continue;
                }
                if matches!(
                    h.detail,
                    HandleDetail::Event { .. }
                        | HandleDetail::Mutant { .. }
                        | HandleDetail::Semaphore { .. }
                        | HandleDetail::WaitableTimer { .. }
                        | HandleDetail::File { .. }
                ) {
                    if let Some(created) = open_local_for_detail(&h.detail, None, None, None) {
                        prebuilt
                            .shared_objects
                            .insert(h.kernel_object_id, AutoHandle(created));
                    }
                }
            }
        }
    }

    struct PipeEndRef<'a> {
        orig_pid: u32,
        handle_value: u64,
        is_server_end: bool,
        can_read: bool,
        can_write: bool,
        is_message_mode: bool,
        buffer_size: u32,
        unread_bytes: &'a [u8],
    }

    let mut pipe_groups: HashMap<String, Vec<PipeEndRef<'_>>> = HashMap::new();
    for &(orig_pid, img) in images {
        for h in &img.metadata.handles {
            if let HandleDetail::PipeChannel {
                channel_name,
                is_server_end,
                can_read,
                can_write,
                is_message_mode,
                buffer_size,
                unread_bytes,
                ..
            } = &h.detail
            {
                let key = channel_name.trim_start_matches('\\').to_ascii_lowercase();
                if key.is_empty() {
                    continue;
                }
                pipe_groups.entry(key).or_default().push(PipeEndRef {
                    orig_pid,
                    handle_value: h.handle_value,
                    is_server_end: *is_server_end,
                    can_read: *can_read,
                    can_write: *can_write,
                    is_message_mode: *is_message_mode,
                    buffer_size: *buffer_size,
                    unread_bytes: unread_bytes.as_slice(),
                });
            }
        }
    }

    let mut duplex_idx = 0u64;
    for (_key, ends) in pipe_groups {
        let simplex_readers: Vec<&PipeEndRef<'_>> =
            ends.iter().filter(|e| e.can_read && !e.can_write).collect();
        let simplex_writers: Vec<&PipeEndRef<'_>> =
            ends.iter().filter(|e| e.can_write && !e.can_read).collect();

        if !simplex_readers.is_empty() && !simplex_writers.is_empty() {
            let best_unread = simplex_readers
                .iter()
                .max_by_key(|r| r.unread_bytes.len())
                .map(|r| r.unread_bytes)
                .unwrap_or(&[]);
            let max_buf = ends.iter().map(|e| e.buffer_size).max().unwrap_or(65536);
            let buf_sz = max_buf
                .max((best_unread.len() as u32).saturating_add(16384))
                .max(65536);
            let mut hr = HANDLE::default();
            let mut hw = HANDLE::default();
            unsafe { CreatePipe(&mut hr, &mut hw, None, buf_sz) }
                .context("CreatePipe for reconstructed PipeChannel failed")?;
            let auto_r = AutoHandle(hr);
            let auto_w = AutoHandle(hw);

            if !best_unread.is_empty() {
                let mut written = 0u32;
                let ok = unsafe { WriteFile(auto_w.0, Some(best_unread), Some(&mut written), None) }
                    .is_ok();
                if !ok || written as usize != best_unread.len() {
                    bail!("failed pre-loading unread pipe bytes into reconstructed CreatePipe");
                }
            }

            for r in simplex_readers {
                if let Some(d) = dup_local_handle(auto_r.0) {
                    prebuilt
                        .pipe_endpoints
                        .insert((r.orig_pid, r.handle_value), d);
                }
            }
            for w in simplex_writers {
                if let Some(d) = dup_local_handle(auto_w.0) {
                    prebuilt
                        .pipe_endpoints
                        .insert((w.orig_pid, w.handle_value), d);
                }
            }
            continue;
        }

        let servers: Vec<&PipeEndRef<'_>> = ends.iter().filter(|e| e.is_server_end).collect();
        let clients: Vec<&PipeEndRef<'_>> = ends.iter().filter(|e| !e.is_server_end).collect();
        if !servers.is_empty() && !clients.is_empty() {
            duplex_idx += 1;
            let seq = RESTORE_SEQ.fetch_add(1, Ordering::Relaxed);
            let dname = format!(
                r"\\.\pipe\ntcr_dpx_{}_{}_{}",
                std::process::id(),
                seq,
                duplex_idx
            );
            let wide = to_wide_z(&dname);
            let is_msg = ends.iter().any(|e| e.is_message_mode);
            let pmode = if is_msg {
                PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT
            } else {
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT
            };
            let srv_unread = servers
                .iter()
                .max_by_key(|s| s.unread_bytes.len())
                .map(|s| s.unread_bytes)
                .unwrap_or(&[]);
            let cli_unread = clients
                .iter()
                .max_by_key(|c| c.unread_bytes.len())
                .map(|c| c.unread_bytes)
                .unwrap_or(&[]);
            let max_buf = ends.iter().map(|e| e.buffer_size).max().unwrap_or(65536);
            let buf_sz = max_buf
                .max((srv_unread.len().max(cli_unread.len()) as u32).saturating_add(16384))
                .max(65536);

            let h_srv = unsafe {
                CreateNamedPipeW(
                    PCWSTR(wide.as_ptr()),
                    PIPE_ACCESS_DUPLEX,
                    pmode,
                    255,
                    buf_sz,
                    buf_sz,
                    0,
                    None,
                )
            };
            if h_srv.is_invalid() || h_srv.0.is_null() {
                bail!("CreateNamedPipeW failed reconstructing duplex PipeChannel");
            }
            let auto_srv = AutoHandle(h_srv);
            let h_cli = unsafe {
                CreateFileW(
                    PCWSTR(wide.as_ptr()),
                    (GENERIC_READ | GENERIC_WRITE).0,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    None,
                    OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL,
                    None,
                )
            }
            .context("connecting client end of reconstructed duplex PipeChannel")?;
            let auto_cli = AutoHandle(h_cli);

            if !cli_unread.is_empty() {
                let mut w = 0u32;
                let _ = unsafe { WriteFile(auto_srv.0, Some(cli_unread), Some(&mut w), None) };
            }
            if !srv_unread.is_empty() {
                let mut w = 0u32;
                let _ = unsafe { WriteFile(auto_cli.0, Some(srv_unread), Some(&mut w), None) };
            }

            for s in servers {
                if let Some(d) = dup_local_handle(auto_srv.0) {
                    prebuilt
                        .pipe_endpoints
                        .insert((s.orig_pid, s.handle_value), d);
                }
            }
            for c in clients {
                if let Some(d) = dup_local_handle(auto_cli.0) {
                    prebuilt
                        .pipe_endpoints
                        .insert((c.orig_pid, c.handle_value), d);
                }
            }
        }
    }

    Ok(prebuilt)
}

fn build_tree_tcp_reconnect_directives(
    images: &[(u32, &VerifiedImage)],
) -> Result<HashMap<u32, Vec<TcpReconnectDirective>>> {
    struct ConnectedSockCand {
        orig_pid: u32,
        handle_value: u64,
        af: i32,
        is_accepted_peer: bool,
        local_ep: NormalizedSockEndpoint,
        peer_ep: NormalizedSockEndpoint,
        paired: bool,
    }

    let mut cands: Vec<ConnectedSockCand> = Vec::new();
    for &(orig_pid, img) in images {
        for h in &img.metadata.handles {
            if let HandleDetail::WinsockSocket {
                af,
                bound_sockaddr,
                listening_backlog,
                peer_sockaddr,
                is_accepted_peer,
                ..
            } = &h.detail
            {
                if listening_backlog.is_some() {
                    continue;
                }
                if let (Some(lep), Some(pep)) = (
                    parse_sockaddr_endpoint(bound_sockaddr),
                    parse_sockaddr_endpoint(peer_sockaddr),
                ) {
                    cands.push(ConnectedSockCand {
                        orig_pid,
                        handle_value: h.handle_value,
                        af: *af,
                        is_accepted_peer: *is_accepted_peer,
                        local_ep: lep,
                        peer_ep: pep,
                        paired: false,
                    });
                }
            }
        }
    }

    let mut out: HashMap<u32, Vec<TcpReconnectDirective>> = HashMap::new();
    let mut reserved_listeners: Vec<TcpListener> = Vec::new();
    let n = cands.len();
    for i in 0..n {
        if cands[i].paired {
            continue;
        }
        let mut match_j = None;
        for j in (i + 1)..n {
            if cands[j].paired {
                continue;
            }
            if endpoints_match(&cands[i].local_ep, &cands[j].peer_ep)
                && endpoints_match(&cands[i].peer_ep, &cands[j].local_ep)
            {
                match_j = Some(j);
                break;
            }
        }
        if let Some(j) = match_j {
            cands[i].paired = true;
            cands[j].paired = true;
            let use_ipv6 = cands[i].af == 23 && cands[j].af == 23;
            let r_listener = if use_ipv6 {
                TcpListener::bind("[::1]:0")?
            } else {
                TcpListener::bind("127.0.0.1:0")?
            };
            let r_port = r_listener.local_addr()?.port();
            reserved_listeners.push(r_listener);
            let tok = generate_rendezvous_token(cands[i].handle_value, cands[j].handle_value);
            let (acc_idx, conn_idx) = if cands[i].is_accepted_peer && !cands[j].is_accepted_peer {
                (i, j)
            } else if cands[j].is_accepted_peer && !cands[i].is_accepted_peer {
                (j, i)
            } else {
                (i, j)
            };
            out.entry(cands[acc_idx].orig_pid)
                .or_default()
                .push(TcpReconnectDirective {
                    socket_handle: cands[acc_idx].handle_value,
                    action: TcpReconnectAction::ListenAndAcceptOnce {
                        rendezvous_port: r_port,
                        handshake_token: tok,
                        is_ipv6: use_ipv6,
                    },
                });
            out.entry(cands[conn_idx].orig_pid)
                .or_default()
                .push(TcpReconnectDirective {
                    socket_handle: cands[conn_idx].handle_value,
                    action: TcpReconnectAction::ConnectToPeer {
                        target_port: r_port,
                        handshake_token: tok,
                        is_ipv6: use_ipv6,
                        target_ip: None,
                    },
                });
        }
    }
    drop(reserved_listeners);
    Ok(out)
}

pub fn match_proxy_sessions_to_handles(
    sessions: &[ntcr_ipc::ProxyHandoffSession],
    handles: &[ntcr_format::HandleRecord],
) -> Vec<TcpReconnectDirective> {
    if sessions.is_empty() {
        return Vec::new();
    }
    let mut used_sessions = vec![false; sessions.len()];
    let mut directives = Vec::new();

    for h in handles {
        if let HandleDetail::WinsockSocket {
            listening_backlog: None,
            peer_sockaddr,
            ..
        } = &h.detail
        {
            if peer_sockaddr.is_empty() {
                continue;
            }
            let sock_pep = parse_sockaddr_endpoint(peer_sockaddr);
            let mut matched_idx = None;
            for (si, sess) in sessions.iter().enumerate() {
                if used_sessions[si] {
                    continue;
                }
                if sess.backend_peer_sockaddr == *peer_sockaddr {
                    matched_idx = Some(si);
                    break;
                }
                if let (Some(sp), Some(hp)) =
                    (sock_pep, parse_sockaddr_endpoint(&sess.backend_peer_sockaddr))
                {
                    if endpoints_match(&sp, &hp) {
                        matched_idx = Some(si);
                        break;
                    }
                }
            }
            if let Some(si) = matched_idx {
                used_sessions[si] = true;
                let sess_is_v6 = sessions[si].backend_peer_sockaddr.len() >= 28
                    && u16::from_le_bytes([
                        sessions[si].backend_peer_sockaddr[0],
                        sessions[si].backend_peer_sockaddr[1],
                    ]) == 23;
                let target_ip = if sessions[si].handoff_ip.trim().is_empty() {
                    None
                } else {
                    Some(sessions[si].handoff_ip.clone())
                };
                directives.push(TcpReconnectDirective {
                    socket_handle: h.handle_value,
                    action: TcpReconnectAction::ConnectToPeer {
                        target_port: sessions[si].handoff_port,
                        handshake_token: sessions[si].handshake_token,
                        is_ipv6: sess_is_v6,
                        target_ip,
                    },
                });
            }
        }
    }
    directives
}

fn build_proxy_tcp_reconnect_directives(
    proxy_pipe: &str,
    leaf: &VerifiedImage,
) -> Result<Vec<TcpReconnectDirective>> {
    let resp = send_proxy_control_rpc(proxy_pipe, &ProxyControlReq::FreezeAndPrepareHandoff)?;
    let sessions = match resp {
        ProxyControlResp::HandoffReady { sessions } => sessions,
        ProxyControlResp::Error(msg) => bail!("proxy handoff failed: {msg}"),
        other => bail!("unexpected proxy handoff response: {other:?}"),
    };
    Ok(match_proxy_sessions_to_handles(
        &sessions,
        &leaf.metadata.handles,
    ))
}

fn replay_console_state_local(cs: &ConsoleStateRecord) {
    unsafe {
        if let Ok(h_in) = GetStdHandle(STD_INPUT_HANDLE) {
            if !h_in.is_invalid() && GetFileType(h_in) == FILE_TYPE_CHAR && cs.input_mode != 0 {
                let _ = SetConsoleMode(h_in, CONSOLE_MODE(cs.input_mode));
            }
        }
        if let Ok(h_out) = GetStdHandle(STD_OUTPUT_HANDLE) {
            if !h_out.is_invalid() && GetFileType(h_out) == FILE_TYPE_CHAR {
                if cs.output_mode != 0 {
                    let _ = SetConsoleMode(h_out, CONSOLE_MODE(cs.output_mode));
                }
                if cs.attributes != 0 {
                    let _ = SetConsoleTextAttribute(
                        h_out,
                        CONSOLE_CHARACTER_ATTRIBUTES(cs.attributes),
                    );
                }
                for (ri, line) in cs.lines.iter().enumerate() {
                    let _ = SetConsoleCursorPosition(
                        h_out,
                        COORD {
                            X: 0,
                            Y: ri as i16,
                        },
                    );
                    if !line.is_empty() {
                        let w: Vec<u16> = line.encode_utf16().collect();
                        let _ = WriteConsoleW(h_out, &w, None, None);
                    }
                }
                let _ = SetConsoleCursorPosition(
                    h_out,
                    COORD {
                        X: cs.cursor_x.max(0),
                        Y: cs.cursor_y.max(0),
                    },
                );
            }
        }
    }
}

fn open_image_cow_section(path: &Path) -> Result<AutoHandle> {
    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let h_file = AutoHandle(
        unsafe {
            CreateFileW(
                PCWSTR(wide.as_ptr()),
                (GENERIC_READ | GENERIC_EXECUTE).0,
                FILE_SHARE_READ,
                None,
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                None,
            )
        }
        .with_context(|| format!("opening image file {}", path.display()))?,
    );

    let mut raw_sec: *mut c_void = null_mut();
    let desired_access = 0x0001 | 0x0004 | 0x0008;
    let status = unsafe {
        NtCreateSection(
            &mut raw_sec,
            desired_access,
            null_mut(),
            null_mut(),
            PAGE_EXECUTE_WRITECOPY.0,
            SEC_COMMIT_FLAG,
            h_file.0 .0,
        )
    };
    if !nt_ok(status) || raw_sec.is_null() {
        let mut raw_sec2: *mut c_void = null_mut();
        let st2 = unsafe {
            NtCreateSection(
                &mut raw_sec2,
                SECTION_ALL_ACCESS_MASK & !0x0002,
                null_mut(),
                null_mut(),
                PAGE_WRITECOPY.0,
                SEC_COMMIT_FLAG,
                h_file.0 .0,
            )
        };
        if !nt_ok(st2) || raw_sec2.is_null() {
            bail!(
                "NtCreateSection(COW) failed for {}: 0x{:08x} / 0x{:08x}",
                path.display(),
                status as u32,
                st2 as u32
            );
        }
        return Ok(AutoHandle(HANDLE(raw_sec2)));
    }
    Ok(AutoHandle(HANDLE(raw_sec)))
}

fn load_section_chain(leaf_path: &Path) -> Result<Vec<SectionChainEntry>> {
    let mut chain: Vec<SectionChainEntry> = Vec::new();
    let mut cur = absolutize_path(leaf_path)?;
    let mut expected_id: Option<[u8; 32]> = None;
    let mut reached_root = false;

    for _ in 0..64 {
        let img = load_and_verify(&cur, true)?;
        if let Some(exp) = expected_id {
            if img.header.image_id != exp {
                bail!(
                    "incremental parent image_id mismatch at {}",
                    cur.display()
                );
            }
        }
        if chain
            .iter()
            .any(|prev| prev.image.header.image_id == img.header.image_id)
        {
            bail!("incremental parent cycle detected at {}", cur.display());
        }
        let sec = open_image_cow_section(&cur)?;
        let parent_opt = img.metadata.incremental_parent.clone();
        chain.push(SectionChainEntry {
            path: cur.clone(),
            image: img,
            section_handle: sec,
        });
        if let Some(pref) = parent_opt {
            expected_id = Some(pref.parent_image_id);
            let joined = cur
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join(&pref.parent_file_name);
            cur = absolutize_path(&joined)?;
        } else {
            reached_root = true;
            break;
        }
    }
    if !reached_root {
        bail!("incremental ancestor chain exceeded maximum depth of 64");
    }
    chain.reverse();
    Ok(chain)
}

fn validate_image_compatibility(leaf: &VerifiedImage) -> Result<()> {
    let mf = &leaf.metadata.manifest;
    if mf.arch != "x86_64" {
        bail!("unsupported checkpoint architecture '{}'", mf.arch);
    }
    let (_, cur_build) = query_os_version();
    if mf.os_build != 0 && cur_build != 0 && mf.os_build != cur_build {
        if !mf.runtime_instrumented {
            bail!(
                "cross-build restore requires a WinCR-launched target (image build {} != host build {})",
                mf.os_build,
                cur_build
            );
        }
        if leaf
            .metadata
            .modules
            .iter()
            .any(|m| {
                m.tier == ModuleTier::Substrate
                    && m.text_blake3 != [0u8; 32]
                    && m.named_exports.is_empty()
            })
        {
            bail!(
                "checkpoint Windows build mismatch: legacy image build {} lacks substrate export symbol tables for host build {}",
                mf.os_build,
                cur_build
            );
        }
    }
    let exe_p = Path::new(&mf.exe_path);
    if !exe_p.exists() {
        bail!("checkpoint target executable not found: {}", mf.exe_path);
    }
    let exe_bytes =
        fs::read(exe_p).with_context(|| format!("reading target executable {}", mf.exe_path))?;
    if exe_bytes.len() as u64 != mf.exe_size {
        bail!(
            "target executable size mismatch for {}: {} != {}",
            mf.exe_path,
            exe_bytes.len(),
            mf.exe_size
        );
    }
    let digest = *blake3::hash(&exe_bytes).as_bytes();
    if digest != mf.exe_blake3 {
        bail!(
            "target executable BLAKE3 mismatch against checkpoint manifest for {}",
            mf.exe_path
        );
    }
    for m in &leaf.metadata.modules {
        if m.tier == ModuleTier::RuntimeOrApp {
            let mp = Path::new(&m.full_path);
            if !mp.exists() {
                bail!("required application module missing on disk: {}", m.full_path);
            }
            if m.file_size > 0 {
                if let Ok(meta) = fs::metadata(mp) {
                    if meta.len() != m.file_size {
                        bail!(
                            "application module size changed since checkpoint: {}",
                            m.full_path
                        );
                    }
                }
            }
        }
    }
    Ok(())
}

pub(crate) fn remote_range_is_free(h_proc: HANDLE, start: u64, size: u64) -> bool {
    if size == 0 {
        return true;
    }
    let end = start.saturating_add(size);
    let mut cur = start;
    while cur < end {
        let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
        let got = unsafe {
            VirtualQueryEx(
                h_proc,
                Some(cur as usize as *const c_void),
                &mut mbi,
                size_of::<MEMORY_BASIC_INFORMATION>(),
            )
        };
        if got == 0 || mbi.State != windows::Win32::System::Memory::MEM_FREE {
            return false;
        }
        let reg_end = (mbi.BaseAddress as u64).saturating_add(mbi.RegionSize as u64);
        if reg_end <= cur {
            return false;
        }
        cur = reg_end;
    }
    true
}

fn child_initial_ranges_collide(child: &SuspendedChild, chain: &[SectionChainEntry]) -> bool {
    let leaf = &chain.last().unwrap().image;
    let peb = query_peb_address(child.h_process).unwrap_or(0);
    let teb = query_teb_address(child.h_thread).unwrap_or(0);

    let mut initial_ranges: Vec<(u64, u64)> = Vec::new();
    if peb != 0 {
        initial_ranges.push((peb, peb + 0x2000));
    }
    if teb != 0 {
        initial_ranges.push((teb, teb + 0x3000));
        if let Ok(dealloc) = ntcr_sys::read_remote_u64(child.h_process, teb + 0x1478) {
            if let Ok(sbase) = ntcr_sys::read_remote_u64(child.h_process, teb + 0x08) {
                if dealloc != 0 && sbase > dealloc {
                    initial_ranges.push((dealloc, sbase));
                }
            }
        }
    }

    let overlaps = |a_start: u64, a_end: u64| -> bool {
        initial_ranges
            .iter()
            .any(|&(b_start, b_end)| a_start < b_end && b_start < a_end)
    };

    if overlaps(RUNTIME_PRIVATE_BASE, RUNTIME_PRIVATE_END)
        || overlaps(HEAP_ARENA_BASE, HEAP_ARENA_BASE + 0x10000)
    {
        return true;
    }

    for entry in chain {
        for ext in &entry.image.metadata.cow_extents {
            if overlaps(ext.allocation_base, ext.allocation_base + ext.size)
                || !remote_range_is_free(child.h_process, ext.allocation_base, ext.size)
            {
                return true;
            }
        }
        for pa in &entry.image.metadata.private_allocations {
            if !pa.is_image_data {
                let max_end = pa
                    .committed_spans
                    .iter()
                    .map(|s| s.base.saturating_add(s.size))
                    .max()
                    .unwrap_or(pa.allocation_base + pa.reserve_size);
                let eff_reserve = pa
                    .reserve_size
                    .max(max_end.saturating_sub(pa.allocation_base));
                if overlaps(pa.allocation_base, pa.allocation_base + eff_reserve)
                    || !remote_range_is_free(child.h_process, pa.allocation_base, eff_reserve)
                {
                    return true;
                }
            }
        }
    }
    for sv in &leaf.metadata.shared_section_views {
        if sv.view_base != 0
            && sv.view_size != 0
            && (overlaps(sv.view_base, sv.view_base + sv.view_size)
                || !remote_range_is_free(child.h_process, sv.view_base, sv.view_size))
        {
            return true;
        }
    }
    if let Some(ref gs) = leaf.metadata.gpu_state {
        for ext in &gs.extents {
            if ext.dptr != 0
                && ext.size != 0
                && (overlaps(ext.dptr, ext.dptr.saturating_add(ext.size))
                    || !remote_range_is_free(child.h_process, ext.dptr, ext.size))
            {
                return true;
            }
        }
    }
    for m in &leaf.metadata.modules {
        if m.tier == ModuleTier::RuntimeOrApp && m.base != 0 && m.size != 0 {
            if overlaps(m.base, m.base + m.size) {
                return true;
            }
            if !remote_range_is_free(child.h_process, m.base, m.size) {
                let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
                let got = unsafe {
                    VirtualQueryEx(
                        child.h_process,
                        Some(m.base as usize as *const c_void),
                        &mut mbi,
                        size_of::<MEMORY_BASIC_INFORMATION>(),
                    )
                };
                if got == 0 || mbi.Type != MEM_IMAGE || (mbi.AllocationBase as u64) != m.base {
                    return true;
                }
            }
        }
    }
    for h in &leaf.metadata.handles {
        if !matches!(h.detail, ntcr_format::HandleDetail::StdStream { .. })
            && h.handle_value != 0
            && crate::handles::remote_slot_blocks_restore(child.h_process, h.handle_value)
        {
            return true;
        }
    }
    false
}

pub(crate) fn open_inheritable_log(path: &Path) -> Result<AutoHandle> {
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let sa = windows::Win32::Security::SECURITY_ATTRIBUTES {
        nLength: size_of::<windows::Win32::Security::SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: null_mut(),
        bInheritHandle: windows::Win32::Foundation::BOOL(1),
    };
    let h = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            windows::Win32::Foundation::GENERIC_WRITE.0,
            windows::Win32::Storage::FileSystem::FILE_SHARE_READ
                | windows::Win32::Storage::FileSystem::FILE_SHARE_WRITE,
            Some(&sa),
            windows::Win32::Storage::FileSystem::CREATE_ALWAYS,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )
    }?;
    Ok(AutoHandle(h))
}

fn pe_rva_to_file_offset(pe: &[u8], rva: u32) -> Option<usize> {
    if pe.len() < 64 || u16::from_le_bytes([pe[0], pe[1]]) != 0x5A4D {
        return None;
    }
    let lfanew = u32::from_le_bytes([pe[0x3C], pe[0x3D], pe[0x3E], pe[0x3F]]) as usize;
    if lfanew == 0 || lfanew + 24 > pe.len() {
        return None;
    }
    if u32::from_le_bytes([pe[lfanew], pe[lfanew + 1], pe[lfanew + 2], pe[lfanew + 3]])
        != 0x0000_4550
    {
        return None;
    }
    let num_sec = u16::from_le_bytes([pe[lfanew + 6], pe[lfanew + 7]]) as usize;
    let opt_sz = u16::from_le_bytes([pe[lfanew + 20], pe[lfanew + 21]]) as usize;
    let sec_base = lfanew + 24 + opt_sz;
    if num_sec == 0 || num_sec > 96 || sec_base + num_sec * 40 > pe.len() {
        return None;
    }
    for i in 0..num_sec {
        let s = &pe[sec_base + i * 40..sec_base + (i + 1) * 40];
        let vsz = u32::from_le_bytes([s[8], s[9], s[10], s[11]]);
        let va = u32::from_le_bytes([s[12], s[13], s[14], s[15]]);
        let rsz = u32::from_le_bytes([s[16], s[17], s[18], s[19]]);
        let raw_ptr = u32::from_le_bytes([s[20], s[21], s[22], s[23]]);
        let span = vsz.max(rsz);
        if rva >= va && rva < va.saturating_add(span) {
            let delta = (rva - va) as usize;
            let foff = (raw_ptr as usize).saturating_add(delta);
            if foff < pe.len() {
                return Some(foff);
            }
        }
    }
    None
}

fn read_pe_direct_import_basenames(path: &str) -> Vec<String> {
    let mut out = Vec::new();
    let Ok(pe) = fs::read(path) else {
        return out;
    };
    if pe.len() < 64 || u16::from_le_bytes([pe[0], pe[1]]) != 0x5A4D {
        return out;
    }
    let lfanew = u32::from_le_bytes([pe[0x3C], pe[0x3D], pe[0x3E], pe[0x3F]]) as usize;
    let opt = lfanew + 24;
    if opt + 128 > pe.len() || u16::from_le_bytes([pe[opt], pe[opt + 1]]) != 0x20B {
        return out;
    }
    let num_rvas = u32::from_le_bytes([pe[opt + 108], pe[opt + 109], pe[opt + 110], pe[opt + 111]]);
    if num_rvas < 2 {
        return out;
    }
    let imp_rva = u32::from_le_bytes([pe[opt + 120], pe[opt + 121], pe[opt + 122], pe[opt + 123]]);
    let imp_sz = u32::from_le_bytes([pe[opt + 124], pe[opt + 125], pe[opt + 126], pe[opt + 127]]);
    if imp_rva == 0 || imp_sz < 20 {
        return out;
    }
    let Some(mut desc_off) = pe_rva_to_file_offset(&pe, imp_rva) else {
        return out;
    };
    for _ in 0..512 {
        if desc_off + 20 > pe.len() {
            break;
        }
        let name_rva = u32::from_le_bytes([
            pe[desc_off + 12],
            pe[desc_off + 13],
            pe[desc_off + 14],
            pe[desc_off + 15],
        ]);
        if name_rva == 0 {
            break;
        }
        if let Some(noff) = pe_rva_to_file_offset(&pe, name_rva) {
            let mut end = noff;
            while end < pe.len() && end - noff < 260 && pe[end] != 0 {
                end += 1;
            }
            if end > noff {
                if let Ok(s) = std::str::from_utf8(&pe[noff..end]) {
                    out.push(s.to_ascii_lowercase());
                }
            }
        }
        desc_off += 20;
    }
    out
}

fn collect_static_import_closure(leaf: &VerifiedImage) -> HashSet<String> {
    let mut closure: HashSet<String> = HashSet::new();
    let mut queue: Vec<String> = Vec::new();
    for m in &leaf.metadata.modules {
        if m.tier == ModuleTier::MainExe {
            closure.insert(m.basename_lower.clone());
            queue.push(m.full_path.clone());
        }
    }
    let by_base: HashMap<String, String> = leaf
        .metadata
        .modules
        .iter()
        .filter(|m| m.tier == ModuleTier::RuntimeOrApp || m.tier == ModuleTier::MainExe)
        .map(|m| (m.basename_lower.clone(), m.full_path.clone()))
        .collect();

    while let Some(cur_path) = queue.pop() {
        for imp in read_pe_direct_import_basenames(&cur_path) {
            if closure.insert(imp.clone()) {
                if let Some(next_path) = by_base.get(&imp) {
                    queue.push(next_path.clone());
                }
            }
        }
    }
    closure
}

pub fn restore_from_image(opts: &RestoreOptions) -> Result<(RestoreReceipt, HANDLE)> {
    let chain = load_section_chain(&opts.image_path)?;
    restore_with_loaded_chain(&chain, opts, None)
}

fn restore_with_loaded_chain(
    chain: &[SectionChainEntry],
    opts: &RestoreOptions,
    tree_ctx: Option<&TreeNodeRestoreContext<'_>>,
) -> Result<(RestoreReceipt, HANDLE)> {
    let t0 = Instant::now();
    let leaf_entry = chain
        .last()
        .ok_or_else(|| anyhow::anyhow!("empty section chain"))?;
    let leaf = &leaf_entry.image;

    validate_image_compatibility(leaf)?;
    if opts.strict_fidelity
        && !leaf.metadata.manifest.runtime_instrumented
        && !leaf.metadata.late_attach_warnings.is_empty()
    {
        bail!(
            "strict fidelity rejected late-attach checkpoint with unsupported live state: {}",
            leaf.metadata.late_attach_warnings.join("; ")
        );
    }

    let abs_image = absolutize_path(&opts.image_path)?;
    let abs_dll = absolutize_path(&opts.runtime_dll)?;
    let abs_ws = match &opts.workspace_root {
        Some(ws) => Some(absolutize_path(ws)?),
        None => None,
    };
    let abs_ov = match &opts.overlay_root {
        Some(ov) => {
            let _ = fs::create_dir_all(ov);
            Some(absolutize_path(ov)?)
        }
        None => None,
    };
    let abs_replay_orig = match &opts.replay_orig_workspace {
        Some(orig) => Some(absolutize_path(orig)?),
        None => None,
    };

    let mut tcp_directives: Vec<TcpReconnectDirective> = tree_ctx
        .map(|tc| tc.tcp_directives.to_vec())
        .unwrap_or_default();
    let mut proxy_abort_guard = ProxyHandoffAbortGuard::new(None);
    if let Some(ref proxy_pipe) = opts.tcp_proxy_pipe {
        let proxy_dirs = build_proxy_tcp_reconnect_directives(proxy_pipe, leaf)?;
        proxy_abort_guard = ProxyHandoffAbortGuard::new(Some(proxy_pipe.as_str()));
        tcp_directives.extend(proxy_dirs);
    }
    if tree_ctx.is_none() {
        let orig_pid = leaf.metadata.manifest.original_pid;
        let mut self_map = build_tree_tcp_reconnect_directives(&[(orig_pid, leaf)])?;
        if let Some(self_dirs) = self_map.remove(&orig_pid) {
            for sd in self_dirs {
                if !tcp_directives
                    .iter()
                    .any(|d| d.socket_handle == sd.socket_handle)
                {
                    tcp_directives.push(sd);
                }
            }
        }
    }

    let local_prebuilt = if tree_ctx.is_none() {
        Some(build_prebuilt_resources_for_images(
            &[(leaf.metadata.manifest.original_pid, leaf)],
            false,
        )?)
    } else {
        None
    };
    let effective_prebuilt: &PrebuiltTreeResources = match tree_ctx {
        Some(tc) => tc.prebuilt,
        None => local_prebuilt.as_ref().unwrap(),
    };

    let escrow_wanted_sockets: Vec<WantedEscrowSocket> = if opts.tcp_escrow_pipe.is_some() {
        leaf.metadata
            .handles
            .iter()
            .filter_map(|h| {
                if let HandleDetail::WinsockSocket {
                    listening_backlog: None,
                    bound_sockaddr,
                    peer_sockaddr,
                    escrow_id,
                    ..
                } = &h.detail
                {
                    if h.handle_value != 0 && !peer_sockaddr.is_empty() {
                        return Some(WantedEscrowSocket {
                            socket_handle: h.handle_value,
                            escrow_id: *escrow_id,
                            bound_sockaddr: bound_sockaddr.clone(),
                            peer_sockaddr: peer_sockaddr.clone(),
                        });
                    }
                }
                None
            })
            .collect()
    } else {
        Vec::new()
    };

    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let seq = RESTORE_SEQ.fetch_add(1, Ordering::Relaxed);
    let ready_event_name = format!(r"Local\ntcr_rdy_{}_{}_{}", std::process::id(), seq, nonce);
    let fidelity_report_path = std::env::temp_dir().join(format!(
        "ntcr_inproc_rep_{}_{}_{}.json",
        std::process::id(),
        seq,
        nonce
    ));
    let tcp_reconnect_file_path =
        if !tcp_directives.is_empty() || !escrow_wanted_sockets.is_empty() {
            let p = std::env::temp_dir().join(format!(
                "ntcr_tcp_dir_{}_{}_{}.json",
                std::process::id(),
                seq,
                nonce
            ));
            fs::write(&p, serde_json::to_vec(&tcp_directives)?)?;
            Some(p)
        } else {
            None
        };
    let gpu_shared_file_path = if opts.gpu_weight_broker.is_some() {
        Some(std::env::temp_dir().join(format!(
            "ntcr_gpu_shr_{}_{}_{}.json",
            std::process::id(),
            seq,
            nonce
        )))
    } else {
        None
    };

    let ready_w: Vec<u16> = std::ffi::OsStr::new(&ready_event_name)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let ready_event = AutoHandle(
        unsafe { CreateEventW(None, true, false, PCWSTR(ready_w.as_ptr())) }
            .context("CreateEventW(ready)")?,
    );

    let mut merged_env: Vec<(String, String)> = leaf
        .metadata
        .manifest
        .environment_block
        .iter()
        .filter(|(k, _)| !k.to_ascii_uppercase().starts_with("NTCR_"))
        .cloned()
        .collect();
    merged_env.push((ENV_RESTORE_IMAGE.into(), abs_image.display().to_string()));
    merged_env.push((ENV_RESTORE_READY_EVENT.into(), ready_event_name));
    merged_env.push((ENV_RUNTIME_DLL.into(), abs_dll.display().to_string()));
    merged_env.push((ENV_BRANCH_ID.into(), opts.branch_id.clone()));
    merged_env.push((
        ENV_INPROC_FIDELITY_FILE.into(),
        fidelity_report_path.display().to_string(),
    ));
    if opts.strict_fidelity {
        merged_env.push((ENV_STRICT_FIDELITY.into(), "1".into()));
    }
    if opts.virtualize_pid {
        merged_env.push((
            ENV_VIRTUAL_PID.into(),
            leaf.metadata.manifest.original_pid.to_string(),
        ));
    }
    if let Some(ref tcp_path) = tcp_reconnect_file_path {
        merged_env.push((ENV_TCP_RECONNECT_FILE.into(), tcp_path.display().to_string()));
    }
    if let Some(ref escrow_pipe) = opts.tcp_escrow_pipe {
        merged_env.push((ENV_TCP_ESCROW_PIPE.into(), escrow_pipe.clone()));
    }
    if let Some(ref gpu_path) = gpu_shared_file_path {
        merged_env.push((
            ENV_GPU_SHARED_EXTENTS_FILE.into(),
            gpu_path.display().to_string(),
        ));
    }
    if let Some(tc) = tree_ctx {
        merged_env.push((ENV_TREE_THAW_EVENT.into(), tc.thaw_event_name.to_string()));
    }
    if let Some(ws) = &abs_ws {
        merged_env.push((ENV_WORKSPACE_ROOT.into(), ws.display().to_string()));
    }
    if let Some(ov) = &abs_ov {
        merged_env.push((ENV_OVERLAY_ROOT.into(), ov.display().to_string()));
    }
    if let Some(orig) = &abs_replay_orig {
        merged_env.push((ENV_REPLAY_ORIG_WORKSPACE.into(), orig.display().to_string()));
    }
    for (k, v) in &opts.extra_env {
        merged_env.push((k.clone(), v.clone()));
    }

    let stdout_file = match &opts.stdout_log {
        Some(p) => Some(open_inheritable_log(p)?),
        None => None,
    };
    let stderr_file = match (&opts.stderr_log, &opts.stdout_log) {
        (Some(ep), Some(op)) if ep == op => None,
        (Some(ep), _) => Some(open_inheritable_log(ep)?),
        (None, _) => None,
    };

    let cmdline = if leaf.metadata.manifest.command_line.is_empty() {
        format!("\"{}\"", leaf.metadata.manifest.exe_path)
    } else {
        leaf.metadata.manifest.command_line.clone()
    };

    let effective_wd = if let Some(ws) = &abs_ws {
        ws.display().to_string()
    } else {
        leaf.metadata.manifest.working_dir.clone()
    };

    let spawn_opts = SpawnOptions {
        exe_path: leaf.metadata.manifest.exe_path.clone(),
        command_line: cmdline,
        working_dir: Some(effective_wd),
        env_vars: merged_env,
        stdin_handle: None,
        stdout_handle: stdout_file.as_ref().map(|h| h.0),
        stderr_handle: stderr_file
            .as_ref()
            .map(|h| h.0)
            .or_else(|| stdout_file.as_ref().map(|h| h.0)),
    };

    let mut chosen_child: Option<SuspendedChild> = None;
    for _ in 0..16 {
        let cand = spawn_suspended_cet_off(&spawn_opts, true)?;
        if !child_initial_ranges_collide(&cand, chain) {
            chosen_child = Some(cand);
            break;
        }
        unsafe {
            let _ = TerminateProcess(cand.h_process, 1);
        }
    }
    let Some(child) = chosen_child else {
        if let Some(ref p) = tcp_reconnect_file_path {
            let _ = fs::remove_file(p);
        }
        if let Some(ref gp) = gpu_shared_file_path {
            let _ = fs::remove_file(gp);
        }
        bail!("unable to spawn collision-free child VA layout");
    };

    if let Some(job_h) = opts.pre_resume_job {
        if let Err(e) = unsafe {
            AssignProcessToJobObject(job_h, child.h_process)
                .context("pre-resume AssignProcessToJobObject failed on restore")
        } {
            if let Some(ref p) = tcp_reconnect_file_path {
                let _ = fs::remove_file(p);
            }
            if let Some(ref gp) = gpu_shared_file_path {
                let _ = fs::remove_file(gp);
            }
            return Err(e);
        }
    }

    let mut cow_mapped = 0usize;
    let mut cow_bytes = 0u64;
    let mut private_spans_written = 0usize;
    let mut mapped_cow_bases: HashSet<u64> = HashSet::new();

    let mem_res: Result<()> = (|| {
        for entry in chain {
            for &(ubase, usize_len) in &entry.image.metadata.unmapped_extents {
                if mapped_cow_bases.remove(&ubase) {
                    cow_mapped = cow_mapped.saturating_sub(1);
                    cow_bytes = cow_bytes.saturating_sub(usize_len);
                }
                unsafe {
                    let st =
                        NtUnmapViewOfSection(child.h_process.0, ubase as usize as *mut c_void);
                    if !nt_ok(st) {
                        let _ = VirtualFreeEx(
                            child.h_process,
                            ubase as usize as *mut c_void,
                            0,
                            MEM_RELEASE,
                        );
                    }
                }
            }

            for ext in &entry.image.metadata.cow_extents {
                if mapped_cow_bases.contains(&ext.allocation_base) {
                    unsafe {
                        let _ = NtUnmapViewOfSection(
                            child.h_process.0,
                            ext.allocation_base as usize as *mut c_void,
                        );
                    }
                }
                let mut base_ptr = ext.allocation_base as usize as *mut c_void;
                let mut offset = ext.file_offset as i64;
                let mut view_size = ext.size as usize;
                let prot = if ext.executable {
                    PAGE_EXECUTE_WRITECOPY.0
                } else {
                    PAGE_WRITECOPY.0
                };
                let st = unsafe {
                    NtMapViewOfSection(
                        entry.section_handle.0 .0,
                        child.h_process.0,
                        &mut base_ptr,
                        0,
                        0,
                        &mut offset,
                        &mut view_size,
                        VIEW_SHARE_INHERIT,
                        0,
                        prot,
                    )
                };
                if !nt_ok(st) {
                    let st2 = unsafe {
                        NtMapViewOfSection(
                            entry.section_handle.0 .0,
                            child.h_process.0,
                            &mut base_ptr,
                            0,
                            0,
                            &mut offset,
                            &mut view_size,
                            VIEW_SHARE_INHERIT,
                            0,
                            PAGE_WRITECOPY.0,
                        )
                    };
                    if !nt_ok(st2) {
                        bail!(
                            "NtMapViewOfSection failed for extent 0x{:x} (size=0x{:x}, off=0x{:x}): 0x{:08x}",
                            ext.allocation_base,
                            ext.size,
                            ext.file_offset,
                            st2 as u32
                        );
                    }
                }
                if mapped_cow_bases.insert(ext.allocation_base) {
                    cow_mapped += 1;
                    cow_bytes += ext.size;
                }
            }

            if let Some(inc_sec) = entry.image.metadata.incremental_payload_section_id {
                let blob = read_section_bytes(&entry.path, &entry.image.toc, inc_sec)?;
                for dp in &entry.image.metadata.dirty_pages {
                    let is_img = entry
                        .image
                        .metadata
                        .modules
                        .iter()
                        .any(|m| dp.page_va >= m.base && dp.page_va < m.base + m.size);
                    if is_img {
                        continue;
                    }
                    let s = dp.payload_offset as usize;
                    let e = s + 4096;
                    let mut old = PAGE_PROTECTION_FLAGS(0);
                    unsafe {
                        let _ = VirtualProtectEx(
                            child.h_process,
                            dp.page_va as usize as *const c_void,
                            4096,
                            PAGE_WRITECOPY,
                            &mut old,
                        );
                        WriteProcessMemory(
                            child.h_process,
                            dp.page_va as usize as *const c_void,
                            blob[s..e].as_ptr() as *const c_void,
                            4096,
                            None,
                        )
                        .with_context(|| format!("applying dirty page 0x{:x}", dp.page_va))?;

                        let target_prot = if dp.protect == 0 || dp.protect == PAGE_READWRITE.0 {
                            PAGE_WRITECOPY
                        } else if dp.protect == PAGE_EXECUTE_READWRITE.0 {
                            PAGE_EXECUTE_WRITECOPY
                        } else {
                            PAGE_PROTECTION_FLAGS(dp.protect)
                        };
                        if target_prot != PAGE_WRITECOPY {
                            let _ = VirtualProtectEx(
                                child.h_process,
                                dp.page_va as usize as *const c_void,
                                4096,
                                target_prot,
                                &mut old,
                            );
                        }
                    }
                }
            }
        }

        for sv in &leaf.metadata.shared_section_views {
            if sv.view_base == 0 || sv.view_size == 0 || sv.kernel_object_id == 0 {
                continue;
            }
            let Some(sec_h) = effective_prebuilt.shared_objects.get(&sv.kernel_object_id) else {
                bail!(
                    "missing backing section {} for shared_section_view at 0x{:x}",
                    sv.kernel_object_id,
                    sv.view_base
                );
            };
            let mut base_ptr = sv.view_base as usize as *mut c_void;
            let mut offset = sv.file_offset as i64;
            let mut vsize = sv.view_size as usize;
            let desired_prot = if sv.protect == 0 {
                PAGE_READWRITE.0
            } else {
                sv.protect
            };
            let mut st = unsafe {
                NtMapViewOfSection(
                    sec_h.0 .0,
                    child.h_process.0,
                    &mut base_ptr,
                    0,
                    0,
                    &mut offset,
                    &mut vsize,
                    VIEW_SHARE_INHERIT,
                    0,
                    desired_prot,
                )
            };
            if !nt_ok(st) && desired_prot != PAGE_READWRITE.0 {
                base_ptr = sv.view_base as usize as *mut c_void;
                offset = sv.file_offset as i64;
                vsize = sv.view_size as usize;
                st = unsafe {
                    NtMapViewOfSection(
                        sec_h.0 .0,
                        child.h_process.0,
                        &mut base_ptr,
                        0,
                        0,
                        &mut offset,
                        &mut vsize,
                        VIEW_SHARE_INHERIT,
                        0,
                        PAGE_READWRITE.0,
                    )
                };
            }
            if !nt_ok(st) && desired_prot != PAGE_READONLY.0 {
                base_ptr = sv.view_base as usize as *mut c_void;
                offset = sv.file_offset as i64;
                vsize = sv.view_size as usize;
                st = unsafe {
                    NtMapViewOfSection(
                        sec_h.0 .0,
                        child.h_process.0,
                        &mut base_ptr,
                        0,
                        0,
                        &mut offset,
                        &mut vsize,
                        VIEW_SHARE_INHERIT,
                        0,
                        PAGE_READONLY.0,
                    )
                };
            }
            if !nt_ok(st) {
                bail!(
                    "NtMapViewOfSection failed for shared section view 0x{:x} (len=0x{:x}): 0x{:08x}",
                    sv.view_base,
                    sv.view_size,
                    st as u32
                );
            }
        }

        let priv_blob = match leaf.metadata.private_payload_section_id {
            Some(priv_sec_id) => read_section_bytes(&leaf_entry.path, &leaf.toc, priv_sec_id)?,
            None => Vec::new(),
        };
        if !leaf.metadata.private_allocations.is_empty() {
            let stack_alloc_bases: HashSet<u64> = leaf
                .metadata
                .threads
                .iter()
                .filter_map(|t| {
                    if t.deallocation_stack != 0 {
                        Some(t.deallocation_stack)
                    } else {
                        None
                    }
                })
                .collect();

            for pa in &leaf.metadata.private_allocations {
                if pa.is_image_data {
                    continue;
                }
                let is_thread_stack = stack_alloc_bases.contains(&pa.allocation_base);
                let has_exec = pa.committed_spans.iter().any(|s| (s.protect & 0xF0) != 0);
                let reserve_prot = if has_exec {
                    PAGE_EXECUTE_READWRITE
                } else {
                    PAGE_READWRITE
                };
                let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
                let q = unsafe {
                    VirtualQueryEx(
                        child.h_process,
                        Some(pa.allocation_base as usize as *const c_void),
                        &mut mbi,
                        size_of::<MEMORY_BASIC_INFORMATION>(),
                    )
                };
                if q != 0 && mbi.State == windows::Win32::System::Memory::MEM_FREE {
                    let max_end = pa
                        .committed_spans
                        .iter()
                        .map(|s| s.base.saturating_add(s.size))
                        .max()
                        .unwrap_or(pa.allocation_base + pa.reserve_size);
                    let eff_reserve = pa
                        .reserve_size
                        .max(max_end.saturating_sub(pa.allocation_base));
                    let reserved = unsafe {
                        VirtualAllocEx(
                            child.h_process,
                            Some(pa.allocation_base as usize as *const c_void),
                            eff_reserve as usize,
                            MEM_RESERVE,
                            reserve_prot,
                        )
                    };
                    if reserved.is_null() {
                        bail!(
                            "VirtualAllocEx(RESERVE) failed at 0x{:x} len=0x{:x}",
                            pa.allocation_base,
                            eff_reserve
                        );
                    }
                }

                if leaf.metadata.manifest.runtime_instrumented
                    && is_thread_stack
                    && pa.reserve_size > 0x3000
                {
                    let usable_base = pa.allocation_base + 0x2000;
                    let usable_len = (pa.reserve_size - 0x2000) as usize;
                    let committed_stack = unsafe {
                        VirtualAllocEx(
                            child.h_process,
                            Some(usable_base as usize as *const c_void),
                            usable_len,
                            MEM_COMMIT,
                            PAGE_READWRITE,
                        )
                    };
                    if committed_stack.is_null() {
                        bail!(
                            "VirtualAllocEx(COMMIT stack) failed at 0x{:x} len=0x{:x}",
                            usable_base,
                            usable_len
                        );
                    }
                    let bottom_guard = pa.allocation_base + 0x1000;
                    unsafe {
                        let _ = VirtualAllocEx(
                            child.h_process,
                            Some(bottom_guard as usize as *const c_void),
                            0x1000,
                            MEM_COMMIT,
                            PAGE_READWRITE | PAGE_GUARD,
                        );
                    }
                }

                for span in &pa.committed_spans {
                    let commit_prot = if has_exec {
                        PAGE_EXECUTE_READWRITE
                    } else {
                        PAGE_READWRITE
                    };
                    let committed = unsafe {
                        VirtualAllocEx(
                            child.h_process,
                            Some(span.base as usize as *const c_void),
                            span.size as usize,
                            MEM_COMMIT,
                            commit_prot,
                        )
                    };
                    if committed.is_null() {
                        bail!(
                            "VirtualAllocEx(COMMIT) failed at 0x{:x} len=0x{:x}",
                            span.base,
                            span.size
                        );
                    }
                    let s = span.payload_offset as usize;
                    let e = s + span.size as usize;
                    unsafe {
                        WriteProcessMemory(
                            child.h_process,
                            span.base as usize as *const c_void,
                            priv_blob[s..e].as_ptr() as *const c_void,
                            span.size as usize,
                            None,
                        )
                        .with_context(|| format!("writing private span 0x{:x}", span.base))?;
                    }
                    if span.protect != 0 && span.protect != PAGE_READWRITE.0 {
                        let mut old = PAGE_PROTECTION_FLAGS(0);
                        unsafe {
                            let _ = VirtualProtectEx(
                                child.h_process,
                                span.base as usize as *const c_void,
                                span.size as usize,
                                PAGE_PROTECTION_FLAGS(span.protect),
                                &mut old,
                            );
                        }
                    }
                    private_spans_written += 1;
                }

                if !leaf.metadata.manifest.runtime_instrumented || !is_thread_stack {
                    for gs in &pa.guard_spans {
                        let gs_prot = if (gs.protect & PAGE_NOACCESS.0) != 0 {
                            PAGE_NOACCESS
                        } else {
                            PAGE_READWRITE | PAGE_GUARD
                        };
                        let gptr = unsafe {
                            VirtualAllocEx(
                                child.h_process,
                                Some(gs.base as usize as *const c_void),
                                gs.size as usize,
                                MEM_COMMIT,
                                gs_prot,
                            )
                        };
                        if gptr.is_null() {
                            let mut old = PAGE_PROTECTION_FLAGS(0);
                            unsafe {
                                let _ = VirtualProtectEx(
                                    child.h_process,
                                    gs.base as usize as *const c_void,
                                    gs.size as usize,
                                    gs_prot,
                                    &mut old,
                                );
                            }
                        }
                    }
                }
            }
        }
        Ok(())
    })();

    if let Err(e) = mem_res {
        unsafe {
            let _ = TerminateProcess(child.h_process, 1);
        }
        let _ = fs::remove_file(&fidelity_report_path);
        if let Some(ref p) = tcp_reconnect_file_path {
            let _ = fs::remove_file(p);
        }
        return Err(e);
    }

    if let Some(agent_pos) = leaf
        .metadata
        .modules
        .iter()
        .position(|m| m.tier == ModuleTier::AgentRuntime)
    {
        for m in leaf.metadata.modules.iter().skip(agent_pos + 1) {
            if m.tier == ModuleTier::RuntimeOrApp && m.base != 0 && m.size != 0 {
                let _ = unsafe {
                    VirtualAllocEx(
                        child.h_process,
                        Some(m.base as usize as *const c_void),
                        m.size as usize,
                        MEM_RESERVE,
                        PAGE_NOACCESS,
                    )
                };
            }
        }
    } else {
        let static_closure = collect_static_import_closure(leaf);
        for m in &leaf.metadata.modules {
            if m.tier == ModuleTier::RuntimeOrApp
                && m.base != 0
                && m.size != 0
                && !static_closure.contains(&m.basename_lower)
            {
                let _ = unsafe {
                    VirtualAllocEx(
                        child.h_process,
                        Some(m.base as usize as *const c_void),
                        m.size as usize,
                        MEM_RESERVE,
                        PAGE_NOACCESS,
                    )
                };
            }
        }
    }

    let mut handle_fidelity = match reconstruct_handles_exact_ext(
        child.h_process,
        leaf.metadata.manifest.original_pid,
        leaf.metadata.manifest.runtime_instrumented,
        tree_ctx.is_some(),
        &leaf.metadata.handles,
        &leaf.metadata.wait_completion_packets,
        abs_ws.as_deref(),
        abs_ov.as_deref(),
        abs_replay_orig.as_deref(),
        opts.strict_fidelity,
        Some(effective_prebuilt),
    ) {
        Ok(rep) => rep,
        Err(e) => {
            unsafe {
                let _ = TerminateProcess(child.h_process, 1);
            }
            let _ = fs::remove_file(&fidelity_report_path);
            if let Some(ref p) = tcp_reconnect_file_path {
                let _ = fs::remove_file(p);
            }
            if let Some(ref gp) = gpu_shared_file_path {
                let _ = fs::remove_file(gp);
            }
            return Err(e);
        }
    };

    if let (Some(ref escrow_pipe), Some(ref tcp_path)) =
        (&opts.tcp_escrow_pipe, &tcp_reconnect_file_path)
    {
        if !escrow_wanted_sockets.is_empty() {
            let wanted_len = escrow_wanted_sockets.len();
            let dup_res = send_escrow_control_rpc(
                escrow_pipe,
                &EscrowControlReq::DuplicateForRestore {
                    target_pid: child.pid,
                    wanted_sockets: escrow_wanted_sockets,
                },
            );
            match dup_res {
                Ok(EscrowControlResp::DuplicatedForRestore { items }) => {
                    if items.len() != wanted_len {
                        unsafe {
                            let _ = TerminateProcess(child.h_process, 1);
                        }
                        let _ = fs::remove_file(&fidelity_report_path);
                        let _ = fs::remove_file(tcp_path);
                        if let Some(ref gp) = gpu_shared_file_path {
                            let _ = fs::remove_file(gp);
                        }
                        bail!(
                            "TCP socket escrow returned {} of {} required sockets",
                            items.len(),
                            wanted_len
                        );
                    }
                    for (sock_h, _src_pid, _src_sock, proto_info_bytes) in items {
                        tcp_directives.retain(|d| d.socket_handle != sock_h);
                        tcp_directives.push(TcpReconnectDirective {
                            socket_handle: sock_h,
                            action: TcpReconnectAction::AdoptEscrowedProtocolInfo {
                                proto_info_bytes,
                            },
                        });
                    }
                    if let Err(e) = fs::write(tcp_path, serde_json::to_vec(&tcp_directives)?) {
                        unsafe {
                            let _ = TerminateProcess(child.h_process, 1);
                        }
                        let _ = fs::remove_file(&fidelity_report_path);
                        let _ = fs::remove_file(tcp_path);
                        if let Some(ref gp) = gpu_shared_file_path {
                            let _ = fs::remove_file(gp);
                        }
                        return Err(e.into());
                    }
                }
                Ok(EscrowControlResp::Error(msg)) => {
                    unsafe {
                        let _ = TerminateProcess(child.h_process, 1);
                    }
                    let _ = fs::remove_file(&fidelity_report_path);
                    let _ = fs::remove_file(tcp_path);
                    if let Some(ref gp) = gpu_shared_file_path {
                        let _ = fs::remove_file(gp);
                    }
                    bail!("TCP socket escrow DuplicateForRestore failed: {msg}");
                }
                Ok(other) => {
                    unsafe {
                        let _ = TerminateProcess(child.h_process, 1);
                    }
                    let _ = fs::remove_file(&fidelity_report_path);
                    let _ = fs::remove_file(tcp_path);
                    if let Some(ref gp) = gpu_shared_file_path {
                        let _ = fs::remove_file(gp);
                    }
                    bail!("unexpected TCP socket escrow response: {other:?}");
                }
                Err(e) => {
                    unsafe {
                        let _ = TerminateProcess(child.h_process, 1);
                    }
                    let _ = fs::remove_file(&fidelity_report_path);
                    let _ = fs::remove_file(tcp_path);
                    if let Some(ref gp) = gpu_shared_file_path {
                        let _ = fs::remove_file(gp);
                    }
                    return Err(e);
                }
            }
        }
    }

    if let (Some(ref broker), Some(ref gp)) = (&opts.gpu_weight_broker, &gpu_shared_file_path) {
        if let Err(e) = broker.write_specs_for_child(child.h_process, gp) {
            unsafe {
                let _ = TerminateProcess(child.h_process, 1);
            }
            let _ = fs::remove_file(&fidelity_report_path);
            if let Some(ref p) = tcp_reconnect_file_path {
                let _ = fs::remove_file(p);
            }
            let _ = fs::remove_file(gp);
            return Err(e);
        }
    }

    if opts.restore_console {
        if let Some(ref cs) = leaf.metadata.console_state {
            replay_console_state_local(cs);
        }
    }

    if let Err(e) = wire_entrypoint_and_resume(&child, &abs_dll, "ntcr_runtime_restore") {
        unsafe {
            let _ = TerminateProcess(child.h_process, 1);
        }
        let _ = fs::remove_file(&fidelity_report_path);
        if let Some(ref p) = tcp_reconnect_file_path {
            let _ = fs::remove_file(p);
        }
        if let Some(ref gp) = gpu_shared_file_path {
            let _ = fs::remove_file(gp);
        }
        return Err(e);
    }

    let wait_handles = [ready_event.0, child.h_process];
    let wait_rc = unsafe { WaitForMultipleObjects(&wait_handles, false, 15_000) };
    let inproc_rep: InprocFidelityReport = fs::read(&fidelity_report_path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    let _ = fs::remove_file(&fidelity_report_path);
    if let Some(ref p) = tcp_reconnect_file_path {
        let _ = fs::remove_file(p);
    }
    if let Some(ref gp) = gpu_shared_file_path {
        let _ = fs::remove_file(gp);
    }

    if let Some(ref gpu_err) = inproc_rep.gpu_restore_error {
        unsafe {
            let _ = TerminateProcess(child.h_process, 1);
        }
        bail!("CUDA GPU restore failed in child pid={}: {gpu_err}", child.pid);
    }
    if let Some(ref cb_err) = inproc_rep.cross_build_error {
        unsafe {
            let _ = TerminateProcess(child.h_process, 1);
        }
        bail!("cross-build restore failed in child pid={}: {cb_err}", child.pid);
    }
    if let Some(ref broker) = opts.gpu_weight_broker {
        if broker.shared_weights_bytes > 0
            && (inproc_rep.gpu_shared_imported_bytes != broker.shared_weights_bytes
                || inproc_rep.gpu_shared_imported_extents == 0)
        {
            unsafe {
                let _ = TerminateProcess(child.h_process, 1);
            }
            bail!(
                "shared CUDA VRAM import mismatch in child pid={}: imported {} bytes across {} extents, expected {} bytes",
                child.pid,
                inproc_rep.gpu_shared_imported_bytes,
                inproc_rep.gpu_shared_imported_extents,
                broker.shared_weights_bytes
            );
        }
    }

    for slot in inproc_rep
        .worker_handles_failed
        .iter()
        .chain(inproc_rep.sockets_failed.iter())
    {
        if !handle_fidelity.failed_slots.contains(slot) {
            handle_fidelity.failed_slots.push(*slot);
            handle_fidelity.exact_restored = handle_fidelity.exact_restored.saturating_sub(1);
        }
    }
    for slot in &inproc_rep.wait_packets_failed {
        if !handle_fidelity.failed_slots.contains(slot) {
            handle_fidelity.failed_slots.push(*slot);
        }
    }
    handle_fidelity.socket_ephemeral_fallbacks = inproc_rep.socket_ephemeral_fallbacks.clone();
    handle_fidelity.iocp_failures =
        inproc_rep.iocp_associations_failed.len() + inproc_rep.iocp_packets_failed;

    if wait_rc != WAIT_OBJECT_0 {
        let mut exit_code = 0u32;
        let _ = unsafe { GetExitCodeProcess(child.h_process, &mut exit_code) };
        unsafe {
            let _ = TerminateProcess(child.h_process, 1);
        }
        let slot_desc: Vec<String> = handle_fidelity
            .failed_slots
            .iter()
            .map(|s| {
                leaf.metadata
                    .handles
                    .iter()
                    .find(|h| h.handle_value == *s)
                    .map(|h| format!("0x{:x}={:?}", s, h.detail))
                    .unwrap_or_else(|| format!("0x{:x}=unmatched", s))
            })
            .collect();
        bail!(
            "restored child pid={} failed handoff (wait={:?}, exit_code=0x{:08x}, failed_slots={:?}, iocp_failures={})",
            child.pid,
            wait_rc,
            exit_code,
            slot_desc,
            handle_fidelity.iocp_failures
        );
    }

    if opts.strict_fidelity
        && (!handle_fidelity.failed_slots.is_empty()
            || !handle_fidelity.socket_ephemeral_fallbacks.is_empty()
            || handle_fidelity.iocp_failures > 0)
    {
        unsafe {
            let _ = TerminateProcess(child.h_process, 1);
        }
        bail!(
            "strict fidelity violation in child pid={}: failed_slots={:x?}, socket_fallbacks={:?}, iocp_failures={}",
            child.pid,
            handle_fidelity.failed_slots,
            handle_fidelity.socket_ephemeral_fallbacks,
            handle_fidelity.iocp_failures
        );
    }

    let elapsed_ms = t0.elapsed().as_millis() as u64;
    let (restored_pid, h_proc_out) = child.into_process_handle();
    proxy_abort_guard.commit();

    let receipt = RestoreReceipt {
        restored_pid,
        original_pid: leaf.metadata.manifest.original_pid,
        branch_id: opts.branch_id.clone(),
        image_id: ntcr_format::hex_digest(&leaf.header.image_id),
        image_path: abs_image.display().to_string(),
        cow_extents_mapped: cow_mapped,
        cow_bytes_shared: cow_bytes,
        private_spans_written,
        handles_restored: handle_fidelity.exact_restored,
        handle_fidelity,
        threads_restored: leaf.metadata.threads.len(),
        cuda_gpu_restored: leaf.metadata.gpu_state.is_some(),
        gpu_extents_restored: leaf
            .metadata
            .gpu_state
            .as_ref()
            .map(|g| g.extents.len())
            .unwrap_or(0),
        gpu_shared_imported_bytes: inproc_rep.gpu_shared_imported_bytes,
        gpu_shared_imported_extents: inproc_rep.gpu_shared_imported_extents,
        elapsed_ms,
    };

    Ok((receipt, h_proc_out))
}

pub struct BranchSpec {
    pub branch_id: String,
    pub extra_env: Vec<(String, String)>,
    pub overlay_dir: Option<PathBuf>,
    pub stdout_log: Option<PathBuf>,
}

pub fn fork_branches_from_image(
    image_path: &Path,
    runtime_dll: &Path,
    workspace_root: Option<&Path>,
    specs: &[BranchSpec],
    wait_for_completion_ms: Option<u32>,
) -> Result<ForkMatrixReceipt> {
    let t0 = Instant::now();
    let chain = load_section_chain(image_path)?;
    let section_load_ms = t0.elapsed().as_millis() as u64;
    let leaf = &chain.last().unwrap().image;
    let image_id = ntcr_format::hex_digest(&leaf.header.image_id);

    let broker_opt = if specs.len() > 1
        && leaf
            .metadata
            .gpu_state
            .as_ref()
            .map(|g| g.extents.iter().any(|e| e.immutable_sealed))
            .unwrap_or(false)
    {
        let pairs: Vec<(PathBuf, VerifiedImage)> = chain
            .iter()
            .map(|e| (e.path.clone(), e.image.clone()))
            .collect();
        GpuWeightBroker::try_from_chain(&pairs)?.map(std::sync::Arc::new)
    } else {
        None
    };
    let gpu_shared_weights_bytes = broker_opt
        .as_ref()
        .map(|b| b.shared_weights_bytes)
        .unwrap_or(0);

    let spawn_results: Vec<Result<(ForkBranchResult, usize)>> = std::thread::scope(|s| {
        let mut handles = Vec::with_capacity(specs.len());
        for spec in specs {
            let chain_ref = &chain;
            let broker_clone = broker_opt.clone();
            handles.push(s.spawn(move || -> Result<(ForkBranchResult, usize)> {
                let ropts = RestoreOptions {
                    image_path: image_path.to_path_buf(),
                    runtime_dll: runtime_dll.to_path_buf(),
                    branch_id: spec.branch_id.clone(),
                    extra_env: spec.extra_env.clone(),
                    workspace_root: workspace_root.map(|p| p.to_path_buf()),
                    overlay_root: spec.overlay_dir.clone(),
                    replay_orig_workspace: None,
                    stdout_log: spec.stdout_log.clone(),
                    stderr_log: spec.stdout_log.clone(),
                    pre_resume_job: None,
                    strict_fidelity: false,
                    virtualize_pid: false,
                    tcp_proxy_pipe: None,
                    tcp_escrow_pipe: None,
                    gpu_weight_broker: broker_clone,
                    restore_console: false,
                };
                let (receipt, h_proc) = restore_with_loaded_chain(chain_ref, &ropts, None)?;
                Ok((
                    ForkBranchResult {
                        branch_id: spec.branch_id.clone(),
                        pid: receipt.restored_pid,
                        overlay_dir: spec.overlay_dir.as_ref().map(|p| p.display().to_string()),
                        stdout_log: spec.stdout_log.as_ref().map(|p| p.display().to_string()),
                        exit_code: None,
                        receipt,
                    },
                    h_proc.0 as usize,
                ))
            }));
        }
        handles
            .into_iter()
            .map(|jh| {
                jh.join()
                    .unwrap_or_else(|_| Err(anyhow::anyhow!("fork worker thread panicked")))
            })
            .collect()
    });

    let mut running: Vec<(ForkBranchResult, HANDLE)> = Vec::with_capacity(specs.len());
    let mut first_err: Option<anyhow::Error> = None;
    for res in spawn_results {
        match res {
            Ok((fres, h_raw)) => running.push((fres, HANDLE(h_raw as *mut c_void))),
            Err(e) => {
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }
    }
    if let Some(err) = first_err {
        for (_, hp) in running {
            unsafe {
                let _ = TerminateProcess(hp, 1);
                let _ = CloseHandle(hp);
            }
        }
        return Err(err);
    }

    drop(broker_opt);
    let total_spawn_elapsed_ms = t0.elapsed().as_millis() as u64;

    if let Some(timeout_ms) = wait_for_completion_ms {
        let wait_deadline = Instant::now() + std::time::Duration::from_millis(timeout_ms as u64);
        for (res, hp) in &mut running {
            let rem_ms = wait_deadline
                .saturating_duration_since(Instant::now())
                .as_millis()
                .min(u32::MAX as u128) as u32;
            unsafe {
                let wrc = windows::Win32::System::Threading::WaitForSingleObject(*hp, rem_ms);
                if wrc == WAIT_OBJECT_0 {
                    let mut code = 0u32;
                    if GetExitCodeProcess(*hp, &mut code).is_ok() {
                        res.exit_code = Some(code);
                    }
                }
            }
        }
    }

    let mut branches = Vec::with_capacity(running.len());
    for (res, hp) in running {
        unsafe {
            let _ = CloseHandle(hp);
        }
        branches.push(res);
    }

    Ok(ForkMatrixReceipt {
        source_image: image_path.display().to_string(),
        image_id,
        branch_count: branches.len(),
        section_load_ms,
        total_spawn_elapsed_ms,
        gpu_shared_weights_bytes,
        branches,
    })
}

pub fn restore_tree(tree_dir: &Path, runtime_dll: &Path) -> Result<Vec<RestoreReceipt>> {
    restore_tree_with_options(tree_dir, runtime_dll, false)
}

pub fn restore_tree_with_options(
    tree_dir: &Path,
    runtime_dll: &Path,
    virtualize_pid: bool,
) -> Result<Vec<RestoreReceipt>> {
    restore_tree_full(tree_dir, runtime_dll, virtualize_pid, false)
}

pub fn restore_tree_full(
    tree_dir: &Path,
    runtime_dll: &Path,
    virtualize_pid: bool,
    strict_fidelity: bool,
) -> Result<Vec<RestoreReceipt>> {
    let (receipts, handles) = restore_tree_handles_full(
        tree_dir,
        runtime_dll,
        virtualize_pid,
        strict_fidelity,
    )?;
    for hp in handles {
        unsafe {
            let _ = CloseHandle(hp);
        }
    }
    Ok(receipts)
}

pub fn restore_tree_handles_with_options(
    tree_dir: &Path,
    runtime_dll: &Path,
    virtualize_pid: bool,
) -> Result<(Vec<RestoreReceipt>, Vec<HANDLE>)> {
    restore_tree_handles_full(tree_dir, runtime_dll, virtualize_pid, false)
}

pub fn restore_tree_handles_full(
    tree_dir: &Path,
    runtime_dll: &Path,
    virtualize_pid: bool,
    strict_fidelity: bool,
) -> Result<(Vec<RestoreReceipt>, Vec<HANDLE>)> {
    let manifest_bytes = fs::read(tree_dir.join("tree.json")).context("reading tree.json")?;
    let manifest: ProcessTreeManifest = serde_json::from_slice(&manifest_bytes)?;
    if manifest.nodes.is_empty() {
        return Ok((Vec::new(), Vec::new()));
    }

    let mut loaded_nodes: Vec<(u32, u32, PathBuf, Vec<SectionChainEntry>)> =
        Vec::with_capacity(manifest.nodes.len());
    for node in &manifest.nodes {
        let img_path = tree_dir.join(&node.image_file);
        let chain = load_section_chain(&img_path)?;
        loaded_nodes.push((node.pid, node.parent_pid, img_path, chain));
    }

    let leaf_refs: Vec<(u32, &VerifiedImage)> = loaded_nodes
        .iter()
        .map(|(orig_pid, _, _, chain)| (*orig_pid, &chain.last().unwrap().image))
        .collect();

    let prebuilt = build_prebuilt_resources_for_images(&leaf_refs, true)?;
    let tcp_directives_map = build_tree_tcp_reconnect_directives(&leaf_refs)?;

    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let seq = RESTORE_SEQ.fetch_add(1, Ordering::Relaxed);
    let thaw_event_name = format!(r"Local\ntcr_thaw_{}_{}_{}", std::process::id(), seq, nonce);
    let thaw_wide = to_wide_z(&thaw_event_name);
    let thaw_event = AutoHandle(
        unsafe { CreateEventW(None, true, false, PCWSTR(thaw_wide.as_ptr())) }
            .context("CreateEventW(tree thaw)")?,
    );

    let empty_dirs: Vec<TcpReconnectDirective> = Vec::new();
    let spawn_results: Vec<Result<(u32, RestoreReceipt, usize)>> = std::thread::scope(|s| {
        let mut joins = Vec::with_capacity(loaded_nodes.len());
        let prebuilt_ref = &prebuilt;
        let thaw_ref = thaw_event_name.as_str();
        let dirs_map_ref = &tcp_directives_map;
        let empty_ref = &empty_dirs;

        for (orig_pid, orig_ppid, img_path, chain) in &loaded_nodes {
            let pid_val = *orig_pid;
            let ppid_val = *orig_ppid;
            let path_clone = img_path.clone();
            let dll_clone = runtime_dll.to_path_buf();
            let node_dirs = dirs_map_ref
                .get(&pid_val)
                .map(|v| v.as_slice())
                .unwrap_or(empty_ref.as_slice());

            joins.push(s.spawn(move || -> Result<(u32, RestoreReceipt, usize)> {
                let mut opts =
                    RestoreOptions::basic(path_clone, dll_clone, format!("tree-{pid_val}"));
                opts.virtualize_pid = virtualize_pid;
                opts.strict_fidelity = strict_fidelity;
                if virtualize_pid && ppid_val != 0 {
                    opts.extra_env
                        .push((ENV_VIRTUAL_PPID.into(), ppid_val.to_string()));
                }
                let tctx = TreeNodeRestoreContext {
                    prebuilt: prebuilt_ref,
                    thaw_event_name: thaw_ref,
                    tcp_directives: node_dirs,
                };
                let (rec, hp) = restore_with_loaded_chain(chain, &opts, Some(&tctx))?;
                Ok((pid_val, rec, hp.0 as usize))
            }));
        }

        joins
            .into_iter()
            .map(|j| {
                j.join()
                    .unwrap_or_else(|_| Err(anyhow::anyhow!("restore_tree worker panicked")))
            })
            .collect()
    });

    let mut spawned: Vec<(u32, RestoreReceipt, HANDLE)> = Vec::with_capacity(loaded_nodes.len());
    let mut first_err: Option<anyhow::Error> = None;
    for res in spawn_results {
        match res {
            Ok((orig_pid, rec, h_raw)) => {
                spawned.push((orig_pid, rec, HANDLE(h_raw as *mut c_void)))
            }
            Err(e) => {
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }
    }

    if let Some(err) = first_err {
        for (_, _, hp) in spawned {
            unsafe {
                let _ = TerminateProcess(hp, 1);
                let _ = CloseHandle(hp);
            }
        }
        return Err(err);
    }

    let mut pid_to_handle: HashMap<u32, HANDLE> = HashMap::new();
    for &(orig_pid, _, hp) in &spawned {
        pid_to_handle.insert(orig_pid, hp);
    }

    let mut child_slot_err: Option<anyhow::Error> = None;
    for (idx, (orig_pid, rec, hp)) in spawned.iter_mut().enumerate() {
        let leaf_img = &loaded_nodes[idx].3.last().unwrap().image;
        debug_assert_eq!(loaded_nodes[idx].0, *orig_pid);
        for hrec in &leaf_img.metadata.handles {
            if let HandleDetail::ChildProcess {
                target_original_pid,
            } = &hrec.detail
            {
                let placed_ok = if let Some(&target_hp) = pid_to_handle.get(target_original_pid) {
                    replace_remote_handle_slot(*hp, target_hp, hrec.handle_value, hrec.inheritable)
                } else {
                    false
                };
                if !placed_ok {
                    if !rec.handle_fidelity.failed_slots.contains(&hrec.handle_value) {
                        rec.handle_fidelity.failed_slots.push(hrec.handle_value);
                        rec.handle_fidelity.exact_restored =
                            rec.handle_fidelity.exact_restored.saturating_sub(1);
                        rec.handles_restored = rec.handle_fidelity.exact_restored;
                    }
                    if child_slot_err.is_none() {
                        child_slot_err = Some(anyhow::anyhow!(
                            "failed wiring ChildProcess handle slot 0x{:x} in restored tree node {}",
                            hrec.handle_value,
                            orig_pid
                        ));
                    }
                }
            }
        }
    }
    if let Some(err) = child_slot_err {
        for (_, _, hp) in spawned {
            unsafe {
                let _ = TerminateProcess(hp, 1);
                let _ = CloseHandle(hp);
            }
        }
        return Err(err);
    }

    unsafe {
        let _ = SetEvent(thaw_event.0);
    }

    for (_, rec, _) in &spawned {
        let ctl_pipe = format!(r"\\.\pipe\ntcr_ctl_{}", rec.restored_pid);
        let wpipe = to_wide_z(&ctl_pipe);
        let deadline = Instant::now() + std::time::Duration::from_secs(2);
        while Instant::now() < deadline {
            if unsafe { WaitNamedPipeW(PCWSTR(wpipe.as_ptr()), 10) }.as_bool() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
    }

    let mut receipts = Vec::with_capacity(spawned.len());
    let mut out_handles = Vec::with_capacity(spawned.len());
    for (_, rec, hp) in spawned {
        receipts.push(rec);
        out_handles.push(hp);
    }
    Ok((receipts, out_handles))
}

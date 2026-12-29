use anyhow::{bail, Context, Result};
use ntcr_ipc::{
    decode_frame, encode_frame, normalize_escrow_pipe_name, EscrowControlReq, EscrowControlResp,
    EscrowedSocketMeta,
};
use ntcr_sys::AutoHandle;
use std::os::windows::ffi::OsStrExt;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, ERROR_IO_PENDING, ERROR_PIPE_CONNECTED, GENERIC_READ,
    GENERIC_WRITE, GetLastError, HANDLE, WAIT_OBJECT_0,
};
use windows::Win32::Networking::WinSock::{WSAGetLastError, WSAStartup, WSADATA};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FlushFileBuffers, ReadFile, WriteFile, FILE_ATTRIBUTE_NORMAL,
    FILE_FLAG_OVERLAPPED, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING, PIPE_ACCESS_DUPLEX,
};
use windows::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE, PIPE_TYPE_BYTE,
    PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};
use windows::Win32::System::Threading::{
    CreateEventW, OpenProcess, WaitForSingleObject, PROCESS_SYNCHRONIZE,
};

const MAX_CONCURRENT_ESCROW_CLIENTS: usize = 64;
const ESCROW_PIPE_IO_TIMEOUT_MS: u32 = 10_000;

#[repr(C)]
#[derive(Clone, Copy)]
struct RawGuid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct WsaProtocolChainRaw {
    chain_len: i32,
    chain_entries: [u32; 7],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct WsaProtocolInfoWRaw {
    service_flags1: u32,
    service_flags2: u32,
    service_flags3: u32,
    service_flags4: u32,
    provider_flags: u32,
    provider_id: RawGuid,
    catalog_entry_id: u32,
    protocol_chain: WsaProtocolChainRaw,
    version: i32,
    address_family: i32,
    max_sock_addr: i32,
    min_sock_addr: i32,
    socket_type: i32,
    protocol: i32,
    protocol_max_offset: i32,
    network_byte_order: i32,
    security_scheme: i32,
    message_size: u32,
    provider_reserved: u32,
    protocol_name: [u16; 256],
}

const _: () = assert!(std::mem::size_of::<WsaProtocolInfoWRaw>() == 628);

#[link(name = "ws2_32")]
extern "system" {
    fn WSADuplicateSocketW(
        s: usize,
        process_id: u32,
        protocol_info: *mut WsaProtocolInfoWRaw,
    ) -> i32;
    fn WSASocketW(
        af: i32,
        ty: i32,
        protocol: i32,
        protocol_info: *const WsaProtocolInfoWRaw,
        g: u32,
        flags: u32,
    ) -> usize;
    fn closesocket(s: usize) -> i32;
}

struct HeldEscrowSocket {
    meta: EscrowedSocketMeta,
    held_sock: usize,
    owner_pid: u32,
}

struct HeapPipeIo {
    ov: OVERLAPPED,
    buf: Vec<u8>,
}

pub struct RunningTcpEscrow {
    pub ctl_pipe_name: String,
    pub escrow_pid: u32,
    stop_flag: Arc<AtomicBool>,
    ctl_join: Option<std::thread::JoinHandle<()>>,
}

impl RunningTcpEscrow {
    pub fn shutdown(&mut self) {
        self.stop_flag.store(true, Ordering::Release);
        let _ = send_escrow_control_rpc(&self.ctl_pipe_name, &EscrowControlReq::Shutdown);
        if let Some(j) = self.ctl_join.take() {
            let _ = j.join();
        }
    }
}

impl Drop for RunningTcpEscrow {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn ensure_winsock() -> Result<()> {
    unsafe {
        let mut wsa: WSADATA = std::mem::zeroed();
        let rc = WSAStartup(0x0202, &mut wsa);
        if rc != 0 {
            bail!("WSAStartup failed in tcp_escrow: {rc}");
        }
    }
    Ok(())
}

fn sockaddr_port_and_canonical_ip(sa: &[u8]) -> Option<(u16, [u8; 16])> {
    if sa.len() < 8 {
        return None;
    }
    let family = u16::from_le_bytes([sa[0], sa[1]]);
    let port = u16::from_be_bytes([sa[2], sa[3]]);
    if port == 0 {
        return None;
    }
    if family == 2 {
        let mut raw = [0u8; 16];
        raw[10] = 0xFF;
        raw[11] = 0xFF;
        raw[12..16].copy_from_slice(&sa[4..8]);
        Some((port, raw))
    } else if family == 23 && sa.len() >= 24 {
        let mut raw = [0u8; 16];
        raw.copy_from_slice(&sa[8..24]);
        Some((port, raw))
    } else {
        None
    }
}

fn endpoints_equivalent(a: &[u8], b: &[u8]) -> bool {
    if a == b && !a.is_empty() {
        return true;
    }
    let (Some((pa, ra)), Some((pb, rb))) = (
        sockaddr_port_and_canonical_ip(a),
        sockaddr_port_and_canonical_ip(b),
    ) else {
        return false;
    };
    pa == pb && ra == rb
}

fn is_process_still_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    unsafe {
        match OpenProcess(PROCESS_SYNCHRONIZE, false, pid) {
            Ok(h) => {
                if h.is_invalid() {
                    return false;
                }
                let alive = WaitForSingleObject(h, 0) != WAIT_OBJECT_0;
                let _ = CloseHandle(h);
                alive
            }
            Err(_) => GetLastError() == ERROR_ACCESS_DENIED,
        }
    }
}

unsafe fn overlapped_pipe_read_exact(
    pipe: HANDLE,
    dst: &mut [u8],
    timeout_ms: u32,
) -> Result<()> {
    let mut off = 0usize;
    let deadline = Instant::now() + Duration::from_millis(timeout_ms as u64);
    while off < dst.len() {
        let rem_ms = deadline
            .saturating_duration_since(Instant::now())
            .as_millis()
            .min(u32::MAX as u128) as u32;
        if rem_ms == 0 {
            bail!("timed out reading from escrow pipe");
        }
        let ev = CreateEventW(None, true, false, PCWSTR::null())?;
        let chunk_len = dst.len() - off;
        let mut io_box = Box::new(HeapPipeIo {
            ov: OVERLAPPED {
                hEvent: ev,
                ..Default::default()
            },
            buf: vec![0u8; chunk_len],
        });
        let mut got_now = 0u32;
        let read_res = ReadFile(
            pipe,
            Some(&mut io_box.buf[..]),
            Some(&mut got_now),
            Some(&mut io_box.ov as *mut OVERLAPPED),
        );
        if read_res.is_err() && GetLastError() != ERROR_IO_PENDING {
            let err = GetLastError().0;
            let _ = CloseHandle(ev);
            bail!("ReadFile on escrow pipe failed with Win32 error {err}");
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
            bail!("timed out waiting for escrow pipe ReadFile");
        }
        let mut transferred = 0u32;
        let gor = GetOverlappedResult(pipe, &io_box.ov, &mut transferred, false);
        let _ = CloseHandle(ev);
        gor.context("GetOverlappedResult(ReadFile) failed on escrow pipe")?;
        if transferred == 0 || (transferred as usize) > chunk_len {
            bail!("EOF or invalid byte count on escrow pipe ReadFile");
        }
        dst[off..off + transferred as usize]
            .copy_from_slice(&io_box.buf[..transferred as usize]);
        off += transferred as usize;
    }
    Ok(())
}

unsafe fn overlapped_pipe_write_all(
    pipe: HANDLE,
    src: &[u8],
    timeout_ms: u32,
) -> Result<()> {
    let mut off = 0usize;
    let deadline = Instant::now() + Duration::from_millis(timeout_ms as u64);
    while off < src.len() {
        let rem_ms = deadline
            .saturating_duration_since(Instant::now())
            .as_millis()
            .min(u32::MAX as u128) as u32;
        if rem_ms == 0 {
            bail!("timed out writing to escrow pipe");
        }
        let ev = CreateEventW(None, true, false, PCWSTR::null())?;
        let mut io_box = Box::new(HeapPipeIo {
            ov: OVERLAPPED {
                hEvent: ev,
                ..Default::default()
            },
            buf: src[off..].to_vec(),
        });
        let mut sent_now = 0u32;
        let write_res = WriteFile(
            pipe,
            Some(&io_box.buf[..]),
            Some(&mut sent_now),
            Some(&mut io_box.ov as *mut OVERLAPPED),
        );
        if write_res.is_err() && GetLastError() != ERROR_IO_PENDING {
            let err = GetLastError().0;
            let _ = CloseHandle(ev);
            bail!("WriteFile on escrow pipe failed with Win32 error {err}");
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
            bail!("timed out waiting for escrow pipe WriteFile");
        }
        let mut transferred = 0u32;
        let gor = GetOverlappedResult(pipe, &io_box.ov, &mut transferred, false);
        let _ = CloseHandle(ev);
        gor.context("GetOverlappedResult(WriteFile) failed on escrow pipe")?;
        if transferred == 0 {
            bail!("zero bytes written on escrow pipe WriteFile");
        }
        off += transferred as usize;
    }
    Ok(())
}

fn handle_escrow_request(
    req: EscrowControlReq,
    held_sockets: &Mutex<Vec<HeldEscrowSocket>>,
    stop_flag: &AtomicBool,
) -> EscrowControlResp {
    let escrow_pid = std::process::id();
    match req {
        EscrowControlReq::Status => {
            let cnt = held_sockets.lock().map(|g| g.len()).unwrap_or(0);
            EscrowControlResp::Status {
                escrowed_count: cnt,
                escrow_pid,
            }
        }
        EscrowControlReq::QueryEscrowPid => EscrowControlResp::EscrowPid(escrow_pid),
        EscrowControlReq::RegisterSocket {
            meta,
            proto_info_bytes,
        } => {
            if proto_info_bytes.len() != std::mem::size_of::<WsaProtocolInfoWRaw>() {
                return EscrowControlResp::Error(format!(
                    "invalid WSAPROTOCOL_INFOW length {}",
                    proto_info_bytes.len()
                ));
            }
            let pinfo: WsaProtocolInfoWRaw = unsafe {
                std::ptr::read_unaligned(proto_info_bytes.as_ptr() as *const WsaProtocolInfoWRaw)
            };
            let adopted = unsafe { WSASocketW(-1, -1, -1, &pinfo, 0, 0x01) };
            if adopted == usize::MAX {
                let wsa_err = unsafe { WSAGetLastError().0 };
                return EscrowControlResp::Error(format!(
                    "WSASocketW(FROM_PROTOCOL_INFO) failed in escrow daemon wsa_err={wsa_err}"
                ));
            }
            let Ok(mut list) = held_sockets.lock() else {
                unsafe {
                    let _ = closesocket(adopted);
                }
                return EscrowControlResp::Error("escrow socket table poisoned".into());
            };
            let mut i = 0usize;
            while i < list.len() {
                let same_id =
                    meta.escrow_id != [0u8; 16] && list[i].meta.escrow_id == meta.escrow_id;
                let same_tuple = endpoints_equivalent(
                    &list[i].meta.bound_sockaddr,
                    &meta.bound_sockaddr,
                ) && endpoints_equivalent(
                    &list[i].meta.peer_sockaddr,
                    &meta.peer_sockaddr,
                );
                let same_src = list[i].meta.source_pid == meta.source_pid
                    && list[i].meta.source_socket_handle == meta.source_socket_handle;
                if same_id || same_tuple || same_src {
                    let old = list.swap_remove(i);
                    unsafe {
                        let _ = closesocket(old.held_sock);
                    }
                } else {
                    i += 1;
                }
            }
            let owner_pid = meta.source_pid;
            list.push(HeldEscrowSocket {
                meta,
                held_sock: adopted,
                owner_pid,
            });
            EscrowControlResp::Registered {
                escrow_slot: adopted as u64,
            }
        }
        EscrowControlReq::DuplicateForRestore {
            target_pid,
            wanted_sockets,
        } => {
            let Ok(mut list) = held_sockets.lock() else {
                return EscrowControlResp::Error("escrow socket table poisoned".into());
            };
            let mut used = vec![false; list.len()];
            let mut matched_indices = Vec::with_capacity(wanted_sockets.len());
            let mut items = Vec::with_capacity(wanted_sockets.len());

            for wanted in &wanted_sockets {
                let mut matched_idx = None;
                if wanted.escrow_id != [0u8; 16] {
                    for (idx, entry) in list.iter().enumerate() {
                        if used[idx] {
                            continue;
                        }
                        if entry.meta.escrow_id == wanted.escrow_id {
                            let peer_ok =
                                endpoints_equivalent(&entry.meta.peer_sockaddr, &wanted.peer_sockaddr);
                            let bound_ok = wanted.bound_sockaddr.is_empty()
                                || endpoints_equivalent(
                                    &entry.meta.bound_sockaddr,
                                    &wanted.bound_sockaddr,
                                );
                            if peer_ok && bound_ok {
                                matched_idx = Some(idx);
                                break;
                            }
                        }
                    }
                } else {
                    for (idx, entry) in list.iter().enumerate() {
                        if used[idx] {
                            continue;
                        }
                        let peer_ok =
                            endpoints_equivalent(&entry.meta.peer_sockaddr, &wanted.peer_sockaddr);
                        let bound_ok = wanted.bound_sockaddr.is_empty()
                            || endpoints_equivalent(
                                &entry.meta.bound_sockaddr,
                                &wanted.bound_sockaddr,
                            );
                        if peer_ok && bound_ok {
                            matched_idx = Some(idx);
                            break;
                        }
                    }
                }

                let Some(idx) = matched_idx else {
                    return EscrowControlResp::Error(format!(
                        "escrow missing expected socket handle 0x{:x}",
                        wanted.socket_handle
                    ));
                };

                let cur_owner = list[idx].owner_pid;
                if cur_owner != 0 && cur_owner != target_pid && is_process_still_alive(cur_owner) {
                    return EscrowControlResp::Error(format!(
                        "escrowed socket handle 0x{:x} is still owned by live pid {cur_owner}",
                        wanted.socket_handle
                    ));
                }

                used[idx] = true;
                let mut pinfo: WsaProtocolInfoWRaw = unsafe { std::mem::zeroed() };
                let rc =
                    unsafe { WSADuplicateSocketW(list[idx].held_sock, target_pid, &mut pinfo) };
                if rc != 0 {
                    let wsa_err = unsafe { WSAGetLastError().0 };
                    return EscrowControlResp::Error(format!(
                        "WSADuplicateSocketW(target_pid={target_pid}) failed rc={rc} wsa_err={wsa_err}"
                    ));
                }
                let bytes = unsafe {
                    std::slice::from_raw_parts(
                        &pinfo as *const WsaProtocolInfoWRaw as *const u8,
                        std::mem::size_of::<WsaProtocolInfoWRaw>(),
                    )
                    .to_vec()
                };
                matched_indices.push(idx);
                items.push((
                    wanted.socket_handle,
                    list[idx].meta.source_pid,
                    list[idx].meta.source_socket_handle,
                    bytes,
                ));
            }

            for idx in matched_indices {
                list[idx].owner_pid = target_pid;
            }
            EscrowControlResp::DuplicatedForRestore { items }
        }
        EscrowControlReq::ReleaseAdopted {
            adopted_source_handles,
        } => {
            if let Ok(mut list) = held_sockets.lock() {
                let mut i = 0usize;
                while i < list.len() {
                    if adopted_source_handles.contains(&(
                        list[i].meta.source_pid,
                        list[i].meta.source_socket_handle,
                    )) {
                        let old = list.swap_remove(i);
                        unsafe {
                            let _ = closesocket(old.held_sock);
                        }
                    } else {
                        i += 1;
                    }
                }
            }
            EscrowControlResp::Ack
        }
        EscrowControlReq::ReleaseById {
            escrow_id,
            bound_sockaddr,
            peer_sockaddr,
        } => {
            if let Ok(mut list) = held_sockets.lock() {
                let mut i = 0usize;
                while i < list.len() {
                    let matched = if escrow_id != [0u8; 16] {
                        list[i].meta.escrow_id == escrow_id
                    } else {
                        !bound_sockaddr.is_empty()
                            && !peer_sockaddr.is_empty()
                            && endpoints_equivalent(&list[i].meta.bound_sockaddr, &bound_sockaddr)
                            && endpoints_equivalent(&list[i].meta.peer_sockaddr, &peer_sockaddr)
                    };
                    if matched {
                        let old = list.swap_remove(i);
                        unsafe {
                            let _ = closesocket(old.held_sock);
                        }
                    } else {
                        i += 1;
                    }
                }
            }
            EscrowControlResp::Ack
        }
        EscrowControlReq::ReleaseByEndpoints {
            bound_sockaddr,
            peer_sockaddr,
        } => {
            if let Ok(mut list) = held_sockets.lock() {
                let mut i = 0usize;
                while i < list.len() {
                    if endpoints_equivalent(&list[i].meta.bound_sockaddr, &bound_sockaddr)
                        && endpoints_equivalent(&list[i].meta.peer_sockaddr, &peer_sockaddr)
                    {
                        let old = list.swap_remove(i);
                        unsafe {
                            let _ = closesocket(old.held_sock);
                        }
                    } else {
                        i += 1;
                    }
                }
            }
            EscrowControlResp::Ack
        }
        EscrowControlReq::Shutdown => {
            stop_flag.store(true, Ordering::Release);
            if let Ok(mut list) = held_sockets.lock() {
                for item in list.drain(..) {
                    unsafe {
                        let _ = closesocket(item.held_sock);
                    }
                }
            }
            EscrowControlResp::Ack
        }
    }
}

unsafe fn serve_one_escrow_client(
    pipe: HANDLE,
    held_sockets: &Mutex<Vec<HeldEscrowSocket>>,
    stop_flag: &AtomicBool,
) {
    let mut len_buf = [0u8; 4];
    if overlapped_pipe_read_exact(pipe, &mut len_buf, ESCROW_PIPE_IO_TIMEOUT_MS).is_err() {
        return;
    }
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > 8 * 1024 * 1024 {
        return;
    }
    let mut payload = vec![0u8; len];
    if overlapped_pipe_read_exact(pipe, &mut payload, ESCROW_PIPE_IO_TIMEOUT_MS).is_err() {
        return;
    }
    let resp = match decode_frame::<EscrowControlReq>(&payload) {
        Ok(req) => handle_escrow_request(req, held_sockets, stop_flag),
        Err(e) => EscrowControlResp::Error(e.to_string()),
    };
    if let Ok(frame) = encode_frame(&resp) {
        let _ = overlapped_pipe_write_all(pipe, &frame, ESCROW_PIPE_IO_TIMEOUT_MS);
    }
}

unsafe fn create_overlapped_escrow_pipe(wide: &[u16]) -> HANDLE {
    CreateNamedPipeW(
        PCWSTR(wide.as_ptr()),
        PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
        PIPE_UNLIMITED_INSTANCES,
        65536,
        65536,
        0,
        None,
    )
}

unsafe fn accept_escrow_client(pipe: HANDLE, stop_flag: &AtomicBool) -> bool {
    let Ok(ev) = CreateEventW(None, true, false, PCWSTR::null()) else {
        return false;
    };
    let mut ov_box = Box::new(OVERLAPPED {
        hEvent: ev,
        ..Default::default()
    });
    let res = ConnectNamedPipe(pipe, Some(&mut *ov_box as *mut OVERLAPPED));
    if res.is_ok() {
        let _ = CloseHandle(ev);
        return true;
    }
    let err = GetLastError();
    if err == ERROR_PIPE_CONNECTED {
        let _ = CloseHandle(ev);
        return true;
    }
    if err != ERROR_IO_PENDING {
        let _ = CloseHandle(ev);
        return false;
    }
    loop {
        if stop_flag.load(Ordering::Acquire) {
            let _ = CancelIoEx(pipe, Some(&*ov_box as *const OVERLAPPED));
            if WaitForSingleObject(ev, 500) == WAIT_OBJECT_0 {
                let mut dummy = 0u32;
                let _ = GetOverlappedResult(pipe, &*ov_box, &mut dummy, false);
                let _ = CloseHandle(ev);
            } else {
                std::mem::forget(ov_box);
            }
            return false;
        }
        let wrc = WaitForSingleObject(ev, 50);
        if wrc == WAIT_OBJECT_0 {
            let mut dummy = 0u32;
            let ok = GetOverlappedResult(pipe, &*ov_box, &mut dummy, false).is_ok();
            let _ = CloseHandle(ev);
            return ok;
        }
    }
}

fn run_escrow_pipe_loop(
    ctl_pipe_name: String,
    stop_flag: Arc<AtomicBool>,
    ready_flag: Arc<AtomicBool>,
) {
    let held_sockets: Arc<Mutex<Vec<HeldEscrowSocket>>> = Arc::new(Mutex::new(Vec::new()));
    let active_clients = Arc::new(AtomicUsize::new(0));
    let wide: Vec<u16> = std::ffi::OsStr::new(&ctl_pipe_name)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    let mut next_pipe: Option<HANDLE> = None;
    while !stop_flag.load(Ordering::Acquire) {
        let pipe = match next_pipe.take() {
            Some(p) => p,
            None => unsafe { create_overlapped_escrow_pipe(&wide) },
        };
        if pipe.is_invalid() {
            std::thread::sleep(Duration::from_millis(5));
            continue;
        }
        ready_flag.store(true, Ordering::Release);
        let connected = unsafe { accept_escrow_client(pipe, &stop_flag) };
        if !stop_flag.load(Ordering::Acquire) {
            let replacement = unsafe { create_overlapped_escrow_pipe(&wide) };
            if !replacement.is_invalid() {
                next_pipe = Some(replacement);
            }
        }
        if connected {
            let cur = active_clients.fetch_add(1, Ordering::AcqRel);
            if cur >= MAX_CONCURRENT_ESCROW_CLIENTS {
                active_clients.fetch_sub(1, Ordering::AcqRel);
                unsafe {
                    let _ = DisconnectNamedPipe(pipe);
                    let _ = CloseHandle(pipe);
                }
            } else {
                let pipe_raw = pipe.0 as usize;
                let hs = Arc::clone(&held_sockets);
                let sf = Arc::clone(&stop_flag);
                let ac = Arc::clone(&active_clients);
                std::thread::spawn(move || {
                    struct ClientSlotGuard(Arc<AtomicUsize>, HANDLE);
                    impl Drop for ClientSlotGuard {
                        fn drop(&mut self) {
                            unsafe {
                                let _ = FlushFileBuffers(self.1);
                                let _ = DisconnectNamedPipe(self.1);
                                let _ = CloseHandle(self.1);
                            }
                            self.0.fetch_sub(1, Ordering::AcqRel);
                        }
                    }
                    let h = HANDLE(pipe_raw as *mut std::ffi::c_void);
                    let _guard = ClientSlotGuard(ac, h);
                    unsafe {
                        serve_one_escrow_client(h, &hs, &sf);
                    }
                });
            }
        } else {
            unsafe {
                let _ = CloseHandle(pipe);
            }
        }
    }
    if let Some(p) = next_pipe.take() {
        unsafe {
            let _ = CloseHandle(p);
        }
    }
    let drain_deadline = Instant::now() + Duration::from_secs(2);
    while active_clients.load(Ordering::Acquire) > 0 && Instant::now() < drain_deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    let drained: Vec<HeldEscrowSocket> = held_sockets
        .lock()
        .map(|mut g| g.drain(..).collect())
        .unwrap_or_default();
    for item in drained {
        unsafe {
            let _ = closesocket(item.held_sock);
        }
    }
}

pub fn start_tcp_socket_escrow(ctl_pipe_raw: &str) -> Result<RunningTcpEscrow> {
    ensure_winsock()?;
    let ctl_pipe_name = normalize_escrow_pipe_name(ctl_pipe_raw);
    let stop_flag = Arc::new(AtomicBool::new(false));
    let ready_flag = Arc::new(AtomicBool::new(false));
    let pipe_for_thread = ctl_pipe_name.clone();
    let stop_for_thread = Arc::clone(&stop_flag);
    let ready_for_thread = Arc::clone(&ready_flag);

    let ctl_join = std::thread::spawn(move || {
        run_escrow_pipe_loop(pipe_for_thread, stop_for_thread, ready_for_thread);
    });

    let t0 = Instant::now();
    while !ready_flag.load(Ordering::Acquire) {
        if t0.elapsed() > Duration::from_secs(5) {
            stop_flag.store(true, Ordering::Release);
            bail!("timed out waiting for TCP socket escrow named pipe");
        }
        std::thread::sleep(Duration::from_millis(2));
    }

    Ok(RunningTcpEscrow {
        ctl_pipe_name,
        escrow_pid: std::process::id(),
        stop_flag,
        ctl_join: Some(ctl_join),
    })
}

pub fn run_tcp_socket_escrow_blocking(ctl_pipe_raw: &str) -> Result<()> {
    ensure_winsock()?;
    let ctl_pipe_name = normalize_escrow_pipe_name(ctl_pipe_raw);
    let stop_flag = Arc::new(AtomicBool::new(false));
    let ready_flag = Arc::new(AtomicBool::new(false));
    run_escrow_pipe_loop(ctl_pipe_name, stop_flag, ready_flag);
    Ok(())
}

pub fn send_escrow_control_rpc(
    ctl_pipe_raw: &str,
    req: &EscrowControlReq,
) -> Result<EscrowControlResp> {
    let pipe_name = normalize_escrow_pipe_name(ctl_pipe_raw);
    let wide: Vec<u16> = std::ffi::OsStr::new(&pipe_name)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let frame = encode_frame(req)?;

    let mut opened = None;
    for _ in 0..50 {
        if let Ok(h) = unsafe {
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
            if !h.is_invalid() {
                opened = Some(h);
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    let h = opened.with_context(|| format!("connecting to TCP socket escrow pipe {pipe_name}"))?;
    let _auto = AutoHandle(h);

    unsafe {
        overlapped_pipe_write_all(h, &frame, ESCROW_PIPE_IO_TIMEOUT_MS)
            .with_context(|| format!("writing request frame to escrow pipe {pipe_name}"))?;
    }
    let mut len_buf = [0u8; 4];
    unsafe {
        overlapped_pipe_read_exact(h, &mut len_buf, ESCROW_PIPE_IO_TIMEOUT_MS)
            .with_context(|| format!("reading response header from escrow pipe {pipe_name}"))?;
    }
    let resp_len = u32::from_le_bytes(len_buf) as usize;
    if resp_len == 0 || resp_len > 16 * 1024 * 1024 {
        bail!("invalid response frame length {resp_len} from escrow pipe {pipe_name}");
    }
    let mut payload = vec![0u8; resp_len];
    unsafe {
        overlapped_pipe_read_exact(h, &mut payload, ESCROW_PIPE_IO_TIMEOUT_MS)
            .with_context(|| format!("reading response payload from escrow pipe {pipe_name}"))?;
    }
    decode_frame(&payload)
}

use anyhow::{bail, Context, Result};
use exp_common::{
    hex_encode, terminate_and_confirm_dead, CapabilityReceipt, FidelityStatus,
};
use serde::{Deserialize, Serialize};
use std::ffi::c_void;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::ptr::null_mut;
use std::time::{Duration, Instant};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::Networking::WinSock::{WSAStartup, WSADATA};
use windows::Win32::System::IO::{
    CreateIoCompletionPort, GetQueuedCompletionStatus, OVERLAPPED,
};
use windows::Win32::System::Threading::{
    CreateEventW, OpenProcess, PROCESS_ALL_ACCESS,
};

pub const WSA_FLAG_OVERLAPPED_RAW: u32 = 0x01;
pub const FROM_PROTOCOL_INFO_RAW: i32 = -1;
pub const FILE_REPLACE_COMPLETION_INFORMATION_CLASS: u32 = 61;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct RawGuid {
    pub data1: u32,
    pub data2: u16,
    pub data3: u16,
    pub data4: [u8; 8],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct WsaProtocolChainRaw {
    pub chain_len: i32,
    pub chain_entries: [u32; 7],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct WsaProtocolInfoWRaw {
    pub service_flags1: u32,
    pub service_flags2: u32,
    pub service_flags3: u32,
    pub service_flags4: u32,
    pub provider_flags: u32,
    pub provider_id: RawGuid,
    pub catalog_entry_id: u32,
    pub protocol_chain: WsaProtocolChainRaw,
    pub version: i32,
    pub address_family: i32,
    pub max_sock_addr: i32,
    pub min_sock_addr: i32,
    pub socket_type: i32,
    pub protocol: i32,
    pub protocol_max_offset: i32,
    pub network_byte_order: i32,
    pub security_scheme: i32,
    pub message_size: u32,
    pub provider_reserved: u32,
    pub protocol_name: [u16; 256],
}

const _: () = assert!(std::mem::size_of::<WsaProtocolInfoWRaw>() == 628);

#[repr(C)]
pub struct RawWsaBuf {
    pub len: u32,
    pub buf: *mut u8,
}

#[repr(C)]
#[derive(Default)]
pub struct RawIoStatusBlock {
    pub status: isize,
    pub information: usize,
}

#[repr(C)]
pub struct RawFileCompletionInfo {
    pub port: *mut c_void,
    pub key: usize,
}

#[link(name = "ws2_32")]
extern "system" {
    pub fn WSADuplicateSocketW(
        s: usize,
        process_id: u32,
        protocol_info: *mut WsaProtocolInfoWRaw,
    ) -> i32;
    pub fn WSASocketW(
        af: i32,
        ty: i32,
        protocol: i32,
        protocol_info: *const WsaProtocolInfoWRaw,
        g: u32,
        flags: u32,
    ) -> usize;
    pub fn WSARecv(
        s: usize,
        buffers: *mut RawWsaBuf,
        buffer_count: u32,
        bytes_recvd: *mut u32,
        flags: *mut u32,
        overlapped: *mut OVERLAPPED,
        completion_routine: *mut c_void,
    ) -> i32;
    pub fn WSASend(
        s: usize,
        buffers: *const RawWsaBuf,
        buffer_count: u32,
        bytes_sent: *mut u32,
        flags: u32,
        overlapped: *mut OVERLAPPED,
        completion_routine: *mut c_void,
    ) -> i32;
    pub fn WSAGetLastError() -> i32;
    pub fn closesocket(s: usize) -> i32;
}

#[link(name = "ntdll")]
extern "system" {
    pub fn NtSetInformationFile(
        file_handle: *mut c_void,
        io_status_block: *mut RawIoStatusBlock,
        file_information: *const c_void,
        length: u32,
        file_information_class: u32,
    ) -> i32;
}

pub fn ensure_winsock_initialized() -> Result<()> {
    unsafe {
        let mut wsa: WSADATA = std::mem::zeroed();
        let rc = WSAStartup(0x0202, &mut wsa);
        if rc != 0 {
            bail!("WSAStartup failed: {rc}");
        }
    }
    Ok(())
}

#[link(name = "kernel32")]
extern "system" {
    fn GetCurrentProcess() -> *mut c_void;
    fn DuplicateHandle(
        h_source_process_handle: *mut c_void,
        h_source_handle: *mut c_void,
        h_target_process_handle: *mut c_void,
        lp_target_handle: *mut *mut c_void,
        dw_desired_access: u32,
        b_inherit_handle: i32,
        dw_options: u32,
    ) -> i32;
    fn CancelIoEx(h_file: *mut c_void, lp_overlapped: *mut OVERLAPPED) -> i32;
}

pub fn accept_with_timeout(
    listener: &TcpListener,
    timeout: Duration,
) -> Result<(TcpStream, std::net::SocketAddr)> {
    listener.set_nonblocking(true)?;
    let start = Instant::now();
    loop {
        match listener.accept() {
            Ok((stream, addr)) => {
                stream.set_nonblocking(false)?;
                let _ = listener.set_nonblocking(false);
                return Ok((stream, addr));
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if start.elapsed() > timeout {
                    bail!("timed out waiting for worker TCP control connection");
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => return Err(e.into()),
        }
    }
}

pub fn accept_in_application_handle_band(
    listener: &TcpListener,
) -> Result<(TcpStream, std::net::SocketAddr)> {
    let mut floor_guards = Vec::with_capacity(1024);
    for _ in 0..1024 {
        let ev = unsafe { CreateEventW(None, true, false, PCWSTR::null()) }
            .context("CreateEventW floor guard failed")?;
        floor_guards.push(ev);
    }
    let res = listener.accept();
    for h in floor_guards {
        unsafe {
            let _ = CloseHandle(h);
        }
    }
    Ok(res?)
}

pub struct TargetSlotReserver {
    target_slot: u64,
    placeholder: Option<HANDLE>,
}

impl TargetSlotReserver {
    pub fn reserve_at_process_entry(target_slot: u64) -> Result<Self> {
        if target_slot == 0 || target_slot > 0x20_0000 {
            bail!("invalid target socket handle slot 0x{target_slot:x}");
        }
        let mut temp_spacers = Vec::new();
        let mut placeholder = None;
        let ceiling = target_slot.saturating_add(0x2000);
        for _ in 0..16384 {
            let ev = unsafe { CreateEventW(None, true, false, PCWSTR::null()) }
                .context("CreateEventW early slot reserve failed")?;
            let val = ev.0 as u64;
            if val == target_slot {
                placeholder = Some(ev);
                break;
            }
            temp_spacers.push(ev);
            if val > ceiling {
                break;
            }
        }
        for h in temp_spacers {
            unsafe {
                let _ = CloseHandle(h);
            }
        }
        if placeholder.is_none() {
            bail!(
                "target handle slot 0x{target_slot:x} was already occupied at process entry"
            );
        }
        Ok(Self {
            target_slot,
            placeholder,
        })
    }

    pub fn adopt_protocol_info_at_exact_slot(
        &mut self,
        proto_bytes: &[u8],
    ) -> Result<usize> {
        if proto_bytes.len() != std::mem::size_of::<WsaProtocolInfoWRaw>() {
            bail!("invalid WSAPROTOCOL_INFOW byte length {}", proto_bytes.len());
        }
        let mut pinfo: WsaProtocolInfoWRaw = unsafe {
            std::ptr::read_unaligned(proto_bytes.as_ptr() as *const WsaProtocolInfoWRaw)
        };
        let orig_res = pinfo.provider_reserved as usize;
        if (orig_res as u64) != self.target_slot {
            if let Some(ph) = self.placeholder.take() {
                unsafe {
                    let _ = CloseHandle(ph);
                }
            }
            let cur_proc = unsafe { GetCurrentProcess() };
            let mut temps: Vec<*mut c_void> = Vec::new();
            let mut exact_raw: Option<*mut c_void> = None;
            for _ in 0..16384 {
                let mut nh: *mut c_void = null_mut();
                let ok = unsafe {
                    DuplicateHandle(
                        cur_proc,
                        orig_res as *mut c_void,
                        cur_proc,
                        &mut nh,
                        0,
                        0,
                        2,
                    )
                };
                if ok == 0 {
                    for t in temps {
                        unsafe {
                            let _ = CloseHandle(HANDLE(t));
                        }
                    }
                    bail!("DuplicateHandle intra-process socket slot relocation failed");
                }
                if (nh as usize as u64) == self.target_slot {
                    exact_raw = Some(nh);
                    break;
                }
                temps.push(nh);
            }
            for t in temps {
                unsafe {
                    let _ = CloseHandle(HANDLE(t));
                }
            }
            unsafe {
                let _ = CloseHandle(HANDLE(orig_res as *mut c_void));
            }
            let Some(matched) = exact_raw else {
                bail!("unable to materialize exact socket slot 0x{:x}", self.target_slot);
            };
            pinfo.provider_reserved = (matched as usize) as u32;
        }

        let adopted = unsafe {
            WSASocketW(
                FROM_PROTOCOL_INFO_RAW,
                FROM_PROTOCOL_INFO_RAW,
                FROM_PROTOCOL_INFO_RAW,
                &pinfo,
                0,
                WSA_FLAG_OVERLAPPED_RAW,
            )
        };
        if adopted == usize::MAX {
            bail!("WSASocketW(FROM_PROTOCOL_INFO) failed");
        }
        if (adopted as u64) != self.target_slot {
            bail!(
                "adopted socket handle 0x{adopted:x} missed target 0x{:x}",
                self.target_slot
            );
        }
        Ok(adopted)
    }
}

impl Drop for TargetSlotReserver {
    fn drop(&mut self) {
        if let Some(ph) = self.placeholder.take() {
            unsafe {
                let _ = CloseHandle(ph);
            }
        }
    }
}

pub fn rebind_socket_iocp_replace(sock: usize, iocp: HANDLE, key: usize) -> Result<()> {
    let mut iosb = RawIoStatusBlock::default();
    let fci = RawFileCompletionInfo {
        port: iocp.0,
        key,
    };
    let st = unsafe {
        NtSetInformationFile(
            sock as *mut c_void,
            &mut iosb,
            &fci as *const RawFileCompletionInfo as *const c_void,
            std::mem::size_of::<RawFileCompletionInfo>() as u32,
            FILE_REPLACE_COMPLETION_INFORMATION_CLASS,
        )
    };
    if st != 0 || iosb.status < 0 {
        bail!(
            "NtSetInformationFile(FileReplaceCompletionInformation=61) failed with NTSTATUS 0x{:08x}",
            st as u32
        );
    }
    Ok(())
}

pub fn create_fresh_iocp() -> Result<HANDLE> {
    unsafe { CreateIoCompletionPort(HANDLE(-1isize as *mut c_void), None, 0, 0) }
        .context("CreateIoCompletionPort failed")
}

#[repr(C)]
struct HeapOverlappedIo {
    ov: OVERLAPPED,
    buf: Vec<u8>,
}

unsafe fn cancel_and_drain_heap_io(iocp: HANDLE, sock: usize, io_ptr: *mut HeapOverlappedIo) {
    let ov_ptr = std::ptr::addr_of_mut!((*io_ptr).ov);
    let _ = CancelIoEx(sock as *mut c_void, ov_ptr);
    for _ in 0..24 {
        let mut transferred = 0u32;
        let mut out_key = 0usize;
        let mut out_ov: *mut OVERLAPPED = null_mut();
        let res = GetQueuedCompletionStatus(iocp, &mut transferred, &mut out_key, &mut out_ov, 250);
        if out_ov == ov_ptr {
            let _ = Box::from_raw(io_ptr);
            return;
        }
        if res.is_err() && out_ov.is_null() {
            break;
        }
    }
}

pub fn iocp_overlapped_recv_exact(iocp: HANDLE, sock: usize, dst: &mut [u8], key: usize) -> Result<()> {
    let mut off = 0usize;
    while off < dst.len() {
        let chunk_len = dst.len() - off;
        let io_ptr = Box::into_raw(Box::new(HeapOverlappedIo {
            ov: unsafe { std::mem::zeroed::<OVERLAPPED>() },
            buf: vec![0u8; chunk_len],
        }));
        let ov_ptr = unsafe { std::ptr::addr_of_mut!((*io_ptr).ov) };
        let mut wbuf = RawWsaBuf {
            len: chunk_len as u32,
            buf: unsafe { (*io_ptr).buf.as_mut_ptr() },
        };
        let mut recvd = 0u32;
        let mut flags = 0u32;
        let rc = unsafe {
            WSARecv(
                sock,
                &mut wbuf,
                1,
                &mut recvd,
                &mut flags,
                ov_ptr,
                null_mut(),
            )
        };
        if rc != 0 {
            let err = unsafe { WSAGetLastError() };
            if err != 997 {
                unsafe {
                    let _ = Box::from_raw(io_ptr);
                }
                bail!("WSARecv failed immediately with WSA error {err}");
            }
        }
        let mut transferred = 0u32;
        let mut out_key = 0usize;
        let mut out_ov: *mut OVERLAPPED = null_mut();
        let wait_res = unsafe {
            GetQueuedCompletionStatus(iocp, &mut transferred, &mut out_key, &mut out_ov, 10_000)
        };
        if let Err(e) = wait_res {
            unsafe {
                if out_ov == ov_ptr {
                    let _ = Box::from_raw(io_ptr);
                } else {
                    cancel_and_drain_heap_io(iocp, sock, io_ptr);
                }
            }
            return Err(e).context("GetQueuedCompletionStatus(WSARecv) timed out or failed");
        }
        if out_ov != ov_ptr {
            unsafe {
                cancel_and_drain_heap_io(iocp, sock, io_ptr);
            }
            bail!("IOCP completion OVERLAPPED pointer mismatch on WSARecv");
        }
        let owned = unsafe { Box::from_raw(io_ptr) };
        if out_key != key {
            bail!("IOCP completion key mismatch: got 0x{out_key:x}, expected 0x{key:x}");
        }
        if transferred == 0 || (transferred as usize) > chunk_len {
            bail!("unexpected EOF or length during IOCP WSARecv");
        }
        dst[off..off + (transferred as usize)]
            .copy_from_slice(&owned.buf[..(transferred as usize)]);
        off += transferred as usize;
    }
    Ok(())
}

pub fn iocp_overlapped_send_all(iocp: HANDLE, sock: usize, src: &[u8], key: usize) -> Result<()> {
    let mut off = 0usize;
    while off < src.len() {
        let chunk_len = src.len() - off;
        let io_ptr = Box::into_raw(Box::new(HeapOverlappedIo {
            ov: unsafe { std::mem::zeroed::<OVERLAPPED>() },
            buf: src[off..].to_vec(),
        }));
        let ov_ptr = unsafe { std::ptr::addr_of_mut!((*io_ptr).ov) };
        let wbuf = RawWsaBuf {
            len: chunk_len as u32,
            buf: unsafe { (*io_ptr).buf.as_mut_ptr() },
        };
        let mut sent = 0u32;
        let rc = unsafe { WSASend(sock, &wbuf, 1, &mut sent, 0, ov_ptr, null_mut()) };
        if rc != 0 {
            let err = unsafe { WSAGetLastError() };
            if err != 997 {
                unsafe {
                    let _ = Box::from_raw(io_ptr);
                }
                bail!("WSASend failed immediately with WSA error {err}");
            }
        }
        let mut transferred = 0u32;
        let mut out_key = 0usize;
        let mut out_ov: *mut OVERLAPPED = null_mut();
        let wait_res = unsafe {
            GetQueuedCompletionStatus(iocp, &mut transferred, &mut out_key, &mut out_ov, 10_000)
        };
        if let Err(e) = wait_res {
            unsafe {
                if out_ov == ov_ptr {
                    let _ = Box::from_raw(io_ptr);
                } else {
                    cancel_and_drain_heap_io(iocp, sock, io_ptr);
                }
            }
            return Err(e).context("GetQueuedCompletionStatus(WSASend) timed out or failed");
        }
        if out_ov != ov_ptr {
            unsafe {
                cancel_and_drain_heap_io(iocp, sock, io_ptr);
            }
            bail!("IOCP completion OVERLAPPED pointer mismatch on WSASend");
        }
        unsafe {
            let _ = Box::from_raw(io_ptr);
        }
        if out_key != key || transferred == 0 || (transferred as usize) > chunk_len {
            bail!("IOCP WSASend completion invalid (key=0x{out_key:x}, bytes={transferred})");
        }
        off += transferred as usize;
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WireRequest {
    pub seq: u32,
    pub payload: [u8; 32],
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WireResponse {
    pub seq: u32,
    pub responder_pid: u32,
    pub socket_handle_value: u64,
    pub rolling_hash: [u8; 32],
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionCheckpointState {
    pub last_seq: u32,
    pub rolling_hash: [u8; 32],
    pub original_socket_slot: u64,
    pub iocp_completion_key: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExactSlotDuplicatePayload {
    pub proto_info_bytes: Vec<u8>,
    pub provider_reserved_slot: u64,
    pub extra_plugged_slots: Vec<u64>,
}

pub fn duplicate_socket_to_exact_slot(
    sock: usize,
    target_pid: u32,
    _expected_slot: u64,
) -> Result<ExactSlotDuplicatePayload> {
    let mut pinfo: WsaProtocolInfoWRaw = unsafe { std::mem::zeroed() };
    let rc = unsafe { WSADuplicateSocketW(sock, target_pid, &mut pinfo) };
    if rc != 0 {
        bail!("WSADuplicateSocketW(target_pid={target_pid}) failed: {rc}");
    }
    let reserved = pinfo.provider_reserved as u64;
    let bytes = unsafe {
        std::slice::from_raw_parts(
            &pinfo as *const WsaProtocolInfoWRaw as *const u8,
            std::mem::size_of::<WsaProtocolInfoWRaw>(),
        )
        .to_vec()
    };
    Ok(ExactSlotDuplicatePayload {
        proto_info_bytes: bytes,
        provider_reserved_slot: reserved,
        extra_plugged_slots: Vec::new(),
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum WorkerControlCmd {
    Status,
    QuiesceAndDuplicateTo {
        target_pid: u32,
        expected_slot: u64,
        state_out_path: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum WorkerControlReply {
    Status {
        pid: u32,
        listen_port: u16,
        active_socket_slot: u64,
        last_seq: u32,
    },
    Duplicated(ExactSlotDuplicatePayload),
    Error(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum EscrowControlCmd {
    AdoptFromSource {
        proto_info_bytes: Vec<u8>,
    },
    DuplicateToReplacement {
        target_pid: u32,
        expected_slot: u64,
    },
    Shutdown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum EscrowControlReply {
    Adopted { escrow_pid: u32, escrow_slot: u64 },
    Duplicated(ExactSlotDuplicatePayload),
    Bye,
    Error(String),
}

pub fn write_framed_json<T: Serialize>(stream: &mut TcpStream, msg: &T) -> Result<()> {
    let body = serde_json::to_vec(msg)?;
    let len = (body.len() as u32).to_le_bytes();
    stream.write_all(&len)?;
    stream.write_all(&body)?;
    stream.flush()?;
    Ok(())
}

pub fn read_framed_json<T: for<'de> Deserialize<'de>>(stream: &mut TcpStream) -> Result<T> {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf)?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len > 4 * 1024 * 1024 {
        bail!("frame too large: {len}");
    }
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body)?;
    Ok(serde_json::from_slice(&body)?)
}

pub fn advance_rolling_hash(prev: &[u8; 32], seq: u32, payload: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(prev);
    h.update(&seq.to_le_bytes());
    h.update(payload);
    *h.finalize().as_bytes()
}

fn locate_handoff_binary(bin_name: &str) -> Result<PathBuf> {
    let self_exe = std::env::current_exe()?;
    if let Some(dir) = self_exe.parent() {
        let p1 = dir.join(format!("{bin_name}.exe"));
        if p1.exists() {
            return Ok(p1);
        }
        if let Some(parent) = dir.parent() {
            let p2 = parent.join(format!("{bin_name}.exe"));
            if p2.exists() {
                return Ok(p2);
            }
        }
    }
    bail!("missing binary {bin_name}.exe")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectTcpHandoffReport {
    pub source_pid: u32,
    pub destination_pid: u32,
    pub client_local_addr_before: String,
    pub client_local_addr_after: String,
    pub original_socket_slot: u64,
    pub restored_socket_slot: u64,
    pub exact_numeric_socket_preserved: bool,
    pub iocp_replaced_via_nt_class_61: bool,
    pub inflight_unread_kernel_frame_preserved: bool,
    pub total_frames_verified: u32,
    pub final_rolling_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SocketEscrowCrashReport {
    pub crashed_pid: u32,
    pub escrow_pid: u32,
    pub replacement_pid: u32,
    pub frames_sent_while_server_dead: Vec<u32>,
    pub exact_numeric_socket_preserved: bool,
    pub client_four_tuple_unbroken: bool,
    pub total_frames_verified: u32,
    pub final_rolling_hash: String,
}

pub fn run_direct_unproxied_iocp_tcb_handoff(
    work_dir: &Path,
) -> Result<CapabilityReceipt<DirectTcpHandoffReport>> {
    let t0 = Instant::now();
    ensure_winsock_initialized()?;
    fs::create_dir_all(work_dir)?;
    let worker_exe = locate_handoff_binary("exp-tcp-worker")?;

    let src_info_path = work_dir.join("src_ready.json");
    let mut src_child = Command::new(&worker_exe)
        .args(["serve-primary", src_info_path.to_str().unwrap(), "4"])
        .spawn()?;
    let src_pid = src_child.id();

    let wt = Instant::now();
    while !src_info_path.exists() {
        if wt.elapsed() > Duration::from_secs(10) {
            let _ = src_child.kill();
            bail!("timed out waiting for exp-tcp-worker primary");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let src_meta: serde_json::Value = serde_json::from_slice(&fs::read(&src_info_path)?)?;
    let app_port = src_meta["app_port"].as_u64().unwrap() as u16;
    let ctl_port = src_meta["ctl_port"].as_u64().unwrap() as u16;

    let mut client = TcpStream::connect(("127.0.0.1", app_port))?;
    client.set_nodelay(true)?;
    client.set_read_timeout(Some(Duration::from_secs(10)))?;
    let local_before = client.local_addr()?.to_string();

    let mut expected_hash = [0u8; 32];
    let mut orig_slot = 0u64;
    for seq in 1..=4u32 {
        let payload = [seq as u8; 32];
        expected_hash = advance_rolling_hash(&expected_hash, seq, &payload);
        write_framed_json(&mut client, &WireRequest { seq, payload })?;
        let resp: WireResponse = read_framed_json(&mut client)?;
        if resp.seq != seq || resp.responder_pid != src_pid || resp.rolling_hash != expected_hash {
            bail!("pre-handoff frame {seq} mismatch");
        }
        orig_slot = resp.socket_handle_value;
    }

    let payload_5 = [5u8; 32];
    expected_hash = advance_rolling_hash(&expected_hash, 5, &payload_5);
    write_framed_json(&mut client, &WireRequest { seq: 5, payload: payload_5 })?;
    std::thread::sleep(Duration::from_millis(25));

    let dst_ctl_listener = TcpListener::bind("127.0.0.1:0")?;
    let dst_coord_port = dst_ctl_listener.local_addr()?.port();
    let dst_done_path = work_dir.join("dst_done.json");
    let state_path = work_dir.join("session_state.json");

    let mut dst_child = Command::new(&worker_exe)
        .args([
            "accept-handoff",
            &dst_coord_port.to_string(),
            &orig_slot.to_string(),
            state_path.to_str().unwrap(),
            dst_done_path.to_str().unwrap(),
            "6",
        ])
        .spawn()?;
    let dst_pid = dst_child.id();

    let (mut dst_coord, _) = accept_with_timeout(&dst_ctl_listener, Duration::from_secs(15))?;
    let warm: String = read_framed_json(&mut dst_coord)?;
    if warm != "WARM_TLS" {
        bail!("unexpected warmup greeting: {warm}");
    }
    write_framed_json(&mut dst_coord, &"ARM_NOW".to_string())?;
    let slot_ready_msg: String = read_framed_json(&mut dst_coord)?;
    if slot_ready_msg != "SLOT_PINNED_READY" {
        bail!("unexpected handoff target greeting: {slot_ready_msg}");
    }

    let mut src_ctl = TcpStream::connect(("127.0.0.1", ctl_port))?;
    write_framed_json(
        &mut src_ctl,
        &WorkerControlCmd::QuiesceAndDuplicateTo {
            target_pid: dst_pid,
            expected_slot: orig_slot,
            state_out_path: state_path.display().to_string(),
        },
    )?;
    let dup_reply: WorkerControlReply = read_framed_json(&mut src_ctl)?;
    let dup_payload = match dup_reply {
        WorkerControlReply::Duplicated(payload) => payload,
        other => bail!("unexpected duplicate reply: {other:?}"),
    };
    drop(src_ctl);

    write_framed_json(&mut dst_coord, &dup_payload)?;
    let adopted_ack: u64 = read_framed_json(&mut dst_coord)?;
    drop(dst_coord);

    let h_src = unsafe { OpenProcess(PROCESS_ALL_ACCESS, false, src_pid)? };
    terminate_and_confirm_dead(src_pid, h_src, 0, 5_000)?;
    unsafe {
        let _ = CloseHandle(h_src);
    }
    let _ = src_child.wait();

    let resp5: WireResponse = read_framed_json(&mut client)?;
    if resp5.seq != 5 || resp5.responder_pid != dst_pid || resp5.rolling_hash != expected_hash {
        bail!(
            "in-flight unread kernel frame 5 failed after TCB handoff: got {:?}",
            resp5
        );
    }

    let mut restored_slot = resp5.socket_handle_value;
    for seq in 6..=10u32 {
        let payload = [seq as u8; 32];
        expected_hash = advance_rolling_hash(&expected_hash, seq, &payload);
        write_framed_json(&mut client, &WireRequest { seq, payload })?;
        let resp: WireResponse = read_framed_json(&mut client)?;
        if resp.seq != seq || resp.responder_pid != dst_pid || resp.rolling_hash != expected_hash {
            bail!("post-handoff frame {seq} mismatch: {resp:?}");
        }
        restored_slot = resp.socket_handle_value;
    }

    let local_after = client.local_addr()?.to_string();
    drop(client);
    let dst_st = dst_child.wait()?;
    if !dst_st.success() {
        bail!("destination worker exited with {dst_st}");
    }

    let exact_slot = orig_slot == restored_slot && adopted_ack == orig_slot;
    if !exact_slot || local_before != local_after || src_pid == dst_pid {
        bail!(
            "TCB handoff fidelity check failed: exact_slot={exact_slot} ({orig_slot:#x} vs {restored_slot:#x}), addr=({local_before} vs {local_after})"
        );
    }

    Ok(CapabilityReceipt {
        capability: "direct-unproxied-tcp-tcb-handoff-iocp-class61".into(),
        status: FidelityStatus::Verified,
        source_pid: src_pid,
        source_terminated: true,
        destination_pids: vec![dst_pid],
        elapsed_ms: t0.elapsed().as_millis() as u64,
        unsupported_reasons: Vec::new(),
        fallbacks: Vec::new(),
        details: DirectTcpHandoffReport {
            source_pid: src_pid,
            destination_pid: dst_pid,
            client_local_addr_before: local_before,
            client_local_addr_after: local_after,
            original_socket_slot: orig_slot,
            restored_socket_slot: restored_slot,
            exact_numeric_socket_preserved: exact_slot,
            iocp_replaced_via_nt_class_61: true,
            inflight_unread_kernel_frame_preserved: true,
            total_frames_verified: 10,
            final_rolling_hash: hex_encode(&expected_hash),
        },
    })
}

pub fn run_crash_surviving_zero_io_socket_escrow(
    work_dir: &Path,
) -> Result<CapabilityReceipt<SocketEscrowCrashReport>> {
    let t0 = Instant::now();
    ensure_winsock_initialized()?;
    fs::create_dir_all(work_dir)?;
    let worker_exe = locate_handoff_binary("exp-tcp-worker")?;
    let escrow_exe = locate_handoff_binary("exp-socket-escrow")?;

    let escrow_info_path = work_dir.join("escrow_ready.json");
    let mut escrow_child = Command::new(&escrow_exe)
        .args([escrow_info_path.to_str().unwrap()])
        .spawn()?;
    let escrow_pid = escrow_child.id();

    let wt_e = Instant::now();
    while !escrow_info_path.exists() {
        if wt_e.elapsed() > Duration::from_secs(10) {
            let _ = escrow_child.kill();
            bail!("timed out waiting for exp-socket-escrow");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let escrow_meta: serde_json::Value = serde_json::from_slice(&fs::read(&escrow_info_path)?)?;
    let escrow_port = escrow_meta["escrow_port"].as_u64().unwrap() as u16;

    let src_info_path = work_dir.join("escrow_src_ready.json");
    let state_ckpt_path = work_dir.join("escrow_ckpt_state.json");
    let mut src_child = Command::new(&worker_exe)
        .args([
            "serve-with-escrow",
            src_info_path.to_str().unwrap(),
            &escrow_pid.to_string(),
            &escrow_port.to_string(),
            state_ckpt_path.to_str().unwrap(),
            "3",
        ])
        .spawn()?;
    let crashed_pid = src_child.id();

    let wt_s = Instant::now();
    while !src_info_path.exists() {
        if wt_s.elapsed() > Duration::from_secs(10) {
            let _ = src_child.kill();
            let _ = escrow_child.kill();
            bail!("timed out waiting for serve-with-escrow primary");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let src_meta: serde_json::Value = serde_json::from_slice(&fs::read(&src_info_path)?)?;
    let app_port = src_meta["app_port"].as_u64().unwrap() as u16;

    let mut client = TcpStream::connect(("127.0.0.1", app_port))?;
    client.set_nodelay(true)?;
    client.set_read_timeout(Some(Duration::from_secs(10)))?;
    let addr_before = (client.local_addr()?, client.peer_addr()?);

    let mut expected_hash = [0u8; 32];
    let mut orig_slot = 0u64;
    for seq in 1..=3u32 {
        let payload = [(seq as u8).wrapping_mul(7); 32];
        expected_hash = advance_rolling_hash(&expected_hash, seq, &payload);
        write_framed_json(&mut client, &WireRequest { seq, payload })?;
        let resp: WireResponse = read_framed_json(&mut client)?;
        if resp.seq != seq || resp.responder_pid != crashed_pid || resp.rolling_hash != expected_hash
        {
            bail!("pre-crash escrow frame {seq} mismatch");
        }
        orig_slot = resp.socket_handle_value;
    }

    let wt_ck = Instant::now();
    while !state_ckpt_path.exists() {
        if wt_ck.elapsed() > Duration::from_secs(5) {
            bail!("missing escrow checkpoint state file");
        }
        std::thread::sleep(Duration::from_millis(10));
    }

    let h_crash = unsafe { OpenProcess(PROCESS_ALL_ACCESS, false, crashed_pid)? };
    terminate_and_confirm_dead(crashed_pid, h_crash, 0xDEAD, 5_000)?;
    unsafe {
        let _ = CloseHandle(h_crash);
    }
    let _ = src_child.wait();

    for seq in [4u32, 5u32] {
        let payload = [(seq as u8).wrapping_mul(7); 32];
        expected_hash = advance_rolling_hash(&expected_hash, seq, &payload);
        write_framed_json(&mut client, &WireRequest { seq, payload })?;
    }
    std::thread::sleep(Duration::from_millis(80));

    let dst_ctl_listener = TcpListener::bind("127.0.0.1:0")?;
    let dst_coord_port = dst_ctl_listener.local_addr()?.port();
    let dst_done_path = work_dir.join("escrow_dst_done.json");

    let mut repl_child = Command::new(&worker_exe)
        .args([
            "accept-handoff",
            &dst_coord_port.to_string(),
            &orig_slot.to_string(),
            state_ckpt_path.to_str().unwrap(),
            dst_done_path.to_str().unwrap(),
            "5",
        ])
        .spawn()?;
    let repl_pid = repl_child.id();

    let (mut dst_coord, _) = accept_with_timeout(&dst_ctl_listener, Duration::from_secs(15))?;
    let warm: String = read_framed_json(&mut dst_coord)?;
    if warm != "WARM_TLS" {
        bail!("unexpected replacement warmup token: {warm}");
    }
    write_framed_json(&mut dst_coord, &"ARM_NOW".to_string())?;
    let rdy: String = read_framed_json(&mut dst_coord)?;
    if rdy != "SLOT_PINNED_READY" {
        bail!("unexpected replacement ready token: {rdy}");
    }

    let mut esc_ctl = TcpStream::connect(("127.0.0.1", escrow_port))?;
    write_framed_json(
        &mut esc_ctl,
        &EscrowControlCmd::DuplicateToReplacement {
            target_pid: repl_pid,
            expected_slot: orig_slot,
        },
    )?;
    let esc_rep: EscrowControlReply = read_framed_json(&mut esc_ctl)?;
    let dup_payload = match esc_rep {
        EscrowControlReply::Duplicated(payload) => payload,
        other => bail!("unexpected escrow duplicate reply: {other:?}"),
    };
    write_framed_json(&mut dst_coord, &dup_payload)?;
    let adopted_slot: u64 = read_framed_json(&mut dst_coord)?;
    drop(dst_coord);

    write_framed_json(&mut esc_ctl, &EscrowControlCmd::Shutdown)?;
    let _: EscrowControlReply = read_framed_json(&mut esc_ctl)?;
    drop(esc_ctl);
    let _ = escrow_child.wait();

    for expected_seq in [4u32, 5u32] {
        let resp: WireResponse = read_framed_json(&mut client)?;
        if resp.seq != expected_seq || resp.responder_pid != repl_pid {
            bail!("post-crash buffered frame {expected_seq} mismatch: {resp:?}");
        }
    }

    for seq in 6..=8u32 {
        let payload = [(seq as u8).wrapping_mul(7); 32];
        expected_hash = advance_rolling_hash(&expected_hash, seq, &payload);
        write_framed_json(&mut client, &WireRequest { seq, payload })?;
        let resp: WireResponse = read_framed_json(&mut client)?;
        if resp.seq != seq || resp.responder_pid != repl_pid || resp.rolling_hash != expected_hash {
            bail!("post-crash live frame {seq} mismatch: {resp:?}");
        }
    }

    let addr_after = (client.local_addr()?, client.peer_addr()?);
    drop(client);
    let repl_st = repl_child.wait()?;
    if !repl_st.success() {
        bail!("replacement worker exited with {repl_st}");
    }

    let unbroken = addr_before == addr_after;
    let exact_slot = adopted_slot == orig_slot;
    if !unbroken || !exact_slot {
        bail!("socket escrow invariants failed: unbroken={unbroken}, exact_slot={exact_slot}");
    }

    Ok(CapabilityReceipt {
        capability: "zero-io-socket-escrow-crash-recovery".into(),
        status: FidelityStatus::Verified,
        source_pid: crashed_pid,
        source_terminated: true,
        destination_pids: vec![repl_pid],
        elapsed_ms: t0.elapsed().as_millis() as u64,
        unsupported_reasons: Vec::new(),
        fallbacks: Vec::new(),
        details: SocketEscrowCrashReport {
            crashed_pid,
            escrow_pid,
            replacement_pid: repl_pid,
            frames_sent_while_server_dead: vec![4, 5],
            exact_numeric_socket_preserved: exact_slot,
            client_four_tuple_unbroken: unbroken,
            total_frames_verified: 8,
            final_rolling_hash: hex_encode(&expected_hash),
        },
    })
}

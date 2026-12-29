use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::env;
use std::ffi::c_void;
use std::fs;
use std::path::PathBuf;
use std::ptr::null_mut;
use std::time::{Duration, Instant};
use windows::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
use windows::Win32::Networking::WinSock::{
    accept, bind, closesocket, getsockname, listen, setsockopt, WSAGetLastError, WSARecv, WSASend,
    WSASocketW, WSAStartup, AF_INET, IPPROTO_TCP, SOCKADDR, SOCKADDR_IN, SOCK_STREAM, SOL_SOCKET,
    SO_REUSEADDR, TCP_NODELAY, WSABUF, WSADATA, WSA_FLAG_OVERLAPPED,
};
use windows::Win32::System::IO::{
    CancelIoEx, CreateIoCompletionPort, GetQueuedCompletionStatus, OVERLAPPED,
};

const COMPLETION_KEY: usize = 0xE5C0_7788;

struct HeapOverlappedIo {
    ov: OVERLAPPED,
    buf: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EscrowWireReq {
    pub seq: u32,
    pub payload: [u8; 32],
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EscrowWireResp {
    pub seq: u32,
    pub responder_pid: u32,
    pub socket_handle: u64,
    pub rolling_blake3: [u8; 32],
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EscrowServerReady {
    pub pid: u32,
    pub port: u16,
    pub listen_socket: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EscrowServerDone {
    pub initial_pid: u32,
    pub final_pid: u32,
    pub client_socket_handle: u64,
    pub frames_processed: u32,
    pub final_rolling_hex: String,
}

fn advance_hash(prev: &[u8; 32], seq: u32, payload: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(prev);
    h.update(&seq.to_le_bytes());
    h.update(payload);
    *h.finalize().as_bytes()
}

unsafe fn drain_cancelled_iocp_io(iocp: HANDLE, sock: usize, io_ptr: *mut HeapOverlappedIo) {
    let _ = CancelIoEx(
        HANDLE(sock as *mut c_void),
        Some(&(*io_ptr).ov as *const OVERLAPPED),
    );
    let mut transferred = 0u32;
    let mut key = 0usize;
    let mut out_ov: *mut OVERLAPPED = null_mut();
    let _ = GetQueuedCompletionStatus(iocp, &mut transferred, &mut key, &mut out_ov, 1_000);
    if out_ov == (&mut (*io_ptr).ov as *mut OVERLAPPED) {
        let _ = Box::from_raw(io_ptr);
    }
}

unsafe fn iocp_recv_exact(iocp: HANDLE, sock: usize, dst: &mut [u8]) -> Result<()> {
    let mut off = 0usize;
    while off < dst.len() {
        let chunk_len = dst.len() - off;
        let io_ptr = Box::into_raw(Box::new(HeapOverlappedIo {
            ov: OVERLAPPED::default(),
            buf: vec![0u8; chunk_len],
        }));
        let mut wbuf = WSABUF {
            len: chunk_len as u32,
            buf: windows::core::PSTR((*io_ptr).buf.as_mut_ptr()),
        };
        let mut got_now = 0u32;
        let mut flags = 0u32;
        let rc = WSARecv(
            windows::Win32::Networking::WinSock::SOCKET(sock),
            std::slice::from_mut(&mut wbuf),
            Some(&mut got_now),
            &mut flags,
            Some(&mut (*io_ptr).ov as *mut OVERLAPPED),
            None,
        );
        if rc != 0 && WSAGetLastError().0 != 997 {
            let err = WSAGetLastError().0;
            let _ = Box::from_raw(io_ptr);
            bail!("WSARecv failed with WSA error {err}");
        }
        let mut transferred = 0u32;
        let mut key = 0usize;
        let mut out_ov: *mut OVERLAPPED = null_mut();
        let gq = GetQueuedCompletionStatus(iocp, &mut transferred, &mut key, &mut out_ov, 15_000);
        if out_ov != (&mut (*io_ptr).ov as *mut OVERLAPPED) {
            drain_cancelled_iocp_io(iocp, sock, io_ptr);
            gq.context("GetQueuedCompletionStatus(WSARecv) failed")?;
            bail!("unexpected OVERLAPPED pointer on WSARecv completion");
        }
        let io_box = Box::from_raw(io_ptr);
        gq.context("GetQueuedCompletionStatus(WSARecv) failed")?;
        ensure!(
            key == COMPLETION_KEY,
            "IOCP key mismatch on WSARecv: 0x{key:x}"
        );
        ensure!(
            transferred > 0 && (transferred as usize) <= chunk_len,
            "unexpected EOF or byte count on WSARecv"
        );
        dst[off..off + transferred as usize]
            .copy_from_slice(&io_box.buf[..transferred as usize]);
        off += transferred as usize;
    }
    Ok(())
}

unsafe fn iocp_send_all(iocp: HANDLE, sock: usize, src: &[u8]) -> Result<()> {
    let mut off = 0usize;
    while off < src.len() {
        let io_ptr = Box::into_raw(Box::new(HeapOverlappedIo {
            ov: OVERLAPPED::default(),
            buf: src[off..].to_vec(),
        }));
        let wbuf = WSABUF {
            len: (*io_ptr).buf.len() as u32,
            buf: windows::core::PSTR((*io_ptr).buf.as_mut_ptr()),
        };
        let mut sent_now = 0u32;
        let rc = WSASend(
            windows::Win32::Networking::WinSock::SOCKET(sock),
            std::slice::from_ref(&wbuf),
            Some(&mut sent_now),
            0,
            Some(&mut (*io_ptr).ov as *mut OVERLAPPED),
            None,
        );
        if rc != 0 && WSAGetLastError().0 != 997 {
            let err = WSAGetLastError().0;
            let _ = Box::from_raw(io_ptr);
            bail!("WSASend failed with WSA error {err}");
        }
        let mut transferred = 0u32;
        let mut key = 0usize;
        let mut out_ov: *mut OVERLAPPED = null_mut();
        let gq = GetQueuedCompletionStatus(iocp, &mut transferred, &mut key, &mut out_ov, 15_000);
        if out_ov != (&mut (*io_ptr).ov as *mut OVERLAPPED) {
            drain_cancelled_iocp_io(iocp, sock, io_ptr);
            gq.context("GetQueuedCompletionStatus(WSASend) failed")?;
            bail!("unexpected OVERLAPPED pointer on WSASend completion");
        }
        let _ = Box::from_raw(io_ptr);
        gq.context("GetQueuedCompletionStatus(WSASend) failed")?;
        ensure!(
            key == COMPLETION_KEY && transferred > 0,
            "invalid WSASend IOCP completion"
        );
        off += transferred as usize;
    }
    Ok(())
}

unsafe fn process_one_frame(
    iocp: HANDLE,
    sock: usize,
    expected_seq: u32,
    rolling: &mut [u8; 32],
) -> Result<()> {
    let mut len_buf = [0u8; 4];
    iocp_recv_exact(iocp, sock, &mut len_buf)?;
    let body_len = u32::from_le_bytes(len_buf) as usize;
    ensure!(body_len > 0 && body_len <= 65536, "bad frame len {body_len}");
    let mut body = vec![0u8; body_len];
    iocp_recv_exact(iocp, sock, &mut body)?;
    let req: EscrowWireReq = serde_json::from_slice(&body)?;
    ensure!(
        req.seq == expected_seq,
        "frame seq mismatch: got {}, expected {}",
        req.seq,
        expected_seq
    );
    *rolling = advance_hash(rolling, req.seq, &req.payload);
    let resp = EscrowWireResp {
        seq: req.seq,
        responder_pid: std::process::id(),
        socket_handle: sock as u64,
        rolling_blake3: *rolling,
    };
    let resp_body = serde_json::to_vec(&resp)?;
    let mut frame = Vec::with_capacity(4 + resp_body.len());
    frame.extend_from_slice(&(resp_body.len() as u32).to_le_bytes());
    frame.extend_from_slice(&resp_body);
    iocp_send_all(iocp, sock, &frame)?;
    Ok(())
}

fn main() -> Result<()> {
    let dir = PathBuf::from(
        env::args()
            .nth(1)
            .ok_or_else(|| anyhow::anyhow!("missing work_dir argument"))?,
    );
    fs::create_dir_all(&dir)?;
    let initial_pid = std::process::id();

    unsafe {
        let mut wsa: WSADATA = std::mem::zeroed();
        ensure!(WSAStartup(0x0202, &mut wsa) == 0, "WSAStartup failed");

        let iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, None, 0, 1)?;
        let ls = WSASocketW(
            AF_INET.0 as i32,
            SOCK_STREAM.0,
            IPPROTO_TCP.0,
            None,
            0,
            WSA_FLAG_OVERLAPPED,
        )?;
        let on: i32 = 1;
        let _ = setsockopt(
            ls,
            SOL_SOCKET,
            SO_REUSEADDR,
            Some(std::slice::from_raw_parts(&on as *const i32 as *const u8, 4)),
        );

        let mut addr: SOCKADDR_IN = std::mem::zeroed();
        addr.sin_family = AF_INET;
        addr.sin_addr.S_un.S_addr = u32::from_ne_bytes([127, 0, 0, 1]);
        addr.sin_port = 0;
        ensure!(
            bind(
                ls,
                &addr as *const SOCKADDR_IN as *const SOCKADDR,
                std::mem::size_of::<SOCKADDR_IN>() as i32
            ) == 0,
            "bind failed"
        );
        ensure!(listen(ls, 8) == 0, "listen failed");

        let mut bound_addr: SOCKADDR_IN = std::mem::zeroed();
        let mut namelen = std::mem::size_of::<SOCKADDR_IN>() as i32;
        ensure!(
            getsockname(
                ls,
                &mut bound_addr as *mut SOCKADDR_IN as *mut SOCKADDR,
                &mut namelen
            ) == 0,
            "getsockname failed"
        );
        let port = u16::from_be(bound_addr.sin_port);

        fs::write(
            dir.join("escrow_srv.ready"),
            serde_json::to_vec_pretty(&EscrowServerReady {
                pid: initial_pid,
                port,
                listen_socket: ls.0 as u64,
            })?,
        )?;

        let cs = accept(ls, None, None)?;
        let _ = setsockopt(
            cs,
            IPPROTO_TCP.0,
            TCP_NODELAY,
            Some(std::slice::from_raw_parts(&on as *const i32 as *const u8, 4)),
        );
        let _ = closesocket(ls);

        let assoc = CreateIoCompletionPort(HANDLE(cs.0 as *mut c_void), iocp, COMPLETION_KEY, 0)?;
        ensure!(assoc == iocp, "associating accepted socket to IOCP failed");

        let mut rolling = [0u8; 32];
        for seq in 1..=3u32 {
            process_one_frame(iocp, cs.0, seq, &mut rolling)?;
        }

        fs::write(
            dir.join("ckpt.ready"),
            format!("{}:{}\n", initial_pid, cs.0),
        )?;

        let go_file = dir.join("post_ckpt.go");
        let t0 = Instant::now();
        while !go_file.exists() {
            if t0.elapsed() > Duration::from_secs(45) {
                bail!("timed out waiting for post_ckpt.go");
            }
            std::thread::sleep(Duration::from_millis(10));
        }

        for seq in 4..=8u32 {
            process_one_frame(iocp, cs.0, seq, &mut rolling)?;
        }

        let _ = closesocket(cs);
        let _ = CloseHandle(iocp);

        let mut hex = String::with_capacity(64);
        for b in &rolling {
            use std::fmt::Write;
            let _ = write!(&mut hex, "{b:02x}");
        }
        fs::write(
            dir.join("escrow_srv_done.json"),
            serde_json::to_vec_pretty(&EscrowServerDone {
                initial_pid,
                final_pid: std::process::id(),
                client_socket_handle: cs.0 as u64,
                frames_processed: 8,
                final_rolling_hex: hex,
            })?,
        )?;
    }

    Ok(())
}

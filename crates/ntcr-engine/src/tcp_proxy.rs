use anyhow::{bail, Context, Result};
use ntcr_ipc::{
    decode_frame, encode_frame, ProxyControlReq, ProxyControlResp, ProxyHandoffSession,
};
use ntcr_sys::{csprng_bytes, AutoHandle};
use std::collections::VecDeque;
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::windows::ffi::OsStrExt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{
    CloseHandle, ERROR_PIPE_CONNECTED, GENERIC_READ, GENERIC_WRITE, GetLastError, HANDLE,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FlushFileBuffers, ReadFile, WriteFile, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ,
    FILE_SHARE_WRITE, OPEN_EXISTING, PIPE_ACCESS_DUPLEX,
};
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE, PIPE_TYPE_BYTE,
    PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};

const MAX_PENDING_BACKEND_BYTES: usize = 16 * 1024 * 1024;

pub fn encode_sockaddr_bytes(addr: SocketAddr) -> Vec<u8> {
    match addr {
        SocketAddr::V4(v4) => {
            let mut out = vec![0u8; 16];
            out[0] = 2;
            out[1] = 0;
            let p = v4.port().to_be_bytes();
            out[2] = p[0];
            out[3] = p[1];
            out[4..8].copy_from_slice(&v4.ip().octets());
            out
        }
        SocketAddr::V6(v6) => {
            let mut out = vec![0u8; 28];
            out[0] = 23;
            out[1] = 0;
            let p = v6.port().to_be_bytes();
            out[2] = p[0];
            out[3] = p[1];
            out[8..24].copy_from_slice(&v6.ip().octets());
            out
        }
    }
}

fn generate_handshake_token(session_id: u64) -> [u8; 16] {
    let mut tok = [0u8; 16];
    if csprng_bytes(&mut tok).is_ok() && tok != [0u8; 16] {
        return tok;
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let mut h = blake3::Hasher::new();
    h.update(&std::process::id().to_le_bytes());
    h.update(&session_id.to_le_bytes());
    h.update(&nanos.to_le_bytes());
    let digest = h.finalize();
    tok.copy_from_slice(&digest.as_bytes()[..16]);
    tok
}

struct ProxySessionState {
    id: u64,
    backend: Option<TcpStream>,
    prev_backend: Option<TcpStream>,
    handoff_gen: u64,
    backend_local_sockaddr: Vec<u8>,
    pending_to_backend: VecDeque<u8>,
    frozen: bool,
    alive: bool,
}

pub struct RunningTcpProxy {
    pub listen_addr: SocketAddr,
    pub target_addr: SocketAddr,
    pub ctl_pipe_name: String,
    stop_flag: Arc<AtomicBool>,
    accept_join: Option<std::thread::JoinHandle<()>>,
    ctl_join: Option<std::thread::JoinHandle<()>>,
}

impl RunningTcpProxy {
    pub fn shutdown(&mut self) {
        self.stop_flag.store(true, Ordering::Release);
        let _ = send_proxy_control_rpc(&self.ctl_pipe_name, &ProxyControlReq::Shutdown);
        let _ = TcpStream::connect_timeout(&self.listen_addr, Duration::from_millis(50));
        if let Some(j) = self.ctl_join.take() {
            let _ = j.join();
        }
        if let Some(j) = self.accept_join.take() {
            let _ = j.join();
        }
    }
}

impl Drop for RunningTcpProxy {
    fn drop(&mut self) {
        self.shutdown();
    }
}

pub fn normalize_pipe_name(raw: &str) -> String {
    if raw.starts_with(r"\\.\pipe\") {
        raw.to_string()
    } else {
        format!(r"\\.\pipe\{raw}")
    }
}

pub fn start_tcp_stream_proxy(
    listen_spec: &str,
    target_spec: &str,
    ctl_pipe_raw: &str,
) -> Result<RunningTcpProxy> {
    let listen_addr: SocketAddr = if let Ok(port) = listen_spec.parse::<u16>() {
        SocketAddr::from(([127, 0, 0, 1], port))
    } else {
        listen_spec
            .parse()
            .with_context(|| format!("parsing listen address '{listen_spec}'"))?
    };
    let target_addr: SocketAddr = if let Ok(port) = target_spec.parse::<u16>() {
        SocketAddr::from(([127, 0, 0, 1], port))
    } else {
        target_spec
            .parse()
            .with_context(|| format!("parsing target address '{target_spec}'"))?
    };

    let listener = TcpListener::bind(listen_addr)
        .with_context(|| format!("binding proxy listener on {listen_addr}"))?;
    let bound_listen = listener.local_addr()?;
    listener.set_nonblocking(true)?;

    let ctl_pipe_name = normalize_pipe_name(ctl_pipe_raw);
    let stop_flag = Arc::new(AtomicBool::new(false));
    let sessions: Arc<Mutex<Vec<Arc<Mutex<ProxySessionState>>>>> =
        Arc::new(Mutex::new(Vec::new()));
    let ctl_ready = Arc::new(AtomicBool::new(false));

    let sessions_accept = Arc::clone(&sessions);
    let stop_accept = Arc::clone(&stop_flag);
    let accept_join = std::thread::spawn(move || {
        let mut next_id = 1u64;
        while !stop_accept.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((client, _)) => {
                    if stop_accept.load(Ordering::Acquire) {
                        break;
                    }
                    let _ = client.set_nodelay(true);
                    let _ = client.set_nonblocking(true);
                    let backend_opt = TcpStream::connect_timeout(&target_addr, Duration::from_secs(3)).ok();
                    let mut local_sa = Vec::new();
                    if let Some(ref b) = backend_opt {
                        let _ = b.set_nodelay(true);
                        let _ = b.set_nonblocking(true);
                        if let Ok(la) = b.local_addr() {
                            local_sa = encode_sockaddr_bytes(la);
                        }
                    }
                    let sid = next_id;
                    next_id += 1;
                    let state = Arc::new(Mutex::new(ProxySessionState {
                        id: sid,
                        backend: backend_opt,
                        prev_backend: None,
                        handoff_gen: 0,
                        backend_local_sockaddr: local_sa,
                        pending_to_backend: VecDeque::new(),
                        frozen: false,
                        alive: true,
                    }));
                    if let Ok(mut list) = sessions_accept.lock() {
                        list.retain(|s| s.lock().map(|g| g.alive).unwrap_or(false));
                        list.push(Arc::clone(&state));
                    }
                    let stop_sess = Arc::clone(&stop_accept);
                    std::thread::spawn(move || {
                        run_single_session_loop(client, state, stop_sess);
                    });
                }
                Err(ref e) if e.kind() == ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(2));
                }
                Err(_) => {
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
        }
    });

    let sessions_ctl = Arc::clone(&sessions);
    let stop_ctl = Arc::clone(&stop_flag);
    let ready_ctl = Arc::clone(&ctl_ready);
    let pipe_for_thread = ctl_pipe_name.clone();
    let ctl_join = std::thread::spawn(move || unsafe {
        run_proxy_control_pipe(&pipe_for_thread, sessions_ctl, stop_ctl, ready_ctl);
    });

    for _ in 0..500 {
        if ctl_ready.load(Ordering::Acquire) {
            break;
        }
        std::thread::sleep(Duration::from_millis(2));
    }

    Ok(RunningTcpProxy {
        listen_addr: bound_listen,
        target_addr,
        ctl_pipe_name,
        stop_flag,
        accept_join: Some(accept_join),
        ctl_join: Some(ctl_join),
    })
}

pub fn run_tcp_stream_proxy_blocking(
    listen_spec: &str,
    target_spec: &str,
    ctl_pipe_raw: &str,
) -> Result<()> {
    let mut proxy = start_tcp_stream_proxy(listen_spec, target_spec, ctl_pipe_raw)?;
    while !proxy.stop_flag.load(Ordering::Acquire) {
        std::thread::sleep(Duration::from_millis(25));
    }
    proxy.shutdown();
    Ok(())
}

fn write_all_nonblocking_with_retry(stream: &mut TcpStream, mut data: &[u8]) -> bool {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !data.is_empty() {
        match stream.write(data) {
            Ok(0) => return false,
            Ok(n) => data = &data[n..],
            Err(ref e) if e.kind() == ErrorKind::WouldBlock => {
                if Instant::now() >= deadline {
                    return false;
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(ref e) if e.kind() == ErrorKind::Interrupted => {}
            Err(_) => return false,
        }
    }
    true
}

fn run_single_session_loop(
    mut client: TcpStream,
    state: Arc<Mutex<ProxySessionState>>,
    stop_flag: Arc<AtomicBool>,
) {
    let mut cbuf = [0u8; 32768];
    let mut bbuf = [0u8; 32768];

    while !stop_flag.load(Ordering::Acquire) {
        let mut did_io = false;
        let mut client_closed = false;
        let allow_client_read = state
            .lock()
            .map(|st| st.pending_to_backend.len() < MAX_PENDING_BACKEND_BYTES)
            .unwrap_or(false);

        if allow_client_read {
            match client.read(&mut cbuf) {
                Ok(0) => {
                    client_closed = true;
                }
                Ok(n) => {
                    did_io = true;
                    if let Ok(mut st) = state.lock() {
                        st.pending_to_backend.extend(&cbuf[..n]);
                    }
                }
                Err(ref e) if e.kind() == ErrorKind::WouldBlock => {}
                Err(ref e) if e.kind() == ErrorKind::Interrupted => {}
                Err(_) => {
                    client_closed = true;
                }
            }
        }

        if client_closed {
            if let Ok(mut st) = state.lock() {
                st.alive = false;
                st.backend = None;
                st.prev_backend = None;
            }
            break;
        }

        let mut to_client: Vec<u8> = Vec::new();
        if let Ok(mut st) = state.lock() {
            if !st.frozen {
                let mut drop_backend = false;
                if !st.pending_to_backend.is_empty() && st.backend.is_some() {
                    let front_len = st.pending_to_backend.len().min(32768);
                    let mut chunk = Vec::with_capacity(front_len);
                    for &b in st.pending_to_backend.iter().take(front_len) {
                        chunk.push(b);
                    }
                    if let Some(ref mut bstream) = st.backend {
                        match bstream.write(&chunk) {
                            Ok(0) => {
                                drop_backend = true;
                            }
                            Ok(written) => {
                                did_io = true;
                                for _ in 0..written {
                                    let _ = st.pending_to_backend.pop_front();
                                }
                            }
                            Err(ref e) if e.kind() == ErrorKind::WouldBlock => {}
                            Err(ref e) if e.kind() == ErrorKind::Interrupted => {}
                            Err(_) => {
                                drop_backend = true;
                            }
                        }
                    }
                }
                if !drop_backend {
                    if let Some(ref mut bstream) = st.backend {
                        match bstream.read(&mut bbuf) {
                            Ok(0) => {
                                drop_backend = true;
                            }
                            Ok(n) => {
                                did_io = true;
                                to_client.extend_from_slice(&bbuf[..n]);
                            }
                            Err(ref e) if e.kind() == ErrorKind::WouldBlock => {}
                            Err(ref e) if e.kind() == ErrorKind::Interrupted => {}
                            Err(_) => {
                                drop_backend = true;
                            }
                        }
                    }
                }
                if drop_backend {
                    st.backend = None;
                }
            }
        }

        if !to_client.is_empty() && !write_all_nonblocking_with_retry(&mut client, &to_client) {
            if let Ok(mut st) = state.lock() {
                st.alive = false;
                st.backend = None;
                st.prev_backend = None;
            }
            break;
        }

        if !did_io {
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    if let Ok(mut st) = state.lock() {
        st.alive = false;
        st.backend = None;
        st.prev_backend = None;
    }
}

fn prepare_handoff_sessions(
    sessions: &Arc<Mutex<Vec<Arc<Mutex<ProxySessionState>>>>>,
) -> Result<Vec<ProxyHandoffSession>> {
    let active_list: Vec<Arc<Mutex<ProxySessionState>>> = {
        let mut guard = sessions.lock().unwrap_or_else(|e| e.into_inner());
        guard.retain(|s| s.lock().map(|g| g.alive).unwrap_or(false));
        guard.clone()
    };

    let mut out = Vec::with_capacity(active_list.len());
    for sess_arc in active_list {
        let mut st = sess_arc.lock().unwrap_or_else(|e| e.into_inner());
        if !st.alive {
            continue;
        }
        st.handoff_gen = st.handoff_gen.wrapping_add(1);
        let expected_gen = st.handoff_gen;
        st.frozen = true;
        if st.backend.is_some() {
            st.prev_backend = st.backend.take();
        }
        let is_v6 = st.backend_local_sockaddr.len() >= 28
            && u16::from_le_bytes([st.backend_local_sockaddr[0], st.backend_local_sockaddr[1]])
                == 23;
        let handoff_listener = if is_v6 {
            TcpListener::bind("[::1]:0")?
        } else {
            TcpListener::bind("127.0.0.1:0")?
        };
        let handoff_port = handoff_listener.local_addr()?.port();
        handoff_listener.set_nonblocking(true)?;
        let token = generate_handshake_token(st.id);
        let peer_sa = st.backend_local_sockaddr.clone();
        let buffered = st.pending_to_backend.len();
        drop(st);

        let sess_for_handoff = Arc::clone(&sess_arc);
        std::thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(15);
            while Instant::now() < deadline {
                let cancelled = sess_for_handoff
                    .lock()
                    .map(|g| !g.alive || g.handoff_gen != expected_gen)
                    .unwrap_or(true);
                if cancelled {
                    return;
                }
                match handoff_listener.accept() {
                    Ok((mut new_backend, remote_addr)) => {
                        let _ = new_backend.set_read_timeout(Some(Duration::from_secs(5)));
                        let _ = new_backend.set_nonblocking(false);
                        let mut tok_buf = [0u8; 16];
                        if new_backend.read_exact(&mut tok_buf).is_ok() && tok_buf == token {
                            let _ = new_backend.set_nodelay(true);
                            let _ = new_backend.set_nonblocking(true);
                            let new_peer_sa = if let Ok(la) = new_backend.local_addr() {
                                encode_sockaddr_bytes(la)
                            } else {
                                encode_sockaddr_bytes(remote_addr)
                            };
                            if let Ok(mut guard) = sess_for_handoff.lock() {
                                if guard.handoff_gen == expected_gen {
                                    guard.prev_backend = None;
                                    guard.backend_local_sockaddr = new_peer_sa;
                                    guard.backend = Some(new_backend);
                                    guard.frozen = false;
                                }
                            }
                            return;
                        }
                    }
                    Err(ref e) if e.kind() == ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
            if let Ok(mut guard) = sess_for_handoff.lock() {
                if guard.handoff_gen == expected_gen {
                    guard.prev_backend = None;
                    guard.frozen = false;
                }
            }
        });

        out.push(ProxyHandoffSession {
            backend_peer_sockaddr: peer_sa,
            handoff_port,
            handshake_token: token,
            buffered_client_bytes: buffered,
        });
    }
    Ok(out)
}

unsafe fn run_proxy_control_pipe(
    pipe_name: &str,
    sessions: Arc<Mutex<Vec<Arc<Mutex<ProxySessionState>>>>>,
    stop_flag: Arc<AtomicBool>,
    ready_flag: Arc<AtomicBool>,
) {
    let wide: Vec<u16> = std::ffi::OsStr::new(pipe_name)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    let mut next_pipe: Option<HANDLE> = None;
    while !stop_flag.load(Ordering::Acquire) {
        let pipe = match next_pipe.take() {
            Some(p) => p,
            None => CreateNamedPipeW(
                PCWSTR(wide.as_ptr()),
                PIPE_ACCESS_DUPLEX,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                PIPE_UNLIMITED_INSTANCES,
                65536,
                65536,
                0,
                None,
            ),
        };
        if pipe.is_invalid() {
            std::thread::sleep(Duration::from_millis(5));
            continue;
        }
        ready_flag.store(true, Ordering::Release);

        let connected =
            ConnectNamedPipe(pipe, None).is_ok() || GetLastError() == ERROR_PIPE_CONNECTED;
        if !stop_flag.load(Ordering::Acquire) {
            let replacement = CreateNamedPipeW(
                PCWSTR(wide.as_ptr()),
                PIPE_ACCESS_DUPLEX,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                PIPE_UNLIMITED_INSTANCES,
                65536,
                65536,
                0,
                None,
            );
            if !replacement.is_invalid() {
                next_pipe = Some(replacement);
            }
        }
        if connected {
            handle_proxy_ctl_client(pipe, &sessions, &stop_flag);
            let _ = FlushFileBuffers(pipe);
            let _ = DisconnectNamedPipe(pipe);
        }
        let _ = CloseHandle(pipe);
    }
    if let Some(rem) = next_pipe {
        let _ = CloseHandle(rem);
    }
}

unsafe fn handle_proxy_ctl_client(
    pipe: HANDLE,
    sessions: &Arc<Mutex<Vec<Arc<Mutex<ProxySessionState>>>>>,
    stop_flag: &Arc<AtomicBool>,
) {
    let mut len_buf = [0u8; 4];
    let mut got = 0u32;
    if ReadFile(pipe, Some(&mut len_buf), Some(&mut got), None).is_err() || got != 4 {
        return;
    }
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > 4 * 1024 * 1024 {
        return;
    }
    let mut payload = vec![0u8; len];
    let mut off = 0usize;
    while off < len {
        let mut r = 0u32;
        if ReadFile(pipe, Some(&mut payload[off..]), Some(&mut r), None).is_err() || r == 0 {
            return;
        }
        off += r as usize;
    }

    let resp = match decode_frame::<ProxyControlReq>(&payload) {
        Ok(ProxyControlReq::Status) => {
            let mut active = 0usize;
            let mut any_frozen = false;
            if let Ok(mut list) = sessions.lock() {
                list.retain(|s| s.lock().map(|g| g.alive).unwrap_or(false));
                active = list.len();
                for s in list.iter() {
                    if let Ok(g) = s.lock() {
                        if g.frozen {
                            any_frozen = true;
                        }
                    }
                }
            }
            ProxyControlResp::Status {
                active_sessions: active,
                frozen: any_frozen,
            }
        }
        Ok(ProxyControlReq::FreezeAndPrepareHandoff) => match prepare_handoff_sessions(sessions) {
            Ok(list) => ProxyControlResp::HandoffReady { sessions: list },
            Err(e) => ProxyControlResp::Error(e.to_string()),
        },
        Ok(ProxyControlReq::AbortHandoff) => {
            if let Ok(list) = sessions.lock() {
                for s in list.iter() {
                    if let Ok(mut g) = s.lock() {
                        g.handoff_gen = g.handoff_gen.wrapping_add(1);
                        if g.backend.is_none() {
                            g.backend = g.prev_backend.take();
                        } else {
                            g.prev_backend = None;
                        }
                        g.frozen = false;
                    }
                }
            }
            ProxyControlResp::Ack
        }
        Ok(ProxyControlReq::Shutdown) => {
            stop_flag.store(true, Ordering::Release);
            ProxyControlResp::Ack
        }
        Err(e) => ProxyControlResp::Error(e.to_string()),
    };

    if let Ok(frame) = encode_frame(&resp) {
        let mut written = 0u32;
        let _ = WriteFile(pipe, Some(&frame), Some(&mut written), None);
    }
}

pub fn send_proxy_control_rpc(raw_pipe_name: &str, req: &ProxyControlReq) -> Result<ProxyControlResp> {
    let pipe_name = normalize_pipe_name(raw_pipe_name);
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
                FILE_ATTRIBUTE_NORMAL,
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
    let h = opened.with_context(|| format!("connecting to proxy control pipe {pipe_name}"))?;
    let _auto = AutoHandle(h);

    let mut written = 0u32;
    if unsafe { WriteFile(h, Some(&frame), Some(&mut written), None) }.is_err()
        || written as usize != frame.len()
    {
        bail!("failed writing frame to proxy control pipe {pipe_name}");
    }

    let mut len_buf = [0u8; 4];
    let mut got = 0u32;
    if unsafe { ReadFile(h, Some(&mut len_buf), Some(&mut got), None) }.is_err() || got != 4 {
        bail!("failed reading response header from proxy control pipe {pipe_name}");
    }
    let rlen = u32::from_le_bytes(len_buf) as usize;
    if rlen == 0 || rlen > 4 * 1024 * 1024 {
        bail!("invalid proxy response length {rlen}");
    }
    let mut payload = vec![0u8; rlen];
    let mut off = 0usize;
    while off < rlen {
        let mut r = 0u32;
        if unsafe { ReadFile(h, Some(&mut payload[off..]), Some(&mut r), None) }.is_err() || r == 0 {
            bail!("truncated proxy response payload");
        }
        off += r as usize;
    }
    decode_frame(&payload)
}

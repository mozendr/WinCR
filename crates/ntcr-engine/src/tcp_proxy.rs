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
    pending_backend: Option<TcpStream>,
    pending_local_sockaddr: Option<Vec<u8>>,
    two_phase_cutover: bool,
    handoff_gen: u64,
    backend_local_sockaddr: Vec<u8>,
    pending_to_backend: VecDeque<u8>,
    prev_rx_epoch: u64,
    client_tx_flushed_epoch: u64,
    prev_quiesced_polls: u32,
    frozen: bool,
    alive: bool,
}

type ProxyCutoverGate = Arc<(Mutex<bool>, std::sync::Condvar)>;

fn set_cutover_gate(gate: &ProxyCutoverGate, active: bool) {
    if let Ok(mut g) = gate.0.lock() {
        *g = active;
    }
    if !active {
        gate.1.notify_all();
    }
}

fn wait_cutover_gate_clear(gate: &ProxyCutoverGate, stop_flag: &AtomicBool) {
    let deadline = Instant::now() + Duration::from_secs(15);
    if let Ok(mut g) = gate.0.lock() {
        while *g && !stop_flag.load(Ordering::Acquire) && Instant::now() < deadline {
            match gate.1.wait_timeout(g, Duration::from_millis(25)) {
                Ok((ng, _)) => g = ng,
                Err(e) => g = e.into_inner().0,
            }
        }
    }
}

fn constant_time_str_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[derive(Debug, Clone)]
pub struct TcpProxyOptions {
    pub listen_spec: String,
    pub target_spec: String,
    pub ctl_pipe_raw: String,
    pub ctl_tcp_spec: Option<String>,
    pub ctl_token: Option<String>,
    pub handoff_bind_ip: Option<String>,
    pub handoff_advertise_ip: Option<String>,
}

pub struct RunningTcpProxy {
    pub listen_addr: SocketAddr,
    pub target_addr: SocketAddr,
    pub ctl_pipe_name: String,
    pub ctl_tcp_addr: Option<SocketAddr>,
    target_addr_live: Arc<Mutex<SocketAddr>>,
    stop_flag: Arc<AtomicBool>,
    accept_join: Option<std::thread::JoinHandle<()>>,
    ctl_join: Option<std::thread::JoinHandle<()>>,
    ctl_tcp_join: Option<std::thread::JoinHandle<()>>,
}

impl RunningTcpProxy {
    pub fn current_target_addr(&self) -> SocketAddr {
        self.target_addr_live
            .lock()
            .map(|g| *g)
            .unwrap_or(self.target_addr)
    }

    pub fn shutdown(&mut self) {
        self.stop_flag.store(true, Ordering::Release);
        if !self.ctl_pipe_name.is_empty() {
            let _ = send_proxy_control_rpc(&self.ctl_pipe_name, &ProxyControlReq::Shutdown);
        }
        if let Some(taddr) = self.ctl_tcp_addr {
            let _ = TcpStream::connect_timeout(&taddr, Duration::from_millis(50));
        }
        let _ = TcpStream::connect_timeout(&self.listen_addr, Duration::from_millis(50));
        if let Some(j) = self.ctl_tcp_join.take() {
            let _ = j.join();
        }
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

fn parse_socket_spec(spec: &str) -> Result<SocketAddr> {
    if let Ok(port) = spec.parse::<u16>() {
        Ok(SocketAddr::from(([127, 0, 0, 1], port)))
    } else {
        spec.parse()
            .with_context(|| format!("parsing socket address '{spec}'"))
    }
}

pub fn start_tcp_stream_proxy(
    listen_spec: &str,
    target_spec: &str,
    ctl_pipe_raw: &str,
) -> Result<RunningTcpProxy> {
    start_tcp_stream_proxy_ext(TcpProxyOptions {
        listen_spec: listen_spec.to_string(),
        target_spec: target_spec.to_string(),
        ctl_pipe_raw: ctl_pipe_raw.to_string(),
        ctl_tcp_spec: None,
        ctl_token: None,
        handoff_bind_ip: None,
        handoff_advertise_ip: None,
    })
}

pub fn start_tcp_stream_proxy_ext(opts: TcpProxyOptions) -> Result<RunningTcpProxy> {
    let listen_addr = parse_socket_spec(&opts.listen_spec)?;
    let initial_target = parse_socket_spec(&opts.target_spec)?;
    let target_addr_live = Arc::new(Mutex::new(initial_target));

    let listener = TcpListener::bind(listen_addr)
        .with_context(|| format!("binding proxy listener on {listen_addr}"))?;
    let bound_listen = listener.local_addr()?;
    listener.set_nonblocking(true)?;

    let ctl_pipe_name = if opts.ctl_pipe_raw.trim().is_empty() {
        String::new()
    } else {
        normalize_pipe_name(&opts.ctl_pipe_raw)
    };
    let stop_flag = Arc::new(AtomicBool::new(false));
    let sessions: Arc<Mutex<Vec<Arc<Mutex<ProxySessionState>>>>> =
        Arc::new(Mutex::new(Vec::new()));
    let ctl_ready = Arc::new(AtomicBool::new(ctl_pipe_name.is_empty()));
    let cutover_gate: ProxyCutoverGate =
        Arc::new((Mutex::new(false), std::sync::Condvar::new()));

    let handoff_cfg = Arc::new((
        opts.handoff_bind_ip.clone(),
        opts.handoff_advertise_ip.clone(),
    ));

    let sessions_accept = Arc::clone(&sessions);
    let stop_accept = Arc::clone(&stop_flag);
    let target_for_accept = Arc::clone(&target_addr_live);
    let gate_accept = Arc::clone(&cutover_gate);
    let next_session_id = Arc::new( std::sync::atomic::AtomicU64::new(1) );
    let accept_join = std::thread::spawn(move || {
        while !stop_accept.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((client, _)) => {
                    if stop_accept.load(Ordering::Acquire) {
                        break;
                    }
                    let sessions_worker = Arc::clone(&sessions_accept);
                    let stop_worker = Arc::clone(&stop_accept);
                    let target_worker = Arc::clone(&target_for_accept);
                    let gate_worker = Arc::clone(&gate_accept);
                    let id_gen = Arc::clone(&next_session_id);
                    std::thread::spawn(move || {
                        wait_cutover_gate_clear(&gate_worker, &stop_worker);
                        if stop_worker.load(Ordering::Acquire) {
                            return;
                        }
                        let _ = client.set_nodelay(true);
                        let _ = client.set_nonblocking(true);
                        let cur_target = target_worker
                            .lock()
                            .map(|g| *g)
                            .unwrap_or(initial_target);
                        let backend_opt =
                            TcpStream::connect_timeout(&cur_target, Duration::from_secs(3)).ok();
                        let mut local_sa = Vec::new();
                        if let Some(ref b) = backend_opt {
                            let _ = b.set_nodelay(true);
                            let _ = b.set_nonblocking(true);
                            if let Ok(la) = b.local_addr() {
                                local_sa = encode_sockaddr_bytes(la);
                            }
                        }
                        let sid = id_gen.fetch_add(1, Ordering::Relaxed);
                        let state = Arc::new(Mutex::new(ProxySessionState {
                            id: sid,
                            backend: backend_opt,
                            prev_backend: None,
                            pending_backend: None,
                            pending_local_sockaddr: None,
                            two_phase_cutover: false,
                            handoff_gen: 0,
                            backend_local_sockaddr: local_sa,
                            pending_to_backend: VecDeque::new(),
                            prev_rx_epoch: 0,
                            client_tx_flushed_epoch: 0,
                            prev_quiesced_polls: 0,
                            frozen: false,
                            alive: true,
                        }));
                        if let Ok(mut list) = sessions_worker.lock() {
                            list.retain(|s| s.lock().map(|g| g.alive).unwrap_or(false));
                            list.push(Arc::clone(&state));
                        }
                        run_single_session_loop(client, state, stop_worker);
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

    let ctl_join = if !ctl_pipe_name.is_empty() {
        let sessions_ctl = Arc::clone(&sessions);
        let stop_ctl = Arc::clone(&stop_flag);
        let ready_ctl = Arc::clone(&ctl_ready);
        let pipe_for_thread = ctl_pipe_name.clone();
        let target_ctl = Arc::clone(&target_addr_live);
        let hcfg_ctl = Arc::clone(&handoff_cfg);
        let gate_ctl = Arc::clone(&cutover_gate);
        Some(std::thread::spawn(move || unsafe {
            run_proxy_control_pipe(
                &pipe_for_thread,
                sessions_ctl,
                target_ctl,
                hcfg_ctl,
                gate_ctl,
                stop_ctl,
                ready_ctl,
            );
        }))
    } else {
        None
    };

    let (ctl_tcp_addr, ctl_tcp_join) = if let Some(ref tcp_spec) = opts.ctl_tcp_spec {
        let bind_sa = parse_socket_spec(tcp_spec)?;
        let ctl_listener = TcpListener::bind(bind_sa)
            .with_context(|| format!("binding proxy TCP control plane on {bind_sa}"))?;
        let bound_ctl = ctl_listener.local_addr()?;
        ctl_listener.set_nonblocking(true)?;
        let sessions_t = Arc::clone(&sessions);
        let stop_t = Arc::clone(&stop_flag);
        let target_t = Arc::clone(&target_addr_live);
        let hcfg_t = Arc::clone(&handoff_cfg);
        let gate_t = Arc::clone(&cutover_gate);
        let tok_t = opts.ctl_token.clone();
        let j = std::thread::spawn(move || {
            run_proxy_control_tcp(
                ctl_listener,
                tok_t,
                sessions_t,
                target_t,
                hcfg_t,
                gate_t,
                stop_t,
            );
        });
        (Some(bound_ctl), Some(j))
    } else {
        (None, None)
    };

    for _ in 0..500 {
        if ctl_ready.load(Ordering::Acquire) {
            break;
        }
        std::thread::sleep(Duration::from_millis(2));
    }

    Ok(RunningTcpProxy {
        listen_addr: bound_listen,
        target_addr: initial_target,
        ctl_pipe_name,
        ctl_tcp_addr,
        target_addr_live,
        stop_flag,
        accept_join: Some(accept_join),
        ctl_join,
        ctl_tcp_join,
    })
}

pub fn run_tcp_stream_proxy_blocking(
    listen_spec: &str,
    target_spec: &str,
    ctl_pipe_raw: &str,
) -> Result<()> {
    run_tcp_stream_proxy_ext_blocking(TcpProxyOptions {
        listen_spec: listen_spec.to_string(),
        target_spec: target_spec.to_string(),
        ctl_pipe_raw: ctl_pipe_raw.to_string(),
        ctl_tcp_spec: None,
        ctl_token: None,
        handoff_bind_ip: None,
        handoff_advertise_ip: None,
    })
}

pub fn run_tcp_stream_proxy_ext_blocking(opts: TcpProxyOptions) -> Result<()> {
    let mut proxy = start_tcp_stream_proxy_ext(opts)?;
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
        let mut observed_prev_rx_epoch: Option<u64> = None;
        let mut prev_idle_poll = false;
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
            } else if st.two_phase_cutover {
                if let Some(ref mut prev_b) = st.prev_backend {
                    match prev_b.read(&mut bbuf) {
                        Ok(n) if n > 0 => {
                            did_io = true;
                            st.prev_rx_epoch = st.prev_rx_epoch.wrapping_add(1);
                            st.prev_quiesced_polls = 0;
                            observed_prev_rx_epoch = Some(st.prev_rx_epoch);
                            to_client.extend_from_slice(&bbuf[..n]);
                        }
                        Err(ref e) if e.kind() == ErrorKind::Interrupted => {}
                        _ => {
                            prev_idle_poll = true;
                        }
                    }
                } else {
                    prev_idle_poll = true;
                }
            }
        }

        if !to_client.is_empty() && !write_all_nonblocking_with_retry(&mut client, &to_client) {
            if let Ok(mut st) = state.lock() {
                st.alive = false;
                st.backend = None;
                st.prev_backend = None;
                st.pending_backend = None;
            }
            break;
        }
        if let Some(flushed_ep) = observed_prev_rx_epoch {
            if let Ok(mut st) = state.lock() {
                st.client_tx_flushed_epoch = flushed_ep;
            }
        } else if prev_idle_poll {
            if let Ok(mut st) = state.lock() {
                if st.client_tx_flushed_epoch == st.prev_rx_epoch {
                    st.prev_quiesced_polls = st.prev_quiesced_polls.saturating_add(1);
                }
            }
        }

        if !did_io {
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    if let Ok(mut st) = state.lock() {
        st.alive = false;
        st.backend = None;
        st.prev_backend = None;
        st.pending_backend = None;
    }
}

fn prepare_handoff_sessions(
    sessions: &Arc<Mutex<Vec<Arc<Mutex<ProxySessionState>>>>>,
    handoff_cfg: &(Option<String>, Option<String>),
    cutover_gate: &ProxyCutoverGate,
    two_phase: bool,
) -> Result<Vec<ProxyHandoffSession>> {
    if two_phase {
        set_cutover_gate(cutover_gate, true);
    }
    let active_list: Vec<Arc<Mutex<ProxySessionState>>> = {
        let mut guard = sessions.lock().unwrap_or_else(|e| e.into_inner());
        guard.retain(|s| s.lock().map(|g| g.alive).unwrap_or(false));
        guard.clone()
    };

    struct PreboundHandoff {
        sess_arc: Arc<Mutex<ProxySessionState>>,
        listener: TcpListener,
        handoff_port: u16,
        advertised_ip: String,
    }

    let mut prebound: Vec<PreboundHandoff> = Vec::with_capacity(active_list.len());
    for sess_arc in active_list {
        let is_v6 = {
            let st = sess_arc.lock().unwrap_or_else(|e| e.into_inner());
            if !st.alive {
                continue;
            }
            st.backend_local_sockaddr.len() >= 28
                && u16::from_le_bytes([
                    st.backend_local_sockaddr[0],
                    st.backend_local_sockaddr[1],
                ]) == 23
        };
        let bind_spec = if let Some(ref bip) = handoff_cfg.0 {
            format!("{bip}:0")
        } else if is_v6 {
            "[::1]:0".to_string()
        } else {
            "127.0.0.1:0".to_string()
        };
        let bind_res = TcpListener::bind(&bind_spec)
            .or_else(|_| {
                if is_v6 {
                    TcpListener::bind("[::1]:0")
                } else {
                    TcpListener::bind("127.0.0.1:0")
                }
            })
            .and_then(|l| {
                l.set_nonblocking(true)?;
                let ba = l.local_addr()?;
                Ok((l, ba))
            });
        let (handoff_listener, bound_handoff) = match bind_res {
            Ok(pair) => pair,
            Err(e) => {
                if two_phase {
                    set_cutover_gate(cutover_gate, false);
                }
                return Err(e.into());
            }
        };
        let handoff_port = bound_handoff.port();
        let advertised_ip = handoff_cfg
            .1
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| {
                if bound_handoff.ip().is_unspecified() {
                    if is_v6 {
                        "::1".to_string()
                    } else {
                        "127.0.0.1".to_string()
                    }
                } else {
                    bound_handoff.ip().to_string()
                }
            });
        prebound.push(PreboundHandoff {
            sess_arc,
            listener: handoff_listener,
            handoff_port,
            advertised_ip,
        });
    }

    let mut out = Vec::with_capacity(prebound.len());
    for item in prebound {
        let mut st = item.sess_arc.lock().unwrap_or_else(|e| e.into_inner());
        if !st.alive {
            continue;
        }
        st.handoff_gen = st.handoff_gen.wrapping_add(1);
        let expected_gen = st.handoff_gen;
        st.frozen = true;
        st.two_phase_cutover = two_phase;
        st.pending_backend = None;
        st.pending_local_sockaddr = None;
        st.prev_quiesced_polls = 0;
        if st.backend.is_some() {
            st.prev_backend = st.backend.take();
        }
        let token = generate_handshake_token(st.id);
        let peer_sa = st.backend_local_sockaddr.clone();
        let buffered = st.pending_to_backend.len();
        drop(st);

        let handoff_listener = item.listener;
        let sess_for_handoff = Arc::clone(&item.sess_arc);
        std::thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(20);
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
                            let new_peer_sa = new_backend
                                .local_addr()
                                .map(encode_sockaddr_bytes)
                                .unwrap_or_else(|_| encode_sockaddr_bytes(remote_addr));
                            if let Ok(mut guard) = sess_for_handoff.lock() {
                                if guard.handoff_gen == expected_gen {
                                    if guard.two_phase_cutover {
                                        guard.pending_local_sockaddr = Some(new_peer_sa);
                                        guard.pending_backend = Some(new_backend);
                                    } else {
                                        guard.prev_backend = None;
                                        guard.backend_local_sockaddr = new_peer_sa;
                                        guard.backend = Some(new_backend);
                                        guard.frozen = false;
                                    }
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
                if guard.handoff_gen == expected_gen && !guard.two_phase_cutover {
                    guard.prev_backend = None;
                    guard.frozen = false;
                }
            }
        });

        out.push(ProxyHandoffSession {
            backend_peer_sockaddr: peer_sa,
            handoff_port: item.handoff_port,
            handoff_ip: item.advertised_ip,
            handshake_token: token,
            buffered_client_bytes: buffered,
        });
    }
    Ok(out)
}

fn dispatch_proxy_control_req(
    req: ProxyControlReq,
    sessions: &Arc<Mutex<Vec<Arc<Mutex<ProxySessionState>>>>>,
    target_addr_live: &Arc<Mutex<SocketAddr>>,
    handoff_cfg: &(Option<String>, Option<String>),
    cutover_gate: &ProxyCutoverGate,
    stop_flag: &Arc<AtomicBool>,
) -> ProxyControlResp {
    match req {
        ProxyControlReq::Status => {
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
        ProxyControlReq::FreezeAndPrepareHandoff => {
            match prepare_handoff_sessions(sessions, handoff_cfg, cutover_gate, false) {
                Ok(list) => ProxyControlResp::HandoffReady { sessions: list },
                Err(e) => ProxyControlResp::Error(e.to_string()),
            }
        }
        ProxyControlReq::PrepareMigrationCutover => {
            match prepare_handoff_sessions(sessions, handoff_cfg, cutover_gate, true) {
                Ok(list) => ProxyControlResp::HandoffReady { sessions: list },
                Err(e) => ProxyControlResp::Error(e.to_string()),
            }
        }
        ProxyControlReq::DrainPrevBackendTx => {
            if let Ok(list) = sessions.lock() {
                for s in list.iter() {
                    if let Ok(mut g) = s.lock() {
                        if g.alive && g.two_phase_cutover {
                            g.prev_quiesced_polls = 0;
                        }
                    }
                }
            }
            let deadline = Instant::now() + Duration::from_secs(2);
            while Instant::now() < deadline {
                let mut all_drained = true;
                if let Ok(list) = sessions.lock() {
                    for s in list.iter() {
                        if let Ok(g) = s.lock() {
                            if g.alive
                                && g.two_phase_cutover
                                && (g.client_tx_flushed_epoch != g.prev_rx_epoch
                                    || g.prev_quiesced_polls < 4)
                            {
                                all_drained = false;
                                break;
                            }
                        }
                    }
                }
                if all_drained {
                    break;
                }
                std::thread::sleep(Duration::from_millis(2));
            }
            ProxyControlResp::Ack
        }
        ProxyControlReq::VerifyMigrationCutoverReady { new_target } => {
            if let Some(ref spec) = new_target {
                if !spec.trim().is_empty() {
                    if let Err(e) = parse_socket_spec(spec) {
                        return ProxyControlResp::Error(e.to_string());
                    }
                }
            }
            if let Ok(mut list) = sessions.lock() {
                list.retain(|s| s.lock().map(|g| g.alive).unwrap_or(false));
                for s in list.iter() {
                    if let Ok(g) = s.lock() {
                        if g.alive && g.two_phase_cutover && g.pending_backend.is_none() {
                            return ProxyControlResp::Error(
                                "migration commit rejected: active session missing authenticated candidate backend"
                                    .into(),
                            );
                        }
                    }
                }
            }
            ProxyControlResp::Ack
        }
        ProxyControlReq::CommitMigrationCutover { new_target } => {
            let parsed_target = match new_target {
                Some(ref spec) if !spec.trim().is_empty() => match parse_socket_spec(spec) {
                    Ok(sa) => Some(sa),
                    Err(e) => return ProxyControlResp::Error(e.to_string()),
                },
                _ => None,
            };
            if let Ok(mut list) = sessions.lock() {
                list.retain(|s| s.lock().map(|g| g.alive).unwrap_or(false));
                for s in list.iter() {
                    if let Ok(g) = s.lock() {
                        if g.alive && g.two_phase_cutover && g.pending_backend.is_none() {
                            return ProxyControlResp::Error(
                                "migration commit rejected: active session missing authenticated candidate backend"
                                    .into(),
                            );
                        }
                    }
                }
                for s in list.iter() {
                    if let Ok(mut g) = s.lock() {
                        if g.two_phase_cutover {
                            if let Some(nb) = g.pending_backend.take() {
                                g.backend = Some(nb);
                            }
                            if let Some(nsa) = g.pending_local_sockaddr.take() {
                                g.backend_local_sockaddr = nsa;
                            }
                            g.prev_backend = None;
                            g.two_phase_cutover = false;
                            g.frozen = false;
                        }
                    }
                }
            }
            if let Some(sa) = parsed_target {
                if let Ok(mut tgt) = target_addr_live.lock() {
                    *tgt = sa;
                }
            }
            set_cutover_gate(cutover_gate, false);
            ProxyControlResp::Ack
        }
        ProxyControlReq::AbortHandoff => {
            if let Ok(list) = sessions.lock() {
                for s in list.iter() {
                    if let Ok(mut g) = s.lock() {
                        g.handoff_gen = g.handoff_gen.wrapping_add(1);
                        g.pending_backend = None;
                        g.pending_local_sockaddr = None;
                        g.two_phase_cutover = false;
                        if g.backend.is_none() {
                            g.backend = g.prev_backend.take();
                        } else {
                            g.prev_backend = None;
                        }
                        g.frozen = false;
                    }
                }
            }
            set_cutover_gate(cutover_gate, false);
            ProxyControlResp::Ack
        }
        ProxyControlReq::Shutdown => {
            stop_flag.store(true, Ordering::Release);
            set_cutover_gate(cutover_gate, false);
            ProxyControlResp::Ack
        }
    }
}

fn run_proxy_control_tcp(
    listener: TcpListener,
    expected_token: Option<String>,
    sessions: Arc<Mutex<Vec<Arc<Mutex<ProxySessionState>>>>>,
    target_addr_live: Arc<Mutex<SocketAddr>>,
    handoff_cfg: Arc<(Option<String>, Option<String>)>,
    cutover_gate: ProxyCutoverGate,
    stop_flag: Arc<AtomicBool>,
) {
    let active_workers = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    while !stop_flag.load(Ordering::Acquire) {
        match listener.accept() {
            Ok((mut stream, _)) => {
                if stop_flag.load(Ordering::Acquire) {
                    break;
                }
                if active_workers.load(Ordering::Acquire) >= 16 {
                    continue;
                }
                active_workers.fetch_add(1, Ordering::AcqRel);
                let workers_ref = Arc::clone(&active_workers);
                let exp_tok = expected_token.clone();
                let sess_ref = Arc::clone(&sessions);
                let tgt_ref = Arc::clone(&target_addr_live);
                let hcfg_ref = Arc::clone(&handoff_cfg);
                let gate_ref = Arc::clone(&cutover_gate);
                let stop_ref = Arc::clone(&stop_flag);
                std::thread::spawn(move || {
                    let _ = stream.set_nodelay(true);
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
                    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
                    let mut hdr = [0u8; 4];
                    if stream.read_exact(&mut hdr).is_ok() {
                        let flen = u32::from_le_bytes(hdr) as usize;
                        if flen > 0 && flen <= 4 * 1024 * 1024 {
                            let mut body = vec![0u8; flen];
                            if stream.read_exact(&mut body).is_ok() {
                                let resp = match decode_frame::<(Option<String>, ProxyControlReq)>(
                                    &body,
                                ) {
                                    Ok((got_tok, req)) => {
                                        let authed = match exp_tok.as_deref() {
                                            Some(exp) if !exp.is_empty() => got_tok
                                                .as_deref()
                                                .map(|g| constant_time_str_eq(exp, g))
                                                .unwrap_or(false),
                                            _ => true,
                                        };
                                        if !authed {
                                            ProxyControlResp::Error(
                                                "proxy TCP control token rejected".into(),
                                            )
                                        } else {
                                            dispatch_proxy_control_req(
                                                req,
                                                &sess_ref,
                                                &tgt_ref,
                                                &hcfg_ref,
                                                &gate_ref,
                                                &stop_ref,
                                            )
                                        }
                                    }
                                    Err(e) => ProxyControlResp::Error(e.to_string()),
                                };
                                if let Ok(frame) = encode_frame(&resp) {
                                    let _ = stream.write_all(&frame);
                                }
                            }
                        }
                    }
                    workers_ref.fetch_sub(1, Ordering::AcqRel);
                });
            }
            Err(ref e) if e.kind() == ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(3));
            }
            Err(_) => {
                std::thread::sleep(Duration::from_millis(5));
            }
        }
    }
}

unsafe fn run_proxy_control_pipe(
    pipe_name: &str,
    sessions: Arc<Mutex<Vec<Arc<Mutex<ProxySessionState>>>>>,
    target_addr_live: Arc<Mutex<SocketAddr>>,
    handoff_cfg: Arc<(Option<String>, Option<String>)>,
    cutover_gate: ProxyCutoverGate,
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
            handle_proxy_ctl_client(
                pipe,
                &sessions,
                &target_addr_live,
                &handoff_cfg,
                &cutover_gate,
                &stop_flag,
            );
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
    target_addr_live: &Arc<Mutex<SocketAddr>>,
    handoff_cfg: &(Option<String>, Option<String>),
    cutover_gate: &ProxyCutoverGate,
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
        Ok(req) => dispatch_proxy_control_req(
            req,
            sessions,
            target_addr_live,
            handoff_cfg,
            cutover_gate,
            stop_flag,
        ),
        Err(e) => ProxyControlResp::Error(e.to_string()),
    };

    if let Ok(frame) = encode_frame(&resp) {
        let mut written = 0u32;
        let _ = WriteFile(pipe, Some(&frame), Some(&mut written), None);
    }
}

pub fn send_proxy_control_rpc_auto(
    endpoint: &str,
    ctl_token: Option<&str>,
    req: &ProxyControlReq,
) -> Result<ProxyControlResp> {
    let trimmed = endpoint.trim();
    if !trimmed.starts_with(r"\\.\pipe\")
        && (trimmed.contains(':') || trimmed.parse::<u16>().is_ok())
    {
        let addr = parse_socket_spec(trimmed)?;
        let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(5))
            .with_context(|| format!("connecting to proxy TCP control plane {addr}"))?;
        let _ = stream.set_nodelay(true);
        let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
        let wire_req: (Option<String>, ProxyControlReq) =
            (ctl_token.map(|s| s.to_string()), req.clone());
        let frame = encode_frame(&wire_req)?;
        stream.write_all(&frame)?;
        let mut hdr = [0u8; 4];
        stream.read_exact(&mut hdr)?;
        let rlen = u32::from_le_bytes(hdr) as usize;
        if rlen == 0 || rlen > 4 * 1024 * 1024 {
            bail!("invalid proxy TCP control response length {rlen}");
        }
        let mut payload = vec![0u8; rlen];
        stream.read_exact(&mut payload)?;
        return decode_frame(&payload);
    }
    send_proxy_control_rpc(trimmed, req)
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

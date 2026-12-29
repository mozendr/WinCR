use anyhow::{bail, Result};
use exp_socket_handoff::{
    accept_in_application_handle_band, advance_rolling_hash, closesocket, create_fresh_iocp,
    duplicate_socket_to_exact_slot, ensure_winsock_initialized, iocp_overlapped_recv_exact,
    iocp_overlapped_send_all, read_framed_json, rebind_socket_iocp_replace, write_framed_json,
    EscrowControlCmd, EscrowControlReply, ExactSlotDuplicatePayload, SessionCheckpointState,
    TargetSlotReserver, WireRequest, WireResponse, WorkerControlCmd, WorkerControlReply,
};
use serde_json::json;
use std::fs;
use std::net::{TcpListener, TcpStream};
use std::os::windows::io::IntoRawSocket;
use std::path::PathBuf;
use std::time::Duration;
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::System::IO::CreateIoCompletionPort;

fn recv_iocp_json<T: for<'de> serde::Deserialize<'de>>(
    iocp: HANDLE,
    sock: usize,
    key: usize,
) -> Result<T> {
    let mut len_b = [0u8; 4];
    iocp_overlapped_recv_exact(iocp, sock, &mut len_b, key)?;
    let len = u32::from_le_bytes(len_b) as usize;
    if len > 4 * 1024 * 1024 {
        bail!("IOCP frame too large: {len}");
    }
    let mut body = vec![0u8; len];
    iocp_overlapped_recv_exact(iocp, sock, &mut body, key)?;
    Ok(serde_json::from_slice(&body)?)
}

fn send_iocp_json<T: serde::Serialize>(
    iocp: HANDLE,
    sock: usize,
    key: usize,
    msg: &T,
) -> Result<()> {
    let body = serde_json::to_vec(msg)?;
    let mut frame = Vec::with_capacity(4 + body.len());
    frame.extend_from_slice(&(body.len() as u32).to_le_bytes());
    frame.extend_from_slice(&body);
    iocp_overlapped_send_all(iocp, sock, &frame, key)
}

fn duplicate_socket_any_slot(sock: usize, target_pid: u32) -> Result<Vec<u8>> {
    Ok(duplicate_socket_to_exact_slot(sock, target_pid, 0)?.proto_info_bytes)
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        bail!("missing exp-tcp-worker mode");
    }
    let mut early_slot_reserver = if args[1] == "accept-handoff" {
        let target_slot: u64 = args[3].parse()?;
        Some(TargetSlotReserver::reserve_at_process_entry(target_slot)?)
    } else {
        None
    };
    ensure_winsock_initialized()?;

    match args[1].as_str() {
        "serve-primary" => {
            let ready_path = PathBuf::from(&args[2]);
            let pre_handoff_frames: u32 = args[3].parse()?;

            let app_listener = TcpListener::bind("127.0.0.1:0")?;
            let app_port = app_listener.local_addr()?.port();
            let ctl_listener = TcpListener::bind("127.0.0.1:0")?;
            let ctl_port = ctl_listener.local_addr()?.port();

            fs::write(
                &ready_path,
                serde_json::to_vec(&json!({
                    "pid": std::process::id(),
                    "app_port": app_port,
                    "ctl_port": ctl_port,
                }))?,
            )?;

            let (accepted, _) = accept_in_application_handle_band(&app_listener)?;
            accepted.set_nodelay(true)?;
            let raw_sock = accepted.into_raw_socket() as usize;

            let iocp = create_fresh_iocp()?;
            let key: usize = 0x5150_A11CE;
            unsafe {
                CreateIoCompletionPort(HANDLE(raw_sock as *mut _), iocp, key, 0)?;
            }

            let mut rolling = [0u8; 32];
            let mut last_seq = 0u32;
            for _ in 0..pre_handoff_frames {
                let req: WireRequest = recv_iocp_json(iocp, raw_sock, key)?;
                rolling = advance_rolling_hash(&rolling, req.seq, &req.payload);
                last_seq = req.seq;
                let resp = WireResponse {
                    seq: req.seq,
                    responder_pid: std::process::id(),
                    socket_handle_value: raw_sock as u64,
                    rolling_hash: rolling,
                };
                send_iocp_json(iocp, raw_sock, key, &resp)?;
            }

            loop {
                let (mut ctl, _) = ctl_listener.accept()?;
                let cmd: WorkerControlCmd = read_framed_json(&mut ctl)?;
                match cmd {
                    WorkerControlCmd::Status => {
                        write_framed_json(
                            &mut ctl,
                            &WorkerControlReply::Status {
                                pid: std::process::id(),
                                listen_port: app_port,
                                active_socket_slot: raw_sock as u64,
                                last_seq,
                            },
                        )?;
                    }
                    WorkerControlCmd::QuiesceAndDuplicateTo {
                        target_pid,
                        expected_slot,
                        state_out_path,
                    } => {
                        let st = SessionCheckpointState {
                            last_seq,
                            rolling_hash: rolling,
                            original_socket_slot: raw_sock as u64,
                            iocp_completion_key: key as u64,
                        };
                        fs::write(&state_out_path, serde_json::to_vec(&st)?)?;
                        let payload =
                            duplicate_socket_to_exact_slot(raw_sock, target_pid, expected_slot)?;
                        write_framed_json(&mut ctl, &WorkerControlReply::Duplicated(payload))?;
                        loop {
                            std::thread::sleep(Duration::from_secs(1));
                        }
                    }
                }
            }
        }
        "serve-with-escrow" => {
            let ready_path = PathBuf::from(&args[2]);
            let escrow_pid: u32 = args[3].parse()?;
            let escrow_port: u16 = args[4].parse()?;
            let ckpt_state_out = PathBuf::from(&args[5]);
            let frames_before_ckpt: u32 = args[6].parse()?;

            let app_listener = TcpListener::bind("127.0.0.1:0")?;
            let app_port = app_listener.local_addr()?.port();
            fs::write(
                &ready_path,
                serde_json::to_vec(&json!({
                    "pid": std::process::id(),
                    "app_port": app_port,
                }))?,
            )?;

            let (accepted, _) = accept_in_application_handle_band(&app_listener)?;
            accepted.set_nodelay(true)?;
            let raw_sock = accepted.into_raw_socket() as usize;

            let escrow_proto = duplicate_socket_any_slot(raw_sock, escrow_pid)?;
            let mut esc_stream = TcpStream::connect(("127.0.0.1", escrow_port))?;
            write_framed_json(
                &mut esc_stream,
                &EscrowControlCmd::AdoptFromSource {
                    proto_info_bytes: escrow_proto,
                },
            )?;
            let rep: EscrowControlReply = read_framed_json(&mut esc_stream)?;
            if !matches!(rep, EscrowControlReply::Adopted { .. }) {
                bail!("escrow failed adopting socket: {rep:?}");
            }
            drop(esc_stream);

            let iocp = create_fresh_iocp()?;
            let key: usize = 0xE5C2_0077;
            unsafe {
                CreateIoCompletionPort(HANDLE(raw_sock as *mut _), iocp, key, 0)?;
            }

            let mut rolling = [0u8; 32];
            let mut last_seq = 0u32;
            for _ in 0..frames_before_ckpt {
                let req: WireRequest = recv_iocp_json(iocp, raw_sock, key)?;
                rolling = advance_rolling_hash(&rolling, req.seq, &req.payload);
                last_seq = req.seq;
                let resp = WireResponse {
                    seq: req.seq,
                    responder_pid: std::process::id(),
                    socket_handle_value: raw_sock as u64,
                    rolling_hash: rolling,
                };
                send_iocp_json(iocp, raw_sock, key, &resp)?;
            }

            let st = SessionCheckpointState {
                last_seq,
                rolling_hash: rolling,
                original_socket_slot: raw_sock as u64,
                iocp_completion_key: key as u64,
            };
            fs::write(&ckpt_state_out, serde_json::to_vec(&st)?)?;

            loop {
                std::thread::sleep(Duration::from_secs(1));
            }
        }
        "accept-handoff" => {
            let coord_port: u16 = args[2].parse()?;
            let target_slot: u64 = args[3].parse()?;
            let state_path = PathBuf::from(&args[4]);
            let done_path = PathBuf::from(&args[5]);
            let frames_to_serve: u32 = args[6].parse()?;

            let mut slot_reserver = early_slot_reserver
                .take()
                .expect("early slot reserver initialized");
            let iocp = create_fresh_iocp()?;
            let mut coord = TcpStream::connect(("127.0.0.1", coord_port))?;
            coord.set_nodelay(true)?;
            write_framed_json(&mut coord, &"WARM_TLS".to_string())?;
            let arm_cmd: String = read_framed_json(&mut coord)?;
            if arm_cmd != "ARM_NOW" {
                bail!("unexpected coordinator arm token: {arm_cmd}");
            }
            write_framed_json(&mut coord, &"SLOT_PINNED_READY".to_string())?;

            let dup_payload: ExactSlotDuplicatePayload = read_framed_json(&mut coord)?;
            let adopted = slot_reserver.adopt_protocol_info_at_exact_slot(&dup_payload.proto_info_bytes)?;
            drop(slot_reserver);
            if adopted as u64 != target_slot {
                bail!(
                    "exact socket slot mismatch on handoff: got 0x{adopted:x}, expected 0x{target_slot:x}"
                );
            }

            let saved: SessionCheckpointState = serde_json::from_slice(&fs::read(&state_path)?)?;
            let key = saved.iocp_completion_key as usize;
            rebind_socket_iocp_replace(adopted, iocp, key)?;

            write_framed_json(&mut coord, &(adopted as u64))?;
            drop(coord);

            let mut rolling = saved.rolling_hash;
            let mut last_seq = saved.last_seq;
            for _ in 0..frames_to_serve {
                let req: WireRequest = recv_iocp_json(iocp, adopted, key)?;
                rolling = advance_rolling_hash(&rolling, req.seq, &req.payload);
                last_seq = req.seq;
                let resp = WireResponse {
                    seq: req.seq,
                    responder_pid: std::process::id(),
                    socket_handle_value: adopted as u64,
                    rolling_hash: rolling,
                };
                send_iocp_json(iocp, adopted, key, &resp)?;
            }

            fs::write(
                &done_path,
                serde_json::to_vec(&json!({
                    "pid": std::process::id(),
                    "adopted_slot": adopted,
                    "last_seq": last_seq,
                }))?,
            )?;
            unsafe {
                let _ = closesocket(adopted);
                let _ = CloseHandle(iocp);
            }
            Ok(())
        }
        other => bail!("unknown exp-tcp-worker mode: {other}"),
    }
}

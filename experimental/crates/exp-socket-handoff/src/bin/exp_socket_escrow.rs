use anyhow::{bail, Result};
use exp_socket_handoff::{
    closesocket, duplicate_socket_to_exact_slot, ensure_winsock_initialized, read_framed_json,
    write_framed_json, EscrowControlCmd, EscrowControlReply, WsaProtocolInfoWRaw,
    FROM_PROTOCOL_INFO_RAW, WSASocketW, WSA_FLAG_OVERLAPPED_RAW,
};
use serde_json::json;
use std::fs;
use std::net::TcpListener;
use std::path::PathBuf;

fn main() -> Result<()> {
    ensure_winsock_initialized()?;
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        bail!("missing escrow ready file path");
    }
    let ready_path = PathBuf::from(&args[1]);
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();

    fs::write(
        &ready_path,
        serde_json::to_vec(&json!({
            "escrow_pid": std::process::id(),
            "escrow_port": port,
        }))?,
    )?;

    let mut held_socket: Option<usize> = None;

    'accept_loop: loop {
        let (mut stream, _) = listener.accept()?;
        stream.set_nodelay(true)?;
        while let Ok(cmd) = read_framed_json::<EscrowControlCmd>(&mut stream) {
            match cmd {
                EscrowControlCmd::AdoptFromSource { proto_info_bytes } => {
                    if proto_info_bytes.len() != std::mem::size_of::<WsaProtocolInfoWRaw>() {
                        write_framed_json(
                            &mut stream,
                            &EscrowControlReply::Error("bad WSAPROTOCOL_INFOW size".into()),
                        )?;
                        continue;
                    }
                    let pinfo: WsaProtocolInfoWRaw = unsafe {
                        std::ptr::read_unaligned(
                            proto_info_bytes.as_ptr() as *const WsaProtocolInfoWRaw
                        )
                    };
                    let sock = unsafe {
                        WSASocketW(
                            FROM_PROTOCOL_INFO_RAW,
                            FROM_PROTOCOL_INFO_RAW,
                            FROM_PROTOCOL_INFO_RAW,
                            &pinfo,
                            0,
                            WSA_FLAG_OVERLAPPED_RAW,
                        )
                    };
                    if sock == usize::MAX {
                        write_framed_json(
                            &mut stream,
                            &EscrowControlReply::Error("WSASocketW adopt failed".into()),
                        )?;
                        continue;
                    }
                    if let Some(prev) = held_socket.replace(sock) {
                        unsafe {
                            let _ = closesocket(prev);
                        }
                    }
                    write_framed_json(
                        &mut stream,
                        &EscrowControlReply::Adopted {
                            escrow_pid: std::process::id(),
                            escrow_slot: sock as u64,
                        },
                    )?;
                }
                EscrowControlCmd::DuplicateToReplacement {
                    target_pid,
                    expected_slot,
                } => {
                    let Some(sock) = held_socket else {
                        write_framed_json(
                            &mut stream,
                            &EscrowControlReply::Error("no socket held in escrow".into()),
                        )?;
                        continue;
                    };
                    match duplicate_socket_to_exact_slot(sock, target_pid, expected_slot) {
                        Ok(payload) => {
                            write_framed_json(
                                &mut stream,
                                &EscrowControlReply::Duplicated(payload),
                            )?;
                        }
                        Err(e) => {
                            write_framed_json(
                                &mut stream,
                                &EscrowControlReply::Error(e.to_string()),
                            )?;
                        }
                    }
                }
                EscrowControlCmd::Shutdown => {
                    if let Some(s) = held_socket.take() {
                        unsafe {
                            let _ = closesocket(s);
                        }
                    }
                    write_framed_json(&mut stream, &EscrowControlReply::Bye)?;
                    break 'accept_loop;
                }
            }
        }
    }
    Ok(())
}

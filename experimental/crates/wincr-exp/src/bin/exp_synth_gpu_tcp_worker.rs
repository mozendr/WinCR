use anyhow::{bail, Result};
use exp_common::{hex_encode, ChunkStore};
use exp_cuda_cr::{
    deterministic_initial_state, deterministic_weights, CudaCheckpointManifest, GpuAllocKind,
    GpuDescriptorTable, GpuMetaHeader, LiveCudaSession, GPU_VA_STATE_BASE, GPU_VA_WEIGHTS_BASE,
    PTX_STATEFUL_INFERENCE_MODULE, STATE_DESC_OFFSET, STATE_META_OFFSET, STATE_VEC_OFFSET,
};
use exp_socket_handoff::{
    accept_in_application_handle_band, closesocket, create_fresh_iocp,
    duplicate_socket_to_exact_slot, ensure_winsock_initialized, iocp_overlapped_recv_exact,
    iocp_overlapped_send_all, read_framed_json, rebind_socket_iocp_replace, write_framed_json,
    EscrowControlCmd, EscrowControlReply, ExactSlotDuplicatePayload, TargetSlotReserver,
};
use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::json;
use std::fs;
use std::net::{TcpListener, TcpStream};
use std::os::windows::io::IntoRawSocket;
use std::path::PathBuf;
use std::time::Duration;
use wincr_exp::{
    score_state_digest_hex, SpeculativeBranchScore, SynthOriginCheckpoint, SynthTcpFrameReply,
    SynthTcpFrameReq,
};
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::System::IO::CreateIoCompletionPort;

fn duplicate_socket_bytes(sock: usize, target_pid: u32) -> Result<Vec<u8>> {
    Ok(duplicate_socket_to_exact_slot(sock, target_pid, 0)?.proto_info_bytes)
}

fn recv_iocp_json<T: DeserializeOwned>(iocp: HANDLE, sock: usize, key: usize) -> Result<T> {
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

fn send_iocp_json<T: Serialize>(iocp: HANDLE, sock: usize, key: usize, val: &T) -> Result<()> {
    let body = serde_json::to_vec(val)?;
    let mut frame = Vec::with_capacity(4 + body.len());
    frame.extend_from_slice(&(body.len() as u32).to_le_bytes());
    frame.extend_from_slice(&body);
    iocp_overlapped_send_all(iocp, sock, &frame, key)
}

fn read_gpu_digest_and_epoch(sess: &LiveCudaSession, n_elems: u32) -> Result<(String, u32)> {
    let meta_bytes = sess.download_bytes(
        GPU_VA_STATE_BASE + STATE_META_OFFSET,
        std::mem::size_of::<GpuMetaHeader>(),
    )?;
    let meta: GpuMetaHeader =
        unsafe { std::ptr::read_unaligned(meta_bytes.as_ptr() as *const GpuMetaHeader) };
    let vec_bytes = sess.download_bytes(
        GPU_VA_STATE_BASE + STATE_VEC_OFFSET,
        (n_elems as usize) * 4,
    )?;
    let hex = hex_encode(blake3::hash(&vec_bytes).as_bytes());
    Ok((hex, meta.epoch_counter))
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        bail!("usage: exp-synth-gpu-tcp-worker <mode> ...");
    }
    let mut early_slot_reserver = if args[1] == "speculative-branch" {
        let tcp_ckpt_path = PathBuf::from(&args[5]);
        let tcp_ckpt: SynthOriginCheckpoint =
            serde_json::from_slice(&fs::read(&tcp_ckpt_path)?)?;
        Some(TargetSlotReserver::reserve_at_process_entry(
            tcp_ckpt.original_socket_slot,
        )?)
    } else {
        None
    };
    ensure_winsock_initialized()?;

    match args[1].as_str() {
        "origin-serve" => {
            let store_dir = PathBuf::from(&args[2]);
            let listen_out = PathBuf::from(&args[3]);
            let escrow_pid: u32 = args[4].parse()?;
            let escrow_port: u16 = args[5].parse()?;
            let gpu_manifest_out = PathBuf::from(&args[6]);
            let tcp_ckpt_out = PathBuf::from(&args[7]);
            let parked_done_out = PathBuf::from(&args[8]);
            let n_elems: u32 = args[9].parse()?;
            let frames_before_ckpt: u32 = args[10].parse()?;

            let mut sess = LiveCudaSession::create()?
                .ok_or_else(|| anyhow::anyhow!("no VMM CUDA GPU available"))?;

            let weight_vec = deterministic_weights(n_elems as usize);
            let weight_bytes: Vec<u8> = weight_vec.iter().flat_map(|v| v.to_le_bytes()).collect();
            let state_vec = deterministic_initial_state(n_elems as usize);
            let state_vec_bytes: Vec<u8> =
                state_vec.iter().flat_map(|v| v.to_le_bytes()).collect();

            let w_dptr = sess.alloc_exact_vmm(
                1,
                GPU_VA_WEIGHTS_BASE,
                weight_bytes.len(),
                GpuAllocKind::ImmutableSharedWeights,
                false,
            )?;
            sess.upload_bytes(w_dptr, &weight_bytes)?;
            sess.seal_weights_readonly(w_dptr)?;

            let s_dptr = sess.alloc_exact_vmm(
                2,
                GPU_VA_STATE_BASE,
                (STATE_VEC_OFFSET as usize) + state_vec_bytes.len(),
                GpuAllocKind::MutableState,
                false,
            )?;
            let desc = GpuDescriptorTable {
                weights_dptr: w_dptr,
                state_dptr: s_dptr + STATE_VEC_OFFSET,
                meta_dptr: s_dptr + STATE_META_OFFSET,
                magic: 0x5749_4E43_5247_5055,
            };
            let meta = GpuMetaHeader {
                epoch_counter: 0,
                last_bias: 0,
                sentinel: 0xCAFE_BEEF_1337_0001,
            };
            unsafe {
                sess.upload_bytes(
                    s_dptr + STATE_DESC_OFFSET,
                    std::slice::from_raw_parts(
                        &desc as *const GpuDescriptorTable as *const u8,
                        std::mem::size_of::<GpuDescriptorTable>(),
                    ),
                )?;
                sess.upload_bytes(
                    s_dptr + STATE_META_OFFSET,
                    std::slice::from_raw_parts(
                        &meta as *const GpuMetaHeader as *const u8,
                        std::mem::size_of::<GpuMetaHeader>(),
                    ),
                )?;
            }
            sess.upload_bytes(s_dptr + STATE_VEC_OFFSET, &state_vec_bytes)?;
            sess.load_ptx_module(1, PTX_STATEFUL_INFERENCE_MODULE)?;
            sess.create_stream(1, 0, -1)?;

            let listener = TcpListener::bind("127.0.0.1:0")?;
            let app_port = listener.local_addr()?.port();
            fs::write(
                &listen_out,
                serde_json::to_vec(&json!({
                    "pid": std::process::id(),
                    "app_port": app_port,
                }))?,
            )?;

            let (accepted, _) = accept_in_application_handle_band(&listener)?;
            accepted.set_nodelay(true)?;
            let raw_sock = accepted.into_raw_socket() as usize;

            let escrow_proto = duplicate_socket_bytes(raw_sock, escrow_pid)?;
            let mut esc_stream = TcpStream::connect(("127.0.0.1", escrow_port))?;
            write_framed_json(
                &mut esc_stream,
                &EscrowControlCmd::AdoptFromSource {
                    proto_info_bytes: escrow_proto,
                },
            )?;
            let rep: EscrowControlReply = read_framed_json(&mut esc_stream)?;
            if !matches!(rep, EscrowControlReply::Adopted { .. }) {
                bail!("escrow failed adopting origin socket: {rep:?}");
            }
            drop(esc_stream);

            let iocp = create_fresh_iocp()?;
            let key: usize = 0x594E_7401;
            unsafe {
                CreateIoCompletionPort(HANDLE(raw_sock as *mut _), iocp, key, 0)?;
            }

            let mut last_seq = 0u32;
            for _ in 0..frames_before_ckpt {
                let req: SynthTcpFrameReq = recv_iocp_json(iocp, raw_sock, key)?;
                sess.launch_pointer_table_step(
                    1,
                    s_dptr + STATE_DESC_OFFSET,
                    req.bias_delta,
                    n_elems,
                )?;
                let (digest_hex, gpu_ep) = read_gpu_digest_and_epoch(&sess, n_elems)?;
                last_seq = req.seq;
                let reply = SynthTcpFrameReply {
                    seq: req.seq,
                    responder_pid: std::process::id(),
                    socket_handle_value: raw_sock as u64,
                    gpu_epoch_counter: gpu_ep,
                    gpu_state_blake3_hex: digest_hex,
                };
                send_iocp_json(iocp, raw_sock, key, &reply)?;
            }

            let store = ChunkStore::open(&store_dir)?;
            let _ = sess.checkpoint_to_store(&store, &gpu_manifest_out, None, n_elems)?;
            let tcp_ckpt = SynthOriginCheckpoint {
                origin_pid: std::process::id(),
                original_socket_slot: raw_sock as u64,
                iocp_completion_key: key as u64,
                last_seq,
                n_elems,
            };
            fs::write(&tcp_ckpt_out, serde_json::to_vec_pretty(&tcp_ckpt)?)?;
            fs::write(&parked_done_out, b"1")?;

            loop {
                std::thread::sleep(Duration::from_secs(1));
            }
        }
        "speculative-branch" => {
            let branch_id: usize = args[2].parse()?;
            let store_dir = PathBuf::from(&args[3]);
            let gpu_manifest_path = PathBuf::from(&args[4]);
            let tcp_ckpt_path = PathBuf::from(&args[5]);
            let kmt_handle: u32 = args[6].parse()?;
            let spec_bias: u32 = args[7].parse()?;
            let coord_port: u16 = args[8].parse()?;

            let store = ChunkStore::open(&store_dir)?;
            let gpu_manifest: CudaCheckpointManifest =
                serde_json::from_slice(&fs::read(&gpu_manifest_path)?)?;
            let tcp_ckpt: SynthOriginCheckpoint =
                serde_json::from_slice(&fs::read(&tcp_ckpt_path)?)?;

            let mut sess = LiveCudaSession::create()?
                .ok_or_else(|| anyhow::anyhow!("no VMM CUDA GPU available"))?;
            sess.restore_from_store(&store, &gpu_manifest, Some(kmt_handle))?;

            for _ in 0..2 {
                sess.launch_pointer_table_step(
                    1,
                    GPU_VA_STATE_BASE + STATE_DESC_OFFSET,
                    spec_bias,
                    tcp_ckpt.n_elems,
                )?;
            }
            let (rollout_hex, _) = read_gpu_digest_and_epoch(&sess, tcp_ckpt.n_elems)?;
            let score = score_state_digest_hex(&rollout_hex);

            let w_dptr = sess
                .mappings
                .iter()
                .find(|m| m.kind == GpuAllocKind::ImmutableSharedWeights)
                .map(|m| m.dptr)
                .unwrap_or(0);
            let s_dptr = sess
                .mappings
                .iter()
                .find(|m| m.kind == GpuAllocKind::MutableState)
                .map(|m| m.dptr)
                .unwrap_or(0);

            let mut coord = TcpStream::connect(("127.0.0.1", coord_port))?;
            coord.set_nodelay(true)?;
            write_framed_json(
                &mut coord,
                &SpeculativeBranchScore {
                    branch_id,
                    pid: std::process::id(),
                    speculative_bias: spec_bias,
                    score,
                    weights_dptr: w_dptr,
                    state_dptr: s_dptr,
                    post_rollout_blake3_hex: rollout_hex,
                },
            )?;

            let verdict: String = read_framed_json(&mut coord)?;
            if verdict != "PROMOTE_WINNER" {
                return Ok(());
            }

            let mut slot_reserver = early_slot_reserver
                .take()
                .expect("early slot reserver initialized");
            let iocp = create_fresh_iocp()?;
            let target_slot = tcp_ckpt.original_socket_slot;
            write_framed_json(&mut coord, &"WINNER_SLOT_PINNED_READY".to_string())?;

            let dup_payload: ExactSlotDuplicatePayload = read_framed_json(&mut coord)?;
            let adopted =
                slot_reserver.adopt_protocol_info_at_exact_slot(&dup_payload.proto_info_bytes)?;
            drop(slot_reserver);
            if (adopted as u64) != target_slot {
                bail!(
                    "winner socket adoption missed exact slot: got 0x{adopted:x}, expected 0x{target_slot:x}"
                );
            }

            let key = tcp_ckpt.iocp_completion_key as usize;
            rebind_socket_iocp_replace(adopted, iocp, key)?;
            write_framed_json(&mut coord, &(adopted as u64))?;
            drop(coord);

            for _ in 0..5 {
                let req: SynthTcpFrameReq = recv_iocp_json(iocp, adopted, key)?;
                sess.launch_pointer_table_step(
                    1,
                    GPU_VA_STATE_BASE + STATE_DESC_OFFSET,
                    req.bias_delta,
                    tcp_ckpt.n_elems,
                )?;
                let (digest_hex, gpu_ep) = read_gpu_digest_and_epoch(&sess, tcp_ckpt.n_elems)?;
                let reply = SynthTcpFrameReply {
                    seq: req.seq,
                    responder_pid: std::process::id(),
                    socket_handle_value: adopted as u64,
                    gpu_epoch_counter: gpu_ep,
                    gpu_state_blake3_hex: digest_hex,
                };
                send_iocp_json(iocp, adopted, key, &reply)?;
            }

            unsafe {
                let _ = closesocket(adopted);
                let _ = CloseHandle(iocp);
            }
            Ok(())
        }
        other => bail!("unknown exp-synth-gpu-tcp-worker mode: {other}"),
    }
}

use anyhow::{bail, Context, Result};
use exp_common::{
    hex_encode, terminate_and_confirm_dead, CapabilityReceipt, ChunkStore, FidelityStatus,
};
use exp_cuda_cr::{
    cpu_reference_step, deterministic_initial_state, deterministic_weights, locate_exp_binary,
    CudaCheckpointManifest, GpuAllocKind, LiveCudaSession, GPU_VA_STATE_BASE, GPU_VA_WEIGHTS_BASE,
};
use exp_socket_handoff::{
    accept_with_timeout, ensure_winsock_initialized, read_framed_json, write_framed_json,
    EscrowControlCmd, EscrowControlReply,
};
use serde::{Deserialize, Serialize};
use std::fs;
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};
use windows::Win32::Foundation::CloseHandle;
use windows::Win32::System::Threading::{OpenProcess, PROCESS_ALL_ACCESS};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SynthTcpFrameReq {
    pub seq: u32,
    pub bias_delta: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SynthTcpFrameReply {
    pub seq: u32,
    pub responder_pid: u32,
    pub socket_handle_value: u64,
    pub gpu_epoch_counter: u32,
    pub gpu_state_blake3_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SynthOriginCheckpoint {
    pub origin_pid: u32,
    pub original_socket_slot: u64,
    pub iocp_completion_key: u64,
    pub last_seq: u32,
    pub n_elems: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpeculativeBranchScore {
    pub branch_id: usize,
    pub pid: u32,
    pub speculative_bias: u32,
    pub score: u64,
    pub weights_dptr: u64,
    pub state_dptr: u64,
    pub post_rollout_blake3_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlagshipSynthesisReport {
    pub device_name: String,
    pub origin_pid: u32,
    pub escrow_pid: u32,
    pub speculative_branch_pids: Vec<u32>,
    pub promoted_winner_branch_id: usize,
    pub promoted_winner_pid: u32,
    pub shared_weights_kmt_handle: u32,
    pub shared_weights_bytes: u64,
    pub original_socket_slot: u64,
    pub promoted_socket_slot: u64,
    pub exact_numeric_socket_preserved: bool,
    pub client_four_tuple_unbroken: bool,
    pub frames_buffered_while_all_gpu_servers_dead: Vec<u32>,
    pub total_tcp_gpu_frames_verified: u32,
    pub final_gpu_state_blake3_hex: String,
    pub cpu_reference_matched: bool,
}

pub fn score_state_digest_hex(hex_digest: &str) -> u64 {
    u64::from_str_radix(&hex_digest[..16], 16).unwrap_or(0)
}

pub fn run_combined_cuda_speculative_tcp_synthesis(
    work_dir: &Path,
) -> Result<CapabilityReceipt<Option<FlagshipSynthesisReport>>> {
    let t0 = Instant::now();
    ensure_winsock_initialized()?;

    let Some(mut broker) = LiveCudaSession::create()? else {
        return Ok(CapabilityReceipt {
            capability: "flagship-cuda-kmt-fork-and-live-tcp-escrow-promotion".into(),
            status: FidelityStatus::Skipped,
            source_pid: 0,
            source_terminated: false,
            destination_pids: Vec::new(),
            elapsed_ms: t0.elapsed().as_millis() as u64,
            unsupported_reasons: vec!["no VMM-capable NVIDIA CUDA GPU detected".into()],
            fallbacks: Vec::new(),
            details: None,
        });
    };
    if !broker.identity.win32_kmt_shareable {
        return Ok(CapabilityReceipt {
            capability: "flagship-cuda-kmt-fork-and-live-tcp-escrow-promotion".into(),
            status: FidelityStatus::Unsupported,
            source_pid: 0,
            source_terminated: false,
            destination_pids: Vec::new(),
            elapsed_ms: t0.elapsed().as_millis() as u64,
            unsupported_reasons: vec!["GPU lacks CU_MEM_HANDLE_TYPE_WIN32_KMT".into()],
            fallbacks: Vec::new(),
            details: None,
        });
    }

    fs::create_dir_all(work_dir)?;
    let store_dir = work_dir.join("synth_store");
    let store = ChunkStore::open(&store_dir)?;
    let escrow_exe = locate_exp_binary("exp-socket-escrow")?;
    let synth_worker_exe = locate_exp_binary("exp-synth-gpu-tcp-worker")?;

    let escrow_ready_path = work_dir.join("escrow_ready.json");
    let mut escrow_child = Command::new(&escrow_exe)
        .args([escrow_ready_path.to_str().unwrap()])
        .spawn()
        .context("spawning exp-socket-escrow")?;
    let escrow_pid = escrow_child.id();

    let wt_e = Instant::now();
    while !escrow_ready_path.exists() {
        if wt_e.elapsed() > Duration::from_secs(10) {
            let _ = escrow_child.kill();
            bail!("timed out waiting for exp-socket-escrow");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let escrow_meta: serde_json::Value =
        serde_json::from_slice(&fs::read(&escrow_ready_path)?)?;
    let escrow_port = escrow_meta["escrow_port"].as_u64().unwrap() as u16;

    let n_elems: u32 = 2_097_152;
    let origin_listen_path = work_dir.join("origin_listen.json");
    let gpu_ckpt_manifest_path = work_dir.join("origin_gpu_ckpt.json");
    let tcp_ckpt_path = work_dir.join("origin_tcp_ckpt.json");
    let origin_parked_done = work_dir.join("origin_parked.done");

    let mut origin_child = Command::new(&synth_worker_exe)
        .args([
            "origin-serve",
            store_dir.to_str().unwrap(),
            origin_listen_path.to_str().unwrap(),
            &escrow_pid.to_string(),
            &escrow_port.to_string(),
            gpu_ckpt_manifest_path.to_str().unwrap(),
            tcp_ckpt_path.to_str().unwrap(),
            origin_parked_done.to_str().unwrap(),
            &n_elems.to_string(),
            "3",
        ])
        .spawn()
        .context("spawning origin GPU+TCP worker")?;
    let origin_pid = origin_child.id();

    let wt_o = Instant::now();
    while !origin_listen_path.exists() {
        if let Some(st) = origin_child.try_wait()? {
            let _ = escrow_child.kill();
            bail!("origin GPU+TCP worker exited early: {st}");
        }
        if wt_o.elapsed() > Duration::from_secs(20) {
            let _ = origin_child.kill();
            let _ = escrow_child.kill();
            bail!("timed out waiting for origin GPU+TCP server listen");
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    let origin_meta: serde_json::Value =
        serde_json::from_slice(&fs::read(&origin_listen_path)?)?;
    let app_port = origin_meta["app_port"].as_u64().unwrap() as u16;

    let mut client = TcpStream::connect(("127.0.0.1", app_port))?;
    client.set_nodelay(true)?;
    client.set_read_timeout(Some(Duration::from_secs(20)))?;
    let tuple_before = (client.local_addr()?, client.peer_addr()?);

    let weights = deterministic_weights(n_elems as usize);
    let mut ref_state = deterministic_initial_state(n_elems as usize);
    let mut orig_slot = 0u64;

    for seq in 1..=3u32 {
        let bias = 10 + seq * 7;
        cpu_reference_step(&weights, &mut ref_state, bias);
        let ref_bytes: Vec<u8> = ref_state.iter().flat_map(|v| v.to_le_bytes()).collect();
        let exp_hex = hex_encode(blake3::hash(&ref_bytes).as_bytes());

        write_framed_json(
            &mut client,
            &SynthTcpFrameReq {
                seq,
                bias_delta: bias,
            },
        )?;
        let rep: SynthTcpFrameReply = read_framed_json(&mut client)?;
        if rep.seq != seq || rep.responder_pid != origin_pid || rep.gpu_state_blake3_hex != exp_hex
        {
            bail!("origin GPU+TCP frame {seq} verification mismatch: {rep:?}");
        }
        orig_slot = rep.socket_handle_value;
    }

    let wt_ck = Instant::now();
    while !origin_parked_done.exists() {
        if wt_ck.elapsed() > Duration::from_secs(20) {
            bail!("timed out waiting for origin GPU+TCP checkpoint completion");
        }
        std::thread::sleep(Duration::from_millis(15));
    }

    let h_orig = unsafe { OpenProcess(PROCESS_ALL_ACCESS, false, origin_pid)? };
    terminate_and_confirm_dead(origin_pid, h_orig, 0xDEAD_7700, 5_000)?;
    unsafe {
        let _ = CloseHandle(h_orig);
    }
    let _ = origin_child.wait();

    for seq in [4u32, 5u32] {
        let bias = 10 + seq * 7;
        write_framed_json(
            &mut client,
            &SynthTcpFrameReq {
                seq,
                bias_delta: bias,
            },
        )?;
    }
    std::thread::sleep(Duration::from_millis(50));

    let gpu_manifest: CudaCheckpointManifest =
        serde_json::from_slice(&fs::read(&gpu_ckpt_manifest_path)?)?;
    let weight_rec = gpu_manifest
        .allocations
        .iter()
        .find(|a| a.kind == GpuAllocKind::ImmutableSharedWeights)
        .context("missing ImmutableSharedWeights in synthesis checkpoint")?;

    let broker_dptr = broker.alloc_exact_vmm(
        weight_rec.alloc_id,
        0x0000_000A_8000_0000,
        weight_rec.size as usize,
        GpuAllocKind::ImmutableSharedWeights,
        true,
    )?;
    let weight_bytes = store.materialize_verified(&weight_rec.chunks, weight_rec.size as usize)?;
    broker.upload_bytes(broker_dptr, &weight_bytes)?;
    broker.seal_weights_readonly(broker_dptr)?;
    let kmt_handle = broker
        .mappings
        .last()
        .and_then(|m| m.exported_kmt_handle)
        .context("missing exported WIN32_KMT handle in synthesis broker")?;

    let coord_listener = TcpListener::bind("127.0.0.1:0")?;
    let coord_port = coord_listener.local_addr()?.port();

    struct ChildGuard(Vec<std::process::Child>);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            for c in &mut self.0 {
                let _ = c.kill();
                let _ = c.wait();
            }
        }
    }

    let branch_biases = [101u32, 202, 303];
    let mut branch_guard = ChildGuard(Vec::with_capacity(branch_biases.len()));
    for (bi, &spec_bias) in branch_biases.iter().enumerate() {
        let ch = Command::new(&synth_worker_exe)
            .args([
                "speculative-branch",
                &bi.to_string(),
                store_dir.to_str().unwrap(),
                gpu_ckpt_manifest_path.to_str().unwrap(),
                tcp_ckpt_path.to_str().unwrap(),
                &kmt_handle.to_string(),
                &spec_bias.to_string(),
                &coord_port.to_string(),
            ])
            .spawn()
            .with_context(|| format!("spawning speculative GPU branch {bi}"))?;
        branch_guard.0.push(ch);
    }

    let mut branch_conns = Vec::with_capacity(branch_biases.len());
    for _ in 0..branch_biases.len() {
        let (mut s, _) = accept_with_timeout(&coord_listener, Duration::from_secs(25))?;
        s.set_nodelay(true)?;
        let score_msg: SpeculativeBranchScore = read_framed_json(&mut s)?;
        if score_msg.weights_dptr != GPU_VA_WEIGHTS_BASE || score_msg.state_dptr != GPU_VA_STATE_BASE
        {
            bail!("speculative branch failed exact GPUVA mapping: {score_msg:?}");
        }
        branch_conns.push((score_msg, s));
    }

    branch_conns.sort_by_key(|(sc, _)| sc.branch_id);
    let branch_pids: Vec<u32> = branch_conns.iter().map(|(sc, _)| sc.pid).collect();

    let winner_idx = branch_conns
        .iter()
        .enumerate()
        .max_by_key(|(_, (sc, _))| sc.score)
        .map(|(i, _)| i)
        .unwrap();

    let mut winner_stream: Option<TcpStream> = None;
    let mut winner_score: Option<SpeculativeBranchScore> = None;

    for (idx, (sc, mut conn)) in branch_conns.into_iter().enumerate() {
        if idx == winner_idx {
            write_framed_json(&mut conn, &"PROMOTE_WINNER".to_string())?;
            winner_score = Some(sc);
            winner_stream = Some(conn);
        } else {
            write_framed_json(&mut conn, &"PRUNE_LOSER".to_string())?;
        }
    }

    let winner_sc = winner_score.unwrap();
    let mut win_conn = winner_stream.unwrap();
    let pin_ready: String = read_framed_json(&mut win_conn)?;
    if pin_ready != "WINNER_SLOT_PINNED_READY" {
        bail!("unexpected winner slot pin token: {pin_ready}");
    }

    let mut esc_ctl = TcpStream::connect(("127.0.0.1", escrow_port))?;
    write_framed_json(
        &mut esc_ctl,
        &EscrowControlCmd::DuplicateToReplacement {
            target_pid: winner_sc.pid,
            expected_slot: orig_slot,
        },
    )?;
    let esc_rep: EscrowControlReply = read_framed_json(&mut esc_ctl)?;
    let dup_payload = match esc_rep {
        EscrowControlReply::Duplicated(payload) => payload,
        other => bail!("unexpected escrow reply during GPU promotion: {other:?}"),
    };
    write_framed_json(&mut win_conn, &dup_payload)?;
    let promoted_slot: u64 = read_framed_json(&mut win_conn)?;
    drop(win_conn);

    write_framed_json(&mut esc_ctl, &EscrowControlCmd::Shutdown)?;
    let _: EscrowControlReply = read_framed_json(&mut esc_ctl)?;
    drop(esc_ctl);
    let _ = escrow_child.wait();

    for _ in 0..2 {
        cpu_reference_step(&weights, &mut ref_state, winner_sc.speculative_bias);
    }

    let mut final_gpu_hex = String::new();
    for expected_seq in [4u32, 5u32] {
        let bias = 10 + expected_seq * 7;
        cpu_reference_step(&weights, &mut ref_state, bias);
        let ref_bytes: Vec<u8> = ref_state.iter().flat_map(|v| v.to_le_bytes()).collect();
        let exp_hex = hex_encode(blake3::hash(&ref_bytes).as_bytes());

        let rep: SynthTcpFrameReply = read_framed_json(&mut client)?;
        if rep.seq != expected_seq
            || rep.responder_pid != winner_sc.pid
            || rep.socket_handle_value != orig_slot
            || rep.gpu_state_blake3_hex != exp_hex
        {
            bail!(
                "buffered dead-window GPU+TCP frame {expected_seq} mismatch on winner: got {rep:?}"
            );
        }
        final_gpu_hex = rep.gpu_state_blake3_hex;
    }

    for seq in 6..=8u32 {
        let bias = 10 + seq * 7;
        cpu_reference_step(&weights, &mut ref_state, bias);
        let ref_bytes: Vec<u8> = ref_state.iter().flat_map(|v| v.to_le_bytes()).collect();
        let exp_hex = hex_encode(blake3::hash(&ref_bytes).as_bytes());

        write_framed_json(
            &mut client,
            &SynthTcpFrameReq {
                seq,
                bias_delta: bias,
            },
        )?;
        let rep: SynthTcpFrameReply = read_framed_json(&mut client)?;
        if rep.seq != seq
            || rep.responder_pid != winner_sc.pid
            || rep.socket_handle_value != orig_slot
            || rep.gpu_state_blake3_hex != exp_hex
        {
            bail!("post-promotion live GPU+TCP frame {seq} mismatch: {rep:?}");
        }
        final_gpu_hex = rep.gpu_state_blake3_hex;
    }

    let tuple_after = (client.local_addr()?, client.peer_addr()?);
    drop(client);

    let branch_procs = std::mem::take(&mut branch_guard.0);
    for mut ch in branch_procs {
        let st = ch.wait()?;
        if !st.success() {
            bail!("speculative GPU branch exited with failure: {st}");
        }
    }

    let exact_slot = promoted_slot == orig_slot;
    let tuple_ok = tuple_before == tuple_after;
    if !exact_slot || !tuple_ok {
        bail!("flagship synthesis socket continuity check failed");
    }

    let dev_name = broker.identity.device_name.clone();
    let receipt = CapabilityReceipt {
        capability: "flagship-cuda-kmt-fork-and-live-tcp-escrow-promotion".into(),
        status: FidelityStatus::Verified,
        source_pid: origin_pid,
        source_terminated: true,
        destination_pids: branch_pids.clone(),
        elapsed_ms: t0.elapsed().as_millis() as u64,
        unsupported_reasons: Vec::new(),
        fallbacks: Vec::new(),
        details: Some(FlagshipSynthesisReport {
            device_name: dev_name,
            origin_pid,
            escrow_pid,
            speculative_branch_pids: branch_pids,
            promoted_winner_branch_id: winner_sc.branch_id,
            promoted_winner_pid: winner_sc.pid,
            shared_weights_kmt_handle: kmt_handle,
            shared_weights_bytes: weight_rec.size,
            original_socket_slot: orig_slot,
            promoted_socket_slot: promoted_slot,
            exact_numeric_socket_preserved: exact_slot,
            client_four_tuple_unbroken: tuple_ok,
            frames_buffered_while_all_gpu_servers_dead: vec![4, 5],
            total_tcp_gpu_frames_verified: 8,
            final_gpu_state_blake3_hex: final_gpu_hex,
            cpu_reference_matched: true,
        }),
    };
    fs::write(
        work_dir.join("flagship_synthesis_receipt.json"),
        serde_json::to_vec_pretty(&receipt)?,
    )?;
    Ok(receipt)
}

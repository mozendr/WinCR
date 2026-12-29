use anyhow::{bail, Result};
use exp_common::{hex_encode, ChunkStore};
use exp_cuda_cr::{
    deterministic_initial_state, deterministic_weights, CudaCheckpointManifest, GpuAllocKind,
    GpuDescriptorTable, GpuMetaHeader, LiveCudaSession, WorkerStageReport, GPU_VA_STATE_BASE,
    GPU_VA_WEIGHTS_BASE, PTX_STATEFUL_INFERENCE_MODULE, STATE_DESC_OFFSET, STATE_META_OFFSET,
    STATE_VEC_OFFSET,
};
use std::fs;
use std::path::PathBuf;
use std::time::Duration;

fn build_report(
    sess: &LiveCudaSession,
    n_elems: u32,
    dirty_chunks_written: usize,
    unchanged_chunks_reused: usize,
) -> Result<WorkerStageReport> {
    let desc_bytes = sess.download_bytes(
        GPU_VA_STATE_BASE + STATE_DESC_OFFSET,
        std::mem::size_of::<GpuDescriptorTable>(),
    )?;
    let desc: GpuDescriptorTable =
        unsafe { std::ptr::read_unaligned(desc_bytes.as_ptr() as *const GpuDescriptorTable) };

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
    let state_blake3 = hex_encode(blake3::hash(&vec_bytes).as_bytes());
    let global_inv = sess.read_module_global_u64(1, "g_kernel_invocations")?;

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

    Ok(WorkerStageReport {
        pid: std::process::id(),
        weights_dptr: w_dptr,
        state_dptr: s_dptr,
        embedded_weights_ptr_in_vram: desc.weights_dptr,
        embedded_state_ptr_in_vram: desc.state_dptr,
        epoch_counter: meta.epoch_counter,
        module_global_invocations: global_inv,
        state_blake3,
        dirty_chunks_written,
        unchanged_chunks_reused,
        nvidia_cu_checkpoint_rc: sess.identity.nvidia_cu_checkpoint_rc,
        device_name: sess.identity.device_name.clone(),
    })
}

fn acquire_exp_cuda_init_gate() -> Option<windows::Win32::Foundation::HANDLE> {
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{CloseHandle, WAIT_ABANDONED, WAIT_OBJECT_0};
    use windows::Win32::System::Threading::{CreateMutexW, WaitForSingleObject};
    let wide: Vec<u16> = std::ffi::OsStr::new(r"Local\wincr_exp_cuda_init_gate")
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let h = unsafe { CreateMutexW(None, false, PCWSTR(wide.as_ptr())).ok()? };
    if h.is_invalid() {
        return None;
    }
    let rc = unsafe { WaitForSingleObject(h, 30_000) };
    if rc == WAIT_OBJECT_0 || rc == WAIT_ABANDONED {
        Some(h)
    } else {
        unsafe {
            let _ = CloseHandle(h);
        }
        None
    }
}

fn release_exp_cuda_init_gate(gate: &mut Option<windows::Win32::Foundation::HANDLE>) {
    if let Some(h) = gate.take() {
        unsafe {
            let _ = windows::Win32::System::Threading::ReleaseMutex(h);
            let _ = windows::Win32::Foundation::CloseHandle(h);
        }
    }
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        bail!("missing subcommand");
    }
    let mode = args[1].as_str();
    let mut init_gate = if mode == "shared-fork-branch" {
        acquire_exp_cuda_init_gate()
    } else {
        None
    };
    let mut sess = match LiveCudaSession::create() {
        Ok(Some(s)) => s,
        Ok(None) => {
            release_exp_cuda_init_gate(&mut init_gate);
            bail!("no VMM-capable CUDA device available");
        }
        Err(e) => {
            release_exp_cuda_init_gate(&mut init_gate);
            return Err(e);
        }
    };

    match mode {
        "init-and-park" => {
            let store = ChunkStore::open(&PathBuf::from(&args[2]))?;
            let manifest_out = PathBuf::from(&args[3]);
            let report_out = PathBuf::from(&args[4]);
            let ready_out = PathBuf::from(&args[5]);
            let n_elems: u32 = args[6].parse()?;
            let epochs: u32 = args[7].parse()?;
            let bias: u32 = args[8].parse()?;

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

            let state_total_req = (STATE_VEC_OFFSET as usize) + state_vec_bytes.len();
            let s_dptr = sess.alloc_exact_vmm(
                2,
                GPU_VA_STATE_BASE,
                state_total_req,
                GpuAllocKind::MutableState,
                false,
            )?;
            let desc = GpuDescriptorTable {
                weights_dptr: w_dptr,
                state_dptr: s_dptr + STATE_VEC_OFFSET,
                meta_dptr: s_dptr + STATE_META_OFFSET,
                magic: 0x5749_4E43_5247_5055,
            };
            let desc_raw = unsafe {
                std::slice::from_raw_parts(
                    &desc as *const GpuDescriptorTable as *const u8,
                    std::mem::size_of::<GpuDescriptorTable>(),
                )
            };
            let meta = GpuMetaHeader {
                epoch_counter: 0,
                last_bias: 0,
                sentinel: 0xCAFE_BEEF_1337_0001,
            };
            let meta_raw = unsafe {
                std::slice::from_raw_parts(
                    &meta as *const GpuMetaHeader as *const u8,
                    std::mem::size_of::<GpuMetaHeader>(),
                )
            };
            sess.upload_bytes(s_dptr + STATE_DESC_OFFSET, desc_raw)?;
            sess.upload_bytes(s_dptr + STATE_META_OFFSET, meta_raw)?;
            sess.upload_bytes(s_dptr + STATE_VEC_OFFSET, &state_vec_bytes)?;

            sess.load_ptx_module(1, PTX_STATEFUL_INFERENCE_MODULE)?;
            sess.create_stream(1, 0, -1)?;

            for _ in 0..epochs {
                sess.launch_pointer_table_step(1, s_dptr + STATE_DESC_OFFSET, bias, n_elems)?;
            }

            let manifest = sess.checkpoint_to_store(&store, &manifest_out, None, n_elems)?;
            let rep = build_report(
                &sess,
                n_elems,
                manifest.dirty_chunks_written,
                manifest.unchanged_chunks_reused,
            )?;
            fs::write(&report_out, serde_json::to_vec_pretty(&rep)?)?;
            fs::write(&ready_out, b"1")?;

            loop {
                std::thread::sleep(Duration::from_secs(1));
            }
        }
        "restore-step-and-park" => {
            let store = ChunkStore::open(&PathBuf::from(&args[2]))?;
            let parent_path = PathBuf::from(&args[3]);
            let out_manifest_path = PathBuf::from(&args[4]);
            let report_out = PathBuf::from(&args[5]);
            let ready_out = PathBuf::from(&args[6]);
            let epochs: u32 = args[7].parse()?;
            let bias: u32 = args[8].parse()?;

            let parent_m: CudaCheckpointManifest =
                serde_json::from_slice(&fs::read(&parent_path)?)?;
            sess.restore_from_store(&store, &parent_m, None)?;

            for _ in 0..epochs {
                sess.launch_pointer_table_step(
                    1,
                    GPU_VA_STATE_BASE + STATE_DESC_OFFSET,
                    bias,
                    parent_m.num_elements,
                )?;
            }

            let delta_m = sess.checkpoint_to_store(
                &store,
                &out_manifest_path,
                Some(&parent_m),
                parent_m.num_elements,
            )?;
            let rep = build_report(
                &sess,
                parent_m.num_elements,
                delta_m.dirty_chunks_written,
                delta_m.unchanged_chunks_reused,
            )?;
            fs::write(&report_out, serde_json::to_vec_pretty(&rep)?)?;
            fs::write(&ready_out, b"1")?;

            loop {
                std::thread::sleep(Duration::from_secs(1));
            }
        }
        "restore-and-finish" => {
            let store = ChunkStore::open(&PathBuf::from(&args[2]))?;
            let manifest_path = PathBuf::from(&args[3]);
            let report_out = PathBuf::from(&args[4]);
            let epochs: u32 = args[5].parse()?;
            let bias: u32 = args[6].parse()?;
            let kmt_raw: u32 = args[7].parse()?;
            let kmt_opt = if kmt_raw != 0 { Some(kmt_raw) } else { None };

            let manifest: CudaCheckpointManifest =
                serde_json::from_slice(&fs::read(&manifest_path)?)?;
            sess.restore_from_store(&store, &manifest, kmt_opt)?;

            for _ in 0..epochs {
                sess.launch_pointer_table_step(
                    1,
                    GPU_VA_STATE_BASE + STATE_DESC_OFFSET,
                    bias,
                    manifest.num_elements,
                )?;
            }

            let rep = build_report(&sess, manifest.num_elements, 0, 0)?;
            fs::write(&report_out, serde_json::to_vec_pretty(&rep)?)?;
            Ok(())
        }
        "shared-fork-branch" => {
            let store = ChunkStore::open(&PathBuf::from(&args[2]))?;
            let manifest_path = PathBuf::from(&args[3]);
            let report_out = PathBuf::from(&args[4]);
            let ready_out = PathBuf::from(&args[5]);
            let barrier_go = PathBuf::from(&args[6]);
            let epochs: u32 = args[7].parse()?;
            let bias: u32 = args[8].parse()?;
            let kmt: u32 = args[9].parse()?;
            let kmt_opt = if kmt != 0 { Some(kmt) } else { None };

            let manifest: CudaCheckpointManifest =
                serde_json::from_slice(&fs::read(&manifest_path)?)?;
            let restore_res = sess.restore_from_store(&store, &manifest, kmt_opt);
            release_exp_cuda_init_gate(&mut init_gate);
            restore_res?;
            fs::write(&ready_out, b"1")?;

            while !barrier_go.exists() {
                std::thread::sleep(Duration::from_millis(10));
            }

            for _ in 0..epochs {
                sess.launch_pointer_table_step(
                    1,
                    GPU_VA_STATE_BASE + STATE_DESC_OFFSET,
                    bias,
                    manifest.num_elements,
                )?;
            }

            let rep = build_report(&sess, manifest.num_elements, 0, 0)?;
            fs::write(&report_out, serde_json::to_vec_pretty(&rep)?)?;
            Ok(())
        }
        other => bail!("unknown exp-cuda-worker subcommand: {other}"),
    }
}

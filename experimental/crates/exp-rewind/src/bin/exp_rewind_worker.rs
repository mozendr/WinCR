use anyhow::{bail, Result};
use exp_common::{hex_encode, ChunkStore};
use exp_rewind::{
    checkpoint_manifest_path, current_exe_image_base, execute_epoch_step,
    latent_wild_pointer_bug_site, run_on_watchpoint_armed_thread, suppress_wer_dialogs,
    valid_slot_commit_primary, CounterfactualRepairReport, InstalledCrashRecorder,
    NondeterminismTape, RewindCheckpointManifest, WatchpointPinpointReport, WriteWatchArena,
    CRASH_SETTLEMENT_EPOCH, FINAL_TARGET_EPOCH, TARGET_CORRUPT_SLOT,
};
use std::fs;
use std::path::PathBuf;
use std::ptr::read_volatile;
use std::sync::atomic::Ordering;

fn main() -> Result<()> {
    suppress_wer_dialogs();
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        bail!("usage: exp-rewind-worker <mode> ...");
    }

    match args[1].as_str() {
        "record-until-crash" => {
            let ckpt_dir = PathBuf::from(&args[2]);
            let store_dir = PathBuf::from(&args[3]);
            let tape_path = PathBuf::from(&args[4]);
            let crash_out = PathBuf::from(&args[5]);

            let store = ChunkStore::open(&store_dir)?;
            let tape: NondeterminismTape = serde_json::from_slice(&fs::read(&tape_path)?)?;
            let arena = WriteWatchArena::allocate_fixed()?;
            arena.initialize_genesis(valid_slot_commit_primary as *const () as usize as u64)?;

            let crash_rec = InstalledCrashRecorder::install(crash_out)?;
            let mut prev_ckpt = arena.capture_checkpoint(0, 0, &store, None)?;
            fs::write(
                checkpoint_manifest_path(&ckpt_dir, 0),
                serde_json::to_vec_pretty(&prev_ckpt)?,
            )?;

            for ep in 1..=FINAL_TARGET_EPOCH {
                crash_rec.set_epoch(ep);
                execute_epoch_step(&arena, &tape.entries[ep as usize], true);
                let next_ckpt = arena.capture_checkpoint(ep, ep, &store, Some(&prev_ckpt))?;
                fs::write(
                    checkpoint_manifest_path(&ckpt_dir, ep),
                    serde_json::to_vec_pretty(&next_ckpt)?,
                )?;
                prev_ckpt = next_ckpt;
            }
            Ok(())
        }
        "watchpoint-pinpoint" => {
            let ckpt_dir = PathBuf::from(&args[2]);
            let store_dir = PathBuf::from(&args[3]);
            let tape_path = PathBuf::from(&args[4]);
            let from_ckpt: u32 = args[5].parse()?;
            let to_epoch: u32 = args[6].parse()?;
            let report_out = PathBuf::from(&args[7]);

            let store = ChunkStore::open(&store_dir)?;
            let tape: NondeterminismTape = serde_json::from_slice(&fs::read(&tape_path)?)?;
            let manifest: RewindCheckpointManifest =
                serde_json::from_slice(&fs::read(checkpoint_manifest_path(&ckpt_dir, from_ckpt))?)?;

            let arena = WriteWatchArena::allocate_fixed()?;
            arena.restore_from_checkpoint(&manifest, &store)?;
            let watched_va = WriteWatchArena::handler_field_va(TARGET_CORRUPT_SLOT);

            let ((), wp_ctx) = run_on_watchpoint_armed_thread(watched_va, None, |wp| {
                for ep in (from_ckpt + 1)..=to_epoch {
                    wp.current_epoch.store(ep, Ordering::Release);
                    execute_epoch_step(&arena, &tape.entries[ep as usize], true);
                }
                Ok(())
            })?;

            if !wp_ctx.trapped_flag.load(Ordering::Acquire) {
                bail!("x64 hardware write watchpoint did not fire during bisected interval");
            }
            let img_base = current_exe_image_base()?;
            let bug_fn_rva = (latent_wild_pointer_bug_site as *const () as usize as u64) - img_base;
            let trapped_rip = wp_ctx.trapped_rip.load(Ordering::Acquire);
            if trapped_rip < img_base + bug_fn_rva {
                bail!(
                    "trapped RIP 0x{trapped_rip:x} preceded expected bug function 0x{:x}",
                    img_base + bug_fn_rva
                );
            }
            let corrupting_rva = trapped_rip - img_base;
            let offset_in_bug = corrupting_rva - bug_fn_rva;
            let unwound = wp_ctx.unwound_rvas.lock().unwrap().clone();

            let rep = WatchpointPinpointReport {
                pid: std::process::id(),
                replayed_from_ckpt: from_ckpt,
                trapped_in_epoch: wp_ctx.trapped_epoch.load(Ordering::Acquire),
                watchpoint_address: watched_va,
                dr7_mask: 0x0000_0000_0009_0001,
                watchpoint_hits_total: wp_ctx.total_hits.load(Ordering::Acquire),
                benign_writes_skipped: wp_ctx.benign_skips.load(Ordering::Acquire),
                corrupting_post_store_rip: trapped_rip,
                corrupting_rva,
                expected_bug_fn_rva: bug_fn_rva,
                rva_offset_within_bug_fn: offset_in_bug,
                unwound_callstack_rvas: unwound,
                observed_written_value: wp_ctx.trapped_bad_val.load(Ordering::Acquire),
            };
            fs::write(&report_out, serde_json::to_vec_pretty(&rep)?)?;
            Ok(())
        }
        "counterfactual-repair" => {
            let ckpt_dir = PathBuf::from(&args[2]);
            let store_dir = PathBuf::from(&args[3]);
            let tape_path = PathBuf::from(&args[4]);
            let from_ckpt: u32 = args[5].parse()?;
            let final_epoch: u32 = args[6].parse()?;
            let report_out = PathBuf::from(&args[7]);

            let store = ChunkStore::open(&store_dir)?;
            let tape: NondeterminismTape = serde_json::from_slice(&fs::read(&tape_path)?)?;
            let manifest: RewindCheckpointManifest =
                serde_json::from_slice(&fs::read(checkpoint_manifest_path(&ckpt_dir, from_ckpt))?)?;

            let arena = WriteWatchArena::allocate_fixed()?;
            arena.restore_from_checkpoint(&manifest, &store)?;
            let watched_va = WriteWatchArena::handler_field_va(TARGET_CORRUPT_SLOT);
            let valid_prim = valid_slot_commit_primary as *const () as usize as u64;

            let ((), wp_ctx) =
                run_on_watchpoint_armed_thread(watched_va, Some(valid_prim), |wp| {
                    for ep in (from_ckpt + 1)..=final_epoch {
                        wp.current_epoch.store(ep, Ordering::Release);
                        execute_epoch_step(&arena, &tape.entries[ep as usize], true);
                    }
                    Ok(())
                })?;

            let final_slot =
                unsafe { read_volatile(arena.slot_ptr(TARGET_CORRUPT_SLOT)) };
            let digest = arena.compute_ledger_digest_excluding_ptrs();
            let rep = CounterfactualRepairReport {
                pid: std::process::id(),
                branched_from_ckpt: from_ckpt,
                start_epoch: from_ckpt + 1,
                completed_epoch: final_epoch,
                watchpoint_intercepts: wp_ctx.total_hits.load(Ordering::Acquire),
                live_repairs_applied: wp_ctx.repairs_applied.load(Ordering::Acquire),
                survived_former_crash_epoch: final_epoch >= CRASH_SETTLEMENT_EPOCH,
                target_slot_final_balance: final_slot.balance,
                final_arena_blake3_hex: hex_encode(&digest),
            };
            fs::write(&report_out, serde_json::to_vec_pretty(&rep)?)?;
            Ok(())
        }
        "clean-reference" => {
            let tape_path = PathBuf::from(&args[2]);
            let final_epoch: u32 = args[3].parse()?;
            let digest_out = PathBuf::from(&args[4]);

            let tape: NondeterminismTape = serde_json::from_slice(&fs::read(&tape_path)?)?;
            let arena = WriteWatchArena::allocate_fixed()?;
            arena.initialize_genesis(valid_slot_commit_primary as *const () as usize as u64)?;
            for ep in 1..=final_epoch {
                execute_epoch_step(&arena, &tape.entries[ep as usize], false);
            }
            let digest = arena.compute_ledger_digest_excluding_ptrs();
            fs::write(&digest_out, hex_encode(&digest))?;
            Ok(())
        }
        other => bail!("unknown exp-rewind-worker mode: {other}"),
    }
}

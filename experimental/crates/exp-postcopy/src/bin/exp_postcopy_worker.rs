use anyhow::{bail, Result};
use exp_common::CHUNK_BYTES;
use exp_postcopy::{
    build_chunk_digest_manifest, query_self_lazy_working_set, synthesize_deterministic_chunk,
    InstalledDualViewPager, PostcopyWorkerReport, LAZY_APP_BASE, ONE_GIB_BYTES, ONE_GIB_CHUNKS,
};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::Barrier;
use std::time::Instant;

#[link(name = "kernel32")]
extern "system" {
    fn SetErrorMode(u_mode: u32) -> u32;
}

fn main() -> Result<()> {
    unsafe {
        let _ = SetErrorMode(0x0001 | 0x0002);
    }
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        bail!("missing exp-postcopy-worker mode");
    }

    match args[1].as_str() {
        "run-1gib" => {
            let port: u16 = args[2].parse()?;
            let report_out = PathBuf::from(&args[3]);
            let io_out = PathBuf::from(&args[4]);

            let digests = build_chunk_digest_manifest(ONE_GIB_CHUNKS);

            let t_install = Instant::now();
            let pager = InstalledDualViewPager::install(ONE_GIB_BYTES, digests, port, 4)?;
            let pager_install_us = t_install.elapsed().as_micros() as u64;

            let per_thread_chunks: [[u32; 2]; 4] = [
                [8191, 0],
                [8191, 2048],
                [8191, 4096],
                [8191, 16383],
            ];
            let barrier = Barrier::new(4);

            let t_query = Instant::now();
            std::thread::scope(|s| -> Result<()> {
                let mut handles = Vec::new();
                for tid in 0..4usize {
                    let b_ref = &barrier;
                    let pair = per_thread_chunks[tid];
                    handles.push(s.spawn(move || -> Result<()> {
                        b_ref.wait();
                        for &ci in &pair {
                            let mut ref_buf = [0u8; CHUNK_BYTES];
                            synthesize_deterministic_chunk(ci, &mut ref_buf);
                            let base_ptr =
                                (LAZY_APP_BASE as usize + (ci as usize) * CHUNK_BYTES) as *mut u8;
                            let live_slice =
                                unsafe { std::slice::from_raw_parts(base_ptr, CHUNK_BYTES) };
                            if live_slice[0..64] != ref_buf[0..64]
                                || live_slice[CHUNK_BYTES - 64..] != ref_buf[CHUNK_BYTES - 64..]
                            {
                                bail!("torn or mismatched read on demand-faulted chunk {ci}");
                            }
                        }
                        Ok(())
                    }));
                }
                for h in handles {
                    h.join().unwrap()?;
                }
                Ok(())
            })?;
            let first_query_latency_us = t_query.elapsed().as_micros() as u64;
            let demand_faults_at_first_query =
                pager.context().demand_faults_serviced.load(Ordering::Acquire);
            let ws_stats = query_self_lazy_working_set(ONE_GIB_BYTES as u64)?;

            let unfaulted_io_va = LAZY_APP_BASE + (12_345u64 * (CHUNK_BYTES as u64));
            pager.write_file_from_lazy_range(&io_out, unfaulted_io_va, 16384)?;

            for bg_ci in 100..228usize {
                if !pager.context().materialize_chunk(bg_ci, false) {
                    bail!("background prefetcher failed on chunk {bg_ci}");
                }
            }

            let rep = PostcopyWorkerReport {
                pid: std::process::id(),
                virtual_arena_bytes: ONE_GIB_BYTES as u64,
                total_chunks: ONE_GIB_CHUNKS,
                pager_install_us,
                first_query_latency_us,
                demand_faults_at_first_query,
                coalesced_concurrent_waits: pager
                    .context()
                    .coalesced_wait_hits
                    .load(Ordering::Acquire),
                working_set_at_first_query: ws_stats,
                resident_fraction_at_first_query: (ws_stats.resident_bytes as f64)
                    / (ONE_GIB_BYTES as f64),
                kernel_writefile_from_unfaulted_ok: true,
                background_prefetched_chunks: pager
                    .context()
                    .prefetched_chunks
                    .load(Ordering::Acquire),
                integrity_failures: pager.context().integrity_failures.load(Ordering::Acquire),
            };
            fs::write(&report_out, serde_json::to_vec_pretty(&rep)?)?;
            Ok(())
        }
        "expect-tamper-fault" => {
            let port: u16 = args[2].parse()?;
            let corrupt_idx: usize = args[3].parse()?;
            let total = 256 * CHUNK_BYTES;
            let digests = build_chunk_digest_manifest(256);
            let _pager = InstalledDualViewPager::install(total, digests, port, 1)?;
            let ptr = (LAZY_APP_BASE as usize + corrupt_idx * CHUNK_BYTES) as *const u64;
            let v = unsafe { std::ptr::read_volatile(ptr) };
            println!("{v}");
            Ok(())
        }
        other => bail!("unknown exp-postcopy-worker mode: {other}"),
    }
}

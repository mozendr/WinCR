use serde::{Deserialize, Serialize};
use std::alloc::{alloc, dealloc, Layout};
use std::env;
use std::ffi::c_void;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0};
use windows::Win32::System::Threading::{CreateEventW, ResetEvent, SetEvent, WaitForSingleObject};

const GRID_WORDS: usize = 4 * 1024 * 1024;
const FRONTIER_WORDS: usize = 32 * 1024;
const TOTAL_EPOCHS: usize = 16;
const WORKER_COUNT: usize = 2;
const ROUNDS_PER_CELL: u32 = 950;

static GRID_PTR_RAW: AtomicUsize = AtomicUsize::new(0);
static CURRENT_EPOCH: AtomicUsize = AtomicUsize::new(0);
static WORKERS_BOOTED: AtomicU32 = AtomicU32::new(0);
static WORKERS_FINISHED_EPOCH: AtomicU32 = AtomicU32::new(0);
static STOP_WORKERS: AtomicBool = AtomicBool::new(false);
static START_EVENT_RAW: AtomicU64 = AtomicU64::new(0);
static DONE_EVENT_RAW: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Serialize, Deserialize)]
pub struct SpotSimReport {
    pub mode: String,
    pub initial_pid: u32,
    pub final_pid: u32,
    pub epochs_completed: usize,
    pub grid_bytes: usize,
    pub frontier_bytes_per_epoch: usize,
    pub compute_elapsed_ms: u64,
    pub epoch_residuals: Vec<f64>,
    pub final_grid_blake3: String,
}

#[inline(always)]
fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = x;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

#[inline(always)]
fn initial_block_amplitude_q32(block_idx: usize) -> u64 {
    let mut amp: u128 = 1u128 << 32;
    for _ in 0..block_idx {
        amp = (amp * 575_000) / 1_000_000;
    }
    (amp as u64).max(16)
}

fn measure_frontier_rms_residual(words: &[u64], norm_scale: f64) -> f64 {
    let active_words = TOTAL_EPOCHS * FRONTIER_WORDS;
    let mut sq_sum = 0.0f64;
    for &w in &words[..active_words] {
        let mag_q32 = (w >> 16) as f64 / ((1u64 << 32) as f64);
        sq_sum += mag_q32 * mag_q32;
    }
    let raw_rms = (sq_sum / (active_words as f64)).sqrt();
    if norm_scale > 0.0 {
        (raw_rms / norm_scale).max(1.0e-6)
    } else {
        raw_rms
    }
}

fn hex_blake3(words: &[u64]) -> String {
    let bytes =
        unsafe { std::slice::from_raw_parts(words.as_ptr() as *const u8, words.len() * 8) };
    let digest = blake3::hash(bytes);
    let mut out = String::with_capacity(64);
    for b in digest.as_bytes() {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn worker_loop(worker_id: usize) {
    WORKERS_BOOTED.fetch_add(1, Ordering::AcqRel);
    let start_ev = HANDLE(START_EVENT_RAW.load(Ordering::Acquire) as usize as *mut c_void);
    let done_ev = HANDLE(DONE_EVENT_RAW.load(Ordering::Acquire) as usize as *mut c_void);
    let mut last_seen_gen = 0usize;

    loop {
        let w = unsafe { WaitForSingleObject(start_ev, 30_000) };
        if w != WAIT_OBJECT_0 {
            return;
        }
        if STOP_WORKERS.load(Ordering::Acquire) {
            return;
        }
        let gen_token = CURRENT_EPOCH.load(Ordering::Acquire);
        if gen_token == 0 || gen_token == last_seen_gen {
            std::thread::sleep(Duration::from_millis(1));
            continue;
        }
        last_seen_gen = gen_token;
        let epoch_idx = gen_token - 1;

        let base_ptr = GRID_PTR_RAW.load(Ordering::Acquire) as *mut u64;
        let frontier_base = epoch_idx * FRONTIER_WORDS;
        let slice_per_worker = FRONTIER_WORDS / WORKER_COUNT;
        let cell_start = frontier_base + worker_id * slice_per_worker;
        let cell_end = cell_start + slice_per_worker;

        let bulk_base = TOTAL_EPOCHS * FRONTIER_WORDS;
        let bulk_span = GRID_WORDS - bulk_base;
        for idx in cell_start..cell_end {
            let tap_a = bulk_base + ((idx.wrapping_mul(131) + epoch_idx * 4099) % bulk_span);
            let tap_b = bulk_base + ((idx.wrapping_mul(977) + 1_048_573) % bulk_span);
            let cur_val = unsafe { *base_ptr.add(idx) };
            let cur_mag = cur_val >> 16;
            let mut stencil = unsafe {
                cur_val
                    ^ (*base_ptr.add(tap_a)).rotate_left(13)
                    ^ (*base_ptr.add(tap_b)).rotate_right(7)
            };
            for r in 0..ROUNDS_PER_CELL {
                stencil = splitmix64(stencil ^ ((epoch_idx as u64) << 32) ^ (r as u64));
            }
            let contracted_mag = (cur_mag / 18_000).max(1) + ((stencil >> 48) & 0x3F);
            let low_tag = stencil & 0xFFFF;
            unsafe {
                *base_ptr.add(idx) = (contracted_mag << 16) | low_tag;
            }
        }

        if WORKERS_FINISHED_EPOCH.fetch_add(1, Ordering::AcqRel) + 1 == WORKER_COUNT as u32 {
            unsafe {
                let _ = SetEvent(done_ev);
            }
        }
    }
}

fn main() -> anyhow::Result<()> {
    let dir = PathBuf::from(
        env::args()
            .nth(1)
            .ok_or_else(|| anyhow::anyhow!("missing work_dir"))?,
    );
    let mode = env::args().nth(2).unwrap_or_else(|| "reference".into());
    fs::create_dir_all(&dir)?;

    let initial_pid = std::process::id();

    let start_ev = unsafe { CreateEventW(None, true, false, PCWSTR::null()) }?;
    let done_ev = unsafe { CreateEventW(None, false, false, PCWSTR::null()) }?;
    START_EVENT_RAW.store(start_ev.0 as u64, Ordering::Release);
    DONE_EVENT_RAW.store(done_ev.0 as u64, Ordering::Release);

    let grid_layout = Layout::from_size_align(GRID_WORDS * 8, 64).unwrap();
    let grid_ptr = unsafe { alloc(grid_layout) as *mut u64 };
    assert!(!grid_ptr.is_null());
    GRID_PTR_RAW.store(grid_ptr as usize, Ordering::Release);

    let grid_slice = unsafe { std::slice::from_raw_parts_mut(grid_ptr, GRID_WORDS) };
    let active_words = TOTAL_EPOCHS * FRONTIER_WORDS;
    for (i, slot) in grid_slice.iter_mut().enumerate() {
        let noise = splitmix64((i as u64).wrapping_mul(0x517C_C1B7_2722_0A95) ^ 0xD1B5_4A32_D192_ED03);
        if i < active_words {
            let blk = i / FRONTIER_WORDS;
            let base_amp = initial_block_amplitude_q32(blk);
            let jitter = 768 + ((noise >> 54) & 0x1FF);
            let mag = (base_amp.saturating_mul(jitter)) / 1024;
            *slot = (mag << 16) | (noise & 0xFFFF);
        } else {
            *slot = noise;
        }
    }

    let initial_norm = measure_frontier_rms_residual(grid_slice, 1.0);
    let mut epoch_residuals = Vec::with_capacity(TOTAL_EPOCHS + 1);
    epoch_residuals.push(1.0);

    for wid in 0..WORKER_COUNT {
        let h = std::thread::spawn(move || worker_loop(wid));
        std::mem::forget(h);
    }

    let t_boot = Instant::now();
    while WORKERS_BOOTED.load(Ordering::Acquire) < WORKER_COUNT as u32 {
        if t_boot.elapsed() > Duration::from_secs(10) {
            anyhow::bail!("spot_sim workers failed to boot");
        }
        std::thread::sleep(Duration::from_millis(2));
    }

    let mut compute_elapsed_ms = 0u64;

    for epoch in 0..TOTAL_EPOCHS {
        if mode == "checkpointable" && epoch == 14 && !dir.join("recovered.flag").exists() {
            fs::write(
                dir.join("epoch_15_preempt.ready"),
                format!("{}\n", std::process::id()),
            )?;
            let t_hold = Instant::now();
            while !dir.join("recovered.flag").exists() && t_hold.elapsed() < Duration::from_secs(15)
            {
                std::thread::sleep(Duration::from_millis(10));
            }
        }

        let ep_t0 = Instant::now();
        WORKERS_FINISHED_EPOCH.store(0, Ordering::Release);
        CURRENT_EPOCH.store(epoch + 1, Ordering::Release);
        unsafe {
            SetEvent(start_ev)?;
        }
        let w = unsafe { WaitForSingleObject(done_ev, 30_000) };
        unsafe {
            let _ = ResetEvent(start_ev);
        }
        if w != WAIT_OBJECT_0 {
            anyhow::bail!("epoch {epoch} worker wait timed out");
        }
        compute_elapsed_ms += ep_t0.elapsed().as_millis() as u64;
        epoch_residuals.push(measure_frontier_rms_residual(grid_slice, initial_norm));

        if mode == "checkpointable" && (epoch == 7 || epoch == 13) {
            let tag = if epoch == 7 { "epoch_08" } else { "epoch_14" };
            let ready = dir.join(format!("{tag}.ready"));
            let go = dir.join(format!("{tag}.go"));
            fs::write(&ready, format!("{}\n", std::process::id()))?;
            let tw = Instant::now();
            while !go.exists() {
                if tw.elapsed() > Duration::from_secs(30) {
                    anyhow::bail!("timed out waiting for {}", go.display());
                }
                std::thread::sleep(Duration::from_millis(4));
            }
        }
    }

    STOP_WORKERS.store(true, Ordering::Release);
    unsafe {
        let _ = SetEvent(start_ev);
    }

    let final_grid_blake3 = hex_blake3(grid_slice);
    let report = SpotSimReport {
        mode: mode.clone(),
        initial_pid,
        final_pid: std::process::id(),
        epochs_completed: TOTAL_EPOCHS,
        grid_bytes: GRID_WORDS * 8,
        frontier_bytes_per_epoch: FRONTIER_WORDS * 8,
        compute_elapsed_ms,
        epoch_residuals,
        final_grid_blake3,
    };

    let out_name = if mode == "reference" {
        "spot_reference.json"
    } else {
        "spot_recovered.json"
    };
    fs::write(dir.join(out_name), serde_json::to_vec_pretty(&report)?)?;

    unsafe {
        dealloc(grid_ptr as *mut u8, grid_layout);
        let _ = CloseHandle(start_ev);
        let _ = CloseHandle(done_ev);
    }
    Ok(())
}

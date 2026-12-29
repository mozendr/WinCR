use anyhow::{bail, Context, Result};
use exp_common::{
    hex_encode, CapabilityReceipt, ChunkStore, FidelityStatus,
};
use serde::{Deserialize, Serialize};
use std::ffi::c_void;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::ptr::{copy_nonoverlapping, null_mut, read_volatile, write_volatile};
use std::sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, AtomicU64, Ordering};
use std::time::Instant;
use windows::core::PCWSTR;
use windows::Win32::System::Diagnostics::Debug::{
    AddVectoredExceptionHandler, RemoveVectoredExceptionHandler, CONTEXT, CONTEXT_FLAGS,
    EXCEPTION_POINTERS,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::Memory::{
    VirtualAlloc, VirtualFree, MEM_RELEASE, PAGE_READWRITE, VIRTUAL_ALLOCATION_TYPE,
};

pub const REWIND_ARENA_BASE: u64 = 0x0000_0260_0000_0000;
pub const REWIND_PAGE_BYTES: usize = 4096;
pub const REWIND_ARENA_PAGES: usize = 1024;
pub const REWIND_ARENA_BYTES: usize = REWIND_ARENA_PAGES * REWIND_PAGE_BYTES;
pub const SLOT_COUNT: usize = REWIND_ARENA_BYTES / std::mem::size_of::<TransactionSlot>();
pub const TARGET_CORRUPT_SLOT: usize = 1337;
pub const CORRUPTED_HANDLER_PTR: u64 = 0x0000_DEAD_0000_0042;
pub const BUG_TRIGGER_EPOCH: u32 = 11;
pub const CRASH_SETTLEMENT_EPOCH: u32 = 15;
pub const FINAL_TARGET_EPOCH: u32 = 20;

const MEM_RESERVE_COMMIT_WRITE_WATCH: u32 = 0x0000_2000 | 0x0000_1000 | 0x0020_0000;
const WRITE_WATCH_FLAG_RESET_RAW: u32 = 0x01;
const CONTEXT_DEBUG_REGISTERS_AMD64_RAW: u32 = 0x0010_0010;
const THREAD_WATCHPOINT_ACCESS: u32 = 0x0002 | 0x0008 | 0x0010;
const DR7_LOCAL_DR0_WRITE_8B: u64 = 0x0000_0000_0009_0001;
const EXCEPTION_ACCESS_VIOLATION_CODE: u32 = 0xC000_0005;
const EXCEPTION_SINGLE_STEP_CODE: u32 = 0x8000_0004;

#[repr(C, align(16))]
#[derive(Clone)]
struct AlignedContext(CONTEXT);

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ImageRuntimeFunctionEntry {
    pub begin_address: u32,
    pub end_address: u32,
    pub unwind_info_address: u32,
}

#[link(name = "kernel32")]
extern "system" {
    fn GetWriteWatch(
        dw_flags: u32,
        lp_base_address: *const c_void,
        dw_region_size: usize,
        lp_addresses: *mut *mut c_void,
        lpdw_count: *mut usize,
        lpdw_granularity: *mut u32,
    ) -> u32;
    fn ResetWriteWatch(lp_base_address: *const c_void, dw_region_size: usize) -> u32;
    fn OpenThread(desired_access: u32, inherit_handle: i32, thread_id: u32) -> *mut c_void;
    fn SuspendThread(h_thread: *mut c_void) -> u32;
    fn ResumeThread(h_thread: *mut c_void) -> u32;
    fn GetThreadContext(h_thread: *mut c_void, lp_context: *mut CONTEXT) -> i32;
    fn SetThreadContext(h_thread: *mut c_void, lp_context: *const CONTEXT) -> i32;
    fn GetCurrentThreadId() -> u32;
    fn CloseHandle(h_object: *mut c_void) -> i32;
    fn SetErrorMode(u_mode: u32) -> u32;
}

#[link(name = "ntdll")]
extern "system" {
    fn RtlLookupFunctionEntry(
        control_pc: u64,
        image_base: *mut u64,
        history_table: *mut c_void,
    ) -> *mut ImageRuntimeFunctionEntry;
    fn RtlVirtualUnwind(
        handler_type: u32,
        image_base: u64,
        control_pc: u64,
        function_entry: *mut ImageRuntimeFunctionEntry,
        context_record: *mut CONTEXT,
        handler_data: *mut *mut c_void,
        establisher_frame: *mut u64,
        context_pointers: *mut c_void,
    ) -> *mut c_void;
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct TransactionSlot {
    pub epoch: u64,
    pub seq: u64,
    pub balance: i64,
    pub handler_va: u64,
    pub aux_a: u64,
    pub aux_b: u64,
    pub checksum: u64,
    pub flags: u64,
}

const _: () = assert!(std::mem::size_of::<TransactionSlot>() == 64);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TapeEpochEntry {
    pub epoch: u32,
    pub logical_timestamp_us: u64,
    pub rng_seed: u64,
    pub op_count: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NondeterminismTape {
    pub entries: Vec<TapeEpochEntry>,
}

impl NondeterminismTape {
    pub fn generate_deterministic(max_epoch: u32) -> Self {
        let mut entries = Vec::with_capacity((max_epoch + 1) as usize);
        let mut s = 0x5EED_CAFE_BAAD_F00Du64;
        for ep in 0..=max_epoch {
            s = s.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            entries.push(TapeEpochEntry {
                epoch: ep,
                logical_timestamp_us: 1_750_000_000_000_000u64 + (ep as u64) * 25_000,
                rng_seed: s ^ ((ep as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)),
                op_count: 96,
            });
        }
        Self { entries }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RewindCheckpointManifest {
    pub ckpt_id: u32,
    pub completed_epoch: u32,
    pub image_base: u64,
    pub primary_handler_rva: u64,
    pub secondary_handler_rva: u64,
    pub bug_fn_rva: u64,
    pub dirty_pages_captured: usize,
    pub arena_base: u64,
    pub page_digests: Vec<[u8; 32]>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RewindCrashTelemetry {
    pub pid: u32,
    pub crash_epoch: u32,
    pub exception_code: u32,
    pub faulting_rip: u64,
    pub fault_target_va: u64,
    pub corrupted_slot_index: usize,
    pub corrupted_field_va: u64,
    pub observed_bad_pointer: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StaticBisectResult {
    pub total_checkpoints: usize,
    pub probes_executed: usize,
    pub probed_checkpoint_ids: Vec<u32>,
    pub last_good_ckpt: u32,
    pub first_bad_ckpt: u32,
    pub bad_pointer_in_first_bad: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WatchpointPinpointReport {
    pub pid: u32,
    pub replayed_from_ckpt: u32,
    pub trapped_in_epoch: u32,
    pub watchpoint_address: u64,
    pub dr7_mask: u64,
    pub watchpoint_hits_total: u64,
    pub benign_writes_skipped: u64,
    pub corrupting_post_store_rip: u64,
    pub corrupting_rva: u64,
    pub expected_bug_fn_rva: u64,
    pub rva_offset_within_bug_fn: u64,
    pub unwound_callstack_rvas: Vec<u64>,
    pub observed_written_value: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CounterfactualRepairReport {
    pub pid: u32,
    pub branched_from_ckpt: u32,
    pub start_epoch: u32,
    pub completed_epoch: u32,
    pub watchpoint_intercepts: u64,
    pub live_repairs_applied: u64,
    pub survived_former_crash_epoch: bool,
    pub target_slot_final_balance: i64,
    pub final_arena_blake3_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RewindPipelineMetrics {
    pub crash_exit_code: u32,
    pub crash_epoch: u32,
    pub rolling_checkpoints_recorded: usize,
    pub avg_dirty_pages_per_delta_ckpt: f64,
    pub arena_total_pages: usize,
    pub static_bisect: StaticBisectResult,
    pub hardware_watchpoint: WatchpointPinpointReport,
    pub counterfactual_repair: CounterfactualRepairReport,
}

pub fn suppress_wer_dialogs() {
    unsafe {
        let _ = SetErrorMode(0x0001 | 0x0002);
    }
}

pub fn current_exe_image_base() -> Result<u64> {
    let hmod = unsafe { GetModuleHandleW(PCWSTR::null())? };
    Ok(hmod.0 as usize as u64)
}

pub extern "C" fn valid_slot_commit_primary(slot: *mut TransactionSlot, delta: i64) -> i64 {
    unsafe {
        let prev = read_volatile(&(*slot).balance);
        let next = prev.wrapping_add(delta);
        write_volatile(&mut (*slot).balance, next);
        let seq = read_volatile(&(*slot).seq).wrapping_add(1);
        write_volatile(&mut (*slot).seq, seq);
        write_volatile(
            &mut (*slot).checksum,
            (next as u64) ^ seq.wrapping_mul(0x9E37_79B9_7F4A_7C15),
        );
        next
    }
}

pub extern "C" fn valid_slot_commit_secondary(slot: *mut TransactionSlot, delta: i64) -> i64 {
    unsafe {
        let prev = read_volatile(&(*slot).balance);
        let next = prev.wrapping_add(delta.wrapping_mul(2));
        write_volatile(&mut (*slot).balance, next);
        let seq = read_volatile(&(*slot).seq).wrapping_add(1);
        write_volatile(&mut (*slot).seq, seq);
        write_volatile(
            &mut (*slot).checksum,
            (next as u64) ^ seq.wrapping_mul(0xBF58_476D_1CE4_E5B9),
        );
        next
    }
}

#[inline(never)]
pub extern "C" fn latent_wild_pointer_bug_site(slot: *mut TransactionSlot, rogue_ptr: u64) {
    unsafe {
        write_volatile(&mut (*slot).handler_va, rogue_ptr);
        std::sync::atomic::compiler_fence(Ordering::SeqCst);
    }
}

pub struct WriteWatchArena {
    pub base: *mut u8,
}

unsafe impl Send for WriteWatchArena {}
unsafe impl Sync for WriteWatchArena {}

impl WriteWatchArena {
    pub fn allocate_fixed() -> Result<Self> {
        let ptr = unsafe {
            VirtualAlloc(
                Some(REWIND_ARENA_BASE as usize as *const c_void),
                REWIND_ARENA_BYTES,
                VIRTUAL_ALLOCATION_TYPE(MEM_RESERVE_COMMIT_WRITE_WATCH),
                PAGE_READWRITE,
            )
        };
        if ptr.is_null() || (ptr as u64) != REWIND_ARENA_BASE {
            if !ptr.is_null() {
                unsafe {
                    let _ = VirtualFree(ptr, 0, MEM_RELEASE);
                }
            }
            bail!("failed allocating MEM_WRITE_WATCH arena at 0x{REWIND_ARENA_BASE:x}");
        }
        Ok(Self {
            base: ptr as *mut u8,
        })
    }

    pub fn slot_ptr(&self, idx: usize) -> *mut TransactionSlot {
        assert!(idx < SLOT_COUNT);
        unsafe { (self.base as *mut TransactionSlot).add(idx) }
    }

    pub fn handler_field_va(idx: usize) -> u64 {
        REWIND_ARENA_BASE
            + (idx * std::mem::size_of::<TransactionSlot>()) as u64
            + std::mem::offset_of!(TransactionSlot, handler_va) as u64
    }

    pub fn initialize_genesis(&self, primary_fn_va: u64) -> Result<()> {
        for idx in 0..SLOT_COUNT {
            let sp = self.slot_ptr(idx);
            let slot = TransactionSlot {
                epoch: 0,
                seq: 0,
                balance: (idx as i64) * 10,
                handler_va: primary_fn_va,
                aux_a: idx as u64,
                aux_b: 0xA5A5_5A5A_0000_0000 | (idx as u64),
                checksum: ((idx as u64) * 10) ^ 0x1234_5678_9ABC_DEF0,
                flags: 1,
            };
            unsafe {
                write_volatile(sp, slot);
            }
        }
        Ok(())
    }

    pub fn capture_checkpoint(
        &self,
        ckpt_id: u32,
        completed_epoch: u32,
        store: &ChunkStore,
        parent: Option<&RewindCheckpointManifest>,
    ) -> Result<RewindCheckpointManifest> {
        let img_base = current_exe_image_base()?;
        let prim_rva = (valid_slot_commit_primary as *const () as usize as u64) - img_base;
        let sec_rva = (valid_slot_commit_secondary as *const () as usize as u64) - img_base;
        let bug_rva = (latent_wild_pointer_bug_site as *const () as usize as u64) - img_base;

        let mut digests = if let Some(p) = parent {
            p.page_digests.clone()
        } else {
            vec![[0u8; 32]; REWIND_ARENA_PAGES]
        };

        let dirty_captured = if parent.is_none() {
            for pi in 0..REWIND_ARENA_PAGES {
                let slice = unsafe {
                    std::slice::from_raw_parts(
                        self.base.add(pi * REWIND_PAGE_BYTES),
                        REWIND_PAGE_BYTES,
                    )
                };
                let (d, _) = store.put_chunk(slice)?;
                digests[pi] = d;
            }
            let rc = unsafe { ResetWriteWatch(self.base as *const c_void, REWIND_ARENA_BYTES) };
            if rc != 0 {
                bail!("ResetWriteWatch failed with {rc}");
            }
            REWIND_ARENA_PAGES
        } else {
            let mut addrs: Vec<*mut c_void> = vec![null_mut(); REWIND_ARENA_PAGES + 16];
            let mut count = addrs.len();
            let mut gran = 0u32;
            let rc = unsafe {
                GetWriteWatch(
                    WRITE_WATCH_FLAG_RESET_RAW,
                    self.base as *const c_void,
                    REWIND_ARENA_BYTES,
                    addrs.as_mut_ptr(),
                    &mut count,
                    &mut gran,
                )
            };
            if rc != 0 {
                bail!("GetWriteWatch failed with {rc}");
            }
            for &addr in &addrs[..count] {
                let off = (addr as u64).saturating_sub(REWIND_ARENA_BASE) as usize;
                let pi = off / REWIND_PAGE_BYTES;
                if pi >= REWIND_ARENA_PAGES {
                    bail!("GetWriteWatch returned out-of-range page 0x{:x}", addr as usize);
                }
                let slice = unsafe {
                    std::slice::from_raw_parts(
                        self.base.add(pi * REWIND_PAGE_BYTES),
                        REWIND_PAGE_BYTES,
                    )
                };
                let (d, _) = store.put_chunk(slice)?;
                digests[pi] = d;
            }
            count
        };

        Ok(RewindCheckpointManifest {
            ckpt_id,
            completed_epoch,
            image_base: img_base,
            primary_handler_rva: prim_rva,
            secondary_handler_rva: sec_rva,
            bug_fn_rva: bug_rva,
            dirty_pages_captured: dirty_captured,
            arena_base: REWIND_ARENA_BASE,
            page_digests: digests,
        })
    }

    pub fn restore_from_checkpoint(
        &self,
        manifest: &RewindCheckpointManifest,
        store: &ChunkStore,
    ) -> Result<()> {
        if manifest.page_digests.len() != REWIND_ARENA_PAGES {
            bail!("checkpoint page table size mismatch");
        }
        for (pi, digest) in manifest.page_digests.iter().enumerate() {
            let page = store.get_chunk_verified(digest, REWIND_PAGE_BYTES as u32)?;
            unsafe {
                copy_nonoverlapping(
                    page.as_ptr(),
                    self.base.add(pi * REWIND_PAGE_BYTES),
                    REWIND_PAGE_BYTES,
                );
            }
        }
        let cur_base = current_exe_image_base()?;
        if cur_base != manifest.image_base {
            let old_prim = manifest.image_base + manifest.primary_handler_rva;
            let old_sec = manifest.image_base + manifest.secondary_handler_rva;
            let new_prim = cur_base + manifest.primary_handler_rva;
            let new_sec = cur_base + manifest.secondary_handler_rva;
            for idx in 0..SLOT_COUNT {
                let sp = self.slot_ptr(idx);
                let hv = unsafe { read_volatile(&(*sp).handler_va) };
                if hv == old_prim {
                    unsafe { write_volatile(&mut (*sp).handler_va, new_prim) };
                } else if hv == old_sec {
                    unsafe { write_volatile(&mut (*sp).handler_va, new_sec) };
                }
            }
        }
        let _ = unsafe { ResetWriteWatch(self.base as *const c_void, REWIND_ARENA_BYTES) };
        Ok(())
    }

    pub fn compute_ledger_digest_excluding_ptrs(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        for idx in 0..SLOT_COUNT {
            let sp = self.slot_ptr(idx);
            let slot = unsafe { read_volatile(sp) };
            hasher.update(&slot.epoch.to_le_bytes());
            hasher.update(&slot.seq.to_le_bytes());
            hasher.update(&slot.balance.to_le_bytes());
            hasher.update(&slot.aux_a.to_le_bytes());
            hasher.update(&slot.aux_b.to_le_bytes());
            hasher.update(&slot.checksum.to_le_bytes());
            hasher.update(&slot.flags.to_le_bytes());
        }
        *hasher.finalize().as_bytes()
    }
}

impl Drop for WriteWatchArena {
    fn drop(&mut self) {
        if !self.base.is_null() {
            unsafe {
                let _ = VirtualFree(self.base as *mut c_void, 0, MEM_RELEASE);
            }
        }
    }
}

#[inline(never)]
pub fn execute_epoch_step(
    arena: &WriteWatchArena,
    tape_entry: &TapeEpochEntry,
    inject_bug: bool,
) {
    let ep = tape_entry.epoch;
    let mut rng = tape_entry.rng_seed;
    let prim_va = valid_slot_commit_primary as *const () as usize as u64;
    let sec_va = valid_slot_commit_secondary as *const () as usize as u64;

    for op in 0..tape_entry.op_count {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        let slot_idx = ((rng as usize) % (SLOT_COUNT - 16)) + 8;
        if slot_idx == TARGET_CORRUPT_SLOT {
            continue;
        }
        let sp = arena.slot_ptr(slot_idx);
        let delta = ((rng & 0xFF) as i64) - 120 + (op as i64);
        unsafe {
            write_volatile(&mut (*sp).epoch, ep as u64);
            write_volatile(
                &mut (*sp).aux_b,
                tape_entry.logical_timestamp_us ^ (op as u64),
            );
            let fn_va = read_volatile(&(*sp).handler_va);
            let f: extern "C" fn(*mut TransactionSlot, i64) -> i64 =
                std::mem::transmute(fn_va as usize);
            let _ = f(sp, delta);
        }
    }

    if ep == BUG_TRIGGER_EPOCH {
        let target_sp = arena.slot_ptr(TARGET_CORRUPT_SLOT);
        unsafe {
            write_volatile(&mut (*target_sp).epoch, ep as u64);
            write_volatile(&mut (*target_sp).handler_va, sec_va);
            write_volatile(&mut (*target_sp).handler_va, prim_va);
        }
        if inject_bug {
            latent_wild_pointer_bug_site(target_sp, CORRUPTED_HANDLER_PTR);
        }
    }

    if ep > 0 && ep % 5 == 0 {
        dispatch_settlement_sweep(arena, ep);
    }
}

#[inline(never)]
fn dispatch_settlement_sweep(arena: &WriteWatchArena, ep: u32) {
    let anchors = [17usize, 257, 1024, TARGET_CORRUPT_SLOT, 2048, 4099];
    for &idx in &anchors {
        let sp = arena.slot_ptr(idx);
        unsafe {
            write_volatile(&mut (*sp).epoch, ep as u64);
            let fn_va = read_volatile(&(*sp).handler_va);
            let handler: extern "C" fn(*mut TransactionSlot, i64) -> i64 =
                std::mem::transmute(fn_va as usize);
            let _ = handler(sp, 500 + (ep as i64));
        }
    }
}

pub fn checkpoint_manifest_path(dir: &Path, ckpt_id: u32) -> PathBuf {
    dir.join(format!("ckpt_{ckpt_id:03}.json"))
}

pub fn inspect_slot_handler_in_checkpoint(
    manifest: &RewindCheckpointManifest,
    store: &ChunkStore,
    slot_idx: usize,
) -> Result<u64> {
    let byte_off = slot_idx * std::mem::size_of::<TransactionSlot>()
        + std::mem::offset_of!(TransactionSlot, handler_va);
    let page_idx = byte_off / REWIND_PAGE_BYTES;
    let in_page_off = byte_off % REWIND_PAGE_BYTES;
    let digest = manifest
        .page_digests
        .get(page_idx)
        .context("slot page index out of bounds")?;
    let page = store.get_chunk_verified(digest, REWIND_PAGE_BYTES as u32)?;
    let mut raw = [0u8; 8];
    raw.copy_from_slice(&page[in_page_off..in_page_off + 8]);
    Ok(u64::from_le_bytes(raw))
}

pub fn is_valid_handler_in_manifest(manifest: &RewindCheckpointManifest, ptr_val: u64) -> bool {
    let p1 = manifest.image_base + manifest.primary_handler_rva;
    let p2 = manifest.image_base + manifest.secondary_handler_rva;
    ptr_val == p1 || ptr_val == p2
}

pub fn bisect_corrupting_interval(
    ckpt_dir: &Path,
    store: &ChunkStore,
    max_ckpt_id: u32,
    slot_idx: usize,
) -> Result<StaticBisectResult> {
    let total = (max_ckpt_id + 1) as usize;
    let mut lo = 0u32;
    let mut hi = max_ckpt_id;
    let mut probed = Vec::new();

    let m_lo: RewindCheckpointManifest =
        serde_json::from_slice(&fs::read(checkpoint_manifest_path(ckpt_dir, lo))?)?;
    let v_lo = inspect_slot_handler_in_checkpoint(&m_lo, store, slot_idx)?;
    if !is_valid_handler_in_manifest(&m_lo, v_lo) {
        bail!("genesis checkpoint C_0 already contains invalid handler 0x{v_lo:x}");
    }

    let m_hi: RewindCheckpointManifest =
        serde_json::from_slice(&fs::read(checkpoint_manifest_path(ckpt_dir, hi))?)?;
    let v_hi = inspect_slot_handler_in_checkpoint(&m_hi, store, slot_idx)?;
    if is_valid_handler_in_manifest(&m_hi, v_hi) {
        bail!("final checkpoint C_{hi} did not capture latent pointer corruption");
    }

    while hi - lo > 1 {
        let mid = lo + (hi - lo) / 2;
        probed.push(mid);
        let m_mid: RewindCheckpointManifest =
            serde_json::from_slice(&fs::read(checkpoint_manifest_path(ckpt_dir, mid))?)?;
        let v_mid = inspect_slot_handler_in_checkpoint(&m_mid, store, slot_idx)?;
        if is_valid_handler_in_manifest(&m_mid, v_mid) {
            lo = mid;
        } else {
            hi = mid;
        }
    }

    let m_bad: RewindCheckpointManifest =
        serde_json::from_slice(&fs::read(checkpoint_manifest_path(ckpt_dir, hi))?)?;
    let bad_val = inspect_slot_handler_in_checkpoint(&m_bad, store, slot_idx)?;

    Ok(StaticBisectResult {
        total_checkpoints: total,
        probes_executed: probed.len(),
        probed_checkpoint_ids: probed,
        last_good_ckpt: lo,
        first_bad_ckpt: hi,
        bad_pointer_in_first_bad: bad_val,
    })
}

pub struct CrashRecorderState {
    pub current_epoch: AtomicU32,
    pub out_path: PathBuf,
}

static ACTIVE_CRASH_RECORDER: AtomicPtr<CrashRecorderState> = AtomicPtr::new(null_mut());

unsafe extern "system" fn crash_telemetry_veh(ep: *mut EXCEPTION_POINTERS) -> i32 {
    if ep.is_null() {
        return 0;
    }
    let rec = (*ep).ExceptionRecord;
    let ctx = (*ep).ContextRecord;
    if rec.is_null() || ctx.is_null() {
        return 0;
    }
    let code = (*rec).ExceptionCode.0 as u32;
    if code != EXCEPTION_ACCESS_VIOLATION_CODE {
        return 0;
    }
    let st_ptr = ACTIVE_CRASH_RECORDER.swap(null_mut(), Ordering::AcqRel);
    if st_ptr.is_null() {
        return 0;
    }
    let st = &*st_ptr;
    let fault_target = if (*rec).NumberParameters >= 2 {
        (*rec).ExceptionInformation[1] as u64
    } else {
        (*ctx).Rip
    };
    let field_va = WriteWatchArena::handler_field_va(TARGET_CORRUPT_SLOT);
    let observed = read_volatile(field_va as *const u64);
    let report = RewindCrashTelemetry {
        pid: std::process::id(),
        crash_epoch: st.current_epoch.load(Ordering::Acquire),
        exception_code: code,
        faulting_rip: (*ctx).Rip,
        fault_target_va: fault_target,
        corrupted_slot_index: TARGET_CORRUPT_SLOT,
        corrupted_field_va: field_va,
        observed_bad_pointer: observed,
    };
    if let Ok(bytes) = serde_json::to_vec_pretty(&report) {
        let _ = fs::write(&st.out_path, bytes);
    }
    0
}

pub struct InstalledCrashRecorder {
    _state: Box<CrashRecorderState>,
    cookie: *mut c_void,
}

impl InstalledCrashRecorder {
    pub fn install(out_path: PathBuf) -> Result<Self> {
        let mut boxed = Box::new(CrashRecorderState {
            current_epoch: AtomicU32::new(0),
            out_path,
        });
        let ptr: *mut CrashRecorderState = &mut *boxed;
        ACTIVE_CRASH_RECORDER.store(ptr, Ordering::Release);
        let cookie = unsafe { AddVectoredExceptionHandler(1, Some(crash_telemetry_veh)) };
        if cookie.is_null() {
            ACTIVE_CRASH_RECORDER.store(null_mut(), Ordering::Release);
            bail!("AddVectoredExceptionHandler(crash_telemetry_veh) failed");
        }
        Ok(Self {
            _state: boxed,
            cookie,
        })
    }

    pub fn set_epoch(&self, epoch: u32) {
        self._state.current_epoch.store(epoch, Ordering::Release);
    }
}

impl Drop for InstalledCrashRecorder {
    fn drop(&mut self) {
        ACTIVE_CRASH_RECORDER.store(null_mut(), Ordering::Release);
        if !self.cookie.is_null() {
            unsafe {
                let _ = RemoveVectoredExceptionHandler(self.cookie);
            }
        }
    }
}

pub struct HardwareWatchpointContext {
    pub watched_va: u64,
    pub image_base: u64,
    pub repair_value: Option<u64>,
    pub current_epoch: AtomicU32,
    pub total_hits: AtomicU64,
    pub benign_skips: AtomicU64,
    pub repairs_applied: AtomicU64,
    pub trapped_flag: AtomicBool,
    pub trapped_epoch: AtomicU32,
    pub trapped_rip: AtomicU64,
    pub trapped_bad_val: AtomicU64,
    pub unwound_rvas: std::sync::Mutex<Vec<u64>>,
}

static ACTIVE_WATCHPOINT: AtomicPtr<HardwareWatchpointContext> = AtomicPtr::new(null_mut());

unsafe fn unwind_rvas_from_context(initial: &CONTEXT, mod_base: u64, max_frames: usize) -> Vec<u64> {
    let mut copy = AlignedContext(initial.clone());
    let mut out = Vec::with_capacity(max_frames);
    for _ in 0..max_frames {
        let pc = copy.0.Rip;
        if pc == 0 {
            break;
        }
        let mut fn_img_base = 0u64;
        let entry = RtlLookupFunctionEntry(pc, &mut fn_img_base, null_mut());
        if fn_img_base == mod_base && pc >= mod_base {
            out.push(pc - mod_base);
        } else if pc >= mod_base && pc < mod_base + 0x0400_0000 {
            out.push(pc - mod_base);
        }
        if entry.is_null() {
            if copy.0.Rsp == 0 {
                break;
            }
            copy.0.Rip = *(copy.0.Rsp as *const u64);
            copy.0.Rsp = copy.0.Rsp.wrapping_add(8);
        } else {
            let mut handler_data: *mut c_void = null_mut();
            let mut establisher = 0u64;
            let _ = RtlVirtualUnwind(
                0,
                fn_img_base,
                pc,
                entry,
                &mut copy.0,
                &mut handler_data,
                &mut establisher,
                null_mut(),
            );
        }
    }
    out
}

unsafe extern "system" fn hardware_watchpoint_veh(ep: *mut EXCEPTION_POINTERS) -> i32 {
    if ep.is_null() {
        return 0;
    }
    let rec = (*ep).ExceptionRecord;
    let ctx = (*ep).ContextRecord;
    if rec.is_null() || ctx.is_null() {
        return 0;
    }
    if ((*rec).ExceptionCode.0 as u32) != EXCEPTION_SINGLE_STEP_CODE {
        return 0;
    }
    let wp_ptr = ACTIVE_WATCHPOINT.load(Ordering::Acquire);
    if wp_ptr.is_null() {
        return 0;
    }
    if ((*ctx).Dr6 & 0x1) == 0 {
        return 0;
    }
    let wp = &*wp_ptr;
    wp.total_hits.fetch_add(1, Ordering::AcqRel);
    let current_val = read_volatile(wp.watched_va as *const u64);

    let prim_va = valid_slot_commit_primary as *const () as usize as u64;
    let sec_va = valid_slot_commit_secondary as *const () as usize as u64;
    if current_val == prim_va || current_val == sec_va {
        wp.benign_skips.fetch_add(1, Ordering::AcqRel);
        (*ctx).Dr6 = 0;
        (*ctx).EFlags |= 0x1_0000;
        return -1;
    }

    wp.trapped_epoch
        .store(wp.current_epoch.load(Ordering::Acquire), Ordering::Release);
    wp.trapped_rip.store((*ctx).Rip, Ordering::Release);
    wp.trapped_bad_val.store(current_val, Ordering::Release);
    let rvas = unwind_rvas_from_context(&*ctx, wp.image_base, 8);
    if let Ok(mut guard) = wp.unwound_rvas.lock() {
        *guard = rvas;
    }
    wp.trapped_flag.store(true, Ordering::Release);

    if let Some(good_ptr) = wp.repair_value {
        write_volatile(wp.watched_va as *mut u64, good_ptr);
        wp.repairs_applied.fetch_add(1, Ordering::AcqRel);
        (*ctx).Dr6 = 0;
        (*ctx).EFlags |= 0x1_0000;
        return -1;
    }

    (*ctx).Dr0 = 0;
    (*ctx).Dr6 = 0;
    (*ctx).Dr7 = 0;
    (*ctx).EFlags |= 0x1_0000;
    -1
}

pub fn run_on_watchpoint_armed_thread<F, R>(
    watched_va: u64,
    repair_value: Option<u64>,
    f: F,
) -> Result<(R, Box<HardwareWatchpointContext>)>
where
    F: FnOnce(&HardwareWatchpointContext) -> Result<R> + Send,
    R: Send,
{
    let img_base = current_exe_image_base()?;
    let mut ctx_box = Box::new(HardwareWatchpointContext {
        watched_va,
        image_base: img_base,
        repair_value,
        current_epoch: AtomicU32::new(0),
        total_hits: AtomicU64::new(0),
        benign_skips: AtomicU64::new(0),
        repairs_applied: AtomicU64::new(0),
        trapped_flag: AtomicBool::new(false),
        trapped_epoch: AtomicU32::new(0),
        trapped_rip: AtomicU64::new(0),
        trapped_bad_val: AtomicU64::new(0),
        unwound_rvas: std::sync::Mutex::new(Vec::new()),
    });
    let raw_wp: *mut HardwareWatchpointContext = &mut *ctx_box;
    ACTIVE_WATCHPOINT.store(raw_wp, Ordering::Release);

    let cookie = unsafe { AddVectoredExceptionHandler(1, Some(hardware_watchpoint_veh)) };
    if cookie.is_null() {
        ACTIVE_WATCHPOINT.store(null_mut(), Ordering::Release);
        bail!("AddVectoredExceptionHandler(hardware_watchpoint_veh) failed");
    }

    let worker_tid = AtomicU32::new(0);
    let armed_go = AtomicBool::new(false);
    let arm_failed = AtomicBool::new(false);

    let run_res: Result<R> = std::thread::scope(|s| {
        let wp_ref: &HardwareWatchpointContext = unsafe { &*(raw_wp as *const _) };
        let tid_ref = &worker_tid;
        let go_ref = &armed_go;
        let fail_ref = &arm_failed;

        let jh = s.spawn(move || -> Result<R> {
            let tid = unsafe { GetCurrentThreadId() };
            tid_ref.store(tid, Ordering::Release);
            while !go_ref.load(Ordering::Acquire) {
                if fail_ref.load(Ordering::Acquire) {
                    bail!("parent thread failed arming x64 debug watchpoint");
                }
                std::hint::spin_loop();
            }
            f(wp_ref)
        });

        let mut tid = 0u32;
        while tid == 0 {
            tid = worker_tid.load(Ordering::Acquire);
            std::hint::spin_loop();
        }

        unsafe {
            let h_th = OpenThread(THREAD_WATCHPOINT_ACCESS, 0, tid);
            if h_th.is_null() {
                arm_failed.store(true, Ordering::Release);
                bail!("OpenThread({tid}) failed");
            }
            if SuspendThread(h_th) == u32::MAX {
                let _ = CloseHandle(h_th);
                arm_failed.store(true, Ordering::Release);
                bail!("SuspendThread({tid}) failed");
            }
            let mut tctx = AlignedContext(std::mem::zeroed());
            tctx.0.ContextFlags = CONTEXT_FLAGS(CONTEXT_DEBUG_REGISTERS_AMD64_RAW);
            if GetThreadContext(h_th, &mut tctx.0) == 0 {
                let _ = ResumeThread(h_th);
                let _ = CloseHandle(h_th);
                arm_failed.store(true, Ordering::Release);
                bail!("GetThreadContext(CONTEXT_DEBUG_REGISTERS) failed");
            }
            tctx.0.Dr0 = watched_va;
            tctx.0.Dr1 = 0;
            tctx.0.Dr2 = 0;
            tctx.0.Dr3 = 0;
            tctx.0.Dr6 = 0;
            tctx.0.Dr7 = DR7_LOCAL_DR0_WRITE_8B;
            if SetThreadContext(h_th, &tctx.0) == 0 {
                let _ = ResumeThread(h_th);
                let _ = CloseHandle(h_th);
                arm_failed.store(true, Ordering::Release);
                bail!("SetThreadContext(Dr0=0x{watched_va:x}, Dr7=0x{DR7_LOCAL_DR0_WRITE_8B:x}) failed");
            }
            armed_go.store(true, Ordering::Release);
            let _ = ResumeThread(h_th);
            let _ = CloseHandle(h_th);
        }

        jh.join()
            .map_err(|_| anyhow::anyhow!("watchpoint worker thread panicked"))?
    });

    ACTIVE_WATCHPOINT.store(null_mut(), Ordering::Release);
    unsafe {
        let _ = RemoveVectoredExceptionHandler(cookie);
    }

    let val = run_res?;
    Ok((val, ctx_box))
}

fn find_rewind_worker_exe() -> Result<PathBuf> {
    let cur = std::env::current_exe()?;
    let dir = cur.parent().context("missing exe dir")?;
    let direct = dir.join("exp-rewind-worker.exe");
    if direct.exists() {
        return Ok(direct);
    }
    if let Some(parent) = dir.parent() {
        let up = parent.join("exp-rewind-worker.exe");
        if up.exists() {
            return Ok(up);
        }
    }
    bail!("could not locate exp-rewind-worker.exe next to {}", cur.display())
}

pub fn run_time_travel_watchpoint_bisect_pipeline(
    work_dir: &Path,
) -> Result<CapabilityReceipt<RewindPipelineMetrics>> {
    let started = Instant::now();
    fs::create_dir_all(work_dir)?;
    let ckpt_dir = work_dir.join("ckpts");
    fs::create_dir_all(&ckpt_dir)?;
    let store = ChunkStore::open(&work_dir.join("store"))?;

    let tape = NondeterminismTape::generate_deterministic(FINAL_TARGET_EPOCH);
    let tape_path = work_dir.join("tape.json");
    fs::write(&tape_path, serde_json::to_vec_pretty(&tape)?)?;

    let crash_path = work_dir.join("crash_telemetry.json");
    let worker_exe = find_rewind_worker_exe()?;

    let crash_status = Command::new(&worker_exe)
        .args([
            "record-until-crash",
            ckpt_dir.to_str().unwrap(),
            store.root().to_str().unwrap(),
            tape_path.to_str().unwrap(),
            crash_path.to_str().unwrap(),
        ])
        .status()
        .context("failed spawning exp-rewind-worker record-until-crash")?;

    let raw_exit = crash_status.code().unwrap_or(0) as u32;
    if raw_exit != EXCEPTION_ACCESS_VIOLATION_CODE {
        bail!(
            "expected genuine STATUS_ACCESS_VIOLATION (0xC0000005) exit code, got 0x{raw_exit:08x}"
        );
    }
    let crash_info: RewindCrashTelemetry =
        serde_json::from_slice(&fs::read(&crash_path).context("missing crash telemetry")?)?;
    if crash_info.crash_epoch != CRASH_SETTLEMENT_EPOCH {
        bail!(
            "unexpected crash epoch {}, expected {}",
            crash_info.crash_epoch,
            CRASH_SETTLEMENT_EPOCH
        );
    }

    let max_ckpt_id = CRASH_SETTLEMENT_EPOCH - 1;
    let mut delta_dirty_sum = 0usize;
    let mut delta_cnt = 0usize;
    for cid in 1..=max_ckpt_id {
        let m: RewindCheckpointManifest =
            serde_json::from_slice(&fs::read(checkpoint_manifest_path(&ckpt_dir, cid))?)?;
        delta_dirty_sum += m.dirty_pages_captured;
        delta_cnt += 1;
    }
    let avg_dirty = (delta_dirty_sum as f64) / (delta_cnt.max(1) as f64);

    let bisect = bisect_corrupting_interval(
        &ckpt_dir,
        &store,
        max_ckpt_id,
        crash_info.corrupted_slot_index,
    )?;
    if bisect.last_good_ckpt != BUG_TRIGGER_EPOCH - 1 || bisect.first_bad_ckpt != BUG_TRIGGER_EPOCH
    {
        bail!(
            "O(log N) bisection isolated wrong interval ({}, {}), expected ({}, {})",
            bisect.last_good_ckpt,
            bisect.first_bad_ckpt,
            BUG_TRIGGER_EPOCH - 1,
            BUG_TRIGGER_EPOCH
        );
    }

    let pinpoint_path = work_dir.join("watchpoint_pinpoint.json");
    let wp_out = Command::new(&worker_exe)
        .args([
            "watchpoint-pinpoint",
            ckpt_dir.to_str().unwrap(),
            store.root().to_str().unwrap(),
            tape_path.to_str().unwrap(),
            &bisect.last_good_ckpt.to_string(),
            &bisect.first_bad_ckpt.to_string(),
            pinpoint_path.to_str().unwrap(),
        ])
        .output()
        .context("failed spawning watchpoint-pinpoint")?;
    if !wp_out.status.success() {
        bail!(
            "watchpoint-pinpoint failed: {}",
            String::from_utf8_lossy(&wp_out.stderr)
        );
    }
    let wp_report: WatchpointPinpointReport =
        serde_json::from_slice(&fs::read(&pinpoint_path)?)?;
    if wp_report.benign_writes_skipped < 2 {
        bail!(
            "expected hardware watchpoint VEH to skip >= 2 benign writes before trapping wild write, got {}",
            wp_report.benign_writes_skipped
        );
    }
    if wp_report.rva_offset_within_bug_fn > 0x80 {
        bail!(
            "trapped RVA 0x{:x} outside latent_wild_pointer_bug_site RVA 0x{:x} (offset 0x{:x})",
            wp_report.corrupting_rva,
            wp_report.expected_bug_fn_rva,
            wp_report.rva_offset_within_bug_fn
        );
    }
    if wp_report.unwound_callstack_rvas.len() < 2 {
        bail!("expected .pdata RtlVirtualUnwind callstack with >= 2 frames");
    }

    let repair_path = work_dir.join("counterfactual_repair.json");
    let rep_out = Command::new(&worker_exe)
        .args([
            "counterfactual-repair",
            ckpt_dir.to_str().unwrap(),
            store.root().to_str().unwrap(),
            tape_path.to_str().unwrap(),
            &bisect.last_good_ckpt.to_string(),
            &FINAL_TARGET_EPOCH.to_string(),
            repair_path.to_str().unwrap(),
        ])
        .output()
        .context("failed spawning counterfactual-repair")?;
    if !rep_out.status.success() {
        bail!(
            "counterfactual-repair failed: {}",
            String::from_utf8_lossy(&rep_out.stderr)
        );
    }
    let rep_report: CounterfactualRepairReport =
        serde_json::from_slice(&fs::read(&repair_path)?)?;
    if !rep_report.survived_former_crash_epoch || rep_report.live_repairs_applied != 1 {
        bail!("counterfactual live repair validation failed: {rep_report:?}");
    }

    let clean_ref_path = work_dir.join("clean_reference_digest.txt");
    let ref_out = Command::new(&worker_exe)
        .args([
            "clean-reference",
            tape_path.to_str().unwrap(),
            &FINAL_TARGET_EPOCH.to_string(),
            clean_ref_path.to_str().unwrap(),
        ])
        .output()
        .context("failed spawning clean-reference")?;
    if !ref_out.status.success() {
        bail!(
            "clean-reference failed: {}",
            String::from_utf8_lossy(&ref_out.stderr)
        );
    }
    let expected_hex = fs::read_to_string(&clean_ref_path)?;
    if rep_report.final_arena_blake3_hex != expected_hex.trim() {
        bail!(
            "repaired counterfactual ledger digest {} diverged from clean reference {}",
            rep_report.final_arena_blake3_hex,
            expected_hex.trim()
        );
    }

    let dest_pids = vec![wp_report.pid, rep_report.pid];
    let receipt = CapabilityReceipt {
        capability: "time-travel-hardware-watchpoint-bisect-and-repair".to_string(),
        status: FidelityStatus::Verified,
        source_pid: crash_info.pid,
        source_terminated: true,
        destination_pids: dest_pids,
        elapsed_ms: started.elapsed().as_millis() as u64,
        unsupported_reasons: Vec::new(),
        fallbacks: Vec::new(),
        details: RewindPipelineMetrics {
            crash_exit_code: raw_exit,
            crash_epoch: crash_info.crash_epoch,
            rolling_checkpoints_recorded: bisect.total_checkpoints,
            avg_dirty_pages_per_delta_ckpt: avg_dirty,
            arena_total_pages: REWIND_ARENA_PAGES,
            static_bisect: bisect,
            hardware_watchpoint: wp_report,
            counterfactual_repair: rep_report,
        },
    };
    fs::write(
        work_dir.join("rewind_receipt.json"),
        serde_json::to_vec_pretty(&receipt)?,
    )?;
    Ok(receipt)
}

pub fn run_rewind_tampered_page_negative_test(work_dir: &Path) -> Result<bool> {
    fs::create_dir_all(work_dir)?;
    let store = ChunkStore::open(&work_dir.join("neg_store"))?;
    let arena = WriteWatchArena::allocate_fixed()?;
    arena.initialize_genesis(valid_slot_commit_primary as *const () as usize as u64)?;
    let manifest = arena.capture_checkpoint(0, 0, &store, None)?;

    let target_digest = manifest.page_digests[0];
    let chunk_file = store
        .root()
        .join("chunks")
        .join(format!("{}.chk", hex_encode(&target_digest)));
    let mut bytes = fs::read(&chunk_file)?;
    bytes[24] ^= 0xFF;
    fs::write(&chunk_file, &bytes)?;

    let res = arena.restore_from_checkpoint(&manifest, &store);
    Ok(res.is_err())
}

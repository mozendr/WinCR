use crate::arena::{
    active_virtual_pid, canonical_process_cookie, lock_all_arenas_for_checkpoint,
    real_current_pid_fast, refresh_locked_arena_extents, snapshot_arena_extents,
    snapshot_frozen_heap_metadata, snapshot_live_process_heap_chunks,
    snapshot_mirror_mapped_ranges, unlock_all_arenas_after_checkpoint, ReentrancyGuard,
};
use crate::iocp::{snapshot_iocp_and_sockets, snapshot_virtual_tids};
use crate::ledger::{
    set_quiesce, snapshot_ledger, CreateThreadFn, ORIG_CREATE_THREAD,
};
use ntcr_ipc::{
    decode_frame, encode_frame, ControlRequest, ControlResponse, ProbeCrtLayout,
    RuntimeStateSnapshot,
};
use std::ffi::c_void;
use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;
use std::ptr::null_mut;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use windows::core::{s, w, PCWSTR};
use windows::Win32::Foundation::{CloseHandle, ERROR_PIPE_CONNECTED, GetLastError, HANDLE, HMODULE};
use windows::Win32::Storage::FileSystem::{
    FlushFileBuffers, ReadFile, WriteFile, PIPE_ACCESS_DUPLEX,
};
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows::Win32::System::Memory::{
    VirtualQuery, MEMORY_BASIC_INFORMATION, MEM_COMMIT, PAGE_READONLY, PAGE_READWRITE,
    PAGE_WRITECOPY,
};
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, CreatePipe, DisconnectNamedPipe, PIPE_READMODE_BYTE,
    PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};
use windows::Win32::System::Threading::{
    GetCurrentThread, GetCurrentThreadId, SetThreadPriority, THREAD_PRIORITY_ABOVE_NORMAL,
};

static CONTROL_TID: AtomicU32 = AtomicU32::new(0);

#[inline]
pub fn current_control_tid() -> u32 {
    CONTROL_TID.load(Ordering::Acquire)
}
static CONTROL_READY: AtomicBool = AtomicBool::new(false);
static CHECKPOINT_PREPARED: AtomicBool = AtomicBool::new(false);
static WRITE_WATCH_EPOCH: AtomicU64 = AtomicU64::new(0);
static SAVED_PRE_CKPT_EPOCH: AtomicU64 = AtomicU64::new(0);
static CTL_PIPE_SLOT_A: AtomicU64 = AtomicU64::new(0);
static CTL_PIPE_SLOT_B: AtomicU64 = AtomicU64::new(0);
static CACHED_CRT_LAYOUTS: Mutex<Vec<(usize, ProbeCrtLayout)>> = Mutex::new(Vec::new());

type OpenOsfHandleFn = unsafe extern "C" fn(isize, i32) -> i32;
type CloseFdFn = unsafe extern "C" fn(i32) -> i32;
type SetThreadInvParamFn = unsafe extern "C" fn(*const c_void) -> *const c_void;

unsafe extern "C" fn silent_invalid_param(
    _expr: *const u16,
    _func: *const u16,
    _file: *const u16,
    _line: u32,
    _reserved: usize,
) {
}

unsafe fn is_readable_range(addr: usize, len: usize) -> bool {
    if addr < 0x10000 || (addr >> 47) != 0 {
        return false;
    }
    let mut mbi: MEMORY_BASIC_INFORMATION = std::mem::zeroed();
    if VirtualQuery(
        Some(addr as *const c_void),
        &mut mbi,
        size_of::<MEMORY_BASIC_INFORMATION>(),
    ) == 0
    {
        return false;
    }
    let ok_prot = PAGE_READONLY.0 | PAGE_READWRITE.0 | PAGE_WRITECOPY.0 | 0x20 | 0x40 | 0x80;
    if mbi.State != MEM_COMMIT
        || (mbi.Protect.0 & (0x01 | 0x100)) != 0
        || (mbi.Protect.0 & ok_prot) == 0
    {
        return false;
    }
    let reg_end = (mbi.BaseAddress as usize).saturating_add(mbi.RegionSize);
    addr.saturating_add(len) <= reg_end
}

unsafe fn pe_writable_data_sections(mod_base: usize) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    if mod_base == 0 || *(mod_base as *const u16) != 0x5A4D {
        return out;
    }
    let lfanew = *((mod_base + 0x3C) as *const u32) as usize;
    if lfanew == 0 || lfanew > 0x10_0000 {
        return out;
    }
    let nt = mod_base + lfanew;
    if *(nt as *const u32) != 0x0000_4550 {
        return out;
    }
    let num_sec = *((nt + 6) as *const u16) as usize;
    let opt_sz = *((nt + 20) as *const u16) as usize;
    if num_sec == 0 || num_sec > 64 {
        return out;
    }
    let sec_base = nt + 24 + opt_sz;
    for i in 0..num_sec {
        let s = sec_base + i * 40;
        let vsz = *((s + 8) as *const u32) as usize;
        let vrva = *((s + 12) as *const u32) as usize;
        let chars = *((s + 36) as *const u32);
        if (chars & 0x8000_0000) != 0 && (chars & 0x2000_0000) == 0 && vrva > 0 && vsz > 0 {
            out.push((mod_base + vrva, mod_base + vrva + vsz));
        }
    }
    out
}

unsafe fn calibrate_loaded_crt(mod_name: &str, hmod: HMODULE) -> Option<ProbeCrtLayout> {
    let open_fn_ptr = GetProcAddress(hmod, s!("_open_osfhandle"))?;
    let close_fn_ptr = GetProcAddress(hmod, s!("_close"))?;
    let open_osf: OpenOsfHandleFn = std::mem::transmute(open_fn_ptr);
    let close_fd: CloseFdFn = std::mem::transmute(close_fn_ptr);
    let set_inv = GetProcAddress(hmod, s!("_set_thread_local_invalid_parameter_handler"))
        .map(|p| std::mem::transmute::<_, SetThreadInvParamFn>(p));

    let prev_inv = set_inv.map(|f| f(silent_invalid_param as *const c_void));

    let mut pipe_r = HANDLE::default();
    let mut pipe_w = HANDLE::default();
    if CreatePipe(&mut pipe_r, &mut pipe_w, None, 4096).is_err() {
        if let (Some(f), Some(p)) = (set_inv, prev_inv) {
            let _ = f(p);
        }
        return None;
    }

    let fd_a = open_osf(pipe_r.0 as isize, 0x4008);
    if fd_a < 0 {
        let _ = CloseHandle(pipe_r);
        let _ = CloseHandle(pipe_w);
        if let (Some(f), Some(p)) = (set_inv, prev_inv) {
            let _ = f(p);
        }
        return None;
    }
    let fd_b = open_osf(pipe_w.0 as isize, 0x0080 | 0x8000);
    if fd_b < 0 {
        let _ = close_fd(fd_a);
        let _ = CloseHandle(pipe_w);
        if let (Some(f), Some(p)) = (set_inv, prev_inv) {
            let _ = f(p);
        }
        return None;
    }

    let val_a = pipe_r.0 as u64;
    let val_b = pipe_w.0 as u64;
    let sections = pe_writable_data_sections(hmod.0 as usize);
    let mut found: Option<ProbeCrtLayout> = None;
    let bits_order: [u32; 2] = if mod_name.starts_with("msvcrt") {
        [5, 6]
    } else {
        [6, 5]
    };

    'outer: for &bits in &bits_order {
        let per_block = 1usize << bits;
        let blk_a = (fd_a as usize) >> bits;
        let idx_a = (fd_a as usize) & (per_block - 1);
        let blk_b = (fd_b as usize) >> bits;
        let idx_b = (fd_b as usize) & (per_block - 1);

        for &(sec_s, sec_e) in &sections {
            let mut slot = (sec_s + 7) & !7;
            while slot + 8 <= sec_e {
                let cand_block_a = *(slot as *const usize);
                if cand_block_a >= 0x10000
                    && (cand_block_a & 7) == 0
                    && slot >= blk_a * 8
                    && is_readable_range(cand_block_a, per_block * 0x38)
                {
                    let table_va = slot - blk_a * 8;
                    if table_va >= sec_s && table_va + (blk_b + 1) * 8 <= sec_e {
                        let cand_block_b = *((table_va + blk_b * 8) as *const usize);
                        if cand_block_b >= 0x10000 && (cand_block_b & 7) == 0 {
                            for &stride in &[0x48usize, 0x40, 0x50, 0x38, 0x58] {
                                if !is_readable_range(cand_block_a, per_block * stride)
                                    || !is_readable_range(cand_block_b, per_block * stride)
                                {
                                    continue;
                                }
                                let entry_a = cand_block_a + idx_a * stride;
                                let entry_b = cand_block_b + idx_b * stride;
                                let mut off_h = 0usize;
                                while off_h + 16 <= stride {
                                    let ha = *((entry_a + off_h) as *const u64);
                                    let hb = *((entry_b + off_h) as *const u64);
                                    if ha == val_a && hb == val_b {
                                        for off_f in (off_h + 8)..(stride - 1) {
                                            let fa = *((entry_a + off_f) as *const u8);
                                            let fb = *((entry_b + off_f) as *const u8);
                                            if (fa & 0xA1) == 0xA1
                                                && (fb & 0x11) == 0x11
                                                && (fb & 0xA0) == 0
                                            {
                                                let max_blocks =
                                                    ((sec_e - table_va) / 8).min(256) as u32;
                                                let tm_cand = *((entry_b + off_f + 1) as *const u8);
                                                let off_tm = if tm_cand == 0 {
                                                    (off_f + 1) as u32
                                                } else {
                                                    u32::MAX
                                                };
                                                found = Some(ProbeCrtLayout {
                                                    crt_module: mod_name.to_string(),
                                                    pioinfo_table_va: table_va as u64,
                                                    block_bits: bits,
                                                    max_blocks: max_blocks.max(64),
                                                    stride: stride as u32,
                                                    off_osfhnd: off_h as u32,
                                                    off_osfile: off_f as u32,
                                                    off_textmode: off_tm,
                                                });
                                                break 'outer;
                                            }
                                        }
                                    }
                                    off_h += 8;
                                }
                            }
                        }
                    }
                }
                slot += 8;
            }
        }
    }

    let _ = close_fd(fd_b);
    let _ = close_fd(fd_a);
    if let (Some(f), Some(p)) = (set_inv, prev_inv) {
        let _ = f(p);
    }
    found
}

fn discover_local_crt_layouts() -> Vec<ProbeCrtLayout> {
    let _g = ReentrancyGuard::force_enter();
    let mut out = Vec::new();
    let Ok(mut cache) = CACHED_CRT_LAYOUTS.lock() else {
        return out;
    };
    let cands: [(&str, PCWSTR); 3] = [
        ("ucrtbase.dll", w!("ucrtbase.dll")),
        ("ucrtbased.dll", w!("ucrtbased.dll")),
        ("msvcrt.dll", w!("msvcrt.dll")),
    ];
    for (name, wname) in cands {
        let Ok(hmod) = (unsafe { GetModuleHandleW(wname) }) else {
            continue;
        };
        let base = hmod.0 as usize;
        if let Some((_, existing)) = cache.iter().find(|&&(b, _)| b == base) {
            out.push(existing.clone());
            continue;
        }
        if let Some(lay) = unsafe { calibrate_loaded_crt(name, hmod) } {
            cache.push((base, lay.clone()));
            out.push(lay);
        }
    }
    out
}

fn snapshot_cached_crt_layouts() -> Vec<ProbeCrtLayout> {
    let _g = ReentrancyGuard::force_enter();
    CACHED_CRT_LAYOUTS
        .lock()
        .map(|g| g.iter().map(|(_, l)| l.clone()).collect())
        .unwrap_or_default()
}

pub fn control_pipe_name(pid: u32) -> String {
    format!(r"\\.\pipe\ntcr_ctl_{pid}")
}

pub fn control_thread_id() -> u32 {
    CONTROL_TID.load(Ordering::Acquire)
}

pub unsafe fn start_control_server() {
    let _guard = ReentrancyGuard::force_enter();
    CONTROL_READY.store(false, Ordering::Release);
    CHECKPOINT_PREPARED.store(false, Ordering::Release);
    WRITE_WATCH_EPOCH.store(0, Ordering::Release);
    CTL_PIPE_SLOT_A.store(0, Ordering::Release);
    CTL_PIPE_SLOT_B.store(0, Ordering::Release);
    let mut tid = 0u32;
    let create_ptr = ORIG_CREATE_THREAD.load(Ordering::Acquire);
    let h = if !create_ptr.is_null() {
        let orig: CreateThreadFn = std::mem::transmute(create_ptr);
        orig(null_mut(), 0, Some(control_loop), null_mut(), 0, &mut tid)
    } else {
        let res = windows::Win32::System::Threading::CreateThread(
            None,
            0,
            Some(control_loop),
            None,
            windows::Win32::System::Threading::THREAD_CREATION_FLAGS(0),
            Some(&mut tid),
        );
        res.map(|h| h.0).unwrap_or(null_mut())
    };
    if !h.is_null() {
        CONTROL_TID.store(tid, Ordering::Release);
        let _ = CloseHandle(HANDLE(h));
        for _ in 0..500 {
            if CONTROL_READY.load(Ordering::Acquire) {
                break;
            }
            control_sleep_1ms();
        }
    }
}

#[inline]
unsafe fn control_sleep_1ms() {
    let mut rel_1ms: i64 = -10_000;
    let _ = crate::ledger::call_orig_nt_delay_exec(0, &mut rel_1ms);
}

fn build_snapshot(drain_iocp: bool, epoch_override: Option<u64>) -> RuntimeStateSnapshot {
    let pid = unsafe { real_current_pid_fast() };
    let vpid = active_virtual_pid();
    let (heap_arena_extents, valloc_arena_extents, extent_generations) =
        unsafe { snapshot_arena_extents() };
    let bootstrap_chunks = unsafe { snapshot_live_process_heap_chunks() };
    let (frozen_native_heaps, frozen_heap_ranges) = snapshot_frozen_heap_metadata();
    let mut excluded_mirror_ranges = snapshot_mirror_mapped_ranges();
    for rng in crate::cuda::snapshot_active_vmm_va_ranges() {
        if !excluded_mirror_ranges.contains(&rng) {
            excluded_mirror_ranges.push(rng);
        }
    }
    let crt_layouts = snapshot_cached_crt_layouts();
    let process_cookie = canonical_process_cookie();
    let (sync_objects, tracked_worker_tids) = snapshot_ledger();
    let (
        iocp_ports,
        iocp_associations,
        queued_iocp_packets,
        wait_packets,
        winsock_sockets,
        pending_accept_ex,
        pending_wsa_recv,
        named_pipes,
        mapped_section_views,
        timer_periods,
        timer_manual_reset,
    ) = snapshot_iocp_and_sockets(drain_iocp);
    let mut control_pipe_handles = Vec::with_capacity(2);
    let ca = CTL_PIPE_SLOT_A.load(Ordering::Acquire);
    let cb = CTL_PIPE_SLOT_B.load(Ordering::Acquire);
    if ca != 0 {
        control_pipe_handles.push(ca);
    }
    if cb != 0 && cb != ca {
        control_pipe_handles.push(cb);
    }
    let (
        gpu_staged_file,
        gpu_staged_payload_file,
        gpu_staged_shm_name,
        gpu_staged_shm_meta_len,
        gpu_staged_shm_payload_len,
        gpu_unsupported_reason,
    ) = crate::cuda::current_gpu_snapshot_fields();
    let (workers_parked, all_workers_quiesced) =
        crate::ledger::distinct_quiesced_workers_status();
    RuntimeStateSnapshot {
        pid,
        control_tid: CONTROL_TID.load(Ordering::Acquire),
        heap_arena_extents,
        valloc_arena_extents,
        bootstrap_chunks,
        frozen_native_heaps,
        frozen_heap_ranges,
        excluded_mirror_ranges,
        crt_layouts,
        process_cookie,
        sync_objects,
        tracked_worker_tids,
        workers_parked,
        all_workers_quiesced,
        iocp_ports,
        iocp_associations,
        queued_iocp_packets,
        wait_packets,
        winsock_sockets,
        pending_accept_ex,
        pending_wsa_recv,
        named_pipes,
        mapped_section_views,
        timer_periods,
        timer_manual_reset,
        extent_generations,
        control_pipe_handles,
        virtual_pid: vpid,
        virtual_tid_map: snapshot_virtual_tids(),
        write_watch_epoch: epoch_override
            .unwrap_or_else(|| WRITE_WATCH_EPOCH.load(Ordering::Acquire)),
        gpu_staged_file,
        gpu_staged_payload_file,
        gpu_staged_shm_name,
        gpu_staged_shm_meta_len,
        gpu_staged_shm_payload_len,
        gpu_unsupported_reason,
    }
}

unsafe extern "system" fn control_loop(_param: *mut c_void) -> u32 {
    let _guard = ReentrancyGuard::force_enter();
    let _ = SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_ABOVE_NORMAL);
    let pid = real_current_pid_fast();
    CONTROL_TID.store(GetCurrentThreadId(), Ordering::Release);
    let _ = discover_local_crt_layouts();
    let name = control_pipe_name(pid);
    let wide: Vec<u16> = std::ffi::OsStr::new(&name)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    let mut next_pipe: Option<HANDLE> = None;
    loop {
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
            control_sleep_1ms();
            continue;
        }
        CTL_PIPE_SLOT_A.store(pipe.0 as u64, Ordering::Release);
        CONTROL_READY.store(true, Ordering::Release);

        let connected =
            ConnectNamedPipe(pipe, None).is_ok() || GetLastError() == ERROR_PIPE_CONNECTED;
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
            CTL_PIPE_SLOT_B.store(replacement.0 as u64, Ordering::Release);
            next_pipe = Some(replacement);
        } else {
            CTL_PIPE_SLOT_B.store(0, Ordering::Release);
        }
        if connected {
            handle_one_client(pipe);
            let _ = FlushFileBuffers(pipe);
            let _ = DisconnectNamedPipe(pipe);
        }
        CTL_PIPE_SLOT_A.store(
            next_pipe.map(|h| h.0 as u64).unwrap_or(0),
            Ordering::Release,
        );
        let _ = CloseHandle(pipe);
    }
}

unsafe fn handle_one_client(pipe: HANDLE) {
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

    let decoded_req = decode_frame::<ControlRequest>(&payload);
    let mut owned_prepare = false;
    let mut preallocated_wire_frame: Option<Vec<u8>> = None;
    let resp = match decoded_req {
        Ok(ControlRequest::Ping) => ControlResponse::Pong {
            pid: real_current_pid_fast(),
        },
        Ok(ControlRequest::QueryRuntimeState) => {
            let _ = discover_local_crt_layouts();
            ControlResponse::State(build_snapshot(false, None))
        }
        Ok(ControlRequest::ExportSealedGpuShm) => {
            match crate::cuda::export_sealed_gpu_weights_to_shm() {
                Ok((has_cuda, shm_name, meta_len, payload_len)) => {
                    ControlResponse::SealedGpuExported {
                        has_cuda,
                        shm_name,
                        meta_len,
                        payload_len,
                        unsupported_reason: None,
                    }
                }
                Err(e) => ControlResponse::Error(e),
            }
        }
        Ok(ControlRequest::ReleaseSealedGpuShm) => {
            crate::cuda::release_exported_sealed_gpu_shm();
            ControlResponse::Resumed
        }
        Ok(ControlRequest::PrepareCheckpoint {
            quiesce_workers,
            parent_gpu_hints,
            parent_gpu_hints_file,
        }) => {
            if CHECKPOINT_PREPARED
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                ControlResponse::Error("checkpoint already in progress for target".into())
            } else {
                owned_prepare = true;
                let _ = discover_local_crt_layouts();
                let prev_epoch = WRITE_WATCH_EPOCH.swap(0, Ordering::AcqRel);
                SAVED_PRE_CKPT_EPOCH.store(prev_epoch, Ordering::Release);
                if quiesce_workers {
                    set_quiesce(true);
                    let park_deadline = Instant::now() + Duration::from_millis(120);
                    let full_deadline = Instant::now() + Duration::from_millis(600);
                    loop {
                        let now = Instant::now();
                        if crate::ledger::distinct_parked_workers_status().1 {
                            break;
                        }
                        if now >= park_deadline
                            && (crate::ledger::distinct_quiesced_workers_status().1
                                || now >= full_deadline)
                        {
                            break;
                        }
                        control_sleep_1ms();
                    }
                }
                match crate::cuda::quiesce_and_stage_gpu_snapshot(
                    &parent_gpu_hints,
                    parent_gpu_hints_file.as_deref(),
                ) {
                    Ok(_) => {
                        let mut snap = build_snapshot(true, Some(prev_epoch));
                        if snap.heap_arena_extents.capacity() < 4096 {
                            snap.heap_arena_extents
                                .reserve(4096 - snap.heap_arena_extents.len());
                        }
                        if snap.valloc_arena_extents.capacity() < 4096 {
                            snap.valloc_arena_extents
                                .reserve(4096 - snap.valloc_arena_extents.len());
                        }
                        if snap.extent_generations.capacity() < 8192 {
                            snap.extent_generations
                                .reserve(8192 - snap.extent_generations.len());
                        }
                        let est = bincode::serialized_size(&snap).unwrap_or(65536) as usize;
                        let mut frame_buf = vec![0u8; 4 + est + 131072];
                        lock_all_arenas_for_checkpoint();
                        refresh_locked_arena_extents(
                            &mut snap.heap_arena_extents,
                            &mut snap.valloc_arena_extents,
                            &mut snap.extent_generations,
                        );
                        let out_resp = ControlResponse::Prepared(snap);
                        let mut cur = std::io::Cursor::new(&mut frame_buf[4..]);
                        if bincode::serialize_into(&mut cur, &out_resp).is_ok() {
                            let plen = cur.position() as usize;
                            frame_buf[0..4].copy_from_slice(&(plen as u32).to_le_bytes());
                            frame_buf.truncate(4 + plen);
                            preallocated_wire_frame = Some(frame_buf);
                        }
                        out_resp
                    }
                    Err(gpu_err) => {
                        SAVED_PRE_CKPT_EPOCH.store(0, Ordering::Release);
                        WRITE_WATCH_EPOCH.store(prev_epoch, Ordering::Release);
                        crate::cuda::resume_after_checkpoint();
                        set_quiesce(false);
                        CHECKPOINT_PREPARED.store(false, Ordering::Release);
                        owned_prepare = false;
                        ControlResponse::Error(gpu_err)
                    }
                }
            }
        }
        Ok(ControlRequest::PrepareMigrationCutoverShm {
            parent_gpu_hints,
            parent_gpu_hints_shm,
        }) => {
            if CHECKPOINT_PREPARED
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                ControlResponse::Error("checkpoint already in progress for target".into())
            } else {
                owned_prepare = true;
                let _ = discover_local_crt_layouts();
                let prev_epoch = WRITE_WATCH_EPOCH.swap(0, Ordering::AcqRel);
                SAVED_PRE_CKPT_EPOCH.store(prev_epoch, Ordering::Release);
                set_quiesce(true);
                let park_deadline = Instant::now() + Duration::from_millis(120);
                let full_deadline = Instant::now() + Duration::from_millis(600);
                loop {
                    let now = Instant::now();
                    if crate::ledger::distinct_parked_workers_status().1 {
                        break;
                    }
                    if now >= park_deadline
                        && (crate::ledger::distinct_quiesced_workers_status().1
                            || now >= full_deadline)
                    {
                        break;
                    }
                    control_sleep_1ms();
                }
                let resolved_hints_res = match parent_gpu_hints_shm {
                    Some((ref shm_name, shm_len)) => {
                        crate::cuda::read_parent_gpu_hints_from_shm(shm_name, shm_len)
                    }
                    None => Ok(parent_gpu_hints),
                };
                match resolved_hints_res
                    .and_then(|hints| crate::cuda::quiesce_and_stage_gpu_snapshot_to_shm(&hints))
                {
                    Ok(_) => {
                        let mut snap = build_snapshot(true, Some(prev_epoch));
                        if snap.heap_arena_extents.capacity() < 4096 {
                            snap.heap_arena_extents
                                .reserve(4096 - snap.heap_arena_extents.len());
                        }
                        if snap.valloc_arena_extents.capacity() < 4096 {
                            snap.valloc_arena_extents
                                .reserve(4096 - snap.valloc_arena_extents.len());
                        }
                        if snap.extent_generations.capacity() < 8192 {
                            snap.extent_generations
                                .reserve(8192 - snap.extent_generations.len());
                        }
                        let est = bincode::serialized_size(&snap).unwrap_or(65536) as usize;
                        let mut frame_buf = vec![0u8; 4 + est + 131072];
                        lock_all_arenas_for_checkpoint();
                        refresh_locked_arena_extents(
                            &mut snap.heap_arena_extents,
                            &mut snap.valloc_arena_extents,
                            &mut snap.extent_generations,
                        );
                        let out_resp = ControlResponse::Prepared(snap);
                        let mut cur = std::io::Cursor::new(&mut frame_buf[4..]);
                        if bincode::serialize_into(&mut cur, &out_resp).is_ok() {
                            let plen = cur.position() as usize;
                            frame_buf[0..4].copy_from_slice(&(plen as u32).to_le_bytes());
                            frame_buf.truncate(4 + plen);
                            preallocated_wire_frame = Some(frame_buf);
                        }
                        out_resp
                    }
                    Err(gpu_err) => {
                        SAVED_PRE_CKPT_EPOCH.store(0, Ordering::Release);
                        WRITE_WATCH_EPOCH.store(prev_epoch, Ordering::Release);
                        crate::cuda::resume_after_checkpoint();
                        set_quiesce(false);
                        CHECKPOINT_PREPARED.store(false, Ordering::Release);
                        owned_prepare = false;
                        ControlResponse::Error(gpu_err)
                    }
                }
            }
        }
        Ok(ControlRequest::ResumeExecution) => {
            let saved_ep = SAVED_PRE_CKPT_EPOCH.swap(0, Ordering::AcqRel);
            if saved_ep != 0 {
                let _ = WRITE_WATCH_EPOCH.compare_exchange(
                    0,
                    saved_ep,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                );
            }
            unlock_all_arenas_after_checkpoint();
            crate::cuda::resume_after_checkpoint();
            set_quiesce(false);
            CHECKPOINT_PREPARED.store(false, Ordering::Release);
            ControlResponse::Resumed
        }
        Ok(ControlRequest::SetWriteWatchEpoch { epoch }) => {
            SAVED_PRE_CKPT_EPOCH.store(0, Ordering::Release);
            WRITE_WATCH_EPOCH.store(epoch, Ordering::Release);
            ControlResponse::EpochSet
        }
        Err(e) => ControlResponse::Error(e.to_string()),
    };

    let mut delivered = false;
    let wire_opt = preallocated_wire_frame.or_else(|| encode_frame(&resp).ok());
    if let Some(frame) = wire_opt {
        let mut written = 0u32;
        if WriteFile(pipe, Some(&frame), Some(&mut written), None).is_ok()
            && written as usize == frame.len()
        {
            delivered = true;
        }
    }
    if owned_prepare && !delivered {
        let saved_ep = SAVED_PRE_CKPT_EPOCH.swap(0, Ordering::AcqRel);
        if saved_ep != 0 {
            let _ = WRITE_WATCH_EPOCH.compare_exchange(
                0,
                saved_ep,
                Ordering::AcqRel,
                Ordering::Acquire,
            );
        }
        unlock_all_arenas_after_checkpoint();
        crate::cuda::resume_after_checkpoint();
        set_quiesce(false);
        CHECKPOINT_PREPARED.store(false, Ordering::Release);
    }
}

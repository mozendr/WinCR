use crate::arena::{is_in_reentrancy, real_current_pid_fast, ReentrancyGuard};
use ntcr_ipc::{LedgerObjectKind, LedgerSyncObject};
use ntcr_sys::{nt_ok, ObjectAttributes};
use std::ffi::c_void;
use std::ptr::null_mut;
use std::sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use windows::Win32::Foundation::{CloseHandle, SetLastError, WIN32_ERROR};
use windows::Win32::System::Threading::{GetCurrentThreadId, OpenThread, THREAD_ACCESS_RIGHTS};

#[link(name = "ntdll")]
extern "system" {
    fn NtTerminateThread(ThreadHandle: *mut c_void, ExitStatus: i32) -> i32;
    fn RtlNtStatusToDosError(Status: i32) -> u32;
}

pub type NtCreateEventFn = unsafe extern "system" fn(
    *mut *mut c_void,
    u32,
    *mut ObjectAttributes,
    i32,
    u8,
) -> i32;

pub type NtCreateMutantFn = unsafe extern "system" fn(
    *mut *mut c_void,
    u32,
    *mut ObjectAttributes,
    u8,
) -> i32;

pub type NtCreateSemaphoreFn = unsafe extern "system" fn(
    *mut *mut c_void,
    u32,
    *mut ObjectAttributes,
    i32,
    i32,
) -> i32;

pub type NtCloseFn = unsafe extern "system" fn(*mut c_void) -> i32;

pub type NtWaitForSingleObjectFn =
    unsafe extern "system" fn(*mut c_void, u8, *mut i64) -> i32;

pub type NtWaitForMultipleObjectsFn =
    unsafe extern "system" fn(u32, *const *mut c_void, i32, u8, *mut i64) -> i32;

pub type NtDelayExecutionFn = unsafe extern "system" fn(u8, *mut i64) -> i32;

pub type CreateThreadFn = unsafe extern "system" fn(
    *mut c_void,
    usize,
    Option<unsafe extern "system" fn(*mut c_void) -> u32>,
    *mut c_void,
    u32,
    *mut u32,
) -> *mut c_void;

pub type Win32SleepFn = unsafe extern "system" fn(u32);
pub type Win32SleepExFn = unsafe extern "system" fn(u32, i32) -> u32;
pub type Win32WaitSingleFn = unsafe extern "system" fn(*mut c_void, u32) -> u32;
pub type Win32WaitSingleExFn = unsafe extern "system" fn(*mut c_void, u32, i32) -> u32;
pub type Win32WaitMultiFn =
    unsafe extern "system" fn(u32, *const *mut c_void, i32, u32) -> u32;
pub type Win32WaitMultiExFn =
    unsafe extern "system" fn(u32, *const *mut c_void, i32, u32, i32) -> u32;

pub static ORIG_NT_CREATE_EVENT: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_NT_CREATE_MUTANT: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_NT_CREATE_SEMAPHORE: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_NT_CLOSE: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_NT_WAIT_SINGLE: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_NT_WAIT_MULTI: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_NT_DELAY_EXEC: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_CREATE_THREAD: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_SLEEP_KBASE: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_SLEEP_K32: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_SLEEP_EX_KBASE: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_SLEEP_EX_K32: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_WAIT_SINGLE_KBASE: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_WAIT_SINGLE_K32: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_WAIT_SINGLE_EX_KBASE: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_WAIT_SINGLE_EX_K32: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_WAIT_MULTI_KBASE: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_WAIT_MULTI_K32: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_WAIT_MULTI_EX_KBASE: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_WAIT_MULTI_EX_K32: AtomicPtr<c_void> = AtomicPtr::new(null_mut());

static LEDGER_ACTIVE: AtomicBool = AtomicBool::new(false);
static QUIESCE_ACTIVE: AtomicBool = AtomicBool::new(false);
static PARKED_WORKERS: AtomicU32 = AtomicU32::new(0);
static WAITING_WORKERS: AtomicU32 = AtomicU32::new(0);
const QUIESCE_TID_SLOTS: usize = 512;
static MAIN_TID: AtomicU32 = AtomicU32::new(0);
static WAITING_TID_TABLE: [AtomicU32; QUIESCE_TID_SLOTS] =
    [const { AtomicU32::new(0) }; QUIESCE_TID_SLOTS];
static WAITING_DEPTH_TABLE: [AtomicU32; QUIESCE_TID_SLOTS] =
    [const { AtomicU32::new(0) }; QUIESCE_TID_SLOTS];
static PARKED_TID_TABLE: [AtomicU32; QUIESCE_TID_SLOTS] =
    [const { AtomicU32::new(0) }; QUIESCE_TID_SLOTS];
static PARKED_DEPTH_TABLE: [AtomicU32; QUIESCE_TID_SLOTS] =
    [const { AtomicU32::new(0) }; QUIESCE_TID_SLOTS];
static SELECT_POLL_TID_TABLE: [AtomicU32; QUIESCE_TID_SLOTS] =
    [const { AtomicU32::new(0) }; QUIESCE_TID_SLOTS];
static SELECT_POLL_DEPTH_TABLE: [AtomicU32; QUIESCE_TID_SLOTS] =
    [const { AtomicU32::new(0) }; QUIESCE_TID_SLOTS];

#[inline]
fn record_tid_enter(
    tid: u32,
    tid_table: &[AtomicU32; QUIESCE_TID_SLOTS],
    depth_table: &[AtomicU32; QUIESCE_TID_SLOTS],
) -> Option<usize> {
    if tid == 0 {
        return None;
    }
    let start = ((tid as usize).wrapping_mul(2654435761)) & (QUIESCE_TID_SLOTS - 1);
    for step in 0..QUIESCE_TID_SLOTS {
        let idx = (start + step) & (QUIESCE_TID_SLOTS - 1);
        let cur = tid_table[idx].load(Ordering::Acquire);
        if cur == tid {
            depth_table[idx].fetch_add(1, Ordering::AcqRel);
            return Some(idx);
        }
        if cur == 0
            && tid_table[idx]
                .compare_exchange(0, tid, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        {
            depth_table[idx].store(1, Ordering::Release);
            return Some(idx);
        }
    }
    None
}

#[inline]
fn record_tid_leave(
    slot_opt: Option<usize>,
    tid_table: &[AtomicU32; QUIESCE_TID_SLOTS],
    depth_table: &[AtomicU32; QUIESCE_TID_SLOTS],
) {
    if let Some(idx) = slot_opt {
        let prev = depth_table[idx].fetch_sub(1, Ordering::AcqRel);
        if prev <= 1 {
            depth_table[idx].store(0, Ordering::Release);
            tid_table[idx].store(0, Ordering::Release);
        }
    }
}

#[inline]
fn is_tid_in_table(tid: u32, tid_table: &[AtomicU32; QUIESCE_TID_SLOTS]) -> bool {
    if tid == 0 {
        return false;
    }
    let start = ((tid as usize).wrapping_mul(2654435761)) & (QUIESCE_TID_SLOTS - 1);
    for step in 0..QUIESCE_TID_SLOTS {
        let idx = (start + step) & (QUIESCE_TID_SLOTS - 1);
        if tid_table[idx].load(Ordering::Acquire) == tid {
            return true;
        }
    }
    false
}

pub(crate) struct KernelWaitCounter {
    slot: Option<usize>,
}

impl KernelWaitCounter {
    #[inline]
    pub(crate) fn enter() -> Self {
        WAITING_WORKERS.fetch_add(1, Ordering::AcqRel);
        let tid = unsafe { crate::arena::current_tid_fast() };
        let slot = record_tid_enter(tid, &WAITING_TID_TABLE, &WAITING_DEPTH_TABLE);
        std::sync::atomic::fence(Ordering::SeqCst);
        Self { slot }
    }
}

#[inline]
fn atomic_saturating_dec(counter: &AtomicU32) {
    let mut cur = counter.load(Ordering::Acquire);
    loop {
        let next = cur.saturating_sub(1);
        match counter.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => break,
            Err(actual) => cur = actual,
        }
    }
}

impl Drop for KernelWaitCounter {
    #[inline]
    fn drop(&mut self) {
        record_tid_leave(self.slot.take(), &WAITING_TID_TABLE, &WAITING_DEPTH_TABLE);
        atomic_saturating_dec(&WAITING_WORKERS);
        std::sync::atomic::fence(Ordering::SeqCst);
    }
}

pub(crate) struct SelectPollGuard {
    slot: Option<usize>,
}

impl SelectPollGuard {
    #[inline]
    pub(crate) fn enter() -> Self {
        let tid = unsafe { crate::arena::current_tid_fast() };
        let slot = record_tid_enter(tid, &SELECT_POLL_TID_TABLE, &SELECT_POLL_DEPTH_TABLE);
        Self { slot }
    }
}

impl Drop for SelectPollGuard {
    #[inline]
    fn drop(&mut self) {
        record_tid_leave(
            self.slot.take(),
            &SELECT_POLL_TID_TABLE,
            &SELECT_POLL_DEPTH_TABLE,
        );
    }
}

#[inline]
pub(crate) fn is_current_tid_in_select_poll() -> bool {
    let tid = unsafe { crate::arena::current_tid_fast() };
    is_tid_in_table(tid, &SELECT_POLL_TID_TABLE)
}

pub fn register_main_tid(tid: u32) {
    if tid != 0 {
        MAIN_TID.store(tid, Ordering::SeqCst);
    }
}

static SYNC_LEDGER: Mutex<Vec<LedgerSyncObject>> = Mutex::new(Vec::new());
static WORKER_TIDS: Mutex<Vec<u32>> = Mutex::new(Vec::new());

pub fn set_ledger_active(active: bool) {
    LEDGER_ACTIVE.store(active, Ordering::Release);
}

#[inline]
pub fn is_ledger_active() -> bool {
    LEDGER_ACTIVE.load(Ordering::Acquire)
}

#[inline]
pub fn is_quiesce_requested() -> bool {
    QUIESCE_ACTIVE.load(Ordering::SeqCst)
}

pub fn set_quiesce(active: bool) {
    QUIESCE_ACTIVE.swap(active, Ordering::SeqCst);
}

pub fn parked_or_waiting_worker_count() -> u32 {
    distinct_quiesced_workers_status().0
}

unsafe fn prune_and_snapshot_live_worker_tids() -> Vec<u32> {
    let mut dead_tids: Vec<u32> = Vec::new();
    let live: Vec<u32> = if let Ok(mut g) = WORKER_TIDS.lock() {
        g.retain(|&tid| {
            if tid == 0 {
                return false;
            }
            if is_tid_in_table(tid, &PARKED_TID_TABLE) || is_tid_in_table(tid, &WAITING_TID_TABLE) {
                return true;
            }
            let Ok(th) = OpenThread(THREAD_ACCESS_RIGHTS(0x0010_0800), false, tid) else {
                dead_tids.push(tid);
                return false;
            };
            let wait_ptr = ORIG_NT_WAIT_SINGLE.load(Ordering::Acquire);
            let wst = if !wait_ptr.is_null() {
                let orig_wait: NtWaitForSingleObjectFn = std::mem::transmute(wait_ptr);
                let mut zero_rel: i64 = 0;
                orig_wait(th.0, 0, &mut zero_rel)
            } else {
                0x0000_0102
            };
            let close_ptr = ORIG_NT_CLOSE.load(Ordering::Acquire);
            if !close_ptr.is_null() {
                let orig_close: NtCloseFn = std::mem::transmute(close_ptr);
                let _ = orig_close(th.0);
            } else {
                let _ = CloseHandle(th);
            }
            if wst == 0 {
                dead_tids.push(tid);
                false
            } else {
                true
            }
        });
        g.clone()
    } else {
        Vec::new()
    };
    for dead in dead_tids {
        let vtid = crate::iocp::translate_real_tid_to_virtual(dead);
        crate::arena::invalidate_nv_bg_tid_cache(dead);
        if vtid != dead {
            crate::arena::invalidate_nv_bg_tid_cache(vtid);
        }
        crate::cuda::purge_exited_thread_ctx_stack(dead, vtid);
    }
    live
}

pub fn distinct_quiesced_workers_status() -> (u32, bool) {
    let _guard = ReentrancyGuard::force_enter();
    std::sync::atomic::fence(Ordering::SeqCst);
    let ctl_tid = crate::control::current_control_tid();
    let main_tid = MAIN_TID.load(Ordering::Acquire);
    let main_ok = main_tid == 0
        || main_tid == ctl_tid
        || is_tid_in_table(main_tid, &PARKED_TID_TABLE)
        || is_tid_in_table(main_tid, &WAITING_TID_TABLE);
    let tids = unsafe { prune_and_snapshot_live_worker_tids() };
    if tids.is_empty() {
        return (0, main_ok);
    }
    let mut quiesced = 0u32;
    let mut expected = 0u32;
    for &tid in &tids {
        if tid == 0 || tid == ctl_tid {
            continue;
        }
        expected += 1;
        if is_tid_in_table(tid, &PARKED_TID_TABLE) || is_tid_in_table(tid, &WAITING_TID_TABLE) {
            quiesced += 1;
        }
    }
    (quiesced, main_ok && quiesced == expected)
}

pub fn distinct_parked_workers_status() -> (u32, bool) {
    let _guard = ReentrancyGuard::force_enter();
    std::sync::atomic::fence(Ordering::SeqCst);
    let ctl_tid = crate::control::current_control_tid();
    let main_tid = MAIN_TID.load(Ordering::Acquire);
    let main_waiting_unparked = main_tid != 0
        && main_tid != ctl_tid
        && is_tid_in_table(main_tid, &WAITING_TID_TABLE)
        && !is_tid_in_table(main_tid, &PARKED_TID_TABLE);
    let main_ok = !main_waiting_unparked
        && (main_tid == 0
            || main_tid == ctl_tid
            || is_tid_in_table(main_tid, &PARKED_TID_TABLE));
    let tids = unsafe { prune_and_snapshot_live_worker_tids() };
    if tids.is_empty() {
        return (0, main_ok);
    }
    let mut parked = 0u32;
    let mut expected = 0u32;
    for &tid in &tids {
        if tid == 0 || tid == ctl_tid {
            continue;
        }
        expected += 1;
        if is_tid_in_table(tid, &PARKED_TID_TABLE) {
            parked += 1;
        }
    }
    (parked, main_ok && parked == expected)
}

pub fn tracked_worker_count() -> u32 {
    let _guard = ReentrancyGuard::force_enter();
    WORKER_TIDS.lock().map(|g| g.len() as u32).unwrap_or(0)
}

#[inline(never)]
pub unsafe fn call_orig_nt_delay_exec(alertable: u8, delay_interval: *mut i64) -> i32 {
    let ptr = ORIG_NT_DELAY_EXEC.load(Ordering::Acquire);
    if ptr.is_null() {
        std::hint::spin_loop();
        return 0;
    }
    let orig: NtDelayExecutionFn = std::mem::transmute(ptr);
    orig(alertable, delay_interval)
}

#[inline(never)]
unsafe fn call_orig_nt_wait_single(handle: *mut c_void, alertable: u8, timeout: *mut i64) -> i32 {
    let orig: NtWaitForSingleObjectFn =
        std::mem::transmute(ORIG_NT_WAIT_SINGLE.load(Ordering::Acquire));
    orig(handle, alertable, timeout)
}

#[inline(never)]
unsafe fn call_orig_nt_wait_multi(
    count: u32,
    handles: *const *mut c_void,
    wait_type: i32,
    alertable: u8,
    timeout: *mut i64,
) -> i32 {
    let orig: NtWaitForMultipleObjectsFn =
        std::mem::transmute(ORIG_NT_WAIT_MULTI.load(Ordering::Acquire));
    orig(count, handles, wait_type, alertable, timeout)
}

#[inline]
pub fn check_quiesce_barrier() {
    if QUIESCE_ACTIVE.load(Ordering::SeqCst) && !is_in_reentrancy() {
        let _g = ReentrancyGuard::force_enter();
        let tid = unsafe { crate::arena::current_tid_fast() };
        let slot = record_tid_enter(tid, &PARKED_TID_TABLE, &PARKED_DEPTH_TABLE);
        PARKED_WORKERS.fetch_add(1, Ordering::AcqRel);
        std::sync::atomic::fence(Ordering::SeqCst);
        let t0 = Instant::now();
        while QUIESCE_ACTIVE.load(Ordering::SeqCst) {
            if t0.elapsed() < Duration::from_millis(450) {
                for _ in 0..256 {
                    if !QUIESCE_ACTIVE.load(Ordering::SeqCst) {
                        break;
                    }
                    std::hint::spin_loop();
                }
            } else {
                unsafe {
                    let mut rel_1ms: i64 = -10_000;
                    let _ = call_orig_nt_delay_exec(0, &mut rel_1ms);
                }
            }
        }
        record_tid_leave(slot, &PARKED_TID_TABLE, &PARKED_DEPTH_TABLE);
        atomic_saturating_dec(&PARKED_WORKERS);
        std::sync::atomic::fence(Ordering::SeqCst);
    }
}

unsafe fn extract_obj_name(oa: *mut ObjectAttributes) -> String {
    if oa.is_null() {
        return String::new();
    }
    let us = (*oa).ObjectName;
    if us.is_null() || (*us).Buffer.is_null() || (*us).Length == 0 {
        return String::new();
    }
    let count = ((*us).Length / 2) as usize;
    let slice = std::slice::from_raw_parts((*us).Buffer, count);
    String::from_utf16_lossy(slice)
}

pub unsafe extern "system" fn hook_nt_create_event(
    event_handle: *mut *mut c_void,
    desired_access: u32,
    object_attributes: *mut ObjectAttributes,
    event_type: i32,
    initial_state: u8,
) -> i32 {
    let orig: NtCreateEventFn =
        std::mem::transmute(ORIG_NT_CREATE_EVENT.load(Ordering::Acquire));
    let status = orig(
        event_handle,
        desired_access,
        object_attributes,
        event_type,
        initial_state,
    );
    if nt_ok(status)
        && LEDGER_ACTIVE.load(Ordering::Acquire)
        && !is_in_reentrancy()
        && !event_handle.is_null()
    {
        let _guard = ReentrancyGuard::force_enter();
        let hval = *event_handle as u64;
        let name = extract_obj_name(object_attributes);
        if let Ok(mut guard) = SYNC_LEDGER.lock() {
            guard.retain(|x| x.handle_value != hval);
            guard.push(LedgerSyncObject {
                handle_value: hval,
                kind: LedgerObjectKind::Event,
                object_name: name,
                manual_reset: event_type == 0,
                initial_state: initial_state as i32,
                max_count: 1,
            });
        }
    }
    status
}

pub unsafe extern "system" fn hook_nt_create_mutant(
    mutant_handle: *mut *mut c_void,
    desired_access: u32,
    object_attributes: *mut ObjectAttributes,
    initial_owner: u8,
) -> i32 {
    let orig: NtCreateMutantFn =
        std::mem::transmute(ORIG_NT_CREATE_MUTANT.load(Ordering::Acquire));
    let status = orig(
        mutant_handle,
        desired_access,
        object_attributes,
        initial_owner,
    );
    if nt_ok(status)
        && LEDGER_ACTIVE.load(Ordering::Acquire)
        && !is_in_reentrancy()
        && !mutant_handle.is_null()
    {
        let _guard = ReentrancyGuard::force_enter();
        let hval = *mutant_handle as u64;
        let name = extract_obj_name(object_attributes);
        if let Ok(mut guard) = SYNC_LEDGER.lock() {
            guard.retain(|x| x.handle_value != hval);
            guard.push(LedgerSyncObject {
                handle_value: hval,
                kind: LedgerObjectKind::Mutant,
                object_name: name,
                manual_reset: false,
                initial_state: initial_owner as i32,
                max_count: 1,
            });
        }
    }
    status
}

pub unsafe extern "system" fn hook_nt_create_semaphore(
    sem_handle: *mut *mut c_void,
    desired_access: u32,
    object_attributes: *mut ObjectAttributes,
    initial_count: i32,
    maximum_count: i32,
) -> i32 {
    let orig: NtCreateSemaphoreFn =
        std::mem::transmute(ORIG_NT_CREATE_SEMAPHORE.load(Ordering::Acquire));
    let status = orig(
        sem_handle,
        desired_access,
        object_attributes,
        initial_count,
        maximum_count,
    );
    if nt_ok(status)
        && LEDGER_ACTIVE.load(Ordering::Acquire)
        && !is_in_reentrancy()
        && !sem_handle.is_null()
    {
        let _guard = ReentrancyGuard::force_enter();
        let hval = *sem_handle as u64;
        let name = extract_obj_name(object_attributes);
        if let Ok(mut guard) = SYNC_LEDGER.lock() {
            guard.retain(|x| x.handle_value != hval);
            guard.push(LedgerSyncObject {
                handle_value: hval,
                kind: LedgerObjectKind::Semaphore,
                object_name: name,
                manual_reset: false,
                initial_state: initial_count,
                max_count: maximum_count,
            });
        }
    }
    status
}

pub unsafe extern "system" fn hook_nt_close(handle: *mut c_void) -> i32 {
    let orig: NtCloseFn = std::mem::transmute(ORIG_NT_CLOSE.load(Ordering::Acquire));
    let st = orig(handle);
    let hval = handle as u64;
    if nt_ok(st) && LEDGER_ACTIVE.load(Ordering::Acquire) && !is_in_reentrancy() && hval != 0 {
        let _guard = ReentrancyGuard::force_enter();
        if let Ok(mut guard) = SYNC_LEDGER.lock() {
            guard.retain(|x| x.handle_value != hval);
        }
        crate::iocp::notify_handle_closed(hval);
    }
    st
}

pub unsafe extern "system" fn hook_nt_wait_for_single_object(
    handle: *mut c_void,
    alertable: u8,
    timeout: *mut i64,
) -> i32 {
    if !LEDGER_ACTIVE.load(Ordering::Acquire) || is_in_reentrancy() {
        return call_orig_nt_wait_single(handle, alertable, timeout);
    }
    let in_select_poll = std::hint::black_box(is_current_tid_in_select_poll());
    if !in_select_poll {
        check_quiesce_barrier();
    }
    let st = (|| {
        let _wait_cnt = if in_select_poll {
            None
        } else {
            Some(KernelWaitCounter::enter())
        };

        if !timeout.is_null() {
            let raw_to = *timeout;
            if raw_to >= 0 {
                let pid_before = real_current_pid_fast();
                let st = call_orig_nt_wait_single(handle, alertable, timeout);
                if real_current_pid_fast() != pid_before {
                    if in_select_poll {
                        return 0xC000_0008_u32 as i32;
                    }
                    if st != 0 && st != 0x0000_0102 {
                        return call_orig_nt_wait_single(handle, alertable, timeout);
                    }
                }
                return st;
            }
            let total_ns = raw_to.unsigned_abs().saturating_mul(100);
            let deadline = Instant::now() + Duration::from_nanos(total_ns);
            let slice_100ns: i64 = 200_000;
            loop {
                if !in_select_poll && is_quiesce_requested() {
                    check_quiesce_barrier();
                }
                let now = Instant::now();
                if now >= deadline {
                    return 0x0000_0102;
                }
                let rem_100ns = (((deadline - now).as_nanos() / 100) as i64).max(1);
                let step = rem_100ns.min(slice_100ns);
                let mut rel = -step;
                let pid_before = real_current_pid_fast();
                let st = call_orig_nt_wait_single(handle, alertable, &mut rel);
                let pid_after = real_current_pid_fast();
                if pid_after != pid_before {
                    if in_select_poll {
                        return 0xC000_0008_u32 as i32;
                    }
                    continue;
                }
                if st == 0x0000_0102 || st == 0x0000_0101 {
                    continue;
                }
                return st;
            }
        } else {
            let slice_100ns: i64 = 200_000;
            loop {
                if !in_select_poll && is_quiesce_requested() {
                    check_quiesce_barrier();
                }
                let mut rel = -slice_100ns;
                let pid_before = real_current_pid_fast();
                let st = call_orig_nt_wait_single(handle, alertable, &mut rel);
                if real_current_pid_fast() != pid_before {
                    if in_select_poll {
                        return 0xC000_0008_u32 as i32;
                    }
                    continue;
                }
                if st == 0x0000_0102 || st == 0x0000_0101 {
                    continue;
                }
                return st;
            }
        }
    })();
    if !in_select_poll {
        check_quiesce_barrier();
    }
    st
}

pub unsafe extern "system" fn hook_nt_wait_for_multiple_objects(
    count: u32,
    handles: *const *mut c_void,
    wait_type: i32,
    alertable: u8,
    timeout: *mut i64,
) -> i32 {
    if !LEDGER_ACTIVE.load(Ordering::Acquire) || is_in_reentrancy() {
        return call_orig_nt_wait_multi(count, handles, wait_type, alertable, timeout);
    }
    let in_select_poll = std::hint::black_box(is_current_tid_in_select_poll());
    if !in_select_poll {
        check_quiesce_barrier();
    }
    let st = (|| {
        let _wait_cnt = if in_select_poll {
            None
        } else {
            Some(KernelWaitCounter::enter())
        };

        if !timeout.is_null() {
            let raw_to = *timeout;
            if raw_to >= 0 {
                let pid_before = real_current_pid_fast();
                let st = call_orig_nt_wait_multi(count, handles, wait_type, alertable, timeout);
                if real_current_pid_fast() != pid_before {
                    if in_select_poll {
                        return 0xC000_0008_u32 as i32;
                    }
                    if st != 0 && st != 0x0000_0102 {
                        return call_orig_nt_wait_multi(count, handles, wait_type, alertable, timeout);
                    }
                }
                return st;
            }
            let total_ns = raw_to.unsigned_abs().saturating_mul(100);
            let deadline = Instant::now() + Duration::from_nanos(total_ns);
            let slice_100ns: i64 = 200_000;
            loop {
                if !in_select_poll && is_quiesce_requested() {
                    check_quiesce_barrier();
                }
                let now = Instant::now();
                if now >= deadline {
                    return 0x0000_0102;
                }
                let rem_100ns = (((deadline - now).as_nanos() / 100) as i64).max(1);
                let step = rem_100ns.min(slice_100ns);
                let mut rel = -step;
                let pid_before = real_current_pid_fast();
                let st = call_orig_nt_wait_multi(count, handles, wait_type, alertable, &mut rel);
                if real_current_pid_fast() != pid_before {
                    if in_select_poll {
                        return 0xC000_0008_u32 as i32;
                    }
                    continue;
                }
                if st == 0x0000_0102 || st == 0x0000_0101 {
                    continue;
                }
                return st;
            }
        } else {
            let slice_100ns: i64 = 200_000;
            loop {
                if !in_select_poll && is_quiesce_requested() {
                    check_quiesce_barrier();
                }
                let mut rel = -slice_100ns;
                let pid_before = real_current_pid_fast();
                let st = call_orig_nt_wait_multi(count, handles, wait_type, alertable, &mut rel);
                if real_current_pid_fast() != pid_before {
                    if in_select_poll {
                        return 0xC000_0008_u32 as i32;
                    }
                    continue;
                }
                if st == 0x0000_0102 || st == 0x0000_0101 {
                    continue;
                }
                return st;
            }
        }
    })();
    if !in_select_poll {
        check_quiesce_barrier();
    }
    st
}

pub unsafe extern "system" fn hook_nt_delay_execution(
    alertable: u8,
    delay_interval: *mut i64,
) -> i32 {
    let active = LEDGER_ACTIVE.load(Ordering::Acquire) && !is_in_reentrancy();
    if !active {
        return call_orig_nt_delay_exec(alertable, delay_interval);
    }
    check_quiesce_barrier();
    let st = (|| {
        let _wait_cnt = KernelWaitCounter::enter();
        if delay_interval.is_null() {
            loop {
                if is_quiesce_requested() {
                    check_quiesce_barrier();
                }
                let mut rel: i64 = -200_000;
                let s = call_orig_nt_delay_exec(alertable, &mut rel);
                if s == 0x0000_00C0 && alertable != 0 {
                    return s;
                }
            }
        }
        let raw = *delay_interval;
        if raw >= 0 || raw >= -200_000 {
            let pid_before = real_current_pid_fast();
            let s = call_orig_nt_delay_exec(alertable, delay_interval);
            if real_current_pid_fast() != pid_before {
                return 0;
            }
            return s;
        }
        let total_ns = raw.unsigned_abs().saturating_mul(100);
        let deadline = Instant::now() + Duration::from_nanos(total_ns);
        let slice_100ns: i64 = 200_000;
        loop {
            if is_quiesce_requested() {
                check_quiesce_barrier();
            }
            let now = Instant::now();
            if now >= deadline {
                return 0;
            }
            let rem_100ns = (((deadline - now).as_nanos() / 100) as i64).max(1);
            let step = rem_100ns.min(slice_100ns);
            let mut rel = -step;
            let pid_before = real_current_pid_fast();
            let s = call_orig_nt_delay_exec(alertable, &mut rel);
            if real_current_pid_fast() != pid_before {
                continue;
            }
            if s == 0x0000_00C0 && alertable != 0 {
                return s;
            }
            if s == 0x0000_0101 {
                continue;
            }
            if s < 0 {
                return s;
            }
        }
    })();
    check_quiesce_barrier();
    st
}

#[inline]
fn load_orig_or_fallback(
    primary: &AtomicPtr<c_void>,
    fallback: &AtomicPtr<c_void>,
) -> *mut c_void {
    let p = primary.load(Ordering::Acquire);
    if !p.is_null() {
        p
    } else {
        fallback.load(Ordering::Acquire)
    }
}

#[inline]
fn is_special_win32_wait_handle(h: *mut c_void) -> bool {
    let v = h as usize;
    if v == 0 || (v & 3) == 3 || v >= 0xFFFF_FFF0 {
        return true;
    }
    let low32 = v as u32;
    let hi32 = (v >> 32) as u32;
    low32 >= 0xFFFF_FFF0 && (hi32 == 0 || hi32 == 0xFFFF_FFFF)
}

pub unsafe extern "system" fn hook_sleep_ex(dw_milliseconds: u32, b_alertable: i32) -> u32 {
    if !LEDGER_ACTIVE.load(Ordering::Acquire) || is_in_reentrancy() {
        let ptr = load_orig_or_fallback(&ORIG_SLEEP_EX_KBASE, &ORIG_SLEEP_EX_K32);
        if !ptr.is_null() {
            let orig: Win32SleepExFn = std::mem::transmute(ptr);
            return orig(dw_milliseconds, b_alertable);
        }
    }
    let alert = u8::from(b_alertable != 0);
    let st = if dw_milliseconds == 0xFFFF_FFFF {
        hook_nt_delay_execution(alert, null_mut())
    } else {
        let mut rel: i64 = -((dw_milliseconds as i64).saturating_mul(10_000));
        hook_nt_delay_execution(alert, &mut rel)
    };
    if st == 0x0000_00C0 && b_alertable != 0 {
        0x0000_00C0
    } else {
        0
    }
}

pub unsafe extern "system" fn hook_sleep(dw_milliseconds: u32) {
    if !LEDGER_ACTIVE.load(Ordering::Acquire) || is_in_reentrancy() {
        let ptr = load_orig_or_fallback(&ORIG_SLEEP_KBASE, &ORIG_SLEEP_K32);
        if !ptr.is_null() {
            let orig: Win32SleepFn = std::mem::transmute(ptr);
            orig(dw_milliseconds);
            return;
        }
    }
    let _ = hook_sleep_ex(dw_milliseconds, 0);
}

pub unsafe extern "system" fn hook_wait_for_single_object_ex(
    handle: *mut c_void,
    dw_milliseconds: u32,
    b_alertable: i32,
) -> u32 {
    if !LEDGER_ACTIVE.load(Ordering::Acquire)
        || is_in_reentrancy()
        || is_special_win32_wait_handle(handle)
    {
        let ptr = load_orig_or_fallback(&ORIG_WAIT_SINGLE_EX_KBASE, &ORIG_WAIT_SINGLE_EX_K32);
        if !ptr.is_null() {
            let orig: Win32WaitSingleExFn = std::mem::transmute(ptr);
            return orig(handle, dw_milliseconds, b_alertable);
        }
    }
    let alert = u8::from(b_alertable != 0);
    let mut rel: i64 = -((dw_milliseconds as i64).saturating_mul(10_000));
    let to_ptr = if dw_milliseconds == 0xFFFF_FFFF {
        null_mut()
    } else {
        &mut rel as *mut i64
    };
    let st = hook_nt_wait_for_single_object(handle, alert, to_ptr);
    if st < 0 {
        SetLastError(WIN32_ERROR(RtlNtStatusToDosError(st)));
        0xFFFF_FFFF
    } else {
        st as u32
    }
}

pub unsafe extern "system" fn hook_wait_for_single_object(
    handle: *mut c_void,
    dw_milliseconds: u32,
) -> u32 {
    if !LEDGER_ACTIVE.load(Ordering::Acquire)
        || is_in_reentrancy()
        || is_special_win32_wait_handle(handle)
    {
        let ptr = load_orig_or_fallback(&ORIG_WAIT_SINGLE_KBASE, &ORIG_WAIT_SINGLE_K32);
        if !ptr.is_null() {
            let orig: Win32WaitSingleFn = std::mem::transmute(ptr);
            return orig(handle, dw_milliseconds);
        }
    }
    hook_wait_for_single_object_ex(handle, dw_milliseconds, 0)
}

pub unsafe extern "system" fn hook_wait_for_multiple_objects_ex(
    n_count: u32,
    lp_handles: *const *mut c_void,
    b_wait_all: i32,
    dw_milliseconds: u32,
    b_alertable: i32,
) -> u32 {
    let mut any_special = n_count == 0 || n_count > 64 || lp_handles.is_null();
    if !any_special {
        for i in 0..(n_count as usize) {
            if is_special_win32_wait_handle(*lp_handles.add(i)) {
                any_special = true;
                break;
            }
        }
    }
    if !LEDGER_ACTIVE.load(Ordering::Acquire) || is_in_reentrancy() || any_special {
        let ptr = load_orig_or_fallback(&ORIG_WAIT_MULTI_EX_KBASE, &ORIG_WAIT_MULTI_EX_K32);
        if !ptr.is_null() {
            let orig: Win32WaitMultiExFn = std::mem::transmute(ptr);
            return orig(n_count, lp_handles, b_wait_all, dw_milliseconds, b_alertable);
        }
    }
    let wait_type = if b_wait_all != 0 { 0 } else { 1 };
    let alert = u8::from(b_alertable != 0);
    let mut rel: i64 = -((dw_milliseconds as i64).saturating_mul(10_000));
    let to_ptr = if dw_milliseconds == 0xFFFF_FFFF {
        null_mut()
    } else {
        &mut rel as *mut i64
    };
    let st = hook_nt_wait_for_multiple_objects(n_count, lp_handles, wait_type, alert, to_ptr);
    if st < 0 {
        SetLastError(WIN32_ERROR(RtlNtStatusToDosError(st)));
        0xFFFF_FFFF
    } else {
        st as u32
    }
}

pub unsafe extern "system" fn hook_wait_for_multiple_objects(
    n_count: u32,
    lp_handles: *const *mut c_void,
    b_wait_all: i32,
    dw_milliseconds: u32,
) -> u32 {
    hook_wait_for_multiple_objects_ex(n_count, lp_handles, b_wait_all, dw_milliseconds, 0)
}

struct WorkerTrampolineCtx {
    start: unsafe extern "system" fn(*mut c_void) -> u32,
    param: *mut c_void,
}

unsafe extern "system" fn worker_entry_wrapper(raw: *mut c_void) -> u32 {
    let (start, param) = {
        let _guard = ReentrancyGuard::force_enter();
        let ctx = Box::from_raw(raw as *mut WorkerTrampolineCtx);
        (ctx.start, ctx.param)
    };
    let birth_pid = real_current_pid_fast();
    let tid = GetCurrentThreadId();
    {
        let _guard = ReentrancyGuard::force_enter();
        if let Ok(mut list) = WORKER_TIDS.lock() {
            if !list.contains(&tid) {
                list.push(tid);
            }
        }
    }
    let code = start(param);
    let exit_tid = GetCurrentThreadId();
    crate::arena::invalidate_nv_bg_tid_cache(tid);
    crate::arena::invalidate_nv_bg_tid_cache(exit_tid);
    crate::cuda::purge_exited_thread_ctx_stack(tid, exit_tid);
    {
        let _guard = ReentrancyGuard::force_enter();
        if let Ok(mut list) = WORKER_TIDS.lock() {
            list.retain(|&x| x != tid && x != exit_tid);
        }
    }
    if real_current_pid_fast() != birth_pid {
        let _ = NtTerminateThread(-2isize as *mut c_void, code as i32);
    }
    code
}

pub unsafe extern "system" fn hook_create_thread(
    attrs: *mut c_void,
    stack_size: usize,
    start_address: Option<unsafe extern "system" fn(*mut c_void) -> u32>,
    parameter: *mut c_void,
    creation_flags: u32,
    thread_id: *mut u32,
) -> *mut c_void {
    let orig: CreateThreadFn = std::mem::transmute(ORIG_CREATE_THREAD.load(Ordering::Acquire));
    if !LEDGER_ACTIVE.load(Ordering::Acquire) || is_in_reentrancy() {
        return orig(
            attrs,
            stack_size,
            start_address,
            parameter,
            creation_flags,
            thread_id,
        );
    }
    let Some(real_start) = start_address else {
        return orig(
            attrs,
            stack_size,
            start_address,
            parameter,
            creation_flags,
            thread_id,
        );
    };
    let _guard = ReentrancyGuard::force_enter();
    let boxed = Box::new(WorkerTrampolineCtx {
        start: real_start,
        param: parameter,
    });
    let raw_ctx = Box::into_raw(boxed) as *mut c_void;
    let h = orig(
        attrs,
        stack_size,
        Some(worker_entry_wrapper),
        raw_ctx,
        creation_flags,
        thread_id,
    );
    if h.is_null() {
        let _ = Box::from_raw(raw_ctx as *mut WorkerTrampolineCtx);
    }
    h
}

pub fn register_restored_sync_objects(items: Vec<LedgerSyncObject>) {
    let _guard = ReentrancyGuard::force_enter();
    if let Ok(mut g) = SYNC_LEDGER.lock() {
        *g = items;
    }
}

pub fn register_restored_worker_tid(tid: u32) {
    let _guard = ReentrancyGuard::force_enter();
    if let Ok(mut g) = WORKER_TIDS.lock() {
        if !g.contains(&tid) {
            g.push(tid);
        }
    }
}

pub fn unregister_exited_worker_tid(tid: u32, alt_tid: u32) {
    let _guard = ReentrancyGuard::force_enter();
    if let Ok(mut g) = WORKER_TIDS.lock() {
        g.retain(|&x| x != tid && x != alt_tid);
    }
}

pub fn snapshot_ledger() -> (Vec<LedgerSyncObject>, Vec<u32>) {
    let _guard = ReentrancyGuard::force_enter();
    let syncs = SYNC_LEDGER.lock().map(|g| g.clone()).unwrap_or_default();
    let tids = WORKER_TIDS.lock().map(|g| g.clone()).unwrap_or_default();
    (syncs, tids)
}

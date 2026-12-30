use crate::arena::{is_in_reentrancy, real_current_pid_fast, ReentrancyGuard};
use ntcr_ipc::{LedgerObjectKind, LedgerSyncObject};
use ntcr_sys::{nt_ok, ObjectAttributes};
use std::ffi::c_void;
use std::ptr::null_mut;
use std::sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, Ordering};
use std::sync::Mutex;
use windows::Win32::System::Threading::GetCurrentThreadId;

#[link(name = "ntdll")]
extern "system" {
    fn NtTerminateThread(ThreadHandle: *mut c_void, ExitStatus: i32) -> i32;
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

pub static ORIG_NT_CREATE_EVENT: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_NT_CREATE_MUTANT: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_NT_CREATE_SEMAPHORE: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_NT_CLOSE: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_NT_WAIT_SINGLE: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_NT_WAIT_MULTI: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_NT_DELAY_EXEC: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_CREATE_THREAD: AtomicPtr<c_void> = AtomicPtr::new(null_mut());

static LEDGER_ACTIVE: AtomicBool = AtomicBool::new(false);
static QUIESCE_ACTIVE: AtomicBool = AtomicBool::new(false);
static PARKED_WORKERS: AtomicU32 = AtomicU32::new(0);
static WAITING_WORKERS: AtomicU32 = AtomicU32::new(0);

pub(crate) struct KernelWaitCounter;

impl KernelWaitCounter {
    #[inline]
    pub(crate) fn enter() -> Self {
        WAITING_WORKERS.fetch_add(1, Ordering::AcqRel);
        Self
    }
}

impl Drop for KernelWaitCounter {
    #[inline]
    fn drop(&mut self) {
        let _ = WAITING_WORKERS.fetch_update(Ordering::AcqRel, Ordering::Acquire, |v| {
            Some(v.saturating_sub(1))
        });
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

pub fn set_quiesce(active: bool) {
    QUIESCE_ACTIVE.store(active, Ordering::Release);
}

pub fn parked_or_waiting_worker_count() -> u32 {
    PARKED_WORKERS
        .load(Ordering::Acquire)
        .saturating_add(WAITING_WORKERS.load(Ordering::Acquire))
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
    if QUIESCE_ACTIVE.load(Ordering::Acquire) && !is_in_reentrancy() {
        let _g = ReentrancyGuard::force_enter();
        PARKED_WORKERS.fetch_add(1, Ordering::AcqRel);
        while QUIESCE_ACTIVE.load(Ordering::Acquire) {
            unsafe {
                let mut rel_1ms: i64 = -10_000;
                let _ = call_orig_nt_delay_exec(0, &mut rel_1ms);
            }
        }
        let _ = PARKED_WORKERS.fetch_update(Ordering::AcqRel, Ordering::Acquire, |v| {
            Some(v.saturating_sub(1))
        });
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
    check_quiesce_barrier();
    let st = (|| {
        let _wait_cnt = KernelWaitCounter::enter();

        if !timeout.is_null() {
            let raw_to = *timeout;
            if raw_to >= 0 {
                let pid_before = real_current_pid_fast();
                let st = call_orig_nt_wait_single(handle, alertable, timeout);
                if real_current_pid_fast() != pid_before && st != 0 && st != 0x0000_0102 {
                    return call_orig_nt_wait_single(handle, alertable, timeout);
                }
                return st;
            }
            let mut remaining_100ns = -raw_to;
            let slice_100ns: i64 = 200_000;
            while remaining_100ns > 0 {
                let step = remaining_100ns.min(slice_100ns);
                let mut rel = -step;
                let pid_before = real_current_pid_fast();
                let st = call_orig_nt_wait_single(handle, alertable, &mut rel);
                let pid_after = real_current_pid_fast();
                if pid_after != pid_before {
                    continue;
                }
                if st == 0x0000_0102 {
                    remaining_100ns -= step;
                    continue;
                }
                return st;
            }
            0x0000_0102
        } else {
            let slice_100ns: i64 = 200_000;
            loop {
                let mut rel = -slice_100ns;
                let pid_before = real_current_pid_fast();
                let st = call_orig_nt_wait_single(handle, alertable, &mut rel);
                if real_current_pid_fast() != pid_before {
                    continue;
                }
                if st == 0x0000_0102 {
                    continue;
                }
                return st;
            }
        }
    })();
    check_quiesce_barrier();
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
    check_quiesce_barrier();
    let st = (|| {
        let _wait_cnt = KernelWaitCounter::enter();

        if !timeout.is_null() {
            let raw_to = *timeout;
            if raw_to >= 0 {
                let pid_before = real_current_pid_fast();
                let st = call_orig_nt_wait_multi(count, handles, wait_type, alertable, timeout);
                if real_current_pid_fast() != pid_before && st != 0 && st != 0x0000_0102 {
                    return call_orig_nt_wait_multi(count, handles, wait_type, alertable, timeout);
                }
                return st;
            }
            let mut remaining_100ns = -raw_to;
            let slice_100ns: i64 = 200_000;
            while remaining_100ns > 0 {
                let step = remaining_100ns.min(slice_100ns);
                let mut rel = -step;
                let pid_before = real_current_pid_fast();
                let st = call_orig_nt_wait_multi(count, handles, wait_type, alertable, &mut rel);
                if real_current_pid_fast() != pid_before {
                    continue;
                }
                if st == 0x0000_0102 {
                    remaining_100ns -= step;
                    continue;
                }
                return st;
            }
            0x0000_0102
        } else {
            let slice_100ns: i64 = 200_000;
            loop {
                let mut rel = -slice_100ns;
                let pid_before = real_current_pid_fast();
                let st = call_orig_nt_wait_multi(count, handles, wait_type, alertable, &mut rel);
                if real_current_pid_fast() != pid_before {
                    continue;
                }
                if st == 0x0000_0102 {
                    continue;
                }
                return st;
            }
        }
    })();
    check_quiesce_barrier();
    st
}

pub unsafe extern "system" fn hook_nt_delay_execution(
    alertable: u8,
    delay_interval: *mut i64,
) -> i32 {
    let active = LEDGER_ACTIVE.load(Ordering::Acquire) && !is_in_reentrancy();
    if active {
        check_quiesce_barrier();
    }
    let st = {
        let _wait_cnt = KernelWaitCounter::enter();
        let pid_before = real_current_pid_fast();
        let s = call_orig_nt_delay_exec(alertable, delay_interval);
        if real_current_pid_fast() != pid_before {
            0
        } else {
            s
        }
    };
    if active {
        check_quiesce_barrier();
    }
    st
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

pub fn snapshot_ledger() -> (Vec<LedgerSyncObject>, Vec<u32>) {
    let _guard = ReentrancyGuard::force_enter();
    let syncs = SYNC_LEDGER.lock().map(|g| g.clone()).unwrap_or_default();
    let tids = WORKER_TIDS.lock().map(|g| g.clone()).unwrap_or_default();
    (syncs, tids)
}

#![allow(non_snake_case)]

mod allocator_private;
pub mod arena;
pub mod control;
pub mod cuda;
pub mod guard_hooks;
pub mod iocp;
pub mod ledger;
pub mod restore_inproc;

use allocator_private::RuntimePrivateAllocator;
use arena::{
    asm_hook_get_current_thread_id, asm_hook_rtl_allocate_heap, asm_hook_rtl_decode_pointer,
    asm_hook_rtl_encode_pointer, hook_discard_virtual_memory, hook_get_current_process_id,
    hook_nt_allocate_virtual_memory, hook_nt_allocate_virtual_memory_ex,
    hook_nt_free_virtual_memory, hook_nt_protect_virtual_memory,
    hook_nt_query_information_process, hook_rtl_delete_critical_section, hook_rtl_destroy_heap,
    hook_rtl_free_heap, hook_rtl_reallocate_heap, hook_rtl_size_heap, hook_rtl_validate_heap,
    init_arena_control, real_current_pid_fast, set_hooks_active, ReentrancyGuard, RuntimeInitMode,
    ORIG_DISCARD_VM_K32, ORIG_DISCARD_VM_KBASE, ORIG_GET_CURRENT_PID_K32,
    ORIG_GET_CURRENT_PID_KBASE, ORIG_GET_CURRENT_TID_K32, ORIG_GET_CURRENT_TID_KBASE,
    ORIG_NT_ALLOCATE_VM, ORIG_NT_ALLOCATE_VM_EX, ORIG_NT_FREE_VM, ORIG_NT_PROTECT_VM,
    ORIG_NT_QUERY_INFO_PROC, ORIG_RTL_ALLOCATE_HEAP, ORIG_RTL_DECODE_POINTER,
    ORIG_RTL_DELETE_CRITICAL_SECTION, ORIG_RTL_DESTROY_HEAP, ORIG_RTL_ENCODE_POINTER,
    ORIG_RTL_FREE_HEAP, ORIG_RTL_REALLOCATE_HEAP, ORIG_RTL_SIZE_HEAP, ORIG_RTL_VALIDATE_HEAP,
};
use control::start_control_server;
use guard_hooks::{
    current_cfg, hook_nt_create_file, hook_nt_create_user_process, hook_nt_delete_file,
    hook_nt_delete_key, hook_nt_open_file, hook_nt_query_attributes_file,
    hook_nt_query_full_attributes_file, hook_nt_query_information_by_name,
    hook_nt_set_information_file, hook_nt_set_value_key, hook_ws_connect, hook_ws_wsaconnect,
    init_guard_from_env, send_guard_rpc, ORIG_NT_CREATE_FILE, ORIG_NT_CREATE_USER_PROCESS,
    ORIG_NT_DELETE_FILE, ORIG_NT_DELETE_KEY, ORIG_NT_OPEN_FILE, ORIG_NT_QUERY_ATTR_FILE,
    ORIG_NT_QUERY_FULL_ATTR_FILE, ORIG_NT_QUERY_INFO_BY_NAME, ORIG_NT_SET_INFO_FILE,
    ORIG_NT_SET_VALUE_KEY, ORIG_WS_CONNECT, ORIG_WS_WSACONNECT,
};
use iocp::{
    hook_create_named_pipe_w, hook_get_queued_completion_status,
    hook_get_queued_completion_status_ex, hook_nt_alert_thread_by_thread_id,
    hook_nt_associate_wait_completion_packet, hook_nt_cancel_timer,
    hook_nt_cancel_wait_completion_packet, hook_nt_create_io_completion, hook_nt_create_timer,
    hook_nt_create_wait_completion_packet, hook_nt_map_view_of_section, hook_nt_read_file,
    hook_nt_remove_io_completion, hook_nt_remove_io_completion_ex, hook_nt_set_io_completion,
    hook_nt_set_timer, hook_nt_unmap_view_of_section, hook_nt_wait_for_alert_by_thread_id,
    hook_rtl_wait_on_address, hook_rtl_wake_address_all, hook_rtl_wake_address_single,
    hook_set_waitable_timer, hook_set_waitable_timer_ex, hook_wait_on_address,
    hook_win32_read_file, hook_ws_accept, hook_ws_bind, hook_ws_closesocket, hook_ws_ioctlsocket,
    hook_ws_listen, hook_ws_recv, hook_ws_select, hook_ws_setsockopt, hook_ws_socket,
    hook_wsa_accept, hook_wsa_event_select, hook_wsa_ioctl, hook_wsa_poll, hook_wsa_recv,
    hook_wsa_socket_w, FN_GETPEERNAME, FN_GETSOCKNAME, FN_WS_GETSOCKOPT, FN_WS_SELECT, FN_WS_SEND,
    ORIG_CREATE_NAMED_PIPE_W, ORIG_GQCS_EX_K32, ORIG_GQCS_EX_KBASE, ORIG_GQCS_K32,
    ORIG_GQCS_KBASE, ORIG_NT_ALERT_BY_TID, ORIG_NT_ASSOC_WAIT_PACKET, ORIG_NT_CANCEL_TIMER,
    ORIG_NT_CANCEL_WAIT_PACKET, ORIG_NT_CREATE_IOCP, ORIG_NT_CREATE_TIMER,
    ORIG_NT_CREATE_WAIT_PACKET, ORIG_NT_MAP_VIEW, ORIG_NT_READ_FILE, ORIG_NT_REMOVE_IOCP,
    ORIG_NT_REMOVE_IOCP_EX, ORIG_NT_SET_IOCP, ORIG_NT_SET_TIMER, ORIG_NT_UNMAP_VIEW,
    ORIG_NT_WAIT_ALERT_TID, ORIG_READ_FILE_K32, ORIG_READ_FILE_KBASE, ORIG_RTL_WAIT_ON_ADDR,
    ORIG_RTL_WAKE_ADDR_ALL, ORIG_RTL_WAKE_ADDR_SINGLE, ORIG_SET_WAITABLE_TIMER,
    ORIG_SET_WAITABLE_TIMER_EX, ORIG_WAIT_ON_ADDR_KBASE, ORIG_WSA_ACCEPT, ORIG_WSA_EVENT_SELECT,
    ORIG_WSA_IOCTL, ORIG_WSA_POLL, ORIG_WSA_RECV, ORIG_WSA_SOCKET_W, ORIG_WS_ACCEPT, ORIG_WS_BIND,
    ORIG_WS_CLOSESOCKET, ORIG_WS_IOCTLSOCKET, ORIG_WS_LISTEN, ORIG_WS_RECV, ORIG_WS_SELECT,
    ORIG_WS_SETSOCKOPT, ORIG_WS_SOCKET,
};
use ledger::{
    check_quiesce_barrier, hook_create_thread, hook_nt_close, hook_nt_create_event,
    hook_nt_create_mutant, hook_nt_create_semaphore, hook_nt_delay_execution,
    hook_nt_wait_for_multiple_objects, hook_nt_wait_for_single_object, hook_sleep, hook_sleep_ex,
    hook_wait_for_multiple_objects, hook_wait_for_multiple_objects_ex,
    hook_wait_for_single_object, hook_wait_for_single_object_ex, set_ledger_active,
    KernelWaitCounter, NtWaitForMultipleObjectsFn, ORIG_CREATE_THREAD, ORIG_NT_CLOSE,
    ORIG_NT_CREATE_EVENT, ORIG_NT_CREATE_MUTANT, ORIG_NT_CREATE_SEMAPHORE, ORIG_NT_DELAY_EXEC,
    ORIG_NT_WAIT_MULTI, ORIG_NT_WAIT_SINGLE, ORIG_SLEEP_EX_K32, ORIG_SLEEP_EX_KBASE,
    ORIG_SLEEP_K32, ORIG_SLEEP_KBASE, ORIG_WAIT_MULTI_EX_K32, ORIG_WAIT_MULTI_EX_KBASE,
    ORIG_WAIT_MULTI_K32, ORIG_WAIT_MULTI_KBASE, ORIG_WAIT_SINGLE_EX_K32, ORIG_WAIT_SINGLE_EX_KBASE,
    ORIG_WAIT_SINGLE_K32, ORIG_WAIT_SINGLE_KBASE,
};
use minhook::MinHook;
use ntcr_ipc::{
    GuardToRuntimeMsg, RuntimeToGuardMsg, ENV_BRANCH_ID, ENV_GUARD_PIPE, ENV_INBOX_PATH,
};
use std::ffi::c_void;
use std::os::windows::ffi::OsStrExt;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use windows::core::{s, w, PCSTR, PCWSTR};
use windows::Win32::Foundation::{CloseHandle, BOOL, HMODULE};
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress, LoadLibraryW};
use windows::Win32::System::Threading::{
    CreateEventW, FlsAlloc, SetEvent, TlsAlloc, FLS_OUT_OF_INDEXES, TLS_OUT_OF_INDEXES,
};

#[global_allocator]
static GLOBAL_PRIVATE_ALLOC: RuntimePrivateAllocator = RuntimePrivateAllocator::new();

static CORE_INSTALLED: AtomicBool = AtomicBool::new(false);
static BOUNDARY_SEQ: AtomicU32 = AtomicU32::new(1);

#[no_mangle]
pub extern "system" fn DllMain(_hmod: HMODULE, _reason: u32, _reserved: *mut c_void) -> BOOL {
    BOOL(1)
}

unsafe fn hook_export(
    module: HMODULE,
    symbol: PCSTR,
    detour: *mut c_void,
    orig_slot: &std::sync::atomic::AtomicPtr<c_void>,
) -> Result<(), &'static str> {
    let target = GetProcAddress(module, symbol).ok_or("GetProcAddress failed")?;
    let orig = MinHook::create_hook(target as *mut c_void, detour)
        .map_err(|_| "MinHook::create_hook failed")?;
    orig_slot.store(orig, Ordering::Release);
    Ok(())
}

unsafe fn hook_kbase_and_k32(
    kbase: HMODULE,
    k32: Option<HMODULE>,
    symbol: PCSTR,
    detour: *mut c_void,
    orig_kb: &std::sync::atomic::AtomicPtr<c_void>,
    orig_k32: &std::sync::atomic::AtomicPtr<c_void>,
) {
    let kb_addr = GetProcAddress(kbase, symbol).map(|f| f as usize);
    if kb_addr.is_some() {
        let _ = hook_export(kbase, symbol, detour, orig_kb);
    }
    if let Some(k32_mod) = k32 {
        let k32_addr = GetProcAddress(k32_mod, symbol).map(|f| f as usize);
        if k32_addr.is_some() && k32_addr != kb_addr {
            let _ = hook_export(k32_mod, symbol, detour, orig_k32);
        }
    }
}

pub(crate) unsafe fn install_runtime_core(mode: RuntimeInitMode) -> Result<(), &'static str> {
    if CORE_INSTALLED.swap(true, Ordering::AcqRel) {
        return Ok(());
    }

    init_arena_control(mode)?;
    let _guard = ReentrancyGuard::force_enter();

    init_guard_from_env()?;

    let ntdll = GetModuleHandleW(w!("ntdll.dll")).map_err(|_| "GetModuleHandleW(ntdll)")?;
    let kbase = GetModuleHandleW(w!("kernelbase.dll"))
        .or_else(|_| GetModuleHandleW(w!("kernel32.dll")))
        .map_err(|_| "GetModuleHandleW(kernelbase)")?;

    hook_export(
        ntdll,
        s!("RtlAllocateHeap"),
        asm_hook_rtl_allocate_heap as *mut c_void,
        &ORIG_RTL_ALLOCATE_HEAP,
    )?;
    hook_export(
        ntdll,
        s!("RtlFreeHeap"),
        hook_rtl_free_heap as *mut c_void,
        &ORIG_RTL_FREE_HEAP,
    )?;
    hook_export(
        ntdll,
        s!("RtlReAllocateHeap"),
        hook_rtl_reallocate_heap as *mut c_void,
        &ORIG_RTL_REALLOCATE_HEAP,
    )?;
    hook_export(
        ntdll,
        s!("RtlSizeHeap"),
        hook_rtl_size_heap as *mut c_void,
        &ORIG_RTL_SIZE_HEAP,
    )?;
    hook_export(
        ntdll,
        s!("RtlValidateHeap"),
        hook_rtl_validate_heap as *mut c_void,
        &ORIG_RTL_VALIDATE_HEAP,
    )?;
    let _ = hook_export(
        ntdll,
        s!("RtlDestroyHeap"),
        hook_rtl_destroy_heap as *mut c_void,
        &ORIG_RTL_DESTROY_HEAP,
    );
    let _ = hook_export(
        ntdll,
        s!("RtlEncodePointer"),
        asm_hook_rtl_encode_pointer as *mut c_void,
        &ORIG_RTL_ENCODE_POINTER,
    );
    let _ = hook_export(
        ntdll,
        s!("RtlDecodePointer"),
        asm_hook_rtl_decode_pointer as *mut c_void,
        &ORIG_RTL_DECODE_POINTER,
    );
    let _ = hook_export(
        ntdll,
        s!("RtlDeleteCriticalSection"),
        hook_rtl_delete_critical_section as *mut c_void,
        &ORIG_RTL_DELETE_CRITICAL_SECTION,
    );
    hook_export(
        ntdll,
        s!("NtAllocateVirtualMemory"),
        hook_nt_allocate_virtual_memory as *mut c_void,
        &ORIG_NT_ALLOCATE_VM,
    )?;
    let _ = hook_export(
        ntdll,
        s!("NtAllocateVirtualMemoryEx"),
        hook_nt_allocate_virtual_memory_ex as *mut c_void,
        &ORIG_NT_ALLOCATE_VM_EX,
    );
    hook_export(
        ntdll,
        s!("NtFreeVirtualMemory"),
        hook_nt_free_virtual_memory as *mut c_void,
        &ORIG_NT_FREE_VM,
    )?;
    hook_export(
        ntdll,
        s!("NtProtectVirtualMemory"),
        hook_nt_protect_virtual_memory as *mut c_void,
        &ORIG_NT_PROTECT_VM,
    )?;
    let _ = hook_export(
        ntdll,
        s!("NtMapViewOfSection"),
        hook_nt_map_view_of_section as *mut c_void,
        &ORIG_NT_MAP_VIEW,
    );
    let _ = hook_export(
        ntdll,
        s!("NtUnmapViewOfSection"),
        hook_nt_unmap_view_of_section as *mut c_void,
        &ORIG_NT_UNMAP_VIEW,
    );
    let _ = hook_export(
        ntdll,
        s!("NtCreateTimer"),
        hook_nt_create_timer as *mut c_void,
        &ORIG_NT_CREATE_TIMER,
    );
    let _ = hook_export(
        ntdll,
        s!("NtCancelTimer"),
        hook_nt_cancel_timer as *mut c_void,
        &ORIG_NT_CANCEL_TIMER,
    );
    let _ = hook_export(
        ntdll,
        s!("NtSetTimer"),
        hook_nt_set_timer as *mut c_void,
        &ORIG_NT_SET_TIMER,
    );
    let _ = hook_export(
        ntdll,
        s!("NtQueryInformationProcess"),
        hook_nt_query_information_process as *mut c_void,
        &ORIG_NT_QUERY_INFO_PROC,
    );
    let _ = hook_export(
        ntdll,
        s!("NtReadFile"),
        hook_nt_read_file as *mut c_void,
        &ORIG_NT_READ_FILE,
    );
    hook_export(
        ntdll,
        s!("LdrLoadDll"),
        cuda::hook_ldr_load_dll as *mut c_void,
        &cuda::ORIG_LDR_LOAD_DLL,
    )?;

    hook_export(
        ntdll,
        s!("NtCreateEvent"),
        hook_nt_create_event as *mut c_void,
        &ORIG_NT_CREATE_EVENT,
    )?;
    hook_export(
        ntdll,
        s!("NtCreateMutant"),
        hook_nt_create_mutant as *mut c_void,
        &ORIG_NT_CREATE_MUTANT,
    )?;
    hook_export(
        ntdll,
        s!("NtCreateSemaphore"),
        hook_nt_create_semaphore as *mut c_void,
        &ORIG_NT_CREATE_SEMAPHORE,
    )?;
    hook_export(
        ntdll,
        s!("NtClose"),
        hook_nt_close as *mut c_void,
        &ORIG_NT_CLOSE,
    )?;
    hook_export(
        ntdll,
        s!("NtWaitForSingleObject"),
        hook_nt_wait_for_single_object as *mut c_void,
        &ORIG_NT_WAIT_SINGLE,
    )?;
    hook_export(
        ntdll,
        s!("NtWaitForMultipleObjects"),
        hook_nt_wait_for_multiple_objects as *mut c_void,
        &ORIG_NT_WAIT_MULTI,
    )?;
    hook_export(
        ntdll,
        s!("NtDelayExecution"),
        hook_nt_delay_execution as *mut c_void,
        &ORIG_NT_DELAY_EXEC,
    )?;
    hook_export(
        ntdll,
        s!("NtCreateIoCompletion"),
        hook_nt_create_io_completion as *mut c_void,
        &ORIG_NT_CREATE_IOCP,
    )?;
    hook_export(
        ntdll,
        s!("NtSetIoCompletion"),
        hook_nt_set_io_completion as *mut c_void,
        &ORIG_NT_SET_IOCP,
    )?;
    hook_export(
        ntdll,
        s!("NtRemoveIoCompletion"),
        hook_nt_remove_io_completion as *mut c_void,
        &ORIG_NT_REMOVE_IOCP,
    )?;
    hook_export(
        ntdll,
        s!("NtRemoveIoCompletionEx"),
        hook_nt_remove_io_completion_ex as *mut c_void,
        &ORIG_NT_REMOVE_IOCP_EX,
    )?;
    let _ = hook_export(
        ntdll,
        s!("NtCreateWaitCompletionPacket"),
        hook_nt_create_wait_completion_packet as *mut c_void,
        &ORIG_NT_CREATE_WAIT_PACKET,
    );
    let _ = hook_export(
        ntdll,
        s!("NtAssociateWaitCompletionPacket"),
        hook_nt_associate_wait_completion_packet as *mut c_void,
        &ORIG_NT_ASSOC_WAIT_PACKET,
    );
    let _ = hook_export(
        ntdll,
        s!("NtCancelWaitCompletionPacket"),
        hook_nt_cancel_wait_completion_packet as *mut c_void,
        &ORIG_NT_CANCEL_WAIT_PACKET,
    );
    let _ = hook_export(
        ntdll,
        s!("NtWaitForAlertByThreadId"),
        hook_nt_wait_for_alert_by_thread_id as *mut c_void,
        &ORIG_NT_WAIT_ALERT_TID,
    );
    let _ = hook_export(
        ntdll,
        s!("NtAlertThreadByThreadId"),
        hook_nt_alert_thread_by_thread_id as *mut c_void,
        &ORIG_NT_ALERT_BY_TID,
    );
    let _ = hook_export(
        ntdll,
        s!("RtlWaitOnAddress"),
        hook_rtl_wait_on_address as *mut c_void,
        &ORIG_RTL_WAIT_ON_ADDR,
    );
    let _ = hook_export(
        ntdll,
        s!("RtlWakeAddressSingle"),
        hook_rtl_wake_address_single as *mut c_void,
        &ORIG_RTL_WAKE_ADDR_SINGLE,
    );
    let _ = hook_export(
        ntdll,
        s!("RtlWakeAddressAll"),
        hook_rtl_wake_address_all as *mut c_void,
        &ORIG_RTL_WAKE_ADDR_ALL,
    );

    hook_export(
        kbase,
        s!("CreateThread"),
        hook_create_thread as *mut c_void,
        &ORIG_CREATE_THREAD,
    )?;
    let _ = hook_export(
        kbase,
        s!("CreateNamedPipeW"),
        hook_create_named_pipe_w as *mut c_void,
        &ORIG_CREATE_NAMED_PIPE_W,
    );
    let _ = hook_export(
        kbase,
        s!("SetWaitableTimer"),
        hook_set_waitable_timer as *mut c_void,
        &ORIG_SET_WAITABLE_TIMER,
    );
    let _ = hook_export(
        kbase,
        s!("SetWaitableTimerEx"),
        hook_set_waitable_timer_ex as *mut c_void,
        &ORIG_SET_WAITABLE_TIMER_EX,
    );
    let k32_opt = GetModuleHandleW(w!("kernel32.dll")).ok();
    hook_kbase_and_k32(
        kbase,
        k32_opt,
        s!("GetCurrentProcessId"),
        hook_get_current_process_id as *mut c_void,
        &ORIG_GET_CURRENT_PID_KBASE,
        &ORIG_GET_CURRENT_PID_K32,
    );
    hook_kbase_and_k32(
        kbase,
        k32_opt,
        s!("GetCurrentThreadId"),
        asm_hook_get_current_thread_id as *mut c_void,
        &ORIG_GET_CURRENT_TID_KBASE,
        &ORIG_GET_CURRENT_TID_K32,
    );
    hook_kbase_and_k32(
        kbase,
        k32_opt,
        s!("DiscardVirtualMemory"),
        hook_discard_virtual_memory as *mut c_void,
        &ORIG_DISCARD_VM_KBASE,
        &ORIG_DISCARD_VM_K32,
    );
    hook_kbase_and_k32(
        kbase,
        k32_opt,
        s!("Sleep"),
        hook_sleep as *mut c_void,
        &ORIG_SLEEP_KBASE,
        &ORIG_SLEEP_K32,
    );
    hook_kbase_and_k32(
        kbase,
        k32_opt,
        s!("SleepEx"),
        hook_sleep_ex as *mut c_void,
        &ORIG_SLEEP_EX_KBASE,
        &ORIG_SLEEP_EX_K32,
    );
    hook_kbase_and_k32(
        kbase,
        k32_opt,
        s!("WaitForSingleObject"),
        hook_wait_for_single_object as *mut c_void,
        &ORIG_WAIT_SINGLE_KBASE,
        &ORIG_WAIT_SINGLE_K32,
    );
    hook_kbase_and_k32(
        kbase,
        k32_opt,
        s!("WaitForSingleObjectEx"),
        hook_wait_for_single_object_ex as *mut c_void,
        &ORIG_WAIT_SINGLE_EX_KBASE,
        &ORIG_WAIT_SINGLE_EX_K32,
    );
    hook_kbase_and_k32(
        kbase,
        k32_opt,
        s!("WaitForMultipleObjects"),
        hook_wait_for_multiple_objects as *mut c_void,
        &ORIG_WAIT_MULTI_KBASE,
        &ORIG_WAIT_MULTI_K32,
    );
    hook_kbase_and_k32(
        kbase,
        k32_opt,
        s!("WaitForMultipleObjectsEx"),
        hook_wait_for_multiple_objects_ex as *mut c_void,
        &ORIG_WAIT_MULTI_EX_KBASE,
        &ORIG_WAIT_MULTI_EX_K32,
    );
    let _ = hook_export(
        kbase,
        s!("WaitOnAddress"),
        hook_wait_on_address as *mut c_void,
        &ORIG_WAIT_ON_ADDR_KBASE,
    );
    hook_kbase_and_k32(
        kbase,
        k32_opt,
        s!("GetQueuedCompletionStatus"),
        hook_get_queued_completion_status as *mut c_void,
        &ORIG_GQCS_KBASE,
        &ORIG_GQCS_K32,
    );
    hook_kbase_and_k32(
        kbase,
        k32_opt,
        s!("GetQueuedCompletionStatusEx"),
        hook_get_queued_completion_status_ex as *mut c_void,
        &ORIG_GQCS_EX_KBASE,
        &ORIG_GQCS_EX_K32,
    );
    hook_kbase_and_k32(
        kbase,
        k32_opt,
        s!("ReadFile"),
        hook_win32_read_file as *mut c_void,
        &ORIG_READ_FILE_KBASE,
        &ORIG_READ_FILE_K32,
    );

    hook_export(
        ntdll,
        s!("NtCreateFile"),
        hook_nt_create_file as *mut c_void,
        &ORIG_NT_CREATE_FILE,
    )?;
    hook_export(
        ntdll,
        s!("NtOpenFile"),
        hook_nt_open_file as *mut c_void,
        &ORIG_NT_OPEN_FILE,
    )?;
    hook_export(
        ntdll,
        s!("NtDeleteFile"),
        hook_nt_delete_file as *mut c_void,
        &ORIG_NT_DELETE_FILE,
    )?;
    hook_export(
        ntdll,
        s!("NtQueryAttributesFile"),
        hook_nt_query_attributes_file as *mut c_void,
        &ORIG_NT_QUERY_ATTR_FILE,
    )?;
    hook_export(
        ntdll,
        s!("NtQueryFullAttributesFile"),
        hook_nt_query_full_attributes_file as *mut c_void,
        &ORIG_NT_QUERY_FULL_ATTR_FILE,
    )?;
    let _ = hook_export(
        ntdll,
        s!("NtQueryInformationByName"),
        hook_nt_query_information_by_name as *mut c_void,
        &ORIG_NT_QUERY_INFO_BY_NAME,
    );
    hook_export(
        ntdll,
        s!("NtSetInformationFile"),
        hook_nt_set_information_file as *mut c_void,
        &ORIG_NT_SET_INFO_FILE,
    )?;
    hook_export(
        ntdll,
        s!("NtSetValueKey"),
        hook_nt_set_value_key as *mut c_void,
        &ORIG_NT_SET_VALUE_KEY,
    )?;
    hook_export(
        ntdll,
        s!("NtDeleteKey"),
        hook_nt_delete_key as *mut c_void,
        &ORIG_NT_DELETE_KEY,
    )?;
    hook_export(
        ntdll,
        s!("NtCreateUserProcess"),
        hook_nt_create_user_process as *mut c_void,
        &ORIG_NT_CREATE_USER_PROCESS,
    )?;

    let (ws2_opt, loaded_ws2_now) = if let Ok(existing) = GetModuleHandleW(w!("ws2_32.dll")) {
        (Some(existing), false)
    } else if let Ok(loaded) = LoadLibraryW(w!("ws2_32.dll")) {
        (Some(loaded), true)
    } else {
        (None, false)
    };
    if loaded_ws2_now {
        arena::refresh_module_alloc_ranges();
    }
    if let Some(ws2) = ws2_opt {
        if let Some(gsn) = GetProcAddress(ws2, s!("getsockname")) {
            FN_GETSOCKNAME.store(gsn as *mut c_void, Ordering::Release);
        }
        if let Some(gpn) = GetProcAddress(ws2, s!("getpeername")) {
            FN_GETPEERNAME.store(gpn as *mut c_void, Ordering::Release);
        }
        if let Some(gso) = GetProcAddress(ws2, s!("getsockopt")) {
            FN_WS_GETSOCKOPT.store(gso as *mut c_void, Ordering::Release);
        }
        if let Some(snd) = GetProcAddress(ws2, s!("send")) {
            FN_WS_SEND.store(snd as *mut c_void, Ordering::Release);
        }
        if let Some(sel) = GetProcAddress(ws2, s!("select")) {
            FN_WS_SELECT.store(sel as *mut c_void, Ordering::Release);
        }
        hook_export(
            ws2,
            s!("connect"),
            hook_ws_connect as *mut c_void,
            &ORIG_WS_CONNECT,
        )?;
        hook_export(
            ws2,
            s!("WSAConnect"),
            hook_ws_wsaconnect as *mut c_void,
            &ORIG_WS_WSACONNECT,
        )?;
        let _ = hook_export(
            ws2,
            s!("WSASocketW"),
            hook_wsa_socket_w as *mut c_void,
            &ORIG_WSA_SOCKET_W,
        );
        let _ = hook_export(
            ws2,
            s!("socket"),
            hook_ws_socket as *mut c_void,
            &ORIG_WS_SOCKET,
        );
        let _ = hook_export(
            ws2,
            s!("setsockopt"),
            hook_ws_setsockopt as *mut c_void,
            &ORIG_WS_SETSOCKOPT,
        );
        let _ = hook_export(
            ws2,
            s!("bind"),
            hook_ws_bind as *mut c_void,
            &ORIG_WS_BIND,
        );
        let _ = hook_export(
            ws2,
            s!("listen"),
            hook_ws_listen as *mut c_void,
            &ORIG_WS_LISTEN,
        );
        let _ = hook_export(
            ws2,
            s!("closesocket"),
            hook_ws_closesocket as *mut c_void,
            &ORIG_WS_CLOSESOCKET,
        );
        let _ = hook_export(
            ws2,
            s!("WSAIoctl"),
            hook_wsa_ioctl as *mut c_void,
            &ORIG_WSA_IOCTL,
        );
        let _ = hook_export(
            ws2,
            s!("ioctlsocket"),
            hook_ws_ioctlsocket as *mut c_void,
            &ORIG_WS_IOCTLSOCKET,
        );
        let _ = hook_export(
            ws2,
            s!("WSAEventSelect"),
            hook_wsa_event_select as *mut c_void,
            &ORIG_WSA_EVENT_SELECT,
        );
        let _ = hook_export(
            ws2,
            s!("accept"),
            hook_ws_accept as *mut c_void,
            &ORIG_WS_ACCEPT,
        );
        let _ = hook_export(
            ws2,
            s!("WSAAccept"),
            hook_wsa_accept as *mut c_void,
            &ORIG_WSA_ACCEPT,
        );
        let _ = hook_export(
            ws2,
            s!("recv"),
            hook_ws_recv as *mut c_void,
            &ORIG_WS_RECV,
        );
        let _ = hook_export(
            ws2,
            s!("WSARecv"),
            hook_wsa_recv as *mut c_void,
            &ORIG_WSA_RECV,
        );
        let _ = hook_export(
            ws2,
            s!("select"),
            hook_ws_select as *mut c_void,
            &ORIG_WS_SELECT,
        );
        let _ = hook_export(
            ws2,
            s!("WSAPoll"),
            hook_wsa_poll as *mut c_void,
            &ORIG_WSA_POLL,
        );
    }

    MinHook::enable_all_hooks().map_err(|_| "MinHook::enable_all_hooks failed")?;
    if matches!(mode, RuntimeInitMode::LaunchFresh) {
        for _ in 0..24 {
            let idx = TlsAlloc();
            if idx == TLS_OUT_OF_INDEXES || idx >= 23 {
                break;
            }
        }
        for _ in 0..24 {
            let fidx = FlsAlloc(None);
            if fidx == FLS_OUT_OF_INDEXES || fidx >= 23 {
                break;
            }
        }
    }
    ledger::register_main_tid(arena::current_tid_fast());
    set_hooks_active(true);
    set_ledger_active(true);
    cuda::try_install_if_nvcuda_present();
    Ok(())
}

#[no_mangle]
pub unsafe extern "system" fn ntcr_runtime_init() -> u32 {
    if let Err(reason) = install_runtime_core(RuntimeInitMode::LaunchFresh) {
        eprintln!("[ntcr-runtime] fatal initialization failure: {reason}");
        std::process::exit(98);
    }
    let _guard = ReentrancyGuard::force_enter();
    start_control_server();
    if let Ok(pipe) = std::env::var(ENV_GUARD_PIPE) {
        let cfg = current_cfg();
        let branch_id = std::env::var(ENV_BRANCH_ID).unwrap_or_else(|_| "main".into());
        let resp = send_guard_rpc(
            &pipe,
            &RuntimeToGuardMsg::Hello {
                pid: real_current_pid_fast(),
                branch_id,
                auth_token: cfg.auth_token,
                policy_hash: cfg.policy_hash,
            },
        );
        if !matches!(resp, Some(GuardToRuntimeMsg::Ack) | Some(GuardToRuntimeMsg::Allow)) {
            eprintln!("[ntcr-runtime] guard handshake rejected");
            std::process::exit(98);
        }
    }
    0
}

#[no_mangle]
pub unsafe extern "system" fn ntcr_runtime_restore() -> ! {
    restore_inproc::enter_inproc_restore()
}

#[no_mangle]
pub extern "system" fn ntcr_safepoint() {
    check_quiesce_barrier();
}

#[no_mangle]
pub unsafe extern "C" fn ntcr_cuda_seal_immutable(dptr: u64) -> i32 {
    cuda::seal_immutable_vmm_extent(dptr)
}

fn count_inbox_lines() -> u32 {
    let _guard = ReentrancyGuard::force_enter();
    let Ok(path) = std::env::var(ENV_INBOX_PATH) else {
        return 0;
    };
    let Ok(text) = std::fs::read_to_string(path) else {
        return 0;
    };
    text.lines().filter(|l| !l.trim().is_empty()).count() as u32
}

unsafe fn create_named_manual_event(name: &str) -> Result<windows::Win32::Foundation::HANDLE, ()> {
    let wide: Vec<u16> = std::ffi::OsStr::new(name)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    CreateEventW(None, true, false, PCWSTR(wide.as_ptr())).map_err(|_| ())
}

#[no_mangle]
pub unsafe extern "system" fn ntcr_action_boundary(step_ptr: *const u8, step_len: usize) -> u32 {
    let step_name = if !step_ptr.is_null() && step_len > 0 {
        String::from_utf8_lossy(std::slice::from_raw_parts(step_ptr, step_len)).to_string()
    } else {
        "step".to_string()
    };

    let before_pid = real_current_pid_fast();
    let before_inbox = count_inbox_lines();
    let seq = BOUNDARY_SEQ.fetch_add(1, Ordering::AcqRel);

    let (park_event, arm_event, fail_event) = {
        let _guard = ReentrancyGuard::force_enter();
        let Ok(pipe) = std::env::var(ENV_GUARD_PIPE) else {
            return 0;
        };
        let cfg = current_cfg();
        let Ok(prk) = create_named_manual_event(&format!(r"Local\ntcr_prk_{before_pid}_{seq}"))
        else {
            std::process::exit(97);
        };
        let Ok(arm) = create_named_manual_event(&format!(r"Local\ntcr_arm_{before_pid}_{seq}"))
        else {
            let _ = CloseHandle(prk);
            std::process::exit(97);
        };
        let Ok(fl) = create_named_manual_event(&format!(r"Local\ntcr_fail_{before_pid}_{seq}"))
        else {
            let _ = CloseHandle(prk);
            let _ = CloseHandle(arm);
            std::process::exit(97);
        };
        let encoded_step = format!("{seq}:{step_name}");
        let resp = send_guard_rpc(
            &pipe,
            &RuntimeToGuardMsg::ActionBoundary {
                pid: before_pid,
                step_name: encoded_step,
                auth_token: cfg.auth_token,
            },
        );
        if !matches!(
            resp,
            Some(GuardToRuntimeMsg::Ack) | Some(GuardToRuntimeMsg::BoundaryCheckpointed { .. })
        ) {
            let _ = CloseHandle(prk);
            let _ = CloseHandle(arm);
            let _ = CloseHandle(fl);
            std::process::exit(97);
        }
        (prk, arm, fl)
    };

    let _ = SetEvent(park_event);
    let orig_wait_multi: NtWaitForMultipleObjectsFn =
        std::mem::transmute(ORIG_NT_WAIT_MULTI.load(Ordering::Acquire));
    let raw_handles = [arm_event.0, fail_event.0];
    let mut waited_slices = 0u32;
    let mut boundary_failed = false;

    {
        let _wait_cnt = KernelWaitCounter::enter();
        while real_current_pid_fast() == before_pid && waited_slices < 1500 {
            let mut rel: i64 = -200_000;
            let st = orig_wait_multi(2, raw_handles.as_ptr(), 1, 0, &mut rel);
            if real_current_pid_fast() != before_pid {
                break;
            }
            if st == 0 {
                break;
            }
            if st == 1 {
                boundary_failed = true;
                break;
            }
            waited_slices += 1;
        }
    }

    if real_current_pid_fast() == before_pid {
        let _guard = ReentrancyGuard::force_enter();
        let _ = CloseHandle(park_event);
        let _ = CloseHandle(arm_event);
        let _ = CloseHandle(fail_event);
        if boundary_failed || waited_slices >= 1500 {
            std::process::exit(97);
        }
    }

    let after_inbox = count_inbox_lines();
    if after_inbox > before_inbox {
        after_inbox
    } else {
        0
    }
}

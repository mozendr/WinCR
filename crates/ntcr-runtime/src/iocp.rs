use crate::arena::{
    futex_clear_waiter, futex_collect_waiters, futex_register_waiter, futex_update_waiter,
    is_in_reentrancy, real_current_pid_fast, ReentrancyGuard,
};
use crate::ledger::{
    check_quiesce_barrier, is_ledger_active, is_quiesce_requested, KernelWaitCounter,
    SelectPollGuard,
};
use ntcr_format::in_runtime_private;
use ntcr_ipc::{
    decode_frame, encode_frame, normalize_escrow_pipe_name, EscrowControlReq, EscrowControlResp,
    EscrowedSocketMeta, LedgerIocpAssociation, LedgerIocpPort, LedgerMappedSectionView,
    LedgerNamedPipe, LedgerPendingAcceptEx, LedgerPendingWsaRecv, LedgerQueuedPacket,
    LedgerWaitPacket, LedgerWinsockSocket, ENV_TCP_ESCROW_PIPE,
};
use ntcr_sys::{
    nt_ok, FileIoCompletionInformation, FileModeInformation, IoCompletionBasicInformation,
    IoStatusBlock, NtQueryInformationFile, NtQueryIoCompletion, NtQueryObject, NtSetIoCompletion,
    ObjectAttributes, UnicodeString,
};
use std::collections::{HashMap, VecDeque};
use std::ffi::c_void;
use std::ptr::{copy_nonoverlapping, null_mut};
use std::sync::atomic::{
    AtomicBool, AtomicPtr, AtomicU16, AtomicU32, AtomicU64, AtomicU8, Ordering,
};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use std::os::windows::ffi::OsStrExt;
use windows::core::{s, w, PCWSTR};
use windows::Win32::Foundation::{
    CloseHandle, SetLastError, GENERIC_READ, GENERIC_WRITE, HANDLE, WIN32_ERROR,
};
use windows::Win32::Networking::WinSock::{WSAGetLastError, WSASetLastError, SOCKADDR};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, GetFileType, ReadFile, WriteFile, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ,
    FILE_SHARE_WRITE, FILE_TYPE_PIPE, OPEN_EXISTING,
};
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows::Win32::System::Memory::{VirtualQuery, MEMORY_BASIC_INFORMATION, MEM_MAPPED};
use windows::Win32::System::Pipes::{GetNamedPipeHandleStateW, GetNamedPipeInfo, PeekNamedPipe};
use windows::Win32::System::SystemInformation::GetSystemTimeAsFileTime;
use windows::Win32::System::Threading::{GetCurrentThreadId, SetEvent};

const STATUS_TIMEOUT_CODE: i32 = 0x0000_0102;
const STATUS_INVALID_PARAMETER_CODE: i32 = -1073741811;
const SIO_GET_EXTENSION_FUNCTION_POINTER_CODE: u32 = 0xC800_0006;
const FIONBIO_CODE_U32: u32 = 0x8004_667E;
const FIONREAD_CODE_I32: i32 = 0x4004_667F_u32 as i32;
const MSG_PEEK_FLAG: i32 = 0x0002;
const SO_UPDATE_ACCEPT_CONTEXT_OPT: i32 = 0x700B;
const SO_UPDATE_CONNECT_CONTEXT_OPT: i32 = 0x7010;
const WSA_IO_PENDING_CODE: i32 = 997;
const WSAEACCES_CODE: i32 = 10013;

const WSAID_ACCEPTEX_BYTES: [u8; 16] = [
    0xf1, 0x7d, 0x36, 0xb5, 0xac, 0xcb, 0xcf, 0x11, 0x95, 0xca, 0x00, 0x80, 0x5f, 0x48, 0xa1, 0x92,
];
const WSAID_CONNECTEX_BYTES: [u8; 16] = [
    0xb9, 0x07, 0xa2, 0x25, 0xf3, 0xdd, 0x60, 0x46, 0x8e, 0xe9, 0x76, 0xe5, 0x8c, 0x74, 0x06, 0x3e,
];

#[repr(C)]
pub struct WsaBuf {
    pub len: u32,
    pub buf: *mut u8,
}

#[repr(C)]
pub struct WinFdSet {
    pub fd_count: u32,
    pub fd_array: [usize; 1],
}

#[repr(C)]
pub struct WinTimeval {
    pub tv_sec: i32,
    pub tv_usec: i32,
}

#[repr(C)]
pub struct WsaPollFd {
    pub fd: usize,
    pub events: i16,
    pub revents: i16,
}

pub type NtCreateIoCompletionFn =
    unsafe extern "system" fn(*mut *mut c_void, u32, *mut ObjectAttributes, u32) -> i32;
pub type NtSetIoCompletionFn =
    unsafe extern "system" fn(*mut c_void, usize, usize, i32, usize) -> i32;
pub type NtRemoveIoCompletionFn = unsafe extern "system" fn(
    *mut c_void,
    *mut usize,
    *mut usize,
    *mut IoStatusBlock,
    *mut i64,
) -> i32;
pub type NtRemoveIoCompletionExFn = unsafe extern "system" fn(
    *mut c_void,
    *mut FileIoCompletionInformation,
    u32,
    *mut u32,
    *mut i64,
    u8,
) -> i32;
pub type NtCreateWaitCompletionPacketFn =
    unsafe extern "system" fn(*mut *mut c_void, u32, *mut ObjectAttributes) -> i32;
pub type NtAssociateWaitCompletionPacketFn = unsafe extern "system" fn(
    *mut c_void,
    *mut c_void,
    *mut c_void,
    *mut c_void,
    *mut c_void,
    i32,
    usize,
    *mut u8,
) -> i32;
pub type NtCancelWaitCompletionPacketFn = unsafe extern "system" fn(*mut c_void, u8) -> i32;
pub type NtWaitForAlertByThreadIdFn = unsafe extern "system" fn(*mut c_void, *mut i64) -> i32;
pub type NtAlertThreadByThreadIdFn = unsafe extern "system" fn(usize) -> i32;
pub type RtlWaitOnAddressFn =
    unsafe extern "system" fn(*const c_void, *const c_void, usize, *mut i64) -> i32;
pub type RtlWakeAddressSingleFn = unsafe extern "system" fn(*const c_void);
pub type RtlWakeAddressAllFn = unsafe extern "system" fn(*const c_void);
pub type CreateNamedPipeWFn = unsafe extern "system" fn(
    PCWSTR,
    u32,
    u32,
    u32,
    u32,
    u32,
    u32,
    *const c_void,
) -> HANDLE;

pub type NtMapViewOfSectionFn = unsafe extern "system" fn(
    *mut c_void,
    *mut c_void,
    *mut *mut c_void,
    usize,
    usize,
    *mut i64,
    *mut usize,
    u32,
    u32,
    u32,
) -> i32;
pub type NtUnmapViewOfSectionFn = unsafe extern "system" fn(*mut c_void, *mut c_void) -> i32;
pub type NtCreateTimerFn =
    unsafe extern "system" fn(*mut *mut c_void, u32, *mut ObjectAttributes, u32) -> i32;
pub type NtCancelTimerFn = unsafe extern "system" fn(*mut c_void, *mut u8) -> i32;
pub type NtSetTimerFn = unsafe extern "system" fn(
    *mut c_void,
    *const i64,
    *const c_void,
    *const c_void,
    u8,
    i32,
    *mut u8,
) -> i32;
pub type SetWaitableTimerFn = unsafe extern "system" fn(
    HANDLE,
    *const i64,
    i32,
    *const c_void,
    *const c_void,
    i32,
) -> i32;
pub type SetWaitableTimerExFn = unsafe extern "system" fn(
    HANDLE,
    *const i64,
    i32,
    *const c_void,
    *const c_void,
    *const c_void,
    u32,
) -> i32;
pub type NtReadFileFn = unsafe extern "system" fn(
    *mut c_void,
    *mut c_void,
    *mut c_void,
    *mut c_void,
    *mut IoStatusBlock,
    *mut c_void,
    u32,
    *const i64,
    *const u32,
) -> i32;

pub type WsaSocketWFn =
    unsafe extern "system" fn(i32, i32, i32, *const c_void, u32, u32) -> usize;
pub type WsSocketFn = unsafe extern "system" fn(i32, i32, i32) -> usize;
pub type WsSetsockoptFn = unsafe extern "system" fn(usize, i32, i32, *const u8, i32) -> i32;
pub type WsBindFn = unsafe extern "system" fn(usize, *const SOCKADDR, i32) -> i32;
pub type WsListenFn = unsafe extern "system" fn(usize, i32) -> i32;
pub type WsClosesocketFn = unsafe extern "system" fn(usize) -> i32;
pub type WsGetsocknameFn = unsafe extern "system" fn(usize, *mut u8, *mut i32) -> i32;
pub type WsGetpeernameFn = unsafe extern "system" fn(usize, *mut u8, *mut i32) -> i32;
pub type WsGetsockoptFn = unsafe extern "system" fn(usize, i32, i32, *mut u8, *mut i32) -> i32;
pub type WsSendFn = unsafe extern "system" fn(usize, *const u8, i32, i32) -> i32;
pub type WsSelectFn = unsafe extern "system" fn(
    i32,
    *mut WinFdSet,
    *mut WinFdSet,
    *mut WinFdSet,
    *const WinTimeval,
) -> i32;
pub type WsaPollFn = unsafe extern "system" fn(*mut WsaPollFd, u32, i32) -> i32;
pub type WsIoctlsocketFn = unsafe extern "system" fn(usize, i32, *mut u32) -> i32;
pub type WsaEventSelectFn = unsafe extern "system" fn(usize, *mut c_void, i32) -> i32;
pub type WsAcceptFn = unsafe extern "system" fn(usize, *mut SOCKADDR, *mut i32) -> usize;
pub type WsaAcceptFn =
    unsafe extern "system" fn(usize, *mut SOCKADDR, *mut i32, *const c_void, usize) -> usize;
pub type WsRecvFn = unsafe extern "system" fn(usize, *mut u8, i32, i32) -> i32;
pub type WsaRecvFn = unsafe extern "system" fn(
    usize,
    *mut WsaBuf,
    u32,
    *mut u32,
    *mut u32,
    *mut c_void,
    *mut c_void,
) -> i32;
pub type WsaIoctlFn = unsafe extern "system" fn(
    usize,
    u32,
    *const c_void,
    u32,
    *mut c_void,
    u32,
    *mut u32,
    *mut c_void,
    *mut c_void,
) -> i32;
pub type AcceptExFn = unsafe extern "system" fn(
    usize,
    usize,
    *mut c_void,
    u32,
    u32,
    u32,
    *mut u32,
    *mut c_void,
) -> i32;
pub type ConnectExFn = unsafe extern "system" fn(
    usize,
    *const SOCKADDR,
    i32,
    *const c_void,
    u32,
    *mut u32,
    *mut c_void,
) -> i32;

#[link(name = "ntdll")]
extern "system" {
    fn RtlNtStatusToDosError(Status: i32) -> u32;
}

pub type Win32WaitOnAddressFn =
    unsafe extern "system" fn(*const c_void, *const c_void, usize, u32) -> i32;
pub type Win32GqcsFn =
    unsafe extern "system" fn(*mut c_void, *mut u32, *mut usize, *mut *mut c_void, u32) -> i32;
pub type Win32GqcsExFn = unsafe extern "system" fn(
    *mut c_void,
    *mut FileIoCompletionInformation,
    u32,
    *mut u32,
    u32,
    i32,
) -> i32;
pub type Win32ReadFileFn =
    unsafe extern "system" fn(*mut c_void, *mut c_void, u32, *mut u32, *mut c_void) -> i32;

pub static ORIG_NT_CREATE_IOCP: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_NT_SET_IOCP: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_NT_REMOVE_IOCP: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_NT_REMOVE_IOCP_EX: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_NT_CREATE_WAIT_PACKET: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_NT_ASSOC_WAIT_PACKET: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_NT_CANCEL_WAIT_PACKET: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_NT_WAIT_ALERT_TID: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_NT_ALERT_BY_TID: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_RTL_WAIT_ON_ADDR: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_RTL_WAKE_ADDR_SINGLE: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_RTL_WAKE_ADDR_ALL: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_CREATE_NAMED_PIPE_W: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_NT_MAP_VIEW: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_NT_UNMAP_VIEW: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_NT_CREATE_TIMER: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_NT_CANCEL_TIMER: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_NT_SET_TIMER: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_SET_WAITABLE_TIMER: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_SET_WAITABLE_TIMER_EX: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_NT_READ_FILE: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_WAIT_ON_ADDR_KBASE: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_GQCS_KBASE: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_GQCS_K32: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_GQCS_EX_KBASE: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_GQCS_EX_K32: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_READ_FILE_KBASE: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_READ_FILE_K32: AtomicPtr<c_void> = AtomicPtr::new(null_mut());

pub static ORIG_WSA_SOCKET_W: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_WS_SOCKET: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_WS_SETSOCKOPT: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_WS_BIND: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_WS_LISTEN: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_WS_CLOSESOCKET: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_WSA_IOCTL: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_WS_IOCTLSOCKET: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_WSA_EVENT_SELECT: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_WS_ACCEPT: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_WSA_ACCEPT: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_WS_RECV: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_WSA_RECV: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_WS_SELECT: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_WSA_POLL: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static FN_GETSOCKNAME: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static FN_GETPEERNAME: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static FN_WS_GETSOCKOPT: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static FN_WS_SEND: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static FN_WS_SELECT: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_ACCEPT_EX: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub static ORIG_CONNECT_EX: AtomicPtr<c_void> = AtomicPtr::new(null_mut());

pub fn store_orig_accept_ex(ptr: *mut c_void) {
    if !ptr.is_null() {
        ORIG_ACCEPT_EX.store(ptr, Ordering::Release);
    }
}

pub fn store_orig_connect_ex(ptr: *mut c_void) {
    if !ptr.is_null() {
        ORIG_CONNECT_EX.store(ptr, Ordering::Release);
    }
}

#[inline(never)]
unsafe fn call_orig_nt_wait_alert_tid(address: *mut c_void, timeout: *mut i64) -> i32 {
    let orig: NtWaitForAlertByThreadIdFn =
        std::mem::transmute(ORIG_NT_WAIT_ALERT_TID.load(Ordering::Acquire));
    orig(address, timeout)
}

#[inline(never)]
unsafe fn call_orig_nt_remove_iocp(
    iocp_handle: *mut c_void,
    key_context: *mut usize,
    apc_context: *mut usize,
    io_status_block: *mut IoStatusBlock,
    timeout: *mut i64,
) -> i32 {
    let orig: NtRemoveIoCompletionFn =
        std::mem::transmute(ORIG_NT_REMOVE_IOCP.load(Ordering::Acquire));
    orig(iocp_handle, key_context, apc_context, io_status_block, timeout)
}

#[inline(never)]
unsafe fn call_orig_nt_remove_iocp_ex(
    iocp_handle: *mut c_void,
    io_completion_info: *mut FileIoCompletionInformation,
    count: u32,
    num_entries_removed: *mut u32,
    timeout: *mut i64,
    alertable: u8,
) -> i32 {
    let orig: NtRemoveIoCompletionExFn =
        std::mem::transmute(ORIG_NT_REMOVE_IOCP_EX.load(Ordering::Acquire));
    orig(
        iocp_handle,
        io_completion_info,
        count,
        num_entries_removed,
        timeout,
        alertable,
    )
}

#[inline(never)]
unsafe fn call_orig_nt_read_file(
    file_handle: *mut c_void,
    event: *mut c_void,
    apc_routine: *mut c_void,
    apc_context: *mut c_void,
    io_status_block: *mut IoStatusBlock,
    buffer: *mut c_void,
    length: u32,
    byte_offset: *const i64,
    key: *const u32,
) -> i32 {
    let orig: NtReadFileFn = std::mem::transmute(ORIG_NT_READ_FILE.load(Ordering::Acquire));
    orig(
        file_handle,
        event,
        apc_routine,
        apc_context,
        io_status_block,
        buffer,
        length,
        byte_offset,
        key,
    )
}

#[inline(never)]
unsafe fn call_eff_ws_select(
    nfds: i32,
    readfds: *mut WinFdSet,
    writefds: *mut WinFdSet,
    exceptfds: *mut WinFdSet,
    timeout: *const WinTimeval,
) -> i32 {
    let orig_sel = ORIG_WS_SELECT.load(Ordering::Acquire);
    let eff = if !orig_sel.is_null() {
        orig_sel
    } else {
        FN_WS_SELECT.load(Ordering::Acquire)
    };
    if eff.is_null() {
        return 1;
    }
    let _spg = SelectPollGuard::enter();
    let sel: WsSelectFn = std::mem::transmute(eff);
    sel(nfds, readfds, writefds, exceptfds, timeout)
}

#[inline(never)]
unsafe fn call_orig_ws_accept(s: usize, addr: *mut SOCKADDR, addrlen: *mut i32) -> usize {
    let orig: WsAcceptFn = std::mem::transmute(ORIG_WS_ACCEPT.load(Ordering::Acquire));
    orig(s, addr, addrlen)
}

#[inline(never)]
unsafe fn call_orig_ws_recv(s: usize, buf: *mut u8, len: i32, flags: i32) -> i32 {
    let orig: WsRecvFn = std::mem::transmute(ORIG_WS_RECV.load(Ordering::Acquire));
    orig(s, buf, len, flags)
}

static TID_REMAP_COUNT: AtomicU32 = AtomicU32::new(0);
static TID_REMAP_OLD: [AtomicU32; 512] = [const { AtomicU32::new(0) }; 512];
static TID_REMAP_NEW: [AtomicU32; 512] = [const { AtomicU32::new(0) }; 512];
static VIRTUAL_TID_COUNT: AtomicU32 = AtomicU32::new(0);
static VIRTUAL_TID_REAL: [AtomicU32; 256] = [const { AtomicU32::new(0) }; 256];
static VIRTUAL_TID_VIRT: [AtomicU32; 256] = [const { AtomicU32::new(0) }; 256];

static IOCP_PORTS: Mutex<Vec<LedgerIocpPort>> = Mutex::new(Vec::new());
static IOCP_ASSOCS: Mutex<Vec<LedgerIocpAssociation>> = Mutex::new(Vec::new());
static WAIT_PACKETS: Mutex<Vec<LedgerWaitPacket>> = Mutex::new(Vec::new());
static SOCKET_LEDGER: Mutex<Vec<LedgerWinsockSocket>> = Mutex::new(Vec::new());
static PENDING_ACCEPT_EX: Mutex<Vec<LedgerPendingAcceptEx>> = Mutex::new(Vec::new());
static PENDING_WSA_RECV: Mutex<Vec<LedgerPendingWsaRecv>> = Mutex::new(Vec::new());
static NAMED_PIPES: Mutex<Vec<LedgerNamedPipe>> = Mutex::new(Vec::new());
static MAPPED_SECTION_VIEWS: Mutex<Vec<LedgerMappedSectionView>> = Mutex::new(Vec::new());
static TIMER_PERIODS: Mutex<Option<HashMap<u64, i32>>> = Mutex::new(None);
static TIMER_MANUAL_RESET: Mutex<Option<HashMap<u64, bool>>> = Mutex::new(None);
static SOCKET_RECV_PREFETCH: Mutex<Option<HashMap<u64, VecDeque<u8>>>> = Mutex::new(None);
static HAS_PREFETCH_BYTES: AtomicBool = AtomicBool::new(false);
static ESCROWED_SOCKET_HANDLES: Mutex<Option<HashMap<u64, ([u8; 16], Vec<u8>, Vec<u8>)>>> =
    Mutex::new(None);

#[repr(C)]
#[derive(Clone, Copy)]
pub struct WsaGuidRaw {
    pub data1: u32,
    pub data2: u16,
    pub data3: u16,
    pub data4: [u8; 8],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct WsaProtocolChainRaw {
    pub chain_len: i32,
    pub chain_entries: [u32; 7],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct WsaProtocolInfoWRaw {
    pub service_flags1: u32,
    pub service_flags2: u32,
    pub service_flags3: u32,
    pub service_flags4: u32,
    pub provider_flags: u32,
    pub provider_id: WsaGuidRaw,
    pub catalog_entry_id: u32,
    pub protocol_chain: WsaProtocolChainRaw,
    pub version: i32,
    pub address_family: i32,
    pub max_sock_addr: i32,
    pub min_sock_addr: i32,
    pub socket_type: i32,
    pub protocol: i32,
    pub protocol_max_offset: i32,
    pub network_byte_order: i32,
    pub security_scheme: i32,
    pub message_size: u32,
    pub provider_reserved: u32,
    pub protocol_name: [u16; 256],
}

const _: () = assert!(std::mem::size_of::<WsaProtocolInfoWRaw>() == 628);

type WsaDuplicateSocketWFn =
    unsafe extern "system" fn(usize, u32, *mut WsaProtocolInfoWRaw) -> i32;

unsafe fn send_escrow_pipe_rpc(
    pipe_raw: &str,
    req: &EscrowControlReq,
) -> Option<EscrowControlResp> {
    let pipe_name = normalize_escrow_pipe_name(pipe_raw);
    let wide: Vec<u16> = std::ffi::OsStr::new(&pipe_name)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let frame = encode_frame(req).ok()?;
    let mut h_pipe = None;
    for _ in 0..25 {
        if let Ok(h) = CreateFileW(
            PCWSTR(wide.as_ptr()),
            (GENERIC_READ | GENERIC_WRITE).0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            None,
        ) {
            if !h.is_invalid() {
                h_pipe = Some(h);
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    let h = h_pipe?;
    let mut written = 0u32;
    if WriteFile(h, Some(&frame), Some(&mut written), None).is_err()
        || written as usize != frame.len()
    {
        let _ = CloseHandle(h);
        return None;
    }
    let mut len_buf = [0u8; 4];
    let mut got = 0u32;
    if ReadFile(h, Some(&mut len_buf), Some(&mut got), None).is_err() || got != 4 {
        let _ = CloseHandle(h);
        return None;
    }
    let resp_len = u32::from_le_bytes(len_buf) as usize;
    if resp_len == 0 || resp_len > 8 * 1024 * 1024 {
        let _ = CloseHandle(h);
        return None;
    }
    let mut payload = vec![0u8; resp_len];
    let mut off = 0usize;
    while off < resp_len {
        let mut r = 0u32;
        if ReadFile(h, Some(&mut payload[off..]), Some(&mut r), None).is_err() || r == 0 {
            let _ = CloseHandle(h);
            return None;
        }
        off += r as usize;
    }
    let _ = CloseHandle(h);
    decode_frame(&payload).ok()
}

pub fn mark_socket_escrow_adopted(
    handle_value: u64,
    escrow_id: [u8; 16],
    bound_sockaddr: Vec<u8>,
    peer_sockaddr: Vec<u8>,
) {
    if handle_value == 0 || bound_sockaddr.is_empty() || peer_sockaddr.is_empty() {
        return;
    }
    let _g = ReentrancyGuard::force_enter();
    if let Ok(mut guard) = ESCROWED_SOCKET_HANDLES.lock() {
        let map = guard.get_or_insert_with(HashMap::new);
        map.insert(handle_value, (escrow_id, bound_sockaddr, peer_sockaddr));
    }
}

pub fn clear_tid_remaps() {
    TID_REMAP_COUNT.store(0, Ordering::Release);
    VIRTUAL_TID_COUNT.store(0, Ordering::Release);
}

pub fn register_tid_remap(old_tid: u32, new_tid: u32) {
    if old_tid == 0 || new_tid == 0 || old_tid == new_tid {
        return;
    }
    let idx = TID_REMAP_COUNT.fetch_add(1, Ordering::AcqRel) as usize;
    if idx < 512 {
        TID_REMAP_OLD[idx].store(old_tid, Ordering::Relaxed);
        TID_REMAP_NEW[idx].store(new_tid, Ordering::Release);
    }
}

pub fn register_virtual_tid(real_tid: u32, virtual_tid: u32) {
    if real_tid == 0 || virtual_tid == 0 || real_tid == virtual_tid {
        return;
    }
    let idx = VIRTUAL_TID_COUNT.fetch_add(1, Ordering::AcqRel) as usize;
    if idx < 256 {
        VIRTUAL_TID_REAL[idx].store(real_tid, Ordering::Relaxed);
        VIRTUAL_TID_VIRT[idx].store(virtual_tid, Ordering::Release);
    }
}

#[inline]
pub fn translate_real_tid_to_virtual(real_tid: u32) -> u32 {
    if real_tid == 0 {
        return 0;
    }
    let cnt = (VIRTUAL_TID_COUNT.load(Ordering::Acquire) as usize).min(256);
    for i in 0..cnt {
        if VIRTUAL_TID_REAL[i].load(Ordering::Relaxed) == real_tid {
            let v = VIRTUAL_TID_VIRT[i].load(Ordering::Acquire);
            if v != 0 {
                return v;
            }
        }
    }
    real_tid
}

pub fn snapshot_virtual_tids() -> Vec<(u32, u32)> {
    let cnt = (VIRTUAL_TID_COUNT.load(Ordering::Acquire) as usize).min(256);
    let mut out = Vec::with_capacity(cnt);
    for i in 0..cnt {
        let r = VIRTUAL_TID_REAL[i].load(Ordering::Relaxed);
        let v = VIRTUAL_TID_VIRT[i].load(Ordering::Acquire);
        if r != 0 && v != 0 {
            out.push((r, v));
        }
    }
    out
}

#[inline]
pub fn translate_restored_tid(tid: u32) -> u32 {
    if tid == 0 {
        return 0;
    }
    let cnt = (TID_REMAP_COUNT.load(Ordering::Acquire) as usize).min(512);
    for i in 0..cnt {
        if TID_REMAP_OLD[i].load(Ordering::Relaxed) == tid {
            let mapped = TID_REMAP_NEW[i].load(Ordering::Acquire);
            if mapped != 0 {
                return mapped;
            }
        }
    }
    tid
}

#[inline]
unsafe fn futex_values_equal(
    address: *const c_void,
    compare_address: *const c_void,
    address_size: usize,
) -> Option<bool> {
    if address.is_null() || compare_address.is_null() {
        return None;
    }
    let eq = match address_size {
        1 => {
            let cur = if (address as usize) != 0 {
                (*(address as *const AtomicU8)).load(Ordering::SeqCst)
            } else {
                0
            };
            let cmp = std::ptr::read_unaligned(compare_address as *const u8);
            cur == cmp
        }
        2 => {
            let cur = if (address as usize) & 1 == 0 {
                (*(address as *const AtomicU16)).load(Ordering::SeqCst)
            } else {
                std::ptr::read_unaligned(address as *const u16)
            };
            let cmp = std::ptr::read_unaligned(compare_address as *const u16);
            cur == cmp
        }
        4 => {
            let cur = if (address as usize) & 3 == 0 {
                (*(address as *const AtomicU32)).load(Ordering::SeqCst)
            } else {
                std::ptr::read_unaligned(address as *const u32)
            };
            let cmp = std::ptr::read_unaligned(compare_address as *const u32);
            cur == cmp
        }
        8 => {
            let cur = if (address as usize) & 7 == 0 {
                (*(address as *const AtomicU64)).load(Ordering::SeqCst)
            } else {
                std::ptr::read_unaligned(address as *const u64)
            };
            let cmp = std::ptr::read_unaligned(compare_address as *const u64);
            cur == cmp
        }
        _ => return None,
    };
    Some(eq)
}

pub unsafe extern "system" fn hook_nt_alert_thread_by_thread_id(thread_id: usize) -> i32 {
    let mapped = translate_restored_tid(thread_id as u32) as usize;
    let orig: NtAlertThreadByThreadIdFn =
        std::mem::transmute(ORIG_NT_ALERT_BY_TID.load(Ordering::Acquire));
    orig(mapped)
}

pub unsafe extern "system" fn hook_rtl_wait_on_address(
    address: *const c_void,
    compare_address: *const c_void,
    address_size: usize,
    timeout: *mut i64,
) -> i32 {
    let wait_ptr = ORIG_NT_WAIT_ALERT_TID.load(Ordering::Acquire);
    if !is_ledger_active() || is_in_reentrancy() || wait_ptr.is_null() {
        let orig: RtlWaitOnAddressFn =
            std::mem::transmute(ORIG_RTL_WAIT_ON_ADDR.load(Ordering::Acquire));
        return orig(address, compare_address, address_size, timeout);
    }
    let Some(initially_equal) = futex_values_equal(address, compare_address, address_size) else {
        return STATUS_INVALID_PARAMETER_CODE;
    };
    if !initially_equal {
        return 0;
    }

    let deadline = if timeout.is_null() {
        None
    } else {
        let raw_to = *timeout;
        if raw_to == 0 {
            return STATUS_TIMEOUT_CODE;
        } else if raw_to < 0 {
            let ns100 = (-raw_to) as u64;
            let nanos = ns100.saturating_mul(100);
            Some(Instant::now() + Duration::from_nanos(nanos))
        } else {
            let now_ft = GetSystemTimeAsFileTime();
            let now_100ns =
                (((now_ft.dwHighDateTime as u64) << 32) | (now_ft.dwLowDateTime as u64)) as i64;
            if raw_to <= now_100ns {
                return STATUS_TIMEOUT_CODE;
            }
            let nanos = ((raw_to - now_100ns) as u64).saturating_mul(100);
            Some(Instant::now() + Duration::from_nanos(nanos))
        }
    };

    check_quiesce_barrier();
    let st = (|| {
        let _wait_cnt = KernelWaitCounter::enter();
        let addr_u64 = address as u64;
        let mut cur_tid = GetCurrentThreadId();
        let mut cur_pid = real_current_pid_fast();
        let slot = futex_register_waiter(cur_tid, addr_u64);

        struct FutexSlotGuard(Option<usize>);
        impl Drop for FutexSlotGuard {
            fn drop(&mut self) {
                if let Some(idx) = self.0 {
                    unsafe { futex_clear_waiter(idx) };
                }
            }
        }
        let _slot_guard = FutexSlotGuard(slot);

        loop {
            if is_quiesce_requested() {
                check_quiesce_barrier();
            }
            if !futex_values_equal(address, compare_address, address_size).unwrap_or(false) {
                return 0;
            }
            let mut slice_100ns: i64 = -200_000;
            if let Some(dl) = deadline {
                let now = Instant::now();
                if now >= dl {
                    return STATUS_TIMEOUT_CODE;
                }
                let rem_100ns = ((dl - now).as_nanos() / 100).max(1) as i64;
                if rem_100ns < 200_000 {
                    slice_100ns = -rem_100ns;
                }
            }
            let _ = call_orig_nt_wait_alert_tid(address as *mut c_void, &mut slice_100ns);
            let now_pid = real_current_pid_fast();
            if now_pid != cur_pid {
                cur_pid = now_pid;
                cur_tid = GetCurrentThreadId();
                if let Some(idx) = slot {
                    futex_update_waiter(idx, cur_tid, addr_u64);
                }
            }
        }
    })();
    check_quiesce_barrier();
    st
}

pub unsafe extern "system" fn hook_wait_on_address(
    address: *const c_void,
    compare_address: *const c_void,
    address_size: usize,
    dw_milliseconds: u32,
) -> i32 {
    if !is_ledger_active() || is_in_reentrancy() {
        let ptr = ORIG_WAIT_ON_ADDR_KBASE.load(Ordering::Acquire);
        if !ptr.is_null() {
            let orig: Win32WaitOnAddressFn = std::mem::transmute(ptr);
            return orig(address, compare_address, address_size, dw_milliseconds);
        }
    }
    let mut rel: i64 = -((dw_milliseconds as i64).saturating_mul(10_000));
    let to_ptr = if dw_milliseconds == 0xFFFF_FFFF {
        null_mut()
    } else {
        &mut rel as *mut i64
    };
    let st = hook_rtl_wait_on_address(address, compare_address, address_size, to_ptr);
    if st == 0 {
        1
    } else {
        if st == STATUS_TIMEOUT_CODE {
            SetLastError(WIN32_ERROR(1460));
        } else {
            SetLastError(WIN32_ERROR(RtlNtStatusToDosError(st)));
        }
        0
    }
}

pub unsafe extern "system" fn hook_rtl_wake_address_single(address: *const c_void) {
    let orig_ptr = ORIG_RTL_WAKE_ADDR_SINGLE.load(Ordering::Acquire);
    if !orig_ptr.is_null() {
        let orig: RtlWakeAddressSingleFn = std::mem::transmute(orig_ptr);
        orig(address);
    }
    if !is_ledger_active() || address.is_null() {
        return;
    }
    let alert_ptr = ORIG_NT_ALERT_BY_TID.load(Ordering::Acquire);
    if alert_ptr.is_null() {
        return;
    }
    let orig_alert: NtAlertThreadByThreadIdFn = std::mem::transmute(alert_ptr);
    let _g = ReentrancyGuard::force_enter();
    let waiters = futex_collect_waiters(address as u64, 1);
    for tid in waiters {
        let mapped = translate_restored_tid(tid) as usize;
        if mapped != 0 {
            let _ = orig_alert(mapped);
        }
    }
}

pub unsafe extern "system" fn hook_rtl_wake_address_all(address: *const c_void) {
    let orig_ptr = ORIG_RTL_WAKE_ADDR_ALL.load(Ordering::Acquire);
    if !orig_ptr.is_null() {
        let orig: RtlWakeAddressAllFn = std::mem::transmute(orig_ptr);
        orig(address);
    }
    if !is_ledger_active() || address.is_null() {
        return;
    }
    let alert_ptr = ORIG_NT_ALERT_BY_TID.load(Ordering::Acquire);
    if alert_ptr.is_null() {
        return;
    }
    let orig_alert: NtAlertThreadByThreadIdFn = std::mem::transmute(alert_ptr);
    let _g = ReentrancyGuard::force_enter();
    let waiters = futex_collect_waiters(address as u64, 64);
    for tid in waiters {
        let mapped = translate_restored_tid(tid) as usize;
        if mapped != 0 {
            let _ = orig_alert(mapped);
        }
    }
}

pub unsafe extern "system" fn hook_nt_wait_for_alert_by_thread_id(
    address: *mut c_void,
    timeout: *mut i64,
) -> i32 {
    if !is_ledger_active() || is_in_reentrancy() {
        return call_orig_nt_wait_alert_tid(address, timeout);
    }
    let mut pid_before = real_current_pid_fast();
    loop {
        let st = call_orig_nt_wait_alert_tid(address, timeout);
        if real_current_pid_fast() != pid_before {
            pid_before = real_current_pid_fast();
            if st != 0 {
                continue;
            }
        }
        return st;
    }
}

pub unsafe extern "system" fn hook_nt_create_io_completion(
    handle_out: *mut *mut c_void,
    desired_access: u32,
    object_attributes: *mut ObjectAttributes,
    concurrent_threads: u32,
) -> i32 {
    let orig: NtCreateIoCompletionFn =
        std::mem::transmute(ORIG_NT_CREATE_IOCP.load(Ordering::Acquire));
    let st = orig(handle_out, desired_access, object_attributes, concurrent_threads);
    if nt_ok(st) && is_ledger_active() && !is_in_reentrancy() && !handle_out.is_null() {
        let _g = ReentrancyGuard::force_enter();
        let hval = *handle_out as u64;
        if let Ok(mut list) = IOCP_PORTS.lock() {
            list.retain(|p| p.handle_value != hval);
            list.push(LedgerIocpPort {
                handle_value: hval,
                concurrent_threads,
            });
        }
    }
    st
}

pub unsafe extern "system" fn hook_nt_set_io_completion(
    iocp_handle: *mut c_void,
    key_context: usize,
    apc_context: usize,
    io_status: i32,
    io_status_info: usize,
) -> i32 {
    let orig: NtSetIoCompletionFn =
        std::mem::transmute(ORIG_NT_SET_IOCP.load(Ordering::Acquire));
    orig(iocp_handle, key_context, apc_context, io_status, io_status_info)
}

fn prune_completed_overlapped(apc_va: u64) {
    if apc_va == 0 {
        return;
    }
    let _g = ReentrancyGuard::force_enter();
    if let Ok(mut pending) = PENDING_ACCEPT_EX.lock() {
        if pending.iter().any(|p| p.overlapped_va == apc_va) {
            pending.retain(|p| p.overlapped_va != apc_va);
        }
    }
    if let Ok(mut recvs) = PENDING_WSA_RECV.lock() {
        if recvs.iter().any(|r| r.overlapped_va == apc_va) {
            recvs.retain(|r| r.overlapped_va != apc_va);
        }
    }
}

pub unsafe extern "system" fn hook_nt_remove_io_completion(
    iocp_handle: *mut c_void,
    key_context: *mut usize,
    apc_context: *mut usize,
    io_status_block: *mut IoStatusBlock,
    timeout: *mut i64,
) -> i32 {
    if !is_ledger_active() || is_in_reentrancy() {
        return call_orig_nt_remove_iocp(
            iocp_handle,
            key_context,
            apc_context,
            io_status_block,
            timeout,
        );
    }
    check_quiesce_barrier();
    let st = (|| {
        let _wait_cnt = KernelWaitCounter::enter();
        if !timeout.is_null() {
            let raw_to = *timeout;
            if raw_to >= 0 || raw_to >= -200_000 {
                let mut pid_before = real_current_pid_fast();
                loop {
                    let st = call_orig_nt_remove_iocp(
                        iocp_handle,
                        key_context,
                        apc_context,
                        io_status_block,
                        timeout,
                    );
                    if real_current_pid_fast() != pid_before {
                        pid_before = real_current_pid_fast();
                        if st != 0 && st != STATUS_TIMEOUT_CODE {
                            continue;
                        }
                    }
                    if st == 0 && !apc_context.is_null() {
                        prune_completed_overlapped(*apc_context as u64);
                    }
                    return st;
                }
            }
            let total_ns = raw_to.unsigned_abs().saturating_mul(100);
            let deadline = Instant::now() + Duration::from_nanos(total_ns);
            let slice_100ns: i64 = 200_000;
            loop {
                if is_quiesce_requested() {
                    check_quiesce_barrier();
                }
                let now = Instant::now();
                if now >= deadline {
                    return STATUS_TIMEOUT_CODE;
                }
                let rem_100ns = (((deadline - now).as_nanos() / 100) as i64).max(1);
                let step = rem_100ns.min(slice_100ns);
                let mut rel = -step;
                let pid_before = real_current_pid_fast();
                let st = call_orig_nt_remove_iocp(
                    iocp_handle,
                    key_context,
                    apc_context,
                    io_status_block,
                    &mut rel,
                );
                if real_current_pid_fast() != pid_before {
                    continue;
                }
                if st == STATUS_TIMEOUT_CODE {
                    continue;
                }
                if st == 0 && !apc_context.is_null() {
                    prune_completed_overlapped(*apc_context as u64);
                }
                return st;
            }
        } else {
            loop {
                if is_quiesce_requested() {
                    check_quiesce_barrier();
                }
                let mut rel: i64 = -200_000;
                let pid_before = real_current_pid_fast();
                let st = call_orig_nt_remove_iocp(
                    iocp_handle,
                    key_context,
                    apc_context,
                    io_status_block,
                    &mut rel,
                );
                if real_current_pid_fast() != pid_before {
                    continue;
                }
                if st == STATUS_TIMEOUT_CODE {
                    continue;
                }
                if st == 0 && !apc_context.is_null() {
                    prune_completed_overlapped(*apc_context as u64);
                }
                return st;
            }
        }
    })();
    check_quiesce_barrier();
    st
}

pub unsafe extern "system" fn hook_nt_remove_io_completion_ex(
    iocp_handle: *mut c_void,
    io_completion_info: *mut FileIoCompletionInformation,
    count: u32,
    num_entries_removed: *mut u32,
    timeout: *mut i64,
    alertable: u8,
) -> i32 {
    if !is_ledger_active() || is_in_reentrancy() {
        return call_orig_nt_remove_iocp_ex(
            iocp_handle,
            io_completion_info,
            count,
            num_entries_removed,
            timeout,
            alertable,
        );
    }
    check_quiesce_barrier();
    let st = (|| {
        let _wait_cnt = KernelWaitCounter::enter();
        if !timeout.is_null() {
            let raw_to = *timeout;
            if raw_to >= 0 || raw_to >= -200_000 {
                let mut pid_before = real_current_pid_fast();
                loop {
                    let st = call_orig_nt_remove_iocp_ex(
                        iocp_handle,
                        io_completion_info,
                        count,
                        num_entries_removed,
                        timeout,
                        alertable,
                    );
                    if real_current_pid_fast() != pid_before {
                        pid_before = real_current_pid_fast();
                        if st != 0 && st != STATUS_TIMEOUT_CODE {
                            continue;
                        }
                    }
                    if st == 0 && !io_completion_info.is_null() && !num_entries_removed.is_null() {
                        let n = (*num_entries_removed as usize).min(count as usize);
                        for i in 0..n {
                            let entry = &*io_completion_info.add(i);
                            prune_completed_overlapped(entry.ApcContext as u64);
                        }
                    }
                    return st;
                }
            }
            let total_ns = raw_to.unsigned_abs().saturating_mul(100);
            let deadline = Instant::now() + Duration::from_nanos(total_ns);
            let slice_100ns: i64 = 200_000;
            loop {
                if is_quiesce_requested() {
                    check_quiesce_barrier();
                }
                let now = Instant::now();
                if now >= deadline {
                    return STATUS_TIMEOUT_CODE;
                }
                let rem_100ns = (((deadline - now).as_nanos() / 100) as i64).max(1);
                let step = rem_100ns.min(slice_100ns);
                let mut rel = -step;
                let pid_before = real_current_pid_fast();
                let st = call_orig_nt_remove_iocp_ex(
                    iocp_handle,
                    io_completion_info,
                    count,
                    num_entries_removed,
                    &mut rel,
                    alertable,
                );
                if real_current_pid_fast() != pid_before {
                    continue;
                }
                if st == STATUS_TIMEOUT_CODE || st == 0x0000_0101 {
                    continue;
                }
                if st == 0 && !io_completion_info.is_null() && !num_entries_removed.is_null() {
                    let n = (*num_entries_removed as usize).min(count as usize);
                    for i in 0..n {
                        let entry = &*io_completion_info.add(i);
                        prune_completed_overlapped(entry.ApcContext as u64);
                    }
                }
                return st;
            }
        } else {
            loop {
                if is_quiesce_requested() {
                    check_quiesce_barrier();
                }
                let mut rel: i64 = -200_000;
                let pid_before = real_current_pid_fast();
                let st = call_orig_nt_remove_iocp_ex(
                    iocp_handle,
                    io_completion_info,
                    count,
                    num_entries_removed,
                    &mut rel,
                    alertable,
                );
                if real_current_pid_fast() != pid_before {
                    continue;
                }
                if st == STATUS_TIMEOUT_CODE || st == 0x0000_0101 {
                    continue;
                }
                if st == 0 && !io_completion_info.is_null() && !num_entries_removed.is_null() {
                    let n = (*num_entries_removed as usize).min(count as usize);
                    for i in 0..n {
                        let entry = &*io_completion_info.add(i);
                        prune_completed_overlapped(entry.ApcContext as u64);
                    }
                }
                return st;
            }
        }
    })();
    check_quiesce_barrier();
    st
}

pub unsafe extern "system" fn hook_get_queued_completion_status(
    completion_port: *mut c_void,
    bytes_out: *mut u32,
    key_out: *mut usize,
    overlapped_out: *mut *mut c_void,
    dw_milliseconds: u32,
) -> i32 {
    if !is_ledger_active()
        || is_in_reentrancy()
        || bytes_out.is_null()
        || key_out.is_null()
        || overlapped_out.is_null()
    {
        let ptr = {
            let p = ORIG_GQCS_KBASE.load(Ordering::Acquire);
            if !p.is_null() {
                p
            } else {
                ORIG_GQCS_K32.load(Ordering::Acquire)
            }
        };
        if !ptr.is_null() {
            let orig: Win32GqcsFn = std::mem::transmute(ptr);
            return orig(
                completion_port,
                bytes_out,
                key_out,
                overlapped_out,
                dw_milliseconds,
            );
        }
    }
    let mut key: usize = 0;
    let mut apc: usize = 0;
    let mut iosb = IoStatusBlock::default();
    let mut rel: i64 = -((dw_milliseconds as i64).saturating_mul(10_000));
    let to_ptr = if dw_milliseconds == 0xFFFF_FFFF {
        null_mut()
    } else {
        &mut rel as *mut i64
    };
    let st = hook_nt_remove_io_completion(completion_port, &mut key, &mut apc, &mut iosb, to_ptr);
    if st != 0 {
        *overlapped_out = null_mut();
        if st == STATUS_TIMEOUT_CODE {
            SetLastError(WIN32_ERROR(258));
        } else if st == 0x0000_0080 {
            SetLastError(WIN32_ERROR(735));
        } else {
            SetLastError(WIN32_ERROR(RtlNtStatusToDosError(st)));
        }
        return 0;
    }
    *bytes_out = iosb.Information as u32;
    *key_out = key;
    *overlapped_out = apc as *mut c_void;
    let pkt_st = iosb.Status as i32;
    if nt_ok(pkt_st) {
        1
    } else {
        SetLastError(WIN32_ERROR(RtlNtStatusToDosError(pkt_st)));
        0
    }
}

pub unsafe extern "system" fn hook_get_queued_completion_status_ex(
    completion_port: *mut c_void,
    entries: *mut FileIoCompletionInformation,
    count: u32,
    num_entries_removed: *mut u32,
    dw_milliseconds: u32,
    b_alertable: i32,
) -> i32 {
    if !is_ledger_active()
        || is_in_reentrancy()
        || entries.is_null()
        || num_entries_removed.is_null()
        || count == 0
    {
        let ptr = {
            let p = ORIG_GQCS_EX_KBASE.load(Ordering::Acquire);
            if !p.is_null() {
                p
            } else {
                ORIG_GQCS_EX_K32.load(Ordering::Acquire)
            }
        };
        if !ptr.is_null() {
            let orig: Win32GqcsExFn = std::mem::transmute(ptr);
            return orig(
                completion_port,
                entries,
                count,
                num_entries_removed,
                dw_milliseconds,
                b_alertable,
            );
        }
    }
    *num_entries_removed = 0;
    let mut rel: i64 = -((dw_milliseconds as i64).saturating_mul(10_000));
    let to_ptr = if dw_milliseconds == 0xFFFF_FFFF {
        null_mut()
    } else {
        &mut rel as *mut i64
    };
    let st = hook_nt_remove_io_completion_ex(
        completion_port,
        entries,
        count,
        num_entries_removed,
        to_ptr,
        u8::from(b_alertable != 0),
    );
    if st != 0 {
        if st == 0x0000_00C0 && b_alertable != 0 {
            SetLastError(WIN32_ERROR(0xC0));
        } else if st == STATUS_TIMEOUT_CODE {
            SetLastError(WIN32_ERROR(258));
        } else if st == 0x0000_0080 {
            SetLastError(WIN32_ERROR(735));
        } else {
            SetLastError(WIN32_ERROR(RtlNtStatusToDosError(st)));
        }
        return 0;
    }
    1
}

pub fn record_iocp_association(file_handle: u64, port_handle: u64, key: u64) {
    if file_handle == 0 || !is_ledger_active() {
        return;
    }
    let _g = ReentrancyGuard::force_enter();
    if let Ok(mut list) = IOCP_ASSOCS.lock() {
        list.retain(|a| a.file_or_socket_handle != file_handle);
        if port_handle != 0 {
            list.push(LedgerIocpAssociation {
                file_or_socket_handle: file_handle,
                iocp_handle: port_handle,
                completion_key: key,
                completion_notification_flags: 0,
            });
        }
    }
}

pub unsafe extern "system" fn hook_nt_create_wait_completion_packet(
    packet_handle: *mut *mut c_void,
    desired_access: u32,
    object_attributes: *mut ObjectAttributes,
) -> i32 {
    let orig: NtCreateWaitCompletionPacketFn =
        std::mem::transmute(ORIG_NT_CREATE_WAIT_PACKET.load(Ordering::Acquire));
    let st = orig(packet_handle, desired_access, object_attributes);
    if nt_ok(st) && is_ledger_active() && !is_in_reentrancy() && !packet_handle.is_null() {
        let _g = ReentrancyGuard::force_enter();
        let hval = *packet_handle as u64;
        if let Ok(mut list) = WAIT_PACKETS.lock() {
            list.retain(|w| w.packet_handle != hval);
            list.push(LedgerWaitPacket {
                packet_handle: hval,
                iocp_handle: 0,
                target_object_handle: 0,
                key_context: 0,
                apc_context: 0,
                io_status: 0,
                io_status_information: 0,
                already_signaled: false,
            });
        }
    }
    st
}

pub unsafe extern "system" fn hook_nt_associate_wait_completion_packet(
    packet_handle: *mut c_void,
    iocp_handle: *mut c_void,
    target_object_handle: *mut c_void,
    key_context: *mut c_void,
    apc_context: *mut c_void,
    io_status: i32,
    io_status_information: usize,
    already_signaled: *mut u8,
) -> i32 {
    let orig: NtAssociateWaitCompletionPacketFn =
        std::mem::transmute(ORIG_NT_ASSOC_WAIT_PACKET.load(Ordering::Acquire));
    let mut local_sig = 0u8;
    let sig_ptr = if already_signaled.is_null() {
        &mut local_sig as *mut u8
    } else {
        already_signaled
    };
    let st = orig(
        packet_handle,
        iocp_handle,
        target_object_handle,
        key_context,
        apc_context,
        io_status,
        io_status_information,
        sig_ptr,
    );
    if nt_ok(st) && is_ledger_active() && !is_in_reentrancy() {
        let _g = ReentrancyGuard::force_enter();
        let pval = packet_handle as u64;
        let signaled = *sig_ptr != 0;
        if let Ok(mut list) = WAIT_PACKETS.lock() {
            if let Some(item) = list.iter_mut().find(|w| w.packet_handle == pval) {
                item.iocp_handle = iocp_handle as u64;
                item.target_object_handle = target_object_handle as u64;
                item.key_context = key_context as u64;
                item.apc_context = apc_context as u64;
                item.io_status = io_status;
                item.io_status_information = io_status_information as u64;
                item.already_signaled = signaled;
            } else {
                list.push(LedgerWaitPacket {
                    packet_handle: pval,
                    iocp_handle: iocp_handle as u64,
                    target_object_handle: target_object_handle as u64,
                    key_context: key_context as u64,
                    apc_context: apc_context as u64,
                    io_status,
                    io_status_information: io_status_information as u64,
                    already_signaled: signaled,
                });
            }
        }
    }
    st
}

pub unsafe extern "system" fn hook_nt_cancel_wait_completion_packet(
    packet_handle: *mut c_void,
    remove_signaled_packet: u8,
) -> i32 {
    let orig: NtCancelWaitCompletionPacketFn =
        std::mem::transmute(ORIG_NT_CANCEL_WAIT_PACKET.load(Ordering::Acquire));
    let st = orig(packet_handle, remove_signaled_packet);
    if nt_ok(st) && is_ledger_active() && !is_in_reentrancy() {
        let _g = ReentrancyGuard::force_enter();
        let pval = packet_handle as u64;
        if let Ok(mut list) = WAIT_PACKETS.lock() {
            if let Some(item) = list.iter_mut().find(|w| w.packet_handle == pval) {
                item.iocp_handle = 0;
                item.target_object_handle = 0;
            }
        }
    }
    st
}

pub unsafe extern "system" fn hook_create_named_pipe_w(
    name: PCWSTR,
    open_mode: u32,
    pipe_mode: u32,
    max_instances: u32,
    out_buffer_size: u32,
    in_buffer_size: u32,
    default_timeout: u32,
    security_attributes: *const c_void,
) -> HANDLE {
    let orig: CreateNamedPipeWFn =
        std::mem::transmute(ORIG_CREATE_NAMED_PIPE_W.load(Ordering::Acquire));
    let h = orig(
        name,
        open_mode,
        pipe_mode,
        max_instances,
        out_buffer_size,
        in_buffer_size,
        default_timeout,
        security_attributes,
    );
    if !h.is_invalid()
        && !h.0.is_null()
        && is_ledger_active()
        && !is_in_reentrancy()
        && !name.is_null()
    {
        let _g = ReentrancyGuard::force_enter();
        let mut len = 0usize;
        while *name.0.add(len) != 0 && len < 1024 {
            len += 1;
        }
        let pipe_str = String::from_utf16_lossy(std::slice::from_raw_parts(name.0, len));
        if !pipe_str.to_ascii_lowercase().contains("ntcr_") {
            let hval = h.0 as u64;
            if let Ok(mut list) = NAMED_PIPES.lock() {
                list.retain(|p| p.handle_value != hval);
                list.push(LedgerNamedPipe {
                    handle_value: hval,
                    full_pipe_name: pipe_str,
                    is_server: true,
                    open_mode,
                    pipe_mode,
                    max_instances,
                    out_buffer_size,
                    in_buffer_size,
                });
            }
        }
    }
    h
}

pub unsafe extern "system" fn hook_nt_map_view_of_section(
    section_handle: *mut c_void,
    process_handle: *mut c_void,
    base_address: *mut *mut c_void,
    zero_bits: usize,
    commit_size: usize,
    section_offset: *mut i64,
    view_size: *mut usize,
    inherit_disposition: u32,
    allocation_type: u32,
    win32_protect: u32,
) -> i32 {
    let orig: NtMapViewOfSectionFn =
        std::mem::transmute(ORIG_NT_MAP_VIEW.load(Ordering::Acquire));
    let saved_offset = if !section_offset.is_null() {
        (*section_offset).max(0) as u64
    } else {
        0
    };
    let st = orig(
        section_handle,
        process_handle,
        base_address,
        zero_bits,
        commit_size,
        section_offset,
        view_size,
        inherit_disposition,
        allocation_type,
        win32_protect,
    );
    if nt_ok(st)
        && is_ledger_active()
        && !is_in_reentrancy()
        && (process_handle as isize == -1)
        && !base_address.is_null()
        && !(*base_address).is_null()
    {
        let vbase = *base_address as u64;
        if !in_runtime_private(vbase) {
            let _g = ReentrancyGuard::force_enter();
            let mut mbi: MEMORY_BASIC_INFORMATION = std::mem::zeroed();
            if VirtualQuery(
                Some(*base_address as *const c_void),
                &mut mbi,
                std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
            ) != 0
                && mbi.Type == MEM_MAPPED
            {
                let vsize = if !view_size.is_null() && *view_size > 0 {
                    *view_size as u64
                } else {
                    mbi.RegionSize as u64
                };
                let mut sec_name = String::new();
                if !section_handle.is_null() {
                    let mut obuf = [0u8; 1024];
                    let mut rlen = 0u32;
                    if nt_ok(NtQueryObject(
                        section_handle,
                        1,
                        obuf.as_mut_ptr() as *mut c_void,
                        obuf.len() as u32,
                        &mut rlen,
                    )) && (rlen as usize) >= std::mem::size_of::<UnicodeString>()
                    {
                        let us = &*(obuf.as_ptr() as *const UnicodeString);
                        if !us.Buffer.is_null() && us.Length > 0 {
                            let words = std::slice::from_raw_parts(
                                us.Buffer,
                                (us.Length / 2) as usize,
                            );
                            let full = String::from_utf16_lossy(words);
                            sec_name = full.rsplit('\\').next().unwrap_or(&full).to_string();
                        }
                    }
                }
                if let Ok(mut list) = MAPPED_SECTION_VIEWS.lock() {
                    list.retain(|v| v.view_base != vbase);
                    list.push(LedgerMappedSectionView {
                        view_base: vbase,
                        view_size: vsize,
                        section_handle: section_handle as u64,
                        section_name: sec_name,
                        file_offset: saved_offset,
                        protect: win32_protect,
                    });
                }
            }
        }
    }
    st
}

pub unsafe extern "system" fn hook_nt_unmap_view_of_section(
    process_handle: *mut c_void,
    base_address: *mut c_void,
) -> i32 {
    let orig: NtUnmapViewOfSectionFn =
        std::mem::transmute(ORIG_NT_UNMAP_VIEW.load(Ordering::Acquire));
    let st = orig(process_handle, base_address);
    if nt_ok(st)
        && is_ledger_active()
        && !is_in_reentrancy()
        && (process_handle as isize == -1)
        && !base_address.is_null()
    {
        let _g = ReentrancyGuard::force_enter();
        let addr = base_address as u64;
        if let Ok(mut list) = MAPPED_SECTION_VIEWS.lock() {
            list.retain(|v| !(addr >= v.view_base && addr < v.view_base.saturating_add(v.view_size.max(1))));
        }
    }
    st
}

fn record_timer_period(handle_val: u64, period: i32) {
    if handle_val == 0 {
        return;
    }
    let _g = ReentrancyGuard::force_enter();
    if let Ok(mut guard) = TIMER_PERIODS.lock() {
        let map = guard.get_or_insert_with(HashMap::new);
        map.insert(handle_val, period.max(0));
    }
}

pub unsafe extern "system" fn hook_nt_create_timer(
    timer_handle: *mut *mut c_void,
    desired_access: u32,
    object_attributes: *mut ObjectAttributes,
    timer_type: u32,
) -> i32 {
    let orig: NtCreateTimerFn = std::mem::transmute(ORIG_NT_CREATE_TIMER.load(Ordering::Acquire));
    let st = orig(timer_handle, desired_access, object_attributes, timer_type);
    if nt_ok(st)
        && is_ledger_active()
        && !is_in_reentrancy()
        && !timer_handle.is_null()
        && !(*timer_handle).is_null()
    {
        let _g = ReentrancyGuard::force_enter();
        let hval = *timer_handle as u64;
        if let Ok(mut guard) = TIMER_MANUAL_RESET.lock() {
            let map = guard.get_or_insert_with(HashMap::new);
            map.insert(hval, timer_type == 0);
        }
    }
    st
}

pub unsafe extern "system" fn hook_nt_cancel_timer(
    timer_handle: *mut c_void,
    current_state: *mut u8,
) -> i32 {
    let orig: NtCancelTimerFn = std::mem::transmute(ORIG_NT_CANCEL_TIMER.load(Ordering::Acquire));
    let st = orig(timer_handle, current_state);
    if nt_ok(st) && is_ledger_active() && !is_in_reentrancy() && !timer_handle.is_null() {
        record_timer_period(timer_handle as u64, 0);
    }
    st
}

pub unsafe extern "system" fn hook_nt_set_timer(
    timer_handle: *mut c_void,
    due_time: *const i64,
    timer_apc_routine: *const c_void,
    timer_context: *const c_void,
    resume_timer: u8,
    period: i32,
    previous_state: *mut u8,
) -> i32 {
    let orig: NtSetTimerFn = std::mem::transmute(ORIG_NT_SET_TIMER.load(Ordering::Acquire));
    let st = orig(
        timer_handle,
        due_time,
        timer_apc_routine,
        timer_context,
        resume_timer,
        period,
        previous_state,
    );
    if nt_ok(st) && is_ledger_active() && !is_in_reentrancy() {
        record_timer_period(timer_handle as u64, period);
    }
    st
}

pub unsafe extern "system" fn hook_set_waitable_timer(
    timer_handle: HANDLE,
    due_time: *const i64,
    period: i32,
    completion_routine: *const c_void,
    arg_to_completion: *const c_void,
    resume: i32,
) -> i32 {
    let orig: SetWaitableTimerFn =
        std::mem::transmute(ORIG_SET_WAITABLE_TIMER.load(Ordering::Acquire));
    let ok = orig(
        timer_handle,
        due_time,
        period,
        completion_routine,
        arg_to_completion,
        resume,
    );
    if ok != 0 && is_ledger_active() && !is_in_reentrancy() {
        record_timer_period(timer_handle.0 as u64, period);
    }
    ok
}

pub unsafe extern "system" fn hook_set_waitable_timer_ex(
    timer_handle: HANDLE,
    due_time: *const i64,
    period: i32,
    completion_routine: *const c_void,
    arg_to_completion: *const c_void,
    wake_context: *const c_void,
    tolerable_delay: u32,
) -> i32 {
    let orig: SetWaitableTimerExFn =
        std::mem::transmute(ORIG_SET_WAITABLE_TIMER_EX.load(Ordering::Acquire));
    let ok = orig(
        timer_handle,
        due_time,
        period,
        completion_routine,
        arg_to_completion,
        wake_context,
        tolerable_delay,
    );
    if ok != 0 && is_ledger_active() && !is_in_reentrancy() {
        record_timer_period(timer_handle.0 as u64, period);
    }
    ok
}

static WIN32_READ_BYPASS_TIDS: [AtomicU32; 128] = [const { AtomicU32::new(0) }; 128];

unsafe fn is_blocking_sync_byte_pipe(file_handle: *mut c_void) -> bool {
    let _g = ReentrancyGuard::force_enter();
    let h = HANDLE(file_handle);
    if GetFileType(h) != FILE_TYPE_PIPE {
        return false;
    }
    let mut pflags = windows::Win32::System::Pipes::NAMED_PIPE_MODE(0);
    if GetNamedPipeInfo(h, Some(&mut pflags), None, None, None).is_err()
        || (pflags.0 & 0x0004) != 0
    {
        return false;
    }
    let mut hstate = windows::Win32::System::Pipes::NAMED_PIPE_MODE(0);
    if GetNamedPipeHandleStateW(h, Some(&mut hstate), None, None, None, None).as_bool()
        && (hstate.0 & 0x0001) != 0
    {
        return false;
    }
    let mut fmode = FileModeInformation::default();
    let mut iosb = IoStatusBlock::default();
    let mst = NtQueryInformationFile(
        file_handle,
        &mut iosb,
        &mut fmode as *mut _ as *mut c_void,
        std::mem::size_of::<FileModeInformation>() as u32,
        16,
    );
    nt_ok(mst) && (fmode.Mode & 0x0000_0030) != 0
}

pub unsafe extern "system" fn hook_nt_read_file(
    file_handle: *mut c_void,
    event: *mut c_void,
    apc_routine: *mut c_void,
    apc_context: *mut c_void,
    io_status_block: *mut IoStatusBlock,
    buffer: *mut c_void,
    length: u32,
    byte_offset: *const i64,
    key: *const u32,
) -> i32 {
    let cur_tid = crate::arena::current_tid_fast();
    let bypassed = cur_tid != 0
        && WIN32_READ_BYPASS_TIDS
            .iter()
            .any(|s| s.load(Ordering::Acquire) == cur_tid);
    if bypassed
        || !is_ledger_active()
        || is_in_reentrancy()
        || !event.is_null()
        || !apc_routine.is_null()
        || !apc_context.is_null()
        || !byte_offset.is_null()
        || length == 0
        || file_handle.is_null()
    {
        return call_orig_nt_read_file(
            file_handle,
            event,
            apc_routine,
            apc_context,
            io_status_block,
            buffer,
            length,
            byte_offset,
            key,
        );
    }

    if is_blocking_sync_byte_pipe(file_handle)
        && !crate::ledger::ORIG_NT_DELAY_EXEC.load(Ordering::Acquire).is_null()
    {
        loop {
            check_quiesce_barrier();
            let ready = {
                let _g = ReentrancyGuard::force_enter();
                let mut avail = 0u32;
                match PeekNamedPipe(HANDLE(file_handle), None, 0, None, Some(&mut avail), None) {
                    Ok(()) => avail > 0,
                    Err(_) => true,
                }
            };
            if ready {
                if is_quiesce_requested() {
                    check_quiesce_barrier();
                    continue;
                }
                break;
            }
            {
                let _wait_cnt = KernelWaitCounter::enter();
                if !is_quiesce_requested() {
                    let mut rel_3ms: i64 = -30_000;
                    let _ = crate::ledger::call_orig_nt_delay_exec(0, &mut rel_3ms);
                }
            }
            check_quiesce_barrier();
        }
    }

    call_orig_nt_read_file(
        file_handle,
        event,
        apc_routine,
        apc_context,
        io_status_block,
        buffer,
        length,
        byte_offset,
        key,
    )
}

pub unsafe extern "system" fn hook_win32_read_file(
    file_handle: *mut c_void,
    buffer: *mut c_void,
    bytes_to_read: u32,
    bytes_read_out: *mut u32,
    overlapped: *mut c_void,
) -> i32 {
    let orig_ptr = {
        let p = ORIG_READ_FILE_KBASE.load(Ordering::Acquire);
        if !p.is_null() {
            p
        } else {
            ORIG_READ_FILE_K32.load(Ordering::Acquire)
        }
    };
    if !is_ledger_active()
        || is_in_reentrancy()
        || !overlapped.is_null()
        || bytes_to_read == 0
        || file_handle.is_null()
        || orig_ptr.is_null()
    {
        if !orig_ptr.is_null() {
            let orig: Win32ReadFileFn = std::mem::transmute(orig_ptr);
            return orig(file_handle, buffer, bytes_to_read, bytes_read_out, overlapped);
        }
        return 0;
    }
    let is_pipe = is_blocking_sync_byte_pipe(file_handle);
    if is_pipe && !crate::ledger::ORIG_NT_DELAY_EXEC.load(Ordering::Acquire).is_null() {
        loop {
            check_quiesce_barrier();
            let ready = {
                let _g = ReentrancyGuard::force_enter();
                let mut avail = 0u32;
                match PeekNamedPipe(HANDLE(file_handle), None, 0, None, Some(&mut avail), None) {
                    Ok(()) => avail > 0,
                    Err(_) => true,
                }
            };
            if ready {
                if is_quiesce_requested() {
                    check_quiesce_barrier();
                    continue;
                }
                break;
            }
            {
                let _wait_cnt = KernelWaitCounter::enter();
                if !is_quiesce_requested() {
                    let mut rel_3ms: i64 = -30_000;
                    let _ = crate::ledger::call_orig_nt_delay_exec(0, &mut rel_3ms);
                }
            }
            check_quiesce_barrier();
        }
    }
    let cur_tid = crate::arena::current_tid_fast();
    let mut bypass_slot: Option<usize> = None;
    if is_pipe && cur_tid != 0 {
        for (i, slot) in WIN32_READ_BYPASS_TIDS.iter().enumerate() {
            if slot
                .compare_exchange(0, cur_tid, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                bypass_slot = Some(i);
                break;
            }
        }
    }
    let orig: Win32ReadFileFn = std::mem::transmute(orig_ptr);
    let rc = orig(file_handle, buffer, bytes_to_read, bytes_read_out, overlapped);
    if let Some(i) = bypass_slot {
        WIN32_READ_BYPASS_TIDS[i].store(0, Ordering::Release);
    }
    rc
}

fn register_new_socket(handle_value: u64, af: i32, sock_type: i32, protocol: i32, wsa_flags: u32) {
    let _g = ReentrancyGuard::force_enter();
    if let Ok(mut list) = SOCKET_LEDGER.lock() {
        list.retain(|s| s.handle_value != handle_value);
        list.push(LedgerWinsockSocket {
            handle_value,
            af,
            sock_type,
            protocol,
            wsa_flags,
            reuse_addr: false,
            tcp_nodelay: false,
            ipv6_v6only: None,
            bound_sockaddr: Vec::new(),
            listening_backlog: None,
            peer_sockaddr: Vec::new(),
            is_accepted_peer: false,
            non_blocking: false,
            unread_recv_bytes: Vec::new(),
            escrow_id: [0u8; 16],
        });
    }
}

fn set_socket_non_blocking(handle_value: u64, nb: bool) {
    let _g = ReentrancyGuard::force_enter();
    if let Ok(mut list) = SOCKET_LEDGER.lock() {
        if let Some(entry) = list.iter_mut().find(|s| s.handle_value == handle_value) {
            entry.non_blocking = nb;
        }
    }
}

fn is_socket_non_blocking(handle_value: u64) -> bool {
    let _g = ReentrancyGuard::force_enter();
    if let Ok(list) = SOCKET_LEDGER.lock() {
        if let Some(entry) = list.iter().find(|s| s.handle_value == handle_value) {
            return entry.non_blocking;
        }
    }
    false
}

pub unsafe fn record_connected_socket_endpoints(s: usize, is_accepted_peer: bool) {
    if s == 0 || s == usize::MAX || !is_ledger_active() {
        return;
    }
    let _g = ReentrancyGuard::force_enter();
    let mut local_bytes = Vec::new();
    let mut peer_bytes = Vec::new();

    let gsn_ptr = FN_GETSOCKNAME.load(Ordering::Acquire);
    if !gsn_ptr.is_null() {
        let gsn: WsGetsocknameFn = std::mem::transmute(gsn_ptr);
        let mut storage = [0u8; 128];
        let mut slen = 128i32;
        if gsn(s, storage.as_mut_ptr(), &mut slen) == 0 && slen > 0 && slen <= 128 {
            local_bytes = storage[..slen as usize].to_vec();
        }
    }
    let gpn_ptr = FN_GETPEERNAME.load(Ordering::Acquire);
    if !gpn_ptr.is_null() {
        let gpn: WsGetpeernameFn = std::mem::transmute(gpn_ptr);
        let mut storage = [0u8; 128];
        let mut slen = 128i32;
        if gpn(s, storage.as_mut_ptr(), &mut slen) == 0 && slen > 0 && slen <= 128 {
            peer_bytes = storage[..slen as usize].to_vec();
        }
    }

    let inferred_af = if peer_bytes.len() >= 2 {
        u16::from_le_bytes([peer_bytes[0], peer_bytes[1]]) as i32
    } else if local_bytes.len() >= 2 {
        u16::from_le_bytes([local_bytes[0], local_bytes[1]]) as i32
    } else {
        2
    };

    if let Ok(mut list) = SOCKET_LEDGER.lock() {
        if let Some(entry) = list.iter_mut().find(|x| x.handle_value == s as u64) {
            if !local_bytes.is_empty() {
                entry.bound_sockaddr = local_bytes.clone();
            }
            if !peer_bytes.is_empty() {
                entry.peer_sockaddr = peer_bytes.clone();
            }
            if is_accepted_peer {
                entry.is_accepted_peer = true;
            }
        } else {
            list.push(LedgerWinsockSocket {
                handle_value: s as u64,
                af: inferred_af,
                sock_type: 1,
                protocol: 6,
                wsa_flags: 0x01,
                reuse_addr: false,
                tcp_nodelay: false,
                ipv6_v6only: None,
                bound_sockaddr: local_bytes.clone(),
                listening_backlog: None,
                peer_sockaddr: peer_bytes.clone(),
                is_accepted_peer,
                non_blocking: false,
                unread_recv_bytes: Vec::new(),
                escrow_id: [0u8; 16],
            });
        }
    }

    if !local_bytes.is_empty() && !peer_bytes.is_empty() {
        if let Ok(pipe_raw) = std::env::var(ENV_TCP_ESCROW_PIPE) {
            if !pipe_raw.trim().is_empty() {
                let existing_id = ESCROWED_SOCKET_HANDLES.lock().ok().and_then(|g| {
                    g.as_ref().and_then(|m| m.get(&(s as u64))).and_then(|(id, b, p)| {
                        if *id != [0u8; 16] && *b == local_bytes && *p == peer_bytes {
                            Some(*id)
                        } else {
                            None
                        }
                    })
                });
                if let Some(eid) = existing_id {
                    if let Ok(mut list) = SOCKET_LEDGER.lock() {
                        if let Some(entry) = list.iter_mut().find(|x| x.handle_value == s as u64) {
                            entry.escrow_id = eid;
                        }
                    }
                } else if let Some(EscrowControlResp::EscrowPid(escrow_pid)) =
                    send_escrow_pipe_rpc(&pipe_raw, &EscrowControlReq::QueryEscrowPid)
                {
                    if let Ok(ws2) = GetModuleHandleW(w!("ws2_32.dll")) {
                        if let Some(dup_fn_ptr) = GetProcAddress(ws2, s!("WSADuplicateSocketW")) {
                            let dup_fn: WsaDuplicateSocketWFn = std::mem::transmute(dup_fn_ptr);
                            let mut pinfo: WsaProtocolInfoWRaw = std::mem::zeroed();
                            if dup_fn(s, escrow_pid, &mut pinfo) == 0 {
                                let mut eid = [0u8; 16];
                                let _ = ntcr_sys::csprng_bytes(&mut eid);
                                if eid == [0u8; 16] {
                                    eid[0] = 1;
                                    eid[8..16].copy_from_slice(&(s as u64).to_le_bytes());
                                }
                                let proto_bytes = std::slice::from_raw_parts(
                                    &pinfo as *const WsaProtocolInfoWRaw as *const u8,
                                    std::mem::size_of::<WsaProtocolInfoWRaw>(),
                                )
                                .to_vec();
                                let reg = EscrowControlReq::RegisterSocket {
                                    meta: EscrowedSocketMeta {
                                        escrow_id: eid,
                                        source_pid: real_current_pid_fast(),
                                        source_socket_handle: s as u64,
                                        bound_sockaddr: local_bytes.clone(),
                                        peer_sockaddr: peer_bytes.clone(),
                                    },
                                    proto_info_bytes: proto_bytes,
                                };
                                if matches!(
                                    send_escrow_pipe_rpc(&pipe_raw, &reg),
                                    Some(EscrowControlResp::Registered { .. })
                                ) {
                                    if let Ok(mut list) = SOCKET_LEDGER.lock() {
                                        if let Some(entry) =
                                            list.iter_mut().find(|x| x.handle_value == s as u64)
                                        {
                                            entry.escrow_id = eid;
                                        }
                                    }
                                    if let Ok(mut eg) = ESCROWED_SOCKET_HANDLES.lock() {
                                        eg.get_or_insert_with(HashMap::new)
                                            .insert(s as u64, (eid, local_bytes, peer_bytes));
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

pub fn seed_socket_recv_prefetch(handle_value: u64, bytes: Vec<u8>) {
    if handle_value == 0 || bytes.is_empty() {
        return;
    }
    let _g = ReentrancyGuard::force_enter();
    if let Ok(mut guard) = SOCKET_RECV_PREFETCH.lock() {
        let map = guard.get_or_insert_with(HashMap::new);
        let q = map.entry(handle_value).or_default();
        q.extend(bytes);
        HAS_PREFETCH_BYTES.store(true, Ordering::Release);
    }
}

fn try_consume_prefetch_single(handle_value: u64, dst: *mut u8, max_len: usize, peek: bool) -> Option<usize> {
    if !HAS_PREFETCH_BYTES.load(Ordering::Acquire) || dst.is_null() {
        return None;
    }
    let _g = ReentrancyGuard::force_enter();
    let Ok(mut guard) = SOCKET_RECV_PREFETCH.lock() else {
        return None;
    };
    let map = guard.as_mut()?;
    let q = map.get_mut(&handle_value)?;
    if q.is_empty() {
        map.remove(&handle_value);
        if map.is_empty() {
            HAS_PREFETCH_BYTES.store(false, Ordering::Release);
        }
        return None;
    }
    let n = max_len.min(q.len());
    unsafe {
        if peek {
            for i in 0..n {
                *dst.add(i) = q[i];
            }
        } else {
            for i in 0..n {
                *dst.add(i) = q.pop_front().unwrap_or(0);
            }
        }
    }
    if q.is_empty() {
        map.remove(&handle_value);
    }
    if map.is_empty() {
        HAS_PREFETCH_BYTES.store(false, Ordering::Release);
    }
    Some(n)
}

unsafe fn try_consume_prefetch_wsabufs(
    handle_value: u64,
    buffers: *mut WsaBuf,
    buf_count: u32,
    peek: bool,
) -> Option<usize> {
    if !HAS_PREFETCH_BYTES.load(Ordering::Acquire) || buffers.is_null() || buf_count == 0 {
        return None;
    }
    let _g = ReentrancyGuard::force_enter();
    let Ok(mut guard) = SOCKET_RECV_PREFETCH.lock() else {
        return None;
    };
    let map = guard.as_mut()?;
    let q = map.get_mut(&handle_value)?;
    if q.is_empty() {
        map.remove(&handle_value);
        if map.is_empty() {
            HAS_PREFETCH_BYTES.store(false, Ordering::Release);
        }
        return None;
    }
    let mut total_copied = 0usize;
    let mut q_idx = 0usize;
    for bi in 0..(buf_count as usize) {
        let wb = &*buffers.add(bi);
        if wb.buf.is_null() || wb.len == 0 {
            continue;
        }
        let avail = if peek {
            q.len().saturating_sub(q_idx)
        } else {
            q.len()
        };
        if avail == 0 {
            break;
        }
        let take = (wb.len as usize).min(avail);
        if peek {
            for i in 0..take {
                *wb.buf.add(i) = q[q_idx + i];
            }
            q_idx += take;
        } else {
            for i in 0..take {
                *wb.buf.add(i) = q.pop_front().unwrap_or(0);
            }
        }
        total_copied += take;
    }
    if q.is_empty() {
        map.remove(&handle_value);
    }
    if map.is_empty() {
        HAS_PREFETCH_BYTES.store(false, Ordering::Release);
    }
    Some(total_copied)
}

unsafe fn complete_overlapped_prefetch(
    socket_handle: u64,
    overlapped: *mut c_void,
    copied: usize,
    bytes_recvd: *mut u32,
) -> i32 {
    let ov_usize = overlapped as *mut usize;
    *ov_usize = 0;
    *ov_usize.add(1) = copied;
    let raw_hevent = *ov_usize.add(3);
    let skip_iocp = (raw_hevent & 1) != 0;
    let clean_event = raw_hevent & !1usize;
    if clean_event != 0 {
        let _ = SetEvent(HANDLE(clean_event as *mut c_void));
    }

    let assoc_opt = {
        let _g = ReentrancyGuard::force_enter();
        IOCP_ASSOCS.lock().ok().and_then(|list| {
            list.iter()
                .find(|a| a.file_or_socket_handle == socket_handle && a.iocp_handle != 0)
                .cloned()
        })
    };
    if !skip_iocp {
        if let Some(assoc) = assoc_opt {
            let st = NtSetIoCompletion(
                assoc.iocp_handle as usize as *mut c_void,
                assoc.completion_key as usize,
                overlapped as usize,
                0,
                copied,
            );
            if nt_ok(st) {
                WSASetLastError(WSA_IO_PENDING_CODE);
                return -1;
            }
        }
    }
    if !bytes_recvd.is_null() {
        *bytes_recvd = copied as u32;
    }
    0
}

fn prefetch_available_bytes(handle_value: u64) -> usize {
    if !HAS_PREFETCH_BYTES.load(Ordering::Acquire) || handle_value == 0 {
        return 0;
    }
    let _g = ReentrancyGuard::force_enter();
    let Ok(guard) = SOCKET_RECV_PREFETCH.lock() else {
        return 0;
    };
    guard
        .as_ref()
        .and_then(|m| m.get(&handle_value))
        .map(|q| q.len())
        .unwrap_or(0)
}

pub unsafe fn rearm_wsa_recv_after_restore(
    s: usize,
    wbufs: &mut [WsaBuf],
    bytes_recvd: &mut u32,
    flags: &mut u32,
    overlapped: *mut c_void,
) -> bool {
    if wbufs.is_empty() {
        return true;
    }
    let peek = (*flags & (MSG_PEEK_FLAG as u32)) != 0;
    if let Some(copied) = try_consume_prefetch_wsabufs(
        s as u64,
        wbufs.as_mut_ptr(),
        wbufs.len() as u32,
        peek,
    ) {
        let _ = complete_overlapped_prefetch(s as u64, overlapped, copied, bytes_recvd as *mut u32);
        return true;
    }
    let orig_ptr = ORIG_WSA_RECV.load(Ordering::Acquire);
    if orig_ptr.is_null() {
        return false;
    }
    let orig: WsaRecvFn = std::mem::transmute(orig_ptr);
    let rc = orig(
        s,
        wbufs.as_mut_ptr(),
        wbufs.len() as u32,
        bytes_recvd as *mut u32,
        flags as *mut u32,
        overlapped,
        null_mut(),
    );
    if rc == 0 {
        return true;
    }
    if rc == -1 && WSAGetLastError().0 == WSA_IO_PENDING_CODE {
        let ov_va = overlapped as u64;
        let saved_bufs: Vec<(u64, u32)> = wbufs.iter().map(|b| (b.buf as u64, b.len)).collect();
        if let Ok(mut list) = PENDING_WSA_RECV.lock() {
            list.retain(|x| x.overlapped_va != ov_va);
            list.push(LedgerPendingWsaRecv {
                socket: s as u64,
                buffers: saved_bufs,
                flags: *flags,
                overlapped_va: ov_va,
            });
        }
        return true;
    }
    false
}

pub unsafe extern "system" fn hook_wsa_socket_w(
    af: i32,
    sock_type: i32,
    protocol: i32,
    proto_info: *const c_void,
    group: u32,
    flags: u32,
) -> usize {
    let orig: WsaSocketWFn = std::mem::transmute(ORIG_WSA_SOCKET_W.load(Ordering::Acquire));
    let s = orig(af, sock_type, protocol, proto_info, group, flags);
    if s != usize::MAX && is_ledger_active() && !is_in_reentrancy() {
        register_new_socket(s as u64, af, sock_type, protocol, flags);
    }
    s
}

pub unsafe extern "system" fn hook_ws_socket(af: i32, sock_type: i32, protocol: i32) -> usize {
    let orig: WsSocketFn = std::mem::transmute(ORIG_WS_SOCKET.load(Ordering::Acquire));
    if !is_ledger_active() || is_in_reentrancy() {
        return orig(af, sock_type, protocol);
    }
    let s = {
        let _g = ReentrancyGuard::force_enter();
        orig(af, sock_type, protocol)
    };
    if s != usize::MAX {
        register_new_socket(s as u64, af, sock_type, protocol, 0x01);
    }
    s
}

pub unsafe extern "system" fn hook_ws_ioctlsocket(s: usize, cmd: i32, argp: *mut u32) -> i32 {
    let orig: WsIoctlsocketFn = std::mem::transmute(ORIG_WS_IOCTLSOCKET.load(Ordering::Acquire));
    let rc = orig(s, cmd, argp);
    if rc == 0 && !argp.is_null() && is_ledger_active() && !is_in_reentrancy() {
        if cmd == (FIONBIO_CODE_U32 as i32) {
            set_socket_non_blocking(s as u64, *argp != 0);
        } else if cmd == FIONREAD_CODE_I32 && HAS_PREFETCH_BYTES.load(Ordering::Acquire) {
            let extra = prefetch_available_bytes(s as u64) as u32;
            *argp = (*argp).saturating_add(extra);
        }
    }
    rc
}

unsafe fn snapshot_fd_set(set_ptr: *const WinFdSet) -> Option<Vec<usize>> {
    if set_ptr.is_null() {
        return Some(Vec::new());
    }
    let cnt = (*set_ptr).fd_count as usize;
    if cnt > 65536 {
        return None;
    }
    let arr_ptr = std::ptr::addr_of!((*set_ptr).fd_array).cast::<usize>();
    let mut out = Vec::with_capacity(cnt);
    for i in 0..cnt {
        out.push(*arr_ptr.add(i));
    }
    Some(out)
}

unsafe fn restore_fd_set(set_ptr: *mut WinFdSet, saved: &[usize]) {
    if set_ptr.is_null() {
        return;
    }
    (*set_ptr).fd_count = saved.len() as u32;
    let arr_ptr = std::ptr::addr_of_mut!((*set_ptr).fd_array).cast::<usize>();
    for (i, &fd) in saved.iter().enumerate() {
        *arr_ptr.add(i) = fd;
    }
}

pub unsafe extern "system" fn hook_ws_select(
    nfds: i32,
    readfds: *mut WinFdSet,
    writefds: *mut WinFdSet,
    exceptfds: *mut WinFdSet,
    timeout: *const WinTimeval,
) -> i32 {
    let orig_ptr = ORIG_WS_SELECT.load(Ordering::Acquire);
    let eff_ptr = if !orig_ptr.is_null() {
        orig_ptr
    } else {
        FN_WS_SELECT.load(Ordering::Acquire)
    };
    let orig: WsSelectFn = std::mem::transmute(eff_ptr);
    if !is_ledger_active() || is_in_reentrancy() {
        return orig(nfds, readfds, writefds, exceptfds, timeout);
    }
    let (Some(saved_r), Some(saved_w), Some(saved_e)) = (
        snapshot_fd_set(readfds),
        snapshot_fd_set(writefds),
        snapshot_fd_set(exceptfds),
    ) else {
        return orig(nfds, readfds, writefds, exceptfds, timeout);
    };
    if saved_r.is_empty() && saved_w.is_empty() && saved_e.is_empty() {
        return orig(nfds, readfds, writefds, exceptfds, timeout);
    }
    let deadline = if timeout.is_null() {
        None
    } else {
        let sec = (*timeout).tv_sec;
        let usec = (*timeout).tv_usec;
        if sec < 0 || usec < 0 {
            return orig(nfds, readfds, writefds, exceptfds, timeout);
        }
        let total_us = (sec as u128)
            .saturating_mul(1_000_000)
            .saturating_add(usec as u128);
        Some(Instant::now() + Duration::from_micros(total_us.min(u64::MAX as u128) as u64))
    };

    let mut pid_before = real_current_pid_fast();
    loop {
        check_quiesce_barrier();
        restore_fd_set(readfds, &saved_r);
        restore_fd_set(writefds, &saved_w);
        restore_fd_set(exceptfds, &saved_e);

        if HAS_PREFETCH_BYTES.load(Ordering::Acquire) && !readfds.is_null() && !saved_r.is_empty() {
            let mut ready_prefetched: Vec<usize> = Vec::new();
            for &fd in &saved_r {
                if prefetch_available_bytes(fd as u64) > 0 && !ready_prefetched.contains(&fd) {
                    ready_prefetched.push(fd);
                }
            }
            if !ready_prefetched.is_empty() {
                let zero_tv = WinTimeval {
                    tv_sec: 0,
                    tv_usec: 0,
                };
                let rc = {
                    let _spg = SelectPollGuard::enter();
                    orig(nfds, readfds, writefds, exceptfds, &zero_tv)
                };
                let arr_ptr = std::ptr::addr_of_mut!((*readfds).fd_array).cast::<usize>();
                if rc < 0 {
                    for (idx, &fd) in ready_prefetched.iter().enumerate() {
                        *arr_ptr.add(idx) = fd;
                    }
                    (*readfds).fd_count = ready_prefetched.len() as u32;
                    if !writefds.is_null() {
                        (*writefds).fd_count = 0;
                    }
                    if !exceptfds.is_null() {
                        (*exceptfds).fd_count = 0;
                    }
                    check_quiesce_barrier();
                    return ready_prefetched.len() as i32;
                }
                let in_count = saved_r.len();
                let mut cur_r = ((*readfds).fd_count as usize).min(in_count);
                let mut added = 0usize;
                for fd in ready_prefetched {
                    let mut present = false;
                    for j in 0..cur_r {
                        if *arr_ptr.add(j) == fd {
                            present = true;
                            break;
                        }
                    }
                    if !present && cur_r < in_count {
                        *arr_ptr.add(cur_r) = fd;
                        cur_r += 1;
                        added += 1;
                    }
                }
                (*readfds).fd_count = cur_r as u32;
                check_quiesce_barrier();
                return (rc as usize + added) as i32;
            }
        }

        let (slice_tv, is_final) = match deadline {
            Some(dl) => {
                let now = Instant::now();
                if now >= dl {
                    (
                        WinTimeval {
                            tv_sec: 0,
                            tv_usec: 0,
                        },
                        true,
                    )
                } else {
                    let rem_us = (dl - now).as_micros();
                    if rem_us <= 3_000 {
                        (
                            WinTimeval {
                                tv_sec: 0,
                                tv_usec: rem_us as i32,
                            },
                            true,
                        )
                    } else {
                        (
                            WinTimeval {
                                tv_sec: 0,
                                tv_usec: 3_000,
                            },
                            false,
                        )
                    }
                }
            }
            None => (
                WinTimeval {
                    tv_sec: 0,
                    tv_usec: 3_000,
                },
                false,
            ),
        };

        let rc = {
            let _spg = SelectPollGuard::enter();
            orig(nfds, readfds, writefds, exceptfds, &slice_tv)
        };
        check_quiesce_barrier();
        let pid_now = real_current_pid_fast();
        if pid_now != pid_before {
            pid_before = pid_now;
            continue;
        }
        if rc != 0 || is_final {
            return rc;
        }
    }
}

pub unsafe extern "system" fn hook_wsa_poll(
    fdarray: *mut WsaPollFd,
    fds: u32,
    timeout: i32,
) -> i32 {
    let orig: WsaPollFn = std::mem::transmute(ORIG_WSA_POLL.load(Ordering::Acquire));
    if fdarray.is_null() || fds == 0 || fds > 65536 || !is_ledger_active() || is_in_reentrancy() {
        return orig(fdarray, fds, timeout);
    }
    let deadline = if timeout < 0 {
        None
    } else {
        Some(Instant::now() + Duration::from_millis(timeout as u64))
    };
    let slice = std::slice::from_raw_parts_mut(fdarray, fds as usize);
    let mut pid_before = real_current_pid_fast();

    loop {
        check_quiesce_barrier();
        for item in slice.iter_mut() {
            item.revents = 0;
        }
        if HAS_PREFETCH_BYTES.load(Ordering::Acquire) {
            let mut any_prefetched = false;
            for item in slice.iter() {
                if (item.events & 0x0300) != 0 && prefetch_available_bytes(item.fd as u64) > 0 {
                    any_prefetched = true;
                    break;
                }
            }
            if any_prefetched {
                let rc = {
                    let _spg = SelectPollGuard::enter();
                    orig(fdarray, fds, 0)
                };
                let mut base_ready = if rc < 0 {
                    for item in slice.iter_mut() {
                        item.revents = 0;
                    }
                    0usize
                } else {
                    rc as usize
                };
                for item in slice.iter_mut() {
                    let req_read = item.events & 0x0300;
                    if req_read != 0 && prefetch_available_bytes(item.fd as u64) > 0 {
                        let was_unset = item.revents == 0;
                        item.revents |= if (req_read & 0x0100) != 0 {
                            0x0100
                        } else {
                            req_read
                        };
                        if was_unset {
                            base_ready += 1;
                        }
                    }
                }
                check_quiesce_barrier();
                return base_ready as i32;
            }
        }

        let (slice_ms, is_final) = match deadline {
            Some(dl) => {
                let now = Instant::now();
                if now >= dl {
                    (0, true)
                } else {
                    let rem_ms = (dl - now).as_millis();
                    if rem_ms <= 3 {
                        (rem_ms.max(1) as i32, true)
                    } else {
                        (3, false)
                    }
                }
            }
            None => (3, false),
        };
        let rc = {
            let _spg = SelectPollGuard::enter();
            orig(fdarray, fds, slice_ms)
        };
        check_quiesce_barrier();
        let pid_now = real_current_pid_fast();
        if pid_now != pid_before {
            pid_before = pid_now;
            continue;
        }
        if rc != 0 || is_final {
            return rc;
        }
    }
}

pub unsafe extern "system" fn hook_wsa_event_select(
    s: usize,
    event_object: *mut c_void,
    network_events: i32,
) -> i32 {
    let orig: WsaEventSelectFn =
        std::mem::transmute(ORIG_WSA_EVENT_SELECT.load(Ordering::Acquire));
    let rc = orig(s, event_object, network_events);
    if rc == 0 && is_ledger_active() && !is_in_reentrancy() {
        if network_events != 0 || !event_object.is_null() {
            set_socket_non_blocking(s as u64, true);
        }
    }
    rc
}

unsafe fn register_accepted_socket_from_listener(listen_s: usize, accepted_s: usize) {
    let (af, stype, proto, flags) = {
        let _g = ReentrancyGuard::force_enter();
        SOCKET_LEDGER
            .lock()
            .ok()
            .and_then(|list| {
                list.iter()
                    .find(|x| x.handle_value == listen_s as u64)
                    .map(|x| (x.af, x.sock_type, x.protocol, x.wsa_flags))
            })
            .unwrap_or((2, 1, 6, 0x01))
    };
    register_new_socket(accepted_s as u64, af, stype, proto, flags);
    record_connected_socket_endpoints(accepted_s, true);
}

pub unsafe extern "system" fn hook_ws_accept(
    s: usize,
    addr: *mut SOCKADDR,
    addrlen: *mut i32,
) -> usize {
    if !is_ledger_active() || is_in_reentrancy() {
        return call_orig_ws_accept(s, addr, addrlen);
    }
    if !is_socket_non_blocking(s as u64) {
        let has_sel = !ORIG_WS_SELECT.load(Ordering::Acquire).is_null()
            || !FN_WS_SELECT.load(Ordering::Acquire).is_null();
        if has_sel {
            let mut pid_before = crate::arena::real_current_pid_fast();
            loop {
                check_quiesce_barrier();
                let mut rfds = WinFdSet {
                    fd_count: 1,
                    fd_array: [s],
                };
                let mut efds = WinFdSet {
                    fd_count: 1,
                    fd_array: [s],
                };
                let tv = WinTimeval {
                    tv_sec: 0,
                    tv_usec: 3_000,
                };
                let r = call_eff_ws_select(0, &mut rfds, null_mut(), &mut efds, &tv);
                check_quiesce_barrier();
                let pid_now = crate::arena::real_current_pid_fast();
                if pid_now != pid_before {
                    pid_before = pid_now;
                    continue;
                }
                if r != 0 {
                    let acc = {
                        let _g = ReentrancyGuard::force_enter();
                        call_orig_ws_accept(s, addr, addrlen)
                    };
                    if acc == usize::MAX && crate::arena::real_current_pid_fast() != pid_before {
                        pid_before = crate::arena::real_current_pid_fast();
                        continue;
                    }
                    if acc != usize::MAX {
                        register_accepted_socket_from_listener(s, acc);
                    }
                    check_quiesce_barrier();
                    return acc;
                }
            }
        }
    }
    let acc = {
        let _g = ReentrancyGuard::force_enter();
        call_orig_ws_accept(s, addr, addrlen)
    };
    if acc != usize::MAX {
        register_accepted_socket_from_listener(s, acc);
    }
    check_quiesce_barrier();
    acc
}

pub unsafe extern "system" fn hook_wsa_accept(
    s: usize,
    addr: *mut SOCKADDR,
    addrlen: *mut i32,
    condition: *const c_void,
    callback_data: usize,
) -> usize {
    let orig: WsaAcceptFn = std::mem::transmute(ORIG_WSA_ACCEPT.load(Ordering::Acquire));
    if !is_ledger_active() || is_in_reentrancy() {
        return orig(s, addr, addrlen, condition, callback_data);
    }
    let acc = {
        let _g = ReentrancyGuard::force_enter();
        orig(s, addr, addrlen, condition, callback_data)
    };
    if acc != usize::MAX {
        register_accepted_socket_from_listener(s, acc);
    }
    acc
}

pub unsafe extern "system" fn hook_ws_recv(
    s: usize,
    buf: *mut u8,
    len: i32,
    flags: i32,
) -> i32 {
    if !is_ledger_active() || is_in_reentrancy() {
        return call_orig_ws_recv(s, buf, len, flags);
    }
    if !buf.is_null() && len > 0 {
        let peek = (flags & MSG_PEEK_FLAG) != 0;
        if let Some(n) = try_consume_prefetch_single(s as u64, buf, len as usize, peek) {
            return n as i32;
        }
    }
    if !is_socket_non_blocking(s as u64) {
        let has_sel = !ORIG_WS_SELECT.load(Ordering::Acquire).is_null()
            || !FN_WS_SELECT.load(Ordering::Acquire).is_null();
        if has_sel {
            let mut rcv_timeout_ms = 0u32;
            let gso_ptr = FN_WS_GETSOCKOPT.load(Ordering::Acquire);
            if !gso_ptr.is_null() {
                let gso: WsGetsockoptFn = std::mem::transmute(gso_ptr);
                let mut opt_len = 4i32;
                let mut val = 0u32;
                if gso(s, 0xFFFF, 0x1006, &mut val as *mut u32 as *mut u8, &mut opt_len) == 0
                    && opt_len == 4
                {
                    rcv_timeout_ms = val;
                }
            }
            let deadline = if rcv_timeout_ms > 0 {
                Some(Instant::now() + Duration::from_millis(rcv_timeout_ms as u64))
            } else {
                None
            };
            let mut pid_before = crate::arena::real_current_pid_fast();
            loop {
                check_quiesce_barrier();
                if !buf.is_null() && len > 0 {
                    let peek = (flags & MSG_PEEK_FLAG) != 0;
                    if let Some(n) = try_consume_prefetch_single(s as u64, buf, len as usize, peek) {
                        check_quiesce_barrier();
                        return n as i32;
                    }
                }
                let mut wait_us = 3_000i32;
                if let Some(dl) = deadline {
                    let now = Instant::now();
                    if now >= dl {
                        WSASetLastError(10060);
                        return -1;
                    }
                    let rem_us = (dl - now).as_micros().max(1);
                    if rem_us < 3_000 {
                        wait_us = rem_us as i32;
                    }
                }
                let mut rfds = WinFdSet {
                    fd_count: 1,
                    fd_array: [s],
                };
                let mut efds = WinFdSet {
                    fd_count: 1,
                    fd_array: [s],
                };
                let tv = WinTimeval {
                    tv_sec: 0,
                    tv_usec: wait_us,
                };
                let r = call_eff_ws_select(0, &mut rfds, null_mut(), &mut efds, &tv);
                check_quiesce_barrier();
                let pid_now = crate::arena::real_current_pid_fast();
                if pid_now != pid_before {
                    pid_before = pid_now;
                    continue;
                }
                if r != 0 {
                    if !buf.is_null() && len > 0 {
                        let peek = (flags & MSG_PEEK_FLAG) != 0;
                        if let Some(n) =
                            try_consume_prefetch_single(s as u64, buf, len as usize, peek)
                        {
                            check_quiesce_barrier();
                            return n as i32;
                        }
                    }
                    let rc = call_orig_ws_recv(s, buf, len, flags);
                    if rc < 0 && crate::arena::real_current_pid_fast() != pid_before {
                        pid_before = crate::arena::real_current_pid_fast();
                        continue;
                    }
                    check_quiesce_barrier();
                    return rc;
                }
            }
        }
    }
    call_orig_ws_recv(s, buf, len, flags)
}

pub unsafe extern "system" fn hook_wsa_recv(
    s: usize,
    buffers: *mut WsaBuf,
    buf_count: u32,
    bytes_recvd: *mut u32,
    flags: *mut u32,
    overlapped: *mut c_void,
    completion_routine: *mut c_void,
) -> i32 {
    let orig: WsaRecvFn = std::mem::transmute(ORIG_WSA_RECV.load(Ordering::Acquire));
    if !is_ledger_active() || is_in_reentrancy() {
        return orig(
            s,
            buffers,
            buf_count,
            bytes_recvd,
            flags,
            overlapped,
            completion_routine,
        );
    }
    let in_flags = if flags.is_null() { 0 } else { *flags };
    let peek = (in_flags & (MSG_PEEK_FLAG as u32)) != 0;
    if completion_routine.is_null() {
        if let Some(copied) = try_consume_prefetch_wsabufs(s as u64, buffers, buf_count, peek) {
            if overlapped.is_null() {
                if !bytes_recvd.is_null() {
                    *bytes_recvd = copied as u32;
                }
                return 0;
            }
            return complete_overlapped_prefetch(s as u64, overlapped, copied, bytes_recvd);
        }
    }

    let track_pending = !overlapped.is_null()
        && completion_routine.is_null()
        && !buffers.is_null()
        && buf_count >= 1
        && buf_count <= 256;
    let ov_va = overlapped as u64;
    if track_pending {
        let _g = ReentrancyGuard::force_enter();
        let bslice = std::slice::from_raw_parts(buffers, buf_count as usize);
        let saved_bufs: Vec<(u64, u32)> = bslice.iter().map(|b| (b.buf as u64, b.len)).collect();
        if let Ok(mut list) = PENDING_WSA_RECV.lock() {
            list.retain(|x| x.overlapped_va != ov_va);
            list.push(LedgerPendingWsaRecv {
                socket: s as u64,
                buffers: saved_bufs,
                flags: in_flags,
                overlapped_va: ov_va,
            });
        }
    }

    let rc = orig(
        s,
        buffers,
        buf_count,
        bytes_recvd,
        flags,
        overlapped,
        completion_routine,
    );
    if track_pending {
        let keep = if rc == -1 {
            WSAGetLastError().0 == WSA_IO_PENDING_CODE
        } else {
            false
        };
        if !keep {
            let _g = ReentrancyGuard::force_enter();
            if let Ok(mut list) = PENDING_WSA_RECV.lock() {
                list.retain(|x| x.overlapped_va != ov_va);
            }
        }
    }
    rc
}

pub unsafe extern "system" fn hook_ws_setsockopt(
    s: usize,
    level: i32,
    optname: i32,
    optval: *const u8,
    optlen: i32,
) -> i32 {
    let orig: WsSetsockoptFn = std::mem::transmute(ORIG_WS_SETSOCKOPT.load(Ordering::Acquire));
    let mut effective_optname = optname;
    let mut translated_exclusive = false;
    if is_ledger_active()
        && !is_in_reentrancy()
        && level == 0xFFFF
        && optname == -5
        && !optval.is_null()
        && optlen >= 4
        && *(optval as *const i32) != 0
    {
        effective_optname = 0x0004;
        translated_exclusive = true;
    }
    let rc = orig(s, level, effective_optname, optval, optlen);
    if rc == 0 && is_ledger_active() && !is_in_reentrancy() {
        if level == 0xFFFF && optname == SO_UPDATE_ACCEPT_CONTEXT_OPT {
            record_connected_socket_endpoints(s, true);
        } else if level == 0xFFFF && optname == SO_UPDATE_CONNECT_CONTEXT_OPT {
            record_connected_socket_endpoints(s, false);
        } else if !optval.is_null() && optlen >= 4 {
            let _g = ReentrancyGuard::force_enter();
            let val = *(optval as *const i32) != 0;
            if let Ok(mut list) = SOCKET_LEDGER.lock() {
                if let Some(entry) = list.iter_mut().find(|x| x.handle_value == s as u64) {
                    if translated_exclusive || (level == 0xFFFF && optname == 0x0004) {
                        entry.reuse_addr = val;
                    } else if level == 6 && optname == 0x0001 {
                        entry.tcp_nodelay = val;
                    } else if level == 41 && optname == 27 {
                        entry.ipv6_v6only = Some(val);
                    }
                }
            }
        }
    }
    rc
}

pub unsafe extern "system" fn hook_ws_bind(
    s: usize,
    name: *const SOCKADDR,
    namelen: i32,
) -> i32 {
    let orig: WsBindFn = std::mem::transmute(ORIG_WS_BIND.load(Ordering::Acquire));
    let rc = orig(s, name, namelen);
    if rc == 0 && is_ledger_active() && !is_in_reentrancy() {
        let _g = ReentrancyGuard::force_enter();
        let mut storage = [0u8; 128];
        let mut slen = 128i32;
        let gsn_ptr = FN_GETSOCKNAME.load(Ordering::Acquire);
        let bound_bytes = if !gsn_ptr.is_null() {
            let gsn: WsGetsocknameFn = std::mem::transmute(gsn_ptr);
            if gsn(s, storage.as_mut_ptr(), &mut slen) == 0 && slen > 0 && slen <= 128 {
                storage[..slen as usize].to_vec()
            } else if !name.is_null() && namelen > 0 && namelen <= 128 {
                std::slice::from_raw_parts(name as *const u8, namelen as usize).to_vec()
            } else {
                Vec::new()
            }
        } else if !name.is_null() && namelen > 0 && namelen <= 128 {
            std::slice::from_raw_parts(name as *const u8, namelen as usize).to_vec()
        } else {
            Vec::new()
        };
        if !bound_bytes.is_empty() {
            if let Ok(mut list) = SOCKET_LEDGER.lock() {
                if let Some(entry) = list.iter_mut().find(|x| x.handle_value == s as u64) {
                    entry.bound_sockaddr = bound_bytes;
                }
            }
        }
    }
    rc
}

pub unsafe extern "system" fn hook_ws_listen(s: usize, backlog: i32) -> i32 {
    let orig: WsListenFn = std::mem::transmute(ORIG_WS_LISTEN.load(Ordering::Acquire));
    let rc = orig(s, backlog);
    if rc == 0 && is_ledger_active() && !is_in_reentrancy() {
        let _g = ReentrancyGuard::force_enter();
        if let Ok(mut list) = SOCKET_LEDGER.lock() {
            if let Some(entry) = list.iter_mut().find(|x| x.handle_value == s as u64) {
                entry.listening_backlog = Some(backlog);
            }
        }
    }
    rc
}

pub fn notify_handle_closed(hval: u64) {
    if let Ok(mut p) = IOCP_PORTS.lock() {
        p.retain(|x| x.handle_value != hval);
    }
    if let Ok(mut a) = IOCP_ASSOCS.lock() {
        a.retain(|x| x.file_or_socket_handle != hval && x.iocp_handle != hval);
    }
    if let Ok(mut w) = WAIT_PACKETS.lock() {
        w.retain(|x| {
            x.packet_handle != hval && x.iocp_handle != hval && x.target_object_handle != hval
        });
    }
    if let Ok(mut s) = SOCKET_LEDGER.lock() {
        s.retain(|x| x.handle_value != hval);
    }
    if let Ok(mut pa) = PENDING_ACCEPT_EX.lock() {
        pa.retain(|x| x.listen_socket != hval && x.accept_socket != hval);
    }
    if let Ok(mut pr) = PENDING_WSA_RECV.lock() {
        pr.retain(|x| x.socket != hval);
    }
    if let Ok(mut np) = NAMED_PIPES.lock() {
        np.retain(|x| x.handle_value != hval);
    }
    if let Ok(mut mv) = MAPPED_SECTION_VIEWS.lock() {
        for item in mv.iter_mut() {
            if item.section_handle == hval {
                item.section_handle = 0;
            }
        }
    }
    if let Ok(mut tp) = TIMER_PERIODS.lock() {
        if let Some(map) = tp.as_mut() {
            map.remove(&hval);
        }
    }
    if let Ok(mut tm) = TIMER_MANUAL_RESET.lock() {
        if let Some(map) = tm.as_mut() {
            map.remove(&hval);
        }
    }
    if HAS_PREFETCH_BYTES.load(Ordering::Acquire) {
        if let Ok(mut sp) = SOCKET_RECV_PREFETCH.lock() {
            if let Some(map) = sp.as_mut() {
                map.remove(&hval);
                if map.is_empty() {
                    HAS_PREFETCH_BYTES.store(false, Ordering::Release);
                }
            }
        }
    }
    let escrowed_ep = ESCROWED_SOCKET_HANDLES
        .lock()
        .ok()
        .and_then(|mut g| g.as_mut().and_then(|m| m.remove(&hval)));
    if let Some((escrow_id, bound_sockaddr, peer_sockaddr)) = escrowed_ep {
        if let Ok(pipe_raw) = std::env::var(ENV_TCP_ESCROW_PIPE) {
            if !pipe_raw.trim().is_empty() {
                unsafe {
                    let _ = send_escrow_pipe_rpc(
                        &pipe_raw,
                        &EscrowControlReq::ReleaseById {
                            escrow_id,
                            bound_sockaddr,
                            peer_sockaddr,
                        },
                    );
                }
            }
        }
    }
}

pub unsafe extern "system" fn hook_ws_closesocket(s: usize) -> i32 {
    let orig: WsClosesocketFn = std::mem::transmute(ORIG_WS_CLOSESOCKET.load(Ordering::Acquire));
    let rc = orig(s);
    if rc == 0 && is_ledger_active() && !is_in_reentrancy() {
        let _g = ReentrancyGuard::force_enter();
        notify_handle_closed(s as u64);
    }
    rc
}

unsafe extern "system" fn hook_accept_ex(
    listen_socket: usize,
    accept_socket: usize,
    output_buffer: *mut c_void,
    receive_data_len: u32,
    local_addr_len: u32,
    remote_addr_len: u32,
    bytes_received: *mut u32,
    overlapped: *mut c_void,
) -> i32 {
    let orig_ptr = ORIG_ACCEPT_EX.load(Ordering::Acquire);
    if orig_ptr.is_null() {
        return 0;
    }
    let orig: AcceptExFn = std::mem::transmute(orig_ptr);
    let rc = orig(
        listen_socket,
        accept_socket,
        output_buffer,
        receive_data_len,
        local_addr_len,
        remote_addr_len,
        bytes_received,
        overlapped,
    );
    if rc == 0
        && WSAGetLastError().0 == WSA_IO_PENDING_CODE
        && is_ledger_active()
        && !is_in_reentrancy()
        && !overlapped.is_null()
    {
        let _g = ReentrancyGuard::force_enter();
        let ov_va = overlapped as u64;
        if let Ok(mut list) = PENDING_ACCEPT_EX.lock() {
            list.retain(|x| x.overlapped_va != ov_va && x.accept_socket != accept_socket as u64);
            list.push(LedgerPendingAcceptEx {
                listen_socket: listen_socket as u64,
                accept_socket: accept_socket as u64,
                output_buf_va: output_buffer as u64,
                receive_data_len,
                local_addr_len,
                remote_addr_len,
                overlapped_va: ov_va,
            });
        }
    }
    rc
}

unsafe extern "system" fn hook_connect_ex(
    s: usize,
    name: *const SOCKADDR,
    namelen: i32,
    send_buf: *const c_void,
    send_data_len: u32,
    bytes_sent: *mut u32,
    overlapped: *mut c_void,
) -> i32 {
    if !crate::guard_hooks::guard_allow_outbound_sockaddr(name, namelen) {
        WSASetLastError(WSAEACCES_CODE);
        return 0;
    }
    let orig_ptr = ORIG_CONNECT_EX.load(Ordering::Acquire);
    if orig_ptr.is_null() {
        return 0;
    }
    let orig: ConnectExFn = std::mem::transmute(orig_ptr);
    let rc = orig(
        s,
        name,
        namelen,
        send_buf,
        send_data_len,
        bytes_sent,
        overlapped,
    );
    if (rc != 0 || WSAGetLastError().0 == WSA_IO_PENDING_CODE)
        && is_ledger_active()
        && !is_in_reentrancy()
        && !name.is_null()
        && namelen >= 16
        && namelen <= 128
    {
        let _g = ReentrancyGuard::force_enter();
        let peer_slice = std::slice::from_raw_parts(name as *const u8, namelen as usize).to_vec();
        if let Ok(mut list) = SOCKET_LEDGER.lock() {
            if let Some(entry) = list.iter_mut().find(|x| x.handle_value == s as u64) {
                entry.peer_sockaddr = peer_slice;
            }
        }
    }
    rc
}

pub unsafe extern "system" fn hook_wsa_ioctl(
    s: usize,
    ioctl_code: u32,
    in_buf: *const c_void,
    in_len: u32,
    out_buf: *mut c_void,
    out_len: u32,
    bytes_returned: *mut u32,
    overlapped: *mut c_void,
    completion_routine: *mut c_void,
) -> i32 {
    let orig: WsaIoctlFn = std::mem::transmute(ORIG_WSA_IOCTL.load(Ordering::Acquire));
    let rc = orig(
        s,
        ioctl_code,
        in_buf,
        in_len,
        out_buf,
        out_len,
        bytes_returned,
        overlapped,
        completion_routine,
    );
    if rc == 0 {
        if ioctl_code == FIONBIO_CODE_U32
            && !in_buf.is_null()
            && in_len >= 4
            && is_ledger_active()
            && !is_in_reentrancy()
        {
            let nb = *(in_buf as *const u32) != 0;
            set_socket_non_blocking(s as u64, nb);
        } else if ioctl_code == SIO_GET_EXTENSION_FUNCTION_POINTER_CODE
            && !in_buf.is_null()
            && in_len >= 16
            && !out_buf.is_null()
            && out_len >= std::mem::size_of::<usize>() as u32
        {
            let guid = std::slice::from_raw_parts(in_buf as *const u8, 16);
            if guid == WSAID_ACCEPTEX_BYTES {
                let real_fn = *(out_buf as *const *mut c_void);
                if !real_fn.is_null() && real_fn != (hook_accept_ex as *mut c_void) {
                    ORIG_ACCEPT_EX.store(real_fn, Ordering::Release);
                }
                *(out_buf as *mut usize) = hook_accept_ex as *const () as usize;
            } else if guid == WSAID_CONNECTEX_BYTES {
                let real_fn = *(out_buf as *const *mut c_void);
                if !real_fn.is_null() && real_fn != (hook_connect_ex as *mut c_void) {
                    ORIG_CONNECT_EX.store(real_fn, Ordering::Release);
                }
                *(out_buf as *mut usize) = hook_connect_ex as *const () as usize;
            }
        }
    }
    rc
}

pub fn snapshot_iocp_and_sockets(
    drain_packets: bool,
) -> (
    Vec<LedgerIocpPort>,
    Vec<LedgerIocpAssociation>,
    Vec<LedgerQueuedPacket>,
    Vec<LedgerWaitPacket>,
    Vec<LedgerWinsockSocket>,
    Vec<LedgerPendingAcceptEx>,
    Vec<LedgerPendingWsaRecv>,
    Vec<LedgerNamedPipe>,
    Vec<LedgerMappedSectionView>,
    Vec<(u64, i32)>,
    Vec<(u64, bool)>,
) {
    let _g = ReentrancyGuard::force_enter();
    let ports = IOCP_PORTS.lock().map(|g| g.clone()).unwrap_or_default();
    let mut assocs = IOCP_ASSOCS.lock().map(|g| g.clone()).unwrap_or_default();
    for a in &mut assocs {
        if a.file_or_socket_handle != 0 {
            let mut iosb = IoStatusBlock::default();
            let mut mode_u32 = 0u32;
            let st = unsafe {
                NtQueryInformationFile(
                    a.file_or_socket_handle as usize as *mut c_void,
                    &mut iosb,
                    &mut mode_u32 as *mut _ as *mut c_void,
                    4,
                    41,
                )
            };
            if nt_ok(st) {
                a.completion_notification_flags = mode_u32 & 0x03;
            }
        }
    }
    let waits = WAIT_PACKETS.lock().map(|g| g.clone()).unwrap_or_default();
    let mut socks = SOCKET_LEDGER.lock().map(|g| g.clone()).unwrap_or_default();
    let mut accepts = PENDING_ACCEPT_EX.lock().map(|g| g.clone()).unwrap_or_default();
    let mut recvs = PENDING_WSA_RECV.lock().map(|g| g.clone()).unwrap_or_default();
    let pipes = NAMED_PIPES.lock().map(|g| g.clone()).unwrap_or_default();
    let section_views = MAPPED_SECTION_VIEWS.lock().map(|g| g.clone()).unwrap_or_default();
    let timer_periods = TIMER_PERIODS
        .lock()
        .ok()
        .and_then(|g| g.as_ref().map(|m| m.iter().map(|(&k, &v)| (k, v)).collect()))
        .unwrap_or_default();
    let timer_manual_reset = TIMER_MANUAL_RESET
        .lock()
        .ok()
        .and_then(|g| g.as_ref().map(|m| m.iter().map(|(&k, &v)| (k, v)).collect()))
        .unwrap_or_default();

    let gsn_ptr = FN_GETSOCKNAME.load(Ordering::Acquire);
    let gpn_ptr = FN_GETPEERNAME.load(Ordering::Acquire);
    let ioctls_ptr = ORIG_WS_IOCTLSOCKET.load(Ordering::Acquire);
    let recv_ptr = ORIG_WS_RECV.load(Ordering::Acquire);
    let residual_prefetch = if HAS_PREFETCH_BYTES.load(Ordering::Acquire) {
        SOCKET_RECV_PREFETCH.lock().ok().and_then(|g| g.clone())
    } else {
        None
    };

    for sock in &mut socks {
        let mut unread = Vec::new();
        if let Some(ref map) = residual_prefetch {
            if let Some(q) = map.get(&sock.handle_value) {
                unread.extend(q.iter().copied());
            }
        }
        if sock.listening_backlog.is_none() && sock.handle_value != 0 {
            let s_raw = sock.handle_value as usize;
            if sock.bound_sockaddr.is_empty() && !gsn_ptr.is_null() {
                unsafe {
                    let gsn: WsGetsocknameFn = std::mem::transmute(gsn_ptr);
                    let mut storage = [0u8; 128];
                    let mut slen = 128i32;
                    if gsn(s_raw, storage.as_mut_ptr(), &mut slen) == 0 && slen > 0 && slen <= 128
                    {
                        sock.bound_sockaddr = storage[..slen as usize].to_vec();
                    }
                }
            }
            if sock.peer_sockaddr.is_empty() && !gpn_ptr.is_null() {
                unsafe {
                    let gpn: WsGetpeernameFn = std::mem::transmute(gpn_ptr);
                    let mut storage = [0u8; 128];
                    let mut slen = 128i32;
                    if gpn(s_raw, storage.as_mut_ptr(), &mut slen) == 0 && slen > 0 && slen <= 128
                    {
                        sock.peer_sockaddr = storage[..slen as usize].to_vec();
                    }
                }
            }
            if sock.sock_type == 1
                && !sock.peer_sockaddr.is_empty()
                && !ioctls_ptr.is_null()
                && !recv_ptr.is_null()
            {
                unsafe {
                    let orig_ioctls: WsIoctlsocketFn = std::mem::transmute(ioctls_ptr);
                    let orig_recv: WsRecvFn = std::mem::transmute(recv_ptr);
                    let mut avail = 0u32;
                    if orig_ioctls(s_raw, FIONREAD_CODE_I32, &mut avail) == 0 && avail > 0 {
                        let peek_len = (avail as usize).min(16 * 1024 * 1024);
                        let mut tmp = vec![0u8; peek_len];
                        let got = orig_recv(
                            s_raw,
                            tmp.as_mut_ptr(),
                            peek_len as i32,
                            MSG_PEEK_FLAG,
                        );
                        if got > 0 && (got as usize) <= peek_len {
                            unread.extend_from_slice(&tmp[..got as usize]);
                        }
                    }
                }
            }
        }
        sock.unread_recv_bytes = unread;
    }

    let mut queued = Vec::new();
    if drain_packets {
        let rem_ptr = ORIG_NT_REMOVE_IOCP_EX.load(Ordering::Acquire);
        if !rem_ptr.is_null() {
            let orig_rem: NtRemoveIoCompletionExFn = unsafe { std::mem::transmute(rem_ptr) };
            for port in &ports {
                let ph = port.handle_value as usize as *mut c_void;
                let mut basic = IoCompletionBasicInformation::default();
                let mut rlen = 0u32;
                let qst = unsafe {
                    NtQueryIoCompletion(
                        ph,
                        0,
                        &mut basic as *mut _ as *mut c_void,
                        std::mem::size_of::<IoCompletionBasicInformation>() as u32,
                        &mut rlen,
                    )
                };
                if nt_ok(qst) && basic.Depth > 0 {
                    let mut port_queued: Vec<LedgerQueuedPacket> =
                        Vec::with_capacity(basic.Depth as usize);
                    let mut batch = vec![FileIoCompletionInformation::default(); 256];
                    let mut remaining_budget =
                        (basic.Depth as usize).saturating_add(4096).min(1_048_576);
                    while remaining_budget > 0 {
                        let ask = remaining_budget.min(256) as u32;
                        let mut removed = 0u32;
                        let mut zero_to: i64 = 0;
                        let rst = unsafe {
                            orig_rem(
                                ph,
                                batch.as_mut_ptr(),
                                ask,
                                &mut removed,
                                &mut zero_to,
                                0,
                            )
                        };
                        if !nt_ok(rst) || removed == 0 {
                            break;
                        }
                        let got = (removed as usize).min(ask as usize);
                        for item in &batch[..got] {
                            port_queued.push(LedgerQueuedPacket {
                                iocp_handle: port.handle_value,
                                key_context: item.KeyContext as u64,
                                apc_context: item.ApcContext as u64,
                                status: item.IoStatusBlock.Status as i32,
                                information: item.IoStatusBlock.Information as u64,
                            });
                        }
                        remaining_budget = remaining_budget.saturating_sub(got);
                    }
                    for q in &port_queued {
                        unsafe {
                            let _ = NtSetIoCompletion(
                                ph,
                                q.key_context as usize,
                                q.apc_context as usize,
                                q.status,
                                q.information as usize,
                            );
                        }
                    }
                    queued.extend(port_queued);
                }
            }
        }
    }

    if !queued.is_empty() {
        accepts.retain(|pa| {
            !queued
                .iter()
                .any(|q| q.apc_context != 0 && q.apc_context == pa.overlapped_va)
        });
        recvs.retain(|pr| {
            !queued
                .iter()
                .any(|q| q.apc_context != 0 && q.apc_context == pr.overlapped_va)
        });
    }

    (
        ports,
        assocs,
        queued,
        waits,
        socks,
        accepts,
        recvs,
        pipes,
        section_views,
        timer_periods,
        timer_manual_reset,
    )
}

pub fn rehydrate_iocp_and_sockets(
    ports: Vec<LedgerIocpPort>,
    assocs: Vec<LedgerIocpAssociation>,
    waits: Vec<LedgerWaitPacket>,
    socks: Vec<LedgerWinsockSocket>,
    accepts: Vec<LedgerPendingAcceptEx>,
    pipes: Vec<LedgerNamedPipe>,
    section_views: Vec<LedgerMappedSectionView>,
    timer_periods: Vec<(u64, i32)>,
    timer_manual_reset: Vec<(u64, bool)>,
) {
    let _g = ReentrancyGuard::force_enter();
    if let Ok(mut g) = IOCP_PORTS.lock() {
        *g = ports;
    }
    if let Ok(mut g) = IOCP_ASSOCS.lock() {
        *g = assocs;
    }
    if let Ok(mut g) = WAIT_PACKETS.lock() {
        *g = waits;
    }
    if let Ok(mut g) = SOCKET_LEDGER.lock() {
        *g = socks;
    }
    if let Ok(mut g) = PENDING_ACCEPT_EX.lock() {
        *g = accepts;
    }
    if let Ok(mut g) = PENDING_WSA_RECV.lock() {
        g.clear();
    }
    if let Ok(mut g) = NAMED_PIPES.lock() {
        *g = pipes;
    }
    if let Ok(mut g) = MAPPED_SECTION_VIEWS.lock() {
        *g = section_views;
    }
    if let Ok(mut g) = TIMER_PERIODS.lock() {
        let mut map = HashMap::new();
        for (h, p) in timer_periods {
            if h != 0 {
                map.insert(h, p);
            }
        }
        *g = Some(map);
    }
    if let Ok(mut g) = TIMER_MANUAL_RESET.lock() {
        let mut map = HashMap::new();
        for (h, m) in timer_manual_reset {
            if h != 0 {
                map.insert(h, m);
            }
        }
        *g = Some(map);
    }
    let _ = copy_nonoverlapping::<u8>;
}

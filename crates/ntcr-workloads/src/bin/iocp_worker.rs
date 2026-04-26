use ntcr_sys::{nt_ok, NtAssociateWaitCompletionPacket, NtCreateWaitCompletionPacket};
use serde::{Deserialize, Serialize};
use std::env;
use std::ffi::c_void;
use std::fs;
use std::os::windows::ffi::OsStrExt;
use std::path::PathBuf;
use std::ptr::null_mut;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, WriteFile, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, FILE_FLAG_OVERLAPPED,
    FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_SHARE_READ, FILE_SHARE_WRITE,
};
use windows::Win32::System::Threading::{
    CreateEventW, CreateThread, SetEvent, WaitForSingleObject, WaitOnAddress, WakeByAddressAll,
    INFINITE, THREAD_CREATION_FLAGS,
};
use windows::Win32::System::IO::{
    CreateIoCompletionPort, GetQueuedCompletionStatus, PostQueuedCompletionStatus, OVERLAPPED,
};

static WORKER_IOCP_RAW: AtomicUsize = AtomicUsize::new(0);
static WORKER1_READY: AtomicU32 = AtomicU32::new(0);
static WORKER1_WAKE_PID: AtomicU32 = AtomicU32::new(0);
static WORKER1_GOT_BYTES: AtomicU32 = AtomicU32::new(0);

static FUTEX_WORD: AtomicU32 = AtomicU32::new(0);
static WORKER2_READY: AtomicU32 = AtomicU32::new(0);
static WORKER2_WAKE_PID: AtomicU32 = AtomicU32::new(0);

#[derive(Debug, Serialize, Deserialize)]
pub struct IocpWorkerReport {
    pub initial_pid: u32,
    pub completion_pid: u32,
    pub prequeued_packet_verified: bool,
    pub wait_packet_verified: bool,
    pub overlapped_file_verified: bool,
    pub worker1_wake_pid: u32,
    pub worker1_bytes: u32,
    pub worker2_wake_pid: u32,
    pub thread_handles_joined: bool,
    pub overlapped_file_text: String,
}

unsafe extern "system" fn iocp_blocking_worker(_param: *mut c_void) -> u32 {
    let port = HANDLE(WORKER_IOCP_RAW.load(Ordering::Acquire) as *mut c_void);
    WORKER1_READY.store(1, Ordering::Release);
    let mut bytes = 0u32;
    let mut key = 0usize;
    let mut ov: *mut OVERLAPPED = null_mut();
    if GetQueuedCompletionStatus(port, &mut bytes, &mut key, &mut ov, INFINITE).is_ok()
        && key == 0xABCD_4444
    {
        WORKER1_GOT_BYTES.store(bytes, Ordering::Release);
        WORKER1_WAKE_PID.store(std::process::id(), Ordering::Release);
    }
    0
}

unsafe extern "system" fn futex_blocking_worker(_param: *mut c_void) -> u32 {
    WORKER2_READY.store(1, Ordering::Release);
    while FUTEX_WORD.load(Ordering::Acquire) == 0 {
        let zero = 0u32;
        let _ = WaitOnAddress(
            &FUTEX_WORD as *const AtomicU32 as *const c_void,
            &zero as *const u32 as *const c_void,
            4,
            INFINITE,
        );
    }
    if FUTEX_WORD.load(Ordering::Acquire) == 0x55AA_7788 {
        WORKER2_WAKE_PID.store(std::process::id(), Ordering::Release);
    }
    0
}

fn main() -> anyhow::Result<()> {
    let dir = PathBuf::from(
        env::args()
            .nth(1)
            .ok_or_else(|| anyhow::anyhow!("missing work dir argument"))?,
    );
    fs::create_dir_all(&dir)?;

    let initial_pid = std::process::id();

    let main_iocp = unsafe { CreateIoCompletionPort(INVALID_HANDLE_VALUE, None, 0, 2)? };
    let worker_iocp = unsafe { CreateIoCompletionPort(INVALID_HANDLE_VALUE, None, 0, 1)? };
    WORKER_IOCP_RAW.store(worker_iocp.0 as usize, Ordering::Release);

    let h_event = unsafe { CreateEventW(None, false, false, PCWSTR::null())? };
    let mut wait_pkt: *mut c_void = null_mut();
    let st_create = unsafe { NtCreateWaitCompletionPacket(&mut wait_pkt, 0x001F_0001, null_mut()) };
    anyhow::ensure!(
        nt_ok(st_create) && !wait_pkt.is_null(),
        "NtCreateWaitCompletionPacket failed: 0x{st_create:08x}"
    );
    let mut already_sig = 0u8;
    let st_assoc = unsafe {
        NtAssociateWaitCompletionPacket(
            wait_pkt,
            main_iocp.0,
            h_event.0,
            0xABCD_1111usize as *mut c_void,
            0x1111_0001usize as *mut c_void,
            0,
            42,
            &mut already_sig,
        )
    };
    anyhow::ensure!(
        nt_ok(st_assoc) && already_sig == 0,
        "NtAssociateWaitCompletionPacket failed: 0x{st_assoc:08x}"
    );

    let ov_file_path = dir.join("overlapped_out.txt");
    let ov_file_w: Vec<u16> = ov_file_path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let h_file = unsafe {
        CreateFileW(
            PCWSTR(ov_file_w.as_ptr()),
            (FILE_GENERIC_READ | FILE_GENERIC_WRITE).0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            CREATE_ALWAYS,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OVERLAPPED,
            None,
        )?
    };
    let bound_port =
        unsafe { CreateIoCompletionPort(h_file, main_iocp, 0xABCD_2222, 0)? };
    anyhow::ensure!(bound_port == main_iocp);

    unsafe {
        PostQueuedCompletionStatus(main_iocp, 1234, 0xABCD_3333, None)?;
    }

    let mut tid1 = 0u32;
    let h_worker1 = unsafe {
        CreateThread(
            None,
            0,
            Some(iocp_blocking_worker),
            None,
            THREAD_CREATION_FLAGS(0),
            Some(&mut tid1),
        )?
    };
    let mut tid2 = 0u32;
    let h_worker2 = unsafe {
        CreateThread(
            None,
            0,
            Some(futex_blocking_worker),
            None,
            THREAD_CREATION_FLAGS(0),
            Some(&mut tid2),
        )?
    };

    while WORKER1_READY.load(Ordering::Acquire) == 0 || WORKER2_READY.load(Ordering::Acquire) == 0 {
        std::thread::sleep(Duration::from_millis(2));
    }
    std::thread::sleep(Duration::from_millis(25));

    fs::write(dir.join("iocp.ready"), format!("{initial_pid}\n"))?;

    let go_file = dir.join("iocp.go");
    let t0 = Instant::now();
    while !go_file.exists() {
        if t0.elapsed() > Duration::from_secs(30) {
            anyhow::bail!("timed out waiting for iocp.go");
        }
        std::thread::sleep(Duration::from_millis(10));
    }

    let completion_pid = std::process::id();

    let mut q_bytes = 0u32;
    let mut q_key = 0usize;
    let mut q_ov: *mut OVERLAPPED = null_mut();
    unsafe {
        GetQueuedCompletionStatus(main_iocp, &mut q_bytes, &mut q_key, &mut q_ov, 5_000)?;
    }
    let prequeued_ok = q_key == 0xABCD_3333 && q_bytes == 1234;

    unsafe {
        SetEvent(h_event)?;
    }
    let mut wp_bytes = 0u32;
    let mut wp_key = 0usize;
    let mut wp_ov: *mut OVERLAPPED = null_mut();
    unsafe {
        GetQueuedCompletionStatus(main_iocp, &mut wp_bytes, &mut wp_key, &mut wp_ov, 5_000)?;
    }
    let wait_packet_ok = wp_key == 0xABCD_1111 && wp_bytes == 42;

    let payload = format!("OVERLAPPED_FROM_PID={completion_pid}\n");
    let mut boxed_ov = Box::new(OVERLAPPED::default());
    let write_res = unsafe {
        WriteFile(
            h_file,
            Some(payload.as_bytes()),
            None,
            Some(&mut *boxed_ov as *mut OVERLAPPED),
        )
    };
    if let Err(ref err) = write_res {
        let win32_code = (err.code().0 as u32) & 0xFFFF;
        anyhow::ensure!(
            win32_code == 997,
            "overlapped WriteFile failed unexpectedly: {err:?}"
        );
    }

    let mut io_bytes = 0u32;
    let mut io_key = 0usize;
    let mut io_ov: *mut OVERLAPPED = null_mut();
    unsafe {
        GetQueuedCompletionStatus(main_iocp, &mut io_bytes, &mut io_key, &mut io_ov, 5_000)?;
    }
    let overlapped_file_ok = io_key == 0xABCD_2222 && io_bytes == payload.len() as u32;

    unsafe {
        PostQueuedCompletionStatus(worker_iocp, 777, 0xABCD_4444, None)?;
    }
    FUTEX_WORD.store(0x55AA_7788, Ordering::Release);
    unsafe {
        WakeByAddressAll(&FUTEX_WORD as *const AtomicU32 as *const c_void);
    }

    let w1 = unsafe { WaitForSingleObject(h_worker1, 10_000) };
    let w2 = unsafe { WaitForSingleObject(h_worker2, 10_000) };
    let joined_ok = w1 == WAIT_OBJECT_0 && w2 == WAIT_OBJECT_0;

    unsafe {
        let _ = CloseHandle(h_worker1);
        let _ = CloseHandle(h_worker2);
        let _ = CloseHandle(HANDLE(wait_pkt));
        let _ = CloseHandle(h_event);
        let _ = CloseHandle(h_file);
        let _ = CloseHandle(worker_iocp);
        let _ = CloseHandle(main_iocp);
    }

    let file_text = fs::read_to_string(&ov_file_path).unwrap_or_default();
    let report = IocpWorkerReport {
        initial_pid,
        completion_pid,
        prequeued_packet_verified: prequeued_ok,
        wait_packet_verified: wait_packet_ok,
        overlapped_file_verified: overlapped_file_ok,
        worker1_wake_pid: WORKER1_WAKE_PID.load(Ordering::Acquire),
        worker1_bytes: WORKER1_GOT_BYTES.load(Ordering::Acquire),
        worker2_wake_pid: WORKER2_WAKE_PID.load(Ordering::Acquire),
        thread_handles_joined: joined_ok,
        overlapped_file_text: file_text,
    };
    fs::write(
        dir.join("iocp_report.json"),
        serde_json::to_vec_pretty(&report)?,
    )?;

    Ok(())
}

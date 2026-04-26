use anyhow::Context;
use serde::{Deserialize, Serialize};
use std::alloc::{alloc, dealloc, realloc, Layout};
use std::cell::RefCell;
use std::env;
use std::ffi::c_void;
use std::fs;
use std::os::windows::ffi::OsStrExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, WriteFile, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_READ,
    FILE_GENERIC_WRITE, FILE_SHARE_READ, FILE_SHARE_WRITE,
};
use windows::Win32::System::Threading::{
    CreateEventW, CreateMutexW, ReleaseMutex, SetEvent, WaitForSingleObject,
};

const TENSOR_QWORDS: usize = 512 * 1024;
const WORKER_TLS_QWORDS: usize = 64 * 1024;

static WORKERS_READY: AtomicU32 = AtomicU32::new(0);
static WORKERS_PASSED: AtomicU32 = AtomicU32::new(0);
static WORKERS_SUM: AtomicU64 = AtomicU64::new(0);
static UNNAMED_EVENT_RAW: AtomicU64 = AtomicU64::new(0);
static UNNAMED_MUTEX_RAW: AtomicU64 = AtomicU64::new(0);

struct WorkerTlsBlock {
    worker_id: usize,
    expected_digest: [u8; 32],
    payload: Vec<u64>,
}

thread_local! {
    static TLS_STATE: RefCell<Option<WorkerTlsBlock>> = const { RefCell::new(None) };
}

#[derive(Debug, Serialize, Deserialize)]
pub struct TensorWorkerReport {
    pub initial_pid: u32,
    pub completion_pid: u32,
    pub branch_id: String,
    pub tensor_addr: u64,
    pub tensor_aligned_64: bool,
    pub tensor_digest_intact: bool,
    pub heap_churn_intact: bool,
    pub workers_verified: u32,
    pub workers_accumulator: u64,
    pub seeked_file_content: String,
    pub post_restore_ticks: u32,
}

fn hash_u64_slice(slice: &[u64]) -> [u8; 32] {
    let bytes = unsafe {
        std::slice::from_raw_parts(slice.as_ptr() as *const u8, slice.len() * 8)
    };
    *blake3::hash(bytes).as_bytes()
}

fn worker_entry(worker_id: usize) {
    let seed = 0x9E37_79B9_7F4A_7C15u64 ^ ((worker_id as u64 + 1) * 0x0101_0101_0101_0101);
    let mut vec_data = Vec::with_capacity(WORKER_TLS_QWORDS);
    for i in 0..WORKER_TLS_QWORDS {
        vec_data.push(seed.wrapping_add((i as u64).wrapping_mul(0x517C_C1B7_2722_0A95)));
    }
    let digest = hash_u64_slice(&vec_data);
    TLS_STATE.with(|cell| {
        *cell.borrow_mut() = Some(WorkerTlsBlock {
            worker_id,
            expected_digest: digest,
            payload: vec_data,
        });
    });

    let stack_local_vec: Vec<u64> = (0..4096)
        .map(|i| seed.rotate_left((i % 63) as u32) ^ (i as u64))
        .collect();
    let stack_digest = hash_u64_slice(&stack_local_vec);

    WORKERS_READY.fetch_add(1, Ordering::AcqRel);

    let ev = HANDLE(UNNAMED_EVENT_RAW.load(Ordering::Acquire) as usize as *mut c_void);
    let mtx = HANDLE(UNNAMED_MUTEX_RAW.load(Ordering::Acquire) as usize as *mut c_void);

    let wait_ev = unsafe { WaitForSingleObject(ev, 30_000) };
    if wait_ev != WAIT_OBJECT_0 {
        return;
    }

    let tls_ok = TLS_STATE.with(|cell| {
        let b = cell.borrow();
        let Some(state) = b.as_ref() else {
            return false;
        };
        state.worker_id == worker_id && hash_u64_slice(&state.payload) == state.expected_digest
    });
    let stack_ok = hash_u64_slice(&stack_local_vec) == stack_digest;

    if tls_ok && stack_ok {
        let wait_mtx = unsafe { WaitForSingleObject(mtx, 10_000) };
        if wait_mtx == WAIT_OBJECT_0 {
            WORKERS_SUM.fetch_add((worker_id as u64 + 1) * 1000, Ordering::AcqRel);
            WORKERS_PASSED.fetch_add(1, Ordering::AcqRel);
            unsafe {
                let _ = ReleaseMutex(mtx);
            }
        }
    }
}

fn main() -> anyhow::Result<()> {
    let dir = PathBuf::from(
        env::args()
            .nth(1)
            .unwrap_or_else(|| env::temp_dir().join("ntcr-tensor").display().to_string()),
    );
    fs::create_dir_all(&dir)?;

    let ready_flag = dir.join("worker.ready");
    let go_flag = dir.join("worker.go");
    let stream_file = dir.join("seeked_stream.txt");

    let initial_pid = std::process::id();

    let unnamed_event = unsafe { CreateEventW(None, true, false, PCWSTR::null()) }?;
    let unnamed_mutex = unsafe { CreateMutexW(None, false, PCWSTR::null()) }?;
    UNNAMED_EVENT_RAW.store(unnamed_event.0 as u64, Ordering::Release);
    UNNAMED_MUTEX_RAW.store(unnamed_mutex.0 as u64, Ordering::Release);

    let tensor_layout = Layout::from_size_align(TENSOR_QWORDS * 8, 64).unwrap();
    let tensor_ptr = unsafe { alloc(tensor_layout) as *mut u64 };
    assert!(!tensor_ptr.is_null());
    let tensor_addr = tensor_ptr as u64;
    let tensor_aligned_64 = (tensor_addr % 64) == 0;

    let tensor_slice = unsafe { std::slice::from_raw_parts_mut(tensor_ptr, TENSOR_QWORDS) };
    for (i, slot) in tensor_slice.iter_mut().enumerate() {
        *slot = match i % 4 {
            0 => 0x0000_0180_0000_0000u64.wrapping_add((i as u64) * 64),
            1 => 0x0000_0190_0000_0000u64.wrapping_add((i as u64) * 4096),
            2 => (unnamed_event.0 as u64).wrapping_add((i as u64) % 8),
            _ => 0x3FF0_0000_0000_0000u64 ^ ((i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)),
        };
    }
    let expected_tensor_digest = hash_u64_slice(tensor_slice);

    let mut churn_blocks: Vec<(*mut u8, Layout, u8)> = Vec::with_capacity(512);
    for i in 0..512usize {
        let sz = 96 + (i % 17) * 64;
        let lay = Layout::from_size_align(sz, 16).unwrap();
        let p = unsafe { alloc(lay) };
        assert!(!p.is_null());
        let tag = (i & 0xFF) as u8 ^ 0x5A;
        unsafe {
            std::ptr::write_bytes(p, tag, sz);
        }
        churn_blocks.push((p, lay, tag));
    }

    let mut worker_handles = Vec::new();
    for wid in 0..2usize {
        worker_handles.push(std::thread::spawn(move || worker_entry(wid)));
    }
    std::mem::forget(worker_handles);

    let t_wait = Instant::now();
    while WORKERS_READY.load(Ordering::Acquire) < 2 {
        if t_wait.elapsed() > Duration::from_secs(10) {
            anyhow::bail!("workers did not reach ready state");
        }
        std::thread::sleep(Duration::from_millis(5));
    }

    let stream_w: Vec<u16> = stream_file
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let h_stream = unsafe {
        CreateFileW(
            PCWSTR(stream_w.as_ptr()),
            (FILE_GENERIC_READ | FILE_GENERIC_WRITE).0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            CREATE_ALWAYS,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )
    }?;
    let pre_bytes = b"PRE_CKPT_LINE\n";
    let mut written = 0u32;
    unsafe {
        WriteFile(h_stream, Some(pre_bytes), Some(&mut written), None)?;
    }

    fs::write(&ready_flag, format!("{initial_pid}\n"))?;

    let mut ticks = 0u32;
    let wait_go = Instant::now();
    while !go_flag.exists() {
        if wait_go.elapsed() > Duration::from_secs(30) {
            anyhow::bail!("timed out waiting for worker.go");
        }
        ticks += 1;
        std::thread::sleep(Duration::from_millis(15));
    }

    let completion_pid = std::process::id();
    let branch_id = env::var("NTCR_BRANCH_ID").unwrap_or_else(|_| "main".into());

    let mut heap_churn_intact = true;
    for (idx, (ptr, lay, tag)) in churn_blocks.into_iter().enumerate() {
        let slice = unsafe { std::slice::from_raw_parts(ptr, lay.size()) };
        if !slice.iter().all(|&b| b == tag) {
            heap_churn_intact = false;
        }
        if idx % 2 == 0 {
            unsafe {
                dealloc(ptr, lay);
            }
        } else {
            let new_sz = lay.size() * 2 + 128;
            let grown = unsafe { realloc(ptr, lay, new_sz) };
            if grown.is_null() {
                heap_churn_intact = false;
            } else {
                let grown_slice = unsafe { std::slice::from_raw_parts(grown, lay.size()) };
                if !grown_slice.iter().all(|&b| b == tag) {
                    heap_churn_intact = false;
                }
                let new_lay = Layout::from_size_align(new_sz, lay.align()).unwrap();
                unsafe {
                    dealloc(grown, new_lay);
                }
            }
        }
    }

    unsafe {
        SetEvent(unnamed_event)
            .with_context(|| format!("SetEvent(unnamed_event=0x{:x})", unnamed_event.0 as usize))?;
    }

    let w_done = Instant::now();
    while WORKERS_PASSED.load(Ordering::Acquire) < 2 {
        if w_done.elapsed() > Duration::from_secs(10) {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }

    let post_line = format!("POST_THAW_PID={completion_pid}_BRANCH={branch_id}\n");
    let mut post_written = 0u32;
    unsafe {
        WriteFile(h_stream, Some(post_line.as_bytes()), Some(&mut post_written), None)
            .with_context(|| format!("WriteFile(h_stream=0x{:x})", h_stream.0 as usize))?;
        let _ = CloseHandle(h_stream);
        let _ = CloseHandle(unnamed_event);
        let _ = CloseHandle(unnamed_mutex);
    }

    let tensor_digest_intact = hash_u64_slice(tensor_slice) == expected_tensor_digest;
    unsafe {
        dealloc(tensor_ptr as *mut u8, tensor_layout);
    }

    let seeked_file_content = fs::read_to_string(&stream_file).unwrap_or_default();
    let report = TensorWorkerReport {
        initial_pid,
        completion_pid,
        branch_id: branch_id.clone(),
        tensor_addr,
        tensor_aligned_64,
        tensor_digest_intact,
        heap_churn_intact,
        workers_verified: WORKERS_PASSED.load(Ordering::Acquire),
        workers_accumulator: WORKERS_SUM.load(Ordering::Acquire),
        seeked_file_content,
        post_restore_ticks: ticks,
    };

    let report_path = dir.join(format!("report_{branch_id}.json"));
    fs::write(&report_path, serde_json::to_vec_pretty(&report)?)?;
    Ok(())
}

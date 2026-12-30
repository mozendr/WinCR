use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::env;
use std::ffi::{c_char, c_int, c_uint, c_void, CString};
use std::fs;
use std::path::PathBuf;
use std::ptr::null_mut;
use std::time::{Duration, Instant};
use windows::core::{s, w, PCSTR};
use windows::Win32::Foundation::{CloseHandle, HANDLE, HMODULE, INVALID_HANDLE_VALUE};
use windows::Win32::Networking::WinSock::{
    accept, bind, closesocket, getsockname, listen, setsockopt, WSAGetLastError, WSARecv, WSASend,
    WSASocketW, WSAStartup, AF_INET, IPPROTO_TCP, SOCKADDR, SOCKADDR_IN, SOCK_STREAM, SOL_SOCKET,
    SO_REUSEADDR, TCP_NODELAY, WSABUF, WSADATA, WSA_FLAG_OVERLAPPED,
};
use windows::Win32::System::IO::{
    CancelIoEx, CreateIoCompletionPort, GetQueuedCompletionStatus, OVERLAPPED,
};
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress, LoadLibraryW};

const COMPLETION_KEY: usize = 0xC0DA_7711;
const GEMV_COLS: usize = 16384;
const STATE_MIB: usize = 16;
const STATE_FLOATS: usize = (STATE_MIB * 1024 * 1024) / 4;

const PTX_FP32_ROLLOUT: &[u8] = b"\
.version 7.0
.target sm_75
.address_size 64

.visible .global .align 8 .u64 g_gemv_steps = 0;

.visible .entry fp32_gemv_kernel(
    .param .u64 desc_table_dptr
)
{
    .reg .pred %p<3>;
    .reg .u32 %r<10>;
    .reg .u64 %rd<12>;
    .reg .f32 %f<5>;

    ld.param.u64 %rd1, [desc_table_dptr];
    ld.global.u64 %rd2, [%rd1];
    ld.global.u64 %rd3, [%rd1+8];
    ld.global.u32 %r1, [%rd1+16];
    ld.global.u32 %r2, [%rd1+20];

    mov.u32 %r3, %ctaid.x;
    mov.u32 %r4, %ntid.x;
    mov.u32 %r5, %tid.x;
    mad.lo.u32 %r6, %r3, %r4, %r5;

    setp.ge.u32 %p1, %r6, %r1;
    @%p1 bra DONE_GEMV;

    mul.wide.u32 %rd4, %r6, %r2;
    shl.b64 %rd4, %rd4, 2;
    add.u64 %rd5, %rd2, %rd4;
    mov.u64 %rd6, %rd3;

    mov.f32 %f1, 0f00000000;
    mov.u32 %r7, 0;

LOOP_COL:
    setp.ge.u32 %p2, %r7, %r2;
    @%p2 bra WRITE_Y;

    ld.global.f32 %f2, [%rd5];
    ld.global.f32 %f3, [%rd6];
    mul.rn.f32 %f4, %f2, %f3;
    add.rn.f32 %f1, %f1, %f4;

    add.u64 %rd5, %rd5, 4;
    add.u64 %rd6, %rd6, 4;
    add.u32 %r7, %r7, 1;
    bra LOOP_COL;

WRITE_Y:
    add.u32 %r8, %r2, %r6;
    mul.wide.u32 %rd7, %r8, 4;
    add.u64 %rd8, %rd3, %rd7;
    st.global.f32 [%rd8], %f1;

DONE_GEMV:
    ret;
}

.visible .entry fp32_state_advance(
    .param .u64 desc_table_dptr,
    .param .f32 alpha_val,
    .param .u32 step_slot
)
{
    .reg .pred %p<3>;
    .reg .u32 %r<13>;
    .reg .u64 %rd<12>;
    .reg .f32 %f<7>;

    ld.param.u64 %rd1, [desc_table_dptr];
    ld.param.f32 %f1, [alpha_val];
    ld.param.u32 %r1, [step_slot];

    ld.global.u64 %rd2, [%rd1+8];
    ld.global.u32 %r2, [%rd1+16];
    ld.global.u32 %r3, [%rd1+20];

    mov.u32 %r4, %ctaid.x;
    mov.u32 %r5, %ntid.x;
    mov.u32 %r6, %tid.x;
    mad.lo.u32 %r7, %r4, %r5, %r6;

    setp.ge.u32 %p1, %r7, %r3;
    @%p1 bra DONE_ADV;

    mul.wide.u32 %rd3, %r7, 4;
    add.u64 %rd4, %rd2, %rd3;
    ld.global.f32 %f2, [%rd4];

    rem.u32 %r8, %r7, %r2;
    add.u32 %r9, %r3, %r8;
    mul.wide.u32 %rd5, %r9, 4;
    add.u64 %rd6, %rd2, %rd5;
    ld.global.f32 %f3, [%rd6];

    mul.rn.f32 %f4, %f2, 0f3F700000;
    mul.rn.f32 %f5, %f3, %f1;
    add.rn.f32 %f6, %f4, %f5;
    st.global.f32 [%rd4], %f6;

    rem.u32 %r10, %r1, 240;
    mad.lo.u32 %r11, %r10, %r3, %r7;
    add.u32 %r12, %r3, %r2;
    add.u32 %r11, %r11, %r12;
    mul.wide.u32 %rd7, %r11, 4;
    add.u64 %rd8, %rd2, %rd7;
    st.global.f32 [%rd8], %f6;

    setp.ne.u32 %p2, %r7, 0;
    @%p2 bra DONE_ADV;

    mov.u64 %rd9, g_gemv_steps;
    ld.global.u64 %rd10, [%rd9];
    add.u64 %rd10, %rd10, 1;
    st.global.u64 [%rd9], %rd10;

DONE_ADV:
    ret;
}
\0";

#[repr(C)]
#[derive(Clone, Copy)]
struct GemvDescTable {
    weights_dptr: u64,
    state_dptr: u64,
    rows: u32,
    cols: u32,
}

struct HeapOverlappedIo {
    ov: OVERLAPPED,
    buf: Vec<u8>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RolloutWarmReady {
    pub pid: u32,
    pub weights_dptr: u64,
    pub state_dptr: u64,
    pub desc_dptr: u64,
    pub weight_mib: usize,
    pub state_mib: usize,
    pub rows: usize,
    pub cols: usize,
    pub step_count: u64,
    pub warm_l2_norm: f64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RolloutBranchDone {
    pub initial_pid: u32,
    pub final_pid: u32,
    pub branch_index: usize,
    pub alpha: f32,
    pub weights_dptr: u64,
    pub state_dptr: u64,
    pub desc_dptr: u64,
    pub step_count: u64,
    pub l2_norm: f64,
    pub top_logit: f32,
    pub post_seal_write_rejected: bool,
    pub max_ulp: u32,
    pub cpu_ref_match: bool,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct CudaTcpServerListen {
    pub pid: u32,
    pub port: u16,
    pub weights_dptr: u64,
    pub state_dptr: u64,
    pub weight_mib: usize,
    pub state_mib: usize,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct CudaTcpServerAccepted {
    pub pid: u32,
    pub port: u16,
    pub server_socket_slot: u64,
    pub weights_dptr: u64,
    pub state_dptr: u64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct CudaTcpReq {
    pub seq: u32,
    pub alpha: f32,
    pub op: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct CudaTcpResp {
    pub seq: u32,
    pub step: u64,
    pub pid: u32,
    pub socket_slot: u64,
    pub weights_dptr: u64,
    pub state_dptr: u64,
    pub alpha: f32,
    pub l2_norm: f64,
    pub top_logit: f32,
    pub max_ulp: u32,
}

type CuGetProcAddressV2Fn =
    unsafe extern "system" fn(*const c_char, *mut *mut c_void, c_int, u64, *mut c_int) -> i32;
type CuInitFn = unsafe extern "system" fn(c_uint) -> i32;
type CuDeviceGetFn = unsafe extern "system" fn(*mut c_int, c_int) -> i32;
type CuCtxCreateV2Fn = unsafe extern "system" fn(*mut *mut c_void, c_uint, c_int) -> i32;
type CuCtxSynchronizeFn = unsafe extern "system" fn() -> i32;
type CuMemAllocV2Fn = unsafe extern "system" fn(*mut u64, usize) -> i32;
type CuMemFreeV2Fn = unsafe extern "system" fn(u64) -> i32;
type CuMemcpyHtoDV2Fn = unsafe extern "system" fn(u64, *const c_void, usize) -> i32;
type CuMemcpyDtoHV2Fn = unsafe extern "system" fn(*mut c_void, u64, usize) -> i32;
type CuModuleLoadDataFn = unsafe extern "system" fn(*mut *mut c_void, *const c_void) -> i32;
type CuModuleGetFunctionFn =
    unsafe extern "system" fn(*mut *mut c_void, *mut c_void, *const c_char) -> i32;
type CuModuleGetGlobalV2Fn =
    unsafe extern "system" fn(*mut u64, *mut usize, *mut c_void, *const c_char) -> i32;
type CuStreamCreateWithPriorityFn =
    unsafe extern "system" fn(*mut *mut c_void, c_uint, c_int) -> i32;
type CuStreamSynchronizeFn = unsafe extern "system" fn(*mut c_void) -> i32;
type CuLaunchKernelFn = unsafe extern "system" fn(
    *mut c_void,
    c_uint,
    c_uint,
    c_uint,
    c_uint,
    c_uint,
    c_uint,
    c_uint,
    *mut c_void,
    *mut *mut c_void,
    *mut *mut c_void,
) -> i32;
type NtcrSealImmutableFn = unsafe extern "C" fn(u64) -> i32;

unsafe fn resolve_cu<T>(hmod: HMODULE, gpa: Option<CuGetProcAddressV2Fn>, name: &str) -> Result<T> {
    let cs = CString::new(name)?;
    if let Some(gpa_fn) = gpa {
        let mut out: *mut c_void = null_mut();
        let mut st: c_int = 0;
        if gpa_fn(cs.as_ptr(), &mut out, 12000, 0, &mut st) == 0 && !out.is_null() {
            return Ok(std::mem::transmute_copy(&out));
        }
    }
    let proc = GetProcAddress(hmod, PCSTR(cs.as_ptr() as *const u8))
        .ok_or_else(|| anyhow::anyhow!("missing CUDA symbol {name}"))?;
    Ok(std::mem::transmute_copy(&proc))
}

fn check_cu(rc: i32, what: &str) -> Result<()> {
    if rc != 0 {
        bail!("{what} failed with CUDA error {rc}");
    }
    Ok(())
}

fn parse_weight_mib() -> usize {
    env::var("NTCR_CUDA_WEIGHT_MIB")
        .ok()
        .and_then(|s| s.trim().parse::<usize>().ok())
        .filter(|&m| m >= 8 && m <= 1024 && (m * 1024 * 1024) % (GEMV_COLS * 4) == 0)
        .unwrap_or(256)
}

fn build_fp32_weights(rows: usize, cols: usize) -> Vec<f32> {
    let total = rows * cols;
    let mut out = Vec::with_capacity(total);
    let mut s = 0x6A09_E667_u32;
    for i in 0..total {
        s = s.wrapping_mul(1664525).wrapping_add(1013904223) ^ (i as u32);
        let centered = ((s >> 9) as i32) - (1 << 22);
        let val = (centered as f32) * (1.0_f32 / ((1 << 22) as f32 * 128.0_f32));
        out.push(val);
    }
    out
}

fn build_initial_state(cols: usize) -> Vec<f32> {
    let mut state = vec![0.0_f32; STATE_FLOATS];
    for c in 0..cols {
        let h = (c as u32).wrapping_mul(2654435761) & 0xFFFF;
        state[c] = 0.5_f32 + (h as f32) * (1.0_f32 / 65536.0_f32);
    }
    state
}

fn cpu_gemv_and_advance(weights: &[f32], rows: usize, cols: usize, x: &mut [f32], y: &mut [f32], alpha: f32) {
    for r in 0..rows {
        let row = &weights[r * cols..(r + 1) * cols];
        let mut acc = 0.0_f32;
        for c in 0..cols {
            acc += row[c] * x[c];
        }
        y[r] = acc;
    }
    for c in 0..cols {
        x[c] = x[c] * 0.9375_f32 + y[c % rows] * alpha;
    }
}

fn ulp_distance(a: f32, b: f32) -> u32 {
    if a.is_nan() || b.is_nan() {
        return u32::MAX;
    }
    if a == b {
        return 0;
    }
    let ia = a.to_bits() as i32;
    let ib = b.to_bits() as i32;
    let oa = if ia < 0 { i32::MIN.wrapping_sub(ia) } else { ia };
    let ob = if ib < 0 { i32::MIN.wrapping_sub(ib) } else { ib };
    oa.abs_diff(ob)
}

fn compute_l2_norm(x: &[f32]) -> f64 {
    let mut sum = 0.0_f64;
    for &v in x {
        let d = v as f64;
        sum += d * d;
    }
    sum.sqrt()
}

fn wait_for_file(path: &PathBuf, timeout_secs: u64) -> Result<()> {
    let t0 = Instant::now();
    while !path.exists() {
        if t0.elapsed() > Duration::from_secs(timeout_secs) {
            bail!("timed out waiting for {}", path.display());
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    Ok(())
}

unsafe fn drain_cancelled_iocp_io(iocp: HANDLE, sock: usize, io_ptr: *mut HeapOverlappedIo) {
    let _ = CancelIoEx(
        HANDLE(sock as *mut c_void),
        Some(&(*io_ptr).ov as *const OVERLAPPED),
    );
    let mut transferred = 0u32;
    let mut key = 0usize;
    let mut out_ov: *mut OVERLAPPED = null_mut();
    let _ = GetQueuedCompletionStatus(iocp, &mut transferred, &mut key, &mut out_ov, 1_000);
    if out_ov == (&mut (*io_ptr).ov as *mut OVERLAPPED) {
        let _ = Box::from_raw(io_ptr);
    }
}

unsafe fn iocp_recv_exact(iocp: HANDLE, sock: usize, dst: &mut [u8]) -> Result<bool> {
    let mut off = 0usize;
    while off < dst.len() {
        let chunk_len = dst.len() - off;
        let io_ptr = Box::into_raw(Box::new(HeapOverlappedIo {
            ov: OVERLAPPED::default(),
            buf: vec![0u8; chunk_len],
        }));
        let mut wbuf = WSABUF {
            len: chunk_len as u32,
            buf: windows::core::PSTR((*io_ptr).buf.as_mut_ptr()),
        };
        let mut got_now = 0u32;
        let mut flags = 0u32;
        let rc = WSARecv(
            windows::Win32::Networking::WinSock::SOCKET(sock),
            std::slice::from_mut(&mut wbuf),
            Some(&mut got_now),
            &mut flags,
            Some(&mut (*io_ptr).ov as *mut OVERLAPPED),
            None,
        );
        if rc != 0 && WSAGetLastError().0 != 997 {
            let err = WSAGetLastError().0;
            let _ = Box::from_raw(io_ptr);
            bail!("WSARecv failed with WSA error {err}");
        }
        let mut transferred = 0u32;
        let mut key = 0usize;
        let mut out_ov: *mut OVERLAPPED = null_mut();
        let gq = GetQueuedCompletionStatus(iocp, &mut transferred, &mut key, &mut out_ov, 45_000);
        if out_ov != (&mut (*io_ptr).ov as *mut OVERLAPPED) {
            drain_cancelled_iocp_io(iocp, sock, io_ptr);
            gq.context("GetQueuedCompletionStatus(WSARecv) failed")?;
            bail!("unexpected OVERLAPPED pointer on WSARecv");
        }
        let io_box = Box::from_raw(io_ptr);
        gq.context("GetQueuedCompletionStatus(WSARecv) failed")?;
        ensure!(key == COMPLETION_KEY, "IOCP key mismatch on WSARecv");
        if transferred == 0 {
            if off == 0 {
                return Ok(false);
            }
            bail!("truncated EOF on WSARecv");
        }
        dst[off..off + transferred as usize]
            .copy_from_slice(&io_box.buf[..transferred as usize]);
        off += transferred as usize;
    }
    Ok(true)
}

unsafe fn iocp_send_all(iocp: HANDLE, sock: usize, src: &[u8]) -> Result<()> {
    let mut off = 0usize;
    while off < src.len() {
        let io_ptr = Box::into_raw(Box::new(HeapOverlappedIo {
            ov: OVERLAPPED::default(),
            buf: src[off..].to_vec(),
        }));
        let wbuf = WSABUF {
            len: (*io_ptr).buf.len() as u32,
            buf: windows::core::PSTR((*io_ptr).buf.as_mut_ptr()),
        };
        let mut sent_now = 0u32;
        let rc = WSASend(
            windows::Win32::Networking::WinSock::SOCKET(sock),
            std::slice::from_ref(&wbuf),
            Some(&mut sent_now),
            0,
            Some(&mut (*io_ptr).ov as *mut OVERLAPPED),
            None,
        );
        if rc != 0 && WSAGetLastError().0 != 997 {
            let err = WSAGetLastError().0;
            let _ = Box::from_raw(io_ptr);
            bail!("WSASend failed with WSA error {err}");
        }
        let mut transferred = 0u32;
        let mut key = 0usize;
        let mut out_ov: *mut OVERLAPPED = null_mut();
        let gq = GetQueuedCompletionStatus(iocp, &mut transferred, &mut key, &mut out_ov, 30_000);
        if out_ov != (&mut (*io_ptr).ov as *mut OVERLAPPED) {
            drain_cancelled_iocp_io(iocp, sock, io_ptr);
            gq.context("GetQueuedCompletionStatus(WSASend) failed")?;
            bail!("unexpected OVERLAPPED pointer on WSASend");
        }
        let _ = Box::from_raw(io_ptr);
        gq.context("GetQueuedCompletionStatus(WSASend) failed")?;
        ensure!(key == COMPLETION_KEY && transferred > 0, "invalid WSASend IOCP completion");
        off += transferred as usize;
    }
    Ok(())
}

fn resolve_branch_alpha() -> (usize, f32) {
    let presets: [f32; 4] = [0.15, 0.35, 0.60, 0.85];
    if let Ok(a_str) = env::var("NTCR_ROLLOUT_ALPHA") {
        if let Ok(a) = a_str.trim().parse::<f32>() {
            let idx = env::var("NTCR_ROLLOUT_INDEX")
                .ok()
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(0);
            return (idx, a);
        }
    }
    if let Ok(idx_s) = env::var("NTCR_FORK_INDEX") {
        if let Ok(idx) = idx_s.trim().parse::<usize>() {
            return (idx, presets[idx % presets.len()]);
        }
    }
    (0, presets[0])
}

fn main() -> Result<()> {
    let args: Vec<String> = env::args().collect();
    let work_dir = PathBuf::from(
        args.get(1)
            .ok_or_else(|| anyhow::anyhow!("missing work_dir argument"))?,
    );
    fs::create_dir_all(&work_dir)?;
    let server_mode = args.windows(2).any(|w| w[0] == "--mode" && w[1] == "server");
    let hold_vram = args.iter().any(|a| a == "--hold-vram");

    let initial_pid = std::process::id();
    let weight_mib = parse_weight_mib();
    let weights_bytes = weight_mib * 1024 * 1024;
    let rows = weights_bytes / (GEMV_COLS * 4);
    let state_bytes = STATE_FLOATS * 4;

    unsafe {
        let nvcuda = LoadLibraryW(w!(r"C:\Windows\System32\nvcuda.dll"))
            .or_else(|_| LoadLibraryW(w!("nvcuda.dll")))
            .context("loading nvcuda.dll")?;
        let gpa_v2: Option<CuGetProcAddressV2Fn> =
            GetProcAddress(nvcuda, s!("cuGetProcAddress_v2"))
                .map(|p| std::mem::transmute_copy(&p));

        let cu_init: CuInitFn = resolve_cu(nvcuda, gpa_v2, "cuInit")?;
        let cu_device_get: CuDeviceGetFn = resolve_cu(nvcuda, gpa_v2, "cuDeviceGet")?;
        let cu_ctx_create: CuCtxCreateV2Fn = resolve_cu(nvcuda, gpa_v2, "cuCtxCreate")?;
        let cu_ctx_sync: CuCtxSynchronizeFn = resolve_cu(nvcuda, gpa_v2, "cuCtxSynchronize")?;
        let cu_mem_alloc: CuMemAllocV2Fn = resolve_cu(nvcuda, gpa_v2, "cuMemAlloc")?;
        let cu_mem_free: CuMemFreeV2Fn = resolve_cu(nvcuda, gpa_v2, "cuMemFree")?;
        let cu_htod: CuMemcpyHtoDV2Fn = resolve_cu(nvcuda, gpa_v2, "cuMemcpyHtoD")?;
        let cu_dtoh: CuMemcpyDtoHV2Fn = resolve_cu(nvcuda, gpa_v2, "cuMemcpyDtoH")?;
        let cu_mod_load: CuModuleLoadDataFn = resolve_cu(nvcuda, gpa_v2, "cuModuleLoadData")?;
        let cu_mod_fn: CuModuleGetFunctionFn = resolve_cu(nvcuda, gpa_v2, "cuModuleGetFunction")?;
        let cu_mod_global: CuModuleGetGlobalV2Fn =
            resolve_cu(nvcuda, gpa_v2, "cuModuleGetGlobal")?;
        let cu_stream_prio: CuStreamCreateWithPriorityFn =
            resolve_cu(nvcuda, gpa_v2, "cuStreamCreateWithPriority")?;
        let cu_stream_sync: CuStreamSynchronizeFn =
            resolve_cu(nvcuda, gpa_v2, "cuStreamSynchronize")?;
        let cu_launch: CuLaunchKernelFn = resolve_cu(nvcuda, gpa_v2, "cuLaunchKernel")?;

        check_cu(cu_init(0), "cuInit")?;
        let mut dev: c_int = 0;
        check_cu(cu_device_get(&mut dev, 0), "cuDeviceGet")?;
        let mut ctx: *mut c_void = null_mut();
        check_cu(cu_ctx_create(&mut ctx, 0, dev), "cuCtxCreate")?;

        let mut weights_dptr = 0u64;
        let mut state_dptr = 0u64;
        let mut desc_dptr = 0u64;
        check_cu(cu_mem_alloc(&mut weights_dptr, weights_bytes), "cuMemAlloc(weights)")?;
        check_cu(cu_mem_alloc(&mut state_dptr, state_bytes), "cuMemAlloc(state)")?;
        check_cu(
            cu_mem_alloc(&mut desc_dptr, std::mem::size_of::<GemvDescTable>()),
            "cuMemAlloc(desc)",
        )?;

        let host_weights_init = build_fp32_weights(rows, GEMV_COLS);
        let init_state = build_initial_state(GEMV_COLS);
        check_cu(
            cu_htod(
                weights_dptr,
                host_weights_init.as_ptr() as *const c_void,
                weights_bytes,
            ),
            "cuMemcpyHtoD(weights)",
        )?;
        check_cu(
            cu_htod(
                state_dptr,
                init_state.as_ptr() as *const c_void,
                state_bytes,
            ),
            "cuMemcpyHtoD(state)",
        )?;
        let desc = GemvDescTable {
            weights_dptr,
            state_dptr,
            rows: rows as u32,
            cols: GEMV_COLS as u32,
        };
        check_cu(
            cu_htod(
                desc_dptr,
                &desc as *const GemvDescTable as *const c_void,
                std::mem::size_of::<GemvDescTable>(),
            ),
            "cuMemcpyHtoD(desc)",
        )?;
        check_cu(cu_ctx_sync(), "cuCtxSynchronize(upload)")?;

        if let Ok(rt_mod) = GetModuleHandleW(w!("ntcr_runtime.dll")) {
            if let Some(seal_proc) = GetProcAddress(rt_mod, s!("ntcr_cuda_seal_immutable")) {
                let seal_fn: NtcrSealImmutableFn = std::mem::transmute(seal_proc);
                check_cu(seal_fn(weights_dptr), "ntcr_cuda_seal_immutable")?;
            }
        }

        let mut cpu_x = init_state[..GEMV_COLS].to_vec();
        let mut cpu_y = vec![0.0_f32; rows];
        let mut sample_row0 = host_weights_init[..GEMV_COLS].to_vec();
        let mut sample_row_mid =
            host_weights_init[(rows / 2) * GEMV_COLS..(rows / 2 + 1) * GEMV_COLS].to_vec();
        let mut sample_row_last =
            host_weights_init[(rows - 1) * GEMV_COLS..rows * GEMV_COLS].to_vec();
        let preset_alphas: [f32; 4] = [0.15, 0.35, 0.60, 0.85];
        let precomputed_refs: Vec<(f32, Vec<f32>, Vec<f32>)> = if !server_mode {
            let mut warm_x = cpu_x.clone();
            let mut warm_y = cpu_y.clone();
            for _ in 0..2 {
                cpu_gemv_and_advance(&host_weights_init, rows, GEMV_COLS, &mut warm_x, &mut warm_y, 0.10_f32);
            }
            let mut refs = Vec::with_capacity(preset_alphas.len());
            for &pa in &preset_alphas {
                let mut bx = warm_x.clone();
                let mut by = warm_y.clone();
                for _ in 0..3 {
                    cpu_gemv_and_advance(&host_weights_init, rows, GEMV_COLS, &mut bx, &mut by, pa);
                }
                refs.push((pa, bx, by));
            }
            cpu_x = warm_x;
            cpu_y = warm_y;
            refs
        } else {
            Vec::new()
        };
        drop(host_weights_init);

        let mut hmod: *mut c_void = null_mut();
        check_cu(
            cu_mod_load(&mut hmod, PTX_FP32_ROLLOUT.as_ptr() as *const c_void),
            "cuModuleLoadData",
        )?;
        let gemv_cs = CString::new("fp32_gemv_kernel")?;
        let adv_cs = CString::new("fp32_state_advance")?;
        let glob_cs = CString::new("g_gemv_steps")?;
        let mut hfn_gemv: *mut c_void = null_mut();
        let mut hfn_adv: *mut c_void = null_mut();
        check_cu(
            cu_mod_fn(&mut hfn_gemv, hmod, gemv_cs.as_ptr()),
            "cuModuleGetFunction(fp32_gemv_kernel)",
        )?;
        check_cu(
            cu_mod_fn(&mut hfn_adv, hmod, adv_cs.as_ptr()),
            "cuModuleGetFunction(fp32_state_advance)",
        )?;

        let mut hstream: *mut c_void = null_mut();
        check_cu(
            cu_stream_prio(&mut hstream, 1, 0),
            "cuStreamCreateWithPriority",
        )?;

        let mut local_step_slot: u32 = 0;
        let run_gpu_step = |alpha: f32, slot: &mut u32| -> Result<u64> {
            let mut arg_desc = desc_dptr;
            let mut gemv_params: [*mut c_void; 1] = [&mut arg_desc as *mut u64 as *mut c_void];
            let block = 256u32;
            let grid_rows = (rows as u32).div_ceil(block);
            check_cu(
                cu_launch(
                    hfn_gemv,
                    grid_rows,
                    1,
                    1,
                    block,
                    1,
                    1,
                    0,
                    hstream,
                    gemv_params.as_mut_ptr(),
                    null_mut(),
                ),
                "cuLaunchKernel(fp32_gemv_kernel)",
            )?;

            let mut arg_desc2 = desc_dptr;
            let mut arg_alpha = alpha;
            let mut arg_slot = *slot;
            *slot = slot.wrapping_add(1);
            let mut adv_params: [*mut c_void; 3] = [
                &mut arg_desc2 as *mut u64 as *mut c_void,
                &mut arg_alpha as *mut f32 as *mut c_void,
                &mut arg_slot as *mut u32 as *mut c_void,
            ];
            let grid_cols = (GEMV_COLS as u32).div_ceil(block);
            check_cu(
                cu_launch(
                    hfn_adv,
                    grid_cols,
                    1,
                    1,
                    block,
                    1,
                    1,
                    0,
                    hstream,
                    adv_params.as_mut_ptr(),
                    null_mut(),
                ),
                "cuLaunchKernel(fp32_state_advance)",
            )?;
            check_cu(cu_stream_sync(hstream), "cuStreamSynchronize")?;

            let mut gptr = 0u64;
            let mut gsz = 0usize;
            check_cu(
                cu_mod_global(&mut gptr, &mut gsz, hmod, glob_cs.as_ptr()),
                "cuModuleGetGlobal(g_gemv_steps)",
            )?;
            let mut step_val = 0u64;
            check_cu(
                cu_dtoh(&mut step_val as *mut u64 as *mut c_void, gptr, 8),
                "cuMemcpyDtoH(g_gemv_steps)",
            )?;
            Ok(step_val)
        };

        for _ in 0..2 {
            let _ = run_gpu_step(0.10_f32, &mut local_step_slot)?;
        }

        let mut gpu_x_buf = vec![0.0_f32; GEMV_COLS];
        let mut gpu_y_buf = vec![0.0_f32; rows];
        check_cu(
            cu_dtoh(
                gpu_x_buf.as_mut_ptr() as *mut c_void,
                state_dptr,
                GEMV_COLS * 4,
            ),
            "cuMemcpyDtoH(warm_x)",
        )?;
        let warm_l2 = compute_l2_norm(&gpu_x_buf);

        if !server_mode {
            fs::write(
                work_dir.join("warm.ready"),
                serde_json::to_vec_pretty(&RolloutWarmReady {
                    pid: initial_pid,
                    weights_dptr,
                    state_dptr,
                    desc_dptr,
                    weight_mib,
                    state_mib: STATE_MIB,
                    rows,
                    cols: GEMV_COLS,
                    step_count: 2,
                    warm_l2_norm: warm_l2,
                })?,
            )?;

            wait_for_file(&work_dir.join("branch.go"), 60)?;

            let final_pid = std::process::id();
            let (branch_index, alpha) = resolve_branch_alpha();

            let mut post_seal_write_rejected = true;
            if GetModuleHandleW(w!("ntcr_runtime.dll")).is_ok() {
                let probe_f: f32 = 999.0;
                post_seal_write_rejected = cu_htod(
                    weights_dptr,
                    &probe_f as *const f32 as *const c_void,
                    4,
                ) == 1;
            }

            let mut final_steps = 2u64;
            for _ in 0..3 {
                final_steps = run_gpu_step(alpha, &mut local_step_slot)?;
            }
            if let Some((_, rx, ry)) = precomputed_refs
                .iter()
                .find(|(pa, _, _)| (*pa - alpha).abs() < 1e-6)
            {
                cpu_x.copy_from_slice(rx);
                cpu_y.copy_from_slice(ry);
            }
            check_cu(cu_ctx_sync(), "cuCtxSynchronize(branch_done)")?;

            check_cu(
                cu_dtoh(
                    gpu_x_buf.as_mut_ptr() as *mut c_void,
                    state_dptr,
                    GEMV_COLS * 4,
                ),
                "cuMemcpyDtoH(final_x)",
            )?;
            check_cu(
                cu_dtoh(
                    gpu_y_buf.as_mut_ptr() as *mut c_void,
                    state_dptr + (GEMV_COLS * 4) as u64,
                    rows * 4,
                ),
                "cuMemcpyDtoH(final_y)",
            )?;

            let mut max_ulp = 0u32;
            for i in 0..GEMV_COLS {
                max_ulp = max_ulp.max(ulp_distance(gpu_x_buf[i], cpu_x[i]));
            }
            for r in 0..rows {
                max_ulp = max_ulp.max(ulp_distance(gpu_y_buf[r], cpu_y[r]));
            }
            let l2_norm = compute_l2_norm(&gpu_x_buf);
            let top_logit = gpu_y_buf[0];
            let cpu_ref_match = max_ulp == 0 && final_steps == 5 && post_seal_write_rejected;

            let rep = RolloutBranchDone {
                initial_pid,
                final_pid,
                branch_index,
                alpha,
                weights_dptr,
                state_dptr,
                desc_dptr,
                step_count: final_steps,
                l2_norm,
                top_logit,
                post_seal_write_rejected,
                max_ulp,
                cpu_ref_match,
            };
            fs::write(
                work_dir.join("rollout_done.json"),
                serde_json::to_vec_pretty(&rep)?,
            )?;

            if hold_vram {
                wait_for_file(&work_dir.join("release_vram.go"), 60)?;
            }

            let _ = cu_mem_free(desc_dptr);
            let _ = cu_mem_free(state_dptr);
            let _ = cu_mem_free(weights_dptr);
            ensure!(cpu_ref_match, "CUDA FP32 rollout did not match CPU reference (max_ulp={max_ulp})");
            return Ok(());
        }

        let mut wsa: WSADATA = std::mem::zeroed();
        ensure!(WSAStartup(0x0202, &mut wsa) == 0, "WSAStartup failed");
        let iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, None, 0, 1)?;
        let ls = WSASocketW(
            AF_INET.0 as i32,
            SOCK_STREAM.0,
            IPPROTO_TCP.0,
            None,
            0,
            WSA_FLAG_OVERLAPPED,
        )?;
        let on: i32 = 1;
        let _ = setsockopt(
            ls,
            SOL_SOCKET,
            SO_REUSEADDR,
            Some(std::slice::from_raw_parts(&on as *const i32 as *const u8, 4)),
        );
        let mut addr: SOCKADDR_IN = std::mem::zeroed();
        addr.sin_family = AF_INET;
        addr.sin_addr.S_un.S_addr = u32::from_ne_bytes([127, 0, 0, 1]);
        addr.sin_port = 0;
        ensure!(
            bind(
                ls,
                &addr as *const SOCKADDR_IN as *const SOCKADDR,
                std::mem::size_of::<SOCKADDR_IN>() as i32
            ) == 0,
            "bind failed"
        );
        ensure!(listen(ls, 8) == 0, "listen failed");

        let mut bound_addr: SOCKADDR_IN = std::mem::zeroed();
        let mut namelen = std::mem::size_of::<SOCKADDR_IN>() as i32;
        ensure!(
            getsockname(
                ls,
                &mut bound_addr as *mut SOCKADDR_IN as *mut SOCKADDR,
                &mut namelen
            ) == 0,
            "getsockname failed"
        );
        let port = u16::from_be(bound_addr.sin_port);

        fs::write(
            work_dir.join("server.ready"),
            serde_json::to_vec_pretty(&CudaTcpServerListen {
                pid: initial_pid,
                port,
                weights_dptr,
                state_dptr,
                weight_mib,
                state_mib: STATE_MIB,
            })?,
        )?;

        let cs = accept(ls, None, None)?;
        let _ = setsockopt(
            cs,
            IPPROTO_TCP.0,
            TCP_NODELAY,
            Some(std::slice::from_raw_parts(&on as *const i32 as *const u8, 4)),
        );
        let _ = closesocket(ls);

        let assoc = CreateIoCompletionPort(HANDLE(cs.0 as *mut c_void), iocp, COMPLETION_KEY, 0)?;
        ensure!(assoc == iocp, "CreateIoCompletionPort(accepted) failed");

        fs::write(
            work_dir.join("accepted.ready"),
            serde_json::to_vec_pretty(&CudaTcpServerAccepted {
                pid: initial_pid,
                port,
                server_socket_slot: cs.0 as u64,
                weights_dptr,
                state_dptr,
            })?,
        )?;

        loop {
            let mut len_buf = [0u8; 4];
            if !iocp_recv_exact(iocp, cs.0, &mut len_buf)? {
                break;
            }
            let body_len = u32::from_le_bytes(len_buf) as usize;
            ensure!(body_len > 0 && body_len <= 65536, "invalid request frame len {body_len}");
            let mut body = vec![0u8; body_len];
            ensure!(iocp_recv_exact(iocp, cs.0, &mut body)?, "unexpected EOF reading body");
            let req: CudaTcpReq = serde_json::from_slice(&body)?;
            if req.op == "quit" {
                break;
            }

            check_cu(
                cu_dtoh(
                    gpu_x_buf.as_mut_ptr() as *mut c_void,
                    state_dptr,
                    GEMV_COLS * 4,
                ),
                "cuMemcpyDtoH(pre_x)",
            )?;
            let mut exp_y0 = 0.0_f32;
            let mut exp_ymid = 0.0_f32;
            let mut exp_ylast = 0.0_f32;
            for c in 0..GEMV_COLS {
                exp_y0 += sample_row0[c] * gpu_x_buf[c];
                exp_ymid += sample_row_mid[c] * gpu_x_buf[c];
                exp_ylast += sample_row_last[c] * gpu_x_buf[c];
            }

            let step_now = run_gpu_step(req.alpha, &mut local_step_slot)?;
            check_cu(
                cu_dtoh(
                    gpu_x_buf.as_mut_ptr() as *mut c_void,
                    state_dptr,
                    GEMV_COLS * 4,
                ),
                "cuMemcpyDtoH(post_x)",
            )?;
            check_cu(
                cu_dtoh(
                    gpu_y_buf.as_mut_ptr() as *mut c_void,
                    state_dptr + (GEMV_COLS * 4) as u64,
                    rows * 4,
                ),
                "cuMemcpyDtoH(post_y)",
            )?;

            let max_ulp = ulp_distance(gpu_y_buf[0], exp_y0)
                .max(ulp_distance(gpu_y_buf[rows / 2], exp_ymid))
                .max(ulp_distance(gpu_y_buf[rows - 1], exp_ylast));
            ensure!(max_ulp == 0, "GPU FP32 GEMV ULP mismatch on server step: {max_ulp}");
            let _ = (&mut sample_row0, &mut sample_row_mid, &mut sample_row_last);

            let resp = CudaTcpResp {
                seq: req.seq,
                step: step_now,
                pid: std::process::id(),
                socket_slot: cs.0 as u64,
                weights_dptr,
                state_dptr,
                alpha: req.alpha,
                l2_norm: compute_l2_norm(&gpu_x_buf),
                top_logit: gpu_y_buf[0],
                max_ulp,
            };
            let resp_bytes = serde_json::to_vec(&resp)?;
            let mut frame = Vec::with_capacity(4 + resp_bytes.len());
            frame.extend_from_slice(&(resp_bytes.len() as u32).to_le_bytes());
            frame.extend_from_slice(&resp_bytes);
            iocp_send_all(iocp, cs.0, &frame)?;
            fs::write(work_dir.join(format!("step_{}.done", req.seq)), b"1")?;
        }

        let _ = closesocket(cs);
        let _ = CloseHandle(iocp);
        let _ = cu_mem_free(desc_dptr);
        let _ = cu_mem_free(state_dptr);
        let _ = cu_mem_free(weights_dptr);
    }

    Ok(())
}

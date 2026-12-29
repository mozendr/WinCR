use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::env;
use std::ffi::{c_char, c_int, c_uint, c_void, CString};
use std::fs;
use std::path::PathBuf;
use std::ptr::null_mut;
use std::time::{Duration, Instant};
use windows::core::{s, w, PCSTR};
use windows::Win32::Foundation::HMODULE;
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress, LoadLibraryW};

const PTX_VMM_STEP: &[u8] = b"\
.version 7.0
.target sm_75
.address_size 64

.visible .global .align 8 .u64 g_step_count = 0;
.visible .global .align 8 .u64 g_unqueried_accum = 0;

.visible .entry gpu_vmm_step(
    .param .u64 desc_table_dptr,
    .param .u32 step_bias,
    .param .u32 n_state_elems,
    .param .u32 n_weight_elems
)
{
    .reg .pred %p<3>;
    .reg .u32 %r<17>;
    .reg .u64 %rd<15>;

    ld.param.u64 %rd1, [desc_table_dptr];
    ld.param.u32 %r1, [step_bias];
    ld.param.u32 %r2, [n_state_elems];
    ld.param.u32 %r3, [n_weight_elems];

    mov.u32 %r4, %ctaid.x;
    mov.u32 %r5, %ntid.x;
    mov.u32 %r6, %tid.x;
    mad.lo.u32 %r7, %r4, %r5, %r6;

    setp.ge.u32 %p1, %r7, %r2;
    @%p1 bra EXIT_KERNEL;

    ld.global.u64 %rd2, [%rd1];
    ld.global.u64 %rd3, [%rd1+8];
    ld.global.u64 %rd4, [%rd1+16];

    rem.u32 %r8, %r7, %r3;
    mul.wide.u32 %rd5, %r8, 4;
    mul.wide.u32 %rd6, %r7, 4;
    add.u64 %rd7, %rd2, %rd5;
    add.u64 %rd8, %rd3, %rd6;

    ld.global.u32 %r9, [%rd7];
    ld.global.u32 %r10, [%rd8];

    shl.b32 %r11, %r9, 7;
    shr.u32 %r12, %r9, 25;
    or.b32 %r13, %r11, %r12;
    xor.b32 %r14, %r10, %r13;
    mad.lo.u32 %r15, %r14, 1664525, %r9;
    add.u32 %r15, %r15, %r1;
    st.global.u32 [%rd8], %r15;

    setp.ne.u32 %p2, %r7, 0;
    @%p2 bra EXIT_KERNEL;

    ld.global.u32 %r11, [%rd4];
    add.u32 %r11, %r11, 1;
    st.global.u32 [%rd4], %r11;
    st.global.u32 [%rd4+4], %r1;

    mov.u64 %rd9, g_step_count;
    ld.global.u64 %rd10, [%rd9];
    add.u64 %rd10, %rd10, 1;
    st.global.u64 [%rd9], %rd10;

    add.u32 %r16, %r1, 1;
    cvt.u64.u32 %rd11, %r16;
    mov.u64 %rd12, g_unqueried_accum;
    ld.global.u64 %rd13, [%rd12];
    add.u64 %rd14, %rd13, %rd11;
    st.global.u64 [%rd12], %rd14;

EXIT_KERNEL:
    ret;
}
\0";

#[repr(C)]
#[derive(Clone, Copy)]
struct DevicePointerTable {
    weights_dptr: u64,
    state_dptr: u64,
    meta_dptr: u64,
    magic: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct DeviceMetaHeader {
    epochs_run: u32,
    last_bias: u32,
    tag: u64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct CudaWorkerReady {
    pub pid: u32,
    pub canonical_ctx: u64,
    pub weights_dptr: u64,
    pub state_dptr: u64,
    pub desc_dptr: u64,
    pub meta_dptr: u64,
    pub step_count: u64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct CudaWorkerDone {
    pub initial_pid: u32,
    pub final_pid: u32,
    pub canonical_ctx_before: u64,
    pub canonical_ctx_after: u64,
    pub weights_dptr: u64,
    pub state_dptr: u64,
    pub desc_dptr: u64,
    pub meta_dptr: u64,
    pub suballoc_range_verified: bool,
    pub post_seal_write_rejected: bool,
    pub vmm_freelist_reused: bool,
    pub translator_apis_ok: bool,
    pub global_step_count: u64,
    pub unqueried_global_accum: u64,
    pub meta_epochs_run: u32,
    pub final_bias: u32,
    pub gpu_state_blake3: String,
    pub cpu_ref_blake3: String,
    pub bitwise_match: bool,
}

type CuGetProcAddressV2Fn =
    unsafe extern "system" fn(*const c_char, *mut *mut c_void, c_int, u64, *mut c_int) -> i32;
type CuInitFn = unsafe extern "system" fn(c_uint) -> i32;
type CuDeviceGetFn = unsafe extern "system" fn(*mut c_int, c_int) -> i32;
type CuCtxCreateV2Fn = unsafe extern "system" fn(*mut *mut c_void, c_uint, c_int) -> i32;
type CuCtxGetCurrentFn = unsafe extern "system" fn(*mut *mut c_void) -> i32;
type CuCtxGetDeviceFn = unsafe extern "system" fn(*mut c_int) -> i32;
type CuCtxSynchronizeFn = unsafe extern "system" fn() -> i32;
type CuMemAllocV2Fn = unsafe extern "system" fn(*mut u64, usize) -> i32;
type CuMemFreeV2Fn = unsafe extern "system" fn(u64) -> i32;
type CuMemGetAddressRangeV2Fn = unsafe extern "system" fn(*mut u64, *mut usize, u64) -> i32;
type CuMemAllocManagedFn = unsafe extern "system" fn(*mut u64, usize, c_uint) -> i32;
type CuMemcpyHtoDV2Fn = unsafe extern "system" fn(u64, *const c_void, usize) -> i32;
type CuMemcpyDtoHV2Fn = unsafe extern "system" fn(*mut c_void, u64, usize) -> i32;
type CuModuleLoadDataFn = unsafe extern "system" fn(*mut *mut c_void, *const c_void) -> i32;
type CuModuleGetFunctionFn =
    unsafe extern "system" fn(*mut *mut c_void, *mut c_void, *const c_char) -> i32;
type CuModuleGetGlobalV2Fn =
    unsafe extern "system" fn(*mut u64, *mut usize, *mut c_void, *const c_char) -> i32;
type CuFuncGetAttributeFn = unsafe extern "system" fn(*mut c_int, c_int, *mut c_void) -> i32;
type CuStreamCreateWithPriorityFn =
    unsafe extern "system" fn(*mut *mut c_void, c_uint, c_int) -> i32;
type CuStreamSynchronizeFn = unsafe extern "system" fn(*mut c_void) -> i32;
type CuStreamWaitEventFn = unsafe extern "system" fn(*mut c_void, *mut c_void, c_uint) -> i32;
type CuStreamGetFlagsFn = unsafe extern "system" fn(*mut c_void, *mut c_uint) -> i32;
type CuStreamGetPriorityFn = unsafe extern "system" fn(*mut c_void, *mut c_int) -> i32;
type CuStreamGetCtxFn = unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> i32;
type CuEventCreateFn = unsafe extern "system" fn(*mut *mut c_void, c_uint) -> i32;
type CuEventRecordFn = unsafe extern "system" fn(*mut c_void, *mut c_void) -> i32;
type CuEventSynchronizeFn = unsafe extern "system" fn(*mut c_void) -> i32;
type CuEventQueryFn = unsafe extern "system" fn(*mut c_void) -> i32;
type CuEventElapsedTimeFn = unsafe extern "system" fn(*mut f32, *mut c_void, *mut c_void) -> i32;
type CuEventDestroyV2Fn = unsafe extern "system" fn(*mut c_void) -> i32;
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

unsafe fn resolve_via_cu_gpa<T>(
    hmod: HMODULE,
    gpa: Option<CuGetProcAddressV2Fn>,
    name: &str,
) -> Result<T> {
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

fn build_deterministic_weights(n: usize, seed: u32) -> Vec<u32> {
    let mut out = Vec::with_capacity(n);
    let mut x = seed;
    for i in 0..n {
        x = x.wrapping_mul(1664525).wrapping_add(1013904223) ^ (i as u32);
        out.push(x);
    }
    out
}

fn build_initial_state(n: usize) -> Vec<u32> {
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        out.push((i as u32).wrapping_mul(2654435761) ^ 0xA5A5_5A5A);
    }
    out
}

fn cpu_simulate_steps(weights: &[u32], state: &mut [u32], biases: &[u32]) {
    let nw = weights.len();
    for &bias in biases {
        for (idx, slot) in state.iter_mut().enumerate() {
            let w = weights[idx % nw];
            let rot = w.rotate_left(7);
            let mixed = (*slot ^ rot).wrapping_mul(1664525).wrapping_add(w);
            *slot = mixed.wrapping_add(bias);
        }
    }
}

fn hash_u32_slice_hex(vals: &[u32]) -> String {
    let bytes = unsafe {
        std::slice::from_raw_parts(vals.as_ptr() as *const u8, std::mem::size_of_val(vals))
    };
    let d = blake3::hash(bytes);
    let mut s = String::with_capacity(64);
    for b in d.as_bytes() {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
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

fn parse_weight_mib() -> usize {
    env::var("NTCR_CUDA_WEIGHT_MIB")
        .ok()
        .and_then(|s| s.trim().parse::<usize>().ok())
        .filter(|&m| m >= 2 && m <= 2048)
        .unwrap_or(8)
}

fn parse_weight_seed() -> u32 {
    env::var("NTCR_CUDA_WEIGHT_SEED")
        .ok()
        .and_then(|s| {
            let t = s.trim();
            if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
                u32::from_str_radix(hex, 16).ok()
            } else {
                t.parse::<u32>().ok()
            }
        })
        .unwrap_or(0x9E37_79B9)
}

fn main() -> Result<()> {
    let args: Vec<String> = env::args().collect();
    let work_dir = PathBuf::from(
        args.get(1)
            .ok_or_else(|| anyhow::anyhow!("missing work_dir arg"))?,
    );
    fs::create_dir_all(&work_dir)?;
    let test_managed = args.iter().any(|a| a == "--test-unsupported-managed");
    let hold_vram_until_release = args.iter().any(|a| a == "--hold-vram");

    let initial_pid = std::process::id();

    unsafe {
        let nvcuda = LoadLibraryW(w!(r"C:\Windows\System32\nvcuda.dll"))
            .or_else(|_| LoadLibraryW(w!("nvcuda.dll")))
            .context("loading nvcuda.dll")?;
        let gpa_v2: Option<CuGetProcAddressV2Fn> =
            GetProcAddress(nvcuda, s!("cuGetProcAddress_v2"))
                .map(|p| std::mem::transmute_copy(&p));

        let cu_init: CuInitFn = resolve_via_cu_gpa(nvcuda, gpa_v2, "cuInit")?;
        let cu_device_get: CuDeviceGetFn = resolve_via_cu_gpa(nvcuda, gpa_v2, "cuDeviceGet")?;
        let cu_ctx_create: CuCtxCreateV2Fn = resolve_via_cu_gpa(nvcuda, gpa_v2, "cuCtxCreate")?;
        let cu_ctx_get_current: CuCtxGetCurrentFn =
            resolve_via_cu_gpa(nvcuda, gpa_v2, "cuCtxGetCurrent")?;
        let cu_ctx_get_device: CuCtxGetDeviceFn =
            resolve_via_cu_gpa(nvcuda, gpa_v2, "cuCtxGetDevice")?;
        let cu_ctx_sync: CuCtxSynchronizeFn =
            resolve_via_cu_gpa(nvcuda, gpa_v2, "cuCtxSynchronize")?;
        let cu_mem_alloc: CuMemAllocV2Fn = resolve_via_cu_gpa(nvcuda, gpa_v2, "cuMemAlloc")?;
        let cu_mem_free: CuMemFreeV2Fn = resolve_via_cu_gpa(nvcuda, gpa_v2, "cuMemFree")?;
        let cu_mem_range: CuMemGetAddressRangeV2Fn =
            resolve_via_cu_gpa(nvcuda, gpa_v2, "cuMemGetAddressRange")?;
        let cu_htod: CuMemcpyHtoDV2Fn = resolve_via_cu_gpa(nvcuda, gpa_v2, "cuMemcpyHtoD")?;
        let cu_dtoh: CuMemcpyDtoHV2Fn = resolve_via_cu_gpa(nvcuda, gpa_v2, "cuMemcpyDtoH")?;
        let cu_mod_load: CuModuleLoadDataFn =
            resolve_via_cu_gpa(nvcuda, gpa_v2, "cuModuleLoadData")?;
        let cu_mod_fn: CuModuleGetFunctionFn =
            resolve_via_cu_gpa(nvcuda, gpa_v2, "cuModuleGetFunction")?;
        let cu_mod_global: CuModuleGetGlobalV2Fn =
            resolve_via_cu_gpa(nvcuda, gpa_v2, "cuModuleGetGlobal")?;
        let cu_func_get_attr: CuFuncGetAttributeFn =
            resolve_via_cu_gpa(nvcuda, gpa_v2, "cuFuncGetAttribute")?;
        let cu_stream_prio: CuStreamCreateWithPriorityFn =
            resolve_via_cu_gpa(nvcuda, gpa_v2, "cuStreamCreateWithPriority")?;
        let cu_stream_sync: CuStreamSynchronizeFn =
            resolve_via_cu_gpa(nvcuda, gpa_v2, "cuStreamSynchronize")?;
        let cu_stream_wait_ev: CuStreamWaitEventFn =
            resolve_via_cu_gpa(nvcuda, gpa_v2, "cuStreamWaitEvent")?;
        let cu_stream_get_flags: CuStreamGetFlagsFn =
            resolve_via_cu_gpa(nvcuda, gpa_v2, "cuStreamGetFlags")?;
        let cu_stream_get_prio: CuStreamGetPriorityFn =
            resolve_via_cu_gpa(nvcuda, gpa_v2, "cuStreamGetPriority")?;
        let cu_stream_get_ctx: CuStreamGetCtxFn =
            resolve_via_cu_gpa(nvcuda, gpa_v2, "cuStreamGetCtx")?;
        let cu_event_create: CuEventCreateFn =
            resolve_via_cu_gpa(nvcuda, gpa_v2, "cuEventCreate")?;
        let cu_event_record: CuEventRecordFn =
            resolve_via_cu_gpa(nvcuda, gpa_v2, "cuEventRecord")?;
        let cu_event_sync: CuEventSynchronizeFn =
            resolve_via_cu_gpa(nvcuda, gpa_v2, "cuEventSynchronize")?;
        let cu_event_query: CuEventQueryFn = resolve_via_cu_gpa(nvcuda, gpa_v2, "cuEventQuery")?;
        let cu_event_elapsed: CuEventElapsedTimeFn =
            resolve_via_cu_gpa(nvcuda, gpa_v2, "cuEventElapsedTime")?;
        let cu_event_destroy: CuEventDestroyV2Fn =
            resolve_via_cu_gpa(nvcuda, gpa_v2, "cuEventDestroy")?;
        let cu_launch: CuLaunchKernelFn = resolve_via_cu_gpa(nvcuda, gpa_v2, "cuLaunchKernel")?;

        check_cu(cu_init(0), "cuInit")?;
        let mut dev: c_int = 0;
        check_cu(cu_device_get(&mut dev, 0), "cuDeviceGet")?;
        let mut ctx: *mut c_void = null_mut();
        check_cu(cu_ctx_create(&mut ctx, 0, dev), "cuCtxCreate")?;

        if test_managed {
            let cu_managed: CuMemAllocManagedFn =
                resolve_via_cu_gpa(nvcuda, gpa_v2, "cuMemAllocManaged")?;
            let mut mptr = 0u64;
            let _ = cu_managed(&mut mptr, 4096, 1);
            fs::write(work_dir.join("managed.ready"), format!("{initial_pid}\n"))?;
            wait_for_file(&work_dir.join("managed.stop"), 30)?;
            return Ok(());
        }

        let mut churn_first = 0u64;
        check_cu(cu_mem_alloc(&mut churn_first, 2 * 1024 * 1024), "cuMemAlloc(churn_first)")?;
        check_cu(cu_mem_free(churn_first), "cuMemFree(churn_first)")?;
        let mut churn_reused = 0u64;
        check_cu(cu_mem_alloc(&mut churn_reused, 2 * 1024 * 1024), "cuMemAlloc(churn_reused)")?;
        let vmm_freelist_reused = churn_reused == churn_first;
        check_cu(cu_mem_free(churn_reused), "cuMemFree(churn_reused)")?;

        let weight_mib = parse_weight_mib();
        let weight_seed = parse_weight_seed();
        let weights_bytes = weight_mib * 1024 * 1024;
        let n_weights = weights_bytes / 4;
        let n_state: usize = 512 * 1024;
        let state_bytes = n_state * 4;

        let mut weights_dptr = 0u64;
        let mut state_dptr = 0u64;
        let mut desc_dptr = 0u64;
        let mut meta_dptr = 0u64;
        check_cu(
            cu_mem_alloc(&mut weights_dptr, weights_bytes),
            "cuMemAlloc(weights)",
        )?;
        check_cu(
            cu_mem_alloc(&mut state_dptr, state_bytes),
            "cuMemAlloc(state)",
        )?;
        check_cu(
            cu_mem_alloc(&mut desc_dptr, std::mem::size_of::<DevicePointerTable>()),
            "cuMemAlloc(desc)",
        )?;
        check_cu(cu_mem_alloc(&mut meta_dptr, 64), "cuMemAlloc(meta)")?;

        let host_weights = build_deterministic_weights(n_weights, weight_seed);
        let initial_state = build_initial_state(n_state);
        check_cu(
            cu_htod(
                weights_dptr,
                host_weights.as_ptr() as *const c_void,
                weights_bytes,
            ),
            "cuMemcpyHtoD(weights)",
        )?;
        check_cu(
            cu_htod(
                state_dptr,
                initial_state.as_ptr() as *const c_void,
                state_bytes,
            ),
            "cuMemcpyHtoD(state)",
        )?;

        let desc_table = DevicePointerTable {
            weights_dptr,
            state_dptr,
            meta_dptr,
            magic: 0x4E54_4352_4750_5531,
        };
        check_cu(
            cu_htod(
                desc_dptr,
                &desc_table as *const DevicePointerTable as *const c_void,
                std::mem::size_of::<DevicePointerTable>(),
            ),
            "cuMemcpyHtoD(desc_table)",
        )?;
        let zero_meta = DeviceMetaHeader {
            epochs_run: 0,
            last_bias: 0,
            tag: 0xCAFE_BABE_1234_5678,
        };
        check_cu(
            cu_htod(
                meta_dptr,
                &zero_meta as *const DeviceMetaHeader as *const c_void,
                std::mem::size_of::<DeviceMetaHeader>(),
            ),
            "cuMemcpyHtoD(meta)",
        )?;
        check_cu(cu_ctx_sync(), "cuCtxSynchronize(upload)")?;

        let mut post_seal_write_rejected = true;
        if let Ok(rt_mod) = GetModuleHandleW(w!("ntcr_runtime.dll")) {
            if let Some(seal_proc) = GetProcAddress(rt_mod, s!("ntcr_cuda_seal_immutable")) {
                let seal_fn: NtcrSealImmutableFn = std::mem::transmute(seal_proc);
                check_cu(seal_fn(weights_dptr), "ntcr_cuda_seal_immutable")?;
                let probe_word: u32 = 0xDEAD_BEEF;
                let mut_rc = cu_htod(
                    weights_dptr,
                    &probe_word as *const u32 as *const c_void,
                    4,
                );
                post_seal_write_rejected = mut_rc == 1;
            }
        }

        let mut hmod: *mut c_void = null_mut();
        check_cu(
            cu_mod_load(&mut hmod, PTX_VMM_STEP.as_ptr() as *const c_void),
            "cuModuleLoadData",
        )?;
        let fn_cs = CString::new("gpu_vmm_step")?;
        let mut hfn: *mut c_void = null_mut();
        check_cu(
            cu_mod_fn(&mut hfn, hmod, fn_cs.as_ptr()),
            "cuModuleGetFunction",
        )?;
        let glob_cs = CString::new("g_step_count")?;
        let mut glob_dptr = 0u64;
        let mut glob_sz = 0usize;
        check_cu(
            cu_mod_global(&mut glob_dptr, &mut glob_sz, hmod, glob_cs.as_ptr()),
            "cuModuleGetGlobal(g_step_count)",
        )?;
        ensure!(glob_sz == 8, "unexpected g_step_count size {glob_sz}");

        let mut hstream: *mut c_void = null_mut();
        check_cu(
            cu_stream_prio(&mut hstream, 1, 0),
            "cuStreamCreateWithPriority",
        )?;
        let mut hevent: *mut c_void = null_mut();
        check_cu(cu_event_create(&mut hevent, 0), "cuEventCreate")?;

        let launch_step = |bias: u32| -> Result<()> {
            let mut arg_desc = desc_dptr;
            let mut arg_bias = bias;
            let mut arg_ns = n_state as u32;
            let mut arg_nw = n_weights as u32;
            let mut params: [*mut c_void; 4] = [
                &mut arg_desc as *mut u64 as *mut c_void,
                &mut arg_bias as *mut u32 as *mut c_void,
                &mut arg_ns as *mut u32 as *mut c_void,
                &mut arg_nw as *mut u32 as *mut c_void,
            ];
            let block = 256u32;
            let grid = (n_state as u32).div_ceil(block);
            check_cu(
                cu_launch(
                    hfn,
                    grid,
                    1,
                    1,
                    block,
                    1,
                    1,
                    0,
                    hstream,
                    params.as_mut_ptr(),
                    null_mut(),
                ),
                "cuLaunchKernel",
            )?;
            Ok(())
        };

        for _ in 0..3 {
            launch_step(11)?;
        }
        check_cu(cu_event_record(hevent, hstream), "cuEventRecord(phase1)")?;
        check_cu(cu_stream_sync(hstream), "cuStreamSynchronize(phase1)")?;
        check_cu(cu_event_sync(hevent), "cuEventSynchronize(phase1)")?;
        ensure!(cu_event_query(hevent) == 0, "event not ready at phase1");

        let read_step_global = || -> Result<u64> {
            let mut gptr = 0u64;
            let mut gsz = 0usize;
            check_cu(
                cu_mod_global(&mut gptr, &mut gsz, hmod, glob_cs.as_ptr()),
                "cuModuleGetGlobal(read)",
            )?;
            let mut val = 0u64;
            check_cu(
                cu_dtoh(&mut val as *mut u64 as *mut c_void, gptr, 8),
                "cuMemcpyDtoH(g_step_count)",
            )?;
            Ok(val)
        };

        let step_p1 = read_step_global()?;
        ensure!(step_p1 == 3, "expected 3 GPU steps at phase1, got {step_p1}");

        let mut cur_ctx_p1: *mut c_void = null_mut();
        check_cu(cu_ctx_get_current(&mut cur_ctx_p1), "cuCtxGetCurrent(p1)")?;

        fs::write(
            work_dir.join("phase1.ready"),
            serde_json::to_vec_pretty(&CudaWorkerReady {
                pid: initial_pid,
                canonical_ctx: cur_ctx_p1 as u64,
                weights_dptr,
                state_dptr,
                desc_dptr,
                meta_dptr,
                step_count: step_p1,
            })?,
        )?;

        wait_for_file(&work_dir.join("phase2.go"), 45)?;

        for _ in 0..2 {
            launch_step(23)?;
        }
        check_cu(cu_event_record(hevent, hstream), "cuEventRecord(phase2)")?;
        check_cu(cu_stream_sync(hstream), "cuStreamSynchronize(phase2)")?;
        let step_p2 = read_step_global()?;
        ensure!(step_p2 == 5, "expected 5 GPU steps at phase2, got {step_p2}");

        fs::write(
            work_dir.join("phase2.ready"),
            serde_json::to_vec_pretty(&CudaWorkerReady {
                pid: std::process::id(),
                canonical_ctx: cur_ctx_p1 as u64,
                weights_dptr,
                state_dptr,
                desc_dptr,
                meta_dptr,
                step_count: step_p2,
            })?,
        )?;

        wait_for_file(&work_dir.join("finish.go"), 60)?;

        let final_pid = std::process::id();
        ensure!(
            cu_event_query(hevent) == 0,
            "restored CUevent was not preserved in recorded_complete state"
        );
        let mut cur_ctx_after: *mut c_void = null_mut();
        check_cu(
            cu_ctx_get_current(&mut cur_ctx_after),
            "cuCtxGetCurrent(post_restore)",
        )?;

        let mut max_threads: c_int = 0;
        let mut s_flags: c_uint = 0;
        let mut s_prio: c_int = 0;
        let mut s_ctx: *mut c_void = null_mut();
        let mut ctx_dev: c_int = -1;
        let attr_ok = cu_func_get_attr(&mut max_threads, 0, hfn) == 0 && max_threads > 0;
        let flags_ok = cu_stream_get_flags(hstream, &mut s_flags) == 0 && s_flags == 1;
        let prio_ok = cu_stream_get_prio(hstream, &mut s_prio) == 0;
        let sctx_ok = cu_stream_get_ctx(hstream, &mut s_ctx) == 0 && s_ctx == cur_ctx_after;
        let cdev_ok = cu_ctx_get_device(&mut ctx_dev) == 0 && ctx_dev == dev;
        let wait_ok = cu_stream_wait_ev(hstream, hevent, 0) == 0;

        let mut ev_start: *mut c_void = null_mut();
        let mut ev_stop: *mut c_void = null_mut();
        check_cu(cu_event_create(&mut ev_start, 0), "cuEventCreate(start)")?;
        check_cu(cu_event_create(&mut ev_stop, 0), "cuEventCreate(stop)")?;
        check_cu(cu_event_record(ev_start, hstream), "cuEventRecord(start)")?;

        let mut rbase = 0u64;
        let mut rsize = 0usize;
        check_cu(
            cu_mem_range(&mut rbase, &mut rsize, desc_dptr + 8),
            "cuMemGetAddressRange(suballoc)",
        )?;
        let suballoc_range_verified =
            rbase == desc_dptr && rsize == std::mem::size_of::<DevicePointerTable>();

        let cfg_path = work_dir.join("branch_cfg.json");
        let final_bias: u32 = if cfg_path.exists() {
            let v: serde_json::Value = serde_json::from_slice(&fs::read(&cfg_path)?)?;
            v["bias"].as_u64().unwrap_or(37) as u32
        } else if let Ok(idx_s) = env::var("NTCR_FORK_INDEX") {
            100 + idx_s.parse::<u32>().unwrap_or(0) * 17
        } else {
            37
        };

        for _ in 0..3 {
            launch_step(final_bias)?;
        }
        check_cu(cu_event_record(ev_stop, hstream), "cuEventRecord(stop)")?;
        check_cu(cu_stream_sync(hstream), "cuStreamSynchronize(final)")?;
        check_cu(cu_ctx_sync(), "cuCtxSynchronize(final)")?;
        let mut elapsed_ms: f32 = -1.0;
        let elapsed_ok = cu_event_elapsed(&mut elapsed_ms, ev_start, ev_stop) == 0 && elapsed_ms >= 0.0;
        let _ = cu_event_destroy(ev_start);
        let _ = cu_event_destroy(ev_stop);
        let translator_apis_ok =
            attr_ok && flags_ok && prio_ok && sctx_ok && cdev_ok && wait_ok && elapsed_ok;

        let mut gpu_state_out = vec![0u32; n_state];
        check_cu(
            cu_dtoh(
                gpu_state_out.as_mut_ptr() as *mut c_void,
                state_dptr,
                state_bytes,
            ),
            "cuMemcpyDtoH(final_state)",
        )?;
        let mut meta_out = DeviceMetaHeader::default();
        check_cu(
            cu_dtoh(
                &mut meta_out as *mut DeviceMetaHeader as *mut c_void,
                meta_dptr,
                std::mem::size_of::<DeviceMetaHeader>(),
            ),
            "cuMemcpyDtoH(final_meta)",
        )?;
        let global_step_count = read_step_global()?;

        let unq_cs = CString::new("g_unqueried_accum")?;
        let mut unq_ptr = 0u64;
        let mut unq_sz = 0usize;
        check_cu(
            cu_mod_global(&mut unq_ptr, &mut unq_sz, hmod, unq_cs.as_ptr()),
            "cuModuleGetGlobal(g_unqueried_accum)",
        )?;
        let mut unqueried_global_accum = 0u64;
        check_cu(
            cu_dtoh(&mut unqueried_global_accum as *mut u64 as *mut c_void, unq_ptr, 8),
            "cuMemcpyDtoH(g_unqueried_accum)",
        )?;
        let expected_unqueried_accum: u64 =
            (11u64 + 1) * 3 + (23u64 + 1) * 2 + (final_bias as u64 + 1) * 3;

        let mut cpu_ref_state = initial_state;
        cpu_simulate_steps(
            &host_weights,
            &mut cpu_ref_state,
            &[11, 11, 11, 23, 23, final_bias, final_bias, final_bias],
        );
        let gpu_state_blake3 = hash_u32_slice_hex(&gpu_state_out);
        let cpu_ref_blake3 = hash_u32_slice_hex(&cpu_ref_state);
        let bitwise_match = gpu_state_blake3 == cpu_ref_blake3
            && global_step_count == 8
            && unqueried_global_accum == expected_unqueried_accum
            && meta_out.epochs_run == 8
            && meta_out.last_bias == final_bias
            && post_seal_write_rejected
            && vmm_freelist_reused
            && translator_apis_ok;

        let done_rep = CudaWorkerDone {
            initial_pid,
            final_pid,
            canonical_ctx_before: ctx as u64,
            canonical_ctx_after: cur_ctx_after as u64,
            weights_dptr,
            state_dptr,
            desc_dptr,
            meta_dptr,
            suballoc_range_verified,
            post_seal_write_rejected,
            vmm_freelist_reused,
            translator_apis_ok,
            global_step_count,
            unqueried_global_accum,
            meta_epochs_run: meta_out.epochs_run,
            final_bias,
            gpu_state_blake3,
            cpu_ref_blake3,
            bitwise_match,
        };
        fs::write(
            work_dir.join("cuda_done.json"),
            serde_json::to_vec_pretty(&done_rep)?,
        )?;

        if hold_vram_until_release {
            wait_for_file(&work_dir.join("release_vram.go"), 60)?;
        }

        let _ = cu_mem_free(meta_dptr);
        let _ = cu_mem_free(desc_dptr);
        let _ = cu_mem_free(state_dptr);
        let _ = cu_mem_free(weights_dptr);
        ensure!(bitwise_match, "CUDA GPU state did not match CPU reference");
    }

    Ok(())
}

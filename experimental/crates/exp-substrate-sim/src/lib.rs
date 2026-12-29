use std::ffi::c_void;
use std::ptr::{read_volatile, write_volatile};
use std::sync::atomic::{AtomicU32, Ordering};

pub const FRAME_CANARY_MAGIC: u64 = 0xC00C_1E55_77AA_3311;
pub const CANARY_FAIL_STATUS: u64 = 0xBAD0_C00C_1E00_0001;
pub const DECOY_CORRUPTED_STATUS: u64 = 0xBAD0_DEC0_7000_0002;

#[repr(C, align(16))]
pub struct CarrierExitJumpBuf {
    pub rbx: u64,
    pub rbp: u64,
    pub rdi: u64,
    pub rsi: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
    pub rsp: u64,
    pub rip: u64,
    pub xmm: [[u8; 16]; 10],
}

#[repr(C, align(16))]
pub struct RelocSharedState {
    pub carrier_jmp_buf: CarrierExitJumpBuf,
    pub longjmp_exit_fn_va: u64,
    pub recorded_base_a: u64,
    pub active_base_on_resume: u64,
    pub encoded_callback_ptr: u64,
    pub parked_tid: AtomicU32,
    pub ready_to_capture: AtomicU32,
    pub resume_gate: AtomicU32,
    pub canary_checks_passed: u32,
    pub decoy_expected_value: u64,
    pub decoy_observed_after_resume: u64,
    pub callback_input_acc: u64,
    pub callback_output_val: u64,
    pub final_status_code: u64,
}

#[repr(C)]
struct FrameCanaryGuard {
    magic: u64,
    cookie_xor_frame: u64,
}

static mut G_SUBSTRATE_SECURITY_COOKIE: u64 = 0x2B99_2DDFA232_49D6;

#[link(name = "ntdll")]
extern "system" {
    fn RtlDecodePointer(ptr: *mut c_void) -> *mut c_void;
}

#[link(name = "kernel32")]
extern "system" {
    fn GetCurrentThreadId() -> u32;
    fn QueryPerformanceCounter(lp_performance_count: *mut i64) -> i32;
    fn GetCurrentProcessId() -> u32;
}

#[no_mangle]
pub unsafe extern "C" fn substrate_init_per_boot_cookie(extra_entropy: u64) -> u64 {
    let mut qpc = 0i64;
    let _ = QueryPerformanceCounter(&mut qpc);
    let pid = GetCurrentProcessId() as u64;
    let mut c = (qpc as u64)
        .wrapping_mul(0x9E37_79B9_7F4A_7C15)
        ^ pid.rotate_left(29)
        ^ extra_entropy.wrapping_mul(0xBF58_476D_1CE4_E5B9)
        ^ (&raw const G_SUBSTRATE_SECURITY_COOKIE as usize as u64);
    if c == 0 {
        c = 0xA55A_9669_F00F_1234;
    }
    write_volatile(&raw mut G_SUBSTRATE_SECURITY_COOKIE, c);
    c
}

#[no_mangle]
pub unsafe extern "C" fn substrate_get_per_boot_cookie() -> u64 {
    read_volatile(&raw const G_SUBSTRATE_SECURITY_COOKIE)
}

#[no_mangle]
pub unsafe extern "C" fn substrate_exported_transform(acc: u64, bonus: u64) -> u64 {
    let self_addr = substrate_exported_transform as *const () as usize as u64;
    let mix = acc
        .wrapping_mul(0x517C_C1B7_2722_0A95)
        .wrapping_add(bonus ^ 0xCAFE_BABE_1337_9001);
    mix ^ (self_addr & 0x0FFF)
}

#[no_mangle]
#[inline(never)]
pub unsafe extern "C" fn substrate_park_leaf(state: *mut RelocSharedState, seed: u64) -> u64 {
    let tid = GetCurrentThreadId();
    (*state).parked_tid.store(tid, Ordering::Release);
    (*state).ready_to_capture.store(1, Ordering::Release);

    while (*state).resume_gate.load(Ordering::Acquire) == 0 {
        core::arch::x86_64::_mm_pause();
    }

    let resumed_base = read_volatile(&(*state).active_base_on_resume);
    seed.wrapping_add(0x1111_2222_3333_4444) ^ (resumed_base >> 16)
}

#[no_mangle]
#[inline(never)]
pub unsafe extern "C" fn substrate_stage_gamma(state: *mut RelocSharedState, x: u64) -> u64 {
    let mut guard = FrameCanaryGuard {
        magic: 0,
        cookie_xor_frame: 0,
    };
    let gva = &mut guard as *mut FrameCanaryGuard as u64;
    let c_before = read_volatile(&raw const G_SUBSTRATE_SECURITY_COOKIE);
    write_volatile(&mut guard.magic, FRAME_CANARY_MAGIC ^ gva);
    write_volatile(&mut guard.cookie_xor_frame, c_before ^ gva.rotate_left(17));

    let leaf_out = substrate_park_leaf(state, x.wrapping_mul(3).wrapping_add(7));

    let c_after = read_volatile(&raw const G_SUBSTRATE_SECURITY_COOKIE);
    if read_volatile(&guard.cookie_xor_frame) != (c_after ^ gva.rotate_left(17)) {
        return CANARY_FAIL_STATUS;
    }
    let passed = read_volatile(&(*state).canary_checks_passed);
    write_volatile(&mut (*state).canary_checks_passed, passed + 1);
    leaf_out.wrapping_add(0x0102_0304)
}

#[no_mangle]
#[inline(never)]
pub unsafe extern "C" fn substrate_stage_beta(state: *mut RelocSharedState, x: u64) -> u64 {
    let mut guard = FrameCanaryGuard {
        magic: 0,
        cookie_xor_frame: 0,
    };
    let gva = &mut guard as *mut FrameCanaryGuard as u64;
    let c_before = read_volatile(&raw const G_SUBSTRATE_SECURITY_COOKIE);
    write_volatile(&mut guard.magic, FRAME_CANARY_MAGIC ^ gva);
    write_volatile(&mut guard.cookie_xor_frame, c_before ^ gva.rotate_left(17));

    let gamma_out = substrate_stage_gamma(state, x ^ 0x55AA_55AA_00FF_00FF);
    if gamma_out == CANARY_FAIL_STATUS {
        return CANARY_FAIL_STATUS;
    }

    let c_after = read_volatile(&raw const G_SUBSTRATE_SECURITY_COOKIE);
    if read_volatile(&guard.cookie_xor_frame) != (c_after ^ gva.rotate_left(17)) {
        return CANARY_FAIL_STATUS;
    }
    let passed = read_volatile(&(*state).canary_checks_passed);
    write_volatile(&mut (*state).canary_checks_passed, passed + 1);
    gamma_out.rotate_left(5).wrapping_add(19)
}

#[no_mangle]
#[inline(never)]
pub unsafe extern "C" fn substrate_stage_alpha(state: *mut RelocSharedState) -> u64 {
    let mut guard = FrameCanaryGuard {
        magic: 0,
        cookie_xor_frame: 0,
    };
    let gva = &mut guard as *mut FrameCanaryGuard as u64;
    let c_before = read_volatile(&raw const G_SUBSTRATE_SECURITY_COOKIE);
    write_volatile(&mut guard.magic, FRAME_CANARY_MAGIC ^ gva);
    write_volatile(&mut guard.cookie_xor_frame, c_before ^ gva.rotate_left(17));

    let mut decoy_in_old_dll_range: u64 = 0;
    let decoy_val = read_volatile(&(*state).recorded_base_a).wrapping_add(0x1357);
    write_volatile(&mut (*state).decoy_expected_value, decoy_val);
    write_volatile(&mut decoy_in_old_dll_range, decoy_val);

    let beta_out = substrate_stage_beta(state, 0x4242_0000_0000_0099);
    if beta_out == CANARY_FAIL_STATUS {
        return CANARY_FAIL_STATUS;
    }

    let observed_decoy = read_volatile(&decoy_in_old_dll_range);
    write_volatile(&mut (*state).decoy_observed_after_resume, observed_decoy);
    if observed_decoy != decoy_val {
        return DECOY_CORRUPTED_STATUS;
    }

    let c_after = read_volatile(&raw const G_SUBSTRATE_SECURITY_COOKIE);
    if read_volatile(&guard.cookie_xor_frame) != (c_after ^ gva.rotate_left(17)) {
        return CANARY_FAIL_STATUS;
    }
    let passed = read_volatile(&(*state).canary_checks_passed);
    write_volatile(&mut (*state).canary_checks_passed, passed + 1);

    write_volatile(&mut (*state).callback_input_acc, beta_out);
    let enc_ptr = read_volatile(&(*state).encoded_callback_ptr) as usize as *mut c_void;
    let dec_ptr = RtlDecodePointer(enc_ptr);
    let cb: unsafe extern "C" fn(u64, u64) -> u64 = std::mem::transmute(dec_ptr);
    let final_val = cb(beta_out, 0x7777_8888);
    write_volatile(&mut (*state).callback_output_val, final_val);
    0
}

#[no_mangle]
#[inline(never)]
pub unsafe extern "C" fn substrate_root_harness(state: *mut RelocSharedState) -> ! {
    let status = substrate_stage_alpha(state);
    write_volatile(&mut (*state).final_status_code, status);
    let exit_va = read_volatile(&(*state).longjmp_exit_fn_va);
    let exit_fn: unsafe extern "C" fn(*const CarrierExitJumpBuf, u64) -> ! =
        std::mem::transmute(exit_va as usize);
    exit_fn(&(*state).carrier_jmp_buf, status)
}

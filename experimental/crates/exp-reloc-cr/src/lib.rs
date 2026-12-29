use anyhow::{bail, Context, Result};
use exp_common::{
    terminate_and_confirm_dead, CapabilityReceipt, ChunkRef, ChunkStore, FidelityStatus,
};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::ffi::{c_void, CString};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::ptr::{copy_nonoverlapping, null_mut, read_volatile, write_volatile};
use std::sync::atomic::AtomicU32;
use std::time::{Duration, Instant};
use windows::Win32::System::Diagnostics::Debug::{CONTEXT, CONTEXT_FLAGS};
use windows::Win32::System::Memory::{
    VirtualAlloc, VirtualFree, VirtualQuery, MEMORY_BASIC_INFORMATION, MEM_COMMIT, MEM_RELEASE,
    MEM_RESERVE, PAGE_NOACCESS, PAGE_READWRITE,
};
use windows::Win32::System::Threading::{OpenProcess, PROCESS_ALL_ACCESS};

pub const RELOC_STACK_BASE: u64 = 0x0000_0290_0000_0000;
pub const RELOC_STACK_BYTES: usize = 256 * 1024;
pub const RELOC_STATE_BASE: u64 = 0x0000_0290_1000_0000;
pub const RELOC_STATE_BYTES: usize = 64 * 1024;

pub const FRAME_CANARY_MAGIC: u64 = 0xC00C_1E55_77AA_3311;
const CONTEXT_FULL_AMD64_RAW: u32 = 0x0010_000B;
const THREAD_ALL_CONTEXT_ACCESS: u32 = 0x0002 | 0x0008 | 0x0010 | 0x0040;
const PROCESS_COOKIE_INFO_CLASS: u32 = 36;

#[repr(C, align(16))]
#[derive(Clone)]
pub struct AlignedContext(pub CONTEXT);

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
#[derive(Clone, Copy)]
pub struct ImageRuntimeFunctionEntry {
    pub begin_address: u32,
    pub end_address: u32,
    pub unwind_info_address: u32,
}

#[link(name = "kernel32")]
extern "system" {
    pub fn LoadLibraryW(lp_lib_file_name: *const u16) -> usize;
    pub fn FreeLibrary(h_lib_module: usize) -> i32;
    pub fn GetProcAddress(h_module: usize, lp_proc_name: *const i8) -> usize;
    pub fn OpenThread(desired_access: u32, inherit_handle: i32, thread_id: u32) -> *mut c_void;
    pub fn SuspendThread(h_thread: *mut c_void) -> u32;
    pub fn ResumeThread(h_thread: *mut c_void) -> u32;
    pub fn GetThreadContext(h_thread: *mut c_void, lp_context: *mut CONTEXT) -> i32;
    pub fn SetThreadContext(h_thread: *mut c_void, lp_context: *const CONTEXT) -> i32;
    pub fn CloseHandle(h_object: *mut c_void) -> i32;
    pub fn GetCurrentProcess() -> *mut c_void;
}

#[link(name = "ntdll")]
extern "system" {
    pub fn RtlLookupFunctionEntry(
        control_pc: u64,
        image_base: *mut u64,
        history_table: *mut c_void,
    ) -> *mut ImageRuntimeFunctionEntry;
    pub fn RtlVirtualUnwind(
        handler_type: u32,
        image_base: u64,
        control_pc: u64,
        function_entry: *mut ImageRuntimeFunctionEntry,
        context_record: *mut CONTEXT,
        handler_data: *mut *mut c_void,
        establisher_frame: *mut u64,
        context_pointers: *mut c_void,
    ) -> *mut c_void;
    pub fn RtlEncodePointer(ptr: *mut c_void) -> *mut c_void;
    pub fn RtlDecodePointer(ptr: *mut c_void) -> *mut c_void;
    pub fn NtQueryInformationProcess(
        process_handle: *mut c_void,
        process_information_class: u32,
        process_information: *mut c_void,
        process_information_length: u32,
        return_length: *mut u32,
    ) -> i32;
}

core::arch::global_asm!(
    ".global reloc_enter_on_custom_stack",
    "reloc_enter_on_custom_stack:",
    "mov [rcx + 0x00], rbx",
    "mov [rcx + 0x08], rbp",
    "mov [rcx + 0x10], rdi",
    "mov [rcx + 0x18], rsi",
    "mov [rcx + 0x20], r12",
    "mov [rcx + 0x28], r13",
    "mov [rcx + 0x30], r14",
    "mov [rcx + 0x38], r15",
    "lea rax, [rsp + 8]",
    "mov [rcx + 0x40], rax",
    "mov rax, [rsp]",
    "mov [rcx + 0x48], rax",
    "movups [rcx + 0x50], xmm6",
    "movups [rcx + 0x60], xmm7",
    "movups [rcx + 0x70], xmm8",
    "movups [rcx + 0x80], xmm9",
    "movups [rcx + 0x90], xmm10",
    "movups [rcx + 0xA0], xmm11",
    "movups [rcx + 0xB0], xmm12",
    "movups [rcx + 0xC0], xmm13",
    "movups [rcx + 0xD0], xmm14",
    "movups [rcx + 0xE0], xmm15",
    "and rdx, -16",
    "sub rdx, 0x20",
    "mov rsp, rdx",
    "mov rcx, r8",
    "call r9",
    "ud2",

    ".global reloc_arm_carrier_and_wait",
    "reloc_arm_carrier_and_wait:",
    "mov [rcx + 0x00], rbx",
    "mov [rcx + 0x08], rbp",
    "mov [rcx + 0x10], rdi",
    "mov [rcx + 0x18], rsi",
    "mov [rcx + 0x20], r12",
    "mov [rcx + 0x28], r13",
    "mov [rcx + 0x30], r14",
    "mov [rcx + 0x38], r15",
    "lea rax, [rsp + 8]",
    "mov [rcx + 0x40], rax",
    "mov rax, [rsp]",
    "mov [rcx + 0x48], rax",
    "movups [rcx + 0x50], xmm6",
    "movups [rcx + 0x60], xmm7",
    "movups [rcx + 0x70], xmm8",
    "movups [rcx + 0x80], xmm9",
    "movups [rcx + 0x90], xmm10",
    "movups [rcx + 0xA0], xmm11",
    "movups [rcx + 0xB0], xmm12",
    "movups [rcx + 0xC0], xmm13",
    "movups [rcx + 0xD0], xmm14",
    "movups [rcx + 0xE0], xmm15",
    "mov eax, 1",
    "xchg dword ptr [rdx], eax",
    "2:",
    "pause",
    "jmp 2b",

    ".global reloc_longjmp_exit",
    "reloc_longjmp_exit:",
    "mov rbx, [rcx + 0x00]",
    "mov rbp, [rcx + 0x08]",
    "mov rdi, [rcx + 0x10]",
    "mov rsi, [rcx + 0x18]",
    "mov r12, [rcx + 0x20]",
    "mov r13, [rcx + 0x28]",
    "mov r14, [rcx + 0x30]",
    "mov r15, [rcx + 0x38]",
    "movups xmm6, [rcx + 0x50]",
    "movups xmm7, [rcx + 0x60]",
    "movups xmm8, [rcx + 0x70]",
    "movups xmm9, [rcx + 0x80]",
    "movups xmm10, [rcx + 0x90]",
    "movups xmm11, [rcx + 0xA0]",
    "movups xmm12, [rcx + 0xB0]",
    "movups xmm13, [rcx + 0xC0]",
    "movups xmm14, [rcx + 0xD0]",
    "movups xmm15, [rcx + 0xE0]",
    "mov rsp, [rcx + 0x40]",
    "mov rax, rdx",
    "jmp qword ptr [rcx + 0x48]",
);

extern "C" {
    pub fn reloc_enter_on_custom_stack(
        jmp_buf: *mut CarrierExitJumpBuf,
        new_stack_top: u64,
        state_ptr: *mut RelocSharedState,
        target_fn: usize,
    ) -> u64;
    pub fn reloc_arm_carrier_and_wait(
        jmp_buf: *mut CarrierExitJumpBuf,
        armed_flag_ptr: *const AtomicU32,
    ) -> u64;
    pub fn reloc_longjmp_exit(jmp_buf: *const CarrierExitJumpBuf, status: u64) -> !;
}

#[derive(Debug, Clone)]
pub struct LoadedPeSummary {
    pub base: u64,
    pub size_of_image: u64,
    pub text_rva: u32,
    pub text_virtual_size: u32,
    pub text_blake3: [u8; 32],
    pub exported_function_rvas: HashSet<u32>,
}

pub unsafe fn inspect_loaded_pe_module(base: u64) -> Result<LoadedPeSummary> {
    let dos_magic = *(base as *const u16);
    if dos_magic != 0x5A4D {
        bail!("invalid DOS signature at 0x{base:x}");
    }
    let e_lfanew = *((base + 0x3C) as *const i32) as u64;
    let nt = base + e_lfanew;
    let pe_sig = *(nt as *const u32);
    if pe_sig != 0x0000_4550 {
        bail!("invalid PE signature at 0x{nt:x}");
    }
    let num_sections = *((nt + 6) as *const u16) as usize;
    let size_of_opt = *((nt + 20) as *const u16) as u64;
    let opt = nt + 24;
    let opt_magic = *(opt as *const u16);
    if opt_magic != 0x20B {
        bail!("expected PE32+ x64 optional header, got 0x{opt_magic:x}");
    }
    let size_of_image = *((opt + 56) as *const u32) as u64;

    let export_dir_rva = *((opt + 112) as *const u32);
    let export_dir_size = *((opt + 116) as *const u32);
    let reloc_dir_rva = *((opt + 152) as *const u32);
    let reloc_dir_size = *((opt + 156) as *const u32);

    let mut exported_rvas = HashSet::new();
    if export_dir_rva != 0 && export_dir_size >= 40 {
        let exp = base + (export_dir_rva as u64);
        let num_funcs = *((exp + 20) as *const u32) as usize;
        let addr_of_funcs_rva = *((exp + 28) as *const u32) as u64;
        if addr_of_funcs_rva != 0 && num_funcs < 65536 {
            let table = (base + addr_of_funcs_rva) as *const u32;
            for i in 0..num_funcs {
                let rva = *table.add(i);
                let is_forwarder =
                    rva >= export_dir_rva && rva < export_dir_rva.saturating_add(export_dir_size);
                if rva != 0 && !is_forwarder {
                    exported_rvas.insert(rva);
                }
            }
        }
    }

    let sec_base = opt + size_of_opt;
    let mut text_rva = 0u32;
    let mut text_vsize = 0u32;
    for si in 0..num_sections {
        let sh = sec_base + (si as u64) * 40;
        let name_bytes = std::slice::from_raw_parts(sh as *const u8, 8);
        if name_bytes.starts_with(b".text\0") || name_bytes == b".text\0\0\0" {
            text_vsize = *((sh + 8) as *const u32);
            text_rva = *((sh + 12) as *const u32);
            break;
        }
    }
    if text_rva == 0 || text_vsize == 0 {
        bail!("failed locating .text section in module at 0x{base:x}");
    }

    let mut text_copy =
        std::slice::from_raw_parts((base + text_rva as u64) as *const u8, text_vsize as usize)
            .to_vec();

    if reloc_dir_rva != 0 && reloc_dir_size >= 8 {
        let mut cursor = base + (reloc_dir_rva as u64);
        let end = cursor + (reloc_dir_size as u64);
        while cursor + 8 <= end {
            let page_rva = *(cursor as *const u32);
            let block_size = *((cursor + 4) as *const u32) as u64;
            if block_size < 8 || cursor + block_size > end {
                break;
            }
            let entry_count = ((block_size - 8) / 2) as usize;
            let entries = (cursor + 8) as *const u16;
            for ei in 0..entry_count {
                let raw = *entries.add(ei);
                let rtype = raw >> 12;
                let roff = (raw & 0x0FFF) as u32;
                if rtype == 10 {
                    let fixup_rva = page_rva.saturating_add(roff);
                    if fixup_rva >= text_rva
                        && fixup_rva.saturating_add(8) <= text_rva.saturating_add(text_vsize)
                    {
                        let idx = (fixup_rva - text_rva) as usize;
                        let mut q = [0u8; 8];
                        q.copy_from_slice(&text_copy[idx..idx + 8]);
                        let norm = u64::from_le_bytes(q).wrapping_sub(base);
                        text_copy[idx..idx + 8].copy_from_slice(&norm.to_le_bytes());
                    }
                }
            }
            cursor += block_size;
        }
    }

    let text_blake3 = *blake3::hash(&text_copy).as_bytes();
    Ok(LoadedPeSummary {
        base,
        size_of_image,
        text_rva,
        text_virtual_size: text_vsize,
        text_blake3,
        exported_function_rvas: exported_rvas,
    })
}

pub fn query_current_process_cookie() -> Result<u32> {
    let mut cookie = 0u32;
    let mut ret_len = 0u32;
    let st = unsafe {
        NtQueryInformationProcess(
            GetCurrentProcess(),
            PROCESS_COOKIE_INFO_CLASS,
            &mut cookie as *mut u32 as *mut c_void,
            4,
            &mut ret_len,
        )
    };
    if st < 0 || cookie == 0 {
        bail!("NtQueryInformationProcess(ProcessCookie=36) failed: 0x{st:08x}");
    }
    Ok(cookie)
}

pub fn decode_pointer_with_explicit_cookie(encoded: u64, cookie: u32) -> Result<u64> {
    let shift = cookie & 0x3F;
    let local_cookie = query_current_process_cookie()?;
    let shift_local = local_cookie & 0x3F;
    if shift_local == 0 {
        return Ok(encoded.rotate_left(shift) ^ (cookie as u64));
    }
    let probe_plain = 0x0000_7FF6_1234_5678u64;
    let probe_enc = unsafe { RtlEncodePointer(probe_plain as usize as *mut c_void) as usize as u64 };

    let cand_rol = probe_enc.rotate_left(shift_local) ^ (local_cookie as u64);
    let cand_ror = probe_enc.rotate_right(shift_local) ^ (local_cookie as u64);
    if cand_rol == probe_plain {
        Ok(encoded.rotate_left(shift) ^ (cookie as u64))
    } else if cand_ror == probe_plain {
        Ok(encoded.rotate_right(shift) ^ (cookie as u64))
    } else {
        let cand_rol_pre = (probe_enc ^ (local_cookie as u64)).rotate_left(shift_local);
        if cand_rol_pre == probe_plain {
            Ok((encoded ^ (cookie as u64)).rotate_left(shift))
        } else {
            bail!("unable to calibrate RtlEncodePointer bit rotation on host ntdll")
        }
    }
}

pub fn lookup_dll_proc(h_mod: usize, name: &str) -> Result<usize> {
    let c = CString::new(name)?;
    let addr = unsafe { GetProcAddress(h_mod, c.as_ptr()) };
    if addr == 0 {
        bail!("GetProcAddress({name}) returned NULL");
    }
    Ok(addr)
}

pub fn wide_null(s: &Path) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    s.as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

pub fn find_substrate_dll() -> Result<PathBuf> {
    let cur = std::env::current_exe()?;
    let dir = cur.parent().context("missing exe dir")?;
    for cand in [
        dir.join("exp_substrate_sim.dll"),
        dir.parent()
            .map(|p| p.join("exp_substrate_sim.dll"))
            .unwrap_or_default(),
        dir.join("deps").join("exp_substrate_sim.dll"),
    ] {
        if cand.exists() {
            return Ok(cand);
        }
    }
    bail!(
        "could not locate exp_substrate_sim.dll next to {}",
        cur.display()
    )
}

pub fn find_reloc_worker_exe() -> Result<PathBuf> {
    let cur = std::env::current_exe()?;
    let dir = cur.parent().context("missing exe dir")?;
    for cand in [
        dir.join("exp-reloc-worker.exe"),
        dir.parent()
            .map(|p| p.join("exp-reloc-worker.exe"))
            .unwrap_or_default(),
    ] {
        if cand.exists() {
            return Ok(cand);
        }
    }
    bail!(
        "could not locate exp-reloc-worker.exe next to {}",
        cur.display()
    )
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelocCheckpointManifest {
    pub source_pid: u32,
    pub base_a: u64,
    pub size_of_image: u64,
    pub text_rva: u32,
    pub text_virtual_size: u32,
    pub text_blake3: [u8; 32],
    pub source_process_cookie: u32,
    pub source_per_boot_dll_cookie: u64,
    pub parked_rip_a: u64,
    pub parked_rsp: u64,
    pub context_bytes: Vec<u8>,
    pub stack_chunks: Vec<ChunkRef>,
    pub state_chunks: Vec<ChunkRef>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnwindRelocationStats {
    pub old_rip: u64,
    pub new_rip: u64,
    pub unwound_dll_frames: usize,
    pub return_addresses_relocated: usize,
    pub stack_canaries_rekeyed: usize,
    pub encoded_export_callbacks_relocated: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelocRestoreReport {
    pub destination_pid: u32,
    pub locked_noaccess_base_a: u64,
    pub base_a_verified_noaccess_before_and_after: bool,
    pub rebased_base_b: u64,
    pub base_shift_delta_signed: i64,
    pub text_blake3_verified_hex: String,
    pub source_dll_cookie: u64,
    pub destination_dll_cookie: u64,
    pub source_process_cookie: u32,
    pub destination_process_cookie: u32,
    pub unwind_stats: UnwindRelocationStats,
    pub canary_epilogues_verified: u32,
    pub decoy_expected_value: u64,
    pub decoy_observed_uncorrupted: u64,
    pub callback_output_val: u64,
    pub final_status_code: u64,
}

pub unsafe fn relocate_saved_stack_and_context_pdata(
    ctx: &mut CONTEXT,
    state: &mut RelocSharedState,
    base_a: u64,
    pe_b: &LoadedPeSummary,
    old_dll_cookie: u64,
    new_dll_cookie: u64,
    old_proc_cookie: u32,
) -> Result<UnwindRelocationStats> {
    let base_b = pe_b.base;
    let img_size = pe_b.size_of_image;
    let old_rip = ctx.Rip;
    if old_rip < base_a || old_rip >= base_a + img_size {
        bail!(
            "saved Rip 0x{old_rip:x} is not inside [Base_A 0x{base_a:x}, +0x{img_size:x})"
        );
    }
    let rip_rva = old_rip - base_a;
    let new_rip = base_b + rip_rva;
    let mut lookup_base = 0u64;
    let first_entry = RtlLookupFunctionEntry(new_rip, &mut lookup_base, null_mut());
    if first_entry.is_null() || lookup_base != base_b {
        bail!("no .pdata RUNTIME_FUNCTION entry found at rebased Rip 0x{new_rip:x}");
    }
    ctx.Rip = new_rip;

    let mut walk = AlignedContext(ctx.clone());
    let mut dll_frames = 0usize;
    let mut ret_relocs = 0usize;
    let mut canary_rekeys = 0usize;
    let stack_end = RELOC_STACK_BASE + (RELOC_STACK_BYTES as u64);

    for _ in 0..32 {
        let pc = walk.0.Rip;
        if pc < base_b || pc >= base_b + img_size {
            break;
        }
        let frame_low_rsp = walk.0.Rsp;
        let mut fn_base = 0u64;
        let entry = RtlLookupFunctionEntry(pc, &mut fn_base, null_mut());
        if entry.is_null() || fn_base != base_b {
            break;
        }
        dll_frames += 1;

        let mut handler_data: *mut c_void = null_mut();
        let mut establisher = 0u64;
        let _ = RtlVirtualUnwind(
            0,
            base_b,
            pc,
            entry,
            &mut walk.0,
            &mut handler_data,
            &mut establisher,
            null_mut(),
        );

        let frame_high_rsp = walk.0.Rsp;
        if frame_low_rsp >= RELOC_STACK_BASE
            && frame_high_rsp <= stack_end
            && frame_high_rsp > frame_low_rsp
        {
            let mut cursor = (frame_low_rsp + 7) & !7;
            while cursor + 16 <= frame_high_rsp {
                let m = read_volatile(cursor as *const u64);
                if m == (FRAME_CANARY_MAGIC ^ cursor) {
                    let c_slot = (cursor + 8) as *mut u64;
                    let c_val = read_volatile(c_slot);
                    let expected_old = old_dll_cookie ^ cursor.rotate_left(17);
                    if c_val != expected_old {
                        bail!("stack frame canary mismatch at 0x{cursor:x} before relocation");
                    }
                    let rekeyed = new_dll_cookie ^ cursor.rotate_left(17);
                    write_volatile(c_slot, rekeyed);
                    canary_rekeys += 1;
                }
                cursor += 8;
            }
        }

        let ret_slot_va = walk.0.Rsp.wrapping_sub(8);
        if ret_slot_va >= RELOC_STACK_BASE && ret_slot_va + 8 <= stack_end {
            let slot_val = read_volatile(ret_slot_va as *const u64);
            if slot_val == walk.0.Rip && slot_val >= base_a && slot_val < base_a + img_size {
                let ret_rva = slot_val - base_a;
                let relocated_ret = base_b + ret_rva;
                write_volatile(ret_slot_va as *mut u64, relocated_ret);
                walk.0.Rip = relocated_ret;
                ret_relocs += 1;
            }
        }
    }

    let raw_enc = read_volatile(&state.encoded_callback_ptr);
    let plain_a = decode_pointer_with_explicit_cookie(raw_enc, old_proc_cookie)?;
    if plain_a < base_a || plain_a >= base_a + img_size {
        bail!("decoded RtlEncodePointer callback 0x{plain_a:x} outside Base_A module");
    }
    let cb_rva = (plain_a - base_a) as u32;
    if !pe_b.exported_function_rvas.contains(&cb_rva) {
        bail!("callback RVA 0x{cb_rva:x} is not a verified PE export of exp_substrate_sim.dll");
    }
    let plain_b = base_b + (cb_rva as u64);
    let reencoded_b = RtlEncodePointer(plain_b as usize as *mut c_void) as usize as u64;
    write_volatile(&mut state.encoded_callback_ptr, reencoded_b);
    write_volatile(&mut state.active_base_on_resume, base_b);
    write_volatile(
        &mut state.longjmp_exit_fn_va,
        reloc_longjmp_exit as *const () as usize as u64,
    );

    Ok(UnwindRelocationStats {
        old_rip,
        new_rip,
        unwound_dll_frames: dll_frames,
        return_addresses_relocated: ret_relocs,
        stack_canaries_rekeyed: canary_rekeys,
        encoded_export_callbacks_relocated: 1,
    })
}

pub fn allocate_fixed_rw_region(base: u64, size: usize) -> Result<*mut u8> {
    let p = unsafe {
        VirtualAlloc(
            Some(base as usize as *const c_void),
            size,
            MEM_RESERVE | MEM_COMMIT,
            PAGE_READWRITE,
        )
    };
    if p.is_null() || (p as u64) != base {
        if !p.is_null() {
            unsafe {
                let _ = VirtualFree(p, 0, MEM_RELEASE);
            }
        }
        bail!("failed allocating fixed region at 0x{base:x} (size {size})");
    }
    Ok(p as *mut u8)
}

pub fn lock_old_base_noaccess(base_a: u64, size: usize) -> Result<*mut c_void> {
    let p = unsafe {
        VirtualAlloc(
            Some(base_a as usize as *const c_void),
            size,
            MEM_RESERVE | MEM_COMMIT,
            PAGE_NOACCESS,
        )
    };
    if p.is_null() || (p as u64) != base_a {
        if !p.is_null() {
            unsafe {
                let _ = VirtualFree(p, 0, MEM_RELEASE);
            }
        }
        bail!("failed locking old DLL Base_A 0x{base_a:x} as PAGE_NOACCESS");
    }
    Ok(p)
}

pub fn verify_range_is_noaccess(base_a: u64, size: usize) -> Result<bool> {
    let end = base_a.saturating_add(size as u64);
    let mut cur = base_a;
    while cur < end {
        let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
        let got = unsafe {
            VirtualQuery(
                Some(cur as usize as *const c_void),
                &mut mbi,
                std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
            )
        };
        if got == 0 {
            bail!("VirtualQuery(0x{cur:x}) failed");
        }
        if mbi.State != MEM_COMMIT || mbi.Protect != PAGE_NOACCESS {
            return Ok(false);
        }
        let region_end = (mbi.BaseAddress as u64).saturating_add(mbi.RegionSize as u64);
        if region_end <= cur {
            bail!("VirtualQuery non-advancing region at 0x{cur:x}");
        }
        cur = region_end;
    }
    Ok(true)
}

pub fn context_to_bytes(ctx: &CONTEXT) -> Vec<u8> {
    let sz = std::mem::size_of::<CONTEXT>();
    let mut out = vec![0u8; sz];
    unsafe {
        copy_nonoverlapping(ctx as *const CONTEXT as *const u8, out.as_mut_ptr(), sz);
    }
    out
}

pub fn context_from_bytes(bytes: &[u8]) -> Result<AlignedContext> {
    let sz = std::mem::size_of::<CONTEXT>();
    if bytes.len() != sz {
        bail!("CONTEXT byte length mismatch: got {}, expected {sz}", bytes.len());
    }
    let mut ac = AlignedContext(unsafe { std::mem::zeroed() });
    unsafe {
        copy_nonoverlapping(bytes.as_ptr(), &mut ac.0 as *mut CONTEXT as *mut u8, sz);
    }
    Ok(ac)
}

pub fn capture_suspended_thread_full_context(h_thread: *mut c_void) -> Result<AlignedContext> {
    let mut ac = AlignedContext(unsafe { std::mem::zeroed() });
    ac.0.ContextFlags = CONTEXT_FLAGS(CONTEXT_FULL_AMD64_RAW);
    let ok = unsafe { GetThreadContext(h_thread, &mut ac.0) };
    if ok == 0 {
        bail!("GetThreadContext(CONTEXT_FULL) failed");
    }
    Ok(ac)
}

pub fn open_and_suspend_thread(tid: u32) -> Result<*mut c_void> {
    let h = unsafe { OpenThread(THREAD_ALL_CONTEXT_ACCESS, 0, tid) };
    if h.is_null() {
        bail!("OpenThread({tid}) failed");
    }
    let sc = unsafe { SuspendThread(h) };
    if sc == u32::MAX {
        unsafe {
            let _ = CloseHandle(h);
        }
        bail!("SuspendThread({tid}) failed");
    }
    Ok(h)
}

fn wait_for_file(path: &Path, timeout: Duration) -> Result<Vec<u8>> {
    let start = Instant::now();
    loop {
        if path.exists() {
            if let Ok(b) = fs::read(path) {
                if !b.is_empty() {
                    return Ok(b);
                }
            }
        }
        if start.elapsed() > timeout {
            bail!("timed out waiting for {}", path.display());
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

pub fn run_base_shifted_substrate_relocation_pipeline(
    work_dir: &Path,
) -> Result<CapabilityReceipt<RelocRestoreReport>> {
    let started = Instant::now();
    fs::create_dir_all(work_dir)?;
    let store = ChunkStore::open(&work_dir.join("store"))?;
    let manifest_path = work_dir.join("reloc_ckpt.json");
    let ready_path = work_dir.join("source_parked.ready");
    let worker_exe = find_reloc_worker_exe()?;

    let mut src_child = Command::new(&worker_exe)
        .args([
            "capture-parked",
            store.root().to_str().unwrap(),
            manifest_path.to_str().unwrap(),
            ready_path.to_str().unwrap(),
        ])
        .spawn()
        .context("failed spawning exp-reloc-worker capture-parked")?;

    let _ = wait_for_file(&ready_path, Duration::from_secs(15))?;
    let manifest: RelocCheckpointManifest =
        serde_json::from_slice(&fs::read(&manifest_path)?)?;
    let src_pid = src_child.id();
    if manifest.source_pid != src_pid {
        let _ = src_child.kill();
        bail!(
            "manifest PID {} does not match spawned child PID {}",
            manifest.source_pid,
            src_pid
        );
    }

    let h_src = unsafe { OpenProcess(PROCESS_ALL_ACCESS, false, src_pid)? };
    terminate_and_confirm_dead(src_pid, h_src, 0xDEAD_BA5E, 5000)?;
    unsafe {
        let _ = windows::Win32::Foundation::CloseHandle(h_src);
    }
    let _ = src_child.wait();

    let report_path = work_dir.join("reloc_restore_report.json");
    let out = Command::new(&worker_exe)
        .args([
            "restore-base-shifted",
            store.root().to_str().unwrap(),
            manifest_path.to_str().unwrap(),
            report_path.to_str().unwrap(),
        ])
        .output()
        .context("failed spawning exp-reloc-worker restore-base-shifted")?;
    if !out.status.success() {
        bail!(
            "exp-reloc-worker restore-base-shifted failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let rep: RelocRestoreReport = serde_json::from_slice(&fs::read(&report_path)?)?;

    if rep.rebased_base_b == manifest.base_a {
        bail!("exp_substrate_sim.dll did not shift base address in PID_B");
    }
    if !rep.base_a_verified_noaccess_before_and_after {
        bail!("Base_A did not remain locked PAGE_NOACCESS throughout relocated execution");
    }
    if rep.unwind_stats.return_addresses_relocated < 4 || rep.unwind_stats.stack_canaries_rekeyed < 3
    {
        bail!(
            "expected >=4 relocated .pdata return addresses and >=3 rekeyed stack canaries, got {:?}",
            rep.unwind_stats
        );
    }
    if rep.canary_epilogues_verified != 3 || rep.final_status_code != 0 {
        bail!(
            "resumed base-shifted call stack failed epilogue/status checks: status=0x{:x}, canaries={}",
            rep.final_status_code,
            rep.canary_epilogues_verified
        );
    }
    if rep.decoy_observed_uncorrupted != rep.decoy_expected_value {
        bail!("decoy stack local inside [Base_A, Base_A+Size) was corrupted!");
    }

    let receipt = CapabilityReceipt {
        capability: "cross-boot-base-shifted-pdata-unwind-relocation".to_string(),
        status: FidelityStatus::Verified,
        source_pid: src_pid,
        source_terminated: true,
        destination_pids: vec![rep.destination_pid],
        elapsed_ms: started.elapsed().as_millis() as u64,
        unsupported_reasons: Vec::new(),
        fallbacks: Vec::new(),
        details: rep.clone(),
    };
    fs::write(
        work_dir.join("reloc_receipt.json"),
        serde_json::to_vec_pretty(&receipt)?,
    )?;
    Ok(receipt)
}

pub fn run_reloc_incompatible_text_hash_negative_test(work_dir: &Path) -> Result<bool> {
    fs::create_dir_all(work_dir)?;
    let store = ChunkStore::open(&work_dir.join("neg_store"))?;
    let manifest_path = work_dir.join("neg_ckpt.json");
    let ready_path = work_dir.join("neg.ready");
    let worker_exe = find_reloc_worker_exe()?;

    let mut src_child = Command::new(&worker_exe)
        .args([
            "capture-parked",
            store.root().to_str().unwrap(),
            manifest_path.to_str().unwrap(),
            ready_path.to_str().unwrap(),
        ])
        .spawn()?;
    let _ = wait_for_file(&ready_path, Duration::from_secs(15))?;
    let mut manifest: RelocCheckpointManifest =
        serde_json::from_slice(&fs::read(&manifest_path)?)?;
    let neg_pid = src_child.id();
    if manifest.source_pid != neg_pid {
        let _ = src_child.kill();
        bail!("negative test manifest PID mismatch");
    }
    let h_src = unsafe { OpenProcess(PROCESS_ALL_ACCESS, false, neg_pid)? };
    terminate_and_confirm_dead(neg_pid, h_src, 0xDEAD_BA5F, 5000)?;
    unsafe {
        let _ = windows::Win32::Foundation::CloseHandle(h_src);
    }
    let _ = src_child.wait();

    manifest.text_blake3[0] ^= 0xFF;
    fs::write(&manifest_path, serde_json::to_vec_pretty(&manifest)?)?;

    let rep_out = work_dir.join("neg_restore.json");
    let out = Command::new(&worker_exe)
        .args([
            "restore-base-shifted",
            store.root().to_str().unwrap(),
            manifest_path.to_str().unwrap(),
            rep_out.to_str().unwrap(),
        ])
        .output()?;
    let stderr = String::from_utf8_lossy(&out.stderr);
    Ok(!out.status.success() && stderr.contains("INCOMPATIBLE_SUBSTRATE_TEXT_HASH"))
}

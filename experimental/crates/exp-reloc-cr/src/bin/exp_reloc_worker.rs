use anyhow::{bail, Result};
use exp_common::{hex_encode, ChunkStore};
use exp_reloc_cr::{
    allocate_fixed_rw_region, capture_suspended_thread_full_context, context_from_bytes,
    context_to_bytes, find_substrate_dll, inspect_loaded_pe_module, lock_old_base_noaccess,
    lookup_dll_proc, open_and_suspend_thread, query_current_process_cookie,
    reloc_arm_carrier_and_wait, reloc_enter_on_custom_stack, reloc_longjmp_exit,
    relocate_saved_stack_and_context_pdata, verify_range_is_noaccess, wide_null, CloseHandle,
    FreeLibrary, LoadLibraryW, RelocCheckpointManifest, RelocRestoreReport, RelocSharedState,
    ResumeThread, RtlEncodePointer, SetThreadContext, RELOC_STACK_BASE, RELOC_STACK_BYTES,
    RELOC_STATE_BASE, RELOC_STATE_BYTES,
};
use std::ffi::c_void;
use std::fs;
use std::path::PathBuf;
use std::ptr::{copy_nonoverlapping, read_volatile, write_volatile};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;
use windows::Win32::System::Memory::{VirtualFree, MEM_RELEASE};

#[link(name = "kernel32")]
extern "system" {
    fn GetCurrentThreadId() -> u32;
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        bail!("usage: exp-reloc-worker <mode> ...");
    }

    match args[1].as_str() {
        "capture-parked" => {
            let store_dir = PathBuf::from(&args[2]);
            let manifest_out = PathBuf::from(&args[3]);
            let ready_out = PathBuf::from(&args[4]);

            let stack_ptr = allocate_fixed_rw_region(RELOC_STACK_BASE, RELOC_STACK_BYTES)?;
            let state_raw = allocate_fixed_rw_region(RELOC_STATE_BASE, RELOC_STATE_BYTES)?;
            let state = state_raw as *mut RelocSharedState;

            let dll_path = find_substrate_dll()?;
            let dll_w = wide_null(&dll_path);
            let h_dll = unsafe { LoadLibraryW(dll_w.as_ptr()) };
            if h_dll == 0 {
                bail!("LoadLibraryW({}) failed", dll_path.display());
            }

            let pe_a = unsafe { inspect_loaded_pe_module(h_dll as u64)? };
            let init_cookie_fn: unsafe extern "C" fn(u64) -> u64 = unsafe {
                std::mem::transmute(lookup_dll_proc(h_dll, "substrate_init_per_boot_cookie")?)
            };
            let dll_cookie_a = unsafe { init_cookie_fn(0xA11A_0001_5555_9999) };
            let proc_cookie_a = query_current_process_cookie()?;

            let cb_va = lookup_dll_proc(h_dll, "substrate_exported_transform")?;
            let encoded_cb =
                unsafe { RtlEncodePointer(cb_va as *mut c_void) as usize as u64 };
            let root_harness_va = lookup_dll_proc(h_dll, "substrate_root_harness")?;

            unsafe {
                std::ptr::write_bytes(state_raw, 0, RELOC_STATE_BYTES);
                write_volatile(
                    &mut (*state).longjmp_exit_fn_va,
                    reloc_longjmp_exit as *const () as usize as u64,
                );
                write_volatile(&mut (*state).recorded_base_a, pe_a.base);
                write_volatile(&mut (*state).active_base_on_resume, pe_a.base);
                write_volatile(&mut (*state).encoded_callback_ptr, encoded_cb);
            }

            let st_addr = state as usize;
            let stack_top = RELOC_STACK_BASE + (RELOC_STACK_BYTES as u64) - 0x40;
            let _worker = std::thread::spawn(move || unsafe {
                let st = st_addr as *mut RelocSharedState;
                let _ = reloc_enter_on_custom_stack(
                    &mut (*st).carrier_jmp_buf,
                    stack_top,
                    st,
                    root_harness_va,
                );
            });

            while unsafe { (*state).ready_to_capture.load(Ordering::Acquire) } == 0 {
                std::hint::spin_loop();
            }
            std::thread::sleep(Duration::from_millis(5));

            let parked_tid = unsafe { (*state).parked_tid.load(Ordering::Acquire) };
            let h_th = open_and_suspend_thread(parked_tid)?;
            let captured_ctx = capture_suspended_thread_full_context(h_th)?;

            let stack_slice =
                unsafe { std::slice::from_raw_parts(stack_ptr, RELOC_STACK_BYTES) };
            let state_slice =
                unsafe { std::slice::from_raw_parts(state_raw, RELOC_STATE_BYTES) };

            let store = ChunkStore::open(&store_dir)?;
            let (stack_chunks, _, _) = store.put_slice_dedup(stack_slice, None)?;
            let (state_chunks, _, _) = store.put_slice_dedup(state_slice, None)?;

            let manifest = RelocCheckpointManifest {
                source_pid: std::process::id(),
                base_a: pe_a.base,
                size_of_image: pe_a.size_of_image,
                text_rva: pe_a.text_rva,
                text_virtual_size: pe_a.text_virtual_size,
                text_blake3: pe_a.text_blake3,
                source_process_cookie: proc_cookie_a,
                source_per_boot_dll_cookie: dll_cookie_a,
                parked_rip_a: captured_ctx.0.Rip,
                parked_rsp: captured_ctx.0.Rsp,
                context_bytes: context_to_bytes(&captured_ctx.0),
                stack_chunks,
                state_chunks,
            };

            fs::write(&manifest_out, serde_json::to_vec_pretty(&manifest)?)?;
            fs::write(&ready_out, b"PARKED")?;
            unsafe {
                let _ = CloseHandle(h_th);
            }
            loop {
                std::thread::sleep(Duration::from_secs(1));
            }
        }
        "restore-base-shifted" => {
            let store_dir = PathBuf::from(&args[2]);
            let manifest_path = PathBuf::from(&args[3]);
            let report_out = PathBuf::from(&args[4]);

            let store = ChunkStore::open(&store_dir)?;
            let manifest: RelocCheckpointManifest =
                serde_json::from_slice(&fs::read(&manifest_path)?)?;

            let locked_base_a =
                lock_old_base_noaccess(manifest.base_a, manifest.size_of_image as usize)?;
            let noaccess_before =
                verify_range_is_noaccess(manifest.base_a, manifest.size_of_image as usize)?;
            if !noaccess_before {
                bail!("failed confirming Base_A PAGE_NOACCESS before LoadLibraryW");
            }

            let dll_path = find_substrate_dll()?;
            let dll_w = wide_null(&dll_path);
            let h_dll_b = unsafe { LoadLibraryW(dll_w.as_ptr()) };
            if h_dll_b == 0 {
                bail!("LoadLibraryW({}) failed in PID_B", dll_path.display());
            }
            let pe_b = unsafe { inspect_loaded_pe_module(h_dll_b as u64)? };
            if pe_b.base == manifest.base_a {
                bail!("Windows loader unexpectedly mapped DLL onto locked Base_A");
            }
            if pe_b.text_blake3 != manifest.text_blake3 {
                bail!(
                    "INCOMPATIBLE_SUBSTRATE_TEXT_HASH: expected {}, got {}",
                    hex_encode(&manifest.text_blake3),
                    hex_encode(&pe_b.text_blake3)
                );
            }

            let init_cookie_fn: unsafe extern "C" fn(u64) -> u64 = unsafe {
                std::mem::transmute(lookup_dll_proc(h_dll_b, "substrate_init_per_boot_cookie")?)
            };
            let mut dll_cookie_b = unsafe { init_cookie_fn(0xB22B_9999_7777_3333) };
            if dll_cookie_b == manifest.source_per_boot_dll_cookie {
                dll_cookie_b = unsafe { init_cookie_fn(0xC33C_DEAD_BEEF_1111) };
            }
            let proc_cookie_b = query_current_process_cookie()?;

            let stack_ptr = allocate_fixed_rw_region(RELOC_STACK_BASE, RELOC_STACK_BYTES)?;
            let state_raw = allocate_fixed_rw_region(RELOC_STATE_BASE, RELOC_STATE_BYTES)?;
            let saved_stack =
                store.materialize_verified(&manifest.stack_chunks, RELOC_STACK_BYTES)?;
            let saved_state =
                store.materialize_verified(&manifest.state_chunks, RELOC_STATE_BYTES)?;
            unsafe {
                copy_nonoverlapping(saved_stack.as_ptr(), stack_ptr, RELOC_STACK_BYTES);
                copy_nonoverlapping(saved_state.as_ptr(), state_raw, RELOC_STATE_BYTES);
            }

            let state = state_raw as *mut RelocSharedState;
            let mut restored_ctx = context_from_bytes(&manifest.context_bytes)?;
            let unwind_stats = unsafe {
                relocate_saved_stack_and_context_pdata(
                    &mut restored_ctx.0,
                    &mut *state,
                    manifest.base_a,
                    &pe_b,
                    manifest.source_per_boot_dll_cookie,
                    dll_cookie_b,
                    manifest.source_process_cookie,
                )?
            };

            let carrier_tid = AtomicU32::new(0);
            let armed_flag = AtomicU32::new(0);

            let resume_status: u64 = std::thread::scope(|s| -> Result<u64> {
                let tid_ref = &carrier_tid;
                let armed_ref = &armed_flag;
                let st_addr = state as usize;

                let jh = s.spawn(move || -> u64 {
                    unsafe {
                        let tid = GetCurrentThreadId();
                        tid_ref.store(tid, Ordering::Release);
                        let st = st_addr as *mut RelocSharedState;
                        reloc_arm_carrier_and_wait(
                            &mut (*st).carrier_jmp_buf,
                            armed_ref as *const AtomicU32,
                        )
                    }
                });

                while armed_flag.load(Ordering::Acquire) == 0 {
                    std::hint::spin_loop();
                }
                let tid = carrier_tid.load(Ordering::Acquire);
                let h_th = open_and_suspend_thread(tid)?;
                unsafe {
                    (*state).resume_gate.store(1, Ordering::Release);
                    if SetThreadContext(h_th, &restored_ctx.0) == 0 {
                        let _ = ResumeThread(h_th);
                        let _ = CloseHandle(h_th);
                        let _ = std::process::exit(97);
                    }
                    if ResumeThread(h_th) == u32::MAX {
                        let _ = CloseHandle(h_th);
                        let _ = std::process::exit(98);
                    }
                    let _ = CloseHandle(h_th);
                }

                let code = jh
                    .join()
                    .map_err(|_| anyhow::anyhow!("carrier thread panicked"))?;
                Ok(code)
            })?;

            let noaccess_after =
                verify_range_is_noaccess(manifest.base_a, manifest.size_of_image as usize)?;
            let rep = unsafe {
                RelocRestoreReport {
                    destination_pid: std::process::id(),
                    locked_noaccess_base_a: manifest.base_a,
                    base_a_verified_noaccess_before_and_after: noaccess_before && noaccess_after,
                    rebased_base_b: pe_b.base,
                    base_shift_delta_signed: (pe_b.base as i128 - manifest.base_a as i128) as i64,
                    text_blake3_verified_hex: hex_encode(&pe_b.text_blake3),
                    source_dll_cookie: manifest.source_per_boot_dll_cookie,
                    destination_dll_cookie: dll_cookie_b,
                    source_process_cookie: manifest.source_process_cookie,
                    destination_process_cookie: proc_cookie_b,
                    unwind_stats,
                    canary_epilogues_verified: read_volatile(&(*state).canary_checks_passed),
                    decoy_expected_value: read_volatile(&(*state).decoy_expected_value),
                    decoy_observed_uncorrupted: read_volatile(
                        &(*state).decoy_observed_after_resume,
                    ),
                    callback_output_val: read_volatile(&(*state).callback_output_val),
                    final_status_code: resume_status,
                }
            };

            fs::write(&report_out, serde_json::to_vec_pretty(&rep)?)?;

            unsafe {
                let _ = FreeLibrary(h_dll_b);
                let _ = VirtualFree(locked_base_a, 0, MEM_RELEASE);
                let _ = VirtualFree(stack_ptr as *mut c_void, 0, MEM_RELEASE);
                let _ = VirtualFree(state_raw as *mut c_void, 0, MEM_RELEASE);
            }
            Ok(())
        }
        other => bail!("unknown exp-reloc-worker mode: {other}"),
    }
}

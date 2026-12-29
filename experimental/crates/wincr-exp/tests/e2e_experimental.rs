use exp_common::FidelityStatus;
use exp_cuda_cr::{
    run_cuda_hibernation_and_delta_pipeline, run_cuda_shared_weight_fork_pipeline,
    run_cuda_va_collision_negative_test,
};
use exp_gui_cr::{
    run_gui_tampered_dib_negative_test, run_win32_gui_resurrection_and_fork_pipeline,
};
use exp_postcopy::{
    run_1gib_postcopy_lazy_migration_pipeline, run_postcopy_tampered_chunk_negative_test,
};
use exp_reloc_cr::{
    run_base_shifted_substrate_relocation_pipeline,
    run_reloc_incompatible_text_hash_negative_test,
};
use exp_rewind::{
    run_rewind_tampered_page_negative_test, run_time_travel_watchpoint_bisect_pipeline,
};
use exp_socket_handoff::{
    run_crash_surviving_zero_io_socket_escrow, run_direct_unproxied_iocp_tcb_handoff,
};
use wincr_exp::run_combined_cuda_speculative_tcp_synthesis;

#[test]
fn track1_cuda_vmm_zero_vram_hibernation_and_delta_cr() {
    let tmp = tempfile::tempdir().unwrap();
    let receipt = run_cuda_hibernation_and_delta_pipeline(tmp.path()).unwrap();
    assert_eq!(receipt.status, FidelityStatus::Verified);
    assert!(receipt.source_terminated);
    let d = receipt.details.expect("CUDA details expected");
    assert_eq!(d.nvidia_native_cu_checkpoint_rc, 801);
    assert!(d.exact_device_pointers_preserved);
    assert!(d.cpu_reference_digest_matched);
    assert!(d.vram_recovered_on_kill_bytes >= 8 * 1024 * 1024);
    assert!(d.delta_reused_weight_and_clean_chunks >= 120);
    assert_eq!(d.final_module_global_invocations, 12);
}

#[test]
fn track1_cuda_vmm_4way_shared_kmt_weight_fork_and_collision_gate() {
    let tmp = tempfile::tempdir().unwrap();
    let fork_rec = run_cuda_shared_weight_fork_pipeline(&tmp.path().join("fork"), 4).unwrap();
    assert_eq!(fork_rec.status, FidelityStatus::Verified);
    assert!(fork_rec.source_terminated);
    assert_eq!(fork_rec.destination_pids.len(), 4);
    let d = fork_rec.details.unwrap();
    assert_eq!(d.branch_count, 4);
    assert!(d.shared_kmt_handle != 0);
    assert!(d.vram_used_for_4_shared_branches_bytes < d.measured_unshared_4_branches_vram_bytes);
    assert!(d.physical_vram_saved_bytes >= 200 * 1024 * 1024);
    let mut digests = std::collections::HashSet::new();
    for b in &d.branches {
        assert!(b.cpu_reference_matched);
        digests.insert(b.state_blake3.clone());
    }
    assert_eq!(digests.len(), 4);

    let coll_rec = run_cuda_va_collision_negative_test(&tmp.path().join("coll")).unwrap();
    assert_eq!(coll_rec.status, FidelityStatus::Incompatible);
    assert!(coll_rec.details.unwrap().rejected_cleanly);
}

#[test]
fn track2_unproxied_live_tcp_tcb_iocp_class61_handoff() {
    let tmp = tempfile::tempdir().unwrap();
    let rec = run_direct_unproxied_iocp_tcb_handoff(tmp.path()).unwrap();
    assert_eq!(rec.status, FidelityStatus::Verified);
    assert!(rec.source_terminated);
    assert_ne!(rec.details.source_pid, rec.details.destination_pid);
    assert!(rec.details.exact_numeric_socket_preserved);
    assert!(rec.details.iocp_replaced_via_nt_class_61);
    assert!(rec.details.inflight_unread_kernel_frame_preserved);
    assert_eq!(
        rec.details.client_local_addr_before,
        rec.details.client_local_addr_after
    );
    assert_eq!(rec.details.total_frames_verified, 10);
}

#[test]
fn track2_crash_surviving_zero_io_socket_escrow() {
    let tmp = tempfile::tempdir().unwrap();
    let rec = run_crash_surviving_zero_io_socket_escrow(tmp.path()).unwrap();
    assert_eq!(rec.status, FidelityStatus::Verified);
    assert!(rec.source_terminated);
    assert_ne!(rec.details.crashed_pid, rec.details.replacement_pid);
    assert!(rec.details.exact_numeric_socket_preserved);
    assert!(rec.details.client_four_tuple_unbroken);
    assert_eq!(rec.details.frames_sent_while_server_dead, vec![4, 5]);
    assert_eq!(rec.details.total_frames_verified, 8);
}

#[test]
fn track3_dual_view_1gib_postcopy_lazy_migration_and_tamper_gate() {
    let tmp = tempfile::tempdir().unwrap();
    let rec = run_1gib_postcopy_lazy_migration_pipeline(&tmp.path().join("ok")).unwrap();
    assert_eq!(rec.status, FidelityStatus::Verified);
    assert_eq!(rec.details.virtual_arena_bytes, 1024 * 1024 * 1024);
    assert!(rec.details.resident_fraction_at_first_query < 0.03);
    assert!(rec.details.coalesced_concurrent_waits >= 1);
    assert!(rec.details.kernel_writefile_from_unfaulted_ok);
    assert_eq!(rec.details.integrity_failures, 0);

    let neg = run_postcopy_tampered_chunk_negative_test(&tmp.path().join("tamper")).unwrap();
    assert_eq!(neg.status, FidelityStatus::Incompatible);
    assert!(neg.details);
}

#[test]
fn track4_time_travel_hardware_watchpoint_bisect_and_live_repair() {
    let tmp = tempfile::tempdir().unwrap();
    let rec = run_time_travel_watchpoint_bisect_pipeline(&tmp.path().join("ok")).unwrap();
    assert_eq!(rec.status, FidelityStatus::Verified);
    assert_eq!(rec.details.crash_exit_code, 0xC000_0005);
    assert_eq!(rec.details.crash_epoch, 15);
    assert!(rec.details.static_bisect.probes_executed <= 4);
    assert_eq!(rec.details.static_bisect.last_good_ckpt, 10);
    assert_eq!(rec.details.static_bisect.first_bad_ckpt, 11);
    assert!(rec.details.hardware_watchpoint.benign_writes_skipped >= 2);
    assert!(rec.details.hardware_watchpoint.rva_offset_within_bug_fn <= 0x80);
    assert!(rec.details.counterfactual_repair.survived_former_crash_epoch);
    assert_eq!(rec.details.counterfactual_repair.completed_epoch, 20);
    assert_eq!(rec.details.counterfactual_repair.live_repairs_applied, 1);

    let neg_ok = run_rewind_tampered_page_negative_test(&tmp.path().join("neg")).unwrap();
    assert!(neg_ok);
}

#[test]
fn track5_win32_desktop_gui_resurrection_and_4way_fork() {
    let tmp = tempfile::tempdir().unwrap();
    let rec = run_win32_gui_resurrection_and_fork_pipeline(&tmp.path().join("ok")).unwrap();
    assert_eq!(rec.status, FidelityStatus::Verified);
    assert!(rec.source_terminated);
    assert!(rec.details.source_is_window_while_alive);
    assert!(!rec.details.source_is_window_after_terminate);
    assert!(rec.details.immediate_pixel_exact_match);
    assert_eq!(rec.details.queued_messages_replayed_count, 2);
    assert_eq!(rec.details.fork_branches_simultaneously_live, 4);
    assert_eq!(rec.details.fork_unique_real_hwnds, 4);
    assert_eq!(rec.details.fork_unique_post_divergence_digests, 4);

    let neg_ok = run_gui_tampered_dib_negative_test(&tmp.path().join("neg")).unwrap();
    assert!(neg_ok);
}

#[test]
fn track6_base_shifted_pdata_unwind_and_encoded_ptr_relocation() {
    let tmp = tempfile::tempdir().unwrap();
    let rec = run_base_shifted_substrate_relocation_pipeline(&tmp.path().join("ok")).unwrap();
    assert_eq!(rec.status, FidelityStatus::Verified);
    assert!(rec.source_terminated);
    assert_ne!(rec.details.locked_noaccess_base_a, rec.details.rebased_base_b);
    assert!(rec.details.base_a_verified_noaccess_before_and_after);
    assert!(rec.details.unwind_stats.return_addresses_relocated >= 4);
    assert_eq!(rec.details.canary_epilogues_verified, 3);
    assert_eq!(
        rec.details.decoy_expected_value,
        rec.details.decoy_observed_uncorrupted
    );
    assert_eq!(rec.details.final_status_code, 0);

    let neg_ok =
        run_reloc_incompatible_text_hash_negative_test(&tmp.path().join("neg")).unwrap();
    assert!(neg_ok);
}

#[test]
fn track7_flagship_combined_cuda_speculative_fork_and_live_tcp_promotion() {
    let tmp = tempfile::tempdir().unwrap();
    let rec = run_combined_cuda_speculative_tcp_synthesis(tmp.path()).unwrap();
    assert_eq!(rec.status, FidelityStatus::Verified);
    assert!(rec.source_terminated);
    let d = rec.details.expect("combined GPU TCP details expected");
    assert_eq!(d.speculative_branch_pids.len(), 3);
    assert_ne!(d.origin_pid, d.promoted_winner_pid);
    assert!(d.exact_numeric_socket_preserved);
    assert!(d.client_four_tuple_unbroken);
    assert_eq!(d.frames_buffered_while_all_gpu_servers_dead, vec![4, 5]);
    assert_eq!(d.total_tcp_gpu_frames_verified, 8);
    assert!(d.cpu_reference_matched);
}

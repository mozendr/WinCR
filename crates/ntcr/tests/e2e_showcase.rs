use ntcr::showcase::{format_showcase_table, run_showcase, ShowcaseSelection};
use std::path::PathBuf;

fn target_profile_dir() -> PathBuf {
    let exe = std::env::current_exe().unwrap();
    for dir in exe.ancestors().skip(1).take(6) {
        if dir.file_name().and_then(|n| n.to_str()) == Some("deps") {
            continue;
        }
        if dir.join("ntcr_runtime.dll").exists() {
            return dir.to_path_buf();
        }
    }
    exe.parent().unwrap().parent().unwrap().to_path_buf()
}

#[test]
fn practical_impact_showcase_cli_benchmarks_end_to_end() {
    let dir = target_profile_dir();
    assert!(dir.join("ntcr_runtime.dll").exists());
    assert!(dir.join("ntcr-spot-sim.exe").exists());
    assert!(dir.join("ntcr-stateful-agent.exe").exists());

    let rep = run_showcase(ShowcaseSelection::All).unwrap();
    let rendered = format_showcase_table(&rep);
    println!("{rendered}");
    assert!(rendered.contains("WinCR Benchmark Suite"));

    let hosted_vm = std::env::var_os("GITHUB_ACTIONS").is_some();
    let min_py_speedup = if hosted_vm { 1.2 } else { 1.5 };
    let min_node_speedup = if hosted_vm { 1.2 } else { 3.0 };
    let min_spot_speedup = if hosted_vm { 1.5 } else { 2.5 };

    let py = rep.python_cow_pool.unwrap();
    assert!(py.all_outputs_verified);
    assert!(
        py.wall_clock_speedup_x > min_py_speedup,
        "expected Python COW fork speedup > {min_py_speedup}x, got {py:?}"
    );
    assert!(
        py.private_data_ram_reduction_x > 2.5 && py.private_data_ram_saved_mib > 350.0,
        "expected >2.5x private RAM reduction and >350 MiB saved, got {py:?}"
    );

    let nd = rep.nodejs_snapstart.unwrap();
    assert!(nd.v8_state_and_jit_verified);
    assert_ne!(nd.original_pid, nd.restored_pid);
    assert!(
        nd.cold_start_speedup_x > min_node_speedup,
        "expected Node.js v22 SnapStart speedup > {min_node_speedup}x, got {nd:?}"
    );

    let sp = rep.spot_recovery.unwrap();
    assert!(sp.bitwise_identical_to_uninterrupted);
    assert!(
        sp.incremental_size_reduction_x > 12.0,
        "expected >12x incremental checkpoint compression, got {sp:?}"
    );
    assert!(
        sp.recovery_speedup_x > min_spot_speedup,
        "expected >{min_spot_speedup}x Spot crash recovery speedup, got {sp:?}"
    );

    let ag = rep.agent_guard.unwrap();
    assert_eq!(ag.production_config_bytes_corrupted, 0);
    assert_eq!(ag.cold_starts_across_rollback, 1);
    assert!(ag.counterfactual_replay_cured);
    assert_eq!(ag.mcts_winning_world_committed, "world-sandboxed-overlay");
}

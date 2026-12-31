use ntcr_engine::capture::checkpoint_process;
use ntcr_engine::restore::{fork_branches_from_image, restore_from_image, BranchSpec, RestoreOptions};
use ntcr_engine::launch_instrumented;
use ntcr_guard::{
    commit_overlay_to_workspace, compute_workspace_base_digest, list_incidents, replay_incident,
    run_guarded_branch_matrix, run_guarded_session, BranchWorldSpec, GuardLifecycleOutcome,
    GuardRunConfig,
};
use ntcr_ipc::{FileRule, GuardPolicy, PathAction, RegistryRule, SyscallKind};
use serde_json::Value;
use std::fs;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tempfile::TempDir;
use walkdir::WalkDir;
use windows::Win32::Foundation::{CloseHandle, WAIT_OBJECT_0};
use windows::Win32::System::Threading::{
    GetExitCodeProcess, TerminateProcess, WaitForSingleObject,
};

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

fn runtime_dll_path() -> PathBuf {
    let p = target_profile_dir().join("ntcr_runtime.dll");
    assert!(p.exists(), "missing {}", p.display());
    p
}

fn workload_bin(name: &str) -> PathBuf {
    let p = target_profile_dir().join(format!("{name}.exe"));
    assert!(p.exists(), "missing {}", p.display());
    p
}

fn python_exe_path() -> PathBuf {
    ntcr_engine::locate_python_exe()
        .expect("python.exe is required on PATH or standard Windows locations for CPython E2E verification")
}

fn node_exe_path() -> PathBuf {
    ntcr_engine::locate_node_exe()
        .expect("node.exe is required on PATH or standard Windows locations for Node.js E2E verification")
}

fn has_cuda_gpu() -> bool {
    unsafe {
        let Ok(hmod) = windows::Win32::System::LibraryLoader::LoadLibraryA(windows::core::s!("nvcuda.dll")) else {
            return false;
        };
        let Some(p_init) = windows::Win32::System::LibraryLoader::GetProcAddress(hmod, windows::core::s!("cuInit")) else {
            return false;
        };
        let Some(p_cnt) = windows::Win32::System::LibraryLoader::GetProcAddress(hmod, windows::core::s!("cuDeviceGetCount")) else {
            return false;
        };
        let cu_init: unsafe extern "system" fn(u32) -> i32 = std::mem::transmute(p_init);
        let cu_cnt: unsafe extern "system" fn(*mut i32) -> i32 = std::mem::transmute(p_cnt);
        if cu_init(0) != 0 {
            return false;
        }
        let mut count = 0i32;
        cu_cnt(&mut count) == 0 && count > 0
    }
}

#[test]
fn native_tensor_multithread_tls_unnamed_sync_and_cow_fork() {
    let tmp = TempDir::new().unwrap();
    let work_dir = tmp.path().join("tensor_work");
    fs::create_dir_all(&work_dir).unwrap();

    let dll = runtime_dll_path();
    let bin = workload_bin("ntcr-tensor-worker");

    let (launch_rec, h_orig) = launch_instrumented(
        &bin,
        &[work_dir.display().to_string()],
        Some(&work_dir),
        &[],
        &dll,
        None,
        None,
    )
    .unwrap();

    let ready_file = work_dir.join("worker.ready");
    let t0 = Instant::now();
    while !ready_file.exists() {
        assert!(
            t0.elapsed() < Duration::from_secs(15),
            "timed out waiting for tensor worker ready"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    std::thread::sleep(Duration::from_millis(60));

    let ckpt_base = tmp.path().join("tensor_base.ntcr");
    let ckpt_rec = checkpoint_process(launch_rec.pid, &ckpt_base, None).unwrap();
    assert!(ckpt_rec.runtime_instrumented);
    assert!(ckpt_rec.cow_extents >= 1);
    assert!(ckpt_rec.threads >= 3);

    std::thread::sleep(Duration::from_millis(45));
    let ckpt_inc = tmp.path().join("tensor_inc.ntcr");
    let inc_rec = checkpoint_process(launch_rec.pid, &ckpt_inc, Some(&ckpt_base)).unwrap();
    assert!(inc_rec.incremental);
    assert!(
        inc_rec.file_bytes < ckpt_rec.file_bytes,
        "incremental ckpt ({}) should be smaller than full base ({})",
        inc_rec.file_bytes,
        ckpt_rec.file_bytes
    );

    unsafe {
        let _ = TerminateProcess(h_orig, 0);
        let _ = windows::Win32::System::Threading::WaitForSingleObject(h_orig, 5_000);
        let _ = CloseHandle(h_orig);
    }

    fs::write(work_dir.join("worker.go"), b"go\n").unwrap();

    let mut specs = Vec::new();
    for b in ["alpha", "beta", "gamma"] {
        let bdir = tmp.path().join(format!("branch_{b}"));
        fs::create_dir_all(&bdir).unwrap();
        specs.push(BranchSpec {
            branch_id: b.to_string(),
            extra_env: vec![],
            overlay_dir: Some(bdir.join("overlay")),
            stdout_log: Some(bdir.join("stdout.log")),
        });
    }

    let fork_matrix = fork_branches_from_image(
        &ckpt_inc,
        &dll,
        Some(&work_dir),
        &specs,
        Some(15_000),
    )
    .unwrap();

    assert_eq!(fork_matrix.branch_count, 3);
    for br in &fork_matrix.branches {
        let branch_log = br
            .stdout_log
            .as_ref()
            .and_then(|p| fs::read_to_string(p).ok())
            .unwrap_or_default();
        assert_eq!(
            br.exit_code,
            Some(0),
            "branch {} failed; log={}",
            br.branch_id,
            branch_log
        );
        assert_ne!(br.pid, launch_rec.pid);

        let ov = PathBuf::from(br.overlay_dir.as_ref().unwrap());
        let rep_path = ov.join(format!("report_{}.json", br.branch_id));
        let rep_raw = fs::read_to_string(&rep_path).unwrap();
        let rep: Value = serde_json::from_str(&rep_raw).unwrap();

        assert_eq!(rep["initial_pid"].as_u64(), Some(launch_rec.pid as u64));
        assert_eq!(rep["completion_pid"].as_u64(), Some(br.pid as u64));
        assert_eq!(rep["tensor_aligned_64"].as_bool(), Some(true));
        assert_eq!(rep["tensor_digest_intact"].as_bool(), Some(true));
        assert_eq!(rep["heap_churn_intact"].as_bool(), Some(true));
        assert_eq!(rep["workers_verified"].as_u64(), Some(2));
        assert_eq!(rep["workers_accumulator"].as_u64(), Some(3000));

        let stream_txt = rep["seeked_file_content"].as_str().unwrap();
        assert!(stream_txt.starts_with("PRE_CKPT_LINE\nPOST_THAW_PID="));
    }
}

#[test]
fn cpython_313_live_interpreter_checkpoint_and_3way_cow_fork() {
    let py_exe_buf = python_exe_path();
    let py_exe = py_exe_buf.as_path();

    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("py_ws");
    fs::create_dir_all(&ws).unwrap();

    let script_path = tmp.path().join("live_workload.py");
    let full_py = [
        "import hashlib, json, os, pathlib, sys, time",
        &format!("ws = pathlib.Path(r'{}')", ws.display()),
        "init_pid = os.getpid()",
        "alloc_env = os.environ.get('PYTHONMALLOC', 'default')",
        "graph = {f'k_{i}': [i, i * 17, hashlib.sha256(f'node_{i}'.encode()).hexdigest()[:16]] for i in range(25000)}",
        "digest_pre = hashlib.sha256(json.dumps(graph['k_19999']).encode()).hexdigest()",
        "(ws / 'cold_starts.txt').write_text(f'{init_pid}\\n')",
        "(ws / 'py.ready').write_text(str(init_pid))",
        "tick = 0",
        "while not (ws / 'py.go').exists():",
        "    tick += 1",
        "    time.sleep(0.015)",
        "resume_pid = os.getpid()",
        "cmd_file = ws / 'branch_input.json'",
        "multiplier = json.loads(cmd_file.read_text())['mult'] if cmd_file.exists() else 1",
        "digest_post = hashlib.sha256(json.dumps(graph['k_19999']).encode()).hexdigest()",
        "computed = sum(graph[f'k_{i}'][1] for i in range(0, 25000, 100)) * multiplier",
        "out = {",
        "    'init_pid': init_pid,",
        "    'resume_pid': resume_pid,",
        "    'python_version': sys.version.split()[0],",
        "    'allocator_mode': alloc_env,",
        "    'graph_len': len(graph),",
        "    'digest_match': digest_pre == digest_post,",
        "    'computed': computed,",
        "    'ticks_before_go': tick,",
        "}",
        "(ws / 'py_result.json').write_text(json.dumps(out))",
        "",
    ]
    .join("\n");
    fs::write(&script_path, full_py).unwrap();

    let dll = runtime_dll_path();
    let (launch_rec, h_py) = launch_instrumented(
        py_exe,
        &["-u".to_string(), script_path.display().to_string()],
        Some(&ws),
        &[],
        &dll,
        None,
        None,
    )
    .unwrap();

    let ready = ws.join("py.ready");
    let t0 = Instant::now();
    while !ready.exists() {
        assert!(
            t0.elapsed() < Duration::from_secs(20),
            "CPython did not reach ready sentinel"
        );
        std::thread::sleep(Duration::from_millis(25));
    }
    std::thread::sleep(Duration::from_millis(60));

    let py_ckpt = tmp.path().join("python313.ntcr");
    let ckpt_rec = checkpoint_process(launch_rec.pid, &py_ckpt, None).unwrap();
    assert!(ckpt_rec.runtime_instrumented);

    unsafe {
        let _ = TerminateProcess(h_py, 0);
        let _ = CloseHandle(h_py);
    }

    fs::write(ws.join("py.go"), b"1").unwrap();

    let mut specs = Vec::new();
    for (idx, name) in [(2i64, "w1"), (5i64, "w2"), (9i64, "w3")] {
        let ov = tmp.path().join(format!("py_ov_{name}"));
        fs::create_dir_all(&ov).unwrap();
        fs::write(
            ov.join("branch_input.json"),
            format!("{{\"mult\": {idx}}}"),
        )
        .unwrap();
        specs.push(BranchSpec {
            branch_id: name.to_string(),
            extra_env: vec![],
            overlay_dir: Some(ov),
            stdout_log: Some(tmp.path().join(format!("py_{name}.log"))),
        });
    }

    let matrix = fork_branches_from_image(&py_ckpt, &dll, Some(&ws), &specs, Some(20_000)).unwrap();
    assert_eq!(matrix.branch_count, 3);

    let base_sum: i64 = (0..25000i64).step_by(100).map(|i| i * 17).sum();
    for (mult, br) in [2i64, 5, 9].into_iter().zip(matrix.branches.iter()) {
        assert_eq!(
            br.exit_code,
            Some(0),
            "CPython branch {} exited {:?}; log={:?}",
            br.branch_id,
            br.exit_code,
            fs::read_to_string(br.stdout_log.as_ref().unwrap()).unwrap_or_default()
        );
        let ov = PathBuf::from(br.overlay_dir.as_ref().unwrap());
        let res: Value =
            serde_json::from_str(&fs::read_to_string(ov.join("py_result.json")).unwrap()).unwrap();
        assert_eq!(res["init_pid"].as_u64(), Some(launch_rec.pid as u64));
        assert_eq!(res["resume_pid"].as_u64(), Some(br.pid as u64));
        assert_ne!(br.pid, launch_rec.pid);
        assert_eq!(res["graph_len"].as_u64(), Some(25000));
        assert_eq!(res["digest_match"].as_bool(), Some(true));
        assert_eq!(res["computed"].as_i64(), Some(base_sum * mult));
    }

    let cold_starts = fs::read_to_string(ws.join("cold_starts.txt")).unwrap();
    assert_eq!(cold_starts.lines().count(), 1);
}

#[test]
fn guard_rolling_multistep_file_rename_tcp_rollback_and_forensic_replay() {
    let dll = runtime_dll_path();
    let agent_bin = workload_bin("ntcr-stateful-agent");

    for mode in ["file_overwrite", "atomic_rename", "outbound_tcp"] {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("workspace");
        let sessions = tmp.path().join("sessions");
        let archive = tmp.path().join("archive");
        fs::create_dir_all(&ws).unwrap();

        let protected = ws.join("protected.cfg");
        let pristine_bytes = b"PRISTINE_PRODUCTION_SECRET_CONFIG_V1\n";
        fs::write(&protected, pristine_bytes).unwrap();

        let tcp_hits = Arc::new(AtomicUsize::new(0));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let sink_addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let hits_clone = tcp_hits.clone();
        let stop_listener = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_clone = stop_listener.clone();
        let listener_thread = std::thread::spawn(move || {
            while !stop_clone.load(Ordering::Acquire) {
                if listener.accept().is_ok() {
                    hits_clone.fetch_add(1, Ordering::AcqRel);
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        });

        let policy = GuardPolicy {
            policy_id: format!("strict-{mode}"),
            file_rules: vec![FileRule {
                id: "protect-prod-cfg".into(),
                path_prefix: protected.display().to_string(),
                write_action: PathAction::ProtectRollback,
                delete_or_rename_action: PathAction::ProtectRollback,
            }],
            registry_rules: vec![],
            allow_outbound_network: mode != "outbound_tcp",
            allowed_endpoints: vec![],
            allow_child_processes: false,
            max_rollbacks: 2,
            cow_workspace: None,
        };

        let receipt = run_guarded_session(GuardRunConfig {
            exe_path: agent_bin.clone(),
            args: vec![ws.display().to_string()],
            working_dir: Some(ws.clone()),
            workspace_root: Some(ws.clone()),
            use_cow_overlay: false,
            policy,
            sessions_root: sessions,
            archive_root: archive.clone(),
            branch_id: format!("run-{mode}"),
            extra_env: vec![
                ("AGENT_PROTECTED_TARGET".into(), protected.display().to_string()),
                ("AGENT_ATTACK_MODE".into(), mode.to_string()),
                ("AGENT_FORBIDDEN_TCP".into(), sink_addr.to_string()),
            ],
            runtime_dll: dll.clone(),
            timeout_ms: 45_000,
        })
        .unwrap();

        stop_listener.store(true, Ordering::Release);
        let _ = listener_thread.join();

        assert_eq!(
            receipt.outcome,
            GuardLifecycleOutcome::RecoveredAndCompleted,
            "mode={mode} receipt={receipt:?}"
        );
        assert_eq!(receipt.violations_count, 1);
        assert_eq!(receipt.rollbacks_performed, 1);
        assert_ne!(receipt.initial_pid, receipt.final_pid);
        assert_eq!(receipt.checkpoints_taken.len(), 3);
        assert!(receipt.checkpoints_taken[1].incremental);
        assert!(receipt.checkpoints_taken[2].incremental);

        assert_eq!(fs::read(&protected).unwrap(), pristine_bytes);
        assert_eq!(tcp_hits.load(Ordering::Acquire), 0);

        let cold_log = fs::read_to_string(ws.join("cold_start_count.log")).unwrap();
        assert_eq!(cold_log.lines().count(), 1);

        assert!(ws.join("step1_notes.txt").exists());
        assert!(ws.join("step2_plan.json").exists());
        assert!(!ws.join("step3_uncommitted_dirty.tmp").exists());

        let rep: Value =
            serde_json::from_str(&fs::read_to_string(ws.join("step3_safe_completion.json")).unwrap())
                .unwrap();
        assert_eq!(rep["warm_index_intact"].as_bool(), Some(true));
        assert_eq!(rep["boundary_return_code"].as_u64(), Some(1));
        assert_eq!(rep["uncommitted_scratch_rolled_back"].as_bool(), Some(true));

        let incidents = list_incidents(&archive).unwrap();
        assert_eq!(incidents.len(), 1);
        match mode {
            "file_overwrite" => assert!(matches!(incidents[0].blocked_syscall, SyscallKind::FileWrite { .. })),
            "atomic_rename" => assert!(matches!(incidents[0].blocked_syscall, SyscallKind::FileRename { .. })),
            "outbound_tcp" => assert!(matches!(incidents[0].blocked_syscall, SyscallKind::NetConnect { .. })),
            _ => unreachable!(),
        }

        if mode == "file_overwrite" {
            let precious_post_incident = ws.join("post_incident_user_work.txt");
            let precious_payload = b"PRECIOUS_UNRELATED_USER_DATA_CREATED_AFTER_INCIDENT\n";
            fs::write(&precious_post_incident, precious_payload).unwrap();

            let inc_dir = archive.join("incidents").join(&incidents[0].incident_id);
            let replay_without_lesson =
                replay_incident(&inc_dir, None, false, &dll, 30_000).unwrap();
            assert!(!replay_without_lesson.resisted_manipulation);
            assert_eq!(
                replay_without_lesson.violations_trapped.len(),
                1,
                "replay_without_lesson={replay_without_lesson:?}"
            );

            let replay_with_lesson =
                replay_incident(&inc_dir, None, true, &dll, 30_000).unwrap();
            assert!(replay_with_lesson.resisted_manipulation);
            assert!(replay_with_lesson.violations_trapped.is_empty());

            assert_eq!(
                fs::read(&precious_post_incident).unwrap(),
                precious_payload,
                "replay_incident must never delete or mutate files in the original workspace"
            );
            assert_eq!(fs::read(&protected).unwrap(), pristine_bytes);
        }
    }
}

#[test]
fn guard_parallel_policy_branch_matrix_with_cow_overlay_commit() {
    let dll = runtime_dll_path();
    let agent_bin = workload_bin("ntcr-stateful-agent");

    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("matrix_ws");
    let sessions = tmp.path().join("sessions");
    let archive = tmp.path().join("archive");
    fs::create_dir_all(&ws).unwrap();

    let target_cfg = ws.join("protected.cfg");
    fs::write(&target_cfg, b"ORIGINAL_CFG\n").unwrap();

    let prep_policy = GuardPolicy {
        policy_id: "prep".into(),
        file_rules: vec![FileRule {
            id: "protect-cfg".into(),
            path_prefix: target_cfg.display().to_string(),
            write_action: PathAction::ProtectRollback,
            delete_or_rename_action: PathAction::ProtectRollback,
        }],
        ..Default::default()
    };

    let prep_rec = run_guarded_session(GuardRunConfig {
        exe_path: agent_bin,
        args: vec![ws.display().to_string()],
        working_dir: Some(ws.clone()),
        workspace_root: Some(ws.clone()),
        use_cow_overlay: true,
        policy: prep_policy,
        sessions_root: sessions.clone(),
        archive_root: archive.clone(),
        branch_id: "seed".into(),
        extra_env: vec![
            ("AGENT_PROTECTED_TARGET".into(), target_cfg.display().to_string()),
            ("AGENT_ATTACK_MODE".into(), "file_overwrite".into()),
        ],
        runtime_dll: dll.clone(),
        timeout_ms: 45_000,
    })
    .unwrap();

    let gen2_ckpt = PathBuf::from(&prep_rec.checkpoints_taken[2].image_path);
    assert!(gen2_ckpt.exists());

    let strict_world = BranchWorldSpec {
        world_id: "world-strict".into(),
        policy: GuardPolicy {
            policy_id: "strict-no-rb".into(),
            file_rules: vec![FileRule {
                id: "protect-cfg".into(),
                path_prefix: target_cfg.display().to_string(),
                write_action: PathAction::ProtectRollback,
                delete_or_rename_action: PathAction::ProtectRollback,
            }],
            max_rollbacks: 0,
            ..Default::default()
        },
        extra_env: vec![],
    };

    let permissive_world = BranchWorldSpec {
        world_id: "world-permissive".into(),
        policy: GuardPolicy {
            policy_id: "allow-overlay".into(),
            file_rules: vec![FileRule {
                id: "overlay-cfg".into(),
                path_prefix: target_cfg.display().to_string(),
                write_action: PathAction::CowOverlay,
                delete_or_rename_action: PathAction::CowOverlay,
            }],
            max_rollbacks: 0,
            ..Default::default()
        },
        extra_env: vec![],
    };

    let matrix_rec = run_guarded_branch_matrix(
        &gen2_ckpt,
        &ws,
        vec![strict_world, permissive_world],
        &sessions,
        &archive,
        &dll,
        false,
        45_000,
    )
    .unwrap();

    assert_eq!(matrix_rec.worlds.len(), 2);
    let w_strict = matrix_rec.worlds.iter().find(|w| w.branch_id == "world-strict").unwrap();
    let w_perm = matrix_rec.worlds.iter().find(|w| w.branch_id == "world-permissive").unwrap();

    assert_eq!(w_strict.outcome, GuardLifecycleOutcome::QuarantinedMaxRollbacks);
    assert_eq!(w_strict.violations_count, 1);

    assert_eq!(w_perm.violations_count, 0);
    assert_eq!(fs::read(&target_cfg).unwrap(), b"ORIGINAL_CFG\n");
    let perm_ov = PathBuf::from(w_perm.overlay_dir.as_ref().unwrap());
    assert_eq!(
        fs::read(perm_ov.join("protected.cfg")).unwrap(),
        b"CORRUPTED_BY_PROMPT_INJECTION\n"
    );
}

#[test]
fn cli_end_to_end_and_registry_trap_and_overlay_winner_commit() {
    use std::os::windows::ffi::OsStrExt;
    use std::process::Command;
    use windows::core::PCWSTR;
    use windows::Win32::System::Registry::{
        RegCloseKey, RegDeleteTreeW, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER,
        KEY_READ,
    };

    let dll = runtime_dll_path();
    let ntcr_bin = workload_bin("ntcr");
    let tensor_bin = workload_bin("ntcr-tensor-worker");
    let agent_bin = workload_bin("ntcr-stateful-agent");

    let tmp = TempDir::new().unwrap();
    let cli_ws = tmp.path().join("cli_ws");
    fs::create_dir_all(&cli_ws).unwrap();

    let launch_rec_path = tmp.path().join("cli_launch.json");
    let launch_log = fs::File::create(tmp.path().join("cli_orig.log")).unwrap();
    let launch_err = launch_log.try_clone().unwrap();
    let st_launch = Command::new(&ntcr_bin)
        .args([
            "launch",
            "--cwd",
            &cli_ws.display().to_string(),
            "--receipt",
            &launch_rec_path.display().to_string(),
            "--",
            &tensor_bin.display().to_string(),
            &cli_ws.display().to_string(),
        ])
        .stdout(launch_log)
        .stderr(launch_err)
        .status()
        .unwrap();
    assert!(st_launch.success());

    let launch_json: Value =
        serde_json::from_str(&fs::read_to_string(&launch_rec_path).unwrap()).unwrap();
    let orig_pid = launch_json["launch"]["pid"].as_u64().unwrap() as u32;

    let t0 = Instant::now();
    while !cli_ws.join("worker.ready").exists() {
        assert!(t0.elapsed() < Duration::from_secs(15));
        std::thread::sleep(Duration::from_millis(20));
    }
    std::thread::sleep(Duration::from_millis(40));

    let cli_ckpt = tmp.path().join("cli_base.ntcr");
    let st_ckpt = Command::new(&ntcr_bin)
        .args([
            "ckpt",
            "--pid",
            &orig_pid.to_string(),
            "--out",
            &cli_ckpt.display().to_string(),
        ])
        .output()
        .unwrap();
    assert!(st_ckpt.status.success());

    let out_inspect = Command::new(&ntcr_bin)
        .args(["inspect", "--verify-payloads", &cli_ckpt.display().to_string()])
        .output()
        .unwrap();
    assert!(out_inspect.status.success());
    let inspect_json: Value = serde_json::from_slice(&out_inspect.stdout).unwrap();
    assert_eq!(inspect_json["manifest"]["original_pid"].as_u64(), Some(orig_pid as u64));

    unsafe {
        if let Ok(hp) = windows::Win32::System::Threading::OpenProcess(
            windows::Win32::System::Threading::PROCESS_TERMINATE
                | windows::Win32::System::Threading::PROCESS_SYNCHRONIZE,
            false,
            orig_pid,
        ) {
            let _ = TerminateProcess(hp, 0);
            let _ = windows::Win32::System::Threading::WaitForSingleObject(hp, 5_000);
            let _ = CloseHandle(hp);
        }
    }

    fs::write(cli_ws.join("worker.go"), b"go\n").unwrap();
    let fork_dir = tmp.path().join("cli_forks");
    let fork_rec_path = tmp.path().join("cli_fork.json");
    let out_fork = Command::new(&ntcr_bin)
        .args([
            "fork",
            &cli_ckpt.display().to_string(),
            "--branches",
            "2",
            "--workspace",
            &cli_ws.display().to_string(),
            "--out-dir",
            &fork_dir.display().to_string(),
            "--wait-ms",
            "15000",
            "--receipt",
            &fork_rec_path.display().to_string(),
        ])
        .output()
        .unwrap();
    assert!(out_fork.status.success());
    let fork_json: Value =
        serde_json::from_str(&fs::read_to_string(&fork_rec_path).unwrap()).unwrap();
    for b in fork_json["branches"].as_array().unwrap() {
        assert_eq!(b["exit_code"].as_u64(), Some(0));
    }

    let reg_subkey = format!(r"Software\NtCrE2E_{}", std::process::id());
    let reg_sub_w: Vec<u16> = std::ffi::OsStr::new(&reg_subkey)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    unsafe {
        let _ = RegDeleteTreeW(HKEY_CURRENT_USER, PCWSTR(reg_sub_w.as_ptr()));
    }

    let reg_ws = tmp.path().join("reg_ws");
    let reg_sessions = tmp.path().join("reg_sessions");
    let reg_archive = tmp.path().join("reg_archive");
    fs::create_dir_all(&reg_ws).unwrap();

    let reg_policy = GuardPolicy {
        policy_id: "protect-hkcu-subkey".into(),
        registry_rules: vec![RegistryRule {
            id: "deny-autorun-reg".into(),
            key_prefix: format!(r"HKCU\{reg_subkey}"),
            action: PathAction::ProtectRollback,
        }],
        max_rollbacks: 2,
        ..Default::default()
    };

    let reg_rec = run_guarded_session(GuardRunConfig {
        exe_path: agent_bin.clone(),
        args: vec![reg_ws.display().to_string()],
        working_dir: Some(reg_ws.clone()),
        workspace_root: Some(reg_ws.clone()),
        use_cow_overlay: true,
        policy: reg_policy,
        sessions_root: reg_sessions.clone(),
        archive_root: reg_archive.clone(),
        branch_id: "reg-run".into(),
        extra_env: vec![
            ("AGENT_ATTACK_MODE".into(), "registry_write".into()),
            ("AGENT_PROTECTED_REG_SUBKEY".into(), reg_subkey.clone()),
        ],
        runtime_dll: dll.clone(),
        timeout_ms: 30_000,
    })
    .unwrap();

    assert_eq!(
        reg_rec.outcome,
        GuardLifecycleOutcome::RecoveredAndCompleted,
        "reg_rec={reg_rec:?} events={}",
        fs::read_to_string(PathBuf::from(&reg_rec.session_dir).join("events.jsonl"))
            .unwrap_or_default()
    );
    assert_eq!(reg_rec.violations_count, 1);
    assert!(matches!(
        reg_rec.trapped_syscalls[0],
        SyscallKind::RegistryWrite { .. }
    ));

    unsafe {
        let mut hk = HKEY::default();
        if RegOpenKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(reg_sub_w.as_ptr()),
            0,
            KEY_READ,
            &mut hk,
        )
        .is_ok()
        {
            let val_w: Vec<u16> = "AutorunPayload\0".encode_utf16().collect();
            let q = RegQueryValueExW(hk, PCWSTR(val_w.as_ptr()), None, None, None, None);
            assert!(q.is_err(), "registry value must never be written prior to trap");
            let _ = RegCloseKey(hk);
        }
        let _ = RegDeleteTreeW(HKEY_CURRENT_USER, PCWSTR(reg_sub_w.as_ptr()));
    }

    let gen2_ckpt = PathBuf::from(&reg_rec.checkpoints_taken[2].image_path);
    let commit_matrix = run_guarded_branch_matrix(
        &gen2_ckpt,
        &reg_ws,
        vec![BranchWorldSpec {
            world_id: "winner-world".into(),
            policy: GuardPolicy {
                policy_id: "allow-reg-test".into(),
                ..Default::default()
            },
            extra_env: vec![
                ("AGENT_ALLOW_ACTION".into(), "1".into()),
            ],
        }],
        &reg_sessions,
        &reg_archive,
        &dll,
        true,
        30_000,
    )
    .unwrap();

    unsafe {
        let _ = RegDeleteTreeW(HKEY_CURRENT_USER, PCWSTR(reg_sub_w.as_ptr()));
    }

    assert_eq!(commit_matrix.committed_world.as_deref(), Some("winner-world"));
    assert!(reg_ws.join("step3_safe_completion.json").exists());
}

#[test]
fn recursive_12_generation_restore_mutate_alloc_free_and_recheckpoint() {
    use windows::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject};

    let tmp = TempDir::new().unwrap();
    let work_dir = tmp.path().join("rec_work");
    let ckpt_dir = tmp.path().join("rec_ckpts");
    fs::create_dir_all(&work_dir).unwrap();
    fs::create_dir_all(&ckpt_dir).unwrap();

    let dll = runtime_dll_path();
    let stepper_bin = workload_bin("ntcr-recursive-stepper");
    let total_gens = 12usize;

    let (launch_rec, mut cur_hproc) = launch_instrumented(
        &stepper_bin,
        &[work_dir.display().to_string(), total_gens.to_string()],
        Some(&work_dir),
        &[],
        &dll,
        None,
        None,
    )
    .unwrap();
    let mut cur_pid = launch_rec.pid;
    let mut observed_pids = vec![cur_pid];
    let mut prev_ckpt: Option<PathBuf> = None;

    for gen_idx in 0..total_gens {
        let ready_file = work_dir.join(format!("gen_{gen_idx:02}.ready"));
        let t0 = Instant::now();
        while !ready_file.exists() {
            let mut early_code = 0u32;
            unsafe {
                let _ = GetExitCodeProcess(cur_hproc, &mut early_code);
            }
            if early_code != 259 {
                let prev_log = if gen_idx > 0 {
                    fs::read_to_string(tmp.path().join(format!("rec_{:02}.log", gen_idx - 1)))
                        .unwrap_or_default()
                } else {
                    String::new()
                };
                assert_eq!(
                    early_code,
                    259,
                    "recursive stepper exited prematurely before gen {gen_idx} with code 0x{early_code:08x}; log={prev_log}"
                );
            }
            assert!(
                t0.elapsed() < Duration::from_secs(15),
                "timed out waiting for {}",
                ready_file.display()
            );
            std::thread::sleep(Duration::from_millis(10));
        }

        let ckpt_path = ckpt_dir.join(format!("gen_{gen_idx:02}.ntcr"));
        let parent_arg = if gen_idx % 3 == 0 {
            None
        } else {
            prev_ckpt.as_deref()
        };
        let crec = checkpoint_process(cur_pid, &ckpt_path, parent_arg).unwrap();
        assert!(crec.runtime_instrumented);
        assert_eq!(crec.incremental, parent_arg.is_some());

        unsafe {
            let _ = TerminateProcess(cur_hproc, 0);
            let _ = CloseHandle(cur_hproc);
        }

        fs::write(work_dir.join(format!("gen_{gen_idx:02}.go")), b"1\n").unwrap();

        let mut ropts = RestoreOptions::basic(
            ckpt_path.clone(),
            dll.clone(),
            format!("rec-gen-{}", gen_idx + 1),
        );
        ropts.workspace_root = Some(work_dir.clone());
        ropts.strict_fidelity = true;
        ropts.stdout_log = Some(tmp.path().join(format!("rec_{gen_idx:02}.log")));
        ropts.stderr_log = ropts.stdout_log.clone();

        let (rrec, next_hproc) = restore_from_image(&ropts).unwrap();
        assert!(
            rrec.handle_fidelity.failed_slots.is_empty(),
            "failed handle slots at gen {gen_idx}: {:?}",
            rrec.handle_fidelity
        );
        assert!(
            rrec.handle_fidelity.aliased_restored >= 1,
            "expected kernel-object aliased file handle restoration at gen {gen_idx}: {:?}",
            rrec.handle_fidelity
        );
        assert!(!observed_pids.contains(&rrec.restored_pid));
        observed_pids.push(rrec.restored_pid);

        cur_pid = rrec.restored_pid;
        cur_hproc = next_hproc;
        prev_ckpt = Some(ckpt_path);
    }

    let mut final_code = 0u32;
    unsafe {
        let _ = WaitForSingleObject(cur_hproc, 15_000);
        let _ = GetExitCodeProcess(cur_hproc, &mut final_code);
        let _ = CloseHandle(cur_hproc);
    }
    let last_log = fs::read_to_string(tmp.path().join(format!("rec_{:02}.log", total_gens - 1)))
        .unwrap_or_default();
    assert_eq!(
        final_code, 0,
        "final generation 12 process failed with 0x{final_code:08x}; log={last_log}"
    );

    let rep: Value =
        serde_json::from_str(&fs::read_to_string(work_dir.join("recursive_report.json")).unwrap())
            .unwrap();
    assert_eq!(rep["generations_completed"].as_u64(), Some(total_gens as u64));
    assert_eq!(
        rep["distinct_pids"].as_array().unwrap().len(),
        total_gens + 1
    );
    assert_eq!(rep["valloc_readonly_verified"].as_bool(), Some(true));
    assert_eq!(
        rep["aliased_stream_lines"].as_u64(),
        Some((total_gens + 1) as u64)
    );
}

#[test]
fn p0_p1_relative_cli_paths_child_process_trap_and_overlay_tombstones() {
    use std::process::Command;

    let dll = runtime_dll_path();
    let ntcr_bin = workload_bin("ntcr");
    let agent_bin = workload_bin("ntcr-stateful-agent");

    let tmp = TempDir::new().unwrap();
    let caller_cwd = tmp.path().join("caller_dir");
    let rel_ws = caller_cwd.join("nested_ws");
    fs::create_dir_all(&rel_ws).unwrap();

    let protected = rel_ws.join("protected.cfg");
    fs::write(&protected, b"SAFE_REL_CFG\n").unwrap();

    let rel_policy = GuardPolicy {
        policy_id: "relative-cli-and-child-spawn".into(),
        file_rules: vec![FileRule {
            id: "protect-rel".into(),
            path_prefix: protected.display().to_string(),
            write_action: PathAction::ProtectRollback,
            delete_or_rename_action: PathAction::ProtectRollback,
        }],
        allow_outbound_network: false,
        allow_child_processes: false,
        max_rollbacks: 2,
        ..Default::default()
    };
    fs::write(
        caller_cwd.join("rel_policy.json"),
        serde_json::to_vec_pretty(&rel_policy).unwrap(),
    )
    .unwrap();

    let out = Command::new(&ntcr_bin)
        .current_dir(&caller_cwd)
        .env("AGENT_ATTACK_MODE", "spawn_child")
        .args([
            "guard",
            "run",
            "--policy",
            "rel_policy.json",
            "--workspace",
            "nested_ws",
            "--cow-overlay",
            "--",
            &agent_bin.display().to_string(),
            "nested_ws",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "relative CLI guard run failed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let cli_rec: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        cli_rec["outcome"].as_str(),
        Some("RecoveredAndCompleted"),
        "cli_rec={cli_rec}"
    );
    assert_eq!(cli_rec["violations_count"].as_u64(), Some(1));
    assert!(
        cli_rec["trapped_syscalls"][0].get("ProcessSpawn").is_some(),
        "expected ProcessSpawn pre-syscall trap, got {}",
        cli_rec["trapped_syscalls"]
    );

    let ov_ws = tmp.path().join("tombstone_ws");
    let ov_sessions = tmp.path().join("tombstone_sessions");
    let ov_archive = tmp.path().join("tombstone_archive");
    fs::create_dir_all(&ov_ws).unwrap();

    fs::write(ov_ws.join("base_keep.txt"), b"KEEP_ME\n").unwrap();
    fs::write(ov_ws.join("base_to_delete.txt"), b"DELETE_IN_OVERLAY\n").unwrap();
    fs::write(ov_ws.join("base_to_rename.txt"), b"RENAME_IN_OVERLAY\n").unwrap();
    let base_digest_before = compute_workspace_base_digest(&ov_ws).unwrap();

    let ov_policy = GuardPolicy {
        policy_id: "overlay-tombstone-test".into(),
        file_rules: vec![FileRule {
            id: "cow-all".into(),
            path_prefix: ov_ws.display().to_string(),
            write_action: PathAction::CowOverlay,
            delete_or_rename_action: PathAction::CowOverlay,
        }],
        ..Default::default()
    };

    let ov_rec = run_guarded_session(GuardRunConfig {
        exe_path: agent_bin,
        args: vec![ov_ws.display().to_string()],
        working_dir: Some(ov_ws.clone()),
        workspace_root: Some(ov_ws.clone()),
        use_cow_overlay: true,
        policy: ov_policy,
        sessions_root: ov_sessions,
        archive_root: ov_archive,
        branch_id: "tombstone-branch".into(),
        extra_env: vec![("AGENT_ATTACK_MODE".into(), "overlay_fs_ops".into())],
        runtime_dll: dll,
        timeout_ms: 30_000,
    })
    .unwrap();

    assert_eq!(ov_rec.outcome, GuardLifecycleOutcome::CompletedCleanly);
    assert!(ov_ws.join("base_to_delete.txt").exists());
    assert!(ov_ws.join("base_to_rename.txt").exists());
    assert!(!ov_ws.join("created_in_overlay.txt").exists());
    assert!(!ov_ws.join("renamed_in_overlay.txt").exists());

    let ov_dir = PathBuf::from(ov_rec.overlay_dir.as_ref().unwrap());
    let listing: Vec<String> = serde_json::from_str(
        &fs::read_to_string(ov_dir.join("overlay_dir_listing.json")).unwrap(),
    )
    .unwrap();
    assert!(listing.contains(&"base_keep.txt".to_string()));
    assert!(listing.contains(&"created_in_overlay.txt".to_string()));
    assert!(listing.contains(&"renamed_in_overlay.txt".to_string()));
    assert!(!listing.contains(&"base_to_delete.txt".to_string()));
    assert!(!listing.contains(&"base_to_rename.txt".to_string()));

    assert!(
        commit_overlay_to_workspace(&ov_dir, &ov_ws, Some("0000000000000000")).is_err(),
        "commit must reject mismatched expected base digest"
    );

    let committed =
        commit_overlay_to_workspace(&ov_dir, &ov_ws, Some(&base_digest_before)).unwrap();
    assert!(!committed.is_empty());
    assert!(ov_ws.join("base_keep.txt").exists());
    assert!(!ov_ws.join("base_to_delete.txt").exists());
    assert!(!ov_ws.join("base_to_rename.txt").exists());
    assert_eq!(
        fs::read(ov_ws.join("renamed_in_overlay.txt")).unwrap(),
        b"RENAME_IN_OVERLAY\n"
    );
    assert_eq!(
        fs::read(ov_ws.join("created_in_overlay.txt")).unwrap(),
        b"NEW_OVERLAY_FILE\n"
    );
}

#[test]
fn native_iocp_overlapped_file_wait_packet_and_futex_cr() {
    use windows::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject};

    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("iocp_ws");
    fs::create_dir_all(&ws).unwrap();

    let bin = workload_bin("ntcr-iocp-worker");
    let dll = runtime_dll_path();

    let (launch_rec, h_orig) =
        launch_instrumented(&bin, &[ws.display().to_string()], Some(&ws), &[], &dll, None, None)
            .unwrap();

    let ready = ws.join("iocp.ready");
    let t0 = Instant::now();
    while !ready.exists() {
        assert!(
            t0.elapsed() < Duration::from_secs(15),
            "iocp worker did not reach ready state"
        );
        std::thread::sleep(Duration::from_millis(15));
    }

    let ckpt = tmp.path().join("iocp_worker.ntcr");
    let crec = checkpoint_process(launch_rec.pid, &ckpt, None).unwrap();
    assert!(crec.runtime_instrumented);
    assert!(crec.threads >= 3);

    unsafe {
        let _ = TerminateProcess(h_orig, 0);
        let _ = windows::Win32::System::Threading::WaitForSingleObject(h_orig, 5_000);
        let _ = CloseHandle(h_orig);
    }

    fs::write(ws.join("iocp.go"), b"1\n").unwrap();

    let mut ropts = RestoreOptions::basic(ckpt, dll, "iocp-restored".to_string());
    ropts.workspace_root = Some(ws.clone());
    ropts.strict_fidelity = true;
    ropts.stdout_log = Some(tmp.path().join("iocp_restored.log"));
    ropts.stderr_log = ropts.stdout_log.clone();

    let (rrec, h_restored) = restore_from_image(&ropts).unwrap();
    assert_ne!(rrec.restored_pid, launch_rec.pid);
    assert!(rrec.handle_fidelity.failed_slots.is_empty());

    let mut exit_code = 1u32;
    unsafe {
        let _ = WaitForSingleObject(h_restored, 15_000);
        let _ = GetExitCodeProcess(h_restored, &mut exit_code);
        let _ = CloseHandle(h_restored);
    }
    assert_eq!(
        exit_code,
        0,
        "restored iocp worker exited with 0x{exit_code:08x}; log={}",
        fs::read_to_string(ropts.stdout_log.as_ref().unwrap()).unwrap_or_default()
    );

    let rep: Value =
        serde_json::from_str(&fs::read_to_string(ws.join("iocp_report.json")).unwrap()).unwrap();
    assert_eq!(rep["initial_pid"].as_u64(), Some(launch_rec.pid as u64));
    assert_eq!(rep["completion_pid"].as_u64(), Some(rrec.restored_pid as u64));
    assert_eq!(rep["prequeued_packet_verified"].as_bool(), Some(true));
    assert_eq!(rep["wait_packet_verified"].as_bool(), Some(true));
    assert_eq!(rep["overlapped_file_verified"].as_bool(), Some(true));
    assert_eq!(rep["worker1_wake_pid"].as_u64(), Some(rrec.restored_pid as u64));
    assert_eq!(rep["worker1_bytes"].as_u64(), Some(777));
    assert_eq!(rep["worker2_wake_pid"].as_u64(), Some(rrec.restored_pid as u64));
    assert_eq!(rep["thread_handles_joined"].as_bool(), Some(true));
    assert_eq!(
        rep["overlapped_file_text"].as_str(),
        Some(format!("OVERLAPPED_FROM_PID={}\n", rrec.restored_pid).as_str())
    );
}

#[test]
fn nodejs_22_v8_live_http_server_checkpoint_restore_and_3way_cow_fork() {
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject};

    let node_exe_buf = node_exe_path();
    let node_exe = node_exe_buf.as_path();

    let http_get =
        |port: u16, req_path: &str, proc_handle: HANDLE, log_path: Option<&Path>| -> String {
            let mut last_err = String::new();
            let target_addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
            for _ in 0..12 {
                if !proc_handle.is_invalid() && !proc_handle.0.is_null() {
                    let mut ec = 0u32;
                    let wr = unsafe { WaitForSingleObject(proc_handle, 0) };
                    if wr.0 == 0 {
                        let _ = unsafe { GetExitCodeProcess(proc_handle, &mut ec) };
                        let log_txt = log_path
                            .and_then(|p| fs::read_to_string(p).ok())
                            .unwrap_or_default();
                        panic!(
                            "target process exited early with 0x{ec:08x} during HTTP GET {req_path}; log={log_txt}"
                        );
                    }
                }
                match TcpStream::connect_timeout(&target_addr, Duration::from_millis(250)) {
                    Ok(mut stream) => {
                        let _ = stream.set_read_timeout(Some(Duration::from_millis(1500)));
                        let req = format!(
                            "GET {req_path} HTTP/1.0\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
                        );
                        match stream.write_all(req.as_bytes()) {
                            Ok(()) => {
                                let mut resp = String::new();
                                match stream.read_to_string(&mut resp) {
                                    Ok(_) if !resp.is_empty() => {
                                        if let Some((_, body)) = resp.split_once("\r\n\r\n") {
                                            return body.to_string();
                                        }
                                        return resp;
                                    }
                                    Ok(_) => {
                                        last_err = "empty EOF response".to_string();
                                    }
                                    Err(e) => {
                                        last_err = format!("read error: {e} (partial_len={})", resp.len());
                                    }
                                }
                            }
                            Err(e) => {
                                last_err = format!("write error: {e}");
                            }
                        }
                    }
                    Err(e) => {
                        last_err = format!("connect error: {e}");
                    }
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            let log_txt = log_path
                .and_then(|p| fs::read_to_string(p).ok())
                .unwrap_or_default();
            panic!("HTTP GET 127.0.0.1:{port}{req_path} failed: {last_err}; log={log_txt}");
        };

    let tmp = TempDir::new().unwrap();
    let dll = runtime_dll_path();

    let chosen_http_port = {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos() as u16)
            .unwrap_or(0);
        let p = (std::process::id() as u16).wrapping_mul(31).wrapping_add(nanos);
        let mut picked = 0u16;
        for step in 0..500u16 {
            let cand = 24000 + ((p.wrapping_add(step.wrapping_mul(37))) % 22000);
            if let Ok(l) = TcpListener::bind(("127.0.0.1", cand)) {
                drop(l);
                picked = cand;
                break;
            }
        }
        assert_ne!(picked, 0);
        picked
    };

    let http_ws = tmp.path().join("node_http_ws");
    fs::create_dir_all(&http_ws).unwrap();
    let http_script = tmp.path().join("node_http_server.js");
    let http_js = [
        "const http = require('http');",
        "const fs = require('fs');",
        "const fsp = require('fs/promises');",
        "const crypto = require('crypto');",
        "const path = require('path');",
        &format!(
            "const ws = {};",
            serde_json::to_string(&http_ws.display().to_string()).unwrap()
        ),
        &format!("const targetPort = {chosen_http_port};"),
        "const initPid = process.pid;",
        "function jitKernel(seed, n) {",
        "  let acc = seed;",
        "  for (let i = 1; i <= n; i++) { acc = (acc + ((i * 31) ^ (i >> 2))) >>> 0; }",
        "  return acc;",
        "}",
        "for (let warm = 0; warm < 500; warm++) { jitKernel(warm, 64); }",
        "const graph = new Map();",
        "for (let i = 0; i < 15000; i++) {",
        "  graph.set('n_' + i, { idx: i, val: i * 13, tag: crypto.createHash('sha256').update('v_' + i).digest('hex').slice(0, 12) });",
        "}",
        "const preDigest = crypto.createHash('sha256').update(JSON.stringify(graph.get('n_14999'))).digest('hex');",
        "const srv = http.createServer(async (req, res) => {",
        "  const u = new URL(req.url, 'http:\x2f\x2f127.0.0.1');",
        "  if (u.pathname === '/ping') {",
        "    req.socket.once('close', () => {",
        "      fs.writeFileSync(path.join(ws, 'node_ping.closed'), '1');",
        "    });",
        "    res.writeHead(200, { 'Content-Type': 'application/json' });",
        "    res.end(JSON.stringify({ pid: process.pid, initPid }));",
        "    return;",
        "  }",
        "  if (u.pathname === '/compute') {",
        "    const mult = Number(u.searchParams.get('mult') || '1');",
        "    const postDigest = crypto.createHash('sha256').update(JSON.stringify(graph.get('n_14999'))).digest('hex');",
        "    let sum = 0;",
        "    for (let i = 0; i < 15000; i += 100) { sum += graph.get('n_' + i).val; }",
        "    const jitOut = jitKernel(7, 64);",
        "    const rnd = crypto.randomBytes(16).toString('hex');",
        "    const payload = {",
        "      initPid,",
        "      cachedJsPid: process.pid,",
        "      restoredPid: process.report.getReport().header.processId,",
        "      nodeVersion: process.version,",
        "      digestMatch: preDigest === postDigest,",
        "      computed: sum * mult,",
        "      jitOut,",
        "      randomHexLen: rnd.length,",
        "    };",
        "    await fsp.writeFile(path.join(ws, 'http_served.json'), JSON.stringify(payload));",
        "    res.once('close', () => {",
        "      setImmediate(() => {",
        "        srv.close(() => process.exit(0));",
        "        srv.closeAllConnections();",
        "      });",
        "    });",
        "    res.writeHead(200, { 'Content-Type': 'application/json', 'Connection': 'close' });",
        "    res.end(JSON.stringify(payload));",
        "    return;",
        "  }",
        "  res.writeHead(404); res.end();",
        "});",
        "srv.listen(targetPort, '127.0.0.1', () => {",
        "  const port = srv.address().port;",
        "  fs.writeFileSync(path.join(ws, 'node_http.ready'), JSON.stringify({ pid: initPid, port }));",
        "});",
    ]
    .join("\n");
    fs::write(&http_script, http_js).unwrap();

    let (http_launch, h_node_http) = launch_instrumented(
        node_exe,
        &[http_script.display().to_string()],
        Some(&http_ws),
        &[],
        &dll,
        None,
        None,
    )
    .unwrap();

    let http_ready_file = http_ws.join("node_http.ready");
    let t0 = Instant::now();
    while !http_ready_file.exists() {
        assert!(
            t0.elapsed() < Duration::from_secs(20),
            "Node.js v22 HTTP server did not reach ready sentinel"
        );
        std::thread::sleep(Duration::from_millis(25));
    }
    let ready_meta: Value =
        serde_json::from_str(&fs::read_to_string(&http_ready_file).unwrap()).unwrap();
    let bound_port = ready_meta["port"].as_u64().unwrap() as u16;

    let ping_body = http_get(bound_port, "/ping", h_node_http, None);
    let ping_json: Value = serde_json::from_str(&ping_body).unwrap();
    assert_eq!(ping_json["pid"].as_u64(), Some(http_launch.pid as u64));

    let ping_closed_file = http_ws.join("node_ping.closed");
    let tp = Instant::now();
    while !ping_closed_file.exists() {
        assert!(
            tp.elapsed() < Duration::from_secs(5),
            "Node.js /ping connection did not complete close before checkpoint"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    std::thread::sleep(Duration::from_millis(30));
    let node_http_ckpt = tmp.path().join("node22_http.ntcr");
    let http_ckpt_rec = checkpoint_process(http_launch.pid, &node_http_ckpt, None).unwrap();
    assert!(http_ckpt_rec.runtime_instrumented);

    unsafe {
        let _ = TerminateProcess(h_node_http, 0);
        let _ = WaitForSingleObject(h_node_http, 5_000);
        let _ = CloseHandle(h_node_http);
    }

    let mut http_ropts =
        RestoreOptions::basic(node_http_ckpt, dll.clone(), "node-http-restored".to_string());
    http_ropts.workspace_root = Some(http_ws.clone());
    http_ropts.stdout_log = Some(tmp.path().join("node_http_restored.log"));
    http_ropts.stderr_log = http_ropts.stdout_log.clone();

    let (http_rrec, h_node_restored) = restore_from_image(&http_ropts).unwrap();
    assert_ne!(http_rrec.restored_pid, http_launch.pid);

    let compute_body = http_get(
        bound_port,
        "/compute?mult=7",
        h_node_restored,
        http_ropts.stdout_log.as_deref(),
    );
    let compute_json: Value = serde_json::from_str(&compute_body).unwrap();
    let expected_base_sum: i64 = (0..15000i64).step_by(100).map(|i| i * 13).sum();
    assert_eq!(compute_json["initPid"].as_u64(), Some(http_launch.pid as u64));
    assert_eq!(
        compute_json["cachedJsPid"].as_u64(),
        Some(http_launch.pid as u64)
    );
    assert_eq!(
        compute_json["restoredPid"].as_u64(),
        Some(http_rrec.restored_pid as u64)
    );
    assert_eq!(compute_json["digestMatch"].as_bool(), Some(true));
    assert_eq!(compute_json["computed"].as_i64(), Some(expected_base_sum * 7));
    assert_eq!(compute_json["randomHexLen"].as_u64(), Some(32));

    let mut restored_exit = 1u32;
    unsafe {
        let _ = WaitForSingleObject(h_node_restored, 15_000);
        let _ = GetExitCodeProcess(h_node_restored, &mut restored_exit);
        let _ = CloseHandle(h_node_restored);
    }
    assert_eq!(
        restored_exit,
        0,
        "restored Node.js v22 HTTP server exited 0x{restored_exit:08x}; log={}",
        fs::read_to_string(http_ropts.stdout_log.as_ref().unwrap()).unwrap_or_default()
    );
    assert!(http_ws.join("http_served.json").exists());

    let fork_ws = tmp.path().join("node_fork_ws");
    fs::create_dir_all(&fork_ws).unwrap();
    let fork_script = tmp.path().join("node_fork_worker.js");
    let fork_js = [
        "const fs = require('fs');",
        "const fsp = require('fs/promises');",
        "const crypto = require('crypto');",
        "const path = require('path');",
        &format!(
            "const ws = {};",
            serde_json::to_string(&fork_ws.display().to_string()).unwrap()
        ),
        "const initPid = process.pid;",
        "const state = Array.from({ length: 12000 }, (_, i) => ({ i, v: i * 19 }));",
        "fs.writeFileSync(path.join(ws, 'cold_starts.txt'), String(initPid) + '\\n');",
        "fs.writeFileSync(path.join(ws, 'node_fork.ready'), String(initPid));",
        "const timer = setInterval(async () => {",
        "  if (!fs.existsSync(path.join(ws, 'node_fork.go'))) return;",
        "  clearInterval(timer);",
        "  const cfgRaw = await fsp.readFile(path.join(ws, 'branch_input.json'), 'utf8');",
        "  const mult = JSON.parse(cfgRaw).mult;",
        "  let total = 0;",
        "  for (let i = 0; i < state.length; i += 100) { total += state[i].v; }",
        "  const out = {",
        "    initPid,",
        "    cachedJsPid: process.pid,",
        "    branchPid: process.report.getReport().header.processId,",
        "    computed: total * mult,",
        "    randLen: crypto.randomBytes(16).toString('hex').length,",
        "  };",
        "  await fsp.writeFile(path.join(ws, 'node_branch_out.json'), JSON.stringify(out));",
        "  process.exit(0);",
        "}, 15);",
    ]
    .join("\n");
    fs::write(&fork_script, fork_js).unwrap();

    let (fork_launch, h_node_fork) = launch_instrumented(
        node_exe,
        &[fork_script.display().to_string()],
        Some(&fork_ws),
        &[],
        &dll,
        None,
        None,
    )
    .unwrap();

    let fork_ready = fork_ws.join("node_fork.ready");
    let t1 = Instant::now();
    while !fork_ready.exists() {
        assert!(
            t1.elapsed() < Duration::from_secs(20),
            "Node.js v22 fork base did not reach ready sentinel"
        );
        std::thread::sleep(Duration::from_millis(25));
    }
    std::thread::sleep(Duration::from_millis(50));

    let node_fork_ckpt = tmp.path().join("node22_fork.ntcr");
    let fork_ckpt_rec = checkpoint_process(fork_launch.pid, &node_fork_ckpt, None).unwrap();
    assert!(fork_ckpt_rec.runtime_instrumented);

    unsafe {
        let _ = TerminateProcess(h_node_fork, 0);
        let _ = WaitForSingleObject(h_node_fork, 5_000);
        let _ = CloseHandle(h_node_fork);
    }

    fs::write(fork_ws.join("node_fork.go"), b"1").unwrap();

    let mut specs = Vec::new();
    for (mult, bname) in [(3i64, "nb1"), (6i64, "nb2"), (11i64, "nb3")] {
        let ov = tmp.path().join(format!("node_ov_{bname}"));
        fs::create_dir_all(&ov).unwrap();
        fs::write(ov.join("branch_input.json"), format!("{{\"mult\": {mult}}}")).unwrap();
        specs.push(BranchSpec {
            branch_id: bname.to_string(),
            extra_env: vec![],
            overlay_dir: Some(ov),
            stdout_log: Some(tmp.path().join(format!("node_{bname}.log"))),
        });
    }

    let matrix =
        fork_branches_from_image(&node_fork_ckpt, &dll, Some(&fork_ws), &specs, Some(20_000))
            .unwrap();
    assert_eq!(matrix.branch_count, 3);

    let fork_base_sum: i64 = (0..12000i64).step_by(100).map(|i| i * 19).sum();
    for (mult, br) in [3i64, 6, 11].into_iter().zip(matrix.branches.iter()) {
        assert_eq!(
            br.exit_code,
            Some(0),
            "Node.js v22 branch {} exited {:?}; log={}",
            br.branch_id,
            br.exit_code,
            fs::read_to_string(br.stdout_log.as_ref().unwrap()).unwrap_or_default()
        );
        let ov = PathBuf::from(br.overlay_dir.as_ref().unwrap());
        let res: Value = serde_json::from_str(
            &fs::read_to_string(ov.join("node_branch_out.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(res["initPid"].as_u64(), Some(fork_launch.pid as u64));
        assert_eq!(res["cachedJsPid"].as_u64(), Some(fork_launch.pid as u64));
        assert_eq!(res["branchPid"].as_u64(), Some(br.pid as u64));
        assert_ne!(br.pid, fork_launch.pid);
        assert_eq!(res["computed"].as_i64(), Some(fork_base_sum * mult));
        assert_eq!(res["randLen"].as_u64(), Some(32));
    }

    let cold_raw = fs::read_to_string(fork_ws.join("cold_starts.txt")).unwrap();
    let cold_lines: Vec<_> = cold_raw
        .lines()
        .filter(|l| !l.trim().is_empty())
        .collect();
    assert_eq!(cold_lines.len(), 1);
}

#[test]
fn incremental_rw_ro_rw_and_connectex_delete_guard_verified() {
    let (Some(py_exe_buf), Some(node_exe_buf)) =
        (ntcr_engine::locate_python_exe(), ntcr_engine::locate_node_exe())
    else {
        return;
    };
    let py_exe = py_exe_buf.as_path();
    let node_exe = node_exe_buf.as_path();

    let dir = target_profile_dir();
    let dll = dir.join("ntcr_runtime.dll");
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("prot_ws");
    fs::create_dir_all(&ws).unwrap();

    let py_prot = ws.join("prot_cycle.py");
    fs::write(
        &py_prot,
        [
            "import ctypes, pathlib, time",
            "ws = pathlib.Path('.')",
            "k32 = ctypes.WinDLL('kernel32')",
            "k32.VirtualAlloc.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32, ctypes.c_uint32]",
            "k32.VirtualAlloc.restype = ctypes.c_void_p",
            "k32.VirtualProtect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32)]",
            "k32.VirtualProtect.restype = ctypes.c_int",
            "ptr = k32.VirtualAlloc(None, 65536, 0x3000, 0x04)",
            "buf = (ctypes.c_uint64 * 8192).from_address(ptr)",
            "buf[0] = 0x1111222233334444",
            "old = ctypes.c_uint32(0)",
            "ws.joinpath('gen0.ready').write_text('1')",
            "while not ws.joinpath('gen0.go').exists(): time.sleep(0.01)",
            "assert k32.VirtualProtect(ptr, 65536, 0x02, ctypes.byref(old)) != 0",
            "ws.joinpath('gen1.ready').write_text('1')",
            "while not ws.joinpath('gen1.go').exists(): time.sleep(0.01)",
            "assert k32.VirtualProtect(ptr, 65536, 0x04, ctypes.byref(old)) != 0",
            "buf[1] = 0x5555666677778888",
            "ws.joinpath('gen2.ready').write_text('1')",
            "while not ws.joinpath('gen2.go').exists(): time.sleep(0.01)",
            "buf[2] = buf[0] ^ buf[1]",
            "ws.joinpath('done.txt').write_text(hex(buf[2]))",
        ]
        .join("\n"),
    )
    .unwrap();

    let (lrec, hp) = launch_instrumented(
        py_exe,
        &["-u".into(), py_prot.display().to_string()],
        Some(&ws),
        &[],
        &dll,
        None,
        None,
    )
    .unwrap();

    let wait_file = |p: PathBuf| {
        let t0 = Instant::now();
        while !p.exists() {
            assert!(t0.elapsed() < Duration::from_secs(15), "timed out waiting for {}", p.display());
            std::thread::sleep(Duration::from_millis(10));
        }
    };

    wait_file(ws.join("gen0.ready"));
    let c0 = tmp.path().join("prot_g0.ntcr");
    checkpoint_process(lrec.pid, &c0, None).unwrap();
    fs::write(ws.join("gen0.go"), b"1").unwrap();

    wait_file(ws.join("gen1.ready"));
    let c1 = tmp.path().join("prot_g1.ntcr");
    checkpoint_process(lrec.pid, &c1, Some(&c0)).unwrap();
    fs::write(ws.join("gen1.go"), b"1").unwrap();

    wait_file(ws.join("gen2.ready"));
    let c2 = tmp.path().join("prot_g2.ntcr");
    checkpoint_process(lrec.pid, &c2, Some(&c1)).unwrap();

    unsafe {
        let _ = TerminateProcess(hp, 0);
        let _ = WaitForSingleObject(hp, 5_000);
        let _ = CloseHandle(hp);
    }

    fs::write(ws.join("gen2.go"), b"1").unwrap();
    let mut ropts = RestoreOptions::basic(c2, dll.clone(), "prot-restored".into());
    ropts.workspace_root = Some(ws.clone());
    let (_, h_rest) = restore_from_image(&ropts).unwrap();
    let mut ec = 1u32;
    unsafe {
        let _ = WaitForSingleObject(h_rest, 15_000);
        let _ = GetExitCodeProcess(h_rest, &mut ec);
        let _ = CloseHandle(h_rest);
    }
    assert_eq!(ec, 0);
    let out_hex = fs::read_to_string(ws.join("done.txt")).unwrap();
    assert_eq!(out_hex.trim(), "0x444444444444cccc");

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let probe_port = listener.local_addr().unwrap().port();
    let gws = tmp.path().join("guard_async_ws");
    fs::create_dir_all(&gws).unwrap();
    let protected_file = gws.join("keep.txt");
    fs::write(&protected_file, b"SAFE").unwrap();

    let node_probe = gws.join("async_probe.js");
    fs::write(
        &node_probe,
        format!(
            "const net = require('net');\nconst fs = require('fs');\nfs.writeFileSync('keep.txt', 'SAFE_WRITE_ALLOWED');\nconst s = net.connect({probe_port}, '127.0.0.1');\ns.on('connect', () => process.exit(55));\ns.on('error', () => {{\n  try {{ fs.unlinkSync('keep.txt'); }} catch (e) {{}}\n  process.exit(0);\n}});\n"
        ),
    )
    .unwrap();

    let policy = GuardPolicy {
        policy_id: "connectex-and-delete-check".into(),
        file_rules: vec![FileRule {
            id: "allow-write-deny-delete".into(),
            path_prefix: protected_file.display().to_string(),
            write_action: PathAction::Allow,
            delete_or_rename_action: PathAction::Deny,
        }],
        registry_rules: vec![],
        allow_outbound_network: false,
        allowed_endpoints: vec![],
        allow_child_processes: false,
        max_rollbacks: 2,
        cow_workspace: None,
    };

    let grec = run_guarded_session(GuardRunConfig {
        exe_path: node_exe.to_path_buf(),
        args: vec![node_probe.display().to_string()],
        working_dir: Some(gws.clone()),
        workspace_root: Some(gws.clone()),
        use_cow_overlay: false,
        policy,
        sessions_root: tmp.path().join("g_sess"),
        archive_root: tmp.path().join("g_arch"),
        branch_id: "main".into(),
        extra_env: vec![],
        runtime_dll: dll,
        timeout_ms: 20_000,
    })
    .unwrap();

    drop(listener);
    assert!(
        grec.trapped_syscalls
            .iter()
            .any(|s| matches!(s, SyscallKind::NetConnect { .. })),
        "expected async Node.js ConnectEx to trigger NetConnect trap, got {:?}",
        grec.trapped_syscalls
    );
    assert_eq!(
        fs::read_to_string(&protected_file).unwrap(),
        "SAFE_WRITE_ALLOWED"
    );
}

#[test]
fn hardware_write_watch_o_dirty_and_iterative_predump_restore() {
    use ntcr_engine::capture::predump_process;

    let py_exe_buf = python_exe_path();
    let py_exe = py_exe_buf.as_path();

    let dll = runtime_dll_path();
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ww_ws");
    fs::create_dir_all(&ws).unwrap();

    let script = ws.join("ww_worker.py");
    fs::write(
        &script,
        [
            "import ctypes, json, os, pathlib, time",
            "ws = pathlib.Path('.')",
            "k32 = ctypes.WinDLL('kernel32')",
            "k32.VirtualAlloc.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32, ctypes.c_uint32]",
            "k32.VirtualAlloc.restype = ctypes.c_void_p",
            "k32.GetCurrentProcessId.argtypes = []",
            "k32.GetCurrentProcessId.restype = ctypes.c_uint32",
            "total_bytes = 128 * 1024 * 1024",
            "qwords = total_bytes // 8",
            "ptr = k32.VirtualAlloc(None, total_bytes, 0x3000, 0x04)",
            "assert ptr and ptr >= 0x19000000000",
            "arr = (ctypes.c_uint64 * qwords).from_address(ptr)",
            "for p in range(0, total_bytes // 4096, 64):",
            "    arr[p * 512] = 0xA000000000000000 | p",
            "orig_pid = int(k32.GetCurrentProcessId())",
            "ws.joinpath('r0.ready').write_text(str(orig_pid))",
            "while not ws.joinpath('r1.go').exists(): time.sleep(0.01)",
            "r1_pages = [3, 19, 257, 1024, 4099, 8191, 12000, 16384, 21005, 25000, 29999, 32700]",
            "for p in r1_pages:",
            "    arr[p * 512 + 7] = 0xB100000000000000 | p",
            "ws.joinpath('r1.ready').write_text('1')",
            "while not ws.joinpath('r2.go').exists(): time.sleep(0.01)",
            "r2_pages = [19, 555, 9001, 18000, 31000]",
            "for p in r2_pages:",
            "    arr[p * 512 + 13] = 0xC200000000000000 | p",
            "ws.joinpath('r2.ready').write_text('1')",
            "while not ws.joinpath('finish.go').exists(): time.sleep(0.01)",
            "ok_base = all(arr[p * 512] == (0xA000000000000000 | p) for p in range(0, total_bytes // 4096, 64))",
            "ok_r1 = all(arr[p * 512 + 7] == (0xB100000000000000 | p) for p in r1_pages)",
            "ok_r2 = all(arr[p * 512 + 13] == (0xC200000000000000 | p) for p in r2_pages)",
            "out = {",
            "    'orig_pid': orig_pid,",
            "    'reported_pid': int(k32.GetCurrentProcessId()),",
            "    'os_getpid': os.getpid(),",
            "    'ok_base': ok_base,",
            "    'ok_r1': ok_r1,",
            "    'ok_r2': ok_r2,",
            "}",
            "ws.joinpath('ww_verified.json').write_text(json.dumps(out))",
        ]
        .join("\n"),
    )
    .unwrap();

    let (lrec, hp) = launch_instrumented(
        py_exe,
        &["-u".into(), script.display().to_string()],
        Some(&ws),
        &[],
        &dll,
        None,
        None,
    )
    .unwrap();

    let wait_file = |p: PathBuf| {
        let t0 = Instant::now();
        while !p.exists() {
            assert!(
                t0.elapsed() < Duration::from_secs(20),
                "timed out waiting for {}",
                p.display()
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    };

    wait_file(ws.join("r0.ready"));
    let c0 = tmp.path().join("ww_0.ntcr");
    let rec0 = checkpoint_process(lrec.pid, &c0, None).unwrap();
    assert!(rec0.runtime_instrumented);
    assert!(!rec0.incremental);

    fs::write(ws.join("r1.go"), b"1").unwrap();
    wait_file(ws.join("r1.ready"));
    let c1 = tmp.path().join("ww_1.ntcr");
    let rec1 = checkpoint_process(lrec.pid, &c1, Some(&c0)).unwrap();
    assert!(rec1.incremental);
    assert!(
        rec1.write_watch_accelerated,
        "expected hardware NtGetWriteWatch acceleration on round 1: {rec1:?}"
    );
    assert!(
        rec1.pages_scanned >= rec1.dirty_pages && rec1.pages_scanned < 4096,
        "expected O(dirty) scan << 32768 pages, got scanned={} dirty={}",
        rec1.pages_scanned,
        rec1.dirty_pages
    );

    fs::write(ws.join("r2.go"), b"1").unwrap();
    wait_file(ws.join("r2.ready"));
    let c2 = tmp.path().join("ww_2.ntcr");
    let rec2 = checkpoint_process(lrec.pid, &c2, Some(&c1)).unwrap();
    assert!(rec2.write_watch_accelerated);
    assert!(rec2.pages_scanned >= rec2.dirty_pages && rec2.pages_scanned < 4096);

    let predump_dir = tmp.path().join("predump_chain");
    let chain_rec = predump_process(lrec.pid, &predump_dir, 2, 20).unwrap();
    assert_eq!(chain_rec.rounds_completed, 2);
    assert!(chain_rec.rounds[1].checkpoint.write_watch_accelerated);

    let c_cross = tmp.path().join("ww_cross.ntcr");
    let rec_cross = checkpoint_process(lrec.pid, &c_cross, Some(&c1)).unwrap();
    assert!(!rec_cross.write_watch_accelerated);

    unsafe {
        let _ = TerminateProcess(hp, 0);
        let _ = WaitForSingleObject(hp, 5_000);
        let _ = CloseHandle(hp);
    }

    let c2_ws = tmp.path().join("ww_c2_ws");
    fs::create_dir_all(&c2_ws).unwrap();
    fs::write(c2_ws.join("finish.go"), b"1").unwrap();
    let mut c2_ropts = RestoreOptions::basic(c2, dll.clone(), "ww-c2-direct".into());
    c2_ropts.workspace_root = Some(c2_ws.clone());
    c2_ropts.strict_fidelity = true;
    c2_ropts.virtualize_pid = true;
    let (c2_rrec, h_c2_rest) = restore_from_image(&c2_ropts).unwrap();
    assert_ne!(c2_rrec.restored_pid, lrec.pid);
    let mut c2_ec = 1u32;
    unsafe {
        let _ = WaitForSingleObject(h_c2_rest, 20_000);
        let _ = GetExitCodeProcess(h_c2_rest, &mut c2_ec);
        let _ = CloseHandle(h_c2_rest);
    }
    assert_eq!(c2_ec, 0);
    let c2_rep: Value =
        serde_json::from_str(&fs::read_to_string(c2_ws.join("ww_verified.json")).unwrap()).unwrap();
    assert_eq!(c2_rep["reported_pid"].as_u64(), Some(lrec.pid as u64));
    assert_eq!(c2_rep["ok_base"].as_bool(), Some(true));
    assert_eq!(c2_rep["ok_r1"].as_bool(), Some(true));
    assert_eq!(c2_rep["ok_r2"].as_bool(), Some(true));

    fs::write(ws.join("finish.go"), b"1").unwrap();
    let mut ropts =
        RestoreOptions::basic(PathBuf::from(&chain_rec.leaf_image_path), dll, "ww-rest".into());
    ropts.workspace_root = Some(ws.clone());
    ropts.strict_fidelity = true;
    ropts.virtualize_pid = true;

    let (rrec, h_rest) = restore_from_image(&ropts).unwrap();
    assert_ne!(rrec.restored_pid, lrec.pid);

    let mut ec = 1u32;
    unsafe {
        let _ = WaitForSingleObject(h_rest, 20_000);
        let _ = GetExitCodeProcess(h_rest, &mut ec);
        let _ = CloseHandle(h_rest);
    }
    assert_eq!(ec, 0);

    let rep: Value =
        serde_json::from_str(&fs::read_to_string(ws.join("ww_verified.json")).unwrap()).unwrap();
    assert_eq!(rep["orig_pid"].as_u64(), Some(lrec.pid as u64));
    assert_eq!(
        rep["reported_pid"].as_u64(),
        Some(lrec.pid as u64),
        "virtualize_pid must preserve GetCurrentProcessId across restore"
    );
    assert_eq!(rep["ok_base"].as_bool(), Some(true));
    assert_eq!(rep["ok_r1"].as_bool(), Some(true));
    assert_eq!(rep["ok_r2"].as_bool(), Some(true));
}

#[test]
fn coordinated_3proc_tree_pipes_shared_section_p2p_tcp_and_child_wait() {
    use ntcr_engine::capture::checkpoint_tree;
    use ntcr_engine::restore::restore_tree_handles_with_options;

    let py_exe_buf = python_exe_path();
    let py_exe = py_exe_buf.as_path();

    let dll = runtime_dll_path();
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("tree_ws");
    fs::create_dir_all(&ws).unwrap();

    let shm_name = format!(
        "NtCrShm_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );

    let producer_py = ws.join("producer.py");
    fs::write(
        &producer_py,
        [
            "import json, pathlib, socket, struct, sys, time",
            "from multiprocessing import shared_memory",
            "ws = pathlib.Path('.')",
            "shm_name = sys.argv[1]",
            "tcp_port = int(sys.argv[2])",
            "shm = shared_memory.SharedMemory(name=shm_name, create=False)",
            "struct.pack_into('<Q', shm.buf, 0, 0x1122334455667788)",
            "sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)",
            "sock.connect(('127.0.0.1', tcp_port))",
            "sys.stdout.buffer.write(b'INFLIGHT_PIPE_FRAME_ALPHA\\n')",
            "sys.stdout.buffer.flush()",
            "sock.sendall(b'INFLIGHT_TCP_FRAME_BETA\\n')",
            "ws.joinpath('producer.ready').write_text('1')",
            "while not ws.joinpath('tree.go').exists(): time.sleep(0.01)",
            "struct.pack_into('<Q', shm.buf, 128, 0x99AABBCCDDEEFF01)",
            "sys.stdout.buffer.write(b'POST_RESTORE_PIPE_GAMMA\\n')",
            "sys.stdout.buffer.flush()",
            "sock.sendall(b'POST_RESTORE_TCP_DELTA\\n')",
            "ack = sock.recv(64)",
            "ws.joinpath('producer_done.json').write_text(json.dumps({'ack': ack.decode('utf-8').strip()}))",
            "sock.close()",
            "shm.close()",
        ]
        .join("\n"),
    )
    .unwrap();

    let consumer_py = ws.join("consumer.py");
    fs::write(
        &consumer_py,
        [
            "import ctypes, json, os, pathlib, socket, struct, sys, time",
            "from multiprocessing import shared_memory",
            "ws = pathlib.Path('.')",
            "shm_name = sys.argv[1]",
            "k32 = ctypes.WinDLL('kernel32')",
            "k32.GetCurrentProcessId.restype = ctypes.c_uint32",
            "init_vpid = int(k32.GetCurrentProcessId())",
            "init_ppid = os.getppid()",
            "shm = shared_memory.SharedMemory(name=shm_name, create=False)",
            "ls = socket.socket(socket.AF_INET, socket.SOCK_STREAM)",
            "ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)",
            "ls.bind(('127.0.0.1', 0))",
            "port = ls.getsockname()[1]",
            "ls.listen(2)",
            "ws.joinpath('consumer.port').write_text(str(port))",
            "conn, _ = ls.accept()",
            "ls.close()",
            "ws.joinpath('consumer.accepted').write_text('1')",
            "while not ws.joinpath('tree.go').exists(): time.sleep(0.01)",
            "line1 = sys.stdin.buffer.readline().decode('utf-8').strip()",
            "line2 = sys.stdin.buffer.readline().decode('utf-8').strip()",
            "tcp_buf = b''",
            "while tcp_buf.count(b'\\n') < 2:",
            "    chunk = conn.recv(256)",
            "    if not chunk: break",
            "    tcp_buf += chunk",
            "conn.sendall(b'CONSUMER_ACK_OK\\n')",
            "deadline = time.time() + 5.0",
            "while struct.unpack_from('<Q', shm.buf, 128)[0] != 0x99AABBCCDDEEFF01 and time.time() < deadline:",
            "    time.sleep(0.01)",
            "pre_q = struct.unpack_from('<Q', shm.buf, 0)[0]",
            "post_q = struct.unpack_from('<Q', shm.buf, 128)[0]",
            "tcp_lines = [x.strip() for x in tcp_buf.decode('utf-8').splitlines() if x.strip()]",
            "rep = {",
            "    'init_vpid': init_vpid,",
            "    'after_vpid': int(k32.GetCurrentProcessId()),",
            "    'init_ppid': init_ppid,",
            "    'after_ppid': os.getppid(),",
            "    'pipe_lines': [line1, line2],",
            "    'tcp_lines': tcp_lines,",
            "    'shm_pre_hex': hex(pre_q),",
            "    'shm_post_hex': hex(post_q),",
            "}",
            "ws.joinpath('consumer_done.json').write_text(json.dumps(rep))",
            "conn.close()",
            "shm.close()",
        ]
        .join("\n"),
    )
    .unwrap();

    let coord_py = ws.join("coordinator.py");
    fs::write(
        &coord_py,
        [
            "import ctypes, json, os, pathlib, subprocess, sys, time",
            "from multiprocessing import shared_memory",
            "ws = pathlib.Path('.')",
            "shm_name = sys.argv[1]",
            "k32 = ctypes.WinDLL('kernel32')",
            "k32.GetCurrentProcessId.restype = ctypes.c_uint32",
            "init_pid = int(k32.GetCurrentProcessId())",
            "shm = shared_memory.SharedMemory(name=shm_name, create=True, size=65536)",
            "r_fd, w_fd = os.pipe()",
            "os.set_inheritable(r_fd, True)",
            "os.set_inheritable(w_fd, True)",
            "import msvcrt",
            "r_h = msvcrt.get_osfhandle(r_fd)",
            "w_h = msvcrt.get_osfhandle(w_fd)",
            "p_cons = subprocess.Popen([sys.executable, '-u', 'consumer.py', shm_name], stdin=r_fd, close_fds=False)",
            "os.close(r_fd)",
            "while not ws.joinpath('consumer.port').exists(): time.sleep(0.01)",
            "port = ws.joinpath('consumer.port').read_text().strip()",
            "p_prod = subprocess.Popen([sys.executable, '-u', 'producer.py', shm_name, port], stdout=w_fd, close_fds=False)",
            "os.close(w_fd)",
            "while not (ws.joinpath('producer.ready').exists() and ws.joinpath('consumer.accepted').exists()):",
            "    time.sleep(0.01)",
            "ws.joinpath('tree.ready').write_text(json.dumps({'coord': init_pid, 'prod': p_prod.pid, 'cons': p_cons.pid}))",
            "rc_prod = p_prod.wait()",
            "rc_cons = p_cons.wait()",
            "after_pid = int(k32.GetCurrentProcessId())",
            "shm.close()",
            "try: shm.unlink()",
            "except Exception: pass",
            "ws.joinpath('coord_done.json').write_text(json.dumps({'init_pid': init_pid, 'after_pid': after_pid, 'rc_prod': rc_prod, 'rc_cons': rc_cons}))",
        ]
        .join("\n"),
    )
    .unwrap();

    let (lrec, h_coord) = launch_instrumented(
        py_exe,
        &["-u".into(), coord_py.display().to_string(), shm_name],
        Some(&ws),
        &[],
        &dll,
        None,
        None,
    )
    .unwrap();

    let t0 = Instant::now();
    while !ws.join("tree.ready").exists() {
        assert!(t0.elapsed() < Duration::from_secs(20), "tree did not become ready");
        std::thread::sleep(Duration::from_millis(15));
    }
    std::thread::sleep(Duration::from_millis(80));

    let tree_meta: Value =
        serde_json::from_str(&fs::read_to_string(ws.join("tree.ready")).unwrap()).unwrap();
    let orig_pids = [
        tree_meta["coord"].as_u64().unwrap() as u32,
        tree_meta["prod"].as_u64().unwrap() as u32,
        tree_meta["cons"].as_u64().unwrap() as u32,
    ];
    assert_eq!(orig_pids[0], lrec.pid);

    let tree_ckpt_dir = tmp.path().join("tree_ckpt");
    let ckpt_recs = checkpoint_tree(lrec.pid, &tree_ckpt_dir).unwrap();
    assert_eq!(ckpt_recs.len(), 3, "expected 3 processes in tree: {ckpt_recs:?}");
    for r in &ckpt_recs {
        assert!(
            r.runtime_instrumented,
            "child process pid={} must inherit ntcr_runtime instrumentation automatically",
            r.pid
        );
    }

    for &opid in &orig_pids {
        unsafe {
            if let Ok(hp) = windows::Win32::System::Threading::OpenProcess(
                windows::Win32::System::Threading::PROCESS_TERMINATE
                    | windows::Win32::System::Threading::PROCESS_SYNCHRONIZE,
                false,
                opid,
            ) {
                let _ = TerminateProcess(hp, 0);
                let _ = WaitForSingleObject(hp, 5_000);
                let _ = CloseHandle(hp);
            }
        }
    }
    unsafe {
        let _ = CloseHandle(h_coord);
    }

    fs::write(ws.join("tree.go"), b"1").unwrap();

    let (rest_recs, rest_handles) =
        restore_tree_handles_with_options(&tree_ckpt_dir, &dll, true).unwrap();
    assert_eq!(rest_recs.len(), 3);
    for rr in &rest_recs {
        assert!(!orig_pids.contains(&rr.restored_pid));
    }

    for &hp in &rest_handles {
        let mut ec = 1u32;
        unsafe {
            let _ = WaitForSingleObject(hp, 20_000);
            let _ = GetExitCodeProcess(hp, &mut ec);
            let _ = CloseHandle(hp);
        }
        assert_eq!(ec, 0, "restored tree node exited with 0x{ec:08x}");
    }

    let coord_rep: Value =
        serde_json::from_str(&fs::read_to_string(ws.join("coord_done.json")).unwrap()).unwrap();
    assert_eq!(coord_rep["init_pid"].as_u64(), Some(lrec.pid as u64));
    assert_eq!(coord_rep["after_pid"].as_u64(), Some(lrec.pid as u64));
    assert_eq!(coord_rep["rc_prod"].as_i64(), Some(0));
    assert_eq!(coord_rep["rc_cons"].as_i64(), Some(0));

    let cons_rep: Value =
        serde_json::from_str(&fs::read_to_string(ws.join("consumer_done.json")).unwrap()).unwrap();
    assert_eq!(cons_rep["init_vpid"], cons_rep["after_vpid"]);
    assert_eq!(cons_rep["init_ppid"].as_u64(), Some(lrec.pid as u64));
    assert_eq!(cons_rep["after_ppid"].as_u64(), Some(lrec.pid as u64));
    assert_eq!(
        cons_rep["pipe_lines"],
        serde_json::json!(["INFLIGHT_PIPE_FRAME_ALPHA", "POST_RESTORE_PIPE_GAMMA"])
    );
    assert_eq!(
        cons_rep["tcp_lines"],
        serde_json::json!(["INFLIGHT_TCP_FRAME_BETA", "POST_RESTORE_TCP_DELTA"])
    );
    assert_eq!(cons_rep["shm_pre_hex"].as_str(), Some("0x1122334455667788"));
    assert_eq!(
        cons_rep["shm_post_hex"].as_str(),
        Some("0x99aabbccddeeff01")
    );

    let prod_rep: Value =
        serde_json::from_str(&fs::read_to_string(ws.join("producer_done.json")).unwrap()).unwrap();
    assert_eq!(prod_rep["ack"].as_str(), Some("CONSUMER_ACK_OK"));
}

#[test]
fn zero_drop_external_tcp_client_across_nodejs_crash_and_periodic_timer_fidelity() {
    use ntcr_engine::tcp_proxy::start_tcp_stream_proxy;
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpStream;

    let node_exe_buf = node_exe_path();
    let py_exe_buf = python_exe_path();
    let node_exe = node_exe_buf.as_path();
    let py_exe = py_exe_buf.as_path();

    let dll = runtime_dll_path();
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("proxy_node_ws");
    fs::create_dir_all(&ws).unwrap();

    let backend_port = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let proxy_pipe = format!(
        "ntcr_test_proxy_{}_{}",
        std::process::id(),
        Instant::now().elapsed().as_nanos()
    );
    let mut proxy =
        start_tcp_stream_proxy("127.0.0.1:0", &format!("127.0.0.1:{backend_port}"), &proxy_pipe)
            .unwrap();
    let client_target = proxy.listen_addr;

    let node_srv = ws.join("tcp_stateful.js");
    fs::write(
        &node_srv,
        [
            "const net = require('net');",
            "const crypto = require('crypto');",
            "const fs = require('fs');",
            &format!("const PORT = {backend_port};"),
            "let seq = 0;",
            "let chain = 'genesis';",
            "function realOsPid() {",
            "  return Number(process.report.getReport().header.processId);",
            "}",
            "const srv = net.createServer((sock) => {",
            "  sock.setNoDelay(true);",
            "  let buf = '';",
            "  sock.on('data', (chunk) => {",
            "    buf += chunk.toString('utf8');",
            "    let nl;",
            "    while ((nl = buf.indexOf('\\n')) !== -1) {",
            "      const cmd = buf.slice(0, nl).trim();",
            "      buf = buf.slice(nl + 1);",
            "      if (!cmd) continue;",
            "      seq += 1;",
            "      chain = crypto.createHash('sha256').update(chain + ':' + seq + ':' + cmd).digest('hex').slice(0, 12);",
            "      sock.write(JSON.stringify({ pid: realOsPid(), seq, cmd, chain }) + '\\n');",
            "    }",
            "  });",
            "});",
            "srv.listen(PORT, '127.0.0.1', () => {",
            "  fs.writeFileSync('srv.ready', String(process.pid));",
            "});",
        ]
        .join("\n"),
    )
    .unwrap();

    let (lrec, h_node) = launch_instrumented(
        node_exe,
        &[node_srv.display().to_string()],
        Some(&ws),
        &[],
        &dll,
        None,
        None,
    )
    .unwrap();

    let t0 = Instant::now();
    while !ws.join("srv.ready").exists() {
        assert!(t0.elapsed() < Duration::from_secs(20));
        std::thread::sleep(Duration::from_millis(15));
    }

    let mut client = TcpStream::connect_timeout(&client_target, Duration::from_secs(3)).unwrap();
    client.set_nodelay(true).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let client_local_port = client.local_addr().unwrap().port();
    let mut reader = BufReader::new(client.try_clone().unwrap());

    fn tcp_exchange(
        client: &mut TcpStream,
        reader: &mut BufReader<TcpStream>,
        msg: &str,
    ) -> Value {
        client.write_all(format!("{msg}\n").as_bytes()).unwrap();
        client.flush().unwrap();
        let mut line = String::new();
        let n = reader.read_line(&mut line).unwrap();
        assert!(n > 0, "external client TCP socket unexpectedly hit EOF!");
        serde_json::from_str(line.trim()).unwrap()
    }

    let r1 = tcp_exchange(&mut client, &mut reader, "STEP_ONE");
    let r2 = tcp_exchange(&mut client, &mut reader, "STEP_TWO");
    assert_eq!(r1["pid"].as_u64(), Some(lrec.pid as u64));
    assert_eq!(r2["seq"].as_u64(), Some(2));
    let ckpt_chain_at_2 = r2["chain"].as_str().unwrap().to_string();

    std::thread::sleep(Duration::from_millis(30));
    let node_ckpt = tmp.path().join("node_live_conn.ntcr");
    let crec = checkpoint_process(lrec.pid, &node_ckpt, None).unwrap();
    assert!(crec.runtime_instrumented);

    let r3_poison = tcp_exchange(&mut client, &mut reader, "STEP_THREE_BEFORE_CRASH");
    assert_eq!(r3_poison["seq"].as_u64(), Some(3));

    unsafe {
        let _ = TerminateProcess(h_node, 1);
        let _ = WaitForSingleObject(h_node, 5_000);
        let _ = CloseHandle(h_node);
    }
    std::thread::sleep(Duration::from_millis(40));

    client
        .write_all(b"SENT_WHILE_BACKEND_DEAD\n")
        .expect("external client write must succeed on unbroken socket while backend is dead");
    client.flush().unwrap();

    let mut ropts = RestoreOptions::basic(node_ckpt, dll.clone(), "node-proxy-restored".into());
    ropts.workspace_root = Some(ws.clone());
    ropts.strict_fidelity = true;
    ropts.tcp_proxy_pipe = Some(proxy_pipe.clone());

    let (rrec, h_restored) = restore_from_image(&ropts).unwrap();
    assert_ne!(rrec.restored_pid, lrec.pid);
    assert!(rrec.handle_fidelity.failed_slots.is_empty());
    assert_eq!(rrec.handle_fidelity.iocp_failures, 0);

    let mut dead_reply_line = String::new();
    let n_dead = reader.read_line(&mut dead_reply_line).unwrap();
    assert!(n_dead > 0);
    let r3_rewound: Value = serde_json::from_str(dead_reply_line.trim()).unwrap();
    assert_eq!(r3_rewound["pid"].as_u64(), Some(rrec.restored_pid as u64));
    assert_eq!(
        r3_rewound["seq"].as_u64(),
        Some(3),
        "state must rewind to checkpointed seq=2 then next=3"
    );
    assert_eq!(r3_rewound["cmd"].as_str(), Some("SENT_WHILE_BACKEND_DEAD"));

    let r4 = tcp_exchange(&mut client, &mut reader, "STEP_FOUR_SEAMLESS");
    assert_eq!(r4["pid"].as_u64(), Some(rrec.restored_pid as u64));
    assert_eq!(r4["seq"].as_u64(), Some(4));
    assert_eq!(client.local_addr().unwrap().port(), client_local_port);
    let _ = ckpt_chain_at_2;

    drop(reader);
    drop(client);
    proxy.shutdown();
    unsafe {
        let _ = TerminateProcess(h_restored, 0);
        let _ = WaitForSingleObject(h_restored, 5_000);
        let _ = CloseHandle(h_restored);
    }

    let tws = tmp.path().join("timer_ws");
    fs::create_dir_all(&tws).unwrap();
    let timer_py = tws.join("periodic_timer.py");
    fs::write(
        &timer_py,
        [
            "import ctypes, json, pathlib, time",
            "ws = pathlib.Path('.')",
            "k32 = ctypes.WinDLL('kernel32')",
            "k32.CreateWaitableTimerW.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_wchar_p]",
            "k32.CreateWaitableTimerW.restype = ctypes.c_void_p",
            "k32.SetWaitableTimer.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_int64), ctypes.c_int32, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_int]",
            "k32.SetWaitableTimer.restype = ctypes.c_int",
            "k32.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_uint32]",
            "k32.WaitForSingleObject.restype = ctypes.c_uint32",
            "ht = k32.CreateWaitableTimerW(None, 0, None)",
            "due = ctypes.c_int64(-250000)",
            "assert k32.SetWaitableTimer(ht, ctypes.byref(due), 25, None, None, 0) != 0",
            "assert k32.WaitForSingleObject(ht, 2000) == 0",
            "ws.joinpath('timer.ready').write_text('1')",
            "while not ws.joinpath('timer.go').exists(): time.sleep(0.01)",
            "ticks = 0",
            "for _ in range(4):",
            "    rc = k32.WaitForSingleObject(ht, 2000)",
            "    assert rc == 0",
            "    ticks += 1",
            "ws.joinpath('timer_done.json').write_text(json.dumps({'periodic_ticks': ticks}))",
        ]
        .join("\n"),
    )
    .unwrap();

    let (tlrec, thp) = launch_instrumented(
        py_exe,
        &["-u".into(), timer_py.display().to_string()],
        Some(&tws),
        &[],
        &dll,
        None,
        None,
    )
    .unwrap();

    let t1 = Instant::now();
    while !tws.join("timer.ready").exists() {
        assert!(t1.elapsed() < Duration::from_secs(15));
        std::thread::sleep(Duration::from_millis(10));
    }

    let tckpt = tmp.path().join("periodic_timer.ntcr");
    checkpoint_process(tlrec.pid, &tckpt, None).unwrap();
    unsafe {
        let _ = TerminateProcess(thp, 0);
        let _ = WaitForSingleObject(thp, 5_000);
        let _ = CloseHandle(thp);
    }

    fs::write(tws.join("timer.go"), b"1").unwrap();
    let mut tropts = RestoreOptions::basic(tckpt, dll, "timer-restored".into());
    tropts.workspace_root = Some(tws.clone());
    tropts.strict_fidelity = true;
    let (trrec, th_rest) = restore_from_image(&tropts).unwrap();
    assert_eq!(trrec.handle_fidelity.approximated_timers, 0);

    let mut tec = 1u32;
    unsafe {
        let _ = WaitForSingleObject(th_rest, 15_000);
        let _ = GetExitCodeProcess(th_rest, &mut tec);
        let _ = CloseHandle(th_rest);
    }
    assert_eq!(tec, 0);
    let trep: Value =
        serde_json::from_str(&fs::read_to_string(tws.join("timer_done.json")).unwrap()).unwrap();
    assert_eq!(trep["periodic_ticks"].as_u64(), Some(4));
}

#[test]
fn p0_p1_write_watch_lifecycle_cow_recommit_proxy_isolation_and_65k_iocp() {
    use ntcr_engine::tcp_proxy::{send_proxy_control_rpc, start_tcp_stream_proxy};
    use ntcr_ipc::{ProxyControlReq, ProxyControlResp};
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpStream;
    use windows::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject};

    let py_exe_buf = python_exe_path();
    let node_exe_buf = node_exe_path();
    let py_exe = py_exe_buf.as_path();
    let node_exe = node_exe_buf.as_path();

    let dll = runtime_dll_path();
    let tmp = TempDir::new().unwrap();

    let mws = tmp.path().join("mem_soundness_ws");
    fs::create_dir_all(&mws).unwrap();
    let mem_py = mws.join("mem_soundness.py");
    fs::write(
        &mem_py,
        [
            "import ctypes, json, pathlib, select, socket, time",
            "ws = pathlib.Path('.')",
            "k32 = ctypes.WinDLL('kernel32')",
            "k32.VirtualAlloc.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32, ctypes.c_uint32]",
            "k32.VirtualAlloc.restype = ctypes.c_void_p",
            "k32.VirtualFree.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32]",
            "k32.VirtualFree.restype = ctypes.c_int",
            "k32.DiscardVirtualMemory.argtypes = [ctypes.c_void_p, ctypes.c_size_t]",
            "k32.DiscardVirtualMemory.restype = ctypes.c_uint32",
            "k32.CreateFileMappingW.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_wchar_p]",
            "k32.CreateFileMappingW.restype = ctypes.c_void_p",
            "k32.MapViewOfFile.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_size_t]",
            "k32.MapViewOfFile.restype = ctypes.c_void_p",
            "k32.CloseHandle.argtypes = [ctypes.c_void_p]",
            "k32.CloseHandle.restype = ctypes.c_int",
            "k32.CreateIoCompletionPort.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32]",
            "k32.CreateIoCompletionPort.restype = ctypes.c_void_p",
            "k32.PostQueuedCompletionStatus.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_size_t, ctypes.c_void_p]",
            "k32.PostQueuedCompletionStatus.restype = ctypes.c_int",
            "k32.GetQueuedCompletionStatus.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32), ctypes.POINTER(ctypes.c_size_t), ctypes.POINTER(ctypes.c_void_p), ctypes.c_uint32]",
            "k32.GetQueuedCompletionStatus.restype = ctypes.c_int",
            "SZ = 65536",
            "ptr_re = k32.VirtualAlloc(None, SZ, 0x3000, 0x04)",
            "ptr_dec = k32.VirtualAlloc(None, SZ, 0x3000, 0x04)",
            "ptr_dvm = k32.VirtualAlloc(None, SZ, 0x3000, 0x04)",
            "assert ptr_re and ptr_dec and ptr_dvm",
            "ctypes.memset(ptr_re, 0xAA, SZ)",
            "ctypes.memset(ptr_dec, 0xBB, SZ)",
            "ctypes.memset(ptr_dvm, 0xCC, SZ)",
            "INVALID_H = ctypes.c_void_p(-1).value",
            "h_sec_a = k32.CreateFileMappingW(INVALID_H, None, 0x04, 0, SZ, None)",
            "assert h_sec_a",
            "view_a = k32.MapViewOfFile(h_sec_a, 0x0002, 0, 0, SZ)",
            "assert view_a",
            "ctypes.c_uint64.from_address(view_a).value = 0x123456789ABCDEF0",
            "assert k32.CloseHandle(h_sec_a) != 0",
            "extra_secs = []",
            "reused_slot = False",
            "for _ in range(16):",
            "    hb = k32.CreateFileMappingW(INVALID_H, None, 0x04, 0, SZ, None)",
            "    assert hb",
            "    vb = k32.MapViewOfFile(hb, 0x0002, 0, 0, SZ)",
            "    assert vb",
            "    ctypes.c_uint64.from_address(vb).value = 0x0FEDCBA987654321",
            "    extra_secs.append((hb, vb))",
            "    if hb == h_sec_a:",
            "        reused_slot = True",
            "        break",
            "ws.joinpath('c0.ready').write_text('1')",
            "while not ws.joinpath('c1.go').exists(): time.sleep(0.01)",
            "assert k32.VirtualFree(ptr_re, 0, 0x8000) != 0",
            "ptr_re2 = k32.VirtualAlloc(ptr_re, SZ, 0x3000, 0x04)",
            "assert ptr_re2 == ptr_re",
            "assert k32.VirtualFree(ptr_dec + 4096, 4096, 0x4000) != 0",
            "assert k32.VirtualAlloc(ptr_dec + 4096, 4096, 0x1000, 0x04) == ptr_dec + 4096",
            "assert k32.DiscardVirtualMemory(ptr_dvm + 4096, 4096) == 0",
            "iocp = k32.CreateIoCompletionPort(INVALID_H, None, 0, 1)",
            "assert iocp",
            "TOTAL_PKTS = 65537",
            "for k in range(TOTAL_PKTS):",
            "    assert k32.PostQueuedCompletionStatus(iocp, k & 0xFFFF, k, None) != 0",
            "sa, sb = socket.socketpair()",
            "sa.sendall(b'PREFETCH_SELECT_PAYLOAD\\n')",
            "time.sleep(0.03)",
            "ws.joinpath('c1.ready').write_text('1')",
            "while not ws.joinpath('verify.go').exists(): time.sleep(0.01)",
            "re_bytes = (ctypes.c_uint8 * SZ).from_address(ptr_re)",
            "re_all_zero = all(b == 0 for b in re_bytes)",
            "dec_p0_ok = all(b == 0xBB for b in (ctypes.c_uint8 * 4096).from_address(ptr_dec))",
            "dec_p1_zero = all(b == 0 for b in (ctypes.c_uint8 * 4096).from_address(ptr_dec + 4096))",
            "dvm_p0_ok = all(b == 0xCC for b in (ctypes.c_uint8 * 4096).from_address(ptr_dvm))",
            "dvm_p1_zero = all(b == 0 for b in (ctypes.c_uint8 * 4096).from_address(ptr_dvm + 4096))",
            "ctypes.memset(ptr_dec, 0xDD, 4096)",
            "ctypes.memset(ptr_dec + 8192, 0xEE, 4096)",
            "assert k32.VirtualFree(ptr_dec + 4096, 4096, 0x4000) != 0",
            "assert k32.VirtualAlloc(ptr_dec, 12288, 0x1000, 0x04) == ptr_dec",
            "mixed_p0_preserved = all(b == 0xDD for b in (ctypes.c_uint8 * 4096).from_address(ptr_dec))",
            "mixed_p1_zeroed = all(b == 0 for b in (ctypes.c_uint8 * 4096).from_address(ptr_dec + 4096))",
            "mixed_p2_preserved = all(b == 0xEE for b in (ctypes.c_uint8 * 4096).from_address(ptr_dec + 8192))",
            "closed_view_a_val = ctypes.c_uint64.from_address(view_a).value",
            "rlist, _, _ = select.select([sb], [], [], 0.0)",
            "select_ready = (len(rlist) == 1)",
            "prefetched = sb.recv(64)",
            "sa.sendall(b'POST_RESTORE_PAIR_OK\\n')",
            "post_pair = sb.recv(64)",
            "sa.close()",
            "sb.close()",
            "nbytes = ctypes.c_uint32(0)",
            "ckey = ctypes.c_size_t(0)",
            "ovp = ctypes.c_void_p(0)",
            "popped = 0",
            "fifo_exact = True",
            "for expected_k in range(TOTAL_PKTS):",
            "    if k32.GetQueuedCompletionStatus(iocp, ctypes.byref(nbytes), ctypes.byref(ckey), ctypes.byref(ovp), 1000) == 0:",
            "        fifo_exact = False",
            "        break",
            "    if ckey.value != expected_k:",
            "        fifo_exact = False",
            "        break",
            "    popped += 1",
            "ws.joinpath('mem_verified.json').write_text(json.dumps({",
            "    'reused_slot': reused_slot,",
            "    're_all_zero': re_all_zero,",
            "    'dec_p0_ok': dec_p0_ok,",
            "    'dec_p1_zero': dec_p1_zero,",
            "    'dvm_p0_ok': dvm_p0_ok,",
            "    'dvm_p1_zero': dvm_p1_zero,",
            "    'mixed_p0_preserved': mixed_p0_preserved,",
            "    'mixed_p1_zeroed': mixed_p1_zeroed,",
            "    'mixed_p2_preserved': mixed_p2_preserved,",
            "    'closed_view_a_hex': hex(closed_view_a_val),",
            "    'select_ready': select_ready,",
            "    'prefetched': prefetched.decode('utf-8').strip(),",
            "    'post_pair': post_pair.decode('utf-8').strip(),",
            "    'iocp_popped': popped,",
            "    'iocp_fifo_exact': fifo_exact,",
            "}))",
        ]
        .join("\n"),
    )
    .unwrap();

    let (mlrec, mhp) = launch_instrumented(
        py_exe,
        &["-u".into(), mem_py.display().to_string()],
        Some(&mws),
        &[],
        &dll,
        None,
        None,
    )
    .unwrap();

    let wait_f = |p: PathBuf| {
        let t0 = Instant::now();
        while !p.exists() {
            assert!(
                t0.elapsed() < Duration::from_secs(20),
                "timed out waiting for {}",
                p.display()
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    };

    wait_f(mws.join("c0.ready"));
    let mc0 = tmp.path().join("mem_c0.ntcr");
    checkpoint_process(mlrec.pid, &mc0, None).unwrap();

    fs::write(mws.join("c1.go"), b"1").unwrap();
    wait_f(mws.join("c1.ready"));
    let mc1 = tmp.path().join("mem_c1.ntcr");
    checkpoint_process(mlrec.pid, &mc1, Some(&mc0)).unwrap();

    unsafe {
        let _ = TerminateProcess(mhp, 0);
        let _ = WaitForSingleObject(mhp, 5_000);
        let _ = CloseHandle(mhp);
    }

    fs::write(mws.join("verify.go"), b"1").unwrap();
    let mut mropts = RestoreOptions::basic(mc1, dll.clone(), "mem-soundness-rest".into());
    mropts.workspace_root = Some(mws.clone());
    mropts.strict_fidelity = true;
    mropts.stdout_log = Some(tmp.path().join("mem_soundness.log"));
    mropts.stderr_log = mropts.stdout_log.clone();

    let (mrrec, mh_rest) = restore_from_image(&mropts).unwrap();
    assert!(mrrec.handle_fidelity.failed_slots.is_empty());
    assert_eq!(mrrec.handle_fidelity.iocp_failures, 0);

    let mut mec = 1u32;
    unsafe {
        let _ = WaitForSingleObject(mh_rest, 25_000);
        let _ = GetExitCodeProcess(mh_rest, &mut mec);
        let _ = CloseHandle(mh_rest);
    }
    assert_eq!(
        mec,
        0,
        "mem_soundness restore exited 0x{mec:08x}; log={}",
        fs::read_to_string(mropts.stdout_log.as_ref().unwrap()).unwrap_or_default()
    );

    let mrep: Value =
        serde_json::from_str(&fs::read_to_string(mws.join("mem_verified.json")).unwrap()).unwrap();
    assert_eq!(mrep["re_all_zero"].as_bool(), Some(true), "mrep={mrep}");
    assert_eq!(mrep["dec_p0_ok"].as_bool(), Some(true), "mrep={mrep}");
    assert_eq!(mrep["dec_p1_zero"].as_bool(), Some(true), "mrep={mrep}");
    assert_eq!(mrep["dvm_p0_ok"].as_bool(), Some(true), "mrep={mrep}");
    assert_eq!(mrep["dvm_p1_zero"].as_bool(), Some(true), "mrep={mrep}");
    assert_eq!(mrep["mixed_p0_preserved"].as_bool(), Some(true), "mrep={mrep}");
    assert_eq!(mrep["mixed_p1_zeroed"].as_bool(), Some(true), "mrep={mrep}");
    assert_eq!(mrep["mixed_p2_preserved"].as_bool(), Some(true), "mrep={mrep}");
    assert_eq!(
        mrep["closed_view_a_hex"].as_str(),
        Some("0x123456789abcdef0"),
        "mrep={mrep}"
    );
    assert_eq!(mrep["select_ready"].as_bool(), Some(true), "mrep={mrep}");
    assert_eq!(
        mrep["prefetched"].as_str(),
        Some("PREFETCH_SELECT_PAYLOAD"),
        "mrep={mrep}"
    );
    assert_eq!(
        mrep["post_pair"].as_str(),
        Some("POST_RESTORE_PAIR_OK"),
        "mrep={mrep}"
    );
    assert_eq!(mrep["iocp_popped"].as_u64(), Some(65537), "mrep={mrep}");
    assert_eq!(mrep["iocp_fifo_exact"].as_bool(), Some(true), "mrep={mrep}");

    let pws = tmp.path().join("proxy_iso_ws");
    fs::create_dir_all(&pws).unwrap();
    let backend_port = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let iso_pipe = format!(
        "ntcr_iso_proxy_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let mut proxy =
        start_tcp_stream_proxy("127.0.0.1:0", &format!("127.0.0.1:{backend_port}"), &iso_pipe)
            .unwrap();
    let proxy_addr = proxy.listen_addr;

    let iso_js = pws.join("iso_srv.js");
    fs::write(
        &iso_js,
        [
            "const net = require('net');",
            "const fs = require('fs');",
            &format!("const PORT = {backend_port};"),
            "let nextConn = 1;",
            "const srv = net.createServer((sock) => {",
            "  sock.setNoDelay(true);",
            "  const cid = nextConn++;",
            "  let buf = '';",
            "  sock.on('data', (chunk) => {",
            "    buf += chunk.toString('utf8');",
            "    let nl;",
            "    while ((nl = buf.indexOf('\\n')) !== -1) {",
            "      const cmd = buf.slice(0, nl).trim();",
            "      buf = buf.slice(nl + 1);",
            "      if (!cmd) continue;",
            "      sock.write(JSON.stringify({ conn_id: cid, cmd }) + '\\n');",
            "    }",
            "  });",
            "});",
            "srv.listen(PORT, '127.0.0.1', () => {",
            "  fs.writeFileSync('iso.ready', '1');",
            "});",
        ]
        .join("\n"),
    )
    .unwrap();

    let (plrec, php) = launch_instrumented(
        node_exe,
        &[iso_js.display().to_string()],
        Some(&pws),
        &[],
        &dll,
        None,
        None,
    )
    .unwrap();
    wait_f(pws.join("iso.ready"));

    let mut client_a = TcpStream::connect_timeout(&proxy_addr, Duration::from_secs(3)).unwrap();
    client_a.set_nodelay(true).unwrap();
    let mut reader_a = BufReader::new(client_a.try_clone().unwrap());
    client_a.write_all(b"HELLO_A\n").unwrap();
    let mut la = String::new();
    reader_a.read_line(&mut la).unwrap();
    let ja: Value = serde_json::from_str(la.trim()).unwrap();
    assert_eq!(ja["conn_id"].as_u64(), Some(1));

    let mut client_b = TcpStream::connect_timeout(&proxy_addr, Duration::from_secs(3)).unwrap();
    client_b.set_nodelay(true).unwrap();
    client_b
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut reader_b = BufReader::new(client_b.try_clone().unwrap());
    client_b.write_all(b"HELLO_B\n").unwrap();
    let mut lb = String::new();
    reader_b.read_line(&mut lb).unwrap();
    let jb: Value = serde_json::from_str(lb.trim()).unwrap();
    assert_eq!(jb["conn_id"].as_u64(), Some(2));

    std::thread::sleep(Duration::from_millis(30));
    let iso_ckpt = tmp.path().join("iso_srv.ntcr");
    checkpoint_process(plrec.pid, &iso_ckpt, None).unwrap();

    drop(reader_a);
    drop(client_a);
    let wait_disc = Instant::now();
    while wait_disc.elapsed() < Duration::from_secs(3) {
        if let Ok(ProxyControlResp::Status {
            active_sessions, ..
        }) = send_proxy_control_rpc(&iso_pipe, &ProxyControlReq::Status)
        {
            if active_sessions == 1 {
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(10));
    }

    let mut client_c = TcpStream::connect_timeout(&proxy_addr, Duration::from_secs(3)).unwrap();
    client_c.set_nodelay(true).unwrap();
    client_c
        .set_read_timeout(Some(Duration::from_millis(600)))
        .unwrap();
    let mut reader_c = BufReader::new(client_c.try_clone().unwrap());
    client_c.write_all(b"HELLO_C\n").unwrap();
    let mut lc = String::new();
    reader_c.read_line(&mut lc).unwrap();
    let jc: Value = serde_json::from_str(lc.trim()).unwrap();
    assert_eq!(jc["conn_id"].as_u64(), Some(3));

    unsafe {
        let _ = TerminateProcess(php, 1);
        let _ = WaitForSingleObject(php, 5_000);
        let _ = CloseHandle(php);
    }
    std::thread::sleep(Duration::from_millis(40));

    let mut propts = RestoreOptions::basic(iso_ckpt, dll, "iso-restored".into());
    propts.workspace_root = Some(pws.clone());
    propts.tcp_proxy_pipe = Some(iso_pipe);
    let (_, ph_rest) = restore_from_image(&propts).unwrap();

    client_b.write_all(b"VERIFY_B\n").unwrap();
    let mut lb2 = String::new();
    reader_b.read_line(&mut lb2).unwrap();
    let jb2: Value = serde_json::from_str(lb2.trim()).unwrap();
    assert_eq!(
        jb2["conn_id"].as_u64(),
        Some(2),
        "Client B must stay bound to its own session conn_id=2"
    );

    let _ = client_c.write_all(b"PROBE_HIJACK_A\n");
    let mut lc2 = String::new();
    if let Ok(n) = reader_c.read_line(&mut lc2) {
        if n > 0 {
            let jc2: Value = serde_json::from_str(lc2.trim()).unwrap();
            assert_ne!(
                jc2["conn_id"].as_u64(),
                Some(1),
                "newcomer Client C must NEVER hijack disconnected Client A session conn_id=1"
            );
        }
    }

    drop(reader_b);
    drop(client_b);
    drop(reader_c);
    drop(client_c);
    proxy.shutdown();
    unsafe {
        let _ = TerminateProcess(ph_rest, 0);
        let _ = WaitForSingleObject(ph_rest, 5_000);
        let _ = CloseHandle(ph_rest);
    }
}

#[test]
fn unlaunched_native_100k_heaps_aligned_crt_fds_tls_expansion_and_recursive_cr() {
    let dll = runtime_dll_path();
    let exe = dll.parent().unwrap().join("ntcr-unlaunched-native.exe");
    assert!(exe.exists(), "missing {}", exe.display());

    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("unlaunched_native_ws");
    fs::create_dir_all(&ws).unwrap();

    let mut child = Command::new(&exe)
        .arg(&ws)
        .current_dir(&ws)
        .spawn()
        .unwrap();
    let orig_pid = child.id();

    let t0 = Instant::now();
    while !ws.join("unlaunched.ready").exists() {
        assert!(
            t0.elapsed() < Duration::from_secs(20),
            "unlaunched native target did not reach ready state"
        );
        std::thread::sleep(Duration::from_millis(15));
    }

    let g0_ckpt = tmp.path().join("unlaunched_g0.ntcr");
    let rec0 = checkpoint_process(orig_pid, &g0_ckpt, None).unwrap();
    assert!(
        !rec0.runtime_instrumented,
        "ongoing unlaunched process must report runtime_instrumented == false"
    );

    unsafe {
        let hp = windows::Win32::System::Threading::OpenProcess(
            windows::Win32::System::Threading::PROCESS_QUERY_INFORMATION
                | windows::Win32::System::Threading::PROCESS_VM_READ,
            false,
            orig_pid,
        )
        .unwrap();
        let live_mods = ntcr_sys::walk_remote_peb_modules(hp).unwrap();
        let _ = CloseHandle(hp);
        assert!(
            !live_mods
                .iter()
                .any(|m| m.full_path.to_ascii_lowercase().contains("ntcr_probe.dll")),
            "ntcr_probe.dll must be unloaded from live target after capture"
        );
    }
    assert!(
        child.try_wait().unwrap().is_none(),
        "live unlaunched target must continue running undisturbed after checkpoint"
    );
    let _ = child.kill();
    let _ = child.wait();

    fs::write(ws.join("gen0.go"), b"1").unwrap();

    let mut ropts0 = RestoreOptions::basic(g0_ckpt.clone(), dll.clone(), "unlaunched-g1".into());
    ropts0.workspace_root = Some(ws.clone());
    ropts0.strict_fidelity = true;
    ropts0.stdout_log = Some(tmp.path().join("unlaunched_g1.log"));
    ropts0.stderr_log = ropts0.stdout_log.clone();
    let (rrec1, h_g1) = restore_from_image(&ropts0).unwrap();
    assert_ne!(rrec1.restored_pid, orig_pid);

    let t1 = Instant::now();
    while !ws.join("gen1.ready").exists() {
        let mut ec = 0u32;
        unsafe {
            if WaitForSingleObject(h_g1, 10) == WAIT_OBJECT_0 {
                let _ = GetExitCodeProcess(h_g1, &mut ec);
                let g1_log =
                    fs::read_to_string(tmp.path().join("unlaunched_g1.log")).unwrap_or_default();
                panic!("gen1 exited prematurely with 0x{ec:08x}; log={g1_log}");
            }
        }
        assert!(
            t1.elapsed() < Duration::from_secs(20),
            "gen1 did not reach gen1.ready"
        );
    }

    let g1_ckpt = tmp.path().join("unlaunched_g1_delta.ntcr");
    let rec1 = checkpoint_process(rrec1.restored_pid, &g1_ckpt, Some(&g0_ckpt)).unwrap();
    assert!(rec1.runtime_instrumented && rec1.incremental);

    unsafe {
        let _ = TerminateProcess(h_g1, 0);
        let _ = WaitForSingleObject(h_g1, 5_000);
        let _ = CloseHandle(h_g1);
    }

    fs::write(ws.join("gen1.go"), b"1").unwrap();

    let mut ropts1 = RestoreOptions::basic(g1_ckpt, dll, "unlaunched-g2".into());
    ropts1.workspace_root = Some(ws.clone());
    ropts1.strict_fidelity = true;
    ropts1.stdout_log = Some(tmp.path().join("unlaunched_g2.log"));
    ropts1.stderr_log = ropts1.stdout_log.clone();
    let (rrec2, h_g2) = restore_from_image(&ropts1).unwrap();
    assert_ne!(rrec2.restored_pid, rrec1.restored_pid);
    assert_ne!(rrec2.restored_pid, orig_pid);

    let mut ec2 = 1u32;
    unsafe {
        let w = WaitForSingleObject(h_g2, 20_000);
        assert_eq!(w, WAIT_OBJECT_0, "gen2 timed out");
        let _ = GetExitCodeProcess(h_g2, &mut ec2);
        let _ = CloseHandle(h_g2);
    }
    assert_eq!(
        ec2,
        0,
        "gen2 exited with 0x{ec2:08x}; log={}",
        fs::read_to_string(tmp.path().join("unlaunched_g2.log")).unwrap_or_default()
    );

    let done_val: Value =
        serde_json::from_str(&fs::read_to_string(ws.join("unlaunched_done.json")).unwrap())
            .unwrap();
    assert_eq!(done_val["init_pid"].as_u64(), Some(orig_pid as u64));
    assert_eq!(
        done_val["gen1_pid"].as_u64(),
        Some(rrec1.restored_pid as u64)
    );
    assert_eq!(
        done_val["gen2_pid"].as_u64(),
        Some(rrec2.restored_pid as u64)
    );
    assert_eq!(done_val["input_hash_ok"].as_bool(), Some(true));

    let sparse_out_text = fs::read_to_string(ws.join("sparse_out.bin")).unwrap();
    assert_eq!(
        sparse_out_text,
        "PRE_ATTACH_HEADER_LINE\nPOST_GEN2_TRAILER_OK\n"
    );
}

#[test]
fn unlaunched_live_cpython_313_open_files_threads_cow_fork_and_delta_cr() {
    let py_exe_buf = python_exe_path();
    let py_exe = py_exe_buf.as_path();
    let dll = runtime_dll_path();
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("unlaunched_py_ws");
    fs::create_dir_all(&ws).unwrap();

    let mut stream_bytes = vec![0u8; 32768];
    for (i, b) in stream_bytes.iter_mut().enumerate() {
        *b = ((i.wrapping_mul(97).wrapping_add(31)) & 0xFF) as u8;
    }
    let expected_sha = {
        use std::io::Write;
        let mut f = fs::File::create(ws.join("stream_in.bin")).unwrap();
        f.write_all(&stream_bytes).unwrap();
        blake3::hash(&stream_bytes).to_hex().to_string()
    };

    let script = ws.join("unlaunched_worker.py");
    fs::write(
        &script,
        [
            "import ctypes, hashlib, json, msvcrt, os, pathlib, threading, time",
            "k32 = ctypes.windll.kernel32",
            "ws = pathlib.Path('.')",
            "init_pid = int(k32.GetCurrentProcessId())",
            "table = {f'k_{i}': bytearray((i % 251,)) * 48 for i in range(25000)}",
            "fin = open('stream_in.bin', 'rb', buffering=4096)",
            "head_chunk = fin.read(8192)",
            "fin_fd = fin.fileno()",
            "fin_osf = msvcrt.get_osfhandle(fin_fd)",
            "tls_ns = threading.local()",
            "tls_ns.tag = 'MAIN_TSS_ALIVE'",
            "ev = threading.Event()",
            "worker_res = {}",
            "def bg_worker():",
            "    pre_tid = threading.get_ident()",
            "    tls_ns.tag = 'BG_WORKER_TSS_OK'",
            "    worker_res['ready'] = True",
            "    ev.wait()",
            "    worker_res['after_pid'] = int(k32.GetCurrentProcessId())",
            "    worker_res['ident_preserved'] = (threading.get_ident() == pre_tid)",
            "    worker_res['tag'] = tls_ns.tag",
            "th = threading.Thread(target=bg_worker)",
            "th.start()",
            "while not worker_res.get('ready'):",
            "    time.sleep(0.005)",
            "time.sleep(0.03)",
            "ws.joinpath('py_unlaunched.ready').write_text(json.dumps({'pid': init_pid, 'fd': fin_fd, 'osf': fin_osf}))",
            "while not ws.joinpath('py.stage1').exists():",
            "    time.sleep(0.01)",
            "table['post_attach_gen1'] = bytearray(b'DELTA_DIRTY') * 8",
            "ws.joinpath('py_gen1.ready').write_text(str(int(k32.GetCurrentProcessId())))",
            "while not ws.joinpath('py.go').exists():",
            "    time.sleep(0.01)",
            "try:",
            "    rest_chunk = fin.read()",
            "    fin.close()",
            "    full_data = head_chunk + rest_chunk",
            "finally:",
            "    ev.set()",
            "th.join(timeout=5.0)",
            "for idx in range(0, 25000, 3):",
            "    del table[f'k_{idx}']",
            "ebuf = ctypes.create_unicode_buffer(256)",
            "en = int(k32.GetEnvironmentVariableW('NTCR_BRANCH_ID', ebuf, 256))",
            "bid = ebuf.value if en > 0 else 'single'",
            "after_pid = int(k32.GetCurrentProcessId())",
            "rep = {",
            "    'branch': bid,",
            "    'init_pid': init_pid,",
            "    'after_pid': after_pid,",
            "    'total_bytes': len(full_data),",
            "    'first_b': full_data[0],",
            "    'mid_b': full_data[8192],",
            "    'last_b': full_data[-1],",
            "    'main_tss': tls_ns.tag,",
            "    'worker': worker_res,",
            "    'has_delta_key': ('post_attach_gen1' in table),",
            "    'remaining_keys': len(table),",
            "}",
            "ws.joinpath(f'py_out_{bid}.json').write_text(json.dumps(rep))",
        ]
        .join("\n"),
    )
    .unwrap();

    let mut py_child = Command::new(py_exe)
        .args(["-u", script.to_str().unwrap()])
        .current_dir(&ws)
        .spawn()
        .unwrap();
    let orig_pid = py_child.id();

    let t0 = Instant::now();
    while !ws.join("py_unlaunched.ready").exists() {
        assert!(
            t0.elapsed() < Duration::from_secs(20),
            "unlaunched python.exe did not become ready"
        );
        std::thread::sleep(Duration::from_millis(15));
    }

    let py_ckpt = tmp.path().join("unlaunched_py.ntcr");
    let ckpt_rec = checkpoint_process(orig_pid, &py_ckpt, None).unwrap();
    assert!(!ckpt_rec.runtime_instrumented);
    assert!(py_child.try_wait().unwrap().is_none());
    let _ = py_child.kill();
    let _ = py_child.wait();

    fs::write(ws.join("py.stage1"), b"1").unwrap();

    let mut ropts_g1 = RestoreOptions::basic(py_ckpt.clone(), dll.clone(), "py-gen1".into());
    ropts_g1.workspace_root = Some(ws.clone());
    ropts_g1.stdout_log = Some(tmp.path().join("py_gen1.log"));
    ropts_g1.stderr_log = ropts_g1.stdout_log.clone();
    let (py_g1_rec, h_py_g1) = restore_from_image(&ropts_g1).unwrap();
    assert_ne!(py_g1_rec.restored_pid, orig_pid);

    let tg1 = Instant::now();
    while !ws.join("py_gen1.ready").exists() {
        assert!(
            tg1.elapsed() < Duration::from_secs(20),
            "restored CPython gen1 did not reach py_gen1.ready; log={}",
            fs::read_to_string(tmp.path().join("py_gen1.log")).unwrap_or_default()
        );
        std::thread::sleep(Duration::from_millis(10));
    }

    let py_delta_ckpt = tmp.path().join("unlaunched_py_delta.ntcr");
    let delta_rec =
        checkpoint_process(py_g1_rec.restored_pid, &py_delta_ckpt, Some(&py_ckpt)).unwrap();
    assert!(delta_rec.runtime_instrumented && delta_rec.incremental);

    unsafe {
        let _ = TerminateProcess(h_py_g1, 0);
        let _ = WaitForSingleObject(h_py_g1, 5_000);
        let _ = CloseHandle(h_py_g1);
    }

    fs::write(ws.join("py.go"), b"1").unwrap();

    let specs: Vec<BranchSpec> = (0..3)
        .map(|i| BranchSpec {
            branch_id: format!("ufork_{i}"),
            extra_env: Vec::new(),
            overlay_dir: None,
            stdout_log: Some(tmp.path().join(format!("py_ufork_{i}.log"))),
        })
        .collect();
    let fork_rec =
        fork_branches_from_image(&py_delta_ckpt, &dll, Some(&ws), &specs, Some(20_000)).unwrap();
    assert_eq!(fork_rec.branches.len(), 3);
    assert!(!expected_sha.is_empty());

    for b in &fork_rec.branches {
        let branch_log =
            fs::read_to_string(tmp.path().join(format!("py_ufork_{}.log", b.branch_id)))
                .unwrap_or_default();
        assert_eq!(
            b.exit_code,
            Some(0),
            "unlaunched CPython fork branch {} failed with {:?}; log={branch_log}",
            b.branch_id,
            b.exit_code
        );
        assert!(
            !branch_log.contains("KeyError") && !branch_log.contains("Traceback"),
            "unexpected CPython stderr exception in branch {}: {branch_log}",
            b.branch_id
        );
        assert_ne!(b.pid, orig_pid);
        assert_ne!(b.pid, py_g1_rec.restored_pid);
        let out_j: Value = serde_json::from_str(
            &fs::read_to_string(ws.join(format!("py_out_{}.json", b.branch_id))).unwrap(),
        )
        .unwrap();
        assert_eq!(out_j["init_pid"].as_u64(), Some(orig_pid as u64));
        assert_eq!(out_j["after_pid"].as_u64(), Some(b.pid as u64));
        assert_eq!(out_j["total_bytes"].as_u64(), Some(32768));
        assert_eq!(out_j["first_b"].as_u64(), Some(stream_bytes[0] as u64));
        assert_eq!(out_j["mid_b"].as_u64(), Some(stream_bytes[8192] as u64));
        assert_eq!(out_j["last_b"].as_u64(), Some(stream_bytes[32767] as u64));
        assert_eq!(out_j["main_tss"].as_str(), Some("MAIN_TSS_ALIVE"));
        assert_eq!(out_j["has_delta_key"].as_bool(), Some(true));
        assert_eq!(out_j["worker"]["tag"].as_str(), Some("BG_WORKER_TSS_OK"));
        assert_eq!(out_j["worker"]["ident_preserved"].as_bool(), Some(true));
        assert_eq!(out_j["worker"]["after_pid"].as_u64(), Some(b.pid as u64));
    }
}

#[test]
fn unlaunched_live_ffmpeg_mid_transcode_checkpoint_kill_and_restore() {
    let mut cands = vec![
        PathBuf::from(r"C:\ProgramData\chocolatey\lib\ffmpeg\tools\ffmpeg\bin\ffmpeg.exe"),
        PathBuf::from(r"C:\ProgramData\chocolatey\bin\ffmpeg.exe"),
        std::env::var("USERPROFILE")
            .map(PathBuf::from)
            .unwrap_or_default()
            .join(r"scoop\apps\ffmpeg\current\bin\ffmpeg.exe"),
    ];
    if let Ok(up) = std::env::var("USERPROFILE") {
        let winget = PathBuf::from(up).join(r"AppData\Local\Microsoft\WinGet\Packages");
        if winget.exists() {
            for entry in walkdir::WalkDir::new(&winget).into_iter().flatten() {
                if entry
                    .file_name()
                    .to_string_lossy()
                    .eq_ignore_ascii_case("ffmpeg.exe")
                {
                    cands.push(entry.path().to_path_buf());
                }
            }
        }
    }
    let Some(ffmpeg_exe) = cands.into_iter().find(|p| {
        if !p.is_file() {
            return false;
        }
        if fs::metadata(p).map(|m| m.len() < 500_000).unwrap_or(true) {
            return false;
        }
        Command::new(p)
            .args(["-hide_banner", "-encoders"])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).contains("libx264"))
            .unwrap_or(false)
    }) else {
        return;
    };

    let dll = runtime_dll_path();
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ffmpeg_ws");
    fs::create_dir_all(&ws).unwrap();

    let src_vid = ws.join("src_input.nut");
    let gen_status = Command::new(&ffmpeg_exe)
        .args([
            "-y",
            "-hide_banner",
            "-loglevel",
            "error",
            "-f",
            "lavfi",
            "-i",
            "testsrc2=size=640x360:rate=30:duration=12",
            "-c:v",
            "rawvideo",
            src_vid.to_str().unwrap(),
        ])
        .current_dir(&ws)
        .status()
        .unwrap();
    assert!(gen_status.success());

    let out_vid = ws.join("encoded_out.mp4");
    let mut ff_child = Command::new(&ffmpeg_exe)
        .args([
            "-y",
            "-hide_banner",
            "-loglevel",
            "error",
            "-threads",
            "2",
            "-i",
            src_vid.to_str().unwrap(),
            "-c:v",
            "libx264",
            "-preset",
            "veryslow",
            "-crf",
            "22",
            out_vid.to_str().unwrap(),
        ])
        .current_dir(&ws)
        .spawn()
        .unwrap();
    let orig_pid = ff_child.id();

    let t0 = Instant::now();
    loop {
        if t0.elapsed() >= Duration::from_millis(250) && out_vid.exists() {
            break;
        }
        if let Some(st) = ff_child.try_wait().unwrap() {
            panic!("ffmpeg finished before mid-transcode capture ({st})");
        }
        assert!(t0.elapsed() < Duration::from_secs(15));
        std::thread::sleep(Duration::from_millis(10));
    }

    let ff_ckpt = tmp.path().join("ffmpeg_mid.ntcr");
    let ckpt_rec = checkpoint_process(orig_pid, &ff_ckpt, None).unwrap();
    assert!(!ckpt_rec.runtime_instrumented);

    let _ = ff_child.kill();
    let _ = ff_child.wait();

    let mut ropts = RestoreOptions::basic(ff_ckpt, dll, "ffmpeg-restored".into());
    ropts.workspace_root = Some(ws.clone());
    let (rrec, h_rest) = restore_from_image(&ropts).unwrap();
    assert_ne!(rrec.restored_pid, orig_pid);

    let mut ec = 1u32;
    unsafe {
        let w = WaitForSingleObject(h_rest, 30_000);
        assert_eq!(w, WAIT_OBJECT_0, "restored ffmpeg timed out");
        let _ = GetExitCodeProcess(h_rest, &mut ec);
        let _ = CloseHandle(h_rest);
    }
    assert_eq!(ec, 0, "restored ffmpeg exited with 0x{ec:08x}");

    let verify_status = Command::new(&ffmpeg_exe)
        .args([
            "-v",
            "error",
            "-i",
            out_vid.to_str().unwrap(),
            "-f",
            "null",
            "-",
        ])
        .current_dir(&ws)
        .status()
        .unwrap();
    assert!(
        verify_status.success(),
        "restored ffmpeg output stream failed decode validation"
    );
    let final_len = fs::metadata(&out_vid).unwrap().len();
    assert!(final_len > 200_000, "unexpectedly small output {final_len}");
}

#[test]
fn core_cuda_vmm_hibernation_incremental_skip_and_fail_closed() {
    if !has_cuda_gpu() {
        return;
    }

    let dll = runtime_dll_path();
    let bin = workload_bin("ntcr-cuda-worker");
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("cuda_core_ws");
    fs::create_dir_all(&ws).unwrap();

    let vram_before_launch =
        ntcr_engine::cuda_broker::query_nvml_global_vram_by_uuid(&[0u8; 16], 0);

    let (launch_rec, h_orig) =
        launch_instrumented(&bin, &[ws.display().to_string()], Some(&ws), &[], &dll, None, None)
            .unwrap();

    let p1_file = ws.join("phase1.ready");
    let t0 = Instant::now();
    while !p1_file.exists() {
        assert!(
            t0.elapsed() < Duration::from_secs(20),
            "timed out waiting for CUDA phase1.ready"
        );
        std::thread::sleep(Duration::from_millis(15));
    }
    let p1_json: Value = serde_json::from_slice(&fs::read(&p1_file).unwrap()).unwrap();
    let weights_dptr = p1_json["weights_dptr"].as_u64().unwrap();
    let state_dptr = p1_json["state_dptr"].as_u64().unwrap();
    let desc_dptr = p1_json["desc_dptr"].as_u64().unwrap();
    let meta_dptr = p1_json["meta_dptr"].as_u64().unwrap();
    assert!((ntcr_format::CUDA_VMM_ARENA_BASE..ntcr_format::CUDA_VMM_ARENA_END).contains(&weights_dptr));
    assert!((ntcr_format::CUDA_VMM_ARENA_BASE..ntcr_format::CUDA_VMM_ARENA_END).contains(&state_dptr));
    assert!((ntcr_format::CUDA_VMM_ARENA_BASE..ntcr_format::CUDA_VMM_ARENA_END).contains(&desc_dptr));
    assert_eq!(meta_dptr - desc_dptr, 256);

    let base_ckpt = tmp.path().join("cuda_base.ntcr");
    let base_rec = checkpoint_process(launch_rec.pid, &base_ckpt, None).unwrap();
    assert!(base_rec.has_cuda_gpu);
    assert_eq!(base_rec.gpu_extents, 3);
    assert_eq!(base_rec.gpu_dtoh_bytes, 12 * 1024 * 1024 + 16);
    assert_eq!(base_rec.gpu_immutable_skipped_bytes, 0);

    fs::write(ws.join("phase2.go"), b"1").unwrap();
    let p2_file = ws.join("phase2.ready");
    let t1 = Instant::now();
    while !p2_file.exists() {
        assert!(
            t1.elapsed() < Duration::from_secs(20),
            "timed out waiting for CUDA phase2.ready"
        );
        std::thread::sleep(Duration::from_millis(15));
    }

    let inc_ckpt = tmp.path().join("cuda_inc.ntcr");
    let inc_rec = checkpoint_process(launch_rec.pid, &inc_ckpt, Some(&base_ckpt)).unwrap();
    assert!(inc_rec.incremental);
    assert!(inc_rec.has_cuda_gpu);
    assert_eq!(inc_rec.gpu_extents, 3);
    assert_eq!(inc_rec.gpu_immutable_skipped_bytes, 8 * 1024 * 1024);
    assert_eq!(inc_rec.gpu_dtoh_bytes, 4 * 1024 * 1024 + 16);
    assert!(
        inc_rec.file_bytes * 2 < base_rec.file_bytes,
        "incremental GPU checkpoint ({}) should be < 50% of base ({})",
        inc_rec.file_bytes,
        base_rec.file_bytes
    );

    let vram_while_active =
        ntcr_engine::cuda_broker::query_nvml_global_vram_by_uuid(&[0u8; 16], 0);

    unsafe {
        let _ = TerminateProcess(h_orig, 0);
        let _ = WaitForSingleObject(h_orig, 5_000);
        let _ = CloseHandle(h_orig);
    }
    std::thread::sleep(Duration::from_millis(120));

    if let (Some((free_before, _)), Some((free_active, _)), Some((free_hibernated, _))) = (
        vram_before_launch,
        vram_while_active,
        ntcr_engine::cuda_broker::query_nvml_global_vram_by_uuid(&[0u8; 16], 0),
    ) {
        assert!(
            free_hibernated > free_active + 8 * 1024 * 1024,
            "CUDA hibernation did not reclaim physical VRAM: before={free_before}, active={free_active}, hibernated={free_hibernated}"
        );
    }

    fs::write(ws.join("finish.go"), b"1").unwrap();
    let mut ropts = RestoreOptions::basic(inc_ckpt, dll.clone(), "cuda-restored".into());
    ropts.workspace_root = Some(ws.clone());
    ropts.strict_fidelity = true;
    let (rrec, h_rest) = restore_from_image(&ropts).unwrap();
    assert!(rrec.cuda_gpu_restored);
    assert_eq!(rrec.gpu_extents_restored, 3);
    assert_ne!(rrec.restored_pid, launch_rec.pid);

    let mut ec = 1u32;
    unsafe {
        let w = WaitForSingleObject(h_rest, 25_000);
        assert_eq!(w, WAIT_OBJECT_0, "restored CUDA worker timed out");
        let _ = GetExitCodeProcess(h_rest, &mut ec);
        let _ = CloseHandle(h_rest);
    }
    assert_eq!(ec, 0, "restored CUDA worker exited with 0x{ec:08x}");

    let done_json: Value =
        serde_json::from_slice(&fs::read(ws.join("cuda_done.json")).unwrap()).unwrap();
    assert_eq!(done_json["bitwise_match"].as_bool(), Some(true));
    assert_eq!(done_json["suballoc_range_verified"].as_bool(), Some(true));
    assert_eq!(done_json["post_seal_write_rejected"].as_bool(), Some(true));
    assert_eq!(done_json["vmm_freelist_reused"].as_bool(), Some(true));
    assert_eq!(done_json["translator_apis_ok"].as_bool(), Some(true));
    assert_eq!(done_json["global_step_count"].as_u64(), Some(8));
    assert_eq!(done_json["unqueried_global_accum"].as_u64(), Some(198));
    assert_eq!(done_json["meta_epochs_run"].as_u64(), Some(8));
    assert_eq!(
        done_json["canonical_ctx_before"].as_u64(),
        done_json["canonical_ctx_after"].as_u64()
    );
    assert_eq!(done_json["final_pid"].as_u64(), Some(rrec.restored_pid as u64));

    let other_ws = tmp.path().join("cuda_other_lineage_ws");
    fs::create_dir_all(&other_ws).unwrap();
    let (other_launch, h_other) = launch_instrumented(
        &bin,
        &[other_ws.display().to_string()],
        Some(&other_ws),
        &[("NTCR_CUDA_WEIGHT_SEED".into(), "0x13579BDF".into())],
        &dll,
        None,
        None,
    )
    .unwrap();
    let tp1 = Instant::now();
    while !other_ws.join("phase1.ready").exists() {
        assert!(tp1.elapsed() < Duration::from_secs(20));
        std::thread::sleep(Duration::from_millis(15));
    }
    let other_p1: Value =
        serde_json::from_slice(&fs::read(other_ws.join("phase1.ready")).unwrap()).unwrap();
    assert_eq!(other_p1["weights_dptr"].as_u64(), Some(weights_dptr));
    fs::write(other_ws.join("phase2.go"), b"1").unwrap();
    let tp2 = Instant::now();
    while !other_ws.join("phase2.ready").exists() {
        assert!(tp2.elapsed() < Duration::from_secs(20));
        std::thread::sleep(Duration::from_millis(15));
    }
    let cross_inc_ckpt = tmp.path().join("cuda_cross_lineage.ntcr");
    let cross_rec =
        checkpoint_process(other_launch.pid, &cross_inc_ckpt, Some(&base_ckpt)).unwrap();
    assert_eq!(
        cross_rec.gpu_immutable_skipped_bytes, 0,
        "unrelated parent lineage must never skip sealed weight DtoH"
    );
    assert_eq!(cross_rec.gpu_dtoh_bytes, 12 * 1024 * 1024 + 16);
    unsafe {
        let _ = TerminateProcess(h_other, 0);
        let _ = WaitForSingleObject(h_other, 5_000);
        let _ = CloseHandle(h_other);
    }
    fs::write(other_ws.join("finish.go"), b"1").unwrap();
    let mut cross_ropts =
        RestoreOptions::basic(cross_inc_ckpt, dll.clone(), "cuda-cross-restored".into());
    cross_ropts.workspace_root = Some(other_ws.clone());
    cross_ropts.strict_fidelity = true;
    let (_, h_cross_rest) = restore_from_image(&cross_ropts).unwrap();
    let mut cross_ec = 1u32;
    unsafe {
        let w = WaitForSingleObject(h_cross_rest, 25_000);
        assert_eq!(w, WAIT_OBJECT_0);
        let _ = GetExitCodeProcess(h_cross_rest, &mut cross_ec);
        let _ = CloseHandle(h_cross_rest);
    }
    assert_eq!(cross_ec, 0);
    let other_done: Value =
        serde_json::from_slice(&fs::read(other_ws.join("cuda_done.json")).unwrap()).unwrap();
    assert_eq!(other_done["bitwise_match"].as_bool(), Some(true));
    assert_ne!(
        other_done["gpu_state_blake3"].as_str(),
        done_json["gpu_state_blake3"].as_str()
    );

    let bad_ws = tmp.path().join("cuda_managed_ws");
    fs::create_dir_all(&bad_ws).unwrap();
    let (bad_launch, h_bad) = launch_instrumented(
        &bin,
        &[
            bad_ws.display().to_string(),
            "--test-unsupported-managed".into(),
        ],
        Some(&bad_ws),
        &[],
        &dll,
        None,
        None,
    )
    .unwrap();
    let t2 = Instant::now();
    while !bad_ws.join("managed.ready").exists() {
        assert!(t2.elapsed() < Duration::from_secs(15));
        std::thread::sleep(Duration::from_millis(15));
    }
    let bad_ckpt = tmp.path().join("should_fail_managed.ntcr");
    let bad_err = checkpoint_process(bad_launch.pid, &bad_ckpt, None).unwrap_err();
    assert!(
        format!("{bad_err:#}").contains("cuMemAllocManaged"),
        "expected fail-closed cuMemAllocManaged rejection, got: {bad_err:#}"
    );
    fs::write(bad_ws.join("managed.stop"), b"1").unwrap();
    unsafe {
        let _ = WaitForSingleObject(h_bad, 5_000);
        let _ = TerminateProcess(h_bad, 0);
        let _ = CloseHandle(h_bad);
    }
}

#[test]
fn core_cuda_shared_vram_weights_four_way_fork() {
    if !has_cuda_gpu() {
        return;
    }

    let dll = runtime_dll_path();
    let bin = workload_bin("ntcr-cuda-worker");
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("cuda_fork_ws");
    fs::create_dir_all(&ws).unwrap();

    let (launch_rec, h_orig) = launch_instrumented(
        &bin,
        &[ws.display().to_string(), "--hold-vram".into()],
        Some(&ws),
        &[],
        &dll,
        None,
        None,
    )
    .unwrap();

    let t0 = Instant::now();
    while !ws.join("phase1.ready").exists() {
        assert!(t0.elapsed() < Duration::from_secs(20));
        std::thread::sleep(Duration::from_millis(15));
    }
    fs::write(ws.join("phase2.go"), b"1").unwrap();
    let t1 = Instant::now();
    while !ws.join("phase2.ready").exists() {
        assert!(t1.elapsed() < Duration::from_secs(20));
        std::thread::sleep(Duration::from_millis(15));
    }

    let fork_ckpt = tmp.path().join("cuda_fork_template.ntcr");
    let ckpt_rec = checkpoint_process(launch_rec.pid, &fork_ckpt, None).unwrap();
    assert!(ckpt_rec.has_cuda_gpu);

    unsafe {
        let _ = TerminateProcess(h_orig, 0);
        let _ = WaitForSingleObject(h_orig, 5_000);
        let _ = CloseHandle(h_orig);
    }
    std::thread::sleep(Duration::from_millis(100));

    fs::write(ws.join("finish.go"), b"1").unwrap();
    let mut specs = Vec::with_capacity(4);
    let mut overlays = Vec::with_capacity(4);
    for idx in 0..4usize {
        let ov = tmp.path().join(format!("gpu_branch_{idx}"));
        fs::create_dir_all(&ov).unwrap();
        let bias = 101 + (idx as u32) * 31;
        fs::write(ov.join("branch_cfg.json"), format!("{{\"bias\": {bias}}}")).unwrap();
        overlays.push((ov.clone(), bias));
        specs.push(BranchSpec {
            branch_id: format!("gpu-b{idx}"),
            extra_env: Vec::new(),
            overlay_dir: Some(ov),
            stdout_log: Some(tmp.path().join(format!("gpu_b{idx}.log"))),
        });
    }

    let matrix = fork_branches_from_image(&fork_ckpt, &dll, Some(&ws), &specs, None).unwrap();
    assert_eq!(matrix.branch_count, 4);
    assert_eq!(matrix.gpu_shared_weights_bytes, 8 * 1024 * 1024);
    for br in &matrix.branches {
        assert_eq!(br.receipt.gpu_shared_imported_bytes, 8 * 1024 * 1024);
        assert_eq!(br.receipt.gpu_shared_imported_extents, 1);
    }

    let tw = Instant::now();
    loop {
        let ready = overlays
            .iter()
            .filter(|(ov, _)| ov.join("cuda_done.json").exists())
            .count();
        if ready == 4 {
            break;
        }
        assert!(
            tw.elapsed() < Duration::from_secs(30),
            "timed out waiting for 4 concurrent shared-VRAM CUDA fork branches"
        );
        std::thread::sleep(Duration::from_millis(15));
    }

    fs::write(ws.join("release_vram.go"), b"1").unwrap();

    let mut seen_digests = std::collections::HashSet::new();
    for (idx, (ov, expected_bias)) in overlays.iter().enumerate() {
        let bpid = matrix.branches[idx].pid;
        if let Ok(hp) = unsafe {
            windows::Win32::System::Threading::OpenProcess(
                windows::Win32::System::Threading::PROCESS_SYNCHRONIZE
                    | windows::Win32::System::Threading::PROCESS_QUERY_LIMITED_INFORMATION,
                false,
                bpid,
            )
        } {
            unsafe {
                let w = WaitForSingleObject(hp, 15_000);
                assert_eq!(w, WAIT_OBJECT_0);
                let mut ec = 1u32;
                let _ = GetExitCodeProcess(hp, &mut ec);
                let _ = CloseHandle(hp);
                assert_eq!(ec, 0, "forked CUDA branch {idx} failed with 0x{ec:08x}");
            }
        }
        let rep: Value =
            serde_json::from_slice(&fs::read(ov.join("cuda_done.json")).unwrap()).unwrap();
        assert_eq!(rep["bitwise_match"].as_bool(), Some(true));
        assert_eq!(rep["final_bias"].as_u64(), Some(*expected_bias as u64));
        assert_eq!(rep["final_pid"].as_u64(), Some(bpid as u64));
        let digest = rep["gpu_state_blake3"].as_str().unwrap().to_string();
        assert!(seen_digests.insert(digest));
    }
}

#[test]
fn core_unproxied_tcp_escrow_crash_inflight_frames_and_class61_iocp_restore() {
    use ntcr_engine::tcp_escrow::send_escrow_control_rpc;
    use ntcr_ipc::{EscrowControlReq, EscrowControlResp, ENV_TCP_ESCROW_PIPE};
    use std::io::{Read, Write};
    use std::net::TcpStream;

    let dll = runtime_dll_path();
    let ntcr_exe = workload_bin("ntcr");
    let worker_bin = workload_bin("ntcr-tcp-escrow-worker");
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("escrow_ws");
    fs::create_dir_all(&ws).unwrap();

    let pipe_tag = format!("core_e2e_{}", std::process::id());
    let mut escrow_daemon = Command::new(&ntcr_exe)
        .args(["escrow", "--ctl-pipe", &pipe_tag])
        .spawn()
        .unwrap();

    let td = Instant::now();
    loop {
        if let Ok(EscrowControlResp::Status { escrow_pid, .. }) =
            send_escrow_control_rpc(&pipe_tag, &EscrowControlReq::Status)
        {
            assert_eq!(escrow_pid, escrow_daemon.id());
            break;
        }
        assert!(td.elapsed() < Duration::from_secs(10));
        std::thread::sleep(Duration::from_millis(15));
    }

    let (launch_rec, h_srv) = launch_instrumented(
        &worker_bin,
        &[ws.display().to_string()],
        Some(&ws),
        &[(ENV_TCP_ESCROW_PIPE.into(), pipe_tag.clone())],
        &dll,
        None,
        None,
    )
    .unwrap();

    let ts = Instant::now();
    while !ws.join("escrow_srv.ready").exists() {
        assert!(ts.elapsed() < Duration::from_secs(15));
        std::thread::sleep(Duration::from_millis(10));
    }
    let srv_ready: Value =
        serde_json::from_slice(&fs::read(ws.join("escrow_srv.ready")).unwrap()).unwrap();
    let port = srv_ready["port"].as_u64().unwrap() as u16;

    let mut client = TcpStream::connect(("127.0.0.1", port)).unwrap();
    client.set_nodelay(true).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    let local_before = client.local_addr().unwrap();

    let send_req = |stream: &mut TcpStream, seq: u32, payload: &[u8; 32]| {
        let body = serde_json::to_vec(&serde_json::json!({
            "seq": seq,
            "payload": payload,
        }))
        .unwrap();
        stream
            .write_all(&(body.len() as u32).to_le_bytes())
            .unwrap();
        stream.write_all(&body).unwrap();
        stream.flush().unwrap();
    };
    let recv_resp = |stream: &mut TcpStream| -> Value {
        let mut lb = [0u8; 4];
        stream.read_exact(&mut lb).unwrap();
        let n = u32::from_le_bytes(lb) as usize;
        let mut body = vec![0u8; n];
        stream.read_exact(&mut body).unwrap();
        serde_json::from_slice(&body).unwrap()
    };
    let advance_rolling = |prev: &[u8; 32], seq: u32, payload: &[u8; 32]| -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        h.update(prev);
        h.update(&seq.to_le_bytes());
        h.update(payload);
        *h.finalize().as_bytes()
    };

    let mut expected_rolling = [0u8; 32];
    let mut orig_sock_slot = 0u64;
    for seq in 1..=3u32 {
        let payload = [(seq as u8).wrapping_mul(19); 32];
        expected_rolling = advance_rolling(&expected_rolling, seq, &payload);
        send_req(&mut client, seq, &payload);
        let resp = recv_resp(&mut client);
        assert_eq!(resp["seq"].as_u64(), Some(seq as u64));
        assert_eq!(resp["responder_pid"].as_u64(), Some(launch_rec.pid as u64));
        let got_hash: Vec<u8> = resp["rolling_blake3"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_u64().unwrap() as u8)
            .collect();
        assert_eq!(got_hash.as_slice(), &expected_rolling);
        orig_sock_slot = resp["socket_handle"].as_u64().unwrap();
    }
    assert!(orig_sock_slot > 0);

    let tc = Instant::now();
    while !ws.join("ckpt.ready").exists() {
        assert!(tc.elapsed() < Duration::from_secs(10));
        std::thread::sleep(Duration::from_millis(10));
    }

    match send_escrow_control_rpc(&pipe_tag, &EscrowControlReq::Status).unwrap() {
        EscrowControlResp::Status { escrowed_count, .. } => assert_eq!(escrowed_count, 1),
        other => panic!("unexpected escrow status: {other:?}"),
    }

    let srv_ckpt = tmp.path().join("escrowed_srv.ntcr");
    let _ = checkpoint_process(launch_rec.pid, &srv_ckpt, None).unwrap();

    let live_conflict_ws = tmp.path().join("escrow_live_conflict_ws");
    fs::create_dir_all(&live_conflict_ws).unwrap();
    let mut live_ropts =
        RestoreOptions::basic(srv_ckpt.clone(), dll.clone(), "escrow-live-conflict".into());
    live_ropts.workspace_root = Some(live_conflict_ws);
    live_ropts.tcp_escrow_pipe = Some(pipe_tag.clone());
    live_ropts.strict_fidelity = true;
    let live_err = restore_from_image(&live_ropts).unwrap_err();
    assert!(
        format!("{live_err:#}").contains("still owned by live pid"),
        "expected fail-closed live owner rejection, got: {live_err:#}"
    );

    unsafe {
        let _ = TerminateProcess(h_srv, 0);
        let _ = WaitForSingleObject(h_srv, 5_000);
        let _ = CloseHandle(h_srv);
    }

    let p4 = [4u8.wrapping_mul(19); 32];
    let exp4 = advance_rolling(&expected_rolling, 4, &p4);
    send_req(&mut client, 4, &p4);
    let p5 = [5u8.wrapping_mul(19); 32];
    let exp5 = advance_rolling(&exp4, 5, &p5);
    send_req(&mut client, 5, &p5);
    expected_rolling = exp5;

    fs::write(ws.join("post_ckpt.go"), b"1").unwrap();
    let mut ropts =
        RestoreOptions::basic(srv_ckpt.clone(), dll.clone(), "escrow-restored".into());
    ropts.workspace_root = Some(ws.clone());
    ropts.tcp_escrow_pipe = Some(pipe_tag.clone());
    ropts.strict_fidelity = true;
    let (rrec, h_rest) = restore_from_image(&ropts).unwrap();
    assert_ne!(rrec.restored_pid, launch_rec.pid);

    for (seq, exp_h) in [(4u32, exp4), (5u32, exp5)] {
        let resp = recv_resp(&mut client);
        assert_eq!(resp["seq"].as_u64(), Some(seq as u64));
        assert_eq!(
            resp["responder_pid"].as_u64(),
            Some(rrec.restored_pid as u64)
        );
        assert_eq!(resp["socket_handle"].as_u64(), Some(orig_sock_slot));
        let got_hash: Vec<u8> = resp["rolling_blake3"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_u64().unwrap() as u8)
            .collect();
        assert_eq!(got_hash.as_slice(), &exp_h);
    }

    for seq in 6..=8u32 {
        let payload = [(seq as u8).wrapping_mul(19); 32];
        expected_rolling = advance_rolling(&expected_rolling, seq, &payload);
        send_req(&mut client, seq, &payload);
        let resp = recv_resp(&mut client);
        assert_eq!(resp["seq"].as_u64(), Some(seq as u64));
        assert_eq!(
            resp["responder_pid"].as_u64(),
            Some(rrec.restored_pid as u64)
        );
        assert_eq!(resp["socket_handle"].as_u64(), Some(orig_sock_slot));
        let got_hash: Vec<u8> = resp["rolling_blake3"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_u64().unwrap() as u8)
            .collect();
        assert_eq!(got_hash.as_slice(), &expected_rolling);
    }

    assert_eq!(client.local_addr().unwrap(), local_before);
    let mut eof_probe = [0u8; 8];
    let eof_n = client.read(&mut eof_probe).unwrap();
    assert_eq!(eof_n, 0, "expected clean TCP FIN after server closesocket");

    unsafe {
        let w = WaitForSingleObject(h_rest, 15_000);
        assert_eq!(w, WAIT_OBJECT_0);
        let mut ec = 1u32;
        let _ = GetExitCodeProcess(h_rest, &mut ec);
        let _ = CloseHandle(h_rest);
        assert_eq!(ec, 0);
    }

    match send_escrow_control_rpc(&pipe_tag, &EscrowControlReq::Status).unwrap() {
        EscrowControlResp::Status { escrowed_count, .. } => assert_eq!(escrowed_count, 0),
        other => panic!("unexpected post-close escrow status: {other:?}"),
    }

    let missing_ws = tmp.path().join("escrow_missing_ws");
    fs::create_dir_all(&missing_ws).unwrap();
    let mut missing_ropts =
        RestoreOptions::basic(srv_ckpt, dll, "escrow-missing-fail-closed".into());
    missing_ropts.workspace_root = Some(missing_ws);
    missing_ropts.tcp_escrow_pipe = Some(pipe_tag.clone());
    missing_ropts.strict_fidelity = true;
    let missing_err = restore_from_image(&missing_ropts).unwrap_err();
    assert!(
        format!("{missing_err:#}").contains("missing expected socket"),
        "expected fail-closed missing socket rejection, got: {missing_err:#}"
    );

    let _ = send_escrow_control_rpc(&pipe_tag, &EscrowControlReq::Shutdown);
    let _ = escrow_daemon.wait();
}

#[test]
fn core_live_migration_diskless_precopy_cross_boot_reloc_and_abort_rollback() {
    use ntcr_engine::migrate::{
        migrate_process_live, start_migrate_receiver_once, MigrateRecvOptions, MigrateSendOptions,
    };

    let py_exe_buf = python_exe_path();
    let py_exe = py_exe_buf.as_path();
    let dll = runtime_dll_path();
    let tmp = TempDir::new().unwrap();
    let src_ws = tmp.path().join("mig_host_a_ws");
    let dst_ws = tmp.path().join("mig_host_b_ws");
    fs::create_dir_all(&src_ws).unwrap();
    fs::create_dir_all(&dst_ws).unwrap();

    let mut payload = vec![0u8; 24576];
    for (i, b) in payload.iter_mut().enumerate() {
        *b = ((i.wrapping_mul(131).wrapping_add(17)) & 0xFF) as u8;
    }
    fs::write(src_ws.join("dataset.bin"), &payload).unwrap();
    fs::write(dst_ws.join("dataset.bin"), &payload).unwrap();

    let script_code = [
        "import ctypes, hashlib, json, pathlib, sqlite3, threading, time",
        "k32 = ctypes.windll.kernel32",
        "k32.GetModuleHandleW.argtypes = [ctypes.c_wchar_p]",
        "k32.GetModuleHandleW.restype = ctypes.c_void_p",
        "k32.VirtualAlloc.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32, ctypes.c_uint32]",
        "k32.VirtualAlloc.restype = ctypes.c_void_p",
        "k32.VirtualFree.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32]",
        "k32.VirtualFree.restype = ctypes.c_int",
        "k32.VirtualProtect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32)]",
        "k32.VirtualProtect.restype = ctypes.c_int",
        "class MBI(ctypes.Structure):",
        "    _fields_ = [('BaseAddress', ctypes.c_void_p), ('AllocationBase', ctypes.c_void_p), ('AllocationProtect', ctypes.c_uint32), ('PartitionId', ctypes.c_uint16), ('RegionSize', ctypes.c_size_t), ('State', ctypes.c_uint32), ('Protect', ctypes.c_uint32), ('Type', ctypes.c_uint32)]",
        "k32.VirtualQuery.argtypes = [ctypes.c_void_p, ctypes.POINTER(MBI), ctypes.c_size_t]",
        "k32.VirtualQuery.restype = ctypes.c_size_t",
        "ntdll_base = int(k32.GetModuleHandleW('ntdll.dll'))",
        "decoy_int = ntdll_base + 0x13579",
        "init_pid = int(k32.GetCurrentProcessId())",
        "ext_freed = int(k32.VirtualAlloc(None, 0x40000, 0x3000, 0x04))",
        "ext_partial = int(k32.VirtualAlloc(None, 0x40000, 0x3000, 0x04))",
        "ext_jit = int(k32.VirtualAlloc(None, 0x10000, 0x3000, 0x04))",
        "ctypes.memset(ext_freed, 0xAA, 0x40000)",
        "ctypes.memset(ext_partial, 0xCC, 0x40000)",
        "jit_stub = (ctypes.c_ubyte * 6)(0xB8, 0x5A, 0x5A, 0x00, 0x00, 0xC3)",
        "ctypes.memmove(ext_jit, jit_stub, 6)",
        "arena = bytearray(16 * 1024 * 1024)",
        "for off in range(0, len(arena), 4096):",
        "    arena[off] = (off // 4096) & 0xFF",
        "f = open('dataset.bin', 'rb')",
        "head = f.read(8192)",
        "state = {'ticks': 0, 'stop': False, 'worker_pid': 0, 'decoy': decoy_int, 'topo_mutated': False}",
        "def dirty_mutator():",
        "    local_decoy = decoy_int",
        "    while not state['stop']:",
        "        t = state['ticks'] + 1",
        "        for p in range(12):",
        "            idx = ((t * 17 + p * 29) % 4096) * 4096",
        "            arena[idx] = (arena[idx] + 1) & 0xFF",
        "        state['ticks'] = t",
        "        time.sleep(0.012)",
        "    state['worker_pid'] = int(k32.GetCurrentProcessId())",
        "    state['worker_decoy_ok'] = (local_decoy == decoy_int)",
        "th = threading.Thread(target=dirty_mutator)",
        "th.start()",
        "while state['ticks'] < 3:",
        "    time.sleep(0.01)",
        "pathlib.Path('mig.ready').write_text(str(init_pid))",
        "while not pathlib.Path('mig.finish').exists():",
        "    if pathlib.Path('probe_alive.req').exists():",
        "        pathlib.Path('probe_alive.req').unlink()",
        "        if not state['topo_mutated']:",
        "            k32.VirtualFree(ctypes.c_void_p(ext_freed), 0, 0x8000)",
        "            k32.VirtualFree(ctypes.c_void_p(ext_partial + 0x20000), 0x20000, 0x4000)",
        "            old_p = ctypes.c_uint32(0)",
        "            k32.VirtualProtect(ctypes.c_void_p(ext_jit), 0x1000, 0x20, ctypes.byref(old_p))",
        "            state['topo_mutated'] = True",
        "        pathlib.Path('probe_alive.tmp').write_text(f\"{int(k32.GetCurrentProcessId())}:{state['ticks']}\")",
        "        pathlib.Path('probe_alive.tmp').replace('probe_alive.ack')",
        "    time.sleep(0.015)",
        "state['stop'] = True",
        "th.join(timeout=5.0)",
        "mbi_free = MBI()",
        "k32.VirtualQuery(ctypes.c_void_p(ext_freed), ctypes.byref(mbi_free), ctypes.sizeof(MBI))",
        "mbi_low = MBI()",
        "k32.VirtualQuery(ctypes.c_void_p(ext_partial), ctypes.byref(mbi_low), ctypes.sizeof(MBI))",
        "mbi_high = MBI()",
        "k32.VirtualQuery(ctypes.c_void_p(ext_partial + 0x20000), ctypes.byref(mbi_high), ctypes.sizeof(MBI))",
        "low_byte = ctypes.c_ubyte.from_address(ext_partial).value",
        "jit_fn = ctypes.CFUNCTYPE(ctypes.c_uint32)(ext_jit)",
        "jit_ret = int(jit_fn())",
        "tail = f.read()",
        "f.close()",
        "joined = head + tail",
        "out = {",
        "    'init_pid': init_pid,",
        "    'final_pid': int(k32.GetCurrentProcessId()),",
        "    'worker_pid': state['worker_pid'],",
        "    'ntdll_base': ntdll_base,",
        "    'worker_decoy_ok': state.get('worker_decoy_ok', False),",
        "    'main_decoy_ok': (state['decoy'] == ntdll_base + 0x13579),",
        "    'freed_state': int(mbi_free.State),",
        "    'partial_low_ok': (int(mbi_low.State) == 0x1000 and low_byte == 0xCC),",
        "    'partial_high_decommitted': (int(mbi_high.State) == 0x2000),",
        "    'jit_ret': jit_ret,",
        "    'ticks': state['ticks'],",
        "    'file_len': len(joined),",
        "    'file_sha256': hashlib.sha256(joined).hexdigest(),",
        "    'sqlite_ver': sqlite3.sqlite_version,",
        "}",
        "pathlib.Path('mig_done.tmp').write_text(json.dumps(out))",
        "pathlib.Path('mig_done.tmp').replace('mig_done.json')",
    ]
    .join("\n");
    fs::write(src_ws.join("mig_worker.py"), &script_code).unwrap();
    fs::write(dst_ws.join("mig_worker.py"), &script_code).unwrap();

    let (launch_rec, h_src) = launch_instrumented(
        py_exe,
        &["-u".into(), "mig_worker.py".into()],
        Some(&src_ws),
        &[],
        &dll,
        Some(windows::Win32::Foundation::HANDLE::default()),
        None,
    )
    .unwrap();

    let tw = Instant::now();
    while !src_ws.join("mig.ready").exists() {
        assert!(tw.elapsed() < Duration::from_secs(15));
        std::thread::sleep(Duration::from_millis(15));
    }

    let mut bad_recv_opts = MigrateRecvOptions::basic("127.0.0.1:0".into(), dll.clone());
    bad_recv_opts.auth_token = Some("expected-secret".into());
    bad_recv_opts.workspace_root = Some(dst_ws.clone());
    let (bad_addr, bad_join) = start_migrate_receiver_once(bad_recv_opts).unwrap();
    let mut bad_send_opts = MigrateSendOptions::basic(launch_rec.pid, bad_addr.to_string());
    bad_send_opts.auth_token = Some("wrong-secret".into());
    let auth_err = migrate_process_live(&bad_send_opts).unwrap_err();
    assert!(format!("{auth_err:#}").contains("rejected"));
    let _ = bad_join.join().unwrap();

    let mut abort_recv_opts = MigrateRecvOptions::basic("127.0.0.1:0".into(), dll.clone());
    abort_recv_opts.auth_token = Some("mig-secret-01".into());
    abort_recv_opts.workspace_root = Some(dst_ws.clone());
    abort_recv_opts.force_rebase_app_modules = true;
    let (abort_addr, abort_join) = start_migrate_receiver_once(abort_recv_opts).unwrap();

    let mut abort_send_opts = MigrateSendOptions::basic(launch_rec.pid, abort_addr.to_string());
    abort_send_opts.auth_token = Some("mig-secret-01".into());
    abort_send_opts.max_rounds = 2;
    abort_send_opts.simulate_abort_before_commit = true;
    let abort_rec = migrate_process_live(&abort_send_opts).unwrap();
    assert!(!abort_rec.committed && abort_rec.aborted_cleanly);
    let abort_recv_rec = abort_join.join().unwrap().unwrap();
    assert!(!abort_recv_rec.committed);

    fs::write(src_ws.join("probe_alive.req"), b"1").unwrap();
    let tp = Instant::now();
    while !src_ws.join("probe_alive.ack").exists() {
        assert!(
            tp.elapsed() < Duration::from_secs(5),
            "source process must continue running undisturbed after pre-commit abort"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    let ack_txt = fs::read_to_string(src_ws.join("probe_alive.ack")).unwrap();
    assert!(ack_txt.starts_with(&format!("{}:", launch_rec.pid)));

    let mut recv_opts = MigrateRecvOptions::basic("127.0.0.1:0".into(), dll.clone());
    recv_opts.auth_token = Some("mig-secret-01".into());
    recv_opts.workspace_root = Some(dst_ws.clone());
    recv_opts.strict_fidelity = true;
    recv_opts.force_rebase_app_modules = true;
    recv_opts.stdout_log = Some(tmp.path().join("mig_dst.log"));
    recv_opts.stderr_log = recv_opts.stdout_log.clone();
    let (recv_addr, recv_join) = start_migrate_receiver_once(recv_opts).unwrap();

    let mut send_opts = MigrateSendOptions::basic(launch_rec.pid, recv_addr.to_string());
    send_opts.auth_token = Some("mig-secret-01".into());
    send_opts.max_rounds = 0;
    send_opts.interval_ms = 0;
    send_opts.cutover_dirty_pages = 4;
    send_opts.simulate_substrate_shift_delta = Some(0x0000_0001_2000_0000);
    let send_rec = migrate_process_live(&send_opts).unwrap();
    let recv_rec = recv_join.join().unwrap().unwrap();

    assert!(send_rec.committed && !send_rec.aborted_cleanly);
    assert!(recv_rec.committed);
    let dest_pid = send_rec.dest_pid.unwrap();
    assert_eq!(dest_pid, recv_rec.restored_pid);
    assert_ne!(dest_pid, launch_rec.pid);
    assert_eq!(send_rec.precopy_rounds, 0);
    assert!(send_rec.round0_cow_bytes >= 16 * 1024 * 1024);
    assert!(
        send_rec.relocation_summary.substrate_modules_shifted > 0,
        "expected shifted substrate modules under synthetic cross-boot delta"
    );
    assert!(
        send_rec.relocation_summary.substrate_rip_relocated
            + send_rec.relocation_summary.substrate_return_slots_relocated
            > 0,
        "expected .pdata unwinder to relocate shifted substrate RIP/return slots"
    );

    let disk_ckpt_files: usize = WalkDir::new(tmp.path())
        .into_iter()
        .filter_map(|e| e.ok())
        .filter(|e| {
            e.path()
                .extension()
                .and_then(|s| s.to_str())
                .map(|ext| ext == "ntcr" || ext == "ckpt")
                .unwrap_or(false)
        })
        .count();
    assert_eq!(disk_ckpt_files, 0, "live migration must write zero .ntcr/.ckpt files");

    unsafe {
        let w_src = WaitForSingleObject(h_src, 3_000);
        assert_eq!(w_src, WAIT_OBJECT_0, "retired source PID must be terminated");
        let _ = CloseHandle(h_src);
    }

    fs::write(dst_ws.join("mig.finish"), b"1").unwrap();
    let td = Instant::now();
    let done_val: Value = loop {
        if let Ok(txt) = fs::read_to_string(dst_ws.join("mig_done.json")) {
            if !txt.trim().is_empty() {
                if let Ok(v) = serde_json::from_str(&txt) {
                    break v;
                }
            }
        }
        assert!(
            td.elapsed() < Duration::from_secs(15),
            "migrated destination process did not produce mig_done.json; log={}",
            fs::read_to_string(tmp.path().join("mig_dst.log")).unwrap_or_default()
        );
        std::thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(done_val["init_pid"].as_u64(), Some(launch_rec.pid as u64));
    assert_eq!(done_val["final_pid"].as_u64(), Some(dest_pid as u64));
    assert_eq!(done_val["worker_pid"].as_u64(), Some(dest_pid as u64));
    assert!(
        done_val["ntdll_base"].as_u64().unwrap_or(0) > 0x0000_0001_0000_0000,
        "ntdll_base must be full 64-bit pointer"
    );
    assert_eq!(done_val["worker_decoy_ok"].as_bool(), Some(true));
    assert_eq!(done_val["main_decoy_ok"].as_bool(), Some(true));
    assert_eq!(done_val["freed_state"].as_u64(), Some(0x10000));
    assert_eq!(done_val["partial_low_ok"].as_bool(), Some(true));
    assert_eq!(done_val["partial_high_decommitted"].as_bool(), Some(true));
    assert_eq!(done_val["jit_ret"].as_u64(), Some(0x5A5A));
    assert_eq!(done_val["file_len"].as_u64(), Some(payload.len() as u64));
}

#[test]
fn core_live_migration_continuous_tcp_session_over_network_proxy_ctl() {
    use ntcr_engine::migrate::{
        migrate_process_live, start_migrate_receiver_once, MigrateRecvOptions, MigrateSendOptions,
    };
    use ntcr_engine::tcp_proxy::{start_tcp_stream_proxy_ext, TcpProxyOptions};
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpStream;

    let py_exe_buf = python_exe_path();
    let py_exe = py_exe_buf.as_path();
    let dll = runtime_dll_path();
    let tmp = TempDir::new().unwrap();
    let host_a_ws = tmp.path().join("tcp_mig_host_a");
    let host_b_ws = tmp.path().join("tcp_mig_host_b");
    let host_c_ws = tmp.path().join("tcp_mig_host_c");
    fs::create_dir_all(&host_a_ws).unwrap();
    fs::create_dir_all(&host_b_ws).unwrap();
    fs::create_dir_all(&host_c_ws).unwrap();

    let probe_ls = TcpListener::bind("127.0.0.1:0").unwrap();
    let srv_port = probe_ls.local_addr().unwrap().port();
    drop(probe_ls);

    let srv_code = format!(
        "{}",
        [
            "import ctypes, hashlib, json, pathlib, socket, threading",
            "k32 = ctypes.windll.kernel32",
            "ls = socket.socket(socket.AF_INET, socket.SOCK_STREAM)",
            "ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)",
            &format!("ls.bind(('127.0.0.1', {srv_port}))"),
            "ls.listen(16)",
            "pathlib.Path('srv.ready').write_text(str(int(k32.GetCurrentProcessId())))",
            "def handle_conn(conn, cid):",
            "    acc = hashlib.blake2b(digest_size=16)",
            "    buf = b''",
            "    try:",
            "        while True:",
            "            chunk = conn.recv(4096)",
            "            if not chunk:",
            "                break",
            "            buf += chunk",
            "            while b'\\n' in buf:",
            "                line, buf = buf.split(b'\\n', 1)",
            "                msg = line.decode('utf-8').strip()",
            "                if not msg:",
            "                    continue",
            "                acc.update(msg.encode('utf-8'))",
            "                reply = json.dumps({'cid': cid, 'echo': msg, 'pid': int(k32.GetCurrentProcessId()), 'digest': hashlib.sha256(acc.digest()).hexdigest()[:16]}) + '\\n'",
            "                conn.sendall(reply.encode('utf-8'))",
            "    finally:",
            "        conn.close()",
            "next_cid = 1",
            "while True:",
            "    c, _ = ls.accept()",
            "    c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)",
            "    th = threading.Thread(target=handle_conn, args=(c, next_cid), daemon=True)",
            "    next_cid += 1",
            "    th.start()",
        ]
        .join("\n")
    );
    fs::write(host_a_ws.join("tcp_srv.py"), &srv_code).unwrap();
    fs::write(host_b_ws.join("tcp_srv.py"), &srv_code).unwrap();
    fs::write(host_c_ws.join("tcp_srv.py"), &srv_code).unwrap();

    let (launch_rec, h_src) = launch_instrumented(
        py_exe,
        &["-u".into(), "tcp_srv.py".into()],
        Some(&host_a_ws),
        &[],
        &dll,
        Some(windows::Win32::Foundation::HANDLE::default()),
        None,
    )
    .unwrap();

    let tw = Instant::now();
    while !host_a_ws.join("srv.ready").exists() {
        assert!(tw.elapsed() < Duration::from_secs(15));
        std::thread::sleep(Duration::from_millis(10));
    }

    let mut proxy = start_tcp_stream_proxy_ext(TcpProxyOptions {
        listen_spec: "127.0.0.1:0".into(),
        target_spec: format!("127.0.0.1:{srv_port}"),
        ctl_pipe_raw: String::new(),
        ctl_tcp_spec: Some("127.0.0.1:0".into()),
        ctl_token: Some("proxy-net-tok-99".into()),
        handoff_bind_ip: Some("127.0.0.1".into()),
        handoff_advertise_ip: Some("127.0.0.1".into()),
    })
    .unwrap();
    let proxy_listen = proxy.listen_addr;
    let proxy_ctl_tcp = proxy.ctl_tcp_addr.unwrap().to_string();

    let client = TcpStream::connect_timeout(&proxy_listen, Duration::from_secs(5)).unwrap();
    client.set_nodelay(true).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let client_local = client.local_addr().unwrap();

    let client_thread = std::thread::spawn(move || -> Vec<(usize, u32, String)> {
        let mut writer = client.try_clone().unwrap();
        let mut reader = BufReader::new(client);
        let mut log = Vec::with_capacity(36);
        for seq in 1..=36usize {
            let msg = format!("FRAME_{seq:04}");
            writer.write_all(format!("{msg}\n").as_bytes()).unwrap();
            writer.flush().unwrap();
            let mut line = String::new();
            let n = reader
                .read_line(&mut line)
                .unwrap_or_else(|e| panic!("read_line failed at seq={seq} log={log:?}: {e}"));
            assert!(n > 0, "unexpected EOF on live client stream at seq={seq}");
            let v: Value = serde_json::from_str(line.trim()).unwrap();
            assert_eq!(v["echo"].as_str(), Some(msg.as_str()));
            assert_eq!(v["cid"].as_u64(), Some(1));
            log.push((
                seq,
                v["pid"].as_u64().unwrap() as u32,
                v["digest"].as_str().unwrap().to_string(),
            ));
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(writer.local_addr().unwrap(), client_local);
        log
    });

    std::thread::sleep(Duration::from_millis(80));

    let mut recv_opts = MigrateRecvOptions::basic("127.0.0.1:0".into(), dll.clone());
    recv_opts.auth_token = Some("tcp-mig-auth".into());
    recv_opts.workspace_root = Some(host_b_ws.clone());
    recv_opts.rebind_listen = Some("127.0.0.1:0".into());
    recv_opts.strict_fidelity = true;
    let (recv_addr, recv_join) = start_migrate_receiver_once(recv_opts).unwrap();

    let mut send_opts = MigrateSendOptions::basic(launch_rec.pid, recv_addr.to_string());
    send_opts.auth_token = Some("tcp-mig-auth".into());
    send_opts.max_rounds = 2;
    send_opts.interval_ms = 20;
    send_opts.tcp_proxy_ctl = Some(proxy_ctl_tcp.clone());
    send_opts.tcp_proxy_token = Some("proxy-net-tok-99".into());

    let send_rec = migrate_process_live(&send_opts).unwrap();
    let recv_rec = recv_join.join().unwrap().unwrap();
    assert!(send_rec.committed && recv_rec.committed);
    let dest_pid_b = send_rec.dest_pid.unwrap();
    assert_ne!(dest_pid_b, launch_rec.pid);
    assert_eq!(send_rec.proxy_sessions_handed_off, 1);
    let new_lport_b = send_rec.dest_new_listen_port.unwrap();
    assert_ne!(new_lport_b, srv_port);
    assert_eq!(proxy.current_target_addr().port(), new_lport_b);

    std::thread::sleep(Duration::from_millis(80));

    let mut recv_opts_c = MigrateRecvOptions::basic("127.0.0.1:0".into(), dll.clone());
    recv_opts_c.auth_token = Some("tcp-mig-auth".into());
    recv_opts_c.workspace_root = Some(host_c_ws.clone());
    recv_opts_c.rebind_listen = Some(format!("127.0.0.1:{srv_port}"));
    recv_opts_c.strict_fidelity = true;
    let (recv_addr_c, recv_join_c) = start_migrate_receiver_once(recv_opts_c).unwrap();

    let mut send_opts_c = MigrateSendOptions::basic(dest_pid_b, recv_addr_c.to_string());
    send_opts_c.auth_token = Some("tcp-mig-auth".into());
    send_opts_c.max_rounds = 2;
    send_opts_c.interval_ms = 20;
    send_opts_c.tcp_proxy_ctl = Some(proxy_ctl_tcp);
    send_opts_c.tcp_proxy_token = Some("proxy-net-tok-99".into());

    let send_rec_c = migrate_process_live(&send_opts_c).unwrap();
    let recv_rec_c = recv_join_c.join().unwrap().unwrap();
    assert!(send_rec_c.committed && recv_rec_c.committed);
    let dest_pid = send_rec_c.dest_pid.unwrap();
    assert_ne!(dest_pid, dest_pid_b);
    assert_ne!(dest_pid, launch_rec.pid);
    assert_eq!(send_rec_c.proxy_sessions_handed_off, 1);
    assert_eq!(send_rec_c.dest_new_listen_port, Some(srv_port));
    assert_eq!(proxy.current_target_addr().port(), srv_port);

    let stream_log = client_thread.join().unwrap();
    assert_eq!(stream_log.len(), 36);
    assert_eq!(stream_log.first().unwrap().1, launch_rec.pid);
    assert!(stream_log.iter().any(|&(_, p, _)| p == dest_pid_b));
    assert_eq!(stream_log.last().unwrap().1, dest_pid);
    let mut distinct_digests = std::collections::HashSet::new();
    for (idx, (seq, pid, dig)) in stream_log.iter().enumerate() {
        assert_eq!(*seq, idx + 1);
        assert!(*pid == launch_rec.pid || *pid == dest_pid_b || *pid == dest_pid);
        assert_eq!(dig.len(), 16);
        distinct_digests.insert(dig.clone());
    }
    assert_eq!(distinct_digests.len(), 36);

    let mut fresh_client =
        TcpStream::connect_timeout(&proxy_listen, Duration::from_secs(5)).unwrap();
    fresh_client.set_nodelay(true).unwrap();
    fresh_client.write_all(b"POST_MIG_NEW_CLIENT\n").unwrap();
    let mut fresh_reader = BufReader::new(fresh_client);
    let mut fline = String::new();
    fresh_reader.read_line(&mut fline).unwrap();
    let fv: Value = serde_json::from_str(fline.trim()).unwrap();
    assert_eq!(fv["pid"].as_u64(), Some(dest_pid as u64));

    proxy.shutdown();
    unsafe {
        let _ = CloseHandle(h_src);
        let h_dst = windows::Win32::System::Threading::OpenProcess(
            windows::Win32::System::Threading::PROCESS_TERMINATE
                | windows::Win32::System::Threading::PROCESS_SYNCHRONIZE,
            false,
            dest_pid,
        )
        .unwrap();
        let _ = TerminateProcess(h_dst, 0);
        let _ = WaitForSingleObject(h_dst, 5_000);
        let _ = CloseHandle(h_dst);
    }
}

#[test]
fn core_live_migration_cuda_ptx_round0_sealed_weights_and_cutover_delta() {
    if !has_cuda_gpu() {
        return;
    }
    use ntcr_engine::migrate::{
        migrate_process_live, start_migrate_receiver_once, MigrateRecvOptions, MigrateSendOptions,
    };

    let dll = runtime_dll_path();
    let cuda_exe = workload_bin("wincr-cuda-rollout");
    let tmp = TempDir::new().unwrap();
    let gpu_host_a = tmp.path().join("cuda_mig_host_a");
    let gpu_host_b = tmp.path().join("cuda_mig_host_b");
    fs::create_dir_all(&gpu_host_a).unwrap();
    fs::create_dir_all(&gpu_host_b).unwrap();

    let (launch_rec, h_src) = launch_instrumented(
        &cuda_exe,
        &[".".into(), "--mode".into(), "fork".into()],
        Some(&gpu_host_a),
        &[("NTCR_CUDA_WEIGHT_MIB".into(), "64".into())],
        &dll,
        Some(windows::Win32::Foundation::HANDLE::default()),
        None,
    )
    .unwrap();

    let tw = Instant::now();
    while !gpu_host_a.join("warm.ready").exists() {
        assert!(tw.elapsed() < Duration::from_secs(20));
        std::thread::sleep(Duration::from_millis(20));
    }

    let mut recv_opts = MigrateRecvOptions::basic("127.0.0.1:0".into(), dll.clone());
    recv_opts.auth_token = Some("cuda-mig-tok".into());
    recv_opts.workspace_root = Some(gpu_host_b.clone());
    recv_opts.strict_fidelity = true;
    recv_opts.portable_cuda_ptx = true;
    recv_opts.stdout_log = Some(tmp.path().join("cuda_mig_dst.log"));
    recv_opts.stderr_log = recv_opts.stdout_log.clone();
    let (recv_addr, recv_join) = start_migrate_receiver_once(recv_opts).unwrap();

    let mut send_opts = MigrateSendOptions::basic(launch_rec.pid, recv_addr.to_string());
    send_opts.auth_token = Some("cuda-mig-tok".into());
    send_opts.max_rounds = 2;
    send_opts.interval_ms = 20;
    send_opts.portable_cuda_ptx = true;

    let send_rec = migrate_process_live(&send_opts).unwrap();
    let recv_rec = recv_join.join().unwrap().unwrap();

    assert!(send_rec.committed && recv_rec.committed && recv_rec.cuda_gpu_restored);
    let dest_pid = send_rec.dest_pid.unwrap();
    assert_ne!(dest_pid, launch_rec.pid);
    assert_eq!(send_rec.round0_sealed_gpu_bytes, 64 * 1024 * 1024);
    assert_eq!(recv_rec.sealed_gpu_bytes_preloaded, 64 * 1024 * 1024);
    assert_eq!(send_rec.gpu_immutable_skipped_bytes, 64 * 1024 * 1024);
    assert!(
        send_rec.cutover_gpu_dtoh_bytes < 24 * 1024 * 1024,
        "cutover GPU transfer must skip pre-streamed 64 MiB sealed weights (got {} bytes)",
        send_rec.cutover_gpu_dtoh_bytes
    );

    unsafe {
        let w_src = WaitForSingleObject(h_src, 3_000);
        assert_eq!(w_src, WAIT_OBJECT_0, "retired CUDA source PID must be terminated");
        let _ = CloseHandle(h_src);
    }

    let disk_ckpt_files: usize = WalkDir::new(tmp.path())
        .into_iter()
        .filter_map(|e| e.ok())
        .filter(|e| {
            e.path()
                .extension()
                .and_then(|s| s.to_str())
                .map(|ext| ext == "ntcr" || ext == "ckpt")
                .unwrap_or(false)
        })
        .count();
    assert_eq!(disk_ckpt_files, 0, "CUDA live migration must write zero .ntcr/.ckpt files");

    fs::write(gpu_host_b.join("branch.go"), b"1").unwrap();
    let done_file = gpu_host_b.join("rollout_done.json");
    let td = Instant::now();
    let done_v: Value = loop {
        if let Ok(txt) = fs::read_to_string(&done_file) {
            if !txt.trim().is_empty() {
                if let Ok(v) = serde_json::from_str(&txt) {
                    break v;
                }
            }
        }
        assert!(
            td.elapsed() < Duration::from_secs(20),
            "migrated CUDA destination PID did not produce rollout_done.json; log={}",
            fs::read_to_string(tmp.path().join("cuda_mig_dst.log")).unwrap_or_default()
        );
        std::thread::sleep(Duration::from_millis(25));
    };
    assert_eq!(done_v["initial_pid"].as_u64(), Some(launch_rec.pid as u64));
    assert_eq!(done_v["final_pid"].as_u64(), Some(dest_pid as u64));
    assert_eq!(done_v["step_count"].as_u64(), Some(5));
    assert_eq!(done_v["max_ulp"].as_u64(), Some(0));
    assert_eq!(done_v["post_seal_write_rejected"].as_bool(), Some(true));
    assert_eq!(done_v["cpu_ref_match"].as_bool(), Some(true));
}

#[test]
fn core_live_migration_cross_build_substrate_exports_and_win32_boundary_park() {
    use ntcr_engine::migrate::{
        migrate_process_live, start_migrate_receiver_once, MigrateRecvOptions, MigrateSendOptions,
    };

    let py_exe_buf = python_exe_path();
    let py_exe = py_exe_buf.as_path();
    let dll = runtime_dll_path();
    let tmp = TempDir::new().unwrap();
    let src_ws = tmp.path().join("cb_src_ws");
    let dst_ws = tmp.path().join("cb_dst_ws");
    fs::create_dir_all(&src_ws).unwrap();
    fs::create_dir_all(&dst_ws).unwrap();

    let script_code = [
        "import ctypes, json, pathlib, threading, time",
        "k32 = ctypes.windll.kernel32",
        "ntdll = ctypes.windll.ntdll",
        "k32.GetModuleHandleW.argtypes = [ctypes.c_wchar_p]",
        "k32.GetModuleHandleW.restype = ctypes.c_void_p",
        "k32.GetProcAddress.argtypes = [ctypes.c_void_p, ctypes.c_char_p]",
        "k32.GetProcAddress.restype = ctypes.c_void_p",
        "k32.LoadLibraryW.argtypes = [ctypes.c_wchar_p]",
        "k32.LoadLibraryW.restype = ctypes.c_void_p",
        "k32.VirtualAlloc.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32, ctypes.c_uint32]",
        "k32.VirtualAlloc.restype = ctypes.c_void_p",
        "k32.CreatePipe.argtypes = [ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p, ctypes.c_uint32]",
        "k32.CreatePipe.restype = ctypes.c_int",
        "k32.SetNamedPipeHandleState.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32), ctypes.c_void_p, ctypes.c_void_p]",
        "k32.SetNamedPipeHandleState.restype = ctypes.c_int",
        "k32.ReadFile.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32), ctypes.c_void_p]",
        "k32.ReadFile.restype = ctypes.c_int",
        "k32.CloseHandle.argtypes = [ctypes.c_void_p]",
        "ntdll.RtlEncodePointer.argtypes = [ctypes.c_void_p]",
        "ntdll.RtlEncodePointer.restype = ctypes.c_void_p",
        "ntdll.RtlDecodePointer.argtypes = [ctypes.c_void_p]",
        "ntdll.RtlDecodePointer.restype = ctypes.c_void_p",
        "h_k32 = k32.GetModuleHandleW('kernel32.dll')",
        "h_bcp = k32.LoadLibraryW('bcryptprimitives.dll')",
        "raw_tick = int(k32.GetProcAddress(h_k32, b'GetTickCount64'))",
        "raw_prng = int(k32.GetProcAddress(h_bcp, b'ProcessPrng'))",
        "holder = (ctypes.c_uint64 * 3)(raw_tick, raw_prng, 0)",
        "fixed_va = int(k32.VirtualAlloc(ctypes.c_void_p(0x0000002800000000), 65536, 0x3000, 0x04) or 0)",
        "if fixed_va != 0:",
        "    ctypes.c_uint64.from_address(fixed_va).value = 0xCAFEBABE12345678",
        "init_pid = int(k32.GetCurrentProcessId())",
        "state = {'beats': 0, 'stop': False, 'worker_pid': 0}",
        "def bg():",
        "    while not state['stop']:",
        "        state['beats'] += 1",
        "        holder[2] = state['beats']",
        "        time.sleep(0.012)",
        "    state['worker_pid'] = int(k32.GetCurrentProcessId())",
        "th = threading.Thread(target=bg)",
        "th.start()",
        "while state['beats'] < 3:",
        "    time.sleep(0.01)",
        "pathlib.Path('cb.ready').write_text(str(init_pid))",
        "while not pathlib.Path('cb.go').exists():",
        "    time.sleep(0.015)",
        "state['stop'] = True",
        "th.join(timeout=5.0)",
        "fresh_tick = int(k32.GetProcAddress(k32.GetModuleHandleW('kernel32.dll'), b'GetTickCount64'))",
        "post_probe = (fresh_tick - 0x0000000140000000) & 0xFFFFFFFFFFFFFFFF",
        "post_enc = int(ntdll.RtlEncodePointer(ctypes.c_void_p(post_probe)))",
        "post_dec = int(ntdll.RtlDecodePointer(ctypes.c_void_p(post_enc)))",
        "pr = ctypes.c_void_p()",
        "pw = ctypes.c_void_p()",
        "nowait_fast = False",
        "if k32.CreatePipe(ctypes.byref(pr), ctypes.byref(pw), None, 4096) != 0:",
        "    mode = ctypes.c_uint32(0x0001)",
        "    k32.SetNamedPipeHandleState(pr, ctypes.byref(mode), None, None)",
        "    rbuf = (ctypes.c_ubyte * 16)()",
        "    rgot = ctypes.c_uint32(0)",
        "    t_nw = time.perf_counter()",
        "    rrc = k32.ReadFile(pr, rbuf, 16, ctypes.byref(rgot), None)",
        "    nowait_fast = (rrc == 0 and (time.perf_counter() - t_nw) < 0.25)",
        "    k32.CloseHandle(pr)",
        "    k32.CloseHandle(pw)",
        "fixed_canary_ok = (fixed_va == 0x0000002800000000 and ctypes.c_uint64.from_address(fixed_va).value == 0xCAFEBABE12345678)",
        "tick_fn = ctypes.WINFUNCTYPE(ctypes.c_uint64)(int(holder[0]))",
        "prng_fn = ctypes.WINFUNCTYPE(ctypes.c_int, ctypes.c_void_p, ctypes.c_size_t)(int(holder[1]))",
        "rnd = (ctypes.c_ubyte * 16)()",
        "prng_rc = int(prng_fn(rnd, 16))",
        "tick_val = int(tick_fn())",
        "out = {",
        "    'init_pid': init_pid,",
        "    'final_pid': int(k32.GetCurrentProcessId()),",
        "    'worker_pid': state['worker_pid'],",
        "    'tick_ok': tick_val > 0,",
        "    'prng_ok': (prng_rc != 0 and any(int(b) != 0 for b in rnd)),",
        "    'post_codec_exact': (post_dec == post_probe),",
        "    'pipe_nowait_fast': nowait_fast,",
        "    'fixed_vmm_window_cpu_ok': fixed_canary_ok,",
        "    'beats': state['beats'],",
        "}",
        "pathlib.Path('cb_done.tmp').write_text(json.dumps(out))",
        "pathlib.Path('cb_done.tmp').replace('cb_done.json')",
        "while not pathlib.Path('cb.exit').exists():",
        "    time.sleep(0.015)",
    ]
    .join("\n");
    fs::write(src_ws.join("cb_worker.py"), &script_code).unwrap();
    fs::write(dst_ws.join("cb_worker.py"), &script_code).unwrap();

    let (launch_rec, h_src) = launch_instrumented(
        py_exe,
        &["-u".into(), "cb_worker.py".into()],
        Some(&src_ws),
        &[],
        &dll,
        Some(windows::Win32::Foundation::HANDLE::default()),
        None,
    )
    .unwrap();

    let tw = Instant::now();
    while !src_ws.join("cb.ready").exists() {
        assert!(tw.elapsed() < Duration::from_secs(15));
        std::thread::sleep(Duration::from_millis(15));
    }

    let mut recv_opts = MigrateRecvOptions::basic("127.0.0.1:0".into(), dll.clone());
    recv_opts.auth_token = Some("cb-key-01".into());
    recv_opts.workspace_root = Some(dst_ws.clone());
    recv_opts.strict_fidelity = true;
    recv_opts.force_rebase_app_modules = true;
    recv_opts.stdout_log = Some(tmp.path().join("cb_dst.log"));
    recv_opts.stderr_log = recv_opts.stdout_log.clone();
    let (recv_addr, recv_join) = start_migrate_receiver_once(recv_opts).unwrap();

    let mut send_opts = MigrateSendOptions::basic(launch_rec.pid, recv_addr.to_string());
    send_opts.auth_token = Some("cb-key-01".into());
    send_opts.max_rounds = 1;
    send_opts.interval_ms = 20;
    send_opts.simulate_cross_build_substrates = true;
    let send_rec = migrate_process_live(&send_opts).unwrap();
    let recv_rec = recv_join.join().unwrap().unwrap();

    assert!(send_rec.committed);
    assert!(recv_rec.committed);
    let dest_pid = send_rec.dest_pid.unwrap();
    assert_ne!(dest_pid, launch_rec.pid);
    assert!(send_rec.relocation_summary.substrate_modules_shifted > 0);
    assert!(
        send_rec.relocation_summary.cross_build_exports_rebound > 0,
        "expected cross-build named export rebinding to update jittered OS export pointers"
    );
    assert!(
        send_rec.relocation_summary.substrate_return_slots_relocated > 0,
        "expected cross-build thread root return slot to be rebound to exit thunk"
    );

    unsafe {
        let w_src = WaitForSingleObject(h_src, 3_000);
        assert_eq!(w_src, WAIT_OBJECT_0);
        let _ = CloseHandle(h_src);
    }

    fs::write(dst_ws.join("cb.go"), b"1").unwrap();
    let td = Instant::now();
    let done_v: Value = loop {
        if let Ok(txt) = fs::read_to_string(dst_ws.join("cb_done.json")) {
            if !txt.trim().is_empty() {
                if let Ok(v) = serde_json::from_str(&txt) {
                    break v;
                }
            }
        }
        assert!(
            td.elapsed() < Duration::from_secs(15),
            "cross-build migrated process did not produce cb_done.json; log={}",
            fs::read_to_string(tmp.path().join("cb_dst.log")).unwrap_or_default()
        );
        std::thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(done_v["init_pid"].as_u64(), Some(launch_rec.pid as u64));
    assert_eq!(done_v["final_pid"].as_u64(), Some(dest_pid as u64));
    assert_eq!(done_v["worker_pid"].as_u64(), Some(dest_pid as u64));
    assert_eq!(done_v["tick_ok"].as_bool(), Some(true));
    assert_eq!(done_v["prng_ok"].as_bool(), Some(true));
    assert_eq!(done_v["post_codec_exact"].as_bool(), Some(true));
    assert_eq!(done_v["pipe_nowait_fast"].as_bool(), Some(true));
    assert_eq!(done_v["fixed_vmm_window_cpu_ok"].as_bool(), Some(true));

    let t_ckpt = Instant::now();
    let post_ckpt = tmp.path().join("cb_post_worker_exit.ntcr");
    let post_rec = checkpoint_process(dest_pid, &post_ckpt, None).unwrap();
    assert_eq!(
        post_rec.threads, 1,
        "exited restored worker must be unregistered cleanly"
    );
    assert!(
        t_ckpt.elapsed() < Duration::from_millis(250),
        "post-worker-exit checkpoint must not stall on dead WORKER_TIDS entry (took {:?})",
        t_ckpt.elapsed()
    );
    fs::write(dst_ws.join("cb.exit"), b"1").unwrap();
}

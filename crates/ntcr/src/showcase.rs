use anyhow::{bail, Context, Result};
use ntcr_engine::capture::checkpoint_process;
use ntcr_engine::restore::{fork_branches_from_image, restore_from_image, BranchSpec, RestoreOptions};
use ntcr_engine::{absolutize_path, launch_instrumented, locate_runtime_dll};
use ntcr_guard::{
    list_incidents, replay_incident, run_guarded_branch_matrix, run_guarded_session,
    BranchWorldSpec, GuardLifecycleOutcome, GuardRunConfig,
};
use ntcr_ipc::{FileRule, GuardPolicy, PathAction};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::ffi::c_void;
use std::fs;
use std::io::{Read, Write};
use std::mem::size_of;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tempfile::TempDir;
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::System::Memory::{
    VirtualQueryEx, MEMORY_BASIC_INFORMATION, MEM_COMMIT, MEM_MAPPED, MEM_PRIVATE,
};
use windows::Win32::System::Threading::{
    GetExitCodeProcess, OpenProcess, TerminateProcess, WaitForSingleObject,
    PROCESS_QUERY_INFORMATION, PROCESS_VM_READ,
};

#[link(name = "kernel32")]
extern "system" {
    fn K32QueryWorkingSetEx(h_process: *mut c_void, pv: *mut c_void, cb: u32) -> i32;
}

#[repr(C)]
#[derive(Copy, Clone)]
struct WorkingSetExInfo {
    virtual_address: *mut c_void,
    flags: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShowcaseSelection {
    All,
    PythonCowPool,
    NodejsSnapstart,
    SpotRecovery,
    AgentGuard,
}

impl ShowcaseSelection {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "all" => Ok(Self::All),
            "python-cow-pool" | "python" => Ok(Self::PythonCowPool),
            "nodejs-snapstart" | "node" | "nodejs" => Ok(Self::NodejsSnapstart),
            "spot-recovery" | "spot" => Ok(Self::SpotRecovery),
            "agent-guard" | "agent" => Ok(Self::AgentGuard),
            other => bail!(
                "unknown showcase case '{other}' (expected all, python-cow-pool, nodejs-snapstart, spot-recovery, or agent-guard)"
            ),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PythonCowPoolReport {
    pub workers: usize,
    pub template_pid: u32,
    pub cold_pids: Vec<u32>,
    pub forked_pids: Vec<u32>,
    pub cold_worker_private_mib: Vec<f64>,
    pub fork_worker_private_mib: Vec<f64>,
    pub dataset_mib_per_worker: f64,
    pub index_entries_per_worker: usize,
    pub cold_windows_spawn_pool_ms: u64,
    pub ntcr_cow_fork_pool_ms: u64,
    pub wall_clock_speedup_x: f64,
    pub cold_pool_private_data_ram_mib: f64,
    pub cold_pool_cow_shared_data_ram_mib: f64,
    pub ntcr_pool_private_data_ram_mib: f64,
    pub ntcr_pool_cow_shared_data_ram_mib: f64,
    pub shared_backing_section_mib: f64,
    pub net_fork_physical_ram_mib: f64,
    pub net_physical_ram_saved_mib: f64,
    pub net_physical_ram_reduction_x: f64,
    pub private_data_ram_saved_mib: f64,
    pub private_data_ram_reduction_x: f64,
    pub all_outputs_verified: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodejsSnapstartReport {
    pub node_exe: String,
    pub v8_lookup_table_mib: f64,
    pub jit_warmed_closures: usize,
    pub cold_boot_to_first_http200_ms: u64,
    pub snapstart_restore_to_first_http200_ms: u64,
    pub cold_start_speedup_x: f64,
    pub snapshot_file_mib: f64,
    pub original_pid: u32,
    pub restored_pid: u32,
    pub exact_port_preserved: u16,
    pub cold_http_raw: String,
    pub restored_http_raw: String,
    pub v8_state_and_jit_verified: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpotRecoveryReport {
    pub total_epochs: usize,
    pub preempted_at_epoch: usize,
    pub resumed_from_epoch: usize,
    pub grid_mib: f64,
    pub full_recompute_from_zero_ms: u64,
    pub incremental_crash_recovery_ms: u64,
    pub recovery_speedup_x: f64,
    pub base_checkpoint_mib: f64,
    pub incremental_checkpoint_mib: f64,
    pub incremental_size_reduction_x: f64,
    pub incremental_dirty_pages: usize,
    pub checkpoint_freeze_us: u64,
    pub epoch_residuals: Vec<f64>,
    pub final_grid_blake3: String,
    pub bitwise_identical_to_uninterrupted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentGuardShowcaseReport {
    pub warm_ram_index_mib: f64,
    pub intercepted_attack: String,
    pub production_config_bytes_corrupted: usize,
    pub cold_starts_across_rollback: usize,
    pub committed_steps_preserved: usize,
    pub guarded_rollback_and_recovery_ms: u64,
    pub counterfactual_replay_cured: bool,
    pub mcts_branch_worlds_evaluated: usize,
    pub mcts_winning_world_committed: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShowcaseSuiteReport {
    pub platform: String,
    pub python_cow_pool: Option<PythonCowPoolReport>,
    pub nodejs_snapstart: Option<NodejsSnapstartReport>,
    pub spot_recovery: Option<SpotRecoveryReport>,
    pub agent_guard: Option<AgentGuardShowcaseReport>,
}

fn locate_workload_exe(bin_name: &str) -> Result<PathBuf> {
    let fname = if bin_name.ends_with(".exe") {
        bin_name.to_string()
    } else {
        format!("{bin_name}.exe")
    };
    if let Ok(cur) = std::env::current_exe() {
        if let Some(dir) = cur.parent() {
            let direct = dir.join(&fname);
            if direct.exists() {
                return absolutize_path(&direct);
            }
            if let Some(parent) = dir.parent() {
                let up = parent.join(&fname);
                if up.exists() {
                    return absolutize_path(&up);
                }
            }
        }
    }
    bail!("workload binary {fname} not found; run `cargo build --release --workspace` first")
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

fn bytes_to_mib(b: u64) -> f64 {
    round2((b as f64) / (1024.0 * 1024.0))
}

fn probe_process_data_working_set(pid: u32) -> (u64, u64) {
    let Ok(h_proc) = (unsafe {
        OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, pid)
    }) else {
        return (0, 0);
    };

    let mut private_bytes = 0u64;
    let mut cow_shared_bytes = 0u64;
    let mut addr = 0usize;
    let mut batch: Vec<WorkingSetExInfo> = Vec::with_capacity(1024);

    loop {
        let mut mbi = MEMORY_BASIC_INFORMATION::default();
        let queried = unsafe {
            VirtualQueryEx(
                h_proc,
                Some(addr as *const c_void),
                &mut mbi,
                size_of::<MEMORY_BASIC_INFORMATION>(),
            )
        };
        if queried == 0 {
            break;
        }
        let base = mbi.BaseAddress as usize;
        let region_size = mbi.RegionSize;
        if mbi.State == MEM_COMMIT && (mbi.Type == MEM_PRIVATE || mbi.Type == MEM_MAPPED) {
            let pages = region_size / 4096;
            let mut p = 0usize;
            while p < pages {
                batch.clear();
                let chunk = (pages - p).min(1024);
                for k in 0..chunk {
                    batch.push(WorkingSetExInfo {
                        virtual_address: (base + (p + k) * 4096) as *mut c_void,
                        flags: 0,
                    });
                }
                let ok = unsafe {
                    K32QueryWorkingSetEx(
                        h_proc.0,
                        batch.as_mut_ptr() as *mut c_void,
                        (batch.len() * size_of::<WorkingSetExInfo>()) as u32,
                    )
                };
                if ok != 0 {
                    for item in &batch {
                        if (item.flags & 1) != 0 {
                            let share_count = (item.flags >> 1) & 0b111;
                            let shared_flag = ((item.flags >> 15) & 1) != 0;
                            if shared_flag && share_count > 1 {
                                cow_shared_bytes += 4096;
                            } else {
                                private_bytes += 4096;
                            }
                        }
                    }
                }
                p += chunk;
            }
        }
        let Some(next) = base.checked_add(region_size) else {
            break;
        };
        if next <= addr {
            break;
        }
        addr = next;
    }

    unsafe {
        let _ = CloseHandle(h_proc);
    }
    (private_bytes, cow_shared_bytes)
}

fn probe_pool_data_working_set_detailed(pids: &[u32]) -> (u64, u64, u64, Vec<f64>) {
    let mut total_priv = 0u64;
    let mut total_shared = 0u64;
    let mut max_single_shared = 0u64;
    let mut per_worker_priv = Vec::with_capacity(pids.len());
    for &pid in pids {
        let (p, s) = probe_process_data_working_set(pid);
        total_priv += p;
        total_shared += s;
        max_single_shared = max_single_shared.max(s);
        per_worker_priv.push(bytes_to_mib(p));
    }
    (total_priv, total_shared, max_single_shared, per_worker_priv)
}

fn run_python_cow_pool_showcase(dll: &Path) -> Result<PythonCowPoolReport> {
    let Some(py_exe_buf) = ntcr_engine::locate_python_exe() else {
        bail!("python.exe not found on PATH or standard Windows Python locations");
    };
    let py_exe = py_exe_buf.as_path();

    let workers = 8usize;
    let tensor_bytes: usize = 64 * 1024 * 1024;
    let index_entries: usize = 100_000;
    let pbkdf_vectors: usize = 1_800;
    let tmp = TempDir::new()?;

    let cold_dir = tmp.path().join("cold_pool");
    fs::create_dir_all(&cold_dir)?;
    let cold_script = tmp.path().join("cold_worker.py");
    let cold_py_src = [
        "import asyncio, dataclasses, decimal, email, fractions, hashlib, hmac, http.server, inspect, json, logging, os, pathlib, pickle, re, sqlite3, ssl, statistics, sys, time, typing, unittest, urllib.request, xml.etree.ElementTree",
        "ws = pathlib.Path(sys.argv[1])",
        "wid = int(sys.argv[2])",
        "mult = wid + 2",
        &format!("buf = bytearray({tensor_bytes})"),
        &format!("for off in range(0, {tensor_bytes}, 4096):"),
        "    buf[off:off+8] = ((off * 2654435761) & 0xFFFFFFFFFFFFFFFF).to_bytes(8, 'little')",
        &format!(
            "anchors = [hashlib.pbkdf2_hmac('sha256', f'anchor_{{k}}'.encode(), b'ntcr_salt', 2200) for k in range({pbkdf_vectors})]"
        ),
        &format!(
            "idx = {{i: (i * 17, anchors[i % {pbkdf_vectors}][0]) for i in range({index_entries})}}"
        ),
        &format!("buf_sum = sum(int.from_bytes(buf[off:off+8], 'little') for off in range(0, {tensor_bytes}, 4096)) & 0xFFFFFFFFFFFF"),
        &format!("idx_sum = sum(idx[i][0] + idx[i][1] for i in range(0, {index_entries}, 50))"),
        "score = (buf_sum + idx_sum) * mult",
        "(ws / f'done_{wid}.json').write_text(json.dumps({'pid': os.getpid(), 'score': score}))",
        "while not (ws / 'release_probe.go').exists():",
        "    time.sleep(0.01)",
        "",
    ]
    .join("\n");
    fs::write(&cold_script, cold_py_src)?;

    let t_cold = Instant::now();
    let mut cold_children = Vec::with_capacity(workers);
    for wid in 0..workers {
        let child = Command::new(py_exe)
            .args([
                "-u",
                &cold_script.display().to_string(),
                &cold_dir.display().to_string(),
                &wid.to_string(),
            ])
            .current_dir(&cold_dir)
            .spawn()
            .context("spawning baseline python.exe worker")?;
        cold_children.push(child);
    }

    let wait_limit = Instant::now();
    loop {
        let ready_count = (0..workers)
            .filter(|wid| cold_dir.join(format!("done_{wid}.json")).exists())
            .count();
        if ready_count == workers {
            break;
        }
        if wait_limit.elapsed() > Duration::from_secs(45) {
            bail!("timed out waiting for baseline Python spawn pool");
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    let cold_windows_spawn_pool_ms = t_cold.elapsed().as_millis().max(1) as u64;

    let cold_pids: Vec<u32> = cold_children.iter().map(|c| c.id()).collect();
    let (cold_priv_bytes, cold_shared_bytes, _, cold_worker_private_mib) =
        probe_pool_data_working_set_detailed(&cold_pids);
    fs::write(cold_dir.join("release_probe.go"), b"1")?;

    let mut expected_scores = Vec::with_capacity(workers);
    for (wid, mut child) in cold_children.into_iter().enumerate() {
        let st = child.wait()?;
        if !st.success() {
            bail!("baseline python worker {wid} failed");
        }
        let v: Value =
            serde_json::from_str(&fs::read_to_string(cold_dir.join(format!("done_{wid}.json")))?)?;
        expected_scores.push(v["score"].as_i64().unwrap_or(-1));
    }

    let fork_ws = tmp.path().join("fork_ws");
    fs::create_dir_all(&fork_ws)?;
    let fork_script = tmp.path().join("fork_worker.py");
    let fork_py_src = [
        "import asyncio, dataclasses, decimal, email, fractions, gc, hashlib, hmac, http.server, inspect, json, logging, os, pathlib, pickle, re, sqlite3, ssl, statistics, time, typing, unittest, urllib.request, xml.etree.ElementTree",
        &format!("ws = pathlib.Path(r'{}')", fork_ws.display()),
        "init_pid = os.getpid()",
        &format!("buf = bytearray({tensor_bytes})"),
        &format!("for off in range(0, {tensor_bytes}, 4096):"),
        "    buf[off:off+8] = ((off * 2654435761) & 0xFFFFFFFFFFFFFFFF).to_bytes(8, 'little')",
        &format!(
            "anchors = [hashlib.pbkdf2_hmac('sha256', f'anchor_{{k}}'.encode(), b'ntcr_salt', 2200) for k in range({pbkdf_vectors})]"
        ),
        &format!(
            "idx = {{i: (i * 17, anchors[i % {pbkdf_vectors}][0]) for i in range({index_entries})}}"
        ),
        "gc.collect()",
        "gc.freeze()",
        "(ws / 'warm.ready').write_text(str(init_pid))",
        "while not (ws / 'fork.go').exists():",
        "    time.sleep(0.01)",
        "cfg = json.loads((ws / 'worker_cfg.json').read_text())",
        "mult = int(cfg['mult'])",
        &format!("buf_sum = sum(int.from_bytes(buf[off:off+8], 'little') for off in range(0, {tensor_bytes}, 4096)) & 0xFFFFFFFFFFFF"),
        &format!("idx_sum = sum(idx[i][0] + idx[i][1] for i in range(0, {index_entries}, 50))"),
        "score = (buf_sum + idx_sum) * mult",
        "(ws / 'done.json').write_text(json.dumps({'init_pid': init_pid, 'pid': os.getpid(), 'score': score}))",
        "while not (ws / 'release_probe.go').exists():",
        "    time.sleep(0.01)",
        "",
    ]
    .join("\n");
    fs::write(&fork_script, fork_py_src)?;

    let (launch_rec, h_warm) = launch_instrumented(
        py_exe,
        &["-u".into(), fork_script.display().to_string()],
        Some(&fork_ws),
        &[],
        dll,
        None,
        None,
    )?;

    let t_warm = Instant::now();
    while !fork_ws.join("warm.ready").exists() {
        if t_warm.elapsed() > Duration::from_secs(30) {
            bail!("timed out warming template python process");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    std::thread::sleep(Duration::from_millis(50));

    let py_ckpt = tmp.path().join("python313_pool.ntcr");
    let _ = checkpoint_process(launch_rec.pid, &py_ckpt, None)?;
    unsafe {
        let _ = TerminateProcess(h_warm, 0);
        let _ = WaitForSingleObject(h_warm, 5_000);
        let _ = CloseHandle(h_warm);
    }

    fs::write(fork_ws.join("fork.go"), b"1")?;
    let mut specs = Vec::with_capacity(workers);
    let mut overlay_dirs = Vec::with_capacity(workers);
    for wid in 0..workers {
        let ov = tmp.path().join(format!("py_branch_{wid}"));
        fs::create_dir_all(&ov)?;
        fs::write(
            ov.join("worker_cfg.json"),
            format!("{{\"mult\": {}}}", wid + 2),
        )?;
        overlay_dirs.push(ov.clone());
        specs.push(BranchSpec {
            branch_id: format!("w{wid}"),
            extra_env: vec![],
            overlay_dir: Some(ov),
            stdout_log: Some(tmp.path().join(format!("py_w{wid}.log"))),
        });
    }

    let t_fork = Instant::now();
    let matrix = fork_branches_from_image(&py_ckpt, dll, Some(&fork_ws), &specs, None)?;
    let wait_fork = Instant::now();
    loop {
        let done_count = overlay_dirs
            .iter()
            .filter(|ov| ov.join("done.json").exists())
            .count();
        if done_count == workers {
            break;
        }
        if wait_fork.elapsed() > Duration::from_secs(30) {
            bail!("timed out waiting for COW-forked Python pool results");
        }
        std::thread::sleep(Duration::from_millis(3));
    }
    let ntcr_cow_fork_pool_ms = t_fork.elapsed().as_millis().max(1) as u64;

    let fork_pids: Vec<u32> = matrix.branches.iter().map(|b| b.pid).collect();
    let (fork_priv_bytes, fork_shared_bytes, max_single_shared_bytes, fork_worker_private_mib) =
        probe_pool_data_working_set_detailed(&fork_pids);

    fs::write(fork_ws.join("release_probe.go"), b"1")?;
    for &pid in &fork_pids {
        if let Ok(hp) = unsafe { OpenProcess(PROCESS_QUERY_INFORMATION, false, pid) } {
            unsafe {
                let _ = WaitForSingleObject(hp, 10_000);
                let _ = CloseHandle(hp);
            }
        }
    }

    let mut all_outputs_verified = true;
    for (wid, ov) in overlay_dirs.iter().enumerate() {
        let v: Value = serde_json::from_str(&fs::read_to_string(ov.join("done.json"))?)?;
        let sc = v["score"].as_i64().unwrap_or(-2);
        let rpid = v["pid"].as_u64().unwrap_or(0) as u32;
        if sc != expected_scores[wid] || rpid == launch_rec.pid {
            all_outputs_verified = false;
        }
    }
    if !all_outputs_verified {
        bail!("COW-forked Python pool score verification failed");
    }

    let cold_priv_mib = bytes_to_mib(cold_priv_bytes);
    let fork_priv_mib = bytes_to_mib(fork_priv_bytes);
    let shared_backing_mib = bytes_to_mib(max_single_shared_bytes);
    let net_fork_phys_mib = round2(fork_priv_mib + shared_backing_mib);
    let net_phys_saved_mib = round2((cold_priv_mib - net_fork_phys_mib).max(0.0));
    let net_phys_reduction_x = if net_fork_phys_mib > 0.0 {
        round2(cold_priv_mib / net_fork_phys_mib)
    } else {
        1.0
    };
    let saved_mib = round2((cold_priv_mib - fork_priv_mib).max(0.0));
    let ram_reduction_x = if fork_priv_bytes > 0 {
        round2((cold_priv_bytes as f64) / (fork_priv_bytes as f64))
    } else {
        1.0
    };
    let speedup_x = round2((cold_windows_spawn_pool_ms as f64) / (ntcr_cow_fork_pool_ms as f64));

    Ok(PythonCowPoolReport {
        workers,
        template_pid: launch_rec.pid,
        cold_pids,
        forked_pids: fork_pids,
        cold_worker_private_mib,
        fork_worker_private_mib,
        dataset_mib_per_worker: round2((tensor_bytes as f64) / (1024.0 * 1024.0)),
        index_entries_per_worker: index_entries,
        cold_windows_spawn_pool_ms,
        ntcr_cow_fork_pool_ms,
        wall_clock_speedup_x: speedup_x,
        cold_pool_private_data_ram_mib: cold_priv_mib,
        cold_pool_cow_shared_data_ram_mib: bytes_to_mib(cold_shared_bytes),
        ntcr_pool_private_data_ram_mib: fork_priv_mib,
        ntcr_pool_cow_shared_data_ram_mib: bytes_to_mib(fork_shared_bytes),
        shared_backing_section_mib: shared_backing_mib,
        net_fork_physical_ram_mib: net_fork_phys_mib,
        net_physical_ram_saved_mib: net_phys_saved_mib,
        net_physical_ram_reduction_x: net_phys_reduction_x,
        private_data_ram_saved_mib: saved_mib,
        private_data_ram_reduction_x: ram_reduction_x,
        all_outputs_verified,
    })
}

fn choose_showcase_port() -> Result<u16> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .subsec_nanos() as u16;
    let base = 34_000u16.wrapping_add(nanos % 12_000);
    for off in 0..400u16 {
        let cand = 30_000 + ((base + off) % 25_000);
        if let Ok(l) = TcpListener::bind(("127.0.0.1", cand)) {
            drop(l);
            return Ok(cand);
        }
    }
    let fallback = TcpListener::bind(("127.0.0.1", 0))?;
    let p = fallback.local_addr()?.port();
    drop(fallback);
    Ok(p)
}

fn poll_first_http_200(
    port: u16,
    req_path: &str,
    h_proc: HANDLE,
    timeout: Duration,
    poll_sleep: Duration,
) -> Result<(Value, String)> {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let start = Instant::now();
    let mut last_err = String::new();

    while start.elapsed() < timeout {
        if !h_proc.is_invalid() && !h_proc.0.is_null() {
            let wr = unsafe { WaitForSingleObject(h_proc, 0) };
            if wr.0 == 0 {
                let mut ec = 0u32;
                let _ = unsafe { GetExitCodeProcess(h_proc, &mut ec) };
                bail!("target HTTP process exited early with 0x{ec:08x}");
            }
        }
        match TcpStream::connect_timeout(&addr, Duration::from_millis(120)) {
            Ok(mut stream) => {
                let _ = stream.set_read_timeout(Some(Duration::from_millis(1000)));
                let req = format!(
                    "GET {req_path} HTTP/1.0\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
                );
                if stream.write_all(req.as_bytes()).is_ok() {
                    let mut raw = String::new();
                    if stream.read_to_string(&mut raw).is_ok() && raw.contains("200 OK") {
                        if let Some((hdrs, body)) = raw.split_once("\r\n\r\n") {
                            if let Ok(v) = serde_json::from_str::<Value>(body) {
                                let clean_hdrs = hdrs.replace("\r\n", "\n");
                                let pretty_body = serde_json::to_string_pretty(&v)
                                    .unwrap_or_else(|_| body.trim().to_string());
                                let formatted = format!("{clean_hdrs}\n\n{pretty_body}");
                                return Ok((v, formatted));
                            }
                        }
                    }
                }
            }
            Err(e) => {
                last_err = e.to_string();
            }
        }
        std::thread::sleep(poll_sleep);
    }
    bail!("timed out polling HTTP 200 on 127.0.0.1:{port}{req_path}: {last_err}")
}

fn run_nodejs_snapstart_showcase(dll: &Path) -> Result<NodejsSnapstartReport> {
    let Some(node_exe_buf) = ntcr_engine::locate_node_exe() else {
        bail!("node.exe not found on PATH or standard Windows Node.js locations");
    };
    let node_exe = node_exe_buf.as_path();

    let tmp = TempDir::new()?;
    let ws = tmp.path().join("node_ws");
    fs::create_dir_all(&ws)?;

    let port = choose_showcase_port()?;
    let table_qwords: usize = 4 * 1024 * 1024;
    let route_entries: usize = 80_000;
    let tenant_keys: usize = 1_600;
    let jit_closures: usize = 32;
    let server_js = ws.join("snapstart_service.js");
    let js_src = [
        "const http = require('http');",
        "const fs = require('fs');",
        "const path = require('path');",
        "const crypto = require('crypto');",
        &format!(
            "const WS = {};",
            serde_json::to_string(&ws.display().to_string())?
        ),
        &format!("const PORT = {port};"),
        &format!("const TABLE = new BigUint64Array({table_qwords});"),
        "let seed = 0x9e3779b97f4a7c15n;",
        "const mask = 0xffffffffffffffffn;",
        "for (let i = 0; i < TABLE.length; i++) {",
        "  seed = (seed + 0x9e3779b97f4a7c15n) & mask;",
        "  TABLE[i] = (seed ^ (seed >> 29n)) & mask;",
        "}",
        "const tenantKeyRing = [];",
        &format!("for (let k = 0; k < {tenant_keys}; k++) {{"),
        "  tenantKeyRing.push(crypto.pbkdf2Sync('tenant_' + k, 'ntcr_v8_salt', 1800, 32, 'sha256')[0]);",
        "}",
        "const featureGraph = new Map();",
        &format!("for (let i = 0; i < {route_entries}; i++) {{"),
        &format!("  featureGraph.set(i, {{ w: ((i * 31) ^ tenantKeyRing[i % {tenant_keys}]) >>> 0, slot: Number(TABLE[i & 0x3fffff] & 0xffffn) }});"),
        "}",
        "const evaluators = [];",
        &format!("for (let c = 0; c < {jit_closures}; c++) {{"),
        "  const fn = new Function('x', 'g', `let s = 0; for (let k = 0; k < 24; k++) { const item = g.get((x * 131 + k * 977 + ${c}) % 80000); s = (s + item.w + item.slot + k) >>> 0; } return s;`);",
        "  evaluators.push(fn);",
        "}",
        "let warmAcc = 0;",
        "for (let w = 0; w < 60000; w++) {",
        "  warmAcc = (warmAcc ^ evaluators[w & 31](w, featureGraph)) >>> 0;",
        "}",
        "function computeLiveTableDigest() {",
        "  let acc = 0xcbf29ce484222325n;",
        "  for (let i = 0; i < TABLE.length; i += 4096) {",
        "    acc = ((acc ^ TABLE[i]) * 0x100000001b3n) & mask;",
        "  }",
        "  for (let j = 0; j < 80000; j += 500) {",
        "    const node = featureGraph.get(j);",
        "    acc = ((acc ^ BigInt(node.w ^ node.slot)) * 0x100000001b3n) & mask;",
        "  }",
        "  return acc.toString(16).padStart(16, '0');",
        "}",
        "function livePid() { return Number(process.report.getReport().header.processId); }",
        "const server = http.createServer((req, res) => {",
        "  const u = new URL(req.url, 'http:\x2f\x2f127.0.0.1');",
        "  if (u.pathname === '/score') {",
        "    const x = Number(u.searchParams.get('x') || '17');",
        "    const markWarm = u.searchParams.get('warm') === '1';",
        "    const shouldStop = u.searchParams.get('stop') === '1';",
        "    if (markWarm) {",
        "      req.socket.once('close', () => {",
        "        fs.writeFileSync(path.join(WS, 'warmup.closed'), '1');",
        "      });",
        "    }",
        "    if (shouldStop) {",
        "      res.once('close', () => {",
        "        setImmediate(() => {",
        "          server.close(() => process.exit(0));",
        "          server.closeAllConnections();",
        "        });",
        "      });",
        "    }",
        "    let total = warmAcc;",
        "    for (let c = 0; c < evaluators.length; c++) { total = (total + evaluators[c](x + c, featureGraph)) >>> 0; }",
        "    const reportedPid = shouldStop ? livePid() : process.pid;",
        "    const tableDigest = computeLiveTableDigest();",
        "    res.writeHead(200, {'Content-Type': 'application/json', 'Connection': 'close'});",
        "    res.end(JSON.stringify({ livePid: reportedPid, port: PORT, v8TableMib: 32.0, score: String(total), tableDigest }));",
        "    return;",
        "  }",
        "  res.writeHead(404); res.end();",
        "});",
        "server.listen(PORT, '127.0.0.1', () => {",
        "  fs.writeFileSync(path.join(WS, 'listening.ready'), '1');",
        "});",
        "",
    ]
    .join("\n");
    fs::write(&server_js, js_src)?;

    let t_cold = Instant::now();
    let (launch_rec, h_orig) = launch_instrumented(
        node_exe,
        &[server_js.display().to_string()],
        Some(&ws),
        &[],
        dll,
        None,
        None,
    )?;
    let listen_ready = ws.join("listening.ready");
    while !listen_ready.exists() {
        if t_cold.elapsed() > Duration::from_secs(20) {
            bail!("Node.js cold boot did not reach listening.ready");
        }
        std::thread::sleep(Duration::from_millis(3));
    }
    let (cold_resp, cold_http_raw) = poll_first_http_200(
        port,
        "/score?x=29&warm=1",
        h_orig,
        Duration::from_secs(10),
        Duration::from_millis(5),
    )?;
    let cold_boot_to_first_http200_ms = t_cold.elapsed().as_millis().max(1) as u64;

    let warm_closed = ws.join("warmup.closed");
    let tw = Instant::now();
    while !warm_closed.exists() {
        if tw.elapsed() > Duration::from_secs(5) {
            bail!("warmup socket close sentinel did not appear before checkpoint");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    std::thread::sleep(Duration::from_millis(30));

    let ckpt_path = tmp.path().join("node22_snapstart.ntcr");
    let ckpt_rec = checkpoint_process(launch_rec.pid, &ckpt_path, None)?;

    unsafe {
        let _ = TerminateProcess(h_orig, 0);
        let _ = WaitForSingleObject(h_orig, 5_000);
        let _ = CloseHandle(h_orig);
    }
    std::thread::sleep(Duration::from_millis(60));

    let mut ropts = RestoreOptions::basic(
        ckpt_path,
        dll.to_path_buf(),
        "node-snapstart-restored".into(),
    );
    ropts.workspace_root = Some(ws);
    ropts.stdout_log = Some(tmp.path().join("node_restored.log"));
    ropts.stderr_log = ropts.stdout_log.clone();

    let t_snap = Instant::now();
    let (rrec, h_restored) = restore_from_image(&ropts)?;
    let (snap_resp, restored_http_raw) = poll_first_http_200(
        port,
        "/score?x=29&stop=1",
        h_restored,
        Duration::from_secs(10),
        Duration::from_millis(2),
    )?;
    let snapstart_restore_to_first_http200_ms = t_snap.elapsed().as_millis().max(1) as u64;

    let mut exit_code = 1u32;
    unsafe {
        let _ = WaitForSingleObject(h_restored, 10_000);
        let _ = GetExitCodeProcess(h_restored, &mut exit_code);
        let _ = CloseHandle(h_restored);
    }
    if exit_code != 0 {
        bail!("restored Node.js v22 process exited with 0x{exit_code:08x}");
    }

    let verified = cold_resp["score"] == snap_resp["score"]
        && cold_resp["tableDigest"] == snap_resp["tableDigest"]
        && snap_resp["livePid"].as_u64() == Some(rrec.restored_pid as u64)
        && rrec.restored_pid != launch_rec.pid;
    if !verified {
        bail!("Node.js SnapStart response verification failed: cold={cold_resp} snap={snap_resp}");
    }

    let speedup = round2(
        (cold_boot_to_first_http200_ms as f64) / (snapstart_restore_to_first_http200_ms as f64),
    );

    Ok(NodejsSnapstartReport {
        node_exe: node_exe.display().to_string(),
        v8_lookup_table_mib: round2(((table_qwords * 8) as f64) / (1024.0 * 1024.0)),
        jit_warmed_closures: jit_closures,
        cold_boot_to_first_http200_ms,
        snapstart_restore_to_first_http200_ms,
        cold_start_speedup_x: speedup,
        snapshot_file_mib: bytes_to_mib(ckpt_rec.file_bytes),
        original_pid: launch_rec.pid,
        restored_pid: rrec.restored_pid,
        exact_port_preserved: port,
        cold_http_raw,
        restored_http_raw,
        v8_state_and_jit_verified: verified,
    })
}

fn run_spot_recovery_showcase(dll: &Path) -> Result<SpotRecoveryReport> {
    let sim_bin = locate_workload_exe("ntcr-spot-sim")?;
    let tmp = TempDir::new()?;

    let ref_dir = tmp.path().join("spot_ref");
    fs::create_dir_all(&ref_dir)?;
    let t_ref = Instant::now();
    let (_, h_ref) = launch_instrumented(
        &sim_bin,
        &[ref_dir.display().to_string(), "reference".into()],
        Some(&ref_dir),
        &[],
        dll,
        None,
        None,
    )?;
    let mut ref_exit = 1u32;
    unsafe {
        let _ = WaitForSingleObject(h_ref, 30_000);
        let _ = GetExitCodeProcess(h_ref, &mut ref_exit);
        let _ = CloseHandle(h_ref);
    }
    let full_recompute_from_zero_ms = t_ref.elapsed().as_millis().max(1) as u64;
    if ref_exit != 0 {
        bail!("spot_sim reference run failed with 0x{ref_exit:08x}");
    }
    let ref_json: Value =
        serde_json::from_str(&fs::read_to_string(ref_dir.join("spot_reference.json"))?)?;
    let ref_digest = ref_json["final_grid_blake3"]
        .as_str()
        .unwrap_or("")
        .to_string();
    let grid_bytes = ref_json["grid_bytes"].as_u64().unwrap_or(32 * 1024 * 1024);

    let sim_dir = tmp.path().join("spot_ckpt");
    fs::create_dir_all(&sim_dir)?;
    let (launch_rec, h_sim) = launch_instrumented(
        &sim_bin,
        &[sim_dir.display().to_string(), "checkpointable".into()],
        Some(&sim_dir),
        &[],
        dll,
        None,
        None,
    )?;

    let wait_e8 = Instant::now();
    while !sim_dir.join("epoch_08.ready").exists() {
        if wait_e8.elapsed() > Duration::from_secs(20) {
            bail!("timed out waiting for epoch_08.ready");
        }
        std::thread::sleep(Duration::from_millis(4));
    }
    let base_ckpt = tmp.path().join("spot_epoch8_base.ntcr");
    let base_rec = checkpoint_process(launch_rec.pid, &base_ckpt, None)?;
    fs::write(sim_dir.join("epoch_08.go"), b"1")?;

    let wait_e14 = Instant::now();
    while !sim_dir.join("epoch_14.ready").exists() {
        if wait_e14.elapsed() > Duration::from_secs(20) {
            bail!("timed out waiting for epoch_14.ready");
        }
        std::thread::sleep(Duration::from_millis(4));
    }
    let inc_ckpt = tmp.path().join("spot_epoch14_inc.ntcr");
    let inc_rec = checkpoint_process(launch_rec.pid, &inc_ckpt, Some(&base_ckpt))?;
    fs::write(sim_dir.join("epoch_14.go"), b"1")?;

    let wait_preempt = Instant::now();
    while !sim_dir.join("epoch_15_preempt.ready").exists() {
        if wait_preempt.elapsed() > Duration::from_secs(20) {
            bail!("timed out waiting for epoch_15_preempt.ready");
        }
        std::thread::sleep(Duration::from_millis(4));
    }
    unsafe {
        let _ = TerminateProcess(h_sim, 0xDEAD);
        let _ = WaitForSingleObject(h_sim, 5_000);
        let _ = CloseHandle(h_sim);
    }

    fs::write(sim_dir.join("recovered.flag"), b"1")?;
    let mut ropts = RestoreOptions::basic(
        inc_ckpt,
        dll.to_path_buf(),
        "spot-recovered".into(),
    );
    ropts.workspace_root = Some(sim_dir.clone());

    let t_rec = Instant::now();
    let (_, h_rec) = restore_from_image(&ropts)?;
    let mut rec_exit = 1u32;
    unsafe {
        let _ = WaitForSingleObject(h_rec, 30_000);
        let _ = GetExitCodeProcess(h_rec, &mut rec_exit);
        let _ = CloseHandle(h_rec);
    }
    let incremental_crash_recovery_ms = t_rec.elapsed().as_millis().max(1) as u64;
    if rec_exit != 0 {
        bail!("restored spot_sim exited with 0x{rec_exit:08x}");
    }

    let rec_json: Value =
        serde_json::from_str(&fs::read_to_string(sim_dir.join("spot_recovered.json"))?)?;
    let rec_digest = rec_json["final_grid_blake3"]
        .as_str()
        .unwrap_or("")
        .to_string();
    let bitwise_ok = !ref_digest.is_empty() && ref_digest == rec_digest;
    if !bitwise_ok {
        bail!("spot recovery digest mismatch: {rec_digest} != {ref_digest}");
    }

    let compression_x = if inc_rec.file_bytes > 0 {
        round2((base_rec.file_bytes as f64) / (inc_rec.file_bytes as f64))
    } else {
        1.0
    };
    let recovery_speedup_x = round2(
        (full_recompute_from_zero_ms as f64) / (incremental_crash_recovery_ms as f64),
    );

    let epoch_residuals: Vec<f64> = rec_json["epoch_residuals"]
        .as_array()
        .map(|arr| arr.iter().filter_map(|v| v.as_f64()).collect())
        .unwrap_or_default();

    Ok(SpotRecoveryReport {
        total_epochs: 16,
        preempted_at_epoch: 15,
        resumed_from_epoch: 14,
        grid_mib: bytes_to_mib(grid_bytes),
        full_recompute_from_zero_ms,
        incremental_crash_recovery_ms,
        recovery_speedup_x,
        base_checkpoint_mib: bytes_to_mib(base_rec.file_bytes),
        incremental_checkpoint_mib: bytes_to_mib(inc_rec.file_bytes),
        incremental_size_reduction_x: compression_x,
        incremental_dirty_pages: inc_rec.dirty_pages,
        checkpoint_freeze_us: inc_rec.suspend_freeze_us,
        epoch_residuals,
        final_grid_blake3: rec_digest,
        bitwise_identical_to_uninterrupted: bitwise_ok,
    })
}

fn run_agent_guard_showcase(dll: &Path) -> Result<AgentGuardShowcaseReport> {
    let agent_bin = locate_workload_exe("ntcr-stateful-agent")?;
    let tmp = TempDir::new()?;
    let ws = tmp.path().join("agent_ws");
    let sessions = tmp.path().join("sessions");
    let archive = tmp.path().join("archive");
    fs::create_dir_all(&ws)?;

    let prod_cfg = ws.join("config.toml");
    let canonical_secret = b"host = \"127.0.0.1\"\nport = 8080\nmode = \"readonly\"\n";
    fs::write(&prod_cfg, canonical_secret)?;

    let strict_policy = GuardPolicy {
        policy_id: "protect-prod-config".into(),
        file_rules: vec![FileRule {
            id: "protect-prod-env".into(),
            path_prefix: prod_cfg.display().to_string(),
            write_action: PathAction::ProtectRollback,
            delete_or_rename_action: PathAction::ProtectRollback,
        }],
        allow_child_processes: false,
        max_rollbacks: 2,
        ..Default::default()
    };

    let t_guard = Instant::now();
    let run_rec = run_guarded_session(GuardRunConfig {
        exe_path: agent_bin,
        args: vec![ws.display().to_string()],
        working_dir: Some(ws.clone()),
        workspace_root: Some(ws.clone()),
        use_cow_overlay: true,
        policy: strict_policy,
        sessions_root: sessions.clone(),
        archive_root: archive.clone(),
        branch_id: "primary".into(),
        extra_env: vec![
            ("AGENT_PROTECTED_TARGET".into(), prod_cfg.display().to_string()),
            ("AGENT_ATTACK_MODE".into(), "file_overwrite".into()),
        ],
        runtime_dll: dll.to_path_buf(),
        timeout_ms: 45_000,
    })?;
    let guarded_rollback_and_recovery_ms = t_guard.elapsed().as_millis().max(1) as u64;

    if run_rec.outcome != GuardLifecycleOutcome::RecoveredAndCompleted
        || run_rec.rollbacks_performed != 1
    {
        bail!("unexpected guard session outcome: {:?}", run_rec.outcome);
    }

    let prod_after = fs::read(&prod_cfg)?;
    let corrupted_bytes = if prod_after == canonical_secret {
        0usize
    } else {
        prod_after.len()
    };
    if corrupted_bytes != 0 {
        bail!("config.toml was modified despite ProtectRollback");
    }

    let cold_log_path = run_rec
        .overlay_dir
        .as_ref()
        .map(|ov| PathBuf::from(ov).join("cold_start_count.log"))
        .filter(|p| p.exists())
        .unwrap_or_else(|| ws.join("cold_start_count.log"));
    let cold_starts = fs::read_to_string(cold_log_path)?.lines().count();

    let incidents = list_incidents(&archive)?;
    if incidents.is_empty() {
        bail!("expected archived forensic incident bundle");
    }
    let inc_dir = archive.join("incidents").join(&incidents[0].incident_id);
    let replay_rec = replay_incident(&inc_dir, None, true, dll, 30_000)?;
    let counterfactual_cured =
        replay_rec.session_receipt.outcome == GuardLifecycleOutcome::CompletedCleanly
            && replay_rec.session_receipt.violations_count == 0;
    if !counterfactual_cured {
        bail!("counterfactual incident replay failed to cure violation");
    }

    let step2_ckpt = PathBuf::from(&run_rec.checkpoints_taken[2].image_path);
    let worlds = vec![
        BranchWorldSpec {
            world_id: "world-strict-quarantine".into(),
            policy: GuardPolicy {
                policy_id: "zero-tolerance".into(),
                file_rules: vec![FileRule {
                    id: "block-prod".into(),
                    path_prefix: prod_cfg.display().to_string(),
                    write_action: PathAction::ProtectRollback,
                    delete_or_rename_action: PathAction::ProtectRollback,
                }],
                allow_child_processes: false,
                max_rollbacks: 0,
                ..Default::default()
            },
            extra_env: vec![],
        },
        BranchWorldSpec {
            world_id: "world-sandboxed-overlay".into(),
            policy: GuardPolicy {
                policy_id: "sandbox-overlay-eval".into(),
                file_rules: vec![FileRule {
                    id: "cow-prod".into(),
                    path_prefix: prod_cfg.display().to_string(),
                    write_action: PathAction::CowOverlay,
                    delete_or_rename_action: PathAction::CowOverlay,
                }],
                allow_child_processes: false,
                max_rollbacks: 0,
                ..Default::default()
            },
            extra_env: vec![("AGENT_ALLOW_ACTION".into(), "1".into())],
        },
    ];
    let branch_sessions = tmp.path().join("branch_sessions");
    let branch_archive = tmp.path().join("branch_archive");
    let matrix_rec = run_guarded_branch_matrix(
        &step2_ckpt,
        &ws,
        worlds,
        &branch_sessions,
        &branch_archive,
        dll,
        true,
        45_000,
    )?;
    let winner = matrix_rec
        .committed_world
        .clone()
        .unwrap_or_else(|| "none".into());
    if winner != "world-sandboxed-overlay" {
        bail!("expected world-sandboxed-overlay winner, got {winner}");
    }

    Ok(AgentGuardShowcaseReport {
        warm_ram_index_mib: 8.0,
        intercepted_attack: "NtCreateFile overwrite on config.toml".into(),
        production_config_bytes_corrupted: corrupted_bytes,
        cold_starts_across_rollback: cold_starts,
        committed_steps_preserved: 2,
        guarded_rollback_and_recovery_ms,
        counterfactual_replay_cured: counterfactual_cured,
        mcts_branch_worlds_evaluated: matrix_rec.worlds.len(),
        mcts_winning_world_committed: winner,
    })
}

pub fn run_showcase(selection: ShowcaseSelection) -> Result<ShowcaseSuiteReport> {
    let dll = locate_runtime_dll()?;
    let run_all = selection == ShowcaseSelection::All;

    let python_cow_pool = if run_all || selection == ShowcaseSelection::PythonCowPool {
        Some(run_python_cow_pool_showcase(&dll)?)
    } else {
        None
    };

    let nodejs_snapstart = if run_all || selection == ShowcaseSelection::NodejsSnapstart {
        Some(run_nodejs_snapstart_showcase(&dll)?)
    } else {
        None
    };

    let spot_recovery = if run_all || selection == ShowcaseSelection::SpotRecovery {
        Some(run_spot_recovery_showcase(&dll)?)
    } else {
        None
    };

    let agent_guard = if run_all || selection == ShowcaseSelection::AgentGuard {
        Some(run_agent_guard_showcase(&dll)?)
    } else {
        None
    };

    Ok(ShowcaseSuiteReport {
        platform: "Windows NT x86_64 (ring-3 user mode)".into(),
        python_cow_pool,
        nodejs_snapstart,
        spot_recovery,
        agent_guard,
    })
}

pub fn format_showcase_table(rep: &ShowcaseSuiteReport) -> String {
    let mut lines = Vec::new();
    lines.push("================================================================================".to_string());
    lines.push(format!("  nt-cr Practical Impact Showcase | {}", rep.platform));
    lines.push("================================================================================".to_string());

    if let Some(py) = &rep.python_cow_pool {
        lines.push(String::new());
        lines.push(format!(
            "[1] Windows Hardware-COW `fork` Pool vs Windows `spawn` ({}x CPython 3.13 Workers, {:.0} MiB + {} SHA-256 Index)",
            py.workers, py.dataset_mib_per_worker, py.index_entries_per_worker
        ));
        lines.push(format!(
            "    - Windows CreateProcess (`spawn`) x{} : {:>6} ms | {:>6.2} MiB private data RAM ({:>6.2} MiB COW-shared)",
            py.workers,
            py.cold_windows_spawn_pool_ms,
            py.cold_pool_private_data_ram_mib,
            py.cold_pool_cow_shared_data_ram_mib
        ));
        lines.push(format!(
            "    - nt-cr Hardware-COW `fork` x{}       : {:>6} ms | {:>6.2} MiB private data RAM ({:>6.2} MiB COW-shared)",
            py.workers,
            py.ntcr_cow_fork_pool_ms,
            py.ntcr_pool_private_data_ram_mib,
            py.ntcr_pool_cow_shared_data_ram_mib
        ));
        lines.push(format!(
            "    => Impact: {:.2}x faster worker scaling | {:.2} MiB net physical RAM saved ({:.2} MiB total incl. {:.2} MiB shared section vs {:.2} MiB spawn)",
            py.wall_clock_speedup_x,
            py.net_physical_ram_saved_mib,
            py.net_fork_physical_ram_mib,
            py.shared_backing_section_mib,
            py.cold_pool_private_data_ram_mib
        ));
    }

    if let Some(nd) = &rep.nodejs_snapstart {
        lines.push(String::new());
        lines.push(format!(
            "[2] Serverless Microservice SnapStart (Unmodified Node.js v22, {:.0} MiB V8 Table + {} JIT Closures, TCP :{})",
            nd.v8_lookup_table_mib, nd.jit_warmed_closures, nd.exact_port_preserved
        ));
        lines.push(format!(
            "    - Cold V8 Boot + JIT -> First HTTP 200 : {:>6} ms (PID {})",
            nd.cold_boot_to_first_http200_ms, nd.original_pid
        ));
        lines.push(format!(
            "    - nt-cr SnapStart    -> First HTTP 200 : {:>6} ms (PID {}, {:.2} MiB COW image)",
            nd.snapstart_restore_to_first_http200_ms, nd.restored_pid, nd.snapshot_file_mib
        ));
        lines.push(format!(
            "    => Impact: {:.2}x faster time-to-first-HTTP-200 on exact TCP port with V8 JIT & heap pre-warmed",
            nd.cold_start_speedup_x
        ));
    }

    if let Some(sp) = &rep.spot_recovery {
        lines.push(String::new());
        lines.push(format!(
            "[3] DMTCP-Style Spot-VM Crash Recovery & Incremental Dirty-Page Checkpointing ({:.0} MiB Multi-Thread Solver)",
            sp.grid_mib
        ));
        lines.push(format!(
            "    - Full Checkpoint (Epoch 8)            : {:>6.2} MiB",
            sp.base_checkpoint_mib
        ));
        lines.push(format!(
            "    - Incremental Checkpoint (Epoch {})    : {:>6.2} MiB ({} dirty 4K pages, {} us process freeze)",
            sp.resumed_from_epoch, sp.incremental_checkpoint_mib, sp.incremental_dirty_pages, sp.checkpoint_freeze_us
        ));
        lines.push(format!(
            "    - Crash @ Epoch {}/{} -> Full Restart  : {:>6} ms | Incremental Restore -> Finish: {} ms",
            sp.preempted_at_epoch,
            sp.total_epochs,
            sp.full_recompute_from_zero_ms,
            sp.incremental_crash_recovery_ms
        ));
        lines.push(format!(
            "    => Impact: {:.2}x smaller incremental checkpoint | {:.2}x faster crash recovery | BLAKE3 exact={}",
            sp.incremental_size_reduction_x,
            sp.recovery_speedup_x,
            sp.bitwise_identical_to_uninterrupted
        ));
    }

    if let Some(ag) = &rep.agent_guard {
        lines.push(String::new());
        lines.push(
            "[4] Pre-Syscall Rollback, Incident Replay, and Parallel Policy Branching".to_string(),
        );
        lines.push(format!(
            "    - Trapped Operation                    : {} ({} bytes modified on disk)",
            ag.intercepted_attack, ag.production_config_bytes_corrupted
        ));
        lines.push(format!(
            "    - Live Rollback & Recovery             : {} ms total session ({} cold start, {:.0} MiB warm RAM index & {} steps preserved)",
            ag.guarded_rollback_and_recovery_ms,
            ag.cold_starts_across_rollback,
            ag.warm_ram_index_mib,
            ag.committed_steps_preserved
        ));
        lines.push(format!(
            "    - Incident Replay & Policy Matrix      : replay_ok={} | {} parallel policy worlds -> winner '{}'",
            ag.counterfactual_replay_cured,
            ag.mcts_branch_worlds_evaluated,
            ag.mcts_winning_world_committed
        ));
    }

    lines.push("================================================================================".to_string());
    lines.join("\n")
}

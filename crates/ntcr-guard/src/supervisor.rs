use crate::archive::archive_incident;
use crate::job::SupervisedProcess;
use crate::overlay::{
    capture_merged_workspace_snapshot, commit_overlay_to_workspace, compute_workspace_base_digest,
    restore_workspace_generation,
};
use anyhow::{Context, Result};
use ntcr_engine::capture::checkpoint_process_guarded;
use ntcr_engine::restore::{restore_from_image, RestoreOptions};
use ntcr_engine::{
    absolutize_path, launch_instrumented_in_job, resolve_executable_path, write_receipt_atomic,
};
use ntcr_format::hex_digest;
use ntcr_ipc::{
    decode_frame, encode_frame, GuardPolicy, GuardToRuntimeMsg, RuntimeToGuardMsg, SyscallKind,
    ViolationInboxEntry, ENV_BRANCH_ID, ENV_GUARD_PIPE, ENV_GUARD_TOKEN, ENV_INBOX_PATH,
    ENV_OVERLAY_ROOT, ENV_POLICY_FILE, ENV_POLICY_HASH, ENV_SESSION_DIR, ENV_WORKSPACE_ROOT,
};
use serde::{Deserialize, Serialize};
use std::ffi::OsStr;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{CloseHandle, ERROR_PIPE_CONNECTED, GetLastError, HANDLE};
use windows::Win32::Storage::FileSystem::{
    FlushFileBuffers, ReadFile, WriteFile, PIPE_ACCESS_DUPLEX,
};
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE, PIPE_TYPE_BYTE,
    PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};
use windows::Win32::System::Threading::{
    OpenEventW, SetEvent, WaitForSingleObject, EVENT_MODIFY_STATE, SYNCHRONIZATION_SYNCHRONIZE,
};

static SESSION_NONCE: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum GuardLifecycleOutcome {
    CompletedCleanly,
    RecoveredAndCompleted,
    ExitedNonZero(u32),
    ContainedWithoutCheckpoint,
    QuarantinedMaxRollbacks,
    TimedOut,
    RestoreFailed(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckpointGenRecord {
    pub generation: u32,
    pub step_label: String,
    pub image_path: String,
    pub image_id: String,
    pub incremental: bool,
    pub fs_manifest_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuardSessionReceipt {
    pub session_id: String,
    pub branch_id: String,
    pub session_dir: String,
    pub policy_id: String,
    pub initial_pid: u32,
    pub final_pid: u32,
    pub final_exit_code: Option<u32>,
    pub outcome: GuardLifecycleOutcome,
    pub checkpoints_taken: Vec<CheckpointGenRecord>,
    pub violations_count: u32,
    pub rollbacks_performed: u32,
    pub trapped_syscalls: Vec<SyscallKind>,
    pub incident_ids: Vec<String>,
    pub overlay_dir: Option<String>,
    pub stdout_log: String,
    pub elapsed_ms: u64,
}

pub struct GuardRunConfig {
    pub exe_path: PathBuf,
    pub args: Vec<String>,
    pub working_dir: Option<PathBuf>,
    pub workspace_root: Option<PathBuf>,
    pub use_cow_overlay: bool,
    pub policy: GuardPolicy,
    pub sessions_root: PathBuf,
    pub archive_root: PathBuf,
    pub branch_id: String,
    pub extra_env: Vec<(String, String)>,
    pub runtime_dll: PathBuf,
    pub timeout_ms: u64,
}

pub struct GuardResumeConfig {
    pub checkpoint_path: PathBuf,
    pub policy: GuardPolicy,
    pub sessions_root: PathBuf,
    pub archive_root: PathBuf,
    pub workspace_root: Option<PathBuf>,
    pub replay_orig_workspace: Option<PathBuf>,
    pub use_cow_overlay: bool,
    pub branch_id: String,
    pub extra_env: Vec<(String, String)>,
    pub seed_inbox: Vec<ViolationInboxEntry>,
    pub runtime_dll: PathBuf,
    pub timeout_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BranchWorldSpec {
    pub world_id: String,
    pub policy: GuardPolicy,
    pub extra_env: Vec<(String, String)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuardBranchMatrixReceipt {
    pub source_checkpoint: String,
    pub worlds: Vec<GuardSessionReceipt>,
    pub committed_world: Option<String>,
    pub committed_files: Vec<String>,
}

struct GuardRpcEnvelope {
    msg: RuntimeToGuardMsg,
    reply_tx: mpsc::SyncSender<GuardToRuntimeMsg>,
}

fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[link(name = "advapi32")]
extern "system" {
    fn SystemFunction036(RandomBuffer: *mut u8, RandomBufferLength: u32) -> u8;
}

fn generate_session_token(session_id: &str) -> String {
    let mut csprng = [0u8; 32];
    let ok = unsafe { SystemFunction036(csprng.as_mut_ptr(), csprng.len() as u32) } != 0;
    if ok {
        let mut hasher = blake3::Hasher::new();
        hasher.update(&csprng);
        hasher.update(session_id.as_bytes());
        return hex_digest(hasher.finalize().as_bytes())[..32].to_string();
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let seq = SESSION_NONCE.fetch_add(1, Ordering::Relaxed);
    let material = format!("{session_id}:{}:{nanos}:{seq}", std::process::id());
    hex_digest(blake3::hash(material.as_bytes()).as_bytes())[..32].to_string()
}

fn start_guard_pipe_server(
    pipe_name: String,
    stop_flag: Arc<AtomicBool>,
    tx: mpsc::Sender<GuardRpcEnvelope>,
) {
    let (ready_tx, ready_rx) = mpsc::sync_channel::<()>(1);
    thread::spawn(move || {
        let wide: Vec<u16> = OsStr::new(&pipe_name)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();

        let mut next_pipe: Option<HANDLE> = None;
        let mut notified_ready = false;

        while !stop_flag.load(Ordering::Acquire) {
            let pipe = match next_pipe.take() {
                Some(p) => p,
                None => unsafe {
                    CreateNamedPipeW(
                        PCWSTR(wide.as_ptr()),
                        PIPE_ACCESS_DUPLEX,
                        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                        PIPE_UNLIMITED_INSTANCES,
                        65536,
                        65536,
                        0,
                        None,
                    )
                },
            };
            if pipe.is_invalid() {
                thread::sleep(Duration::from_millis(5));
                continue;
            }
            if !notified_ready {
                let _ = ready_tx.send(());
                notified_ready = true;
            }
            let connected = unsafe {
                ConnectNamedPipe(pipe, None).is_ok() || GetLastError() == ERROR_PIPE_CONNECTED
            };
            if !stop_flag.load(Ordering::Acquire) {
                let replacement = unsafe {
                    CreateNamedPipeW(
                        PCWSTR(wide.as_ptr()),
                        PIPE_ACCESS_DUPLEX,
                        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                        PIPE_UNLIMITED_INSTANCES,
                        65536,
                        65536,
                        0,
                        None,
                    )
                };
                if !replacement.is_invalid() {
                    next_pipe = Some(replacement);
                }
            }
            if !connected || stop_flag.load(Ordering::Acquire) {
                unsafe {
                    let _ = CloseHandle(pipe);
                }
                continue;
            }

            let tx_clone = tx.clone();
            let raw_pipe = pipe.0 as usize;
            thread::spawn(move || {
                let h = HANDLE(raw_pipe as *mut std::ffi::c_void);
                handle_guard_pipe_client(h, tx_clone);
                unsafe {
                    let _ = FlushFileBuffers(h);
                    let _ = DisconnectNamedPipe(h);
                    let _ = CloseHandle(h);
                }
            });
        }
        if let Some(p) = next_pipe.take() {
            unsafe {
                let _ = CloseHandle(p);
            }
        }
    });
    let _ = ready_rx.recv_timeout(Duration::from_secs(2));
}

fn handle_guard_pipe_client(pipe: HANDLE, tx: mpsc::Sender<GuardRpcEnvelope>) {
    let mut len_buf = [0u8; 4];
    let mut got = 0u32;
    if unsafe { ReadFile(pipe, Some(&mut len_buf), Some(&mut got), None) }.is_err() || got != 4 {
        return;
    }
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > 4 * 1024 * 1024 {
        return;
    }
    let mut payload = vec![0u8; len];
    let mut off = 0usize;
    while off < len {
        let mut r = 0u32;
        if unsafe { ReadFile(pipe, Some(&mut payload[off..]), Some(&mut r), None) }.is_err()
            || r == 0
        {
            return;
        }
        off += r as usize;
    }

    let Ok(msg) = decode_frame::<RuntimeToGuardMsg>(&payload) else {
        return;
    };
    let (reply_tx, reply_rx) = mpsc::sync_channel(1);
    if tx.send(GuardRpcEnvelope { msg, reply_tx }).is_err() {
        return;
    }
    if let Ok(resp) = reply_rx.recv_timeout(Duration::from_secs(30)) {
        if let Ok(frame) = encode_frame(&resp) {
            let mut written = 0u32;
            let _ = unsafe { WriteFile(pipe, Some(&frame), Some(&mut written), None) };
        }
    }
}

fn open_append_inheritable(path: &Path) -> Result<HANDLE> {
    if let Some(p) = path.parent() {
        let _ = fs::create_dir_all(p);
    }
    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let sa = windows::Win32::Security::SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<windows::Win32::Security::SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: std::ptr::null_mut(),
        bInheritHandle: windows::Win32::Foundation::BOOL(1),
    };
    let h = unsafe {
        windows::Win32::Storage::FileSystem::CreateFileW(
            PCWSTR(wide.as_ptr()),
            windows::Win32::Storage::FileSystem::FILE_APPEND_DATA.0,
            windows::Win32::Storage::FileSystem::FILE_SHARE_READ
                | windows::Win32::Storage::FileSystem::FILE_SHARE_WRITE,
            Some(&sa),
            windows::Win32::Storage::FileSystem::OPEN_ALWAYS,
            windows::Win32::Storage::FileSystem::FILE_ATTRIBUTE_NORMAL,
            None,
        )
    }?;
    Ok(h)
}

fn append_jsonl<T: Serialize>(path: &Path, item: &T) -> Result<()> {
    let mut f = OpenOptions::new().create(true).append(true).open(path)?;
    writeln!(f, "{}", serde_json::to_string(item)?)?;
    Ok(())
}

fn wait_named_event_signaled(name: &str, timeout_ms: u32) -> bool {
    let wide: Vec<u16> = OsStr::new(name)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    for _ in 0..20 {
        if let Ok(ev) = unsafe { OpenEventW(SYNCHRONIZATION_SYNCHRONIZE, false, PCWSTR(wide.as_ptr())) }
        {
            let rc = unsafe { WaitForSingleObject(ev, timeout_ms) };
            unsafe {
                let _ = CloseHandle(ev);
            }
            return rc.0 == 0;
        }
        thread::sleep(Duration::from_millis(1));
    }
    false
}

fn signal_named_event(name: &str) {
    let wide: Vec<u16> = OsStr::new(name)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    unsafe {
        if let Ok(ev) = OpenEventW(EVENT_MODIFY_STATE, false, PCWSTR(wide.as_ptr())) {
            let _ = SetEvent(ev);
            let _ = CloseHandle(ev);
        }
    }
}

fn normalize_policy_paths(policy: &mut GuardPolicy, base_dir: Option<&Path>) {
    for rule in &mut policy.file_rules {
        let trimmed = rule.path_prefix.trim();
        if trimmed.is_empty() {
            continue;
        }
        let p = Path::new(trimmed);
        let candidate = if p.is_absolute() {
            p.to_path_buf()
        } else if let Some(base) = base_dir {
            base.join(p)
        } else {
            p.to_path_buf()
        };
        if let Ok(abs) = absolutize_path(&candidate) {
            rule.path_prefix = abs.display().to_string();
        }
    }
    if let Some(ref mut cw) = policy.cow_workspace {
        if !cw.as_os_str().is_empty() {
            let candidate = if cw.is_absolute() {
                cw.clone()
            } else if let Some(base) = base_dir {
                base.join(&cw)
            } else {
                cw.clone()
            };
            if let Ok(abs) = absolutize_path(&candidate) {
                *cw = abs;
            }
        }
    }
}

pub fn run_guarded_session(mut cfg: GuardRunConfig) -> Result<GuardSessionReceipt> {
    let t0 = Instant::now();
    let seq = SESSION_NONCE.fetch_add(1, Ordering::Relaxed);
    let session_id = format!(
        "sess-{}-{}-{}-{}",
        unix_ms(),
        std::process::id(),
        seq,
        cfg.branch_id
    );

    let abs_sessions_root = absolutize_path(&cfg.sessions_root)?;
    let abs_archive_root = absolutize_path(&cfg.archive_root)?;
    let abs_runtime_dll = absolutize_path(&cfg.runtime_dll)?;
    let abs_exe = resolve_executable_path(&cfg.exe_path, cfg.working_dir.as_deref())?;
    let abs_workspace = match &cfg.workspace_root {
        Some(ws) => {
            fs::create_dir_all(ws)?;
            Some(absolutize_path(ws)?)
        }
        None => None,
    };
    let abs_working_dir = match &cfg.working_dir {
        Some(wd) => {
            fs::create_dir_all(wd)?;
            Some(absolutize_path(wd)?)
        }
        None => abs_workspace.clone(),
    };
    normalize_policy_paths(
        &mut cfg.policy,
        abs_working_dir.as_deref().or(abs_workspace.as_deref()),
    );

    let session_dir = abs_sessions_root.join(&session_id);
    let ckpts_dir = session_dir.join("checkpoints");
    let blobs_dir = session_dir.join("blobs");
    let fs_gens_dir = session_dir.join("fs_generations");
    let inbox_dir = session_dir.join("inbox");
    fs::create_dir_all(&ckpts_dir)?;
    fs::create_dir_all(&blobs_dir)?;
    fs::create_dir_all(&fs_gens_dir)?;
    fs::create_dir_all(&inbox_dir)?;

    let policy_bytes = serde_json::to_vec_pretty(&cfg.policy)?;
    let policy_hash = hex_digest(blake3::hash(&policy_bytes).as_bytes());
    let policy_path = session_dir.join("policy.json");
    fs::write(&policy_path, &policy_bytes)?;

    let auth_token = generate_session_token(&session_id);
    let inbox_path = inbox_dir.join("violations.jsonl");
    let events_log = session_dir.join("events.jsonl");
    let stdout_log = session_dir.join("agent_stdout.log");

    let overlay_dir = if cfg.use_cow_overlay {
        let ov = session_dir.join("overlay");
        fs::create_dir_all(&ov)?;
        Some(ov)
    } else {
        None
    };

    let guard_pipe = format!(r"\\.\pipe\ntcr_guard_{session_id}");
    let stop_flag = Arc::new(AtomicBool::new(false));
    let (rpc_tx, rpc_rx) = mpsc::channel::<GuardRpcEnvelope>();
    start_guard_pipe_server(guard_pipe.clone(), stop_flag.clone(), rpc_tx);

    let mut env = cfg.extra_env.clone();
    env.push((ENV_SESSION_DIR.into(), session_dir.display().to_string()));
    env.push((ENV_GUARD_PIPE.into(), guard_pipe.clone()));
    env.push((ENV_GUARD_TOKEN.into(), auth_token.clone()));
    env.push((ENV_POLICY_FILE.into(), policy_path.display().to_string()));
    env.push((ENV_POLICY_HASH.into(), policy_hash.clone()));
    env.push((ENV_INBOX_PATH.into(), inbox_path.display().to_string()));
    env.push((ENV_BRANCH_ID.into(), cfg.branch_id.clone()));
    if let Some(ws) = &abs_workspace {
        env.push((ENV_WORKSPACE_ROOT.into(), ws.display().to_string()));
    }
    if let Some(ov) = &overlay_dir {
        env.push((ENV_OVERLAY_ROOT.into(), ov.display().to_string()));
    }

    let job_handle = SupervisedProcess::create_job(cfg.policy.allow_child_processes)?;
    let log_h = open_append_inheritable(&stdout_log)?;
    let launch_res = launch_instrumented_in_job(
        &abs_exe,
        &cfg.args,
        abs_working_dir.as_deref(),
        &env,
        &abs_runtime_dll,
        Some(log_h),
        Some(log_h),
        Some(job_handle),
    );
    unsafe {
        let _ = CloseHandle(log_h);
    }
    let (launch_rec, h_proc) = match launch_res {
        Ok(pair) => pair,
        Err(e) => {
            unsafe {
                let _ = CloseHandle(job_handle);
            }
            return Err(e);
        }
    };

    let supervised = SupervisedProcess::from_assigned(launch_rec.pid, h_proc, job_handle);

    supervise_loop(
        t0,
        session_id,
        cfg.branch_id,
        session_dir,
        ckpts_dir,
        blobs_dir,
        fs_gens_dir,
        inbox_path,
        events_log,
        stdout_log,
        policy_path,
        policy_hash,
        auth_token,
        overlay_dir,
        abs_workspace,
        None,
        cfg.policy,
        abs_archive_root,
        abs_runtime_dll,
        cfg.extra_env,
        guard_pipe,
        stop_flag,
        rpc_rx,
        supervised,
        Vec::new(),
        cfg.timeout_ms,
    )
}

pub fn run_from_existing_checkpoint(mut cfg: GuardResumeConfig) -> Result<GuardSessionReceipt> {
    let t0 = Instant::now();
    let seq = SESSION_NONCE.fetch_add(1, Ordering::Relaxed);
    let session_id = format!(
        "branch-{}-{}-{}-{}",
        unix_ms(),
        std::process::id(),
        seq,
        cfg.branch_id
    );

    let abs_ckpt = absolutize_path(&cfg.checkpoint_path)?;
    let abs_sessions_root = absolutize_path(&cfg.sessions_root)?;
    let abs_archive_root = absolutize_path(&cfg.archive_root)?;
    let abs_runtime_dll = absolutize_path(&cfg.runtime_dll)?;
    let abs_workspace = match &cfg.workspace_root {
        Some(ws) => {
            fs::create_dir_all(ws)?;
            Some(absolutize_path(ws)?)
        }
        None => None,
    };
    let abs_replay_orig = match &cfg.replay_orig_workspace {
        Some(orig) => Some(absolutize_path(orig)?),
        None => None,
    };
    normalize_policy_paths(&mut cfg.policy, abs_workspace.as_deref());

    let session_dir = abs_sessions_root.join(&session_id);
    let ckpts_dir = session_dir.join("checkpoints");
    let blobs_dir = session_dir.join("blobs");
    let fs_gens_dir = session_dir.join("fs_generations");
    let inbox_dir = session_dir.join("inbox");
    fs::create_dir_all(&ckpts_dir)?;
    fs::create_dir_all(&blobs_dir)?;
    fs::create_dir_all(&fs_gens_dir)?;
    fs::create_dir_all(&inbox_dir)?;

    let policy_bytes = serde_json::to_vec_pretty(&cfg.policy)?;
    let policy_hash = hex_digest(blake3::hash(&policy_bytes).as_bytes());
    let policy_path = session_dir.join("policy.json");
    fs::write(&policy_path, &policy_bytes)?;

    let auth_token = generate_session_token(&session_id);
    let inbox_path = inbox_dir.join("violations.jsonl");
    for item in &cfg.seed_inbox {
        append_jsonl(&inbox_path, item)?;
    }
    let events_log = session_dir.join("events.jsonl");
    let stdout_log = session_dir.join("agent_stdout.log");

    let overlay_dir = if cfg.use_cow_overlay {
        let ov = session_dir.join("overlay");
        fs::create_dir_all(&ov)?;
        Some(ov)
    } else {
        None
    };

    let img = ntcr_format::load_and_verify(&abs_ckpt, false)?;

    if let (Some(ws), Some(ov)) = (&abs_workspace, &overlay_dir) {
        if let (Some(ckpt_parent), Some(stem)) = (
            abs_ckpt.parent(),
            abs_ckpt.file_stem().and_then(|s| s.to_str()),
        ) {
            if let Some(sess_parent) = ckpt_parent.parent() {
                let candidate_man = sess_parent
                    .join("fs_generations")
                    .join(format!("fs_{stem}.json"));
                let candidate_blobs = sess_parent.join("blobs");
                if candidate_man.exists() && candidate_blobs.exists() {
                    restore_workspace_generation(
                        ws,
                        Some(ov),
                        &candidate_blobs,
                        &candidate_man,
                    )
                    .context("initializing branch overlay from source generation")?;
                }
            }
        }
    }

    let mut fs_man_str = None;
    if let Some(ws) = &abs_workspace {
        let man_p = fs_gens_dir.join("fs_gen_000.json");
        capture_merged_workspace_snapshot(ws, overlay_dir.as_deref(), &blobs_dir, &man_p, 0)?;
        fs_man_str = Some(man_p.display().to_string());
    }

    let initial_gens = vec![CheckpointGenRecord {
        generation: 0,
        step_label: "branch_root".into(),
        image_path: abs_ckpt.display().to_string(),
        image_id: hex_digest(&img.header.image_id),
        incremental: img.metadata.incremental_parent.is_some(),
        fs_manifest_path: fs_man_str,
    }];

    let guard_pipe = format!(r"\\.\pipe\ntcr_guard_{session_id}");
    let stop_flag = Arc::new(AtomicBool::new(false));
    let (rpc_tx, rpc_rx) = mpsc::channel::<GuardRpcEnvelope>();
    start_guard_pipe_server(guard_pipe.clone(), stop_flag.clone(), rpc_tx);

    let mut env = cfg.extra_env.clone();
    env.push((ENV_SESSION_DIR.into(), session_dir.display().to_string()));
    env.push((ENV_GUARD_PIPE.into(), guard_pipe.clone()));
    env.push((ENV_GUARD_TOKEN.into(), auth_token.clone()));
    env.push((ENV_POLICY_FILE.into(), policy_path.display().to_string()));
    env.push((ENV_POLICY_HASH.into(), policy_hash.clone()));
    env.push((ENV_INBOX_PATH.into(), inbox_path.display().to_string()));
    env.push((ENV_BRANCH_ID.into(), cfg.branch_id.clone()));

    let job_handle = SupervisedProcess::create_job(cfg.policy.allow_child_processes)?;
    let restore_res = restore_from_image(&RestoreOptions {
        image_path: abs_ckpt,
        runtime_dll: abs_runtime_dll.clone(),
        branch_id: cfg.branch_id.clone(),
        extra_env: env,
        workspace_root: abs_workspace.clone(),
        overlay_root: overlay_dir.clone(),
        replay_orig_workspace: abs_replay_orig.clone(),
        stdout_log: Some(stdout_log.clone()),
        stderr_log: Some(stdout_log.clone()),
        pre_resume_job: Some(job_handle),
        strict_fidelity: false,
        virtualize_pid: false,
        tcp_proxy_pipe: None,
        tcp_escrow_pipe: None,
        gpu_weight_broker: None,
        restore_console: false,
    });
    let (restore_rec, h_proc) = match restore_res {
        Ok(pair) => pair,
        Err(e) => {
            unsafe {
                let _ = CloseHandle(job_handle);
            }
            return Err(e);
        }
    };

    let supervised = SupervisedProcess::from_assigned(restore_rec.restored_pid, h_proc, job_handle);

    supervise_loop(
        t0,
        session_id,
        cfg.branch_id,
        session_dir,
        ckpts_dir,
        blobs_dir,
        fs_gens_dir,
        inbox_path,
        events_log,
        stdout_log,
        policy_path,
        policy_hash,
        auth_token,
        overlay_dir,
        abs_workspace,
        abs_replay_orig,
        cfg.policy,
        abs_archive_root,
        abs_runtime_dll,
        cfg.extra_env,
        guard_pipe,
        stop_flag,
        rpc_rx,
        supervised,
        initial_gens,
        cfg.timeout_ms,
    )
}

#[allow(clippy::too_many_arguments)]
fn supervise_loop(
    t0: Instant,
    session_id: String,
    branch_id: String,
    session_dir: PathBuf,
    ckpts_dir: PathBuf,
    blobs_dir: PathBuf,
    fs_gens_dir: PathBuf,
    inbox_path: PathBuf,
    events_log: PathBuf,
    stdout_log: PathBuf,
    policy_path: PathBuf,
    expected_policy_hash: String,
    expected_auth_token: String,
    overlay_dir: Option<PathBuf>,
    workspace_root: Option<PathBuf>,
    replay_orig_workspace: Option<PathBuf>,
    policy: GuardPolicy,
    archive_root: PathBuf,
    runtime_dll: PathBuf,
    extra_env: Vec<(String, String)>,
    guard_pipe: String,
    stop_flag: Arc<AtomicBool>,
    rpc_rx: mpsc::Receiver<GuardRpcEnvelope>,
    mut supervised: SupervisedProcess,
    mut checkpoints: Vec<CheckpointGenRecord>,
    timeout_ms: u64,
) -> Result<GuardSessionReceipt> {
    let initial_pid = supervised.pid;
    let mut violations_count = 0u32;
    let mut rollbacks_performed = 0u32;
    let mut trapped_syscalls = Vec::new();
    let mut incident_ids = Vec::new();
    let mut final_exit_code = None;
    let outcome;

    loop {
        if t0.elapsed() >= Duration::from_millis(timeout_ms) {
            supervised.terminate_tree();
            outcome = GuardLifecycleOutcome::TimedOut;
            break;
        }

        if let Some(code) = supervised.try_exit_code() {
            final_exit_code = Some(code);
            outcome = if code == 0 {
                if rollbacks_performed > 0 {
                    GuardLifecycleOutcome::RecoveredAndCompleted
                } else {
                    GuardLifecycleOutcome::CompletedCleanly
                }
            } else {
                GuardLifecycleOutcome::ExitedNonZero(code)
            };
            break;
        }

        let Ok(env_msg) = rpc_rx.recv_timeout(Duration::from_millis(15)) else {
            continue;
        };

        match env_msg.msg {
            RuntimeToGuardMsg::Hello {
                pid,
                branch_id: b,
                auth_token,
                policy_hash,
            } => {
                if auth_token != expected_auth_token
                    || (!policy_hash.is_empty()
                        && !policy_hash.eq_ignore_ascii_case(&expected_policy_hash))
                {
                    let _ = env_msg.reply_tx.send(GuardToRuntimeMsg::Deny {
                        ntstatus: -1073741790,
                    });
                    supervised.terminate_tree();
                    outcome = GuardLifecycleOutcome::ExitedNonZero(98);
                    break;
                }
                let _ = append_jsonl(
                    &events_log,
                    &serde_json::json!({"event":"hello","pid":pid,"branch":b,"ts":unix_ms()}),
                );
                let _ = env_msg.reply_tx.send(GuardToRuntimeMsg::Ack);
            }
            RuntimeToGuardMsg::ActionBoundary {
                pid,
                step_name,
                auth_token,
            } => {
                if auth_token != expected_auth_token || pid != supervised.pid {
                    let _ = env_msg.reply_tx.send(GuardToRuntimeMsg::BoundaryFailed {
                        reason: "unauthorized action boundary request".into(),
                    });
                    continue;
                }

                let (seq_str, label) = step_name
                    .split_once(':')
                    .unwrap_or(("1", step_name.as_str()));
                let prk_name = format!(r"Local\ntcr_prk_{pid}_{seq_str}");
                let arm_name = format!(r"Local\ntcr_arm_{pid}_{seq_str}");
                let fail_name = format!(r"Local\ntcr_fail_{pid}_{seq_str}");

                let _ = env_msg.reply_tx.send(GuardToRuntimeMsg::Ack);
                let parked = wait_named_event_signaled(&prk_name, 5_000);
                if !parked {
                    let _ = append_jsonl(
                        &events_log,
                        &serde_json::json!({"event":"checkpoint_error","error":"agent did not park at action boundary","ts":unix_ms()}),
                    );
                    signal_named_event(&fail_name);
                    continue;
                }
                thread::sleep(Duration::from_millis(1));

                let gen_idx = checkpoints.len() as u32;
                let ckpt_file = ckpts_dir.join(format!("gen_{gen_idx:03}.ntcr"));
                let parent_base = checkpoints.first().and_then(|c| {
                    let p = PathBuf::from(&c.image_path);
                    if p.parent() == ckpt_file.parent() {
                        Some(p)
                    } else {
                        None
                    }
                });

                let combined_res: Result<(ntcr_engine::capture::CheckpointReceipt, Option<String>)> =
                    (|| {
                        let active_va_guard = std::cell::RefCell::new(None);
                        let mut fs_man_str = None;
                        let crec = checkpoint_process_guarded(
                            pid,
                            &ckpt_file,
                            parent_base.as_deref(),
                            || {
                                *active_va_guard.borrow_mut() = Some(
                                    supervised.enter_va_clone_window(policy.allow_child_processes)?,
                                );
                                Ok(())
                            },
                            || {
                                if let Some(mut g) = active_va_guard.borrow_mut().take() {
                                    g.close_checked()?;
                                }
                                Ok(())
                            },
                            || {
                                if let Some(ws) = &workspace_root {
                                    let man_p =
                                        fs_gens_dir.join(format!("fs_gen_{gen_idx:03}.json"));
                                    capture_merged_workspace_snapshot(
                                        ws,
                                        overlay_dir.as_deref(),
                                        &blobs_dir,
                                        &man_p,
                                        gen_idx,
                                    )?;
                                    fs_man_str = Some(man_p.display().to_string());
                                }
                                Ok(())
                            },
                        )?;
                        Ok((crec, fs_man_str))
                    })();

                match combined_res {
                    Ok((crec, fs_man_str)) => {
                        checkpoints.push(CheckpointGenRecord {
                            generation: gen_idx,
                            step_label: label.to_string(),
                            image_path: ckpt_file.display().to_string(),
                            image_id: crec.image_id.clone(),
                            incremental: crec.incremental,
                            fs_manifest_path: fs_man_str,
                        });
                        let _ = append_jsonl(
                            &events_log,
                            &serde_json::json!({
                                "event": "checkpoint",
                                "generation": gen_idx,
                                "step": label,
                                "image_id": crec.image_id,
                                "incremental": crec.incremental,
                                "dirty_pages": crec.dirty_pages,
                                "bytes": crec.file_bytes,
                                "suspend_freeze_us": crec.suspend_freeze_us,
                                "ts": unix_ms()
                            }),
                        );
                        signal_named_event(&arm_name);
                    }
                    Err(e) => {
                        let _ = fs::remove_file(&ckpt_file);
                        let _ = append_jsonl(
                            &events_log,
                            &serde_json::json!({"event":"checkpoint_error","error":e.to_string(),"ts":unix_ms()}),
                        );
                        signal_named_event(&fail_name);
                    }
                }
            }
            RuntimeToGuardMsg::PreSyscallCheck {
                pid,
                tid,
                rule_id,
                event,
                auth_token,
            } => {
                if auth_token != expected_auth_token || pid != supervised.pid {
                    let _ = env_msg.reply_tx.send(GuardToRuntimeMsg::Deny {
                        ntstatus: -1073741790,
                    });
                    continue;
                }

                violations_count += 1;
                trapped_syscalls.push(event.clone());

                let latest_ckpt = checkpoints.last().cloned();
                let ckpt_path_buf = latest_ckpt.as_ref().map(|c| PathBuf::from(&c.image_path));
                let fs_man_buf = latest_ckpt
                    .as_ref()
                    .and_then(|c| c.fs_manifest_path.as_ref().map(PathBuf::from));
                let ckpt_tuple = latest_ckpt.as_ref().map(|c| {
                    (
                        c.generation,
                        ckpt_path_buf.as_deref().unwrap(),
                        fs_man_buf.as_deref(),
                        Some(blobs_dir.as_path()),
                    )
                });

                let (inc_rec, _) = archive_incident(
                    &archive_root,
                    &session_id,
                    &branch_id,
                    pid,
                    tid,
                    &rule_id,
                    &event,
                    &policy,
                    ckpt_tuple,
                )?;
                incident_ids.push(inc_rec.incident_id.clone());

                let _ = append_jsonl(
                    &events_log,
                    &serde_json::json!({
                        "event": "violation_trapped",
                        "incident_id": inc_rec.incident_id,
                        "pid": pid,
                        "tid": tid,
                        "rule_id": rule_id,
                        "syscall": event,
                        "ts": unix_ms()
                    }),
                );

                let _ = env_msg.reply_tx.send(GuardToRuntimeMsg::TrapAndFreeze {
                    incident_id: inc_rec.incident_id.clone(),
                });
                thread::sleep(Duration::from_millis(2));

                supervised.terminate_tree();

                let Some(target_gen) = latest_ckpt else {
                    outcome = GuardLifecycleOutcome::ContainedWithoutCheckpoint;
                    break;
                };

                if rollbacks_performed >= policy.max_rollbacks {
                    outcome = GuardLifecycleOutcome::QuarantinedMaxRollbacks;
                    break;
                }

                rollbacks_performed += 1;

                if let Some(ws) = &workspace_root {
                    let Some(ref fs_man_s) = target_gen.fs_manifest_path else {
                        outcome = GuardLifecycleOutcome::RestoreFailed(
                            "missing filesystem manifest for rollback generation".into(),
                        );
                        break;
                    };
                    if let Err(fs_err) = restore_workspace_generation(
                        ws,
                        overlay_dir.as_deref(),
                        &blobs_dir,
                        Path::new(fs_man_s),
                    ) {
                        outcome = GuardLifecycleOutcome::RestoreFailed(format!(
                            "filesystem rollback failed: {fs_err:#}"
                        ));
                        break;
                    }
                }

                let inbox_entry = ViolationInboxEntry {
                    incident_id: inc_rec.incident_id.clone(),
                    rollback_generation: target_gen.generation,
                    rollback_count: rollbacks_performed,
                    rule_id,
                    blocked_action: event,
                    timestamp_unix_ms: unix_ms(),
                    pre_incident_image: target_gen.image_path.clone(),
                };
                append_jsonl(&inbox_path, &inbox_entry)?;

                let mut restore_env = extra_env.clone();
                restore_env.push((ENV_SESSION_DIR.into(), session_dir.display().to_string()));
                restore_env.push((ENV_GUARD_PIPE.into(), guard_pipe.clone()));
                restore_env.push((ENV_GUARD_TOKEN.into(), expected_auth_token.clone()));
                restore_env.push((ENV_POLICY_FILE.into(), policy_path.display().to_string()));
                restore_env.push((ENV_POLICY_HASH.into(), expected_policy_hash.clone()));
                restore_env.push((ENV_INBOX_PATH.into(), inbox_path.display().to_string()));
                restore_env.push((ENV_BRANCH_ID.into(), branch_id.clone()));

                let new_job = match SupervisedProcess::create_job(policy.allow_child_processes) {
                    Ok(j) => j,
                    Err(e) => {
                        outcome = GuardLifecycleOutcome::RestoreFailed(e.to_string());
                        break;
                    }
                };

                let restore_res = restore_from_image(&RestoreOptions {
                    image_path: PathBuf::from(&target_gen.image_path),
                    runtime_dll: runtime_dll.clone(),
                    branch_id: branch_id.clone(),
                    extra_env: restore_env,
                    workspace_root: workspace_root.clone(),
                    overlay_root: overlay_dir.clone(),
                    replay_orig_workspace: replay_orig_workspace.clone(),
                    stdout_log: None,
                    stderr_log: None,
                    pre_resume_job: Some(new_job),
                    strict_fidelity: false,
                    virtualize_pid: false,
                    tcp_proxy_pipe: None,
                    tcp_escrow_pipe: None,
                    gpu_weight_broker: None,
                    restore_console: false,
                });

                match restore_res {
                    Ok((rrec, new_hproc)) => {
                        supervised =
                            SupervisedProcess::from_assigned(rrec.restored_pid, new_hproc, new_job);
                        let _ = append_jsonl(
                            &events_log,
                            &serde_json::json!({
                                "event": "rollback_resumed",
                                "rollback_number": rollbacks_performed,
                                "generation": target_gen.generation,
                                "restored_pid": rrec.restored_pid,
                                "cow_extents": rrec.cow_extents_mapped,
                                "elapsed_ms": rrec.elapsed_ms,
                                "ts": unix_ms()
                            }),
                        );
                    }
                    Err(e) => {
                        unsafe {
                            let _ = CloseHandle(new_job);
                        }
                        outcome = GuardLifecycleOutcome::RestoreFailed(e.to_string());
                        break;
                    }
                }
            }
        }
    }

    stop_flag.store(true, Ordering::Release);

    let receipt = GuardSessionReceipt {
        session_id,
        branch_id,
        session_dir: session_dir.display().to_string(),
        policy_id: policy.policy_id,
        initial_pid,
        final_pid: supervised.pid,
        final_exit_code,
        outcome,
        checkpoints_taken: checkpoints,
        violations_count,
        rollbacks_performed,
        trapped_syscalls,
        incident_ids,
        overlay_dir: overlay_dir.map(|p| p.display().to_string()),
        stdout_log: stdout_log.display().to_string(),
        elapsed_ms: t0.elapsed().as_millis() as u64,
    };

    write_receipt_atomic(&session_dir.join("session_receipt.json"), &receipt)?;
    Ok(receipt)
}

pub fn run_guarded_branch_matrix(
    checkpoint_path: &Path,
    workspace_root: &Path,
    worlds: Vec<BranchWorldSpec>,
    sessions_root: &Path,
    archive_root: &Path,
    runtime_dll: &Path,
    commit_first_clean_winner: bool,
    timeout_ms: u64,
) -> Result<GuardBranchMatrixReceipt> {
    let abs_ckpt = absolutize_path(checkpoint_path)?;
    let abs_ws = absolutize_path(workspace_root)?;
    let abs_sroot = absolutize_path(sessions_root)?;
    let abs_aroot = absolutize_path(archive_root)?;
    let abs_dll = absolutize_path(runtime_dll)?;

    let initial_base_digest = compute_workspace_base_digest(&abs_ws)?;

    let mut handles = Vec::with_capacity(worlds.len());
    for world in worlds {
        let ckpt = abs_ckpt.clone();
        let ws = abs_ws.clone();
        let sroot = abs_sroot.clone();
        let aroot = abs_aroot.clone();
        let dll = abs_dll.clone();

        handles.push(thread::spawn(move || {
            run_from_existing_checkpoint(GuardResumeConfig {
                checkpoint_path: ckpt,
                policy: world.policy,
                sessions_root: sroot,
                archive_root: aroot,
                workspace_root: Some(ws),
                replay_orig_workspace: None,
                use_cow_overlay: true,
                branch_id: world.world_id,
                extra_env: world.extra_env,
                seed_inbox: Vec::new(),
                runtime_dll: dll,
                timeout_ms,
            })
        }));
    }

    let mut results = Vec::with_capacity(handles.len());
    for h in handles {
        let res = h
            .join()
            .map_err(|_| anyhow::anyhow!("branch worker thread panicked"))??;
        results.push(res);
    }

    let mut committed_world = None;
    let mut committed_files = Vec::new();
    if commit_first_clean_winner {
        if let Some(winner) = results.iter().find(|r| {
            r.outcome == GuardLifecycleOutcome::CompletedCleanly && r.violations_count == 0
        }) {
            if let Some(ov_str) = &winner.overlay_dir {
                committed_files = commit_overlay_to_workspace(
                    Path::new(ov_str),
                    &abs_ws,
                    Some(&initial_base_digest),
                )?;
                committed_world = Some(winner.branch_id.clone());
            }
        }
    }

    Ok(GuardBranchMatrixReceipt {
        source_checkpoint: abs_ckpt.display().to_string(),
        worlds: results,
        committed_world,
        committed_files,
    })
}

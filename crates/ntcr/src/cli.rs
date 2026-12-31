use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use crate::showcase::{format_showcase_table, run_showcase, ShowcaseSelection};
use ntcr_engine::capture::{checkpoint_process, checkpoint_tree, predump_process};
use ntcr_engine::migrate::{
    migrate_process_live, run_migrate_receiver_blocking, MigrateRecvOptions, MigrateSendOptions,
};
use ntcr_engine::restore::{
    fork_branches_from_image, restore_from_image, restore_tree_full, BranchSpec, RestoreOptions,
};
use ntcr_engine::tcp_escrow::run_tcp_socket_escrow_blocking;
use ntcr_engine::tcp_proxy::{run_tcp_stream_proxy_ext_blocking, TcpProxyOptions};
use ntcr_engine::{launch_instrumented, locate_runtime_dll, write_receipt_atomic};
use ntcr_format::{hex_digest, load_and_verify};
use ntcr_guard::{
    list_incidents, replay_incident, run_guarded_branch_matrix, run_guarded_session,
    BranchWorldSpec, GuardRunConfig,
};
use ntcr_ipc::GuardPolicy;
use ntcr_sys::AutoHandle;
use std::fs;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use windows::core::{w, PCWSTR};
use windows::Win32::Foundation::{BOOL, CloseHandle, GENERIC_READ, GENERIC_WRITE};
use windows::Win32::Security::SECURITY_ATTRIBUTES;
use windows::Win32::Storage::FileSystem::{
    CreateFileW, GetFileType, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ,
    FILE_SHARE_WRITE, FILE_TYPE_PIPE, OPEN_EXISTING,
};
use windows::Win32::System::Console::{GetStdHandle, STD_ERROR_HANDLE, STD_OUTPUT_HANDLE};
use windows::Win32::System::Threading::{
    GetExitCodeProcess, OpenProcess, TerminateProcess, WaitForSingleObject, INFINITE,
    PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
};

#[derive(Parser)]
#[command(
    name = "wincr",
    version,
    about = "Checkpoint, branch, and migrate live CPU and CUDA processes on x64 Windows in unprivileged user mode."
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    Launch {
        #[arg(long)]
        cwd: Option<PathBuf>,
        #[arg(long = "env")]
        envs: Vec<String>,
        #[arg(long)]
        wait: bool,
        #[arg(long)]
        pid_file: Option<PathBuf>,
        #[arg(long)]
        stdout_log: Option<PathBuf>,
        #[arg(long)]
        receipt: Option<PathBuf>,
        #[arg(required = true, last = true)]
        argv: Vec<String>,
    },
    Ckpt {
        #[arg(long)]
        pid: u32,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        parent: Option<PathBuf>,
        #[arg(long)]
        kill: bool,
        #[arg(long)]
        receipt: Option<PathBuf>,
    },
    Predump {
        #[arg(long)]
        pid: u32,
        #[arg(long)]
        out_dir: PathBuf,
        #[arg(long, default_value_t = 3)]
        rounds: usize,
        #[arg(long, default_value_t = 120)]
        interval_ms: u64,
        #[arg(long)]
        receipt: Option<PathBuf>,
    },
    CkptTree {
        #[arg(long)]
        pid: u32,
        #[arg(long)]
        out_dir: PathBuf,
        #[arg(long)]
        receipt: Option<PathBuf>,
    },
    Inspect {
        image: PathBuf,
        #[arg(long)]
        verify_payloads: bool,
    },
    Restore {
        image: PathBuf,
        #[arg(long, default_value = "main")]
        branch_id: String,
        #[arg(long)]
        workspace: Option<PathBuf>,
        #[arg(long)]
        overlay: Option<PathBuf>,
        #[arg(long)]
        stdout_log: Option<PathBuf>,
        #[arg(long)]
        strict_fidelity: bool,
        #[arg(long)]
        virtualize_pid: bool,
        #[arg(long)]
        tcp_proxy_pipe: Option<String>,
        #[arg(long)]
        tcp_escrow_pipe: Option<String>,
        #[arg(long)]
        restore_console: bool,
        #[arg(long)]
        wait_ms: Option<u32>,
        #[arg(long)]
        receipt: Option<PathBuf>,
    },
    RestoreTree {
        tree_dir: PathBuf,
        #[arg(long)]
        strict_fidelity: bool,
        #[arg(long)]
        virtualize_pid: bool,
        #[arg(long)]
        receipt: Option<PathBuf>,
    },
    Proxy {
        #[arg(long)]
        listen: String,
        #[arg(long)]
        target: String,
        #[arg(long, default_value = "")]
        ctl_pipe: String,
        #[arg(long)]
        ctl_tcp: Option<String>,
        #[arg(long)]
        ctl_token: Option<String>,
        #[arg(long)]
        handoff_bind: Option<String>,
        #[arg(long)]
        handoff_advertise: Option<String>,
    },
    Escrow {
        #[arg(long)]
        ctl_pipe: String,
    },
    Migrate {
        #[arg(long)]
        pid: u32,
        #[arg(long)]
        to: String,
        #[arg(long)]
        token: Option<String>,
        #[arg(long, default_value_t = 5)]
        max_rounds: usize,
        #[arg(long, default_value_t = 35)]
        interval_ms: u64,
        #[arg(long, default_value_t = 64)]
        cutover_pages: usize,
        #[arg(long)]
        tcp_proxy_ctl: Option<String>,
        #[arg(long)]
        tcp_proxy_token: Option<String>,
        #[arg(long)]
        receipt: Option<PathBuf>,
    },
    MigrateRecv {
        #[arg(long)]
        listen: String,
        #[arg(long)]
        token: Option<String>,
        #[arg(long)]
        workspace: Option<PathBuf>,
        #[arg(long)]
        exe: Option<PathBuf>,
        #[arg(long = "module-dir")]
        module_dirs: Vec<PathBuf>,
        #[arg(long)]
        rebind_listen: Option<String>,
        #[arg(long)]
        strict_fidelity: bool,
        #[arg(long)]
        virtualize_pid: bool,
        #[arg(long)]
        stdout_log: Option<PathBuf>,
        #[arg(long)]
        once: bool,
        #[arg(long)]
        receipt: Option<PathBuf>,
    },
    Fork {
        image: PathBuf,
        #[arg(long, default_value_t = 2)]
        branches: usize,
        #[arg(long)]
        workspace: Option<PathBuf>,
        #[arg(long, default_value = "forks")]
        out_dir: PathBuf,
        #[arg(long)]
        wait_ms: Option<u32>,
        #[arg(long)]
        receipt: Option<PathBuf>,
    },
    Guard {
        #[command(subcommand)]
        sub: GuardCommands,
    },
    Showcase {
        #[arg(long, default_value = "all")]
        case: String,
        #[arg(long)]
        json: bool,
        #[arg(long)]
        receipt: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum GuardCommands {
    Run {
        #[arg(long)]
        policy: PathBuf,
        #[arg(long)]
        workspace: Option<PathBuf>,
        #[arg(long)]
        cow_overlay: bool,
        #[arg(long, default_value = "sessions")]
        sessions_dir: PathBuf,
        #[arg(long, default_value = "incidents_archive")]
        archive_dir: PathBuf,
        #[arg(long, default_value_t = 60_000)]
        timeout_ms: u64,
        #[arg(long)]
        receipt: Option<PathBuf>,
        #[arg(required = true, last = true)]
        argv: Vec<String>,
    },
    Branch {
        #[arg(long)]
        ckpt: PathBuf,
        #[arg(long)]
        worlds: PathBuf,
        #[arg(long)]
        workspace: PathBuf,
        #[arg(long)]
        commit_winner: bool,
        #[arg(long, default_value = "sessions")]
        sessions_dir: PathBuf,
        #[arg(long, default_value = "incidents_archive")]
        archive_dir: PathBuf,
        #[arg(long, default_value_t = 60_000)]
        timeout_ms: u64,
        #[arg(long)]
        receipt: Option<PathBuf>,
    },
    Incidents {
        #[arg(long, default_value = "incidents_archive")]
        archive_dir: PathBuf,
    },
    Replay {
        #[arg(long)]
        incident: PathBuf,
        #[arg(long)]
        inject_lesson: bool,
        #[arg(long)]
        policy: Option<PathBuf>,
        #[arg(long, default_value_t = 30_000)]
        timeout_ms: u64,
        #[arg(long)]
        receipt: Option<PathBuf>,
    },
}

fn parse_kv_pairs(raw: &[String]) -> Vec<(String, String)> {
    raw.iter()
        .filter_map(|s| s.split_once('=').map(|(k, v)| (k.to_string(), v.to_string())))
        .collect()
}

fn emit_output<T: serde::Serialize>(val: &T, receipt_path: Option<&PathBuf>) -> Result<()> {
    if let Some(p) = receipt_path {
        write_receipt_atomic(p, val)?;
    }
    println!("{}", serde_json::to_string_pretty(val)?);
    Ok(())
}

fn open_inheritable_log_file(path: &Path) -> Result<AutoHandle> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: std::ptr::null_mut(),
        bInheritHandle: BOOL(1),
    };
    let h = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            GENERIC_WRITE.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            Some(&sa),
            CREATE_ALWAYS,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )
    }
    .with_context(|| format!("creating {}", path.display()))?;
    Ok(AutoHandle(h))
}

fn open_inheritable_nul_if_std_piped() -> Option<AutoHandle> {
    unsafe {
        let out_piped = GetStdHandle(STD_OUTPUT_HANDLE)
            .ok()
            .map(|h| !h.is_invalid() && !h.0.is_null() && GetFileType(h) == FILE_TYPE_PIPE)
            .unwrap_or(false);
        let err_piped = GetStdHandle(STD_ERROR_HANDLE)
            .ok()
            .map(|h| !h.is_invalid() && !h.0.is_null() && GetFileType(h) == FILE_TYPE_PIPE)
            .unwrap_or(false);
        if !out_piped && !err_piped {
            return None;
        }
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: std::ptr::null_mut(),
            bInheritHandle: BOOL(1),
        };
        CreateFileW(
            w!("NUL"),
            (GENERIC_READ | GENERIC_WRITE).0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            Some(&sa),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )
        .ok()
        .map(AutoHandle)
    }
}

pub fn run() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Launch {
            cwd,
            envs,
            wait,
            pid_file,
            stdout_log,
            receipt,
            argv,
        } => {
            let dll = locate_runtime_dll()?;
            let exe = PathBuf::from(&argv[0]);
            let extra_env = parse_kv_pairs(&envs);
            let child_log_guard = match &stdout_log {
                Some(p) => Some(open_inheritable_log_file(p)?),
                None if !wait => open_inheritable_nul_if_std_piped(),
                None => None,
            };
            let child_out_h = child_log_guard.as_ref().map(|g| g.0);
            let (rec, h_proc) = launch_instrumented(
                &exe,
                &argv[1..],
                cwd.as_deref(),
                &extra_env,
                &dll,
                child_out_h,
                child_out_h,
            )?;
            drop(child_log_guard);
            if let Some(ref pf) = pid_file {
                if let Some(parent) = pf.parent() {
                    if !parent.as_os_str().is_empty() {
                        fs::create_dir_all(parent)?;
                    }
                }
                fs::write(pf, format!("{}\n", rec.pid))?;
            }
            let mut exit_code = None;
            if wait {
                unsafe {
                    let _ = WaitForSingleObject(h_proc, INFINITE);
                    let mut code = 0u32;
                    if GetExitCodeProcess(h_proc, &mut code).is_ok() {
                        exit_code = Some(code);
                    }
                }
            }
            unsafe {
                let _ = CloseHandle(h_proc);
            }
            let out = serde_json::json!({
                "launch": rec,
                "exit_code": exit_code,
            });
            emit_output(&out, receipt.as_ref())?;
        }
        Commands::Ckpt {
            pid,
            out,
            parent,
            kill,
            receipt,
        } => {
            let rec = checkpoint_process(pid, &out, parent.as_deref())?;
            if kill {
                unsafe {
                    if let Ok(hp) =
                        OpenProcess(PROCESS_TERMINATE | PROCESS_SYNCHRONIZE, false, pid)
                    {
                        let _ = TerminateProcess(hp, 0);
                        let _ = WaitForSingleObject(hp, 5_000);
                        let _ = CloseHandle(hp);
                    }
                }
            }
            emit_output(&rec, receipt.as_ref())?;
        }
        Commands::Predump {
            pid,
            out_dir,
            rounds,
            interval_ms,
            receipt,
        } => {
            let rec = predump_process(pid, &out_dir, rounds, interval_ms)?;
            emit_output(&rec, receipt.as_ref())?;
        }
        Commands::CkptTree {
            pid,
            out_dir,
            receipt,
        } => {
            let recs = checkpoint_tree(pid, &out_dir)?;
            emit_output(&recs, receipt.as_ref())?;
        }
        Commands::Inspect {
            image,
            verify_payloads,
        } => {
            let verified = load_and_verify(&image, verify_payloads)?;
            let summary = serde_json::json!({
                "image_id": hex_digest(&verified.header.image_id),
                "version": verified.header.version,
                "flags": verified.header.flags,
                "file_size": verified.file_size,
                "toc_sections": verified.toc.len(),
                "manifest": {
                    "os_version": verified.metadata.manifest.os_version,
                    "arch": verified.metadata.manifest.arch,
                    "exe_path": verified.metadata.manifest.exe_path,
                    "command_line": verified.metadata.manifest.command_line,
                    "original_pid": verified.metadata.manifest.original_pid,
                    "runtime_instrumented": verified.metadata.manifest.runtime_instrumented,
                    "write_watch_epoch": verified.metadata.manifest.write_watch_epoch,
                },
                "counts": {
                    "modules": verified.metadata.modules.len(),
                    "threads": verified.metadata.threads.len(),
                    "handles": verified.metadata.handles.len(),
                    "cow_extents": verified.metadata.cow_extents.len(),
                    "private_allocations": verified.metadata.private_allocations.len(),
                    "dirty_pages": verified.metadata.dirty_pages.len(),
                    "unmapped_extents": verified.metadata.unmapped_extents.len(),
                    "pending_wsa_recv": verified.metadata.pending_wsa_recv.len(),
                    "shared_sections": verified.metadata.shared_sections.len(),
                    "shared_section_views": verified.metadata.shared_section_views.len(),
                    "has_console_state": verified.metadata.console_state.is_some(),
                    "has_cuda_gpu": verified.metadata.gpu_state.is_some(),
                },
                "gpu_state": verified.metadata.gpu_state.as_ref().map(|g| serde_json::json!({
                    "device_name": g.device_name,
                    "compute_capability": format!("{}.{}", g.compute_major, g.compute_minor),
                    "driver_version": g.driver_version,
                    "vmm_granularity": g.vmm_granularity,
                    "contexts": g.contexts.len(),
                    "extents": g.extents.len(),
                    "suballocations": g.suballocations.len(),
                    "modules": g.modules.len(),
                    "streams": g.streams.len(),
                    "events": g.events.len(),
                    "dtoh_bytes_transferred": g.dtoh_bytes_transferred,
                    "immutable_bytes_skipped_dtoh": g.immutable_bytes_skipped_dtoh,
                })),
                "incremental_parent": verified.metadata.incremental_parent,
                "handles": verified.metadata.handles,
            });
            println!("{}", serde_json::to_string_pretty(&summary)?);
        }
        Commands::Restore {
            image,
            branch_id,
            workspace,
            overlay,
            stdout_log,
            strict_fidelity,
            virtualize_pid,
            tcp_proxy_pipe,
            tcp_escrow_pipe,
            restore_console,
            wait_ms,
            receipt,
        } => {
            let dll = locate_runtime_dll()?;
            let (rec, h_proc) = restore_from_image(&RestoreOptions {
                image_path: image,
                runtime_dll: dll,
                branch_id,
                extra_env: Vec::new(),
                workspace_root: workspace,
                overlay_root: overlay,
                replay_orig_workspace: None,
                stdout_log: stdout_log.clone(),
                stderr_log: stdout_log,
                pre_resume_job: None,
                strict_fidelity,
                virtualize_pid,
                tcp_proxy_pipe,
                tcp_escrow_pipe,
                gpu_weight_broker: None,
                restore_console,
            })?;
            let mut exit_code = None;
            if let Some(ms) = wait_ms {
                unsafe {
                    let _ = WaitForSingleObject(h_proc, ms);
                    let mut code = 0u32;
                    if GetExitCodeProcess(h_proc, &mut code).is_ok() {
                        exit_code = Some(code);
                    }
                }
            }
            unsafe {
                let _ = CloseHandle(h_proc);
            }
            let out = serde_json::json!({
                "restore": rec,
                "exit_code": exit_code,
            });
            emit_output(&out, receipt.as_ref())?;
        }
        Commands::RestoreTree {
            tree_dir,
            strict_fidelity,
            virtualize_pid,
            receipt,
        } => {
            let dll = locate_runtime_dll()?;
            let recs = restore_tree_full(&tree_dir, &dll, virtualize_pid, strict_fidelity)?;
            emit_output(&recs, receipt.as_ref())?;
        }
        Commands::Proxy {
            listen,
            target,
            ctl_pipe,
            ctl_tcp,
            ctl_token,
            handoff_bind,
            handoff_advertise,
        } => {
            if ctl_pipe.trim().is_empty() && ctl_tcp.is_none() {
                anyhow::bail!("proxy requires at least one of --ctl-pipe or --ctl-tcp");
            }
            run_tcp_stream_proxy_ext_blocking(TcpProxyOptions {
                listen_spec: listen,
                target_spec: target,
                ctl_pipe_raw: ctl_pipe,
                ctl_tcp_spec: ctl_tcp,
                ctl_token,
                handoff_bind_ip: handoff_bind,
                handoff_advertise_ip: handoff_advertise,
            })?;
        }
        Commands::Escrow { ctl_pipe } => {
            run_tcp_socket_escrow_blocking(&ctl_pipe)?;
        }
        Commands::Migrate {
            pid,
            to,
            token,
            max_rounds,
            interval_ms,
            cutover_pages,
            tcp_proxy_ctl,
            tcp_proxy_token,
            receipt,
        } => {
            let rec = migrate_process_live(&MigrateSendOptions {
                pid,
                dest_addr: to,
                auth_token: token,
                max_rounds,
                interval_ms,
                cutover_dirty_pages: cutover_pages,
                tcp_proxy_ctl,
                tcp_proxy_token,
                portable_cuda_ptx: true,
                simulate_substrate_shift_delta: None,
                simulate_cross_build_substrates: false,
                simulate_abort_before_commit: false,
            })?;
            emit_output(&rec, receipt.as_ref())?;
        }
        Commands::MigrateRecv {
            listen,
            token,
            workspace,
            exe,
            module_dirs,
            rebind_listen,
            strict_fidelity,
            virtualize_pid,
            stdout_log,
            once,
            receipt,
        } => {
            let dll = locate_runtime_dll()?;
            let rec = run_migrate_receiver_blocking(
                MigrateRecvOptions {
                    listen_addr: listen,
                    auth_token: token,
                    runtime_dll: dll,
                    workspace_root: workspace,
                    exe_override: exe,
                    module_dirs,
                    rebind_listen,
                    strict_fidelity,
                    virtualize_pid,
                    portable_cuda_ptx: true,
                    stdout_log: stdout_log.clone(),
                    stderr_log: stdout_log,
                    force_rebase_app_modules: false,
                },
                once,
            )?;
            emit_output(&rec, receipt.as_ref())?;
        }
        Commands::Fork {
            image,
            branches,
            workspace,
            out_dir,
            wait_ms,
            receipt,
        } => {
            let dll = locate_runtime_dll()?;
            fs::create_dir_all(&out_dir)?;
            let mut specs = Vec::with_capacity(branches);
            for idx in 0..branches {
                let bid = format!("branch-{idx:02}");
                let bdir = out_dir.join(&bid);
                fs::create_dir_all(&bdir)?;
                specs.push(BranchSpec {
                    branch_id: bid.clone(),
                    extra_env: vec![
                        ("NTCR_FORK_INDEX".into(), idx.to_string()),
                        ("WINCR_FORK_INDEX".into(), idx.to_string()),
                        ("WINCR_BRANCH_ID".into(), bid.clone()),
                    ],
                    overlay_dir: Some(bdir.join("overlay")),
                    stdout_log: Some(bdir.join("stdout.log")),
                });
            }
            let matrix =
                fork_branches_from_image(&image, &dll, workspace.as_deref(), &specs, wait_ms)?;
            emit_output(&matrix, receipt.as_ref())?;
        }
        Commands::Guard { sub } => match sub {
            GuardCommands::Run {
                policy,
                workspace,
                cow_overlay,
                sessions_dir,
                archive_dir,
                timeout_ms,
                receipt,
                argv,
            } => {
                let dll = locate_runtime_dll()?;
                let pol: GuardPolicy = serde_json::from_slice(
                    &fs::read(&policy).with_context(|| format!("reading {}", policy.display()))?,
                )?;
                let exe = PathBuf::from(&argv[0]);
                let rec = run_guarded_session(GuardRunConfig {
                    exe_path: exe,
                    args: argv[1..].to_vec(),
                    working_dir: workspace.clone(),
                    workspace_root: workspace,
                    use_cow_overlay: cow_overlay,
                    policy: pol,
                    sessions_root: sessions_dir,
                    archive_root: archive_dir,
                    branch_id: "primary".into(),
                    extra_env: Vec::new(),
                    runtime_dll: dll,
                    timeout_ms,
                })?;
                emit_output(&rec, receipt.as_ref())?;
            }
            GuardCommands::Branch {
                ckpt,
                worlds,
                workspace,
                commit_winner,
                sessions_dir,
                archive_dir,
                timeout_ms,
                receipt,
            } => {
                let dll = locate_runtime_dll()?;
                let world_specs: Vec<BranchWorldSpec> = serde_json::from_slice(
                    &fs::read(&worlds).with_context(|| format!("reading {}", worlds.display()))?,
                )?;
                let rec = run_guarded_branch_matrix(
                    &ckpt,
                    &workspace,
                    world_specs,
                    &sessions_dir,
                    &archive_dir,
                    &dll,
                    commit_winner,
                    timeout_ms,
                )?;
                emit_output(&rec, receipt.as_ref())?;
            }
            GuardCommands::Incidents { archive_dir } => {
                let items = list_incidents(&archive_dir)?;
                println!("{}", serde_json::to_string_pretty(&items)?);
            }
            GuardCommands::Replay {
                incident,
                inject_lesson,
                policy,
                timeout_ms,
                receipt,
            } => {
                let dll = locate_runtime_dll()?;
                let override_pol = match policy {
                    Some(p) => Some(serde_json::from_slice::<GuardPolicy>(&fs::read(p)?)?),
                    None => None,
                };
                let rec = replay_incident(&incident, override_pol, inject_lesson, &dll, timeout_ms)?;
                emit_output(&rec, receipt.as_ref())?;
            }
        },
        Commands::Showcase {
            case,
            json,
            receipt,
        } => {
            let sel = ShowcaseSelection::parse(&case)?;
            let rep = run_showcase(sel)?;
            if let Some(p) = receipt.as_ref() {
                write_receipt_atomic(p, &rep)?;
            }
            if json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                println!("{}", format_showcase_table(&rep));
            }
        }
    }
    Ok(())
}

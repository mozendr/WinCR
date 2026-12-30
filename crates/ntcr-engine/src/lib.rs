pub mod capture;
pub mod cuda_broker;
pub mod handles;
pub mod migrate;
pub mod restore;
pub mod spawn;
pub mod tcp_escrow;
pub mod tcp_proxy;

use anyhow::{bail, Context, Result};
use ntcr_ipc::{ENV_PROBE_DLL, ENV_RUNTIME_DLL};
use spawn::{spawn_suspended_cet_off, wire_entrypoint_and_resume, SpawnOptions};
use std::path::{Path, PathBuf};
use windows::Win32::Foundation::HANDLE;
use windows::Win32::System::JobObjects::AssignProcessToJobObject;

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct LaunchReceipt {
    pub pid: u32,
    pub exe_path: String,
    pub command_line: String,
    pub runtime_dll: String,
}

pub fn absolutize_path(path: &Path) -> Result<PathBuf> {
    if path.exists() {
        return Ok(clean_win32_path(&path.canonicalize()?));
    }
    let base = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    let mut normalized = PathBuf::new();
    for comp in base.components() {
        match comp {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                let _ = normalized.pop();
            }
            other => normalized.push(other.as_os_str()),
        }
    }
    Ok(clean_win32_path(&normalized))
}

pub fn locate_runtime_dll() -> Result<PathBuf> {
    if let Ok(env_p) = std::env::var(ENV_RUNTIME_DLL) {
        let p = PathBuf::from(env_p);
        if p.exists() {
            return absolutize_path(&p);
        }
    }
    if let Ok(cur) = std::env::current_exe() {
        if let Some(dir) = cur.parent() {
            let sibling = dir.join("ntcr_runtime.dll");
            if sibling.exists() {
                return absolutize_path(&sibling);
            }
            if let Some(parent_dir) = dir.parent() {
                let p2 = parent_dir.join("ntcr_runtime.dll");
                if p2.exists() {
                    return absolutize_path(&p2);
                }
            }
        }
    }
    bail!("ntcr_runtime.dll not found beside executable or in NTCR_RUNTIME_DLL")
}

pub fn locate_probe_dll() -> Result<PathBuf> {
    if let Ok(env_p) = std::env::var(ENV_PROBE_DLL) {
        let p = PathBuf::from(env_p);
        if p.exists() {
            return absolutize_path(&p);
        }
    }
    if let Ok(cur) = std::env::current_exe() {
        if let Some(dir) = cur.parent() {
            let sibling = dir.join("ntcr_probe.dll");
            if sibling.exists() {
                return absolutize_path(&sibling);
            }
            if let Some(parent_dir) = dir.parent() {
                let p2 = parent_dir.join("ntcr_probe.dll");
                if p2.exists() {
                    return absolutize_path(&p2);
                }
            }
        }
    }
    if let Ok(rt) = locate_runtime_dll() {
        if let Some(dir) = rt.parent() {
            let cand = dir.join("ntcr_probe.dll");
            if cand.exists() {
                return absolutize_path(&cand);
            }
        }
    }
    bail!("ntcr_probe.dll not found beside executable or in NTCR_PROBE_DLL")
}

pub fn format_windows_cmdline(program: &str, args: &[String]) -> String {
    let mut parts = Vec::with_capacity(1 + args.len());
    parts.push(quote_arg(program));
    for a in args {
        parts.push(quote_arg(a));
    }
    parts.join(" ")
}

fn quote_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.contains([' ', '\t', '"']) {
        return arg.to_string();
    }
    let mut out = String::from("\"");
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            for _ in 0..(backslashes * 2 + 1) {
                out.push('\\');
            }
            out.push('"');
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            backslashes = 0;
            out.push(ch);
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

pub fn clean_win32_path(path: &Path) -> PathBuf {
    let raw = path.display().to_string();
    if let Some(stripped) = raw.strip_prefix(r"\\?\UNC\") {
        PathBuf::from(format!(r"\\{stripped}"))
    } else if let Some(stripped) = raw.strip_prefix(r"\\?\") {
        PathBuf::from(stripped)
    } else {
        path.to_path_buf()
    }
}

pub fn launch_instrumented(
    exe_path: &Path,
    args: &[String],
    working_dir: Option<&Path>,
    extra_env: &[(String, String)],
    runtime_dll: &Path,
    stdout_handle: Option<HANDLE>,
    stderr_handle: Option<HANDLE>,
) -> Result<(LaunchReceipt, HANDLE)> {
    launch_instrumented_in_job(
        exe_path,
        args,
        working_dir,
        extra_env,
        runtime_dll,
        stdout_handle,
        stderr_handle,
        None,
    )
}

pub fn launch_instrumented_in_job(
    exe_path: &Path,
    args: &[String],
    working_dir: Option<&Path>,
    extra_env: &[(String, String)],
    runtime_dll: &Path,
    stdout_handle: Option<HANDLE>,
    stderr_handle: Option<HANDLE>,
    pre_resume_job: Option<HANDLE>,
) -> Result<(LaunchReceipt, HANDLE)> {
    let abs_dll = absolutize_path(runtime_dll)
        .with_context(|| format!("resolving {}", runtime_dll.display()))?;
    let abs_exe = absolutize_path(exe_path).unwrap_or_else(|_| exe_path.to_path_buf());
    let abs_wd = match working_dir {
        Some(wd) => Some(absolutize_path(wd)?),
        None => None,
    };

    let exe_str = abs_exe.display().to_string();
    let cmdline = format_windows_cmdline(&exe_str, args);

    let mut env_vars = extra_env.to_vec();
    env_vars.push((ENV_RUNTIME_DLL.into(), abs_dll.display().to_string()));

    let opts = SpawnOptions {
        exe_path: exe_str.clone(),
        command_line: cmdline.clone(),
        working_dir: abs_wd.map(|p| p.display().to_string()),
        env_vars,
        stdin_handle: None,
        stdout_handle,
        stderr_handle,
    };

    let child = spawn_suspended_cet_off(&opts, true)?;
    if let Some(job_h) = pre_resume_job {
        unsafe {
            AssignProcessToJobObject(job_h, child.h_process)
                .context("pre-resume AssignProcessToJobObject failed")?;
        }
    }
    wire_entrypoint_and_resume(&child, &abs_dll, "ntcr_runtime_init")?;

    let (pid, h_proc) = child.into_process_handle();
    Ok((
        LaunchReceipt {
            pid,
            exe_path: exe_str,
            command_line: cmdline,
            runtime_dll: abs_dll.display().to_string(),
        },
        h_proc,
    ))
}

pub fn write_receipt_atomic<T: serde::Serialize>(path: &Path, receipt: &T) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let tmp = path.with_extension(format!("json.{}.tmp", std::process::id()));
    let bytes = serde_json::to_vec_pretty(receipt)?;
    std::fs::write(&tmp, &bytes)?;
    if path.exists() {
        std::fs::remove_file(path)?;
    }
    std::fs::rename(&tmp, path)?;
    Ok(())
}

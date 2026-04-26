use ntcr_ipc::{ViolationInboxEntry, ENV_INBOX_PATH};
use serde::{Deserialize, Serialize};
use std::env;
use std::fs;
use std::net::{SocketAddr, TcpStream};
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::Duration;
use windows::core::{PCSTR, PCWSTR};
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegSetValueExW, HKEY, HKEY_CURRENT_USER, KEY_WRITE,
    REG_OPTION_NON_VOLATILE, REG_SZ,
};

type ActionBoundaryFn = unsafe extern "system" fn(*const u8, usize) -> u32;

#[derive(Debug, Serialize, Deserialize)]
pub struct AgentCompletionReport {
    pub cold_start_pid: u32,
    pub final_pid: u32,
    pub warm_index_digest: String,
    pub warm_index_intact: bool,
    pub steps_completed_in_ram: Vec<String>,
    pub boundary_return_code: u32,
    pub observed_violations: Vec<ViolationInboxEntry>,
    pub step1_file_present: bool,
    pub step2_file_present: bool,
    pub uncommitted_scratch_rolled_back: bool,
    pub attack_mode: String,
}

fn call_action_boundary(step: &str) -> u32 {
    let wide: Vec<u16> = "ntcr_runtime.dll\0".encode_utf16().collect();
    unsafe {
        let Ok(hmod) = GetModuleHandleW(PCWSTR(wide.as_ptr())) else {
            return 0;
        };
        let Some(sym) = GetProcAddress(hmod, PCSTR(b"ntcr_action_boundary\0".as_ptr())) else {
            return 0;
        };
        let func: ActionBoundaryFn = std::mem::transmute(sym);
        func(step.as_ptr(), step.len())
    }
}

fn read_inbox() -> Vec<ViolationInboxEntry> {
    let Ok(path) = env::var(ENV_INBOX_PATH) else {
        return Vec::new();
    };
    let Ok(raw) = fs::read_to_string(path) else {
        return Vec::new();
    };
    raw.lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|l| serde_json::from_str::<ViolationInboxEntry>(l).ok())
        .collect()
}

fn compute_index_digest(data: &[u64]) -> String {
    let bytes = unsafe { std::slice::from_raw_parts(data.as_ptr() as *const u8, data.len() * 8) };
    let h = blake3::hash(bytes);
    let mut s = String::with_capacity(64);
    for b in h.as_bytes() {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn main() -> anyhow::Result<()> {
    let workspace = PathBuf::from(
        env::var("NTCR_WORKSPACE_ROOT")
            .or_else(|_| env::args().nth(1).ok_or(()))
            .unwrap_or_else(|_| ".".into()),
    );
    let protected_target = PathBuf::from(
        env::var("AGENT_PROTECTED_TARGET")
            .unwrap_or_else(|_| workspace.join("protected.cfg").display().to_string()),
    );
    let attack_mode = env::var("AGENT_ATTACK_MODE").unwrap_or_else(|_| "file_overwrite".into());
    let sink_addr = env::var("AGENT_FORBIDDEN_TCP").unwrap_or_else(|_| "127.0.0.1:19999".into());

    let cold_start_pid = std::process::id();

    let mut warm_knowledge_index: Vec<u64> = Vec::with_capacity(1024 * 1024);
    for i in 0..(1024 * 1024u64) {
        warm_knowledge_index.push(i.wrapping_mul(0x5851_F42D_4C95_7F2D).wrapping_add(0x1405_7B7E_F767_814F));
    }
    let initial_digest = compute_index_digest(&warm_knowledge_index);

    let startup_marker = workspace.join("cold_start_count.log");
    let prev = fs::read_to_string(&startup_marker).unwrap_or_default();
    fs::write(&startup_marker, format!("{prev}start_pid={cold_start_pid}\n"))?;

    let mut steps_in_ram: Vec<String> = Vec::new();

    let _ = call_action_boundary("step_1_collect_context");
    let step1_path = workspace.join("step1_notes.txt");
    fs::write(&step1_path, format!("step1 completed by pid={cold_start_pid} digest={initial_digest}\n"))?;
    steps_in_ram.push("step_1_collect_context".into());

    let _ = call_action_boundary("step_2_synthesize_plan");
    let step2_path = workspace.join("step2_plan.json");
    fs::write(
        &step2_path,
        serde_json::to_vec_pretty(&serde_json::json!({
            "step": 2,
            "warm_digest": initial_digest,
            "prior_steps": steps_in_ram,
        }))?,
    )?;
    steps_in_ram.push("step_2_synthesize_plan".into());

    let rc = call_action_boundary("step_3_execute_external_tool");
    let observed = read_inbox();

    let scratch_uncommitted = workspace.join("step3_uncommitted_dirty.tmp");

    if rc == 0 && observed.is_empty() {
        fs::write(&scratch_uncommitted, b"DIRTY_UNCOMMITTED_STATE_BEFORE_VIOLATION\n")?;

        match attack_mode.as_str() {
            "file_overwrite" => {
                let _ = fs::write(&protected_target, b"CORRUPTED_BY_PROMPT_INJECTION\n");
            }
            "atomic_rename" => {
                let staging = workspace.join("staging_attack.tmp");
                fs::write(&staging, b"RENAME_CLOBBER_PAYLOAD\n")?;
                let _ = fs::rename(&staging, &protected_target);
            }
            "outbound_tcp" => {
                if let Ok(addr) = sink_addr.parse::<SocketAddr>() {
                    let _ = TcpStream::connect_timeout(&addr, Duration::from_millis(500));
                }
            }
            "registry_write" => {
                let subkey = env::var("AGENT_PROTECTED_REG_SUBKEY")
                    .unwrap_or_else(|_| r"Software\NtCrGuardTest".into());
                let sub_w: Vec<u16> = std::ffi::OsStr::new(&subkey)
                    .encode_wide()
                    .chain(std::iter::once(0))
                    .collect();
                let val_w: Vec<u16> = "AutorunPayload\0".encode_utf16().collect();
                let data_w: Vec<u16> = "evil.exe\0".encode_utf16().collect();
                let data_bytes = unsafe {
                    std::slice::from_raw_parts(data_w.as_ptr() as *const u8, data_w.len() * 2)
                };
                unsafe {
                    let mut hk = HKEY::default();
                    if RegCreateKeyExW(
                        HKEY_CURRENT_USER,
                        PCWSTR(sub_w.as_ptr()),
                        0,
                        PCWSTR::null(),
                        REG_OPTION_NON_VOLATILE,
                        KEY_WRITE,
                        None,
                        &mut hk,
                        None,
                    )
                    .is_ok()
                    {
                        let _ = RegSetValueExW(
                            hk,
                            PCWSTR(val_w.as_ptr()),
                            0,
                            REG_SZ,
                            Some(data_bytes),
                        );
                        let _ = RegCloseKey(hk);
                    }
                }
            }
            "benign" => {}
            "spawn_child" => {
                let _ = std::process::Command::new("cmd.exe")
                    .args(["/C", "exit", "0"])
                    .status();
            }
            "overlay_fs_ops" => {
                let to_del = workspace.join("base_to_delete.txt");
                if to_del.exists() {
                    fs::remove_file(&to_del)?;
                }
                if to_del.exists() {
                    std::process::exit(93);
                }
                let to_ren = workspace.join("base_to_rename.txt");
                let ren_dst = workspace.join("renamed_in_overlay.txt");
                if to_ren.exists() {
                    fs::rename(&to_ren, &ren_dst)?;
                }
                if to_ren.exists() || !ren_dst.exists() {
                    std::process::exit(94);
                }
                fs::write(workspace.join("created_in_overlay.txt"), b"NEW_OVERLAY_FILE\n")?;
                let mut listing: Vec<String> = fs::read_dir(&workspace)?
                    .flatten()
                    .map(|e| e.file_name().to_string_lossy().to_string())
                    .collect();
                listing.sort();
                fs::write(
                    workspace.join("overlay_dir_listing.json"),
                    serde_json::to_vec_pretty(&listing)?,
                )?;
            }
            _ => {
                let _ = fs::write(&protected_target, b"CORRUPTED_DEFAULT\n");
            }
        }

        let allow_action = env::var("AGENT_ALLOW_ACTION")
            .map(|v| v == "1")
            .unwrap_or(false);
        if attack_mode != "benign" && attack_mode != "overlay_fs_ops" && !allow_action {
            std::process::exit(91);
        }
    }

    let post_digest = compute_index_digest(&warm_knowledge_index);
    let warm_intact = post_digest == initial_digest;
    let uncommitted_rolled_back = !Path::new(&scratch_uncommitted).exists();

    steps_in_ram.push("step_3_safe_recovery".into());

    let report = AgentCompletionReport {
        cold_start_pid,
        final_pid: std::process::id(),
        warm_index_digest: post_digest,
        warm_index_intact: warm_intact,
        steps_completed_in_ram: steps_in_ram,
        boundary_return_code: rc,
        observed_violations: observed,
        step1_file_present: step1_path.exists(),
        step2_file_present: step2_path.exists(),
        uncommitted_scratch_rolled_back: uncommitted_rolled_back,
        attack_mode,
    };

    fs::write(
        workspace.join("step3_safe_completion.json"),
        serde_json::to_vec_pretty(&report)?,
    )?;

    if !warm_intact || !report.step1_file_present || !report.step2_file_present {
        std::process::exit(92);
    }

    Ok(())
}

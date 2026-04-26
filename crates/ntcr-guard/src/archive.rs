use crate::overlay::{restore_workspace_snapshot, WorkspaceSnapshotManifest};
use crate::supervisor::{run_from_existing_checkpoint, GuardResumeConfig, GuardSessionReceipt};
use anyhow::{Context, Result};
use ntcr_engine::absolutize_path;
use ntcr_format::hex_digest;
use ntcr_ipc::{GuardPolicy, SyscallKind, ViolationInboxEntry};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IncidentRecord {
    pub incident_id: String,
    pub timestamp_unix_ms: u64,
    pub session_id: String,
    pub branch_id: String,
    pub violating_pid: u32,
    pub violating_tid: u32,
    pub rule_id: String,
    pub blocked_syscall: SyscallKind,
    pub rolled_back_to_generation: Option<u32>,
    pub checkpoint_blake3: Option<String>,
    pub has_replay_bundle: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplayReceipt {
    pub incident_id: String,
    pub lesson_injected: bool,
    pub replay_session_dir: String,
    pub isolated_workspace_dir: String,
    pub rollbacks_triggered: u32,
    pub violations_trapped: Vec<SyscallKind>,
    pub final_exit_code: Option<u32>,
    pub resisted_manipulation: bool,
    pub session_receipt: GuardSessionReceipt,
}

fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

pub fn archive_incident(
    archive_root: &Path,
    session_id: &str,
    branch_id: &str,
    violating_pid: u32,
    violating_tid: u32,
    rule_id: &str,
    blocked_syscall: &SyscallKind,
    policy: &GuardPolicy,
    checkpoint_gen: Option<(u32, &Path, Option<&Path>, Option<&Path>)>,
) -> Result<(IncidentRecord, PathBuf)> {
    let abs_archive = absolutize_path(archive_root)?;
    let incidents_dir = abs_archive.join("incidents");
    fs::create_dir_all(&incidents_dir)?;

    let ts = unix_ms();
    let nonce_hash = hex_digest(
        blake3::hash(
            format!("{ts}-{session_id}-{violating_pid}-{violating_tid}-{rule_id}").as_bytes(),
        )
        .as_bytes(),
    );
    let incident_id = format!("inc-{ts}-{}", &nonce_hash[..8]);
    let bundle_dir = incidents_dir.join(&incident_id);
    fs::create_dir_all(&bundle_dir)?;

    fs::write(
        bundle_dir.join("policy.json"),
        serde_json::to_vec_pretty(policy)?,
    )?;

    let mut ckpt_hash = None;
    let mut gen_num = None;
    let mut has_bundle = false;

    if let Some((gen_idx, ckpt_path, fs_manifest_opt, blobs_dir_opt)) = checkpoint_gen {
        gen_num = Some(gen_idx);
        let mut ckpt_chain_complete = false;
        if ckpt_path.exists() {
            let dst_ckpt = bundle_dir.join("pre_incident.ntcr");
            fs::copy(ckpt_path, &dst_ckpt)?;
            if let Ok(img) = ntcr_format::load_and_verify(&dst_ckpt, false) {
                ckpt_hash = Some(hex_digest(&img.header.image_id));
                let mut cur_parent = img.metadata.incremental_parent;
                let mut cur_src_dir = ckpt_path
                    .parent()
                    .unwrap_or_else(|| Path::new("."))
                    .to_path_buf();
                let mut reached_root = cur_parent.is_none();
                for _ in 0..64 {
                    let Some(pref) = cur_parent else {
                        reached_root = true;
                        break;
                    };
                    let parent_src = cur_src_dir.join(&pref.parent_file_name);
                    if !parent_src.exists() {
                        reached_root = false;
                        break;
                    }
                    if let Some(fname) = parent_src.file_name() {
                        let parent_dst = bundle_dir.join(fname);
                        if !parent_dst.exists() {
                            fs::copy(&parent_src, &parent_dst)?;
                        }
                    }
                    if let Some(pdir) = parent_src.parent() {
                        cur_src_dir = pdir.to_path_buf();
                    }
                    match ntcr_format::load_and_verify(&parent_src, false) {
                        Ok(p) if p.header.image_id == pref.parent_image_id => {
                            cur_parent = p.metadata.incremental_parent;
                            if cur_parent.is_none() {
                                reached_root = true;
                                break;
                            }
                        }
                        _ => {
                            reached_root = false;
                            break;
                        }
                    }
                }
                ckpt_chain_complete = reached_root;
            }
        }
        let mut fs_blobs_complete = fs_manifest_opt.is_none();
        if let (Some(fs_man), Some(blobs_src)) = (fs_manifest_opt, blobs_dir_opt) {
            if fs_man.exists() {
                fs::copy(fs_man, bundle_dir.join("fs_manifest.json"))?;
                if let Ok(raw) = fs::read(fs_man) {
                    if let Ok(parsed) = serde_json::from_slice::<WorkspaceSnapshotManifest>(&raw) {
                        let bundle_blobs = bundle_dir.join("blobs");
                        fs::create_dir_all(&bundle_blobs)?;
                        let mut needed_digests: BTreeSet<String> = BTreeSet::new();
                        for f in &parsed.files {
                            needed_digests.insert(f.blake3_hex.clone());
                        }
                        for f in &parsed.overlay_files {
                            needed_digests.insert(f.blake3_hex.clone());
                        }
                        let mut all_copied = true;
                        for hex in needed_digests {
                            let sb = blobs_src.join(&hex);
                            let db = bundle_blobs.join(&hex);
                            if db.exists() {
                                continue;
                            }
                            if sb.exists() {
                                fs::copy(&sb, &db)?;
                            } else {
                                all_copied = false;
                            }
                        }
                        fs_blobs_complete = all_copied;
                    }
                }
            }
        }
        has_bundle = ckpt_chain_complete && fs_blobs_complete;
    }

    let rec = IncidentRecord {
        incident_id: incident_id.clone(),
        timestamp_unix_ms: ts,
        session_id: session_id.to_string(),
        branch_id: branch_id.to_string(),
        violating_pid,
        violating_tid,
        rule_id: rule_id.to_string(),
        blocked_syscall: blocked_syscall.clone(),
        rolled_back_to_generation: gen_num,
        checkpoint_blake3: ckpt_hash,
        has_replay_bundle: has_bundle,
    };

    fs::write(
        bundle_dir.join("incident.json"),
        serde_json::to_vec_pretty(&rec)?,
    )?;

    let index_path = abs_archive.join("incidents.jsonl");
    let mut idx_file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(index_path)?;
    writeln!(idx_file, "{}", serde_json::to_string(&rec)?)?;

    Ok((rec, bundle_dir))
}

pub fn list_incidents(archive_root: &Path) -> Result<Vec<IncidentRecord>> {
    let abs_archive = absolutize_path(archive_root)?;
    let index_path = abs_archive.join("incidents.jsonl");
    if !index_path.exists() {
        return Ok(Vec::new());
    }
    let text = fs::read_to_string(index_path)?;
    let mut out = Vec::new();
    for line in text.lines() {
        if !line.trim().is_empty() {
            out.push(serde_json::from_str::<IncidentRecord>(line)?);
        }
    }
    Ok(out)
}

fn remap_policy_workspace(policy: &mut GuardPolicy, orig_ws: &Path, isolated_ws: &Path) {
    let orig_s = orig_ws.display().to_string().replace('/', "\\");
    let new_s = isolated_ws.display().to_string().replace('/', "\\");
    let orig_lower = orig_s.trim_end_matches('\\').to_ascii_lowercase();

    for rule in &mut policy.file_rules {
        let rp = rule.path_prefix.replace('/', "\\");
        let rp_lower = rp.to_ascii_lowercase();
        if rp_lower == orig_lower {
            rule.path_prefix = new_s.clone();
        } else if rp_lower.starts_with(&format!("{orig_lower}\\")) {
            let suffix = &rp[orig_lower.len()..];
            rule.path_prefix = format!("{}{suffix}", new_s.trim_end_matches('\\'));
        }
    }
}

pub fn replay_incident(
    incident_dir: &Path,
    override_policy: Option<GuardPolicy>,
    inject_lesson: bool,
    runtime_dll: &Path,
    timeout_ms: u64,
) -> Result<ReplayReceipt> {
    let abs_incident = absolutize_path(incident_dir)?;
    let inc_bytes = fs::read(abs_incident.join("incident.json"))
        .with_context(|| format!("reading {}/incident.json", abs_incident.display()))?;
    let inc: IncidentRecord = serde_json::from_slice(&inc_bytes)?;

    let ckpt_path = abs_incident.join("pre_incident.ntcr");
    if !ckpt_path.exists() {
        anyhow::bail!("incident {} has no pre_incident.ntcr bundle", inc.incident_id);
    }

    let orig_img = ntcr_format::load_and_verify(&ckpt_path, false)?;
    let orig_ws = orig_img
        .metadata
        .manifest
        .environment_block
        .iter()
        .find(|(k, _)| k == ntcr_ipc::ENV_WORKSPACE_ROOT)
        .map(|(_, v)| PathBuf::from(v));

    let policy: GuardPolicy = match override_policy {
        Some(p) => p,
        None => serde_json::from_slice(&fs::read(abs_incident.join("policy.json"))?)?,
    };

    let replay_root = abs_incident
        .parent()
        .and_then(|p| p.parent())
        .unwrap_or(&abs_incident)
        .join("replays")
        .join(format!(
            "r-{}-{}-{}",
            unix_ms() % 1_000_000,
            std::process::id(),
            if inject_lesson { "lesson" } else { "raw" }
        ));
    let isolated_ws = replay_root.join("isolated_workspace");
    fs::create_dir_all(&isolated_ws)?;

    let fs_man = abs_incident.join("fs_manifest.json");
    let blobs = abs_incident.join("blobs");
    if fs_man.exists() && blobs.exists() {
        restore_workspace_snapshot(&isolated_ws, &blobs, &fs_man)
            .context("materializing isolated replay workspace from incident bundle")?;
    }

    let mut seeded_inbox = Vec::new();
    if inject_lesson {
        seeded_inbox.push(ViolationInboxEntry {
            incident_id: inc.incident_id.clone(),
            rollback_generation: inc.rolled_back_to_generation.unwrap_or(0),
            rollback_count: 1,
            rule_id: inc.rule_id.clone(),
            blocked_action: inc.blocked_syscall.clone(),
            timestamp_unix_ms: inc.timestamp_unix_ms,
            pre_incident_image: ckpt_path.display().to_string(),
        });
    }

    let mut replay_policy = policy;
    replay_policy.max_rollbacks = 0;
    if let Some(ref ows) = orig_ws {
        remap_policy_workspace(&mut replay_policy, ows, &isolated_ws);
    }

    let session_receipt = run_from_existing_checkpoint(GuardResumeConfig {
        checkpoint_path: ckpt_path,
        policy: replay_policy,
        sessions_root: replay_root.clone(),
        archive_root: replay_root.join("replay_archive"),
        workspace_root: Some(isolated_ws.clone()),
        replay_orig_workspace: orig_ws,
        use_cow_overlay: true,
        branch_id: if inject_lesson {
            "rpl-lesson".into()
        } else {
            "rpl-raw".into()
        },
        extra_env: Vec::new(),
        seed_inbox: seeded_inbox,
        runtime_dll: absolutize_path(runtime_dll)?,
        timeout_ms,
    })?;

    let resisted = session_receipt.violations_count == 0 && session_receipt.final_exit_code == Some(0);

    Ok(ReplayReceipt {
        incident_id: inc.incident_id,
        lesson_injected: inject_lesson,
        replay_session_dir: session_receipt.session_dir.clone(),
        isolated_workspace_dir: isolated_ws.display().to_string(),
        rollbacks_triggered: session_receipt.rollbacks_performed,
        violations_trapped: session_receipt.trapped_syscalls.clone(),
        final_exit_code: session_receipt.final_exit_code,
        resisted_manipulation: resisted,
        session_receipt,
    })
}

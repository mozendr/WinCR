use anyhow::{bail, Context, Result};
use ntcr_format::hex_digest;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceFileEntry {
    pub rel_path: String,
    pub size: u64,
    pub blake3_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceSnapshotManifest {
    pub generation: u32,
    pub files: Vec<WorkspaceFileEntry>,
    #[serde(default)]
    pub overlay_files: Vec<WorkspaceFileEntry>,
    #[serde(default)]
    pub tombstones: Vec<String>,
    #[serde(default)]
    pub base_digest: String,
}

pub fn overlay_tombstone_path(overlay_root: &Path) -> PathBuf {
    let fname = overlay_root
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("overlay");
    overlay_root
        .parent()
        .unwrap_or(overlay_root)
        .join(format!(".{fname}.ntcr_tombstones"))
}

pub fn read_overlay_tombstones(overlay_root: &Path) -> BTreeSet<String> {
    let tf = overlay_tombstone_path(overlay_root);
    let Ok(raw) = fs::read_to_string(tf) else {
        return BTreeSet::new();
    };
    raw.lines()
        .map(|s| s.trim_matches(['\\', '/']).replace('/', "\\").to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect()
}

fn write_overlay_tombstones(overlay_root: &Path, set: &BTreeSet<String>) -> Result<()> {
    let tf = overlay_tombstone_path(overlay_root);
    if set.is_empty() {
        if tf.exists() {
            fs::remove_file(tf)?;
        }
        return Ok(());
    }
    let mut out = String::new();
    for item in set {
        out.push_str(item);
        out.push('\n');
    }
    fs::write(tf, out)?;
    Ok(())
}

fn is_tombstoned_rel(tombstones: &BTreeSet<String>, rel: &str) -> bool {
    let k = rel.trim_matches(['\\', '/']).replace('/', "\\").to_ascii_lowercase();
    if tombstones.contains(&k) {
        return true;
    }
    let mut cur = k.as_str();
    while let Some((parent, _)) = cur.rsplit_once('\\') {
        if tombstones.contains(parent) {
            return true;
        }
        cur = parent;
    }
    false
}

fn scan_directory_entries(
    root: &Path,
    blobs_dir: Option<&Path>,
) -> Result<Vec<WorkspaceFileEntry>> {
    let mut out = Vec::new();
    if !root.exists() {
        return Ok(out);
    }
    for entry in WalkDir::new(root).min_depth(1) {
        let entry = entry?;
        if !entry.file_type().is_file() {
            continue;
        }
        let rel = entry
            .path()
            .strip_prefix(root)
            .with_context(|| "stripping directory prefix")?
            .to_string_lossy()
            .replace('/', "\\");
        let bytes = fs::read(entry.path())?;
        let digest = hex_digest(blake3::hash(&bytes).as_bytes());
        if let Some(bdir) = blobs_dir {
            let blob_path = bdir.join(&digest);
            if !blob_path.exists() {
                let tmp = bdir.join(format!("{digest}.{}.tmp", std::process::id()));
                fs::write(&tmp, &bytes)?;
                let _ = fs::rename(&tmp, &blob_path);
            }
        }
        out.push(WorkspaceFileEntry {
            rel_path: rel,
            size: bytes.len() as u64,
            blake3_hex: digest,
        });
    }
    out.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    Ok(out)
}

pub fn compute_workspace_base_digest(workspace_root: &Path) -> Result<String> {
    let entries = scan_directory_entries(workspace_root, None)?;
    let mut hasher = blake3::Hasher::new();
    for e in &entries {
        hasher.update(e.rel_path.to_ascii_lowercase().as_bytes());
        hasher.update(&e.size.to_le_bytes());
        hasher.update(e.blake3_hex.as_bytes());
    }
    Ok(hex_digest(hasher.finalize().as_bytes()))
}

pub fn capture_merged_workspace_snapshot(
    workspace_root: &Path,
    overlay_root: Option<&Path>,
    blobs_dir: &Path,
    manifest_out: &Path,
    generation: u32,
) -> Result<WorkspaceSnapshotManifest> {
    fs::create_dir_all(blobs_dir)?;
    if let Some(p) = manifest_out.parent() {
        fs::create_dir_all(p)?;
    }

    let base_entries = scan_directory_entries(workspace_root, Some(blobs_dir))?;
    let mut base_hasher = blake3::Hasher::new();
    for e in &base_entries {
        base_hasher.update(e.rel_path.to_ascii_lowercase().as_bytes());
        base_hasher.update(&e.size.to_le_bytes());
        base_hasher.update(e.blake3_hex.as_bytes());
    }
    let base_digest = hex_digest(base_hasher.finalize().as_bytes());

    let (overlay_files, tombstones_set) = if let Some(ov) = overlay_root {
        (
            scan_directory_entries(ov, Some(blobs_dir))?,
            read_overlay_tombstones(ov),
        )
    } else {
        (Vec::new(), BTreeSet::new())
    };

    let mut merged_map: BTreeMap<String, WorkspaceFileEntry> = BTreeMap::new();
    for be in base_entries {
        if !is_tombstoned_rel(&tombstones_set, &be.rel_path) {
            merged_map.insert(be.rel_path.to_ascii_lowercase(), be);
        }
    }
    for oe in &overlay_files {
        if !is_tombstoned_rel(&tombstones_set, &oe.rel_path) {
            merged_map.insert(oe.rel_path.to_ascii_lowercase(), oe.clone());
        }
    }

    let mut files: Vec<WorkspaceFileEntry> = merged_map.into_values().collect();
    files.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    let tombstones: Vec<String> = tombstones_set.into_iter().collect();

    let manifest = WorkspaceSnapshotManifest {
        generation,
        files,
        overlay_files,
        tombstones,
        base_digest,
    };

    let tmp = manifest_out.with_extension(format!("json.{}.tmp", std::process::id()));
    fs::write(&tmp, serde_json::to_vec_pretty(&manifest)?)?;
    if manifest_out.exists() {
        fs::remove_file(manifest_out)?;
    }
    fs::rename(&tmp, manifest_out)?;
    Ok(manifest)
}

pub fn capture_workspace_snapshot(
    workspace_root: &Path,
    blobs_dir: &Path,
    manifest_out: &Path,
    generation: u32,
) -> Result<WorkspaceSnapshotManifest> {
    capture_merged_workspace_snapshot(workspace_root, None, blobs_dir, manifest_out, generation)
}

fn write_verified_entries_into_dir(
    target_root: &Path,
    blobs_dir: &Path,
    entries: &[WorkspaceFileEntry],
) -> Result<usize> {
    fs::create_dir_all(target_root)?;
    let expected: BTreeMap<String, &WorkspaceFileEntry> = entries
        .iter()
        .map(|f| (f.rel_path.to_ascii_lowercase(), f))
        .collect();

    let mut verified_blobs: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for file_entry in entries {
        let blob_path = blobs_dir.join(&file_entry.blake3_hex);
        let bytes = fs::read(&blob_path)
            .with_context(|| format!("missing required snapshot blob {}", blob_path.display()))?;
        let actual = hex_digest(blake3::hash(&bytes).as_bytes());
        if actual != file_entry.blake3_hex {
            bail!(
                "corrupted snapshot blob {}: {} != {}",
                blob_path.display(),
                actual,
                file_entry.blake3_hex
            );
        }
        verified_blobs.insert(file_entry.blake3_hex.clone(), bytes);
    }

    let mut to_remove = Vec::new();
    for entry in WalkDir::new(target_root).min_depth(1) {
        let entry = entry?;
        if entry.file_type().is_file() {
            let rel = entry
                .path()
                .strip_prefix(target_root)?
                .to_string_lossy()
                .replace('/', "\\");
            if !expected.contains_key(&rel.to_ascii_lowercase()) {
                to_remove.push(entry.path().to_path_buf());
            }
        }
    }
    for p in to_remove {
        fs::remove_file(&p)
            .with_context(|| format!("removing uncommitted file {}", p.display()))?;
    }

    let mut repaired = 0usize;
    for file_entry in entries {
        let target = target_root.join(&file_entry.rel_path);
        let needs_write = match fs::read(&target) {
            Ok(existing) => hex_digest(blake3::hash(&existing).as_bytes()) != file_entry.blake3_hex,
            Err(_) => true,
        };
        if needs_write {
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)?;
            }
            let bytes = verified_blobs.get(&file_entry.blake3_hex).unwrap();
            let tmp = target.with_extension(format!("ntcr_rst_{}.tmp", std::process::id()));
            fs::write(&tmp, bytes)?;
            if target.exists() {
                fs::remove_file(&target)?;
            }
            fs::rename(&tmp, &target)?;
            repaired += 1;
        }
    }
    Ok(repaired)
}

pub fn restore_workspace_generation(
    workspace_root: &Path,
    overlay_root: Option<&Path>,
    blobs_dir: &Path,
    manifest_path: &Path,
) -> Result<usize> {
    let raw = fs::read(manifest_path)
        .with_context(|| format!("reading workspace manifest {}", manifest_path.display()))?;
    let manifest: WorkspaceSnapshotManifest = serde_json::from_slice(&raw)?;

    if let Some(ov) = overlay_root {
        let repaired = write_verified_entries_into_dir(ov, blobs_dir, &manifest.overlay_files)?;
        let tomb_set: BTreeSet<String> = manifest.tombstones.iter().cloned().collect();
        write_overlay_tombstones(ov, &tomb_set)?;
        Ok(repaired)
    } else {
        write_verified_entries_into_dir(workspace_root, blobs_dir, &manifest.files)
    }
}

pub fn restore_workspace_snapshot(
    workspace_root: &Path,
    blobs_dir: &Path,
    manifest_path: &Path,
) -> Result<usize> {
    let raw = fs::read(manifest_path)
        .with_context(|| format!("reading workspace manifest {}", manifest_path.display()))?;
    let manifest: WorkspaceSnapshotManifest = serde_json::from_slice(&raw)?;
    write_verified_entries_into_dir(workspace_root, blobs_dir, &manifest.files)
}

pub fn commit_overlay_to_workspace(
    overlay_root: &Path,
    workspace_root: &Path,
    expected_base_digest: Option<&str>,
) -> Result<Vec<String>> {
    if let Some(exp) = expected_base_digest {
        if !exp.is_empty() {
            let cur = compute_workspace_base_digest(workspace_root)?;
            if !cur.eq_ignore_ascii_case(exp) {
                bail!(
                    "workspace base generation diverged before overlay commit ({cur} != {exp})"
                );
            }
        }
    }

    let mut committed = Vec::new();
    let tombstones = read_overlay_tombstones(overlay_root);
    for tomb_rel in &tombstones {
        let dst = workspace_root.join(tomb_rel);
        if dst.is_file() {
            fs::remove_file(&dst)?;
            committed.push(format!("-{tomb_rel}"));
        } else if dst.is_dir() {
            fs::remove_dir_all(&dst)?;
            committed.push(format!("-{tomb_rel}"));
        }
    }

    if overlay_root.exists() {
        for entry in WalkDir::new(overlay_root).min_depth(1) {
            let entry = entry?;
            if !entry.file_type().is_file() {
                continue;
            }
            let rel = entry
                .path()
                .strip_prefix(overlay_root)?
                .to_string_lossy()
                .replace('/', "\\");
            if is_tombstoned_rel(&tombstones, &rel) {
                continue;
            }
            let dst: PathBuf = workspace_root.join(&rel);
            if let Some(parent) = dst.parent() {
                fs::create_dir_all(parent)?;
            }
            let bytes = fs::read(entry.path())?;
            let tmp = dst.with_extension(format!("ntcr_cmt_{}.tmp", std::process::id()));
            fs::write(&tmp, &bytes)?;
            if dst.exists() {
                fs::remove_file(&dst)?;
            }
            fs::rename(&tmp, &dst)?;
            committed.push(rel);
        }
    }
    committed.sort();
    Ok(committed)
}

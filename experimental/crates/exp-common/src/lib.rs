use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::ffi::c_void;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use windows::Win32::Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0};
use windows::Win32::System::ProcessStatus::{
    K32QueryWorkingSetEx, PSAPI_WORKING_SET_EX_INFORMATION,
};
use windows::Win32::System::Threading::{
    GetExitCodeProcess, OpenProcess, TerminateProcess, WaitForSingleObject,
    PROCESS_QUERY_LIMITED_INFORMATION,
};

pub const CHUNK_BYTES: usize = 65536;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FidelityStatus {
    Verified,
    Unsupported,
    Incompatible,
    Failed,
    Skipped,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilityReceipt<T> {
    pub capability: String,
    pub status: FidelityStatus,
    pub source_pid: u32,
    pub source_terminated: bool,
    pub destination_pids: Vec<u32>,
    pub elapsed_ms: u64,
    pub unsupported_reasons: Vec<String>,
    pub fallbacks: Vec<String>,
    pub details: T,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChunkRef {
    pub offset: u64,
    pub len: u32,
    pub blake3: [u8; 32],
}

#[derive(Debug, Clone)]
pub struct ChunkStore {
    root: PathBuf,
}

static CHUNK_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

impl ChunkStore {
    pub fn open(root: &Path) -> Result<Self> {
        let blobs = root.join("chunks");
        fs::create_dir_all(&blobs)?;
        Ok(Self {
            root: root.to_path_buf(),
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn chunk_path(&self, digest: &[u8; 32]) -> PathBuf {
        let hex = hex_encode(digest);
        self.root.join("chunks").join(format!("{hex}.chk"))
    }

    pub fn has_chunk(&self, digest: &[u8; 32]) -> bool {
        let p = self.chunk_path(digest);
        fs::read(&p)
            .map(|b| blake3::hash(&b).as_bytes() == digest)
            .unwrap_or(false)
    }

    pub fn put_chunk(&self, bytes: &[u8]) -> Result<([u8; 32], bool)> {
        let digest = *blake3::hash(bytes).as_bytes();
        let path = self.chunk_path(&digest);
        if let Ok(existing) = fs::read(&path) {
            if existing.len() == bytes.len() && blake3::hash(&existing).as_bytes() == &digest {
                return Ok((digest, false));
            }
        }
        let seq = CHUNK_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = path.with_extension(format!("tmp_{}_{}", std::process::id(), seq));
        fs::write(&tmp, bytes)?;
        let _ = fs::remove_file(&path);
        if fs::rename(&tmp, &path).is_err() && !self.has_chunk(&digest) {
            let _ = fs::remove_file(&tmp);
            bail!("atomic chunk rename failed for {}", path.display());
        }
        let _ = fs::remove_file(&tmp);
        Ok((digest, true))
    }

    pub fn put_slice_dedup(
        &self,
        bytes: &[u8],
        parent_refs: Option<&[ChunkRef]>,
    ) -> Result<(Vec<ChunkRef>, usize, usize)> {
        let mut refs = Vec::with_capacity(bytes.len().div_ceil(CHUNK_BYTES));
        let mut written_new = 0usize;
        let mut reused = 0usize;
        for (idx, slice) in bytes.chunks(CHUNK_BYTES).enumerate() {
            let off = (idx * CHUNK_BYTES) as u64;
            let digest = *blake3::hash(slice).as_bytes();
            let same_as_parent = parent_refs
                .and_then(|pr| pr.get(idx))
                .map(|p| p.offset == off && p.len == slice.len() as u32 && p.blake3 == digest)
                .unwrap_or(false);
            if same_as_parent && self.has_chunk(&digest) {
                reused += 1;
            } else {
                let (_, newly_stored) = self.put_chunk(slice)?;
                if newly_stored {
                    written_new += 1;
                } else {
                    reused += 1;
                }
            }
            refs.push(ChunkRef {
                offset: off,
                len: slice.len() as u32,
                blake3: digest,
            });
        }
        Ok((refs, written_new, reused))
    }

    pub fn get_chunk_verified(&self, digest: &[u8; 32], expected_len: u32) -> Result<Vec<u8>> {
        let path = self.chunk_path(digest);
        let bytes =
            fs::read(&path).with_context(|| format!("missing chunk {}", path.display()))?;
        if bytes.len() != expected_len as usize {
            bail!(
                "chunk length mismatch for {}: got {}, expected {}",
                path.display(),
                bytes.len(),
                expected_len
            );
        }
        let actual = *blake3::hash(&bytes).as_bytes();
        if actual != *digest {
            bail!("chunk BLAKE3 integrity mismatch at {}", path.display());
        }
        Ok(bytes)
    }

    pub fn materialize_verified(&self, refs: &[ChunkRef], total_len: usize) -> Result<Vec<u8>> {
        let mut out = vec![0u8; total_len];
        let mut expected_off = 0usize;
        for r in refs {
            if r.offset as usize != expected_off {
                bail!(
                    "non-contiguous or out-of-order chunk layout: got offset {}, expected {}",
                    r.offset,
                    expected_off
                );
            }
            let data = self.get_chunk_verified(&r.blake3, r.len)?;
            let start = expected_off;
            let end = start
                .checked_add(data.len())
                .context("chunk range overflow")?;
            if end > out.len() {
                bail!(
                    "chunk range {}..{} exceeds allocation {}",
                    start,
                    end,
                    total_len
                );
            }
            out[start..end].copy_from_slice(&data);
            expected_off = end;
        }
        if expected_off != total_len {
            bail!(
                "incomplete chunk coverage: materialized {} of {} bytes",
                expected_off,
                total_len
            );
        }
        Ok(out)
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct WorkingSetRangeStats {
    pub queried_pages: usize,
    pub resident_pages: usize,
    pub shared_pages: usize,
    pub private_pages: usize,
    pub resident_bytes: u64,
}

pub fn query_working_set_for_range(
    h_proc: HANDLE,
    range_base: u64,
    range_len: u64,
) -> Result<WorkingSetRangeStats> {
    let page_count = (range_len as usize) / 4096;
    if page_count == 0 {
        return Ok(WorkingSetRangeStats::default());
    }
    let mut stats = WorkingSetRangeStats {
        queried_pages: page_count,
        ..Default::default()
    };
    let batch = 4096usize;
    let mut infos: Vec<PSAPI_WORKING_SET_EX_INFORMATION> =
        vec![unsafe { std::mem::zeroed() }; batch];

    let mut idx = 0usize;
    while idx < page_count {
        let n = (page_count - idx).min(batch);
        for (bi, slot) in infos[..n].iter_mut().enumerate() {
            *slot = unsafe { std::mem::zeroed() };
            slot.VirtualAddress = (range_base + ((idx + bi) as u64) * 4096) as usize as *mut c_void;
        }
        let byte_len = (n * std::mem::size_of::<PSAPI_WORKING_SET_EX_INFORMATION>()) as u32;
        let ok = unsafe {
            K32QueryWorkingSetEx(h_proc, infos.as_mut_ptr() as *mut c_void, byte_len)
        };
        if !ok.as_bool() {
            bail!("K32QueryWorkingSetEx failed");
        }
        for slot in &infos[..n] {
            let flags = unsafe { slot.VirtualAttributes.Flags };
            if (flags & 1) != 0 {
                stats.resident_pages += 1;
                if ((flags >> 15) & 1) != 0 {
                    stats.shared_pages += 1;
                } else {
                    stats.private_pages += 1;
                }
            }
        }
        idx += n;
    }
    stats.resident_bytes = (stats.resident_pages as u64) * 4096;
    Ok(stats)
}

pub fn terminate_and_confirm_dead(
    pid: u32,
    h_proc: HANDLE,
    exit_code: u32,
    timeout_ms: u32,
) -> Result<()> {
    unsafe {
        let _ = TerminateProcess(h_proc, exit_code);
        let w = WaitForSingleObject(h_proc, timeout_ms);
        if w != WAIT_OBJECT_0 {
            bail!("process {} did not terminate within {} ms", pid, timeout_ms);
        }
    }
    if let Ok(probe) = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) } {
        let mut ec = 0u32;
        let _ = unsafe { GetExitCodeProcess(probe, &mut ec) };
        let _ = unsafe { CloseHandle(probe) };
        if ec == 259 {
            bail!("process {} still reports STILL_ACTIVE after wait", pid);
        }
    }
    Ok(())
}

pub fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

pub fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

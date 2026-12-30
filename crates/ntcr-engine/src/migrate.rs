use crate::absolutize_path;
use crate::capture::{
    capture_migration_precopy_delta_in_memory, capture_migration_round0_in_memory,
    freeze_and_capture_migration_cutover_in_memory, preflight_inspect_migration_source,
};
use crate::cuda_broker::GpuWeightBroker;
use crate::handles::{reconstruct_handles_exact_ext, HandleRestoreReport};
use crate::restore::{
    build_prebuilt_resources_for_images, match_proxy_sessions_to_handles, open_inheritable_log,
    remote_range_is_free,
};
use crate::spawn::{
    spawn_suspended_cet_off, wire_entrypoint_and_resume, SpawnOptions, SuspendedChild,
};
use crate::tcp_proxy::send_proxy_control_rpc_auto;
use anyhow::{bail, Context, Result};
use ntcr_format::{
    align_up_4k, FileHeader, GpuCheckpointState, GuardSpanMeta, ImageMetadata,
    MigrationInprocShmBundle, ModuleRecord, ModuleTier, SubPageProtection, VerifiedImage,
    HEAP_ARENA_BASE, IMAGE_MAGIC, IMAGE_VERSION, PAGE_SIZE, RUNTIME_PRIVATE_BASE,
    RUNTIME_PRIVATE_END,
};
use ntcr_ipc::{
    InprocFidelityReport, ProxyControlReq, ProxyControlResp, ProxyHandoffSession,
    ENV_ALLOW_PORTABLE_CUDA, ENV_BRANCH_ID, ENV_GPU_SHARED_EXTENTS_INLINE,
    ENV_MIGRATION_ACTIVATE_EVENT, ENV_REPLAY_ORIG_WORKSPACE, ENV_RESTORE_IMAGE,
    ENV_RESTORE_READY_EVENT, ENV_RESTORE_SHM, ENV_RESTORE_SHM_LEN, ENV_RUNTIME_DLL,
    ENV_STRICT_FIDELITY, ENV_TCP_RECONNECT_INLINE, ENV_VIRTUAL_PID, ENV_WORKSPACE_ROOT,
};
use ntcr_sys::{
    inspect_local_pe_reloc_metadata, nt_ok, query_peb_address, query_teb_address,
    AlignedContext, AutoHandle, NtMapViewOfSection,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::fs;
use std::io::{Read, Write};
use std::mem::size_of;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr::{copy_nonoverlapping, null_mut};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE, WAIT_OBJECT_0};
use windows::Win32::System::Diagnostics::Debug::{WriteProcessMemory, CONTEXT};
use windows::Win32::System::Memory::{
    CreateFileMappingW, MapViewOfFile, UnmapViewOfFile, VirtualAllocEx, VirtualProtectEx,
    VirtualQueryEx, FILE_MAP_ALL_ACCESS, FILE_MAP_WRITE, MEMORY_BASIC_INFORMATION,
    MEMORY_MAPPED_VIEW_ADDRESS, MEM_COMMIT, MEM_FREE, MEM_IMAGE, MEM_RESERVE,
    PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY, PAGE_GUARD, PAGE_NOACCESS,
    PAGE_PROTECTION_FLAGS, PAGE_READONLY, PAGE_READWRITE, PAGE_WRITECOPY,
};
use windows::Win32::System::Threading::{
    CreateEventW, SetEvent, TerminateProcess, WaitForMultipleObjects,
};

const MIGRATE_WIRE_MAGIC: [u8; 8] = *b"WINCRMIG";
const MIGRATE_WIRE_VERSION: u16 = 3;
const EXTENT_SLICE_BYTES: usize = 256 * 1024;
const GPU_WIRE_SLICE_BYTES: usize = 64 * 1024;
const DIRTY_BATCH_PAGES: usize = 512;
const MAX_PREAUTH_FRAME_BYTES: usize = 4 * 1024 * 1024;
const MAX_POSTAUTH_FRAME_BYTES: usize = 32 * 1024 * 1024;
const MAX_TOTAL_STAGED_RAM_BYTES: u64 = 64 * 1024 * 1024 * 1024;
const MAX_SEALED_GPU_WIRE_BYTES: usize = 32 * 1024 * 1024 * 1024;
const MIGRATION_SHM_HEADER_BYTES: usize = 65536;
const VIEW_SHARE_INHERIT: u32 = 1;

static MIGRATE_SEQ: AtomicU64 = AtomicU64::new(1);

#[repr(C)]
struct RuntimeFunctionEntry {
    begin_address: u32,
    end_address: u32,
    unwind_data: u32,
}

#[link(name = "ntdll")]
extern "system" {
    fn RtlLookupFunctionEntry(
        ControlPc: u64,
        ImageBase: *mut u64,
        HistoryTable: *mut c_void,
    ) -> *mut RuntimeFunctionEntry;
    fn RtlVirtualUnwind(
        HandlerType: u32,
        ImageBase: u64,
        ControlPc: u64,
        FunctionEntry: *mut RuntimeFunctionEntry,
        ContextRecord: *mut CONTEXT,
        HandlerData: *mut *mut c_void,
        EstablisherFrame: *mut u64,
        ContextPointers: *mut c_void,
    ) -> *mut c_void;
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MigrationRelocSummary {
    pub substrate_modules_shifted: usize,
    pub substrate_rip_relocated: usize,
    pub substrate_return_slots_relocated: usize,
    pub gs_canaries_rekeyed: usize,
    pub iat_slots_preserved: usize,
    pub delay_iat_slots_handled: usize,
    pub export_fn_ptrs_relocated: usize,
    #[serde(default)]
    pub cross_build_exports_rebound: usize,
}

impl From<&InprocFidelityReport> for MigrationRelocSummary {
    fn from(r: &InprocFidelityReport) -> Self {
        Self {
            substrate_modules_shifted: r.substrate_modules_shifted,
            substrate_rip_relocated: r.substrate_rip_relocated,
            substrate_return_slots_relocated: r.substrate_return_slots_relocated,
            gs_canaries_rekeyed: r.gs_canaries_rekeyed,
            iat_slots_preserved: r.iat_slots_preserved,
            delay_iat_slots_handled: r.delay_iat_slots_handled,
            export_fn_ptrs_relocated: r.export_fn_ptrs_relocated,
            cross_build_exports_rebound: r.cross_build_exports_rebound,
        }
    }
}

#[derive(Debug, Clone)]
pub struct MigrateSendOptions {
    pub pid: u32,
    pub dest_addr: String,
    pub auth_token: Option<String>,
    pub max_rounds: usize,
    pub interval_ms: u64,
    pub cutover_dirty_pages: usize,
    pub tcp_proxy_ctl: Option<String>,
    pub tcp_proxy_token: Option<String>,
    pub portable_cuda_ptx: bool,
    pub simulate_substrate_shift_delta: Option<i64>,
    pub simulate_cross_build_substrates: bool,
    pub simulate_abort_before_commit: bool,
}

impl MigrateSendOptions {
    pub fn basic(pid: u32, dest_addr: String) -> Self {
        Self {
            pid,
            dest_addr,
            auth_token: None,
            max_rounds: 5,
            interval_ms: 35,
            cutover_dirty_pages: 64,
            tcp_proxy_ctl: None,
            tcp_proxy_token: None,
            portable_cuda_ptx: true,
            simulate_substrate_shift_delta: None,
            simulate_cross_build_substrates: false,
            simulate_abort_before_commit: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct MigrateRecvOptions {
    pub listen_addr: String,
    pub auth_token: Option<String>,
    pub runtime_dll: PathBuf,
    pub workspace_root: Option<PathBuf>,
    pub exe_override: Option<PathBuf>,
    pub module_dirs: Vec<PathBuf>,
    pub rebind_listen: Option<String>,
    pub strict_fidelity: bool,
    pub virtualize_pid: bool,
    pub portable_cuda_ptx: bool,
    pub stdout_log: Option<PathBuf>,
    pub stderr_log: Option<PathBuf>,
    pub force_rebase_app_modules: bool,
}

impl MigrateRecvOptions {
    pub fn basic(listen_addr: String, runtime_dll: PathBuf) -> Self {
        Self {
            listen_addr,
            auth_token: None,
            runtime_dll,
            workspace_root: None,
            exe_override: None,
            module_dirs: Vec::new(),
            rebind_listen: None,
            strict_fidelity: true,
            virtualize_pid: false,
            portable_cuda_ptx: true,
            stdout_log: None,
            stderr_log: None,
            force_rebase_app_modules: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MigrateSendReceipt {
    pub source_pid: u32,
    pub dest_pid: Option<u32>,
    pub dest_addr: String,
    pub dest_new_listen_port: Option<u16>,
    pub precopy_rounds: usize,
    pub round0_cow_bytes: u64,
    pub round0_sealed_gpu_bytes: u64,
    pub precopy_dirty_pages_sent: usize,
    pub cutover_dirty_pages_sent: usize,
    pub cutover_gpu_dtoh_bytes: u64,
    pub gpu_immutable_skipped_bytes: u64,
    pub wire_bytes_sent: u64,
    pub proxy_sessions_handed_off: usize,
    pub cutover_downtime_ms: u64,
    pub total_elapsed_ms: u64,
    pub committed: bool,
    pub aborted_cleanly: bool,
    pub relocation_summary: MigrationRelocSummary,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MigrateRecvReceipt {
    pub source_pid: u32,
    pub restored_pid: u32,
    pub precopy_rounds: usize,
    pub cow_extents_mapped: usize,
    pub cow_bytes_staged: u64,
    pub sealed_gpu_bytes_preloaded: u64,
    pub precopy_dirty_pages_applied: usize,
    pub cutover_dirty_pages_applied: usize,
    pub cuda_gpu_restored: bool,
    pub new_listen_port: Option<u16>,
    pub handle_fidelity: HandleRestoreReport,
    pub relocation_summary: MigrationRelocSummary,
    pub committed: bool,
    pub elapsed_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WireDirtyPage {
    page_va: u64,
    protect: u32,
    bytes: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WirePrivateSpan {
    base: u64,
    protect: u32,
    allocation_protect: u32,
    bytes: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WirePrivateAlloc {
    allocation_base: u64,
    reserve_size: u64,
    guard_spans: Vec<GuardSpanMeta>,
    committed_spans: Vec<WirePrivateSpan>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
enum MigrationWireMsg {
    Hello {
        auth_token: Option<String>,
        os_version: String,
        os_build: u32,
        arch: String,
        source_pid: u32,
        exe_path: String,
        exe_size: u64,
        exe_blake3: [u8; 32],
        working_dir: String,
        modules: Vec<ModuleRecord>,
        app_module_hashes: Vec<(String, [u8; 32])>,
        has_cuda: bool,
        portable_cuda_ptx: bool,
    },
    HelloAccept,
    HelloReject {
        reason: String,
    },
    ExtentDefine {
        allocation_base: u64,
        size: u64,
        extent_gen: u64,
        executable: bool,
        sub_protections: Vec<SubPageProtection>,
    },
    ExtentSlice {
        allocation_base: u64,
        offset: u64,
        bytes: Vec<u8>,
    },
    SealedGpuBegin {
        state: GpuCheckpointState,
        total_payload_len: usize,
    },
    SealedGpuSlice {
        offset: usize,
        bytes: Vec<u8>,
    },
    Round0Seal,
    Round0Ack {
        brokered_extents: Vec<(u32, [u8; 16])>,
    },
    PrecopyUnmap {
        round: usize,
        unmapped_extents: Vec<(u64, u64)>,
    },
    PrecopyDirtyBatch {
        round: usize,
        dirty_pages: Vec<WireDirtyPage>,
    },
    PrecopyRoundEnd {
        round: usize,
    },
    PrecopyAck {
        round: usize,
        applied_pages: usize,
    },
    CutoverUnmap {
        unmapped_extents: Vec<(u64, u64)>,
    },
    CutoverDirtyBatch {
        dirty_pages: Vec<WireDirtyPage>,
    },
    CutoverPrivateAllocBegin {
        alloc_idx: usize,
        allocation_base: u64,
        reserve_size: u64,
        guard_spans: Vec<GuardSpanMeta>,
        spans: Vec<(u64, u32, u32, usize)>,
    },
    CutoverPrivateSpanSlice {
        alloc_idx: usize,
        span_idx: usize,
        offset: usize,
        bytes: Vec<u8>,
    },
    CutoverImageDataBegin {
        total_len: usize,
    },
    CutoverImageDataSlice {
        offset: usize,
        bytes: Vec<u8>,
    },
    CutoverGpuMutableBegin {
        total_len: usize,
    },
    CutoverGpuMutableSlice {
        offset: usize,
        bytes: Vec<u8>,
    },
    CutoverBegin {
        metadata: ImageMetadata,
        proxy_sessions: Vec<ProxyHandoffSession>,
    },
    DestinationReady {
        dest_pid: u32,
        new_listen_port: Option<u16>,
        relocation_summary: MigrationRelocSummary,
    },
    DestinationFailed {
        reason: String,
    },
    DecisionCommit,
    DecisionAbort,
    ActivatedAck,
}

fn constant_time_eq_opt(expected: Option<&str>, got: Option<&str>) -> bool {
    let Some(exp) = expected.filter(|s| !s.is_empty()) else {
        return true;
    };
    let Some(g) = got else {
        return false;
    };
    let eb = exp.as_bytes();
    let gb = g.as_bytes();
    if eb.len() != gb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&a, &b) in eb.iter().zip(gb.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

fn write_wire_msg(stream: &mut TcpStream, msg: &MigrationWireMsg) -> Result<u64> {
    let body = bincode::serialize(msg).context("serializing migration wire message")?;
    let digest = *blake3::hash(&body).as_bytes();
    let mut hdr = [0u8; 46];
    hdr[0..8].copy_from_slice(&MIGRATE_WIRE_MAGIC);
    hdr[8..10].copy_from_slice(&MIGRATE_WIRE_VERSION.to_le_bytes());
    hdr[10..14].copy_from_slice(&(body.len() as u32).to_le_bytes());
    hdr[14..46].copy_from_slice(&digest);
    stream.write_all(&hdr)?;
    stream.write_all(&body)?;
    Ok((hdr.len() + body.len()) as u64)
}

fn read_wire_msg_bounded(stream: &mut TcpStream, max_len: usize) -> Result<MigrationWireMsg> {
    let mut hdr = [0u8; 46];
    stream
        .read_exact(&mut hdr)
        .context("reading migration wire header")?;
    if hdr[0..8] != MIGRATE_WIRE_MAGIC {
        bail!("invalid migration wire magic");
    }
    let ver = u16::from_le_bytes([hdr[8], hdr[9]]);
    if ver != MIGRATE_WIRE_VERSION {
        bail!("unsupported migration wire version {ver}");
    }
    let blen = u32::from_le_bytes([hdr[10], hdr[11], hdr[12], hdr[13]]) as usize;
    if blen == 0 || blen > max_len {
        bail!("invalid migration wire frame length {blen} (limit {max_len})");
    }
    let mut expected_digest = [0u8; 32];
    expected_digest.copy_from_slice(&hdr[14..46]);
    let mut body = Vec::new();
    body.try_reserve_exact(blen)
        .context("allocating migration wire frame buffer")?;
    body.resize(blen, 0);
    stream
        .read_exact(&mut body)
        .context("reading migration wire payload")?;
    if *blake3::hash(&body).as_bytes() != expected_digest {
        bail!("BLAKE3 integrity mismatch on migration wire frame");
    }
    bincode::deserialize(&body).context("deserializing migration wire payload")
}

fn read_wire_msg(stream: &mut TcpStream) -> Result<MigrationWireMsg> {
    read_wire_msg_bounded(stream, MAX_POSTAUTH_FRAME_BYTES)
}

fn parse_socket_addr_spec(spec: &str) -> Result<SocketAddr> {
    if let Ok(port) = spec.parse::<u16>() {
        Ok(SocketAddr::from(([127, 0, 0, 1], port)))
    } else {
        spec.parse()
            .with_context(|| format!("parsing socket address '{spec}'"))
    }
}

fn to_wide_z(s: &str) -> Vec<u16> {
    std::ffi::OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

struct StagedRamExtent {
    allocation_base: u64,
    size: u64,
    extent_gen: u64,
    executable: bool,
    section_handle: AutoHandle,
    staging_view: *mut u8,
}

impl StagedRamExtent {
    fn create(
        allocation_base: u64,
        size: u64,
        extent_gen: u64,
        executable: bool,
    ) -> Result<Self> {
        let aligned_sz = align_up_4k(size).max(4096);
        let h_sec_res = unsafe {
            CreateFileMappingW(
                INVALID_HANDLE_VALUE,
                None,
                PAGE_EXECUTE_READWRITE,
                (aligned_sz >> 32) as u32,
                (aligned_sz & 0xFFFF_FFFF) as u32,
                PCWSTR::null(),
            )
        }
        .or_else(|e| {
            if executable {
                Err(e)
            } else {
                unsafe {
                    CreateFileMappingW(
                        INVALID_HANDLE_VALUE,
                        None,
                        PAGE_READWRITE,
                        (aligned_sz >> 32) as u32,
                        (aligned_sz & 0xFFFF_FFFF) as u32,
                        PCWSTR::null(),
                    )
                }
            }
        });
        let h_sec = h_sec_res.with_context(|| {
            format!(
                "CreateFileMappingW(SEC_COMMIT) failed for staged extent 0x{:x} ({aligned_sz} bytes)",
                allocation_base
            )
        })?;
        let auto_sec = AutoHandle(h_sec);
        let mv = unsafe { MapViewOfFile(auto_sec.0, FILE_MAP_WRITE, 0, 0, aligned_sz as usize) };
        if mv.Value.is_null() {
            bail!(
                "MapViewOfFile(FILE_MAP_WRITE) failed for staged extent 0x{:x}",
                allocation_base
            );
        }
        Ok(Self {
            allocation_base,
            size: aligned_sz,
            extent_gen,
            executable,
            section_handle: auto_sec,
            staging_view: mv.Value as *mut u8,
        })
    }

    fn write_slice(&mut self, offset: u64, bytes: &[u8]) -> Result<()> {
        if self.staging_view.is_null() {
            bail!("staged extent 0x{:x} already finalized", self.allocation_base);
        }
        let end = offset
            .checked_add(bytes.len() as u64)
            .ok_or_else(|| anyhow::anyhow!("extent slice offset overflow"))?;
        if end > self.size {
            bail!(
                "extent slice 0x{:x}+0x{:x} exceeds staged extent size 0x{:x}",
                self.allocation_base,
                end,
                self.size
            );
        }
        unsafe {
            copy_nonoverlapping(
                bytes.as_ptr(),
                self.staging_view.add(offset as usize),
                bytes.len(),
            );
        }
        Ok(())
    }

    fn unmap_staging_view(&mut self) {
        if !self.staging_view.is_null() {
            unsafe {
                let _ = UnmapViewOfFile(MEMORY_MAPPED_VIEW_ADDRESS {
                    Value: self.staging_view as *mut c_void,
                });
            }
            self.staging_view = null_mut();
        }
    }
}

impl Drop for StagedRamExtent {
    fn drop(&mut self) {
        self.unmap_staging_view();
    }
}

struct HostMigrationShm {
    name: String,
    total_len: usize,
    _handle: AutoHandle,
    view: *mut u8,
}

impl HostMigrationShm {
    fn create(bundle: &MigrationInprocShmBundle) -> Result<Self> {
        let payload =
            bincode::serialize(bundle).context("serializing MigrationInprocShmBundle")?;
        let total_len = MIGRATION_SHM_HEADER_BYTES
            .checked_add(payload.len())
            .ok_or_else(|| anyhow::anyhow!("migration SHM total size overflow"))?;
        let seq = MIGRATE_SEQ.fetch_add(1, Ordering::Relaxed);
        let name = format!(r"Local\ntcr_mig_shm_{}_{}", std::process::id(), seq);
        let wide = to_wide_z(&name);
        let h_map = unsafe {
            CreateFileMappingW(
                INVALID_HANDLE_VALUE,
                None,
                PAGE_READWRITE,
                ((total_len as u64) >> 32) as u32,
                (total_len as u64 & 0xFFFF_FFFF) as u32,
                PCWSTR(wide.as_ptr()),
            )
        }
        .with_context(|| format!("CreateFileMappingW({name}) failed"))?;
        let auto_h = AutoHandle(h_map);
        let mv = unsafe { MapViewOfFile(auto_h.0, FILE_MAP_ALL_ACCESS, 0, 0, total_len) };
        if mv.Value.is_null() {
            bail!("MapViewOfFile({name}) returned null");
        }
        unsafe {
            std::ptr::write_bytes(mv.Value as *mut u8, 0, MIGRATION_SHM_HEADER_BYTES);
            copy_nonoverlapping(
                payload.as_ptr(),
                (mv.Value as *mut u8).add(MIGRATION_SHM_HEADER_BYTES),
                payload.len(),
            );
        }
        Ok(Self {
            name,
            total_len,
            _handle: auto_h,
            view: mv.Value as *mut u8,
        })
    }

    fn read_fidelity_report(&self) -> InprocFidelityReport {
        if self.view.is_null() {
            return InprocFidelityReport::default();
        }
        unsafe {
            let len = (*(self.view as *const AtomicU32)).load(Ordering::Acquire) as usize;
            if len == 0 || 8 + len > 32768 {
                return InprocFidelityReport::default();
            }
            let slice = std::slice::from_raw_parts(self.view.add(8), len);
            serde_json::from_slice(slice).unwrap_or_default()
        }
    }

    fn write_shared_gpu_specs(&self, bytes: &[u8]) -> Result<()> {
        if self.view.is_null() {
            bail!("migration SHM view is null");
        }
        if 32768 + 8 + bytes.len() > MIGRATION_SHM_HEADER_BYTES {
            bail!("shared GPU extent specs exceed migration SHM header capacity");
        }
        unsafe {
            copy_nonoverlapping(bytes.as_ptr(), self.view.add(32768 + 8), bytes.len());
            let slot = self.view.add(32768) as *const AtomicU32;
            (*slot).store(bytes.len() as u32, Ordering::Release);
        }
        Ok(())
    }
}

impl Drop for HostMigrationShm {
    fn drop(&mut self) {
        if !self.view.is_null() {
            unsafe {
                let _ = UnmapViewOfFile(MEMORY_MAPPED_VIEW_ADDRESS {
                    Value: self.view as *mut c_void,
                });
            }
            self.view = null_mut();
        }
    }
}

unsafe fn inject_synthetic_substrate_shift(
    metadata: &mut ImageMetadata,
    non_image_private_allocs: &mut [WirePrivateAlloc],
    image_data_payload: &mut [u8],
    delta: i64,
) {
    if delta == 0 {
        return;
    }
    let mut sub_exports: Vec<(u64, u64, Vec<u32>)> = Vec::new();
    for m in &mut metadata.modules {
        if m.tier != ModuleTier::Substrate || m.base == 0 || m.size == 0 {
            continue;
        }
        let live_base = m.base;
        let live_end = m.base.saturating_add(m.size);
        let exports = inspect_local_pe_reloc_metadata(live_base)
            .map(|p| p.export_fn_rvas)
            .unwrap_or_default();
        sub_exports.push((live_base, live_end, exports));
        m.base = (live_base as i64 - delta) as u64;
    }
    if sub_exports.is_empty() {
        return;
    }

    let in_live_sub = |va: u64| -> bool {
        sub_exports
            .iter()
            .any(|&(s, e, _)| va >= s.saturating_add(0x1000) && va < e)
    };
    let is_live_sub_export = |va: u64| -> bool {
        for &(s, e, ref exps) in &sub_exports {
            if va >= s && va < e {
                let rva = (va - s) as u32;
                if exps.binary_search(&rva).is_ok() {
                    return true;
                }
            }
        }
        false
    };

    for chunk in image_data_payload.chunks_exact_mut(8) {
        let v = u64::from_le_bytes(chunk.try_into().unwrap());
        if is_live_sub_export(v) {
            let shifted = (v as i64 - delta) as u64;
            chunk.copy_from_slice(&shifted.to_le_bytes());
        }
    }

    for tr in &mut metadata.threads {
        let Ok(mut ctx) = AlignedContext::from_bytes(&tr.context_bytes) else {
            continue;
        };
        let rsp0 = ctx.0.Rsp;
        let low = rsp0 & !7;
        let high = tr.stack_base;
        let mut stack_slots_to_shift: Vec<u64> = Vec::new();

        if high > low && (high - low) <= 4 * 1024 * 1024 {
            let stack_len = (high - low) as usize;
            let mut local_stack = vec![0u8; stack_len];
            let mut any_copied = false;
            for pa in non_image_private_allocs.iter() {
                for sp in &pa.committed_spans {
                    let sp_s = sp.base;
                    let sp_e = sp.base.saturating_add(sp.bytes.len() as u64);
                    let ov_s = sp_s.max(low);
                    let ov_e = sp_e.min(high);
                    if ov_e > ov_s {
                        let dst_off = (ov_s - low) as usize;
                        let src_off = (ov_s - sp_s) as usize;
                        let n = (ov_e - ov_s) as usize;
                        local_stack[dst_off..dst_off + n]
                            .copy_from_slice(&sp.bytes[src_off..src_off + n]);
                        any_copied = true;
                    }
                }
            }
            if any_copied {
                let local_base = local_stack.as_ptr() as u64;
                let mut uctx = ctx.0;
                uctx.Rsp = local_base + (rsp0 - low);
                if uctx.Rbp >= low && uctx.Rbp <= high {
                    uctx.Rbp = local_base + (uctx.Rbp - low);
                }
                let local_high = local_base + (high - low);

                for _ in 0..256 {
                    let pc = uctx.Rip;
                    let cur_rsp = uctx.Rsp;
                    if pc < 0x10000
                        || cur_rsp < local_base
                        || cur_rsp + 8 > local_high
                        || (cur_rsp & 7) != 0
                    {
                        break;
                    }
                    let mut img_base = 0u64;
                    let fn_entry = RtlLookupFunctionEntry(pc, &mut img_base, null_mut());
                    if fn_entry.is_null() {
                        let raw_ret = *(cur_rsp as *const u64);
                        if in_live_sub(raw_ret) {
                            stack_slots_to_shift.push(low + (cur_rsp - local_base));
                        }
                        uctx.Rip = raw_ret;
                        uctx.Rsp = cur_rsp + 8;
                        continue;
                    }
                    let mut hdata: *mut c_void = null_mut();
                    let mut est = 0u64;
                    let _ = RtlVirtualUnwind(
                        0,
                        img_base,
                        pc,
                        fn_entry,
                        &mut uctx,
                        &mut hdata,
                        &mut est,
                        null_mut(),
                    );
                    if uctx.Rsp >= low && uctx.Rsp <= high {
                        uctx.Rsp = local_base + (uctx.Rsp - low);
                    }
                    if uctx.Rbp >= low && uctx.Rbp <= high {
                        uctx.Rbp = local_base + (uctx.Rbp - low);
                    }
                    let next_rsp = uctx.Rsp;
                    if next_rsp <= cur_rsp || next_rsp > local_high {
                        break;
                    }
                    let raw_caller = uctx.Rip;
                    if in_live_sub(raw_caller) && next_rsp >= local_base + 8 {
                        let local_slot = next_rsp - 8;
                        if *(local_slot as *const u64) == raw_caller {
                            stack_slots_to_shift.push(low + (local_slot - local_base));
                        }
                    }
                }

                let mut root_targets: Vec<(u64, u64)> = Vec::new();
                if let Ok(k32) = windows::Win32::System::LibraryLoader::GetModuleHandleW(
                    windows::core::w!("kernel32.dll"),
                ) {
                    if let Some(p) = windows::Win32::System::LibraryLoader::GetProcAddress(
                        k32,
                        windows::core::s!("BaseThreadInitThunk"),
                    ) {
                        let s = p as usize as u64;
                        root_targets.push((s, s + 0x80));
                    }
                }
                if let Ok(nt) = windows::Win32::System::LibraryLoader::GetModuleHandleW(
                    windows::core::w!("ntdll.dll"),
                ) {
                    if let Some(p) = windows::Win32::System::LibraryLoader::GetProcAddress(
                        nt,
                        windows::core::s!("RtlUserThreadStart"),
                    ) {
                        let s = p as usize as u64;
                        root_targets.push((s, s + 0xA0));
                    }
                }
                if !root_targets.is_empty() {
                    let tail_start = stack_len.saturating_sub(0x4000) & !7;
                    let mut off = tail_start;
                    while off + 8 <= stack_len {
                        let q = u64::from_le_bytes(local_stack[off..off + 8].try_into().unwrap());
                        if root_targets.iter().any(|&(rs, re)| q >= rs && q < re) {
                            stack_slots_to_shift.push(low + off as u64);
                        }
                        off += 8;
                    }
                }
            }
        }

        stack_slots_to_shift.sort_unstable();
        stack_slots_to_shift.dedup();
        for slot_va in stack_slots_to_shift {
            for pa in non_image_private_allocs.iter_mut() {
                for sp in &mut pa.committed_spans {
                    let sp_s = sp.base;
                    let sp_e = sp.base.saturating_add(sp.bytes.len() as u64);
                    if slot_va >= sp_s && slot_va + 8 <= sp_e {
                        let rel = (slot_va - sp_s) as usize;
                        let cur_v =
                            u64::from_le_bytes(sp.bytes[rel..rel + 8].try_into().unwrap());
                        let shifted = (cur_v as i64 - delta) as u64;
                        sp.bytes[rel..rel + 8].copy_from_slice(&shifted.to_le_bytes());
                    }
                }
            }
        }

        if in_live_sub(ctx.0.Rip) {
            ctx.0.Rip = (ctx.0.Rip as i64 - delta) as u64;
        }
        let shift_reg = |reg: &mut u64| {
            if is_live_sub_export(*reg) {
                *reg = (*reg as i64 - delta) as u64;
            }
        };
        shift_reg(&mut ctx.0.Rax);
        shift_reg(&mut ctx.0.Rcx);
        shift_reg(&mut ctx.0.Rdx);
        shift_reg(&mut ctx.0.Rbx);
        shift_reg(&mut ctx.0.Rbp);
        shift_reg(&mut ctx.0.Rsi);
        shift_reg(&mut ctx.0.Rdi);
        shift_reg(&mut ctx.0.R8);
        shift_reg(&mut ctx.0.R9);
        shift_reg(&mut ctx.0.R10);
        shift_reg(&mut ctx.0.R11);
        shift_reg(&mut ctx.0.R12);
        shift_reg(&mut ctx.0.R13);
        shift_reg(&mut ctx.0.R14);
        shift_reg(&mut ctx.0.R15);
        tr.context_bytes = ctx.to_bytes();
    }
}

unsafe fn inject_synthetic_cross_build_substrates(
    metadata: &mut ImageMetadata,
    non_image_private_allocs: &mut [WirePrivateAlloc],
    image_data_payload: &mut [u8],
    final_dirty_pages: &mut [ntcr_format::DirtyPageInput],
) {
    let base_delta: i64 = 0x0000_0001_4000_0000;
    metadata.manifest.os_build = metadata.manifest.os_build.saturating_sub(200).max(19045);
    let mut exp_remap: HashMap<u64, u64> = HashMap::new();
    let mut root_thunks: Vec<(u64, u64, u64)> = Vec::new();

    for m in &mut metadata.modules {
        if m.tier != ModuleTier::Substrate || m.base == 0 || m.size == 0 {
            continue;
        }
        let live_base = m.base;
        let fake_base = (live_base as i64 - base_delta) as u64;
        m.text_blake3[0] ^= 0xFF;
        m.text_blake3[15] ^= 0xA5;
        let mut rva_jitter_by_old: HashMap<u32, u32> = HashMap::new();
        let mut cum_jitter: u32 = 0x100;
        for (rva, sname) in m.named_exports.iter_mut() {
            let old_rva = *rva;
            let jitter = *rva_jitter_by_old.entry(old_rva).or_insert_with(|| {
                cum_jitter = cum_jitter.saturating_add(0x10);
                cum_jitter
            });
            let fake_rva = old_rva.saturating_add(jitter);
            let live_va = live_base.saturating_add(old_rva as u64);
            let fake_va = fake_base.saturating_add(fake_rva as u64);
            exp_remap.insert(live_va, fake_va);
            if sname == "BaseThreadInitThunk" || sname == "RtlUserThreadStart" {
                root_thunks.push((live_va, live_va + 0xA0, fake_va));
            }
            *rva = fake_rva;
        }
        m.named_exports
            .sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        m.size = m.size.saturating_add((cum_jitter as u64).saturating_add(0x4000));
        m.base = fake_base;
    }

    if exp_remap.is_empty() {
        return;
    }

    let stack_bases: HashSet<u64> = metadata
        .threads
        .iter()
        .filter_map(|t| (t.deallocation_stack != 0).then_some(t.deallocation_stack))
        .collect();

    for chunk in image_data_payload.chunks_exact_mut(8) {
        let v = u64::from_le_bytes(chunk.try_into().unwrap());
        if let Some(&fv) = exp_remap.get(&v) {
            chunk.copy_from_slice(&fv.to_le_bytes());
        }
    }
    for dp in final_dirty_pages.iter_mut() {
        for chunk in dp.bytes.chunks_exact_mut(8) {
            let v = u64::from_le_bytes(chunk.try_into().unwrap());
            if let Some(&fv) = exp_remap.get(&v) {
                chunk.copy_from_slice(&fv.to_le_bytes());
            }
        }
    }
    for pa in non_image_private_allocs.iter_mut() {
        if stack_bases.contains(&pa.allocation_base) {
            continue;
        }
        for sp in &mut pa.committed_spans {
            for chunk in sp.bytes.chunks_exact_mut(8) {
                let v = u64::from_le_bytes(chunk.try_into().unwrap());
                if let Some(&fv) = exp_remap.get(&v) {
                    chunk.copy_from_slice(&fv.to_le_bytes());
                }
            }
        }
    }

    for tr in &mut metadata.threads {
        let Ok(mut ctx) = AlignedContext::from_bytes(&tr.context_bytes) else {
            continue;
        };
        let fix_reg = |r: &mut u64| {
            if let Some(&fv) = exp_remap.get(r) {
                *r = fv;
            }
        };
        fix_reg(&mut ctx.0.Rax);
        fix_reg(&mut ctx.0.Rcx);
        fix_reg(&mut ctx.0.Rdx);
        fix_reg(&mut ctx.0.Rbx);
        fix_reg(&mut ctx.0.Rbp);
        fix_reg(&mut ctx.0.Rsi);
        fix_reg(&mut ctx.0.Rdi);
        fix_reg(&mut ctx.0.R8);
        fix_reg(&mut ctx.0.R9);
        fix_reg(&mut ctx.0.R10);
        fix_reg(&mut ctx.0.R11);
        fix_reg(&mut ctx.0.R12);
        fix_reg(&mut ctx.0.R13);
        fix_reg(&mut ctx.0.R14);
        fix_reg(&mut ctx.0.R15);
        tr.context_bytes = ctx.to_bytes();

        if tr.stack_base > ctx.0.Rsp {
            let active_low = ctx.0.Rsp & !7;
            let tail_low = tr.stack_base.saturating_sub(0x4000).max(active_low);
            let tail_high = tr.stack_base;
            for pa in non_image_private_allocs.iter_mut() {
                for sp in &mut pa.committed_spans {
                    let sp_s = sp.base;
                    let sp_e = sp.base.saturating_add(sp.bytes.len() as u64);
                    let ov_s = sp_s.max(active_low) & !7;
                    let ov_e = sp_e.min(tail_high) & !7;
                    let mut va = ov_s;
                    while va + 8 <= ov_e {
                        let rel = (va - sp_s) as usize;
                        let q = u64::from_le_bytes(sp.bytes[rel..rel + 8].try_into().unwrap());
                        let mut matched_root = false;
                        if va >= tail_low {
                            for &(rs, re, fake_entry) in &root_thunks {
                                if q >= rs && q < re {
                                    let new_q = fake_entry + (q - rs);
                                    sp.bytes[rel..rel + 8].copy_from_slice(&new_q.to_le_bytes());
                                    matched_root = true;
                                    break;
                                }
                            }
                        }
                        if !matched_root {
                            if let Some(&fv) = exp_remap.get(&q) {
                                sp.bytes[rel..rel + 8].copy_from_slice(&fv.to_le_bytes());
                            }
                        }
                        va += 8;
                    }
                }
            }
        }
    }
}

pub fn migrate_process_live(opts: &MigrateSendOptions) -> Result<MigrateSendReceipt> {
    let t0 = Instant::now();
    let dest_sa = parse_socket_addr_spec(&opts.dest_addr)?;
    let connect_deadline = Instant::now() + Duration::from_secs(5);
    let mut stream = loop {
        match TcpStream::connect_timeout(&dest_sa, Duration::from_secs(2)) {
            Ok(s) => break s,
            Err(e)
                if e.kind() == std::io::ErrorKind::ConnectionRefused
                    && Instant::now() < connect_deadline =>
            {
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => {
                return Err(e)
                    .with_context(|| format!("connecting to migration receiver {dest_sa}"));
            }
        }
    };
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(60)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(60)));

    let mut wire_bytes: u64 = 0;

    let mut preflight = preflight_inspect_migration_source(opts.pid)?;
    if opts.simulate_cross_build_substrates {
        preflight.os_build = preflight.os_build.saturating_sub(200).max(19045);
    }
    wire_bytes += write_wire_msg(
        &mut stream,
        &MigrationWireMsg::Hello {
            auth_token: opts.auth_token.clone(),
            os_version: preflight.os_version,
            os_build: preflight.os_build,
            arch: "x86_64".into(),
            source_pid: opts.pid,
            exe_path: preflight.exe_path,
            exe_size: preflight.exe_size,
            exe_blake3: preflight.exe_blake3,
            working_dir: preflight.working_dir,
            modules: preflight.modules,
            app_module_hashes: preflight.app_module_hashes,
            has_cuda: preflight.has_cuda,
            portable_cuda_ptx: opts.portable_cuda_ptx,
        },
    )?;

    match read_wire_msg(&mut stream)? {
        MigrationWireMsg::HelloAccept => {}
        MigrationWireMsg::HelloReject { reason } => {
            bail!("migration receiver rejected preflight: {reason}");
        }
        other => bail!("unexpected migration preflight response: {other:?}"),
    }

    let mut r0 = capture_migration_round0_in_memory(opts.pid)?;
    if opts.portable_cuda_ptx {
        if let Some(ref gs) = r0.sealed_gpu_state {
            for m in &gs.modules {
                let is_ptx = !m.image_bytes.is_empty()
                    && !m.image_bytes.starts_with(b"\x7fELF")
                    && String::from_utf8_lossy(&m.image_bytes).contains(".version")
                    && String::from_utf8_lossy(&m.image_bytes).contains(".target");
                if !is_ptx {
                    bail!(
                        "CUDA module 0x{:x} is a raw device-specific ELF cubin without portable PTX",
                        m.canonical_mod
                    );
                }
            }
        }
    }

    let mut round0_cow_bytes = 0u64;
    for ext in &r0.cow_extents {
        let aligned_sz = align_up_4k(ext.bytes.len() as u64);
        wire_bytes += write_wire_msg(
            &mut stream,
            &MigrationWireMsg::ExtentDefine {
                allocation_base: ext.allocation_base,
                size: aligned_sz,
                extent_gen: ext.extent_gen,
                executable: ext.executable,
                sub_protections: ext.sub_protections.clone(),
            },
        )?;
        let mut off = 0usize;
        while off < ext.bytes.len() {
            let end = (off + EXTENT_SLICE_BYTES).min(ext.bytes.len());
            wire_bytes += write_wire_msg(
                &mut stream,
                &MigrationWireMsg::ExtentSlice {
                    allocation_base: ext.allocation_base,
                    offset: off as u64,
                    bytes: ext.bytes[off..end].to_vec(),
                },
            )?;
            off = end;
        }
        round0_cow_bytes += aligned_sz;
    }
    r0.cow_extents.clear();
    r0.cow_extents.shrink_to_fit();

    let mut round0_sealed_gpu_bytes = 0u64;
    if let Some(ref gs) = r0.sealed_gpu_state {
        wire_bytes += write_wire_msg(
            &mut stream,
            &MigrationWireMsg::SealedGpuBegin {
                state: gs.clone(),
                total_payload_len: r0.sealed_gpu_payload.len(),
            },
        )?;
        let mut off = 0usize;
        while off < r0.sealed_gpu_payload.len() {
            let end = (off + GPU_WIRE_SLICE_BYTES).min(r0.sealed_gpu_payload.len());
            wire_bytes += write_wire_msg(
                &mut stream,
                &MigrationWireMsg::SealedGpuSlice {
                    offset: off,
                    bytes: r0.sealed_gpu_payload[off..end].to_vec(),
                },
            )?;
            off = end;
        }
        round0_sealed_gpu_bytes = r0.sealed_gpu_payload.len() as u64;
    }
    r0.sealed_gpu_payload.clear();
    r0.sealed_gpu_payload.shrink_to_fit();

    wire_bytes += write_wire_msg(&mut stream, &MigrationWireMsg::Round0Seal)?;
    match read_wire_msg(&mut stream)? {
        MigrationWireMsg::Round0Ack { brokered_extents } => {
            r0.parent_gpu_hints.retain(|h| {
                brokered_extents
                    .iter()
                    .any(|&(eid, ref lin)| eid == h.extent_id && *lin == h.lineage_id)
            });
        }
        other => bail!("unexpected Round 0 ack response: {other:?}"),
    }

    let mut precopy_rounds = 0usize;
    let mut precopy_dirty_pages_sent = 0usize;
    let mut prev_dirty = usize::MAX;
    for r in 1..=opts.max_rounds {
        if opts.interval_ms > 0 {
            std::thread::sleep(Duration::from_millis(opts.interval_ms));
        }
        let delta = capture_migration_precopy_delta_in_memory(opts.pid, &mut r0.baseline)?;
        let dirty_cnt = delta.dirty_pages.len();
        if !delta.unmapped_extents.is_empty() {
            wire_bytes += write_wire_msg(
                &mut stream,
                &MigrationWireMsg::PrecopyUnmap {
                    round: r,
                    unmapped_extents: delta.unmapped_extents,
                },
            )?;
        }
        let wire_pages: Vec<WireDirtyPage> = delta
            .dirty_pages
            .into_iter()
            .map(|dp| WireDirtyPage {
                page_va: dp.page_va,
                protect: dp.protect,
                bytes: dp.bytes,
            })
            .collect();
        for batch in wire_pages.chunks(DIRTY_BATCH_PAGES) {
            wire_bytes += write_wire_msg(
                &mut stream,
                &MigrationWireMsg::PrecopyDirtyBatch {
                    round: r,
                    dirty_pages: batch.to_vec(),
                },
            )?;
        }
        wire_bytes += write_wire_msg(&mut stream, &MigrationWireMsg::PrecopyRoundEnd { round: r })?;
        match read_wire_msg(&mut stream)? {
            MigrationWireMsg::PrecopyAck { .. } => {}
            other => bail!("unexpected PrecopyAck response: {other:?}"),
        }
        precopy_rounds += 1;
        precopy_dirty_pages_sent += dirty_cnt;
        if dirty_cnt <= opts.cutover_dirty_pages || (r >= 2 && dirty_cnt * 100 >= prev_dirty * 85) {
            break;
        }
        prev_dirty = dirty_cnt;
    }

    let mut proxy_sessions: Vec<ProxyHandoffSession> = Vec::new();
    let proxy_cutover_armed = AtomicBool::new(false);
    struct ProxyAbortGuard<'a> {
        ctl: Option<&'a str>,
        tok: Option<&'a str>,
        armed: bool,
    }
    impl<'a> Drop for ProxyAbortGuard<'a> {
        fn drop(&mut self) {
            if self.armed {
                if let Some(ep) = self.ctl {
                    let _ = send_proxy_control_rpc_auto(ep, self.tok, &ProxyControlReq::AbortHandoff);
                }
                self.armed = false;
            }
        }
    }
    let mut proxy_guard = ProxyAbortGuard {
        ctl: opts.tcp_proxy_ctl.as_deref(),
        tok: opts.tcp_proxy_token.as_deref(),
        armed: false,
    };

    let t_cutover = Instant::now();
    let mut before_quiesce = || -> Result<()> {
        if let Some(ref pctl) = opts.tcp_proxy_ctl {
            let resp = send_proxy_control_rpc_auto(
                pctl,
                opts.tcp_proxy_token.as_deref(),
                &ProxyControlReq::PrepareMigrationCutover,
            )?;
            match resp {
                ProxyControlResp::HandoffReady { sessions } => {
                    proxy_sessions = sessions;
                    proxy_cutover_armed.store(true, Ordering::Release);
                }
                ProxyControlResp::Error(msg) => bail!("proxy PrepareMigrationCutover failed: {msg}"),
                other => bail!("unexpected proxy PrepareMigrationCutover response: {other:?}"),
            }
        }
        Ok(())
    };
    let mut after_suspend = || -> Result<()> {
        if proxy_cutover_armed.load(Ordering::Acquire) {
            if let Some(ref pctl) = opts.tcp_proxy_ctl {
                let dresp = send_proxy_control_rpc_auto(
                    pctl,
                    opts.tcp_proxy_token.as_deref(),
                    &ProxyControlReq::DrainPrevBackendTx,
                )?;
                if let ProxyControlResp::Error(msg) = dresp {
                    bail!("proxy DrainPrevBackendTx failed: {msg}");
                }
            }
        }
        Ok(())
    };

    let cut_capture_res = freeze_and_capture_migration_cutover_in_memory(
        opts.pid,
        &r0.baseline,
        &r0.parent_gpu_hints,
        &mut before_quiesce,
        &mut after_suspend,
    );
    proxy_guard.armed = proxy_cutover_armed.load(Ordering::Acquire);
    let (mut cut, mut frozen_guard) = cut_capture_res?;

    if !cut.metadata.unmapped_extents.is_empty() {
        wire_bytes += write_wire_msg(
            &mut stream,
            &MigrationWireMsg::CutoverUnmap {
                unmapped_extents: cut.metadata.unmapped_extents.clone(),
            },
        )?;
    }

    for new_ext in &cut.new_cow_extents {
        let aligned_sz = align_up_4k(new_ext.bytes.len() as u64);
        wire_bytes += write_wire_msg(
            &mut stream,
            &MigrationWireMsg::ExtentDefine {
                allocation_base: new_ext.allocation_base,
                size: aligned_sz,
                extent_gen: new_ext.extent_gen,
                executable: new_ext.executable,
                sub_protections: new_ext.sub_protections.clone(),
            },
        )?;
        let mut off = 0usize;
        while off < new_ext.bytes.len() {
            let end = (off + EXTENT_SLICE_BYTES).min(new_ext.bytes.len());
            wire_bytes += write_wire_msg(
                &mut stream,
                &MigrationWireMsg::ExtentSlice {
                    allocation_base: new_ext.allocation_base,
                    offset: off as u64,
                    bytes: new_ext.bytes[off..end].to_vec(),
                },
            )?;
            off = end;
        }
    }

    let cutover_dirty_pages_sent = cut.final_dirty_pages.len();
    let cutover_gpu_dtoh_bytes = cut
        .metadata
        .gpu_state
        .as_ref()
        .map(|g| g.dtoh_bytes_transferred)
        .unwrap_or(0);
    let gpu_immutable_skipped_bytes = cut
        .metadata
        .gpu_state
        .as_ref()
        .map(|g| g.immutable_bytes_skipped_dtoh)
        .unwrap_or(0);

    let mut wire_priv_allocs: Vec<WirePrivateAlloc> = cut
        .non_image_private_allocs
        .into_iter()
        .map(|pa| WirePrivateAlloc {
            allocation_base: pa.allocation_base,
            reserve_size: pa.reserve_size,
            guard_spans: pa.guard_spans,
            committed_spans: pa
                .committed_spans
                .into_iter()
                .map(|sp| WirePrivateSpan {
                    base: sp.base,
                    protect: sp.protect,
                    allocation_protect: sp.allocation_protect,
                    bytes: sp.bytes,
                })
                .collect(),
        })
        .collect();

    if let Some(delta) = opts.simulate_substrate_shift_delta {
        unsafe {
            inject_synthetic_substrate_shift(
                &mut cut.metadata,
                &mut wire_priv_allocs,
                &mut cut.image_data_payload,
                delta,
            );
        }
    }
    if opts.simulate_cross_build_substrates {
        unsafe {
            inject_synthetic_cross_build_substrates(
                &mut cut.metadata,
                &mut wire_priv_allocs,
                &mut cut.image_data_payload,
                &mut cut.final_dirty_pages,
            );
        }
    }

    let wire_final_dirty: Vec<WireDirtyPage> = cut
        .final_dirty_pages
        .into_iter()
        .map(|dp| WireDirtyPage {
            page_va: dp.page_va,
            protect: dp.protect,
            bytes: dp.bytes,
        })
        .collect();
    for batch in wire_final_dirty.chunks(DIRTY_BATCH_PAGES) {
        wire_bytes += write_wire_msg(
            &mut stream,
            &MigrationWireMsg::CutoverDirtyBatch {
                dirty_pages: batch.to_vec(),
            },
        )?;
    }

    for (alloc_idx, pa) in wire_priv_allocs.iter().enumerate() {
        let span_metas: Vec<(u64, u32, u32, usize)> = pa
            .committed_spans
            .iter()
            .map(|sp| (sp.base, sp.protect, sp.allocation_protect, sp.bytes.len()))
            .collect();
        wire_bytes += write_wire_msg(
            &mut stream,
            &MigrationWireMsg::CutoverPrivateAllocBegin {
                alloc_idx,
                allocation_base: pa.allocation_base,
                reserve_size: pa.reserve_size,
                guard_spans: pa.guard_spans.clone(),
                spans: span_metas,
            },
        )?;
        for (span_idx, sp) in pa.committed_spans.iter().enumerate() {
            let mut off = 0usize;
            while off < sp.bytes.len() {
                let end = (off + EXTENT_SLICE_BYTES).min(sp.bytes.len());
                wire_bytes += write_wire_msg(
                    &mut stream,
                    &MigrationWireMsg::CutoverPrivateSpanSlice {
                        alloc_idx,
                        span_idx,
                        offset: off,
                        bytes: sp.bytes[off..end].to_vec(),
                    },
                )?;
                off = end;
            }
        }
    }

    if !cut.image_data_payload.is_empty() {
        wire_bytes += write_wire_msg(
            &mut stream,
            &MigrationWireMsg::CutoverImageDataBegin {
                total_len: cut.image_data_payload.len(),
            },
        )?;
        let mut off = 0usize;
        while off < cut.image_data_payload.len() {
            let end = (off + EXTENT_SLICE_BYTES).min(cut.image_data_payload.len());
            wire_bytes += write_wire_msg(
                &mut stream,
                &MigrationWireMsg::CutoverImageDataSlice {
                    offset: off,
                    bytes: cut.image_data_payload[off..end].to_vec(),
                },
            )?;
            off = end;
        }
    }

    if !cut.gpu_mutable_payload.is_empty() {
        wire_bytes += write_wire_msg(
            &mut stream,
            &MigrationWireMsg::CutoverGpuMutableBegin {
                total_len: cut.gpu_mutable_payload.len(),
            },
        )?;
        let mut off = 0usize;
        while off < cut.gpu_mutable_payload.len() {
            let end = (off + EXTENT_SLICE_BYTES).min(cut.gpu_mutable_payload.len());
            wire_bytes += write_wire_msg(
                &mut stream,
                &MigrationWireMsg::CutoverGpuMutableSlice {
                    offset: off,
                    bytes: cut.gpu_mutable_payload[off..end].to_vec(),
                },
            )?;
            off = end;
        }
    }

    let proxy_sessions_count = proxy_sessions.len();
    wire_bytes += write_wire_msg(
        &mut stream,
        &MigrationWireMsg::CutoverBegin {
            metadata: cut.metadata,
            proxy_sessions,
        },
    )?;

    let (dest_pid, new_listen_port, reloc_summary) = match read_wire_msg(&mut stream)? {
        MigrationWireMsg::DestinationReady {
            dest_pid,
            new_listen_port,
            relocation_summary,
        } => (dest_pid, new_listen_port, relocation_summary),
        MigrationWireMsg::DestinationFailed { reason } => {
            if proxy_guard.armed {
                if let Some(ref pctl) = opts.tcp_proxy_ctl {
                    let _ = send_proxy_control_rpc_auto(
                        pctl,
                        opts.tcp_proxy_token.as_deref(),
                        &ProxyControlReq::AbortHandoff,
                    );
                }
                proxy_guard.armed = false;
            }
            frozen_guard.abort_and_resume();
            bail!("destination pre-activation restore failed (source rolled back cleanly): {reason}");
        }
        other => bail!("unexpected DestinationReady response: {other:?}"),
    };

    if opts.simulate_abort_before_commit {
        let _ = write_wire_msg(&mut stream, &MigrationWireMsg::DecisionAbort);
        if proxy_guard.armed {
            if let Some(ref pctl) = opts.tcp_proxy_ctl {
                let _ = send_proxy_control_rpc_auto(
                    pctl,
                    opts.tcp_proxy_token.as_deref(),
                    &ProxyControlReq::AbortHandoff,
                );
            }
            proxy_guard.armed = false;
        }
        frozen_guard.abort_and_resume();
        return Ok(MigrateSendReceipt {
            source_pid: opts.pid,
            dest_pid: None,
            dest_addr: dest_sa.to_string(),
            dest_new_listen_port: None,
            precopy_rounds,
            round0_cow_bytes,
            round0_sealed_gpu_bytes,
            precopy_dirty_pages_sent,
            cutover_dirty_pages_sent,
            cutover_gpu_dtoh_bytes,
            gpu_immutable_skipped_bytes,
            wire_bytes_sent: wire_bytes,
            proxy_sessions_handed_off: 0,
            cutover_downtime_ms: t_cutover.elapsed().as_millis() as u64,
            total_elapsed_ms: t0.elapsed().as_millis() as u64,
            committed: false,
            aborted_cleanly: true,
            relocation_summary: reloc_summary,
        });
    }

    let computed_new_target = new_listen_port.map(|p| SocketAddr::new(dest_sa.ip(), p).to_string());
    if proxy_guard.armed {
        if let Some(ref pctl) = opts.tcp_proxy_ctl {
            let vresp = send_proxy_control_rpc_auto(
                pctl,
                opts.tcp_proxy_token.as_deref(),
                &ProxyControlReq::VerifyMigrationCutoverReady {
                    new_target: computed_new_target.clone(),
                },
            );
            match vresp {
                Ok(ProxyControlResp::Ack) => {}
                Ok(ProxyControlResp::Error(msg)) => {
                    let _ = write_wire_msg(&mut stream, &MigrationWireMsg::DecisionAbort);
                    let _ = send_proxy_control_rpc_auto(
                        pctl,
                        opts.tcp_proxy_token.as_deref(),
                        &ProxyControlReq::AbortHandoff,
                    );
                    proxy_guard.armed = false;
                    frozen_guard.abort_and_resume();
                    bail!("proxy cutover readiness verification rejected (source rolled back cleanly): {msg}");
                }
                other => {
                    let _ = write_wire_msg(&mut stream, &MigrationWireMsg::DecisionAbort);
                    let _ = send_proxy_control_rpc_auto(
                        pctl,
                        opts.tcp_proxy_token.as_deref(),
                        &ProxyControlReq::AbortHandoff,
                    );
                    proxy_guard.armed = false;
                    frozen_guard.abort_and_resume();
                    bail!("unexpected proxy VerifyMigrationCutoverReady response: {other:?}");
                }
            }
        }
    }

    frozen_guard.fence_before_commit();
    wire_bytes += write_wire_msg(&mut stream, &MigrationWireMsg::DecisionCommit)?;
    match read_wire_msg(&mut stream) {
        Ok(MigrationWireMsg::ActivatedAck) => {}
        other => {
            proxy_guard.armed = false;
            bail!(
                "indeterminate commit state waiting for ActivatedAck (source left suspended to prevent dual execution): {other:?}"
            );
        }
    }

    if proxy_guard.armed {
        proxy_guard.armed = false;
        if let Some(ref pctl) = opts.tcp_proxy_ctl {
            let cresp = send_proxy_control_rpc_auto(
                pctl,
                opts.tcp_proxy_token.as_deref(),
                &ProxyControlReq::CommitMigrationCutover {
                    new_target: computed_new_target,
                },
            )?;
            if let ProxyControlResp::Error(msg) = cresp {
                bail!("proxy CommitMigrationCutover failed after destination activation: {msg}");
            }
        }
    }
    let cutover_downtime_ms = t_cutover.elapsed().as_millis() as u64;
    frozen_guard.commit_and_retire()?;

    Ok(MigrateSendReceipt {
        source_pid: opts.pid,
        dest_pid: Some(dest_pid),
        dest_addr: dest_sa.to_string(),
        dest_new_listen_port: new_listen_port,
        precopy_rounds,
        round0_cow_bytes,
        round0_sealed_gpu_bytes,
        precopy_dirty_pages_sent,
        cutover_dirty_pages_sent,
        cutover_gpu_dtoh_bytes,
        gpu_immutable_skipped_bytes,
        wire_bytes_sent: wire_bytes,
        proxy_sessions_handed_off: proxy_sessions_count,
        cutover_downtime_ms,
        total_elapsed_ms: t0.elapsed().as_millis() as u64,
        committed: true,
        aborted_cleanly: false,
        relocation_summary: reloc_summary,
    })
}

fn resolve_destination_exe_and_modules(
    opts: &MigrateRecvOptions,
    orig_exe_path: &str,
    expected_exe_size: u64,
    expected_exe_blake3: &[u8; 32],
    modules: &[ModuleRecord],
    app_module_hashes: &[(String, [u8; 32])],
) -> Result<(PathBuf, Vec<(String, String)>)> {
    let cand_exe = match &opts.exe_override {
        Some(p) => absolutize_path(p)?,
        None => {
            let orig = Path::new(orig_exe_path);
            if orig.exists() {
                absolutize_path(orig)?
            } else if let (Some(ws), Some(fname)) = (&opts.workspace_root, orig.file_name()) {
                let in_ws = ws.join(fname);
                if in_ws.exists() {
                    absolutize_path(&in_ws)?
                } else {
                    bail!(
                        "migration target executable not found on destination: {}",
                        orig_exe_path
                    );
                }
            } else {
                bail!(
                    "migration target executable not found on destination: {}",
                    orig_exe_path
                );
            }
        }
    };
    let exe_bytes = fs::read(&cand_exe)
        .with_context(|| format!("reading destination executable {}", cand_exe.display()))?;
    if exe_bytes.len() as u64 != expected_exe_size {
        bail!(
            "destination executable size mismatch for {}: {} != {}",
            cand_exe.display(),
            exe_bytes.len(),
            expected_exe_size
        );
    }
    if *blake3::hash(&exe_bytes).as_bytes() != *expected_exe_blake3 {
        bail!(
            "destination executable BLAKE3 mismatch for {}",
            cand_exe.display()
        );
    }

    let mut search_dirs: Vec<PathBuf> = Vec::new();
    if let Some(p) = cand_exe.parent() {
        search_dirs.push(p.to_path_buf());
    }
    if let Some(ref ws) = opts.workspace_root {
        search_dirs.push(ws.clone());
    }
    for md in &opts.module_dirs {
        search_dirs.push(md.clone());
    }

    let mut overrides: Vec<(String, String)> = Vec::new();
    for m in modules {
        if m.tier != ModuleTier::RuntimeOrApp {
            continue;
        }
        let orig_p = Path::new(&m.full_path);
        let mut resolved: Option<PathBuf> = None;
        if opts.module_dirs.is_empty() && orig_p.exists() {
            resolved = Some(absolutize_path(orig_p)?);
        } else {
            for dir in &search_dirs {
                let cand = dir.join(&m.basename_lower);
                if cand.exists() {
                    resolved = Some(absolutize_path(&cand)?);
                    break;
                }
                if let Some(orig_name) = orig_p.file_name() {
                    let cand2 = dir.join(orig_name);
                    if cand2.exists() {
                        resolved = Some(absolutize_path(&cand2)?);
                        break;
                    }
                }
            }
            if resolved.is_none() && orig_p.exists() {
                resolved = Some(absolutize_path(orig_p)?);
            }
        }
        let Some(found) = resolved else {
            bail!(
                "required application module '{}' not found on destination",
                m.full_path
            );
        };
        let found_bytes = fs::read(&found)
            .with_context(|| format!("reading destination application module {}", found.display()))?;
        if m.file_size > 0 && found_bytes.len() as u64 != m.file_size {
            bail!(
                "destination application module size mismatch for {}: {} != {}",
                found.display(),
                found_bytes.len(),
                m.file_size
            );
        }
        if let Some((_, exp_digest)) = app_module_hashes
            .iter()
            .find(|(bname, _)| bname == &m.basename_lower)
        {
            if *blake3::hash(&found_bytes).as_bytes() != *exp_digest {
                bail!(
                    "destination application module BLAKE3 mismatch for {}",
                    found.display()
                );
            }
        }
        overrides.push((m.basename_lower.clone(), found.display().to_string()));
    }

    Ok((cand_exe, overrides))
}

fn migrated_child_ranges_collide(
    child: &SuspendedChild,
    staged_extents: &HashMap<u64, StagedRamExtent>,
    metadata: &ImageMetadata,
    non_image_private_allocs: &[WirePrivateAlloc],
    force_rebase_app_modules: bool,
    allow_image_rebase_on_overlap: bool,
) -> bool {
    let peb = query_peb_address(child.h_process).unwrap_or(0);
    let teb = query_teb_address(child.h_thread).unwrap_or(0);
    let mut initial_ranges: Vec<(u64, u64)> = Vec::new();
    if peb != 0 {
        initial_ranges.push((peb, peb + 0x2000));
    }
    if teb != 0 {
        initial_ranges.push((teb, teb + 0x3000));
        if let Ok(dealloc) = ntcr_sys::read_remote_u64(child.h_process, teb + 0x1478) {
            if let Ok(sbase) = ntcr_sys::read_remote_u64(child.h_process, teb + 0x08) {
                if dealloc != 0 && sbase > dealloc {
                    initial_ranges.push((dealloc, sbase));
                }
            }
        }
    }
    let overlaps = |a_s: u64, a_e: u64| -> bool {
        initial_ranges
            .iter()
            .any(|&(b_s, b_e)| a_s < b_e && b_s < a_e)
    };
    if overlaps(RUNTIME_PRIVATE_BASE, RUNTIME_PRIVATE_END)
        || overlaps(HEAP_ARENA_BASE, HEAP_ARENA_BASE + 0x10000)
    {
        return true;
    }
    for (&ebase, ext) in staged_extents {
        if overlaps(ebase, ebase + ext.size) || !remote_range_is_free(child.h_process, ebase, ext.size)
        {
            return true;
        }
    }
    for pa in non_image_private_allocs {
        let max_end = pa
            .committed_spans
            .iter()
            .map(|s| s.base.saturating_add(s.bytes.len() as u64))
            .max()
            .unwrap_or(pa.allocation_base + pa.reserve_size);
        let eff_res = pa
            .reserve_size
            .max(max_end.saturating_sub(pa.allocation_base));
        if overlaps(pa.allocation_base, pa.allocation_base + eff_res)
            || !remote_range_is_free(child.h_process, pa.allocation_base, eff_res)
        {
            return true;
        }
    }
    for sv in &metadata.shared_section_views {
        if sv.view_base != 0
            && sv.view_size != 0
            && (overlaps(sv.view_base, sv.view_base + sv.view_size)
                || !remote_range_is_free(child.h_process, sv.view_base, sv.view_size))
        {
            return true;
        }
    }
    if let Some(ref gs) = metadata.gpu_state {
        for ext in &gs.extents {
            if ext.dptr != 0
                && ext.size != 0
                && (overlaps(ext.dptr, ext.dptr + ext.size)
                    || !remote_range_is_free(child.h_process, ext.dptr, ext.size))
            {
                return true;
            }
        }
    }
    if !force_rebase_app_modules && !allow_image_rebase_on_overlap {
        for m in &metadata.modules {
            if m.tier == ModuleTier::RuntimeOrApp && m.base != 0 && m.size != 0 {
                if overlaps(m.base, m.base + m.size) {
                    return true;
                }
                if !remote_range_is_free(child.h_process, m.base, m.size) {
                    let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
                    let got = unsafe {
                        VirtualQueryEx(
                            child.h_process,
                            Some(m.base as usize as *const c_void),
                            &mut mbi,
                            size_of::<MEMORY_BASIC_INFORMATION>(),
                        )
                    };
                    if got == 0 || mbi.Type != MEM_IMAGE || (mbi.AllocationBase as u64) != m.base {
                        return true;
                    }
                }
            }
        }
    }
    for h in &metadata.handles {
        if !matches!(h.detail, ntcr_format::HandleDetail::StdStream { .. })
            && h.handle_value != 0
            && crate::handles::remote_slot_blocks_restore(child.h_process, h.handle_value)
        {
            return true;
        }
    }
    false
}

fn handle_incoming_migration_stream(
    mut stream: TcpStream,
    opts: &MigrateRecvOptions,
) -> Result<MigrateRecvReceipt> {
    let t0 = Instant::now();
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(60)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(60)));

    let abs_dll = absolutize_path(&opts.runtime_dll)?;

    let (source_pid, resolved_exe, module_overrides, allow_portable_cuda) =
        match read_wire_msg_bounded(&mut stream, MAX_PREAUTH_FRAME_BYTES)? {
            MigrationWireMsg::Hello {
                auth_token,
                os_build,
                arch,
                source_pid,
                exe_path,
                exe_size,
                exe_blake3,
                modules,
                app_module_hashes,
                portable_cuda_ptx,
                ..
            } => {
                if !constant_time_eq_opt(opts.auth_token.as_deref(), auth_token.as_deref()) {
                    let _ = write_wire_msg(
                        &mut stream,
                        &MigrationWireMsg::HelloReject {
                            reason: "migration auth token rejected".into(),
                        },
                    );
                    bail!("rejected incoming migration: invalid auth token");
                }
                if arch != "x86_64" {
                    let _ = write_wire_msg(
                        &mut stream,
                        &MigrationWireMsg::HelloReject {
                            reason: format!("unsupported architecture {arch}"),
                        },
                    );
                    bail!("unsupported architecture {arch}");
                }
                let (_, host_build) = ntcr_sys::query_os_version();
                if os_build != 0
                    && host_build != 0
                    && os_build != host_build
                    && !modules.iter().any(|m| m.tier == ModuleTier::AgentRuntime)
                {
                    let reason = format!(
                        "cross-build live migration requires a WinCR-launched source (source build {os_build} != receiver build {host_build})"
                    );
                    let _ = write_wire_msg(
                        &mut stream,
                        &MigrationWireMsg::HelloReject {
                            reason: reason.clone(),
                        },
                    );
                    bail!("{reason}");
                }
                match resolve_destination_exe_and_modules(
                    opts,
                    &exe_path,
                    exe_size,
                    &exe_blake3,
                    &modules,
                    &app_module_hashes,
                ) {
                    Ok((exe_p, ovs)) => {
                        let _ = write_wire_msg(&mut stream, &MigrationWireMsg::HelloAccept)?;
                        (
                            source_pid,
                            exe_p,
                            ovs,
                            opts.portable_cuda_ptx && portable_cuda_ptx,
                        )
                    }
                    Err(e) => {
                        let _ = write_wire_msg(
                            &mut stream,
                            &MigrationWireMsg::HelloReject {
                                reason: e.to_string(),
                            },
                        );
                        return Err(e);
                    }
                }
            }
            other => bail!("expected MigrationWireMsg::Hello, got {other:?}"),
        };

    let mut staged_extents: HashMap<u64, StagedRamExtent> = HashMap::new();
    let mut cow_bytes_staged = 0u64;
    let mut sealed_gpu_state_opt: Option<GpuCheckpointState> = None;
    let mut sealed_gpu_buf: Vec<u8> = Vec::new();

    loop {
        match read_wire_msg(&mut stream)? {
            MigrationWireMsg::ExtentDefine {
                allocation_base,
                size,
                extent_gen,
                executable,
                ..
            } => {
                let next_total = cow_bytes_staged
                    .checked_add(align_up_4k(size).max(4096))
                    .ok_or_else(|| anyhow::anyhow!("staged RAM total size overflow"))?;
                if next_total > MAX_TOTAL_STAGED_RAM_BYTES {
                    bail!("incoming staged RAM exceeds destination staging limit");
                }
                let staged =
                    StagedRamExtent::create(allocation_base, size, extent_gen, executable)?;
                cow_bytes_staged = next_total;
                staged_extents.insert(allocation_base, staged);
            }
            MigrationWireMsg::ExtentSlice {
                allocation_base,
                offset,
                bytes,
            } => {
                let Some(ext) = staged_extents.get_mut(&allocation_base) else {
                    bail!("received ExtentSlice for unknown base 0x{:x}", allocation_base);
                };
                ext.write_slice(offset, &bytes)?;
            }
            MigrationWireMsg::SealedGpuBegin {
                state,
                total_payload_len,
            } => {
                if total_payload_len > MAX_SEALED_GPU_WIRE_BYTES {
                    bail!("incoming sealed GPU payload exceeds destination limit");
                }
                sealed_gpu_buf = Vec::new();
                sealed_gpu_buf
                    .try_reserve_exact(total_payload_len)
                    .context("allocating sealed GPU staging buffer")?;
                sealed_gpu_buf.resize(total_payload_len, 0);
                sealed_gpu_state_opt = Some(state);
            }
            MigrationWireMsg::SealedGpuSlice { offset, bytes } => {
                let end = offset
                    .checked_add(bytes.len())
                    .ok_or_else(|| anyhow::anyhow!("sealed GPU slice overflow"))?;
                if end > sealed_gpu_buf.len() {
                    bail!("sealed GPU slice exceeds declared payload size");
                }
                sealed_gpu_buf[offset..end].copy_from_slice(&bytes);
            }
            MigrationWireMsg::Round0Seal => break,
            other => bail!("unexpected wire frame during Round 0: {other:?}"),
        }
    }

    let gpu_broker = if let Some(ref sgs) = sealed_gpu_state_opt {
        GpuWeightBroker::try_from_in_memory_sealed(sgs, &sealed_gpu_buf, allow_portable_cuda)?
    } else {
        None
    };
    let sealed_gpu_bytes_preloaded = gpu_broker
        .as_ref()
        .map(|b| b.shared_weights_bytes)
        .unwrap_or(0);
    let brokered_extents = gpu_broker
        .as_ref()
        .map(|b| b.brokered_extent_lineages())
        .unwrap_or_default();
    sealed_gpu_buf.clear();
    sealed_gpu_buf.shrink_to_fit();

    write_wire_msg(
        &mut stream,
        &MigrationWireMsg::Round0Ack { brokered_extents },
    )?;

    let mut precopy_rounds = 0usize;
    let mut precopy_dirty_pages_applied = 0usize;
    let mut round_applied_acc = 0usize;
    let mut cutover_dirty_pages_applied = 0usize;
    let mut non_image_private_allocs: Vec<WirePrivateAlloc> = Vec::new();
    let mut image_data_payload: Vec<u8> = Vec::new();
    let mut gpu_mutable_payload: Vec<u8> = Vec::new();
    let mut cutover_meta_opt: Option<(ImageMetadata, Vec<ProxyHandoffSession>)> = None;

    while cutover_meta_opt.is_none() {
        match read_wire_msg(&mut stream)? {
            MigrationWireMsg::PrecopyUnmap {
                unmapped_extents, ..
            } => {
                for (ubase, _) in unmapped_extents {
                    if let Some(removed) = staged_extents.remove(&ubase) {
                        cow_bytes_staged = cow_bytes_staged.saturating_sub(removed.size);
                    }
                }
            }
            MigrationWireMsg::PrecopyDirtyBatch { dirty_pages, .. } => {
                for dp in &dirty_pages {
                    if dp.bytes.len() != PAGE_SIZE as usize {
                        bail!("invalid dirty page byte length {}", dp.bytes.len());
                    }
                    let mut owner_base = None;
                    for (&ebase, ext) in &staged_extents {
                        if dp.page_va >= ebase && dp.page_va + PAGE_SIZE <= ebase + ext.size {
                            owner_base = Some(ebase);
                            break;
                        }
                    }
                    let Some(eb) = owner_base else {
                        bail!(
                            "pre-copy dirty page 0x{:x} has no matching staged extent owner",
                            dp.page_va
                        );
                    };
                    if let Some(ext) = staged_extents.get_mut(&eb) {
                        ext.write_slice(dp.page_va - eb, &dp.bytes)?;
                        round_applied_acc += 1;
                    }
                }
            }
            MigrationWireMsg::PrecopyRoundEnd { round } => {
                precopy_rounds += 1;
                precopy_dirty_pages_applied += round_applied_acc;
                let applied = round_applied_acc;
                round_applied_acc = 0;
                write_wire_msg(
                    &mut stream,
                    &MigrationWireMsg::PrecopyAck {
                        round,
                        applied_pages: applied,
                    },
                )?;
            }
            MigrationWireMsg::CutoverUnmap { unmapped_extents } => {
                for (ubase, _) in unmapped_extents {
                    if let Some(removed) = staged_extents.remove(&ubase) {
                        cow_bytes_staged = cow_bytes_staged.saturating_sub(removed.size);
                    }
                }
            }
            MigrationWireMsg::ExtentDefine {
                allocation_base,
                size,
                extent_gen,
                executable,
                ..
            } => {
                if let Some(prev) = staged_extents.remove(&allocation_base) {
                    cow_bytes_staged = cow_bytes_staged.saturating_sub(prev.size);
                }
                let next_total = cow_bytes_staged
                    .checked_add(align_up_4k(size).max(4096))
                    .ok_or_else(|| anyhow::anyhow!("staged RAM total size overflow"))?;
                if next_total > MAX_TOTAL_STAGED_RAM_BYTES {
                    bail!("incoming cutover staged RAM exceeds destination limit");
                }
                let staged =
                    StagedRamExtent::create(allocation_base, size, extent_gen, executable)?;
                cow_bytes_staged = next_total;
                staged_extents.insert(allocation_base, staged);
            }
            MigrationWireMsg::ExtentSlice {
                allocation_base,
                offset,
                bytes,
            } => {
                let Some(ext) = staged_extents.get_mut(&allocation_base) else {
                    bail!(
                        "received cutover ExtentSlice for unknown base 0x{:x}",
                        allocation_base
                    );
                };
                ext.write_slice(offset, &bytes)?;
            }
            MigrationWireMsg::CutoverDirtyBatch { dirty_pages } => {
                for dp in &dirty_pages {
                    if dp.bytes.len() != PAGE_SIZE as usize {
                        bail!("invalid cutover dirty page size {}", dp.bytes.len());
                    }
                    let mut owner_base = None;
                    for (&ebase, ext) in &staged_extents {
                        if dp.page_va >= ebase && dp.page_va + PAGE_SIZE <= ebase + ext.size {
                            owner_base = Some(ebase);
                            break;
                        }
                    }
                    let Some(eb) = owner_base else {
                        bail!(
                            "cutover dirty page 0x{:x} has no matching staged extent owner",
                            dp.page_va
                        );
                    };
                    if let Some(ext) = staged_extents.get_mut(&eb) {
                        ext.write_slice(dp.page_va - eb, &dp.bytes)?;
                        cutover_dirty_pages_applied += 1;
                    }
                }
            }
            MigrationWireMsg::CutoverPrivateAllocBegin {
                alloc_idx,
                allocation_base,
                reserve_size,
                guard_spans,
                spans,
            } => {
                if alloc_idx != non_image_private_allocs.len() {
                    bail!("out-of-order CutoverPrivateAllocBegin index {alloc_idx}");
                }
                let mut committed_spans = Vec::with_capacity(spans.len());
                for &(base, protect, allocation_protect, slen) in &spans {
                    if slen > 2 * 1024 * 1024 * 1024 {
                        bail!("excessive cutover private span size {slen}");
                    }
                    let mut buf = Vec::new();
                    buf.try_reserve_exact(slen)
                        .context("allocating cutover private span")?;
                    buf.resize(slen, 0);
                    committed_spans.push(WirePrivateSpan {
                        base,
                        protect,
                        allocation_protect,
                        bytes: buf,
                    });
                }
                non_image_private_allocs.push(WirePrivateAlloc {
                    allocation_base,
                    reserve_size,
                    guard_spans,
                    committed_spans,
                });
            }
            MigrationWireMsg::CutoverPrivateSpanSlice {
                alloc_idx,
                span_idx,
                offset,
                bytes,
            } => {
                let sp = non_image_private_allocs
                    .get_mut(alloc_idx)
                    .and_then(|pa| pa.committed_spans.get_mut(span_idx))
                    .ok_or_else(|| anyhow::anyhow!("invalid cutover private span index"))?;
                let end = offset
                    .checked_add(bytes.len())
                    .ok_or_else(|| anyhow::anyhow!("private span slice overflow"))?;
                if end > sp.bytes.len() {
                    bail!("private span slice exceeds declared span size");
                }
                sp.bytes[offset..end].copy_from_slice(&bytes);
            }
            MigrationWireMsg::CutoverImageDataBegin { total_len } => {
                if total_len > 2 * 1024 * 1024 * 1024 {
                    bail!("excessive cutover image data size {total_len}");
                }
                image_data_payload = Vec::new();
                image_data_payload
                    .try_reserve_exact(total_len)
                    .context("allocating cutover image data buffer")?;
                image_data_payload.resize(total_len, 0);
            }
            MigrationWireMsg::CutoverImageDataSlice { offset, bytes } => {
                let end = offset
                    .checked_add(bytes.len())
                    .ok_or_else(|| anyhow::anyhow!("image data slice overflow"))?;
                if end > image_data_payload.len() {
                    bail!("image data slice exceeds declared total size");
                }
                image_data_payload[offset..end].copy_from_slice(&bytes);
            }
            MigrationWireMsg::CutoverGpuMutableBegin { total_len } => {
                if total_len > MAX_SEALED_GPU_WIRE_BYTES {
                    bail!("excessive cutover mutable GPU payload size {total_len}");
                }
                gpu_mutable_payload = Vec::new();
                gpu_mutable_payload
                    .try_reserve_exact(total_len)
                    .context("allocating cutover mutable GPU buffer")?;
                gpu_mutable_payload.resize(total_len, 0);
            }
            MigrationWireMsg::CutoverGpuMutableSlice { offset, bytes } => {
                let end = offset
                    .checked_add(bytes.len())
                    .ok_or_else(|| anyhow::anyhow!("mutable GPU slice overflow"))?;
                if end > gpu_mutable_payload.len() {
                    bail!("mutable GPU slice exceeds declared total size");
                }
                gpu_mutable_payload[offset..end].copy_from_slice(&bytes);
            }
            MigrationWireMsg::CutoverBegin {
                metadata,
                proxy_sessions,
            } => {
                cutover_meta_opt = Some((metadata, proxy_sessions));
            }
            other => bail!("unexpected wire frame before cutover: {other:?}"),
        }
    }

    let (mut metadata, proxy_sessions) = cutover_meta_opt.unwrap();

    for cm in &mut metadata.cow_extents {
        let has_exec_upd = metadata.protection_updates.iter().any(|&(b, sz, p)| {
            b >= cm.allocation_base
                && b.saturating_add(sz) <= cm.allocation_base.saturating_add(cm.size)
                && (p & 0xF0) != 0
        }) || cm.sub_protections.iter().any(|sp| (sp.protect & 0xF0) != 0);
        if has_exec_upd {
            cm.executable = true;
            if let Some(st) = staged_extents.get_mut(&cm.allocation_base) {
                st.executable = true;
            }
        }
    }

    if staged_extents.len() != metadata.cow_extents.len() {
        bail!(
            "destination staged RAM inventory count {} does not match frozen manifest count {}",
            staged_extents.len(),
            metadata.cow_extents.len()
        );
    }
    for cm in &metadata.cow_extents {
        let Some(st) = staged_extents.get(&cm.allocation_base) else {
            bail!(
                "missing staged RAM extent 0x{:x} required by frozen manifest",
                cm.allocation_base
            );
        };
        if st.size != align_up_4k(cm.size).max(4096) || st.extent_gen != cm.extent_gen {
            bail!(
                "staged RAM extent 0x{:x} metadata mismatch (size 0x{:x} vs 0x{:x}, gen {} vs {})",
                cm.allocation_base,
                st.size,
                cm.size,
                st.extent_gen,
                cm.extent_gen
            );
        }
    }

    for ext in staged_extents.values_mut() {
        ext.unmap_staging_view();
    }

    let prepare_res = (|| -> Result<(
        SuspendedChild,
        AutoHandle,
        HostMigrationShm,
        HandleRestoreReport,
        InprocFidelityReport,
        Option<u16>,
    )> {
        let abs_ws = match &opts.workspace_root {
            Some(ws) => {
                fs::create_dir_all(ws)?;
                Some(absolutize_path(ws)?)
            }
            None => None,
        };
        let orig_wd = metadata.manifest.working_dir.clone();
        let replay_orig_ws = match &abs_ws {
            Some(ws)
                if !orig_wd.trim().is_empty()
                    && !ws.display().to_string().eq_ignore_ascii_case(&orig_wd) =>
            {
                Some(PathBuf::from(&orig_wd))
            }
            _ => None,
        };

        let resolved_exe_str = resolved_exe.display().to_string();
        metadata.manifest.exe_path = resolved_exe_str.clone();

        let tcp_directives = match_proxy_sessions_to_handles(&proxy_sessions, &metadata.handles);
        let tcp_inline_json = if tcp_directives.is_empty() {
            None
        } else {
            Some(String::from_utf8(serde_json::to_vec(&tcp_directives)?)?)
        };

        let seq = MIGRATE_SEQ.fetch_add(1, Ordering::Relaxed);
        let ready_event_name = format!(r"Local\ntcr_mig_rdy_{}_{}", std::process::id(), seq);
        let ready_wide = to_wide_z(&ready_event_name);
        let ready_event = AutoHandle(unsafe {
            CreateEventW(None, true, false, PCWSTR(ready_wide.as_ptr()))
                .context("CreateEventW(ready_event)")?
        });

        let activate_event_name = format!(r"Local\ntcr_mig_act_{}_{}", std::process::id(), seq);
        let activate_wide = to_wide_z(&activate_event_name);
        let activate_event = AutoHandle(unsafe {
            CreateEventW(None, true, false, PCWSTR(activate_wide.as_ptr()))
                .context("CreateEventW(activate_event)")?
        });

        let cuda_present = metadata.gpu_state.is_some();
        let shm_bundle = MigrationInprocShmBundle {
            metadata: metadata.clone(),
            private_image_payload: image_data_payload,
            gpu_mutable_payload,
            module_path_overrides: module_overrides,
            rebind_listen_ip: opts.rebind_listen.clone(),
        };
        let host_shm = HostMigrationShm::create(&shm_bundle)?;

        let build_env = || -> Vec<(String, String)> {
            let mut merged_env = metadata.manifest.environment_block.clone();
            merged_env.retain(|(k, _)| {
                !k.eq_ignore_ascii_case(ENV_RESTORE_IMAGE)
                    && !k.eq_ignore_ascii_case(ENV_RESTORE_SHM)
                    && !k.eq_ignore_ascii_case(ENV_RESTORE_SHM_LEN)
                    && !k.eq_ignore_ascii_case(ENV_RESTORE_READY_EVENT)
                    && !k.eq_ignore_ascii_case(ENV_MIGRATION_ACTIVATE_EVENT)
                    && !k.eq_ignore_ascii_case(ENV_RUNTIME_DLL)
                    && !k.eq_ignore_ascii_case(ENV_BRANCH_ID)
                    && !k.eq_ignore_ascii_case(ENV_WORKSPACE_ROOT)
                    && !k.eq_ignore_ascii_case(ENV_REPLAY_ORIG_WORKSPACE)
                    && !k.eq_ignore_ascii_case(ENV_STRICT_FIDELITY)
                    && !k.eq_ignore_ascii_case(ENV_VIRTUAL_PID)
                    && !k.eq_ignore_ascii_case(ENV_TCP_RECONNECT_INLINE)
                    && !k.eq_ignore_ascii_case(ENV_GPU_SHARED_EXTENTS_INLINE)
                    && !k.eq_ignore_ascii_case(ENV_ALLOW_PORTABLE_CUDA)
            });
            merged_env.push((ENV_RESTORE_SHM.into(), host_shm.name.clone()));
            merged_env.push((ENV_RESTORE_SHM_LEN.into(), host_shm.total_len.to_string()));
            merged_env.push((ENV_RESTORE_READY_EVENT.into(), ready_event_name.clone()));
            merged_env.push((
                ENV_MIGRATION_ACTIVATE_EVENT.into(),
                activate_event_name.clone(),
            ));
            merged_env.push((ENV_RUNTIME_DLL.into(), abs_dll.display().to_string()));
            merged_env.push((ENV_BRANCH_ID.into(), "migrated".into()));
            if opts.strict_fidelity {
                merged_env.push((ENV_STRICT_FIDELITY.into(), "1".into()));
            }
            if opts.virtualize_pid {
                merged_env.push((
                    ENV_VIRTUAL_PID.into(),
                    metadata.manifest.original_pid.to_string(),
                ));
            }
            if allow_portable_cuda && cuda_present {
                merged_env.push((ENV_ALLOW_PORTABLE_CUDA.into(), "1".into()));
            }
            if let Some(ref tj) = tcp_inline_json {
                merged_env.push((ENV_TCP_RECONNECT_INLINE.into(), tj.clone()));
            }
            if let Some(ref ws) = abs_ws {
                merged_env.push((ENV_WORKSPACE_ROOT.into(), ws.display().to_string()));
            }
            if let Some(ref orig_w) = replay_orig_ws {
                merged_env.push((
                    ENV_REPLAY_ORIG_WORKSPACE.into(),
                    orig_w.display().to_string(),
                ));
            }
            merged_env
        };

        let stdout_file = match &opts.stdout_log {
            Some(p) => Some(open_inheritable_log(p)?),
            None => None,
        };
        let stderr_file = match (&opts.stderr_log, &opts.stdout_log) {
            (Some(ep), Some(op)) if ep == op => None,
            (Some(ep), _) => Some(open_inheritable_log(ep)?),
            (None, _) => None,
        };

        let cmdline = if metadata.manifest.command_line.is_empty() {
            format!("\"{resolved_exe_str}\"")
        } else {
            metadata.manifest.command_line.clone()
        };
        let effective_wd = match &abs_ws {
            Some(ws) => ws.display().to_string(),
            None => metadata.manifest.working_dir.clone(),
        };

        let spawn_opts = SpawnOptions {
            exe_path: resolved_exe_str,
            command_line: cmdline,
            working_dir: Some(effective_wd),
            env_vars: build_env(),
            stdin_handle: None,
            stdout_handle: stdout_file.as_ref().map(|h| h.0),
            stderr_handle: stderr_file
                .as_ref()
                .map(|h| h.0)
                .or_else(|| stdout_file.as_ref().map(|h| h.0)),
        };

        let mut chosen_child: Option<SuspendedChild> = None;
        for attempt in 0..16 {
            let cand = spawn_suspended_cet_off(&spawn_opts, true)?;
            if !migrated_child_ranges_collide(
                &cand,
                &staged_extents,
                &metadata,
                &non_image_private_allocs,
                opts.force_rebase_app_modules,
                attempt >= 4,
            ) {
                chosen_child = Some(cand);
                break;
            }
            unsafe {
                let _ = TerminateProcess(cand.h_process, 1);
            }
        }
        let Some(child) = chosen_child else {
            bail!("unable to spawn collision-free destination child VA layout");
        };

        let mut expected_gpu_shared_bytes = 0u64;
        if let Some(ref broker) = gpu_broker {
            let live_gpu_set: HashSet<(u32, u64, u64, [u8; 16])> = metadata
                .gpu_state
                .as_ref()
                .map(|gs| {
                    gs.extents
                        .iter()
                        .filter(|e| e.immutable_sealed)
                        .map(|e| (e.extent_id, e.dptr, e.size, e.lineage_id))
                        .collect()
                })
                .unwrap_or_default();
            let (specs, exported_bytes) =
                match broker.build_specs_for_live_extents(child.h_process, &live_gpu_set) {
                    Ok(pair) => pair,
                    Err(e) => {
                        unsafe {
                            let _ = TerminateProcess(child.h_process, 1);
                        }
                        return Err(e);
                    }
                };
            expected_gpu_shared_bytes = exported_bytes;
            if !specs.is_empty() {
                let specs_bytes = serde_json::to_vec(&specs)?;
                if let Err(e) = host_shm.write_shared_gpu_specs(&specs_bytes) {
                    unsafe {
                        let _ = TerminateProcess(child.h_process, 1);
                    }
                    return Err(e);
                }
            }
        }

        let vimg_for_prebuilt = VerifiedImage {
            header: FileHeader {
                magic: IMAGE_MAGIC,
                version: IMAGE_VERSION,
                flags: 0,
                toc_offset: 0,
                toc_len: 0,
                toc_blake3: [0u8; 32],
                image_id: [0u8; 32],
            },
            toc: Vec::new(),
            metadata: metadata.clone(),
            file_size: 0,
        };
        let prebuilt_imgs = [(metadata.manifest.original_pid, &vimg_for_prebuilt)];
        let effective_prebuilt = build_prebuilt_resources_for_images(&prebuilt_imgs, false)?;

        let map_res: Result<()> = (|| {
            for (&ebase, ext) in &staged_extents {
                let mut base_ptr = ebase as usize as *mut c_void;
                let mut offset = 0i64;
                let mut view_size = ext.size as usize;
                let prot = if ext.executable {
                    PAGE_EXECUTE_WRITECOPY.0
                } else {
                    PAGE_WRITECOPY.0
                };
                let mut st = unsafe {
                    NtMapViewOfSection(
                        ext.section_handle.0 .0,
                        child.h_process.0,
                        &mut base_ptr,
                        0,
                        0,
                        &mut offset,
                        &mut view_size,
                        VIEW_SHARE_INHERIT,
                        0,
                        prot,
                    )
                };
                if !nt_ok(st) && ext.executable {
                    base_ptr = ebase as usize as *mut c_void;
                    offset = 0;
                    view_size = ext.size as usize;
                    st = unsafe {
                        NtMapViewOfSection(
                            ext.section_handle.0 .0,
                            child.h_process.0,
                            &mut base_ptr,
                            0,
                            0,
                            &mut offset,
                            &mut view_size,
                            VIEW_SHARE_INHERIT,
                            0,
                            PAGE_WRITECOPY.0,
                        )
                    };
                }
                if !nt_ok(st) {
                    bail!(
                        "NtMapViewOfSection failed for migrated RAM extent 0x{:x} (size=0x{:x}): 0x{:08x}",
                        ebase,
                        ext.size,
                        st as u32
                    );
                }
            }

            for sv in &metadata.shared_section_views {
                if sv.view_base == 0 || sv.view_size == 0 || sv.kernel_object_id == 0 {
                    continue;
                }
                let Some(sec_h) = effective_prebuilt.shared_objects.get(&sv.kernel_object_id)
                else {
                    bail!(
                        "missing backing section {} for shared_section_view at 0x{:x}",
                        sv.kernel_object_id,
                        sv.view_base
                    );
                };
                let mut base_ptr = sv.view_base as usize as *mut c_void;
                let mut offset = sv.file_offset as i64;
                let mut vsize = sv.view_size as usize;
                let desired_prot = if sv.protect == 0 {
                    PAGE_READWRITE.0
                } else {
                    sv.protect
                };
                let mut st = unsafe {
                    NtMapViewOfSection(
                        sec_h.0 .0,
                        child.h_process.0,
                        &mut base_ptr,
                        0,
                        0,
                        &mut offset,
                        &mut vsize,
                        VIEW_SHARE_INHERIT,
                        0,
                        desired_prot,
                    )
                };
                if !nt_ok(st) && desired_prot != PAGE_READWRITE.0 {
                    base_ptr = sv.view_base as usize as *mut c_void;
                    offset = sv.file_offset as i64;
                    vsize = sv.view_size as usize;
                    st = unsafe {
                        NtMapViewOfSection(
                            sec_h.0 .0,
                            child.h_process.0,
                            &mut base_ptr,
                            0,
                            0,
                            &mut offset,
                            &mut vsize,
                            VIEW_SHARE_INHERIT,
                            0,
                            PAGE_READWRITE.0,
                        )
                    };
                }
                if !nt_ok(st) && desired_prot != PAGE_READONLY.0 {
                    base_ptr = sv.view_base as usize as *mut c_void;
                    offset = sv.file_offset as i64;
                    vsize = sv.view_size as usize;
                    st = unsafe {
                        NtMapViewOfSection(
                            sec_h.0 .0,
                            child.h_process.0,
                            &mut base_ptr,
                            0,
                            0,
                            &mut offset,
                            &mut vsize,
                            VIEW_SHARE_INHERIT,
                            0,
                            PAGE_READONLY.0,
                        )
                    };
                }
                if !nt_ok(st) {
                    bail!(
                        "NtMapViewOfSection failed for migrated shared view 0x{:x}: 0x{:08x}",
                        sv.view_base,
                        st as u32
                    );
                }
            }

            let stack_alloc_bases: HashSet<u64> = metadata
                .threads
                .iter()
                .filter_map(|t| {
                    if t.deallocation_stack != 0 {
                        Some(t.deallocation_stack)
                    } else {
                        None
                    }
                })
                .collect();

            for pa in &non_image_private_allocs {
                let is_thread_stack = stack_alloc_bases.contains(&pa.allocation_base);
                let has_exec = pa.committed_spans.iter().any(|s| (s.protect & 0xF0) != 0);
                let reserve_prot = if has_exec {
                    PAGE_EXECUTE_READWRITE
                } else {
                    PAGE_READWRITE
                };
                let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
                let q = unsafe {
                    VirtualQueryEx(
                        child.h_process,
                        Some(pa.allocation_base as usize as *const c_void),
                        &mut mbi,
                        size_of::<MEMORY_BASIC_INFORMATION>(),
                    )
                };
                if q != 0 && mbi.State == MEM_FREE {
                    let max_end = pa
                        .committed_spans
                        .iter()
                        .map(|s| s.base.saturating_add(s.bytes.len() as u64))
                        .max()
                        .unwrap_or(pa.allocation_base + pa.reserve_size);
                    let eff_reserve = pa
                        .reserve_size
                        .max(max_end.saturating_sub(pa.allocation_base));
                    let reserved = unsafe {
                        VirtualAllocEx(
                            child.h_process,
                            Some(pa.allocation_base as usize as *const c_void),
                            eff_reserve as usize,
                            MEM_RESERVE,
                            reserve_prot,
                        )
                    };
                    if reserved.is_null() {
                        bail!(
                            "VirtualAllocEx(RESERVE) failed at 0x{:x} len=0x{:x}",
                            pa.allocation_base,
                            eff_reserve
                        );
                    }
                }

                if is_thread_stack && pa.reserve_size > 0x3000 {
                    let usable_base = pa.allocation_base + 0x2000;
                    let usable_len = (pa.reserve_size - 0x2000) as usize;
                    let committed_stack = unsafe {
                        VirtualAllocEx(
                            child.h_process,
                            Some(usable_base as usize as *const c_void),
                            usable_len,
                            MEM_COMMIT,
                            PAGE_READWRITE,
                        )
                    };
                    if committed_stack.is_null() {
                        bail!(
                            "VirtualAllocEx(COMMIT stack) failed at 0x{:x} len=0x{:x}",
                            usable_base,
                            usable_len
                        );
                    }
                    let bottom_guard = pa.allocation_base + 0x1000;
                    unsafe {
                        let _ = VirtualAllocEx(
                            child.h_process,
                            Some(bottom_guard as usize as *const c_void),
                            0x1000,
                            MEM_COMMIT,
                            PAGE_READWRITE | PAGE_GUARD,
                        );
                    }
                }

                for span in &pa.committed_spans {
                    let commit_prot = if has_exec {
                        PAGE_EXECUTE_READWRITE
                    } else {
                        PAGE_READWRITE
                    };
                    let committed = unsafe {
                        VirtualAllocEx(
                            child.h_process,
                            Some(span.base as usize as *const c_void),
                            span.bytes.len(),
                            MEM_COMMIT,
                            commit_prot,
                        )
                    };
                    if committed.is_null() {
                        bail!(
                            "VirtualAllocEx(COMMIT) failed at 0x{:x} len=0x{:x}",
                            span.base,
                            span.bytes.len()
                        );
                    }
                    unsafe {
                        WriteProcessMemory(
                            child.h_process,
                            span.base as usize as *const c_void,
                            span.bytes.as_ptr() as *const c_void,
                            span.bytes.len(),
                            None,
                        )
                        .with_context(|| format!("writing migrated private span 0x{:x}", span.base))?;
                    }
                    if span.protect != 0 && span.protect != PAGE_READWRITE.0 {
                        let mut old = PAGE_PROTECTION_FLAGS(0);
                        unsafe {
                            let _ = VirtualProtectEx(
                                child.h_process,
                                span.base as usize as *const c_void,
                                span.bytes.len(),
                                PAGE_PROTECTION_FLAGS(span.protect),
                                &mut old,
                            );
                        }
                    }
                }

                if !is_thread_stack {
                    for gs in &pa.guard_spans {
                        let gs_prot = if (gs.protect & PAGE_NOACCESS.0) != 0 {
                            PAGE_NOACCESS
                        } else {
                            PAGE_READWRITE | PAGE_GUARD
                        };
                        let gptr = unsafe {
                            VirtualAllocEx(
                                child.h_process,
                                Some(gs.base as usize as *const c_void),
                                gs.size as usize,
                                MEM_COMMIT,
                                gs_prot,
                            )
                        };
                        if gptr.is_null() {
                            let mut old = PAGE_PROTECTION_FLAGS(0);
                            unsafe {
                                let _ = VirtualProtectEx(
                                    child.h_process,
                                    gs.base as usize as *const c_void,
                                    gs.size as usize,
                                    gs_prot,
                                    &mut old,
                                );
                            }
                        }
                    }
                }
            }

            for m in &metadata.modules {
                if m.tier == ModuleTier::RuntimeOrApp && m.base != 0 && m.size != 0 {
                    let alloc_flags = if opts.force_rebase_app_modules {
                        MEM_RESERVE | MEM_COMMIT
                    } else {
                        MEM_RESERVE
                    };
                    let _ = unsafe {
                        VirtualAllocEx(
                            child.h_process,
                            Some(m.base as usize as *const c_void),
                            m.size as usize,
                            alloc_flags,
                            PAGE_NOACCESS,
                        )
                    };
                }
            }

            Ok(())
        })();

        if let Err(e) = map_res {
            unsafe {
                let _ = TerminateProcess(child.h_process, 1);
            }
            return Err(e);
        }

        let mut handle_fidelity = match reconstruct_handles_exact_ext(
            child.h_process,
            metadata.manifest.original_pid,
            true,
            false,
            &metadata.handles,
            &metadata.wait_completion_packets,
            abs_ws.as_deref(),
            None,
            replay_orig_ws.as_deref(),
            opts.strict_fidelity,
            Some(&effective_prebuilt),
        ) {
            Ok(rep) => rep,
            Err(e) => {
                unsafe {
                    let _ = TerminateProcess(child.h_process, 1);
                }
                return Err(e);
            }
        };

        if let Err(e) = wire_entrypoint_and_resume(&child, &abs_dll, "ntcr_runtime_restore") {
            unsafe {
                let _ = TerminateProcess(child.h_process, 1);
            }
            return Err(e);
        }

        let wait_handles = [ready_event.0, child.h_process];
        let wait_rc = unsafe { WaitForMultipleObjects(&wait_handles, false, 20_000) };
        let inproc_rep = host_shm.read_fidelity_report();
        if wait_rc != WAIT_OBJECT_0 {
            unsafe {
                let _ = TerminateProcess(child.h_process, 1);
            }
            if let Some(ref cb_err) = inproc_rep.cross_build_error {
                bail!("destination cross-build relocation failed before activation: {cb_err}");
            }
            if let Some(ref gpu_err) = inproc_rep.gpu_restore_error {
                bail!("destination CUDA restore failed before activation: {gpu_err}");
            }
            bail!(
                "destination child pid={} exited or timed out before reaching activation barrier (wait_rc=0x{:08x})",
                child.pid,
                wait_rc.0
            );
        }

        if let Some(ref cb_err) = inproc_rep.cross_build_error {
            unsafe {
                let _ = TerminateProcess(child.h_process, 1);
            }
            bail!("destination cross-build relocation failed: {cb_err}");
        }
        if let Some(ref gpu_err) = inproc_rep.gpu_restore_error {
            unsafe {
                let _ = TerminateProcess(child.h_process, 1);
            }
            bail!("destination CUDA restore failed: {gpu_err}");
        }
        if expected_gpu_shared_bytes > 0
            && (inproc_rep.gpu_shared_imported_bytes != expected_gpu_shared_bytes
                || inproc_rep.gpu_shared_imported_extents == 0)
        {
            unsafe {
                let _ = TerminateProcess(child.h_process, 1);
            }
            bail!(
                "destination shared CUDA weight import mismatch: {} != {}",
                inproc_rep.gpu_shared_imported_bytes,
                expected_gpu_shared_bytes
            );
        }

        for slot in inproc_rep
            .worker_handles_failed
            .iter()
            .chain(inproc_rep.sockets_failed.iter())
            .chain(inproc_rep.wait_packets_failed.iter())
        {
            if !handle_fidelity.failed_slots.contains(slot) {
                handle_fidelity.failed_slots.push(*slot);
                handle_fidelity.exact_restored = handle_fidelity.exact_restored.saturating_sub(1);
            }
        }
        handle_fidelity.iocp_failures += inproc_rep.iocp_associations_failed.len();
        handle_fidelity.iocp_failures += inproc_rep.iocp_packets_failed;
        for &(sh, ep) in &inproc_rep.socket_ephemeral_fallbacks {
            if !handle_fidelity
                .socket_ephemeral_fallbacks
                .iter()
                .any(|&(s, _)| s == sh)
            {
                handle_fidelity.socket_ephemeral_fallbacks.push((sh, ep));
            }
        }

        let ephem_disallowed =
            !handle_fidelity.socket_ephemeral_fallbacks.is_empty() && opts.rebind_listen.is_none();
        if opts.strict_fidelity
            && (!handle_fidelity.failed_slots.is_empty()
                || handle_fidelity.iocp_failures > 0
                || ephem_disallowed)
        {
            unsafe {
                let _ = TerminateProcess(child.h_process, 1);
            }
            bail!(
                "destination strict fidelity gate failed before activation: failed_slots={:?} iocp_failures={}",
                handle_fidelity.failed_slots,
                handle_fidelity.iocp_failures
            );
        }

        let new_listen_port = inproc_rep
            .restored_listen_ports
            .first()
            .copied()
            .or_else(|| {
                handle_fidelity
                    .socket_ephemeral_fallbacks
                    .first()
                    .map(|&(_, port)| port)
            });

        Ok((
            child,
            activate_event,
            host_shm,
            handle_fidelity,
            inproc_rep,
            new_listen_port,
        ))
    })();

    let (child, activate_event, _host_shm, handle_fidelity, inproc_rep, new_listen_port) =
        match prepare_res {
            Ok(ok_tuple) => ok_tuple,
            Err(e) => {
                let _ = write_wire_msg(
                    &mut stream,
                    &MigrationWireMsg::DestinationFailed {
                        reason: e.to_string(),
                    },
                );
                return Err(e);
            }
        };

    let reloc_summary = MigrationRelocSummary::from(&inproc_rep);
    let dest_pid = child.pid;
    let cuda_gpu_restored = metadata.gpu_state.is_some();

    if let Err(e) = write_wire_msg(
        &mut stream,
        &MigrationWireMsg::DestinationReady {
            dest_pid,
            new_listen_port,
            relocation_summary: reloc_summary.clone(),
        },
    ) {
        unsafe {
            let _ = TerminateProcess(child.h_process, 1);
        }
        return Err(e);
    }

    match read_wire_msg(&mut stream) {
        Ok(MigrationWireMsg::DecisionCommit) => {
            unsafe {
                SetEvent(activate_event.0)
                    .context("SetEvent(activate_event) on migration commit")?;
            }
            let _ = write_wire_msg(&mut stream, &MigrationWireMsg::ActivatedAck);
            let (_, h_proc) = child.into_process_handle();
            unsafe {
                let _ = CloseHandle(h_proc);
            }
            Ok(MigrateRecvReceipt {
                source_pid,
                restored_pid: dest_pid,
                precopy_rounds,
                cow_extents_mapped: staged_extents.len(),
                cow_bytes_staged,
                sealed_gpu_bytes_preloaded,
                precopy_dirty_pages_applied,
                cutover_dirty_pages_applied,
                cuda_gpu_restored,
                new_listen_port,
                handle_fidelity,
                relocation_summary: reloc_summary,
                committed: true,
                elapsed_ms: t0.elapsed().as_millis() as u64,
            })
        }
        Ok(MigrationWireMsg::DecisionAbort) => {
            unsafe {
                let _ = TerminateProcess(child.h_process, 1);
            }
            Ok(MigrateRecvReceipt {
                source_pid,
                restored_pid: dest_pid,
                precopy_rounds,
                cow_extents_mapped: staged_extents.len(),
                cow_bytes_staged,
                sealed_gpu_bytes_preloaded,
                precopy_dirty_pages_applied,
                cutover_dirty_pages_applied,
                cuda_gpu_restored,
                new_listen_port,
                handle_fidelity,
                relocation_summary: reloc_summary,
                committed: false,
                elapsed_ms: t0.elapsed().as_millis() as u64,
            })
        }
        other => {
            unsafe {
                let _ = TerminateProcess(child.h_process, 1);
            }
            bail!("lost commit decision from migration source before activation: {other:?}");
        }
    }
}

fn accept_nonempty_migration_stream(listener: &TcpListener) -> Result<TcpStream> {
    loop {
        let (stream, _) = listener
            .accept()
            .context("accepting incoming migration TCP connection")?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
        let mut probe = [0u8; 1];
        match stream.peek(&mut probe) {
            Ok(0) => continue,
            Ok(_) => return Ok(stream),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
                ) =>
            {
                continue;
            }
            Err(_) => return Ok(stream),
        }
    }
}

pub fn start_migrate_receiver_once(
    opts: MigrateRecvOptions,
) -> Result<(SocketAddr, std::thread::JoinHandle<Result<MigrateRecvReceipt>>)> {
    let bind_sa = parse_socket_addr_spec(&opts.listen_addr)?;
    let listener = TcpListener::bind(bind_sa)
        .with_context(|| format!("binding migration receiver on {bind_sa}"))?;
    let bound_addr = listener.local_addr()?;
    let handle = std::thread::spawn(move || {
        let stream = accept_nonempty_migration_stream(&listener)?;
        handle_incoming_migration_stream(stream, &opts)
    });
    Ok((bound_addr, handle))
}

pub fn run_migrate_receiver_blocking(opts: MigrateRecvOptions, once: bool) -> Result<MigrateRecvReceipt> {
    let bind_sa = parse_socket_addr_spec(&opts.listen_addr)?;
    let listener = TcpListener::bind(bind_sa)
        .with_context(|| format!("binding migration receiver on {bind_sa}"))?;
    loop {
        let stream = accept_nonempty_migration_stream(&listener)?;
        let res = handle_incoming_migration_stream(stream, &opts);
        if once {
            return res;
        }
        if let Err(e) = res {
            eprintln!("migration receiver session error: {e:#}");
        }
    }
}

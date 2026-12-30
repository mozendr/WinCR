use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use thiserror::Error;

pub const IMAGE_MAGIC: [u8; 8] = *b"NTCRIMG1";
pub const IMAGE_VERSION: u32 = 6;
pub const LEGACY_IMAGE_VERSION_V5: u32 = 5;
pub const LEGACY_IMAGE_VERSION_V4: u32 = 4;
pub const HEADER_SIZE: usize = 96;

pub const FLAG_INCREMENTAL: u32 = 1 << 0;
pub const FLAG_PROCESS_TREE: u32 = 1 << 1;
pub const FLAG_HAS_CUDA_GPU: u32 = 1 << 2;
pub const GPU_CHUNK_BYTES: usize = 65536;

pub const ALLOC_GRANULARITY: u64 = 0x10000;
pub const PAGE_SIZE: u64 = 0x1000;

pub const HEAP_ARENA_BASE: u64 = 0x0000_0180_0000_0000;
pub const HEAP_ARENA_END: u64 = 0x0000_0184_0000_0000;

pub const VALLOC_ARENA_BASE: u64 = 0x0000_0190_0000_0000;
pub const VALLOC_ARENA_END: u64 = 0x0000_01D0_0000_0000;

pub const RUNTIME_PRIVATE_BASE: u64 = 0x0000_0300_0000_0000;
pub const RUNTIME_PRIVATE_END: u64 = 0x0000_0301_0000_0000;

pub const CUDA_VMM_ARENA_BASE: u64 = 0x0000_0014_0000_0000;
pub const CUDA_VMM_ARENA_END: u64 = 0x0000_0030_0000_0000;

#[inline]
pub const fn in_cuda_vmm_arena(addr: u64) -> bool {
    addr >= CUDA_VMM_ARENA_BASE && addr < CUDA_VMM_ARENA_END
}

#[inline]
pub const fn in_heap_arena(addr: u64) -> bool {
    addr >= HEAP_ARENA_BASE && addr < HEAP_ARENA_END
}

#[inline]
pub const fn in_valloc_arena(addr: u64) -> bool {
    addr >= VALLOC_ARENA_BASE && addr < VALLOC_ARENA_END
}

#[inline]
pub const fn in_any_app_arena(addr: u64) -> bool {
    in_heap_arena(addr) || in_valloc_arena(addr)
}

#[inline]
pub const fn in_runtime_private(addr: u64) -> bool {
    addr >= RUNTIME_PRIVATE_BASE && addr < RUNTIME_PRIVATE_END
}

#[inline]
pub const fn align_up_64k(val: u64) -> u64 {
    (val + (ALLOC_GRANULARITY - 1)) & !(ALLOC_GRANULARITY - 1)
}

#[inline]
pub const fn align_down_64k(val: u64) -> u64 {
    val & !(ALLOC_GRANULARITY - 1)
}

#[inline]
pub const fn align_up_4k(val: u64) -> u64 {
    (val + (PAGE_SIZE - 1)) & !(PAGE_SIZE - 1)
}

#[derive(Debug, Error)]
pub enum FormatError {
    #[error("invalid image magic")]
    InvalidMagic,
    #[error("unsupported image version {0}")]
    UnsupportedVersion(u32),
    #[error("truncated image file")]
    Truncated,
    #[error("header digest mismatch")]
    HeaderDigestMismatch,
    #[error("toc digest mismatch")]
    TocDigestMismatch,
    #[error("section {section_id} ({kind:?}) digest mismatch")]
    SectionDigestMismatch {
        section_id: u32,
        kind: SectionKind,
    },
    #[error("cow extent at 0x{allocation_base:x} has unaligned file offset 0x{file_offset:x}")]
    UnalignedCowExtent {
        allocation_base: u64,
        file_offset: u64,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SectionKind {
    Metadata,
    CowExtent,
    PrivatePages,
    IncrementalPages,
    TreeManifest,
    GpuVramPayload,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TocEntry {
    pub section_id: u32,
    pub kind: SectionKind,
    pub file_offset: u64,
    pub byte_len: u64,
    pub blake3: [u8; 32],
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileHeader {
    pub magic: [u8; 8],
    pub version: u32,
    pub flags: u32,
    pub toc_offset: u64,
    pub toc_len: u64,
    pub toc_blake3: [u8; 32],
    pub image_id: [u8; 32],
}

impl FileHeader {
    pub fn compute_image_id(version: u32, flags: u32, toc_offset: u64, toc_len: u64, toc_blake3: &[u8; 32]) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(&IMAGE_MAGIC);
        hasher.update(&version.to_le_bytes());
        hasher.update(&flags.to_le_bytes());
        hasher.update(&toc_offset.to_le_bytes());
        hasher.update(&toc_len.to_le_bytes());
        hasher.update(toc_blake3);
        *hasher.finalize().as_bytes()
    }

    pub fn to_bytes(&self) -> [u8; HEADER_SIZE] {
        let mut out = [0u8; HEADER_SIZE];
        out[0..8].copy_from_slice(&self.magic);
        out[8..12].copy_from_slice(&self.version.to_le_bytes());
        out[12..16].copy_from_slice(&self.flags.to_le_bytes());
        out[16..24].copy_from_slice(&self.toc_offset.to_le_bytes());
        out[24..32].copy_from_slice(&self.toc_len.to_le_bytes());
        out[32..64].copy_from_slice(&self.toc_blake3);
        out[64..96].copy_from_slice(&self.image_id);
        out
    }

    pub fn from_bytes(buf: &[u8]) -> std::result::Result<Self, FormatError> {
        if buf.len() < HEADER_SIZE {
            return Err(FormatError::Truncated);
        }
        let mut magic = [0u8; 8];
        magic.copy_from_slice(&buf[0..8]);
        if magic != IMAGE_MAGIC {
            return Err(FormatError::InvalidMagic);
        }
        let version = u32::from_le_bytes(buf[8..12].try_into().unwrap());
        if version != IMAGE_VERSION
            && version != LEGACY_IMAGE_VERSION_V5
            && version != LEGACY_IMAGE_VERSION_V4
        {
            return Err(FormatError::UnsupportedVersion(version));
        }
        let flags = u32::from_le_bytes(buf[12..16].try_into().unwrap());
        let toc_offset = u64::from_le_bytes(buf[16..24].try_into().unwrap());
        let toc_len = u64::from_le_bytes(buf[24..32].try_into().unwrap());
        let mut toc_blake3 = [0u8; 32];
        toc_blake3.copy_from_slice(&buf[32..64]);
        let mut image_id = [0u8; 32];
        image_id.copy_from_slice(&buf[64..96]);
        let expected_id = Self::compute_image_id(version, flags, toc_offset, toc_len, &toc_blake3);
        if expected_id != image_id {
            return Err(FormatError::HeaderDigestMismatch);
        }
        Ok(Self {
            magic,
            version,
            flags,
            toc_offset,
            toc_len,
            toc_blake3,
            image_id,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImageManifest {
    pub schema_version: u32,
    pub os_version: String,
    pub os_build: u32,
    pub arch: String,
    pub exe_path: String,
    pub command_line: String,
    pub working_dir: String,
    pub environment_block: Vec<(String, String)>,
    pub exe_size: u64,
    pub exe_blake3: [u8; 32],
    pub original_pid: u32,
    pub saved_process_heap: u64,
    pub captured_unix_ms: u64,
    pub runtime_instrumented: bool,
    pub heap_arena_cursor: u64,
    pub valloc_arena_cursor: u64,
    #[serde(default)]
    pub write_watch_epoch: u64,
    #[serde(default)]
    pub process_cookie: u32,
    #[serde(default)]
    pub tls_bitmap_low: u64,
    #[serde(default)]
    pub tls_expansion_bitmap: Vec<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ModuleTier {
    MainExe,
    RuntimeOrApp,
    Substrate,
    AgentRuntime,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModuleRecord {
    pub full_path: String,
    pub basename_lower: String,
    pub base: u64,
    pub size: u64,
    pub pe_timestamp: u32,
    pub file_size: u64,
    pub tier: ModuleTier,
    pub security_cookie_va: Option<u64>,
    pub security_cookie_value: Option<u64>,
    pub tls_index_va: Option<u64>,
    pub tls_template_len: usize,
    #[serde(default)]
    pub text_blake3: [u8; 32],
    #[serde(default)]
    pub named_exports: Vec<(u32, String)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StaticTlsEntry {
    pub module_base: u64,
    pub tls_index: u32,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreadRecord {
    pub tid: u32,
    pub virtual_tid: u32,
    pub creation_order: usize,
    pub teb_base: u64,
    pub stack_base: u64,
    pub stack_limit: u64,
    pub deallocation_stack: u64,
    pub context_bytes: Vec<u8>,
    pub xstate_bytes: Vec<u8>,
    pub tls_slots: Vec<u64>,
    pub tls_expansion_slots: Vec<u64>,
    pub static_tls: Vec<StaticTlsEntry>,
    #[serde(default)]
    pub at_nt_syscall_ret: bool,
    #[serde(default)]
    pub at_nt_syscall_entry: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum StdSlot {
    Stdin,
    Stdout,
    Stderr,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum HandleDetail {
    File {
        win32_path: String,
        offset: i64,
        access: u32,
        share_mode: u32,
        append_only: bool,
        overlapped: bool,
    },
    Event {
        object_name: String,
        manual_reset: bool,
        signaled: bool,
    },
    Mutant {
        object_name: String,
        abandoned: bool,
    },
    Semaphore {
        object_name: String,
        current_count: i32,
        maximum_count: i32,
    },
    WaitableTimer {
        object_name: String,
        high_resolution: bool,
        #[serde(default)]
        manual_reset: bool,
        #[serde(default)]
        signaled: bool,
        #[serde(default)]
        remaining_100ns: i64,
        #[serde(default)]
        period_ms: i32,
    },
    Section {
        object_name: String,
        maximum_size: u64,
        page_protect: u32,
    },
    IoCompletion {
        concurrent_threads: u32,
    },
    KernelDevice {
        nt_device_path: String,
    },
    WorkerThread {
        target_original_tid: u32,
    },
    ChildProcess {
        target_original_pid: u32,
    },
    WinsockSocket {
        af: i32,
        sock_type: i32,
        protocol: i32,
        wsa_flags: u32,
        reuse_addr: bool,
        tcp_nodelay: bool,
        ipv6_v6only: Option<bool>,
        bound_sockaddr: Vec<u8>,
        listening_backlog: Option<i32>,
        #[serde(default)]
        peer_sockaddr: Vec<u8>,
        #[serde(default)]
        is_accepted_peer: bool,
        #[serde(default)]
        non_blocking: bool,
        #[serde(default)]
        unread_recv_bytes: Vec<u8>,
        #[serde(default)]
        escrow_id: [u8; 16],
    },
    NamedPipeEndpoint {
        full_pipe_name: String,
        is_server: bool,
        open_mode: u32,
        pipe_mode: u32,
        max_instances: u32,
        out_buffer_size: u32,
        in_buffer_size: u32,
    },
    PipeChannel {
        channel_name: String,
        is_server_end: bool,
        can_read: bool,
        can_write: bool,
        is_message_mode: bool,
        buffer_size: u32,
        std_slot: Option<StdSlot>,
        unread_bytes: Vec<u8>,
    },
    RegistryKey {
        nt_path: String,
        access: u32,
    },
    StdStream {
        slot: StdSlot,
        backing_path: Option<String>,
        offset: i64,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HandleRecord {
    pub handle_value: u64,
    pub granted_access: u32,
    pub inheritable: bool,
    #[serde(default)]
    pub kernel_object_id: u64,
    pub detail: HandleDetail,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct BootstrapHeapChunk {
    pub addr: u64,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubPageProtection {
    pub offset: u64,
    pub size: u64,
    pub protect: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CowExtentMeta {
    pub allocation_base: u64,
    pub size: u64,
    #[serde(default)]
    pub extent_gen: u64,
    pub executable: bool,
    pub toc_section_id: u32,
    pub file_offset: u64,
    pub sub_protections: Vec<SubPageProtection>,
    pub blake3: [u8; 32],
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommittedSpanMeta {
    pub base: u64,
    pub size: u64,
    pub protect: u32,
    pub allocation_protect: u32,
    pub payload_offset: u64,
    pub blake3: [u8; 32],
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuardSpanMeta {
    pub base: u64,
    pub size: u64,
    pub protect: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivateAllocationMeta {
    pub allocation_base: u64,
    pub reserve_size: u64,
    pub is_image_data: bool,
    pub module_base: Option<u64>,
    pub guard_spans: Vec<GuardSpanMeta>,
    pub committed_spans: Vec<CommittedSpanMeta>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirtyPageMeta {
    pub page_va: u64,
    pub protect: u32,
    pub payload_offset: u64,
    pub blake3: [u8; 32],
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IncrementalParentRef {
    pub parent_image_id: [u8; 32],
    pub parent_file_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TreeNodeEntry {
    pub pid: u32,
    pub parent_pid: u32,
    pub image_file: String,
    pub exe_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessTreeManifest {
    pub root_pid: u32,
    pub nodes: Vec<TreeNodeEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IocpAssociationRecord {
    pub file_or_socket_handle: u64,
    pub iocp_handle: u64,
    pub completion_key: u64,
    #[serde(default)]
    pub completion_notification_flags: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueuedIocpPacketRecord {
    pub iocp_handle: u64,
    pub key_context: u64,
    pub apc_context: u64,
    pub status: i32,
    pub information: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WaitCompletionPacketRecord {
    pub packet_handle: u64,
    pub iocp_handle: u64,
    pub target_object_handle: u64,
    pub key_context: u64,
    pub apc_context: u64,
    #[serde(default)]
    pub io_status: i32,
    #[serde(default)]
    pub io_status_information: u64,
    pub already_signaled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingAcceptExRecord {
    pub listen_socket: u64,
    pub accept_socket: u64,
    pub output_buf_va: u64,
    pub receive_data_len: u32,
    pub local_addr_len: u32,
    pub remote_addr_len: u32,
    pub overlapped_va: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingWsaRecvRecord {
    pub socket: u64,
    pub buffers: Vec<(u64, u32)>,
    pub flags: u32,
    pub overlapped_va: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SharedSectionBlobRecord {
    pub kernel_object_id: u64,
    pub object_name: String,
    pub maximum_size: u64,
    pub page_protect: u32,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SharedSectionViewRecord {
    pub kernel_object_id: u64,
    pub section_handle_value: u64,
    pub view_base: u64,
    pub view_size: u64,
    pub file_offset: u64,
    pub protect: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrtFdRecord {
    pub crt_module: String,
    pub fd: i32,
    pub handle_value: u64,
    pub osfile_flags: u8,
    pub text_mode: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GpuContextRecord {
    pub canonical_ctx: u64,
    pub device_ordinal: i32,
    pub is_primary: bool,
    pub flags: u32,
    #[serde(default)]
    pub primary_refcount: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GpuVramChunkMeta {
    pub offset: u64,
    pub len: u32,
    pub blake3: [u8; 32],
    pub payload_offset: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GpuVmmExtentMeta {
    pub extent_id: u32,
    pub canonical_ctx: u64,
    pub dptr: u64,
    pub size: u64,
    pub immutable_sealed: bool,
    pub is_slab: bool,
    #[serde(default)]
    pub lineage_id: [u8; 16],
    pub chunks: Vec<GpuVramChunkMeta>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GpuSubAllocRecord {
    pub user_dptr: u64,
    pub user_size: u64,
    pub extent_id: u32,
    pub offset_in_extent: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GpuGlobalVarMeta {
    pub symbol: String,
    pub size: u64,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GpuModuleMeta {
    pub canonical_mod: u64,
    pub canonical_ctx: u64,
    pub image_bytes: Vec<u8>,
    pub functions: Vec<(u64, String)>,
    pub globals: Vec<GpuGlobalVarMeta>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GpuStreamMeta {
    pub canonical_stream: u64,
    pub canonical_ctx: u64,
    pub flags: u32,
    pub priority: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GpuEventMeta {
    pub canonical_event: u64,
    pub canonical_ctx: u64,
    pub flags: u32,
    pub recorded_complete: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GpuCheckpointState {
    pub device_name: String,
    pub device_uuid: [u8; 16],
    pub compute_major: i32,
    pub compute_minor: i32,
    pub driver_version: i32,
    pub vmm_granularity: u64,
    pub vmm_arena_cursor: u64,
    pub active_canonical_ctx: u64,
    #[serde(default)]
    pub session_lineage_id: [u8; 16],
    #[serde(default)]
    pub free_vmm_ranges: Vec<(u64, u64)>,
    #[serde(default)]
    pub thread_ctx_stacks: Vec<(u32, Vec<u64>)>,
    pub contexts: Vec<GpuContextRecord>,
    pub extents: Vec<GpuVmmExtentMeta>,
    pub suballocations: Vec<GpuSubAllocRecord>,
    pub modules: Vec<GpuModuleMeta>,
    pub streams: Vec<GpuStreamMeta>,
    pub events: Vec<GpuEventMeta>,
    pub gpu_payload_section_id: Option<u32>,
    pub dtoh_bytes_transferred: u64,
    pub immutable_bytes_skipped_dtoh: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GpuCheckpointInput {
    pub state: GpuCheckpointState,
    #[serde(default)]
    pub payload_blob: Vec<u8>,
    #[serde(default)]
    pub payload_file: Option<std::path::PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConsoleStateRecord {
    pub input_mode: u32,
    pub output_mode: u32,
    pub cursor_x: i16,
    pub cursor_y: i16,
    pub attributes: u16,
    pub width: i16,
    pub height: i16,
    pub lines: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ThreadRecordLegacy {
    tid: u32,
    virtual_tid: u32,
    creation_order: usize,
    teb_base: u64,
    stack_base: u64,
    stack_limit: u64,
    deallocation_stack: u64,
    context_bytes: Vec<u8>,
    xstate_bytes: Vec<u8>,
    tls_slots: Vec<u64>,
    tls_expansion_slots: Vec<u64>,
    static_tls: Vec<StaticTlsEntry>,
}

impl From<ThreadRecordLegacy> for ThreadRecord {
    fn from(t: ThreadRecordLegacy) -> Self {
        Self {
            tid: t.tid,
            virtual_tid: t.virtual_tid,
            creation_order: t.creation_order,
            teb_base: t.teb_base,
            stack_base: t.stack_base,
            stack_limit: t.stack_limit,
            deallocation_stack: t.deallocation_stack,
            context_bytes: t.context_bytes,
            xstate_bytes: t.xstate_bytes,
            tls_slots: t.tls_slots,
            tls_expansion_slots: t.tls_expansion_slots,
            static_tls: t.static_tls,
            at_nt_syscall_ret: false,
            at_nt_syscall_entry: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ModuleRecordV4 {
    full_path: String,
    basename_lower: String,
    base: u64,
    size: u64,
    pe_timestamp: u32,
    file_size: u64,
    tier: ModuleTier,
    security_cookie_va: Option<u64>,
    security_cookie_value: Option<u64>,
    tls_index_va: Option<u64>,
    tls_template_len: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ModuleRecordV5 {
    full_path: String,
    basename_lower: String,
    base: u64,
    size: u64,
    pe_timestamp: u32,
    file_size: u64,
    tier: ModuleTier,
    security_cookie_va: Option<u64>,
    security_cookie_value: Option<u64>,
    tls_index_va: Option<u64>,
    tls_template_len: usize,
    text_blake3: [u8; 32],
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ImageMetadataV4 {
    manifest: ImageManifest,
    modules: Vec<ModuleRecordV4>,
    threads: Vec<ThreadRecordLegacy>,
    handles: Vec<HandleRecord>,
    bootstrap_heap_chunks: Vec<BootstrapHeapChunk>,
    cow_extents: Vec<CowExtentMeta>,
    private_allocations: Vec<PrivateAllocationMeta>,
    private_payload_section_id: Option<u32>,
    incremental_parent: Option<IncrementalParentRef>,
    dirty_pages: Vec<DirtyPageMeta>,
    incremental_payload_section_id: Option<u32>,
    unmapped_extents: Vec<(u64, u64)>,
    protection_updates: Vec<(u64, u64, u32)>,
    iocp_associations: Vec<IocpAssociationRecord>,
    queued_iocp_packets: Vec<QueuedIocpPacketRecord>,
    wait_completion_packets: Vec<WaitCompletionPacketRecord>,
    pending_accept_ex: Vec<PendingAcceptExRecord>,
    pending_wsa_recv: Vec<PendingWsaRecvRecord>,
    shared_sections: Vec<SharedSectionBlobRecord>,
    shared_section_views: Vec<SharedSectionViewRecord>,
    console_state: Option<ConsoleStateRecord>,
    frozen_native_heaps: Vec<u64>,
    frozen_heap_ranges: Vec<(u64, u64)>,
    crt_fds: Vec<CrtFdRecord>,
    late_attach_warnings: Vec<String>,
    gpu_state: Option<GpuCheckpointState>,
    tree_manifest: Option<ProcessTreeManifest>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ImageMetadataV5 {
    manifest: ImageManifest,
    modules: Vec<ModuleRecordV5>,
    threads: Vec<ThreadRecordLegacy>,
    handles: Vec<HandleRecord>,
    bootstrap_heap_chunks: Vec<BootstrapHeapChunk>,
    cow_extents: Vec<CowExtentMeta>,
    private_allocations: Vec<PrivateAllocationMeta>,
    private_payload_section_id: Option<u32>,
    incremental_parent: Option<IncrementalParentRef>,
    dirty_pages: Vec<DirtyPageMeta>,
    incremental_payload_section_id: Option<u32>,
    unmapped_extents: Vec<(u64, u64)>,
    protection_updates: Vec<(u64, u64, u32)>,
    iocp_associations: Vec<IocpAssociationRecord>,
    queued_iocp_packets: Vec<QueuedIocpPacketRecord>,
    wait_completion_packets: Vec<WaitCompletionPacketRecord>,
    pending_accept_ex: Vec<PendingAcceptExRecord>,
    pending_wsa_recv: Vec<PendingWsaRecvRecord>,
    shared_sections: Vec<SharedSectionBlobRecord>,
    shared_section_views: Vec<SharedSectionViewRecord>,
    console_state: Option<ConsoleStateRecord>,
    frozen_native_heaps: Vec<u64>,
    frozen_heap_ranges: Vec<(u64, u64)>,
    crt_fds: Vec<CrtFdRecord>,
    late_attach_warnings: Vec<String>,
    gpu_state: Option<GpuCheckpointState>,
    tree_manifest: Option<ProcessTreeManifest>,
}

impl From<ImageMetadataV4> for ImageMetadata {
    fn from(v4: ImageMetadataV4) -> Self {
        Self {
            manifest: v4.manifest,
            modules: v4
                .modules
                .into_iter()
                .map(|m| ModuleRecord {
                    full_path: m.full_path,
                    basename_lower: m.basename_lower,
                    base: m.base,
                    size: m.size,
                    pe_timestamp: m.pe_timestamp,
                    file_size: m.file_size,
                    tier: m.tier,
                    security_cookie_va: m.security_cookie_va,
                    security_cookie_value: m.security_cookie_value,
                    tls_index_va: m.tls_index_va,
                    tls_template_len: m.tls_template_len,
                    text_blake3: [0u8; 32],
                    named_exports: Vec::new(),
                })
                .collect(),
            threads: v4.threads.into_iter().map(ThreadRecord::from).collect(),
            handles: v4.handles,
            bootstrap_heap_chunks: v4.bootstrap_heap_chunks,
            cow_extents: v4.cow_extents,
            private_allocations: v4.private_allocations,
            private_payload_section_id: v4.private_payload_section_id,
            incremental_parent: v4.incremental_parent,
            dirty_pages: v4.dirty_pages,
            incremental_payload_section_id: v4.incremental_payload_section_id,
            unmapped_extents: v4.unmapped_extents,
            protection_updates: v4.protection_updates,
            iocp_associations: v4.iocp_associations,
            queued_iocp_packets: v4.queued_iocp_packets,
            wait_completion_packets: v4.wait_completion_packets,
            pending_accept_ex: v4.pending_accept_ex,
            pending_wsa_recv: v4.pending_wsa_recv,
            shared_sections: v4.shared_sections,
            shared_section_views: v4.shared_section_views,
            console_state: v4.console_state,
            frozen_native_heaps: v4.frozen_native_heaps,
            frozen_heap_ranges: v4.frozen_heap_ranges,
            crt_fds: v4.crt_fds,
            late_attach_warnings: v4.late_attach_warnings,
            gpu_state: v4.gpu_state,
            tree_manifest: v4.tree_manifest,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImageMetadata {
    pub manifest: ImageManifest,
    pub modules: Vec<ModuleRecord>,
    pub threads: Vec<ThreadRecord>,
    pub handles: Vec<HandleRecord>,
    pub bootstrap_heap_chunks: Vec<BootstrapHeapChunk>,
    pub cow_extents: Vec<CowExtentMeta>,
    pub private_allocations: Vec<PrivateAllocationMeta>,
    pub private_payload_section_id: Option<u32>,
    pub incremental_parent: Option<IncrementalParentRef>,
    pub dirty_pages: Vec<DirtyPageMeta>,
    pub incremental_payload_section_id: Option<u32>,
    #[serde(default)]
    pub unmapped_extents: Vec<(u64, u64)>,
    #[serde(default)]
    pub protection_updates: Vec<(u64, u64, u32)>,
    #[serde(default)]
    pub iocp_associations: Vec<IocpAssociationRecord>,
    #[serde(default)]
    pub queued_iocp_packets: Vec<QueuedIocpPacketRecord>,
    #[serde(default)]
    pub wait_completion_packets: Vec<WaitCompletionPacketRecord>,
    #[serde(default)]
    pub pending_accept_ex: Vec<PendingAcceptExRecord>,
    #[serde(default)]
    pub pending_wsa_recv: Vec<PendingWsaRecvRecord>,
    #[serde(default)]
    pub shared_sections: Vec<SharedSectionBlobRecord>,
    #[serde(default)]
    pub shared_section_views: Vec<SharedSectionViewRecord>,
    #[serde(default)]
    pub console_state: Option<ConsoleStateRecord>,
    #[serde(default)]
    pub frozen_native_heaps: Vec<u64>,
    #[serde(default)]
    pub frozen_heap_ranges: Vec<(u64, u64)>,
    #[serde(default)]
    pub crt_fds: Vec<CrtFdRecord>,
    #[serde(default)]
    pub late_attach_warnings: Vec<String>,
    #[serde(default)]
    pub gpu_state: Option<GpuCheckpointState>,
    pub tree_manifest: Option<ProcessTreeManifest>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MigrationInprocShmBundle {
    pub metadata: ImageMetadata,
    pub private_image_payload: Vec<u8>,
    pub gpu_mutable_payload: Vec<u8>,
    pub module_path_overrides: Vec<(String, String)>,
    pub rebind_listen_ip: Option<String>,
}

pub struct CowExtentInput {
    pub allocation_base: u64,
    pub extent_gen: u64,
    pub executable: bool,
    pub sub_protections: Vec<SubPageProtection>,
    pub bytes: Vec<u8>,
}

pub struct PrivateSpanInput {
    pub base: u64,
    pub protect: u32,
    pub allocation_protect: u32,
    pub bytes: Vec<u8>,
}

pub struct PrivateAllocationInput {
    pub allocation_base: u64,
    pub reserve_size: u64,
    pub is_image_data: bool,
    pub module_base: Option<u64>,
    pub guard_spans: Vec<GuardSpanMeta>,
    pub committed_spans: Vec<PrivateSpanInput>,
}

pub struct DirtyPageInput {
    pub page_va: u64,
    pub protect: u32,
    pub bytes: Vec<u8>,
}

pub struct ImageBuilder {
    pub manifest: ImageManifest,
    pub modules: Vec<ModuleRecord>,
    pub threads: Vec<ThreadRecord>,
    pub handles: Vec<HandleRecord>,
    pub bootstrap_heap_chunks: Vec<BootstrapHeapChunk>,
    pub cow_extents: Vec<CowExtentInput>,
    pub private_allocations: Vec<PrivateAllocationInput>,
    pub incremental_parent: Option<IncrementalParentRef>,
    pub dirty_pages: Vec<DirtyPageInput>,
    pub unmapped_extents: Vec<(u64, u64)>,
    pub protection_updates: Vec<(u64, u64, u32)>,
    pub iocp_associations: Vec<IocpAssociationRecord>,
    pub queued_iocp_packets: Vec<QueuedIocpPacketRecord>,
    pub wait_completion_packets: Vec<WaitCompletionPacketRecord>,
    pub pending_accept_ex: Vec<PendingAcceptExRecord>,
    pub pending_wsa_recv: Vec<PendingWsaRecvRecord>,
    pub shared_sections: Vec<SharedSectionBlobRecord>,
    pub shared_section_views: Vec<SharedSectionViewRecord>,
    pub console_state: Option<ConsoleStateRecord>,
    pub frozen_native_heaps: Vec<u64>,
    pub frozen_heap_ranges: Vec<(u64, u64)>,
    pub crt_fds: Vec<CrtFdRecord>,
    pub late_attach_warnings: Vec<String>,
    pub gpu_checkpoint: Option<GpuCheckpointInput>,
    pub tree_manifest: Option<ProcessTreeManifest>,
}

#[derive(Debug, Clone)]
pub struct VerifiedImage {
    pub header: FileHeader,
    pub toc: Vec<TocEntry>,
    pub metadata: ImageMetadata,
    pub file_size: u64,
}

impl ImageBuilder {
    pub fn write_to_path(self, path: &Path) -> Result<FileHeader> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let tmp_path = path.with_extension(format!("ntcr.{}.tmp", std::process::id()));
        let result = self.write_inner(&tmp_path);
        match result {
            Ok(hdr) => {
                if let Err(e) = std::fs::rename(&tmp_path, path) {
                    let _ = std::fs::remove_file(&tmp_path);
                    return Err(e.into());
                }
                Ok(hdr)
            }
            Err(e) => {
                let _ = std::fs::remove_file(&tmp_path);
                Err(e)
            }
        }
    }

    fn write_inner(self, path: &Path) -> Result<FileHeader> {
        let mut file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(path)
            .with_context(|| format!("opening {}", path.display()))?;

        file.write_all(&[0u8; HEADER_SIZE])?;
        let mut cursor = HEADER_SIZE as u64;
        let mut toc: Vec<TocEntry> = Vec::new();
        let mut next_section_id: u32 = 1;

        let mut cow_metas = Vec::with_capacity(self.cow_extents.len());
        for ext in self.cow_extents {
            if ext.allocation_base % ALLOC_GRANULARITY != 0 {
                bail!("cow extent base 0x{:x} is not 64KB aligned", ext.allocation_base);
            }
            let aligned_offset = align_up_64k(cursor);
            if aligned_offset > cursor {
                let pad_len = (aligned_offset - cursor) as usize;
                write_zeros(&mut file, pad_len)?;
                cursor = aligned_offset;
            }
            let mut padded = ext.bytes;
            let aligned_size = align_up_4k(padded.len() as u64) as usize;
            if aligned_size > padded.len() {
                padded.resize(aligned_size, 0);
            }
            let digest = *blake3::hash(&padded).as_bytes();
            file.write_all(&padded)?;
            let sec_id = next_section_id;
            next_section_id += 1;
            toc.push(TocEntry {
                section_id: sec_id,
                kind: SectionKind::CowExtent,
                file_offset: cursor,
                byte_len: padded.len() as u64,
                blake3: digest,
            });
            cow_metas.push(CowExtentMeta {
                allocation_base: ext.allocation_base,
                size: padded.len() as u64,
                extent_gen: ext.extent_gen,
                executable: ext.executable,
                toc_section_id: sec_id,
                file_offset: cursor,
                sub_protections: ext.sub_protections,
                blake3: digest,
            });
            cursor += padded.len() as u64;
        }

        let mut private_blob: Vec<u8> = Vec::new();
        let mut priv_metas = Vec::with_capacity(self.private_allocations.len());
        for alloc in self.private_allocations {
            let mut spans_meta = Vec::with_capacity(alloc.committed_spans.len());
            for span in alloc.committed_spans {
                let payload_offset = private_blob.len() as u64;
                let digest = *blake3::hash(&span.bytes).as_bytes();
                let size = span.bytes.len() as u64;
                private_blob.extend_from_slice(&span.bytes);
                spans_meta.push(CommittedSpanMeta {
                    base: span.base,
                    size,
                    protect: span.protect,
                    allocation_protect: span.allocation_protect,
                    payload_offset,
                    blake3: digest,
                });
            }
            priv_metas.push(PrivateAllocationMeta {
                allocation_base: alloc.allocation_base,
                reserve_size: alloc.reserve_size,
                is_image_data: alloc.is_image_data,
                module_base: alloc.module_base,
                guard_spans: alloc.guard_spans,
                committed_spans: spans_meta,
            });
        }

        let private_payload_section_id = if !private_blob.is_empty() {
            let sec_id = next_section_id;
            next_section_id += 1;
            let digest = *blake3::hash(&private_blob).as_bytes();
            file.write_all(&private_blob)?;
            toc.push(TocEntry {
                section_id: sec_id,
                kind: SectionKind::PrivatePages,
                file_offset: cursor,
                byte_len: private_blob.len() as u64,
                blake3: digest,
            });
            cursor += private_blob.len() as u64;
            Some(sec_id)
        } else {
            None
        };

        let mut dirty_blob: Vec<u8> = Vec::new();
        let mut dirty_metas = Vec::with_capacity(self.dirty_pages.len());
        for dp in self.dirty_pages {
            if dp.bytes.len() as u64 != PAGE_SIZE {
                bail!("dirty page at 0x{:x} has invalid size {}", dp.page_va, dp.bytes.len());
            }
            let payload_offset = dirty_blob.len() as u64;
            let digest = *blake3::hash(&dp.bytes).as_bytes();
            dirty_blob.extend_from_slice(&dp.bytes);
            dirty_metas.push(DirtyPageMeta {
                page_va: dp.page_va,
                protect: dp.protect,
                payload_offset,
                blake3: digest,
            });
        }

        let incremental_payload_section_id = if !dirty_blob.is_empty() {
            let sec_id = next_section_id;
            next_section_id += 1;
            let digest = *blake3::hash(&dirty_blob).as_bytes();
            file.write_all(&dirty_blob)?;
            toc.push(TocEntry {
                section_id: sec_id,
                kind: SectionKind::IncrementalPages,
                file_offset: cursor,
                byte_len: dirty_blob.len() as u64,
                blake3: digest,
            });
            cursor += dirty_blob.len() as u64;
            Some(sec_id)
        } else {
            None
        };

        let mut flags = 0u32;
        if self.incremental_parent.is_some() {
            flags |= FLAG_INCREMENTAL;
        }
        if self.tree_manifest.is_some() {
            flags |= FLAG_PROCESS_TREE;
        }

        let gpu_state = if let Some(mut gpu_in) = self.gpu_checkpoint {
            flags |= FLAG_HAS_CUDA_GPU;
            let gpu_sec_id = if let Some(ref pfile) = gpu_in.payload_file {
                let mut src = File::open(pfile)
                    .with_context(|| format!("opening staged GPU payload {}", pfile.display()))?;
                let total_len = src.metadata()?.len();
                if total_len > 0 {
                    let sec_id = next_section_id;
                    next_section_id += 1;
                    let mut hasher = blake3::Hasher::new();
                    let mut buf = vec![0u8; 256 * 1024];
                    let mut remaining = total_len;
                    while remaining > 0 {
                        let ask = (remaining as usize).min(buf.len());
                        src.read_exact(&mut buf[..ask])?;
                        hasher.update(&buf[..ask]);
                        file.write_all(&buf[..ask])?;
                        remaining -= ask as u64;
                    }
                    let digest = *hasher.finalize().as_bytes();
                    toc.push(TocEntry {
                        section_id: sec_id,
                        kind: SectionKind::GpuVramPayload,
                        file_offset: cursor,
                        byte_len: total_len,
                        blake3: digest,
                    });
                    cursor += total_len;
                    Some(sec_id)
                } else {
                    None
                }
            } else if !gpu_in.payload_blob.is_empty() {
                let sec_id = next_section_id;
                next_section_id += 1;
                let digest = *blake3::hash(&gpu_in.payload_blob).as_bytes();
                file.write_all(&gpu_in.payload_blob)?;
                toc.push(TocEntry {
                    section_id: sec_id,
                    kind: SectionKind::GpuVramPayload,
                    file_offset: cursor,
                    byte_len: gpu_in.payload_blob.len() as u64,
                    blake3: digest,
                });
                cursor += gpu_in.payload_blob.len() as u64;
                Some(sec_id)
            } else {
                None
            };
            gpu_in.state.gpu_payload_section_id = gpu_sec_id;
            Some(gpu_in.state)
        } else {
            None
        };

        let metadata = ImageMetadata {
            manifest: self.manifest,
            modules: self.modules,
            threads: self.threads,
            handles: self.handles,
            bootstrap_heap_chunks: self.bootstrap_heap_chunks,
            cow_extents: cow_metas,
            private_allocations: priv_metas,
            private_payload_section_id,
            incremental_parent: self.incremental_parent,
            dirty_pages: dirty_metas,
            incremental_payload_section_id,
            unmapped_extents: self.unmapped_extents,
            protection_updates: self.protection_updates,
            iocp_associations: self.iocp_associations,
            queued_iocp_packets: self.queued_iocp_packets,
            wait_completion_packets: self.wait_completion_packets,
            pending_accept_ex: self.pending_accept_ex,
            pending_wsa_recv: self.pending_wsa_recv,
            shared_sections: self.shared_sections,
            shared_section_views: self.shared_section_views,
            console_state: self.console_state,
            frozen_native_heaps: self.frozen_native_heaps,
            frozen_heap_ranges: self.frozen_heap_ranges,
            crt_fds: self.crt_fds,
            late_attach_warnings: self.late_attach_warnings,
            gpu_state,
            tree_manifest: self.tree_manifest,
        };

        let meta_bytes = bincode::serialize(&metadata).context("serializing image metadata")?;
        let meta_digest = *blake3::hash(&meta_bytes).as_bytes();
        let meta_sec_id = next_section_id;
        file.write_all(&meta_bytes)?;
        toc.push(TocEntry {
            section_id: meta_sec_id,
            kind: SectionKind::Metadata,
            file_offset: cursor,
            byte_len: meta_bytes.len() as u64,
            blake3: meta_digest,
        });
        cursor += meta_bytes.len() as u64;

        let toc_offset = cursor;
        let toc_bytes = bincode::serialize(&toc).context("serializing image toc")?;
        let toc_len = toc_bytes.len() as u64;
        let toc_blake3 = *blake3::hash(&toc_bytes).as_bytes();
        file.write_all(&toc_bytes)?;

        let image_id = FileHeader::compute_image_id(IMAGE_VERSION, flags, toc_offset, toc_len, &toc_blake3);
        let header = FileHeader {
            magic: IMAGE_MAGIC,
            version: IMAGE_VERSION,
            flags,
            toc_offset,
            toc_len,
            toc_blake3,
            image_id,
        };

        file.seek(SeekFrom::Start(0))?;
        file.write_all(&header.to_bytes())?;
        file.sync_all()?;
        Ok(header)
    }
}

fn write_zeros(file: &mut File, mut count: usize) -> std::io::Result<()> {
    let chunk = [0u8; 8192];
    while count > 0 {
        let step = count.min(chunk.len());
        file.write_all(&chunk[..step])?;
        count -= step;
    }
    Ok(())
}

pub fn load_and_verify(path: &Path, verify_all_payloads: bool) -> Result<VerifiedImage> {
    let mut file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let file_size = file.metadata()?.len();
    if file_size < HEADER_SIZE as u64 {
        return Err(FormatError::Truncated.into());
    }
    let mut hdr_buf = [0u8; HEADER_SIZE];
    file.read_exact(&mut hdr_buf)?;
    let header = FileHeader::from_bytes(&hdr_buf)?;

    if header.toc_offset.saturating_add(header.toc_len) > file_size {
        return Err(FormatError::Truncated.into());
    }
    file.seek(SeekFrom::Start(header.toc_offset))?;
    let mut toc_bytes = vec![0u8; header.toc_len as usize];
    file.read_exact(&mut toc_bytes)?;
    if *blake3::hash(&toc_bytes).as_bytes() != header.toc_blake3 {
        return Err(FormatError::TocDigestMismatch.into());
    }
    let toc: Vec<TocEntry> = bincode::deserialize(&toc_bytes).context("deserializing toc")?;

    let mut metadata_opt: Option<ImageMetadata> = None;
    for entry in &toc {
        if entry.file_offset.saturating_add(entry.byte_len) > file_size {
            return Err(FormatError::Truncated.into());
        }
        if entry.kind == SectionKind::Metadata || verify_all_payloads {
            let digest = hash_file_range(&mut file, entry.file_offset, entry.byte_len)?;
            if digest != entry.blake3 {
                return Err(FormatError::SectionDigestMismatch {
                    section_id: entry.section_id,
                    kind: entry.kind,
                }
                .into());
            }
            if entry.kind == SectionKind::Metadata {
                file.seek(SeekFrom::Start(entry.file_offset))?;
                let mut meta_buf = vec![0u8; entry.byte_len as usize];
                file.read_exact(&mut meta_buf)?;
                let decoded_meta = if header.version == LEGACY_IMAGE_VERSION_V4 {
                    let v4: ImageMetadataV4 = bincode::deserialize(&meta_buf)
                        .context("deserializing legacy v4 metadata")?;
                    ImageMetadata::from(v4)
                } else if header.version == LEGACY_IMAGE_VERSION_V5 {
                    let v5: ImageMetadataV5 = bincode::deserialize(&meta_buf)
                        .context("deserializing legacy v5 metadata")?;
                    ImageMetadata {
                        manifest: v5.manifest,
                        modules: v5
                            .modules
                            .into_iter()
                            .map(|m| ModuleRecord {
                                full_path: m.full_path,
                                basename_lower: m.basename_lower,
                                base: m.base,
                                size: m.size,
                                pe_timestamp: m.pe_timestamp,
                                file_size: m.file_size,
                                tier: m.tier,
                                security_cookie_va: m.security_cookie_va,
                                security_cookie_value: m.security_cookie_value,
                                tls_index_va: m.tls_index_va,
                                tls_template_len: m.tls_template_len,
                                text_blake3: m.text_blake3,
                                named_exports: Vec::new(),
                            })
                            .collect(),
                        threads: v5.threads.into_iter().map(ThreadRecord::from).collect(),
                        handles: v5.handles,
                        bootstrap_heap_chunks: v5.bootstrap_heap_chunks,
                        cow_extents: v5.cow_extents,
                        private_allocations: v5.private_allocations,
                        private_payload_section_id: v5.private_payload_section_id,
                        incremental_parent: v5.incremental_parent,
                        dirty_pages: v5.dirty_pages,
                        incremental_payload_section_id: v5.incremental_payload_section_id,
                        unmapped_extents: v5.unmapped_extents,
                        protection_updates: v5.protection_updates,
                        iocp_associations: v5.iocp_associations,
                        queued_iocp_packets: v5.queued_iocp_packets,
                        wait_completion_packets: v5.wait_completion_packets,
                        pending_accept_ex: v5.pending_accept_ex,
                        pending_wsa_recv: v5.pending_wsa_recv,
                        shared_sections: v5.shared_sections,
                        shared_section_views: v5.shared_section_views,
                        console_state: v5.console_state,
                        frozen_native_heaps: v5.frozen_native_heaps,
                        frozen_heap_ranges: v5.frozen_heap_ranges,
                        crt_fds: v5.crt_fds,
                        late_attach_warnings: v5.late_attach_warnings,
                        gpu_state: v5.gpu_state,
                        tree_manifest: v5.tree_manifest,
                    }
                } else {
                    bincode::deserialize(&meta_buf).context("deserializing v6 metadata")?
                };
                metadata_opt = Some(decoded_meta);
            }
        }
    }

    let metadata = metadata_opt.ok_or_else(|| anyhow::anyhow!("missing metadata section in toc"))?;
    for ext in &metadata.cow_extents {
        if ext.file_offset % ALLOC_GRANULARITY != 0 || ext.allocation_base % ALLOC_GRANULARITY != 0 {
            return Err(FormatError::UnalignedCowExtent {
                allocation_base: ext.allocation_base,
                file_offset: ext.file_offset,
            }
            .into());
        }
    }

    Ok(VerifiedImage {
        header,
        toc,
        metadata,
        file_size,
    })
}

pub fn read_section_bytes(path: &Path, toc: &[TocEntry], section_id: u32) -> Result<Vec<u8>> {
    let entry = toc
        .iter()
        .find(|e| e.section_id == section_id)
        .ok_or_else(|| anyhow::anyhow!("section {section_id} not found"))?;
    let mut file = File::open(path)?;
    file.seek(SeekFrom::Start(entry.file_offset))?;
    let mut buf = vec![0u8; entry.byte_len as usize];
    file.read_exact(&mut buf)?;
    if *blake3::hash(&buf).as_bytes() != entry.blake3 {
        return Err(FormatError::SectionDigestMismatch {
            section_id: entry.section_id,
            kind: entry.kind,
        }
        .into());
    }
    Ok(buf)
}

pub fn locate_section_file_span(toc: &[TocEntry], section_id: u32) -> Result<(u64, u64)> {
    let entry = toc
        .iter()
        .find(|e| e.section_id == section_id)
        .ok_or_else(|| anyhow::anyhow!("section {section_id} not found"))?;
    Ok((entry.file_offset, entry.byte_len))
}

fn hash_file_range(file: &mut File, offset: u64, mut remaining: u64) -> Result<[u8; 32]> {
    file.seek(SeekFrom::Start(offset))?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; 64 * 1024];
    while remaining > 0 {
        let step = (remaining as usize).min(buf.len());
        file.read_exact(&mut buf[..step])?;
        hasher.update(&buf[..step]);
        remaining -= step as u64;
    }
    Ok(*hasher.finalize().as_bytes())
}

pub fn hex_digest(bytes: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_manifest() -> ImageManifest {
        ImageManifest {
            schema_version: IMAGE_VERSION,
            os_version: "10.0.26300".into(),
            os_build: 26300,
            arch: "x86_64".into(),
            exe_path: r"C:\bin\app.exe".into(),
            command_line: r"app.exe --work".into(),
            working_dir: r"C:\bin".into(),
            environment_block: vec![("K".into(), "V".into())],
            exe_size: 4096,
            exe_blake3: [7u8; 32],
            original_pid: 1234,
            saved_process_heap: 0x20000,
            captured_unix_ms: 1000,
            runtime_instrumented: true,
            heap_arena_cursor: HEAP_ARENA_BASE + 0x10000,
            valloc_arena_cursor: VALLOC_ARENA_BASE,
            write_watch_epoch: 0,
            process_cookie: 0,
            tls_bitmap_low: 0,
            tls_expansion_bitmap: Vec::new(),
        }
    }

    #[test]
    fn roundtrip_and_64k_alignment_and_tamper_detection() {
        let dir = std::env::temp_dir().join(format!("ntcr-fmt-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let img_path = dir.join("sample.ntcr");

        let builder = ImageBuilder {
            manifest: sample_manifest(),
            modules: vec![],
            threads: vec![],
            handles: vec![],
            bootstrap_heap_chunks: vec![BootstrapHeapChunk { addr: 0x20000, size: 128 }],
            cow_extents: vec![CowExtentInput {
                allocation_base: HEAP_ARENA_BASE,
                extent_gen: 1,
                executable: false,
                sub_protections: vec![SubPageProtection {
                    offset: 0,
                    size: 0x10000,
                    protect: 0x04,
                }],
                bytes: vec![0xAB; 0x10000],
            }],
            private_allocations: vec![PrivateAllocationInput {
                allocation_base: 0x500000,
                reserve_size: 0x100000,
                is_image_data: false,
                module_base: None,
                guard_spans: vec![],
                committed_spans: vec![PrivateSpanInput {
                    base: 0x5FF000,
                    protect: 0x04,
                    allocation_protect: 0x04,
                    bytes: vec![0xCD; 0x1000],
                }],
            }],
            incremental_parent: None,
            dirty_pages: vec![],
            unmapped_extents: vec![],
            protection_updates: vec![],
            iocp_associations: vec![],
            queued_iocp_packets: vec![],
            wait_completion_packets: vec![],
            pending_accept_ex: vec![],
            pending_wsa_recv: vec![],
            shared_sections: vec![],
            shared_section_views: vec![],
            console_state: None,
            frozen_native_heaps: vec![],
            frozen_heap_ranges: vec![],
            crt_fds: vec![],
            late_attach_warnings: vec![],
            gpu_checkpoint: None,
            tree_manifest: None,
        };

        let hdr = builder.write_to_path(&img_path).unwrap();
        let verified = load_and_verify(&img_path, true).unwrap();
        assert_eq!(verified.header.image_id, hdr.image_id);
        assert_eq!(verified.metadata.cow_extents.len(), 1);
        assert_eq!(verified.metadata.cow_extents[0].file_offset % ALLOC_GRANULARITY, 0);

        let mut raw = std::fs::read(&img_path).unwrap();
        let flip_idx = (verified.metadata.cow_extents[0].file_offset + 123) as usize;
        raw[flip_idx] ^= 0x01;
        let bad_path = dir.join("corrupt.ntcr");
        std::fs::write(&bad_path, &raw).unwrap();
        assert!(load_and_verify(&bad_path, true).is_err());

        let v4_meta = ImageMetadataV4 {
            manifest: sample_manifest(),
            modules: vec![ModuleRecordV4 {
                full_path: r"C:\Windows\System32\ntdll.dll".into(),
                basename_lower: "ntdll.dll".into(),
                base: 0x7FF8_0000_0000,
                size: 0x20_0000,
                pe_timestamp: 123,
                file_size: 2048,
                tier: ModuleTier::Substrate,
                security_cookie_va: Some(0x7FF8_0010_0000),
                security_cookie_value: Some(0x1122_3344_5566_7788),
                tls_index_va: None,
                tls_template_len: 0,
            }],
            threads: vec![],
            handles: vec![],
            bootstrap_heap_chunks: vec![],
            cow_extents: vec![],
            private_allocations: vec![],
            private_payload_section_id: None,
            incremental_parent: None,
            dirty_pages: vec![],
            incremental_payload_section_id: None,
            unmapped_extents: vec![],
            protection_updates: vec![],
            iocp_associations: vec![],
            queued_iocp_packets: vec![],
            wait_completion_packets: vec![],
            pending_accept_ex: vec![],
            pending_wsa_recv: vec![],
            shared_sections: vec![],
            shared_section_views: vec![],
            console_state: None,
            frozen_native_heaps: vec![],
            frozen_heap_ranges: vec![],
            crt_fds: vec![],
            late_attach_warnings: vec![],
            gpu_state: None,
            tree_manifest: None,
        };
        let v4_meta_bytes = bincode::serialize(&v4_meta).unwrap();
        let v4_toc = vec![TocEntry {
            section_id: 1,
            kind: SectionKind::Metadata,
            file_offset: HEADER_SIZE as u64,
            byte_len: v4_meta_bytes.len() as u64,
            blake3: *blake3::hash(&v4_meta_bytes).as_bytes(),
        }];
        let v4_toc_bytes = bincode::serialize(&v4_toc).unwrap();
        let v4_toc_off = HEADER_SIZE as u64 + v4_meta_bytes.len() as u64;
        let v4_toc_digest = *blake3::hash(&v4_toc_bytes).as_bytes();
        let v4_hdr = FileHeader {
            magic: IMAGE_MAGIC,
            version: LEGACY_IMAGE_VERSION_V4,
            flags: 0,
            toc_offset: v4_toc_off,
            toc_len: v4_toc_bytes.len() as u64,
            toc_blake3: v4_toc_digest,
            image_id: FileHeader::compute_image_id(
                LEGACY_IMAGE_VERSION_V4,
                0,
                v4_toc_off,
                v4_toc_bytes.len() as u64,
                &v4_toc_digest,
            ),
        };
        let mut v4_file_bytes = Vec::new();
        v4_file_bytes.extend_from_slice(&v4_hdr.to_bytes());
        v4_file_bytes.extend_from_slice(&v4_meta_bytes);
        v4_file_bytes.extend_from_slice(&v4_toc_bytes);
        let v4_path = dir.join("legacy_v4.ntcr");
        std::fs::write(&v4_path, &v4_file_bytes).unwrap();
        let loaded_v4 = load_and_verify(&v4_path, true).unwrap();
        assert_eq!(loaded_v4.header.version, LEGACY_IMAGE_VERSION_V4);
        assert_eq!(loaded_v4.metadata.modules.len(), 1);
        assert_eq!(loaded_v4.metadata.modules[0].basename_lower, "ntdll.dll");
        assert_eq!(loaded_v4.metadata.modules[0].text_blake3, [0u8; 32]);

        let _ = std::fs::remove_dir_all(&dir);
    }
}

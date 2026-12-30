use serde::{Deserialize, Serialize};
use std::path::PathBuf;

pub const ENV_SESSION_DIR: &str = "NTCR_SESSION_DIR";
pub const ENV_GUARD_PIPE: &str = "NTCR_GUARD_PIPE";
pub const ENV_GUARD_TOKEN: &str = "NTCR_GUARD_TOKEN";
pub const ENV_CTL_PIPE: &str = "NTCR_CTL_PIPE";
pub const ENV_BRANCH_ID: &str = "NTCR_BRANCH_ID";
pub const ENV_RESTORE_IMAGE: &str = "NTCR_RESTORE_IMAGE";
pub const ENV_RESTORE_READY_EVENT: &str = "NTCR_RESTORE_READY_EVENT";
pub const ENV_OVERLAY_ROOT: &str = "NTCR_OVERLAY_ROOT";
pub const ENV_WORKSPACE_ROOT: &str = "NTCR_WORKSPACE_ROOT";
pub const ENV_REPLAY_ORIG_WORKSPACE: &str = "NTCR_REPLAY_ORIG_WORKSPACE";
pub const ENV_POLICY_FILE: &str = "NTCR_POLICY_FILE";
pub const ENV_POLICY_HASH: &str = "NTCR_POLICY_HASH";
pub const ENV_INBOX_PATH: &str = "NTCR_INBOX_PATH";
pub const ENV_RUNTIME_DLL: &str = "NTCR_RUNTIME_DLL";
pub const ENV_STRICT_FIDELITY: &str = "NTCR_STRICT_FIDELITY";
pub const ENV_INPROC_FIDELITY_FILE: &str = "NTCR_INPROC_FIDELITY_FILE";
pub const ENV_VIRTUAL_PID: &str = "NTCR_VIRTUAL_PID";
pub const ENV_VIRTUAL_PPID: &str = "NTCR_VIRTUAL_PPID";
pub const ENV_TREE_THAW_EVENT: &str = "NTCR_TREE_THAW_EVENT";
pub const ENV_TCP_RECONNECT_FILE: &str = "NTCR_TCP_RECONNECT_FILE";
pub const ENV_TCP_ESCROW_PIPE: &str = "NTCR_TCP_ESCROW_PIPE";
pub const ENV_GPU_SHARED_EXTENTS_FILE: &str = "NTCR_GPU_SHARED_EXTENTS_FILE";
pub const ENV_PROBE_DLL: &str = "NTCR_PROBE_DLL";
pub const ENV_RESTORE_SHM: &str = "NTCR_RESTORE_SHM";
pub const ENV_RESTORE_SHM_LEN: &str = "NTCR_RESTORE_SHM_LEN";
pub const ENV_MIGRATION_ACTIVATE_EVENT: &str = "NTCR_MIGRATION_ACTIVATE_EVENT";
pub const ENV_ALLOW_PORTABLE_CUDA: &str = "NTCR_ALLOW_PORTABLE_CUDA";
pub const ENV_GPU_SHARED_EXTENTS_INLINE: &str = "NTCR_GPU_SHARED_EXTENTS_INLINE";
pub const ENV_TCP_RECONNECT_INLINE: &str = "NTCR_TCP_RECONNECT_INLINE";

pub const PROBE_SHM_MAGIC: u64 = 0x4E54_4352_5052_4F42;
pub const PROBE_HEADER_BYTES: usize = 512;
pub const PROBE_MAX_SLABS: usize = 16;

#[repr(C)]
pub struct ProbeShmHeader {
    pub magic: u64,
    pub shm_total_bytes: u64,
    pub phase: std::sync::atomic::AtomicU32,
    pub probe_tid: std::sync::atomic::AtomicU32,
    pub probe_shm_base: std::sync::atomic::AtomicU64,
    pub probe_shm_size: std::sync::atomic::AtomicU64,
    pub req_offset: u64,
    pub req_len: u64,
    pub resp_offset: u64,
    pub resp_len: std::sync::atomic::AtomicU64,
    pub slab_count: std::sync::atomic::AtomicU32,
    pub _pad: u32,
    pub slab_bases: [std::sync::atomic::AtomicU64; PROBE_MAX_SLABS],
    pub slab_sizes: [std::sync::atomic::AtomicU64; PROBE_MAX_SLABS],
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeCrtLayout {
    pub crt_module: String,
    pub pioinfo_table_va: u64,
    pub block_bits: u32,
    pub max_blocks: u32,
    pub stride: u32,
    pub off_osfhnd: u32,
    pub off_osfile: u32,
    pub off_textmode: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LateAttachProbeInput {
    pub go_event_name: String,
    pub done_event_name: String,
    pub exit_event_name: String,
    pub candidate_afd_handles: Vec<u64>,
    pub candidate_iocp_handles: Vec<u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LateAttachProbeReport {
    pub process_cookie: u32,
    pub crt_layouts: Vec<ProbeCrtLayout>,
    pub winsock_sockets: Vec<LedgerWinsockSocket>,
    pub queued_iocp_packets: Vec<LedgerQueuedPacket>,
    pub frozen_native_heaps: Vec<u64>,
    pub frozen_heap_ranges: Vec<(u64, u64)>,
    pub bootstrap_chunks: Vec<(u64, u64)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum PathAction {
    Allow,
    Deny,
    ProtectRollback,
    CowOverlay,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileRule {
    pub id: String,
    pub path_prefix: String,
    pub write_action: PathAction,
    pub delete_or_rename_action: PathAction,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegistryRule {
    pub id: String,
    pub key_prefix: String,
    pub action: PathAction,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkEndpointRule {
    pub host_or_ip: String,
    pub port: Option<u16>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuardPolicy {
    pub policy_id: String,
    pub file_rules: Vec<FileRule>,
    pub registry_rules: Vec<RegistryRule>,
    pub allow_outbound_network: bool,
    pub allowed_endpoints: Vec<NetworkEndpointRule>,
    pub allow_child_processes: bool,
    pub max_rollbacks: u32,
    pub cow_workspace: Option<PathBuf>,
}

impl Default for GuardPolicy {
    fn default() -> Self {
        Self {
            policy_id: "default-deny".into(),
            file_rules: Vec::new(),
            registry_rules: Vec::new(),
            allow_outbound_network: false,
            allowed_endpoints: Vec::new(),
            allow_child_processes: false,
            max_rollbacks: 3,
            cow_workspace: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum SyscallKind {
    FileWrite { path: String, create_disposition: u32, access_mask: u32 },
    FileDelete { path: String },
    FileRename { src_path: String, dst_path: String },
    FileHardlink { src_path: String, dst_path: String },
    RegistryWrite { key_path: String, value_name: String },
    RegistryDelete { key_path: String },
    NetConnect { remote_ip: String, remote_port: u16 },
    ProcessSpawn { exe_path: String, command_line: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum RuntimeToGuardMsg {
    Hello {
        pid: u32,
        branch_id: String,
        #[serde(default)]
        auth_token: String,
        #[serde(default)]
        policy_hash: String,
    },
    PreSyscallCheck {
        pid: u32,
        tid: u32,
        rule_id: String,
        event: SyscallKind,
        #[serde(default)]
        auth_token: String,
    },
    ActionBoundary {
        pid: u32,
        step_name: String,
        #[serde(default)]
        auth_token: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum GuardToRuntimeMsg {
    Ack,
    Allow,
    RedirectFile { new_win32_path: String },
    Deny { ntstatus: i32 },
    TrapAndFreeze { incident_id: String },
    BoundaryCheckpointed { generation: u32, image_path: String },
    BoundaryFailed { reason: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LedgerSyncObject {
    pub handle_value: u64,
    pub kind: LedgerObjectKind,
    pub object_name: String,
    pub manual_reset: bool,
    pub initial_state: i32,
    pub max_count: i32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LedgerObjectKind {
    Event,
    Mutant,
    Semaphore,
    Section,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParentGpuExtentHint {
    pub extent_id: u32,
    pub dptr: u64,
    pub size: u64,
    pub immutable_sealed: bool,
    #[serde(default)]
    pub lineage_id: [u8; 16],
    pub chunk_digests: Vec<[u8; 32]>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ParentGpuHintsEnvelope {
    pub session_lineage_id: [u8; 16],
    pub extents: Vec<ParentGpuExtentHint>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum SharedGpuHandleKind {
    Win32NtHandle { duplicated_handle_value: u64 },
    Win32KmtHandle { kmt_handle: u32 },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SharedGpuExtentSpec {
    pub extent_id: u32,
    pub dptr: u64,
    pub size: u64,
    pub handle: SharedGpuHandleKind,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ControlRequest {
    Ping,
    PrepareCheckpoint {
        quiesce_workers: bool,
        #[serde(default)]
        parent_gpu_hints: Vec<ParentGpuExtentHint>,
        #[serde(default)]
        parent_gpu_hints_file: Option<String>,
    },
    ExportSealedGpuShm,
    ReleaseSealedGpuShm,
    PrepareMigrationCutoverShm {
        #[serde(default)]
        parent_gpu_hints: Vec<ParentGpuExtentHint>,
        #[serde(default)]
        parent_gpu_hints_shm: Option<(String, usize)>,
    },
    ResumeExecution,
    QueryRuntimeState,
    SetWriteWatchEpoch { epoch: u64 },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LedgerIocpPort {
    pub handle_value: u64,
    pub concurrent_threads: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LedgerIocpAssociation {
    pub file_or_socket_handle: u64,
    pub iocp_handle: u64,
    pub completion_key: u64,
    #[serde(default)]
    pub completion_notification_flags: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LedgerQueuedPacket {
    pub iocp_handle: u64,
    pub key_context: u64,
    pub apc_context: u64,
    pub status: i32,
    pub information: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LedgerWaitPacket {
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

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct InprocFidelityReport {
    pub worker_handles_failed: Vec<u64>,
    pub sockets_failed: Vec<u64>,
    pub socket_ephemeral_fallbacks: Vec<(u64, u16)>,
    pub wait_packets_failed: Vec<u64>,
    pub iocp_associations_failed: Vec<u64>,
    pub iocp_packets_failed: usize,
    #[serde(default)]
    pub gpu_restore_error: Option<String>,
    #[serde(default)]
    pub gpu_shared_imported_bytes: u64,
    #[serde(default)]
    pub gpu_shared_imported_extents: usize,
    #[serde(default)]
    pub substrate_modules_shifted: usize,
    #[serde(default)]
    pub substrate_rip_relocated: usize,
    #[serde(default)]
    pub substrate_return_slots_relocated: usize,
    #[serde(default)]
    pub gs_canaries_rekeyed: usize,
    #[serde(default)]
    pub iat_slots_preserved: usize,
    #[serde(default)]
    pub delay_iat_slots_handled: usize,
    #[serde(default)]
    pub export_fn_ptrs_relocated: usize,
    #[serde(default)]
    pub cross_build_exports_rebound: usize,
    #[serde(default)]
    pub cross_build_error: Option<String>,
    #[serde(default)]
    pub restored_listen_ports: Vec<u16>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LedgerWinsockSocket {
    pub handle_value: u64,
    pub af: i32,
    pub sock_type: i32,
    pub protocol: i32,
    pub wsa_flags: u32,
    pub reuse_addr: bool,
    pub tcp_nodelay: bool,
    pub ipv6_v6only: Option<bool>,
    pub bound_sockaddr: Vec<u8>,
    pub listening_backlog: Option<i32>,
    #[serde(default)]
    pub peer_sockaddr: Vec<u8>,
    #[serde(default)]
    pub is_accepted_peer: bool,
    #[serde(default)]
    pub non_blocking: bool,
    #[serde(default)]
    pub unread_recv_bytes: Vec<u8>,
    #[serde(default)]
    pub escrow_id: [u8; 16],
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LedgerPendingWsaRecv {
    pub socket: u64,
    pub buffers: Vec<(u64, u32)>,
    pub flags: u32,
    pub overlapped_va: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LedgerMappedSectionView {
    pub view_base: u64,
    pub view_size: u64,
    pub section_handle: u64,
    #[serde(default)]
    pub section_name: String,
    pub file_offset: u64,
    pub protect: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum TcpReconnectAction {
    ListenAndAcceptOnce {
        rendezvous_port: u16,
        is_ipv6: bool,
        handshake_token: [u8; 16],
    },
    ConnectToPeer {
        target_port: u16,
        is_ipv6: bool,
        handshake_token: [u8; 16],
        #[serde(default)]
        target_ip: Option<String>,
    },
    AdoptEscrowedProtocolInfo {
        proto_info_bytes: Vec<u8>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EscrowedSocketMeta {
    #[serde(default)]
    pub escrow_id: [u8; 16],
    pub source_pid: u32,
    pub source_socket_handle: u64,
    pub bound_sockaddr: Vec<u8>,
    pub peer_sockaddr: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WantedEscrowSocket {
    pub socket_handle: u64,
    #[serde(default)]
    pub escrow_id: [u8; 16],
    pub bound_sockaddr: Vec<u8>,
    pub peer_sockaddr: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum EscrowControlReq {
    Status,
    QueryEscrowPid,
    RegisterSocket {
        meta: EscrowedSocketMeta,
        proto_info_bytes: Vec<u8>,
    },
    DuplicateForRestore {
        target_pid: u32,
        wanted_sockets: Vec<WantedEscrowSocket>,
    },
    ReleaseAdopted {
        adopted_source_handles: Vec<(u32, u64)>,
    },
    ReleaseById {
        escrow_id: [u8; 16],
        bound_sockaddr: Vec<u8>,
        peer_sockaddr: Vec<u8>,
    },
    ReleaseByEndpoints {
        bound_sockaddr: Vec<u8>,
        peer_sockaddr: Vec<u8>,
    },
    Shutdown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum EscrowControlResp {
    Status {
        escrowed_count: usize,
        escrow_pid: u32,
    },
    EscrowPid(u32),
    Registered {
        escrow_slot: u64,
    },
    DuplicatedForRestore {
        items: Vec<(u64, u32, u64, Vec<u8>)>,
    },
    Ack,
    Error(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TcpReconnectDirective {
    pub socket_handle: u64,
    pub action: TcpReconnectAction,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ProxyControlReq {
    Status,
    FreezeAndPrepareHandoff,
    PrepareMigrationCutover,
    DrainPrevBackendTx,
    VerifyMigrationCutoverReady {
        #[serde(default)]
        new_target: Option<String>,
    },
    CommitMigrationCutover {
        #[serde(default)]
        new_target: Option<String>,
    },
    AbortHandoff,
    Shutdown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyHandoffSession {
    pub backend_peer_sockaddr: Vec<u8>,
    pub handoff_port: u16,
    #[serde(default)]
    pub handoff_ip: String,
    pub handshake_token: [u8; 16],
    pub buffered_client_bytes: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ProxyControlResp {
    Status {
        active_sessions: usize,
        frozen: bool,
    },
    HandoffReady {
        sessions: Vec<ProxyHandoffSession>,
    },
    Ack,
    Error(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LedgerPendingAcceptEx {
    pub listen_socket: u64,
    pub accept_socket: u64,
    pub output_buf_va: u64,
    pub receive_data_len: u32,
    pub local_addr_len: u32,
    pub remote_addr_len: u32,
    pub overlapped_va: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LedgerNamedPipe {
    pub handle_value: u64,
    pub full_pipe_name: String,
    pub is_server: bool,
    pub open_mode: u32,
    pub pipe_mode: u32,
    pub max_instances: u32,
    pub out_buffer_size: u32,
    pub in_buffer_size: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeStateSnapshot {
    pub pid: u32,
    pub control_tid: u32,
    pub heap_arena_extents: Vec<(u64, u64)>,
    pub valloc_arena_extents: Vec<(u64, u64)>,
    #[serde(default)]
    pub bootstrap_chunks: Vec<(u64, u64)>,
    #[serde(default)]
    pub frozen_native_heaps: Vec<u64>,
    #[serde(default)]
    pub frozen_heap_ranges: Vec<(u64, u64)>,
    #[serde(default)]
    pub excluded_mirror_ranges: Vec<(u64, u64)>,
    #[serde(default)]
    pub crt_layouts: Vec<ProbeCrtLayout>,
    #[serde(default)]
    pub process_cookie: u32,
    pub sync_objects: Vec<LedgerSyncObject>,
    pub tracked_worker_tids: Vec<u32>,
    pub workers_parked: u32,
    #[serde(default)]
    pub all_workers_quiesced: bool,
    #[serde(default)]
    pub iocp_ports: Vec<LedgerIocpPort>,
    #[serde(default)]
    pub iocp_associations: Vec<LedgerIocpAssociation>,
    #[serde(default)]
    pub queued_iocp_packets: Vec<LedgerQueuedPacket>,
    #[serde(default)]
    pub wait_packets: Vec<LedgerWaitPacket>,
    #[serde(default)]
    pub winsock_sockets: Vec<LedgerWinsockSocket>,
    #[serde(default)]
    pub pending_accept_ex: Vec<LedgerPendingAcceptEx>,
    #[serde(default)]
    pub pending_wsa_recv: Vec<LedgerPendingWsaRecv>,
    #[serde(default)]
    pub named_pipes: Vec<LedgerNamedPipe>,
    #[serde(default)]
    pub mapped_section_views: Vec<LedgerMappedSectionView>,
    #[serde(default)]
    pub timer_periods: Vec<(u64, i32)>,
    #[serde(default)]
    pub timer_manual_reset: Vec<(u64, bool)>,
    #[serde(default)]
    pub extent_generations: Vec<(u64, u64)>,
    #[serde(default)]
    pub control_pipe_handles: Vec<u64>,
    #[serde(default)]
    pub virtual_pid: u32,
    #[serde(default)]
    pub virtual_tid_map: Vec<(u32, u32)>,
    #[serde(default)]
    pub write_watch_epoch: u64,
    #[serde(default)]
    pub gpu_staged_file: Option<String>,
    #[serde(default)]
    pub gpu_staged_payload_file: Option<String>,
    #[serde(default)]
    pub gpu_staged_shm_name: Option<String>,
    #[serde(default)]
    pub gpu_staged_shm_meta_len: usize,
    #[serde(default)]
    pub gpu_staged_shm_payload_len: usize,
    #[serde(default)]
    pub gpu_unsupported_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ControlResponse {
    Pong { pid: u32 },
    Prepared(RuntimeStateSnapshot),
    SealedGpuExported {
        has_cuda: bool,
        shm_name: Option<String>,
        meta_len: usize,
        payload_len: usize,
        unsupported_reason: Option<String>,
    },
    Resumed,
    State(RuntimeStateSnapshot),
    EpochSet,
    Error(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ViolationInboxEntry {
    pub incident_id: String,
    pub rollback_generation: u32,
    pub rollback_count: u32,
    pub rule_id: String,
    pub blocked_action: SyscallKind,
    pub timestamp_unix_ms: u64,
    pub pre_incident_image: String,
}

pub fn encode_frame<T: Serialize>(msg: &T) -> anyhow::Result<Vec<u8>> {
    let payload = bincode::serialize(msg)?;
    let len = payload.len() as u32;
    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.extend_from_slice(&len.to_le_bytes());
    frame.extend_from_slice(&payload);
    Ok(frame)
}

pub fn decode_frame<T: for<'de> Deserialize<'de>>(bytes: &[u8]) -> anyhow::Result<T> {
    let msg = bincode::deserialize(bytes)?;
    Ok(msg)
}

pub fn normalize_escrow_pipe_name(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.starts_with(r"\\.\pipe\") {
        trimmed.to_string()
    } else if trimmed.starts_with("ntcr_escrow_") {
        format!(r"\\.\pipe\{trimmed}")
    } else {
        format!(r"\\.\pipe\ntcr_escrow_{trimmed}")
    }
}

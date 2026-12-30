use crate::arena::{
    install_bootstrap_chunks, install_frozen_heap_metadata, record_mirror_mapped_range,
    refresh_virtual_pid_from_env, register_cross_build_export_remaps, register_known_process_heap,
    register_rebased_modules, register_restored_cow_extents, register_restored_stack_ranges,
    ReentrancyGuard, RuntimeInitMode,
};
use crate::control::start_control_server;
use crate::guard_hooks::{reinit_guard_post_restore, WsConnectFn, ORIG_WS_CONNECT};
use crate::install_runtime_core;
use crate::iocp::{
    clear_tid_remaps, mark_socket_escrow_adopted, rearm_wsa_recv_after_restore, register_tid_remap,
    rehydrate_iocp_and_sockets, seed_socket_recv_prefetch, store_orig_accept_ex,
    store_orig_connect_ex, AcceptExFn, NtAssociateWaitCompletionPacketFn,
    NtCreateWaitCompletionPacketFn, WsaBuf, WsaIoctlFn, WsaProtocolInfoWRaw, WsaSocketWFn,
    WsBindFn, WsClosesocketFn, WsGetpeernameFn, WsGetsocknameFn, WsIoctlsocketFn, WsListenFn,
    WsRecvFn, WsSendFn, WsSetsockoptFn, FN_GETPEERNAME, FN_GETSOCKNAME, FN_WS_SEND, ORIG_ACCEPT_EX,
    ORIG_NT_ASSOC_WAIT_PACKET, ORIG_NT_CREATE_WAIT_PACKET, ORIG_WSA_IOCTL, ORIG_WSA_SOCKET_W,
    ORIG_WS_BIND, ORIG_WS_CLOSESOCKET, ORIG_WS_IOCTLSOCKET, ORIG_WS_LISTEN, ORIG_WS_RECV,
    ORIG_WS_SETSOCKOPT,
};
use crate::ledger::{
    register_restored_sync_objects, register_restored_worker_tid, CreateThreadFn,
    NtWaitForSingleObjectFn, ORIG_CREATE_THREAD, ORIG_NT_WAIT_SINGLE,
};
use ntcr_format::{
    in_any_app_arena, load_and_verify, read_section_bytes, CrtFdRecord, FileHeader, HandleDetail,
    MigrationInprocShmBundle, ModuleTier, ThreadRecord, VerifiedImage, HEAP_ARENA_BASE,
    IMAGE_MAGIC, IMAGE_VERSION, RUNTIME_PRIVATE_BASE, RUNTIME_PRIVATE_END,
};
use ntcr_ipc::{
    InprocFidelityReport, LedgerIocpAssociation, LedgerIocpPort, LedgerMappedSectionView,
    LedgerNamedPipe, LedgerObjectKind, LedgerPendingAcceptEx, LedgerSyncObject, LedgerWaitPacket,
    LedgerWinsockSocket, TcpReconnectAction, TcpReconnectDirective, ENV_INPROC_FIDELITY_FILE,
    ENV_MIGRATION_ACTIVATE_EVENT, ENV_RESTORE_IMAGE, ENV_RESTORE_READY_EVENT, ENV_RESTORE_SHM,
    ENV_RESTORE_SHM_LEN, ENV_STRICT_FIDELITY, ENV_TCP_RECONNECT_FILE, ENV_TCP_RECONNECT_INLINE,
    ENV_TREE_THAW_EVENT,
};
use ntcr_sys::{
    build_xstate_context, inspect_local_pe_reloc_metadata, inspect_local_pe_security_cookie,
    inspect_local_pe_tls_index, nt_ok, virtual_alloc_in_range, walk_remote_peb_modules,
    AlignedContext, FileCompletionInformation, IoStatusBlock, NtSetInformationFile,
    NtSetIoCompletion,
};
use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr::{copy_nonoverlapping, null_mut, write_bytes};
use std::sync::atomic::{AtomicU32, Ordering};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{
    CloseHandle, DuplicateHandle, DUPLICATE_SAME_ACCESS, HANDLE,
};
use windows::Win32::Networking::WinSock::{WSAGetLastError, WSAStartup, SOCKADDR, WSADATA};
use windows::Win32::System::Diagnostics::Debug::CONTEXT;
use windows::Win32::System::IO::{CancelIoEx, OVERLAPPED};
use windows::Win32::System::LibraryLoader::{
    GetModuleHandleW, GetProcAddress, LoadLibraryExW, LoadLibraryW, LOAD_LIBRARY_FLAGS,
};
use windows::Win32::System::Memory::{
    MapViewOfFile, OpenFileMappingW, UnmapViewOfFile, VirtualAlloc, VirtualFree, VirtualProtect,
    VirtualQuery, FILE_MAP_ALL_ACCESS, MEMORY_BASIC_INFORMATION, MEM_COMMIT, MEM_FREE, MEM_PRIVATE,
    MEM_RELEASE, MEM_RESERVE, PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY, PAGE_GUARD,
    PAGE_NOACCESS, PAGE_PROTECTION_FLAGS, PAGE_READWRITE, PAGE_WRITECOPY,
};
use windows::Win32::System::Pipes::CreatePipe;
use windows::Win32::System::Threading::{
    CreateEventW, FlsAlloc, GetCurrentProcess, GetCurrentThreadId, OpenEventW, SetEvent, Sleep,
    TlsAlloc, TlsSetValue, EVENT_MODIFY_STATE, FLS_OUT_OF_INDEXES, TLS_OUT_OF_INDEXES,
};

#[repr(C)]
struct RuntimeFunctionEntry {
    begin_address: u32,
    end_address: u32,
    unwind_data: u32,
}

#[link(name = "ntdll")]
extern "system" {
    fn NtContinue(ContextRecord: *const CONTEXT, TestAlert: u8) -> i32;
    fn NtSetInformationObject(
        Handle: *mut c_void,
        ObjectInformationClass: u32,
        ObjectInformation: *const c_void,
        ObjectInformationLength: u32,
    ) -> i32;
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

unsafe fn force_close_slot(val: u64) {
    let raw = val as usize as *mut c_void;
    let flags: [u8; 2] = [0, 0];
    let _ = NtSetInformationObject(raw, 4, flags.as_ptr() as *const c_void, 2);
    let _ = CloseHandle(HANDLE(raw));
}

const SCRATCH_STACK_BYTES: usize = 2 * 1024 * 1024;
pub const MIGRATION_SHM_HEADER_BYTES: usize = 65536;
pub const MIGRATION_SHM_GPU_SPECS_OFFSET: usize = 32768;

#[repr(C)]
#[derive(Default)]
struct KnonvolatileContextPointers {
    floating_context: [*mut [u8; 16]; 16],
    integer_context: [*mut u64; 16],
}

#[derive(Clone)]
struct ShiftedSubstrateMod {
    basename_lower: String,
    old_base: u64,
    old_end: u64,
    fresh_base: u64,
    delta: i64,
    same_binary: bool,
    export_fn_rvas: Vec<u32>,
    export_va_map: Vec<(u64, u64)>,
    ambiguous_src_vas: HashSet<u64>,
    saved_named_exports: Vec<(u32, String)>,
}

struct FreshSubstrateExports {
    direct: HashMap<String, u64>,
    forwarded: HashMap<String, String>,
}

#[no_mangle]
pub unsafe extern "system" fn rust_restored_main_thread_exit(code: u32) -> ! {
    std::process::exit(code as i32)
}

#[no_mangle]
pub unsafe extern "system" fn rust_restored_worker_thread_exit(code: u32) -> ! {
    #[link(name = "ntdll")]
    extern "system" {
        fn NtTerminateThread(ThreadHandle: *mut c_void, ExitStatus: i32) -> i32;
    }
    let tid = GetCurrentThreadId();
    let vtid = crate::iocp::translate_real_tid_to_virtual(tid);
    crate::arena::invalidate_nv_bg_tid_cache(tid);
    if vtid != tid {
        crate::arena::invalidate_nv_bg_tid_cache(vtid);
    }
    crate::cuda::purge_exited_thread_ctx_stack(tid, vtid);
    crate::ledger::unregister_exited_worker_tid(tid, vtid);
    let _ = NtTerminateThread(-2isize as *mut c_void, code as i32);
    std::process::abort()
}

extern "system" {
    fn asm_restored_main_thread_exit();
    fn asm_restored_worker_thread_exit();
}

std::arch::global_asm!(
    ".global asm_restored_main_thread_exit",
    "asm_restored_main_thread_exit:",
    "and rsp, -16",
    "sub rsp, 32",
    "mov ecx, eax",
    "call rust_restored_main_thread_exit",
    "int3",
    ".global asm_restored_worker_thread_exit",
    "asm_restored_worker_thread_exit:",
    "and rsp, -16",
    "sub rsp, 32",
    "mov ecx, eax",
    "call rust_restored_worker_thread_exit",
    "int3"
);

unsafe fn build_fresh_substrate_exports(fbase: u64) -> Option<FreshSubstrateExports> {
    let fpe = inspect_local_pe_reloc_metadata(fbase)?;
    let mut direct = HashMap::with_capacity(fpe.named_exports.len() + fpe.ordinal_exports.len());
    for (ord, rva) in fpe.ordinal_exports {
        direct.insert(format!("#{ord}"), fbase.saturating_add(rva as u64));
    }
    for (rva, sname) in fpe.named_exports {
        direct.insert(sname, fbase.saturating_add(rva as u64));
    }
    let mut forwarded = HashMap::with_capacity(fpe.forwarded_exports.len());
    for (sname, target) in fpe.forwarded_exports {
        forwarded.insert(sname, target);
    }
    Some(FreshSubstrateExports { direct, forwarded })
}

unsafe fn resolve_fresh_export_symbol(
    mod_name_lower: &str,
    sym_name: &str,
    depth: usize,
    tables_by_name: &HashMap<String, FreshSubstrateExports>,
    name_by_base: &HashMap<u64, String>,
) -> Option<u64> {
    if depth > 6 {
        return None;
    }
    let trimmed = mod_name_lower
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(mod_name_lower)
        .to_ascii_lowercase();
    let norm = if trimmed.contains('.') {
        trimmed
    } else {
        format!("{trimmed}.dll")
    };
    let transient_tbl: Option<FreshSubstrateExports>;
    let tbl_ref: &FreshSubstrateExports = if let Some(t) = tables_by_name.get(&norm) {
        t
    } else {
        let wide: Vec<u16> = std::ffi::OsStr::new(&norm)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let hm = match GetModuleHandleW(PCWSTR(wide.as_ptr())).ok() {
            Some(h) => Some(h),
            None => {
                let _nv_guard = crate::arena::CudaDriverCallGuard::enter();
                LoadLibraryW(PCWSTR(wide.as_ptr())).ok()
            }
        }?;
        let mbase = hm.0 as u64;
        if let Some(t) = name_by_base
            .get(&mbase)
            .and_then(|real_name| tables_by_name.get(real_name))
        {
            t
        } else {
            transient_tbl = build_fresh_substrate_exports(mbase);
            transient_tbl.as_ref()?
        }
    };
    if let Some(&va) = tbl_ref.direct.get(sym_name) {
        return Some(va);
    }
    if let Some(fwd) = tbl_ref.forwarded.get(sym_name) {
        if let Some((target_mod, target_sym)) = fwd.rsplit_once('.') {
            return resolve_fresh_export_symbol(
                target_mod,
                target_sym,
                depth + 1,
                tables_by_name,
                name_by_base,
            );
        }
    }
    None
}

struct MappedMigrationShm {
    handle: HANDLE,
    view: *mut u8,
}

impl MappedMigrationShm {
    unsafe fn write_fidelity_report(&self, rep: &InprocFidelityReport) {
        if self.view.is_null() {
            return;
        }
        if let Ok(bytes) = serde_json::to_vec(rep) {
            if 8 + bytes.len() <= MIGRATION_SHM_GPU_SPECS_OFFSET {
                copy_nonoverlapping(bytes.as_ptr(), self.view.add(8), bytes.len());
                let len_u32 = bytes.len() as u32;
                let slot = self.view as *const AtomicU32;
                (*slot).store(len_u32, Ordering::Release);
            }
        }
    }

    unsafe fn read_shared_gpu_specs(&self) -> Option<Vec<u8>> {
        if self.view.is_null() {
            return None;
        }
        let hdr = self.view.add(MIGRATION_SHM_GPU_SPECS_OFFSET) as *const AtomicU32;
        let len = (*hdr).load(Ordering::Acquire) as usize;
        if len == 0
            || MIGRATION_SHM_GPU_SPECS_OFFSET + 8 + len > MIGRATION_SHM_HEADER_BYTES
        {
            return None;
        }
        Some(
            std::slice::from_raw_parts(
                self.view.add(MIGRATION_SHM_GPU_SPECS_OFFSET + 8),
                len,
            )
            .to_vec(),
        )
    }

    unsafe fn close(mut self) {
        if !self.view.is_null() {
            let _ = UnmapViewOfFile(windows::Win32::System::Memory::MEMORY_MAPPED_VIEW_ADDRESS {
                Value: self.view as *mut c_void,
            });
            self.view = null_mut();
        }
        if !self.handle.is_invalid() && !self.handle.0.is_null() {
            let _ = CloseHandle(self.handle);
            self.handle = HANDLE::default();
        }
    }
}

unsafe fn open_migration_shm_bundle(
    shm_name: &str,
    shm_len: usize,
) -> anyhow::Result<(MappedMigrationShm, MigrationInprocShmBundle)> {
    if shm_len <= MIGRATION_SHM_HEADER_BYTES {
        anyhow::bail!("NTCR_RESTORE_SHM_LEN {shm_len} smaller than header");
    }
    let wide: Vec<u16> = std::ffi::OsStr::new(shm_name)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let h_map = OpenFileMappingW(FILE_MAP_ALL_ACCESS.0, false, PCWSTR(wide.as_ptr()))
        .map_err(|e| anyhow::anyhow!("OpenFileMappingW({shm_name}) failed: {e}"))?;
    let mv = MapViewOfFile(h_map, FILE_MAP_ALL_ACCESS, 0, 0, shm_len);
    if mv.Value.is_null() {
        let _ = CloseHandle(h_map);
        anyhow::bail!("MapViewOfFile({shm_name}) returned null");
    }
    let raw_slice = std::slice::from_raw_parts(
        (mv.Value as *const u8).add(MIGRATION_SHM_HEADER_BYTES),
        shm_len - MIGRATION_SHM_HEADER_BYTES,
    );
    let bundle: MigrationInprocShmBundle = bincode::deserialize(raw_slice)
        .map_err(|e| anyhow::anyhow!("deserializing MigrationInprocShmBundle: {e}"))?;
    Ok((
        MappedMigrationShm {
            handle: h_map,
            view: mv.Value as *mut u8,
        },
        bundle,
    ))
}

static WORKERS_READY: AtomicU32 = AtomicU32::new(0);
static THAW_GATE: AtomicU32 = AtomicU32::new(0);

struct WorkerRestorePlan {
    record: ThreadRecord,
    module_tls_map: Vec<(u64, u32, usize)>,
    app_mod_ranges: Vec<(u64, u64, i64)>,
    restored_va_ranges: Vec<(u64, u64)>,
    runtime_instrumented: bool,
    saved_tls_low: u64,
    saved_tls_exp: Vec<u64>,
    fresh_substrate_tls_low: u64,
}

struct PreparedImageWrite {
    dst_addr: usize,
    bytes: Vec<u8>,
    protect: u32,
}

#[inline(never)]
unsafe fn switch_to_scratch_and_run(
    new_stack_base: usize,
    new_stack_top: usize,
    entry: unsafe extern "system" fn(*mut c_void) -> !,
    arg: *mut c_void,
) -> ! {
    std::arch::asm!(
        "mov gs:[0x08], {top}",
        "mov gs:[0x10], {base}",
        "mov gs:[0x1478], {base}",
        "mov rsp, {top}",
        "sub rsp, 0x20",
        "mov rcx, {arg}",
        "call {entry}",
        "ud2",
        base = in(reg) new_stack_base,
        top = in(reg) new_stack_top,
        arg = in(reg) arg,
        entry = in(reg) entry,
        options(noreturn)
    )
}

pub unsafe fn enter_inproc_restore() -> ! {
    let scratch = virtual_alloc_in_range(
        HANDLE::default(),
        RUNTIME_PRIVATE_BASE,
        RUNTIME_PRIVATE_END,
        SCRATCH_STACK_BYTES,
        (MEM_RESERVE | MEM_COMMIT).0,
        PAGE_READWRITE.0,
        0x10000,
    );
    if scratch.is_null() {
        std::process::abort();
    }
    let stack_base = scratch as usize;
    let stack_top = (stack_base + SCRATCH_STACK_BYTES) & !0xF;
    switch_to_scratch_and_run(stack_base, stack_top, restore_on_scratch_stack, null_mut())
}

fn load_image_chain(leaf_path: &Path) -> anyhow::Result<Vec<(PathBuf, VerifiedImage)>> {
    let mut chain: Vec<(PathBuf, VerifiedImage)> = Vec::new();
    let mut cur = leaf_path.to_path_buf();
    let mut expected_id: Option<[u8; 32]> = None;
    let mut reached_root = false;

    for _ in 0..64 {
        let img = load_and_verify(&cur, false)?;
        if let Some(exp) = expected_id {
            if img.header.image_id != exp {
                anyhow::bail!(
                    "incremental parent image_id mismatch at {}",
                    cur.display()
                );
            }
        }
        if chain.iter().any(|(_, prev)| prev.header.image_id == img.header.image_id) {
            anyhow::bail!("incremental parent cycle detected at {}", cur.display());
        }
        let parent_opt = img.metadata.incremental_parent.clone();
        chain.push((cur.clone(), img));
        if let Some(parent_ref) = parent_opt {
            expected_id = Some(parent_ref.parent_image_id);
            let parent_path = cur
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join(&parent_ref.parent_file_name);
            cur = parent_path;
        } else {
            reached_root = true;
            break;
        }
    }
    if !reached_root {
        anyhow::bail!("incremental ancestor chain exceeded maximum depth of 64");
    }
    chain.reverse();
    Ok(chain)
}

unsafe extern "system" fn restore_on_scratch_stack(_arg: *mut c_void) -> ! {
    if let Err(e) = execute_restore_pipeline() {
        eprintln!("[ntcr-runtime] fatal restore error: {e:#}");
        std::process::exit(99);
    }
    std::process::abort()
}

unsafe fn local_pe_has_code_or_writable_data(mod_base: u64) -> bool {
    let base = mod_base as usize;
    if base < 0x10000 || *(base as *const u16) != 0x5A4D {
        return false;
    }
    let lfanew = *((base + 0x3C) as *const u32) as usize;
    if lfanew == 0 || lfanew > 0x10_0000 {
        return false;
    }
    let nt = base + lfanew;
    if *(nt as *const u32) != 0x0000_4550 {
        return false;
    }
    let num_sec = *((nt + 6) as *const u16) as usize;
    let opt_sz = *((nt + 20) as *const u16) as usize;
    if num_sec == 0 || num_sec > 96 {
        return false;
    }
    let sec_base = nt + 24 + opt_sz;
    for i in 0..num_sec {
        let s = sec_base + i * 40;
        let chars = *((s + 36) as *const u32);
        if (chars & (0x2000_0000 | 0x8000_0000)) != 0 {
            return true;
        }
    }
    false
}

unsafe fn compute_img_rebased_mods(
    img: &VerifiedImage,
    fresh_by_name: &HashMap<String, u64>,
) -> Vec<(u64, u64, i64)> {
    let mut out = Vec::new();
    for m in &img.metadata.modules {
        if m.tier != ModuleTier::MainExe && m.tier != ModuleTier::RuntimeOrApp {
            continue;
        }
        let Some(&fresh_base) = fresh_by_name.get(&m.basename_lower) else {
            continue;
        };
        if !local_pe_has_code_or_writable_data(fresh_base) {
            continue;
        }
        let delta = fresh_base as i64 - m.base as i64;
        if delta != 0 && m.base != 0 && m.size > 0x1000 {
            out.push((m.base, m.base + m.size, delta));
        }
    }
    out
}

unsafe fn read_local_peb_tls_bitmap_low() -> u64 {
    let peb: usize;
    std::arch::asm!("mov {}, gs:[0x60]", out(reg) peb, options(nostack, preserves_flags));
    if peb == 0 {
        return 0;
    }
    let bitmap_struct = peb + 0x68;
    let buf_ptr = *((bitmap_struct + 8) as *const *const u64);
    if !buf_ptr.is_null() {
        *buf_ptr
    } else {
        *((peb + 0x70) as *const u64)
    }
}

unsafe fn arena_ctrl_magic_present() -> bool {
    let mut mbi: MEMORY_BASIC_INFORMATION = std::mem::zeroed();
    if VirtualQuery(
        Some(HEAP_ARENA_BASE as usize as *const c_void),
        &mut mbi,
        std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
    ) == 0
    {
        return false;
    }
    if mbi.State != MEM_COMMIT || (mbi.Protect.0 & (PAGE_GUARD.0 | PAGE_NOACCESS.0)) != 0 {
        return false;
    }
    *(HEAP_ARENA_BASE as usize as *const u64) == 0x4E54_4352_4354_524C
}

unsafe fn execute_restore_pipeline() -> anyhow::Result<()> {
    let fresh_substrate_tls_low = read_local_peb_tls_bitmap_low();

    let ready_event_env = std::env::var(ENV_RESTORE_READY_EVENT).ok();
    let tree_thaw_env = std::env::var(ENV_TREE_THAW_EVENT).ok();
    let mig_activate_env = std::env::var(ENV_MIGRATION_ACTIVATE_EVENT).ok();
    let tcp_reconnect_env = std::env::var(ENV_TCP_RECONNECT_FILE).ok();
    let strict_fidelity_env = std::env::var(ENV_STRICT_FIDELITY).ok();
    let fidelity_report_file = std::env::var(ENV_INPROC_FIDELITY_FILE).ok();

    let (
        mut mig_shm_opt,
        chain,
        mut leaf_img,
        shm_priv_image_blob,
        shm_gpu_mutable_blob,
        module_path_overrides,
        rebind_listen_ip,
    ) = if let Ok(shm_name) = std::env::var(ENV_RESTORE_SHM) {
        let shm_len: usize = std::env::var(ENV_RESTORE_SHM_LEN)
            .ok()
            .and_then(|v| v.parse().ok())
            .ok_or_else(|| anyhow::anyhow!("missing or invalid NTCR_RESTORE_SHM_LEN"))?;
        let (mapped, bundle) = open_migration_shm_bundle(&shm_name, shm_len)?;
        let vimg = VerifiedImage {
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
            metadata: bundle.metadata,
            file_size: 0,
        };
        (
            Some(mapped),
            Vec::new(),
            vimg,
            Some(bundle.private_image_payload),
            Some(bundle.gpu_mutable_payload),
            bundle
                .module_path_overrides
                .into_iter()
                .collect::<HashMap<String, String>>(),
            bundle.rebind_listen_ip,
        )
    } else {
        let ckpt_str = std::env::var(ENV_RESTORE_IMAGE)
            .map_err(|_| anyhow::anyhow!("missing NTCR_RESTORE_IMAGE"))?;
        let leaf_path = PathBuf::from(&ckpt_str);
        let ch = load_image_chain(&leaf_path)?;
        let (_, limg) = ch.last().unwrap().clone();
        (None, ch, limg, None, None, HashMap::new(), None)
    };

    let saved_tls_low = leaf_img.metadata.manifest.tls_bitmap_low;
    let saved_tls_exp = leaf_img.metadata.manifest.tls_expansion_bitmap.clone();
    let runtime_instrumented = leaf_img.metadata.manifest.runtime_instrumented;

    let mut max_needed_tls: u32 = 47;
    if saved_tls_low != 0 {
        let hi = 63u32.saturating_sub(saved_tls_low.leading_zeros());
        max_needed_tls = max_needed_tls.max(hi);
    }
    for (wi, &word) in saved_tls_exp.iter().enumerate() {
        if word != 0 {
            let hi = (64 + wi * 64 + (63 - word.leading_zeros() as usize)) as u32;
            max_needed_tls = max_needed_tls.max(hi);
        }
    }
    for tr in &leaf_img.metadata.threads {
        for (si, &v) in tr.tls_slots.iter().enumerate() {
            if v != 0 {
                max_needed_tls = max_needed_tls.max(si as u32);
            }
        }
        for (ei, &v) in tr.tls_expansion_slots.iter().enumerate() {
            if v != 0 {
                max_needed_tls = max_needed_tls.max((64 + ei) as u32);
            }
        }
    }
    max_needed_tls = max_needed_tls.min(1087);

    for _ in 0..=max_needed_tls {
        let idx = TlsAlloc();
        if idx == TLS_OUT_OF_INDEXES || idx >= max_needed_tls {
            break;
        }
    }
    for _ in 0..48 {
        let fidx = FlsAlloc(None);
        if fidx == FLS_OUT_OF_INDEXES || fidx >= 47 {
            break;
        }
    }

    let init_mode = if arena_ctrl_magic_present() {
        RuntimeInitMode::RestoreInstrumented
    } else {
        RuntimeInitMode::RestoreLateAttach {
            saved_process_cookie: leaf_img.metadata.manifest.process_cookie,
        }
    };
    install_runtime_core(init_mode).map_err(|e| anyhow::anyhow!(e))?;
    refresh_virtual_pid_from_env();
    let _guard = ReentrancyGuard::force_enter();

    preload_missing_app_modules(&leaf_img, &module_path_overrides);

    let has_winsock = leaf_img
        .metadata
        .handles
        .iter()
        .any(|h| matches!(h.detail, HandleDetail::WinsockSocket { .. }));
    if has_winsock {
        let mut wsa_data: WSADATA = std::mem::zeroed();
        let _ = WSAStartup(0x0202, &mut wsa_data);
        let sock_ptr = ORIG_WSA_SOCKET_W.load(Ordering::Acquire);
        let close_ptr = ORIG_WS_CLOSESOCKET.load(Ordering::Acquire);
        let ioctl_ptr = ORIG_WSA_IOCTL.load(Ordering::Acquire);
        let bind_ptr = ORIG_WS_BIND.load(Ordering::Acquire);
        let listen_ptr = ORIG_WS_LISTEN.load(Ordering::Acquire);
        if !sock_ptr.is_null() && !close_ptr.is_null() {
            let orig_wsa_sock: WsaSocketWFn = std::mem::transmute(sock_ptr);
            let orig_close: WsClosesocketFn = std::mem::transmute(close_ptr);
            let warm = orig_wsa_sock(2, 1, 6, null_mut(), 0, 1);
            if warm != usize::MAX {
                if !bind_ptr.is_null() && !listen_ptr.is_null() {
                    let orig_bind: WsBindFn = std::mem::transmute(bind_ptr);
                    let orig_listen: WsListenFn = std::mem::transmute(listen_ptr);
                    let lo_ephem: [u8; 16] = [2, 0, 0, 0, 127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0];
                    if orig_bind(warm, lo_ephem.as_ptr() as *const SOCKADDR, 16) == 0 {
                        let _ = orig_listen(warm, 1);
                    }
                }
                if !ioctl_ptr.is_null() {
                    let orig_ioctl: WsaIoctlFn = std::mem::transmute(ioctl_ptr);
                    let guid: [u8; 16] = [
                        0xf1, 0x7d, 0x36, 0xb5, 0xac, 0xcb, 0xcf, 0x11, 0x95, 0xca, 0x00, 0x80,
                        0x5f, 0x48, 0xa1, 0x92,
                    ];
                    let mut real_accept: *mut c_void = null_mut();
                    let mut bret = 0u32;
                    if orig_ioctl(
                        warm,
                        0xC800_0006,
                        guid.as_ptr() as *const c_void,
                        16,
                        &mut real_accept as *mut _ as *mut c_void,
                        std::mem::size_of::<*mut c_void>() as u32,
                        &mut bret,
                        null_mut(),
                        null_mut(),
                    ) == 0
                        && !real_accept.is_null()
                    {
                        store_orig_accept_ex(real_accept);
                    }
                    let guid_conn: [u8; 16] = [
                        0xb9, 0x07, 0xa2, 0x25, 0xf3, 0xdd, 0x60, 0x46, 0x8e, 0xe9, 0x76, 0xe5,
                        0x8c, 0x74, 0x06, 0x3e,
                    ];
                    let mut real_conn: *mut c_void = null_mut();
                    let mut bret_conn = 0u32;
                    if orig_ioctl(
                        warm,
                        0xC800_0006,
                        guid_conn.as_ptr() as *const c_void,
                        16,
                        &mut real_conn as *mut _ as *mut c_void,
                        std::mem::size_of::<*mut c_void>() as u32,
                        &mut bret_conn,
                        null_mut(),
                        null_mut(),
                    ) == 0
                        && !real_conn.is_null()
                    {
                        store_orig_connect_ex(real_conn);
                    }
                }
                let warm2 = orig_wsa_sock(2, 1, 6, null_mut(), 0, 1);
                if warm2 != usize::MAX {
                    let _ = orig_close(warm2);
                }
                let _ = orig_close(warm);
            }
        }
    }

    let mut fresh_modules = walk_remote_peb_modules(GetCurrentProcess()).unwrap_or_default();
    let mut fresh_by_name: HashMap<String, u64> = HashMap::new();
    for m in &fresh_modules {
        let base_lower = m
            .full_path
            .rsplit(['\\', '/'])
            .next()
            .unwrap_or(&m.full_path)
            .to_ascii_lowercase();
        fresh_by_name.insert(base_lower, m.base);
    }

    let mut loaded_any_substrate = false;
    {
        let _nv_guard = crate::arena::CudaDriverCallGuard::enter();
        for saved_mod in &leaf_img.metadata.modules {
            if saved_mod.tier == ModuleTier::Substrate
                && !fresh_by_name.contains_key(&saved_mod.basename_lower)
            {
                let wide_base: Vec<u16> = std::ffi::OsStr::new(&saved_mod.basename_lower)
                    .encode_wide()
                    .chain(std::iter::once(0))
                    .collect();
                let mut ok = LoadLibraryW(PCWSTR(wide_base.as_ptr())).is_ok();
                if !ok && Path::new(&saved_mod.full_path).exists() {
                    let wide_full: Vec<u16> = std::ffi::OsStr::new(&saved_mod.full_path)
                        .encode_wide()
                        .chain(std::iter::once(0))
                        .collect();
                    ok = LoadLibraryW(PCWSTR(wide_full.as_ptr())).is_ok();
                }
                if ok {
                    loaded_any_substrate = true;
                }
            }
        }
    }
    if loaded_any_substrate {
        crate::arena::refresh_module_alloc_ranges();
        fresh_modules = walk_remote_peb_modules(GetCurrentProcess()).unwrap_or_default();
        fresh_by_name.clear();
        for m in &fresh_modules {
            let base_lower = m
                .full_path
                .rsplit(['\\', '/'])
                .next()
                .unwrap_or(&m.full_path)
                .to_ascii_lowercase();
            fresh_by_name.insert(base_lower, m.base);
        }
    }

    for saved_mod in &leaf_img.metadata.modules {
        if saved_mod.tier == ModuleTier::RuntimeOrApp
            && !fresh_by_name.contains_key(&saved_mod.basename_lower)
        {
            let load_target = module_path_overrides
                .get(&saved_mod.basename_lower)
                .cloned()
                .unwrap_or_else(|| saved_mod.full_path.clone());
            if !Path::new(&load_target).exists() {
                continue;
            }
            let wide: Vec<u16> = std::ffi::OsStr::new(&load_target)
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();
            for _ in 0..5 {
                if LoadLibraryExW(PCWSTR(wide.as_ptr()), None, LOAD_LIBRARY_FLAGS(0x0000_1100))
                    .is_ok()
                    || LoadLibraryW(PCWSTR(wide.as_ptr())).is_ok()
                {
                    break;
                }
                Sleep(2);
            }
            fresh_modules = walk_remote_peb_modules(GetCurrentProcess()).unwrap_or_default();
            fresh_by_name.clear();
            for m in &fresh_modules {
                let base_lower = m
                    .full_path
                    .rsplit(['\\', '/'])
                    .next()
                    .unwrap_or(&m.full_path)
                    .to_ascii_lowercase();
                fresh_by_name.insert(base_lower, m.base);
            }
        }
    }

    let mut preserved_tls_indices: Vec<(*mut u32, u32)> = Vec::new();
    let mut module_tls_map: Vec<(u64, u32, usize)> = Vec::new();
    let mut app_mod_ranges: Vec<(u64, u64, i64)> = Vec::new();
    let mut rebased_mods: Vec<(u64, u64, i64)> = Vec::new();
    let mut agent_rt_rebase: Vec<(u64, u64, i64)> = Vec::new();
    for saved_mod in &leaf_img.metadata.modules {
        if saved_mod.tier == ModuleTier::AgentRuntime {
            if let Some(&fresh_rt) = fresh_by_name.get(&saved_mod.basename_lower) {
                let rt_delta = fresh_rt as i64 - saved_mod.base as i64;
                if rt_delta != 0 {
                    app_mod_ranges.push((saved_mod.base, saved_mod.base + saved_mod.size, rt_delta));
                    agent_rt_rebase.push((saved_mod.base, saved_mod.base + saved_mod.size, rt_delta));
                }
            }
            continue;
        }
        if saved_mod.tier != ModuleTier::MainExe && saved_mod.tier != ModuleTier::RuntimeOrApp {
            continue;
        }
        let Some(&fresh_base) = fresh_by_name.get(&saved_mod.basename_lower) else {
            anyhow::bail!(
                "required application module missing after preload: {}",
                saved_mod.full_path
            );
        };
        let delta = fresh_base as i64 - saved_mod.base as i64;
        if local_pe_has_code_or_writable_data(fresh_base) {
            app_mod_ranges.push((saved_mod.base, saved_mod.base + saved_mod.size, delta));
            if delta != 0 && saved_mod.size > 0x1000 {
                rebased_mods.push((saved_mod.base, saved_mod.base + saved_mod.size, delta));
            }
        }
        if let Some((fresh_idx, tls_len)) = inspect_local_pe_tls_index(fresh_base) {
            module_tls_map.push((saved_mod.base, fresh_idx, tls_len));
            if let Some(idx_va) = saved_mod.tls_index_va {
                let rebased_va = (idx_va as i64 + delta) as usize;
                preserved_tls_indices.push((rebased_va as *mut u32, fresh_idx));
            }
        }
    }

    let saved_proc_heap = leaf_img.metadata.manifest.saved_process_heap;
    if chain.is_empty() {
        register_known_process_heap(saved_proc_heap);
    } else {
        for (_, img) in &chain {
            register_known_process_heap(img.metadata.manifest.saved_process_heap);
        }
    }
    let mut live_cow_map: HashMap<u64, u64> = HashMap::new();
    if chain.is_empty() {
        for ext in &leaf_img.metadata.cow_extents {
            live_cow_map.insert(ext.allocation_base, ext.size);
        }
    } else {
        for (_, img) in &chain {
            for &(ubase, _) in &img.metadata.unmapped_extents {
                live_cow_map.remove(&ubase);
            }
            for ext in &img.metadata.cow_extents {
                live_cow_map.insert(ext.allocation_base, ext.size);
            }
        }
    }
    register_restored_cow_extents(live_cow_map.iter().map(|(&b, &sz)| (b, sz)).collect());

    let mut restored_va_ranges: Vec<(u64, u64)> = Vec::new();
    let mut all_restored_mem_ranges: Vec<(u64, u64)> = Vec::new();
    for (&ebase, &esz) in &live_cow_map {
        all_restored_mem_ranges.push((ebase, ebase + esz));
        if !runtime_instrumented || ebase != saved_proc_heap {
            restored_va_ranges.push((ebase, ebase + esz));
        }
    }
    let record_priv_ranges =
        |img: &VerifiedImage,
         all_ranges: &mut Vec<(u64, u64)>,
         rest_ranges: &mut Vec<(u64, u64)>| {
            for pa in &img.metadata.private_allocations {
                if !pa.is_image_data {
                    let rng = (pa.allocation_base, pa.allocation_base + pa.reserve_size);
                    if !all_ranges.contains(&rng) {
                        all_ranges.push(rng);
                    }
                    if (!runtime_instrumented || pa.allocation_base != saved_proc_heap)
                        && !rest_ranges.contains(&rng)
                    {
                        rest_ranges.push(rng);
                    }
                }
            }
        };
    if chain.is_empty() {
        record_priv_ranges(&leaf_img, &mut all_restored_mem_ranges, &mut restored_va_ranges);
    } else {
        for (_, img) in &chain {
            record_priv_ranges(img, &mut all_restored_mem_ranges, &mut restored_va_ranges);
        }
    }
    for &(fs, fe) in &leaf_img.metadata.frozen_heap_ranges {
        if fe > fs {
            restored_va_ranges.push((fs, fe));
        }
    }
    for sv in &leaf_img.metadata.shared_section_views {
        if sv.view_base != 0 && sv.view_size != 0 {
            restored_va_ranges.push((sv.view_base, sv.view_base + sv.view_size));
        }
    }

    let stack_ranges: Vec<(u64, u64)> = leaf_img
        .metadata
        .threads
        .iter()
        .filter_map(|tr| {
            let low = if tr.deallocation_stack != 0 {
                tr.deallocation_stack
            } else {
                tr.stack_limit
            };
            if low != 0 && tr.stack_base > low {
                Some((low, tr.stack_base))
            } else {
                None
            }
        })
        .collect();
    register_restored_stack_ranges(&stack_ranges);

    let mut fresh_export_tables: HashMap<String, FreshSubstrateExports> = HashMap::new();
    let mut fresh_name_by_base: HashMap<u64, String> = HashMap::new();
    for (bname, &fbase) in &fresh_by_name {
        if fbase == 0 {
            continue;
        }
        fresh_name_by_base.insert(fbase, bname.clone());
        if let Some(tbl) = build_fresh_substrate_exports(fbase) {
            fresh_export_tables.insert(bname.clone(), tbl);
        }
    }

    let mut missing_cross_build_exports: Option<String> = None;
    let mut shifted_substrates: Vec<ShiftedSubstrateMod> = Vec::new();
    let mut cross_build_export_pairs: Vec<(u64, u64)> = Vec::new();
    for saved_mod in &leaf_img.metadata.modules {
        if saved_mod.tier != ModuleTier::Substrate {
            continue;
        }
        let Some(&fresh_base) = fresh_by_name.get(&saved_mod.basename_lower) else {
            continue;
        };
        if saved_mod.base == 0 || saved_mod.size == 0 {
            continue;
        }
        let sub_delta = fresh_base as i64 - saved_mod.base as i64;
        let Some(fresh_pe) = inspect_local_pe_reloc_metadata(fresh_base) else {
            if sub_delta == 0 {
                continue;
            }
            anyhow::bail!(
                "unable to inspect shifted substrate module {} at 0x{:x}",
                saved_mod.basename_lower,
                fresh_base
            );
        };
        if fresh_pe.text_rva == 0 && fresh_pe.text_vsize == 0 && saved_mod.text_blake3 == [0u8; 32]
        {
            continue;
        }
        let same_binary = saved_mod.text_blake3 != [0u8; 32]
            && fresh_pe.text_blake3 != [0u8; 32]
            && saved_mod.text_blake3 == fresh_pe.text_blake3;
        if sub_delta == 0 && same_binary {
            continue;
        }
        let mut export_va_map: Vec<(u64, u64)> = Vec::new();
        let mut ambiguous_src_vas: HashSet<u64> = HashSet::new();
        if !same_binary {
            if saved_mod.named_exports.is_empty()
                && (!fresh_pe.named_exports.is_empty() || !fresh_pe.ordinal_exports.is_empty())
                && missing_cross_build_exports.is_none()
            {
                missing_cross_build_exports = Some(format!(
                    "cross-build substrate {} lacks saved export symbol metadata",
                    saved_mod.basename_lower
                ));
            }
            let mut idx = 0usize;
            while idx < saved_mod.named_exports.len() {
                let src_rva = saved_mod.named_exports[idx].0;
                let src_va = saved_mod.base.saturating_add(src_rva as u64);
                let mut end_idx = idx + 1;
                while end_idx < saved_mod.named_exports.len()
                    && saved_mod.named_exports[end_idx].0 == src_rva
                {
                    end_idx += 1;
                }
                let mut resolved_all: Vec<(&str, u64)> = Vec::new();
                for (_, sym_name) in &saved_mod.named_exports[idx..end_idx] {
                    if let Some(dst_va) = resolve_fresh_export_symbol(
                        &saved_mod.basename_lower,
                        sym_name,
                        0,
                        &fresh_export_tables,
                        &fresh_name_by_base,
                    ) {
                        resolved_all.push((sym_name.as_str(), dst_va));
                    }
                }
                if !resolved_all.is_empty() {
                    let first_dst = resolved_all[0].1;
                    if resolved_all.iter().all(|&(_, d)| d == first_dst) {
                        export_va_map.push((src_va, first_dst));
                        if src_va != first_dst {
                            cross_build_export_pairs.push((src_va, first_dst));
                        }
                    } else {
                        let non_zw: Vec<u64> = resolved_all
                            .iter()
                            .filter(|&&(name, _)| !name.starts_with("Zw") && !name.starts_with('#'))
                            .map(|&(_, d)| d)
                            .collect();
                        if !non_zw.is_empty() && non_zw.iter().all(|&d| d == non_zw[0]) {
                            let canonical_dst = non_zw[0];
                            export_va_map.push((src_va, canonical_dst));
                            if src_va != canonical_dst {
                                cross_build_export_pairs.push((src_va, canonical_dst));
                            }
                        } else {
                            ambiguous_src_vas.insert(src_va);
                        }
                    }
                }
                idx = end_idx;
            }
            export_va_map.sort_unstable_by_key(|p| p.0);
            export_va_map.dedup_by_key(|p| p.0);
        }
        shifted_substrates.push(ShiftedSubstrateMod {
            basename_lower: saved_mod.basename_lower.clone(),
            old_base: saved_mod.base,
            old_end: saved_mod.base.saturating_add(saved_mod.size),
            fresh_base,
            delta: sub_delta,
            same_binary,
            export_fn_rvas: fresh_pe.export_fn_rvas,
            export_va_map,
            ambiguous_src_vas,
            saved_named_exports: saved_mod.named_exports.clone(),
        });
    }
    if !cross_build_export_pairs.is_empty() {
        register_cross_build_export_remaps(&cross_build_export_pairs);
    }

    let mut early_reloc_report = InprocFidelityReport {
        substrate_modules_shifted: shifted_substrates.len(),
        cross_build_error: missing_cross_build_exports,
        ..InprocFidelityReport::default()
    };
    if early_reloc_report.cross_build_error.is_none()
        && shifted_substrates.iter().any(|s| !s.same_binary)
    {
        'tls_chk: for tr in &leaf_img.metadata.threads {
            for (si, &val) in tr.tls_slots.iter().enumerate().take(64) {
                if (fresh_substrate_tls_low & (1u64 << si)) != 0
                    && (saved_tls_low & (1u64 << si)) != 0
                    && resolve_restored_tls_value(val, 0, tr, &app_mod_ranges, &restored_va_ranges)
                        .is_some()
                {
                    early_reloc_report.cross_build_error = Some(format!(
                        "cross-build TLS slot {si} overlaps destination OS DLL allocation on tid={}",
                        tr.tid
                    ));
                    break 'tls_chk;
                }
            }
        }
    }

    let mut prepared_writes: Vec<PreparedImageWrite> = Vec::new();
    if let Some(ref priv_blob) = shm_priv_image_blob {
        collect_image_data_writes_from_blob(
            priv_blob,
            &leaf_img,
            &fresh_by_name,
            &mut prepared_writes,
        );
        let img_rebased = compute_img_rebased_mods(&leaf_img, &fresh_by_name);
        if !img_rebased.is_empty() && !prepared_writes.is_empty() {
            relocate_prepared_writes(&mut prepared_writes, &img_rebased);
        }
    } else {
        for (idx, (img_path, img)) in chain.iter().enumerate() {
            let start_idx = prepared_writes.len();
            if idx + 1 == chain.len() {
                collect_image_data_writes(img_path, img, &fresh_by_name, &mut prepared_writes)?;
            }
            collect_incremental_image_writes(img_path, img, &fresh_by_name, &mut prepared_writes)?;
            let img_rebased = compute_img_rebased_mods(img, &fresh_by_name);
            if !img_rebased.is_empty() && prepared_writes.len() > start_idx {
                relocate_prepared_writes(&mut prepared_writes[start_idx..], &img_rebased);
            }
        }
    }

    let non_stack_mem_ranges: Vec<(u64, u64)> = all_restored_mem_ranges
        .iter()
        .copied()
        .filter(|rng| !stack_ranges.contains(rng))
        .collect();

    let protected_iat_spans = collect_protected_import_table_spans(&leaf_img, &fresh_by_name);

    if !shifted_substrates.is_empty() {
        let empty_excl: HashSet<u64> = HashSet::new();
        let (w_hits, w_cb) = relocate_substrate_exports_in_writes(
            &mut prepared_writes,
            &shifted_substrates,
            &protected_iat_spans,
            &mut early_reloc_report,
        );
        let (r_hits, r_cb) = relocate_substrate_exports_in_ranges_excluding(
            &non_stack_mem_ranges,
            &shifted_substrates,
            &empty_excl,
            &mut early_reloc_report,
        );
        early_reloc_report.export_fn_ptrs_relocated += w_hits + r_hits;
        early_reloc_report.cross_build_exports_rebound += w_cb + r_cb;
    }

    preserve_and_rebind_pe_import_tables(
        &leaf_img,
        &fresh_by_name,
        &fresh_export_tables,
        &fresh_name_by_base,
        &shifted_substrates,
        &mut prepared_writes,
        &mut early_reloc_report,
    );

    let mut codec_rebased = rebased_mods.clone();
    for sub in &shifted_substrates {
        if sub.same_binary && sub.delta != 0 {
            codec_rebased.push((sub.old_base, sub.old_end, sub.delta));
        }
    }
    if !codec_rebased.is_empty() {
        register_rebased_modules(&codec_rebased);
    }
    if !rebased_mods.is_empty() {
        relocate_restored_memory_ranges(&non_stack_mem_ranges, &rebased_mods);
    }

    let unwound_stack_slots = unwind_relocate_threads_and_stack_cookies(
        &mut leaf_img,
        &fresh_by_name,
        &fresh_export_tables,
        &fresh_name_by_base,
        &app_mod_ranges,
        &agent_rt_rebase,
        &shifted_substrates,
        &mut early_reloc_report,
    );
    if !shifted_substrates.is_empty() {
        let active_stack_frames: Vec<(u64, u64)> = leaf_img
            .metadata
            .threads
            .iter()
            .filter_map(|tr| {
                let ctx = AlignedContext::from_bytes(&tr.context_bytes).ok()?;
                let rsp = ctx.0.Rsp & !7;
                (rsp >= 0x10000
                    && tr.stack_base > rsp
                    && (tr.stack_base - rsp) <= 4 * 1024 * 1024)
                    .then_some((rsp, tr.stack_base))
            })
            .collect();
        if !active_stack_frames.is_empty() {
            let (s_hits, s_cb) = relocate_substrate_exports_in_ranges_excluding(
                &active_stack_frames,
                &shifted_substrates,
                &unwound_stack_slots,
                &mut early_reloc_report,
            );
            early_reloc_report.export_fn_ptrs_relocated += s_hits;
            early_reloc_report.cross_build_exports_rebound += s_cb;
        }
    }
    if !rebased_mods.is_empty() {
        relocate_restored_memory_ranges_excluding(
            &stack_ranges,
            &rebased_mods,
            &unwound_stack_slots,
        );
    }
    if !agent_rt_rebase.is_empty() {
        relocate_restored_memory_ranges_excluding(
            &stack_ranges,
            &agent_rt_rebase,
            &unwound_stack_slots,
        );
    }

    let mut all_frozen_heaps: Vec<u64> = Vec::new();
    let mut all_frozen_ranges: Vec<(u64, u64)> = Vec::new();
    if chain.is_empty() {
        if !leaf_img.metadata.manifest.runtime_instrumented
            && leaf_img.metadata.manifest.saved_process_heap != 0
        {
            all_frozen_heaps.push(leaf_img.metadata.manifest.saved_process_heap);
        }
        all_frozen_heaps.extend_from_slice(&leaf_img.metadata.frozen_native_heaps);
        all_frozen_ranges.extend_from_slice(&leaf_img.metadata.frozen_heap_ranges);
    } else {
        for (_, img) in &chain {
            if !img.metadata.manifest.runtime_instrumented
                && img.metadata.manifest.saved_process_heap != 0
            {
                all_frozen_heaps.push(img.metadata.manifest.saved_process_heap);
            }
            all_frozen_heaps.extend_from_slice(&img.metadata.frozen_native_heaps);
            all_frozen_ranges.extend_from_slice(&img.metadata.frozen_heap_ranges);
        }
    }
    install_frozen_heap_metadata(&all_frozen_heaps, &all_frozen_ranges);
    install_bootstrap_chunks(&leaf_img.metadata.bootstrap_heap_chunks);

    let mut restored_syncs = Vec::new();
    for h in &leaf_img.metadata.handles {
        match &h.detail {
            ntcr_format::HandleDetail::Event {
                object_name,
                manual_reset,
                signaled,
            } => restored_syncs.push(LedgerSyncObject {
                handle_value: h.handle_value,
                kind: LedgerObjectKind::Event,
                object_name: object_name.clone(),
                manual_reset: *manual_reset,
                initial_state: i32::from(*signaled),
                max_count: 1,
            }),
            ntcr_format::HandleDetail::Mutant { object_name, .. } => {
                restored_syncs.push(LedgerSyncObject {
                    handle_value: h.handle_value,
                    kind: LedgerObjectKind::Mutant,
                    object_name: object_name.clone(),
                    manual_reset: false,
                    initial_state: 0,
                    max_count: 1,
                })
            }
            ntcr_format::HandleDetail::Semaphore {
                object_name,
                current_count,
                maximum_count,
            } => restored_syncs.push(LedgerSyncObject {
                handle_value: h.handle_value,
                kind: LedgerObjectKind::Semaphore,
                object_name: object_name.clone(),
                manual_reset: false,
                initial_state: *current_count,
                max_count: *maximum_count,
            }),
            _ => {}
        }
    }
    register_restored_sync_objects(restored_syncs);
    reinit_guard_post_restore().map_err(|e| anyhow::anyhow!(e))?;

    if leaf_img.metadata.threads.is_empty() {
        anyhow::bail!("checkpoint contains zero threads");
    }

    WORKERS_READY.store(0, Ordering::Release);
    THAW_GATE.store(0, Ordering::Release);
    clear_tid_remaps();
    let main_real_tid = GetCurrentThreadId();
    let main_orig_tid = leaf_img.metadata.threads[0].tid;
    let main_virt_tid = if leaf_img.metadata.threads[0].virtual_tid != 0 {
        leaf_img.metadata.threads[0].virtual_tid
    } else {
        main_orig_tid
    };
    register_tid_remap(main_orig_tid, main_real_tid);
    if main_virt_tid != main_orig_tid {
        register_tid_remap(main_virt_tid, main_real_tid);
    }
    crate::iocp::register_virtual_tid(main_real_tid, main_virt_tid);

    let mut max_pinned_slot: u64 = 0;
    for h in &leaf_img.metadata.handles {
        if matches!(
            h.detail,
            HandleDetail::WorkerThread { .. } | HandleDetail::WinsockSocket { .. }
        ) {
            max_pinned_slot = max_pinned_slot.max(h.handle_value);
        }
    }
    for wp in &leaf_img.metadata.wait_completion_packets {
        max_pinned_slot = max_pinned_slot.max(wp.packet_handle);
    }

    let worker_records: Vec<ThreadRecord> =
        leaf_img.metadata.threads.iter().skip(1).cloned().collect();
    let expected_workers = worker_records.len() as u32;
    let create_fn: CreateThreadFn = std::mem::transmute(ORIG_CREATE_THREAD.load(Ordering::Acquire));
    let mut spawned_worker_handles: Vec<(u32, *mut c_void)> =
        Vec::with_capacity(worker_records.len());

    for wr in worker_records {
        let orig_tid = wr.tid;
        let orig_vtid = if wr.virtual_tid != 0 {
            wr.virtual_tid
        } else {
            orig_tid
        };
        let plan = Box::new(WorkerRestorePlan {
            record: wr,
            module_tls_map: module_tls_map.clone(),
            app_mod_ranges: app_mod_ranges.clone(),
            restored_va_ranges: restored_va_ranges.clone(),
            runtime_instrumented,
            saved_tls_low,
            saved_tls_exp: saved_tls_exp.clone(),
            fresh_substrate_tls_low,
        });
        let raw_plan = Box::into_raw(plan) as *mut c_void;
        let mut new_tid = 0u32;
        let th = create_fn(
            null_mut(),
            0,
            Some(worker_restore_bootstrap),
            raw_plan,
            0,
            &mut new_tid,
        );
        if th.is_null() {
            let _ = Box::from_raw(raw_plan as *mut WorkerRestorePlan);
            for (_, prev_th) in spawned_worker_handles {
                let _ = CloseHandle(HANDLE(prev_th));
            }
            anyhow::bail!("failed spawning restored worker thread");
        }
        register_restored_worker_tid(new_tid);
        register_tid_remap(orig_tid, new_tid);
        if orig_vtid != orig_tid {
            register_tid_remap(orig_vtid, new_tid);
        }
        crate::iocp::register_virtual_tid(new_tid, orig_vtid);
        spawned_worker_handles.push((orig_tid, th));
    }

    while WORKERS_READY.load(Ordering::Acquire) < expected_workers {
        std::hint::spin_loop();
    }

    {
        let sock_ptr = ORIG_WSA_SOCKET_W.load(Ordering::Acquire);
        let close_ptr = ORIG_WS_CLOSESOCKET.load(Ordering::Acquire);
        if !sock_ptr.is_null() && !close_ptr.is_null() {
            let orig_wsa_sock: WsaSocketWFn = std::mem::transmute(sock_ptr);
            let orig_close: WsClosesocketFn = std::mem::transmute(close_ptr);
            let mut warmed: Vec<(i32, i32, i32, u32)> = Vec::new();
            for hrec in &leaf_img.metadata.handles {
                if let HandleDetail::WinsockSocket {
                    af,
                    sock_type,
                    protocol,
                    wsa_flags,
                    ..
                } = &hrec.detail
                {
                    let key = (*af, *sock_type, *protocol, *wsa_flags);
                    if !warmed.contains(&key) {
                        warmed.push(key);
                        let ws =
                            orig_wsa_sock(*af, *sock_type, *protocol, null_mut(), 0, *wsa_flags);
                        if ws != usize::MAX {
                            let _ = orig_close(ws);
                        }
                    }
                }
            }
        }
    }

    let mut local_spacers: Vec<HANDLE> = Vec::new();
    if max_pinned_slot > 0 && max_pinned_slot <= 0x10_0000 {
        let mut above_streak = 0usize;
        for _ in 0..16384 {
            let Ok(ev) = CreateEventW(None, true, false, PCWSTR::null()) else {
                break;
            };
            let v = ev.0 as u64;
            local_spacers.push(ev);
            if v > max_pinned_slot {
                above_streak += 1;
                if above_streak >= 128 {
                    break;
                }
            } else {
                above_streak = 0;
            }
        }
    }

    let shm_gpu_specs_raw = mig_shm_opt
        .as_ref()
        .and_then(|s| s.read_shared_gpu_specs());
    let (shared_gpu_specs, shared_gpu_reloc_err) =
        match crate::cuda::relocate_shared_gpu_nt_handles_above_watermark(
            max_pinned_slot,
            &mut local_spacers,
            shm_gpu_specs_raw.as_deref(),
        ) {
            Ok(specs) => (specs, None),
            Err(e) => (Vec::new(), Some(e)),
        };

    let mut tcp_directives: Vec<TcpReconnectDirective> =
        if let Ok(inline) = std::env::var(ENV_TCP_RECONNECT_INLINE) {
            serde_json::from_slice(inline.as_bytes()).unwrap_or_default()
        } else {
            tcp_reconnect_env
                .as_ref()
                .and_then(|p| std::fs::read(p).ok())
                .and_then(|b| serde_json::from_slice(&b).ok())
                .unwrap_or_default()
        };
    for dir in &mut tcp_directives {
        if let TcpReconnectAction::AdoptEscrowedProtocolInfo {
            ref mut proto_info_bytes,
        } = dir.action
        {
            if proto_info_bytes.len() == std::mem::size_of::<WsaProtocolInfoWRaw>() {
                let mut pinfo: WsaProtocolInfoWRaw =
                    std::ptr::read_unaligned(proto_info_bytes.as_ptr() as *const WsaProtocolInfoWRaw);
                let orig_res = pinfo.provider_reserved as u64;
                if orig_res != 0 && orig_res != dir.socket_handle && orig_res <= max_pinned_slot {
                    let mut relocated = 0u64;
                    for _ in 0..512 {
                        let mut dup = HANDLE::default();
                        let ok = DuplicateHandle(
                            GetCurrentProcess(),
                            HANDLE(orig_res as usize as *mut c_void),
                            GetCurrentProcess(),
                            &mut dup,
                            0,
                            false,
                            DUPLICATE_SAME_ACCESS,
                        )
                        .is_ok();
                        if !ok || dup.is_invalid() {
                            break;
                        }
                        let dval = dup.0 as u64;
                        if dval > max_pinned_slot {
                            relocated = dval;
                            break;
                        }
                        local_spacers.push(dup);
                    }
                    if relocated != 0 {
                        let _ = CloseHandle(HANDLE(orig_res as usize as *mut c_void));
                        pinfo.provider_reserved = relocated as u32;
                        let new_bytes = std::slice::from_raw_parts(
                            &pinfo as *const WsaProtocolInfoWRaw as *const u8,
                            std::mem::size_of::<WsaProtocolInfoWRaw>(),
                        );
                        proto_info_bytes.copy_from_slice(new_bytes);
                    }
                }
            }
        }
    }

    let strict_fidelity = strict_fidelity_env
        .as_deref()
        .map(|v| v == "1")
        .unwrap_or(false);
    let mut inproc_report = early_reloc_report;
    if let Some(err) = shared_gpu_reloc_err {
        inproc_report.gpu_restore_error = Some(err);
    }
    let mut actual_sockaddrs: HashMap<u64, Vec<u8>> = HashMap::new();

    let worker_handle_map: HashMap<u32, *mut c_void> =
        spawned_worker_handles.iter().copied().collect();
    let mut worker_targets: Vec<(u64, bool, *mut c_void)> = Vec::new();
    for hrec in &leaf_img.metadata.handles {
        if let HandleDetail::WorkerThread {
            target_original_tid,
        } = &hrec.detail
        {
            if hrec.handle_value != 0 {
                if let Some(&th) = worker_handle_map.get(target_original_tid) {
                    worker_targets.push((hrec.handle_value, hrec.inheritable, th));
                } else {
                    inproc_report.worker_handles_failed.push(hrec.handle_value);
                }
            }
        }
    }
    worker_targets.sort_by_key(|t| t.0);

    for (target_val, inheritable, th) in worker_targets {
        force_close_slot(target_val);
        let mut above_count = 0usize;
        let mut placed_exact = false;
        for _ in 0..2048 {
            let mut placed = HANDLE::default();
            let ok = DuplicateHandle(
                GetCurrentProcess(),
                HANDLE(th),
                GetCurrentProcess(),
                &mut placed,
                0,
                inheritable,
                DUPLICATE_SAME_ACCESS,
            )
            .is_ok();
            if !ok || placed.is_invalid() {
                break;
            }
            let pval = placed.0 as u64;
            if pval == target_val {
                placed_exact = true;
                break;
            }
            local_spacers.push(placed);
            if pval > target_val {
                above_count += 1;
                if above_count >= 256 {
                    break;
                }
                if (above_count & 15) == 0 {
                    force_close_slot(target_val);
                }
            }
        }
        if !placed_exact {
            inproc_report.worker_handles_failed.push(target_val);
        }
    }
    for (_, th) in spawned_worker_handles {
        let _ = CloseHandle(HANDLE(th));
    }

    let mut socket_spacers: Vec<usize> = Vec::new();
    let mut actual_peernames: HashMap<u64, Vec<u8>> = HashMap::new();
    reconstruct_pinned_winsock_sockets(
        &leaf_img,
        &mut local_spacers,
        &mut socket_spacers,
        strict_fidelity,
        &tcp_directives,
        rebind_listen_ip.as_deref(),
        &mut inproc_report,
        &mut actual_sockaddrs,
        &mut actual_peernames,
    );
    reconstruct_pinned_wait_packets(&leaf_img, &mut local_spacers, &mut inproc_report);

    let close_sock_ptr = ORIG_WS_CLOSESOCKET.load(Ordering::Acquire);
    if !close_sock_ptr.is_null() {
        let orig_close_sock: WsClosesocketFn = std::mem::transmute(close_sock_ptr);
        for ss in socket_spacers {
            let _ = orig_close_sock(ss);
        }
    }
    for sp in local_spacers {
        let _ = CloseHandle(sp);
    }

    rehydrate_crt_fds(&leaf_img.metadata.crt_fds, strict_fidelity, &mut inproc_report);

    let main_rec = leaf_img.metadata.threads[0].clone();
    let mut main_ctx = AlignedContext::from_bytes(&main_rec.context_bytes)?;

    let ready_ev_handle = ready_event_env.as_ref().and_then(|name| {
        let wide: Vec<u16> = std::ffi::OsStr::new(name)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        OpenEventW(EVENT_MODIFY_STATE, false, PCWSTR(wide.as_ptr())).ok()
    });
    let tree_thaw_ev_handle = match tree_thaw_env.as_ref() {
        Some(name) => {
            let wide: Vec<u16> = std::ffi::OsStr::new(name)
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();
            let opened = OpenEventW(
                windows::Win32::System::Threading::SYNCHRONIZATION_ACCESS_RIGHTS(0x0010_0000),
                false,
                PCWSTR(wide.as_ptr()),
            )
            .ok();
            if opened.is_none() {
                if let Some(ev) = ready_ev_handle {
                    let _ = CloseHandle(ev);
                }
                let _ =
                    windows::Win32::System::Threading::TerminateProcess(GetCurrentProcess(), 96);
                std::process::abort();
            }
            opened
        }
        None => None,
    };

    let mig_activate_ev_handle = match mig_activate_env.as_ref() {
        Some(name) => {
            let wide: Vec<u16> = std::ffi::OsStr::new(name)
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();
            let opened = OpenEventW(
                windows::Win32::System::Threading::SYNCHRONIZATION_ACCESS_RIGHTS(0x0010_0000),
                false,
                PCWSTR(wide.as_ptr()),
            )
            .ok();
            if opened.is_none() {
                if let Some(ev) = ready_ev_handle {
                    let _ = CloseHandle(ev);
                }
                if let Some(shm) = mig_shm_opt.take() {
                    shm.close();
                }
                let _ =
                    windows::Win32::System::Threading::TerminateProcess(GetCurrentProcess(), 96);
                std::process::abort();
            }
            opened
        }
        None => None,
    };

    for pw in &prepared_writes {
        let mut old_prot = PAGE_PROTECTION_FLAGS(0);
        if VirtualProtect(
            pw.dst_addr as *const c_void,
            pw.bytes.len(),
            PAGE_READWRITE,
            &mut old_prot,
        )
        .is_ok()
        {
            copy_nonoverlapping(pw.bytes.as_ptr(), pw.dst_addr as *mut u8, pw.bytes.len());
            let target_prot = if pw.protect == 0 {
                old_prot
            } else {
                PAGE_PROTECTION_FLAGS(pw.protect)
            };
            let _ = VirtualProtect(
                pw.dst_addr as *const c_void,
                pw.bytes.len(),
                target_prot,
                &mut old_prot,
            );
        }
    }

    for (ptr, fresh_idx) in preserved_tls_indices {
        let mut old = PAGE_PROTECTION_FLAGS(0);
        if VirtualProtect(ptr as *const c_void, 4, PAGE_READWRITE, &mut old).is_ok() {
            *ptr = fresh_idx;
            let _ = VirtualProtect(ptr as *const c_void, 4, old, &mut old);
        }
    }

    patch_module_data_security_cookies_and_onexit(
        &leaf_img,
        &fresh_by_name,
        &prepared_writes,
        &codec_rebased,
        &shifted_substrates,
    );
    if !rebased_mods.is_empty() {
        mirror_map_rebased_modules_if_free(&rebased_mods);
    }
    if chain.is_empty() {
        apply_cow_sub_protections(&leaf_img, &live_cow_map);
        apply_explicit_protection_updates(&leaf_img, &live_cow_map);
    } else {
        for (_, img) in &chain {
            apply_cow_sub_protections(img, &live_cow_map);
            apply_explicit_protection_updates(img, &live_cow_map);
        }
    }
    finalize_inproc_iocp_and_sockets(
        &leaf_img,
        &app_mod_ranges,
        &mut inproc_report,
        &actual_sockaddrs,
        &actual_peernames,
    );
    if inproc_report.gpu_restore_error.is_none() {
        let gpu_res = if let Some(ref gpu_blob) = shm_gpu_mutable_blob {
            if let Some(ref gs) = leaf_img.metadata.gpu_state {
                crate::cuda::rehydrate_cuda_state_inproc_from_memory(
                    gs,
                    gpu_blob,
                    &shared_gpu_specs,
                )
            } else {
                Ok((0, 0))
            }
        } else {
            crate::cuda::rehydrate_cuda_state_inproc(&chain, &shared_gpu_specs)
        };
        match gpu_res {
            Ok((imp_extents, imp_bytes)) => {
                inproc_report.gpu_shared_imported_extents = imp_extents;
                inproc_report.gpu_shared_imported_bytes = imp_bytes;
            }
            Err(gpu_err) => {
                inproc_report.gpu_restore_error = Some(gpu_err);
            }
        }
    }
    if tree_thaw_ev_handle.is_none() && mig_activate_ev_handle.is_none() {
        start_control_server();
    }

    if let Some(ref shm) = mig_shm_opt {
        shm.write_fidelity_report(&inproc_report);
    }
    if let Some(ref fpath) = fidelity_report_file {
        if let Ok(bytes) = serde_json::to_vec(&inproc_report) {
            let _ = std::fs::write(fpath, bytes);
        }
    }
    let ephem_disallowed =
        !inproc_report.socket_ephemeral_fallbacks.is_empty() && rebind_listen_ip.is_none();
    let has_inproc_failures = !inproc_report.worker_handles_failed.is_empty()
        || !inproc_report.sockets_failed.is_empty()
        || ephem_disallowed
        || !inproc_report.wait_packets_failed.is_empty()
        || !inproc_report.iocp_associations_failed.is_empty()
        || inproc_report.iocp_packets_failed > 0
        || inproc_report.gpu_restore_error.is_some()
        || inproc_report.cross_build_error.is_some();
    if (strict_fidelity && has_inproc_failures)
        || inproc_report.gpu_restore_error.is_some()
        || inproc_report.cross_build_error.is_some()
    {
        if let Some(ev) = ready_ev_handle {
            let _ = CloseHandle(ev);
        }
        if let Some(tev) = tree_thaw_ev_handle {
            let _ = CloseHandle(tev);
        }
        if let Some(mev) = mig_activate_ev_handle {
            let _ = CloseHandle(mev);
        }
        if let Some(shm) = mig_shm_opt.take() {
            shm.close();
        }
        let _ = windows::Win32::System::Threading::TerminateProcess(GetCurrentProcess(), 98);
        std::process::abort();
    }

    let xstate_main = build_xstate_context(&main_ctx.0, &main_rec.xstate_bytes);

    if let Some(ev) = ready_ev_handle {
        let _ = SetEvent(ev);
        let _ = CloseHandle(ev);
    }

    if let Some(tev) = tree_thaw_ev_handle {
        let wait_ptr = ORIG_NT_WAIT_SINGLE.load(Ordering::Acquire);
        if !wait_ptr.is_null() {
            let orig_wait: NtWaitForSingleObjectFn = std::mem::transmute(wait_ptr);
            let mut rel_15s: i64 = -150_000_000;
            let wst = orig_wait(tev.0, 0, &mut rel_15s);
            let _ = CloseHandle(tev);
            if wst != 0 {
                if let Some(shm) = mig_shm_opt.take() {
                    shm.close();
                }
                let _ =
                    windows::Win32::System::Threading::TerminateProcess(GetCurrentProcess(), 96);
                std::process::abort();
            }
        } else {
            let _ = CloseHandle(tev);
            if let Some(shm) = mig_shm_opt.take() {
                shm.close();
            }
            let _ = windows::Win32::System::Threading::TerminateProcess(GetCurrentProcess(), 96);
            std::process::abort();
        }
        if mig_activate_ev_handle.is_none() {
            start_control_server();
        }
    }

    if let Some(mev) = mig_activate_ev_handle {
        let wait_ptr = ORIG_NT_WAIT_SINGLE.load(Ordering::Acquire);
        if !wait_ptr.is_null() {
            let orig_wait: NtWaitForSingleObjectFn = std::mem::transmute(wait_ptr);
            let mut rel_30s: i64 = -300_000_000;
            let wst = orig_wait(mev.0, 0, &mut rel_30s);
            let _ = CloseHandle(mev);
            if wst != 0 {
                if let Some(shm) = mig_shm_opt.take() {
                    shm.close();
                }
                let _ =
                    windows::Win32::System::Threading::TerminateProcess(GetCurrentProcess(), 96);
                std::process::abort();
            }
        } else {
            let _ = CloseHandle(mev);
            if let Some(shm) = mig_shm_opt.take() {
                shm.close();
            }
            let _ = windows::Win32::System::Threading::TerminateProcess(GetCurrentProcess(), 96);
            std::process::abort();
        }
        start_control_server();
    }

    if let Some(shm) = mig_shm_opt.take() {
        shm.close();
    }

    drop(_guard);
    apply_thread_teb_and_tls(
        &main_rec,
        &mut main_ctx.0,
        &module_tls_map,
        &app_mod_ranges,
        &restored_va_ranges,
        runtime_instrumented,
        saved_tls_low,
        &saved_tls_exp,
        fresh_substrate_tls_low,
    );

    THAW_GATE.store(1, Ordering::Release);

    if let Some((mut backing, off)) = xstate_main {
        let ctx_ptr = backing.as_mut_ptr().add(off) as *mut CONTEXT;
        let saved_flags = (*ctx_ptr).ContextFlags;
        copy_nonoverlapping(&main_ctx.0 as *const CONTEXT, ctx_ptr, 1);
        (*ctx_ptr).ContextFlags = saved_flags;
        let status = NtContinue(ctx_ptr, 0);
        std::process::exit(status)
    }

    let status = NtContinue(&main_ctx.0, 0);
    std::process::exit(status)
}

unsafe extern "system" fn worker_restore_bootstrap(raw: *mut c_void) -> u32 {
    let scratch = virtual_alloc_in_range(
        HANDLE::default(),
        RUNTIME_PRIVATE_BASE,
        RUNTIME_PRIVATE_END,
        SCRATCH_STACK_BYTES / 2,
        (MEM_RESERVE | MEM_COMMIT).0,
        PAGE_READWRITE.0,
        0x10000,
    );
    if scratch.is_null() {
        std::process::abort();
    }
    let base = scratch as usize;
    let top = (base + SCRATCH_STACK_BYTES / 2) & !0xF;
    switch_to_scratch_and_run(base, top, worker_on_scratch_stack, raw)
}

unsafe extern "system" fn worker_on_scratch_stack(raw: *mut c_void) -> ! {
    let plan = Box::from_raw(raw as *mut WorkerRestorePlan);
    let _ = GetCurrentThreadId();
    let rec = plan.record.clone();
    let tls_map = plan.module_tls_map.clone();
    let app_ranges = plan.app_mod_ranges.clone();
    let va_ranges = plan.restored_va_ranges.clone();
    let rt_inst = plan.runtime_instrumented;
    let stls_low = plan.saved_tls_low;
    let stls_exp = plan.saved_tls_exp.clone();
    let fsub_low = plan.fresh_substrate_tls_low;
    drop(plan);
    let mut ctx = AlignedContext::from_bytes(&rec.context_bytes)
        .unwrap_or_else(|_| std::process::abort());
    let xstate_worker = build_xstate_context(&ctx.0, &rec.xstate_bytes);

    WORKERS_READY.fetch_add(1, Ordering::AcqRel);
    while THAW_GATE.load(Ordering::Acquire) == 0 {
        std::hint::spin_loop();
    }

    apply_thread_teb_and_tls(
        &rec,
        &mut ctx.0,
        &tls_map,
        &app_ranges,
        &va_ranges,
        rt_inst,
        stls_low,
        &stls_exp,
        fsub_low,
    );
    if let Some((mut backing, off)) = xstate_worker {
        let ctx_ptr = backing.as_mut_ptr().add(off) as *mut CONTEXT;
        let saved_flags = (*ctx_ptr).ContextFlags;
        copy_nonoverlapping(&ctx.0 as *const CONTEXT, ctx_ptr, 1);
        (*ctx_ptr).ContextFlags = saved_flags;
        let _ = NtContinue(ctx_ptr, 0);
        std::process::abort()
    }
    let _ = NtContinue(&ctx.0, 0);
    std::process::abort()
}

fn resolve_restored_tls_value(
    saved_val: u64,
    fresh_val: u64,
    rec: &ThreadRecord,
    app_mod_ranges: &[(u64, u64, i64)],
    restored_va_ranges: &[(u64, u64)],
) -> Option<u64> {
    if saved_val == 0 {
        return None;
    }
    if in_any_app_arena(saved_val) {
        return Some(saved_val);
    }
    for &(s, e, delta) in app_mod_ranges {
        if saved_val >= s && saved_val < e {
            return Some((saved_val as i64 + delta) as u64);
        }
    }
    if fresh_val != 0 {
        return None;
    }
    if rec.deallocation_stack != 0
        && saved_val >= rec.deallocation_stack
        && saved_val < rec.stack_base
    {
        return Some(saved_val);
    }
    if restored_va_ranges
        .iter()
        .any(|&(s, e)| saved_val >= s && saved_val < e)
    {
        return Some(saved_val);
    }
    if saved_val < 0x10000 || saved_val == u64::MAX {
        return Some(saved_val);
    }
    None
}

unsafe fn relocate_teb_references(
    rec: &ThreadRecord,
    ctx: &mut CONTEXT,
    old_teb: u64,
    new_teb: u64,
) {
    if old_teb == 0 || new_teb == 0 || old_teb == new_teb {
        return;
    }
    let old_end = old_teb + 0x2000;
    let fix = |val: &mut u64| {
        if *val >= old_teb && *val < old_end {
            *val = new_teb + (*val - old_teb);
        }
    };
    fix(&mut ctx.Rax);
    fix(&mut ctx.Rcx);
    fix(&mut ctx.Rdx);
    fix(&mut ctx.Rbx);
    fix(&mut ctx.Rbp);
    fix(&mut ctx.Rsi);
    fix(&mut ctx.Rdi);
    fix(&mut ctx.R8);
    fix(&mut ctx.R9);
    fix(&mut ctx.R10);
    fix(&mut ctx.R11);
    fix(&mut ctx.R12);
    fix(&mut ctx.R13);
    fix(&mut ctx.R14);
    fix(&mut ctx.R15);

    if rec.stack_base > ctx.Rsp && (rec.stack_base - ctx.Rsp) <= 2 * 1024 * 1024 {
        let aligned_rsp = ctx.Rsp & !7;
        let qcount = ((rec.stack_base - aligned_rsp) / 8) as usize;
        let qptr = aligned_rsp as *mut u64;
        for i in 0..qcount {
            let slot = qptr.add(i);
            let cur = *slot;
            if cur >= old_teb && cur < old_end {
                *slot = new_teb + (cur - old_teb);
            }
        }
    }
}

unsafe fn silent_crt_inv_param(
    _expr: *const u16,
    _func: *const u16,
    _file: *const u16,
    _line: u32,
    _reserved: usize,
) {
}

unsafe fn rehydrate_crt_fds(
    crt_fds: &[CrtFdRecord],
    strict_fidelity: bool,
    report: &mut InprocFidelityReport,
) {
    if crt_fds.is_empty() {
        return;
    }
    type OpenOsfFn = unsafe extern "C" fn(isize, i32) -> i32;
    type GetOsfFn = unsafe extern "C" fn(i32) -> isize;
    type CloseFdFn = unsafe extern "C" fn(i32) -> i32;
    type SetMaxStdioFn = unsafe extern "C" fn(i32) -> i32;
    type SetThreadInvFn = unsafe extern "C" fn(*const c_void) -> *const c_void;

    let mut by_mod: HashMap<String, Vec<&CrtFdRecord>> = HashMap::new();
    for rec in crt_fds {
        if rec.fd >= 3 && rec.handle_value != 0 && rec.handle_value != u64::MAX {
            by_mod
                .entry(rec.crt_module.to_ascii_lowercase())
                .or_default()
                .push(rec);
        }
    }

    for (mod_name, mut recs) in by_mod {
        recs.sort_by_key(|r| r.fd);
        recs.dedup_by_key(|r| r.fd);
        let wide: Vec<u16> = std::ffi::OsStr::new(&mod_name)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let Ok(hmod) = GetModuleHandleW(PCWSTR(wide.as_ptr())) else {
            continue;
        };
        let (Some(p_open), Some(p_get), Some(p_close)) = (
            GetProcAddress(hmod, windows::core::s!("_open_osfhandle")),
            GetProcAddress(hmod, windows::core::s!("_get_osfhandle")),
            GetProcAddress(hmod, windows::core::s!("_close")),
        ) else {
            continue;
        };
        let open_osf: OpenOsfFn = std::mem::transmute(p_open);
        let get_osf: GetOsfFn = std::mem::transmute(p_get);
        let close_fd: CloseFdFn = std::mem::transmute(p_close);
        let set_max = GetProcAddress(hmod, windows::core::s!("_setmaxstdio"))
            .map(|p| std::mem::transmute::<_, SetMaxStdioFn>(p));
        let set_inv = GetProcAddress(
            hmod,
            windows::core::s!("_set_thread_local_invalid_parameter_handler"),
        )
        .map(|p| std::mem::transmute::<_, SetThreadInvFn>(p));

        let prev_inv = set_inv.map(|f| f(silent_crt_inv_param as *const c_void));

        let max_fd = recs.iter().map(|r| r.fd).max().unwrap_or(0);
        if max_fd >= 512 {
            if let Some(sm) = set_max {
                let _ = sm((max_fd + 64).min(8192));
            }
        }

        let target_by_fd: HashMap<i32, &CrtFdRecord> = recs.iter().map(|r| (r.fd, *r)).collect();
        let mut gap_fds: Vec<i32> = Vec::new();

        for target_fd in 3..=max_fd {
            let existing = get_osf(target_fd);
            if existing != -1 {
                continue;
            }
            if let Some(rec) = target_by_fd.get(&target_fd) {
                let mut oflags: i32 = 0;
                if (rec.osfile_flags & 0x80) != 0 {
                    oflags |= 0x4000;
                    if rec.text_mode == 1 {
                        oflags |= 0x0004_0000;
                    } else if rec.text_mode == 2 {
                        oflags |= 0x0002_0000;
                    }
                } else {
                    oflags |= 0x8000;
                }
                if (rec.osfile_flags & 0x20) != 0 {
                    oflags |= 0x0008;
                }
                if (rec.osfile_flags & 0x10) != 0 {
                    oflags |= 0x0080;
                }
                let _ = open_osf(rec.handle_value as isize, oflags);
            } else {
                let mut dr = HANDLE::default();
                let mut dw = HANDLE::default();
                if CreatePipe(&mut dr, &mut dw, None, 4096).is_ok() {
                    let _ = CloseHandle(dw);
                    let got = open_osf(dr.0 as isize, 0x8000);
                    if got >= 0 {
                        gap_fds.push(got);
                    } else {
                        let _ = CloseHandle(dr);
                    }
                }
            }
        }

        for gfd in gap_fds {
            let _ = close_fd(gfd);
        }

        if strict_fidelity {
            for rec in &recs {
                if rec.fd >= 3 {
                    let actual = get_osf(rec.fd);
                    if actual != rec.handle_value as isize {
                        report.worker_handles_failed.push(rec.handle_value);
                    }
                }
            }
        }

        if let (Some(f), Some(p)) = (set_inv, prev_inv) {
            let _ = f(p);
        }
    }
}

unsafe fn find_kernelbase_alerted_retry_target(ret_addr: usize) -> Option<u64> {
    if ret_addr < 0x10000 || (ret_addr >> 47) != 0 {
        return None;
    }
    let mut mbi: MEMORY_BASIC_INFORMATION = std::mem::zeroed();
    if VirtualQuery(
        Some(ret_addr as *const c_void),
        &mut mbi,
        std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
    ) == 0
        || mbi.State != MEM_COMMIT
    {
        return None;
    }
    let reg_end = (mbi.BaseAddress as usize).saturating_add(mbi.RegionSize);
    if ret_addr.saturating_add(56) > reg_end {
        return None;
    }
    let window = std::slice::from_raw_parts(ret_addr as *const u8, 56);
    for i in 0..46 {
        if window[i..i + 5] == [0x3D, 0x01, 0x01, 0x00, 0x00] && window[i + 5] == 0x75 {
            if window[i + 7] == 0xEB {
                let rel = window[i + 8] as i8 as isize;
                let next_ip = (ret_addr + i + 9) as isize;
                let target = (next_ip + rel) as usize;
                if target >= (mbi.BaseAddress as usize) && target < ret_addr {
                    return Some(target as u64);
                }
            } else if i + 12 <= window.len() && window[i + 7] == 0xE9 {
                let rel = i32::from_le_bytes([
                    window[i + 8],
                    window[i + 9],
                    window[i + 10],
                    window[i + 11],
                ]) as isize;
                let next_ip = (ret_addr + i + 12) as isize;
                let target = (next_ip + rel) as usize;
                if target >= (mbi.BaseAddress as usize) && target < ret_addr {
                    return Some(target as u64);
                }
            }
        }
    }
    None
}

unsafe fn rewind_uninstrumented_wait_syscall(ctx: &mut CONTEXT) {
    let Ok(ntdll) = GetModuleHandleW(windows::core::w!("ntdll.dll")) else {
        return;
    };
    let rip = ctx.Rip as usize;
    if rip < 0x10002 {
        return;
    }
    let mut mbi: MEMORY_BASIC_INFORMATION = std::mem::zeroed();
    if VirtualQuery(
        Some((rip - 2) as *const c_void),
        &mut mbi,
        std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
    ) == 0
        || mbi.State != MEM_COMMIT
    {
        return;
    }
    let prev2 = *((rip - 2) as *const [u8; 2]);
    if prev2 != [0x0F, 0x05] {
        return;
    }

    if let Some(fn_ptr) = GetProcAddress(ntdll, windows::core::s!("NtWaitForAlertByThreadId")) {
        let entry = fn_ptr as usize;
        if rip > entry && rip <= entry + 0x30 {
            ctx.Rax = 0;
            return;
        }
    }

    for sym in [
        windows::core::s!("NtWaitForSingleObject"),
        windows::core::s!("NtWaitForMultipleObjects"),
        windows::core::s!("NtDelayExecution"),
    ] {
        if let Some(fn_ptr) = GetProcAddress(ntdll, sym) {
            let entry = fn_ptr as usize;
            if rip > entry && rip <= entry + 0x30 {
                let sp = ctx.Rsp as usize;
                if sp >= 0x10000 {
                    let ret_addr = *(sp as *const usize);
                    if let Some(retry_va) = find_kernelbase_alerted_retry_target(ret_addr) {
                        ctx.Rsp = (sp + 8) as u64;
                        ctx.Rip = retry_va;
                        return;
                    }
                }
                if sym == windows::core::s!("NtDelayExecution") {
                    ctx.Rax = 0;
                }
                return;
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
unsafe fn apply_thread_teb_and_tls(
    rec: &ThreadRecord,
    ctx: &mut CONTEXT,
    module_tls_map: &[(u64, u32, usize)],
    app_mod_ranges: &[(u64, u64, i64)],
    restored_va_ranges: &[(u64, u64)],
    runtime_instrumented: bool,
    saved_tls_low: u64,
    saved_tls_exp: &[u64],
    fresh_substrate_tls_low: u64,
) {
    let teb: usize;
    std::arch::asm!("mov {}, gs:[0x30]", out(reg) teb);

    relocate_teb_references(rec, ctx, rec.teb_base, teb as u64);
    relocate_context_for_rebased_modules(ctx, app_mod_ranges);
    if !runtime_instrumented {
        rewind_uninstrumented_wait_syscall(ctx);
    }

    if rec.stack_base != 0 && rec.stack_limit != 0 {
        *((teb + 0x08) as *mut u64) = rec.stack_base;
        let full_limit = if runtime_instrumented
            && rec.deallocation_stack != 0
            && rec.stack_base > rec.deallocation_stack + 0x3000
        {
            rec.deallocation_stack + 0x2000
        } else {
            rec.stack_limit
        };
        *((teb + 0x10) as *mut u64) = full_limit;
    }
    if rec.deallocation_stack != 0 {
        *((teb + 0x1478) as *mut u64) = rec.deallocation_stack;
    }

    if rec.tls_slots.len() == 64 {
        let slots_dst = (teb + 0x1480) as *mut u64;
        for (i, &saved_val) in rec.tls_slots.iter().enumerate() {
            let fresh_val = *slots_dst.add(i);
            let app_owned_by_bitmap = !runtime_instrumented
                && (saved_tls_low & (1u64 << i)) != 0
                && (fresh_substrate_tls_low & (1u64 << i)) == 0;
            if app_owned_by_bitmap {
                let mut resolved = saved_val;
                for &(s, e, delta) in app_mod_ranges {
                    if delta != 0 && saved_val >= s && saved_val < e {
                        resolved = (saved_val as i64 + delta) as u64;
                        break;
                    }
                }
                *slots_dst.add(i) = resolved;
            } else if let Some(resolved) = resolve_restored_tls_value(
                saved_val,
                fresh_val,
                rec,
                app_mod_ranges,
                restored_va_ranges,
            ) {
                *slots_dst.add(i) = resolved;
            }
        }
    }

    if !rec.tls_expansion_slots.is_empty() {
        let any_exp = rec.tls_expansion_slots.iter().any(|&v| v != 0)
            || saved_tls_exp.iter().any(|&w| w != 0);
        if any_exp && (*((teb + 0x1780) as *const *mut u64)).is_null() {
            let _ = TlsSetValue(64, Some(null_mut()));
        }
        let exp_ptr = *((teb + 0x1780) as *const *mut u64);
        if !exp_ptr.is_null() {
            let n = rec.tls_expansion_slots.len().min(1024);
            for (i, &saved_val) in rec.tls_expansion_slots[..n].iter().enumerate() {
                let fresh_val = *exp_ptr.add(i);
                let word_idx = i / 64;
                let bit_idx = i % 64;
                let exp_owned = !runtime_instrumented
                    && saved_tls_exp
                        .get(word_idx)
                        .map(|&w| (w & (1u64 << bit_idx)) != 0)
                        .unwrap_or(false);
                if exp_owned {
                    let mut resolved = saved_val;
                    for &(s, e, delta) in app_mod_ranges {
                        if delta != 0 && saved_val >= s && saved_val < e {
                            resolved = (saved_val as i64 + delta) as u64;
                            break;
                        }
                    }
                    *exp_ptr.add(i) = resolved;
                } else if let Some(resolved) = resolve_restored_tls_value(
                    saved_val,
                    fresh_val,
                    rec,
                    app_mod_ranges,
                    restored_va_ranges,
                ) {
                    *exp_ptr.add(i) = resolved;
                }
            }
        }
    }

    let static_arr = *((teb + 0x58) as *const *const *mut u8);
    if !static_arr.is_null() {
        for entry in &rec.static_tls {
            if let Some(&(_, fresh_idx, max_len)) = module_tls_map
                .iter()
                .find(|&&(mbase, _, _)| mbase == entry.module_base)
            {
                let dst_block = *static_arr.add(fresh_idx as usize);
                if !dst_block.is_null() {
                    let n = entry.bytes.len().min(max_len);
                    copy_nonoverlapping(entry.bytes.as_ptr(), dst_block, n);
                }
            }
        }
    }
}

fn pe_rva_to_file_off_local(pe: &[u8], rva: u32) -> Option<usize> {
    if pe.len() < 64 || u16::from_le_bytes([pe[0], pe[1]]) != 0x5A4D {
        return None;
    }
    let lfanew = u32::from_le_bytes([pe[0x3C], pe[0x3D], pe[0x3E], pe[0x3F]]) as usize;
    if lfanew == 0 || lfanew + 24 > pe.len() {
        return None;
    }
    if u32::from_le_bytes([pe[lfanew], pe[lfanew + 1], pe[lfanew + 2], pe[lfanew + 3]])
        != 0x0000_4550
    {
        return None;
    }
    let num_sec = u16::from_le_bytes([pe[lfanew + 6], pe[lfanew + 7]]) as usize;
    let opt_sz = u16::from_le_bytes([pe[lfanew + 20], pe[lfanew + 21]]) as usize;
    let sec_base = lfanew + 24 + opt_sz;
    if num_sec == 0 || num_sec > 96 || sec_base + num_sec * 40 > pe.len() {
        return None;
    }
    for i in 0..num_sec {
        let s = &pe[sec_base + i * 40..sec_base + (i + 1) * 40];
        let vsz = u32::from_le_bytes([s[8], s[9], s[10], s[11]]);
        let va = u32::from_le_bytes([s[12], s[13], s[14], s[15]]);
        let rsz = u32::from_le_bytes([s[16], s[17], s[18], s[19]]);
        let raw_ptr = u32::from_le_bytes([s[20], s[21], s[22], s[23]]);
        let span = vsz.max(rsz);
        if rva >= va && rva < va.saturating_add(span) {
            let foff = (raw_ptr as usize).saturating_add((rva - va) as usize);
            if foff < pe.len() {
                return Some(foff);
            }
        }
    }
    None
}

fn read_pe_direct_imports_local(path: &str) -> Vec<String> {
    let mut out = Vec::new();
    let Ok(pe) = std::fs::read(path) else {
        return out;
    };
    if pe.len() < 64 || u16::from_le_bytes([pe[0], pe[1]]) != 0x5A4D {
        return out;
    }
    let lfanew = u32::from_le_bytes([pe[0x3C], pe[0x3D], pe[0x3E], pe[0x3F]]) as usize;
    let opt = lfanew + 24;
    if opt + 128 > pe.len() || u16::from_le_bytes([pe[opt], pe[opt + 1]]) != 0x20B {
        return out;
    }
    let num_rvas = u32::from_le_bytes([pe[opt + 108], pe[opt + 109], pe[opt + 110], pe[opt + 111]]);
    if num_rvas < 2 {
        return out;
    }
    let imp_rva = u32::from_le_bytes([pe[opt + 120], pe[opt + 121], pe[opt + 122], pe[opt + 123]]);
    let imp_sz = u32::from_le_bytes([pe[opt + 124], pe[opt + 125], pe[opt + 126], pe[opt + 127]]);
    if imp_rva == 0 || imp_sz < 20 {
        return out;
    }
    let Some(mut desc_off) = pe_rva_to_file_off_local(&pe, imp_rva) else {
        return out;
    };
    for _ in 0..512 {
        if desc_off + 20 > pe.len() {
            break;
        }
        let name_rva = u32::from_le_bytes([
            pe[desc_off + 12],
            pe[desc_off + 13],
            pe[desc_off + 14],
            pe[desc_off + 15],
        ]);
        if name_rva == 0 {
            break;
        }
        if let Some(noff) = pe_rva_to_file_off_local(&pe, name_rva) {
            let mut end = noff;
            while end < pe.len() && end - noff < 260 && pe[end] != 0 {
                end += 1;
            }
            if end > noff {
                if let Ok(s) = std::str::from_utf8(&pe[noff..end]) {
                    out.push(s.to_ascii_lowercase());
                }
            }
        }
        desc_off += 20;
    }
    out
}

unsafe fn release_module_placeholder_if_reserved(base: u64) {
    if base == 0 {
        return;
    }
    let mut mbi: MEMORY_BASIC_INFORMATION = std::mem::zeroed();
    if VirtualQuery(
        Some(base as usize as *const c_void),
        &mut mbi,
        std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
    ) != 0
        && mbi.State == MEM_RESERVE
        && mbi.Type == MEM_PRIVATE
        && (mbi.AllocationBase as u64) == base
    {
        let _ = VirtualFree(base as usize as *mut c_void, 0, MEM_RELEASE);
    }
}

unsafe fn preload_missing_app_modules(
    img: &VerifiedImage,
    module_path_overrides: &HashMap<String, String>,
) {
    struct PendingAppModule {
        base: u64,
        basename_lower: String,
        wide: Vec<u16>,
        direct_imports: Vec<String>,
    }

    let existing = walk_remote_peb_modules(GetCurrentProcess()).unwrap_or_default();
    let mut to_load: Vec<PendingAppModule> = Vec::new();
    for m in &img.metadata.modules {
        if m.tier != ModuleTier::RuntimeOrApp {
            continue;
        }
        let present = existing.iter().any(|e| {
            e.full_path
                .rsplit(['\\', '/'])
                .next()
                .unwrap_or(&e.full_path)
                .eq_ignore_ascii_case(&m.basename_lower)
        });
        let eff_path = module_path_overrides
            .get(&m.basename_lower)
            .cloned()
            .unwrap_or_else(|| m.full_path.clone());
        if !present && Path::new(&eff_path).exists() {
            let wide: Vec<u16> = std::ffi::OsStr::new(&eff_path)
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();
            let direct_imports = read_pe_direct_imports_local(&eff_path);
            to_load.push(PendingAppModule {
                base: m.base,
                basename_lower: m.basename_lower.clone(),
                wide,
                direct_imports,
            });
        } else {
            release_module_placeholder_if_reserved(m.base);
        }
    }

    let n = to_load.len();
    let mut dep_indices: Vec<Vec<usize>> = Vec::with_capacity(n);
    for i in 0..n {
        let mut deps = Vec::new();
        for imp in &to_load[i].direct_imports {
            if let Some(j) = to_load
                .iter()
                .position(|cand| cand.basename_lower == *imp)
            {
                if j != i && !deps.contains(&j) {
                    deps.push(j);
                }
            }
        }
        dep_indices.push(deps);
    }

    let mut done = vec![false; n];
    for _ in 0..n {
        let next_opt = (0..n).find(|&i| !done[i] && dep_indices[i].iter().all(|&d| done[d]));
        let idx = match next_opt {
            Some(k) => k,
            None => {
                let Some(first_rem) = (0..n).find(|&i| !done[i]) else {
                    break;
                };
                let mut stack = vec![first_rem];
                let mut visited = vec![false; n];
                while let Some(cur) = stack.pop() {
                    if visited[cur] {
                        continue;
                    }
                    visited[cur] = true;
                    release_module_placeholder_if_reserved(to_load[cur].base);
                    for &d in &dep_indices[cur] {
                        if !done[d] && !visited[d] {
                            stack.push(d);
                        }
                    }
                }
                first_rem
            }
        };

        release_module_placeholder_if_reserved(to_load[idx].base);
        let mut loaded = LoadLibraryExW(
            PCWSTR(to_load[idx].wide.as_ptr()),
            None,
            LOAD_LIBRARY_FLAGS(0x0000_1100),
        )
        .is_ok()
            || LoadLibraryW(PCWSTR(to_load[idx].wide.as_ptr())).is_ok();
        if !loaded {
            for item in &to_load {
                release_module_placeholder_if_reserved(item.base);
            }
            for _ in 0..5 {
                if LoadLibraryExW(
                    PCWSTR(to_load[idx].wide.as_ptr()),
                    None,
                    LOAD_LIBRARY_FLAGS(0x0000_1100),
                )
                .is_ok()
                    || LoadLibraryW(PCWSTR(to_load[idx].wide.as_ptr())).is_ok()
                {
                    loaded = true;
                    break;
                }
                Sleep(2);
            }
        }
        let _ = loaded;
        done[idx] = true;
    }

    for m in &img.metadata.modules {
        if m.tier == ModuleTier::RuntimeOrApp {
            release_module_placeholder_if_reserved(m.base);
        }
    }
}

fn collect_image_data_writes_from_blob(
    blob: &[u8],
    img: &VerifiedImage,
    fresh_by_name: &HashMap<String, u64>,
    out: &mut Vec<PreparedImageWrite>,
) {
    if blob.is_empty() {
        return;
    }
    for alloc in &img.metadata.private_allocations {
        if !alloc.is_image_data {
            continue;
        }
        let Some(saved_mod_base) = alloc.module_base else {
            continue;
        };
        let Some(saved_mod) = img
            .metadata
            .modules
            .iter()
            .find(|m| m.base == saved_mod_base)
        else {
            continue;
        };
        if saved_mod.tier != ModuleTier::MainExe && saved_mod.tier != ModuleTier::RuntimeOrApp {
            continue;
        }
        let Some(&fresh_base) = fresh_by_name.get(&saved_mod.basename_lower) else {
            continue;
        };
        let delta = fresh_base as i64 - saved_mod.base as i64;
        for span in &alloc.committed_spans {
            let dst_addr = (span.base as i64 + delta) as usize;
            let src_start = span.payload_offset as usize;
            let src_end = src_start + span.size as usize;
            if src_end > blob.len() {
                continue;
            }
            out.push(PreparedImageWrite {
                dst_addr,
                bytes: blob[src_start..src_end].to_vec(),
                protect: span.protect,
            });
        }
    }
}

#[inline]
fn remap_shifted_substrate_export_detailed(
    val: u64,
    shifted: &[ShiftedSubstrateMod],
) -> Option<(u64, bool)> {
    for sub in shifted {
        if val >= sub.old_base && val < sub.old_end {
            if sub.same_binary {
                let rva = (val - sub.old_base) as u32;
                if sub.export_fn_rvas.binary_search(&rva).is_ok() {
                    return Some(((val as i64 + sub.delta) as u64, false));
                }
            } else if let Ok(idx) = sub.export_va_map.binary_search_by_key(&val, |p| p.0) {
                return Some((sub.export_va_map[idx].1, true));
            }
        }
    }
    None
}

#[inline]
fn is_ambiguous_shifted_substrate_export(val: u64, shifted: &[ShiftedSubstrateMod]) -> Option<&str> {
    for sub in shifted {
        if !sub.same_binary
            && val >= sub.old_base
            && val < sub.old_end
            && sub.ambiguous_src_vas.contains(&val)
        {
            return Some(sub.basename_lower.as_str());
        }
    }
    None
}

#[inline]
fn remap_shifted_substrate_export(val: u64, shifted: &[ShiftedSubstrateMod]) -> Option<u64> {
    remap_shifted_substrate_export_detailed(val, shifted).map(|(nv, _)| nv)
}

unsafe fn read_delay_import_int_symbol(
    fresh_base: u64,
    size_of_image: u64,
    int_rva: u32,
    slot_idx: usize,
) -> Option<String> {
    if int_rva == 0 {
        return None;
    }
    let thunk_off = (int_rva as u64).checked_add((slot_idx as u64).checked_mul(8)?)?;
    if thunk_off + 8 > size_of_image {
        return None;
    }
    let thunk_va = fresh_base.saturating_add(thunk_off);
    let mut mbi: MEMORY_BASIC_INFORMATION = std::mem::zeroed();
    if VirtualQuery(
        Some(thunk_va as usize as *const c_void),
        &mut mbi,
        std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
    ) == 0
        || mbi.State != MEM_COMMIT
        || (mbi.Protect.0 & (PAGE_GUARD.0 | PAGE_NOACCESS.0)) != 0
    {
        return None;
    }
    let thunk = *(thunk_va as *const u64);
    if thunk == 0 {
        return None;
    }
    if (thunk & (1u64 << 63)) != 0 {
        return Some(format!("#{}", (thunk & 0xFFFF) as u32));
    }
    let name_va = if thunk >= fresh_base && thunk < fresh_base.saturating_add(size_of_image) {
        thunk.saturating_add(2)
    } else if thunk < size_of_image {
        fresh_base.saturating_add(thunk).saturating_add(2)
    } else {
        return None;
    };
    let mod_end = fresh_base.saturating_add(size_of_image);
    if name_va >= mod_end {
        return None;
    }
    let max_len = (mod_end - name_va).min(260) as usize;
    let slice = std::slice::from_raw_parts(name_va as usize as *const u8, max_len);
    let nul_pos = slice.iter().position(|&b| b == 0)?;
    if nul_pos == 0 {
        return None;
    }
    std::str::from_utf8(&slice[..nul_pos]).ok().map(|s| s.to_string())
}

unsafe fn preserve_and_rebind_pe_import_tables(
    img: &VerifiedImage,
    fresh_by_name: &HashMap<String, u64>,
    fresh_export_tables: &HashMap<String, FreshSubstrateExports>,
    fresh_name_by_base: &HashMap<u64, String>,
    shifted_substrates: &[ShiftedSubstrateMod],
    writes: &mut [PreparedImageWrite],
    report: &mut InprocFidelityReport,
) {
    if writes.is_empty() {
        return;
    }
    for m in &img.metadata.modules {
        if m.tier != ModuleTier::MainExe && m.tier != ModuleTier::RuntimeOrApp {
            continue;
        }
        let Some(&fresh_base) = fresh_by_name.get(&m.basename_lower) else {
            continue;
        };
        let Some(pe) = inspect_local_pe_reloc_metadata(fresh_base) else {
            continue;
        };
        if pe.primary_iat_rva != 0 && pe.primary_iat_size >= 8 {
            let iat_s = (fresh_base as usize).saturating_add(pe.primary_iat_rva as usize);
            let iat_e = iat_s.saturating_add(pe.primary_iat_size as usize);
            for pw in writes.iter_mut() {
                let pw_s = pw.dst_addr;
                let pw_e = pw_s.saturating_add(pw.bytes.len());
                let ov_s = pw_s.max(iat_s);
                let ov_e = pw_e.min(iat_e);
                if ov_e > ov_s {
                    let len = ov_e - ov_s;
                    let rel = ov_s - pw_s;
                    copy_nonoverlapping(ov_s as *const u8, pw.bytes[rel..rel + len].as_mut_ptr(), len);
                    report.iat_slots_preserved += len / 8;
                }
            }
        }
        for dl in &pe.delay_imports {
            if dl.phmod_rva != 0 {
                let phmod_va = (fresh_base as usize).saturating_add(dl.phmod_rva as usize);
                for pw in writes.iter_mut() {
                    if phmod_va >= pw.dst_addr && phmod_va + 8 <= pw.dst_addr + pw.bytes.len() {
                        let rel = phmod_va - pw.dst_addr;
                        let saved_h = u64::from_le_bytes(pw.bytes[rel..rel + 8].try_into().unwrap());
                        if let Some(sub) = shifted_substrates.iter().find(|s| s.old_base == saved_h)
                        {
                            pw.bytes[rel..rel + 8].copy_from_slice(&sub.fresh_base.to_le_bytes());
                        } else if saved_h != 0 && !fresh_name_by_base.contains_key(&saved_h) {
                            let fresh_h = *(phmod_va as *const u64);
                            pw.bytes[rel..rel + 8].copy_from_slice(&fresh_h.to_le_bytes());
                        }
                    }
                }
            }
            let diat_base = (fresh_base as usize).saturating_add(dl.iat_rva as usize);
            let fresh_mod_end = fresh_base.saturating_add(pe.size_of_image);
            for si in 0..dl.slot_count {
                let slot_va = diat_base + si * 8;
                for pw in writes.iter_mut() {
                    if slot_va >= pw.dst_addr && slot_va + 8 <= pw.dst_addr + pw.bytes.len() {
                        let rel = slot_va - pw.dst_addr;
                        let saved_fn =
                            u64::from_le_bytes(pw.bytes[rel..rel + 8].try_into().unwrap());
                        if let Some(sub) = shifted_substrates
                            .iter()
                            .find(|s| saved_fn >= s.old_base && saved_fn < s.old_end)
                        {
                            if sub.same_binary {
                                let relocated = (saved_fn as i64 + sub.delta) as u64;
                                pw.bytes[rel..rel + 8].copy_from_slice(&relocated.to_le_bytes());
                                report.delay_iat_slots_handled += 1;
                            } else if let Some(relocated) = read_delay_import_int_symbol(
                                fresh_base,
                                pe.size_of_image,
                                dl.int_rva,
                                si,
                            )
                            .and_then(|sym| {
                                resolve_fresh_export_symbol(
                                    &dl.dll_name_lower,
                                    &sym,
                                    0,
                                    fresh_export_tables,
                                    fresh_name_by_base,
                                )
                            })
                            .or_else(|| remap_shifted_substrate_export(saved_fn, shifted_substrates))
                            {
                                pw.bytes[rel..rel + 8].copy_from_slice(&relocated.to_le_bytes());
                                report.delay_iat_slots_handled += 1;
                                report.cross_build_exports_rebound += 1;
                            } else {
                                let fresh_thunk = *(slot_va as *const u64);
                                pw.bytes[rel..rel + 8]
                                    .copy_from_slice(&fresh_thunk.to_le_bytes());
                                report.delay_iat_slots_handled += 1;
                            }
                        } else if saved_fn >= fresh_base && saved_fn < fresh_mod_end {
                            let fresh_thunk = *(slot_va as *const u64);
                            pw.bytes[rel..rel + 8].copy_from_slice(&fresh_thunk.to_le_bytes());
                            report.delay_iat_slots_handled += 1;
                        }
                    }
                }
            }
        }
    }
}

unsafe fn collect_protected_import_table_spans(
    img: &VerifiedImage,
    fresh_by_name: &HashMap<String, u64>,
) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    for m in &img.metadata.modules {
        if m.tier != ModuleTier::MainExe && m.tier != ModuleTier::RuntimeOrApp {
            continue;
        }
        let Some(&fresh_base) = fresh_by_name.get(&m.basename_lower) else {
            continue;
        };
        let Some(pe) = inspect_local_pe_reloc_metadata(fresh_base) else {
            continue;
        };
        if pe.primary_iat_rva != 0 && pe.primary_iat_size >= 8 {
            let s = (fresh_base as usize).saturating_add(pe.primary_iat_rva as usize);
            let e = s.saturating_add(pe.primary_iat_size as usize);
            spans.push((s, e));
        }
        for dl in &pe.delay_imports {
            if dl.phmod_rva != 0 {
                let ph = (fresh_base as usize).saturating_add(dl.phmod_rva as usize);
                spans.push((ph, ph.saturating_add(8)));
            }
            if dl.iat_rva != 0 && dl.slot_count > 0 {
                let ds = (fresh_base as usize).saturating_add(dl.iat_rva as usize);
                let de = ds.saturating_add(dl.slot_count.saturating_mul(8));
                spans.push((ds, de));
            }
        }
    }
    spans
}

fn relocate_substrate_exports_in_writes(
    writes: &mut [PreparedImageWrite],
    shifted: &[ShiftedSubstrateMod],
    protected_spans: &[(usize, usize)],
    report: &mut InprocFidelityReport,
) -> (usize, usize) {
    let mut hits = 0usize;
    let mut cb_hits = 0usize;
    for pw in writes {
        let base_va = pw.dst_addr;
        for (idx, chunk) in pw.bytes.chunks_exact_mut(8).enumerate() {
            let slot_va = base_va + idx * 8;
            if protected_spans
                .iter()
                .any(|&(ps, pe)| slot_va + 8 > ps && slot_va < pe)
            {
                continue;
            }
            let v = u64::from_le_bytes(chunk.try_into().unwrap());
            if let Some(amb_mod) = is_ambiguous_shifted_substrate_export(v, shifted) {
                if report.cross_build_error.is_none() {
                    report.cross_build_error = Some(format!(
                        "ambiguous ICF cross-build export pointer 0x{v:x} in {amb_mod}"
                    ));
                }
                continue;
            }
            if let Some((nv, is_cb)) = remap_shifted_substrate_export_detailed(v, shifted) {
                if nv != v {
                    chunk.copy_from_slice(&nv.to_le_bytes());
                    hits += 1;
                    if is_cb {
                        cb_hits += 1;
                    }
                }
            }
        }
    }
    (hits, cb_hits)
}

unsafe fn relocate_substrate_exports_in_ranges_excluding(
    ranges: &[(u64, u64)],
    shifted: &[ShiftedSubstrateMod],
    excluded_slots: &HashSet<u64>,
    report: &mut InprocFidelityReport,
) -> (usize, usize) {
    if shifted.is_empty() {
        return (0, 0);
    }
    let mut min_s = u64::MAX;
    let mut max_e = 0u64;
    for sub in shifted {
        min_s = min_s.min(sub.old_base);
        max_e = max_e.max(sub.old_end);
    }
    if min_s >= max_e {
        return (0, 0);
    }
    let mut hits = 0usize;
    let mut cb_hits = 0usize;
    for &(start, end) in ranges {
        let mut cur = start;
        while cur < end {
            let mut mbi: MEMORY_BASIC_INFORMATION = std::mem::zeroed();
            let got = VirtualQuery(
                Some(cur as usize as *const c_void),
                &mut mbi,
                std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
            );
            if got == 0 {
                break;
            }
            let rbase = mbi.BaseAddress as u64;
            let rend = rbase.saturating_add(mbi.RegionSize as u64);
            if mbi.State == MEM_COMMIT && (mbi.Protect.0 & (PAGE_GUARD.0 | PAGE_NOACCESS.0)) == 0 {
                let scan_s = (cur.max(rbase) + 7) & !7;
                let scan_e = end.min(rend) & !7;
                if scan_e > scan_s {
                    let mut p = scan_s;
                    while p < scan_e {
                        let page_end = ((p & !0xFFF) + 0x1000).min(scan_e);
                        let mut page_has_hit = false;
                        let mut probe = p;
                        while probe < page_end {
                            if !excluded_slots.contains(&probe) {
                                let v = *(probe as *const u64);
                                if v >= min_s && v < max_e {
                                    if let Some(amb_mod) =
                                        is_ambiguous_shifted_substrate_export(v, shifted)
                                    {
                                        if report.cross_build_error.is_none() {
                                            report.cross_build_error = Some(format!(
                                                "ambiguous ICF cross-build export pointer 0x{v:x} in {amb_mod}"
                                            ));
                                        }
                                    } else if let Some((nv, _)) =
                                        remap_shifted_substrate_export_detailed(v, shifted)
                                    {
                                        if nv != v {
                                            page_has_hit = true;
                                            break;
                                        }
                                    }
                                }
                            }
                            probe += 8;
                        }
                        if page_has_hit {
                            let page_base = (p & !0xFFF) as usize;
                            let mut old_prot = PAGE_PROTECTION_FLAGS(0);
                            if VirtualProtect(
                                page_base as *const c_void,
                                0x1000,
                                PAGE_READWRITE,
                                &mut old_prot,
                            )
                            .is_ok()
                            {
                                let mut w = p;
                                while w < page_end {
                                    if !excluded_slots.contains(&w) {
                                        let v = *(w as *const u64);
                                        if v >= min_s && v < max_e {
                                            if let Some(amb_mod) =
                                                is_ambiguous_shifted_substrate_export(v, shifted)
                                            {
                                                if report.cross_build_error.is_none() {
                                                    report.cross_build_error = Some(format!(
                                                        "ambiguous ICF cross-build export pointer 0x{v:x} in {amb_mod}"
                                                    ));
                                                }
                                            } else if let Some((nv, is_cb)) =
                                                remap_shifted_substrate_export_detailed(v, shifted)
                                            {
                                                if nv != v {
                                                    *(w as *mut u64) = nv;
                                                    hits += 1;
                                                    if is_cb {
                                                        cb_hits += 1;
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    w += 8;
                                }
                                let _ = VirtualProtect(
                                    page_base as *const c_void,
                                    0x1000,
                                    old_prot,
                                    &mut old_prot,
                                );
                            }
                        }
                        p = page_end;
                    }
                }
            }
            if rend <= cur {
                break;
            }
            cur = rend;
        }
    }
    (hits, cb_hits)
}

unsafe fn write_stack_u64_safe(slot_addr: u64, new_val: u64) {
    let page_base = (slot_addr & !0xFFF) as usize;
    let mut old_prot = PAGE_PROTECTION_FLAGS(0);
    if VirtualProtect(
        page_base as *const c_void,
        0x1000,
        PAGE_READWRITE,
        &mut old_prot,
    )
    .is_ok()
    {
        *(slot_addr as *mut u64) = new_val;
        let _ = VirtualProtect(page_base as *const c_void, 0x1000, old_prot, &mut old_prot);
    } else {
        *(slot_addr as *mut u64) = new_val;
    }
}

#[allow(clippy::too_many_arguments)]
unsafe fn unwind_relocate_threads_and_stack_cookies(
    img: &mut VerifiedImage,
    fresh_by_name: &HashMap<String, u64>,
    fresh_export_tables: &HashMap<String, FreshSubstrateExports>,
    fresh_name_by_base: &HashMap<u64, String>,
    app_mod_ranges: &[(u64, u64, i64)],
    agent_rt_rebase: &[(u64, u64, i64)],
    shifted_substrates: &[ShiftedSubstrateMod],
    report: &mut InprocFidelityReport,
) -> HashSet<u64> {
    let mut patched_slots: HashSet<u64> = HashSet::new();
    let mut substrate_cookie_deltas: HashMap<u64, (u64, u64)> = HashMap::new();
    for m in &img.metadata.modules {
        if m.tier != ModuleTier::Substrate && m.tier != ModuleTier::AgentRuntime {
            continue;
        }
        let Some(saved_cookie) = m.security_cookie_value else {
            continue;
        };
        let Some(&fresh_base) = fresh_by_name.get(&m.basename_lower) else {
            continue;
        };
        let Some(cookie_ptr) = inspect_local_pe_security_cookie(fresh_base) else {
            continue;
        };
        let fresh_cookie = *cookie_ptr;
        if saved_cookie != 0 && fresh_cookie != 0 && saved_cookie != fresh_cookie {
            substrate_cookie_deltas.insert(fresh_base, (saved_cookie, saved_cookie ^ fresh_cookie));
        }
    }

    let has_cross_build = shifted_substrates.iter().any(|s| !s.same_binary);
    let mut all_code_relocs: Vec<(u64, u64, i64, bool)> = Vec::new();
    for &(s, e, d) in app_mod_ranges {
        if d != 0 {
            all_code_relocs.push((s, e, d, false));
        }
    }
    for &(s, e, d) in agent_rt_rebase {
        if d != 0 {
            all_code_relocs.push((s, e, d, false));
        }
    }
    for sub in shifted_substrates {
        if sub.same_binary && sub.delta != 0 {
            all_code_relocs.push((sub.old_base, sub.old_end, sub.delta, true));
        }
    }

    if all_code_relocs.is_empty() && substrate_cookie_deltas.is_empty() && !has_cross_build {
        return patched_slots;
    }

    let remap_code_va = |va: u64| -> Option<(u64, bool)> {
        for &(s, e, delta, is_sub) in &all_code_relocs {
            if va >= s.saturating_add(0x1000) && va < e {
                return Some(((va as i64 + delta) as u64, is_sub));
            }
        }
        None
    };

    let find_cross_build_sub = |va: u64| -> Option<&ShiftedSubstrateMod> {
        shifted_substrates
            .iter()
            .find(|s| !s.same_binary && va >= s.old_base && va < s.old_end)
    };

    fn classify_saved_sub_export(sub: &ShiftedSubstrateMod, va: u64) -> Option<(u32, &str)> {
        let rva = (va - sub.old_base) as u32;
        if sub.saved_named_exports.is_empty() {
            return None;
        }
        let pos = sub.saved_named_exports.partition_point(|&(er, _)| er <= rva);
        if pos == 0 {
            return None;
        }
        let best_rva = sub.saved_named_exports[pos - 1].0;
        let mut chosen = sub.saved_named_exports[pos - 1].1.as_str();
        let mut back = pos;
        while back > 0 && sub.saved_named_exports[back - 1].0 == best_rva {
            let cand = sub.saved_named_exports[back - 1].1.as_str();
            if cand == "BaseThreadInitThunk"
                || cand == "RtlUserThreadStart"
                || cand.starts_with("Nt")
            {
                chosen = cand;
            }
            back -= 1;
        }
        Some((best_rva, chosen))
    }

    let worker_orig_tids: HashSet<u32> = img
        .metadata
        .handles
        .iter()
        .filter_map(|h| match h.detail {
            HandleDetail::WorkerThread {
                target_original_tid,
            } => Some(target_original_tid),
            _ => None,
        })
        .collect();
    let main_exit_thunk = asm_restored_main_thread_exit as *const () as usize as u64;
    let worker_exit_thunk = asm_restored_worker_thread_exit as *const () as usize as u64;

    for (t_idx, tr) in img.metadata.threads.iter_mut().enumerate() {
        let Ok(mut ctx) = AlignedContext::from_bytes(&tr.context_bytes) else {
            if has_cross_build && report.cross_build_error.is_none() {
                report.cross_build_error = Some(format!(
                    "failed decoding saved thread context on tid={}",
                    tr.tid
                ));
            }
            continue;
        };
        if let Some(cb_sub) = find_cross_build_sub(ctx.0.Rip) {
            if tr.at_nt_syscall_ret {
                let mut rsp_readable = false;
                if ctx.0.Rsp >= 0x10000
                    && (tr.stack_base == 0 || ctx.0.Rsp + 8 <= tr.stack_base)
                    && (ctx.0.Rsp & 7) == 0
                {
                    let mut mbi: MEMORY_BASIC_INFORMATION = std::mem::zeroed();
                    if VirtualQuery(
                        Some(ctx.0.Rsp as usize as *const c_void),
                        &mut mbi,
                        std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
                    ) != 0
                        && mbi.State == MEM_COMMIT
                        && (mbi.Protect.0 & (PAGE_GUARD.0 | PAGE_NOACCESS.0)) == 0
                    {
                        let reg_end =
                            (mbi.BaseAddress as u64).saturating_add(mbi.RegionSize as u64);
                        rsp_readable = ctx.0.Rsp + 8 <= reg_end;
                    }
                }
                if rsp_readable {
                    let ret_va = *(ctx.0.Rsp as *const u64);
                    ctx.0.Rip = ret_va;
                    ctx.0.Rsp = ctx.0.Rsp.wrapping_add(8);
                    if let Some(caller_sub) = find_cross_build_sub(ctx.0.Rip) {
                        if report.cross_build_error.is_none() {
                            report.cross_build_error = Some(format!(
                                "thread tid={} cross-build syscall return lands inside OS module {} at 0x{:x}",
                                tr.tid, caller_sub.basename_lower, ctx.0.Rip
                            ));
                        }
                        continue;
                    }
                    report.substrate_rip_relocated += 1;
                } else {
                    if report.cross_build_error.is_none() {
                        report.cross_build_error = Some(format!(
                            "invalid stack pointer 0x{:x} popping cross-build syscall on tid={}",
                            ctx.0.Rsp, tr.tid
                        ));
                    }
                    continue;
                }
            } else if let Some(ref entry_sym) = tr.at_nt_syscall_entry {
                if let Some(fresh_va) = resolve_fresh_export_symbol(
                    &cb_sub.basename_lower,
                    entry_sym,
                    0,
                    fresh_export_tables,
                    fresh_name_by_base,
                ) {
                    ctx.0.Rip = fresh_va;
                    report.substrate_rip_relocated += 1;
                } else {
                    if report.cross_build_error.is_none() {
                        report.cross_build_error = Some(format!(
                            "unresolved cross-build syscall export {}!{} on tid={}",
                            cb_sub.basename_lower, entry_sym, tr.tid
                        ));
                    }
                    continue;
                }
            } else if let Some(mapped_va) =
                remap_shifted_substrate_export(ctx.0.Rip, shifted_substrates)
            {
                ctx.0.Rip = mapped_va;
                report.substrate_rip_relocated += 1;
            } else {
                if report.cross_build_error.is_none() {
                    report.cross_build_error = Some(format!(
                        "thread tid={} suspended inside cross-build OS module {} at 0x{:x}",
                        tr.tid, cb_sub.basename_lower, ctx.0.Rip
                    ));
                }
                continue;
            }
        }
        if let Some((new_rip, is_sub)) = remap_code_va(ctx.0.Rip) {
            ctx.0.Rip = new_rip;
            if is_sub {
                report.substrate_rip_relocated += 1;
            }
        }
        relocate_context_for_rebased_modules(&mut ctx.0, app_mod_ranges);
        if !shifted_substrates.is_empty() {
            let fix_sub = |reg: &mut u64, rep: &mut InprocFidelityReport| {
                if let Some(amb_mod) =
                    is_ambiguous_shifted_substrate_export(*reg, shifted_substrates)
                {
                    if rep.cross_build_error.is_none() {
                        rep.cross_build_error = Some(format!(
                            "ambiguous ICF cross-build register export 0x{:x} in {}",
                            *reg, amb_mod
                        ));
                    }
                } else if let Some((nv, is_cb)) =
                    remap_shifted_substrate_export_detailed(*reg, shifted_substrates)
                {
                    if nv != *reg {
                        *reg = nv;
                        rep.export_fn_ptrs_relocated += 1;
                        if is_cb {
                            rep.cross_build_exports_rebound += 1;
                        }
                    }
                }
            };
            fix_sub(&mut ctx.0.Rax, report);
            fix_sub(&mut ctx.0.Rcx, report);
            fix_sub(&mut ctx.0.Rdx, report);
            fix_sub(&mut ctx.0.Rbx, report);
            fix_sub(&mut ctx.0.Rbp, report);
            fix_sub(&mut ctx.0.Rsi, report);
            fix_sub(&mut ctx.0.Rdi, report);
            fix_sub(&mut ctx.0.R8, report);
            fix_sub(&mut ctx.0.R9, report);
            fix_sub(&mut ctx.0.R10, report);
            fix_sub(&mut ctx.0.R11, report);
            fix_sub(&mut ctx.0.R12, report);
            fix_sub(&mut ctx.0.R13, report);
            fix_sub(&mut ctx.0.R14, report);
            fix_sub(&mut ctx.0.R15, report);
        }
        tr.context_bytes = ctx.to_bytes();

        let rsp0 = ctx.0.Rsp;
        if tr.stack_base <= rsp0 || (tr.stack_base - rsp0) > 4 * 1024 * 1024 {
            if has_cross_build && report.cross_build_error.is_none() {
                report.cross_build_error = Some(format!(
                    "invalid saved stack bounds rsp=0x{:x} base=0x{:x} on tid={}",
                    rsp0, tr.stack_base, tr.tid
                ));
            }
            continue;
        }
        let low = rsp0 & !7;
        let high = tr.stack_base;
        let mut uctx = ctx.0;
        let is_main_thread = t_idx == 0 && !worker_orig_tids.contains(&tr.tid);
        let root_exit_thunk = if is_main_thread {
            main_exit_thunk
        } else {
            worker_exit_thunk
        };
        let mut reached_terminal_root = false;

        for _ in 0..256 {
            let pc = uctx.Rip;
            let cur_rsp = uctx.Rsp;
            if pc == 0 || cur_rsp == high || pc == main_exit_thunk || pc == worker_exit_thunk {
                reached_terminal_root = true;
                break;
            }
            if pc < 0x10000 || cur_rsp < low || cur_rsp + 8 > high || (cur_rsp & 7) != 0 {
                break;
            }
            let mut img_base = 0u64;
            let fn_entry = RtlLookupFunctionEntry(pc, &mut img_base, null_mut());
            if fn_entry.is_null() {
                let raw_ret = *(cur_rsp as *const u64);
                if let Some(cb_sub) = find_cross_build_sub(raw_ret) {
                    let is_root = classify_saved_sub_export(cb_sub, raw_ret)
                        .map(|(er, sname)| {
                            let rva = (raw_ret - cb_sub.old_base) as u32;
                            (sname == "BaseThreadInitThunk" || sname == "RtlUserThreadStart")
                                && rva.saturating_sub(er) < 0x120
                        })
                        .unwrap_or(false);
                    if is_root {
                        write_stack_u64_safe(cur_rsp, root_exit_thunk);
                        patched_slots.insert(cur_rsp);
                        report.substrate_return_slots_relocated += 1;
                        reached_terminal_root = true;
                    } else if report.cross_build_error.is_none() {
                        report.cross_build_error = Some(format!(
                            "mid-stack cross-build return frame in {} at 0x{:x} on tid={}",
                            cb_sub.basename_lower, raw_ret, tr.tid
                        ));
                    }
                    break;
                }
                if let Some((new_ret, is_sub)) = remap_code_va(raw_ret) {
                    write_stack_u64_safe(cur_rsp, new_ret);
                    patched_slots.insert(cur_rsp);
                    if is_sub {
                        report.substrate_return_slots_relocated += 1;
                    }
                    uctx.Rip = new_ret;
                } else {
                    uctx.Rip = raw_ret;
                }
                uctx.Rsp = cur_rsp + 8;
                continue;
            }
            let mut handler_data: *mut c_void = null_mut();
            let mut establisher: u64 = 0;
            let mut nv_ptrs = KnonvolatileContextPointers::default();
            let _ = RtlVirtualUnwind(
                0,
                img_base,
                pc,
                fn_entry,
                &mut uctx,
                &mut handler_data,
                &mut establisher,
                &mut nv_ptrs as *mut KnonvolatileContextPointers as *mut c_void,
            );
            let next_rsp = uctx.Rsp;
            if next_rsp <= cur_rsp || next_rsp > high {
                break;
            }
            if let Some(&(old_cookie, xor_delta)) = substrate_cookie_deltas.get(&img_base) {
                let frame_qcount = ((next_rsp - cur_rsp) / 8) as usize;
                let frame_qptr = cur_rsp as *const u64;
                let upper_ref = next_rsp.saturating_add(0x100).min(high);
                for i in 0..frame_qcount {
                    let slot_va = cur_rsp + (i as u64) * 8;
                    let q = *frame_qptr.add(i);
                    let implied = q ^ old_cookie;
                    if implied >= cur_rsp && implied <= upper_ref && (implied & 7) == 0 {
                        write_stack_u64_safe(slot_va, q ^ xor_delta);
                        patched_slots.insert(slot_va);
                        report.gs_canaries_rekeyed += 1;
                    }
                }
            }
            for slot_ptr in nv_ptrs.integer_context {
                if slot_ptr.is_null() {
                    continue;
                }
                let slot_va = slot_ptr as u64;
                if slot_va < low || slot_va + 8 > high {
                    continue;
                }
                let cur_val = *slot_ptr;
                if let Some(nv) = remap_rebased_qword(cur_val, app_mod_ranges) {
                    write_stack_u64_safe(slot_va, nv);
                    patched_slots.insert(slot_va);
                } else if let Some(amb_mod) =
                    is_ambiguous_shifted_substrate_export(cur_val, shifted_substrates)
                {
                    if report.cross_build_error.is_none() {
                        report.cross_build_error = Some(format!(
                            "ambiguous ICF cross-build stack export 0x{cur_val:x} in {amb_mod}"
                        ));
                    }
                } else if let Some((nv, is_cb)) =
                    remap_shifted_substrate_export_detailed(cur_val, shifted_substrates)
                {
                    if nv != cur_val {
                        write_stack_u64_safe(slot_va, nv);
                        patched_slots.insert(slot_va);
                        report.export_fn_ptrs_relocated += 1;
                        if is_cb {
                            report.cross_build_exports_rebound += 1;
                        }
                    }
                }
            }
            let raw_caller = uctx.Rip;
            if let Some(cb_sub) = find_cross_build_sub(raw_caller) {
                let is_root = classify_saved_sub_export(cb_sub, raw_caller)
                    .map(|(er, sname)| {
                        let rva = (raw_caller - cb_sub.old_base) as u32;
                        (sname == "BaseThreadInitThunk" || sname == "RtlUserThreadStart")
                            && rva.saturating_sub(er) < 0x120
                    })
                    .unwrap_or(false);
                if is_root {
                    let mut patched_ret = false;
                    if next_rsp >= low + 8 {
                        let ret_slot = next_rsp - 8;
                        if *(ret_slot as *const u64) == raw_caller {
                            write_stack_u64_safe(ret_slot, root_exit_thunk);
                            patched_slots.insert(ret_slot);
                            patched_ret = true;
                        }
                    }
                    if !patched_ret && next_rsp >= low + 40 {
                        let mach_slot = next_rsp - 40;
                        if *(mach_slot as *const u64) == raw_caller {
                            write_stack_u64_safe(mach_slot, root_exit_thunk);
                            patched_slots.insert(mach_slot);
                            patched_ret = true;
                        }
                    }
                    if patched_ret {
                        report.substrate_return_slots_relocated += 1;
                        reached_terminal_root = true;
                    } else if report.cross_build_error.is_none() {
                        report.cross_build_error = Some(format!(
                            "unable to locate root return slot for {} at 0x{:x} on tid={}",
                            cb_sub.basename_lower, raw_caller, tr.tid
                        ));
                    }
                } else if report.cross_build_error.is_none() {
                    let detail = classify_saved_sub_export(cb_sub, raw_caller)
                        .map(|(er, sname)| {
                            format!(
                                "{}!{}+0x{:x}",
                                cb_sub.basename_lower,
                                sname,
                                (raw_caller - cb_sub.old_base) as u32 - er
                            )
                        })
                        .unwrap_or_else(|| format!("{}@0x{:x}", cb_sub.basename_lower, raw_caller));
                    report.cross_build_error = Some(format!(
                        "mid-stack cross-build OS frame ({detail}) on tid={}",
                        tr.tid
                    ));
                }
                break;
            }
            if let Some((new_caller, is_sub)) = remap_code_va(raw_caller) {
                let mut patched_ret = false;
                if next_rsp >= low + 8 {
                    let ret_slot = next_rsp - 8;
                    if *(ret_slot as *const u64) == raw_caller {
                        write_stack_u64_safe(ret_slot, new_caller);
                        patched_slots.insert(ret_slot);
                        patched_ret = true;
                    }
                }
                if !patched_ret && next_rsp >= low + 40 {
                    let mach_slot = next_rsp - 40;
                    if *(mach_slot as *const u64) == raw_caller {
                        write_stack_u64_safe(mach_slot, new_caller);
                        patched_slots.insert(mach_slot);
                        patched_ret = true;
                    }
                }
                if patched_ret && is_sub {
                    report.substrate_return_slots_relocated += 1;
                }
                uctx.Rip = new_caller;
            }
            if next_rsp == high
                || uctx.Rip == 0
                || uctx.Rip == main_exit_thunk
                || uctx.Rip == worker_exit_thunk
            {
                reached_terminal_root = true;
                break;
            }
        }
        if has_cross_build && !reached_terminal_root && report.cross_build_error.is_none() {
            report.cross_build_error = Some(format!(
                "incomplete cross-build stack unwind on tid={} stopped at rip=0x{:x} rsp=0x{:x}",
                tr.tid, uctx.Rip, uctx.Rsp
            ));
        }
    }
    patched_slots
}

#[inline]
fn remap_rebased_qword(val: u64, rebased_mods: &[(u64, u64, i64)]) -> Option<u64> {
    for &(s, e, delta) in rebased_mods {
        if delta != 0 && val >= s.saturating_add(0x1000) && val < e {
            return Some((val as i64 + delta) as u64);
        }
    }
    None
}

fn relocate_prepared_writes(
    writes: &mut [PreparedImageWrite],
    rebased_mods: &[(u64, u64, i64)],
) {
    for pw in writes {
        for chunk in pw.bytes.chunks_exact_mut(8) {
            let v = u64::from_le_bytes(chunk.try_into().unwrap());
            if let Some(nv) = remap_rebased_qword(v, rebased_mods) {
                chunk.copy_from_slice(&nv.to_le_bytes());
            }
        }
    }
}

unsafe fn relocate_restored_memory_ranges(
    ranges: &[(u64, u64)],
    rebased_mods: &[(u64, u64, i64)],
) {
    let empty: HashSet<u64> = HashSet::new();
    relocate_restored_memory_ranges_excluding(ranges, rebased_mods, &empty);
}

unsafe fn relocate_restored_memory_ranges_excluding(
    ranges: &[(u64, u64)],
    rebased_mods: &[(u64, u64, i64)],
    excluded_slots: &HashSet<u64>,
) {
    if rebased_mods.is_empty() {
        return;
    }
    let mut min_s = u64::MAX;
    let mut max_e = 0u64;
    for &(s, e, delta) in rebased_mods {
        if delta != 0 {
            min_s = min_s.min(s);
            max_e = max_e.max(e);
        }
    }
    if min_s >= max_e {
        return;
    }
    for &(start, end) in ranges {
        let mut cur = start;
        while cur < end {
            let mut mbi: MEMORY_BASIC_INFORMATION = std::mem::zeroed();
            let got = VirtualQuery(
                Some(cur as usize as *const c_void),
                &mut mbi,
                std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
            );
            if got == 0 {
                break;
            }
            let rbase = mbi.BaseAddress as u64;
            let rend = rbase.saturating_add(mbi.RegionSize as u64);
            if mbi.State == MEM_COMMIT
                && (mbi.Protect.0 & (PAGE_GUARD.0 | PAGE_NOACCESS.0)) == 0
            {
                let scan_s = (cur.max(rbase) + 7) & !7;
                let scan_e = end.min(rend) & !7;
                if scan_e > scan_s {
                    let mut p = scan_s;
                    while p < scan_e {
                        let page_end = ((p & !0xFFF) + 0x1000).min(scan_e);
                        let mut page_has_hit = false;
                        let mut probe = p;
                        while probe < page_end {
                            if !excluded_slots.contains(&probe) {
                                let v = *(probe as *const u64);
                                if v >= min_s
                                    && v < max_e
                                    && remap_rebased_qword(v, rebased_mods).is_some()
                                {
                                    page_has_hit = true;
                                    break;
                                }
                            }
                            probe += 8;
                        }
                        if page_has_hit {
                            let page_base = (p & !0xFFF) as usize;
                            let mut old_prot = PAGE_PROTECTION_FLAGS(0);
                            if VirtualProtect(
                                page_base as *const c_void,
                                0x1000,
                                PAGE_READWRITE,
                                &mut old_prot,
                            )
                            .is_ok()
                            {
                                let mut w = p;
                                while w < page_end {
                                    if !excluded_slots.contains(&w) {
                                        let v = *(w as *const u64);
                                        if v >= min_s && v < max_e {
                                            if let Some(nv) = remap_rebased_qword(v, rebased_mods) {
                                                *(w as *mut u64) = nv;
                                            }
                                        }
                                    }
                                    w += 8;
                                }
                                let _ = VirtualProtect(
                                    page_base as *const c_void,
                                    0x1000,
                                    old_prot,
                                    &mut old_prot,
                                );
                            }
                        }
                        p = page_end;
                    }
                }
            }
            if rend <= cur {
                break;
            }
            cur = rend;
        }
    }
}

fn relocate_context_for_rebased_modules(ctx: &mut CONTEXT, app_mod_ranges: &[(u64, u64, i64)]) {
    let fix = |reg: &mut u64| {
        if let Some(nv) = remap_rebased_qword(*reg, app_mod_ranges) {
            *reg = nv;
        }
    };
    fix(&mut ctx.Rip);
    fix(&mut ctx.Rax);
    fix(&mut ctx.Rcx);
    fix(&mut ctx.Rdx);
    fix(&mut ctx.Rbx);
    fix(&mut ctx.Rbp);
    fix(&mut ctx.Rsi);
    fix(&mut ctx.Rdi);
    fix(&mut ctx.R8);
    fix(&mut ctx.R9);
    fix(&mut ctx.R10);
    fix(&mut ctx.R11);
    fix(&mut ctx.R12);
    fix(&mut ctx.R13);
    fix(&mut ctx.R14);
    fix(&mut ctx.R15);
}

unsafe fn mirror_map_rebased_modules_if_free(rebased_mods: &[(u64, u64, i64)]) {
    for &(old_s, old_e, delta) in rebased_mods {
        if delta == 0 || old_e <= old_s {
            continue;
        }
        let span = (old_e - old_s) as usize;
        let mut all_free = true;
        let mut cur = old_s;
        while cur < old_e {
            let mut mbi: MEMORY_BASIC_INFORMATION = std::mem::zeroed();
            if VirtualQuery(
                Some(cur as usize as *const c_void),
                &mut mbi,
                std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
            ) == 0
                || mbi.State != MEM_FREE
            {
                all_free = false;
                break;
            }
            let next = (mbi.BaseAddress as u64).saturating_add(mbi.RegionSize as u64);
            if next <= cur {
                all_free = false;
                break;
            }
            cur = next;
        }
        if !all_free {
            continue;
        }
        let allocated = VirtualAlloc(
            Some(old_s as usize as *const c_void),
            span,
            MEM_RESERVE | MEM_COMMIT,
            PAGE_EXECUTE_READWRITE,
        );
        if allocated.is_null() || (allocated as u64) != old_s {
            if !allocated.is_null() {
                let _ = VirtualFree(allocated, 0, MEM_RELEASE);
            }
            continue;
        }
        record_mirror_mapped_range(old_s, old_e);
        let new_s = (old_s as i64 + delta) as u64;
        let mut off = 0usize;
        while off < span {
            let src_va = (new_s as usize) + off;
            let dst_va = (old_s as usize) + off;
            let mut mbi: MEMORY_BASIC_INFORMATION = std::mem::zeroed();
            if VirtualQuery(
                Some(src_va as *const c_void),
                &mut mbi,
                std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
            ) == 0
            {
                break;
            }
            let chunk = mbi
                .RegionSize
                .saturating_sub(src_va.saturating_sub(mbi.BaseAddress as usize))
                .min(span - off);
            if chunk == 0 {
                break;
            }
            if mbi.State == MEM_COMMIT && (mbi.Protect.0 & (PAGE_GUARD.0 | PAGE_NOACCESS.0)) == 0 {
                copy_nonoverlapping(src_va as *const u8, dst_va as *mut u8, chunk);
                let mut old_prot = PAGE_PROTECTION_FLAGS(0);
                let _ = VirtualProtect(dst_va as *const c_void, chunk, mbi.Protect, &mut old_prot);
            }
            off += chunk;
        }
    }
}

fn collect_image_data_writes(
    img_path: &Path,
    img: &VerifiedImage,
    fresh_by_name: &HashMap<String, u64>,
    out: &mut Vec<PreparedImageWrite>,
) -> anyhow::Result<()> {
    let Some(sec_id) = img.metadata.private_payload_section_id else {
        return Ok(());
    };
    let has_img_spans = img.metadata.private_allocations.iter().any(|a| a.is_image_data);
    if !has_img_spans {
        return Ok(());
    }
    let blob = read_section_bytes(img_path, &img.toc, sec_id)?;

    for alloc in &img.metadata.private_allocations {
        if !alloc.is_image_data {
            continue;
        }
        let Some(saved_mod_base) = alloc.module_base else {
            continue;
        };
        let Some(saved_mod) = img
            .metadata
            .modules
            .iter()
            .find(|m| m.base == saved_mod_base)
        else {
            continue;
        };
        if saved_mod.tier != ModuleTier::MainExe && saved_mod.tier != ModuleTier::RuntimeOrApp {
            continue;
        }
        let Some(&fresh_base) = fresh_by_name.get(&saved_mod.basename_lower) else {
            continue;
        };
        let delta = fresh_base as i64 - saved_mod.base as i64;

        for span in &alloc.committed_spans {
            let dst_addr = (span.base as i64 + delta) as usize;
            let src_start = span.payload_offset as usize;
            let src_end = src_start + span.size as usize;
            if src_end > blob.len() {
                continue;
            }
            out.push(PreparedImageWrite {
                dst_addr,
                bytes: blob[src_start..src_end].to_vec(),
                protect: span.protect,
            });
        }
    }
    Ok(())
}

fn collect_incremental_image_writes(
    img_path: &Path,
    img: &VerifiedImage,
    fresh_by_name: &HashMap<String, u64>,
    out: &mut Vec<PreparedImageWrite>,
) -> anyhow::Result<()> {
    let Some(sec_id) = img.metadata.incremental_payload_section_id else {
        return Ok(());
    };
    if img.metadata.dirty_pages.is_empty() {
        return Ok(());
    }
    let blob = read_section_bytes(img_path, &img.toc, sec_id)?;
    for dp in &img.metadata.dirty_pages {
        let Some(owner) = img.metadata.modules.iter().find(|m| {
            (m.tier == ModuleTier::MainExe || m.tier == ModuleTier::RuntimeOrApp)
                && dp.page_va >= m.base
                && dp.page_va < m.base + m.size
        }) else {
            continue;
        };
        let Some(&fresh_base) = fresh_by_name.get(&owner.basename_lower) else {
            continue;
        };
        let delta = fresh_base as i64 - owner.base as i64;
        let start = dp.payload_offset as usize;
        let end = start + 4096;
        if end > blob.len() {
            continue;
        }
        out.push(PreparedImageWrite {
            dst_addr: (dp.page_va as i64 + delta) as usize,
            bytes: blob[start..end].to_vec(),
            protect: dp.protect,
        });
    }
    Ok(())
}

#[inline]
fn crt_fast_encode(ptr: u64, cookie: u64) -> u64 {
    ptr.rotate_left((cookie as u32) & 0x3F) ^ cookie
}

#[inline]
fn crt_fast_decode(encoded: u64, cookie: u64) -> u64 {
    (encoded ^ cookie).rotate_right((cookie as u32) & 0x3F)
}

unsafe fn rekey_app_onexit_tables(
    prepared_writes: &[PreparedImageWrite],
    old_ucrt_cookie: u64,
    new_ucrt_cookie: u64,
    rebased_mods: &[(u64, u64, i64)],
    shifted_substrates: &[ShiftedSubstrateMod],
) {
    if old_ucrt_cookie == 0 || new_ucrt_cookie == 0 || old_ucrt_cookie == new_ucrt_cookie {
        return;
    }
    let mut rekeyed_arrays: Vec<usize> = Vec::new();
    for pw in prepared_writes {
        if pw.bytes.len() < 24 {
            continue;
        }
        let mut old_prot = PAGE_PROTECTION_FLAGS(0);
        if VirtualProtect(
            pw.dst_addr as *const c_void,
            pw.bytes.len(),
            PAGE_READWRITE,
            &mut old_prot,
        )
        .is_err()
        {
            continue;
        }
        let qcount = pw.bytes.len() / 8;
        let qptr = pw.dst_addr as *mut u64;
        let mut idx = 0usize;
        while idx + 2 < qcount {
            let q0 = *qptr.add(idx);
            let q1 = *qptr.add(idx + 1);
            let q2 = *qptr.add(idx + 2);
            if q0 == old_ucrt_cookie && q1 == old_ucrt_cookie && q2 == old_ucrt_cookie {
                *qptr.add(idx) = new_ucrt_cookie;
                *qptr.add(idx + 1) = new_ucrt_cookie;
                *qptr.add(idx + 2) = new_ucrt_cookie;
                idx += 3;
                continue;
            }
            let mut p_first = crt_fast_decode(q0, old_ucrt_cookie);
            let mut p_last = crt_fast_decode(q1, old_ucrt_cookie);
            let mut p_end = crt_fast_decode(q2, old_ucrt_cookie);
            let plausible_triple = p_first >= 0x10000
                && (p_first >> 47) == 0
                && (p_first & 7) == 0
                && p_last >= p_first
                && p_end >= p_last
                && (p_end - p_first) >= 8
                && (p_end - p_first) <= 4 * 1024 * 1024
                && ((p_last - p_first) & 7) == 0
                && ((p_end - p_first) & 7) == 0;
            if plausible_triple {
                for &(old_s, old_e, delta) in rebased_mods {
                    if p_first >= old_s && p_first < old_e {
                        p_first = (p_first as i64 + delta) as u64;
                        p_last = (p_last as i64 + delta) as u64;
                        p_end = (p_end as i64 + delta) as u64;
                        break;
                    }
                }
                let mut span_committed = true;
                let mut chk_cur = p_first;
                let chk_end = p_last.max(p_first.saturating_add(8));
                while chk_cur < chk_end {
                    let mut mbi: MEMORY_BASIC_INFORMATION = std::mem::zeroed();
                    if VirtualQuery(
                        Some(chk_cur as usize as *const c_void),
                        &mut mbi,
                        std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
                    ) == 0
                        || mbi.State != MEM_COMMIT
                        || (mbi.Protect.0 & (PAGE_GUARD.0 | PAGE_NOACCESS.0)) != 0
                    {
                        span_committed = false;
                        break;
                    }
                    let next = (mbi.BaseAddress as u64).saturating_add(mbi.RegionSize as u64);
                    if next <= chk_cur {
                        span_committed = false;
                        break;
                    }
                    chk_cur = next;
                }
                if span_committed {
                    *qptr.add(idx) = crt_fast_encode(p_first, new_ucrt_cookie);
                    *qptr.add(idx + 1) = crt_fast_encode(p_last, new_ucrt_cookie);
                    *qptr.add(idx + 2) = crt_fast_encode(p_end, new_ucrt_cookie);

                    let arr_addr = p_first as usize;
                    if !rekeyed_arrays.contains(&arr_addr) {
                        rekeyed_arrays.push(arr_addr);
                        let n_entries = ((p_last - p_first) / 8) as usize;
                        if n_entries > 0 {
                            let arr_byte_len = n_entries.saturating_mul(8);
                            let mut arr_old_prot = PAGE_PROTECTION_FLAGS(0);
                            if VirtualProtect(
                                arr_addr as *const c_void,
                                arr_byte_len,
                                PAGE_READWRITE,
                                &mut arr_old_prot,
                            )
                            .is_ok()
                            {
                                let entries_ptr = arr_addr as *mut u64;
                                for ei in 0..n_entries {
                                    let enc_fn = *entries_ptr.add(ei);
                                    if enc_fn == old_ucrt_cookie {
                                        *entries_ptr.add(ei) = new_ucrt_cookie;
                                    } else {
                                        let mut raw_fn = crt_fast_decode(enc_fn, old_ucrt_cookie);
                                        if let Some(mapped_sub) =
                                            remap_shifted_substrate_export(raw_fn, shifted_substrates)
                                        {
                                            raw_fn = mapped_sub;
                                        } else {
                                            for &(old_s, old_e, delta) in rebased_mods {
                                                if raw_fn >= old_s && raw_fn < old_e {
                                                    raw_fn = (raw_fn as i64 + delta) as u64;
                                                    break;
                                                }
                                            }
                                        }
                                        *entries_ptr.add(ei) =
                                            crt_fast_encode(raw_fn, new_ucrt_cookie);
                                    }
                                }
                                let _ = VirtualProtect(
                                    arr_addr as *const c_void,
                                    arr_byte_len,
                                    arr_old_prot,
                                    &mut arr_old_prot,
                                );
                            }
                        }
                    }
                    idx += 3;
                    continue;
                }
            }
            idx += 1;
        }
        let _ = VirtualProtect(
            pw.dst_addr as *const c_void,
            pw.bytes.len(),
            old_prot,
            &mut old_prot,
        );
    }
}

unsafe fn patch_module_data_security_cookies_and_onexit(
    img: &VerifiedImage,
    fresh_by_name: &HashMap<String, u64>,
    prepared_writes: &[PreparedImageWrite],
    rebased_mods: &[(u64, u64, i64)],
    shifted_substrates: &[ShiftedSubstrateMod],
) {
    if let Some(ucrt_mod) = img
        .metadata
        .modules
        .iter()
        .find(|m| m.basename_lower == "ucrtbase.dll" || m.basename_lower == "ucrtbased.dll")
    {
        if let (Some(saved_ucrt_cookie), Some(&fresh_ucrt_base)) = (
            ucrt_mod.security_cookie_value,
            fresh_by_name.get(&ucrt_mod.basename_lower),
        ) {
            if let Some(ucrt_cookie_ptr) = inspect_local_pe_security_cookie(fresh_ucrt_base) {
                let fresh_ucrt_cookie = *ucrt_cookie_ptr;
                rekey_app_onexit_tables(
                    prepared_writes,
                    saved_ucrt_cookie,
                    fresh_ucrt_cookie,
                    rebased_mods,
                    shifted_substrates,
                );
            }
        }
    }

    for m in &img.metadata.modules {
        if m.tier == ModuleTier::Substrate || m.tier == ModuleTier::AgentRuntime {
            continue;
        }
        let Some(saved_cookie) = m.security_cookie_value else {
            continue;
        };
        let Some(&fresh_base) = fresh_by_name.get(&m.basename_lower) else {
            continue;
        };
        let Some(cookie_ptr) = inspect_local_pe_security_cookie(fresh_base) else {
            continue;
        };
        let old_cookie = *cookie_ptr;

        let mut old = PAGE_PROTECTION_FLAGS(0);
        if VirtualProtect(cookie_ptr as *const c_void, 16, PAGE_READWRITE, &mut old).is_ok() {
            let had_comp = *(cookie_ptr.add(1)) == !old_cookie;
            *cookie_ptr = saved_cookie;
            if had_comp {
                *(cookie_ptr.add(1)) = !saved_cookie;
            }
            let _ = VirtualProtect(cookie_ptr as *const c_void, 16, old, &mut old);
        }
    }
}

unsafe fn apply_cow_sub_protections(img: &VerifiedImage, live_cow_map: &HashMap<u64, u64>) {
    for ext in &img.metadata.cow_extents {
        if live_cow_map.get(&ext.allocation_base) != Some(&ext.size) {
            continue;
        }
        for sub in &ext.sub_protections {
            if !ext.executable && (sub.protect == PAGE_READWRITE.0 || sub.protect == PAGE_WRITECOPY.0) {
                continue;
            }
            if ext.executable
                && (sub.protect == PAGE_EXECUTE_READWRITE.0 || sub.protect == PAGE_EXECUTE_WRITECOPY.0)
            {
                continue;
            }
            let target_va = (ext.allocation_base + sub.offset) as usize;
            let desired = if sub.protect == PAGE_READWRITE.0 {
                PAGE_WRITECOPY
            } else if sub.protect == PAGE_EXECUTE_READWRITE.0 {
                PAGE_EXECUTE_WRITECOPY
            } else {
                PAGE_PROTECTION_FLAGS(sub.protect)
            };
            let mut old = PAGE_PROTECTION_FLAGS(0);
            let _ = VirtualProtect(target_va as *const c_void, sub.size as usize, desired, &mut old);
        }
    }
}

unsafe fn apply_explicit_protection_updates(
    img: &VerifiedImage,
    live_cow_map: &HashMap<u64, u64>,
) {
    for &(base, size, prot) in &img.metadata.protection_updates {
        if size == 0 || prot == 0 {
            continue;
        }
        let end = base.saturating_add(size);
        let in_live_cow = live_cow_map
            .iter()
            .any(|(&eb, &esz)| base >= eb && end <= eb.saturating_add(esz));
        if !in_live_cow {
            continue;
        }
        let desired = if prot == PAGE_READWRITE.0 {
            PAGE_WRITECOPY
        } else if prot == PAGE_EXECUTE_READWRITE.0 {
            PAGE_EXECUTE_WRITECOPY
        } else {
            PAGE_PROTECTION_FLAGS(prot)
        };
        let mut old = PAGE_PROTECTION_FLAGS(0);
        let _ = VirtualProtect(base as usize as *const c_void, size as usize, desired, &mut old);
    }
}

#[repr(C)]
struct RawOverlappedBox {
    internal: usize,
    internal_high: usize,
    offset: u32,
    offset_high: u32,
    hevent: usize,
}

struct PendingRendezvousAccept {
    target_val: u64,
    created_sock: usize,
    temp_ls: usize,
    ev: HANDLE,
    ov: Box<RawOverlappedBox>,
    _addr_buf: Box<[u8; 96]>,
    handshake_token: [u8; 16],
    immediately_done: bool,
}

struct ConnectPeerTask {
    target_val: u64,
    created_sock: usize,
    target_port: u16,
    target_ip: Option<String>,
    handshake_token: [u8; 16],
    is_ipv6: bool,
    ok: bool,
}

fn build_loopback_sockaddr(port: u16, is_ipv6: bool) -> ([u8; 28], i32) {
    let mut buf = [0u8; 28];
    if is_ipv6 {
        buf[0] = 23;
        buf[1] = 0;
        buf[2] = (port >> 8) as u8;
        buf[3] = (port & 0xFF) as u8;
        buf[23] = 1;
        (buf, 28)
    } else {
        buf[0] = 2;
        buf[1] = 0;
        buf[2] = (port >> 8) as u8;
        buf[3] = (port & 0xFF) as u8;
        buf[4] = 127;
        buf[5] = 0;
        buf[6] = 0;
        buf[7] = 1;
        (buf, 16)
    }
}

fn build_target_sockaddr(
    target_ip: Option<&str>,
    port: u16,
    is_ipv6: bool,
) -> ([u8; 28], i32) {
    if let Some(raw_ip) = target_ip {
        let trimmed = raw_ip.trim();
        if !trimmed.is_empty() {
            if let Ok(ip) = trimmed.parse::<std::net::IpAddr>() {
                let mut buf = [0u8; 28];
                return match ip {
                    std::net::IpAddr::V4(v4) => {
                        buf[0] = 2;
                        buf[1] = 0;
                        buf[2] = (port >> 8) as u8;
                        buf[3] = (port & 0xFF) as u8;
                        buf[4..8].copy_from_slice(&v4.octets());
                        (buf, 16)
                    }
                    std::net::IpAddr::V6(v6) => {
                        buf[0] = 23;
                        buf[1] = 0;
                        buf[2] = (port >> 8) as u8;
                        buf[3] = (port & 0xFF) as u8;
                        buf[8..24].copy_from_slice(&v6.octets());
                        (buf, 28)
                    }
                };
            }
        }
    }
    build_loopback_sockaddr(port, is_ipv6)
}

unsafe fn run_connect_to_peer_blocking(
    created_sock: usize,
    target_port: u16,
    target_ip: Option<&str>,
    handshake_token: &[u8; 16],
    is_ipv6: bool,
) -> bool {
    let connect_ptr = ORIG_WS_CONNECT.load(Ordering::Acquire);
    let send_ptr = FN_WS_SEND.load(Ordering::Acquire);
    if connect_ptr.is_null() || send_ptr.is_null() {
        return false;
    }
    let orig_connect: WsConnectFn = std::mem::transmute(connect_ptr);
    let orig_send: WsSendFn = std::mem::transmute(send_ptr);
    let (target_addr, addr_len) = build_target_sockaddr(target_ip, target_port, is_ipv6);

    let mut connected = false;
    for _ in 0..400 {
        if orig_connect(created_sock, target_addr.as_ptr() as *const SOCKADDR, addr_len) == 0 {
            connected = true;
            break;
        }
        Sleep(10);
    }
    if !connected {
        return false;
    }
    let mut sent_total = 0usize;
    while sent_total < 16 {
        let n = orig_send(
            created_sock,
            handshake_token[sent_total..].as_ptr(),
            (16 - sent_total) as i32,
            0,
        );
        if n <= 0 {
            return false;
        }
        sent_total += n as usize;
    }
    true
}

unsafe extern "system" fn connect_peer_thread_proc(raw: *mut c_void) -> u32 {
    let _g = ReentrancyGuard::force_enter();
    let task = &mut *(raw as *mut ConnectPeerTask);
    task.ok = run_connect_to_peer_blocking(
        task.created_sock,
        task.target_port,
        task.target_ip.as_deref(),
        &task.handshake_token,
        task.is_ipv6,
    );
    0
}

unsafe fn start_rendezvous_accept(
    target_val: u64,
    created_sock: usize,
    rendezvous_port: u16,
    handshake_token: [u8; 16],
    is_ipv6: bool,
) -> Option<PendingRendezvousAccept> {
    let close_ptr = ORIG_WS_CLOSESOCKET.load(Ordering::Acquire);
    let sso_ptr = ORIG_WS_SETSOCKOPT.load(Ordering::Acquire);
    let bind_ptr = ORIG_WS_BIND.load(Ordering::Acquire);
    let listen_ptr = ORIG_WS_LISTEN.load(Ordering::Acquire);
    let sock_ptr = ORIG_WSA_SOCKET_W.load(Ordering::Acquire);
    let recv_ptr = ORIG_WS_RECV.load(Ordering::Acquire);
    if sock_ptr.is_null()
        || bind_ptr.is_null()
        || listen_ptr.is_null()
        || close_ptr.is_null()
        || sso_ptr.is_null()
        || recv_ptr.is_null()
    {
        return None;
    }
    let orig_wsa_sock: WsaSocketWFn = std::mem::transmute(sock_ptr);
    let orig_bind: WsBindFn = std::mem::transmute(bind_ptr);
    let orig_listen: WsListenFn = std::mem::transmute(listen_ptr);
    let orig_close: WsClosesocketFn = std::mem::transmute(close_ptr);
    let orig_sso: WsSetsockoptFn = std::mem::transmute(sso_ptr);

    let af = if is_ipv6 { 23 } else { 2 };
    let temp_ls = orig_wsa_sock(af, 1, 6, null_mut(), 0, 1);
    if temp_ls == usize::MAX {
        return None;
    }
    let on: i32 = 1;
    let _ = orig_sso(temp_ls, 0xFFFF, 0x0004, &on as *const _ as *const u8, 4);
    if is_ipv6 {
        let v6only: i32 = 1;
        let _ = orig_sso(temp_ls, 41, 27, &v6only as *const _ as *const u8, 4);
    }
    let (raddr, raddr_len) = build_loopback_sockaddr(rendezvous_port, is_ipv6);
    if orig_bind(temp_ls, raddr.as_ptr() as *const SOCKADDR, raddr_len) != 0
        || orig_listen(temp_ls, 4) != 0
    {
        let _ = orig_close(temp_ls);
        return None;
    }

    let mut accept_ex_ptr = ORIG_ACCEPT_EX.load(Ordering::Acquire);
    if accept_ex_ptr.is_null() {
        let ioctl_ptr = ORIG_WSA_IOCTL.load(Ordering::Acquire);
        if !ioctl_ptr.is_null() {
            let orig_ioctl: WsaIoctlFn = std::mem::transmute(ioctl_ptr);
            let guid: [u8; 16] = [
                0xf1, 0x7d, 0x36, 0xb5, 0xac, 0xcb, 0xcf, 0x11, 0x95, 0xca, 0x00, 0x80,
                0x5f, 0x48, 0xa1, 0x92,
            ];
            let mut real_fn: *mut c_void = null_mut();
            let mut bret = 0u32;
            if orig_ioctl(
                temp_ls,
                0xC800_0006,
                guid.as_ptr() as *const c_void,
                16,
                &mut real_fn as *mut _ as *mut c_void,
                std::mem::size_of::<*mut c_void>() as u32,
                &mut bret,
                null_mut(),
                null_mut(),
            ) == 0
                && !real_fn.is_null()
            {
                store_orig_accept_ex(real_fn);
                accept_ex_ptr = real_fn;
            }
        }
    }
    if accept_ex_ptr.is_null() {
        let _ = orig_close(temp_ls);
        return None;
    }
    let Ok(ev) = CreateEventW(None, true, false, PCWSTR::null()) else {
        let _ = orig_close(temp_ls);
        return None;
    };
    let mut ov = Box::new(RawOverlappedBox {
        internal: 0,
        internal_high: 0,
        offset: 0,
        offset_high: 0,
        hevent: ev.0 as usize | 1usize,
    });
    let mut addr_buf = Box::new([0u8; 96]);
    let addr_stride: u32 = if is_ipv6 { 44 } else { 32 };
    let mut recvd = 0u32;
    let accept_ex_fn: AcceptExFn = std::mem::transmute(accept_ex_ptr);
    let arc = accept_ex_fn(
        temp_ls,
        created_sock,
        addr_buf.as_mut_ptr() as *mut c_void,
        0,
        addr_stride,
        addr_stride,
        &mut recvd,
        &mut *ov as *mut RawOverlappedBox as *mut c_void,
    );
    let immediately_done = arc != 0;
    if !immediately_done && WSAGetLastError().0 != 997 {
        let _ = CloseHandle(ev);
        let _ = orig_close(temp_ls);
        return None;
    }
    Some(PendingRendezvousAccept {
        target_val,
        created_sock,
        temp_ls,
        ev,
        ov,
        _addr_buf: addr_buf,
        handshake_token,
        immediately_done,
    })
}

unsafe fn complete_rendezvous_accept(pending: PendingRendezvousAccept) -> bool {
    let close_ptr = ORIG_WS_CLOSESOCKET.load(Ordering::Acquire);
    let sso_ptr = ORIG_WS_SETSOCKOPT.load(Ordering::Acquire);
    let recv_ptr = ORIG_WS_RECV.load(Ordering::Acquire);
    let wait_ptr = ORIG_NT_WAIT_SINGLE.load(Ordering::Acquire);
    if close_ptr.is_null() || sso_ptr.is_null() || recv_ptr.is_null() {
        if !pending.immediately_done {
            let _ = CancelIoEx(
                HANDLE(pending.temp_ls as *mut c_void),
                Some(&*pending.ov as *const RawOverlappedBox as *const OVERLAPPED),
            );
            let mut cancel_drained = false;
            if !wait_ptr.is_null() {
                let orig_wait: NtWaitForSingleObjectFn = std::mem::transmute(wait_ptr);
                let mut rel_500ms: i64 = -5_000_000;
                cancel_drained = orig_wait(pending.ev.0, 0, &mut rel_500ms) == 0;
            }
            if cancel_drained {
                let _ = CloseHandle(pending.ev);
            } else {
                std::mem::forget(pending.ov);
                std::mem::forget(pending._addr_buf);
            }
        } else {
            let _ = CloseHandle(pending.ev);
        }
        return false;
    }
    let orig_close: WsClosesocketFn = std::mem::transmute(close_ptr);
    let orig_sso: WsSetsockoptFn = std::mem::transmute(sso_ptr);
    let orig_recv: WsRecvFn = std::mem::transmute(recv_ptr);

    let mut accepted_ok = pending.immediately_done;
    if !accepted_ok && !wait_ptr.is_null() {
        let orig_wait: NtWaitForSingleObjectFn = std::mem::transmute(wait_ptr);
        let mut rel_10s: i64 = -100_000_000;
        if orig_wait(pending.ev.0, 0, &mut rel_10s) == 0 {
            accepted_ok = true;
        }
    }
    if !accepted_ok {
        let _ = CancelIoEx(
            HANDLE(pending.temp_ls as *mut c_void),
            Some(&*pending.ov as *const RawOverlappedBox as *const OVERLAPPED),
        );
        let _ = orig_close(pending.temp_ls);
        let mut cancel_drained = false;
        if !wait_ptr.is_null() {
            let orig_wait: NtWaitForSingleObjectFn = std::mem::transmute(wait_ptr);
            let mut rel_500ms: i64 = -5_000_000;
            cancel_drained = orig_wait(pending.ev.0, 0, &mut rel_500ms) == 0;
        }
        if cancel_drained {
            let _ = CloseHandle(pending.ev);
        } else {
            std::mem::forget(pending.ov);
            std::mem::forget(pending._addr_buf);
        }
        return false;
    }
    let _ = CloseHandle(pending.ev);

    let ls_val = pending.temp_ls;
    let upd_rc = orig_sso(
        pending.created_sock,
        0xFFFF,
        0x700B,
        &ls_val as *const usize as *const u8,
        std::mem::size_of::<usize>() as i32,
    );
    let _ = orig_close(pending.temp_ls);
    if upd_rc != 0 {
        return false;
    }

    let rcv_to_ms: u32 = 10_000;
    let _ = orig_sso(
        pending.created_sock,
        0xFFFF,
        0x1006,
        &rcv_to_ms as *const u32 as *const u8,
        4,
    );
    let mut tok = [0u8; 16];
    let mut got_total = 0usize;
    let mut recv_ok = true;
    while got_total < 16 {
        let n = orig_recv(
            pending.created_sock,
            tok[got_total..].as_mut_ptr(),
            (16 - got_total) as i32,
            0,
        );
        if n <= 0 {
            recv_ok = false;
            break;
        }
        got_total += n as usize;
    }
    let zero_to_ms: u32 = 0;
    let _ = orig_sso(
        pending.created_sock,
        0xFFFF,
        0x1006,
        &zero_to_ms as *const u32 as *const u8,
        4,
    );
    recv_ok && tok == pending.handshake_token
}

unsafe fn reconstruct_pinned_winsock_sockets(
    img: &VerifiedImage,
    local_spacers: &mut Vec<HANDLE>,
    socket_spacers: &mut Vec<usize>,
    strict_fidelity: bool,
    directives: &[TcpReconnectDirective],
    rebind_listen_ip: Option<&str>,
    report: &mut InprocFidelityReport,
    actual_sockaddrs: &mut HashMap<u64, Vec<u8>>,
    actual_peernames: &mut HashMap<u64, Vec<u8>>,
) {
    let mut sock_recs: Vec<&ntcr_format::HandleRecord> = img
        .metadata
        .handles
        .iter()
        .filter(|h| matches!(h.detail, HandleDetail::WinsockSocket { .. }))
        .collect();
    if sock_recs.is_empty() {
        return;
    }
    sock_recs.sort_by_key(|h| h.handle_value);

    let sock_ptr = ORIG_WSA_SOCKET_W.load(Ordering::Acquire);
    if sock_ptr.is_null() {
        for hrec in sock_recs {
            report.sockets_failed.push(hrec.handle_value);
        }
        return;
    }
    let orig_wsa_sock: WsaSocketWFn = std::mem::transmute(sock_ptr);
    let close_ptr = ORIG_WS_CLOSESOCKET.load(Ordering::Acquire);
    let sso_ptr = ORIG_WS_SETSOCKOPT.load(Ordering::Acquire);
    let bind_ptr = ORIG_WS_BIND.load(Ordering::Acquire);
    let listen_ptr = ORIG_WS_LISTEN.load(Ordering::Acquire);
    let ioctls_ptr = ORIG_WS_IOCTLSOCKET.load(Ordering::Acquire);
    let gsn_ptr = FN_GETSOCKNAME.load(Ordering::Acquire);
    let gpn_ptr = FN_GETPEERNAME.load(Ordering::Acquire);

    let mut claimed_sockets: Vec<(&ntcr_format::HandleRecord, usize)> =
        Vec::with_capacity(sock_recs.len());

    for hrec in sock_recs {
        let HandleDetail::WinsockSocket {
            af,
            sock_type,
            protocol,
            wsa_flags,
            ..
        } = &hrec.detail
        else {
            continue;
        };
        let target_val = hrec.handle_value;
        if target_val == 0 {
            continue;
        }
        if let Some(TcpReconnectAction::AdoptEscrowedProtocolInfo { proto_info_bytes }) = directives
            .iter()
            .find(|d| d.socket_handle == target_val)
            .map(|d| &d.action)
        {
            if proto_info_bytes.len() != std::mem::size_of::<WsaProtocolInfoWRaw>() {
                report.sockets_failed.push(target_val);
                continue;
            }
            let mut pinfo: WsaProtocolInfoWRaw =
                std::ptr::read_unaligned(proto_info_bytes.as_ptr() as *const WsaProtocolInfoWRaw);
            let cur_res = pinfo.provider_reserved as u64;
            let mut slot_ready = cur_res == target_val;
            if !slot_ready && cur_res != 0 {
                if let Some(pos) = local_spacers
                    .iter()
                    .position(|h| (h.0 as u64) == target_val)
                {
                    let sp = local_spacers.swap_remove(pos);
                    let _ = CloseHandle(sp);
                }
                force_close_slot(target_val);
                let mut above_cnt = 0usize;
                for _ in 0..8192 {
                    let mut nh = HANDLE::default();
                    let ok = DuplicateHandle(
                        GetCurrentProcess(),
                        HANDLE(cur_res as usize as *mut c_void),
                        GetCurrentProcess(),
                        &mut nh,
                        0,
                        hrec.inheritable,
                        DUPLICATE_SAME_ACCESS,
                    )
                    .is_ok();
                    if !ok || nh.is_invalid() {
                        break;
                    }
                    let nval = nh.0 as u64;
                    if nval == target_val {
                        slot_ready = true;
                        break;
                    }
                    local_spacers.push(nh);
                    if nval > target_val {
                        above_cnt += 1;
                        if above_cnt >= 1024 {
                            break;
                        }
                        if (above_cnt & 15) == 0 {
                            if let Some(pos) = local_spacers
                                .iter()
                                .rposition(|h| (h.0 as u64) < target_val)
                            {
                                let sp = local_spacers.swap_remove(pos);
                                let _ = CloseHandle(sp);
                            }
                            force_close_slot(target_val);
                        }
                    }
                }
                if slot_ready {
                    let _ = CloseHandle(HANDLE(cur_res as usize as *mut c_void));
                    pinfo.provider_reserved = target_val as u32;
                }
            }
            if slot_ready {
                let adopted = orig_wsa_sock(
                    -1,
                    -1,
                    -1,
                    &pinfo as *const WsaProtocolInfoWRaw as *const c_void,
                    0,
                    *wsa_flags,
                );
                if adopted != usize::MAX && (adopted as u64) == target_val {
                    claimed_sockets.push((hrec, adopted));
                } else {
                    if adopted != usize::MAX {
                        socket_spacers.push(adopted);
                    }
                    report.sockets_failed.push(target_val);
                }
            } else {
                if cur_res != 0 {
                    let _ = CloseHandle(HANDLE(cur_res as usize as *mut c_void));
                }
                report.sockets_failed.push(target_val);
            }
            continue;
        }
        force_close_slot(target_val);
        let mut created_sock = usize::MAX;
        let mut above_count = 0usize;
        for _ in 0..2048 {
            let s = orig_wsa_sock(*af, *sock_type, *protocol, null_mut(), 0, *wsa_flags);
            if s == usize::MAX {
                break;
            }
            if (s as u64) == target_val {
                created_sock = s;
                break;
            }
            socket_spacers.push(s);
            if (s as u64) > target_val {
                above_count += 1;
                if above_count >= 256 {
                    break;
                }
                if (above_count & 7) == 0 {
                    if let Some(pos) = local_spacers
                        .iter()
                        .rposition(|h| (h.0 as u64) < target_val)
                    {
                        let sp = local_spacers.swap_remove(pos);
                        let _ = CloseHandle(sp);
                    }
                    force_close_slot(target_val);
                }
            }
        }
        let _ = close_ptr;
        if created_sock != usize::MAX {
            claimed_sockets.push((hrec, created_sock));
        } else {
            report.sockets_failed.push(target_val);
        }
    }

    struct DirectiveSocketMeta {
        created_sock: usize,
        tcp_nodelay: bool,
        non_blocking: bool,
        unread_recv_bytes: Vec<u8>,
        is_escrow: bool,
        escrow_id: [u8; 16],
        expected_bound: Vec<u8>,
        expected_peer: Vec<u8>,
    }

    fn canonical_sockaddr_ip_port(sa: &[u8]) -> Option<(u16, [u8; 16])> {
        if sa.len() < 8 {
            return None;
        }
        let family = u16::from_le_bytes([sa[0], sa[1]]);
        let port = u16::from_be_bytes([sa[2], sa[3]]);
        if port == 0 {
            return None;
        }
        if family == 2 {
            let mut raw = [0u8; 16];
            raw[10] = 0xFF;
            raw[11] = 0xFF;
            raw[12..16].copy_from_slice(&sa[4..8]);
            Some((port, raw))
        } else if family == 23 && sa.len() >= 24 {
            let mut raw = [0u8; 16];
            raw.copy_from_slice(&sa[8..24]);
            Some((port, raw))
        } else {
            None
        }
    }

    fn sockaddrs_match_exact(a: &[u8], b: &[u8]) -> bool {
        if a == b && !a.is_empty() {
            return true;
        }
        let (Some((pa, ra)), Some((pb, rb))) =
            (canonical_sockaddr_ip_port(a), canonical_sockaddr_ip_port(b))
        else {
            return false;
        };
        pa == pb && ra == rb
    }

    let mut pending_accepts: Vec<PendingRendezvousAccept> = Vec::new();
    let mut connect_tasks: Vec<Box<ConnectPeerTask>> = Vec::new();
    let mut directive_meta: HashMap<u64, DirectiveSocketMeta> = HashMap::new();
    let mut escrowed_succeeded: Vec<u64> = Vec::new();
    let mut non_directive_sockets: Vec<(&ntcr_format::HandleRecord, usize)> = Vec::new();

    for (hrec, created_sock) in claimed_sockets {
        let HandleDetail::WinsockSocket {
            reuse_addr,
            tcp_nodelay,
            ipv6_v6only,
            bound_sockaddr,
            peer_sockaddr,
            non_blocking,
            unread_recv_bytes,
            escrow_id,
            ..
        } = &hrec.detail
        else {
            continue;
        };
        let target_val = hrec.handle_value;

        if !sso_ptr.is_null() {
            let orig_sso: WsSetsockoptFn = std::mem::transmute(sso_ptr);
            if *reuse_addr || !bound_sockaddr.is_empty() {
                let on: i32 = 1;
                let _ = orig_sso(created_sock, 0xFFFF, 0x0004, &on as *const _ as *const u8, 4);
            }
            if *tcp_nodelay {
                let on: i32 = 1;
                let _ = orig_sso(created_sock, 6, 0x0001, &on as *const _ as *const u8, 4);
            }
            if let Some(v6only) = ipv6_v6only {
                let val: i32 = i32::from(*v6only);
                let _ = orig_sso(created_sock, 41, 27, &val as *const _ as *const u8, 4);
            }
        }

        if let Some(dir) = directives.iter().find(|d| d.socket_handle == target_val) {
            let is_escrow = matches!(
                dir.action,
                TcpReconnectAction::AdoptEscrowedProtocolInfo { .. }
            );
            directive_meta.insert(
                target_val,
                DirectiveSocketMeta {
                    created_sock,
                    tcp_nodelay: *tcp_nodelay,
                    non_blocking: *non_blocking,
                    unread_recv_bytes: unread_recv_bytes.clone(),
                    is_escrow,
                    escrow_id: *escrow_id,
                    expected_bound: bound_sockaddr.clone(),
                    expected_peer: peer_sockaddr.clone(),
                },
            );
            match &dir.action {
                TcpReconnectAction::ListenAndAcceptOnce {
                    rendezvous_port,
                    handshake_token,
                    is_ipv6,
                } => {
                    if let Some(pa) = start_rendezvous_accept(
                        target_val,
                        created_sock,
                        *rendezvous_port,
                        *handshake_token,
                        *is_ipv6,
                    ) {
                        pending_accepts.push(pa);
                    } else {
                        report.sockets_failed.push(target_val);
                    }
                }
                TcpReconnectAction::ConnectToPeer {
                    target_port,
                    handshake_token,
                    is_ipv6,
                    target_ip,
                } => {
                    connect_tasks.push(Box::new(ConnectPeerTask {
                        target_val,
                        created_sock,
                        target_port: *target_port,
                        target_ip: target_ip.clone(),
                        handshake_token: *handshake_token,
                        is_ipv6: *is_ipv6,
                        ok: false,
                    }));
                }
                TcpReconnectAction::AdoptEscrowedProtocolInfo { .. } => {
                    escrowed_succeeded.push(target_val);
                }
            }
        } else {
            non_directive_sockets.push((hrec, created_sock));
        }
    }

    let create_th_ptr = ORIG_CREATE_THREAD.load(Ordering::Acquire);
    let mut connect_slots: Vec<(Box<ConnectPeerTask>, Option<*mut c_void>, u64)> =
        Vec::with_capacity(connect_tasks.len());
    if !create_th_ptr.is_null() {
        let create_fn: CreateThreadFn = std::mem::transmute(create_th_ptr);
        for mut task in connect_tasks {
            let tval = task.target_val;
            let mut tid = 0u32;
            let raw_ptr = &mut *task as *mut ConnectPeerTask as *mut c_void;
            let th = create_fn(
                null_mut(),
                0,
                Some(connect_peer_thread_proc),
                raw_ptr,
                0,
                &mut tid,
            );
            if th.is_null() {
                task.ok = run_connect_to_peer_blocking(
                    task.created_sock,
                    task.target_port,
                    task.target_ip.as_deref(),
                    &task.handshake_token,
                    task.is_ipv6,
                );
                connect_slots.push((task, None, tval));
            } else {
                connect_slots.push((task, Some(th), tval));
            }
        }
    } else {
        for mut task in connect_tasks {
            let tval = task.target_val;
            task.ok = run_connect_to_peer_blocking(
                task.created_sock,
                task.target_port,
                task.target_ip.as_deref(),
                &task.handshake_token,
                task.is_ipv6,
            );
            connect_slots.push((task, None, tval));
        }
    }

    let mut succeeded_directives: Vec<u64> = escrowed_succeeded;
    for pa in pending_accepts {
        let tval = pa.target_val;
        if complete_rendezvous_accept(pa) {
            succeeded_directives.push(tval);
        } else if !report.sockets_failed.contains(&tval) {
            report.sockets_failed.push(tval);
        }
    }

    let wait_ptr = ORIG_NT_WAIT_SINGLE.load(Ordering::Acquire);
    for (task, th_opt, tval) in connect_slots {
        if let Some(th) = th_opt {
            let joined = if !wait_ptr.is_null() {
                let orig_wait: NtWaitForSingleObjectFn = std::mem::transmute(wait_ptr);
                let mut rel_15s: i64 = -150_000_000;
                orig_wait(th, 0, &mut rel_15s) == 0
            } else {
                false
            };
            let _ = CloseHandle(HANDLE(th));
            if !joined {
                std::mem::forget(task);
                if !report.sockets_failed.contains(&tval) {
                    report.sockets_failed.push(tval);
                }
                continue;
            }
        }
        if task.ok {
            succeeded_directives.push(tval);
        } else if !report.sockets_failed.contains(&tval) {
            report.sockets_failed.push(tval);
        }
    }

    for (target_val, meta) in directive_meta {
        if succeeded_directives.contains(&target_val) {
            if !sso_ptr.is_null() && meta.tcp_nodelay {
                let orig_sso: WsSetsockoptFn = std::mem::transmute(sso_ptr);
                let on: i32 = 1;
                let _ = orig_sso(meta.created_sock, 6, 0x0001, &on as *const _ as *const u8, 4);
            }
            let mut got_local = Vec::new();
            let mut got_peer = Vec::new();
            if !gsn_ptr.is_null() {
                let gsn: WsGetsocknameFn = std::mem::transmute(gsn_ptr);
                let mut storage = [0u8; 128];
                let mut slen = 128i32;
                if gsn(meta.created_sock, storage.as_mut_ptr(), &mut slen) == 0
                    && slen > 0
                    && slen <= 128
                {
                    got_local = storage[..slen as usize].to_vec();
                    actual_sockaddrs.insert(target_val, got_local.clone());
                }
            }
            if !gpn_ptr.is_null() {
                let gpn: WsGetpeernameFn = std::mem::transmute(gpn_ptr);
                let mut storage = [0u8; 128];
                let mut slen = 128i32;
                if gpn(meta.created_sock, storage.as_mut_ptr(), &mut slen) == 0
                    && slen > 0
                    && slen <= 128
                {
                    got_peer = storage[..slen as usize].to_vec();
                    actual_peernames.insert(target_val, got_peer.clone());
                }
            }
            if meta.is_escrow {
                let local_ok = meta.expected_bound.is_empty()
                    || sockaddrs_match_exact(&got_local, &meta.expected_bound);
                let peer_ok = meta.expected_peer.is_empty()
                    || sockaddrs_match_exact(&got_peer, &meta.expected_peer);
                if got_local.is_empty() || got_peer.is_empty() || !local_ok || !peer_ok {
                    if !report.sockets_failed.contains(&target_val) {
                        report.sockets_failed.push(target_val);
                    }
                } else {
                    mark_socket_escrow_adopted(target_val, meta.escrow_id, got_local, got_peer);
                }
            }
        }
        if meta.non_blocking && !ioctls_ptr.is_null() {
            let orig_ioctls: WsIoctlsocketFn = std::mem::transmute(ioctls_ptr);
            let mut nb_arg = 1u32;
            let _ = orig_ioctls(meta.created_sock, 0x8004_667E_u32 as i32, &mut nb_arg);
        }
        if !meta.is_escrow && !meta.unread_recv_bytes.is_empty() {
            seed_socket_recv_prefetch(target_val, meta.unread_recv_bytes);
        }
    }

    for (hrec, created_sock) in non_directive_sockets {
        let HandleDetail::WinsockSocket {
            bound_sockaddr,
            listening_backlog,
            peer_sockaddr,
            is_accepted_peer,
            non_blocking,
            unread_recv_bytes,
            ..
        } = &hrec.detail
        else {
            continue;
        };
        let target_val = hrec.handle_value;

        if listening_backlog.is_none() && !peer_sockaddr.is_empty() {
            if strict_fidelity {
                report.sockets_failed.push(target_val);
            }
            if *non_blocking && !ioctls_ptr.is_null() {
                let orig_ioctls: WsIoctlsocketFn = std::mem::transmute(ioctls_ptr);
                let mut nb_arg = 1u32;
                let _ = orig_ioctls(created_sock, 0x8004_667E_u32 as i32, &mut nb_arg);
            }
            if !unread_recv_bytes.is_empty() {
                seed_socket_recv_prefetch(target_val, unread_recv_bytes.clone());
            }
            let _ = is_accepted_peer;
            continue;
        }

        let mut bind_ok = true;
        let mut eff_bound = bound_sockaddr.clone();
        let mut explicit_ephem_rebind = false;
        if listening_backlog.is_some() && !eff_bound.is_empty() {
            if let Some(raw_spec) = rebind_listen_ip {
                let spec = raw_spec.trim();
                if !spec.is_empty() {
                    if let Ok(sa) = spec.parse::<std::net::SocketAddr>() {
                        if sa.port() == 0 {
                            explicit_ephem_rebind = true;
                        }
                        match sa {
                            std::net::SocketAddr::V4(v4) => {
                                let mut out = vec![0u8; 16];
                                out[0] = 2;
                                out[2..4].copy_from_slice(&v4.port().to_be_bytes());
                                out[4..8].copy_from_slice(&v4.ip().octets());
                                eff_bound = out;
                            }
                            std::net::SocketAddr::V6(v6) => {
                                let mut out = vec![0u8; 28];
                                out[0] = 23;
                                out[2..4].copy_from_slice(&v6.port().to_be_bytes());
                                out[8..24].copy_from_slice(&v6.ip().octets());
                                eff_bound = out;
                            }
                        }
                    } else if let Ok(ip) = spec.parse::<std::net::IpAddr>() {
                        let orig_port = if eff_bound.len() >= 4 {
                            u16::from_be_bytes([eff_bound[2], eff_bound[3]])
                        } else {
                            0
                        };
                        match ip {
                            std::net::IpAddr::V4(v4) => {
                                let mut out = vec![0u8; 16];
                                out[0] = 2;
                                out[2..4].copy_from_slice(&orig_port.to_be_bytes());
                                out[4..8].copy_from_slice(&v4.octets());
                                eff_bound = out;
                            }
                            std::net::IpAddr::V6(v6) => {
                                let mut out = vec![0u8; 28];
                                out[0] = 23;
                                out[2..4].copy_from_slice(&orig_port.to_be_bytes());
                                out[8..24].copy_from_slice(&v6.octets());
                                eff_bound = out;
                            }
                        }
                    }
                }
            }
        }
        if !eff_bound.is_empty() {
            if bind_ptr.is_null() {
                bind_ok = false;
                report.sockets_failed.push(target_val);
            } else {
                let orig_bind: WsBindFn = std::mem::transmute(bind_ptr);
                let mut brc = orig_bind(
                    created_sock,
                    eff_bound.as_ptr() as *const SOCKADDR,
                    eff_bound.len() as i32,
                );
                if brc == 0 && explicit_ephem_rebind && !gsn_ptr.is_null() {
                    let gsn: WsGetsocknameFn = std::mem::transmute(gsn_ptr);
                    let mut storage = [0u8; 128];
                    let mut slen = 128i32;
                    if gsn(created_sock, storage.as_mut_ptr(), &mut slen) == 0
                        && slen >= 4
                        && slen <= 128
                    {
                        let assigned_port = u16::from_be_bytes([storage[2], storage[3]]);
                        actual_sockaddrs.insert(target_val, storage[..slen as usize].to_vec());
                        report
                            .socket_ephemeral_fallbacks
                            .push((target_val, assigned_port));
                    }
                }
                if brc != 0 && matches!(WSAGetLastError().0, 10048 | 10013) {
                    for _ in 0..250 {
                        Sleep(10);
                        brc = orig_bind(
                            created_sock,
                            eff_bound.as_ptr() as *const SOCKADDR,
                            eff_bound.len() as i32,
                        );
                        if brc == 0 || !matches!(WSAGetLastError().0, 10048 | 10013) {
                            break;
                        }
                    }
                }
                if brc != 0 {
                    if (!strict_fidelity || rebind_listen_ip.is_some())
                        && matches!(WSAGetLastError().0, 10048 | 10013)
                        && eff_bound.len() >= 16
                    {
                        let mut ephemeral = eff_bound.clone();
                        ephemeral[2] = 0;
                        ephemeral[3] = 0;
                        let ebrc = orig_bind(
                            created_sock,
                            ephemeral.as_ptr() as *const SOCKADDR,
                            ephemeral.len() as i32,
                        );
                        if ebrc == 0 {
                            let mut assigned_port = 0u16;
                            if !gsn_ptr.is_null() {
                                let gsn: WsGetsocknameFn = std::mem::transmute(gsn_ptr);
                                let mut storage = [0u8; 128];
                                let mut slen = 128i32;
                                if gsn(created_sock, storage.as_mut_ptr(), &mut slen) == 0
                                    && slen >= 4
                                    && slen <= 128
                                {
                                    assigned_port = u16::from_be_bytes([storage[2], storage[3]]);
                                    actual_sockaddrs
                                        .insert(target_val, storage[..slen as usize].to_vec());
                                }
                            }
                            report
                                .socket_ephemeral_fallbacks
                                .push((target_val, assigned_port));
                        } else {
                            bind_ok = false;
                            report.sockets_failed.push(target_val);
                        }
                    } else {
                        bind_ok = false;
                        report.sockets_failed.push(target_val);
                    }
                }
            }
        }

        if bind_ok {
            if let Some(backlog) = listening_backlog {
                if listen_ptr.is_null() {
                    if !report.sockets_failed.contains(&target_val) {
                        report.sockets_failed.push(target_val);
                    }
                } else {
                    let orig_listen: WsListenFn = std::mem::transmute(listen_ptr);
                    if orig_listen(created_sock, *backlog) != 0 {
                        if !report.sockets_failed.contains(&target_val) {
                            report.sockets_failed.push(target_val);
                        }
                    } else if !gsn_ptr.is_null() {
                        let gsn: WsGetsocknameFn = std::mem::transmute(gsn_ptr);
                        let mut storage = [0u8; 128];
                        let mut slen = 128i32;
                        if gsn(created_sock, storage.as_mut_ptr(), &mut slen) == 0
                            && slen >= 4
                            && slen <= 128
                        {
                            let lport = u16::from_be_bytes([storage[2], storage[3]]);
                            if lport != 0 && !report.restored_listen_ports.contains(&lport) {
                                report.restored_listen_ports.push(lport);
                            }
                        }
                    }
                }
            }
        }

        if *non_blocking && !ioctls_ptr.is_null() {
            let orig_ioctls: WsIoctlsocketFn = std::mem::transmute(ioctls_ptr);
            let mut nb_arg = 1u32;
            let _ = orig_ioctls(created_sock, 0x8004_667E_u32 as i32, &mut nb_arg);
        }
    }
}

unsafe fn reconstruct_pinned_wait_packets(
    img: &VerifiedImage,
    local_spacers: &mut Vec<HANDLE>,
    report: &mut InprocFidelityReport,
) {
    if img.metadata.wait_completion_packets.is_empty() {
        return;
    }
    let create_ptr = ORIG_NT_CREATE_WAIT_PACKET.load(Ordering::Acquire);
    if create_ptr.is_null() {
        for wp in &img.metadata.wait_completion_packets {
            if wp.packet_handle != 0 {
                report.wait_packets_failed.push(wp.packet_handle);
            }
        }
        return;
    }
    let orig_create: NtCreateWaitCompletionPacketFn = std::mem::transmute(create_ptr);

    let mut sorted_wp = img.metadata.wait_completion_packets.clone();
    sorted_wp.sort_by_key(|w| w.packet_handle);

    for wp in sorted_wp {
        if wp.packet_handle == 0 {
            continue;
        }
        force_close_slot(wp.packet_handle);
        let mut placed_ok = false;
        let mut above_count = 0usize;
        for _ in 0..2048 {
            let mut raw: *mut c_void = null_mut();
            let st = orig_create(&mut raw, 0x001F_0001, null_mut());
            if !nt_ok(st) || raw.is_null() {
                break;
            }
            if (raw as u64) == wp.packet_handle {
                placed_ok = true;
                break;
            }
            local_spacers.push(HANDLE(raw));
            if (raw as u64) > wp.packet_handle {
                above_count += 1;
                if above_count >= 256 {
                    break;
                }
                if (above_count & 15) == 0 {
                    force_close_slot(wp.packet_handle);
                }
            }
        }
        if !placed_ok {
            report.wait_packets_failed.push(wp.packet_handle);
        }
    }
}

unsafe fn finalize_inproc_iocp_and_sockets(
    img: &VerifiedImage,
    app_mod_ranges: &[(u64, u64, i64)],
    report: &mut InprocFidelityReport,
    actual_sockaddrs: &HashMap<u64, Vec<u8>>,
    actual_peernames: &HashMap<u64, Vec<u8>>,
) {
    for assoc in &img.metadata.iocp_associations {
        if assoc.file_or_socket_handle == 0 || assoc.iocp_handle == 0 {
            continue;
        }
        let fci = FileCompletionInformation {
            Port: assoc.iocp_handle as usize as *mut c_void,
            Key: assoc.completion_key as usize as *mut c_void,
        };
        let mut iosb = IoStatusBlock::default();
        let mut st = NtSetInformationFile(
            assoc.file_or_socket_handle as usize as *mut c_void,
            &mut iosb,
            &fci as *const _ as *mut c_void,
            std::mem::size_of::<FileCompletionInformation>() as u32,
            30,
        );
        if !nt_ok(st) {
            iosb = IoStatusBlock::default();
            st = NtSetInformationFile(
                assoc.file_or_socket_handle as usize as *mut c_void,
                &mut iosb,
                &fci as *const _ as *mut c_void,
                std::mem::size_of::<FileCompletionInformation>() as u32,
                61,
            );
        }
        if !nt_ok(st) {
            report
                .iocp_associations_failed
                .push(assoc.file_or_socket_handle);
        }
    }

    let assoc_wp_ptr = ORIG_NT_ASSOC_WAIT_PACKET.load(Ordering::Acquire);
    if !assoc_wp_ptr.is_null() {
        let orig_assoc: NtAssociateWaitCompletionPacketFn = std::mem::transmute(assoc_wp_ptr);
        for wp in &img.metadata.wait_completion_packets {
            if wp.packet_handle != 0
                && wp.iocp_handle != 0
                && wp.target_object_handle != 0
                && !wp.already_signaled
            {
                let mut sig = 0u8;
                let st = orig_assoc(
                    wp.packet_handle as usize as *mut c_void,
                    wp.iocp_handle as usize as *mut c_void,
                    wp.target_object_handle as usize as *mut c_void,
                    wp.key_context as usize as *mut c_void,
                    wp.apc_context as usize as *mut c_void,
                    wp.io_status,
                    wp.io_status_information as usize,
                    &mut sig,
                );
                if !nt_ok(st) && !report.wait_packets_failed.contains(&wp.packet_handle) {
                    report.wait_packets_failed.push(wp.packet_handle);
                }
            }
        }
    }

    let mut ports = Vec::new();
    let mut socks = Vec::new();
    let mut pipes = Vec::new();
    let mut timer_periods = Vec::new();
    let mut timer_manual_reset = Vec::new();
    for h in &img.metadata.handles {
        match &h.detail {
            HandleDetail::IoCompletion { concurrent_threads } => {
                ports.push(LedgerIocpPort {
                    handle_value: h.handle_value,
                    concurrent_threads: *concurrent_threads,
                });
            }
            HandleDetail::WaitableTimer {
                manual_reset,
                period_ms,
                ..
            } => {
                if *period_ms > 0 {
                    timer_periods.push((h.handle_value, *period_ms));
                }
                timer_manual_reset.push((h.handle_value, *manual_reset));
            }
            HandleDetail::WinsockSocket {
                af,
                sock_type,
                protocol,
                wsa_flags,
                reuse_addr,
                tcp_nodelay,
                ipv6_v6only,
                bound_sockaddr,
                listening_backlog,
                peer_sockaddr,
                is_accepted_peer,
                non_blocking,
                escrow_id,
                ..
            } => {
                let effective_addr = actual_sockaddrs
                    .get(&h.handle_value)
                    .cloned()
                    .unwrap_or_else(|| bound_sockaddr.clone());
                let effective_peer = actual_peernames
                    .get(&h.handle_value)
                    .cloned()
                    .unwrap_or_else(|| peer_sockaddr.clone());
                socks.push(LedgerWinsockSocket {
                    handle_value: h.handle_value,
                    af: *af,
                    sock_type: *sock_type,
                    protocol: *protocol,
                    wsa_flags: *wsa_flags,
                    reuse_addr: *reuse_addr,
                    tcp_nodelay: *tcp_nodelay,
                    ipv6_v6only: *ipv6_v6only,
                    bound_sockaddr: effective_addr,
                    listening_backlog: *listening_backlog,
                    peer_sockaddr: effective_peer,
                    is_accepted_peer: *is_accepted_peer,
                    non_blocking: *non_blocking,
                    unread_recv_bytes: Vec::new(),
                    escrow_id: *escrow_id,
                });
            }
            HandleDetail::NamedPipeEndpoint {
                full_pipe_name,
                is_server,
                open_mode,
                pipe_mode,
                max_instances,
                out_buffer_size,
                in_buffer_size,
            } => {
                pipes.push(LedgerNamedPipe {
                    handle_value: h.handle_value,
                    full_pipe_name: full_pipe_name.clone(),
                    is_server: *is_server,
                    open_mode: *open_mode,
                    pipe_mode: *pipe_mode,
                    max_instances: *max_instances,
                    out_buffer_size: *out_buffer_size,
                    in_buffer_size: *in_buffer_size,
                });
            }
            _ => {}
        }
    }
    let assocs = img
        .metadata
        .iocp_associations
        .iter()
        .map(|a| LedgerIocpAssociation {
            file_or_socket_handle: a.file_or_socket_handle,
            iocp_handle: a.iocp_handle,
            completion_key: a.completion_key,
            completion_notification_flags: a.completion_notification_flags,
        })
        .collect();
    let waits = img
        .metadata
        .wait_completion_packets
        .iter()
        .map(|w| LedgerWaitPacket {
            packet_handle: w.packet_handle,
            iocp_handle: w.iocp_handle,
            target_object_handle: w.target_object_handle,
            key_context: w.key_context,
            apc_context: w.apc_context,
            io_status: w.io_status,
            io_status_information: w.io_status_information,
            already_signaled: w.already_signaled,
        })
        .collect();
    let accepts = img
        .metadata
        .pending_accept_ex
        .iter()
        .map(|p| LedgerPendingAcceptEx {
            listen_socket: p.listen_socket,
            accept_socket: p.accept_socket,
            output_buf_va: p.output_buf_va,
            receive_data_len: p.receive_data_len,
            local_addr_len: p.local_addr_len,
            remote_addr_len: p.remote_addr_len,
            overlapped_va: p.overlapped_va,
        })
        .collect();
    let section_views = img
        .metadata
        .shared_section_views
        .iter()
        .map(|sv| {
            let sname = img
                .metadata
                .shared_sections
                .iter()
                .find(|b| b.kernel_object_id == sv.kernel_object_id)
                .map(|b| b.object_name.clone())
                .unwrap_or_default();
            LedgerMappedSectionView {
                view_base: sv.view_base,
                view_size: sv.view_size,
                section_handle: sv.section_handle_value,
                section_name: sname,
                file_offset: sv.file_offset,
                protect: sv.protect,
            }
        })
        .collect();
    rehydrate_iocp_and_sockets(
        ports,
        assocs,
        waits,
        socks,
        accepts,
        pipes,
        section_views,
        timer_periods,
        timer_manual_reset,
    );

    for qp in &img.metadata.queued_iocp_packets {
        if qp.iocp_handle != 0 {
            let st = NtSetIoCompletion(
                qp.iocp_handle as usize as *mut c_void,
                qp.key_context as usize,
                qp.apc_context as usize,
                qp.status,
                qp.information as usize,
            );
            if !nt_ok(st) {
                report.iocp_packets_failed += 1;
            }
        }
    }

    if !img.metadata.pending_accept_ex.is_empty() {
        let ioctl_ptr = ORIG_WSA_IOCTL.load(Ordering::Acquire);
        if ioctl_ptr.is_null() {
            report.iocp_packets_failed += img.metadata.pending_accept_ex.len();
        } else {
            let orig_ioctl: WsaIoctlFn = std::mem::transmute(ioctl_ptr);
            let guid: [u8; 16] = [
                0xf1, 0x7d, 0x36, 0xb5, 0xac, 0xcb, 0xcf, 0x11, 0x95, 0xca, 0x00, 0x80, 0x5f, 0x48,
                0xa1, 0x92,
            ];
            for pa in &img.metadata.pending_accept_ex {
                if pa.listen_socket == 0 || pa.accept_socket == 0 || pa.overlapped_va == 0 {
                    continue;
                }
                let mut real_accept: *mut c_void = null_mut();
                let mut bret = 0u32;
                let irc = orig_ioctl(
                    pa.listen_socket as usize,
                    0xC800_0006,
                    guid.as_ptr() as *const c_void,
                    16,
                    &mut real_accept as *mut _ as *mut c_void,
                    std::mem::size_of::<*mut c_void>() as u32,
                    &mut bret,
                    null_mut(),
                    null_mut(),
                );
                if irc != 0 || real_accept.is_null() {
                    report.iocp_packets_failed += 1;
                    continue;
                }
                store_orig_accept_ex(real_accept);
                let accept_fn: AcceptExFn = std::mem::transmute(real_accept);
                let eff_ov_va =
                    remap_rebased_qword(pa.overlapped_va, app_mod_ranges).unwrap_or(pa.overlapped_va);
                let eff_out_va =
                    remap_rebased_qword(pa.output_buf_va, app_mod_ranges).unwrap_or(pa.output_buf_va);
                let mut old_prot = PAGE_PROTECTION_FLAGS(0);
                if VirtualProtect(
                    eff_ov_va as usize as *const c_void,
                    32,
                    PAGE_READWRITE,
                    &mut old_prot,
                )
                .is_ok()
                {
                    write_bytes(eff_ov_va as usize as *mut u8, 0, 24);
                    let restore_prot = if old_prot == PAGE_READWRITE {
                        PAGE_READWRITE
                    } else {
                        old_prot
                    };
                    let _ = VirtualProtect(
                        eff_ov_va as usize as *const c_void,
                        32,
                        restore_prot,
                        &mut old_prot,
                    );
                }
                let mut recvd = 0u32;
                let arc = accept_fn(
                    pa.listen_socket as usize,
                    pa.accept_socket as usize,
                    eff_out_va as usize as *mut c_void,
                    pa.receive_data_len,
                    pa.local_addr_len,
                    pa.remote_addr_len,
                    &mut recvd,
                    eff_ov_va as usize as *mut c_void,
                );
                if arc == 0 && WSAGetLastError().0 != 997 {
                    report.iocp_packets_failed += 1;
                }
            }
        }
    }

    for pr in &img.metadata.pending_wsa_recv {
        if pr.socket == 0 || pr.overlapped_va == 0 || pr.buffers.is_empty() {
            continue;
        }
        let eff_ov_va =
            remap_rebased_qword(pr.overlapped_va, app_mod_ranges).unwrap_or(pr.overlapped_va);
        let mut old_prot = PAGE_PROTECTION_FLAGS(0);
        if VirtualProtect(
            eff_ov_va as usize as *const c_void,
            32,
            PAGE_READWRITE,
            &mut old_prot,
        )
        .is_ok()
        {
            write_bytes(eff_ov_va as usize as *mut u8, 0, 24);
            let restore_prot = if old_prot == PAGE_READWRITE {
                PAGE_READWRITE
            } else {
                old_prot
            };
            let _ = VirtualProtect(
                eff_ov_va as usize as *const c_void,
                32,
                restore_prot,
                &mut old_prot,
            );
        }
        let mut wbufs: Vec<WsaBuf> = pr
            .buffers
            .iter()
            .map(|&(bva, blen)| {
                let eff_bva = remap_rebased_qword(bva, app_mod_ranges).unwrap_or(bva);
                WsaBuf {
                    len: blen,
                    buf: eff_bva as usize as *mut u8,
                }
            })
            .collect();
        let mut recvd = 0u32;
        let mut flags = pr.flags;
        if !rearm_wsa_recv_after_restore(
            pr.socket as usize,
            &mut wbufs,
            &mut recvd,
            &mut flags,
            eff_ov_va as usize as *mut c_void,
        ) {
            report.iocp_packets_failed += 1;
        }
    }

    for assoc in &img.metadata.iocp_associations {
        if assoc.file_or_socket_handle != 0 && assoc.completion_notification_flags != 0 {
            let mut iosb = IoStatusBlock::default();
            let mut mode_val = assoc.completion_notification_flags;
            let st = NtSetInformationFile(
                assoc.file_or_socket_handle as usize as *mut c_void,
                &mut iosb,
                &mut mode_val as *mut _ as *mut c_void,
                4,
                41,
            );
            if !nt_ok(st)
                && !report
                    .iocp_associations_failed
                    .contains(&assoc.file_or_socket_handle)
            {
                report
                    .iocp_associations_failed
                    .push(assoc.file_or_socket_handle);
            }
        }
    }
}

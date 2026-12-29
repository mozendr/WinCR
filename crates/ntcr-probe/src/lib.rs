#![allow(non_snake_case)]

use ntcr_ipc::{
    LateAttachProbeInput, LateAttachProbeReport, LedgerQueuedPacket, LedgerWinsockSocket,
    ProbeCrtLayout, ProbeShmHeader, PROBE_HEADER_BYTES, PROBE_MAX_SLABS, PROBE_SHM_MAGIC,
};
use ntcr_sys::{
    nt_ok, FileIoCompletionInformation, FileModeInformation, IoCompletionBasicInformation,
    IoStatusBlock, LdrLockLoaderLock, LdrUnlockLoaderLock, NtQueryInformationFile,
    NtQueryInformationProcess, NtQueryIoCompletion, NtRemoveIoCompletionEx, NtSetIoCompletion,
};
use std::alloc::{GlobalAlloc, Layout};
use std::ffi::c_void;
use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;
use std::ptr::{copy_nonoverlapping, null_mut};
use std::sync::atomic::{AtomicPtr, AtomicU32, AtomicUsize, Ordering};
use windows::core::{s, w, PCWSTR};
use windows::Win32::Foundation::{CloseHandle, BOOL, HANDLE, HMODULE};
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows::Win32::System::Memory::{
    HeapWalk, MapViewOfFile, OpenFileMappingW, UnmapViewOfFile, VirtualAlloc, VirtualFree,
    VirtualQuery, FILE_MAP_ALL_ACCESS, MEMORY_BASIC_INFORMATION, MEMORY_MAPPED_VIEW_ADDRESS,
    MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READONLY, PAGE_READWRITE, PAGE_WRITECOPY,
    PROCESS_HEAP_ENTRY,
};
use windows::Win32::System::Pipes::CreatePipe;
use windows::Win32::System::Threading::{
    GetCurrentThreadId, OpenEventW, SetEvent, WaitForSingleObject, EVENT_MODIFY_STATE, INFINITE,
    SYNCHRONIZATION_SYNCHRONIZE,
};

const SLAB_BYTES: usize = 16 * 1024 * 1024;
const PROCESS_HEAP_ENTRY_BUSY_FLAG: u16 = 0x0004;
const PROCESS_HEAP_REGION_FLAG: u16 = 0x0001;
const LDR_LOCK_TRY_ONLY: u32 = 0x0000_0002;
const LDR_LOCK_ACQUIRED: u32 = 1;

struct ProbeScratchAllocator {
    lock: AtomicU32,
    cur_slab: AtomicPtr<u8>,
    offset: AtomicUsize,
    slab_count: AtomicUsize,
    slabs: [AtomicPtr<u8>; PROBE_MAX_SLABS],
}

impl ProbeScratchAllocator {
    const fn new() -> Self {
        Self {
            lock: AtomicU32::new(0),
            cur_slab: AtomicPtr::new(null_mut()),
            offset: AtomicUsize::new(0),
            slab_count: AtomicUsize::new(0),
            slabs: [const { AtomicPtr::new(null_mut()) }; PROBE_MAX_SLABS],
        }
    }

    #[inline]
    fn lock_spin(&self) {
        while self
            .lock
            .compare_exchange_weak(0, 1, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            while self.lock.load(Ordering::Relaxed) != 0 {
                std::hint::spin_loop();
            }
        }
    }

    #[inline]
    fn unlock_spin(&self) {
        self.lock.store(0, Ordering::Release);
    }

    unsafe fn publish_slabs(&self, hdr: &ProbeShmHeader) {
        let n = self.slab_count.load(Ordering::Acquire).min(PROBE_MAX_SLABS);
        for i in 0..n {
            let p = self.slabs[i].load(Ordering::Acquire) as u64;
            hdr.slab_bases[i].store(p, Ordering::Release);
            hdr.slab_sizes[i].store(SLAB_BYTES as u64, Ordering::Release);
        }
        hdr.slab_count.store(n as u32, Ordering::Release);
    }

    unsafe fn release_all(&self) {
        self.lock_spin();
        let n = self.slab_count.swap(0, Ordering::AcqRel).min(PROBE_MAX_SLABS);
        self.cur_slab.store(null_mut(), Ordering::Release);
        self.offset.store(0, Ordering::Release);
        for i in 0..n {
            let p = self.slabs[i].swap(null_mut(), Ordering::AcqRel);
            if !p.is_null() {
                let _ = VirtualFree(p as *mut c_void, 0, MEM_RELEASE);
            }
        }
        self.unlock_spin();
    }
}

unsafe impl GlobalAlloc for ProbeScratchAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let align = layout.align().max(16);
        let size = layout.size().max(16);
        if size > SLAB_BYTES / 2 {
            let big = VirtualAlloc(None, (size + 0xFFFF) & !0xFFFF, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
            return big as *mut u8;
        }
        self.lock_spin();
        let mut base = self.cur_slab.load(Ordering::Relaxed);
        let cur_off = self.offset.load(Ordering::Relaxed);
        let aligned_off = (cur_off + (align - 1)) & !(align - 1);
        if base.is_null() || aligned_off + size > SLAB_BYTES {
            let idx = self.slab_count.load(Ordering::Relaxed);
            if idx >= PROBE_MAX_SLABS {
                self.unlock_spin();
                return null_mut();
            }
            let fresh = VirtualAlloc(None, SLAB_BYTES, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE) as *mut u8;
            if fresh.is_null() {
                self.unlock_spin();
                return null_mut();
            }
            self.slabs[idx].store(fresh, Ordering::Release);
            self.slab_count.store(idx + 1, Ordering::Release);
            self.cur_slab.store(fresh, Ordering::Release);
            base = fresh;
            self.offset.store(size, Ordering::Release);
            self.unlock_spin();
            return base;
        }
        self.offset.store(aligned_off + size, Ordering::Release);
        self.unlock_spin();
        base.add(aligned_off)
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if ptr.is_null() {
            return;
        }
        if layout.size() > SLAB_BYTES / 2 {
            let _ = VirtualFree(ptr as *mut c_void, 0, MEM_RELEASE);
        }
    }
}

#[global_allocator]
static GLOBAL_PROBE_ALLOC: ProbeScratchAllocator = ProbeScratchAllocator::new();

#[no_mangle]
pub extern "system" fn DllMain(_hmod: HMODULE, _reason: u32, _reserved: *mut c_void) -> BOOL {
    BOOL(1)
}

#[link(name = "kernel32")]
extern "system" {
    fn GetProcessHeaps(NumberOfHeaps: u32, ProcessHeaps: *mut *mut c_void) -> u32;
}

type OpenOsfHandleFn = unsafe extern "C" fn(isize, i32) -> i32;
type CloseFdFn = unsafe extern "C" fn(i32) -> i32;
type SetThreadInvParamFn = unsafe extern "C" fn(*const c_void) -> *const c_void;

unsafe extern "C" fn silent_invalid_param(
    _expr: *const u16,
    _func: *const u16,
    _file: *const u16,
    _line: u32,
    _reserved: usize,
) {
}

fn to_wide_z(s: &str) -> Vec<u16> {
    std::ffi::OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

unsafe fn is_readable_range(addr: usize, len: usize) -> bool {
    if addr < 0x10000 || (addr >> 47) != 0 {
        return false;
    }
    let mut mbi: MEMORY_BASIC_INFORMATION = std::mem::zeroed();
    if VirtualQuery(
        Some(addr as *const c_void),
        &mut mbi,
        size_of::<MEMORY_BASIC_INFORMATION>(),
    ) == 0
    {
        return false;
    }
    let ok_prot = PAGE_READONLY.0 | PAGE_READWRITE.0 | PAGE_WRITECOPY.0 | 0x20 | 0x40 | 0x80;
    if mbi.State != MEM_COMMIT
        || (mbi.Protect.0 & (0x01 | 0x100)) != 0
        || (mbi.Protect.0 & ok_prot) == 0
    {
        return false;
    }
    let reg_end = (mbi.BaseAddress as usize).saturating_add(mbi.RegionSize);
    addr.saturating_add(len) <= reg_end
}

unsafe fn pe_writable_data_sections(mod_base: usize) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    if mod_base == 0 || *(mod_base as *const u16) != 0x5A4D {
        return out;
    }
    let lfanew = *((mod_base + 0x3C) as *const u32) as usize;
    if lfanew == 0 || lfanew > 0x10_0000 {
        return out;
    }
    let nt = mod_base + lfanew;
    if *(nt as *const u32) != 0x0000_4550 {
        return out;
    }
    let num_sec = *((nt + 6) as *const u16) as usize;
    let opt_sz = *((nt + 20) as *const u16) as usize;
    if num_sec == 0 || num_sec > 64 {
        return out;
    }
    let sec_base = nt + 24 + opt_sz;
    for i in 0..num_sec {
        let s = sec_base + i * 40;
        let vsz = *((s + 8) as *const u32) as usize;
        let vrva = *((s + 12) as *const u32) as usize;
        let chars = *((s + 36) as *const u32);
        if (chars & 0x8000_0000) != 0 && (chars & 0x2000_0000) == 0 && vrva > 0 && vsz > 0 {
            out.push((mod_base + vrva, mod_base + vrva + vsz));
        }
    }
    out
}

unsafe fn calibrate_loaded_crt(mod_name: &str, hmod: HMODULE) -> Option<ProbeCrtLayout> {
    let open_fn_ptr = GetProcAddress(hmod, s!("_open_osfhandle"))?;
    let close_fn_ptr = GetProcAddress(hmod, s!("_close"))?;
    let open_osf: OpenOsfHandleFn = std::mem::transmute(open_fn_ptr);
    let close_fd: CloseFdFn = std::mem::transmute(close_fn_ptr);
    let set_inv = GetProcAddress(hmod, s!("_set_thread_local_invalid_parameter_handler"))
        .map(|p| std::mem::transmute::<_, SetThreadInvParamFn>(p));

    let prev_inv = set_inv.map(|f| f(silent_invalid_param as *const c_void));

    let mut pipe_r = HANDLE::default();
    let mut pipe_w = HANDLE::default();
    if CreatePipe(&mut pipe_r, &mut pipe_w, None, 4096).is_err() {
        if let (Some(f), Some(p)) = (set_inv, prev_inv) {
            let _ = f(p);
        }
        return None;
    }

    let fd_a = open_osf(pipe_r.0 as isize, 0x4008);
    if fd_a < 0 {
        let _ = CloseHandle(pipe_r);
        let _ = CloseHandle(pipe_w);
        if let (Some(f), Some(p)) = (set_inv, prev_inv) {
            let _ = f(p);
        }
        return None;
    }
    let fd_b = open_osf(pipe_w.0 as isize, 0x0080 | 0x8000);
    if fd_b < 0 {
        let _ = close_fd(fd_a);
        let _ = CloseHandle(pipe_w);
        if let (Some(f), Some(p)) = (set_inv, prev_inv) {
            let _ = f(p);
        }
        return None;
    }

    let val_a = pipe_r.0 as u64;
    let val_b = pipe_w.0 as u64;
    let sections = pe_writable_data_sections(hmod.0 as usize);
    let mut found: Option<ProbeCrtLayout> = None;
    let bits_order: [u32; 2] = if mod_name.starts_with("msvcrt") {
        [5, 6]
    } else {
        [6, 5]
    };

    'outer: for &bits in &bits_order {
        let per_block = 1usize << bits;
        let blk_a = (fd_a as usize) >> bits;
        let idx_a = (fd_a as usize) & (per_block - 1);
        let blk_b = (fd_b as usize) >> bits;
        let idx_b = (fd_b as usize) & (per_block - 1);

        for &(sec_s, sec_e) in &sections {
            let mut slot = (sec_s + 7) & !7;
            while slot + 8 <= sec_e {
                let cand_block_a = *(slot as *const usize);
                if cand_block_a >= 0x10000
                    && (cand_block_a & 7) == 0
                    && slot >= blk_a * 8
                    && is_readable_range(cand_block_a, per_block * 0x38)
                {
                    let table_va = slot - blk_a * 8;
                    if table_va >= sec_s && table_va + (blk_b + 1) * 8 <= sec_e {
                        let cand_block_b = *((table_va + blk_b * 8) as *const usize);
                        if cand_block_b >= 0x10000 && (cand_block_b & 7) == 0 {
                            for &stride in &[0x48usize, 0x40, 0x50, 0x38, 0x58] {
                                if !is_readable_range(cand_block_a, per_block * stride)
                                    || !is_readable_range(cand_block_b, per_block * stride)
                                {
                                    continue;
                                }
                                let entry_a = cand_block_a + idx_a * stride;
                                let entry_b = cand_block_b + idx_b * stride;
                                let mut off_h = 0usize;
                                while off_h + 16 <= stride {
                                    let ha = *((entry_a + off_h) as *const u64);
                                    let hb = *((entry_b + off_h) as *const u64);
                                    if ha == val_a && hb == val_b {
                                        for off_f in (off_h + 8)..(stride - 1) {
                                            let fa = *((entry_a + off_f) as *const u8);
                                            let fb = *((entry_b + off_f) as *const u8);
                                            if (fa & 0xA1) == 0xA1
                                                && (fb & 0x11) == 0x11
                                                && (fb & 0xA0) == 0
                                            {
                                                let max_blocks = ((sec_e - table_va) / 8)
                                                    .min(256)
                                                    as u32;
                                                let tm_cand =
                                                    *((entry_b + off_f + 1) as *const u8);
                                                let off_tm = if tm_cand == 0 {
                                                    (off_f + 1) as u32
                                                } else {
                                                    u32::MAX
                                                };
                                                found = Some(ProbeCrtLayout {
                                                    crt_module: mod_name.to_string(),
                                                    pioinfo_table_va: table_va as u64,
                                                    block_bits: bits,
                                                    max_blocks: max_blocks.max(64),
                                                    stride: stride as u32,
                                                    off_osfhnd: off_h as u32,
                                                    off_osfile: off_f as u32,
                                                    off_textmode: off_tm,
                                                });
                                                break 'outer;
                                            }
                                        }
                                    }
                                    off_h += 8;
                                }
                            }
                        }
                    }
                }
                slot += 8;
            }
        }
    }

    let _ = close_fd(fd_b);
    let _ = close_fd(fd_a);
    if let (Some(f), Some(p)) = (set_inv, prev_inv) {
        let _ = f(p);
    }
    found
}

#[repr(C)]
struct WsaProtocolChain {
    chain_len: i32,
    chain_entries: [u32; 7],
}

#[repr(C)]
struct WsaProtocolInfoW {
    service_flags1: u32,
    service_flags2: u32,
    service_flags3: u32,
    service_flags4: u32,
    provider_flags: u32,
    provider_id: [u8; 16],
    catalog_entry_id: u32,
    protocol_chain: WsaProtocolChain,
    version: i32,
    address_family: i32,
    max_sock_addr: i32,
    min_sock_addr: i32,
    socket_type: i32,
    protocol: i32,
    protocol_max_offset: i32,
    network_byte_order: i32,
    security_scheme: i32,
    message_size: u32,
    provider_reserved: u32,
    protocol_name: [u16; 256],
}

type WsGetsockoptFn = unsafe extern "system" fn(usize, i32, i32, *mut u8, *mut i32) -> i32;
type WsGetsocknameFn = unsafe extern "system" fn(usize, *mut u8, *mut i32) -> i32;
type WsIoctlsocketFn = unsafe extern "system" fn(usize, i32, *mut u32) -> i32;
type WsRecvFn = unsafe extern "system" fn(usize, *mut u8, i32, i32) -> i32;

unsafe fn inspect_live_sockets(candidates: &[u64]) -> Vec<LedgerWinsockSocket> {
    let mut out = Vec::new();
    if candidates.is_empty() {
        return out;
    }
    let Ok(ws2) = GetModuleHandleW(w!("ws2_32.dll")) else {
        return out;
    };
    let (Some(p_gso), Some(p_gsn), Some(p_gpn), Some(p_ioctl), Some(p_recv)) = (
        GetProcAddress(ws2, s!("getsockopt")),
        GetProcAddress(ws2, s!("getsockname")),
        GetProcAddress(ws2, s!("getpeername")),
        GetProcAddress(ws2, s!("ioctlsocket")),
        GetProcAddress(ws2, s!("recv")),
    ) else {
        return out;
    };
    let gso: WsGetsockoptFn = std::mem::transmute(p_gso);
    let gsn: WsGetsocknameFn = std::mem::transmute(p_gsn);
    let gpn: WsGetsocknameFn = std::mem::transmute(p_gpn);
    let ioctl_fn: WsIoctlsocketFn = std::mem::transmute(p_ioctl);
    let recv_fn: WsRecvFn = std::mem::transmute(p_recv);

    for &sval in candidates {
        let sock = sval as usize;
        let mut pinfo: WsaProtocolInfoW = std::mem::zeroed();
        let mut plen = size_of::<WsaProtocolInfoW>() as i32;
        if gso(
            sock,
            0xFFFF,
            0x2005,
            &mut pinfo as *mut _ as *mut u8,
            &mut plen,
        ) != 0
        {
            continue;
        }
        let af = pinfo.address_family;
        let sock_type = pinfo.socket_type;
        let protocol = pinfo.protocol;
        if af != 2 && af != 23 {
            continue;
        }

        let mut fmode = FileModeInformation::default();
        let mut iosb = IoStatusBlock::default();
        let mst = NtQueryInformationFile(
            sval as usize as *mut c_void,
            &mut iosb,
            &mut fmode as *mut _ as *mut c_void,
            size_of::<FileModeInformation>() as u32,
            16,
        );
        let overlapped = nt_ok(mst) && (fmode.Mode & 0x0000_0030) == 0;
        let wsa_flags = if overlapped { 0x01 } else { 0x00 };

        let mut opt_val: i32 = 0;
        let mut opt_len: i32 = 4;
        let reuse_addr =
            gso(sock, 0xFFFF, 0x0004, &mut opt_val as *mut _ as *mut u8, &mut opt_len) == 0
                && opt_val != 0;

        opt_val = 0;
        opt_len = 4;
        let tcp_nodelay =
            gso(sock, 6, 0x0001, &mut opt_val as *mut _ as *mut u8, &mut opt_len) == 0
                && opt_val != 0;

        let ipv6_v6only = if af == 23 {
            opt_val = 0;
            opt_len = 4;
            if gso(sock, 41, 27, &mut opt_val as *mut _ as *mut u8, &mut opt_len) == 0 {
                Some(opt_val != 0)
            } else {
                None
            }
        } else {
            None
        };

        opt_val = 0;
        opt_len = 4;
        let is_listening =
            gso(sock, 0xFFFF, 0x0002, &mut opt_val as *mut _ as *mut u8, &mut opt_len) == 0
                && opt_val != 0;

        let mut local_buf = [0u8; 128];
        let mut local_len = 128i32;
        let bound_sockaddr = if gsn(sock, local_buf.as_mut_ptr(), &mut local_len) == 0
            && local_len > 0
            && (local_len as usize) <= 128
        {
            local_buf[..local_len as usize].to_vec()
        } else {
            Vec::new()
        };

        let mut peer_buf = [0u8; 128];
        let mut peer_len = 128i32;
        let peer_sockaddr = if !is_listening
            && gpn(sock, peer_buf.as_mut_ptr(), &mut peer_len) == 0
            && peer_len > 0
            && (peer_len as usize) <= 128
        {
            peer_buf[..peer_len as usize].to_vec()
        } else {
            Vec::new()
        };

        let mut unread_recv_bytes = Vec::new();
        if !is_listening && sock_type == 1 && !peer_sockaddr.is_empty() {
            let mut avail = 0u32;
            if ioctl_fn(sock, 0x4004_667F, &mut avail) == 0 && avail > 0 {
                let cap = (avail as usize).min(16 * 1024 * 1024);
                let mut peek_buf = vec![0u8; cap];
                let got = recv_fn(sock, peek_buf.as_mut_ptr(), cap as i32, 0x0002);
                if got > 0 && (got as usize) <= cap {
                    peek_buf.truncate(got as usize);
                    unread_recv_bytes = peek_buf;
                }
            }
        }

        out.push(LedgerWinsockSocket {
            handle_value: sval,
            af,
            sock_type,
            protocol,
            wsa_flags,
            reuse_addr,
            tcp_nodelay,
            ipv6_v6only,
            bound_sockaddr,
            listening_backlog: if is_listening { Some(0x7FFF_FFFF) } else { None },
            peer_sockaddr,
            is_accepted_peer: false,
            non_blocking: false,
            unread_recv_bytes,
            escrow_id: [0u8; 16],
        });
    }
    out
}

unsafe fn drain_and_repost_iocps(candidates: &[u64]) -> Vec<LedgerQueuedPacket> {
    let mut out = Vec::new();
    for &hval in candidates {
        let raw_h = hval as usize as *mut c_void;
        let mut basic = IoCompletionBasicInformation::default();
        let mut rlen = 0u32;
        if !nt_ok(NtQueryIoCompletion(
            raw_h,
            0,
            &mut basic as *mut _ as *mut c_void,
            size_of::<IoCompletionBasicInformation>() as u32,
            &mut rlen,
        )) || basic.Depth == 0
        {
            continue;
        }
        let target = (basic.Depth as usize).min(65536);
        let mut entries: Vec<FileIoCompletionInformation> =
            vec![FileIoCompletionInformation::default(); target.min(256)];
        let mut drained_port: Vec<LedgerQueuedPacket> = Vec::with_capacity(target);
        while drained_port.len() < target {
            let batch = (target - drained_port.len()).min(entries.len()) as u32;
            let mut removed = 0u32;
            let mut zero_to: i64 = 0;
            let st = NtRemoveIoCompletionEx(
                raw_h,
                entries.as_mut_ptr(),
                batch,
                &mut removed,
                &mut zero_to,
                0,
            );
            if !nt_ok(st) || st == 0x0000_0102 || removed == 0 {
                break;
            }
            for e in &entries[..removed as usize] {
                drained_port.push(LedgerQueuedPacket {
                    iocp_handle: hval,
                    key_context: e.KeyContext as u64,
                    apc_context: e.ApcContext as u64,
                    status: e.IoStatusBlock.Status as i32,
                    information: e.IoStatusBlock.Information as u64,
                });
            }
        }
        for pkt in &drained_port {
            let _ = NtSetIoCompletion(
                raw_h,
                pkt.key_context as usize,
                pkt.apc_context as usize,
                pkt.status,
                pkt.information as usize,
            );
        }
        out.extend(drained_port);
    }
    out
}

fn merge_ranges(mut ranges: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
    ranges.retain(|&(s, e)| s != 0 && e > s);
    if ranges.is_empty() {
        return ranges;
    }
    ranges.sort_unstable_by_key(|r| r.0);
    let mut merged: Vec<(u64, u64)> = Vec::with_capacity(ranges.len());
    for (s, e) in ranges {
        if let Some(last) = merged.last_mut() {
            if s <= last.1 {
                last.1 = last.1.max(e);
                continue;
            }
        }
        merged.push((s, e));
    }
    merged
}

unsafe fn walk_all_process_heaps(
    hdr: &ProbeShmHeader,
) -> (Vec<u64>, Vec<(u64, u64)>, Vec<(u64, u64)>) {
    let mut cap = 64u32;
    let mut raw_heaps: Vec<*mut c_void> = vec![null_mut(); cap as usize];
    let mut count = GetProcessHeaps(cap, raw_heaps.as_mut_ptr());
    if count > cap {
        cap = count + 16;
        raw_heaps.resize(cap as usize, null_mut());
        count = GetProcessHeaps(cap, raw_heaps.as_mut_ptr());
    }
    raw_heaps.truncate((count as usize).min(raw_heaps.len()));

    let shm_start = hdr.probe_shm_base.load(Ordering::Acquire);
    let shm_end = shm_start.saturating_add(hdr.probe_shm_size.load(Ordering::Acquire));

    let is_probe_own_va = |va: u64| -> bool {
        if va >= shm_start && va < shm_end {
            return true;
        }
        let sc = (hdr.slab_count.load(Ordering::Acquire) as usize).min(PROBE_MAX_SLABS);
        for i in 0..sc {
            let sb = hdr.slab_bases[i].load(Ordering::Acquire);
            let ssz = hdr.slab_sizes[i].load(Ordering::Acquire);
            if sb != 0 && va >= sb && va < sb.saturating_add(ssz) {
                return true;
            }
        }
        false
    };

    let mut native_heaps = Vec::with_capacity(raw_heaps.len());
    let mut heap_ranges = Vec::new();
    let mut busy_blocks = Vec::new();

    for h in raw_heaps {
        if h.is_null() {
            continue;
        }
        let hu = h as u64;
        if is_probe_own_va(hu) {
            continue;
        }
        native_heaps.push(hu);

        let mut hmbi: MEMORY_BASIC_INFORMATION = std::mem::zeroed();
        if VirtualQuery(Some(h), &mut hmbi, size_of::<MEMORY_BASIC_INFORMATION>()) != 0
            && hmbi.State != windows::Win32::System::Memory::MEM_FREE
        {
            let ab = hmbi.AllocationBase as u64;
            let re = (hmbi.BaseAddress as u64).saturating_add(hmbi.RegionSize as u64);
            if ab != 0 && re > ab && !is_probe_own_va(ab) {
                heap_ranges.push((ab, re));
            }
        }

        let mut entry: PROCESS_HEAP_ENTRY = std::mem::zeroed();
        let mut last_q_base = 0u64;
        let mut last_q_end = 0u64;
        let mut steps = 0usize;
        while HeapWalk(HANDLE(h), &mut entry).is_ok() && steps < 8_000_000 {
            steps += 1;
            let ptr_u = entry.lpData as u64;
            if ptr_u != 0 && !is_probe_own_va(ptr_u) {
                if ptr_u < last_q_base || ptr_u >= last_q_end {
                    let mut mbi: MEMORY_BASIC_INFORMATION = std::mem::zeroed();
                    if VirtualQuery(
                        Some(entry.lpData),
                        &mut mbi,
                        size_of::<MEMORY_BASIC_INFORMATION>(),
                    ) != 0
                        && mbi.State != windows::Win32::System::Memory::MEM_FREE
                    {
                        let ab = mbi.AllocationBase as u64;
                        let re = (mbi.BaseAddress as u64).saturating_add(mbi.RegionSize as u64);
                        if ab != 0 && re > ab && !is_probe_own_va(ab) {
                            heap_ranges.push((ab, re));
                            last_q_base = ab;
                            last_q_end = re;
                        }
                    }
                }
                if (entry.wFlags & PROCESS_HEAP_REGION_FLAG) != 0 {
                    let reg_end = entry.Anonymous.Region.lpLastBlock as u64;
                    if reg_end > ptr_u {
                        heap_ranges.push((ptr_u & !0xFFFF, (reg_end + 0xFFF) & !0xFFF));
                    }
                }
                if (entry.wFlags & PROCESS_HEAP_ENTRY_BUSY_FLAG) != 0 {
                    busy_blocks.push((ptr_u, entry.cbData as u64));
                }
            }
        }
    }

    native_heaps.sort_unstable();
    native_heaps.dedup();
    busy_blocks.sort_unstable_by_key(|b| b.0);
    busy_blocks.dedup_by_key(|b| b.0);
    (native_heaps, merge_ranges(heap_ranges), busy_blocks)
}

unsafe fn execute_probe_phases(
    view_base: *mut u8,
    hdr: &ProbeShmHeader,
) -> Option<(HANDLE, HANDLE, HANDLE)> {
    let total = hdr.shm_total_bytes as usize;
    let req_off = hdr.req_offset as usize;
    let req_len = hdr.req_len as usize;
    if req_off < PROBE_HEADER_BYTES || req_off.saturating_add(req_len) > total {
        return None;
    }
    let req_slice = std::slice::from_raw_parts(view_base.add(req_off), req_len);
    let input: LateAttachProbeInput = bincode::deserialize(req_slice).ok()?;

    let ev_rights = EVENT_MODIFY_STATE | SYNCHRONIZATION_SYNCHRONIZE;
    let go_w = to_wide_z(&input.go_event_name);
    let done_w = to_wide_z(&input.done_event_name);
    let exit_w = to_wide_z(&input.exit_event_name);
    let go_ev = OpenEventW(ev_rights, false, PCWSTR(go_w.as_ptr())).ok()?;
    let done_ev = match OpenEventW(ev_rights, false, PCWSTR(done_w.as_ptr())) {
        Ok(h) => h,
        Err(_) => {
            let _ = CloseHandle(go_ev);
            return None;
        }
    };
    let exit_ev = match OpenEventW(ev_rights, false, PCWSTR(exit_w.as_ptr())) {
        Ok(h) => h,
        Err(_) => {
            let _ = CloseHandle(go_ev);
            let _ = CloseHandle(done_ev);
            return None;
        }
    };

    let mut process_cookie = 0u32;
    let mut rlen = 0u32;
    let _ = NtQueryInformationProcess(
        -1isize as *mut c_void,
        36,
        &mut process_cookie as *mut _ as *mut c_void,
        4,
        &mut rlen,
    );

    let mut crt_layouts = Vec::new();
    for &(name, wname) in &[
        ("ucrtbase.dll", w!("ucrtbase.dll")),
        ("ucrtbased.dll", w!("ucrtbased.dll")),
        ("msvcrt.dll", w!("msvcrt.dll")),
    ] {
        if let Ok(hmod) = GetModuleHandleW(wname) {
            if !hmod.is_invalid() {
                if let Some(cal) = calibrate_loaded_crt(name, hmod) {
                    crt_layouts.push(cal);
                }
            }
        }
    }

    let winsock_sockets = inspect_live_sockets(&input.candidate_afd_handles);
    GLOBAL_PROBE_ALLOC.publish_slabs(hdr);

    hdr.phase.store(1, Ordering::Release);

    loop {
        let w = WaitForSingleObject(go_ev, 30_000);
        if w.0 != 0 {
            let _ = CloseHandle(go_ev);
            let _ = CloseHandle(done_ev);
            let _ = CloseHandle(exit_ev);
            return None;
        }
        if hdr.phase.load(Ordering::Acquire) == 98 {
            let _ = CloseHandle(go_ev);
            let _ = CloseHandle(done_ev);
            let _ = CloseHandle(exit_ev);
            return None;
        }

        let mut disp = 0u32;
        let mut cookie = 0usize;
        let lst = LdrLockLoaderLock(LDR_LOCK_TRY_ONLY, &mut disp, &mut cookie);
        if !nt_ok(lst) || disp != LDR_LOCK_ACQUIRED {
            hdr.phase.store(4, Ordering::Release);
            let _ = SetEvent(done_ev);
            continue;
        }
        let _ = LdrUnlockLoaderLock(0, cookie);
        break;
    }

    hdr.phase.store(2, Ordering::Release);
    let queued_iocp_packets = drain_and_repost_iocps(&input.candidate_iocp_handles);
    GLOBAL_PROBE_ALLOC.publish_slabs(hdr);
    let (frozen_native_heaps, frozen_heap_ranges, bootstrap_chunks) = walk_all_process_heaps(hdr);

    let report = LateAttachProbeReport {
        process_cookie,
        crt_layouts,
        winsock_sockets,
        queued_iocp_packets,
        frozen_native_heaps,
        frozen_heap_ranges,
        bootstrap_chunks,
    };

    let encoded = bincode::serialize(&report).ok()?;
    let resp_off = hdr.resp_offset as usize;
    if resp_off < PROBE_HEADER_BYTES || resp_off.saturating_add(encoded.len()) > total {
        let _ = CloseHandle(go_ev);
        let _ = CloseHandle(done_ev);
        let _ = CloseHandle(exit_ev);
        return None;
    }
    copy_nonoverlapping(encoded.as_ptr(), view_base.add(resp_off), encoded.len());
    hdr.resp_len.store(encoded.len() as u64, Ordering::Release);
    GLOBAL_PROBE_ALLOC.publish_slabs(hdr);

    Some((go_ev, done_ev, exit_ev))
}

#[no_mangle]
pub unsafe extern "system" fn ntcr_probe_entry(shm_name_wide: *const u16) -> u32 {
    if shm_name_wide.is_null() {
        return 1;
    }
    let Ok(h_map) = OpenFileMappingW(FILE_MAP_ALL_ACCESS.0, false, PCWSTR(shm_name_wide)) else {
        return 2;
    };
    let view = MapViewOfFile(h_map, FILE_MAP_ALL_ACCESS, 0, 0, 0);
    if view.Value.is_null() {
        let _ = CloseHandle(h_map);
        return 3;
    }
    let view_base = view.Value as *mut u8;
    let hdr = &*(view_base as *const ProbeShmHeader);
    if hdr.magic != PROBE_SHM_MAGIC {
        let _ = UnmapViewOfFile(view);
        let _ = CloseHandle(h_map);
        return 4;
    }

    let mut vmbi: MEMORY_BASIC_INFORMATION = std::mem::zeroed();
    let vsize = if VirtualQuery(Some(view.Value), &mut vmbi, size_of::<MEMORY_BASIC_INFORMATION>()) != 0 {
        vmbi.RegionSize as u64
    } else {
        hdr.shm_total_bytes
    };
    hdr.probe_tid.store(GetCurrentThreadId(), Ordering::Release);
    hdr.probe_shm_base
        .store(view_base as u64, Ordering::Release);
    hdr.probe_shm_size.store(vsize, Ordering::Release);

    let handles_opt = execute_probe_phases(view_base, hdr);
    let Some((go_ev, done_ev, exit_ev)) = handles_opt else {
        hdr.phase.store(99, Ordering::Release);
        GLOBAL_PROBE_ALLOC.release_all();
        let _ = UnmapViewOfFile(MEMORY_MAPPED_VIEW_ADDRESS {
            Value: view_base as *mut c_void,
        });
        let _ = CloseHandle(h_map);
        return 5;
    };

    hdr.phase.store(3, Ordering::Release);
    let _ = SetEvent(done_ev);
    let _ = WaitForSingleObject(exit_ev, INFINITE);

    let _ = CloseHandle(go_ev);
    let _ = CloseHandle(done_ev);
    let _ = CloseHandle(exit_ev);
    GLOBAL_PROBE_ALLOC.release_all();
    let _ = UnmapViewOfFile(MEMORY_MAPPED_VIEW_ADDRESS {
        Value: view_base as *mut c_void,
    });
    let _ = CloseHandle(h_map);
    0
}

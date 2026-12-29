use anyhow::{bail, Context, Result};
use exp_common::{
    query_working_set_for_range, CapabilityReceipt, FidelityStatus, WorkingSetRangeStats,
    CHUNK_BYTES,
};
use serde::{Deserialize, Serialize};
use std::ffi::c_void;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{CloseHandle, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, WriteFile, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ,
    FILE_SHARE_WRITE,
};
use windows::Win32::System::Diagnostics::Debug::{
    AddVectoredExceptionHandler, RemoveVectoredExceptionHandler, EXCEPTION_POINTERS,
};
use windows::Win32::System::Memory::{
    CreateFileMappingW, MapViewOfFileEx, UnmapViewOfFile, VirtualProtect, FILE_MAP_ALL_ACCESS,
    MEMORY_MAPPED_VIEW_ADDRESS, PAGE_NOACCESS, PAGE_PROTECTION_FLAGS, PAGE_READWRITE,
};
use windows::Win32::System::Threading::GetCurrentProcess;

pub const LAZY_APP_BASE: u64 = 0x0000_0240_0000_0000;
pub const LAZY_SHADOW_BASE: u64 = 0x0000_0310_0000_0000;
pub const ONE_GIB_BYTES: usize = 1024 * 1024 * 1024;
pub const ONE_GIB_CHUNKS: usize = ONE_GIB_BYTES / CHUNK_BYTES;

const CHUNK_ABSENT: u8 = 0;
const CHUNK_FETCHING: u8 = 1;
const CHUNK_PRESENT: u8 = 2;
const CHUNK_FAILED: u8 = 3;

#[link(name = "ntdll")]
extern "system" {
    fn RtlWaitOnAddress(
        address: *const c_void,
        compare_address: *const c_void,
        address_size: usize,
        timeout: *const i64,
    ) -> i32;
    fn RtlWakeAddressAll(address: *const c_void);
}

#[inline]
pub fn synthesize_deterministic_chunk(chunk_idx: u32, out: &mut [u8; CHUNK_BYTES]) {
    let qwords = CHUNK_BYTES / 8;
    let base_seed = (chunk_idx as u64)
        .wrapping_mul(0x9E37_79B9_7F4A_7C15)
        .wrapping_add(0xD1B5_4A32_D192_ED03);
    for qi in 0..qwords {
        let mut x = base_seed.wrapping_add((qi as u64).wrapping_mul(0xBF58_476D_1CE4_E5B9));
        x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        x ^= x >> 31;
        out[qi * 8..(qi + 1) * 8].copy_from_slice(&x.to_le_bytes());
    }
}

pub fn build_chunk_digest_manifest(num_chunks: usize) -> Vec<[u8; 32]> {
    let mut digests = vec![[0u8; 32]; num_chunks];
    let threads = 8usize.min(num_chunks.max(1));
    let per_thread = num_chunks.div_ceil(threads);
    std::thread::scope(|s| {
        for (ti, slice) in digests.chunks_mut(per_thread).enumerate() {
            let start_idx = ti * per_thread;
            s.spawn(move || {
                let mut buf = [0u8; CHUNK_BYTES];
                for (off, slot) in slice.iter_mut().enumerate() {
                    synthesize_deterministic_chunk((start_idx + off) as u32, &mut buf);
                    *slot = *blake3::hash(&buf).as_bytes();
                }
            });
        }
    });
    digests
}

pub struct RemoteTcpPageServer {
    pub listen_port: u16,
    stop_flag: Arc<AtomicBool>,
    pub requests_served: Arc<AtomicU64>,
    join_handle: Option<std::thread::JoinHandle<()>>,
}

impl RemoteTcpPageServer {
    pub fn start(num_chunks: usize, corrupt_chunk: Option<u32>) -> Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let port = listener.local_addr()?.port();
        listener.set_nonblocking(true)?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_c = stop.clone();
        let served = Arc::new(AtomicU64::new(0));
        let served_c = served.clone();

        let jh = std::thread::spawn(move || {
            let mut workers = Vec::new();
            while !stop_c.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_nodelay(true);
                        let _ = stream.set_read_timeout(Some(Duration::from_millis(50)));
                        let st_inner = stop_c.clone();
                        let sv_inner = served_c.clone();
                        workers.push(std::thread::spawn(move || {
                            let mut req = [0u8; 4];
                            let mut chunk_buf = [0u8; CHUNK_BYTES];
                            while !st_inner.load(Ordering::Acquire) {
                                match stream.read_exact(&mut req) {
                                    Ok(()) => {}
                                    Err(ref e)
                                        if matches!(
                                            e.kind(),
                                            std::io::ErrorKind::WouldBlock
                                                | std::io::ErrorKind::TimedOut
                                        ) =>
                                    {
                                        continue;
                                    }
                                    Err(_) => break,
                                }
                                let cmd = u32::from_le_bytes(req);
                                if cmd == u32::MAX {
                                    break;
                                }
                                if (cmd as usize) >= num_chunks {
                                    let _ = stream.write_all(&0u32.to_le_bytes());
                                    break;
                                }
                                synthesize_deterministic_chunk(cmd, &mut chunk_buf);
                                if corrupt_chunk == Some(cmd) {
                                    chunk_buf[137] ^= 0x01;
                                }
                                if stream
                                    .write_all(&(CHUNK_BYTES as u32).to_le_bytes())
                                    .is_err()
                                {
                                    break;
                                }
                                if stream.write_all(&chunk_buf).is_err() {
                                    break;
                                }
                                sv_inner.fetch_add(1, Ordering::AcqRel);
                            }
                        }));
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
            for w in workers {
                let _ = w.join();
            }
        });

        Ok(Self {
            listen_port: port,
            stop_flag: stop,
            requests_served: served,
            join_handle: Some(jh),
        })
    }

    pub fn stop(&mut self) {
        self.stop_flag.store(true, Ordering::Release);
        if let Some(jh) = self.join_handle.take() {
            let _ = jh.join();
        }
    }
}

impl Drop for RemoteTcpPageServer {
    fn drop(&mut self) {
        self.stop();
    }
}

pub struct DualViewPagerContext {
    pub app_base: u64,
    pub shadow_base: u64,
    pub total_bytes: usize,
    pub num_chunks: usize,
    pub chunk_states: Box<[AtomicU8]>,
    pub chunk_digests: Box<[[u8; 32]]>,
    pub conn_pool: Vec<Mutex<TcpStream>>,
    pub next_conn: AtomicU32,
    pub demand_faults_serviced: AtomicU64,
    pub coalesced_wait_hits: AtomicU64,
    pub prefetched_chunks: AtomicU64,
    pub integrity_failures: AtomicU64,
    pub inflight_veh: AtomicU32,
    section_handle: HANDLE,
    veh_cookie: *mut c_void,
}

unsafe impl Send for DualViewPagerContext {}
unsafe impl Sync for DualViewPagerContext {}

static ACTIVE_PAGER: AtomicPtr<DualViewPagerContext> = AtomicPtr::new(std::ptr::null_mut());
static PAGER_VEH_READERS: AtomicU32 = AtomicU32::new(0);

impl DualViewPagerContext {
    pub fn materialize_chunk(&self, chunk_idx: usize, is_demand_fault: bool) -> bool {
        if chunk_idx >= self.num_chunks {
            return false;
        }
        let state_atom = &self.chunk_states[chunk_idx];
        loop {
            let cur = state_atom.load(Ordering::Acquire);
            if cur == CHUNK_PRESENT {
                return true;
            }
            if cur == CHUNK_FAILED {
                return false;
            }
            if cur == CHUNK_FETCHING {
                if is_demand_fault {
                    self.coalesced_wait_hits.fetch_add(1, Ordering::Relaxed);
                }
                let cmp = CHUNK_FETCHING;
                unsafe {
                    let _ = RtlWaitOnAddress(
                        state_atom as *const AtomicU8 as *const c_void,
                        &cmp as *const u8 as *const c_void,
                        1,
                        std::ptr::null(),
                    );
                }
                continue;
            }
            if state_atom
                .compare_exchange(
                    CHUNK_ABSENT,
                    CHUNK_FETCHING,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
            {
                break;
            }
        }

        let byte_off = chunk_idx * CHUNK_BYTES;
        let shadow_slice = unsafe {
            std::slice::from_raw_parts_mut(
                (self.shadow_base as usize + byte_off) as *mut u8,
                CHUNK_BYTES,
            )
        };
        let pool_idx = (self.next_conn.fetch_add(1, Ordering::Relaxed) as usize)
            % self.conn_pool.len();
        let fetch_ok = (|| -> bool {
            let Ok(mut stream) = self.conn_pool[pool_idx].lock() else {
                return false;
            };
            if stream.write_all(&(chunk_idx as u32).to_le_bytes()).is_err() {
                return false;
            }
            let mut len_b = [0u8; 4];
            if stream.read_exact(&mut len_b).is_err() {
                return false;
            }
            if u32::from_le_bytes(len_b) as usize != CHUNK_BYTES {
                return false;
            }
            stream.read_exact(shadow_slice).is_ok()
        })();

        if !fetch_ok {
            shadow_slice.fill(0);
            state_atom.store(CHUNK_FAILED, Ordering::Release);
            unsafe {
                RtlWakeAddressAll(state_atom as *const AtomicU8 as *const c_void);
            }
            return false;
        }

        let actual_digest = *blake3::hash(shadow_slice).as_bytes();
        if actual_digest != self.chunk_digests[chunk_idx] {
            shadow_slice.fill(0);
            self.integrity_failures.fetch_add(1, Ordering::AcqRel);
            state_atom.store(CHUNK_FAILED, Ordering::Release);
            unsafe {
                RtlWakeAddressAll(state_atom as *const AtomicU8 as *const c_void);
            }
            return false;
        }

        unsafe {
            std::sync::atomic::fence(Ordering::SeqCst);

            let app_dst = (self.app_base as usize + byte_off) as *const c_void;
            let mut old_prot = PAGE_PROTECTION_FLAGS(0);
            if VirtualProtect(app_dst, CHUNK_BYTES, PAGE_READWRITE, &mut old_prot).is_err() {
                state_atom.store(CHUNK_FAILED, Ordering::Release);
                RtlWakeAddressAll(state_atom as *const AtomicU8 as *const c_void);
                return false;
            }
        }

        state_atom.store(CHUNK_PRESENT, Ordering::Release);
        if is_demand_fault {
            self.demand_faults_serviced.fetch_add(1, Ordering::AcqRel);
        } else {
            self.prefetched_chunks.fetch_add(1, Ordering::AcqRel);
        }
        unsafe {
            RtlWakeAddressAll(state_atom as *const AtomicU8 as *const c_void);
        }
        true
    }

    pub fn prefault_range_for_kernel_io(&self, addr: u64, len: usize) -> Result<()> {
        if len == 0 {
            return Ok(());
        }
        let end = addr.saturating_add(len as u64);
        let region_end = self.app_base + (self.total_bytes as u64);
        if end <= self.app_base || addr >= region_end {
            return Ok(());
        }
        let clamped_s = addr.max(self.app_base) - self.app_base;
        let clamped_e = end.min(region_end) - self.app_base;
        let first_chunk = (clamped_s as usize) / CHUNK_BYTES;
        let last_chunk = ((clamped_e as usize) - 1) / CHUNK_BYTES;
        for ci in first_chunk..=last_chunk {
            if !self.materialize_chunk(ci, false) {
                bail!("failed pre-faulting lazy chunk {ci} prior to kernel syscall");
            }
        }
        Ok(())
    }
}

unsafe extern "system" fn postcopy_veh_handler(ep: *mut EXCEPTION_POINTERS) -> i32 {
    if ep.is_null() {
        return 0;
    }
    let rec = (*ep).ExceptionRecord;
    if rec.is_null() || ((*rec).ExceptionCode.0 as u32) != 0xC000_0005 {
        return 0;
    }
    if (*rec).NumberParameters < 2 {
        return 0;
    }
    let access_kind = (*rec).ExceptionInformation[0];
    if access_kind == 8 {
        return 0;
    }
    let fault_va = (*rec).ExceptionInformation[1] as u64;
    PAGER_VEH_READERS.fetch_add(1, Ordering::SeqCst);
    let pager_ptr = ACTIVE_PAGER.load(Ordering::SeqCst);
    if pager_ptr.is_null() {
        PAGER_VEH_READERS.fetch_sub(1, Ordering::SeqCst);
        return 0;
    }
    let pager = &*pager_ptr;
    pager.inflight_veh.fetch_add(1, Ordering::SeqCst);
    PAGER_VEH_READERS.fetch_sub(1, Ordering::SeqCst);
    struct VehInflightGuard<'a>(&'a AtomicU32);
    impl Drop for VehInflightGuard<'_> {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::SeqCst);
        }
    }
    let _veh_guard = VehInflightGuard(&pager.inflight_veh);

    if fault_va < pager.app_base || fault_va >= pager.app_base + (pager.total_bytes as u64) {
        return 0;
    }
    let chunk_idx = ((fault_va - pager.app_base) as usize) / CHUNK_BYTES;
    if pager.chunk_states[chunk_idx].load(Ordering::Acquire) == CHUNK_PRESENT {
        return -1;
    }
    if pager.materialize_chunk(chunk_idx, true) {
        -1
    } else {
        0
    }
}

pub struct InstalledDualViewPager {
    inner: Box<DualViewPagerContext>,
}

impl InstalledDualViewPager {
    pub fn install(
        total_bytes: usize,
        digests: Vec<[u8; 32]>,
        server_port: u16,
        pool_conns: usize,
    ) -> Result<Self> {
        if total_bytes == 0 || total_bytes % CHUNK_BYTES != 0 {
            bail!("invalid lazy region size {total_bytes}");
        }
        let num_chunks = total_bytes / CHUNK_BYTES;
        if digests.len() != num_chunks {
            bail!("digest manifest count mismatch");
        }

        let hi = ((total_bytes as u64) >> 32) as u32;
        let lo = (total_bytes as u64 & 0xFFFF_FFFF) as u32;
        let sec = unsafe {
            CreateFileMappingW(
                INVALID_HANDLE_VALUE,
                None,
                PAGE_READWRITE,
                hi,
                lo,
                PCWSTR::null(),
            )
            .context("CreateFileMappingW(dual-view postcopy) failed")?
        };

        let shadow_view = unsafe {
            MapViewOfFileEx(
                sec,
                FILE_MAP_ALL_ACCESS,
                0,
                0,
                total_bytes,
                Some(LAZY_SHADOW_BASE as usize as *const c_void),
            )
        };
        if shadow_view.Value.is_null() || (shadow_view.Value as u64) != LAZY_SHADOW_BASE {
            unsafe {
                if !shadow_view.Value.is_null() {
                    let _ = UnmapViewOfFile(shadow_view);
                }
                let _ = CloseHandle(sec);
            }
            bail!("failed mapping shadow view at 0x{LAZY_SHADOW_BASE:x}");
        }

        let app_view = unsafe {
            MapViewOfFileEx(
                sec,
                FILE_MAP_ALL_ACCESS,
                0,
                0,
                total_bytes,
                Some(LAZY_APP_BASE as usize as *const c_void),
            )
        };
        if app_view.Value.is_null() || (app_view.Value as u64) != LAZY_APP_BASE {
            unsafe {
                if !app_view.Value.is_null() {
                    let _ = UnmapViewOfFile(app_view);
                }
                let _ = UnmapViewOfFile(shadow_view);
                let _ = CloseHandle(sec);
            }
            bail!("failed mapping application view at 0x{LAZY_APP_BASE:x}");
        }

        let mut old_prot = PAGE_PROTECTION_FLAGS(0);
        if let Err(e) = unsafe {
            VirtualProtect(
                LAZY_APP_BASE as usize as *const c_void,
                total_bytes,
                PAGE_NOACCESS,
                &mut old_prot,
            )
        } {
            unsafe {
                let _ = UnmapViewOfFile(app_view);
                let _ = UnmapViewOfFile(shadow_view);
                let _ = CloseHandle(sec);
            }
            return Err(e).context("VirtualProtect(LAZY_APP_BASE, PAGE_NOACCESS) failed");
        }

        let cleanup_views = || unsafe {
            let _ = UnmapViewOfFile(app_view);
            let _ = UnmapViewOfFile(shadow_view);
            let _ = CloseHandle(sec);
        };

        let mut conn_pool = Vec::with_capacity(pool_conns.max(1));
        for _ in 0..pool_conns.max(1) {
            let s = match TcpStream::connect(("127.0.0.1", server_port)) {
                Ok(st) => st,
                Err(e) => {
                    cleanup_views();
                    return Err(e.into());
                }
            };
            let _ = s.set_nodelay(true);
            let _ = s.set_read_timeout(Some(Duration::from_secs(10)));
            conn_pool.push(Mutex::new(s));
        }

        let states: Vec<AtomicU8> = (0..num_chunks).map(|_| AtomicU8::new(CHUNK_ABSENT)).collect();
        let veh_cookie = unsafe { AddVectoredExceptionHandler(1, Some(postcopy_veh_handler)) };
        if veh_cookie.is_null() {
            cleanup_views();
            bail!("AddVectoredExceptionHandler failed");
        }

        let mut boxed = Box::new(DualViewPagerContext {
            app_base: LAZY_APP_BASE,
            shadow_base: LAZY_SHADOW_BASE,
            total_bytes,
            num_chunks,
            chunk_states: states.into_boxed_slice(),
            chunk_digests: digests.into_boxed_slice(),
            conn_pool,
            next_conn: AtomicU32::new(0),
            demand_faults_serviced: AtomicU64::new(0),
            coalesced_wait_hits: AtomicU64::new(0),
            prefetched_chunks: AtomicU64::new(0),
            integrity_failures: AtomicU64::new(0),
            inflight_veh: AtomicU32::new(0),
            section_handle: sec,
            veh_cookie,
        });
        let raw_ptr: *mut DualViewPagerContext = &mut *boxed;
        ACTIVE_PAGER.store(raw_ptr, Ordering::Release);

        Ok(Self { inner: boxed })
    }

    pub fn context(&self) -> &DualViewPagerContext {
        &self.inner
    }

    pub fn write_file_from_lazy_range(&self, path: &Path, addr: u64, len: usize) -> Result<()> {
        let region_end = self
            .inner
            .app_base
            .checked_add(self.inner.total_bytes as u64)
            .context("lazy region end overflow")?;
        let req_end = addr
            .checked_add(len as u64)
            .context("requested range overflow")?;
        if addr < self.inner.app_base || req_end > region_end {
            bail!(
                "requested I/O range 0x{addr:x}..0x{req_end:x} is outside lazy arena 0x{:x}..0x{region_end:x}",
                self.inner.app_base
            );
        }
        self.inner.prefault_range_for_kernel_io(addr, len)?;
        let mut wide: Vec<u16> = path.as_os_str().encode_wide_null();
        let hf = unsafe {
            CreateFileW(
                PCWSTR(wide.as_mut_ptr()),
                GENERIC_WRITE.0,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                None,
                CREATE_ALWAYS,
                FILE_ATTRIBUTE_NORMAL,
                None,
            )?
        };
        let mut written = 0u32;
        let slice = unsafe { std::slice::from_raw_parts(addr as usize as *const u8, len) };
        let res = unsafe { WriteFile(hf, Some(slice), Some(&mut written), None) };
        unsafe {
            let _ = CloseHandle(hf);
        }
        res?;
        if written as usize != len {
            bail!("short WriteFile from lazy buffer");
        }
        Ok(())
    }
}

trait OsStrWideNull {
    fn encode_wide_null(&self) -> Vec<u16>;
}

impl OsStrWideNull for std::ffi::OsStr {
    fn encode_wide_null(&self) -> Vec<u16> {
        use std::os::windows::ffi::OsStrExt;
        self.encode_wide().chain(std::iter::once(0)).collect()
    }
}

impl Drop for InstalledDualViewPager {
    fn drop(&mut self) {
        ACTIVE_PAGER.store(std::ptr::null_mut(), Ordering::SeqCst);
        unsafe {
            if !self.inner.veh_cookie.is_null() {
                let _ = RemoveVectoredExceptionHandler(self.inner.veh_cookie);
            }
        }
        while PAGER_VEH_READERS.load(Ordering::SeqCst) != 0
            || self.inner.inflight_veh.load(Ordering::SeqCst) != 0
        {
            std::hint::spin_loop();
        }
        for lock in &self.inner.conn_pool {
            if let Ok(mut s) = lock.lock() {
                let _ = s.write_all(&u32::MAX.to_le_bytes());
            }
        }
        unsafe {
            let _ = UnmapViewOfFile(MEMORY_MAPPED_VIEW_ADDRESS {
                Value: self.inner.app_base as usize as *mut c_void,
            });
            let _ = UnmapViewOfFile(MEMORY_MAPPED_VIEW_ADDRESS {
                Value: self.inner.shadow_base as usize as *mut c_void,
            });
            let _ = CloseHandle(self.inner.section_handle);
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PostcopyWorkerReport {
    pub pid: u32,
    pub virtual_arena_bytes: u64,
    pub total_chunks: usize,
    pub pager_install_us: u64,
    pub first_query_latency_us: u64,
    pub demand_faults_at_first_query: u64,
    pub coalesced_concurrent_waits: u64,
    pub working_set_at_first_query: WorkingSetRangeStats,
    pub resident_fraction_at_first_query: f64,
    pub kernel_writefile_from_unfaulted_ok: bool,
    pub background_prefetched_chunks: u64,
    pub integrity_failures: u64,
}

pub fn query_self_lazy_working_set(total_bytes: u64) -> Result<WorkingSetRangeStats> {
    query_working_set_for_range(unsafe { GetCurrentProcess() }, LAZY_APP_BASE, total_bytes)
}

fn locate_postcopy_worker() -> Result<PathBuf> {
    let self_exe = std::env::current_exe()?;
    if let Some(dir) = self_exe.parent() {
        let p1 = dir.join("exp-postcopy-worker.exe");
        if p1.exists() {
            return Ok(p1);
        }
        if let Some(parent) = dir.parent() {
            let p2 = parent.join("exp-postcopy-worker.exe");
            if p2.exists() {
                return Ok(p2);
            }
        }
    }
    bail!("missing exp-postcopy-worker.exe")
}

pub fn run_1gib_postcopy_lazy_migration_pipeline(
    work_dir: &Path,
) -> Result<CapabilityReceipt<PostcopyWorkerReport>> {
    let t0 = Instant::now();
    std::fs::create_dir_all(work_dir)?;

    let mut server = RemoteTcpPageServer::start(ONE_GIB_CHUNKS, None)?;
    let worker_exe = locate_postcopy_worker()?;
    let report_path = work_dir.join("postcopy_1gib_report.json");
    let io_out_path = work_dir.join("kernel_io_unfaulted.bin");

    let status = Command::new(&worker_exe)
        .args([
            "run-1gib",
            &server.listen_port.to_string(),
            report_path.to_str().unwrap(),
            io_out_path.to_str().unwrap(),
        ])
        .status()
        .context("running exp-postcopy-worker")?;
    server.stop();

    if !status.success() {
        bail!("exp-postcopy-worker failed: {status}");
    }
    let rep: PostcopyWorkerReport = serde_json::from_slice(&std::fs::read(&report_path)?)?;

    let mut expected_io_chunk = [0u8; CHUNK_BYTES];
    synthesize_deterministic_chunk(12_345, &mut expected_io_chunk);
    let actual_io = std::fs::read(&io_out_path)?;
    if actual_io != expected_io_chunk[..16384] {
        bail!("kernel WriteFile output from unfaulted lazy buffer did not match expected slice");
    }

    if rep.working_set_at_first_query.resident_bytes > 32 * 1024 * 1024 {
        bail!(
            "working set at first query unexpectedly large: {} bytes",
            rep.working_set_at_first_query.resident_bytes
        );
    }

    Ok(CapabilityReceipt {
        capability: "user-mode-dual-view-postcopy-1gib-tcp".into(),
        status: FidelityStatus::Verified,
        source_pid: std::process::id(),
        source_terminated: false,
        destination_pids: vec![rep.pid],
        elapsed_ms: t0.elapsed().as_millis() as u64,
        unsupported_reasons: Vec::new(),
        fallbacks: Vec::new(),
        details: rep,
    })
}

pub fn run_postcopy_tampered_chunk_negative_test(
    work_dir: &Path,
) -> Result<CapabilityReceipt<bool>> {
    let t0 = Instant::now();
    std::fs::create_dir_all(work_dir)?;
    let mut server = RemoteTcpPageServer::start(256, Some(42))?;
    let worker_exe = locate_postcopy_worker()?;

    let status = Command::new(&worker_exe)
        .args(["expect-tamper-fault", &server.listen_port.to_string(), "42"])
        .status()?;
    server.stop();

    let raw_exit = status.code().unwrap_or(0) as u32;
    if raw_exit != 0xC000_0005 {
        bail!(
            "expected STATUS_ACCESS_VIOLATION (0xC0000005) on tampered remote chunk, got 0x{raw_exit:08x}"
        );
    }

    Ok(CapabilityReceipt {
        capability: "postcopy-chunk-blake3-tamper-rejection".into(),
        status: FidelityStatus::Incompatible,
        source_pid: std::process::id(),
        source_terminated: false,
        destination_pids: Vec::new(),
        elapsed_ms: t0.elapsed().as_millis() as u64,
        unsupported_reasons: vec!["remote page server delivered corrupted chunk 42; rejected closed".into()],
        fallbacks: Vec::new(),
        details: true,
    })
}

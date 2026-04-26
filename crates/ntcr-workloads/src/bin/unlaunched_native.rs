use serde_json::json;
use std::ffi::c_void;
use std::fs;
use std::os::windows::ffi::OsStrExt;
use std::path::PathBuf;
use std::ptr::null_mut;
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;
use windows::core::PCWSTR;
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows::Win32::System::Memory::{
    GetProcessHeap, HeapAlloc, HeapCreate, HeapDestroy, HeapFree, HeapSize, HeapValidate,
    HEAP_FLAGS,
};
use windows::Win32::System::Threading::{
    CreateEventW, GetCurrentProcessId, GetCurrentThreadId, SetEvent, TlsAlloc, TlsGetValue,
    TlsSetValue, WaitForSingleObject, INFINITE, TLS_OUT_OF_INDEXES,
};

extern "C" {
    fn malloc(size: usize) -> *mut c_void;
    fn free(ptr: *mut c_void);
    fn realloc(ptr: *mut c_void, new_size: usize) -> *mut c_void;
    fn _msize(ptr: *mut c_void) -> usize;
    fn _aligned_malloc(size: usize, alignment: usize) -> *mut c_void;
    fn _aligned_free(ptr: *mut c_void);
    fn _aligned_realloc(ptr: *mut c_void, size: usize, alignment: usize) -> *mut c_void;
    fn _aligned_msize(ptr: *mut c_void, alignment: usize, offset: usize) -> usize;
    fn _wopen(filename: *const u16, oflag: i32, pmode: i32) -> i32;
    fn _dup2(fd1: i32, fd2: i32) -> i32;
    fn _close(fd: i32) -> i32;
    fn _read(fd: i32, buf: *mut c_void, cnt: u32) -> i32;
    fn _write(fd: i32, buf: *const c_void, cnt: u32) -> i32;
    fn _get_osfhandle(fd: i32) -> isize;
}

type SetThreadInvFn = unsafe extern "C" fn(*const c_void) -> *const c_void;

unsafe extern "C" fn quiet_inv_param(
    _e: *const u16,
    _fn: *const u16,
    _fi: *const u16,
    _ln: u32,
    _r: usize,
) {
}

fn wide_z(s: &str) -> Vec<u16> {
    std::ffi::OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn pattern_byte(idx: usize, pos: usize) -> u8 {
    ((idx.wrapping_mul(131).wrapping_add(pos.wrapping_mul(17))) & 0xFF) as u8
}

unsafe fn install_quiet_ucrt_handlers() {
    if let Ok(ucrt) = GetModuleHandleW(windows::core::w!("ucrtbase.dll")) {
        if let Some(p) = GetProcAddress(
            ucrt,
            windows::core::s!("_set_invalid_parameter_handler"),
        ) {
            let f: SetThreadInvFn = std::mem::transmute(p);
            let _ = f(quiet_inv_param as *const c_void);
        }
        if let Some(p) = GetProcAddress(
            ucrt,
            windows::core::s!("_set_thread_local_invalid_parameter_handler"),
        ) {
            let f: SetThreadInvFn = std::mem::transmute(p);
            let _ = f(quiet_inv_param as *const c_void);
        }
    }
}

fn main() {
    let ws = PathBuf::from(std::env::args().nth(1).unwrap_or_else(|| ".".into()));
    unsafe {
        install_quiet_ucrt_handlers();
    }

    let init_pid = unsafe { GetCurrentProcessId() };
    let init_main_tid = unsafe { GetCurrentThreadId() };
    let proc_heap = unsafe { GetProcessHeap().unwrap() };
    let custom_heap_a = unsafe { HeapCreate(HEAP_FLAGS(0), 0, 0).unwrap() };
    let custom_heap_b = unsafe { HeapCreate(HEAP_FLAGS(0), 0, 0).unwrap() };

    let main_count = 85_000usize;
    let mut main_ptrs: Vec<(*mut u8, usize)> = Vec::with_capacity(main_count);
    for i in 0..main_count {
        let sz = 32 + (i % 9) * 24;
        let p = unsafe { HeapAlloc(proc_heap, HEAP_FLAGS(0), sz) as *mut u8 };
        assert!(!p.is_null());
        unsafe {
            *p = pattern_byte(i, 0);
            *p.add(sz - 1) = pattern_byte(i, sz - 1);
            *p.add(sz / 2) = pattern_byte(i, sz / 2);
        }
        main_ptrs.push((p, sz));
    }

    let ca_count = 10_000usize;
    let mut ca_ptrs: Vec<(*mut u8, usize)> = Vec::with_capacity(ca_count);
    for i in 0..ca_count {
        let sz = 48 + (i % 5) * 16;
        let p = unsafe { HeapAlloc(custom_heap_a, HEAP_FLAGS(0), sz) as *mut u8 };
        assert!(!p.is_null());
        unsafe {
            *p = pattern_byte(i + 200_000, 0);
            *p.add(sz - 1) = pattern_byte(i + 200_000, sz - 1);
        }
        ca_ptrs.push((p, sz));
    }

    for i in 0..5_000usize {
        let p = unsafe { HeapAlloc(custom_heap_b, HEAP_FLAGS(0), 64) as *mut u8 };
        assert!(!p.is_null());
        unsafe {
            *p = (i & 0xFF) as u8;
        }
    }

    let crt_count = 2_500usize;
    let mut crt_ptrs: Vec<(*mut u8, usize)> = Vec::with_capacity(crt_count);
    let mut aligned_ptrs: Vec<(*mut u8, usize)> = Vec::with_capacity(crt_count);
    for i in 0..crt_count {
        let sz = 40 + (i % 7) * 16;
        let mp = unsafe { malloc(sz) as *mut u8 };
        assert!(!mp.is_null());
        unsafe {
            for k in 0..sz {
                *mp.add(k) = pattern_byte(i + 500_000, k);
            }
        }
        crt_ptrs.push((mp, sz));

        let asz = 128 + (i % 4) * 64;
        let ap = unsafe { _aligned_malloc(asz, 64) as *mut u8 };
        assert!(!ap.is_null() && (ap as usize) % 64 == 0);
        unsafe {
            for k in 0..asz {
                *ap.add(k) = pattern_byte(i + 700_000, k);
            }
        }
        aligned_ptrs.push((ap, asz));
    }

    let mut tls_keys = Vec::new();
    loop {
        let k = unsafe { TlsAlloc() };
        assert_ne!(k, TLS_OUT_OF_INDEXES);
        tls_keys.push(k);
        if k >= 76 {
            break;
        }
    }
    let tls_zero_key = tls_keys[0];
    let tls_int_key = tls_keys[1];
    let tls_exp_key = *tls_keys.last().unwrap();
    assert!(tls_exp_key >= 76);

    let tls_heap_box = unsafe { HeapAlloc(proc_heap, HEAP_FLAGS(0), 64) as *mut u64 };
    assert!(!tls_heap_box.is_null());
    unsafe {
        *tls_heap_box = 0xCAFE_BABE_1234_5678;
        TlsSetValue(tls_zero_key, Some(1usize as *const c_void)).unwrap();
        TlsSetValue(tls_zero_key, Some(null_mut())).unwrap();
        TlsSetValue(tls_int_key, Some(0x1337usize as *const c_void)).unwrap();
        TlsSetValue(tls_exp_key, Some(tls_heap_box as *const c_void)).unwrap();
    }

    let in_path = ws.join("sparse_in.bin");
    let out_path = ws.join("sparse_out.bin");
    let mut in_data = vec![0u8; 32768];
    for (idx, b) in in_data.iter_mut().enumerate() {
        *b = ((idx.wrapping_mul(73).wrapping_add(19)) & 0xFF) as u8;
    }
    let expected_in_hash = blake3::hash(&in_data).to_hex().to_string();
    fs::write(&in_path, &in_data).unwrap();

    let in_w = wide_z(&in_path.display().to_string());
    let out_w = wide_z(&out_path.display().to_string());
    let tmp_in = unsafe { _wopen(in_w.as_ptr(), 0x8000, 0) };
    assert!(tmp_in >= 3);
    assert_eq!(unsafe { _dup2(tmp_in, 17) }, 0);
    if tmp_in != 17 {
        let _ = unsafe { _close(tmp_in) };
    }

    let tmp_out = unsafe { _wopen(out_w.as_ptr(), 0x8000 | 0x0100 | 0x0200 | 0x0002, 0o666) };
    assert!(tmp_out >= 3);
    assert_eq!(unsafe { _dup2(tmp_out, 129) }, 0);
    if tmp_out != 129 {
        let _ = unsafe { _close(tmp_out) };
    }

    let mut read_buf = vec![0u8; 32768];
    let r1 = unsafe { _read(17, read_buf.as_mut_ptr() as *mut c_void, 8192) };
    assert_eq!(r1, 8192);
    let hdr_msg = b"PRE_ATTACH_HEADER_LINE\n";
    let w1 = unsafe { _write(129, hdr_msg.as_ptr() as *const c_void, hdr_msg.len() as u32) };
    assert_eq!(w1, hdr_msg.len() as i32);

    let osf_17_pre = unsafe { _get_osfhandle(17) };
    let osf_129_pre = unsafe { _get_osfhandle(129) };
    assert!(osf_17_pre > 0 && osf_129_pre > 0);

    let wake_ev = unsafe { CreateEventW(None, true, false, PCWSTR::null()).unwrap() };
    let wake_ev_raw = wake_ev.0 as usize;
    let w1_ready = Arc::new(Mutex::new(false));
    let w1_ready_c = w1_ready.clone();
    let w1_exp_val = tls_heap_box as usize ^ 0x55;

    let jh1 = std::thread::spawn(move || unsafe {
        TlsSetValue(tls_exp_key, Some(w1_exp_val as *const c_void)).unwrap();
        *w1_ready_c.lock().unwrap() = true;
        let w = WaitForSingleObject(HANDLE(wake_ev_raw as *mut c_void), INFINITE);
        assert_eq!(w.0, 0);
        let got = TlsGetValue(tls_exp_key) as usize;
        assert_eq!(got, w1_exp_val);
        GetCurrentProcessId()
    });

    let cv_pair = Arc::new((Mutex::new((false, false)), Condvar::new()));
    let cv_c = cv_pair.clone();
    let w2_exp_val = 0x9988_7766usize;
    let jh2 = std::thread::spawn(move || unsafe {
        TlsSetValue(tls_exp_key, Some(w2_exp_val as *const c_void)).unwrap();
        let (lk, cv) = &*cv_c;
        let mut st = lk.lock().unwrap();
        st.0 = true;
        while !st.1 {
            st = cv.wait(st).unwrap();
        }
        drop(st);
        let got = TlsGetValue(tls_exp_key) as usize;
        assert_eq!(got, w2_exp_val);
        GetCurrentProcessId()
    });

    while !*w1_ready.lock().unwrap() || !cv_pair.0.lock().unwrap().0 {
        std::thread::sleep(Duration::from_millis(2));
    }
    std::thread::sleep(Duration::from_millis(30));

    let fake_ptr_sentinel: u64 = main_ptrs[42].0 as u64 + 7;

    fs::write(
        ws.join("unlaunched.ready"),
        serde_json::to_vec_pretty(&json!({
            "init_pid": init_pid,
            "osf_17": osf_17_pre,
            "osf_129": osf_129_pre,
            "tls_exp_key": tls_exp_key,
        }))
        .unwrap(),
    )
    .unwrap();

    while !ws.join("gen0.go").exists() {
        std::thread::sleep(Duration::from_millis(10));
    }

    unsafe {
        install_quiet_ucrt_handlers();
    }
    let gen1_pid = unsafe { GetCurrentProcessId() };
    assert_ne!(gen1_pid, init_pid);
    assert_eq!(unsafe { GetCurrentThreadId() }, init_main_tid);
    assert_eq!(fake_ptr_sentinel, main_ptrs[42].0 as u64 + 7);

    unsafe {
        assert_eq!(TlsGetValue(tls_zero_key) as usize, 0);
        assert_eq!(TlsGetValue(tls_int_key) as usize, 0x1337);
        let tbox = TlsGetValue(tls_exp_key) as *const u64;
        assert_eq!(tbox, tls_heap_box as *const u64);
        assert_eq!(*tbox, 0xCAFE_BABE_1234_5678);

        assert_eq!(_get_osfhandle(17), osf_17_pre);
        assert_eq!(_get_osfhandle(129), osf_129_pre);
        assert_eq!(_get_osfhandle(10), -1);
        assert_eq!(_get_osfhandle(60), -1);
    }

    unsafe {
        SetEvent(wake_ev).unwrap();
    }
    {
        let (lk, cv) = &*cv_pair;
        let mut st = lk.lock().unwrap();
        st.1 = true;
        cv.notify_all();
    }
    let w1_pid = jh1.join().unwrap();
    let w2_pid = jh2.join().unwrap();
    assert_eq!(w1_pid, gen1_pid);
    assert_eq!(w2_pid, gen1_pid);
    unsafe {
        let _ = CloseHandle(wake_ev);
    }

    for (i, &(p, sz)) in main_ptrs.iter().enumerate() {
        unsafe {
            assert!(HeapValidate(proc_heap, HEAP_FLAGS(0), Some(p as *const c_void)).as_bool());
            let hsz = HeapSize(proc_heap, HEAP_FLAGS(0), p as *const c_void);
            assert!(hsz >= sz && hsz < usize::MAX);
            assert_eq!(*p, pattern_byte(i, 0));
            assert_eq!(*p.add(sz - 1), pattern_byte(i, sz - 1));
            assert_eq!(*p.add(sz / 2), pattern_byte(i, sz / 2));
            if i % 2 == 1 {
                HeapFree(proc_heap, HEAP_FLAGS(0), Some(p as *const c_void)).unwrap();
                assert!(
                    !HeapValidate(proc_heap, HEAP_FLAGS(0), Some(p as *const c_void)).as_bool()
                );
                assert_eq!(
                    HeapSize(proc_heap, HEAP_FLAGS(0), p as *const c_void),
                    usize::MAX
                );
            }
        }
    }

    for (i, &(p, sz)) in ca_ptrs.iter().enumerate() {
        unsafe {
            assert!(HeapValidate(custom_heap_a, HEAP_FLAGS(0), Some(p as *const c_void)).as_bool());
            assert_eq!(*p, pattern_byte(i + 200_000, 0));
            assert_eq!(*p.add(sz - 1), pattern_byte(i + 200_000, sz - 1));
        }
    }
    unsafe {
        HeapDestroy(custom_heap_b).unwrap();
    }

    let mut migrated_crt: Vec<(*mut u8, usize)> = Vec::with_capacity(crt_count);
    for (i, &(mp, sz)) in crt_ptrs.iter().enumerate() {
        unsafe {
            let msz = _msize(mp as *mut c_void);
            assert!(msz >= sz && msz < usize::MAX);
            if i % 2 == 0 {
                let nsz = sz + 128;
                let np = realloc(mp as *mut c_void, nsz) as *mut u8;
                assert!(!np.is_null());
                for k in 0..sz {
                    assert_eq!(*np.add(k), pattern_byte(i + 500_000, k));
                }
                *np.add(nsz - 1) = 0xAB;
                migrated_crt.push((np, nsz));
            } else {
                free(mp as *mut c_void);
            }
        }
    }

    for (i, &(ap, asz)) in aligned_ptrs.iter().enumerate() {
        unsafe {
            let amsz = _aligned_msize(ap as *mut c_void, 64, 0);
            assert!(amsz >= asz && amsz < usize::MAX);
            if i % 2 == 0 {
                let nasz = asz + 192;
                let nap = _aligned_realloc(ap as *mut c_void, nasz, 64) as *mut u8;
                assert!(!nap.is_null() && (nap as usize) % 64 == 0);
                for k in 0..asz {
                    assert_eq!(*nap.add(k), pattern_byte(i + 700_000, k));
                }
                _aligned_free(nap as *mut c_void);
            } else {
                _aligned_free(ap as *mut c_void);
            }
        }
    }

    fs::write(
        ws.join("gen1.ready"),
        serde_json::to_vec(&json!({ "gen1_pid": gen1_pid })).unwrap(),
    )
    .unwrap();

    while !ws.join("gen1.go").exists() {
        std::thread::sleep(Duration::from_millis(10));
    }

    unsafe {
        install_quiet_ucrt_handlers();
    }
    let gen2_pid = unsafe { GetCurrentProcessId() };
    assert_ne!(gen2_pid, gen1_pid);
    assert_ne!(gen2_pid, init_pid);
    assert_eq!(unsafe { GetCurrentThreadId() }, init_main_tid);

    for (i, &(p, sz)) in main_ptrs.iter().enumerate() {
        unsafe {
            if i % 2 == 1 {
                assert!(
                    !HeapValidate(proc_heap, HEAP_FLAGS(0), Some(p as *const c_void)).as_bool()
                );
                assert_eq!(
                    HeapSize(proc_heap, HEAP_FLAGS(0), p as *const c_void),
                    usize::MAX
                );
            } else {
                assert!(HeapValidate(proc_heap, HEAP_FLAGS(0), Some(p as *const c_void)).as_bool());
                assert_eq!(*p, pattern_byte(i, 0));
                assert_eq!(*p.add(sz - 1), pattern_byte(i, sz - 1));
                HeapFree(proc_heap, HEAP_FLAGS(0), Some(p as *const c_void)).unwrap();
            }
        }
    }

    for (np, nsz) in migrated_crt {
        unsafe {
            assert_eq!(*np.add(nsz - 1), 0xAB);
            free(np as *mut c_void);
        }
    }

    let mut off = 8192usize;
    while off < 32768 {
        let got = unsafe {
            _read(
                17,
                read_buf.as_mut_ptr().add(off) as *mut c_void,
                (32768 - off) as u32,
            )
        };
        assert!(got > 0);
        off += got as usize;
    }
    let actual_in_hash = blake3::hash(&read_buf).to_hex().to_string();
    assert_eq!(actual_in_hash, expected_in_hash);

    let trailer = b"POST_GEN2_TRAILER_OK\n";
    let w2 = unsafe { _write(129, trailer.as_ptr() as *const c_void, trailer.len() as u32) };
    assert_eq!(w2, trailer.len() as i32);

    unsafe {
        assert_eq!(_close(17), 0);
        assert_eq!(_close(129), 0);
    }

    fs::write(
        ws.join("unlaunched_done.json"),
        serde_json::to_vec_pretty(&json!({
            "init_pid": init_pid,
            "gen1_pid": gen1_pid,
            "gen2_pid": gen2_pid,
            "input_hash_ok": actual_in_hash == expected_in_hash,
            "total_pre_attach_chunks": main_count + ca_count + 5000 + crt_count * 2,
        }))
        .unwrap(),
    )
    .unwrap();
}

use anyhow::{bail, Context, Result};
use ntcr_format::{RUNTIME_PRIVATE_BASE, RUNTIME_PRIVATE_END};
use ntcr_sys::virtual_alloc_in_range;
use std::collections::BTreeMap;
use std::ffi::c_void;
use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use windows::core::{PCSTR, PCWSTR, PWSTR};
use windows::Win32::Foundation::{CloseHandle, HANDLE, HMODULE};
use windows::Win32::System::Diagnostics::Debug::{
    GetThreadContext, SetThreadContext, WriteProcessMemory, CONTEXT_FLAGS,
};
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows::Win32::System::Memory::{
    MEM_COMMIT, MEM_RESERVE, PAGE_EXECUTE_READWRITE, PAGE_READWRITE,
};
use windows::Win32::System::Threading::{
    CreateProcessW, DeleteProcThreadAttributeList, InitializeProcThreadAttributeList, ResumeThread,
    TerminateProcess, UpdateProcThreadAttribute, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT,
    EXTENDED_STARTUPINFO_PRESENT, LPPROC_THREAD_ATTRIBUTE_LIST, PROCESS_CREATION_FLAGS,
    PROCESS_INFORMATION, PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY, STARTF_USESTDHANDLES,
    STARTUPINFOEXW, STARTUPINFOW,
};

const POLICY1_CONTROL_FLOW_GUARD_ALWAYS_OFF: u64 = 0x0000_0200_0000_0000;
const POLICY2_CET_USER_SHADOW_STACKS_ALWAYS_OFF: u64 = 0x0000_0000_2000_0000;
const ATTR_HANDLE_LIST: usize = 0x0002_0002;

pub struct SpawnOptions {
    pub exe_path: String,
    pub command_line: String,
    pub working_dir: Option<String>,
    pub env_vars: Vec<(String, String)>,
    pub stdin_handle: Option<HANDLE>,
    pub stdout_handle: Option<HANDLE>,
    pub stderr_handle: Option<HANDLE>,
}

pub struct SuspendedChild {
    pub pid: u32,
    pub main_tid: u32,
    pub h_process: HANDLE,
    pub h_thread: HANDLE,
    pub committed: bool,
}

impl Drop for SuspendedChild {
    fn drop(&mut self) {
        unsafe {
            if !self.committed && !self.h_process.is_invalid() && !self.h_process.0.is_null() {
                let _ = TerminateProcess(self.h_process, 1);
            }
            if !self.h_thread.is_invalid() && !self.h_thread.0.is_null() {
                let _ = CloseHandle(self.h_thread);
            }
            if !self.h_process.is_invalid() && !self.h_process.0.is_null() {
                let _ = CloseHandle(self.h_process);
            }
        }
    }
}

impl SuspendedChild {
    pub fn into_process_handle(mut self) -> (u32, HANDLE) {
        self.committed = true;
        let pid = self.pid;
        let hp = self.h_process;
        self.h_process = HANDLE::default();
        (pid, hp)
    }
}

fn build_env_block(overrides: &[(String, String)], inherit_current: bool) -> Vec<u16> {
    let mut map: BTreeMap<String, (String, String)> = BTreeMap::new();
    if inherit_current {
        for (k, v) in std::env::vars() {
            map.insert(k.to_ascii_uppercase(), (k, v));
        }
    }
    for (k, v) in overrides {
        map.insert(k.to_ascii_uppercase(), (k.clone(), v.clone()));
    }
    let mut block = Vec::new();
    for (_, (k, v)) in map {
        let entry = format!("{k}={v}");
        block.extend(entry.encode_utf16());
        block.push(0);
    }
    block.push(0);
    block
}

pub fn spawn_suspended_cet_off(
    opts: &SpawnOptions,
    inherit_current_env: bool,
) -> Result<SuspendedChild> {
    let exe_w: Vec<u16> = std::ffi::OsStr::new(&opts.exe_path)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let cmd_w: Vec<u16> = std::ffi::OsStr::new(&opts.command_line)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let wd_w: Option<Vec<u16>> = opts.working_dir.as_ref().filter(|s| !s.is_empty()).map(|s| {
        std::ffi::OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    });
    let env_block = build_env_block(&opts.env_vars, inherit_current_env);

    let mut explicit_handles: Vec<HANDLE> = Vec::with_capacity(3);
    for h_opt in [opts.stdin_handle, opts.stdout_handle, opts.stderr_handle] {
        if let Some(h) = h_opt {
            if !h.is_invalid() && !h.0.is_null() && !explicit_handles.contains(&h) {
                explicit_handles.push(h);
            }
        }
    }
    let inherit_handles = !explicit_handles.is_empty();

    let base_flags = CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT;
    let attr_count: u32 = if inherit_handles { 2 } else { 1 };

    let mut attr_size = 0usize;
    unsafe {
        let _ = InitializeProcThreadAttributeList(
            LPPROC_THREAD_ATTRIBUTE_LIST::default(),
            attr_count,
            0,
            &mut attr_size,
        );
    }
    let mut pi = PROCESS_INFORMATION::default();
    let mut spawned = false;

    for policy1 in [POLICY1_CONTROL_FLOW_GUARD_ALWAYS_OFF, 0u64] {
        let mut attr_buf = vec![0u8; attr_size.max(128)];
        let attr_list = LPPROC_THREAD_ATTRIBUTE_LIST(attr_buf.as_mut_ptr() as *mut c_void);
        let mitigation_values: [u64; 2] = [policy1, POLICY2_CET_USER_SHADOW_STACKS_ALWAYS_OFF];

        let mut has_ext_attrs = unsafe {
            InitializeProcThreadAttributeList(attr_list, attr_count, 0, &mut attr_size).is_ok()
                && UpdateProcThreadAttribute(
                    attr_list,
                    0,
                    PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY as usize,
                    Some(mitigation_values.as_ptr() as *const c_void),
                    size_of::<[u64; 2]>(),
                    None,
                    None,
                )
                .is_ok()
        };
        if has_ext_attrs && inherit_handles {
            let hlist_ok = unsafe {
                UpdateProcThreadAttribute(
                    attr_list,
                    0,
                    ATTR_HANDLE_LIST,
                    Some(explicit_handles.as_ptr() as *const c_void),
                    explicit_handles.len() * size_of::<HANDLE>(),
                    None,
                    None,
                )
                .is_ok()
            };
            if !hlist_ok {
                has_ext_attrs = false;
            }
        }

        if has_ext_attrs {
            let mut cmd_try = cmd_w.clone();
            let mut si_ex = STARTUPINFOEXW::default();
            si_ex.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
            si_ex.lpAttributeList = attr_list;
            if inherit_handles {
                si_ex.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
                si_ex.StartupInfo.hStdInput = opts.stdin_handle.unwrap_or_default();
                si_ex.StartupInfo.hStdOutput = opts.stdout_handle.unwrap_or_default();
                si_ex.StartupInfo.hStdError = opts.stderr_handle.unwrap_or_default();
            }
            let res = unsafe {
                CreateProcessW(
                    PCWSTR(exe_w.as_ptr()),
                    PWSTR(cmd_try.as_mut_ptr()),
                    None,
                    None,
                    inherit_handles,
                    PROCESS_CREATION_FLAGS(base_flags.0 | EXTENDED_STARTUPINFO_PRESENT.0),
                    Some(env_block.as_ptr() as *const c_void),
                    wd_w.as_ref().map(|w| PCWSTR(w.as_ptr())).unwrap_or(PCWSTR::null()),
                    &si_ex.StartupInfo,
                    &mut pi,
                )
            };
            unsafe {
                DeleteProcThreadAttributeList(attr_list);
            }
            if res.is_ok() {
                spawned = true;
                break;
            }
        }
    }

    if !spawned {
        let mut cmd_w2: Vec<u16> = std::ffi::OsStr::new(&opts.command_line)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let mut si = STARTUPINFOW::default();
        si.cb = size_of::<STARTUPINFOW>() as u32;
        if inherit_handles {
            si.dwFlags = STARTF_USESTDHANDLES;
            si.hStdInput = opts.stdin_handle.unwrap_or_default();
            si.hStdOutput = opts.stdout_handle.unwrap_or_default();
            si.hStdError = opts.stderr_handle.unwrap_or_default();
        }
        unsafe {
            CreateProcessW(
                PCWSTR(exe_w.as_ptr()),
                PWSTR(cmd_w2.as_mut_ptr()),
                None,
                None,
                inherit_handles,
                base_flags,
                Some(env_block.as_ptr() as *const c_void),
                wd_w.as_ref().map(|w| PCWSTR(w.as_ptr())).unwrap_or(PCWSTR::null()),
                &si,
                &mut pi,
            )
            .with_context(|| format!("CreateProcessW failed for {}", opts.exe_path))?;
        }
    }

    Ok(SuspendedChild {
        pid: pi.dwProcessId,
        main_tid: pi.dwThreadId,
        h_process: pi.hProcess,
        h_thread: pi.hThread,
        committed: false,
    })
}

fn build_entrypoint_wrapper(
    dll_path_va: u64,
    load_library_va: u64,
    proc_name_va: u64,
    get_proc_addr_va: u64,
    orig_entry_va: u64,
) -> Vec<u8> {
    let mut code = Vec::with_capacity(144);
    code.extend_from_slice(&[
        0x50,
        0x51,
        0x52,
        0x41, 0x50,
        0x41, 0x51,
        0x41, 0x52,
        0x41, 0x53,
        0x53,
        0x55,
        0x48, 0x89, 0xE5,
        0x48, 0x83, 0xE4, 0xF0,
        0x48, 0x83, 0xEC, 0x20,
    ]);

    code.extend_from_slice(&[0x48, 0xB9]);
    code.extend_from_slice(&dll_path_va.to_le_bytes());

    code.extend_from_slice(&[0x48, 0xB8]);
    code.extend_from_slice(&load_library_va.to_le_bytes());

    code.extend_from_slice(&[0xFF, 0xD0, 0x48, 0x85, 0xC0, 0x74, 0x00]);
    let jz_load_disp_idx = code.len() - 1;

    code.extend_from_slice(&[0x48, 0x89, 0xC1]);

    code.extend_from_slice(&[0x48, 0xBA]);
    code.extend_from_slice(&proc_name_va.to_le_bytes());

    code.extend_from_slice(&[0x48, 0xB8]);
    code.extend_from_slice(&get_proc_addr_va.to_le_bytes());

    code.extend_from_slice(&[0xFF, 0xD0, 0x48, 0x85, 0xC0, 0x74, 0x00]);
    let jz_proc_disp_idx = code.len() - 1;

    code.extend_from_slice(&[0xFF, 0xD0, 0x85, 0xC0, 0x75, 0x00]);
    let jnz_init_disp_idx = code.len() - 1;

    code.extend_from_slice(&[
        0x48, 0x89, 0xEC,
        0x5D,
        0x5B,
        0x41, 0x5B,
        0x41, 0x5A,
        0x41, 0x59,
        0x41, 0x58,
        0x5A,
        0x59,
        0x58,
        0xFF, 0x25, 0x00, 0x00, 0x00, 0x00,
    ]);
    code.extend_from_slice(&orig_entry_va.to_le_bytes());

    let fail_label_idx = code.len();
    code.extend_from_slice(&[0xB9, 0x62, 0x00, 0x00, 0x00, 0xCD, 0x29]);

    code[jz_load_disp_idx] = (fail_label_idx - (jz_load_disp_idx + 1)) as u8;
    code[jz_proc_disp_idx] = (fail_label_idx - (jz_proc_disp_idx + 1)) as u8;
    code[jnz_init_disp_idx] = (fail_label_idx - (jnz_init_disp_idx + 1)) as u8;
    code
}

pub fn wire_entrypoint_and_resume(
    child: &SuspendedChild,
    runtime_dll: &Path,
    export_name: &str,
) -> Result<()> {
    let k32_w: Vec<u16> = "kernel32.dll\0".encode_utf16().collect();
    let h_k32: HMODULE =
        unsafe { GetModuleHandleW(PCWSTR(k32_w.as_ptr())) }.context("GetModuleHandleW(kernel32)")?;
    let load_lib = unsafe { GetProcAddress(h_k32, PCSTR(b"LoadLibraryW\0".as_ptr())) }
        .ok_or_else(|| anyhow::anyhow!("missing LoadLibraryW"))? as usize as u64;
    let get_proc = unsafe { GetProcAddress(h_k32, PCSTR(b"GetProcAddress\0".as_ptr())) }
        .ok_or_else(|| anyhow::anyhow!("missing GetProcAddress"))? as usize as u64;

    let remote_data = virtual_alloc_in_range(
        child.h_process,
        RUNTIME_PRIVATE_BASE,
        RUNTIME_PRIVATE_END,
        0x10000,
        (MEM_RESERVE | MEM_COMMIT).0,
        PAGE_READWRITE.0,
        0x10000,
    );
    if remote_data.is_null() {
        bail!("VirtualAlloc2 data page in child failed");
    }

    let remote_exec = virtual_alloc_in_range(
        child.h_process,
        RUNTIME_PRIVATE_BASE,
        RUNTIME_PRIVATE_END,
        0x10000,
        (MEM_RESERVE | MEM_COMMIT).0,
        PAGE_EXECUTE_READWRITE.0,
        0x10000,
    );
    if remote_exec.is_null() {
        bail!("VirtualAlloc2 exec page in child failed");
    }

    let dll_w: Vec<u16> = runtime_dll
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let dll_bytes: Vec<u8> = dll_w.iter().flat_map(|w| w.to_le_bytes()).collect();

    let mut sym_bytes = export_name.as_bytes().to_vec();
    sym_bytes.push(0);

    let dll_va = remote_data as u64;
    let sym_va = dll_va + 1024;
    let exec_va = remote_exec as u64;

    let mut ctx = ntcr_sys::AlignedContext::zeroed();
    ctx.0.ContextFlags = CONTEXT_FLAGS(ntcr_sys::CONTEXT_ALL_AMD64);
    unsafe {
        GetThreadContext(child.h_thread, &mut ctx.0).context("GetThreadContext on suspended child")?;
    }
    let orig_entry = ctx.0.Rcx;
    if orig_entry == 0 {
        bail!("suspended child initial RCX entrypoint was null");
    }
    let stub = build_entrypoint_wrapper(dll_va, load_lib, sym_va, get_proc, orig_entry);

    unsafe {
        WriteProcessMemory(
            child.h_process,
            dll_va as usize as *const c_void,
            dll_bytes.as_ptr() as *const c_void,
            dll_bytes.len(),
            None,
        )?;
        WriteProcessMemory(
            child.h_process,
            sym_va as usize as *const c_void,
            sym_bytes.as_ptr() as *const c_void,
            sym_bytes.len(),
        None,
        )?;
        WriteProcessMemory(
            child.h_process,
            exec_va as usize as *const c_void,
            stub.as_ptr() as *const c_void,
            stub.len(),
            None,
        )?;

        ctx.0.Rcx = exec_va;
        SetThreadContext(child.h_thread, &ctx.0).context("SetThreadContext(Rcx)")?;
        let prev = ResumeThread(child.h_thread);
        if prev == u32::MAX {
            bail!("ResumeThread failed");
        }
    }

    Ok(())
}

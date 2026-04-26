use serde::{Deserialize, Serialize};
use std::alloc::{alloc, dealloc, Layout};
use std::env;
use std::ffi::c_void;
use std::fs;
use std::os::windows::ffi::OsStrExt;
use std::path::PathBuf;
use std::time::{Duration, Instant};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{
    CloseHandle, DuplicateHandle, DUPLICATE_SAME_ACCESS, HANDLE,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, SetFilePointerEx, WriteFile, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, FILE_CURRENT,
    FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_SHARE_READ, FILE_SHARE_WRITE,
};
use windows::Win32::System::Memory::{
    VirtualAlloc, VirtualProtect, MEM_COMMIT, MEM_RESERVE, PAGE_PROTECTION_FLAGS, PAGE_READONLY,
    PAGE_READWRITE,
};
use windows::Win32::System::Threading::GetCurrentProcess;

const LARGE_EXTENT_BYTES: usize = 256 * 1024;
const GRAPH_NODES: usize = 256;
const NODE_QWORDS: usize = 128;

#[derive(Debug, Serialize, Deserialize)]
pub struct RecursiveStepperReport {
    pub generations_completed: usize,
    pub distinct_pids: Vec<u32>,
    pub rolling_digest_hex: String,
    pub valloc_readonly_verified: bool,
    pub aliased_handle_offset: i64,
    pub aliased_stream_lines: usize,
}

fn hex_blake3(data: &[u8]) -> String {
    let h = blake3::hash(data);
    let mut s = String::with_capacity(64);
    for b in h.as_bytes() {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn expected_node_word(gen_idx: usize, node_idx: usize, word_idx: usize) -> u64 {
    let g = (gen_idx as u64).wrapping_add(1).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    let n = (node_idx as u64).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    let w = (word_idx as u64).wrapping_mul(0x94D0_49BB_1331_11EB);
    g ^ n.rotate_left(17) ^ w
}

fn main() -> anyhow::Result<()> {
    let dir = PathBuf::from(
        env::args()
            .nth(1)
            .ok_or_else(|| anyhow::anyhow!("missing work directory argument"))?,
    );
    let total_gens: usize = env::args()
        .nth(2)
        .and_then(|s| s.parse().ok())
        .unwrap_or(12);
    fs::create_dir_all(&dir)?;

    let mut seen_pids: Vec<u32> = vec![std::process::id()];

    let mut graph: Vec<Box<[u64; NODE_QWORDS]>> = Vec::with_capacity(GRAPH_NODES);
    for ni in 0..GRAPH_NODES {
        let mut arr = Box::new([0u64; NODE_QWORDS]);
        for wi in 0..NODE_QWORDS {
            arr[wi] = expected_node_word(0, ni, wi);
        }
        graph.push(arr);
    }

    let large_layout = Layout::from_size_align(LARGE_EXTENT_BYTES, 64).unwrap();
    let mut current_large = unsafe { alloc(large_layout) };
    assert!(!current_large.is_null());
    unsafe {
        std::ptr::write_bytes(current_large, 0xA0, LARGE_EXTENT_BYTES);
    }

    let valloc_ptr = unsafe {
        VirtualAlloc(None, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE) as *mut u64
    };
    assert!(!valloc_ptr.is_null());
    let valloc_slice = unsafe { std::slice::from_raw_parts_mut(valloc_ptr, 0x10000 / 8) };
    for (idx, slot) in valloc_slice.iter_mut().enumerate() {
        *slot = (idx as u64).wrapping_mul(0x517C_C1B7_2722_0A95) ^ 0xCAFE_BABE_DEAD_BEEFu64;
    }

    let stream_path = dir.join("aliased_stream.log");
    let stream_w: Vec<u16> = stream_path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let h_primary = unsafe {
        CreateFileW(
            PCWSTR(stream_w.as_ptr()),
            (FILE_GENERIC_READ | FILE_GENERIC_WRITE).0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            CREATE_ALWAYS,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )
    }?;
    let mut h_alias = HANDLE::default();
    unsafe {
        DuplicateHandle(
            GetCurrentProcess(),
            h_primary,
            GetCurrentProcess(),
            &mut h_alias,
            0,
            false,
            DUPLICATE_SAME_ACCESS,
        )?;
    }

    let line0 = format!("GEN=0 PID={}\n", seen_pids[0]);
    let mut written = 0u32;
    unsafe {
        WriteFile(h_primary, Some(line0.as_bytes()), Some(&mut written), None)?;
    }
    let mut expected_offset = line0.len() as i64;

    for gen_idx in 0..total_gens {
        if gen_idx == 2 {
            let mut old = PAGE_PROTECTION_FLAGS(0);
            unsafe {
                VirtualProtect(
                    valloc_ptr as *const c_void,
                    0x10000,
                    PAGE_READONLY,
                    &mut old,
                )?;
            }
        }

        let ready_file = dir.join(format!("gen_{gen_idx:02}.ready"));
        let go_file = dir.join(format!("gen_{gen_idx:02}.go"));
        fs::write(&ready_file, format!("{}\n", std::process::id()))?;

        let t0 = Instant::now();
        while !go_file.exists() {
            if t0.elapsed() > Duration::from_secs(30) {
                anyhow::bail!("timed out waiting for {}", go_file.display());
            }
            std::thread::sleep(Duration::from_millis(5));
        }

        let cur_pid = std::process::id();
        seen_pids.push(cur_pid);

        for (ni, node) in graph.iter().enumerate() {
            for (wi, &actual) in node.iter().enumerate() {
                let exp = expected_node_word(gen_idx, ni, wi);
                if actual != exp {
                    anyhow::bail!(
                        "heap node corruption at gen={gen_idx} node={ni} word={wi}: 0x{actual:x} != 0x{exp:x}"
                    );
                }
            }
        }

        let expected_fill = (0xA0u8).wrapping_add(gen_idx as u8);
        let large_slice =
            unsafe { std::slice::from_raw_parts(current_large, LARGE_EXTENT_BYTES) };
        if !large_slice.iter().all(|&b| b == expected_fill) {
            anyhow::bail!("large extent payload mismatch at gen={gen_idx}");
        }

        unsafe {
            dealloc(current_large, large_layout);
            current_large = alloc(large_layout);
            assert!(!current_large.is_null());
            std::ptr::write_bytes(
                current_large,
                (0xA0u8).wrapping_add((gen_idx + 1) as u8),
                LARGE_EXTENT_BYTES,
            );
        }

        for (ni, node) in graph.iter_mut().enumerate() {
            for (wi, slot) in node.iter_mut().enumerate() {
                *slot = expected_node_word(gen_idx + 1, ni, wi);
            }
        }

        let mut alias_pos_before = 0i64;
        unsafe {
            SetFilePointerEx(h_alias, 0, Some(&mut alias_pos_before), FILE_CURRENT)?;
        }
        if alias_pos_before != expected_offset {
            anyhow::bail!(
                "aliased handle seek offset mismatch at gen={gen_idx}: {alias_pos_before} != {expected_offset}"
            );
        }

        let next_line = format!("GEN={} PID={cur_pid}\n", gen_idx + 1);
        let mut w_count = 0u32;
        let use_handle = if gen_idx % 2 == 0 { h_alias } else { h_primary };
        let other_handle = if gen_idx % 2 == 0 { h_primary } else { h_alias };
        unsafe {
            WriteFile(use_handle, Some(next_line.as_bytes()), Some(&mut w_count), None)?;
        }
        expected_offset += next_line.len() as i64;

        let mut other_pos_after = 0i64;
        unsafe {
            SetFilePointerEx(other_handle, 0, Some(&mut other_pos_after), FILE_CURRENT)?;
        }
        if other_pos_after != expected_offset {
            anyhow::bail!(
                "shared FILE_OBJECT aliasing broken at gen={gen_idx}: {other_pos_after} != {expected_offset}"
            );
        }
    }

    let mut valloc_ok = true;
    for (idx, &val) in valloc_slice.iter().enumerate() {
        let exp = (idx as u64).wrapping_mul(0x517C_C1B7_2722_0A95) ^ 0xCAFE_BABE_DEAD_BEEFu64;
        if val != exp {
            valloc_ok = false;
            break;
        }
    }
    let mut mbi = windows::Win32::System::Memory::MEMORY_BASIC_INFORMATION::default();
    let q = unsafe {
        windows::Win32::System::Memory::VirtualQuery(
            Some(valloc_ptr as *const c_void),
            &mut mbi,
            std::mem::size_of::<windows::Win32::System::Memory::MEMORY_BASIC_INFORMATION>(),
        )
    };
    let readonly_enforced = q != 0 && mbi.Protect == PAGE_READONLY;

    unsafe {
        dealloc(current_large, large_layout);
        let _ = CloseHandle(h_alias);
        let _ = CloseHandle(h_primary);
    }

    let mut flat_bytes = Vec::with_capacity(GRAPH_NODES * NODE_QWORDS * 8);
    for node in &graph {
        for &w in node.iter() {
            flat_bytes.extend_from_slice(&w.to_le_bytes());
        }
    }
    let rolling_digest_hex = hex_blake3(&flat_bytes);
    let stream_txt = fs::read_to_string(&stream_path)?;
    let line_count = stream_txt.lines().count();

    let report = RecursiveStepperReport {
        generations_completed: total_gens,
        distinct_pids: seen_pids,
        rolling_digest_hex,
        valloc_readonly_verified: valloc_ok && readonly_enforced,
        aliased_handle_offset: expected_offset,
        aliased_stream_lines: line_count,
    };
    fs::write(
        dir.join("recursive_report.json"),
        serde_json::to_vec_pretty(&report)?,
    )?;
    Ok(())
}

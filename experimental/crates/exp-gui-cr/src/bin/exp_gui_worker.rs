use anyhow::{bail, Result};
use exp_common::{hex_encode, ChunkStore};
use exp_gui_cr::{
    canonical_translating_wndproc, create_studio_hierarchy, drain_pending_app_messages_canonical,
    pump_win32_messages_for, read_edit_selection, read_hwnd_text, register_studio_window_class,
    resurrection_stub_wndproc, set_global_studio_runtime, wide_null, with_studio_runtime,
    DestroyWindow, DibCanvasSurface, ForkBranchReady, GetWindowRect, GuiCheckpointManifest,
    GuiHandleVirtualizer, InvalidateRect, IsWindow, KillTimer, LiveStudioRuntime, PostMessageW,
    RectRaw, ResurrectedWindowReport, SendMessageW, SetTimer, SetWindowLongPtrW, SetWindowPos,
    SetWindowTextW, ShowWindow, UpdateWindow, VectorStrokeCmd, CANONICAL_BUTTON_HWND,
    CANONICAL_EDIT_HWND, CANONICAL_ROOT_HWND, CANVAS_BYTE_LEN, CANVAS_HEIGHT, CANVAS_WIDTH,
    EM_SETSEL_RAW, GWLP_WNDPROC_INDEX, SWP_NOZORDER_NOACTIVATE, SW_SHOWNOACTIVATE_RAW,
    TIMER_ID_PULSE, WM_APP_FORK_MUTATE, WM_APP_STROKE,
};
use std::fs;
use std::path::PathBuf;
use std::ptr::null;
use std::time::{Duration, Instant};

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        bail!("usage: exp-gui-worker <mode> ...");
    }

    match args[1].as_str() {
        "live-create-and-ckpt" => {
            let store_dir = PathBuf::from(&args[2]);
            let manifest_out = PathBuf::from(&args[3]);
            let ready_out = PathBuf::from(&args[4]);

            let cls = format!("WinCRExpStudio_{}", std::process::id());
            let h_inst = register_studio_window_class(&cls, canonical_translating_wndproc)?;
            let title = "WinCR Live Vector Studio";
            let (root, edit, btn) =
                create_studio_hierarchy(&cls, h_inst, title, 90, 90, 368, 305)?;

            let bg_color = 0x0024_1C18u32;
            let surface = DibCanvasSurface::create()?;
            surface.clear_solid(bg_color);

            let mut virt = GuiHandleVirtualizer::default();
            virt.bind(CANONICAL_ROOT_HWND, root);
            virt.bind(CANONICAL_EDIT_HWND, edit);
            virt.bind(CANONICAL_BUTTON_HWND, btn);

            set_global_studio_runtime(Some(LiveStudioRuntime {
                virt,
                surface,
                root_canonical: CANONICAL_ROOT_HWND,
                edit_canonical: CANONICAL_EDIT_HWND,
                button_canonical: CANONICAL_BUTTON_HWND,
                bg_color,
                strokes: Vec::new(),
                timer_ticks: 0,
                timer_interval_ms: 15,
                timer_active: true,
            }));

            unsafe {
                let _ = ShowWindow(root, SW_SHOWNOACTIVATE_RAW);
                let _ = UpdateWindow(root);
                let edit_w = wide_null("WinCR Stateful Studio :: Frame 42");
                let _ = SetWindowTextW(edit, edit_w.as_ptr());
                let _ = SendMessageW(edit, EM_SETSEL_RAW, 6, 21);
                if SetTimer(root, TIMER_ID_PULSE, 15, null()) == 0 {
                    bail!("SetTimer failed");
                }
            }

            let initial_strokes = [
                VectorStrokeCmd {
                    x0: 18,
                    y0: 22,
                    x1: 180,
                    y1: 95,
                    color_rgb: 0x00F0_A830,
                    thickness: 3,
                },
                VectorStrokeCmd {
                    x0: 45,
                    y0: 150,
                    x1: 270,
                    y1: 40,
                    color_rgb: 0x0078_E050,
                    thickness: 2,
                },
                VectorStrokeCmd {
                    x0: 120,
                    y0: 30,
                    x1: 295,
                    y1: 175,
                    color_rgb: 0x00D8_60E8,
                    thickness: 4,
                },
            ];
            for st in &initial_strokes {
                unsafe {
                    if PostMessageW(root, WM_APP_STROKE, st.pack_wparam(), st.pack_lparam()) == 0 {
                        bail!("PostMessageW(WM_APP_STROKE) failed");
                    }
                }
            }

            pump_win32_messages_for(Duration::from_millis(90));

            let pending_strokes = [
                VectorStrokeCmd {
                    x0: 14,
                    y0: 180,
                    x1: 300,
                    y1: 180,
                    color_rgb: 0x00FF_FF40,
                    thickness: 3,
                },
                VectorStrokeCmd {
                    x0: 160,
                    y0: 12,
                    x1: 160,
                    y1: 190,
                    color_rgb: 0x0050_FF90,
                    thickness: 2,
                },
            ];
            for pst in &pending_strokes {
                unsafe {
                    if PostMessageW(root, WM_APP_STROKE, pst.pack_wparam(), pst.pack_lparam()) == 0
                    {
                        bail!("PostMessageW(queued pending stroke) failed");
                    }
                }
            }

            let store = ChunkStore::open(&store_dir)?;
            let manifest = with_studio_runtime(|rt| {
                let queued = drain_pending_app_messages_canonical(&rt.virt);
                if queued.len() != pending_strokes.len() {
                    bail!(
                        "expected {} pending queued WM_APP messages, captured {}",
                        pending_strokes.len(),
                        queued.len()
                    );
                }
                if rt.timer_ticks < 2 {
                    bail!("expected >= 2 live WM_TIMER ticks before checkpoint, got {}", rt.timer_ticks);
                }
                let mut wrect = RectRaw::default();
                unsafe {
                    if GetWindowRect(root, &mut wrect) == 0 {
                        bail!("GetWindowRect failed");
                    }
                }
                let wtitle = read_hwnd_text(root);
                let etext = read_hwnd_text(edit);
                let (sel_s, sel_e) = read_edit_selection(edit);
                let dib_pixels = rt.surface.extract_pixels_getdibits()?;
                let dib_digest = *blake3::hash(&dib_pixels).as_bytes();
                let (dib_chunks, _, _) = store.put_slice_dedup(&dib_pixels, None)?;

                Ok(GuiCheckpointManifest {
                    source_pid: std::process::id(),
                    source_real_root_hwnd: root as u64,
                    source_real_edit_hwnd: edit as u64,
                    source_real_button_hwnd: btn as u64,
                    root_canonical_hwnd: rt.root_canonical,
                    edit_canonical_hwnd: rt.edit_canonical,
                    button_canonical_hwnd: rt.button_canonical,
                    window_rect: wrect,
                    window_title: wtitle,
                    edit_text: etext,
                    edit_sel_start: sel_s,
                    edit_sel_end: sel_e,
                    timer_active: rt.timer_active,
                    timer_interval_ms: rt.timer_interval_ms,
                    timer_ticks_accumulated: rt.timer_ticks,
                    background_color: rt.bg_color,
                    stroke_history: rt.strokes.clone(),
                    pending_queued_messages: queued,
                    dib_width: CANVAS_WIDTH,
                    dib_height: CANVAS_HEIGHT,
                    dib_blake3: dib_digest,
                    dib_chunks,
                })
            })?;

            fs::write(&manifest_out, serde_json::to_vec_pretty(&manifest)?)?;
            fs::write(&ready_out, b"READY")?;

            loop {
                std::thread::sleep(Duration::from_secs(1));
            }
        }
        "resurrect-verify" => {
            let store_dir = PathBuf::from(&args[2]);
            let manifest_path = PathBuf::from(&args[3]);
            let report_out = PathBuf::from(&args[4]);

            let store = ChunkStore::open(&store_dir)?;
            let manifest: GuiCheckpointManifest =
                serde_json::from_slice(&fs::read(&manifest_path)?)?;
            let saved_pixels =
                store.materialize_verified(&manifest.dib_chunks, CANVAS_BYTE_LEN)?;

            let cls = format!("WinCRExpResurrect_{}", std::process::id());
            let h_inst = register_studio_window_class(&cls, resurrection_stub_wndproc)?;
            let w = manifest.window_rect.right - manifest.window_rect.left;
            let h = manifest.window_rect.bottom - manifest.window_rect.top;
            let (root, edit, btn) = create_studio_hierarchy(
                &cls,
                h_inst,
                &manifest.window_title,
                manifest.window_rect.left,
                manifest.window_rect.top,
                w,
                h,
            )?;

            let surface = DibCanvasSurface::create()?;
            surface.write_raw_pixels(&saved_pixels)?;

            let mut virt = GuiHandleVirtualizer::default();
            virt.bind(manifest.root_canonical_hwnd, root);
            virt.bind(manifest.edit_canonical_hwnd, edit);
            virt.bind(manifest.button_canonical_hwnd, btn);

            unsafe {
                let _ = SetWindowPos(
                    root,
                    0,
                    manifest.window_rect.left,
                    manifest.window_rect.top,
                    w,
                    h,
                    SWP_NOZORDER_NOACTIVATE,
                );
                let ew = wide_null(&manifest.edit_text);
                let _ = SetWindowTextW(edit, ew.as_ptr());
                let _ = SendMessageW(
                    edit,
                    EM_SETSEL_RAW,
                    manifest.edit_sel_start as usize,
                    manifest.edit_sel_end as isize,
                );
            }

            let immediate_pixels = surface.extract_pixels_getdibits()?;
            let immediate_hex = hex_encode(blake3::hash(&immediate_pixels).as_bytes());

            set_global_studio_runtime(Some(LiveStudioRuntime {
                virt,
                surface,
                root_canonical: manifest.root_canonical_hwnd,
                edit_canonical: manifest.edit_canonical_hwnd,
                button_canonical: manifest.button_canonical_hwnd,
                bg_color: manifest.background_color,
                strokes: manifest.stroke_history.clone(),
                timer_ticks: manifest.timer_ticks_accumulated,
                timer_interval_ms: manifest.timer_interval_ms,
                timer_active: manifest.timer_active,
            }));

            unsafe {
                let _ = SetWindowLongPtrW(
                    root,
                    GWLP_WNDPROC_INDEX,
                    canonical_translating_wndproc as *const () as usize as isize,
                );
                let _ = ShowWindow(root, SW_SHOWNOACTIVATE_RAW);
                let _ = InvalidateRect(root, null(), 0);
                let _ = UpdateWindow(root);
                if manifest.timer_active {
                    let _ = SetTimer(root, TIMER_ID_PULSE, manifest.timer_interval_ms, null());
                }
            }

            with_studio_runtime(|rt| {
                for qm in &manifest.pending_queued_messages {
                    if let Some(target_real) = rt.virt.resolve_real(qm.target_canonical_hwnd) {
                        unsafe {
                            if PostMessageW(
                                target_real,
                                qm.message,
                                qm.w_param as usize,
                                qm.l_param as isize,
                            ) == 0
                            {
                                bail!("failed re-posting pending Win32 message");
                            }
                        }
                    }
                }
                Ok(())
            })?;

            let ticks_before = manifest.timer_ticks_accumulated;
            pump_win32_messages_for(Duration::from_millis(85));

            let report = with_studio_runtime(|rt| {
                let post_pixels = rt.surface.extract_pixels_getdibits()?;
                let post_hex = hex_encode(blake3::hash(&post_pixels).as_bytes());
                let mut rrect = RectRaw::default();
                unsafe {
                    let _ = GetWindowRect(root, &mut rrect);
                }
                Ok(ResurrectedWindowReport {
                    pid: std::process::id(),
                    real_root_hwnd: root as u64,
                    real_edit_hwnd: edit as u64,
                    real_button_hwnd: btn as u64,
                    canonical_root_hwnd: rt.root_canonical,
                    window_is_live: unsafe { IsWindow(root) != 0 },
                    immediate_dib_blake3_hex: immediate_hex,
                    post_queue_replay_dib_blake3_hex: post_hex,
                    restored_window_rect: rrect,
                    restored_title: read_hwnd_text(root),
                    restored_edit_text: read_hwnd_text(edit),
                    restored_edit_selection: read_edit_selection(edit),
                    timer_ticks_before_pump: ticks_before,
                    timer_ticks_after_pump: rt.timer_ticks,
                    stroke_count_after_queue_replay: rt.strokes.len(),
                })
            })?;

            unsafe {
                let _ = KillTimer(root, TIMER_ID_PULSE);
                let _ = DestroyWindow(root);
            }
            set_global_studio_runtime(None);
            fs::write(&report_out, serde_json::to_vec_pretty(&report)?)?;
            Ok(())
        }
        "fork-branch" => {
            let branch_id: u32 = args[2].parse()?;
            let store_dir = PathBuf::from(&args[3]);
            let manifest_path = PathBuf::from(&args[4]);
            let report_out = PathBuf::from(&args[5]);
            let release_file = PathBuf::from(&args[6]);

            let store = ChunkStore::open(&store_dir)?;
            let manifest: GuiCheckpointManifest =
                serde_json::from_slice(&fs::read(&manifest_path)?)?;
            let saved_pixels =
                store.materialize_verified(&manifest.dib_chunks, CANVAS_BYTE_LEN)?;

            let cls = format!("WinCRExpFork_{}_{}", branch_id, std::process::id());
            let h_inst = register_studio_window_class(&cls, resurrection_stub_wndproc)?;
            let w = manifest.window_rect.right - manifest.window_rect.left;
            let h = manifest.window_rect.bottom - manifest.window_rect.top;
            let tiled_x = 40 + (branch_id as i32) * 350;
            let tiled_y = 70;
            let fork_title = format!("{} [Fork #{}]", manifest.window_title, branch_id);

            let (root, edit, btn) =
                create_studio_hierarchy(&cls, h_inst, &fork_title, tiled_x, tiled_y, w, h)?;

            let surface = DibCanvasSurface::create()?;
            surface.write_raw_pixels(&saved_pixels)?;
            let pre_div_pixels = surface.extract_pixels_getdibits()?;
            let pre_div_hex = hex_encode(blake3::hash(&pre_div_pixels).as_bytes());

            let mut virt = GuiHandleVirtualizer::default();
            virt.bind(manifest.root_canonical_hwnd, root);
            virt.bind(manifest.edit_canonical_hwnd, edit);
            virt.bind(manifest.button_canonical_hwnd, btn);

            unsafe {
                let ew = wide_null(&manifest.edit_text);
                let _ = SetWindowTextW(edit, ew.as_ptr());
                let _ = SendMessageW(
                    edit,
                    EM_SETSEL_RAW,
                    manifest.edit_sel_start as usize,
                    manifest.edit_sel_end as isize,
                );
            }

            set_global_studio_runtime(Some(LiveStudioRuntime {
                virt,
                surface,
                root_canonical: manifest.root_canonical_hwnd,
                edit_canonical: manifest.edit_canonical_hwnd,
                button_canonical: manifest.button_canonical_hwnd,
                bg_color: manifest.background_color,
                strokes: manifest.stroke_history.clone(),
                timer_ticks: manifest.timer_ticks_accumulated,
                timer_interval_ms: manifest.timer_interval_ms,
                timer_active: manifest.timer_active,
            }));

            unsafe {
                let _ = SetWindowLongPtrW(
                    root,
                    GWLP_WNDPROC_INDEX,
                    canonical_translating_wndproc as *const () as usize as isize,
                );
                let _ = ShowWindow(root, SW_SHOWNOACTIVATE_RAW);
                let _ = UpdateWindow(root);
                if manifest.timer_active {
                    let _ = SetTimer(root, TIMER_ID_PULSE, manifest.timer_interval_ms, null());
                }
            }

            with_studio_runtime(|rt| {
                for qm in &manifest.pending_queued_messages {
                    if let Some(target_real) = rt.virt.resolve_real(qm.target_canonical_hwnd) {
                        unsafe {
                            let _ = PostMessageW(
                                target_real,
                                qm.message,
                                qm.w_param as usize,
                                qm.l_param as isize,
                            );
                        }
                    }
                }
                Ok(())
            })?;

            unsafe {
                if PostMessageW(root, WM_APP_FORK_MUTATE, branch_id as usize, 0) == 0 {
                    bail!("PostMessageW(WM_APP_FORK_MUTATE) failed");
                }
            }

            pump_win32_messages_for(Duration::from_millis(60));

            let ready = with_studio_runtime(|rt| {
                let post_pixels = rt.surface.extract_pixels_getdibits()?;
                let post_hex = hex_encode(blake3::hash(&post_pixels).as_bytes());
                Ok(ForkBranchReady {
                    branch_id,
                    pid: std::process::id(),
                    real_root_hwnd: root as u64,
                    pre_divergence_dib_blake3_hex: pre_div_hex,
                    post_divergence_dib_blake3_hex: post_hex,
                    edit_text: read_hwnd_text(edit),
                    stroke_count: rt.strokes.len(),
                })
            })?;

            let tmp = report_out.with_extension("tmp");
            fs::write(&tmp, serde_json::to_vec_pretty(&ready)?)?;
            fs::rename(&tmp, &report_out)?;

            let wait_start = Instant::now();
            while !release_file.exists() && wait_start.elapsed() < Duration::from_secs(15) {
                pump_win32_messages_for(Duration::from_millis(15));
            }

            unsafe {
                let _ = KillTimer(root, TIMER_ID_PULSE);
                let _ = DestroyWindow(root);
            }
            set_global_studio_runtime(None);
            Ok(())
        }
        other => bail!("unknown exp-gui-worker mode: {other}"),
    }
}

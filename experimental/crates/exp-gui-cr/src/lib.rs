use anyhow::{bail, Context, Result};
use exp_common::{
    hex_encode, terminate_and_confirm_dead, CapabilityReceipt, ChunkRef, ChunkStore,
    FidelityStatus,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::ffi::c_void;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::ptr::{copy_nonoverlapping, null, null_mut};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use windows::Win32::Foundation::CloseHandle;
use windows::Win32::System::Threading::{OpenProcess, PROCESS_ALL_ACCESS};

pub const CANVAS_WIDTH: i32 = 320;
pub const CANVAS_HEIGHT: i32 = 200;
pub const CANVAS_BYTE_LEN: usize = (CANVAS_WIDTH as usize) * (CANVAS_HEIGHT as usize) * 4;

pub const CANONICAL_ROOT_HWND: u64 = 0x00C0_0001;
pub const CANONICAL_EDIT_HWND: u64 = 0x00C0_0002;
pub const CANONICAL_BUTTON_HWND: u64 = 0x00C0_0003;

pub const TIMER_ID_PULSE: usize = 0x7701;
pub const WM_CREATE_RAW: u32 = 0x0001;
pub const WM_DESTROY_RAW: u32 = 0x0002;
pub const WM_PAINT_RAW: u32 = 0x000F;
pub const WM_CLOSE_RAW: u32 = 0x0010;
pub const WM_TIMER_RAW: u32 = 0x0113;
pub const WM_COMMAND_RAW: u32 = 0x0111;
pub const WM_APP_STROKE: u32 = 0x8000 + 10;
pub const WM_APP_UNDO: u32 = 0x8000 + 11;
pub const WM_APP_FORK_MUTATE: u32 = 0x8000 + 12;

pub const EM_GETSEL_RAW: u32 = 0x00B0;
pub const EM_SETSEL_RAW: u32 = 0x00B1;

pub const WS_OVERLAPPEDWINDOW_RAW: u32 = 0x00CF_0000;
pub const WS_CHILD_RAW: u32 = 0x4000_0000;
pub const WS_VISIBLE_RAW: u32 = 0x1000_0000;
pub const WS_BORDER_RAW: u32 = 0x0080_0000;
pub const ES_AUTOHSCROLL_RAW: u32 = 0x0080;
pub const BS_PUSHBUTTON_RAW: u32 = 0x0000;

pub const SW_SHOWNOACTIVATE_RAW: i32 = 4;
pub const SWP_NOZORDER_NOACTIVATE: u32 = 0x0004 | 0x0010;
pub const PM_REMOVE_RAW: u32 = 0x0001;
pub const GWLP_WNDPROC_INDEX: i32 = -4;
pub const PS_SOLID_RAW: i32 = 0;
pub const SRCCOPY_RAW: u32 = 0x00CC_0020;

pub type WndProcFn = unsafe extern "system" fn(usize, u32, usize, isize) -> isize;

#[repr(C)]
pub struct WndClassExW {
    pub cb_size: u32,
    pub style: u32,
    pub lpfn_wnd_proc: Option<WndProcFn>,
    pub cb_cls_extra: i32,
    pub cb_wnd_extra: i32,
    pub h_instance: usize,
    pub h_icon: usize,
    pub h_cursor: usize,
    pub h_br_background: usize,
    pub lpsz_menu_name: *const u16,
    pub lpsz_class_name: *const u16,
    pub h_icon_sm: usize,
}

const _: () = assert!(std::mem::size_of::<WndClassExW>() == 80);

#[repr(C)]
#[derive(Clone, Copy, Default, Debug, Serialize, Deserialize)]
pub struct PointRaw {
    pub x: i32,
    pub y: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Default, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RectRaw {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct MsgRaw {
    pub hwnd: usize,
    pub message: u32,
    pub w_param: usize,
    pub l_param: isize,
    pub time: u32,
    pub pt: PointRaw,
}

const _: () = assert!(std::mem::size_of::<MsgRaw>() == 48);

#[repr(C)]
pub struct PaintStructRaw {
    pub hdc: usize,
    pub f_erase: i32,
    pub rc_paint: RectRaw,
    pub f_restore: i32,
    pub f_inc_update: i32,
    pub rgb_reserved: [u8; 32],
}

const _: () = assert!(std::mem::size_of::<PaintStructRaw>() == 72);

#[repr(C)]
#[derive(Clone, Copy)]
pub struct BitmapInfoHeaderRaw {
    pub bi_size: u32,
    pub bi_width: i32,
    pub bi_height: i32,
    pub bi_planes: u16,
    pub bi_bit_count: u16,
    pub bi_compression: u32,
    pub bi_size_image: u32,
    pub bi_x_pels_per_meter: i32,
    pub bi_y_pels_per_meter: i32,
    pub bi_clr_used: u32,
    pub bi_clr_important: u32,
}

const _: () = assert!(std::mem::size_of::<BitmapInfoHeaderRaw>() == 40);

#[repr(C)]
#[derive(Clone, Copy)]
pub struct BitmapInfoRaw {
    pub bmi_header: BitmapInfoHeaderRaw,
    pub bmi_colors: [u32; 1],
}

#[link(name = "kernel32")]
extern "system" {
    fn GetModuleHandleW(lp_module_name: *const u16) -> usize;
}

#[link(name = "user32")]
extern "system" {
    pub fn RegisterClassExW(lpwcx: *const WndClassExW) -> u16;
    pub fn CreateWindowExW(
        dw_ex_style: u32,
        lp_class_name: *const u16,
        lp_window_name: *const u16,
        dw_style: u32,
        x: i32,
        y: i32,
        n_width: i32,
        n_height: i32,
        h_wnd_parent: usize,
        h_menu: usize,
        h_instance: usize,
        lp_param: *const c_void,
    ) -> usize;
    pub fn DestroyWindow(h_wnd: usize) -> i32;
    pub fn IsWindow(h_wnd: usize) -> i32;
    pub fn ShowWindow(h_wnd: usize, n_cmd_show: i32) -> i32;
    pub fn UpdateWindow(h_wnd: usize) -> i32;
    pub fn InvalidateRect(h_wnd: usize, lp_rect: *const RectRaw, b_erase: i32) -> i32;
    pub fn GetWindowRect(h_wnd: usize, lp_rect: *mut RectRaw) -> i32;
    pub fn SetWindowPos(
        h_wnd: usize,
        h_wnd_insert_after: usize,
        x: i32,
        y: i32,
        cx: i32,
        cy: i32,
        u_flags: u32,
    ) -> i32;
    pub fn SetWindowTextW(h_wnd: usize, lp_string: *const u16) -> i32;
    pub fn GetWindowTextLengthW(h_wnd: usize) -> i32;
    pub fn GetWindowTextW(h_wnd: usize, lp_string: *mut u16, n_max_count: i32) -> i32;
    pub fn SendMessageW(h_wnd: usize, msg: u32, w_param: usize, l_param: isize) -> isize;
    pub fn PostMessageW(h_wnd: usize, msg: u32, w_param: usize, l_param: isize) -> i32;
    pub fn PeekMessageW(
        lp_msg: *mut MsgRaw,
        h_wnd: usize,
        w_msg_filter_min: u32,
        w_msg_filter_max: u32,
        w_remove_msg: u32,
    ) -> i32;
    pub fn TranslateMessage(lp_msg: *const MsgRaw) -> i32;
    pub fn DispatchMessageW(lp_msg: *const MsgRaw) -> isize;
    pub fn DefWindowProcW(h_wnd: usize, msg: u32, w_param: usize, l_param: isize) -> isize;
    pub fn SetWindowLongPtrW(h_wnd: usize, n_index: i32, dw_new_long: isize) -> isize;
    pub fn SetTimer(
        h_wnd: usize,
        n_id_event: usize,
        u_elapse: u32,
        lp_timer_func: *const c_void,
    ) -> usize;
    pub fn KillTimer(h_wnd: usize, u_id_event: usize) -> i32;
    pub fn BeginPaint(h_wnd: usize, lp_paint: *mut PaintStructRaw) -> usize;
    pub fn EndPaint(h_wnd: usize, lp_paint: *const PaintStructRaw) -> i32;
    pub fn GetDC(h_wnd: usize) -> usize;
    pub fn ReleaseDC(h_wnd: usize, h_dc: usize) -> i32;
}

#[link(name = "gdi32")]
extern "system" {
    pub fn CreateCompatibleDC(hdc: usize) -> usize;
    pub fn DeleteDC(hdc: usize) -> i32;
    pub fn CreateDIBSection(
        hdc: usize,
        pbmi: *const BitmapInfoRaw,
        usage: u32,
        ppv_bits: *mut *mut u8,
        h_section: usize,
        offset: u32,
    ) -> usize;
    pub fn GetDIBits(
        hdc: usize,
        hbm: usize,
        start: u32,
        c_lines: u32,
        lpv_bits: *mut u8,
        lpbmi: *mut BitmapInfoRaw,
        usage: u32,
    ) -> i32;
    pub fn SelectObject(hdc: usize, h: usize) -> usize;
    pub fn DeleteObject(ho: usize) -> i32;
    pub fn CreateSolidBrush(color: u32) -> usize;
    pub fn CreatePen(i_style: i32, c_width: i32, color: u32) -> usize;
    pub fn Rectangle(hdc: usize, left: i32, top: i32, right: i32, bottom: i32) -> i32;
    pub fn MoveToEx(hdc: usize, x: i32, y: i32, lppt: *mut PointRaw) -> i32;
    pub fn LineTo(hdc: usize, x: i32, y: i32) -> i32;
    pub fn BitBlt(
        hdc: usize,
        x: i32,
        y: i32,
        cx: i32,
        cy: i32,
        hdc_src: usize,
        x1: i32,
        y1: i32,
        rop: u32,
    ) -> i32;
    pub fn GdiFlush() -> i32;
}

#[link(name = "user32")]
extern "system" {
    pub fn FillRect(hdc: usize, lprc: *const RectRaw, hbr: usize) -> i32;
}

pub fn wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub fn read_hwnd_text(hwnd: usize) -> String {
    unsafe {
        let len = GetWindowTextLengthW(hwnd);
        if len <= 0 {
            return String::new();
        }
        let mut buf = vec![0u16; (len as usize) + 2];
        let got = GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32);
        if got <= 0 {
            return String::new();
        }
        String::from_utf16_lossy(&buf[..(got as usize)])
    }
}

pub fn read_edit_selection(edit_hwnd: usize) -> (u32, u32) {
    let mut sel_start = 0u32;
    let mut sel_end = 0u32;
    unsafe {
        let _ = SendMessageW(
            edit_hwnd,
            EM_GETSEL_RAW,
            &mut sel_start as *mut u32 as usize,
            &mut sel_end as *mut u32 as isize,
        );
    }
    (sel_start, sel_end)
}

#[derive(Default)]
pub struct GuiHandleVirtualizer {
    canonical_to_real: HashMap<u64, usize>,
    real_to_canonical: HashMap<usize, u64>,
}

impl GuiHandleVirtualizer {
    pub fn bind(&mut self, canonical: u64, real_hwnd: usize) {
        if let Some(old_real) = self.canonical_to_real.insert(canonical, real_hwnd) {
            self.real_to_canonical.remove(&old_real);
        }
        self.real_to_canonical.insert(real_hwnd, canonical);
    }

    pub fn resolve_real(&self, canonical: u64) -> Option<usize> {
        self.canonical_to_real.get(&canonical).copied()
    }

    pub fn resolve_canonical(&self, real_hwnd: usize) -> Option<u64> {
        self.real_to_canonical.get(&real_hwnd).copied()
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct VectorStrokeCmd {
    pub x0: i32,
    pub y0: i32,
    pub x1: i32,
    pub y1: i32,
    pub color_rgb: u32,
    pub thickness: i32,
}

impl VectorStrokeCmd {
    pub fn pack_wparam(&self) -> usize {
        let ux0 = (self.x0.clamp(0, 0xFFFF) as usize) & 0xFFFF;
        let uy0 = (self.y0.clamp(0, 0xFFFF) as usize) & 0xFFFF;
        let ux1 = (self.x1.clamp(0, 0xFFFF) as usize) & 0xFFFF;
        let uy1 = (self.y1.clamp(0, 0xFFFF) as usize) & 0xFFFF;
        ux0 | (uy0 << 16) | (ux1 << 32) | (uy1 << 48)
    }

    pub fn pack_lparam(&self) -> isize {
        let col = (self.color_rgb as usize) & 0x00FF_FFFF;
        let th = ((self.thickness.clamp(1, 31) as usize) & 0xFF) << 24;
        (col | th) as isize
    }

    pub fn unpack(w_param: usize, l_param: isize) -> Self {
        let lp = l_param as usize;
        Self {
            x0: (w_param & 0xFFFF) as i32,
            y0: ((w_param >> 16) & 0xFFFF) as i32,
            x1: ((w_param >> 32) & 0xFFFF) as i32,
            y1: ((w_param >> 48) & 0xFFFF) as i32,
            color_rgb: (lp & 0x00FF_FFFF) as u32,
            thickness: (((lp >> 24) & 0xFF).max(1)) as i32,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueuedCanonicalMessage {
    pub target_canonical_hwnd: u64,
    pub message: u32,
    pub w_param: u64,
    pub l_param: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuiCheckpointManifest {
    pub source_pid: u32,
    pub source_real_root_hwnd: u64,
    pub source_real_edit_hwnd: u64,
    pub source_real_button_hwnd: u64,
    pub root_canonical_hwnd: u64,
    pub edit_canonical_hwnd: u64,
    pub button_canonical_hwnd: u64,
    pub window_rect: RectRaw,
    pub window_title: String,
    pub edit_text: String,
    pub edit_sel_start: u32,
    pub edit_sel_end: u32,
    pub timer_active: bool,
    pub timer_interval_ms: u32,
    pub timer_ticks_accumulated: u64,
    pub background_color: u32,
    pub stroke_history: Vec<VectorStrokeCmd>,
    pub pending_queued_messages: Vec<QueuedCanonicalMessage>,
    pub dib_width: i32,
    pub dib_height: i32,
    pub dib_blake3: [u8; 32],
    pub dib_chunks: Vec<ChunkRef>,
}

pub struct DibCanvasSurface {
    pub mem_dc: usize,
    pub h_bitmap: usize,
    pub old_bitmap: usize,
    pub bits_ptr: *mut u8,
}

impl DibCanvasSurface {
    pub fn create() -> Result<Self> {
        unsafe {
            let screen_dc = GetDC(0);
            let mem_dc = CreateCompatibleDC(screen_dc);
            let _ = ReleaseDC(0, screen_dc);
            if mem_dc == 0 {
                bail!("CreateCompatibleDC failed");
            }
            let bmi = Self::top_down_bmi();
            let mut bits: *mut u8 = null_mut();
            let h_bmp = CreateDIBSection(mem_dc, &bmi, 0, &mut bits, 0, 0);
            if h_bmp == 0 || bits.is_null() {
                let _ = DeleteDC(mem_dc);
                bail!("CreateDIBSection failed");
            }
            let old = SelectObject(mem_dc, h_bmp);
            Ok(Self {
                mem_dc,
                h_bitmap: h_bmp,
                old_bitmap: old,
                bits_ptr: bits,
            })
        }
    }

    fn top_down_bmi() -> BitmapInfoRaw {
        BitmapInfoRaw {
            bmi_header: BitmapInfoHeaderRaw {
                bi_size: std::mem::size_of::<BitmapInfoHeaderRaw>() as u32,
                bi_width: CANVAS_WIDTH,
                bi_height: -CANVAS_HEIGHT,
                bi_planes: 1,
                bi_bit_count: 32,
                bi_compression: 0,
                bi_size_image: CANVAS_BYTE_LEN as u32,
                bi_x_pels_per_meter: 0,
                bi_y_pels_per_meter: 0,
                bi_clr_used: 0,
                bi_clr_important: 0,
            },
            bmi_colors: [0],
        }
    }

    pub fn clear_solid(&self, color_rgb: u32) {
        unsafe {
            let rc = RectRaw {
                left: 0,
                top: 0,
                right: CANVAS_WIDTH,
                bottom: CANVAS_HEIGHT,
            };
            let br = CreateSolidBrush(color_rgb);
            let _ = FillRect(self.mem_dc, &rc, br);
            let _ = DeleteObject(br);
            let _ = GdiFlush();
        }
    }

    pub fn draw_stroke(&self, cmd: &VectorStrokeCmd) {
        unsafe {
            let pen = CreatePen(PS_SOLID_RAW, cmd.thickness, cmd.color_rgb);
            let br = CreateSolidBrush(cmd.color_rgb);
            let old_pen = SelectObject(self.mem_dc, pen);
            let old_br = SelectObject(self.mem_dc, br);
            let _ = Rectangle(
                self.mem_dc,
                cmd.x0.min(cmd.x1),
                cmd.y0.min(cmd.y1),
                (cmd.x0.min(cmd.x1) + 14).min(CANVAS_WIDTH - 1),
                (cmd.y0.min(cmd.y1) + 14).min(CANVAS_HEIGHT - 1),
            );
            let _ = MoveToEx(self.mem_dc, cmd.x0, cmd.y0, null_mut());
            let _ = LineTo(self.mem_dc, cmd.x1, cmd.y1);
            let _ = SelectObject(self.mem_dc, old_br);
            let _ = SelectObject(self.mem_dc, old_pen);
            let _ = DeleteObject(br);
            let _ = DeleteObject(pen);
            let _ = GdiFlush();
        }
    }

    pub fn rerender_from_history(&self, bg_color: u32, strokes: &[VectorStrokeCmd]) {
        self.clear_solid(bg_color);
        for st in strokes {
            self.draw_stroke(st);
        }
    }

    pub fn extract_pixels_getdibits(&self) -> Result<Vec<u8>> {
        let mut out = vec![0u8; CANVAS_BYTE_LEN];
        let mut bmi = Self::top_down_bmi();
        unsafe {
            let _ = GdiFlush();
            let _ = SelectObject(self.mem_dc, self.old_bitmap);
            let lines = GetDIBits(
                self.mem_dc,
                self.h_bitmap,
                0,
                CANVAS_HEIGHT as u32,
                out.as_mut_ptr(),
                &mut bmi,
                0,
            );
            let _ = SelectObject(self.mem_dc, self.h_bitmap);
            if lines != CANVAS_HEIGHT {
                bail!("GetDIBits returned {lines} scanlines, expected {CANVAS_HEIGHT}");
            }
        }
        Ok(out)
    }

    pub fn write_raw_pixels(&self, pixels: &[u8]) -> Result<()> {
        if pixels.len() != CANVAS_BYTE_LEN {
            bail!(
                "pixel buffer size mismatch: got {}, expected {}",
                pixels.len(),
                CANVAS_BYTE_LEN
            );
        }
        unsafe {
            copy_nonoverlapping(pixels.as_ptr(), self.bits_ptr, CANVAS_BYTE_LEN);
            let _ = GdiFlush();
        }
        Ok(())
    }
}

impl Drop for DibCanvasSurface {
    fn drop(&mut self) {
        unsafe {
            if self.mem_dc != 0 {
                if self.old_bitmap != 0 {
                    let _ = SelectObject(self.mem_dc, self.old_bitmap);
                }
                if self.h_bitmap != 0 {
                    let _ = DeleteObject(self.h_bitmap);
                }
                let _ = DeleteDC(self.mem_dc);
            }
        }
    }
}

pub struct LiveStudioRuntime {
    pub virt: GuiHandleVirtualizer,
    pub surface: DibCanvasSurface,
    pub root_canonical: u64,
    pub edit_canonical: u64,
    pub button_canonical: u64,
    pub bg_color: u32,
    pub strokes: Vec<VectorStrokeCmd>,
    pub timer_ticks: u64,
    pub timer_interval_ms: u32,
    pub timer_active: bool,
}

unsafe impl Send for LiveStudioRuntime {}

static STUDIO_STATE: Mutex<Option<LiveStudioRuntime>> = Mutex::new(None);

pub unsafe extern "system" fn resurrection_stub_wndproc(
    hwnd: usize,
    msg: u32,
    w_param: usize,
    l_param: isize,
) -> isize {
    DefWindowProcW(hwnd, msg, w_param, l_param)
}

pub unsafe extern "system" fn canonical_translating_wndproc(
    real_hwnd: usize,
    msg: u32,
    w_param: usize,
    l_param: isize,
) -> isize {
    match msg {
        WM_PAINT_RAW => {
            let mut ps: PaintStructRaw = std::mem::zeroed();
            let hdc = BeginPaint(real_hwnd, &mut ps);
            if let Ok(guard) = STUDIO_STATE.lock() {
                if let Some(st) = guard.as_ref() {
                    if st.virt.resolve_canonical(real_hwnd) == Some(st.root_canonical) {
                        let _ = BitBlt(
                            hdc,
                            12,
                            48,
                            CANVAS_WIDTH,
                            CANVAS_HEIGHT,
                            st.surface.mem_dc,
                            0,
                            0,
                            SRCCOPY_RAW,
                        );
                    }
                }
            }
            let _ = EndPaint(real_hwnd, &ps);
            0
        }
        WM_TIMER_RAW => {
            if w_param == TIMER_ID_PULSE {
                if let Ok(mut guard) = STUDIO_STATE.lock() {
                    if let Some(st) = guard.as_mut() {
                        if st.virt.resolve_canonical(real_hwnd) == Some(st.root_canonical) {
                            st.timer_ticks += 1;
                        }
                    }
                }
            }
            0
        }
        WM_APP_STROKE => {
            let stroke = VectorStrokeCmd::unpack(w_param, l_param);
            if let Ok(mut guard) = STUDIO_STATE.lock() {
                if let Some(st) = guard.as_mut() {
                    if st.virt.resolve_canonical(real_hwnd) == Some(st.root_canonical) {
                        st.surface.draw_stroke(&stroke);
                        st.strokes.push(stroke);
                        let _ = InvalidateRect(real_hwnd, null(), 0);
                    }
                }
            }
            0
        }
        WM_APP_UNDO => {
            if let Ok(mut guard) = STUDIO_STATE.lock() {
                if let Some(st) = guard.as_mut() {
                    if st.virt.resolve_canonical(real_hwnd) == Some(st.root_canonical) {
                        let _ = st.strokes.pop();
                        st.surface.rerender_from_history(st.bg_color, &st.strokes);
                        let _ = InvalidateRect(real_hwnd, null(), 0);
                    }
                }
            }
            0
        }
        WM_APP_FORK_MUTATE => {
            let branch_id = w_param as u32;
            let mut deferred_edit_real: Option<usize> = None;
            if let Ok(mut guard) = STUDIO_STATE.lock() {
                if let Some(st) = guard.as_mut() {
                    if st.virt.resolve_canonical(real_hwnd) == Some(st.root_canonical) {
                        match branch_id {
                            0 => {
                                let _ = st.strokes.pop();
                                st.surface.rerender_from_history(st.bg_color, &st.strokes);
                            }
                            1 => {
                                let s1 = VectorStrokeCmd {
                                    x0: 10,
                                    y0: 10,
                                    x1: 305,
                                    y1: 185,
                                    color_rgb: 0x0030_28E0,
                                    thickness: 4,
                                };
                                let s2 = VectorStrokeCmd {
                                    x0: 305,
                                    y0: 10,
                                    x1: 10,
                                    y1: 185,
                                    color_rgb: 0x0030_28E0,
                                    thickness: 4,
                                };
                                st.surface.draw_stroke(&s1);
                                st.surface.draw_stroke(&s2);
                                st.strokes.push(s1);
                                st.strokes.push(s2);
                            }
                            2 => {
                                let top = VectorStrokeCmd {
                                    x0: 6,
                                    y0: 6,
                                    x1: 312,
                                    y1: 6,
                                    color_rgb: 0x0050_D820,
                                    thickness: 5,
                                };
                                let bot = VectorStrokeCmd {
                                    x0: 6,
                                    y0: 190,
                                    x1: 312,
                                    y1: 190,
                                    color_rgb: 0x0050_D820,
                                    thickness: 5,
                                };
                                st.surface.draw_stroke(&top);
                                st.surface.draw_stroke(&bot);
                                st.strokes.push(top);
                                st.strokes.push(bot);
                            }
                            _ => {
                                for gx in (30..290).step_by(50) {
                                    let bar = VectorStrokeCmd {
                                        x0: gx,
                                        y0: 15,
                                        x1: gx,
                                        y1: 185,
                                        color_rgb: 0x0018_C8F5,
                                        thickness: 3,
                                    };
                                    st.surface.draw_stroke(&bar);
                                    st.strokes.push(bar);
                                }
                                deferred_edit_real = st.virt.resolve_real(st.edit_canonical);
                            }
                        }
                        let _ = InvalidateRect(real_hwnd, null(), 0);
                    }
                }
            }
            if let Some(edit_real) = deferred_edit_real {
                let existing = read_hwnd_text(edit_real);
                let updated = format!("{existing} [Fork #{branch_id}]");
                let w = wide_null(&updated);
                let _ = SetWindowTextW(edit_real, w.as_ptr());
            }
            0
        }
        _ => DefWindowProcW(real_hwnd, msg, w_param, l_param),
    }
}

pub fn register_studio_window_class(class_name: &str, initial_proc: WndProcFn) -> Result<usize> {
    unsafe {
        let h_inst = GetModuleHandleW(null());
        let cls_w = wide_null(class_name);
        let wc = WndClassExW {
            cb_size: std::mem::size_of::<WndClassExW>() as u32,
            style: 0x0003,
            lpfn_wnd_proc: Some(initial_proc),
            cb_cls_extra: 0,
            cb_wnd_extra: 0,
            h_instance: h_inst,
            h_icon: 0,
            h_cursor: 0,
            h_br_background: 6,
            lpsz_menu_name: null(),
            lpsz_class_name: cls_w.as_ptr(),
            h_icon_sm: 0,
        };
        let atom = RegisterClassExW(&wc);
        if atom == 0 {
            bail!("RegisterClassExW({class_name}) failed");
        }
        Ok(h_inst)
    }
}

pub fn create_studio_hierarchy(
    class_name: &str,
    h_inst: usize,
    title: &str,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
) -> Result<(usize, usize, usize)> {
    unsafe {
        let cls_w = wide_null(class_name);
        let title_w = wide_null(title);
        let root = CreateWindowExW(
            0,
            cls_w.as_ptr(),
            title_w.as_ptr(),
            WS_OVERLAPPEDWINDOW_RAW,
            x,
            y,
            w,
            h,
            0,
            0,
            h_inst,
            null(),
        );
        if root == 0 || IsWindow(root) == 0 {
            bail!("CreateWindowExW(root) failed");
        }

        let edit_cls = wide_null("EDIT");
        let empty = wide_null("");
        let edit = CreateWindowExW(
            0,
            edit_cls.as_ptr(),
            empty.as_ptr(),
            WS_CHILD_RAW | WS_VISIBLE_RAW | WS_BORDER_RAW | ES_AUTOHSCROLL_RAW,
            12,
            12,
            230,
            26,
            root,
            0x201,
            h_inst,
            null(),
        );
        if edit == 0 || IsWindow(edit) == 0 {
            let _ = DestroyWindow(root);
            bail!("CreateWindowExW(EDIT) failed");
        }

        let btn_cls = wide_null("BUTTON");
        let btn_lbl = wide_null("Commit");
        let btn = CreateWindowExW(
            0,
            btn_cls.as_ptr(),
            btn_lbl.as_ptr(),
            WS_CHILD_RAW | WS_VISIBLE_RAW | BS_PUSHBUTTON_RAW,
            250,
            12,
            80,
            26,
            root,
            0x202,
            h_inst,
            null(),
        );
        if btn == 0 || IsWindow(btn) == 0 {
            let _ = DestroyWindow(root);
            bail!("CreateWindowExW(BUTTON) failed");
        }

        Ok((root, edit, btn))
    }
}

pub fn pump_win32_messages_for(duration: Duration) {
    let deadline = Instant::now() + duration;
    unsafe {
        loop {
            let mut msg: MsgRaw = std::mem::zeroed();
            while PeekMessageW(&mut msg, 0, 0, 0, PM_REMOVE_RAW) != 0 {
                let _ = TranslateMessage(&msg);
                let _ = DispatchMessageW(&msg);
            }
            if Instant::now() >= deadline {
                break;
            }
            std::thread::sleep(Duration::from_millis(4));
        }
    }
}

pub fn drain_pending_app_messages_canonical(
    virt: &GuiHandleVirtualizer,
) -> Vec<QueuedCanonicalMessage> {
    let mut captured = Vec::new();
    unsafe {
        let mut msg: MsgRaw = std::mem::zeroed();
        while PeekMessageW(&mut msg, 0, WM_APP_STROKE, WM_APP_FORK_MUTATE, PM_REMOVE_RAW) != 0 {
            if let Some(canon) = virt.resolve_canonical(msg.hwnd) {
                captured.push(QueuedCanonicalMessage {
                    target_canonical_hwnd: canon,
                    message: msg.message,
                    w_param: msg.w_param as u64,
                    l_param: msg.l_param as i64,
                });
            }
        }
    }
    captured
}

pub fn set_global_studio_runtime(rt: Option<LiveStudioRuntime>) {
    if let Ok(mut g) = STUDIO_STATE.lock() {
        *g = rt;
    }
}

pub fn with_studio_runtime<F, R>(f: F) -> Result<R>
where
    F: FnOnce(&mut LiveStudioRuntime) -> Result<R>,
{
    let mut guard = STUDIO_STATE
        .lock()
        .map_err(|_| anyhow::anyhow!("studio mutex poisoned"))?;
    let st = guard
        .as_mut()
        .context("studio runtime not initialized")?;
    f(st)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResurrectedWindowReport {
    pub pid: u32,
    pub real_root_hwnd: u64,
    pub real_edit_hwnd: u64,
    pub real_button_hwnd: u64,
    pub canonical_root_hwnd: u64,
    pub window_is_live: bool,
    pub immediate_dib_blake3_hex: String,
    pub post_queue_replay_dib_blake3_hex: String,
    pub restored_window_rect: RectRaw,
    pub restored_title: String,
    pub restored_edit_text: String,
    pub restored_edit_selection: (u32, u32),
    pub timer_ticks_before_pump: u64,
    pub timer_ticks_after_pump: u64,
    pub stroke_count_after_queue_replay: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForkBranchReady {
    pub branch_id: u32,
    pub pid: u32,
    pub real_root_hwnd: u64,
    pub pre_divergence_dib_blake3_hex: String,
    pub post_divergence_dib_blake3_hex: String,
    pub edit_text: String,
    pub stroke_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuiResurrectionAndForkMetrics {
    pub source_real_root_hwnd: u64,
    pub source_is_window_while_alive: bool,
    pub source_is_window_after_terminate: bool,
    pub pre_kill_dib_blake3_hex: String,
    pub single_resurrection: ResurrectedWindowReport,
    pub immediate_pixel_exact_match: bool,
    pub queued_messages_replayed_count: usize,
    pub fork_branches_simultaneously_live: usize,
    pub fork_unique_real_hwnds: usize,
    pub fork_unique_post_divergence_digests: usize,
    pub fork_branches: Vec<ForkBranchReady>,
}

fn find_gui_worker_exe() -> Result<PathBuf> {
    let cur = std::env::current_exe()?;
    let dir = cur.parent().context("missing exe dir")?;
    let direct = dir.join("exp-gui-worker.exe");
    if direct.exists() {
        return Ok(direct);
    }
    if let Some(parent) = dir.parent() {
        let up = parent.join("exp-gui-worker.exe");
        if up.exists() {
            return Ok(up);
        }
    }
    bail!("could not locate exp-gui-worker.exe next to {}", cur.display())
}

fn wait_for_file(path: &Path, timeout: Duration) -> Result<Vec<u8>> {
    let start = Instant::now();
    loop {
        if path.exists() {
            if let Ok(bytes) = fs::read(path) {
                if !bytes.is_empty() {
                    return Ok(bytes);
                }
            }
        }
        if start.elapsed() > timeout {
            bail!("timed out waiting for {}", path.display());
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

pub fn run_win32_gui_resurrection_and_fork_pipeline(
    work_dir: &Path,
) -> Result<CapabilityReceipt<GuiResurrectionAndForkMetrics>> {
    let started = Instant::now();
    fs::create_dir_all(work_dir)?;
    let store = ChunkStore::open(&work_dir.join("store"))?;
    let manifest_path = work_dir.join("gui_ckpt.json");
    let source_ready_path = work_dir.join("source_ready.done");
    let worker_exe = find_gui_worker_exe()?;

    struct SingleChildKillGuard(Option<std::process::Child>);
    impl Drop for SingleChildKillGuard {
        fn drop(&mut self) {
            if let Some(ref mut c) = self.0 {
                let _ = c.kill();
                let _ = c.wait();
            }
        }
    }

    let src_child = Command::new(&worker_exe)
        .args([
            "live-create-and-ckpt",
            store.root().to_str().unwrap(),
            manifest_path.to_str().unwrap(),
            source_ready_path.to_str().unwrap(),
        ])
        .spawn()
        .context("failed spawning exp-gui-worker live-create-and-ckpt")?;
    let mut src_guard = SingleChildKillGuard(Some(src_child));

    let _ = wait_for_file(&source_ready_path, Duration::from_secs(15))?;
    let manifest: GuiCheckpointManifest =
        serde_json::from_slice(&fs::read(&manifest_path)?)?;
    let src_pid = src_guard.0.as_ref().unwrap().id();
    if manifest.source_pid != src_pid {
        bail!(
            "GUI manifest source PID {} does not match spawned child {}",
            manifest.source_pid,
            src_pid
        );
    }
    let src_real_hwnd = manifest.source_real_root_hwnd as usize;

    let alive_check = unsafe { IsWindow(src_real_hwnd) != 0 };
    if !alive_check {
        bail!("source real HWND 0x{src_real_hwnd:x} did not report IsWindow==TRUE while alive");
    }

    let mut src_child = src_guard.0.take().unwrap();
    let h_src = unsafe { OpenProcess(PROCESS_ALL_ACCESS, false, src_pid)? };
    terminate_and_confirm_dead(src_pid, h_src, 0xDEAD_6010, 5000)?;
    unsafe {
        let _ = CloseHandle(h_src);
    }
    let _ = src_child.wait();

    let dead_check = unsafe { IsWindow(src_real_hwnd) != 0 };
    if dead_check {
        bail!("source real HWND 0x{src_real_hwnd:x} still reported IsWindow==TRUE after TerminateProcess");
    }

    let res_report_path = work_dir.join("resurrect_report.json");
    let res_out = Command::new(&worker_exe)
        .args([
            "resurrect-verify",
            store.root().to_str().unwrap(),
            manifest_path.to_str().unwrap(),
            res_report_path.to_str().unwrap(),
        ])
        .output()
        .context("failed spawning exp-gui-worker resurrect-verify")?;
    if !res_out.status.success() {
        bail!(
            "exp-gui-worker resurrect-verify failed: {}",
            String::from_utf8_lossy(&res_out.stderr)
        );
    }
    let res_rep: ResurrectedWindowReport =
        serde_json::from_slice(&fs::read(&res_report_path)?)?;

    let pre_kill_hex = hex_encode(&manifest.dib_blake3);
    if res_rep.immediate_dib_blake3_hex != pre_kill_hex {
        bail!(
            "resurrected GetDIBits pixel digest {} did not match pre-kill {}",
            res_rep.immediate_dib_blake3_hex,
            pre_kill_hex
        );
    }
    if res_rep.post_queue_replay_dib_blake3_hex == res_rep.immediate_dib_blake3_hex {
        bail!("replayed pending Win32 WM_APP stroke messages did not advance DIB pixel buffer");
    }
    if res_rep.restored_edit_text != manifest.edit_text
        || res_rep.restored_edit_selection != (manifest.edit_sel_start, manifest.edit_sel_end)
    {
        bail!("child EDIT text or EM_GETSEL caret selection lost across GUI resurrection");
    }
    if res_rep.timer_ticks_after_pump <= res_rep.timer_ticks_before_pump {
        bail!("resurrected Win32 SetTimer did not deliver live WM_TIMER ticks");
    }

    let fork_count = 4u32;
    let release_barrier_file = work_dir.join("fork_release.go");
    let mut fork_children = Vec::new();
    let mut fork_report_paths = Vec::new();

    for branch in 0..fork_count {
        let rep_p = work_dir.join(format!("fork_branch_{branch}.json"));
        let child = Command::new(&worker_exe)
            .args([
                "fork-branch",
                &branch.to_string(),
                store.root().to_str().unwrap(),
                manifest_path.to_str().unwrap(),
                rep_p.to_str().unwrap(),
                release_barrier_file.to_str().unwrap(),
            ])
            .spawn()
            .with_context(|| format!("failed spawning GUI fork branch {branch}"))?;
        fork_children.push(child);
        fork_report_paths.push(rep_p);
    }

    let mut branches = Vec::with_capacity(fork_count as usize);
    for rp in &fork_report_paths {
        let bytes = wait_for_file(rp, Duration::from_secs(15))?;
        let b: ForkBranchReady = serde_json::from_slice(&bytes)?;
        branches.push(b);
    }

    let mut live_simultaneous = 0usize;
    let mut unique_hwnds = std::collections::HashSet::new();
    let mut unique_digests = std::collections::HashSet::new();
    for b in &branches {
        if unsafe { IsWindow(b.real_root_hwnd as usize) != 0 } {
            live_simultaneous += 1;
        }
        unique_hwnds.insert(b.real_root_hwnd);
        unique_digests.insert(b.post_divergence_dib_blake3_hex.clone());
        if b.pre_divergence_dib_blake3_hex != pre_kill_hex {
            fs::write(&release_barrier_file, b"GO")?;
            bail!(
                "GUI fork branch {} pre-divergence DIB {} != checkpoint {}",
                b.branch_id,
                b.pre_divergence_dib_blake3_hex,
                pre_kill_hex
            );
        }
    }

    fs::write(&release_barrier_file, b"GO")?;
    for mut ch in fork_children {
        let st = ch.wait()?;
        if !st.success() {
            bail!("GUI fork branch exited non-zero: {st}");
        }
    }

    if live_simultaneous != fork_count as usize
        || unique_hwnds.len() != fork_count as usize
        || unique_digests.len() != fork_count as usize
    {
        bail!(
            "4-way GUI fork verification failed: live={live_simultaneous}, unique_hwnds={}, unique_digests={}",
            unique_hwnds.len(),
            unique_digests.len()
        );
    }

    let mut dest_pids = vec![res_rep.pid];
    for b in &branches {
        dest_pids.push(b.pid);
    }

    let receipt = CapabilityReceipt {
        capability: "win32-desktop-gui-resurrection-and-4way-fork".to_string(),
        status: FidelityStatus::Verified,
        source_pid: src_pid,
        source_terminated: true,
        destination_pids: dest_pids,
        elapsed_ms: started.elapsed().as_millis() as u64,
        unsupported_reasons: Vec::new(),
        fallbacks: Vec::new(),
        details: GuiResurrectionAndForkMetrics {
            source_real_root_hwnd: manifest.source_real_root_hwnd,
            source_is_window_while_alive: alive_check,
            source_is_window_after_terminate: dead_check,
            pre_kill_dib_blake3_hex: pre_kill_hex,
            queued_messages_replayed_count: manifest.pending_queued_messages.len(),
            immediate_pixel_exact_match: true,
            single_resurrection: res_rep,
            fork_branches_simultaneously_live: live_simultaneous,
            fork_unique_real_hwnds: unique_hwnds.len(),
            fork_unique_post_divergence_digests: unique_digests.len(),
            fork_branches: branches,
        },
    };
    fs::write(
        work_dir.join("gui_receipt.json"),
        serde_json::to_vec_pretty(&receipt)?,
    )?;
    Ok(receipt)
}

pub fn run_gui_tampered_dib_negative_test(work_dir: &Path) -> Result<bool> {
    fs::create_dir_all(work_dir)?;
    let store = ChunkStore::open(&work_dir.join("neg_gui_store"))?;
    let fake_pixels = vec![0x42u8; CANVAS_BYTE_LEN];
    let (refs, _, _) = store.put_slice_dedup(&fake_pixels, None)?;
    let first_hash = refs[0].blake3;
    let chk_path = store
        .root()
        .join("chunks")
        .join(format!("{}.chk", hex_encode(&first_hash)));
    let mut raw = fs::read(&chk_path)?;
    raw[128] ^= 0xA5;
    fs::write(&chk_path, &raw)?;
    Ok(store.materialize_verified(&refs, CANVAS_BYTE_LEN).is_err())
}

//! Zero-`*-sys` Win32 native desktop window, `0.0%`-idle `GetMessageW` kernel event wait,
//! `StretchDIBits` zero-alloc reusable `BGRA32` software presenter, dynamic `imm32.dll` IME
//! composition anchor, and dynamic `GetDpiForWindow` HiDPI query.

use std::cell::RefCell;
use std::ffi::c_void;
use std::io;
use std::mem::{size_of, swap, zeroed};
use std::ptr::{
    null, null_mut, with_exposed_provenance, with_exposed_provenance_mut, without_provenance,
};
use std::sync::OnceLock;

use crate::hal::atspi_dbus::ImeCandidateRect;
use crate::hal::dynlib::SharedLib;
use crate::hal::window::{
    FramePresenter, ModifiersState, WindowConfig, WindowControlFlow, WindowEvent, WindowWaker,
    decode_win32_mouse_button, decode_win32_wheel_event, decode_wm_char, dpi_to_scale_factor,
    translate_win32_vk, unpack_signed_coords,
};
use crate::rhi::DamageRect;

const CS_STYLE: u32 = 0x0001 | 0x0002 | 0x0020; // CS_VREDRAW | CS_HREDRAW | CS_OWNDC
const WS_OVERLAPPEDWINDOW: u32 = 0x00CF_0000;
const WS_VISIBLE: u32 = 0x1000_0000;
const CW_USEDEFAULT: i32 = i32::MIN;
const SW_SHOW: i32 = 5;
const GWLP_USERDATA: i32 = -21;
const PM_REMOVE: u32 = 0x0001;
const IDC_ARROW_ID: usize = 32512;
const ERROR_CLASS_ALREADY_EXISTS: i32 = 1410;

const WM_DESTROY: u32 = 0x0002;
const WM_SIZE: u32 = 0x0005;
const WM_PAINT: u32 = 0x000F;
const WM_CLOSE: u32 = 0x0010;
const WM_QUIT: u32 = 0x0012;
const WM_ERASEBKGND: u32 = 0x0014;
const WM_KEYDOWN: u32 = 0x0100;
const WM_KEYUP: u32 = 0x0101;
const WM_CHAR: u32 = 0x0102;
const WM_SYSKEYDOWN: u32 = 0x0104;
const WM_SYSKEYUP: u32 = 0x0105;
const WM_MOUSEMOVE: u32 = 0x0200;
const WM_LBUTTONDOWN: u32 = 0x0201;
const WM_LBUTTONUP: u32 = 0x0202;
const WM_RBUTTONDOWN: u32 = 0x0204;
const WM_RBUTTONUP: u32 = 0x0205;
const WM_MBUTTONDOWN: u32 = 0x0207;
const WM_MBUTTONUP: u32 = 0x0208;
const WM_MOUSEWHEEL: u32 = 0x020A;
const WM_MOUSEHWHEEL: u32 = 0x020E;
const WM_DPICHANGED: u32 = 0x02E0;
const WM_MIA_WAKE: u32 = 0x8001; // WM_APP (0x8000) + 1

const VK_SHIFT: i32 = 0x10;
const VK_CONTROL: i32 = 0x11;
const VK_MENU: i32 = 0x12;
const VK_LWIN: i32 = 0x5B;
const VK_RWIN: i32 = 0x5C;

const BI_RGB: u32 = 0;
const DIB_RGB_COLORS: u32 = 0;
const SRCCOPY: u32 = 0x00CC_0020;
const CFS_RECT: u32 = 0x0001;
const CFS_POINT: u32 = 0x0002;

// NUL-terminated UTF-16 class name: "MiaWin\0"
const WINDOW_CLASS_NAME: [u16; 7] = [0x4D, 0x69, 0x61, 0x57, 0x69, 0x6E, 0];

type WndProcFn = Option<unsafe extern "system" fn(*mut c_void, u32, usize, isize) -> isize>;
type GetDpiForWindowFn = unsafe extern "system" fn(*mut c_void) -> u32;
type ImmGetContextFn = unsafe extern "system" fn(*mut c_void) -> *mut c_void;
type ImmSetCompositionWindowFn =
    unsafe extern "system" fn(*mut c_void, *const CompositionForm) -> i32;
type ImmReleaseContextFn = unsafe extern "system" fn(*mut c_void, *mut c_void) -> i32;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Point {
    x: i32,
    y: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Rect {
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
}

#[repr(C)]
struct WndClassExW {
    cb_size: u32,
    style: u32,
    lpfn_wnd_proc: WndProcFn,
    cb_cls_extra: i32,
    cb_wnd_extra: i32,
    h_instance: *mut c_void,
    h_icon: *mut c_void,
    h_cursor: *mut c_void,
    hbr_background: *mut c_void,
    lpsz_menu_name: *const u16,
    lpsz_class_name: *const u16,
    h_icon_sm: *mut c_void,
}

#[repr(C)]
struct Msg {
    hwnd: *mut c_void,
    message: u32,
    w_param: usize,
    l_param: isize,
    time: u32,
    pt: Point,
}

#[repr(C)]
#[derive(Default)]
struct BitmapInfoHeader {
    bi_size: u32,
    bi_width: i32,
    bi_height: i32,
    bi_planes: u16,
    bi_bit_count: u16,
    bi_compression: u32,
    bi_size_image: u32,
    bi_x_pels_per_meter: i32,
    bi_y_pels_per_meter: i32,
    bi_clr_used: u32,
    bi_clr_important: u32,
}

const _: () = assert!(size_of::<BitmapInfoHeader>() == 40);

#[repr(C)]
#[derive(Default)]
struct RgbQuad {
    rgb_blue: u8,
    rgb_green: u8,
    rgb_red: u8,
    rgb_reserved: u8,
}

#[repr(C)]
struct BitmapInfo {
    bmi_header: BitmapInfoHeader,
    bmi_colors: [RgbQuad; 1],
}

#[repr(C)]
struct CompositionForm {
    dw_style: u32,
    pt_current_pos: Point,
    rc_area: Rect,
}

// SAFETY: Matches the documented Win32 `kernel32.dll` ABI (`libloaderapi.h`).
#[allow(unsafe_code)]
#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetModuleHandleW(lp_module_name: *const u16) -> *mut c_void;
}

// SAFETY: Matches the documented Win32 `user32.dll` ABI (`winuser.h`).
#[allow(unsafe_code)]
#[link(name = "user32")]
unsafe extern "system" {
    fn RegisterClassExW(lpwcx: *const WndClassExW) -> u16;
    fn CreateWindowExW(
        dw_ex_style: u32,
        lp_class_name: *const u16,
        lp_window_name: *const u16,
        dw_style: u32,
        x: i32,
        y: i32,
        n_width: i32,
        n_height: i32,
        h_wnd_parent: *mut c_void,
        h_menu: *mut c_void,
        h_instance: *mut c_void,
        lp_param: *mut c_void,
    ) -> *mut c_void;
    fn DestroyWindow(h_wnd: *mut c_void) -> i32;
    fn ShowWindow(h_wnd: *mut c_void, n_cmd_show: i32) -> i32;
    fn DefWindowProcW(h_wnd: *mut c_void, msg: u32, w_param: usize, l_param: isize) -> isize;
    fn GetMessageW(lp_msg: *mut Msg, h_wnd: *mut c_void, min: u32, max: u32) -> i32;
    fn PeekMessageW(lp_msg: *mut Msg, h_wnd: *mut c_void, min: u32, max: u32, rm: u32) -> i32;
    fn TranslateMessage(lp_msg: *const Msg) -> i32;
    fn DispatchMessageW(lp_msg: *const Msg) -> isize;
    fn PostMessageW(h_wnd: *mut c_void, msg: u32, w_param: usize, l_param: isize) -> i32;
    fn PostQuitMessage(n_exit_code: i32);
    fn ValidateRect(h_wnd: *mut c_void, lp_rect: *const Rect) -> i32;
    fn GetClientRect(h_wnd: *mut c_void, lp_rect: *mut Rect) -> i32;
    fn AdjustWindowRectEx(lp_rect: *mut Rect, style: u32, menu: i32, ex_style: u32) -> i32;
    fn GetDC(h_wnd: *mut c_void) -> *mut c_void;
    fn ReleaseDC(h_wnd: *mut c_void, h_dc: *mut c_void) -> i32;
    fn GetKeyState(n_virt_key: i32) -> i16;
    fn LoadCursorW(h_instance: *mut c_void, lp_cursor_name: *const u16) -> *mut c_void;

    #[cfg(target_pointer_width = "64")]
    fn SetWindowLongPtrW(h_wnd: *mut c_void, n_index: i32, dw_new_long: isize) -> isize;
    #[cfg(target_pointer_width = "64")]
    fn GetWindowLongPtrW(h_wnd: *mut c_void, n_index: i32) -> isize;

    #[cfg(target_pointer_width = "32")]
    #[link_name = "SetWindowLongW"]
    fn SetWindowLongPtrW(h_wnd: *mut c_void, n_index: i32, dw_new_long: isize) -> isize;
    #[cfg(target_pointer_width = "32")]
    #[link_name = "GetWindowLongW"]
    fn GetWindowLongPtrW(h_wnd: *mut c_void, n_index: i32) -> isize;
}

// SAFETY: Matches the documented Win32 `gdi32.dll` ABI (`wingdi.h`).
#[allow(unsafe_code)]
#[link(name = "gdi32")]
unsafe extern "system" {
    fn StretchDIBits(
        hdc: *mut c_void,
        x_dest: i32,
        y_dest: i32,
        dest_width: i32,
        dest_height: i32,
        x_src: i32,
        y_src: i32,
        src_width: i32,
        src_height: i32,
        lp_bits: *const c_void,
        lpbmi: *const BitmapInfo,
        i_usage: u32,
        rop: u32,
    ) -> i32;
}

static CLASS_REGISTRATION: OnceLock<Result<(), String>> = OnceLock::new();

#[allow(unsafe_code)]
pub(super) fn post_wake_message(hwnd_usize: usize) -> bool {
    if hwnd_usize == 0 {
        return false;
    }
    let hwnd = with_exposed_provenance_mut::<c_void>(hwnd_usize);
    // SAFETY: `PostMessageW` is thread-safe in Win32 (`winuser.h`), posting `WM_MIA_WAKE`
    // (`WM_APP + 1`) asynchronously to wake a blocked `GetMessageW` on the window thread.
    unsafe { PostMessageW(hwnd, WM_MIA_WAKE, 0, 0) != 0 }
}

#[derive(Default)]
struct Win32QueueState {
    events: Vec<WindowEvent>,
    pending_high_surrogate: Option<u16>,
    destroyed: bool,
}

impl Win32QueueState {
    fn push_redraw_dedup(&mut self) {
        if !self.events.contains(&WindowEvent::RedrawRequested) {
            self.events.push(WindowEvent::RedrawRequested);
        }
    }

    fn push_close_dedup(&mut self) {
        if !self.events.contains(&WindowEvent::CloseRequested) {
            self.events.push(WindowEvent::CloseRequested);
        }
    }
}

#[allow(unsafe_code)]
fn with_queue_mut<R>(
    queue_ptr: *const RefCell<Win32QueueState>,
    f: impl FnOnce(&mut Win32QueueState) -> R,
) -> Option<R> {
    if queue_ptr.is_null() {
        return None;
    }
    // SAFETY: `queue_ptr` points to the live `RefCell<Win32QueueState>` owned by `Win32WindowGuard`,
    // which zeroes `GWLP_USERDATA` and destroys `hwnd` before freeing `queue_ptr`.
    let cell = unsafe { &*queue_ptr };
    let mut guard = cell.try_borrow_mut().ok()?;
    Some(f(&mut guard))
}

fn is_queue_destroyed(queue_ptr: *const RefCell<Win32QueueState>) -> bool {
    with_queue_mut(queue_ptr, |q| q.destroyed).unwrap_or(true)
}

#[allow(unsafe_code)]
fn query_initial_window_scale(hwnd: *mut c_void) -> Option<f32> {
    let lib = SharedLib::load("user32.dll").ok()?;
    // SAFETY: `GetDpiForWindow` in `user32.dll` (Win10 1607+) matches `GetDpiForWindowFn`
    // (`UINT WINAPI GetDpiForWindow(HWND)`), invoked while `lib` is alive in this scope.
    let dpi = unsafe {
        let func: GetDpiForWindowFn = lib.load_fn("GetDpiForWindow")?;
        func(hwnd)
    };
    (dpi > 0).then(|| dpi_to_scale_factor(dpi))
}

#[derive(Default)]
struct Win32ImeBridge {
    _lib: Option<SharedLib>,
    imm_get_context: Option<ImmGetContextFn>,
    imm_set_composition_window: Option<ImmSetCompositionWindowFn>,
    imm_release_context: Option<ImmReleaseContextFn>,
}

impl Win32ImeBridge {
    #[allow(unsafe_code)]
    fn load() -> Self {
        let Ok(lib) = SharedLib::load("imm32.dll") else {
            return Self::default();
        };
        // SAFETY: Each `Imm*` typedef matches `<imm.h>` `extern "system"` ABI on Windows,
        // and `_lib` retains `imm32.dll` for the entire lifetime of `Win32ImeBridge`.
        unsafe {
            Self {
                imm_get_context: lib.load_fn("ImmGetContext"),
                imm_set_composition_window: lib.load_fn("ImmSetCompositionWindow"),
                imm_release_context: lib.load_fn("ImmReleaseContext"),
                _lib: Some(lib),
            }
        }
    }

    #[allow(unsafe_code)]
    fn set_cursor_area(&self, hwnd: *mut c_void, rect: ImeCandidateRect) {
        let (Some(get_ctx), Some(set_comp), Some(release_ctx)) = (
            self.imm_get_context,
            self.imm_set_composition_window,
            self.imm_release_context,
        ) else {
            return;
        };
        if hwnd.is_null() {
            return;
        }
        // SAFETY: `hwnd` is a valid `HWND`; `ImmGetContext` returns null when IME is inactive.
        let himc = unsafe { get_ctx(hwnd) };
        if himc.is_null() {
            return;
        }
        let ex = rect.exclusion_line_px;
        let style = if ex.is_empty() {
            CFS_POINT
        } else {
            CFS_POINT | CFS_RECT
        };
        let comp = CompositionForm {
            dw_style: style,
            pt_current_pos: Point {
                x: rect.caret_px.x,
                y: rect.caret_px.y,
            },
            rc_area: Rect {
                left: ex.x,
                top: ex.y,
                right: ex.x.saturating_add(ex.w.max(0)),
                bottom: ex.y.saturating_add(ex.h.max(0)),
            },
        };
        // SAFETY: `himc` is a live `HIMC` from `ImmGetContext`, released immediately after update.
        unsafe {
            let _ = set_comp(himc, &raw const comp);
            let _ = release_ctx(hwnd, himc);
        }
    }
}

struct Win32Presenter {
    hwnd: *mut c_void,
    hdc: *mut c_void,
    bgra_scratch: Vec<u32>,
    ime: Win32ImeBridge,
}

impl Win32Presenter {
    fn new(hwnd: *mut c_void, hdc: *mut c_void, width: u32, height: u32) -> Self {
        Self {
            hwnd,
            hdc,
            bgra_scratch: Vec::with_capacity((width as usize).saturating_mul(height as usize)),
            ime: Win32ImeBridge::load(),
        }
    }
}

impl FramePresenter for Win32Presenter {
    #[allow(unsafe_code)]
    fn present_rgba8(&mut self, width: u32, height: u32, rgba8: &[u8], _damage: &[DamageRect]) {
        if width == 0 || height == 0 || self.hdc.is_null() {
            return;
        }
        let pixel_count = (width as usize).saturating_mul(height as usize);
        if rgba8.len() < pixel_count.saturating_mul(4) {
            return;
        }
        self.bgra_scratch.resize(pixel_count, 0);
        for (dst, src) in self
            .bgra_scratch
            .iter_mut()
            .zip(rgba8.as_chunks::<4>().0.iter())
        {
            *dst = u32::from_le_bytes([src[2], src[1], src[0], src[3]]);
        }

        let w_i32 = i32::try_from(width).unwrap_or(i32::MAX);
        let h_i32 = i32::try_from(height).unwrap_or(i32::MAX);
        let bmi = BitmapInfo {
            bmi_header: BitmapInfoHeader {
                bi_size: size_of::<BitmapInfoHeader>() as u32,
                bi_width: w_i32,
                bi_height: h_i32.saturating_neg(),
                bi_planes: 1,
                bi_bit_count: 32,
                bi_compression: BI_RGB,
                ..BitmapInfoHeader::default()
            },
            bmi_colors: [RgbQuad::default()],
        };

        // SAFETY: `self.hdc` is a live client `HDC` for `self.hwnd`, `bgra_scratch` holds
        // `w_i32 * h_i32` 32-bit BGRA pixels, and `bmi` describes a top-down 32bpp DIB.
        unsafe {
            let _ = StretchDIBits(
                self.hdc,
                0,
                0,
                w_i32,
                h_i32,
                0,
                0,
                w_i32,
                h_i32,
                self.bgra_scratch.as_ptr().cast::<c_void>(),
                &raw const bmi,
                DIB_RGB_COLORS,
                SRCCOPY,
            );
        }
    }

    fn set_ime_cursor_area(&mut self, rect: ImeCandidateRect) {
        self.ime.set_cursor_area(self.hwnd, rect);
    }
}

struct Win32WindowGuard {
    hwnd: *mut c_void,
    hdc: *mut c_void,
    queue_ptr: *mut RefCell<Win32QueueState>,
    waker: WindowWaker,
}

#[allow(unsafe_code)]
impl Drop for Win32WindowGuard {
    fn drop(&mut self) {
        self.waker.detach_win32_hwnd();
        release_and_destroy_hwnd(self.hwnd, self.hdc, is_queue_destroyed(self.queue_ptr));
        // SAFETY: Drains residual `WM_QUIT` messages and reclaims `queue_ptr` after `DestroyWindow`.
        unsafe {
            let mut msg: Msg = zeroed();
            while PeekMessageW(&raw mut msg, null_mut(), WM_QUIT, WM_QUIT, PM_REMOVE) != 0 {}
            if !self.queue_ptr.is_null() {
                drop(Box::from_raw(self.queue_ptr));
            }
        }
    }
}

#[allow(unsafe_code)]
fn release_and_destroy_hwnd(hwnd: *mut c_void, hdc: *mut c_void, already_destroyed: bool) {
    if hwnd.is_null() {
        return;
    }
    // SAFETY: Detaches `GWLP_USERDATA` before releasing `hdc` and destroying `hwnd` so any
    // late teardown messages sent inside `DestroyWindow` observe a null user pointer.
    unsafe {
        if !already_destroyed {
            let _ = SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        }
        if !hdc.is_null() {
            let _ = ReleaseDC(hwnd, hdc);
        }
        if !already_destroyed {
            let _ = DestroyWindow(hwnd);
        }
    }
}

#[allow(unsafe_code)]
pub(super) fn run_win32_window<F>(config: WindowConfig, mut handler: F) -> Result<u64, String>
where
    F: FnMut(&[WindowEvent], &mut dyn FramePresenter, &WindowWaker) -> WindowControlFlow,
{
    if config.max_frames == Some(0) {
        return Ok(0);
    }
    // SAFETY: `GetModuleHandleW(NULL)` returns the current executable's base `HINSTANCE`.
    let h_instance = unsafe { GetModuleHandleW(null()) };
    if let Err(msg) = CLASS_REGISTRATION.get_or_init(|| register_window_class_once(h_instance)) {
        return Err(msg.clone());
    }

    let (hwnd, hdc) = create_native_window(&config, h_instance)?;
    let queue_ptr = Box::into_raw(Box::new(RefCell::new(Win32QueueState::default())));
    let waker = WindowWaker::new();
    waker.attach_win32_hwnd(hwnd.expose_provenance());
    let guard = Win32WindowGuard {
        hwnd,
        hdc,
        queue_ptr,
        waker,
    };

    // SAFETY: `hwnd` is a valid window on this thread and `queue_ptr` outlives `GWLP_USERDATA`.
    unsafe {
        let _ = SetWindowLongPtrW(hwnd, GWLP_USERDATA, queue_ptr.expose_provenance() as isize);
        let _ = ShowWindow(hwnd, SW_SHOW);
    }

    let (client_w, client_h) = query_client_size(hwnd, config.width, config.height);
    let initial_scale = query_initial_window_scale(hwnd);
    with_queue_mut(queue_ptr, |q| {
        if let Some(scale) = initial_scale {
            q.events.push(WindowEvent::ScaleFactorChanged(scale));
        }
        q.events.push(WindowEvent::Resized {
            width: client_w,
            height: client_h,
        });
        q.push_redraw_dedup();
    });

    let mut presenter = Win32Presenter::new(hwnd, hdc, client_w, client_h);
    pump_event_loop(
        guard.queue_ptr,
        config.max_frames,
        &guard.waker,
        &mut presenter,
        &mut handler,
    )
}

fn pump_event_loop<F>(
    queue_ptr: *const RefCell<Win32QueueState>,
    max_frames: Option<u64>,
    waker: &WindowWaker,
    presenter: &mut Win32Presenter,
    handler: &mut F,
) -> Result<u64, String>
where
    F: FnMut(&[WindowEvent], &mut dyn FramePresenter, &WindowWaker) -> WindowControlFlow,
{
    let mut frames_executed = 0u64;
    let mut last_flow = WindowControlFlow::PollNext;
    let mut frame_events = Vec::with_capacity(16);

    loop {
        let mut quit_received = false;
        if last_flow == WindowControlFlow::WaitIdle && !waker.take_woken() {
            quit_received = wait_for_next_os_message(queue_ptr)?;
        }
        if drain_pending_os_messages(queue_ptr) {
            quit_received = true;
        }

        let _ = waker.take_woken();
        take_frame_events(queue_ptr, &mut frame_events);
        last_flow = handler(&frame_events, presenter, waker);
        frames_executed = frames_executed.saturating_add(1);

        if is_loop_done(
            last_flow,
            max_frames,
            frames_executed,
            quit_received,
            queue_ptr,
        ) {
            return Ok(frames_executed);
        }
    }
}

fn take_frame_events(queue_ptr: *const RefCell<Win32QueueState>, out: &mut Vec<WindowEvent>) {
    out.clear();
    with_queue_mut(queue_ptr, |q| swap(out, &mut q.events));
    if out.is_empty() {
        out.push(WindowEvent::RedrawRequested);
    }
}

fn is_loop_done(
    flow: WindowControlFlow,
    max_frames: Option<u64>,
    frames: u64,
    quit_received: bool,
    queue_ptr: *const RefCell<Win32QueueState>,
) -> bool {
    flow == WindowControlFlow::Exit
        || max_frames.is_some_and(|max| frames >= max)
        || quit_received
        || is_queue_destroyed(queue_ptr)
}

#[allow(unsafe_code)]
fn wait_for_next_os_message(queue_ptr: *const RefCell<Win32QueueState>) -> Result<bool, String> {
    // SAFETY: `GetMessageW` blocks at `0.0%` CPU in the Win32 kernel until an OS message or
    // `PostMessageW(WM_MIA_WAKE)` arrives, filling the stack-allocated `msg` struct.
    unsafe {
        let mut msg: Msg = zeroed();
        let status = GetMessageW(&raw mut msg, null_mut(), 0, 0);
        if status < 0 {
            return Err(format!(
                "Win32 GetMessageW failed: {}",
                io::Error::last_os_error()
            ));
        }
        if status == 0 {
            with_queue_mut(queue_ptr, Win32QueueState::push_close_dedup);
            return Ok(true);
        }
        let _ = TranslateMessage(&raw const msg);
        let _ = DispatchMessageW(&raw const msg);
        Ok(false)
    }
}

#[allow(unsafe_code)]
fn drain_pending_os_messages(queue_ptr: *const RefCell<Win32QueueState>) -> bool {
    let mut saw_quit = false;
    // SAFETY: `PeekMessageW(..., PM_REMOVE)` non-blockingly dequeues pending thread messages.
    unsafe {
        let mut msg: Msg = zeroed();
        while PeekMessageW(&raw mut msg, null_mut(), 0, 0, PM_REMOVE) != 0 {
            if msg.message == WM_QUIT {
                with_queue_mut(queue_ptr, Win32QueueState::push_close_dedup);
                saw_quit = true;
            } else {
                let _ = TranslateMessage(&raw const msg);
                let _ = DispatchMessageW(&raw const msg);
            }
        }
    }
    saw_quit
}

#[allow(unsafe_code)]
fn register_window_class_once(h_instance: *mut c_void) -> Result<(), String> {
    // SAFETY: `IDC_ARROW` (`32512`) is a standard Win32 `MAKEINTRESOURCEW` system cursor constant.
    let h_cursor = unsafe { LoadCursorW(null_mut(), without_provenance::<u16>(IDC_ARROW_ID)) };
    let wcx = WndClassExW {
        cb_size: size_of::<WndClassExW>() as u32,
        style: CS_STYLE,
        lpfn_wnd_proc: Some(wnd_proc),
        cb_cls_extra: 0,
        cb_wnd_extra: 0,
        h_instance,
        h_icon: null_mut(),
        h_cursor,
        hbr_background: null_mut(),
        lpsz_menu_name: null(),
        lpsz_class_name: WINDOW_CLASS_NAME.as_ptr(),
        h_icon_sm: null_mut(),
    };
    // SAFETY: `wcx` is fully initialized with `'static` NUL-terminated `WINDOW_CLASS_NAME`.
    let atom = unsafe { RegisterClassExW(&raw const wcx) };
    if atom == 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(ERROR_CLASS_ALREADY_EXISTS) {
            return Err(format!("Win32 RegisterClassExW failed: {err}"));
        }
    }
    Ok(())
}

#[allow(unsafe_code)]
fn create_native_window(
    config: &WindowConfig,
    h_instance: *mut c_void,
) -> Result<(*mut c_void, *mut c_void), String> {
    let mut title_wide: Vec<u16> = config.title.encode_utf16().filter(|&c| c != 0).collect();
    title_wide.push(0);

    let mut rect = Rect {
        left: 0,
        top: 0,
        right: i32::try_from(config.width.max(1)).unwrap_or(1280),
        bottom: i32::try_from(config.height.max(1)).unwrap_or(720),
    };
    // SAFETY: `rect` is a valid mutable `RECT` adjusted in-place for `WS_OVERLAPPEDWINDOW`.
    unsafe {
        let _ = AdjustWindowRectEx(&raw mut rect, WS_OVERLAPPEDWINDOW, 0, 0);
    }

    // SAFETY: `WINDOW_CLASS_NAME` is registered and NUL-terminated, and `title_wide` is NUL-terminated.
    let hwnd = unsafe {
        CreateWindowExW(
            0,
            WINDOW_CLASS_NAME.as_ptr(),
            title_wide.as_ptr(),
            WS_OVERLAPPEDWINDOW | WS_VISIBLE,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            rect.right.saturating_sub(rect.left).max(1),
            rect.bottom.saturating_sub(rect.top).max(1),
            null_mut(),
            null_mut(),
            h_instance,
            null_mut(),
        )
    };
    if hwnd.is_null() {
        return Err(format!(
            "Win32 CreateWindowExW failed: {}",
            io::Error::last_os_error()
        ));
    }

    // SAFETY: `hwnd` is a newly created valid `HWND`; destroy `hwnd` if `GetDC` fails.
    let hdc = unsafe { GetDC(hwnd) };
    if hdc.is_null() {
        let err = io::Error::last_os_error();
        // SAFETY: Cleaning up `hwnd` on early `GetDC` failure before returning `Err`.
        unsafe {
            let _ = DestroyWindow(hwnd);
        }
        return Err(format!("Win32 GetDC failed: {err}"));
    }
    Ok((hwnd, hdc))
}

#[allow(unsafe_code)]
fn query_client_size(hwnd: *mut c_void, fallback_w: u32, fallback_h: u32) -> (u32, u32) {
    let mut rect = Rect::default();
    // SAFETY: `hwnd` is a valid `HWND` and `rect` is stack-allocated writable memory.
    if unsafe { GetClientRect(hwnd, &raw mut rect) == 0 } {
        return (fallback_w, fallback_h);
    }
    let w = u32::try_from(rect.right.saturating_sub(rect.left)).unwrap_or(fallback_w);
    let h = u32::try_from(rect.bottom.saturating_sub(rect.top)).unwrap_or(fallback_h);
    if w == 0 || h == 0 {
        (fallback_w, fallback_h)
    } else {
        (w, h)
    }
}

#[allow(unsafe_code)]
fn read_modifiers_state() -> ModifiersState {
    // SAFETY: `GetKeyState` reads thread message-synchronized virtual-key state in `user32.dll`.
    unsafe {
        let down = |vk: i32| (GetKeyState(vk) as u16 & 0x8000) != 0;
        ModifiersState {
            ctrl: down(VK_CONTROL),
            shift: down(VK_SHIFT),
            alt: down(VK_MENU),
            meta: down(VK_LWIN) || down(VK_RWIN),
        }
    }
}

#[allow(unsafe_code)]
unsafe extern "system" fn wnd_proc(
    hwnd: *mut c_void,
    msg: u32,
    w_param: usize,
    l_param: isize,
) -> isize {
    if msg == WM_ERASEBKGND {
        return 1;
    }
    if msg == WM_PAINT {
        // SAFETY: Validates the entire client update region so Win32 stops synthesizing `WM_PAINT`.
        unsafe {
            let _ = ValidateRect(hwnd, null());
        }
    }
    // SAFETY: Queries `GWLP_USERDATA` on `hwnd` (0 prior to attachment / after detach).
    let raw_ptr = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) };
    if raw_ptr == 0 {
        if msg == WM_PAINT {
            return 0;
        }
        // SAFETY: Forwards early/teardown Win32 messages to the OS default window procedure.
        return unsafe { DefWindowProcW(hwnd, msg, w_param, l_param) };
    }
    let queue_ptr = with_exposed_provenance::<RefCell<Win32QueueState>>(raw_ptr as usize);
    if let Some(Some(handled)) = with_queue_mut(queue_ptr, |q| {
        translate_and_enqueue_msg(q, msg, w_param, l_param)
    }) {
        return handled;
    }
    // SAFETY: Forwards unhandled Win32 messages to the OS default window procedure.
    unsafe { DefWindowProcW(hwnd, msg, w_param, l_param) }
}

fn translate_and_enqueue_msg(
    queue: &mut Win32QueueState,
    msg: u32,
    w_param: usize,
    l_param: isize,
) -> Option<isize> {
    match msg {
        WM_PAINT | WM_MIA_WAKE => {
            queue.push_redraw_dedup();
            Some(0)
        }
        WM_SIZE => {
            let raw = l_param as usize;
            let width = u32::from((raw & 0xFFFF) as u16);
            let height = u32::from(((raw >> 16) & 0xFFFF) as u16);
            queue.events.push(WindowEvent::Resized { width, height });
            queue.push_redraw_dedup();
            Some(0)
        }
        WM_DPICHANGED => {
            let dpi = u32::from((w_param & 0xFFFF) as u16);
            if dpi > 0 {
                queue
                    .events
                    .push(WindowEvent::ScaleFactorChanged(dpi_to_scale_factor(dpi)));
                queue.push_redraw_dedup();
            }
            Some(0)
        }
        WM_MOUSEMOVE => {
            let (x, y) = unpack_signed_coords(l_param);
            queue.events.push(WindowEvent::PointerMoved { x, y });
            Some(0)
        }
        WM_LBUTTONDOWN | WM_LBUTTONUP | WM_RBUTTONDOWN | WM_RBUTTONUP | WM_MBUTTONDOWN
        | WM_MBUTTONUP => {
            let (button, pressed) = decode_win32_mouse_button(msg);
            let (x, y) = unpack_signed_coords(l_param);
            queue.events.push(WindowEvent::PointerButton {
                button,
                pressed,
                x,
                y,
            });
            Some(0)
        }
        WM_MOUSEWHEEL | WM_MOUSEHWHEEL => {
            queue
                .events
                .push(decode_win32_wheel_event(msg == WM_MOUSEHWHEEL, w_param));
            Some(0)
        }
        WM_KEYDOWN | WM_KEYUP | WM_SYSKEYDOWN | WM_SYSKEYUP => {
            enqueue_key_event(queue, msg, w_param)
        }
        WM_CHAR => {
            let unit = (w_param & 0xFFFF) as u16;
            if let Some(ch) = decode_wm_char(unit, &mut queue.pending_high_surrogate) {
                queue.events.push(WindowEvent::TextInput(ch.to_string()));
            }
            Some(0)
        }
        WM_CLOSE => {
            queue.push_close_dedup();
            Some(0)
        }
        WM_DESTROY => {
            queue.destroyed = true;
            queue.push_close_dedup();
            post_quit_zero();
            Some(0)
        }
        _ => None,
    }
}

#[allow(unsafe_code)]
fn post_quit_zero() {
    // SAFETY: Enqueues `WM_QUIT(0)` on the current Win32 UI thread's message queue.
    unsafe {
        PostQuitMessage(0);
    }
}

fn enqueue_key_event(queue: &mut Win32QueueState, msg: u32, w_param: usize) -> Option<isize> {
    let vk = (w_param & 0xFFFF) as u32;
    let pressed = matches!(msg, WM_KEYDOWN | WM_SYSKEYDOWN);
    if let Some(code) = translate_win32_vk(vk) {
        queue.events.push(WindowEvent::Key {
            code,
            pressed,
            modifiers: read_modifiers_state(),
        });
    }
    matches!(msg, WM_KEYDOWN | WM_KEYUP).then_some(0)
}

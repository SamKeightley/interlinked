//! Zero-dependency native OS desktop window contract, `0.0%`-idle blocking event loop
//! ([`WindowControlFlow::WaitIdle`]), thread-safe [`WindowWaker`], HiDPI/IME [`FramePresenter`],
//! deterministic headless runner ([`run_headless_window`]), and 32-bit top-down BGRA BMP encoder
//! ([`encode_bmp_bgra32`]).

#![forbid(unsafe_code)]

use std::sync::Arc;
#[cfg(windows)]
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::hal::atspi_dbus::ImeCandidateRect;
use crate::rhi::DamageRect;

/// Exact byte size of a standard uncompressed 32-bit BMP header (`14B` file + `40B` DIB info).
const BMP_HEADER_BYTES: usize = 54;
const BMP_FILE_HEADER_BYTES: u32 = 14;
const BMP_INFO_HEADER_BYTES: u32 = 40;
const BMP_PPM_96_DPI: i32 = 3780;

/// Emergency cap preventing infinite `PollNext` loops when `max_frames` is `None` in headless tests.
const MAX_UNBOUNDED_HEADLESS_FRAMES: u64 = 10_000;

const SYNTHETIC_REDRAW: [WindowEvent; 1] = [WindowEvent::RedrawRequested];

/// Creation and frame-budget parameters for [`run_desktop_window`] and [`run_headless_window`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowConfig {
    pub title: String,
    pub width: u32,
    pub height: u32,
    pub max_frames: Option<u64>,
}

impl Default for WindowConfig {
    fn default() -> Self {
        Self {
            title: "Interlinked — Mia Workstation".to_owned(),
            width: 1280,
            height: 720,
            max_frames: None,
        }
    }
}

/// Active keyboard modifier state accompanying [`WindowEvent::Key`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[allow(clippy::struct_excessive_bools)]
pub struct ModifiersState {
    pub ctrl: bool,
    pub shift: bool,
    pub alt: bool,
    pub meta: bool,
}

/// Physical pointer button identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MouseButton {
    Left,
    Right,
    Middle,
}

/// Logical keyboard key translated from native OS virtual-key codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyCode {
    Escape,
    Enter,
    Backspace,
    Tab,
    Space,
    Up,
    Down,
    Left,
    Right,
    Home,
    End,
    PageUp,
    PageDown,
    F1,
    F2,
    F3,
    F4,
    F5,
    F9,
    Char(char),
}

/// Normalized OS window, pointer, keyboard, text/IME, and lifecycle event.
#[derive(Debug, Clone, PartialEq)]
pub enum WindowEvent {
    Resized {
        width: u32,
        height: u32,
    },
    ScaleFactorChanged(f32),
    PointerMoved {
        x: f32,
        y: f32,
    },
    PointerButton {
        button: MouseButton,
        pressed: bool,
        x: f32,
        y: f32,
    },
    MouseWheel {
        delta_x: f32,
        delta_y: f32,
    },
    Key {
        code: KeyCode,
        pressed: bool,
        modifiers: ModifiersState,
    },
    TextInput(String),
    RedrawRequested,
    CloseRequested,
}

/// Scheduling directive returned by the application frame callback after each event batch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WindowControlFlow {
    /// Blocks inside OS kernel event wait (`GetMessageW` / `XNextEvent`) with `0.0%` CPU wakeups (`UIG-01`).
    WaitIdle,
    /// Schedules another frame pass immediately.
    PollNext,
    /// Closes the window and exits the loop cleanly.
    Exit,
}

#[derive(Debug)]
struct WindowWakerInner {
    woken: AtomicBool,
    #[cfg(windows)]
    hwnd_usize: AtomicUsize,
}

/// Thread-safe (`Clone + Send + Sync`) wake handle enabling background worker or PTY threads to
/// wake a [`WindowControlFlow::WaitIdle`] event loop immediately without polling timers.
#[derive(Debug, Clone)]
pub struct WindowWaker {
    inner: Arc<WindowWakerInner>,
}

impl Default for WindowWaker {
    fn default() -> Self {
        Self::new()
    }
}

impl WindowWaker {
    /// Creates an unattached thread-safe window waker.
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: Arc::new(WindowWakerInner {
                woken: AtomicBool::new(false),
                #[cfg(windows)]
                hwnd_usize: AtomicUsize::new(0),
            }),
        }
    }

    /// Signals the event loop to wake from [`WindowControlFlow::WaitIdle`].
    ///
    /// Coalesces duplicate wakeups until the event loop begins its next frame pass, returning
    /// `true` when this call newly transitioned the waker into the signaled state (and, when
    /// attached to a live Win32 `HWND`, posted `WM_APP + 1` via `PostMessageW`).
    pub fn wake(&self) -> bool {
        let newly_woken = !self.inner.woken.swap(true, Ordering::AcqRel);
        #[cfg(windows)]
        if newly_woken {
            let hwnd = self.inner.hwnd_usize.load(Ordering::Acquire);
            if hwnd != 0 && !super::window_win32::post_wake_message(hwnd) {
                return false;
            }
        }
        newly_woken
    }

    /// Returns `true` when a wakeup is currently pending consumption by the event loop.
    #[must_use]
    pub fn is_woken(&self) -> bool {
        self.inner.woken.load(Ordering::Acquire)
    }

    pub(super) fn take_woken(&self) -> bool {
        self.inner.woken.swap(false, Ordering::AcqRel)
    }

    #[cfg(windows)]
    pub(super) fn attach_win32_hwnd(&self, hwnd_usize: usize) {
        self.inner.hwnd_usize.store(hwnd_usize, Ordering::Release);
    }

    #[cfg(windows)]
    pub(super) fn detach_win32_hwnd(&self) {
        self.inner.hwnd_usize.store(0, Ordering::Release);
    }
}

/// Software/hybrid RGBA8 surface presenter and physical-caret OS IME bridge passed to frame callbacks.
pub trait FramePresenter {
    /// Presents a top-down `width x height` RGBA8 pixel buffer (`4` bytes/pixel) with dirty `damage`.
    fn present_rgba8(&mut self, width: u32, height: u32, rgba8: &[u8], damage: &[DamageRect]);

    /// Updates the physical caret and line-exclusion rectangle for native OS IME candidate popups.
    fn set_ime_cursor_area(&mut self, rect: ImeCandidateRect);
}

/// Encodes a top-down `width x height` `rgba8` buffer into a valid uncompressed 32-bit BGRA `.bmp`
/// image (`14-byte` `BITMAPFILEHEADER` + `40-byte` `BITMAPINFOHEADER` with `biHeight = -(height as i32)`).
#[must_use]
pub fn encode_bmp_bgra32(width: u32, height: u32, rgba8: &[u8]) -> Vec<u8> {
    let pixel_count = (width as usize).saturating_mul(height as usize);
    let pixel_bytes = pixel_count.saturating_mul(4);
    let total_bytes = BMP_HEADER_BYTES.saturating_add(pixel_bytes);

    let mut out = Vec::with_capacity(total_bytes);
    write_bmp_headers(&mut out, width, height, pixel_bytes, total_bytes);

    for px in rgba8.as_chunks::<4>().0.iter().take(pixel_count) {
        out.extend_from_slice(&[px[2], px[1], px[0], px[3]]);
    }
    if out.len() < total_bytes {
        out.resize(total_bytes, 0);
    }
    out
}

fn write_bmp_headers(
    dst: &mut Vec<u8>,
    width: u32,
    height: u32,
    pixel_bytes: usize,
    total_bytes: usize,
) {
    let file_size = u32::try_from(total_bytes).unwrap_or(u32::MAX);
    let image_size = u32::try_from(pixel_bytes).unwrap_or(u32::MAX);
    let data_offset = BMP_FILE_HEADER_BYTES + BMP_INFO_HEADER_BYTES;
    let bi_width = i32::try_from(width).unwrap_or(i32::MAX);
    let bi_height = i32::try_from(height).unwrap_or(i32::MAX).saturating_neg();

    // 14-byte BITMAPFILEHEADER + 40-byte top-down 32bpp BI_RGB BITMAPINFOHEADER.
    dst.extend_from_slice(b"BM");
    dst.extend_from_slice(&file_size.to_le_bytes());
    dst.extend_from_slice(&0u32.to_le_bytes());
    dst.extend_from_slice(&data_offset.to_le_bytes());
    dst.extend_from_slice(&BMP_INFO_HEADER_BYTES.to_le_bytes());
    dst.extend_from_slice(&bi_width.to_le_bytes());
    dst.extend_from_slice(&bi_height.to_le_bytes());
    dst.extend_from_slice(&1u16.to_le_bytes());
    dst.extend_from_slice(&32u16.to_le_bytes());
    dst.extend_from_slice(&0u32.to_le_bytes());
    dst.extend_from_slice(&image_size.to_le_bytes());
    dst.extend_from_slice(&BMP_PPM_96_DPI.to_le_bytes());
    dst.extend_from_slice(&BMP_PPM_96_DPI.to_le_bytes());
    dst.extend_from_slice(&0u32.to_le_bytes());
    dst.extend_from_slice(&0u32.to_le_bytes());
}

/// Deterministic telemetry and final framebuffer captured by [`run_headless_window`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeadlessWindowReport {
    pub frames_executed: u64,
    pub presents_submitted: u64,
    pub idle_waits: u64,
    pub last_width: u32,
    pub last_height: u32,
    pub last_rgba8: Vec<u8>,
    pub last_ime_rect: Option<ImeCandidateRect>,
}

struct HeadlessPresenter {
    presents_submitted: u64,
    last_width: u32,
    last_height: u32,
    last_rgba8: Vec<u8>,
    last_ime_rect: Option<ImeCandidateRect>,
}

impl HeadlessPresenter {
    const fn new(width: u32, height: u32) -> Self {
        Self {
            presents_submitted: 0,
            last_width: width,
            last_height: height,
            last_rgba8: Vec::new(),
            last_ime_rect: None,
        }
    }

    fn into_report(self, frames_executed: u64, idle_waits: u64) -> HeadlessWindowReport {
        HeadlessWindowReport {
            frames_executed,
            presents_submitted: self.presents_submitted,
            idle_waits,
            last_width: self.last_width,
            last_height: self.last_height,
            last_rgba8: self.last_rgba8,
            last_ime_rect: self.last_ime_rect,
        }
    }
}

impl FramePresenter for HeadlessPresenter {
    fn present_rgba8(&mut self, width: u32, height: u32, rgba8: &[u8], _damage: &[DamageRect]) {
        self.presents_submitted = self.presents_submitted.saturating_add(1);
        self.last_width = width;
        self.last_height = height;
        self.last_rgba8.clear();
        self.last_rgba8.extend_from_slice(rgba8);
    }

    fn set_ime_cursor_area(&mut self, rect: ImeCandidateRect) {
        self.last_ime_rect = Some(rect);
    }
}

struct HeadlessLoopState {
    batch_idx: usize,
    pending_synthetic_redraw: bool,
    frames_executed: u64,
    idle_waits: u64,
}

impl HeadlessLoopState {
    const fn new(scripted_empty: bool) -> Self {
        Self {
            batch_idx: 0,
            pending_synthetic_redraw: scripted_empty,
            frames_executed: 0,
            idle_waits: 0,
        }
    }

    fn next_batch<'a>(
        &mut self,
        scripted_batches: &'a [Vec<WindowEvent>],
    ) -> Option<&'a [WindowEvent]> {
        if self.pending_synthetic_redraw {
            self.pending_synthetic_redraw = false;
            return Some(&SYNTHETIC_REDRAW);
        }
        let batch = scripted_batches.get(self.batch_idx)?;
        self.batch_idx += 1;
        Some(batch.as_slice())
    }

    fn complete_frame(
        &mut self,
        flow: WindowControlFlow,
        max_frames: Option<u64>,
        woken: bool,
        total_batches: usize,
    ) -> bool {
        self.frames_executed = self.frames_executed.saturating_add(1);
        let frame_cap = max_frames.unwrap_or(MAX_UNBOUNDED_HEADLESS_FRAMES);
        if self.frames_executed >= frame_cap {
            return false;
        }
        match flow {
            WindowControlFlow::Exit => false,
            WindowControlFlow::PollNext => {
                self.pending_synthetic_redraw = self.batch_idx >= total_batches;
                true
            }
            WindowControlFlow::WaitIdle => {
                self.idle_waits = self.idle_waits.saturating_add(1);
                self.pending_synthetic_redraw = woken;
                woken || self.batch_idx < total_batches
            }
        }
    }
}

/// Executes the window event-loop contract deterministically in memory without an OS display server,
/// capturing presented RGBA8 pixels, IME cursor anchors, and `WaitIdle` sleep transitions.
pub fn run_headless_window<F>(
    config: WindowConfig,
    scripted_batches: &[Vec<WindowEvent>],
    mut handler: F,
) -> HeadlessWindowReport
where
    F: FnMut(&[WindowEvent], &mut dyn FramePresenter, &WindowWaker) -> WindowControlFlow,
{
    let mut presenter = HeadlessPresenter::new(config.width, config.height);
    if config.max_frames == Some(0) {
        return presenter.into_report(0, 0);
    }

    let waker = WindowWaker::new();
    let mut state = HeadlessLoopState::new(scripted_batches.is_empty());

    while let Some(batch) = state.next_batch(scripted_batches) {
        let _ = waker.take_woken();
        let flow = handler(batch, &mut presenter, &waker);
        if !state.complete_frame(
            flow,
            config.max_frames,
            waker.take_woken(),
            scripted_batches.len(),
        ) {
            break;
        }
    }

    presenter.into_report(state.frames_executed, state.idle_waits)
}

/// Opens a native OS desktop window and runs the blocking `0.0%`-idle [`WindowControlFlow::WaitIdle`]
/// event loop, returning the total number of executed frames on clean exit.
///
/// # Errors
/// Returns a descriptive `Err(String)` when no active GUI display server is available or when
/// native OS window creation fails.
pub fn run_desktop_window<F>(config: WindowConfig, handler: F) -> Result<u64, String>
where
    F: FnMut(&[WindowEvent], &mut dyn FramePresenter, &WindowWaker) -> WindowControlFlow,
{
    #[cfg(windows)]
    {
        super::window_win32::run_win32_window(config, handler)
    }
    #[cfg(not(windows))]
    {
        let _ = (config, handler);
        Err(
            "no active GUI display server detected; use --headless-frame or --screenshot <file.bmp>"
                .to_owned(),
        )
    }
}

/// Pure-Rust Win32 virtual-key, UTF-16 `WM_CHAR`, coordinate, wheel, and DPI translators.
#[cfg(any(windows, test))]
pub(super) const fn translate_win32_vk(vk: u32) -> Option<KeyCode> {
    match vk {
        0x1B => Some(KeyCode::Escape),
        0x0D => Some(KeyCode::Enter),
        0x08 => Some(KeyCode::Backspace),
        0x09 => Some(KeyCode::Tab),
        0x20 => Some(KeyCode::Space),
        0x26 => Some(KeyCode::Up),
        0x28 => Some(KeyCode::Down),
        0x25 => Some(KeyCode::Left),
        0x27 => Some(KeyCode::Right),
        0x24 => Some(KeyCode::Home),
        0x23 => Some(KeyCode::End),
        0x21 => Some(KeyCode::PageUp),
        0x22 => Some(KeyCode::PageDown),
        0x70 => Some(KeyCode::F1),
        0x71 => Some(KeyCode::F2),
        0x72 => Some(KeyCode::F3),
        0x73 => Some(KeyCode::F4),
        0x74 => Some(KeyCode::F5),
        0x78 => Some(KeyCode::F9),
        other => translate_win32_printable_vk(other),
    }
}

#[cfg(any(windows, test))]
const fn translate_win32_printable_vk(vk: u32) -> Option<KeyCode> {
    match vk {
        0x30..=0x39 => Some(KeyCode::Char((vk as u8) as char)),
        0x41..=0x5A => Some(KeyCode::Char(((vk as u8) + 32) as char)),
        0xBA => Some(KeyCode::Char(';')),
        0xBB => Some(KeyCode::Char('=')),
        0xBC => Some(KeyCode::Char(',')),
        0xBD => Some(KeyCode::Char('-')),
        0xBE => Some(KeyCode::Char('.')),
        0xBF => Some(KeyCode::Char('/')),
        0xC0 => Some(KeyCode::Char('`')),
        0xDB => Some(KeyCode::Char('[')),
        0xDC => Some(KeyCode::Char('\\')),
        0xDD => Some(KeyCode::Char(']')),
        0xDE => Some(KeyCode::Char('\'')),
        _ => None,
    }
}

#[cfg(any(windows, test))]
pub(super) fn decode_wm_char(
    code_unit: u16,
    pending_high_surrogate: &mut Option<u16>,
) -> Option<char> {
    if (0xD800..=0xDBFF).contains(&code_unit) {
        *pending_high_surrogate = Some(code_unit);
        return None;
    }
    if (0xDC00..=0xDFFF).contains(&code_unit) {
        let high = (*pending_high_surrogate).take()?;
        return char::decode_utf16([high, code_unit]).next()?.ok();
    }
    *pending_high_surrogate = None;
    let ch = char::from_u32(u32::from(code_unit))?;
    (ch >= ' ' && ch != '\x7F').then_some(ch)
}

#[cfg(any(windows, test))]
pub(super) const fn unpack_signed_coords(l_param: isize) -> (f32, f32) {
    let raw = l_param as u32;
    let x = ((raw & 0xFFFF) as u16) as i16;
    let y = (((raw >> 16) & 0xFFFF) as u16) as i16;
    (x as f32, y as f32)
}

#[cfg(any(windows, test))]
pub(super) fn wheel_delta_lines(w_param: usize) -> f32 {
    let raw_delta = (((w_param >> 16) & 0xFFFF) as u16) as i16;
    f32::from(raw_delta) / 120.0
}

#[cfg(any(windows, test))]
pub(super) const fn decode_win32_mouse_button(msg: u32) -> (MouseButton, bool) {
    match msg {
        0x0201 => (MouseButton::Left, true),
        0x0202 => (MouseButton::Left, false),
        0x0204 => (MouseButton::Right, true),
        0x0205 => (MouseButton::Right, false),
        0x0207 => (MouseButton::Middle, true),
        _ => (MouseButton::Middle, false),
    }
}

#[cfg(any(windows, test))]
pub(super) fn decode_win32_wheel_event(horizontal: bool, w_param: usize) -> WindowEvent {
    let lines = wheel_delta_lines(w_param);
    let (delta_x, delta_y) = if horizontal {
        (lines, 0.0)
    } else {
        (0.0, lines)
    };
    WindowEvent::MouseWheel { delta_x, delta_y }
}

#[cfg(any(windows, test))]
pub(super) fn dpi_to_scale_factor(dpi: u32) -> f32 {
    if dpi == 0 {
        1.0
    } else {
        ((dpi as f32) / 96.0).clamp(0.5, 8.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_clone_send_sync<T: Clone + Send + Sync>() {}

    #[test]
    fn window_config_defaults_and_thread_safe_waker_coalescing() {
        assert_clone_send_sync::<WindowWaker>();

        let cfg = WindowConfig::default();
        assert_eq!(cfg.title, "Interlinked — Mia Workstation");
        assert_eq!(cfg.width, 1280);
        assert_eq!(cfg.height, 720);
        assert_eq!(cfg.max_frames, None);

        let waker = WindowWaker::new();
        assert!(!waker.is_woken());

        let bg_waker = waker.clone();
        let first_signal = std::thread::spawn(move || bg_waker.wake())
            .join()
            .expect("join waker thread");
        assert!(first_signal);
        assert!(waker.is_woken());
        assert!(!waker.wake());
        assert!(waker.take_woken());
        assert!(!waker.is_woken());
        assert!(waker.wake());
    }

    #[test]
    fn encode_bmp_bgra32_header_magic_exact_size_and_bgra_channel_order() {
        let rgba8: [u8; 24] = [
            0xAA, 0xBB, 0xCC, 0xFF, // (0, 0) -> BGRA = CC BB AA FF
            0x11, 0x22, 0x33, 0x80, // (1, 0) -> BGRA = 33 22 11 80
            0x01, 0x02, 0x03, 0x04, // (2, 0)
            0x10, 0x20, 0x30, 0x40, // (0, 1)
            0x55, 0x66, 0x77, 0x88, // (1, 1)
            0xFE, 0xDC, 0xBA, 0x98, // (2, 1)
        ];
        let bmp = encode_bmp_bgra32(3, 2, &rgba8);

        assert_eq!(&bmp[0..2], b"BM");
        assert_eq!(bmp.len(), 54 + 3 * 2 * 4);
        assert_eq!(u32::from_le_bytes([bmp[2], bmp[3], bmp[4], bmp[5]]), 78);
        assert_eq!(u32::from_le_bytes([bmp[10], bmp[11], bmp[12], bmp[13]]), 54);
        assert_eq!(u32::from_le_bytes([bmp[14], bmp[15], bmp[16], bmp[17]]), 40);
        assert_eq!(i32::from_le_bytes([bmp[18], bmp[19], bmp[20], bmp[21]]), 3);
        assert_eq!(i32::from_le_bytes([bmp[22], bmp[23], bmp[24], bmp[25]]), -2);
        assert_eq!(u16::from_le_bytes([bmp[26], bmp[27]]), 1);
        assert_eq!(u16::from_le_bytes([bmp[28], bmp[29]]), 32);
        assert_eq!(u32::from_le_bytes([bmp[30], bmp[31], bmp[32], bmp[33]]), 0);

        assert_eq!(&bmp[54..58], &[0xCC, 0xBB, 0xAA, 0xFF]);
        assert_eq!(&bmp[58..62], &[0x33, 0x22, 0x11, 0x80]);
        assert_eq!(&bmp[74..78], &[0xBA, 0xDC, 0xFE, 0x98]);

        let padded = encode_bmp_bgra32(2, 2, &[0x12, 0x34, 0x56, 0x78]);
        assert_eq!(padded.len(), 54 + 16);
        assert_eq!(&padded[54..58], &[0x56, 0x34, 0x12, 0x78]);
        assert_eq!(&padded[58..70], &[0u8; 12]);
    }

    #[test]
    fn headless_window_driver_wait_idle_waker_ime_and_close_requested() {
        let batches = vec![
            vec![
                WindowEvent::Resized {
                    width: 2,
                    height: 1,
                },
                WindowEvent::RedrawRequested,
            ],
            vec![WindowEvent::CloseRequested],
        ];
        let expected_ime = ImeCandidateRect::from_caret(
            DamageRect::new(40, 64, 2, 18),
            DamageRect::new(16, 64, 320, 18),
            1.5,
            true,
        );

        let mut woke_once = false;
        let report = run_headless_window(
            WindowConfig {
                title: "Headless Test".to_owned(),
                width: 2,
                height: 1,
                max_frames: None,
            },
            &batches,
            |events, presenter, waker| {
                if events.contains(&WindowEvent::CloseRequested) {
                    return WindowControlFlow::Exit;
                }
                presenter.set_ime_cursor_area(expected_ime);
                let pixel = if woke_once {
                    [0x10, 0x20, 0x30, 0xFF, 0x40, 0x50, 0x60, 0xFF]
                } else {
                    woke_once = true;
                    assert!(waker.wake());
                    [0x01, 0x02, 0x03, 0xFF, 0x04, 0x05, 0x06, 0xFF]
                };
                presenter.present_rgba8(2, 1, &pixel, &[DamageRect::new(0, 0, 2, 1)]);
                WindowControlFlow::WaitIdle
            },
        );

        assert_eq!(report.frames_executed, 3);
        assert_eq!(report.presents_submitted, 2);
        assert_eq!(report.idle_waits, 2);
        assert_eq!(report.last_width, 2);
        assert_eq!(report.last_height, 1);
        assert_eq!(
            report.last_rgba8,
            vec![0x10, 0x20, 0x30, 0xFF, 0x40, 0x50, 0x60, 0xFF]
        );
        assert_eq!(report.last_ime_rect, Some(expected_ime));

        let bmp = encode_bmp_bgra32(report.last_width, report.last_height, &report.last_rgba8);
        assert_eq!(bmp.len(), 54 + 8);
        assert_eq!(&bmp[54..58], &[0x30, 0x20, 0x10, 0xFF]);
    }

    #[test]
    fn headless_window_driver_poll_next_honors_max_frames_without_idle_waits() {
        let report = run_headless_window(
            WindowConfig {
                max_frames: Some(4),
                ..WindowConfig::default()
            },
            &[],
            |events, presenter, _waker| {
                assert_eq!(events, &[WindowEvent::RedrawRequested]);
                presenter.present_rgba8(1, 1, &[0xFF, 0x00, 0x80, 0xFF], &[]);
                WindowControlFlow::PollNext
            },
        );

        assert_eq!(report.frames_executed, 4);
        assert_eq!(report.presents_submitted, 4);
        assert_eq!(report.idle_waits, 0);
        assert_eq!(report.last_width, 1);
        assert_eq!(report.last_height, 1);
    }

    #[test]
    fn win32_virtual_key_translation() {
        for (vk, expected) in [
            (0x1B, Some(KeyCode::Escape)),
            (0x0D, Some(KeyCode::Enter)),
            (0x08, Some(KeyCode::Backspace)),
            (0x09, Some(KeyCode::Tab)),
            (0x20, Some(KeyCode::Space)),
            (0x26, Some(KeyCode::Up)),
            (0x28, Some(KeyCode::Down)),
            (0x25, Some(KeyCode::Left)),
            (0x27, Some(KeyCode::Right)),
            (0x24, Some(KeyCode::Home)),
            (0x23, Some(KeyCode::End)),
            (0x21, Some(KeyCode::PageUp)),
            (0x22, Some(KeyCode::PageDown)),
            (0x70, Some(KeyCode::F1)),
            (0x71, Some(KeyCode::F2)),
            (0x72, Some(KeyCode::F3)),
            (0x73, Some(KeyCode::F4)),
            (0x74, Some(KeyCode::F5)),
            (0x78, Some(KeyCode::F9)),
            (u32::from(b'0'), Some(KeyCode::Char('0'))),
            (u32::from(b'S'), Some(KeyCode::Char('s'))),
            (0xBF, Some(KeyCode::Char('/'))),
            (0xFF, None),
        ] {
            assert_eq!(translate_win32_vk(vk), expected);
        }
    }

    #[test]
    fn win32_char_surrogate_mouse_and_dpi_translation() {
        let mut pending = None;
        assert_eq!(decode_wm_char(0x0013, &mut pending), None);
        assert_eq!(decode_wm_char(0x007F, &mut pending), None);
        assert_eq!(decode_wm_char(u16::from(b'M'), &mut pending), Some('M'));
        assert_eq!(decode_wm_char(0xD83E, &mut pending), None);
        assert_eq!(decode_wm_char(0xDD80, &mut pending), Some('🦀'));

        let packed = (((245_i16 as u16 as u32) << 16) | ((-10_i16 as u16) as u32)) as isize;
        assert_eq!(unpack_signed_coords(packed), (-10.0, 245.0));
        assert_eq!(decode_win32_mouse_button(0x0201), (MouseButton::Left, true));
        assert_eq!(
            decode_win32_wheel_event(false, (240_u16 as usize) << 16),
            WindowEvent::MouseWheel {
                delta_x: 0.0,
                delta_y: 2.0,
            }
        );
        assert_eq!(wheel_delta_lines(((-120_i16 as u16) as usize) << 16), -1.0);
        assert_eq!(dpi_to_scale_factor(0), 1.0);
        assert_eq!(dpi_to_scale_factor(144), 1.5);
    }
}

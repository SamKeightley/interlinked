//! Pure-Rust OS display-HAL state machines enforcing ArtCraft `winit` (`W43`, `W51`, `W52`) and
//! `egui` (`E2`, `E3`) presentation and input invariants without OS FFI.
//!
//! - [`WaylandFrameWatchdog`] (`W43`): recovers cleanly when a Wayland compositor drops a
//!   `wl_surface::frame` callback instead of stalling rendering indefinitely.
//! - [`LiveResizePumpState`] (`W51`): drives periodic redraw ticks during modal live-resize loops
//!   (e.g., macOS `NSRunLoopCommonModes` timer pumping).
//! - [`MenuLoopKeyFlusher`] (`W52`): tracks held logical [`KeyCode`]s and flushes stuck keys when
//!   entering a modal OS menu loop (e.g., Win32 `WM_ENTERMENULOOP`).
//! - [`clamp_swapchain_extent`] (`E2`/`E3`): clamps swapchain extents safely into
//!   `1..=max_texture_dim.max(1)` to prevent zero-size or over-limit GPU surface panics.

#![forbid(unsafe_code)]

use crate::hal::KeyCode;

/// Default Wayland frame-callback watchdog timeout in milliseconds (`W43`).
pub const DEFAULT_FRAME_WATCHDOG_MS: u64 = 100;

/// Wayland `wl_surface::frame` callback watchdog (`W43`).
///
/// Prevents compositor-dropped frame callbacks from freezing the render loop permanently by
/// signaling recovery once `timeout_ms` elapses without a matching callback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WaylandFrameWatchdog {
    timeout_ms: u64,
    armed_at_ms: Option<u64>,
    last_callback_ms: Option<u64>,
    recoveries_triggered: u64,
}

impl Default for WaylandFrameWatchdog {
    fn default() -> Self {
        Self::new(DEFAULT_FRAME_WATCHDOG_MS)
    }
}

impl WaylandFrameWatchdog {
    /// Creates a new frame watchdog with a timeout of `timeout_ms` milliseconds (clamped to `>= 1`).
    #[must_use]
    pub const fn new(timeout_ms: u64) -> Self {
        let clamped_timeout = if timeout_ms == 0 { 1 } else { timeout_ms };
        Self {
            timeout_ms: clamped_timeout,
            armed_at_ms: None,
            last_callback_ms: None,
            recoveries_triggered: 0,
        }
    }

    /// Arms the watchdog at `now_ms` when submitting a frame callback request.
    pub fn arm(&mut self, now_ms: u64) {
        self.armed_at_ms = Some(now_ms);
    }

    /// Records a compositor frame callback arrival at `now_ms` and disarms the watchdog.
    pub fn on_frame_callback(&mut self, now_ms: u64) {
        self.armed_at_ms = None;
        self.last_callback_ms = Some(now_ms);
    }

    /// Polls whether the armed frame callback has timed out by `now_ms`.
    ///
    /// When recovery triggers, the watchdog disarms itself and increments
    /// [`Self::recoveries_triggered`] so each stalled frame fires exactly one recovery pulse.
    pub fn poll_recovery_needed(&mut self, now_ms: u64) -> bool {
        let Some(armed_at) = self.armed_at_ms else {
            return false;
        };
        if now_ms.saturating_sub(armed_at) >= self.timeout_ms {
            self.armed_at_ms = None;
            self.recoveries_triggered = self.recoveries_triggered.saturating_add(1);
            true
        } else {
            false
        }
    }

    /// Total number of dropped-callback recoveries triggered over this watchdog's lifetime.
    #[must_use]
    pub const fn recoveries_triggered(&self) -> u64 {
        self.recoveries_triggered
    }

    /// Returns `true` while awaiting a compositor frame callback.
    #[must_use]
    pub const fn is_armed(&self) -> bool {
        self.armed_at_ms.is_some()
    }

    /// Returns the timestamp of the most recent compositor frame callback, if any.
    #[must_use]
    pub const fn last_callback_ms(&self) -> Option<u64> {
        self.last_callback_ms
    }
}

/// Modal menu-loop stuck-key flusher (`W52`, Win32 `WM_ENTERMENULOOP`).
///
/// Tracks currently pressed [`KeyCode`]s without duplicates and drains them on menu-loop entry so
/// the application can synthesize release events for keys whose `WM_KEYUP` OS messages are
/// swallowed by the modal menu loop.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct MenuLoopKeyFlusher {
    held: Vec<KeyCode>,
}

impl MenuLoopKeyFlusher {
    /// Creates an empty held-key tracker.
    #[must_use]
    pub const fn new() -> Self {
        Self { held: Vec::new() }
    }

    /// Records a key-down transition without duplicating already-held keys (e.g., OS key repeat).
    pub fn on_key_down(&mut self, code: KeyCode) {
        if !self.held.contains(&code) {
            self.held.push(code);
        }
    }

    /// Records a key-up transition, removing `code` if currently held.
    pub fn on_key_up(&mut self, code: KeyCode) {
        self.held.retain(|held_key| *held_key != code);
    }

    /// Drains and returns all keys still held when entering an OS modal menu loop.
    #[must_use]
    pub fn flush_on_menu_loop(&mut self) -> Vec<KeyCode> {
        std::mem::take(&mut self.held)
    }

    /// Returns the number of currently held keys.
    #[must_use]
    pub fn held_count(&self) -> usize {
        self.held.len()
    }
}

/// Modal live-resize frame-pump cadence state (`W51`, macOS `NSRunLoopCommonModes` timer).
///
/// Ensures redraws continue at a bounded cadence while the OS blocks the standard run-loop mode
/// during window live-resize drags.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveResizePumpState {
    interval_ms: u64,
    active: bool,
    last_pump_ms: Option<u64>,
}

impl LiveResizePumpState {
    /// Creates a new live-resize pump scheduler with cadence `interval_ms` (clamped to `>= 1`).
    #[must_use]
    pub const fn new(interval_ms: u64) -> Self {
        let clamped_interval = if interval_ms == 0 { 1 } else { interval_ms };
        Self {
            interval_ms: clamped_interval,
            active: false,
            last_pump_ms: None,
        }
    }

    /// Marks the start of a modal live-resize drag at `now_ms`.
    pub fn begin_live_resize(&mut self, now_ms: u64) {
        self.active = true;
        self.last_pump_ms = Some(now_ms);
    }

    /// Marks the end of a modal live-resize drag and stops timer pumping.
    pub fn end_live_resize(&mut self) {
        self.active = false;
        self.last_pump_ms = None;
    }

    /// Returns `true` when live-resize is active and at least `interval_ms` has elapsed since the
    /// previous pump tick, advancing the internal pump timestamp.
    pub fn should_pump_now(&mut self, now_ms: u64) -> bool {
        if !self.active {
            return false;
        }
        match self.last_pump_ms {
            Some(last_ms) if now_ms.saturating_sub(last_ms) < self.interval_ms => false,
            _ => {
                self.last_pump_ms = Some(now_ms);
                true
            }
        }
    }

    /// Returns `true` while a live-resize drag is active.
    #[must_use]
    pub const fn is_active(&self) -> bool {
        self.active
    }
}

/// Clamps a requested swapchain extent into `1..=max_texture_dim.max(1)` (`E2`/`E3`).
///
/// Prevents zero-sized minimized windows and oversized HiDPI surfaces from exceeding GPU adapter
/// texture limits or triggering swapchain validation failures.
#[must_use]
pub fn clamp_swapchain_extent(width: u32, height: u32, max_texture_dim: u32) -> [u32; 2] {
    let upper = max_texture_dim.max(1);
    [width.clamp(1, upper), height.clamp(1, upper)]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wayland_frame_watchdog_w43_recovers_only_on_dropped_callbacks() {
        let mut watchdog = WaylandFrameWatchdog::new(DEFAULT_FRAME_WATCHDOG_MS);
        assert_eq!(watchdog.recoveries_triggered(), 0);
        assert!(!watchdog.is_armed());
        assert!(!watchdog.poll_recovery_needed(500));

        // Normal callback arrives before timeout -> no recovery triggered.
        watchdog.arm(1_000);
        assert!(watchdog.is_armed());
        assert!(!watchdog.poll_recovery_needed(1_050));
        watchdog.on_frame_callback(1_060);
        assert!(!watchdog.is_armed());
        assert_eq!(watchdog.last_callback_ms(), Some(1_060));
        assert!(!watchdog.poll_recovery_needed(2_000));
        assert_eq!(watchdog.recoveries_triggered(), 0);

        // Dropped callback times out at armed_at + 100 ms -> triggers single recovery pulse.
        watchdog.arm(2_000);
        assert!(!watchdog.poll_recovery_needed(2_099));
        assert!(watchdog.poll_recovery_needed(2_100));
        assert_eq!(watchdog.recoveries_triggered(), 1);
        assert!(!watchdog.is_armed());
        // Does not double-trigger until re-armed.
        assert!(!watchdog.poll_recovery_needed(2_500));
        assert_eq!(watchdog.recoveries_triggered(), 1);

        // Re-arming after recovery works cleanly for subsequent stalls.
        watchdog.arm(2_500);
        assert!(watchdog.poll_recovery_needed(2_650));
        assert_eq!(watchdog.recoveries_triggered(), 2);
    }

    #[test]
    fn menu_loop_key_flusher_w52_deduplicates_and_releases_stuck_keys() {
        let mut flusher = MenuLoopKeyFlusher::new();
        assert_eq!(flusher.held_count(), 0);

        // Key repeat must not create duplicate held entries.
        flusher.on_key_down(KeyCode::Char('a'));
        flusher.on_key_down(KeyCode::Char('a'));
        flusher.on_key_down(KeyCode::Space);
        flusher.on_key_down(KeyCode::F4);
        assert_eq!(flusher.held_count(), 3);

        // Normal release removes only the released key.
        flusher.on_key_up(KeyCode::Space);
        flusher.on_key_up(KeyCode::Escape); // releasing an unheld key is a safe no-op
        assert_eq!(flusher.held_count(), 2);

        // Entering Win32 WM_ENTERMENULOOP flushes remaining held keys and clears state.
        let flushed = flusher.flush_on_menu_loop();
        assert_eq!(flushed, vec![KeyCode::Char('a'), KeyCode::F4]);
        assert_eq!(flusher.held_count(), 0);
        assert!(flusher.flush_on_menu_loop().is_empty());
    }

    #[test]
    fn live_resize_pump_state_w51_pumps_only_while_active_at_interval() {
        let mut pump = LiveResizePumpState::new(16);
        assert!(!pump.is_active());
        assert!(!pump.should_pump_now(100));

        pump.begin_live_resize(1_000);
        assert!(pump.is_active());
        assert!(!pump.should_pump_now(1_000));
        assert!(!pump.should_pump_now(1_015));
        assert!(pump.should_pump_now(1_016));
        assert!(!pump.should_pump_now(1_025));
        assert!(pump.should_pump_now(1_032));

        pump.end_live_resize();
        assert!(!pump.is_active());
        assert!(!pump.should_pump_now(2_000));
    }

    #[test]
    fn clamp_swapchain_extent_e2_e3_enforces_valid_bounds() {
        // Minimized 0x0 surface clamps up to 1x1.
        assert_eq!(clamp_swapchain_extent(0, 0, 8192), [1, 1]);
        // Normal extent passes through unchanged.
        assert_eq!(clamp_swapchain_extent(1920, 1080, 8192), [1920, 1080]);
        // Oversized HiDPI extent clamps down to adapter max_texture_dim.
        assert_eq!(clamp_swapchain_extent(20_000, 12_000, 8192), [8192, 8192]);
        // Degenerate max_texture_dim == 0 safely floors at 1.
        assert_eq!(clamp_swapchain_extent(640, 480, 0), [1, 1]);
    }
}

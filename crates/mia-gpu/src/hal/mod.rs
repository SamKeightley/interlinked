//! Quarantined OS & GPU dynamic-loader Hardware Abstraction Layer (`mia_gpu::hal`).
//!
//! Runtime dynamic binding (`LoadLibraryW` / `dlopen`) is isolated strictly inside [`dynlib`] and
//! Win32 desktop windowing inside `window_win32`, whereas the Linux `AT-SPI2` D-Bus wire framer,
//! A11y/IME bridge in [`atspi_dbus`], and cross-platform window contracts in [`window`] enforce
//! `#[forbid(unsafe_code)]`.

pub mod atspi_dbus;
pub mod dynlib;
pub mod window;
#[cfg(windows)]
mod window_win32;

pub use atspi_dbus::{
    A11yBridgeState, A11yDirtyBatch, A11yNodeDelta, A11yRole, DBUS_HEADER_FIELDS_OFFSET,
    DBUS_PROTOCOL_VERSION, DbusBodyBuilder, DbusEndian, DbusMessage, DbusMessageType,
    DbusWireError, ImeCandidateRect, MAX_A11Y_DIRTY_BATCH, is_valid_dbus_object_path,
};
pub use dynlib::{
    DynLibError, HostHalReport, ProbedLibrary, SharedLib, evaluate_hal_report_from_probes,
    probe_host_graphics_hal,
};
pub use window::{
    FramePresenter, HeadlessWindowReport, KeyCode, ModifiersState, MouseButton, WindowConfig,
    WindowControlFlow, WindowEvent, WindowWaker, encode_bmp_bgra32, run_desktop_window,
    run_headless_window,
};

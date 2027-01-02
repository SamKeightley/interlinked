#![forbid(unsafe_code)]
//! `interlinked` unified single-binary Rust CLI library entrypoint (`interlinked` & `il`).

pub mod agent_tui;
mod catalog;
mod commands;
mod detect;
mod eval;
mod hooks;
mod hooks_v22;
mod init;
mod init_off_root;
mod setup_global;
mod validate_kit;
mod workflow;

pub use agent_tui::{DEC_SYNC_BEGIN, DEC_SYNC_END, SynchronizedTuiPresenter};

use std::env;
use std::process::ExitCode;

/// Executes the `interlinked` CLI using `std::env::args()`.
pub fn run_from_env() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let code = commands::dispatch(&args);
    let byte = u8::try_from(code).unwrap_or(1);
    ExitCode::from(byte)
}

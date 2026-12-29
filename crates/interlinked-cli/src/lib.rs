#![forbid(unsafe_code)]
//! `interlinked` unified single-binary Rust CLI library entrypoint (`interlinked` & `il`).

mod catalog;
mod commands;
mod detect;
mod eval;
mod hooks;
mod init;
mod setup_global;
mod validate_kit;
mod workflow;

use std::env;
use std::process::ExitCode;

/// Executes the `interlinked` CLI using `std::env::args()`.
pub fn run_from_env() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let code = commands::dispatch(&args);
    let byte = u8::try_from(code).unwrap_or(1);
    ExitCode::from(byte)
}

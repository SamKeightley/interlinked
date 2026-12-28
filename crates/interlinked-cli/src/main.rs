#![forbid(unsafe_code)]
//! `interlinked` v21 single-binary Rust CLI.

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

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let code = commands::dispatch(&args);
    let byte = u8::try_from(code).unwrap_or(1);
    ExitCode::from(byte)
}

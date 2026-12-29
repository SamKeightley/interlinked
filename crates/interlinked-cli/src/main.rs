#![forbid(unsafe_code)]
//! `interlinked` primary binary entrypoint.

use std::process::ExitCode;

fn main() -> ExitCode {
    interlinked_cli::run_from_env()
}

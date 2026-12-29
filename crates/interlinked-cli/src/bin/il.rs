#![forbid(unsafe_code)]
//! `il` shorthand binary alias entrypoint for `interlinked`.

use std::process::ExitCode;

fn main() -> ExitCode {
    interlinked_cli::run_from_env()
}

//! Core zero-dependency primitives for `interlinked`.
//!
//! Provides strict depth-bounded JSON, fail-closed `.agents/interlinked.toml`
//! configuration, compiled-in + global live-synced pack registry,
//! `.agents/.receipt.json` telemetry, linear-time glob/regex matching,
//! Markdown/frontmatter parsing, secret scanning, Rust lexical scrubbing,
//! and confined filesystem utilities.

#![forbid(unsafe_code)]

pub mod config;
pub mod covering_array;
pub mod distill_roi;
pub mod fs_walk;
pub mod hotspot_scanner;
pub mod json;
pub mod markdown;
pub mod off_root;
pub mod pattern;
pub mod prefixed_id;
pub mod receipt;
pub mod registry;
pub mod secrets;
pub mod sha256;
pub mod source_scan;
pub mod telemetry_safe;
pub mod util;

pub use off_root::{
    AgentStoreMode, OffRootLayout, compute_workspace_slug, off_root_layout, resolve_agent_data_dir,
    resolve_interlinked_home,
};
pub use prefixed_id::PrefixedId;

use std::fmt;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug)]
pub enum CoreError {
    Io(std::io::Error),
    InvalidJson(String),
    MalformedConfig(String),
    PathEscape(String),
    NotFound(String),
}

impl fmt::Display for CoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "I/O error: {err}"),
            Self::InvalidJson(msg) => write!(f, "Invalid JSON: {msg}"),
            Self::MalformedConfig(msg) => write!(f, "Malformed config: {msg}"),
            Self::PathEscape(msg) => write!(f, "Path escape rejected: {msg}"),
            Self::NotFound(msg) => write!(f, "Not found: {msg}"),
        }
    }
}

impl std::error::Error for CoreError {}

impl From<std::io::Error> for CoreError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

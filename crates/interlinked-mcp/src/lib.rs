//! MCP server (stdio + Streamable HTTP), repository verification, skill security
//! scanning, doctor scoring, polyglot symbol map, impact analysis, receipt distillation,
//! and PID-leased task queue for `interlinked` v21.

#![forbid(unsafe_code)]

pub mod distill;
pub mod doctor;
pub mod http;
pub mod map;
pub mod scan;
pub mod server;
pub mod tasks;
pub mod verify;

//! Mid-Stream Parallel `StreamingToolExecutor` & Asymmetric Sibling Abort (`Track B.7`).
//!
//! Launches `ReadOnlyParallel` tools mid-stream as soon as their individual tool block finishes
//! streaming (`notify_slot_ready`, mapped from `content_block_stop`), while the upstream LLM is
//! still streaming subsequent tool blocks or reasoning:
//! - Buffers completed outputs and emits them in **strict original `slot` declaration order** so
//!   transcript history stays 100% deterministic.
//! - **Asymmetric Sibling Abort:** Only a failure in a `MutatingSerial` or `ShellMutating` tool
//!   aborts queued sibling mutations (synthesizing explicit `[Aborted: sibling mutating tool failed]`
//!   error results so zero `tool_use` IDs are ever orphaned). A read-only miss (such as a missing
//!   file or zero grep hits) **never** aborts sibling read calls.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::thread::{self, JoinHandle};

/// Execution concurrency and failure-blast-radius classification for streamed tool calls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamToolClass {
    /// Safe read-only tool (`read_file`, `query_symbol_contract`, `map`, `hotspots`, `status`):
    /// executes immediately in parallel mid-stream; errors do NOT abort sibling reads.
    ReadOnlyParallel,
    /// Workspace-mutating structured tool (`edit_file`, `submit_ast_patch`, `transition`):
    /// executes serially at barrier; failure aborts subsequent queued mutations in the turn.
    MutatingSerial,
    /// Arbitrary shell/process command (`exec`, `bash`): executes serially; non-zero failure
    /// aborts subsequent queued mutations in the turn.
    ShellMutating,
}

/// Classifies built-in and `interlinked_*` MCP tools by concurrency and sibling-abort semantics.
#[must_use]
pub fn classify_stream_tool(tool_name: &str) -> StreamToolClass {
    let lower = tool_name.to_ascii_lowercase();
    if lower.contains("exec") || lower.contains("bash") || lower.contains("shell") {
        return StreamToolClass::ShellMutating;
    }
    if matches!(
        lower.as_str(),
        "interlinked_read_file"
            | "interlinked_query_symbol_contract"
            | "interlinked_map"
            | "interlinked_impact"
            | "interlinked_hotspots"
            | "interlinked_fault_localize"
            | "interlinked_status"
            | "interlinked_verify"
            | "interlinked_doctor"
            | "interlinked_get_rule"
            | "interlinked_get_shard"
            | "interlinked_list_packs"
            | "interlinked_catalog"
            | "interlinked_tool_search"
            | "interlinked_receipt"
            | "interlinked_distill"
            | "interlinked_matrix"
            | "interlinked_check_diff"
            | "interlinked_scan_skills"
            | "interlinked_autonomy_simulate"
            | "read_file"
            | "query_symbol"
            | "semantic_graph"
    ) {
        return StreamToolClass::ReadOnlyParallel;
    }
    StreamToolClass::MutatingSerial
}

/// Outcome returned by a tool handler callback `(output_or_error_text, is_error)`.
pub type ToolExecOutput = (String, bool);

/// Thread-safe tool execution callback invoked mid-stream or at the serial barrier.
pub type SharedToolRunner = Arc<dyn Fn(&str, &str) -> ToolExecOutput + Send + Sync>;

/// Deterministic completed tool result emitted in strict `slot` declaration order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrderedToolResult {
    pub slot: u32,
    pub tool_use_id: String,
    pub tool_name: String,
    pub class: StreamToolClass,
    pub content: String,
    pub is_error: bool,
    pub aborted_by_sibling: bool,
    pub launched_mid_stream: bool,
}

enum SlotExecutionState {
    Accumulating,
    SpawnedReadOnly(JoinHandle<ToolExecOutput>),
    DeferredSerial,
}

struct StreamedSlot {
    id: String,
    name: String,
    class: StreamToolClass,
    args_json: String,
    state: SlotExecutionState,
}

/// Stateful mid-stream tool executor coordinating concurrent `ReadOnlyParallel` threads and
/// barrier-ordered `MutatingSerial` / `ShellMutating` calls.
pub struct StreamingToolExecutor {
    runner: SharedToolRunner,
    slots: BTreeMap<u32, StreamedSlot>,
    has_serial_barrier: bool,
}

impl StreamingToolExecutor {
    /// Creates a new executor backed by `runner`.
    #[must_use]
    pub fn new(runner: SharedToolRunner) -> Self {
        Self {
            runner,
            slots: BTreeMap::new(),
            has_serial_barrier: false,
        }
    }

    /// Registers `ToolCallStart` (`content_block_start` for `tool_use`).
    pub fn on_tool_call_start(
        &mut self,
        slot: u32,
        id: impl Into<String>,
        name: impl Into<String>,
    ) {
        let name_str = name.into();
        let class = classify_stream_tool(&name_str);
        self.slots.insert(
            slot,
            StreamedSlot {
                id: id.into(),
                name: name_str,
                class,
                args_json: String::new(),
                state: SlotExecutionState::Accumulating,
            },
        );
    }

    /// Appends a streamed JSON arguments delta (`ToolCallArgsDelta`).
    pub fn on_tool_args_delta(&mut self, slot: u32, json_chunk: &str) {
        if let Some(entry) = self.slots.get_mut(&slot)
            && matches!(entry.state, SlotExecutionState::Accumulating)
        {
            entry.args_json.push_str(json_chunk);
        }
    }

    /// Signaled on `content_block_stop` for `slot`: immediately spawns `ReadOnlyParallel` tools
    /// on a background thread if no earlier `MutatingSerial`/`ShellMutating` barrier precedes them.
    pub fn notify_slot_ready(&mut self, slot: u32) {
        let Some(entry) = self.slots.get_mut(&slot) else {
            return;
        };
        if !matches!(entry.state, SlotExecutionState::Accumulating) {
            return;
        }
        if entry.class == StreamToolClass::ReadOnlyParallel && !self.has_serial_barrier {
            let runner = Arc::clone(&self.runner);
            let name = entry.name.clone();
            let args = if entry.args_json.trim().is_empty() {
                "{}".to_string()
            } else {
                entry.args_json.clone()
            };
            let handle = thread::spawn(move || runner(&name, &args));
            entry.state = SlotExecutionState::SpawnedReadOnly(handle);
        } else {
            self.has_serial_barrier = true;
            entry.state = SlotExecutionState::DeferredSerial;
        }
    }

    /// Finalizes all pending and in-flight tool slots at `MessageStop`, returning results in
    /// strict ascending `slot` declaration order with asymmetric sibling-abort protection.
    pub fn finish_turn(mut self) -> Vec<OrderedToolResult> {
        let slot_keys: Vec<u32> = self.slots.keys().copied().collect();
        for k in &slot_keys {
            self.notify_slot_ready(*k);
        }

        let mut sibling_mutation_failed: Option<String> = None;
        let mut results = Vec::with_capacity(self.slots.len());

        for (slot, entry) in self.slots {
            let args = if entry.args_json.trim().is_empty() {
                "{}".to_string()
            } else {
                entry.args_json
            };
            let res = resolve_single_slot(
                slot,
                entry.id,
                entry.name,
                entry.class,
                &args,
                entry.state,
                &self.runner,
                &mut sibling_mutation_failed,
            );
            results.push(res);
        }
        results
    }
}

#[allow(clippy::too_many_arguments)]
fn resolve_single_slot(
    slot: u32,
    id: String,
    name: String,
    class: StreamToolClass,
    args: &str,
    state: SlotExecutionState,
    runner: &SharedToolRunner,
    sibling_mutation_failed: &mut Option<String>,
) -> OrderedToolResult {
    match state {
        SlotExecutionState::SpawnedReadOnly(handle) => {
            let (content, is_error) = handle.join().unwrap_or_else(|_| {
                (
                    "[Tool worker thread terminated unexpectedly]".to_string(),
                    true,
                )
            });
            // Asymmetric rule: ReadOnlyParallel errors NEVER trip `sibling_mutation_failed`!
            OrderedToolResult {
                slot,
                tool_use_id: id,
                tool_name: name,
                class,
                content,
                is_error,
                aborted_by_sibling: false,
                launched_mid_stream: true,
            }
        }
        SlotExecutionState::Accumulating | SlotExecutionState::DeferredSerial => {
            if let Some(failed_sibling) = sibling_mutation_failed.as_ref() {
                return OrderedToolResult {
                    slot,
                    tool_use_id: id,
                    tool_name: name,
                    class,
                    content: format!(
                        "[Aborted: sibling mutating tool '{failed_sibling}' failed earlier in turn]"
                    ),
                    is_error: true,
                    aborted_by_sibling: true,
                    launched_mid_stream: false,
                };
            }
            let (content, is_error) = runner(&name, args);
            if is_error && class != StreamToolClass::ReadOnlyParallel {
                *sibling_mutation_failed = Some(name.clone());
            }
            OrderedToolResult {
                slot,
                tool_use_id: id,
                tool_name: name,
                class,
                content,
                is_error,
                aborted_by_sibling: false,
                launched_mid_stream: false,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use super::*;

    #[test]
    fn launches_readonly_tools_mid_stream_preserves_order_and_never_aborts_on_read_miss() {
        let in_flight = Arc::new(AtomicUsize::new(0));
        let in_flight_clone = Arc::clone(&in_flight);

        let runner: SharedToolRunner = Arc::new(move |name, args| {
            in_flight_clone.fetch_add(1, Ordering::SeqCst);
            if args.contains("missing") {
                return ("File not found".to_string(), true);
            }
            if args.contains("slow") {
                thread::sleep(Duration::from_millis(25));
            }
            (format!("ok:{name}:{args}"), false)
        });

        let mut exec = StreamingToolExecutor::new(runner);
        exec.on_tool_call_start(0, "tu_0", "interlinked_read_file");
        exec.on_tool_args_delta(0, "{\"path\":\"slow.rs\"}");
        exec.notify_slot_ready(0); // Launched immediately while stream continues!

        exec.on_tool_call_start(1, "tu_1", "interlinked_read_file");
        exec.on_tool_args_delta(1, "{\"path\":\"missing.rs\"}");
        exec.notify_slot_ready(1); // Failing read!

        exec.on_tool_call_start(2, "tu_2", "interlinked_query_symbol_contract");
        exec.on_tool_args_delta(2, "{\"path\":\"fast.rs\"}");
        exec.notify_slot_ready(2);

        let results = exec.finish_turn();
        assert_eq!(results.len(), 3);
        // Strict slot 0, 1, 2 order despite slot 0 sleeping 25ms!
        assert_eq!(results[0].slot, 0);
        assert!(results[0].launched_mid_stream);
        assert!(!results[0].is_error);
        // Slot 1 failed, yet slot 2 was NOT aborted!
        assert!(results[1].is_error);
        assert!(!results[2].is_error);
        assert!(!results[2].aborted_by_sibling);
    }

    #[test]
    fn shell_failure_aborts_subsequent_mutations_with_synthetic_error_result() {
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_clone = Arc::clone(&calls);
        let runner: SharedToolRunner = Arc::new(move |name, _args| {
            calls_clone.fetch_add(1, Ordering::SeqCst);
            if name == "interlinked_exec" {
                ("exit code 1".to_string(), true)
            } else {
                ("edited".to_string(), false)
            }
        });

        let mut exec = StreamingToolExecutor::new(runner);
        exec.on_tool_call_start(0, "tu_sh", "interlinked_exec");
        exec.notify_slot_ready(0);
        exec.on_tool_call_start(1, "tu_ed", "interlinked_edit_file");
        exec.notify_slot_ready(1);

        let out = exec.finish_turn();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(out[0].is_error);
        assert!(out[1].is_error);
        assert!(out[1].aborted_by_sibling);
        assert!(out[1].content.contains("Aborted: sibling mutating tool"));
    }
}

//! JSON Schema Draft 2020-12 CLI command specification & subcommand/flag registry.

use std::collections::BTreeMap;

use interlinked_core::json::JsonValue;

pub(crate) struct CommandSpec {
    pub(crate) name: &'static str,
    pub(crate) description: &'static str,
    pub(crate) flags: &'static [&'static str],
}

pub(crate) const COMMAND_SPECS: &[CommandSpec] = &[
    CommandSpec {
        name: "version",
        description: "Print interlinked version and OS sandbox backend.",
        flags: &["--json"],
    },
    CommandSpec {
        name: "init",
        description: "Bootstrap AGENTS.md, .agents catalog (or off-root workspace via --off-root), shims, and interlinked.toml.",
        flags: &[
            "--target",
            "--packs",
            "--domains",
            "--shims",
            "--level",
            "--sandbox",
            "--compile-gates",
            "--stealth",
            "--posture",
            "--emit-agents",
            "--emit-commands",
            "--off-root",
            "--force",
            "--json",
        ],
    },
    CommandSpec {
        name: "inspect",
        description: "Detect stacks, domains, and preset for a repository.",
        flags: &["--target", "--json"],
    },
    CommandSpec {
        name: "apply",
        description: "Install or refresh the hub and catalog.",
        flags: &[
            "--target",
            "--packs",
            "--domains",
            "--preset",
            "--shims",
            "--stealth",
            "--posture",
            "--emit-agents",
            "--emit-commands",
            "--force",
            "--json",
        ],
    },
    CommandSpec {
        name: "upgrade",
        description: "Refresh unmodified catalog files from the lockfile.",
        flags: &["--target", "--dry-run", "--json"],
    },
    CommandSpec {
        name: "check-update",
        description: "Compare repository lockfile/config version against the local or specified kit manifest.",
        flags: &["--target", "--kit-root", "--strict", "--json"],
    },
    CommandSpec {
        name: "budget",
        description: "Measure always-loaded context token rent.",
        flags: &["--target", "--json"],
    },
    CommandSpec {
        name: "setup-global",
        description: "Register global runtime hooks and MCP config once.",
        flags: &["--home", "--dry-run", "--json"],
    },
    CommandSpec {
        name: "install-hooks",
        description: "Install or uninstall per-repository native lifecycle hooks across 9 runtimes (8 agent CLIs + Git).",
        flags: &["--target", "--agent", "--dry-run", "--uninstall", "--json"],
    },
    CommandSpec {
        name: "sync",
        description: "Sync local kit templates into INTERLINKED_HOME registry or verify/sync dogfood .agents.",
        flags: &["--from", "--target", "--self", "--check", "--json"],
    },
    CommandSpec {
        name: "hook",
        description: "Execute lifecycle hook for a runtime and event.",
        flags: &["--runtime", "--event", "--target"],
    },
    CommandSpec {
        name: "autonomy",
        description: "Inspect, modify, repair, or simulate repository autonomy policy.",
        flags: &["--target", "--json", "--session"],
    },
    CommandSpec {
        name: "compile-gates",
        description: "Compile deterministic quality-gate files from RepoConfig.",
        flags: &["--target", "--dry-run", "--force", "--json"],
    },
    CommandSpec {
        name: "exec",
        description: "Evaluate command policy and execute inside OS sandbox.",
        flags: &[
            "--target",
            "--sandbox",
            "--timeout",
            "--no-scrub",
            "--allow-ask",
        ],
    },
    CommandSpec {
        name: "verify",
        description: "Verify AGENTS.md budget, links, placeholders, fitness rules, and pack checks.",
        flags: &["--target", "--changed", "--base", "--json"],
    },
    CommandSpec {
        name: "check",
        description: "Alias for verify.",
        flags: &["--target", "--changed", "--base", "--json"],
    },
    CommandSpec {
        name: "doctor",
        description: "Compute 0-100 health score and A-F grade.",
        flags: &["--target", "--json"],
    },
    CommandSpec {
        name: "map",
        description: "Generate PageRank polyglot symbol map and topology diagnostics.",
        flags: &[
            "--target",
            "--max-files",
            "--max-tokens",
            "--changed",
            "--base",
            "--focus",
            "--json",
        ],
    },
    CommandSpec {
        name: "impact",
        description: "Compute dependent files and affected tests.",
        flags: &["--target", "--files", "--json"],
    },
    CommandSpec {
        name: "matrix",
        description: "Generate deterministic IPOG t-way combinatorial covering array.",
        flags: &["--spec", "--file", "--strength", "--seed", "--json"],
    },
    CommandSpec {
        name: "receipt",
        description: "Inspect or reset Proof-of-Use telemetry receipt.",
        flags: &["--target", "--reset", "--json"],
    },
    CommandSpec {
        name: "distill",
        description: "Distill receipt telemetry into recommendations.",
        flags: &["--target", "--json"],
    },
    CommandSpec {
        name: "tasks",
        description: "Manage atomic PID-leased task queue.",
        flags: &[
            "--target",
            "--id",
            "--title",
            "--owner",
            "--pid",
            "--owner-pid",
            "--files",
            "--depends",
            "--depends-on",
            "--evidence",
            "--priority",
            "--spec",
            "--json",
        ],
    },
    CommandSpec {
        name: "mcp",
        description: "Serve read-only MCP JSON-RPC 2.0 server over stdio or Streamable HTTP.",
        flags: &[
            "--target",
            "--compact",
            "--http",
            "--endpoint",
            "--auth-token",
            "--allow-origin",
            "--no-auth",
            "--allow-unauthenticated-loopback",
            "--max-requests",
        ],
    },
    CommandSpec {
        name: "scan-skills",
        description: "Scan skills and rules for prompt injection, BiDi Unicode, and exfil threats.",
        flags: &["--target", "--json"],
    },
    CommandSpec {
        name: "validate-pack",
        description: "Validate a stack or domain pack.json manifest and frontmatter.",
        flags: &["--pack", "--kit-root", "--json"],
    },
    CommandSpec {
        name: "validate-kit",
        description: "Validate full interlinked kit repository parity, packs, links, and security.",
        flags: &["--target", "--json"],
    },
    CommandSpec {
        name: "eval",
        description: "Validate empirical 3-arm eval suite, check fixtures, or export matrix.",
        flags: &[
            "--validate",
            "--check-fixtures",
            "--export-matrix",
            "--tasks",
            "--tasks-file",
            "--format",
            "--trials",
            "--out",
            "--json",
        ],
    },
    CommandSpec {
        name: "run",
        description: "Execute command under context-efficient backpressure and stuck-loop circuit breaker.",
        flags: &[
            "--target",
            "--max-lines",
            "--label",
            "--timeout",
            "--reset-loop",
            "--json",
        ],
    },
    CommandSpec {
        name: "guard",
        description: "Guard staged files, paths, leases, migrations, and commit messages against secrets and AI trailers.",
        flags: &[
            "--target",
            "--staged",
            "--commit-msg",
            "--scan-paths",
            "--allow-ai-trailers",
            "--allow-main",
            "--allow-constitution-edit",
            "--allow-migration-edit",
            "--owner",
            "--json",
        ],
    },
    CommandSpec {
        name: "pr-check",
        description: "Check PR non-lockfile LOC budget and governance scope isolation.",
        flags: &["--target", "--base", "--max-loc", "--strict", "--json"],
    },
    CommandSpec {
        name: "fragment",
        description: "Manage conflict-free Markdown changelog fragments.",
        flags: &[
            "--target",
            "--dir",
            "--title",
            "--kind",
            "--id",
            "--body",
            "--into",
            "--heading",
            "--keep",
            "--dry-run",
            "--json",
        ],
    },
    CommandSpec {
        name: "orchestrate",
        description: "Plan disjoint multi-agent shards, check status, or verify fan-in.",
        flags: &[
            "--target",
            "--goal",
            "--files",
            "--workers",
            "--write-tasks",
            "--strict",
            "--base",
            "--json",
        ],
    },
    CommandSpec {
        name: "hotspots",
        description: "Rank repository files by CodeScene churn, bugfix density, and damped branch complexity.",
        flags: &["--target", "--days", "--limit", "--json"],
    },
    CommandSpec {
        name: "quotient",
        description: "Audit catalog primitive/specialization coverage or quotient an external SKILL.md.",
        flags: &["--target", "--audit", "--ingest", "--json"],
    },
    CommandSpec {
        name: "cortex",
        description: "Inspect ILCX cortex.bin status, replay topological commits, run dream consolidation, or merge peer deltas.",
        flags: &[
            "--target",
            "--window",
            "--dream",
            "--force",
            "--session",
            "--peer-note",
            "--json",
        ],
    },
    CommandSpec {
        name: "cbom",
        description: "Emit CycloneDX 1.6 Cryptographic Bill of Materials across repository source files.",
        flags: &["--target", "--json"],
    },
    CommandSpec {
        name: "drongo",
        description: "Manage Drongo CST/CAS workspace, DAW layers, SCC unbraiding, and green OpLog milestones.",
        flags: &[
            "--target",
            "--native",
            "--green",
            "--forks",
            "--message",
            "--max-loc",
            "--json",
        ],
    },
    CommandSpec {
        name: "lsp",
        description: "Serve Content-Length framed stdio JSON-RPC 2.0 Language Server with Horizon-1/2 security.",
        flags: &["--target", "--once"],
    },
    CommandSpec {
        name: "acp-proxy",
        description: "Intercept Agent Client Protocol JSON-RPC 2.0 stdio frames inside OS sandbox.",
        flags: &["--target", "--frame", "--dry-run", "--json"],
    },
    CommandSpec {
        name: "daemon",
        description: "Manage workspace-multiplexed Interlinked daemon state and persistent TCP IPC frame router.",
        flags: &["--target", "--ipc", "--addr", "--max-requests", "--json"],
    },
    CommandSpec {
        name: "bridge",
        description: "Inspect, pin, or serve cloud-to-machine /mcp OAuth 2.0 PKCE and E2EE delta bridge.",
        flags: &[
            "--target",
            "--addr",
            "--port",
            "--redirect-uri",
            "--pin",
            "--auth-token",
            "--allow-unauthenticated-loopback",
            "--max-requests",
            "--json",
        ],
    },
    CommandSpec {
        name: "gui",
        description: "Launch tabbed Mia workstation GUI shell (1: Code, 2: Drongo, 3: Agent, 4: Terminal, 5: Command, 6: Studio) with --off-root live PM persistence, export BMP/TUI/HTML views, or render a deterministic Tier-C headless golden frame.",
        flags: &[
            "--target",
            "--tab",
            "--headless-frame",
            "--screenshot",
            "--max-frames",
            "--width",
            "--height",
            "--off-root",
            "--view-tui",
            "--view-html",
            "--json",
        ],
    },
    CommandSpec {
        name: "agent",
        description: "Render DEC Mode 2026 synchronized output TUI status frame with typestate, task queue, and PTY diagnostics.",
        flags: &["--target", "--render-frame", "--json"],
    },
    CommandSpec {
        name: "learn",
        description: "Build or incrementally persist RepoKnowledgeGraph (.agents/repo_knowledge.json or off-root store) with BLAKE3 drift quarantine, git-log/note distillation, hybrid retrieval, and condensed SKILL.md export.",
        flags: &[
            "--target",
            "--query",
            "--max-tokens",
            "--min-occurrences",
            "--distill-skills",
            "--out",
            "--max-skill-tokens",
            "--from-git",
            "--max-commits",
            "--from-note",
            "--note-path",
            "--write",
            "--off-root",
            "--json",
        ],
    },
    CommandSpec {
        name: "pm",
        description: "Inspect or mutate persistent Ring-1 ProjectWorkspace (.agents/pm.json or off-root store): status, demo, idea, promote, focus, and done.",
        flags: &[
            "--target",
            "--title",
            "--summary",
            "--tags",
            "--id",
            "--off-root",
            "--json",
        ],
    },
    CommandSpec {
        name: "share",
        description: "Run live URSDP dual-place sharing over post-quantum XQF3 UDP (loopback-demo [--relay-hop] | host | join | wan-ticket).",
        flags: &[
            "--bind",
            "--host",
            "--max-frames",
            "--relay-hop",
            "--node-id",
            "--relay",
            "--alpn",
            "--json",
        ],
    },
    CommandSpec {
        name: "skills",
        description: "Provision on-demand ranked catalog and condensed repository skills plus active facts within a BPE token budget (provision).",
        flags: &[
            "--query",
            "--paths",
            "--target",
            "--off-root",
            "--max-tokens",
            "--max-skills",
            "--json",
        ],
    },
    CommandSpec {
        name: "collab",
        description: "Run live post-quantum XQF3 UDP collaborative chat and BLAKE3 chunked file transfer with tamper rejection and Esc kill-switch (loopback-demo | host | send).",
        flags: &[
            "--bind",
            "--out-dir",
            "--max-events",
            "--host",
            "--message",
            "--file",
            "--channel",
            "--json",
        ],
    },
    CommandSpec {
        name: "web-mirror",
        description: "Serve loopback-only live HTTP/1.1 + SSE mirror of Mia workstation backed by RemotePeer DispatchRouter with DNS-rebinding guards and PM auto-save.",
        flags: &[
            "--target",
            "--off-root",
            "--bind",
            "--tab",
            "--max-requests",
            "--json",
        ],
    },
    CommandSpec {
        name: "plan",
        description: "Build deterministic Tier-1/2/3 harness task plan with risk surfaces, verification gates, and token-budgeted skills/repo notes.",
        flags: &[
            "--task",
            "--paths",
            "--target",
            "--off-root",
            "--max-tokens",
            "--max-skills",
            "--json",
        ],
    },
    CommandSpec {
        name: "creative",
        description: "Run deterministic SVG Bézier flattening (svg-demo) or clean-room IDML package manifest emission (indd-demo).",
        flags: &["--json"],
    },
    CommandSpec {
        name: "schema",
        description: "Emit JSON Schema Draft 2020-12 for CLI commands.",
        flags: &["--command"],
    },
];

pub(crate) fn command_spec(name: &str) -> Option<&'static CommandSpec> {
    COMMAND_SPECS.iter().find(|spec| spec.name == name)
}

pub(crate) fn subcommand_flags(name: &str) -> Option<&'static [&'static str]> {
    command_spec(name).map(|spec| spec.flags)
}

pub(crate) fn build_cli_schema(filter: Option<&str>) -> Option<JsonValue> {
    let mut defs = BTreeMap::new();
    for spec in COMMAND_SPECS {
        if let Some(target_cmd) = filter
            && target_cmd != spec.name
        {
            continue;
        }
        let mut cmd_obj = BTreeMap::new();
        cmd_obj.insert("type".to_string(), JsonValue::Str("object".to_string()));
        cmd_obj.insert(
            "description".to_string(),
            JsonValue::Str(spec.description.to_string()),
        );
        cmd_obj.insert(
            "options".to_string(),
            JsonValue::Array(
                spec.flags
                    .iter()
                    .map(|f| JsonValue::Str((*f).to_string()))
                    .collect(),
            ),
        );
        defs.insert(spec.name.to_string(), JsonValue::Object(cmd_obj));
    }

    if filter.is_some() && defs.is_empty() {
        return None;
    }

    let mut root = BTreeMap::new();
    root.insert(
        "$schema".to_string(),
        JsonValue::Str("https://json-schema.org/draft/2020-12/schema".to_string()),
    );
    root.insert(
        "title".to_string(),
        JsonValue::Str(match filter {
            Some(c) => format!("interlinked {c}"),
            None => "interlinked CLI".to_string(),
        }),
    );
    root.insert(
        "version".to_string(),
        JsonValue::Str(interlinked_core::VERSION.to_string()),
    );
    root.insert("type".to_string(), JsonValue::Str("object".to_string()));
    root.insert("commands".to_string(), JsonValue::Object(defs));
    Some(JsonValue::Object(root))
}

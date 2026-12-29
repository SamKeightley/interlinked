---
name: shell-and-ci-audit
description: "Audits POSIX/PowerShell quoting, strict error traps, temp cleanup, and GitHub Actions fork/token safety. Use on shell or CI diffs. Skip prose docs."
---

# Audit Shell Scripts, PowerShell, and CI Workflow Security

Run a Quote-First quoting, error-trap, encoding, and CI token/fork-safety audit aligned with `.agents/rules/shell-and-automation.md`.

## Ground Rules

- **Quote-First Reachability:** Cite exact `file:line` sites for every variable expansion, native pipe, temp-file lifecycle, `uses:` pin, `permissions:` block, and CI event trigger.
- **Fail Closed on Non-Zero & Unset State:** Scripts that swallow exit codes or corrupt UTF-8/binary streams silently ship broken artifacts.
- **Zero Untrusted Fork Code with Secrets:** Privileged CI triggers executing PR head code grant attackers immediate token and secret exfiltration.

## Steps

1. **Strict Modes & Trap Cleanup:** Quote script preambles and temp allocations. Require `set -euo pipefail` in Bash or `Set-StrictMode -Version Latest` + `$ErrorActionPreference = 'Stop'` + `$LASTEXITCODE` checks after native executables in PowerShell, and pair `mktemp -d` with `trap 'rm -rf "$tmp"' EXIT`.
2. **Array Quoting & PowerShell UTF-8 Pipe Hygiene:** Require `"${args[@]}"` and `"$var"` expansions with zero `eval` or word-splitting; in PowerShell 5.1/7, configure BOM-less `[Console]::OutputEncoding = [Console]::InputEncoding = $OutputEncoding = [System.Text.UTF8Encoding]::new($false)` before native pipes and write binary bytes via `[System.IO.File]` instead of `>`.
3. **GitHub Actions Pinning & Expression Isolation:** Confirm every third-party `uses:` pins a full 40-char commit SHA, workflows default `permissions:` to `contents: read` (never `write-all`), and untrusted `${{ github.event.* }}` fields enter `run:` blocks strictly through quoted `env:` variables.
4. **Privileged Trigger Fork Quarantine:** Reject `pull_request_target` or secret/write-privileged `workflow_run` jobs that check out `github.event.pull_request.head.sha` or execute scripts, build hooks, or unvalidated artifacts from untrusted forks.
5. **Mechanical Gates & Verdict:** Run `shellcheck`, `shfmt -d .`, `Invoke-ScriptAnalyzer`, and `actionlint`. Report `PASS` or `BLOCKED` with quoted `file:line` evidence and command outputs.

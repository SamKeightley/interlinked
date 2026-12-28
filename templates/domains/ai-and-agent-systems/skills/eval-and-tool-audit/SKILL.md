---
name: eval-and-tool-audit
description: Audits evals, conformal calibration, RAG chunking, fairness slices, and MCP schemas. Use on prompt, model, RAG, or tool diffs. Skip ordinary app code.
---

# Convergent AI Pipeline & Agent Tool Audit

Verify evaluation rigor, conformal calibration, RAG/context architecture, subgroup fairness, tensor supply-chain safety, inference budgets, prompt-injection isolation, and MCP/CLI tool hygiene using Quote-First evidence (`file:line` + verbatim snippet).

## Ground Rules

- **Zero-Findings Permission:** If eval ratchets, calibration/fairness gates, RAG/context placement, weight loading, quantization gates, Lethal Trifecta isolation, and tool contracts all pass, issue **`PASS — AI & Agent System Invariants Verified`**.
- **Quote-First Evidence Only:** Every finding must cite exact `file:line`, verbatim code or tool schema, concrete exploit/failure path, and severity (`Blocker`/`High`/`Medium`/`Low`).

## Checks

1. **Eval Ratchets, Harness Ablation & Structured Output Discipline:**
   - Confirm prompt, retrieval, or model changes have recorded Before vs. After golden eval deltas (including cost-per-pass and tool-failure rates) with non-regression checks, and verify obsolete model-workaround guards are counterfactually ablated on base-model upgrades.
   - Verify downstream LLM outputs use grammar-constrained decoding or strict schema validation rather than brittle regex/string parsing.
2. **Conformal Calibration, Abstention & Subgroup Fairness:**
   - Flag uncalibrated magic float thresholds (`score > 0.8`) on raw logits, rerankers, or LLM confidence; require ECE/Brier measurement or split-conformal quantile $\hat{q}(\alpha, n)$ calibration paired with an explicit `Abstain / Escalate` branch.
   - On eligibility, ranking, moderation, or pricing models, verify an explicit Kleinberg-Chouldechova fairness ADR and worst-subgroup slice ratchets.
3. **Scope-Preserving RAG & U-Curve Context Placement:**
   - Flag fixed-character/token splitters that sever AST/heading scopes; require scope-preserving or late chunking with enclosing symbol/section breadcrumbs and `Recall@TokenBudget` metrics.
   - Confirm critical invariants, schemas, and active contracts are pinned to prompt primacy/recency edges rather than buried in middle context alongside bulk retrieval.
4. **Safe Tensor Loading, Pinning & Quantization Drift:**
   - Scan weight/checkpoint loaders for raw `pickle`, `joblib`, or `torch.load` without `weights_only=True`; require `safetensors` or validated `GGUF` headers and SHA-256 pinning.
   - Verify quantized weights (`FP16`/`INT8`/`Q4`) have documented `FP32` baseline drift measurements (WER/SNR/cosine/perplexity) and enforced VRAM/KV-cache/token/timeout ceilings.
5. **Lethal Trifecta & Indirect Prompt Injection:**
   - Map every agent loop's data sources and tool sinks; flag any path combining **private data + untrusted external text + unconfirmed outbound exfiltration/mutation** as a **`Blocker`**.
   - Verify untrusted tool/retrieval outputs are strictly delimited as data and cannot escalate tool permissions.
6. **MCP & Agent CLI Tool Hygiene:**
   - Inspect tool schemas and handlers for bounded output byte/line ceilings, opaque pagination cursors, accurate `readOnlyHint`/`destructiveHint` annotations, dry-run support on mutating tools, confined `--read-root`/`--write-root` sandboxing, and actionable self-correcting error diagnostics.
7. **Verdict:** Record audited prompts/models/tools, eval/calibration/slice metrics, and commands in `docs/assurance-ledger.md`, and issue **`PASS`** or **`BLOCKED`**.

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
   - Audit autoraters and skill/prompt evals: require deterministic assertions before LLM judges; replace `1-5` Likert rubrics with atomic binary criteria, measured duplicate-run noise floors, Cohen's $\kappa$ calibration against human-only labels with a `20%` untouched holdout, `60/40` positive/near-miss skill-trigger tests, and a `2`-item paid-API dry-run gate; enforce pre-sealed zero-leakage holdouts, bare-baseline ceiling filtering, response de-fingerprinting, and blind multi-arm `Score(With-Skill) >= Score(Bare)` anti-shadowing against primary ground truth.
   - On distillation, RLVR, GRPO, and DPO pipelines: verify solution-free epistemic contrast $\Delta\rho(c, c_0) > 0$, frozen-anchor Two-KL convexity ($w_+ > w_- > 0$) with plausibility head-masking, log-ratio clipping, unclipped forward KL, and compute-matched token-budget `maj@k`; confirm RLVR graders run out-of-container on allowlisted editable paths with live recalculation/perturbation checks, AST bans on `sorry`/`admit`/`axiom`/`assume` escapes, `.git/objects` future-commit scrubbing (`git gc --prune=now`), airgapped `@sha256` CoW snapshots, and GUI non-interference monitors; verify GRPO/RLOO backfills `Var(r) == 0` groups, omits `1/std` fluke scaling, normalizes token loss by a fixed budget constant instead of `1/|y_i|`, and enforces `TITO` Step-0 logprob parity, non-assistant `labels = -100` masking, and `truncated`-vs-`terminated` credit assignment; confirm `<think>` SFT admits strictly verified `raw_derivation` traces (blocking `api_summary` spans) with post-verifier diversity floors; and verify DPO stratifies length, anchors chosen-NLL against `>90%`-prefix-overlap likelihood displacement, and purges HTTP/OOM/sandbox infra faults from rejected pools.
2. **Conformal Calibration, Abstention & Subgroup Fairness:**
   - Flag uncalibrated magic float thresholds (`score > 0.8`) on raw logits, rerankers, or LLM confidence; require ECE/Brier measurement or split-conformal quantile $\hat{q}(\alpha, n)$ calibration paired with an explicit `Abstain / Escalate` branch.
   - On eligibility, ranking, moderation, or pricing models, verify an explicit Kleinberg-Chouldechova fairness ADR and worst-subgroup slice ratchets.
3. **Scope-Preserving RAG & U-Curve Context Placement:**
   - Flag fixed-character/token splitters that sever AST/heading scopes; require scope-preserving or late chunking with enclosing symbol/section breadcrumbs and `Recall@TokenBudget` metrics.
   - Confirm critical invariants, schemas, and active contracts are pinned to prompt primacy/recency edges rather than buried in middle context alongside bulk retrieval.
   - Verify `tools -> system -> messages` byte-prefix immutability within sessions (zero per-turn timestamps, random UUIDs, or mid-session tool-list reordering that bust KV prefix caches) and confirm streamed tool-call JSON payloads are schema-validated in full on `stop_reason == "tool_use"` before execution.
   - Audit embedding, multimodal retrieval, InfoNCE, and SAE pipelines: require vector index headers pinning `(model_sha256, tokenizer_sha256, pooling_mode, query_prefix, doc_prefix, sliced_dim, metric)`, mask-exact `batch=1` vs. padded pooling parity, mandatory post-slice `v[:d] / ||v[:d]||_2` Matryoshka (`MRL`) L2 re-normalization, and centered `>= 4k` float/int8 oversample rescoring on binary indexes; verify layout-coupled 2D tables, charts, equations, and degraded scans route to VLM/ColPali `MaxSim` late interaction with raw `(doc_sha256, page_idx, bbox)` raster provenance; confirm mined InfoNCE hard negatives apply relative-to-positive/cross-encoder margins across entity-disjoint global batches; and verify SAE/hidden-state hooks pin `(layer, exact_hook_site, norm_state)` with explicit padded `position_ids` and BOS/PAD/header attention-sink masking.
4. **Safe Tensor Loading, Pinning & Quantization Drift:**
   - Scan weight/checkpoint loaders for raw `pickle`, `joblib`, or `torch.load` without `weights_only=True`; require `safetensors` or validated `GGUF` headers and SHA-256 pinning.
   - Verify quantized weights (`FP16`/`INT8`/`Q4`) have documented `FP32` baseline drift measurements (WER/SNR/cosine/perplexity) and enforced VRAM/KV-cache/token/timeout ceilings.
   - On live native-audio sessions, enforce `< 40k`-token tool-declaration budgets and `temperature >= 0.7` (unless deterministic decoding is required); on edge/on-device inference, require exact SoC/driver metadata comparing AOT-compiled NPU execution against uncompiled CPU baselines including rail energy and sustained thermal-throttling profiles.
5. **Lethal Trifecta & Indirect Prompt Injection:**
   - Map every agent loop's data sources and tool sinks; flag any path combining **private data + untrusted external text + unconfirmed outbound exfiltration/mutation** as a **`Blocker`**.
   - Verify untrusted tool/retrieval outputs are strictly delimited as data and cannot escalate tool permissions.
6. **MCP & Agent CLI Tool Hygiene:**
   - Inspect tool schemas and handlers for bounded output byte/line ceilings, opaque pagination cursors, accurate `readOnlyHint`/`destructiveHint` annotations, dry-run support on mutating tools, confined `--read-root`/`--write-root` sandboxing, and actionable self-correcting error diagnostics.
   - Enforce `<service>_<verb>_<resource>` tool naming, verify recoverable input/state faults return `isError: true` recovery hints rather than crashing transport, and confirm MCP eval suites run black-box multi-hop read-only tasks anchored on stationary facts.
7. **Verdict:** Record audited prompts/models/tools, eval/calibration/slice metrics, and commands in `docs/assurance-ledger.md`, and issue **`PASS`** or **`BLOCKED`**.

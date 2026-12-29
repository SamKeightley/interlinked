---
name: distill-skill
description: "Distills specs, docs, or corpora into prior-delta-filtered, holdout-verified agent skills. Use when authoring or upgrading skills. Skip normal coding."
---

# Clean-Room Prior-Delta Skill Distillation

Distill primary specifications, engineering corpora, or failure postmortems into high-lift, non-shadowing agent skills verified against pre-sealed blind holdouts.

## Ground Rules

- **Clean-Room First Principles:** Never copy vendor prose or external skill wording verbatim; synthesize compact mathematical, protocol, and runtime invariants from primary evidence.
- **Additive-Overlay Law (`Score(With-Skill) >= Score(Bare)`):** A skill overlays domain deltas onto base capabilities; omitted examples must never suppress valid parametric knowledge or force brittle template mimicry.
- **Scanner & Hygiene Invariants:** Keep `description <= 160` chars (third-person, zero angle brackets, plus `Skip ...`), include zero invisible bidi/zero-width Unicode characters, and embed zero machine-local paths in prose.

## Distillation Protocol

1. **Prior Snapshot & Sealed Holdout (`00-prior` -> `holdout`):**
   - Record unassisted bare-model priors on the target topic *before* reading distillation sources or drafting `SKILL.md`.
   - Seal `3-5` multi-step decision, debugging, or architecture scenarios grounded in primary sources *prior* to authoring.
   - Purge rote-trivia questions and bare-baseline ceiling prompts (where the unassisted model already scores `100%`), and forbid leaking holdout examples, identifiers, or URLs into `SKILL.md` or `references/`.

2. **Prior-Delta Filtering (`Overturn / Deepen / Add`):**
   - Delete generic LLM truisms and confirmations of base-model common sense.
   - Retain strictly: **`Overturn`** (counter-prior traps where default instincts fail), **`Deepen`** (exact formulas, protocol state transitions, CLI flags, and numeric cutoffs), and **`Add`** (non-obvious verification oracles).
   - Separate settled cross-school domain invariants from genuine trade-off fault lines (documenting explicit selection criteria for competing designs rather than false consensus).

3. **Observable Moves, Epistemic Routing & Failure Boundaries:**
   - Encode every instruction as `Trigger -> Concrete Action -> Verification Oracle`; ban vague attitude adjectives ("be careful", "write robust code").
   - Dedicate `>= 25%` of `references/` material (when references exist) to failure/regression counter-cases and invalidated edge conditions.
   - Route task claims across three explicit epistemic tiers—**`Direct Evidence`** (execute directly), **`Invariant Extrapolation`** (proceed while flagging the structural assumption and its **falsification trigger**), and **`Out-of-Scope`** (`Abstain / Escalate` rather than guessing).

4. **Lean Shaping & Blind Multi-Arm Holdout Verification:**
   - Keep `SKILL.md` compact and self-contained; factor bulky lookup tables or counter-case catalogs into on-demand `references/` files.
   - Build a `60/40` positive-to-near-miss trigger test set verifying activation precision without false-positive bleed onto ordinary coding tasks.
   - Strip skill-specific formatting tells (**response de-fingerprinting**) from candidate and bare-baseline outputs, then grade blindly against skill-independent primary rubrics using atomic binary criteria.

5. **Anchored Contrastive Moves (`w_+ > w_- > 0`, Zero Hindsight Worked Answers):**
   - Maximize pre-solution reflection contrast $\Delta\rho(c_+, c_-) > 0$: never dump canned worked solutions, full reference patches, or redundant "think step-by-step" prefixes onto native thinking models, which induce hindsight-shortcut collapse ($\Delta\rho \le 0$) and shadow internal deliberation.
   - Pair stronger deliberative verification moves $c_+$ (falsifiable invariant checks and executable oracles) against explicit impulsive anti-pattern shortcuts $c_-$ (named counter-prior traps to inhibit), keeping positive constructive guidance strictly dominant over negative prohibitions ($w_+ > w_- > 0$) so the overlay never degenerates into refusal or paralysis.

6. **Baumann `(Specificity)` & Sibling (`|R`) Checks:**
   - Apply Baumann's `(Specificity)` gate: enforce universal binary $p \text{ vs } \neg p$ deterministic oracles on deductive/syntactic invariants (types, schemas, grammars, CLI/ABI contracts) where loose A/B contrastive grading does zero epistemic work.
   - On empirical contrastive evaluations ($K(p \text{ vs } q \mid R, S)$, attributing holdout lift to distilled domain invariants $p$ over bare baseline $q$), explicitly test and eliminate confusable defeating siblings $r \in |R|$ (such as generic verbosity or formatting scaffolding via a 3-arm `Bare` vs. `Generic-Scaffold/Core` vs. `With-Skill` ablation) and undermining foil siblings $s \in |S|$, or coarsen the reported verdict honestly to $(p \lor r)$ / `UNVERIFIED`.

7. **Trigger Proportionality (`Balanced` / `Overfiring` / `Routine Tier-1 Fast-Path`):**
   - Classify activation behavior across three explicit regimes: **`Balanced`** (activates selectively on high-prior-delta Tier-2/3 hazards), **`Overfiring`** (false-triggers on ordinary low-risk tasks, wasting context budget and latency), and **`Routine Tier-1 Fast-Path`** (stays silent via explicit `Skip ...` boundaries on trivial, single-file, reversible edits where base-model execution already clears `100%`).
   - Require an explicit `Routine Tier-1 Fast-Path` boundary in every distilled skill and treat **`Overfiring`** on routine Tier-1 near-miss prompts in the `60/40` trigger suite as a blocking defect alongside missed positive triggers.

## Hard Verdict

- **`PASS — Skill Distilled & Lift Verified`** only when zero holdout leakage exists, near-miss false-triggers are `0`, and blind holdout evaluation proves `Score(With-Skill) >= Score(Bare)` with positive lift on non-ceiling tasks.
- **`BLOCKED — Shadowing or Zero-Lift Defect`** when any task regresses below bare baseline or relies on leaked holdout cues; ablate offending rules before shipping.

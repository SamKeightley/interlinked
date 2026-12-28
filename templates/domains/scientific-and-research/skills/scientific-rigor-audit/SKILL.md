---
name: scientific-rigor-audit
description: Use when auditing data analysis, experiments, physical units, statistics, citations, or scientific figures. Skip ordinary CRUD or UI code.
---

# Convergent Scientific & Metrological Rigor Audit

Verify that analytical pipelines, simulations, statistical tests, physical units, literature claims, and figures are epistemically and mathematically valid—not merely syntactically runnable.

## Skip
Skip when the diff contains no statistical modeling, scientific computing, physical/metrological quantities, literature citations, or analytical plots.

## Steps

1. **Audit Replicate Hierarchy & Experimental Design:**
   - Identify the true independent experimental unit (donor, subject, device, cluster, independent seed run) vs. technical subsamples (cells, frames, lanes, repeated rows).
   - Flag any test, bootstrap, or error bar computed row-wise across clustered observations without aggregation, mixed-effects grouping, or cluster resampling as a **`Blocker`** (pseudoreplication).
   - Confirm exploratory data peeking is separated from confirmatory hypothesis tests and all negative/null trials are preserved (`docs/decisions/TOMBSTONES.md`).
2. **Verify Statistical Contracts & Multiplicity:**
   - Check for forbidden automatic branching on Shapiro-Wilk/Levene p-values, unshrunken/mismatched contrast tables, silent inner-join sample drops between data and metadata, or pre-normalized inputs passed to count models.
   - Verify every reported test includes a signed effect size, confidence/credible interval, exact sample size $n$ (at the replicate level), and Benjamini-Hochberg FDR or FWER adjustment across the prespecified contrast family.
3. **Check Dimensional Units, GUM Uncertainty & Reproducibility:**
   - Trace physical units end-to-end: check offset-scale differentials (`degC` vs `delta_degC`), logarithmic quantities (`dB`/`dBm`), and dimensionless sanity bounds.
   - Inspect curve fits and error propagation for `absolute_sigma=True` (no silent reduced-$\chi^2$ covariance rescaling), correlation preservation, nonlinear Monte Carlo cross-checks against Taylor linearization, and explicit `SD`/`SE`/`95% CI`/`U(k)` labels.
   - Confirm counter-based schedule-invariant PRNG keying (`(seed, logical_id)`), pinned lockfile versions, and Method of Manufactured Solutions (MMS) 3-grid convergence ($\hat{p}$) where PDE/ODE/SDE solvers are used.
4. **Verify Citations & Publication Visuals:**
   - Resolve every cited DOI, arXiv ID, or RFC/standard and confirm entailment of the exact asserted claim or constant (no hallucinated or retracted references; deduplicate reports sharing one underlying study cohort).
   - Audit figures for zero-baseline bars, explicit `NaN` missing-data gaps, area-proportional markers, Okabe-Ito/Viridis + non-color redundant cues (`>= 4.5:1` text / `>= 3:1` mark contrast), vector output (`SVG`/`PDF`), and a JSON provenance manifest recording input SHA-256 digests, filters, and seeds.
5. **Verdict:** Report Quote-First findings (`file:line` + concrete epistemic/mathematical flaw) and issue **`PASS — Scientific Rigor Verified`** or **`BLOCKED`**.

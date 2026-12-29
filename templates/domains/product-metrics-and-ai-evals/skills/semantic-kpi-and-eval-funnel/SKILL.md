---
name: semantic-kpi-and-eval-funnel
description: Use when building analytics, billing KPIs, dashboards, RAG pipelines, or AI evaluation harnesses. Skip when editing low-level codecs or build scripts.
---

# Semantic KPI Layer and 4-Layer AI Evaluation Funnel

Prevent metric drift, p-value peeking errors, and Goodhart reward hacking across product dashboards, experiments, and AI/RAG pipelines.

## Ground Rules

- **Single Semantic KPI Layer:** Compute business and operational metrics (MRR, churn, active users, latency percentiles, AI containment) in **one** versioned semantic module; ban inline KPI SQL/formulas inside UI components or ad-hoc handlers.
- **Stock-Flow & Statistical Rigor:** Assert `Ending == Starting + Inflows - Outflows` on revenue/cohort tables, merge latency percentiles via histograms/sketches (never average p99s), and gate A/B lift on `chi^2` Sample Ratio Mismatch (`p < 0.001`) plus sequential `mSPRT` peeking bounds.
- **Mandatory Goodhart Guardrail Pairing:** Every optimization target requires an opposing tension guardrail so proxy gaming fails acceptance.

## 4-Layer AI / RAG Guardrail Funnel

| Funnel Layer | Target Metric | Mandatory Opposing Guardrail |
| - | - | - |
| **1. Adoption** | Trigger / invocation rate | Immediate dismissal or opt-out rate |
| **2. Understanding** | Retrieval recall / intent match | Abstention calibration & zero-hit fallback |
| **3. Resolution** | Task completion / containment | Reopen rate, human revert/edit delta, CSAT |
| **4. Guardrails** | p95 latency & token cost | Hallucination citation fail, PII leak, injection block |

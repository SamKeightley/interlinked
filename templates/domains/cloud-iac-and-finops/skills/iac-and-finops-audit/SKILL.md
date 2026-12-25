---
name: iac-and-finops-audit
description: >-
  Audits Infrastructure as Code (Terraform, OpenTofu, Pulumi, Kubernetes, Helm)
  for state security, IAM and network blast radius, multi-AZ drift safety, and
  FinOps cost ceilings. Use before applying infrastructure changes or modifying
  cloud permissions, networking, or autoscaling configs.
---

# Convergent IaC & FinOps Audit

Verify infrastructure security, state hygiene, blast-radius isolation, and cost bounds using Quote-First evidence (`file:line` + verbatim snippet) and concrete exposure/cost paths.

## Ground Rules

- **Zero-Findings Permission:** If all static policy checks, state/secret boundaries, IAM/egress controls, and FinOps guardrails pass, issue **`PASS — IaC & FinOps Invariants Verified`**.
- **Quote-First Evidence Only:** Every finding must cite exact `file:line`, verbatim resource config, concrete blast-radius or runaway-spend mechanism, and deterministic remediation.

## Checks

1. **Static Scanners & Schema Validation:**
   - Run available tooling (`tflint`, `tfsec`/`checkov`, `kubeconform`/`helm lint`, `terraform validate`, `infracost diff`) and inspect raw manifests where tools are unavailable.
   - Flag unpinned provider/module/chart versions, deprecated APIs, or skipped security policies lacking documented justification.
2. **State Hygiene & Secret Leakage:**
   - Confirm remote encrypted, versioned, and lock-enabled state backends (zero local `.tfstate` committed) and `prevent_destroy` lifecycle guards on stateful databases/buckets.
   - Scan `.tf`, `.tfvars`, Pulumi configs, and Helm values for hardcoded credentials, unencrypted secrets, or outputs missing `sensitive = true`.
3. **IAM Blast Radius, Network Exposure & Multi-AZ Resilience:**
   - Flag wildcard `*` actions/resources in workload IAM roles or K8s ClusterRoleBindings, `0.0.0.0/0` ingress on admin/database ports, and unrestricted egress from sensitive subnets.
   - Verify environment/tier state isolation and multi-AZ placement (`PodDisruptionBudget`, replica spread, backup retention) for production tiers.
4. **FinOps Cost Ceilings & Egress Guards:**
   - Verify mandatory ownership/environment/cost-center tags, explicit upper bounds on autoscalers/node pools/concurrency, private endpoints avoiding NAT/cross-AZ data hairpinning, and lifecycle TTLs for snapshots/logs/unattached volumes.
5. **Verdict:** Record executed commands, scanner outputs, and estimated cost impact in `docs/assurance-ledger.md`, and issue **`PASS`** or **`BLOCKED`**.

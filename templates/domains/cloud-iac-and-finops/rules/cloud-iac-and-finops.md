---
description: Cloud Infrastructure as Code and FinOps standards covering declarative idempotency, encrypted remote state, least-privilege IAM/egress, multi-AZ drift gates, and cost circuit breakers.
---

# Cloud IaC & FinOps Standards

- **Declarative, idempotent IaC & drift gates:** Define all cloud and cluster infrastructure in versioned declarative modules (Terraform/OpenTofu, Pulumi, K8s/Helm); forbid ad-hoc ClickOps, gate every apply on reviewed `plan`/diff output, and run scheduled drift detection.
- **Encrypted remote state & zero plaintext secrets:** Keep `.tfstate`/stack state in encrypted, versioned, locked remote backends with strict IAM scoping; authenticate via workload identity/OIDC or secret references and mark sensitive values `sensitive = true` so plaintext secrets never enter state or plan logs.
- **Least-privilege IAM & network egress policies:** Scope IAM roles and ServiceAccounts to explicit actions and resource ARNs (zero `*` admin wildcards on workload roles); enforce default-deny NetworkPolicies/security groups, forbid `0.0.0.0/0` ingress on admin/DB ports (`22`, `3389`, `5432`, `6379`), and restrict egress via allowlists or private endpoints.
- **Multi-AZ & blast-radius isolation:** Split state and accounts/projects by environment and lifecycle tier (networking, data, compute) so failures cannot cascade; deploy production stateful workloads across multiple AZs with `prevent_destroy` and `PodDisruptionBudget` guards.
- **FinOps cost & egress circuit breakers:** Enforce mandatory ownership/cost-center tags on every billable resource, cap autoscalers, serverless concurrency, and query scan limits, guard against NAT/cross-AZ egress loops, configure budget alerts, and apply TTL/lifecycle policies to reap orphaned volumes, IPs, and snapshots.
- **Static policy & cost verification:** Validate IaC changes with schema, policy, and cost-estimation gates (`tflint`, `tfsec`/`checkov`, `kubeconform`, `infracost`) via `iac-and-finops-audit` prior to apply.

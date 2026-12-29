---
name: stride-trust-boundaries
description: Use when designing authorization, multi-tenant queries, public endpoints, or untrusted parsers. Skip when editing pure internal math or offline assets.
---

# STRIDE Trust Boundaries and Tenant Isolation

Enforce deny-by-default capability authorization, cross-tenant data isolation, and LangSec boundary recognition at every privilege crossing.

## Ground Rules

- **Storage-Layer Deny-by-Default:** Enforce authorization inside domain capabilities and storage Row-Level Security (`ENABLE` + `FORCE ROW LEVEL SECURITY`), never solely in UI controls or outer router middleware.
- **Verified Principal `tenant_id` Binding:** Derive `tenant_id` exclusively from cryptographically verified session/token principals—never from client URL/JSON fields—and bind it into every SQL predicate, cache key, search pre-filter, and background job payload.
- **Pin Capabilities Against TOCTOU:** Bind security checks to pinned file descriptors (`openat2(RESOLVE_BENEATH)`) and pre-validated IP socket dialers rather than check-then-use path strings or re-resolved hostnames.

## Audit & Verification Steps

1. **Trust-Boundary Recognition:** Parse untrusted wire bytes into sealed domain newtypes enforcing pre-allocation byte, depth, and decompression ceilings before execution.
2. **Uniform Oracle Masking:** Collapse unknown-principal and bad-credential branches onto constant-work paths and uniform external status codes.
3. **Mandatory Negative Isolation Fixture:** Write an automated test proving a valid `Tenant A` credential requesting `Tenant B` resource IDs across read, update, cache-hit, and batch export paths fails closed.

---
description: Security hygiene, secrets handling, input boundary validation, and destructive operation gates.
---

# Security & Safety Standards

- **Zero secrets in source or logs:** Never hardcode API keys, tokens, passwords, or private keys in code, tests, docs, or commit messages. Never print secret values in terminal output.
- **Respect `.env` and ignore files:** Keep local secrets in ignored environment files (e.g., `.env.local`) and document required variable names—without values—in an example file (e.g., `.env.example`).
- **Validate untrusted boundaries:** Treat user input, external API payloads, file paths, and environment data as untrusted. Guard against injection, path traversal, and unsafe deserialization.
- **Least privilege by default:** Request the narrowest IAM scopes, file permissions, and CORS/network allowances needed for the feature.
- **Gate irreversible actions:** Require explicit user confirmation before destructive database operations, production deployments, deleting user/production data, or altering authentication/authorization boundaries.

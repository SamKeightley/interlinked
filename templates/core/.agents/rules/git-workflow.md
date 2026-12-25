---
description: Git and GitHub workflow standards covering protected main, short-lived branches and worktrees, atomic Conventional Commits, explicit staging, and Draft PRs.
---

# Git & GitHub Workflow Standards

- **Protect `main` (trunk-based flow):** Never push directly to `main`, `master`, or release branches, and never self-merge PRs unless the user explicitly overrides this policy. Work on short-lived branches (`feat/<slug>`, `fix/<slug>`, `refactor/<slug>`, `chore/<slug>`) targeting <48h lifetimes.
- **Worktree isolation for parallel agents:** Follow `1 task = 1 branch = 1 worktree` (`git worktree add ../wt-<task> -b <branch> main`). Never run raw `git checkout` or `git switch` inside an isolated worktree.
- **Atomic commits (pass the "And" test):** One logical concern per commit. Never mix mechanical refactors or formatting with behavioral fixes/features—commit `refactor:` first, then `feat:`/`fix:`. Keep implementation and its matching test together so every commit builds and passes targeted tests independently.
- **Conventional Commits (explain *why*, not *what*):**
  - Subject (`<= 72` chars, imperative, no trailing period): `<type>(<optional-scope>): <summary>` (`feat`, `fix`, `refactor`, `perf`, `test`, `docs`, `chore`, `ci`, `build`; add `!` for breaking changes).
  - Body (for non-trivial commits): state *why* and key trade-offs—never narrate the diff line by line.
- **Explicit staging:** Stage exact file paths (`git add <paths>`) and inspect `git diff --cached --stat` before committing. Never blindly run `git add -A` when unrelated edits or scratch files exist.
- **Draft PRs & size discipline:** Open Draft PRs (`gh pr create --draft`) sized under ~200–400 lines of logic (slice larger features into stacked vertical PRs).
- **Forbidden Git flags:** Never pass `--no-verify` to bypass hooks/signing, never force-push shared branches (only `--force-with-lease` on unmerged personal branches with explicit approval), and never commit secrets or `.agents/handoff.md`.

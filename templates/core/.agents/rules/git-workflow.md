---
description: Git and GitHub workflow standards covering protected main, worktree isolation, parallel agent disjoint ownership, atomic Conventional Commits, zero AI co-author trailers, .git-blame-ignore-revs, and Draft PRs.
---

# Git & GitHub Workflow Standards

- **Protect `main` (trunk-based flow):** Never push directly to `main`, `master`, or release branches, and never self-merge PRs unless the user explicitly overrides this policy. Work on short-lived branches (`feat/<slug>`, `fix/<slug>`, `refactor/<slug>`, `chore/<slug>`) targeting <48h lifetimes.
- **Worktrees & parallel agent coordination:** Follow `1 task = 1 branch = 1 worktree` (`git worktree add ../wt-<task> -b <branch> main`) and never run raw `git checkout`/`git switch` inside a worktree. When multiple agents run in parallel, assign **disjoint file ownership** upfront and land shared schema/interface/lockfile changes first before parallel consumers build on them.
- **Atomic commits (pass the "And" test):** One logical concern per commit. Never mix mechanical refactors or formatting with behavioral fixes/features—commit `refactor:` first, then `feat:`/`fix:`. Pair each code change with its matching test so every commit builds and passes targeted tests independently.
- **Conventional Commits (explain *why*, not *what*):**
  - Subject (`<= 72` chars, imperative, no trailing period): `<type>(<optional-scope>): <summary>` (`feat`, `fix`, `refactor`, `perf`, `test`, `docs`, `chore`, `ci`, `build`; add `!` for breaking changes).
  - Body (for non-trivial commits): state *why* and key trade-offs—never narrate the diff line by line.
- **Zero AI attribution trailers:** Never append `Co-Authored-By:` for an AI model/agent or *"Generated with / Pulled by <Agent>"* footers to commits or PRs—human authors hold sole legal, copyright, and maintenance responsibility. Only include an explicit `Assisted-by:` trailer if a specific external upstream project mandates it.
- **Never rewrite shared history (use `.git-blame-ignore-revs`):** Only clean unpushed local branches (or purge leaked secrets with immediate key rotation). For mass formatting/codemod sweeps on existing repos, isolate the sweep in one commit and record its full SHA in `.git-blame-ignore-revs`.
- **Explicit staging & Draft PRs:** Stage exact file paths (`git add <paths>`) and inspect `git diff --cached --stat` before committing. Open Draft PRs (`gh pr create --draft`) sized under ~200–400 lines of logic (slice larger features into stacked vertical PRs).
- **Forbidden Git flags:** Never pass `--no-verify`, never force-push shared branches (only `--force-with-lease` on unmerged personal branches with approval), and never commit secrets or `.agents/handoff.md`.

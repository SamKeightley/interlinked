# 06. Git/PR Hygiene & Legacy Modernization

> Industry-standard Trunk-Based Development for solo and multi-agent workflows, atomic Conventional Commits, why AI co-author trailers are banned, risk-stratified Git history alignment, and safe brownfield modernization.

← [05. Web, UI/UX & Documentation Craft](./05-web-ui-and-documentation-craft.md) · [Wiki Home](./Home.md)

---

## 1. Trunk-Based Flow, Worktrees & Atomic Commits (`git-workflow.md` + `git-pr-workflow`)

- **Protected `main` & Short-Lived Branches:** Keep `main` continuously releasable via branch protection + CI. Work on short-lived branches (`feat/`, `fix/`, `refactor/`, `chore/`, `<48h`) and open **Draft PRs** (`gh pr create --draft`).
- **Worktrees & Disjoint Ownership:** Run parallel agents with `1 task = 1 branch = 1 worktree` (`git worktree add ../wt-<task> -b <branch> main`), forbid raw `git checkout` inside worktrees, assign disjoint file ownership upfront, and land shared schema/interface contracts first.
- **The 3 Laws of Atomic Commits:**
  1. **Pass the "And" Test:** One logical concern per commit. Always put mechanical `refactor:` commits *before* behavioral `feat:`/`fix:` commits.
  2. **Cohesive Coverage:** Pair each implementation change with its matching unit/regression test in the same commit.
  3. **Independently Buildable & Revertible:** Every commit compiles and passes targeted checks on its own so `git bisect` and `git revert` work surgically.
- **Conventional Commits (`<= 72` chars imperative subject):** `<type>(<scope>): <summary>` + concise **why** body (never narrate the diff). Stage explicit paths (`git add <paths>`) and inspect `git diff --cached --stat`. Never use `--no-verify`.

### Why AI `Co-Authored-By:` Trailers Are Banned
Consistent with U.S. Copyright Office guidance, DCO (`Signed-off-by`) accountability, and Linux Kernel policy (`coding-assistants.rst`):
- Copyright and lifetime maintenance liability belong exclusively to the human author—models and vendors cannot sign a DCO, hold copyright, or answer pages in production, and ephemeral model names/fake `@noreply` emails pollute `git shortlog` and changelogs as tools disappear.
- **Default rule:** Never append AI `Co-Authored-By:` or *"Generated with..."* trailers to commits or PRs (use `Assisted-by:` only if a specific external upstream project mandates it).

### Reviewer-First Pull Requests (`<= 200–400` LOC)
Slice larger work into **Stacked PRs** (schema/types → core logic + tests → UI/wiring). Every PR uses the 5-section template (`.github/pull_request_template.md`):
1. **What & Why** (2–3 sentences + issue link)
2. **Summary of Changes** (3–5 behavioral bullets)
3. **Blast Radius & Risk** (downstream consumers, rollback plan)
4. **Verification Evidence** (exact commands + results + Code-to-Docs Parity)
5. **Reviewer Focus Areas** (pointing directly to the 1–3 trickiest lines/trade-offs needing human judgment)

---

## 2. Risk-Stratified Git History Alignment Matrix

When bringing an existing repository up to standards, let the repository's real-world collaborator exposure dictate the history strategy:

| Repository Context | Strategy | Trade-Offs | Safe Playbook |
| :--- | :--- | :--- | :--- |
| **Solo / Private / Pre-Public** *(0 external forks, 0 active collaborators)* | **Option A: Controlled History Rewrite** or **Clean Launch Squash** | Spotless history from commit #1 (strips AI trailers & WIP noise); changes SHAs and requires fresh clones. | `git bundle create ../backup.bundle --all` → `git filter-repo` / `rebase -i --root` → re-verify tests & re-sign → `--force-with-lease` after approval. |
| **Active Team / Public / Pinned** *(forks, SHA pins, audit trail)* | **Option B: Clean Forward Epoch** | Zero clone disruption; preserves signatures, links, and forensic `git blame`; deep pre-epoch history stays as-is. | Tag `archive/pre-standards` → isolate one-time mass formatting into 1 commit recorded in **`.git-blame-ignore-revs`** → enforce standards forward via CI. |
| **Leaked Secret (Any Repo)** | **Option C: Emergency Secret Purge** | Mandatory—always assume leaked keys are already compromised. | Revoke/rotate credential *first* → backup bundle → `git filter-repo` → `--force-with-lease` + notify collaborators. |

---

## 3. Modernizing Messy Legacy Codebases (`legacy-migration` + `safe-refactor`)

Never halt product delivery for a big-bang rewrite. Run the 4-phase modernization loop:

```mermaid
flowchart LR
    P1["1. Epoch & Day-1 CI Ratchet\nBaseline debt + Legacy Quarantine"] --> P2["2. Churn x Complexity Hotspots\nTop 5-10% active pain points"]
    P2 --> P3["3. Pin & Strangle\nCharacterization tests on unmodified code\n+ <=400L vertical slice PRs"]
    P3 --> P4["4. Ratchet Down & Retire\nLower CI thresholds + delete quarantine"]
    P4 --> P2
```

1. **Freeze the Bleeding:** Baseline existing warnings, complexity, `jscpd` clones, dead code, and CVEs; fail CI on any *delta regression* and enforce full standards on every new file and touched line.
2. **Prioritize Churn × Complexity Hotspots (*Your Code as a Crime Scene*):** Leave ugly-but-stable legacy files alone; focus exclusively on high-churn, high-complexity hotspots causing real defects.
3. **Pin Before Refactoring (`safe-refactor`):** Write characterization tests against *unmodified* legacy code, treat them as an **immutable gate**, and extract one Strangler Fig vertical slice per PR.
4. **Ratchet Down:** After each merged slice, tighten CI thresholds downward and delete retired `Legacy Quarantine` entries.

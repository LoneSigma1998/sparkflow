# AGENTS.md — Sparkflow Documentation Standard

This file governs human- and agent-facing Markdown in `docs/` (adapted from DeepSeek Harness `docs/AGENTS.md`). Follow `.agents/skills/sparkflow-doc-writing/SKILL.md` when authoring or auditing documentation.

## One Home Per Fact (Tier Taxonomy)

Every durable fact has exactly one owning document; elsewhere, link to the owner instead of duplicating prose.

| Tier | Owning Job | Does NOT Belong Here |
| :--- | :--- | :--- |
| Root `AGENTS.md` | Repo-wide standing orders needed in every session (1–3 lines each + links), capped by `doc-budgets.json` | War stories, full API catalogs, long examples |
| Subtree `AGENTS.md` (`crates/`, `apps/`, `docs/`, `docs/decisions/`) | Rules specific to that subtree | Repo-wide rules already in root `AGENTS.md` |
| `docs/ARCHITECTURE.md` | System topology, latency/trust tiers, OS platform strategy | Field-by-field schemas, task schedules, status annotations |
| `design.md` | Plain Surface UI visual, layout, keyboard state machine, and component baseline | Backend storage details, CI scripts |
| `docs/V1_FULL_PLAN.md` | v1.0 full-product scope, process boundaries, RSS/latency budgets, M0–M5 milestone gates | Daily scratch notes or manual checkboxes |
| `docs/ENGINEERING_PLAYBOOK.md` | Verification tiers, protocol evolution mechanics, release/signing/rollback pipeline | Product feature specs |
| `docs/core-guidelines/` | Numbered design rules for writing code (`G.*`, `R.*`, `S.*`) | Artifact-specific review bug lists (`-> defensive-patterns/`) |
| `docs/defensive-patterns/` | Artifact-indexed review checklists of real defect classes | General coding style (`-> core-guidelines/`) |
| `docs/decisions/` | Path-as-lifecycle proposals and durable decision records (`proposed/`, `implemented/`, `rejected/`, `archived/`) | Centralized `PROGRESS.md` or `INDEX.md` |
| `.agents/skills/` | Executable multi-step agent workflows (`SKILL.md`) | Runtime contracts (`-> protocols/` or `crates/`) |

## Writing Rules & Slop Checklist

- **Document current state**: ordinary docs describe what exists today; unshipped plans live only in `docs/decisions/proposed/`.
- **Fact-check: test, do not assume**: every command, path, flag, or performance number written in docs MUST be verified against the live checkout. Delete anything you could not reproduce.
- **Zero slop**:
  - No duplicated rules across tiers — keep one owner and link it.
  - No manual implementation-status tables (`PROGRESS.md`, `"implemented!"`, `"future: ..."`): status rots; lifecycle folders (`docs/decisions/proposed/` vs `implemented/`) and manifests carry real state.
  - No spec-speak (`"should"`, `## Proposal`, `## Plan`, `## Acceptance criteria`) inside `docs/decisions/implemented/`.
  - No AI reasoning transcripts, step-by-step narration, or test walkthroughs inside docs or code comments.
- **Wordcount budgets**: when `doc-budgets.mjs` fails, follow the strict order **Relocate → Condense → Raise** (never silence the gate).

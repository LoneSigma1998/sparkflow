# AGENTS.md — Decision Notes Lifecycle

Decision Notes in `docs/decisions/` are Sparkflow's sole path-as-lifecycle tracker for active milestone proposals and durable engineering decisions (never add a centralized `PROGRESS.md` or `INDEX.md`).

## Lifecycle Folders

- **`proposed/YYYY-MM-DD-topic.md`**: Unshipped milestones and architectural proposals. Required headings: `## Problem`, `## Proposal`, `## Alternatives considered`, `## Acceptance criteria`, `## Risks`.
- **`implemented/YYYY-MM-DD-topic.md`**: Shipped reality, moved in the **same commit/PR** that satisfies all acceptance criteria. Rewrite `## Proposal` into present-tense `## Decision`, fold criteria/risks into `## Consequences`, and remove `## Proposal` / `## Plan` / `## Acceptance criteria`. Keep paths and symbol names current in place when code later moves; never rewrite the original decision rationale (supersede with a new note instead).
- **`rejected/YYYY-MM-DD-topic.md`**: Declined proposals frozen with `Status: rejected — <one-line reason>` and `## Alternatives considered` to prevent re-litigation.
- **`archived/`**: Sealed historical records. Never edit, reformat, or treat archived notes as current authority.

Validate every edit with `node tools/lint/decision-notes-check.mjs`.

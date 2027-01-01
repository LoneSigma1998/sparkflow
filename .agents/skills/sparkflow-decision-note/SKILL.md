---
name: sparkflow-decision-note
description: Manage Sparkflow milestone proposals and architecture decisions using DSH-style lifecycle folders (proposed -> implemented -> rejected -> archived) instead of stale centralized progress tables.
---

# Sparkflow Decision Notes (Path-as-Lifecycle)

Sparkflow tracks milestone plans and durable decisions in `docs/decisions/{proposed,implemented,rejected,archived}/` — **never** in a centralized `PROGRESS.md` or `INDEX.md`.

- **`proposed/YYYY-MM-DD-topic.md`**: Active unshipped plans and milestones. Must contain `## Problem`, `## Proposal`, `## Alternatives considered`, `## Acceptance criteria`, and `## Risks`.
- **`implemented/YYYY-MM-DD-topic.md`**: Shipped reality, moved in the **same commit/PR** that satisfies all acceptance criteria. Rewrite `## Proposal` into present-tense `## Decision`, fold criteria/risks into `## Consequences`, and remove spec-speak (`## Plan`, `## Acceptance criteria`). Keep file paths and facts current in place.
- **`rejected/YYYY-MM-DD-topic.md`**: Frozen declined proposal with `Status: rejected — <reason>` so future agents do not re-litigate rejected paths.
- **`archived/`**: Sealed historical records; never edit or treat as current authority.

Validate every note change with `node tools/lint/decision-notes-check.mjs`.

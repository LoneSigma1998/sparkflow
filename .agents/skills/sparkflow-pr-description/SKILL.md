---
name: sparkflow-pr-description
description: Write concise, evidence-backed PR and milestone integration summaries for Sparkflow covering scope, architectural/dependency impact, real verification evidence, and trade-offs.
---

# Sparkflow PR & Integration Description

Every PR or milestone merge summary must state four concrete facts without fluff:

1. **Motivation & Scope**: What problem changed, which latency/trust tiers (`Hot` / `Warm` / `Cold`) and `protocols/` are touched, and which `docs/decisions/` note owns the change.
2. **Module Responsibilities & Dependencies**: List any new/changed crates, added dependency edges, or protocol schema updates; confirm `tools/check-workspace-bounds` and `protocol-check.mjs` passed.
3. **Security, Performance & Cost**: State explicitly what changed in permission boundaries, memory/RSS budgets, or latency — never bury regressions or untested surfaces (e.g., Windows verification pending).
4. **Executed Verification Evidence**: List ONLY commands actually run after the final edit, with exact pass/fail counts, negative controls, and measured p50/p95/RSS numbers.

---
name: sparkflow-doc-writing
description: Author, restructure, or audit Sparkflow Markdown documentation following DSH's one-home-per-fact hierarchy, fact-check procedure, word budgets, and slop checklist.
---

# Sparkflow Doc Writing

1. Read `AGENTS.md` and `docs/AGENTS.md` before writing or editing any Markdown file.
2. Locate the single owning tier for each fact (never duplicate rules or schemas across files; link to the owner instead).
3. Apply the **Fact-Check Procedure (Test, do not assume)**:
   - Run every CLI command, test filter, and gate script you document against the live checkout.
   - Record only observed numbers and paths; delete any claim you did not reproduce.
4. Run the **Slop Checklist**:
   - Remove manual status annotations (`implemented!`, `PROGRESS.md`, `future: ...`) outside `docs/decisions/proposed/`.
   - Remove AI reasoning transcripts, step-by-step narration, and test walkthroughs.
   - Remove spec-speak (`should`, `## Plan`, `## Acceptance criteria`) from `docs/decisions/implemented/`.
5. Validate with `node tools/lint/doc-budgets.mjs` and `node tools/lint/decision-notes-check.mjs`.

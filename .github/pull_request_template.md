## Summary
<!-- What changed and why? -->

## Impact and architecture
- [ ] Hot path (`sparkflow-bar` / Core render path)
- [ ] Warm path (isolated runtime or helper)
- [ ] Cold path (`sparkflow-studio` / store / sync)
- [ ] Protocol or persistence schema changed
- [ ] Dependency direction checked (`apps → crates/core-* → protocols`)

## Security and permissions self-check
- [ ] Capability and side-effect policy reviewed
- [ ] No hot-path blocking IO, network, SQLite, scripts, or WASM
- [ ] New permissions are least-privilege and explicitly audited
- [ ] Secrets, tokens, and unredacted user data are absent from fixtures and logs

## UI evidence
<!-- Attach Before/After screenshots or write "Not applicable" with a reason. -->
- Before:
- After:

## Verification
<!-- Include exact commands and their observed results. -->
```text
Commands:
Results:
```

## Checklist
- [ ] Tests added or updated
- [ ] Governance and protocol gates pass
- [ ] Documentation and Decision Note updated when required
- [ ] File-size and doc-budget limits pass

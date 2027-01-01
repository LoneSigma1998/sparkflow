# Sparkflow Decision Notes

本目录用于记录架构、协议、安全边界、进程拓扑与持久化演进的关键技术决策（借鉴 DeepSeek Harness Agent Notes）。

## 目录结构（路径即状态）

- `proposed/YYYY-MM-DD-topic.md`：提案中（使用 `## Proposal`）
- `implemented/YYYY-MM-DD-topic.md`：已落地（必须将未来时改写为现在时 `## Decision`，并给出真实落地路径）
- `rejected/YYYY-MM-DD-topic.md`：已否决（保留备查，防止反复翻案）
- `archived/`：已冻结归档（不再指导日常开发，禁止编辑）

不维护集中式 `INDEX.md`，避免并行分支产生无意义合并冲突。

## 必备章节（由 `tools/lint/decision-notes-check.mjs` 强制校验）

1. `## Problem`
2. `## Decision`（`proposed/` 允许 `## Proposal`）
3. `## Alternatives considered`
4. `## Consequences`

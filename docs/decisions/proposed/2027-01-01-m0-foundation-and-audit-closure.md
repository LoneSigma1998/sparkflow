# 2027-01-01 M0 工程底座、协议契约与 Carbon 审计清零

Status: proposed

## Problem

M0 阶段已将 5 套核心协议、8 个基础 crate、治理门禁、`.alfredworkflow` 隔离导入器与双 UI Spike 合入 `main`（`f81c91b`），但 Gemini Carbon 独立审查识别出 16 项 P0 阻断缺陷与 11 项 P1 高危缺陷（包括协议指纹门禁空跑、`deny.toml` 冲突、ZIP 伪造头 OOM 与 TOML 注入、Capability Broker 确认死锁、`core-search` Top-K 堆反转与 4µs 假基准、`core-index`/`core-audit` 表结构冲突与 384MiB 缓存超标、`core-sync` 并发丢数据等）。在这些问题全部清零并经复审闭环前，禁止进入 M1 主线。

## Proposal

按四路并行 Codex 6.3 Ultra（零冲突文件所有权）全量修复 Carbon 审查报告中的全部 P0/P1/P2 项，随后由 Gemini Carbon 执行独立复审，全部通过后将本 Note 迁入 `docs/decisions/implemented/` 并正式开启 M1。

- **Codex-1**：修复 `P0-01`（清理重复 Schema）、`P0-05`、`P0-06`、`P0-07`、`P0-08`、`P0-09`、`P1-04`、`P1-05`、`P1-06`。
- **Codex-2**：修复 `P0-02`（依赖版本统一）、`P0-10`、`P0-11`、`P0-12`、`P0-13`、`P0-14`、`P0-15`、`P0-16`、`P1-01`、`P1-07`、`P1-08`、`P1-09`、`P2-03`。
- **Codex-3**：修复 `P0-01`（`protocol-check.mjs` 扫描 `protocols/*/{current,historical}`）、`P0-02`（`deny.toml`）、`P0-03`、`P0-04`、`P1-02`、`P1-03`、`P1-10`、`P2-02`、`P2-03`。
- **Codex-4**：修复 `P1-11`（`native-macos-spike` 改用 `Accessory` + `FullScreenAuxiliary`、移除 `Box::leak`、加 `NSTableView` 与 `phys_footprint` 采集并更新 `spikes/GATE_REPORT.md`）、`P2-01`（`fixture-generator` 接入根 workspace）。

## Alternatives considered

- **直接带病进入 M1，后续边写功能边修**：会导致 `apps/sparkflow-bar` 直接建立在有确认死锁、堆反转、撕裂读和协议不兼容的底座上，返工成本呈指数级放大，因此否决。
- **维护集中式 `docs/PROGRESS.md` 表格追踪**：违背 DSH“路径即生命周期状态机”原则，状态文本容易腐烂且制造并行合并冲突，因此改为 `docs/decisions/proposed/` 驱动。

## Acceptance criteria

1. Carbon 报告的全部 16 项 P0 与 11 项 P1 缺陷均在源码中修复并配齐负向控制单测。
2. `node tools/lint/run-all.mjs` 全绿，且 `protocol-fingerprints.json` 锁定全部 5 套协议（非空）。
3. `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace` 全绿；`cargo deny check`（或等效许可证/重复依赖检查）无阻断冲突。
4. `core-search` Release 真实冷查询基准使用 `tools/fixture-generator` 夹具、禁用假 exact 捷径，热索引查询达标 `p95 <= 5ms` 且 Top-K 排序精确验证。
5. `alfred-importer` 生成的产物在单测中通过真实 `sparkflow-core-ir::parse_files` 解析，流式解压拦截伪造头 Zip Bomb 且阻断 TOML 注入。
6. Gemini Carbon 独立复审确认全部 P0 清零（GO for M1）。

## Consequences

- M0 关门时间略微延后一轮返修，但换取 M1 建立在经过 Carbon 复审、零已知 P0 的安全与高性能底座上。

## Risks

- 调整 `core-sync` 到 `Argon2id` + `HKDF` + `XChaCha20Poly1305` 与修正 `ui-protocol` 强类型映射会引入少量新 crate，需同步验证 `deny.toml` 许可证与依赖唯一性。
- 50,000 条深路径全量冷模糊搜索单线程很难压进 5ms，需严格遵循 `V1_FULL_PLAN.md` §5.2 热索引规模（应用/Workflow/Snippet/高频候选）与 `files.sqlite` FTS5 分层，不可为了凑数字再造假基准。

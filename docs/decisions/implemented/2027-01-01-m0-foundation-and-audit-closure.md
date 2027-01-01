# 2027-01-01 M0 工程底座、协议契约与 Carbon 审计清零

Status: implemented

## Problem

M0 阶段需要同时建立可演进的底层协议契约、核心数据/检索/审计/同步引擎、自动化工程治理门禁、`.alfredworkflow` 隔离导入能力，并完成 GPUI vs 原生薄壳的 7 项一票否决实测裁决；同时确保在进入 M1 主线前不存在安全绕过、假基准、并发崩溃或门禁静默空跑等隐藏缺陷。

## Decision

在 `main @ 36467d2` 完成 M0 全部底座交付，经 Gemini Carbon 三轮独立只读审查与对抗性运行时探针实测，首轮 30 项（16 P0 / 11 P1 / 3 P2）与次轮 8 项（3 P0 / 5 P1）全部彻底闭环，正式签发 `GO for M1`：

- **DSH 工程治理体系**：落库根与子树 `AGENTS.md`（`CLAUDE.md` 软链）、`docs/core-guidelines/`（`G.*`/`R.*`/`S.*`）、`docs/defensive-patterns/`、5 个 `.agents/skills/` 与 `docs/decisions/` 路径即生命周期状态机；`tools/lint/run-all.mjs` 强制校验依赖方向、文件行数棘轮、文档字数预算、Decision Notes 结构与 5 套协议（`protocols/*/{current,historical}/**`）规范化 SHA-256 指纹。
- **5 套核心协议与 4 个契约 Crate**：`protocols/{workflow-schema,ui-schema,control-plane,plugin-wit,sync-schema}` 与 `crates/{ui-protocol,core-protocol,core-ir,core-capability}` 全部执行 `deny_unknown_fields` / Fail-Closed、真实强类型 conformance/golden 校验、`wit-parser` + `protoc` 语法验证、workflow-only 规范化 SHA-256 哈希、原子防重放 `SessionToken` 以及六要素强绑定且无死锁的 Capability Broker。
- **4 个底层引擎 Crate**：`crates/core-search`（单 `ArcSwap` RCU、最小堆零克隆 Top-K、`u128` 字符位图 + token 子序列预筛、固定插件线程池与自动取消）、`crates/core-index`（4 库 SQLite WAL 总页缓存 ≤ 6 MiB、有界参数化写队列、分库只读池、`XChaCha20Poly1305` + AAD BlobStore、多层剪贴板隐私过滤）、`crates/core-audit`（连续行号哈希链 + 尾锚点 + HMAC 封存钩子 + 现代 Token 脱敏 + 事务轮换）、`crates/core-sync`（`Argon2id` + `HKDF-SHA256` + `XChaCha20Poly1305` + 共享密钥指纹 `key_id` + 封闭 `SyncObjectKind` + `VersionVector` 并发冲突检测 + 保留删键的三方合并）。
- **零信任导入与双端 UI 路线裁决**：`tools/alfred-importer` 采用流式字节预算防伪造头 Zip Bomb、`payload/` 隔离、独立脚本扫描与强类型 `core-ir::parse_files` 自检；[spikes/GATE_REPORT.md](../../spikes/GATE_REPORT.md) 实测确认 GPUI `0.3.0` 受 MetalToolchain 与缺少 `NonactivatingPanel`/Spaces 控制原语阻断，macOS 原生 AppKit 薄壳在 `Accessory` + `CanJoinAllSpaces | FullScreenAuxiliary` 下实测私有内存 `phys_footprint = 51.4 MiB`（符合 40–70 MB 预算），正式锁定双端原生薄壳进入 M1。

## Alternatives considered

- **带病进入 M1 边做 UI 边修底层缺陷**：会导致 `sparkflow-bar` 与 `core-kernel` 直接构建在存在确认死锁、Top-K 反转、双 `ArcSwap` 撕裂读和跨设备无法解密的底座上，返工代价极高，因此坚持 Carbon 清零全部 P0/P1 后再推进。
- **采用集中式 `docs/PROGRESS.md` 表格追踪里程碑**：违背 DSH 路径即生命周期原则，文本状态容易腐烂且制造多分支合并冲突，因此改为 `docs/decisions/{proposed,implemented,rejected,archived}/` 运转。

## Consequences

- **正向收益**：M1 直接获得经对抗性探针验证的零已知 P0 底座、90 项 Rust 单测 + 15 项 Node 门禁单测 + `cargo deny check` 全绿基线，以及 5k 热索引冷查询 Release `p95 = 2.62ms`（远优于 5ms 预算）的真实性能余量。
- **持续约束**：后续新增协议或跨进程接口必须同步维护 `protocols/` 强类型 conformance 测试与 `protocol-fingerprints.json`；Windows 真机 DPI / 微软拼音 / Narrator 验收继续在 M1 跨平台链路中补齐。

## Verification

- `node tools/lint/run-all.mjs` & `node --test tools/check-workspace-bounds/*.test.mjs tools/lint/*.test.mjs`：15/15 通过，5 项门禁全绿。
- `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo deny check`：全部通过。
- `cargo test --workspace`：90/90 通过（含 `wit-parser`、`alfred-importer` → `core-ir::parse_files`、`sync-schema` conformance 与跨设备加解密）。
- `cargo test --release -p sparkflow-core-search -- --nocapture`：5k 真实混合 CJK 夹具冷查询 `p50 = 123.8µs / p95 = 2.62ms / p99 = 2.74ms`，50k 全量 `p50 = 1.35ms / p95 = 13.72ms`。
- Gemini Carbon Round 3 对抗性复审：8/8 对抗探针通过，裁决 `GO for M1`。

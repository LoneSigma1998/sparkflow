# 2027-01-01 M5 发布级压测、对抗安全/合规套件、双端打包演练与完整文档

Status: proposed

## Problem

M0–M4 已交付完整的 Sparkflow 全部核心功能（热路径主力启动器、DAG 工作流与多运行时隔离宿主、冷路径 Studio 与 AI 定制、Ed25519 签名商店、E2EE 对象同步、签名自动更新）并在 4 路 GitHub Actions CI 全绿；但尚未落库独立的发布级 9 场景性能/浸泡套件、全链路对抗渗透与协议合规套件、Plain Surface 黄金 UI 与无障碍契约套件、可重复执行的 macOS/Windows 安装包构建与发布演练流水线，以及面向终端用户和插件开发者的 v1.0 正式文档。

## Proposal

按 4 条严格无重叠文件所有权的并行垂直切片交付 M5（全部遵循 `AGENTS.md` 依赖边界、测试默认禁网、零新增高风险外部依赖与四路 CI 全绿纪律）：

1. **`tests/performance` + `tools/benchmark-runner`（9 场景性能压测、浸泡与韧性套件）**：
   - 落地冷/热启动与 RCU 发布查询延迟、5 万条 CJK+Latin+Emoji 混合检索与排序稳定性、低电量/高负载限流、100%/150%/200% 异构 DPI 几何与快照不变量、CJK IME 连续组合输入、100 插件并发温路径扇出与 120ms 硬超时、WASM worker 崩溃退避自愈、4 个独立 SQLite WAL 高并发与哈希链完整性，以及多轮查询/审计浸泡防泄漏验证；
   - 扩展 `tools/benchmark-runner` 支持 `--suite all` 与结构化 JSON 报告输出。
2. **`tests/security` + `tests/conformance`（对抗安全渗透与全协议合规套件）**：
   - `tests/security`：跨层真实对抗测试（零 mock 安全逻辑），覆盖 WASM fuel/内存/输出/Seatbelt 沙箱逃逸、Script 孙进程树清理与环境变量脱敏、MCP SSRF/IMDS/敏感路径拦截、AI 阶段跳跃与结构化密钥脱敏、Control Plane 单次令牌重放与无本地 TCP 端口、Store 空 payload/吊销密钥/扩权 TOCTOU/降级、Updater 篡改 staging 与空 `previous/` 非破坏回滚、Sync 裸 `.db`/WAL 魔数/损坏密文保护与 Git 非法协议拦截；
   - `tests/conformance`：全量加载 `protocols/{workflow-schema,ui-schema,control-plane,plugin-wit,sync-schema}` 的 `current/`、`conformance/` 与 `golden/` 夹具，验证未知字段/版本 fail-closed、18 个 UI 原语约束以及 macOS/Windows 跨平台能力降级与 AST 改写。
3. **`tests/golden-ui` + `scripts/packaging/**` + `.github/workflows/release-dry-run.yml`（黄金 UI/无障碍契约与双端发布打包演练）**：
   - `tests/golden-ui`：覆盖 Plain Surface `design.md` 全量视觉与键盘不变量（38px 搜索框、18px 图标、聚焦隐藏 `⌘K`、非选中单行、3 模式零快捷键冲突、高对比度 Token）以及 VoiceOver / Windows UIA 无障碍语义角色/名称/快捷键覆盖；
   - `scripts/packaging/{macos,windows}` + `verify-release-layout.mjs`：交付 macOS `.app`/DMG 布局脚本、Windows 安装包/便携包布局与清单脚本、SHA-256 校验和与 `sparkflow-package-signer` Ed25519 发布清单签名校验；
   - 升级 `.github/workflows/release-dry-run.yml` 在真实 macOS / Windows / Ubuntu runner 上编译发布二进制、执行干跑打包并校验布局与签名。
4. **`README.md` + `docs/{MIGRATION_FROM_ALFRED,PLUGIN_SDK_GUIDE,SECURITY_MODEL}.md`（v1.0 用户与开发者文档）**：
   - 替换过时的 Stage 0 `README.md` 为准确完整的 v1.0 开源主页文档（含 CI 徽章、快速构建运行指南、三层架构与 crate 地图）；
   - 编写从 Alfred 迁移指南、K0/H1/E2/S3 插件与工作流 SDK 开发指南，以及权威安全与隐私模型文档（全量对齐现有代码事实并遵守文档治理规范）。

## Alternatives considered

- **仅依赖各 crate 内部单测而不建跨层独立测试套件**：单测无法验证跨模块对抗链路（如 signer -> store -> control-plane -> audit、或 100 插件并发 + 4 库 WAL 浸泡），无法为 v1.0 GA 提供端到端回归护栏，已否定。
- **把打包脚本写成仅打印日志的占位壳**：违反“验证真实世界产物”纪律，无法在真实 macOS/Windows GitHub runner 上发现可执行文件缺失或布局错误，已否定。

## Acceptance criteria

1. `tests/performance` 完整覆盖 9 类压测/浸泡/韧性场景，`tools/benchmark-runner --enforce` 在 Release 模式下满足全部延迟指标。
2. `tests/security` 与 `tests/conformance` 覆盖全部 8 类安全攻击面与 5 份规范协议夹具，全部默认离线、零跳过通过。
3. `tests/golden-ui` 与 `scripts/packaging/verify-release-layout.test.mjs` 通过，`.github/workflows/release-dry-run.yml` 在真实 GitHub Actions runner 跑通干跑打包与签名验证。
4. `README.md` 与三份核心文档全部 factual-checked，通过 `node tools/lint/run-all.mjs`。
5. 全仓 `cargo deny check`、`cargo fmt`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace --locked`、Studio Web 测试、4 路 CI + `release-dry-run` 全绿，并经 Gemini Carbon 审计签发 `GO for v1.0 GA`。

## Risks

- 压测套件在调试模式（`cargo test`）下的 GitHub Actions VM（尤其 `windows-latest`）存在 CPU 抖动，必须在单测中区分“功能/有界性/复杂度回归断言”与 `--release --enforce` 严格延迟红线，避免 CI 偶发抖动失败。

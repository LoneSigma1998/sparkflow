# 2027-01-01 M5 发布级压测、对抗安全/合规套件、双端打包演练与完整文档

Status: implemented

## Problem

M0–M4 已交付完整的 Sparkflow 全部核心功能（热路径主力启动器、DAG 工作流与多运行时隔离宿主、冷路径 Studio 与 AI 定制、Ed25519 签名商店、E2EE 对象同步、签名自动更新），但仍需要独立的发布级 9 场景性能/浸泡套件、全链路对抗渗透与协议合规套件、Plain Surface 黄金 UI 与无障碍契约套件、可重复执行的 macOS/Windows 安装包构建与签名演练流水线，以及面向终端用户和插件开发者的 v1.0 正式文档。

## Decision

Sparkflow 在工作区落库 4 个独立验证套件 crate、双端发布打包脚本与 4 份 v1.0 正式文档：

1. **9 场景发布级压测、浸泡与韧性套件（`tests/performance` + `tools/benchmark-runner`）**：
   - `tests/performance` 覆盖冷/热启动与 RCU 快照一致性、50,000 条 CJK+Latin+Emoji 混合索引与子序列模糊排序、`SparkflowKernel` 突发 intent 覆盖与有界缓存、100%/150%/200% 异构 DPI 几何不变量、CJK IME 组合态接入 `KeyboardReducer`/`SparkflowKernel`、100 插件同步握手并发扇出与 120ms 硬超时、真实 WASM trap/fuel 耗尽隔离与自愈、4 个独立 SQLite WAL 并发读写与 `AuditLog` 哈希链校验，以及多轮浸泡防泄漏回归；
   - `tools/benchmark-runner` 支持 `--suite all --json --enforce`，直接通过生产 `SearchEngine::with_plugin_workers` + `query_with_plugins` 压测插件扇出并按真实状态统计结果（Release 实测 5k p95 `1.72ms <= 5ms`、50k p95 `5.44ms <= 15ms`、切行 p95 `0.0013ms <= 8ms`）。
2. **对抗安全渗透与全协议合规套件（`tests/security` + `tests/conformance` + `crates/plugin-sdk`）**：
   - `tests/security` 交付 20 项全离线真实对抗测试，覆盖 WASM 沙箱与 macOS Seatbelt、Script 孙进程树清理与环境变量清洗、MCP SSRF/IMDS/敏感路径拦截、AI 5 阶段防跳跃与结构化密钥脱敏、Control Plane 单次令牌/会话轮换/审计篡改、Store+Signer+Alfred Importer 供应链与 zip-slip/symlink/zip-bomb、Updater 防降级/staging 篡改/空 `previous/` 安全回滚、E2EE Sync `.db`/WAL 魔数/损坏密文/Git 非法协议拦截；
   - `crates/plugin-sdk` 补齐 `ResourceQuota` WIT kebab-case 别名并拦截 0 配额，`protocols/plugin-wit/golden/manifest-v1.json` 与 `MAX_OUTPUT_BYTES = 262144` 对齐；
   - `tests/conformance` 交付 9 项合规测试，遍历全部 5 份规范协议的 `current/`、`conformance/`、`golden/` 夹具，使用真实生产类型（含 `sparkflow_plugin_sdk::parse_manifest_json` 与 `ControlPlaneRpcEnvelope::validate`）与 macOS/Windows AST 改写契约验证。
3. **Plain Surface 黄金 UI / 无障碍契约与双端发布打包演练（`tests/golden-ui` + `scripts/packaging/**` + `.github/workflows/release-dry-run.yml`）**：
   - `tests/golden-ui` 交付 8 项契约与 3 模式黄金快照测试，覆盖 38px 搜索框、18px 图标、聚焦隐藏 `⌘K`、18 原语完整度、3 模式零快捷键冲突、高对比度 Token 以及 VoiceOver/Windows UIA 角色、选中行索引与焦点路径；
   - `scripts/packaging/{macos/package-app.sh,windows/package-installer.ps1,verify-release-layout.mjs}` 先生成二进制 `checksums.sha256` 再由 `sparkflow-package-signer` 进行 Ed25519 干跑签名与校验，修复 Windows pre-release SemVer 的 `AppxManifest.xml` 归一化与跨平台 CLI 入口校验（含 6 项 Node 正负向与真实子进程退出码测试）；
   - `.github/workflows/release-dry-run.yml` 在真实 `macos-latest` 与 `windows-latest` 上编译发布二进制、执行双端干跑打包并以 `--require-signature` 校验产物与校验和。
4. **v1.0 开源主页与用户/开发者文档（`README.md` + `docs/{MIGRATION_FROM_ALFRED,PLUGIN_SDK_GUIDE,SECURITY_MODEL}.md`）**：
   - 更新 `README.md`（CI 徽章、快速开始、三层架构、仓库地图及 Apache-2.0 / `plugin-sdk` MIT 许可证说明），并交付 Alfred 5/6 迁移指南、K0/H1/E2/S3 插件 SDK 手册与权威安全隐私模型文档。

## Alternatives considered

- **仅依赖各 crate 内部单测而不建跨层独立测试套件**：单测无法覆盖跨模块供应链与并发浸泡链路，已否定。
- **把打包脚本写成仅打印日志的占位壳**：无法在真实 macOS/Windows GitHub Actions runner 发现二进制缺失、校验和错位或入口静默跳过问题，已否定。

## Consequences

- 工作区扩展至 33 个 Rust crate（零新增外部依赖，`cargo deny check` 100% 干净），`node tools/lint/run-all.mjs` 5/5 门禁、23 项 Node 治理/打包测试与 Studio Web 构建全部通过。
- 经 Gemini Carbon 两轮独立终审签发 **`GO for v1.0 GA`**（0 P0、0 P1）。
- 随后的实机狗食测试（dogfooding）将在 Release 构建下真实运行 `sparkflow-bar`、自建 WASM 与 Script/Alfred 插件、真实签名安装/扩权/回滚与 Studio 控制面闭环，形成面向用户的端到端 Alfred 对比体验报告。

# Sparkflow

[![CI](https://github.com/LoneSigma1998/sparkflow/actions/workflows/ci.yml/badge.svg)](https://github.com/LoneSigma1998/sparkflow/actions/workflows/ci.yml)

Sparkflow 是一个跨平台 macOS + Windows、本地优先、开源的 Workflow 运行时与主力启动器。它把 Alfred 式常驻检索与可视化 Workflow 组合到同一个可审计运行时中，主面板采用 **Plain Surface 素面双栏 UI**，热路径由 Rust Core 直接提供快照，目标是亚帧级唤起与稳定的首批渲染。

复杂编排、AI 定制、权限审查、商店和同步进入 Studio 冷路径。外部脚本、WASM、MCP 与特权辅助能力进入隔离的温路径，避免插件故障拖垮启动器。

## 核心特性

- **三层延迟与信任边界**：热路径负责唤起、搜索、排序和内置动作，温路径承载隔离扩展，冷路径承载 Studio、AI、商店与同步。热路径预算与进程边界见 [架构共识](docs/ARCHITECTURE.md)。
- **K0 / H1 / E2 / S3 插件分级**：内核原语、受信任宿主服务、外部扩展和 Studio 控制面分别拥有不同的执行边界。
- **Studio + AI 五阶段安全定制**：`Draft → TypeCheck → Permission Review → Dry-Run Simulated → Local Install`。本地安装要求用户确认权限差异。
- **Ed25519 可审计扩展商店**：包签名、依赖锁哈希、权限 Diff、Entitlement 检查、审计事件和回滚由 `sparkflow-core-store`、`sparkflow-core-audit` 与 `tools/package-signer` 协同完成。
- **对象级 E2EE 同步**：`Argon2id + HKDF-SHA256 + XChaCha20Poly1305` 加密 `SyncObject` 与 `EncryptedBlob`，剪贴板使用独立子密钥且默认关闭。
- **抗降级签名自动更新**：`sparkflow-core-updater` 校验 Ed25519 发布清单、SHA-256 工件摘要、撤销密钥和版本单调性，并保留健康探针回滚路径。
- **声明式原生 UI**：`ui.json` 只表达 18 个语义原语和受限 Token，禁止任意 CSS、HTML、DOM 或布局注入。视觉基线见 [design.md](design.md)。

详细安全边界、能力授权和同步黑名单见 [安全模型](docs/SECURITY_MODEL.md)。插件作者请从 [Plugin SDK Guide](docs/PLUGIN_SDK_GUIDE.md) 开始，Alfred 用户请阅读 [迁移指南](docs/MIGRATION_FROM_ALFRED.md)。

## 快速开始

仓库锁定 Rust 依赖版本，优先使用以下命令验证当前 checkout：

```bash
cargo test --workspace --locked
cargo build --release --workspace
```

运行热路径演示和基准：

```bash
cargo run --release -p sparkflow-bar -- --demo --measure-rss
cargo run --release -p sparkflow-benchmark-runner -- --enforce
```

生成一个 Ed25519 发布者密钥对。私钥由工具以 Unix `0600` 权限原子写入：

```bash
tmp="$(mktemp -d)"
cargo run --release -p sparkflow-package-signer -- \
  keygen "$tmp/publisher.private" "$tmp/publisher.public"
```

`tools/alfred-importer` 在当前仓库是 library target，没有 `cargo run` binary。用测试执行完整的隔离导入安全路径：

```bash
cargo test -p sparkflow-alfred-importer --locked
```

业务代码通过 `sparkflow_alfred_importer::AlfredImporter::import_path` 或 `import_bytes` 调用导入器，输出默认禁用的隔离草稿。完整流程见 [迁移指南](docs/MIGRATION_FROM_ALFRED.md)。

启动 Studio Web 开发服务器：

```bash
pnpm --dir apps/sparkflow-studio/web install --frozen-lockfile
pnpm --dir apps/sparkflow-studio/web dev
```

Studio 原生宿主通过 `SPARKFLOW_STUDIO_TOKEN` 接收一次性 32-byte hex 会话令牌，并通过 Unix Domain Socket 或 Windows Named Pipe 连接 Core。不要把令牌放在命令行参数中。

## 仓库结构

```text
apps/
├── sparkflow-bar/          # 热路径原生薄壳
├── sparkflow-helper/       # 热键、Snippet、选区与焦点辅助进程
├── sparkflow-wasm-host/    # Seatbelt / Job Object 隔离的 WASM 宿主
├── sparkflow-script-host/  # 进程外 Script Filter 宿主
└── sparkflow-studio/       # 按需销毁的 Studio 宿主与 Web UI
crates/
├── core-kernel/ core-ir/ core-workflow/ core-search/ core-index/
├── core-capability/ core-audit/ core-sync/ core-control-plane/
├── core-store/ core-updater/ core-ai-authoring/
├── core-protocol/ ui-protocol/ plugin-sdk/
├── wasm-runtime/ script-runtime/ mcp-runtime/
└── platform-macos/ platform-windows/
protocols/
├── workflow-schema/        # workflow.toml / core-ir
├── ui-schema/              # ui.json 语义原语与 Token
├── control-plane/          # Studio ↔ Core Protobuf
├── plugin-wit/             # WASM Component WIT
└── sync-schema/            # 对象级 E2EE 包络
tools/
├── alfred-importer/        # Alfred 包静态分析与隔离导入库
├── package-signer/         # Ed25519 签名、验证、Diff、索引
├── benchmark-runner/       # 热路径延迟和 UI 快照基准
└── fixture-generator/      # 混合语言基准数据
```

应用与 crate 的依赖方向保持 `apps/* → crates/* → protocols/*`。协议格式按 `current/`、`historical/`、`migration/`、`conformance/` 和 `golden/` 管理，不能覆盖已经提交的格式代际。

## 文档索引

- [Plain Surface UI 基线](design.md)
- [从 Alfred 5/6 迁移](docs/MIGRATION_FROM_ALFRED.md)
- [Plugin SDK Guide](docs/PLUGIN_SDK_GUIDE.md)
- [Security Model](docs/SECURITY_MODEL.md)
- [架构与产品共识](docs/ARCHITECTURE.md)
- [v1.0 完整版计划](docs/V1_FULL_PLAN.md)
- [工程与代理宪章](AGENTS.md)

## 许可证

工作区 Cargo manifest 当前声明 Apache-2.0；供第三方插件链接的 `crates/plugin-sdk` 单独采用 MIT 许可证。发布包、商店条款和第三方依赖的许可证以各自 manifest 与包元数据为准。

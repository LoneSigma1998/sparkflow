# 2027-01-01 M3 冷路径 Studio 画布、Protobuf 控制面与 AI 生成工作流闭环

Status: implemented

## Problem

M0–M2 完成了协议契约、热路径主力主面板、多运行时隔离宿主（WASM / Script / Alfred / 双向 MCP）并实现三端 CI 全绿，但 Sparkflow 仍需要按需启动且关窗即退出（RSS 归零）的可视化 Studio 控制面，以及受安全状态机约束的自然语言 AI 工作流生成与跨平台改写能力。

## Decision

M3 按 4 条严格隔离所有权的垂直切片全部落地，经 Gemini Carbon 三轮独立审计签发 `GO for M4`：

1. **`crates/core-ai-authoring`（AI 安全状态机、脱敏与跨平台改写）**：实现不可绕过的 5 阶段安全状态机（`Draft -> TypeCheck -> PermissionReview -> Simulated -> LocalInstall`，草稿变更自动回退至 `Draft` 并绑定规范化哈希）、BYOK/Ollama 配置校验（强制 HTTPS、SSRF/私网/CGNAT/畸形 IPv4 拦截、响应体积与超时上限）、结构化机密脱敏器（`sanitizer.rs`，覆盖带引号 TOML/JSON、CLI 参数、JWT、现代前缀与 URL 凭据并保留 `token_count`）、强类型 `core-ir`/`ui-protocol` 序列化、AST 级 macOS↔Windows 跨平台改写及 `ResourceScope::exact` 校验（17 项单测全绿）。
2. **`crates/core-control-plane`（版本化 Protobuf 控制面服务端/客户端）**：实现无任何 localhost TCP/HTTP 端口的 `control-plane.proto` 硬化 UDS（`0700`/`0600`/`geteuid()`/活跃 socket 防覆盖）与跨平台泛型帧传输；强制一次性 `SessionToken` + 可轮换常量时间 256-bit `session_id` + 帧首字节后才启用的防 slowloris 截止时间；内置有状态 `CoreAiAuthoringService`（上限 64 草稿，拒绝伪造 `stage` 与未批准安装）、有界并发执行（`MAX_CONCURRENT_EXECUTIONS = 16`）、`CancelToken` 会话校验、真实 `CapabilityBroker::list_grants()`、`studio.close`、完整 24 个规范 snake_case RPC 路由与哈希链 `AuditLog`（9 项跨平台与 UDS 测试全绿）。
3. **`apps/sparkflow-studio`（Rust 冷路径宿主）**：按需进程启动，通过环境变量读取并立即清除一次性 `SessionToken`（严禁 CLI argv 传明文 token）；实现严格 24 方法白名单 `FrontendBridge`（省略/`null` 参数规范化为 `{}`）、短 TTL 会话轮换、保留并校验 `index.html` 的跨平台路径防穿越 `AssetLoader` 与兼容 WebView 的严苛 CSP，以及真实二进制对真实 `ControlPlaneServer` 的 `--headless-smoke` 与关窗退出（退出码 0、OS PID 彻底消失、RSS 归零）端到端集成测试（21 项单元与集成测试全绿）。
4. **`apps/sparkflow-studio/web`（Plain Surface 前端控制面）**：基于 React 19 + TypeScript + Vite + `@xyflow/react` + 按需加载 Monaco 交付 5 大视图（DAG 画布与单步追踪、AI 5 阶段工坊含 Permission Diff/跨平台改写/显式安装批准、`ui.json` 18 原语实时预览与注入拦截、权限/热键冲突/哈希链审计中心含 Kill Switch、Token-only 主题编辑器）；全部 24 个 RPC 与 `ThemeTokens`/`core-ir` 种子 1:1 对齐后端；首屏 JS 预加载 gzip 合计 `143.9 KiB <= 250 KiB`（零 Monaco 首屏预加载、零外部 CDN），19 项 Vitest 测试与 `pnpm@11` 锁文件全量纳入 CI（`L1 / studio-web`）。

## Alternatives considered

- **在 `sparkflow-bar` 主进程常驻 WebView**：会破坏热路径 40–70 MB 常驻 RSS 预算，已否定；坚持冷路径独立进程关窗即退出。
- **通过 `localhost:<port>` HTTP 控制面通信**：暴露本机跨站与 DNS 重绑定攻击面，已否定；坚持版本化 Protobuf UDS/Named Pipe + 一次性 `SessionToken`。

## Consequences

- Sparkflow 已具备完整的可视化工作流编排、单步追踪、自然语言 AI 定制、18 原语实时预览、权限与审计控制中心，同时严守热路径极速低内存与冷路径关窗 0 MB 边界。
- 前端依赖与产物受 `pnpm-lock.yaml`、`check-bundle-budget.mjs` 与 `tools/lint/file-size.json` 共同约束，后续 M4 商店/冲突可视化页面直接复用现有 Studio 架构与 24+ RPC 控制面。
- 验证通过全工作区 26 个 Rust crate `cargo deny check`、`cargo fmt`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace --locked`、5 项治理门禁、19 项 Studio Web Vitest 测试、生产构建体积门禁及 Kettu 浏览器实机视觉审查。

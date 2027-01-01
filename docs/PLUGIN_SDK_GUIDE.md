# Sparkflow Plugin SDK Guide

本文是 Workflow 与插件开发者的权威入口。扩展不得直接读写 Core SQLite、改变 Frecency、绘制主面板或取得 Keychain/DPAPI 原始句柄。先选择正确的分级，再选择对应的运行时。

## 二维插件分级模型

| 级别 | 逻辑角色 | 典型内容 | 运行边界 |
| --- | --- | --- | --- |
| **K0** | 核心内置 | IR 解析、调度、取消、热键租约仲裁、Capability Broker、`ui.json` 协议、安装/更新/回滚 | 与 `sparkflow-bar` 同进程，受热路径规则约束 |
| **H1** | 受信任宿主服务 | 应用和文件发现、剪贴板采集、Snippet 展开、系统自动化辅助 | 由官方宿主和 `sparkflow-helper` 管理，使用受限管理接口 |
| **E2** | 外部可扩展业务 | Workflow、WASM、Script Filter、MCP、主题 Token、搜索 Provider | 进程外运行，独立配额、超时、取消和审计 |
| **S3** | 控制面应用 | Studio、AI 定制、商店、发布和权限审查 | 冷路径 WebView，通过版本化 Protobuf 控制面访问 Core |

逻辑级别与执行方式正交。商店包通常属于 E2，运行在 `sparkflow-wasm-host` 或 `sparkflow-script-host`。Studio 属于 S3，不能当作普通插件绕过控制面。

## 1. 声明式 Workflow 和 `ui.json`

### `workflow.toml` / `core-ir`

Workflow 的逻辑文件由 `crates/core-ir` 解析，规范文件是 `protocols/workflow-schema/current/workflow.schema.json`。画布坐标放在独立的 `layout.json`，不要把坐标混入 Workflow 逻辑或签名哈希。

最小结构如下：

```toml
schema_version = 1
id = "daily-backup"
name = "Daily backup"
signer = "sparkflow.example"
dependencies_lock_hash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
entrypoints = ["start"]
policy_version = "v1"

[[nodes]]
id = "start"
type = "input"
effect = "pure"

[[nodes]]
id = "write"
type = "action"
effect = "reversible"
capabilities = ["filesystem.write"]
config = { path = "~/Backups/sparkflow" }

[[edges]]
from = "start"
to = "write"
```

不要手工拼接 TOML 或 JSON。通过类型化结构序列化，再用 `core-ir::parse_files` 校验。未知字段按协议策略失败关闭。

### `ui.json` 的 18 个语义原语

`ui.json` 只表达语义和 Token，不表达自由布局。当前固定原语为：

- **Core 10**：`search_field`、`list`、`list_item`、`status_dot`、`action_card`、`code_block`、`resource_list`、`risk_badge`、`button`、`keyboard_hint`
- **Extended 8**：`metric`、`media_preview`、`chip`、`form`、`field`、`progress`、`stream`、`notice`

主题只能使用颜色、字体、圆角、间距和密度 Token。不能注入 CSS、HTML、DOM、任意网格或平台专属布局。每个节点必须有非空 `accessibility_label`，未知原语会被归一化为可访问的 `notice` fallback。规范文件是 `protocols/ui-schema/current/ui.schema.json`，Rust 类型和安全校验在 `crates/ui-protocol`。

## 2. 隔离 WASM 插件

官方 Rust SDK crate 是 `sparkflow-plugin-sdk`，接口镜像 `protocols/plugin-wit/current/plugin.wit` 的 `world plugin`。WIT 导出 `manifest`、`search`、`execute`，宿主导入 `emit`、`check-capability` 和 `remaining-quota`。

插件 manifest 至少声明 `id`、`version`、`signer`、capabilities 和 quota：

```json
{
  "id": "example.search",
  "version": "1.0.0",
  "signer": "sparkflow.example",
  "capabilities": [
    {"name":"filesystem.read","parameters":[["root","workspace-root"]],"sensitive":false}
  ],
  "quota": {
    "max-memory-bytes": 67108864,
    "max-fuel": 2000000,
    "max-output-bytes": 262144,
    "max-duration-ms": 120,
    "max-concurrent-requests": 2
  }
}
```

SDK admission 上限是 64 MiB memory、50,000,000 fuel、256 KiB output、120 ms wall-clock、32 个并发请求。运行时可以施加更严格的默认值，当前 `wasm-runtime` 默认 fuel 为 2,000,000。宿主硬约束包括：

- WASM 只在独立 `sparkflow-wasm-host` 进程执行，不能加载进 `sparkflow-bar`。
- macOS 使用 Seatbelt，Windows 使用 Job Object。
- 单次查询硬超时 120 ms。超时必须取消当前请求，更新的 query sequence 会淘汰旧结果。
- fuel、memory、output、并发数、句柄和帧大小都受限。宿主 IPC 使用私有 UDS 与一次性 `SessionToken`。
- 插件只能返回结构化搜索结果和动作描述，不能绘制主面板或直接访问 SQLite。

## 3. Script Filter 插件

Script Filter 通过 `sparkflow-script-host` 进程外运行，使用 Stdio JSON-RPC 和 Alfred 兼容解析器。解析器接受 Alfred v1/v2 常用字段：顶层 `items`、`rerun`、`variables`、`skipknowledge`、`cache`，以及 item 的 `uid`、`title`、`subtitle`、`arg`、`autocomplete`、`valid`、`match`、`type`、`icon`、`mods`、`text`、`quicklookurl`、`variables`。

- `arg` 可以是字符串或字符串数组。
- 默认输入上限 1 MiB，结果最多 1,024 个 item。
- `rerun` 范围 0.1–5 秒，`cache.seconds` 范围 0–31,536,000 秒。
- 脚本初始状态为 quarantine。只有显式允许后才可执行。
- 超时、超长输出、非法 JSON 和宿主崩溃只影响该扩展结果。

脚本不应承担热路径首帧工作。常用检索请改成声明式 Workflow 或驻留 WASM Worker，让 Core 先返回本地结果，再异步追加扩展结果。

## 4. 本地 MCP Server

`crates/mcp-runtime` 提供严格 JSON-RPC 2.0 类型和 Stdio transport。当前 MCP 协议版本是 `2025-06-18`，支持的方法名为：

- `initialize`
- `notifications/initialized`
- `tools/list`
- `tools/call`
- `ping`

本地 Server 只发布显式注册的 Workflow。每个 `PublishedWorkflow` 必须绑定 `workflow_hash`、`dependency_lock_hash`、`signer` 和 `policy_version`，敏感能力默认禁止暴露。Client 侧使用工具 allowlist、出站策略、重定向关闭、IP 解析校验、速率限制和 256 KiB frame/result 上限。远程端点只允许显式策略批准的 HTTPS，SSRF、私网、loopback、link-local 和 IMDS 地址默认拒绝。

## 5. 包签名和静态索引

`tools/package-signer` 的 binary package 名是 `sparkflow-package-signer`。每个包需要 `manifest.json`、`workflow.toml` 和依赖锁文件。签名时工具计算 canonical workflow hash、dependency lock hash 和 artifact SHA-256，输出 Ed25519 `SignedPackageEnvelope`。envelope 必须写在包目录之外。

```bash
# 生成密钥，Unix 私钥文件权限为 0600
cargo run --release -p sparkflow-package-signer -- \
  keygen publisher.private publisher.public

# 签名与验证
cargo run --release -p sparkflow-package-signer -- \
  sign PACKAGE publisher.private publisher-key package.envelope.json
cargo run --release -p sparkflow-package-signer -- \
  verify package.envelope.json PACKAGE publisher.public

# 比较旧包和新包的权限变化，结果输出 JSON
cargo run --release -p sparkflow-package-signer -- \
  diff old.envelope.json new.envelope.json

# 为多个已签名包生成 Ed25519 静态索引
cargo run --release -p sparkflow-package-signer -- \
  build-index index.json publisher.private publisher-key package-a.json package-b.json
```

CLI positional 形式分别是 `keygen PRIVATE PUBLIC`、`sign PACKAGE PRIVATE KEY_ID OUTPUT`、`verify ENVELOPE PACKAGE PUBLIC`、`diff OLD NEW` 和 `build-index OUTPUT PRIVATE KEY_ID PACKAGE...`。`keygen` 使用原子写入，私钥不会以默认可读权限落盘。

### 扩权 Diff 的重审机制

升级前，`sparkflow-core-store` 比较新旧 manifest 的 capability、资源范围和 effect class，生成 `PermissionEscalationDiff`。如果升级扩权，安装路径会阻塞，直到用户提交与新包绑定的重新批准。签名、Entitlement/License、Capability 和当前 Policy 分别验证。版本号变大、签名有效或已购买 License，都不能替代扩权确认。

## 6. 发布前自检

```bash
cargo test -p sparkflow-plugin-sdk --locked
cargo test -p sparkflow-wasm-host --locked
cargo test -p sparkflow-script-host --locked
cargo test -p sparkflow-mcp-runtime --locked
cargo run --release -p sparkflow-package-signer -- diff old.envelope.json new.envelope.json
```

同时检查 `protocols/*/conformance` 和 `golden` 文件，确认生产类型反序列化、未知字段失败关闭、配额和能力声明与实现一致。

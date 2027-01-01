# Sparkflow Security Model

本文面向安全审计员、企业部署者和个人用户。它描述当前仓库的信任边界、能力授权、持久化和同步防护。安全结论以代码、协议和测试为准，不能把签名、购买权益或 UI 文案当作系统权限。

## 1. 三层进程与崩溃域隔离

### 热路径：`sparkflow-bar` + Core

`sparkflow-bar` 链接 Rust Core，同进程内不做 IPC。UI 线程只读取不可变 `Arc<RenderSnapshot>`，通过 RCU 交换获得新快照。UI 线程禁止触碰 SQLite、磁盘阻塞 IO、网络、脚本或 WASM。热路径只负责唤起、输入、搜索、排序、选中项移动和内置动作，首帧预算由 [架构共识](ARCHITECTURE.md) 维护。

### 温路径：隔离运行时

WASM、Script Filter、特权辅助和本地 MCP 在独立崩溃域运行：

- `sparkflow-wasm-host` 在 macOS Seatbelt、Windows Job Object 下执行 Component WASM。宿主使用 fuel、memory、output、并发、句柄和 120 ms 查询硬超时。
- `sparkflow-script-host` 运行 Stdio JSON-RPC 和 Alfred Script Filter 兼容层。脚本崩溃、超时或输出超限只丢弃该扩展结果。
- `sparkflow-helper` 承载全局热键、Snippet 展开、跨应用选区和焦点快照。它的崩溃不能带走主面板。
- 本地 MCP 使用受限 transport、工具 allowlist、出站策略、帧大小和速率限制，并由 Capability Broker 审计工具调用。

### 冷路径：Studio

`sparkflow-studio` 按需启动 WebView，关闭窗口后退出 Studio 进程，使应用自身常驻 RSS 回到 0 MB。Studio 只通过 `protocols/control-plane/current/control-plane.proto` 定义的版本化 Protobuf 控制面访问 Core，底层是 Unix Domain Socket 或 Windows Named Pipe。每次启动使用 32-byte、一次性 `SessionToken`，令牌不接受 clone、序列化或命令行传入。系统不开放未经认证的 localhost HTTP 控制端口。

## 2. 四权分离与副作用确认

四种权力始终独立：

`Signature != Capability != Entitlement/License != Policy`

- **Signature** 证明包或发布清单由受信发布者签署。
- **Capability** 描述一次操作需要的系统能力和参数。
- **Entitlement/License** 表示购买或授权权益。
- **Policy** 表示当前设备、用户、工作区和安全策略是否允许执行。

商店包不能用签名或购买权益自动买到文件、网络、Keychain 或系统自动化权限。Capability Broker 在安装、运行时确认和 MCP 调用处重复检查这些维度。

### 四级副作用

Workflow 和插件效果使用以下固定枚举：

| effect class | 语义 | 默认处理 |
| --- | --- | --- |
| `pure` | 只计算或读取已授权快照 | 可在策略允许时自动执行 |
| `reversible` | 可直接撤销的单目标操作 | 需要目标范围检查，敏感或跨边界场景仍确认 |
| `compensable` | 通过补偿动作恢复的写入 | 进入确认并记录补偿信息 |
| `irreversible` | 网络写入、发布、支付、数据外传等不可逆动作 | 必须显式运行时确认 |

批量操作、敏感数据、跨边界写入和所有 `irreversible` 动作都不能通过静默默认值放行。

### 加密绑定范围授权

Grant 必须绑定完整的 `(workflow_hash, dependency_lock_hash, signer, capability, capability_params, normalized_resource_scope, policy_version)`。`AllowOnce`、`SessionTtl` 和 `ScopedTrust` 都不能隐含通配符。路径范围拒绝 `..`、`.`、驱动器前缀、NUL 和 wildcard。KillSwitch 清除所有活动 grant，不只切换一个布尔开关。

## 3. 本地持久化与审计

Core 使用四个相互独立的 SQLite WAL 数据库，每库由单一 schema owner 管理：

- `catalog.sqlite`：应用、Workflow、Snippet 和目录元数据
- `files.sqlite`：文件索引与搜索数据
- `clipboard.sqlite`：append-only 剪贴板历史及敏感/同步标记
- `audit.sqlite`：审计事件和链锚点

每库启用 `journal_mode=WAL`、`foreign_keys=ON`，并使用有界 writer/reader 队列。单库 page cache 为 512 KiB，四库总 page cache 预算受 8 MiB 守卫约束。原始 SQLite 文件、WAL、SHM、运行时缓存和设备专属路径索引不属于同步对象。

`core-audit::AuditLog` 以 `prev_hash` 和 `entry_hash` 组成 append-only 哈希链，校验连续 row id 和受保护的尾部锚点。可选 `SealHook` 用 Keychain/DPAPI 侧的 HMAC 保护尾部。链校验失败时停止继续追加，避免把截断后的日志当作新起点。

审计写入先经过结构化 Redactor。密码、passphrase、secret、API key、authorization、cookie、private key、recovery key、credential、mnemonic、clipboard raw、JWT 和常见 prefixed token 只保留脱敏后的结构化摘要，不把原文写进审计日志。

## 4. 对象级 E2EE 同步

Git、WebDAV 和 S3 只是“不可信传输层”。同步对象是 `SyncObject`、`EncryptedBlob`、`Manifest`、`VersionVector` 和 `DeviceKeyEnvelope`，不能上传或合并 SQLite 文件。

### 密钥和包络

1. 用户恢复口令用带盐 Argon2id 派生根密钥。当前参数为 memory `19 × 1024 KiB`、iterations `2`、lanes `1`、输出 32 bytes。
2. HKDF-SHA256 从根密钥派生对象子密钥。
3. XChaCha20Poly1305 使用 24-byte nonce 加密对象，AAD 覆盖 `object_id`、`object_type`、`format`、`version_vector`、`key_id` 和 `algorithm`。
4. `SyncObjectKind` 由闭合枚举控制，包括 `workflow`、`workflow_layout`、`snippet`、`ui_theme`、`settings` 和 `clipboard_entry`。剪贴板使用 `sparkflow/clipboard-subkey/v1` 独立上下文，`clipboard_enabled=false` 时拒绝派生子密钥。
5. 并发编辑用 `VersionVector` 检测。非支配向量进入三方合并或生成 `Conflict`，不会用单一版本号静默覆盖。

### 永不上传的内容

同步层拒绝 `.db`、`.sqlite`、`.wal`、`.shm`、`.pem`、`.key`、`.env`，以及 `-wal`、`-shm`、`-journal` 伴随文件。它还检查 SQLite `SQLite format 3` 魔数和其他数据库魔数，并过滤 Keychain/DPAPI 句柄、API key、secret、JWT、凭据和未授权剪贴板内容。

远端端点默认只接受 HTTPS，默认响应上限 8 MiB，硬上限 64 MiB，默认超时 30 秒，硬上限 120 秒。凭据 URL、localhost、私网、loopback、link-local、IPv4-mapped IPv6 和 `169.254.169.254` IMDS 地址都被拒绝。MCP 出站策略另外要求工具 allowlist、关闭重定向和显式 loopback opt-in。

## 5. Ed25519 抗降级自动更新

`sparkflow-core-updater` 只接受 Ed25519 签名的 `SignedReleaseManifest`。验证包括：

- 信任存储中的发布公钥和撤销 key id/public key
- manifest 签名和 SHA-256 artifact 摘要
- 稳定频道的预发布策略
- 候选版本必须严格高于当前版本，等于或更低都视为 downgrade
- staging → current → previous 的原子切换和 health-probe 回滚

更新失败或健康探针失败时恢复上一个已验证版本。签名验证失败、摘要不匹配、密钥撤销和降级候选都不会覆盖当前版本。

## 6. 审计员检查表

- [ ] `sparkflow-bar` UI 线程没有 SQLite、网络、脚本或 WASM 调用。
- [ ] WASM、Script Filter、Helper 和 MCP 运行在独立崩溃域，并有硬超时和输出配额。
- [ ] Studio 连接使用版本化 Protobuf、UDS/Named Pipe 和一次性令牌，没有 localhost HTTP 控制端口。
- [ ] 每个 grant 都绑定 Workflow 哈希、依赖锁、签名者、能力参数、资源范围和策略版本。
- [ ] 四库 WAL、`AuditLog` 哈希链、尾部锚点和结构化脱敏均通过测试。
- [ ] 同步只处理对象包络，剪贴板默认关闭，数据库/WAL/SHM 和 IMDS 地址被拒绝。
- [ ] 更新器拒绝降级、撤销密钥、摘要不匹配，并能通过健康探针回滚。

协议和实现入口：`crates/core-capability`、`crates/core-audit`、`crates/core-index`、`crates/core-sync`、`crates/core-updater`、`crates/mcp-runtime`、`apps/sparkflow-wasm-host`、`apps/sparkflow-script-host` 与 `protocols/*/current/`。

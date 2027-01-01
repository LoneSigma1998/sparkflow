# 2027-01-01 M4 可审计签名生态商店、E2EE 多端同步传输与签名自动更新

Status: implemented

## Problem

M0–M3 已交付热路径主力启动器、多运行时隔离宿主、冷路径 Studio 与 AI 定制状态机，但 Sparkflow 仍需要可审计的签名扩展商店与扩权重审防线、面向 Git/WebDAV/S3 的 E2EE 同步传输与冲突可视化解决能力，以及抗降级且可自动回滚的双端签名自动更新器。

## Decision

Sparkflow 按四权分离（`Signature != Capability != Entitlement != Policy`）、对象级 E2EE 同步与默认禁网测试纪律落地以下 5 个已验证模块：

1. **Ed25519 签名工具与可审计扩展商店（`tools/package-signer` + `crates/core-store`）**：
   - `tools/package-signer` 复用 `sparkflow-core-store` 契约结构，提供 `keygen`（Unix `OpenOptionsExt::mode(0o600)` 原子落盘私钥）、`sign`（强制校验 canonical `workflow.toml` 与依赖锁并打包确定性 payload）、`verify`、`diff` 与 `build-index`（静态索引验签）；
   - `crates/core-store` 强制 `ed25519-dalek` `verify_strict` 与无条件 `artifact_sha256` 摘要核验、密钥吊销拦截、重复安装阻断（`AlreadyInstalled`）、严格 SemVer 单调升级与历史快照不可变保护、**升级扩权 Diff 阻断与显式重审**（`PrivilegeEscalationRequiresReapproval`）、独立 License/Entitlement 钩子、原子一键回滚及 fail-closed `AuditLog` 记录。
2. **E2EE 对象级多端同步传输与冲突恢复（`crates/core-sync`）**：
   - 在 `Argon2id + HKDF + XChaCha20Poly1305 + VersionVector` 对象加密之上实现 `GitSyncTransport`（白名单仅允许策略校验后的 `https://` 或本地目录，禁用 SCP/`ext::`/UNC SMB，设置 `GIT_TERMINAL_PROMPT=0` 与 `-c protocol.allow=never`，push 失败自动回滚本地提交防分叉）、`WebDavSyncTransport<H>`（ETag/`If-Match`/412 冲突）与 `S3SyncTransport<H>`（含尾斜杠与非 443 端口的 AWS SigV4 签名）；
   - 统一 `RemoteEndpointPolicy` 拦截私网/IMDS/IPv4-mapped IPv6/尾随点/非标准数字主机 SSRF，黑名单严格拒绝 `.db`/`.sqlite`/`-wal`/`-shm`/`-journal`/密钥文件与 SQLite/WAL 魔数；提供有界 `OfflineQueue`、按 `object_id` 去重的持久化 `ConflictRecord` 与 3-way 解决（`KeepLocal | KeepRemote | ManualMerge`），确保损坏密文或断网绝不覆盖本地最后有效版本。
3. **签名自动更新与健康探针回滚（`crates/core-updater`）**：
   - 实施 Ed25519 发布清单验签、一致的 `SemVer` `Eq`/`Ord` 反降级校验、`stable | beta` 通道隔离（Stable 拒绝 pre-release）、SHA-256 与体积上限校验、`staging -> current` 切换前二次摘要复验；
   - 启动 `HealthProbe` 失败时自动原子回滚到 `previous/`，无有效历史版本时拒绝回滚且绝不破坏 `current/`，并支持通过 `UpdateManager::with_audit_log` 共享 `Arc<AuditLog>`（含 `LinuxArm64` 目标平台）。
4. **Control Plane 12 个 M4 RPC 与 Studio 桥接（`crates/core-control-plane` + `apps/sparkflow-studio`）**：
   - 接入 `store.{list_sources,search,preview_upgrade,install,rollback}`、`sync.{status,list_conflicts,resolve_conflict,trigger_sync}` 与 `updater.{check,stage_and_apply,rollback}` 共 12 个版本化 RPC（Studio `FrontendBridge` 白名单 36 项精确对齐）；
   - 支持未安装扩展的 fresh-install 预览、`store.install` 预览哈希防 TOCTOU 绑定（`409 reapproval_hash_mismatch`）、`updater.check` 双通道路由、Store/Sync/Updater 共享单条 `AuditLog` 哈希链以及 `OwnedTempDir`（Unix `0700`）自动清理。
5. **Plain Surface 商店、冲突与更新视图（`apps/sparkflow-studio/web`）**：
   - 新增 `ExtensionsStoreView`（Ed25519 徽章、扩权 Diff 警示卡、预览哈希重审绑定与回滚）与 `SyncAndUpdatesView`（E2EE 状态、3-way `BASE/LOCAL/REMOTE` 冲突解决器与签名更新/自动回滚告警），27 项 Vitest 全绿，首屏预加载 JS gzip 为 `149.5 KiB <= 250 KiB`。

## Alternatives considered

- **允许扩展升级静默沿用旧版本授权**：攻击者可通过低权限 v1 获得信任后在 v2 静默扩权窃取剪贴板或执行网络外泄，违背安全模型，已否定。
- **使用裸 SQLite 文件同步替代对象级 E2EE 同步**：在多设备并发与 WAL 锁下极易损坏数据库，已否定。

## Consequences

- `ed25519-dalek 2.2` 引入 11 个纯密码学传递依赖，已通过全目标 `cargo deny check`（零 advisory、零许可证冲突、零重复版本告警）。
- 全仓 29 个 Rust crate、`node tools/lint/run-all.mjs` 与 Studio Web 构建/测试全部通过，并经 Gemini Carbon 两轮独立安全与契约审计签发 `GO for M5`。
- 剩余 M5 收尾阶段将在此基础上补齐 9 场景压测/浸泡套件、独立对抗安全与合规套件、安装包与发布演练流水线、用户与插件文档，以及最终全流程实机插件开发体验验证。

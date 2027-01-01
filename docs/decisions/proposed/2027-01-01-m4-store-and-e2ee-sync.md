# 2027-01-01 M4 可审计签名生态商店、E2EE 多端同步传输与签名自动更新

Status: proposed

## Problem

M0–M3 已交付完整的热路径主力启动器、多运行时隔离宿主、冷路径 Studio 与 AI 定制状态机，并在 macOS / Windows / Ubuntu / Studio Web 四路 GitHub Actions CI 全绿；但 Sparkflow 尚未具备可审计的签名扩展商店与扩权重审防线、面向 Git/WebDAV/S3 的 E2EE 同步传输与冲突可视化解决能力，以及抗降级可自动回滚的双端签名自动更新器。

## Proposal

按 4 条严格无重叠文件所有权的并行垂直切片交付 M4（全部遵循 `AGENTS.md` 四权分离 `Signature != Capability != Entitlement != Policy`、对象级 E2EE 同步红线、测试默认禁网与三端 CI 零告警纪律）：

1. **`tools/package-signer` + `crates/core-store`（Ed25519 签名工具与可审计扩展商店）**：
   - `tools/package-signer`：提供 Ed25519 密钥对生成、确定性包签名（绑定 canonical workflow hash + dependency lock hash + 能力/资源声明 + 版本）、验签、版本间权限 Diff 计算与静态源 `index.json` 生成 CLI/库；
   - `crates/core-store`：支持官方源与自定义 Git/静态源解析（强制 HTTPS / SSRF 拦截，测试离线）、强制 Ed25519 验签、**升级扩权阻断**（v1 -> v2 若新增能力、扩大资源作用域或提高 `EffectClass` 必须拒绝静默升级并要求显式用户重审）、原子化版本安装与**一键回滚**、独立 License/Entitlement 校验钩子，以及全量 `AuditLog` 记录。
2. **`crates/core-sync`（Git / WebDAV / S3 传输适配器与离线冲突恢复）**：
   - 在现有 `Argon2id + HKDF + XChaCha20Poly1305 + VersionVector` 对象级加密基础上，补齐可插拔的 **Git（本地/远端对象仓库）、WebDAV、S3 兼容** 传输适配器与离线重试队列；
   - 强化传输安全（HTTPS 强制、私网/IMDS SSRF 拦截、零裸 SQLite/WAL 同步、剪贴板独立子密钥默认关闭）；
   - 实现结构化冲突存储、3-way 对象 Diff 预览与显式冲突解决（`keep_local | keep_remote | manual_merge`），确保任何网络中断或密文损坏绝不覆盖本地最后已验证有效版本。
3. **`crates/core-updater`（双端签名自动更新与健康探针回滚）**：
   - Ed25519 签名发布清单校验、单调 SemVer 防降级校验、`stable | beta` 频道策略与 SHA-256 安装包摘要校验；
   - 分阶段原子切换（stage -> verify -> swap -> startup health probe），启动健康检查失败时自动回滚至上一已验证版本并全量写入 `AuditLog`。
4. **`apps/sparkflow-studio/web`（Plain Surface 扩展商店、E2EE 冲突 Diff 与更新管理视图）**：
   - 在 Studio 素面导航中新增 **Extensions Store**（官方/自定义源检索、Ed25519 签名徽章、**升级扩权 Diff 警示卡**、安装/升级/一键回滚、License 状态展示）与 **Sync & Updates**（Git/WebDAV/S3 同步状态、3-way 冲突对比与 `Keep Local / Keep Remote / Save Merged` 解决器、签名更新检查与回滚）；
   - 严格保持首屏预加载 JS gzip `<= 250 KiB`、零外部 CDN 与完整 Vitest 正负向测试，并在合入后把 `store.*` / `sync.*` / `updater.*` RPC 接入 `core-control-plane` 与 `sparkflow-studio` 白名单。

## Alternatives considered

- **允许扩展升级静默沿用旧版本授权**：攻击者可通过低权限 v1 获得信任后在 v2 静默扩权窃取剪贴板或执行网络外泄，违背安全模型，已否定。
- **使用裸 SQLite 文件同步替代对象级 E2EE 同步**：在多设备并发与 WAL 锁下极易损坏数据库，已否定。

## Acceptance criteria

1. `tools/package-signer` 与 `crates/core-store` 完整跑通 Ed25519 签名/验签、篡改拒绝、扩权升级拦截、重审放行、一键回滚与四权分离测试。
2. `crates/core-sync` 跑通 Git / WebDAV / S3 离线适配器测试（含真实本地 bare Git 仓库往返）、SSRF 阻断、冲突生成与 3-way 解决、断网/损坏密文不覆盖本地有效版本。
3. `crates/core-updater` 跑通 Ed25519 清单验签、防降级拒绝、SHA-256 校验、原子切换与健康检查失败自动回滚。
4. `apps/sparkflow-studio/web` 完整交付商店与同步冲突 Diff 视图并通过 Vitest、构建与 `<= 250 KiB` 体积门禁；`core-control-plane` 与 `sparkflow-studio` 对接全部 M4 RPC。
5. 全仓 `cargo deny check`、`cargo fmt`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace --locked`、`node tools/lint/run-all.mjs`、Studio Web 测试及 4 路 GitHub Actions CI 全绿，并经 Gemini Carbon 审计签发 `GO for M5`。

## Consequences

- M4 完成后，Sparkflow 具备完整的可审计签名生态、多端 E2EE 对象同步与抗降级签名自动更新能力，为 M5 全面压测、渗透与 v1.0 GA 实机体验收尾做好准备。

## Risks

- 引入 `ed25519-dalek` 需确保不产生新的 `cargo deny` advisory、许可证冲突或未记录传递重复版本，并在入仓前立刻跑通 `cargo deny check`。

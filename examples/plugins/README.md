# Sparkflow Starter Plugins

本目录提供 5 个开箱即用的离线主力插件，覆盖完整 **Alfred Script Filter v2**（`mods` / `text` / `quicklookurl` / `autocomplete` / `variables`）、声明式 Workflow 包以及真实可在 `sparkflow-wasm-runtime` / `sparkflow-wasm-host` 隔离沙盒执行的 **WASM 二进制插件**。完整扩展协议与隔离约束见 [PLUGIN_SDK_GUIDE.md](../../docs/PLUGIN_SDK_GUIDE.md)。

## 插件清单与本机实测耗时

所有插件均严格零外部依赖、零网络请求、在 120ms 温路径硬超时配额内完成（macOS Apple Silicon 本机热态中位耗时实测）：

| 目录 | 插件 ID | 运行时类型 | 触发词 | 实测耗时（中位数） | 核心能力与 Alfred v2 / WASM 特性 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| [git-quick-status/](git-quick-status/) | `starter.git-status` | Alfred Script Filter v2 (`python3`) | `gs` | ~22 ms | 分支/追踪状态、变更统计、最近提交；跨平台兼容 macOS Seatbelt / Linux `RLIMIT_FSIZE=0` / Windows Low-IL 只读沙箱；支持 `⌘Enter` 复制 40 位完整 SHA、`⌥Enter` 复制分支名、`⌃Enter` 复制提交标题/路径、`text.copy` 与 `autocomplete` |
| [timestamp-converter/](timestamp-converter/) | `starter.timestamp` | Alfred Script Filter v2 (`python3`) | `ts` | ~18.4 ms | Unix 秒/毫秒/微秒 与 ISO-8601 UTC/本地时区互转；支持 `⌘Enter` 复制 ISO-8601 UTC、`⌥Enter` 复制 Unix 毫秒、`⌃Enter` 复制 Unix 秒、`text.copy` 与 `autocomplete` |
| [uuid-generator/](uuid-generator/) | `starter.uuid-generator` | 声明式 Workflow (`workflow.toml` + `manifest.json` + `dependency.lock` + `run.py`) | `uuid` | ~22.7 ms | RFC 4122 UUID v4、12 位 base36 短 ID、SHA-256 摘要；可直接通过 `sparkflow-package-signer` 进行 Ed25519 签名与验签 |
| [smart-dev-tools/](smart-dev-tools/) | `starter.dev-tools` | 旗舰 Alfred Script Filter v2 (`python3`) | `dev` | ~19.9–21.3 ms | `b64`（编解码自动识别）、`url`（RFC 3986 编解码与 Query 解析）、`jwt`（纯离线解析 + 过期标注 + 签名脱敏）、`json`（校验/格式化/压缩/转义）、`color`（Hex/RGB/HSL 互转 + WCAG 对比度）；空参提供 5 项 `Tab` `autocomplete` 快捷菜单，完整填充 `mods`（`cmd`/`alt`/`ctrl`）、`text`、`quicklookurl` 与 `variables` |
| [wasm-unit-converter/](wasm-unit-converter/) | `starter.wasm-unit-converter` | 隔离 WASM (`plugin.wat` + `plugin.wasm` + `manifest.json` + `workflow.toml` + `dependency.lock`) | `unit` | ~2.9–3.2 ms（Release `WasmEngine`） | 纯 `pure` 零危险能力离线单位换算（长度 `km/mi/m/cm/mm/ft/in`、温度 `c/f/k`、质量 `kg/lb/g/oz`、存储 `b/kb/mb/gb/tb`）；5,161 B 合法 WASM v1 模块，遵循 `alloc`/`query`/`execute` 真实 guest ABI，单次查询仅消耗 ~17k–31k fuel（2M 配额的 <1.6%） |

## 一键安装与离线验证

安装脚本位于 [scripts/install-starter-plugins.sh](../../scripts/install-starter-plugins.sh)，默认安装到 `$SPARKFLOW_DATA_DIR/plugins`（未设置时回退到 `~/.local/share/sparkflow/plugins`）：

```bash
# 安装全部 5 个主力插件并执行离线 smoke 验证
bash scripts/install-starter-plugins.sh --verify

# 安装到指定沙盒目录并验证（适合 CI / 临时测试）
bash scripts/install-starter-plugins.sh --target /tmp/sparkflow-starter-test --verify
```

`--verify` 会严格校验：
- 全部 Script Filter 的 `plugin.json` 与 Alfred v2 JSON 契约（`items`、`mods`、`text`、`quicklookurl`、`autocomplete`、`variables`）；
- `smart-dev-tools` 的空参菜单 `autocomplete` 以及 `b64` / `url` / `jwt`（离线合成样本 + 签名脱敏断言）/ `json` / `color` 全部子命令；
- `git-quick-status` 的 `⌘Enter` 40 位完整 commit SHA 与 `⌥Enter` 分支名，以及 `timestamp-converter` 的 `⌘Enter` ISO-8601 UTC 与 `⌥Enter` 毫秒时间戳；
- `wasm-unit-converter/plugin.wasm` 的 `\0asm` v1 魔数、导出符号（`memory`、`alloc`、`query`、`execute`）、严格 WIT kebab-case `manifest.json` 配额约束，以及 `workflow.toml` 与 `dependency.lock` 的 SHA-256 绑定。

## 单插件手工调试

```bash
# 1. Git Quick Status
python3 examples/plugins/git-quick-status/run.py .

# 2. Timestamp Converter
python3 examples/plugins/timestamp-converter/run.py 1700000000
python3 examples/plugins/timestamp-converter/run.py 2026-01-01T00:00:00Z

# 3. UUID Generator
python3 examples/plugins/uuid-generator/run.py sparkflow

# 4. Smart Dev Tools
python3 examples/plugins/smart-dev-tools/run.py ""
python3 examples/plugins/smart-dev-tools/run.py "b64 hello sparkflow"
python3 examples/plugins/smart-dev-tools/run.py "url hello world&mode=fast"
python3 examples/plugins/smart-dev-tools/run.py 'json {"app":"sparkflow","fast":true}'
python3 examples/plugins/smart-dev-tools/run.py "color #ff5733"
```

## 隔离 WASM 插件 ABI 与包签名说明

- `wasm-unit-converter/manifest.json` 严格遵循 `sparkflow_plugin_sdk::PluginManifest`（WIT kebab-case 配额：`max-memory-bytes: 1048576`、`max-fuel: 2000000`、`max-output-bytes: 65536`、`max-duration-ms: 120`、`max-concurrent-requests: 4`，`capabilities: []`），`plugin.wasm` 由同目录 `plugin.wat` 编译生成并导出 `memory`、`alloc(i32)->i32`、`query(i32,i32)->i64` 与 `execute(i32,i32)->i64`，供 `sparkflow-wasm-runtime` / `sparkflow-wasm-host` 加载执行。
- `uuid-generator` 遵循 `sparkflow-package-signer` 的 `PackageManifest` schema（`manifest.json` + `workflow.toml` + `dependency.lock`），可直接执行 Ed25519 签名与验证（envelope 必须输出到包目录之外）：

```bash
cargo run -p sparkflow-package-signer -- keygen /tmp/sf.key /tmp/sf.pub
cargo run -p sparkflow-package-signer -- sign examples/plugins/uuid-generator /tmp/sf.key starter-key /tmp/uuid.envelope.json
cargo run -p sparkflow-package-signer -- verify /tmp/uuid.envelope.json examples/plugins/uuid-generator /tmp/sf.pub
```

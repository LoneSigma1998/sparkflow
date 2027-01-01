# Sparkflow

> **跨平台、本地优先、高性能的开源 Workflow 运行时与启动器**  
> 融合 **Alfred 6** 的全链路可视化 DAG 编排与声明式原生 UI、**DSH（DeepSeek Harness）**“一切业务走统一插件契约”的微内核哲学，以及 **AI 即时定制 + 安全可审计的扩展商店**。

## 核心愿景

- **极致轻量与高速**：常驻后台热路径采用 **Rust Core + 轻量原生主壳**（Phase 1 先做 GPUI 2 天生死 PoC，协议解耦保留双原生替换能力），目标常驻内存 40–70MB、亚帧级唤起；重型可视化画布与商店界面按需拉起 WebView，关窗即释放为 0MB。
- **全链路可定制化**：触发器、关键词/Snippet、过滤与路由、DAG 工作流、Universal Actions、原生视图（`ui.json`）与主题 Token 均可由用户或 AI 自由定制。
- **安全可审计与商业可持续**：本地核心、无限免费 Workflow、BYOK/本地模型、自托管同步永久开源免费；商业扩展商店基于 WASM 能力沙箱、透明权限清单与独立 License 授权，让创作者可借助 AI 定制并安全上架售卖。

## 文档

- [架构与产品共识（docs/ARCHITECTURE.md）](./docs/ARCHITECTURE.md)

## 当前阶段

- **Stage 0（当前）**：敲定首版 UI 视觉与交互细节、MVP 功能范围、以及 2 天 GPUI PoC 验收标准。
- **Stage 1**：完成 `workflow.toml` / `ui.json` 协议草案 + Rust Core 微内核 + 单机最小闭环（含 AI 生成并即时运行 Workflow）。

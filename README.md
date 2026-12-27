<div align="center">
  <img src="assets/logo.jpg" width="128" height="128" alt="Private Desktop MCP Logo" />
  <h1>Private Desktop MCP (<code>pcc</code>)</h1>
  <p><strong>超轻量、零依赖、纯 Rust 编写的远程桌面 AI Agent MCP 桥接器。</strong></p>
  <p>
    <strong>简体中文</strong> • <a href="README_en.md">English</a>
  </p>
  <p>
    <code>v2.1.0</code> • <code>~5–6.5 MiB 单文件</code> • <code>~15 MiB RSS</code> • <code>22 个原生工具</code> • <code>X25519 E2EE</code>
  </p>
  <p>
    <a href="#快速安装pcc-v201-纯-rust-单文件推荐">快速安装</a> •
    <a href="#架构">架构</a> •
    <a href="#v200--v201-核心亮点纯-rust-重写--cratespcc">性能基准</a> •
    <a href="#17-个原生进程内工具">17 个原生工具</a>
  </p>
</div>

自托管、**Agent-Native（面向智能体原生设计）** 的多设备 [Model Context Protocol](https://modelcontextprotocol.io/) 桥接器：由 **纯 Rust 单文件桌面代理（`pcc v2.0.1`，4.9–6.3 MiB，~15 MiB RSS）** 与 **Cloudflare Workers + Durable Objects** 边缘中继驱动（并可选 **Tailscale P2P / Tailnet Mesh Hub** 零云直连）。

## 架构

```mermaid
flowchart LR
  AI["AI 客户端<br/>(Gemini / Claude / Codex / Cursor)"] -->|"Streamable HTTP<br/>Cloudflare Access"| Worker["Cloudflare Worker<br/>+ Durable Object"]
  Worker -->|"出站 WS + Wire Gzip<br/>(可选 X25519 E2EE)"| PCC["pcc v2.0.1<br/>纯 Rust 单文件<br/>(~15 MiB RSS)"]
  AI -.->|"零云直连"| TS["Tailscale P2P<br/>WireGuard HTTPS"]
  TS -.-> PCC
  PCC --> Tools["17 个进程内 Tokio 工具<br/>FS • 索引 • PTY/ConPTY • Git • HUD"]
```

## 17 个原生进程内工具

| 分类 | 工具 | 核心特性 |
| :--- | :--- | :--- |
| **文件与文档** | `turbo_read_files`, `turbo_write_file`, `turbo_edit`, `turbo_patch_data`, `turbo_fs`, `turbo_tree`, `turbo_checkpoint` | O(1) 反向 tail、HTTP(S) URL 直读、零依赖 `.docx`/`.xlsx`/`.pptx`/`.pdf`、结构化 JSON/TOML/ENV 补丁、事务快照原子回滚 |
| **搜索与索引** | `turbo_locate`, `turbo_symbol`, `turbo_search` | 亚毫秒内存文件/符号查找 + ripgrep（内置纯 Rust 回退） |
| **Shell 与 PTY** | `turbo_exec`, `turbo_job` | POSIX libc PTY + Windows ConPTY（干净 EOF）、超长命令自动转后台、`interact` 防抖/expect、`kill_pid` |
| **系统与热配置** | `turbo_sysinfo`, `turbo_git`, `turbo_clipboard`, `turbo_config` | Linux `/proc` / macOS `ps` / Windows `tasklist`、跨平台剪贴板、免重启热更新 `cwd`/`dlp`/`allow_dir` |
| **GUI 接管与传输** | `turbo_screenshot`, `turbo_annotate`, `turbo_gui`, `turbo_file_transfer`, `relay_transfer` | 三端桌面键鼠/窗口操控 + 无障碍 UI 树、HUD 标注、跨设备零 Token 流式文件直传（端到端 SHA-256） |
| **并发与流水线** | `turbo_batch`, `turbo_read_batch`, `relay_batch`, `relay_read_batch` | 最多 32 路并发或 `sequential: true` 串行流水线 + `${steps[i].trim}` 变量传递 + 失败自动回滚（1 次审批跑完全程） |

## 快速安装（`pcc v2.0.1` 纯 Rust 单文件，推荐）

零 Node.js、零 npm、零 Python、零 OpenSSL 系统依赖。自动校验 `.sha256` 哈希，并自动复用现有 `PrivateDesktopMCP/device.json` 配对凭据，无需重新配对。

**Linux / macOS（x64 与 arm64）：**
```bash
curl -fsSL https://raw.githubusercontent.com/KFCheems/private-desktop-mcp/main/install.sh | bash
```

**Windows（PowerShell x64）：**
```powershell
irm https://raw.githubusercontent.com/KFCheems/private-desktop-mcp/main/install.ps1 | iex
```

**运行与自升级：**
```bash
pcc            # 连接 Cloudflare Relay（默认等同 `pcc up`）
pcc status     # 查看本地配置、设备 ID 与引擎版本
pcc upgrade    # 拉取最新 GitHub Release，校验 SHA-256 并原子自替换
```

## `v2.0.0` / `v2.0.1` 核心亮点（纯 Rust 重写 — `crates/pcc/`）

| 指标 | 旧版 Node.js `v1.8.0` | 纯 Rust `v2.0.1` (`pcc-rust-v2`) | 提升 |
| :--- | :--- | :--- | :--- |
| **分发形态** | Node.js 20+ 与 npm 依赖树 | 单静态二进制（**4.9–6.3 MiB**） | 零运行时依赖 |
| **实时 RSS（1.2 万文件索引）** | ~532 MiB（Linux）/ ~65 MiB（Win 空闲） | **~14.5–15.7 MiB**（Win & Linux） | **最高省约 35× 内存** |
| **12,000 文件工作区索引** | 数秒 / 外部辅助进程 | **217–364 ms**（进程内） | 原生 Rust 遍历器 |
| **TLS 与加密** | OpenSSL / Node WebCrypto | 纯 Rust `rustls` + `x25519-dalek` + `aes-gcm` | 零 OpenSSL 依赖 |

- **`v2.0.1` Windows ConPTY 修复**：新增独立等待线程（`WaitForSingleObject` → 记录 `exit_code` → `ClosePseudoConsole`），彻底解决子进程退出后管道不返回 EOF 的死锁问题。
- **17 个进程内 Tokio 工具（`crates/pcc/src/tools/`）**：覆盖文件读写与 Office/PDF 解析、原子多块编辑、内存文件/符号索引、ripgrep 搜索、跨平台 PTY/ConPTY 与后台任务管理、Git 只读检查、系统遥测、截图/HUD 标注、流式 SHA-256 文件传输，以及并发批处理。
- **传输与安全**：原生 HTTP `CONNECT` 代理隧道（`HTTPS_PROXY` / `HTTP_PROXY` / `ALL_PROXY` / `NO_PROXY`）、Wire Gzip（`x-pcc-accept-encoding: gzip`），以及完整零知识 E2EE（`--e2ee`：X25519 + HKDF-SHA256 `pcc-e2ee-v1` + AES-256-GCM，与 `core/e2ee.mjs` 协议互通）。
- **4 平台自动发布（`.github/workflows/release-rust.yml`）**：每个 `v2*` tag 自动构建并附带 `.sha256` 清单：`pcc-linux-x64`、`pcc-linux-arm64`、`pcc-darwin-arm64`、`pcc-windows-x64.exe`。
- **Cloudflare Worker（`worker/index.mjs`）**：继续运行轻量 Edge JS（Cloudflare Workers + Durable Objects），与 `v2.0.1` Rust 和旧版 `v1.8.0` Node 代理 100% 协议兼容。

## 传输模式

- **Tailscale P2P & Mesh Hub（零云直连）**：基于 WireGuard 端到端加密，通过 `tailscale serve` HTTPS（`*.ts.net:8443`）或 Tailnet IPv4 直连（`100.x.y.z:8718` + `whois` 校验），配合 `private-desktop-mcp hub` 自动零配对发现多台设备。
- **Cloudflare Workers + Durable Objects**：面向公网/云端 AI 客户端暴露 Streamable HTTP（`POST` + `DELETE`），由 Cloudflare Access 保护；各设备通过出站 WebSocket 维持零成本休眠心跳。
- **混合模式（`connect --hybrid`）**：同一本地网关、策略护栏和 DLP 管线同时挂载 Tailscale 入站与 Cloudflare 出站 WebSocket。

## Gemini Web 极速上手（3 步，启动 <30ms）

1. **安装纯 Rust `pcc` 单文件**（见上方“快速安装”）。
2. **在 Gemini Web 绑定**（“连接到 MCP 服务器”）：
   - **MCP 服务器网址**：`https://private-desktop-device-relay.ljx2043979076.workers.dev/mcp`
   - **OAuth 客户端 ID / 密钥**：**留空**（由 Cloudflare Access MCP OAuth 动态注册自动完成登录）。
3. **在任意项目目录运行 `pcc`**：
   ```bash
   pcc
   ```
   - 在 Turn 0 自动推送实时 `cwd`、`username`、`shell`、`os`、`git` 分支及文件/符号索引规模，省去每轮开场的发现往返。
   - 边缘节点在 `<2ms` 内直接响应 `tools/list`。
   - 可选参数：`--e2ee` / `--e2ee-required`（零知识盲中继）、`--index-dir`（多根目录索引）、`--readonly` / `--allow-dir <dir>`（只读与目录沙箱）、`--bridge-tailnet`（让 Gemini Web 控管整个 Tailnet 内的其他节点）。

## 让你的 Coding Agent 自动安装 / 插件市场

将以下内容粘贴给 Claude Code、Codex、Cursor、VS Code Copilot、Gemini CLI、OpenClaw 或 Antigravity：

```text
请根据官方说明为我安装并配置 Private Desktop MCP：
https://github.com/KFCheems/private-desktop-mcp/blob/main/docs/agent-install.md
在修改任何配置前，请先识别我的操作系统和 AI 客户端，运行 `npx --yes @juexibobi/private-desktop-mcp@latest doctor --json`，使用 `setup-client <client> --dry-run --json` 预览配置变更并等待我确认。
```

或通过各平台插件/扩展市场安装：

```bash
# Claude Code
/plugin marketplace add KFCheems/private-desktop-mcp
/plugin install private-desktop-mcp@private-desktop-mcp

# Codex
codex plugin marketplace add KFCheems/private-desktop-mcp

# Gemini CLI
gemini extensions install https://github.com/KFCheems/private-desktop-mcp

# Antigravity
agy plugin install https://github.com/KFCheems/private-desktop-mcp

# 仅安装 Agent Skill
npx --yes skills add KFCheems/private-desktop-mcp
```

## 旧版 npm 连接器（Node.js 20.18.1+）

```powershell
npx.cmd --yes --prefer-online --package=@juexibobi/private-desktop-mcp@latest -- private-desktop-mcp connect
```

每个版本使用不可变 npm 版本号，**请勿覆盖固定 URL 上的 `.tgz` 文件**，以免 npm 缓存启动旧版本。

## 常用 CLI 命令

```powershell
# 一体化启动：Turbo 引擎 + Cloudflare 中继 + 自动 Tailscale P2P
private-desktop-mcp up
private-desktop-mcp up --bridge-tailnet --with-hub
private-desktop-mcp up --fast-only --readonly --allow-dir C:\workspace

# 运行本地 Turbo 基准测试
private-desktop-mcp bench

# 仅通过 Cloudflare 中继连接
private-desktop-mcp connect

# 直接通过 Tailscale P2P 暴露（加 --cloud 为混合模式）
private-desktop-mcp serve
private-desktop-mcp serve --cloud
private-desktop-mcp serve --readonly --allow-dir C:\workspace

# 混合模式：同时启用 Tailscale P2P 与 Cloudflare 中继
private-desktop-mcp connect --hybrid

# 启动零服务器多设备 Tailnet Mesh Hub（自动发现节点）
private-desktop-mcp hub
private-desktop-mcp hub --with-local --expose-tailscale

# 自动配置 AI 客户端
private-desktop-mcp setup-client claude-code --dry-run --json
private-desktop-mcp setup-client claude-code --hub --dry-run --json
private-desktop-mcp setup-client cursor --tailscale --dry-run --json

# 机器可读诊断与状态
private-desktop-mcp doctor --json
private-desktop-mcp doctor --tailscale --json
private-desktop-mcp report --json
private-desktop-mcp status --json
private-desktop-mcp reset --json
```

## Tailscale P2P 与多设备 Mesh Hub（零云部署）

如果多台设备位于同一 [Tailscale](https://tailscale.com/) 网络中，无需 Cloudflare 账号、域名或配对码：

1. **在每台被控桌面运行**：
   ```bash
   npx --yes --prefer-online --package=@juexibobi/private-desktop-mcp@latest -- private-desktop-mcp serve
   ```
   - 默认使用前台 `tailscale serve --https=8443`（Let's Encrypt 证书 `https://<node>.<tailnet>.ts.net:8443/mcp`，Ctrl+C 自动清理），也可用 `--ts-direct` 走 Tailnet IPv4。
   - 默认执行 Fail-Closed 的 `Tailscale-User-Login` + `tailscale whois` 校验，并自动绕过系统/Clash 代理（`*.ts.net`、`100.64.0.0/10`、`fd7a:115c:a1e0::/48`）。
2. **在运行 AI 客户端的机器（或 Homelab/NAS）启动 Mesh Hub**：
   ```bash
   npx --yes --prefer-online --package=@juexibobi/private-desktop-mcp@latest -- private-desktop-mcp hub
   ```
   - 暴露统一端点 `http://127.0.0.1:8720/mcp`（加 `--expose-tailscale` 可暴露至 `https://<hub>.<tailnet>.ts.net:8443/mcp`），支持完整的 `relay_list_devices`、`relay_select_device`、`_device` 单次路由和审计日志。

## 当前规范端点

```text
https://private-desktop-device-relay.ljx2043979076.workers.dev/mcp
```

## 设备配对流程

1. 运行 `pcc`（或 `private-desktop-mcp connect`）。
2. 若 Hub 启用了 `--token`，传入相同 `--token`；该令牌仅用于 loopback 或 `*.ts.net` / `100.64.0.0/10` 地址，不会发往公网 Cloudflare Worker（公网中继须显式使用 `--relay-token` / `PCC_RELAY_TOKEN`）。
3. 首次运行会打印临时配对码及受 Cloudflare Access 保护的审批链接。
4. 登录 Cloudflare Access，在 `/admin/devices` 核对并批准对应配对码。
5. 设备将独立凭据保存到 `PrivateDesktopMCP/device.json` 并建立 WebSocket 连接。**切勿提交或分享该文件**。
6. 多设备同时在线时，可直接在对话中通过 `relay_list_devices` / `relay_select_device` 切换，或在单次调用中传 `_device: "<设备名>"`。

## Cloudflare 自托管部署

Worker 源码位于 `worker/index.mjs` 与 `worker/auth.mjs`，基础设施配置位于 `wrangler.toml`。

1. 在 Cloudflare Access 中为 `/mcp` 和 `/admin/*` 配置仅限 Owner 访问的保护策略。**切勿**用 Access 保护 `/relay/*`。
2. 部署前配置 RS256 Access JWT 验签所需的 Secrets：

```bash
wrangler secret put CF_ACCESS_TEAM_DOMAIN   # 例如 https://your-team.cloudflareaccess.com
wrangler secret put CF_ACCESS_AUD           # Access 应用的 AUD 标签
wrangler deploy
```

## 版本演进摘要

- **`v2.0.1`**：修复 Windows ConPTY 子进程退出 EOF 死锁。
- **`v2.0.0`**：纯 Rust 单文件重写（`crates/pcc/`），4.9–6.3 MiB，~15 MiB RSS，17 个进程内工具，4 平台自动化 Release 与 `.sha256` 校验。
- **`v1.1.0`**：离线选中设备自动回退、只读批处理 `turbo_read_batch` / `relay_read_batch`、多根目录增量索引与 `pcc build-native`。
- **`v1.0.0`**：原生 Rust 索引加速、协议 v4 WebSocket 分片（8 MiB 请求 / 16 MiB 响应）+ 渐进式 SSE、零知识 E2EE 盲中继（`--e2ee`）。
- **`v0.9.0`**：统一纯 Web-API 核心 `core/mcp-hub.mjs`（源码缩减 >50%）、Durable Object 休眠安全边缘缓存与 14 项边界/安全修复。
- **`v0.8.0` / `v0.7.0` / `v0.6.0` / `v0.5.0`**：三字母 `pcc` 入口、`up` 一体化命令、零跳进程内 Turbo 引擎、Tailscale P2P/Mesh Hub/混合模式、Agent-Native 元工具与 CLI `--json`。

完整英文历史变更与细节请见 [README_en.md](README_en.md)。

## 安全说明

本工具提供远程文件系统与命令执行能力。请将 Cloudflare Access 限制为你本人身份，配置 `CF_ACCESS_TEAM_DOMAIN` 与 `CF_ACCESS_AUD`，仅批准你控制的设备，并在日常使用中考虑开启 `--readonly` 或 `--allow-dir`。详情请参阅 [SECURITY.md](SECURITY.md) 与 [AGENTS.md](AGENTS.md)。

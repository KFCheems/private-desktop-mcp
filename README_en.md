<div align="center">
  <img src="assets/logo.jpg" width="128" height="128" alt="Private Desktop MCP Logo" />
  <h1>Private Desktop MCP (<code>pcc</code>)</h1>
  <p><strong>Ultra-light, zero-friction, pure-Rust MCP bridge for remote desktop AI agents.</strong></p>
  <p>
    <a href="README.md">简体中文</a> • <strong>English</strong>
  </p>
  <p>
    <code>v2.0.1</code> • <code>4.9–6.3 MiB binary</code> • <code>~15 MiB RSS</code> • <code>Zero OpenSSL / Node / Python</code> • <code>X25519 E2EE</code>
  </p>
  <p>
    <a href="#quick-install-pcc-v200-pure-rust-single-binary--recommended">Quick Install</a> •
    <a href="#architecture">Architecture</a> •
    <a href="#whats-new-in-v200-pure-rust-architecture-rewrite--cratespcc">Benchmarks</a> •
    <a href="#17-native-in-process-tools">17 Native Tools</a>
  </p>
</div>

Self-hosted, **Agent-Native** multi-device [Model Context Protocol](https://modelcontextprotocol.io/) bridge powered by a **Pure-Rust single-binary desktop agent (`pcc v2.0.1`, 4.9–6.3 MiB, ~15 MiB RSS)** and a **Cloudflare Workers + Durable Objects** edge relay (plus optional **Tailscale P2P / Tailnet Mesh Hub**).

## Architecture

```mermaid
flowchart LR
  AI["AI Clients<br/>(Gemini / Claude / Codex / Cursor)"] -->|"Streamable HTTP<br/>Cloudflare Access"| Worker["Cloudflare Worker<br/>+ Durable Object"]
  Worker -->|"Outbound WS + Wire Gzip<br/>(Optional X25519 E2EE)"| PCC["pcc v2.0.1<br/>Pure-Rust Single Binary<br/>(~15 MiB RSS)"]
  AI -.->|"Zero-Cloud Direct"| TS["Tailscale P2P<br/>WireGuard HTTPS"]
  TS -.-> PCC
  PCC --> Tools["17 In-Process Tokio Tools<br/>FS • Index • PTY/ConPTY • Git • HUD"]
```

## 17 Native In-Process Tools

| Category | Tools | Highlights |
| :--- | :--- | :--- |
| **Files & Docs** | `turbo_read_files`, `turbo_write_file`, `turbo_edit`, `turbo_fs`, `turbo_tree` | O(1) reverse-seek tail, zero-dep `.docx`/`.xlsx`/`.pptx`/`.pdf` reader, inline images, atomic multi-hunk CRLF edit with O(N) fuzzy diff |
| **Search & Index** | `turbo_locate`, `turbo_symbol`, `turbo_search` | Sub-ms in-memory file/symbol lookup + ripgrep with pure-Rust fallback |
| **Shell & PTY** | `turbo_exec`, `turbo_job` | POSIX libc PTY + Windows ConPTY (clean EOF), auto-async promotion, smart `interact` debounce/expect, `kill_pid` |
| **System & Git** | `turbo_sysinfo`, `turbo_git` | Linux `/proc`, macOS `ps`, Windows `tasklist` + 4 MiB rotating `tool-history.jsonl` |
| **Visual & Transfer** | `turbo_screenshot`, `turbo_annotate`, `turbo_file_transfer` | Zero-focus HUD overlay via Unix socket + streaming SHA-256 file transfer |
| **Concurrency** | `turbo_batch`, `turbo_read_batch` | Up to 32 parallel calls in one single round-trip with zero approval friction |

## Quick Install (`pcc v2.0.0` Pure-Rust Single Binary — Recommended)

Zero Node.js, zero npm, zero Python, zero OpenSSL system dependencies. Automatically verifies `.sha256` checksums and reuses your existing `PrivateDesktopMCP/device.json` pairing with zero re-pairing.

**Linux / macOS (x64 & arm64):**
```bash
curl -fsSL https://raw.githubusercontent.com/KFCheems/private-desktop-mcp/main/install.sh | bash
```

**Windows (PowerShell x64):**
```powershell
irm https://raw.githubusercontent.com/KFCheems/private-desktop-mcp/main/install.ps1 | iex
```

**Run & Self-Upgrade:**
```bash
pcc            # Connect to Cloudflare Relay (default: `pcc up`)
pcc status     # Inspect local config, device ID, and engine version
pcc upgrade    # Fetch latest GitHub Release, verify SHA-256, atomic self-replace
```

### What's New in `v2.0.0` (Pure-Rust Architecture Rewrite — `crates/pcc/`)

| Metric | Legacy Node.js `v1.8.0` | Pure-Rust `v2.0.0` (`pcc-rust-v2`) | Improvement |
| :--- | :--- | :--- | :--- |
| **Distribution** | Node.js 20+ + npm package tree | Single static binary (**4.9–6.3 MiB**) | Zero runtime deps |
| **Live RSS (12k-file index)** | ~532 MiB (Linux) / ~65 MiB (Win idle) | **~14.5–15.7 MiB** (Win & Linux) | **Up to ~35× lower RAM** |
| **12,000-File Workspace Index** | Multi-second / external helper | **217–364 ms** in-process | Native Rust walker |
| **TLS & Crypto** | OpenSSL / Node WebCrypto | Pure-Rust `rustls` + `x25519-dalek` + `aes-gcm` | Zero OpenSSL deps |

- **17 In-Process Tokio Tools (`crates/pcc/src/tools/`)**: `turbo_tree`, `turbo_read_files` (O(1) reverse-seek tail, inline images, zero-dep ZIP/XML `.docx`/`.xlsx`/`.pptx`/`.pdf`), `turbo_write_file`, `turbo_edit` (atomic multi-hunk, CRLF, `expected_replacements`, O(N) fuzzy diff), `turbo_fs`, `turbo_locate`, `turbo_symbol`, `turbo_search` (ripgrep + Rust fallback), `turbo_exec`, `turbo_job` (POSIX libc PTY + Windows ConPTY + smart `interact` + `kill_pid`), `turbo_git`, `turbo_sysinfo` (Linux `/proc`, macOS `ps`, Windows `tasklist` + 4 MiB rotating `tool-history.jsonl`), `turbo_screenshot`, `turbo_annotate` (HUD Unix socket), `turbo_file_transfer` (streaming SHA-256), `turbo_batch`, and `turbo_read_batch`.
- **Transport & Security**: Native HTTP `CONNECT` proxy tunneling (`HTTPS_PROXY` / `HTTP_PROXY` / `ALL_PROXY` / `NO_PROXY`), Wire Gzip (`x-pcc-accept-encoding: gzip`), and full zero-knowledge E2EE (`--e2ee`: X25519 + HKDF-SHA256 `pcc-e2ee-v1` + AES-256-GCM wire-compatible with `core/e2ee.mjs`).
- **4-Platform Automated Releases (`.github/workflows/release-rust.yml`)**: Prebuilt `pcc-linux-x64`, `pcc-linux-arm64`, `pcc-darwin-arm64`, and `pcc-windows-x64.exe` binaries with `.sha256` manifests on every `v2*` tag.
- **Cloudflare Worker (`worker/index.mjs`)**: Remains lightweight Edge JS on Cloudflare Workers + Durable Objects, 100% wire-compatible with both `v2.0.0` Rust and legacy `v1.8.0` Node agents.

**Transports:**
- **Tailscale P2P & Mesh Hub (Zero Cloud)**: End-to-end encrypted WireGuard direct connections via `tailscale serve` HTTPS (`*.ts.net:8443`) or direct Tailnet IPv4 (`100.x.y.z:8718` + `whois` verification), with automatic zero-pairing multi-device discovery via `private-desktop-mcp hub`.
- **Cloudflare Workers + Durable Objects**: Streamable HTTP (`POST` + `DELETE`) to public/cloud AI clients behind Cloudflare Access; outgoing WebSocket with zero-cost hibernation heartbeat from each device.
- **Hybrid (`connect --hybrid`)**: Runs **both** Tailscale node ingress and Cloudflare outbound WebSocket simultaneously through the same local gateway, policy guardrails, and DLP pipeline.

## Quick Start: Install with Your Coding Agent

Paste the block below into Claude Code, Codex, Cursor, VS Code Copilot, Gemini CLI, OpenClaw, or Antigravity:

```text
Install and configure Private Desktop MCP for me using the official instructions at:
https://github.com/KFCheems/private-desktop-mcp/blob/main/docs/agent-install.md
Before changing anything, identify my OS and AI client, run `npx --yes @juexibobi/private-desktop-mcp@latest doctor --json`, preview client config changes with `setup-client <client> --dry-run --json`, and wait for my confirmation.
```

Or install directly via native agent plugin / extension marketplaces:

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

# Agent Skill only (npx skills)
npx --yes skills add KFCheems/private-desktop-mcp
```

## Public npm release (Device Connector)

```powershell
npx.cmd --yes --prefer-online --package=@juexibobi/private-desktop-mcp@latest -- private-desktop-mcp connect
```

Each release gets its own immutable npm version. **Do not overwrite a fixed `.tgz` at a stable URL**: npm caching might start an old version.

## Quickest Start for Gemini Web (3 Steps Total, <30ms Boot)

Run Google's web-only Gemini models directly against your local Windows / macOS / Linux PC with minimal steps and maximum speed:

1. **Install the pure-Rust `pcc` single binary** (one command, ~5–6 MiB, zero Node.js required):
   ```bash
   # Linux / macOS
   curl -fsSL https://raw.githubusercontent.com/KFCheems/private-desktop-mcp/main/install.sh | bash
   # Windows PowerShell: irm https://raw.githubusercontent.com/KFCheems/private-desktop-mcp/main/install.ps1 | iex
   ```
2. **Bind in Gemini Web** ("连接到 MCP 服务器"):
   - **MCP 服务器网址**: `https://private-desktop-device-relay.ljx2043979076.workers.dev/mcp`
   - **OAuth 客户端 ID / 密钥**: **Leave blank** (Cloudflare Access MCP OAuth dynamic registration handles sign-in automatically).
3. **Run `pcc` inside any project folder** (or `npx @juexibobi/private-desktop-mcp`):
   ```bash
   pcc
   ```
   - Starts in **<30ms** (~35MB RAM, **0 external child processes**) with 13 razor-sharp native Turbo tools (`turbo_read_batch`, `turbo_batch`, `turbo_locate`, `turbo_symbol`, `turbo_read_files`, `turbo_write_file`, `turbo_edit`, `turbo_fs`, `turbo_search`, `turbo_tree`, `turbo_exec` with progressive SSE & auto-async background promotion, `turbo_job`, `turbo_sysinfo`).
   - Automatically pushes your live `cwd`, `username`, `shell`, `os`, `git` branch, and workspace file/symbol index counts (+ `indexTruncated` signal) to Gemini Web on Turn 0 (saving 2–3 discovery round-trips on every chat!) and serves `tools/list` from the Cloudflare Edge in `<2ms`.
   - Connects **Cloudflare Relay** (for Gemini Web) AND auto-enables **Tailscale P2P** when Tailscale is running. *(Pass `--e2ee` / `--e2ee-required` for zero-knowledge blind relay, `--index-dir` for custom multi-root indexing, `--with-dc` for legacy Desktop Commander tools, or `--bridge-tailnet` so Gemini Web can control all other Tailscale computers in your tailnet!)*

## What's new in v1.1.0 (Cloud AI Dogfooding Polish: Zero-Approval Read Batching, Smart Device Fallback & Smart `$HOME` Index)

- **Smart Offline-Selected Device Fallback**: When the previously selected desktop is offline and exactly 1 other device is online, `DeviceHub` and `core/mcp-hub.mjs` automatically promote/route to the sole online device on connect, `tools/call`, `relay_ping_device`, `relay_set_device_policy`, and Turn-0 `instructions` — eliminating wasted "device offline" round-trips while keeping explicit `_device` / `device_id` targeting highest priority.
- **Strictly Read-Only Batch Tools (`turbo_read_batch` + `relay_read_batch`, `readOnlyHint: true`)**: Separates pure read-only batching from mutating `turbo_batch` / `relay_batch` with 3-layer server-side read-only allowlist enforcement — letting Gemini Web & approval-gated clients collapse 4–5 exploratory round-trips (600–720ms cloud RTT each) into **ONE** zero-prompt round-trip (2–3x faster exploration).
- **Smarter, Faster Workspace Index (`bin/workspace-index.mjs` + Rust `pcc-native`)**:
  - Multi-root support via `--index-dir <dir>` or `~/.config/PrivateDesktopMCP/index.json` (`{ "roots": [...], "ignore": [...] }`), `.pccignore` + `.gitignore` parsing, and automatic `$HOME` noise filtering (`google-cloud-sdk`, `Android`, `Downloads`, `Library`, etc.).
  - Eliminates serial per-file `stat` calls during directory scanning and exposes explicit `truncated` / `indexTruncated` flags in Turn-0 instructions and `turbo_locate` / `turbo_symbol` outputs so models know immediately when to fall back to `turbo_search` (ripgrep).
  - Adds `path_prefix` filtering to `turbo_locate` (aligned with `turbo_symbol`).
- **One-Command Persistent Native Rust Accelerator (`pcc build-native`)**: Ships the ~4 KB zero-dependency Rust crate in the npm package, adds `pcc build-native` to compile and install into `~/.config/PrivateDesktopMCP/bin/pcc-native` (persisting across all future `npx @latest` runs), and surfaces Cargo build tips in `pcc doctor`.
- **Multi-Path `turbo_tree` (`paths[]`) & Linux Non-NVIDIA GPU Telemetry**: `turbo_tree` now snapshots up to 16 directories concurrently in one round-trip, and `turbo_sysinfo(include_gpu: true)` now probes AMD/Intel/NVIDIA GPUs via Linux `/sys/class/drm/card*/device` (utilization, VRAM, temperature, <0.5ms) and `rocm-smi` in addition to `nvidia-smi`.

## What's new in v1.0.0 (The Three Ceilings: Native Rust Accelerator, Streaming WS/SSE v4 & Zero-Knowledge E2EE)

- **Ceiling 1 — Native Rust Accelerator (`native/pcc-native/`) + Live Incremental Workspace & Symbol Index (`bin/workspace-index.mjs`)**:
  - Zero-dependency multi-threaded Rust binary (`npm run build:native`, 406 KB) indexes entire repositories + extracts functions/classes/structs/traits/exports in **~2–4ms**, with automatic parallel Node.js async fallback on machines without Rust.
  - Real-time `fs.watch` + instant write/edit hooks keep the in-memory index hot so two new sub-millisecond tools — **`turbo_locate`** (~0.2ms fuzzy file finder) and **`turbo_symbol`** (~0.5ms codebase symbol search) — answer in microseconds without disk walks or spawning subprocesses.
- **Ceiling 2 — Streaming WebSocket Frame Chunking + True Progressive SSE Passthrough (Protocol v4)**:
  - Breaks Cloudflare Workers' 1 MiB single WebSocket frame ceiling by automatically chunking payloads >256 KiB into `request_start`/`request_chunk`/`request_end` and `response_start`/`response_chunk`/`response_end` frames (up to **8 MiB** request / **16 MiB** response across the Worker!).
  - Adds live **`ReadableStream`** progressive SSE streaming (`x-pcc-stream: 1` or MCP `_meta.progressToken` + `Accept: text/event-stream`) for `turbo_exec`, pushing DLP-redacted `notifications/progress` events in real time as stdout/stderr arrives over both Cloudflare WebSocket and Tailscale HTTP.
- **Ceiling 3 — End-to-End Zero-Knowledge Blind Relay (`core/e2ee.mjs`, `pcc keygen`, `pcc e2ee-proxy`)**:
  - Pure WebCrypto **ephemeral X25519 ECDH + HKDF-SHA256 + AES-256-GCM** with AAD binding (`X-PCC-E2EE: v1`, ~2ms round-trip).
  - Run desktop nodes with `pcc up --e2ee` (or `--e2ee-required` to enforce 426 rejection of plaintext) and connect any local MCP client via `pcc e2ee-proxy` (`http://127.0.0.1:8722/mcp`): the Cloudflare Worker / Mesh Hub blind-relays opaque ciphertext without ever seeing tool names, file contents, or command output, while local `--readonly`, `--allow-dir`, and DLP guardrails execute identically after local decryption.

## What's new in v0.9.0 (Principal-Engineer Overhaul: -51% Code, Hibernation-Safe Edge Cache & 14 Bug Fixes)

- **Unified Runtime-Agnostic MCP Hub Core (`core/mcp-hub.mjs`)**: Consolidated the entire multi-device MCP state machine, WebSocket RPC/ping/manifest router (`createWsRpcChannel`), and Admin Dashboard HTML renderer (`renderAdminDashboard`) into a single pure Web-API core shared by both the Cloudflare Worker Durable Object and the Node.js Tailnet Mesh Hub — cutting total source LOC by **>50%** (~10,248 → ~5,000 lines) while keeping 100% of features and tests.
- **Single-Parse / Single-Serialize Local Bridge & CryptoKey Cache**: Eliminated 3 redundant `JSON.parse`/`JSON.stringify` round-trips per Turbo call via zero-parse `callInfoFromRpc`, `redactRpcResultObject`, and `responseBriefFromRpc`; cached imported RS256 `CryptoKey` objects per `kid` in `worker/auth.mjs`; pre-fetches device inventory once per `relay_batch` fan-out.
- **Hibernation-Safe Edge Cache & Turn-0 Context (`worker/index.mjs`)**: Persists tool manifests in DO storage (`manifest:<id>`, safely cleaned on real disconnect/revoke with reconnect-race protection) and Turn-0 workspace `context` in WebSocket attachments (`serializeAttachment`), so `<2ms` edge `tools/list` and Turn-0 context survive Durable Object Hibernation.
- **14 Hardened Edge Cases & Security Fixes**:
  - Streaming byte-capped request reader (`readLimitedBytes`) rejects oversized chunked bodies at 1 MiB without buffering into RAM.
  - Non-blocking async `execFile` Tailscale CLI/WhoIs with single-flight in-flight deduplication and single-flight `TailnetMeshHub.ensureUpstreamSession` (eliminates parallel handshake storms under `relay_batch`).
  - Defense-in-depth `TurboEngine` path jail + default `cwd`/`path` pinned to `--allow-dir` root; hardened shell credential guard blocking `PrivateDesktopMCP` glob bypasses; UTF-8 multi-byte safe `truncateUtf8Bytes` + dynamic total budget in `turbo_read_files`; Windows CRLF auto-compatibility in `turbo_edit`; atomic temp+rename writes (`writeFileAtomic`) for `device.json`, `hub-state.json`, and client configs; zero-polling `stopPromise` shutdown; safe 400 responses on malformed URLs; per-hub `UndiciDirectAgent` lifecycle cleanup.

## What's new in v0.8.0 (Gemini Web Zero-Friction & Peak-Speed Edition)

- **3-Letter `pcc` Binary & Zero-Subcommand Default**: Running bare `pcc` (or `npx @juexibobi/private-desktop-mcp`) starts the unified `up` daemon directly in **Native Turbo Mode** (0 external Desktop Commander child processes by default -> `<30ms` cold start, ~35MB RAM, ~80% smaller tool schema tokens for Gemini Web; pass `--with-dc` or `--servers` to opt into external gateways).
- **Complete 10-Tool Native Local OS Engine (`bin/turbo-engine.mjs`)**: Added `turbo_write_file` (create/overwrite/append with auto-mkdir), `turbo_fs` (`mkdir`/`move`/`copy`/`delete`/`stat` with root/home delete guard), **auto-async `turbo_exec`** (commands running >25s automatically promote into managed background jobs instead of hitting Cloudflare's 75s / Gemini Web's tool timeout!), and **`turbo_job`** (`list`/`wait`/`output`/`input`/`kill`) for builds, test suites, and dev servers.
- **Turn-0 Workspace Context Injection & Compact Wire Text**: Connectors push live `{ cwd, username, shell, homeDir, gitBranch }` inside the WS `manifest` frame and `/pcc/node-info`, injected directly into `initialize.result.instructions` so Gemini Web knows your exact workspace on Turn 0; responses use compact LLM-optimal text without duplicate pretty-printed JSON bloat.

## What's new in v0.7.0 (Turbo Unified Edition: `up` + Zero-Hop In-Process Engine)

- **All-in-One Unified Command (`private-desktop-mcp up`)**: One command starts the **In-Process Turbo Engine** (ready in `<50ms`, warming up Desktop Commander asynchronously in the background), connects **Cloudflare Relay** (for Cloud Gemini Web / Claude Web / mobile), AND auto-enables **Tailscale P2P** whenever Tailscale is running. Pass `--bridge-tailnet` so a single Cloudflare-connected machine bridges Cloud AI to **every** Tailscale node in your tailnet (`turbo_tailnet_peers` + `turbo_tailnet_call`), or `--with-hub` to embed the local multi-device Mesh Hub in the same process.
- **Zero-Hop In-Process Turbo Engine (`bin/turbo-engine.mjs`)**: Executes hot-path tools directly in-process (~0.05–1 ms instead of crossing localhost HTTP + `mcp-proxy` + stdio + Desktop Commander) while preserving 100% of `--readonly`, `--allow-dir`, self-credential protection, and outbound DLP:
  - `turbo_batch` (parallel multi-tool batch execution in 1 round-trip, up to 32 calls)
  - `turbo_read_files` (parallel multi-file slice reader with line numbers & byte budget)
  - `turbo_search` (ripgrep-accelerated / parallel async single-round-trip search)
  - `turbo_tree` (fast parallel directory tree snapshot)
  - `turbo_edit` (atomic multi-file/multi-hunk search-and-replace with pre-validation & `dry_run`)
  - `turbo_exec` (one-shot direct shell command execution with bounded capture & cancellation)
  - `turbo_sysinfo` (sub-millisecond OS/CPU/RAM/network/disk/GPU snapshot)
  - Transparent zero-hop fast-path acceleration for standard `read_file`, `read_multiple_files`, `list_directory`, and `get_file_info`.
- **Edge & Hub Multi-Device Acceleration (`relay_batch` + Edge Manifest Cache + WS Compression)**:
  - `relay_batch` fans out up to 20 calls concurrently across multiple devices in ONE single WAN/Hub round-trip.
  - Devices push a policy-filtered tool manifest on WebSocket open so `tools/list` answers in `<2ms` directly at the Cloudflare Edge without crossing the WebSocket, plus `perMessageDeflate` WebSocket compression.
  - Run `private-desktop-mcp bench` to measure live Turbo speedup on your machine.

## What's new in v0.6.0 (Tailscale P2P, Mesh Hub & Hybrid Edition)

- **Zero-Cloud Tailscale P2P Node (`private-desktop-mcp serve`)**: Expose any Windows, macOS, or Linux desktop over end-to-end encrypted WireGuard using managed foreground `tailscale serve --https=8443` (official Let's Encrypt TLS, cleaned up automatically on Ctrl+C) or direct Tailnet IPv4 (`--ts-direct`), with fail-closed Tailscale user/tag WhoIs verification and no 75s/1MB Worker limits.
- **Zero-Server Multi-Device Tailnet Mesh Hub (`private-desktop-mcp hub`)**: Shared runtime-agnostic MCP Hub core (`core/mcp-hub.mjs`) with automatic zero-pairing discovery of same-user/tagged Tailscale nodes, isolated per-device upstream MCP sessions, static `--peer` support, optional `--with-local`, `--expose-tailscale`, and compatible push-WebSocket relay (`/relay/ws`).
- **Hybrid Dual-Transport (`private-desktop-mcp connect --hybrid`)**: Run both Tailscale P2P ingress and Cloudflare outbound WebSocket relay concurrently through the shared local policy/DLP guardrail pipeline (`bin/local-bridge.mjs`).
- **Automatic Tailscale Proxy Bypass & Agent CLI Integration**: `bin/proxy.mjs` and the Mesh Hub automatically bypass system/Clash HTTP proxies for `*.ts.net`, `100.64.0.0/10`, and `fd7a:115c:a1e0::/48`; `doctor --json`, `status --json`, `report --json`, and `setup-client --hub | --tailscale` all support Tailscale natively.

## What's new in v0.5.0 (Agent-Native Edition)

### Agent-Native MCP Protocol & Multi-Device Self-Healing
- **Edge-Always-Alive MCP Lifecycle**: `initialize`, `notifications/initialized`, `ping`, `server/discover`, `tools/list`, `resources/list`, `resources/read` (`relay://*`), `prompts/list`, and `prompts/get` succeed at the Cloudflare Worker edge **even when zero devices are online or multiple devices are online without a selection**, allowing agents to connect, inspect inventory, and guide the user instead of failing with HTTP transport errors.
- **Dynamic Server Instructions**: `initialize` / `server/discover` automatically injects live paired-device inventory (`online/offline`, OS, read-only status, selected target) and multi-device routing guidance into MCP `instructions`.
- **Schema-Native `_device` Parameter**: Every upstream tool in `tools/list` (`read_file`, `start_process`, `write_file`, etc.) has an optional `_device` string property injected into its `inputSchema.properties`, enabling schema-strict agents to target any paired computer per call without mutating global selection.
- **Built-in Edge Meta-Tools, Resources & Prompts**:
  - **Tools**: `relay_list_devices`, `relay_select_device`, `relay_ping_device`, `relay_set_device_policy` (lock/unlock read-only mode or rename a device in chat), and `relay_recent_activity`.
  - **Resources**: `relay://devices`, `relay://status`, and `relay://audit` (`application/json`).
  - **Prompts**: `multi-device-triage` and `safe-remote-maintenance`.
- **Self-Healing Tool Errors**: When a `tools/call` targets an offline or ambiguous device, the relay returns a structured JSON-RPC `isError: true` result containing `errorCode`, `onlineDevices`, `selectedDeviceId`, and `nextActions` so the agent recovers autonomously.

### Agent-Native CLI & Ecosystem Manifests
- **Universal `--json` Mode**: `doctor --json`, `status --json`, `report --json`, `reset --json`, `setup-client --json`, and `connect --json` (emits `{"event":"pairing_required",...}` and `{"event":"pairing_approved",...}`).
- **Automated Client Configurator (`setup-client`)**: Non-destructively merges the remote MCP endpoint into `claude-code`, `claude-desktop`, `cursor`, `vscode`, `codex`, `gemini`, `windsurf`, or `all`, with `--dry-run` preview support.
- **Cross-Platform Agent Manifests & Playbooks**: Ships [AGENTS.md](AGENTS.md), [CLAUDE.md](CLAUDE.md), [docs/agent-install.md](docs/agent-install.md), [skills/private-desktop-mcp/SKILL.md](skills/private-desktop-mcp/SKILL.md), `plugin.json`, `.claude-plugin/`, `gemini-extension.json`, and `.antigravity-plugin/`.

### Security, Governance & Reliability (v0.4.0+)
- **Cryptographic Cloudflare Access JWT verification (`worker/auth.mjs`)**: Verifies RS256 signatures against `https://<team>.cloudflareaccess.com/cdn-cgi/access/certs` (with automatic `kid` key-rotation refresh), `aud`, `iss`, `exp`, and `nbf`.
- **Hardened local gateway (`gateway.mjs`)**: Per-launch ephemeral Bearer authentication (`MCP_LOCAL_TOKEN`), loopback `Host` validation (anti-DNS-rebinding), browser `Origin` rejection (anti-CSRF), and authenticated `/healthz`.
- **Local policy guardrails & Outbound DLP (`bin/policy.mjs`)**: `--readonly`, `--allow-dir <dir>` (symlink-aware path jail), `--allow-tools` / `--deny-tools`, self-credential protection (`PrivateDesktopMCP/device.json`), and automatic outbound secret redaction (PEM keys, AWS/GitHub/OpenAI/Slack/Google tokens, and active relay tokens).
- **Zero-cost WebSocket hibernation heartbeat & auto-recovery**: RFC 6455 `ws.ping()` + DO `setWebSocketAutoResponse("ping", "pong")`, jittered backoff reset, `DELETE /mcp` + client `AbortSignal` cancel propagation, and automatic local `gateway.mjs` crash recovery.

## CLI commands & flags

```powershell
# ALL-IN-ONE unified command: Turbo Engine + Cloudflare Cloud + auto-Tailscale P2P
private-desktop-mcp up
private-desktop-mcp up --bridge-tailnet --with-hub
private-desktop-mcp up --fast-only --readonly --allow-dir C:\workspace

# Run local Turbo performance benchmark
private-desktop-mcp bench

# Connect via Cloudflare relay (default)
private-desktop-mcp connect

# Serve directly over Tailscale P2P (add --cloud for hybrid cloud + Tailscale)
private-desktop-mcp serve
private-desktop-mcp serve --cloud
private-desktop-mcp serve --readonly --allow-dir C:\workspace

# Run BOTH Tailscale P2P AND Cloudflare relay simultaneously (Hybrid mode)
private-desktop-mcp connect --hybrid

# Start a zero-server multi-device Tailnet Mesh Hub (auto-discovers Tailscale nodes)
private-desktop-mcp hub
private-desktop-mcp hub --with-local --expose-tailscale

# Safe read-only mode jailed to a workspace directory
private-desktop-mcp connect --readonly --allow-dir C:\workspace

# Configure MCP clients (Cloudflare, local Tailnet Mesh Hub, or Tailscale node)
private-desktop-mcp setup-client claude-code --dry-run --json
private-desktop-mcp setup-client claude-code --hub --dry-run --json
private-desktop-mcp setup-client cursor --tailscale --dry-run --json

# Aggregate extra local MCP servers alongside Desktop Commander
private-desktop-mcp connect --servers ./client-configs/servers.example.json

# Machine-readable diagnostics & status (includes Tailscale detection)
private-desktop-mcp doctor --json
private-desktop-mcp doctor --tailscale --json
private-desktop-mcp report --json
private-desktop-mcp status --json
private-desktop-mcp reset --json
```

## Tailscale P2P & Multi-Device Mesh Hub (Zero Cloud)

If your machines are on the same [Tailscale](https://tailscale.com/) tailnet, you can run Private Desktop MCP **without any Cloudflare account, domain, or pairing codes**:

1. **On each desktop you want to control**, run:
   ```bash
   npx --yes --prefer-online --package=@juexibobi/private-desktop-mcp@latest -- private-desktop-mcp serve
   ```
   - Automatically uses foreground `tailscale serve --https=8443` (valid Let's Encrypt cert at `https://<node>.<tailnet>.ts.net:8443/mcp`, torn down cleanly on Ctrl+C) or falls back to direct Tailnet IP (`--ts-direct`, `http://100.x.y.z:8718/mcp`).
   - Enforces fail-closed Tailscale user identity (`Tailscale-User-Login` + `tailscale whois` — defaults strictly to your own Tailscale login so other users on a shared tailnet are rejected), plus the exact same `--readonly`, `--allow-dir`, self-credential guard, and outbound DLP as Cloudflare mode.
   - Automatic proxy bypass in `bin/proxy.mjs` ensures `*.ts.net`, `100.64.0.0/10`, and `fd7a:115c:a1e0::/48` never break under Clash/system HTTP proxies.

2. **On the machine running your AI client (or a homelab/NAS)**, start the **Tailnet Mesh Hub**:
   ```bash
   npx --yes --prefer-online --package=@juexibobi/private-desktop-mcp@latest -- private-desktop-mcp hub
   ```
   - Automatically discovers all online same-user Tailscale peers running `private-desktop-mcp serve` (plus optional `--peer-tag tag:mcp-desktop`, static `--peer`, `--with-local`, and paired WebSocket relays).
   - Exposes ONE unified Streamable HTTP MCP server (`http://127.0.0.1:8720/mcp`, or `https://<hub>.<tailnet>.ts.net:8443/mcp` with `--expose-tailscale`) with full `relay_list_devices`, `relay_select_device`, `relay_ping_device`, `relay_set_device_policy`, `_device` per-call routing (with isolated per-device upstream MCP sessions), `relay://*` resources, and audit logs.
   - Configure your AI client in one command:
     ```bash
     npx --yes @juexibobi/private-desktop-mcp@latest setup-client claude-code --hub --dry-run --json
     ```

## Current canonical endpoint

```text
https://private-desktop-device-relay.ljx2043979076.workers.dev/mcp
```

## Pairing devices

1. On a machine with Node.js 20.18.1+ run `private-desktop-mcp connect`.
2. If the hub runs with `--token`, pass the same `--token` to `connect` so pairing requests carry the Bearer token; relay pairing also enforces the hub's Tailscale identity allowlist (`--allow-ts-user` / `--allow-ts-tag`). That token is a tailnet secret, so it is only attached to relays reached over loopback or a `*.ts.net` / `100.64.0.0/10` address — never to the public Cloudflare Worker. A relay outside the tailnet must opt in with `--relay-token <secret>` (`PCC_RELAY_TOKEN`).
3. The first run prints an expiring pairing code and opens (or prints) the Access-protected approval URL.
4. Sign into Cloudflare Access and approve the **matching code** in `/admin/devices`.
5. The device saves its scoped credential in `PrivateDesktopMCP/device.json` and connects via WebSocket. Never commit or share that credential.
6. Leave the terminal open while using tools. Press **Ctrl+C** to disconnect. No startup tasks or system services are installed.
7. With multiple devices online, switch devices directly in chat via `relay_list_devices` / `relay_select_device`, pass `_device: "<name>"` on a tool call, or select one at `/admin/devices`.

## Cloudflare deployment & self-hosting

The Worker source is in `worker/index.mjs` and `worker/auth.mjs`. Infrastructure is described in `wrangler.toml`.

1. Configure a Cloudflare Access self-hosted application protecting `/mcp` and `/admin/*` with an Owner-only policy. Never protect `/relay/*` with Access.
2. Configure cryptographic Access JWT verification on the Worker before deploying:

```bash
wrangler secret put CF_ACCESS_TEAM_DOMAIN   # e.g. https://your-team.cloudflareaccess.com
wrangler secret put CF_ACCESS_AUD           # Access application AUD tag
wrangler deploy
```

## Security

This tool provides remote filesystem and command-execution capabilities. Restrict Cloudflare Access to your own identity, configure `CF_ACCESS_TEAM_DOMAIN` + `CF_ACCESS_AUD`, approve only devices you control, and consider running `--readonly` or `--allow-dir` for day-to-day workflows. See [SECURITY.md](SECURITY.md) and [AGENTS.md](AGENTS.md).

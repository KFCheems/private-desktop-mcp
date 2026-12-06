# Security policy

This is a private remote-execution tool, not a public unauthenticated MCP server.

## Trust & defense-in-depth boundaries

1. **Cloudflare Access + RS256 JWT verification**: Protect `/mcp` and `/admin/*` with an Owner-only Cloudflare Access policy AND set `CF_ACCESS_TEAM_DOMAIN` and `CF_ACCESS_AUD` in the Worker so every request's `Cf-Access-Jwt-Assertion` signature, issuer, audience, and expiry are cryptographically verified against Cloudflare's JWKS (`/cdn-cgi/access/certs`). Do not rely on header presence alone; `ALLOW_UNVERIFIED_ACCESS_HEADER=true` is only for temporary rolling migration.
2. **Fail-closed Tailscale zero-trust identity**: In `serve` / `hub --expose-tailscale` modes, requests are verified against Tailscale identity (`Tailscale-User-Login` cross-checked with `tailscale whois` in Serve mode, or socket source IP verified directly via `tailscale whois` in `--ts-direct` mode). By default, ONLY the local Tailscale owner's login is authorized (preventing unauthorized access by other members of a shared tailnet). Tagged nodes fail closed unless `--allow-ts-user`, `--allow-ts-tag`, or `--token` is explicitly supplied. Never expose an unauthenticated endpoint via `tailscale funnel` without strong Bearer/OAuth protection.
3. **Per-device WebSocket credentials**: `/relay/ws` authenticates paired devices with a 256-bit bearer token stored as a SHA-256 hash in Durable Object storage (or local `hub-state.json` `0600`) and compared in constant time.
4. **Hardened local gateway & shared bridge**: The local Streamable HTTP gateway binds to `127.0.0.1` only, validates loopback `Host` headers (preventing DNS rebinding), rejects browser `Origin` headers (preventing localhost CSRF), and requires a per-launch ephemeral Bearer token (`MCP_LOCAL_TOKEN`) shared only with the parent connector process. Both Cloudflare WebSocket and Tailscale HTTP traffic flow through the same `bin/local-bridge.mjs` guardrail pipeline.
5. **Local guardrails & DLP**:
   - The connector always blocks remote tool calls targeting its own `PrivateDesktopMCP` credential directory (`device.json` and `hub-state.json`).
   - Outbound DLP redacts high-confidence secrets (private key PEM blocks, AWS/GitHub/OpenAI/Slack/Google tokens, and active device/gateway/Tailscale tokens) before responses leave the device.
   - Use `--readonly`, `--allow-dir`, `--allow-tools`, `--deny-tools`, or the per-device read-only lock (`relay_set_device_policy` or `/admin/devices`) to apply least privilege.
   - Guardrails reduce accidental damage and unintended leakage; for untrusted or experimental workloads, run the connector inside an isolated VM or container.
6. **Audit & emergency revocation**: Metadata-only audit logs (timestamps, actor, device, method/tool name, HTTP status, duration — never file contents or command output) are recorded in Durable Object SQLite (Cloudflare) or in-memory Hub audit history (Tailnet Hub) and visible in `/admin/devices`. Use **Revoke** or **Revoke All** in `/admin/devices` immediately if any device credential is suspected compromised.

## Secret hygiene

Never commit `device.json`, `hub-state.json`, Cloudflare secrets, Tailscale bearer tokens, Access cookies, npm tokens, or admin session data. Do not register your personal remote-execution MCP in a public directory or share authenticated connections without deliberate review.

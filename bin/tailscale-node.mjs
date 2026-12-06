import http from "node:http";
import crypto from "node:crypto";
import { HUB_PROTOCOL_VERSION, sanitizeLabel, sanitizeShort } from "../core/mcp-hub.mjs";
import { logLine } from "./logging.mjs";
import {
  DEFAULT_TAILSCALE_HTTPS_PORT,
  DEFAULT_TAILSCALE_DIRECT_PORT,
  authorizeTailscaleRequest,
  buildTailscaleNodeUrls,
  createWhoIsResolver,
  spawnTailscaleServe,
  stripTrailingDot
} from "./tailscale.mjs";

const DEFAULT_MAX_REQUEST_BYTES = 16 * 1024 * 1024; // 16 MiB over Tailscale P2P
const DEFAULT_REQUEST_TIMEOUT_MS = 300000; // 5 min (no 75s Worker cutoff)
const DEFAULT_MAX_RESPONSE_BYTES = 32 * 1024 * 1024; // 32 MiB

export function readIncomingBody(req, maxBytes = DEFAULT_MAX_REQUEST_BYTES) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    let settled = false;

    const fail = (err) => {
      if (settled) return;
      settled = true;
      reject(err);
    };

    req.on("data", (chunk) => {
      if (settled) return;
      total += chunk.length;
      if (total > maxBytes) {
        const err = new Error(`Request body exceeds limit (${maxBytes} bytes)`);
        err.statusCode = 413;
        req.destroy();
        fail(err);
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      if (settled) return;
      settled = true;
      resolve(Buffer.concat(chunks).toString("utf8"));
    });
    req.on("error", fail);
    req.on("aborted", () => {
      const err = new Error("Client aborted request");
      err.statusCode = 499;
      fail(err);
    });
    req.on("close", () => {
      if (!settled && !req.complete) {
        const err = new Error("Client closed connection prematurely");
        err.statusCode = 499;
        fail(err);
      }
    });
  });
}

function buildAllowedHosts({ mode, bindHost, actualPort, httpsPort, self }) {
  const hosts = new Set();
  const dns = stripTrailingDot(self?.dnsName || "").toLowerCase();
  const shortHost = String(self?.hostName || "").trim().toLowerCase();
  const ipv4 = String(self?.ipv4 || "").trim();
  const ipv6 = String(self?.ipv6 || "").trim();

  if (mode === "serve") {
    hosts.add(`127.0.0.1:${actualPort}`);
    hosts.add(`localhost:${actualPort}`);
    hosts.add(`[::1]:${actualPort}`);
    if (dns) {
      hosts.add(dns);
      hosts.add(`${dns}:${httpsPort}`);
      if (Number(httpsPort) === 443) hosts.add(dns);
    }
    if (shortHost) {
      hosts.add(shortHost);
      hosts.add(`${shortHost}:${httpsPort}`);
    }
    if (ipv4) {
      hosts.add(ipv4);
      hosts.add(`${ipv4}:${httpsPort}`);
    }
  } else {
    if (bindHost) hosts.add(`${bindHost}:${actualPort}`);
    if (ipv4) hosts.add(`${ipv4}:${actualPort}`);
    if (ipv6) hosts.add(`[${ipv6}]:${actualPort}`);
    if (dns) hosts.add(`${dns}:${actualPort}`);
    if (shortHost) hosts.add(`${shortHost}:${actualPort}`);
  }
  return [...hosts];
}

function sendJson(res, status, payload, extraHeaders = {}) {
  if (res.writableEnded) return;
  res.writeHead(status, {
    "content-type": "application/json",
    "cache-control": "no-store",
    ...extraHeaders
  });
  res.end(JSON.stringify(payload));
}

/**
 * Starts the Tailscale MCP Node HTTP ingress in front of `localBridge` (gateway.mjs + policy/DLP).
 * Supports both:
 * - `serve` mode: loopback HTTP backend exposed via foreground `tailscale serve --https=<port>`
 * - `direct` mode: HTTP server bound strictly to the Tailscale IP (`100.x.y.z`) with WhoIs verification
 */
export async function startTailscaleNodeServer({
  tsStatus,
  localBridge,
  deviceName = "Desktop",
  nodeId = "",
  cliVersion = "0.8.0",
  policyMode = "FULL",
  machineContext = null,
  isGatewayHealthy = () => true,
  preferDirect = false,
  httpsPort = DEFAULT_TAILSCALE_HTTPS_PORT,
  directPort = DEFAULT_TAILSCALE_DIRECT_PORT,
  proxyBindPort = 0,
  bindHostOverride = "",
  allowedUsers = [],
  allowedTags = [],
  sharedToken = "",
  maxRequestBytes = DEFAULT_MAX_REQUEST_BYTES,
  maxResponseBytes = DEFAULT_MAX_RESPONSE_BYTES,
  requestTimeoutMs = DEFAULT_REQUEST_TIMEOUT_MS,
  whoisFn = null,
  spawnServeFn = spawnTailscaleServe,
  skipServeSpawn = false,
  log = logLine
} = {}) {
  if (!tsStatus?.running || !tsStatus?.self) {
    throw new Error(
      `Tailscale is not running (state=${tsStatus?.backendState || "unknown"}${tsStatus?.error ? ": " + tsStatus.error : ""}). Run \`tailscale up\` first.`
    );
  }
  if (!localBridge || typeof localBridge.forwardRequest !== "function") {
    throw new Error("startTailscaleNodeServer requires localBridge");
  }

  const urls = buildTailscaleNodeUrls(tsStatus, { httpsPort, directPort });
  const mode = !preferDirect && urls.httpsEnabled ? "serve" : "direct";
  const bindHost = bindHostOverride || (mode === "serve" ? "127.0.0.1" : tsStatus.self.ipv4);
  const listenPort = mode === "serve" ? proxyBindPort : directPort;

  if (!bindHost) {
    throw new Error("Tailscale node has no bindable IPv4 address.");
  }

  const resolvedWhois = whoisFn || createWhoIsResolver({ bin: tsStatus.bin || "tailscale" });
  const startedAt = Date.now();
  const safeName = sanitizeLabel(deviceName || tsStatus.self.hostName, "Desktop", 40);
  const stableNodeId = nodeId || `ts:${tsStatus.self.id || tsStatus.self.dnsName || tsStatus.self.ipv4}`;

  let allowedHosts = [];
  let endpointBase = "";
  let serveHandle = null;

  const server = http.createServer(async (req, res) => {
    const parsedUrl = new URL(req.url || "/", "http://localhost");
    const pathname = parsedUrl.pathname;
    const method = req.method || "GET";

    try {
      const auth = await authorizeTailscaleRequest({
        mode,
        headers: req.headers,
        remoteAddress: req.socket?.remoteAddress || "",
        selfStatus: tsStatus,
        allowedUsers,
        allowedTags,
        sharedToken,
        allowedHosts,
        whoisFn: resolvedWhois
      });
      if (!auth.ok) {
        sendJson(res, auth.status || 403, { error: auth.error });
        return;
      }

      if (pathname === "/healthz" && method === "GET") {
        sendJson(res, 200, {
          ok: true,
          gatewayReady: Boolean(isGatewayHealthy()),
          mode: policyMode,
          transport: auth.transport,
          actor: auth.actor
        });
        return;
      }

      if (pathname === "/pcc/node-info" && method === "GET") {
        sendJson(res, 200, {
          ok: true,
          kind: "private-desktop-mcp-node",
          protocol: HUB_PROTOCOL_VERSION,
          nodeId: stableNodeId,
          name: safeName,
          platform: sanitizeShort(process.platform, 24),
          arch: sanitizeShort(process.arch, 16),
          cliVersion: sanitizeShort(cliVersion, 24),
          mode: sanitizeShort(policyMode, 24),
          gatewayReady: Boolean(isGatewayHealthy()),
          uptimeMs: Date.now() - startedAt,
          ...(machineContext ? { context: machineContext } : {}),
          tailscale: {
            mode,
            dnsName: tsStatus.self.dnsName || "",
            hostName: tsStatus.self.hostName || "",
            ipv4: tsStatus.self.ipv4 || "",
            endpointUrl: endpointBase ? `${endpointBase}/mcp` : ""
          }
        });
        return;
      }

      if (pathname === "/mcp") {
        if (method === "GET") {
          res.writeHead(405, { allow: "POST, DELETE", "cache-control": "no-store" });
          res.end("POST/DELETE only");
          return;
        }
        if (method !== "POST" && method !== "DELETE") {
          res.writeHead(405, { allow: "POST, DELETE", "cache-control": "no-store" });
          res.end("Method not allowed");
          return;
        }

        const body = method === "DELETE" ? "" : await readIncomingBody(req, maxRequestBytes);
        const abortController = new AbortController();
        const onClose = () => {
          if (!res.writableEnded) {
            try {
              abortController.abort(new Error("Cancelled by client"));
            } catch {}
          }
        };
        res.on("close", onClose);

        try {
          const result = await localBridge.forwardRequest({
            id: crypto.randomUUID(),
            method,
            headers: req.headers,
            body,
            signal: abortController.signal,
            timeoutMs: requestTimeoutMs,
            maxBytes: maxResponseBytes,
            sourceLabel: `ts:${auth.actor}`
          });

          if (!res.writableEnded) {
            const outHeaders = { "cache-control": "no-store" };
            for (const k of ["content-type", "mcp-session-id", "mcp-protocol-version"]) {
              if (result.headers?.[k]) outHeaders[k] = result.headers[k];
            }
            const status = result.status || 502;
            res.writeHead(status, outHeaders);
            if (status === 202 || status === 204) {
              res.end();
            } else {
              res.end(result.body || "");
            }
          }
        } finally {
          res.off("close", onClose);
        }
        return;
      }

      sendJson(res, 404, { error: "Not found" });
    } catch (err) {
      const status = err?.statusCode || 500;
      sendJson(res, status, { error: String(err?.message || err).slice(0, 180) });
    }
  });

  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(listenPort, bindHost, () => {
      server.off("error", reject);
      resolve();
    });
  });

  const addr = server.address();
  const actualPort = typeof addr === "object" && addr ? addr.port : listenPort;
  allowedHosts = buildAllowedHosts({ mode, bindHost, actualPort, httpsPort, self: tsStatus.self });

  if (mode === "serve") {
    endpointBase = urls.httpsBase || `http://127.0.0.1:${actualPort}`;
    if (!skipServeSpawn) {
      let earlyExit = null;
      serveHandle = spawnServeFn({
        bin: tsStatus.bin || "tailscale",
        localPort: actualPort,
        httpsPort,
        onLog: log,
        onExit: (code, signal) => {
          earlyExit = { code, signal };
          if (code !== 0 && code !== null) {
            log("warn", `⚠️ tailscale serve exited (code=${code}, signal=${signal || "none"})`);
          }
        }
      });
      // Give tailscale serve a brief moment to fail fast if Serve/HTTPS is disallowed by tailnet policy
      await new Promise((r) => setTimeout(r, 350));
      if (earlyExit && earlyExit.code !== 0) {
        await new Promise((r) => server.close(() => r()));
        throw new Error(
          `tailscale serve failed to start (exit ${earlyExit.code}). Ensure Tailscale Serve & HTTPS certificates are enabled in your tailnet admin console, or pass --ts-direct to serve directly on ${tsStatus.self.ipv4}:${directPort}.`
        );
      }
    }
  } else {
    endpointBase = `http://${bindHost}:${actualPort}`;
  }

  const endpointUrl = `${endpointBase}/mcp`;

  const close = async () => {
    try {
      serveHandle?.stop();
    } catch {}
    await new Promise((resolve) => {
      try {
        server.close(() => resolve());
      } catch {
        resolve();
      }
    });
  };

  return {
    server,
    mode,
    bindHost,
    localPort: actualPort,
    httpsPort: mode === "serve" ? httpsPort : null,
    nodeId: stableNodeId,
    name: safeName,
    endpointBase,
    endpointUrl,
    close
  };
}

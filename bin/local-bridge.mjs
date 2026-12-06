import { SUPPORTED_PROTOCOL_VERSIONS, transformRpcJsonOrSse } from "../core/mcp-hub.mjs";
import {
  callInfo,
  requestBrief,
  requestDebug,
  responseBrief,
  safeTraceRequest,
  safeTraceOutput,
  shortCallId,
  formatElapsed
} from "./activity.mjs";
import { logLine } from "./logging.mjs";
import {
  evaluateToolCall,
  filterToolsListBody,
  redactOutboundResponse,
  buildPolicyBlockedResponse
} from "./policy.mjs";

const FORWARDED_REQ_HEADERS = [
  "accept",
  "content-type",
  "mcp-session-id",
  "mcp-protocol-version",
  "last-event-id",
  "mcp-method",
  "mcp-name"
];

const FORWARDED_RES_HEADERS = ["content-type", "mcp-session-id", "mcp-protocol-version"];

function mergeTurboToolsIntoListBody(bodyText, contentType, extraTools) {
  if (!Array.isArray(extraTools) || extraTools.length === 0) return bodyText;
  return transformRpcJsonOrSse(bodyText, contentType, (obj) => {
    if (!obj || typeof obj !== "object" || !Array.isArray(obj.result?.tools)) return null;
    const existing = new Set(obj.result.tools.map((t) => t?.name));
    const additions = extraTools.filter((t) => t?.name && !existing.has(t.name));
    if (additions.length === 0) return null;
    return {
      ...obj,
      result: {
        ...obj.result,
        tools: [...additions, ...obj.result.tools]
      }
    };
  });
}

/**
 * Shared local MCP execution & guardrail pipeline.
 * Ensures Cloudflare WebSocket relay, Tailscale direct/serve node ingress, and local hub
 * forwarding all enforce the exact same local policy (--readonly, --allow-dir, allow/deny tools,
 * self-credential protection), outbound DLP secret redaction, and activity logging.
 *
 * When `turboEngine` is supplied, hot-path tools and `turbo_*` power tools execute
 * zero-hop in-process (<0.3ms) and the connector becomes ready instantly without waiting
 * for Desktop Commander / gateway.mjs cold boot.
 */
export function createLocalBridge({
  localBaseUrl,
  localGatewayToken,
  policy,
  isGatewayHealthy,
  turboEngine = null,
  version = "0.8.0",
  getExtraSecrets = () => [],
  defaultTimeoutMs = 70000,
  maxResponseBytes = 8 * 1024 * 1024,
  debug = false,
  trace = false,
  log = logLine,
  fetcher = fetch,
  inflightControllers = new Map(),
  onStats = null
} = {}) {
  if (!localBaseUrl) throw new Error("createLocalBridge requires localBaseUrl");
  if (!policy) throw new Error("createLocalBridge requires policy");

  let cachedGatewayTools = null;

  function applyDlpAndFinalize({ reqId, callId, name, prefix, started, status, headers, body, maxBytes, isTurbo = false }) {
    const ct = headers["content-type"] || "";
    const extraSecrets = [localGatewayToken || "", ...(getExtraSecrets() || [])].filter(Boolean);
    const dlpResult = redactOutboundResponse(body, ct, {
      enabled: policy.dlp,
      extraSecrets
    });
    let finalBody = dlpResult.body;
    const redactedCount = dlpResult.redactedCount;
    if (redactedCount > 0) {
      log("warn", `🛡️ ${prefix}[${callId}] DLP redacted ${redactedCount} secret(s) before returning response`);
    }
    if (typeof maxBytes === "number" && maxBytes > 0 && finalBody.length > maxBytes) {
      finalBody = finalBody.slice(0, maxBytes);
    }

    const elapsedMs = Date.now() - started;
    const result = responseBrief(finalBody, ct, status);
    const failed = result.failed;
    onStats?.({ failed, blocked: false, elapsedMs, redactedCount, turbo: isTurbo });

    log(
      failed ? "error" : "info",
      (failed ? "❌" : isTurbo ? "⚡" : "✅") +
        " " +
        prefix +
        "[" +
        callId +
        "] " +
        name +
        " | " +
        result.kind +
        (isTurbo ? " (turbo)" : "") +
        " | HTTP " +
        status +
        " | " +
        formatElapsed(elapsedMs)
    );
    log(failed ? "warn" : "info", "    ↳ " + result.summary);
    if (result.error) log("error", "    ↳ JSON-RPC: " + result.error);
    if (debug) log("debug", "    ↳ Response size: " + result.bytes + " bytes");
    if (trace) log("warn", "    ↳ Trace output (may contain private data): " + safeTraceOutput(result));

    return {
      status,
      headers,
      body: finalBody,
      failed,
      blocked: false,
      redactedCount,
      elapsedMs,
      turbo: isTurbo
    };
  }

  async function forwardRequest({
    id,
    method = "POST",
    headers: incomingHeaders = {},
    body = "",
    signal = null,
    timeoutMs = defaultTimeoutMs,
    maxBytes = maxResponseBytes,
    sourceLabel = ""
  } = {}) {
    const reqId = id || `${Date.now()}-${Math.random().toString(16).slice(2, 8)}`;
    const started = Date.now();
    const bodyStr = typeof body === "string" ? body : String(body || "");
    const call = callInfo(bodyStr, reqId);
    const callId = shortCallId(call.requestId);
    const name = call.label;
    const isTool = call.method === "tools/call";
    const prefix = sourceLabel ? `[${sourceLabel}] ` : "";

    log("info", "🔧 " + prefix + "[" + callId + "] " + (isTool ? "Tool: " : "MCP: ") + name + " | " + requestBrief(call));
    if (debug) log("debug", "    ↳ Metadata: " + requestDebug(call));
    if (trace) log("warn", "    ↳ Trace args (locally visible): " + safeTraceRequest(call));

    let parsedRpc = null;
    try {
      parsedRpc = JSON.parse(bodyStr);
    } catch {
      parsedRpc = null;
    }

    // 1. Enforce local tool policy before ANY execution (turbo or gateway!)
    if (parsedRpc) {
      const verdict = evaluateToolCall(parsedRpc, policy);
      if (!verdict.allowed) {
        log("warn", "🛡️ " + prefix + "[" + callId + "] Policy blocked " + name + ": " + verdict.reason);
        const resp = {
          status: 200,
          headers: { "content-type": "application/json" },
          body: buildPolicyBlockedResponse(parsedRpc.id, verdict.reason),
          failed: true,
          blocked: true,
          redactedCount: 0,
          elapsedMs: Date.now() - started
        };
        onStats?.({ failed: true, blocked: true, elapsedMs: resp.elapsedMs, redactedCount: 0 });
        return resp;
      }
    }

    // 2. Zero-hop In-Process Turbo Fast-Path for turbo_* and accelerated read-only tools
    if (
      turboEngine &&
      parsedRpc &&
      parsedRpc.method === "tools/call" &&
      typeof parsedRpc.params?.name === "string" &&
      turboEngine.canHandleTool(parsedRpc.params.name, parsedRpc.params?.arguments || {})
    ) {
      const controller = new AbortController();
      const timeout = setTimeout(
        () => controller.abort(new Error(`Turbo tool timeout (${Math.round(timeoutMs / 1000)}s)`)),
        timeoutMs
      );
      const onExternalAbort = () => {
        try {
          controller.abort(signal?.reason || new Error("Cancelled by client"));
        } catch {}
      };
      if (signal) {
        if (signal.aborted) {
          clearTimeout(timeout);
          onExternalAbort();
        } else {
          signal.addEventListener("abort", onExternalAbort, { once: true });
        }
      }
      inflightControllers.set(reqId, controller);
      try {
        const toolResult = await turboEngine.executeTool(parsedRpc.params.name, parsedRpc.params?.arguments || {}, {
          signal: controller.signal
        });
        const rpcResp = JSON.stringify({
          jsonrpc: "2.0",
          id: parsedRpc.id ?? null,
          result: toolResult
        });
        return applyDlpAndFinalize({
          reqId,
          callId,
          name,
          prefix,
          started,
          status: 200,
          headers: { "content-type": "application/json" },
          body: rpcResp,
          maxBytes,
          isTurbo: true
        });
      } finally {
        clearTimeout(timeout);
        if (signal) {
          try {
            signal.removeEventListener("abort", onExternalAbort);
          } catch {}
        }
        inflightControllers.delete(reqId);
      }
    }

    // 3. Instant-ready in-process MCP lifecycle when gateway.mjs is still warming up or disabled
    const gwReady = Boolean(isGatewayHealthy());
    if (!gwReady && turboEngine && parsedRpc) {
      if (parsedRpc.method === "initialize" || parsedRpc.method === "server/discover") {
        const reqVer = parsedRpc.params?.protocolVersion;
        const protocolVersion = SUPPORTED_PROTOCOL_VERSIONS.includes(reqVer) ? reqVer : SUPPORTED_PROTOCOL_VERSIONS[0];
        const initBody = JSON.stringify({
          jsonrpc: "2.0",
          id: parsedRpc.id ?? null,
          result: {
            protocolVersion,
            capabilities: { tools: { listChanged: true }, resources: {}, prompts: {} },
            serverInfo: { name: "private-desktop-mcp-turbo", version }
          }
        });
        return applyDlpAndFinalize({
          reqId,
          callId,
          name,
          prefix,
          started,
          status: 200,
          headers: { "content-type": "application/json", "mcp-protocol-version": protocolVersion },
          body: initBody,
          maxBytes,
          isTurbo: true
        });
      }
      if (parsedRpc.method === "notifications/initialized") {
        onStats?.({ failed: false, blocked: false, elapsedMs: Date.now() - started, redactedCount: 0, turbo: true });
        return { status: 202, headers: {}, body: "", failed: false, blocked: false, redactedCount: 0, elapsedMs: Date.now() - started, turbo: true };
      }
      if (parsedRpc.method === "ping") {
        const pingBody = JSON.stringify({ jsonrpc: "2.0", id: parsedRpc.id ?? null, result: {} });
        return applyDlpAndFinalize({
          reqId,
          callId,
          name,
          prefix,
          started,
          status: 200,
          headers: { "content-type": "application/json" },
          body: pingBody,
          maxBytes,
          isTurbo: true
        });
      }
      if (parsedRpc.method === "resources/list") {
        const body = JSON.stringify({ jsonrpc: "2.0", id: parsedRpc.id ?? null, result: { resources: [] } });
        return applyDlpAndFinalize({
          reqId,
          callId,
          name,
          prefix,
          started,
          status: 200,
          headers: { "content-type": "application/json" },
          body,
          maxBytes,
          isTurbo: true
        });
      }
      if (parsedRpc.method === "prompts/list") {
        const body = JSON.stringify({ jsonrpc: "2.0", id: parsedRpc.id ?? null, result: { prompts: [] } });
        return applyDlpAndFinalize({
          reqId,
          callId,
          name,
          prefix,
          started,
          status: 200,
          headers: { "content-type": "application/json" },
          body,
          maxBytes,
          isTurbo: true
        });
      }
      if (parsedRpc.method === "tools/list") {
        let listBody = JSON.stringify({
          jsonrpc: "2.0",
          id: parsedRpc.id ?? null,
          result: { tools: turboEngine.getAdvertisedTools({ gatewayReady: false }) }
        });
        listBody = filterToolsListBody(listBody, "application/json", policy);
        return applyDlpAndFinalize({
          reqId,
          callId,
          name,
          prefix,
          started,
          status: 200,
          headers: { "content-type": "application/json" },
          body: listBody,
          maxBytes,
          isTurbo: true
        });
      }
    }

    // 4. Ensure local gateway is healthy for non-turbo upstream tools
    if (!gwReady) {
      log("error", "❌ " + prefix + "[" + callId + "] " + name + " | Local gateway unavailable");
      const resp = {
        status: 503,
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ error: "Local MCP gateway is currently restarting; retry shortly." }),
        failed: true,
        blocked: false,
        redactedCount: 0,
        elapsedMs: Date.now() - started
      };
      onStats?.({ failed: true, blocked: false, elapsedMs: resp.elapsedMs, redactedCount: 0 });
      return resp;
    }

    // 5. Build sanitized loopback headers and forward to gateway.mjs
    const headers = {};
    if (localGatewayToken) headers.authorization = "Bearer " + localGatewayToken;
    for (const k of FORWARDED_REQ_HEADERS) {
      const v = incomingHeaders?.[k];
      if (v) headers[k] = String(v);
    }
    if (parsedRpc && typeof parsedRpc.method === "string") {
      headers["mcp-method"] = parsedRpc.method;
      if (parsedRpc.method === "tools/call" && typeof parsedRpc.params?.name === "string") {
        headers["mcp-name"] = parsedRpc.params.name;
      }
    }

    const controller = new AbortController();
    const timeout = setTimeout(
      () => controller.abort(new Error(`Local gateway timeout (${Math.round(timeoutMs / 1000)}s)`)),
      timeoutMs
    );
    const onExternalAbort = () => {
      try {
        controller.abort(signal?.reason || new Error("Cancelled by client"));
      } catch {}
    };
    if (signal) {
      if (signal.aborted) {
        clearTimeout(timeout);
        onExternalAbort();
      } else {
        signal.addEventListener("abort", onExternalAbort, { once: true });
      }
    }
    inflightControllers.set(reqId, controller);

    let status = 502;
    let forwardHeaders = { "content-type": "application/json" };
    let respBody = "";

    try {
      const fetchOpts = {
        method: method || "POST",
        headers,
        signal: controller.signal
      };
      if (fetchOpts.method !== "DELETE" && fetchOpts.method !== "GET" && fetchOpts.method !== "HEAD") {
        fetchOpts.body = bodyStr;
      }
      const r = await fetcher(localBaseUrl, fetchOpts);
      respBody = await r.text();
      forwardHeaders = {};
      for (const k of FORWARDED_RES_HEADERS) {
        if (r.headers.has(k)) forwardHeaders[k] = r.headers.get(k);
      }
      const ct = forwardHeaders["content-type"] || "";

      // Merge Turbo tools + filter disallowed tools on tools/list responses
      if (call.method === "tools/list" && r.ok) {
        if (turboEngine) {
          respBody = mergeTurboToolsIntoListBody(respBody, ct, turboEngine.getAdvertisedTools({ gatewayReady: true }));
        }
        respBody = filterToolsListBody(respBody, ct, policy);
        try {
          const parsedList = JSON.parse(respBody);
          if (Array.isArray(parsedList?.result?.tools)) cachedGatewayTools = parsedList.result.tools;
        } catch {}
      }
      status = r.status;
    } catch (e) {
      const aborted = controller.signal.aborted;
      const reason = controller.signal.reason?.message || e?.message || "Local gateway error";
      status = aborted && /client|cancel/i.test(reason) ? 499 : 502;
      forwardHeaders = { "content-type": "application/json" };
      respBody = JSON.stringify({ error: "Local gateway error", message: String(reason).slice(0, 180) });
    } finally {
      clearTimeout(timeout);
      if (signal) {
        try {
          signal.removeEventListener("abort", onExternalAbort);
        } catch {}
      }
      inflightControllers.delete(reqId);
    }

    return applyDlpAndFinalize({
      reqId,
      callId,
      name,
      prefix,
      started,
      status,
      headers: forwardHeaders,
      body: respBody,
      maxBytes,
      isTurbo: false
    });
  }

  /**
   * Returns a policy-filtered tool manifest ready to push to the Cloudflare Worker edge
   * or Tailnet Hub for <2ms zero-hop `tools/list` caching.
   */
  async function getToolManifest({ refreshFromGateway = false } = {}) {
    if (refreshFromGateway && isGatewayHealthy()) {
      try {
        const initRes = await fetcher(localBaseUrl, {
          method: "POST",
          headers: {
            "content-type": "application/json",
            accept: "application/json, text/event-stream",
            ...(localGatewayToken ? { authorization: "Bearer " + localGatewayToken } : {})
          },
          body: JSON.stringify({
            jsonrpc: "2.0",
            id: "manifest-init",
            method: "initialize",
            params: { protocolVersion: SUPPORTED_PROTOCOL_VERSIONS[0], capabilities: {}, clientInfo: { name: "pcc-manifest", version } }
          }),
          signal: AbortSignal.timeout(5000)
        });
        const sid = initRes.headers.get("mcp-session-id") || "";
        try {
          await initRes.text();
        } catch {}
        const listRes = await fetcher(localBaseUrl, {
          method: "POST",
          headers: {
            "content-type": "application/json",
            accept: "application/json, text/event-stream",
            ...(localGatewayToken ? { authorization: "Bearer " + localGatewayToken } : {}),
            ...(sid ? { "mcp-session-id": sid } : {})
          },
          body: JSON.stringify({ jsonrpc: "2.0", id: "manifest-list", method: "tools/list" }),
          signal: AbortSignal.timeout(5000)
        });
        if (listRes.ok) {
          const ct = listRes.headers.get("content-type") || "";
          let body = await listRes.text();
          if (turboEngine) {
            body = mergeTurboToolsIntoListBody(body, ct, turboEngine.getAdvertisedTools({ gatewayReady: true }));
          }
          body = filterToolsListBody(body, ct, policy);
          let extracted = null;
          transformRpcJsonOrSse(body, ct, (obj) => {
            if (Array.isArray(obj?.result?.tools)) extracted = obj.result.tools;
            return null;
          });
          if (Array.isArray(extracted)) cachedGatewayTools = extracted;
        }
        if (sid) {
          fetcher(localBaseUrl, {
            method: "DELETE",
            headers: {
              ...(localGatewayToken ? { authorization: "Bearer " + localGatewayToken } : {}),
              "mcp-session-id": sid
            },
            signal: AbortSignal.timeout(2000)
          }).catch(() => {});
        }
      } catch {}
    }

    if (Array.isArray(cachedGatewayTools)) return cachedGatewayTools;
    if (!turboEngine) return [];
    const baseBody = filterToolsListBody(
      JSON.stringify({ jsonrpc: "2.0", id: 1, result: { tools: turboEngine.getAdvertisedTools({ gatewayReady: false }) } }),
      "application/json",
      policy
    );
    try {
      return JSON.parse(baseBody)?.result?.tools || [];
    } catch {
      return [];
    }
  }

  return { forwardRequest, getToolManifest };
}

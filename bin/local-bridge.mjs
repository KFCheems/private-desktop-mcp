import { DEFAULT_HUB_VERSION, SUPPORTED_PROTOCOL_VERSIONS, transformRpcJsonOrSse } from "../core/mcp-hub.mjs";
import {
  callInfoFromRpc,
  requestBrief,
  requestDebug,
  responseBrief,
  responseBriefFromRpc,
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
  redactRpcResultObject,
  buildPolicyBlockedResponse
} from "./policy.mjs";

const FORWARDED_REQ_HEADERS = ["accept", "content-type", "mcp-session-id", "mcp-protocol-version", "last-event-id", "mcp-method", "mcp-name"];
const FORWARDED_RES_HEADERS = ["content-type", "mcp-session-id", "mcp-protocol-version"];

function mergeTurboToolsIntoListBody(bodyText, contentType, extraTools) {
  if (!Array.isArray(extraTools) || extraTools.length === 0) return bodyText;
  return transformRpcJsonOrSse(bodyText, contentType, (obj) => {
    if (!Array.isArray(obj?.result?.tools)) return null;
    const existing = new Set(obj.result.tools.map((t) => t?.name));
    const additions = extraTools.filter((t) => t?.name && !existing.has(t.name));
    return additions.length ? { ...obj, result: { ...obj.result, tools: [...additions, ...obj.result.tools] } } : null;
  });
}

function attachTimeoutAbort(reqId, signal, timeoutMs, label, inflightControllers) {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(new Error(`${label} timeout (${Math.round(timeoutMs / 1000)}s)`)), timeoutMs);
  const onExternalAbort = () => { try { controller.abort(signal?.reason || new Error("Cancelled by client")); } catch {} };
  if (signal) {
    if (signal.aborted) { clearTimeout(timeout); onExternalAbort(); }
    else signal.addEventListener("abort", onExternalAbort, { once: true });
  }
  inflightControllers.set(reqId, controller);
  return {
    controller,
    cleanup: () => {
      clearTimeout(timeout);
      if (signal) { try { signal.removeEventListener("abort", onExternalAbort); } catch {} }
      inflightControllers.delete(reqId);
    }
  };
}

export function createLocalBridge({
  localBaseUrl, localGatewayToken, policy, isGatewayHealthy, turboEngine = null,
  version = DEFAULT_HUB_VERSION, getExtraSecrets = () => [], defaultTimeoutMs = 70000,
  maxResponseBytes = 8 * 1024 * 1024, debug = false, trace = false,
  log = logLine, fetcher = fetch, inflightControllers = new Map(), onStats = null
} = {}) {
  if (!localBaseUrl) throw new Error("createLocalBridge requires localBaseUrl");
  if (!policy) throw new Error("createLocalBridge requires policy");

  let cachedGatewayTools = null;

  function logAndReturn({ callId, name, prefix, started, status, headers, finalBody, result, redactedCount, isTurbo }) {
    const elapsedMs = Date.now() - started;
    const failed = result.failed;
    onStats?.({ failed, blocked: false, elapsedMs, redactedCount, turbo: isTurbo });
    log(
      failed ? "error" : "info",
      `${failed ? "❌" : isTurbo ? "⚡" : "✅"} ${prefix}[${callId}] ${name} | ${result.kind}${isTurbo ? " (turbo)" : ""} | HTTP ${status} | ${formatElapsed(elapsedMs)}`
    );
    log(failed ? "warn" : "info", "    ↳ " + result.summary);
    if (result.error) log("error", "    ↳ JSON-RPC: " + result.error);
    if (debug) log("debug", "    ↳ Response size: " + result.bytes + " bytes");
    if (trace) log("warn", "    ↳ Trace output (may contain private data): " + safeTraceOutput(result));
    return { status, headers, body: finalBody, failed, blocked: false, redactedCount, elapsedMs, turbo: isTurbo };
  }

  /**
   * Zero-reparse hot-path finalizer for in-process Turbo objects:
   * runs DLP directly on the JS object, serializes ONCE, and computes activity brief without re-parsing.
   */
  function finalizeTurboRpcObject({ callId, name, prefix, started, status = 200, headers = { "content-type": "application/json" }, rpcObj, maxBytes }) {
    const extraSecrets = [localGatewayToken || "", ...(getExtraSecrets() || [])].filter(Boolean);
    let redactedCount = 0;
    if (policy.dlp && rpcObj?.result) {
      const dlp = redactRpcResultObject(rpcObj.result, { enabled: true, extraSecrets });
      rpcObj.result = dlp.result;
      redactedCount = dlp.redactedCount;
    }
    if (redactedCount > 0) log("warn", `🛡️ ${prefix}[${callId}] DLP redacted ${redactedCount} secret(s) before returning response`);
    let finalBody = JSON.stringify(rpcObj);
    if (typeof maxBytes === "number" && maxBytes > 0 && finalBody.length > maxBytes) finalBody = finalBody.slice(0, maxBytes);
    const result = responseBriefFromRpc(rpcObj, finalBody.length, status);
    return logAndReturn({ callId, name, prefix, started, status, headers, finalBody, result, redactedCount, isTurbo: true });
  }

  function finalizeTextResponse({ callId, name, prefix, started, status, headers, body, maxBytes, isTurbo = false }) {
    const ct = headers["content-type"] || "";
    const extraSecrets = [localGatewayToken || "", ...(getExtraSecrets() || [])].filter(Boolean);
    const dlp = redactOutboundResponse(body, ct, { enabled: policy.dlp, extraSecrets });
    let finalBody = dlp.body;
    if (dlp.redactedCount > 0) log("warn", `🛡️ ${prefix}[${callId}] DLP redacted ${dlp.redactedCount} secret(s) before returning response`);
    if (typeof maxBytes === "number" && maxBytes > 0 && finalBody.length > maxBytes) finalBody = finalBody.slice(0, maxBytes);
    const result = responseBrief(finalBody, ct, status);
    return logAndReturn({ callId, name, prefix, started, status, headers, finalBody, result, redactedCount: dlp.redactedCount, isTurbo });
  }

  async function forwardRequest({
    id, method = "POST", headers: incomingHeaders = {}, body = "",
    signal = null, timeoutMs = defaultTimeoutMs, maxBytes = maxResponseBytes, sourceLabel = ""
  } = {}) {
    const reqId = id || `${Date.now()}-${Math.random().toString(16).slice(2, 8)}`;
    const started = Date.now();
    const bodyStr = typeof body === "string" ? body : String(body || "");

    // Single JSON.parse for the entire local bridge lifecycle
    let parsedRpc = null;
    if (bodyStr) { try { parsedRpc = JSON.parse(bodyStr); } catch {} }

    const call = callInfoFromRpc(parsedRpc, reqId);
    const callId = shortCallId(call.requestId);
    const name = call.label;
    const prefix = sourceLabel ? `[${sourceLabel}] ` : "";
    const common = { callId, name, prefix, started, maxBytes };

    log("info", `🔧 ${prefix}[${callId}] ${call.method === "tools/call" ? "Tool: " : "MCP: "}${name} | ${requestBrief(call)}`);
    if (debug) log("debug", "    ↳ Metadata: " + requestDebug(call));
    if (trace) log("warn", "    ↳ Trace args (locally visible): " + safeTraceRequest(call));

    // 1. Enforce local policy before ANY execution
    if (parsedRpc) {
      const verdict = evaluateToolCall(parsedRpc, policy);
      if (!verdict.allowed) {
        log("warn", `🛡️ ${prefix}[${callId}] Policy blocked ${name}: ${verdict.reason}`);
        const elapsedMs = Date.now() - started;
        onStats?.({ failed: true, blocked: true, elapsedMs, redactedCount: 0 });
        return { status: 200, headers: { "content-type": "application/json" }, body: buildPolicyBlockedResponse(parsedRpc.id, verdict.reason), failed: true, blocked: true, redactedCount: 0, elapsedMs };
      }
    }

    // 2. Zero-hop In-Process Turbo Fast-Path (1 parse, 0 re-parse, 1 serialize)
    if (turboEngine && parsedRpc?.method === "tools/call" && typeof parsedRpc.params?.name === "string" && turboEngine.canHandleTool(parsedRpc.params.name, parsedRpc.params?.arguments || {})) {
      const { controller, cleanup } = attachTimeoutAbort(reqId, signal, timeoutMs, "Turbo tool", inflightControllers);
      try {
        const toolResult = await turboEngine.executeTool(parsedRpc.params.name, parsedRpc.params?.arguments || {}, { signal: controller.signal });
        return finalizeTurboRpcObject({ ...common, rpcObj: { jsonrpc: "2.0", id: parsedRpc.id ?? null, result: toolResult } });
      } finally {
        cleanup();
      }
    }

    // 3. Instant-ready in-process MCP lifecycle when gateway.mjs is absent or warming up
    const gwReady = Boolean(isGatewayHealthy());
    if (!gwReady && turboEngine && parsedRpc) {
      const m = parsedRpc.method;
      if (m === "initialize" || m === "server/discover") {
        const reqVer = parsedRpc.params?.protocolVersion;
        const protocolVersion = SUPPORTED_PROTOCOL_VERSIONS.includes(reqVer) ? reqVer : SUPPORTED_PROTOCOL_VERSIONS[0];
        return finalizeTurboRpcObject({
          ...common,
          headers: { "content-type": "application/json", "mcp-protocol-version": protocolVersion },
          rpcObj: { jsonrpc: "2.0", id: parsedRpc.id ?? null, result: { protocolVersion, capabilities: { tools: { listChanged: true }, resources: {}, prompts: {} }, serverInfo: { name: "private-desktop-mcp-turbo", version } } }
        });
      }
      if (m === "notifications/initialized") {
        const elapsedMs = Date.now() - started;
        onStats?.({ failed: false, blocked: false, elapsedMs, redactedCount: 0, turbo: true });
        return { status: 202, headers: {}, body: "", failed: false, blocked: false, redactedCount: 0, elapsedMs, turbo: true };
      }
      if (m === "ping") return finalizeTurboRpcObject({ ...common, rpcObj: { jsonrpc: "2.0", id: parsedRpc.id ?? null, result: {} } });
      if (m === "resources/list") return finalizeTurboRpcObject({ ...common, rpcObj: { jsonrpc: "2.0", id: parsedRpc.id ?? null, result: { resources: [] } } });
      if (m === "prompts/list") return finalizeTurboRpcObject({ ...common, rpcObj: { jsonrpc: "2.0", id: parsedRpc.id ?? null, result: { prompts: [] } } });
      if (m === "tools/list") {
        const filtered = filterToolsListBody(JSON.stringify({ jsonrpc: "2.0", id: parsedRpc.id ?? null, result: { tools: turboEngine.getAdvertisedTools({ gatewayReady: false }) } }), "application/json", policy);
        return finalizeTextResponse({ ...common, status: 200, headers: { "content-type": "application/json" }, body: filtered, isTurbo: true });
      }
    }

    if (!gwReady) {
      log("error", `❌ ${prefix}[${callId}] ${name} | Local gateway unavailable`);
      const elapsedMs = Date.now() - started;
      onStats?.({ failed: true, blocked: false, elapsedMs, redactedCount: 0 });
      return { status: 503, headers: { "content-type": "application/json" }, body: '{"error":"Local MCP gateway is currently restarting; retry shortly."}', failed: true, blocked: false, redactedCount: 0, elapsedMs };
    }

    // 4. Forward non-turbo upstream tools to loopback gateway.mjs
    const headers = localGatewayToken ? { authorization: "Bearer " + localGatewayToken } : {};
    for (const k of FORWARDED_REQ_HEADERS) { if (incomingHeaders?.[k]) headers[k] = String(incomingHeaders[k]); }
    if (typeof parsedRpc?.method === "string") {
      headers["mcp-method"] = parsedRpc.method;
      if (parsedRpc.method === "tools/call" && typeof parsedRpc.params?.name === "string") headers["mcp-name"] = parsedRpc.params.name;
    }

    const { controller, cleanup } = attachTimeoutAbort(reqId, signal, timeoutMs, "Local gateway", inflightControllers);
    let status = 502;
    let forwardHeaders = { "content-type": "application/json" };
    let respBody = "";
    try {
      const opts = { method: method || "POST", headers, signal: controller.signal };
      if (!["DELETE", "GET", "HEAD"].includes(opts.method)) opts.body = bodyStr;
      const r = await fetcher(localBaseUrl, opts);
      respBody = await r.text();
      forwardHeaders = {};
      for (const k of FORWARDED_RES_HEADERS) { if (r.headers.has(k)) forwardHeaders[k] = r.headers.get(k); }
      if (call.method === "tools/list" && r.ok) {
        const ct = forwardHeaders["content-type"] || "";
        if (turboEngine) respBody = mergeTurboToolsIntoListBody(respBody, ct, turboEngine.getAdvertisedTools({ gatewayReady: true }));
        respBody = filterToolsListBody(respBody, ct, policy);
        try { const p = JSON.parse(respBody); if (Array.isArray(p?.result?.tools)) cachedGatewayTools = p.result.tools; } catch {}
      }
      status = r.status;
    } catch (e) {
      const reason = controller.signal.reason?.message || e?.message || "Local gateway error";
      status = controller.signal.aborted && /client|cancel/i.test(reason) ? 499 : 502;
      forwardHeaders = { "content-type": "application/json" };
      respBody = JSON.stringify({ error: "Local gateway error", message: String(reason).slice(0, 180) });
    } finally {
      cleanup();
    }

    return finalizeTextResponse({ ...common, status, headers: forwardHeaders, body: respBody, isTurbo: false });
  }

  async function getToolManifest({ refreshFromGateway = false } = {}) {
    if (refreshFromGateway && isGatewayHealthy()) {
      try {
        const authH = localGatewayToken ? { authorization: "Bearer " + localGatewayToken } : {};
        const baseH = { "content-type": "application/json", accept: "application/json, text/event-stream", ...authH };
        const initRes = await fetcher(localBaseUrl, {
          method: "POST", headers: baseH, signal: AbortSignal.timeout(5000),
          body: JSON.stringify({ jsonrpc: "2.0", id: "manifest-init", method: "initialize", params: { protocolVersion: SUPPORTED_PROTOCOL_VERSIONS[0], capabilities: {}, clientInfo: { name: "pcc-manifest", version } } })
        });
        const sid = initRes.headers.get("mcp-session-id") || "";
        try { await initRes.text(); } catch {}
        const listRes = await fetcher(localBaseUrl, {
          method: "POST", headers: { ...baseH, ...(sid ? { "mcp-session-id": sid } : {}) }, signal: AbortSignal.timeout(5000),
          body: JSON.stringify({ jsonrpc: "2.0", id: "manifest-list", method: "tools/list" })
        });
        if (listRes.ok) {
          const ct = listRes.headers.get("content-type") || "";
          let body = await listRes.text();
          if (turboEngine) body = mergeTurboToolsIntoListBody(body, ct, turboEngine.getAdvertisedTools({ gatewayReady: true }));
          body = filterToolsListBody(body, ct, policy);
          let extracted = null;
          transformRpcJsonOrSse(body, ct, (obj) => { if (Array.isArray(obj?.result?.tools)) extracted = obj.result.tools; return null; });
          if (Array.isArray(extracted)) cachedGatewayTools = extracted;
        }
        if (sid) fetcher(localBaseUrl, { method: "DELETE", headers: { ...authH, "mcp-session-id": sid }, signal: AbortSignal.timeout(2000) }).catch(() => {});
      } catch {}
    }
    if (Array.isArray(cachedGatewayTools)) return cachedGatewayTools;
    if (!turboEngine) return [];
    const baseBody = filterToolsListBody(JSON.stringify({ jsonrpc: "2.0", id: 1, result: { tools: turboEngine.getAdvertisedTools({ gatewayReady: false }) } }), "application/json", policy);
    try { return JSON.parse(baseBody)?.result?.tools || []; } catch { return []; }
  }

  return { forwardRequest, getToolManifest };
}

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

/**
 * Shared local MCP execution & guardrail pipeline.
 * Ensures Cloudflare WebSocket relay, Tailscale direct/serve node ingress, and local hub
 * forwarding all enforce the exact same local policy (--readonly, --allow-dir, allow/deny tools,
 * self-credential protection), outbound DLP secret redaction, and activity logging.
 */
export function createLocalBridge({
  localBaseUrl,
  localGatewayToken,
  policy,
  isGatewayHealthy,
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

    // 1. Enforce local tool policy before forwarding to gateway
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

    // 2. Ensure local gateway is healthy
    if (!isGatewayHealthy()) {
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

    // 3. Build sanitized loopback headers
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
    let redactedCount = 0;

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

      // 4. Filter disallowed tools from tools/list responses
      if (call.method === "tools/list" && r.ok) {
        respBody = filterToolsListBody(respBody, ct, policy);
      }

      // 5. Outbound DLP secret redaction
      const extraSecrets = [localGatewayToken || "", ...(getExtraSecrets() || [])].filter(Boolean);
      const dlpResult = redactOutboundResponse(respBody, ct, {
        enabled: policy.dlp,
        extraSecrets
      });
      redactedCount = dlpResult.redactedCount;
      if (redactedCount > 0) {
        log("warn", `🛡️ ${prefix}[${callId}] DLP redacted ${redactedCount} secret(s) before returning response`);
        respBody = dlpResult.body;
      }

      status = r.status;
      if (typeof maxBytes === "number" && maxBytes > 0 && respBody.length > maxBytes) {
        respBody = respBody.slice(0, maxBytes);
      }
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

    const elapsedMs = Date.now() - started;
    const result = responseBrief(respBody, forwardHeaders["content-type"] || "", status);
    const failed = result.failed;
    onStats?.({ failed, blocked: false, elapsedMs, redactedCount });

    log(
      failed ? "error" : "info",
      (failed ? "❌" : "✅") +
        " " +
        prefix +
        "[" +
        callId +
        "] " +
        name +
        " | " +
        result.kind +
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
      headers: forwardHeaders,
      body: respBody,
      failed,
      blocked: false,
      redactedCount,
      elapsedMs
    };
  }

  return { forwardRequest };
}

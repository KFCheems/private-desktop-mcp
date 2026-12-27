import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import { DEFAULT_HUB_VERSION, SUPPORTED_PROTOCOL_VERSIONS, HUB_EXTENSIONS, negotiateProtocolVersion, transformRpcJsonOrSse, createLaneRegistry } from "../core/mcp-hub.mjs";
import { E2EE_VERSION, E2EE_HEADER, isEncryptedEnvelope, encryptEnvelope, decryptEnvelope, isValidPublicKey } from "../core/e2ee.mjs";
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
  redactSecretsInText,
  redactOutboundResponse,
  redactRpcResultObject,
  buildPolicyBlockedResponse
} from "./policy.mjs";

const FORWARDED_REQ_HEADERS = ["accept", "content-type", "mcp-session-id", "mcp-protocol-version", "last-event-id", "mcp-method", "mcp-name", "x-pcc-lane"];
const LANE_ANSI_COLORS = ["\x1b[36m", "\x1b[32m", "\x1b[33m", "\x1b[35m", "\x1b[34m", "\x1b[96m"];
function formatLaneTag(lane) {
  const raw = `[${lane.id}]`;
  if (!process.stdout?.isTTY || process.env.NO_COLOR) return raw;
  const color = LANE_ANSI_COLORS[(Math.max(1, lane.slot || 1) - 1) % LANE_ANSI_COLORS.length];
  return `${color}${raw}\x1b[0m`;
}
const FORWARDED_RES_HEADERS = ["content-type", "mcp-session-id", "mcp-protocol-version"];

function headerVal(headers, key) {
  if (!headers || typeof headers !== "object") return "";
  const lower = key.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === lower) return String(v ?? "");
  }
  return "";
}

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

const GZIP_WIRE_THRESHOLD_BYTES = 8192;
const HISTORY_MAX_MEM = 500;
const HISTORY_MAX_FILE_BYTES = 4 * 1024 * 1024;

function compressWireIfAccepted(res, incomingHeaders) {
  if (!res || res.streamed || typeof res.body !== "string" || res.body.length < GZIP_WIRE_THRESHOLD_BYTES) return res;
  const acceptEnc = headerVal(incomingHeaders, "x-pcc-accept-encoding").toLowerCase();
  if (!acceptEnc.includes("gzip")) return res;
  try {
    const gzB64 = zlib.gzipSync(Buffer.from(res.body, "utf8"), { level: 6 }).toString("base64");
    if (gzB64.length < res.body.length * 0.85) {
      return { ...res, headers: { ...(res.headers || {}), "x-pcc-encoding": "gzip" }, body: gzB64 };
    }
  } catch {}
  return res;
}

export function createLocalBridge({
  localBaseUrl, localGatewayToken, policy, isGatewayHealthy, turboEngine = null,
  version = DEFAULT_HUB_VERSION, getExtraSecrets = () => [], defaultTimeoutMs = 70000,
  maxResponseBytes = 16 * 1024 * 1024, e2eeKeyPair = null, e2eeRequired = false,
  historyFilePath = "",
  debug = false, trace = false,
  log = logLine, fetcher = fetch, inflightControllers = new Map(), onStats = null
} = {}) {
  if (!localBaseUrl) throw new Error("createLocalBridge requires localBaseUrl");
  if (!policy) throw new Error("createLocalBridge requires policy");

  let cachedGatewayTools = null;
  const laneRegistry = createLaneRegistry();
  const toolHistory = [];

  if (historyFilePath) {
    try {
      if (fs.existsSync(historyFilePath)) {
        const lines = fs.readFileSync(historyFilePath, "utf8").trim().split(/\r?\n/).filter(Boolean).slice(-HISTORY_MAX_MEM);
        for (const l of lines) {
          try { toolHistory.push(JSON.parse(l)); } catch {}
        }
      }
    } catch {}
  }

  function recordHistory(entry) {
    toolHistory.push(entry);
    if (toolHistory.length > HISTORY_MAX_MEM) toolHistory.splice(0, toolHistory.length - HISTORY_MAX_MEM);
    if (!historyFilePath) return;
    try {
      fs.mkdirSync(path.dirname(historyFilePath), { recursive: true, mode: 0o700 });
      fs.appendFileSync(historyFilePath, JSON.stringify(entry) + "\n", { mode: 0o600 });
      const st = fs.statSync(historyFilePath);
      if (st.size > HISTORY_MAX_FILE_BYTES) {
        fs.writeFileSync(historyFilePath, toolHistory.map((e) => JSON.stringify(e)).join("\n") + "\n", { mode: 0o600 });
      }
    } catch {}
  }

  function getHistory(limit = 30) {
    const n = Math.min(200, Math.max(1, Number(limit) || 30));
    return toolHistory.slice(-n).reverse();
  }

  function logAndReturn({ callId, name, laneId = "", prefix, started, status, headers, finalBody, result, redactedCount, isTurbo }) {
    const elapsedMs = Date.now() - started;
    const failed = result.failed;
    onStats?.({ failed, blocked: false, elapsedMs, redactedCount, turbo: isTurbo });
    recordHistory({
      ts: new Date().toISOString(),
      ...(laneId ? { laneId } : {}),
      tool: name,
      status,
      failed,
      blocked: false,
      elapsedMs,
      summary: String(result.summary || "").slice(0, 400)
    });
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
  function finalizeTurboRpcObject({ callId, name, laneId = "", prefix, started, status = 200, headers = { "content-type": "application/json" }, rpcObj, maxBytes }) {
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
    return logAndReturn({ callId, name, laneId, prefix, started, status, headers, finalBody, result, redactedCount, isTurbo: true });
  }

  function finalizeTextResponse({ callId, name, laneId = "", prefix, started, status, headers, body, maxBytes, isTurbo = false }) {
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
    signal = null, timeoutMs = defaultTimeoutMs, maxBytes = maxResponseBytes, sourceLabel = "",
    onStreamStart = null, onStreamChunk = null, onStreamEnd = null
  } = {}) {
    const reqId = id || `${Date.now()}-${Math.random().toString(16).slice(2, 8)}`;
    const started = Date.now();
    let bodyStr = typeof body === "string" ? body : String(body || "");
    const prefix = sourceLabel ? `[${sourceLabel}] ` : "";

    // 0. Zero-Knowledge E2EE Envelope Unwrap (X25519 + HKDF-SHA256 + AES-256-GCM)
    let parsedRpc = null;
    if (bodyStr) { try { parsedRpc = JSON.parse(bodyStr); } catch {} }
    const e2eeHeaderVal = headerVal(incomingHeaders, E2EE_HEADER).toLowerCase();
    const isE2eeReq = e2eeHeaderVal === E2EE_VERSION || isEncryptedEnvelope(parsedRpc);
    let e2eeReplyPub = "";

    if (isE2eeReq) {
      if (!e2eeKeyPair?.privateKeyPkcs8) {
        const elapsedMs = Date.now() - started;
        onStats?.({ failed: true, blocked: true, elapsedMs, redactedCount: 0 });
        return { status: 501, headers: { "content-type": "application/json" }, body: '{"error":"E2EE is not enabled on this desktop node. Restart with --e2ee."}', failed: true, blocked: true, redactedCount: 0, elapsedMs };
      }
      if (!isEncryptedEnvelope(parsedRpc)) {
        const elapsedMs = Date.now() - started;
        onStats?.({ failed: true, blocked: true, elapsedMs, redactedCount: 0 });
        return { status: 400, headers: { "content-type": "application/json" }, body: '{"error":"Malformed E2EE envelope."}', failed: true, blocked: true, redactedCount: 0, elapsedMs };
      }
      try {
        const dec = await decryptEnvelope(parsedRpc, e2eeKeyPair.privateKeyPkcs8, { aad: "req" });
        bodyStr = dec.plaintext;
        e2eeReplyPub = isValidPublicKey(dec.replyPub) ? dec.replyPub : "";
        parsedRpc = null;
        if (bodyStr) { try { parsedRpc = JSON.parse(bodyStr); } catch {} }
      } catch {
        log("warn", `🔐 ${prefix}[${shortCallId(reqId)}] E2EE decryption failed (wrong key or tampered ciphertext)`);
        const elapsedMs = Date.now() - started;
        onStats?.({ failed: true, blocked: true, elapsedMs, redactedCount: 0 });
        return { status: 400, headers: { "content-type": "application/json" }, body: '{"error":"E2EE decryption failed (wrong recipient key or tampered ciphertext)."}', failed: true, blocked: true, redactedCount: 0, elapsedMs };
      }
    } else if (e2eeRequired) {
      const elapsedMs = Date.now() - started;
      onStats?.({ failed: true, blocked: true, elapsedMs, redactedCount: 0 });
      return { status: 426, headers: { "content-type": "application/json", [E2EE_HEADER]: E2EE_VERSION }, body: '{"error":"End-to-end encryption (X-PCC-E2EE: v1) is required by this desktop node."}', failed: true, blocked: true, redactedCount: 0, elapsedMs };
    }

    async function wrapE2ee(res) {
      if (!e2eeReplyPub || res.streamed) return compressWireIfAccepted(res, incomingHeaders);
      if ((res.status === 202 || res.status === 204) && !res.body) {
        return { ...res, headers: { ...(res.headers || {}), [E2EE_HEADER]: E2EE_VERSION } };
      }
      const env = await encryptEnvelope(res.body || "", e2eeReplyPub, { aad: "res" });
      return {
        ...res,
        headers: { ...(res.headers || {}), "content-type": "application/json", [E2EE_HEADER]: E2EE_VERSION },
        body: JSON.stringify(env),
        e2ee: true
      };
    }

    const call = callInfoFromRpc(parsedRpc, reqId);
    const callId = shortCallId(call.requestId);
    const name = call.label;
    const incomingLane = headerVal(incomingHeaders, "x-pcc-lane").trim();
    const mcpSessionId = headerVal(incomingHeaders, "mcp-session-id").trim();
    const callCwd = typeof parsedRpc?.params?.arguments?.cwd === "string" ? parsedRpc.params.arguments.cwd : "";
    const { lane, allocated: laneAllocated, activeCount: activeLaneCount } = laneRegistry.acquire({
      key: mcpSessionId,
      preferredLaneId: incomingLane,
      tool: name,
      cwd: callCwd
    });
    const laneTag = formatLaneTag(lane);
    const common = { callId, name, laneId: lane.id, prefix: `${laneTag} ${isE2eeReq ? `${prefix}🔐 ` : prefix}`, started, maxBytes };

    if (laneAllocated && activeLaneCount > 1) {
      log("info", `🧵 ${laneTag} Auto-allocated concurrent lane (active lanes: ${activeLaneCount})`);
    }
    log("info", `🔧 ${common.prefix}[${callId}] ${call.method === "tools/call" ? "Tool: " : "MCP: "}${name} | ${requestBrief(call)}`);
    if (debug) log("debug", "    ↳ Metadata: " + requestDebug(call));
    if (trace) log("warn", "    ↳ Trace args (locally visible): " + safeTraceRequest(call));

    try {
    // 1. Enforce local policy before ANY execution (runs identically after E2EE decryption)
    if (parsedRpc) {
      const verdict = evaluateToolCall(parsedRpc, policy);
      if (!verdict.allowed) {
        log("warn", `🛡️ ${common.prefix}[${callId}] Policy blocked ${name}: ${verdict.reason}`);
        const elapsedMs = Date.now() - started;
        onStats?.({ failed: true, blocked: true, elapsedMs, redactedCount: 0 });
        return wrapE2ee({ status: 200, headers: { "content-type": "application/json" }, body: buildPolicyBlockedResponse(parsedRpc.id, verdict.reason), failed: true, blocked: true, redactedCount: 0, elapsedMs });
      }
    }

    // 2. Zero-hop In-Process Turbo Fast-Path (with optional true progressive SSE streaming for turbo_exec)
    if (turboEngine && parsedRpc?.method === "tools/call" && typeof parsedRpc.params?.name === "string" && turboEngine.canHandleTool(parsedRpc.params.name, parsedRpc.params?.arguments || {})) {
      const { controller, cleanup } = attachTimeoutAbort(reqId, signal, timeoutMs, "Turbo tool", inflightControllers);
      const wantsStream = !e2eeReplyPub
        && parsedRpc.params.name === "turbo_exec"
        && typeof onStreamStart === "function" && typeof onStreamChunk === "function" && typeof onStreamEnd === "function"
        && (headerVal(incomingHeaders, "x-pcc-stream") === "1"
          || (headerVal(incomingHeaders, "accept").toLowerCase().includes("text/event-stream") && parsedRpc.params?._meta?.progressToken !== undefined));

      let streamStarted = false;
      try {
        let onChunk = null;
        if (wantsStream) {
          const progressToken = parsedRpc.params?._meta?.progressToken ?? reqId;
          const extraSecrets = [localGatewayToken || "", ...(getExtraSecrets() || [])].filter(Boolean);
          let seq = 0;
          streamStarted = true;
          onStreamStart({ status: 200, headers: { "content-type": "text/event-stream", "cache-control": "no-store" }, stream: true });
          onChunk = ({ stream, chunk }) => {
            const safe = policy.dlp ? redactSecretsInText(chunk, extraSecrets).text : String(chunk ?? "");
            if (!safe) return;
            const note = { jsonrpc: "2.0", method: "notifications/progress", params: { progressToken, progress: ++seq, message: `[${stream}] ${safe}` } };
            try { onStreamChunk(`data: ${JSON.stringify(note)}\n\n`); } catch {}
          };
        }
        const toolResult = await turboEngine.executeTool(parsedRpc.params.name, parsedRpc.params?.arguments || {}, { signal: controller.signal, onChunk, laneId: lane.id });
        const final = finalizeTurboRpcObject({ ...common, rpcObj: { jsonrpc: "2.0", id: parsedRpc.id ?? null, result: toolResult } });
        if (streamStarted) {
          try { onStreamChunk(`data: ${final.body}\n\n`); } catch {}
          try { onStreamEnd(); } catch {}
          return { ...final, headers: { "content-type": "text/event-stream", "cache-control": "no-store" }, streamed: true };
        }
        return wrapE2ee(final);
      } catch (err) {
        if (streamStarted) {
          const errRpc = { jsonrpc: "2.0", id: parsedRpc.id ?? null, error: { code: -32603, message: String(err?.message || "Turbo execution failed") } };
          try { onStreamChunk(`data: ${JSON.stringify(errRpc)}\n\n`); } catch {}
          try { onStreamEnd(); } catch {}
          return { status: 200, headers: { "content-type": "text/event-stream", "cache-control": "no-store" }, body: "", failed: true, blocked: false, redactedCount: 0, elapsedMs: Date.now() - started, streamed: true };
        }
        throw err;
      } finally {
        cleanup();
      }
    }

    // 3. Instant-ready in-process MCP lifecycle when gateway.mjs is absent or warming up
    const gwReady = Boolean(isGatewayHealthy());
    if (!gwReady && turboEngine && parsedRpc) {
      const m = parsedRpc.method;
      if (m === "initialize" || m === "server/discover") {
        const reqVer = parsedRpc.params?.protocolVersion || headerVal(incomingHeaders, "mcp-protocol-version");
        const protocolVersion = negotiateProtocolVersion(reqVer);
        return wrapE2ee(finalizeTurboRpcObject({
          ...common,
          headers: { "content-type": "application/json", "mcp-protocol-version": protocolVersion },
          rpcObj: {
            jsonrpc: "2.0",
            id: parsedRpc.id ?? null,
            result: {
              protocolVersion,
              ...(m === "server/discover" ? { supportedProtocolVersions: SUPPORTED_PROTOCOL_VERSIONS } : {}),
              capabilities: { tools: { listChanged: true }, resources: {}, prompts: {}, extensions: { ...HUB_EXTENSIONS } },
              serverInfo: { name: "private-desktop-mcp-turbo", version }
            }
          }
        }));
      }
      if (m === "notifications/initialized") {
        const elapsedMs = Date.now() - started;
        onStats?.({ failed: false, blocked: false, elapsedMs, redactedCount: 0, turbo: true });
        return wrapE2ee({ status: 202, headers: {}, body: "", failed: false, blocked: false, redactedCount: 0, elapsedMs, turbo: true });
      }
      if (m === "ping") return wrapE2ee(finalizeTurboRpcObject({ ...common, rpcObj: { jsonrpc: "2.0", id: parsedRpc.id ?? null, result: {} } }));
      if (m === "resources/list") return wrapE2ee(finalizeTurboRpcObject({ ...common, rpcObj: { jsonrpc: "2.0", id: parsedRpc.id ?? null, result: { resources: [] } } }));
      if (m === "prompts/list") return wrapE2ee(finalizeTurboRpcObject({ ...common, rpcObj: { jsonrpc: "2.0", id: parsedRpc.id ?? null, result: { prompts: [] } } }));
      if (m === "tools/list") {
        const filtered = filterToolsListBody(JSON.stringify({ jsonrpc: "2.0", id: parsedRpc.id ?? null, result: { tools: turboEngine.getAdvertisedTools({ gatewayReady: false }) } }), "application/json", policy);
        return wrapE2ee(finalizeTextResponse({ ...common, status: 200, headers: { "content-type": "application/json" }, body: filtered, isTurbo: true }));
      }
    }

    if (!gwReady) {
      log("error", `❌ ${common.prefix}[${callId}] ${name} | Local gateway unavailable`);
      const elapsedMs = Date.now() - started;
      onStats?.({ failed: true, blocked: false, elapsedMs, redactedCount: 0 });
      return wrapE2ee({ status: 503, headers: { "content-type": "application/json" }, body: '{"error":"Local MCP gateway is currently restarting; retry shortly."}', failed: true, blocked: false, redactedCount: 0, elapsedMs });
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

    return wrapE2ee(finalizeTextResponse({ ...common, status, headers: forwardHeaders, body: respBody, isTurbo: false }));
    } finally {
      laneRegistry.release(lane.id, { tool: name, cwd: callCwd });
    }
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

  return { forwardRequest, getToolManifest, getLanes: () => laneRegistry.list(), getHistory };
}

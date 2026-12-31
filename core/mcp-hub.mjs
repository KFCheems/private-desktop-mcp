export const HUB_PROTOCOL_VERSION = 4;
export const SUPPORTED_PROTOCOL_VERSIONS = ["2026-07-28", "2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];
export const DEFAULT_HUB_VERSION = "1.8.0";
export const HUB_EXTENSIONS = {
  tasks: { list: true, get: true, result: true, cancel: true, subscribe: true },
  files: { maxInlineBytes: 262144, upload: true, download: true, sha256: true }
};

export function negotiateProtocolVersion(requested = "") {
  const req = String(requested || "").trim();
  if (!req) return SUPPORTED_PROTOCOL_VERSIONS[0];
  if (SUPPORTED_PROTOCOL_VERSIONS.includes(req)) return req;
  if (/^\d{4}-\d{2}-\d{2}$/.test(req)) {
    const match = SUPPORTED_PROTOCOL_VERSIONS.find((v) => v <= req);
    return match || SUPPORTED_PROTOCOL_VERSIONS[SUPPORTED_PROTOCOL_VERSIONS.length - 1];
  }
  return SUPPORTED_PROTOCOL_VERSIONS[0];
}
export const WS_CHUNK_SIZE = 256 * 1024;
const MAX_REASSEMBLED_BYTES = 16 * 1024 * 1024;

export const LIST_CACHE_HINTS = {
  "tools/list": { ttlMs: 30000, cacheScope: "private" },
  "resources/list": { ttlMs: 60000, cacheScope: "public" },
  "prompts/list": { ttlMs: 60000, cacheScope: "public" },
  "resources/read:relay://devices": { ttlMs: 5000, cacheScope: "private" },
  "resources/read:relay://status": { ttlMs: 5000, cacheScope: "private" },
  "resources/read:relay://audit": { ttlMs: 2000, cacheScope: "private" }
};

export function computeWeakEtag(text) {
  const s = String(text ?? "");
  let h = 0x811c9dc5;
  for (let i = 0; i < s.length; i++) {
    h ^= s.charCodeAt(i);
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return `W/"${h.toString(16).padStart(8, "0")}-${s.length.toString(16)}"`;
}

export const READONLY_UPSTREAM_TOOLS = new Set([
  "read_file", "read_multiple_files", "list_directory", "get_file_info",
  "start_search", "get_more_search_results", "list_searches", "stop_search",
  "list_processes", "list_sessions", "read_process_output",
  "get_config", "get_usage_stats", "get_recent_tool_calls", "get_prompts",
  "turbo_read_files", "turbo_search", "turbo_sysinfo", "turbo_tree", "turbo_git", "turbo_screenshot", "turbo_annotate",
  "turbo_locate", "turbo_symbol", "turbo_tailnet_peers", "turbo_read_batch", "turbo_batch"
]);

export function isCallPermittedUnderReadOnlyLock(mcpName, args = {}, depth = 0) {
  if (!mcpName) return false;
  if (mcpName === "turbo_batch" || mcpName === "turbo_read_batch") {
    if (depth > 0 || !Array.isArray(args?.calls) || args.calls.length === 0 || args.calls.length > 32) return false;
    return args.calls.every((sub) => {
      const t = typeof sub?.tool === "string" ? sub.tool : typeof sub?.name === "string" ? sub.name : "";
      return t && t !== "turbo_batch" && t !== "turbo_read_batch" && isCallPermittedUnderReadOnlyLock(t, sub?.arguments || {}, depth + 1);
    });
  }
  if (mcpName === "turbo_tailnet_call") {
    return depth === 0 && isCallPermittedUnderReadOnlyLock(typeof args?.tool === "string" ? args.tool : "", args?.arguments || {}, 1);
  }
  if (mcpName === "turbo_job") {
    const act = String(args?.action || "list").toLowerCase();
    return act === "list" || act === "status" || act === "output";
  }
  if (mcpName === "turbo_fs") {
    return String(args?.action || "").toLowerCase() === "stat";
  }
  if (mcpName === "turbo_file_transfer") {
    const act = String(args?.action || "").toLowerCase();
    return act === "prepare_download" || act === "verify_upload";
  }
  return READONLY_UPSTREAM_TOOLS.has(mcpName);
}

const RO_ANN = { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false };
const MUT_IDEM_ANN = { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false };
const metaTool = (name, description, properties = {}, required = [], annotations = RO_ANN) => ({
  name, description,
  inputSchema: { type: "object", properties, ...(required.length ? { required } : {}), additionalProperties: false },
  annotations
});

export const RELAY_META_TOOLS = [
  metaTool("relay_list_devices", "List paired or discovered remote desktop devices, active per-connection sessions (sessionId, cwd, mode), active multiplexed chat lanes, online status, transport, platform, version, read-only lock, and active selection."),
  metaTool("relay_select_device", "Select the active target desktop device or specific PCC session for subsequent tool calls (scoped to this MCP chat session when Mcp-Session-Id is present). Accepts device_id, device_name, session_id, or 'deviceName#sessionId'.", {
    device_id: { type: "string", description: "Exact paired or discovered device ID (or deviceId:sessionId)" },
    device_name: { type: "string", description: "Case-insensitive device name, Tailscale hostname, or 'deviceName#sessionId'" },
    session_id: { type: "string", description: "Optional PCC connection session ID (e.g. 'a3f9c2' or custom --session tag)" }
  }, [], MUT_IDEM_ANN),
  metaTool("relay_ping_device", "Ping an online device or specific PCC session over the active transport (Cloudflare WebSocket or Tailscale P2P) and return RTT latency and gateway health.", {
    device_id: { type: "string", description: "Optional target device ID (or deviceId:sessionId)" },
    device_name: { type: "string", description: "Optional target device name or 'deviceName#sessionId'" },
    session_id: { type: "string", description: "Optional PCC connection session ID" }
  }),
  metaTool("relay_set_device_policy", "Configure device settings on the hub: toggle read-only lock, rename the device, or gracefully shut down the remote PCC agent.", {
    device_id: { type: "string", description: "Target device ID" },
    device_name: { type: "string", description: "Target device name" },
    read_only: { type: "boolean", description: "Set true to lock device to read-only tools, false to unlock" },
    new_name: { type: "string", description: "Optional new display name (max 40 chars)" },
    shutdown: { type: "boolean", description: "Set true to send a graceful shutdown signal to the online PCC device agent" }
  }, [], MUT_IDEM_ANN),
  metaTool("relay_recent_activity", "View recent sanitized hub audit metadata (timestamps, actor, device, tool name, status, duration). Never exposes file contents or command output.", {
    limit: { type: "integer", minimum: 1, maximum: 50, description: "Number of recent entries (default 20)" }
  }),
  metaTool("relay_read_batch", "Execute up to 20 strictly READ-ONLY tool calls concurrently across one or multiple connected devices in ONE MCP round-trip.", {
    calls: {
      type: "array", minItems: 1, maxItems: 20,
      items: {
        type: "object",
        properties: {
          tool: { type: "string", description: "Read-only tool name (e.g. turbo_read_files, turbo_locate, turbo_symbol, turbo_search, turbo_tree, turbo_sysinfo, relay_list_devices)" },
          arguments: { type: "object", description: "Arguments object for the read-only tool" },
          device: { type: "string", description: "Optional target device ID or name (overrides selected device)" }
        },
        required: ["tool"]
      }
    }
  }, ["calls"], RO_ANN),
  metaTool("relay_batch", "Execute up to 20 tool calls (including writes/shell) across one or multiple connected desktop devices in ONE single MCP round-trip (parallel by default, or sequential pipeline with sequential=true + ${steps[i].trim} variable passing + stop_on_error=true for edit->build->test->deploy in ONE approval).", {
    calls: {
      type: "array", minItems: 1, maxItems: 20,
      items: {
        type: "object",
        properties: {
          tool: { type: "string", description: "Tool name to execute" },
          arguments: { type: "object", description: "Arguments object for the tool (supports ${steps[i].text}, ${steps[i].trim}, ${steps[i].first_line}, ${steps[i].last_line}, ${steps[i].json.key} when sequential=true)" },
          device: { type: "string", description: "Optional target device ID or name (overrides selected device)" }
        },
        required: ["tool"]
      }
    },
    sequential: { type: "boolean", description: "Execute calls strictly in order as a pipeline instead of in parallel (default false). Ideal for multi-step workflows in ONE approval." },
    stop_on_error: { type: "boolean", description: "When sequential=true, abort remaining calls on first failure (default true)." },
    continue_on_error: { type: "boolean", description: "Alias for stop_on_error=false." }
  }, ["calls"], { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true }),
  metaTool("relay_transfer", "Zero-Token cross-device streaming binary/text file transfer between any two online desktop nodes (Tailscale P2P direct AES-256-GCM first, automatic Worker chunked-relay fallback) with end-to-end SHA-256 verification.", {
    source_device: { type: "string", description: "Source device ID, name, or session (e.g. 'kfcheemsFedora')" },
    source_path: { type: "string", description: "Source file path on source_device" },
    dest_device: { type: "string", description: "Destination device ID, name, or session (e.g. 'DESKTOP-TT4QAPO')" },
    dest_path: { type: "string", description: "Destination file path on dest_device" },
    p2p: { type: "boolean", description: "Try Tailscale P2P direct streaming first before Worker relay fallback (default true)" },
    chunk_size: { type: "integer", minimum: 16384, maximum: 2097152, description: "Fallback relay chunk size in bytes (default 524288 = 512 KiB)" },
    verify: { type: "boolean", description: "Verify final destination SHA-256 against source SHA-256 (default true)" }
  }, ["source_device", "source_path", "dest_device", "dest_path"], { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: true }),
  metaTool("relay_fleet_upgrade", "One-click parallel rolling upgrade of Pure-Rust pcc across all (or selected) online desktop nodes with SHA-256 verification and optional detached service restart.", {
    devices: { type: "array", items: { type: "string" }, description: "Optional list of target device IDs or names; defaults to ALL currently online devices." },
    tag: { type: "string", description: "Optional GitHub release tag (e.g. 'v2.3.0'); defaults to latest release." },
    restart: { type: "boolean", description: "Automatically schedule a clean detached pcc restart on each upgraded node (default true)." }
  }, [], { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: true }),
  metaTool("relay_playbook", "Server-side multi-device Playbook macros: list, save, delete, or run reusable workflows (built-in: fleet_health, git_ship, cross_sync_file; plus custom playbooks) in ONE tool call.", {
    action: { type: "string", enum: ["list", "run", "save", "delete"], description: "Playbook action" },
    name: { type: "string", description: "Playbook name (e.g. 'fleet_health', 'git_ship', 'cross_sync_file', or custom name)" },
    params: { type: "object", description: "Parameters for built-in playbooks or {{key}} template substitution in custom playbooks" },
    description: { type: "string", description: "Human-readable description when action='save'" },
    steps: {
      type: "array",
      description: "Ordered tool call steps when action='save'",
      items: {
        type: "object",
        properties: {
          device: { type: "string" },
          tool: { type: "string" },
          arguments: { type: "object" }
        },
        required: ["tool"]
      }
    }
  }, ["action"], { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true })
];

export const MINIMAL_PROFILE_TOOLS = new Set([
  "turbo_exec", "turbo_read_files", "turbo_edit", "turbo_search", "turbo_script", "turbo_mem", "turbo_await",
  "turbo_batch", "turbo_read_batch",
  "relay_list_devices", "relay_batch", "relay_read_batch", "relay_playbook"
]);

export const RELAY_RESOURCES = [
  { uri: "relay://devices", name: "Paired & Discovered Desktop Devices", description: "Live inventory of desktop devices, online state, transport, OS/arch, read-only locks, and selection.", mimeType: "application/json" },
  { uri: "relay://status", name: "Relay / Hub & Security Posture", description: "Relay or Tailnet Hub version, supported protocol features, auth mode, and online device count.", mimeType: "application/json" },
  { uri: "relay://audit", name: "Recent Sanitized Tool Audit Log", description: "Recent metadata-only tool call audit entries.", mimeType: "application/json" }
];

export const RELAY_PROMPTS = [
  { name: "multi-device-triage", description: "Inspect paired or Tailscale-discovered desktop devices, check connectivity/latency, and route tasks safely.", arguments: [{ name: "task", description: "Optional goal or investigation across devices", required: false }] },
  { name: "safe-remote-maintenance", description: "Perform remote desktop file or shell maintenance with read-only preflight, explicit device targeting, and audit review.", arguments: [{ name: "target_device", description: "Target device name or ID", required: false }, { name: "operation", description: "Maintenance operation to execute", required: true }] }
];

export const RELAY_META_NAMES = new Set(RELAY_META_TOOLS.map((t) => t.name));
export const RELAY_PROMPT_NAMES = new Set(RELAY_PROMPTS.map((p) => p.name));
export const DEVICE_PARAM_SCHEMA = { type: "string", description: "Optional target device or PCC session for this single call: device ID, name, session ID (e.g. 'a3f9c2'), or 'deviceName#sessionId' (overrides currently selected target)." };

export const escHtml = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
export const jsonResponse = (v, s = 200, extraHeaders = {}) => new Response(JSON.stringify(v), { status: s, headers: { "content-type": "application/json", "cache-control": "no-store", ...extraHeaders } });

export function constantTimeEqual(a, b) {
  const sa = String(a || ""), sb = String(b || "");
  if (sa.length !== sb.length) return false;
  let diff = 0;
  for (let i = 0; i < sa.length; i++) diff |= sa.charCodeAt(i) ^ sb.charCodeAt(i);
  return diff === 0;
}

export const sanitizeLabel = (v, fallback = "Device", max = 48) => String(v || "").replace(/[^a-zA-Z0-9_. -]/g, "").trim().slice(0, max) || fallback;
export const sanitizeShort = (v, max = 32) => String(v || "").replace(/[^a-zA-Z0-9._+-]/g, "").slice(0, max);
export const sanitizeDeviceId = (v, max = 64) => String(v || "").replace(/[^a-zA-Z0-9._:+-]/g, "").slice(0, max);

export function normalizeAuditEntry({ actor = "", deviceId = "", deviceName = "", mcpMethod = "", mcpName = "", status = 200, durationMs = 0, ok = true, error = "" }, defaultActor = "unknown") {
  return {
    ts: new Date().toISOString(),
    actor: String(actor || defaultActor).slice(0, 120),
    deviceId: String(deviceId || "").slice(0, 64),
    deviceName: String(deviceName || "").slice(0, 64),
    mcpMethod: String(mcpMethod || "").slice(0, 80),
    mcpName: String(mcpName || "").slice(0, 80),
    status: Number(status) || 0,
    durationMs: Math.max(0, Math.round(Number(durationMs) || 0)),
    ok: Boolean(ok),
    error: String(error || "").slice(0, 180)
  };
}

export async function runPool(items, concurrency, fn) {
  const out = new Array(items.length);
  let idx = 0;
  await Promise.all(Array.from({ length: Math.min(concurrency, items.length) }, async () => {
    while (idx < items.length) { const i = idx++; out[i] = await fn(items[i], i); }
  }));
  return out;
}

export const jsonRpcPayload = (id, payload, isError = false) => ({
  jsonrpc: "2.0",
  id: id ?? null,
  result: {
    content: [{ type: "text", text: typeof payload === "string" ? payload : JSON.stringify(payload, null, 2) }],
    ...(typeof payload === "object" && payload !== null ? { structuredContent: payload } : {}),
    isError
  }
});
export const jsonRpcResult = (id, payload, isError = false) => jsonResponse(jsonRpcPayload(id, payload, isError));

export function sanitizeContext(raw) {
  if (!raw || typeof raw !== "object") return null;
  const out = {};
  for (const [k, max] of [["username", 64], ["shell", 32], ["cwd", 260], ["homeDir", 200], ["gitBranch", 64], ["nativeEngine", 24]]) {
    const val = String(raw[k] || "").replace(/[\r\n\t\x00-\x1f]/g, " ").trim().slice(0, max);
    if (val) out[k] = val;
  }
  if (typeof raw.ripgrep === "boolean") out.ripgrep = raw.ripgrep;
  if (typeof raw.indexTruncated === "boolean") out.indexTruncated = raw.indexTruncated;
  if (Number.isFinite(raw.indexedFiles) && raw.indexedFiles >= 0) out.indexedFiles = Math.floor(raw.indexedFiles);
  if (Number.isFinite(raw.indexedSymbols) && raw.indexedSymbols >= 0) out.indexedSymbols = Math.floor(raw.indexedSymbols);
  return Object.keys(out).length > 0 ? out : null;
}

export function sanitizePublicKey(raw) {
  const s = String(raw || "").trim();
  return /^pcc_pub_[A-Za-z0-9_-]{40,64}$/.test(s) ? s : "";
}

export function resolveEffectiveTargetDevice(devices = []) {
  const online = devices.filter((d) => d.online);
  const selected = devices.find((d) => d.selected) || null;
  if (selected?.online) return { target: selected, autoFallback: false };
  if (online.length === 1) return { target: online[0], autoFallback: Boolean(selected && !selected.online) };
  return { target: selected, autoFallback: false };
}

export function buildRelayInstructions(devices = [], { version = DEFAULT_HUB_VERSION, hubLabel = "Private Desktop MCP Relay", extraHint = "" } = {}) {
  const online = devices.filter((d) => d.online);
  const { target: activeTarget, autoFallback } = resolveEffectiveTargetDevice(devices);
  const summary = devices.length
    ? devices.map((d) => {
        const tags = [d.online ? "ONLINE" : "offline", d.platform || "unknown", d.transport || "", d.readOnly || d.clientMode === "READONLY" ? "READONLY" : "", d.e2eePublicKey ? "E2EE" : "", d.selected ? "SELECTED" : ""].filter(Boolean);
        if (Array.isArray(d.sessions) && d.sessions.length > 1) {
          const sessList = d.sessions.map((s) => `#${s.sessionId}${s.context?.cwd ? ` [cwd=${s.context.cwd}]` : ""}`).join(", ");
          return `${d.name} (${String(d.id).slice(0, 8)}…: ${tags.join(", ")}, ${d.sessions.length} sessions: ${sessList})`;
        }
        const c = d.context;
        const cp = c ? [c.username && `user=${c.username}`, c.shell && `shell=${c.shell}`, c.cwd && `cwd=${c.cwd}`, c.gitBranch && `git=${c.gitBranch}`, c.indexedFiles && `idx=${c.indexedFiles}f/${c.indexedSymbols || 0}s${c.indexTruncated ? " TRUNCATED" : ""}`].filter(Boolean) : [];
        const sessSuffix = d.online && d.sessionId && d.sessionId !== "default" ? `#${d.sessionId}` : "";
        return `${d.name}${sessSuffix} (${String(d.id).slice(0, 8)}…: ${tags.join(", ")})${cp.length ? ` [${cp.join(", ")}]` : ""}`;
      }).join("; ")
    : "none connected yet";
  const activeSessSuffix = activeTarget?.sessionId && activeTarget.sessionId !== "default" ? `#${activeTarget.sessionId}` : "";
  return (
    `[${hubLabel} v${version}] Devices (${online.length}/${devices.length} online): ${summary}. ` +
    (activeTarget ? `Active target: ${activeTarget.name}${activeSessSuffix} (${activeTarget.id})${autoFallback ? " [auto-fallback; previously selected device offline]" : ""}. ` : "") +
    "Playbook (minimize cloud round-trips & approval prompts): 1) Read-only exploration: ALWAYS batch with `turbo_read_batch` / `relay_read_batch` (readOnlyHint=true, zero-friction); " +
    "2) Multi-step write/edit/build/test/deploy workflows: ALWAYS pack dependent steps into ONE `turbo_batch(sequential:true, checkpoint:true)` or `relay_batch(sequential:true)` call (supports `${steps[i].trim}` / `${steps[i].json.key}` variable passing & `rollback_on_error:true`) so the user approves ONCE per workflow; " +
    "3) Cross-device file copy: ALWAYS use `relay_transfer` (zero-Token streaming with SHA-256 verification) instead of base64 in chat; " +
    "4) Desktop GUI control: `turbo_screenshot` + `turbo_gui` (`windows`, `focus`, `ui_tree`, `click`, `type_text`, `hotkey`) + `turbo_clipboard`; " +
    "5) Files/data/config: `turbo_locate`, `turbo_symbol`, `turbo_tree`, `turbo_search`, `turbo_read_files` (returns 8-char hash & supports `since_hash` UNCHANGED/diff delta reads + http(s) URLs), `turbo_edit`, `turbo_patch_data`, `turbo_checkpoint`, `turbo_config`; " +
    "6) Multi-device: `relay_list_devices`, `relay_select_device`, `relay_ping_device`, `relay_set_device_policy`, `relay_fleet_upgrade`, `_device`. " +
    "Resources `relay://devices`, `relay://status`, `relay://audit` are always available." + (extraHint ? ` ${extraHint}` : "")
  );
}

export function transformRpcJsonOrSse(bodyText, contentType, transformObj) {
  if (String(contentType || "").toLowerCase().includes("text/event-stream")) {
    let changed = false;
    const updated = String(bodyText || "").split(/\r?\n/).map((line) => {
      if (!line.startsWith("data:")) return line;
      const raw = line.slice(5).trim();
      if (!raw || raw === "[DONE]") return line;
      try { const m = transformObj(JSON.parse(raw)); if (m) { changed = true; return "data: " + JSON.stringify(m); } } catch {}
      return line;
    });
    return changed ? updated.join("\n") : bodyText;
  }
  try { const m = transformObj(JSON.parse(String(bodyText || ""))); return m ? JSON.stringify(m) : bodyText; }
  catch { return bodyText; }
}

export function injectMetaToolsIntoBody(bodyText, contentType = "", profile = "full") {
  const isMinimal = String(profile || "full").toLowerCase() === "minimal";
  return transformRpcJsonOrSse(bodyText, contentType, (obj) => {
    if (!Array.isArray(obj?.result?.tools)) return null;
    const augmented = obj.result.tools.map((tool) => {
      if (!tool || typeof tool !== "object" || RELAY_META_NAMES.has(tool.name)) return tool;
      const schema = tool.inputSchema && typeof tool.inputSchema === "object" ? tool.inputSchema : { type: "object", properties: {} };
      const props = schema.properties && typeof schema.properties === "object" ? schema.properties : {};
      return Object.hasOwn(props, "_device") ? tool : { ...tool, inputSchema: { ...schema, type: schema.type || "object", properties: { ...props, _device: DEVICE_PARAM_SCHEMA } } };
    });
    const existing = new Set(augmented.map((t) => t?.name));
    let merged = [...augmented, ...RELAY_META_TOOLS.filter((t) => !existing.has(t.name))];
    if (isMinimal) merged = merged.filter((t) => MINIMAL_PROFILE_TOOLS.has(t?.name));
    return { ...obj, result: { ...obj.result, tools: merged, ...LIST_CACHE_HINTS["tools/list"] } };
  });
}

export function enrichInitializeBody(bodyText, contentType = "", devices = [], meta = {}, isDiscover = false) {
  const relayNote = buildRelayInstructions(devices, meta);
  return transformRpcJsonOrSse(bodyText, contentType, (obj) => {
    if (!obj?.result || typeof obj.result !== "object") return null;
    const prev = typeof obj.result.instructions === "string" ? obj.result.instructions.trim() : "";
    const cap = obj.result.capabilities && typeof obj.result.capabilities === "object" ? obj.result.capabilities : {};
    const exts = cap.extensions && typeof cap.extensions === "object" ? cap.extensions : {};
    return {
      ...obj,
      result: {
        ...obj.result,
        ...(isDiscover ? { supportedProtocolVersions: SUPPORTED_PROTOCOL_VERSIONS } : {}),
        capabilities: {
          ...cap,
          tools: cap.tools || {},
          resources: cap.resources || {},
          prompts: cap.prompts || {},
          extensions: { ...exts, ...HUB_EXTENSIONS }
        },
        instructions: prev ? `${relayNote}\n\n${prev}` : relayNote
      }
    };
  });
}

export const injectRelayResourcesIntoBody = (bodyText, ct = "") =>
  transformRpcJsonOrSse(bodyText, ct, (obj) =>
    Array.isArray(obj?.result?.resources)
      ? { ...obj, result: { ...obj.result, resources: [...RELAY_RESOURCES, ...obj.result.resources.filter((r) => r && !RELAY_RESOURCES.some((rr) => rr.uri === r.uri))], ...LIST_CACHE_HINTS["resources/list"] } }
      : null
  );

export const injectRelayPromptsIntoBody = (bodyText, ct = "") =>
  transformRpcJsonOrSse(bodyText, ct, (obj) =>
    Array.isArray(obj?.result?.prompts)
      ? { ...obj, result: { ...obj.result, prompts: [...RELAY_PROMPTS, ...obj.result.prompts.filter((p) => p && !RELAY_PROMPT_NAMES.has(p.name))], ...LIST_CACHE_HINTS["prompts/list"] } }
      : null
  );

function bindDeviceSession(device, session) {
  if (!session) return device;
  return {
    ...device,
    sessionId: session.sessionId,
    connKey: session.connKey || `${device.id}:${session.sessionId}`,
    online: true,
    ...(session.context ? { context: session.context } : {}),
    ...(session.clientMode ? { clientMode: session.clientMode } : {}),
    ...(session.cliVersion ? { cliVersion: session.cliVersion } : {}),
    ...(session.e2eePublicKey ? { e2eePublicKey: session.e2eePublicKey } : {})
  };
}

export function resolveDeviceFromList(devices = [], query = "") {
  const q = String(query || "").trim();
  if (!q) return { error: "Empty device target", status: 400 };

  // 1. Exact connKey (<deviceId>:<sessionId>) match
  for (const d of devices) {
    const sess = Array.isArray(d.sessions) ? d.sessions.find((s) => s.connKey === q || `${d.id}:${s.sessionId}` === q) : null;
    if (sess) return { device: bindDeviceSession(d, sess) };
  }

  // 2. Explicit "<device>#<sessionId>" or "<device>:<sessionId>" match
  const hashIdx = q.indexOf("#");
  const colonIdx = hashIdx === -1 ? q.lastIndexOf(":") : -1;
  const splitIdx = hashIdx > 0 ? hashIdx : colonIdx > 0 ? colonIdx : -1;
  if (splitIdx > 0) {
    const devPart = q.slice(0, splitIdx).trim();
    const sessPart = q.slice(splitIdx + 1).trim();
    if (devPart && sessPart) {
      const base = resolveDeviceFromList(devices, devPart);
      if (base.device) {
        const sessLower = sessPart.toLowerCase();
        const sessions = Array.isArray(base.device.sessions) ? base.device.sessions : [];
        const matched = sessions.find((s) => String(s.sessionId || "").toLowerCase() === sessLower);
        if (matched) return { device: bindDeviceSession(base.device, matched) };
        return { error: `Session "${sessPart}" is not online on device "${base.device.name}"`, status: 404 };
      }
    }
  }

  // 3. Exact deviceId match
  const byId = devices.find((d) => d.id === q);
  if (byId) return { device: byId };

  // 4. Case-insensitive device name match (prefer unique online device over stale offline duplicates)
  const lower = q.toLowerCase();
  const byName = devices.filter((d) => String(d.name || "").toLowerCase() === lower);
  if (byName.length === 1) return { device: byName[0] };
  if (byName.length > 1) {
    const onlineByName = byName.filter((d) => d.online);
    if (onlineByName.length === 1) return { device: onlineByName[0] };
    return { error: `Ambiguous device name "${q}" matches ${byName.length} devices; specify device_id instead`, status: 409 };
  }

  // 5. Tailscale host/dns match (prefer unique online device over stale offline duplicates)
  const byHost = devices.filter((d) => {
    const dns = String(d.dnsName || "").toLowerCase(), host = String(d.hostName || "").toLowerCase(), shortDns = dns ? dns.split(".")[0] : "";
    return (dns && dns === lower) || (host && host === lower) || (shortDns && shortDns === lower);
  });
  if (byHost.length === 1) return { device: byHost[0] };
  if (byHost.length > 1) {
    const onlineByHost = byHost.filter((d) => d.online);
    if (onlineByHost.length === 1) return { device: onlineByHost[0] };
    return { error: `Ambiguous device host "${q}" matches ${byHost.length} devices; specify device_id instead`, status: 409 };
  }

  // 6. Standalone sessionId match across all online sessions (e.g. "a3f9c2" or "game")
  const bySess = [];
  for (const d of devices) {
    for (const s of Array.isArray(d.sessions) ? d.sessions : []) {
      if (String(s.sessionId || "").toLowerCase() === lower) bySess.push(bindDeviceSession(d, s));
    }
  }
  if (bySess.length === 1) return { device: bySess[0] };
  if (bySess.length > 1) return { error: `Ambiguous session "${q}" matches ${bySess.length} devices; specify "<device_name>#${q}" instead`, status: 409 };

  return { error: `Unknown device or session "${q}"`, status: 404 };
}

export function buildEdgeInitializePayload(rpc, devices = [], { serverName = "private-desktop-mcp-relay", version = DEFAULT_HUB_VERSION, hubLabel = "Private Desktop MCP Relay", extraHint = "", headerProtocolVersion = "" } = {}) {
  const reqVer = rpc?.params?.protocolVersion || headerProtocolVersion;
  const isDiscover = rpc?.method === "server/discover";
  return {
    jsonrpc: "2.0",
    id: rpc?.id ?? null,
    result: {
      protocolVersion: negotiateProtocolVersion(reqVer),
      ...(isDiscover ? { supportedProtocolVersions: SUPPORTED_PROTOCOL_VERSIONS } : {}),
      capabilities: {
        tools: { listChanged: false },
        resources: {},
        prompts: {},
        extensions: { ...HUB_EXTENSIONS }
      },
      serverInfo: { name: serverName, version },
      instructions: buildRelayInstructions(devices, { version, hubLabel, extraHint })
    }
  };
}

export function buildRelayPromptText(name, args = {}, devices = [], meta = {}) {
  const instructions = buildRelayInstructions(devices, meta);
  if (name === "multi-device-triage") {
    return `${instructions}\n\nFollow this multi-device triage workflow:\n1. Call \`relay_list_devices\`.\n2. Call \`relay_ping_device\` on relevant online devices.\n3. Use \`_device\` on read-only calls to gather evidence without changing global selection.` + (args.task ? `\n\nUser task: ${args.task}` : "");
  }
  if (name === "safe-remote-maintenance") {
    return `${instructions}\n\nFollow this safe remote maintenance workflow:\n1. Confirm target device (${args.target_device || "currently selected device"}) via \`relay_list_devices\`.\n2. Run read-only discovery before making modifications.\n3. Confirm destructive paths/commands with the user.\n4. Verify outcome and inspect \`relay_recent_activity\`.` + (args.operation ? `\n\nRequested operation: ${args.operation}` : "");
  }
  return "";
}

function buildSelfHealingErrorObj({ rpc, devices = [], reasonCode, humanMessage, status, connectCommand }) {
  const onlineDevices = devices.filter((d) => d.online).map((d) => ({ id: d.id, name: d.name, platform: d.platform, readOnly: d.readOnly, ...(d.transport ? { transport: d.transport } : {}) }));
  const selectedDeviceId = devices.find((d) => d.selected)?.id || null;
  const nextActions = onlineDevices.length > 1
    ? [`Call relay_select_device with one of: ${onlineDevices.map((d) => `${d.name} (${d.id})`).join(", ")}`, 'Or pass `_device: "<device_name_or_id>"` in tool call arguments.']
    : onlineDevices.length === 1
      ? [`Call relay_select_device with device_id "${onlineDevices[0].id}" (${onlineDevices[0].name}), or pass \`_device: "${onlineDevices[0].name}"\`.`]
      : ["No desktop device is currently online.", `Start connector: \`${connectCommand}\``, "Call `relay_list_devices` to check when it comes online."];
  return rpc?.method === "tools/call"
    ? { status: 200, payload: jsonRpcPayload(rpc.id, { error: humanMessage, errorCode: reasonCode, httpStatus: status, selectedDeviceId, onlineDevices, pairedDevicesCount: devices.length, nextActions }, true) }
    : { status, payload: { error: humanMessage, errorCode: reasonCode, onlineDevices, nextActions } };
}

export function buildSelfHealingDeviceErrorPayload(opts) {
  const { status, payload } = buildSelfHealingErrorObj({ connectCommand: "npx --yes --prefer-online --package=@juexibobi/private-desktop-mcp@latest -- private-desktop-mcp connect", ...opts });
  return jsonResponse(payload, status);
}

/**
 * Sends a JSON WebSocket frame, automatically splitting bodies larger than `chunkSize`
 * into `<prefix>_start` / `<prefix>_chunk` / `<prefix>_end` frames so payloads can safely
 * exceed Cloudflare Workers' 1 MiB single-message WebSocket frame ceiling.
 */
export function sendChunkedWsFrame(ws, baseMeta, bodyStr, { singleKind, startKind, chunkKind, endKind, chunkSize = WS_CHUNK_SIZE }) {
  const text = String(bodyStr || "");
  if (text.length <= chunkSize) {
    ws.send(JSON.stringify({ kind: singleKind, ...baseMeta, body: text }));
    return 1;
  }
  ws.send(JSON.stringify({ kind: startKind, ...baseMeta }));
  let seq = 0;
  for (let offset = 0; offset < text.length; offset += chunkSize) {
    ws.send(JSON.stringify({ kind: chunkKind, id: baseMeta.id, seq: seq++, data: text.slice(offset, offset + chunkSize) }));
  }
  ws.send(JSON.stringify({ kind: endKind, id: baseMeta.id, totalSeq: seq }));
  return seq;
}

async function gunzipBytesToUtf8(bytes) {
  const ds = new DecompressionStream("gzip");
  const writer = ds.writable.getWriter();
  writer.write(bytes);
  writer.close();
  return await new Response(ds.readable).text();
}

async function gunzipBase64ToUtf8(b64) {
  const binStr = atob(String(b64 || ""));
  const bytes = new Uint8Array(binStr.length);
  for (let i = 0; i < binStr.length; i++) bytes[i] = binStr.charCodeAt(i);
  return await gunzipBytesToUtf8(bytes);
}

/**
 * Decode a native WebSocket binary frame (`PCCB` v1 + raw/gzip payload, zero Base64).
 */
export async function decodeBinaryWsFrame(rawMessage) {
  let bytes;
  if (rawMessage instanceof Uint8Array) bytes = rawMessage;
  else if (rawMessage instanceof ArrayBuffer) bytes = new Uint8Array(rawMessage);
  else if (ArrayBuffer.isView(rawMessage)) bytes = new Uint8Array(rawMessage.buffer, rawMessage.byteOffset, rawMessage.byteLength);
  else return null;
  if (bytes.byteLength < 10) return null;
  if (bytes[0] !== 0x50 || bytes[1] !== 0x43 || bytes[2] !== 0x43 || bytes[3] !== 0x42) return null; // "PCCB"
  if (bytes[4] !== 1) return null; // version 1
  const codec = bytes[5]; // 0 = raw, 1 = gzip
  const metaLen = new DataView(bytes.buffer, bytes.byteOffset + 6, 4).getUint32(0, false);
  if (10 + metaLen > bytes.byteLength) return null;
  const metaText = new TextDecoder().decode(bytes.subarray(10, 10 + metaLen));
  const meta = JSON.parse(metaText);
  const payload = bytes.subarray(10 + metaLen);
  let body;
  if (codec === 1 && typeof DecompressionStream === "function") {
    body = await gunzipBytesToUtf8(payload);
  } else {
    body = new TextDecoder().decode(payload);
  }
  return { meta, body };
}

async function decodeWireResponse(status, headers, body) {
  const hdrs = { ...(headers || {}) };
  let encKey = "";
  for (const k of Object.keys(hdrs)) {
    if (k.toLowerCase() === "x-pcc-encoding") { encKey = k; break; }
  }
  if (encKey && String(hdrs[encKey] || "").toLowerCase() === "gzip" && typeof DecompressionStream === "function") {
    try {
      const decoded = await gunzipBase64ToUtf8(body);
      delete hdrs[encKey];
      return { status, headers: hdrs, body: decoded };
    } catch {}
  }
  return { status, headers: hdrs, body };
}

export function createWsRpcChannel({ defaultTimeoutMs = 75000, onManifest = null } = {}) {
  const inflight = new Map();
  const pings = new Map();
  const encoder = new TextEncoder();

  function request(ws, { method, headers, body, signal, timeoutMs = defaultTimeoutMs, allowStream = false }) {
    const reqId = crypto.randomUUID();
    const cleanHeaders = {};
    for (const k of ["accept", "content-type", "mcp-session-id", "mcp-protocol-version", "last-event-id", "mcp-method", "mcp-name", "x-pcc-e2ee", "x-pcc-stream", "x-pcc-lane"]) {
      if (headers?.[k]) cleanHeaders[k] = headers[k];
    }
    if (typeof DecompressionStream === "function") {
      cleanHeaders["x-pcc-accept-encoding"] = "gzip";
      cleanHeaders["x-pcc-accept-binary"] = "1";
    }
    return new Promise((resolve) => {
      let onAbort;
      const slot = { ws, allowStream, streamController: null, chunks: null, totalBytes: 0, status: 200, headers: {}, settled: false, cleanup: null, resolve: null };
      const cleanup = () => {
        clearTimeout(timer);
        inflight.delete(reqId);
        if (signal && onAbort) { try { signal.removeEventListener("abort", onAbort); } catch {} }
      };
      const cancel = () => { try { ws.send(JSON.stringify({ kind: "cancel", id: reqId })); } catch {} };
      const finish = (v) => {
        if (slot.settled) return;
        slot.settled = true;
        cleanup();
        resolve(v);
      };
      const abortStream = (reason) => {
        if (slot.streamController) {
          try { slot.streamController.error(new Error(reason)); } catch {}
          slot.streamController = null;
          cleanup();
        } else {
          finish({ status: reason === "Timeout" ? 504 : 499, headers: { "content-type": "application/json" }, body: JSON.stringify({ error: reason }) });
        }
      };
      const timer = setTimeout(() => { cancel(); abortStream("Timeout"); }, timeoutMs);
      onAbort = () => { cancel(); abortStream("Client aborted"); };
      if (signal) { if (signal.aborted) { onAbort(); return; } signal.addEventListener("abort", onAbort, { once: true }); }
      slot.cleanup = cleanup;
      slot.resolve = finish;
      slot.resolveStream = (status, resHeaders, bodyStream) => {
        if (slot.settled) return;
        slot.settled = true;
        clearTimeout(timer);
        resolve({ status, headers: resHeaders, body: "", bodyStream });
      };
      inflight.set(reqId, slot);
      try {
        sendChunkedWsFrame(ws, { id: reqId, method, headers: cleanHeaders }, body, {
          singleKind: "request", startKind: "request_start", chunkKind: "request_chunk", endKind: "request_end"
        });
      } catch {
        finish({ status: 503, headers: { "content-type": "application/json" }, body: '{"error":"Disconnected"}' });
      }
    });
  }

  function ping(ws, deviceId, { transport = "", timeoutMs = 8000 } = {}) {
    const pingId = crypto.randomUUID(), started = Date.now(), extra = transport ? { transport } : {};
    return new Promise((resolve) => {
      const timer = setTimeout(() => { pings.delete(pingId); resolve({ ok: false, deviceId, ...extra, error: "Ping timed out", rttMs: Date.now() - started }); }, timeoutMs);
      pings.set(pingId, { ws, resolve: (p) => { clearTimeout(timer); resolve({ ok: true, deviceId, ...extra, rttMs: Date.now() - started, ...p }); } });
      try { ws.send(JSON.stringify({ kind: "ping", id: pingId })); }
      catch { clearTimeout(timer); pings.delete(pingId); resolve({ ok: false, deviceId, ...extra, error: "WebSocket send failed", rttMs: Date.now() - started }); }
    });
  }

  async function handleMessage(ws, rawMessage, deviceId = "") {
    if (rawMessage instanceof ArrayBuffer || ArrayBuffer.isView(rawMessage)) {
      try {
        const frame = await decodeBinaryWsFrame(rawMessage);
        if (frame?.meta?.kind === "response" && frame.meta.id) {
          const slot = inflight.get(frame.meta.id);
          if (slot && slot.ws === ws) {
            const decoded = await decodeWireResponse(Number(frame.meta.status) || 500, frame.meta.headers || {}, frame.body);
            slot.resolve(decoded);
          }
        }
      } catch {}
      return;
    }
    const raw = String(rawMessage);
    if (raw === "ping") { try { ws.send("pong"); } catch {} return; }
    let d;
    try { d = JSON.parse(raw); } catch { return; }
    if (d?.kind === "ping") { try { ws.send(JSON.stringify({ kind: "pong", id: d.id, ts: Date.now() })); } catch {} return; }
    if (d?.kind === "manifest" && Array.isArray(d.tools) && deviceId && onManifest) {
      const tools = d.tools.filter((t) => t && typeof t === "object" && typeof t.name === "string" && t.name.length > 0 && t.name.length <= 128).slice(0, 250);
      await onManifest(ws, deviceId, tools, sanitizeContext(d.context), sanitizePublicKey(d.e2eePublicKey));
      return;
    }
    if (d?.kind === "pong" && d.id && pings.has(d.id)) {
      const slot = pings.get(d.id);
      if (slot.ws === ws) { pings.delete(d.id); slot.resolve({ uptimeMs: d.uptimeMs, gatewayReady: d.gatewayReady, mode: d.mode, cliVersion: d.version }); }
      return;
    }
    const slot = d?.id && inflight.get(d.id);
    if (!slot || slot.ws !== ws) return;

    if (d.kind === "response") {
      const decoded = await decodeWireResponse(Number(d.status) || 500, d.headers || {}, String(d.body || ""));
      slot.resolve(decoded);
      return;
    }
    if (d.kind === "response_start") {
      slot.status = Number(d.status) || 200;
      slot.headers = d.headers || {};
      const ct = String(slot.headers["content-type"] || "").toLowerCase();
      if (slot.allowStream && (d.stream === true || ct.includes("text/event-stream"))) {
        const bodyStream = new ReadableStream({
          start(controller) { slot.streamController = controller; },
          cancel() {
            slot.streamController = null;
            slot.cleanup?.();
            try { ws.send(JSON.stringify({ kind: "cancel", id: d.id })); } catch {}
          }
        });
        slot.resolveStream(slot.status, slot.headers, bodyStream);
      } else {
        slot.chunks = [];
        slot.totalBytes = 0;
      }
      return;
    }
    if (d.kind === "response_chunk") {
      const piece = String(d.data || "");
      slot.totalBytes += piece.length;
      if (slot.totalBytes > MAX_REASSEMBLED_BYTES) {
        if (slot.streamController) { try { slot.streamController.error(new Error("Stream exceeded 16 MiB limit")); } catch {} slot.streamController = null; slot.cleanup?.(); }
        else slot.resolve({ status: 502, headers: { "content-type": "application/json" }, body: '{"error":"Streamed response exceeded 16 MiB limit"}' });
        return;
      }
      if (slot.streamController) {
        try { slot.streamController.enqueue(encoder.encode(piece)); } catch {}
      } else if (slot.chunks) {
        slot.chunks.push(piece);
      }
      return;
    }
    if (d.kind === "response_end") {
      if (slot.streamController) {
        try { slot.streamController.close(); } catch {}
        slot.streamController = null;
        slot.cleanup?.();
      } else if (slot.chunks) {
        const body = slot.chunks.join("");
        slot.chunks = null;
        const decoded = await decodeWireResponse(slot.status, slot.headers, body);
        slot.resolve(decoded);
      }
    }
  }

  function handleDisconnect(ws) {
    for (const [id, p] of inflight) {
      if (p.ws === ws) {
        if (p.streamController) { try { p.streamController.error(new Error("Device disconnected")); } catch {} p.streamController = null; p.cleanup?.(); }
        else p.resolve({ status: 503, headers: { "content-type": "application/json" }, body: '{"error":"Device disconnected"}' });
      }
    }
    for (const [id, p] of pings) if (p.ws === ws) { pings.delete(id); p.resolve({ ok: false, error: "Device disconnected" }); }
  }

  return { inflight, pings, request, ping, handleMessage, handleDisconnect };
}

export function createLaneRegistry({ idleTtlMs = 30 * 60 * 1000, maxLanes = 64 } = {}) {
  const lanes = new Map();
  const keyToLaneId = new Map();

  function prune(now = Date.now()) {
    for (const [id, lane] of lanes) {
      if (lane.inflight === 0 && now - lane.lastActiveAt > idleTtlMs) {
        lanes.delete(id);
        if (lane.key) keyToLaneId.delete(lane.key);
      }
    }
  }

  function nextFreeSlot() {
    for (let n = 1; n <= maxLanes + lanes.size + 1; n++) {
      if (!lanes.has(`lane-${n}`)) return n;
    }
    return lanes.size + 1;
  }

  function evictOldestIdleIfFull() {
    if (lanes.size < maxLanes) return;
    let oldestId = "";
    let oldestTs = Infinity;
    for (const [id, lane] of lanes) {
      if (lane.inflight === 0 && lane.lastActiveAt < oldestTs) {
        oldestTs = lane.lastActiveAt;
        oldestId = id;
      }
    }
    if (oldestId) {
      const dead = lanes.get(oldestId);
      lanes.delete(oldestId);
      if (dead?.key) keyToLaneId.delete(dead.key);
    }
  }

  function acquire({ key = "", preferredLaneId = "", tool = "", cwd = "" } = {}) {
    const now = Date.now();
    prune(now);
    const cleanKey = String(key || "").trim();
    const cleanPref = String(preferredLaneId || "").trim();
    let lane = null;
    let allocated = false;

    if (cleanPref && lanes.has(cleanPref)) {
      lane = lanes.get(cleanPref);
      if (cleanKey && !lane.key) {
        lane.key = cleanKey;
        lane.anonymous = false;
        lane.sessionTag = `chat-${cleanKey.slice(-6)}`;
        keyToLaneId.set(cleanKey, lane.id);
      }
    } else if (cleanPref) {
      evictOldestIdleIfFull();
      const slotMatch = /^lane-(\d+)$/.exec(cleanPref);
      lane = {
        id: cleanPref,
        slot: slotMatch ? Number(slotMatch[1]) : nextFreeSlot(),
        key: cleanKey,
        anonymous: !cleanKey,
        sessionTag: cleanKey ? `chat-${cleanKey.slice(-6)}` : "",
        inflight: 0,
        calls: 0,
        lastTool: "",
        lastCwd: "",
        createdAt: now,
        lastActiveAt: now
      };
      lanes.set(lane.id, lane);
      if (cleanKey) keyToLaneId.set(cleanKey, lane.id);
      allocated = true;
    } else if (cleanKey) {
      const existingId = keyToLaneId.get(cleanKey);
      if (existingId && lanes.has(existingId)) {
        lane = lanes.get(existingId);
      } else {
        evictOldestIdleIfFull();
        const slot = nextFreeSlot();
        lane = {
          id: `lane-${slot}`,
          slot,
          key: cleanKey,
          anonymous: false,
          sessionTag: `chat-${cleanKey.slice(-6)}`,
          inflight: 0,
          calls: 0,
          lastTool: "",
          lastCwd: "",
          createdAt: now,
          lastActiveAt: now
        };
        lanes.set(lane.id, lane);
        keyToLaneId.set(cleanKey, lane.id);
        allocated = true;
      }
    } else {
      for (const candidate of lanes.values()) {
        if (candidate.anonymous && candidate.inflight === 0) {
          lane = candidate;
          break;
        }
      }
      if (!lane) {
        evictOldestIdleIfFull();
        const slot = nextFreeSlot();
        lane = {
          id: `lane-${slot}`,
          slot,
          key: "",
          anonymous: true,
          sessionTag: "",
          inflight: 0,
          calls: 0,
          lastTool: "",
          lastCwd: "",
          createdAt: now,
          lastActiveAt: now
        };
        lanes.set(lane.id, lane);
        allocated = true;
      }
    }

    lane.inflight += 1;
    lane.calls += 1;
    lane.lastActiveAt = now;
    if (tool) lane.lastTool = String(tool);
    if (cwd) lane.lastCwd = String(cwd);
    return { lane, allocated, activeCount: lanes.size };
  }

  function release(laneId, { tool = "", cwd = "" } = {}) {
    const lane = lanes.get(laneId);
    if (!lane) return;
    lane.inflight = Math.max(0, lane.inflight - 1);
    lane.lastActiveAt = Date.now();
    if (tool) lane.lastTool = String(tool);
    if (cwd) lane.lastCwd = String(cwd);
  }

  function list() {
    prune();
    return [...lanes.values()]
      .sort((a, b) => a.slot - b.slot || a.createdAt - b.createdAt)
      .map((l) => ({
        laneId: l.id,
        busy: l.inflight > 0,
        inflight: l.inflight,
        calls: l.calls,
        ...(l.lastTool ? { lastTool: l.lastTool } : {}),
        ...(l.lastCwd ? { lastCwd: l.lastCwd } : {}),
        ...(l.sessionTag ? { chatSession: l.sessionTag } : {}),
        createdAt: new Date(l.createdAt).toISOString(),
        lastActiveAt: new Date(l.lastActiveAt).toISOString()
      }));
  }

  return { acquire, release, list, size: () => { prune(); return lanes.size; } };
}

export function createMcpHubCore(adapter) {
  const hubMeta = { serverName: adapter.serverName, version: adapter.version || DEFAULT_HUB_VERSION, hubLabel: adapter.hubLabel, extraHint: adapter.extraHint || "" };
  const deviceLanes = new Map();
  const getDeviceLaneRegistry = (connKey) => {
    const k = String(connKey || "default");
    let reg = deviceLanes.get(k);
    if (!reg) {
      reg = createLaneRegistry();
      deviceLanes.set(k, reg);
    }
    return reg;
  };
  const okJson = (payload, extraHeaders = {}) => ({ status: 200, headers: { "content-type": "application/json", "cache-control": "no-store", ...extraHeaders }, body: JSON.stringify(payload) });
  const selfHeal = (rpc, devices, reasonCode, humanMessage, status) => {
    const { status: st, payload } = buildSelfHealingErrorObj({ rpc, devices, reasonCode, humanMessage, status, connectCommand: adapter.connectCommand });
    return { status: st, headers: { "content-type": "application/json", "cache-control": "no-store" }, body: JSON.stringify(payload) };
  };

  async function handleMetaTool(rpc, { actor, headers, signal }) {
    const started = Date.now(), name = rpc.params?.name;
    const args = rpc.params?.arguments && typeof rpc.params.arguments === "object" ? rpc.params.arguments : {};
    const audit = (extra) => adapter.recordAudit({ actor, mcpMethod: "tools/call", mcpName: name, durationMs: Date.now() - started, ...extra });

    if (name === "relay_list_devices") {
      const rawDevices = await adapter.listDevices({ refresh: true, force: true });
      const devices = rawDevices.map((d) => {
        if (!d.online) return d;
        const sessions = Array.isArray(d.sessions)
          ? d.sessions.map((s) => {
              const sLanes = deviceLanes.get(s.connKey || d.id)?.list() || [];
              return { ...s, activeLanes: sLanes.length, ...(sLanes.length > 0 ? { lanes: sLanes } : {}) };
            })
          : undefined;
        const primaryLanes = deviceLanes.get(d.connKey || d.id)?.list() || [];
        const allLanes = sessions && sessions.length > 0
          ? sessions.flatMap((s) => s.lanes || [])
          : primaryLanes;
        return {
          ...d,
          ...(sessions ? { sessions } : {}),
          activeLanes: allLanes.length,
          ...(allLanes.length > 0 ? { lanes: allLanes } : {})
        };
      });
      const { target: eff, autoFallback } = resolveEffectiveTargetDevice(devices);
      const mcpSessionId = String(headers?.["mcp-session-id"] || "").trim();
      const mcpSessionTarget = mcpSessionId && adapter.getSessionTarget ? adapter.getSessionTarget(mcpSessionId) : "";
      const onlineSessions = devices.reduce((sum, d) => sum + (Array.isArray(d.sessions) ? d.sessions.length : (d.online ? 1 : 0)), 0);
      const activeLanes = devices.reduce((sum, d) => sum + (Number(d.activeLanes) || 0), 0);
      audit({ status: 200, ok: true });
      return okJson(jsonRpcPayload(rpc.id, {
        ...(adapter.hubMode ? { hubMode: adapter.hubMode } : {}),
        workerVersion: hubMeta.version,
        onlineCount: devices.filter((d) => d.online).length,
        onlineSessions,
        activeLanes,
        selectedDeviceId: devices.find((d) => d.selected)?.id || null,
        ...(mcpSessionTarget ? { mcpSessionTarget } : {}),
        effectiveTargetDeviceId: eff?.online ? eff.id : null,
        autoFallback,
        devices
      }));
    }
    if (name === "relay_select_device") {
      const rawDev = String(args.device_id || args.device_name || "").trim();
      const rawSess = String(args.session_id || "").trim();
      const query = rawDev && rawSess && !rawDev.includes("#") && !rawDev.includes(":") ? `${rawDev}#${rawSess}` : (rawDev || rawSess);
      const resolved = resolveDeviceFromList(await adapter.listDevices({ refresh: true }), query);
      if (resolved.error) { audit({ status: resolved.status, ok: false, error: resolved.error }); return okJson(jsonRpcPayload(rpc.id, { error: resolved.error }, true)); }
      const targetKey = resolved.device.connKey || resolved.device.id;
      const mcpSessionId = String(headers?.["mcp-session-id"] || "").trim();
      if (mcpSessionId && adapter.setSessionTarget) {
        adapter.setSessionTarget(mcpSessionId, targetKey);
        if (!rawSess && !query.includes("#") && !query.includes(":")) await adapter.selectDevice(resolved.device.id);
      } else {
        await adapter.selectDevice(targetKey);
      }
      audit({ deviceId: resolved.device.id, deviceName: resolved.device.name, status: 200, ok: true });
      return okJson(jsonRpcPayload(rpc.id, {
        selected: resolved.device.id,
        ...(resolved.device.sessionId ? { sessionId: resolved.device.sessionId, target: `${resolved.device.name}#${resolved.device.sessionId}` } : {}),
        ...(mcpSessionId ? { scopedToChatSession: true } : {}),
        name: resolved.device.name,
        ...(resolved.device.transport ? { transport: resolved.device.transport } : {}),
        online: resolved.device.online,
        readOnly: resolved.device.readOnly
      }));
    }
    if (name === "relay_ping_device") {
      const devices = await adapter.listDevices({ refresh: true });
      const rawDev = String(args.device_id || args.device_name || "").trim();
      const rawSess = String(args.session_id || "").trim();
      const query = rawDev && rawSess && !rawDev.includes("#") && !rawDev.includes(":") ? `${rawDev}#${rawSess}` : (rawDev || rawSess);
      const mcpSessionId = String(headers?.["mcp-session-id"] || "").trim();
      let target = null;
      if (query) {
        const r = resolveDeviceFromList(devices, query);
        if (r.error) return okJson(jsonRpcPayload(rpc.id, { error: r.error }, true));
        target = r.device;
      } else {
        const mcpTarget = mcpSessionId && adapter.getSessionTarget ? adapter.getSessionTarget(mcpSessionId) : "";
        if (mcpTarget) {
          const r = resolveDeviceFromList(devices, mcpTarget);
          if (r.device?.online) target = r.device;
        }
        if (!target) target = resolveEffectiveTargetDevice(devices).target;
      }
      if (!target?.online) return okJson(jsonRpcPayload(rpc.id, { ok: false, error: "Target device is offline or unselected" }, true));
      const pingRes = await adapter.pingDevice(target);
      audit({ deviceId: target.id, deviceName: target.name, status: pingRes.ok ? 200 : 504, ok: pingRes.ok, error: pingRes.error || "" });
      return okJson(jsonRpcPayload(rpc.id, pingRes, !pingRes.ok));
    }
    if (name === "relay_set_device_policy") {
      const devices = await adapter.listDevices({ refresh: true });
      const fallbackId = resolveEffectiveTargetDevice(devices).target?.id || "";
      const resolved = resolveDeviceFromList(devices, args.device_id || args.device_name || fallbackId);
      if (resolved.error) { audit({ status: resolved.status, ok: false, error: resolved.error }); return okJson(jsonRpcPayload(rpc.id, { error: resolved.error }, true)); }
      const updated = await adapter.setDevicePolicy(resolved.device, {
        ...(typeof args.read_only === "boolean" ? { readOnly: args.read_only } : {}),
        ...(typeof args.new_name === "string" && args.new_name.trim() ? { newName: sanitizeLabel(args.new_name, resolved.device.name, 40) } : {})
      });
      if (!updated) return okJson(jsonRpcPayload(rpc.id, { error: "Unknown device" }, true));
      let shutdownSent = false;
      if (args.shutdown === true && typeof adapter.sendControlFrame === "function") {
        shutdownSent = Boolean(await adapter.sendControlFrame(resolved.device, { kind: "shutdown", reason: "Remote shutdown via relay_set_device_policy" }));
      }
      audit({ deviceId: updated.deviceId, deviceName: updated.name, status: 200, ok: true });
      return okJson(jsonRpcPayload(rpc.id, { ...updated, ...(args.shutdown === true ? { shutdownSent } : {}) }));
    }
    if (name === "relay_recent_activity") {
      const entries = adapter.listAudit(args.limit ?? 20);
      audit({ status: 200, ok: true });
      return okJson(jsonRpcPayload(rpc.id, { count: entries.length, entries }));
    }
    if (name === "relay_batch" || name === "relay_read_batch") {
      const readOnlyStrict = name === "relay_read_batch";
      const calls = Array.isArray(args.calls) ? args.calls : [];
      if (calls.length === 0 || calls.length > 20) return okJson(jsonRpcPayload(rpc.id, { error: `${name} requires 1 to 20 calls` }, true));
      const sequential = !readOnlyStrict && Boolean(args.sequential);
      const stopOnError = typeof args.stop_on_error === "boolean"
        ? args.stop_on_error
        : (typeof args.continue_on_error === "boolean" ? !args.continue_on_error : sequential);
      const READONLY_META_TOOLS = new Set(["relay_list_devices", "relay_ping_device", "relay_recent_activity"]);
      const preloadedDevices = await adapter.listDevices({ refresh: true });
      const mcpSessionId = String(headers?.["mcp-session-id"] || "").trim();
      const mcpTarget = mcpSessionId && adapter.getSessionTarget ? adapter.getSessionTarget(mcpSessionId) : "";
      const defaultResolved = (mcpTarget && resolveDeviceFromList(preloadedDevices, mcpTarget).device) || resolveEffectiveTargetDevice(preloadedDevices).target;
      const subHeaders = { "content-type": "application/json", accept: "application/json", ...(mcpSessionId ? { "mcp-session-id": mcpSessionId } : {}), ...(headers?.["mcp-protocol-version"] ? { "mcp-protocol-version": headers["mcp-protocol-version"] } : {}) };

      const results = new Array(calls.length);
      const forwardedImages = [];
      let coalescedFrames = 0;
      let stoppedEarly = false;
      let skippedCount = 0;

      const prepared = calls.map((sub, index) => {
        const subTool = String(sub?.tool || sub?.name || "").trim();
        const subDevice = typeof sub?.device === "string" ? sub.device.trim() : "";
        const subArgs = sub?.arguments && typeof sub.arguments === "object" ? { ...sub.arguments } : {};
        return { index, subTool, subDevice, subArgs };
      });

      const runSingleItem = async (it) => {
        const subStart = Date.now();
        if (it.subDevice && !Object.hasOwn(it.subArgs, "_device")) it.subArgs._device = it.subDevice;
        try {
          const subRes = await handleMcp({ method: "POST", headers: subHeaders, body: JSON.stringify({ jsonrpc: "2.0", id: `batch-${it.index}-${crypto.randomUUID()}`, method: "tools/call", params: { name: it.subTool, arguments: it.subArgs } }), actor, signal, preloadedDevices });
          let parsed = null;
          try { parsed = JSON.parse(subRes.body || "{}"); } catch {}
          for (const blk of parsed?.result?.content || []) {
            if (blk?.type === "image" && blk.data && blk.mimeType) forwardedImages.push(blk);
          }
          const isErr = (subRes.status || 500) >= 400 || Boolean(parsed?.error) || Boolean(parsed?.result?.isError);
          results[it.index] = {
            index: it.index, tool: it.subTool, device: it.subDevice || null, ok: !isErr, status: subRes.status || 200, elapsedMs: Date.now() - subStart,
            ...(parsed?.result?.structuredContent !== undefined ? { structuredContent: parsed.result.structuredContent } : { text: parsed?.result?.content?.[0]?.text || parsed?.error?.message || String(subRes.body || "").slice(0, 4000) })
          };
          return !isErr;
        } catch (err) {
          results[it.index] = { index: it.index, tool: it.subTool, device: it.subDevice || null, ok: false, error: String(err?.message || err), elapsedMs: Date.now() - subStart };
          return false;
        }
      };

      if (sequential) {
        const stepTexts = [];
        const stripExecHdr = (s) => (s.startsWith("[EXIT ") && s.includes("\n") ? s.slice(s.indexOf("\n") + 1) : s);
        const interpVars = (val) => {
          if (typeof val === "string") {
            if (!val.includes("${steps[")) return val;
            return val.replace(/\$\{steps\[(\d+)\]\.(text|trim|first_line|last_line|json\.[A-Za-z0-9_.-]+)\}/g, (m, iStr, expr) => {
              const raw = stepTexts[Number(iStr)];
              if (raw === undefined) return m;
              if (expr === "text") return raw;
              const body = stripExecHdr(raw);
              if (expr === "trim") return body.trim();
              if (expr === "first_line") return (body.split(/\r?\n/)[0] || "").trim();
              if (expr === "last_line") return (body.split(/\r?\n/).reverse().find((l) => l.trim()) || "").trim();
              if (expr.startsWith("json.")) {
                try {
                  let cur = JSON.parse(body.trim());
                  for (const seg of expr.slice(5).split(".")) {
                    if (cur && typeof cur === "object" && seg in cur) cur = cur[seg];
                    else return m;
                  }
                  return typeof cur === "string" ? cur : JSON.stringify(cur);
                } catch { return m; }
              }
              return m;
            });
          }
          if (Array.isArray(val)) return val.map(interpVars);
          if (val && typeof val === "object") {
            const out = {};
            for (const [k, v] of Object.entries(val)) out[k] = interpVars(v);
            return out;
          }
          return val;
        };
        const recordStepText = (idx) => {
          const r = results[idx];
          stepTexts[idx] = typeof r?.text === "string" ? r.text : (r?.structuredContent !== undefined ? JSON.stringify(r.structuredContent) : "");
        };
        let failedIdx = -1;
        let i = 0;
        while (i < prepared.length) {
          const item = prepared[i];
          if (failedIdx >= 0) {
            skippedCount++;
            results[item.index] = { index: item.index, tool: item.subTool, device: item.subDevice || null, ok: false, skipped: true, error: `Skipped due to earlier failure at step #${failedIdx}`, elapsedMs: 0 };
            stepTexts[item.index] = "";
            i++;
            continue;
          }
          if (!item.subTool || item.subTool === "relay_batch" || item.subTool === "relay_read_batch") {
            results[item.index] = { index: item.index, tool: item.subTool, device: item.subDevice || null, ok: false, error: `Invalid or nested ${name} tool`, elapsedMs: 0 };
            stepTexts[item.index] = "";
            if (stopOnError) { stoppedEarly = true; failedIdx = item.index; }
            i++;
            continue;
          }
          // Coalesce contiguous turbo_* calls targeting the same online non-E2EE session when no cross-step vars reference earlier outside steps
          const hasStepRef = (it) => JSON.stringify(it.subArgs || {}).includes("${steps[");
          const canCoalesce = (it) => !RELAY_META_NAMES.has(it.subTool) && it.subTool.startsWith("turbo_") && it.subTool !== "turbo_batch" && it.subTool !== "turbo_read_batch" && !hasStepRef(it);
          const resolveKey = (it) => {
            const explicitTarget = it.subDevice || (typeof it.subArgs._device === "string" ? it.subArgs._device.trim() : "");
            const dev = explicitTarget ? resolveDeviceFromList(preloadedDevices, explicitTarget).device : defaultResolved;
            return dev?.online && !dev.e2eePublicKey ? (dev.connKey || dev.id) : null;
          };
          const firstKey = canCoalesce(item) ? resolveKey(item) : null;
          if (firstKey) {
            const run = [item];
            let j = i + 1;
            while (j < prepared.length && canCoalesce(prepared[j]) && resolveKey(prepared[j]) === firstKey) {
              run.push(prepared[j]);
              j++;
            }
            if (run.length >= 2) {
              coalescedFrames++;
              const grpStart = Date.now();
              const innerCalls = run.map((it) => {
                const cleanArgs = { ...it.subArgs };
                delete cleanArgs._device;
                return { tool: it.subTool, arguments: cleanArgs };
              });
              let handledCoalesced = false;
              try {
                const batchRes = await handleMcp({
                  method: "POST", headers: subHeaders,
                  body: JSON.stringify({ jsonrpc: "2.0", id: `coalesce-seq-${crypto.randomUUID()}`, method: "tools/call", params: { name: "turbo_batch", arguments: { _device: firstKey, sequential: true, stop_on_error: stopOnError, calls: innerCalls } } }),
                  actor, signal, preloadedDevices
                });
                let parsed = null;
                try { parsed = JSON.parse(batchRes.body || "{}"); } catch {}
                for (const blk of parsed?.result?.content || []) {
                  if (blk?.type === "image" && blk.data && blk.mimeType) forwardedImages.push(blk);
                }
                const innerResults = parsed?.result?.structuredContent?.results;
                if (Array.isArray(innerResults) && innerResults.length === run.length) {
                  handledCoalesced = true;
                  for (let k = 0; k < run.length; k++) {
                    const it = run[k], r = innerResults[k];
                    const ok = Boolean(r?.ok);
                    const skipped = Boolean(r?.skipped);
                    if (skipped) skippedCount++;
                    results[it.index] = {
                      index: it.index, tool: it.subTool, device: it.subDevice || null, ok, ...(skipped ? { skipped: true } : {}), status: ok ? 200 : 500, elapsedMs: r?.elapsedMs ?? (Date.now() - grpStart),
                      ...(r?.structuredContent !== undefined ? { structuredContent: r.structuredContent } : r?.error ? { error: r.error } : { text: r?.text || "" })
                    };
                    recordStepText(it.index);
                    if (!ok && !skipped && stopOnError && failedIdx < 0) {
                      stoppedEarly = true;
                      failedIdx = it.index;
                    }
                  }
                }
              } catch {}
              if (!handledCoalesced) {
                for (const it of run) {
                  if (failedIdx >= 0) {
                    skippedCount++;
                    results[it.index] = { index: it.index, tool: it.subTool, device: it.subDevice || null, ok: false, skipped: true, error: `Skipped due to earlier failure at step #${failedIdx}`, elapsedMs: 0 };
                    stepTexts[it.index] = "";
                    continue;
                  }
                  it.subArgs = interpVars(it.subArgs);
                  const ok = await runSingleItem(it);
                  recordStepText(it.index);
                  if (!ok && stopOnError) { stoppedEarly = true; failedIdx = it.index; }
                }
              }
              i = j;
              continue;
            }
          }
          item.subArgs = interpVars(item.subArgs);
          const ok = await runSingleItem(item);
          recordStepText(item.index);
          if (!ok && stopOnError) { stoppedEarly = true; failedIdx = item.index; }
          i++;
        }
      } else {
        const singleIndices = [];
        const coalescedGroups = new Map();

        for (const item of prepared) {
          const { index, subTool, subDevice, subArgs } = item;
          if (!subTool || subTool === "relay_batch" || subTool === "relay_read_batch") {
            results[index] = { index, tool: subTool, device: subDevice || null, ok: false, error: `Invalid or nested ${name} tool`, elapsedMs: 0 };
            continue;
          }
          if (readOnlyStrict) {
            const allowedRo = READONLY_META_TOOLS.has(subTool) || (!RELAY_META_NAMES.has(subTool) && isCallPermittedUnderReadOnlyLock(subTool, subArgs, 0));
            if (!allowedRo) {
              results[index] = { index, tool: subTool, device: subDevice || null, ok: false, status: 403, error: `Blocked by relay_read_batch: "${subTool}" is not a read-only tool; use relay_batch for mutating operations.`, elapsedMs: 0 };
              continue;
            }
          }
          const canCoalesceTool = !RELAY_META_NAMES.has(subTool) && subTool.startsWith("turbo_") && subTool !== "turbo_batch" && subTool !== "turbo_read_batch";
          const explicitTarget = subDevice || (typeof subArgs._device === "string" ? subArgs._device.trim() : "");
          const resolvedDev = explicitTarget ? resolveDeviceFromList(preloadedDevices, explicitTarget).device : defaultResolved;
          if (canCoalesceTool && resolvedDev?.online && !resolvedDev.e2eePublicKey) {
            const groupKey = resolvedDev.connKey || resolvedDev.id;
            const group = coalescedGroups.get(groupKey) || { targetKey: groupKey, items: [] };
            group.items.push(item);
            coalescedGroups.set(groupKey, group);
          } else {
            singleIndices.push(item);
          }
        }

        const execTasks = [];

        for (const group of coalescedGroups.values()) {
          if (group.items.length < 2) {
            singleIndices.push(...group.items);
            continue;
          }
          coalescedFrames++;
          execTasks.push((async () => {
            const grpStart = Date.now();
            const innerBatchTool = readOnlyStrict ? "turbo_read_batch" : "turbo_batch";
            const innerCalls = group.items.map((it) => {
              const cleanArgs = { ...it.subArgs };
              delete cleanArgs._device;
              return { tool: it.subTool, arguments: cleanArgs };
            });
            try {
              const batchRes = await handleMcp({
                method: "POST", headers: subHeaders,
                body: JSON.stringify({ jsonrpc: "2.0", id: `coalesce-${crypto.randomUUID()}`, method: "tools/call", params: { name: innerBatchTool, arguments: { _device: group.targetKey, calls: innerCalls } } }),
                actor, signal, preloadedDevices
              });
              let parsed = null;
              try { parsed = JSON.parse(batchRes.body || "{}"); } catch {}
              for (const blk of parsed?.result?.content || []) {
                if (blk?.type === "image" && blk.data && blk.mimeType) forwardedImages.push(blk);
              }
              const innerResults = parsed?.result?.structuredContent?.results;
              if (Array.isArray(innerResults) && innerResults.length === group.items.length) {
                for (let i = 0; i < group.items.length; i++) {
                  const it = group.items[i], r = innerResults[i];
                  results[it.index] = {
                    index: it.index, tool: it.subTool, device: it.subDevice || null, ok: Boolean(r?.ok), status: r?.ok ? 200 : 500, elapsedMs: r?.elapsedMs ?? (Date.now() - grpStart),
                    ...(r?.structuredContent !== undefined ? { structuredContent: r.structuredContent } : r?.error ? { error: r.error } : { text: r?.text || "" })
                  };
                }
                return;
              }
              // Fallback to individual execution if device doesn't support inner turbo batch
              await Promise.all(group.items.map((it) => runSingleItem(it)));
            } catch (err) {
              for (const it of group.items) results[it.index] = { index: it.index, tool: it.subTool, device: it.subDevice || null, ok: false, error: String(err?.message || err), elapsedMs: Date.now() - grpStart };
            }
          })());
        }

        for (const it of singleIndices) {
          execTasks.push(runSingleItem(it));
        }

        await Promise.all(execTasks);
      }

      const okCount = results.filter((r) => r?.ok).length;
      audit({ status: 200, ok: okCount > 0 || results.length === 0 });
      const payload = jsonRpcPayload(rpc.id, {
        mode: sequential ? "sequential" : "parallel",
        count: results.length, okCount, errorCount: results.length - okCount,
        ...(sequential ? { skippedCount, stoppedEarly } : {}),
        readOnly: readOnlyStrict, ...(coalescedFrames > 0 ? { coalescedFrames } : {}),
        elapsedMs: Date.now() - started, results
      }, okCount === 0 && results.length > 0);
      if (forwardedImages.length > 0) payload.result.content.push(...forwardedImages);
      return okJson(payload);
    }
    if (name === "relay_transfer") {
      const srcDev = String(args.source_device || "").trim();
      const srcPath = String(args.source_path || "").trim();
      const dstDev = String(args.dest_device || "").trim();
      const dstPath = String(args.dest_path || "").trim();
      const chunkSize = Math.min(2097152, Math.max(16384, Number(args.chunk_size) || 524288));
      const verify = args.verify !== false;
      const tryP2p = args.p2p !== false;
      if (!srcDev || !srcPath || !dstDev || !dstPath) {
        return okJson(jsonRpcPayload(rpc.id, { error: "source_device, source_path, dest_device, and dest_path are required" }, true));
      }
      const preloadedDevices = await adapter.listDevices({ refresh: true });
      const mcpSessionId = String(headers?.["mcp-session-id"] || "").trim();
      const subHeaders = { "content-type": "application/json", accept: "application/json", ...(mcpSessionId ? { "mcp-session-id": mcpSessionId } : {}), ...(headers?.["mcp-protocol-version"] ? { "mcp-protocol-version": headers["mcp-protocol-version"] } : {}) };
      const callNode = async (dev, toolArgs) => {
        const res = await handleMcp({
          method: "POST", headers: subHeaders,
          body: JSON.stringify({ jsonrpc: "2.0", id: `xfer-${crypto.randomUUID()}`, method: "tools/call", params: { name: "turbo_file_transfer", arguments: { _device: dev, ...toolArgs } } }),
          actor, signal, preloadedDevices
        });
        let p = null;
        try { p = JSON.parse(res.body || "{}"); } catch {}
        if ((res.status || 500) >= 400 || p?.error || p?.result?.isError) {
          throw new Error(p?.result?.content?.[0]?.text || p?.error?.message || `Transfer call failed on ${dev}`);
        }
        const txt = p?.result?.content?.[0]?.text || "{}";
        return JSON.parse(txt);
      };
      try {
        let p2pFallbackReason = "";
        if (tryP2p && srcDev.toLowerCase() !== dstDev.toLowerCase()) {
          try {
            const randHex = (n) => [...crypto.getRandomValues(new Uint8Array(n))].map((b) => b.toString(16).padStart(2, "0")).join("");
            const keyHex = randHex(32);
            const token = randHex(16);
            const listen = await callNode(dstDev, { action: "p2p_listen", path: dstPath, key_hex: keyHex, token, timeout_secs: 30 });
            if (listen?.ok && listen.addr) {
              const sent = await callNode(srcDev, {
                action: "p2p_send", path: srcPath, peer_addr: String(listen.addr),
                key_hex: keyHex, token, timeout_secs: 10
              });
              if (sent?.ok) {
                audit({ status: 200, ok: true });
                return okJson(jsonRpcPayload(rpc.id, {
                  ok: true, transport: "tailscale-p2p-direct", peer: String(listen.addr),
                  sourceDevice: srcDev, sourcePath: srcPath, destDevice: dstDev, destPath: dstPath,
                  bytes: Number(sent.bytes || 0), chunks: Number(sent.chunks || 0),
                  sourceSha256: String(sent.sha256 || ""),
                  ...(verify ? { destSha256: String(sent.sha256 || ""), verified: true } : {}),
                  throughputMbps: Number(sent.throughputMbps || 0),
                  p2pElapsedMs: Number(sent.elapsedMs || 0),
                  elapsedMs: Date.now() - started
                }));
              }
            }
          } catch (p2pErr) {
            p2pFallbackReason = String(p2pErr?.message || p2pErr).slice(0, 160);
          }
        }
        const st = await callNode(srcDev, { action: "stat", path: srcPath });
        const totalSize = Number(st.size || 0);
        const sourceSha = String(st.sha256 || "");
        let offset = 0;
        let chunks = 0;
        while (offset < totalSize || (totalSize === 0 && chunks === 0)) {
          const dl = await callNode(srcDev, { action: "download", path: srcPath, offset, length: chunkSize });
          const b64 = String(dl.dataBase64 || "");
          const bytesRead = Number(dl.bytesRead || 0);
          await callNode(dstDev, {
            action: "upload",
            path: dstPath,
            data_base64: b64,
            sha256: String(dl.chunkSha256 || ""),
            append: chunks > 0
          });
          offset += bytesRead;
          chunks++;
          if (dl.eof || bytesRead === 0) break;
        }
        let destSha = "";
        let verified = false;
        if (verify) {
          const dstStat = await callNode(dstDev, { action: "stat", path: dstPath });
          destSha = String(dstStat.sha256 || "");
          verified = Boolean(sourceSha && destSha && sourceSha.toLowerCase() === destSha.toLowerCase());
          if (!verified) {
            throw new Error(`End-to-end SHA-256 mismatch: source=${sourceSha} dest=${destSha}`);
          }
        }
        audit({ status: 200, ok: true });
        return okJson(jsonRpcPayload(rpc.id, {
          ok: true, transport: "worker-chunked-relay",
          ...(p2pFallbackReason ? { p2pFallbackReason } : {}),
          sourceDevice: srcDev, sourcePath: srcPath, destDevice: dstDev, destPath: dstPath,
          bytes: totalSize, chunks, sourceSha256: sourceSha, ...(verify ? { destSha256: destSha, verified } : {}),
          elapsedMs: Date.now() - started
        }));
      } catch (err) {
        audit({ status: 500, ok: false });
        return okJson(jsonRpcPayload(rpc.id, { ok: false, error: String(err?.message || err), elapsedMs: Date.now() - started }, true));
      }
    }
    if (name === "relay_fleet_upgrade") {
      const wantTag = String(args.tag || "").trim().replace(/[^a-zA-Z0-9._-]/g, "");
      const restart = args.restart !== false;
      const filterRaw = Array.isArray(args.devices) ? args.devices.map((s) => String(s || "").trim().toLowerCase()).filter(Boolean) : [];
      const allDevices = await adapter.listDevices({ refresh: true });
      const targets = allDevices.filter((d) => {
        if (!d.online) return false;
        if (!filterRaw.length) return true;
        return filterRaw.some((q) => String(d.id || "").toLowerCase() === q || String(d.name || "").toLowerCase() === q);
      });
      if (!targets.length) {
        return okJson(jsonRpcPayload(rpc.id, { ok: false, error: "No matching online devices found for fleet upgrade" }, true));
      }
      const mcpSessionId = String(headers?.["mcp-session-id"] || "").trim();
      const subHeaders = { "content-type": "application/json", accept: "application/json", ...(mcpSessionId ? { "mcp-session-id": mcpSessionId } : {}), ...(headers?.["mcp-protocol-version"] ? { "mcp-protocol-version": headers["mcp-protocol-version"] } : {}) };
      const tagFlag = wantTag ? ` --tag ${wantTag}` : "";
      const results = await Promise.all(targets.map(async (dev) => {
        const t0 = Date.now();
        const isWin = String(dev.platform || "").toLowerCase() === "win32";
        const cmd = isWin
          ? (restart
            ? `pcc upgrade${tagFlag} && pcc --version && powershell -NoProfile -Command "Start-Process powershell -WindowStyle Hidden -ArgumentList '-NoProfile','-Command','Start-Sleep -Seconds 2; Get-Process pcc* -ErrorAction SilentlyContinue | Stop-Process -Force; Start-Sleep -Milliseconds 400; Start-Process pcc -ArgumentList up -WindowStyle Hidden'"`
            : `pcc upgrade${tagFlag} && pcc --version`)
          : (restart
            ? `pcc upgrade${tagFlag} && pcc --version && (systemd-run --user --on-active=2s systemctl --user restart pcc.service 2>/dev/null || nohup sh -c 'sleep 2; pkill -TERM pcc 2>/dev/null; sleep 1; exec pcc up' >/dev/null 2>&1 &)`
            : `pcc upgrade${tagFlag} && pcc --version`);
        try {
          const res = await handleMcp({
            method: "POST", headers: subHeaders,
            body: JSON.stringify({ jsonrpc: "2.0", id: `fleet-${crypto.randomUUID()}`, method: "tools/call", params: { name: "turbo_exec", arguments: { _device: dev.id, command: cmd, warm: false, yield_after_ms: 45000 } } }),
            actor, signal, preloadedDevices: allDevices
          });
          let p = null;
          try { p = JSON.parse(res.body || "{}"); } catch {}
          const text = p?.result?.content?.[0]?.text || p?.error?.message || "";
          const ok = (res.status || 500) < 400 && !p?.error && !p?.result?.isError && !text.includes("[EXIT 1") && !text.includes("Upgrade failed");
          const verMatch = text.match(/\bpcc\s+(\d+\.\d+\.\d+[^\s]*)/);
          return {
            deviceId: dev.id,
            name: dev.name,
            platform: `${dev.platform}/${dev.arch || ""}`,
            beforeVersion: dev.cliVersion || "",
            afterVersion: verMatch ? verMatch[1] : "",
            restartScheduled: ok && restart,
            ok,
            elapsedMs: Date.now() - t0,
            output: text.slice(0, 1200)
          };
        } catch (err) {
          return {
            deviceId: dev.id,
            name: dev.name,
            platform: `${dev.platform}/${dev.arch || ""}`,
            beforeVersion: dev.cliVersion || "",
            ok: false,
            elapsedMs: Date.now() - t0,
            error: String(err?.message || err)
          };
        }
      }));
      const okCount = results.filter((r) => r.ok).length;
      audit({ status: okCount === results.length ? 200 : 207, ok: okCount > 0 });
      return okJson(jsonRpcPayload(rpc.id, {
        ok: okCount === results.length,
        upgraded: okCount,
        total: results.length,
        tag: wantTag || "latest",
        restart,
        elapsedMs: Date.now() - started,
        results
      }, okCount === 0));
    }
    if (name === "relay_playbook") {
      const action = String(args.action || "").trim().toLowerCase();
      const pbName = String(args.name || "").trim().replace(/[^a-zA-Z0-9._-]/g, "");
      const params = args.params && typeof args.params === "object" ? args.params : {};
      const loadCustom = async () => (adapter.getPlaybooks ? (await adapter.getPlaybooks()) || {} : {});
      const saveCustom = async (map) => { if (adapter.savePlaybooks) await adapter.savePlaybooks(map); };
      const builtins = {
        fleet_health: { builtin: true, description: "Parallel health check (RTT + sysinfo) across all online desktop nodes" },
        git_ship: { builtin: true, description: "Stage, commit, and push a git repo on target device (params: device?, cwd, message, dry_run?)" },
        cross_sync_file: { builtin: true, description: "P2P-first cross-device file transfer with SHA-256 verification (params: source_device, source_path, dest_device, dest_path)" }
      };
      if (action === "list") {
        const custom = await loadCustom();
        audit({ status: 200, ok: true });
        return okJson(jsonRpcPayload(rpc.id, {
          ok: true,
          builtins,
          custom: Object.fromEntries(Object.entries(custom).map(([k, v]) => [k, { description: v.description || "", steps: Array.isArray(v.steps) ? v.steps.length : 0 }]))
        }));
      }
      if (action === "save") {
        if (!pbName || !Array.isArray(args.steps) || !args.steps.length) {
          return okJson(jsonRpcPayload(rpc.id, { ok: false, error: "name and non-empty steps[] are required for save" }, true));
        }
        if (builtins[pbName]) {
          return okJson(jsonRpcPayload(rpc.id, { ok: false, error: `Cannot overwrite built-in playbook '${pbName}'` }, true));
        }
        const custom = await loadCustom();
        custom[pbName] = { description: String(args.description || ""), steps: args.steps.slice(0, 20), updatedAt: new Date().toISOString() };
        await saveCustom(custom);
        audit({ status: 200, ok: true });
        return okJson(jsonRpcPayload(rpc.id, { ok: true, saved: pbName, steps: custom[pbName].steps.length }));
      }
      if (action === "delete") {
        if (!pbName) return okJson(jsonRpcPayload(rpc.id, { ok: false, error: "name is required for delete" }, true));
        const custom = await loadCustom();
        const existed = Object.hasOwn(custom, pbName);
        delete custom[pbName];
        if (existed) await saveCustom(custom);
        audit({ status: 200, ok: true });
        return okJson(jsonRpcPayload(rpc.id, { ok: true, deleted: pbName, existed }));
      }
      if (action === "run") {
        if (!pbName) return okJson(jsonRpcPayload(rpc.id, { ok: false, error: "name is required for run" }, true));
        const mcpSessionId = String(headers?.["mcp-session-id"] || "").trim();
        const subHeaders = { "content-type": "application/json", accept: "application/json", ...(mcpSessionId ? { "mcp-session-id": mcpSessionId } : {}), ...(headers?.["mcp-protocol-version"] ? { "mcp-protocol-version": headers["mcp-protocol-version"] } : {}) };
        if (pbName === "fleet_health") {
          const all = (await adapter.listDevices({ refresh: true })).filter((d) => d.online);
          const checks = await Promise.all(all.map(async (dev) => {
            const [pingRes, sysRes] = await Promise.all([
              adapter.pingDevice(dev),
              handleMcp({
                method: "POST", headers: subHeaders,
                body: JSON.stringify({ jsonrpc: "2.0", id: `pb-${crypto.randomUUID()}`, method: "tools/call", params: { name: "turbo_sysinfo", arguments: { _device: dev.id, action: "summary" } } }),
                actor, signal
              })
            ]);
            let sysText = "";
            try { sysText = JSON.parse(sysRes.body || "{}")?.result?.content?.[0]?.text || ""; } catch {}
            return { name: dev.name, id: dev.id, platform: `${dev.platform}/${dev.arch || ""}`, cliVersion: dev.cliVersion || "", rttMs: pingRes?.rttMs ?? null, pingOk: Boolean(pingRes?.ok), sysinfo: sysText.slice(0, 400) };
          }));
          audit({ status: 200, ok: true });
          return okJson(jsonRpcPayload(rpc.id, { ok: true, playbook: "fleet_health", onlineCount: checks.length, elapsedMs: Date.now() - started, nodes: checks }));
        }
        if (pbName === "cross_sync_file") {
          const res = await handleMcp({
            method: "POST", headers: subHeaders,
            body: JSON.stringify({ jsonrpc: "2.0", id: rpc.id, method: "tools/call", params: { name: "relay_transfer", arguments: params } }),
            actor, signal
          });
          return res;
        }
        if (pbName === "git_ship") {
          const cwd = String(params.cwd || "").trim();
          const msg = String(params.message || "chore: update").replace(/"/g, '\\"');
          const dev = params.device ? String(params.device) : undefined;
          const dryRun = Boolean(params.dry_run);
          const cmd = dryRun ? "git status -s" : `git status -s && git add -A && git commit -m "${msg}" && git push`;
          const res = await handleMcp({
            method: "POST", headers: subHeaders,
            body: JSON.stringify({ jsonrpc: "2.0", id: rpc.id, method: "tools/call", params: { name: "turbo_exec", arguments: { ...(dev ? { _device: dev } : {}), ...(cwd ? { cwd } : {}), command: cmd } } }),
            actor, signal
          });
          return res;
        }
        const custom = await loadCustom();
        const pb = custom[pbName];
        if (!pb) return okJson(jsonRpcPayload(rpc.id, { ok: false, error: `Unknown playbook '${pbName}'` }, true));
        const subst = (v) => {
          if (typeof v === "string") return v.replace(/\{\{([a-zA-Z0-9_.-]+)\}\}/g, (_, k) => (Object.hasOwn(params, k) ? String(params[k]) : `{{${k}}}`));
          if (Array.isArray(v)) return v.map(subst);
          if (v && typeof v === "object") return Object.fromEntries(Object.entries(v).map(([k, val]) => [k, subst(val)]));
          return v;
        };
        const calls = pb.steps.map((s) => ({ ...(s.device ? { device: subst(s.device) } : {}), tool: s.tool, arguments: subst(s.arguments || {}) }));
        return await handleMcp({
          method: "POST", headers: subHeaders,
          body: JSON.stringify({ jsonrpc: "2.0", id: rpc.id, method: "tools/call", params: { name: "relay_batch", arguments: { calls, sequential: true, stop_on_error: true } } }),
          actor, signal
        });
      }
      return okJson(jsonRpcPayload(rpc.id, { ok: false, error: "action must be list, run, save, or delete" }, true));
    }
    return okJson(jsonRpcPayload(rpc.id, { error: "Unknown relay tool" }, true));
  }

  async function handleMcp({ method = "POST", headers = {}, body = "", actor = "owner", verified = false, authMeta = {}, forcedId = null, signal = null, preloadedDevices = null }) {
    const started = Date.now();
    const isE2ee = String(headers["x-pcc-e2ee"] || "").toLowerCase() === "v1";
    let rpc = null;
    if (body && !isE2ee) { try { rpc = JSON.parse(body); } catch {} }
    const mcpMethod = isE2ee ? "e2ee/blind" : (typeof rpc?.method === "string" ? rpc.method : headers["mcp-method"] || method);
    const mcpName = isE2ee ? "e2ee" : (mcpMethod === "tools/call" && typeof rpc?.params?.name === "string" ? rpc.params.name : headers["mcp-name"] || "");

    if (mcpMethod === "tools/call" && RELAY_META_NAMES.has(mcpName)) return handleMetaTool(rpc, { actor, headers, signal });
    if (mcpMethod === "resources/read" && String(rpc?.params?.uri || "").startsWith("relay://")) {
      const uri = String(rpc.params.uri), devices = await adapter.listDevices({ refresh: true });
      const payload = uri === "relay://devices" ? { ...(adapter.hubMode ? { hubMode: adapter.hubMode } : {}), workerVersion: hubMeta.version, onlineCount: devices.filter((d) => d.online).length, selectedDeviceId: devices.find((d) => d.selected)?.id || null, devices }
        : uri === "relay://status" ? adapter.buildStatusResource({ devices, actor, verified, authMeta })
        : uri === "relay://audit" ? (() => { const entries = adapter.listAudit(30); return { count: entries.length, entries }; })() : null;
      if (payload) {
        adapter.recordAudit({ actor, mcpMethod: "resources/read", mcpName: uri, status: 200, durationMs: Date.now() - started, ok: true });
        const cacheHint = LIST_CACHE_HINTS[`resources/read:${uri}`] || { ttlMs: 5000, cacheScope: "private" };
        const bodyStr = JSON.stringify({ jsonrpc: "2.0", id: rpc?.id ?? null, result: { contents: [{ uri, mimeType: "application/json", text: JSON.stringify(payload, null, 2) }], ...cacheHint } });
        return { status: 200, headers: { "content-type": "application/json", "cache-control": "no-store", etag: computeWeakEtag(bodyStr) }, body: bodyStr };
      }
    }
    if (mcpMethod === "prompts/get" && RELAY_PROMPT_NAMES.has(String(rpc?.params?.name || ""))) {
      const name = String(rpc.params.name), devices = await adapter.listDevices({ refresh: true });
      const text = buildRelayPromptText(name, rpc.params?.arguments || {}, devices, hubMeta);
      adapter.recordAudit({ actor, mcpMethod: "prompts/get", mcpName: name, status: 200, durationMs: Date.now() - started, ok: true });
      return okJson({ jsonrpc: "2.0", id: rpc?.id ?? null, result: { description: RELAY_PROMPTS.find((p) => p.name === name)?.description || name, messages: [{ role: "user", content: { type: "text", text } }] } });
    }

    const devices = preloadedDevices || (await adapter.listDevices({ refresh: true }));
    const onlineDevices = devices.filter((d) => d.online);
    let forwardedBody = body, targetQuery = forcedId ? "" : String(headers["x-target-device"] || "").trim();
    if (!forcedId && mcpMethod === "tools/call" && typeof rpc?.params?.arguments?._device === "string") {
      targetQuery = rpc.params.arguments._device.trim();
      const cleanedArgs = { ...rpc.params.arguments };
      delete cleanedArgs._device;
      forwardedBody = JSON.stringify({ ...rpc, params: { ...rpc.params, arguments: cleanedArgs } });
    } else if (!forcedId && mcpMethod.startsWith("tasks/") && typeof rpc?.params?._device === "string") {
      targetQuery = rpc.params._device.trim();
    }

    let targetDevice = null;
    const mcpSessionId = String(headers?.["mcp-session-id"] || "").trim();
    if (forcedId) targetDevice = devices.find((d) => d.id === forcedId) || null;
    else if (targetQuery) {
      const r = resolveDeviceFromList(devices, targetQuery);
      if (r.error) { adapter.recordAudit({ actor, mcpMethod, mcpName, status: r.status, durationMs: Date.now() - started, ok: false, error: r.error }); return selfHeal(rpc, devices, "DEVICE_TARGET_ERROR", r.error, r.status); }
      targetDevice = r.device;
    } else {
      const mcpTarget = mcpSessionId && adapter.getSessionTarget ? adapter.getSessionTarget(mcpSessionId) : "";
      if (mcpTarget) {
        const r = resolveDeviceFromList(devices, mcpTarget);
        if (r.device?.online) targetDevice = r.device;
      }
      if (!targetDevice) {
        const { target, autoFallback } = resolveEffectiveTargetDevice(devices);
        targetDevice = target;
        if (autoFallback && targetDevice?.online && adapter.selectDevice) {
          try { await adapter.selectDevice(targetDevice.id); } catch {}
        }
      }
    }

    if (!targetDevice || !targetDevice.online) {
      if (mcpMethod === "initialize" || mcpMethod === "server/discover") {
        adapter.recordAudit({ actor, mcpMethod, mcpName, status: 200, durationMs: Date.now() - started, ok: true });
        const initObj = buildEdgeInitializePayload(rpc, devices, { ...hubMeta, headerProtocolVersion: headers["mcp-protocol-version"] || "" });
        return { status: 200, headers: { "content-type": "application/json", "cache-control": "no-store", "mcp-protocol-version": initObj.result.protocolVersion }, body: JSON.stringify(initObj) };
      }
      if (mcpMethod === "notifications/initialized") { adapter.recordAudit({ actor, mcpMethod, mcpName: "", status: 202, durationMs: Date.now() - started, ok: true }); return { status: 202, headers: { "cache-control": "no-store" }, body: "" }; }
      if (mcpMethod === "ping") return okJson({ jsonrpc: "2.0", id: rpc?.id ?? null, result: {} });
      const fallbackLists = {
        "tools/list": { tools: RELAY_META_TOOLS, ...LIST_CACHE_HINTS["tools/list"] },
        "resources/list": { resources: RELAY_RESOURCES, ...LIST_CACHE_HINTS["resources/list"] },
        "prompts/list": { prompts: RELAY_PROMPTS, ...LIST_CACHE_HINTS["prompts/list"] }
      };
      if (fallbackLists[mcpMethod]) {
        adapter.recordAudit({ actor, mcpMethod, mcpName, status: 200, durationMs: Date.now() - started, ok: true });
        const bodyStr = JSON.stringify({ jsonrpc: "2.0", id: rpc?.id ?? null, result: fallbackLists[mcpMethod] });
        return { status: 200, headers: { "content-type": "application/json", "cache-control": "no-store", etag: computeWeakEtag(bodyStr) }, body: bodyStr };
      }
    }

    if (targetDevice && !targetDevice.online) { adapter.recordAudit({ actor, deviceId: targetDevice.id, deviceName: targetDevice.name, mcpMethod, mcpName, status: 503, durationMs: Date.now() - started, ok: false, error: "Selected device offline" }); return selfHeal(rpc, devices, "SELECTED_DEVICE_OFFLINE", adapter.offlineMessage(targetDevice), 503); }
    if (!targetDevice) {
      if (onlineDevices.length === 0) { adapter.recordAudit({ actor, mcpMethod, mcpName, status: 503, durationMs: Date.now() - started, ok: false, error: "No device online" }); return selfHeal(rpc, devices, "NO_DEVICE_ONLINE", adapter.noDeviceMessage, 503); }
      if (onlineDevices.length > 1) { adapter.recordAudit({ actor, mcpMethod, mcpName, status: 409, durationMs: Date.now() - started, ok: false, error: "Multiple devices online" }); return selfHeal(rpc, devices, "MULTIPLE_DEVICES_ONLINE", adapter.multipleDevicesMessage, 409); }
      targetDevice = onlineDevices[0];
    }

    const callArgs = rpc?.params?.arguments && typeof rpc.params.arguments === "object" ? rpc.params.arguments : {};
    if (targetDevice.readOnly && mcpMethod === "tools/call" && !isCallPermittedUnderReadOnlyLock(mcpName, callArgs)) {
      adapter.recordAudit({ actor, deviceId: targetDevice.id, deviceName: targetDevice.name, mcpMethod, mcpName, status: 403, durationMs: Date.now() - started, ok: false, error: "Device read-only lock" });
      return okJson(jsonRpcPayload(rpc?.id ?? null, adapter.readOnlyBlockMessage(targetDevice), true));
    }

    if (mcpMethod === "tasks/list" || mcpMethod === "tasks/get" || mcpMethod === "tasks/update" || mcpMethod === "tasks/result" || mcpMethod === "tasks/cancel" || mcpMethod === "tasks/subscribe") {
      const taskParams = rpc?.params && typeof rpc.params === "object" ? rpc.params : {};
      const taskId = typeof taskParams.taskId === "string" ? taskParams.taskId.trim() : "";
      if (mcpMethod !== "tasks/list" && !taskId) {
        return okJson({ jsonrpc: "2.0", id: rpc?.id ?? null, error: { code: -32602, message: `${mcpMethod} requires params.taskId` } });
      }
      if ((mcpMethod === "tasks/cancel" || mcpMethod === "tasks/subscribe") && targetDevice.readOnly) {
        adapter.recordAudit({ actor, deviceId: targetDevice.id, deviceName: targetDevice.name, mcpMethod, mcpName: taskId, status: 403, durationMs: Date.now() - started, ok: false, error: "Device read-only lock" });
        return okJson({ jsonrpc: "2.0", id: rpc?.id ?? null, error: { code: -32003, message: adapter.readOnlyBlockMessage(targetDevice) } });
      }
      let webhookUrl = "";
      if (mcpMethod === "tasks/subscribe") {
        webhookUrl = String(taskParams.webhookUrl || taskParams.webhook_url || "").trim();
        let parsedUrl = null;
        try { parsedUrl = new URL(webhookUrl); } catch {}
        if (!parsedUrl || !["http:", "https:"].includes(parsedUrl.protocol)) {
          return okJson({ jsonrpc: "2.0", id: rpc?.id ?? null, error: { code: -32602, message: "tasks/subscribe requires a valid http(s) params.webhookUrl" } });
        }
      }
      const mapJobStatus = (st, exitCode) => {
        if (st === "running") return "working";
        if (st === "killed") return "cancelled";
        if (st === "exited" && exitCode === 0) return "completed";
        return "failed";
      };
      const jobArgs = mcpMethod === "tasks/list"
        ? { action: "list", all_lanes: true }
        : (mcpMethod === "tasks/get" || mcpMethod === "tasks/update")
          ? { action: "output", job_id: taskId }
          : mcpMethod === "tasks/result"
            ? { action: "wait", job_id: taskId, ...(Number.isFinite(Number(taskParams.waitMs)) ? { wait_ms: Number(taskParams.waitMs) } : {}) }
            : mcpMethod === "tasks/subscribe"
              ? { action: "subscribe", job_id: taskId, webhook_url: webhookUrl }
              : { action: "kill", job_id: taskId };
      const laneKey = targetDevice.connKey || targetDevice.id;
      const laneReg = getDeviceLaneRegistry(laneKey);
      const { lane: assignedLane } = laneReg.acquire({ key: mcpSessionId, preferredLaneId: String(headers?.["x-pcc-lane"] || "").trim(), tool: mcpMethod });
      let jobRes;
      try {
        jobRes = await adapter.forwardToDevice(targetDevice, {
          method: "POST",
          headers: { ...headers, "content-type": "application/json", accept: "application/json", "mcp-method": "tools/call", "mcp-name": "turbo_job", "x-pcc-lane": assignedLane.id },
          body: JSON.stringify({ jsonrpc: "2.0", id: rpc?.id ?? `task-${crypto.randomUUID()}`, method: "tools/call", params: { name: "turbo_job", arguments: jobArgs } }),
          mcpMethod: "tools/call",
          signal,
          allowStream: false
        });
      } finally {
        laneReg.release(assignedLane.id, { tool: mcpMethod });
      }
      let parsed = null;
      try { parsed = JSON.parse(jobRes?.body || "{}"); } catch {}
      const sc = parsed?.result?.structuredContent || {};
      const isErr = (jobRes?.status || 500) >= 400 || Boolean(parsed?.error) || Boolean(parsed?.result?.isError && sc.error);
      if (isErr && sc.error) {
        adapter.recordAudit({ actor, deviceId: targetDevice.id, deviceName: targetDevice.name, mcpMethod, mcpName: taskId, status: 404, durationMs: Date.now() - started, ok: false, error: String(sc.error) });
        return okJson({ jsonrpc: "2.0", id: rpc?.id ?? null, error: { code: -32602, message: String(sc.error) } });
      }
      adapter.recordAudit({ actor, deviceId: targetDevice.id, deviceName: targetDevice.name, mcpMethod, mcpName: taskId, status: 200, durationMs: Date.now() - started, ok: true });
      if (mcpMethod === "tasks/list") {
        const tasks = (Array.isArray(sc.jobs) ? sc.jobs : []).map((j) => ({
          taskId: j.jobId,
          status: mapJobStatus(j.status, j.exitCode),
          statusMessage: j.command ? `${j.status}: ${String(j.command).slice(0, 120)}` : String(j.status || "working"),
          pollInterval: 2000,
          meta: { pid: j.pid, exitCode: j.exitCode, elapsedMs: j.elapsedMs, cwd: j.cwd, ...(j.laneId ? { laneId: j.laneId } : {}) }
        }));
        const bodyStr = JSON.stringify({ jsonrpc: "2.0", id: rpc?.id ?? null, result: { tasks, ttlMs: 2000, cacheScope: "private" } });
        return { status: 200, headers: { "content-type": "application/json", "cache-control": "no-store", etag: computeWeakEtag(bodyStr) }, body: bodyStr };
      }
      if (mcpMethod === "tasks/get" || mcpMethod === "tasks/update") {
        const status = mapJobStatus(sc.status, sc.exitCode);
        return okJson({
          jsonrpc: "2.0",
          id: rpc?.id ?? null,
          result: {
            taskId,
            status,
            statusMessage: status === "working" ? `Running (pid ${sc.pid ?? "?"})` : `Finished (${sc.status}, exit=${sc.exitCode ?? "?"})`,
            ...(status === "working" ? { pollInterval: 2000 } : {}),
            meta: { pid: sc.pid, exitCode: sc.exitCode, durationMs: sc.durationMs, stdoutLength: sc.stdoutLength, stderrLength: sc.stderrLength }
          }
        });
      }
      if (mcpMethod === "tasks/subscribe") {
        return okJson({ jsonrpc: "2.0", id: rpc?.id ?? null, result: { taskId, subscribed: true, webhookUrl, status: mapJobStatus(sc.status, sc.exitCode) } });
      }
      if (mcpMethod === "tasks/cancel") {
        return okJson({ jsonrpc: "2.0", id: rpc?.id ?? null, result: { taskId, status: "cancelled", statusMessage: "Cancelled via turbo_job kill" } });
      }
      const status = mapJobStatus(sc.status, sc.exitCode);
      return okJson({
        jsonrpc: "2.0",
        id: rpc?.id ?? null,
        result: {
          taskId,
          status,
          content: parsed?.result?.content || [{ type: "text", text: JSON.stringify(sc) }],
          structuredContent: sc,
          isError: status === "failed"
        }
      });
    }

    const toolProfile = String(headers["x-pcc-tool-profile"] || "full").trim().toLowerCase();
    if (mcpMethod === "tools/list" && headers["x-no-cache"] !== "1" && adapter.getCachedManifest) {
      const cachedTools = await adapter.getCachedManifest(targetDevice.connKey || targetDevice.id, targetDevice.id);
      if (Array.isArray(cachedTools)) {
        const filtered = targetDevice.readOnly ? cachedTools.filter((t) => READONLY_UPSTREAM_TOOLS.has(t?.name)) : cachedTools;
        const merged = injectMetaToolsIntoBody(JSON.stringify({ jsonrpc: "2.0", id: rpc?.id ?? null, result: { tools: filtered } }), "application/json", toolProfile);
        adapter.recordAudit({ actor, deviceId: targetDevice.id, deviceName: targetDevice.name, mcpMethod, mcpName: `tools/list(cached:${toolProfile})`, status: 200, durationMs: Date.now() - started, ok: true });
        return { status: 200, headers: { "content-type": "application/json", "cache-control": "no-store", etag: computeWeakEtag(merged), [adapter.cacheHeaderName || "x-pcc-edge-cache"]: "HIT" }, body: merged };
      }
    }

    const allowStream = isE2ee || mcpMethod === "tools/call";
    const laneKey = targetDevice.connKey || targetDevice.id;
    const laneReg = getDeviceLaneRegistry(laneKey);
    const { lane: assignedLane } = laneReg.acquire({
      key: mcpSessionId,
      preferredLaneId: String(headers?.["x-pcc-lane"] || "").trim(),
      tool: mcpName || mcpMethod,
      cwd: typeof callArgs?.cwd === "string" ? callArgs.cwd : ""
    });
    const forwardedHeaders = { ...headers, "x-pcc-lane": assignedLane.id };
    let res;
    try {
      res = await adapter.forwardToDevice(targetDevice, { method, headers: forwardedHeaders, body: forwardedBody, mcpMethod, signal, allowStream });
    } finally {
      laneReg.release(assignedLane.id, { tool: mcpName || mcpMethod });
    }
    const outHeaders = { "cache-control": "no-store" };
    for (const k of ["content-type", "mcp-session-id", "mcp-protocol-version", "x-pcc-e2ee"]) if (res.headers?.[k]) outHeaders[k] = res.headers[k];

    if (res.bodyStream) {
      const ok = (res.status || 200) >= 200 && (res.status || 200) < 400;
      adapter.recordAudit({ actor, deviceId: targetDevice.id, deviceName: targetDevice.name, mcpMethod, mcpName, status: res.status || 200, durationMs: Date.now() - started, ok, error: ok ? "" : `HTTP ${res.status || 502}` });
      return { status: res.status || 200, headers: outHeaders, body: "", bodyStream: res.bodyStream };
    }

    let responseBody = [202, 204].includes(res.status) ? "" : String(res.body || "");
    const ct = res.headers?.["content-type"] || "";
    if (!isE2ee && responseBody && res.status >= 200 && res.status < 300) {
      if (mcpMethod === "tools/list") {
        if (adapter.setCachedManifest) { try { const p = JSON.parse(responseBody); if (Array.isArray(p?.result?.tools)) await adapter.setCachedManifest(targetDevice.connKey || targetDevice.id, p.result.tools.slice(0, 250)); } catch {} }
        responseBody = injectMetaToolsIntoBody(responseBody, ct, toolProfile);
        outHeaders.etag = computeWeakEtag(responseBody);
      } else if (mcpMethod === "initialize" || mcpMethod === "server/discover") {
        responseBody = enrichInitializeBody(responseBody, ct, devices, hubMeta, mcpMethod === "server/discover");
      } else if (mcpMethod === "resources/list") {
        responseBody = injectRelayResourcesIntoBody(responseBody, ct);
        outHeaders.etag = computeWeakEtag(responseBody);
      } else if (mcpMethod === "prompts/list") {
        responseBody = injectRelayPromptsIntoBody(responseBody, ct);
        outHeaders.etag = computeWeakEtag(responseBody);
      }
    }

    const ok = res.status >= 200 && res.status < 400;
    adapter.recordAudit({ actor, deviceId: targetDevice.id, deviceName: targetDevice.name, mcpMethod, mcpName, status: res.status || 502, durationMs: Date.now() - started, ok, error: ok ? "" : `HTTP ${res.status || 502}` });
    return { status: res.status || 502, headers: outHeaders, body: responseBody };
  }

  return { handleMcp, buildInitializePayload: (rpc, devices) => buildEdgeInitializePayload(rpc, devices, hubMeta) };
}

export function renderAdminDashboard({
  title = "Private Desktop MCP", heading = "Private Desktop MCP 设备管理", version = DEFAULT_HUB_VERSION,
  bannerHtml = "", pendingHeading = "待批准", pendingEmpty = "暂无待批准的设备", pending = [],
  devicesHeading = "已配对设备", devicesEmpty = "暂无设备", devices = [], audits = [],
  showRevokeAll = false, showTransportBadge = false, canRevoke = () => true
}) {
  const form = (act, id, label, extra = "") => `<form action="/admin/${act}" method="post"><input type="hidden" name="id" value="${escHtml(id)}">${extra}<button>${escHtml(label)}</button></form>`;
  const now = Date.now();
  const pRows = pending.filter((x) => !x.approved && x.expires > now).map((x) => `<li><b>${escHtml(x.name)}</b> — 配对码 <code>${escHtml(x.code)}</code> ${form("approve", x.id, "批准设备")}</li>`).join("") || `<li>${escHtml(pendingEmpty)}</li>`;
  const dRows = devices.map((x) => {
    const badges = [x.online ? '<span class="b ok">在线</span>' : '<span class="b off">离线</span>', showTransportBadge ? `<span class="b tr">${escHtml(x.transport || "mesh")}</span>` : "", x.selected ? '<span class="b sel">当前选中</span>' : "", x.readOnly ? '<span class="b ro">只读锁定</span>' : "", x.clientMode === "READONLY" ? '<span class="b ro">节点只读</span>' : ""].filter(Boolean).join(" ");
    const meta = [x.platform, x.arch, x.dnsName || x.ipv4 || "", x.cliVersion ? "v" + x.cliVersion : "", x.lastSeen ? "最近活跃 " + String(x.lastSeen).slice(0, 19).replace("T", " ") + "Z" : ""].filter(Boolean).join(" · ");
    return `<li><div><b>${escHtml(x.name)}</b> ${badges}<div class="meta">${escHtml(x.id)} · ${escHtml(meta)}</div></div><div class="actions">${form("select", x.id, "选择此设备")}${form("readonly", x.id, x.readOnly ? "解除只读锁定" : "锁定为只读")}${form("rename", x.id, "重命名", '<input name="name" placeholder="新名称" maxlength="40">')}${canRevoke(x) ? form("revoke", x.id, "撤销授权") : ""}</div></li>`;
  }).join("") || `<li>${escHtml(devicesEmpty)}</li>`;
  const aRows = audits.map((a) => `<tr><td>${escHtml(a.ts.slice(11, 19))}</td><td>${escHtml(a.deviceName || a.deviceId.slice(0, 8))}</td><td><code>${escHtml(a.mcpName || a.mcpMethod)}</code></td><td>${a.ok ? "OK" : "ERR"} (${escHtml(a.status)})</td><td>${escHtml(a.durationMs)}ms</td><td>${escHtml(a.actor)}</td></tr>`).join("") || '<tr><td colspan="6">暂无审计记录</td></tr>';
  const revokeAll = showRevokeAll && devices.length > 0 ? `<form action="/admin/revoke-all" method="post" style="margin-top:1rem"><button class="danger">紧急熔断：撤销全部 ${devices.length} 台设备</button></form>` : "";
  return (
    `<!doctype html><html lang="zh"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${escHtml(title)}</title>` +
    "<style>body{font:15px/1.5 system-ui;max-width:920px;margin:2rem auto;padding:1rem;background:#f6f7f9;color:#111}ul{list-style:none;padding:0}li{margin:.8rem 0;padding:1rem;background:#fff;border-radius:12px;box-shadow:0 1px 3px rgba(0,0,0,.06)}.meta{color:#666;font-size:12px;margin-top:.2rem}.actions{margin-top:.6rem;display:flex;flex-wrap:wrap;gap:.4rem;align-items:center}form{display:inline-flex;gap:.3rem;align-items:center}button{padding:.35rem .7rem;border-radius:6px;border:1px solid #ccc;background:#fff;cursor:pointer}button.danger{background:#fee2e2;border-color:#ef4444;color:#991b1b}input{padding:.3rem .5rem;border:1px solid #ccc;border-radius:6px;width:120px}.b{display:inline-block;padding:.1rem .45rem;border-radius:999px;font-size:12px;margin-left:.3rem}.b.ok{background:#dcfce7;color:#166534}.b.off{background:#e5e7eb;color:#374151}.b.sel{background:#dbeafe;color:#1e40af}.b.ro{background:#fef3c7;color:#92400e}.b.tr{background:#ede9fe;color:#5b21b6}.banner{padding:.6rem .9rem;border-radius:8px;font-size:13px}.banner.ok{background:#ecfdf5;color:#065f46}.banner.warn{background:#fef3c7;color:#92400e}table{width:100%;border-collapse:collapse;background:#fff;border-radius:12px;overflow:hidden;font-size:13px}th,td{padding:.5rem .7rem;border-bottom:1px solid #eee;text-align:left}</style>" +
    `<h1>${escHtml(heading)} <small>v${escHtml(version)}</small></h1>${bannerHtml}<h2>${escHtml(pendingHeading)}</h2><ul>${pRows}</ul><h2>${escHtml(devicesHeading)}</h2><ul>${dRows}</ul>${revokeAll}` +
    `<h2>最近调用审计（仅元数据）</h2><table><thead><tr><th>UTC</th><th>设备</th><th>工具/方法</th><th>状态</th><th>耗时</th><th>操作者</th></tr></thead><tbody>${aRows}</tbody></table><p><a href="/admin/devices">刷新</a></p></html>`
  );
}

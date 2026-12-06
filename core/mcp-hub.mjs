export const HUB_PROTOCOL_VERSION = 3;
export const SUPPORTED_PROTOCOL_VERSIONS = ["2025-06-18", "2025-03-26", "2024-11-05"];

export const READONLY_UPSTREAM_TOOLS = new Set([
  "read_file",
  "read_multiple_files",
  "list_directory",
  "get_file_info",
  "start_search",
  "get_more_search_results",
  "list_searches",
  "stop_search",
  "list_processes",
  "list_sessions",
  "read_process_output",
  "get_config",
  "get_usage_stats",
  "get_recent_tool_calls",
  "get_prompts",
  "turbo_read_files",
  "turbo_search",
  "turbo_sysinfo",
  "turbo_tree",
  "turbo_tailnet_peers",
  "turbo_batch"
]);

export function isCallPermittedUnderReadOnlyLock(mcpName, args = {}, depth = 0) {
  if (!mcpName) return false;
  if (mcpName === "turbo_batch") {
    if (depth > 0) return false;
    const calls = Array.isArray(args?.calls) ? args.calls : null;
    if (!calls || calls.length === 0 || calls.length > 32) return false;
    return calls.every((sub) => {
      const subTool = typeof sub?.tool === "string" ? sub.tool : typeof sub?.name === "string" ? sub.name : "";
      if (!subTool || subTool === "turbo_batch") return false;
      return isCallPermittedUnderReadOnlyLock(subTool, sub?.arguments || {}, depth + 1);
    });
  }
  if (mcpName === "turbo_tailnet_call") {
    if (depth > 0) return false;
    const targetTool = typeof args?.tool === "string" ? args.tool : "";
    return isCallPermittedUnderReadOnlyLock(targetTool, args?.arguments || {}, depth + 1);
  }
  return READONLY_UPSTREAM_TOOLS.has(mcpName);
}

export const RELAY_META_TOOLS = [
  {
    name: "relay_list_devices",
    description:
      "List all paired or discovered remote desktop devices, their online status, transport, platform, version, read-only lock, and which device is currently selected.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false }
  },
  {
    name: "relay_select_device",
    description:
      "Select the active target desktop device for subsequent tool calls by exact device_id or unambiguous device_name.",
    inputSchema: {
      type: "object",
      properties: {
        device_id: { type: "string", description: "Exact paired or discovered device ID" },
        device_name: { type: "string", description: "Case-insensitive device name or Tailscale hostname" }
      },
      additionalProperties: false
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false }
  },
  {
    name: "relay_ping_device",
    description:
      "Ping an online device over the active transport (Cloudflare WebSocket or Tailscale P2P) and return end-to-end RTT latency and local gateway health.",
    inputSchema: {
      type: "object",
      properties: {
        device_id: { type: "string", description: "Optional target device ID" },
        device_name: { type: "string", description: "Optional target device name" }
      },
      additionalProperties: false
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false }
  },
  {
    name: "relay_set_device_policy",
    description:
      "Configure hub governance on a device: toggle its read-only lock (blocking write/shell tools at the hub) or rename the device.",
    inputSchema: {
      type: "object",
      properties: {
        device_id: { type: "string", description: "Target device ID" },
        device_name: { type: "string", description: "Target device name" },
        read_only: { type: "boolean", description: "Set true to lock device to read-only tools at the hub, false to unlock" },
        new_name: { type: "string", description: "Optional new display name for the device (max 40 chars)" }
      },
      additionalProperties: false
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false }
  },
  {
    name: "relay_recent_activity",
    description:
      "View recent sanitized hub audit metadata (timestamps, actor, device, tool name, status, duration). Never exposes file contents or command output.",
    inputSchema: {
      type: "object",
      properties: {
        limit: { type: "integer", minimum: 1, maximum: 50, description: "Number of recent entries (default 20)" }
      },
      additionalProperties: false
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false }
  },
  {
    name: "relay_batch",
    description:
      "Execute up to 20 tool calls concurrently across one or multiple connected desktop devices in ONE single MCP round-trip (eliminates sequential WAN latency for multi-file and cross-machine tasks).",
    inputSchema: {
      type: "object",
      properties: {
        calls: {
          type: "array",
          minItems: 1,
          maxItems: 20,
          items: {
            type: "object",
            properties: {
              tool: { type: "string", description: "Tool name to execute" },
              arguments: { type: "object", description: "Arguments object for the tool" },
              device: { type: "string", description: "Optional target device ID or name (overrides selected device)" }
            },
            required: ["tool"]
          }
        }
      },
      required: ["calls"],
      additionalProperties: false
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true }
  }
];

export const RELAY_RESOURCES = [
  {
    uri: "relay://devices",
    name: "Paired & Discovered Desktop Devices",
    description: "Live inventory of desktop devices, online state, transport, OS/arch, read-only locks, and current selection.",
    mimeType: "application/json"
  },
  {
    uri: "relay://status",
    name: "Relay / Hub & Security Posture",
    description: "Relay or Tailnet Hub version, supported protocol features, authentication mode, and online device count.",
    mimeType: "application/json"
  },
  {
    uri: "relay://audit",
    name: "Recent Sanitized Tool Audit Log",
    description: "Recent metadata-only tool call audit entries.",
    mimeType: "application/json"
  }
];

export const RELAY_PROMPTS = [
  {
    name: "multi-device-triage",
    description: "Inspect paired or Tailscale-discovered desktop devices, check online connectivity/latency, and route tasks across machines safely.",
    arguments: [
      { name: "task", description: "Optional goal or investigation to perform across devices", required: false }
    ]
  },
  {
    name: "safe-remote-maintenance",
    description: "Perform remote desktop file or shell maintenance with read-only preflight, explicit device targeting, and audit review.",
    arguments: [
      { name: "target_device", description: "Target device name or ID", required: false },
      { name: "operation", description: "Maintenance operation to execute", required: true }
    ]
  }
];

export const RELAY_META_NAMES = new Set(RELAY_META_TOOLS.map((t) => t.name));
export const RELAY_PROMPT_NAMES = new Set(RELAY_PROMPTS.map((p) => p.name));

export const DEVICE_PARAM_SCHEMA = {
  type: "string",
  description: "Optional target device ID or name for this single call (overrides currently selected device)."
};

export const jsonResponse = (v, s = 200, extraHeaders = {}) =>
  new Response(JSON.stringify(v), {
    status: s,
    headers: { "content-type": "application/json", "cache-control": "no-store", ...extraHeaders }
  });

export function constantTimeEqual(a, b) {
  const sa = String(a || "");
  const sb = String(b || "");
  if (sa.length !== sb.length) return false;
  let diff = 0;
  for (let i = 0; i < sa.length; i++) {
    diff |= sa.charCodeAt(i) ^ sb.charCodeAt(i);
  }
  return diff === 0;
}

export function sanitizeLabel(value, fallback = "Device", max = 48) {
  const cleaned = String(value || "")
    .replace(/[^a-zA-Z0-9_. -]/g, "")
    .trim()
    .slice(0, max);
  return cleaned || fallback;
}

export function sanitizeShort(value, max = 32) {
  return String(value || "")
    .replace(/[^a-zA-Z0-9._+-]/g, "")
    .slice(0, max);
}

export function sanitizeDeviceId(value, max = 64) {
  return String(value || "")
    .replace(/[^a-zA-Z0-9._:+-]/g, "")
    .slice(0, max);
}

export function jsonRpcResult(id, payload, isError = false) {
  return jsonResponse({
    jsonrpc: "2.0",
    id: id ?? null,
    result: {
      content: [{ type: "text", text: typeof payload === "string" ? payload : JSON.stringify(payload, null, 2) }],
      ...(typeof payload === "object" && payload !== null ? { structuredContent: payload } : {}),
      isError
    }
  });
}

export function sanitizeContext(raw) {
  if (!raw || typeof raw !== "object") return null;
  const cleanStr = (v, max) =>
    String(v || "")
      .replace(/[\r\n\t\x00-\x1f]/g, " ")
      .trim()
      .slice(0, max);
  const out = {};
  const username = cleanStr(raw.username, 64);
  const shell = cleanStr(raw.shell, 32);
  const cwd = cleanStr(raw.cwd, 260);
  const homeDir = cleanStr(raw.homeDir, 200);
  const gitBranch = cleanStr(raw.gitBranch, 64);
  if (username) out.username = username;
  if (shell) out.shell = shell;
  if (cwd) out.cwd = cwd;
  if (homeDir) out.homeDir = homeDir;
  if (gitBranch) out.gitBranch = gitBranch;
  if (typeof raw.ripgrep === "boolean") out.ripgrep = raw.ripgrep;
  return Object.keys(out).length > 0 ? out : null;
}

export function buildRelayInstructions(
  devices = [],
  { version = "0.8.0", hubLabel = "Private Desktop MCP Relay", extraHint = "" } = {}
) {
  const online = devices.filter((d) => d.online);
  const selected = devices.find((d) => d.selected);
  const deviceSummary = devices.length
    ? devices
        .map((d) => {
          const transportTag = d.transport ? `, ${d.transport}` : "";
          const roTag = d.readOnly || d.clientMode === "READONLY" ? ", READONLY" : "";
          const selTag = d.selected ? ", SELECTED" : "";
          const ctx = d.context;
          const ctxParts = [];
          if (ctx?.username) ctxParts.push(`user=${ctx.username}`);
          if (ctx?.shell) ctxParts.push(`shell=${ctx.shell}`);
          if (ctx?.cwd) ctxParts.push(`cwd=${ctx.cwd}`);
          if (ctx?.gitBranch) ctxParts.push(`git=${ctx.gitBranch}`);
          const ctxTag = ctxParts.length ? ` [${ctxParts.join(", ")}]` : "";
          return `${d.name} (${String(d.id).slice(0, 8)}…: ${d.online ? "ONLINE" : "offline"}, ${d.platform || "unknown"}${transportTag}${roTag}${selTag})${ctxTag}`;
        })
        .join("; ")
    : "none connected yet";

  return (
    `[${hubLabel} v${version}] ` +
    `Devices (${online.length}/${devices.length} online): ${deviceSummary}. ` +
    (selected ? `Active target: ${selected.name} (${selected.id}). ` : "") +
    "Execution playbook (optimize latency & round-trips): " +
    "1) Batch independent operations in 1 round-trip with `turbo_batch` (single machine) or `relay_batch` (multi-machine); " +
    "2) Use `turbo_tree`, `turbo_search` (ripgrep), and `turbo_read_files` to inspect projects in 1-2 calls; " +
    "3) Edit atomically with `turbo_edit` / `turbo_write_file` / `turbo_fs`; " +
    "4) Run commands via `turbo_exec` (long builds/servers auto-promote to a background `job_id` — manage via `turbo_job` so cloud requests never time out); " +
    "5) Multi-device controls: `relay_list_devices`, `relay_select_device`, `relay_ping_device`, `relay_set_device_policy`, or `_device` per call. " +
    "Resources `relay://devices`, `relay://status`, and `relay://audit` are always available." +
    (extraHint ? ` ${extraHint}` : "")
  );
}

export function transformRpcJsonOrSse(bodyText, contentType, transformObj) {
  if (String(contentType || "").toLowerCase().includes("text/event-stream")) {
    let changed = false;
    const lines = String(bodyText || "").split(/\r?\n/);
    const updated = lines.map((line) => {
      if (!line.startsWith("data:")) return line;
      const raw = line.slice(5).trim();
      if (!raw || raw === "[DONE]") return line;
      try {
        const parsed = JSON.parse(raw);
        const merged = transformObj(parsed);
        if (merged) {
          changed = true;
          return "data: " + JSON.stringify(merged);
        }
      } catch {
        return line;
      }
      return line;
    });
    return changed ? updated.join("\n") : bodyText;
  }

  try {
    const parsed = JSON.parse(String(bodyText || ""));
    const merged = transformObj(parsed);
    return merged ? JSON.stringify(merged) : bodyText;
  } catch {
    return bodyText;
  }
}

export function injectMetaToolsIntoBody(bodyText, contentType = "") {
  return transformRpcJsonOrSse(bodyText, contentType, (obj) => {
    if (!obj || typeof obj !== "object" || !Array.isArray(obj.result?.tools)) return null;
    const augmentedUpstream = obj.result.tools.map((tool) => {
      if (!tool || typeof tool !== "object" || RELAY_META_NAMES.has(tool.name)) return tool;
      const schema = tool.inputSchema && typeof tool.inputSchema === "object" ? tool.inputSchema : { type: "object", properties: {} };
      const props = schema.properties && typeof schema.properties === "object" ? schema.properties : {};
      if (Object.hasOwn(props, "_device")) return tool;
      return {
        ...tool,
        inputSchema: {
          ...schema,
          type: schema.type || "object",
          properties: {
            ...props,
            _device: DEVICE_PARAM_SCHEMA
          }
        }
      };
    });
    const existing = new Set(augmentedUpstream.map((t) => t?.name));
    const additions = RELAY_META_TOOLS.filter((t) => !existing.has(t.name));
    return {
      ...obj,
      result: {
        ...obj.result,
        tools: [...augmentedUpstream, ...additions]
      }
    };
  });
}

export function enrichInitializeBody(bodyText, contentType = "", devices = [], meta = {}) {
  const relayNote = buildRelayInstructions(devices, meta);
  return transformRpcJsonOrSse(bodyText, contentType, (obj) => {
    if (!obj || typeof obj !== "object" || !obj.result || typeof obj.result !== "object") return null;
    const prevInstructions = typeof obj.result.instructions === "string" ? obj.result.instructions.trim() : "";
    const capabilities = obj.result.capabilities && typeof obj.result.capabilities === "object" ? obj.result.capabilities : {};
    return {
      ...obj,
      result: {
        ...obj.result,
        capabilities: {
          ...capabilities,
          tools: capabilities.tools || {},
          resources: capabilities.resources || {},
          prompts: capabilities.prompts || {}
        },
        instructions: prevInstructions ? `${relayNote}\n\n${prevInstructions}` : relayNote
      }
    };
  });
}

export function injectRelayResourcesIntoBody(bodyText, contentType = "") {
  return transformRpcJsonOrSse(bodyText, contentType, (obj) => {
    if (!obj || typeof obj !== "object" || !Array.isArray(obj.result?.resources)) return null;
    return {
      ...obj,
      result: {
        ...obj.result,
        resources: [...RELAY_RESOURCES, ...obj.result.resources.filter((r) => !!r && !RELAY_RESOURCES.some((rr) => rr.uri === r.uri))]
      }
    };
  });
}

export function injectRelayPromptsIntoBody(bodyText, contentType = "") {
  return transformRpcJsonOrSse(bodyText, contentType, (obj) => {
    if (!obj || typeof obj !== "object" || !Array.isArray(obj.result?.prompts)) return null;
    return {
      ...obj,
      result: {
        ...obj.result,
        prompts: [...RELAY_PROMPTS, ...obj.result.prompts.filter((p) => !!p && !RELAY_PROMPT_NAMES.has(p.name))]
      }
    };
  });
}

export function resolveDeviceFromList(devices = [], query = "") {
  const q = String(query || "").trim();
  if (!q) return { error: "Empty device target", status: 400 };
  const byId = devices.find((d) => d.id === q);
  if (byId) return { device: byId };
  const lower = q.toLowerCase();
  const byName = devices.filter((d) => String(d.name || "").toLowerCase() === lower);
  if (byName.length === 1) return { device: byName[0] };
  if (byName.length > 1) {
    return {
      error: `Ambiguous device name "${q}" matches ${byName.length} devices; specify device_id instead`,
      status: 409
    };
  }
  const byHost = devices.filter((d) => {
    const dns = String(d.dnsName || "").toLowerCase();
    const host = String(d.hostName || "").toLowerCase();
    const shortDns = dns ? dns.split(".")[0] : "";
    return (dns && dns === lower) || (host && host === lower) || (shortDns && shortDns === lower);
  });
  if (byHost.length === 1) return { device: byHost[0] };
  if (byHost.length > 1) {
    return {
      error: `Ambiguous device host "${q}" matches ${byHost.length} devices; specify device_id instead`,
      status: 409
    };
  }
  return { error: `Unknown device "${q}"`, status: 404 };
}

export function buildEdgeInitializePayload(
  rpc,
  devices = [],
  { serverName = "private-desktop-mcp-relay", version = "0.8.0", hubLabel = "Private Desktop MCP Relay", extraHint = "" } = {}
) {
  const requestedVersion = rpc?.params?.protocolVersion;
  const protocolVersion = SUPPORTED_PROTOCOL_VERSIONS.includes(requestedVersion)
    ? requestedVersion
    : SUPPORTED_PROTOCOL_VERSIONS[0];
  return {
    jsonrpc: "2.0",
    id: rpc?.id ?? null,
    result: {
      protocolVersion,
      capabilities: {
        tools: { listChanged: false },
        resources: {},
        prompts: {}
      },
      serverInfo: {
        name: serverName,
        version
      },
      instructions: buildRelayInstructions(devices, { version, hubLabel, extraHint })
    }
  };
}

export function buildRelayPromptText(name, args = {}, devices = [], meta = {}) {
  const instructions = buildRelayInstructions(devices, meta);
  if (name === "multi-device-triage") {
    return (
      `${instructions}\n\n` +
      "Follow this multi-device triage workflow:\n" +
      "1. Call `relay_list_devices` to inspect all paired/discovered devices, their OS/platform, transport, read-only state, and online status.\n" +
      "2. For each online device relevant to the user's goal, call `relay_ping_device` to verify round-trip RTT and local gateway readiness.\n" +
      "3. Use `_device: \"<device_name_or_id>\"` on read-only tool calls (`read_file`, `list_directory`, `list_processes`) to compare or gather evidence across machines without mutating global selection.\n" +
      (args.task ? `\nUser task: ${args.task}` : "")
    );
  }
  if (name === "safe-remote-maintenance") {
    return (
      `${instructions}\n\n` +
      "Follow this safe remote maintenance workflow:\n" +
      `1. Confirm the target device (${args.target_device || "currently selected device"}) via \`relay_list_devices\` and verify it is online and not locked in read-only mode.\n` +
      "2. Run read-only discovery (`list_directory`, `read_file`, `get_file_info`, `list_processes`) before making any modification.\n" +
      "3. Present the exact paths or commands to the user if an operation is destructive.\n" +
      "4. After execution, verify the outcome and call `relay_recent_activity` to confirm a clean audit trail.\n" +
      (args.operation ? `\nRequested operation: ${args.operation}` : "")
    );
  }
  return "";
}

export function buildSelfHealingDeviceErrorPayload({
  rpc,
  devices = [],
  reasonCode,
  humanMessage,
  status,
  connectCommand = "npx --yes --prefer-online --package=@juexibobi/private-desktop-mcp@latest -- private-desktop-mcp connect"
}) {
  const onlineDevices = devices
    .filter((d) => d.online)
    .map((d) => ({
      id: d.id,
      name: d.name,
      platform: d.platform,
      readOnly: d.readOnly,
      ...(d.transport ? { transport: d.transport } : {})
    }));
  const selectedDeviceId = devices.find((d) => d.selected)?.id || null;
  const nextActions =
    onlineDevices.length > 1
      ? [
          `Call relay_select_device with one of the online devices: ${onlineDevices.map((d) => `${d.name} (${d.id})`).join(", ")}`,
          'Or pass `_device: "<device_name_or_id>"` in the tool call arguments to target a specific machine directly.'
        ]
      : onlineDevices.length === 1
        ? [
            `Call relay_select_device with device_id "${onlineDevices[0].id}" (${onlineDevices[0].name}), or pass \`_device: "${onlineDevices[0].name}"\`.`
          ]
        : [
            "No desktop device is currently online.",
            `Ask the user to start a connector on their computer: \`${connectCommand}\``,
            "Call `relay_list_devices` to check when the device comes online."
          ];

  if (rpc && rpc.method === "tools/call") {
    return jsonRpcResult(
      rpc.id,
      {
        error: humanMessage,
        errorCode: reasonCode,
        httpStatus: status,
        selectedDeviceId,
        onlineDevices,
        pairedDevicesCount: devices.length,
        nextActions
      },
      true
    );
  }

  return jsonResponse({ error: humanMessage, errorCode: reasonCode, onlineDevices, nextActions }, status);
}

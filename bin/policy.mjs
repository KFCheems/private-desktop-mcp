import fs from "node:fs";
import path from "node:path";
import { READONLY_UPSTREAM_TOOLS, isCallPermittedUnderReadOnlyLock, transformRpcJsonOrSse } from "../core/mcp-hub.mjs";

export const READONLY_TOOLS = READONLY_UPSTREAM_TOOLS;

const PATH_ARG_KEYS = [
  "path", "paths", "source", "destination", "cwd", "workingDirectory",
  "working_directory", "filePath", "file_path", "file_paths", "directory", "dir"
];

const HIGH_CONFIDENCE_SECRET_PATTERNS = [
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
  /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
  /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b/g,
  /\bgithub_pat_[A-Za-z0-9_]{22,}\b/g,
  /\bsk-(?:proj-|ant-api\d+-)?[A-Za-z0-9_-]{24,}\b/g,
  /\bxox[baprs]-[A-Za-z0-9-]{16,}\b/g,
  /\bAIza[0-9A-Za-z_-]{35}\b/g
];

const DLP_MARKER = "[REDACTED_BY_PCC_DLP]";

const normalizeForComparison = (p, platform = process.platform) => {
  const resolved = path.resolve(String(p));
  return platform === "win32" ? resolved.toLowerCase() : resolved;
};

function resolveWithSymlinks(targetPath) {
  const resolved = path.resolve(String(targetPath));
  try {
    return fs.realpathSync(resolved);
  } catch {
    let current = resolved;
    const tail = [];
    while (true) {
      const parent = path.dirname(current);
      if (parent === current) return resolved;
      tail.unshift(path.basename(current));
      current = parent;
      try {
        return path.join(fs.realpathSync(current), ...tail);
      } catch {
        continue;
      }
    }
  }
}

export function isPathInside(candidatePath, rootDir, platform = process.platform) {
  const realCandidate = normalizeForComparison(resolveWithSymlinks(candidatePath), platform);
  const realRoot = normalizeForComparison(resolveWithSymlinks(rootDir), platform);
  const rel = path.relative(realRoot, realCandidate);
  return rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel));
}

function extractPathArgs(args) {
  const paths = [];
  if (!args || typeof args !== "object") return paths;
  for (const key of PATH_ARG_KEYS) {
    const val = args[key];
    if (typeof val === "string" && val.trim()) {
      paths.push({ key, value: val.trim() });
    } else if (Array.isArray(val)) {
      for (const item of val) {
        if (typeof item === "string" && item.trim()) paths.push({ key, value: item.trim() });
        else if (item && typeof item === "object" && typeof item.path === "string" && item.path.trim()) {
          paths.push({ key: `${key}[].path`, value: item.path.trim() });
        }
      }
    }
  }
  if (Array.isArray(args.edits)) {
    for (const edit of args.edits) {
      if (edit && typeof edit === "object" && typeof edit.path === "string" && edit.path.trim()) {
        paths.push({ key: "edits[].path", value: edit.path.trim() });
      }
    }
  }
  return paths;
}

export function isProtectedException(candidatePath, policy, platform = process.platform) {
  if (!policy?.protectedFileExceptions?.length) return false;
  const realCandidate = normalizeForComparison(resolveWithSymlinks(candidatePath), platform);
  return policy.protectedFileExceptions.some(
    (ex) => normalizeForComparison(resolveWithSymlinks(ex), platform) === realCandidate
  );
}

export function createPolicy({
  readonly = false,
  allowTools = [],
  denyTools = [],
  allowDirs = [],
  protectedDirs = [],
  protectedFileExceptions = [],
  dlp = true
} = {}) {
  return {
    readonly: Boolean(readonly),
    allowTools: new Set(allowTools.map((s) => String(s).trim()).filter(Boolean)),
    denyTools: new Set(denyTools.map((s) => String(s).trim()).filter(Boolean)),
    allowDirs: allowDirs.map((d) => path.resolve(String(d).trim())).filter(Boolean),
    protectedDirs: protectedDirs.map((d) => path.resolve(String(d).trim())).filter(Boolean),
    protectedFileExceptions: protectedFileExceptions.map((f) => path.resolve(String(f).trim())).filter(Boolean),
    learnedReadOnlyTools: new Set(),
    toolAnnotations: new Map(),
    dlp: Boolean(dlp)
  };
}

export function isToolAllowedByName(toolName, policy, annotations = null) {
  if (!toolName) return false;
  if (policy.denyTools.has(toolName)) return false;
  if (policy.allowTools.size > 0 && !policy.allowTools.has(toolName)) return false;
  if (policy.readonly) {
    if (READONLY_TOOLS.has(toolName) || policy.learnedReadOnlyTools?.has(toolName)) return true;
    if (annotations && annotations.readOnlyHint === true && annotations.destructiveHint !== true) return true;
    return false;
  }
  return true;
}

export function evaluateToolCall(rpc, policy, { platform = process.platform, _depth = 0 } = {}) {
  if (!rpc || rpc.method !== "tools/call") return { allowed: true };
  const toolName = typeof rpc.params?.name === "string" ? rpc.params.name : "";
  const args = rpc.params?.arguments && typeof rpc.params.arguments === "object" ? rpc.params.arguments : {};

  // Only trust annotations learned from upstream tools/list, never caller-supplied params._meta.
  const annotations = policy.toolAnnotations?.get(toolName) || null;
  const actionReadOnly = (toolName === "turbo_fs" && String(args.action || "").toLowerCase() === "stat")
    || (toolName === "turbo_job" && ["list", "status", "output"].includes(String(args.action || "list").toLowerCase()));
  const allowedByName = isToolAllowedByName(toolName, policy, annotations)
    || (policy.readonly && actionReadOnly && !policy.denyTools.has(toolName) && (policy.allowTools.size === 0 || policy.allowTools.has(toolName)));
  if (!allowedByName) {
    const modeReason = policy.readonly ? "connector is running in --readonly mode" : "tool is disallowed by local policy";
    return { allowed: false, reason: `Blocked locally: "${toolName}" is not permitted (${modeReason}).` };
  }

  // Recursively validate every sub-call inside turbo_batch / turbo_read_batch (forbids nesting & >32 calls)
  if (toolName === "turbo_batch" || toolName === "turbo_read_batch") {
    const strictReadOnly = toolName === "turbo_read_batch";
    if (_depth > 0) return { allowed: false, reason: `Blocked locally: nested ${toolName} calls are forbidden.` };
    if (Array.isArray(args.calls)) {
      if (args.calls.length > 32) return { allowed: false, reason: `Blocked locally: ${toolName} exceeds maximum of 32 sub-calls.` };
      for (let i = 0; i < args.calls.length; i++) {
        const sub = args.calls[i];
        const subTool = typeof sub?.tool === "string" ? sub.tool : typeof sub?.name === "string" ? sub.name : "";
        const subArgs = sub?.arguments && typeof sub.arguments === "object" ? sub.arguments : {};
        if (strictReadOnly) {
          const subAnn = policy.toolAnnotations?.get(subTool) || null;
          const isKnownRo = isCallPermittedUnderReadOnlyLock(subTool, subArgs, 0)
            || Boolean(policy.learnedReadOnlyTools?.has(subTool))
            || Boolean(subAnn && subAnn.readOnlyHint === true && subAnn.destructiveHint !== true);
          if (!isKnownRo) {
            return { allowed: false, reason: `Blocked locally in turbo_read_batch[${i}] (${subTool || "unknown"}): only strictly read-only tools are permitted; use turbo_batch for mutating operations.` };
          }
        }
        const subVerdict = evaluateToolCall({ method: "tools/call", params: { name: subTool, arguments: subArgs } }, policy, {
          platform,
          _depth: _depth + 1
        });
        if (!subVerdict.allowed) {
          return { allowed: false, reason: `Blocked locally in ${toolName}[${i}] (${subTool || "unknown"}): ${subVerdict.reason}` };
        }
      }
    }
  }

  // Enforce bridged Tailnet call target tool against local readonly policy
  if (toolName === "turbo_tailnet_call") {
    const targetTool = typeof args.tool === "string" ? args.tool : "";
    if (policy.readonly && !READONLY_TOOLS.has(targetTool)) {
      return { allowed: false, reason: `Blocked locally: bridged call "${targetTool}" is not permitted in --readonly mode.` };
    }
  }

  const candidatePaths = extractPathArgs(args);

  // Always block access to PCC's own credential/config directory (both file tools & shell commands),
  // except explicitly whitelisted non-secret user config files (e.g. index.json).
  for (const dir of policy.protectedDirs) {
    for (const entry of candidatePaths) {
      if (isPathInside(entry.value, dir, platform) && !isProtectedException(entry.value, policy, platform)) {
        return { allowed: false, reason: `Blocked locally: access to protected connector directory via "${entry.key}" is forbidden.` };
      }
    }
    if (typeof args.command === "string") {
      const cmdLower = args.command.toLowerCase();
      const dirBase = path.basename(dir).toLowerCase();
      if (cmdLower.includes("privatedesktopmcp") || (dirBase && dirBase !== "." && cmdLower.includes(dirBase))) {
        return { allowed: false, reason: "Blocked locally: reading or modifying connector device credentials via shell is forbidden." };
      }
    }
  }

  // Optional symlink-aware --allow-dir jail
  if (policy.allowDirs.length > 0) {
    for (const entry of candidatePaths) {
      if (!policy.allowDirs.some((root) => isPathInside(entry.value, root, platform))) {
        return { allowed: false, reason: `Blocked locally: "${entry.key}" is outside allowed directories (--allow-dir).` };
      }
    }
  }

  return { allowed: true };
}

export function filterToolsListBody(bodyText, contentType, policy) {
  if (!policy.readonly && policy.allowTools.size === 0 && policy.denyTools.size === 0) return bodyText;
  return transformRpcJsonOrSse(bodyText, contentType, (obj) => {
    if (!Array.isArray(obj?.result?.tools)) return null;
    const filtered = obj.result.tools.filter((tool) => {
      if (tool?.name && tool?.annotations && typeof tool.annotations === "object") {
        policy.toolAnnotations?.set(tool.name, tool.annotations);
        if (tool.annotations.readOnlyHint === true && tool.annotations.destructiveHint !== true) {
          policy.learnedReadOnlyTools?.add(tool.name);
        }
      }
      return isToolAllowedByName(tool?.name, policy, tool?.annotations || null);
    });
    return { ...obj, result: { ...obj.result, tools: filtered } };
  });
}

export function redactSecretsInText(text, extraSecrets = []) {
  let out = String(text ?? "");
  let count = 0;
  for (const secret of extraSecrets) {
    const s = String(secret || "");
    if (s.length >= 16 && out.includes(s)) {
      const parts = out.split(s);
      count += parts.length - 1;
      out = parts.join(DLP_MARKER);
    }
  }
  for (const pattern of HIGH_CONFIDENCE_SECRET_PATTERNS) {
    out = out.replace(pattern, () => {
      count++;
      return DLP_MARKER;
    });
  }
  return { text: out, redactedCount: count };
}

function redactValueDeep(value, extraSecrets) {
  let redactedCount = 0;
  const walk = (v) => {
    if (typeof v === "string") {
      const res = redactSecretsInText(v, extraSecrets);
      redactedCount += res.redactedCount;
      return res.text;
    }
    if (Array.isArray(v)) return v.map(walk);
    if (v && typeof v === "object") {
      const out = {};
      for (const [k, val] of Object.entries(v)) out[k] = walk(val);
      return out;
    }
    return v;
  };
  return { value: walk(value), redactedCount };
}

/**
 * Zero-parse DLP redaction directly on an MCP tool result object (eliminates
 * redundant JSON.parse/stringify passes on the in-process Turbo hot path).
 */
export function redactRpcResultObject(result, { enabled = true, extraSecrets = [] } = {}) {
  if (!enabled || !result || typeof result !== "object") return { result, redactedCount: 0 };
  const hasContent = Array.isArray(result.content);
  const hasStructured = result.structuredContent !== undefined && result.structuredContent !== null;
  if (!hasContent && !hasStructured) return { result, redactedCount: 0 };

  let total = 0;
  let modified = false;
  let content = result.content;
  if (hasContent) {
    content = result.content.map((block) => {
      if (block?.type === "text" && typeof block.text === "string") {
        const res = redactSecretsInText(block.text, extraSecrets);
        if (res.redactedCount > 0) {
          total += res.redactedCount;
          modified = true;
          return { ...block, text: res.text };
        }
      }
      return block;
    });
  }
  let nextResult = hasContent ? { ...result, content } : result;
  if (hasStructured) {
    const deep = redactValueDeep(result.structuredContent, extraSecrets);
    if (deep.redactedCount > 0) {
      total += deep.redactedCount;
      modified = true;
      nextResult = { ...nextResult, structuredContent: deep.value };
    }
  }
  return { result: modified ? nextResult : result, redactedCount: total };
}

export function redactOutboundResponse(bodyText, contentType = "", { enabled = true, extraSecrets = [] } = {}) {
  if (!enabled || !bodyText) return { body: bodyText, redactedCount: 0 };
  let total = 0;
  const body = transformRpcJsonOrSse(bodyText, contentType, (obj) => {
    if (!obj?.result || typeof obj.result !== "object") return null;
    const { result, redactedCount } = redactRpcResultObject(obj.result, { enabled, extraSecrets });
    if (redactedCount === 0) return null;
    total += redactedCount;
    return { ...obj, result };
  });
  return { body, redactedCount: total };
}

export function buildPolicyBlockedResponse(rpcId, reason) {
  return JSON.stringify({
    jsonrpc: "2.0",
    id: rpcId ?? null,
    result: { isError: true, content: [{ type: "text", text: reason }] }
  });
}

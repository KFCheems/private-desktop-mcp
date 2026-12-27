import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import worker, { DeviceHub, RELAY_META_TOOLS } from "../worker/index.mjs";
import { sendChunkedWsFrame, WS_CHUNK_SIZE, buildRelayInstructions, sanitizeContext, createLaneRegistry } from "../core/mcp-hub.mjs";
import {
  E2EE_VERSION,
  E2EE_HEADER,
  generateE2eeKeyPair,
  encryptEnvelope,
  decryptEnvelope,
  isEncryptedEnvelope,
  isValidPublicKey
} from "../core/e2ee.mjs";
import { createWorkspaceIndex, findNativeBinary, loadIndexConfig } from "../bin/workspace-index.mjs";
import { createTurboEngine, TURBO_TOOLS, probeLinuxDrmGpus } from "../bin/turbo-engine.mjs";
import { createLocalBridge } from "../bin/local-bridge.mjs";
import { createPolicy, evaluateToolCall } from "../bin/policy.mjs";

class MockStorage {
  constructor() {
    this.map = new Map();
    this.auditRows = [];
    this.sql = {
      exec: (query, ...params) => {
        if (/^CREATE TABLE/i.test(query)) return [];
        if (/^INSERT INTO audit_logs/i.test(query)) {
          this.auditRows.push({
            id: this.auditRows.length + 1,
            ts: params[0], actor: params[1], device_id: params[2], device_name: params[3],
            mcp_method: params[4], mcp_name: params[5], status: params[6], duration_ms: params[7],
            ok: params[8], error: params[9]
          });
          return [];
        }
        if (/^DELETE FROM audit_logs/i.test(query)) {
          if (this.auditRows.length > 500) this.auditRows = this.auditRows.slice(-500);
          return [];
        }
        if (/^SELECT .* FROM audit_logs/i.test(query)) {
          return [...this.auditRows].reverse().slice(0, params[0] || 20);
        }
        return [];
      }
    };
  }
  async get(k) { return this.map.get(k); }
  async put(k, v) { this.map.set(k, v); }
  async delete(k) { this.map.delete(k); }
  async list({ prefix = "" } = {}) {
    const out = new Map();
    for (const [k, v] of this.map) if (k.startsWith(prefix)) out.set(k, v);
    return out;
  }
}

class MockSocket {
  constructor() {
    this.readyState = 1;
    this.attachment = null;
    this.sent = [];
    this.onSend = null;
  }
  serializeAttachment(a) { this.attachment = a; }
  deserializeAttachment() { return this.attachment; }
  send(msg) { this.sent.push(msg); this.onSend?.(msg); }
  close() { this.readyState = 3; }
}

function createHubEnv() {
  const storage = new MockStorage();
  const sockets = new Set();
  const ctx = {
    storage,
    setWebSocketAutoResponse() {},
    acceptWebSocket(ws) { sockets.add(ws); },
    getWebSockets() { return [...sockets].filter((w) => w.readyState === 1); }
  };
  const origPair = globalThis.WebSocketPair;
  const origRes = globalThis.Response;
  class FakeWebSocketPair {
    constructor() { this[0] = new MockSocket(); this[1] = new MockSocket(); }
  }
  class PatchedResponse extends origRes {
    constructor(body, init) {
      if (init && init.status === 101 && init.webSocket) {
        super(null, { status: 200 });
        Object.defineProperty(this, "status", { value: 101 });
        this.webSocket = init.webSocket;
      } else {
        super(body, init);
      }
    }
  }
  globalThis.WebSocketPair = FakeWebSocketPair;
  globalThis.Response = PatchedResponse;
  const hub = new DeviceHub(ctx, {});
  return {
    hub,
    ctx,
    storage,
    restore() {
      globalThis.WebSocketPair = origPair;
      globalThis.Response = origRes;
    }
  };
}

async function pairAndConnect(hub, name, onDeviceReceive) {
  const base = "https://private-desktop-device-relay.ljx2043979076.workers.dev";
  const started = await (await hub.fetch(new Request(`${base}/relay/pair/start`, {
    method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ name })
  }))).json();
  await hub.fetch(new Request(`${base}/admin/approve`, {
    method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ id: started.pairId })
  }));
  const polled = await (await hub.fetch(new Request(`${base}/relay/pair/poll`, {
    method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify({ pairId: started.pairId, proof: started.proof })
  }))).json();
  const wsRes = await hub.fetch(new Request(`${base}/relay/ws`, {
    method: "GET",
    headers: {
      upgrade: "websocket",
      authorization: `Bearer ${polled.token}`,
      "x-device-id": polled.deviceId,
      "x-device-platform": "linux",
      "x-device-arch": "x64",
      "x-device-version": "1.0.0"
    }
  }));
  assert.equal(wsRes.status, 101);
  const serverWs = hub.open().get(polled.deviceId).ws;
  serverWs.onSend = (raw) => onDeviceReceive?.(raw, serverWs);
  return { creds: polled, serverWs };
}

test("Ceiling 1: WorkspaceIndex (Rust native + Node async fallback) indexes files & symbols and updates incrementally via Turbo tools", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "pcc-ceiling1-"));
  const subDir = path.join(tmpDir, "src");
  fs.mkdirSync(subDir, { recursive: true });
  fs.writeFileSync(path.join(subDir, "engine.mjs"), "export function computeMatrix(a, b) { return a + b; }\nexport class QuantumRouter {}\n", "utf8");
  fs.writeFileSync(path.join(subDir, "worker.py"), "def train_model(x):\n  return x * 2\n\nclass DataLoader:\n  pass\n", "utf8");
  fs.writeFileSync(path.join(subDir, "accel.rs"), "pub struct NativeIndex {}\npub fn fast_scan() {}\n", "utf8");

  const policy = createPolicy({ allowDirs: [tmpDir], dlp: true });
  const nodeFallbackIndex = createWorkspaceIndex({ rootDir: tmpDir, policy, watch: false, nativeBin: "" });
  const autoIndex = createWorkspaceIndex({ rootDir: tmpDir, policy, watch: false });

  try {
    // Verify pure Node fallback works identically everywhere
    const fbStats = await nodeFallbackIndex.ensureReady();
    assert.equal(fbStats.engine, "node-async");
    assert.equal(fbStats.fileCount, 3);
    assert.ok(fbStats.symbolCount >= 5);
    const fbSym = await nodeFallbackIndex.findSymbols({ query: "QuantumRouter" });
    assert.equal(fbSym.symbols[0].name, "QuantumRouter");
    assert.equal(fbSym.symbols[0].kind, "class");

    // Verify auto-detected index (rust-native if compiled, else node-async) wired into TurboEngine
    const engine = createTurboEngine({ policy, workspaceIndex: autoIndex });
    const loc1 = await engine.executeTool("turbo_locate", { query: "engine" });
    assert.equal(loc1.isError, false);
    assert.equal(loc1.structuredContent.matches[0].path, "src/engine.mjs");
    if (findNativeBinary()) {
      assert.equal(loc1.structuredContent.engine, "rust-native");
    }

    const sym1 = await engine.executeTool("turbo_symbol", { query: "fast_scan" });
    assert.equal(sym1.isError, false);
    assert.equal(sym1.structuredContent.symbols[0].name, "fast_scan");
    assert.equal(sym1.structuredContent.symbols[0].file, "src/accel.rs");

    // Incremental update after turbo_write_file -> immediately locatable without full rebuild
    const createdPath = path.join(subDir, "fresh-module.mjs");
    assert.equal((await engine.executeTool("turbo_write_file", {
      path: createdPath,
      content: "export async function ultraFastHandler() { return 42; }\n"
    })).isError, false);
    // Allow microtask notifyFileChanged to settle
    await new Promise((r) => setTimeout(r, 30));

    const loc2 = await engine.executeTool("turbo_locate", { query: "fresh-module" });
    assert.equal(loc2.structuredContent.matches[0].path, "src/fresh-module.mjs");
    const sym2 = await engine.executeTool("turbo_symbol", { query: "ultraFastHandler" });
    assert.equal(sym2.structuredContent.symbols[0].name, "ultraFastHandler");

    // Incremental update after turbo_edit -> renamed symbol reflected immediately
    assert.equal((await engine.executeTool("turbo_edit", {
      edits: [{ path: createdPath, old_text: "ultraFastHandler", new_text: "hyperFastHandler" }]
    })).isError, false);
    await new Promise((r) => setTimeout(r, 30));

    const sym3 = await engine.executeTool("turbo_symbol", { query: "hyperFastHandler" });
    assert.equal(sym3.structuredContent.symbols[0].name, "hyperFastHandler");
    const oldSym = await engine.executeTool("turbo_symbol", { query: "ultraFastHandler" });
    assert.equal(oldSym.structuredContent.symbols.length, 0);

    // Incremental update after turbo_fs delete -> removed from index
    assert.equal((await engine.executeTool("turbo_fs", { action: "delete", path: createdPath })).isError, false);
    await new Promise((r) => setTimeout(r, 30));
    const loc3 = await engine.executeTool("turbo_locate", { query: "fresh-module" });
    assert.equal(loc3.structuredContent.matches.length, 0);

    engine.shutdown();
  } finally {
    nodeFallbackIndex.close();
    autoIndex.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("Ceiling 2: Streaming WS Frame Chunking breaks Cloudflare 1 MiB ceiling (1.5 MiB req & res) + live progressive SSE streaming with DLP", async () => {
  const { hub, restore } = createHubEnv();
  const base = "https://private-desktop-device-relay.ljx2043979076.workers.dev";
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "pcc-ceiling2-"));
  const policy = createPolicy({ allowDirs: [tmpDir], dlp: true });
  const engine = createTurboEngine({ policy });
  const bridge = createLocalBridge({
    localBaseUrl: "http://127.0.0.1:1/mcp",
    localGatewayToken: "local-secret-token-0123456789abcdef",
    policy,
    isGatewayHealthy: () => false,
    turboEngine: engine,
    log: () => {}
  });

  try {
    // Device-side WS handler supporting chunked request reassembly + chunked/streaming response
    const incoming = new Map();
    const observedReqFrames = [];
    const observedResFrames = [];

    const dev = await pairAndConnect(hub, "StreamPC", (raw, ws) => {
      const m = JSON.parse(raw);
      observedReqFrames.push({ kind: m.kind, bytes: raw.length });

      const dispatch = (reqMsg) => {
        let streamSeq = 0;
        let streaming = false;
        const sendToHub = (frameObj) => {
          const serialized = JSON.stringify(frameObj);
          observedResFrames.push({ kind: frameObj.kind, bytes: serialized.length });
          hub.webSocketMessage(ws, serialized);
        };
        bridge.forwardRequest({
          id: reqMsg.id,
          method: reqMsg.method,
          headers: reqMsg.headers,
          body: reqMsg.body,
          onStreamStart: ({ status, headers, stream }) => {
            streaming = true;
            sendToHub({ kind: "response_start", id: reqMsg.id, status, headers, stream });
          },
          onStreamChunk: (chunk) => {
            sendToHub({ kind: "response_chunk", id: reqMsg.id, seq: streamSeq++, data: chunk });
          },
          onStreamEnd: () => {
            sendToHub({ kind: "response_end", id: reqMsg.id, totalSeq: streamSeq });
          }
        }).then((r) => {
          if (streaming || r.streamed) return;
          sendChunkedWsFrame({ send: (s) => { const o = JSON.parse(s); observedResFrames.push({ kind: o.kind, bytes: s.length }); hub.webSocketMessage(ws, s); } }, { id: reqMsg.id, status: r.status, headers: r.headers }, r.body, {
            singleKind: "response", startKind: "response_start", chunkKind: "response_chunk", endKind: "response_end", chunkSize: WS_CHUNK_SIZE
          });
        });
      };

      if (m.kind === "request") dispatch(m);
      else if (m.kind === "request_start") incoming.set(m.id, { id: m.id, method: m.method, headers: m.headers, chunks: [] });
      else if (m.kind === "request_chunk" && incoming.has(m.id)) incoming.get(m.id).chunks.push(m.data);
      else if (m.kind === "request_end" && incoming.has(m.id)) {
        const entry = incoming.get(m.id);
        incoming.delete(m.id);
        dispatch({ id: entry.id, method: entry.method, headers: entry.headers, body: entry.chunks.join("") });
      }
    });

    // 1. Write a 1.4 MiB file via turbo_write_file (request > 1 MiB must split into 256 KiB WS frames!)
    const bigFile = path.join(tmpDir, "huge.txt");
    const bigPayload = "X".repeat(1400 * 1024);
    const writeRes = await hub.fetch(new Request(`${base}/mcp`, {
      method: "POST",
      headers: { "content-type": "application/json", "x-pcc-actor": "owner@example.com" },
      body: JSON.stringify({
        jsonrpc: "2.0", id: 101, method: "tools/call",
        params: { name: "turbo_write_file", arguments: { path: bigFile, content: bigPayload } }
      })
    }));
    assert.equal(writeRes.status, 200);
    const writeJson = await writeRes.json();
    assert.equal(writeJson.result.isError, false);
    assert.equal(writeJson.result.structuredContent.bytes, bigPayload.length);
    assert.ok(observedReqFrames.some((f) => f.kind === "request_start"));
    assert.ok(observedReqFrames.filter((f) => f.kind === "request_chunk").length >= 5);
    assert.ok(observedReqFrames.every((f) => f.bytes < 512 * 1024), "Every WS request frame stays far below 1 MiB Cloudflare limit");

    // 2. Read back the 1.4 MiB file via turbo_read_files (response > 1 MiB must split into 256 KiB WS frames!)
    observedResFrames.length = 0;
    const readRes = await hub.fetch(new Request(`${base}/mcp`, {
      method: "POST",
      headers: { "content-type": "application/json", "x-pcc-actor": "owner@example.com" },
      body: JSON.stringify({
        jsonrpc: "2.0", id: 102, method: "tools/call",
        params: { name: "turbo_read_files", arguments: { paths: [bigFile], line_numbers: false, max_total_bytes: 2 * 1024 * 1024 } }
      })
    }));
    assert.equal(readRes.status, 200);
    const readJson = await readRes.json();
    assert.equal(readJson.result.isError, false);
    assert.equal(readJson.result.structuredContent.files[0].bytes, bigPayload.length);
    assert.ok(readJson.result.content[0].text.includes(bigPayload));
    // With v1.8.0 wire gzip, a 1.4 MiB compressible file compresses to 1 tiny frame; incompressible payloads chunk into response_start/response_chunk
    const totalResWireBytes = observedResFrames.reduce((sum, f) => sum + f.bytes, 0);
    assert.ok(observedResFrames.some((f) => f.kind === "response_start") || totalResWireBytes < bigPayload.length * 0.2, "1.4 MiB response must either chunk or wire-gzip below 20% size");
    assert.ok(observedResFrames.every((f) => f.bytes < 512 * 1024), "Every WS response frame stays far below 1 MiB Cloudflare limit");

    // 3. True progressive SSE streaming on turbo_exec with outbound DLP redaction on live chunks
    const fakeSecret = "AKIA" + "1234567890ABCDEF";
    const sseRes = await hub.fetch(new Request(`${base}/mcp`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        accept: "text/event-stream",
        "x-pcc-stream": "1",
        "x-pcc-actor": "owner@example.com"
      },
      body: JSON.stringify({
        jsonrpc: "2.0", id: 103, method: "tools/call",
        params: {
          name: "turbo_exec",
          _meta: { progressToken: "tok-stream-1" },
          arguments: {
            cwd: tmpDir,
            command: `${JSON.stringify(process.execPath)} -e "console.log('step1'); setTimeout(() => { console.log('leaked=' + '${fakeSecret}'); }, 40);"`
          }
        }
      })
    }));
    assert.equal(sseRes.status, 200);
    assert.ok((sseRes.headers.get("content-type") || "").includes("text/event-stream"));
    const sseText = await sseRes.text();
    assert.ok(!sseText.includes(fakeSecret), "DLP MUST redact secrets inside live streamed SSE chunks");
    assert.ok(sseText.includes("[REDACTED_BY_PCC_DLP]"));
    const events = sseText
      .split(/\n\n+/)
      .map((b) => b.trim())
      .filter((b) => b.startsWith("data:"))
      .map((b) => JSON.parse(b.slice(5).trim()));
    const progressEvents = events.filter((e) => e.method === "notifications/progress");
    const finalEvent = events.find((e) => e.id === 103 && e.result);
    assert.ok(progressEvents.length >= 1, "Expected live notifications/progress events");
    assert.equal(progressEvents[0].params.progressToken, "tok-stream-1");
    assert.ok(finalEvent, "Expected final JSON-RPC result SSE event");
    assert.equal(finalEvent.result.isError, false);
    assert.ok(dev.creds.deviceId);
  } finally {
    engine.shutdown();
    restore();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("Ceiling 3: Zero-Knowledge E2EE (X25519+HKDF+AES-256-GCM) blind-relays ciphertext through Worker while enforcing local readonly & DLP", async () => {
  // 1. Primitive tests: forward secrecy, AAD binding, tamper rejection
  const deviceKeys = await generateE2eeKeyPair();
  const clientKeys = await generateE2eeKeyPair();
  assert.equal(isValidPublicKey(deviceKeys.publicKey), true);
  assert.equal(isValidPublicKey("invalid_key"), false);

  const e1 = await encryptEnvelope("top-secret-payload", deviceKeys.publicKey, { aad: "req", replyPub: clientKeys.publicKey });
  const e2 = await encryptEnvelope("top-secret-payload", deviceKeys.publicKey, { aad: "req", replyPub: clientKeys.publicKey });
  assert.equal(isEncryptedEnvelope(e1), true);
  assert.notEqual(e1.epk, e2.epk, "Ephemeral keys must provide forward secrecy");
  assert.notEqual(e1.ct, e2.ct);

  const dec1 = await decryptEnvelope(e1, deviceKeys.privateKeyPkcs8, { aad: "req" });
  assert.equal(dec1.plaintext, "top-secret-payload");
  assert.equal(dec1.replyPub, clientKeys.publicKey);
  await assert.rejects(() => decryptEnvelope(e1, deviceKeys.privateKeyPkcs8, { aad: "res" }), "Wrong AAD must reject");
  await assert.rejects(() => decryptEnvelope({ ...e1, ct: e1.ct.slice(0, -4) + "AAAA" }, deviceKeys.privateKeyPkcs8, { aad: "req" }), "Tampered ciphertext must reject");

  // 2. End-to-end blind relay through DeviceHub -> readonly LocalBridge
  const { hub, storage, restore } = createHubEnv();
  const base = "https://private-desktop-device-relay.ljx2043979076.workers.dev";
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "pcc-ceiling3-"));
  const secretFile = path.join(tmpDir, "notes.txt");
  const awsKey = "AKIA" + "9876543210FEDCBA";
  fs.writeFileSync(secretFile, `hello zero knowledge\nsecret=${awsKey}\n`, "utf8");

  const roPolicy = createPolicy({ readonly: true, allowDirs: [tmpDir], dlp: true });
  const engine = createTurboEngine({ policy: roPolicy });
  const bridge = createLocalBridge({
    localBaseUrl: "http://127.0.0.1:1/mcp",
    localGatewayToken: "",
    policy: roPolicy,
    isGatewayHealthy: () => false,
    turboEngine: engine,
    e2eeKeyPair: deviceKeys,
    e2eeRequired: true,
    log: () => {}
  });

  try {
    let relayObservedWireBody = "";
    const dev = await pairAndConnect(hub, "ZeroTrustPC", (raw, ws) => {
      const m = JSON.parse(raw);
      if (m.kind !== "request") return;
      relayObservedWireBody = m.body;
      bridge.forwardRequest({ id: m.id, method: m.method, headers: m.headers, body: m.body }).then((r) => {
        hub.webSocketMessage(ws, JSON.stringify({ kind: "response", id: m.id, status: r.status, headers: r.headers, body: r.body }));
      });
    });

    // Push manifest with device's X25519 public key -> persisted in WS attachment & surfaced in relay_list_devices
    await hub.webSocketMessage(dev.serverWs, JSON.stringify({
      kind: "manifest",
      tools: [{ name: "turbo_read_files", inputSchema: { type: "object", properties: {} } }],
      e2eePublicKey: deviceKeys.publicKey,
      context: { cwd: tmpDir, indexedFiles: 1, indexedSymbols: 0, nativeEngine: "rust-native" }
    }));

    const listRes = await (await hub.fetch(new Request(`${base}/mcp`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "relay_list_devices", arguments: {} } })
    }))).json();
    assert.equal(listRes.result.structuredContent.devices[0].e2eePublicKey, deviceKeys.publicKey);

    // Encrypted read call: Worker sees ONLY opaque ciphertext, never tool name or path
    const readRpc = JSON.stringify({
      jsonrpc: "2.0", id: 201, method: "tools/call",
      params: { name: "turbo_read_files", arguments: { paths: [secretFile] } }
    });
    const reqEnv = await encryptEnvelope(readRpc, deviceKeys.publicKey, { aad: "req", replyPub: clientKeys.publicKey });
    const encRes = await hub.fetch(new Request(`${base}/mcp`, {
      method: "POST",
      headers: { "content-type": "application/json", [E2EE_HEADER]: E2EE_VERSION, "x-pcc-actor": "owner@example.com" },
      body: JSON.stringify(reqEnv)
    }));
    assert.equal(encRes.status, 200);
    assert.equal(encRes.headers.get(E2EE_HEADER), E2EE_VERSION);
    const encResBody = await encRes.text();
    assert.ok(!relayObservedWireBody.includes("turbo_read_files"), "Relay must never see plaintext tool name");
    assert.ok(!encResBody.includes("hello zero knowledge"), "Relay must never see plaintext file content");

    // Audit log recorded opaque e2ee/blind instead of plaintext tool name
    const lastAudit = storage.auditRows.at(-1);
    assert.equal(lastAudit.mcp_method, "e2ee/blind");
    assert.equal(lastAudit.mcp_name, "e2ee");

    // Client decrypts response and verifies DLP STILL redacted the AWS key before re-encryption!
    const decRes = await decryptEnvelope(JSON.parse(encResBody), clientKeys.privateKeyPkcs8, { aad: "res" });
    const parsedOut = JSON.parse(decRes.plaintext);
    assert.equal(parsedOut.id, 201);
    assert.equal(parsedOut.result.isError, false);
    const fileContent = parsedOut.result.structuredContent.files[0].content;
    assert.ok(fileContent.includes("hello zero knowledge"));
    assert.ok(!fileContent.includes(awsKey), "DLP must run locally before E2EE re-encryption");
    assert.ok(fileContent.includes("[REDACTED_BY_PCC_DLP]"));

    // Encrypted mutating tool call MUST still be blocked by local --readonly policy!
    const writeRpc = JSON.stringify({
      jsonrpc: "2.0", id: 202, method: "tools/call",
      params: { name: "turbo_write_file", arguments: { path: secretFile, content: "pwned" } }
    });
    const writeEnv = await encryptEnvelope(writeRpc, deviceKeys.publicKey, { aad: "req", replyPub: clientKeys.publicKey });
    const blockedRes = await hub.fetch(new Request(`${base}/mcp`, {
      method: "POST",
      headers: { "content-type": "application/json", [E2EE_HEADER]: E2EE_VERSION },
      body: JSON.stringify(writeEnv)
    }));
    assert.equal(blockedRes.headers.get(E2EE_HEADER), E2EE_VERSION);
    const decBlocked = JSON.parse((await decryptEnvelope(await blockedRes.json(), clientKeys.privateKeyPkcs8, { aad: "res" })).plaintext);
    assert.equal(decBlocked.result.isError, true);
    assert.match(decBlocked.result.content[0].text, /--readonly/i);

    // Plaintext request against e2eeRequired bridge MUST return HTTP 426
    const plainRes = await hub.fetch(new Request(`${base}/mcp`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: readRpc
    }));
    assert.equal(plainRes.status, 426);

    // /relay/status advertises v1.1.0 protocol 4 and all three ceilings
    const statusRes = await worker.fetch(new Request(`${base}/relay/status`), { HUB: { getByName: () => hub } });
    const statusJson = await statusRes.json();
    assert.equal(statusJson.version, "1.8.0");
    assert.equal(statusJson.protocol, 4);
    assert.ok(statusJson.features.includes("ws-streaming-chunks"));
    assert.ok(statusJson.features.includes("e2ee-blind-relay"));
    assert.ok(statusJson.features.includes("native-workspace-index"));
  } finally {
    engine.shutdown();
    restore();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("v1.1.0 #1: Smart offline-selected device fallback on connect, routing, ping & Turn-0 instructions while preserving explicit _device priority", async () => {
  const { hub, restore } = createHubEnv();
  const base = "https://private-desktop-device-relay.ljx2043979076.workers.dev";
  try {
    const devA = await pairAndConnect(hub, "OfflinePC", () => {});
    const devB = await pairAndConnect(hub, "OnlinePC", (raw, ws) => {
      const m = JSON.parse(raw);
      if (m.kind === "ping") {
        hub.webSocketMessage(ws, JSON.stringify({ kind: "pong", id: m.id, uptimeMs: 123, gatewayReady: true, mode: "FULL", version: "1.1.0" }));
      } else if (m.kind === "request") {
        const rpc = JSON.parse(m.body || "{}");
        hub.webSocketMessage(ws, JSON.stringify({
          kind: "response", id: m.id, status: 200, headers: { "content-type": "application/json" },
          body: JSON.stringify({ jsonrpc: "2.0", id: rpc.id, result: { content: [{ type: "text", text: "handled-by-OnlinePC" }], isError: false } })
        }));
      }
    });

    // Explicitly select OfflinePC, then take it offline
    await hub.fetch(new Request(`${base}/mcp`, {
      method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "relay_select_device", arguments: { device_name: "OfflinePC" } } })
    }));
    devA.serverWs.close();
    await hub.webSocketClose(devA.serverWs);

    // 1a. Turn-0 instructions show OnlinePC as active fallback target (not offline ghost)
    const instructions = buildRelayInstructions(await hub.list());
    assert.match(instructions, /Active target: OnlinePC/);
    assert.match(instructions, /auto-fallback/);

    // 1b. relay_ping_device without explicit target falls back cleanly to sole online OnlinePC
    const pingRes = await (await hub.fetch(new Request(`${base}/mcp`, {
      method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "relay_ping_device", arguments: {} } })
    }))).json();
    assert.equal(pingRes.result.isError, false);
    assert.equal(pingRes.result.structuredContent.deviceId, devB.creds.deviceId);

    // 1c. Explicit _device targeting offline OfflinePC STILL has highest priority (never silently routed to OnlinePC)
    const explicitOfflineRes = await (await hub.fetch(new Request(`${base}/mcp`, {
      method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "turbo_sysinfo", arguments: { _device: "OfflinePC" } } })
    }))).json();
    assert.equal(explicitOfflineRes.result.isError, true);
    assert.equal(explicitOfflineRes.result.structuredContent.errorCode, "SELECTED_DEVICE_OFFLINE");

    // 1d. Normal call without _device routes straight to OnlinePC and auto-persists selection
    const routedRes = await (await hub.fetch(new Request(`${base}/mcp`, {
      method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "turbo_sysinfo", arguments: {} } })
    }))).json();
    assert.equal(routedRes.result.content[0].text, "handled-by-OnlinePC");
    const listAfter = await hub.list();
    assert.equal(listAfter.find((d) => d.selected)?.id, devB.creds.deviceId);

    // 1e. When currently selected OnlinePC goes offline and a new device connects, connect() auto-promotes the new device
    devB.serverWs.close();
    await hub.webSocketClose(devB.serverWs);
    const devC = await pairAndConnect(hub, "FreshPC", () => {});
    const listPromoted = await hub.list();
    assert.equal(listPromoted.find((d) => d.selected)?.id, devC.creds.deviceId);
  } finally {
    restore();
  }
});

test("v1.1.0 #2: Strictly read-only batch tools (turbo_read_batch & relay_read_batch) advertise readOnlyHint=true and reject mutating sub-calls", async () => {
  // Check MCP schema annotations
  const turboRoDef = TURBO_TOOLS.find((t) => t.name === "turbo_read_batch");
  const relayRoDef = RELAY_META_TOOLS.find((t) => t.name === "relay_read_batch");
  assert.equal(turboRoDef?.annotations?.readOnlyHint, true);
  assert.equal(turboRoDef?.annotations?.destructiveHint, false);
  assert.equal(relayRoDef?.annotations?.readOnlyHint, true);
  assert.equal(relayRoDef?.annotations?.destructiveHint, false);

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "pcc-ro-batch-"));
  const fileA = path.join(tmpDir, "a.txt");
  fs.writeFileSync(fileA, "hello readonly batch\n", "utf8");
  const fullPolicy = createPolicy({ readonly: false, allowDirs: [tmpDir], dlp: true });
  const engine = createTurboEngine({ policy: fullPolicy });

  try {
    // Policy layer rejects mutating sub-call inside turbo_read_batch EVEN when connector is in FULL mode
    const blockedVerdict = evaluateToolCall({
      method: "tools/call",
      params: { name: "turbo_read_batch", arguments: { calls: [{ tool: "turbo_write_file", arguments: { path: fileA, content: "mutated" } }] } }
    }, fullPolicy);
    assert.equal(blockedVerdict.allowed, false);
    assert.match(blockedVerdict.reason, /read-only/i);

    // Policy layer permits pure read-only batch (including turbo_fs stat)
    const okVerdict = evaluateToolCall({
      method: "tools/call",
      params: {
        name: "turbo_read_batch",
        arguments: {
          calls: [
            { tool: "turbo_read_files", arguments: { paths: [fileA] } },
            { tool: "turbo_fs", arguments: { action: "stat", path: fileA } },
            { tool: "turbo_sysinfo", arguments: { include_disk: false } }
          ]
        }
      }
    }, fullPolicy);
    assert.equal(okVerdict.allowed, true);

    // Engine layer executes valid read-only calls AND independently refuses mutating sub-call
    const mixed = await engine.executeTool("turbo_read_batch", {
      calls: [
        { tool: "turbo_read_files", arguments: { paths: [fileA] } },
        { tool: "turbo_write_file", arguments: { path: fileA, content: "nope" } }
      ]
    });
    assert.equal(mixed.structuredContent.readOnly, true);
    assert.equal(mixed.structuredContent.okCount, 1);
    assert.equal(mixed.structuredContent.errorCount, 1);
    assert.match(mixed.structuredContent.results[1].error, /not a read-only tool/i);
    assert.equal(fs.readFileSync(fileA, "utf8"), "hello readonly batch\n");

    // Hub relay_read_batch allows read-only meta/upstream calls and blocks mutating calls with 403
    const { hub, restore } = createHubEnv();
    try {
      const base = "https://private-desktop-device-relay.ljx2043979076.workers.dev";
      const bridge = createLocalBridge({ localBaseUrl: "http://127.0.0.1:1/mcp", localGatewayToken: "", policy: fullPolicy, isGatewayHealthy: () => false, turboEngine: engine, log: () => {} });
      await pairAndConnect(hub, "BatchPC", (raw, ws) => {
        const m = JSON.parse(raw);
        if (m.kind !== "request") return;
        bridge.forwardRequest({ id: m.id, method: m.method, headers: m.headers, body: m.body }).then((r) => {
          hub.webSocketMessage(ws, JSON.stringify({ kind: "response", id: m.id, status: r.status, headers: r.headers, body: r.body }));
        });
      });
      const res = await (await hub.fetch(new Request(`${base}/mcp`, {
        method: "POST", headers: { "content-type": "application/json" },
        body: JSON.stringify({
          jsonrpc: "2.0", id: 9, method: "tools/call",
          params: {
            name: "relay_read_batch",
            arguments: {
              calls: [
                { tool: "relay_list_devices", arguments: {} },
                { tool: "turbo_read_files", arguments: { paths: [fileA] } },
                { tool: "turbo_exec", arguments: { command: "echo hi" } },
                { tool: "relay_select_device", arguments: { device_name: "BatchPC" } }
              ]
            }
          }
        })
      }))).json();
      assert.equal(res.result.structuredContent.readOnly, true);
      assert.equal(res.result.structuredContent.okCount, 2);
      assert.equal(res.result.structuredContent.errorCount, 2);
      assert.equal(res.result.structuredContent.results[2].status, 403);
      assert.equal(res.result.structuredContent.results[3].status, 403);
    } finally {
      restore();
    }
  } finally {
    engine.shutdown();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("v1.1.0 #3 & #5: Multi-root index + .pccignore + path_prefix + truncation telemetry + multi-path turbo_tree + Linux DRM GPU probe", async () => {
  const baseTmp = fs.mkdtempSync(path.join(os.tmpdir(), "pcc-v110-"));
  const projA = path.join(baseTmp, "projA");
  const projB = path.join(baseTmp, "projB");
  const ignoredDir = path.join(projA, "linux-kernel-src");
  fs.mkdirSync(ignoredDir, { recursive: true });
  fs.mkdirSync(projB, { recursive: true });
  fs.writeFileSync(path.join(projA, ".pccignore"), "linux-*\n*.log\n", "utf8");
  fs.writeFileSync(path.join(ignoredDir, "sched.c"), "int should_be_ignored() { return 0; }\n", "utf8");
  fs.writeFileSync(path.join(projA, "debug.log"), "noisy log\n", "utf8");
  fs.writeFileSync(path.join(projA, "app.mjs"), "export function alphaBoot() {}\n", "utf8");
  fs.writeFileSync(path.join(projB, "service.mjs"), "export function betaServe() {}\n", "utf8");
  const idxCfgFile = path.join(baseTmp, "index.json");
  fs.writeFileSync(idxCfgFile, JSON.stringify({ roots: [projA, projB], ignore: ["*.tmp"] }), "utf8");

  const policy = createPolicy({ allowDirs: [baseTmp], dlp: true });
  const multiIdx = createWorkspaceIndex({ roots: [projA, projB], policy, watch: false });
  const cappedIdx = createWorkspaceIndex({ rootDir: projA, policy, watch: false, maxFiles: 1, nativeBin: "" });
  const engine = createTurboEngine({ policy, workspaceIndex: multiIdx });

  try {
    // loadIndexConfig parses roots & ignore cleanly
    const cfg = loadIndexConfig(idxCfgFile);
    assert.deepEqual(cfg.roots, [projA, projB]);
    assert.deepEqual(cfg.ignore, ["*.tmp"]);

    // .pccignore filters out linux-kernel-src/ and *.log across multi-root index
    const stats = await multiIdx.ensureReady();
    assert.equal(stats.truncated, false);
    const allLoc = await engine.executeTool("turbo_locate", { query: "" });
    const paths = allLoc.structuredContent.matches.map((m) => m.path);
    assert.ok(paths.includes("projA/app.mjs"));
    assert.ok(paths.includes("projB/service.mjs"));
    assert.ok(!paths.some((p) => p.includes("sched.c") || p.includes("debug.log")));

    // turbo_locate path_prefix scopes strictly to projB/
    const scopedLoc = await engine.executeTool("turbo_locate", { query: "", path_prefix: "projB/" });
    assert.equal(scopedLoc.structuredContent.matches.length, 1);
    assert.equal(scopedLoc.structuredContent.matches[0].path, "projB/service.mjs");

    // Truncated index surfaces truncated=true in locate output AND Turn-0 context/instructions
    fs.writeFileSync(path.join(projA, "extra.mjs"), "export function extraFn() {}\n", "utf8");
    await cappedIdx.rebuild();
    const cappedEngine = createTurboEngine({ policy, workspaceIndex: cappedIdx });
    const cappedLoc = await cappedEngine.executeTool("turbo_locate", { query: "" });
    assert.equal(cappedLoc.structuredContent.truncated, true);
    assert.equal(cappedLoc.structuredContent.filesTruncated, true);
    assert.match(cappedLoc.content[0].text, /TRUNCATED/);
    const cleanCtx = sanitizeContext({ cwd: projA, indexedFiles: 1, indexedSymbols: 1, indexTruncated: true });
    assert.equal(cleanCtx.indexTruncated, true);
    const inst = buildRelayInstructions([{ id: "d1", name: "Host", online: true, selected: true, context: cleanCtx }]);
    assert.match(inst, /TRUNCATED/);
    cappedEngine.shutdown();

    // Multi-path turbo_tree snapshots both directories concurrently in one round-trip
    const multiTree = await engine.executeTool("turbo_tree", { paths: [projA, projB] });
    assert.equal(multiTree.isError, false);
    assert.equal(multiTree.structuredContent.count, 2);
    assert.equal(multiTree.structuredContent.okCount, 2);
    assert.equal(multiTree.structuredContent.trees.length, 2);

    // Linux DRM sysfs GPU probe parses AMD/Intel cardN and ignores cardN-DP-* connectors
    const mockDrm = path.join(baseTmp, "drm");
    const cardDev = path.join(mockDrm, "card1", "device");
    const hwmon0 = path.join(cardDev, "hwmon", "hwmon0");
    fs.mkdirSync(hwmon0, { recursive: true });
    fs.mkdirSync(path.join(mockDrm, "card1-DP-1", "device"), { recursive: true });
    fs.writeFileSync(path.join(cardDev, "vendor"), "0x1002\n");
    fs.writeFileSync(path.join(cardDev, "device"), "0x744c\n");
    fs.writeFileSync(path.join(cardDev, "gpu_busy_percent"), "42\n");
    fs.writeFileSync(path.join(cardDev, "mem_info_vram_used"), String(1024 * 1048576));
    fs.writeFileSync(path.join(cardDev, "mem_info_vram_total"), String(20480 * 1048576));
    fs.writeFileSync(path.join(cardDev, "uevent"), "DRIVER=amdgpu\nPCI_ID=1002:744C\n");
    fs.writeFileSync(path.join(hwmon0, "temp1_input"), "55000\n");
    const gpus = probeLinuxDrmGpus(mockDrm);
    assert.equal(gpus.length, 1);
    assert.deepEqual(gpus[0], {
      card: "card1",
      vendor: "AMD",
      driver: "amdgpu",
      pciId: "1002:744C",
      busyPercent: 42,
      vramUsedMB: 1024,
      vramTotalMB: 20480,
      tempC: 55
    });
  } finally {
    engine.shutdown();
    multiIdx.close();
    cappedIdx.close();
    fs.rmSync(baseTmp, { recursive: true, force: true });
  }
});

test("v1.1.x: index.json protectedFileExceptions, inline image reading, multi-path turbo_search, turbo_git & sysinfo index stats", async () => {
  const baseTmp = fs.mkdtempSync(path.join(os.tmpdir(), "pcc-v11x-"));
  const cfgDir = path.join(baseTmp, "cfg");
  const dirA = path.join(baseTmp, "dirA");
  const dirB = path.join(baseTmp, "dirB");
  fs.mkdirSync(cfgDir, { recursive: true });
  fs.mkdirSync(dirA, { recursive: true });
  fs.mkdirSync(dirB, { recursive: true });

  const deviceFile = path.join(cfgDir, "device.json");
  const indexFile = path.join(cfgDir, "index.json");
  fs.writeFileSync(deviceFile, '{"secret":"tok"}\n', "utf8");
  fs.writeFileSync(indexFile, '{"roots":["~/workspace"]}\n', "utf8");

  // 1x1 transparent PNG bytes
  const pngBuf = Buffer.from("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYAAAAAYAAjCB0C8AAAAASUVORK5CYII=", "base64");
  const pngPath = path.join(dirA, "pixel.png");
  fs.writeFileSync(pngPath, pngBuf);
  fs.writeFileSync(path.join(dirA, "a.txt"), "needle_token alpha\n", "utf8");
  fs.writeFileSync(path.join(dirB, "b.txt"), "needle_token beta\n", "utf8");

  const policy = createPolicy({
    protectedDirs: [cfgDir],
    protectedFileExceptions: [indexFile],
    dlp: true
  });
  const idx = createWorkspaceIndex({ roots: [dirA, dirB], policy, watch: false, nativeBin: "" });
  const engine = createTurboEngine({ policy, workspaceIndex: idx });

  try {
    // 1. protectedFileExceptions allows index.json while keeping device.json blocked
    const idxVerdict = evaluateToolCall({ method: "tools/call", params: { name: "turbo_read_files", arguments: { paths: [indexFile] } } }, policy);
    assert.equal(idxVerdict.allowed, true);
    const devVerdict = evaluateToolCall({ method: "tools/call", params: { name: "turbo_read_files", arguments: { paths: [deviceFile] } } }, policy);
    assert.equal(devVerdict.allowed, false);
    const readCfg = await engine.executeTool("turbo_read_files", { paths: [indexFile, deviceFile] });
    assert.equal(readCfg.structuredContent.files[0].ok, true);
    assert.equal(readCfg.structuredContent.files[1].ok, false);

    // 2. Inline image reading in turbo_read_files + forwarding in turbo_read_batch
    const imgRes = await engine.executeTool("turbo_read_files", { paths: [pngPath] });
    assert.equal(imgRes.isError, false);
    assert.equal(imgRes.structuredContent.files[0].image, true);
    assert.equal(imgRes.structuredContent.files[0].mimeType, "image/png");
    assert.equal(imgRes.structuredContent.files[0].base64, undefined);
    const imgBlock = imgRes.content.find((c) => c.type === "image");
    assert.ok(imgBlock);
    assert.equal(imgBlock.mimeType, "image/png");
    assert.equal(imgBlock.data, pngBuf.toString("base64"));

    const roBatchImg = await engine.executeTool("turbo_read_batch", {
      calls: [{ tool: "turbo_read_files", arguments: { paths: [pngPath] } }]
    });
    assert.ok(roBatchImg.content.some((c) => c.type === "image" && c.mimeType === "image/png"));

    // 3. Multi-path turbo_search across dirA and dirB
    const multiSearch = await engine.executeTool("turbo_search", { paths: [dirA, dirB], query: "needle_token" });
    assert.equal(multiSearch.isError, false);
    assert.equal(multiSearch.structuredContent.matchCount, 2);
    assert.equal(multiSearch.structuredContent.roots.length, 2);

    // 4. Read-only turbo_git on current repo + permitted inside turbo_read_batch
    const repoRoot = path.resolve(".");
    const roBatchGit = await engine.executeTool("turbo_read_batch", {
      calls: [
        { tool: "turbo_git", arguments: { action: "log", path: repoRoot, max_lines: 3 } },
        { tool: "turbo_sysinfo", arguments: { include_disk: false } }
      ]
    });
    assert.equal(roBatchGit.isError, false);
    assert.equal(roBatchGit.structuredContent.okCount, 2);
    assert.ok(roBatchGit.structuredContent.results[0].structuredContent.lineCount >= 1);
    assert.ok(roBatchGit.structuredContent.results[1].structuredContent.index !== undefined);
  } finally {
    engine.shutdown();
    idx.close();
    fs.rmSync(baseTmp, { recursive: true, force: true });
  }
});

test("v1.2.0: Multi-session same-device coexistence, per-session routing & Mcp-Session-Id chat isolation", async () => {
  const { hub, restore } = createHubEnv();
  const base = "https://private-desktop-device-relay.ljx2043979076.workers.dev";
  try {
    // Pair a single machine ("Workstation") and open TWO concurrent PCC sessions ("game" and "mcp")
    const makeHandler = (label) => (raw, ws) => {
      const m = JSON.parse(raw);
      if (m.kind === "ping") {
        hub.webSocketMessage(ws, JSON.stringify({ kind: "pong", id: m.id, sessionId: label, uptimeMs: 50, gatewayReady: true, mode: "FULL", version: "1.2.0" }));
      } else if (m.kind === "request") {
        const rpc = JSON.parse(m.body || "{}");
        hub.webSocketMessage(ws, JSON.stringify({
          kind: "response", id: m.id, status: 200, headers: { "content-type": "application/json" },
          body: JSON.stringify({ jsonrpc: "2.0", id: rpc.id, result: { content: [{ type: "text", text: `handled-by-${label}` }], isError: false } })
        }));
      }
    };

    const startRes = await hub.fetch(new Request(`${base}/relay/pair/start`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ name: "Workstation" }) }));
    const { pairId, proof } = await startRes.json();
    await hub.fetch(new Request(`${base}/admin/approve`, { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: `id=${pairId}` }));
    const pollRes = await hub.fetch(new Request(`${base}/relay/pair/poll`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ pairId, proof }) }));
    const { deviceId, token } = await pollRes.json();

    const connectSession = async (sessionId, cwd) => {
      await hub.fetch(new Request(`${base}/relay/ws`, {
        headers: { upgrade: "websocket", authorization: `Bearer ${token}`, "x-device-id": deviceId, "x-session-id": sessionId, "x-device-platform": "linux", "x-device-version": "1.2.0" }
      }));
      const ws = hub.ctx.getWebSockets().find((w) => w.deserializeAttachment()?.sessionId === sessionId);
      assert.ok(ws, `socket for session ${sessionId} should be open`);
      ws.onSend = (raw) => makeHandler(sessionId)(raw, ws);
      await hub.webSocketMessage(ws, JSON.stringify({ kind: "manifest", tools: [{ name: "turbo_sysinfo", inputSchema: { type: "object", properties: {} } }], context: { cwd, username: "kfcheems" } }));
      return ws;
    };

    const wsGame = await connectSession("game", "/home/kfcheems/workspace/game");
    const wsMcp = await connectSession("mcp", "/home/kfcheems/workspace/private-desktop-mcp");

    // 1. Both sessions on the same deviceId MUST stay open simultaneously
    assert.equal(wsGame.readyState, 1);
    assert.equal(wsMcp.readyState, 1);
    assert.equal(hub.openSessions().size, 2);

    // 2. relay_list_devices reports 1 online device, 2 online sessions with independent contexts
    const listRes = await hub.fetch(new Request(`${base}/mcp`, {
      method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "relay_list_devices", arguments: {} } })
    }));
    const listJson = (await listRes.json()).result.structuredContent;
    assert.equal(listJson.onlineCount, 1);
    assert.equal(listJson.onlineSessions, 2);
    assert.equal(listJson.devices[0].sessionCount, 2);
    assert.deepEqual(listJson.devices[0].sessions.map((s) => s.sessionId).sort(), ["game", "mcp"]);

    // 3. Reconnecting SAME sessionId ("game") replaces only wsGame and keeps wsMcp alive
    const wsGame2 = await connectSession("game", "/home/kfcheems/workspace/game-v2");
    assert.equal(wsGame.readyState, 3);
    assert.equal(wsGame2.readyState, 1);
    assert.equal(wsMcp.readyState, 1);

    // 4. Explicit _device targeting by standalone sessionId and "name#sessionId"
    const callGame = await hub.fetch(new Request(`${base}/mcp`, {
      method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "turbo_sysinfo", arguments: { _device: "game" } } })
    }));
    assert.equal((await callGame.json()).result.content[0].text, "handled-by-game");

    const callMcp = await hub.fetch(new Request(`${base}/mcp`, {
      method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "turbo_sysinfo", arguments: { _device: "Workstation#mcp" } } })
    }));
    assert.equal((await callMcp.json()).result.content[0].text, "handled-by-mcp");

    // 5. Two concurrent cloud chats with distinct Mcp-Session-Id headers select different sessions without clobbering each other
    await hub.fetch(new Request(`${base}/mcp`, {
      method: "POST", headers: { "content-type": "application/json", "mcp-session-id": "chat-A" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "relay_select_device", arguments: { session_id: "game" } } })
    }));
    await hub.fetch(new Request(`${base}/mcp`, {
      method: "POST", headers: { "content-type": "application/json", "mcp-session-id": "chat-B" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 5, method: "tools/call", params: { name: "relay_select_device", arguments: { device_name: "Workstation#mcp" } } })
    }));

    const [resA, resB] = await Promise.all([
      hub.fetch(new Request(`${base}/mcp`, {
        method: "POST", headers: { "content-type": "application/json", "mcp-session-id": "chat-A" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 6, method: "tools/call", params: { name: "turbo_sysinfo", arguments: {} } })
      })),
      hub.fetch(new Request(`${base}/mcp`, {
        method: "POST", headers: { "content-type": "application/json", "mcp-session-id": "chat-B" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 7, method: "tools/call", params: { name: "turbo_sysinfo", arguments: {} } })
      }))
    ]);
    assert.equal((await resA.json()).result.content[0].text, "handled-by-game");
    assert.equal((await resB.json()).result.content[0].text, "handled-by-mcp");

    // 6. Turn-0 instructions list both active sessions with their cwds
    const instr = buildRelayInstructions(await hub.list());
    assert.ok(instr.includes("2 sessions"));
    assert.ok(instr.includes("#game"));
    assert.ok(instr.includes("#mcp"));

    // 7. Closing one session keeps device online with the remaining session
    wsGame2.close();
    await hub.webSocketClose(wsGame2);
    const afterClose = await hub.list();
    assert.equal(afterClose[0].online, true);
    assert.equal(afterClose[0].sessionCount, 1);
    assert.equal(afterClose[0].sessionId, "mcp");
  } finally {
    restore();
  }
});

test("v1.3.0: Same-session batch coalescing (N calls -> 1 WS frame), lean >16KiB turbo_read_files, turbo_screenshot RO & CLI workspaces/service", async () => {
  const { hub, restore } = createHubEnv();
  const base = "https://private-desktop-device-relay.ljx2043979076.workers.dev";
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "pcc-v130-"));
  const bigFile = path.join(tmpDir, "big.txt");
  fs.writeFileSync(bigFile, "A".repeat(20000) + "\n", "utf8");
  const engine = createTurboEngine({ policy: createPolicy({ dlp: true }) });
  try {
    // 1. Lean structuredContent deduplication for >16KiB turbo_read_files
    const bigRead = await engine.executeTool("turbo_read_files", { paths: [bigFile] });
    assert.equal(bigRead.isError, false);
    assert.equal(bigRead.structuredContent.leanStructured, true);
    assert.equal(bigRead.structuredContent.files[0].contentOmittedInStructured, true);
    assert.equal(bigRead.structuredContent.files[0].content, undefined);
    assert.ok(bigRead.content[0].text.includes("A".repeat(1000)));

    // 2. Same-session relay_read_batch coalesces 3 turbo calls into 1 single WS request frame
    let wsRequestFrames = 0;
    let lastInnerTool = "";
    const dev = await pairAndConnect(hub, "CoalesceBox", (raw, ws) => {
      const m = JSON.parse(raw);
      if (m.kind === "request") {
        wsRequestFrames++;
        const rpc = JSON.parse(m.body || "{}");
        lastInnerTool = rpc.params?.name || "";
        const innerCalls = rpc.params?.arguments?.calls || [];
        hub.webSocketMessage(ws, JSON.stringify({
          kind: "response", id: m.id, status: 200, headers: { "content-type": "application/json" },
          body: JSON.stringify({
            jsonrpc: "2.0", id: rpc.id,
            result: {
              content: [{ type: "text", text: "ok" }, { type: "image", data: "AAAA", mimeType: "image/png" }],
              structuredContent: {
                count: innerCalls.length, okCount: innerCalls.length, errorCount: 0,
                results: innerCalls.map((c, idx) => ({ index: idx, tool: c.tool, ok: true, elapsedMs: 1, structuredContent: { echoed: c.tool } }))
              },
              isError: false
            }
          })
        }));
      }
    });
    assert.ok(dev);
    const batchRes = await hub.fetch(new Request(`${base}/mcp`, {
      method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0", id: 99, method: "tools/call",
        params: {
          name: "relay_read_batch",
          arguments: {
            calls: [
              { tool: "turbo_sysinfo", arguments: {} },
              { tool: "turbo_git", arguments: { action: "status" } },
              { tool: "turbo_screenshot", arguments: {} }
            ]
          }
        }
      })
    }));
    const batchJson = await batchRes.json();
    assert.equal(wsRequestFrames, 1, "3 same-session calls must coalesce into 1 WS frame");
    assert.equal(lastInnerTool, "turbo_read_batch");
    assert.equal(batchJson.result.structuredContent.okCount, 3);
    assert.equal(batchJson.result.structuredContent.coalescedFrames, 1);
    assert.equal(batchJson.result.structuredContent.results[2].structuredContent.echoed, "turbo_screenshot");
    assert.ok(batchJson.result.content.some((c) => c.type === "image" && c.mimeType === "image/png"));

    // 3. CLI workspaces list --json & service install --dry-run --json
    const { spawnSync } = await import("node:child_process");
    const wsCli = spawnSync(process.execPath, ["bin/cli.mjs", "workspaces", "list", "--json"], { encoding: "utf8", timeout: 5000 });
    assert.equal(wsCli.status, 0);
    assert.equal(JSON.parse(wsCli.stdout).ok, true);
    const svcCli = spawnSync(process.execPath, ["bin/cli.mjs", "service", "install", "--dry-run", "--json"], { encoding: "utf8", timeout: 5000 });
    assert.equal(svcCli.status, 0);
    const svcJson = JSON.parse(svcCli.stdout);
    assert.equal(svcJson.dryRun, true);
    assert.equal(svcJson.sessionId, "main");
  } finally {
    engine.shutdown();
    restore();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("v1.4.0: Single-PCC multi-lane auto-allocation, unified tagged console logs, per-lane turbo_job isolation & relay_list_devices lanes", async () => {
  // 1. LaneRegistry: distinct Mcp-Session-Id -> distinct lanes; busy anonymous lane -> auto-allocate new lane
  const reg = createLaneRegistry();
  const a1 = reg.acquire({ key: "chat-session-alpha", tool: "turbo_search" });
  assert.equal(a1.lane.id, "lane-1");
  assert.equal(a1.allocated, true);
  const b1 = reg.acquire({ key: "chat-session-beta", tool: "turbo_exec" });
  assert.equal(b1.lane.id, "lane-2");
  assert.equal(b1.allocated, true);
  reg.release(a1.lane.id);
  const a2 = reg.acquire({ key: "chat-session-alpha", tool: "turbo_read_files" });
  assert.equal(a2.lane.id, "lane-1");
  assert.equal(a2.allocated, false);
  reg.release(a2.lane.id);
  reg.release(b1.lane.id);

  // Anonymous concurrent overlap: busy lane-3 -> auto-allocates lane-4; once idle, reuses lane-3
  const anon1 = reg.acquire({ tool: "turbo_sysinfo" });
  assert.equal(anon1.lane.id, "lane-3");
  const anon2 = reg.acquire({ tool: "turbo_sysinfo" });
  assert.equal(anon2.lane.id, "lane-4");
  reg.release(anon1.lane.id);
  reg.release(anon2.lane.id);
  const anon3 = reg.acquire({ tool: "turbo_sysinfo" });
  assert.equal(anon3.lane.id, "lane-3");
  reg.release(anon3.lane.id);

  // 2. End-to-end Hub -> Single WS -> LocalBridge -> TurboEngine with 2 cloud chats
  const { hub, restore } = createHubEnv();
  const base = "https://private-desktop-device-relay.ljx2043979076.workers.dev";
  const engine = createTurboEngine({ policy: createPolicy({ dlp: false }) });
  const logs = [];
  const bridge = createLocalBridge({
    localBaseUrl: "http://127.0.0.1:1/mcp",
    policy: createPolicy({ dlp: false }),
    isGatewayHealthy: () => false,
    turboEngine: engine,
    log: (_lvl, msg) => logs.push(msg)
  });

  try {
    const seenLaneHeaders = [];
    const dev = await pairAndConnect(hub, "SinglePccHost", async (raw, ws) => {
      const m = JSON.parse(raw);
      if (m.kind === "request") {
        seenLaneHeaders.push(m.headers?.["x-pcc-lane"] || "");
        const res = await bridge.forwardRequest({ id: m.id, method: m.method, headers: m.headers || {}, body: m.body || "" });
        hub.webSocketMessage(ws, JSON.stringify({ kind: "response", id: m.id, status: res.status, headers: res.headers, body: res.body }));
      }
    });
    assert.ok(dev);

    // Chat A starts a background job on lane-1
    const chatAExec = await hub.fetch(new Request(`${base}/mcp`, {
      method: "POST",
      headers: { "content-type": "application/json", "mcp-session-id": "cloud-chat-AAAAAA" },
      body: JSON.stringify({
        jsonrpc: "2.0", id: 101, method: "tools/call",
        params: { name: "turbo_exec", arguments: { command: "sleep 3", background: true } }
      })
    }));
    const chatAExecJson = await chatAExec.json();
    const jobAId = chatAExecJson.result.structuredContent.jobId;
    assert.ok(jobAId);

    // Chat B runs turbo_job(list) on lane-2 -> should NOT see Chat A's job unless all_lanes=true
    const chatBList = await hub.fetch(new Request(`${base}/mcp`, {
      method: "POST",
      headers: { "content-type": "application/json", "mcp-session-id": "cloud-chat-BBBBBB" },
      body: JSON.stringify({
        jsonrpc: "2.0", id: 102, method: "tools/call",
        params: { name: "turbo_job", arguments: { action: "list" } }
      })
    }));
    const chatBListJson = await chatBList.json();
    assert.equal(chatBListJson.result.structuredContent.laneId, "lane-2");
    assert.equal(chatBListJson.result.structuredContent.count, 0);
    assert.equal(chatBListJson.result.structuredContent.totalActiveJobs, 1);

    // Chat B with all_lanes=true sees Chat A's job
    const chatBAll = await hub.fetch(new Request(`${base}/mcp`, {
      method: "POST",
      headers: { "content-type": "application/json", "mcp-session-id": "cloud-chat-BBBBBB" },
      body: JSON.stringify({
        jsonrpc: "2.0", id: 103, method: "tools/call",
        params: { name: "turbo_job", arguments: { action: "list", all_lanes: true } }
      })
    }));
    const chatBAllJson = await chatBAll.json();
    assert.equal(chatBAllJson.result.structuredContent.count, 1);
    assert.equal(chatBAllJson.result.structuredContent.jobs[0].laneId, "lane-1");

    // Chat A lists its own lane -> sees jobAId
    const chatAList = await hub.fetch(new Request(`${base}/mcp`, {
      method: "POST",
      headers: { "content-type": "application/json", "mcp-session-id": "cloud-chat-AAAAAA" },
      body: JSON.stringify({
        jsonrpc: "2.0", id: 104, method: "tools/call",
        params: { name: "turbo_job", arguments: { action: "list" } }
      })
    }));
    const chatAListJson = await chatAList.json();
    assert.equal(chatAListJson.result.structuredContent.laneId, "lane-1");
    assert.equal(chatAListJson.result.structuredContent.count, 1);

    // Kill jobAId cleanly
    await hub.fetch(new Request(`${base}/mcp`, {
      method: "POST",
      headers: { "content-type": "application/json", "mcp-session-id": "cloud-chat-AAAAAA" },
      body: JSON.stringify({
        jsonrpc: "2.0", id: 105, method: "tools/call",
        params: { name: "turbo_job", arguments: { action: "kill", job_id: jobAId } }
      })
    }));

    // Verify cloud passed x-pcc-lane matching lane-1 and lane-2
    assert.deepEqual(seenLaneHeaders, ["lane-1", "lane-2", "lane-2", "lane-1", "lane-1"]);
    // Verify unified console logs contain [lane-1] and [lane-2] tags and auto-allocation notice
    assert.ok(logs.some((l) => l.includes("[lane-1]")));
    assert.ok(logs.some((l) => l.includes("[lane-2]")));
    assert.ok(logs.some((l) => l.includes("Auto-allocated concurrent lane")));

    // Verify relay_list_devices exposes activeLanes & lanes
    const listRes = await hub.fetch(new Request(`${base}/mcp`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0", id: 106, method: "tools/call",
        params: { name: "relay_list_devices", arguments: {} }
      })
    }));
    const listJson = await listRes.json();
    const sc = listJson.result.structuredContent;
    assert.equal(sc.activeLanes, 2);
    const singleDev = sc.devices.find((d) => d.name === "SinglePccHost");
    assert.equal(singleDev.activeLanes, 2);
    assert.deepEqual(singleDev.lanes.map((l) => l.laneId), ["lane-1", "lane-2"]);
    assert.equal(singleDev.lanes[0].chatSession, "chat-AAAAAA");
    assert.equal(singleDev.lanes[1].chatSession, "chat-BBBBBB");
  } finally {
    engine.shutdown();
    restore();
  }
});

function buildMinimalZip(entries) {
  const localParts = [];
  const cdParts = [];
  let offset = 0;
  for (const [name, content] of entries) {
    const nameBuf = Buffer.from(name, "utf8");
    const dataBuf = Buffer.from(content, "utf8");
    const lh = Buffer.alloc(30);
    lh.writeUInt32LE(0x04034b50, 0);
    lh.writeUInt16LE(20, 4);
    lh.writeUInt16LE(0, 8); // STORE
    lh.writeUInt32LE(dataBuf.length, 18);
    lh.writeUInt32LE(dataBuf.length, 22);
    lh.writeUInt16LE(nameBuf.length, 26);
    localParts.push(lh, nameBuf, dataBuf);

    const cd = Buffer.alloc(46);
    cd.writeUInt32LE(0x02014b50, 0);
    cd.writeUInt16LE(20, 4);
    cd.writeUInt16LE(20, 6);
    cd.writeUInt16LE(0, 10);
    cd.writeUInt32LE(dataBuf.length, 20);
    cd.writeUInt32LE(dataBuf.length, 24);
    cd.writeUInt16LE(nameBuf.length, 28);
    cd.writeUInt32LE(offset, 42);
    cdParts.push(cd, nameBuf);
    offset += 30 + nameBuf.length + dataBuf.length;
  }
  const cdBuf = Buffer.concat(cdParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(cdBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);
  return Buffer.concat([...localParts, cdBuf, eocd]);
}

test("v1.8.0: Wire gzip, fuzzy edit diff, O(1) tail + native DOCX/XLSX reader, real Rust PTY interact, zero-shell procfs, persistent history & remote shutdown", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "pcc-v180-"));
  const historyPath = path.join(tmpDir, "tool-history.jsonl");
  const { hub, restore } = createHubEnv();
  const base = "https://private-desktop-device-relay.ljx2043979076.workers.dev";
  let bridge = null;
  const engine = createTurboEngine({
    policy: createPolicy({ allowDirs: [tmpDir], dlp: false }),
    getHistory: (limit) => bridge?.getHistory?.(limit) || []
  });
  bridge = createLocalBridge({
    localBaseUrl: "http://127.0.0.1:1/mcp",
    policy: createPolicy({ allowDirs: [tmpDir], dlp: false }),
    isGatewayHealthy: () => false,
    turboEngine: engine,
    historyFilePath: historyPath,
    log: () => {}
  });

  try {
    // 1. O(1) negative-offset tail + zero-dep DOCX + XLSX in a single turbo_read_files call
    const logFile = path.join(tmpDir, "app.log");
    fs.writeFileSync(logFile, Array.from({ length: 200 }, (_, i) => `log-line-${i + 1}`).join("\n") + "\n");

    const docxFile = path.join(tmpDir, "spec.docx");
    fs.writeFileSync(docxFile, buildMinimalZip([
      ["word/document.xml", `<w:document><w:body><w:p><w:r><w:t>Hello DOCX v1.8.0</w:t></w:r></w:p><w:p><w:r><w:t>Second Paragraph</w:t></w:r></w:p></w:body></w:document>`]
    ]));

    const xlsxFile = path.join(tmpDir, "metrics.xlsx");
    fs.writeFileSync(xlsxFile, buildMinimalZip([
      ["xl/workbook.xml", `<workbook><sheets><sheet name="Summary" sheetId="1"/></sheets></workbook>`],
      ["xl/sharedStrings.xml", `<sst><si><t>Metric</t></si><si><t>Speedup</t></si><si><t>WireGzip</t></si></sst>`],
      ["xl/worksheets/sheet1.xml", `<worksheet><sheetData><row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>1</v></c></row><row r="2"><c r="A2" t="s"><v>2</v></c><c r="B2"><v>100</v></c></row></sheetData></worksheet>`]
    ]));

    const readRes = await engine.executeTool("turbo_read_files", {
      paths: [
        { path: logFile, start_line: -3 },
        { path: docxFile },
        { path: xlsxFile, sheet: "Summary" }
      ]
    });
    assert.equal(readRes.isError, false);
    const [tailRec, docxRec, xlsxRec] = readRes.structuredContent.files;
    assert.equal(tailRec.tailMode, true);
    assert.equal(tailRec.startLine, 198);
    assert.ok(tailRec.content.includes("200: log-line-200"));
    assert.equal(docxRec.documentFormat, "docx");
    assert.ok(docxRec.content.includes("Hello DOCX v1.8.0"));
    assert.equal(xlsxRec.documentFormat, "xlsx");
    assert.ok(xlsxRec.content.includes("| Metric | Speedup |"));
    assert.ok(xlsxRec.content.includes("| WireGzip | 100 |"));

    // 2. turbo_edit fuzzy match diagnostics + expected_replacements guard
    const codeFile = path.join(tmpDir, "sample.js");
    fs.writeFileSync(codeFile, "function greet(name) {\n  return `Hello, ${name}!`;\n}\nconst a = 1;\nconst b = 1;\n");
    const fuzzyErr = await engine.executeTool("turbo_edit", {
      edits: [{ path: codeFile, old_text: "  return `Hello, ${user}!`;", new_text: "  return `Hi, ${user}!`;" }]
    });
    assert.equal(fuzzyErr.isError, true);
    assert.ok(fuzzyErr.structuredContent.closestMatch);
    assert.equal(fuzzyErr.structuredContent.closestMatch.startLine, 2);
    assert.ok(fuzzyErr.structuredContent.closestMatch.similarity >= 70);
    assert.ok(fuzzyErr.structuredContent.closestMatch.charDiff.includes("{-user-}{+name+}"));

    const guardErr = await engine.executeTool("turbo_edit", {
      edits: [{ path: codeFile, old_text: "= 1;", new_text: "= 2;", expected_replacements: 3 }]
    });
    assert.equal(guardErr.isError, true);
    assert.equal(guardErr.structuredContent.actualOccurrences, 2);

    // 3. Real POSIX PTY + stateful turbo_job(interact)
    if (process.platform !== "win32") {
      const ptyStart = await engine.executeTool("turbo_exec", {
        command: "/bin/sh",
        cwd: tmpDir,
        pty: true,
        background: true
      });
      assert.equal(ptyStart.isError, false);
      const ptyJobId = ptyStart.structuredContent.jobId;
      assert.equal(ptyStart.structuredContent.pty, true);

      const step1 = await engine.executeTool("turbo_job", {
        action: "interact",
        job_id: ptyJobId,
        input: "export PCC_PTY_TOKEN=turbo180\n",
        wait_ms: 4000,
        idle_ms: 150
      });
      assert.equal(step1.isError, false);

      const step2 = await engine.executeTool("turbo_job", {
        action: "interact",
        job_id: ptyJobId,
        input: "echo TOKEN=$PCC_PTY_TOKEN\n",
        expect: "TOKEN=turbo180",
        wait_ms: 4000
      });
      assert.equal(step2.isError, false);
      assert.equal(step2.structuredContent.matchedExpect, true);
      assert.ok(step2.structuredContent.output.includes("TOKEN=turbo180"));

      await engine.executeTool("turbo_job", { action: "kill", job_id: ptyJobId });
    }

    // 4. End-to-end Hub -> WS wire gzip compression + zero-shell procfs + persistent history + remote shutdown
    let sawGzipWire = false;
    let sawShutdownFrame = false;
    const dev = await pairAndConnect(hub, "V180Host", async (raw, ws) => {
      const m = JSON.parse(raw);
      if (m.kind === "shutdown") {
        sawShutdownFrame = true;
        return;
      }
      if (m.kind === "request") {
        const res = await bridge.forwardRequest({ id: m.id, method: m.method, headers: m.headers || {}, body: m.body || "" });
        if (res.headers?.["x-pcc-encoding"] === "gzip") sawGzipWire = true;
        hub.webSocketMessage(ws, JSON.stringify({ kind: "response", id: m.id, status: res.status, headers: res.headers, body: res.body }));
      }
    });
    assert.ok(dev);

    // Big compressible file triggers x-pcc-encoding: gzip over WS and transparently decodes in Hub
    const bigText = path.join(tmpDir, "big.txt");
    fs.writeFileSync(bigText, "export const line = 'compressible_wire_gzip_payload';\n".repeat(400));
    const gzRes = await hub.fetch(new Request(`${base}/mcp`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0", id: 201, method: "tools/call",
        params: { name: "turbo_read_files", arguments: { paths: [bigText] } }
      })
    }));
    const gzJson = await gzRes.json();
    assert.equal(gzJson.result.isError, false);
    assert.ok(gzJson.result.content[0].text.includes("compressible_wire_gzip_payload"));
    assert.equal(sawGzipWire, true);

    // turbo_sysinfo with zero-shell procfs processes + persistent local tool history
    const sysRes = await hub.fetch(new Request(`${base}/mcp`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0", id: 202, method: "tools/call",
        params: { name: "turbo_sysinfo", arguments: { include_processes: true, process_filter: "node", include_history: true } }
      })
    }));
    const sysJson = await sysRes.json();
    assert.equal(sysJson.result.isError, false);
    assert.ok(sysJson.result.structuredContent.processes.processes.length >= 1);
    assert.ok(sysJson.result.structuredContent.recentHistory.length >= 1);
    assert.ok(fs.existsSync(historyPath), "tool-history.jsonl persisted on disk");

    // Remote graceful shutdown control frame via relay_set_device_policy
    const shutRes = await hub.fetch(new Request(`${base}/mcp`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0", id: 203, method: "tools/call",
        params: { name: "relay_set_device_policy", arguments: { device_name: "V180Host", shutdown: true } }
      })
    }));
    const shutJson = await shutRes.json();
    assert.equal(shutJson.result.structuredContent.shutdownSent, true);
    assert.equal(sawShutdownFrame, true);
  } finally {
    engine.shutdown();
    restore();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

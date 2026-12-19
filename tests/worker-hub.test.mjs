import test from "node:test";
import assert from "node:assert/strict";
import worker, { DeviceHub, RELAY_META_TOOLS, SUPPORTED_PROTOCOL_VERSIONS } from "../worker/index.mjs";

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
            ts: params[0],
            actor: params[1],
            device_id: params[2],
            device_name: params[3],
            mcp_method: params[4],
            mcp_name: params[5],
            status: params[6],
            duration_ms: params[7],
            ok: params[8],
            error: params[9]
          });
          return [];
        }
        if (/^DELETE FROM audit_logs/i.test(query)) {
          if (this.auditRows.length > 500) {
            this.auditRows = this.auditRows.slice(-500);
          }
          return [];
        }
        if (/^SELECT .* FROM audit_logs/i.test(query)) {
          const limit = params[0] || 20;
          return [...this.auditRows].reverse().slice(0, limit);
        }
        return [];
      }
    };
  }
  async get(k) {
    return this.map.get(k);
  }
  async put(k, v) {
    this.map.set(k, v);
  }
  async delete(k) {
    this.map.delete(k);
  }
  async list({ prefix = "" } = {}) {
    const out = new Map();
    for (const [k, v] of this.map) {
      if (k.startsWith(prefix)) out.set(k, v);
    }
    return out;
  }
}

class MockSocket {
  constructor() {
    this.readyState = 1; // OPEN
    this.attachment = null;
    this.sent = [];
    this.closed = null;
    this.onSend = null;
  }
  serializeAttachment(a) {
    this.attachment = a;
  }
  deserializeAttachment() {
    return this.attachment;
  }
  send(msg) {
    this.sent.push(msg);
    if (this.onSend) this.onSend(msg);
  }
  close(code, reason) {
    this.readyState = 3;
    this.closed = { code, reason };
  }
}

function createHubEnv() {
  const storage = new MockStorage();
  const sockets = new Set();
  const autoResponses = [];
  const ctx = {
    storage,
    setWebSocketAutoResponse(pair) {
      autoResponses.push(pair);
    },
    acceptWebSocket(ws) {
      sockets.add(ws);
    },
    getWebSockets() {
      return [...sockets].filter((w) => w.readyState === 1);
    }
  };
  const origPair = globalThis.WebSocketPair;
  const origAuto = globalThis.WebSocketRequestResponsePair;
  const origResponse = globalThis.Response;

  globalThis.WebSocketRequestResponsePair = class {
    constructor(req, res) {
      this.request = req;
      this.response = res;
    }
  };
  globalThis.WebSocketPair = class {
    constructor() {
      this[0] = new MockSocket();
      this[1] = new MockSocket();
    }
  };
  // Node.js Response disallows status 101; shim only for WebSocket upgrade responses in test
  globalThis.Response = class extends origResponse {
    constructor(body, init) {
      if (init?.status === 101 && init?.webSocket) {
        return { status: 101, webSocket: init.webSocket, headers: new Headers() };
      }
      super(body, init);
    }
  };

  const hub = new DeviceHub(ctx, {});
  const restore = () => {
    globalThis.WebSocketPair = origPair;
    globalThis.WebSocketRequestResponsePair = origAuto;
    globalThis.Response = origResponse;
  };
  return { hub, ctx, storage, sockets, autoResponses, restore };
}

async function pairAndConnect(hub, name, onMessage) {
  const base = "https://private-desktop-device-relay.ljx2043979076.workers.dev";
  const startRes = await hub.fetch(
    new Request(`${base}/relay/pair/start`, {
      method: "POST",
      headers: { "content-type": "application/json", "cf-connecting-ip": "1.2.3.4" },
      body: JSON.stringify({ name })
    })
  );
  assert.equal(startRes.status, 200);
  const started = await startRes.json();

  const approveRes = await hub.fetch(
    new Request(`${base}/admin/approve`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: `id=${encodeURIComponent(started.pairId)}`
    })
  );
  assert.equal(approveRes.status, 303);

  const pollRes = await hub.fetch(
    new Request(`${base}/relay/pair/poll`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ pairId: started.pairId, proof: started.proof })
    })
  );
  const creds = await pollRes.json();
  assert.equal(creds.status, "approved");

  const wsRes = await hub.fetch(
    new Request(`${base}/relay/ws`, {
      method: "GET",
      headers: {
        upgrade: "websocket",
        authorization: `Bearer ${creds.token}`,
        "x-device-id": creds.deviceId,
        "x-device-platform": "win32",
        "x-device-arch": "x64",
        "x-device-version": "0.4.0",
        "x-device-mode": "FULL"
      }
    })
  );
  assert.equal(wsRes.status, 101);
  // Find server socket registered in hub
  const open = hub.open();
  const serverWs = open.get(creds.deviceId).ws;
  serverWs.onSend = (raw) => {
    if (onMessage) onMessage(raw, serverWs, creds);
  };
  return { creds, serverWs };
}

test("DeviceHub registers zero-cost WebSocket hibernation ping/pong auto-response", () => {
  const { autoResponses, restore } = createHubEnv();
  try {
    assert.equal(autoResponses.length, 1);
    assert.equal(autoResponses[0].request, "ping");
    assert.equal(autoResponses[0].response, "pong");
  } finally {
    restore();
  }
});

test("DeviceHub supports pairing, meta-tools, per-call _device targeting, edge readonly lock, audit log, and revoke-all", async () => {
  const { hub, restore } = createHubEnv();
  const base = "https://private-desktop-device-relay.ljx2043979076.workers.dev";
  try {
    // 1. Even with 0 devices online, tools/list returns built-in relay meta-tools
    const emptyList = await hub.fetch(
      new Request(`${base}/mcp`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-pcc-actor": "alice@example.com" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" })
      })
    );
    assert.equal(emptyList.status, 200);
    const emptyJson = await emptyList.json();
    assert.equal(emptyJson.result.tools.length, RELAY_META_TOOLS.length);

    // 1b. With 0 devices online, initialize is answered locally so the client can
    // complete the handshake and then discover relay meta-tools.
    const emptyInit = await hub.fetch(
      new Request(`${base}/mcp`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-pcc-actor": "alice@example.com" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 11, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "t", version: "1" } } })
      })
    );
    assert.equal(emptyInit.status, 200);
    const initJson = await emptyInit.json();
    assert.equal(initJson.result.protocolVersion, "2025-06-18");
    assert.equal(initJson.result.serverInfo.name, "private-desktop-mcp-relay");
    assert.ok(initJson.result.capabilities.tools);

    // 2. Pair and connect two devices
    const receivedByA = [];
    const receivedByB = [];
    const devA = await pairAndConnect(hub, "WorkPC", (raw, ws) => {
      const msg = JSON.parse(raw);
      receivedByA.push(msg);
      if (msg.kind === "ping") {
        hub.webSocketMessage(ws, JSON.stringify({ kind: "pong", id: msg.id, uptimeMs: 1200, gatewayReady: true, mode: "FULL", version: "0.4.0" }));
      } else if (msg.kind === "request") {
        const rpc = JSON.parse(msg.body || "{}");
        const reply =
          rpc.method === "tools/list"
            ? { jsonrpc: "2.0", id: rpc.id, result: { tools: [{ name: "read_file" }, { name: "write_file" }] } }
            : { jsonrpc: "2.0", id: rpc.id, result: { content: [{ type: "text", text: "from-WorkPC:" + JSON.stringify(rpc.params?.arguments || {}) }] } };
        hub.webSocketMessage(ws, JSON.stringify({ kind: "response", id: msg.id, status: 200, headers: { "content-type": "application/json" }, body: JSON.stringify(reply) }));
      }
    });
    const devB = await pairAndConnect(hub, "HomePC", (raw, ws) => {
      const msg = JSON.parse(raw);
      receivedByB.push(msg);
      if (msg.kind === "request") {
        const rpc = JSON.parse(msg.body || "{}");
        const reply = { jsonrpc: "2.0", id: rpc.id, result: { content: [{ type: "text", text: "from-HomePC:" + JSON.stringify(rpc.params?.arguments || {}) }] } };
        hub.webSocketMessage(ws, JSON.stringify({ kind: "response", id: msg.id, status: 200, headers: { "content-type": "application/json" }, body: JSON.stringify(reply) }));
      }
    });

    // 3. Call relay_list_devices in chat
    const listDevsRes = await hub.fetch(
      new Request(`${base}/mcp`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-pcc-actor": "alice@example.com" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "relay_list_devices", arguments: {} } })
      })
    );
    const listDevs = await listDevsRes.json();
    assert.equal(listDevs.result.structuredContent.onlineCount, 2);
    assert.equal(listDevs.result.structuredContent.devices.length, 2);

    // 4. Select WorkPC in chat via relay_select_device
    const selRes = await hub.fetch(
      new Request(`${base}/mcp`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-pcc-actor": "alice@example.com" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "relay_select_device", arguments: { device_name: "workpc" } } })
      })
    );
    const selJson = await selRes.json();
    assert.equal(selJson.result.structuredContent.selected, devA.creds.deviceId);

    // 4b. Multiple devices online with none selected yet: initialize must still succeed
    // locally instead of returning 409, so the client can proceed to select a device.
    const { hub: hub2, restore: restore2 } = createHubEnv();
    try {
      const base2 = "https://private-desktop-device-relay.ljx2043979076.workers.dev";
      await pairAndConnect(hub2, "HomeA");
      await pairAndConnect(hub2, "HomeB");
      const initRes2 = await hub2.fetch(
        new Request(`${base2}/mcp`, {
          method: "POST",
          headers: { "content-type": "application/json", "x-pcc-actor": "alice@example.com" },
          body: JSON.stringify({ jsonrpc: "2.0", id: 12, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "t", version: "1" } } })
        })
      );
      assert.equal(initRes2.status, 200);
      const initJson2 = await initRes2.json();
      assert.equal(initJson2.result.serverInfo.name, "private-desktop-mcp-relay");
    } finally {
      restore2();
    }

    // 5. tools/list against WorkPC appends RELAY_META_TOOLS to upstream tools
    const mergedToolsRes = await hub.fetch(
      new Request(`${base}/mcp`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-pcc-actor": "alice@example.com" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 4, method: "tools/list" })
      })
    );
    const mergedTools = (await mergedToolsRes.json()).result.tools.map((t) => t.name);
    assert.ok(mergedTools.includes("read_file"));
    assert.ok(mergedTools.includes("relay_list_devices"));
    assert.ok(mergedTools.includes("relay_ping_device"));

    // 6. Per-call _device targeting routes to HomePC and strips _device before forwarding
    const targetedRes = await hub.fetch(
      new Request(`${base}/mcp`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-pcc-actor": "alice@example.com" },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 5,
          method: "tools/call",
          params: { name: "read_file", arguments: { path: "README.md", _device: "HomePC" } }
        })
      })
    );
    const targetedJson = await targetedRes.json();
    assert.match(targetedJson.result.content[0].text, /^from-HomePC:/);
    assert.doesNotMatch(targetedJson.result.content[0].text, /_device/);

    // 7. Live ping via relay_ping_device
    const pingRes = await hub.fetch(
      new Request(`${base}/mcp`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-pcc-actor": "alice@example.com" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 6, method: "tools/call", params: { name: "relay_ping_device", arguments: { device_name: "WorkPC" } } })
      })
    );
    const pingJson = await pingRes.json();
    assert.equal(pingJson.result.structuredContent.ok, true);
    assert.equal(pingJson.result.structuredContent.gatewayReady, true);

    // 8. Lock WorkPC to read-only via /admin/readonly -> blocks write_file at edge without crossing WS
    await hub.fetch(
      new Request(`${base}/admin/readonly`, {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: `id=${encodeURIComponent(devA.creds.deviceId)}`
      })
    );
    const beforeCount = receivedByA.length;
    const blockedWriteRes = await hub.fetch(
      new Request(`${base}/mcp`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-pcc-actor": "alice@example.com" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 7, method: "tools/call", params: { name: "write_file", arguments: { path: "a.txt", content: "x" } } })
      })
    );
    const blockedWrite = await blockedWriteRes.json();
    assert.equal(blockedWrite.result.isError, true);
    assert.match(blockedWrite.result.content[0].text, /read-only/i);
    assert.equal(receivedByA.length, beforeCount); // never sent over WebSocket

    // 9. Audit log via relay_recent_activity
    const auditRes = await hub.fetch(
      new Request(`${base}/mcp`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-pcc-actor": "alice@example.com" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 8, method: "tools/call", params: { name: "relay_recent_activity", arguments: { limit: 10 } } })
      })
    );
    const auditJson = await auditRes.json();
    assert.ok(auditJson.result.structuredContent.count >= 5);
    assert.equal(auditJson.result.structuredContent.entries[0].actor, "alice@example.com");

    // 10. Diagnostic endpoint rejects tools/call (removed hardcoded path backdoor)
    const badDiag = await hub.fetch(
      new Request(`${base}/relay/diagnostic`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${devA.creds.token}`,
          "x-device-id": devA.creds.deviceId
        },
        body: JSON.stringify({ jsonrpc: "2.0", id: 9, method: "tools/call", params: { name: "read_file", arguments: { path: "C:\\workspace\\private-desktop-device-relay\\package.json" } } })
      })
    );
    assert.equal(badDiag.status, 403);

    // 11. Emergency revoke-all disconnects all devices
    const revokeAllRes = await hub.fetch(new Request(`${base}/admin/revoke-all`, { method: "POST" }));
    assert.equal(revokeAllRes.status, 303);
    assert.equal((await hub.list()).length, 0);
    assert.equal(devA.serverWs.closed?.code, 1008);
    assert.equal(devB.serverWs.closed?.code, 1008);
  } finally {
    restore();
  }
});

test("DeviceHub answers initialize locally with no devices online", async () => {
  const { hub, restore } = createHubEnv();
  const base = "https://private-desktop-device-relay.ljx2043979076.workers.dev";
  try {
    const res = await hub.fetch(
      new Request(`${base}/mcp`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-pcc-actor": "alice@example.com" },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "initialize",
          params: { protocolVersion: "2024-11-05", capabilities: {}, clientInfo: { name: "t", version: "1" } }
        })
      })
    );
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.equal(body.result.protocolVersion, "2024-11-05");
    assert.ok(SUPPORTED_PROTOCOL_VERSIONS.includes(body.result.protocolVersion));
  } finally {
    restore();
  }
});

test("DeviceHub accepts notifications/initialized locally with no devices online", async () => {
  const { hub, storage, restore } = createHubEnv();
  const base = "https://private-desktop-device-relay.ljx2043979076.workers.dev";
  try {
    const res = await hub.fetch(
      new Request(`${base}/mcp`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-pcc-actor": "alice@example.com" },
        body: JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" })
      })
    );
    assert.equal(res.status, 202);
    assert.equal(await res.text(), "");
    const audit = storage.auditRows.at(-1);
    assert.equal(audit.mcp_method, "notifications/initialized");
    assert.equal(audit.status, 202);
    assert.equal(Boolean(audit.ok), true);
  } finally {
    restore();
  }
});

test("DeviceHub negotiates only supported MCP protocol versions", async () => {
  const { hub, restore } = createHubEnv();
  const base = "https://private-desktop-device-relay.ljx2043979076.workers.dev";
  try {
    const res = await hub.fetch(
      new Request(`${base}/mcp`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-pcc-actor": "alice@example.com" },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 2,
          method: "initialize",
          params: { protocolVersion: "2099-01-01", capabilities: {}, clientInfo: { name: "t", version: "1" } }
        })
      })
    );
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.equal(body.result.protocolVersion, SUPPORTED_PROTOCOL_VERSIONS[0]);
    assert.ok(SUPPORTED_PROTOCOL_VERSIONS.includes(body.result.protocolVersion));
  } finally {
    restore();
  }
});

test("DeviceHub forwards DELETE /mcp and sends cancel frame on client AbortSignal", async () => {
  const { hub, restore } = createHubEnv();
  const base = "https://private-desktop-device-relay.ljx2043979076.workers.dev";
  try {
    const frames = [];
    await pairAndConnect(hub, "CancelPC", (raw, ws) => {
      const msg = JSON.parse(raw);
      frames.push(msg);
      if (msg.kind === "request" && msg.method === "DELETE") {
        hub.webSocketMessage(ws, JSON.stringify({ kind: "response", id: msg.id, status: 204, headers: {}, body: "" }));
      }
      // Deliberately do not respond to POST so abort triggers cancel frame
    });

    const delRes = await hub.fetch(
      new Request(`${base}/mcp`, { method: "DELETE", headers: { "mcp-session-id": "sess-1" } })
    );
    assert.equal(delRes.status, 204);
    assert.equal(frames[0].method, "DELETE");

    const ac = new AbortController();
    const pending = hub.fetch(
      new Request(`${base}/mcp`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 10, method: "tools/call", params: { name: "start_process", arguments: { command: "sleep 60" } } }),
        signal: ac.signal
      })
    );
    await new Promise((r) => setTimeout(r, 15));
    ac.abort();
    const abortedRes = await pending;
    assert.equal(abortedRes.status, 499);
    assert.ok(frames.some((f) => f.kind === "cancel"));
  } finally {
    restore();
  }
});

test("Worker router enforces Access auth and Origin CSRF checks on /admin POST", async () => {
  const base = "https://private-desktop-device-relay.ljx2043979076.workers.dev";
  let hubCalled = false;
  const mockEnv = {
    ALLOW_UNVERIFIED_ACCESS_HEADER: "true",
    HUB: {
      getByName: () => ({
        fetch: async () => {
          hubCalled = true;
          return new Response("ok");
        }
      })
    }
  };

  // Missing header rejected
  const unauth = await worker.fetch(new Request(`${base}/mcp`, { method: "POST", body: "{}" }), mockEnv);
  assert.equal(unauth.status, 403);
  assert.equal(hubCalled, false);

  // Cross-origin POST /admin/revoke rejected even with Access header
  const fakeJwt = "eyJhbGciOiJSUzI1NiJ9.eyJlbWFpbCI6Im93bmVyQGV4YW1wbGUuY29tIn0.sig";
  const csrf = await worker.fetch(
    new Request(`${base}/admin/revoke`, {
      method: "POST",
      headers: {
        "cf-access-jwt-assertion": fakeJwt,
        origin: "https://evil.example"
      },
      body: "id=123"
    }),
    mockEnv
  );
  assert.equal(csrf.status, 403);
  assert.equal(hubCalled, false);
});

test("DeviceHub answers initialize locally with no devices online and negotiates only supported MCP protocol versions", async () => {
  const { hub, storage, restore } = createHubEnv();
  const base = "https://private-desktop-device-relay.ljx2043979076.workers.dev";
  try {
    const res1 = await hub.fetch(
      new Request(`${base}/mcp`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-pcc-actor": "alice@example.com" },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "initialize",
          params: { protocolVersion: "2024-11-05", capabilities: {}, clientInfo: { name: "t", version: "1" } }
        })
      })
    );
    assert.equal(res1.status, 200);
    const body1 = await res1.json();
    assert.equal(body1.result.protocolVersion, "2024-11-05");
    assert.ok(SUPPORTED_PROTOCOL_VERSIONS.includes(body1.result.protocolVersion));

    const res2 = await hub.fetch(
      new Request(`${base}/mcp`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-pcc-actor": "alice@example.com" },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 2,
          method: "initialize",
          params: { protocolVersion: "2099-01-01", capabilities: {}, clientInfo: { name: "t", version: "1" } }
        })
      })
    );
    const body2 = await res2.json();
    assert.equal(body2.result.protocolVersion, SUPPORTED_PROTOCOL_VERSIONS[0]);

    const notifRes = await hub.fetch(
      new Request(`${base}/mcp`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-pcc-actor": "alice@example.com" },
        body: JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" })
      })
    );
    assert.equal(notifRes.status, 202);
    assert.equal(await notifRes.text(), "");
    const audit = storage.auditRows.at(-1);
    assert.equal(audit.mcp_method, "notifications/initialized");
    assert.equal(audit.status, 202);
    assert.equal(Boolean(audit.ok), true);
  } finally {
    restore();
  }
});

test("DeviceHub provides agent-native edge initialize, resources, prompts, _device schema injection, relay_set_device_policy, and self-healing tool errors", async () => {
  const { hub, restore } = createHubEnv();
  const base = "https://private-desktop-device-relay.ljx2043979076.workers.dev";
  try {
    // 1. Edge initialize succeeds even when 0 devices are online
    const initEmptyRes = await hub.fetch(
      new Request(`${base}/mcp`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-pcc-actor": "agent@example.com" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 100, method: "initialize", params: { protocolVersion: "2025-03-26" } })
      })
    );
    assert.equal(initEmptyRes.status, 200);
    const initEmpty = await initEmptyRes.json();
    assert.equal(initEmpty.result.protocolVersion, "2025-03-26");
    assert.match(initEmpty.result.instructions, /Private Desktop MCP Relay/);

    // 2. Self-healing structured tool error when 0 devices are online
    const offlineCallRes = await hub.fetch(
      new Request(`${base}/mcp`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-pcc-actor": "agent@example.com" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 101, method: "tools/call", params: { name: "read_file", arguments: { path: "a.txt" } } })
      })
    );
    assert.equal(offlineCallRes.status, 200);
    const offlineCall = await offlineCallRes.json();
    assert.equal(offlineCall.result.isError, true);
    assert.equal(offlineCall.result.structuredContent.errorCode, "NO_DEVICE_ONLINE");
    assert.ok(Array.isArray(offlineCall.result.structuredContent.nextActions));

    // 3. Edge resources/list, resources/read (relay://devices, relay://status, relay://audit), prompts/list, prompts/get
    const resList = await (
      await hub.fetch(
        new Request(`${base}/mcp`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ jsonrpc: "2.0", id: 102, method: "resources/list" })
        })
      )
    ).json();
    assert.ok(resList.result.resources.some((r) => r.uri === "relay://devices"));

    const resRead = await (
      await hub.fetch(
        new Request(`${base}/mcp`, {
          method: "POST",
          headers: { "content-type": "application/json", "x-pcc-actor": "agent@example.com", "x-pcc-verified": "1" },
          body: JSON.stringify({ jsonrpc: "2.0", id: 103, method: "resources/read", params: { uri: "relay://status" } })
        })
      )
    ).json();
    const statusResource = JSON.parse(resRead.result.contents[0].text);
    assert.equal(statusResource.accessJwtVerified, true);

    const promptGet = await (
      await hub.fetch(
        new Request(`${base}/mcp`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ jsonrpc: "2.0", id: 104, method: "prompts/get", params: { name: "multi-device-triage", arguments: { task: "Check disk space" } } })
        })
      )
    ).json();
    assert.match(promptGet.result.messages[0].content.text, /Check disk space/);

    // 4. Pair a device, verify _device schema injection on tools/list, and test relay_set_device_policy
    const dev = await pairAndConnect(hub, "LabPC", (raw, ws) => {
      const msg = JSON.parse(raw);
      if (msg.kind === "request") {
        const rpc = JSON.parse(msg.body || "{}");
        const reply =
          rpc.method === "tools/list"
            ? {
                jsonrpc: "2.0",
                id: rpc.id,
                result: {
                  tools: [
                    {
                      name: "read_file",
                      description: "Read file",
                      inputSchema: { type: "object", properties: { path: { type: "string" } } }
                    }
                  ]
                }
              }
            : { jsonrpc: "2.0", id: rpc.id, result: { content: [{ type: "text", text: "ok" }] } };
        hub.webSocketMessage(ws, JSON.stringify({ kind: "response", id: msg.id, status: 200, headers: { "content-type": "application/json" }, body: JSON.stringify(reply) }));
      }
    });

    const toolsJson = await (
      await hub.fetch(
        new Request(`${base}/mcp`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ jsonrpc: "2.0", id: 105, method: "tools/list" })
        })
      )
    ).json();
    const readFileTool = toolsJson.result.tools.find((t) => t.name === "read_file");
    assert.equal(readFileTool.inputSchema.properties._device.type, "string");

    // Lock and rename LabPC via relay_set_device_policy meta-tool
    const policyRes = await (
      await hub.fetch(
        new Request(`${base}/mcp`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({
            jsonrpc: "2.0",
            id: 106,
            method: "tools/call",
            params: { name: "relay_set_device_policy", arguments: { device_id: dev.creds.deviceId, read_only: true, new_name: "LabPC-RO" } }
          })
        })
      )
    ).json();
    assert.equal(policyRes.result.structuredContent.readOnly, true);
    assert.equal(policyRes.result.structuredContent.name, "LabPC-RO");
  } finally {
    restore();
  }
});

test("DeviceHub supports relay_batch multi-device parallel fan-out, edge manifest cache, and blocks mutating turbo_batch when read-only locked", async () => {
  const { hub, restore } = createHubEnv();
  const base = "https://private-desktop-device-relay.ljx2043979076.workers.dev";
  try {
    let listCallsToA = 0;
    const devA = await pairAndConnect(hub, "WorkPC", (raw, ws) => {
      const msg = JSON.parse(raw);
      if (msg.kind === "request") {
        const rpc = JSON.parse(msg.body || "{}");
        if (rpc.method === "tools/list") listCallsToA++;
        const reply = { jsonrpc: "2.0", id: rpc.id, result: { content: [{ type: "text", text: "A:" + rpc.params?.name }] } };
        hub.webSocketMessage(ws, JSON.stringify({ kind: "response", id: msg.id, status: 200, headers: { "content-type": "application/json" }, body: JSON.stringify(reply) }));
      }
    });
    const devB = await pairAndConnect(hub, "LinuxGPU", (raw, ws) => {
      const msg = JSON.parse(raw);
      if (msg.kind === "request") {
        const rpc = JSON.parse(msg.body || "{}");
        const reply = { jsonrpc: "2.0", id: rpc.id, result: { content: [{ type: "text", text: "B:" + rpc.params?.name }] } };
        hub.webSocketMessage(ws, JSON.stringify({ kind: "response", id: msg.id, status: 200, headers: { "content-type": "application/json" }, body: JSON.stringify(reply) }));
      }
    });

    // Select WorkPC
    await hub.fetch(
      new Request(`${base}/mcp`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-pcc-actor": "owner@example.com" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "relay_select_device", arguments: { device_id: devA.creds.deviceId } } })
      })
    );

    // 1. Device pushes tool manifest + Turn-0 workspace context -> tools/list served from Edge Cache & initialize injects cwd/git!
    await hub.webSocketMessage(
      devA.serverWs,
      JSON.stringify({
        kind: "manifest",
        tools: [
          { name: "turbo_read_files", inputSchema: { type: "object", properties: {} } },
          { name: "turbo_exec", inputSchema: { type: "object", properties: {} } }
        ],
        context: {
          username: "alice",
          shell: "zsh",
          cwd: "/home/alice/my-app",
          gitBranch: "main"
        }
      })
    );
    const devicesWithCtx = await hub.list();
    assert.equal(devicesWithCtx.find((d) => d.id === devA.creds.deviceId).context.cwd, "/home/alice/my-app");
    const initCtxRes = await hub.buildEdgeInitializeResponse({ id: 99, params: { protocolVersion: "2025-06-18" } });
    const initCtxJson = await initCtxRes.json();
    assert.match(initCtxJson.result.instructions, /cwd=\/home\/alice\/my-app/);
    assert.match(initCtxJson.result.instructions, /git=main/);
    const cachedToolsRes = await hub.fetch(
      new Request(`${base}/mcp`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-pcc-actor": "owner@example.com" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" })
      })
    );
    assert.equal(cachedToolsRes.headers.get("x-pcc-edge-cache"), "HIT");
    assert.equal(listCallsToA, 0);
    const cachedToolNames = (await cachedToolsRes.json()).result.tools.map((t) => t.name);
    assert.ok(cachedToolNames.includes("turbo_read_files"));
    assert.ok(cachedToolNames.includes("relay_batch"));

    // 2. relay_batch fans out to WorkPC and LinuxGPU in parallel in 1 round-trip
    const batchRes = await (
      await hub.fetch(
        new Request(`${base}/mcp`, {
          method: "POST",
          headers: { "content-type": "application/json", "x-pcc-actor": "owner@example.com" },
          body: JSON.stringify({
            jsonrpc: "2.0",
            id: 3,
            method: "tools/call",
            params: {
              name: "relay_batch",
              arguments: {
                calls: [
                  { device: "WorkPC", tool: "turbo_sysinfo", arguments: {} },
                  { device: "LinuxGPU", tool: "turbo_search", arguments: { path: "/repo", query: "x" } }
                ]
              }
            }
          })
        })
      )
    ).json();
    assert.equal(batchRes.result.structuredContent.okCount, 2);
    assert.equal(batchRes.result.structuredContent.results[0].text, "A:turbo_sysinfo");
    assert.equal(batchRes.result.structuredContent.results[1].text, "B:turbo_search");

    // 3. Edge read-only lock blocks mutating turbo_batch while allowing read-only turbo_batch
    await hub.fetch(
      new Request(`${base}/mcp`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-pcc-actor": "owner@example.com" },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 4,
          method: "tools/call",
          params: { name: "relay_set_device_policy", arguments: { device_id: devB.creds.deviceId, read_only: true } }
        })
      })
    );
    const blockedBatch = await (
      await hub.fetch(
        new Request(`${base}/mcp`, {
          method: "POST",
          headers: { "content-type": "application/json", "x-pcc-actor": "owner@example.com" },
          body: JSON.stringify({
            jsonrpc: "2.0",
            id: 5,
            method: "tools/call",
            params: {
              name: "turbo_batch",
              arguments: {
                _device: "LinuxGPU",
                calls: [{ tool: "turbo_exec", arguments: { command: "rm -rf /" } }]
              }
            }
          })
        })
      )
    ).json();
    assert.equal(blockedBatch.result.isError, true);
    assert.match(blockedBatch.result.content[0].text, /read-only/i);
  } finally {
    restore();
  }
});

test("DeviceHub preserves Turn-0 context and edge manifest cache across DO hibernation, resists reconnect close races, and rejects >8MB chunked streams", async () => {
  const { hub, ctx, restore } = createHubEnv();
  const base = "https://private-desktop-device-relay.ljx2043979076.workers.dev";
  try {
    let wsReqCount = 0;
    const dev = await pairAndConnect(hub, "HibPC", (raw, ws) => {
      const msg = JSON.parse(raw);
      if (msg.kind === "request") {
        wsReqCount++;
        const rpc = JSON.parse(msg.body || "{}");
        hub.webSocketMessage(ws, JSON.stringify({ kind: "response", id: msg.id, status: 200, headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: rpc.id, result: { tools: [] } }) }));
      }
    });

    await hub.webSocketMessage(
      dev.serverWs,
      JSON.stringify({
        kind: "manifest",
        tools: [{ name: "turbo_read_files", inputSchema: { type: "object", properties: {} } }],
        context: { username: "dev", shell: "bash", cwd: "/repo/app", gitBranch: "main" }
      })
    );

    // Simulate Cloudflare DO Hibernation: brand new DeviceHub instance with empty in-memory maps on same ctx/storage/WS
    const awakenedHub = new DeviceHub(ctx, {});
    assert.equal(awakenedHub.toolManifests.size, 0);
    assert.equal(awakenedHub.deviceContexts.size, 0);

    const awakenedList = await awakenedHub.list();
    assert.equal(awakenedList[0].context.cwd, "/repo/app");
    assert.equal(awakenedList[0].context.gitBranch, "main");

    const cachedToolsRes = await awakenedHub.fetch(
      new Request(`${base}/mcp`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-pcc-actor": "owner@example.com" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" })
      })
    );
    assert.equal(cachedToolsRes.headers.get("x-pcc-edge-cache"), "HIT");
    assert.equal(wsReqCount, 0);

    // Reconnect same device: closing the old socket afterwards must NOT wipe the new socket's manifest
    const oldWs = dev.serverWs;
    const reconnectRes = await awakenedHub.fetch(
      new Request(`${base}/relay/ws`, {
        method: "GET",
        headers: {
          upgrade: "websocket",
          authorization: `Bearer ${dev.creds.token}`,
          "x-device-id": dev.creds.deviceId
        }
      })
    );
    assert.equal(reconnectRes.status, 101);
    const newWs = awakenedHub.open().get(dev.creds.deviceId).ws;
    await awakenedHub.webSocketMessage(newWs, JSON.stringify({ kind: "manifest", tools: [{ name: "turbo_sysinfo", inputSchema: { type: "object", properties: {} } }] }));
    await awakenedHub.webSocketClose(oldWs);
    const afterRaceRes = await awakenedHub.fetch(
      new Request(`${base}/mcp`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" })
      })
    );
    assert.equal(afterRaceRes.headers.get("x-pcc-edge-cache"), "HIT");

    // Streaming chunked body > 8 MiB (without Content-Length) is rejected with 413 without buffering
    const chunk = new Uint8Array(512 * 1024).fill(65);
    const stream = new ReadableStream({
      start(controller) {
        for (let i = 0; i < 18; i++) controller.enqueue(chunk);
        controller.close();
      }
    });
    const bigRes = await awakenedHub.fetch(
      new Request(`${base}/mcp`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: stream,
        duplex: "half"
      })
    );
    assert.equal(bigRes.status, 413);
  } finally {
    restore();
  }
});

test("v1.5.0: MCP 2026-07-28 server/discover, SEP-2549 ttlMs/cacheScope + ETag & tasks/* extension bridged to turbo_job", async () => {
  const { hub, restore } = createHubEnv();
  const base = "https://private-desktop-device-relay.ljx2043979076.workers.dev";
  try {
    // 1. Offline server/discover advertises 2026-07-28, supportedProtocolVersions & tasks extension
    const discRes = await hub.fetch(
      new Request(`${base}/mcp`, {
        method: "POST",
        headers: { "content-type": "application/json", "mcp-protocol-version": "2026-07-28" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "server/discover" })
      })
    );
    assert.equal(discRes.status, 200);
    assert.equal(discRes.headers.get("mcp-protocol-version"), "2026-07-28");
    const discBody = await discRes.json();
    assert.equal(discBody.result.protocolVersion, "2026-07-28");
    assert.ok(discBody.result.supportedProtocolVersions.includes("2026-07-28"));
    assert.deepEqual(discBody.result.capabilities.extensions.tasks, { list: true, get: true, result: true, cancel: true, subscribe: true });

    // 2. Offline fallback tools/list & resources/read carry SEP-2549 ttlMs/cacheScope + weak ETag
    const toolsFallbackRes = await hub.fetch(
      new Request(`${base}/mcp`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" })
      })
    );
    assert.match(toolsFallbackRes.headers.get("etag") || "", /^W\/"[0-9a-f]{8}-[0-9a-f]+"$/);
    const toolsFallbackBody = await toolsFallbackRes.json();
    assert.equal(toolsFallbackBody.result.ttlMs, 30000);
    assert.equal(toolsFallbackBody.result.cacheScope, "private");

    const devRes = await hub.fetch(
      new Request(`${base}/mcp`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 3, method: "resources/read", params: { uri: "relay://devices" } })
      })
    );
    assert.match(devRes.headers.get("etag") || "", /^W\/"/);
    const devBody = await devRes.json();
    assert.equal(devBody.result.ttlMs, 5000);
    assert.equal(devBody.result.cacheScope, "private");

    // 3. Online device: tasks/list, tasks/get, tasks/result, tasks/cancel bridge to turbo_job
    const dev = await pairAndConnect(hub, "Fedora-TaskBox", (raw, serverWs) => {
      const frame = JSON.parse(raw);
      if (frame.kind !== "request") return;
      const rpc = JSON.parse(frame.body);
      assert.equal(rpc.method, "tools/call");
      assert.equal(rpc.params.name, "turbo_job");
      const act = rpc.params.arguments.action;
      let sc;
      if (act === "list") {
        sc = { count: 1, totalActiveJobs: 1, jobs: [{ jobId: "job-42", status: "running", pid: 9001, exitCode: null, command: "cargo build --release", cwd: "/repo", elapsedMs: 1200 }] };
      } else if (act === "output") {
        sc = { ok: true, jobId: "job-42", status: "running", pid: 9001, exitCode: null, stdout: "Compiling...", stderr: "", stdoutLength: 12, stderrLength: 0, durationMs: 1500 };
      } else if (act === "wait") {
        sc = { ok: true, jobId: "job-42", status: "exited", pid: 9001, exitCode: 0, stdout: "Finished release", stderr: "", stdoutLength: 16, stderrLength: 0, durationMs: 2400 };
      } else if (act === "kill") {
        sc = { ok: true, jobId: "job-42", status: "killed", pid: 9001 };
      }
      hub.webSocketMessage(serverWs, JSON.stringify({
        kind: "response",
        id: frame.id,
        status: 200,
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: rpc.id, result: { content: [{ type: "text", text: JSON.stringify(sc) }], structuredContent: sc, isError: false } })
      }));
    });

    const listRes = await hub.fetch(new Request(`${base}/mcp`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 10, method: "tasks/list" }) }));
    const listBody = await listRes.json();
    assert.equal(listBody.result.tasks.length, 1);
    assert.equal(listBody.result.tasks[0].taskId, "job-42");
    assert.equal(listBody.result.tasks[0].status, "working");
    assert.equal(listBody.result.ttlMs, 2000);
    assert.match(listRes.headers.get("etag") || "", /^W\/"/);

    const getRes = await hub.fetch(new Request(`${base}/mcp`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 11, method: "tasks/get", params: { taskId: "job-42" } }) }));
    const getBody = await getRes.json();
    assert.equal(getBody.result.taskId, "job-42");
    assert.equal(getBody.result.status, "working");
    assert.equal(getBody.result.pollInterval, 2000);

    const resultRes = await hub.fetch(new Request(`${base}/mcp`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 12, method: "tasks/result", params: { taskId: "job-42" } }) }));
    const resultBody = await resultRes.json();
    assert.equal(resultBody.result.status, "completed");
    assert.equal(resultBody.result.structuredContent.exitCode, 0);
    assert.equal(resultBody.result.isError, false);

    const cancelRes = await hub.fetch(new Request(`${base}/mcp`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 13, method: "tasks/cancel", params: { taskId: "job-42" } }) }));
    const cancelBody = await cancelRes.json();
    assert.equal(cancelBody.result.status, "cancelled");

    // Read-only lock must block tasks/cancel
    await hub.fetch(new Request(`${base}/admin/readonly`, { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: `id=${encodeURIComponent(dev.creds.deviceId)}` }));
    const blockedCancel = await hub.fetch(new Request(`${base}/mcp`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 14, method: "tasks/cancel", params: { taskId: "job-42" } }) }));
    const blockedBody = await blockedCancel.json();
    assert.equal(blockedBody.error.code, -32003);
  } finally {
    restore();
  }
});

test("v1.6.0: MCP 2025-11-25 negotiation, MRTR stateless write confirmation & tasks/subscribe webhook bridge", async () => {
  const { hub, restore } = createHubEnv();
  const base = "https://private-desktop-device-relay.ljx2043979076.workers.dev";
  try {
    // 1. 2025-11-25 protocol version negotiated cleanly + intermediate date gracefully downgraded
    const init2511 = await hub.fetch(new Request(`${base}/mcp`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-11-25" } })
    }));
    const body2511 = await init2511.json();
    assert.equal(body2511.result.protocolVersion, "2025-11-25");
    assert.equal(body2511.result.capabilities.extensions.mrtr.confirmation, true);
    assert.equal(body2511.result.capabilities.extensions.files.sha256, true);

    const initInter = await hub.fetch(new Request(`${base}/mcp`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "initialize", params: { protocolVersion: "2026-01-15" } })
    }));
    assert.equal((await initInter.json()).result.protocolVersion, "2025-11-25");

    // 2. Pair device and enable confirm_writes via relay_set_device_policy
    let executedCount = 0;
    const dev = await pairAndConnect(hub, "MRTR-Box", (raw, serverWs) => {
      const frame = JSON.parse(raw);
      if (frame.kind !== "request") return;
      const rpc = JSON.parse(frame.body);
      if (rpc.params.name === "turbo_job" && rpc.params.arguments.action === "subscribe") {
        hub.webSocketMessage(serverWs, JSON.stringify({
          kind: "response", id: frame.id, status: 200, headers: { "content-type": "application/json" },
          body: JSON.stringify({ jsonrpc: "2.0", id: rpc.id, result: { content: [{ type: "text", text: "ok" }], structuredContent: { ok: true, status: "running", exitCode: null }, isError: false } })
        }));
        return;
      }
      executedCount++;
      hub.webSocketMessage(serverWs, JSON.stringify({
        kind: "response", id: frame.id, status: 200, headers: { "content-type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: rpc.id, result: { content: [{ type: "text", text: "ran" }], structuredContent: { ok: true }, isError: false } })
      }));
    });

    const polRes = await hub.fetch(new Request(`${base}/mcp`, {
      method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "relay_set_device_policy", arguments: { device_id: dev.creds.deviceId, confirm_writes: true } } })
    }));
    const polBody = await polRes.json();
    assert.equal(polBody.result.structuredContent.confirmWrites, true);

    // 3. Mutating call returns MRTR input_required without executing on device
    const req1 = await hub.fetch(new Request(`${base}/mcp`, {
      method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "turbo_exec", arguments: { command: "echo hi" } } })
    }));
    const res1 = await req1.json();
    assert.equal(res1.result.resultType, "input_required");
    assert.equal(executedCount, 0);
    const token = res1.result.inputRequests[0].id;
    assert.match(token, /^mrtr_/);

    // 4. Retrying with params.inputResponses approves and executes once
    const req2 = await hub.fetch(new Request(`${base}/mcp`, {
      method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 5, method: "tools/call", params: { name: "turbo_exec", arguments: { command: "echo hi" }, inputResponses: [{ id: token, approved: true }] } })
    }));
    const res2 = await req2.json();
    assert.equal(res2.result.structuredContent.ok, true);
    assert.equal(executedCount, 1);

    // 5. tasks/subscribe bridges to turbo_job subscribe
    const subRes = await hub.fetch(new Request(`${base}/mcp`, {
      method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 6, method: "tasks/subscribe", params: { taskId: "job-99", webhookUrl: "https://example.com/hook" } })
    }));
    const subBody = await subRes.json();
    assert.equal(subBody.result.subscribed, true);
    assert.equal(subBody.result.webhookUrl, "https://example.com/hook");
  } finally {
    restore();
  }
});

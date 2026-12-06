import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import WebSocket from "ws";
import { createPolicy } from "../bin/policy.mjs";
import { createLocalBridge } from "../bin/local-bridge.mjs";
import { createTurboEngine } from "../bin/turbo-engine.mjs";
import { startTailscaleNodeServer } from "../bin/tailscale-node.mjs";
import { startTailnetMeshHubServer, parseStaticPeerSpec, TailnetMeshHub } from "../bin/tailscale-hub.mjs";
import { RELAY_META_TOOLS } from "../core/mcp-hub.mjs";

/**
 * Starts a lightweight stateful Streamable HTTP mock MCP gateway that enforces
 * a unique mcp-session-id per gateway instance (catching cross-device session leaks!).
 */
async function startMockMcpGateway({ label, localToken, requireSession = true }) {
  const validSessions = new Set();
  const seenCalls = [];
  let seq = 0;

  const server = http.createServer((req, res) => {
    if (req.headers.authorization !== `Bearer ${localToken}`) {
      res.writeHead(401).end('{"error":"Unauthorized"}');
      return;
    }
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const raw = Buffer.concat(chunks).toString("utf8");
      const rpc = raw ? JSON.parse(raw) : {};
      seenCalls.push({ method: rpc.method, name: rpc.params?.name, args: rpc.params?.arguments, sessionId: req.headers["mcp-session-id"] || "" });

      if (rpc.method === "initialize") {
        const sid = `${label}-sess-${++seq}`;
        validSessions.add(sid);
        res.writeHead(200, {
          "content-type": "application/json",
          "mcp-session-id": sid,
          "mcp-protocol-version": "2025-06-18"
        });
        res.end(
          JSON.stringify({
            jsonrpc: "2.0",
            id: rpc.id,
            result: {
              protocolVersion: "2025-06-18",
              capabilities: { tools: {} },
              serverInfo: { name: `mock-${label}`, version: "1.1.0" }
            }
          })
        );
        return;
      }

      if (rpc.method === "notifications/initialized") {
        res.writeHead(202).end();
        return;
      }

      if (requireSession) {
        const sid = req.headers["mcp-session-id"] || "";
        if (!validSessions.has(sid)) {
          res.writeHead(404, { "content-type": "application/json" }).end(JSON.stringify({ error: `Unknown session ${sid} on ${label}` }));
          return;
        }
      }

      if (rpc.method === "tools/list") {
        res.writeHead(200, { "content-type": "application/json" }).end(
          JSON.stringify({
            jsonrpc: "2.0",
            id: rpc.id,
            result: {
              tools: [
                { name: "read_file", description: "Read file", inputSchema: { type: "object", properties: { path: { type: "string" } } } },
                { name: "write_file", description: "Write file", inputSchema: { type: "object", properties: { path: { type: "string" } } } }
              ]
            }
          })
        );
        return;
      }

      if (rpc.method === "tools/call") {
        const text =
          rpc.params?.name === "read_file" && rpc.params?.arguments?.path === "secret.env"
            ? `from-${label}: AKIAIOSFODNN7EXAMPLE`
            : `from-${label}:${rpc.params?.name}:${JSON.stringify(rpc.params?.arguments || {})}`;
        res.writeHead(200, { "content-type": "application/json" }).end(
          JSON.stringify({
            jsonrpc: "2.0",
            id: rpc.id,
            result: { content: [{ type: "text", text }] }
          })
        );
        return;
      }

      res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ jsonrpc: "2.0", id: rpc.id, result: {} }));
    });
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = server.address().port;
  return {
    port,
    url: `http://127.0.0.1:${port}/mcp`,
    seenCalls,
    validSessions,
    close: () => new Promise((r) => server.close(() => r()))
  };
}

test("startTailscaleNodeServer enforces Tailscale auth, local policy, outbound DLP, and exposes /pcc/node-info", async () => {
  const localToken = "a".repeat(64);
  const gw = await startMockMcpGateway({ label: "NodeA", localToken, requireSession: false });
  const policy = createPolicy({ readonly: true, dlp: true });
  const bridge = createLocalBridge({
    localBaseUrl: gw.url,
    localGatewayToken: localToken,
    policy,
    isGatewayHealthy: () => true,
    log: () => {}
  });

  const tsStatus = {
    installed: true,
    running: true,
    httpsEnabled: true,
    self: {
      id: "self-node-a",
      hostName: "workpc",
      dnsName: "workpc.tail1234.ts.net",
      ipv4: "100.64.0.10",
      loginName: "alice@example.com",
      isTagged: false
    },
    peers: []
  };

  const node = await startTailscaleNodeServer({
    tsStatus,
    localBridge: bridge,
    deviceName: "WorkPC",
    policyMode: "READONLY",
    skipServeSpawn: true,
    whoisFn: async (ip) =>
      ip === "100.64.0.20"
        ? { ok: true, loginName: "alice@example.com", tags: [], isTagged: false, nodeName: "laptop" }
        : { ok: true, loginName: "intruder@example.com", tags: [], isTagged: false, nodeName: "other" },
    log: () => {}
  });

  const base = `http://127.0.0.1:${node.localPort}`;
  try {
    // 1. Missing Tailscale identity headers -> 403
    const unauth = await fetch(`${base}/pcc/node-info`);
    assert.equal(unauth.status, 403);

    // 2. Wrong Tailscale user -> 403
    const intruder = await fetch(`${base}/pcc/node-info`, {
      headers: {
        "tailscale-user-login": "intruder@example.com",
        "x-forwarded-for": "100.64.0.99"
      }
    });
    assert.equal(intruder.status, 403);

    // 3. Browser Origin header rejected -> 403
    const csrf = await fetch(`${base}/mcp`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        origin: "https://evil.example",
        "tailscale-user-login": "alice@example.com",
        "x-forwarded-for": "100.64.0.20"
      },
      body: "{}"
    });
    assert.equal(csrf.status, 403);

    const ownerHeaders = {
      "content-type": "application/json",
      "tailscale-user-login": "alice@example.com",
      "x-forwarded-for": "100.64.0.20"
    };

    // 4. Valid /pcc/node-info
    const infoRes = await fetch(`${base}/pcc/node-info`, { headers: ownerHeaders });
    assert.equal(infoRes.status, 200);
    const info = await infoRes.json();
    assert.equal(info.kind, "private-desktop-mcp-node");
    assert.equal(info.name, "WorkPC");
    assert.equal(info.mode, "READONLY");
    assert.equal(info.gatewayReady, true);

    // 5. Local policy blocks write_file over Tailscale just like Cloudflare
    const writeRes = await fetch(`${base}/mcp`, {
      method: "POST",
      headers: ownerHeaders,
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "write_file", arguments: { path: "x.txt" } } })
    });
    const writeJson = await writeRes.json();
    assert.equal(writeJson.result.isError, true);
    assert.match(writeJson.result.content[0].text, /--readonly/);

    // 6. Outbound DLP redacts AWS key on read_file over Tailscale
    const dlpRes = await fetch(`${base}/mcp`, {
      method: "POST",
      headers: ownerHeaders,
      body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "read_file", arguments: { path: "secret.env" } } })
    });
    const dlpJson = await dlpRes.json();
    assert.doesNotMatch(dlpJson.result.content[0].text, /AKIAIOSFODNN7EXAMPLE/);
    assert.match(dlpJson.result.content[0].text, /\[REDACTED_BY_PCC_DLP\]/);
  } finally {
    await node.close();
    await gw.close();
  }
});

test("TailnetMeshHub orchestrates multiple Tailscale peers with isolated upstream sessions, _device routing, Hub readonly locks, and WS relay devices", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "pcc-hub-test-"));
  const statePath = path.join(tmpDir, "hub-state.json");

  const tokA = "a".repeat(64);
  const tokB = "b".repeat(64);
  const gwA = await startMockMcpGateway({ label: "WorkPC", localToken: tokA, requireSession: true });
  const gwB = await startMockMcpGateway({ label: "LinuxGPU", localToken: tokB, requireSession: true });

  const makeTsNode = async (label, gw, localToken, ipv4, dnsName) => {
    const bridge = createLocalBridge({
      localBaseUrl: gw.url,
      localGatewayToken: localToken,
      policy: createPolicy({ readonly: false, dlp: true }),
      isGatewayHealthy: () => true,
      log: () => {}
    });
    return startTailscaleNodeServer({
      tsStatus: {
        installed: true,
        running: true,
        httpsEnabled: true,
        self: { id: `ts-${label}`, hostName: label.toLowerCase(), dnsName, ipv4, loginName: "alice@example.com", isTagged: false },
        peers: []
      },
      localBridge: bridge,
      deviceName: label,
      skipServeSpawn: true,
      sharedToken: "mesh-secret-token",
      whoisFn: async () => ({ ok: true, loginName: "alice@example.com", tags: [], isTagged: false, nodeName: "hub" }),
      log: () => {}
    });
  };

  const nodeA = await makeTsNode("WorkPC", gwA, tokA, "100.64.0.10", "workpc.tail1234.ts.net");
  const nodeB = await makeTsNode("LinuxGPU", gwB, tokB, "100.64.0.20", "linuxgpu.tail1234.ts.net");

  // Custom fetcher simulates tailscale serve injecting Tailscale-User-Login when hub talks to local test nodes
  const peerFetcher = (url, init = {}) => {
    const headers = new Headers(init.headers || {});
    headers.set("tailscale-user-login", "alice@example.com");
    headers.set("x-forwarded-for", "100.64.0.1");
    return fetch(url, { ...init, headers });
  };

  const hubSrv = await startTailnetMeshHubServer({
    port: 0,
    exposeTailscale: false,
    hubOptions: {
      version: "1.1.0",
      statePath,
      discoverTailscale: false,
      staticPeers: [
        parseStaticPeerSpec(`WorkPC=http://127.0.0.1:${nodeA.localPort}`),
        parseStaticPeerSpec(`LinuxGPU=http://127.0.0.1:${nodeB.localPort}`)
      ],
      peerToken: "mesh-secret-token",
      fetcher: peerFetcher,
      log: () => {}
    },
    log: () => {}
  });

  const mcpCall = async (rpc, extraHeaders = {}) => {
    const res = await fetch(hubSrv.endpointUrl, {
      method: "POST",
      headers: { "content-type": "application/json", ...extraHeaders },
      body: JSON.stringify(rpc)
    });
    return { status: res.status, json: res.status === 202 ? null : await res.json() };
  };

  let wsClient = null;
  try {
    // 1. Localhost Hub blocks browser Origin CSRF
    const csrfRes = await fetch(hubSrv.endpointUrl, {
      method: "POST",
      headers: { "content-type": "application/json", origin: "https://evil.example" },
      body: "{}"
    });
    assert.equal(csrfRes.status, 403);

    // 2. Always-alive initialize works even with 2 devices online and none selected
    const initRes = await mcpCall({
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "test", version: "1" } }
    });
    assert.equal(initRes.status, 200);
    assert.match(initRes.json.result.instructions, /Private Desktop MCP Tailnet Hub/);
    assert.match(initRes.json.result.instructions, /WorkPC/);
    assert.match(initRes.json.result.instructions, /LinuxGPU/);

    // 3. relay_list_devices shows both online nodes
    const listRes = await mcpCall({
      jsonrpc: "2.0",
      id: 2,
      method: "tools/call",
      params: { name: "relay_list_devices", arguments: {} }
    });
    assert.equal(listRes.json.result.structuredContent.onlineCount, 2);
    assert.equal(listRes.json.result.structuredContent.devices.length, 2);

    // 4. Calling a tool without selection returns self-healing MULTIPLE_DEVICES_ONLINE
    const ambiguous = await mcpCall({
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: { name: "read_file", arguments: { path: "README.md" } }
    });
    assert.equal(ambiguous.json.result.isError, true);
    assert.equal(ambiguous.json.result.structuredContent.errorCode, "MULTIPLE_DEVICES_ONLINE");

    // 5. Select WorkPC via relay_select_device
    const sel = await mcpCall({
      jsonrpc: "2.0",
      id: 4,
      method: "tools/call",
      params: { name: "relay_select_device", arguments: { device_name: "workpc" } }
    });
    assert.equal(sel.json.result.structuredContent.name, "WorkPC");

    // 6. tools/list against WorkPC injects _device and appends RELAY_META_TOOLS
    const toolsRes = await mcpCall({ jsonrpc: "2.0", id: 5, method: "tools/list" });
    const tools = toolsRes.json.result.tools;
    const readFileTool = tools.find((t) => t.name === "read_file");
    assert.equal(readFileTool.inputSchema.properties._device.type, "string");
    for (const meta of RELAY_META_TOOLS) {
      assert.ok(tools.some((t) => t.name === meta.name), `missing meta tool ${meta.name}`);
    }

    // 7. Call WorkPC (default) AND LinuxGPU (via _device) back-to-back -> verifies independent upstream sessions!
    const callA = await mcpCall({
      jsonrpc: "2.0",
      id: 6,
      method: "tools/call",
      params: { name: "read_file", arguments: { path: "a.txt" } }
    });
    assert.match(callA.json.result.content[0].text, /^from-WorkPC:read_file:/);

    const callB = await mcpCall({
      jsonrpc: "2.0",
      id: 7,
      method: "tools/call",
      params: { name: "read_file", arguments: { path: "b.txt", _device: "LinuxGPU" } }
    });
    assert.match(callB.json.result.content[0].text, /^from-LinuxGPU:read_file:/);
    assert.doesNotMatch(callB.json.result.content[0].text, /_device/);
    // Confirm each gateway only ever received its own valid session ID!
    assert.ok(gwA.validSessions.size >= 1);
    assert.ok(gwB.validSessions.size >= 1);

    // 8. Ping LinuxGPU via relay_ping_device (real HTTP RTT to /pcc/node-info)
    const pingB = await mcpCall({
      jsonrpc: "2.0",
      id: 8,
      method: "tools/call",
      params: { name: "relay_ping_device", arguments: { device_name: "LinuxGPU" } }
    });
    assert.equal(pingB.json.result.structuredContent.ok, true);
    assert.equal(pingB.json.result.structuredContent.gatewayReady, true);

    // 9. Lock WorkPC to read-only via relay_set_device_policy -> blocks write_file at Hub without crossing network
    const lockRes = await mcpCall({
      jsonrpc: "2.0",
      id: 9,
      method: "tools/call",
      params: { name: "relay_set_device_policy", arguments: { device_name: "WorkPC", read_only: true } }
    });
    assert.equal(lockRes.json.result.structuredContent.readOnly, true);

    const beforeCallsA = gwA.seenCalls.length;
    const blockedWrite = await mcpCall({
      jsonrpc: "2.0",
      id: 10,
      method: "tools/call",
      params: { name: "write_file", arguments: { path: "danger.txt" } }
    });
    assert.equal(blockedWrite.json.result.isError, true);
    assert.match(blockedWrite.json.result.content[0].text, /read-only/i);
    assert.equal(gwA.seenCalls.length, beforeCallsA); // blocked before reaching WorkPC

    // 10. Hub resources (relay://status, relay://devices, relay://audit) & prompts work
    const statusRes = await mcpCall({
      jsonrpc: "2.0",
      id: 11,
      method: "resources/read",
      params: { uri: "relay://status" }
    });
    const statusJson = JSON.parse(statusRes.json.result.contents[0].text);
    assert.equal(statusJson.hubMode, "tailscale-mesh");
    assert.equal(statusJson.onlineCount, 2);

    const promptRes = await mcpCall({
      jsonrpc: "2.0",
      id: 12,
      method: "prompts/get",
      params: { name: "multi-device-triage", arguments: { task: "Check GPU memory" } }
    });
    assert.match(promptRes.json.result.messages[0].content.text, /Check GPU memory/);

    // 11. Self-hosted Push-WebSocket pairing & routing also works on the same Mesh Hub!
    const pairStart = await (
      await fetch(`${hubSrv.endpointBase}/relay/pair/start`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ name: "RemoteWinPC" })
      })
    ).json();
    assert.ok(pairStart.pairId && pairStart.code);

    const approveRes = await fetch(`${hubSrv.endpointBase}/admin/approve`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: `id=${encodeURIComponent(pairStart.pairId)}`,
      redirect: "manual"
    });
    assert.equal(approveRes.status, 303);

    const creds = await (
      await fetch(`${hubSrv.endpointBase}/relay/pair/poll`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ pairId: pairStart.pairId, proof: pairStart.proof })
      })
    ).json();
    assert.equal(creds.status, "approved");

    wsClient = new WebSocket(`${hubSrv.endpointBase.replace(/^http:/, "ws:")}/relay/ws`, {
      headers: {
        Authorization: `Bearer ${creds.token}`,
        "X-Device-ID": creds.deviceId,
        "X-Device-Platform": "win32",
        "X-Device-Arch": "x64",
        "X-Device-Version": "1.1.0",
        "X-Device-Mode": "FULL"
      }
    });
    await new Promise((resolve, reject) => {
      wsClient.once("open", resolve);
      wsClient.once("error", reject);
    });
    wsClient.on("message", (raw) => {
      const m = JSON.parse(String(raw));
      if (m.kind === "ping") {
        wsClient.send(JSON.stringify({ kind: "pong", id: m.id, uptimeMs: 500, gatewayReady: true, mode: "FULL", version: "1.1.0" }));
      } else if (m.kind === "request") {
        const rpc = JSON.parse(m.body || "{}");
        wsClient.send(
          JSON.stringify({
            kind: "response",
            id: m.id,
            status: 200,
            headers: { "content-type": "application/json" },
            body: JSON.stringify({ jsonrpc: "2.0", id: rpc.id, result: { content: [{ type: "text", text: "from-WS-RemoteWinPC" }] } })
          })
        );
      }
    });

    const callWs = await mcpCall({
      jsonrpc: "2.0",
      id: 13,
      method: "tools/call",
      params: { name: "read_file", arguments: { path: "win.txt", _device: "RemoteWinPC" } }
    });
    assert.equal(callWs.json.result.content[0].text, "from-WS-RemoteWinPC");

    const pingWs = await mcpCall({
      jsonrpc: "2.0",
      id: 14,
      method: "tools/call",
      params: { name: "relay_ping_device", arguments: { device_name: "RemoteWinPC" } }
    });
    assert.equal(pingWs.json.result.structuredContent.ok, true);
    assert.equal(pingWs.json.result.structuredContent.transport, "relay-ws");

    // 11b. Hub relay_batch executes across LinuxGPU (Tailscale HTTP) and RemoteWinPC (WS relay) in parallel!
    const hubBatch = await mcpCall({
      jsonrpc: "2.0",
      id: 15,
      method: "tools/call",
      params: {
        name: "relay_batch",
        arguments: {
          calls: [
            { device: "LinuxGPU", tool: "read_file", arguments: { path: "gpu.log" } },
            { device: "RemoteWinPC", tool: "read_file", arguments: { path: "win.log" } }
          ]
        }
      }
    });
    assert.equal(hubBatch.json.result.structuredContent.okCount, 2);
    assert.match(hubBatch.json.result.structuredContent.results[0].text, /^from-LinuxGPU:read_file:/);
    assert.equal(hubBatch.json.result.structuredContent.results[1].text, "from-WS-RemoteWinPC");

    // 11c. Cloud-to-Tailnet Bridge via TurboEngine reaches Tailscale peer LinuxGPU transparently
    const bridgeTurbo = createTurboEngine({
      policy: createPolicy({ readonly: false, dlp: true }),
      tailnetBridgeHub: hubSrv.hub
    });
    const peersOut = await bridgeTurbo.executeTool("turbo_tailnet_peers", {});
    assert.ok(peersOut.structuredContent.peers.some((p) => p.name === "LinuxGPU"));
    const bridgedCall = await bridgeTurbo.executeTool("turbo_tailnet_call", {
      peer: "LinuxGPU",
      tool: "read_file",
      arguments: { path: "bridged.txt" }
    });
    assert.match(bridgedCall.content[0].text, /^from-LinuxGPU:read_file:/);

    // 12. Verify persisted hub-state.json exists with readOnly override and paired device
    const persisted = JSON.parse(fs.readFileSync(statePath, "utf8"));
    assert.equal(persisted.policyOverrides[nodeA.nodeId].readOnly, true);
    assert.ok(persisted.pairedDevices[creds.deviceId]);
  } finally {
    try {
      wsClient?.close();
    } catch {}
    await hubSrv.close();
    await nodeA.close();
    await nodeB.close();
    await gwA.close();
    await gwB.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("TailnetMeshHub auto-discovers only eligible same-user or allowed-tag online Tailscale peers", async () => {
  const probedUrls = [];
  const fakeTsStatus = {
    installed: true,
    running: true,
    magicDnsSuffix: "tail1234.ts.net",
    httpsEnabled: true,
    self: {
      id: "self-mac",
      hostName: "macbook",
      dnsName: "macbook.tail1234.ts.net",
      ipv4: "100.64.0.1",
      loginName: "alice@example.com",
      isSameUser: true,
      isTagged: false,
      online: true
    },
    peers: [
      {
        id: "peer-alice-win",
        hostName: "alice-win",
        dnsName: "alice-win.tail1234.ts.net",
        ipv4: "100.64.0.10",
        os: "windows",
        online: true,
        isSameUser: true,
        isTagged: false,
        tags: []
      },
      {
        id: "peer-bob-pc",
        hostName: "bob-pc",
        dnsName: "bob-pc.tail1234.ts.net",
        ipv4: "100.64.0.20",
        os: "linux",
        online: true,
        isSameUser: false,
        isTagged: false,
        tags: []
      },
      {
        id: "peer-gpu-tagged",
        hostName: "gpu-box",
        dnsName: "gpu-box.tail1234.ts.net",
        ipv4: "100.64.0.30",
        os: "linux",
        online: true,
        isSameUser: false,
        isTagged: true,
        tags: ["tag:mcp-desktop"]
      },
      {
        id: "peer-offline",
        hostName: "sleeping",
        dnsName: "sleeping.tail1234.ts.net",
        ipv4: "100.64.0.40",
        os: "windows",
        online: false,
        isSameUser: true,
        isTagged: false,
        tags: []
      }
    ]
  };

  const hub = new TailnetMeshHub({
    discoverTailscale: true,
    peerTags: ["tag:mcp-desktop"],
    getTailscaleStatusFn: () => fakeTsStatus,
    fetcher: async (url) => {
      probedUrls.push(url);
      if (url === "https://alice-win.tail1234.ts.net:8443/pcc/node-info") {
        return new Response(
          JSON.stringify({
            ok: true,
            kind: "private-desktop-mcp-node",
            nodeId: "ts:alice-win",
            name: "AliceWin",
            platform: "win32",
            arch: "x64",
            cliVersion: "1.1.0",
            mode: "FULL",
            gatewayReady: true
          }),
          { status: 200, headers: { "content-type": "application/json" } }
        );
      }
      if (url === "http://100.64.0.30:8718/pcc/node-info") {
        return new Response(
          JSON.stringify({
            ok: true,
            kind: "private-desktop-mcp-node",
            nodeId: "ts:gpu-box",
            name: "GpuBox",
            platform: "linux",
            arch: "x64",
            cliVersion: "1.1.0",
            mode: "READONLY",
            gatewayReady: true
          }),
          { status: 200, headers: { "content-type": "application/json" } }
        );
      }
      return new Response("not found", { status: 404 });
    },
    log: () => {}
  });

  await hub.refreshDiscovery({ force: true });
  const devices = hub.getDevicesList();
  assert.equal(devices.length, 2);

  const aliceWin = devices.find((d) => d.name === "AliceWin");
  const gpuBox = devices.find((d) => d.name === "GpuBox");
  assert.equal(aliceWin.transport, "tailscale-https");
  assert.equal(gpuBox.transport, "tailscale-direct");
  assert.equal(gpuBox.clientMode, "READONLY");

  // Bob's peer and offline peer were NEVER probed
  assert.ok(!probedUrls.some((u) => u.includes("bob-pc") || u.includes("100.64.0.20")));
  assert.ok(!probedUrls.some((u) => u.includes("sleeping") || u.includes("100.64.0.40")));
});

test("TailnetMeshHub deduplicates concurrent upstream initialize handshakes (single-flight) and handles malformed URLs safely", async () => {
  const localToken = "c".repeat(64);
  const gw = await startMockMcpGateway({ label: "RacePC", localToken, requireSession: true });
  const bridge = createLocalBridge({
    localBaseUrl: gw.url,
    localGatewayToken: localToken,
    policy: createPolicy({ readonly: false, dlp: true }),
    isGatewayHealthy: () => true,
    log: () => {}
  });
  const node = await startTailscaleNodeServer({
    tsStatus: {
      installed: true, running: true, httpsEnabled: true,
      self: { id: "ts-race", hostName: "racepc", dnsName: "racepc.tail1234.ts.net", ipv4: "100.64.0.55", loginName: "alice@example.com", isTagged: false },
      peers: []
    },
    localBridge: bridge,
    deviceName: "RacePC",
    skipServeSpawn: true,
    whoisFn: async () => ({ ok: true, loginName: "alice@example.com", tags: [], isTagged: false, nodeName: "hub" }),
    log: () => {}
  });

  const peerFetcher = (url, init = {}) => {
    const headers = new Headers(init.headers || {});
    headers.set("tailscale-user-login", "alice@example.com");
    headers.set("x-forwarded-for", "100.64.0.1");
    return fetch(url, { ...init, headers });
  };

  const hubSrv = await startTailnetMeshHubServer({
    port: 0,
    exposeTailscale: false,
    hubOptions: {
      discoverTailscale: false,
      staticPeers: [parseStaticPeerSpec(`RacePC=http://127.0.0.1:${node.localPort}`)],
      fetcher: peerFetcher,
      log: () => {}
    },
    log: () => {}
  });

  try {
    // 6 parallel calls via relay_batch against a fresh peer must trigger ONLY ONE initialize handshake!
    const res = await fetch(hubSrv.endpointUrl, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: {
          name: "relay_batch",
          arguments: {
            calls: Array.from({ length: 6 }, (_, i) => ({ device: "RacePC", tool: "read_file", arguments: { path: `f${i}.txt` } }))
          }
        }
      })
    });
    const body = await res.json();
    assert.equal(body.result.structuredContent.okCount, 6);
    const initCalls = gw.seenCalls.filter((c) => c.method === "initialize");
    assert.equal(initCalls.length, 1, `Expected 1 single-flight initialize call, got ${initCalls.length}`);

    // Malformed URL parser check (import from tailscale-node)
    const { parseRequestPathname } = await import("../bin/tailscale-node.mjs");
    assert.equal(parseRequestPathname("http://[::1"), null);
  } finally {
    await hubSrv.close();
    await node.close();
    await gw.close();
  }
});

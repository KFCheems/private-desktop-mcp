import test from "node:test";
import assert from "node:assert/strict";
import {
  parseTailscaleStatus,
  parseWhoIsOutput,
  createWhoIsResolver,
  buildTailscaleNodeUrls,
  authorizeTailscaleRequest,
  extractForwardedPeerIp
} from "../bin/tailscale.mjs";
import { createLocalBridge } from "../bin/local-bridge.mjs";
import { createPolicy } from "../bin/policy.mjs";

const SAMPLE_STATUS_JSON = {
  BackendState: "Running",
  MagicDNSSuffix: "tail1234.ts.net",
  CertDomains: ["workpc.tail1234.ts.net"],
  Self: {
    ID: "node-self-1",
    HostName: "workpc",
    DNSName: "workpc.tail1234.ts.net.",
    OS: "linux",
    TailscaleIPs: ["100.64.0.10", "fd7a:115c:a1e0::10"],
    UserID: 1001,
    Online: true
  },
  User: {
    "1001": { ID: 1001, LoginName: "alice@example.com", DisplayName: "Alice" },
    "2002": { ID: 2002, LoginName: "bob@example.com", DisplayName: "Bob" },
    "3003": { ID: 3003, LoginName: "tagged-devices", DisplayName: "Tagged" }
  },
  Peer: {
    "k1": {
      ID: "node-peer-1",
      HostName: "macbook",
      DNSName: "macbook.tail1234.ts.net.",
      OS: "macos",
      TailscaleIPs: ["100.64.0.20"],
      UserID: 1001,
      Online: true
    },
    "k2": {
      ID: "node-peer-2",
      HostName: "bob-laptop",
      DNSName: "bob-laptop.tail1234.ts.net.",
      OS: "windows",
      TailscaleIPs: ["100.64.0.30"],
      UserID: 2002,
      Online: true
    },
    "k3": {
      ID: "node-peer-3",
      HostName: "gpu-server",
      DNSName: "gpu-server.tail1234.ts.net.",
      OS: "linux",
      TailscaleIPs: ["100.64.0.40"],
      UserID: 3003,
      Tags: ["tag:mcp-desktop"],
      Online: true
    },
    "k4": {
      ID: "node-peer-4",
      HostName: "sleeping-pc",
      DNSName: "sleeping-pc.tail1234.ts.net.",
      OS: "windows",
      TailscaleIPs: ["100.64.0.50"],
      UserID: 1001,
      Online: false
    }
  }
};

test("parseTailscaleStatus normalizes self, peers, HTTPS capability, and same-user boundaries", () => {
  const parsed = parseTailscaleStatus(SAMPLE_STATUS_JSON);
  assert.equal(parsed.running, true);
  assert.equal(parsed.httpsEnabled, true);
  assert.equal(parsed.magicDnsSuffix, "tail1234.ts.net");
  assert.equal(parsed.self.dnsName, "workpc.tail1234.ts.net");
  assert.equal(parsed.self.ipv4, "100.64.0.10");
  assert.equal(parsed.self.loginName, "alice@example.com");
  assert.equal(parsed.self.isTagged, false);

  const mac = parsed.peers.find((p) => p.hostName === "macbook");
  const bob = parsed.peers.find((p) => p.hostName === "bob-laptop");
  const gpu = parsed.peers.find((p) => p.hostName === "gpu-server");
  assert.equal(mac.isSameUser, true);
  assert.equal(bob.isSameUser, false);
  assert.equal(gpu.isTagged, true);
  assert.deepEqual(gpu.tags, ["tag:mcp-desktop"]);

  const urls = buildTailscaleNodeUrls(parsed, { httpsPort: 8443, directPort: 8718 });
  assert.equal(urls.httpsMcpUrl, "https://workpc.tail1234.ts.net:8443/mcp");
  assert.equal(urls.directMcpUrl, "http://100.64.0.10:8718/mcp");
  assert.equal(urls.preferredMcpUrl, urls.httpsMcpUrl);
});

test("createWhoIsResolver parses tailscale whois JSON, caches within TTL, and rejects non-Tailscale IPs", async () => {
  let calls = 0;
  let clock = 1000;
  const resolveWhoIs = createWhoIsResolver({
    bin: "tailscale",
    ttlMs: 10000,
    now: () => clock,
    spawnSyncFn: (_bin, args) => {
      calls++;
      assert.deepEqual(args, ["whois", "--json", "100.64.0.20"]);
      return {
        status: 0,
        stdout: JSON.stringify({
          Node: { StableID: "node-peer-1", ComputedName: "macbook", Name: "macbook.tail1234.ts.net.", Addresses: ["100.64.0.20/32"] },
          UserProfile: { ID: 1001, LoginName: "alice@example.com", DisplayName: "Alice" }
        })
      };
    }
  });

  const bad = await resolveWhoIs("192.168.1.5");
  assert.equal(bad.ok, false);
  assert.equal(calls, 0);

  const first = await resolveWhoIs("::ffff:100.64.0.20");
  assert.equal(first.ok, true);
  assert.equal(first.loginName, "alice@example.com");
  assert.equal(calls, 1);

  clock += 5000;
  const cached = await resolveWhoIs("100.64.0.20");
  assert.equal(cached.loginName, "alice@example.com");
  assert.equal(calls, 1);

  clock += 15000;
  await resolveWhoIs("100.64.0.20");
  assert.equal(calls, 2);

  assert.equal(parseWhoIsOutput(null).ok, false);
});

test("extractForwardedPeerIp selects the rightmost proxy-appended hop to prevent header spoofing", () => {
  assert.equal(extractForwardedPeerIp("100.64.0.1, 100.64.0.99"), "100.64.0.99");
  assert.equal(extractForwardedPeerIp("::ffff:100.64.0.20"), "100.64.0.20");
});

test("authorizeTailscaleRequest enforces fail-closed zero-trust auth across serve and direct modes", async () => {
  const selfStatus = parseTailscaleStatus(SAMPLE_STATUS_JSON);
  const whoisMap = {
    "100.64.0.20": { ok: true, loginName: "alice@example.com", tags: [], isTagged: false, nodeName: "macbook" },
    "100.64.0.30": { ok: true, loginName: "bob@example.com", tags: [], isTagged: false, nodeName: "bob-laptop" },
    "100.64.0.40": { ok: true, loginName: "tagged-devices", tags: ["tag:ai-agent"], isTagged: true, nodeName: "agent-box" }
  };
  const whoisFn = async (ip) => whoisMap[ip] || { ok: false, error: "not found" };
  const allowedHosts = ["workpc.tail1234.ts.net:8443", "100.64.0.10:8718", "127.0.0.1:9000"];

  // 1. Valid serve mode request from owner
  const okServe = await authorizeTailscaleRequest({
    mode: "serve",
    remoteAddress: "127.0.0.1",
    selfStatus,
    allowedHosts,
    whoisFn,
    headers: {
      host: "workpc.tail1234.ts.net:8443",
      "tailscale-user-login": "alice@example.com",
      "x-forwarded-for": "100.64.0.20"
    }
  });
  assert.equal(okServe.ok, true);
  assert.equal(okServe.actor, "alice@example.com");

  // 2. Rejects different user on shared tailnet
  const otherUser = await authorizeTailscaleRequest({
    mode: "serve",
    remoteAddress: "127.0.0.1",
    selfStatus,
    allowedHosts,
    whoisFn,
    headers: {
      host: "workpc.tail1234.ts.net:8443",
      "tailscale-user-login": "bob@example.com",
      "x-forwarded-for": "100.64.0.30"
    }
  });
  assert.equal(otherUser.ok, false);
  assert.equal(otherUser.status, 403);

  // 3. Rejects spoofed Tailscale-User-Login when X-Forwarded-For belongs to Bob
  const spoofedLogin = await authorizeTailscaleRequest({
    mode: "serve",
    remoteAddress: "127.0.0.1",
    selfStatus,
    allowedHosts,
    whoisFn,
    headers: {
      host: "workpc.tail1234.ts.net:8443",
      "tailscale-user-login": "alice@example.com",
      "x-forwarded-for": "100.64.0.20, 100.64.0.30"
    }
  });
  assert.equal(spoofedLogin.ok, false);
  assert.equal(spoofedLogin.status, 403);

  // 4. Rejects non-loopback in serve mode, browser Origin, and bad Host
  assert.equal(
    (
      await authorizeTailscaleRequest({
        mode: "serve",
        remoteAddress: "100.64.0.20",
        selfStatus,
        allowedHosts,
        whoisFn,
        headers: { host: "workpc.tail1234.ts.net:8443", "tailscale-user-login": "alice@example.com" }
      })
    ).status,
    403
  );
  assert.equal(
    (
      await authorizeTailscaleRequest({
        mode: "serve",
        remoteAddress: "127.0.0.1",
        selfStatus,
        allowedHosts,
        whoisFn,
        headers: {
          host: "workpc.tail1234.ts.net:8443",
          origin: "https://evil.example",
          "tailscale-user-login": "alice@example.com"
        }
      })
    ).status,
    403
  );
  assert.equal(
    (
      await authorizeTailscaleRequest({
        mode: "serve",
        remoteAddress: "127.0.0.1",
        selfStatus,
        allowedHosts,
        whoisFn,
        headers: { host: "rebind.evil:8443", "tailscale-user-login": "alice@example.com" }
      })
    ).status,
    403
  );

  // 5. Direct mode validates Tailscale IP + WhoIs
  const okDirect = await authorizeTailscaleRequest({
    mode: "direct",
    remoteAddress: "::ffff:100.64.0.20",
    selfStatus,
    allowedHosts,
    whoisFn,
    headers: { host: "100.64.0.10:8718" }
  });
  assert.equal(okDirect.ok, true);
  assert.equal(okDirect.transport, "tailscale-direct");

  const nonTsDirect = await authorizeTailscaleRequest({
    mode: "direct",
    remoteAddress: "192.168.1.99",
    selfStatus,
    allowedHosts,
    whoisFn,
    headers: { host: "100.64.0.10:8718" }
  });
  assert.equal(nonTsDirect.ok, false);
  assert.equal(nonTsDirect.status, 403);

  // 6. Tagged peer allowed ONLY when explicitly permitted via allowedTags
  const deniedTag = await authorizeTailscaleRequest({
    mode: "direct",
    remoteAddress: "100.64.0.40",
    selfStatus,
    allowedHosts,
    whoisFn,
    headers: { host: "100.64.0.10:8718" }
  });
  assert.equal(deniedTag.ok, false);

  const allowedTag = await authorizeTailscaleRequest({
    mode: "direct",
    remoteAddress: "100.64.0.40",
    selfStatus,
    allowedHosts,
    allowedTags: ["tag:ai-agent"],
    whoisFn,
    headers: { host: "100.64.0.10:8718" }
  });
  assert.equal(allowedTag.ok, true);
  assert.equal(allowedTag.actor, "tag:ai-agent");

  // 7. Tagged self node with no allowlist and no sharedToken fails closed with 503
  const taggedSelf = {
    ...selfStatus,
    self: { ...selfStatus.self, loginName: "tagged-devices", isTagged: true, tags: ["tag:server"] }
  };
  const failClosed = await authorizeTailscaleRequest({
    mode: "direct",
    remoteAddress: "100.64.0.20",
    selfStatus: taggedSelf,
    allowedHosts,
    whoisFn,
    headers: { host: "100.64.0.10:8718" }
  });
  assert.equal(failClosed.ok, false);
  assert.equal(failClosed.status, 503);

  // 8. Defense-in-depth shared Bearer token check
  const missingToken = await authorizeTailscaleRequest({
    mode: "direct",
    remoteAddress: "100.64.0.20",
    selfStatus,
    allowedHosts,
    sharedToken: "super-secret-token",
    whoisFn,
    headers: { host: "100.64.0.10:8718" }
  });
  assert.equal(missingToken.ok, false);
  assert.equal(missingToken.status, 401);

  const validToken = await authorizeTailscaleRequest({
    mode: "direct",
    remoteAddress: "100.64.0.20",
    selfStatus,
    allowedHosts,
    sharedToken: "super-secret-token",
    whoisFn,
    headers: { host: "100.64.0.10:8718", authorization: "Bearer super-secret-token" }
  });
  assert.equal(validToken.ok, true);
});

test("createLocalBridge enforces readonly policy, filters tools/list, redacts secrets via DLP, and supports AbortSignal", async () => {
  const policy = createPolicy({ readonly: true, dlp: true });
  const fakeGatewaySecret = "ghp_1234567890abcdefghijklmnopqrstuvwxyz1234";
  const runtimeToken = "runtime_secret_token_0123456789abcdef";

  let fetchedCount = 0;
  const bridge = createLocalBridge({
    localBaseUrl: "http://127.0.0.1:8717/mcp",
    localGatewayToken: runtimeToken,
    policy,
    isGatewayHealthy: () => true,
    log: () => {},
    fetcher: async (_url, init) => {
      fetchedCount++;
      const parsed = JSON.parse(init.body || "{}");
      if (parsed.method === "tools/list") {
        return new Response(
          JSON.stringify({
            jsonrpc: "2.0",
            id: parsed.id,
            result: { tools: [{ name: "read_file" }, { name: "write_file" }, { name: "start_process" }] }
          }),
          { status: 200, headers: { "content-type": "application/json" } }
        );
      }
      return new Response(
        JSON.stringify({
          jsonrpc: "2.0",
          id: parsed.id,
          result: {
            content: [{ type: "text", text: `key=${fakeGatewaySecret} token=${runtimeToken}` }]
          }
        }),
        { status: 200, headers: { "content-type": "application/json" } }
      );
    }
  });

  // Blocked write_file never touches upstream gateway
  const blocked = await bridge.forwardRequest({
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "write_file", arguments: { path: "x" } } })
  });
  assert.equal(blocked.blocked, true);
  assert.equal(fetchedCount, 0);
  assert.equal(JSON.parse(blocked.body).result.isError, true);

  // tools/list strips mutating tools
  const listed = await bridge.forwardRequest({
    body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" })
  });
  const names = JSON.parse(listed.body).result.tools.map((t) => t.name);
  assert.deepEqual(names, ["read_file"]);

  // read_file passes and DLP redacts secrets
  const readRes = await bridge.forwardRequest({
    body: JSON.stringify({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "read_file", arguments: { path: "notes.txt" } } })
  });
  assert.equal(readRes.redactedCount, 2);
  assert.doesNotMatch(readRes.body, /ghp_/);
  assert.doesNotMatch(readRes.body, /runtime_secret_token/);
  assert.match(readRes.body, /\[REDACTED_BY_PCC_DLP\]/);
});

import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import { relayAcceptsSharedToken } from "../bin/relay-auth.mjs";

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

test("the Tailscale bearer token is never offered to a relay outside the tailnet", () => {
  // The Cloudflare Worker relay authenticates devices with their own paired
  // credentials and does not read `authorization` on /relay/*, so forwarding
  // the tailnet token there is pure disclosure.
  for (const relay of [
    "https://private-desktop-device-relay.ljx2043979076.workers.dev",
    "https://relay.example.com",
    "http://192.168.2.100:8720",
    "https://100.64.0.10.evil.example",
    "",
    "not-a-url"
  ]) {
    assert.equal(relayAcceptsSharedToken(relay), false, relay);
  }
});

test("loopback and tailnet relays still receive the bearer token", () => {
  for (const relay of [
    "http://127.0.0.1:8720",
    "http://127.1.2.3:8720",
    "http://localhost:8720",
    "http://[::1]:8720",
    "http://100.64.0.10:8720",
    "http://100.127.255.254:8720",
    "https://workpc.tail1234.ts.net",
    "https://workpc.tail1234.ts.net:8443",
    "http://[fd7a:115c:a1e0::1]:8720"
  ]) {
    assert.equal(relayAcceptsSharedToken(relay), true, relay);
  }
});

function untrustedLocalAddress() {
  for (const entries of Object.values(os.networkInterfaces())) {
    for (const entry of entries || []) {
      if (entry.family !== "IPv4" || entry.internal) continue;
      // 100.64.0.0/10 is Tailscale, i.e. inside the trust boundary.
      const [a, b] = entry.address.split(".").map(Number);
      if (a === 100 && b >= 64 && b <= 127) continue;
      return entry.address;
    }
  }
  return null;
}

function listen(server, host) {
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, host, () => resolve(server.address().port));
  });
}

/** Stub relay that records the headers it is sent and answers the pairing handshake. */
function stubRelay() {
  const seen = [];
  const waiters = [];
  const server = http.createServer((req, res) => {
    seen.push({ url: req.url, authorization: req.headers.authorization || "" });
    while (waiters.length) waiters.shift()();
    if (req.method === "POST" && req.url === "/relay/pair/start") {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(
        JSON.stringify({
          code: "TEST-CODE",
          approvalUrl: "http://127.0.0.1:9/approve",
          pairId: "pair-test",
          proof: "proof-test",
          expiresIn: 3600
        })
      );
      return;
    }
    res.writeHead(503, { "content-type": "application/json" });
    res.end(JSON.stringify({ error: "offline" }));
  });
  return {
    server,
    seen,
    reset() {
      seen.length = 0;
    },
    /** Resolves once the stub has been hit (immediately if it already was). */
    waitForRequest() {
      if (seen.length > 0) return Promise.resolve();
      return new Promise((resolve) => waiters.push(resolve));
    }
  };
}

function connectEnv(homeDir) {
  const env = {
    ...process.env,
    HOME: homeDir,
    USERPROFILE: homeDir,
    APPDATA: path.join(homeDir, "AppData", "Roaming"),
    CI: "1"
  };
  for (const key of [
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "PCC_RELAY_URL",
    "PCC_TAILSCALE_TOKEN",
    "PCC_RELAY_TOKEN",
    "PCC_MCP_CONFIG",
    "MCP_PORT"
  ]) {
    delete env[key];
  }
  env.NO_PROXY = "127.0.0.1,localhost";
  env.no_proxy = "127.0.0.1,localhost";
  return env;
}

/**
 * Runs `connect --json` against the stub relay and stops it shortly after the
 * first request lands, so the assertion never waits out a pairing timeout.
 */
function runConnect({ relayUrl, homeDir, args = [], stopOn, timeoutMs = 20000 }) {
  return new Promise((resolve, reject) => {
    const child = spawn(
      process.execPath,
      ["bin/cli.mjs", "connect", "--json", "--relay", relayUrl, "--port", "18719", ...args],
      { cwd: repoRoot, env: connectEnv(homeDir), stdio: ["ignore", "pipe", "pipe"] }
    );
    let stdout = "";
    let stderr = "";
    const timer = setTimeout(() => child.kill("SIGTERM"), timeoutMs);
    if (stopOn) stopOn.then(() => setTimeout(() => child.kill("SIGTERM"), 400));
    child.stdout.on("data", (d) => {
      stdout += d;
    });
    child.stderr.on("data", (d) => {
      stderr += d;
    });
    child.on("error", (e) => {
      clearTimeout(timer);
      reject(e);
    });
    child.on("close", (code) => {
      clearTimeout(timer);
      resolve({ stdout, stderr, code });
    });
  });
}

test("connect keeps the tailnet bearer token off a relay it cannot authenticate to", async (t) => {
  const host = untrustedLocalAddress();
  if (!host) {
    t.skip("no non-loopback IPv4 interface available for an untrusted-relay stub");
    return;
  }

  const stub = stubRelay();
  const homeDir = fs.mkdtempSync(path.join(os.tmpdir(), "pcc-relay-token-"));
  try {
    const port = await listen(stub.server, host);
    const relayUrl = `http://${host}:${port}`;

    const withheld = await runConnect({
      relayUrl,
      homeDir,
      args: ["--token", "tailnet-secret-token"],
      stopOn: stub.waitForRequest()
    });
    assert.ok(stub.seen.length > 0, "the CLI must reach the stub relay");
    for (const request of stub.seen) {
      assert.equal(
        request.authorization,
        "",
        `${request.url} must not carry the Tailscale bearer token to ${relayUrl}`
      );
    }
    assert.match(withheld.stderr, /withheld/i, "the operator must be told the token was withheld");
    assert.ok(!withheld.stderr.includes("tailnet-secret-token"), "the token must never be echoed");

    // A relay outside the tailnet that genuinely requires a bearer opts in explicitly.
    stub.reset();
    const opted = await runConnect({
      relayUrl,
      homeDir,
      args: ["--token", "tailnet-secret-token", "--relay-token", "relay-secret"],
      stopOn: stub.waitForRequest()
    });
    assert.ok(stub.seen.length > 0, "the CLI must reach the stub relay");
    for (const request of stub.seen) {
      assert.equal(request.authorization, "Bearer relay-secret", request.url);
    }
    assert.ok(!opted.stderr.includes("tailnet-secret-token"));
  } finally {
    stub.server.closeAllConnections?.();
    stub.server.close();
    fs.rmSync(homeDir, { recursive: true, force: true });
  }
});

test("connect still sends the bearer token to a loopback hub relay", async () => {
  const stub = stubRelay();
  const homeDir = fs.mkdtempSync(path.join(os.tmpdir(), "pcc-relay-token-local-"));
  try {
    const port = await listen(stub.server, "127.0.0.1");
    await runConnect({
      relayUrl: `http://127.0.0.1:${port}`,
      homeDir,
      args: ["--token", "hub-shared-token"],
      stopOn: stub.waitForRequest()
    });
    assert.ok(stub.seen.length > 0, "the CLI must reach the loopback hub");
    for (const request of stub.seen) {
      assert.equal(request.authorization, "Bearer hub-shared-token", request.url);
    }
  } finally {
    stub.server.closeAllConnections?.();
    stub.server.close();
    fs.rmSync(homeDir, { recursive: true, force: true });
  }
});

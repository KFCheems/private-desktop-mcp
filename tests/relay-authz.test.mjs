import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { startTailnetMeshHubServer } from "../bin/tailscale-hub.mjs";

function makeTsStatus() {
  return {
    installed: true,
    running: true,
    httpsEnabled: true,
    self: {
      id: "ts-hub",
      hostName: "workpc",
      dnsName: "workpc.tail1234.ts.net",
      ipv4: "100.64.0.10",
      loginName: "alice@example.com",
      isTagged: false
    },
    peers: []
  };
}

/**
 * Starts a hub on an ephemeral loopback port with an isolated state file and
 * tears both down in the returned close().
 */
async function startHub(overrides = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "relay-authz-"));
  const statePath = path.join(dir, "hub-state.json");
  const srv = await startTailnetMeshHubServer({
    port: 0,
    skipServeSpawn: true,
    tsStatus: makeTsStatus(),
    hubOptions: { statePath, discoverTailscale: false, log: () => {} },
    log: () => {},
    ...overrides
  });
  return {
    srv,
    base: `http://127.0.0.1:${srv.port}`,
    close: async () => {
      await srv.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  };
}

async function postJson(url, body, headers = {}) {
  const res = await fetch(url, {
    method: "POST",
    headers: { "content-type": "application/json", ...headers },
    body: JSON.stringify(body)
  });
  return { status: res.status, body: await res.json() };
}

const ALICE = {
  "tailscale-user-login": "alice@example.com",
  "x-forwarded-for": "100.64.0.20"
};
const BOB = {
  "tailscale-user-login": "bob@example.com",
  "x-forwarded-for": "100.64.0.30"
};

const whoisFn = async (ip) => {
  if (ip === "100.64.0.20") {
    return { ok: true, loginName: "alice@example.com", tags: [], isTagged: false, nodeName: "laptop" };
  }
  if (ip === "100.64.0.30") {
    return { ok: true, loginName: "bob@example.com", tags: [], isTagged: false, nodeName: "phone" };
  }
  return { ok: false, error: "unknown peer" };
};

test("relay pairing enforces the Tailscale identity allowlist on an exposed hub", async () => {
  const hub = await startHub({ exposeTailscale: true, allowedUsers: ["alice@example.com"], whoisFn });
  try {
    const alice = await postJson(`${hub.base}/relay/pair/start`, { name: "Alice Laptop" }, ALICE);
    assert.equal(alice.status, 200);
    assert.ok(alice.body.pairId);
    assert.ok(alice.body.code);
    assert.ok(alice.body.proof);

    const bob = await postJson(`${hub.base}/relay/pair/start`, { name: "Bob Phone" }, BOB);
    assert.equal(bob.status, 403);
    assert.match(bob.body.error, /not authorized/i);
  } finally {
    await hub.close();
  }
});

test("rejected pair requests cannot exhaust the pending-pair quota", async () => {
  const hub = await startHub({ exposeTailscale: true, allowedUsers: ["alice@example.com"], whoisFn });
  try {
    // The pre-fix relay routes skipped authorization entirely, so junk requests
    // filled pendingPairs (cap 20) and blocked the owner with 429.
    for (let i = 0; i < 25; i++) {
      const bob = await postJson(`${hub.base}/relay/pair/start`, { name: `Junk ${i}` }, BOB);
      assert.equal(bob.status, 403);
    }

    const alice = await postJson(`${hub.base}/relay/pair/start`, { name: "Alice Laptop" }, ALICE);
    assert.equal(alice.status, 200);
    assert.notDeepEqual(alice.body, { error: "Too many pending devices" });
    assert.ok(alice.body.pairId);
  } finally {
    await hub.close();
  }
});

test("/relay/status enforces the Tailscale identity allowlist on an exposed hub", async () => {
  const hub = await startHub({ exposeTailscale: true, allowedUsers: ["alice@example.com"], whoisFn });
  try {
    const bob = await fetch(`${hub.base}/relay/status`, { headers: BOB });
    assert.equal(bob.status, 403);

    const alice = await fetch(`${hub.base}/relay/status`, { headers: ALICE });
    assert.equal(alice.status, 200);
    const body = await alice.json();
    assert.equal(body.kind, "tailscale-mesh-hub");
  } finally {
    await hub.close();
  }
});

test("token-protected hub requires the bearer token for relay pairing", async () => {
  const sharedToken = "relay-test-token";
  const hub = await startHub({ exposeTailscale: false, sharedToken });
  const bearer = { Authorization: `Bearer ${sharedToken}` };
  try {
    const noToken = await postJson(`${hub.base}/relay/pair/start`, { name: "Relay Device" });
    assert.equal(noToken.status, 401);

    const started = await postJson(`${hub.base}/relay/pair/start`, { name: "Relay Device" }, bearer);
    assert.equal(started.status, 200);
    assert.ok(started.body.pairId);
    assert.ok(started.body.proof);

    const polled = await postJson(
      `${hub.base}/relay/pair/poll`,
      { pairId: started.body.pairId, proof: started.body.proof },
      bearer
    );
    assert.equal(polled.status, 200);
    assert.equal(polled.body.status, "pending");

    const statusNoToken = await fetch(`${hub.base}/relay/status`);
    assert.equal(statusNoToken.status, 401);
  } finally {
    await hub.close();
  }
});

test("default loopback hub without a token keeps pairing open", async () => {
  const hub = await startHub({ exposeTailscale: false });
  try {
    const started = await postJson(`${hub.base}/relay/pair/start`, { name: "Local Device" });
    assert.equal(started.status, 200);
    assert.ok(started.body.pairId);

    const polled = await postJson(`${hub.base}/relay/pair/poll`, {
      pairId: started.body.pairId,
      proof: started.body.proof
    });
    assert.equal(polled.status, 200);
    assert.equal(polled.body.status, "pending");

    const status = await fetch(`${hub.base}/relay/status`);
    assert.equal(status.status, 200);
  } finally {
    await hub.close();
  }
});

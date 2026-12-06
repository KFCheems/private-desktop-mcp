import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { SUPPORTED_CLIENTS, configureMcpClient, resolveClientConfigPath } from "../bin/client-setup.mjs";

const relay = "https://private-desktop-device-relay.ljx2043979076.workers.dev";

test("resolveClientConfigPath maps all supported clients across platforms", () => {
  for (const client of SUPPORTED_CLIENTS) {
    const pWin = resolveClientConfigPath(client, { platform: "win32", homedir: "C:\\Users\\Alice", env: { APPDATA: "C:\\Users\\Alice\\AppData\\Roaming" }, cwd: "C:\\work" });
    const pMac = resolveClientConfigPath(client, { platform: "darwin", homedir: "/Users/alice", env: {}, cwd: "/Users/alice/work" });
    assert.ok(pWin.length > 0);
    assert.ok(pMac.length > 0);
  }
});

test("configureMcpClient supports dry-run and non-destructively merges JSON and TOML configs", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "pcc-client-setup-"));
  try {
    // 1. Dry-run does not create file on disk
    const cursorFile = path.join(tmpDir, "cursor-mcp.json");
    const dryRes = configureMcpClient({
      client: "cursor",
      relayUrl: relay,
      configPath: cursorFile,
      dryRun: true
    });
    assert.equal(dryRes.ok, true);
    assert.equal(dryRes.action, "create");
    assert.equal(dryRes.changed, true);
    assert.equal(fs.existsSync(cursorFile), false);

    // 2. Existing JSON config preserves other MCP servers when merging
    fs.writeFileSync(
      cursorFile,
      JSON.stringify({ mcpServers: { github: { url: "https://api.githubcopilot.com/mcp/" } } }, null, 2)
    );
    const updateRes = configureMcpClient({
      client: "cursor",
      relayUrl: relay,
      configPath: cursorFile,
      dryRun: false
    });
    assert.equal(updateRes.action, "update");
    const mergedCursor = JSON.parse(fs.readFileSync(cursorFile, "utf8"));
    assert.equal(mergedCursor.mcpServers.github.url, "https://api.githubcopilot.com/mcp/");
    assert.equal(mergedCursor.mcpServers["private-desktop"].url, `${relay}/mcp`);

    // 3. Re-running on identical config reports unchanged
    const unchangedRes = configureMcpClient({
      client: "cursor",
      relayUrl: relay,
      configPath: cursorFile,
      dryRun: false
    });
    assert.equal(unchangedRes.action, "unchanged");
    assert.equal(unchangedRes.changed, false);

    // 4. VS Code uses root.servers with type: http
    const vscodeFile = path.join(tmpDir, "vscode-mcp.json");
    configureMcpClient({ client: "vscode", relayUrl: relay, configPath: vscodeFile });
    const vscodeJson = JSON.parse(fs.readFileSync(vscodeFile, "utf8"));
    assert.deepEqual(vscodeJson.servers["private-desktop"], { type: "http", url: `${relay}/mcp` });

    // 5. Gemini uses httpUrl + oauth.enabled
    const geminiFile = path.join(tmpDir, "gemini.json");
    configureMcpClient({ client: "gemini", relayUrl: relay, configPath: geminiFile });
    const geminiJson = JSON.parse(fs.readFileSync(geminiFile, "utf8"));
    assert.deepEqual(geminiJson.mcpServers["private-desktop"], { httpUrl: `${relay}/mcp`, oauth: { enabled: true } });

    // 6. Codex TOML non-destructively merges section
    const codexFile = path.join(tmpDir, "config.toml");
    fs.writeFileSync(codexFile, 'model = "gpt-5"\n\n[mcp_servers.other]\nurl = "https://other.example/mcp"\n');
    configureMcpClient({ client: "codex", relayUrl: relay, configPath: codexFile });
    const toml = fs.readFileSync(codexFile, "utf8");
    assert.match(toml, /model = "gpt-5"/);
    assert.match(toml, /\[mcp_servers\.other\]/);
    assert.match(toml, /\[mcp_servers\.private_desktop\]\nurl = "https:\/\/private-desktop-device-relay\.ljx2043979076\.workers\.dev\/mcp"/);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("CLI setup-client --dry-run --json and status --json emit machine-readable JSON", () => {
  const setupRes = spawnSync(
    process.execPath,
    ["bin/cli.mjs", "setup-client", "claude-code", "--dry-run", "--json"],
    { encoding: "utf8" }
  );
  assert.equal(setupRes.status, 0, setupRes.stderr);
  const setupPayload = JSON.parse(setupRes.stdout);
  assert.equal(setupPayload.ok, true);
  assert.equal(setupPayload.client, "claude-code");
  assert.equal(setupPayload.dryRun, true);
  assert.match(setupPayload.mcpUrl, /\/mcp$/);

  const statusRes = spawnSync(process.execPath, ["bin/cli.mjs", "status", "--json"], { encoding: "utf8" });
  assert.equal(statusRes.status, 0, statusRes.stderr);
  const statusPayload = JSON.parse(statusRes.stdout);
  assert.equal(statusPayload.ok, true);
  assert.equal(typeof statusPayload.paired, "boolean");
  assert.equal(typeof statusPayload.tailscale, "object");

  const hubSetupRes = spawnSync(
    process.execPath,
    ["bin/cli.mjs", "setup-client", "claude-code", "--hub", "--dry-run", "--json"],
    { encoding: "utf8" }
  );
  assert.equal(hubSetupRes.status, 0, hubSetupRes.stderr);
  const hubSetup = JSON.parse(hubSetupRes.stdout);
  assert.equal(hubSetup.ok, true);
  assert.equal(hubSetup.endpointMode, "local-hub");
  assert.equal(hubSetup.mcpUrl, "http://127.0.0.1:8720/mcp");
});

test("configureMcpClient handles Tailscale/local endpoints without broken Gemini OAuth and supports Bearer tokens", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "pcc-client-ts-"));
  try {
    const tsUrl = "https://workpc.tail1234.ts.net:8443";
    const geminiFile = path.join(tmpDir, "gemini.json");
    configureMcpClient({ client: "gemini", relayUrl: tsUrl, configPath: geminiFile });
    const geminiJson = JSON.parse(fs.readFileSync(geminiFile, "utf8"));
    assert.deepEqual(geminiJson.mcpServers["private-desktop"], { httpUrl: `${tsUrl}/mcp` });

    const claudeFile = path.join(tmpDir, "claude.json");
    configureMcpClient({ client: "claude-code", relayUrl: tsUrl, bearerToken: "secret-tok-123", configPath: claudeFile });
    const claudeJson = JSON.parse(fs.readFileSync(claudeFile, "utf8"));
    assert.deepEqual(claudeJson.mcpServers["private-desktop"], {
      type: "http",
      url: `${tsUrl}/mcp`,
      headers: { Authorization: "Bearer secret-tok-123" }
    });

    const codexFile = path.join(tmpDir, "codex.toml");
    configureMcpClient({ client: "codex", relayUrl: tsUrl, bearerToken: "secret-tok-123", configPath: codexFile });
    const codexToml = fs.readFileSync(codexFile, "utf8");
    assert.match(codexToml, /url = "https:\/\/workpc\.tail1234\.ts\.net:8443\/mcp"/);
    assert.match(codexToml, /http_headers = \{ Authorization = "Bearer secret-tok-123" \}/);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("configureMcpClient refuses to overwrite a config it cannot read", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "pcc-client-unreadable-"));
  const original = JSON.stringify({ mcpServers: { github: { url: "https://api.githubcopilot.com/mcp/" } } }, null, 2) + "\n";
  const file = path.join(tmpDir, "cursor-mcp.json");
  fs.writeFileSync(file, original);
  const isRoot = typeof process.getuid === "function" && process.getuid() === 0;
  const unreadable = isRoot ? path.join(tmpDir, "config-is-a-directory") : file;
  if (isRoot) fs.mkdirSync(unreadable);
  else fs.chmodSync(file, 0o000);

  const expectedCode = isRoot ? /EISDIR/ : /EACCES/;
  const assertUnreadable = (fn) => {
    assert.throws(fn, (err) => {
      assert.match(err.message, expectedCode);
      assert.ok(err.message.includes(unreadable), `error must name the path: ${err.message}`);
      return true;
    });
  };

  try {
    // Apply path must fail loudly instead of silently replacing the unreadable config.
    assertUnreadable(() => configureMcpClient({ client: "cursor", relayUrl: relay, configPath: unreadable }));
    // Dry-run must fail the same way instead of fabricating a "create" preview.
    assertUnreadable(() =>
      configureMcpClient({ client: "cursor", relayUrl: relay, configPath: unreadable, dryRun: true })
    );

    if (!isRoot) fs.chmodSync(file, 0o600);
    assert.equal(fs.readFileSync(file, "utf8"), original, "original config bytes must be untouched");

    // A genuinely absent path is still a legitimate create.
    const absent = path.join(tmpDir, "nested", "mcp.json");
    const created = configureMcpClient({ client: "cursor", relayUrl: relay, configPath: absent, dryRun: true });
    assert.equal(created.action, "create");
    assert.equal(created.changed, true);
    assert.equal(fs.existsSync(absent), false);
  } finally {
    try {
      fs.chmodSync(file, 0o600);
    } catch {}
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

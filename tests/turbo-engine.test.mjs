import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { createPolicy, evaluateToolCall } from "../bin/policy.mjs";
import { createTurboEngine, collectMachineContext } from "../bin/turbo-engine.mjs";
import { createLocalBridge } from "../bin/local-bridge.mjs";

test("TurboEngine executes parallel reads, search, tree, atomic edit, exec, sysinfo, and batch in-process", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "pcc-turbo-"));
  const subDir = path.join(tmpDir, "src");
  const nodeMods = path.join(tmpDir, "node_modules");
  fs.mkdirSync(subDir, { recursive: true });
  fs.mkdirSync(nodeMods, { recursive: true });

  const fileA = path.join(subDir, "alpha.js");
  const fileB = path.join(subDir, "beta.js");
  const secretFile = path.join(subDir, "secrets.env");
  const ignoredFile = path.join(nodeMods, "dep.js");
  fs.writeFileSync(fileA, "line1\nexport const ALPHA = 42;\nline3\n");
  fs.writeFileSync(fileB, "export const BETA = 'hello';\n// FIND_ME_TOKEN\n");
  fs.writeFileSync(secretFile, "TOKEN=ghp_1234567890abcdefghijklmnopqrstuvwxyz1234\n");
  fs.writeFileSync(ignoredFile, "// FIND_ME_TOKEN should be skipped\n");

  const policy = createPolicy({ allowDirs: [tmpDir], dlp: true });
  const engine = createTurboEngine({ policy });

  try {
    // 1. turbo_read_files with slicing and line numbers
    const readRes = await engine.executeTool("turbo_read_files", {
      paths: [{ path: fileA, start_line: 2, end_line: 2 }, fileB],
      line_numbers: true
    });
    assert.equal(readRes.isError, false);
    assert.equal(readRes.structuredContent.count, 2);
    assert.match(readRes.structuredContent.files[0].content, /^2: export const ALPHA = 42;$/);
    assert.match(readRes.structuredContent.files[1].content, /FIND_ME_TOKEN/);

    // 2. turbo_search finds matches in src/ and skips node_modules/
    const searchRes = await engine.executeTool("turbo_search", {
      path: tmpDir,
      query: "FIND_ME_TOKEN"
    });
    assert.equal(searchRes.isError, false);
    assert.equal(searchRes.structuredContent.matchCount, 1);
    assert.equal(path.basename(searchRes.structuredContent.matches[0].file), "beta.js");

    // 3. turbo_tree builds tree skipping node_modules
    const treeRes = await engine.executeTool("turbo_tree", { path: tmpDir, max_depth: 3 });
    assert.equal(treeRes.isError, false);
    const paths = treeRes.structuredContent.entries.map((e) => e.path);
    assert.ok(paths.includes("src/"));
    assert.ok(paths.includes("src/alpha.js"));
    assert.ok(!paths.some((p) => p.includes("node_modules")));

    // 4. turbo_edit atomic failure leaves ALL files untouched when second hunk fails
    const failedEdit = await engine.executeTool("turbo_edit", {
      edits: [
        { path: fileA, old_text: "ALPHA = 42", new_text: "ALPHA = 99" },
        { path: fileB, old_text: "DOES_NOT_EXIST", new_text: "X" }
      ]
    });
    assert.equal(failedEdit.isError, true);
    assert.match(fs.readFileSync(fileA, "utf8"), /ALPHA = 42/); // untouched!

    // 5. turbo_edit dry_run then real atomic apply across multiple files
    const dryEdit = await engine.executeTool("turbo_edit", {
      dry_run: true,
      edits: [{ path: fileA, old_text: "ALPHA = 42", new_text: "ALPHA = 100" }]
    });
    assert.equal(dryEdit.isError, false);
    assert.equal(dryEdit.structuredContent.dryRun, true);
    assert.match(fs.readFileSync(fileA, "utf8"), /ALPHA = 42/);

    const applied = await engine.executeTool("turbo_edit", {
      edits: [
        { path: fileA, old_text: "ALPHA = 42", new_text: "ALPHA = 100" },
        { path: fileB, old_text: "BETA = 'hello'", new_text: "BETA = 'turbo'" }
      ]
    });
    assert.equal(applied.isError, false);
    assert.match(fs.readFileSync(fileA, "utf8"), /ALPHA = 100/);
    assert.match(fs.readFileSync(fileB, "utf8"), /BETA = 'turbo'/);

    // 6. turbo_exec runs one-shot command and captures stdout + exitCode
    const execRes = await engine.executeTool("turbo_exec", {
      command: "echo turbo-ok",
      cwd: tmpDir
    });
    assert.equal(execRes.isError, false);
    assert.equal(execRes.structuredContent.exitCode, 0);
    assert.match(execRes.structuredContent.stdout, /turbo-ok/);

    // 7. turbo_sysinfo returns instant telemetry
    const sysRes = await engine.executeTool("turbo_sysinfo", { include_disk: false });
    assert.equal(sysRes.isError, false);
    assert.ok(sysRes.structuredContent.cpuCount >= 1);
    assert.ok(sysRes.structuredContent.memoryMB.total > 0);

    // 8. turbo_batch runs mixed calls in parallel in 1 round-trip
    const batchRes = await engine.executeTool("turbo_batch", {
      calls: [
        { tool: "read_file", arguments: { path: fileA } },
        { tool: "list_directory", arguments: { path: subDir } },
        { tool: "get_file_info", arguments: { path: fileB } },
        { tool: "turbo_sysinfo", arguments: { include_disk: false } }
      ]
    });
    assert.equal(batchRes.isError, false);
    assert.equal(batchRes.structuredContent.count, 4);
    assert.equal(batchRes.structuredContent.okCount, 4);
    assert.match(batchRes.structuredContent.results[0].text, /ALPHA = 100/);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("LocalBridge with TurboEngine serves instant-ready calls with offline gateway and enforces readonly + DLP + allow-dir", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "pcc-turbo-sec-"));
  const allowedFile = path.join(tmpDir, "ok.txt");
  const secretFile = path.join(tmpDir, "leak.txt");
  const outsideFile = path.join(os.tmpdir(), `outside-${Date.now()}.txt`);
  fs.writeFileSync(allowedFile, "hello from turbo");
  fs.writeFileSync(secretFile, "aws=AKIAIOSFODNN7EXAMPLE\n");
  fs.writeFileSync(outsideFile, "forbidden");

  const policy = createPolicy({ readonly: true, allowDirs: [tmpDir], dlp: true });
  const turboEngine = createTurboEngine({ policy });
  let gatewayFetchCount = 0;

  const bridge = createLocalBridge({
    localBaseUrl: "http://127.0.0.1:1/mcp",
    localGatewayToken: "tok".repeat(22),
    policy,
    isGatewayHealthy: () => false, // gateway offline / warming up!
    turboEngine,
    log: () => {},
    fetcher: async () => {
      gatewayFetchCount++;
      throw new Error("Should not hit offline gateway");
    }
  });

  try {
    // 1. Instant-ready initialize & tools/list succeed while gateway is offline
    const initRes = await bridge.forwardRequest({
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18" } })
    });
    assert.equal(initRes.status, 200);
    assert.equal(initRes.turbo, true);

    const listRes = await bridge.forwardRequest({
      body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" })
    });
    const toolNames = JSON.parse(listRes.body).result.tools.map((t) => t.name);
    assert.ok(toolNames.includes("turbo_read_files"));
    assert.ok(toolNames.includes("turbo_batch"));
    assert.ok(!toolNames.includes("turbo_exec")); // hidden in --readonly!
    assert.ok(!toolNames.includes("turbo_edit")); // hidden in --readonly!

    // 2. Zero-hop read_file works with offline gateway
    const readRes = await bridge.forwardRequest({
      body: JSON.stringify({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "read_file", arguments: { path: allowedFile } } })
    });
    assert.equal(readRes.status, 200);
    assert.equal(readRes.turbo, true);
    assert.equal(JSON.parse(readRes.body).result.content[0].text, "hello from turbo");

    // 3. Outbound DLP redacts secrets from turbo_read_files (both text & structuredContent!)
    const dlpRes = await bridge.forwardRequest({
      body: JSON.stringify({ jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "turbo_read_files", arguments: { paths: [secretFile] } } })
    });
    assert.ok(dlpRes.redactedCount >= 1);
    assert.doesNotMatch(dlpRes.body, /AKIAIOSFODNN7EXAMPLE/);
    assert.match(dlpRes.body, /\[REDACTED_BY_PCC_DLP\]/);

    // 4. --allow-dir blocks reading outsideFile via turbo_read_files object syntax
    const escapedRes = await bridge.forwardRequest({
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 5,
        method: "tools/call",
        params: { name: "turbo_read_files", arguments: { paths: [{ path: outsideFile, start_line: 1 }] } }
      })
    });
    assert.equal(escapedRes.blocked, true);

    // 5. turbo_batch CANNOT bypass --readonly by smuggling turbo_exec or write_file
    const smuggled = await bridge.forwardRequest({
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 6,
        method: "tools/call",
        params: {
          name: "turbo_batch",
          arguments: {
            calls: [
              { tool: "read_file", arguments: { path: allowedFile } },
              { tool: "turbo_exec", arguments: { command: "echo pwned" } }
            ]
          }
        }
      })
    });
    assert.equal(smuggled.blocked, true);
    assert.match(JSON.parse(smuggled.body).result.content[0].text, /turbo_batch\[1\]/);

    // 6. Nested turbo_batch is rejected by policy
    const nested = evaluateToolCall(
      {
        method: "tools/call",
        params: {
          name: "turbo_batch",
          arguments: { calls: [{ tool: "turbo_batch", arguments: { calls: [] } }] }
        }
      },
      policy
    );
    assert.equal(nested.allowed, false);

    // 7. Read-only turbo_batch IS permitted in --readonly mode
    const roBatch = await bridge.forwardRequest({
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 7,
        method: "tools/call",
        params: {
          name: "turbo_batch",
          arguments: {
            calls: [
              { tool: "read_file", arguments: { path: allowedFile } },
              { tool: "turbo_sysinfo", arguments: { include_disk: false } }
            ]
          }
        }
      })
    });
    assert.equal(roBatch.blocked, false);
    assert.equal(JSON.parse(roBatch.body).result.structuredContent.okCount, 2);
    assert.equal(gatewayFetchCount, 0);

    // 8. Native-only LocalBridge handles resources/list and prompts/list cleanly when gateway is absent
    const resList = await bridge.forwardRequest({ body: JSON.stringify({ jsonrpc: "2.0", id: 8, method: "resources/list" }) });
    assert.equal(resList.status, 200);
    assert.deepEqual(JSON.parse(resList.body).result.resources, []);
    const promptList = await bridge.forwardRequest({ body: JSON.stringify({ jsonrpc: "2.0", id: 9, method: "prompts/list" }) });
    assert.equal(promptList.status, 200);
    assert.deepEqual(JSON.parse(promptList.body).result.prompts, []);
  } finally {
    turboEngine.shutdown();
    fs.rmSync(tmpDir, { recursive: true, force: true });
    try {
      fs.unlinkSync(outsideFile);
    } catch {}
  }
});

test("TurboEngine supports turbo_write_file, turbo_fs, auto-async turbo_exec promotion, turbo_job lifecycle, and lean 10-tool schema", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "pcc-turbo-v08-"));
  const policy = createPolicy({ allowDirs: [tmpDir], dlp: true });
  const engine = createTurboEngine({ policy, defaultYieldAfterMs: 150 });

  try {
    // 1. Lean default schema advertises only the 17 orthogonal Turbo tools (no legacy bloat)
    const advertised = engine.getAdvertisedTools({ gatewayReady: false });
    assert.equal(advertised.length, 17);
    assert.ok(advertised.some((t) => t.name === "turbo_annotate"));
    assert.ok(advertised.some((t) => t.name === "turbo_file_transfer"));
    assert.ok(advertised.some((t) => t.name === "turbo_read_batch"));
    assert.ok(advertised.some((t) => t.name === "turbo_git"));
    assert.ok(advertised.some((t) => t.name === "turbo_screenshot"));
    assert.ok(advertised.some((t) => t.name === "turbo_write_file"));
    assert.ok(advertised.some((t) => t.name === "turbo_locate"));
    assert.ok(advertised.some((t) => t.name === "turbo_symbol"));
    assert.ok(advertised.some((t) => t.name === "turbo_fs"));
    assert.ok(advertised.some((t) => t.name === "turbo_job"));
    assert.ok(!advertised.some((t) => t.name === "read_file"));

    // 2. turbo_write_file creates nested dirs, writes, and appends
    const nestedFile = path.join(tmpDir, "deep", "hello.txt");
    const w1 = await engine.executeTool("turbo_write_file", { path: nestedFile, content: "line1\n" });
    assert.equal(w1.isError, false);
    const w2 = await engine.executeTool("turbo_write_file", { path: nestedFile, content: "line2\n", append: true });
    assert.equal(w2.isError, false);
    assert.equal(fs.readFileSync(nestedFile, "utf8"), "line1\nline2\n");

    // 3. turbo_fs mkdir, copy, move, stat, delete + refuses deleting root/home
    const copied = path.join(tmpDir, "copy.txt");
    const moved = path.join(tmpDir, "moved.txt");
    assert.equal((await engine.executeTool("turbo_fs", { action: "copy", source: nestedFile, destination: copied })).isError, false);
    assert.equal((await engine.executeTool("turbo_fs", { action: "move", source: copied, destination: moved })).isError, false);
    const st = await engine.executeTool("turbo_fs", { action: "stat", path: moved });
    assert.equal(st.structuredContent.isFile, true);
    assert.equal((await engine.executeTool("turbo_fs", { action: "delete", path: moved })).isError, false);
    assert.equal(fs.existsSync(moved), false);

    const rootDel = await engine.executeTool("turbo_fs", { action: "delete", path: path.parse(tmpDir).root, recursive: true });
    assert.equal(rootDel.isError, true);

    // 4. turbo_exec auto-promotes long command into background job instead of timing out, then turbo_job waits to completion
    const promoted = await engine.executeTool("turbo_exec", {
      command: `${JSON.stringify(process.execPath)} -e "console.log('started'); setTimeout(() => { console.log('finished-ok'); }, 350);"`,
      cwd: tmpDir,
      yield_after_ms: 120
    });
    assert.equal(promoted.isError, false);
    assert.equal(promoted.structuredContent.status, "running");
    const jobId = promoted.structuredContent.jobId;
    assert.ok(jobId);

    const listed = await engine.executeTool("turbo_job", { action: "list" });
    assert.ok(listed.structuredContent.jobs.some((j) => j.jobId === jobId));

    const waited = await engine.executeTool("turbo_job", { action: "wait", job_id: jobId, wait_ms: 4000 });
    assert.equal(waited.isError, false);
    assert.equal(waited.structuredContent.status, "exited");
    assert.equal(waited.structuredContent.exitCode, 0);
    assert.match(waited.structuredContent.stdout, /finished-ok/);

    // 5. Background server with nested subshell process is killed cleanly via process-group kill (no orphan leak on dash/Ubuntu!)
    const bg = await engine.executeTool("turbo_exec", {
      command:
        process.platform === "win32"
          ? `${JSON.stringify(process.execPath)} -e "setInterval(() => {}, 1000)"`
          : `sh -c '${JSON.stringify(process.execPath)} -e "setInterval(() => {}, 1000)" & wait'`,
      cwd: tmpDir,
      background: true
    });
    assert.equal(bg.structuredContent.status, "running");
    const killed = await engine.executeTool("turbo_job", { action: "kill", job_id: bg.structuredContent.jobId });
    assert.equal(killed.isError, false);

    // 6. collectMachineContext returns sanitized Turn-0 workspace snapshot
    const ctx = collectMachineContext({ cwd: tmpDir });
    assert.equal(ctx.cwd, tmpDir);
    assert.ok(ctx.hostname.length > 0);
  } finally {
    engine.shutdown();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("CLI bench --json emits structured Turbo benchmark metrics", () => {
  const res = spawnSync(process.execPath, ["bin/cli.mjs", "bench", "--json"], { encoding: "utf8" });
  assert.equal(res.status, 0, res.stderr);
  const parsed = JSON.parse(res.stdout);
  assert.equal(parsed.ok, true);
  assert.ok(parsed.benchmarks.singleReadSpeedup > 1);
  assert.ok(parsed.benchmarks.multiFile24Speedup > 1);
});

test("TurboEngine handles Windows CRLF edits, UTF-8 safe byte slicing, and standalone --allow-dir + default cwd jail", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "pcc-turbo-v09-"));
  const outsideFile = path.join(os.tmpdir(), `pcc-outside-v09-${Date.now()}.txt`);
  fs.writeFileSync(outsideFile, "outside-secret");

  const crlfFile = path.join(tmpDir, "win.txt");
  fs.writeFileSync(crlfFile, "alpha\r\nbeta\r\ngamma\r\n");

  const utf8File = path.join(tmpDir, "cjk.txt");
  fs.writeFileSync(utf8File, "你好世界🚀".repeat(500), "utf8");

  const policy = createPolicy({ allowDirs: [tmpDir], dlp: true });
  const engine = createTurboEngine({ policy });

  try {
    // 1. CRLF-smart edit: LF-only old_text/new_text succeeds on CRLF file and preserves \r\n
    const editRes = await engine.executeTool("turbo_edit", {
      edits: [{ path: crlfFile, old_text: "alpha\nbeta", new_text: "ALPHA\nBETA" }]
    });
    assert.equal(editRes.isError, false);
    assert.equal(fs.readFileSync(crlfFile, "utf8"), "ALPHA\r\nBETA\r\ngamma\r\n");

    // 2. UTF-8 safe byte slicing never exceeds max_total_bytes and never creates U+FFFD broken runes
    const readRes = await engine.executeTool("turbo_read_files", {
      paths: [utf8File],
      line_numbers: false,
      max_total_bytes: 1025
    });
    assert.equal(readRes.isError, false);
    const content = readRes.structuredContent.files[0].content;
    assert.ok(Buffer.byteLength(content, "utf8") <= 1025);
    assert.ok(!content.includes("\uFFFD"), "UTF-8 truncation produced replacement character U+FFFD");

    // 3. Standalone TurboEngine defense-in-depth blocks reading/writing outside --allow-dir
    const escapeRead = await engine.executeTool("read_file", { path: outsideFile });
    assert.equal(escapeRead.isError, true);
    assert.match(escapeRead.content[0].text, /blocked by local directory/i);

    // 4. Omitting cwd in turbo_exec defaults to allowDirs[0] instead of escaping to process.cwd()
    const cwdRes = await engine.executeTool("turbo_exec", {
      command: `${JSON.stringify(process.execPath)} -e "console.log(process.cwd())"`
    });
    assert.equal(cwdRes.isError, false);
    assert.equal(fs.realpathSync(cwdRes.structuredContent.stdout.trim()), fs.realpathSync(tmpDir));
  } finally {
    engine.shutdown();
    fs.rmSync(tmpDir, { recursive: true, force: true });
    try { fs.unlinkSync(outsideFile); } catch {}
  }
});

test("v1.6.0: turbo_file_transfer (inline + out-of-band SHA-256) and turbo_exec webhook callback", async () => {
  const http = await import("node:http");
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "pcc-v16-"));
  const sampleFile = path.join(tmpDir, "payload.bin");
  const uploadTargetFile = path.join(tmpDir, "uploaded.bin");
  fs.writeFileSync(sampleFile, Buffer.from("private-desktop-mcp-v1.6.0-binary-test"));

  const policy = createPolicy({ allowDirs: [tmpDir], dlp: true });
  const engine = createTurboEngine({ policy });
  engine.setPublicBaseUrl("https://node.example.ts.net:8443");

  let receivedHook = null;
  const hookServer = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      receivedHook = JSON.parse(Buffer.concat(chunks).toString("utf8"));
      res.writeHead(200);
      res.end("ok");
    });
  });
  await new Promise((r) => hookServer.listen(0, "127.0.0.1", r));
  const hookPort = hookServer.address().port;

  try {
    // 1. prepare_download inline + out_of_band
    const dlInline = await engine.executeTool("turbo_file_transfer", { action: "prepare_download", path: sampleFile });
    assert.equal(dlInline.isError, false);
    assert.equal(dlInline.structuredContent.mode, "inline");
    assert.equal(Buffer.from(dlInline.structuredContent.data, "base64").toString("utf8"), "private-desktop-mcp-v1.6.0-binary-test");
    assert.match(dlInline.structuredContent.sha256, /^[a-f0-9]{64}$/);

    const dlOob = await engine.executeTool("turbo_file_transfer", { action: "prepare_download", path: sampleFile, out_of_band: true });
    assert.equal(dlOob.isError, false);
    assert.equal(dlOob.structuredContent.mode, "out_of_band");
    assert.match(dlOob.structuredContent.downloadTarget.url, /^https:\/\/node\.example\.ts\.net:8443\/pcc\/files\/dl_[a-f0-9]{32}$/);
    const regRec = engine.getFileTransferRegistry().get(dlOob.structuredContent.downloadTarget.token);
    assert.equal(regRec.sha256, dlInline.structuredContent.sha256);

    // 2. prepare_upload + verify_upload
    const ulPrep = await engine.executeTool("turbo_file_transfer", { action: "prepare_upload", path: uploadTargetFile });
    assert.equal(ulPrep.isError, false);
    assert.equal(ulPrep.structuredContent.resultType, "upload_required");
    assert.match(ulPrep.structuredContent.uploadTarget.url, /\/pcc\/files\/ul_[a-f0-9]{32}$/);
    fs.writeFileSync(uploadTargetFile, Buffer.from("private-desktop-mcp-v1.6.0-binary-test"));
    const verify = await engine.executeTool("turbo_file_transfer", {
      action: "verify_upload", path: uploadTargetFile, expected_sha256: dlInline.structuredContent.sha256
    });
    assert.equal(verify.isError, false);
    assert.equal(verify.structuredContent.matched, true);

    // 3. turbo_exec with webhook_url triggers completion POST
    const execRes = await engine.executeTool("turbo_exec", {
      command: `${JSON.stringify(process.execPath)} -e "console.log('webhook-done')"`,
      background: true,
      webhook_url: `http://127.0.0.1:${hookPort}/done`
    });
    assert.equal(execRes.isError, false);
    for (let i = 0; i < 40 && !receivedHook; i++) await new Promise((r) => setTimeout(r, 50));
    assert.ok(receivedHook, "Expected webhook POST on job completion");
    assert.equal(receivedHook.event, "task.completed");
    assert.equal(receivedHook.exitCode, 0);
    assert.match(receivedHook.stdoutTail, /webhook-done/);
  } finally {
    engine.shutdown();
    await new Promise((r) => hookServer.close(r));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("v1.7.0: turbo_annotate is advertised as read-only and cleanly handles clear/status", async () => {
  const { isCallPermittedUnderReadOnlyLock } = await import("../core/mcp-hub.mjs");
  assert.equal(isCallPermittedUnderReadOnlyLock("turbo_annotate", { action: "show", items: [] }), true);
  assert.equal(isCallPermittedUnderReadOnlyLock("turbo_annotate", { action: "clear" }), true);

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "pcc-annotate-test-"));
  const engine = createTurboEngine({ allowedDirs: [tmpDir], defaultCwd: tmpDir, platform: process.platform });
  try {
    const advertised = engine.getAdvertisedTools();
    const annTool = advertised.find((t) => t.name === "turbo_annotate");
    assert.ok(annTool, "turbo_annotate should be advertised");
    assert.equal(annTool.annotations.readOnlyHint, true);

    const clearRes = await engine.executeTool("turbo_annotate", { action: "clear" });
    assert.equal(clearRes.isError, false);
    assert.equal(clearRes.structuredContent.ok, true);
    assert.equal(clearRes.structuredContent.activeCount, 0);
  } finally {
    engine.shutdown();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

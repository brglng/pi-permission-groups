import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { copyFileSync, existsSync, linkSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { connect, createServer as createSocketServer } from "node:net";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { setTimeout as delay } from "node:timers/promises";
import { createBashToolDefinition } from "@earendil-works/pi-coding-agent";
import * as runtime from "@brglng/sandbox-runtime";
const { createSandboxManager, NetworkConfigSchema } = runtime;
import { emptySessionRules, loadPolicy, PolicyConfigurationError, updateSessionRules } from "../extensions/policy.ts";
import { filesystemPaths, unaliasedPath } from "../extensions/sandbox-policy.ts";
import { authorizeSocksListener } from "../extensions/permission.ts";
import { buildSandboxFilesystem, buildSandboxNetwork, checkSandboxBackend, findSandboxPowerShell, matchesShellGrant, sandboxedBash, sandboxPowerShellCommand, sandboxNetworkFilter, shellGrantTarget, validatePolicySandboxBackend, linuxWorkloadEnvironment, wrapSandboxCommand, finishSandboxDiagnostics, drainSandboxDiagnostics, unavailableSandboxDiagnosticCapabilities, runWrapped } from "../extensions/sandbox-runtime.ts";
import { hasLiveSandbox, requireLiveSandbox } from "./live-sandbox.mjs";
import { runSandboxSearch } from "../extensions/sandbox-search.ts";

function fixture(t, groups, delegateDefaults = true) {
  const resolvedTmp = realpathSync(tmpdir());
  const tempBase = resolvedTmp === "/tmp" || resolvedTmp.startsWith("/tmp/") || resolvedTmp === "/private/tmp" || resolvedTmp.startsWith("/private/tmp/")
    ? homedir() : tmpdir();
  const root = realpathSync(mkdtempSync(join(tempBase, ".pi-permission-sandbox-")));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const cwd = join(root, "work");
  mkdirSync(cwd);
  const old = process.env.PI_CODING_AGENT_DIR;
  process.env.PI_CODING_AGENT_DIR = join(root, "agent");
  if (!groups && delegateDefaults) groups = { custom: {} };
  if (groups) {
    const configGroups = {};
    for (const [name, def] of Object.entries(groups)) {
      if (name === "custom") {
        const sandbox = def.sandbox;
        if (delegateDefaults) {
          const sandboxObj = sandbox ?? {};
          const hasRoot = Boolean(sandboxObj.filesystem && ("/" in sandboxObj.filesystem || "/**" in sandboxObj.filesystem));
          configGroups.custom = {
            tool: { "": "default.tool", ...def.tool },
            sandbox: {
              ...sandboxObj,
              filesystem: { "": "default.sandbox", ...(!hasRoot && { "/**": "allowRead" }), ...sandboxObj.filesystem },
              network: { "": "default.sandbox", ...sandboxObj.network },
              unixSockets: { "": "default.sandbox", ...sandboxObj.unixSockets },
              unauthenticatedSocksProxy: { "": "default.sandbox", ...sandboxObj.unauthenticatedSocksProxy },
            },
          };
        } else {
          configGroups.custom = {
            ...(def.tool ? { tool: def.tool } : {}),
            ...(sandbox !== undefined ? { sandbox } : {}),
          };
        }
      } else {
        configGroups[name] = {
          ...(def.tool ? { tool: def.tool } : {}),
          ...(def.sandbox !== undefined ? { sandbox: def.sandbox } : {}),
        };
      }
    }
    const config = join(process.env.PI_CODING_AGENT_DIR, "config");
    mkdirSync(config, { recursive: true });
    writeFileSync(join(config, "permission-groups.json"), JSON.stringify({ defaultGroup: "custom", groups: configGroups }));
  }
  try {
    const policy = loadPolicy(cwd, false);
    return { root, cwd, policy, rules: delegateDefaults ? policy.sandbox("bash", {}) : policy.defaultSandbox() };
  }
  finally {
    if (old === undefined) delete process.env.PI_CODING_AGENT_DIR;
    else process.env.PI_CODING_AGENT_DIR = old;
  }
}

test("wrapSandboxCommand keeps legacy, unsupported, and non-opted-in invocations on the ordinary wrapper", async () => {
  const signal = new AbortController().signal;
  const calls = [];
  const manager = {
    wrapWithSandbox(...args) { calls.push(args); return "legacy wrapper"; },
    get wrapWithSandboxDiagnostics() { assert.fail("Diagnostics are not enabled for this invocation"); },
  };
  const config = { filesystem: { denyRead: [], denyWrite: [], allowWrite: [] } };
  for (const [collect, platform, capability] of [[true, "darwin", false], [true, "linux", false], [true, "android", true], [false, "linux", true]]) {
    assert.deepEqual(await wrapSandboxCommand(manager, "printf fixture", "/bin/sh", config, signal, { collectDiagnostics: collect, platform, capability }),
      { command: "legacy wrapper" });
  }
  assert.deepEqual(calls, Array.from({ length: 4 }, () => ["printf fixture", "/bin/sh", config, signal]));
});

test("wrapSandboxCommand uses the macOS public diagnostics wrapper with unchanged configuration and rejects Linux stdio", async () => {
  const signal = new AbortController().signal;
  const config = { filesystem: { denyRead: [], denyWrite: [], allowWrite: [] } };
  let canceled = 0;
  const diagnostics = { availability: "enabled", async finish() { return []; }, cancel() { canceled++; } };
  const manager = {
    wrapWithSandbox() { assert.fail("expected the public diagnostics wrapper"); },
    async wrapWithSandboxDiagnostics(...args) {
      assert.equal(this, manager);
      assert.deepEqual(args, ["printf fixture", "/bin/sh", config, signal]);
      return { command: "diagnostic wrapper", diagnostics };
    },
  };
  const wrap = () => wrapSandboxCommand(manager, "printf fixture", "/bin/sh", config, signal, { collectDiagnostics: true, platform: "darwin", capability: true });
  assert.deepEqual(await wrap(), { command: "diagnostic wrapper", diagnostics });
  manager.wrapWithSandboxDiagnostics = async () => ({ command: "linux wrapper", diagnostics, linuxReport: { fd: 4 } });
  await assert.rejects(wrap, /invalid macOS diagnostics wrapper/);
  assert.equal(canceled, 1);
});

for (const filesystemOnly of [false, true]) {
  test(`wrapSandboxCommand validates the trusted Linux diagnostics contract (filesystem-only=${filesystemOnly})`, async () => {
    const filesystem = { denyRead: [], denyWrite: [], allowWrite: [] };
    const signal = new AbortController().signal;
    const input = "printf fixture";
    const args = [input, "/bin/sh", filesystemOnly ? filesystem : undefined, signal];
    let canceled = 0;
    const diagnostics = { availability: "enabled", async finish() { return []; }, cancel() { canceled++; } };
    const report = { fd: 4, helperFd: 5, attach() {}, writeHelper() {} };
    const plain = filesystemOnly ? "wrapWithFilesystemOnly" : "wrapWithSandbox";
    const withDiagnostics = `${plain}Diagnostics`;
    let response = { command: "sandbox wrapper", diagnostics, linuxReport: report };
    const manager = {
      [plain](...given) { assert.deepEqual(given, args); return "ordinary sandbox wrapper"; },
      async [withDiagnostics](...given) { assert.equal(this, manager); assert.deepEqual(given, args); return response; },
    };
    const wrap = (capability = true) => wrapSandboxCommand(manager, input, "/bin/sh", undefined, signal, {
      collectDiagnostics: true, platform: "linux", capability, linuxFilesystemOnly: filesystemOnly ? filesystem : undefined,
    });
    assert.deepEqual(await wrap(), response);
    const unavailable = { ...diagnostics, availability: "unavailable" };
    response = { command: "sandbox without reporting", diagnostics: unavailable };
    assert.deepEqual(await wrap(), response);
    manager[plain] = () => assert.fail("Malformed diagnostics must not retry through another wrapper");
    for (const bad of [
      { command: input, diagnostics, linuxReport: report },
      { command: "wrapper", diagnostics, linuxReport: undefined },
      { command: "wrapper", diagnostics, linuxReport: { ...report, fd: 3 } },
      { command: "wrapper", diagnostics, linuxReport: { ...report, helperFd: 4 } },
      { command: "wrapper", diagnostics, linuxReport: { ...report, attach: false } },
      { command: "wrapper", diagnostics, linuxReport: { ...report, writeHelper: false } },
      { command: "wrapper", diagnostics: unavailable, linuxReport: report },
      { command: "wrapper", diagnostics: { ...diagnostics, finish: null }, linuxReport: report },
    ]) {
      response = bad;
      await assert.rejects(wrap(), /invalid Linux diagnostics wrapper/);
    }
    assert.equal(canceled, 8);
    manager[plain] = (...given) => { assert.deepEqual(given, args); return "ordinary sandbox wrapper"; };
    assert.deepEqual(await wrap(false), { command: "ordinary sandbox wrapper" });
    delete manager[withDiagnostics];
    assert.deepEqual(await wrap(), { command: "ordinary sandbox wrapper" });
  });
}

test("finishSandboxDiagnostics accepts bounded macOS kernel records only and is abort-safe", async () => {
  const controller = new AbortController();
  const caps = { filesystem: "exact", unixSockets: "exact", unauthenticatedSocksProxy: "exact" };
  const complete = (records) => ({ availability: "enabled", capabilities: caps, async finish() { return records; }, cancel() {} });
  const record = { resource: "filesystem", access: "read", path: "/tmp/fixture", quality: "kernel-denial" };
  assert.deepEqual(await finishSandboxDiagnostics(complete([
    record, record, null, { ...record, access: "exec" }, { ...record, path: "relative" }, { ...record, path: "/bad\npath" },
    { ...record, path: `/${"a".repeat(4096)}` }, { ...record, access: "write", quality: "possible-blocked-write" },
    ...Array.from({ length: 64 }, (_, i) => ({ ...record, access: "write", path: `/tmp/file${i}` })),
  ]), controller.signal, "kernel-denial"), {
    diagnostics: [record, ...Array.from({ length: 7 }, (_, i) => ({ resource: "filesystem", path: `/tmp/file${i}`, access: "write", quality: "kernel-denial" }))],
    capabilities: caps,
  });
  assert.deepEqual(await finishSandboxDiagnostics(complete({ not: "an array" }), controller.signal, "kernel-denial"), { diagnostics: [], capabilities: caps });
  assert.deepEqual(await finishSandboxDiagnostics({ availability: "enabled", async finish() { throw new Error("fixture"); } }, controller.signal, "kernel-denial"), { diagnostics: [], capabilities: unavailableSandboxDiagnosticCapabilities });
  assert.deepEqual(await finishSandboxDiagnostics({ availability: "unavailable", finish() { assert.fail(); } }, controller.signal, "kernel-denial"), { diagnostics: [], capabilities: unavailableSandboxDiagnosticCapabilities });
  const waiting = finishSandboxDiagnostics({ availability: "enabled", capabilities: caps, finish: () => new Promise(() => {}) }, controller.signal, "kernel-denial");
  controller.abort();
  assert.deepEqual(await waiting, { diagnostics: [], capabilities: caps });
});

test("finishSandboxDiagnostics accepts only bounded Linux possible blocked writes", async () => {
  const signal = new AbortController().signal;
  const caps = { filesystem: "fuzzy", unixSockets: "fuzzy", unauthenticatedSocksProxy: "exact" };
  const record = { resource: "filesystem", path: "/tmp/hint", access: "write", quality: "possible-blocked-write" };
  const diagnostics = { availability: "enabled", capabilities: caps, async finish() {
    return [record, record, { ...record, quality: "kernel-denial" }, { ...record, access: "read" },
      { ...record, path: "relative" }, { ...record, path: "/bad\u001bpath" }, { ...record, path: `/${"é".repeat(2048)}` }];
  }, cancel() {} };
  assert.deepEqual(await finishSandboxDiagnostics(diagnostics, signal, "possible-blocked-write"), { diagnostics: [record], capabilities: caps });
});

test("finishSandboxDiagnostics validates unixSockets and unauthenticatedSocksProxy diagnostics across exact and fuzzy tiers", async () => {
  const signal = new AbortController().signal;
  const caps = { filesystem: "exact", unixSockets: "exact", unauthenticatedSocksProxy: "exact" };
  const diagnostics = {
    availability: "enabled",
    capabilities: caps,
    async finish() {
      return [
        { resource: "unixSockets", path: "/tmp/agent.sock", access: "connect", quality: "kernel-denial" },
        { resource: "unixSockets", path: "/tmp/agent.sock", access: "connect", quality: "kernel-denial" },
        { resource: "unixSockets", path: "/tmp/bind.sock", access: "bind", quality: "kernel-denial" },
        { resource: "unixSockets", path: "relative.sock", access: "connect", quality: "kernel-denial" },
        { resource: "unixSockets", path: "/bad\n.sock", access: "connect", quality: "kernel-denial" },
        { resource: "unixSockets", quality: "possible-blocked-unix-socket" },
        { resource: "unixSockets", quality: "possible-blocked-unix-socket" },
        { resource: "unauthenticatedSocksProxy", endpoint: "127.0.0.1:41234", quality: "proxy-denial", destinationHost: "example.com", destinationPort: 443 },
        { resource: "unauthenticatedSocksProxy", endpoint: "127.0.0.1:41234", quality: "proxy-denial", destinationHost: "example.com", destinationPort: 443 },
        { resource: "unauthenticatedSocksProxy", endpoint: "0.0.0.0:1080", quality: "proxy-denial" },
        { resource: "unauthenticatedSocksProxy", endpoint: "127.0.0.1:99999", quality: "proxy-denial" },
        { resource: "unauthenticatedSocksProxy", quality: "possible-blocked-unauthenticated-socks" },
      ];
    },
    cancel() {},
  };
  assert.deepEqual(await finishSandboxDiagnostics(diagnostics, signal, "kernel-denial"), {
    diagnostics: [
      { resource: "unixSockets", path: "/tmp/agent.sock", access: "connect", quality: "kernel-denial" },
      { resource: "unixSockets", path: "/tmp/bind.sock", access: "bind", quality: "kernel-denial" },
      { resource: "unixSockets", quality: "possible-blocked-unix-socket" },
      { resource: "unauthenticatedSocksProxy", endpoint: "127.0.0.1:41234", quality: "proxy-denial", destinationHost: "example.com", destinationPort: 443 },
      { resource: "unauthenticatedSocksProxy", quality: "possible-blocked-unauthenticated-socks" },
    ],
    capabilities: caps,
  });
  // Missing capabilities gracefully fall back to 'none'.
  assert.deepEqual((await finishSandboxDiagnostics({ availability: "enabled", async finish() { return []; }, cancel() {} }, signal, "kernel-denial")).capabilities,
    unavailableSandboxDiagnosticCapabilities);
});

test("buildSandboxNetwork validates platform-specific unixSocketGrants and fail-closed deny rules", (t) => {
  const { cwd, rules: askPolicy } = fixture(t, { custom: { sandbox: { unixSockets: { "": "ask" } } } }, false);
  const customSock = join(cwd, "custom.sock");
  const blockedSock = join(cwd, "blocked.sock");
  const darwinNet = buildSandboxNetwork(askPolicy, "darwin", undefined, [{ kind: "literal", path: customSock }]);
  assert.ok(darwinNet.allowUnixSocketPaths?.includes(customSock));
  assert.throws(() => buildSandboxNetwork(askPolicy, "darwin", undefined, [{ kind: "all" }]), /Wildcard Unix socket grants are not supported on macOS/);
  assert.throws(() => buildSandboxNetwork(askPolicy, "linux", undefined, [{ kind: "literal", path: customSock }]), /only supported on macOS/);

  const linuxNet = buildSandboxNetwork(askPolicy, "linux", undefined, [{ kind: "all" }]);
  assert.equal(linuxNet.allowAllUnixSockets, true);

  const { rules: deniedLiteralPolicy } = fixture(t, { custom: { sandbox: { unixSockets: { [blockedSock]: "deny", "": "ask" } } } }, false);
  assert.throws(() => buildSandboxNetwork(deniedLiteralPolicy, "darwin", undefined, [{ kind: "literal", path: blockedSock }]), /denied Unix socket grant/);
  assert.throws(() => buildSandboxNetwork(deniedLiteralPolicy, "linux", undefined, [{ kind: "all" }]), /cannot grant allowAllUnixSockets/);
});

test("finishSandboxDiagnostics prioritizes Linux file hints without dropping device and process hints that fit", async () => {
  const signal = new AbortController().signal;
  const hint = (path) => ({ resource: "filesystem", path, access: "write", quality: "possible-blocked-write" });
  const startup = [hint("/dev/tty"), ...Array.from({ length: 10 }, (_, i) => hint(`/proc/self/task/${i + 1}/comm`))];
  const files = [hint("/tmp/example/powershell-cache/powershell"), hint("/tmp/example/read-only/pwsh-blocked.txt")];
  const finish = async (records) => (await finishSandboxDiagnostics({ availability: "enabled", async finish() { return records; }, cancel() {} },
    signal, "possible-blocked-write")).diagnostics;
  assert.deepEqual(await finish([...startup, ...files]), [...files, ...startup.slice(0, 6)]);
  assert.deepEqual(await finish(startup), startup.slice(0, 8));
  assert.deepEqual(await finish([hint(`/${"a".repeat(4095)}`), ...files]), [hint(`/${"a".repeat(4095)}`)]);
});

test("drainSandboxDiagnostics starts at process close without delaying the stock Bash result or racing cleanup", async (t) => {
  const { cwd } = fixture(t);
  const steps = [];
  const signal = new AbortController().signal;
  let resolveRecords;
  const pending = new Promise((resolve) => { resolveRecords = resolve; });
  const caps = { filesystem: "exact", unixSockets: "exact", unauthenticatedSocksProxy: "exact" };
  const diagnostics = { availability: "enabled", capabilities: caps, finish() { steps.push("drain"); return pending; } };
  let report;
  const bash = createBashToolDefinition(cwd, { operations: {
    async exec() {
      steps.push("close");
      report = drainSandboxDiagnostics(diagnostics, signal, async () => { steps.push("cleanup"); }, "kernel-denial");
      return { exitCode: 9 };
    },
  } });
  const result = await bash.execute("fixture", { command: "printf fixture" }, signal, undefined, { cwd, sessionManager: { getSessionId: () => "fixture", getSessionFile: () => undefined } });
  assert.equal(result.structuredContent.exit_code, 9);
  assert.equal(typeof result.structuredContent.wall_time_seconds, "number");
  assert.deepEqual(steps, ["close", "drain"]);
  const observation = { resource: "filesystem", path: "/tmp/fixture", access: "read", quality: "kernel-denial" };
  resolveRecords([observation]);
  assert.deepEqual(await report, { diagnostics: [observation], capabilities: caps });
  assert.deepEqual(steps, ["close", "drain", "cleanup"]);
});

test("runWrapped preserves stock Bash redirection, signal and cancellation outcomes", { skip: process.platform === "win32", timeout: 5000 }, async (t) => {
  const { cwd } = fixture(t);
  const run = async (command, signal, onOutput) => {
    const stock = createBashToolDefinition(cwd, { exposeSessionEnvironment: false, operations: { exec(command, cwd, { onData, signal }) {
      return runWrapped("/bin/sh", command, cwd, undefined, (data) => { onData(data); onOutput?.(); }, onData, signal);
    } } });
    return stock.execute("fixture", { command }, signal, undefined, { cwd });
  };
  const redirected = await run("printf 'in file\n' > redirected.txt; printf 'merged\n' >&2; printf 'out\n'", t.signal);
  assert.equal(readFileSync(join(cwd, "redirected.txt"), "utf8"), "in file\n");
  assert.equal(redirected.content.length, 1);
  assert.match(redirected.content[0].text, /merged/);
  assert.match(redirected.content[0].text, /out/);
  assert.doesNotMatch(redirected.content[0].text, /in file/);

  const silent = await run(":", t.signal);
  assert.equal(silent.structuredContent.exit_code, 0);
  assert.equal(silent.content.length, 1);

  const nonzero = await run("printf 'Sandbox executor failed: unverified.txt' >&2; exit 9", t.signal);
  assert.deepEqual(nonzero.content, [{ type: "text", text: "Sandbox executor failed: unverified.txt\n\nCommand exited with code 9" }]);
  assert.equal(nonzero.structuredContent.exit_code, 9);
  assert.equal(nonzero.isError, true);
  await assert.rejects(run('kill -TERM "$$"', t.signal), /Command terminated without an exit code/);

  const controller = new AbortController();
  await assert.rejects(run("printf 'partial\n'; sleep 60", AbortSignal.any([t.signal, controller.signal]),
    () => controller.abort()), /partial[\s\S]*Command aborted/);
});

test("runSandboxSearch preserves formatted matches without extra process output", { skip: process.platform === "win32" }, async (t) => {
  const { cwd } = fixture(t);
  const rgRecord = (path, text) => JSON.stringify({ type: "match", data: { path: { text: path }, line_number: 1, lines: { text } } });
  for (const [tool, stdout, code, expected] of [
    ["grep", `${rgRecord("private.txt", "filtered secret")}\n${rgRecord("public.txt", "first")}\n${rgRecord("more.txt", "unreturned")}\n`, 2, "public.txt:1: first"],
    ["find", "private.txt\0public.txt\0more.txt\0", 0, "public.txt"],
    ["grep", "", 1, "No matches found"],
    ["find", "private.txt\0", 3, undefined],
    ["find", "private.txt\0", null, undefined],
  ]) {
    const processDiagnostics = {};
    const script = `const { writeSync } = require('node:fs'); writeSync(1, ${JSON.stringify(stdout)}); writeSync(2, 'private stderr path\\n'); ${code === null ? "process.kill(process.pid, 'SIGTERM')" : `process.exitCode = ${code}`};`;
    const command = [process.execPath, "-e", script].map((arg) => `'${arg.replaceAll("'", "'\\''")}'`).join(" ");
    const stderr = [];
    const operations = { exec(_command, cwd, { onData }) {
      return runWrapped("/bin/sh", `exec ${command}`, cwd, undefined, onData, (data) => stderr.push(data), t.signal,
        undefined, undefined, undefined, undefined, processDiagnostics);
    } };
    const result = runSandboxSearch(tool, { pattern: "fixture", limit: 1 }, cwd, cwd, operations, t.signal,
      (path) => !path.endsWith("/private.txt"), processDiagnostics);
    if (expected === undefined) {
      const status = code === null ? "no exit code, signal SIGTERM" : "exit 3";
      await assert.rejects(result, { message: `Confined find failed (${status}). Check that fd is installed and the search path is accessible.` });
    } else {
      assert.deepEqual((await result).content.map(({ text }) => text), [
        `${expected}${code === 1 ? "" : "\n\n[Result limit reached (1).]"}`,
      ]);
    }
    assert.equal(Buffer.concat(stderr).toString(), "private stderr path\n");
  }
  const spawnError = Object.assign(new Error("spawn failed"), { code: "EACCES" });
  await assert.rejects(runSandboxSearch("grep", { pattern: "fixture" }, cwd, cwd, { async exec() { throw spawnError; } },
    t.signal, () => true, {}), (error) => error === spawnError);
});

test("runWrapped completes stdout and stderr before retained diagnostic pipes are drained", {
  skip: process.platform === "win32", timeout: 3000,
}, async (t) => {
  const { cwd } = fixture(t);
  const script = join(cwd, "hold-report.cjs");
  writeFileSync(script, `
    const { readFileSync, writeSync } = require('node:fs');
    const { spawn } = require('node:child_process');
    readFileSync(3);
    // A benign helper keeps both extra descriptors open after the workload exits.
    const helper = spawn(process.execPath, ['-e', 'process.stdin.resume(); process.stdin.on("end", () => process.exit()); setTimeout(() => process.exit(), 5000)'], {
      detached: true, stdio: [4, 'ignore', 5],
    });
    helper.unref();
    writeSync(4, 'partial');
    process.stdout.write('stdout');
    process.stderr.write('stderr');
    process.exitCode = 9;
  `);
  const command = [process.execPath, script].map((arg) => `'${arg.replaceAll("'", "'\\''")}'`).join(" ");
  const output = { stdout: "", stderr: "" };
  let reportStream, helperStream, pendingRecords, resolvePartial;
  const partialReceived = new Promise((resolve) => { resolvePartial = resolve; });
  let partial = "";
  const status = {};
  t.after(() => { reportStream?.destroy(); helperStream?.destroy(); });
  const result = await runWrapped("/bin/sh", `exec ${command}`, cwd, undefined,
    (data) => { output.stdout += data; }, (data) => { output.stderr += data; }, t.signal,
    undefined, undefined, Buffer.from("environment"), {
      report: { fd: 4, helperFd: 5, attach(stream) {
        reportStream = stream;
        stream.on("data", (data) => {
          partial += data;
          if (partial.length >= "partial".length) resolvePartial(partial);
        });
        pendingRecords = new Promise((resolve) => stream.once("end", () => resolve([])));
      }, writeHelper(stream) { helperStream = stream; stream.end("helper"); } },
      discard() {},
    }, status);
  assert.equal(result.exitCode, 9);
  assert.deepEqual(output, { stdout: "stdout", stderr: "stderr" });
  assert.deepEqual(status, { spawned: true, exitCode: 9, signal: null });
  assert.equal(reportStream.readableEnded, false);
  assert.equal(result.diagnosticPipes.complete(), false);
  assert.equal(await partialReceived, "partial");
  const diagnostic = { availability: "enabled", finish: () => pendingRecords, cancel() {} };
  const partialReport = { ...diagnostic, finish: async () => [
    { path: "/partial", access: "write", quality: "possible-blocked-write" },
  ] };
  assert.deepEqual((await finishSandboxDiagnostics(partialReport, t.signal, "possible-blocked-write", result.diagnosticPipes.complete)).diagnostics, []);
  const records = await drainSandboxDiagnostics(diagnostic, t.signal, async () => {
    result.diagnosticPipes.close();
  }, "possible-blocked-write", result.diagnosticPipes.complete);
  assert.deepEqual(records.diagnostics, []);
  assert.equal(reportStream.destroyed, true);
  assert.equal(helperStream.destroyed, true);
});

test("runWrapped rejects an interrupted FD 3 transfer after the child has exited", {
  skip: process.platform === "win32", timeout: 3000,
}, async (t) => {
  const { cwd } = fixture(t);
  const script = join(cwd, "hold-workload.cjs");
  writeFileSync(script, `
    const { spawn } = require('node:child_process');
    // Keep the local pipe open without reading, so a large write cannot finish.
    const holder = spawn(process.execPath, ['-e', 'setTimeout(() => {}, 5000)'], {
      detached: true, stdio: [3, 'ignore', 'ignore'],
    });
    holder.unref();
    process.stdout.write(String(holder.pid));
    process.stderr.write('exiting');
  `);
  const command = [process.execPath, script].map((arg) => `'${arg.replaceAll("'", "'\\''")}'`).join(" ");
  let stdout = "", stderr = "", endReport;
  const reportEnded = new Promise((resolve) => { endReport = resolve; });
  let discarded = false;
  let holderPid;
  t.after(() => { if (holderPid) process.kill(holderPid); });
  const result = runWrapped("/bin/sh", `exec ${command}`, cwd, undefined,
    (data) => { stdout += data; }, (data) => { stderr += data; }, t.signal,
    undefined, undefined, Buffer.alloc(4 * 1024 * 1024), {
      report: { fd: 4, helperFd: 5, attach(stream) { stream.once("end", endReport); stream.resume(); },
        writeHelper(stream) { stream.end(); } },
      discard() { discarded = true; },
    });
  const settled = result.then(() => "settled", () => "settled");
  // Only the primary child holds FD 4, so its EOF precedes the deliberate interruption of FD 3.
  await reportEnded;
  const state = await Promise.race([settled, delay(50, "pending")]);
  holderPid = Number(stdout);
  assert.ok(holderPid > 0);
  assert.equal(stderr, "exiting");
  assert.equal(state, "pending");
  process.kill(holderPid);
  holderPid = undefined;
  await assert.rejects(result, /private Linux workload transfer failed/);
  assert.equal(discarded, true);
});

test("wrapSandboxCommand follows the installed runtime's public diagnostics contract", { skip: process.platform !== "darwin" }, async () => {
  const manager = createSandboxManager();
  const controller = new AbortController();
  let diagnostics;
  try {
    const input = "printf fixture";
    const wrapped = await wrapSandboxCommand(manager, input, "/bin/sh", {
      filesystem: { denyRead: [], denyWrite: [], allowWrite: [] },
    }, controller.signal, { collectDiagnostics: true, platform: process.platform });
    diagnostics = wrapped.diagnostics;
    assert.notEqual(wrapped.command, input);
    if (runtime.supportsInvocationFilesystemDiagnostics === true) {
      assert.ok(["enabled", "unavailable"].includes(diagnostics?.availability));
      assert.equal(typeof diagnostics?.finish, "function");
      assert.equal(typeof diagnostics?.cancel, "function");
      assert.deepEqual((await finishSandboxDiagnostics(diagnostics, controller.signal, "kernel-denial")).diagnostics, []);
    } else assert.equal(diagnostics, undefined);
  } finally {
    diagnostics?.cancel();
    controller.abort();
    await manager.reset();
  }
});

test("sandboxPowerShellCommand quotes the absolute executable and preserves PowerShell text as UTF-16LE argv", { skip: process.platform === "win32" }, (t) => {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "pi-pwsh-argv-")));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const bin = join(root, "Power Shell's bin $name");
  mkdirSync(bin);
  const executable = join(bin, "pwsh-real");
  writeFileSync(executable, '#!/bin/sh\nprintf "%s\\n" "$@"\n');
  symlinkSync(executable, join(bin, "pwsh"));
  assert.equal(findSandboxPowerShell("darwin", bin), undefined, "reject a non-executable regular file");
  rmSync(executable);
  writeFileSync(executable, '#!/bin/sh\nprintf "%s\\n" "$@"\n', { mode: 0o755 });
  assert.equal(findSandboxPowerShell("darwin", bin), executable);
  assert.equal(findSandboxPowerShell("linux", bin), executable);
  assert.equal(findSandboxPowerShell("linux", ".:relative"), undefined);
  assert.equal(findSandboxPowerShell("win32", bin), undefined);
  assert.throws(() => sandboxPowerShellCommand("pwsh", "Write-Output 42"), /absolute PowerShell executable/);

  const command = "[int]$n = 42\r\nWrite-Output \"Grüße $n\"; Write-Output 'single ` $(literal) 🧪'";
  const serialized = sandboxPowerShellCommand(executable, command);
  assert.ok(!serialized.includes(command));
  const result = spawnSync("/bin/sh", ["-c", serialized], { encoding: "utf8" });
  assert.equal(result.status, 0, result.stderr);
  const args = result.stdout.trimEnd().split("\n");
  assert.deepEqual(args.slice(0, -1), ["-NoProfile", "-NonInteractive", "-EncodedCommand"]);
  assert.equal(Buffer.from(args.at(-1), "base64").toString("utf16le"),
    `try { [Console]::OutputEncoding=[System.Text.Encoding]::UTF8 } catch {}\n${command}`);
});

test("buildSandboxFilesystem protects present and absent credential paths inside writable projects", (t) => {
  const { cwd, rules } = fixture(t);
  writeFileSync(join(cwd, ".env"), "synthetic secret");
  for (const platform of ["linux", "darwin", "android"]) {
    const filesystem = buildSandboxFilesystem(rules, cwd, [], platform);
    assert.ok(filesystem.allowRead.includes(cwd));
    for (const path of filesystemPaths(cwd, "/tmp")) assert.ok(!filesystem.allowWrite.includes(path));
    assert.deepEqual(
      [...filesystem.allowWrite].sort(),
      [cwd],
    );
    for (const paths of Object.values(filesystem)) assert.ok(!paths.includes("/"));
    for (const path of [".npm/_logs", ".claude/debug"]) {
      assert.ok(filesystem.denyWrite.includes(join(homedir(), path)));
    }
    const present = join(cwd, ".env");
    const absent = join(cwd, ".netrc");
    assert.equal(existsSync(absent), false);
    for (const path of [present, absent]) {
      assert.ok(filesystem.denyRead.includes(path));
      assert.ok(filesystem.denyWrite.includes(path));
      assert.ok(!filesystem.allowRead.includes(path));
    }
  }
});

test("buildSandboxFilesystem compiles custom macOS root read grants with read restrictions", (t) => {
  // The host parser only accepts rich deny globs on macOS. The literal
  // case still exercises macOS compilation on every supported test host.
  const restrictions = process.platform === "darwin" ? ["private", "private/*.txt"] : ["private"];
  for (const restriction of restrictions) {
    const { cwd, rules } = fixture(t, { custom: { sandbox: { filesystem: { "/**": "allow", [restriction]: "deny" } } } });
    const compiled = buildSandboxFilesystem(rules, cwd, [], "darwin");
    assert.ok(compiled.allowRead.includes("/"));
    assert.ok(compiled.allowWrite.includes("/"));
    assert.ok(compiled.denyRead.includes(join(cwd, restriction)));
  }
});

test("buildSandboxFilesystem keeps descendant and equivalent symlink denies in compiled rules", (t) => {
  const { cwd, rules } = fixture(t, { custom: { sandbox: { filesystem: {
    "longer-spelling-of-docs": "allow", "docs/review": "deny", "docs/notes": "allow", "mirror": "deny",
  } } } });
  const docs = join(cwd, "docs");
  mkdirSync(docs);
  const notes = join(docs, "notes");
  writeFileSync(notes, "fixture");
  symlinkSync(docs, join(cwd, "longer-spelling-of-docs"), "dir");
  symlinkSync(notes, join(cwd, "mirror"));
  const filesystem = buildSandboxFilesystem(rules, cwd, [], "linux");
  assert.ok(filesystem.allowWrite.includes(docs));
  for (const path of [join(docs, "review"), notes]) {
    assert.ok(filesystem.denyRead.includes(path));
    assert.ok(filesystem.denyWrite.includes(path));
    assert.ok(!filesystem.allowWrite.includes(path));
  }
});

test("buildSandboxFilesystem compiles overlapping subtrees and enforces exact scoped grants", (t) => {
  const { root, cwd, rules } = fixture(t, { custom: { sandbox: { filesystem: { "./restricted": "ask", "./restricted/child": "allow" } } } });
  const overlapping = buildSandboxFilesystem(rules, cwd, [], "linux");
  assert.ok(overlapping.denyRead.includes(join(cwd, "restricted")));
  assert.ok(overlapping.allowRead.includes(join(cwd, "restricted", "child")));
  assert.ok(overlapping.allowWrite.includes(join(cwd, "restricted", "child")));
  const normal = fixture(t, { custom: { sandbox: { filesystem: { "approved.txt": "ask" } } } });
  const file = join(normal.cwd, "approved.txt");
  writeFileSync(file, "fixture");
  const grant = { ...shellGrantTarget(normal.cwd, file, "read"), selection: normal.rules.selection, command: "cat approved" };
  assert.equal(matchesShellGrant(grant, normal.rules.selection, "cat approved"), true);
  assert.equal(matchesShellGrant(grant, normal.rules.selection, "cat approved\n"), false);
  assert.equal(matchesShellGrant(grant, "other selection", "cat approved"), false);
  assert.equal(matchesShellGrant({ ...grant, command: undefined }, normal.rules.selection, "another command"), true);
  const compiled = buildSandboxFilesystem(normal.rules, normal.cwd, [grant], "linux");
  assert.ok(compiled.allowRead.includes(file));
  assert.ok(!compiled.allowWrite.includes(file));
  assert.ok(compiled.denyWrite.includes(file));
  assert.ok(!compiled.allowRead.includes(root));
  const explicitDeny = join(normal.cwd, ".env");
  const denied = buildSandboxFilesystem(normal.rules, normal.cwd, [{ path: explicitDeny, kind: "write", directory: false }], "linux");
  assert.deepEqual(denied, buildSandboxFilesystem(normal.rules, normal.cwd, [], "linux"));
  assert.ok(denied.denyRead.includes(explicitDeny));
  assert.ok(denied.denyWrite.includes(explicitDeny));
  assert.ok(!denied.allowWrite.includes(explicitDeny));
  rmSync(file);
  symlinkSync(normal.cwd, file);
  assert.throws(() => buildSandboxFilesystem(normal.rules, normal.cwd, [grant], "darwin"), /approved target changed/);
});

test("buildSandboxFilesystem compiles an approval even when a restricted path alias exists", (t) => {
  const { cwd, rules } = fixture(t, { custom: { sandbox: { filesystem: { "alias/review.txt": "ask" } } } });
  const directory = join(cwd, "documents");
  const alias = join(cwd, "alias");
  mkdirSync(directory);
  symlinkSync(directory, alias, "dir");
  const path = join(directory, "review.txt");
  writeFileSync(path, "fixture");
  const grant = shellGrantTarget(cwd, join(alias, "review.txt"), "read");
  assert.equal(grant.path, path);
  const baseline = buildSandboxFilesystem(rules, cwd, [], "darwin");
  assert.ok(baseline.denyRead.includes(path));
  assert.ok(baseline.denyRead.includes(join(alias, "review.txt")));
  const compiled = buildSandboxFilesystem(rules, cwd, [grant], "darwin");
  assert.ok(compiled.allowRead.includes(path));
  assert.ok(compiled.denyRead.includes(join(alias, "review.txt")));
});

test("buildSandboxFilesystem compiles absent writable roots across backends", (t) => {
  const { root, cwd, rules } = fixture(t, { custom: { sandbox: { filesystem: { "nested/output": "allow" } } } });
  const nested = join(cwd, "nested", "output");
  assert.equal(existsSync(nested), false);
  for (const platform of ["linux", "android"]) {
    const compiled = buildSandboxFilesystem(rules, cwd, [], platform);
    assert.ok(compiled.allowWrite.includes(cwd));
    assert.ok(compiled.allowWrite.includes(nested));
  }
  const outsideFixture = fixture(t, { custom: { sandbox: { filesystem: { [join(root, "new-output")]: "allow" } } } });
  const outside = join(root, "new-output");
  for (const platform of ["linux", "android", "darwin"]) {
    assert.ok(buildSandboxFilesystem(outsideFixture.rules, outsideFixture.cwd, [], platform).allowWrite.includes(outside));
  }
});

test("buildSandboxFilesystem keeps a read grant read-only inside a writable tree", (t) => {
  const { cwd, rules } = fixture(t, { custom: { sandbox: { filesystem: { "./review.txt": "ask" } } } });
  const path = join(cwd, "review.txt");
  writeFileSync(path, "fixture");
  for (const platform of ["linux", "darwin"]) {
    const compiled = buildSandboxFilesystem(rules, cwd, [shellGrantTarget(cwd, path, "read")], platform);
    assert.ok(compiled.allowWrite.includes(cwd));
    assert.ok(compiled.allowRead.includes(path));
    assert.ok(compiled.denyWrite.includes(path));
    assert.ok(!compiled.denyRead.includes(path));
  }
});

test("buildSandboxFilesystem preserves explicit allowRead and compiles custom roots", (t) => {
  const { root, cwd, rules } = fixture(t, { custom: { sandbox: { filesystem: { "docs": "allowRead" } } } });
  const docs = join(cwd, "docs");
  mkdirSync(docs);
  const outside = join(root, "outside.txt");
  writeFileSync(outside, "fixture");
  for (const platform of ["linux", "darwin"]) {
    const compiled = buildSandboxFilesystem(rules, cwd, [shellGrantTarget(cwd, outside, "write")], platform);
    assert.ok(compiled.allowWrite.includes(cwd));
    assert.ok(compiled.allowRead.includes(docs));
    assert.ok(compiled.allowWrite.includes(docs));
    assert.ok(!compiled.denyRead.includes(docs));
    assert.ok(!compiled.denyWrite.includes(docs));
    assert.ok(compiled.allowRead.includes(outside));
    assert.ok(compiled.allowWrite.includes(outside));
    const readonly = fixture(t, { custom: { sandbox: { filesystem: { "docs": "allowRead", "docs/output": "allow" } } } }, false);
    const compiledReadonly = buildSandboxFilesystem(readonly.rules, readonly.cwd, [], platform);
    assert.ok(compiledReadonly.allowRead.includes(join(readonly.cwd, "docs")));
    assert.ok(compiledReadonly.denyWrite.includes(join(readonly.cwd, "docs")));
    assert.ok(!compiledReadonly.allowWrite.includes(join(readonly.cwd, "docs")));
    assert.ok(compiledReadonly.allowWrite.includes(join(readonly.cwd, "docs", "output")));
    const readonlyRoot = fixture(t, { custom: { sandbox: { filesystem: { "/**": "allowRead" } } } });
    const baseline = buildSandboxFilesystem(readonlyRoot.rules, readonlyRoot.cwd, [], platform);
    assert.ok(baseline.allowWrite.includes(readonlyRoot.cwd));
    assert.ok(buildSandboxFilesystem(readonly.rules, readonly.cwd, [], platform, false, [join(readonly.cwd, "docs")]).denyWrite.includes(join(readonly.cwd, "docs")));
  }
});

test("sandboxNetworkFilter reviews unmatched valid hosts, honors explicit allow, ask and deny, and stops on abort", async (t) => {
  const { rules } = fixture(t, { custom: { sandbox: { network: {
    "*.example.test": "allow", "denied.example.test": "deny", "ask.example.test": "ask",
    "declined.test": "ask", "late.test": "ask",
  } } } });
  const controller = new AbortController();
  const asked = [];
  const filter = sandboxNetworkFilter(rules, async (host) => {
    asked.push(host);
    if (host === "late.test") controller.abort();
    return host !== "declined.test";
  }, controller.signal);
  for (const [host, expected] of [["api.example.test", true], ["unknown.test", true], ["denied.example.test", false],
    ["https://example.test", false], ["ask.example.test", true], ["declined.test", false], ["late.test", false], ["api.example.test", false]]) {
    assert.equal(await filter({ host }), expected, host);
  }
  assert.deepEqual(asked, ["unknown.test", "ask.example.test", "declined.test", "late.test"]);
});

test("sandboxedBash fails closed on unsupported or degraded backends and cancelled sessions", async (t) => {
  const { cwd, rules } = fixture(t);
  const signal = new AbortController();
  const unexpected = () => assert.fail("unconfined command ran");
  for (const flags of [{ filesystem: true, network: true }, { filesystem: true, network: false }, { filesystem: false, network: true }]) {
    const unsupported = sandboxedBash(rules, [], unexpected, signal.signal, "/bin/bash", "win32", flags);
    await assert.rejects(unsupported.exec("echo not-run", cwd, { onData: unexpected }), /OS sandbox unavailable/);
  }
  assert.throws(() => checkSandboxBackend("linux", { checkDependencies: () => ({ errors: [], warnings: ["missing seccomp"] }) }), /missing seccomp/);
  signal.abort();
  const cancelled = sandboxedBash(rules, [], unexpected, signal.signal);
  await assert.rejects(cancelled.exec("echo not-run", cwd, { onData: unexpected }), /aborted/);
});

test("sandboxedBash checks macOS executor ownership and modes without probing sandbox-exec", { skip: process.platform !== "darwin" }, () => {
  const runtime = new URL("../extensions/sandbox-runtime.ts", import.meta.url);
  const source = `import assert from 'node:assert/strict';
    import childProcess from 'node:child_process';
    import fs from 'node:fs';
    import { syncBuiltinESMExports } from 'node:module';
    import { checkSandboxPrerequisites, sandboxedBash } from ${JSON.stringify(runtime.href)};
    childProcess.spawnSync = () => assert.fail('unexpected executor probe');
    childProcess.spawn = () => assert.fail('unexpected workload launch');
    syncBuiltinESMExports();
    const stop = new Error('Stop before starting a workload');
    const operations = sandboxedBash(undefined, [], () => assert.fail('unexpected approval'),
      new AbortController().signal, '/bin/sh', 'darwin', {
        filesystem: true, network: false,
        compiledFilesystem: { denyRead: [], denyWrite: [], allowWrite: [], macOSExactFilesystem: { allowReadFiles: [] } },
        beforeLaunch: () => { throw stop; },
      });
    const exec = () => operations.exec('exit 0', process.cwd(), { onData() {} });
    await assert.rejects(exec(), error => error === stop);
    const originalStat = fs.lstatSync;
    const executor = '/usr/bin/sandbox-exec';
    for (const [target, metadata] of [
      [executor, { uid: 501 }],
      [executor, { mode: 0o775 }],
      [executor, { isFile: () => false }],
      ['/usr/bin', { mode: 0o757 }],
      ['/usr', { uid: 501 }],
      ['/', { isDirectory: () => false }],
    ]) {
      fs.lstatSync = (path, ...args) => {
        const info = originalStat(path, ...args);
        return path === target ? Object.assign(info, metadata) : info;
      };
      syncBuiltinESMExports();
      const rejectsUntrusted = (error) => error.message.includes('OS sandbox unavailable: ' + target + ' must be a root-owned');
      assert.throws(() => checkSandboxPrerequisites('darwin'), rejectsUntrusted);
      await assert.rejects(exec(), rejectsUntrusted);
    }`;
  const result = spawnSync(process.execPath, ["--input-type=module", "-e", source], { encoding: "utf8" });
  assert.equal(result.status, 0, result.stderr);
});

test("stock Bash surfaces the full sandbox executor error without inventing a command result", async (t) => {
  const { cwd, rules } = fixture(t);
  const operations = sandboxedBash(rules, [], () => assert.fail("unexpected approval"), t.signal, undefined, "win32", {
    filesystem: true, network: true, reportExecutorErrors: true,
    onWrapperSpawn: () => assert.fail("executor must fail before launch"),
  });
  const stock = createBashToolDefinition(cwd, { operations, exposeSessionEnvironment: false });
  await assert.rejects(stock.execute("fixture", { command: "printf 'should not run' > marker" }, t.signal, undefined, { cwd }), (error) => {
    assert.equal(error.name, "SandboxExecutorError");
    assert.equal(error.message, "Sandbox executor failed: OS sandbox unavailable on win32.\n\n" +
      "Changing sandboxAccess cannot fix this sandbox backend failure.");
    assert.doesNotMatch(error.message, /retry|sandboxAccess:/);
    assert.equal(error.cause.message, "OS sandbox unavailable on win32.");
    return true;
  });
  assert.equal(existsSync(join(cwd, "marker")), false);
});

test("sandboxedBash preserves Node spawn diagnostics after compiling explicit grants", { skip: process.platform !== "darwin" }, async (t) => {
  const { cwd } = fixture(t);
  checkSandboxBackend();
  const grant = join(cwd, "approved.txt");
  writeFileSync(grant, "fixture");
  const operations = sandboxedBash(undefined, [{ kind: "read", path: grant, directory: false }],
    () => assert.fail("unexpected approval"), t.signal, "/bin/sh", "darwin", {
      filesystem: true, network: false, reportExecutorErrors: true,
      compiledFilesystem: { denyRead: [], denyWrite: [], allowWrite: [], macOSExactFilesystem: {
        allowReadFiles: [], regularFileReadGrants: [grant],
      } },
      onWrapperSpawn() { assert.fail("a missing cwd cannot spawn a workload"); },
    });
  for (let attempt = 0; attempt < 2; attempt++) {
    await assert.rejects(operations.exec("printf fixture", join(cwd, "missing"), { onData() {} }), (error) => {
      assert.equal(error.name, "SandboxExecutorError");
      assert.equal(error.cause.code, "ENOENT");
      assert.ok(error.message.includes(error.cause.message));
      assert.match(error.message, /Error code: ENOENT/);
      assert.ok(error.message.includes(`Failed path: ${JSON.stringify(error.cause.path)}`));
      return true;
    });
  }
});

test("sandboxedBash keeps wrapping when one resource layer is off", { timeout: 10000 }, async (t) => {
  if (!hasLiveSandbox(t)) return;
  const { root, cwd, rules } = fixture(t);
  const unexpected = () => assert.fail("unexpected network approval");
  const signal = new AbortController().signal;
  const unrestrictedFilesystem = sandboxedBash(rules, [], unexpected, signal, undefined, process.platform,
    { filesystem: false, network: true });
  const write = await unrestrictedFilesystem.exec('printf fixture > ../output.txt', cwd, { onData() {}, timeout: 5 });
  assert.equal(write.exitCode, 0);
  assert.equal(existsSync(join(root, "output.txt")), true);

  const server = createServer((_request, response) => response.end("loopback fixture"));
  t.after(() => server.close());
  await new Promise((resolve, reject) => server.once("error", reject).listen(0, "127.0.0.1", resolve));
  const unrestrictedNetwork = sandboxedBash(rules, [], unexpected, signal, undefined, process.platform,
    { filesystem: true, network: false });
  let output = "";
  const { port } = server.address();
  const command = `curl --fail --silent --noproxy '*' http://127.0.0.1:${port}/ && ! ( printf denied > ../blocked.txt )`;
  const run = () => unrestrictedNetwork.exec(command, cwd, { onData: (data) => { output += data; }, timeout: 5 });
  if ((process.platform === "linux" || process.platform === "android") && !("wrapWithFilesystemOnly" in createSandboxManager())) {
    assert.ok(!requireLiveSandbox, "Release validation requires runtime filesystem-only wrapping");
    await assert.rejects(run(), /pinned runtime cannot disable its Unix socket filter/);
    return;
  }
  const network = await run();
  assert.equal(network.exitCode, 0, output);
  assert.match(output, /loopback fixture/);
  assert.equal(existsSync(join(root, "blocked.txt")), false);
});

test("buildSandboxFilesystem accepts Linux host fd paths with piped stdio for native and simulated backends", { skip: process.platform !== "linux" }, (t) => {
  const { root } = fixture(t);
  const runtime = new URL("../extensions/sandbox-runtime.ts", import.meta.url);
  const source = `import { buildSandboxFilesystem } from ${JSON.stringify(runtime.href)};
    import { loadPolicy } from ${JSON.stringify(new URL("../extensions/policy.ts", import.meta.url).href)};
    const cwd = process.cwd();
    const rules = loadPolicy(cwd, false).defaultSandbox();
    for (const platform of ["linux", "darwin"]) buildSandboxFilesystem(rules, cwd, [], platform);`;
  const probe = spawnSync(process.execPath, ["--input-type=module", "-e", source], {
    encoding: "utf8", env: { ...process.env, PI_CODING_AGENT_DIR: join(root, "agent") },
  });
  assert.equal(probe.status, 0, probe.stderr);
});

test("sandboxedBash reads ordinary outside paths and confines writes and credentials", { timeout: 10000 }, async (t) => {
  if (!hasLiveSandbox(t)) return;
  const { root, cwd, rules } = fixture(t);
  writeFileSync(join(root, "outside.txt"), "outside fixture");
  writeFileSync(join(cwd, ".env"), "synthetic secret");
  let output = "";
  const operations = sandboxedBash(rules, [], () => assert.fail("unexpected network request"), new AbortController().signal);
  const result = await operations.exec(
    'test "$(cat ../outside.txt)" = "outside fixture" && ! ( printf blocked > ../new.txt ) && test -z "$(cat .env 2>/dev/null)" && ! ( printf blocked > .netrc ) && printf allowed > public && cat public',
    cwd, { onData: (data) => { output += data; }, timeout: 5 },
  );
  assert.equal(result.exitCode, 0, output);
  assert.match(output, /allowed/);
  assert.doesNotMatch(output, /synthetic secret/);
  assert.equal(existsSync(join(cwd, ".netrc")), false);
  assert.equal(existsSync(join(root, "new.txt")), false);
});

test("buildSandboxFilesystem only restores verified public SSH files under the home denial", (t) => {
  const { root, cwd } = fixture(t);
  const home = join(root, "home");
  const ssh = join(home, ".ssh");
  mkdirSync(ssh, { recursive: true });
  const prior = process.env.HOME;
  const priorAgent = process.env.PI_CODING_AGENT_DIR;
  process.env.HOME = home;
  process.env.PI_CODING_AGENT_DIR = join(root, "agent");
  t.after(() => {
    if (prior === undefined) delete process.env.HOME; else process.env.HOME = prior;
    if (priorAgent === undefined) delete process.env.PI_CODING_AGENT_DIR; else process.env.PI_CODING_AGENT_DIR = priorAgent;
  });
  const key = join(ssh, "id_ed25519.pub");
  const privateKey = join(ssh, "id_ed25519");
  const directory = join(ssh, "authorized_keys");
  const alias = join(ssh, "known_hosts");
  const hardlink = join(ssh, "id_rsa.pub");
  const unlisted = join(ssh, "unlisted.pub");
  writeFileSync(key, "public fixture");
  writeFileSync(privateKey, "private fixture");
  mkdirSync(directory);
  symlinkSync(privateKey, alias);
  linkSync(privateKey, hardlink);
  writeFileSync(unlisted, "unlisted fixture");
  for (const project of [cwd, home]) {
    const rules = loadPolicy(project, false).sandbox("bash", {});
    assert.equal(rules.path([key], true, "read"), "allow");
    assert.equal(rules.path([key], true, "write"), "deny");
    for (const path of [privateKey, directory, alias, hardlink, unlisted, join(ssh, "id_dsa.pub")]) assert.equal(rules.path([path], true, "read"), "deny");
    const linux = buildSandboxFilesystem(rules, project, [], "linux");
    assert.ok(linux.denyRead.includes(ssh));
    assert.ok(linux.denyWrite.includes(key));
    assert.deepEqual(linux.allowRead.filter((path) => path.startsWith(`${ssh}/`)), [key]);
    const mac = buildSandboxFilesystem(rules, project, [], "darwin");
    assert.ok(mac.denyRead.includes(ssh));
    assert.ok(mac.allowRead.includes(`${key.slice(0, -1)}[b]`));
    const exact = buildSandboxFilesystem(rules, project, [], "darwin", true);
    assert.deepEqual(exact.macOSExactFilesystem.allowReadFiles, [key]);
  }
  const config = join(process.env.PI_CODING_AGENT_DIR, "config");
  mkdirSync(config, { recursive: true });
  const withRootRule = (rootAction, extra = {}) => {
    writeFileSync(join(config, "permission-groups.json"), JSON.stringify({ defaultGroup: "custom", groups: {
      custom: { sandbox: { filesystem: {
        "": "default.sandbox", "/**": rootAction, "~/.ssh": "deny", "~/.ssh/id_ed25519.pub": "allowRead", ...extra,
      } } },
    } }));
    return loadPolicy(cwd, false).sandbox("bash", {});
  };
  for (const rootAction of ["review", "deny"]) {
    const rules = withRootRule(rootAction);
    assert.ok(rules.filesystemRoots(true).includes("/"));
    assert.notEqual(rules.literalPath(["/"], true, "read"), "allow");
    assert.equal(rules.verifiedFilesystemReadException(key, [ssh]), true);
    const exact = buildSandboxFilesystem(rules, cwd, [], "darwin", true, []);
    assert.ok(exact.denyRead.includes("/"));
    assert.ok(exact.denyRead.includes(ssh));
    assert.ok(exact.denyWrite.includes(key));
    assert.ok(!exact.denyWrite.includes("/"));
    assert.ok(!exact.allowRead.includes(key));
    assert.deepEqual(exact.macOSExactFilesystem.allowReadFiles, [key]);
    for (const platform of ["darwin", "linux"]) {
      const legacy = buildSandboxFilesystem(rules, cwd, [], platform, false, []);
      assert.ok(legacy.denyRead.includes("/"));
      assert.ok(legacy.denyRead.includes(ssh));
      assert.ok(legacy.allowRead.includes(key));
      assert.ok(!legacy.allowRead.includes(`${key.slice(0, -1)}[b]`));
      assert.equal(legacy.macOSExactFilesystem, undefined);
    }
  }
  const nested = buildSandboxFilesystem(withRootRule("review", { [home]: "deny" }), cwd, [], "darwin", true, []);
  assert.ok(nested.denyRead.includes("/"));
  assert.ok(nested.denyRead.includes(home));
  assert.ok(nested.denyRead.includes(ssh));
  assert.ok(nested.allowRead.includes(key));
  assert.deepEqual(nested.macOSExactFilesystem.allowReadFiles, []);
  rmSync(config, { recursive: true });
  const workspaceSsh = join(cwd, ".ssh");
  for (const [target, aliasPath] of [[ssh, join(workspaceSsh, "id_ed25519.pub")], [home, join(workspaceSsh, ".ssh", "id_ed25519.pub")]]) {
    symlinkSync(target, workspaceSsh, "dir");
    const aliased = loadPolicy(cwd, false).sandbox("bash", {});
    assert.equal(aliased.path([key], true, "read"), "deny");
    assert.equal(aliased.path([aliasPath, key], true, "read"), "deny");
    const linux = buildSandboxFilesystem(aliased, cwd, [], "linux");
    assert.ok(!linux.allowRead.includes(key));
    if (target === ssh) assert.ok(linux.denyRead.includes(ssh));
    assert.deepEqual(buildSandboxFilesystem(aliased, cwd, [], "darwin", true).macOSExactFilesystem.allowReadFiles, []);
    rmSync(workspaceSsh);
  }
  // Verify ~/.ssh/config and ~/.ssh/allowed_signers exact read-only exceptions.
  const sshConfig = join(ssh, "config");
  const allowedSigners = join(ssh, "allowed_signers");
  writeFileSync(sshConfig, "Host github.com\n  IdentityAgent default\n");
  writeFileSync(allowedSigners, "user@example.com ssh-ed25519 AAAA\n");
  const defaultRules = loadPolicy(cwd, false).sandbox("bash", {});
  for (const file of [sshConfig, allowedSigners]) {
    assert.equal(defaultRules.path([file], true, "read"), "allow");
    assert.equal(defaultRules.path([file], true, "write"), "deny");
  }
  const expectedFiles = [sshConfig, allowedSigners, key].sort();
  const linuxWithConfig = buildSandboxFilesystem(defaultRules, cwd, [], "linux");
  assert.ok(linuxWithConfig.denyRead.includes(ssh));
  for (const file of [sshConfig, allowedSigners]) assert.ok(linuxWithConfig.denyWrite.includes(file));
  assert.deepEqual(linuxWithConfig.allowRead.filter((path) => path.startsWith(`${ssh}/`)).sort(), expectedFiles);
  const exactWithConfig = buildSandboxFilesystem(defaultRules, cwd, [], "darwin", true);
  assert.deepEqual([...exactWithConfig.macOSExactFilesystem.allowReadFiles].sort(), expectedFiles);
  for (const [kind, setup] of [
    ["symlink", (target) => symlinkSync(privateKey, target)],
    ["hardlink", (target) => linkSync(privateKey, target)],
    ["directory", (target) => mkdirSync(target)],
  ]) {
    for (const file of [sshConfig, allowedSigners]) {
      rmSync(file, { recursive: true, force: true });
      setup(file);
    }
    const invalidRules = loadPolicy(cwd, false).sandbox("bash", {});
    for (const file of [sshConfig, allowedSigners]) {
      assert.equal(invalidRules.path([file], true, "read"), "deny", `${kind}: ${file}`);
    }
    const invalidLinux = buildSandboxFilesystem(invalidRules, cwd, [], "linux");
    assert.deepEqual(invalidLinux.allowRead.filter((path) => path.startsWith(`${ssh}/`)), [key], kind);
    const invalidExact = buildSandboxFilesystem(invalidRules, cwd, [], "darwin", true);
    assert.deepEqual(invalidExact.macOSExactFilesystem.allowReadFiles, [key], kind);
  }
  for (const file of [sshConfig, allowedSigners]) rmSync(file, { recursive: true, force: true });
});

test("buildSandboxFilesystem compiles root miss as root denyRead without root denyWrite until granted", (t) => {
  const { root, cwd, rules } = fixture(t, { custom: { sandbox: { filesystem: { ".": "allow" } } } }, false);
  const outside = join(root, "outside-write.txt");
  writeFileSync(outside, "fixture");
  assert.equal(rules.path(["/outside-fixture"], true), "default.review");
  assert.equal(rules.hasExactLiteralReadAsk(join(cwd, "missing")), false);
  for (const platform of ["darwin", "linux"]) {
    const ungranted = buildSandboxFilesystem(rules, cwd, [], platform);
    assert.ok(ungranted.denyRead.includes("/"));
    assert.ok(!ungranted.denyWrite.includes("/"));
    assert.ok(ungranted.allowRead.includes(cwd));
    assert.ok(ungranted.allowWrite.includes(cwd));
    const outsideWrite = buildSandboxFilesystem(rules, cwd, [shellGrantTarget(cwd, outside, "write")], platform);
    assert.ok(outsideWrite.denyRead.includes("/"));
    assert.ok(!outsideWrite.denyWrite.includes("/"));
    assert.ok(outsideWrite.allowRead.includes(outside));
    assert.ok(outsideWrite.allowWrite.includes(outside));
    assert.ok(outsideWrite.allowWrite.includes(cwd));
    const approved = buildSandboxFilesystem(rules, cwd, [{ kind: "read", path: "/", directory: true }], platform);
    assert.ok(approved.allowWrite.includes(cwd));
    assert.ok(!approved.denyWrite.includes("/"));
    assert.ok(!approved.allowRead.includes("/"));
    assert.ok(!approved.denyRead.includes("/"));
    assert.ok(!approved.allowWrite.includes("/"));
    const rootDenied = fixture(t, { custom: { sandbox: { filesystem: { "/**": "deny", ".": "allow" } } } }, false);
    const compiledDenied = buildSandboxFilesystem(rootDenied.rules, rootDenied.cwd, [], platform);
    assert.ok(compiledDenied.denyRead.includes("/"));
    assert.ok(!compiledDenied.denyWrite.includes("/"));
    assert.ok(compiledDenied.allowWrite.includes(rootDenied.cwd));
  }
  const explicit = fixture(t, { custom: { sandbox: { filesystem: { "": "default.sandbox", ".": "allow", "/**": "allowRead" } } } }, false);
  for (const platform of ["darwin", "linux"]) {
    const compiled = buildSandboxFilesystem(explicit.policy.sandbox("bash", {}), explicit.cwd, [], platform);
    assert.ok(compiled.allowWrite.includes(explicit.cwd));
    assert.ok(compiled.denyRead.includes(join(explicit.cwd, ".env")));
  }
});

test("shellGrantTarget defers non-file/non-directory rejection to buildSandboxFilesystem", { skip: process.platform === "win32" }, (t) => {
  const { cwd, rules } = fixture(t, { custom: { sandbox: { filesystem: { "/**": "allowRead", "/dev/null": "ask" } } } });
  const grant = shellGrantTarget(cwd, "/dev/null", "read");
  assert.deepEqual(grant, { kind: "read", path: "/dev/null", directory: false });
  assert.throws(() => buildSandboxFilesystem(rules, cwd, [grant], "darwin", false, []), /Sandbox access requests need a regular file or directory/);
});

test("buildSandboxFilesystem compiles a scoped read approval for a shipped exact exception", (t) => {
  const { root, cwd } = fixture(t);
  const home = join(root, "home");
  const ssh = join(home, ".ssh");
  const key = join(ssh, "known_hosts");
  mkdirSync(ssh, { recursive: true });
  writeFileSync(key, "public fixture");
  const agent = join(root, "agent");
  const config = join(agent, "config");
  mkdirSync(config, { recursive: true });
  writeFileSync(join(config, "permission-groups.json"), JSON.stringify({ defaultGroup: "custom", groups: {
    custom: { sandbox: { filesystem: { "": "default.sandbox", "/**": "allowRead", "~/.ssh/known_hosts": "ask" } } },
  } }));
  const prior = process.env.HOME;
  const priorAgent = process.env.PI_CODING_AGENT_DIR;
  process.env.HOME = home;
  process.env.PI_CODING_AGENT_DIR = agent;
  t.after(() => {
    if (prior === undefined) delete process.env.HOME; else process.env.HOME = prior;
    if (priorAgent === undefined) delete process.env.PI_CODING_AGENT_DIR; else process.env.PI_CODING_AGENT_DIR = priorAgent;
  });
  const rules = loadPolicy(cwd, false).sandbox("bash", {});
  assert.equal(rules.literalPath([key], true, "read"), "ask");
  const grant = shellGrantTarget(cwd, key, "read");
  assert.deepEqual(buildSandboxFilesystem(rules, cwd, [], "darwin", true).macOSExactFilesystem.allowReadFiles, []);
  const exact = buildSandboxFilesystem(rules, cwd, [grant], "darwin", true);
  assert.ok(exact.denyRead.includes(ssh));
  assert.ok(exact.denyWrite.includes(key));
  assert.deepEqual(exact.macOSExactFilesystem.allowReadFiles, [key]);
  const linux = buildSandboxFilesystem(rules, cwd, [grant], "linux");
  assert.ok(linux.denyRead.includes(ssh));
  assert.ok(linux.denyWrite.includes(key));
  assert.ok(linux.allowRead.includes(key));
  const ungranted = buildSandboxFilesystem(rules, cwd, [], "linux");
  assert.ok(ungranted.denyRead.includes(key));
  assert.ok(ungranted.denyWrite.includes(key));
  assert.ok(!ungranted.allowWrite.includes(key));
  assert.ok(!ungranted.allowRead.includes(key));
});

test("buildSandboxFilesystem does not infer exact read exceptions from custom path names", (t) => {
  const { cwd, rules } = fixture(t, { custom: { sandbox: { filesystem: {
    vault: "deny", "vault/known_hosts": "allowRead",
  } } } });
  mkdirSync(join(cwd, "vault"));
  writeFileSync(join(cwd, "vault", "known_hosts"), "ordinary fixture");
  const exact = buildSandboxFilesystem(rules, cwd, [], "darwin", true);
  assert.ok(!exact.macOSExactFilesystem.allowReadFiles.includes(join(cwd, "vault", "known_hosts")));
  assert.ok(exact.allowRead.includes(join(cwd, "vault", "known_hosts")));
});

test("buildSandboxFilesystem emits backend-aligned glob patterns directly across platforms", (t) => {
  const { cwd, rules } = fixture(t, { custom: { sandbox: { filesystem: {
    vault: "deny", "vault/**/*.p[ue]b": "public.sandbox",
  } } }, public: { sandbox: { filesystem: { "vault/**/*.p[ue]b": "allowRead" } } } });
  const vault = join(cwd, "vault");
  const glob = join(vault, "**/*.p[ue]b");
  for (const platform of ["linux", "darwin"]) {
    const compiled = buildSandboxFilesystem(rules, cwd, [], platform);
    assert.ok(compiled.denyRead.includes(vault));
    assert.ok(compiled.allowRead.includes(glob));
    assert.ok(compiled.denyWrite.includes(glob));
    assert.equal(compiled.allowWrite.includes(glob), false);
  }
});

test("buildSandboxFilesystem compiles named glob intersections only when representable", { skip: process.platform !== "darwin" }, (t) => {
  const enclosed = fixture(t, { custom: { sandbox: { filesystem: { src: "details.sandbox" } } }, details: { sandbox: {
    filesystem: { "src/**/blocked?.txt": "deny", "other/*.txt": "deny" },
  } } });
  const compiled = buildSandboxFilesystem(enclosed.rules, enclosed.cwd, [], "darwin");
  assert.ok(compiled.denyRead.includes(join(enclosed.cwd, "src/**/blocked?.txt")));
  assert.ok(!compiled.denyRead.includes(join(enclosed.cwd, "other/*.txt")));
  const ambiguous = fixture(t, { custom: { sandbox: { filesystem: { "src/**/blocked?.txt": "details.sandbox" } } }, details: { sandbox: {
    filesystem: { "src/nested": "deny" },
  } } });
  assert.throws(() => buildSandboxFilesystem(ambiguous.rules, ambiguous.cwd, [], "darwin"),
    /cannot compile overlapping named rule patterns .*blocked.*nested/);
});

test("buildSandboxFilesystem retains live globs across macOS and Linux without backend overlap rejection", { skip: process.platform !== "darwin" }, (t) => {
  const { cwd, rules } = fixture(t, { custom: { sandbox: { filesystem: { "src/**/secret?.[pt]em": "deny" } } } });
  const glob = join(cwd, "src/**/secret?.[pt]em");
  for (const platform of ["darwin", "linux"]) {
    const compiled = buildSandboxFilesystem(rules, cwd, [], platform);
    assert.ok(compiled.denyRead.includes(glob));
    assert.ok(compiled.denyWrite.includes(glob));
  }
  const conflict = fixture(t, { custom: { sandbox: { filesystem: { "src/**/*.pem": "deny", "src/keys": "allow" } } } });
  const compiledConflict = buildSandboxFilesystem(conflict.rules, conflict.cwd, [], "darwin");
  assert.ok(compiledConflict.denyRead.includes(join(conflict.cwd, "src/**/*.pem")));
  assert.ok(compiledConflict.allowWrite.includes(join(conflict.cwd, "src", "keys")));

  const badGlobRules = {
    ...rules,
    filesystemGlobRules: () => [{ pattern: join(cwd, "src/{a,b}.txt"), read: "deny", write: "deny" }],
  };
  assert.throws(() => buildSandboxFilesystem(badGlobRules, cwd, [], "darwin"), /unsupported glob syntax for backend/);
});

test("buildSandboxNetwork detects pinned and local support for scoped SOCKS and exact Unix sockets", async (t) => {
  // The optional agent socket is covered separately with a test-owned socket.
  const agent = process.env.SSH_AUTH_SOCK;
  t.after(() => {
    if (agent === undefined) delete process.env.SSH_AUTH_SOCK;
    else process.env.SSH_AUTH_SOCK = agent;
  });
  delete process.env.SSH_AUTH_SOCK;
  const defaults = fixture(t).rules;
  const defaultNetwork = buildSandboxNetwork(defaults);
  assert.deepEqual(defaultNetwork.allowedDomains, []);
  assert.deepEqual(defaultNetwork.deniedDomains, []);
  assert.deepEqual(defaultNetwork.allowUnixSockets, []);
  assert.equal("authorizeUnauthenticatedSocksRequest" in buildSandboxNetwork(defaults, "android"), false);
  const socks = fixture(t, { custom: { sandbox: { unauthenticatedSocksProxy: {
    "127.0.0.1:*": "deny", "127.0.0.1:45678": "allow", "127.0.0.1:1080": "deny",
  } } } });
  const capable = "authorizeUnauthenticatedSocksRequest" in NetworkConfigSchema.shape;
  assert.equal("authorizeUnauthenticatedSocksRequest" in defaultNetwork, capable && ["darwin", "linux"].includes(process.platform));
  if (requireLiveSandbox) assert.ok(capable, "Release validation requires runtime scoped SOCKS authorization");
  if (capable) {
    let port;
    const network = buildSandboxNetwork(socks.rules, "linux", { port: () => port });
    const request = network.authorizeUnauthenticatedSocksRequest;
    assert.equal("allowUnauthenticatedSocksProxy" in network, false);
    assert.equal(await request(t.signal), undefined);
    for (port of [0, NaN, 1.5, 65536, 1080]) assert.equal(await request(t.signal), undefined);
    port = 45678;
    assert.equal(await (await request(t.signal))(), true);
    assert.equal(await (await request(t.signal))(), true);
  } else assert.throws(() => buildSandboxNetwork(socks.rules, "linux"), /requires a sandbox runtime.*installed runtime/);
  assert.throws(() => buildSandboxNetwork(socks.rules, "android"), /requires a sandbox runtime.*installed runtime/);
  if (process.platform !== "darwin") return;
  const subtrees = fixture(t, { custom: { sandbox: { unixSockets: { "socket-dir/**": "allow" } } } });
  assert.deepEqual(buildSandboxNetwork(subtrees.rules).allowUnixSockets, [join(subtrees.cwd, "socket-dir")]);
  const exact = fixture(t, { custom: { sandbox: { unixSockets: { "endpoint.sock": "allow" } } } });
  const supportsExactSockets = "allowUnixSocketPaths" in NetworkConfigSchema.shape;
  if (requireLiveSandbox) assert.ok(supportsExactSockets, "Release validation requires runtime exact Unix socket grants");
  if (supportsExactSockets) {
    const network = buildSandboxNetwork(exact.rules);
    assert.deepEqual(network.allowUnixSockets, []);
    assert.deepEqual(network.allowUnixSocketPaths, [join(exact.cwd, "endpoint.sock")]);
  } else assert.throws(() => buildSandboxNetwork(exact.rules), /require a runtime with literal/);
  const overlap = fixture(t, { custom: { sandbox: { unixSockets: { "socket-dir/**": "allow", "socket-dir/blocked.sock": "deny" } } } });
  assert.throws(() => buildSandboxNetwork(overlap.rules), /overlapping sandbox Unix socket policy/);
  symlinkSync("target", join(exact.cwd, "endpoint.sock"));
  assert.throws(() => buildSandboxNetwork(exact.rules), /unaliased path/);
});


test("shipped optional socket configuration requires its declaring group's environment allowlist", (t) => {
  const { root } = fixture(t);
  for (const file of ["api.ts", "ai-reviewer.ts", "policy.ts", "path-globs.ts", "sandbox-policy.ts"]) {
    copyFileSync(new URL(`../extensions/${file}`, import.meta.url), join(root, file));
  }
  symlinkSync(new URL("../node_modules", import.meta.url), join(root, "node_modules"));
  const shipped = JSON.parse(readFileSync(new URL("../extensions/default-config.json", import.meta.url), "utf8"));
  assert.ok(shipped.groups.default.allowedEnvironmentVariables.includes("SSH_AUTH_SOCK"));
  shipped.groups.default.allowedEnvironmentVariables = shipped.groups.default.allowedEnvironmentVariables.filter((name) => name !== "SSH_AUTH_SOCK");
  writeFileSync(join(root, "default-config.json"), JSON.stringify(shipped));
  const env = { ...process.env };
  delete env.SSH_AUTH_SOCK;
  const run = spawnSync(process.execPath, [join(root, "policy.ts")], { env, encoding: "utf8" });
  assert.equal(run.status, 1);
  assert.match(run.stderr, /environment variable SSH_AUTH_SOCK is not allowed for optional socket rules/);
});

test("buildSandboxNetwork treats the shipped agent socket as an optional exact endpoint", async (t) => {
  const { root, cwd, rules } = fixture(t);
  const endpoint = join(cwd, "agent.sock");
  const server = createSocketServer();
  await new Promise((resolve, reject) => server.once("error", reject).listen(endpoint, resolve));
  t.after(() => new Promise((resolve) => server.close(resolve)));
  const alias = join(cwd, "alias.sock");
  symlinkSync(endpoint, alias);
  const regular = join(cwd, "regular");
  writeFileSync(regular, "not a socket");
  const agent = process.env.SSH_AUTH_SOCK;
  t.after(() => {
    if (agent === undefined) delete process.env.SSH_AUTH_SOCK;
    else process.env.SSH_AUTH_SOCK = agent;
  });
  delete process.env.SSH_AUTH_SOCK;
  assert.equal(buildSandboxNetwork(rules, "darwin").allowUnixSocketPaths, undefined);
  for (const path of ["", "agent.sock", `${endpoint}/**`, join(cwd, "absent"), cwd, alias, regular]) {
    process.env.SSH_AUTH_SOCK = path;
    assert.equal(buildSandboxNetwork(rules, "darwin").allowUnixSocketPaths, undefined, path);
  }
  process.env.SSH_AUTH_SOCK = endpoint;
  const network = buildSandboxNetwork(rules, "darwin");
  assert.deepEqual(network.allowUnixSockets, []);
  assert.deepEqual(network.allowUnixSocketPaths, "allowUnixSocketPaths" in NetworkConfigSchema.shape ? [endpoint] : undefined);
  assert.equal(buildSandboxNetwork(rules, "linux").allowUnixSocketPaths, undefined);
  const noDelegation = fixture(t, { custom: { sandbox: {
    filesystem: { "/**": "allowRead" }, unixSockets: {}, unauthenticatedSocksProxy: {},
  } } }, false).rules;
  assert.deepEqual(noDelegation.unixSocketPaths(process.env).literal, []);
  assert.equal(noDelegation.unauthenticatedSocksEndpointDecision()("127.0.0.1:45678").action, "default.review");
  assert.equal(noDelegation.unauthenticatedSocksEndpointDecision(false), undefined);
  const omittedResources = fixture(t, { custom: { sandbox: { filesystem: { "/**": "allowRead" } } } }, false).rules;
  assert.deepEqual(omittedResources.unixSocketPaths(process.env).literal, []);
  assert.equal(omittedResources.unauthenticatedSocksEndpointDecision()("127.0.0.1:45678").action, "default.review");
  assert.equal(omittedResources.unauthenticatedSocksEndpointDecision(false), undefined);
  const omittedSandbox = fixture(t, { custom: { tool: { read: "default.sandbox" } } }, false).rules;
  assert.deepEqual(omittedSandbox.unixSocketPaths(process.env).literal, []);
  assert.equal(omittedSandbox.unauthenticatedSocksEndpointDecision()("127.0.0.1:45678").action, "default.review");
  assert.equal(omittedSandbox.unauthenticatedSocksEndpointDecision(false), undefined);
  const delegates = fixture(t, { custom: { sandbox: {
    filesystem: { "": "default.sandbox", [endpoint]: "allowRead" }, unixSockets: { "": "default.sandbox" }, unauthenticatedSocksProxy: { "": "default.sandbox" },
  } } }, false).rules;
  assert.deepEqual(delegates.unixSocketPaths(process.env).literal, [endpoint]);
  assert.equal(delegates.unauthenticatedSocksEndpointDecision()("127.0.0.1:45678").action, "allow");
  assert.equal(delegates.unauthenticatedSocksEndpointDecision(false), undefined);
  const broadRestriction = fixture(t, { custom: { sandbox: { unixSockets: { [`${cwd}/**`]: "ask" } } } }).rules;
  assert.deepEqual(buildSandboxNetwork(broadRestriction, "darwin").allowUnixSocketPaths, network.allowUnixSocketPaths);
  for (const sandbox of [{ unixSockets: { [endpoint]: "deny" } }]) {
    const restricted = fixture(t, { custom: { sandbox } }).rules;
    assert.equal(buildSandboxNetwork(restricted, "darwin").allowUnixSocketPaths, undefined);
  }
  // Regression: optional shipped ${SSH_AUTH_SOCK} is decoupled from sandbox.filesystem,
  // so an unaliased socket outside cwd is still granted when unixSockets delegates to default.sandbox.
  const outsideDir = realpathSync(mkdtempSync(join(process.platform === "darwin" ? "/private/tmp" : tmpdir(), "pg-sock-")));
  t.after(() => rmSync(outsideDir, { recursive: true, force: true }));
  const outsideEndpoint = join(outsideDir, "a.sock");
  const outsideServer = createSocketServer();
  await new Promise((resolve, reject) => outsideServer.once("error", reject).listen(outsideEndpoint, resolve));
  t.after(() => new Promise((resolve) => outsideServer.close(resolve)));
  process.env.SSH_AUTH_SOCK = outsideEndpoint;
  const expectedOutside = "allowUnixSocketPaths" in NetworkConfigSchema.shape ? [outsideEndpoint] : undefined;
  const pureBuiltin = fixture(t, undefined, false).rules;
  assert.equal(pureBuiltin.path([outsideEndpoint], true, "read"), "default.review");
  assert.deepEqual(pureBuiltin.unixSocketPaths(process.env).literal, [outsideEndpoint]);
  assert.deepEqual(buildSandboxNetwork(pureBuiltin, "darwin").allowUnixSocketPaths, expectedOutside);
  for (const filesystem of [
    { "/**": "review", "": "default.sandbox" },
    { "/**": "deny", "./**": "allow", "": "default.sandbox" },
  ]) {
    const decoupled = fixture(t, { custom: { sandbox: {
      filesystem, unixSockets: "default.sandbox", unauthenticatedSocksProxy: "default.sandbox",
    } } }, false).rules;
    assert.notEqual(decoupled.path([outsideEndpoint], true, "read"), "allow");
    assert.deepEqual(decoupled.unixSocketPaths(process.env).literal, [outsideEndpoint]);
    assert.deepEqual(buildSandboxNetwork(decoupled, "darwin").allowUnixSocketPaths, expectedOutside);
  }
  const deniedOutsideSocket = fixture(t, { custom: { sandbox: {
    unixSockets: { "": "default.sandbox", [outsideEndpoint]: "deny" },
  } } }, false).rules;
  assert.deepEqual(deniedOutsideSocket.unixSocketPaths(process.env).literal, []);
  assert.equal(buildSandboxNetwork(deniedOutsideSocket, "darwin").allowUnixSocketPaths, undefined);
  const noUnixDelegation = fixture(t, { custom: { sandbox: {
    filesystem: { "/**": "allowRead", "": "default.sandbox" },
  } } }, false).rules;
  assert.deepEqual(noUnixDelegation.unixSocketPaths(process.env).literal, []);
  assert.equal(buildSandboxNetwork(noUnixDelegation, "darwin").allowUnixSocketPaths, undefined);
  assert.throws(() => fixture(t, { custom: { sandbox: { unixSockets: { "${SSH_AUTH_SOCK}": "deny" } } } }), /unsupported unixSockets pattern/);
});

test("sandboxedBash refuses pinned Linux mixed mode before a backend or process launch", async (t) => {
  if ("wrapWithFilesystemOnly" in createSandboxManager()) return;
  const { cwd, rules } = fixture(t);
  const ops = sandboxedBash(rules, [], async () => false, new AbortController().signal, undefined, "linux",
    { filesystem: true, network: false });
  await assert.rejects(ops.exec("true", cwd, { onData() {} }), /trusted Linux bootstrap|pinned runtime cannot disable its Unix socket filter/);
});

test("sandboxedBash refuses Android/Termux without trusted Linux bootstrap", async (t) => {
  const { cwd, rules } = fixture(t);
  const ops = sandboxedBash(rules, [], async () => false, new AbortController().signal, undefined, "android");
  await assert.rejects(ops.exec("printf fixture", cwd, { onData: () => assert.fail("command was launched") }), /trusted Linux bootstrap is not supported on Android\/Termux/);
});

test("linuxWorkloadEnvironment preserves workload PATH and omits inherited startup and loader hooks", () => {
  const inner = { PATH: "/workspace/bin", LANG: "C", LD_PRELOAD: "fixture", BASH_FUNC_fixture: "fixture", ENV: "fixture" };
  assert.deepEqual(linuxWorkloadEnvironment(inner), { PATH: "/workspace/bin", LANG: "C" });
  assert.equal(inner.ENV, "fixture");
});

test("buildSandboxNetwork uses only the managed port for the shipped endpoint variable", {
  skip: !("authorizeUnauthenticatedSocksRequest" in NetworkConfigSchema.shape),
}, async (t) => {
  const { rules } = fixture(t, { custom: { sandbox: { unauthenticatedSocksProxy: { "127.0.0.1:12345": "deny" } } } });
  const variable = "PI_PERMISSION_GROUPS_SANDBOX_SOCKS_ENDPOINT";
  const old = process.env[variable];
  t.after(() => { if (old === undefined) delete process.env[variable]; else process.env[variable] = old; });
  process.env[variable] = "127.0.0.1:12345";
  for (const platform of ["darwin", "linux"]) {
    let port;
    const { authorizeUnauthenticatedSocksRequest: authorize } = buildSandboxNetwork(rules, platform, { port: () => port });
    assert.equal(await authorize(t.signal), undefined);
    port = 45678;
    assert.equal(await (await authorize(t.signal))(), true);
    port = 12345;
    assert.equal(await authorize(t.signal), undefined);
  }
});

test("buildSandboxNetwork denies a pending no-auth decision if the local listener port becomes unknown", {
  skip: !("authorizeUnauthenticatedSocksRequest" in NetworkConfigSchema.shape),
}, async (t) => {
  const { rules } = fixture(t, { custom: { sandbox: { unauthenticatedSocksProxy: { "127.0.0.1:*": "allow" } } } });
  let port = 45678;
  const decision = Promise.withResolvers();
  const network = buildSandboxNetwork(rules, process.platform, { port: () => port, authorize: (endpoint) => {
    assert.equal(endpoint, "127.0.0.1:45678");
    return decision.promise;
  } });
  const pending = network.authorizeUnauthenticatedSocksRequest(t.signal);
  port = undefined;
  decision.resolve(() => true);
  assert.equal(await pending, undefined);
});

test("buildSandboxNetwork and sandboxNetworkFilter reject decisions completed after a CONNECT is cancelled", {
  skip: !["darwin", "linux"].includes(process.platform) || !("authorizeUnauthenticatedSocksRequest" in NetworkConfigSchema.shape),
}, async (t) => {
  const host = "prompt.example.test";
  const { rules } = fixture(t, { custom: { sandbox: {
    network: { [host]: "ask" }, unauthenticatedSocksProxy: { "127.0.0.1:*": "ask" },
  } } });
  const connect = new AbortController();
  const listenerDecision = Promise.withResolvers();
  const destinationDecision = Promise.withResolvers();
  let destinationSignal;
  const { authorizeUnauthenticatedSocksRequest: authorize } = buildSandboxNetwork(rules, process.platform, {
    port: () => 45678,
    authorize: async (_endpoint, signal) => {
      assert.equal(signal, connect.signal);
      return () => listenerDecision.promise;
    },
  });
  const filter = sandboxNetworkFilter(rules, (_host, signal) => {
    destinationSignal = signal;
    return destinationDecision.promise;
  }, t.signal);
  const recheck = await authorize(connect.signal);
  assert.equal(typeof recheck, "function");
  const pendingListener = recheck();
  const pendingDestination = filter({ host, signal: connect.signal });
  connect.abort();
  assert.equal(destinationSignal.aborted, true);
  listenerDecision.resolve(true);
  destinationDecision.resolve(true);
  assert.equal(await pendingListener, false);
  assert.equal(await pendingDestination, false);
  assert.equal(await authorize(connect.signal), undefined);
});

test("buildSandboxNetwork checks the owned SOCKS listener independently of destinations and rechecks live policy", {
  skip: !["darwin", "linux"].includes(process.platform) || !("authorizeUnauthenticatedSocksRequest" in NetworkConfigSchema.shape),
}, async (t) => {
  const manager = createSandboxManager();
  t.after(() => manager.reset());
  const { errors } = manager.checkDependencies();
  if (errors.length && !requireLiveSandbox) return t.skip(errors.join(", "));
  const { cwd, policy, rules } = fixture(t, { custom: { sandbox: {
    network: { "127.0.0.1": "ask", "denied.example.test": "deny", "prompt.example.test": "ask" },
  } } });
  let port;
  const state = { version: "before", rules: emptySessionRules(cwd), grants: [] };
  const ordinary = [];
  const prompts = [];
  const authorize = sandboxNetworkFilter(rules, async (host) => {
    assert.equal(host, "prompt.example.test");
    state.rules = updateSessionRules(state.rules, ["set", "sandbox.network", host, "deny"]);
    state.version = "after";
    return true;
  }, new AbortController().signal);
  const network = buildSandboxNetwork(rules, process.platform, {
    port: () => port,
    authorize: (endpoint) => {
      assert.equal(endpoint, `127.0.0.1:${manager.getSocksProxyPort()}`);
      return authorizeSocksListener(endpoint, "sandbox_bash", cwd, policy,
        (latest) => policy.defaultSandbox(latest.rules), async () => state, async (scope) => {
          prompts.push(scope.endpoint);
          return "Allow";
        });
    },
  });
  const filesystem = { denyWrite: [], denyRead: [], allowWrite: [] };
  await assert.rejects(manager.initialize({ network: { ...network, socksProxyPort: 1080 }, filesystem }), /requires the built-in SOCKS listener/);
  await assert.rejects(manager.initialize({ network: { ...network, httpProxyPort: 1080 }, filesystem }), /requires the built-in SOCKS listener/);
  await manager.initialize({ network, filesystem }, (target) => { assert.ok(target.signal instanceof AbortSignal); ordinary.push(target.host); return authorize(target); });
  const request = (host) => new Promise((resolve, reject) => {
    const name = Buffer.from(host);
    const socket = connect(manager.getSocksProxyPort(), "127.0.0.1", () => {
      socket.write(Buffer.concat([Buffer.from([5, 1, 0, 5, 1, 0, 3, name.length]), name, Buffer.from([1, 187])]));
    });
    const chunks = [];
    socket.on("data", (data) => chunks.push(data));
    socket.on("error", reject);
    socket.on("close", () => resolve(Buffer.concat(chunks).subarray(0, 4)));
    socket.setTimeout(2000, () => socket.destroy(new Error("Proxy fixture timed out")));
  });
  const rejected = Buffer.from([5, 0, 5, 2]);
  assert.deepEqual(await request("denied.example.test"), rejected);
  assert.deepEqual(ordinary, []);
  port = manager.getSocksProxyPort();
  assert.ok(Number.isInteger(port) && port > 0);
  assert.deepEqual(await request("denied.example.test"), rejected);
  assert.deepEqual(ordinary, ["denied.example.test"]);
  assert.deepEqual(await request("prompt.example.test"), rejected);
  assert.deepEqual(ordinary, ["denied.example.test", "prompt.example.test"]);
  assert.deepEqual(await request("denied.example.test"), rejected);
  assert.deepEqual(ordinary, ["denied.example.test", "prompt.example.test", "denied.example.test"]);
  assert.deepEqual(prompts, Array(3).fill(`127.0.0.1:${port}`));
});

test("buildSandboxNetwork emits allowAllUnixSockets on darwin and linux for string-valued sandbox and unixSockets allow", (t) => {
  for (const sandboxFor of [(action) => action, (action) => ({ unixSockets: action })]) {
    for (const action of ["allow"]) {
      const { rules } = fixture(t, { custom: { sandbox: sandboxFor(action) } }, false);
      for (const platform of ["darwin", "linux"]) {
        const network = buildSandboxNetwork(rules, platform);
        assert.equal(network.allowAllUnixSockets, true, JSON.stringify(sandboxFor(action)) + " on " + platform);
        assert.deepEqual(network.allowUnixSockets, []);
        assert.equal("allowUnixSocketPaths" in network, false);
      }
    }
    for (const action of ["deny", "ask"]) {
      const { rules } = fixture(t, { custom: { sandbox: sandboxFor(action) } }, false);
      for (const platform of ["darwin", "linux"]) {
        const network = buildSandboxNetwork(rules, platform);
        assert.equal("allowAllUnixSockets" in network, false, JSON.stringify(sandboxFor(action)) + " on " + platform);
        assert.deepEqual(network.allowUnixSockets, []);
        assert.equal("allowUnixSocketPaths" in network, false);
      }
    }
    const conflict = fixture(t, {
      custom: { tool: { bash: "sockDeny.sandbox" }, sandbox: sandboxFor("allow") },
      sockDeny: { sandbox: { unixSockets: { "": "custom.sandbox", "blocked.sock": "deny" } } },
    }, false);
    const bashRules = conflict.policy.sandbox("bash", {});
    assert.throws(() => buildSandboxNetwork(bashRules, "darwin"), /overlapping sandbox Unix socket policy/);
    assert.throws(() => buildSandboxNetwork(bashRules, "linux"), /overlapping sandbox Unix socket policy/);
  }
});

test("validatePolicySandboxBackend rejects sandbox policies the backend cannot express or support", (t) => {
  const valid = fixture(t, { custom: { sandbox: { filesystem: { "src/**/*.pem": "deny" } } } });
  assert.doesNotThrow(() => validatePolicySandboxBackend(valid.policy, valid.cwd, { platform: "darwin" }));
  assert.doesNotThrow(() => validatePolicySandboxBackend(valid.policy, valid.cwd, { platform: "linux" }));

  const ambiguousGlob = fixture(t, {
    custom: { sandbox: { filesystem: { "src/**/blocked?.txt": "details.sandbox" } } },
    details: { sandbox: { filesystem: { "src/nested": "deny" } } },
  });
  assert.throws(
    () => validatePolicySandboxBackend(ambiguousGlob.policy, ambiguousGlob.cwd, { platform: "darwin" }),
    (error) => error instanceof PolicyConfigurationError && /Sandbox policy "custom\.sandbox":.*cannot compile overlapping named rule patterns/.test(error.message),
  );

  const overlapUnix = fixture(t, {
    custom: { tool: { bash: "sockDeny.sandbox" }, sandbox: { unixSockets: "allow" } },
    sockDeny: { sandbox: { unixSockets: { "": "custom.sandbox", "blocked.sock": "deny" } } },
  }, false);
  assert.throws(
    () => validatePolicySandboxBackend(overlapUnix.policy, overlapUnix.cwd, { platform: "darwin" }),
    (error) => error instanceof PolicyConfigurationError && /Sandbox policy "sockDeny\.sandbox":.*overlapping sandbox Unix socket policy/.test(error.message),
  );
  assert.throws(
    () => validatePolicySandboxBackend(overlapUnix.policy, overlapUnix.cwd, { platform: "linux" }),
    (error) => error instanceof PolicyConfigurationError && /Sandbox policy "sockDeny\.sandbox":.*overlapping sandbox Unix socket policy/.test(error.message),
  );

  const delegatedSocket = fixture(t, {
    custom: { sandbox: { unixSockets: { "run/**": "grant.sandbox" } } },
    grant: { sandbox: { unixSockets: "allow" } },
  }, false);
  assert.throws(
    () => validatePolicySandboxBackend(delegatedSocket.policy, delegatedSocket.cwd, { platform: "linux" }),
    (error) => error instanceof PolicyConfigurationError && /Unix socket path grants are only supported on macOS/.test(error.message),
  );

  const socks = fixture(t, {
    custom: { sandbox: { unauthenticatedSocksProxy: { "127.0.0.1:*": "deny", "127.0.0.1:45678": "allow" } } },
  });
  assert.throws(
    () => validatePolicySandboxBackend(socks.policy, socks.cwd, { platform: "android" }),
    (error) => error instanceof PolicyConfigurationError && /Configured unauthenticatedSocksProxy requires a sandbox runtime/.test(error.message),
  );

  if (process.platform === "darwin") {
    const aliasedSocket = fixture(t, {
      custom: { sandbox: { unixSockets: { "endpoint.sock": "allow" } } },
    });
    symlinkSync("target", join(aliasedSocket.cwd, "endpoint.sock"));
    assert.throws(
      () => validatePolicySandboxBackend(aliasedSocket.policy, aliasedSocket.cwd, { platform: "darwin" }),
      (error) => error instanceof PolicyConfigurationError && /unaliased path/.test(error.message),
    );
  }
});

test("default policy allows read for git commit/push config and system ssh config files while keeping credentials denied and guarding symlinks", (t) => {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "pi-git-ssh-defaults-")));
  const home = join(root, "home");
  const cwd = join(root, "project");
  const agent = join(root, "agent");
  mkdirSync(home, { recursive: true });
  mkdirSync(cwd, { recursive: true });
  const priorHome = process.env.HOME;
  const priorAgent = process.env.PI_CODING_AGENT_DIR;
  process.env.HOME = home;
  process.env.PI_CODING_AGENT_DIR = agent;
  t.after(() => {
    if (priorHome === undefined) delete process.env.HOME; else process.env.HOME = priorHome;
    if (priorAgent === undefined) delete process.env.PI_CODING_AGENT_DIR; else process.env.PI_CODING_AGENT_DIR = priorAgent;
    rmSync(root, { recursive: true, force: true });
  });

  const rules = loadPolicy(cwd, false).sandbox("bash", {});
  const allowedReadPaths = [
    join(home, ".gitconfig"),
    join(home, ".config/git/config"),
    join(home, ".config/git/ignore"),
    join(home, ".config/git/attributes"),
    join(home, ".gitignore"),
    join(home, ".gitignore_global"),
    join(home, ".gitattributes"),
    "/etc/gitconfig",
    "/etc/ssh/ssh_config",
    "/etc/ssh/ssh_config.d",
    "/etc/ssh/ssh_known_hosts",
  ];
  for (const path of allowedReadPaths) {
    assert.equal(rules.path([path], true, "read"), "allow", `read should be allowed for ${path}`);
    assert.equal(rules.path([path], true, "write"), "default.review", `write should defer to review for ${path}`);
  }
  for (const denied of [join(home, ".git-credentials"), join(home, ".config/git/credentials")]) {
    assert.equal(rules.path([denied], true, "read"), "deny", `read should be denied for ${denied}`);
    assert.equal(rules.path([denied], true, "write"), "deny", `write should be denied for ${denied}`);
  }

  // Symlinked ~/.gitconfig -> ~/dotfiles/gitconfig compiles cleanly across Linux, macOS bash, and exact macOS.
  const dotfilesDir = join(home, "dotfiles");
  mkdirSync(dotfilesDir, { recursive: true });
  const dotfilesGitconfig = join(dotfilesDir, "gitconfig");
  writeFileSync(dotfilesGitconfig, "[user]\n\tname = Test\n");
  const homeGitconfig = join(home, ".gitconfig");
  symlinkSync(dotfilesGitconfig, homeGitconfig);

  const dotfilesRules = loadPolicy(cwd, false).sandbox("bash", {});
  assert.equal(dotfilesRules.path([homeGitconfig], true, "read"), "allow");
  assert.equal(dotfilesRules.path([homeGitconfig], true, "write"), "default.review");

  for (const platform of ["linux", "darwin"]) {
    const compiled = buildSandboxFilesystem(dotfilesRules, cwd, [], platform, false, []);
    assert.ok(compiled.allowRead.includes(homeGitconfig), `${platform}: symlink in allowRead`);
    assert.ok(compiled.allowRead.includes(dotfilesGitconfig), `${platform}: target in allowRead`);
    assert.ok(compiled.denyWrite.includes(homeGitconfig), `${platform}: symlink in denyWrite`);
    assert.ok(compiled.denyWrite.includes(dotfilesGitconfig), `${platform}: target in denyWrite`);
  }
  const exactDotfiles = buildSandboxFilesystem(dotfilesRules, cwd, [], "darwin", true, []);
  assert.ok(!exactDotfiles.allowRead.includes(homeGitconfig), "exact macOS excludes symlink");
  assert.ok(exactDotfiles.allowRead.includes(dotfilesGitconfig), "exact macOS includes canonical target");
  assert.ok(exactDotfiles.denyWrite.includes(dotfilesGitconfig), "exact macOS denies write to canonical target");

  // Symlinked ~/.gitconfig -> ~/.ssh/id_rsa must stay denied and never expose ~/.ssh/id_rsa in allowRead.
  rmSync(homeGitconfig);
  const sshDir = join(home, ".ssh");
  mkdirSync(sshDir, { recursive: true });
  const sshKey = join(sshDir, "id_rsa");
  writeFileSync(sshKey, "PRIVATE KEY");
  symlinkSync(sshKey, homeGitconfig);

  const attackRules = loadPolicy(cwd, false).sandbox("bash", {});
  assert.equal(attackRules.path([homeGitconfig, sshKey], true, "read"), "deny");
  assert.equal(attackRules.path([sshKey], true, "read"), "deny");
  for (const platform of ["linux", "darwin"]) {
    const compiled = buildSandboxFilesystem(attackRules, cwd, [], platform, false, []);
    assert.ok(!compiled.allowRead.includes(sshKey), `${platform}: credential target must not be in allowRead`);
    assert.ok(!compiled.allowRead.includes(homeGitconfig), `${platform}: attack symlink must not be in allowRead`);
    assert.ok(compiled.denyRead.includes(sshDir), `${platform}: ~/.ssh stays in denyRead`);
  }
  const exactAttack = buildSandboxFilesystem(attackRules, cwd, [], "darwin", true, []);
  assert.ok(!exactAttack.allowRead.includes(sshKey), "exact macOS: credential target must not be in allowRead");
  assert.ok(!exactAttack.allowRead.includes(homeGitconfig), "exact macOS: attack symlink must not be in allowRead");

  // Dangling symlink on ~/.gitconfig compiles cleanly, and cyclic symlink (ELOOP) returns false from unaliasedPath.
  rmSync(homeGitconfig);
  symlinkSync(join(dotfilesDir, "missing-gitconfig"), homeGitconfig);
  const danglingRules = loadPolicy(cwd, false).sandbox("bash", {});
  assert.doesNotThrow(() => buildSandboxFilesystem(danglingRules, cwd, [], "darwin", true, []));
  rmSync(homeGitconfig);
  symlinkSync(homeGitconfig, homeGitconfig);
  assert.equal(unaliasedPath(homeGitconfig), false);
});

test("built-in allowRead withholds hardlinks, user-denied symlink targets, and cyclic symlinks", (t) => {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "pi-builtin-allowread-security-")));
  const home = join(root, "home");
  const cwd = join(root, "project");
  const agent = join(root, "agent");
  mkdirSync(home, { recursive: true });
  mkdirSync(cwd, { recursive: true });
  const priorHome = process.env.HOME;
  const priorAgent = process.env.PI_CODING_AGENT_DIR;
  process.env.HOME = home;
  process.env.PI_CODING_AGENT_DIR = agent;
  t.after(() => {
    if (priorHome === undefined) delete process.env.HOME; else process.env.HOME = priorHome;
    if (priorAgent === undefined) delete process.env.PI_CODING_AGENT_DIR; else process.env.PI_CODING_AGENT_DIR = priorAgent;
    rmSync(root, { recursive: true, force: true });
  });

  const sshDir = join(home, ".ssh");
  mkdirSync(sshDir, { recursive: true });
  const privateKey = join(sshDir, "id_rsa");
  writeFileSync(privateKey, "PRIVATE KEY");
  const gitconfig = join(home, ".gitconfig");

  // 1. Hardlink bypass: hardlink ~/.gitconfig to ~/.ssh/id_rsa -> must withhold grant.
  linkSync(privateKey, gitconfig);
  const hardlinkRules = loadPolicy(cwd, false).sandbox("bash", {});
  assert.equal(hardlinkRules.path([privateKey], true, "read"), "deny");
  assert.notEqual(hardlinkRules.path([gitconfig], true, "read"), "allow");
  for (const [platform, exact] of [["linux", false], ["darwin", false], ["darwin", true]]) {
    const compiled = buildSandboxFilesystem(hardlinkRules, cwd, [], platform, exact, []);
    assert.ok(!compiled.allowRead.includes(gitconfig), `${platform}/${exact}: hardlink gitconfig excluded`);
    assert.ok(!compiled.allowRead.includes(privateKey), `${platform}/${exact}: privateKey excluded`);
  }

  // 2. User-defined denied / ask directory: global ~/secrets: deny or ask + ~/.gitconfig -> ~/secrets/token.
  rmSync(gitconfig);
  const secretsDir = join(home, "secrets");
  mkdirSync(secretsDir, { recursive: true });
  const secretToken = join(secretsDir, "token");
  writeFileSync(secretToken, "SECRET");
  symlinkSync(secretToken, gitconfig);

  const globalConfigPath = join(agent, "config", "permission-groups.json");
  mkdirSync(join(agent, "config"), { recursive: true });
  for (const [action, expected] of [["deny", "deny"], ["ask", "ask"]]) {
    writeFileSync(globalConfigPath, JSON.stringify({
      defaultGroup: "entry",
      groups: {
        entry: {
          tool: { bash: "sandbox" },
          sandbox: {
            filesystem: {
              "": "default.sandbox",
              "~/secrets": action,
            },
            network: "default.sandbox",
            unixSockets: "default.sandbox",
            unauthenticatedSocksProxy: "default.sandbox",
          },
        },
      },
    }));
    const userRestrictedRules = loadPolicy(cwd, false).sandbox("bash", {});
    assert.equal(userRestrictedRules.path([secretToken], true, "read"), expected, `${action}: secretToken decision`);
    assert.notEqual(userRestrictedRules.path([gitconfig, secretToken], true, "read"), "allow", `${action}: symlink never allowed`);
    for (const [platform, exact] of [["linux", false], ["darwin", false], ["darwin", true]]) {
      const compiled = buildSandboxFilesystem(userRestrictedRules, cwd, [], platform, exact, []);
      assert.ok(!compiled.allowRead.includes(gitconfig), `${action}/${platform}/${exact}: gitconfig excluded`);
      assert.ok(!compiled.allowRead.includes(secretToken), `${action}/${platform}/${exact}: secretToken excluded`);
    }
  }
  // 3. Named-group delegated restrictions: ~/secrets -> locked.sandbox ("" / "/**" / chained -> ask).
  for (const [label, groups, expected] of [
    [
      "delegated root fallback deny",
      {
        entry: {
          tool: { bash: "sandbox" },
          sandbox: {
            filesystem: {
              "": "default.sandbox",
              "~/secrets": "locked.sandbox",
            },
            network: "default.sandbox",
            unixSockets: "default.sandbox",
            unauthenticatedSocksProxy: "default.sandbox",
          },
        },
        locked: {
          sandbox: {
            filesystem: { "": "deny" },
          },
        },
      },
      "deny",
    ],
    [
      "delegated glob /** deny",
      {
        entry: {
          tool: { bash: "sandbox" },
          sandbox: {
            filesystem: {
              "": "default.sandbox",
              "~/secrets": "locked.sandbox",
            },
            network: "default.sandbox",
            unixSockets: "default.sandbox",
            unauthenticatedSocksProxy: "default.sandbox",
          },
        },
        locked: {
          sandbox: {
            filesystem: { "/**": "deny" },
          },
        },
      },
      "deny",
    ],
    [
      "chained delegated group ask",
      {
        entry: {
          tool: { bash: "sandbox" },
          sandbox: {
            filesystem: {
              "": "default.sandbox",
              "~/secrets": "locked.sandbox",
            },
            network: "default.sandbox",
            unixSockets: "default.sandbox",
            unauthenticatedSocksProxy: "default.sandbox",
          },
        },
        locked: {
          sandbox: {
            filesystem: { "": "inner.sandbox" },
          },
        },
        inner: {
          sandbox: {
            filesystem: { "": "ask" },
          },
        },
      },
      "ask",
    ],
  ]) {
    writeFileSync(globalConfigPath, JSON.stringify({ defaultGroup: "entry", groups }));
    const delegatedRules = loadPolicy(cwd, false).sandbox("bash", {});
    assert.equal(delegatedRules.path([secretToken], true, "read"), expected, `${label}: secretToken decision`);
    assert.notEqual(delegatedRules.path([gitconfig, secretToken], true, "read"), "allow", `${label}: symlink never allowed`);
    for (const [platform, exact] of [["linux", false], ["darwin", false], ["darwin", true]]) {
      const compiled = buildSandboxFilesystem(delegatedRules, cwd, [], platform, exact, []);
      assert.ok(!compiled.allowRead.includes(gitconfig), `${label}/${platform}/${exact}: gitconfig excluded`);
      assert.ok(!compiled.allowRead.includes(secretToken), `${label}/${platform}/${exact}: secretToken excluded`);
    }
  }

  // 4. Case-insensitive native-identity restriction (e.g. macOS APFS): ~/SECRETS denies ~/secrets/token.
  const upperSecretsDir = join(home, "SECRETS");
  const isCaseInsensitive = (() => {
    try {
      const lowerInfo = statSync(secretsDir);
      const upperInfo = statSync(upperSecretsDir);
      return lowerInfo.dev === upperInfo.dev && lowerInfo.ino === upperInfo.ino;
    } catch {
      return false;
    }
  })();
  if (isCaseInsensitive) {
    for (const [label, groups] of [
      [
        "case-insensitive direct deny",
        {
          entry: {
            tool: { bash: "sandbox" },
            sandbox: {
              filesystem: {
                "": "default.sandbox",
                "~/SECRETS": "deny",
              },
              network: "default.sandbox",
              unixSockets: "default.sandbox",
              unauthenticatedSocksProxy: "default.sandbox",
            },
          },
        },
      ],
      [
        "case-insensitive delegated deny",
        {
          entry: {
            tool: { bash: "sandbox" },
            sandbox: {
              filesystem: {
                "": "default.sandbox",
                "~/SECRETS": "locked.sandbox",
              },
              network: "default.sandbox",
              unixSockets: "default.sandbox",
              unauthenticatedSocksProxy: "default.sandbox",
            },
          },
          locked: {
            sandbox: {
              filesystem: { "": "deny" },
            },
          },
        },
      ],
    ]) {
      writeFileSync(globalConfigPath, JSON.stringify({ defaultGroup: "entry", groups }));
      const ciRules = loadPolicy(cwd, false).sandbox("bash", {});
      assert.equal(ciRules.path([secretToken], true, "read"), "deny", `${label}: secretToken denied`);
      assert.notEqual(ciRules.path([gitconfig, secretToken], true, "read"), "allow", `${label}: symlink never allowed`);
      for (const [platform, exact] of [["linux", false], ["darwin", false], ["darwin", true]]) {
        const compiled = buildSandboxFilesystem(ciRules, cwd, [], platform, exact, []);
        assert.ok(!compiled.allowRead.includes(gitconfig), `${label}/${platform}/${exact}: gitconfig excluded`);
        assert.ok(!compiled.allowRead.includes(secretToken), `${label}/${platform}/${exact}: secretToken excluded`);
      }
    }
  }

  // 5. Root-level named delegation alongside default.sandbox must NOT suppress an unrelated regular ~/.gitconfig.
  rmSync(gitconfig);
  writeFileSync(gitconfig, "[user]\n\tname = Test\n");
  writeFileSync(globalConfigPath, JSON.stringify({
    defaultGroup: "entry",
    groups: {
      entry: {
        tool: { bash: "sandbox" },
        sandbox: {
          filesystem: {
            "": "default.sandbox",
            "/": "locked.sandbox",
          },
          network: "default.sandbox",
          unixSockets: "default.sandbox",
          unauthenticatedSocksProxy: "default.sandbox",
        },
      },
      locked: {
        sandbox: {
          filesystem: { "": "deny" },
        },
      },
    },
  }));
  const rootDelegatedRules = loadPolicy(cwd, false).sandbox("bash", {});
  assert.equal(rootDelegatedRules.path([gitconfig], true, "read"), "allow", "root-level delegation preserves regular ~/.gitconfig");
  for (const [platform, exact] of [["linux", false], ["darwin", false], ["darwin", true]]) {
    const compiled = buildSandboxFilesystem(rootDelegatedRules, cwd, [], platform, exact, []);
    assert.ok(compiled.allowRead.includes(gitconfig), `root-level delegation ${platform}/${exact}: gitconfig preserved`);
  }
  rmSync(globalConfigPath);

  // 6. Cyclic symlink: ~/.gitconfig -> ~/.gitconfig must not break unrelated lookups or compilation.
  rmSync(gitconfig);
  symlinkSync(gitconfig, gitconfig);
  const cyclicRules = loadPolicy(cwd, false).sandbox("bash", {});
  assert.equal(cyclicRules.path([join(cwd, "ok.txt")], true, "read"), "allow");
  for (const [platform, exact] of [["linux", false], ["darwin", false], ["darwin", true]]) {
    const compiled = buildSandboxFilesystem(cyclicRules, cwd, [], platform, exact, []);
    assert.ok(!compiled.allowRead.includes(gitconfig), `cyclic ${platform}/${exact}: gitconfig excluded`);
  }
});

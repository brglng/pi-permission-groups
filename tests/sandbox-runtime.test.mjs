import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { connect } from "node:net";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { createSandboxManager, NetworkConfigSchema } from "@brglng/sandbox-runtime";
import { loadPolicy } from "../extensions/policy.ts";
import { buildSandboxFilesystem, buildSandboxNetwork, checkSandboxBackend, matchesShellGrant, sandboxedBash, sandboxNetworkFilter, shellGrantTarget, linuxWorkloadEnvironment } from "../extensions/sandbox-runtime.ts";
import { hasLiveSandbox, requireLiveSandbox } from "./live-sandbox.mjs";

function fixture(t, groups) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "pi-permission-sandbox-")));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const cwd = join(root, "work");
  mkdirSync(cwd);
  const old = process.env.PI_CODING_AGENT_DIR;
  process.env.PI_CODING_AGENT_DIR = join(root, "agent");
  if (groups) {
    const config = join(process.env.PI_CODING_AGENT_DIR, "extensions", "pi-permission-groups");
    mkdirSync(config, { recursive: true });
    writeFileSync(join(config, "config.json"), JSON.stringify({ groups }));
  }
  try { return { root, cwd, rules: loadPolicy(cwd, false).defaultSandbox() }; }
  finally {
    if (old === undefined) delete process.env.PI_CODING_AGENT_DIR;
    else process.env.PI_CODING_AGENT_DIR = old;
  }
}

test("buildSandboxFilesystem protects present and absent credential paths inside writable projects", (t) => {
  const { cwd, rules } = fixture(t);
  writeFileSync(join(cwd, ".env"), "synthetic secret");
  for (const platform of ["linux", "darwin", "android"]) {
    const filesystem = buildSandboxFilesystem(rules, cwd, [], platform);
    assert.ok(filesystem.allowRead.includes(cwd));
    assert.deepEqual(filesystem.allowWrite, [cwd]);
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

test("buildSandboxFilesystem rejects custom macOS root read grants with read restrictions", (t) => {
  // The host parser only accepts rich deny globs on macOS. The literal
  // case still exercises macOS compilation on every supported test host.
  const restrictions = process.platform === "darwin" ? ["private", "private/*.txt"] : ["private"];
  for (const restriction of restrictions) {
    const { cwd, rules } = fixture(t, { default: { sandbox: { filesystem: { "/**": "allow", [restriction]: "deny" } } } });
    assert.throws(() => buildSandboxFilesystem(rules, cwd, [], "darwin"), /macOS root read grant overlaps read restrictions/);
  }
});

test("buildSandboxFilesystem keeps descendant and equivalent symlink denies in compiled rules", (t) => {
  const { cwd, rules } = fixture(t, { default: { sandbox: { filesystem: {
    "longer-spelling-of-docs": "pass", "docs/review": "deny", "docs/notes": "allow", "mirror": "deny",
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

test("buildSandboxFilesystem refuses unrepresentable overlaps and enforces exact scoped grants", (t) => {
  const { root, cwd, rules } = fixture(t, { default: { sandbox: { filesystem: { "./restricted": "ask", "./restricted/child": "pass" } } } });
  assert.throws(() => buildSandboxFilesystem(rules, cwd, [], "linux"), /grant inside an explicit ask or deny subtree/);
  const normal = fixture(t, { default: { sandbox: { filesystem: { "approved.txt": "ask" } } } });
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

test("buildSandboxFilesystem rejects an approval that conflicts with a restricted path alias", (t) => {
  const { cwd, rules } = fixture(t, { default: { sandbox: { filesystem: { "alias/review.txt": "ask" } } } });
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
  assert.throws(() => buildSandboxFilesystem(rules, cwd, [grant], "darwin"), /approved target overlaps a restricted path alias/);
});

test("buildSandboxFilesystem requires Linux writable mount roots to exist or have writable coverage", (t) => {
  const { root, cwd, rules } = fixture(t, { default: { sandbox: { filesystem: { "nested/output": "allow" } } } });
  const nested = join(cwd, "nested", "output");
  assert.equal(existsSync(nested), false);
  for (const platform of ["linux", "android"]) {
    const compiled = buildSandboxFilesystem(rules, cwd, [], platform);
    assert.ok(compiled.allowWrite.includes(cwd));
    assert.ok(compiled.allowWrite.includes(nested));
  }
  const outsideFixture = fixture(t, { default: { sandbox: { filesystem: { [join(root, "new-output")]: "allow" } } } });
  const outside = join(root, "new-output");
  for (const platform of ["linux", "android"]) {
    assert.throws(() => buildSandboxFilesystem(outsideFixture.rules, outsideFixture.cwd, [], platform), /requires a writable root to exist/);
  }
  assert.ok(buildSandboxFilesystem(outsideFixture.rules, outsideFixture.cwd, [], "darwin").allowWrite.includes(outside));
  mkdirSync(outside);
  assert.ok(buildSandboxFilesystem(outsideFixture.rules, outsideFixture.cwd, [], "linux").allowWrite.includes(outside));
});

test("buildSandboxFilesystem keeps a read grant read-only inside a writable tree", (t) => {
  const { cwd, rules } = fixture(t, { default: { sandbox: { filesystem: { "./review.txt": "ask" } } } });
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

test("buildSandboxFilesystem preserves explicit allowRead and rejects incompatible custom roots", (t) => {
  const { root, cwd, rules } = fixture(t, { default: { sandbox: { filesystem: { "docs": "allowRead" } } } });
  const docs = join(cwd, "docs");
  mkdirSync(docs);
  const outside = join(root, "outside.txt");
  writeFileSync(outside, "fixture");
  for (const platform of ["linux", "darwin"]) {
    const compiled = buildSandboxFilesystem(rules, cwd, [shellGrantTarget(cwd, outside, "write")], platform);
    assert.ok(compiled.allowWrite.includes(cwd));
    assert.ok(compiled.allowRead.includes(docs));
    assert.ok(compiled.denyWrite.includes(docs));
    assert.ok(!compiled.denyRead.includes(docs));
    assert.ok(!compiled.allowWrite.includes(docs));
    assert.ok(!compiled.allowWrite.includes(outside));
    const childWrite = fixture(t, { default: { sandbox: { filesystem: { "docs": "allowRead", "docs/output": "allow" } } } });
    assert.throws(() => buildSandboxFilesystem(childWrite.rules, childWrite.cwd, [], platform), /write grant inside a read-only grant/);
    const readonlyRoot = fixture(t, { default: { sandbox: { filesystem: { "/**": "allowRead" } } } });
    assert.throws(() => buildSandboxFilesystem(readonlyRoot.rules, readonlyRoot.cwd, [], platform), /required runtime write path inside a read-only grant/);
  }
});

test("sandboxNetworkFilter grants configured matches, asks only on unknown/ask, and stops on abort", async (t) => {
  const { rules } = fixture(t, { default: { sandbox: { network: {
    "*.example.test": "pass", "denied.example.test": "deny", "ask.example.test": "ask", "allowed.test": "allow",
  } } } });
  const controller = new AbortController();
  const asked = [];
  const filter = sandboxNetworkFilter(rules, async (host) => {
    asked.push(host);
    if (host === "late.test") controller.abort();
    return host !== "unknown.test";
  }, controller.signal);
  for (const [host, expected] of [["api.example.test", true], ["allowed.test", true], ["denied.example.test", false],
    ["ask.example.test", true], ["unknown.test", false], ["late.test", false], ["api.example.test", false]]) {
    assert.equal(await filter({ host }), expected, host);
  }
  assert.deepEqual(asked, ["ask.example.test", "unknown.test", "late.test"]);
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

test("buildSandboxFilesystem accepts Linux host fd paths with piped stdio for native and simulated backends", { skip: process.platform !== "linux" }, () => {
  const runtime = new URL("../extensions/sandbox-runtime.ts", import.meta.url);
  const source = `import { buildSandboxFilesystem } from ${JSON.stringify(runtime.href)};
    import { loadPolicy } from ${JSON.stringify(new URL("../extensions/policy.ts", import.meta.url).href)};
    const cwd = process.cwd();
    const rules = loadPolicy(cwd, false).defaultSandbox();
    for (const platform of ["linux", "darwin"]) buildSandboxFilesystem(rules, cwd, [], platform);`;
  const probe = spawnSync(process.execPath, ["--input-type=module", "-e", source], { encoding: "utf8" });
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
  process.env.HOME = home;
  t.after(() => { if (prior === undefined) delete process.env.HOME; else process.env.HOME = prior; });
  const key = join(ssh, "id_ed25519.pub");
  const privateKey = join(ssh, "id_ed25519");
  const directory = join(ssh, "authorized_keys");
  const alias = join(ssh, "known_hosts");
  writeFileSync(key, "public fixture");
  writeFileSync(privateKey, "private fixture");
  mkdirSync(directory);
  symlinkSync(privateKey, alias);
  for (const project of [cwd, home]) {
    const rules = loadPolicy(project, false).defaultSandbox();
    assert.equal(rules.path([key], true, "read"), "allow");
    assert.equal(rules.path([key], true, "write"), "deny");
    for (const path of [privateKey, directory, alias, join(ssh, "id_rsa.pub")]) assert.equal(rules.path([path], true, "read"), "deny");
    const linux = buildSandboxFilesystem(rules, project, [], "linux");
    assert.ok(linux.denyRead.includes(ssh));
    assert.ok(linux.denyWrite.includes(key));
    assert.deepEqual(linux.allowRead.filter((path) => path.startsWith(`${ssh}/`)), [key]);
    const mac = buildSandboxFilesystem(rules, project, [], "darwin");
    assert.ok(mac.denyRead.includes(ssh));
    assert.ok(mac.allowRead.includes(`${key.slice(0, -1)}[b]`));
  }
});

test("buildSandboxFilesystem compiles Linux read-only glob snapshots only within a durable denial", (t) => {
  const { cwd, rules } = fixture(t, { default: { sandbox: { filesystem: {
    vault: "deny", "vault/**/*.p[ue]b": "public",
  } } }, public: { sandbox: { filesystem: { "vault/**/*.p[ue]b": "allowRead" } } } });
  const vault = join(cwd, "vault");
  mkdirSync(join(vault, "nested"), { recursive: true });
  const allowed = join(vault, "nested", "one.pub");
  writeFileSync(allowed, "fixture");
  writeFileSync(join(vault, "hidden.pem"), "fixture");
  const compiled = buildSandboxFilesystem(rules, cwd, [], "linux");
  assert.ok(compiled.denyRead.includes(vault));
  assert.deepEqual(compiled.allowRead.filter((path) => path.startsWith(`${vault}/`)), [allowed]);
  assert.equal(compiled.allowWrite.includes(allowed), false);
  writeFileSync(join(vault, "late.pub"), "late fixture");
  assert.equal(compiled.allowRead.includes(join(vault, "late.pub")), false);
  const noDeny = fixture(t, { default: { sandbox: { filesystem: { "vault/*.pub": "allowRead" } } } });
  assert.throws(() => buildSandboxFilesystem(noDeny.rules, noDeny.cwd, [], "linux"), /existing literal read-denied directory/);
  const nestedDeny = fixture(t, { default: { sandbox: { filesystem: {
    vault: "deny", "vault/late.pub": "deny", "vault/*.pub": "allowRead",
  } } } });
  mkdirSync(join(nestedDeny.cwd, "vault"));
  assert.throws(() => buildSandboxFilesystem(nestedDeny.rules, nestedDeny.cwd, [], "linux"), /existing literal read-denied directory/);
  mkdirSync(join(vault, "dir.pub"));
  assert.throws(() => buildSandboxFilesystem(rules, cwd, [], "linux"), /regular file/);
});

test("buildSandboxFilesystem retains representable live macOS globs and rejects conflicting overlaps", { skip: process.platform !== "darwin" }, (t) => {
  const { cwd, rules } = fixture(t, { default: { sandbox: { filesystem: { "src/**/secret?.[pt]em": "deny" } } } });
  const glob = join(cwd, "src/**/secret?.[pt]em");
  const mac = buildSandboxFilesystem(rules, cwd, [], "darwin");
  assert.ok(mac.denyRead.includes(glob));
  assert.ok(mac.denyWrite.includes(glob));
  assert.throws(() => buildSandboxFilesystem(rules, cwd, [], "linux"), /only supports read-only glob snapshots/);
  const conflict = fixture(t, { default: { sandbox: { filesystem: { "src/**/*.pem": "deny", "src/keys": "allow" } } } });
  assert.throws(() => buildSandboxFilesystem(conflict.rules, conflict.cwd, [], "darwin"), /glob may overlap/);
});

test("buildSandboxNetwork detects pinned and local support for scoped SOCKS and exact Unix sockets", (t) => {
  const defaults = fixture(t).rules;
  assert.deepEqual(buildSandboxNetwork(defaults).allowUnixSockets, []);
  const socks = fixture(t, { default: { sandbox: { unauthenticatedSocksProxy: { "api.example.test": "allow" } } } });
  const capable = "filterUnauthenticatedSocksDestination" in NetworkConfigSchema.shape;
  if (requireLiveSandbox) assert.ok(capable, "Release validation requires runtime scoped SOCKS authorization");
  if (capable) {
    const network = buildSandboxNetwork(socks.rules);
    assert.equal(network.filterUnauthenticatedSocksDestination("api.example.test", 443), true);
    assert.equal(network.filterUnauthenticatedSocksDestination("other.example.test", 443), false);
  } else assert.throws(() => buildSandboxNetwork(socks.rules), /requires a sandbox runtime.*pinned runtime/);
  if (process.platform !== "darwin") return;
  const subtrees = fixture(t, { default: { sandbox: { unixSockets: { "socket-dir/**": "allow" } } } });
  assert.deepEqual(buildSandboxNetwork(subtrees.rules).allowUnixSockets, [join(subtrees.cwd, "socket-dir")]);
  const exact = fixture(t, { default: { sandbox: { unixSockets: { "endpoint.sock": "allow" } } } });
  const supportsExactSockets = "allowUnixSocketPaths" in NetworkConfigSchema.shape;
  if (requireLiveSandbox) assert.ok(supportsExactSockets, "Release validation requires runtime exact Unix socket grants");
  if (supportsExactSockets) {
    const network = buildSandboxNetwork(exact.rules);
    assert.deepEqual(network.allowUnixSockets, []);
    assert.deepEqual(network.allowUnixSocketPaths, [join(exact.cwd, "endpoint.sock")]);
  } else assert.throws(() => buildSandboxNetwork(exact.rules), /require a runtime with literal/);
  const overlap = fixture(t, { default: { sandbox: { unixSockets: { "socket-dir/**": "allow", "socket-dir/blocked.sock": "deny" } } } });
  assert.throws(() => buildSandboxNetwork(overlap.rules), /overlapping sandbox Unix socket policy/);
  symlinkSync("target", join(exact.cwd, "endpoint.sock"));
  assert.throws(() => buildSandboxNetwork(exact.rules), /unaliased path/);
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

test("buildSandboxNetwork routes compiled no-auth decisions through a capable local SOCKS listener", {
  skip: process.platform !== "darwin" || !("filterUnauthenticatedSocksDestination" in NetworkConfigSchema.shape),
}, async (t) => {
  const { rules } = fixture(t, { default: { sandbox: {
    unauthenticatedSocksProxy: { "scope.example.test": "allow" },
    network: { "scope.example.test": "deny" },
  } } });
  const manager = createSandboxManager();
  t.after(() => manager.reset());
  const ordinary = [];
  const authorize = sandboxNetworkFilter(rules, async () => assert.fail("unexpected prompt"), new AbortController().signal);
  await manager.initialize({ network: buildSandboxNetwork(rules), filesystem: { denyWrite: [], denyRead: [], allowWrite: [] } },
    (target) => { ordinary.push(target.host); return authorize(target); });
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
  assert.deepEqual(await request("not-scoped.example.test"), Buffer.from([5, 0, 5, 2]));
  assert.deepEqual(ordinary, []);
  assert.deepEqual(await request("scope.example.test"), Buffer.from([5, 0, 5, 2]));
  assert.deepEqual(ordinary, ["scope.example.test"]);
});

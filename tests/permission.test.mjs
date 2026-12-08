import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { setImmediate } from "node:timers/promises";
import test, { beforeEach } from "node:test";
import permission from "../extensions/permission.ts";
import { loadPolicy } from "../extensions/policy.ts";

const sessionChoice = "Allow in this session";
const scopeKey = "PI_NVIM_SCOPE_FILE";
const pickerKey = "PI_PERMISSION_GROUPS_PI2_PICKER";
const agentDirKey = "PI_CODING_AGENT_DIR";
let dirs;
const ordinaryOptions = ["Allow", "Deny", sessionChoice, "Deny with Reason"];

beforeEach((t) => {
  for (const key of [scopeKey, pickerKey, agentDirKey]) {
    const previous = process.env[key];
    delete process.env[key];
    t.after(() => {
      if (previous === undefined) delete process.env[key];
      else process.env[key] = previous;
    });
  }
  const root = mkdtempSync(join(tmpdir(), "pi-permission-groups-"));
  dirs = { agent: join(root, "agent"), project: join(root, "project") };
  process.env[agentDirKey] = dirs.agent;
  t.after(() => rmSync(root, { recursive: true, force: true }));
});

function configPath(scope) {
  const root = scope === "global" ? dirs.agent : join(dirs.project, ".pi");
  return join(root, "extensions", "pi-permission-groups", "config.json");
}

function config(scope, value) {
  const path = configPath(scope);
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, typeof value === "string" ? value : JSON.stringify(value));
}

function setup(policy, mode = "rpc", trusted = true) {
  if (policy) config("global", policy);
  const handlers = new Map();
  const pi = { on: (event, handler) => handlers.set(event, handler) };
  permission(pi);
  const dialogs = [];
  const dialog = (kind) => (title, options) => new Promise((resolve, reject) => {
    dialogs.push({ kind, title, options, resolve, reject });
  });
  const notifications = [];
  const ctx = {
    cwd: dirs.project, isProjectTrusted: () => trusted, hasUI: true, mode,
    ui: { select: dialog("select"), input: dialog("input"), notify: (...args) => notifications.push(args) },
  };
  const call = (toolName, input, event = {}, context = ctx) => handlers.get("tool_call")({ toolName, input, ...event }, context);
  const sessionStart = () => handlers.get("session_start")({}, ctx);
  sessionStart();
  return { call, dialogs, notifications, sessionStart, messageEnd: handlers.get("message_end") };
}

test("Pi2 ignores the legacy picker flag and serializes standard selects, reason input and diff review", { timeout: 2000 }, async () => {
  process.env[scopeKey] = "/mock/pi2-scope.json";
  process.env[pickerKey] = "1";
  const { call, dialogs } = setup();
  const input = { command: "echo  hello\tworld\n" };
  const first = call("bash", input);
  const diff = call("write", { path: "a.txt", content: "hello" }, { parentToolCallId: "parent" });
  const last = call("read", { path: "a.txt" });
  await setImmediate();
  assert.equal(dialogs.length, 1);
  assert.deepEqual(dialogs[0].options, ordinaryOptions);
  assert.equal(dialogs[0].title, `Allow bash?\n\n${JSON.stringify(input, null, 2)}`);

  dialogs[0].resolve("Deny with Reason");
  await setImmediate();
  assert.deepEqual(dialogs.map(({ kind }) => kind), ["select", "input"]);
  assert.equal(dialogs[1].title, "Reason for denying bash");

  dialogs[1].resolve(" not now ");
  assert.deepEqual(await first, { block: true, reason: "[rejected] not now" });
  await setImmediate();
  assert.equal(dialogs.length, 3);
  assert.deepEqual(dialogs[2].options, ["Accept", "Reject"]);
  assert.deepEqual(JSON.parse(dialogs[2].title), {
    prompt: "write: a.txt", toolName: "write", toolInput: { path: "a.txt", content: "hello" },
  });

  dialogs[2].resolve("Accept"); // A plain select response cannot approve a write.
  assert.equal((await diff).terminate, true);
  await setImmediate();
  assert.equal(dialogs.length, 4);
  dialogs[3].resolve("Allow");
  assert.equal(await last, undefined);
});

test("stock Pi2 has a readable menu and leaves an approved write to the frontend", { timeout: 2000 }, async () => {
  process.env[scopeKey] = "/mock/pi2-scope.json";
  const { call, dialogs, messageEnd } = setup();
  const read = call("read", { path: "two spaces.txt" });
  await setImmediate();
  assert.deepEqual(dialogs[0].options, ordinaryOptions);
  assert.equal(dialogs[0].title, 'Allow read?\n\n{\n  "path": "two spaces.txt"\n}');
  dialogs[0].resolve("Allow");
  assert.equal(await read, undefined);

  const write = call("write", { path: "a.txt", content: "hello" }, { toolCallId: "write-id" });
  await setImmediate();
  assert.deepEqual(dialogs[1].options, ["Accept", "Reject"]);
  dialogs[1].resolve(JSON.stringify({ result: "Accepted" }));
  assert.deepEqual(await write, {
    block: true, reason: "[accepted] User approved write to a.txt. Changes applied as proposed.",
  });
  const message = { role: "toolResult", toolCallId: "write-id", isError: true };
  assert.deepEqual(messageEnd({ message }), { message: { ...message, isError: false } });
  assert.equal(messageEnd({ message }), undefined);
});

for (const mode of ["tui", "rpc"]) {
  test(`${mode} outside Pi2 validates edit/write and only offers ordinary exact approvals`, { timeout: 2000 }, async () => {
    // Neither the picker flag alone nor an inherited Pi2 scope in the TUI is enough.
    process.env[scopeKey] = mode === "tui" ? "/mock/inherited-scope.json" : "";
    process.env[pickerKey] = "1";
    const { call, dialogs } = setup(undefined, mode);
    for (const [tool, input, changed, invalid] of [
      ["write", { path: "a.txt", content: "one" }, { path: "a.txt", content: "two" }, { path: "a.txt" }],
      ["edit", { path: "a.txt", edits: [{ oldText: "one", newText: "two" }] },
        { path: "a.txt", edits: [{ oldText: "one", newText: "three" }] }, { path: "a.txt", edits: [] }],
    ]) {
      const index = dialogs.length;
      assert.match((await call(tool, invalid)).reason, /Invalid/);
      const first = call(tool, input);
      await setImmediate();
      assert.equal(dialogs.length, index + 1);
      assert.deepEqual(dialogs[index].options, ordinaryOptions);
      assert.equal(dialogs[index].title, `Allow ${tool}?\n\n${JSON.stringify(input, null, 2)}`);
      dialogs[index].resolve(sessionChoice);
      assert.equal(await first, undefined);
      assert.equal(await call(tool, structuredClone(input)), undefined);

      const next = call(tool, changed);
      await setImmediate();
      assert.equal(dialogs.length, index + 2);
      dialogs[index + 1].resolve(JSON.stringify({ result: "Accepted" }));
      assert.equal((await next).block, true);
    }
  });
}

test("checks the full session grant inside the queue and clears it on session start", { timeout: 2000 }, async () => {
  const { call, dialogs, sessionStart } = setup();
  const input = { command: "echo  hi", nested: { count: 1, args: [true, null] } };
  const reordered = { nested: { args: [true, null], count: 1 }, command: "echo  hi" };
  const first = call("bash", input);
  const next = call("bash", reordered);
  await setImmediate();
  dialogs[0].resolve(sessionChoice);
  assert.equal(await first, undefined);
  assert.equal(await next, undefined);
  assert.equal(dialogs.length, 1);

  input.command = "echo hi";
  for (const [tool, args] of [
    ["other", reordered],
    ["bash", input],
    ["bash", { ...reordered, nested: { args: [null, true], count: 1 } }],
    ["bash", { ...reordered, nested: { args: [true, null], count: "1" } }],
    ["bash", { ...reordered, nested: { args: [true, null] } }],
    // JSON.stringify omits this key, but it must not inherit a grant.
    ["bash", { ...reordered, extra: undefined }],
    ["bash", { ...reordered, extra: null }],
  ]) {
    const dialogIndex = dialogs.length;
    const pending = call(tool, args);
    await setImmediate();
    assert.equal(dialogs.length, dialogIndex + 1);
    dialogs[dialogIndex].resolve(undefined);
    assert.equal((await pending).block, true);
  }
  assert.equal(await call("bash", reordered), undefined);
  assert.match((await call("bash", reordered, {}, { hasUI: false, mode: "print" })).reason, /interactive UI/);

  sessionStart();
  const dialogIndex = dialogs.length;
  const newSession = call("bash", reordered);
  await setImmediate();
  assert.equal(dialogs.length, dialogIndex + 1);
  dialogs[dialogIndex].resolve(undefined);
  assert.equal((await newSession).block, true);
});

test("a pending approval cannot populate the next session's grants", { timeout: 2000 }, async () => {
  const { call, dialogs, sessionStart } = setup();
  const first = call("read", { path: "a.txt" });
  await setImmediate();
  sessionStart();
  const next = call("read", { path: "a.txt" });
  dialogs[0].resolve(sessionChoice);
  assert.equal(await first, undefined);
  await setImmediate();
  assert.equal(dialogs.length, 2);
  dialogs[1].resolve(undefined);
  assert.equal((await next).block, true);
});

test("initial nested miss goes straight to filesystem without trying weaker tool rules", async () => {
  const { call, notifications } = setup({ groups: { default: {
    tools: { "read*": "deny", read: { "docs/*.md": "allow", "docs/private.md": "deny" } },
    filesystem: { "manual/**": "allow" },
  } } });
  const noUI = { hasUI: false, mode: "print" };
  const read = (tool, path) => call(tool, { path }, {}, noUI);
  assert.equal(await read("read", "docs/a.md"), undefined);
  assert.equal(await read("read", "manual/deep/a.md"), undefined);
  assert.match((await read("read", "docs/private.md")).reason, /policy denied/);
  assert.match((await read("read", "docs/deep/a.md")).reason, /interactive UI/);
  assert.match((await read("reader", "docs/a.md")).reason, /policy denied/);
  assert.deepEqual(notifications, []);
});

test("failed named branches resume ranked default candidates without replay", async () => {
  const path = "docs/private.md";
  const { call, notifications, dialogs } = setup({ groups: {
    default: {
      tools: {
        "r*": "broadTool",
        "rea?": "specificTool",
        "re*": { "other/*": "deny" },
        read: { "docs/**": "broadArg", "docs/*.md": "specificArg", [path]: "chain" },
      },
      filesystem: { "docs/**": "allow", "docs/*.md": "specificFs", [path]: "fsExact" },
    },
    chain: {
      tools: { "read*": "deny", read: { "docs/**": "deny", [path]: "empty" } },
      filesystem: { [path]: "deny" },
    },
    empty: {}, specificArg: {}, broadArg: {}, specificTool: {}, broadTool: {},
    fsExact: { tools: { read: "chain" } }, specificFs: {},
  } });
  assert.equal(await call("read", { path }), undefined);
  assert.deepEqual(notifications, ["chain", "specificArg", "broadArg", "specificTool", "broadTool", "fsExact", "specificFs"]
    .map((group) => [`Permission policy (global): group "${group}" could not resolve.`, "warning"]));
  assert.deepEqual(dialogs, []);
});

test("named group can use its best filesystem match when its tool subject misses", () => {
  config("global", { groups: {
    default: { tools: { read: "named" } },
    named: {
      tools: { read: { "other/**": "deny" }, "re*": "deny" },
      filesystem: { "**": "deny", "docs/*.md": "allow" },
    },
  } });
  assert.equal(loadPolicy(dirs.project, true)("read", { path: "docs/a.md" }), "allow");
});

test("headless warnings use stderr and omit raw arguments", async (t) => {
  config("project", { groups: {
    default: { tools: { bash: "unresolved", "ba*": "allow" } }, unresolved: {},
  } });
  const stderr = t.mock.method(process.stderr, "write", () => true);
  const { call, notifications } = setup();
  assert.equal(await call("bash", { command: "sensitive argument" }, {}, { hasUI: false, mode: "json" }), undefined);
  assert.deepEqual(stderr.mock.calls.map(({ arguments: [message] }) => message), [
    'Permission policy (project): group "unresolved" could not resolve.\n',
  ]);
  assert.deepEqual(notifications, []);
});

test("legacy fallbacks are ignored regardless of value, including cycles and missing groups", () => {
  config("global", { groups: {
    default: { tools: { bash: "branch", "ba*": "allow", read: "readPaths" }, fallback: "deny" },
    branch: { fallback: "default" },
    readPaths: { filesystem: { "docs/**": "allow" }, fallback: "unknown" },
    unused: { fallback: { malformed: true } },
    allow: { fallback: 3 },
  } });
  const policy = loadPolicy(dirs.project, true);
  assert.equal(policy("bash", {}), "allow");
  assert.equal(policy("read", { path: "docs/a.md" }), "allow");
  assert.equal(policy("read", { path: "other.md" }), "ask");
  assert.equal(policy("ls", {}), "ask");
});

test("the most specific matching glob wins in every rule map", async () => {
  const { call } = setup({ groups: { default: {
    tools: {
      "tool-*": "allow", "tool-admin-*": "deny",
      "tie-a*": "deny", "tie-*z": "allow",
      read: { "src/**/secret.txt": "allow", "src/private/*.txt": "deny" },
      bash: { "echo a?*": "allow", "echo *": "deny" },
      powershell: { "Get-*": "allow", "Get-Item *": "deny" },
    },
    filesystem: { "docs/**": "allow", "docs/private/*": "deny" },
  } } });
  const noUI = { hasUI: false, mode: "print" };
  for (const [tool, input] of [
    ["tool-admin-list", {}], ["tie-az", {}], ["read", { path: "src/private/secret.txt" }],
    ["read", { path: "docs/private/todo" }], ["bash", { command: "echo ab" }],
    ["powershell", { command: "Get-Item docs" }],
  ]) assert.match((await call(tool, input, {}, noUI)).reason, /policy denied/, tool);
  assert.equal(await call("read", { path: "src/public/secret.txt" }, {}, noUI), undefined);
});

test("trusted project rules override global defaults but not deny without opt-in", async () => {
  const global = { groups: { default: { tools: { read: "deny", "*": "allow" } } } };
  config("project", { groups: { default: { tools: { read: "allow", write: "ask" } } } });
  const { call, sessionStart } = setup(global);
  const noUI = { hasUI: false, mode: "print" };
  const write = { path: "a", content: "b" };
  assert.match((await call("read", {}, {}, noUI)).reason, /policy denied/);
  assert.match((await call("write", write, {}, noUI)).reason, /interactive UI/);
  assert.equal(await call("bash", {}, {}, noUI), undefined);

  config("global", { ...global, allowProjectOverrideGlobalDeny: true });
  assert.match((await call("read", {}, {}, noUI)).reason, /policy denied/);
  sessionStart();
  assert.equal(await call("read", {}, {}, noUI), undefined);
  const untrusted = setup(undefined, "rpc", false);
  assert.match((await untrusted.call("read", {}, {}, noUI)).reason, /policy denied/);
  assert.equal(await untrusted.call("write", write, {}, noUI), undefined);
});

test("invalid configuration fails closed", async () => {
  const { call, notifications, sessionStart } = setup({ groups: { default: { tools: { read: "allow" } } } });
  for (const [value, error] of [
    ["{", /Expected|Unexpected/],
    [{ groups: { default: { tools: { read: { "*": "missing" } } } } }, /unknown group/],
    [{ groups: { default: { filesystem: { "**": "loop" } }, loop: { tools: { read: "default" } } } }, /cycle/],
    [{ groups: { default: { filesystem: { "**": false } } } }, /expected a group name/],
    [{ groups: { default: {}, allow: { tools: { read: "deny" } } } }, /terminal/],
    [{ groups: {}, allowProjectOverrideGlobalDeny: true }, /unknown key/],
    [{ groups: { default: { tools: { ls: { "*": "allow" } } } } }, /object rules/],
  ]) {
    config("project", value);
    sessionStart();
    const blocked = await call("read", { path: "a" });
    assert.match(blocked.reason, /Unable to load permission policy/);
    assert.match(blocked.reason, error);
    assert.ok(blocked.reason.includes(configPath("project")));
    assert.equal(notifications.at(-1)[1], "error");
  }
  rmSync(configPath("project"));
  rmSync(configPath("global"));
  symlinkSync(join(dirs.agent, "missing.json"), configPath("global"));
  sessionStart();
  assert.match((await call("read", { path: "a" })).reason, /Unable to load permission policy/);
  rmSync(configPath("global"));
  sessionStart();
  assert.match((await call("read", { path: "a" }, {}, { hasUI: false })).reason, /interactive UI/);
});

test("builtin denies common credential paths only for file tools", () => {
  const policy = loadPolicy(dirs.project, true);
  for (const tool of ["read", "write", "edit"]) {
    for (const path of [
      ".env", ".env.example", "config/.env.local", "a/.ssh", "a/.gnupg/pubring.kbx",
      "a/.aws/credentials", "C:\\Users\\me\\.kube\\config", ".netrc", ".npmrc", "server.pem",
      "data/server.key", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "a\\..\\.env",
    ]) assert.equal(policy(tool, { path }), "deny", `${tool}: ${path}`);
    for (const path of [
      "app.env", ".envrc", "env.example", ".ssh-backup/config", ".awstats/file", ".gnupg.txt",
      ".kubeconfig", ".netrc.bak", ".npmrc-template", "server.pem.txt", "server.key.pub",
      "id_rsa.pub", "my_id_rsa", "docs/.aws/../notes.md", "docs/.env/example.txt",
    ]) assert.equal(policy(tool, { path }), "ask", `${tool}: ${path}`);
  }
  assert.equal(loadPolicy(join(dirs.project, ".ssh"), true)("read", { path: "config" }), "deny");
  for (const tool of ["bash", "powershell", "other"]) {
    assert.equal(policy(tool, { path: ".env", command: "cat .env" }), "ask");
  }
  assert.equal(policy("read", { path: null }), "ask");
});

test("builtin runs only when both scopes fail to decide", () => {
  config("global", { groups: { default: { filesystem: {
    ".env.global": "allow", ".env.ask": "ask", ".env.denied": "deny",
  } } } });
  config("project", { groups: { default: { filesystem: {
    ".env.project": "allow", ".env.denied": "allow",
  } } } });
  const policy = loadPolicy(dirs.project, true);
  assert.equal(policy("read", { path: ".env.global" }), "allow");
  assert.equal(policy("read", { path: ".env.ask" }), "ask");
  assert.equal(policy("read", { path: ".env.project" }), "allow");
  assert.equal(policy("read", { path: ".env.denied" }), "deny");
  assert.equal(policy("read", { path: ".env.example" }), "deny");
  assert.equal(loadPolicy(dirs.project, false)("read", { path: ".env.project" }), "deny");
  // Normalization is not applied to configured matches.
  assert.equal(policy("read", { path: "./.env.global" }), "deny");
});

test("command globs match the raw line, including whitespace and slashes", async () => {
  const { call } = setup({ groups: { default: {
    tools: { bash: { "echo  *": "allow" }, "power*": { "Get-Item */**": "allow" } },
  } } });
  const noUI = { hasUI: false, mode: "print" };
  assert.equal(await call("bash", { command: "echo  hi" }, {}, noUI), undefined);
  assert.equal(await call("powershell", { command: "Get-Item docs/a" }, {}, noUI), undefined);
  assert.match((await call("bash", { command: "echo hi" }, {}, noUI)).reason, /interactive UI/);
  assert.match((await call("bash", { command: "echo  a/b" }, {}, noUI)).reason, /interactive UI/);
});

test("nested calls can request approval through their RPC UI", { timeout: 2000 }, async () => {
  const { call, dialogs } = setup();
  const child = call("read", { path: "child.txt" }, { parentToolCallId: "subagent" });
  await setImmediate();
  assert.deepEqual(dialogs[0].options, ordinaryOptions);
  dialogs[0].resolve("Allow");
  assert.equal(await child, undefined);
});

test("allow bypasses diff, but edit and write still validate inputs", { timeout: 2000 }, async () => {
  process.env[scopeKey] = "/mock/pi2-scope.json";
  const { call, dialogs } = setup({ groups: { default: { tools: {
    write: { "trusted/blocked.txt": "deny", "trusted/*.txt": "allow" },
    edit: { "trusted/*.txt": "allow" },
  } } } });
  const edits = [{ oldText: "before", newText: "after" }];
  const write = { path: "trusted/a.txt", content: "hello" };
  assert.equal(await call("write", write), undefined);
  assert.equal(await call("edit", { path: "trusted/a.txt", edits }), undefined);
  assert.deepEqual(await call("write", { ...write, path: "trusted/blocked.txt" }), {
    block: true, terminate: true, reason: "[rejected] Permission policy denied write.",
  });
  for (const mode of ["rpc", "json", "print"]) {
    assert.equal(await call("write", write, {}, { hasUI: false, mode }), undefined);
    const denied = await call("write", { ...write, path: "trusted/blocked.txt" }, {}, { hasUI: false, mode });
    assert.equal(denied.terminate, true);
    assert.match(denied.reason, /Permission policy denied/);
    const ask = await call("write", { ...write, path: "needs-review.txt" }, {}, { hasUI: false, mode });
    assert.match(ask.reason, /interactive UI/);
  }
  assert.equal(await call("write", write, {}, { hasUI: true, mode: "tui" }), undefined);
  assert.match((await call("write", { path: write.path })).reason, /Invalid write input/);
  assert.match((await call("edit", { path: write.path, edits: [] })).reason, /Invalid edit input/);
  assert.equal(dialogs.length, 0);

  for (const [tool, input] of [
    ["edit", { path: "other.txt", edits }],
    ["write", { ...write, path: "trusted/deep/a.txt" }],
  ]) {
    const dialogIndex = dialogs.length;
    const pending = call(tool, input);
    await setImmediate();
    assert.equal(dialogs.length, dialogIndex + 1);
    assert.deepEqual(dialogs[dialogIndex].options, ["Accept", "Reject"]);
    assert.deepEqual(JSON.parse(dialogs[dialogIndex].title), {
      prompt: `${tool}: ${input.path}`, toolName: tool, toolInput: input,
    });
    dialogs[dialogIndex].resolve(undefined);
    assert.equal((await pending).terminate, true);
  }
});

test("dialog errors and rejected turns do not strand later calls", { timeout: 2000 }, async () => {
  const { call, dialogs } = setup();
  const failure = call("bash", {});
  const unexpected = assert.rejects(call("write", { get path() { throw new Error("bad input"); } }), /bad input/);
  const later = call("ls", {});
  await setImmediate();
  dialogs[0].resolve("Deny with Reason");
  await setImmediate();
  dialogs[1].reject(new Error("input failed"));
  assert.deepEqual(await failure, { block: true, reason: "[rejected] Permission dialog failed for bash." });
  await unexpected;
  await setImmediate();
  assert.equal(dialogs.length, 3);
  dialogs[2].resolve("Allow");
  assert.equal(await later, undefined);
});

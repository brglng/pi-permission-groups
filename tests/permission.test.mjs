import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { EventEmitter, once } from "node:events";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { dirname, join, sep } from "node:path";
import { setImmediate } from "node:timers/promises";
import test, { beforeEach } from "node:test";
import { stripVTControlCharacters } from "node:util";
import { createEditToolDefinition, createWriteToolDefinition, initTheme } from "@earendil-works/pi-coding-agent";
import defaultConfig from "../extensions/default-config.json" with { type: "json" };
import { requestApproval, serveApprovals } from "../extensions/approval-relay.ts";
import permission from "../extensions/permission.ts";
import { loadPolicy } from "../extensions/policy.ts";

const sessionChoice = "Allow in this session";
const scopeKey = "PI_NVIM_SCOPE_FILE";
const pickerKey = "PI_PERMISSION_GROUPS_PI2_PICKER";
const agentDirKey = "PI_CODING_AGENT_DIR";
let dirs;
const ordinaryOptions = ["Allow", "Deny", sessionChoice, "Deny with Reason"];
const pi2Options = ["Allow", sessionChoice, "Deny"];

initTheme("dark", false);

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
  const commands = new Map();
  let resolveRenderer;
  const pi = {
    on: (event, handler) => handlers.set(event, handler),
    registerCommand: (name, command) => commands.set(name, command),
    registerToolRenderer: (resolver) => { resolveRenderer = resolver; },
  };
  permission(pi);
  const dialogs = [];
  const dialogEvents = new EventEmitter();
  function recordDialog(entry) {
    dialogs.push(entry);
    dialogEvents.emit("dialog", entry);
  }
  const dialog = (kind) => (title, options, uiOptions) => new Promise((resolve, reject) => {
    recordDialog({ kind, title, options, uiOptions, resolve, reject });
  });
  const notifications = [];
  let expanded = false;
  const theme = { fg: (_color, text) => text, bg: (_color, text) => text, bold: (text) => `\x1b[1m${text}\x1b[22m` };
  const bindings = { "app.tools.expand": "\x0f", "tui.select.up": "\x1b[A", "tui.select.down": "\x1b[B",
    "tui.select.confirm": "\r", "tui.select.cancel": "\x1b" };
  const kb = { matches: (data, binding) => data === bindings[binding] };
  const ctx = {
    cwd: dirs.project, isProjectTrusted: () => trusted, hasUI: true, mode,
    ui: {
      select: dialog("select"), input: dialog("input"), notify: (...args) => notifications.push(args),
      getToolsExpanded: () => expanded, setToolsExpanded: (value) => { expanded = value; },
      custom: (factory, options) => new Promise((resolve) => {
        let component;
        const done = (value) => {
          component?.dispose?.();
          resolve(value);
        };
        component = factory({ requestRender() {} }, theme, kb, done);
        recordDialog({ kind: "custom", options, render: (width = 100) => component.render(width).map((line) => line.trimEnd()).join("\n"),
          key: (data) => component.handleInput(data), resolve: done });
      }),
    },
  };
  const call = (toolName, input, event = {}, context = ctx) => handlers.get("tool_call")({ toolName, input, ...event }, context);
  const sessionStart = () => handlers.get("session_start")({}, ctx);
  sessionStart();
  return { call, dialogs, notifications, sessionStart, messageEnd: handlers.get("message_end"),
    startRelay: (t) => {
      const alias = randomUUID();
      ctx.sessionManager = { getSessionId: () => alias, getSessionFile: () => undefined };
      sessionStart();
      t.after(() => handlers.get("session_shutdown")());
      return alias;
    },
    nextDialog: async (signal) => (await once(dialogEvents, "dialog", { signal }))[0],
    command: (args) => commands.get("permission-groups").handler(args, ctx),
    getToolsExpanded: ctx.ui.getToolsExpanded,
    emit: (event, data) => handlers.get(event)?.(data, ctx),
    resolveRenderer: (toolName, renderer) => resolveRenderer(toolName, () => renderer) };
}

test("approval timeout is global, defaults to zero, and rejects invalid values", () => {
  assert.equal(loadPolicy(dirs.project, true).approvalTimeoutMs, 0);
  config("global", { approvalTimeoutMs: 1500, groups: {} });
  assert.equal(loadPolicy(dirs.project, true).approvalTimeoutMs, 1500);
  config("project", { approvalTimeoutMs: 0, groups: {} });
  assert.throws(() => loadPolicy(dirs.project, true), /approvalTimeoutMs/);
  config("global", { approvalTimeoutMs: -1, groups: {} });
  assert.throws(() => loadPolicy(dirs.project, false), /approvalTimeoutMs/);
});

const relayTestOptions = { skip: process.platform === "win32", timeout: 2000 };
const relayRequest = { cwd: "/workspace", tool: "bash", input: { command: "printf test" }, sessionDescription: "Exact command" };

test("approval relay only accepts a reply from the named live parent", relayTestOptions, async (t) => {
  const alias = randomUUID();
  const stop = serveApprovals([alias], 0, async (request) => {
    assert.deepEqual(request, relayRequest);
    return "Allow";
  });
  t.after(stop);
  assert.equal(await requestApproval(randomUUID(), relayRequest, 0), undefined);
  assert.equal(await requestApproval(alias, relayRequest, 0), "Allow");
  stop();
  assert.equal(await requestApproval(alias, relayRequest, 0), undefined);
});

test("a cancelled or timed-out request discards late approvals", relayTestOptions, async (t) => {
  const alias = randomUUID();
  let display;
  const stop = serveApprovals([alias], 0, (_request, signal) => new Promise((resolve) => display({ resolve, signal })));
  t.after(stop);
  for (const useTimeout of [false, true]) {
    const presented = new Promise((resolve) => { display = resolve; });
    const controller = new AbortController();
    const reply = requestApproval(alias, relayRequest, useTimeout ? 100 : 0, controller.signal);
    const { resolve, signal } = await presented;
    const disconnected = new Promise((done) => signal.addEventListener("abort", done, { once: true }));
    if (!useTimeout) controller.abort();
    assert.equal(await reply, undefined);
    await disconnected;
    resolve("Allow");
  }
});

test("forwarded TUI approvals use the ordinary preview, options, and shortcuts", relayTestOptions, async (t) => {
  const { call, nextDialog, notifications, startRelay } = setup(undefined, "tui");
  const alias = startRelay(t);
  const input = { command: "printf 'first line'\nprintf 'second line'" };
  const directShown = nextDialog(t.signal);
  const direct = call("bash", input);
  const directDialog = await directShown;
  const text = directDialog.render();
  assert.match(text, /╭[─]+╮[\s\S]*first line[\s\S]*second line[\s\S]*\[a\] Allow/);
  directDialog.key("a");
  assert.equal(await direct, undefined);

  const forwardedShown = nextDialog(t.signal);
  const forwarded = requestApproval(alias, { ...relayRequest, input, cwd: dirs.project }, 0);
  const forwardedDialog = await forwardedShown;
  assert.equal(forwardedDialog.kind, "custom");
  assert.equal(forwardedDialog.render(), text);
  assert.deepEqual(forwardedDialog.options, directDialog.options);
  assert.deepEqual(notifications, []);
  forwardedDialog.key("a");
  assert.equal(await forwarded, "Allow");
});

for (const native of [true, false]) {
  test(`forwarded ${native ? "Pi2 ask" : "generic select"} preserves the ordinary payload`, relayTestOptions, async (t) => {
    if (native) process.env[scopeKey] = "/mock/pi2-scope.json";
    const { call, nextDialog, notifications, startRelay } = setup({ approvalTimeoutMs: 1500, groups: {} });
    const alias = startRelay(t);
    const input = { command: "printf test\nprintf again" };
    const answer = native ? askAnswer(1) : "Allow";
    const directShown = nextDialog(t.signal);
    const direct = call("bash", input);
    const directDialog = await directShown;
    if (native) assert.equal(directDialog.title, "__pi_ask__");
    directDialog.resolve(answer);
    assert.equal(await direct, undefined);

    const forwardedShown = nextDialog(t.signal);
    const forwarded = requestApproval(alias, {
      ...relayRequest, cwd: "/child\nwork\t\x1b[31m\u202e", input,
      sessionDescription: "Approve this tool for the exact same command line.",
    }, 0);
    const forwardedDialog = await forwardedShown;
    assert.equal(forwardedDialog.title, directDialog.title);
    assert.deepEqual(forwardedDialog.options, directDialog.options);
    assert.equal(forwardedDialog.uiOptions.signal.aborted, false);
    assert.equal(forwardedDialog.uiOptions.timeout, 1500);
    assert.deepEqual(notifications, [["Subagent working directory: /child\\u{a}work\\u{9}\\u{1b}[31m\\u{202e}", "info"]]);
    forwardedDialog.resolve(answer);
    assert.equal(await forwarded, "Allow");
  });
}

test("relayed TUI cancellation closes the prompt and lets the permission queue recover", relayTestOptions, async (t) => {
  const { call, getToolsExpanded, nextDialog, startRelay } = setup(undefined, "tui");
  const alias = startRelay(t);
  const controller = new AbortController();
  const shown = nextDialog(t.signal);
  const pending = requestApproval(alias, { ...relayRequest, cwd: dirs.project }, 0, controller.signal);
  const dialog = await shown;
  const nextShown = nextDialog(t.signal);
  const next = call("bash", { command: "printf next" });
  controller.abort();
  assert.equal(await pending, undefined);

  const replacement = await nextShown;
  dialog.key("a");
  dialog.key("\x0f");
  assert.equal(getToolsExpanded(), false);
  assert.match(replacement.render(), /printf next/);
  replacement.key("a");
  assert.equal(await next, undefined);
});

test("forwarded TUI edit preview uses the child cwd and needs no transcript row", relayTestOptions, async (t) => {
  const { nextDialog, notifications, startRelay } = setup(undefined, "tui");
  const alias = startRelay(t);
  const cwd = join(dirs.project, "child");
  mkdirSync(cwd, { recursive: true });
  writeFileSync(join(dirs.project, "sample.txt"), "parent base\n");
  writeFileSync(join(cwd, "sample.txt"), "child base\n");
  const shown = nextDialog(t.signal);
  const pending = requestApproval(alias, {
    ...relayRequest, cwd, tool: "edit", input: { path: "sample.txt", edits: [{ oldText: "child base", newText: "proposed text" }] },
  }, 0);
  const dialog = await shown;
  assert.deepEqual(notifications, [[`Subagent working directory: ${cwd}`, "info"]]);
  for (let attempt = 0; attempt < 100 && !dialog.render().includes("proposed text"); attempt++) await setImmediate();
  const preview = stripVTControlCharacters(dialog.render());
  assert.match(preview, /edit sample\.txt[\s\S]*child base[\s\S]*proposed text[\s\S]*Allow edit\?/);
  assert.doesNotMatch(preview, /parent base/);
  dialog.key("a");
  assert.equal(await pending, "Allow");
  assert.equal(readFileSync(join(cwd, "sample.txt"), "utf8"), "child base\n");
});

test("slash command bypasses policy and all Pi2 approvals only while disabled", { timeout: 2000 }, async () => {
  process.env[scopeKey] = "/mock/pi2-scope.json";
  const { call, command, dialogs, notifications, sessionStart } = setup({
    groups: { default: { tools: { read: "deny" } } },
  });
  const read = () => call("read", { path: "notes.txt" });
  const write = () => call("write", { path: "notes.txt", content: "hello" });
  const bash = () => call("bash", { command: "echo hello" });

  assert.equal((await read()).block, true);
  await command(" disable ");
  assert.equal(notifications.at(-1)[1], "warning");
  assert.equal(await read(), undefined);
  assert.equal(await write(), undefined);
  assert.equal(await bash(), undefined);
  assert.equal(dialogs.length, 0);

  await command("enable extra");
  assert.match(notifications.at(-1)[0], /Usage:/);
  assert.equal(await read(), undefined);
  await command("enable");
  assert.equal((await read()).block, true);
  const diff = write();
  await setImmediate();
  assert.deepEqual(dialogs[0].options, ["Accept", "Reject"]);
  dialogs[0].resolve("Reject");
  assert.equal((await diff).block, true);

  await command("disable");
  sessionStart();
  assert.equal((await read()).block, true);
});

test("YOLO mode bypasses policy load errors without changing the loaded policy", async () => {
  const { call, command, dialogs } = setup("{");
  const read = () => call("read", { path: "notes.txt" });
  assert.match((await read()).reason, /Unable to load permission policy/);
  await command("disable");
  assert.equal(await read(), undefined);
  await command("enable");
  assert.match((await read()).reason, /Unable to load permission policy/);
  assert.equal(dialogs.length, 0);
});

test("Pi2 serializes ask floats and diff review without a second prompt for denial reasons", { timeout: 2000 }, async () => {
  process.env[scopeKey] = "/mock/pi2-scope.json";
  process.env[pickerKey] = "1";
  const { call, dialogs } = setup();
  const input = { command: "echo  hello\tworld\n" };
  const first = call("bash", input);
  const diff = call("write", { path: "a.txt", content: "hello" }, { parentToolCallId: "parent" });
  const last = call("read", { path: "../a.txt" });
  await setImmediate();
  assert.equal(dialogs.length, 1);
  assert.equal(dialogs[0].title, "__pi_ask__");

  dialogs[0].resolve(askAnswer(0, { selected: [], labels: [], custom: " not now " }));
  assert.deepEqual(await first, { block: true, reason: "[rejected] not now" });
  await setImmediate();
  assert.deepEqual(dialogs.map(({ kind }) => kind), ["select", "select"]);
  assert.deepEqual(dialogs[1].options, ["Accept", "Reject"]);
  assert.deepEqual(JSON.parse(dialogs[1].title), {
    prompt: "write: a.txt", toolName: "write", toolInput: { path: "a.txt", content: "hello" },
  });

  dialogs[1].resolve("Accept"); // A plain select response cannot approve a write.
  assert.equal((await diff).terminate, true);
  await setImmediate();
  assert.equal(dialogs.length, 3);
  dialogs[2].resolve(askAnswer(1));
  assert.equal(await last, undefined);
});

test("Pi2 leaves an approved write to the frontend", { timeout: 2000 }, async () => {
  process.env[scopeKey] = "/mock/pi2-scope.json";
  const { call, dialogs, messageEnd } = setup();
  const write = call("write", { path: "a.txt", content: "hello" }, { toolCallId: "write-id" });
  await setImmediate();
  assert.deepEqual(dialogs[0].options, ["Accept", "Reject"]);
  dialogs[0].resolve(JSON.stringify({ result: "Accepted" }));
  assert.deepEqual(await write, {
    block: true, reason: "[accepted] User approved write to a.txt. Changes applied as proposed.",
  });
  const message = { role: "toolResult", toolCallId: "write-id", isError: true };
  assert.deepEqual(messageEnd({ message }), { message: { ...message, isError: false } });
  assert.equal(messageEnd({ message }), undefined);
});

function askAnswer(index, overrides = {}) {
  return JSON.stringify({ v: 1, cancelled: false, answers: [{
    id: "permission", answered: true, selected: [index], labels: [pi2Options[index - 1]], ...overrides,
  }] });
}

test("Pi2 shell approvals show only the command in the preview", { timeout: 2000 }, async () => {
  process.env[scopeKey] = "/mock/pi2-scope.json";
  const { call, dialogs } = setup();
  for (const [toolName, command, preview] of [
    ["bash", 'echo "hello"\nprintf world', 'echo "hello" printf world'],
    ["powershell", 'Get-Item .\r\nWrite-Output "hello"', 'Get-Item . Write-Output "hello"'],
  ]) {
    const pending = call(toolName, { command, timeout: 31 });
    await setImmediate();
    const dialog = dialogs.at(-1);
    assert.equal(dialog.title, "__pi_ask__");
    assert.equal(JSON.parse(dialog.options[0]).questions[0].question, `Allow ${toolName}? ${preview}`);
    dialog.resolve(askAnswer(1));
    assert.equal(await pending, undefined);
  }
});

test("Pi2 uses the ask float for ordinary approvals and keeps file diff review", { timeout: 2000 }, async () => {
  process.env[scopeKey] = "/mock/pi2-scope.json";
  const { call, dialogs, sessionStart } = setup();
  const input = { query: 'two spaces  and\na "quote"\\path\r\nnext' };
  const first = call("other", input);
  await setImmediate();
  assert.equal(dialogs[0].title, "__pi_ask__");
  const { v, questions } = JSON.parse(dialogs[0].options[0]);
  assert.equal(v, 1);
  assert.equal(questions.length, 1);
  assert.equal(questions[0].id, "permission");
  assert.equal(questions[0].question, 'Allow other? {query: two spaces  and a "quote"\\path next}');
  assert.deepEqual(questions[0].options.map(({ label }) => label), pi2Options);
  assert.match(questions[0].options[1].description, /regardless of arguments/);
  dialogs[0].resolve(askAnswer(2));
  assert.equal(await first, undefined);
  assert.equal(await call("other", { query: "different" }), undefined);
  assert.equal(dialogs.length, 1);

  sessionStart();
  const changed = call("other", { query: "changed" });
  await setImmediate();
  dialogs[1].resolve(askAnswer(0, { selected: [], labels: [], custom: "Allow in this session" }));
  assert.deepEqual(await changed, { block: true, reason: `[rejected] ${sessionChoice}` });
  const again = call("other", { query: "changed" });
  await setImmediate();
  dialogs[2].resolve(askAnswer(3));
  assert.equal((await again).block, true);

  sessionStart();
  const next = call("other", input);
  await setImmediate();
  dialogs[3].resolve(askAnswer(1, { custom: null }));
  assert.equal(await next, undefined);

  for (const [tool, args] of [
    ["write", { path: "a.txt", content: "hello" }],
    ["edit", { path: "a.txt", edits: [{ oldText: "hello", newText: "world" }] }],
  ]) {
    const index = dialogs.length;
    const diff = call(tool, args);
    await setImmediate();
    assert.deepEqual(dialogs[index].options, ["Accept", "Reject"]);
    assert.equal(JSON.parse(dialogs[index].title).toolName, tool);
    dialogs[index].resolve(JSON.stringify({ result: "Rejected" }));
    assert.equal((await diff).block, true);
  }
});

test("Pi2 forwards the native stale-edit error without stopping the turn or writing", { timeout: 2000 }, async () => {
  process.env[scopeKey] = "/mock/pi2-scope.json";
  const { call, dialogs } = setup();
  mkdirSync(dirs.project, { recursive: true });
  const file = join(dirs.project, "sample.txt");
  writeFileSync(file, "current text\n");
  const stale = { path: "sample.txt", edits: [{ oldText: "stale text", newText: "replacement" }] };
  let nativeError;
  await assert.rejects(createEditToolDefinition(dirs.project).execute("native", stale), (error) => {
    nativeError = error.message;
    return true;
  });

  const failed = call("edit", stale, { toolCallId: "stale" });
  await setImmediate();
  dialogs[0].resolve("Reject");
  assert.deepEqual(await failed, { block: true, reason: nativeError });

  const valid = { ...stale, edits: [{ oldText: "current text", newText: "replacement" }] };
  const denied = call("edit", valid, { toolCallId: "denied" });
  await setImmediate();
  dialogs[1].resolve("Reject");
  assert.deepEqual(await denied, {
    block: true, terminate: true, reason: "[rejected] No diff review approval for sample.txt.",
  });
  assert.equal(readFileSync(file, "utf8"), "current text\n");
});

test("Pi2 ask cancellation and invalid replies block without prompting again", { timeout: 2000 }, async () => {
  process.env[scopeKey] = "/mock/pi2-scope.json";
  const { call, dialogs } = setup();
  for (const response of [
    undefined, "Allow", "not JSON", JSON.stringify({ v: 1, cancelled: true }),
    JSON.stringify({ v: 1, error: "unsupported" }),
    askAnswer(4), askAnswer(1, { custom: "Allow" }), askAnswer(1, { answered: false }),
    askAnswer(0, { selected: [], labels: [], custom: "   " }),
    askAnswer(1, { selected: [1, 2] }), askAnswer(1, { selected: [0] }),
    askAnswer(1, { labels: ["Deny"] }), askAnswer(2, { labels: ["Deny"] }), askAnswer(1, { id: "other" }),
  ]) {
    const index = dialogs.length;
    const pending = call("other", {});
    await setImmediate();
    assert.equal(dialogs[index].title, "__pi_ask__");
    dialogs[index].resolve(response);
    assert.equal((await pending).block, true);
    assert.equal(dialogs.length, index + 1);
  }
});

for (const mode of ["tui", "rpc"]) {
  test(`${mode} outside Pi2 validates edit/write and uses path-scoped approvals`, { timeout: 2000 }, async () => {
    // An inherited Pi2 scope does not affect the TUI.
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
      if (mode === "tui") {
        assert.equal(dialogs[index].kind, "custom");
        assert.doesNotMatch(dialogs[index].render(), /Approve this tool for the same path/);
        assert.match(dialogs[index].render(), /\[s\] Allow in this session/);
        dialogs[index].key("s");
      } else {
        assert.deepEqual(dialogs[index].options, ordinaryOptions);
        assert.equal(dialogs[index].title, `Allow ${tool}?\n\n${JSON.stringify(input, null, 2)}\n\n` +
          `${sessionChoice}: Approve this tool for the same path, regardless of other arguments.`);
        dialogs[index].resolve(sessionChoice);
      }
      assert.equal(await first, undefined);
      assert.equal(await call(tool, changed), undefined);
      assert.match((await call(tool, invalid)).reason, /Invalid/);

      const next = call(tool, { ...changed, path: "b.txt" });
      await setImmediate();
      assert.equal(dialogs.length, index + 2);
      dialogs[index + 1].resolve(JSON.stringify({ result: "Accepted" }));
      assert.equal((await next).block, true);
    }
  });
}

test("TUI shell permissions show command bodies and support shortcuts and navigation", { timeout: 2000 }, async () => {
  const { call, dialogs } = setup(undefined, "tui");
  const input = { command: "echo  hello\necho world\x1b\n  echo originally indented", timeout: 31 };
  const once = call("bash", input);
  await setImmediate();
  const first = dialogs[0];
  assert.deepEqual(first.options.blocked, { kind: "permission", message: "Allow bash?" });
  assert.match(first.render(), /│ echo  hello[^\n]*\n│ echo world\\u001b[^\n]*\n│ {3}echo originally indented/);
  assert.match(stripVTControlCharacters(first.render()), /Allow bash\?\n╭─+╮[\s\S]*╰─+╯\n → \[a\] Allow/);
  const unstyled = first.render().replaceAll("\x1b[1m", "").replaceAll("\x1b[22m", "");
  assert.doesNotMatch(unstyled, /command:|"command"|timeout/);
  assert.ok(!unstyled.includes("\x1b"));
  assert.deepEqual([...first.render().matchAll(/\[([asdr])\] ([^\n]+)/g)].map((m) => [m[1], m[2]]), [
    ["a", "Allow"], ["s", sessionChoice], ["d", "Deny"], ["r", "Deny with Reason"],
  ]);
  first.key("a");
  assert.equal(await once, undefined);

  const denied = call("bash", input);
  await setImmediate();
  dialogs[1].key("d");
  assert.equal((await denied).block, true);

  const withReason = call("powershell", { command: "Get-Item .", timeout: 31 });
  await setImmediate();
  assert.match(stripVTControlCharacters(dialogs[2].render()),
    /Allow powershell\?\n╭─+╮\n│ Get-Item \.[^\n]*\n╰─+╯\n → \[a\] Allow/);
  assert.doesNotMatch(dialogs[2].render(), /command:|"command"|timeout/);
  dialogs[2].key("r");
  await setImmediate();
  assert.equal(dialogs[3].kind, "input");
  dialogs[3].resolve("  not now  ");
  assert.deepEqual(await withReason, { block: true, reason: "[rejected] not now" });

  const session = call("bash", input);
  await setImmediate();
  dialogs[4].key("\x1b[B");
  assert.match(dialogs[4].render(), /→ \[s\] Allow in this session/);
  dialogs[4].key("\r");
  assert.equal(await session, undefined);
  assert.equal(await call("bash", { ...input, timeout: 32 }), undefined);

  const cancelled = call("bash", { ...input, command: "echo changed" });
  await setImmediate();
  dialogs[5].key("\x1b");
  assert.equal((await cancelled).block, true);
});

test("TUI boxes ordinary tool arguments with bold keys and aligned literal values", { timeout: 2000 }, async () => {
  const { call, dialogs } = setup(undefined, "tui");
  const pending = call("other", {
    query: 'quoted "value"\\path\nsecond line', nested: { count: 2 }, all: false, "語語語": 3,
  });
  await setImmediate();
  const prompt = dialogs[0];
  const output = prompt.render(44);
  assert.match(stripVTControlCharacters(output), /Allow other\?\n[\s\S]*regardless of arguments\.\n╭─{42}╮[\s\S]*╰─{42}╯\n → \[a\] Allow/);
  assert.ok(output.includes('│ \x1b[1mquery\x1b[22m:  quoted "value"\\path'));
  assert.match(output, /\n│ {9}second line/);
  assert.ok(output.includes("\x1b[1mcount\x1b[22m: 2"));
  assert.ok(output.includes("\x1b[1mall\x1b[22m:    false"));
  assert.ok(output.includes("\x1b[1m語語語\x1b[22m: 3"));
  prompt.key("d");
  assert.equal((await pending).block, true);
});

test("TUI defers native read and generic tool renderers until approval", { timeout: 2000 }, async () => {
  const { call, dialogs, emit, resolveRenderer } = setup({ groups: { default: { tools: { read: "ask" } } } }, "tui");
  const component = { render: () => ["native call"], invalidate() {} };
  const renderer = {
    renderShell: "self",
    renderCall: (_args, _theme, context) => {
      assert.equal(context.lastComponent, undefined);
      return component;
    },
    renderResult: () => component,
  };
  for (const [toolName, input] of [["read", { path: "sample.txt" }], ["another_tool", { query: "example" }]]) {
    const toolCallId = `${toolName}-id`;
    emit("message_update", { message: { role: "assistant", content: [
      { type: "toolCall", name: toolName, id: toolCallId },
    ] } });
    const native = toolName === "read" ? renderer : {};
    const wrapped = resolveRenderer(toolName, native);
    assert.equal(wrapped.renderShell, native.renderShell);
    assert.equal(wrapped.renderResult, native.renderResult);

    let invalidations = 0;
    const context = { toolCallId, invalidate: () => { invalidations++; } };
    const hidden = wrapped.renderCall(input, {}, context);
    assert.deepEqual(hidden.render(80), []);
    const permission = call(toolName, input, { toolCallId });
    await setImmediate();
    assert.equal(wrapped.renderCall(input, {}, context), hidden);
    assert.match(dialogs.at(-1).render(), /sample\.txt|example/);
    if (toolName === "read") assert.doesNotMatch(dialogs.at(-1).render(), /╭|\bpath:/);
    dialogs.at(-1).key("a");
    assert.equal(await permission, undefined);
    assert.equal(invalidations, 1);
    if (toolName === "read") {
      assert.equal(wrapped.renderCall(input, {}, { ...context, lastComponent: hidden }), component);
    } else {
      assert.equal(wrapped.renderCall, undefined); // Pi's own generic call renderer takes over.
    }
  }
});

test("TUI keeps denied previews hidden but leaves file previews and history alone", { timeout: 2000 }, async () => {
  const { call, dialogs, emit, resolveRenderer } = setup({ groups: { default: { tools: { read: "ask" } } } }, "tui");
  const component = { render: () => ["native call"], invalidate() {} };
  const renderer = { renderCall: () => component };
  const toolCallId = "denied-read";
  const context = { toolCallId, invalidate: () => assert.fail("Denied preview was revealed") };
  emit("tool_execution_start", { toolName: "read", toolCallId });
  const wrapped = resolveRenderer("read", renderer);
  assert.deepEqual(wrapped.renderCall({}, {}, context).render(80), []);
  const permission = call("read", { path: "sample.txt" }, { toolCallId });
  await setImmediate();
  dialogs[0].key("d");
  assert.equal((await permission).block, true);
  emit("tool_execution_end", { toolCallId });
  assert.deepEqual(wrapped.renderCall({}, {}, context).render(80), []);

  assert.equal(wrapped.renderCall({}, {}, { toolCallId: "historical" }), component);
  for (const toolName of ["edit", "write"]) {
    assert.equal(resolveRenderer(toolName, renderer).renderCall({}, {}, context), component);
  }
  assert.equal(setup().resolveRenderer("read", renderer), renderer);
});

test("TUI reveals a read preview without a dialog when policy allows it", async () => {
  const { call, dialogs, emit, resolveRenderer } = setup({ groups: { default: { tools: { read: "allow" } } } }, "tui");
  const toolCallId = "allowed-read";
  const input = { path: "sample.txt" };
  const component = { render: () => ["native read"], invalidate() {} };
  const renderer = { renderCall: () => component };
  emit("tool_execution_start", { toolName: "read", toolCallId });
  const wrapped = resolveRenderer("read", renderer);
  let invalidations = 0;
  const context = { toolCallId, invalidate: () => { invalidations++; } };
  assert.deepEqual(wrapped.renderCall(input, {}, context).render(80), []);
  assert.equal(await call("read", input, { toolCallId }), undefined);
  assert.equal(wrapped.renderCall(input, {}, context), component);
  assert.equal(invalidations, 1);
  assert.equal(dialogs.length, 0);
});

test("TUI shows one rendered file preview and falls back to Pi's renderer", { timeout: 2000 }, async () => {
  const { call, dialogs, emit, resolveRenderer, getToolsExpanded, sessionStart } = setup(undefined, "tui");
  for (const [tool, input] of [
    ["write", { path: "sample.txt", content: "proposed text" }],
    ["edit", { path: "sample.txt", edits: [{ oldText: "old", newText: "proposed text" }] }],
  ]) {
    const event = { toolCallId: tool };
    emit("tool_execution_start", { toolName: tool, ...event });
    const renderer = resolveRenderer(tool, { renderShell: "self", renderCall: (args, _theme, context) => ({
      render: () => [`native ${args.path}${context.expanded ? " expanded" : ""}`], invalidate() {},
    }) });
    let invalidations = 0;
    const context = { ...event, outputPad: 1, invalidate: () => { invalidations++; } };
    assert.deepEqual(renderer.renderCall(input, {}, context).render(80), ["native sample.txt"]);
    const changedInput = { ...input, path: "review-this.txt" };
    const file = call(tool, changedInput, event);
    await setImmediate();
    const prompt = dialogs.at(-1);
    assert.match(stripVTControlCharacters(prompt.render()), new RegExp(`native review-this.txt[\\s\\S]*Allow ${tool}\\?`));
    assert.doesNotMatch(prompt.render(), /sample\.txt|proposed text/);
    assert.deepEqual(renderer.renderCall(input, {}, context).render(80), []);
    const previous = getToolsExpanded();
    prompt.key("\x0f");
    assert.equal(getToolsExpanded(), !previous);
    assert.equal(stripVTControlCharacters(prompt.render()).includes("native review-this.txt expanded"), !previous);
    prompt.key("d");
    assert.equal((await file).block, true);
    assert.equal(invalidations, 2);
    assert.deepEqual(renderer.renderCall(input, {}, context).render(80), ["native sample.txt"]);
    emit("tool_execution_end", event);
    sessionStart();

    for (const [args, metadata] of [
      [input, { ...event, parentToolCallId: "parent" }],
      [{ ...input, path: "changed.txt" }, event],
      [input, { toolCallId: "unmatched" }],
    ]) {
      const fallback = call(tool, args, metadata);
      await setImmediate();
      const dialog = dialogs.at(-1);
      const preview = stripVTControlCharacters(dialog.render());
      assert.match(preview, new RegExp(`${args.path}[\\s\\S]*Allow ${tool}\\?`));
      if (tool === "write") assert.match(preview, /proposed text[\s\S]*Allow write\?/);
      assert.doesNotMatch(preview, /Proposed contents|Edit 1: (?:before|after)|"(?:path|content|edits|oldText|newText)"/);
      dialog.key("d");
      assert.equal((await fallback).block, true);
    }
  }
});

test("TUI renders Pi's write contents above approval even if the transcript is not painted", { timeout: 2000 }, async () => {
  const { call, dialogs, emit, resolveRenderer } = setup(undefined, "tui");
  const toolCallId = "builtin-write";
  const input = { path: "preview.txt", content: "first proposed line\nsecond proposed line" };
  emit("tool_execution_start", { toolName: "write", toolCallId });
  const pending = call("write", input, { toolCallId });
  await setImmediate();
  const prompt = dialogs[0];
  const renderer = resolveRenderer("write", createWriteToolDefinition(dirs.project));
  // The dialog was mounted before the transcript's call renderer ran.
  const theme = { fg: (_color, text) => text, bold: (text) => text };
  let invalidations = 0;
  const context = { toolCallId, cwd: dirs.project, outputPad: 1, state: {},
    invalidate: () => { invalidations++; } };
  assert.deepEqual(renderer.renderCall(input, theme, context).render(100), []);
  const preview = stripVTControlCharacters(prompt.render());
  assert.match(preview, /write preview\.txt[\s\S]*first proposed line[\s\S]*second proposed line[\s\S]*Allow write\?/);
  assert.doesNotMatch(preview, /Proposed contents|"content"/);
  assert.equal(preview.match(/first proposed line/g)?.length, 1);
  prompt.key("d");
  assert.equal((await pending).block, true);
  assert.equal(invalidations, 1);
  assert.match(renderer.renderCall(input, theme, context).render(100).join("\n"), /first proposed line/);
});

test("Pi2 session grants for reads and searches match only the path", { timeout: 2000 }, async () => {
  process.env[scopeKey] = "/mock/pi2-scope.json";
  const tools = ["read", "grep", "find", "fffind", "ffgrep", "ls"];
  const { call, dialogs } = setup({ groups: { default: { tools: {
    ...Object.fromEntries(tools.map((tool) => [tool, "ask"])),
    write: "deny",
  } } } });
  for (const tool of tools) {
    const index = dialogs.length;
    const usesPattern = tool !== "read" && tool !== "ls";
    const input = tool === "read" ? { path: "file.txt", offset: 1 }
      : usesPattern ? { pattern: "needle", limit: 1 } : { limit: 1 };
    const pending = call(tool, input);
    await setImmediate();
    assert.equal(dialogs.length, index + 1); // Previous tools cannot grant this call.
    assert.equal(dialogs[index].title, "__pi_ask__");
    assert.match(JSON.parse(dialogs[index].options[0]).questions[0].options[1].description, /same path, /);
    dialogs[index].resolve(askAnswer(2));
    assert.equal(await pending, undefined);
    const same = tool === "read" ? { path: "file.txt", offset: 5 }
      : { ...input, path: ".", limit: 5, sort: "mtime" };
    assert.equal(await call(tool, same), undefined);
    if (tool === "ls") assert.equal(await call(tool, { path: "" }), undefined);
    if (usesPattern) assert.equal(await call(tool, { ...same, pattern: "different" }), undefined);
    assert.equal(dialogs.length, index + 1);
    const changed = call(tool, { ...same, path: "elsewhere" });
    await setImmediate();
    assert.equal(dialogs.length, index + 2);
    dialogs[index + 1].resolve(askAnswer(3));
    assert.equal((await changed).block, true);
  }
  assert.match((await call("write", { path: "file.txt", content: "new" })).reason, /policy denied/);
});

test("a path-aware tool with no valid path cannot create a session grant", { timeout: 2000 }, async () => {
  const { call, dialogs } = setup();
  for (let index = 0; index < 2; index++) {
    const pending = call("read", { offset: 1 });
    await setImmediate();
    assert.equal(dialogs.length, index + 1);
    assert.match(dialogs[index].title, /No valid path/);
    dialogs[index].resolve(sessionChoice);
    assert.equal(await pending, undefined);
  }
});

test("tool-name-only grants cover queued calls with different arguments but not other tools or sessions", { timeout: 2000 }, async () => {
  const { call, dialogs, sessionStart } = setup({ groups: { default: { tools: { "*": "ask" } } } });
  const first = call("lookup", { query: "first" });
  const next = call("lookup", { query: "second", options: { limit: 10 } });
  await setImmediate();
  assert.match(dialogs[0].title, /regardless of arguments/);
  dialogs[0].resolve(sessionChoice);
  assert.equal(await first, undefined);
  assert.equal(await next, undefined);
  assert.equal(dialogs.length, 1);

  const other = call("lookup_other", { query: "first" });
  await setImmediate();
  assert.equal(dialogs.length, 2);
  dialogs[1].resolve("Deny");
  assert.equal((await other).block, true);

  sessionStart();
  const fresh = call("lookup", { query: "first" });
  await setImmediate();
  assert.equal(dialogs.length, 3);
  dialogs[2].resolve("Deny");
  assert.equal((await fresh).block, true);
});

test("execution grants match only the exact command or source", { timeout: 2000 }, async () => {
  const { call, dialogs } = setup({ groups: { default: { tools: { "*": "ask" } } } });
  for (const [tool, field, value] of [
    ["bash", "command", "echo first\necho second"],
    ["powershell", "command", "echo first\necho second"],
    ["codemode", "code", "text(1);\ntext(2);"],
  ]) {
    const before = dialogs.length;
    const first = call(tool, { [field]: value, timeout: 1, extra: { value: 1 } });
    await setImmediate();
    assert.match(dialogs[before].title, /exact same (command line|source code)/);
    dialogs[before].resolve(sessionChoice);
    assert.equal(await first, undefined);
    assert.equal(await call(tool, { [field]: value, timeout: 30, extra: { value: 2 } }), undefined);

    const different = call(tool, { [field]: `${value}\n` });
    await setImmediate();
    assert.equal(dialogs.length, before + 2);
    dialogs[before + 1].resolve("Deny");
    assert.equal((await different).block, true);
  }
});

test("execution calls without a valid command or source cannot create grants", { timeout: 2000 }, async () => {
  const { call, dialogs } = setup({ groups: { default: { tools: { "*": "ask" } } } });
  for (const [tool, input] of [["bash", {}], ["powershell", { command: 1 }], ["codemode", { code: " " }]]) {
    for (let index = 0; index < 2; index++) {
      const before = dialogs.length;
      const pending = call(tool, input);
      await setImmediate();
      assert.match(dialogs[before].title, /No valid command or source code/);
      dialogs[before].resolve(sessionChoice);
      assert.equal(await pending, undefined);
    }
  }
});

test("checks command grants inside the queue and clears them on session start", { timeout: 2000 }, async () => {
  const { call, dialogs, sessionStart } = setup();
  const input = { command: "echo  hi", timeout: 1, nested: { count: 1, args: [true, null] } };
  const reordered = { nested: { args: [true, null], count: 1 }, command: "echo  hi" };
  const first = call("bash", input);
  const next = call("bash", {
    ...reordered, timeout: 5, timeoutMs: 5000, timeout_ms: 5000, timeoutMinutes: 1, waitMs: 100,
    limit: 5, maxLines: 50,
  });
  await setImmediate();
  dialogs[0].resolve(sessionChoice);
  assert.equal(await first, undefined);
  assert.equal(await next, undefined);
  assert.equal(dialogs.length, 1);

  input.command = "echo hi";
  for (const [tool, args] of [["powershell", reordered], ["bash", input]]) {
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
  const first = call("read", { path: "../a.txt" });
  await setImmediate();
  sessionStart();
  const next = call("read", { path: "../a.txt" });
  dialogs[0].resolve(sessionChoice);
  assert.equal(await first, undefined);
  await setImmediate();
  assert.equal(dialogs.length, 2);
  dialogs[1].resolve(undefined);
  assert.equal((await next).block, true);
});

test("a path miss can use a less specific tool rule", async () => {
  const { call, notifications } = setup({ groups: { default: {
    tools: { "read*": "deny", read: { "docs/*.md": "allow", "docs/private.md": "deny" } },
  } } });
  const noUI = { hasUI: false, mode: "print" };
  const read = (tool, path) => call(tool, { path }, {}, noUI);
  assert.equal(await read("read", "docs/a.md"), undefined);
  assert.match((await read("read", "manual/deep/a.md")).reason, /policy denied/);
  assert.match((await read("read", "docs/private.md")).reason, /policy denied/);
  assert.match((await read("read", "docs/deep/a.md")).reason, /policy denied/);
  assert.match((await read("reader", "docs/a.md")).reason, /policy denied/);
  assert.deepEqual(notifications, []);
});

test("failed named branches resume ranked default candidates without replay", async () => {
  const path = "docs/private.md";
  const { call, notifications, dialogs } = setup({ groups: {
    default: {
      tools: {
        "*": "allow",
        "r*": "broadTool",
        "rea?": "specificTool",
        "re*": { "other/*": "deny" },
        read: { "docs/**": "broadArg", "docs/*.md": "specificArg", [path]: "chain" },
      },
    },
    chain: {
      tools: { "read*": "deny", read: { "docs/**": "deny", [path]: "empty" } },
    },
    empty: {}, specificArg: {}, broadArg: {}, specificTool: {}, broadTool: {},
  } });
  assert.equal(await call("read", { path }), undefined);
  assert.deepEqual(notifications, ["chain", "specificArg", "broadArg", "specificTool", "broadTool"]
    .map((group) => [`Permission policy (global): group "${group}" could not resolve.`, "warning"]));
  assert.deepEqual(dialogs, []);
});

test("named group miss returns control to the default group", () => {
  config("global", { groups: {
    default: { tools: { read: "named", "re*": "allow" } },
    named: { tools: { read: { "other/**": "deny" }, "re*": "deny" } },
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

test("file tools have independent path policies", () => {
  config("global", { groups: { default: { tools: {
    read: { [join(dirs.project, "docs", "**")]: "allow" },
    write: { [join(dirs.project, "docs", "**")]: "deny" },
    edit: { "docs/**": "ask", [join(dirs.project, "generated", "**")]: "allow" },
  } } } });
  const policy = loadPolicy(dirs.project, true);
  for (const path of ["docs/a.md", join(dirs.project, "docs", "a.md")]) {
    assert.equal(policy("read", { path }), "allow");
    assert.equal(policy("write", { path }), "deny");
    assert.equal(policy("edit", { path }), "ask");
  }
  assert.equal(policy("read", { path: "../docs/a.md" }), "ask");
  assert.equal(policy("write", { path: "../docs/a.md" }), "ask");
  assert.equal(policy("edit", { path: "generated/a.md" }), "allow");
  assert.equal(policy("write", { path: "generated/a.md" }), "ask");
});

test("all path-aware tools accept a single whole-tool action", () => {
  const tools = ["read", "write", "edit", "grep", "find", "fffind", "ffgrep", "ls"];
  for (const action of ["allow", "deny", "ask"]) {
    config("global", { groups: { default: { tools: Object.fromEntries(tools.map((tool) => [tool, action])) } } });
    const policy = loadPolicy(dirs.project, true);
    for (const tool of tools) {
      for (const input of [{}, { path: ".env" }, { path: "docs/file" }]) {
        assert.equal(policy(tool, input), action, `${tool}: ${action}`);
      }
    }
  }
});

test("search path rules match scopes, not discovered files", () => {
  const search = ["grep", "find", "fffind", "ffgrep", "ls"];
  const rules = { ".": "deny", "docs/**": "allow", "docs/private/*": "deny" };
  const tools = Object.fromEntries(search.map((tool) => [tool, rules]));
  tools["fff-multi-grep"] = "deny";
  config("global", { groups: { default: { tools } } });
  const policy = loadPolicy(dirs.project, true);
  for (const tool of search) {
    assert.equal(policy(tool, { path: "docs/file" }), "allow", tool);
    assert.equal(policy(tool, { path: "docs/private/file" }), "deny", tool);
    assert.equal(policy(tool, {}), "deny", tool);
    assert.equal(policy(tool, { path: "./docs/file" }), "allow", tool);
  }
  assert.equal(policy("ls", { path: "" }), "deny");
  assert.equal(policy("fff-multi-grep", { constraints: "docs/**" }), "deny");
  config("global", { groups: { default: { tools: { "fff-multi-grep": rules } } } });
  assert.throws(() => loadPolicy(dirs.project, true), /object rules/);
});

test("the most specific matching glob wins in every rule map", async () => {
  const { call } = setup({ groups: { default: {
    tools: {
      "tool-*": "allow", "tool-admin-*": "deny",
      "tie-a*": "deny", "tie-*z": "allow",
      read: { "src/**/secret.txt": "allow", "src/private/*.txt": "deny", "docs/**": "allow", "docs/private/*": "deny" },
      bash: { "echo a?*": "allow", "echo *": "deny" },
      powershell: { "Get-*": "allow", "Get-Item *": "deny" },
    },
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
    [{ groups: { default: { tools: { read: { "**": "loop" } } }, loop: { tools: { read: "default" } } } }, /cycle/],
    [{ groups: { default: { filesystem: {} } } }, /unknown key "filesystem"/],
    [{ groups: { default: { fallback: "ask" } } }, /unknown key "fallback"/],
    [{ groups: { default: { tools: { write: { "**": false } } } } }, /expected a group name/],
    [{ groups: { default: {}, allow: { tools: { read: "deny" } } } }, /terminal/],
    [{ groups: {}, allowProjectOverrideGlobalDeny: true }, /unknown key/],
    [{ groups: { default: { tools: { unsupported: { "*": "allow" } } } } }, /object rules/],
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
  assert.match((await call("read", { path: "../a" }, {}, { hasUI: false })).reason, /interactive UI/);
});

test("README links to the built-in configuration", () => {
  const readme = readFileSync(new URL("../README.md", import.meta.url), "utf8");
  const builtInSection = readme.split("### Built-in Policy\n")[1]?.split("\n## ")[0];
  assert.match(builtInSection, /\]\(extensions\/default-config\.json\)/);
});

test("the default rules behave identically in each policy scope", () => {
  mkdirSync(dirs.project);
  const outside = join(dirs.project, "..", "outside.txt");
  writeFileSync(outside, "fixture");
  writeFileSync(join(dirs.project, ".env.local"), "fixture");
  symlinkSync(outside, join(dirs.project, "outside-link"));
  symlinkSync(join(dirs.project, ".env.local"), join(dirs.project, "credential-link"));

  const builtin = loadPolicy(dirs.project, true);
  config("global", defaultConfig);
  const global = loadPolicy(dirs.project, true);
  rmSync(configPath("global"));
  config("project", { groups: defaultConfig.groups });
  const project = loadPolicy(dirs.project, true);

  for (const [tool, input, expected] of [
    ["read", { path: "missing.txt" }, "allow"],
    ["read", { path: "outside-link" }, "allow"],
    ["read", { path: "../unmatched.txt" }, "ask"],
    ["read", { path: "credential-link" }, "deny"],
    ["read", { path: ".env.local" }, "deny"],
    ["read", { path: "src/.ssh/credentials" }, "deny"],
    ["read", { path: "server.key" }, "deny"],
    ["read", { path: null }, "ask"],
    ["ls", { path: "" }, "allow"],
    ["fffind", { path: "src/**", cursor: "opaque" }, "allow"],
    ["ffgrep", {}, "allow"],
    ["grep", {}, "allow"],
    ["find", {}, "allow"],
    ["codemode", {}, "allow"],
    ["write", { path: ".env.local" }, "ask"],
    ["edit", { path: ".env.local" }, "ask"],
    ["other/tool", {}, "ask"],
  ]) {
    for (const policy of [builtin, global, project]) {
      assert.equal(policy(tool, input), expected, `${tool}: ${JSON.stringify(input)}`);
    }
  }
});

test("built-in search globs handle wide workspaces and skip cyclic branches", () => {
  const source = join(dirs.project, "src");
  mkdirSync(source, { recursive: true });
  for (let i = 0; i < 26_000; i++) writeFileSync(join(source, `file-${i}.txt`), "");
  writeFileSync(join(source, ".env"), "fixture");
  symlinkSync("src/.env", join(dirs.project, "credential-link"));
  symlinkSync("growing/child", join(dirs.project, "growing"));
  symlinkSync("..", join(source, "parent"), "dir");
  symlinkSync(".", join(dirs.project, "here"), "dir");

  const policy = loadPolicy(dirs.project, true);
  assert.equal(policy("grep", {}), "allow");
  assert.equal(policy("ffgrep", { path: "src" }), "allow");
  assert.equal(policy("grep", { path: "src/file-0.txt" }), "allow");
  assert.equal(policy("grep", { path: ".." }), "ask");
  assert.equal(policy("grep", { path: "src/.env" }), "deny");
  assert.equal(policy("grep", { path: "credential-link" }), "deny");
  assert.equal(policy("grep", { path: "here/here/src/.env" }), "deny");
  assert.throws(() => policy("grep", { path: "growing" }), /link chain/);
});

test("fffind without a path uses the project scope without prompting", { timeout: 2000 }, async () => {
  mkdirSync(dirs.project);
  process.env[scopeKey] = "/mock/pi2-scope.json";
  // Unrelated rules in a configured policy must not suppress built-in search defaults.
  const { call, dialogs } = setup({ groups: { default: { tools: { write: "ask" } } } });
  const result = call("fffind", { pattern: "config", limit: 12 });
  await setImmediate();
  assert.deepEqual(dialogs, []);
  assert.equal(await result, undefined);
});

test("builtin runs only when both scopes fail to decide", () => {
  config("global", { groups: { default: { tools: { read: {
    ".env.global": "allow", ".env.ask": "ask", ".env.denied": "deny",
  } } } } });
  config("project", { groups: { default: { tools: { read: {
    ".env.project": "allow", ".env.denied": "allow",
  } } } } });
  const policy = loadPolicy(dirs.project, true);
  assert.equal(policy("read", { path: ".env.global" }), "allow");
  assert.equal(policy("read", { path: ".env.ask" }), "ask");
  assert.equal(policy("read", { path: ".env.project" }), "allow");
  assert.equal(policy("read", { path: ".env.denied" }), "deny");
  assert.equal(policy("read", { path: ".env.example" }), "deny");
  assert.equal(loadPolicy(dirs.project, false)("read", { path: ".env.project" }), "deny");
  assert.equal(policy("read", { path: "./.env.global" }), "allow");
});

test("codemode source rules match exact multiline code and treat glob characters literally", () => {
  const code = "text([1, 2]);\ntext(3 * 4);";
  const wildcard = "text('*');";
  config("global", { groups: {
    default: { tools: [
      { codemode: { [code]: "approved", [wildcard]: "deny" } },
      { codemode: "ask" },
      { "*": "deny" },
    ] },
    approved: { tools: [
      { codemode: { "text(0);": "deny" } },
      { codemode: { [code]: "allow" } },
    ] },
  } });
  const policy = loadPolicy(dirs.project, true);
  assert.equal(policy("codemode", { code, timeout: 1000 }), "allow");
  assert.equal(policy("codemode", { code: wildcard }), "deny");
  assert.equal(policy("codemode", { code: "text('other');" }), "ask");
  assert.equal(policy("codemode", { code: code.trimEnd() + "\n" }), "ask");
  assert.equal(policy("codemode", { command: code }), "ask");
  assert.equal(policy("codemode", { code: 123 }), "ask");
  assert.equal(policy("codemoda", { code }), "deny");
  assert.equal(policy("codemodb", { code }), "deny");
});

test("ordered tools use entry order without changing argument map specificity", () => {
  config("global", { groups: { default: { tools: [
    { "rea?": { "docs/**": "allow", "docs/private.txt": "deny" } },
    { read: "ask" },
    { read: "deny" },
  ] } } });
  const policy = loadPolicy(dirs.project, true);
  assert.equal(policy("read", { path: "docs/public.txt" }), "allow");
  assert.equal(policy("read", { path: "docs/private.txt" }), "deny");
  assert.equal(policy("read", { path: "notes.txt" }), "ask");
});

test("ordered tools validate every entry, including repeated names", () => {
  for (const [tools, error] of [
    [[{}], /tools\[0\]: expected exactly one tool rule/],
    [[{ read: "allow", write: "deny" }], /tools\[0\]: expected exactly one tool rule/],
    [[{ codemode: "ask" }, { codemode: "missing" }], /unknown group "missing"/],
    [[{ codemode: "ask" }, { codemode: "default" }], /cycle involving "default"/],
  ]) {
    config("global", { groups: { default: { tools } } });
    assert.throws(() => loadPolicy(dirs.project, true), error);
  }
});

test("ordered tools retain symlink deny protection across entries", () => {
  mkdirSync(join(dirs.project, "target"), { recursive: true });
  symlinkSync("target", join(dirs.project, "alias"), "dir");
  config("global", { groups: { default: { tools: [
    { read: "allow" },
    { read: { "target/**": "deny" } },
  ] } } });
  const policy = loadPolicy(dirs.project, true);
  assert.equal(policy("read", { path: "alias/file.txt" }), "deny");
  assert.equal(policy("read", { path: "target/file.txt" }), "allow");
});

test("codemode source rules respect global deny and trusted project policy", () => {
  const code = "text(1);";
  config("global", { groups: { default: { tools: { "codemod?": { [code]: "deny" } } } } });
  config("project", { groups: { default: { tools: { codemode: { [code]: "allow", "text(2);": "ask" } } } } });
  const policy = loadPolicy(dirs.project, true);
  assert.equal(policy("codemode", { code }), "deny");
  assert.equal(policy("codemode", { code: "text(2);" }), "ask");
  assert.equal(policy("codemode", { code: "text(3);" }), "allow");
  assert.equal(loadPolicy(dirs.project, false)("codemode", { code: "text(2);" }), "allow");
});

test("codemode is allowed by default but explicit rules win", () => {
  assert.equal(loadPolicy(dirs.project, true)("codemode", {}), "allow");
  config("global", { groups: { default: { tools: { codemode: "ask" } } } });
  assert.equal(loadPolicy(dirs.project, true)("codemode", {}), "ask");
  config("project", { groups: { default: { tools: { codemode: "deny" } } } });
  assert.equal(loadPolicy(dirs.project, true)("codemode", {}), "deny");
});

test("path globs follow intermediate links and wildcard branches on both sides", () => {
  mkdirSync(join(dirs.project, "aliases", "nested"), { recursive: true });
  mkdirSync(join(dirs.project, "target"));
  mkdirSync(join(dirs.project, "other"));
  symlinkSync("target", join(dirs.project, "hop"), "dir");
  symlinkSync("../../hop", join(dirs.project, "aliases", "nested", "selected"), "dir");
  symlinkSync("hop", join(dirs.project, "input"), "dir");
  config("global", { groups: { default: { tools: {
    write: { "input/new.txt": "allow", "aliases/**/sel*/new.txt": "protected" },
    read: { "hop/**": "deny" },
  } }, protected: { tools: { write: "deny" } } } });
  const policy = loadPolicy(dirs.project, true);
  for (const path of ["target/new.txt", "hop/new.txt", "input/new.txt", "aliases/nested/selected/new.txt"]) {
    assert.equal(policy("write", { path }), "deny", path);
  }
  assert.equal(policy("read", { path: "input/new.txt" }), "deny");
  assert.equal(policy("read", { path: "target/new.txt" }), "deny");
  rmSync(join(dirs.project, "aliases", "nested", "selected"));
  symlinkSync("../../other", join(dirs.project, "aliases", "nested", "selected"), "dir");
  assert.equal(policy("write", { path: "input/new.txt" }), "allow");
  assert.equal(policy("write", { path: "other/new.txt" }), "deny");
  symlinkSync("loop", join(dirs.project, "loop"));
  assert.throws(() => policy("write", { path: "loop/new.txt" }), /link chain/);
});

test("path globs expand environment variables and home in both scopes", (t) => {
  const root = dirs.project.split(sep).join("/");
  const home = homedir().split(sep).join("/").replace(/\/$/, "");
  const key = "PI_PERMISSION_GROUPS_TEST_ROOT";
  const previous = process.env[key];
  process.env[key] = root;
  t.after(() => {
    if (previous === undefined) delete process.env[key];
    else process.env[key] = previous;
  });
  const tools = ["read", "write", "edit", "grep", "find", "fffind", "ffgrep", "ls"];
  config("global", { groups: { default: { tools: {
    "**": { "${PI_PERMISSION_GROUPS_TEST_ROOT}/blocked/**": "deny", "~/review/**": "ask" },
    bash: { "echo ${UNSET_COMMAND_VARIABLE}": "allow", "~/bin/task": "allow" },
  } } } });
  config("project", { groups: { default: { tools: Object.fromEntries(tools.map((tool) => [tool, {
    "${PI_PERMISSION_GROUPS_TEST_ROOT}/docs/**": "allow",
    [`${root}/docs/**`]: "deny",
    "${PI_PERMISSION_GROUPS_TEST_ROOT}/docs/private": "deny",
    "~/review/**": "allow",
    "./~/review/**": "ask",
  }])) } } });
  const policy = loadPolicy(dirs.project, true);
  for (const tool of tools) {
    assert.equal(policy(tool, { path: `${root}/blocked/file` }), "deny", tool);
    assert.equal(policy(tool, { path: `${root}/docs/file` }), "allow", tool);
    assert.equal(policy(tool, { path: `${root}/docs/private` }), "deny", tool);
    assert.equal(policy(tool, { path: `${home}/review/file` }), "allow", tool);
    assert.notEqual(policy(tool, { path: "~/review/file" }), "allow", tool);
  }
  assert.equal(policy("bash", { command: "echo ${UNSET_COMMAND_VARIABLE}" }), "allow");
  assert.equal(policy("bash", { command: "~/bin/task" }), "allow");
  assert.equal(policy("bash", { command: "${PI_PERMISSION_GROUPS_TEST_ROOT}/blocked/file" }), "deny");
  assert.equal(policy("bash", { command: `${root}/blocked/file` }), "ask");

  delete process.env[key];
  assert.throws(() => loadPolicy(dirs.project, true), /environment variable PI_PERMISSION_GROUPS_TEST_ROOT is unset or empty/);
  process.env[key] = "/should-not-expand/*";
  assert.throws(() => loadPolicy(dirs.project, true), /environment variable PI_PERMISSION_GROUPS_TEST_ROOT contains glob metacharacters/);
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
  const child = call("read", { path: "../child.txt" }, { parentToolCallId: "subagent" });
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
  const later = call("ls", { path: ".." });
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

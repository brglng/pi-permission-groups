import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import { EventEmitter, once } from "node:events";
import { registerHooks } from "node:module";
import fs, { existsSync, linkSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, symlinkSync, unlinkSync, utimesSync, writeFileSync } from "node:fs";
import { connect, createServer } from "node:net";
import { homedir, tmpdir } from "node:os";
import { dirname, isAbsolute, join, resolve as resolvePath, sep } from "node:path";
import { setImmediate, setTimeout } from "node:timers/promises";
import test, { after, beforeEach } from "node:test";
import { stripVTControlCharacters } from "node:util";
import { fileURLToPath, pathToFileURL } from "node:url";
import { fauxAssistantMessage, fauxProvider, fauxToolCall, getCurrentSystemMessage, getCurrentTools } from "@earendil-works/pi-ai";
import { createAgentSession, createBashToolDefinition, createPowerShellToolDefinition, createEditToolDefinition, createReadToolDefinition, createWriteToolDefinition, DefaultResourceLoader, initTheme, SessionManager, SettingsManager } from "@earendil-works/pi-coding-agent";
import { visibleWidth } from "@earendil-works/pi-tui";
import { requestApproval, requestCanonicalLease, requestScopedApproval, requestSessionState, serveApprovals } from "../extensions/approval-relay.ts";
import permission, { authorizeSocksListener, sandboxAccessRequests, shellFilesystemRetryGuidance, shellSandboxDenialGuidance } from "../extensions/permission.ts";
import { buildSandboxFilesystem, findSandboxPowerShell, SandboxExecutorError, sandboxedBash, sandboxPowerShellCommand } from "../extensions/sandbox-runtime.ts";
import { filesystemPaths, isSandboxGlob, nativeFilesystemPaths, sandboxFilesystemPattern, sandboxGlobBase, sandboxGlobMatcher } from "../extensions/sandbox-policy.ts";
import { emptySessionRules, getProjectConfigHashes, getTrustedProjectHashes, inspectProjectPolicyLoosening, isSessionRules, loadPolicy, PolicyConfigurationError, readTrustedProjectsState, removeTrustedProjectHashes, saveTrustedProjectHashes, saveVerifiedTrustedProjectHashes, trustedProjectsStatePath, updateSessionRules } from "../extensions/policy.ts";
import { filesystemGrantKey, isApprovalScope, isSessionState, permissionCommandCompletions, socksListenerGrantKey } from "../extensions/session-state.ts";
import { hasLiveSandbox, hasSandboxDependencies } from "./live-sandbox.mjs";
import * as sandboxRuntime from "@brglng/sandbox-runtime";

const sessionChoice = "Allow in this session";
const scopeKey = "PI_NVIM_SCOPE_FILE";
const pickerKey = "PI_PERMISSION_GROUPS_PI2_PICKER";
const agentDirKey = "PI_CODING_AGENT_DIR";
let dirs;
const pi2Install = realpathSync(mkdtempSync(join(tmpdir(), "pi2-search-install-")));
const pi2Search = join(pi2Install, "extensions", "search-tools.ts");
const pi2Bash = join(pi2Install, "extensions", "bg-tasks.ts");
mkdirSync(dirname(pi2Search));
const pi2GrepFixtureParameters = { type: "object", properties: {
  pattern: { type: "string" }, path: { type: "string" }, output: { type: "string" },
}, required: ["pattern"] };
writeFileSync(pi2Search, `export default (pi) => { for (const name of ['grep', 'find']) pi.registerTool({ name, label: name, description: 'Harmless confined fixture',
  parameters: ${JSON.stringify(pi2GrepFixtureParameters)},
  async execute(_id, input, _signal, _update, ctx) {
    if (input.path !== ctx.cwd) throw new Error('Expected the parent-approved workspace path');
    process.stderr.write('private worker fixture log\\n');
    return { content: [{ type: 'text', text: name === 'grep' ? 'worker fixture' : 'find worker fixture' }] };
  },
}); };`);
writeFileSync(pi2Bash, `export default (pi) => pi.registerTool({ name: 'bash', label: 'bash', description: 'Harmless Pi2 owner fixture',
  parameters: { type: 'object', properties: { command: { type: 'string' }, run_in_background: { type: 'boolean' }, deadline_ms: { type: 'number' } }, required: ['command'] },
  async execute() { throw new Error('sandbox_bash must not execute the Pi2 fixture'); },
});`);
after(() => rmSync(pi2Install, { recursive: true, force: true }));
const reviewPolicy = { defaultGroup: "globalEntry", groups: { globalEntry: { tool: { bash: "ask", powershell: "ask", edit: "review", write: "review", read: { ".": "ask", "./**": "ask", "**": "ask" }, "**": "ask" }, userShell: "default.userShell", sandbox: "default.sandbox" } } };
function assertRetryContract(message, route, parameters) {
  assert.match(message, /Check for partial side effects before retrying/);
  assert.match(message, new RegExp(`explicitly retry ${route} with sandboxAccess`));
  assert.ok(message.includes(`Registered parameter schema for ${route}: ${JSON.stringify(parameters)}`));
}

function assertFilesystemAccessSchema(actual, stock) {
  const { sandboxAccess, ...properties } = actual.properties;
  assert.equal(sandboxAccess.type, "object");
  assert.equal(sandboxAccess.properties.filesystem.type, "array");
  assert.deepEqual(sandboxAccess.properties.filesystem.items.required, ["path", "kind"]);
  assert.deepEqual({ ...actual, properties }, stock);
}

const pi2Options = ["Allow", sessionChoice, "Deny"];
const firstAllow = (dialog) => dialog.options[0];
const exactSession = (dialog) => dialog.options.find((opt) =>
  opt === sessionChoice || (opt.includes(" in this session") && !opt.includes("/*") && !opt.includes("/**")));
const askOption = (dialog, index) => {
  const label = JSON.parse(dialog.options[0]).questions[0].options[index - 1]?.label;
  return askAnswer(index, { labels: [label] });
};

initTheme("dark", false);

beforeEach((t) => {
  for (const key of [scopeKey, pickerKey, agentDirKey, "PI_SUBAGENT_CHILD", "PI_SUBAGENT_PARENT_SESSION"]) {
    const previous = process.env[key];
    delete process.env[key];
    t.after(() => {
      if (previous === undefined) delete process.env[key];
      else process.env[key] = previous;
    });
  }
  // Use the real workspace path for approval fixtures (macOS temp paths may
  // be exposed through a system alias). Alias-specific cases create their own.
  const resolvedTmp = realpathSync(tmpdir());
  const tempBase = resolvedTmp === "/tmp" || resolvedTmp.startsWith("/tmp/") || resolvedTmp === "/private/tmp" || resolvedTmp.startsWith("/private/tmp/")
    ? homedir() : tmpdir();
  const root = realpathSync(mkdtempSync(join(tempBase, ".pi-permission-groups-")));
  dirs = { agent: join(root, "agent"), project: join(root, "project") };
  process.env[agentDirKey] = dirs.agent;
  t.after(() => rmSync(root, { recursive: true, force: true }));
});

function configPath(scope) {
  const root = scope === "global" ? dirs.agent : join(dirs.project, ".pi");
  return join(root, "config", "permission-groups.json");
}

function legacyConfigPath(scope) {
  const root = scope === "global" ? dirs.agent : join(dirs.project, ".pi");
  return join(root, "extensions", "pi-permission-groups", "config.json");
}

function config(scope, value) {
  const path = configPath(scope);
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, typeof value === "string" ? value : JSON.stringify(value));
}

function legacyConfig(scope, value) {
  const path = legacyConfigPath(scope);
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, typeof value === "string" ? value : JSON.stringify(value));
}

function withShippedDefaults(policy) {
  const isLegacyFixture = Object.values(policy.groups ?? {}).some((g) => g && typeof g === "object" && ("tools" in g || g.userShell === "pass"));
  if (policy.defaultGroup && !isLegacyFixture) {
    const groups = { ...policy.groups };
    const name = policy.defaultGroup;
    const provider = { ...groups[name] };
    if (provider.tool && typeof provider.tool === "object") {
      const hasFallback = "" in provider.tool || "*" in provider.tool || "**" in provider.tool;
      provider.tool = { ...(!hasFallback && { "": "default.tool" }), ...provider.tool };
    } else if (!provider.tool) {
      provider.tool = { "": "default.tool" };
    }
    if (provider.sandbox && typeof provider.sandbox === "object") {
      const sb = provider.sandbox;
      const hasRoot = Boolean(sb.filesystem && typeof sb.filesystem === "object" && ("/" in sb.filesystem || "/**" in sb.filesystem));
      provider.sandbox = {
        ...sb,
        filesystem: typeof sb.filesystem === "string" ? sb.filesystem : { ...(!hasRoot && { "/**": "allowRead" }), "": "default.sandbox", ...sb.filesystem },
        network: typeof sb.network === "string" ? sb.network : { "": "default.sandbox", ...sb.network },
        unixSockets: typeof sb.unixSockets === "string" ? sb.unixSockets : { "": "default.sandbox", ...sb.unixSockets },
        unauthenticatedSocksProxy: typeof sb.unauthenticatedSocksProxy === "string" ? sb.unauthenticatedSocksProxy : { "": "default.sandbox", ...sb.unauthenticatedSocksProxy },
      };
    }
    groups[name] = provider;
    return { ...policy, groups };
  }
  const name = policy.defaultGroup;
  const entry = policy.groups?.[name];
  if (!entry) return policy;
  const groups = {};
  const mapToolTarget = (t, sbName) => t === "pass" ? sbName : t === "default" ? "default.tool" : (policy.groups?.[t] ? `${t}.tool` : t);
  const mapSandboxTarget = (t) => t === "pass" ? "allow" : t === "passRead" ? "allowRead" : t === "default" ? "default.sandbox" : (policy.groups?.[t] ? `${t}.sandbox` : t);
  const mapSandboxSection = (sec) => {
    if (typeof sec === "string") return mapSandboxTarget(sec);
    if (!sec || typeof sec !== "object") return sec;
    return Object.fromEntries(Object.entries(sec).map(([k, v]) => [k, mapSandboxTarget(v)]));
  };
  for (const [gName, gDef] of Object.entries(policy.groups ?? {})) {
    const sbName = `${gName}.sandbox`;
    const env = gDef.allowedEnvironmentVariables ? { allowedEnvironmentVariables: gDef.allowedEnvironmentVariables } : {};
    const tools = {};
    for (const [k, v] of Object.entries(gDef.tools ?? {})) {
      if (typeof v === "string") tools[k] = mapToolTarget(v, sbName);
      else if (v && typeof v === "object") tools[k] = Object.fromEntries(Object.entries(v).map(([ak, av]) => [ak, mapToolTarget(av, sbName)]));
      else tools[k] = v;
    }
    const isEntry = gName === name;
    const hasToolsFallback = "" in tools || "*" in tools;
    const tool = { ...(isEntry && !hasToolsFallback ? { "": "default.tool" } : {}), ...tools };
    const rawSb = gDef.sandbox ?? {};
    let sandbox;
    if (typeof rawSb === "string") {
      sandbox = mapSandboxTarget(rawSb);
    } else {
      const hasRoot = Boolean(rawSb.filesystem && typeof rawSb.filesystem === "object" && ("/" in rawSb.filesystem || "/**" in rawSb.filesystem));
      sandbox = {
        filesystem: rawSb.filesystem !== undefined ? mapSandboxSection(rawSb.filesystem) : (isEntry ? { "/**": "allowRead" } : {}),
        network: rawSb.network !== undefined ? mapSandboxSection(rawSb.network) : (isEntry ? "default.sandbox" : {}),
        unixSockets: rawSb.unixSockets !== undefined ? mapSandboxSection(rawSb.unixSockets) : (isEntry ? "default.sandbox" : {}),
        unauthenticatedSocksProxy: rawSb.unauthenticatedSocksProxy !== undefined ? mapSandboxSection(rawSb.unauthenticatedSocksProxy) : (isEntry ? "default.sandbox" : {}),
      };
      if (isEntry && typeof sandbox.filesystem === "object") {
        if (!("" in sandbox.filesystem)) sandbox.filesystem = { "": "default.sandbox", ...sandbox.filesystem };
        if (!hasRoot) sandbox.filesystem = { "/**": "allowRead", ...sandbox.filesystem };
      }
      if (isEntry && typeof sandbox.network === "object" && !("" in sandbox.network)) sandbox.network = { "": "default.sandbox", ...sandbox.network };
      if (isEntry && typeof sandbox.unixSockets === "object" && !("" in sandbox.unixSockets)) sandbox.unixSockets = { "": "default.sandbox", ...sandbox.unixSockets };
      if (isEntry && typeof sandbox.unauthenticatedSocksProxy === "object" && !("" in sandbox.unauthenticatedSocksProxy)) sandbox.unauthenticatedSocksProxy = { "": "default.sandbox", ...sandbox.unauthenticatedSocksProxy };
    }
    const rawShell = gDef.userShell;
    const userShell = rawShell === undefined ? (isEntry ? sbName : "default.userShell")
      : rawShell === "pass" ? sbName
      : rawShell === "default" ? "default.userShell"
      : (policy.groups?.[rawShell] ? `${rawShell}.userShell` : rawShell);
    groups[gName] = { ...env, tool, userShell, sandbox };
  }
  const { defaultGroup: _, groups: __, ...rest } = policy;
  return { ...rest, defaultGroup: name, groups };
}

function setup(policy, mode = "rpc", trusted = true, { cwd = dirs.project, hasUI = true, sessionManager = undefined,
  installed = ["bash", "powershell", "grep", "find", "ls"], activeTools = installed.filter((name) => name !== "powershell"), foreignTools = [], initialize = permission } = {}) {
  if (policy) config("global", withShippedDefaults(policy));
  const handlers = new Map();
  const commands = new Map();
  const canonical = new Set(["bash", "powershell", "grep", "find", "ls", "read", "write", "edit"]);
  const stock = new Map([...new Set([...installed, "read", "write", "edit"])].map((name) => [name, name === "bash" ? createBashToolDefinition(cwd)
    : name === "powershell" ? createPowerShellToolDefinition(cwd) : { name }]));
  const tools = new Map();
  const foreign = new Map(foreignTools.map((definition) => [definition.name, definition]));
  const sources = { stock: { source: "builtin", path: "builtin" }, own: { source: "local", path: fileURLToPath(new URL("../extensions/permission.ts", import.meta.url)) },
    foreign: { source: "sdk", path: "<sdk:fixture>" } };
  const toolRegistry = () => new Map([...stock, ...tools, ...foreign]);
  let active = [...activeTools];
  let resolveRenderer;
  const eventBus = new EventEmitter();
  const pi = {
    events: {
      on: (event, handler) => { eventBus.on(event, handler); },
      emit: (event, payload) => { eventBus.emit(event, payload); },
    },
    on: (event, handler) => {
      const previous = handlers.get(event);
      handlers.set(event, previous ? (...args) => { previous(...args); return handler(...args); } : handler);
    },
    registerTool: (tool) => tools.set(tool.name, tool),
    getAllTools: () => [...toolRegistry()].map(([name, definition]) => ({ ...definition,
      sourceInfo: definition.sourceInfo ?? (foreign.has(name) ? sources.foreign : tools.has(name) ? sources.own : sources.stock) })),
    getSettings: () => ({}),
    getActiveTools: () => active.slice(),
    setActiveTools: (names) => { active = names.filter((name) => toolRegistry().has(name)); },
    registerCommand: (name, command) => commands.set(name, command),
    registerToolRenderer: (resolver) => { resolveRenderer = resolver; },
  };
  initialize(pi);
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
    cwd, isProjectTrusted: () => trusted, hasUI, mode, ...(sessionManager ? { sessionManager } : {}),
    ui: {
      select: dialog("select"), input: dialog("input"), notify: (...args) => notifications.push(args),
      getToolsExpanded: () => expanded, setToolsExpanded: (value) => { expanded = value; },
      custom: (factory, options) => new Promise((resolve) => {
        let component;
        const renders = new EventEmitter();
        const done = (value) => {
          component?.dispose?.();
          resolve(value);
        };
        const terminal = { columns: 100, rows: undefined };
        const tui = { mode: "regular", terminal, requestRender: () => renders.emit("render") };
        component = factory(tui, theme, kb, done);
        recordDialog({ kind: "custom", options, tui,
          render: (width = terminal.columns) => component.render(width).map((line) => line.trimEnd()).join("\n"),
          renderLines: (width = terminal.columns) => component.render(width),
          resize: (columns, rows) => { terminal.columns = columns; terminal.rows = rows; },
          mouse: (event) => component.handleMouse?.(event),
          nextRender: (signal) => once(renders, "render", { signal }),
          key: (data) => component.handleInput(data), resolve: done });
      }),
    },
  };
  const call = async (toolName, input, event = {}, context = ctx) => {
    const complete = canonical.has(toolName) && event.toolCallId === undefined;
    const detail = { toolName, input, toolCallId: randomUUID(), ...event };
    const callContext = { ...ctx, ...context };
    if (canonical.has(toolName)) handlers.get("tool_execution_start")(detail, callContext);
    const result = await handlers.get("tool_call")(detail, callContext);
    if (complete) await handlers.get("tool_execution_end")(detail, callContext);
    return result;
  };
  const sessionStart = () => {
    const startResult = handlers.get("session_start")({ reason: "startup" }, ctx);
    handlers.get("before_agent_start")();
    return startResult;
  };
  const ready = Promise.resolve(sessionStart());
  const execute = (name, input, signal, id = randomUUID()) => toolRegistry().get(name).execute(id, input, signal, undefined, {
      ...ctx, sessionManager: ctx.sessionManager ?? { getSessionId: () => "test", getSessionFile: () => undefined },
    });
  return { call, execute, dialogs, notifications, sessionStart, ready, pi, foreign, tools,
    executeApproved: async (name, input) => {
      const id = randomUUID();
      assert.equal(await call(name, input, { toolCallId: id }), undefined);
      try { return await execute(name, input, undefined, id); }
      finally {
        if (canonical.has(name)) await handlers.get("tool_execution_end")({ toolName: name, toolCallId: id }, ctx);
      }
    },
    workspace: cwd, shutdown: () => handlers.get("session_shutdown")(), messageEnd: handlers.get("message_end"),
    startRelay: (t, alias = randomUUID()) => {
      ctx.sessionManager = { getSessionId: () => alias, getSessionFile: () => undefined };
      sessionStart();
      t.after(() => handlers.get("session_shutdown")());
      return alias;
    },
    nextDialog: async (signal) => (await once(dialogEvents, "dialog", { signal }))[0],
    command: (args) => commands.get("permission-groups").handler(args, ctx),
    completions: (prefix) => commands.get("permission-groups").getArgumentCompletions(prefix),
    getToolsExpanded: ctx.ui.getToolsExpanded,
    emit: (event, data) => handlers.get(event)?.(data, ctx),
    resolveRenderer: (toolName, renderer) => resolveRenderer(toolName, () => renderer) };
}

test("guarded canonical tools use original policy and still enforce active layers", async () => {
  config("global", { defaultGroup: "route", groups: { route: { tool: { bash: "deny", powershell: "deny", grep: "allow", find: "route.sandbox", ls: "allow", sandbox_ls: "deny" }, sandbox: { filesystem: { "./**": "allowRead", "./private.txt": "deny" } }, userShell: "default.userShell" } } });
  const { call, executeApproved, command, pi, workspace } = setup();
  for (const name of ["read", "write", "edit", "ls", "grep", "find", "bash", "powershell"]) {
    assert.notEqual(pi.getAllTools().find((tool) => tool.name === name).sourceInfo.source, "builtin");
  }
  assert(!pi.getActiveTools().includes("powershell"));
  for (const name of ["bash", "powershell"]) {
    assert.match((await call(name, { command: "echo fixture" })).reason, /Permission policy denied/);
  }
  assert.equal(await call("grep", { pattern: "fixture", path: "private.txt" }), undefined);
  assert.equal(await call("ls", { path: "private.txt" }), undefined);
  assert.match((await call("find", { pattern: "*.txt", path: "private.txt" })).reason, /Sandbox policy denied/);
  for (const [name, input] of [["sandbox_grep", { pattern: "fixture" }], ["sandbox_find", { pattern: "*.txt" }], ["sandbox_ls", {}]]) {
    assert.match((await call(name, { ...input, path: "private.txt" })).reason, /Sandbox policy denied/);
  }
  mkdirSync(workspace, { recursive: true });
  writeFileSync(join(workspace, "public.txt"), "fixture");
  writeFileSync(join(workspace, "private.txt"), "fixture");
  for (const name of ["ls", "sandbox_ls"]) {
    const { content } = await executeApproved(name, { path: "." });
    assert.equal(content[0].text, "private.txt\npublic.txt");
  }
  await command("set sandbox.filesystem yolo");
  const { content } = await executeApproved("ls", { path: "." });
  assert.match(content[0].text, /private\.txt/);
  assert.match((await call("find", { pattern: "*.txt" })).reason, /no supported sandbox route/);
});

test("canonical ls rechecks its approved path with filesystem enforcement off", { timeout: 2000 }, async (t) => {
  const first = join(dirs.project, "first");
  const second = join(dirs.project, "second");
  const link = join(dirs.project, "listing");
  mkdirSync(first, { recursive: true });
  mkdirSync(second);
  writeFileSync(join(first, "first.txt"), "fixture");
  writeFileSync(join(second, "second.txt"), "fixture");
  symlinkSync(first, link, "dir");
  config("global", { defaultGroup: "entry", groups: { entry: { tool: { ls: "ask" } } } });
  const { call, command, emit, execute, nextDialog } = setup(undefined, "rpc", true, { installed: ["ls"] });
  await command("set sandbox.filesystem yolo");
  const input = { path: "listing" };
  async function approved() {
    const id = randomUUID();
    const shown = nextDialog(t.signal);
    const pending = call("ls", input, { toolCallId: id });
    const dialog = await Promise.race([shown, pending.then((result) => assert.fail(JSON.stringify(result)))]);
    dialog.resolve("Allow");
    assert.equal(await pending, undefined);
    return id;
  }
  const id = await approved();
  unlinkSync(link);
  symlinkSync(second, link, "dir");
  await assert.rejects(execute("ls", input, undefined, id), /Sandbox path changed during approval for ls/);
  await emit("tool_execution_end", { toolName: "ls", toolCallId: id });
  const freshId = await approved();
  const result = await execute("ls", input, undefined, freshId);
  assert.equal(result.content[0].text, "second.txt");
  await emit("tool_execution_end", { toolName: "ls", toolCallId: freshId });
});

test("foreign canonical tools retain ownership and ordinary policy with relevant layers off", async () => {
  const foreignTools = ["bash", "grep", "ls", "read", "write", "edit"].map((name) => ({
    name, parameters: { type: "object" },
    async execute() { return { content: [{ type: "text", text: `foreign ${name}` }] }; },
  }));
  config("global", { defaultGroup: "route", groups: { route: { tool: Object.fromEntries(foreignTools.map(({ name }) => [name, "ask"])) } } });
  const { call, executeApproved, command, foreign, pi } = setup(undefined, "rpc", true, { foreignTools });
  foreign.set("find", { name: "find", sourceInfo: { path: "<unknown:fixture>" } });
  const input = { command: "echo fixture", pattern: "fixture", path: "." };
  for (const { name, parameters } of foreignTools) {
    assert.equal(pi.getAllTools().find((tool) => tool.name === name).parameters, parameters);
    assert.match((await call(name, input)).reason, /Cannot use canonical/);
  }
  assert.match((await call("find", input)).reason, /No effective owner/);
  await command("set sandbox.filesystem yolo");
  await command("set tool grep allow");
  await command("set tool ls allow");
  await command("set tool read allow");
  await command("set tool write allow");
  await command("set tool edit allow");
  assert.match((await call("find", input)).reason, /No effective owner/);
  assert.match((await call("bash", input)).reason, /Cannot use canonical/);
  for (const { name } of foreignTools.filter(({ name }) => name !== "bash")) {
    assert.equal((await executeApproved(name, input)).content[0].text, `foreign ${name}`);
  }
  await command("set sandbox.network yolo");
  await command("set tool bash allow");
  assert.equal((await executeApproved("bash", input)).content[0].text, "foreign bash");
  await command("set tool bash deny");
  assert.match((await call("bash", input)).reason, /Permission policy denied/);
});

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

function localChild(parent, options) {
  process.env.PI_SUBAGENT_CHILD = "1";
  process.env.PI_SUBAGENT_PARENT_SESSION = parent;
  try { return setup(undefined, "rpc", true, options); }
  finally {
    delete process.env.PI_SUBAGENT_CHILD;
    delete process.env.PI_SUBAGENT_PARENT_SESSION;
  }
}

test("session commands use config argument matching, validation, priority, and reset", async () => {
  const { command, call, notifications, sessionStart } = setup({ defaultGroup: "globalEntry", groups: { globalEntry: {
    tools: { read: { "./**": "deny", "**": "deny" }, codemode: "deny", widget: "deny", write: { "**": "pass" } },
    sandbox: { filesystem: { "protected dir": "deny" } },
  } } });
  await command("set sandbox.filesystem yolo");
  const noUI = { hasUI: false };
  await command('set tool read "protected dir/**" allow');
  await command('set tool read second/** allow');
  for (const path of ["protected dir/a.txt", "second/b.txt"]) assert.equal(await call("read", { path }), undefined);
  assert.match((await call("read", { path: "other/a.txt" })).reason, /policy denied/);
  await command('set tool read "protected dir/a.txt" deny');
  assert.match((await call("read", { path: "protected dir/a.txt" })).reason, /policy denied/);
  await command("set sandbox.filesystem enforce");
  await command('set tool read "protected dir/a.txt" globalEntry.sandbox');
  assert.match((await call("read", { path: "protected dir/a.txt" })).reason, /Sandbox policy denied/);
  await command('set sandbox.filesystem "protected dir/**" allowRead');
  await command('set sandbox.filesystem second allowRead');
  assert.equal(await call("read", { path: "protected dir/a.txt" }), undefined);
  assert.match((await call("write", { path: "protected dir/a.txt", content: "fixture" })).reason, /Sandbox policy denied/);
  await command(`set tool codemode 'return "[*]";' allow`);
  await command(`set tool codemode 'return 2;' allow`);
  assert.equal(await call("codemode", { code: 'return "[*]";' }), undefined);
  assert.equal(await call("codemode", { code: "return 2;" }), undefined);
  assert.match((await call("codemode", { code: 'return "*";' })).reason, /policy denied/);
  for (const invalid of ['set tool widget arg allow', 'set tool read foo allowRead', 'set sandbox.network example.test allowRead',
    'set sandbox.network bad*domain.test allow', 'set sandbox.filesystem ../other allow', 'set tool read "unterminated allow',
    'set tool bash yolo', 'set sandbox.filesystem ./foo yolo', 'set sandbox.unixSockets yolo', 'tool yolo', 'sandbox yolo', 'enable', 'disable']) {
    await command(invalid);
    assert.equal(notifications.at(-1)[1], "warning");
  }
  assert.match((await call("widget", {}, {}, noUI)).reason, /policy denied/);
  sessionStart();
  await command("set sandbox.filesystem yolo");
  assert.match((await call("read", { path: "second/b.txt" })).reason, /policy denied/);
});

test("session state changes reach running and nested children without rebasing relative rules", relayTestOptions, async (t) => {
  const root = setup({ defaultGroup: "globalEntry", groups: { globalEntry: { tools: { read: "deny", write: { "**": "pass" } }, sandbox: { filesystem: { "shared dir": "deny" } } } } });
  const rootId = root.startRelay(t);
  await root.command("set sandbox.filesystem yolo");
  const other = join(dirs.project, "..", "other");
  const child = localChild(rootId, { cwd: other, hasUI: false });
  const childId = child.startRelay(t);
  const nested = localChild(childId, { cwd: other });
  const relative = { path: "shared dir/a.txt" };
  const original = { path: join(dirs.project, relative.path) };
  assert.match((await nested.call("read", original)).reason, /policy denied/);
  await root.command('set tool read "shared dir/**" allow');
  assert.equal(await child.call("read", original), undefined);
  assert.equal(await nested.call("read", original), undefined);
  assert.match((await nested.call("read", relative)).reason, /policy denied/);
  await root.command("set sandbox.filesystem enforce");
  await root.command('set tool read "shared dir/**" globalEntry.sandbox');
  await root.command('set sandbox.filesystem "shared dir/**" allowRead');
  assert.equal(await nested.call("read", original), undefined);
  await root.command('set sandbox.filesystem "shared dir/**" deny');
  await root.command('set sandbox.network "*.example.test" allow');
  await root.command('set sandbox.network example.net allow');
  await root.command('set sandbox.network api.example.test deny');
  const afterRule = localChild(rootId, { cwd: other });
  const state = await requestSessionState(rootId, []);
  assert.equal(isSessionState({ ...state, enforcement: undefined, enabled: true }), false);
  assert.equal(isSessionState({ ...state, enforcement: { tool: true, filesystem: true } }), false);
  assert.equal(isSessionState({ ...state, enforcement: { tool: true, filesystem: true, network: "true" } }), false);
  const sandbox = loadPolicy(other, false).defaultSandbox(state.rules);
  assert.equal(sandbox.domain("other.example.test"), "allow");
  assert.equal(sandbox.domain("api.example.test"), "deny");
  assert.equal(sandbox.domain("example.net"), "allow");
  await child.command("yolo");
  assert.match((await child.call("read", relative)).reason, /Permission policy denied/);
  await root.command("set tool yolo");
  assert.match((await nested.call("read", original)).reason, /Sandbox policy denied/);
  await root.command("set sandbox.filesystem yolo");
  assert.equal(await nested.call("read", original), undefined);
  const mixed = await requestSessionState(childId, []);
  assert.deepEqual(mixed.enforcement, { tool: false, filesystem: false, network: true });
  assert.notEqual(mixed.version, state.version);
  await root.command("yolo");
  assert.equal(await child.call("read", relative), undefined);
  assert.equal(await afterRule.call("read", relative), undefined);
  await root.command("enforce");
  assert.match((await nested.call("read", relative)).reason, /Permission policy denied/);
  root.shutdown();
  assert.match((await nested.call("read", original)).reason, /Live parent permission state is unavailable/);
  assert.equal(await requestSessionState(rootId, []), undefined);
});

test("parent UI persists child tool and native session approvals only at their original scope", { ...relayTestOptions, timeout: 6000 }, async (t) => {
  const outside = join(dirs.project, "..", "review-dir");
  const root = setup({ defaultGroup: "globalEntry", groups: { globalEntry: {
    tools: { bash: "ask", ls: "pass" }, sandbox: { filesystem: { [outside]: "ask", [outside + ".other"]: "ask" } },
  } } });
  mkdirSync(outside);
  mkdirSync(outside + ".other");
  const rootId = root.startRelay(t);
  const child = localChild(rootId);
  const childId = child.startRelay(t);
  const nested = localChild(childId, { hasUI: false });
  const sibling = localChild(rootId);
  async function approve(fixture, tool, input, choice) {
    const shown = root.nextDialog(t.signal);
    const pending = fixture.call(tool, input);
    const dialog = await Promise.race([shown, pending.then((result) => assert.fail(JSON.stringify(result)))]);
    dialog.resolve(choice);
    return pending;
  }
  const exact = { command: "printf session-fixture" };
  const once = { command: "printf once-fixture" };
  assert.equal(await approve(nested, "sandbox_bash", exact, sessionChoice), undefined);
  assert.equal(await root.call("sandbox_bash", exact), undefined);
  assert.equal(await sibling.call("sandbox_bash", exact), undefined);
  assert.equal(child.dialogs.length, 0);
  assert.match((await approve(sibling, "sandbox_bash", { command: exact.command + "-other" }, "Deny")).reason, /Permission not granted/);
  assert.equal(await approve(child, "sandbox_bash", once, "Allow"), undefined);
  assert.match((await approve(sibling, "sandbox_bash", once, "Deny")).reason, /Permission not granted/);
  assert.equal(await approve(root, "sandbox_bash", { command: "printf root-fixture" }, sessionChoice), undefined);
  assert.equal(await nested.call("sandbox_bash", { command: "printf root-fixture" }), undefined);
  assert.equal(await approve(child, "sandbox_ls", { path: outside }, `Allow read from \`${outside}\` in this session`), undefined);
  assert.equal(await root.call("sandbox_ls", { path: outside }), undefined);
  assert.equal(await sibling.call("sandbox_ls", { path: outside }), undefined);
  assert.match((await approve(sibling, "sandbox_ls", { path: outside + ".other" }, "Deny")).reason, /Sandbox access not granted/);
  assert.equal((await requestSessionState(rootId, [])).grants.length, 3);
  root.sessionStart();
  assert.match((await approve(sibling, "sandbox_bash", exact, "Deny")).reason, /Permission not granted/);
});

test("scoped network relay shares only the exact approved host", relayTestOptions, async (t) => {
  const root = setup();
  const alias = root.startRelay(t);
  const version = (await requestSessionState(alias, [])).version;
  for (const [target, choice] of [["api.example.test", sessionChoice], ["other.example.test", "Allow"]]) {
    const shown = root.nextDialog(t.signal);
    const pending = requestScopedApproval(alias, { ...relayRequest, tool: "sandbox network", input: { target },
      scope: { kind: "network" }, version }, 0, t.signal);
    assert.match((await shown).title, /exact host/);
    root.dialogs.at(-1).resolve(choice);
    const reply = await pending;
    if (choice === sessionChoice) assert.equal(await reply.commit(), true);
    else assert.equal(reply, "Allow");
  }
  assert.deepEqual((await requestSessionState(alias, [])).grants, [{ kind: "network", key: "api.example.test" }]);
});

test("authorizeSocksListener relays both choices and observes only the scoped session grant", relayTestOptions, async (t) => {
  mkdirSync(dirs.project, { recursive: true });
  config("global", { defaultGroup: "entry", groups: { entry: { sandbox: { network: { "127.0.0.1": "ask" }, unauthenticatedSocksProxy: { "127.0.0.1:45*": "allow" } } } } });
  const root = setup();
  const alias = root.startRelay(t);
  const policy = loadPolicy(dirs.project, true);
  const read = () => requestSessionState(alias, [], t.signal);
  const authorize = (port, tool = "sandbox_bash") => authorizeSocksListener(`127.0.0.1:${port}`, tool, canonical, policy,
    (state) => policy.defaultSandbox(state.rules), read, (scope, version) => requestScopedApproval(alias, {
      ...relayRequest, cwd: dirs.project, tool: "sandbox SOCKS listener", input: {}, scope, version,
    }, 0, t.signal));
  const canonical = realpathSync(dirs.project);
  const reply = async (port, choice, tool) => {
    const shown = root.nextDialog(t.signal);
    const pending = authorize(port, tool);
    const dialog = await Promise.race([shown, pending.then(() => assert.fail("Expected listener prompt"))]);
    assert.match(dialog.title, new RegExp(`127\\.0\\.0\\.1:${port}`));
    assert.deepEqual(dialog.options, ["Allow", "Deny", sessionChoice]);
    dialog.resolve(choice);
    return pending;
  };
  assert.equal(await (await reply(4500, "Allow"))(), true);
  assert.deepEqual((await read()).grants, []);
  assert.equal(await reply(4500, "Deny"), undefined);
  const approved = await reply(4500, sessionChoice);
  assert.equal(await approved(), true);
  assert.equal(await (await authorize(4501))(), true);
  assert.equal(await authorize(4601), undefined);
  assert.equal(await reply(4501, "Deny", "operator shell"), undefined);
  assert.deepEqual((await read()).grants.map(({ kind }) => kind), ["socksListener"]);
  assert.equal(policy.defaultSandbox().domain("127.0.0.1"), "ask");
  const target = "destination.example.test";
  const before = await read();
  const shown = root.nextDialog(t.signal);
  const destination = requestScopedApproval(alias, { ...relayRequest, cwd: dirs.project, tool: "sandbox network",
    input: { target }, scope: { kind: "network" }, version: before.version }, 0, t.signal);
  (await shown).resolve(sessionChoice);
  assert.equal(await (await destination).commit(), true);
  const granted = await read();
  assert.equal(granted.version, before.version);
  assert.ok(granted.grants.some(({ kind, key }) => kind === "network" && key === target));
  assert.equal(await approved(), true);
  await root.command(`set sandbox.network ${target} deny`);
  const revised = await read();
  assert.notEqual(revised.version, before.version);
  assert.equal(policy.defaultSandbox(revised.rules).unauthenticatedSocksEndpointDecision()("127.0.0.1:4500").action, "ask");
  assert.equal(await approved(), false);
  await root.command("set sandbox.network 127.0.0.1 deny");
  assert.equal(await approved(), false);
  assert.equal(await authorize(4501), undefined);
});

test("forwarded sandbox approval rechecks authority after a successful acknowledgment", relayTestOptions, async (t) => {
  // Native and network approvals use the same acknowledgment path. A native
  // fixture exercises it without launching an OS sandbox or opening a connection.
  const root = setup({ defaultGroup: "globalEntry", groups: { globalEntry: { tools: { ls: "pass" }, sandbox: { filesystem: { "notes.txt": "ask" } } } } });
  mkdirSync(join(dirs.project, "notes.txt"), { recursive: true });
  const rootId = root.startRelay(t);
  const fixtureId = randomUUID();
  const version = (await requestSessionState(rootId, [], t.signal)).version;
  let acknowledged = false;
  t.after(serveApprovals([fixtureId], 0, async (request) => {
    assert.equal(request.scope.kind, "filesystem");
    assert.equal(request.version, version);
    return { commit: async () => {
      await root.command("set sandbox.filesystem notes.txt deny");
      acknowledged = true;
      return true;
    } };
  }, (_route, signal) => requestSessionState(rootId, [], signal)));
  const child = localChild(fixtureId, { hasUI: false });
  const decision = await child.call("sandbox_ls", { path: "notes.txt" });
  assert.equal(acknowledged, true, JSON.stringify(decision));
  assert.match(decision.reason, /Sandbox access not granted/);
});

test("a child shell sandboxAccess session grant requires a repeated declaration", { ...relayTestOptions, timeout: 8000 }, async (t) => {
  const command = 'test "$(cat review.txt)" = fixture';
  const root = setup({
    defaultGroup: "globalEntry",
    groups: {
      globalEntry: {
        tool: { bash: { [command]: "ask" } },
        userShell: "default.userShell",
        sandbox: "reviewGroup.sandbox",
      },
      reviewGroup: {
        sandbox: { filesystem: { "": "default.sandbox", "/**": "allowRead", "review.txt": "ask" } },
      },
    },
  });
  const alias = root.startRelay(t);
  mkdirSync(dirs.project);
  writeFileSync(join(dirs.project, "review.txt"), "fixture");
  const child = localChild(alias);
  const request = { command, sandboxAccess: { filesystem: [{ kind: "read", path: "review.txt" }] } };
  const policy = loadPolicy(dirs.project, true);
  const selection = JSON.stringify(["globalEntry.sandbox"]);
  assert.equal(policy.sandbox("bash", { command }).selection, selection);
  assert.equal(policy.sandbox("bash", { command: "printf other" }).selection, JSON.stringify(["globalEntry.sandbox"]));

  const id = randomUUID();
  const toolShown = root.nextDialog(t.signal);
  const admission = child.call("sandbox_bash", request, { toolCallId: id });
  const toolDialog = await toolShown;
  assert.match(toolDialog.title, /^Allow `bash`\?/);
  assert.doesNotMatch(toolDialog.title, /sandboxAccess/);
  toolDialog.resolve(sessionChoice);
  assert.equal(await admission, undefined);
  const toolGrant = { kind: "tool", key: { tool: "bash", subject: command } };
  assert.deepEqual((await requestSessionState(alias, [], t.signal)).grants, [toolGrant]);
  if (!hasLiveSandbox(t)) return;

  const filesystemShown = root.nextDialog(t.signal);
  const pending = child.execute("sandbox_bash", request, t.signal, id);
  const filesystemDialog = await filesystemShown;
  assert.match(filesystemDialog.title, /review\.txt/);
  filesystemDialog.resolve(exactSession(filesystemDialog));
  assert.equal((await pending).structuredContent.exit_code, 0);
  const sibling = localChild(alias);
  assertBashFailure(await sibling.executeApproved("sandbox_bash", { command }));
  assert.equal((await sibling.executeApproved("sandbox_bash", request)).structuredContent.exit_code, 0);
  assert.equal(root.dialogs.length, 2);
  const { grants } = await requestSessionState(alias, [], t.signal);
  assert.deepEqual(grants, [toolGrant, { kind: "filesystem", key: JSON.stringify([
    "sandbox_bash", selection, realpathSync(dirs.project), "read", [join(dirs.project, "review.txt")], false, policy.grantPolicy,
  ]) }]);
});

test("scoped relay grants require a live acknowledgment and reject stale or invalid scope", relayTestOptions, async (t) => {
  const root = setup(reviewPolicy);
  const alias = root.startRelay(t);
  const version = (await requestSessionState(alias, [])).version;
  const invalid = await requestScopedApproval(alias, { ...relayRequest, scope: { kind: "network" }, version }, 0, t.signal);
  assert.equal(invalid, undefined);
  assert.equal(root.dialogs.length, 0);
  const shown = root.nextDialog(t.signal);
  const pending = requestScopedApproval(alias, { ...relayRequest, scope: { kind: "tool" }, version }, 0, t.signal);
  (await shown).resolve(sessionChoice);
  const decision = await pending;
  assert.equal(typeof decision.commit, "function");
  assert.equal((await requestSessionState(alias, [])).grants.length, 0);
  await root.command("set tool bash deny");
  assert.equal(await decision.commit(), false);
  assert.equal(await decision.commit(), false);
  assert.equal((await requestSessionState(alias, [])).grants.length, 0);
});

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
  const { call, nextDialog, notifications, startRelay } = setup(reviewPolicy, "tui");
  const alias = startRelay(t);
  const input = { command: "printf 'first line'\nprintf 'second line'" };
  const directShown = nextDialog(t.signal);
  const direct = call("sandbox_bash", input);
  const directDialog = await directShown;
  const text = directDialog.render();
  assert.match(text, /╭[─]+╮[\s\S]*first line[\s\S]*second line[\s\S]*\[a\] Allow/);
  directDialog.key("a");
  assert.equal(await direct, undefined);

  const { version } = await requestSessionState(alias, []);
  const forwardedShown = nextDialog(t.signal);
  const forwarded = requestApproval(alias, { ...relayRequest, input, cwd: dirs.project, scope: { kind: "tool" }, version }, 0);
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
    const { call, nextDialog, notifications, startRelay } = setup({ ...reviewPolicy, approvalTimeoutMs: 1500 });
    const alias = startRelay(t);
    const input = { command: "printf test\nprintf again" };
    const answer = native ? askAnswer(1) : "Allow";
    const directShown = nextDialog(t.signal);
    const direct = call("sandbox_bash", input);
    const directDialog = await directShown;
    if (native) assert.equal(directDialog.title, "__pi_ask__");
    directDialog.resolve(answer);
    assert.equal(await direct, undefined);

    const { version } = await requestSessionState(alias, []);
    const forwardedShown = nextDialog(t.signal);
    const forwarded = requestApproval(alias, {
      ...relayRequest, cwd: "/child\nwork\t\x1b[31m\u202e", input,
      sessionDescription: "Approve this tool for the exact same command line.",
      scope: { kind: "tool" }, version,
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
  const { call, getToolsExpanded, nextDialog, startRelay } = setup(reviewPolicy, "tui");
  const alias = startRelay(t);
  const controller = new AbortController();
  const shown = nextDialog(t.signal);
  const pending = requestApproval(alias, { ...relayRequest, cwd: dirs.project }, 0, controller.signal);
  const dialog = await shown;
  const nextShown = nextDialog(t.signal);
  const next = call("sandbox_bash", { command: "printf next" });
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
  }, 0, t.signal);
  const dialog = await shown;
  assert.deepEqual(notifications, [[`Subagent working directory: ${cwd}`, "info"]]);
  let preview = stripVTControlCharacters(dialog.render());
  while (!preview.includes("proposed text")) {
    await dialog.nextRender(t.signal);
    preview = stripVTControlCharacters(dialog.render());
  }
  assert.match(preview, /edit sample\.txt[\s\S]*child base[\s\S]*proposed text[\s\S]*Allow `edit`\?/);
  assert.doesNotMatch(preview, /parent base/);
  dialog.key("a");
  assert.equal(await pending, "Allow");
  assert.equal(readFileSync(join(cwd, "sample.txt"), "utf8"), "child base\n");
});

test("bare YOLO bypasses tool and sandbox enforcement, and enforce restores Pi2 reviews", { timeout: 2000 }, async () => {
  process.env[scopeKey] = "/mock/pi2-scope.json";
  const { call, command, dialogs, notifications, sessionStart } = setup({
    defaultGroup: "globalEntry", groups: { globalEntry: { tools: { read: { "notes.txt": "deny" }, write: "review", bash: "deny" } } },
  });
  const read = () => call("read", { path: "notes.txt" });
  const write = () => call("write", { path: "notes.txt", content: "hello" });
  const bash = () => call("bash", { command: "echo hello" });

  assert.equal((await read()).block, true);
  await command(" yolo ");
  assert.equal(notifications.at(-1)[1], "warning");
  assert.equal(await read(), undefined);
  assert.equal(await write(), undefined);
  assert.equal(await bash(), undefined);
  assert.equal(dialogs.length, 0);

  await command("enforce extra");
  assert.match(notifications.at(-1)[0], /Usage:/);
  assert.equal(await read(), undefined);
  await command("enforce");
  assert.equal((await read()).block, true);
  const pending = write();
  await setImmediate();
  assert.deepEqual(dialogs[0].options, ["Accept", "Reject"]);
  dialogs[0].resolve(JSON.stringify({ result: "Rejected" }));
  assert.equal((await pending).block, true);
  assert.match((await bash()).reason, /Permission policy denied bash/);

  await command("yolo");
  sessionStart();
  assert.equal((await read()).block, true);
});

test("permission-groups completions offer only the current get/set/yolo/enforce grammar", () => {
  const { completions } = setup();
  const values = (prefix) => completions(prefix)?.map(({ value }) => value) ?? null;
  assert.deepEqual(values(""), ["get", "set", "yolo", "enforce", "ai-reviewer"]);
  assert.deepEqual(values("yo"), ["yolo"]);
  assert.deepEqual(values("enforce"), ["enforce"]);
  assert.deepEqual(values("get "), ["get tool", "get userShell", "get sandbox", "get sandbox.filesystem", "get sandbox.network", "get sandbox.unixSockets", "get sandbox.unauthenticatedSocksProxy"]);
  assert.deepEqual(values("set "), ["set tool", "set userShell", "set sandbox", "set sandbox.filesystem", "set sandbox.network", "set sandbox.unixSockets", "set sandbox.unauthenticatedSocksProxy"]);
  assert.deepEqual(values("set tool "), ["set tool yolo", "set tool enforce"]);
  assert.deepEqual(values("set tool read "), ["set tool read allow", "set tool read deny", "set tool read ask", "set tool read review", "set tool read default.review", "set tool read tool", "set tool read default.tool", "set tool read sandbox", "set tool read default.sandbox"]);
  assert.deepEqual(values('set tool bash "git push *" al'), ['set tool bash "git push *" allow']);
  assert.deepEqual(values("set tool custom_tool sand"), null);
  assert.deepEqual(values("set userShell yo"), ["set userShell yolo"]);
  assert.deepEqual(values("set userShell sand"), ["set userShell sandbox"]);
  assert.deepEqual(values("set sandbox."), ["set sandbox.filesystem", "set sandbox.network", "set sandbox.unixSockets", "set sandbox.unauthenticatedSocksProxy"]);
  assert.deepEqual(values("set sandbox.filesystem allow"), ["set sandbox.filesystem allow", "set sandbox.filesystem allowRead"]);
  assert.deepEqual(values("set sandbox.filesystem docs/** yo"), null);
  assert.equal(values("set sandbox.filesystem pass"), null);
  assert.deepEqual(values("set sandbox.network allow"), ["set sandbox.network allow"]);
  assert.equal(values("set sandbox.network pass"), null);
  assert.deepEqual(values("set sandbox.filesystem yolo"), ["set sandbox.filesystem yolo"]);
  assert.deepEqual(values("set sandbox.network en"), ["set sandbox.network enforce"]);
  for (const prefix of ["enable", "disable", "tool ", "sandbox ", "userShell ", "set tool bash yolo", "set sandbox.network allowRead", "set sandbox.network passRead", "set sandbox.unixSockets allowRead", "set sandbox.unixSockets passRead", "set sandbox.unauthenticatedSocksProxy yolo", "set sandbox.unixSockets yolo", "yolo "]) assert.equal(values(prefix), null);
});

test("sandbox resource YOLO modes retain tool policy, file validation, and saved rules", { timeout: 2000 }, async (t) => {
  process.env[scopeKey] = "/mock/pi2-scope.json";
  const { call, command, nextDialog, workspace } = setup({ defaultGroup: "globalEntry", groups: { globalEntry: {
    tools: { read: "pass", write: "review", widget: "deny" },
    sandbox: { filesystem: { "notes.txt": "deny" } },
  } } });
  mkdirSync(workspace);
  const input = { path: "notes.txt", content: "fixture" };
  const read = () => call("read", { path: input.path });
  const sandboxAccess = { filesystem: [{ kind: "read", path: input.path }] };
  await command("set sandbox.network yolo");
  assert.match((await read()).reason, /Sandbox policy denied/);
  await command("set sandbox.filesystem yolo");
  assert.match((await call("widget", {})).reason, /Permission policy denied/);
  assert.match((await call("write", { path: input.path })).reason, /Invalid write input/);
  assert.match((await read()).reason, /Cannot route read to sandbox group/);
  assert.match((await call("read", { path: input.path, sandboxAccess })).reason, /filesystem enforcement is not active/);

  const shown = nextDialog(t.signal);
  const pending = call("write", input);
  const diff = await shown;
  assert.deepEqual(diff.options, ["Accept", "Reject"]);
  await command("set sandbox.filesystem enforce");
  diff.resolve(JSON.stringify({ result: "Accepted" }));
  assert.match((await pending).reason, /No diff review approval/);
  assert.equal(existsSync(join(workspace, input.path)), false);
  assert.match((await read()).reason, /Sandbox policy denied/);

  await command("set sandbox yolo");
  const allowed = nextDialog(t.signal);
  const second = call("write", input);
  (await allowed).resolve(JSON.stringify({ result: "Accepted" }));
  assert.equal(await second, undefined);
  assert.equal(readFileSync(join(workspace, input.path), "utf8"), input.content);
  await command("set sandbox enforce");
  assert.match((await read()).reason, /Sandbox policy denied/);
});

test("filesystem YOLO allows ordinary external search paths while retaining tool policy and path validation", { timeout: 2000 }, async (t) => {
  const { call, command, dialogs, nextDialog, workspace } = setup({ defaultGroup: "globalEntry", groups: { globalEntry: {
    tools: { ffgrep: { "fixture directory": "ask" }, fffind: { "fixture directory": "ask" }, "fff-multi-grep": "allow" },
  } } }, "rpc", true, { foreignTools: [{ name: "ffgrep" }, { name: "fffind" }, { name: "fff-multi-grep" }] });
  mkdirSync(join(workspace, "fixture directory"), { recursive: true });
  const input = { path: "fixture directory", pattern: "fixture" };
  const names = ["ffgrep", "fffind", "fff-multi-grep"];
  const rejection = ["darwin", "linux"].includes(process.platform) ? /Cannot use canonical .*No sandbox alias is available/
    : /Cannot use canonical .*No supported confined route is available on this backend/;
  for (const tool of ["ffgrep", "fffind"]) assert.match((await call(tool, input)).reason, rejection);
  assert.equal(await call("fff-multi-grep", input), undefined);
  await command("set tool yolo");
  for (const tool of names) assert.match((await call(tool, input)).reason, rejection);
  await command("set tool enforce");
  await command("set sandbox.filesystem yolo");
  assert.equal(await call("fff-multi-grep", input), undefined);
  assert.equal(dialogs.length, 0);
  for (const tool of ["ffgrep", "fffind"]) {
    for (const path of [42, "invalid\0path"]) {
      assert.match((await call(tool, { ...input, path })).reason, /Permission policy denied/);
    }
  }
  for (const tool of ["ffgrep", "fffind"]) {
    const shown = nextDialog(t.signal);
    const pending = call(tool, input);
    (await shown).resolve("Allow");
    assert.equal(await pending, undefined);
  }
  assert.equal(dialogs.length, 2);
  await command("set tool ffgrep deny");
  assert.match((await call("ffgrep", input)).reason, /Permission policy denied/);
});

test("tool and filesystem session grants survive a YOLO and enforce round trip", { timeout: 2000 }, async (t) => {
  const { call, command, nextDialog, dialogs } = setup({ defaultGroup: "globalEntry", groups: { globalEntry: {
    tools: { widget: "ask", ls: "pass" }, sandbox: { filesystem: { "notes.txt": "ask" } },
  } } });
  mkdirSync(join(dirs.project, "notes.txt"), { recursive: true });
  const read = () => call("sandbox_ls", { path: "notes.txt" });
  const widget = () => call("widget", {});
  for (const run of [read, widget]) {
    const shown = nextDialog(t.signal);
    const pending = run();
    const dialog = await Promise.race([shown, pending.then((result) => assert.fail(JSON.stringify(result)))]);
    dialog.resolve(exactSession(dialog));
    assert.equal(await pending, undefined);
  }
  await command("yolo");
  await command("enforce");
  assert.equal(await read(), undefined);
  assert.equal(await widget(), undefined);
  assert.equal(dialogs.length, 2);
});

test("pending canonical handoff prevents reenforcement while aliases still recheck the permission version", async () => {
  const { call, command, emit, execute, notifications, workspace } = setup({ defaultGroup: "globalEntry", groups: { globalEntry: { tools: { bash: "deny", write: "pass" } } } });
  mkdirSync(workspace);
  const write = { path: "note.txt", content: "fixture" };
  const bash = { command: "printf fixture" };
  await command("yolo");
  assert.equal(await call("write", write, { toolCallId: "write-handoff" }), undefined);
  await command("set sandbox.filesystem enforce");
  assert.match(notifications.at(-1)[0], /still pending/);
  await emit("tool_execution_end", { toolName: "write", toolCallId: "write-handoff" });
  await command("set sandbox.filesystem enforce");
  assert.equal(await call("write", write), undefined);
  assert.equal(existsSync(join(workspace, write.path)), false);
  assert.equal(await call("sandbox_bash", bash, { toolCallId: "bash-handoff" }), undefined);
  await command("set tool enforce");
  await assert.rejects(execute("sandbox_bash", bash, undefined, "bash-handoff"), /Permission state changed/);
});

test("YOLO mode bypasses policy load errors without changing the loaded policy", async () => {
  const { call, command, dialogs } = setup("{");
  const read = () => call("read", { path: "notes.txt" });
  await command("set sandbox.filesystem yolo");
  assert.match((await read()).reason, /Unable to load permission policy/);
  await command("yolo");
  assert.equal(await read(), undefined);
  await command("enforce");
  await command("set sandbox.filesystem yolo");
  assert.match((await read()).reason, /Unable to load permission policy/);
  assert.equal(dialogs.length, 0);
});

test("Pi2 serializes ask floats and diff review without a second prompt for denial reasons", { timeout: 2000 }, async () => {
  process.env[scopeKey] = "/mock/pi2-scope.json";
  process.env[pickerKey] = "1";
  const { command, call, dialogs } = setup(reviewPolicy);
  await command("set sandbox.filesystem yolo");
  const input = { command: "echo  hello\tworld\n" };
  const first = call("sandbox_bash", input);
  const diff = call("write", { path: "a.txt", content: "hello" }, { parentToolCallId: "parent" });
  const last = call("read", { path: "a.txt" });
  await setImmediate();
  assert.equal(dialogs.length, 1);
  assert.equal(dialogs[0].title, "__pi_ask__");

  dialogs[0].resolve(askAnswer(0, { selected: [], labels: [], custom: " not now " }));
  assert.deepEqual(await first, { block: true, reason: "[rejected] not now" });
  await setImmediate();
  assert.deepEqual(dialogs.map(({ kind }) => kind), ["select", "select"]);
  assert.deepEqual(dialogs[1].options, ["Accept", "Reject"]);
  const proposal = JSON.parse(dialogs[1].title);
  assert.equal(proposal.prompt, "write: a.txt");
  assert.equal(proposal.toolName, "write");
  assert.equal(proposal.toolInput.content, "hello");
  assert.notEqual(proposal.toolInput.path, join(dirs.project, "a.txt"));

  dialogs[1].resolve("Accept"); // A plain select response cannot approve a write.
  assert.equal((await diff).terminate, undefined);
  await setImmediate();
  assert.equal(dialogs.length, 3);
  dialogs[2].resolve(askAnswer(1));
  assert.equal(await last, undefined);
});

test("Pi2 applies an approved disposable review in the guarded tool",  { timeout: 2000 }, async () => {
  process.env[scopeKey] = "/mock/pi2-scope.json";
  const { call, dialogs, emit, execute, messageEnd } = setup(reviewPolicy);
  const input = { path: "a.txt", content: "hello" };
  const write = call("write", input, { toolCallId: "write-id" });
  await setImmediate();
  assert.deepEqual(dialogs[0].options, ["Accept", "Reject"]);
  dialogs[0].resolve(JSON.stringify({ result: "Accepted" }));
  assert.equal(await write, undefined);
  assert.equal(readFileSync(join(dirs.project, "a.txt"), "utf8"), "hello");
  writeFileSync(join(dirs.project, "a.txt"), "sentinel");
  assert.deepEqual(await execute("write", input, undefined, "write-id"), {
    content: [{ type: "text", text: "[accepted] User approved write to a.txt. Changes applied as proposed." }],
    details: undefined,
  });
  assert.equal(readFileSync(join(dirs.project, "a.txt"), "utf8"), "sentinel");
  const message = { role: "toolResult", toolCallId: "write-id", isError: true };
  assert.equal(messageEnd({ message }), undefined);
  assert.deepEqual(emit("session_before_switch"), { cancel: true });
  await emit("tool_execution_end", { toolName: "write", toolCallId: "write-id" });
  assert.equal(emit("session_before_switch"), undefined);
});

test("Pi2 guarded diff review supports nested parentToolCallId and AcceptModified without blocking", { timeout: 2000 }, async (t) => {
  process.env[scopeKey] = "/mock/pi2-scope.json";
  const { call, dialogs, execute, nextDialog, workspace } = setup({
    defaultGroup: "entry",
    groups: { entry: { tools: { write: "review", edit: "review" }, sandbox: { filesystem: { "./**": "allow" } } } },
  }, "rpc", true, { installed: ["write", "edit"] });
  mkdirSync(workspace, { recursive: true });
  writeFileSync(join(workspace, "nested.txt"), "before\n");

  // 1. Nested sandbox_edit (parentToolCallId set, e.g. codemode / runToolCall).
  const editInput = { path: "nested.txt", edits: [{ oldText: "before", newText: "after" }] };
  const editShown = nextDialog(t.signal);
  const editCall = call("sandbox_edit", editInput, { toolCallId: "nested-edit-id", parentToolCallId: "codemode-parent" });
  const editDialog = await editShown;
  assert.deepEqual(editDialog.options, ["Accept", "Reject"]);
  editDialog.resolve(JSON.stringify({ result: "Accepted", notes: [] }));
  assert.equal(await editCall, undefined);
  assert.equal(readFileSync(join(workspace, "nested.txt"), "utf8"), "after\n");
  const editExec = await execute("sandbox_edit", editInput, undefined, "nested-edit-id");
  assert.deepEqual(editExec.content, [{ type: "text", text: "[accepted] User approved edit to nested.txt. Changes applied as proposed." }]);
  assert.match(editExec.details.diff, /after/);

  // 2. Nested write (parentToolCallId set).
  const writeInput = { path: "nested-write.txt", content: "written\n" };
  const writeShown = nextDialog(t.signal);
  const writeCall = call("write", writeInput, { toolCallId: "nested-write-id", parentToolCallId: "codemode-parent" });
  const writeDialog = await writeShown;
  writeDialog.resolve(JSON.stringify({ result: "Accepted", notes: [] }));
  assert.equal(await writeCall, undefined);
  assert.equal(readFileSync(join(workspace, "nested-write.txt"), "utf8"), "written\n");
  writeFileSync(join(workspace, "nested-write.txt"), "unchanged\n");
  assert.deepEqual(await execute("write", writeInput, undefined, "nested-write-id"), {
    content: [{ type: "text", text: "[accepted] User approved write to nested-write.txt. Changes applied as proposed." }],
    details: undefined,
  });
  assert.equal(readFileSync(join(workspace, "nested-write.txt"), "utf8"), "unchanged\n");

  // 3. AcceptModified on guarded edit returns modified content in [accepted] text without re-applying.
  const modInput = { path: "nested.txt", edits: [{ oldText: "after", newText: "proposed" }] };
  const modShown = nextDialog(t.signal);
  const modCall = call("edit", modInput, { toolCallId: "mod-edit-id" });
  const modDialog = await modShown;
  modDialog.resolve(JSON.stringify({ result: "AcceptModified", content: "user-edited\n", notes: [] }));
  assert.equal(await modCall, undefined);
  assert.equal(readFileSync(join(workspace, "nested.txt"), "utf8"), "user-edited\n");
  const modExec = await execute("edit", modInput, undefined, "mod-edit-id");
  assert.deepEqual(modExec, {
    content: [{ type: "text", text: "[accepted] User approved edit to nested.txt with modifications.\n\nCurrent content of nested.txt:\n```\nuser-edited\n\n```" }],
    details: undefined,
  });
  assert.equal(readFileSync(join(workspace, "nested.txt"), "utf8"), "user-edited\n");
  assert.equal(dialogs.length, 3);
});

test("Pi2 falls back to blocking with message_end fixup for unowned stock write", { timeout: 2000 }, async (t) => {
  process.env[scopeKey] = "/mock/pi2-scope.json";
  const { call, command, messageEnd, nextDialog, tools, workspace } = setup(reviewPolicy);
  await command("set sandbox.filesystem yolo");
  tools.delete("write");
  mkdirSync(workspace, { recursive: true });
  const shown = nextDialog(t.signal);
  const write = call("write", { path: "stock.txt", content: "hello" }, { toolCallId: "stock-write-id" });
  const dialog = await shown;
  dialog.resolve(JSON.stringify({ result: "Accepted" }));
  assert.deepEqual(await write, {
    block: true, reason: "[accepted] User approved write to stock.txt. Changes applied as proposed.",
  });
  const message = { role: "toolResult", toolCallId: "stock-write-id", isError: true };
  assert.deepEqual(messageEnd({ message }), { message: { ...message, isError: false } });
  assert.equal(messageEnd({ message }), undefined);
  assert.equal(readFileSync(join(workspace, "stock.txt"), "utf8"), "hello");
});

test("Pi2 cannot apply an accepted edit after canonical admission closes", { timeout: 2000 }, async (t) => {
  process.env[scopeKey] = "/mock/pi2-scope.json";
  const { call, emit, nextDialog, workspace } = setup(reviewPolicy);
  mkdirSync(workspace);
  const path = "review.txt";
  writeFileSync(join(workspace, path), "original");
  const shown = nextDialog(t.signal);
  const edit = call("edit", { path, edits: [{ oldText: "original", newText: "updated" }] });
  const dialog = await shown;
  assert.equal(emit("session_before_fork"), undefined);
  dialog.resolve(JSON.stringify({ result: "Accepted" }));
  assert.match((await edit).reason, /Canonical admission is closed/);
  assert.equal(readFileSync(join(workspace, path), "utf8"), "original");
});

function askAnswer(index, overrides = {}) {
  return JSON.stringify({ v: 1, cancelled: false, answers: [{
    id: "permission", answered: true, selected: [index], labels: [pi2Options[index - 1]], ...overrides,
  }] });
}

test("Pi2 shell approvals show only the command in the preview", { timeout: 2000 }, async () => {
  process.env[scopeKey] = "/mock/pi2-scope.json";
  const { call, dialogs, command: setPermissions } = setup(reviewPolicy);
  for (const [toolName, command, preview] of [
    ["bash", 'echo "hello"\nprintf world', 'echo "hello" printf world'],
    ["powershell", 'Get-Item .\r\nWrite-Output "hello"', 'Get-Item . Write-Output "hello"'],
  ]) {
    if (toolName === "powershell") await setPermissions("set sandbox yolo");
    const pending = call(toolName === "bash" ? "sandbox_bash" : toolName, { command, timeout: 31 });
    await setImmediate();
    const dialog = dialogs.at(-1);
    assert.equal(dialog.title, "__pi_ask__");
    assert.equal(JSON.parse(dialog.options[0]).questions[0].question, `Allow \`${toolName}\`? ${preview}`);
    dialog.resolve(askAnswer(1));
    assert.equal(await pending, undefined);
  }
});

test("Pi2 truncates long tool details in the ask float so it does not overflow", { timeout: 2000 }, async () => {
  process.env[scopeKey] = "/mock/pi2-scope.json";
  const { command, call, dialogs } = setup(reviewPolicy);
  await command("set sandbox.filesystem yolo");

  const mediumCommand = `echo ${"m".repeat(500)}`;
  const pendingMedium = call("sandbox_bash", { command: mediumCommand });
  await setImmediate();
  assert.equal(dialogs[0].title, "__pi_ask__");
  const mediumQuestion = JSON.parse(dialogs[0].options[0]).questions[0].question;
  assert.equal(mediumQuestion, `Allow \`bash\`? ${mediumCommand}`);
  dialogs[0].resolve(askAnswer(4));
  assert.equal((await pendingMedium).block, true);

  const longCommand = `echo ${"a".repeat(1200)}`;
  const pendingBash = call("sandbox_bash", { command: longCommand });
  await setImmediate();
  assert.equal(dialogs[1].title, "__pi_ask__");
  const bashQuestion = JSON.parse(dialogs[1].options[0]).questions[0].question;
  assert.ok(visibleWidth(bashQuestion) <= 840, `expected bounded question width, got ${visibleWidth(bashQuestion)}`);
  assert.ok(visibleWidth(bashQuestion) > 440, `expected doubled question width, got ${visibleWidth(bashQuestion)}`);
  assert.match(bashQuestion, /^Allow `bash`\? echo a+\.\.\.$/);
  dialogs[1].resolve(askAnswer(4));
  assert.equal((await pendingBash).block, true);

  const longParams = { payload: "b".repeat(1200), extra: "c".repeat(400) };
  const pendingOther = call("other", longParams);
  await setImmediate();
  assert.equal(dialogs[2].title, "__pi_ask__");
  const otherQuestion = JSON.parse(dialogs[2].options[0]).questions[0].question;
  assert.ok(visibleWidth(otherQuestion) <= 840, `expected bounded question width, got ${visibleWidth(otherQuestion)}`);
  assert.ok(visibleWidth(otherQuestion) > 440, `expected doubled question width, got ${visibleWidth(otherQuestion)}`);
  assert.match(otherQuestion, /^Allow `other`\? \{payload: b+\.\.\.$/);
  dialogs[2].resolve(askAnswer(3));
  assert.equal((await pendingOther).block, true);
});

test("Pi2 uses the ask float for ordinary approvals and keeps file diff review", { timeout: 2000 }, async () => {
  process.env[scopeKey] = "/mock/pi2-scope.json";
  const { command, call, dialogs, sessionStart } = setup(reviewPolicy);
  await command("set sandbox.filesystem yolo");
  const input = { query: 'two spaces  and\na "quote"\\path\r\nnext' };
  const first = call("other", input);
  await setImmediate();
  assert.equal(dialogs[0].title, "__pi_ask__");
  const { v, questions } = JSON.parse(dialogs[0].options[0]);
  assert.equal(v, 1);
  assert.equal(questions.length, 1);
  assert.equal(questions[0].id, "permission");
  assert.equal(questions[0].question, 'Allow `other`? {query: two spaces  and a "quote"\\path next}');
  assert.deepEqual(questions[0].options.map(({ label }) => label), ["Allow", "Allow `other` in this session", "Deny"]);
  assert.match(questions[0].options[1].description, /regardless of arguments/);
  dialogs[0].resolve(askOption(dialogs[0], 2));
  assert.equal(await first, undefined);
  assert.equal(await call("other", { query: "different" }), undefined);
  assert.equal(dialogs.length, 1);

  sessionStart();
  await command("set sandbox.filesystem yolo");
  const changed = call("other", { query: "changed" });
  await setImmediate();
  dialogs[1].resolve(askAnswer(0, { selected: [], labels: [], custom: "Allow in this session" }));
  assert.deepEqual(await changed, { block: true, reason: `[rejected] ${sessionChoice}` });
  const again = call("other", { query: "changed" });
  await setImmediate();
  dialogs[2].resolve(askAnswer(3));
  assert.equal((await again).block, true);

  sessionStart();
  await command("set sandbox.filesystem yolo");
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
    const result = await diff;
    assert.equal(result.block, true);
    assert.equal(result.terminate, undefined);
  }
});

test("Pi2 forwards the native stale-edit error without stopping the turn or writing", { timeout: 2000 }, async () => {
  process.env[scopeKey] = "/mock/pi2-scope.json";
  const { command, call, dialogs } = setup(reviewPolicy);
  await command("set sandbox.filesystem yolo");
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
    block: true, reason: "[rejected] No diff review approval for sample.txt.",
  });
  assert.equal(readFileSync(file, "utf8"), "current text\n");
});

test("Pi2 ask cancellation and invalid replies block without prompting again", { timeout: 2000 }, async () => {
  process.env[scopeKey] = "/mock/pi2-scope.json";
  const { call, dialogs } = setup(reviewPolicy);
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
    const { command, call, dialogs } = setup(reviewPolicy, mode);
    await command("set sandbox.filesystem yolo");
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
        assert.match(dialogs[index].render(), new RegExp(`\\[s\\] Allow \`${tool}\` in \`a\\.txt\` in this session`));
        assert.match(dialogs[index].render(), new RegExp(`\\[f\\] Allow \`${tool}\` in \`\\./\\*\` in this session`));
        assert.match(dialogs[index].render(), new RegExp(`\\[t\\] Allow \`${tool}\` in \`\\./\\*\\*\` in this session`));
        assert.match(dialogs[index].render(), new RegExp(`\\[l\\] Allow \`${tool}\` in this session`));
        dialogs[index].key("s");
      } else {
        assert.deepEqual(dialogs[index].options, [
          "Allow",
          `Allow \`${tool}\` in \`a.txt\` in this session`,
          `Allow \`${tool}\` in \`./*\` in this session`,
          `Allow \`${tool}\` in \`./**\` in this session`,
          `Allow \`${tool}\` in this session`,
          "Deny",
          "Deny with Reason",
        ]);
        assert.equal(dialogs[index].title, `Allow \`${tool}\`?\n\n${JSON.stringify(input, null, 2)}\n\n` +
          `${sessionChoice}: Approve this tool for the same path, regardless of other arguments.`);
        dialogs[index].resolve(`Allow \`${tool}\` in \`a.txt\` in this session`);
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
  const { call, dialogs, command } = setup(reviewPolicy, "tui");
  const input = { command: "echo  hello\necho world\x1b\n  echo originally indented", timeout: 31 };
  const once = call("sandbox_bash", input);
  await setImmediate();
  const first = dialogs[0];
  assert.deepEqual(first.options.blocked, { kind: "permission", message: "Allow `bash`?" });
  assert.match(first.render(), /│ echo  hello[^\n]*\n│ echo world\\u001b[^\n]*\n│ {3}echo originally indented/);
  assert.match(stripVTControlCharacters(first.render()), /Allow `bash`\?\n╭─+╮[\s\S]*╰─+╯\n → \[a\] Allow/);
  const unstyled = first.render().replaceAll("\x1b[1m", "").replaceAll("\x1b[22m", "");
  assert.doesNotMatch(unstyled, /command:|"command"|timeout/);
  assert.ok(!unstyled.includes("\x1b"));
  assert.deepEqual([...first.render().matchAll(/\[([asldr])\] ([^\n]+)/g)].map((m) => [m[1], m[2]]), [
    ["a", "Allow"], ["s", sessionChoice], ["l", "Allow `bash` in this session"], ["d", "Deny"], ["r", "Deny with Reason"],
  ]);
  first.key("a");
  assert.equal(await once, undefined);

  const denied = call("sandbox_bash", input);
  await setImmediate();
  dialogs[1].key("d");
  assert.equal((await denied).block, true);

  await command("set sandbox yolo");
  const withReason = call("powershell", { command: "Get-Item .", timeout: 31 });
  await setImmediate();
  assert.match(stripVTControlCharacters(dialogs[2].render()),
    /Allow `powershell`\?\n╭─+╮\n│ Get-Item \.[^\n]*\n╰─+╯\n → \[a\] Allow/);
  assert.doesNotMatch(dialogs[2].render(), /command:|"command"|timeout/);
  dialogs[2].key("r");
  await setImmediate();
  assert.equal(dialogs[3].kind, "input");
  dialogs[3].resolve("  not now  ");
  assert.deepEqual(await withReason, { block: true, reason: "[rejected] not now" });

  await command("set sandbox enforce");
  const session = call("sandbox_bash", input);
  await setImmediate();
  dialogs[4].key("\x1b[B");
  assert.match(dialogs[4].render(), /→ \[s\] Allow in this session/);
  dialogs[4].key("\r");
  assert.equal(await session, undefined);
  assert.equal(await call("sandbox_bash", { ...input, timeout: 32 }), undefined);

  const cancelled = call("sandbox_bash", { ...input, command: "echo changed" });
  await setImmediate();
  dialogs[5].key("\x1b");
  assert.equal((await cancelled).block, true);
});

test("TUI boxes ordinary tool arguments with bold keys and aligned literal values", { timeout: 2000 }, async () => {
  const { call, dialogs } = setup(reviewPolicy, "tui");
  const pending = call("other", {
    query: 'quoted "value"\\path\nsecond line', nested: { count: 2 }, all: false, "語語語": 3,
  });
  await setImmediate();
  const prompt = dialogs[0];
  const output = prompt.render(44);
  assert.match(stripVTControlCharacters(output), /Allow `other`\?\n[\s\S]*regardless of arguments\.\n╭─{42}╮[\s\S]*╰─{42}╯\n → \[a\] Allow/);
  assert.ok(output.includes('│ \x1b[1mquery\x1b[22m:  quoted "value"\\path'));
  assert.match(output, /\n│ {9}second line/);
  assert.ok(output.includes("\x1b[1mcount\x1b[22m: 2"));
  assert.ok(output.includes("\x1b[1mall\x1b[22m:    false"));
  assert.ok(output.includes("\x1b[1m語語語\x1b[22m: 3"));
  prompt.key("d");
  assert.equal((await pending).block, true);

  const emptyPending = call("other", {});
  await setImmediate();
  const emptyOutput = stripVTControlCharacters(dialogs[1].render(44));
  assert.doesNotMatch(emptyOutput, /╭|╰|No arguments/);
  assert.match(emptyOutput, /Allow `other`\?\n[\s\S]*regardless of arguments\.\n\n → \[a\] Allow/);
  dialogs[1].key("d");
  assert.equal((await emptyPending).block, true);
});

test("TUI defers native read and generic tool renderers until approval", { timeout: 2000 }, async () => {
  const { call, dialogs, emit, resolveRenderer } = setup({ defaultGroup: "globalEntry", groups: { globalEntry: { tools: { read: { "sample.txt": "ask" }, another_tool: "ask" } } } }, "tui");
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

test("TUI keeps denied previews hidden and does not load live edit previews before approval", { timeout: 2000 }, async () => {
  const { command, call, dialogs, emit, resolveRenderer } = setup({ defaultGroup: "globalEntry", groups: { globalEntry: { tools: { read: { "sample.txt": "ask" } } } } }, "tui");
  await command("set sandbox.filesystem yolo");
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
  assert.equal(resolveRenderer("write", renderer).renderCall({}, {}, context), component);
  assert.equal(resolveRenderer("edit", renderer).renderCall({}, {}, context).render(80)[0].trim(), "edit");
  assert.equal(setup().resolveRenderer("read", renderer), renderer);
});

test("TUI reveals a read preview without a dialog when policy allows it", async () => {
  const { command, call, dialogs, emit, resolveRenderer } = setup({ defaultGroup: "globalEntry", groups: { globalEntry: { tools: { read: { "sample.txt": "allow" } } } } }, "tui");
  await command("set sandbox.filesystem yolo");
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
  const { command, call, dialogs, emit, resolveRenderer, getToolsExpanded, sessionStart } = setup(reviewPolicy, "tui");
  await command("set sandbox.filesystem yolo");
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
    const callHeader = tool === "edit" ? "edit sample.txt" : "native sample.txt";
    assert.deepEqual(renderer.renderCall(input, {}, context).render(80).map((line) => line.trimEnd()), [callHeader]);
    const changedInput = { ...input, path: "review-this.txt" };
    const file = call(tool, changedInput, event);
    await setImmediate();
    const prompt = dialogs.at(-1);
    assert.match(stripVTControlCharacters(prompt.render(220)), new RegExp(`native [^\\n]*review-this.txt[\\s\\S]*Allow \`${tool}\`\\?`));
    assert.doesNotMatch(prompt.render(), /sample\.txt|proposed text/);
    assert.deepEqual(renderer.renderCall(input, {}, context).render(80), []);
    const previous = getToolsExpanded();
    prompt.key("\x0f");
    assert.equal(getToolsExpanded(), !previous);
    assert.equal(/native [^\n]*review-this.txt expanded/.test(stripVTControlCharacters(prompt.render(220))), !previous);
    prompt.key("d");
    assert.equal((await file).block, true);
    assert.equal(invalidations, 2);
    assert.deepEqual(renderer.renderCall(input, {}, context).render(80).map((line) => line.trimEnd()), [callHeader]);
    emit("tool_execution_end", event);
    sessionStart();
    await command("set sandbox.filesystem yolo");

    for (const [args, metadata] of [
      [input, { ...event, parentToolCallId: "parent" }],
      [{ ...input, path: "changed.txt" }, event],
      [input, { toolCallId: "unmatched" }],
    ]) {
      const fallback = call(tool, args, metadata);
      await setImmediate();
      const dialog = dialogs.at(-1);
      const preview = stripVTControlCharacters(dialog.render());
      assert.match(preview, new RegExp(`${args.path}[\\s\\S]*Allow \`${tool}\`\\?`));
      if (tool === "write") assert.match(preview, /proposed text[\s\S]*Allow `write`\?/);
      assert.doesNotMatch(preview, /Proposed contents|Edit 1: (?:before|after)|"(?:path|content|edits|oldText|newText)"/);
      dialog.key("d");
      assert.equal((await fallback).block, true);
    }
  }

  // sandbox_write / sandbox_edit also reuse a 3rd-party write/edit TUI renderer (e.g. pi-tidy).
  const aliasSetup = setup({
    defaultGroup: "entry",
    groups: { entry: { tools: { write: "ask", edit: "ask" }, sandbox: { filesystem: { "./**": "allow" } } } },
  }, "tui", true, { installed: ["write", "edit"] });
  mkdirSync(aliasSetup.workspace, { recursive: true });
  writeFileSync(join(aliasSetup.workspace, "sample.txt"), "old");
  for (const [tool, alias, input] of [
    ["write", "sandbox_write", { path: "sample.txt", content: "proposed text" }],
    ["edit", "sandbox_edit", { path: "sample.txt", edits: [{ oldText: "old", newText: "new" }] }],
  ]) {
    aliasSetup.resolveRenderer(tool, { renderShell: "self", renderCall: (args) => ({
      render: () => [`third-party ${tool} ${args.path}`], invalidate() {},
    }) });
    const event = { toolCallId: alias };
    aliasSetup.emit("tool_execution_start", { toolName: alias, ...event });
    const pending = aliasSetup.call(alias, input, event);
    await setImmediate();
    const prompt = aliasSetup.dialogs.at(-1);
    assert.match(stripVTControlCharacters(prompt.render(220)), new RegExp(`third-party ${tool} [^\\n]*sample\\.txt[\\s\\S]*Allow \`${tool}\`\\?`));
    prompt.key("d");
    assert.equal((await pending).block, true);
  }
});

test("TUI renders Pi's write contents above approval even if the transcript is not painted", { timeout: 2000 }, async () => {
  const { command, call, dialogs, emit, resolveRenderer } = setup(reviewPolicy, "tui");
  await command("set sandbox.filesystem yolo");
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
  assert.match(preview, /write preview\.txt[\s\S]*first proposed line[\s\S]*second proposed line[\s\S]*Allow `write`\?/);
  assert.doesNotMatch(preview, /Proposed contents|"content"/);
  assert.equal(preview.match(/first proposed line/g)?.length, 1);
  prompt.key("d");
  assert.equal((await pending).block, true);
  assert.equal(invalidations, 1);
  assert.match(renderer.renderCall(input, theme, context).render(100).join("\n"), /first proposed line/);
});

test("TUI crops long bash commands and parameters to screen height and re-wraps on resize", { timeout: 2000 }, async (t) => {
  const { call, dialogs, nextDialog, startRelay } = setup(reviewPolicy, "tui");
  const longCommand = Array.from({ length: 40 }, (_, i) => `echo line-${String(i + 1).padStart(2, "0")} ${"x".repeat(30)}`).join("\n");
  const pendingBash = call("sandbox_bash", { command: longCommand });
  await setImmediate();
  const bashDialog = dialogs[0];

  // Even when terminal.rows is undefined, the preview box height stays bounded (<= 16 lines) and scrollable.
  const unboundedLines = bashDialog.renderLines(80);
  const unboundedBoxLines = unboundedLines.filter((line) => /^[╭│╰]/.test(stripVTControlCharacters(line)));
  assert.ok(unboundedBoxLines.length <= 16, `expected <= 16 preview lines when rows undefined, got ${unboundedBoxLines.length}`);
  for (const line of unboundedBoxLines) assert.equal(visibleWidth(line), 80);
  const unboundedText = stripVTControlCharacters(bashDialog.render(80));
  assert.match(unboundedText, /echo line-01/);
  assert.doesNotMatch(unboundedText, /echo line-40/);
  assert.match(unboundedText, /\.\.\. \(\d+ more lines\) · PgUp\/PgDn/);

  bashDialog.tui.mode = "fullscreen";
  bashDialog.resize(80, 18);

  const initialLines = bashDialog.renderLines();
  assert.ok(initialLines.length <= 11, `expected <= 11 lines, got ${initialLines.length}`);
  for (const line of initialLines) assert.ok(visibleWidth(line) <= 80);
  const initialText = stripVTControlCharacters(bashDialog.render());
  assert.match(initialText, /Allow `bash`\?\n╭─+╮[\s\S]*\.\.\. \(\d+ more lines\) · PgUp\/PgDn[\s\S]*╰─+╯\n → \[a\] Allow[\s\S]*\[r\] Deny with Reason$/);

  // Narrower and shorter terminal re-wraps and re-crops while keeping the full prompt visible.
  bashDialog.resize(36, 14);
  const narrowLines = bashDialog.renderLines();
  assert.ok(narrowLines.length <= 7, `expected <= 7 lines, got ${narrowLines.length}`);
  for (const line of narrowLines) assert.ok(visibleWidth(line) <= 36);
  const narrowText = stripVTControlCharacters(bashDialog.render());
  assert.match(narrowText, /Allow `bash`\?[\s\S]*\.\.\.[\s\S]*\[a\] Allow[\s\S]*\[r\] Deny with Reason$/);

  // Taller terminal stays bounded to <= 16 preview lines and supports keyboard scrolling to line 40.
  bashDialog.resize(80, 60);
  const tallLines = bashDialog.renderLines();
  const tallBoxLines = tallLines.filter((line) => /^[╭│╰]/.test(stripVTControlCharacters(line)));
  assert.ok(tallBoxLines.length <= 16, `expected <= 16 preview lines on tall terminal, got ${tallBoxLines.length}`);
  for (const line of tallBoxLines) assert.equal(visibleWidth(line), 80);
  const tallText = stripVTControlCharacters(bashDialog.render());
  assert.match(tallText, /echo line-01/);
  assert.doesNotMatch(tallText, /echo line-40/);
  assert.match(tallText, /\.\.\. \(27 more lines\) · PgUp\/PgDn/);

  // PageDown scrolls down and shows both top and bottom scroll indicators.
  bashDialog.key("\x1b[6~");
  const afterPageDown = stripVTControlCharacters(bashDialog.render());
  assert.match(afterPageDown, /\.\.\. \(12 lines above\)/);
  assert.match(afterPageDown, /echo line-13/);
  assert.match(afterPageDown, /\.\.\. \(16 more lines\)/);

  // PageUp scrolls back toward top.
  bashDialog.key("\x1b[5~");
  const afterPageUp = stripVTControlCharacters(bashDialog.render());
  assert.match(afterPageUp, /\.\.\. \(1 line above\)/);
  assert.match(afterPageUp, /echo line-02/);
  assert.match(afterPageUp, /\.\.\. \(27 more lines\)/);

  // Ctrl+D and Ctrl+U scroll by half a page.
  bashDialog.key("\x04");
  const afterCtrlD = stripVTControlCharacters(bashDialog.render());
  assert.match(afterCtrlD, /\.\.\. \(7 lines above\)/);
  assert.match(afterCtrlD, /echo line-08/);
  bashDialog.key("\x15");
  const afterCtrlU = stripVTControlCharacters(bashDialog.render());
  assert.match(afterCtrlU, /\.\.\. \(1 line above\)/);
  assert.match(afterCtrlU, /echo line-02/);

  // Shift+Down and Shift+Up scroll by one line.
  bashDialog.key("\x1b[1;2B");
  assert.match(stripVTControlCharacters(bashDialog.render()), /\.\.\. \(2 lines above\)/);
  bashDialog.key("\x1b[1;2A");
  assert.match(stripVTControlCharacters(bashDialog.render()), /\.\.\. \(1 line above\)/);

  // End jumps to the bottom showing the very last line with only top indicator.
  bashDialog.key("\x1b[F");
  const atBottom = stripVTControlCharacters(bashDialog.render());
  assert.match(atBottom, /\.\.\. \(27 lines above\)/);
  assert.match(atBottom, /echo line-40/);
  assert.doesNotMatch(atBottom, /more lines/);

  // Home jumps back to the top.
  bashDialog.key("\x1b[H");
  const atTop = stripVTControlCharacters(bashDialog.render());
  assert.match(atTop, /echo line-01/);
  assert.match(atTop, /\.\.\. \(27 more lines\) · PgUp\/PgDn/);
  assert.doesNotMatch(atTop, /lines above/);

  // Ultra-small terminal omits preview rather than pushing the permission prompt off screen.
  bashDialog.resize(80, 8);
  const tinyText = stripVTControlCharacters(bashDialog.render());
  assert.match(tinyText, /Allow `bash`\?[\s\S]*\[a\] Allow[\s\S]*\[r\] Deny with Reason$/);

  bashDialog.key("d");
  assert.equal((await pendingBash).block, true);

  // Short 10-line command on a tall terminal is uncropped.
  const shortCommand = Array.from({ length: 10 }, (_, i) => `echo short-${String(i + 1).padStart(2, "0")}`).join("\n");
  const pendingShort = call("sandbox_bash", { command: shortCommand });
  await setImmediate();
  const shortDialog = dialogs[1];
  shortDialog.tui.mode = "fullscreen";
  shortDialog.resize(80, 60);
  const shortText = stripVTControlCharacters(shortDialog.render());
  assert.match(shortText, /echo short-01[\s\S]*echo short-10/);
  assert.doesNotMatch(shortText, /more lines/);
  shortDialog.key("d");
  assert.equal((await pendingShort).block, true);

  // Ordinary tool with many parameters is cropped, scrollable by wheel, and collapsible by mouse click.
  const longParams = Object.fromEntries(Array.from({ length: 25 }, (_, i) => [`param_${i + 1}`, `value_${i + 1}`]));
  const pendingOther = call("other", longParams);
  await setImmediate();
  const otherDialog = dialogs[2];
  otherDialog.tui.mode = "fullscreen";
  otherDialog.resize(70, 22);

  const paramLines = otherDialog.renderLines();
  assert.ok(paramLines.length <= 15, `expected <= 15 lines, got ${paramLines.length}`);
  for (const line of paramLines) assert.ok(visibleWidth(line) <= 70);
  const paramText = stripVTControlCharacters(otherDialog.render());
  assert.match(paramText, /param_1:[\s\S]*\.\.\. \(\d+ more lines\)[\s\S]*\[a\] Allow[\s\S]*\[r\] Deny with Reason$/);

  // Wheel down scrolls the cropped parameters box and shows both top and bottom indicators.
  const wheelRes = otherDialog.mouse({ type: "wheel", button: "none", x: 5, y: 3, screenX: 5, screenY: 3, width: 70, height: paramLines.length, shift: false, alt: false, ctrl: false, wheelDelta: 5 });
  assert.deepEqual(wheelRes, { handled: true, render: true });
  const scrolledText = stripVTControlCharacters(otherDialog.render());
  assert.doesNotMatch(scrolledText, /\bparam_1:/);
  assert.match(scrolledText, /\.\.\. \(5 lines above\)/);
  assert.match(scrolledText, /\bparam_6:/);
  assert.match(scrolledText, /\.\.\. \(\d+ more lines\)/);

  // Left-click inside the preview box collapses it to a compact preview.
  const clickCollapse = otherDialog.mouse({ type: "click", button: "left", x: 5, y: 3, screenX: 5, screenY: 3, width: 70, height: paramLines.length, shift: false, alt: false, ctrl: false, clickCount: 1 });
  assert.deepEqual(clickCollapse, { handled: true, render: true });
  const collapsedLines = otherDialog.renderLines();
  assert.ok(collapsedLines.length < paramLines.length);
  assert.match(stripVTControlCharacters(otherDialog.render()), /\.\.\. \(\d+ more lines, click to expand\)/);

  // Left-click on options outside preview does not toggle.
  const clickOutside = otherDialog.mouse({ type: "click", button: "left", x: 5, y: collapsedLines.length - 1, screenX: 5, screenY: collapsedLines.length - 1, width: 70, height: collapsedLines.length, shift: false, alt: false, ctrl: false, clickCount: 1 });
  assert.equal(clickOutside, undefined);

  // Left-click inside the preview box again expands it back.
  const clickExpand = otherDialog.mouse({ type: "click", button: "left", x: 5, y: 3, screenX: 5, screenY: 3, width: 70, height: collapsedLines.length, shift: false, alt: false, ctrl: false, clickCount: 1 });
  assert.deepEqual(clickExpand, { handled: true, render: true });
  assert.equal(otherDialog.renderLines().length, paramLines.length);

  otherDialog.key("d");
  assert.equal((await pendingOther).block, true);

  // Very long heading (reviewNote) is clamped so total rendered lines never exceed maxTotalLines and options remain visible.
  const alias = startRelay(t);
  const { version } = await requestSessionState(alias, []);
  const noteShown = nextDialog(t.signal);
  const longNote = Array.from({ length: 20 }, (_, i) => `reason-segment-${i + 1} ${"detail ".repeat(8)}`).join(" ");
  const pendingNote = requestApproval(alias, {
    ...relayRequest,
    input: { command: "echo hi" },
    cwd: dirs.project,
    scope: { kind: "tool" },
    version,
    reviewNote: { reviewer: "model", reason: longNote },
  }, 0);
  const noteDialog = await noteShown;
  noteDialog.tui.mode = "fullscreen";
  noteDialog.resize(60, 16); // maxTotalLines = 16 - 7 = 9
  const noteLines = noteDialog.renderLines();
  assert.ok(noteLines.length <= 9, `expected <= 9 lines, got ${noteLines.length}`);
  for (const line of noteLines) assert.ok(visibleWidth(line) <= 60);
  const noteText = stripVTControlCharacters(noteDialog.render());
  assert.match(noteText, /^ Allow `bash`\?/);
  assert.match(noteText, /\.\.\.\n → \[a\] Allow[\s\S]*\[r\] Deny with Reason$/);
  noteDialog.key("d");
  assert.equal(await pendingNote, undefined);
});

test("TUI crops long write and edit previews and supports mouse click collapse/expand and resize", { timeout: 2000 }, async () => {
  const { command, call, dialogs, emit, resolveRenderer, getToolsExpanded } = setup(reviewPolicy, "tui");
  await command("set sandbox.filesystem yolo");

  // Long write preview cropped to terminal height, with mouse click toggling expanded state.
  const writeId = "long-write";
  const content = Array.from({ length: 60 }, (_, i) => `write-line-${i + 1}`).join("\n");
  emit("tool_execution_start", { toolName: "write", toolCallId: writeId });
  const pendingWrite = call("write", { path: "big.txt", content }, { toolCallId: writeId });
  await setImmediate();
  const writeDialog = dialogs[0];
  writeDialog.tui.mode = "fullscreen";
  writeDialog.resize(80, 20);

  const writeLines = writeDialog.renderLines();
  assert.ok(writeLines.length <= 13, `expected <= 13 lines, got ${writeLines.length}`);
  for (const line of writeLines) assert.ok(visibleWidth(line) <= 80);
  assert.match(stripVTControlCharacters(writeDialog.render()), /\.\.\. \(\d+ more lines\)[\s\S]*Allow `write`\?[\s\S]*\[a\] Allow[\s\S]*\[r\] Deny with Reason$/);

  const prevExpanded = getToolsExpanded();
  const clickWrite = writeDialog.mouse({ type: "click", button: "left", x: 2, y: 1, screenX: 2, screenY: 1, width: 80, height: writeLines.length, shift: false, alt: false, ctrl: false, clickCount: 1 });
  assert.deepEqual(clickWrite, { handled: true, render: true });
  assert.equal(getToolsExpanded(), !prevExpanded);
  // Still stays within terminal height when expanded.
  assert.ok(writeDialog.renderLines().length <= 13);
  writeDialog.key("d");
  assert.equal((await pendingWrite).block, true);

  // Edit preview with static multi-line renderer collapses and expands via mouse click and re-crops on resize.
  const editRenderer = {
    renderShell: "self",
    renderCall: () => ({
      render: (width) => Array.from({ length: 30 }, (_, i) => `diff-line-${i + 1}`.slice(0, width)),
      invalidate() {},
    }),
    renderResult: () => ({ render: () => [], invalidate() {} }),
  };
  const wrappedEdit = resolveRenderer("edit", editRenderer);
  const editId = "long-edit";
  emit("tool_execution_start", { toolName: "edit", toolCallId: editId });
  wrappedEdit.renderCall({ path: "a.txt", edits: [{ oldText: "a", newText: "b" }] }, {}, { toolCallId: editId, cwd: dirs.project, state: {}, invalidate() {} });
  const pendingEdit = call("edit", { path: "a.txt", edits: [{ oldText: "a", newText: "b" }] }, { toolCallId: editId });
  await setImmediate();
  const editDialog = dialogs[1];
  editDialog.tui.mode = "fullscreen";
  editDialog.resize(80, 24);

  const editLines = editDialog.renderLines();
  assert.ok(editLines.length <= 17, `expected <= 17 lines, got ${editLines.length}`);
  assert.match(stripVTControlCharacters(editDialog.render()), /diff-line-1[\s\S]*\.\.\. \(\d+ more lines\)[\s\S]*Allow `edit`\?[\s\S]*\[r\] Deny with Reason$/);

  // Click collapses the edit preview even though the renderer output itself does not change on setExpanded.
  editDialog.mouse({ type: "click", button: "left", x: 2, y: 1, screenX: 2, screenY: 1, width: 80, height: editLines.length, shift: false, alt: false, ctrl: false, clickCount: 1 });
  const collapsedEdit = editDialog.renderLines();
  assert.ok(collapsedEdit.length < editLines.length);
  assert.match(stripVTControlCharacters(editDialog.render()), /\.\.\. \(\d+ more lines, click to expand\)/);

  // Click again expands back, and resizing taller stays bounded to <= 16 preview lines and scrolls to line 30 via End.
  editDialog.mouse({ type: "click", button: "left", x: 2, y: 1, screenX: 2, screenY: 1, width: 80, height: collapsedEdit.length, shift: false, alt: false, ctrl: false, clickCount: 1 });
  assert.equal(editDialog.renderLines().length, editLines.length);
  editDialog.resize(80, 50);
  const tallEditText = stripVTControlCharacters(editDialog.render());
  assert.match(tallEditText, /diff-line-1/);
  assert.doesNotMatch(tallEditText, /diff-line-30/);
  assert.match(tallEditText, /\.\.\. \(\d+ more lines\)/);
  editDialog.key("\x1b[F");
  const bottomEditText = stripVTControlCharacters(editDialog.render());
  assert.match(bottomEditText, /\.\.\. \(\d+ lines above\)/);
  assert.match(bottomEditText, /diff-line-30/);

  editDialog.key("d");
  assert.equal((await pendingEdit).block, true);
});

test("Pi2 session grants for reads and searches match only the path", { timeout: 2000 }, async () => {
  process.env[scopeKey] = "/mock/pi2-scope.json";
  const tools = ["read", "grep", "find", "fffind", "ffgrep", "ls"];
  const { command, call, dialogs } = setup({ defaultGroup: "globalEntry", groups: { globalEntry: { tools: {
    ...Object.fromEntries(tools.map((tool) => [tool, { ".": "ask", "./**": "ask" }])),
    write: "deny",
  } } } });
  for (const tool of tools) {
    const name = ["grep", "find", "ls"].includes(tool) ? `sandbox_${tool}` : tool;
    await command(`set sandbox.filesystem ${name === tool ? "yolo" : "enforce"}`);
    const index = dialogs.length;
    const usesPattern = tool !== "read" && tool !== "ls";
    const input = tool === "read" ? { path: "file.txt", offset: 1 }
      : usesPattern ? { pattern: "needle", limit: 1 } : { limit: 1 };
    const pending = call(name, input);
    await setImmediate();
    assert.equal(dialogs.length, index + 1); // Previous tools cannot grant this call.
    assert.equal(dialogs[index].title, "__pi_ask__");
    assert.match(JSON.parse(dialogs[index].options[0]).questions[0].options[1].description, /same path, /);
    dialogs[index].resolve(askOption(dialogs[index], 2));
    assert.equal(await pending, undefined);
    const same = tool === "read" ? { path: "file.txt", offset: 5 }
      : { ...input, path: ".", limit: 5 };
    assert.equal(await call(name, same), undefined);
    if (tool === "ls") assert.equal(await call(name, { path: "" }), undefined);
    if (usesPattern) assert.equal(await call(name, { ...same, pattern: "different" }), undefined);
    assert.equal(dialogs.length, index + 1);
    const changed = call(name, { ...same, path: "elsewhere" });
    await setImmediate();
    assert.equal(dialogs.length, index + 2);
    dialogs[index + 1].resolve(askOption(dialogs[index + 1], JSON.parse(dialogs[index + 1].options[0]).questions[0].options.length));
    assert.equal((await changed).block, true);
  }
  await command("set sandbox.filesystem yolo");
  assert.match((await call("write", { path: "file.txt", content: "new" })).reason, /policy denied/);
});

test("a path-aware tool with no valid path cannot create a session grant", { timeout: 2000 }, async () => {
  const { command, call, dialogs } = setup(reviewPolicy);
  await command("set sandbox.filesystem yolo");
  assert.match((await call("read", { offset: 1 })).reason, /Permission policy denied read/);
  assert.equal(dialogs.length, 0);
});

test("tool-name-only grants cover queued calls with different arguments but not other tools or sessions", { timeout: 2000 }, async () => {
  const { call, dialogs, sessionStart } = setup({ defaultGroup: "globalEntry", groups: { globalEntry: { tools: { "*": "ask" } } } });
  const first = call("lookup", { query: "first" });
  const next = call("lookup", { query: "second", options: { limit: 10 } });
  await setImmediate();
  assert.match(dialogs[0].title, /regardless of arguments/);
  dialogs[0].resolve("Allow `lookup` in this session");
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
  const { call, dialogs, command } = setup({ defaultGroup: "globalEntry", groups: { globalEntry: { tools: { "*": "ask", codemode: "ask" } } } });
  for (const [tool, field, value] of [
    ["sandbox_bash", "command", "echo first\necho second"],
    ["powershell", "command", "echo first\necho second"],
    ["codemode", "code", "text(1);\ntext(2);"],
  ]) {
    if (tool === "powershell") await command("set sandbox yolo");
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
  const { call, dialogs, command } = setup({ defaultGroup: "globalEntry", groups: { globalEntry: { tools: { "*": "ask", codemode: "ask" } } } });
  for (const [tool, input] of [["sandbox_bash", {}], ["powershell", { command: 1 }], ["codemode", { code: " " }]]) {
    if (tool === "powershell") await command("set sandbox yolo");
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
  const { call, dialogs, sessionStart, command } = setup(reviewPolicy);
  const input = { command: "echo  hi", timeout: 1, nested: { count: 1, args: [true, null] } };
  const reordered = { nested: { args: [true, null], count: 1 }, command: "echo  hi" };
  const first = call("sandbox_bash", input);
  const next = call("sandbox_bash", {
    ...reordered, timeout: 5, timeoutMs: 5000, timeout_ms: 5000, timeoutMinutes: 1, waitMs: 100,
    limit: 5, maxLines: 50,
  });
  await setImmediate();
  dialogs[0].resolve(sessionChoice);
  assert.equal(await first, undefined);
  assert.equal(await next, undefined);
  assert.equal(dialogs.length, 1);

  input.command = "echo hi";
  for (const [tool, args] of [["powershell", reordered], ["sandbox_bash", input]]) {
    await command(tool === "powershell" ? "set sandbox yolo" : "set sandbox enforce");
    const dialogIndex = dialogs.length;
    const pending = call(tool, args);
    await setImmediate();
    assert.equal(dialogs.length, dialogIndex + 1);
    dialogs[dialogIndex].resolve(undefined);
    assert.equal((await pending).block, true);
  }
  assert.equal(await call("sandbox_bash", reordered), undefined);
  assert.match((await call("sandbox_bash", reordered, {}, { hasUI: false, mode: "print" })).reason, /interactive UI/);

  sessionStart();
  const dialogIndex = dialogs.length;
  const newSession = call("sandbox_bash", reordered);
  await setImmediate();
  assert.equal(dialogs.length, dialogIndex + 1);
  dialogs[dialogIndex].resolve(undefined);
  assert.equal((await newSession).block, true);
});

test("a pending approval cannot populate the next session's grants", { timeout: 2000 }, async () => {
  const { call, dialogs, sessionStart } = setup({ defaultGroup: "globalEntry", groups: { globalEntry: { sandbox: { filesystem: {
    [join(dirs.project, "..", "a.txt")]: "ask",
  } } } } });
  const first = call("sandbox_ls", { path: "../a.txt" });
  await setImmediate();
  sessionStart();
  const next = call("sandbox_ls", { path: "../a.txt" });
  dialogs[0].resolve(sessionChoice);
  assert.match((await first).reason, /Sandbox access not granted/);
  await setImmediate();
  assert.equal(dialogs.length, 2);
  dialogs[1].resolve(undefined);
  assert.equal((await next).block, true);
});

test("a path miss can use a less specific tool rule", async () => {
  const { command, call, notifications } = setup({ defaultGroup: "globalEntry", groups: { globalEntry: {
    tools: { "read*": "deny", read: { "docs/*.md": "allow", "docs/private.md": "deny" }, "": "ask" },
  } } });
  await command("set sandbox.filesystem yolo");
  notifications.length = 0;
  const noUI = { hasUI: false, mode: "print" };
  const read = (tool, path) => call(tool, { path }, {}, noUI);
  assert.equal(await read("read", "docs/a.md"), undefined);
  assert.match((await read("read", "../manual/deep/a.md")).reason, /policy denied/);
  assert.match((await read("read", "docs/private.md")).reason, /policy denied/);
  assert.match((await read("read", "docs/deep/a.md")).reason, /policy denied/);
  assert.match((await read("reader", "docs/a.md")).reason, /policy denied/);
  assert.deepEqual(notifications, []);
});

test("unresolved named branches silently resume ranked default candidates in the UI", async () => {
  const path = "docs/private.md";
  const { command, call, notifications, dialogs } = setup({ defaultGroup: "globalEntry", groups: {
    globalEntry: {
      tools: {
        "*": "allow",
        "r*": "broadTool",
        "rea?": "specificTool",
        "re*": { "other/*": "deny" },
        read: { "docs/**": "broadArg", "docs/*.md": "specificArg", [path]: "chain" },
      },
    },
    chain: {
      tools: { "read*": "deny", read: { "docs/**": "allow", [path]: "empty" } },
    },
    empty: {}, specificArg: {}, broadArg: {}, specificTool: {}, broadTool: {},
  } });
  await command("set sandbox.filesystem yolo");
  notifications.length = 0;
  assert.equal(await call("read", { path }), undefined);
  assert.deepEqual(notifications, []);
  assert.deepEqual(dialogs, []);
});

test("named group retries matching selectors when its best argument misses", () => {
  config("global", { defaultGroup: "globalEntry", groups: { globalEntry: { tool: { read: "named.tool", "re*": "allow" } }, named: { tool: { read: { "other/**": "deny" }, "re*": "deny" } } } });
  assert.equal(loadPolicy(dirs.project, true)("read", { path: "../docs/a.md" }), "deny");
});

test("unresolved named branches fall through without writing to stderr in headless mode", async (t) => {
  config("project", { defaultGroup: "projectEntry", groups: { projectEntry: { tool: { bash: "unresolved.tool", "ba*": "allow" } }, unresolved: { tool: {} } } });
  saveTrustedProjectHashes(dirs.project, getProjectConfigHashes(dirs.project).hashes);
  const stderr = t.mock.method(process.stderr, "write", () => true);
  const { command, call, notifications } = setup(undefined, "rpc", true, { hasUI: false });
  await command("set sandbox yolo");
  notifications.length = 0;
  assert.equal(await call("bash", { command: "sensitive argument" }, {}, { hasUI: false, mode: "json" }), undefined);
  assert.equal(stderr.mock.callCount(), 0);
  assert.deepEqual(notifications, []);
});

test("file tools have independent path policies", () => {
  config("global", { defaultGroup: "globalEntry", groups: { globalEntry: { tool: {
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
  assert.equal(policy("read", { path: "../docs/a.md" }), "default.review");
  assert.equal(policy("write", { path: "../docs/a.md" }), "default.review");
  assert.equal(policy("edit", { path: "generated/a.md" }), "allow");
  assert.equal(policy("write", { path: "generated/a.md" }), "default.review");
});

test("all path-aware tools accept a single whole-tool action", () => {
  const tools = ["read", "write", "edit", "grep", "find", "fffind", "ffgrep", "ls"];
  for (const action of ["allow", "deny", "ask"]) {
    config("global", { defaultGroup: "globalEntry", groups: { globalEntry: { tool: Object.fromEntries(tools.map((tool) => [tool, action])) } } });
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
  config("global", { defaultGroup: "globalEntry", groups: { globalEntry: { tool: tools } } });
  const policy = loadPolicy(dirs.project, true);
  for (const tool of search) {
    assert.equal(policy(tool, { path: "docs/file" }), "allow", tool);
    assert.equal(policy(tool, { path: "docs/private/file" }), "deny", tool);
    assert.equal(policy(tool, {}), "deny", tool);
    assert.equal(policy(tool, { path: "./docs/file" }), "allow", tool);
  }
  assert.equal(policy("ls", { path: "" }), "deny");
  assert.equal(policy("fff-multi-grep", { constraints: "docs/**" }), "deny");
  config("global", { defaultGroup: "globalEntry", groups: { globalEntry: { tool: { "fff-multi-grep": rules } } } });
  const workspacePolicy = loadPolicy(dirs.project, true);
  assert.equal(workspacePolicy("fff-multi-grep", { constraints: "docs/**", path: "docs/a" }), "deny");
});

test("the most specific matching glob wins in every rule map", async () => {
  const { command, call } = setup({ defaultGroup: "globalEntry", groups: { globalEntry: {
    tools: {
      "tool-*": "allow", "tool-admin-*": "deny",
      "tie-a*": "deny", "tie-*z": "allow",
      read: { "src/**/secret.txt": "allow", "src/private/*.txt": "deny", "docs/**": "allow", "docs/private/*": "deny" },
      bash: { "echo a?*": "allow", "echo *": "deny" },
      powershell: { "Get-*": "allow", "Get-Item *": "deny" },
    },
  } } });
  await command("set sandbox yolo");
  const noUI = { hasUI: false, mode: "print" };
  for (const [tool, input] of [
    ["tool-admin-list", {}], ["tie-az", {}], ["read", { path: "src/private/secret.txt" }],
    ["read", { path: "docs/private/todo" }], ["bash", { command: "echo ab" }],
    ["powershell", { command: "Get-Item docs" }],
  ]) assert.match((await call(tool, input, {}, noUI)).reason, /policy denied/, tool);
  assert.equal(await call("read", { path: "src/public/secret.txt" }, {}, noUI), undefined);
});

test("tool specificity outranks origin and only trusted project loosening changes a project deny tie", async () => {
  const global = { defaultGroup: "globalEntry", groups: { globalEntry: { tool: { read: { "tie.txt": "deny", "blocked.txt": "deny", "**": "deny" }, "*": "allow" } } } };
  config("project", { defaultGroup: "projectEntry", groups: { projectEntry: { tool: { "*": "globalEntry.tool", read: { "tie.txt": "allow", "notes.txt": "allow", "block*.txt": "allow" }, write: "ask" } } } });
  const { command, call, dialogs, sessionStart } = setup(global);
  await setImmediate();
  assert.equal(dialogs.length, 1);
  dialogs.shift().resolve("Deny");
  await setImmediate();
  await command("set sandbox yolo");
  const noUI = { hasUI: false, mode: "print" };
  const write = { path: "a", content: "b" };
  const read = (path) => call("read", { path }, {}, noUI);
  const checkSpecificity = async () => {
    assert.equal(await read("notes.txt"), undefined);
    assert.match((await read("blocked.txt")).reason, /policy denied/);
    assert.match((await read(undefined)).reason, /policy denied/);
  };
  // When project loosening is denied, project config stays loaded (tightening write -> ask applies)
  // while looser project rules (tie.txt and notes.txt allow) are clamped to global deny.
  assert.match((await read("tie.txt")).reason, /policy denied/);
  assert.match((await read("notes.txt")).reason, /policy denied/);
  assert.match((await read("blocked.txt")).reason, /policy denied/);
  assert.match((await read(undefined)).reason, /policy denied/);
  assert.match((await call("write", write, {}, noUI)).reason, /interactive UI/);
  assert.equal(await call("bash", {}, {}, noUI), undefined);

  assert.match((await read("tie.txt")).reason, /policy denied/);
  sessionStart();
  await setImmediate();
  assert.equal(dialogs.length, 1);
  dialogs.shift().resolve("Allow");
  await setImmediate();
  await command("set sandbox yolo");
  assert.equal(await read("tie.txt"), undefined);
  await checkSpecificity();
  const session = updateSessionRules(emptySessionRules(dirs.project), ["set", "tool", "read", "tie.txt", "deny"]);
  assert.equal(loadPolicy(dirs.project, true)("read", { path: "tie.txt" }, session), "deny");
  const untrusted = setup(global, "rpc", false);
  await untrusted.command("set sandbox yolo");
  assert.match((await untrusted.call("read", {}, {}, noUI)).reason, /policy denied/);
  assert.equal(await untrusted.call("write", write, {}, noUI), undefined);
});

test("invalid configuration fails closed", async () => {
  const { command, call, notifications, sessionStart } = setup({ defaultGroup: "globalEntry", groups: { globalEntry: { tools: { read: "allow" } } } });
  await command("set sandbox.filesystem yolo");
  for (const [value, error] of [
    ["{", /Expected|Unexpected/],
    [{ defaultGroup: "projectEntry", groups: { projectEntry: { tool: { read: { "*": "missing" } } } } }, /unknown policy target/],
    [{ defaultGroup: "projectEntry", groups: { projectEntry: { tool: { read: { "**": "loop.tool" } } }, loop: { tool: { read: "projectEntry.tool" } } } }, /cycle/],
    [{ defaultGroup: "projectEntry", groups: { projectEntry: { toolz: {} } } }, /groups\.projectEntry\.toolz: unknown policy type "toolz"/],
    [{ defaultGroup: "projectEntry", groups: { projectEntry: { tool: { write: { "**": false } } } } }, /expected a group name/],
    [{ defaultGroup: "projectEntry", groups: { projectEntry: { tool: {} }, allow: { tool: { read: "deny" } } } }, /terminal/],
    [{ groups: {}, allowProjectPolicyLooseningGlobal: true }, /unknown key/],
    [{ defaultGroup: "projectEntry", groups: { projectEntry: { tool: { unsupported: { "*": "allow" } } } } }, /object rules/],
  ]) {
    config("project", value);
    sessionStart();
    await command("set sandbox.filesystem yolo");
    const blocked = await call("read", { path: "a" });
    assert.match(blocked.reason, /Unable to load permission policy/);
    assert.match(blocked.reason, error);
    assert.ok(blocked.reason.includes(configPath("project")));
    assert.equal(notifications.at(-2)[1], "error");
  }
  rmSync(configPath("project"));
  rmSync(configPath("global"));
  symlinkSync(join(dirs.agent, "missing.json"), configPath("global"));
  sessionStart();
  await command("set sandbox.filesystem yolo");
  assert.match((await call("read", { path: "a" })).reason, /Unable to load permission policy/);
  rmSync(configPath("global"));
  sessionStart();
  await command("set sandbox.filesystem yolo");
  assert.match((await call("read", { path: "ordinary.txt" }, {}, { hasUI: false })).reason, /Cannot route read to sandbox group/);
});

test("config loading uses config/permission-groups.json and ignores unsupported extensions/pi-permission-groups/config.json", () => {
  // Unsupported global legacy path is completely ignored when config/permission-groups.json is absent (even if invalid JSON).
  legacyConfig("global", "{");
  let policy = loadPolicy(dirs.project, false);
  assert.equal(policy.defaultGroup, "default");

  legacyConfig("global", {
    defaultGroup: "legacyGlobal",
    groups: { legacyGlobal: { tool: { read: "allow", write: "deny" } } },
  });
  policy = loadPolicy(dirs.project, false);
  assert.equal(policy.defaultGroup, "default");
  assert.equal(policy.targetType("legacyGlobal.tool"), undefined);

  // Unsupported project legacy path is completely ignored even when trusted (and even if invalid JSON).
  legacyConfig("project", "{");
  policy = loadPolicy(dirs.project, true);
  assert.equal(policy.defaultGroup, "default");
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "no_project_config");

  legacyConfig("project", {
    defaultGroup: "legacyProject",
    groups: { legacyProject: { tool: { edit: "allow" } } },
  });
  policy = loadPolicy(dirs.project, true);
  assert.equal(policy.defaultGroup, "default");
  assert.equal(policy.targetType("legacyProject.tool"), undefined);
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "no_project_config");

  // Primary global and project config/permission-groups.json paths are loaded normally.
  config("global", {
    defaultGroup: "primaryGlobal",
    groups: { primaryGlobal: { tool: { read: "deny" } } },
  });
  policy = loadPolicy(dirs.project, false);
  assert.equal(policy.defaultGroup, "primaryGlobal");
  assert.equal(policy("read", {}), "deny");
  assert.equal(policy("write", {}), "default.review");
  assert.equal(policy.targetType("legacyGlobal.tool"), undefined);

  config("project", {
    defaultGroup: "primaryProject",
    groups: { primaryProject: { tool: { bash: "deny" } } },
  });
  policy = loadPolicy(dirs.project, true);
  assert.equal(policy.defaultGroup, "primaryProject");
  assert.equal(policy("bash", {}), "deny");
  assert.equal(policy.targetType("legacyProject.tool"), undefined);

  // Fail-closed: invalid primary project config throws.
  config("project", "{");
  assert.throws(
    () => loadPolicy(dirs.project, true),
    (error) => error instanceof Error && error.message.includes(configPath("project")),
  );
  rmSync(configPath("project"));

  // Fail-closed: dangling symlink at primary global config throws.
  rmSync(configPath("global"));
  symlinkSync(join(dirs.agent, "missing.json"), configPath("global"));
  assert.throws(
    () => loadPolicy(dirs.project, false),
    (error) => error instanceof Error && error.message.includes(configPath("global")),
  );
  rmSync(configPath("global"));

  // Fail-closed: invalid JSON at primary global config throws.
  config("global", "{");
  assert.throws(
    () => loadPolicy(dirs.project, false),
    (error) => error instanceof Error && error.message.includes(configPath("global")),
  );
});

test("README links to the built-in configuration", () => {
  const readme = readFileSync(new URL("../README.md", import.meta.url), "utf8");
  const builtInSection = readme.split("### Built-in Policy\n")[1]?.split("\n## ")[0];
  assert.match(builtInSection, /\]\(extensions\/default-config\.json\)/);
});

test("shipped rules grant the project subtree but deny explicit credential paths and aliases", () => {
  mkdirSync(dirs.project);
  writeFileSync(join(dirs.project, ".env"), "fixture");
  symlinkSync(join(dirs.project, "..", "outside.txt"), join(dirs.project, "outside-link"));
  symlinkSync(".env", join(dirs.project, "credential-link"));
  const builtin = loadPolicy(dirs.project, true);
  config("global", { defaultGroup: "default" });
  const global = loadPolicy(dirs.project, true);
  rmSync(configPath("global"));
  config("project", { defaultGroup: "default" });
  const project = loadPolicy(dirs.project, true);
  for (const policy of [builtin, global, project]) {
    const sandbox = policy.sandbox("read", {});
    for (const [path, read, write] of [[".", "allow", "allow"], ["missing.txt", "allow", "allow"],
      [".pi/config/permission-groups.json", "allow", "deny"],
      [join(homedir(), ".pi/agent/config/permission-groups.json"), "allow", "deny"],
      [join(homedir(), ".pi/agent/state/permission-groups/trusted-projects.json"), "allow", "deny"],
      ["outside-link", "default.review", "default.review"], ["../outside.txt", "default.review", "default.review"], ["credential-link", "deny", "deny"],
      [".env", "deny", "deny"], [".ssh/id_rsa", "deny", "deny"], ["src/.ssh/credentials", "allow", "allow"],
      ["server.key", "allow", "allow"]]) {
      const paths = nativeFilesystemPaths(dirs.project, path, true);
      assert.equal(sandbox.path(paths, true, "read"), read, path);
      assert.equal(sandbox.path(paths, true, "write"), write, path);
    }
  }
});

test("shipped tool defaults route supported tools to default.sandbox", () => {
  mkdirSync(join(dirs.project, "docs"), { recursive: true });
  symlinkSync("docs", join(dirs.project, "inside"));
  symlinkSync("..", join(dirs.project, "outside"));
  symlinkSync("../outside.txt", join(dirs.project, "Capture d’écran.txt"));
  const relative = loadPolicy(dirs.project, true);
  config("global", { defaultGroup: "default" });
  const global = loadPolicy(dirs.project, true);
  rmSync(configPath("global"));
  config("project", { defaultGroup: "default" });
  const project = loadPolicy(dirs.project, true);
  config("project", { defaultGroup: "entry", groups: { entry: { tool: { "**": "default.tool" } } } });
  const nested = loadPolicy(dirs.project, true);
  for (const policy of [relative, global, project, nested]) {
    for (const tool of ["read", "grep", "find", "ls", "fffind", "ffgrep"]) {
      for (const path of [".", "docs/leaf", ".hidden/leaf", "inside/leaf", join(dirs.project, "docs", "leaf"),
        "../outside.txt", join(dirs.project, "..", "outside.txt"), "outside/leaf", "outside/../docs", null]) {
        assert.equal(policy(tool, { path }), "default.sandbox", `${tool}: ${path}`);
      }
      assert.equal(policy(tool, {}), "default.sandbox", tool);
    }
    assert.equal(policy("codemode", { code: "text(1);" }), "allow");
    for (const tool of ["read_file", "Read", "bash", "powershell", "write", "edit", "fff-multi-grep",
      "sandbox_ls", "sandbox_fffind", "other/tool"]) {
      assert.equal(policy(tool, { path: "." }), "default.review", tool);
    }
    assert.equal(policy("read", { path: "@docs/leaf" }), "default.sandbox");
    assert.equal(policy("read", { path: "@../outside.txt" }), "default.sandbox");
    assert.equal(policy("read", { path: "~/outside.txt" }), "default.sandbox");
    assert.equal(policy("read", { path: pathToFileURL(join(dirs.project, "docs")).href }), "default.sandbox");
    assert.equal(policy("read", { path: pathToFileURL(join(dirs.project, "..", "outside.txt")).href }), "default.sandbox");
    assert.equal(policy("read", { path: "Capture d'écran.txt" }), "default.sandbox");
  }
  config("project", { defaultGroup: "entry", groups: { entry: { tool: { ls: { ".": "default.sandbox" } } } } });
  assert.equal(loadPolicy(dirs.project, true)("ls", { path: "." }), "default.sandbox");
});

test("sandbox policy uses literal subtrees without traversing the workspace", () => {
  mkdirSync(dirs.project);
  symlinkSync("loop", join(dirs.project, "loop"));
  const sandbox = loadPolicy(dirs.project, true).sandbox("grep", {});
  assert.equal(sandbox.path(nativeFilesystemPaths(dirs.project, "new.txt", true)), "allow");
  assert.equal(sandbox.path(nativeFilesystemPaths(dirs.project, "../new.txt", true)), "default.review");
  assert.throws(() => nativeFilesystemPaths(dirs.project, "loop", true), /link chain/);
});

test("sandbox_ls uses shipped ls defaults for rooted and outside paths", { timeout: 2000 }, async (t) => {
  mkdirSync(dirs.project);
  const { call, nextDialog, dialogs } = setup(undefined, "tui", true, { installed: ["ls"] });
  assert.match((await call("read", { path: ".env" })).reason, /Sandbox policy denied/);
  assert.equal(await call("sandbox_ls", {}), undefined);
  assert.equal(dialogs.length, 0);
  const first = nextDialog(t.signal);
  const result = call("sandbox_ls", { path: ".." });
  const filesystem = await first;
  assert.match(filesystem.render(), /ls/);
  filesystem.key("a");
  assert.equal(await result, undefined);
  assert.equal(dialogs.length, 1);
});

test("sandbox_ls ignores alias-key rules and uses original approvals through dispatch", { timeout: 2000 }, async (t) => {
  mkdirSync(dirs.project);
  config("project", { defaultGroup: "projectEntry", groups: { projectEntry: { tool: { ls: { ".": "ask" }, sandbox_ls: "deny" }, sandbox: { filesystem: { "/**": "default.sandbox" } } } } });
  const { call, command, execute, nextDialog, dialogs } = setup({ defaultGroup: "globalEntry", groups: {
    globalEntry: { tools: { sandbox_ls: "deny" } },
  } }, "rpc", true, { installed: ["ls"] });
  await command("set tool sandbox_ls deny");
  const id = randomUUID();
  const shown = nextDialog(t.signal);
  const pending = call("sandbox_ls", {}, { toolCallId: id });
  const dialog = await shown;
  assert.match(dialog.title, /Allow `ls`\?/);
  dialog.resolve(exactSession(dialog));
  assert.equal(await pending, undefined);
  await execute("sandbox_ls", {}, undefined, id);
  const staleId = randomUUID();
  assert.equal(await call("sandbox_ls", {}, { toolCallId: staleId }), undefined);
  assert.equal(dialogs.length, 1);
  await command("set tool ls deny");
  await assert.rejects(() => execute("sandbox_ls", {}, undefined, staleId), /Permission state changed/);
  await command("set tool sandbox_ls allow");
  assert.match((await call("sandbox_ls", {})).reason, /Permission policy denied ls/);
});

test("specific configured tool arguments coexist with shipped tool rules", () => {
  config("global", { defaultGroup: "globalEntry", groups: { globalEntry: { tool: { "*": "default.tool", read: { ".env.global": "allow", ".env.ask": "ask", ".env.denied": "deny" } } } } });
  config("project", { defaultGroup: "projectEntry", groups: { projectEntry: { tool: { "*": "globalEntry.tool", read: { ".env.project": "allow", ".env.denied": "allow" } } } } });
  // Untrusted project cannot loosen global sandbox/deny rules.
  const clamped = loadPolicy(dirs.project, true);
  assert.equal(clamped("read", { path: ".env.global" }), "allow");
  assert.equal(clamped("read", { path: ".env.ask" }), "ask");
  assert.equal(clamped("read", { path: ".env.project" }), "sandbox");
  assert.equal(clamped("read", { path: ".env.denied" }), "deny");
  // When project loosening is approved, specific project args coexist with shipped tool rules.
  saveTrustedProjectHashes(dirs.project, getProjectConfigHashes(dirs.project).hashes);
  const policy = loadPolicy(dirs.project, true);
  assert.equal(policy("read", { path: ".env.global" }), "allow");
  assert.equal(policy("read", { path: ".env.ask" }), "ask");
  assert.equal(policy("read", { path: ".env.project" }), "allow");
  assert.equal(policy("read", { path: ".env.denied" }), "allow");
  assert.equal(policy("read", { path: ".env.example" }), "sandbox");
  assert.equal(loadPolicy(dirs.project, false)("read", { path: ".env.project" }), "sandbox");
  assert.equal(policy("read", { path: "./.env.global" }), "allow");
});

test("defaultGroup selects one entry group without implicit global or built-in fallback", () => {
  const global = { defaultGroup: "organization", groups: { organization: { tool: { read: "deny", edit: "organization.sandbox" }, sandbox: { network: { "org.example": "deny", "fallback.example": "allow" } } }, contributor: { tool: { read: "allow", write: { "notes.txt": "allow" } }, sandbox: { network: { "org.example": "allow", "shared.example": "allow" } } } } };
  config("global", global);
  config("project", { groups: {} });
  let policy = loadPolicy(dirs.project, true);
  assert.equal(policy.defaultGroup, "organization");
  assert.equal(policy("read", {}), "deny");
  assert.equal(policy("edit", {}), "organization.sandbox");
  assert.equal(policy("write", {}), "default.review");
  assert.equal(policy.defaultSandbox().domain("fallback.example"), "allow");

  config("project", { groups: { firstProject: { tool: { read: "allow" } }, secondProject: { tool: { read: "deny" } } } });
  policy = loadPolicy(dirs.project, true);
  assert.equal(policy.defaultGroup, "firstProject");
  assert.equal(policy("read", {}), "deny");
  assert.equal(loadPolicy(dirs.project, true, { allowProjectLoosening: true })("read", {}), "allow");
  assert.equal(policy("write", {}), "default.review");

  config("project", { defaultGroup: "contributor" });
  policy = loadPolicy(dirs.project, true);
  assert.equal(policy("read", {}), "deny");
  assert.equal(policy("write", { path: "notes.txt" }), "default.review");
  assert.equal(policy.defaultSandbox().domain("org.example"), "deny");
  assert.equal(policy.defaultSandbox().domain("shared.example"), "default.review");
  assert.equal(policy.defaultSandbox().path([join(dirs.project, ".env")]), "default.review");
  assert.equal(loadPolicy(dirs.project, false)("write", {}), "default.review");

  saveTrustedProjectHashes(dirs.project, getProjectConfigHashes(dirs.project).hashes);
  policy = loadPolicy(dirs.project, true);
  assert.equal(policy("read", {}), "allow");
  assert.equal(policy("write", { path: "notes.txt" }), "allow");
  assert.equal(policy.defaultSandbox().domain("org.example"), "allow");
  assert.equal(policy.defaultSandbox().domain("shared.example"), "allow");
});

test("project groups can delegate tools, userShell, and sandbox rules to global groups", () => {
  config("global", { groups: { shared: { tool: { edit: { "notes.txt": "shared.sandbox" } }, userShell: "allow", sandbox: { network: { "overlay.example": "allow" } } }, network: { sandbox: { network: { "direct.example": "deny" } } } } });
  config("project", {
    defaultGroup: "local",
    groups: {
      local: {
        tool: { edit: "shared.tool", read: "default.tool" },
        userShell: "shared.userShell",
        sandbox: { network: { "direct.example": "network.sandbox" } },
      },
    },
  });
  const policy = loadPolicy(dirs.project, true, { allowProjectLoosening: true });
  assert.equal(policy("edit", { path: "notes.txt" }), "shared.sandbox");
  assert.equal(policy("read", { path: "." }), "local.sandbox");
  assert.equal(policy("read", { path: ".." }), "local.sandbox");
  assert.equal(policy.defaultSandbox().domain("direct.example"), "deny");
  assert.equal(policy.defaultSandbox().domain("overlay.example"), "default.review");
  assert.equal(policy.sandbox("edit", { path: "notes.txt" }).domain("overlay.example"), "allow");
  assert.equal(policy.userShell(), "allow");
});

test("empty-key fallbacks delegate universally while * and ** keep pure pattern semantics", () => {
  const outside = join(dirname(dirs.project), "outside.txt");
  writeFileSync(outside, "outside");
  config("global", { defaultGroup: "entry", groups: { entry: { tool: {
          "": "names.tool",
          bash: { "": "commands.tool" },
          read: { "*": "single.tool", "": "recursive.tool" },
          codemode: { "*": "source.tool", "": "codeFallback.tool" },
        } }, names: { tool: { "plugin/task": "allow" } }, commands: { tool: { bash: { "printf a/b": "allow" } } }, single: { tool: { read: "deny" } }, recursive: { tool: { read: { "nested/file": "allow", ".": "allow", [outside]: "allow" } } }, source: { tool: { codemode: "deny" } }, codeFallback: { tool: { codemode: "allow" } } } });
  const policy = loadPolicy(dirs.project, false);
  assert.equal(policy("plugin/task", {}), "allow");
  assert.equal(policy("bash", { command: "printf a/b" }), "allow");
  assert.equal(policy("read", { path: "file" }), "deny");
  assert.equal(policy("read", { path: "nested/file" }), "allow");
  assert.equal(policy("read", { path: outside }), "allow");
  assert.equal(policy("codemode", { code: "*" }), "deny");
  assert.equal(policy("codemode", { code: "text(1)" }), "allow");

  // Pure pattern semantics: "*" in tools/commands/paths does not act as a universal fallback.
  config("global", { defaultGroup: "pure", groups: { pure: { tool: { "*": "names.tool", bash: { "*": "commands.tool" }, read: { "*": "recursive.tool" } } }, names: { tool: { "plugin/task": "allow", simple: "allow" } }, commands: { tool: { bash: { "printf a/b": "allow", "echo hi": "allow" } } }, recursive: { tool: { read: { file: "allow", "nested/file": "allow", [outside]: "allow" } } } } });
  const pure = loadPolicy(dirs.project, false);
  assert.equal(pure("simple", {}), "allow");
  assert.equal(pure("plugin/task", {}), "default.review");
  assert.equal(pure("bash", { command: "echo hi" }), "allow");
  assert.equal(pure("bash", { command: "printf a/b" }), "default.review");
  assert.equal(pure("read", { path: "file" }), "allow");
  assert.equal(pure("read", { path: "nested/file" }), "default.review");
  assert.equal(pure("read", { path: outside }), "default.review");
});

test("named recursive path delegation treats omitted and empty search paths as the workspace root", () => {
  const search = ["grep", "find", "fffind", "ffgrep", "ls"];
  const tools = [...search, "read"];
  config("global", { defaultGroup: "entry", groups: { entry: { tool: Object.fromEntries(tools.map((tool) => [tool, { "**": "paths.tool" }])) }, paths: { tool: Object.fromEntries(tools.map((tool) => [tool, { ".": "allow", private: "deny" }])) } } });
  const policy = loadPolicy(dirs.project, false);
  for (const tool of search) {
    assert.equal(policy(tool, {}), "allow", tool);
    assert.equal(policy(tool, { path: "" }), "allow", tool);
    assert.equal(policy(tool, { path: "private" }), "deny", tool);
    assert.equal(policy(tool, { path: " " }), "default.review", tool);
    for (const path of [null, 3, ".\0"]) assert.equal(policy(tool, { path }), "deny", tool);
  }
  assert.equal(policy("read", { path: "." }), "allow");
  assert.equal(policy("read", { path: "" }), "deny");
});

test("routing a tool to a sandbox group hands off directly to that sandbox group", () => {
  config("global", { defaultGroup: "entry", groups: { entry: { tool: { bash: "resources.sandbox", grep: "allow" }, sandbox: "resources.sandbox" }, resources: { sandbox: { network: { "fixtures.test": "allow" } } } } });
  const policy = loadPolicy(dirs.project, false);
  const session = updateSessionRules(emptySessionRules(dirs.project), ["set", "tool", "ls", "deny"]);
  assert.equal(policy("bash", {}, session), "resources.sandbox");
  assert.equal(policy("grep", {}, session), "allow");
  assert.equal(policy("ls", {}, session), "deny");
  assert.equal(policy.defaultSandbox().domain("fixtures.test"), "allow");
  assert.equal(policy.sandbox("bash", {}, session).domain("fixtures.test"), "allow");
  assert.equal(policy.sandbox("bash", {}, session).domain("outside.test"), "default.review");
  assert.equal(policy.userShell(), "entry.sandbox");
});

test("defaultGroup and group declarations are validated without shadowing", () => {
  for (const scope of ["global", "project"]) {
    for (const [value, error] of [
      [{ defaultGroup: "missing" }, /config\.defaultGroup: unknown group "missing"/],
      [{ defaultGroup: [] }, /config\.defaultGroup: expected a group name/],
      [{ defaultGroup: "default", groups: { bad: { unknownType: {} } } }, /unknown policy type "unknownType"/],
      [{ defaultGroup: "default.tool" }, /config\.defaultGroup: unknown group "default\.tool"/],
      [{ defaultGroups: { tool: "default.tool" } }, /unknown key "defaultGroups"/],
      [{ groups: { default: { tool: {} } } }, /cannot redefine group "default"/],
      [{ groups: { "*": { tool: {} } } }, /wildcard fallback keys cannot be group names/],
      [String.raw`{"groups":{"shared":{"tool":{}},"shar\u0065d":{"tool":{}}}}`, /groups: duplicate key "shared"/],
      [String.raw`{"groups":{"hidden":{"tool":{}}},"gr\u006fups":{}}`, /config: duplicate key "groups"/],
      [String.raw`{"defaultGroup":"default","defaultGr\u006fup":"default"}`, /config: duplicate key "defaultGroup"/],
    ]) {
      config(scope, value);
      if (scope === "project") assert.equal(loadPolicy(dirs.project, false)("read", { path: "." }), "default.sandbox");
      assert.throws(() => loadPolicy(dirs.project, true), error);
    }
    rmSync(configPath(scope));
  }
  config("global", { groups: { shared: { tool: {} } } });
  config("project", { groups: { shared: { tool: {} } } });
  assert.throws(() => loadPolicy(dirs.project, true), /cannot redefine group "shared"/);

  config("project", { groups: { local: { tool: {} }, localSb: { sandbox: {} } } });
  config("global", { groups: { shared: { tool: { edit: "local.tool" } } } });
  assert.throws(() => loadPolicy(dirs.project, true), /unknown policy target "local\.tool"/);
  config("global", { groups: { shared: { sandbox: { network: { "example.test": "localSb.sandbox" } } } } });
  assert.throws(() => loadPolicy(dirs.project, true), /unknown policy target "localSb\.sandbox"/);
  config("global", { defaultGroup: "local" });
  assert.throws(() => loadPolicy(dirs.project, true), /config\.defaultGroup: unknown group "local"/);
});

test("configuration reserves terminal action group names even for empty definitions", () => {
  for (const scope of ["global", "project"]) {
    for (const action of ["allow", "deny", "ask"]) {
      config(scope, { groups: { [action]: { tool: {} } } });
      assert.throws(() => loadPolicy(dirs.project, true), /terminal actions cannot be declared as groups/);
    }
    rmSync(configPath(scope));
  }
});

test("codemode source rules match exact multiline code and treat glob characters literally", () => {
  const code = "text([1, 2]);\ntext(3 * 4);";
  const wildcard = "text('*');";
  config("global", { defaultGroup: "globalEntry", groups: { globalEntry: { tool: { codemode: { [code]: "approved.tool", [wildcard]: "deny" }, "*": "deny" } }, approved: { tool: { codemode: { "text(0);": "deny", [code]: "allow" } } } } });
  const policy = loadPolicy(dirs.project, true);
  assert.equal(policy("codemode", { code, timeout: 1000 }), "allow");
  assert.equal(policy("codemode", { code: wildcard }), "deny");
  assert.equal(policy("codemode", { code: "text('other');" }), "deny");
  assert.equal(policy("codemode", { code: code.trimEnd() + "\n" }), "deny");
  assert.equal(policy("codemode", { command: code }), "deny");
  assert.equal(policy("codemode", { code: 123 }), "deny");
  assert.equal(policy("codemoda", { code }), "deny");
  assert.equal(policy("codemodb", { code }), "deny");
});

test("terminal tool selectors rank before argument conditions across named branches", () => {
  config("global", { defaultGroup: "entry", groups: { entry: { tool: { bash: { "echo *": "broad.tool", "echo local": "narrow.tool" }, "ba*": "deny" } }, broad: { tool: { bash: { "echo local": "allow" } } }, narrow: { tool: { "ba*": { "echo local": "deny" } } } } });
  const policy = loadPolicy(dirs.project, true);
  assert.equal(policy("bash", { command: "echo local" }), "allow");
  assert.equal(policy("bash", { command: "echo other" }), "deny");
});

test("tools arrays and the old override option are not configuration keys", () => {
  config("global", { groups: { entry: { tool: [{ read: "allow" }] } } });
  assert.throws(() => loadPolicy(dirs.project, true), /groups\.entry\.tool: expected an object/);
  for (const key of ["allowProjectOverrideGlobalDeny", "allowProjectPolicyOverGlobal", "allowProjectPolicyBypassGlobalAskOrDeny", "allowProjectPolicyLooseningGlobal"]) {
    config("global", { [key]: true });
    assert.throws(() => loadPolicy(dirs.project, true), { message: new RegExp(`unknown key "${key}"`) });
  }
});

test("tool path rules retain symlink deny protection across scopes", () => {
  mkdirSync(join(dirs.project, "target"), { recursive: true });
  symlinkSync("target", join(dirs.project, "alias"), "dir");
  config("global", { defaultGroup: "globalEntry", groups: { globalEntry: { tool: { "rea?": { "target/**": "protected.tool" } } }, protected: { tool: { "rea?": { "target/**": "deny" } } } } });
  config("project", { defaultGroup: "projectEntry", groups: { projectEntry: { tool: { "*": "globalEntry.tool", read: { "alias/file.txt": "allow", "target/file.txt": "allow" } } } } });
  const policy = loadPolicy(dirs.project, true, { allowProjectLoosening: true });
  assert.equal(policy("read", { path: "alias/file.txt" }), "deny");
  assert.equal(policy("read", { path: "target/file.txt" }), "allow");
});

test("tool symlink deny protection keeps strict ties with the global opt-in", () => {
  mkdirSync(join(dirs.project, "target"), { recursive: true });
  symlinkSync("target", join(dirs.project, "alias"), "dir");
  config("global", { defaultGroup: "shared", groups: { shared: { tool: { read: { "target/fixture.txt": "deny" } } } } });
  config("project", { defaultGroup: "local", groups: { local: { tool: { "*": "shared.tool", read: { "target/fixture.txt": "allow", "alias/fixture.txt": "allow" } } } } });
  saveTrustedProjectHashes(dirs.project, getProjectConfigHashes(dirs.project).hashes);
  const policy = loadPolicy(dirs.project, true);
  assert.equal(policy("read", { path: "target/fixture.txt" }), "deny");
  assert.equal(policy("read", { path: "alias/fixture.txt" }), "deny");
});

test("codemode source rules rank exact tool selectors before broader global denies", () => {
  const code = "text(1);";
  config("global", { defaultGroup: "globalEntry", groups: { globalEntry: { tool: { "codemod?": { [code]: "deny" } } } } });
  config("project", { defaultGroup: "projectEntry", groups: { projectEntry: { tool: { "*": "globalEntry.tool", codemode: { [code]: "allow", "text(2);": "ask" } } } } });
  // Untrusted project clamps allow to global deny, while tightening ask still applies.
  const clamped = loadPolicy(dirs.project, true);
  assert.equal(clamped("codemode", { code }), "deny");
  assert.equal(clamped("codemode", { code: "text(2);" }), "ask");
  // Trusted project allows more-specific exact codemode rule over broader global glob.
  const policy = loadPolicy(dirs.project, true, { allowProjectLoosening: true });
  assert.equal(policy("codemode", { code }), "allow");
  assert.equal(policy("codemode", { code: "text(2);" }), "ask");
  assert.equal(policy("codemode", { code: "text(3);" }), "default.review");
  assert.equal(loadPolicy(dirs.project, false)("codemode", { code: "text(2);" }), "default.review");
});

test("codemode is allowed by default but explicit rules win", () => {
  assert.equal(loadPolicy(dirs.project, true)("codemode", {}), "allow");
  config("global", { defaultGroup: "globalEntry", groups: { globalEntry: { tool: { codemode: "ask" } } } });
  assert.equal(loadPolicy(dirs.project, true)("codemode", {}), "ask");
  config("project", { defaultGroup: "projectEntry", groups: { projectEntry: { tool: { codemode: "deny" } } } });
  assert.equal(loadPolicy(dirs.project, true)("codemode", {}), "deny");
});

test("path globs follow intermediate links and wildcard branches on both sides", () => {
  mkdirSync(join(dirs.project, "aliases", "nested"), { recursive: true });
  mkdirSync(join(dirs.project, "target"));
  mkdirSync(join(dirs.project, "other"));
  symlinkSync("target", join(dirs.project, "hop"), "dir");
  symlinkSync("../../hop", join(dirs.project, "aliases", "nested", "selected"), "dir");
  symlinkSync("hop", join(dirs.project, "input"), "dir");
  config("global", { defaultGroup: "globalEntry", groups: { globalEntry: { tool: {
          write: { "input/new.txt": "allow", "aliases/**/sel*/new.txt": "protected.tool" },
          read: { "hop/**": "deny" },
        } }, protected: { tool: { write: "deny" } } } });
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

test("tool path globs reject escaping or externally anchored links while keeping in-project aliases", () => {
  const { project } = dirs;
  const outside = join(project, "..", "external");
  mkdirSync(join(project, "d"), { recursive: true });
  mkdirSync(join(project, "nested"));
  mkdirSync(outside);
  symlinkSync(outside, join(project, "a"), "dir");
  symlinkSync("d", join(project, "c"), "dir");
  symlinkSync("../c", join(project, "nested", "hop"), "dir");
  symlinkSync("../a", join(project, "nested", "escape"), "dir");
  symlinkSync("does-not-exist", join(project, "dangling"), "dir");
  const externalAlias = join(outside, "external-link");
  symlinkSync(outside, externalAlias, "dir");
  const externalBacklink = join(outside, "backlink");
  symlinkSync(join(project, "d"), externalBacklink, "dir");
  const workspaceAlias = join(outside, "workspace-alias");
  symlinkSync(project, workspaceAlias, "dir");
  symlinkSync(join(workspaceAlias, "d"), join(project, "absolute"), "dir");
  config("global", { defaultGroup: "globalEntry", groups: { globalEntry: { tool: {
          write: { "[ac]/e": "allow", "nested/*/e": "allow", "dangling/**": "allow" },
          edit: { [`${outside}/**`]: "allow", "c/**": "allow" },
          read: { "a/../d/**": "allow" },
        } } } });
  const policy = loadPolicy(project, true);
  for (const path of ["d/e", "c/e", "nested/hop/e"]) assert.equal(policy("write", { path }), "allow", path);
  for (const path of ["a/e", "a/../e", "nested/escape/e", "dangling/new", join(outside, "e"), join(externalBacklink, "e")]) {
    assert.equal(policy("write", { path }), "default.review", path);
  }
  assert.equal(policy("edit", { path: join(outside, "e") }), "allow");
  assert.equal(policy("edit", { path: join(externalAlias, "e") }), "default.review");
  assert.equal(policy("edit", { path: "../external/e" }), "allow");
  assert.equal(policy("read", { path: "d/e" }), "default.review");
  const aliasPolicy = loadPolicy(workspaceAlias, true);
  for (const path of ["d/e", "absolute/e", join(project, "d", "e"), join(workspaceAlias, "c", "e")]) {
    assert.equal(aliasPolicy("write", { path }), "allow", path);
  }
  assert.equal(aliasPolicy("write", { path: "a/e" }), "default.review");
});

test("invalid tool path traversal fails closed for reachable path restrictions", () => {
  const { project } = dirs;
  const outside = join(project, "..", "external");
  mkdirSync(project, { recursive: true });
  mkdirSync(outside);
  symlinkSync(outside, join(project, "linked"), "dir");
  config("global", { defaultGroup: "entry", groups: { entry: { tool: {
          read: { "protected/**": "restricted.tool" },
          write: { "review/**": "ask", "**": "allow" },
          edit: "default.sandbox",
          "edi?": { "linked/**": "allow" },
          bash: "allow",
        } }, restricted: { tool: { read: "deny" } } } });
  config("project", { defaultGroup: "local", groups: { local: { tool: { "*": "entry.tool", read: "allow" } } } });
  saveTrustedProjectHashes(project, getProjectConfigHashes(project).hashes);
  const policy = loadPolicy(project, true);
  assert.equal(policy("read", { path: "linked/leaf" }), "deny");
  assert.equal(policy("write", { path: "linked/leaf" }), "deny");
  assert.equal(policy("edit", { path: "linked/leaf" }), "default.sandbox");
  assert.equal(policy("bash", { command: "printf fixture" }), "allow");
  assert.equal(policy("write", { path: "normal/leaf" }), "allow");
  const overlay = updateSessionRules(emptySessionRules(project), ["set", "tool", "read", "default.sandbox"], { sandboxTargets: policy.sandboxTargets() });
  assert.equal(policy("read", { path: "linked/leaf" }, overlay), "default.sandbox");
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
  config("global", { defaultGroup: "globalEntry", groups: { globalEntry: { allowedEnvironmentVariables: [key], tool: {
          ...Object.fromEntries(tools.map((tool) => [tool, { "${PI_PERMISSION_GROUPS_TEST_ROOT}/blocked/**": "deny" }])),
          "**": { "${PI_PERMISSION_GROUPS_TEST_ROOT}/blocked/**": "deny", "~/review/**": "ask" },
          bash: { "echo ${UNSET_COMMAND_VARIABLE}": "allow", "~/bin/task": "allow" },
        } } } });
  config("project", { defaultGroup: "projectEntry", groups: { projectEntry: { allowedEnvironmentVariables: [key], tool: {
          "*": "globalEntry.tool",
          ...Object.fromEntries(tools.map((tool) => [tool, {
            "${PI_PERMISSION_GROUPS_TEST_ROOT}/docs/**": "allow",
            [`${root}/docs/**`]: "deny",
            "${PI_PERMISSION_GROUPS_TEST_ROOT}/docs/private": "deny",
            "~/review/**": "allow",
            "./~/review/**": "ask",
          }])),
        } } } });
  const policy = loadPolicy(dirs.project, true, { allowProjectLoosening: true });
  for (const tool of tools) {
    assert.equal(policy(tool, { path: `${root}/blocked/file` }), "deny", tool);
    assert.equal(policy(tool, { path: `${root}/docs/file` }), "deny", tool);
    assert.equal(policy(tool, { path: `${root}/docs/private` }), "deny", tool);
    assert.equal(policy(tool, { path: `${home}/review/file` }), "allow", tool);
    assert.notEqual(policy(tool, { path: "~/review/file" }), "allow", tool);
  }
  assert.equal(policy("bash", { command: "echo ${UNSET_COMMAND_VARIABLE}" }), "allow");
  assert.equal(policy("bash", { command: "~/bin/task" }), "allow");
  assert.equal(policy("bash", { command: "${PI_PERMISSION_GROUPS_TEST_ROOT}/blocked/file" }), "deny");
  assert.equal(policy("bash", { command: `${root}/blocked/file` }), "default.review");

  delete process.env[key];
  assert.throws(() => loadPolicy(dirs.project, true), /environment variable PI_PERMISSION_GROUPS_TEST_ROOT is unset or empty/);
  process.env[key] = "/should-not-expand/*";
  assert.throws(() => loadPolicy(dirs.project, true), /environment variable PI_PERMISSION_GROUPS_TEST_ROOT contains glob metacharacters/);
});

test("path glob environment allowlists are local to each group and excluded from session rules", (t) => {
  const name = "PI_PERMISSION_GROUPS_TEST_ROOT";
  const original = process.env[name];
  process.env[name] = dirs.project;
  t.after(() => { if (original === undefined) delete process.env[name]; else process.env[name] = original; });
  const glob = "${PI_PERMISSION_GROUPS_TEST_ROOT}/**";
  const rules = { read: { [glob]: "allow" } };
  const base = { defaultGroup: "globalEntry", groups: { globalEntry: { allowedEnvironmentVariables: [name], tool: {} } } };
  config("global", { ...base, groups: { ...base.groups, helper: { tool: rules } } });
  assert.throws(() => loadPolicy(dirs.project, true), /groups\.helper.*is not allowed in path globs/);
  config("global", base);
  config("project", { groups: { local: { tool: rules } } });
  assert.throws(() => loadPolicy(dirs.project, true), /groups\.local.*is not allowed in path globs/);
  rmSync(configPath("project"));

  for (const allowedEnvironmentVariables of [null, name, ["ABC-D"], ["0NAME"], ["NAME with spaces"], [1]]) {
    config("global", { groups: { globalEntry: { allowedEnvironmentVariables, tool: rules } } });
    assert.throws(() => loadPolicy(dirs.project, true), /expected an array of shell environment variable names/);
  }
  for (const [value, error] of [["", /unset or empty/], ["test\nvalue", /contains control characters/]]) {
    process.env[name] = value;
    config("global", { groups: { globalEntry: { allowedEnvironmentVariables: [name], tool: rules } } });
    assert.throws(() => loadPolicy(dirs.project, true), error);
  }
  const session = emptySessionRules(dirs.project);
  assert.throws(() => updateSessionRules(session, ["set", "tool", "read", glob, "allow"]), /not allowed in path globs/);
  assert.equal(isSessionRules({ ...session, tools: [["read", [[glob, "allow", "**"]]]] }), false);
  assert.equal(isSessionRules(updateSessionRules(session, ["set", "tool", "read", "~/docs/**", "allow"])), true);
  assert.equal(isSessionRules(updateSessionRules(session, ["set", "tool", "bash", "echo " + glob, "allow"])), true);
});

test("command globs match the raw line, including whitespace and slashes", async () => {
  const { call, command } = setup({ defaultGroup: "globalEntry", groups: { globalEntry: {
    tools: { bash: { "echo  *": "allow" }, "power*": { "Get-Item */**": "allow" }, "**": "ask" },
  } } });
  const noUI = { hasUI: false, mode: "print" };
  assert.equal(await call("sandbox_bash", { command: "echo  hi" }, {}, noUI), undefined);
  assert.match((await call("sandbox_bash", { command: "echo hi" }, {}, noUI)).reason, /interactive UI/);
  assert.match((await call("sandbox_bash", { command: "echo  a/b" }, {}, noUI)).reason, /interactive UI/);
  await command("set sandbox yolo");
  assert.equal(await call("powershell", { command: "Get-Item docs/a" }, {}, noUI), undefined);
});

test("nested calls can request approval through their RPC UI", { timeout: 2000 }, async () => {
  const target = join(dirs.project, "..", "child.txt");
  const { call, dialogs } = setup({ defaultGroup: "globalEntry", groups: { globalEntry: { tools: { ls: "pass" }, sandbox: { filesystem: {
    [target]: "ask",
  } } } } });
  const child = call("sandbox_ls", { path: "../child.txt" }, { parentToolCallId: "subagent" });
  await setImmediate();
  assert.equal(dialogs[0].options[0], `Allow read from \`${target}\``);
  dialogs[0].resolve(firstAllow(dialogs[0]));
  assert.equal(await child, undefined);
});

test("allow bypasses diff, but edit and write still validate inputs", { timeout: 2000 }, async () => {
  process.env[scopeKey] = "/mock/pi2-scope.json";
  const { command, call, dialogs } = setup({ defaultGroup: "globalEntry", groups: { globalEntry: { tools: {
    write: { "trusted/blocked.txt": "deny", "trusted/*.txt": "allow" },
    edit: { "trusted/*.txt": "allow" }, "**": "ask",
  } } } });
  await command("set sandbox.filesystem yolo");
  const edits = [{ oldText: "before", newText: "after" }];
  const write = { path: "trusted/a.txt", content: "hello" };
  assert.equal(await call("write", write), undefined);
  assert.equal(await call("edit", { path: "trusted/a.txt", edits }), undefined);
  assert.deepEqual(await call("write", { ...write, path: "trusted/blocked.txt" }), {
    block: true, reason: "[rejected] Permission policy denied write.",
  });
  for (const mode of ["rpc", "json", "print"]) {
    assert.equal(await call("write", write, {}, { hasUI: false, mode }), undefined);
    const denied = await call("write", { ...write, path: "trusted/blocked.txt" }, {}, { hasUI: false, mode });
    assert.equal(denied.terminate, undefined);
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
    const proposal = JSON.parse(dialogs[dialogIndex].title);
    assert.equal(proposal.prompt, `${tool}: ${input.path}`);
    assert.equal(proposal.toolName, tool);
    assert.notEqual(proposal.toolInput.path, join(dirs.project, input.path));
    dialogs[dialogIndex].resolve(undefined);
    assert.equal((await pending).terminate, undefined);
  }
});

test("dialog errors and rejected turns do not strand later calls", { timeout: 2000 }, async () => {
  const { command, call, dialogs } = setup(reviewPolicy);
  await command("set sandbox.filesystem yolo");
  const failure = call("sandbox_bash", {});
  const unexpected = assert.rejects(call("write", { get path() { throw new Error("bad input"); } }), /bad input/);
  const later = call("other", { path: "." });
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

test("sandbox validates resource maps, portable patterns, reserved actions, and named groups", () => {
  for (const [rules, expected] of [
    [{ filesystem: [{ "./**": "allow" }] }, /expected a group name/],
    [{ filesystem: { "src/{a,b}.pem": "deny" } }, /unsupported filesystem pattern/],
    [{ filesystem: { "${HOME}/secret": "deny" } }, /environment variable HOME is not allowed in sandbox\.filesystem rules/],
    [{ filesystem: { "/tmp/${HOME}/secret": "deny" } }, /unsupported filesystem pattern/],
    [{ network: { "https://example.com/": "allow" } }, /unsupported network pattern/],
    [{ network: { "*.com": "allow" } }, /unsupported network pattern/],
    [{ unauthenticatedSocksProxy: { "*": "allow" } }, /unsupported unauthenticatedSocksProxy pattern/],
    [{ network: { "api.example.com": "missing" } }, /unknown policy target/],
    [{ network: { "api.example.com": "globalEntry.sandbox" } }, /cycle/],
    [{ network: { "api.example.com": true } }, /expected a group name/],
    [{ process: {} }, /unknown key/],
  ]) {
    config("global", { defaultGroup: "globalEntry", groups: { globalEntry: { sandbox: rules } } });
    assert.throws(() => loadPolicy(dirs.project, true), expected);
  }
  config("global", { defaultGroup: "globalEntry", groups: { globalEntry: { sandbox: {} }, allow: { sandbox: { filesystem: {} } } } });
  assert.throws(() => loadPolicy(dirs.project, true), /terminal/);
});

test("sandbox network catch-all is weakest and shipped resource defaults retain fallback precedence", () => {
  config("global", { defaultGroup: "globalEntry", groups: { globalEntry: { sandbox: {
          unauthenticatedSocksProxy: { "": "default.sandbox" },
          network: { "": "default.sandbox", "*.example.com": "deny", "exact.example.com": "allow" },
        }, userShell: "default.userShell" } } });
  const policy = loadPolicy(dirs.project, true);
  const sandbox = policy.defaultSandbox();
  assert.equal(policy.userShell(), "globalEntry.sandbox");
  assert.equal(sandbox.domain("localhost"), "default.review");
  assert.equal(sandbox.domain("example.com"), "default.review");
  assert.equal(sandbox.domain("[::1]"), "default.review");
  assert.equal(sandbox.domain("public.example.com"), "deny");
  assert.equal(sandbox.domain("exact.example.com"), "allow");
  assert.equal(sandbox.domain("https://example.com"), "deny");
  assert.equal(sandbox.unauthenticatedSocksEndpointDecision()("127.0.0.1:45678").action, "allow");
  assert.equal(sandbox.unauthenticatedSocksEndpointDecision(false), undefined);

  config("global", { defaultGroup: "default" });
  config("project", {
    defaultGroup: "projectEntry",
    groups: {
      projectEntry: {
        userShell: "allow",
        sandbox: {},
      },
    },
  });
  const projectPolicy = loadPolicy(dirs.project, true);
  const project = projectPolicy.defaultSandbox();
  assert.equal(projectPolicy.userShell(), "default.sandbox");
  assert.equal(loadPolicy(dirs.project, true, { allowProjectLoosening: true }).userShell(), "allow");
  assert.equal(project.domain("localhost"), "default.review");
  assert.equal(project.domain("[::1]"), "default.review");
  assert.equal(loadPolicy(dirs.project, false).userShell(), "default.sandbox");
});

test("explicit tool sandbox route masks less-specific allow and enters the sandbox", async () => {
  const { call, dialogs } = setup({ defaultGroup: "globalEntry", groups: { globalEntry: { tool: { "g*": "allow", grep: "globalEntry.sandbox", find: "ask" }, sandbox: { filesystem: { secret: "deny" } } } } });
  assert.match((await call("sandbox_grep", { path: "secret", pattern: "fixture" })).reason, /Sandbox policy denied/);
  assert.match((await call("sandbox_find", { path: "secret", pattern: "*" })).reason, /Sandbox policy denied/);
  assert.equal(dialogs.length, 0);
  config("global", { defaultGroup: "globalEntry", groups: { globalEntry: { tool: { grep: "allow" }, sandbox: { filesystem: { secret: "deny" } } } } });
  const bypass = setup();
  assert.match((await bypass.call("sandbox_grep", { path: "secret", pattern: "fixture" })).reason, /Sandbox policy denied/);
});

test("sandbox ranks resource terminals by specificity and opted-in project origin independently of tool action", () => {
  const global = { defaultGroup: "globalEntry", groups: { globalEntry: { tool: { bash: "web.sandbox" }, sandbox: {
          network: { "*.example.com": "allow", "secret.example.com": "deny", "*.fixture.test": "deny" },
          filesystem: { "./global": "deny" },
        } }, web: { sandbox: {
          network: {
            "": "globalEntry.sandbox",
            "secret.example.com": "allow",
            "blocked.example.com": "deny",
            "api.example.com": "follow.sandbox",
            "blocked.project.test": "deny",
          },
          filesystem: { "": "globalEntry.sandbox", "./global": "allow" },
        } }, follow: { sandbox: { network: { "api.example.com": "allow" } } } } };
  config("global", global);
  config("project", { defaultGroup: "projectEntry", groups: { projectEntry: { tool: { "*": "globalEntry.tool", bash: "projectEntry.sandbox" }, sandbox: {
          network: {
            "": "web.sandbox",
            "secret.example.com": "ask",
            "outside.test": "allow",
            "visible.fixture.test": "allow",
            "*.project.test": "allow",
          },
          filesystem: { "": "web.sandbox", "./global": "allow" },
        } } } });
  const trusted = loadPolicy(dirs.project, true);
  assert.equal(trusted("bash", { command: "git status" }), "projectEntry.sandbox");
  const rules = trusted.sandbox("bash", { command: "git status" });
  for (const [domain, expected] of [["secret.example.com.", "deny"], ["blocked.example.com", "deny"], ["API.Example.com.", "allow"],
    ["public.example.com", "allow"], ["extra.public.example.com", "allow"], ["example.com", "default.review"], ["outside.test", "default.review"], ["https://example.com", "deny"]]) {
    assert.equal(rules.domain(domain), expected, domain);
  }
  const globalPath = [join(dirs.project, "global", "file")];
  assert.equal(rules.path(globalPath), "deny");
  assert.equal(rules.domain("visible.fixture.test"), "deny");
  assert.equal(rules.domain("blocked.project.test"), "deny");
  assert.equal(loadPolicy(dirs.project, false).sandbox("bash", {}).domain("outside.test"), "default.review");
  saveTrustedProjectHashes(dirs.project, getProjectConfigHashes(dirs.project).hashes);
  const override = loadPolicy(dirs.project, true).sandbox("bash", {});
  assert.equal(override.domain("secret.example.com"), "ask");
  assert.equal(override.domain("blocked.example.com"), "deny");
  assert.equal(override.domain("outside.test"), "allow");
  assert.equal(override.path(globalPath), "allow");
  assert.equal(override.domain("visible.fixture.test"), "allow");
  assert.equal(override.domain("blocked.project.test"), "deny");
  assert.equal(loadPolicy(dirs.project, false).sandbox("bash", {}).domain("secret.example.com"), "deny");
});

test("sandbox ranks terminal rules across same-type sandbox branches and honors global opt-in", () => {
  const global = { defaultGroup: "entry", groups: { entry: { tool: { bash: { "printf *": "lower.tool", "printf fixture": "winner.tool" } }, sandbox: {
          network: { "": "lower.sandbox", "api.branch.test": "divert.sandbox", "*.branch.test": "forward.sandbox", "*.leaf.test": "deny" },
          filesystem: { "": "lower.sandbox", fixtures: "deny" },
          ...(process.platform === "darwin" && { unixSockets: { "": "lower.sandbox", "run/**": "deny" } }),
          unauthenticatedSocksProxy: { "": "lower.sandbox", "127.0.0.1:40*": "deny" },
        } }, lower: { tool: { bash: "deny" }, sandbox: {
          network: { "api.leaf.test": "allow", "global.test": "ask" },
          filesystem: { "fixtures/visible": "allow" },
          ...(process.platform === "darwin" && { unixSockets: { "run/fixture.sock": "allow", "run/local/**": "allow" } }),
          unauthenticatedSocksProxy: { "127.0.0.1:40123": "ask" },
        } }, winner: { tool: { bash: { "printf fixture": "entry.sandbox" } } }, divert: { sandbox: { network: { "*.branch.test": "deny" } } }, forward: { sandbox: { network: { "api.branch.test": "allow" } } } } };
  config("project", { defaultGroup: "project", groups: { project: { tool: { "": "entry.tool", bash: { "printf fixture": "project.sandbox" } }, sandbox: {
          network: { "": "entry.sandbox", "global.test": "allow" },
          filesystem: "entry.sandbox",
          unixSockets: "entry.sandbox",
          unauthenticatedSocksProxy: { "": "entry.sandbox", "127.0.0.1:40123": "allow" },
        } } } });
  const check = (allowLoosening) => {
    config("global", global);
    if (allowLoosening) saveTrustedProjectHashes(dirs.project, getProjectConfigHashes(dirs.project).hashes);
    else removeTrustedProjectHashes(dirs.project);
    const policy = loadPolicy(dirs.project, true);
    const input = { command: "printf fixture" };
    assert.equal(policy("bash", input), "project.sandbox");
    const sandbox = policy.sandbox("bash", input);
    assert.equal(sandbox.domain("api.branch.test"), "allow", "terminal rank, not gate rank");
    assert.equal(sandbox.domain("api.leaf.test"), "allow");
    assert.equal(sandbox.domain("global.test"), allowLoosening ? "allow" : "ask");
    assert.equal(sandbox.path([join(dirs.project, "fixtures/visible/file")]), "allow");
    assert.equal(sandbox.path([join(dirs.project, "fixtures/hidden/file")]), "deny");
    if (process.platform === "darwin") assert.deepEqual(sandbox.unixSocketPaths(), {
      literal: [join(dirs.project, "run/fixture.sock")], subtree: [join(dirs.project, "run/local")], allowAll: false,
    });
    assert.equal(sandbox.unauthenticatedSocksEndpointDecision()("127.0.0.1:40123").action, allowLoosening ? "allow" : "ask");
  };
  check(false);
  check(true);
});

test("filesystem compiler compiles overlapping subtrees with trusted project loosening", () => {
  config("global", { defaultGroup: "shared", groups: { shared: { sandbox: { filesystem: { "/**": "allowRead", restricted: "deny" } } } } });
  config("project", { defaultGroup: "local", groups: { local: { sandbox: { filesystem: { "/**": "shared.sandbox", "restricted/fixture": "allow" } } } } });
  saveTrustedProjectHashes(dirs.project, getProjectConfigHashes(dirs.project).hashes);
  const sandbox = loadPolicy(dirs.project, true).defaultSandbox();
  assert.equal(sandbox.path([join(dirs.project, "restricted", "fixture")]), "allow");
  const compiled = buildSandboxFilesystem(sandbox, dirs.project, [], "linux");
  assert.ok(compiled.denyRead.includes(join(dirs.project, "restricted")));
  assert.ok(compiled.allowRead.includes(join(dirs.project, "restricted", "fixture")));
  assert.ok(compiled.allowWrite.includes(join(dirs.project, "restricted", "fixture")));
});

test("built-in credential rules defeat broad grants and trusted project loosening leaves global versus built-in ties strict", () => {
  const global = { defaultGroup: "root", groups: { root: { tool: { "*": "default.tool", write: "allow" }, sandbox: { filesystem: { "/**": "default.sandbox", ".env": "allow" } } } } };
  config("project", { defaultGroup: "projectEntry", groups: { projectEntry: { sandbox: { filesystem: { "/**": "default.sandbox", "./**": "allow" } } } } });
  const path = [join(dirs.project, ".env")];
  for (const allowLoosening of [false, true]) {
    config("global", global);
    if (allowLoosening) saveTrustedProjectHashes(dirs.project, getProjectConfigHashes(dirs.project).hashes);
    else removeTrustedProjectHashes(dirs.project);
    assert.equal(loadPolicy(dirs.project, true).defaultSandbox().path(path), "deny");
    const nonProject = loadPolicy(dirs.project, false);
    assert.equal(nonProject.defaultSandbox().path(path), "deny");
    assert.equal(nonProject("write", { path: "fixture.txt" }), "default.review");
  }
});

test("allowRead is filesystem-only and resolves named filesystem groups with restrictive write precedence", () => {
  for (const cfg of [
    { defaultGroup: "globalEntry", groups: { globalEntry: { sandbox: {} }, allowRead: { sandbox: {} } } },
    { defaultGroup: "allowRead", groups: { globalEntry: { sandbox: {} } } },
  ]) {
    config("global", cfg);
    assert.throws(() => loadPolicy(dirs.project, true), /allowRead.*reserved/);
  }
  config("global", { defaultGroup: "globalEntry", groups: { globalEntry: { tool: { read: "allowRead" } } } });
  assert.throws(() => loadPolicy(dirs.project, true), /allowRead is only valid in sandbox filesystem rules/);
  config("global", { defaultGroup: "globalEntry", groups: { globalEntry: { tool: { bash: { ls: "allowRead" } } } } });
  assert.throws(() => loadPolicy(dirs.project, true), /allowRead is only valid in sandbox filesystem rules/);
  config("global", { defaultGroup: "globalEntry", groups: { globalEntry: { sandbox: { network: { "example.test": "allowRead" } } } } });
  assert.throws(() => loadPolicy(dirs.project, true), /allowRead is only valid in sandbox filesystem rules/);
  mkdirSync(join(dirs.project, "docs"), { recursive: true });
  symlinkSync("docs", join(dirs.project, "alias"));
  const groups = {
    globalEntry: {
      sandbox: { filesystem: { docs: "readonly.sandbox", alias: "allow", "docs/output": "allow" } },
    },
    readonly: { sandbox: { filesystem: { docs: "allowRead" } } },
  };
  config("global", { defaultGroup: "globalEntry", groups });
  config("project", { defaultGroup: "projectEntry", groups: { projectEntry: { sandbox: { filesystem: { "/**": "globalEntry.sandbox", "docs/draft": "allow" } } } } });
  const paths = (path) => nativeFilesystemPaths(dirs.project, path, false);
  let policy = loadPolicy(dirs.project, true);
  assert.equal(policy("bash", {}), "default.review");
  assert.equal(policy.sandbox("bash", {}).path(paths("alias/draft"), true, "write"), "allow");
  assert.equal(policy.defaultSandbox().path(paths("alias/draft"), true, "read"), "allow");
  assert.equal(policy.defaultSandbox().path(paths("alias/draft"), true, "write"), "allow");
  assert.equal(policy.defaultSandbox().path(paths("alias/output"), true, "write"), "allow");
  saveTrustedProjectHashes(dirs.project, getProjectConfigHashes(dirs.project).hashes);
  policy = loadPolicy(dirs.project, true);
  assert.equal(policy.defaultSandbox().path(paths("alias/draft"), true, "write"), "allow");
  // allowRead defers on write, so the remaining matching rule (alias: "allow") wins.
  assert.equal(loadPolicy(dirs.project, false).defaultSandbox().path(paths("alias/draft"), true, "write"), "allow");

  // allowRead defers writes to the most specific remaining rule, falling back to review.
  config("global", { defaultGroup: "globalEntry", groups: {
    globalEntry: { sandbox: { filesystem: { "/**": "allowRead", "./**": "allow", "docs": "allowRead", "vault": "deny", "vault/public": "allowRead" } } },
  } });
  const deferred = loadPolicy(dirs.project, false).defaultSandbox();
  assert.equal(deferred.path(["/outside-fixture"], true, "read"), "allow");
  assert.equal(deferred.path(["/outside-fixture"], true, "write"), "default.review");
  assert.equal(deferred.path(paths("docs/note.md"), true, "read"), "allow");
  assert.equal(deferred.path(paths("docs/note.md"), true, "write"), "allow");
  assert.equal(deferred.path(paths("vault/public/info.txt"), true, "read"), "allow");
  assert.equal(deferred.path(paths("vault/public/info.txt"), true, "write"), "deny");
});

test("guarded read, write and edit obey configured pass, allow, ask and deny", { timeout: 2000 }, async (t) => {
  const inputs = {
    read: (path) => ({ path }),
    write: (path) => ({ path, content: "updated" }),
    edit: (path) => ({ path, edits: [{ oldText: "original", newText: "updated" }] }),
  };
  for (const name of Object.keys(inputs)) {
    const { call, execute, executeApproved, nextDialog, dialogs, emit, workspace, pi } = setup({
      defaultGroup: "entry", groups: { entry: {
        tools: { [name]: { "allowed.txt": "allow", "asked*.txt": "ask", "denied.txt": "deny", "**": "pass" } },
        sandbox: { filesystem: { "allowed.txt": "deny", "asked-blocked.txt": "deny", "blocked.txt": "deny" } },
      } },
    });
    pi.setActiveTools([...pi.getActiveTools(), `sandbox_${name}`]);
    const input = inputs[name];
    mkdirSync(workspace, { recursive: true });
    for (const path of ["allowed.txt", "asked.txt", "asked-other.txt", "asked-blocked.txt", "denied.txt", "blocked.txt", "passed.txt"]) {
      writeFileSync(join(workspace, path), "original");
    }
    for (const path of ["passed.txt"]) {
      const result = await executeApproved(name, input(path));
      if (name === "read") assert.match(result.content[0].text, /original/);
      else assert.equal(readFileSync(join(workspace, path), "utf8"), "updated");
    }
    assert.match((await call(name, input("denied.txt"))).reason, /Permission policy denied/);
    const allowedResult = await executeApproved(name, input("allowed.txt"));
    if (name === "read") assert.match(allowedResult.content[0].text, /original/);
    else assert.equal(readFileSync(join(workspace, "allowed.txt"), "utf8"), "updated");
    assert.match((await call(`sandbox_${name}`, input("allowed.txt"))).reason, /Sandbox policy denied/);
    for (const path of ["blocked.txt", "asked-blocked.txt"]) {
      assert.match((await call(name, input(path))).reason, /Sandbox policy denied/);
      assert.equal(readFileSync(join(workspace, path), "utf8"), "original");
    }
    assert.equal(dialogs.length, 0);
    const id = randomUUID();
    const shown = nextDialog(t.signal);
    const pending = call(name, input("asked.txt"), { toolCallId: id });
    const dialog = await shown;
    dialog.resolve(exactSession(dialog));
    assert.equal(await pending, undefined);
    await execute(name, input("asked.txt"), undefined, id);
    await emit("tool_execution_end", { toolName: name, toolCallId: id });
    assert.equal(await call(name, input("asked.txt")), undefined);
    const otherShown = nextDialog(t.signal);
    const other = call(name, input("asked-other.txt"));
    (await otherShown).resolve("Deny");
    assert.match((await other).reason, /Permission not granted/);
  }
});

test("native sandbox approval is exact, session-only, and never offered on explicit deny", { timeout: 2000 }, async () => {
  const { call, nextDialog, sessionStart, shutdown } = setup({ defaultGroup: "globalEntry", groups: { globalEntry: { tools: { ls: "pass" }, sandbox: { filesystem: {
    [join(dirs.project, "..", "outside")]: "ask", [join(dirs.project, "..", "other")]: "ask",
  } } } } });
  assert.match((await call("sandbox_ls", { path: ".env" })).reason, /Sandbox policy denied/);
  const shown = nextDialog();
  const first = call("sandbox_ls", { path: "../outside" });
  const dialog = await shown;
  assert.match(dialog.title, /sandbox read/);
  dialog.resolve(exactSession(dialog));
  assert.equal(await first, undefined);
  assert.equal(await call("sandbox_ls", { path: "../outside" }), undefined);
  assert.match((await call("sandbox_ls", { path: "../other" }, {}, { hasUI: false })).reason, /interactive UI/);
  assert.match((await call("write", { path: "../outside", content: "test" }, {}, { hasUI: false })).reason, /interactive UI/);
  sessionStart();
  const secondShown = nextDialog();
  const second = call("sandbox_ls", { path: "../outside" });
  const secondDialog = await secondShown;
  shutdown();
  assert.equal(secondDialog.uiOptions.signal.aborted, true);
  secondDialog.resolve(exactSession(secondDialog));
  assert.match((await second).reason, /Sandbox access not granted/);
});

function assertBashFailure(result) {
  assert.equal(result.structuredContent.exit_code, 1, result.content[0].text);
  assert.equal(result.isError, true);
}

test("guarded Bash bypasses sandbox on allow while alias, pass, ask, and tool yolo stay confined", { skip: process.platform !== "darwin", timeout: 10000 }, async (t) => {
  const bashPolicy = (action) => ({ defaultGroup: "globalEntry", groups: { globalEntry: { tools: { bash: action } } } });
  const fixture = setup(bashPolicy("pass"));
  mkdirSync(fixture.workspace);
  writeFileSync(join(fixture.workspace, ".env"), "synthetic fixture");
  const escapePath = { command: "cat .env" };
  if (!hasLiveSandbox(t)) return;
  const assertConfined = async (name, id) => {
    const result = await (id ? fixture.execute(name, escapePath, undefined, id) : fixture.executeApproved(name, escapePath));
    assertBashFailure(result);
    assert.match(result.content[0].text, /not permitted|denied/i);
    if (result.content.length > 1) {
      assertRetryContract(result.content[1].text, name, fixture.tools.get(name).parameters);
      assert.doesNotMatch(result.content[1].text, /Known paths eligible for an ask request/);
    }
  };
  for (const name of ["bash", "sandbox_bash"]) await assertConfined(name);
  await fixture.command("yolo");
  assert.match((await fixture.executeApproved("bash", escapePath)).content[0].text, /synthetic fixture/);
  await fixture.command("enforce");
  config("global", withShippedDefaults(bashPolicy("allow")));
  fixture.sessionStart();
  await fixture.command("set sandbox.network yolo");
  assert.match((await fixture.executeApproved("bash", escapePath)).content[0].text, /synthetic fixture/);
  await assertConfined("sandbox_bash");
  await fixture.command("set sandbox yolo");
  assert.match((await fixture.executeApproved("bash", escapePath)).content[0].text, /synthetic fixture/);
  await fixture.command("set sandbox enforce");
  await fixture.command("set tool yolo");
  for (const name of ["bash", "sandbox_bash"]) await assertConfined(name);
  config("global", withShippedDefaults(bashPolicy("ask")));
  fixture.sessionStart();
  for (const name of ["bash", "sandbox_bash"]) {
    const shown = fixture.nextDialog();
    const id = randomUUID();
    const approved = fixture.call(name, escapePath, { toolCallId: id });
    (await shown).resolve("Allow");
    assert.equal(await approved, undefined);
    try { await assertConfined(name, id); }
    finally { if (name === "bash") await fixture.emit("tool_execution_end", { toolName: name, toolCallId: id }); }
  }
});

test("declining sandboxAccess prevents Bash from reaching the executor", { skip: process.platform !== "darwin" && process.platform !== "linux", timeout: 10000 }, async (t) => {
  const { workspace, executeApproved, nextDialog } = setup({ defaultGroup: "globalEntry", groups: { globalEntry: {
    tools: { bash: "pass" }, sandbox: { filesystem: { "outside/": "ask" } },
  } } });
  mkdirSync(join(workspace, "outside"), { recursive: true });
  const input = { command: "printf touched > marker", sandboxAccess: { filesystem: [{ path: "outside", kind: "write" }] } };
  for (const name of ["bash", "sandbox_bash"]) {
    const dialog = nextDialog(t.signal);
    const execution = executeApproved(name, input, t.signal);
    const rejection = assert.rejects(execution, /access not granted.*No command was started/);
    const result = await Promise.race([dialog, rejection.then(() => assert.fail("approval dialog was not shown"))]);
    assert.match(result.title, /outside/);
    assert.equal(existsSync(join(workspace, "marker")), false);
    result.resolve("Deny");
    await rejection;
    assert.equal(existsSync(join(workspace, "marker")), false);
  }
});

// Swap only the executor imported by this copy of permission.ts; no live sandbox is needed.
async function permissionWithSandboxedBash(exec, { throwOnNonzero = false } = {}) {
  const permissionURL = new URL(`../extensions/permission.ts?fixture=${randomUUID()}`, import.meta.url).href;
  const runtimeURL = new URL("../extensions/sandbox-runtime.ts", import.meta.url).href;
  const source = `export * from ${JSON.stringify(runtimeURL)};
    let exec;
    export function setExec(fixture) { exec = fixture; }
    export function sandboxedBash(_rules, grants, _ask, _session, _shell, platform, options) {
      return { async exec(command, cwd, output) {
        await options.beforeLaunch(cwd);
        return exec(grants, platform, options, output);
      } };
    }`;
  const fixtureURL = `data:text/javascript,${encodeURIComponent(source + `\n// ${permissionURL}`)}`;
  const { setExec } = await import(fixtureURL);
  setExec(exec);
  const stockURL = import.meta.resolve("@earendil-works/pi-coding-agent");
  const throwingBashURL = `data:text/javascript,${encodeURIComponent(`
    export * from ${JSON.stringify(stockURL)};
    import { createBashToolDefinition as create } from ${JSON.stringify(stockURL)};
    export function createBashToolDefinition(cwd, options) {
      const def = create(cwd, options);
      return { ...def, async execute(...args) {
        const result = await def.execute(...args);
        if (result.isError) throw new Error(result.content[0].text);
        return result;
      } };
    }
  `)}`;
  const hook = registerHooks({ resolve(specifier, context, next) {
    if (context.parentURL === permissionURL && specifier === "./sandbox-runtime.ts") return { url: fixtureURL, shortCircuit: true };
    if (throwOnNonzero && context.parentURL === permissionURL && specifier === "@earendil-works/pi-coding-agent") {
      return { url: throwingBashURL, shortCircuit: true };
    }
    return next(specifier, context);
  } });
  try { return (await import(permissionURL)).default; }
  finally { hook.deregister(); }
}

function testExecutorError() {
  return new SandboxExecutorError(Object.assign(new Error("executor could not apply fixture permissions"), { code: "EACCES", path: "/" }));
}

function assertTestExecutorDiagnostic(message) {
  assert.match(message, /^Sandbox executor failed: executor could not apply fixture permissions/);
  assert.match(message, /Error code: EACCES/);
  assert.match(message, /Failed path: "\/"/);
}

test("executeShell asks before compilation and preserves the full failure afterward", { timeout: 5000 }, async (t) => {
  const calls = [];
  const initialize = await permissionWithSandboxedBash((grants) => {
    calls.push(grants);
    throw testExecutorError();
  });
  const { workspace, executeApproved, nextDialog, dialogs, tools } = setup({ defaultGroup: "entry", groups: { entry: {
    tools: { bash: "pass" }, sandbox: { filesystem: { "/": "deny", "review.txt": "ask" } },
  } } }, "rpc", true, { initialize });
  mkdirSync(workspace);
  writeFileSync(join(workspace, "review.txt"), "fixture");
  const input = { command: "touch marker", sandboxAccess: { filesystem: [{ path: "review.txt", kind: "read" }] } };
  for (const name of ["bash", "sandbox_bash"]) {
    const shown = nextDialog(t.signal);
    const failure = assert.rejects(executeApproved(name, input), ({ message }) => {
      assertTestExecutorDiagnostic(message);
      assertRetryContract(message, name, tools.get(name).parameters);
      return true;
    });
    const dialog = await Promise.race([shown, failure.then(() => assert.fail("approval dialog was not shown"))]);
    assert.match(dialog.title, /review\.txt/);
    assert.equal(calls.length, dialogs.length - 1);
    dialog.resolve(firstAllow(dialog));
    await failure;
  }
  assert.equal(existsSync(join(workspace, "marker")), false);
  assert.equal(dialogs.length, 2);
  assert.deepEqual(calls.map((grants) => grants.map(({ path }) => path)), Array(2).fill([join(workspace, "review.txt")]));
});

test("executeSearch approves multiple sandboxAccess.filesystem paths distinct from an optional search root", { timeout: 5000 }, async (t) => {
  const calls = [];
  const initialize = await permissionWithSandboxedBash((grants) => {
    calls.push(grants);
    throw testExecutorError();
  });
  const { workspace, executeApproved, call, nextDialog, dialogs, tools } = setup({ defaultGroup: "entry", groups: { entry: {
    tools: { grep: "pass", find: "pass" }, sandbox: { filesystem: {
      "/": "deny", ".": "allow", "src": "allow", "read.txt": "ask", "write.txt": "ask", "denied.txt": "deny",
    } },
  } } }, "rpc", true, { initialize });
  mkdirSync(join(workspace, "src"), { recursive: true });
  const filesystem = [
    { path: "read.txt", kind: "read" },
    { path: "write.txt", kind: "write" },
  ];
  for (const name of ["grep", "sandbox_grep", "find", "sandbox_find"]) {
    const input = { pattern: "fixture", ...(name.includes("find") ? {} : { path: "src" }), sandboxAccess: { filesystem } };
    const first = nextDialog(t.signal);
    const failure = assert.rejects(executeApproved(name, input), ({ message }) => {
      assertTestExecutorDiagnostic(message);
      assertRetryContract(message, name, tools.get(name).parameters);
      assert.doesNotMatch(message, /must match the explicit operation path/);
      return true;
    });
    const prompt = async (pending) => Promise.race([pending, failure.then(() => assert.fail("approval dialog was not shown"))]);
    const read = await prompt(first);
    assert.match(read.title, /read\.txt/);
    const second = nextDialog(t.signal);
    read.resolve(firstAllow(read));
    const write = await prompt(second);
    assert.match(write.title, /write\.txt/);
    write.resolve(firstAllow(write));
    await failure;
    assert.match((await call(name, { ...input, sandboxAccess: { filesystem: [...filesystem,
      { path: "denied.txt", kind: "read" }] } })).reason, /Sandbox policy denied.*denied.txt/);
  }
  assert.equal(dialogs.length, 8);
  assert.deepEqual(calls.map((grants) => grants.map(({ path, kind }) => [path, kind])),
    Array(4).fill([[join(workspace, "read.txt"), "read"], [join(workspace, "write.txt"), "write"]]));
});

const bashPassConfig = { defaultGroup: "entry", groups: { entry: { tools: { bash: "pass" } } } };

test("executeShell reports macOS kernel denials and failed Linux advisory writes", { skip: !["darwin", "linux"].includes(process.platform) }, async () => {
  let diagnostic;
  let exitCode;
  const initialize = await permissionWithSandboxedBash((_grants, _platform, options, output) => {
    options.processDiagnostics.exitCode = exitCode;
    options.onSandboxDiagnostics(Promise.resolve({
      diagnostics: [diagnostic],
      capabilities: {
        filesystem: diagnostic.quality === "kernel-denial" ? "exact" : "fuzzy",
        unixSockets: "exact",
        unauthenticatedSocksProxy: "exact",
      },
    }));
    output.onData(Buffer.from("fixture"));
    return { exitCode };
  }, { throwOnNonzero: true });
  const { workspace, executeApproved, tools } = setup(bashPassConfig, "rpc", true, { initialize });
  mkdirSync(workspace);
  const path = join(workspace, "blocked.txt");
  for (const [quality, hint] of [["kernel-denial", "Sandbox kernel denied write access. Failed path:"],
    ["possible-blocked-write", "Sandbox possible blocked write access. Path hint:"]]) {
    diagnostic = { resource: "filesystem", path, quality, access: "write" };
    exitCode = 7;
    await assert.rejects(executeApproved("bash", { command: "fixture" }), ({ message }) => {
      assert.match(message, /Command exited with code 7/);
      assert.ok(message.includes(`${hint} ${JSON.stringify(path)}`));
      assertRetryContract(message, "bash", tools.get("bash").parameters);
      return true;
    });
    exitCode = 0;
    const result = await executeApproved("bash", { command: "fixture" });
    assert.equal(result.content.map(({ text }) => text).join("\n").includes(hint), quality === "kernel-denial");
  }
});

test("executeShell uses alias guidance with the Pi2 Bash reminder only in Pi2 RPC", async () => {
  const initialize = await permissionWithSandboxedBash(() => { throw testExecutorError(); });
  mkdirSync(dirs.project);
  for (const pi2 of [false, true]) {
    if (pi2) process.env[scopeKey] = "/fixture";
    const foreignTools = [{ ...createBashToolDefinition(dirs.project), sourceInfo: pi2BashSource }];
    const { call, executeApproved, tools } = setup(bashPassConfig, "rpc", true, { initialize, foreignTools });
    const input = { command: "fixture" };
    const { reason } = await call("bash", input);
    const schema = tools.get("sandbox_bash").parameters;
    assert.match(reason, /Use sandbox_bash instead/);
    assert.ok(reason.includes(`Registered parameter schema for sandbox_bash: ${JSON.stringify(schema)}`));
    assert.equal(reason.includes("supports only built-in Pi Bash"), pi2);
    await assert.rejects(executeApproved("sandbox_bash", input), ({ message }) => {
      assertTestExecutorDiagnostic(message);
      assertRetryContract(message, "sandbox_bash", schema);
      assert.doesNotMatch(message, /explicitly retry bash/);
      assert.equal(message.includes("supports only built-in Pi Bash"), pi2);
      return true;
    });
  }
});

test("headless shell denies an ask request without attempting filesystem compilation", async () => {
  const { workspace, executeApproved, dialogs } = setup({ defaultGroup: "entry", groups: { entry: {
    tools: { bash: "pass" }, sandbox: { filesystem: { "/": "deny", "review.txt": "ask" } },
  } } }, "print", true, { hasUI: false });
  mkdirSync(workspace);
  for (const name of ["bash", "sandbox_bash"]) {
    await assert.rejects(executeApproved(name, { command: "printf fixture", sandboxAccess: { filesystem:
      [{ path: "review.txt", kind: "read" }] } }), /access not granted.*No command was started/);
  }
  assert.equal(dialogs.length, 0);
});

test("shellFilesystemRetryGuidance only offers representable literal asks from kernel denials", () => {
  const cwd = dirs.project;
  mkdirSync(cwd);
  config("global", withShippedDefaults({ defaultGroup: "entry", groups: { entry: { sandbox: { filesystem: {
    "question.txt": "ask", "other.txt": "ask", "read-only.txt": "allowRead", "restricted/": "ask",
  } } } } }));
  for (const name of ["question.txt", "other.txt", ".env", "read-only.txt", "allowed.txt"]) writeFileSync(join(cwd, name), "fixture");
  mkdirSync(join(cwd, "restricted"));
  writeFileSync(join(cwd, "restricted", "nested.txt"), "fixture");
  symlinkSync("question.txt", join(cwd, "link.txt"));
  const baseline = loadPolicy(cwd).sandbox("bash", { command: "fixture" });
  // Exercise path eligibility independently of the shipped root ask, which
  // cannot be represented by the current OS backends.
  const rules = { ...baseline, literalPath: (paths, native, access) =>
    paths.length === 1 && paths[0] === "/" ? "allow" : baseline.literalPath(paths, native, access) };
  const kernelDenial = (name, access = "read") => ({ path: join(cwd, name), access, quality: "kernel-denial" });
  const diagnostics = [kernelDenial("question.txt"), kernelDenial("restricted/nested.txt"), kernelDenial(".env"),
    kernelDenial("allowed.txt"), kernelDenial("read-only.txt", "write"), kernelDenial("link.txt"),
    kernelDenial("*.txt"), { ...kernelDenial("other.txt", "write"), quality: "possible-blocked-write" }];
  assert.deepEqual(shellFilesystemRetryGuidance(cwd, rules, [], diagnostics.slice(2)), []);
  const alreadyGranted = [
    { kind: "read", path: join(cwd, "question.txt"), directory: false },
    { kind: "read", path: join(cwd, "restricted", "nested.txt"), directory: false },
  ];
  assert.deepEqual(shellFilesystemRetryGuidance(cwd, rules, alreadyGranted, diagnostics), []);
  const entries = shellFilesystemRetryGuidance(cwd, rules, [], diagnostics);
  assert.deepEqual(entries.map((entry) => JSON.parse(entry.slice(2))), [
    { path: join(cwd, "question.txt"), kind: "read" },
    { path: join(cwd, "restricted", "nested.txt"), kind: "read" },
  ]);
});

for (const owned of [true, false]) {
  test(`an explicit retry of ${owned ? "owned Bash" : "the foreign Bash alias"} waits for scoped approval`, {
    skip: process.platform !== "darwin", timeout: 10_000,
  }, async (t) => {
    if (!hasLiveSandbox(t)) return;
    const { workspace, executeApproved, nextDialog, dialogs } = setup({ defaultGroup: "entry", groups: { entry: {
      tools: { bash: "pass" }, sandbox: { filesystem: { "review.txt": "ask", "private.txt": "deny" } },
    } } }, "rpc", true, { foreignTools: owned ? [] : [{ ...createBashToolDefinition(dirs.project), execute() {
      assert.fail("The foreign Bash tool must not run");
    } }] });
    mkdirSync(workspace);
    writeFileSync(join(workspace, "review.txt"), "approved content");
    writeFileSync(join(workspace, "private.txt"), "not approved");
    const attempts = join(workspace, "attempts.txt");
    const command = `printf 'run\\n' >> attempts.txt; if cat private.txt 2>/dev/null; then exit 27; fi; cat review.txt`;
    const route = owned ? "bash" : "sandbox_bash";
    const result = await executeApproved(route, { command });
    assertBashFailure(result);
    assert.equal(readFileSync(attempts, "utf8"), "run\n");
    assert.equal(dialogs.length, 0);
    if (result.content.length > 1) {
      const guidance = result.content[1].text;
      assert.match(guidance, new RegExp(`retry ${route} with sandboxAccess`));
      assert.ok(guidance.includes(JSON.stringify(join(workspace, "review.txt"))));
      if (guidance.includes("Known paths eligible for a sandboxAccess.filesystem ask request:")) {
        assert.doesNotMatch(guidance.split("Known paths eligible for a sandboxAccess.filesystem ask request:")[1], /private\.txt/);
      }
    } else t.diagnostic("Kernel denial records were unavailable; testing explicit retry with an independently known path.");
    const shown = nextDialog(t.signal);
    const pending = executeApproved(route, { command, sandboxAccess: { filesystem: [
      { path: join(workspace, "review.txt"), kind: "read" },
    ] } });
    const approval = await Promise.race([shown, pending.then(() => assert.fail("Shell launched before filesystem approval"))]);
    assert.match(approval.title, /review\.txt/);
    assert.equal(readFileSync(attempts, "utf8"), "run\n");
    approval.resolve(firstAllow(approval));
    const retry = await pending;
    assert.equal(retry.structuredContent.exit_code, 0);
    assert.equal(retry.structuredContent.output.trim(), "approved content");
    assert.equal(readFileSync(attempts, "utf8"), "run\nrun\n");
  });
}

test("sandbox_bash treats sandbox-looking stderr as an ordinary failed command", { timeout: 10000 }, async (t) => {
  if (!hasLiveSandbox(t)) return;
  const command = "printf 'Sandbox executor failed: Permission denied: unverified.txt\\n' >&2; exit 9";
  const { workspace, executeApproved, command: setPermissions, dialogs } = setup({ defaultGroup: "globalEntry",
    groups: { globalEntry: { tools: { bash: "pass" } } } });
  mkdirSync(workspace);
  for (const calledName of ["bash", "sandbox_bash"]) {
    const result = await executeApproved(calledName, { command });
    assert.equal(result.isError, true);
    assert.equal(result.structuredContent.exit_code, 9);
    assert.match(result.content[0].text, /unverified\.txt[\s\S]*Command exited with code 9/);
    assert.doesNotMatch(result.content[0].text, /sandboxAccess/);
    if (process.platform === "darwin") assert.equal(result.content.length, 1);
    else if (result.content.length > 1) assert.match(result.content[1].text, /Sandbox possible blocked write access\. Path hint:/);
  }
  await setPermissions("set sandbox.filesystem yolo");
  assert.equal((await executeApproved("sandbox_bash", { command })).content.length, 1);
  assert.equal(dialogs.length, 0);
});

test("sandbox_bash runs a failed command only once", { timeout: 10000 }, async (t) => {
  if (!hasLiveSandbox(t)) return;
  const { workspace, executeApproved, dialogs } = setup({ defaultGroup: "globalEntry",
    groups: { globalEntry: { tools: { bash: "pass" } } } });
  mkdirSync(workspace);
  const result = await executeApproved("sandbox_bash", { command: "printf 'run\\n' >> attempts.txt; exit 9" });
  assert.equal(result.isError, true);
  assert.equal(result.structuredContent.exit_code, 9);
  assert.equal(result.content[0].text, "(no output)\n\nCommand exited with code 9");
  if (process.platform === "darwin") assert.equal(result.content.length, 1);
  else if (result.content.length > 1) assert.match(result.content[1].text, /Sandbox possible blocked write access\. Path hint:/);
  assert.equal(readFileSync(join(workspace, "attempts.txt"), "utf8"), "run\n");
  assert.equal(dialogs.length, 0);
});

test("sandbox_bash in a child omits request guidance when the parent changes filesystem policy mid-call", { ...relayTestOptions, timeout: 10000 }, async (t) => {
  if (!hasLiveSandbox(t)) return;
  const root = setup({ defaultGroup: "globalEntry", groups: { globalEntry: { tools: { bash: "pass" } } } });
  const child = localChild(root.startRelay(t), { hasUI: false });
  mkdirSync(child.workspace);
  const input = { command: "touch started; while [ ! -f finish ]; do sleep 0.05; done; exit 9", timeout: 6 };
  const id = randomUUID();
  assert.equal(await child.call("sandbox_bash", input, { toolCallId: id }), undefined);
  const pending = child.execute("sandbox_bash", input, t.signal, id);
  try {
    await Promise.race([(async () => {
      while (!existsSync(join(child.workspace, "started"))) await setTimeout(20, undefined, { signal: t.signal });
    })(), pending.then(() => assert.fail("sandbox_bash finished before the parent policy changed"))]);
    await root.command("set sandbox.filesystem yolo");
    writeFileSync(join(child.workspace, "finish"), "");
    const result = await pending;
    assert.equal(result.structuredContent.exit_code, 9);
    const text = result.content.at(-1).text;
    assert.match(text, /Command exited with code 9/);
    assert.doesNotMatch(text, /sandboxAccess/);
    assert.equal(root.dialogs.length, 0);
  } finally {
    writeFileSync(join(child.workspace, "finish"), "");
    await pending.catch(() => {});
  }
});

test("native and search sandbox denials identify the requested path without recommending a Bash grant", async () => {
  const { call, dialogs, workspace } = setup({ defaultGroup: "globalEntry", groups: { globalEntry: {
    tools: { read: "pass", write: "pass", grep: "pass" },
    sandbox: { filesystem: { "secret": "deny", "secret/read-only": "allowRead" } },
  } } });
  const path = "secret/file\n\u202e.txt";
  for (const tool of ["read", "sandbox_grep"]) {
    const input = tool === "read" ? { path } : { path, pattern: "fixture" };
    const { reason } = await call(tool, input);
    assert.ok(reason.includes(`read access to requested path "${join(workspace, "secret/file")}\\n\\u202e.txt"`), reason);
    assert.doesNotMatch(reason, /[\n\u202e]|sandboxAccess/);
  }
  const { reason } = await call("write", { path: "secret/read-only/file", content: "fixture" });
  assert.ok(reason.includes(`write access to requested path ${JSON.stringify(join(workspace, "secret/read-only/file"))}`), reason);
  assert.doesNotMatch(reason, /sandboxAccess/);
  assert.equal(dialogs.length, 0);
});

test("inline shell requests reject hard denies, read-only writes under deny, and nonliteral paths without prompting or execution", async () => {
  const { executeApproved, call, dialogs, workspace, pi } = setup({ defaultGroup: "globalEntry", groups: { globalEntry: {
    tools: { bash: "pass" }, sandbox: { filesystem: { "alias.txt": "deny", "secret": "deny", "secret/read-only": "allowRead" } },
  } } });
  mkdirSync(workspace);
  writeFileSync(join(workspace, "target.txt"), "fixture");
  symlinkSync("target.txt", join(workspace, "alias.txt"));
  const input = (path, kind) => ({ command: "touch started", sandboxAccess: { filesystem: [{ path, kind }] } });
  await assert.rejects(executeApproved("sandbox_bash", input("./alias.txt", "read")), {
    message: `Sandbox denied read access to requested path ${JSON.stringify(join(workspace, "alias.txt"))}. This access cannot be approved.`,
  });
  await assert.rejects(executeApproved("sandbox_bash", input("secret/read-only", "write")), /Sandbox denied write access.*secret\/read-only.*cannot be approved/);
  assert.match((await call("sandbox_bash", input("./**", "read"))).reason, /need an exact literal path/);
  assert.equal(existsSync(join(workspace, "started")), false);
  assert.equal(dialogs.length, 0);
  assert.equal(pi.getAllTools().some(({ name }) => name === "sandbox_request_access"), false);
});

test("inline native requests enforce each entry and bind approval to the exact call without duplicate prompts", { timeout: 10000 }, async (t) => {
  const { call, execute, dialogs, nextDialog, workspace } = setup({ defaultGroup: "globalEntry", groups: { globalEntry: {
    tools: { read: "pass" }, sandbox: { filesystem: { "review.txt": "ask", "elsewhere.txt": "deny" } },
  } } });
  mkdirSync(workspace);
  writeFileSync(join(workspace, "review.txt"), "fixture");
  const access = { kind: "read", path: "review.txt" };
  const input = { path: access.path, sandboxAccess: { filesystem: [access] } };
  assert.match((await call("read", { ...input, sandboxAccess: { filesystem: [{ ...access, extra: "unexpected" }] } })).reason,
    /need an exact literal path and a read or write kind/);
  assert.match((await call("read", { ...input, sandboxAccess: { filesystem: [access, { ...access, path: "elsewhere.txt" }] } })).reason,
    /Sandbox policy denied.*elsewhere.txt/);
  for (const changeInput of [true, false]) {
    const id = randomUUID();
    const shown = nextDialog(t.signal);
    const allowed = call("read", input, { toolCallId: id });
    const dialog = await shown;
    assert.match(dialog.title, /review\.txt/);
    dialog.resolve(firstAllow(dialog));
    assert.equal(await allowed, undefined);
    if (changeInput) await assert.rejects(execute("read", { path: input.path }, t.signal, id), /Tool arguments changed/);
    else assert.match((await execute("read", input, t.signal, id)).content[0].text, /fixture/);
    await assert.rejects(execute("read", input, t.signal, id), /No current (?:confined read|sandboxAccess) approval/);
  }
  assert.equal(dialogs.length, 2);
});

test("tool and filesystem approvals are separate for a checked read", { timeout: 4000 }, async (t) => {
  const { call, executeApproved, dialogs, nextDialog, workspace } = setup({ defaultGroup: "entry", groups: { entry: {
    tools: { read: { "review.txt": "ask", "blocked.txt": "deny", "allowed.txt": "pass" } },
    sandbox: { filesystem: { "review.txt": "ask", "blocked.txt": "ask", "allowed.txt": "allow" } },
  } } });
  mkdirSync(workspace);
  writeFileSync(join(workspace, "review.txt"), "fixture");
  writeFileSync(join(workspace, "allowed.txt"), "allowed fixture");
  const allowed = { path: "allowed.txt", sandboxAccess: { filesystem: [{ path: "allowed.txt", kind: "read" }] } };
  assert.match((await executeApproved("read", allowed)).content[0].text, /allowed fixture/);
  const input = { path: "review.txt", sandboxAccess: { filesystem: [{ path: "review.txt", kind: "read" }] } };
  const denied = await call("read", { ...input, path: "blocked.txt" });
  assert.match(denied.reason, /Permission policy denied read/);
  assert.equal(dialogs.length, 0);
  const first = nextDialog(t.signal);
  const run = executeApproved("read", input);
  const filesystem = await first;
  assert.match(filesystem.title, /review\.txt/);
  const second = nextDialog(t.signal);
  filesystem.resolve(firstAllow(filesystem));
  const tool = await second;
  assert.match(tool.title, /review\.txt/);
  assert.doesNotMatch(tool.title, /sandboxAccess/);
  tool.resolve(exactSession(tool));
  assert.match((await run).content[0].text, /fixture/);
  const askedAgain = nextDialog(t.signal);
  const deniedByFilesystem = call("read", input);
  (await askedAgain).resolve("Deny");
  assert.match((await deniedByFilesystem).reason, /Sandbox access not granted/);
  assert.equal(dialogs.length, 3);
});

test("inline Bash declarations cannot be changed between admission and execution", async () => {
  const { call, execute, dialogs } = setup({ defaultGroup: "globalEntry", groups: { globalEntry: { tools: { bash: "pass" } } } });
  const input = { command: "printf fixture", sandboxAccess: { filesystem: [{ kind: "write", path: "file.txt" }] } };
  const id = randomUUID();
  assert.equal(await call("sandbox_bash", input, { toolCallId: id }), undefined);
  const changed = { ...input, sandboxAccess: { filesystem: [{ ...input.sandboxAccess.filesystem[0], path: "other.txt" }] } };
  await assert.rejects(execute("sandbox_bash", changed, undefined, id), /Tool arguments changed before sandbox_bash execution/);
  assert.equal(dialogs.length, 0);
});

test("inline Bash approves each distinct asked path, skips allowed paths, and never reuses one-call grants", { timeout: 10000 }, async (t) => {
  if (!hasLiveSandbox(t)) return;
  const { workspace, executeApproved, nextDialog, dialogs } = setup({ defaultGroup: "globalEntry", groups: { globalEntry: {
    tools: { bash: "pass" }, sandbox: { filesystem: { "review.txt": "ask", "second.txt": "ask", "allowed.txt": "allow" } },
  } } });
  mkdirSync(workspace);
  for (const file of ["review.txt", "second.txt", "allowed.txt"]) writeFileSync(join(workspace, file), "granted");
  const command = 'printf "run\n" >> attempts.txt; for file in allowed.txt review.txt second.txt; do test "$(cat "$file")" = granted || exit 1; done';
  const input = { command, sandboxAccess: { filesystem: [
    { kind: "read", path: "allowed.txt" },
    { kind: "read", path: "review.txt" },
    { kind: "read", path: "second.txt" },
  ] } };
  async function run(choices) {
    let shown = nextDialog(t.signal);
    const pending = executeApproved("sandbox_bash", input);
    for (const [i, choice] of choices.entries()) {
      const dialog = await Promise.race([shown, pending.then(() => assert.fail("Shell launched before filesystem approval"))]);
      assert.match(dialog.title, i === 0 ? /"target": "[^"]*review\.txt"/ : /"target": "[^"]*second\.txt"/);
      assert.doesNotMatch(dialog.title, /"target": "[^"]*allowed\.txt"/);
      assert.equal(existsSync(join(workspace, "attempts.txt")), dialogs.length > 2);
      if (i + 1 < choices.length) shown = nextDialog(t.signal);
      dialog.resolve(choice === "Allow" ? firstAllow(dialog) : choice);
    }
    return pending;
  }
  assert.equal((await run(["Allow", "Allow"])).structuredContent.exit_code, 0);
  assert.equal(readFileSync(join(workspace, "attempts.txt"), "utf8"), "run\n");
  await assert.rejects(run(["Allow", "Deny"]), /Sandbox read access not granted.*second\.txt/);
  assert.equal(readFileSync(join(workspace, "attempts.txt"), "utf8"), "run\n");
  assert.equal(dialogs.length, 4);
});

test("native sandbox approval refuses a path retargeted while the prompt is open", { timeout: 2000 }, async () => {
  const { call, nextDialog, workspace } = setup({ defaultGroup: "globalEntry", groups: { globalEntry: { sandbox: { filesystem: {
    [join(dirs.project, "..", "outside.txt")]: "ask",
  } } } } });
  mkdirSync(workspace);
  const alias = join(workspace, "review.txt");
  symlinkSync("../outside.txt", alias);
  const shown = nextDialog();
  const pending = call("sandbox_ls", { path: "review.txt" });
  const dialog = await shown;
  rmSync(alias);
  symlinkSync(".env", alias);
  dialog.resolve(firstAllow(dialog));
  assert.match((await pending).reason, /path changed during approval/);
  assert.match((await call("sandbox_ls", { path: "review.txt" })).reason, /Sandbox policy denied/);
});

test("native sandbox checks literal spaces and default search scopes before tool ask", async () => {
  const { call, dialogs } = setup({ defaultGroup: "globalEntry", groups: { globalEntry: {
    tools: { ls: "ask", grep: "ask", find: "ask" },
    sandbox: { filesystem: { ".": "deny" } },
  } } });
  assert.match((await call("sandbox_ls", { path: " " })).reason, /Sandbox policy denied/);
  for (const tool of ["sandbox_grep", "sandbox_find"]) assert.match((await call(tool, { path: "", pattern: "fixture" })).reason, /Sandbox policy denied/);
  assert.equal(dialogs.length, 0);
});

test("stock write and read remain available with explicit filesystem YOLO", async () => {
  const { executeApproved, command, workspace } = setup({ defaultGroup: "entry", groups: { entry: {
    tools: { write: { "nested/**": "allow" }, read: { "nested/**": "allow" } }, sandbox: { filesystem: { "nested": "deny" } },
  } } });
  await command("set sandbox.filesystem yolo");
  const input = { path: "nested/deeper/file.txt", content: "ordinary text" };
  await executeApproved("write", input);
  assert.equal(readFileSync(join(workspace, input.path), "utf8"), input.content);
  assert.match((await executeApproved("read", { path: input.path })).content[0].text, /ordinary text/);
});

test("headless guarded write retains Pi2's forwarded diff review with filesystem enforcement", relayTestOptions, async (t) => {
  process.env[scopeKey] = "/mock/pi2-scope.json";
  const root = setup(reviewPolicy);
  const parent = root.startRelay(t);
  const child = localChild(parent, { hasUI: false });
  mkdirSync(child.workspace);
  const input = { path: "ordinary.txt", content: "proposal" };
  const target = join(child.workspace, input.path);
  const shown = root.nextDialog(t.signal);
  const pending = child.executeApproved("write", input);
  const dialog = await shown;
  const review = JSON.parse(dialog.title);
  assert.match(review.prompt, /Subagent write/);
  assert.notEqual(review.toolInput.path, target);
  assert.equal(existsSync(target), false);
  dialog.resolve(JSON.stringify({ result: "Accepted" }));
  await pending;
  assert.equal(readFileSync(target, "utf8"), input.content);
});

test("headless Pi2 replacement write uses generic one-time approval only with filesystem enforcement off", relayTestOptions, async (t) => {
  process.env[scopeKey] = "/mock/pi2-scope.json";
  const root = setup(reviewPolicy);
  const parent = root.startRelay(t);
  const input = { path: "custom target", payload: "custom write schema" };
  const child = localChild(parent, { hasUI: false, activeTools: ["write", "edit"], foreignTools: [
    { name: "write", execute: (_id, args) => args },
    { name: "edit", execute: (_id, args) => args },
  ] });
  const writeRedirect = await child.call("write", input);
  assert.match(writeRedirect.reason, /Cannot use canonical write.*Use sandbox_write/);
  assert.equal(writeRedirect.terminate, undefined);
  const editRedirect = await child.call("edit", { path: "custom target", edits: [{ oldText: "a", newText: "b" }] });
  assert.match(editRedirect.reason, /Cannot use canonical edit.*Use sandbox_edit/);
  assert.equal(editRedirect.terminate, undefined);
  assert.equal(root.dialogs.length, 0);
  await root.command("set sandbox.filesystem yolo");
  for (const [choice, run] of [[2, () => child.call("write", input)], [3, () => child.call("write", input)],
    [1, () => child.executeApproved("write", input)], [3, () => child.call("write", input)]]) {
    const shown = root.nextDialog(t.signal);
    const pending = run();
    const dialog = await shown;
    assert.equal(dialog.title, "__pi_ask__");
    assert.match(JSON.parse(dialog.options[0]).questions[0].question, /payload: custom write schema/);
    dialog.resolve(askAnswer(choice));
    const result = await pending;
    if (choice === 1) assert.deepEqual(result, input);
    else assert.equal(result.block, true);
  }
});

test("Pi2 review rejects an approved proposal when the live target changed", { timeout: 2000 }, async () => {
  process.env[scopeKey] = "/mock/pi2-scope.json";
  const { call, nextDialog, workspace } = setup(reviewPolicy);
  mkdirSync(workspace);
  const path = join(workspace, "ordinary.txt");
  writeFileSync(path, "original");
  const shown = nextDialog();
  const pending = call("write", { path: "ordinary.txt", content: "proposal" });
  const dialog = await shown;
  const preview = JSON.parse(dialog.title).toolInput.path;
  assert.notEqual(preview, path);
  assert.equal(readFileSync(preview, "utf8"), "original");
  writeFileSync(path, "changed");
  dialog.resolve(JSON.stringify({ result: "Accepted" }));
  assert.match((await pending).reason, /No diff review approval/);
  assert.equal(readFileSync(path, "utf8"), "changed");
});

test("native restricted roots account for volume aliases and missing descendants", (t) => {
  mkdirSync(join(dirs.project, "Private"), { recursive: true });
  writeFileSync(join(dirs.project, "Private", "data"), "fixture");
  config("global", { defaultGroup: "globalEntry", groups: { globalEntry: { sandbox: { filesystem: { Private: "deny", "./pending": "deny" } } } } });
  const policy = loadPolicy(dirs.project, false).defaultSandbox();
  assert.equal(policy.path(nativeFilesystemPaths(dirs.project, "PENDING", false), true), "deny");
  try { readFileSync(join(dirs.project, "private", "data")); }
  catch (error) { if (error.code !== "ENOENT") throw error; t.diagnostic("Case-sensitive volume; existing case aliases unavailable."); return; }
  assert.equal(policy.path(nativeFilesystemPaths(dirs.project, "private/data", true), true), "deny");
  assert.equal(policy.path(nativeFilesystemPaths(dirs.project, "private/new/subpath", false), true), "deny");
});

test("native sandbox ranks roots by ancestor distance and prefers deny for equivalent aliases", () => {
  const root = join(dirs.project, "docs");
  mkdirSync(root, { recursive: true });
  symlinkSync(root, join(dirs.project, "longer-spelling-of-docs"), "dir");
  const file = join(root, "notes");
  writeFileSync(file, "fixture");
  linkSync(file, join(root, "archived-notes"));
  config("global", { defaultGroup: "globalEntry", groups: { globalEntry: { sandbox: {
          filesystem: {
            "longer-spelling-of-docs": "allow",
            "docs/review": "deny",
            "docs/notes": "allow",
            "docs/archived-notes": "restricted.sandbox",
          },
        } }, restricted: { sandbox: { filesystem: { "docs/archived-notes": "deny" } } } } });
  const policy = loadPolicy(dirs.project, false).defaultSandbox();
  assert.equal(policy.path(nativeFilesystemPaths(dirs.project, "docs/draft", false), true), "allow");
  assert.equal(policy.path(nativeFilesystemPaths(dirs.project, "docs/review", false), true), "deny");
  assert.equal(policy.path(nativeFilesystemPaths(dirs.project, "docs/notes", true), true), "deny");
});

test("user_bash confines both operator shell forms without agent tool prompts or approvals", async () => {
  const { emit, dialogs, command, sessionStart, workspace } = setup({ defaultGroup: "globalEntry", groups: {
    globalEntry: { tools: { bash: "deny" } },
  } });
  const shell = (excludeFromContext) => emit("user_bash", { command: "echo operator", cwd: workspace, excludeFromContext });
  for (const excluded of [false, true]) assert.equal(typeof (await shell(excluded)).operations.exec, "function");
  assert.equal(dialogs.length, 0);
  await command("set userShell yolo");
  assert.equal(await shell(true), undefined);
  await command("set sandbox enforce");
  assert.equal(await shell(false), undefined);
  await command("set userShell enforce");
  assert.equal(typeof (await shell(false)).operations.exec, "function");
  await command("set sandbox yolo");
  assert.equal(await shell(false), undefined);
  await command("set sandbox.network enforce");
  assert.equal(typeof (await shell(false)).operations.exec, "function");
  config("global", { defaultGroup: "globalEntry", groups: { globalEntry: { userShell: "allow" } } });
  sessionStart();
  assert.equal(await shell(false), undefined);
  await command("set userShell enforce");
  assert.equal(await shell(false), undefined);
  sessionStart();
  assert.equal(await shell(true), undefined);
  config("global", { defaultGroup: "globalEntry", groups: { globalEntry: { userShell: false } } });
  sessionStart();
  await assert.rejects(shell(true), /groups\.globalEntry\.userShell: expected a group name/);
});

test("userShell resolves defaultGroup per layer and supports ask", () => {
  config("global", { defaultGroup: "globalShell", groups: { globalShell: { userShell: "deny" }, inherited: { userShell: "allow" } } });
  config("project", { defaultGroup: "projectShell", groups: { projectShell: { userShell: "allow" } } });
  // Untrusted project cannot loosen global deny userShell; trusted project can.
  assert.equal(loadPolicy(dirs.project, true).userShell(), "deny");
  assert.equal(loadPolicy(dirs.project, true, { allowProjectLoosening: true }).userShell(), "allow");
  assert.equal(loadPolicy(dirs.project, false).userShell(), "deny");
  config("project", { defaultGroup: "inherited" });
  assert.equal(loadPolicy(dirs.project, true).userShell(), "deny");
  assert.equal(loadPolicy(dirs.project, true, { allowProjectLoosening: true }).userShell(), "allow");
  config("global", { defaultGroup: "askShell", groups: { askShell: { userShell: "ask" } } });
  assert.equal(loadPolicy(dirs.project, false).userShell(), "ask");
});

test("userShell resolves same-type and sandbox group references and validates targets", () => {
  config("global", { defaultGroup: "default", groups: { setting: { userShell: "deny" }, chained: { userShell: "setting.userShell" }, customSb: { sandbox: { network: { "fixture.example": "deny" } } }, confinedShell: { userShell: "customSb.sandbox" } } });
  config("project", { defaultGroup: "chained" });
  assert.equal(loadPolicy(dirs.project, true).userShell(), "deny");
  assert.equal(loadPolicy(dirs.project, false).userShell(), "default.sandbox");

  config("project", { defaultGroup: "confinedShell" });
  const confined = loadPolicy(dirs.project, true);
  assert.equal(confined.userShell(), "customSb.sandbox");
  assert.equal(confined.sandboxTarget(confined.userShell()).domain("fixture.example"), "deny");

  config("project", { groups: { local: { userShell: "allow" } } });
  config("global", { groups: { entry: { userShell: "local.userShell" } } });
  assert.throws(() => loadPolicy(dirs.project, true), /unknown policy target "local\.userShell"/);
  rmSync(configPath("global"));

  config("project", { groups: { local: { sandbox: { userShell: "allow" } } } });
  assert.throws(() => loadPolicy(dirs.project, true), /unknown key "userShell"/);
  for (const [rules, error] of [
    [true, /expected a group name/],
    ["local.userShell", /cycle/],
    ["missing", /unknown policy target/],
    ["allowRead", /allowRead is only valid in sandbox filesystem rules/],
    ["default.tool", /userShell cannot route to tool policy/],
  ]) {
    config("project", { groups: { local: { userShell: rules } } });
    assert.throws(() => loadPolicy(dirs.project, true), error);
  }
});

test("user_bash enforces sandbox/deny/allow without prompting and prompts on userShell ask without bypassing sandbox", { timeout: 2000 }, async () => {
  const shellPolicy = (rules) => ({
    defaultGroup: "shell",
    groups: { shell: { userShell: rules } },
  });
  const fixture = setup(shellPolicy("default.sandbox"));
  const event = { command: "echo fixture", cwd: fixture.workspace, excludeFromContext: false };
  const run = () => fixture.emit("user_bash", event);
  assert.equal(typeof (await run()).operations.exec, "function");
  assert.equal(fixture.dialogs.length, 0);

  // userShell: "ask" prompts; choosing Allow still runs inside the sandbox (does not bypass sandbox); Deny rejects.
  config("global", shellPolicy("ask"));
  fixture.sessionStart();
  const allowShown = fixture.nextDialog();
  const allowPending = run();
  const allowDialog = await allowShown;
  assert.match(allowDialog.title, /Allow operator shell command/);
  allowDialog.resolve("Allow");
  assert.equal(typeof (await allowPending).operations.exec, "function");

  const denyShown = fixture.nextDialog();
  const denyPending = run();
  (await denyShown).resolve("Deny");
  await assert.rejects(denyPending, /Operator shell denied by user/);

  config("global", shellPolicy("deny"));
  fixture.sessionStart();
  await fixture.command("set userShell enforce");
  await assert.rejects(run(), /denied the operator shell/);
  await fixture.command("set userShell yolo");
  assert.equal(await run(), undefined);
});

test("user_bash and sandbox_bash reject a cwd alias retargeted after approval starts", { timeout: 2000 }, async (t) => {
  mkdirSync(dirs.project);
  const other = join(dirname(dirs.project), "other");
  const workspace = join(dirname(dirs.project), "workspace-link");
  mkdirSync(other);
  symlinkSync(dirs.project, workspace);
  const fixture = setup({ defaultGroup: "entry", groups: { entry: {
    tools: { bash: "allow" }, userShell: "pass",
  } } }, "rpc", true, { cwd: workspace });
  const input = { command: "printf fixture" };
  const toolCallId = randomUUID();
  assert.equal(await fixture.call("sandbox_bash", input, { toolCallId }), undefined);
  await assert.rejects(fixture.emit("user_bash", { ...input, cwd: other, excludeFromContext: false }), /Working directory changed/);
  unlinkSync(workspace);
  symlinkSync(other, workspace);
  await assert.rejects(fixture.execute("sandbox_bash", input, t.signal, toolCallId), /No current confined sandbox_bash approval/);
});

for (const [name, change] of [["operator shell", "cwd"], ["sandbox_bash", "cwd"], ["sandbox_bash", "disconnect"]]) {
  test(`${name} rejects the pending SOCKS session grant after ${change === "cwd" ? "cwd drift" : "disconnect"}`, {
    skip: !("authorizeUnauthenticatedSocksRequest" in sandboxRuntime.NetworkConfigSchema.shape), timeout: 6000,
  }, async (t) => {
    if (!hasLiveSandbox(t)) return;
    mkdirSync(dirs.project);
    const other = join(dirname(dirs.project), "other");
    const workspace = join(dirname(dirs.project), "workspace-link");
    mkdirSync(other);
    symlinkSync(dirs.project, workspace);
    const fixture = setup({ defaultGroup: "entry", groups: { entry: {
      tools: { bash: "allow" }, sandbox: { network: { "127.0.0.1": "ask" } },
    } } }, "rpc", true, { cwd: workspace });
    const alias = fixture.startRelay(t);
    await fixture.command("set sandbox.filesystem yolo");
    // This is a host-side unauthenticated client. On Linux FTP_PROXY points at the namespace bridge, not the host listener.
    const linux = process.platform === "linux";
    const portEnvKey = linux ? "CLAUDE_CODE_HOST_SOCKS_PROXY_PORT" : "FTP_PROXY";
    const inherited = process.env[portEnvKey];
    delete process.env[portEnvKey];
    if (inherited !== undefined) t.after(() => { process.env[portEnvKey] = inherited; });
    const portExpansion = `\${${portEnvKey}${linux ? "" : "##*:"}}`;
    const command = `printf "%s\\n" "${portExpansion}" > host-socks-port.tmp && mv host-socks-port.tmp host-socks-port && exec sleep 20`;
    const stop = new AbortController();
    let run;
    if (name === "operator shell") {
      const { operations } = await fixture.emit("user_bash", { command, cwd: workspace, excludeFromContext: false });
      run = operations.exec(command, workspace, { signal: stop.signal, onData() {} });
    } else {
      const toolCallId = randomUUID();
      assert.equal(await fixture.call(name, { command }, { toolCallId }), undefined);
      run = fixture.execute(name, { command }, stop.signal, toolCallId);
    }
    const stopped = run.then(() => ({ done: true }), (error) => ({ done: true, error }));
    const portPath = join(dirs.project, "host-socks-port");
    let dialed = false;
    const upstream = createServer((socket) => { dialed = true; socket.end(); });
    upstream.listen(0, "127.0.0.1");
    t.after(() => new Promise((resolve) => upstream.close(resolve)));
    const request = (port, targetPort) => {
      const socket = connect(port, "127.0.0.1");
      socket.write(Buffer.from([5, 1, 0, 5, 1, 0, 1, 127, 0, 0, 1, targetPort >> 8, targetPort & 255]));
      const chunks = [];
      socket.on("data", (chunk) => chunks.push(chunk));
      socket.setTimeout(2000, () => socket.destroy(new Error("SOCKS fixture timed out")));
      return { socket, reply: once(socket, "close").then(() => Buffer.concat(chunks).subarray(0, 4)) };
    };
    try {
      await once(upstream, "listening", { signal: t.signal });
      const targetPort = upstream.address().port;
      while (!existsSync(portPath)) {
        const result = await Promise.race([stopped, setTimeout(20, undefined, { signal: t.signal })]);
        assert.equal(result, undefined, `Shell completed before initializing the proxy fixture: ${result?.error}`);
      }
      const hostPort = readFileSync(portPath, "utf8").trim();
      assert.match(hostPort, /^[1-9]\d{0,4}$/, `Expected a runtime host SOCKS port from ${portExpansion}`);
      const port = Number(hostPort);
      assert.ok(port <= 65535, "Runtime host SOCKS port exceeds 65535");
      const shown = fixture.nextDialog(t.signal);
      const pending = request(port, targetPort);
      const dialog = await Promise.race([shown, pending.reply.then(() => assert.fail("Expected SOCKS listener prompt"))]);
      assert.match(dialog.title, /Allow an unauthenticated SOCKS CONNECT/);
      if (change === "cwd") {
        unlinkSync(workspace);
        symlinkSync(other, workspace);
      } else {
        const { signal } = dialog.uiOptions;
        const aborted = once(signal, "abort", { signal: t.signal });
        pending.socket.destroy();
        await aborted;
      }
      dialog.resolve(sessionChoice);
      const rejected = Buffer.from([5, 0, 5, 2]);
      if (change === "cwd") {
        assert.deepEqual(await pending.reply, rejected);
        assert.deepEqual(await request(port, targetPort).reply, rejected);
        assert.equal(fixture.dialogs.length, 1);
      } else {
        await pending.reply;
        // A fresh CONNECT waits behind the cancelled prompt and still needs approval.
        const nextShown = fixture.nextDialog(t.signal);
        const next = request(port, targetPort);
        const nextDialog = await Promise.race([nextShown, next.reply.then(() => assert.fail("Expected a fresh listener prompt"))]);
        assert.match(nextDialog.title, /Allow an unauthenticated SOCKS CONNECT/);
        nextDialog.resolve("Deny");
        assert.deepEqual(await next.reply, rejected);
      }
      assert.deepEqual((await requestSessionState(alias, [], t.signal)).grants, []);
      assert.equal(dialed, false);
    } finally {
      stop.abort();
      await stopped;
    }
  });
}

test("foreign canonical Bash and searches allow bypass on allow, deny on deny, and reject sandbox/ask/tool-yolo", async () => {
  const names = ["bash", "grep", "find", "ls"];
  const inputs = { bash: { command: "printf fixture" }, grep: { pattern: "fixture" }, find: { pattern: "*" }, ls: { path: "." } };
  const fixture = setup({ defaultGroup: "entry", groups: { entry: { tools: { widget: "ask" } } } },
    "rpc", true, { installed: names, foreignTools: names.map((name) => ({ name })), hasUI: false });
  for (const name of names) {
    await fixture.command(`set tool ${name} allow`);
    assert.equal(await fixture.call(name, inputs[name]), undefined);
    await fixture.command(`set tool ${name} deny`);
    assert.match((await fixture.call(name, inputs[name])).reason, /Permission policy denied/);
    await fixture.command(`set tool ${name} default.sandbox`);
    assert.match((await fixture.call(name, inputs[name])).reason, new RegExp(`Cannot use canonical ${name}`));
  }
  await fixture.command("set tool yolo");
  assert.equal(await fixture.call("widget", {}), undefined);
  assert.match((await fixture.call("bash", { command: "printf fixture" })).reason, /Cannot use canonical bash/);
});

test("unauthenticatedSocksProxy ranks listener selectors independently from destinations", () => {
  config("global", { defaultGroup: "globalEntry", groups: { globalEntry: { sandbox: {
          network: { "destination.example.com": "ask" },
          unauthenticatedSocksProxy: { "127.*:*": "follow.sandbox", "localhost:4501": "deny" },
        } }, follow: { sandbox: { unauthenticatedSocksProxy: { "127.0.0.1:*": "deny", "127.0.0.1:45[0-9]?": "allow", "127.0.0.1:4502": "ask" } } } } });
  config("project", { defaultGroup: "projectEntry", groups: { projectEntry: { sandbox: { unauthenticatedSocksProxy: { "": "globalEntry.sandbox", "127.0.0.1:4500": "deny", "127.0.0.1:4501": "allow" } } } } });
  saveTrustedProjectHashes(dirs.project, getProjectConfigHashes(dirs.project).hashes);
  const untrusted = loadPolicy(dirs.project, false);
  const trusted = loadPolicy(dirs.project, true);
  const matches = untrusted.defaultSandbox().unauthenticatedSocksEndpointDecision(false);
  assert.equal(matches("127.0.0.1:4500").action, "allow");
  assert.equal(matches("127.0.0.1:4503").action, "allow");
  assert.equal(matches("127.0.0.1:4502").action, "ask");
  for (const endpoint of ["127.0.0.1:4501", "127.0.0.1:5500", "127.0.0.2:4500", "127.0.0.1", "destination.example.com"]) {
    assert.equal(matches(endpoint).action, "deny", endpoint);
  }
  assert.equal(untrusted.defaultSandbox().domain("destination.example.com"), "ask");
  const projectMatches = trusted.defaultSandbox().unauthenticatedSocksEndpointDecision();
  assert.equal(projectMatches("127.0.0.1:4500").action, "deny");
  assert.equal(projectMatches("127.0.0.1:4501").action, "allow");
  assert.equal(trusted.defaultSandbox().domain("destination.example.com"), "default.review");
  assert.equal(projectMatches("127.0.0.1:4503").action, "allow");
  const session = updateSessionRules(emptySessionRules(dirs.project), ["set", "sandbox.unauthenticatedSocksProxy", "localhost:4500", "allow"]);
  assert.deepEqual(session.unauthenticatedSocksProxy, [["127.0.0.1:4500", "allow"]]);
  assert.equal(isSessionRules(session), true);
  assert.equal(trusted.defaultSandbox(session).unauthenticatedSocksEndpointDecision()("127.0.0.1:4500").action, "allow");
  const narrowed = updateSessionRules(session, ["set", "sandbox.unauthenticatedSocksProxy", "127.0.0.1:4503", "deny"]);
  assert.equal(trusted.defaultSandbox(narrowed).unauthenticatedSocksEndpointDecision()("127.0.0.1:4503").action, "deny");
});

test("unauthenticatedSocksProxy ranks one decision with session override and opted-in project ties", () => {
  const endpoint = "127.0.0.1:4510";
  const variable = "${PI_PERMISSION_GROUPS_SANDBOX_SOCKS_ENDPOINT}";
  const socks = (action, pattern = endpoint) => ({ unauthenticatedSocksProxy: { [pattern]: action } });
  const global = (base, overlay) => ({
    defaultGroup: "globalEntry",
    groups: {
      globalEntry: { sandbox: { unauthenticatedSocksProxy: { "": "overlay.sandbox", ...socks(base).unauthenticatedSocksProxy } } },
      overlay: { sandbox: socks(overlay) },
    },
  });
  const project = (action, pattern, delegation = "globalEntry.sandbox") => ({
    defaultGroup: "projectEntry",
    groups: {
      projectEntry: {
        allowedEnvironmentVariables: ["PI_PERMISSION_GROUPS_SANDBOX_SOCKS_ENDPOINT"],
        sandbox: { unauthenticatedSocksProxy: { "": delegation, ...socks(action, pattern).unauthenticatedSocksProxy } },
      },
    },
  });
  const action = (session) => loadPolicy(dirs.project, true).sandbox("bash", {}, session).unauthenticatedSocksEndpointDecision()(endpoint).action;
  config("project", project("allow"));
  config("global", global("ask", "allow"));
  assert.equal(action(), "ask");
  saveTrustedProjectHashes(dirs.project, getProjectConfigHashes(dirs.project).hashes);
  assert.equal(action(), "allow");
  removeTrustedProjectHashes(dirs.project);
  config("global", global("ask", "deny"));
  assert.equal(action(), "deny");
  saveTrustedProjectHashes(dirs.project, getProjectConfigHashes(dirs.project).hashes);
  assert.equal(action(), "allow");
  assert.equal(action(updateSessionRules(emptySessionRules(dirs.project), ["set", "sandbox.unauthenticatedSocksProxy", "127.0.0.1:*", "deny"])), "deny");
  rmSync(configPath("global"));
  config("project", project("deny", "127.0.0.1:*", "default.sandbox"));
  assert.equal(action(), "allow"); // The shipped runtime-owned selector is more specific.
  config("project", project("deny", variable, "default.sandbox"));
  assert.equal(action(), "deny");
});

test("unauthenticatedSocksProxy compares configured network specificity only for the listener", () => {
  const endpoint = "127.0.0.1:45678";
  const listener = (rules, target = endpoint) => rules.unauthenticatedSocksEndpointDecision()(target);
  for (const selector of [endpoint, "127.0.0.1:*", "${PI_PERMISSION_GROUPS_SANDBOX_SOCKS_ENDPOINT}"]) {
    for (const action of ["ask", "deny", "allow"]) {
      config("global", { defaultGroup: "entry", groups: { entry: { allowedEnvironmentVariables: ["PI_PERMISSION_GROUPS_SANDBOX_SOCKS_ENDPOINT"], sandbox: {
              network: { "*": "deny", "127.0.0.1": "local.sandbox", "remote.example": "deny" },
              unauthenticatedSocksProxy: { [selector]: "allow" },
            } }, local: { sandbox: { network: { "127.0.0.1": action } } } } });
      const rules = loadPolicy(dirs.project, false).defaultSandbox();
      assert.equal(listener(rules).action, action);
      assert.equal(rules.domain("remote.example"), "deny");
      assert.equal(listener(rules, "127.0.0.2:45678").action, "deny");
      if (action === "ask" && selector !== endpoint) assert.deepEqual(listener(rules), listener(rules, "127.0.0.1:45679"));
    }
  }
  config("global", { defaultGroup: "entry", groups: { entry: { sandbox: { network: { "*": "deny" }, unauthenticatedSocksProxy: { "127.0.0.1:*": "allow" } } } } });
  const policy = loadPolicy(dirs.project, false);
  assert.equal(listener(policy.defaultSandbox()).action, "allow");
  const broad = updateSessionRules(emptySessionRules(dirs.project), ["set", "sandbox.network", "*", "deny"]);
  assert.equal(listener(policy.defaultSandbox(broad)).action, "allow");
  const exact = updateSessionRules(broad, ["set", "sandbox.network", "127.0.0.1", "deny"]);
  assert.equal(listener(policy.defaultSandbox(exact)).action, "deny");
});

test("authorizeSocksListener does not generalize an exact selector or a changed winning rule", async () => {
  mkdirSync(dirs.project, { recursive: true });
  config("global", { defaultGroup: "entry", groups: { entry: { tool: { bash: "named.sandbox" }, sandbox: { network: { "127.0.0.1": "ask" }, unauthenticatedSocksProxy: { "127.0.0.1:4500": "allow", "127.0.0.1:45*": "allow" } } }, named: { sandbox: { network: { "127.0.0.1": "ask" }, unauthenticatedSocksProxy: { "127.0.0.1:4500": "allow" } } } } });
  const cwd = realpathSync(dirs.project);
  const policy = loadPolicy(dirs.project, false);
  const state = { version: "initial", rules: emptySessionRules(cwd), grants: [] };
  let live = policy;
  const select = (state) => live.defaultSandbox(state.rules);
  const authorize = (port, choose, selected = select) => authorizeSocksListener(`127.0.0.1:${port}`, "sandbox_bash", cwd,
    policy, selected, async () => state, choose);
  const approved = await authorize(4500, async (scope) => ({ commit: async () => {
    state.grants.push({ kind: "socksListener", key: socksListenerGrantKey(scope, cwd) });
    return true;
  } }));
  assert.equal(await approved(), true);
  const deny = async () => "Deny";
  assert.equal(await authorize(4501, deny), undefined);
  assert.equal(await authorize(4500, deny, (state) => policy.sandbox("bash", {}, state.rules)), undefined);
  config("global", { defaultGroup: "entry", groups: { entry: { sandbox: { network: { "127.0.0.1": "other.sandbox" }, unauthenticatedSocksProxy: { "127.0.0.1:4500": "allow" } } }, other: { sandbox: { network: { "127.0.0.1": "ask" } } } } });
  live = loadPolicy(dirs.project, false);
  assert.equal(select(state).selection, policy.defaultSandbox().selection);
  assert.equal(await approved(), false);
  assert.equal(await authorize(4500, deny), undefined);
});

test("unauthenticatedSocksProxy rejects old destination rules in files, session commands and persisted session rules", async () => {
  const migration = /local listener endpoint glob.*sandbox\.network/;
  const child = setup();
  for (const pattern of ["prompt.example.com", "*.example.com", "example.com:443", "localhost",
    "127.0.0.1:0", "127.0.0.1:65536", "127.0.0.1:[9-0]", "127.0.0.2:*", "socks5://127.0.0.1:1080"]) {
    config("global", { defaultGroup: "entry", groups: { entry: { sandbox: { unauthenticatedSocksProxy: { [pattern]: "allow" } } } } });
    assert.throws(() => loadPolicy(dirs.project, false), migration);
    await child.command(`set sandbox.unauthenticatedSocksProxy ${pattern} allow`);
    assert.match(child.notifications.at(-1)[0], migration);
    assert.equal(child.notifications.at(-1)[1], "warning");
    assert.equal(isSessionRules({ ...emptySessionRules(dirs.project), unauthenticatedSocksProxy: [[pattern, "allow"]] }), false);
  }
  await child.command("set sandbox.unauthenticatedSocksProxy localhost:* allow");
  assert.equal(child.notifications.at(-1)[0], "Permission rule updated for this session: sandbox.unauthenticatedSocksProxy 127.0.0.1:* -> allow.");
  await child.command("set sandbox.unauthenticatedSocksProxy localhost:* allowRead");
  assert.equal(child.notifications.at(-1)[1], "warning");
  await child.command("set sandbox.network 127.0.0.1:* allow");
  assert.equal(child.notifications.at(-1)[1], "warning");
});

test("unauthenticatedSocksProxy accepts only an explicitly allowlisted runtime endpoint variable in file rules", async () => {
  const runtimeVariable = "${PI_PERMISSION_GROUPS_SANDBOX_SOCKS_ENDPOINT}";
  for (const [pattern, allowed, message] of [
    [runtimeVariable, [], /runtime endpoint variable PI_PERMISSION_GROUPS_SANDBOX_SOCKS_ENDPOINT is not allowed/],
    ["${HOME}", ["HOME"], /runtime endpoint variable HOME is not allowed/],
    [runtimeVariable + ":*", ["PI_PERMISSION_GROUPS_SANDBOX_SOCKS_ENDPOINT"], /local listener endpoint glob/],
  ]) {
    config("global", { defaultGroup: "entry", groups: { entry: { allowedEnvironmentVariables: allowed, sandbox: { unauthenticatedSocksProxy: { [pattern]: "deny" } } } } });
    assert.throws(() => loadPolicy(dirs.project, false), message);
  }
  config("global", { defaultGroup: "entry", groups: { entry: { allowedEnvironmentVariables: ["PI_PERMISSION_GROUPS_SANDBOX_SOCKS_ENDPOINT"], sandbox: { unauthenticatedSocksProxy: { [runtimeVariable]: "deny", "localhost:45678": "allow" } } } } });
  const filter = loadPolicy(dirs.project, false).defaultSandbox().unauthenticatedSocksEndpointDecision();
  assert.equal(filter("127.0.0.1:45678").action, "allow");
  assert.equal(filter("127.0.0.1:45679").action, "deny");
  const session = emptySessionRules(dirs.project);
  assert.throws(() => updateSessionRules(session, ["set", "sandbox.unauthenticatedSocksProxy", runtimeVariable, "allow"]), /require an allowlisted config group/);
  assert.equal(isSessionRules({ ...session, unauthenticatedSocksProxy: [[runtimeVariable, "allow"]] }), false);
});

test("unixSockets validates configured and session actions for the current platform", async () => {
  const { command, notifications } = setup();
  await command("set sandbox.unixSockets sockets/** allowRead");
  assert.equal(notifications.at(-1)[1], "warning");
  await command("set sandbox.unixSockets sockets/** deny");
  assert.equal(notifications.at(-1)[0], "Permission rule updated for this session: sandbox.unixSockets sockets/** -> deny.");
  for (const [pattern, action, message] of [["sockets/*.sock", "deny", /unsupported unixSockets/],
    ["sockets", "missing", /unknown policy target/]]) {
    config("global", { defaultGroup: "globalEntry", groups: { globalEntry: { sandbox: { unixSockets: { [pattern]: action } } } } });
    assert.throws(() => loadPolicy(dirs.project, false), message);
  }
  config("global", { defaultGroup: "globalEntry", groups: { globalEntry: { sandbox: { unixSockets: { "sockets/**": "allowRead" } } } } });
  assert.throws(() => loadPolicy(dirs.project, false), /allowRead is only valid in sandbox filesystem rules/);
  if (process.platform !== "darwin") {
    await command("set sandbox.unixSockets sockets/** allow");
    assert.match(notifications.at(-1)[0], /only supported on macOS/);
    config("global", { defaultGroup: "globalEntry", groups: { globalEntry: { sandbox: { unixSockets: { "sockets/**": "more.sandbox" } } }, more: { sandbox: { unixSockets: { "sockets/**": "allow" } } } } });
    assert.throws(() => loadPolicy(dirs.project, false), /only supported on macOS/);
  }
});


test("Linux rejects socket path grants and accepts valid rich filesystem glob syntax on config reload and through session rules", () => {
  const policyUrl = new URL("../extensions/policy.ts", import.meta.url);
  const group = {
    defaultGroup: "globalEntry",
    groups: {
      globalEntry: { sandbox: { unixSockets: { "run/**": "socketGroup.sandbox" } } },
      socketGroup: { sandbox: { unixSockets: { "run/**": "allow" } } },
    },
  };
  config("global", group);
  const script = `import assert from 'node:assert/strict';
    Object.defineProperty(process, 'platform', { value: 'linux' });
    const { loadPolicy, emptySessionRules, updateSessionRules, isSessionRules } = await import(${JSON.stringify(policyUrl.href)});
    const cwd = ${JSON.stringify(dirs.project)};
    assert.throws(() => loadPolicy(cwd, false), /only supported on macOS/);
    const rules = emptySessionRules(cwd);
    assert.throws(() => updateSessionRules(rules, ['set', 'sandbox.unixSockets', 'run/**', 'allow']), /only supported on macOS/);
    assert.throws(() => updateSessionRules(rules, ['set', 'sandbox.unixSockets', 'run/**', 'allowRead']), /cannot be restricted to read-only/);
    for (const action of ['allow', 'deny', 'allowRead']) {
      const updated = updateSessionRules(rules, ['set', 'sandbox.filesystem', 'run/*.txt', action]);
      assert.deepEqual(updated.filesystem, [['run/*.txt', action]]);
      assert.equal(isSessionRules(updated), true);
    }
    const trailing = updateSessionRules(rules, ['set', 'sandbox.filesystem', 'src/*/**', 'deny']);
    assert.deepEqual(trailing.filesystem, [['src/*/**', 'deny']]);
    assert.deepEqual(trailing.filesystemSubtrees, []);
    assert.equal(isSessionRules(trailing), true);`;
  const check = spawnSync(process.execPath, ["--input-type=module", "-e", script], { encoding: "utf8" });
  assert.equal(check.status, 0, check.stderr);
});

const aliasPolicy = { defaultGroup: "globalEntry", groups: { globalEntry: { tools: { bash: "ask", grep: "pass", find: "pass" },
  sandbox: { filesystem: { "./**": "allow", "./private": "deny" } } } } };

test("foreign canonical Bash and grep bypass on allow and require relevant layers off on pass/ask/tool-yolo", async () => {
  const bash = { command: "printf fixture" };
  const search = { pattern: "fixture" };
  const { call, command, executeApproved } = setup(aliasPolicy, "rpc", true, {
    hasUI: false, foreignTools: [{ name: "bash", execute: () => "foreign fixture" }, { name: "grep" }],
  });
  await command("set tool bash allow");
  await command("set tool grep allow");
  assert.equal(await executeApproved("bash", bash), "foreign fixture");
  assert.equal(await call("grep", search), undefined);
  await command("set tool yolo");
  await command("set sandbox.filesystem yolo");
  assert.match((await call("bash", bash)).reason, /Cannot use canonical bash/);
  assert.equal(await call("grep", search), undefined);
  await command("set sandbox.network yolo");
  assert.equal(await executeApproved("bash", bash), "foreign fixture");
  await command("set sandbox.filesystem enforce");
  assert.match((await call("grep", search)).reason, /Cannot use canonical grep/);
  assert.match((await call("bash", bash)).reason, /Cannot use canonical bash/);
});

const powerShellAliasHost = process.platform === "darwin" || process.platform === "linux";
const powerShellInput = { command: "[int]$n = 20; Write-Output ($n + 22)" };

function installPowerShellFixture(t) {
  const bin = join(dirname(dirs.project), "Power Shell's bin");
  mkdirSync(bin);
  const executable = join(bin, "pwsh");
  writeFileSync(executable, '#!/bin/sh\nprintf "launched\\n" >> "$0.calls"\n', { mode: 0o755 });
  const previous = process.env.PATH;
  process.env.PATH = [bin, previous].filter(Boolean).join(":");
  t.after(() => {
    if (previous === undefined) delete process.env.PATH;
    else process.env.PATH = previous;
  });
  return executable;
}

test("canonical powershell requires both sandbox layers off before ordinary policy and leases apply", async () => {
  let executions = 0;
  const fixture = setup(reviewPolicy, "rpc", true, { activeTools: ["powershell"],
    foreignTools: [{ name: "powershell", execute: () => ++executions }] });
  const { call, command, dialogs, executeApproved, notifications } = fixture;
  await command("set tool powershell default.sandbox");
  assert.match((await call("powershell", powerShellInput)).reason, /Cannot use canonical powershell/);
  await command("set tool powershell deny");
  assert.match((await call("powershell", powerShellInput)).reason, /Permission policy denied/);
  await command("set tool powershell allow");
  assert.equal(await executeApproved("powershell", powerShellInput), 1);
  executions = 0;
  await command("set tool powershell deny");
  await command("set tool yolo");
  assert.match((await call("powershell", powerShellInput)).reason, /Cannot use canonical powershell/);
  await command("set sandbox.network yolo");
  assert.match((await call("powershell", powerShellInput)).reason, /Cannot use canonical powershell/);
  await command("set sandbox.network enforce");
  await command("set sandbox.filesystem yolo");
  assert.match((await call("powershell", powerShellInput)).reason, /Cannot use canonical powershell/);
  assert.deepEqual(dialogs, []);
  assert.equal(executions, 0);

  await command("set sandbox.network yolo");
  await command("set tool enforce");
  assert.match((await call("powershell", powerShellInput)).reason, /policy denied/);
  await command("set tool powershell allow");
  assert.equal(await executeApproved("powershell", powerShellInput), 1);
  const event = { toolName: "powershell", toolCallId: "pending-powershell" };
  assert.equal(await call(event.toolName, powerShellInput, event), undefined);
  await command("set sandbox.network enforce");
  assert.match(notifications.at(-1)[0], /pending or their completion is unknown/);
  await fixture.emit("tool_execution_end", event);
  await command("set sandbox.network enforce");
  await command("set tool powershell default.sandbox");
  assert.match((await call("powershell", powerShellInput)).reason, /Cannot use canonical powershell/);
});

test("sandbox_powershell uses stock arguments, checks alias ownership, and does not outlive automatic selection", { skip: !powerShellAliasHost }, async (t) => {
  installPowerShellFixture(t);
  const { call, execute, foreign, pi, tools, emit } = setup(reviewPolicy, "rpc", true, {
    activeTools: ["powershell"], foreignTools: [{ name: "powershell" }],
  });
  const alias = "sandbox_powershell";
  const stock = tools.get(alias);
  assert.ok(pi.getActiveTools().includes(alias));
  assertFilesystemAccessSchema(stock.parameters, createPowerShellToolDefinition(dirs.project).parameters);
  assert.equal(stock.promptGuidelines, undefined);
  assert.match((await call("powershell", powerShellInput)).reason, /Use sandbox_powershell/);
  await assert.rejects(execute(alias, powerShellInput), /No current confined sandbox_powershell approval/);
  pi.setActiveTools([alias]);
  assert.deepEqual(stock.prepareLoadout({ declared: [stock] }), { hiddenDeclarations: [alias] });
  assert.match((await call(alias, powerShellInput)).reason, /not available/);
  emit("turn_end");
  assert.ok(!pi.getActiveTools().includes(alias));
  pi.setActiveTools(["powershell"]);
  emit("turn_end");
  foreign.set(alias, { name: alias, parameters: {}, execute: () => assert.fail("Foreign alias executed") });
  assert.match((await call(alias, powerShellInput)).reason, /not available/);
  assert.doesNotMatch((await call("powershell", powerShellInput)).reason, /Use sandbox_powershell/);
});

test("sandbox_powershell shares exact command approval and fails closed when pwsh disappears", { skip: !powerShellAliasHost }, async (t) => {
  const executable = installPowerShellFixture(t);
  const { call, dialogs, execute, command } = setup(reviewPolicy, "rpc", true, { activeTools: ["powershell"] });
  const alias = "sandbox_powershell";
  const id = "approved-powershell";
  const pending = call(alias, powerShellInput, { toolCallId: id });
  await setImmediate();
  assert.match(dialogs[0].title, /powershell/i);
  dialogs[0].resolve(sessionChoice);
  assert.equal(await pending, undefined);
  assert.equal(await call(alias, { ...powerShellInput, timeout: 30 }), undefined);
  const different = call(alias, { command: `${powerShellInput.command}\n` });
  await setImmediate();
  assert.equal(dialogs.length, 2);
  dialogs[1].resolve("Deny");
  assert.match((await different).reason, /Permission not granted/);
  rmSync(executable);
  // Use a path with no executable to prevent falling through to a real installation.
  process.env.PATH = dirname(executable);
  await assert.rejects(execute(alias, powerShellInput, undefined, id), /No supported PowerShell executable found/);
  assert.ok(!existsSync(`${executable}.calls`));
  await command("set sandbox yolo");
  assert.match((await call(alias, powerShellInput)).reason, /not available because sandbox enforcement is disabled for powershell/);
});

test("sandbox_powershell validates stock timeouts before trying to launch pwsh", { skip: !powerShellAliasHost }, async (t) => {
  const executable = installPowerShellFixture(t);
  const { call, execute, executeApproved } = setup({ defaultGroup: "entry", groups: { entry: { tools: { powershell: "allow" } } } },
    "rpc", true, { activeTools: ["powershell"] });
  for (const timeout of [0, -1, NaN, Infinity, -Infinity]) {
    await assert.rejects(executeApproved("sandbox_powershell", { ...powerShellInput, timeout }),
      /Invalid timeout: must be a finite number of seconds/);
  }
  await assert.rejects(executeApproved("sandbox_powershell", { ...powerShellInput, timeout: 2147483.648 }),
    /Invalid timeout: maximum is 2147483\.647 seconds/);
  assert.ok(!existsSync(`${executable}.calls`));
  const valid = [undefined, 0.125, 2147483.647].map((timeout) => ({ input: { ...powerShellInput, timeout }, toolCallId: randomUUID() }));
  for (const { input, toolCallId } of valid) assert.equal(await call("sandbox_powershell", input, { toolCallId }), undefined);
  rmSync(executable);
  process.env.PATH = dirname(executable);
  for (const { input, toolCallId } of valid) {
    await assert.rejects(execute("sandbox_powershell", input, undefined, toolCallId), /No supported PowerShell executable found/);
  }
});

test("guarded PowerShell and its alias never launch without a required sandbox backend", { skip: !powerShellAliasHost }, async (t) => {
  const executable = installPowerShellFixture(t);
  if (hasSandboxDependencies()) return t.skip("host sandbox backend prerequisites are available");
  mkdirSync(dirs.project);
  const { executeApproved } = setup({ defaultGroup: "entry", groups: { entry: { tools: { powershell: "allow" } } } },
    "rpc", true, { activeTools: ["powershell"] });
  for (const name of ["powershell", "sandbox_powershell"]) {
    await assert.rejects(executeApproved(name, powerShellInput), /OS sandbox unavailable/);
    assert.ok(!existsSync(`${executable}.calls`));
  }
});

function configurePowerShellScratch(t, cwd) {
  // Keep PowerShell's startup directories in the writable fixture workspace.
  for (const kind of ["CACHE", "CONFIG", "DATA", "STATE"]) {
    const name = `XDG_${kind}_HOME`;
    const previous = process.env[name];
    const directory = join(cwd, `powershell-${kind.toLowerCase()}`);
    mkdirSync(directory);
    process.env[name] = directory;
    t.after(() => {
      if (previous === undefined) delete process.env[name];
      else process.env[name] = previous;
    });
  }
}

for (const network of [true, false]) {
  test(`sandbox shell reports Linux advisory writes only on command failure (network=${network})`, {
    skip: process.platform !== "linux", timeout: 20_000,
  }, async (t) => {
    const supported = sandboxRuntime.supportsInvocationFilesystemDiagnostics === true;
    const required = process.env.PI_PERMISSION_GROUPS_REQUIRE_LINUX_DIAGNOSTICS === "1";
    const pwsh = findSandboxPowerShell();
    if (required) {
      assert.ok(supported, "Release validation requires Linux invocation filesystem diagnostics from the runtime candidate");
      assert.ok(pwsh, "Release validation requires a real PowerShell executable");
    } else if (!supported) return t.skip("runtime does not advertise invocation filesystem diagnostics");
    if (!hasLiveSandbox(t)) return;
    const { workspace, command, executeApproved, dialogs } = setup({ defaultGroup: "entry", groups: {
      entry: { tools: { bash: "pass", powershell: "pass" }, sandbox: { filesystem: {} } },
    } }, "rpc", true, { activeTools: ["bash", "powershell"] });
    mkdirSync(workspace, { recursive: true });
    const readOnly = join(dirname(workspace), "read-only");
    mkdirSync(readOnly, { recursive: true });
    const cases = [["sandbox_bash", "bash-blocked.txt", {
      command: `( : > ${JSON.stringify(join(readOnly, "bash-blocked.txt"))} ) 2>/dev/null && exit 47; printf fixture; exit 9`,
    }, 9]];
    if (pwsh) {
      configurePowerShellScratch(t, workspace);
      // Disable optional CLR diagnostic endpoints, not filesystem instrumentation.
      const diagnostics = process.env.DOTNET_EnableDiagnostics;
      process.env.DOTNET_EnableDiagnostics = "0";
      t.after(() => {
        if (diagnostics === undefined) delete process.env.DOTNET_EnableDiagnostics;
        else process.env.DOTNET_EnableDiagnostics = diagnostics;
      });
      cases.push(["sandbox_powershell", "pwsh-blocked.txt", { command: `
        $target = ${JSON.stringify(join(readOnly, "pwsh-blocked.txt"))}
        try { [IO.File]::WriteAllText($target, 'fixture') } catch { Write-Output 'fixture'; exit 0 }
        exit 47
      ` }, 0]);
    } else t.diagnostic("pwsh not installed; only Bash is tested");
    if (!network) await command("set sandbox.network yolo");
    for (const [tool, name, input, exitCode] of cases) {
      const path = join(readOnly, name);
      const result = await executeApproved(tool, input);
      assert.equal(result.structuredContent.exit_code, exitCode, JSON.stringify(result));
      assert.equal(Boolean(result.isError), exitCode !== 0);
      assert.equal(result.structuredContent.output.trim(), "fixture");
      assert.equal(typeof result.structuredContent.wall_time_seconds, "number");
      assert.equal(result.content.length, exitCode ? 2 : 1);
      assert.doesNotMatch(result.content[0].text, /blocked\.txt|Sandbox executor failed/);
      if (exitCode) {
        assert.ok(result.content[1].text.includes(`Sandbox possible blocked write access. Path hint: ${JSON.stringify(path)}`));
        assert.match(result.content[1].text, /explicitly retry sandbox_bash with sandboxAccess/);
      }
      assert.equal(existsSync(path), false);

      // The runtime's advisory capability remains intact, but is not a stock shell result field.
      const toolName = tool === "sandbox_bash" ? "bash" : "powershell";
      const rules = loadPolicy(workspace).sandbox(toolName, input, emptySessionRules());
      let report;
      const operations = sandboxedBash(rules, [], async () => false, t.signal, toolName === "bash" ? undefined : "/bin/sh", process.platform, {
        filesystem: true, network, onSandboxDiagnostics(value) { report = value; },
      });
      const command = toolName === "bash" ? input.command : sandboxPowerShellCommand(pwsh, input.command);
      assert.equal((await operations.exec(command, workspace, { onData() {} })).exitCode, exitCode);
      assert.ok((await report)?.diagnostics.some((entry) => entry.resource === "filesystem" && entry.path === path && entry.access === "write" && entry.quality === "possible-blocked-write"));
      assert.equal(existsSync(path), false);
      assert.deepEqual(dialogs, []);
    }
    const next = await executeApproved("sandbox_bash", { command: "printf clean" });
    assert.equal(next.structuredContent.exit_code, 0);
    assert.doesNotMatch(next.content.map(({ text }) => text).join("\n"), /blocked\.txt/);
  });
}

test("sandbox_powershell runs a typed PowerShell command under the live OS sandbox", { skip: !powerShellAliasHost, timeout: 10_000 }, async (t) => {
  if (!findSandboxPowerShell()) return t.skip("pwsh not installed");
  if (!hasLiveSandbox(t)) return;
  mkdirSync(dirs.project);
  configurePowerShellScratch(t, dirs.project);
  const { executeApproved } = setup({ defaultGroup: "entry", groups: { entry: { tools: { powershell: "allow" } } } },
    "rpc", true, { activeTools: ["powershell"] });
  const result = await executeApproved("sandbox_powershell", powerShellInput);
  const { exit_code: exitCode, output } = result.structuredContent ?? {};
  if (exitCode !== 0) {
    const evidence = typeof output === "string" ? output : result.content.find(({ type }) => type === "text")?.text;
    for (const line of (evidence ?? "").slice(0, 2000).split("\n")) {
      t.diagnostic(`Confined PowerShell: ${JSON.stringify(line.slice(0, 220))}`);
    }
  }
  assert.equal(exitCode, 0);
  assert.equal(output.trim(), "42");
});

test("Pi SDK honors explicit sandbox_powershell selection without activating a disabled loadout", { skip: !powerShellAliasHost }, async (t) => {
  installPowerShellFixture(t);
  mkdirSync(dirs.project);
  const permissionPath = fileURLToPath(new URL("../extensions/permission.ts", import.meta.url));
  for (const [options, expected] of [[{}, false], [{ tools: ["read", "sandbox_powershell"] }, true],
    [{ noTools: "all" }, false], [{ tools: ["read"] }, false], [{ excludeTools: ["sandbox_powershell"] }, false]]) {
    const resourceLoader = new DefaultResourceLoader({ cwd: dirs.project, agentDir: dirs.agent, noExtensions: true,
      additionalExtensionPaths: [permissionPath] });
    await resourceLoader.reload();
    assert.deepEqual(resourceLoader.getExtensions().errors, []);
    const { session } = await createAgentSession({ ...options, cwd: dirs.project, agentDir: dirs.agent, resourceLoader,
      sessionManager: SessionManager.inMemory() });
    try {
      await session.bindExtensions({ mode: "rpc", onError: (error) => assert.fail(String(error)) });
      const runner = session.extensionRunner;
      await runner.emitBeforeAgentStart({ messageType: "user", prompt: "Harmless PowerShell fixture" }, runner.createCommandContext().getSystemPromptOptions());
      assert.equal(session.getActiveToolNames().includes("sandbox_powershell"), expected, JSON.stringify(options));
      assert.ok(!session.getActiveToolNames().includes("powershell"));
      if (expected) {
        assert.match(session.systemPrompt, /sandbox_powershell: Execute PowerShell commands/);
        assertFilesystemAccessSchema(session.getToolDefinition("sandbox_powershell").parameters, createPowerShellToolDefinition(dirs.project).parameters);
      }
    } finally {
      await session.extensionRunner.emit({ type: "session_shutdown" });
      session.dispose();
    }
  }
});

test("Pi SDK reload preserves automatic versus explicit sandbox_powershell selection", { skip: !powerShellAliasHost }, async (t) => {
  installPowerShellFixture(t);
  mkdirSync(dirs.project);
  const permissionPath = fileURLToPath(new URL("../extensions/permission.ts", import.meta.url));
  const alias = "sandbox_powershell";
  for (const selection of ["automatic", "explicit", "excluded"]) {
    const resourceLoader = new DefaultResourceLoader({ cwd: dirs.project, agentDir: dirs.agent, noExtensions: true,
      additionalExtensionPaths: [permissionPath] });
    await resourceLoader.reload();
    const options = {
      automatic: {},
      explicit: { tools: ["read", alias] },
      excluded: { excludeTools: [alias] },
    }[selection];
    const { session } = await createAgentSession({ ...options, cwd: dirs.project,
      agentDir: dirs.agent, resourceLoader, sessionManager: SessionManager.inMemory() });
    const prepare = () => {
      const runner = session.extensionRunner;
      return runner.emitBeforeAgentStart({ messageType: "user", prompt: "Harmless PowerShell fixture" }, runner.createCommandContext().getSystemPromptOptions());
    };
    try {
      await session.bindExtensions({ mode: "rpc", onError: (error) => assert.fail(String(error)) });
      if (selection !== "explicit") session.setActiveToolsByName(["read", "powershell"]);
      await prepare();
      assert.equal(session.getActiveToolNames().includes(alias), selection !== "excluded", selection);
      await session.reload();
      await prepare();
      assert.equal(session.getActiveToolNames().includes(alias), selection !== "excluded", selection);
      assert.equal(session.getActiveToolNames().includes("powershell"), selection !== "explicit", selection);
      session.setActiveToolsByName(["read", alias]);
      await prepare();
      assert.equal(session.getActiveToolNames().includes(alias), selection === "explicit", selection);
      session.setActiveToolsByName(["read", alias]);
      await prepare();
      assert.equal(session.getActiveToolNames().includes(alias), selection !== "excluded", `${selection}: explicit reselection`);
    } finally {
      await session.extensionRunner.emit({ type: "session_shutdown", reason: "quit" });
      session.dispose();
    }
  }
});

test("permission changes wait for pending canonical calls and confirmed batch cancellation", async () => {
  const fixture = setup(aliasPolicy);
  await fixture.command("yolo");
  for (const [toolName, input, toolCallId] of [["bash", { command: "printf fixture" }, "queued"], ["find", { pattern: "*.txt" }, "running"]]) {
    assert.equal(await fixture.call(toolName, input, { toolCallId }), undefined);
  }
  await fixture.command("enforce");
  assert.match(fixture.notifications.at(-1)[0], /still pending/);
  assert.deepEqual(fixture.emit("session_before_switch"), { cancel: true });
  await fixture.emit("tool_execution_end", { toolName: "bash", toolCallId: "queued", isError: true });
  await fixture.command("set tool find deny");
  assert.match(fixture.notifications.at(-1)[0], /still pending/);
  await fixture.emit("tool_execution_end", { toolName: "find", toolCallId: "running", isError: false });
  await fixture.command("enforce");
  assert.equal(await fixture.call("find", { pattern: "*.txt" }), undefined);
  assert.equal(fixture.emit("session_before_switch"), undefined);
});

test("a child canonical lease survives parent reload and an intermediary disconnect", relayTestOptions, async (t) => {
  const first = setup(aliasPolicy);
  const rootId = first.startRelay(t);
  await first.command("set sandbox yolo");
  await first.command("set tool bash allow");
  const intermediate = localChild(rootId);
  const childId = intermediate.startRelay(t);
  const child = localChild(childId);
  const leafId = child.startRelay(t);
  const input = { command: "printf fixture" };
  const detail = { toolName: "bash", toolCallId: "child queued" };
  assert.equal(await child.call("bash", input, { toolCallId: detail.toolCallId }), undefined);
  await first.command("set tool bash deny");
  assert.match(first.notifications.at(-1)[0], /still pending/);
  const rootReplacement = first.emit("session_before_fork");
  assert.deepEqual(rootReplacement, { cancel: true });
  intermediate.shutdown();
  child.shutdown();
  first.shutdown();
  const reloaded = setup(aliasPolicy);
  reloaded.startRelay(t, rootId);
  assert.equal(await requestSessionState(rootId, []), undefined);
  await reloaded.command("set tool bash deny");
  assert.match(reloaded.notifications.at(-1)[0], /still pending/);
  const reboundChild = localChild(childId);
  reboundChild.startRelay(t, leafId);
  await reboundChild.emit("tool_execution_end", detail);
  assert.ok(await requestSessionState(rootId, []));
  await reloaded.command("set sandbox yolo");
  await reloaded.command("set tool bash deny");
  assert.match((await reloaded.call("bash", input)).reason, /policy denied/);
});

test("canonical lease tokens recover across reload and cannot be reacquired after release", relayTestOptions, async (t) => {
  const first = setup(aliasPolicy);
  const rootId = first.startRelay(t);
  const state = await requestSessionState(rootId, []);
  const request = { type: "canonical-acquire", token: randomUUID(), version: state.version };
  const endpoint = state.canonicalAuthority;
  assert.equal(await requestCanonicalLease(endpoint, request), true);
  first.shutdown();
  const second = setup(aliasPolicy);
  second.startRelay(t, rootId);
  assert.equal(await requestCanonicalLease(endpoint, request), true);
  assert.equal(await requestCanonicalLease(endpoint, { ...request, type: "canonical-release" }), true);
  assert.equal(await requestCanonicalLease(endpoint, { ...request, type: "canonical-release" }), true);
  assert.equal(await requestCanonicalLease(endpoint, request), false);
  const current = await requestSessionState(rootId, []);
  const next = { type: "canonical-acquire", token: randomUUID(), version: current.version };
  assert.equal(await requestCanonicalLease(endpoint, { ...next, type: "canonical-release" }), true);
  assert.equal(await requestCanonicalLease(endpoint, next), false);
});

test("completed child calls retry cleanup until the stable endpoint acknowledges", { ...relayTestOptions, timeout: 4000 }, async (t) => {
  const root = setup(aliasPolicy);
  const rootId = root.startRelay(t);
  await root.command("set sandbox yolo");
  await root.command("set tool bash allow");
  const state = await requestSessionState(rootId, []);
  const proxy = randomUUID();
  const endpoint = randomUUID();
  const events = new EventEmitter();
  let released = 0;
  let acquired = 0;
  let admittedToken;
  t.after(serveApprovals([proxy], 0, async () => undefined, async () => ({ ...state, canonicalAuthority: endpoint })));
  t.after(serveApprovals([endpoint], 0, async () => undefined, undefined, (request) => {
    if (request.type === "canonical-acquire") {
      if (++acquired === 1) { admittedToken = request.token; return undefined; }
      assert.equal(request.token, admittedToken);
      return true;
    }
    assert.equal(request.token, admittedToken);
    if (++released === 1) return false;
    events.emit("acknowledged");
    return true;
  }));
  const child = localChild(proxy);
  const detail = { toolName: "bash", toolCallId: "cleanup fixture" };
  assert.equal(await child.call("bash", { command: "printf fixture" }, { toolCallId: detail.toolCallId }), undefined);
  const acknowledgment = once(events, "acknowledged", { signal: t.signal });
  await child.emit("tool_execution_end", detail);
  child.shutdown();
  await acknowledgment;
  assert.equal(acquired, 2);
  assert.equal(released, 2);
});

test("a switch or fork closes canonical admission until session rebind", relayTestOptions, async (t) => {
  const root = setup(aliasPolicy);
  const rootId = root.startRelay(t);
  const child = localChild(rootId);
  for (const event of ["session_before_switch", "session_before_fork"]) {
    await root.command("set sandbox yolo");
    await root.command("set tool bash allow");
    const state = await requestSessionState(rootId, []);
    assert.equal(root.emit(event), undefined);
    assert.equal(await requestCanonicalLease(state.canonicalAuthority, { type: "canonical-acquire", token: randomUUID(), version: state.version }), false);
    assert.match((await child.call("bash", { command: "printf fixture" })).reason, /run \/reload/);
    assert.match((await child.call("sandbox_grep", { pattern: "fixture" })).reason, /not available/);
    root.sessionStart();
    await root.command("set sandbox yolo");
    await root.command("set tool bash allow");
    assert.equal(await child.call("bash", { command: "printf fixture" }), undefined);
  }
});

test("a child cannot admit a canonical call against a state-only parent relay", relayTestOptions, async (t) => {
  const first = setup(aliasPolicy);
  const rootId = first.startRelay(t);
  await first.command("set sandbox yolo");
  await first.command("set tool bash allow");
  const state = await requestSessionState(rootId, []);
  const stateOnly = randomUUID();
  const stop = serveApprovals([stateOnly], 0, async () => undefined,
    async () => ({ ...state, canonicalAuthority: undefined }));
  t.after(stop);
  const child = localChild(stateOnly);
  const result = await child.call("bash", { command: "printf fixture" });
  assert.match(result.reason, /Could not secure a current authorization/);
  await first.command("set tool bash deny");
  assert.equal(first.notifications.at(-1)[0], "Permission rule updated for this session: tool bash -> deny.");
  const stale = { type: "canonical-acquire", token: randomUUID(), version: state.version };
  assert.equal(await requestCanonicalLease(state.canonicalAuthority, stale), false);
  await first.command("yolo");
  assert.match(first.notifications.at(-1)[0], /YOLO mode/);
});

test("original ask with sandbox off remains an ordinary approval", async () => {
  const { call, command, nextDialog } = setup(aliasPolicy);
  await command("set sandbox yolo");
  const showing = nextDialog();
  const called = call("bash", { command: "printf fixture" });
  const dialog = await showing;
  dialog.resolve("Allow");
  assert.equal(await called, undefined);
});

test("aliases track registry availability and reject spoofed or inactive entries even in YOLO", async () => {
  const { call, command, pi, foreign, tools, emit } = setup(aliasPolicy, "rpc", true, { activeTools: ["bash"] });
  const prompt = () => {
    const event = { systemPromptOptions: { selectedTools: pi.getActiveTools(), toolGuidelines: {} } };
    emit("before_agent_start", event);
    return pi.getActiveTools().map((name) => [name, tools.get(name)?.promptGuidelines]);
  };
  const original = prompt();
  assert.deepEqual(original.map(([name]) => name), ["bash", "sandbox_bash"]);
  await command("set tool bash allow");
  await command("yolo");
  assert.deepEqual(prompt(), original);
  assert.match((await call("sandbox_bash", { command: "printf fixture" })).reason, /not available because sandbox enforcement is disabled for bash/);
  await command("enforce");
  foreign.set("find", { name: "find" });
  pi.setActiveTools([...pi.getActiveTools(), "find"]);
  assert.deepEqual(prompt().map(([name]) => name), ["bash", "sandbox_bash", "find", "sandbox_find"]);
  const sourceInfo = pi.getAllTools().find(({ name }) => name === "sandbox_bash").sourceInfo;
  foreign.set("sandbox_bash", { name: "sandbox_bash", sourceInfo, parameters: {} });
  assert.ok(!prompt().some(([name]) => name === "sandbox_bash"));
  assert.match((await call("sandbox_bash", { command: "printf fixture" })).reason, /not available because its registration is not owned by this extension/);
  foreign.delete("sandbox_bash");
  pi.setActiveTools(["sandbox_bash"]);
  assert.deepEqual(prompt(), [["sandbox_bash", undefined]]);
});

test("search aliases share the original policy, reject unsupported options, and recheck approved paths", async () => {
  mkdirSync(dirs.project, { recursive: true });
  const { call, execute, command } = setup(aliasPolicy);
  assert.match((await call("sandbox_grep", { pattern: "fixture", path: "private" })).reason, /Sandbox policy denied grep/);
  assert.match((await call("sandbox_grep", { pattern: "fixture", follow: true })).reason, /Invalid or unsupported/);
  await command("set tool find ./ deny");
  assert.match((await call("sandbox_find", { pattern: "*", path: "./" })).reason, /Permission policy denied find/);
  const root = join(dirs.project, "root");
  mkdirSync(root);
  mkdirSync(join(dirs.project, "private"));
  const input = { pattern: "fixture", path: "root" };
  const calls = ["grep", "sandbox_grep"].map((name) => ({ name, toolCallId: randomUUID() }));
  for (const { name, toolCallId } of calls) assert.equal(await call(name, input, { toolCallId }), undefined);
  rmSync(root, { recursive: true });
  symlinkSync("private", root);
  for (const { name, toolCallId } of calls) {
    await assert.rejects(() => execute(name, input, undefined, toolCallId), /Sandbox path changed/);
  }
});

const sandboxBashTaskNames = ["sandbox_wait_task", "sandbox_stop_task", "sandbox_task_input", "sandbox_list_tasks"];
const pi2BashSource = { path: pi2Bash, source: "cli", scope: "temporary", origin: "top-level" };

test("sandbox_bash keeps stock Pi behavior after a late Pi2 Bash override", { timeout: 10_000 }, async (t) => {
  process.env[scopeKey] = "/mock/pi2-scope.json";
  mkdirSync(dirs.project, { recursive: true });
  const { call, command, executeApproved, foreign, emit, tools, pi } = setup(aliasPolicy);
  const stock = tools.get("sandbox_bash");
  const original = { name: "bash", sourceInfo: pi2BashSource, execute: () => assert.fail("Alias used Pi2 Bash") };
  foreign.set("bash", original);
  emit("turn_end");
  assert.equal(tools.get("sandbox_bash"), stock);
  assertFilesystemAccessSchema(stock.parameters, createBashToolDefinition(dirs.project).parameters);
  assert.ok(sandboxBashTaskNames.every((name) => !pi.getActiveTools().includes(name) && !tools.has(name)));
  assert.equal(pi.getAllTools().find(({ name }) => name === "bash").execute, original.execute);
  await command("set tool bash globalEntry.sandbox");
  const input = { command: "printf fixture", timeout: 5 };
  const reroute = (await call("bash", input)).reason;
  assert.match(reroute, /Use sandbox_bash.*only built-in Pi Bash features and arguments, not Pi2 Bash features/);
  const schema = `Registered parameter schema for sandbox_bash: ${JSON.stringify(stock.parameters)}`;
  assert.ok(reroute.includes(schema));
  assert.doesNotMatch(reroute, /executor failed|Error code:|Failed path:/);
  const headlessReroute = (await call("bash", input, {}, { hasUI: false })).reason;
  assert.match(headlessReroute, /Use sandbox_bash.*only built-in Pi Bash features and arguments/);
  assert.match(headlessReroute, /ask requests cannot be approved without an approval UI/);
  assert.ok(headlessReroute.includes(schema));
  if (hasLiveSandbox(t, { skip: false })) {
    const result = await executeApproved("sandbox_bash", input);
    assert.equal(result.structuredContent.output, "fixture");
    assert.equal(result.structuredContent.exit_code, 0);
  }
});

test("real Pi SDK wraps selected stock originals without activating excluded tools", async (t) => {
  mkdirSync(dirs.project, { recursive: true });
  const permissionPath = fileURLToPath(new URL("../extensions/permission.ts", import.meta.url));
  const resourceLoader = new DefaultResourceLoader({ cwd: dirs.project, agentDir: dirs.agent, noExtensions: true,
    additionalExtensionPaths: [permissionPath] });
  await resourceLoader.reload();
  assert.deepEqual(resourceLoader.getExtensions().errors, []);
  const { session } = await createAgentSession({ cwd: dirs.project, agentDir: dirs.agent, resourceLoader,
    tools: ["bash", "grep", "find", "ls", "read", "edit", "write"], sessionManager: SessionManager.inMemory() });
  t.after(async () => {
    await session.extensionRunner.emit({ type: "session_shutdown" });
    session.dispose();
  });
  await session.bindExtensions({ mode: "rpc", onError: (error) => assert.fail(String(error)) });
  const runner = session.extensionRunner;
  await runner.emitBeforeAgentStart({ messageType: "user", prompt: "Harmless SDK fixture" }, runner.createCommandContext().getSystemPromptOptions());
  const selected = session.getActiveToolNames();
  for (const name of ["bash", "grep", "find", "ls", "read", "edit", "write"]) {
    assert.ok(selected.includes(name), name);
    assert.equal(session.getAllTools().find((tool) => tool.name === name).sourceInfo.path, permissionPath);
    assert.equal(session.getToolDefinition(name).parameters.properties.sandboxAccess.type, "object");
  }
  assert.ok(!selected.includes("powershell"));
});

test("real Pi SDK explicitly selects stock aliases without selecting their canonicals", async (t) => {
  mkdirSync(dirs.project);
  const permissionPath = fileURLToPath(new URL("../extensions/permission.ts", import.meta.url));
  const resourceLoader = new DefaultResourceLoader({ cwd: dirs.project, agentDir: dirs.agent, noExtensions: true,
    additionalExtensionPaths: [permissionPath] });
  await resourceLoader.reload();
  const tools = ["sandbox_bash", "sandbox_grep", "sandbox_find", "sandbox_ls"];
  const { session } = await createAgentSession({ cwd: dirs.project, agentDir: dirs.agent, resourceLoader, tools,
    sessionManager: SessionManager.inMemory() });
  t.after(async () => {
    await session.extensionRunner.emit({ type: "session_shutdown" });
    session.dispose();
  });
  await session.bindExtensions({ mode: "rpc", onError: (error) => assert.fail(String(error)) });
  const runner = session.extensionRunner;
  await runner.emitBeforeAgentStart({ messageType: "user", prompt: "Harmless SDK fixture" }, runner.createCommandContext().getSystemPromptOptions());
  assert.deepEqual(new Set(session.getActiveToolNames()), new Set(tools));
  for (const name of tools) assert.equal(session.getToolDefinition(name).parameters.properties.sandboxAccess.type, "object");
});

test("real Pi SDK exposes the stock sandbox_bash schema next to Pi2 Bash without prompt guidance", async (t) => {
  process.env[scopeKey] = "/mock/pi2-scope.json";
  mkdirSync(dirs.project, { recursive: true });
  config("global", withShippedDefaults(aliasPolicy));
  const permissionPath = fileURLToPath(new URL("../extensions/permission.ts", import.meta.url));
  const resourceLoader = new DefaultResourceLoader({ cwd: dirs.project, agentDir: dirs.agent, noExtensions: true,
    additionalExtensionPaths: [permissionPath, pi2Bash] });
  await resourceLoader.reload();
  assert.deepEqual(resourceLoader.getExtensions().errors, []);
  const { session } = await createAgentSession({ cwd: dirs.project, agentDir: dirs.agent, resourceLoader, sessionManager: SessionManager.inMemory() });
  t.after(async () => {
    await session.extensionRunner.emit({ type: "session_shutdown" });
    session.dispose();
  });
  await session.bindExtensions({ mode: "rpc", onError: (error) => assert.fail(String(error)) });
  const runner = session.extensionRunner;
  await runner.emitBeforeAgentStart({ messageType: "user", prompt: "Harmless SDK fixture" }, runner.createCommandContext().getSystemPromptOptions());
  assert.equal(session.getAllTools().find(({ name }) => name === "bash").sourceInfo.path, pi2Bash);
  assert.equal(session.getToolDefinition("bash").parameters.properties.run_in_background.type, "boolean");
  assertFilesystemAccessSchema(session.getToolDefinition("sandbox_bash").parameters, createBashToolDefinition(dirs.project).parameters);
  assert.ok(sandboxBashTaskNames.every((name) => !session.getAllTools().some((tool) => tool.name === name)));
  assert.match(session.systemPrompt, /^- sandbox_bash: Execute bash commands \(ls, grep, find, etc\.\)$/m);
  assert.equal(session.getToolDefinition("sandbox_bash").promptGuidelines, undefined);
});

test("observed late overrides keep their registrations but cannot run with sandbox enforcement", async () => {
  const { call, command, executeApproved, foreign, pi, tools, dialogs } = setup(aliasPolicy, "rpc", true, {
    activeTools: ["bash", "grep", "find", "ls", "read", "write", "edit"],
  });
  for (const [name, input, alias] of [
    ["bash", { command: "printf fixture" }, "sandbox_bash"],
    ["grep", { pattern: "fixture", path: "private" }, "sandbox_grep"],
    ["find", { pattern: "*", path: "private" }, "sandbox_find"],
    ["ls", { path: "private" }, "sandbox_ls"],
    ["read", { path: "private" }, "sandbox_read"], ["write", { path: "private", data: "foreign" }, "sandbox_write"],
    ["edit", { path: "private", changes: [] }, "sandbox_edit"],
  ]) {
    const previous = tools.get(name);
    const definition = { name, parameters: {}, execute: (_id, args) => args };
    foreign.set(name, definition);
    for (const action of ["default.sandbox", "deny", "allow"]) {
      await command(`set tool ${name} ${action}`);
      const decision = await call(name, input);
      if (action === "deny") {
        assert.match(decision.reason, /Permission policy denied/);
      } else if (action === "allow") {
        assert.equal(decision, undefined);
      } else {
        assert.match(decision.reason, new RegExp(`Cannot use canonical ${name}`));
        assert.match(decision.reason, alias ? new RegExp(`Use ${alias}\\b`) : /No sandbox alias is available/);
      }
    }
    assert.equal(tools.get(name), previous);
    assert.equal(pi.getAllTools().find((tool) => tool.name === name).execute, definition.execute);
  }
  assert.equal(dialogs.length, 0);
  assert.match((await call("sandbox_grep", { pattern: "fixture", path: "private" })).reason, /Sandbox policy denied grep/);
  await command("set sandbox yolo");
  assert.equal(await executeApproved("bash", { command: "printf fixture" }).then(({ command }) => command), "printf fixture");
  await command("set tool bash default.sandbox");
  assert.match((await call("bash", { command: "printf fixture" })).reason, /No sandbox alias is available/);
  foreign.set("bash", { name: "bash", sourceInfo: {}, execute: () => assert.fail("Unknown owner executed") });
  await command("set tool bash allow");
  assert.match((await call("bash", { command: "printf fixture" })).reason, /No effective owner/);
});

test("children get the alias schema without promising approvals from a headless root", relayTestOptions, async (t) => {
  const root = setup(aliasPolicy, "print", true, { hasUI: false });
  const rootId = root.startRelay(t);
  const upstream = localChild(rootId, { hasUI: false });
  const foreignTools = [{ name: "bash", sourceInfo: pi2BashSource }];
  const child = localChild(upstream.startRelay(t), { foreignTools });
  const input = { command: "printf fixture" };
  const blocked = await child.call("bash", input);
  assert.match(blocked.reason, /Use sandbox_bash/);
  assert.match(blocked.reason, /ask requests cannot be approved without an approval UI/);
  assert.ok(blocked.reason.includes(`Registered parameter schema for sandbox_bash: ${JSON.stringify(child.tools.get("sandbox_bash").parameters)}`));
  assert.doesNotMatch(blocked.reason, /executor failed/);
  await root.command("set tool bash default.sandbox");
  assert.equal(await child.call("sandbox_bash", input), undefined);
  assert.equal(root.dialogs.length, 0);
  const orphan = localChild("", { foreignTools });
  assert.equal((await orphan.call("bash", input)).reason, "[rejected] Live parent permission state is unavailable.");
});

test("sandbox_read, sandbox_write and sandbox_edit keep the stock schema and execute with or without canonical ownership", { timeout: 5000 }, async (t) => {
  const stock = { read: createReadToolDefinition, write: createWriteToolDefinition, edit: createEditToolDefinition };
  for (const foreign of [false, true]) {
    const foreignTools = foreign ? Object.keys(stock).map((name) => ({ name, parameters: {},
      execute: () => assert.fail("The foreign tool must not run while filesystem enforcement is active") })) : [];
    mkdirSync(dirs.project, { recursive: true });
    const { call, executeApproved, nextDialog, tools, workspace } = setup({ defaultGroup: "entry", groups: { entry: {
      tools: { read: "pass", write: { "parent/write.txt": "pass" }, edit: { "edit.txt": "pass" } }, sandbox: { filesystem: {
        "read.txt": "ask", "edit.txt": "allow", "parent": "ask", "parent/write.txt": "allow",
      } },
    } } }, "rpc", true, { foreignTools, activeTools: Object.keys(stock) });
    writeFileSync(join(workspace, "read.txt"), "read fixture");
    writeFileSync(join(workspace, "edit.txt"), "before");
    const operations = {
      read: { path: "read.txt", sandboxAccess: { filesystem: [{ path: "read.txt", kind: "read" }] } },
      write: { path: "parent/write.txt", content: "written", sandboxAccess: { filesystem: [{ path: "parent", kind: "write" }] } },
      edit: { path: "edit.txt", edits: [{ oldText: "before", newText: "after" }] },
    };
    for (const [name, input] of Object.entries(operations)) {
      const alias = `sandbox_${name}`;
      const schema = tools.get(alias).parameters;
      assertFilesystemAccessSchema(schema, stock[name](workspace).parameters);
      assert.equal(tools.has(name), !foreign);
      if (foreign) {
        const blocked = await call(name, input);
        assert.match(blocked.reason, new RegExp(`Use ${alias} instead`));
        assert.ok(blocked.reason.includes(`Registered parameter schema for ${alias}: ${JSON.stringify(schema)}`));
        assert.doesNotMatch(blocked.reason, /explicitly retry|No sandbox alias|built-in Pi Bash/);
      }
      const shown = input.sandboxAccess && nextDialog(t.signal);
      const execution = executeApproved(alias, input);
      if (shown) {
        const dialog = await Promise.race([shown, execution.then(() => assert.fail("approval dialog was not shown"))]);
        dialog.resolve(exactSession(dialog));
      }
      const result = await execution;
      if (name === "read") {
        assert.match(result.content[0].text, /read fixture/);
        assert.match((await executeApproved(alias, input)).content[0].text, /read fixture/);
      } else assert.equal(readFileSync(join(workspace, input.path), "utf8"), name === "write" ? "written" : "after");
    }
    rmSync(join(workspace, "parent"), { recursive: true });
  }
});

test("Pi2 search never substitutes stock aliases for an unverified CLI owner", async () => {
  process.env[scopeKey] = "/mock/pi2-scope.json";
  const { workspace, call, command, executeApproved, foreign, emit, pi } = setup(aliasPolicy);
  mkdirSync(workspace);
  const sourceInfo = { path: join(workspace, "extensions/search-tools.ts"), source: "cli", scope: "temporary", origin: "top-level" };
  for (const name of ["grep", "find"]) {
    assert.ok(pi.getActiveTools().includes(`sandbox_${name}`));
    foreign.set(name, { name, sourceInfo, execute: () => `Pi2 ${name}` });
  }
  emit("turn_end");
  const input = { pattern: "fixture" };
  for (const name of ["grep", "find"]) {
    const alias = `sandbox_${name}`;
    assert.ok(!pi.getActiveTools().includes(alias));
    const canonical = await call(name, input);
    assert.match(canonical.reason, /Cannot use canonical/);
    assert.doesNotMatch(canonical.reason, new RegExp(`Use ${alias}`));
    assert.match((await call(alias, input)).reason, /Pi2 search companion could not be verified/);
  }
  await command("set sandbox.filesystem yolo");
  for (const name of ["grep", "find"]) {
    await command(`set tool ${name} deny`);
    assert.match((await call(name, input)).reason, /Permission policy denied/);
    await command(`set tool ${name} allow`);
    assert.equal(await executeApproved(name, input), `Pi2 ${name}`);
  }
});

test("sandbox_grep and sandbox_find withhold native replacements for a lost Pi2 source outside RPC", async () => {
  const { workspace, call, foreign, emit, pi, tools } = setup(aliasPolicy, "tui");
  mkdirSync(workspace);
  const path = join(dirname(workspace), "pi2-search-copy.ts");
  writeFileSync(path, readFileSync(pi2Search));
  const names = ["grep", "find"];
  const stock = names.map((name) => tools.get(`sandbox_${name}`));
  const sourceInfo = { path, source: "cli", scope: "temporary", origin: "top-level" };
  for (const name of names) foreign.set(name, { name, sourceInfo, parameters: pi2GrepFixtureParameters });
  emit("turn_end");
  const companion = names.map((name) => tools.get(`sandbox_${name}`));
  companion.forEach((definition, i) => assert.notEqual(definition, stock[i]));
  unlinkSync(path);
  emit("turn_end");
  for (const [i, name] of names.entries()) {
    const alias = `sandbox_${name}`;
    assert.ok(!pi.getActiveTools().includes(alias));
    assert.equal(tools.get(alias), companion[i]);
    assert.match((await call(alias, { pattern: "fixture" })).reason, /Pi2 search companion could not be verified/);
    assert.doesNotMatch((await call(name, { pattern: "fixture" })).reason, new RegExp(`Use ${alias}`));
  }
  // A different, unrelated CLI tool inside the workspace must not inherit the Pi2 classification.
  foreign.set("grep", { name: "grep", sourceInfo: { ...sourceInfo, path: join(workspace, "extensions/search-tools.ts") } });
  emit("turn_end");
  assert.ok(pi.getActiveTools().includes("sandbox_grep"));
  assert.deepEqual(tools.get("sandbox_grep").parameters, stock[0].parameters);
  assert.equal(await call("sandbox_grep", { pattern: "fixture" }), undefined);
});

test("companion search tools registered after startup are discovered lazily without config", async () => {
  const { workspace, call, foreign, emit, pi, tools } = setup(aliasPolicy, "tui");
  mkdirSync(workspace);
  const lateSearch = join(dirname(workspace), "late-search-tools.ts");
  writeFileSync(lateSearch, readFileSync(pi2Search));
  const lateFff = join(dirname(workspace), "late-fff-index.ts");
  writeFileSync(lateFff, "export default () => {};");
  const stockGrep = tools.get("sandbox_grep");
  assert.ok(!tools.has("sandbox_fffind"));
  foreign.set("grep", {
    name: "grep",
    description: "Late companion grep",
    parameters: pi2GrepFixtureParameters,
    sourceInfo: { path: lateSearch, source: "cli", scope: "user", origin: "top-level" },
  });
  foreign.set("fffind", {
    name: "fffind",
    description: "Late companion fffind",
    parameters: { type: "object", properties: { query: { type: "string" } } },
    sourceInfo: { path: lateFff, source: "cli", scope: "user", origin: "top-level" },
  });
  pi.setActiveTools([...pi.getActiveTools(), "fffind"]);
  emit("before_agent_start");
  assert.notEqual(tools.get("sandbox_grep"), stockGrep);
  assertFilesystemAccessSchema(tools.get("sandbox_grep").parameters, pi2GrepFixtureParameters);
  assert.ok(tools.has("sandbox_fffind"));
  assert.ok(pi.getActiveTools().includes("sandbox_fffind"));
  // Tampering with the lazily pinned file revokes trust.
  writeFileSync(lateFff, "export default () => { /* tampered */ };");
  emit("turn_end");
  assert.ok(!pi.getActiveTools().includes("sandbox_fffind"));
  assert.match((await call("sandbox_fffind", { query: "test" })).reason, /FFF search companion could not be verified/);
});

test("sandbox_grep tracks a late effective trusted Pi2 owner without importing it in the parent", async (t) => {
  process.env[scopeKey] = "/mock/pi2-scope.json";
  mkdirSync(dirs.project, { recursive: true });
  const path = pi2Search;
  const { call, execute, foreign, emit, tools } = setup(aliasPolicy);
  const stock = tools.get("sandbox_grep");
  const input = { pattern: "fixture" };
  const stockCall = randomUUID();
  assert.equal(await call("sandbox_grep", input, { toolCallId: stockCall }), undefined);
  const parameters = pi2GrepFixtureParameters;
  foreign.set("grep", { name: "grep", description: "Harmless confined fixture", parameters,
    sourceInfo: { path, source: "cli", scope: "temporary", origin: "top-level" } });
  emit("turn_end");
  const companion = tools.get("sandbox_grep");
  assertFilesystemAccessSchema(companion.parameters, parameters);
  assert.match(companion.description, /filenames and counts may still be visible/);
  const canonical = await call("grep", input);
  assert.match(canonical.reason, /Cannot use canonical grep/);
  if (["darwin", "linux"].includes(process.platform)) assert.match(canonical.reason, /Use sandbox_grep/);
  emit("turn_end");
  assert.equal(tools.get("sandbox_grep"), companion, "unchanged source schema must not re-register the wrapped alias");
  await assert.rejects(() => stock.execute(stockCall, input, undefined, undefined, { cwd: dirs.project }), /No current confined/);
  const callId = randomUUID();
  const approval = await call("sandbox_grep", { ...input, output: "files" }, { toolCallId: callId });
  if (!["darwin", "linux"].includes(process.platform)) assert.match(approval.reason, /cannot guarantee denied-content confinement/);
  else {
    assert.equal(approval, undefined);
    if (process.platform === "darwin" && Reflect.get(sandboxRuntime, "supportsMacOSExactFilesystem") !== true) {
      await assert.rejects(() => execute("sandbox_grep", { ...input, output: "files" }, undefined, callId), /exact filesystem snapshot/);
    } else if (hasLiveSandbox(t, { skip: false })) {
      const result = await execute("sandbox_grep", { ...input, output: "files" }, undefined, callId);
      assert.deepEqual(result.content, [{ type: "text", text: "worker fixture" }]);
    }
  }
  const changedParameters = { ...parameters, properties: { ...parameters.properties, context: { type: "number" } } };
  foreign.set("grep", { ...foreign.get("grep"), parameters: changedParameters });
  emit("turn_end");
  const changed = tools.get("sandbox_grep");
  assert.notEqual(changed, companion);
  assertFilesystemAccessSchema(changed.parameters, changedParameters);
  emit("turn_end");
  assert.equal(tools.get("sandbox_grep"), changed);
  foreign.delete("grep");
  emit("turn_end");
  assert.deepEqual(tools.get("sandbox_grep").parameters, stock.parameters);
});

test("verified Pi2 find alias keeps the companion schema and never falls back to stock", async () => {
  process.env[scopeKey] = "/mock/pi2-scope.json";
  mkdirSync(dirs.project);
  const sourceInfo = { path: pi2Search, source: "cli", scope: "temporary", origin: "top-level" };
  const foreignTools = [{ name: "find", description: "Pi2 fixture", sourceInfo, parameters: pi2GrepFixtureParameters }];
  const { call, executeApproved, tools } = setup({ defaultGroup: "entry", groups: { entry: {
    tools: { find: "pass" }, sandbox: { filesystem: { "/": "deny" } },
  } } }, "rpc", true, { foreignTools });
  const alias = "sandbox_find";
  assertFilesystemAccessSchema(tools.get(alias).parameters, pi2GrepFixtureParameters);
  const input = { pattern: "fixture", output: "files", path: "." };
  const canonical = await call("find", input);
  assert.doesNotMatch(canonical.reason, /executor failed|Error code:|Failed path:/);
  if (["darwin", "linux"].includes(process.platform)) {
    assert.ok(canonical.reason.includes(`Registered parameter schema for ${alias}: ${JSON.stringify(tools.get(alias).parameters)}`));
    await assert.rejects(executeApproved(alias, input), ({ message }) => {
      assert.match(message, /Overlapping exact macOS filesystem rules are not representable|Confined search worker stopped before returning a result|OS sandbox unavailable:|exact filesystem snapshot/);
      assertRetryContract(message, alias, tools.get(alias).parameters);
      return true;
    });
  } else {
    const blocked = await call(alias, input);
    assert.match(blocked.reason, /cannot guarantee denied-content confinement/);
    assertRetryContract(blocked.reason, alias, tools.get(alias).parameters);
  }
});

test("FFF indexing and explicit workspace approvals have distinct validated session keys", () => {
  const { workspace } = setup();
  const policy = loadPolicy(workspace, false);
  const rules = policy.sandbox("ffgrep", {});
  const scope = { kind: "filesystem", tool: "sandbox_ffgrep", path: ".", selection: rules.selection, policy: policy.grantPolicy };
  const explicit = { ...scope, fffAccess: "explicit" };
  const index = { ...scope, fffAccess: "index" };
  const key = (scope) => filesystemGrantKey(scope, workspace, "read", [workspace], true);
  const approvedExplicit = new Set([key(explicit)]);
  assert.equal(approvedExplicit.has(key({ ...explicit })), true);
  assert.equal(approvedExplicit.has(key(index)), false);
  assert.notEqual(key(scope), key(index));
  assert.notEqual(key(scope), key(explicit));
  const state = { version: "fixture", epoch: "fixture", enforcement: { tool: true, filesystem: true, network: true }, rules: emptySessionRules(workspace) };
  for (const scope of [explicit, index]) {
    assert.equal(isApprovalScope(scope), true);
    assert.equal(isSessionState({ ...state, grants: [{ kind: "filesystem", key: key(scope) }] }), true);
  }
  const invalid = { ...scope, fffAccess: "indeterminate" };
  assert.equal(isApprovalScope(invalid), false);
  assert.equal(isSessionState({ ...state, grants: [{ kind: "filesystem", key: key(invalid) }] }), false);
});

test("confined FFF keeps query policy independent of exact read declarations and approves them before execution", () => {
  const directory = join(dirs.agent, "npm", "node_modules", "@ff-labs", "pi-fff");
  const entry = join(directory, "src", "index.ts");
  mkdirSync(dirname(entry), { recursive: true });
  mkdirSync(dirs.project);
  writeFileSync(entry, `import { readFileSync } from 'node:fs';
    export default (pi) => {
      for (const name of ['fffind', 'ffgrep', 'fff-multi-grep']) pi.registerTool({
        name, label: name, description: 'Confined test reader',
        parameters: { type: 'object', properties: { path: { type: 'string' }, cursor: { type: 'string' } } },
        async execute() {
          const read = (path) => { try { return readFileSync(path, 'utf8'); } catch { return 'blocked'; } };
          return { content: [{ type: 'text', text: read('review/note.txt') + '/' + read('.env') + '/' + read('review.txt') + ' [cursor="fff_c1"]' }] };
        },
      });
    };`);
  writeFileSync(join(directory, "package.json"), JSON.stringify({ name: "@ff-labs/pi-fff", pi: { extensions: ["./src/index.ts"] } }));
  mkdirSync(join(dirs.project, "review"));
  writeFileSync(join(dirs.project, "review", "note.txt"), "fixture");
  writeFileSync(join(dirs.project, "review.txt"), "file ask fixture");
  writeFileSync(join(dirs.project, "ordinary.txt"), "already authorized fixture");
  writeFileSync(join(dirs.project, ".env"), "denied fixture");
  const policy = {
    defaultGroup: "entry",
    groups: {
      entry: {
        tool: {
          fffind: "allow",
          ffgrep: { "restricted-query": "deny", "**": "entry.sandbox" },
          "fff-multi-grep": "entry.sandbox",
          sandbox_fffind: "deny",
          sandbox_ffgrep: "allow",
          "sandbox_fff-multi-grep": "deny",
        },
        sandbox: { filesystem: { "": "default.sandbox", "/**": "allowRead", "./review.txt": "ask", "./review": "ask" } },
      },
    },
  };
  config("global", policy);
  const permissionUrl = new URL("../extensions/permission.ts", import.meta.url);
  // Search installation trust is pinned on first use. Use a fresh process and
  // run the worker assertions only when the host supports live confinement.
  const script = `import assert from 'node:assert/strict';
    import { fileURLToPath } from 'node:url';
    import { randomUUID } from 'node:crypto';
    import { unlinkSync, writeFileSync } from 'node:fs';
    import permission from ${JSON.stringify(permissionUrl.href)};
    import * as runtime from '@brglng/sandbox-runtime';
    import { checkLiveSandboxBackend } from ${JSON.stringify(new URL("./live-sandbox.mjs", import.meta.url).href)};
    const handlers = new Map();
    const names = ['fffind', 'ffgrep', 'fff-multi-grep'];
    const parameters = { type: 'object', properties: {} };
    const tools = new Map(names.map(name => [name, { name, description: name, parameters,
      sourceInfo: { path: ${JSON.stringify(entry)}, source: 'npm:@ff-labs/pi-fff', scope: 'user', origin: 'package' } }]));
    let active = names;
    permission({ on: (name, handler) => handlers.set(name, handler), registerCommand() {}, registerToolRenderer() {},
      registerTool: def => tools.set(def.name, { ...def, sourceInfo: { path: fileURLToPath(${JSON.stringify(permissionUrl.href)}) } }),
      getAllTools: () => [...tools.values()], getActiveTools: () => active, setActiveTools: names => { active = names; },
    });
    let prompts = 0;
    const ctx = { cwd: ${JSON.stringify(dirs.project)}, hasUI: true, mode: 'rpc',
      ui: { select() { prompts++; return undefined; } } };
    const call = async (name, path, kind = 'read', filter = 'docs', execute = false, beforeExecute) => {
      const toolName = 'sandbox_' + name;
      const toolCallId = randomUUID();
      const input = { ...(name === 'fff-multi-grep' ? {} : { path: filter }),
        ...(path === undefined ? {} : { sandboxAccess: { filesystem: [{ path, kind }] } }) };
      const decision = await handlers.get('tool_call')({ toolName, toolCallId, input }, ctx);
      if (decision || !execute) return decision;
      beforeExecute?.();
      return tools.get(toolName).execute(toolCallId, input, undefined, undefined, ctx);
    };
    handlers.get('session_start')({ reason: 'startup' }, ctx);
    handlers.get('before_agent_start')();
    const checkOriginals = async (supported) => {
      for (const toolName of names) {
        assert.ok(tools.has('sandbox_' + toolName));
        const input = { path: 'docs' };
        const toolCallId = randomUUID();
        const blocked = await handlers.get('tool_call')({ toolName, toolCallId, input }, ctx);
        if (toolName === 'fffind') {
          assert.equal(blocked, undefined);
          continue;
        }
        assert.match(blocked.reason, new RegExp('Cannot use canonical ' + toolName));
        if (supported) assert.match(blocked.reason, new RegExp('Use sandbox_' + toolName));
        else {
          assert.ok(blocked.reason.endsWith('No supported confined route is available on this backend.'));
          assert.doesNotMatch(blocked.reason, /sandbox_/);
        }
      }
    };
    await checkOriginals(['darwin', 'linux'].includes(process.platform));
    assert.match((await call('ffgrep', 'review.txt', 'read', 'restricted-query')).reason, /Permission policy denied ffgrep/);
    for (const name of names) {
      const scope = tools.get('sandbox_' + name).parameters.properties.sandboxAccess.properties.filesystem;
      assert.deepEqual(scope.items.required, ['path', 'kind']);
      if (!['darwin', 'linux'].includes(process.platform)) {
        assert.match((await call(name, 'review.txt')).reason, /cannot guarantee denied-content confinement/);
        continue;
      }
      assert.equal(await call(name), undefined);
      assert.match((await call(name, 'review.txt', 'write')).reason, /only read requests/);
      assert.match((await call(name, '.env')).reason, /Sandbox policy denied.*\.env/);
      assert.equal(prompts, 0);
      let capable = process.platform === 'darwin' && runtime.supportsMacOSExactFilesystem === true;
      if (capable) try { checkLiveSandboxBackend(); } catch { capable = false; }
      const fileCapable = capable;
      {
        ctx.ui.select = (title) => { prompts++; assert.match(title, /review.txt/); return 'Deny'; };
        assert.match((await call(name, 'review.txt')).reason, /access not granted/);
        assert.equal(prompts, 1);
        if (fileCapable && name === 'ffgrep') {
          ctx.ui.select = (_title, options) => { prompts++; return options[0]; };
          const approved = await call(name, 'review.txt', 'read', 'docs', true);
          assert.match(approved.content[0].text, /blocked\\/blocked\\/file ask fixture/);
          const file = ${JSON.stringify(join(dirs.project, 'review.txt'))};
          await assert.rejects(call(name, 'review.txt', 'read', 'docs', true, () => unlinkSync(file)), (error) => {
            assert.match(error.message, /Cannot enforce an exact file-only FFF grant/);
            assert.match(error.message, /explicitly retry sandbox_ffgrep with/);
            assert.match(error.message, /only reads inside the workspace and restart without a cursor/);
            return true;
          });
          writeFileSync(file, 'file ask fixture');
          assert.equal(prompts, 3);
        }
        prompts = 0;
      }
      if (capable) {
        assert.equal(await call(name, 'ordinary.txt'), undefined);
        ctx.ui.select = (title, options) => { prompts++; assert.match(title, /review/); return options[0]; };
        assert.equal(await call(name, 'review'), undefined);
        // The one-call grant must not authorize another declaration.
        ctx.ui.select = (title) => { prompts++; assert.match(title, /review/); return 'Deny'; };
        assert.match((await call(name, 'review')).reason, /access not granted/);
        assert.equal(prompts, 2);
        if (name === 'ffgrep') {
          ctx.ui.select = (_title, options) => { prompts++; return options.find((opt) => opt.includes(' in this session') && !opt.includes('/*') && !opt.includes('/**')); };
          const approved = await call(name, 'review', 'read', 'docs', true);
          assert.ok(approved.content[0].text.startsWith('fixture/blocked'));
          assert.match(approved.content[0].text, /not reusable/);
          ctx.ui.select = () => assert.fail('unexpected prompt');
          const undeclared = await call(name, undefined, 'read', 'docs', true);
          assert.ok(undeclared.content[0].text.startsWith('blocked/blocked'));
          const redeclared = await call(name, 'review', 'read', 'docs', true);
          assert.ok(redeclared.content[0].text.startsWith('fixture/blocked'));
        }
      } else {
        ctx.ui.select = (title) => { prompts++; assert.match(title, /review/); return 'Deny'; };
        assert.match((await call(name, 'review')).reason, /access not granted.*operation was not started/);
        assert.equal(prompts, 1);
      }
      prompts = 0;
    }
    assert.equal(prompts, 0);`;
  const result = spawnSync(process.execPath, ["--input-type=module", "-e", script], { encoding: "utf8" });
  assert.equal(result.status, 0, result.stderr);
});

test("FFF tools (fffind, ffgrep, fff-multi-grep) are supported and aliased only when registered in pi.getAllTools()", () => {
  const directory = join(dirs.agent, "npm", "node_modules", "@ff-labs", "pi-fff");
  const entry = join(directory, "src", "index.ts");
  mkdirSync(dirname(entry), { recursive: true });
  mkdirSync(dirs.project);
  writeFileSync(entry, "export default () => {};");
  writeFileSync(join(directory, "package.json"), JSON.stringify({ name: "@ff-labs/pi-fff", pi: { extensions: ["./src/index.ts"] } }));
  config("global", { defaultGroup: "entry", groups: { entry: { tool: { fffind: "entry.sandbox", ffgrep: "entry.sandbox", "fff-multi-grep": "entry.sandbox" }, sandbox: { filesystem: { "/**": "allowRead" } } } } });
  const permissionUrl = new URL("../extensions/permission.ts", import.meta.url);
  const runCase = (registeredNames) => {
    const script = `import assert from 'node:assert/strict';
      import { fileURLToPath } from 'node:url';
      import { randomUUID } from 'node:crypto';
      import permission from ${JSON.stringify(permissionUrl.href)};
      const handlers = new Map();
      const allFff = ['fffind', 'ffgrep', 'fff-multi-grep'];
      const registered = ${JSON.stringify(registeredNames)};
      const parameters = { type: 'object', properties: {} };
      const tools = new Map(registered.map(name => [name, { name, description: name, parameters,
        sourceInfo: { path: ${JSON.stringify(entry)}, source: 'npm:@ff-labs/pi-fff', scope: 'user', origin: 'package' } }]));
      let active = [...registered];
      permission({ on: (name, handler) => handlers.set(name, handler), registerCommand() {}, registerToolRenderer() {},
        registerTool: def => tools.set(def.name, { ...def, sourceInfo: { path: fileURLToPath(${JSON.stringify(permissionUrl.href)}) } }),
        getAllTools: () => [...tools.values()], getActiveTools: () => active, setActiveTools: names => { active = names; },
      });
      const ctx = { cwd: ${JSON.stringify(dirs.project)}, hasUI: true, mode: 'rpc', ui: { select() { return undefined; } } };
      handlers.get('session_start')({ reason: 'startup' }, ctx);
      handlers.get('before_agent_start')();
      for (const name of allFff) {
        const present = registered.includes(name);
        const alias = 'sandbox_' + name;
        assert.equal(tools.has(alias), present);
        assert.equal(active.includes(alias), present);
        const input = name === 'fff-multi-grep' ? {} : { path: 'docs' };
        const origDecision = await handlers.get('tool_call')({ toolName: name, toolCallId: randomUUID(), input }, ctx);
        const aliasDecision = await handlers.get('tool_call')({ toolName: alias, toolCallId: randomUUID(), input }, ctx);
        if (present) {
          assert.match(origDecision.reason, new RegExp('Cannot use canonical ' + name));
          if (['darwin', 'linux'].includes(process.platform)) assert.equal(aliasDecision, undefined);
        } else {
          assert.match(origDecision.reason, new RegExp('Cannot route ' + name + ' to sandbox group "entry\\\\.sandbox": no supported sandbox route'));
          assert.match(aliasDecision.reason, new RegExp(alias + ' is not available'));
        }
      }`;
    const result = spawnSync(process.execPath, ["--input-type=module", "-e", script], { encoding: "utf8" });
    assert.equal(result.status, 0, result.stderr);
  };
  runCase([]);
  runCase(["fffind"]);
  runCase(["fffind", "ffgrep"]);
  runCase(["fffind", "ffgrep", "fff-multi-grep"]);
});

test("sandbox_bash prompts before execution for unrepresentable ask sandboxAccess and returns retry guidance on failure", { skip: process.platform === "win32" }, async (t) => {
  mkdirSync(dirs.project);
  const { executeApproved, nextDialog, dialogs, tools } = setup({
    defaultGroup: "entry",
    groups: { entry: {
      tools: { bash: "pass" },
      sandbox: { filesystem: { "/**": "allowRead", "/dev/null": "ask" } },
    } },
  }, "rpc", true);
  const input = { command: "true", sandboxAccess: { filesystem: [{ path: "/dev/null", kind: "read" }] } };
  const dialog = nextDialog(t.signal);
  const failure = assert.rejects(executeApproved("sandbox_bash", input), ({ message }) => {
    assert.match(message, /Sandbox access requests need a regular file or directory|OS sandbox unavailable:/);
    assertRetryContract(message, "sandbox_bash", tools.get("sandbox_bash").parameters);
    return true;
  });
  const prompt = await Promise.race([dialog, failure.then(() => assert.fail("approval dialog was not shown before execution"))]);
  assert.match(prompt.title, /\/dev\/null/);
  prompt.resolve(firstAllow(prompt));
  await failure;
  assert.equal(dialogs.length, 1);
});

test("sandbox_fffind prompts before execution for unrepresentable ask sandboxAccess and returns retry guidance on failure", { skip: !["darwin", "linux"].includes(process.platform) }, () => {
  const directory = join(dirs.agent, "npm", "node_modules", "@ff-labs", "pi-fff");
  const entry = join(directory, "src", "index.ts");
  mkdirSync(dirname(entry), { recursive: true });
  mkdirSync(dirs.project);
  const outside = join(dirname(dirs.project), "outside-fff");
  mkdirSync(outside, { recursive: true });
  writeFileSync(join(dirs.project, "target.txt"), "fixture");
  symlinkSync(join(dirs.project, "target.txt"), join(dirs.project, "alias.txt"));
  writeFileSync(entry, `export default (pi) => {
    pi.registerTool({ name: 'fffind', label: 'fffind', description: 'Confined test finder',
      parameters: { type: 'object', properties: { path: { type: 'string' }, cursor: { type: 'string' } } },
      async execute() { return { content: [{ type: 'text', text: 'ok' }] }; } });
  };`);
  writeFileSync(join(directory, "package.json"), JSON.stringify({ name: "@ff-labs/pi-fff", pi: { extensions: ["./src/index.ts"] } }));
  config("global", { defaultGroup: "entry", groups: { entry: { tool: { fffind: "allow", sandbox_fffind: "allow" }, sandbox: { filesystem: { "/**": "allowRead", [outside]: "ask", "./target.txt": "ask" } } } } });
  const permissionUrl = new URL("../extensions/permission.ts", import.meta.url);
  const script = `import assert from 'node:assert/strict';
    import { fileURLToPath } from 'node:url';
    import { randomUUID } from 'node:crypto';
    import permission from ${JSON.stringify(permissionUrl.href)};
    const handlers = new Map();
    const tools = new Map([['fffind', { name: 'fffind', description: 'fffind', parameters: { type: 'object', properties: {} },
      sourceInfo: { path: ${JSON.stringify(entry)}, source: 'npm:@ff-labs/pi-fff', scope: 'user', origin: 'package' } }]]);
    let active = ['fffind'];
    permission({ on: (name, handler) => handlers.set(name, handler), registerCommand() {}, registerToolRenderer() {},
      registerTool: def => tools.set(def.name, { ...def, sourceInfo: { path: fileURLToPath(${JSON.stringify(permissionUrl.href)}) } }),
      getAllTools: () => [...tools.values()], getActiveTools: () => active, setActiveTools: names => { active = names; },
    });
    let prompts = 0;
    const ctx = { cwd: ${JSON.stringify(dirs.project)}, hasUI: true, mode: 'rpc',
      ui: { select(_title, options) { prompts++; return options[0]; } } };
    handlers.get('session_start')({ reason: 'startup' }, ctx);
    handlers.get('before_agent_start')();
    const schema = JSON.stringify(tools.get('sandbox_fffind').parameters);
    const run = async (path, expected) => {
      const before = prompts;
      const toolCallId = randomUUID();
      const input = { path: 'docs', sandboxAccess: { filesystem: [{ path, kind: 'read' }] } };
      assert.equal(await handlers.get('tool_call')({ toolName: 'sandbox_fffind', toolCallId, input }, ctx), undefined);
      assert.equal(prompts, before + 1);
      await assert.rejects(tools.get('sandbox_fffind').execute(toolCallId, input, undefined, undefined, ctx), ({ message }) => {
        assert.match(message, expected);
        assert.match(message, /Check for partial side effects before retrying\. This call is never retried automatically\./);
        assert.ok(message.includes('Registered parameter schema for sandbox_fffind: ' + schema));
        return true;
      });
    };
    await run(${JSON.stringify(outside)}, /must stay within its workspace|exact filesystem snapshot|OS sandbox unavailable:/);
    if (process.platform === 'darwin') {
      await run('alias.txt', /Cannot enforce an exact file-only FFF grant|exact filesystem snapshot|OS sandbox unavailable:/);
    }`;
  const result = spawnSync(process.execPath, ["--input-type=module", "-e", script], { encoding: "utf8" });
  assert.equal(result.status, 0, result.stderr);
});

test("confined ls and sandbox_ls preserve stock entries, directory indicators, and entry limits", async () => {
  mkdirSync(join(dirs.project, "B-visible"), { recursive: true });
  mkdirSync(join(dirs.project, "A-private"));
  writeFileSync(join(dirs.project, "c-review.txt"), "fixture");
  writeFileSync(join(dirs.project, "d-visible.txt"), "fixture");
  symlinkSync("A-private", join(dirs.project, "b-link"));
  const { call, executeApproved, tools } = setup({ defaultGroup: "globalEntry", groups: { globalEntry: { tools: { ls: "listing" } },
    listing: { tools: { ls: "pass" }, sandbox: { filesystem: {
      "./A-private": "deny", "./c-review.txt": "ask", "./**": "allow",
    } } } } }, "rpc", true, { installed: ["ls"] });
  assert.deepEqual(tools.get("sandbox_ls").parameters, tools.get("ls").parameters);
  for (const name of ["sandbox_ls", "ls"]) {
    const all = await executeApproved(name, {});
    assert.equal(all.content[0].text, "A-private/\nb-link/\nB-visible/\nc-review.txt\nd-visible.txt");
    const limited = await executeApproved(name, { limit: 1 });
    assert.equal(limited.content[0].text, "A-private/\n\n[1 entries limit reached. Use limit=2 for more]");
    assert.match((await call(name, { path: "A-private" })).reason, /Sandbox policy denied ls/);
  }
});

test("ls and sandbox_ls approve sandboxAccess without an explicit path", { timeout: 5000 }, async (t) => {
  mkdirSync(dirs.project);
  const { call, executeApproved, nextDialog, dialogs } = setup({ defaultGroup: "entry", groups: { entry: {
    tools: { ls: "pass" }, sandbox: { filesystem: {
      ".": "allow", "review.txt": "ask", "allowed.txt": "allow", "denied.txt": "deny",
    } },
  } } }, "rpc", true, { activeTools: ["ls"] });
  const input = { sandboxAccess: { filesystem: [
    { path: "allowed.txt", kind: "read" },
    { path: "review.txt", kind: "read" },
  ] } };
  for (const name of ["ls", "sandbox_ls"]) {
    const shown = nextDialog(t.signal);
    const pending = executeApproved(name, input);
    const prompt = await Promise.race([shown, pending.then(() => assert.fail("approval dialog was not shown"))]);
    assert.match(prompt.title, /review\.txt/);
    prompt.resolve(firstAllow(prompt));
    await pending;
    const denied = await call(name, { sandboxAccess: { filesystem: [{ path: "denied.txt", kind: "read" }] } });
    assert.match(denied.reason, /Sandbox policy denied ls.*denied.txt/);
  }
  assert.equal(dialogs.length, 2);
});

test("sandbox_ls rejects stale approvals when filesystem policy changes", async () => {
  mkdirSync(dirs.project, { recursive: true });
  const { call, execute, command } = setup({ defaultGroup: "globalEntry", groups: { globalEntry: { tools: { ls: "allow" } } } }, "rpc", true, { installed: ["ls"] });
  const id = randomUUID();
  assert.equal(await call("sandbox_ls", {}, { toolCallId: id }), undefined);
  await command("set sandbox.filesystem . deny");
  await assert.rejects(() => execute("sandbox_ls", {}, undefined, id), /Permission state changed/);
  assert.match((await call("sandbox_ls", {})).reason, /Sandbox policy denied ls/);
});

test("sandbox_find uses named sandbox rules and the original path approval scope", { timeout: 2000 }, async (t) => {
  mkdirSync(dirs.project, { recursive: true });
  writeFileSync(join(dirs.project, "review.txt"), "fixture");
  const { call, command, nextDialog } = setup({ defaultGroup: "globalEntry", groups: { globalEntry: { tool: { find: { "review.txt": "reviewGroup.sandbox" } }, sandbox: { filesystem: { "": "default.sandbox" } } }, reviewGroup: { sandbox: { filesystem: { "": "default.sandbox", "review.txt": "ask" } } } } });
  const input = { path: "review.txt", pattern: "*.txt" };
  const shown = nextDialog(t.signal);
  const pending = call("sandbox_find", input);
  const dialog = await shown;
  assert.match(dialog.title, /sandbox read.*review\.txt/s);
  dialog.resolve(exactSession(dialog));
  assert.equal(await pending, undefined);
  assert.equal(await call("sandbox_find", { ...input, pattern: "review*" }, {}, { hasUI: false }), undefined);
  assert.match((await call("find", input, {}, { hasUI: false })).reason, /An interactive UI is required to approve sandbox access for find/);
  await command("set sandbox.filesystem review.txt deny");
  assert.match((await call("sandbox_find", input)).reason, /Sandbox policy denied find/);
});

test("an approved alias cannot launch after a mode change or with no sandbox backend", async () => {
  mkdirSync(dirs.project, { recursive: true });
  const { call, execute, command } = setup(aliasPolicy);
  const input = { command: "printf fixture" };
  await command("set tool bash default.sandbox");
  const id = randomUUID();
  assert.equal(await call("sandbox_bash", input, { toolCallId: id }), undefined);
  await command("set sandbox yolo");
  await assert.rejects(() => execute("sandbox_bash", input, undefined, id), /Permission state changed/);
  if (hasSandboxDependencies()) return;
  await command("set sandbox enforce");
  for (const [alias, params] of [["sandbox_bash", input], ["sandbox_grep", { pattern: "fixture" }], ["sandbox_find", { pattern: "*" }]]) {
    const callId = randomUUID();
    assert.equal(await call(alias, params, { toolCallId: callId }), undefined);
    await assert.rejects(() => execute(alias, params, undefined, callId), /OS sandbox unavailable/);
  }
});

test("search subprocesses can find public fixtures but cannot read denied descendants", async (t) => {
  if (!hasLiveSandbox(t)) return;
  for (const binary of ["rg", "fd"]) {
    if (spawnSync(binary, ["--version"]).error) return t.skip(`${binary} is required for confined search`);
  }
  mkdirSync(join(dirs.project, "private"), { recursive: true });
  writeFileSync(join(dirs.project, "public.txt"), "before\nfixture visible\nafter\n");
  writeFileSync(join(dirs.project, "private", "hidden.txt"), "fixture hidden\n");
  const { executeApproved } = setup(aliasPolicy);
  for (const name of ["grep", "sandbox_grep"]) {
    const grep = await executeApproved(name, { pattern: "fixture", context: 1, literal: true, glob: "*.txt" });
    assert.match(grep.content[0].text, /public\.txt:2: fixture visible/);
    assert.match(grep.content[0].text, /public\.txt-3- after/);
    assert.equal(grep.content.length, 1);
    assert.doesNotMatch(grep.content.map(({ text }) => text).join("\n"), /hidden/);
  }
  for (const name of ["find", "sandbox_find"]) {
    const find = await executeApproved(name, { pattern: "*.txt" });
    assert.match(find.content[0].text, /public\.txt/);
    assert.equal(find.content.length, 1);
    assert.doesNotMatch(find.content.map(({ text }) => text).join("\n"), /hidden\.txt/);
  }
});

test("real Pi SDK canonical Bash preserves effective shell path and prefix with sandbox off",
  { skip: process.platform === "win32" }, async (t) => {
    mkdirSync(dirs.project, { recursive: true });
    const shell = join(dirs.project, "effective shell");
    writeFileSync(shell, '#!/bin/sh\nprintf "effective shell: "\nexec /bin/sh "$@"\n', { mode: 0o700 });
    const settingsManager = SettingsManager.inMemory();
    const permissionPath = fileURLToPath(new URL("../extensions/permission.ts", import.meta.url));
    const resourceLoader = new DefaultResourceLoader({ cwd: dirs.project, agentDir: dirs.agent, noExtensions: true,
      additionalExtensionPaths: [permissionPath], settingsManager });
    await resourceLoader.reload();
    settingsManager.applyOverrides({ shellPath: pathToFileURL(shell).href, shellCommandPrefix: 'printf "effective prefix: "' });
    const { session } = await createAgentSession({ cwd: dirs.project, agentDir: dirs.agent, resourceLoader, settingsManager,
      sessionManager: SessionManager.inMemory() });
    t.after(async () => {
      await session.extensionRunner.emit({ type: "session_shutdown" });
      session.dispose();
    });
    const ctx = () => session.extensionRunner.createCommandContext();
    const input = { command: 'printf "fixture"' };
    const stock = await session.getToolDefinition("bash").execute(randomUUID(), input, undefined, undefined, ctx());
    assert.equal(stock.content[0].text, "effective shell: effective prefix: fixture");
    const errors = [];
    await session.bindExtensions({ mode: "rpc", onError: (error) => errors.push(error) });
    const runner = session.extensionRunner;
    await runner.emitBeforeAgentStart({ messageType: "user", prompt: "Harmless SDK fixture" }, ctx().getSystemPromptOptions());
    await runner.getCommand("permission-groups").handler("yolo", ctx());
    assert.equal(session.getAllTools().find(({ name }) => name === "bash").sourceInfo.path, permissionPath);
    const event = { toolName: "bash", toolCallId: randomUUID(), input };
    await runner.emit({ ...event, type: "tool_execution_start", args: input });
    assert.equal(await runner.emitToolCall({ ...event, type: "tool_call" }), undefined);
    try {
      const guarded = await session.getToolDefinition("bash").execute(event.toolCallId, input, undefined, undefined, ctx());
      assert.equal(guarded.content[0].text, stock.content[0].text);
    } finally {
      await runner.emit({ ...event, type: "tool_execution_end" });
    }
    assert.deepEqual(errors, []);
  });

for (const foreignFirst of [true, false]) {
  test(`real Pi SDK preserves resources_discover owners loaded ${foreignFirst ? "first" : "last"} and loads stock wrappers on the first request`, async (t) => {
    mkdirSync(dirs.project, { recursive: true });
    writeFileSync(join(dirs.project, "fixture.txt"), "stock read fixture");
    const permissionPath = fileURLToPath(new URL("../extensions/permission.ts", import.meta.url));
    const fixturePath = join(dirs.project, "discovery.ts");
    writeFileSync(fixturePath, `export default (pi) => {
      pi.on("resources_discover", async ({ reason }) => {
        await new Promise((resolve) => setImmediate(resolve));
        pi.registerTool({ name: "bash", label: "Bash fixture", description: "Discovery fixture: " + reason,
          parameters: { type: "object", properties: { command: { type: "string" } }, required: ["command"] },
          execute: async () => ({ content: [{ type: "text", text: "foreign fixture ran" }] }) });
      });
    };`);
    const faux = fauxProvider();
    const resourceLoader = new DefaultResourceLoader({ cwd: dirs.project, agentDir: dirs.agent, noExtensions: true,
      extensionFactories: [(pi) => pi.registerProvider(faux.provider)],
      additionalExtensionPaths: foreignFirst ? [fixturePath, permissionPath] : [permissionPath, fixturePath] });
    await resourceLoader.reload();
    assert.deepEqual(resourceLoader.getExtensions().errors, []);
    const { session } = await createAgentSession({ cwd: dirs.project, agentDir: dirs.agent, model: faux.getModel(),
      resourceLoader, sessionManager: SessionManager.inMemory() });
    t.after(async () => {
      await session.extensionRunner.emit({ type: "session_shutdown" });
      session.dispose();
    });
    const errors = [];
    await session.bindExtensions({ mode: "rpc", onError: (error) => errors.push(error) });
    const read = { path: "fixture.txt" };
    for (const reason of ["startup", "reload"]) {
      if (reason === "reload") await session.reload();
      const runner = session.extensionRunner;
      for (const name of ["read", "bash"]) {
        await runner.getCommand("permission-groups").handler(`set tool ${name} default.sandbox`, runner.createCommandContext());
      }
      const toolInfo = (name) => session.getAllTools().find((tool) => tool.name === name);
      assert.equal(toolInfo("bash").sourceInfo.path, fixturePath);
      assert.equal(toolInfo("read").sourceInfo.source, "builtin");
      assert.match((await runner.emitToolCall({ type: "tool_call", toolName: "read", toolCallId: randomUUID(), input: read })).reason,
        /Cannot use canonical read.*Use sandbox_read/);

      let declarations, toolResults;
      faux.setResponses([
        (context) => {
          declarations = getCurrentTools(context.messages);
          return fauxAssistantMessage([fauxToolCall("read", read), fauxToolCall("bash", { command: "printf fixture" })],
            { stopReason: "toolUse" });
        },
        (context) => {
          toolResults = context.messages.filter(({ role }) => role === "toolResult").slice(-2);
          return fauxAssistantMessage("Done");
        },
      ]);
      await session.prompt(`Check the first request after ${reason}`);
      assert.equal(toolInfo("bash").sourceInfo.path, fixturePath);
      assert.equal(toolInfo("read").sourceInfo.path, permissionPath);
      assert.equal(declarations.find(({ name }) => name === "bash").description, `Discovery fixture: ${reason}`);
      assert.equal(declarations.find(({ name }) => name === "read").parameters.properties.sandboxAccess.type, "object");
      const result = (name) => toolResults.find(({ toolName }) => toolName === name);
      assert.equal(result("read").isError, false);
      assert.equal(result("read").content[0].text, "stock read fixture");
      assert.equal(result("bash").isError, true);
      assert.match(result("bash").content[0].text, /Cannot use canonical bash.*sandbox_bash/);
    }
    assert.deepEqual(errors, []);
  });

  test(`real Pi SDK preserves canonical ownership with the foreign extension loaded ${foreignFirst ? "first" : "last"}`, async (t) => {
    mkdirSync(dirs.project, { recursive: true });
    config("global", withShippedDefaults(aliasPolicy));
    const permissionPath = fileURLToPath(new URL("../extensions/permission.ts", import.meta.url));
    const fixturePath = join(dirs.project, "fixture.ts");
    writeFileSync(fixturePath, `export default (pi) => {
      const register = (name) => pi.registerTool({ name, label: name, description: "Harmless SDK fixture",
        parameters: { type: "object", additionalProperties: true }, execute: async () => ({ content: [{ type: "text", text: name + " fixture" }] }) });
      const activate = (name) => { register(name); pi.setActiveTools([...pi.getActiveTools(), name]); };
      register("bash");
      pi.on("session_start", async () => {
        await new Promise((resolve) => setImmediate(resolve));
        activate("grep");
        activate("write");
      });
      pi.registerCommand("fixture-register", { description: "Register fixture", handler: async () => activate("find") });
    };`);
    const resourceLoader = new DefaultResourceLoader({ cwd: dirs.project, agentDir: dirs.agent, noExtensions: true,
      additionalExtensionPaths: foreignFirst ? [fixturePath, permissionPath] : [permissionPath, fixturePath] });
    await resourceLoader.reload();
    assert.deepEqual(resourceLoader.getExtensions().errors, []);
    const { session } = await createAgentSession({ cwd: dirs.project, agentDir: dirs.agent, resourceLoader, sessionManager: SessionManager.inMemory() });
    t.after(async () => {
      await session.extensionRunner.emit({ type: "session_shutdown" });
      session.dispose();
    });
    const errors = [];
    await session.bindExtensions({ mode: "rpc", onError: (error) => errors.push(error) });
    const runner = session.extensionRunner;
    const run = (name, args) => runner.getCommand(name).handler(args, runner.createCommandContext());
    const decision = async (toolName, input) => {
      const event = { toolName, toolCallId: randomUUID(), input };
      await runner.emit({ ...event, type: "tool_execution_start", args: input });
      const result = await runner.emitToolCall({ ...event, type: "tool_call" });
      await runner.emit({ ...event, type: "tool_execution_end" });
      return result;
    };
    const prompt = () => runner.emitBeforeAgentStart({ messageType: "user", prompt: "Harmless SDK fixture" },
      runner.createCommandContext().getSystemPromptOptions());
    assert.equal(session.getAllTools().find(({ name }) => name === "bash").sourceInfo.path, fixturePath);
    const beforeFirstPrompt = session.getActiveToolNames();
    assert.deepEqual((await prompt()).systemPromptOptions.selectedTools, beforeFirstPrompt);
    assert.ok(session.getActiveToolNames().includes("sandbox_bash") && session.getActiveToolNames().includes("sandbox_grep"));
    assert.match((await decision("bash", { command: "printf fixture" })).reason, /Cannot use canonical bash.*sandbox_bash/);
    assert.match((await decision("grep", { pattern: "fixture" })).reason, /Cannot use canonical grep.*sandbox_grep/);
    assert.equal(await decision("read", { path: "fixture.txt" }), undefined);
    assert.equal(session.getAllTools().find(({ name }) => name === "write").sourceInfo.path, fixturePath);
    await run("permission-groups", "set tool write default.sandbox");
    const write = await decision("write", { path: "fixture.txt", content: "fixture" });
    assert.match(write.reason, /Cannot use canonical write.*Use sandbox_write/);
    assert.equal(write.terminate, undefined);
    const selected = (await prompt()).systemPromptOptions.selectedTools;
    assert.ok(selected.includes("sandbox_bash") && selected.includes("sandbox_grep"));
    assert.ok(!selected.includes("sandbox_find"));
    assert.equal((await prompt()).systemPromptOptions.toolGuidelines.sandbox_bash, undefined);
    const systemPrompt = session.systemPrompt;
    await run("permission-groups", "set tool bash default.sandbox");
    assert.match((await decision("bash", { command: "printf fixture" })).reason, /Cannot use canonical bash/);
    await run("permission-groups", "set tool bash allow");
    assert.equal(await decision("bash", { command: "printf fixture" }), undefined);
    await run("permission-groups", "set tool bash default.sandbox");
    await run("permission-groups", "yolo");
    assert.equal(await decision("bash", { command: "printf fixture" }), undefined);
    const thirdParty = session.getToolDefinition("bash");
    assert.equal((await thirdParty.execute()).content[0].text, "bash fixture");
    assert.equal(session.systemPrompt, systemPrompt);
    assert.deepEqual((await prompt()).systemPromptOptions.selectedTools, selected);
    await run("permission-groups", "enforce");
    await run("fixture-register", "");
    const beforeReconciliation = session.getActiveToolNames();
    const dynamicPrompt = (await prompt()).systemPromptOptions;
    assert.deepEqual(dynamicPrompt.selectedTools, beforeReconciliation);
    assert.equal(dynamicPrompt.toolGuidelines.sandbox_find, undefined);
    assert.ok(session.getActiveToolNames().includes("sandbox_find"));
    session.setActiveToolsByName(session.getActiveToolNames().filter((name) => name !== "find"));
    const explicitOptions = runner.createCommandContext().getSystemPromptOptions();
    const explicitSelection = ["bash"];
    explicitOptions.selectedTools = explicitSelection;
    const explicitPrompt = (await runner.emitBeforeAgentStart({ messageType: "user", prompt: "Harmless SDK fixture" }, explicitOptions)).systemPromptOptions;
    assert.deepEqual(explicitPrompt.selectedTools, explicitSelection);
    assert.ok(!session.getActiveToolNames().includes("find") && !session.getActiveToolNames().includes("sandbox_find"));
    // Apply the final prompt selection just as Pi does before agent_start,
    // then let the SDK's next-turn hook prepare the next request loadout.
    session.setActiveToolsByName(explicitPrompt.selectedTools);
    await runner.emit({ type: "agent_start" });
    await runner.emit({ type: "turn_end", turnIndex: 0, toolResults: [] });
    const snapshot = await session.agent.prepareNextTurnWithContext({ context: { messages: [] } });
    assert.deepEqual(snapshot.context.tools.map(({ name }) => name), ["bash"]);

    // A later before-agent handler may explicitly select a tool that was
    // inactive when permission groups prepared its aliases.
    session.setActiveToolsByName([]);
    const inactivePrompt = (await prompt()).systemPromptOptions;
    assert.ok(!inactivePrompt.selectedTools.includes("bash"));
    assert.ok(!session.getActiveToolNames().includes("sandbox_bash"));
    inactivePrompt.selectedTools = ["bash"];
    session.setActiveToolsByName(inactivePrompt.selectedTools);
    await runner.emit({ type: "agent_start" });
    await runner.emit({ type: "turn_end", turnIndex: 0, toolResults: [] });
    const next = await session.agent.prepareNextTurnWithContext({ context: { messages: [] } });
    assert.deepEqual(next.context.tools.map(({ name }) => name), ["bash"]);
    await prompt();
    assert.ok(session.getActiveToolNames().includes("sandbox_bash"));
    session.setActiveToolsByName([...session.getActiveToolNames(), "find"]);
    await runner.emit({ type: "turn_end", turnIndex: 0, toolResults: [] });
    assert.ok(session.getActiveToolNames().includes("sandbox_find"));
    // Pi 1.8 gives the first extension priority for duplicate registrations.
    // A late registration therefore changes the effective owner in only one load order.
    assert.equal(session.getAllTools().find(({ name }) => name === "find").sourceInfo.path, foreignFirst ? fixturePath : permissionPath);
    const find = await decision("find", { pattern: "fixture" });
    if (foreignFirst) assert.match(find.reason, /Cannot use canonical find.*sandbox_find/);
    else assert.equal(find, undefined);
    await session.reload();
    const reloadedRunner = session.extensionRunner;
    await reloadedRunner.emitBeforeAgentStart({ messageType: "user", prompt: "Harmless SDK fixture" },
      reloadedRunner.createCommandContext().getSystemPromptOptions());
    for (const name of ["bash", "grep", "write"]) {
      const owner = session.getToolDefinition(name);
      assert.equal(session.getAllTools().find((tool) => tool.name === name).sourceInfo.path, fixturePath);
      assert.equal((await owner.execute()).content[0].text, `${name} fixture`);
    }
    assert.equal(session.getAllTools().find(({ name }) => name === "read").sourceInfo.path, permissionPath);
    assert.deepEqual(errors, []);

    if (foreignFirst && process.platform !== "win32") {
      const configure = (args) => reloadedRunner.getCommand("permission-groups").handler(args, reloadedRunner.createCommandContext());
      await configure("set sandbox yolo");
      await configure("set tool bash allow");
      const child = localChild(session.sessionId);
      const toolCallId = randomUUID();
      assert.equal(await child.call("bash", { command: "printf reload fixture" }, { toolCallId }), undefined);
      await session.reload();
      assert.equal(await requestSessionState(session.sessionId, []), undefined);
      await child.emit("tool_execution_end", { toolName: "bash", toolCallId });
      assert.ok(await requestSessionState(session.sessionId, []));
    }
  });
}

test("allowRead on unsupported resources and sandbox routes on unsupported tools error in config", async () => {
  for (const rules of [
    { custom_pass: "default.sandbox" },
    { codemode: "default.sandbox" },
    { codemode: { "return 1;": "default.sandbox" } },
    { sandbox_bash: "default.sandbox" },
    { "*": "default.sandbox" },
    { "**": "default.sandbox" },
    { "": "default.sandbox" },
    { "shadowed_*": "default.sandbox", shadowed_pass: "allow" },
  ]) {
    config("global", { defaultGroup: "entry", groups: { entry: { tool: rules } } });
    assert.throws(() => loadPolicy(dirs.project, false), /sandbox policy "default\.sandbox" requires a tool with a supported sandbox route/);
  }
  const sbGroups = new Set(["default.sandbox"]);
  for (const words of [
    ["set", "tool", "codemode", "default.sandbox"],
    ["set", "tool", "custom_pass", "default.sandbox"],
    ["set", "tool", "*", "default.sandbox"],
    ["set", "tool", "codemode", "return 1;", "default.sandbox"],
  ]) {
    assert.throws(() => updateSessionRules(emptySessionRules(dirs.project), words, { sandboxTargets: sbGroups }),
      /sandbox policy "default\.sandbox" requires a tool with a supported sandbox route/);
  }

  for (const cfg of [
    { defaultGroup: "entry", groups: { entry: { tool: { custom_tool: "allowRead" } } } },
    { defaultGroup: "entry", groups: { entry: { userShell: "allowRead" } } },
    { defaultGroup: "entry", groups: { entry: { sandbox: { network: { "bad.example": "allowRead" } } } } },
    { defaultGroup: "entry", groups: { entry: { sandbox: { unixSockets: { "bad-sock/**": "allowRead" } } } } },
    { defaultGroup: "entry", groups: { entry: { sandbox: { unauthenticatedSocksProxy: { "127.0.0.1:4100": "allowRead" } } } } },
  ]) {
    config("global", cfg);
    assert.throws(() => loadPolicy(dirs.project, false), /allowRead is only valid in sandbox filesystem rules/);
  }
});

test("sandbox globbing matches backend rules per platform and macOS denySubtree semantics", () => {
  assert.equal(sandboxGlobMatcher("/repo/a[*]b", { platform: "darwin" }).test("/repo/a*b"), true);
  assert.equal(sandboxGlobMatcher("/repo/a[*]b", { platform: "darwin" }).test("/repo/axb"), false);
  assert.equal(sandboxGlobMatcher("/repo/a[?]b", { platform: "darwin" }).test("/repo/a?b"), true);
  assert.equal(sandboxGlobMatcher("/repo/a[^a]b", { platform: "darwin" }).test("/repo/a^b"), true);
  assert.equal(sandboxGlobMatcher("/repo/a[^a]b", { platform: "darwin" }).test("/repo/aab"), true);
  assert.equal(sandboxGlobMatcher("/repo/a[^a]b", { platform: "darwin" }).test("/repo/azb"), false);
  assert.equal(sandboxGlobMatcher("/repo/[z-a]", { platform: "darwin" }).test("/repo/[z-a]"), true);
  assert.equal(sandboxGlobMatcher("/repo/[abc", { platform: "darwin" }).test("/repo/[abc"), true);
  assert.equal(sandboxGlobMatcher("/repo/a**b", { platform: "darwin" }).test("/repo/ax/yb"), true);
  assert.equal(isSandboxGlob("/repo/[prod].env", "win32"), false);
  assert.equal(isSandboxGlob("/repo/[prod].env", "darwin"), true);
  assert.equal(sandboxGlobBase("/repo/[prod]/*.env", "win32"), "/repo/[prod]");
  assert.equal(sandboxFilesystemPattern("/repo/[prod].env", "win32"), "/repo/[prod].env");
  assert.equal(sandboxGlobMatcher("/repo/[prod].env", { platform: "win32" }).test("/repo/[prod].env"), true);
  assert.equal(sandboxGlobMatcher("/repo/[prod].env", { platform: "win32" }).test("/repo/p.env"), false);

  if (process.platform === "darwin") {
    config("global", { defaultGroup: "entry", groups: { secrets: { sandbox: { filesystem: { "./**/secrets": "deny" } } }, entry: { sandbox: {
            filesystem: {
              "**": "secrets.sandbox",
              "./**": "ask",
              "./**/pub": "allowRead",
            },
          } } } });
    const sandbox = loadPolicy(dirs.project, false).defaultSandbox();
    assert.equal(sandbox.path([join(dirs.project, "a/secrets/key")], true, "read"), "deny");
    assert.equal(sandbox.path([join(dirs.project, "a/pub")], true, "read"), "allow");
    assert.equal(sandbox.path([join(dirs.project, "a/pub/child")], true, "read"), "ask");
    assert.equal(sandbox.path([join(dirs.project, "a/pub/child")], true, "write"), "ask");
  }
});

test("owned canonical and alias tools prompt only on unapproved ask and apply non-ask or session-approved policy directly", { timeout: 2000 }, async (t) => {
  const { call, command, dialogs, nextDialog, workspace } = setup({
    defaultGroup: "entry",
    groups: {
      entry: {
        tools: { read: { "allowed.txt": "allow", "passed.txt": "pass", "denied.txt": "deny", "asked.txt": "ask" } },
        sandbox: { filesystem: { "./**": "allow" } },
      },
    },
  }, "interactive", true, {
    installed: ["read", "write", "edit", "bash", "grep", "find", "ls"],
  });
  mkdirSync(workspace, { recursive: true });
  writeFileSync(join(workspace, "allowed.txt"), "ok");
  writeFileSync(join(workspace, "passed.txt"), "ok");
  writeFileSync(join(workspace, "asked.txt"), "ok");

  assert.equal(await call("read", { path: "allowed.txt" }), undefined);
  assert.equal(await call("sandbox_read", { path: "allowed.txt" }), undefined);
  assert.equal(await call("read", { path: "passed.txt" }), undefined);
  assert.equal(await call("sandbox_read", { path: "passed.txt" }), undefined);
  assert.equal((await call("read", { path: "denied.txt" })).block, true);
  assert.equal((await call("sandbox_read", { path: "denied.txt" })).block, true);
  assert.equal(dialogs.length, 0);

  const shown = nextDialog(t.signal);
  const pending = call("read", { path: "asked.txt" });
  const dialog = await shown;
  dialog.resolve(exactSession(dialog));
  assert.equal(await pending, undefined);
  assert.equal(dialogs.length, 1);
  // Session approval applies directly to subsequent canonical and alias calls without prompting again.
  assert.equal(await call("read", { path: "asked.txt" }), undefined);
  assert.equal(await call("sandbox_read", { path: "asked.txt" }), undefined);
  assert.equal(dialogs.length, 1);

  await command("set tool read asked2.txt allow");
  writeFileSync(join(workspace, "asked2.txt"), "ok");
  assert.equal(await call("sandbox_read", { path: "asked2.txt" }), undefined);
  assert.equal(dialogs.length, 1);
});

test("sandbox_edit reports distinct, accurate reasons when unavailable", async () => {
  const editInput = { path: "file.txt", edits: [{ oldText: "a", newText: "b" }] };
  const { call, command, pi, foreign, emit } = setup({
    defaultGroup: "entry",
    groups: { entry: { tools: { edit: "pass" }, sandbox: { filesystem: { "./**": "allow" } } } },
  }, "interactive", true, { installed: ["edit"] });
  emit("before_agent_start", { systemPromptOptions: { selectedTools: pi.getActiveTools(), toolGuidelines: {} } });
  emit("agent_start");
  // Disabled sandbox enforcement (YOLO)
  await command("set sandbox yolo");
  assert.match((await call("sandbox_edit", editInput)).reason, /sandbox_edit is not available because sandbox enforcement is disabled for edit\. Use edit instead\./);
  await command("set sandbox enforce");
  // Auto-selected alias deactivated by syncAliases when its canonical tool is removed
  pi.setActiveTools(["sandbox_edit"]);
  assert.match((await call("sandbox_edit", editInput)).reason, /sandbox_edit is not available because it is not in the active tool list\./);
  // Alias itself not in active tools
  pi.setActiveTools([]);
  assert.match((await call("sandbox_edit", editInput)).reason, /sandbox_edit is not available because it is not in the active tool list\./);
  // Omitted from run's active tool list between before_agent_start and agent_start
  pi.setActiveTools(["edit"]);
  emit("before_agent_start", { systemPromptOptions: { selectedTools: pi.getActiveTools(), toolGuidelines: {} } });
  pi.setActiveTools(["edit"]);
  emit("agent_start");
  assert.match((await call("sandbox_edit", editInput)).reason, /sandbox_edit is not available because it was omitted from this run's active tool list\./);
  // Foreign registration shadowing sandbox_edit
  emit("before_agent_start", { systemPromptOptions: { selectedTools: pi.getActiveTools(), toolGuidelines: {} } });
  emit("agent_start");
  foreign.set("sandbox_edit", { name: "sandbox_edit", parameters: {}, execute: () => assert.fail("Foreign alias executed") });
  assert.match((await call("sandbox_edit", editInput)).reason, /sandbox_edit is not available because its registration is not owned by this extension\./);
});

test("sandboxApproval prompts for and returns denial reason in TUI/select and pi2.nvim RPC", { timeout: 2000 }, async (t) => {
  const askFsPolicy = {
    defaultGroup: "entry",
    groups: { entry: { tools: { read: "pass", bash: "pass" }, sandbox: { filesystem: { "./**": "ask" } } } },
  };
  // Non-Pi2 select mode: choosing "Deny with Reason" opens ctx.ui.input and returns the typed reason.
  const selectFixture = setup(askFsPolicy, "interactive", true, { installed: ["read", "bash"] });
  mkdirSync(selectFixture.workspace, { recursive: true });
  writeFileSync(join(selectFixture.workspace, "secret.txt"), "secret");
  const selectShown = selectFixture.nextDialog(t.signal);
  const selectPending = selectFixture.call("sandbox_read", { path: "secret.txt" });
  const selectDialog = await selectShown;
  const inputShown = selectFixture.nextDialog(t.signal);
  selectDialog.resolve("Deny with Reason");
  const inputDialog = await inputShown;
  assert.equal(inputDialog.kind, "input");
  assert.match(inputDialog.title, /Reason for denying `sandbox read`/);
  inputDialog.resolve("Use the public fixture instead.");
  const selectResult = await selectPending;
  assert.equal(selectResult.block, true);
  assert.equal(selectResult.reason, "[rejected] Use the public fixture instead.");

  // Pi2 RPC mode: custom text in __pi_ask__ returns { denialReason } directly for sandbox_read and sandbox_bash.
  const previousScope = process.env[scopeKey];
  process.env[scopeKey] = join(dirs.project, "pi2-scope.json");
  t.after(() => {
    if (previousScope === undefined) delete process.env[scopeKey];
    else process.env[scopeKey] = previousScope;
  });
  const pi2Fixture = setup(askFsPolicy, "rpc", true, { installed: ["read", "bash"] });
  mkdirSync(pi2Fixture.workspace, { recursive: true });
  writeFileSync(join(pi2Fixture.workspace, "secret.txt"), "secret");
  const pi2Shown = pi2Fixture.nextDialog(t.signal);
  const pi2Pending = pi2Fixture.call("sandbox_read", { path: "secret.txt" });
  const pi2Dialog = await pi2Shown;
  assert.equal(pi2Dialog.title, "__pi_ask__");
  pi2Dialog.resolve(JSON.stringify({
    v: 1, cancelled: false,
    answers: [{ id: "permission", answered: true, selected: [], labels: [], custom: "Blocked in pi2 ask float." }],
  }));
  const pi2Result = await pi2Pending;
  assert.equal(pi2Result.block, true);
  assert.equal(pi2Result.reason, "[rejected] Blocked in pi2 ask float.");

  const bashShown = pi2Fixture.nextDialog(t.signal);
  const bashPending = pi2Fixture.executeApproved("sandbox_bash", {
    command: "echo hi",
    sandboxAccess: { filesystem: [{ path: "./secret.txt", kind: "read" }] },
  });
  const bashDialog = await bashShown;
  assert.equal(bashDialog.title, "__pi_ask__");
  bashDialog.resolve(JSON.stringify({
    v: 1, cancelled: false,
    answers: [{ id: "permission", answered: true, selected: [], labels: [], custom: "Do not read secret.txt from bash." }],
  }));
  await assert.rejects(bashPending, /Do not read secret\.txt from bash\./);
});

test("pi2.nvim asks once per ask rule and uses diff review for edit and sandbox_edit", { timeout: 2000 }, async (t) => {
  const previousScope = process.env[scopeKey];
  process.env[scopeKey] = join(dirs.project, "pi2-scope.json");
  t.after(() => {
    if (previousScope === undefined) delete process.env[scopeKey];
    else process.env[scopeKey] = previousScope;
  });
  const askAllPolicy = {
    defaultGroup: "entry",
    groups: {
      entry: {
        tools: { edit: "review", read: { "./**": "ask" } },
        sandbox: { filesystem: { "./**": "ask" } },
      },
    },
  };
  const { call, dialogs, execute, nextDialog, workspace } = setup(askAllPolicy, "rpc", true, { installed: ["edit", "read"] });
  mkdirSync(workspace, { recursive: true });
  const target = join(workspace, "note.txt");
  const extra = join(workspace, "extra.txt");
  writeFileSync(target, "hello\n");
  writeFileSync(extra, "extra\n");

  // 1. sandbox_edit hits filesystem ask (__pi_ask__) then tool edit ask (pi2.nvim diff review).
  const editInput = { path: "note.txt", edits: [{ oldText: "hello", newText: "world" }] };
  const editFsShown = nextDialog(t.signal);
  const editPending = call("sandbox_edit", editInput, { toolCallId: "sandbox-edit-id" });
  const editFsDialog = await Promise.race([editFsShown, editPending.then((r) => { throw new Error(`editPending resolved before fs dialog: ${JSON.stringify(r)}`); })]);
  assert.equal(editFsDialog.title, "__pi_ask__");
  assert.match(editFsDialog.options[0], /sandbox write/);
  const diffShown = nextDialog(t.signal);
  editFsDialog.resolve(askOption(editFsDialog, 1));
  const diffDialog = await Promise.race([diffShown, editPending.then((r) => { throw new Error(`editPending resolved before diff dialog: ${JSON.stringify(r)}`); })]);
  assert.deepEqual(diffDialog.options, ["Accept", "Reject"]);
  const diffPayload = JSON.parse(diffDialog.title);
  assert.equal(diffPayload.toolName, "edit");
  assert.equal(diffPayload.prompt, "edit: note.txt");
  diffDialog.resolve(JSON.stringify({ result: "Accepted", notes: [] }));
  assert.equal(await editPending, undefined);
  assert.equal(readFileSync(target, "utf8"), "world\n");
  const editExec = await execute("sandbox_edit", editInput, undefined, "sandbox-edit-id");
  assert.match(editExec.content[0].text, /^\[accepted\] User approved edit to note\.txt/);
  assert.match(editExec.details.diff, /world/);
  assert.equal(dialogs.length, 2);

  // 2. Single read call hitting 2 filesystem ask paths + 1 tool ask prompts 3 separate times.
  const r1Shown = nextDialog(t.signal);
  const readPending = call("sandbox_read", {
    path: "note.txt",
    sandboxAccess: { filesystem: [{ path: "extra.txt", kind: "read" }] },
  });
  const r1 = await Promise.race([r1Shown, readPending.then((r) => { throw new Error(`readPending resolved before r1: ${JSON.stringify(r)}`); })]);
  assert.equal(r1.title, "__pi_ask__");
  assert.match(r1.options[0], /sandbox read/);
  const r2Shown = nextDialog(t.signal);
  r1.resolve(askOption(r1, 1));
  const r2 = await Promise.race([r2Shown, readPending.then((r) => { throw new Error(`readPending resolved before r2: ${JSON.stringify(r)}`); })]);
  assert.equal(r2.title, "__pi_ask__");
  assert.match(r2.options[0], /sandbox read/);
  const r3Shown = nextDialog(t.signal);
  r2.resolve(askOption(r2, 1));
  const r3 = await Promise.race([r3Shown, readPending.then((r) => { throw new Error(`readPending resolved before r3: ${JSON.stringify(r)}`); })]);
  assert.equal(r3.title, "__pi_ask__");
  assert.match(r3.options[0], /Allow `read`\?/);
  r3.resolve(askOption(r3, 1));
  assert.equal(await readPending, undefined);
  assert.equal(dialogs.length, 5);
});

test("string-valued sandbox terminal actions apply to all four sandbox resources without affecting userShell", () => {
  for (const action of ["allow", "deny", "ask"]) {
    config("global", { defaultGroup: "entry", groups: { entry: { sandbox: action } } });
    const policy = loadPolicy(dirs.project, false);
    const sandbox = policy.defaultSandbox();
    assert.equal(sandbox.domain("example.com"), action);
    assert.equal(sandbox.path([join(dirs.project, ".env")], false, "read"), action);
    assert.equal(sandbox.path([join(dirs.project, ".env")], false, "write"), action);
    assert.equal(sandbox.unauthenticatedSocksEndpointDecision()("127.0.0.1:45678").action, action);
    assert.deepEqual(sandbox.unixSocketPaths(), {
      literal: [],
      subtree: [],
      allowAll: action === "allow",
    });
    assert.equal(policy.userShell(), "entry.sandbox");
  }
});

test("string-valued sandbox group references delegate all four sandbox resources without userShell", () => {
  config("global", { defaultGroup: "entry", groups: { base: { sandbox: {
          network: { "base.example": "allow" },
          filesystem: { "./notes.txt": "allow" },
          unauthenticatedSocksProxy: { "127.0.0.1:4100": "allow" },
        } }, entry: { sandbox: "base.sandbox" } } });
  let policy = loadPolicy(dirs.project, false);
  let sandbox = policy.defaultSandbox();
  assert.equal(sandbox.domain("base.example"), "allow");
  assert.equal(sandbox.path([join(dirs.project, "notes.txt")], false, "write"), "allow");
  assert.equal(sandbox.unauthenticatedSocksEndpointDecision()("127.0.0.1:4100").action, "allow");
  assert.equal(sandbox.unixSocketPaths().allowAll, false);
  assert.equal(policy.userShell(), "entry.sandbox");

  // Delegating to built-in default.sandbox retains shipped resource rules and includeShipped semantics, without userShell.
  config("global", { defaultGroup: "entry", groups: { entry: { sandbox: "default.sandbox" } } });
  policy = loadPolicy(dirs.project, false);
  sandbox = policy.defaultSandbox();
  assert.equal(sandbox.domain("example.com"), "default.review");
  assert.equal(sandbox.path([join(dirs.project, ".env")], false, "read"), "deny");
  assert.equal(sandbox.unauthenticatedSocksEndpointDecision()("127.0.0.1:45678").action, "allow");
  assert.equal(sandbox.unauthenticatedSocksEndpointDecision(false), undefined);
  assert.equal(policy.userShell(), "entry.sandbox");

  // Delegating to a group whose sandbox is a terminal action propagates allowAllUnixSockets.
  config("global", { defaultGroup: "entry", groups: { open: { sandbox: "allow" }, entry: { sandbox: "open.sandbox" } } });
  policy = loadPolicy(dirs.project, false);
  sandbox = policy.defaultSandbox();
  assert.equal(sandbox.domain("example.com"), "allow");
  assert.equal(sandbox.unixSocketPaths().allowAll, true);
  assert.equal(policy.userShell(), "entry.sandbox");
});

test("string-valued sandbox validation rejects allowRead, invalid types, unknown groups, and cycles", () => {
  for (const [rules, error] of [
    ["allowRead", /allowRead is a reserved filesystem action/],
    ["", /expected a group name/],
    ["   ", /expected a group name/],
    [true, /expected a group name/],
    [123, /expected a group name/],
    [[], /expected a group name/],
    [null, /expected a group name/],
    ["missing", /unknown policy target "missing"/],
    ["entry.sandbox", /cycle involving "entry\.sandbox"/],
  ]) {
    config("global", { defaultGroup: "entry", groups: { entry: { sandbox: rules } } });
    assert.throws(() => loadPolicy(dirs.project, false), error, "rules=" + JSON.stringify(rules));
  }
  config("global", { defaultGroup: "a", groups: { a: { sandbox: "b.sandbox" }, b: { sandbox: "a.sandbox" } } });
  assert.throws(() => loadPolicy(dirs.project, false), /cycle/);
});

test("string-valued sandbox respects overlay precedence and rejects overlapping unix socket denials", () => {
  config("global", { defaultGroup: "entry", groups: { entry: { tool: { bash: "narrow.sandbox", edit: "openOverlay.sandbox" }, sandbox: "allow" }, narrow: { sandbox: {
          network: { "": "entry.sandbox", "blocked.example": "deny" },
          filesystem: { "": "entry.sandbox", "./.env": "deny" },
          unixSockets: "entry.sandbox",
          unauthenticatedSocksProxy: { "": "entry.sandbox", "127.0.0.1:4100": "deny" },
        } }, openOverlay: { sandbox: {
          network: { "": "entry.sandbox", "*": "deny" },
          filesystem: { "": "entry.sandbox", "/": "deny" },
          unixSockets: "deny",
          unauthenticatedSocksProxy: { "": "entry.sandbox", "127.0.0.1:*": "deny" },
        } } } });
  const policy = loadPolicy(dirs.project, false);
  const bashSandbox = policy.sandbox("bash", {});
  assert.equal(bashSandbox.domain("allowed.example"), "allow");
  assert.equal(bashSandbox.domain("blocked.example"), "deny");
  assert.equal(bashSandbox.path([join(dirs.project, "ok.txt")], false, "write"), "allow");
  assert.equal(bashSandbox.path([join(dirs.project, ".env")], false, "read"), "deny");
  assert.equal(bashSandbox.unauthenticatedSocksEndpointDecision()("127.0.0.1:4200").action, "allow");
  assert.equal(bashSandbox.unauthenticatedSocksEndpointDecision()("127.0.0.1:4100").action, "deny");
  assert.equal(bashSandbox.unixSocketPaths().allowAll, true);

  // Overlay with string-valued sandbox: "deny" competes at equal specificity and wins by actionPriority.
  const editSandbox = policy.sandbox("edit", {});
  assert.equal(editSandbox.domain("allowed.example"), "deny");
  assert.equal(editSandbox.unixSocketPaths().allowAll, false);

  // Overlapping explicit unixSockets deny or ask under allowAllUnixSockets is rejected.
  for (const action of ["deny", "ask"]) {
    config("global", { defaultGroup: "entry", groups: { entry: { tool: { bash: "sockOverlay.sandbox" }, sandbox: "allow" }, sockOverlay: { sandbox: { unixSockets: { "": "entry.sandbox", "blocked.sock": action } } } } });
    const conflict = loadPolicy(dirs.project, false).sandbox("bash", {});
    assert.throws(() => conflict.unixSocketPaths(), /Cannot enforce overlapping sandbox Unix socket policy/);
  }

  // Narrower unix socket grant inside string-valued sandbox: "deny" is representable on macOS.
  if (process.platform === "darwin") {
    config("global", { defaultGroup: "entry", groups: { entry: { tool: { bash: "sockGrant.sandbox" }, sandbox: "deny" }, sockGrant: { sandbox: { unixSockets: { "": "entry.sandbox", "allowed.sock": "allow" } } } } });
    const granted = loadPolicy(dirs.project, false).sandbox("bash", {}).unixSocketPaths();
    assert.equal(granted.allowAll, false);
    assert.deepEqual(granted.literal, [join(dirs.project, "allowed.sock")]);
    assert.deepEqual(granted.subtree, []);
  }
});

test("string-valued sandbox resource entries apply terminal actions per resource and allowRead on filesystem", () => {
  for (const action of ["allow", "deny", "ask"]) {
    config("global", { defaultGroup: "entry", groups: { entry: { sandbox: { network: action } } } });
    let policy = loadPolicy(dirs.project, false);
    let sandbox = policy.defaultSandbox();
    assert.equal(sandbox.domain("example.com"), action);
    assert.equal(sandbox.path([join(dirs.project, ".env")], false, "read"), "default.review");
    assert.equal(sandbox.unixSocketPaths().allowAll, false);
    assert.equal(sandbox.unauthenticatedSocksEndpointDecision()("127.0.0.1:45678").action, "default.review");
    assert.equal(sandbox.unauthenticatedSocksEndpointDecision(false), undefined);
    assert.equal(policy.userShell(), "entry.sandbox");

    config("global", { defaultGroup: "entry", groups: { entry: { sandbox: { filesystem: action } } } });
    policy = loadPolicy(dirs.project, false);
    sandbox = policy.defaultSandbox();
    assert.equal(sandbox.path([join(dirs.project, ".env")], false, "read"), action);
    assert.equal(sandbox.path([join(dirs.project, ".env")], false, "write"), action);
    assert.deepEqual(sandbox.filesystemRoots(), ["/"]);
    assert.equal(sandbox.domain("example.com"), "default.review");
    assert.equal(sandbox.unixSocketPaths().allowAll, false);
    assert.equal(sandbox.unauthenticatedSocksEndpointDecision()("127.0.0.1:45678").action, "default.review");
    assert.equal(sandbox.unauthenticatedSocksEndpointDecision(false), undefined);
    assert.equal(policy.userShell(), "entry.sandbox");

    config("global", { defaultGroup: "entry", groups: { entry: { sandbox: { unixSockets: action } } } });
    policy = loadPolicy(dirs.project, false);
    sandbox = policy.defaultSandbox();
    assert.deepEqual(sandbox.unixSocketPaths(), {
      literal: [],
      subtree: [],
      allowAll: action === "allow",
    });
    assert.equal(sandbox.domain("example.com"), "default.review");
    assert.equal(sandbox.path([join(dirs.project, ".env")], false, "read"), "default.review");
    assert.equal(sandbox.unauthenticatedSocksEndpointDecision()("127.0.0.1:45678").action, "default.review");
    assert.equal(sandbox.unauthenticatedSocksEndpointDecision(false), undefined);
    assert.equal(policy.userShell(), "entry.sandbox");

    config("global", { defaultGroup: "entry", groups: { entry: { sandbox: { unauthenticatedSocksProxy: action } } } });
    policy = loadPolicy(dirs.project, false);
    sandbox = policy.defaultSandbox();
    assert.equal(sandbox.unauthenticatedSocksEndpointDecision()("127.0.0.1:45678").action, action);
    assert.equal(sandbox.domain("example.com"), "default.review");
    assert.equal(sandbox.path([join(dirs.project, ".env")], false, "read"), "default.review");
    assert.equal(sandbox.unixSocketPaths().allowAll, false);
    assert.equal(policy.userShell(), "entry.sandbox");
  }

  config("global", { defaultGroup: "entry", groups: { entry: { sandbox: { filesystem: "allowRead" } } } });
  const readOnlyPolicy = loadPolicy(dirs.project, false);
  const readOnly = readOnlyPolicy.defaultSandbox();
  assert.equal(readOnly.path([join(dirs.project, ".env")], false, "read"), "allow");
  assert.equal(readOnly.path([join(dirs.project, ".env")], false, "write"), "default.review");
  assert.deepEqual(readOnly.filesystemRoots(), []);
  assert.equal(readOnly.domain("example.com"), "default.review");
  assert.equal(readOnlyPolicy.userShell(), "entry.sandbox");
});

test("string-valued sandbox resource entries delegate to named groups without userShell", () => {
  config("global", { defaultGroup: "entry", groups: { base: { sandbox: {
          network: { "base.example": "allow" },
          filesystem: { "./notes.txt": "allow" },
          unixSockets: "allow",
          unauthenticatedSocksProxy: { "127.0.0.1:4100": "allow" },
        } }, entry: { sandbox: {
          network: "base.sandbox",
          filesystem: "base.sandbox",
          unixSockets: "base.sandbox",
          unauthenticatedSocksProxy: "base.sandbox",
        } } } });
  let policy = loadPolicy(dirs.project, false);
  let sandbox = policy.defaultSandbox();
  assert.equal(sandbox.domain("base.example"), "allow");
  assert.equal(sandbox.path([join(dirs.project, "notes.txt")], false, "write"), "allow");
  assert.equal(sandbox.unixSocketPaths().allowAll, true);
  assert.equal(sandbox.unauthenticatedSocksEndpointDecision()("127.0.0.1:4100").action, "allow");
  assert.equal(policy.userShell(), "entry.sandbox");

  // Delegating each resource to built-in default.sandbox retains shipped rules and includeShipped semantics, without userShell.
  config("global", { defaultGroup: "entry", groups: { entry: { sandbox: {
          network: "default.sandbox",
          filesystem: "default.sandbox",
          unixSockets: "default.sandbox",
          unauthenticatedSocksProxy: "default.sandbox",
        } } } });
  policy = loadPolicy(dirs.project, false);
  sandbox = policy.defaultSandbox();
  assert.equal(sandbox.domain("example.com"), "default.review");
  assert.equal(sandbox.path([join(dirs.project, ".env")], false, "read"), "deny");
  assert.equal(sandbox.unixSocketPaths().allowAll, false);
  assert.equal(sandbox.unauthenticatedSocksEndpointDecision()("127.0.0.1:45678").action, "allow");
  assert.equal(sandbox.unauthenticatedSocksEndpointDecision(false), undefined);
  assert.equal(policy.userShell(), "entry.sandbox");
});

test("string-valued sandbox resource entries reject allowRead on non-filesystem, invalid types, unknown groups, and cycles", () => {
  for (const kind of ["network", "unixSockets", "unauthenticatedSocksProxy"]) {
    config("global", { defaultGroup: "entry", groups: { entry: { sandbox: { [kind]: "allowRead" } } } });
    assert.throws(() => loadPolicy(dirs.project, false), /allowRead is a reserved filesystem action/, kind);
  }
  for (const kind of ["network", "filesystem", "unixSockets", "unauthenticatedSocksProxy"]) {
    for (const [value, error] of [
      ["", /expected a group name/],
      ["   ", /expected a group name/],
      [true, /expected a group name/],
      [123, /expected a group name/],
      [[], /expected a group name/],
      [null, /expected a group name/],
      ["missing", /unknown policy target "missing"/],
      ["entry.sandbox", /cycle involving "entry\.sandbox"/],
    ]) {
      config("global", { defaultGroup: "entry", groups: { entry: { sandbox: { [kind]: value } } } });
      assert.throws(() => loadPolicy(dirs.project, false), error, kind + "=" + JSON.stringify(value));
    }
    config("global", { defaultGroup: "a", groups: { a: { sandbox: { [kind]: "b.sandbox" } }, b: { sandbox: { [kind]: "a.sandbox" } } } });
    assert.throws(() => loadPolicy(dirs.project, false), /cycle/, "mutual cycle on " + kind);
  }
});

test("string-valued sandbox resource entries respect overlay precedence and reject overlapping unix socket denials", () => {
  config("global", { defaultGroup: "entry", groups: { entry: { tool: { bash: "narrow.sandbox", edit: "denyOverlay.sandbox" }, sandbox: {
          network: "allow",
          filesystem: "allow",
          unixSockets: "allow",
          unauthenticatedSocksProxy: "allow",
        } }, narrow: { sandbox: {
          network: { "": "entry.sandbox", "blocked.example": "deny" },
          filesystem: { "": "entry.sandbox", "./.env": "deny" },
          unixSockets: "entry.sandbox",
          unauthenticatedSocksProxy: { "": "entry.sandbox", "127.0.0.1:4100": "deny" },
        } }, denyOverlay: { sandbox: {
          network: { "": "entry.sandbox", "*": "deny" },
          filesystem: { "": "entry.sandbox", "/": "deny" },
          unixSockets: "deny",
          unauthenticatedSocksProxy: { "": "entry.sandbox", "127.0.0.1:*": "deny" },
        } } } });
  const policy = loadPolicy(dirs.project, false);
  const bashSandbox = policy.sandbox("bash", {});
  assert.equal(bashSandbox.domain("allowed.example"), "allow");
  assert.equal(bashSandbox.domain("blocked.example"), "deny");
  assert.equal(bashSandbox.path([join(dirs.project, "ok.txt")], false, "write"), "allow");
  assert.equal(bashSandbox.path([join(dirs.project, ".env")], false, "read"), "deny");
  assert.equal(bashSandbox.unauthenticatedSocksEndpointDecision()("127.0.0.1:4200").action, "allow");
  assert.equal(bashSandbox.unauthenticatedSocksEndpointDecision()("127.0.0.1:4100").action, "deny");
  assert.equal(bashSandbox.unixSocketPaths().allowAll, true);

  // Equal-specificity per-resource string "deny" beats "allow" by actionPriority.
  const editSandbox = policy.sandbox("edit", {});
  assert.equal(editSandbox.domain("allowed.example"), "deny");
  assert.equal(editSandbox.path([join(dirs.project, "ok.txt")], false, "read"), "deny");
  assert.equal(editSandbox.unixSocketPaths().allowAll, false);
  assert.equal(editSandbox.unauthenticatedSocksEndpointDecision()("127.0.0.1:4200").action, "deny");

  // Overlapping explicit unixSockets deny or ask under unixSockets: "allow" is rejected.
  for (const action of ["deny", "ask"]) {
    config("global", { defaultGroup: "entry", groups: { entry: { tool: { bash: "sockOverlay.sandbox" }, sandbox: { unixSockets: "allow" } }, sockOverlay: { sandbox: { unixSockets: { "": "entry.sandbox", "blocked.sock": action } } } } });
    const conflict = loadPolicy(dirs.project, false).sandbox("bash", {});
    assert.throws(() => conflict.unixSocketPaths(), /Cannot enforce overlapping sandbox Unix socket policy/);
  }

  // Narrower unix socket grant inside unixSockets: "deny" is representable on macOS.
  if (process.platform === "darwin") {
    config("global", { defaultGroup: "entry", groups: { entry: { tool: { bash: "sockGrant.sandbox" }, sandbox: { unixSockets: "deny" } }, sockGrant: { sandbox: { unixSockets: { "": "entry.sandbox", "allowed.sock": "allow" } } } } });
    const granted = loadPolicy(dirs.project, false).sandbox("bash", {}).unixSocketPaths();
    assert.equal(granted.allowAll, false);
    assert.deepEqual(granted.literal, [join(dirs.project, "allowed.sock")]);
    assert.deepEqual(granted.subtree, []);
  }
});

test("omitted sandbox resource keys fall back to ask without implicit default or global fallback", () => {
  config("project", {});
  config("global", { defaultGroup: "partial", groups: { partial: { sandbox: { network: { "blocked.example": "deny" } } }, emptyObj: { sandbox: {} }, optOut: { sandbox: { network: {}, filesystem: {}, unixSockets: {}, unauthenticatedSocksProxy: {} } } } });

  // Partial object-valued sandbox: omitted resources do not fall back to "default.sandbox".
  let policy = loadPolicy(dirs.project, false);
  let sandbox = policy.defaultSandbox();
  assert.equal(sandbox.domain("blocked.example"), "deny");
  assert.equal(sandbox.domain("other.example"), "default.review");
  assert.equal(sandbox.path([join(dirs.project, ".env")]), "default.review");
  assert.equal(sandbox.path([join(dirs.project, "notes.txt")]), "default.review");
  assert.equal(sandbox.unauthenticatedSocksEndpointDecision()("127.0.0.1:45678").action, "default.review");
  assert.equal(sandbox.unauthenticatedSocksEndpointDecision(false), undefined);
  assert.deepEqual(sandbox.unixSocketPaths(), { literal: [], subtree: [], allowAll: false });

  // Empty object sandbox: {} does not fall back to "default.sandbox".
  config("global", { defaultGroup: "emptyObj", groups: { emptyObj: { sandbox: {} } } });
  policy = loadPolicy(dirs.project, false);
  sandbox = policy.defaultSandbox();
  assert.equal(sandbox.domain("example.com"), "default.review");
  assert.equal(sandbox.path([join(dirs.project, ".env")]), "default.review");
  assert.equal(sandbox.path([join(dirs.project, "notes.txt")]), "default.review");
  assert.equal(sandbox.unauthenticatedSocksEndpointDecision()("127.0.0.1:45678").action, "default.review");
  assert.equal(sandbox.unauthenticatedSocksEndpointDecision(false), undefined);
  assert.deepEqual(sandbox.unixSocketPaths(), { literal: [], subtree: [], allowAll: false });

  // Explicit empty resource objects behave the same as omitting them.
  config("global", { defaultGroup: "optOut", groups: { optOut: { sandbox: { network: {}, filesystem: {}, unixSockets: {}, unauthenticatedSocksProxy: {} } } } });
  policy = loadPolicy(dirs.project, false);
  sandbox = policy.defaultSandbox();
  assert.equal(sandbox.domain("example.com"), "default.review");
  assert.equal(sandbox.path([join(dirs.project, ".env")]), "default.review");
  assert.equal(sandbox.path([join(dirs.project, "notes.txt")]), "default.review");
  assert.equal(sandbox.unauthenticatedSocksEndpointDecision()("127.0.0.1:45678").action, "default.review");
  assert.equal(sandbox.unauthenticatedSocksEndpointDecision(false), undefined);

  // Tool routing to an empty sandbox policy does not fall back to "default.sandbox".
  config("global", {
    defaultGroup: "overlayHost",
    groups: {
      optOut: { sandbox: { network: {}, filesystem: {}, unixSockets: {}, unauthenticatedSocksProxy: {} } },
      overlayHost: { tool: { read: "optOut.sandbox" }, sandbox: "optOut.sandbox" },
    },
  });
  policy = loadPolicy(dirs.project, false);
  assert.equal(policy("read", {}), "optOut.sandbox");
  sandbox = policy.sandbox("read", {});
  assert.equal(sandbox.domain("example.com"), "default.review");
  assert.equal(sandbox.path([join(dirs.project, ".env")]), "default.review");
  assert.equal(sandbox.path([join(dirs.project, "notes.txt")]), "default.review");
  assert.equal(sandbox.unauthenticatedSocksEndpointDecision()("127.0.0.1:45678").action, "default.review");
  assert.equal(sandbox.unauthenticatedSocksEndpointDecision(false), undefined);

  // In project config, omitted resource keys in an object-valued sandbox do not fall back to the active global sandbox.
  config("global", { defaultGroup: "corpDefault", groups: { corpDefault: { sandbox: {
          network: { "corp.internal": "allow", "*": "deny" },
          filesystem: { "./**": "allow", "./corp-secret": "deny" },
          unauthenticatedSocksProxy: { "": "default.sandbox" },
        } } } });
  config("project", { defaultGroup: "projPartial", groups: { projPartial: { sandbox: {
          filesystem: { "./extra": "allow" },
        } } } });
  // Untrusted project cannot loosen global deny rules by omitting keys.
  const clampedPartial = loadPolicy(dirs.project, true).defaultSandbox();
  assert.equal(clampedPartial.domain("public.example"), "deny");
  assert.equal(clampedPartial.path([join(dirs.project, "corp-secret")]), "deny");
  // When project loosening is allowed, omitted resource keys do not fall back to the active global sandbox.
  policy = loadPolicy(dirs.project, true, { allowProjectLoosening: true });
  sandbox = policy.defaultSandbox();
  assert.equal(sandbox.domain("corp.internal"), "default.review");
  assert.equal(sandbox.domain("public.example"), "default.review");
  assert.equal(sandbox.path([join(dirs.project, "extra")]), "allow");
  assert.equal(sandbox.path([join(dirs.project, "corp-secret")]), "default.review");
  assert.equal(sandbox.unauthenticatedSocksEndpointDecision()("127.0.0.1:45678").action, "default.review");
  assert.equal(sandbox.unauthenticatedSocksEndpointDecision(false), undefined);

  // Explicit named target delegation is required to inherit rules from another provider.
  config("project", { defaultGroup: "projExplicit", groups: { projExplicit: { sandbox: {
          network: { "": "corpDefault.sandbox" },
          filesystem: { "./extra": "allow" },
          unauthenticatedSocksProxy: { "": "corpDefault.sandbox" },
        } } } });
  policy = loadPolicy(dirs.project, true, { allowProjectLoosening: true });
  sandbox = policy.defaultSandbox();
  assert.equal(sandbox.domain("corp.internal"), "allow");
  assert.equal(sandbox.domain("public.example"), "deny");
  assert.equal(sandbox.path([join(dirs.project, "extra")]), "allow");
  assert.equal(sandbox.path([join(dirs.project, "corp-secret")]), "default.review");
  assert.equal(sandbox.unauthenticatedSocksEndpointDecision(true)("127.0.0.1:45678").action, "allow");
  assert.equal(sandbox.unauthenticatedSocksEndpointDecision(false), undefined);
});

test("sandbox.filesystem uses / or /** for whole-filesystem delegation while ** keeps runtime cwd-relative glob semantics", () => {
  config("project", {});
  // "**" in sandbox.filesystem delegates only paths matching <cwd>/**, not outside paths like ~/.ssh or /outside.
  config("global", { defaultGroup: "globAndRoot", groups: { globAndRoot: { sandbox: { filesystem: { "**": "default.sandbox", "/**": "allowRead" } } }, rootSlash: { sandbox: { filesystem: { "/": "default.sandbox" } } }, rootSubtree: { sandbox: { filesystem: { "/**": "default.sandbox" } } } } });
  let sandbox = loadPolicy(dirs.project, false).defaultSandbox();
  assert.equal(sandbox.path([join(dirs.project, ".env")], true, "read"), "deny");
  assert.equal(sandbox.path([join(dirs.project, "notes.txt")], true, "write"), "allow");
  // Outside cwd, "**" does not match, so only "/**": "allowRead" applies (defers write to review).
  assert.equal(sandbox.path([join(homedir(), ".ssh", "id_rsa")], true, "read"), "allow");
  assert.equal(sandbox.path([join(homedir(), ".ssh", "id_rsa")], true, "write"), "default.review");

  // "/" and "/**" delegate the entire filesystem to the named group.
  for (const sandboxDefault of ["rootSlash", "rootSubtree"]) {
    config("global", { defaultGroup: sandboxDefault, groups: { rootSlash: { sandbox: { filesystem: { "/": "default.sandbox" } } }, rootSubtree: { sandbox: { filesystem: { "/**": "default.sandbox" } } } } });
    sandbox = loadPolicy(dirs.project, false).defaultSandbox();
    assert.equal(sandbox.path([join(dirs.project, ".env")], true, "read"), "deny");
    assert.equal(sandbox.path([join(dirs.project, "notes.txt")], true, "write"), "allow");
    assert.equal(sandbox.path([join(homedir(), ".ssh", "id_rsa")], true, "read"), "deny");
    assert.equal(sandbox.path([join(dirname(dirs.project), "outside.txt")], true, "read"), "default.review");
  }
});

test("shipped default denies common agent auth files and secret files without conflicting with runtime logs", () => {
  config("global", { defaultGroup: "withRootRead", groups: { withRootRead: { sandbox: { filesystem: { "": "default.sandbox", "/**": "allowRead" } } } } });
  config("project", {});
  const sandbox = loadPolicy(dirs.project, false).sandbox("bash", {});
  const home = homedir();
  const deniedPaths = [
    join(dirs.project, ".env.local"),
    join(dirs.project, ".env.development.local"),
    join(dirs.project, ".env.production"),
    join(dirs.project, ".env.production.local"),
    join(dirs.project, ".env.test.local"),
    join(dirs.project, ".pypirc"),
    join(dirs.project, "id_ecdsa_sk"),
    join(dirs.project, "id_ed25519_sk"),
    join(home, ".pi/agent/auth.json"),
    join(home, ".claude/.credentials.json"),
    join(home, ".claude.json"),
    join(home, ".codex/auth.json"),
    join(home, ".gemini/oauth_creds.json"),
    join(home, ".gemini/google_accounts.json"),
    join(home, ".local/share/opencode/auth.json"),
    join(home, ".config/github-copilot/hosts.json"),
    join(home, ".config/github-copilot/apps.json"),
    join(home, ".config/amp/secrets.json"),
    join(home, ".local/share/amp/secrets.json"),
    join(home, ".config/gcloud/application_default_credentials.json"),
    join(home, ".azure/accessTokens.json"),
    join(home, ".docker/config.json"),
    join(home, ".terraform.d/credentials.tfrc.json"),
    join(home, ".vault-token"),
    join(home, ".pypirc"),
    join(home, ".cargo/credentials"),
    join(home, ".cargo/credentials.toml"),
    join(home, ".gem/credentials"),
    join(home, ".git-credentials"),
    join(home, ".config/git/credentials"),
    join(home, ".pgpass"),
    join(home, ".my.cnf"),
    join(home, ".config/gh/hosts.yml"),
    join(home, ".config/glab-cli/config.yml"),
    join(home, ".config/op/config"),
    join(home, ".config/sops/age/keys.txt"),
    join(home, ".config/stripe/config.toml"),
    join(home, ".cache/huggingface/token"),
    join(home, ".huggingface/token"),
  ];
  for (const path of deniedPaths) {
    assert.equal(sandbox.path([path], true, "read"), "deny", `read ${path}`);
    assert.equal(sandbox.path([path], true, "write"), "deny", `write ${path}`);
  }
  for (const platform of ["linux", "darwin"]) {
    const compiled = buildSandboxFilesystem(sandbox, dirs.project, [], platform, platform === "darwin", [
      "/tmp",
      join(home, ".npm/_logs"),
      join(home, ".claude/debug"),
    ]);
    assert.ok(compiled.denyRead.includes(join(home, ".pi/agent/auth.json")), platform);
    assert.ok(compiled.denyRead.includes(join(home, ".claude/.credentials.json")), platform);
    assert.ok(compiled.denyWrite.includes(join(home, ".codex/auth.json")), platform);
  }
});

test("path tool prompts render exact, /*, and /** choices for files, directories, and root across TUI, Pi2 RPC, and select", { timeout: 4000 }, async () => {
  mkdirSync(join(dirs.project, "src", "nested"), { recursive: true });
  writeFileSync(join(dirs.project, "src", "a.ts"), "a");
  const askAll = { ".": "ask", "./**": "ask", "/": "ask", "/**": "ask" };
  const policy = { defaultGroup: "entry", groups: { entry: {
    tools: { read: askAll, ls: askAll, bash: "ask" },
    sandbox: { filesystem: { "/": "allow" } },
  } } };
  const opts = { installed: ["read", "ls", "bash"] };

  // TUI: file-like path, root dirname, dir-like path (existing dir, trailing slash, root), and generic bash.
  {
    const { call, dialogs } = setup(policy, "tui", true, opts);
    const fileCall = call("read", { path: "src/a.ts" });
    await setImmediate();
    assert.deepEqual([...dialogs[0].render().matchAll(/\[([a-zA-Z])\] ([^\n]+)/g)].map((m) => [m[1], m[2]]), [
      ["a", "Allow"],
      ["s", "Allow `read` in `src/a.ts` in this session"],
      ["f", "Allow `read` in `src/*` in this session"],
      ["t", "Allow `read` in `src/**` in this session"],
      ["l", "Allow `read` in this session"],
      ["d", "Deny"],
      ["r", "Deny with Reason"],
    ]);
    dialogs[0].key("d");
    assert.equal((await fileCall).block, true);

    const rootFileCall = call("read", { path: "/top.txt" });
    await setImmediate();
    assert.deepEqual([...dialogs[1].render().matchAll(/\[([a-zA-Z])\] ([^\n]+)/g)].map((m) => [m[1], m[2]]), [
      ["a", "Allow"],
      ["s", "Allow `read` in `/top.txt` in this session"],
      ["f", "Allow `read` in `/*` in this session"],
      ["t", "Allow `read` in `/**` in this session"],
      ["l", "Allow `read` in this session"],
      ["d", "Deny"],
      ["r", "Deny with Reason"],
    ]);
    dialogs[1].key("d");
    assert.equal((await rootFileCall).block, true);

    for (const [path, expectedExact, expectedChildren, expectedSubtree] of [
      ["src", "Allow `ls` in `src` in this session", "Allow `ls` in `src/*` in this session", "Allow `ls` in `src/**` in this session"],
      ["src/", "Allow `ls` in `src/` in this session", "Allow `ls` in `src/*` in this session", "Allow `ls` in `src/**` in this session"],
      ["/", "Allow `ls` in `/` in this session", "Allow `ls` in `/*` in this session", "Allow `ls` in `/**` in this session"],
    ]) {
      const idx = dialogs.length;
      const dirCall = call("ls", { path });
      await setImmediate();
      assert.deepEqual([...dialogs[idx].render().matchAll(/\[([a-zA-Z])\] ([^\n]+)/g)].map((m) => [m[1], m[2]]), [
        ["a", "Allow"],
        ["s", expectedExact],
        ["f", expectedChildren],
        ["t", expectedSubtree],
        ["l", "Allow `ls` in this session"],
        ["d", "Deny"],
        ["r", "Deny with Reason"],
      ]);
      dialogs[idx].key("d");
      assert.equal((await dirCall).block, true);
    }

    const bashIdx = dialogs.length;
    const bashCall = call("sandbox_bash", { command: "echo hi" });
    await setImmediate();
    assert.deepEqual([...dialogs[bashIdx].render().matchAll(/\[([a-zA-Z])\] ([^\n]+)/g)].map((m) => [m[1], m[2]]), [
      ["a", "Allow"],
      ["s", sessionChoice],
      ["l", "Allow `bash` in this session"],
      ["d", "Deny"],
      ["r", "Deny with Reason"],
    ]);
    dialogs[bashIdx].key("d");
    assert.equal((await bashCall).block, true);
  }

  // Pi2 RPC (__pi_ask__) and non-TUI select render the same dynamic labels.
  {
    process.env[scopeKey] = "/mock/pi2-scope.json";
    const { call, dialogs } = setup(policy, "rpc", true, opts);
    const pending = call("read", { path: "src/a.ts" });
    await setImmediate();
    assert.equal(dialogs[0].title, "__pi_ask__");
    assert.deepEqual(JSON.parse(dialogs[0].options[0]).questions[0].options.map((o) => o.label), [
      "Allow",
      "Allow `read` in `src/a.ts` in this session",
      "Allow `read` in `src/*` in this session",
      "Allow `read` in `src/**` in this session",
      "Allow `read` in this session",
      "Deny",
    ]);
    dialogs[0].resolve(askOption(dialogs[0], 6));
    assert.equal((await pending).block, true);
  }
  {
    delete process.env[scopeKey];
    const { call, dialogs } = setup(policy, "rpc", true, opts);
    const pending = call("ls", { path: "src/" });
    await setImmediate();
    assert.deepEqual(dialogs[0].options, [
      "Allow",
      "Allow `ls` in `src/` in this session",
      "Allow `ls` in `src/*` in this session",
      "Allow `ls` in `src/**` in this session",
      "Allow `ls` in this session",
      "Deny",
      "Deny with Reason",
    ]);
    dialogs[0].resolve("Deny");
    assert.equal((await pending).block, true);
  }
});

test("path tool /* and /** session grants scope direct children vs subtrees and respect explicit deny", { timeout: 4000 }, async () => {
  mkdirSync(join(dirs.project, "src", "sub", "deep"), { recursive: true });
  writeFileSync(join(dirs.project, "src", "a.ts"), "a");
  writeFileSync(join(dirs.project, "src", "b.ts"), "b");
  writeFileSync(join(dirs.project, "src", "secret.ts"), "secret");
  writeFileSync(join(dirs.project, "src", "sub", "c.ts"), "c");
  writeFileSync(join(dirs.project, "src", "sub", "secret.ts"), "secret");
  const policy = { defaultGroup: "entry", groups: { entry: {
    tools: {
      read: { "src/secret.ts": "deny", "src/sub/secret.ts": "deny", "./**": "ask" },
      ls: { "src/sub/secret": "deny", ".": "ask", "./**": "ask" },
    },
    sandbox: { filesystem: { "/": "allow" } },
  } } };
  const opts = { installed: ["read", "ls"] };

  // File-like /* grant: matches direct sibling, NOT nested child; explicit deny still wins.
  {
    const { call, dialogs } = setup(policy, "tui", true, opts);
    const first = call("read", { path: "src/a.ts" });
    await setImmediate();
    dialogs[0].key("f");
    assert.equal(await first, undefined);
    assert.equal(await call("read", { path: "src/b.ts" }), undefined);
    assert.equal(dialogs.length, 1);
    assert.match((await call("read", { path: "src/secret.ts" })).reason, /Permission policy denied read/);

    const nested = call("read", { path: "src/sub/c.ts" });
    await setImmediate();
    assert.equal(dialogs.length, 2);
    dialogs[1].key("d");
    assert.equal((await nested).block, true);
  }

  // File-like /** grant: matches nested child; explicit deny still wins.
  {
    const { call, dialogs } = setup(policy, "tui", true, opts);
    const first = call("read", { path: "src/a.ts" });
    await setImmediate();
    dialogs[0].key("t");
    assert.equal(await first, undefined);
    assert.equal(await call("read", { path: "src/b.ts" }), undefined);
    assert.equal(await call("read", { path: "src/sub/c.ts" }), undefined);
    assert.equal(dialogs.length, 1);
    assert.match((await call("read", { path: "src/sub/secret.ts" })).reason, /Permission policy denied read/);
  }

  // Dir-like /* and /** grants on ls.
  {
    const { call, dialogs } = setup(policy, "tui", true, opts);
    const first = call("ls", { path: "src/" });
    await setImmediate();
    dialogs[0].key("f");
    assert.equal(await first, undefined);
    assert.equal(await call("ls", { path: "src/sub" }), undefined);
    assert.equal(dialogs.length, 1);
    const deep = call("ls", { path: "src/sub/deep" });
    await setImmediate();
    assert.equal(dialogs.length, 2);
    dialogs[1].key("d");
    assert.equal((await deep).block, true);
  }
  {
    const { call, dialogs } = setup(policy, "tui", true, opts);
    const first = call("ls", { path: "src" });
    await setImmediate();
    dialogs[0].key("t");
    assert.equal(await first, undefined);
    assert.equal(await call("ls", { path: "src/sub/deep" }), undefined);
    assert.equal(dialogs.length, 1);
    assert.match((await call("ls", { path: "src/sub/secret" })).reason, /Permission policy denied ls/);
  }
});

test("sandbox filesystem prompts filter impossible and policy-denied choices and support lowercase hotkeys", { timeout: 4000 }, async () => {
  mkdirSync(join(dirs.project, "work", "sub"), { recursive: true });
  mkdirSync(join(dirs.project, "ro-dir"), { recursive: true });
  mkdirSync(join(dirs.project, "denied-dir"), { recursive: true });
  const workDir = join(dirs.project, "work");
  const workFile = join(workDir, "a.txt");
  const roDir = join(dirs.project, "ro-dir");
  const roFile = join(roDir, "a.txt");
  const deniedDir = join(dirs.project, "denied-dir");
  const deniedDirFile = join(deniedDir, "a.txt");
  writeFileSync(workFile, "work");
  writeFileSync(roFile, "ro");
  writeFileSync(deniedDirFile, "denied-dir");

  const { call, dialogs } = setup({ defaultGroup: "entry", groups: { entry: {
    tools: { read: "pass", write: { "./**": "pass" }, ls: "pass" },
    sandbox: { filesystem: {
      "/": "ask",
      "work": "ask",
      "ro-dir": "deny",
      "ro-dir/a.txt": "ask",
      "denied-dir": "deny",
      "denied-dir/a.txt": "ask",
    } },
  } } }, "tui", true, { installed: ["read", "write", "ls"] });

  // 1. Read on file where read/write on target and dirname are ask -> ONLY read choices (never read and write).
  const r1 = call("read", { path: "work/a.txt" });
  await setImmediate();
  assert.deepEqual([...dialogs[0].render(300).matchAll(/\[([a-zA-Z])\] ([^\n]+)/g)].map((m) => [m[1], m[2]]), [
    ["a", `Allow read from \`${workFile}\``],
    ["s", `Allow read from \`${workFile}\` in this session`],
    ["f", `Allow read from \`${workDir}/*\` in this session`],
    ["t", `Allow read from \`${workDir}/**\` in this session`],
    ["d", "Deny"],
    ["r", "Deny with Reason"],
  ]);
  dialogs[0].key("d");
  assert.equal((await r1).block, true);

  // 2. Write on file -> omits all read-only choices, keeps read and write choices.
  const w1 = call("write", { path: "work/a.txt", content: "updated" });
  await setImmediate();
  assert.deepEqual([...dialogs[1].render(300).matchAll(/\[([a-zA-Z])\] ([^\n]+)/g)].map((m) => [m[1], m[2]]), [
    ["w", `Allow read and write in \`${workFile}\``],
    ["e", `Allow read and write in \`${workFile}\` in this session`],
    ["c", `Allow read and write in \`${workDir}/*\` in this session`],
    ["b", `Allow read and write in \`${workDir}/**\` in this session`],
    ["d", "Deny"],
    ["r", "Deny with Reason"],
  ]);
  dialogs[1].key("d");
  assert.equal((await w1).block, true);

  // 3. Read on dir-like path -> uses <path> as base directory for /* and /**, read-only choices only.
  const d1 = call("ls", { path: "work" });
  await setImmediate();
  assert.deepEqual([...dialogs[2].render(300).matchAll(/\[([a-zA-Z])\] ([^\n]+)/g)].map((m) => [m[1], m[2]]), [
    ["a", `Allow read from \`${workDir}\``],
    ["s", `Allow read from \`${workDir}\` in this session`],
    ["f", `Allow read from \`${workDir}/*\` in this session`],
    ["t", `Allow read from \`${workDir}/**\` in this session`],
    ["d", "Deny"],
    ["r", "Deny with Reason"],
  ]);
  dialogs[2].key("d");
  assert.equal((await d1).block, true);

  // 4. Write on file whose dirname denies write (allowRead) -> omits c/b, keeps w/e.
  const w2 = call("write", { path: "ro-dir/a.txt", content: "updated" });
  await setImmediate();
  assert.deepEqual([...dialogs[3].render(300).matchAll(/\[([a-zA-Z])\] ([^\n]+)/g)].map((m) => [m[1], m[2]]), [
    ["w", `Allow read and write in \`${roFile}\``],
    ["e", `Allow read and write in \`${roFile}\` in this session`],
    ["d", "Deny"],
    ["r", "Deny with Reason"],
  ]);
  dialogs[3].key("d");
  assert.equal((await w2).block, true);

  // 5. Read on file whose dirname is denied -> omits f/t, read-only choices only.
  const r3 = call("read", { path: "denied-dir/a.txt" });
  await setImmediate();
  assert.deepEqual([...dialogs[4].render(300).matchAll(/\[([a-zA-Z])\] ([^\n]+)/g)].map((m) => [m[1], m[2]]), [
    ["a", `Allow read from \`${deniedDirFile}\``],
    ["s", `Allow read from \`${deniedDirFile}\` in this session`],
    ["d", "Deny"],
    ["r", "Deny with Reason"],
  ]);
  dialogs[4].key("d");
  assert.equal((await r3).block, true);

  // 6. Lowercase hotkey "e" on a write prompt selects read/write session grant covering both write and read.
  const w3 = call("write", { path: "work/a.txt", content: "updated" });
  await setImmediate();
  dialogs[5].key("e");
  assert.equal(await w3, undefined);
  assert.equal(await call("write", { path: "work/a.txt", content: "again" }), undefined);
  assert.equal(await call("write", { path: "work/a.txt", content: "rw", sandboxAccess: { filesystem: [{ path: "work/a.txt", kind: "read" }] } }), undefined);
  assert.equal(dialogs.length, 6);
});

test("TUI and pi2.nvim __pi_ask__ have full choice parity for sandbox filesystem and path tool prompts", { timeout: 4000 }, async () => {
  mkdirSync(join(dirs.project, "parity"), { recursive: true });
  const targetFile = join(dirs.project, "parity", "a.txt");
  writeFileSync(targetFile, "hello");

  const sandboxPolicy = { defaultGroup: "entry", groups: { entry: {
    tools: { read: "pass", write: "pass" },
    sandbox: { filesystem: { "parity": "ask" } },
  } } };
  const pathToolPolicy = { defaultGroup: "entry", groups: { entry: {
    tools: { read: { "./**": "ask" } },
    sandbox: { filesystem: { "/": "allow" } },
  } } };
  const opts = { installed: ["read", "write"] };

  const captureTuiLabels = async (policy, toolName, input) => {
    delete process.env[scopeKey];
    const { call, dialogs } = setup(policy, "tui", true, opts);
    const pending = call(toolName, input);
    await setImmediate();
    const labels = [...dialogs[0].render(300).matchAll(/\[([a-zA-Z])\] ([^\n]+)/g)].map((m) => m[2]);
    dialogs[0].key("d");
    assert.equal((await pending).block, true);
    return labels;
  };
  const capturePi2Labels = async (policy, toolName, input) => {
    process.env[scopeKey] = "/mock/pi2-scope.json";
    try {
      const { call, dialogs } = setup(policy, "rpc", true, opts);
      const pending = call(toolName, input);
      await setImmediate();
      assert.equal(dialogs[0].title, "__pi_ask__");
      const labels = JSON.parse(dialogs[0].options[0]).questions[0].options.map((o) => o.label);
      dialogs[0].resolve(askOption(dialogs[0], labels.indexOf("Deny") + 1));
      assert.equal((await pending).block, true);
      return labels;
    } finally {
      delete process.env[scopeKey];
    }
  };

  // 1. Read-only sandbox filesystem prompt: identical choices (minus Deny with Reason) and zero read-and-write options.
  const tuiReadFs = await captureTuiLabels(sandboxPolicy, "read", { path: "parity/a.txt" });
  const pi2ReadFs = await capturePi2Labels(sandboxPolicy, "read", { path: "parity/a.txt" });
  assert.deepEqual(pi2ReadFs, tuiReadFs.filter((label) => label !== "Deny with Reason"));
  assert.equal(pi2ReadFs.some((label) => /read and write/i.test(label)), false);

  // 2. Write sandbox filesystem prompt: identical choices (minus Deny with Reason) and read-and-write options present.
  const tuiWriteFs = await captureTuiLabels(sandboxPolicy, "write", { path: "parity/a.txt", content: "next" });
  const pi2WriteFs = await capturePi2Labels(sandboxPolicy, "write", { path: "parity/a.txt", content: "next" });
  assert.deepEqual(pi2WriteFs, tuiWriteFs.filter((label) => label !== "Deny with Reason"));
  assert.equal(pi2WriteFs.filter((label) => label !== "Deny").every((label) => /read and write/i.test(label)), true);

  // 3. Path tool prompt: identical choices (minus Deny with Reason).
  const tuiPathTool = await captureTuiLabels(pathToolPolicy, "read", { path: "parity/a.txt" });
  const pi2PathTool = await capturePi2Labels(pathToolPolicy, "read", { path: "parity/a.txt" });
  assert.deepEqual(pi2PathTool, tuiPathTool.filter((label) => label !== "Deny with Reason"));
});

test("sandbox filesystem write session grants cover read and write and /* vs /** match direct files vs subtrees and missing parents", { timeout: 5000 }, async (t) => {
  mkdirSync(join(dirs.project, "box", "sub"), { recursive: true });
  writeFileSync(join(dirs.project, "box", "a.txt"), "a");
  writeFileSync(join(dirs.project, "box", "b.txt"), "b");
  writeFileSync(join(dirs.project, "box", "secret.txt"), "secret");
  writeFileSync(join(dirs.project, "box", "sub", "c.txt"), "c");

  // 1. One-time [w] and session [e] on sandbox_bash write prompt grant write (and session [e] covers subsequent read too).
  const calls = [];
  const initialize = await permissionWithSandboxedBash((grants) => {
    calls.push(grants.map((g) => ({ ...g })));
    throw testExecutorError();
  });
  {
    const { executeApproved, nextDialog } = setup({ defaultGroup: "entry", groups: { entry: {
      tools: { bash: "pass" },
      sandbox: { filesystem: { "box": "ask" } },
    } } }, "tui", true, { initialize });
    const writeInput = { command: "true", sandboxAccess: { filesystem: [{ path: "box/a.txt", kind: "write" }] } };
    const firstDialog = nextDialog(t.signal);
    const firstFail = assert.rejects(executeApproved("sandbox_bash", writeInput), /fixture permissions/);
    (await firstDialog).key("w");
    await firstFail;
    assert.deepEqual(calls.at(-1), [{ kind: "write", path: join(dirs.project, "box", "a.txt"), directory: false }]);

    const secondDialog = nextDialog(t.signal);
    const secondFail = assert.rejects(executeApproved("sandbox_bash", writeInput), /fixture permissions/);
    (await secondDialog).key("e");
    await secondFail;
    assert.deepEqual(calls.at(-1), [{ kind: "write", path: join(dirs.project, "box", "a.txt"), directory: false }]);

    // Subsequent read and write requests on the same path use the recorded session grants without prompting.
    const readInput = { command: "true", sandboxAccess: { filesystem: [{ path: "box/a.txt", kind: "read" }] } };
    await assert.rejects(executeApproved("sandbox_bash", readInput), /fixture permissions/);
    assert.deepEqual(calls.at(-1), [{ kind: "read", path: join(dirs.project, "box", "a.txt"), directory: false }]);
    await assert.rejects(executeApproved("sandbox_bash", writeInput), /fixture permissions/);
    assert.deepEqual(calls.at(-1), [{ kind: "write", path: join(dirs.project, "box", "a.txt"), directory: false }]);
  }

  // 2. Sandbox /* matches direct file children (NOT subdirectories, NOT nested files) and respects explicit deny.
  {
    const { call, dialogs } = setup({ defaultGroup: "entry", groups: { entry: {
      tools: { read: "pass", ls: "pass" },
      sandbox: { filesystem: { "box": "ask", "box/secret.txt": "deny" } },
    } } }, "tui", true, { installed: ["read", "ls"] });
    const first = call("read", { path: "box/a.txt" });
    await setImmediate();
    dialogs[0].key("f");
    assert.equal(await first, undefined);
    assert.equal(await call("read", { path: "box/b.txt" }), undefined);
    assert.equal(dialogs.length, 1);
    assert.match((await call("read", { path: "box/secret.txt" })).reason, /Sandbox policy denied read/);

    // Subdirectory at distance 1 does NOT match /*.
    const dirCall = call("read", { path: "box/sub" });
    await setImmediate();
    assert.equal(dialogs.length, 2);
    dialogs[1].key("d");
    assert.equal((await dirCall).block, true);

    // Nested file at distance 2 does NOT match /*.
    const nestedCall = call("read", { path: "box/sub/c.txt" });
    await setImmediate();
    assert.equal(dialogs.length, 3);
    dialogs[2].key("d");
    assert.equal((await nestedCall).block, true);

    // Dir-like /* on ls allows current call and matches direct file children of box.
    const lsDir = call("ls", { path: "box" });
    await setImmediate();
    assert.equal(dialogs.length, 4);
    dialogs[3].key("f");
    assert.equal(await lsDir, undefined);
    assert.equal(await call("ls", { path: "box/a.txt" }), undefined);
    assert.equal(dialogs.length, 4);
  }

  // 3. Sandbox /** matches nested files AND missing write parents for write.
  {
    const { executeApproved, nextDialog, dialogs } = setup({ defaultGroup: "entry", groups: { entry: {
      tools: { write: { "./**": "pass" } },
      sandbox: { filesystem: { "box": "ask" } },
    } } }, "tui", true, { installed: ["write"] });
    const shown = nextDialog(t.signal);
    const first = executeApproved("write", { path: "box/a.txt", content: "first" });
    (await shown).key("b");
    await first;
    // Nested file inside new missing parent directories succeeds without prompting.
    await executeApproved("write", { path: "box/new-parent/deep/created.txt", content: "nested" });
    assert.equal(readFileSync(join(dirs.project, "box", "new-parent", "deep", "created.txt"), "utf8"), "nested");
    assert.equal(dialogs.length, 1);
  }
});

test("subagent relay forwards path tool /* and sandbox read/write and /** session grants", { ...relayTestOptions, timeout: 6000 }, async (t) => {
  mkdirSync(join(dirs.project, "shared", "sub"), { recursive: true });
  writeFileSync(join(dirs.project, "shared", "a.txt"), "a");
  writeFileSync(join(dirs.project, "shared", "b.txt"), "b");
  writeFileSync(join(dirs.project, "shared", "sub", "c.txt"), "c");

  const root = setup({ defaultGroup: "entry", groups: { entry: {
    tools: { read: { "./**": "ask" }, write: { "./**": "pass" } },
    sandbox: { filesystem: { "shared": "ask" } },
  } } }, "tui", true, { installed: ["read", "write"] });
  const rootId = root.startRelay(t);
  const child = localChild(rootId, { installed: ["read", "write"] });
  const sibling = localChild(rootId, { installed: ["read", "write"] });

  // 1. Child read triggers sandbox read prompt then tool prompt on root TUI.
  const fsShown = root.nextDialog(t.signal);
  const childRead = child.call("read", { path: "shared/a.txt" });
  const fsDialog = await fsShown;
  const toolShown = root.nextDialog(t.signal);
  // Choose [t] Allow read from <shared>/** in this session.
  fsDialog.key("t");
  const toolDialog = await toolShown;
  // Choose [f] Allow read in shared/* in this session.
  toolDialog.key("f");
  assert.equal(await childRead, undefined);

  // 2. Sibling inherits both: direct child read succeeds without any prompt.
  assert.equal(await sibling.call("read", { path: "shared/b.txt" }), undefined);
  assert.equal(root.dialogs.length, 2);

  // 3. Sibling nested read inherits sandbox /** grant, so only tool prompt appears (because tool grant was /*).
  const nestedToolShown = root.nextDialog(t.signal);
  const nestedRead = sibling.call("read", { path: "shared/sub/c.txt" });
  const nestedToolDialog = await nestedToolShown;
  assert.match(nestedToolDialog.render(300), /Allow `read` in `shared\/sub\/c\.txt` in this session/);
  nestedToolDialog.key("a");
  assert.equal(await nestedRead, undefined);
  assert.equal(root.dialogs.length, 3);

  // 4. Child write triggers sandbox write prompt (read /** did not grant write); choosing [b] grants read/write /** for sibling too.
  const writeFsShown = root.nextDialog(t.signal);
  const childWrite = child.call("write", { path: "shared/sub/new.txt", content: "new" });
  const writeFsDialog = await writeFsShown;
  writeFsDialog.key("b");
  assert.equal(await childWrite, undefined);
  assert.equal(await sibling.call("write", { path: "shared/sub/other.txt", content: "other" }), undefined);
  assert.equal(root.dialogs.length, 4);
});

test("FFF sandbox prompts omit read/write and omit /* /** for index access", { ...relayTestOptions, timeout: 4000 }, async (t) => {
  mkdirSync(join(dirs.project, "docs"), { recursive: true });
  writeFileSync(join(dirs.project, "docs", "guide.md"), "guide");
  const root = setup({ defaultGroup: "entry", groups: { entry: {
    tools: { read: "pass" },
    sandbox: { filesystem: { ".": "ask" } },
  } } }, "tui");
  const rootId = root.startRelay(t);
  const state = await requestSessionState(rootId, [], t.signal);
  const policy = loadPolicy(dirs.project, true);
  const selection = policy.sandbox("fffind", {}, state.rules).selection;

  // FFF index access: read-only, no /* or /** choices.
  const indexShown = root.nextDialog(t.signal);
  const indexReq = requestScopedApproval(rootId, {
    cwd: dirs.project,
    tool: "sandbox read",
    input: { tool: "sandbox_fffind", target: dirs.project, reason: "Index workspace" },
    sessionDescription: "",
    scope: { kind: "filesystem", tool: "sandbox_fffind", path: ".", selection, policy: policy.grantPolicy, fffAccess: "index" },
    version: state.version,
    filesystemCapabilities: { writeTarget: false, dirRead: true, dirWrite: false },
  }, 0, t.signal);
  const indexDialog = await indexShown;
  assert.deepEqual([...indexDialog.render(300).matchAll(/\[([a-zA-Z])\] ([^\n]+)/g)].map((m) => [m[1], m[2]]), [
    ["a", `Allow read from \`${dirs.project}\``],
    ["s", `Allow read from \`${dirs.project}\` in this session`],
    ["d", "Deny"],
    ["r", "Deny with Reason"],
  ]);
  indexDialog.key("d");
  assert.equal(await indexReq, undefined);

  // FFF explicit file access: read-only, WITH read-only /* and /** choices (no read/write).
  const guide = join(dirs.project, "docs", "guide.md");
  const docsDir = join(dirs.project, "docs");
  const explicitShown = root.nextDialog(t.signal);
  const explicitReq = requestScopedApproval(rootId, {
    cwd: dirs.project,
    tool: "sandbox read",
    input: { tool: "sandbox_fffind", target: guide, reason: "Read guide" },
    sessionDescription: "",
    scope: { kind: "filesystem", tool: "sandbox_fffind", path: "docs/guide.md", selection, policy: policy.grantPolicy, fffAccess: "explicit" },
    version: state.version,
    filesystemCapabilities: { writeTarget: false, dirRead: true, dirWrite: false },
  }, 0, t.signal);
  const explicitDialog = await explicitShown;
  assert.deepEqual([...explicitDialog.render(300).matchAll(/\[([a-zA-Z])\] ([^\n]+)/g)].map((m) => [m[1], m[2]]), [
    ["a", `Allow read from \`${guide}\``],
    ["s", `Allow read from \`${guide}\` in this session`],
    ["f", `Allow read from \`${docsDir}/*\` in this session`],
    ["t", `Allow read from \`${docsDir}/**\` in this session`],
    ["d", "Deny"],
    ["r", "Deny with Reason"],
  ]);
  explicitDialog.key("d");
  assert.equal(await explicitReq, undefined);
});

test('"" universal group fallback works across sandbox resources, tool argument maps, and top-level tools', () => {
  config("project", {});
  // 1. "" in all four sandbox resource maps, including "": "default.sandbox" + "/**": "allowRead" coexistence.
  config("global", { defaultGroup: "entry", groups: { extra: { sandbox: {
          network: { "extra.example": "deny" },
          filesystem: { "./extra-secret": "deny", "src/*/**": "allowRead" },
          unixSockets: { "extra-sock/**": "deny" },
          unauthenticatedSocksProxy: { "127.0.0.1:4600": "deny" },
        } }, entry: { sandbox: {
          network: { "": "default.sandbox", "blocked.example": "deny" },
          filesystem: { "": "default.sandbox", "/**": "allowRead", "./custom": "extra.sandbox" },
          unixSockets: { "": "default.sandbox", "custom-sock/**": "extra.sandbox" },
          unauthenticatedSocksProxy: { "": "default.sandbox", "127.0.0.1:4601": "deny" },
        } } } });
  let policy = loadPolicy(dirs.project, false);
  let sandbox = policy.defaultSandbox();
  assert.equal(sandbox.domain("example.com"), "default.review");
  assert.equal(sandbox.domain("blocked.example"), "deny");
  assert.equal(sandbox.path([join(dirs.project, "notes.txt")], true, "read"), "allow");
  assert.equal(sandbox.path([join(dirs.project, "notes.txt")], true, "write"), "allow");
  assert.equal(sandbox.path([join(dirs.project, ".env")], true, "read"), "deny");
  assert.equal(sandbox.path(["/outside/file.txt"], true, "read"), "allow");
  assert.equal(sandbox.path(["/outside/file.txt"], true, "write"), "default.review");
  assert.equal(sandbox.unauthenticatedSocksEndpointDecision()("127.0.0.1:45678").action, "allow");
  assert.equal(sandbox.unauthenticatedSocksEndpointDecision()("127.0.0.1:4601").action, "deny");
  assert.equal(sandbox.unauthenticatedSocksEndpointDecision(false)("127.0.0.1:4601").action, "deny");
  assert.doesNotThrow(() => sandbox.assertUnaliasedFilesystemRules());
  assert.ok(!sandbox.filesystemRoots().includes(dirs.project) || sandbox.filesystemRoots().includes(dirs.project));
  assert.equal(sandbox.hasExactLiteralReadAsk(join(dirs.project, "notes.txt")), false);

  // 2. "" in top-level tools as alias for "**" (terminal action, group name, specificity, and object-valued).
  config("global", { defaultGroup: "entry", groups: { base: { tool: { "plugin/task": "allow", bash: { "echo hi": "allow" }, read: { "docs/a.md": "allow" }, codemode: { "return 1;": "allow" } } }, entry: { tool: {
          "": "deny",
          "*": "allow",
        } } } });
  policy = loadPolicy(dirs.project, false);
  // "*" has specificity [1, 0, 1, 0], "" (alias for "**") has [1, 1, 0, 0] -> "*" beats "" on simple names.
  assert.equal(policy("simple", {}), "allow");
  // "" matches names containing "/" (unlike "*").
  assert.equal(policy("plugin/task", {}), "deny");

  // "" and "**" tie at [1, 1, 0, 0] (deny wins over allow).
  config("global", { defaultGroup: "tie", groups: { tie: { tool: { "": "allow", "**": "deny" } }, tieReverse: { tool: { "": "deny", "**": "allow" } } } });
  assert.equal(loadPolicy(dirs.project, false)("plugin/task", {}), "deny");
  config("global", { defaultGroup: "tieReverse", groups: { tieReverse: { tool: { "": "deny", "**": "allow" } } } });
  assert.equal(loadPolicy(dirs.project, false)("plugin/task", {}), "deny");

  // Object-valued "" in top-level tools behaves like "**" for path, command, and codemode tools.
  config("global", { defaultGroup: "objTools", groups: { base: { tool: { "": "deny" } }, objTools: { tool: { "": { "docs/**": "allow", "echo *": "allow", "return 1;": "allow", "": "base.tool" } } } } });
  policy = loadPolicy(dirs.project, false);
  assert.equal(policy("read", { path: "docs/a.md" }), "allow");
  assert.equal(policy("read", { path: "other.md" }), "deny");
  assert.equal(policy("bash", { command: "echo hi" }), "allow");
  assert.equal(policy("bash", { command: "ls -la" }), "deny");
  assert.equal(policy("codemode", { code: "return 1;" }), "allow");
  assert.equal(policy("codemode", { code: "return 2;" }), "deny");
  assert.equal(policy("codemode", { code: "" }), "deny");
});

test('"" fallback accepts terminal actions across tool argument and sandbox maps, and keeps rejecting empty/whitespace keys', () => {
  config("project", {});
  // tools.read (path tool): exact/glob/** beat "", "" ties with string shorthand, invalid path safety, symlink alias guard, allowRead parse error.
  config("global", { defaultGroup: "g", groups: { g: { tool: {
          read: {
            "exact.txt": "allow",
            "docs/*.md": "ask",
            "**": "default.sandbox",
            "": "deny",
          },
        } } } });
  let policy = loadPolicy(dirs.project, false);
  assert.equal(policy("read", { path: "exact.txt" }), "allow");
  assert.equal(policy("read", { path: "docs/a.md" }), "ask");
  assert.equal(policy("read", { path: "other/file.txt" }), "default.sandbox");

  // "" beats nothing else when no glob matches (e.g. outside cwd relative glob), and ties with string shorthand.
  config("global", { defaultGroup: "g", groups: { g: { tool: { read: { "docs/**": "allow", "": "deny" } } } } });
  policy = loadPolicy(dirs.project, false);
  assert.equal(policy("read", { path: "docs/a.md" }), "allow");
  assert.equal(policy("read", { path: "other.txt" }), "deny");
  // Invalid path fails closed when "" is a restriction ("deny"), and does not match when "" is "allow".
  assert.equal(policy("read", { path: "bad\0path" }), "deny");
  config("global", { defaultGroup: "g", groups: { g: { tool: { read: { "": "allow" } } } } });
  policy = loadPolicy(dirs.project, false);
  assert.equal(policy("read", { path: "any.txt" }), "allow");
  assert.equal(policy("read", { path: "bad\0path" }), "default.review");

  // "" ties with string shorthand (deny wins tie-break over allow).
  config("global", { defaultGroup: "g", groups: { g: { tool: { read: { "": "allow" }, "*": "shorthand.tool" } }, shorthand: { tool: { read: "deny" } } } });
  policy = loadPolicy(dirs.project, false);
  assert.equal(policy("read", { path: "any.txt" }), "deny");

  // Symlink alias guard: linked deny beats "" allow.
  mkdirSync(join(dirs.project, "secret"), { recursive: true });
  mkdirSync(join(dirs.project, "public"), { recursive: true });
  writeFileSync(join(dirs.project, "secret", "key.txt"), "top-secret");
  symlinkSync(join(dirs.project, "secret", "key.txt"), join(dirs.project, "public", "link.txt"));
  config("global", { defaultGroup: "g", groups: { g: { tool: { read: { "secret/**": "deny", "": "allow" } } } } });
  policy = loadPolicy(dirs.project, false);
  assert.equal(policy("read", { path: "public/link.txt" }), "deny");

  // allowRead on tool rules is rejected at config load time.
  config("global", { defaultGroup: "g", groups: { g: { tool: { read: { "ok.txt": "allow", "": "allowRead" } } } } });
  assert.throws(() => loadPolicy(dirs.project, false), /allowRead is only valid in sandbox filesystem rules/);

  // tools.bash (command tool): exact/glob/** beat "", missing/non-string command hits "".
  config("global", { defaultGroup: "g", groups: { g: { tool: {
          bash: {
            "echo hi": "allow",
            "echo *": "ask",
            "**": "default.sandbox",
            "": "deny",
          },
        } } } });
  policy = loadPolicy(dirs.project, false);
  assert.equal(policy("bash", { command: "echo hi" }), "allow");
  assert.equal(policy("bash", { command: "echo world" }), "ask");
  assert.equal(policy("bash", { command: "ls -la" }), "default.sandbox");
  assert.equal(policy("bash", {}), "deny");
  assert.equal(policy("bash", { command: 123 }), "deny");

  config("global", { defaultGroup: "g", groups: { g: { tool: { bash: { "echo *": "allow", "": "deny" } } } } });
  policy = loadPolicy(dirs.project, false);
  assert.equal(policy("bash", { command: "echo hi" }), "allow");
  assert.equal(policy("bash", { command: "ls" }), "deny");
  assert.equal(policy("bash", { command: "" }), "deny");

  // tools.codemode: exact source beats "", empty source "" hits "".
  config("global", { defaultGroup: "g", groups: { g: { tool: { codemode: { "return 1;": "allow", "": "deny" } } } } });
  policy = loadPolicy(dirs.project, false);
  assert.equal(policy("codemode", { code: "return 1;" }), "allow");
  assert.equal(policy("codemode", { code: "return 2;" }), "deny");
  assert.equal(policy("codemode", { code: "" }), "deny");

  // sandbox.network: exact and *.example.com beat "", "" ties with "*"/shorthand, allowRead throws at parse time.
  config("global", { defaultGroup: "g", groups: { g: { sandbox: {
          network: {
            "api.example.com": "allow",
            "*.example.com": "ask",
            "": "deny",
          },
        } } } });
  let sandbox = loadPolicy(dirs.project, false).defaultSandbox();
  assert.equal(sandbox.domain("api.example.com"), "allow");
  assert.equal(sandbox.domain("sub.example.com"), "ask");
  assert.equal(sandbox.domain("other.test"), "deny");

  // "" ties with "*" (deny beats allow on tie).
  config("global", { defaultGroup: "overlay", groups: { g: { sandbox: { network: { "": "allow" } } }, overlay: { sandbox: { network: { "": "g.sandbox", "*": "deny" } } } } });
  sandbox = loadPolicy(dirs.project, false).defaultSandbox();
  assert.equal(sandbox.domain("other.test"), "deny");

  // allowRead on sandbox.network "" is rejected at config load time.
  config("global", { defaultGroup: "g", groups: { g: { sandbox: { network: { "ok.example": "allow", "": "allowRead" } } } } });
  assert.throws(() => loadPolicy(dirs.project, false), /allowRead is only valid in sandbox filesystem rules/);

  // sandbox.filesystem: glob, literal, and user "/"/"/**" beat ""; "" beats built-in "/"; allowRead works; buildSandboxFilesystem compiles correctly.
  config("global", { defaultGroup: "g", groups: { g: { sandbox: {
          filesystem: {
            "src/*.secret": "deny",
            "src": "allow",
            "/": "ask",
            "": "allow",
          },
        } } } });
  sandbox = loadPolicy(dirs.project, false).defaultSandbox();
  assert.equal(sandbox.path([join(dirs.project, "src", "a.secret")], true, "read"), "deny");
  assert.equal(sandbox.path([join(dirs.project, "src", "a.ts")], true, "write"), "allow");
  assert.equal(sandbox.path(["/nonexistent-root-check"], false, "read"), "ask");

  config("global", { defaultGroup: "g", groups: { g: { sandbox: {
          filesystem: {
            "/**": "allowRead",
            "": "deny",
          },
        } } } });
  sandbox = loadPolicy(dirs.project, false).defaultSandbox();
  assert.equal(sandbox.path(["/nonexistent-root-check"], false, "read"), "allow");
  assert.equal(sandbox.path(["/nonexistent-root-check"], false, "write"), "deny");

  // "" beats built-in "/" baseline.
  config("global", { defaultGroup: "overlay", groups: { overlay: { sandbox: { filesystem: { "": "deny" } } } } });
  sandbox = loadPolicy(dirs.project, false).defaultSandbox();
  assert.equal(sandbox.path(["/nonexistent-root-check"], false, "read"), "deny");

  // "" as allowRead allows read and defers write to review, and compiles without denyRead:["/"] or allowWrite:["/"].
  config("global", { defaultGroup: "g", groups: { g: { sandbox: { filesystem: { "": "allowRead" } } } } });
  sandbox = loadPolicy(dirs.project, false).defaultSandbox();
  assert.equal(sandbox.path(["/nonexistent-root-check"], false, "read"), "allow");
  assert.equal(sandbox.path(["/nonexistent-root-check"], false, "write"), "default.review");
  let compiled = buildSandboxFilesystem(sandbox, dirs.project, [], "linux");
  assert.ok(!compiled.denyRead.includes("/"));
  assert.ok(!compiled.allowWrite.includes("/"));

  // "" as allow compiles with allowWrite containing "/".
  config("global", { defaultGroup: "g", groups: { g: { sandbox: { filesystem: { "": "allow" } } } } });
  sandbox = loadPolicy(dirs.project, false).defaultSandbox();
  compiled = buildSandboxFilesystem(sandbox, dirs.project, [], "linux");
  assert.ok(compiled.allowWrite.includes("/"));

  // "" as deny compiles with denyRead containing "/".
  config("global", { defaultGroup: "g", groups: { g: { sandbox: { filesystem: { "": "deny" } } } } });
  sandbox = loadPolicy(dirs.project, false).defaultSandbox();
  compiled = buildSandboxFilesystem(sandbox, dirs.project, [], "linux");
  assert.ok(compiled.denyRead.includes("/"));

  // Parent glob delegating to a group with filesystem: { "": "deny" } compiles the glob.
  config("global", { defaultGroup: "g", groups: { g: { sandbox: { filesystem: { "src/*.secret": "block.sandbox" } } }, block: { sandbox: { filesystem: { "": "deny" } } } } });
  sandbox = loadPolicy(dirs.project, false).defaultSandbox();
  assert.ok(sandbox.filesystemGlobRules().some((r) => r.pattern === join(dirs.project, "src/*.secret") && r.read === "deny" && r.write === "deny"));

  // sandbox.unixSockets: literal/subtree beat "", "" allow sets allowAll: true, "" deny sets allowAll: false, overlap throws, allowRead throws PolicyConfigurationError.
  config("global", { defaultGroup: "g", groups: { g: { sandbox: { unixSockets: { "": "allow" } } } } });
  assert.equal(loadPolicy(dirs.project, false).defaultSandbox().unixSocketPaths().allowAll, true);
  config("global", { defaultGroup: "g", groups: { g: { sandbox: { unixSockets: { "": "deny" } } } } });
  assert.equal(loadPolicy(dirs.project, false).defaultSandbox().unixSocketPaths().allowAll, false);

  const socketDir = join(dirs.project, "sockets");
  mkdirSync(socketDir, { recursive: true });
  const socketPath = join(socketDir, "agent.sock");
  if (process.platform === "darwin") {
    config("global", { defaultGroup: "g", groups: { g: { sandbox: {
            unixSockets: {
              [socketPath]: "allow",
              [`${socketDir}/**`]: "allow",
              "": "deny",
            },
          } } } });
    const sockets = loadPolicy(dirs.project, false).defaultSandbox().unixSocketPaths();
    assert.equal(sockets.allowAll, false);
    assert.ok(sockets.literal.includes(socketPath));
    assert.ok(sockets.subtree.includes(socketDir));
  }

  config("global", { defaultGroup: "g", groups: { g: { sandbox: {
          unixSockets: {
            [socketPath]: "deny",
            "": "allow",
          },
        } } } });
  assert.throws(() => loadPolicy(dirs.project, false).defaultSandbox().unixSocketPaths(), /Cannot enforce overlapping sandbox Unix socket policy/);

  config("global", { defaultGroup: "g", groups: { g: { sandbox: { unixSockets: { "": "allowRead" } } } } });
  assert.throws(() => loadPolicy(dirs.project, false), /allowRead is only valid in sandbox filesystem rules/);

  // sandbox.unauthenticatedSocksProxy: exact, runtime var, and 127.0.0.1:* beat ""; { "": "allow" } activates for includeShipped true & false; network 127.0.0.1 deny beats socks "" allow; allowRead throws only if resolved.
  config("global", { defaultGroup: "g", groups: { g: { allowedEnvironmentVariables: ["PI_PERMISSION_GROUPS_SANDBOX_SOCKS_ENDPOINT"], sandbox: {
          unauthenticatedSocksProxy: {
            "127.0.0.1:45678": "allow",
            "${PI_PERMISSION_GROUPS_SANDBOX_SOCKS_ENDPOINT}": "deny",
            "127.0.0.1:*": "ask",
            "": "allow",
          },
        } } } });
  let decideSocks = loadPolicy(dirs.project, false).defaultSandbox().unauthenticatedSocksEndpointDecision(true);
  assert.ok(decideSocks);
  assert.equal(decideSocks("127.0.0.1:45678").action, "allow");
  assert.equal(decideSocks("127.0.0.1:45679").action, "deny");

  config("global", { defaultGroup: "g", groups: { g: { sandbox: {
          unauthenticatedSocksProxy: {
            "127.0.0.1:4567*": "deny",
            "": "allow",
          },
        } } } });
  decideSocks = loadPolicy(dirs.project, false).defaultSandbox().unauthenticatedSocksEndpointDecision(false);
  assert.ok(decideSocks);
  assert.equal(decideSocks("127.0.0.1:45678").action, "deny");
  assert.equal(decideSocks("127.0.0.1:50000").action, "allow");

  // { "": "allow" } alone activates unauthenticatedSocksEndpointDecision for both includeShipped = true and false.
  config("global", { defaultGroup: "g", groups: { g: { sandbox: { unauthenticatedSocksProxy: { "": "allow" } } } } });
  for (const includeShipped of [true, false]) {
    decideSocks = loadPolicy(dirs.project, false).defaultSandbox().unauthenticatedSocksEndpointDecision(includeShipped);
    assert.ok(decideSocks);
    assert.equal(decideSocks("127.0.0.1:45678").action, "allow");
  }

  // network: { "127.0.0.1": "deny" } beats socks: { "": "allow" }.
  config("global", { defaultGroup: "g", groups: { g: { sandbox: {
          network: { "127.0.0.1": "deny" },
          unauthenticatedSocksProxy: { "": "allow" },
        } } } });
  decideSocks = loadPolicy(dirs.project, false).defaultSandbox().unauthenticatedSocksEndpointDecision(false);
  assert.ok(decideSocks);
  assert.equal(decideSocks("127.0.0.1:45678").action, "deny");

  // allowRead on sandbox.unauthenticatedSocksProxy "" is rejected at config load time.
  config("global", { defaultGroup: "g", groups: { g: { sandbox: {
          unauthenticatedSocksProxy: {
            "127.0.0.1:45678": "allow",
            "": "allowRead",
          },
        } } } });
  assert.throws(() => loadPolicy(dirs.project, false), /allowRead is only valid in sandbox filesystem rules/);

  for (const bad of [
    { "": "default" },
    { groups: { "": { tool: {} } } },
    { groups: { "   ": { tool: {} } } },
    { defaultGroup: "g", groups: { g: { tool: {}, "": {} } } },
    { defaultGroup: "g", groups: { g: { sandbox: { "": {} } } } },
    { defaultGroup: "g", groups: { g: { tool: { "   ": "allow" } } } },
    { defaultGroup: "g", groups: { g: { tool: { read: { "   ": "default.tool" } } } } },
    { defaultGroup: "g", groups: { g: { sandbox: { network: { "   ": "default.sandbox" } } } } },
    { defaultGroup: "g", groups: { g: { sandbox: { filesystem: { "   ": "default.sandbox" } } } } },
    { defaultGroup: "g", groups: { g: { sandbox: { unixSockets: { "   ": "default.sandbox" } } } } },
    { defaultGroup: "g", groups: { g: { sandbox: { unauthenticatedSocksProxy: { "   ": "default.sandbox" } } } } },
    { defaultGroup: "g", groups: { g: { tool: { "a\0b": "allow" } } } },
  ]) {
    config("global", bad);
    assert.throws(() => loadPolicy(dirs.project, false), /invalid empty or NUL-containing key/);
  }
  const empty = emptySessionRules(dirs.project);
  assert.throws(() => updateSessionRules(empty, ["set", "tool", "   ", "allow"]), /expected valid patterns/);
  assert.throws(() => updateSessionRules(empty, ["set", "tool", "read", "   ", "allow"]), /expected valid patterns/);
  assert.throws(() => updateSessionRules(empty, ["set", "sandbox.network", "   ", "deny"]), /expected valid patterns/);
  assert.throws(() => updateSessionRules(empty, ["set", "sandbox.filesystem", "   ", "deny"]), /expected valid patterns/);
  assert.equal(isSessionRules(updateSessionRules(empty, ["set", "tool", "", "allow"])), true);
  assert.equal(isSessionRules(updateSessionRules(empty, ["set", "tool", "read", "", "allow"])), true);
  assert.equal(isSessionRules(updateSessionRules(empty, ["set", "sandbox.network", "", "deny"])), true);
  assert.equal(isSessionRules(updateSessionRules(empty, ["set", "sandbox.filesystem", "", "deny"])), true);
});

test("sandbox network, unixSockets, unauthenticatedSocksProxy, and filesystem align * and ** strictly with sandbox-runtime", () => {
  config("project", {});
  // network: bare "*" is deny-only in object maps and session rules; "**" is always rejected; string shorthand works for all 3 actions.
  config("global", { defaultGroup: "g", groups: { g: { sandbox: { network: { "*": "deny", "ok.example": "allow" } } } } });
  const netDeny = loadPolicy(dirs.project, false).defaultSandbox();
  assert.equal(netDeny.domain("ok.example"), "allow");
  assert.equal(netDeny.domain("other.example"), "deny");

  for (const action of ["allow", "ask", "allowRead", "default.sandbox"]) {
    config("global", { defaultGroup: "g", groups: { g: { sandbox: { network: { "*": action } } } } });
    assert.throws(() => loadPolicy(dirs.project, false), /network wildcard "\*" is only valid for "deny"/);
  }
  config("global", { defaultGroup: "g", groups: { g: { sandbox: { network: { "**": "deny" } } } } });
  assert.throws(() => loadPolicy(dirs.project, false), /unsupported network pattern "\*\*"/);

  for (const action of ["allow", "deny", "ask"]) {
    config("global", { defaultGroup: "g", groups: { g: { sandbox: { network: action } } } });
    assert.equal(loadPolicy(dirs.project, false).defaultSandbox().domain("example.com"), action);
  }

  const empty = emptySessionRules(dirs.project);
  assert.deepEqual(updateSessionRules(empty, ["set", "sandbox.network", "*", "deny"]).network, [["*", "deny"]]);
  assert.throws(() => updateSessionRules(empty, ["set", "sandbox.network", "*", "allow"]), /network wildcard "\*" is only valid for "deny"/);
  assert.equal(isSessionRules({ ...empty, network: [["*", "allow"]] }), false);
  assert.equal(isSessionRules({ ...empty, network: [["*", "deny"]] }), true);

  // unixSockets and unauthenticatedSocksProxy: reject bare "*" and "**" in object maps and session rules.
  for (const pattern of ["*", "**"]) {
    config("global", { defaultGroup: "g", groups: { g: { sandbox: { unixSockets: { [pattern]: "deny" } } } } });
    assert.throws(() => loadPolicy(dirs.project, false), /unsupported unixSockets pattern/);
    config("global", { defaultGroup: "g", groups: { g: { sandbox: { unauthenticatedSocksProxy: { [pattern]: "deny" } } } } });
    assert.throws(() => loadPolicy(dirs.project, false), /unsupported unauthenticatedSocksProxy pattern/);
    assert.throws(() => updateSessionRules(empty, ["set", "sandbox.unixSockets", pattern, "deny"]), /unsupported unixSockets pattern/);
    assert.throws(() => updateSessionRules(empty, ["set", "sandbox.unauthenticatedSocksProxy", pattern, "deny"]), /unsupported unauthenticatedSocksProxy pattern/);
  }

  // filesystem: accepts glob + trailing /** patterns like src/*/** and **/secrets/**.
  assert.equal(sandboxFilesystemPattern("src/*/**"), "src/*/**");
  assert.equal(sandboxFilesystemPattern("**/secrets/**"), "**/secrets/**");
  config("global", { defaultGroup: "g", groups: { g: { sandbox: { filesystem: { "": "default.sandbox", "src/*/**": "deny" } } } } });
  const fsPolicy = loadPolicy(dirs.project, false).defaultSandbox();
  assert.equal(fsPolicy.path([join(dirs.project, "src/pkg/nested/file.ts")], true, "read"), "deny");
  assert.equal(fsPolicy.path([join(dirs.project, "other/file.ts")], true, "read"), "allow");
  assert.ok(fsPolicy.filesystemGlobRules().some((r) => r.pattern === join(dirs.project, "src/*/**") && r.read === "deny" && r.write === "deny"));
});

test('shipped default routes "/tmp" to review without weakening user symlink checks', () => {
  mkdirSync(dirs.project, { recursive: true });
  config("global", {});
  config("project", {});
  const sandbox = loadPolicy(dirs.project, false).defaultSandbox();
  const tmpFile = filesystemPaths(dirs.project, "/tmp/pi-test-file.txt");
  assert.equal(sandbox.path(tmpFile, true, "read"), "default.review");
  assert.equal(sandbox.path(tmpFile, true, "write"), "default.review");
  assert.doesNotThrow(() => sandbox.assertUnaliasedFilesystemRules());

  const expectedTmp = filesystemPaths(dirs.project, "/tmp");
  for (const platform of ["linux", "darwin", "android"]) {
    const compiled = buildSandboxFilesystem(sandbox, dirs.project, [], platform);
    for (const path of expectedTmp) {
      assert.ok(!compiled.allowRead.includes(path), `${platform}: allowRead should not include ${path}`);
      assert.ok(!compiled.allowWrite.includes(path), `${platform}: allowWrite should not include ${path}`);
    }
  }
  if (process.platform === "darwin") {
    const exact = buildSandboxFilesystem(sandbox, dirs.project, [], "darwin", true);
    assert.ok(!exact.allowRead.includes("/private/tmp"));
    assert.ok(!exact.allowWrite.includes("/private/tmp"));
    assert.ok(!exact.allowRead.includes("/tmp"));
    assert.ok(!exact.allowWrite.includes("/tmp"));

    // User-configured "/tmp" rule on macOS is NOT exempt from assertUnaliasedFilesystemRules().
    config("global", { defaultGroup: "userTmp", groups: { userTmp: { sandbox: { filesystem: { "/tmp": "allow" } } } } });
    assert.throws(() => loadPolicy(dirs.project, false).defaultSandbox().assertUnaliasedFilesystemRules(), /use an unaliased path/);
  }
  // User-created symlink rules remain rejected on all platforms.
  const targetDir = join(dirs.project, "real-dir");
  const linkDir = join(dirs.project, "link-dir");
  mkdirSync(targetDir, { recursive: true });
  symlinkSync(targetDir, linkDir);
  config("global", { defaultGroup: "userLink", groups: { userLink: { sandbox: { filesystem: { "./link-dir": "allow" } } } } });
  assert.throws(() => loadPolicy(dirs.project, false).defaultSandbox().assertUnaliasedFilesystemRules(), /use an unaliased path/);
});

test("pass and passRead are rejected while allowRead works across config, tie-breaking, compilation, session rules, and completions", () => {
  mkdirSync(dirs.project, { recursive: true });
  config("project", {});

  // 1. Legacy pass and passRead are no longer terminal actions in config.
  for (const legacy of ["pass", "passRead"]) {
    config("global", { defaultGroup: "g", groups: { g: { tool: { read: legacy } } } });
    assert.throws(() => loadPolicy(dirs.project, false), new RegExp(`unknown policy target "${legacy}"`));
    config("global", { defaultGroup: "g", groups: { g: { sandbox: { filesystem: { "./docs": legacy } } } } });
    assert.throws(() => loadPolicy(dirs.project, false), new RegExp(`unknown policy target "${legacy}"`));
  }

  // 2. allowRead reserved name & non-filesystem rejections.
  const sockPath = join(dirs.project, "test.sock");
  for (const [bad, pattern] of [
    [{ groups: { allowRead: { sandbox: {} } } }, /allowRead is a reserved filesystem action/],
    [{ defaultGroup: "allowRead" }, /allowRead is a reserved filesystem action/],
    [{ defaultGroup: "g", groups: { g: { sandbox: "allowRead" } } }, /allowRead is a reserved filesystem action/],
    [{ defaultGroup: "g", groups: { g: { sandbox: { network: "allowRead" } } } }, /allowRead is a reserved filesystem action/],
    [{ defaultGroup: "g", groups: { g: { sandbox: { unixSockets: "allowRead" } } } }, /allowRead is a reserved filesystem action/],
    [{ defaultGroup: "g", groups: { g: { sandbox: { unauthenticatedSocksProxy: "allowRead" } } } }, /allowRead is a reserved filesystem action/],
    [{ defaultGroup: "g", groups: { g: { tool: { write: "allowRead" } } } }, /allowRead is only valid in sandbox filesystem rules/],
    [{ defaultGroup: "g", groups: { g: { userShell: "allowRead" } } }, /allowRead is only valid in sandbox filesystem rules/],
    [{ defaultGroup: "g", groups: { g: { sandbox: { network: { "ok.example": "allow", "": "allowRead" } } } } }, /allowRead is only valid in sandbox filesystem rules/],
    [{ defaultGroup: "g", groups: { g: { sandbox: { unixSockets: { "": "allowRead" } } } } }, /allowRead is only valid in sandbox filesystem rules/],
    [{ defaultGroup: "g", groups: { g: { sandbox: { unixSockets: { [sockPath]: "allowRead" } } } } }, /allowRead is only valid in sandbox filesystem rules/],
    [{ defaultGroup: "g", groups: { g: { sandbox: { unauthenticatedSocksProxy: { "127.0.0.1:45678": "allow", "": "allowRead" } } } } }, /allowRead is only valid in sandbox filesystem rules/],
  ]) {
    config("global", bad);
    assert.throws(() => loadPolicy(dirs.project, false), pattern);
  }

  let sandbox;

  // 4. sandbox.filesystem semantics: allowRead -> read: "allow", write: defers to remaining rules / review fallback.
  config("global", { defaultGroup: "entry", groups: { a: { sandbox: { filesystem: { "./tie-allow": "allow", "./tie-ask": "ask", "./tie-deny": "deny" } } }, b: { sandbox: { filesystem: { "./tie-allow": "allowRead", "./tie-ask": "allowRead", "./tie-deny": "allowRead" } } }, entry: { sandbox: { filesystem: { "": "a.sandbox", "/": "b.sandbox", "./docs": "allowRead", "./globs/*.md": "allowRead" } } } } });
  sandbox = loadPolicy(dirs.project, false).defaultSandbox();
  assert.equal(sandbox.path([join(dirs.project, "docs/guide.md")], true, "read"), "allow");
  assert.equal(sandbox.path([join(dirs.project, "docs/guide.md")], true, "write"), "default.review");
  assert.equal(sandbox.path([join(dirs.project, "globs/readme.md")], true, "read"), "allow");
  assert.equal(sandbox.path([join(dirs.project, "globs/readme.md")], true, "write"), "default.review");
  assert.equal(sandbox.path([join(dirs.project, "tie-allow")], true, "read"), "allow");
  assert.equal(sandbox.path([join(dirs.project, "tie-ask")], true, "read"), "ask");
  assert.equal(sandbox.path([join(dirs.project, "tie-deny")], true, "read"), "deny");
  assert.equal(sandbox.path([join(dirs.project, "tie-allow")], true, "write"), "allow");
  assert.equal(sandbox.path([join(dirs.project, "tie-ask")], true, "write"), "ask");
  assert.equal(sandbox.path([join(dirs.project, "tie-deny")], true, "write"), "deny");

  // 5. Shorthand, "" fallback, and buildSandboxFilesystem compilation.
  for (const fsRule of ["allowRead", { "": "allowRead" }, { "/**": "allowRead" }]) {
    config("global", { defaultGroup: "g", groups: { g: { sandbox: { filesystem: fsRule } } } });
    const rootSandbox = loadPolicy(dirs.project, false).defaultSandbox();
    assert.equal(rootSandbox.path(["/outside/file.txt"], true, "read"), "allow");
    assert.equal(rootSandbox.path(["/outside/file.txt"], true, "write"), "default.review");
    const compiled = buildSandboxFilesystem(rootSandbox, dirs.project, [], "linux");
    assert.ok(!compiled.denyRead.includes("/"));
    assert.ok(!compiled.allowWrite.includes("/"));
  }
  config("global", { defaultGroup: "g", groups: { g: { sandbox: { filesystem: { "./docs": "allowRead", "src/*.md": "allowRead" } } } } });
  const compiledMixed = buildSandboxFilesystem(loadPolicy(dirs.project, false).defaultSandbox(), dirs.project, [], "linux");
  assert.ok(compiledMixed.allowRead.includes(join(dirs.project, "docs")));
  assert.ok(compiledMixed.denyWrite.includes(join(dirs.project, "docs")));
  assert.ok(!compiledMixed.allowWrite.includes(join(dirs.project, "docs")));
  assert.ok(compiledMixed.allowRead.includes(join(dirs.project, "src/*.md")));
  assert.ok(compiledMixed.denyWrite.includes(join(dirs.project, "src/*.md")));
  assert.ok(!compiledMixed.allowWrite.includes(join(dirs.project, "src/*.md")));

  // 6. Session rules & command completions (pass/passRead rejected; allowRead works).
  const empty = emptySessionRules(dirs.project);
  assert.throws(() => updateSessionRules(empty, ["set", "sandbox.filesystem", "docs", "passRead"]), /Session rule:/);
  assert.throws(() => updateSessionRules(empty, ["set", "sandbox.filesystem", "docs", "pass"]), /Session rule:/);
  assert.equal(isSessionRules({ ...empty, filesystem: [["docs", "passRead"]] }), false);
  assert.equal(isSessionRules({ ...empty, filesystem: [["docs", "pass"]] }), false);

  const updated = updateSessionRules(updateSessionRules(empty, ["set", "sandbox.filesystem", "docs", "allowRead"]), ["set", "sandbox.filesystem", "notes/**", "allowRead"]);
  assert.deepEqual(updated.filesystem, [["docs", "allowRead"], ["notes", "allowRead"]]);
  assert.deepEqual(updated.filesystemSubtrees, ["notes"]);
  assert.equal(isSessionRules(updated), true);
  assert.equal(isSessionRules({ ...empty, network: [["example.com", "allowRead"]] }), false);
  assert.equal(isSessionRules({ ...empty, unixSockets: [[sockPath, "allowRead"]] }), false);
  assert.equal(isSessionRules({ ...empty, unauthenticatedSocksProxy: [["127.0.0.1:45678", "allowRead"]] }), false);
  assert.throws(() => updateSessionRules(empty, ["set", "sandbox.unixSockets", sockPath, "allowRead"]), /allowRead is only valid for sandbox filesystem rules/);
  assert.throws(() => updateSessionRules(empty, ["set", "sandbox.network", "example.com", "allowRead"]), /Session rule:/);
  assert.throws(() => updateSessionRules(empty, ["set", "tool", "read", "allowRead"]), /Session rule:/);

  // Session allowRead override applies at runtime (defers write to remaining rules / review fallback).
  config("global", { defaultGroup: "g", groups: { g: { sandbox: { filesystem: { "./docs": "allow" } } } } });
  const sessionSandbox = loadPolicy(dirs.project, false).defaultSandbox(updated);
  assert.equal(sessionSandbox.path([join(dirs.project, "docs/a.md")], true, "read"), "allow");
  assert.equal(sessionSandbox.path([join(dirs.project, "docs/a.md")], true, "write"), "allow");
  assert.equal(sessionSandbox.path([join(dirs.project, "notes/a.md")], true, "read"), "allow");
  assert.equal(sessionSandbox.path([join(dirs.project, "notes/a.md")], true, "write"), "default.review");

  // Direct permissionCommandCompletions check.
  assert.deepEqual(
    permissionCommandCompletions("set sandbox.filesystem ")?.map(({ label }) => label),
    ["yolo", "enforce", "allow", "allowRead", "denyWrite", "deny", "ask", "review", "default.review", "sandbox"],
  );
});

test("denyWrite allows reads, directly denies writes without checking other policies, compiles to sandbox, and validates scopes", async () => {
  const paths = (p) => nativeFilesystemPaths(dirs.project, p, false);

  // 1. Core difference from allowRead: inside a writable tree, allowRead defers writes to broader allow,
  //    whereas denyWrite directly denies writes without checking other policies.
  config("global", {
    defaultGroup: "g",
    groups: {
      g: {
        sandbox: {
          filesystem: {
            "/**": "allowRead",
            "./**": "allow",
            "docs": "allowRead",
            "locked": "denyWrite",
            "vault": "deny",
            "vault/public": "denyWrite",
          },
        },
      },
    },
  });
  const sb = loadPolicy(dirs.project, false).defaultSandbox();
  assert.equal(sb.path(paths("docs/note.md"), true, "read"), "allow");
  assert.equal(sb.path(paths("docs/note.md"), true, "write"), "allow");
  assert.equal(sb.path(paths("locked/note.md"), true, "read"), "allow");
  assert.equal(sb.path(paths("locked/note.md"), true, "write"), "deny");
  assert.equal(sb.path(paths("vault/public/info.txt"), true, "read"), "allow");
  assert.equal(sb.path(paths("vault/public/info.txt"), true, "write"), "deny");
  assert.equal(sb.path(["/outside-fixture"], true, "read"), "allow");
  assert.equal(sb.path(["/outside-fixture"], true, "write"), "default.review");

  // 2. Sandbox filesystem compilation emits both allowRead and denyWrite (and not allowWrite) for literal and glob denyWrite rules.
  config("global", {
    defaultGroup: "g",
    groups: {
      g: {
        sandbox: {
          filesystem: {
            "/**": "denyWrite",
            "./**": "allow",
            "./readonly": "denyWrite",
            "./**/*.lock": "denyWrite",
          },
        },
      },
    },
  });
  const compiledPolicy = loadPolicy(dirs.project, false).defaultSandbox();
  assert.equal(compiledPolicy.path(["/outside-root"], true, "read"), "allow");
  assert.equal(compiledPolicy.path(["/outside-root"], true, "write"), "deny");
  const compiled = buildSandboxFilesystem(compiledPolicy, dirs.project, [], "linux");
  const readonlyPath = join(dirs.project, "readonly");
  const lockGlob = join(dirs.project, "**/*.lock");
  assert.ok(compiled.allowRead.includes(readonlyPath));
  assert.ok(compiled.denyWrite.includes(readonlyPath));
  assert.ok(!compiled.allowWrite.includes(readonlyPath));
  assert.ok(compiled.allowRead.includes(lockGlob));
  assert.ok(compiled.denyWrite.includes(lockGlob));
  assert.ok(!compiled.allowWrite.includes(lockGlob));

  // 3. Equal-specificity tie-breaking: denyWrite wins write ties over allow/ask, loses read ties to deny/ask.
  config("global", {
    defaultGroup: "g",
    groups: {
      g: {
        sandbox: {
          filesystem: {
            "./tie-allow": "allow",
            "./tie-deny": "deny",
            "./tie-ask": "ask",
          },
        },
      },
    },
  });
  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        sandbox: {
          filesystem: {
            "": "g.sandbox",
            "./tie-allow": "denyWrite",
            "./tie-deny": "denyWrite",
            "./tie-ask": "denyWrite",
          },
        },
      },
    },
  });
  const tied = loadPolicy(dirs.project, true).defaultSandbox();
  assert.equal(tied.path(paths("tie-allow/a"), true, "read"), "allow");
  assert.equal(tied.path(paths("tie-allow/a"), true, "write"), "deny");
  assert.equal(tied.path(paths("tie-deny/a"), true, "read"), "deny");
  assert.equal(tied.path(paths("tie-deny/a"), true, "write"), "deny");
  assert.equal(tied.path(paths("tie-ask/a"), true, "read"), "ask");
  assert.equal(tied.path(paths("tie-ask/a"), true, "write"), "deny");

  // 4. Native tools: read succeeds without prompt while write and edit are denied without prompt.
  mkdirSync(join(dirs.project, "locked"), { recursive: true });
  writeFileSync(join(dirs.project, "locked", "file.txt"), "hello\n");
  const { call, dialogs } = setup({
    defaultGroup: "g",
    groups: {
      g: {
        tool: { read: "sandbox", write: "sandbox", edit: "sandbox" },
        sandbox: { filesystem: { "./**": "allow", "./locked": "denyWrite" } },
      },
    },
  }, "rpc", false);
  assert.equal(await call("read", { path: "locked/file.txt" }), undefined);
  assert.match((await call("write", { path: "locked/file.txt", content: "new" })).reason, /denied/i);
  assert.match((await call("edit", { path: "locked/file.txt", edits: [{ oldText: "hello", newText: "world" }] })).reason, /denied/i);
  assert.equal(dialogs.length, 0);

  // 5. Validation rejects denyWrite outside sandbox.filesystem and as reserved names.
  for (const [cfg, expected] of [
    [{ defaultGroup: "g", groups: { g: { tool: { read: "denyWrite" } } } }, /denyWrite is only valid in sandbox filesystem rules/],
    [{ defaultGroup: "g", groups: { g: { tool: { read: { "a": "denyWrite" } } } } }, /denyWrite is only valid in sandbox filesystem rules/],
    [{ defaultGroup: "g", groups: { g: { userShell: "denyWrite" } } }, /denyWrite is only valid in sandbox filesystem rules/],
    [{ defaultGroup: "g", groups: { g: { sandbox: "denyWrite" } } }, /denyWrite is a reserved filesystem action/],
    [{ defaultGroup: "g", groups: { g: { sandbox: { network: "denyWrite" } } } }, /denyWrite is a reserved filesystem action/],
    [{ defaultGroup: "g", groups: { g: { sandbox: { network: { "example.com": "denyWrite" } } } } }, /denyWrite is only valid in sandbox filesystem rules/],
    [{ defaultGroup: "g", groups: { g: { sandbox: { unixSockets: "denyWrite" } } } }, /denyWrite is a reserved filesystem action/],
    [{ defaultGroup: "g", groups: { g: { sandbox: { unauthenticatedSocksProxy: "denyWrite" } } } }, /denyWrite is a reserved filesystem action/],
    [{ defaultGroup: "denyWrite", groups: { g: { sandbox: {} } } }, /denyWrite is a reserved filesystem action/],
    [{ defaultGroup: "g", groups: { denyWrite: { sandbox: {} } } }, /denyWrite is a reserved filesystem action/],
    [{ defaultGroup: "g", groups: { g: { reviewerChains: { denyWrite: {} } } } }, /reserved name "denyWrite"/],
  ]) {
    config("global", cfg);
    assert.throws(() => loadPolicy(dirs.project, false), expected);
  }

  // 6. Session rules support sandbox filesystem denyWrite and reject it elsewhere.
  const empty = emptySessionRules(dirs.project);
  const updated = updateSessionRules(updateSessionRules(empty, ["set", "sandbox.filesystem", "docs", "denyWrite"]), ["set", "sandbox.filesystem", "notes/**", "denyWrite"]);
  assert.deepEqual(updated.filesystem, [["docs", "denyWrite"], ["notes", "denyWrite"]]);
  assert.deepEqual(updated.filesystemSubtrees, ["notes"]);
  assert.equal(isSessionRules(updated), true);
  assert.equal(isSessionRules({ ...empty, network: [["example.com", "denyWrite"]] }), false);
  assert.throws(() => updateSessionRules(empty, ["set", "sandbox.unixSockets", "/tmp/a.sock", "denyWrite"]), /denyWrite is only valid for sandbox filesystem rules/);
  assert.throws(() => updateSessionRules(empty, ["set", "sandbox.network", "example.com", "denyWrite"]), /Session rule:/);
  assert.throws(() => updateSessionRules(empty, ["set", "tool", "read", "denyWrite"]), /Session rule:/);

  config("global", { defaultGroup: "g", groups: { g: { sandbox: { filesystem: { "./**": "allow" } } } } });
  const sessionSandbox = loadPolicy(dirs.project, false).defaultSandbox(updated);
  assert.equal(sessionSandbox.path([join(dirs.project, "docs/a.md")], true, "read"), "allow");
  assert.equal(sessionSandbox.path([join(dirs.project, "docs/a.md")], true, "write"), "deny");
  assert.equal(sessionSandbox.path([join(dirs.project, "notes/a.md")], true, "read"), "allow");
  assert.equal(sessionSandbox.path([join(dirs.project, "notes/a.md")], true, "write"), "deny");

  // 7. Project loosening detection treats denyWrite as stricter than allow/allowRead and looser than deny/ask.
  config("global", { defaultGroup: "g", groups: { g: { sandbox: { filesystem: { "./**": "allow", "./locked": "denyWrite", "./secret": "deny" } } } } });
  config("project", { defaultGroup: "p", groups: { p: { sandbox: { filesystem: { "/": "g.sandbox", "./docs": "denyWrite" } } } } });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "not_loosening");

  config("project", { defaultGroup: "p", groups: { p: { sandbox: { filesystem: { "/": "g.sandbox", "./locked": "allowRead" } } } } });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "not_loosening");

  config("project", { defaultGroup: "p", groups: { p: { sandbox: { filesystem: { "./**": "allow", "./locked": "allowRead", "./secret": "deny" } } } } });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "prompt_required");

  config("project", { defaultGroup: "p", groups: { p: { sandbox: { filesystem: { "/": "g.sandbox", "./secret": "denyWrite" } } } } });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "prompt_required");
});

test("userShell defaults to same-group sandbox when omitted without falling back to default.sandbox", () => {
  // Omitted userShell defaults to "sandbox" (same group's sandbox, never default.sandbox).
  config("global", { defaultGroup: "entry", groups: { entry: { tool: { read: "allow" } } } });
  const omitted = loadPolicy(dirs.project, false);
  assert.equal(omitted.userShell(), "sandbox");
  assert.equal(omitted.defaultSandbox().domain("example.com"), "default.review");

  // When defaultGroup defines sandbox, omitted userShell resolves to <defaultGroup>.sandbox.
  for (const rules of ["allow", "deny", "ask"]) {
    config("global", { defaultGroup: "entry", groups: { entry: { sandbox: rules } } });
    assert.equal(loadPolicy(dirs.project, false).userShell(), "entry.sandbox");
  }

  // userShell can route to a named sandbox policy or terminal allow/deny/ask.
  config("global", { defaultGroup: "myShell", groups: { mySandbox: { sandbox: "allow" }, myShell: { userShell: "mySandbox.sandbox" } } });
  assert.equal(loadPolicy(dirs.project, false).userShell(), "mySandbox.sandbox");

  for (const action of ["allow", "deny", "ask"]) {
    config("global", { defaultGroup: "myShell", groups: { myShell: { userShell: action } } });
    assert.equal(loadPolicy(dirs.project, false).userShell(), action);
  }

  // Delegated userShell -> userShell -> sandbox/action resolves cleanly (including ask).
  config("global", { defaultGroup: "entry", groups: { target: { userShell: "deny" }, entry: { userShell: "target.userShell" } } });
  assert.equal(loadPolicy(dirs.project, false).userShell(), "deny");

  config("global", { defaultGroup: "entry", groups: { target: { userShell: "ask" }, entry: { userShell: "target.userShell" } } });
  assert.equal(loadPolicy(dirs.project, false).userShell(), "ask");
});

test("whole-tool session grant [l] covers any parameter for path and execution tools while respecting deny and sandbox rules", { timeout: 6000 }, async (t) => {
  mkdirSync(join(dirs.project, "src"), { recursive: true });
  mkdirSync(join(dirs.project, "secret"), { recursive: true });
  writeFileSync(join(dirs.project, "src", "a.txt"), "a");
  writeFileSync(join(dirs.project, "src", "b.txt"), "b");
  writeFileSync(join(dirs.project, "secret", "locked.txt"), "locked");

  const policy = {
    defaultGroup: "entry",
    groups: {
      entry: {
        tools: {
          read: { "./**": "ask", "./secret/**": "deny" },
          grep: { "./**": "ask", "./secret/**": "deny" },
          find: { "./**": "ask", "./secret/**": "deny" },
          bash: { "**": "ask", "rm -rf *": "deny" },
          powershell: { "**": "ask", "Remove-Item *": "deny" },
          codemode: { "": "ask", "forbidden()": "deny" },
        },
        sandbox: {
          filesystem: {
            "./src": "allow",
            "./other.txt": "ask",
          },
          network: { "blocked.example": "ask" },
        },
      },
    },
  };

  // Path tools (read, grep, find): [l] grants any asked path, still respects tool deny and sandbox filesystem ask.
  {
    const { call, dialogs } = setup(policy, "tui", true, { installed: ["read", "grep", "find"] });
    for (const [tool, firstInput, secondInput, deniedInput] of [
      ["read", { path: "src/a.txt" }, { path: "src/b.txt" }, { path: "secret/locked.txt" }],
      ["grep", { pattern: "a", path: "src/a.txt" }, { pattern: "b", path: "src/b.txt" }, { pattern: "x", path: "secret/locked.txt" }],
      ["find", { pattern: "*.txt", path: "src/a.txt" }, { pattern: "*.txt", path: "src/b.txt" }, { pattern: "*", path: "secret/locked.txt" }],
    ]) {
      const idx = dialogs.length;
      const first = call(tool, firstInput);
      await setImmediate();
      assert.match(dialogs[idx].render(200), new RegExp(`\\[l\\] Allow \`${tool}\` in this session`));
      dialogs[idx].key("l");
      assert.equal(await first, undefined);

      // Different path for the same tool is now allowed without prompting.
      assert.equal(await call(tool, secondInput), undefined);
      assert.equal(dialogs.length, idx + 1);

      // Explicit tool deny rule still blocks even after whole-tool session grant.
      const denied = await call(tool, deniedInput);
      assert.equal(denied.block, true);
      assert.equal(dialogs.length, idx + 1);
    }

    // Whole-tool grant for `read` does NOT bypass sandbox filesystem `ask` on ./other.txt.
    writeFileSync(join(dirs.project, "other.txt"), "other");
    const fsIdx = dialogs.length;
    const otherRead = call("read", { path: "other.txt" });
    await setImmediate();
    assert.equal(dialogs.length, fsIdx + 1);
    assert.match(stripVTControlCharacters(dialogs[fsIdx].render(200)), /Allow `sandbox read`\?/);
    dialogs[fsIdx].key("d");
    assert.equal((await otherRead).block, true);
  }

  // Command/source tools (bash, powershell, codemode): [l] grants any command/code, still respects tool deny.
  {
    const { call, dialogs, command } = setup(policy, "tui", true, { installed: ["bash", "powershell"] });
    await command("set sandbox yolo");
    for (const [tool, field, firstVal, secondVal, deniedVal] of [
      ["bash", "command", "echo one", "echo two", "rm -rf foo"],
      ["powershell", "command", "Write-Output 1", "Write-Output 2", "Remove-Item foo"],
      ["codemode", "code", "return 1;", "return 2;", "forbidden()"],
    ]) {
      const idx = dialogs.length;
      const first = call(tool, { [field]: firstVal });
      await setImmediate();
      const rendered = dialogs[idx].render(200);
      assert.match(rendered, /\[s\] Allow in this session/);
      assert.match(rendered, new RegExp(`\\[l\\] Allow \`${tool}\` in this session`));
      dialogs[idx].key("l");
      assert.equal(await first, undefined);

      // Different command/source for the same tool is now allowed without prompting.
      assert.equal(await call(tool, { [field]: secondVal }), undefined);
      assert.equal(dialogs.length, idx + 1);

      // Explicit deny rule still blocks.
      const denied = await call(tool, { [field]: deniedVal });
      assert.equal(denied?.block, true, `${tool} deny should block`);
      assert.equal(dialogs.length, idx + 1);
    }
  }

  // Forwarded subagent approval with [l] shares whole-tool grant across child and sibling.
  {
    const root = setup(policy, "tui", true, { installed: ["read"] });
    const rootId = root.startRelay(t);
    const child = localChild(rootId, { installed: ["read"] });
    const sibling = localChild(rootId, { installed: ["read"] });

    const shown = root.nextDialog(t.signal);
    const childCall = child.call("read", { path: "src/a.txt" });
    const dialog = await shown;
    assert.match(dialog.render(200), /\[l\] Allow `read` in this session/);
    dialog.key("l");
    assert.equal(await childCall, undefined);

    // Sibling can read a different allowed-sandbox path without prompting.
    assert.equal(await sibling.call("read", { path: "src/b.txt" }), undefined);
    assert.equal(root.dialogs.length, 1);

    // Explicit deny rule still blocks sibling.
    assert.equal((await sibling.call("read", { path: "secret/locked.txt" })).block, true);

    // Whole-tool grant on codemode also works over relay.
    const codeShown = root.nextDialog(t.signal);
    const codeCall = child.call("codemode", { code: "return 1;" });
    const codeDialog = await codeShown;
    assert.match(codeDialog.render(200), /\[l\] Allow `codemode` in this session/);
    codeDialog.key("l");
    assert.equal(await codeCall, undefined);
    assert.equal(await sibling.call("codemode", { code: "return 2;" }), undefined);
    assert.equal(root.dialogs.length, 2);
  }
});

test("non-parameter-matching tools show Allow `<tool>` in this session while generic prompts keep Allow in this session", { timeout: 4000 }, async (t) => {
  const policy = {
    defaultGroup: "entry",
    groups: {
      entry: {
        tools: { "mcp__docs": "ask", codemode: "ask" },
        sandbox: { network: { "api.example": "ask" } },
      },
    },
  };

  // TUI: non-parameter-matching tool uses [s] Allow `<tool>` in this session (no [l]).
  {
    const { call, dialogs } = setup(policy, "tui");
    const pending = call("mcp__docs", { query: "hello" });
    await setImmediate();
    assert.deepEqual([...dialogs[0].render(200).matchAll(/\[([a-zA-Z])\] ([^\n]+)/g)].map((m) => [m[1], m[2]]), [
      ["a", "Allow"],
      ["s", "Allow `mcp__docs` in this session"],
      ["d", "Deny"],
      ["r", "Deny with Reason"],
    ]);
    dialogs[0].key("s");
    assert.equal(await pending, undefined);
    assert.equal(await call("mcp__docs", { query: "world" }), undefined);
    assert.equal(dialogs.length, 1);

    // Missing subject for codemode falls back to generic "Allow in this session".
    const missing = call("codemode", { code: "   " });
    await setImmediate();
    assert.deepEqual([...dialogs[1].render(200).matchAll(/\[([a-zA-Z])\] ([^\n]+)/g)].map((m) => [m[1], m[2]]), [
      ["a", "Allow"],
      ["s", sessionChoice],
      ["d", "Deny"],
      ["r", "Deny with Reason"],
    ]);
    dialogs[1].key("d");
    assert.equal((await missing).block, true);
  }

  // Fallback ctx.ui.select: non-parameter-matching tool uses generic layout with Allow `<tool>` in this session.
  {
    const { call, dialogs } = setup(policy, "rpc");
    const pending = call("mcp__docs", { query: "hello" });
    await setImmediate();
    assert.equal(dialogs[0].title,
      `Allow \`mcp__docs\`?\n\n${JSON.stringify({ query: "hello" }, null, 2)}\n\n` +
      "Allow `mcp__docs` in this session: Approve all calls to this tool for this session, regardless of arguments.");
    assert.deepEqual(dialogs[0].options, ["Allow", "Deny", "Allow `mcp__docs` in this session", "Deny with Reason"]);
    dialogs[0].resolve("Allow `mcp__docs` in this session");
    assert.equal(await pending, undefined);
    assert.equal(await call("mcp__docs", { query: "other" }), undefined);
    assert.equal(dialogs.length, 1);
  }

  // Sandbox network keeps generic "Allow in this session".
  {
    const root = setup(policy, "tui");
    const rootId = root.startRelay(t);
    const state = await requestSessionState(rootId, [], t.signal);
    const shown = root.nextDialog(t.signal);
    const req = requestScopedApproval(rootId, {
      cwd: dirs.project,
      tool: "sandbox network",
      input: { target: "api.example" },
      sessionDescription: "",
      scope: { kind: "network" },
      version: state.version,
    }, 0, t.signal);
    const dialog = await shown;
    assert.deepEqual([...dialog.render(200).matchAll(/\[([a-zA-Z])\] ([^\n]+)/g)].map((m) => [m[1], m[2]]), [
      ["a", "Allow"],
      ["s", sessionChoice],
      ["d", "Deny"],
      ["r", "Deny with Reason"],
    ]);
    dialog.key("d");
    assert.equal(await req, undefined);
  }
});

test("permission prompts wrap <tool> and <path> in backticks across TUI, Pi2 RPC, select, SOCKS, and denial reason inputs", { timeout: 4000 }, async (t) => {
  mkdirSync(join(dirs.project, "dir"), { recursive: true });
  writeFileSync(join(dirs.project, "dir", "note.txt"), "hello\nworld\n");
  const policy = {
    defaultGroup: "entry",
    groups: {
      entry: {
        tools: { read: { "./**": "ask" }, custom_tool: "ask" },
        sandbox: { filesystem: { "./dir": "allow" } },
      },
    },
  };

  // TUI: read path with line range + denial reason input.
  {
    const { call, dialogs } = setup(policy, "tui", true, { installed: ["read"] });
    const pending = call("read", { path: "dir/note.txt", offset: 1, limit: 2 });
    await setImmediate();
    const rendered = stripVTControlCharacters(dialogs[0].render(200));
    assert.match(rendered, /Allow `read`\? `dir\/note\.txt`:1-2/);
    dialogs[0].key("r");
    await setImmediate();
    assert.equal(dialogs[1].kind, "input");
    assert.equal(dialogs[1].title, "Reason for denying `read`");
    dialogs[1].resolve("nope");
    assert.deepEqual(await pending, { block: true, reason: "[rejected] nope" });
  }

  // Pi2 RPC: question wraps tool name in backticks.
  {
    process.env[scopeKey] = "/mock/pi2-scope.json";
    const { call, dialogs } = setup(policy, "rpc");
    const pending = call("custom_tool", { key: "val" });
    await setImmediate();
    const payload = JSON.parse(dialogs[0].options[0]);
    assert.equal(payload.questions[0].question, "Allow `custom_tool`? {key: val}");
    assert.deepEqual(payload.questions[0].options.map((o) => o.label), [
      "Allow",
      "Allow `custom_tool` in this session",
      "Deny",
    ]);
    dialogs[0].resolve(askOption(dialogs[0], 3));
    assert.equal((await pending).block, true);
    delete process.env[scopeKey];
  }

  // Forwarded SOCKS listener prompt wraps tool and cwd in backticks.
  {
    const root = setup({
      defaultGroup: "entry",
      groups: {
        entry: {
          sandbox: {
            network: { "api.example": "ask" },
            unauthenticatedSocksProxy: { "127.0.0.1:*": "ask" },
          },
        },
      },
    }, "rpc");
    const rootId = root.startRelay(t);
    const state = await requestSessionState(rootId, [], t.signal);
    const loaded = loadPolicy(dirs.project, true);
    const selection = loaded.defaultSandbox(state.rules).selection;
    const shown = root.nextDialog(t.signal);
    const canonical = realpathSync(dirs.project);
    const req = requestScopedApproval(rootId, {
      cwd: canonical,
      tool: "sandbox SOCKS listener",
      input: {},
      sessionDescription: "",
      scope: {
        kind: "socksListener",
        endpoint: "127.0.0.1:45678",
        tool: "bash",
        policy: loaded.grantPolicy,
        selection,
        rules: "127.0.0.1:*:ask",
      },
      version: state.version,
    }, 0, t.signal);
    const dialog = await shown;
    assert.match(dialog.title, new RegExp(`Allow an unauthenticated SOCKS CONNECT through 127\\.0\\.0\\.1:45678 for \`bash\` in \`${canonical.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\`\\?`));
    assert.deepEqual(dialog.options, ["Allow", "Deny", sessionChoice]);
    dialog.resolve("Deny");
    assert.equal(await req, undefined);
  }
});

test("permission-groups rule updates report the updated rule and target action", async () => {
  const { command, notifications } = setup();
  const cases = [
    ["set tool bash allow", "Permission rule updated for this session: tool bash -> allow."],
    ['set tool bash "git status" allow', 'Permission rule updated for this session: tool bash "git status" -> allow.'],
    ["set tool read .env deny", "Permission rule updated for this session: tool read .env -> deny."],
    ["set sandbox.filesystem docs/** allowRead", "Permission rule updated for this session: sandbox.filesystem docs/** -> allowRead."],
    ["set tool bash default.sandbox", "Permission rule updated for this session: tool bash -> default.sandbox."],
    ["set tool bash sandbox", "Permission rule updated for this session: tool bash -> sandbox."],
    ["set tool bash review", "Permission rule updated for this session: tool bash -> review."],
    ["set userShell allow", "Permission rule updated for this session: userShell -> allow."],
    ["set sandbox deny", "Permission rule updated for this session: sandbox -> deny."],
    ["set sandbox.filesystem allowRead", "Permission rule updated for this session: sandbox.filesystem -> allowRead."],
    ["set sandbox.network EXAMPLE.COM allow", "Permission rule updated for this session: sandbox.network example.com -> allow."],
    ["set sandbox.unixSockets sockets/** deny", "Permission rule updated for this session: sandbox.unixSockets sockets/** -> deny."],
    ["set sandbox.unauthenticatedSocksProxy localhost:* allow", "Permission rule updated for this session: sandbox.unauthenticatedSocksProxy 127.0.0.1:* -> allow."],
  ];
  for (const [args, expected] of cases) {
    await command(args);
    assert.deepEqual(notifications.at(-1), [expected, "info"]);
  }
});

test("filesystemGlobRules rejects ambiguous named filesystem glob overlaps and compiles representable intersections", () => {
  mkdirSync(join(dirs.project, "src", "nested"), { recursive: true });
  mkdirSync(join(dirs.project, "other"), { recursive: true });

  // Enclosing literal gate with inside glob compiles the inside glob and drops disjoint globs.
  config("global", {
    defaultGroup: "custom",
    groups: {
      custom: { sandbox: { filesystem: { src: "details.sandbox" } } },
      details: { sandbox: { filesystem: { "src/**/blocked?.txt": "deny", "other/*.txt": "deny" } } },
    },
  });
  const enclosedRules = loadPolicy(dirs.project, false).defaultSandbox().filesystemGlobRules();
  assert.ok(enclosedRules.some((r) => r.pattern === join(dirs.project, "src/**/blocked?.txt") && r.read === "deny" && r.write === "deny"));
  assert.ok(!enclosedRules.some((r) => r.pattern === join(dirs.project, "other/*.txt")));

  // Ambiguous overlap between a glob gate and a narrower literal rule fails closed.
  config("global", {
    defaultGroup: "custom",
    groups: {
      custom: { sandbox: { filesystem: { "src/**/blocked?.txt": "details.sandbox" } } },
      details: { sandbox: { filesystem: { "src/nested": "deny" } } },
    },
  });
  const ambiguousLiteral = loadPolicy(dirs.project, false).defaultSandbox();
  assert.throws(
    () => ambiguousLiteral.filesystemGlobRules(),
    /Sandbox filesystem: cannot compile overlapping named rule patterns .*blocked.*nested/,
  );

  // Ambiguous overlap between two different globs with overlapping bases fails closed.
  config("global", {
    defaultGroup: "custom",
    groups: {
      custom: { sandbox: { filesystem: { "src/**/*.txt": "details.sandbox" } } },
      details: { sandbox: { filesystem: { "src/nested/*.txt": "deny" } } },
    },
  });
  const ambiguousGlobs = loadPolicy(dirs.project, false).defaultSandbox();
  assert.throws(
    () => ambiguousGlobs.filesystemGlobRules(),
    /Sandbox filesystem: cannot compile overlapping named rule patterns/,
  );
});

test("sandbox override system prompt redirects third-party overridden tools and tracks policy changes", async (t) => {
  // Built-in tools only: no third-party overrides, so no redirection section is injected.
  {
    const { emit } = setup(undefined, "rpc", true, { activeTools: ["bash", "read", "write", "edit"] });
    const options = { sections: {} };
    await emit("before_agent_start", { type: "before_agent_start", messageType: "user", prompt: "hi", systemPromptOptions: options });
    assert.equal(options.sections["pi-permission-groups"], undefined);
  }

  // Third-party overrides on bash and grep (while read/write/edit remain built-in).
  {
    const foreignTools = [
      { name: "bash", description: "3p bash", parameters: { type: "object", properties: { command: { type: "string" } }, required: ["command"] }, execute: async () => ({ content: [] }) },
      { name: "grep", description: "3p grep", parameters: { type: "object", properties: { pattern: { type: "string" } }, required: ["pattern"] }, execute: async () => ({ content: [] }) },
    ];
    const { emit, command } = setup(undefined, "rpc", true, {
      activeTools: ["bash", "grep", "read", "write", "edit"],
      foreignTools,
    });
    const runBeforeStart = async () => {
      const options = { sections: {} };
      await emit("before_agent_start", { type: "before_agent_start", messageType: "user", prompt: "hi", systemPromptOptions: options });
      return options.sections["pi-permission-groups"];
    };

    const enforced = await runBeforeStart();
    assert.ok(enforced);
    assert.match(enforced, /Use `sandbox_bash` instead of `bash`\./);
    assert.match(enforced, /Use `sandbox_grep` instead of `grep`\./);
    assert.doesNotMatch(enforced, /sandbox_read|sandbox_write|sandbox_edit/);
    assert.match(enforced, /sandboxAccess/);

    // Filesystem yolo, network still enforced: only shell override remains redirected, mentioning network sandboxAccess without filesystem.
    await command("set sandbox.filesystem yolo");
    const networkOnly = await runBeforeStart();
    assert.ok(networkOnly);
    assert.match(networkOnly, /Use `sandbox_bash` instead of `bash`\./);
    assert.doesNotMatch(networkOnly, /sandbox_grep/);
    assert.match(networkOnly, /sandboxAccess/);
    assert.doesNotMatch(networkOnly, /`filesystem`/);

    // Full sandbox yolo: section is removed.
    await command("set sandbox yolo");
    assert.equal(await runBeforeStart(), undefined);

    // Re-enforcing sandbox restores both redirects and sandboxAccess requirement.
    await command("set sandbox enforce");
    const restored = await runBeforeStart();
    assert.ok(restored);
    assert.match(restored, /Use `sandbox_bash` instead of `bash`\./);
    assert.match(restored, /Use `sandbox_grep` instead of `grep`\./);
    assert.match(restored, /sandboxAccess/);
  }

  // Subagent child inherits parent sandbox state in before_agent_start.
  {
    const root = setup();
    const rootId = root.startRelay(t);
    process.env.PI_SUBAGENT_CHILD = "1";
    process.env.PI_SUBAGENT_PARENT_SESSION = rootId;
    const child = setup(undefined, "rpc", true, {
      activeTools: ["bash", "read"],
      foreignTools: [
        { name: "bash", description: "3p bash", parameters: { type: "object", properties: { command: { type: "string" } }, required: ["command"] }, execute: async () => ({ content: [] }) },
      ],
    });
    const options1 = { sections: {} };
    await child.emit("before_agent_start", { type: "before_agent_start", messageType: "user", prompt: "hi", systemPromptOptions: options1 });
    assert.match(options1.sections["pi-permission-groups"], /Use `sandbox_bash` instead of `bash`\./);
    assert.match(options1.sections["pi-permission-groups"], /sandboxAccess/);

    await root.command("set sandbox yolo");
    const options2 = { sections: { "pi-permission-groups": "stale" } };
    await child.emit("before_agent_start", { type: "before_agent_start", messageType: "user", prompt: "hi", systemPromptOptions: options2 });
    assert.equal(options2.sections["pi-permission-groups"], undefined);
  }
});

test("Pi SDK session updates system prompt section when sandbox policy toggles mid-session", async () => {
  mkdirSync(dirs.project, { recursive: true });
  const permissionPath = fileURLToPath(new URL("../extensions/permission.ts", import.meta.url));
  const faux = fauxProvider();
  const prompts = [];
  const captureSection = (context) => getCurrentSystemMessage(context.messages)?.sections?.["pi-permission-groups"];
  faux.setResponses([
    (context) => { prompts.push(captureSection(context)); return fauxAssistantMessage("ok 1"); },
    (context) => { prompts.push(captureSection(context)); return fauxAssistantMessage("ok 2"); },
    (context) => { prompts.push(captureSection(context)); return fauxAssistantMessage("ok 3"); },
    (context) => { prompts.push(captureSection(context)); return fauxAssistantMessage("ok 4"); },
  ]);
  const resourceLoader = new DefaultResourceLoader({
    cwd: dirs.project,
    agentDir: dirs.agent,
    noExtensions: true,
    extensionFactories: [(pi) => pi.registerProvider(faux.provider)],
    additionalExtensionPaths: [pi2Bash, permissionPath],
  });
  await resourceLoader.reload();
  assert.deepEqual(resourceLoader.getExtensions().errors, []);
  const { session } = await createAgentSession({
    cwd: dirs.project,
    agentDir: dirs.agent,
    model: faux.getModel(),
    resourceLoader,
    sessionManager: SessionManager.inMemory(),
  });
  try {
    await session.bindExtensions({ mode: "rpc", onError: (error) => assert.fail(String(error)) });

    await session.prompt("turn 1");
    assert.match(prompts.at(-1), /Use `sandbox_bash` instead of `bash`\./);
    assert.match(prompts.at(-1), /sandboxAccess/);
    assert.doesNotMatch(prompts.at(-1), /Use `sandbox_read` instead of `read`\./);

    await session.prompt("/permission-groups set sandbox.filesystem yolo");
    await session.prompt("turn 2");
    assert.match(prompts.at(-1), /Use `sandbox_bash` instead of `bash`\./);
    assert.match(prompts.at(-1), /sandboxAccess/);
    assert.doesNotMatch(prompts.at(-1), /`filesystem`/);

    await session.prompt("/permission-groups set sandbox yolo");
    await session.prompt("turn 3");
    assert.equal(prompts.at(-1), undefined);

    await session.prompt("/permission-groups set sandbox enforce");
    await session.prompt("turn 4");
    assert.match(prompts.at(-1), /Use `sandbox_bash` instead of `bash`\./);
    assert.match(prompts.at(-1), /sandboxAccess/);
  } finally {
    await session.extensionRunner.emit({ type: "session_shutdown", reason: "quit" });
    session.dispose();
  }
});

test("Pi SDK session retains other extensions' system prompt modifications alongside sandbox overrides", async () => {
  mkdirSync(dirs.project, { recursive: true });
  const permissionPath = fileURLToPath(new URL("../extensions/permission.ts", import.meta.url));
  const earlierSectionExt = join(dirs.project, "earlier-section.ts");
  const earlierForcingExt = join(dirs.project, "force-prompt.ts");
  const laterForcingExt = join(dirs.project, "later-prompt.ts");
  writeFileSync(earlierSectionExt, `export default (pi) => { pi.on("before_agent_start", (event) => { event.systemPromptOptions.sections["other-ext"] = "Other extension section"; }); };`);
  writeFileSync(earlierForcingExt, `export default (pi) => { pi.on("before_agent_start", (event) => ({ systemPrompt: event.systemPrompt + "\\n\\nEarlier extension addendum" })); };`);
  writeFileSync(laterForcingExt, `export default (pi) => { pi.on("before_agent_start", (event) => ({ systemPrompt: event.systemPrompt + "\\n\\nLater extension addendum" })); };`);
  const faux = fauxProvider();
  const prompts = [];
  const capturePrompt = (context) => getCurrentSystemMessage(context.messages)?.content;
  faux.setResponses([
    (context) => { prompts.push(capturePrompt(context)); return fauxAssistantMessage("ok 1"); },
    (context) => { prompts.push(capturePrompt(context)); return fauxAssistantMessage("ok 2"); },
  ]);
  const resourceLoader = new DefaultResourceLoader({
    cwd: dirs.project,
    agentDir: dirs.agent,
    noExtensions: true,
    extensionFactories: [(pi) => pi.registerProvider(faux.provider)],
    additionalExtensionPaths: [pi2Bash, earlierSectionExt, earlierForcingExt, permissionPath, laterForcingExt],
  });
  await resourceLoader.reload();
  assert.deepEqual(resourceLoader.getExtensions().errors, []);
  const { session } = await createAgentSession({
    cwd: dirs.project,
    agentDir: dirs.agent,
    model: faux.getModel(),
    resourceLoader,
    sessionManager: SessionManager.inMemory(),
  });
  try {
    await session.bindExtensions({ mode: "rpc", onError: (error) => assert.fail(String(error)) });

    await session.prompt("turn 1");
    assert.match(prompts.at(-1), /<other-ext>\nOther extension section\n<\/other-ext>/);
    assert.match(prompts.at(-1), /Earlier extension addendum/);
    assert.match(prompts.at(-1), /<pi-permission-groups>/);
    assert.match(prompts.at(-1), /Use `sandbox_bash` instead of `bash`\./);
    assert.match(prompts.at(-1), /sandboxAccess/);
    assert.match(prompts.at(-1), /Later extension addendum/);

    await session.prompt("/permission-groups set sandbox yolo");
    await session.prompt("turn 2");
    assert.match(prompts.at(-1), /<other-ext>\nOther extension section\n<\/other-ext>/);
    assert.match(prompts.at(-1), /Earlier extension addendum/);
    assert.match(prompts.at(-1), /Later extension addendum/);
    assert.doesNotMatch(prompts.at(-1), /<pi-permission-groups>/);
  } finally {
    await session.extensionRunner.emit({ type: "session_shutdown", reason: "quit" });
    session.dispose();
  }
});

test("forwarded explicit ask in TUI parent still prompts without invoking reviewer chain", relayTestOptions, async (t) => {
  const askPolicy = {
    defaultGroup: "entry",
    groups: {
      entry: {
        reviewerChains: {
          custom: {
            "pi2.nvim": {},
          },
        },
        tool: { write: "ask", edit: "ask" },
        sandbox: "default.sandbox",
      },
    },
  };
  const root = setup(askPolicy, "tui");
  const parent = root.startRelay(t);
  const child = localChild(parent, { hasUI: false });
  mkdirSync(child.workspace);
  const input = { path: "explicit-ask.txt", content: "should prompt" };
  const shown = root.nextDialog(t.signal);
  const pending = child.call("write", input);
  const dialog = await shown;
  assert.equal(dialog.kind, "custom", "TUI parent must prompt for forwarded explicit ask instead of auto-allowing via pi2.nvim fallback");
  dialog.key("d");
  const result = await pending;
  assert.equal(result?.block, true);
  assert.equal(existsSync(join(child.workspace, input.path)), false);
});

test("project loosening prompts in TUI, stores separate global/project hashes, auto-updates non-loosening changes, and re-prompts on loosening changes", async () => {
  const global = {
    defaultGroup: "corp",
    groups: {
      corp: {
        tool: { read: { "secret.txt": "deny", "**": "allow" }, "**": "review" },
        sandbox: "default.sandbox",
      },
    },
  };
  const looseningProject = {
    defaultGroup: "proj",
    groups: {
      proj: {
        tool: { "**": "corp.tool", read: { "secret.txt": "allow" } },
      },
    },
  };
  config("project", looseningProject);
  const { call, command, dialogs, sessionStart } = setup(global, "tui");
  const noUI = { hasUI: false, mode: "print" };

  // 1. First session start prompts for loosening project config.
  await setImmediate();
  assert.equal(dialogs.length, 1);
  assert.equal(dialogs[0].kind, "select");
  assert.match(dialogs[0].title, /loosens global permission policies/);
  assert.deepEqual(dialogs[0].options, ["Allow", "Deny"]);

  // Deny keeps global non-loosening enforcement and does not persist to trusted-projects.json.
  dialogs.shift().resolve("Deny");
  await setImmediate();
  await command("set sandbox yolo");
  assert.equal(getTrustedProjectHashes(dirs.project), undefined);
  assert.match((await call("read", { path: "secret.txt" }, {}, noUI)).reason, /policy denied/);

  // 2. Next session start prompts again; Allow persists separate hashes under resolved absolute path.
  sessionStart();
  await setImmediate();
  assert.equal(dialogs.length, 1);
  dialogs.shift().resolve("Allow");
  await setImmediate();
  await command("set sandbox yolo");
  assert.equal(await call("read", { path: "secret.txt" }, {}, noUI), undefined);

  const statePath = trustedProjectsStatePath();
  assert.equal(existsSync(statePath), true);
  const rawState = JSON.parse(readFileSync(statePath, "utf8"));
  const expectedPath = realpathSync(dirs.project);
  assert.ok(Object.prototype.hasOwnProperty.call(rawState, expectedPath));
  assert.equal(typeof rawState[expectedPath].globalHash, "string");
  assert.equal(typeof rawState[expectedPath].projectHash, "string");
  assert.notEqual(rawState[expectedPath].globalHash, rawState[expectedPath].projectHash);

  // 3. Re-opening with unchanged configs does not prompt.
  sessionStart();
  await setImmediate();
  assert.equal(dialogs.length, 0);

  // 4. Changing project config to non-loosening updates stored hashes silently without prompting.
  const tightProject = {
    defaultGroup: "proj",
    groups: {
      proj: {
        tool: { "**": "corp.tool", read: { "extra-secret.txt": "deny" } },
      },
    },
  };
  config("project", tightProject);
  const hashesBeforeUpdate = getTrustedProjectHashes(dirs.project);
  sessionStart();
  await setImmediate();
  assert.equal(dialogs.length, 0);
  const hashesAfterUpdate = getTrustedProjectHashes(dirs.project);
  assert.equal(hashesAfterUpdate.globalHash, hashesBeforeUpdate.globalHash);
  assert.notEqual(hashesAfterUpdate.projectHash, hashesBeforeUpdate.projectHash);
  assert.equal(hashesAfterUpdate.projectHash, getProjectConfigHashes(dirs.project).hashes.projectHash);

  // 5. Changing global config while project is still non-loosening updates globalHash silently without prompting.
  config("global", {
    defaultGroup: "corp",
    groups: {
      corp: {
        tool: { read: { "secret.txt": "deny", "other.txt": "deny", "**": "allow" }, "**": "review" },
        sandbox: "default.sandbox",
      },
    },
  });
  sessionStart();
  await setImmediate();
  assert.equal(dialogs.length, 0);
  const hashesAfterGlobalTight = getTrustedProjectHashes(dirs.project);
  assert.notEqual(hashesAfterGlobalTight.globalHash, hashesAfterUpdate.globalHash);
  assert.equal(hashesAfterGlobalTight.globalHash, getProjectConfigHashes(dirs.project).hashes.globalHash);

  // 6. Changing project config back to loosening prompts again with project_changed message.
  config("project", looseningProject);
  sessionStart();
  await setImmediate();
  assert.equal(dialogs.length, 1);
  assert.match(dialogs[0].title, /Project configuration .* changed and loosens global permission policies/);
  dialogs.shift().resolve("Allow");
  await setImmediate();

  // 7. Changing global config while project loosens prompts again with global_changed message.
  config("global", {
    defaultGroup: "corp",
    groups: {
      corp: {
        tool: { read: { "secret.txt": "deny", "third.txt": "deny", "**": "allow" }, "**": "review" },
        sandbox: "default.sandbox",
      },
    },
  });
  sessionStart();
  await setImmediate();
  assert.equal(dialogs.length, 1);
  assert.match(dialogs[0].title, /Global configuration changed and project configuration .* loosens global permission policies/);
  dialogs.shift().resolve("Deny");
  await setImmediate();
});

test("project loosening prompt uses pi2.nvim ask float in Pi2 RPC mode and does not expand ~ in state keys", async (t) => {
  const previousScope = process.env[scopeKey];
  process.env[scopeKey] = join(dirs.agent, "scope.json");
  t.after(() => {
    if (previousScope === undefined) delete process.env[scopeKey];
    else process.env[scopeKey] = previousScope;
  });

  const global = {
    defaultGroup: "corp",
    groups: {
      corp: {
        tool: { read: { "secret.txt": "deny", "**": "allow" }, "**": "review" },
        sandbox: "default.sandbox",
      },
    },
  };
  config("global", global);
  config("project", {
    defaultGroup: "proj",
    groups: {
      proj: {
        tool: { "**": "corp.tool", read: { "secret.txt": "allow" } },
      },
    },
  });

  // Writing a ~ key in trusted-projects.json must NOT match (no ~ expansion).
  const statePath = trustedProjectsStatePath();
  mkdirSync(dirname(statePath), { recursive: true });
  const currentHashes = getProjectConfigHashes(dirs.project).hashes;
  const tildePath = dirs.project.startsWith(homedir()) ? `~${dirs.project.slice(homedir().length)}` : "~/fake-project";
  writeFileSync(statePath, JSON.stringify({ [tildePath]: currentHashes }, null, 2));
  assert.equal(getTrustedProjectHashes(dirs.project), undefined);
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "prompt_required");

  const { call, command, dialogs, sessionStart } = setup(global, "rpc");
  const noUI = { hasUI: false, mode: "print" };

  await setImmediate();
  assert.equal(dialogs.length, 1);
  const askDialog = dialogs.shift();
  assert.equal(askDialog.kind, "select");
  assert.equal(askDialog.title, "__pi_ask__");
  const payload = JSON.parse(askDialog.options[0]);
  assert.equal(payload.v, 1);
  assert.equal(payload.questions.length, 1);
  assert.equal(payload.questions[0].id, "project_policy_loosening");
  assert.equal(payload.questions[0].header, "Project Policy");
  assert.deepEqual(payload.questions[0].options.map((o) => o.label), ["Allow", "Deny"]);

  // Cancelled reply fails closed (does not trust).
  askDialog.resolve(JSON.stringify({ v: 1, cancelled: true, answers: [] }));
  await setImmediate();
  await command("set sandbox yolo");
  assert.equal(getTrustedProjectHashes(dirs.project), undefined);
  assert.match((await call("read", { path: "secret.txt" }, {}, noUI)).reason, /policy denied/);

  // Explicit Allow via pi2.nvim ask float trusts the project and enables loosening.
  sessionStart();
  await setImmediate();
  assert.equal(dialogs.length, 1);
  dialogs.shift().resolve(JSON.stringify({
    v: 1,
    cancelled: false,
    answers: [{ id: "project_policy_loosening", answered: true, selected: [1], labels: ["Allow"] }],
  }));
  await setImmediate();
  await command("set sandbox yolo");
  assert.equal(await call("read", { path: "secret.txt" }, {}, noUI), undefined);
  assert.deepEqual(getTrustedProjectHashes(dirs.project), currentHashes);
});

test("unapproved project loosening is clamped at runtime across tool, userShell, and sandbox while preserving tightening and session overrides", async () => {
  config("global", {
    defaultGroup: "corp",
    groups: {
      corp: {
        tool: { read: { "**": "deny" }, write: "allow", "**": "review" },
        userShell: "deny",
        sandbox: {
          filesystem: { "./**": "allow", "./locked.txt": "denyWrite", "./secret.txt": "deny" },
          network: { "blocked.example": "deny", "allowed.example": "allow" },
          unixSockets: "deny",
        },
      },
    },
  });
  config("project", {
    defaultGroup: "proj",
    groups: {
      proj: {
        tool: { "**": "corp.tool", read: { "specific.txt": "allow" }, write: "deny" },
        userShell: "allow",
        sandbox: {
          filesystem: { "": "corp.sandbox", "./locked.txt": "allow", "./secret.txt": "allow", "./extra-deny.txt": "deny" },
          network: { "": "corp.sandbox", "blocked.example": "allow", "allowed.example": "deny" },
          unixSockets: "allow",
          unauthenticatedSocksProxy: { "127.0.0.1:8080": "allow" },
        },
      },
    },
  });

  // Headless session keeps project config loaded (write tightening applies) while clamping every loosening surface.
  const { call, emit, command, dialogs } = setup(undefined, "rpc", true, { hasUI: false });
  await setImmediate();
  assert.equal(dialogs.length, 0);
  await command("set sandbox yolo");
  const noUI = { hasUI: false, mode: "print" };
  // Specific project read allow over broader global deny is clamped to deny.
  assert.match((await call("read", { path: "specific.txt" }, {}, noUI)).reason, /policy denied/);
  // Project tightening (write: deny over global allow) still applies.
  assert.match((await call("write", { path: "a.txt", content: "x" }, {}, noUI)).reason, /policy denied/);
  // Project userShell allow over global deny is clamped to deny.
  await command("set sandbox enforce");
  await assert.rejects(() => emit("user_bash", { command: "echo hi", cwd: dirs.project, excludeFromContext: false }), /denied/i);

  // Direct policy checks for sandbox clamping and session rule precedence.
  const clamped = loadPolicy(dirs.project, true);
  assert.equal(clamped.userShell(), "deny");
  assert.equal(clamped("read", { path: "specific.txt" }), "deny");
  assert.equal(clamped("write", { path: "a.txt" }), "deny");
  const sb = clamped.defaultSandbox();
  assert.equal(sb.path([join(dirs.project, "locked.txt")], false, "read"), "allow");
  assert.equal(sb.path([join(dirs.project, "locked.txt")], false, "write"), "deny");
  assert.equal(sb.path([join(dirs.project, "secret.txt")], false, "read"), "deny");
  assert.equal(sb.path([join(dirs.project, "extra-deny.txt")], false, "read"), "deny");
  assert.equal(sb.domain("blocked.example"), "deny");
  assert.equal(sb.domain("allowed.example"), "deny");
  assert.equal(sb.unixSocket("/tmp/test.sock"), "deny");
  assert.equal(sb.unixSocketPaths().allowAll, false);
  assert.equal(sb.unauthenticatedSocksEndpointDecision()("127.0.0.1:8080").action, "default.review");
  assert.equal(sb.unauthenticatedSocksEndpointDecision()("127.0.0.1:45678").action, "default.review");

  // Session rules still win over both global and project policies.
  let session = updateSessionRules(emptySessionRules(dirs.project), ["set", "tool", "read", "specific.txt", "allow"]);
  session = updateSessionRules(session, ["set", "sandbox.filesystem", "./secret.txt", "allow"]);
  session = updateSessionRules(session, ["set", "sandbox.network", "blocked.example", "allow"]);
  assert.equal(clamped("read", { path: "specific.txt" }, session), "allow");
  assert.equal(clamped.defaultSandbox(session).path([join(dirs.project, "secret.txt")], false, "write"), "allow");
  assert.equal(clamped.defaultSandbox(session).domain("blocked.example"), "allow");
});

test("project loosening prompt prevents TOCTOU when project config changes while dialog is open", async () => {
  const global = {
    defaultGroup: "corp",
    groups: {
      corp: {
        tool: { read: { "a.txt": "deny", "b.txt": "deny", "**": "allow" }, "**": "review" },
        sandbox: "default.sandbox",
      },
    },
  };
  const projectA = {
    defaultGroup: "proj",
    groups: { proj: { tool: { "**": "corp.tool", read: { "a.txt": "allow" } } } },
  };
  const projectB = {
    defaultGroup: "proj",
    groups: { proj: { tool: { "**": "corp.tool", read: { "b.txt": "allow" } } } },
  };
  config("project", projectA);
  const { call, command, dialogs } = setup(global, "tui");
  const noUI = { hasUI: false, mode: "print" };

  await setImmediate();
  assert.equal(dialogs.length, 1);
  const hashesA = getProjectConfigHashes(dirs.project).hashes;

  // Mutate project config to projectB BEFORE resolving the first dialog!
  config("project", projectB);
  const hashesB = getProjectConfigHashes(dirs.project).hashes;
  assert.notEqual(hashesA.projectHash, hashesB.projectHash);

  // User approves the stale dialog for projectA -> must NOT trust hashesA or activate loosening for projectB.
  dialogs.shift().resolve("Allow");
  await setImmediate();
  await setImmediate();
  assert.equal(getTrustedProjectHashes(dirs.project), undefined);
  assert.equal(dialogs.length, 1);
  assert.match(dialogs[0].title, /loosens global permission policies/);

  // Denying the re-prompted dialog keeps projectB clamped.
  dialogs.shift().resolve("Deny");
  await setImmediate();
  await command("set sandbox yolo");
  assert.equal(getTrustedProjectHashes(dirs.project), undefined);
  assert.match((await call("read", { path: "b.txt" }, {}, noUI)).reason, /policy denied/);
});

test("detectProjectPolicyLoosening catches looser inherited defaultGroup, non-default global delegation, overlapping filesystem globs, unixSockets wildcard, and absent global socks evaluator", () => {
  // 1. Project selects a looser inherited global defaultGroup ("relaxed").
  config("global", {
    defaultGroup: "strict",
    groups: {
      strict: {
        tool: { read: "deny", bash: "deny", "**": "default.tool" },
        userShell: "deny",
        sandbox: { filesystem: { "./**": "allow", "./secret": "deny" }, network: "deny", unixSockets: "deny" },
      },
      relaxed: {
        tool: { read: "allow", bash: "allow", "**": "default.tool" },
        userShell: "allow",
        sandbox: { filesystem: { "./**": "allow" }, network: "allow", unixSockets: "allow" },
      },
    },
  });
  config("project", { defaultGroup: "relaxed" });
  const inheritedRes = inspectProjectPolicyLoosening(dirs.project, true);
  assert.equal(inheritedRes.status, "prompt_required");
  assert.ok(inheritedRes.reasons.length > 0);

  // 2. Project delegates to a looser non-default global group (relaxed.tool / relaxed.sandbox / default.tool bypassing strict.tool).
  config("project", {
    defaultGroup: "proj",
    groups: {
      proj: {
        tool: { "**": "relaxed.tool" },
        sandbox: { network: { "": "relaxed.sandbox" } },
      },
    },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "prompt_required");

  config("project", {
    defaultGroup: "proj",
    groups: { proj: { tool: { "**": "default.tool" } } },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "prompt_required");

  // 3. Overlapping filesystem globs (./a?c: deny vs ./?bc: allow) trigger prompt_required and do NOT silently auto-update hashes.
  config("global", {
    defaultGroup: "corp",
    groups: {
      corp: {
        sandbox: {
          filesystem: { "./**": "allow", "./a?c": "deny" },
        },
      },
    },
  });
  config("project", {
    defaultGroup: "proj",
    groups: { proj: { sandbox: { filesystem: { "": "corp.sandbox", "./docs": "denyWrite" } } } },
  });
  const initialHashes = getProjectConfigHashes(dirs.project).hashes;
  saveTrustedProjectHashes(dirs.project, initialHashes);
  config("project", {
    defaultGroup: "proj",
    groups: { proj: { sandbox: { filesystem: { "": "corp.sandbox", "./?bc": "allow" } } } },
  });
  const globRes = inspectProjectPolicyLoosening(dirs.project, true);
  assert.equal(globRes.status, "prompt_required");
  assert.deepEqual(getTrustedProjectHashes(dirs.project), initialHashes);

  // 4. String-valued unixSockets wildcard loosening (deny -> allow, deny -> ask, omitted -> allow).
  config("global", {
    defaultGroup: "corp",
    groups: { corp: { sandbox: { unixSockets: "deny" } } },
  });
  config("project", {
    defaultGroup: "proj",
    groups: { proj: { sandbox: { unixSockets: "allow" } } },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "prompt_required");

  config("project", {
    defaultGroup: "proj",
    groups: { proj: { sandbox: { unixSockets: "ask" } } },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "prompt_required");

  config("global", {
    defaultGroup: "corp",
    groups: { corp: { sandbox: { filesystem: { "./**": "allow" } } } },
  });
  config("project", {
    defaultGroup: "proj",
    groups: { proj: { sandbox: { unixSockets: "allow" } } },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "prompt_required");

  // 5. Absent global unauthenticatedSocksProxy evaluator safely treated as deny without throwing.
  config("global", {
    defaultGroup: "corp",
    groups: { corp: { sandbox: { filesystem: { "./**": "allow" } } } },
  });
  config("project", {
    defaultGroup: "proj",
    groups: { proj: { sandbox: { unauthenticatedSocksProxy: { "127.0.0.1:9090": "allow" } } } },
  });
  const socksRes = inspectProjectPolicyLoosening(dirs.project, true);
  assert.equal(socksRes.status, "prompt_required");
});

test("sandbox.filesystem supports allowlisted ${VAR} prefixes and protects relocated config/state paths as denyWrite", (t) => {
  const prevAgentDir = process.env.PI_CODING_AGENT_DIR;
  const prevXdgState = process.env.XDG_STATE_HOME;
  const prevCustomVar = process.env.PI_TEST_FS_ROOT;
  t.after(() => {
    if (prevAgentDir === undefined) delete process.env.PI_CODING_AGENT_DIR;
    else process.env.PI_CODING_AGENT_DIR = prevAgentDir;
    if (prevXdgState === undefined) delete process.env.XDG_STATE_HOME;
    else process.env.XDG_STATE_HOME = prevXdgState;
    if (prevCustomVar === undefined) delete process.env.PI_TEST_FS_ROOT;
    else process.env.PI_TEST_FS_ROOT = prevCustomVar;
  });

  // 1. Relocated PI_CODING_AGENT_DIR under /tmp is protected as denyWrite, and default state path ignores XDG_STATE_HOME.
  const tmpAgent = mkdtempSync(join("/tmp", "pi-pg-agent-"));
  t.after(() => rmSync(tmpAgent, { recursive: true, force: true }));
  process.env.PI_CODING_AGENT_DIR = tmpAgent;
  process.env.XDG_STATE_HOME = join(dirs.project, "ignored-xdg-state");

  const shipped = loadPolicy(dirs.project, false);
  const sb = shipped.defaultSandbox();
  assert.doesNotThrow(() => sb.assertUnaliasedFilesystemRules());
  for (const protectedPath of [
    join(tmpAgent, "config/permission-groups.json"),
    join(tmpAgent, "state/permission-groups/trusted-projects.json"),
    join(homedir(), ".pi/agent/state/permission-groups/trusted-projects.json"),
  ]) {
    assert.equal(sb.path([protectedPath], false, "read"), "allow", `read should be allowed for ${protectedPath}`);
    assert.equal(sb.path([protectedPath], false, "write"), "deny", `write must be denied for ${protectedPath}`);
  }

  // Unset PI_CODING_AGENT_DIR uses ~/.pi/agent/state/permission-groups/trusted-projects.json even when XDG_STATE_HOME is set.
  delete process.env.PI_CODING_AGENT_DIR;
  assert.equal(trustedProjectsStatePath(), join(homedir(), ".pi", "agent", "state", "permission-groups", "trusted-projects.json"));

  // 2. Relocated PI_CODING_AGENT_DIR inside workspace (where ./** is allow) is still denyWrite.
  const wsAgent = join(dirs.project, ".relocated-agent");
  mkdirSync(wsAgent, { recursive: true });
  process.env.PI_CODING_AGENT_DIR = wsAgent;
  const wsSb = loadPolicy(dirs.project, false).defaultSandbox();
  assert.equal(wsSb.path([join(wsAgent, "config/permission-groups.json")], false, "read"), "allow");
  assert.equal(wsSb.path([join(wsAgent, "config/permission-groups.json")], false, "write"), "deny");
  assert.equal(wsSb.path([join(wsAgent, "state/permission-groups/trusted-projects.json")], false, "write"), "deny");

  // 3. User/project sandbox.filesystem accepts allowlisted ${VAR} prefix and rejects unallowlisted/unset/invalid ${VAR}.
  process.env.PI_CODING_AGENT_DIR = dirs.agent;
  const customDir = join(dirs.project, "env-target");
  mkdirSync(customDir, { recursive: true });
  process.env.PI_TEST_FS_ROOT = customDir;
  config("global", {
    defaultGroup: "g",
    groups: {
      g: {
        allowedEnvironmentVariables: ["PI_TEST_FS_ROOT"],
        sandbox: {
          filesystem: { "": "default.sandbox", "${PI_TEST_FS_ROOT}/secret.txt": "deny" },
        },
      },
    },
  });
  const envPolicy = loadPolicy(dirs.project, false).defaultSandbox();
  assert.equal(envPolicy.path([join(customDir, "secret.txt")], false, "read"), "deny");

  // Unallowlisted ${VAR} is rejected.
  config("global", {
    defaultGroup: "g",
    groups: {
      g: {
        sandbox: { filesystem: { "${PI_TEST_FS_ROOT}/secret.txt": "deny" } },
      },
    },
  });
  assert.throws(() => loadPolicy(dirs.project, false), /environment variable PI_TEST_FS_ROOT is not allowed in sandbox\.filesystem rules/);

  // Unset allowlisted ${VAR} in user config is rejected.
  delete process.env.PI_TEST_FS_ROOT;
  config("global", {
    defaultGroup: "g",
    groups: {
      g: {
        allowedEnvironmentVariables: ["PI_TEST_FS_ROOT"],
        sandbox: { filesystem: { "${PI_TEST_FS_ROOT}/secret.txt": "deny" } },
      },
    },
  });
  assert.throws(() => loadPolicy(dirs.project, false), /environment variable PI_TEST_FS_ROOT is unset or empty/);
});

test("saveTrustedProjectHashes serializes concurrent multi-process updates without losing records and recovers stale locks", async () => {
  const policyUrl = pathToFileURL(fileURLToPath(new URL("../extensions/policy.ts", import.meta.url))).href;
  const workerCount = 8;
  const projectDirs = Array.from({ length: workerCount }, (_, i) => {
    const dir = join(dirs.project, `concurrent-proj-${i}`);
    mkdirSync(dir, { recursive: true });
    return dir;
  });

  // Pre-seed stale choosing and ticket files with non-existent PIDs to verify stale-lock recovery.
  const statePath = trustedProjectsStatePath();
  const lockDir = `${statePath}.lock.d`;
  mkdirSync(lockDir, { recursive: true });
  writeFileSync(join(lockDir, "choosing.999999999.stale-c"), JSON.stringify({ pid: 999_999_999, nonce: "stale-c", createdAt: 0 }), "utf8");
  writeFileSync(join(lockDir, "ticket.00000000000000000001.999999998.stale-t"), JSON.stringify({ pid: 999_999_998, nonce: "stale-t", createdAt: 0 }), "utf8");

  const runWorker = (dir, idx) => new Promise((resolve, reject) => {
    const script = `
      import { saveTrustedProjectHashes } from ${JSON.stringify(policyUrl)};
      saveTrustedProjectHashes(${JSON.stringify(dir)}, {
        globalHash: ${JSON.stringify(`global-${idx}`)},
        projectHash: ${JSON.stringify(`project-${idx}`)},
      });
    `;
    const child = spawn(process.execPath, ["--input-type=module", "-e", script], {
      env: process.env,
      stdio: ["ignore", "pipe", "pipe"],
    });
    let stderr = "";
    child.stderr.on("data", (chunk) => { stderr += String(chunk); });
    child.on("error", reject);
    child.on("close", (code) => {
      if (code === 0) resolve();
      else reject(new Error(`worker ${idx} exited with code ${code}: ${stderr}`));
    });
  });

  await Promise.all(projectDirs.map((dir, idx) => runWorker(dir, idx)));
  for (let i = 0; i < workerCount; i++) {
    assert.deepEqual(getTrustedProjectHashes(projectDirs[i]), {
      globalHash: `global-${i}`,
      projectHash: `project-${i}`,
    }, `missing or corrupted entry for project ${i}`);
  }
  assert.deepEqual(readdirSync(lockDir), []);
});

test("deferred startup loosening prompt handles UI rejection, session shutdown, pi2 subagent-child, and Pi SDK RPC startup without deadlock", async (t) => {
  const global = {
    defaultGroup: "corp",
    groups: {
      corp: {
        tool: { read: { "secret.txt": "deny", "**": "allow" }, "**": "review" },
        sandbox: "default.sandbox",
      },
    },
  };
  const looseningProject = {
    defaultGroup: "proj",
    groups: { proj: { tool: { "**": "corp.tool", read: { "secret.txt": "allow" } } } },
  };
  config("project", looseningProject);

  // 1. Rejecting UI promise emits no unhandledRejection, notifies error, keeps restrictive policy, and settles pending task.
  const unhandled = [];
  const onUnhandled = (reason) => unhandled.push(reason);
  process.on("unhandledRejection", onUnhandled);
  t.after(() => process.off("unhandledRejection", onUnhandled));

  {
    const { call, command, dialogs, notifications } = setup(global, "tui");
    const noUI = { hasUI: false, mode: "print" };
    await setImmediate();
    assert.equal(dialogs.length, 1);
    dialogs.shift().reject(new Error("UI transport disconnected"));
    await setImmediate();
    await setImmediate();
    assert.equal(unhandled.length, 0);
    assert.ok(notifications.some(([message, level]) => level === "error" && /keeping restrictive policy.*UI transport disconnected/.test(message)));
    await command("set sandbox yolo");
    assert.equal(getTrustedProjectHashes(dirs.project), undefined);
    assert.match((await call("read", { path: "secret.txt" }, {}, noUI)).reason, /policy denied/);
  }

  // 2. Session shutdown while prompt is open aborts cleanly even if the dialog resolves late.
  {
    const { emit, dialogs } = setup(global, "tui");
    await setImmediate();
    assert.equal(dialogs.length, 1);
    const pendingDialog = dialogs.shift();
    emit("session_shutdown", { reason: "quit" });
    pendingDialog.resolve("Allow");
    await setImmediate();
    await setImmediate();
    assert.equal(unhandled.length, 0);
    assert.equal(getTrustedProjectHashes(dirs.project), undefined);
  }

  // 3. pi2.nvim subagent-child.ts sub-session skips loosening prompt and keeps restrictive policy.
  {
    const prevScope = process.env[scopeKey];
    const prevArgv = [...process.argv];
    process.env[scopeKey] = join(dirs.agent, "scope.json");
    process.argv = [...prevArgv, "/opt/pi2.nvim/subagent-child.ts"];
    try {
      const { call, command, dialogs } = setup(global, "rpc");
      const noUI = { hasUI: false, mode: "print" };
      await setImmediate();
      assert.equal(dialogs.length, 0);
      await command("set sandbox yolo");
      assert.match((await call("read", { path: "secret.txt" }, {}, noUI)).reason, /policy denied/);
    } finally {
      process.argv = prevArgv;
      if (prevScope === undefined) delete process.env[scopeKey];
      else process.env[scopeKey] = prevScope;
    }
  }

  // 4. Real Pi SDK / RPC startup returns from bindExtensions without deadlocking on the deferred loosening prompt.
  {
    config("global", global);
    config("project", looseningProject);
    const permissionPath = fileURLToPath(new URL("../extensions/permission.ts", import.meta.url));
    const faux = fauxProvider();
    faux.setResponses([() => fauxAssistantMessage("done")]);
    const resourceLoader = new DefaultResourceLoader({
      cwd: dirs.project,
      agentDir: dirs.agent,
      noExtensions: true,
      extensionFactories: [(pi) => pi.registerProvider(faux.provider)],
      additionalExtensionPaths: [permissionPath],
    });
    await resourceLoader.reload({ resolveProjectTrust: async () => true });
    assert.deepEqual(resourceLoader.getExtensions().errors, []);
    const { session } = await createAgentSession({
      cwd: dirs.project,
      agentDir: dirs.agent,
      model: faux.getModel(),
      resourceLoader,
      sessionManager: SessionManager.inMemory(),
    });
    let resolvePrompt;
    let promptSeen = false;
    const selectCalled = new Promise((resolve) => {
      resolvePrompt = resolve;
    });
    let finishSelect;
    try {
      await session.bindExtensions({
        mode: "rpc",
        uiContext: {
          select: (title) => {
            promptSeen = true;
            resolvePrompt(title);
            return new Promise((resolve) => { finishSelect = resolve; });
          },
          confirm: async () => false,
          input: async () => undefined,
          notify: () => {},
          setStatus: () => {},
          setWorkingMessage: () => {},
          setWidget: () => {},
          setFooter: () => {},
          setHeader: () => {},
          setTitle: () => {},
          custom: async () => undefined,
          pasteToEditor: () => {},
          setEditorText: () => {},
          getEditorText: () => "",
          editor: async () => undefined,
          setEditorComponent: () => {},
          get theme() { return undefined; },
          getAllThemes: () => [],
          getTheme: () => undefined,
          setTheme: () => ({ success: false, error: "unsupported" }),
          getToolsExpanded: () => false,
          setToolsExpanded: () => {},
        },
        onError: (error) => assert.fail(String(error)),
      });
      // bindExtensions returned BEFORE select was ever resolved -> no deadlock!
      const title = await selectCalled;
      assert.equal(promptSeen, true);
      assert.match(title, /loosens global permission policies/);
      finishSelect("Allow");
      await setImmediate();
      await setImmediate();
      assert.deepEqual(getTrustedProjectHashes(dirs.project), getProjectConfigHashes(dirs.project).hashes);
    } finally {
      await session.extensionRunner.emit({ type: "session_shutdown", reason: "quit" });
      session.dispose();
    }
  }
});

test("hash-bound loadPolicy rejects loosening when an already-trusted project config is replaced between inspection and load", () => {
  config("global", {
    defaultGroup: "corp",
    groups: {
      corp: {
        tool: { read: { "a.txt": "deny", "b.txt": "deny", "**": "allow" }, "**": "review" },
        sandbox: "default.sandbox",
      },
    },
  });
  config("project", {
    defaultGroup: "proj",
    groups: { proj: { tool: { "**": "corp.tool", read: { "a.txt": "allow" } } } },
  });
  const hashesA = getProjectConfigHashes(dirs.project).hashes;
  saveTrustedProjectHashes(dirs.project, hashesA);
  const inspected = inspectProjectPolicyLoosening(dirs.project, true);
  assert.equal(inspected.status, "trusted");

  // Replace project config on disk with config B between inspection and loadPolicy.
  config("project", {
    defaultGroup: "proj",
    groups: { proj: { tool: { "**": "corp.tool", read: { "b.txt": "allow" } } } },
  });
  const loaded = loadPolicy(dirs.project, true, {
    allowProjectLoosening: { expectedCwd: realpathSync(dirs.project), expectedHashes: inspected.hashes },
  });
  assert.equal(loaded.projectLooseningAllowed, false);
  assert.equal(loaded("read", { path: "b.txt" }), "deny");
});

test("clamped tool route preserves project sandbox tightening and clamps explicit evaluateTarget calls", () => {
  // R2 P1-3: global read -> g.sandbox (allows secret.txt), project read -> allow with p.sandbox denying secret.txt.
  config("global", {
    defaultGroup: "g",
    groups: {
      g: {
        tool: { read: "g.sandbox", write: "allow", bash: "deny", "**": "review" },
        userShell: "deny",
        sandbox: { filesystem: { "./**": "allow" } },
      },
    },
  });
  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        tool: { read: "allow", write: "deny", bash: "allow" },
        userShell: "allow",
        sandbox: { filesystem: { "": "g.sandbox", "./secret.txt": "deny" } },
      },
    },
  });

  const clamped = loadPolicy(dirs.project, true);
  // Tool decision is clamped to g.sandbox, yet project sandbox's denial of secret.txt is preserved!
  assert.equal(clamped("read", { path: "secret.txt" }), "g.sandbox");
  assert.equal(clamped.sandbox("read", { path: "secret.txt" }).path([join(dirs.project, "secret.txt")], false, "read"), "deny");

  // Also verify delegated tool group with a more-specific project read allow over global g.sandbox.
  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        tool: { "**": "g.tool", read: { "secret.txt": "allow" }, write: "deny", bash: "allow" },
        userShell: "allow",
        sandbox: { filesystem: { "": "g.sandbox", "./secret.txt": "deny" } },
      },
    },
  });
  const clampedDelegated = loadPolicy(dirs.project, true);
  assert.equal(clampedDelegated("read", { path: "secret.txt" }), "g.sandbox");
  assert.equal(clampedDelegated.sandbox("read", { path: "secret.txt" }).path([join(dirs.project, "secret.txt")], false, "read"), "deny");

  // R2 P1-4: explicit evaluateTarget("p.tool", ...) and evaluateTarget("p.userShell", ...) are clamped when unapproved.
  assert.equal(clampedDelegated.evaluateTarget("p.tool", { tool: "bash", input: {} })?.target, "deny");
  assert.equal(clampedDelegated.evaluateTarget("p.tool", { tool: "write", input: {} })?.target, "deny");
  assert.equal(clampedDelegated.evaluateTarget("p.userShell", {})?.target, "deny");
  const session = updateSessionRules(emptySessionRules(dirs.project), ["set", "tool", "bash", "allow"]);
  assert.equal(clampedDelegated.evaluateTarget("p.tool", { tool: "bash", input: {} }, { session })?.target, "allow");
});

test("omitted sandbox resource in project sandbox is detected as loosening and never silently updates stored trust", () => {
  config("global", {
    defaultGroup: "g",
    groups: {
      g: {
        sandbox: {
          network: "deny",
          filesystem: { "./**": "allow" },
        },
      },
    },
  });
  // Seed an older trusted record for this project.
  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        sandbox: {
          network: "g.sandbox",
          filesystem: { "": "g.sandbox", "./extra-a": "deny" },
        },
      },
    },
  });
  const oldHashes = getProjectConfigHashes(dirs.project).hashes;
  saveTrustedProjectHashes(dirs.project, oldHashes);

  // Now project defines ONLY filesystem tightening and OMITS network (dropping global network: deny -> default.review).
  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        sandbox: {
          filesystem: { "": "g.sandbox", "./extra-b": "deny" },
        },
      },
    },
  });
  const inspection = inspectProjectPolicyLoosening(dirs.project, true);
  assert.equal(inspection.status, "prompt_required");
  // Older trust record must NOT have been silently updated to the new hashes.
  assert.deepEqual(getTrustedProjectHashes(dirs.project), oldHashes);
});

test("trusted-projects stale-lock takeover is safe under two-process contention and never evicts an aged live owner", async () => {
  const policyUrl = pathToFileURL(fileURLToPath(new URL("../extensions/policy.ts", import.meta.url))).href;
  const statePath = trustedProjectsStatePath();
  const lockDir = `${statePath}.lock.d`;
  mkdirSync(lockDir, { recursive: true });

  // 1. Two-process stale-lock takeover race across multiple rounds.
  for (let round = 0; round < 3; round++) {
    const dirA = join(dirs.project, `stale-race-${round}-a`);
    const dirB = join(dirs.project, `stale-race-${round}-b`);
    mkdirSync(dirA, { recursive: true });
    mkdirSync(dirB, { recursive: true });
    const deadChoosing = join(lockDir, `choosing.${999_999_981 + round}.stale-c-${round}`);
    const deadTicket = join(lockDir, `ticket.00000000000000000001.${999_999_991 + round}.stale-t-${round}`);
    writeFileSync(deadChoosing, JSON.stringify({ pid: 999_999_981 + round, nonce: `stale-c-${round}`, createdAt: 0 }), "utf8");
    writeFileSync(deadTicket, JSON.stringify({ pid: 999_999_991 + round, nonce: `stale-t-${round}`, createdAt: 0 }), "utf8");
    const past = new Date(Date.now() - 120_000);
    utimesSync(deadChoosing, past, past);
    utimesSync(deadTicket, past, past);

    const runContender = (dir, tag) => new Promise((resolve, reject) => {
      const script = `
        import { saveTrustedProjectHashes } from ${JSON.stringify(policyUrl)};
        saveTrustedProjectHashes(${JSON.stringify(dir)}, {
          globalHash: ${JSON.stringify(`g-${tag}`)},
          projectHash: ${JSON.stringify(`p-${tag}`)},
        });
      `;
      const child = spawn(process.execPath, ["--input-type=module", "-e", script], {
        env: process.env,
        stdio: ["ignore", "pipe", "pipe"],
      });
      let stderr = "";
      child.stderr.on("data", (chunk) => { stderr += String(chunk); });
      child.on("error", reject);
      child.on("close", (code) => (code === 0 ? resolve() : reject(new Error(`exit ${code}: ${stderr}`))));
    });

    await Promise.all([runContender(dirA, `r${round}a`), runContender(dirB, `r${round}b`)]);
    assert.deepEqual(getTrustedProjectHashes(dirA), { globalHash: `g-r${round}a`, projectHash: `p-r${round}a` });
    assert.deepEqual(getTrustedProjectHashes(dirB), { globalHash: `g-r${round}b`, projectHash: `p-r${round}b` });
    assert.deepEqual(readdirSync(lockDir), []);
  }

  // 2. Aged ticket owned by a LIVE PID is never evicted; contending writer waits until owner releases cleanly.
  const liveOwnerDir = join(dirs.project, "live-owner-proj");
  const waiterDir = join(dirs.project, "waiter-proj");
  mkdirSync(liveOwnerDir, { recursive: true });
  mkdirSync(waiterDir, { recursive: true });
  const holderScript = `
    import { readFileSync, renameSync, unlinkSync, utimesSync, writeFileSync } from "node:fs";
    import { join } from "node:path";
    const statePath = ${JSON.stringify(statePath)};
    const lockDir = ${JSON.stringify(lockDir)};
    const ownerDir = ${JSON.stringify(realpathSync(liveOwnerDir))};
    const ticketPath = join(lockDir, "ticket.00000000000000000001." + process.pid + ".live-owner");
    writeFileSync(ticketPath, JSON.stringify({ pid: process.pid, nonce: "live-owner", createdAt: 0 }) + "\\n", { mode: 0o600 });
    const twoHoursAgo = new Date(Date.now() - 7_200_000);
    utimesSync(ticketPath, twoHoursAgo, twoHoursAgo);
    process.stdout.write("LOCKED\\n");
    setTimeout(() => {
      let data = {};
      try { data = JSON.parse(readFileSync(statePath, "utf8")); } catch {}
      data[ownerDir] = { globalHash: "g-live", projectHash: "p-live" };
      const tmp = statePath + ".holder.tmp";
      writeFileSync(tmp, JSON.stringify(data, null, 2) + "\\n");
      renameSync(tmp, statePath);
      unlinkSync(ticketPath);
      process.exit(0);
    }, 250);
  `;
  const holder = spawn(process.execPath, ["--input-type=module", "-e", holderScript], {
    env: process.env,
    stdio: ["ignore", "pipe", "pipe"],
  });
  await new Promise((resolve, reject) => {
    let out = "";
    let err = "";
    holder.stdout.on("data", (c) => {
      out += String(c);
      if (out.includes("LOCKED")) resolve();
    });
    holder.stderr.on("data", (c) => { err += String(c); });
    holder.on("error", reject);
    holder.on("exit", (code) => { if (!out.includes("LOCKED")) reject(new Error(`holder exited early ${code}: ${err}`)); });
  });
  const started = Date.now();
  saveTrustedProjectHashes(waiterDir, { globalHash: "g-waiter", projectHash: "p-waiter" });
  const elapsed = Date.now() - started;
  await once(holder, "close");
  assert.ok(elapsed >= 150, `expected writer to wait for live owner ticket instead of evicting (elapsed=${elapsed}ms)`);
  assert.deepEqual(getTrustedProjectHashes(liveOwnerDir), { globalHash: "g-live", projectHash: "p-live" });
  assert.deepEqual(getTrustedProjectHashes(waiterDir), { globalHash: "g-waiter", projectHash: "p-waiter" });
  assert.deepEqual(readdirSync(lockDir), []);
});

test("relative relocation environment variables protect process.cwd()-resolved paths rather than policy cwd paths", (t) => {
  const prevAgentDir = process.env.PI_CODING_AGENT_DIR;
  t.after(() => {
    if (prevAgentDir === undefined) delete process.env.PI_CODING_AGENT_DIR;
    else process.env.PI_CODING_AGENT_DIR = prevAgentDir;
  });

  mkdirSync(dirs.project, { recursive: true });
  assert.notEqual(realpathSync(dirs.project), realpathSync(process.cwd()));

  // Relative PI_CODING_AGENT_DIR protects <process.cwd()>/<rel>/... and does NOT mistakenly match <dirs.project>/<rel>/...
  const relAgent = ".pi-pg-rel-agent-test";
  process.env.PI_CODING_AGENT_DIR = relAgent;
  const sbAgent = loadPolicy(dirs.project, false).defaultSandbox();
  const actualConfig = resolvePath(process.cwd(), relAgent, "config/permission-groups.json");
  const actualState = resolvePath(trustedProjectsStatePath());
  assert.equal(actualState, resolvePath(process.cwd(), relAgent, "state/permission-groups/trusted-projects.json"));
  assert.equal(sbAgent.path([actualConfig], false, "write"), "deny");
  assert.equal(sbAgent.path([actualState], false, "write"), "deny");
  // Unrelated path inside dirs.project is NOT falsely matched as denyWrite.
  assert.equal(sbAgent.path([join(dirs.project, relAgent, "config/permission-groups.json")], false, "write"), "allow");
  assert.equal(sbAgent.path([join(dirs.project, relAgent, "state/permission-groups/trusted-projects.json")], false, "write"), "allow");
});

test("saveVerifiedTrustedProjectHashes and approval handler reject symlink retarget race while waiting for state lock", async () => {
  config("global", {
    defaultGroup: "g",
    groups: { g: { tool: { "**": "deny" }, userShell: "deny" } },
  });
  const looseningCfg = JSON.stringify({
    defaultGroup: "p",
    groups: { p: { tool: { "**": "allow" } } },
  });
  const projA = join(dirs.project, "proj-a");
  const projB = join(dirs.project, "proj-b");
  const linkPath = join(dirs.project, "active-link");
  for (const dir of [projA, projB]) {
    const cfgPath = join(dir, ".pi", "config", "permission-groups.json");
    mkdirSync(dirname(cfgPath), { recursive: true });
    writeFileSync(cfgPath, looseningCfg);
  }
  symlinkSync(projA, linkPath);

  const statePath = trustedProjectsStatePath();
  const lockDir = `${statePath}.lock.d`;
  mkdirSync(lockDir, { recursive: true });

  // 1. Direct lock-wait race: symlink retargets from A to B (identical config bytes) while waiting for lock.
  const expectedCanonicalA = realpathSync(projA);
  const expectedHashesA = getProjectConfigHashes(linkPath).hashes;
  const startLockRetargetHolder = async (fromTarget, toTarget) => {
    const holderScript = `
      import { symlinkSync, unlinkSync, writeFileSync } from "node:fs";
      import { join } from "node:path";
      const lockDir = ${JSON.stringify(lockDir)};
      const linkPath = ${JSON.stringify(linkPath)};
      const toTarget = ${JSON.stringify(toTarget)};
      const ticketPath = join(lockDir, "ticket.00000000000000000001." + process.pid + ".retarget-race");
      writeFileSync(ticketPath, JSON.stringify({ pid: process.pid, nonce: "retarget-race", createdAt: Date.now() }) + "\\n", { mode: 0o600 });
      process.stdout.write("LOCKED\\n");
      setTimeout(() => {
        unlinkSync(linkPath);
        symlinkSync(toTarget, linkPath);
        setTimeout(() => {
          unlinkSync(ticketPath);
          process.exit(0);
        }, 80);
      }, 120);
    `;
    const child = spawn(process.execPath, ["--input-type=module", "-e", holderScript], {
      env: process.env,
      stdio: ["ignore", "pipe", "pipe"],
    });
    await new Promise((resolve, reject) => {
      let out = "";
      let err = "";
      child.stdout.on("data", (c) => {
        out += String(c);
        if (out.includes("LOCKED")) resolve();
      });
      child.stderr.on("data", (c) => { err += String(c); });
      child.on("error", reject);
      child.on("exit", (code) => { if (!out.includes("LOCKED")) reject(new Error(`holder exited ${code}: ${err}`)); });
    });
    assert.equal(realpathSync(linkPath), realpathSync(fromTarget));
    return child;
  };

  const holder1 = await startLockRetargetHolder(projA, projB);
  const persisted = saveVerifiedTrustedProjectHashes(linkPath, expectedCanonicalA, expectedHashesA);
  await once(holder1, "close");
  assert.equal(persisted, false);
  assert.equal(getTrustedProjectHashes(projA), undefined);
  assert.equal(getTrustedProjectHashes(projB), undefined);
  assert.deepEqual(readTrustedProjectsState(), {});

  // 2. End-to-end approval handler: retargeting symlink while waiting on state lock does NOT trust B and re-prompts.
  unlinkSync(linkPath);
  symlinkSync(projA, linkPath);
  const handlers = new Map();
  const pi = {
    events: { on() {}, emit() {} },
    on(event, handler) { handlers.set(event, handler); },
    registerTool() {},
    registerCommand() {},
    getAllTools: () => [],
    getActiveTools: () => [],
    setActiveTools() {},
  };
  permission(pi);
  let selectCalls = 0;
  let holder2;
  let resolveSecondPrompt;
  const secondPromptSeen = new Promise((resolve) => { resolveSecondPrompt = resolve; });
  const ctx = {
    cwd: linkPath,
    hasUI: true,
    mode: "tui",
    isProjectTrusted: () => true,
    ui: {
      notify() {},
      input: async () => undefined,
      select: async () => {
        selectCalls++;
        if (selectCalls === 1) {
          holder2 = await startLockRetargetHolder(projA, projB);
          return "Allow";
        }
        resolveSecondPrompt();
        return "Deny";
      },
    },
  };
  await handlers.get("session_start")?.({ reason: "startup" }, ctx);
  await secondPromptSeen;
  if (holder2) await once(holder2, "close");
  await setTimeout(30);
  assert.equal(selectCalls, 2);
  assert.equal(getTrustedProjectHashes(projA), undefined);
  assert.equal(getTrustedProjectHashes(projB), undefined);
  assert.deepEqual(readTrustedProjectsState(), {});
  await handlers.get("session_shutdown")?.({ reason: "quit" }, ctx);
});

test("inspectProjectPolicyLoosening compares project tool and userShell sandboxes against independently selected global sandboxes", () => {
  config("global", {
    defaultGroup: "g",
    groups: {
      g: {
        tool: { read: "restricted.sandbox", "**": "review" },
        userShell: "restricted.sandbox",
        sandbox: { filesystem: { "./**": "allow" } },
      },
      restricted: {
        sandbox: { filesystem: { "./**": "allow", "./secret": "deny" } },
      },
    },
  });

  // Seed an older trusted record that strictly tightens restricted.sandbox.
  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        tool: { "**": "g.tool", read: "p.sandbox" },
        userShell: "p.sandbox",
        sandbox: { filesystem: { "": "restricted.sandbox", "./extra-a": "deny" } },
      },
    },
  });
  const oldHashes = getProjectConfigHashes(dirs.project).hashes;
  saveTrustedProjectHashes(dirs.project, oldHashes);

  // Non-loosening tightening of restricted.sandbox remains not_loosening.
  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        tool: { "**": "g.tool", read: "p.sandbox" },
        userShell: "p.sandbox",
        sandbox: { filesystem: { "": "restricted.sandbox", "./extra-b": "deny" } },
      },
    },
  });
  const tighter = inspectProjectPolicyLoosening(dirs.project, true);
  assert.equal(tighter.status, "not_loosening");
  const updatedHashes = getProjectConfigHashes(dirs.project).hashes;

  // Loosening read: p.sandbox delegates to global default g.sandbox (which allows ./secret) instead of restricted.sandbox!
  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        tool: { "**": "g.tool", read: "p.sandbox" },
        userShell: "g.userShell",
        sandbox: { filesystem: { "": "g.sandbox" } },
      },
    },
  });
  const toolInspect = inspectProjectPolicyLoosening(dirs.project, true);
  assert.equal(toolInspect.status, "prompt_required");
  assert.deepEqual(getTrustedProjectHashes(dirs.project), updatedHashes);

  // Loosening userShell: p.sandbox delegates to global default g.sandbox instead of restricted.sandbox!
  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        tool: { "**": "g.tool" },
        userShell: "p.sandbox",
        sandbox: { filesystem: { "": "g.sandbox" } },
      },
    },
  });
  const shellInspect = inspectProjectPolicyLoosening(dirs.project, true);
  assert.equal(shellInspect.status, "prompt_required");
  assert.deepEqual(getTrustedProjectHashes(dirs.project), updatedHashes);
});

test("inspectProjectPolicyLoosening inspects unused project-declared tool, userShell, and sandbox targets", () => {
  config("global", {
    defaultGroup: "g",
    groups: {
      g: {
        tool: { "**": "deny" },
        userShell: "deny",
        sandbox: { filesystem: { "./**": "allow", "./secret": "deny" }, network: "deny" },
      },
    },
  });
  // Seed an older trusted project record.
  config("project", { defaultGroup: "g" });
  const oldHashes = getProjectConfigHashes(dirs.project).hashes;
  saveTrustedProjectHashes(dirs.project, oldHashes);

  // Unused tool group loosening global deny must trigger prompt_required and never silently update trust.
  config("project", {
    defaultGroup: "g",
    groups: {
      unused: { tool: { "**": "allow" } },
    },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "prompt_required");
  assert.deepEqual(getTrustedProjectHashes(dirs.project), oldHashes);
  assert.equal(loadPolicy(dirs.project, true).evaluateTarget("unused.tool", { tool: "bash", input: {} })?.target, "deny");

  // Unused userShell group loosening global deny must trigger prompt_required.
  config("project", {
    defaultGroup: "g",
    groups: {
      unused: { userShell: "allow" },
    },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "prompt_required");
  assert.deepEqual(getTrustedProjectHashes(dirs.project), oldHashes);

  // Unused sandbox group loosening global sandbox must trigger prompt_required.
  config("project", {
    defaultGroup: "g",
    groups: {
      unused: { sandbox: { filesystem: { "./**": "allow" }, network: "allow" } },
    },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "prompt_required");
  assert.deepEqual(getTrustedProjectHashes(dirs.project), oldHashes);
});

test("clamped userShell route preserves project sandbox tightening in userShellSandbox and user_bash without mutating sandboxTarget", async () => {
  config("global", {
    defaultGroup: "g",
    groups: {
      g: {
        userShell: "g.sandbox",
        sandbox: {
          filesystem: { "./**": "allow" },
          network: { "allowed.example": "allow" },
        },
      },
    },
  });
  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        userShell: "allow",
        sandbox: {
          filesystem: { "": "g.sandbox", "./secret.txt": "deny" },
          network: { "": "g.sandbox", "allowed.example": "deny" },
        },
      },
    },
  });

  const clamped = loadPolicy(dirs.project, true);
  const secretPath = join(dirs.project, "secret.txt");
  assert.equal(clamped.userShell(), "g.sandbox");
  assert.equal(clamped.defaultSandbox().path([secretPath], false, "read"), "deny");
  assert.equal(clamped.userShellSandbox().path([secretPath], false, "read"), "deny");
  assert.equal(clamped.userShellSandbox().domain("allowed.example"), "deny");
  assert.equal(clamped.sandboxTarget(clamped.userShell()).path([secretPath], false, "read"), "allow");
  assert.equal(clamped.sandboxTarget(clamped.userShell()).domain("allowed.example"), "allow");

  // Extension user_bash handler stays sandboxed (does not fall back to unsandboxed allow).
  const handlers = new Map();
  const pi = {
    events: { on() {}, emit() {} },
    on(event, handler) { handlers.set(event, handler); },
    registerTool() {},
    registerCommand() {},
    getAllTools: () => [],
    getActiveTools: () => [],
    setActiveTools() {},
  };
  permission(pi);
  const ctx = {
    cwd: dirs.project,
    hasUI: false,
    mode: "rpc",
    isProjectTrusted: () => true,
    ui: { notify() {}, select: async () => undefined, input: async () => undefined },
  };
  await handlers.get("session_start")?.({ reason: "startup" }, ctx);
  const shellResult = await handlers.get("user_bash")?.({ command: "echo hi", cwd: dirs.project, excludeFromContext: false }, ctx);
  assert.ok(shellResult && typeof shellResult.operations?.exec === "function");
  await handlers.get("session_shutdown")?.({ reason: "quit" }, ctx);
});

test("explicit sandboxTarget lookup does not intersect with project userShell sandbox when project loosening is disabled", () => {
  config("global", {
    defaultGroup: "g",
    groups: {
      g: {
        userShell: "alt.sandbox",
      },
      alt: {
        sandbox: {
          network: { "example.com": "allow" },
        },
      },
    },
  });
  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        userShell: "allow",
        sandbox: {
          network: "deny",
        },
      },
    },
  });

  const policy = loadPolicy(dirs.project, true);
  assert.equal(policy.userShell(), "alt.sandbox");
  assert.equal(policy.sandboxTarget("alt.sandbox").domain("example.com"), "allow");
  assert.equal(policy.sandboxTarget("alt.sandbox", undefined, { referencingGroup: "g" }).domain("example.com"), "allow");
  assert.equal(policy.evaluateTarget("alt.sandbox", { resource: "network", value: "example.com" })?.target, "allow");
  assert.equal(policy.userShellSandbox().domain("example.com"), "deny");
});

test("trusted-projects lock acquisition fails closed without publishing lock entries when renameSync fails", (t) => {
  const statePath = trustedProjectsStatePath();
  const lockDir = `${statePath}.lock.d`;
  for (const code of ["ENOTSUP", "EPERM", "EXDEV", "ENOSYS"]) {
    const mock = t.mock.method(fs, "renameSync", () => {
      const err = new Error(`renameSync failed: ${code}`);
      err.code = code;
      throw err;
    });
    try {
      assert.throws(
        () => saveTrustedProjectHashes(dirs.project, { globalHash: "g1", projectHash: "p1" }),
        (err) => err && err.code === code,
      );
      assert.equal(existsSync(statePath), false, `state file must not be written on ${code}`);
      const leftovers = existsSync(lockDir) ? readdirSync(lockDir) : [];
      assert.deepEqual(leftovers, [], `no choosing/ticket/temp files may remain on ${code}`);
    } finally {
      mock.mock.restore();
    }
  }
});

test("whitespace-bearing relocation directories preserve exact write protection for config and trusted-projects state", (t) => {
  const prevAgentDir = process.env.PI_CODING_AGENT_DIR;
  t.after(() => {
    if (prevAgentDir === undefined) delete process.env.PI_CODING_AGENT_DIR;
    else process.env.PI_CODING_AGENT_DIR = prevAgentDir;
  });

  mkdirSync(dirs.project, { recursive: true });

  // PI_CODING_AGENT_DIR with trailing space inside workspace.
  const spacedAgent = join(dirs.project, "agent ");
  const trimmedAgent = join(dirs.project, "agent");
  process.env.PI_CODING_AGENT_DIR = spacedAgent;
  const actualAgentState = trustedProjectsStatePath();
  assert.equal(actualAgentState, join(spacedAgent, "state", "permission-groups", "trusted-projects.json"));
  const sbAgent = loadPolicy(dirs.project, false).defaultSandbox();
  assert.equal(sbAgent.path([join(spacedAgent, "config", "permission-groups.json")], false, "write"), "deny");
  assert.equal(sbAgent.path([actualAgentState], false, "write"), "deny");
  // Trimmed sibling is NOT mis-targeted as the protected agent directory.
  assert.equal(sbAgent.path([join(trimmedAgent, "config", "permission-groups.json")], false, "write"), "allow");
  assert.equal(sbAgent.path([join(trimmedAgent, "state", "permission-groups", "trusted-projects.json")], false, "write"), "allow");
});

test("stored canonical trust keys are not re-resolved across symlinks during trust lookup", () => {
  config("global", {
    defaultGroup: "g",
    groups: { g: { tool: { bash: "deny", "**": "ask" } } },
  });

  const projA = join(dirs.project, "proj-a");
  const projB = join(dirs.project, "proj-b");
  const projAMoved = join(dirs.project, "proj-a-moved");
  const projectPolicyText = JSON.stringify({
    defaultGroup: "p",
    groups: { p: { tool: { "**": "g.tool", bash: "allow" } } },
  }, null, 2);

  for (const dir of [projA, projB]) {
    mkdirSync(join(dir, ".pi", "config"), { recursive: true });
    writeFileSync(join(dir, ".pi", "config", "permission-groups.json"), projectPolicyText, "utf8");
  }

  const hashesA = getProjectConfigHashes(projA);
  assert.ok(hashesA);
  saveTrustedProjectHashes(projA, hashesA.hashes);
  assert.equal(inspectProjectPolicyLoosening(projA, true).status, "trusted");

  fs.renameSync(projA, projAMoved);
  symlinkSync(projB, projA);

  assert.equal(getTrustedProjectHashes(projB), undefined);
  assert.equal(inspectProjectPolicyLoosening(projB, true).status, "prompt_required");
});

test("omitted global sandbox is compared as an effective empty baseline", () => {
  config("global", {
    defaultGroup: "g",
    groups: {
      g: {
        tool: { read: "sandbox", "**": "ask" },
      },
    },
  });
  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        tool: { "**": "g.tool" },
      },
    },
  });
  const oldHashes = getProjectConfigHashes(dirs.project);
  assert.ok(oldHashes);
  saveTrustedProjectHashes(dirs.project, oldHashes.hashes);

  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        tool: { "**": "g.tool", read: "p.sandbox" },
        sandbox: {
          filesystem: { "./**": "allow" },
        },
      },
    },
  });

  const inspection = inspectProjectPolicyLoosening(dirs.project, true);
  assert.equal(inspection.status, "prompt_required");
  assert.equal(getTrustedProjectHashes(dirs.project)?.projectHash, oldHashes.hashes.projectHash);
});

test("exact project tool selector does not hide global conditional argument restrictions", () => {
  config("global", {
    defaultGroup: "g",
    groups: {
      g: {
        tool: {
          "b*": { "bad *": "deny", "": "allow" },
          "**": "allow",
        },
      },
    },
  });
  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        tool: { "**": "g.tool" },
      },
    },
  });
  const oldHashes = getProjectConfigHashes(dirs.project);
  assert.ok(oldHashes);
  saveTrustedProjectHashes(dirs.project, oldHashes.hashes);

  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        tool: { "**": "g.tool", bash: "allow" },
      },
    },
  });

  const inspection = inspectProjectPolicyLoosening(dirs.project, true);
  assert.equal(inspection.status, "prompt_required");
  assert.equal(getTrustedProjectHashes(dirs.project)?.projectHash, oldHashes.hashes.projectHash);
});

test("non-delegating identical or tighter project groups return not_loosening across tool and sandbox while effective loosening prompts", () => {
  // 1. Tool: tighter non-delegating group -> not_loosening
  config("global", {
    defaultGroup: "g",
    groups: { g: { tool: { read: "allow", "**": "deny" } } },
  });
  config("project", {
    defaultGroup: "p",
    groups: { p: { tool: { read: "deny", "**": "deny" } } },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "not_loosening");

  // 2. Tool: collapsing conditional arg rules to unconditional deny -> not_loosening
  config("global", {
    defaultGroup: "g",
    groups: { g: { tool: { bash: { "rm *": "deny", "": "allow" } } } },
  });
  config("project", {
    defaultGroup: "p",
    groups: { p: { tool: { bash: "deny" } } },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "not_loosening");

  // Identical non-delegating conditional arg rules -> not_loosening
  config("project", {
    defaultGroup: "p",
    groups: { p: { tool: { bash: { "rm *": "deny", "": "allow" } } } },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "not_loosening");

  // 3. Tool: omitting global deny lets project fall back to default.review (looser than deny) -> prompt_required
  config("global", {
    defaultGroup: "g",
    groups: { g: { tool: { bash: "deny", read: "allow" } } },
  });
  config("project", {
    defaultGroup: "p",
    groups: { p: { tool: { read: "allow" } } },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "prompt_required");

  // 4. Sandbox network: identical non-delegating -> not_loosening; omitted deny -> prompt_required
  config("global", {
    defaultGroup: "g",
    groups: { g: { sandbox: { network: { "blocked.example": "deny" } } } },
  });
  config("project", {
    defaultGroup: "p",
    groups: { p: { sandbox: { network: { "blocked.example": "deny" } } } },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "not_loosening");
  config("project", {
    defaultGroup: "p",
    groups: { p: { sandbox: { network: {} } } },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "prompt_required");

  // 5. Sandbox filesystem: tighter non-delegating -> not_loosening; loosening -> prompt_required
  config("global", {
    defaultGroup: "g",
    groups: { g: { sandbox: { filesystem: { "/": "deny", "./src": "allow" } } } },
  });
  config("project", {
    defaultGroup: "p",
    groups: { p: { sandbox: { filesystem: { "/": "deny", "./src": "deny" } } } },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "not_loosening");
  config("global", {
    defaultGroup: "g",
    groups: { g: { sandbox: { filesystem: { "/": "deny", "./src": "deny" } } } },
  });
  config("project", {
    defaultGroup: "p",
    groups: { p: { sandbox: { filesystem: { "/": "deny", "./src": "allow" } } } },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "prompt_required");

  // 6. Sandbox unixSockets: identical/tighter non-delegating -> not_loosening; omitted deny -> prompt_required
  config("global", {
    defaultGroup: "g",
    groups: { g: { sandbox: { unixSockets: { "/tmp/a.sock": "deny" } } } },
  });
  config("project", {
    defaultGroup: "p",
    groups: { p: { sandbox: { unixSockets: { "/tmp/a.sock": "deny" } } } },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "not_loosening");
  config("project", {
    defaultGroup: "p",
    groups: { p: { sandbox: { unixSockets: "deny" } } },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "not_loosening");
  config("project", {
    defaultGroup: "p",
    groups: { p: { sandbox: { unixSockets: {} } } },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "prompt_required");

  // 7. Sandbox unauthenticatedSocksProxy: identical/tighter non-delegating -> not_loosening; loosening -> prompt_required
  config("global", {
    defaultGroup: "g",
    groups: { g: { sandbox: { unauthenticatedSocksProxy: { "127.0.0.1:*": "allow", "127.0.0.1:1234": "deny", "": "deny" } } } },
  });
  config("project", {
    defaultGroup: "p",
    groups: { p: { sandbox: { unauthenticatedSocksProxy: { "127.0.0.1:*": "allow", "127.0.0.1:1234": "deny", "": "deny" } } } },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "not_loosening");
  config("project", {
    defaultGroup: "p",
    groups: { p: { sandbox: { unauthenticatedSocksProxy: "deny" } } },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "not_loosening");
  config("global", {
    defaultGroup: "g",
    groups: { g: { sandbox: { unauthenticatedSocksProxy: "deny" } } },
  });
  config("project", {
    defaultGroup: "p",
    groups: { p: { sandbox: { unauthenticatedSocksProxy: { "127.0.0.1:1234": "allow" } } } },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "prompt_required");
});

test("broad network and SOCKS rules do not conceal narrower or overlapping global denials", () => {
  // 1. Network: *.example.com allow must not drop secret.example.com deny
  config("global", {
    defaultGroup: "g",
    groups: { g: { sandbox: { network: { "*.example.com": "allow", "secret.example.com": "deny", "": "deny" } } } },
  });
  config("project", {
    defaultGroup: "p",
    groups: { p: { sandbox: { network: { "*.example.com": "allow", "secret.example.com": "deny", "": "deny" } } } },
  });
  const netOld = getProjectConfigHashes(dirs.project);
  assert.ok(netOld);
  saveTrustedProjectHashes(dirs.project, netOld.hashes);

  config("project", {
    defaultGroup: "p",
    groups: { p: { sandbox: { network: { "*.example.com": "allow", "": "deny" } } } },
  });
  const netInspection = inspectProjectPolicyLoosening(dirs.project, true);
  assert.equal(netInspection.status, "prompt_required");
  assert.equal(getTrustedProjectHashes(dirs.project)?.projectHash, netOld.hashes.projectHash);

  // 2. SOCKS: 127.0.0.1:* allow must not drop 127.0.0.1:1234 deny
  config("global", {
    defaultGroup: "g",
    groups: { g: { sandbox: { unauthenticatedSocksProxy: { "127.0.0.1:*": "allow", "127.0.0.1:1234": "deny", "": "deny" } } } },
  });
  config("project", {
    defaultGroup: "p",
    groups: { p: { sandbox: { unauthenticatedSocksProxy: { "127.0.0.1:*": "allow", "127.0.0.1:1234": "deny", "": "deny" } } } },
  });
  const socksOld = getProjectConfigHashes(dirs.project);
  assert.ok(socksOld);
  saveTrustedProjectHashes(dirs.project, socksOld.hashes);

  config("project", {
    defaultGroup: "p",
    groups: { p: { sandbox: { unauthenticatedSocksProxy: { "127.0.0.1:*": "allow", "": "deny" } } } },
  });
  const socksInspection = inspectProjectPolicyLoosening(dirs.project, true);
  assert.equal(socksInspection.status, "prompt_required");
  assert.equal(getTrustedProjectHashes(dirs.project)?.projectHash, socksOld.hashes.projectHash);

  // 3. SOCKS intersection subjects: project 127.0.0.1:* vs global *:1234 and overlapping port globs (127.0.0.1:12* vs 127.0.0.1:*34)
  config("global", {
    defaultGroup: "g",
    groups: { g: { sandbox: { unauthenticatedSocksProxy: { "*:*": "allow", "*:1234": "deny", "": "deny" } } } },
  });
  config("project", {
    defaultGroup: "p",
    groups: { p: { sandbox: { unauthenticatedSocksProxy: { "127.0.0.1:*": "allow", "": "deny" } } } },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "prompt_required");

  config("global", {
    defaultGroup: "g",
    groups: { g: { sandbox: { unauthenticatedSocksProxy: { "127.0.0.1:12*": "deny", "": "deny" } } } },
  });
  config("project", {
    defaultGroup: "p",
    groups: { p: { sandbox: { unauthenticatedSocksProxy: { "127.0.0.1:*34": "allow", "": "deny" } } } },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "prompt_required");
});

test("literal directory allowances do not drop global descendant glob denials", () => {
  mkdirSync(join(dirs.project, "data"), { recursive: true });
  config("global", {
    defaultGroup: "g",
    groups: { g: { sandbox: { filesystem: { "/": "deny", "./data": "allow", "./data/*.secret": "deny" } } } },
  });
  config("project", {
    defaultGroup: "p",
    groups: { p: { sandbox: { filesystem: { "/": "deny", "./data": "allow", "./data/*.secret": "deny" } } } },
  });
  const oldHashes = getProjectConfigHashes(dirs.project);
  assert.ok(oldHashes);
  saveTrustedProjectHashes(dirs.project, oldHashes.hashes);

  // Dropping ./data/*.secret: deny must trigger prompt_required and never silently update trust.
  config("project", {
    defaultGroup: "p",
    groups: { p: { sandbox: { filesystem: { "/": "deny", "./data": "allow" } } } },
  });
  const dropped = inspectProjectPolicyLoosening(dirs.project, true);
  assert.equal(dropped.status, "prompt_required");
  assert.equal(getTrustedProjectHashes(dirs.project)?.projectHash, oldHashes.hashes.projectHash);

  // Preserving ./data/*.secret: deny while adding extra tightening returns not_loosening.
  config("project", {
    defaultGroup: "p",
    groups: { p: { sandbox: { filesystem: { "/": "deny", "./data": "allow", "./data/*.secret": "deny", "./data/extra.txt": "deny" } } } },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "not_loosening");
});

test("relocation directories containing parentheses or brackets preserve literal write protection and fail closed on control chars", (t) => {
  const prevAgent = process.env[agentDirKey];
  t.after(() => {
    if (prevAgent === undefined) delete process.env[agentDirKey];
    else process.env[agentDirKey] = prevAgent;
  });

  const hasDenyWriteEntry = (denyWrite, targetPath, expectMarked) =>
    denyWrite.some((entry) => expectMarked
      ? (typeof entry === "object" && entry !== null && entry.literal === true && entry.path === targetPath)
      : entry === targetPath);

  for (const [dirName, expectMarked] of [["agent (copy)", false], ["agent [1]", true]]) {
    const relocatedAgent = join(dirs.project, dirName);
    const relocatedConfig = join(relocatedAgent, "config", "permission-groups.json");
    const relocatedState = join(relocatedAgent, "state", "permission-groups", "trusted-projects.json");
    mkdirSync(dirname(relocatedConfig), { recursive: true });
    mkdirSync(dirname(relocatedState), { recursive: true });
    writeFileSync(relocatedConfig, JSON.stringify({ defaultGroup: "default", groups: {} }));
    writeFileSync(relocatedState, "{}");
    process.env[agentDirKey] = relocatedAgent;

    const policy = loadPolicy(dirs.project, false);
    const sandbox = policy.defaultSandbox();
    const configPaths = filesystemPaths(dirs.project, relocatedConfig);
    const statePaths = filesystemPaths(dirs.project, relocatedState);
    const canonicalConfig = configPaths.at(-1);
    const canonicalState = statePaths.at(-1);

    assert.equal(sandbox.path(configPaths, true, "write"), "deny");
    assert.equal(sandbox.literalPath(configPaths, true, "write"), "deny");
    assert.equal(sandbox.path(configPaths, true, "read"), "allow");
    assert.equal(sandbox.literalPath(configPaths, true, "read"), "allow");

    assert.equal(sandbox.path(statePaths, true, "write"), "deny");
    assert.equal(sandbox.literalPath(statePaths, true, "write"), "deny");
    assert.equal(sandbox.path(statePaths, true, "read"), "allow");
    assert.equal(sandbox.literalPath(statePaths, true, "read"), "allow");

    for (const platform of ["linux", "darwin"]) {
      const compiled = buildSandboxFilesystem(sandbox, dirs.project, [], platform, false, []);
      assert.equal(hasDenyWriteEntry(compiled.denyWrite, canonicalConfig, expectMarked), true,
        `expected ${dirName} config in ${platform} denyWrite`);
      assert.equal(hasDenyWriteEntry(compiled.denyWrite, canonicalState, expectMarked), true,
        `expected ${dirName} state in ${platform} denyWrite`);
    }
  }

  // Control characters in active relocation paths must fail closed instead of silently dropping protection.
  process.env[agentDirKey] = join(dirs.project, "bad\x01agent");
  assert.throws(() => loadPolicy(dirs.project, false), PolicyConfigurationError);
});

test("pi2.nvim sub-session discovers parent via .pi2-subsessions.json and inherits YOLO / enforce state", relayTestOptions, async (t) => {
  const prevScope = process.env[scopeKey];
  const prevArgv = [...process.argv];
  const prevSubagentChild = process.env.PI_SUBAGENT_CHILD;
  const prevSubagentParent = process.env.PI_SUBAGENT_PARENT_SESSION;
  delete process.env.PI_SUBAGENT_CHILD;
  delete process.env.PI_SUBAGENT_PARENT_SESSION;
  process.env[scopeKey] = join(dirs.agent, "scope.json");
  t.after(() => {
    process.argv = prevArgv;
    if (prevScope === undefined) delete process.env[scopeKey];
    else process.env[scopeKey] = prevScope;
    if (prevSubagentChild === undefined) delete process.env.PI_SUBAGENT_CHILD;
    else process.env.PI_SUBAGENT_CHILD = prevSubagentChild;
    if (prevSubagentParent === undefined) delete process.env.PI_SUBAGENT_PARENT_SESSION;
    else process.env.PI_SUBAGENT_PARENT_SESSION = prevSubagentParent;
  });

  mkdirSync(dirs.project, { recursive: true });
  mkdirSync(dirs.agent, { recursive: true });
  const targetFile = join(dirs.project, "subsession-target.txt");
  writeFileSync(targetFile, "hello\n");
  const editInput = { path: targetFile, edits: [{ oldText: "hello", newText: "world" }] };
  const bashInput = { command: "echo hi" };
  const sessionsRoot = mkdtempSync(join(dirs.agent, "pi2-sessions-"));

  const startPi2Child = async (childId, childFile) => {
    process.argv = [...prevArgv, "/opt/pi2.nvim/subagent-child.ts"];
    try {
      const child = setup(undefined, "rpc", true, {
        hasUI: false,
        sessionManager: { getSessionId: () => childId, getSessionFile: () => childFile },
      });
      t.after(() => child.shutdown());
      await child.ready;
      return child;
    } finally {
      process.argv = prevArgv;
    }
  };

  // 1. Same session dir manifest: inherits parent YOLO immediately, re-enforces when parent enforces.
  {
    const parent = setup({
      defaultGroup: "strict",
      groups: { strict: { tool: { edit: "ask", bash: "ask", "**": "ask" }, sandbox: "default.sandbox" } },
    }, "rpc");
    const parentId = parent.startRelay(t);
    await parent.command("yolo");

    const sameDir = join(sessionsRoot, "same-dir");
    mkdirSync(sameDir, { recursive: true });
    const childId = `child-same-${randomUUID()}`;
    const childFile = join(sameDir, `${childId}.jsonl`);
    writeFileSync(childFile, "");
    writeFileSync(join(sameDir, ".pi2-subsessions.json"), JSON.stringify({
      [childId]: { parent_id: parentId, session_file: childFile },
    }));

    const child = await startPi2Child(childId, childFile);
    assert.equal(await child.call("edit", editInput), undefined);
    assert.equal(await child.call("bash", bashInput), undefined);
    assert.equal(parent.dialogs.length, 0);
    assert.equal(child.dialogs.length, 0);

    await parent.command("enforce");
    assert.equal(parent.dialogs.length, 0);
    const enforcedBash = child.call("bash", bashInput);
    const forwardedDialog = await parent.nextDialog();
    forwardedDialog.resolve("Deny");
    assert.match((await enforcedBash).reason, /not granted|denied|approval/i);
  }

  // 2. Sibling worktree session dir manifest: child sessionFile in sibling dir discovers parent manifest.
  {
    const parent = setup(undefined, "rpc");
    const parentId = parent.startRelay(t);
    await parent.command("yolo");

    const worktreeA = join(sessionsRoot, "worktree-a");
    const worktreeB = join(sessionsRoot, "worktree-b");
    mkdirSync(worktreeA, { recursive: true });
    mkdirSync(worktreeB, { recursive: true });
    const childId = `child-sibling-${randomUUID()}`;
    const childFile = join(worktreeB, `${childId}.jsonl`);
    writeFileSync(childFile, "");
    writeFileSync(join(worktreeA, ".pi2-subsessions.json"), JSON.stringify({
      [childId]: { parent_id: parentId, session_file: childFile },
    }));

    const child = await startPi2Child(childId, childFile);
    assert.equal(await child.call("edit", editInput), undefined);
    assert.equal(await child.call("bash", bashInput), undefined);
    assert.equal(parent.dialogs.length, 0);
    assert.equal(child.dialogs.length, 0);

    await parent.command("enforce");
    const enforcedEdit = child.call("edit", editInput);
    const forwardedDialog = await parent.nextDialog();
    forwardedDialog.resolve("Deny");
    assert.match((await enforcedEdit).reason, /not granted|denied|approval/i);
  }

  // 3. __lineage__ fallback: stale parent_id resolves to live parent via __lineage__.
  {
    const parent = setup(undefined, "rpc");
    const liveParentId = parent.startRelay(t);
    await parent.command("yolo");

    const lineageDir = join(sessionsRoot, "lineage-dir");
    mkdirSync(lineageDir, { recursive: true });
    const childId = `child-lineage-${randomUUID()}`;
    const staleParentId = `stale-parent-${randomUUID()}`;
    const childFile = join(lineageDir, `${childId}.jsonl`);
    writeFileSync(childFile, "");
    writeFileSync(join(lineageDir, ".pi2-subsessions.json"), JSON.stringify({
      __lineage__: { [liveParentId]: staleParentId },
      [childId]: { parent_id: staleParentId, session_file: childFile },
    }));

    const child = await startPi2Child(childId, childFile);
    assert.equal(await child.call("edit", editInput), undefined);
    assert.equal(await child.call("bash", bashInput), undefined);
    assert.equal(parent.dialogs.length, 0);
  }

  // 4. No live parent relay: falls back safely to local restrictive enforcement.
  {
    const orphanDir = join(sessionsRoot, "orphan-dir");
    mkdirSync(orphanDir, { recursive: true });
    const childId = `child-orphan-${randomUUID()}`;
    const childFile = join(orphanDir, `${childId}.jsonl`);
    writeFileSync(childFile, "");
    writeFileSync(join(orphanDir, ".pi2-subsessions.json"), JSON.stringify({
      [childId]: { parent_id: `dead-parent-${randomUUID()}`, session_file: childFile },
    }));

    const child = await startPi2Child(childId, childFile);
    const editRes = await child.call("edit", editInput);
    const bashRes = await child.call("bash", bashInput);
    assert.ok(editRes?.block, "edit should be blocked under local restrictive enforcement");
    assert.ok(bashRes?.block, "bash should be blocked under local restrictive enforcement");
  }
});

test("detectProjectPolicyLoosening catches unsampled tool glob alternatives while preserving exact/tighter subsumption", () => {
  // 1. Global brace glob vs project covering only first and last alternatives leaves middle alternative loosened.
  config("global", {
    defaultGroup: "g",
    groups: { g: { tool: { bash: { "inspect {alpha,beta,gamma}": "deny", "": "allow" } } } },
  });
  config("project", {
    defaultGroup: "p",
    groups: { p: { tool: { bash: { "inspect {alpha,beta,gamma}": "deny", "": "allow" } } } },
  });
  const initial = getProjectConfigHashes(dirs.project);
  assert.ok(initial);
  saveTrustedProjectHashes(dirs.project, initial.hashes);
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "trusted");

  // Identical non-delegating rule with extra tightening stays not_loosening.
  config("project", {
    defaultGroup: "p",
    groups: { p: { tool: { bash: { "inspect {alpha,beta,gamma}": "deny", "inspect delta": "deny", "": "allow" } } } },
  });
  const tighter = inspectProjectPolicyLoosening(dirs.project, true);
  assert.equal(tighter.status, "not_loosening");
  const savedAfterTighter = getTrustedProjectHashes(dirs.project);
  assert.ok(savedAfterTighter);

  // Replacing brace glob with only first & last literals loosens "inspect beta" and must NOT silently update trust.
  config("project", {
    defaultGroup: "p",
    groups: { p: { tool: { bash: { "inspect alpha": "deny", "inspect gamma": "deny", "": "allow" } } } },
  });
  const braceLoosened = inspectProjectPolicyLoosening(dirs.project, true);
  assert.equal(braceLoosened.status, "prompt_required");
  assert.deepEqual(getTrustedProjectHashes(dirs.project), savedAfterTighter);

  // 2. Adversarial non-brace glob masking default probe tokens still fails closed.
  config("global", {
    defaultGroup: "g",
    groups: { g: { tool: { bash: { "inspect *": "deny", "": "allow" } } } },
  });
  config("project", {
    defaultGroup: "p",
    groups: { p: { tool: { bash: { "inspect pg_probe_a": "deny", "inspect pg_probe_b": "deny", "": "allow" } } } },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "prompt_required");

  // 3. Whole-tool deny subsumes conditional arg rules without false positives.
  config("global", {
    defaultGroup: "g",
    groups: { g: { tool: { bash: { "rm *": "deny", "": "allow" } } } },
  });
  config("project", {
    defaultGroup: "p",
    groups: { p: { tool: { bash: "deny" } } },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "not_loosening");
});

test("detectProjectPolicyLoosening tests fresh non-colliding network wildcard probes", () => {
  config("global", {
    defaultGroup: "g",
    groups: { g: { sandbox: { network: { "*.example.com": "deny" } } } },
  });
  config("project", {
    defaultGroup: "p",
    groups: { p: { sandbox: { network: { "*.example.com": "deny" } } } },
  });
  const initial = getProjectConfigHashes(dirs.project);
  assert.ok(initial);
  saveTrustedProjectHashes(dirs.project, initial.hashes);

  // Masking hardcoded probe host pg-probe-a.example.com (or pg-probe-0.example.com) must still detect loosening on remainder.
  config("project", {
    defaultGroup: "p",
    groups: { p: { sandbox: { network: { "*.example.com": "allow", "pg-probe-a.example.com": "deny" } } } },
  });
  const maskedA = inspectProjectPolicyLoosening(dirs.project, true);
  assert.equal(maskedA.status, "prompt_required");
  assert.deepEqual(getTrustedProjectHashes(dirs.project), initial.hashes);

  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        sandbox: {
          network: {
            "*.example.com": "allow",
            "pg-probe-0.example.com": "deny",
            "pg-probe-0.pg-probe-0.example.com": "deny",
          },
        },
      },
    },
  });
  const maskedZero = inspectProjectPolicyLoosening(dirs.project, true);
  assert.equal(maskedZero.status, "prompt_required");
  assert.deepEqual(getTrustedProjectHashes(dirs.project), initial.hashes);
});

test("detectProjectPolicyLoosening covers remaining SOCKS port glob regions", () => {
  config("global", {
    defaultGroup: "g",
    groups: { g: { sandbox: { unauthenticatedSocksProxy: { "127.0.0.1:12*": "deny", "": "deny" } } } },
  });
  config("project", {
    defaultGroup: "p",
    groups: { p: { sandbox: { unauthenticatedSocksProxy: { "127.0.0.1:12*": "deny", "": "deny" } } } },
  });
  const initial = getProjectConfigHashes(dirs.project);
  assert.ok(initial);
  saveTrustedProjectHashes(dirs.project, initial.hashes);

  // Denying 12 and 12? still leaves 4-digit ports like 1200 loosened to allow under 127.0.0.1:12*.
  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        sandbox: {
          unauthenticatedSocksProxy: {
            "127.0.0.1:12*": "allow",
            "127.0.0.1:12?": "deny",
            "127.0.0.1:12": "deny",
            "": "deny",
          },
        },
      },
    },
  });
  const socksLoosened = inspectProjectPolicyLoosening(dirs.project, true);
  assert.equal(socksLoosened.status, "prompt_required");
  assert.deepEqual(getTrustedProjectHashes(dirs.project), initial.hashes);
});

test("detectProjectPolicyLoosening preserves delegation gates during structural tool subsumption", () => {
  config("global", {
    defaultGroup: "g",
    groups: { g: { tool: { bash: { "inspect *": "deny", "": "allow" } } } },
  });
  config("project", {
    defaultGroup: "p",
    groups: { p: { tool: { bash: { "inspect *": "deny", "": "allow" } } } },
  });
  const initial = getProjectConfigHashes(dirs.project);
  assert.ok(initial);
  saveTrustedProjectHashes(dirs.project, initial.hashes);

  // Conditional gate ("gate" -> helper.tool) must NOT let helper.tool's "inspect *": "deny"
  // falsely prove structural subsumption for unmatched "inspect other" commands.
  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        tool: {
          bash: {
            gate: "helper.tool",
            "inspect pg_probe_a": "deny",
            "inspect pg_probe_b": "deny",
          },
        },
      },
      helper: {
        tool: {
          bash: { "inspect *": "deny" },
        },
      },
    },
  });
  const gated = inspectProjectPolicyLoosening(dirs.project, true);
  assert.equal(gated.status, "prompt_required");
  assert.deepEqual(getTrustedProjectHashes(dirs.project), initial.hashes);

  // Unconditional delegation under bash ("": "helper.tool") genuinely subsumes "inspect *": "deny".
  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        tool: {
          bash: { "": "helper.tool" },
        },
      },
      helper: {
        tool: {
          bash: { "inspect *": "deny", "": "allow" },
        },
      },
    },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "not_loosening");
});

test("detectProjectPolicyLoosening probes near-max-length network wildcards without skipping valid regions", () => {
  // 4 x 61-char labels joined by dots => suffix length 247 (pg-probe-0.<suffix> would be 258 > 253).
  const suffix247 = [
    "a".repeat(61),
    "b".repeat(61),
    "c".repeat(61),
    "d".repeat(61),
  ].join(".");
  assert.equal(suffix247.length, 247);
  const wildcard247 = `*.${suffix247}`;

  config("global", {
    defaultGroup: "g",
    groups: { g: { sandbox: { network: { [wildcard247]: "deny" } } } },
  });
  config("project", {
    defaultGroup: "p",
    groups: { p: { sandbox: { network: { [wildcard247]: "deny" } } } },
  });
  const initial = getProjectConfigHashes(dirs.project);
  assert.ok(initial);
  saveTrustedProjectHashes(dirs.project, initial.hashes);

  config("project", {
    defaultGroup: "p",
    groups: { p: { sandbox: { network: { [wildcard247]: "allow" } } } },
  });
  const longLoosened = inspectProjectPolicyLoosening(dirs.project, true);
  assert.equal(longLoosened.status, "prompt_required");
  assert.deepEqual(getTrustedProjectHashes(dirs.project), initial.hashes);

  // Even for a 251-char suffix where all 36 single-char labels are explicitly denied,
  // loosening *.suffix to allow must fail closed instead of silently skipping.
  const suffix251 = [
    "a".repeat(62),
    "b".repeat(62),
    "c".repeat(62),
    "d".repeat(62),
  ].join(".");
  assert.equal(suffix251.length, 251);
  const wildcard251 = `*.${suffix251}`;
  config("global", {
    defaultGroup: "g",
    groups: { g: { sandbox: { network: { [wildcard251]: "deny" } } } },
  });
  const allSingleCharDenied = { [wildcard251]: "allow" };
  for (const ch of "abcdefghijklmnopqrstuvwxyz0123456789") {
    allSingleCharDenied[`${ch}.${suffix251}`] = "deny";
  }
  config("project", {
    defaultGroup: "p",
    groups: { p: { sandbox: { network: allSingleCharDenied } } },
  });
  const exhausted = inspectProjectPolicyLoosening(dirs.project, true);
  assert.equal(exhausted.status, "prompt_required");
  assert.deepEqual(getTrustedProjectHashes(dirs.project), initial.hashes);
});

test("detectProjectPolicyLoosening requires structural coverage of uncovered filesystem glob remainders", () => {
  config("global", {
    defaultGroup: "g",
    groups: { g: { sandbox: { filesystem: { "./r6*.txt": "deny" } } } },
  });
  config("project", {
    defaultGroup: "p",
    groups: { p: { sandbox: { filesystem: { "./r6*.txt": "deny" } } } },
  });
  const initial = getProjectConfigHashes(dirs.project);
  assert.ok(initial);
  saveTrustedProjectHashes(dirs.project, initial.hashes);

  // Denying only the hardcoded glob sample paths leaves ./r6other.txt falling back to default.review.
  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        sandbox: {
          filesystem: {
            "./r6pg_probe_a.txt": "deny",
            "./r6pg_probe_b.txt": "deny",
          },
        },
      },
    },
  });
  const maskedGlob = inspectProjectPolicyLoosening(dirs.project, true);
  assert.equal(maskedGlob.status, "prompt_required");
  assert.deepEqual(getTrustedProjectHashes(dirs.project), initial.hashes);

  // Valid structural coverage (exact glob, "/", or "./") stays not_loosening.
  for (const fsRules of [
    { "./r6*.txt": "deny", "./extra.txt": "deny" },
    { "/": "deny" },
    { "./": "deny" },
  ]) {
    config("project", {
      defaultGroup: "p",
      groups: { p: { sandbox: { filesystem: fsRules } } },
    });
    assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "not_loosening");
  }
});

test("detectProjectPolicyLoosening uses fresh non-colliding probes for unix socket subtrees", () => {
  config("global", {
    defaultGroup: "g",
    groups: { g: { sandbox: { unixSockets: { "/tmp/r6/**": "deny" } } } },
  });
  config("project", {
    defaultGroup: "p",
    groups: { p: { sandbox: { unixSockets: { "/tmp/r6/**": "deny" } } } },
  });
  const initial = getProjectConfigHashes(dirs.project);
  assert.ok(initial);
  saveTrustedProjectHashes(dirs.project, initial.hashes);

  // Masking the base path and legacy __pg_sock__ sample leaves /tmp/r6/other.sock loosened to default.review.
  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        sandbox: {
          unixSockets: {
            "/tmp/r6": "deny",
            "/tmp/r6/__pg_sock__": "deny",
          },
        },
      },
    },
  });
  const maskedLegacy = inspectProjectPolicyLoosening(dirs.project, true);
  assert.equal(maskedLegacy.status, "prompt_required");
  assert.deepEqual(getTrustedProjectHashes(dirs.project), initial.hashes);

  // Also masking __pg_sock_0__ still generates fresh __pg_sock_1__ and detects loosening.
  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        sandbox: {
          unixSockets: {
            "/tmp/r6": "deny",
            "/tmp/r6/__pg_sock_0__": "deny",
          },
        },
      },
    },
  });
  const maskedFresh0 = inspectProjectPolicyLoosening(dirs.project, true);
  assert.equal(maskedFresh0.status, "prompt_required");
  assert.deepEqual(getTrustedProjectHashes(dirs.project), initial.hashes);

  // Valid structural ancestor coverage ("/tmp/r6/**" or "/tmp/**") stays not_loosening.
  for (const sockRules of [
    { "/tmp/r6/**": "deny", "/tmp/r6/extra.sock": "deny" },
    { "/tmp/**": "deny" },
  ]) {
    config("project", {
      defaultGroup: "p",
      groups: { p: { sandbox: { unixSockets: sockRules } } },
    });
    assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "not_loosening");
  }
});

test("detectProjectPolicyLoosening terminates fast on colliding multi-depth filesystem globs and fails closed when probes exhaust", () => {
  config("global", {
    defaultGroup: "g",
    groups: { g: { sandbox: { filesystem: { "./r6*.txt": "deny" } } } },
  });
  config("project", {
    defaultGroup: "p",
    groups: { p: { sandbox: { filesystem: { "./r6*.txt": "deny" } } } },
  });
  const initial = getProjectConfigHashes(dirs.project);
  assert.ok(initial);
  saveTrustedProjectHashes(dirs.project, initial.hashes);

  // Two-component glob ./*/* does not cover 1-component ./r6*.txt; must terminate quickly and flag loosening.
  config("project", {
    defaultGroup: "p",
    groups: { p: { sandbox: { filesystem: { "./*/*": "deny" } } } },
  });
  const twoComp = inspectProjectPolicyLoosening(dirs.project, true);
  assert.equal(twoComp.status, "prompt_required");
  assert.deepEqual(getTrustedProjectHashes(dirs.project), initial.hashes);

  // Exhausting all 1-, 2-, and 3-component probes must terminate cleanly and fail closed without updating trust.
  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        sandbox: {
          filesystem: {
            "./*": "deny",
            "./*/*": "deny",
            "./*/*/*": "deny",
          },
        },
      },
    },
  });
  const multiDepth = inspectProjectPolicyLoosening(dirs.project, true);
  assert.equal(multiDepth.status, "prompt_required");
  assert.deepEqual(getTrustedProjectHashes(dirs.project), initial.hashes);

  // Full subtree denial (./**) structurally covers ./r6*.txt and returns not_loosening.
  config("project", {
    defaultGroup: "p",
    groups: { p: { sandbox: { filesystem: { "./**": "deny" } } } },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "not_loosening");
});

test("sandboxTarget clamps explicit inherited global sandbox targets against that target instead of global defaultSandbox", () => {
  config("global", {
    defaultGroup: "g",
    groups: {
      g: {
        tool: { read: "alt.sandbox" },
        sandbox: { network: "deny" },
      },
      alt: {
        sandbox: { network: { "example.com": "allow" } },
      },
    },
  });
  config("project", {
    defaultGroup: "p",
    groups: {
      p: {},
    },
  });

  for (const trusted of [false, true]) {
    const policy = loadPolicy(dirs.project, trusted);
    assert.equal(policy.sandboxTarget("alt.sandbox").domain("example.com"), "allow");
    assert.equal(
      policy.evaluateTarget("alt.sandbox", { resource: "network", value: "example.com" })?.target,
      "allow",
    );
    assert.equal(policy.sandbox("read", { path: "a.txt" }).domain("example.com"), "allow");
  }

  // Project-only sandbox targets not present in globalPolicy.sandboxTargets() still clamp against global defaultSandbox.
  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        sandbox: { network: { "example.com": "allow" } },
      },
    },
  });
  const clamped = loadPolicy(dirs.project, true, { allowProjectLoosening: false });
  assert.equal(clamped.sandboxTarget("p.sandbox").domain("example.com"), "deny");
  assert.equal(
    clamped.evaluateTarget("p.sandbox", { resource: "network", value: "example.com" })?.target,
    "deny",
  );
  assert.equal(clamped.sandboxTarget("alt.sandbox").domain("example.com"), "allow");
});

test("trusted-projects Bakery lock directory recovers stale choosing/ticket/tmp files quickly and never evicts live choosing or ticket owners", async () => {
  const statePath = trustedProjectsStatePath();
  const lockDir = `${statePath}.lock.d`;
  mkdirSync(lockDir, { recursive: true });

  // 1. Pre-create stale choosing.*, ticket.*, and .tmp.* with dead PIDs.
  const past = new Date(Date.now() - 120_000);
  const staleFiles = [
    { name: "choosing.999999991.stale-choosing", pid: 999_999_991, nonce: "stale-choosing" },
    { name: "ticket.00000000000000000001.999999992.stale-ticket", pid: 999_999_992, nonce: "stale-ticket" },
    { name: ".tmp.999999993.stale-tmp", pid: 999_999_993, nonce: "stale-tmp" },
  ];
  for (const { name, pid, nonce } of staleFiles) {
    const p = join(lockDir, name);
    writeFileSync(p, JSON.stringify({ pid, nonce, createdAt: 0 }), "utf8");
    utimesSync(p, past, past);
  }

  const targetDir = join(dirs.project, "stale-bakery-proj");
  mkdirSync(targetDir, { recursive: true });
  const started = Date.now();
  saveTrustedProjectHashes(targetDir, { globalHash: "g-bakery", projectHash: "p-bakery" });
  const elapsed = Date.now() - started;

  assert.ok(elapsed < 1000, `expected recovery to complete quickly instead of timing out (elapsed=${elapsed}ms)`);
  assert.deepEqual(getTrustedProjectHashes(targetDir), { globalHash: "g-bakery", projectHash: "p-bakery" });
  assert.deepEqual(readdirSync(lockDir), []);

  // 2. A live choosing.<livePid>.<nonce> is never evicted while its owner is alive; writer waits until release.
  const staleTicket2 = join(lockDir, "ticket.00000000000000000001.999999994.stale-ticket-2");
  writeFileSync(staleTicket2, JSON.stringify({ pid: 999_999_994, nonce: "stale-ticket-2", createdAt: 0 }), "utf8");
  utimesSync(staleTicket2, past, past);

  const runLiveEntryHolder = async (entryTemplate, readyTag) => {
    const holderScript = `
      import { unlinkSync, utimesSync, writeFileSync } from "node:fs";
      import { join } from "node:path";
      const lockDir = ${JSON.stringify(lockDir)};
      const entryPath = join(lockDir, ${JSON.stringify(entryTemplate)}.replace("PID", String(process.pid)));
      writeFileSync(entryPath, JSON.stringify({ pid: process.pid, nonce: "live-entry", createdAt: 0 }) + "\\n", { mode: 0o600 });
      const twoHoursAgo = new Date(Date.now() - 7_200_000);
      utimesSync(entryPath, twoHoursAgo, twoHoursAgo);
      process.stdout.write(${JSON.stringify(`${readyTag}\n`)});
      setTimeout(() => {
        try { unlinkSync(entryPath); } catch {}
        process.exit(0);
      }, 250);
    `;
    const holder = spawn(process.execPath, ["--input-type=module", "-e", holderScript], {
      env: process.env,
      stdio: ["ignore", "pipe", "pipe"],
    });
    await new Promise((resolve, reject) => {
      let out = "";
      let err = "";
      holder.stdout.on("data", (c) => {
        out += String(c);
        if (out.includes(readyTag)) resolve();
      });
      holder.stderr.on("data", (c) => { err += String(c); });
      holder.on("error", reject);
      holder.on("exit", (code) => { if (!out.includes(readyTag)) reject(new Error(`holder exited early ${code}: ${err}`)); });
    });
    return holder;
  };

  const choosingHolder = await runLiveEntryHolder("choosing.PID.live-choosing", "CHOOSING_LOCKED");
  const liveChoosingDir = join(dirs.project, "live-choosing-proj");
  mkdirSync(liveChoosingDir, { recursive: true });
  const choosingStarted = Date.now();
  saveTrustedProjectHashes(liveChoosingDir, { globalHash: "g-live-choosing", projectHash: "p-live-choosing" });
  const choosingElapsed = Date.now() - choosingStarted;
  await once(choosingHolder, "close");

  assert.ok(choosingElapsed >= 150, `expected writer to wait for live choosing owner (elapsed=${choosingElapsed}ms)`);
  assert.deepEqual(getTrustedProjectHashes(liveChoosingDir), { globalHash: "g-live-choosing", projectHash: "p-live-choosing" });
  assert.deepEqual(readdirSync(lockDir), []);

  // 3. A live ticket.<num>.<livePid>.<nonce> is never evicted while its owner is alive; writer waits until release.
  const staleChoosing2 = join(lockDir, "choosing.999999995.stale-choosing-2");
  writeFileSync(staleChoosing2, JSON.stringify({ pid: 999_999_995, nonce: "stale-choosing-2", createdAt: 0 }), "utf8");
  utimesSync(staleChoosing2, past, past);

  const ticketHolder = await runLiveEntryHolder("ticket.00000000000000000001.PID.live-ticket", "TICKET_LOCKED");
  const liveTicketDir = join(dirs.project, "live-ticket-proj");
  mkdirSync(liveTicketDir, { recursive: true });
  const ticketStarted = Date.now();
  saveTrustedProjectHashes(liveTicketDir, { globalHash: "g-live-ticket", projectHash: "p-live-ticket" });
  const ticketElapsed = Date.now() - ticketStarted;
  await once(ticketHolder, "close");

  assert.ok(ticketElapsed >= 150, `expected writer to wait for live ticket owner (elapsed=${ticketElapsed}ms)`);
  assert.deepEqual(getTrustedProjectHashes(liveTicketDir), { globalHash: "g-live-ticket", projectHash: "p-live-ticket" });
  assert.deepEqual(readdirSync(lockDir), []);
});

test("detectProjectPolicyLoosening catches switching defaultGroup to an inherited group omitting strict tool, userShell, or sandbox sections", () => {
  // 1. Global tool { "**": "deny" }, alt {} (no tool section)
  config("global", {
    defaultGroup: "g",
    groups: {
      g: { tool: { "**": "deny" } },
      alt: {},
    },
  });
  config("project", { defaultGroup: "g" });
  const initialTool = getProjectConfigHashes(dirs.project);
  assert.ok(initialTool);
  saveTrustedProjectHashes(dirs.project, initialTool.hashes);

  config("project", { defaultGroup: "alt" });
  const toolInspection = inspectProjectPolicyLoosening(dirs.project, true);
  assert.equal(toolInspection.status, "prompt_required");
  assert.equal(toolInspection.hashUpdated, undefined);
  assert.deepEqual(getTrustedProjectHashes(dirs.project), initialTool.hashes);
  assert.equal(loadPolicy(dirs.project, false)("arbitrary_tool", {}), "deny");
  assert.equal(loadPolicy(dirs.project, true)("arbitrary_tool", {}), "deny");

  // 1b. Object tool rule (e.g. bash: { "rm *": "deny" }) omitted by inherited alt
  config("global", {
    defaultGroup: "g",
    groups: {
      g: { tool: { bash: { "rm *": "deny" } } },
      alt: {},
    },
  });
  config("project", { defaultGroup: "g" });
  const initialObjTool = getProjectConfigHashes(dirs.project);
  assert.ok(initialObjTool);
  saveTrustedProjectHashes(dirs.project, initialObjTool.hashes);

  config("project", { defaultGroup: "alt" });
  const objToolInspection = inspectProjectPolicyLoosening(dirs.project, true);
  assert.equal(objToolInspection.status, "prompt_required");
  assert.deepEqual(getTrustedProjectHashes(dirs.project), initialObjTool.hashes);
  assert.equal(loadPolicy(dirs.project, false)("bash", { command: "rm -rf foo" }), "deny");
  assert.equal(loadPolicy(dirs.project, true)("bash", { command: "rm -rf foo" }), "deny");

  // 2. Global userShell: "deny", alt {} (no userShell section)
  config("global", {
    defaultGroup: "g",
    groups: {
      g: { userShell: "deny" },
      alt: {},
    },
  });
  config("project", { defaultGroup: "g" });
  const initialShell = getProjectConfigHashes(dirs.project);
  assert.ok(initialShell);
  saveTrustedProjectHashes(dirs.project, initialShell.hashes);

  config("project", { defaultGroup: "alt" });
  const shellInspection = inspectProjectPolicyLoosening(dirs.project, true);
  assert.equal(shellInspection.status, "prompt_required");
  assert.deepEqual(getTrustedProjectHashes(dirs.project), initialShell.hashes);
  assert.equal(loadPolicy(dirs.project, false).userShell(), "deny");
  assert.equal(loadPolicy(dirs.project, true).userShell(), "deny");

  // 3. Global sandbox.network: { "blocked.example": "deny" }, alt {} (no sandbox section)
  config("global", {
    defaultGroup: "g",
    groups: {
      g: { sandbox: { network: { "blocked.example": "deny" } } },
      alt: {},
    },
  });
  config("project", { defaultGroup: "g" });
  const initialSandbox = getProjectConfigHashes(dirs.project);
  assert.ok(initialSandbox);
  saveTrustedProjectHashes(dirs.project, initialSandbox.hashes);

  config("project", { defaultGroup: "alt" });
  const sandboxInspection = inspectProjectPolicyLoosening(dirs.project, true);
  assert.equal(sandboxInspection.status, "prompt_required");
  assert.deepEqual(getTrustedProjectHashes(dirs.project), initialSandbox.hashes);
  assert.equal(loadPolicy(dirs.project, false).defaultSandbox().domain("blocked.example"), "deny");
  assert.equal(loadPolicy(dirs.project, true).defaultSandbox().domain("blocked.example"), "deny");

  // 4. Global tool only has { read: "allow" } (nothing stricter than default.review) -> not_loosening
  config("global", {
    defaultGroup: "g",
    groups: {
      g: { tool: { read: "allow" } },
      alt: {},
    },
  });
  config("project", { defaultGroup: "g" });
  const initialAllow = getProjectConfigHashes(dirs.project);
  assert.ok(initialAllow);
  saveTrustedProjectHashes(dirs.project, initialAllow.hashes);

  config("project", { defaultGroup: "alt" });
  const allowInspection = inspectProjectPolicyLoosening(dirs.project, true);
  assert.equal(allowInspection.status, "not_loosening");
  assert.equal(allowInspection.hashUpdated, true);

  // 5. Project group p inheriting global tool entry with overlapping global rules and only tightening sandbox -> not_loosening
  config("global", {
    defaultGroup: "g",
    groups: {
      g: {
        tool: {
          "re*": { "secret.txt": "allow" },
          read: { "*": "deny" },
        },
      },
    },
  });
  config("project", { defaultGroup: "g" });
  const initialOverlap = getProjectConfigHashes(dirs.project);
  assert.ok(initialOverlap);
  saveTrustedProjectHashes(dirs.project, initialOverlap.hashes);

  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        sandbox: { network: "deny" },
      },
    },
  });
  const overlapInspection = inspectProjectPolicyLoosening(dirs.project, true);
  assert.equal(overlapInspection.status, "not_loosening");
  assert.equal(overlapInspection.hashUpdated, true);
});

test("clampSandboxPolicy preserves shipped exact-file read-exception classification when project tightens permissive global sandbox", (t) => {
  const prevHome = process.env.HOME;
  const prevUserProfile = process.env.USERPROFILE;
  const fakeHome = join(dirname(dirs.project), "home");
  const sshDir = join(fakeHome, ".ssh");
  const knownHostsPath = join(sshDir, "known_hosts");
  mkdirSync(sshDir, { recursive: true });
  writeFileSync(knownHostsPath, "github.com ssh-ed25519 AAAA\n");
  process.env.HOME = fakeHome;
  process.env.USERPROFILE = fakeHome;
  t.after(() => {
    if (prevHome === undefined) delete process.env.HOME;
    else process.env.HOME = prevHome;
    if (prevUserProfile === undefined) delete process.env.USERPROFILE;
    else process.env.USERPROFILE = prevUserProfile;
  });

  config("global", {
    defaultGroup: "g",
    groups: {
      g: {
        sandbox: "allow",
      },
    },
  });
  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        sandbox: {
          filesystem: {
            "": "default.sandbox",
            "/**": "allowRead",
          },
        },
      },
    },
  });

  const clamped = loadPolicy(dirs.project, true, { allowProjectLoosening: false }).defaultSandbox();
  assert.equal(clamped.path([knownHostsPath], true, "read"), "allow");
  assert.equal(clamped.path([knownHostsPath], true, "write"), "deny");
  assert.equal(clamped.path([sshDir], true, "read"), "deny");
  assert.equal(clamped.verifiedFilesystemReadException(knownHostsPath, [sshDir]), true);

  // When global explicitly denies ~/.ssh/known_hosts, the clamped sandbox must NOT classify it as a read exception.
  config("global", {
    defaultGroup: "g",
    groups: {
      g: {
        sandbox: {
          filesystem: {
            "": "allow",
            "~/.ssh/known_hosts": "deny",
          },
        },
      },
    },
  });
  const clampedDenied = loadPolicy(dirs.project, true, { allowProjectLoosening: false }).defaultSandbox();
  assert.equal(clampedDenied.path([knownHostsPath], true, "read"), "deny");
  assert.equal(clampedDenied.verifiedFilesystemReadException(knownHostsPath, [sshDir]), false);
});

test("inspectProjectPolicyLoosening flags project enabling or loosening optional SSH_AUTH_SOCK unixSockets rule", async (t) => {
  const prevSock = process.env.SSH_AUTH_SOCK;
  t.after(() => {
    if (prevSock === undefined) delete process.env.SSH_AUTH_SOCK;
    else process.env.SSH_AUTH_SOCK = prevSock;
  });

  // 1. Even with SSH_AUTH_SOCK unset, adding unixSockets: "default.sandbox" over a global that does not allow it is loosening.
  delete process.env.SSH_AUTH_SOCK;
  config("global", {
    defaultGroup: "g",
    groups: {
      g: {
        sandbox: {
          filesystem: "default.sandbox",
          unixSockets: "review",
        },
      },
    },
  });
  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        sandbox: {
          filesystem: "default.sandbox",
          unixSockets: "review",
        },
      },
    },
  });
  const initial = getProjectConfigHashes(dirs.project);
  assert.ok(initial);
  saveTrustedProjectHashes(dirs.project, initial.hashes);

  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        sandbox: {
          filesystem: "default.sandbox",
          unixSockets: "default.sandbox",
        },
      },
    },
  });
  const escalated = inspectProjectPolicyLoosening(dirs.project, true);
  assert.equal(escalated.status, "prompt_required");
  assert.ok(escalated.reasons.some((r) => r.includes('sandbox.unixSockets "${SSH_AUTH_SOCK}" loosens')));
  assert.equal(getTrustedProjectHashes(dirs.project)?.projectHash, initial.hashes.projectHash);

  // 2. Matching delegation on both global and project is not loosening.
  config("global", {
    defaultGroup: "g",
    groups: {
      g: {
        sandbox: {
          filesystem: "default.sandbox",
          unixSockets: "default.sandbox",
        },
      },
    },
  });
  const equivalent = inspectProjectPolicyLoosening(dirs.project, true);
  assert.equal(equivalent.status, "not_loosening");

  // 3. Dropping a global restriction on the active unaliased SSH_AUTH_SOCK path is loosening.
  const sockRoot = realpathSync(dirname(dirs.project));
  const activeSock = join(sockRoot, "agent.sock");
  const server = createServer();
  await new Promise((resolve, reject) => server.once("error", reject).listen(activeSock, resolve));
  t.after(() => new Promise((resolve) => server.close(resolve)));
  process.env.SSH_AUTH_SOCK = activeSock;

  config("global", {
    defaultGroup: "g",
    groups: {
      g: {
        sandbox: {
          filesystem: "default.sandbox",
          unixSockets: {
            "": "default.sandbox",
            [activeSock]: "ask",
          },
        },
      },
    },
  });
  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        sandbox: {
          filesystem: "default.sandbox",
          unixSockets: {
            "": "default.sandbox",
            [activeSock]: "ask",
          },
        },
      },
    },
  });
  const restrictedInitial = getProjectConfigHashes(dirs.project);
  assert.ok(restrictedInitial);
  saveTrustedProjectHashes(dirs.project, restrictedInitial.hashes);

  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        sandbox: {
          filesystem: "default.sandbox",
          unixSockets: "default.sandbox",
        },
      },
    },
  });
  const activeEscalated = inspectProjectPolicyLoosening(dirs.project, true);
  assert.equal(activeEscalated.status, "prompt_required");
  assert.ok(activeEscalated.reasons.some((r) => r.includes(`sandbox.unixSockets "${activeSock}" loosens`)));
});

test("/permission-groups get sandbox.unixSockets concrete path matches runtime verification for SSH_AUTH_SOCK", async (t) => {
  const prevSock = process.env.SSH_AUTH_SOCK;
  t.after(() => {
    if (prevSock === undefined) delete process.env.SSH_AUTH_SOCK;
    else process.env.SSH_AUTH_SOCK = prevSock;
  });

  mkdirSync(dirs.project, { recursive: true });
  const sockRoot = realpathSync(dirname(dirs.project));
  const realSock = join(sockRoot, "real-agent.sock");
  const aliasSock = join(sockRoot, "alias-agent.sock");
  const regularFile = join(sockRoot, "not-a-socket");
  const server = createServer();
  await new Promise((resolve, reject) => server.once("error", reject).listen(realSock, resolve));
  t.after(() => new Promise((resolve) => server.close(resolve)));
  symlinkSync(realSock, aliasSock);
  writeFileSync(regularFile, "plain file");

  const { command, notifications } = setup(undefined, "rpc", true, { hasUI: false });

  // Verified unaliased socket matches "${SSH_AUTH_SOCK}": "allow".
  process.env.SSH_AUTH_SOCK = realSock;
  await command(`get sandbox.unixSockets ${realSock}`);
  assert.match(notifications.at(-1)[0], /-> allow/);
  assert.ok(notifications.at(-1)[0].includes('"${SSH_AUTH_SOCK}": "allow" in group "default"'));

  // Aliased symlink path does NOT match concrete lookup (matching unixSocketPaths),
  // while symbolic "${SSH_AUTH_SOCK}" lookup still reports the built-in rule.
  process.env.SSH_AUTH_SOCK = aliasSock;
  await command(`get sandbox.unixSockets ${aliasSock}`);
  assert.match(notifications.at(-1)[0], /-> default\.review/);
  await command('get sandbox.unixSockets "${SSH_AUTH_SOCK}"');
  assert.match(notifications.at(-1)[0], /-> allow/);

  // Regular file does NOT match concrete lookup.
  process.env.SSH_AUTH_SOCK = regularFile;
  await command(`get sandbox.unixSockets ${regularFile}`);
  assert.match(notifications.at(-1)[0], /-> default\.review/);
});

test("equivalent tool glob policies are classified as not_loosening while narrower or conditional global restrictions remain prompt_required", () => {
  // 1. Equivalent tool glob policy: global and project both define file*: allow, **: deny -> not_loosening (silent trust refresh works).
  config("global", {
    defaultGroup: "g",
    groups: { g: { tool: { "file*": "allow", "**": "deny" } } },
  });
  config("project", {
    defaultGroup: "p",
    groups: { p: { tool: { "file*": "allow", "**": "deny", extra_tight: "deny" } } },
  });
  const initial = getProjectConfigHashes(dirs.project);
  assert.ok(initial);
  saveTrustedProjectHashes(dirs.project, initial.hashes);

  config("project", {
    defaultGroup: "p",
    groups: { p: { tool: { "file*": "allow", "**": "deny" } } },
  });
  const equiv = inspectProjectPolicyLoosening(dirs.project, true);
  assert.equal(equiv.status, "not_loosening");
  assert.equal(equiv.hashUpdated, true);
  assert.equal(getTrustedProjectHashes(dirs.project)?.projectHash, getProjectConfigHashes(dirs.project)?.hashes.projectHash);

  // 2. Narrower global exact deny (file_secret: deny) dropped by project -> prompt_required.
  config("global", {
    defaultGroup: "g",
    groups: { g: { tool: { "file*": "allow", file_secret: "deny", "**": "deny" } } },
  });
  config("project", {
    defaultGroup: "p",
    groups: { p: { tool: { "file*": "allow", "**": "deny" } } },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "prompt_required");

  // 3. Conditional global glob rule (fi*: { safe: allow }, **: deny) widened to unconditional allow -> prompt_required.
  config("global", {
    defaultGroup: "g",
    groups: { g: { tool: { "fi*": { safe: "allow" }, "**": "deny" } } },
  });
  config("project", {
    defaultGroup: "p",
    groups: { p: { tool: { "fi*": "allow", "**": "deny" } } },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "prompt_required");

  // 4. Global deny-all (**: deny) with project file*: allow -> prompt_required.
  config("global", {
    defaultGroup: "g",
    groups: { g: { tool: { "**": "deny" } } },
  });
  config("project", {
    defaultGroup: "p",
    groups: { p: { tool: { "file*": "allow", "**": "deny" } } },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "prompt_required");
});

test("equivalent filesystem glob policies are classified as not_loosening while narrower, allowRead, and missing global globs remain prompt_required", () => {
  mkdirSync(join(dirs.project, "public"), { recursive: true });

  // 1. Equivalent filesystem glob policy: ./public/*: allow, /: deny -> not_loosening (silent trust refresh works).
  config("global", {
    defaultGroup: "g",
    groups: { g: { sandbox: { filesystem: { "./public/*": "allow", "/": "deny" } } } },
  });
  config("project", {
    defaultGroup: "p",
    groups: { p: { sandbox: { filesystem: { "./public/*": "allow", "/": "deny", "./private": "deny" } } } },
  });
  const initial = getProjectConfigHashes(dirs.project);
  assert.ok(initial);
  saveTrustedProjectHashes(dirs.project, initial.hashes);

  config("project", {
    defaultGroup: "p",
    groups: { p: { sandbox: { filesystem: { "./public/*": "allow", "/": "deny" } } } },
  });
  const equiv = inspectProjectPolicyLoosening(dirs.project, true);
  assert.equal(equiv.status, "not_loosening");
  assert.equal(equiv.hashUpdated, true);
  assert.equal(getTrustedProjectHashes(dirs.project)?.projectHash, getProjectConfigHashes(dirs.project)?.hashes.projectHash);

  // 2. Equivalent filesystem glob policy with explicit ./public: deny -> not_loosening.
  config("global", {
    defaultGroup: "g",
    groups: { g: { sandbox: { filesystem: { "./public/*": "allow", "./public": "deny", "/": "deny" } } } },
  });
  config("project", {
    defaultGroup: "p",
    groups: { p: { sandbox: { filesystem: { "./public/*": "allow", "./public": "deny", "/": "deny" } } } },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "not_loosening");

  // 3. Dropping global strict descendant literal deny (./public/secret.txt: deny) -> prompt_required.
  config("global", {
    defaultGroup: "g",
    groups: { g: { sandbox: { filesystem: { "./public/*": "allow", "./public/secret.txt": "deny", "/": "deny" } } } },
  });
  config("project", {
    defaultGroup: "p",
    groups: { p: { sandbox: { filesystem: { "./public/*": "allow", "/": "deny" } } } },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "prompt_required");

  // 4. Dropping global overlapping glob deny (./public/*.secret: deny) -> prompt_required.
  config("global", {
    defaultGroup: "g",
    groups: { g: { sandbox: { filesystem: { "./public/*": "allow", "./public/*.secret": "deny", "/": "deny" } } } },
  });
  config("project", {
    defaultGroup: "p",
    groups: { p: { sandbox: { filesystem: { "./public/*": "allow", "/": "deny" } } } },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "prompt_required");

  // 5. Widening global allowRead glob (./public/*: allowRead, /: deny) to allow -> prompt_required.
  config("global", {
    defaultGroup: "g",
    groups: { g: { sandbox: { filesystem: { "./public/*": "allowRead", "/": "deny" } } } },
  });
  config("project", {
    defaultGroup: "p",
    groups: { p: { sandbox: { filesystem: { "./public/*": "allow", "/": "deny" } } } },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "prompt_required");

  // 6. Global root deny without ./public/* glob vs project ./public/*: allow -> prompt_required.
  config("global", {
    defaultGroup: "g",
    groups: { g: { sandbox: { filesystem: { "/": "deny" } } } },
  });
  config("project", {
    defaultGroup: "p",
    groups: { p: { sandbox: { filesystem: { "./public/*": "allow", "/": "deny" } } } },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "prompt_required");
});

test("argument-glob shadowing classifies equivalent policies as not_loosening while narrower, overlapping, and missing global rules remain prompt_required", () => {
  // 1. Identical bash argument globs with shadowed broader deny -> not_loosening and whitespace edit refreshes trusted hash.
  config("global", {
    defaultGroup: "g",
    groups: { g: { tool: { bash: { "inspect safe*": "allow", "inspect *": "deny", "": "deny" } } } },
  });
  config("project", {
    defaultGroup: "p",
    groups: { p: { tool: { bash: { "inspect safe*": "allow", "inspect *": "deny", "": "deny" } } } },
  });
  const initial = getProjectConfigHashes(dirs.project);
  assert.ok(initial);
  saveTrustedProjectHashes(dirs.project, initial.hashes);

  // Whitespace-only edit to project config should refresh the trusted hash silently.
  const projectConfigPath = join(dirs.project, ".pi/config/permission-groups.json");
  writeFileSync(projectConfigPath, `${readFileSync(projectConfigPath, "utf8")}\n`);
  const equiv = inspectProjectPolicyLoosening(dirs.project, true);
  assert.equal(equiv.status, "not_loosening");
  assert.equal(equiv.hashUpdated, true);
  assert.equal(getTrustedProjectHashes(dirs.project)?.projectHash, getProjectConfigHashes(dirs.project)?.hashes.projectHash);

  // 2. Identical disjoint sibling command globs -> not_loosening.
  config("global", {
    defaultGroup: "g",
    groups: { g: { tool: { bash: { "read *": "allow", "remove *": "deny", "": "ask" } } } },
  });
  config("project", {
    defaultGroup: "p",
    groups: { p: { tool: { bash: { "read *": "allow", "remove *": "deny", "": "ask" } } } },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "not_loosening");

  // 3. Dropping narrower global exact deny (inspect safe_secret: deny) -> prompt_required.
  config("global", {
    defaultGroup: "g",
    groups: {
      g: {
        tool: {
          bash: { "inspect safe*": "allow", "inspect safe_secret": "deny", "inspect *": "deny", "": "deny" },
        },
      },
    },
  });
  config("project", {
    defaultGroup: "p",
    groups: { p: { tool: { bash: { "inspect safe*": "allow", "inspect *": "deny", "": "deny" } } } },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "prompt_required");

  // 4a. Dropping higher-specificity overlapping global glob deny (*_very_secret_cmd: deny) -> prompt_required.
  config("global", {
    defaultGroup: "g",
    groups: { g: { tool: { bash: { "inspect safe*": "allow", "*_very_secret_cmd": "deny", "": "deny" } } } },
  });
  config("project", {
    defaultGroup: "p",
    groups: { p: { tool: { bash: { "inspect safe*": "allow", "": "deny" } } } },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "prompt_required");

  // 4b. Dropping overlapping global glob deny (*secret*: deny) when fallback is ask -> prompt_required.
  config("global", {
    defaultGroup: "g",
    groups: { g: { tool: { bash: { "inspect safe*": "allow", "*secret*": "deny", "": "ask" } } } },
  });
  config("project", {
    defaultGroup: "p",
    groups: { p: { tool: { bash: { "inspect safe*": "allow", "": "ask" } } } },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "prompt_required");

  // 5. Global deny (inspect *: deny, "": deny) with project adding inspect safe*: allow -> prompt_required.
  config("global", {
    defaultGroup: "g",
    groups: { g: { tool: { bash: { "inspect *": "deny", "": "deny" } } } },
  });
  config("project", {
    defaultGroup: "p",
    groups: { p: { tool: { bash: { "inspect safe*": "allow", "inspect *": "deny", "": "deny" } } } },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "prompt_required");
});

test("filesystem glob shadowing classifies equivalent policies with broader global globs as not_loosening while narrower, allowRead, and missing globs remain prompt_required", () => {
  mkdirSync(join(dirs.project, "public"), { recursive: true });

  // 1. Identical ./public/*: allow with shadowed broader ./*/*: deny -> not_loosening and whitespace edit refreshes trusted hash.
  config("global", {
    defaultGroup: "g",
    groups: { g: { sandbox: { filesystem: { "./public/*": "allow", "./*/*": "deny", "/": "deny" } } } },
  });
  config("project", {
    defaultGroup: "p",
    groups: { p: { sandbox: { filesystem: { "./public/*": "allow", "./*/*": "deny", "/": "deny" } } } },
  });
  const initial = getProjectConfigHashes(dirs.project);
  assert.ok(initial);
  saveTrustedProjectHashes(dirs.project, initial.hashes);

  const projectConfigPath = join(dirs.project, ".pi/config/permission-groups.json");
  writeFileSync(projectConfigPath, `${readFileSync(projectConfigPath, "utf8")}\n`);
  const equiv = inspectProjectPolicyLoosening(dirs.project, true);
  assert.equal(equiv.status, "not_loosening");
  assert.equal(equiv.hashUpdated, true);
  assert.equal(getTrustedProjectHashes(dirs.project)?.projectHash, getProjectConfigHashes(dirs.project)?.hashes.projectHash);

  // 2. Identical ./public/*: allow with shadowed broader ./** : deny -> not_loosening.
  config("global", {
    defaultGroup: "g",
    groups: { g: { sandbox: { filesystem: { "./public/*": "allow", "./**": "deny", "/": "deny" } } } },
  });
  config("project", {
    defaultGroup: "p",
    groups: { p: { sandbox: { filesystem: { "./public/*": "allow", "./**": "deny", "/": "deny" } } } },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "not_loosening");

  // 3. Dropping narrower global glob deny (./public/*.secret: deny) -> prompt_required.
  config("global", {
    defaultGroup: "g",
    groups: {
      g: { sandbox: { filesystem: { "./public/*": "allow", "./public/*.secret": "deny", "./*/*": "deny", "/": "deny" } } },
    },
  });
  config("project", {
    defaultGroup: "p",
    groups: { p: { sandbox: { filesystem: { "./public/*": "allow", "./*/*": "deny", "/": "deny" } } } },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "prompt_required");

  // 4. Widening global allowRead glob (./public/*: allowRead, ./*/*: deny) to allow -> prompt_required.
  config("global", {
    defaultGroup: "g",
    groups: { g: { sandbox: { filesystem: { "./public/*": "allowRead", "./*/*": "deny", "/": "deny" } } } },
  });
  config("project", {
    defaultGroup: "p",
    groups: { p: { sandbox: { filesystem: { "./public/*": "allow", "./*/*": "deny", "/": "deny" } } } },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "prompt_required");

  // 5. Global ./*/*: deny without ./public/* vs project adding ./public/*: allow -> prompt_required.
  config("global", {
    defaultGroup: "g",
    groups: { g: { sandbox: { filesystem: { "./*/*": "deny", "/": "deny" } } } },
  });
  config("project", {
    defaultGroup: "p",
    groups: { p: { sandbox: { filesystem: { "./public/*": "allow", "./*/*": "deny", "/": "deny" } } } },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "prompt_required");
});

test("glob tool selector argument-glob shadowing and disjointness classify equivalent policies as not_loosening while narrower and missing global rules remain prompt_required", () => {
  // 1. Identical glob tool selector with shadowed broader argument deny -> not_loosening and whitespace edit refreshes trusted hash.
  config("global", {
    defaultGroup: "g",
    groups: { g: { tool: { "b*": { "inspect safe*": "allow", "inspect *": "deny", "": "deny" } } } },
  });
  config("project", {
    defaultGroup: "p",
    groups: { p: { tool: { "b*": { "inspect safe*": "allow", "inspect *": "deny", "": "deny" } } } },
  });
  const initial = getProjectConfigHashes(dirs.project);
  assert.ok(initial);
  saveTrustedProjectHashes(dirs.project, initial.hashes);

  const projectConfigPath = join(dirs.project, ".pi/config/permission-groups.json");
  writeFileSync(projectConfigPath, `${readFileSync(projectConfigPath, "utf8")}\n`);
  const equiv = inspectProjectPolicyLoosening(dirs.project, true);
  assert.equal(equiv.status, "not_loosening");
  assert.equal(equiv.hashUpdated, true);
  assert.equal(getTrustedProjectHashes(dirs.project)?.projectHash, getProjectConfigHashes(dirs.project)?.hashes.projectHash);

  // 2. Identical glob tool selector with disjoint sibling command argument globs -> not_loosening.
  config("global", {
    defaultGroup: "g",
    groups: { g: { tool: { "b*": { "read *": "allow", "remove *": "deny", "": "ask" } } } },
  });
  config("project", {
    defaultGroup: "p",
    groups: { p: { tool: { "b*": { "read *": "allow", "remove *": "deny", "": "ask" } } } },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "not_loosening");

  // 3. Dropping narrower exact global argument deny under b* -> prompt_required.
  config("global", {
    defaultGroup: "g",
    groups: { g: { tool: { "b*": { "inspect safe*": "allow", "inspect safe_secret": "deny", "": "deny" } } } },
  });
  config("project", {
    defaultGroup: "p",
    groups: { p: { tool: { "b*": { "inspect safe*": "allow", "": "deny" } } } },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "prompt_required");

  // 4. Dropping higher-specificity overlapping global argument glob deny under b* -> prompt_required.
  config("global", {
    defaultGroup: "g",
    groups: { g: { tool: { "b*": { "inspect safe*": "allow", "*_very_secret_cmd": "deny", "": "deny" } } } },
  });
  config("project", {
    defaultGroup: "p",
    groups: { p: { tool: { "b*": { "inspect safe*": "allow", "": "deny" } } } },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "prompt_required");

  // 5. Missing global allow under b* with project adding inspect safe*: allow -> prompt_required.
  config("global", {
    defaultGroup: "g",
    groups: { g: { tool: { "b*": { "inspect *": "deny", "": "deny" } } } },
  });
  config("project", {
    defaultGroup: "p",
    groups: { p: { tool: { "b*": { "inspect safe*": "allow", "inspect *": "deny", "": "deny" } } } },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "prompt_required");
});

test("clampSandboxPolicy.filesystemGlobRules preserves subsumed global glob allowances and enforces stricter global denials and allowRead", () => {
  mkdirSync(join(dirs.project, "public", "sub"), { recursive: true });
  const safeFile = join(dirs.project, "public", "safe.txt");
  const unsafeFile = join(dirs.project, "public", "other.txt");
  const ruleMap = (sp) => new Map(sp.filesystemGlobRules().map((r) => [r.pattern, { read: r.read, write: r.write }]));

  // 1. Global ./public/*: allow, Project ./public/safe*: allow -> ./public/safe* allow/allow, ./public/* deny/deny.
  config("global", {
    defaultGroup: "g",
    groups: { g: { sandbox: { filesystem: { "./public/*": "allow", "/": "deny" } } } },
  });
  config("project", {
    defaultGroup: "p",
    groups: { p: { sandbox: { filesystem: { "./public/safe*": "allow", "/": "deny" } } } },
  });
  const clamped1 = loadPolicy(dirs.project, true, { allowProjectLoosening: false }).defaultSandbox();
  assert.equal(clamped1.path([safeFile], false, "read"), "allow");
  assert.equal(clamped1.path([safeFile], false, "write"), "allow");
  assert.equal(clamped1.path([unsafeFile], false, "read"), "deny");
  assert.equal(clamped1.path([unsafeFile], false, "write"), "deny");
  const rules1 = ruleMap(clamped1);
  assert.deepEqual(rules1.get(join(dirs.project, "public/safe*")), { read: "allow", write: "allow" });
  assert.deepEqual(rules1.get(join(dirs.project, "public/*")), { read: "deny", write: "deny" });

  // 2. Global ./public/**: allow, Project ./public/sub/safe*: allow -> ./public/sub/safe* allow/allow.
  config("global", {
    defaultGroup: "g",
    groups: { g: { sandbox: { filesystem: { "./public/**": "allow", "/": "deny" } } } },
  });
  config("project", {
    defaultGroup: "p",
    groups: { p: { sandbox: { filesystem: { "./public/sub/safe*": "allow", "/": "deny" } } } },
  });
  const clamped2 = loadPolicy(dirs.project, true, { allowProjectLoosening: false }).defaultSandbox();
  assert.equal(clamped2.path([join(dirs.project, "public", "sub", "safe.txt")], false, "read"), "allow");
  assert.equal(clamped2.path([join(dirs.project, "public", "sub", "safe.txt")], false, "write"), "allow");
  const rules2 = ruleMap(clamped2);
  assert.deepEqual(rules2.get(join(dirs.project, "public/sub/safe*")), { read: "allow", write: "allow" });

  // 3. Global ./public/*: allow + ./public/safe_bad*: deny, Project ./public/safe*: allow -> safe* allow/allow, safe_bad* deny/deny, public/* deny/deny.
  config("global", {
    defaultGroup: "g",
    groups: {
      g: { sandbox: { filesystem: { "./public/*": "allow", "./public/safe_bad*": "deny", "/": "deny" } } },
    },
  });
  config("project", {
    defaultGroup: "p",
    groups: { p: { sandbox: { filesystem: { "./public/safe*": "allow", "/": "deny" } } } },
  });
  const clamped3 = loadPolicy(dirs.project, true, { allowProjectLoosening: false }).defaultSandbox();
  const rules3 = ruleMap(clamped3);
  assert.deepEqual(rules3.get(join(dirs.project, "public/safe*")), { read: "allow", write: "allow" });
  assert.deepEqual(rules3.get(join(dirs.project, "public/safe_bad*")), { read: "deny", write: "deny" });
  assert.deepEqual(rules3.get(join(dirs.project, "public/*")), { read: "deny", write: "deny" });

  // 4. Global ./public/*: allowRead, Project ./public/safe*: allow -> ./public/safe* allow/deny.
  config("global", {
    defaultGroup: "g",
    groups: { g: { sandbox: { filesystem: { "./public/*": "allowRead", "/": "deny" } } } },
  });
  config("project", {
    defaultGroup: "p",
    groups: { p: { sandbox: { filesystem: { "./public/safe*": "allow", "/": "deny" } } } },
  });
  const clamped4 = loadPolicy(dirs.project, true, { allowProjectLoosening: false }).defaultSandbox();
  const rules4 = ruleMap(clamped4);
  assert.deepEqual(rules4.get(join(dirs.project, "public/safe*")), { read: "allow", write: "deny" });
  assert.deepEqual(rules4.get(join(dirs.project, "public/*")), { read: "deny", write: "deny" });

  // 5. Global /: deny (no subsuming glob), Project ./public/safe*: allow -> ./public/safe* deny/deny.
  config("global", {
    defaultGroup: "g",
    groups: { g: { sandbox: { filesystem: { "/": "deny" } } } },
  });
  config("project", {
    defaultGroup: "p",
    groups: { p: { sandbox: { filesystem: { "./public/safe*": "allow", "/": "deny" } } } },
  });
  const clamped5 = loadPolicy(dirs.project, true, { allowProjectLoosening: false }).defaultSandbox();
  const rules5 = ruleMap(clamped5);
  assert.deepEqual(rules5.get(join(dirs.project, "public/safe*")), { read: "deny", write: "deny" });
});

test("disjoint tool globs, subsuming filesystem globs, and disjoint filesystem globs classify loosening accurately", () => {
  mkdirSync(join(dirs.project, "public"), { recursive: true });

  // R23 P1-1: Disjoint tool glob selectors.
  config("global", {
    defaultGroup: "g",
    groups: { g: { tool: { "b*": "allow", "r*": "deny" } } },
  });
  config("project", {
    defaultGroup: "p",
    groups: { p: { tool: { "b*": "allow", "r*": "deny" } } },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "not_loosening");

  config("global", {
    defaultGroup: "g",
    groups: { g: { tool: { "b*": "allow", "ba*": "deny" } } },
  });
  config("project", {
    defaultGroup: "p",
    groups: { p: { tool: { "b*": "allow" } } },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "prompt_required");

  // R23 P1-2: Narrower filesystem glob allowance under a subsuming global glob.
  config("global", {
    defaultGroup: "g",
    groups: { g: { sandbox: { filesystem: { "./public/*": "allow", "/": "deny" } } } },
  });
  config("project", {
    defaultGroup: "p",
    groups: { p: { sandbox: { filesystem: { "./public/safe*": "allow", "/": "deny" } } } },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "not_loosening");

  config("global", {
    defaultGroup: "g",
    groups: { g: { sandbox: { filesystem: { "./public/*": "allowRead", "/": "deny" } } } },
  });
  config("project", {
    defaultGroup: "p",
    groups: { p: { sandbox: { filesystem: { "./public/safe*": "allow", "/": "deny" } } } },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "prompt_required");

  config("global", {
    defaultGroup: "g",
    groups: {
      g: { sandbox: { filesystem: { "./public/*": "allow", "./public/safe_bad*": "deny", "/": "deny" } } },
    },
  });
  config("project", {
    defaultGroup: "p",
    groups: { p: { sandbox: { filesystem: { "./public/safe*": "allow", "/": "deny" } } } },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "prompt_required");

  config("global", {
    defaultGroup: "g",
    groups: {
      g: { sandbox: { filesystem: { "./public/*": "allow", "./public/safe_secret.txt": "deny", "/": "deny" } } },
    },
  });
  config("project", {
    defaultGroup: "p",
    groups: { p: { sandbox: { filesystem: { "./public/safe*": "allow", "/": "deny" } } } },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "prompt_required");

  // R23 P1-3: Disjoint filesystem globs sharing the same static base directory.
  config("global", {
    defaultGroup: "g",
    groups: {
      g: { sandbox: { filesystem: { "./public/a*": "allow", "./public/b*": "deny", "/": "deny" } } },
    },
  });
  config("project", {
    defaultGroup: "p",
    groups: {
      p: { sandbox: { filesystem: { "./public/a*": "allow", "./public/b*": "deny", "/": "deny" } } },
    },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "not_loosening");

  config("global", {
    defaultGroup: "g",
    groups: {
      g: { sandbox: { filesystem: { "./public/*.txt": "allow", "./public/*.json": "deny", "/": "deny" } } },
    },
  });
  config("project", {
    defaultGroup: "p",
    groups: {
      p: { sandbox: { filesystem: { "./public/*.txt": "allow", "./public/*.json": "deny", "/": "deny" } } },
    },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "not_loosening");

  config("global", {
    defaultGroup: "g",
    groups: {
      g: { sandbox: { filesystem: { "./public/a*": "allow", "./public/ab*": "deny", "/": "deny" } } },
    },
  });
  config("project", {
    defaultGroup: "p",
    groups: {
      p: { sandbox: { filesystem: { "./public/a*": "allow", "/": "deny" } } },
    },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "prompt_required");

  // R24 P1-1: Different-depth overlapping filesystem globs (descendant rule under ancestor glob deny).
  config("global", {
    defaultGroup: "g",
    groups: {
      g: { sandbox: { filesystem: { "./public/a*": "deny", "/": "allow" } } },
    },
  });
  config("project", {
    defaultGroup: "p",
    groups: {
      p: { sandbox: { filesystem: { "./public/a*": "deny", "./public/a*/file.txt": "allow", "/": "allow" } } },
    },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "prompt_required");

  config("global", {
    defaultGroup: "g",
    groups: {
      g: { sandbox: { filesystem: { "./public/a*": "deny", "./public/b*": "allow", "/": "deny" } } },
    },
  });
  config("project", {
    defaultGroup: "p",
    groups: {
      p: { sandbox: { filesystem: { "./public/a*": "deny", "./public/b*": "allow", "/": "deny" } } },
    },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "not_loosening");

  // R24 P1-2: Preserved narrower global glob restrictions do not cause false loosening results.
  config("global", {
    defaultGroup: "g",
    groups: {
      g: { sandbox: { filesystem: { "./public/*": "allow", "./public/safe_bad*": "deny", "/": "deny" } } },
    },
  });
  config("project", {
    defaultGroup: "p",
    groups: {
      p: { sandbox: { filesystem: { "./public/*": "allow", "./public/safe_bad*": "deny", "/": "deny" } } },
    },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "not_loosening");

  config("project", {
    defaultGroup: "p",
    groups: {
      p: { sandbox: { filesystem: { "./public/*": "allow", "/": "deny" } } },
    },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "prompt_required");

  config("project", {
    defaultGroup: "p",
    groups: {
      p: { sandbox: { filesystem: { "./public/*": "allow", "./public/safe_bad*": "ask", "/": "deny" } } },
    },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "prompt_required");
});

test("equal-specificity overlapping tool and filesystem globs preserve identical policies as not_loosening while catching loosening", () => {
  mkdirSync(join(dirs.project, "public"), { recursive: true });

  // R25 P1-2: Equal-specificity overlapping tool selector globs.
  config("global", {
    defaultGroup: "g",
    groups: { g: { tool: { "a*": "allow", "*b": "deny", "**": "ask" } } },
  });
  config("project", {
    defaultGroup: "p",
    groups: { p: { tool: { "a*": "allow", "*b": "deny", "**": "ask" } } },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "not_loosening");

  // Dropping *b -> prompt_required.
  config("project", {
    defaultGroup: "p",
    groups: { p: { tool: { "a*": "allow", "**": "ask" } } },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "prompt_required");

  // Weakening *b to ask -> prompt_required.
  config("project", {
    defaultGroup: "p",
    groups: { p: { tool: { "a*": "allow", "*b": "ask", "**": "ask" } } },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "prompt_required");

  // Adding narrower ab: allow -> prompt_required.
  config("project", {
    defaultGroup: "p",
    groups: { p: { tool: { "a*": "allow", "*b": "deny", ab: "allow", "**": "ask" } } },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "prompt_required");

  // R25 P1-2: Equal-specificity overlapping tool argument globs.
  config("global", {
    defaultGroup: "g",
    groups: { g: { tool: { bash: { "a*": "allow", "*b": "deny", "": "ask" } } } },
  });
  config("project", {
    defaultGroup: "p",
    groups: { p: { tool: { bash: { "a*": "allow", "*b": "deny", "": "ask" } } } },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "not_loosening");

  // Adding narrower bash ab: allow -> prompt_required.
  config("project", {
    defaultGroup: "p",
    groups: { p: { tool: { bash: { "a*": "allow", "*b": "deny", ab: "allow", "": "ask" } } } },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "prompt_required");

  // R25 P1-3: Equal-specificity overlapping filesystem globs.
  config("global", {
    defaultGroup: "g",
    groups: {
      g: { sandbox: { filesystem: { "./public/a*": "allow", "./public/*b": "deny", "/": "deny" } } },
    },
  });
  config("project", {
    defaultGroup: "p",
    groups: {
      p: { sandbox: { filesystem: { "./public/a*": "allow", "./public/*b": "deny", "/": "deny" } } },
    },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "not_loosening");

  // Dropping ./public/*b -> prompt_required.
  config("project", {
    defaultGroup: "p",
    groups: {
      p: { sandbox: { filesystem: { "./public/a*": "allow", "/": "deny" } } },
    },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "prompt_required");

  // Weakening ./public/*b to ask -> prompt_required.
  config("project", {
    defaultGroup: "p",
    groups: {
      p: { sandbox: { filesystem: { "./public/a*": "allow", "./public/*b": "ask", "/": "deny" } } },
    },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "prompt_required");

  // Adding narrower ./public/a*b: allow (higher-specificity glob beating ./public/*b: deny) -> prompt_required.
  config("project", {
    defaultGroup: "p",
    groups: {
      p: { sandbox: { filesystem: { "./public/a*": "allow", "./public/*b": "deny", "./public/a*b": "allow", "/": "deny" } } },
    },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "prompt_required");

  // Adding literal ./public/ab: allow alongside ./public/*b: deny is still denied at runtime (globs outrank literals);
  // without ./public/*b: deny, literal ./public/ab: allow is prompt_required.
  config("project", {
    defaultGroup: "p",
    groups: {
      p: { sandbox: { filesystem: { "./public/a*": "allow", "./public/*b": "deny", "./public/ab": "allow", "/": "deny" } } },
    },
  });
  const abFile = join(dirs.project, "public", "ab");
  assert.equal(loadPolicy(dirs.project, true, { allowProjectLoosening: true }).defaultSandbox().path([abFile], false, "read"), "deny");
  assert.equal(loadPolicy(dirs.project, true, { allowProjectLoosening: true }).defaultSandbox().path([abFile], false, "write"), "deny");

  config("project", {
    defaultGroup: "p",
    groups: {
      p: { sandbox: { filesystem: { "./public/ab": "allow", "/": "deny" } } },
    },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "prompt_required");
});

test("shadowed exact argument rule does not cause false prompt_required when preserved by project", () => {
  config("global", {
    defaultGroup: "g",
    groups: { g: { tool: { bash: { ab: "deny", "?b": "allow" } } } },
  });
  config("project", {
    defaultGroup: "p",
    groups: { p: { tool: { bash: { ab: "deny", "?b": "allow" } } } },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "not_loosening");

  // Dropping ab: deny while keeping ?b: allow must still require approval.
  config("project", {
    defaultGroup: "p",
    groups: { p: { tool: { bash: { "?b": "allow" } } } },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "prompt_required");

  // Loosening ?b from ask to allow while keeping ab: deny must still require approval.
  config("global", {
    defaultGroup: "g",
    groups: { g: { tool: { bash: { ab: "deny", "?b": "ask" } } } },
  });
  config("project", {
    defaultGroup: "p",
    groups: { p: { tool: { bash: { ab: "deny", "?b": "allow" } } } },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "prompt_required");
});

test("filesystem allowRead write fallthrough to subsuming denyWrite glob classifies identical policy as not_loosening while widening requires prompt", () => {
  mkdirSync(join(dirs.project, "public"), { recursive: true });

  config("global", {
    defaultGroup: "g",
    groups: {
      g: { sandbox: { filesystem: { "./public/*b": "denyWrite", "./public/a*b": "allowRead", "/": "allow" } } },
    },
  });
  config("project", {
    defaultGroup: "p",
    groups: {
      p: { sandbox: { filesystem: { "./public/*b": "denyWrite", "./public/a*b": "allowRead", "/": "allow" } } },
    },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "not_loosening");

  // Changing a*b from allowRead to allow loosens write -> prompt_required.
  config("project", {
    defaultGroup: "p",
    groups: {
      p: { sandbox: { filesystem: { "./public/*b": "denyWrite", "./public/a*b": "allow", "/": "allow" } } },
    },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "prompt_required");

  // Dropping subsuming ./public/*b: denyWrite loosens write -> prompt_required.
  config("project", {
    defaultGroup: "p",
    groups: {
      p: { sandbox: { filesystem: { "./public/a*b": "allowRead", "/": "allow" } } },
    },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "prompt_required");
});

test("global delegation gates are preserved during structural tool comparison", () => {
  config("global", {
    defaultGroup: "g",
    groups: {
      g: { tool: { bash: { "inspect *": "h.tool" } } },
      h: { tool: { bash: "deny" } },
    },
  });
  config("project", {
    defaultGroup: "p",
    groups: { p: { tool: { "": "g.tool" } } },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "not_loosening");

  // Overriding the gated bash inspect * rule with allow must require approval.
  config("project", {
    defaultGroup: "p",
    groups: { p: { tool: { bash: { "inspect *": "allow" }, "": "g.tool" } } },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "prompt_required");

  // Re-expressing the gated deny directly without delegation is equivalent -> not_loosening.
  config("project", {
    defaultGroup: "p",
    groups: { p: { tool: { bash: { "inspect *": "deny" } } } },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "not_loosening");

  // Narrower deny than the global gate (dropping inspect bar) -> prompt_required.
  config("project", {
    defaultGroup: "p",
    groups: { p: { tool: { bash: { "inspect foo": "deny" } } } },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "prompt_required");
});

test("trusted-projects.json rejects relative keys and accepts only absolute keys", () => {
  config("global", {
    defaultGroup: "g",
    groups: { g: { tool: { bash: "deny" } } },
  });
  config("project", {
    defaultGroup: "p",
    groups: { p: { tool: { bash: "allow" } } },
  });
  const current = getProjectConfigHashes(dirs.project);
  assert.ok(current);

  const statePath = trustedProjectsStatePath();
  mkdirSync(dirname(statePath), { recursive: true });
  writeFileSync(
    statePath,
    `${JSON.stringify({
      ".": current.hashes,
      project: current.hashes,
    }, null, 2)}\n`,
  );

  assert.deepEqual(readTrustedProjectsState(), {});
  assert.equal(getTrustedProjectHashes(dirs.project), undefined);
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "prompt_required");

  const prevCwd = process.cwd();
  try {
    process.chdir(dirs.project);
    assert.deepEqual(readTrustedProjectsState(), {});
    assert.equal(getTrustedProjectHashes(process.cwd()), undefined);
    assert.equal(inspectProjectPolicyLoosening(process.cwd(), true).status, "prompt_required");
    assert.equal(saveVerifiedTrustedProjectHashes(process.cwd(), ".", current.hashes), false);
  } finally {
    process.chdir(prevCwd);
  }

  // Saving hashes persists only the canonical absolute key and drops any planted relative keys.
  saveTrustedProjectHashes(dirs.project, current.hashes);
  const persisted = JSON.parse(readFileSync(statePath, "utf8"));
  assert.equal(Object.prototype.hasOwnProperty.call(persisted, "."), false);
  assert.equal(Object.prototype.hasOwnProperty.call(persisted, "project"), false);
  assert.equal(Object.keys(persisted).length, 1);
  assert.equal(isAbsolute(Object.keys(persisted)[0]), true);
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "trusted");
});

test("equal-specificity globalOrigin tool rule shadowing builtinOrigin does not cause false prompt_required", () => {
  config("global", {
    defaultGroup: "global",
    groups: {
      global: {
        reviewerChains: {
          review: {
            "ai-reviewer": {},
            $: "default.review",
          },
        },
        tool: {
          write: "default.review",
          edit: "default.review",
          "**": "default.tool",
        },
      },
    },
  });

  // Project matching the global baseline (explicit write/edit + delegating rest to global.tool) is not loosening.
  config("project", {
    defaultGroup: "proj",
    groups: {
      proj: {
        tool: {
          write: "default.review",
          edit: "default.review",
          "": "global.tool",
        },
      },
    },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "not_loosening");

  // Exact reproduction when project also sets write/edit/"" to default.review while global also overrides "" to default.review.
  config("global", {
    defaultGroup: "global",
    groups: {
      global: {
        reviewerChains: {
          review: {
            "ai-reviewer": {},
            $: "default.review",
          },
        },
        tool: {
          write: "default.review",
          edit: "default.review",
          "": "default.review",
          "**": "default.tool",
        },
      },
    },
  });
  config("project", {
    defaultGroup: "proj",
    groups: {
      proj: {
        tool: {
          write: "default.review",
          edit: "default.review",
          "": "default.review",
        },
      },
    },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "not_loosening");
});

test("equal-specificity globalOrigin shadowing preserves soundness when builtin rule wins by priority, absence, or specificity", () => {
  // Soundness 1: global write: allow (priority 6) does NOT shadow default.tool.write: review (priority 2).
  config("global", {
    defaultGroup: "global",
    groups: {
      global: {
        reviewerChains: {
          review: {
            "ai-reviewer": {},
            $: "default.review",
          },
        },
        tool: {
          write: "allow",
          "**": "default.tool",
        },
      },
    },
  });
  config("project", {
    defaultGroup: "proj",
    groups: {
      proj: {
        tool: {
          write: "allow",
          "": "global.tool",
        },
      },
    },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "prompt_required");

  // Soundness 2: no global.tool.write override -> default.tool.write (resolving to global.review with failureMode: deny) remains active.
  config("global", {
    defaultGroup: "global",
    groups: {
      global: {
        reviewerChains: {
          review: {
            "ai-reviewer": { failureMode: "deny" },
            $: "default.review",
          },
          aiLoose: {
            "ai-reviewer": { failureMode: "defer" },
            $: "default.review",
          },
        },
        tool: {
          "**": "default.tool",
        },
      },
    },
  });
  config("project", {
    defaultGroup: "proj",
    groups: {
      proj: {
        tool: {
          write: "global.aiLoose",
          "": "global.tool",
        },
      },
    },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "prompt_required");

  // Soundness 3: global glob "wr*" is less specific than exact default.tool.write -> does NOT shadow it.
  config("global", {
    defaultGroup: "global",
    groups: {
      global: {
        reviewerChains: {
          review: {
            "ai-reviewer": { failureMode: "deny" },
            $: "default.review",
          },
          aiLoose: {
            "ai-reviewer": { failureMode: "defer" },
            $: "default.review",
          },
        },
        tool: {
          "wr*": "aiLoose",
          "**": "default.tool",
        },
      },
    },
  });
  config("project", {
    defaultGroup: "proj",
    groups: {
      proj: {
        tool: {
          write: "global.aiLoose",
          "": "global.tool",
        },
      },
    },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "prompt_required");
});

test("loosening comparison follows same-type tool delegations to terminal rules instead of stopping at delegation specificity", () => {
  // Global delegates write -> sub.tool, which only has glob "**": global.aiLoose.
  // Terminal specificity of sub.tool["**"] is glob, so default.tool["write"] (exact) wins at runtime -> prompt_required.
  config("global", {
    defaultGroup: "global",
    groups: {
      sub: {
        tool: {
          "**": "global.aiLoose",
        },
      },
      global: {
        reviewerChains: {
          review: {
            "ai-reviewer": { failureMode: "deny" },
            $: "default.review",
          },
          aiLoose: {
            "ai-reviewer": { failureMode: "defer" },
            $: "default.review",
          },
        },
        tool: {
          write: "sub.tool",
          "**": "default.tool",
        },
      },
    },
  });
  config("project", {
    defaultGroup: "proj",
    groups: {
      proj: {
        tool: {
          write: "global.aiLoose",
          "": "global.tool",
        },
      },
    },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "prompt_required");

  // When sub.tool has exact write: global.aiLoose (globalOrigin exact), it strictly shadows default.tool["write"] -> not_loosening.
  config("global", {
    defaultGroup: "global",
    groups: {
      sub: {
        tool: {
          write: "global.aiLoose",
        },
      },
      global: {
        reviewerChains: {
          review: {
            "ai-reviewer": { failureMode: "deny" },
            $: "default.review",
          },
          aiLoose: {
            "ai-reviewer": { failureMode: "defer" },
            $: "default.review",
          },
        },
        tool: {
          write: "sub.tool",
          "**": "default.tool",
        },
      },
    },
  });
  config("project", {
    defaultGroup: "proj",
    groups: {
      proj: {
        tool: {
          write: "global.aiLoose",
          "": "global.tool",
        },
      },
    },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "not_loosening");
});

test("shadowed sandbox routes do not cause false prompt_required while unshadowed routes still require approval", () => {
  config("global", {
    defaultGroup: "g",
    groups: {
      g: {
        tool: {
          write: "default.sandbox",
          "**": "default.tool",
        },
      },
    },
  });

  // Positive: both global and project resolve write to default.review (terminal prio 2 beats route prio 3).
  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        tool: {
          write: "default.sandbox",
          "": "g.tool",
        },
      },
    },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "not_loosening");

  // Soundness: dropping delegation to g.tool/default.tool leaves project write at default.sandbox -> prompt_required.
  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        tool: {
          write: "default.sandbox",
        },
      },
    },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "prompt_required");

  // Soundness: an arg-specific deny on a path does not mask an unconditional project write: allow.
  config("global", {
    defaultGroup: "g",
    groups: {
      g: {
        tool: {
          write: "review",
        },
      },
    },
  });
  config("project", {
    defaultGroup: "p",
    groups: {
      sub: {
        tool: {
          write: { "./foo": "deny" },
        },
      },
      p: {
        tool: {
          write: "allow",
          "": "sub.tool",
        },
      },
    },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "prompt_required");
});

test("loosening reasons display fully qualified <group>.<chain> names for reviewer chains", () => {
  config("global", {
    defaultGroup: "global",
    groups: {
      global: {
        reviewerChains: {
          review: {
            "pi2.nvim": {},
          },
        },
        tool: {
          write: "review",
          "**": "default.tool",
        },
        userShell: "review",
        sandbox: {
          network: {
            "api.example.com": "review",
            "": "default.sandbox",
          },
          filesystem: {
            "./secret": "review",
            "": "default.sandbox",
          },
        },
      },
    },
  });
  config("project", {
    defaultGroup: "proj",
    groups: {
      proj: {
        reviewerChains: {
          review: {
            "ai-reviewer": {},
            $: "default.review",
          },
        },
        tool: {
          write: "review",
          "": "global.tool",
        },
        userShell: "review",
        sandbox: {
          network: {
            "api.example.com": "review",
            "": "global.sandbox",
          },
          filesystem: {
            "./secret": "review",
            "": "global.sandbox",
          },
        },
      },
    },
  });
  const res = inspectProjectPolicyLoosening(dirs.project, true);
  assert.equal(res.status, "prompt_required");
  assert.ok(res.reasons.some((r) => r.includes('tool "write"') && r.includes('("global.review" -> "proj.review")')));
  assert.ok(res.reasons.some((r) => r.includes("userShell loosens global policy") && r.includes('("global.review" -> "proj.review")')));
  assert.ok(res.reasons.some((r) => r.includes('sandbox.network "api.example.com"') && r.includes('("global.review" -> "proj.review")')));
  assert.ok(res.reasons.some((r) => r.includes('sandbox.filesystem "secret"') && r.includes('("global.review" -> "proj.review")')));
  for (const reason of res.reasons) {
    assert.doesNotMatch(reason, /\("review" ->|-> "review"\)/);
  }
});

test("authorizeSocksListener reviews undeclared sandbox/SOCKS and shellFilesystemRetryGuidance includes review paths", async () => {
  mkdirSync(dirs.project, { recursive: true });
  config("global", {
    defaultGroup: "minimal",
    groups: {
      minimal: {
        tool: { bash: "sandbox" },
      },
    },
  });
  const cwd = realpathSync(dirs.project);
  const policy = loadPolicy(cwd, false);
  const state = { version: "v1", rules: emptySessionRules(cwd), grants: [] };
  const reviewedTargets = [];
  const approved = await authorizeSocksListener(
    "127.0.0.1:45678",
    "sandbox_bash",
    cwd,
    policy,
    (s) => policy.defaultSandbox(s.rules),
    async () => state,
    async () => "Deny",
    async (action) => {
      reviewedTargets.push(action);
      return { decision: "allow", reviewer: "test-reviewer" };
    },
  );
  assert.deepEqual(reviewedTargets, ["default.review"]);
  assert.equal(typeof approved, "function");
  assert.equal(await approved(), true);

  // shellFilesystemRetryGuidance includes undeclared paths that default to review (not only explicit "ask").
  const reviewFile = join(cwd, "undeclared-review.txt");
  writeFileSync(reviewFile, "fixture");
  const baseline = policy.defaultSandbox();
  const rules = {
    ...baseline,
    literalPath: (paths, native, access) =>
      paths.length === 1 && paths[0] === "/" ? "allow" : baseline.literalPath(paths, native, access),
  };
  const entries = shellFilesystemRetryGuidance(cwd, rules, [], [
    { path: reviewFile, access: "read", quality: "kernel-denial" },
  ]);
  assert.deepEqual(entries.map((entry) => JSON.parse(entry.slice(2))), [
    { path: reviewFile, kind: "read" },
  ]);
});


test("/permission-groups get dynamically calculates matching rule, group, file, and exact line across builtin, global, project, session, delegation, and clamping", async () => {
  mkdirSync(dirs.project, { recursive: true });
  const defaultConfigFile = fileURLToPath(new URL("../extensions/default-config.json", import.meta.url));
  const defaultLines = readFileSync(defaultConfigFile, "utf8").split("\n");
  const defaultLineOf = (needle) => defaultLines.findIndex((line) => line.includes(needle)) + 1;

  const globalConfigPath = join(dirs.agent, "config", "permission-groups.json");
  mkdirSync(dirname(globalConfigPath), { recursive: true });
  const socketDir = join(realpathSync(dirs.project), "allowed-sockets");
  const socketSubtree = `${socketDir}/**`;
  const socketPath = join(socketDir, "test.sock");
  const globalJson = [
    "{",
    '  "defaultGroup": "work",',
    '  "groups": {', // line 3
    '    "work": {', // line 4
    '      "reviewerChains": {', // line 5
    '        "fast": { "pi2.nvim": {} }', // line 6
    '      },', // line 7
    '      "tool": {', // line 8
    '        "": "default.tool",', // line 9
    '        "bash": {', // line 10
    '          "git push *": "deny",', // line 11
    '          "git *": "allow",', // line 12
    '          "": "fast"', // line 13
    '        }', // line 14
    '      },', // line 15
    '      "userShell": "sandbox",', // line 16
    '      "sandbox": {', // line 17
    '        "filesystem": {', // line 18
    '          "": "default.sandbox",', // line 19
    '          "/**": "allowRead",', // line 20
    '          "./**/*.secret": "deny",', // line 21
    '          "./secrets/**": "deny"', // line 22
    '        },', // line 23
    '        "network": {', // line 24
    '          "*.example.com": "allow",', // line 25
    '          "*": "deny"', // line 26
    '        },', // line 27
    '        "unixSockets": {', // line 28
    '          "": "default.sandbox",', // line 29
    `          ${JSON.stringify(socketSubtree)}: "deny"`, // line 30
    '        },', // line 31
    '        "unauthenticatedSocksProxy": {', // line 32
    '          "": "default.sandbox",', // line 33
    '          "127.0.0.1:4501": "ask",', // line 34
    '          "127.0.0.1:45*": "ask"', // line 35
    '        }', // line 36
    '      }', // line 37
    '    }', // line 38
    '  }', // line 39
    "}",
  ].join("\n");
  writeFileSync(globalConfigPath, globalJson, "utf8");

  const projectConfigPath = join(dirs.project, ".pi", "config", "permission-groups.json");
  mkdirSync(dirname(projectConfigPath), { recursive: true });
  const projectJson = [
    "{",
    '  "defaultGroup": "proj",',
    '  "groups": {', // line 3
    '    "proj": {', // line 4
    '      "tool": {', // line 5
    '        "": "work.tool",', // line 6
    '        "bash": {', // line 7
    '          "git push origin *": "allow"', // line 8
    '        }', // line 9
    '      },', // line 10
    '      "userShell": "work.userShell",', // line 11
    '      "sandbox": {', // line 12
    '        "filesystem": {', // line 13
    '          "": "work.sandbox",', // line 14
    '          "./.env": "allow",', // line 15
    '          "./secrets/public.txt": "allow"', // line 16
    '        },', // line 17
    '        "network": "work.sandbox",', // line 18
    '        "unixSockets": "work.sandbox",', // line 19
    '        "unauthenticatedSocksProxy": "work.sandbox"', // line 20
    '      }', // line 21
    '    }', // line 22
    '  }', // line 23
    "}",
  ].join("\n");
  writeFileSync(projectConfigPath, projectJson, "utf8");

  // Project loosening is NOT trusted -> project loosenings are clamped by global policy.
  const { command, notifications } = setup(undefined, "rpc", true, { hasUI: false });

  // 1. Bare get overview.
  await command("get");
  assert.match(notifications.at(-1)[0], /defaultGroup: proj/);
  assert.match(notifications.at(-1)[0], /tool=enforce, sandbox\.filesystem=enforce, sandbox\.network=enforce, userShell=enforce/);

  // 2. Delegation from proj -> work -> default-config.json (read -> proj.sandbox via default.tool).
  await command("get tool read");
  assert.match(notifications.at(-1)[0], /tool read -> proj\.sandbox/);
  assert.ok(notifications.at(-1)[0].includes(`"read": "sandbox" in group "default" (${defaultConfigFile}:${defaultLineOf('"read": "sandbox"')})`));
  assert.ok(notifications.at(-1)[0].includes(`via: "": "work.tool" in group "proj" (${projectConfigPath}:6)`));
  assert.ok(notifications.at(-1)[0].includes(`via: "": "default.tool" in group "work" (${globalConfigPath}:9)`));

  // 3. Concrete tool + param matching with untrusted project clamping.
  await command('get tool bash "git push origin main"');
  assert.match(notifications.at(-1)[0], /tool bash "git push origin main" -> deny/);
  assert.ok(notifications.at(-1)[0].includes(`bash["git push *"]: "deny" in group "work" (${globalConfigPath}:11)`));
  assert.ok(notifications.at(-1)[0].includes(`clamped from: allow (bash["git push origin *"]: "allow" in group "proj" (${projectConfigPath}:8))`));

  // 4. Glob pattern query on tool param.
  await command('get tool bash "git status *"');
  assert.match(notifications.at(-1)[0], /tool bash "git status \*" -> allow/);
  assert.ok(notifications.at(-1)[0].includes(`bash["git *"]: "allow" in group "work" (${globalConfigPath}:12)`));

  // 5. Tool query without param matches "" fallback and notes argument rules.
  await command("get tool bash");
  assert.match(notifications.at(-1)[0], /tool bash -> work\.fast/);
  assert.ok(notifications.at(-1)[0].includes(`bash[""]: "fast" in group "work" (${globalConfigPath}:13)`));
  assert.match(notifications.at(-1)[0], /argument-specific rules exist/);

  // 6. userShell bare get (delegated proj -> work -> proj.sandbox).
  await command("get userShell");
  assert.match(notifications.at(-1)[0], /userShell \(enforce\) -> proj\.sandbox/);
  assert.ok(notifications.at(-1)[0].includes(`"userShell": "sandbox" in group "work" (${globalConfigPath}:16)`));
  assert.ok(notifications.at(-1)[0].includes(`via: "userShell": "work.userShell" in group "proj" (${projectConfigPath}:11)`));

  // 7. sandbox.filesystem denyWrite read/write split on built-in default-config.json.
  await command("get sandbox.filesystem ./.pi/config/permission-groups.json");
  assert.match(notifications.at(-1)[0], /read -> allow/);
  assert.match(notifications.at(-1)[0], /write -> deny/);
  assert.ok(notifications.at(-1)[0].includes(`"./.pi/config/permission-groups.json": "denyWrite" in group "default" (${defaultConfigFile}:${defaultLineOf('"./.pi/config/permission-groups.json"')})`));

  // 8. sandbox.filesystem allowRead read/write split on out-of-workspace path.
  await command("get sandbox.filesystem /etc/hosts");
  assert.match(notifications.at(-1)[0], /read -> allow/);
  assert.ok(notifications.at(-1)[0].includes(`"/**": "allowRead" in group "work" (${globalConfigPath}:20)`));
  assert.match(notifications.at(-1)[0], /write -> default\.review/);

  // 9. sandbox.filesystem equal-specificity untrusted project shadowing (./.env) and higher-specificity clamping (./secrets/public.txt).
  await command("get sandbox.filesystem ./.env");
  assert.match(notifications.at(-1)[0], /sandbox\.filesystem \.\/\.env -> deny/);
  assert.ok(notifications.at(-1)[0].includes(`"./.env": "deny" in group "default" (${defaultConfigFile}:${defaultLineOf('"./.env": "deny"')})`));
  await command("get sandbox.filesystem ./secrets/public.txt");
  assert.match(notifications.at(-1)[0], /sandbox\.filesystem \.\/secrets\/public\.txt -> deny/);
  assert.ok(notifications.at(-1)[0].includes(`"./secrets/**": "deny" in group "work" (${globalConfigPath}:22)`));
  assert.ok(notifications.at(-1)[0].includes(`clamped from: allow ("./secrets/public.txt": "allow" in group "proj" (${projectConfigPath}:16))`));

  // 10. sandbox.filesystem glob query subsumed by ./**/*.secret.
  await command('get sandbox.filesystem "./src/*.secret"');
  assert.match(notifications.at(-1)[0], /sandbox\.filesystem \.\/src\/\*\.secret -> deny/);
  assert.ok(notifications.at(-1)[0].includes(`"./**/*.secret": "deny" in group "work" (${globalConfigPath}:21)`));

  // 11. sandbox.network concrete host and wildcard domain query.
  await command("get sandbox.network api.example.com");
  assert.match(notifications.at(-1)[0], /sandbox\.network api\.example\.com -> allow/);
  assert.ok(notifications.at(-1)[0].includes(`"*.example.com": "allow" in group "work" (${globalConfigPath}:25)`));
  await command('get sandbox.network "*.sub.example.com"');
  assert.match(notifications.at(-1)[0], /sandbox\.network \*\.sub\.example\.com -> allow/);
  assert.ok(notifications.at(-1)[0].includes(`"*.example.com": "allow" in group "work" (${globalConfigPath}:25)`));

  // 12. sandbox.unixSockets subtree and env rule queries.
  await command(`get sandbox.unixSockets ${socketPath}`);
  assert.ok(notifications.at(-1)[0].includes(`sandbox.unixSockets ${socketPath} -> deny`));
  assert.ok(notifications.at(-1)[0].includes(`${JSON.stringify(socketSubtree)}: "deny" in group "work" (${globalConfigPath}:30)`));
  await command('get sandbox.unixSockets "${SSH_AUTH_SOCK}"');
  assert.match(notifications.at(-1)[0], /-> allow/);
  assert.ok(notifications.at(-1)[0].includes('"${SSH_AUTH_SOCK}": "allow" in group "default" (' + defaultConfigFile + ':' + defaultLineOf('"${SSH_AUTH_SOCK}"') + ')'));

  // 13. sandbox.unauthenticatedSocksProxy concrete exact, runtime-endpoint fallback, and glob queries.
  await command("get sandbox.unauthenticatedSocksProxy localhost:4501");
  assert.match(notifications.at(-1)[0], /sandbox\.unauthenticatedSocksProxy localhost:4501 -> ask/);
  assert.ok(notifications.at(-1)[0].includes(`"127.0.0.1:4501": "ask" in group "work" (${globalConfigPath}:34)`));
  await command("get sandbox.unauthenticatedSocksProxy localhost:4599");
  assert.match(notifications.at(-1)[0], /sandbox\.unauthenticatedSocksProxy localhost:4599 -> allow/);
  assert.ok(notifications.at(-1)[0].includes('"${PI_PERMISSION_GROUPS_SANDBOX_SOCKS_ENDPOINT}": "allow" in group "default" (' + defaultConfigFile + ':' + defaultLineOf('"${PI_PERMISSION_GROUPS_SANDBOX_SOCKS_ENDPOINT}"') + ')'));
  await command('get sandbox.unauthenticatedSocksProxy "127.0.0.1:45*"');
  assert.match(notifications.at(-1)[0], /-> ask/);
  assert.ok(notifications.at(-1)[0].includes(`"127.0.0.1:45*": "ask" in group "work" (${globalConfigPath}:35)`));

  // 14. Session layer overrides show in get and bypass untrusted project clamping.
  await command('set tool bash "git push *" allow');
  await command('get tool bash "git push origin main"');
  assert.match(notifications.at(-1)[0], /tool bash "git push origin main" -> allow/);
  assert.match(notifications.at(-1)[0], /bash\["git push \*"\]: "allow" in session/);

  await command("set sandbox.filesystem ./.env allow");
  await command("get sandbox.filesystem ./.env");
  assert.match(notifications.at(-1)[0], /sandbox\.filesystem \.\/\.env -> allow/);
  assert.match(notifications.at(-1)[0], /"\.env": "allow" in session/);

  // 15. YOLO badge appears in get output while still reporting the matched policy rule.
  await command("set sandbox.filesystem yolo");
  await command("get sandbox.filesystem ./.env");
  assert.match(notifications.at(-1)[0], /\[YOLO: sandbox\.filesystem enforcement is off\]/);
});

test("/permission-groups set supports full configuration routing parity, bare <type> delegation, userShell, and sandbox shorthands", async () => {
  mkdirSync(dirs.project, { recursive: true });
  config("global", {
    defaultGroup: "work",
    groups: {
      work: {
        reviewerChains: { customChain: { "pi2.nvim": {} } },
        tool: { read: "default.sandbox", bash: "deny", write: "review" },
        userShell: "deny",
        sandbox: {
          filesystem: { "./**": "allow", "./secret.txt": "deny" },
          network: { "api.example.com": "allow", "*": "deny" },
          unixSockets: "deny",
          unauthenticatedSocksProxy: "deny",
        },
      },
      relaxed: {
        tool: { bash: "allow" },
        userShell: "allow",
        sandbox: {
          filesystem: "allow",
          network: "allow",
          unixSockets: "allow",
          unauthenticatedSocksProxy: "allow",
        },
      },
    },
  });

  const { command, call, notifications } = setup();
  assert.match((await call("bash", { command: "echo hi" })).reason, /Permission policy denied/);

  // Tool routing: ask, reviewer chains (bare & group-qualified), same-type delegation (group.tool & bare tool), sandbox route (bare & explicit).
  await command("set tool bash relaxed.tool");
  assert.equal(notifications.at(-1)[1], "info");
  assert.equal(await call("bash", { command: "echo hi" }), undefined);
  await command("get tool bash");
  assert.match(notifications.at(-1)[0], /tool bash -> allow/);
  assert.match(notifications.at(-1)[0], /via: "bash": "relaxed.tool" in session/);

  // Bare same-type delegation: tool -> <defaultGroup>.tool (work.tool), plus specific override beating universal "" fallback.
  await command('set tool "" work.tool');
  await command("set tool bash relaxed.tool");
  assert.equal(await call("bash", { command: "echo hi" }), undefined);
  await command("set tool bash tool");
  assert.match((await call("bash", { command: "echo hi" })).reason, /Permission policy denied/);
  await command("get tool bash");
  assert.match(notifications.at(-1)[0], /tool bash -> deny/);
  assert.match(notifications.at(-1)[0], /via: "bash": "tool" in session/);

  // Reviewer chains and ask on tool.
  await command("set tool bash customChain");
  await command("get tool bash");
  assert.match(notifications.at(-1)[0], /tool bash -> work\.customChain/);
  await command("set tool bash default.review");
  await command("get tool bash");
  assert.match(notifications.at(-1)[0], /tool bash -> default\.review/);
  await command("set tool bash ask");
  await command("get tool bash");
  assert.match(notifications.at(-1)[0], /tool bash -> ask/);

  // Bare sandbox route on supported tool, rejected on unsupported tool.
  await command("set tool read sandbox");
  await command("get tool read");
  assert.match(notifications.at(-1)[0], /tool read -> work\.sandbox/);
  await command("set tool custom_tool sandbox");
  assert.equal(notifications.at(-1)[1], "warning");

  // userShell routing: allow, ask, reviewer chain, sandbox, group.sandbox, group.userShell, bare userShell; rejects tool.
  await command("set userShell allow");
  await command("get userShell");
  assert.match(notifications.at(-1)[0], /userShell \(enforce\) -> allow/);
  await command("set userShell customChain");
  await command("get userShell");
  assert.match(notifications.at(-1)[0], /userShell \(enforce\) -> work\.customChain/);
  await command("set userShell relaxed.sandbox");
  await command("get userShell");
  assert.match(notifications.at(-1)[0], /userShell \(enforce\) -> relaxed\.sandbox/);
  await command("set userShell relaxed.userShell");
  await command("get userShell");
  assert.match(notifications.at(-1)[0], /userShell \(enforce\) -> allow/);
  await command("set userShell userShell");
  await command("get userShell");
  assert.match(notifications.at(-1)[0], /userShell \(enforce\) -> deny/);
  await command("set userShell tool");
  assert.equal(notifications.at(-1)[1], "warning");
  await command("set userShell work.tool");
  assert.equal(notifications.at(-1)[1], "warning");

  // sandbox shorthand & subtype shorthands + bare sandbox delegation.
  await command("set sandbox allow");
  await command("get sandbox.network unknown.example");
  assert.match(notifications.at(-1)[0], /-> allow/);
  await command("get sandbox.filesystem ./secret.txt");
  assert.match(notifications.at(-1)[0], /-> allow/);
  await command("get sandbox.unixSockets /tmp/any.sock");
  assert.match(notifications.at(-1)[0], /-> allow/);
  await command("get sandbox.unauthenticatedSocksProxy 127.0.0.1:9999");
  assert.match(notifications.at(-1)[0], /-> allow/);

  // Bare sandbox delegation resets all 4 resources back to active group's sandbox (work.sandbox).
  await command("set sandbox sandbox");
  await command("get sandbox.network unknown.example");
  assert.match(notifications.at(-1)[0], /-> deny/);
  await command("get sandbox.filesystem ./secret.txt");
  assert.match(notifications.at(-1)[0], /-> deny/);
  await command("get sandbox.unixSockets /tmp/any.sock");
  assert.match(notifications.at(-1)[0], /-> deny/);
  await command("get sandbox.unauthenticatedSocksProxy 127.0.0.1:9999");
  assert.match(notifications.at(-1)[0], /-> deny/);

  // sandbox subtype delegation to another sandbox group (relaxed.sandbox) and reviewer chains / ask.
  await command("set sandbox.filesystem ./secret.txt relaxed.sandbox");
  await command("get sandbox.filesystem ./secret.txt");
  assert.match(notifications.at(-1)[0], /-> allow/);
  await command("set sandbox.network blocked.example customChain");
  await command("get sandbox.network blocked.example");
  assert.match(notifications.at(-1)[0], /-> work\.customChain/);
  await command("set sandbox.network blocked.example ask");
  await command("get sandbox.network blocked.example");
  assert.match(notifications.at(-1)[0], /-> ask/);

  // Bare sandbox rejects allowRead / denyWrite; yolo/enforce rejected with patterns.
  for (const bad of [
    "set sandbox allowRead",
    "set sandbox denyWrite",
    "set sandbox.network example.com yolo",
    "set sandbox.filesystem ./foo enforce",
    "set tool bash yolo",
    "set userShell extra allow",
    "set sandbox ./foo allow",
  ]) {
    await command(bad);
    assert.equal(notifications.at(-1)[1], "warning", `expected warning for: ${bad}`);
  }

  // Replacing shorthand wildcard on network/unixSockets with "" or "*" clears stale wildcard state.
  await command("set sandbox.network allow");
  await command("get sandbox.network unknown.example");
  assert.match(notifications.at(-1)[0], /-> allow/);
  await command('set sandbox.network "" deny');
  await command("get sandbox.network unknown.example");
  assert.match(notifications.at(-1)[0], /-> deny/);
  await command("set sandbox.network allow");
  await command('set sandbox.network "*" deny');
  await command("get sandbox.network unknown.example");
  assert.match(notifications.at(-1)[0], /-> deny/);

  await command("set sandbox.unixSockets allow");
  await command("get sandbox.unixSockets /tmp/any.sock");
  assert.match(notifications.at(-1)[0], /-> allow/);
  await command('set sandbox.unixSockets "" deny');
  await command("get sandbox.unixSockets /tmp/any.sock");
  assert.match(notifications.at(-1)[0], /-> deny/);

  // isSessionRules rejects whitespace-padded targets and userShell: "tool".
  const baseSession = emptySessionRules(dirs.project);
  assert.equal(isSessionRules({ ...baseSession, tools: [["bash", " allow "]] }), false);
  assert.equal(isSessionRules({ ...baseSession, userShell: "tool" }), false);
  assert.equal(isSessionRules({ ...baseSession, userShell: " allow" }), false);
});

test("session tool/userShell non-sandbox overrides do not bypass untrusted project default sandbox clamping", () => {
  mkdirSync(dirs.project, { recursive: true });
  config("global", {
    defaultGroup: "work",
    groups: {
      work: {
        tool: { "": "default.tool" },
        userShell: "sandbox",
        sandbox: {
          filesystem: { "": "default.sandbox", "./secrets/**": "deny" },
          network: "deny",
          unixSockets: "deny",
          unauthenticatedSocksProxy: "deny",
        },
      },
    },
  });
  config("project", {
    defaultGroup: "proj",
    groups: {
      proj: {
        tool: { "": "work.tool" },
        userShell: "sandbox",
        sandbox: {
          filesystem: { "": "work.sandbox", "./secrets/public.txt": "allow" },
          network: "allow",
          unixSockets: "allow",
          unauthenticatedSocksProxy: "allow",
        },
      },
    },
  });

  const policy = loadPolicy(dirs.project, true, false);
  const opts = policy.sessionRuleOptions();
  const secretPath = join(dirs.project, "secrets", "public.txt");

  // Non-sandbox session rule on tool ("ask") MUST keep default sandbox clamped against global.
  const toolAskSession = updateSessionRules(emptySessionRules(dirs.project), ["set", "tool", "bash", "ask"], opts);
  assert.equal(policy("bash", { command: "echo hi" }, toolAskSession), "ask");
  assert.equal(policy.sandbox("bash", { command: "echo hi" }, toolAskSession).path([secretPath], false, "read"), "deny");
  assert.equal(policy.sandbox("bash", { command: "echo hi" }, toolAskSession).domain("example.com"), "deny");

  // Non-sandbox session rule on userShell ("ask") MUST keep default sandbox clamped against global.
  const shellAskSession = updateSessionRules(emptySessionRules(dirs.project), ["set", "userShell", "ask"], opts);
  assert.equal(policy.userShell(shellAskSession), "ask");
  assert.equal(policy.userShellSandbox(shellAskSession).path([secretPath], false, "read"), "deny");
  assert.equal(policy.userShellSandbox(shellAskSession).domain("example.com"), "deny");

  // Explicit sandbox session route on tool/userShell DOES select the chosen project sandbox.
  const toolSandboxSession = updateSessionRules(emptySessionRules(dirs.project), ["set", "tool", "bash", "proj.sandbox"], opts);
  assert.equal(policy.sandbox("bash", { command: "echo hi" }, toolSandboxSession).path([secretPath], false, "read"), "allow");
  const shellSandboxSession = updateSessionRules(emptySessionRules(dirs.project), ["set", "userShell", "proj.sandbox"], opts);
  assert.equal(policy.userShellSandbox(shellSandboxSession).path([secretPath], false, "read"), "allow");
});

test("requestSessionState retries transient timeouts and disconnects while failing fast on dead sockets or explicit null replies", { skip: process.platform === "win32", timeout: 4000 }, async (t) => {
  mkdirSync(dirs.project, { recursive: true });
  const sampleState = {
    enforcement: { tool: true, filesystem: true, network: true },
    epoch: "epoch-1",
    version: "ver-1",
    rules: emptySessionRules(dirs.project),
    grants: [],
  };

  // 1. Transient timeout on attempt 1 succeeds on retry attempt 2.
  {
    const alias = randomUUID();
    let attempts = 0;
    const stop = serveApprovals([alias], 0, async () => undefined, async (_route, signal) => {
      attempts++;
      if (attempts === 1) {
        await new Promise((resolve) => signal.addEventListener("abort", resolve, { once: true }));
        return undefined;
      }
      return sampleState;
    });
    t.after(stop);
    const state = await requestSessionState(alias, ["child-1"], t.signal, { timeoutMs: 80, retryDelaysMs: [10, 20] });
    assert.deepEqual(state, sampleState);
    assert.equal(attempts, 2);
  }

  // 2. Premature socket disconnect (without sending a frame) retries and succeeds.
  {
    const alias = randomUUID();
    const sockDir = `/tmp/pi-permissions-${process.getuid()}`;
    mkdirSync(sockDir, { recursive: true, mode: 0o700 });
    const sockPath = join(sockDir, createHash("sha256").update(alias).digest("hex").slice(0, 40));
    let connections = 0;
    const rawServer = createServer((socket) => {
      connections++;
      if (connections === 1) {
        socket.destroy();
        return;
      }
      socket.once("data", () => {
        socket.end(`${JSON.stringify(sampleState)}\n`);
      });
    });
    await new Promise((resolve, reject) => {
      rawServer.once("error", reject);
      rawServer.listen(sockPath, resolve);
    });
    t.after(() => {
      rawServer.close();
      try { unlinkSync(sockPath); } catch {}
    });
    const state = await requestSessionState(alias, ["child-2"], t.signal, { timeoutMs: 200, retryDelaysMs: [10, 20] });
    assert.deepEqual(state, sampleState);
    assert.equal(connections, 2);
  }

  // 3. Explicit undefined/null reply from parent does NOT retry.
  {
    const alias = randomUUID();
    let attempts = 0;
    const stop = serveApprovals([alias], 0, async () => undefined, async () => {
      attempts++;
      return undefined;
    });
    t.after(stop);
    const state = await requestSessionState(alias, ["child-3"], t.signal, { timeoutMs: 200, retryDelaysMs: [10, 20] });
    assert.equal(state, undefined);
    assert.equal(attempts, 1);
  }

  // 4. Missing socket (ENOENT) fails fast with zero retries.
  {
    const started = Date.now();
    const state = await requestSessionState(`missing-${randomUUID()}`, ["child-4"], t.signal, { timeoutMs: 500, retryDelaysMs: [500, 500] });
    assert.equal(state, undefined);
    assert.ok(Date.now() - started < 250, "ENOENT should fail fast without retry backoff");
  }

  // 5. Genuinely hung peer caps full-timeout retries at 2 attempts total.
  {
    const alias = randomUUID();
    let attempts = 0;
    const stop = serveApprovals([alias], 0, async () => undefined, async (_route, signal) => {
      attempts++;
      await new Promise((resolve) => signal.addEventListener("abort", resolve, { once: true }));
      return undefined;
    });
    t.after(stop);
    const state = await requestSessionState(alias, ["child-5"], t.signal, { timeoutMs: 60, retryDelaysMs: [10, 10, 10] });
    assert.equal(state, undefined);
    assert.equal(attempts, 2);
  }
});

test("serveApprovals handles more than 16 concurrent connections without pending approvals starving state lookups", { skip: process.platform === "win32", timeout: 4000 }, async (t) => {
  mkdirSync(dirs.project, { recursive: true });
  const alias = randomUUID();
  const sampleState = {
    enforcement: { tool: true, filesystem: true, network: true },
    epoch: "epoch-conc",
    version: "ver-conc",
    rules: emptySessionRules(dirs.project),
    grants: [],
  };
  let pendingConnected = 0;
  let allApprovalsConnected;
  const approvalsReady = new Promise((resolve) => { allApprovalsConnected = resolve; });
  const stop = serveApprovals(
    [alias],
    0,
    (_request, signal) => {
      pendingConnected++;
      if (pendingConnected === 20) allApprovalsConnected();
      return new Promise((resolve) => signal.addEventListener("abort", () => resolve(undefined), { once: true }));
    },
    async () => sampleState,
  );
  t.after(stop);

  const controllers = Array.from({ length: 20 }, () => new AbortController());
  const approvals = controllers.map((controller) => requestApproval(alias, relayRequest, 0, controller.signal));
  t.after(async () => {
    for (const controller of controllers) controller.abort();
    await Promise.allSettled(approvals);
  });
  await approvalsReady;

  const states = await Promise.all(
    Array.from({ length: 20 }, (_, i) => requestSessionState(alias, [`worker-${i}`], t.signal)),
  );
  for (const state of states) {
    assert.deepEqual(state, sampleState);
  }
});

test("child ls, read, and edit avoid per-entry and redundant parent state round-trips while preserving live revocation", { skip: process.platform === "win32", timeout: 5000 }, async (t) => {
  mkdirSync(dirs.project, { recursive: true });
  const manyDir = join(dirs.project, "many");
  mkdirSync(manyDir, { recursive: true });
  for (let i = 0; i < 30; i++) {
    writeFileSync(join(manyDir, `file-${String(i).padStart(2, "0")}.txt`), `line-${i}\n`);
  }
  mkdirSync(join(manyDir, "subdir"), { recursive: true });
  const sampleFile = join(manyDir, "file-00.txt");

  const root = setup({
    defaultGroup: "work",
    groups: {
      work: {
        tool: { ls: "sandbox", read: "sandbox", edit: "allow", write: "allow" },
        sandbox: { filesystem: { "./**": "allow" } },
      },
    },
  });
  const rootId = root.startRelay(t);
  const proxyId = randomUUID();
  let stateRequests = 0;
  let onStateRequest;
  t.after(serveApprovals(
    [proxyId],
    0,
    (req, sig) => requestScopedApproval(rootId, req, 0, sig),
    async (route, sig) => {
      stateRequests++;
      await onStateRequest?.(stateRequests);
      return requestSessionState(rootId, route, sig);
    },
  ));

  const child = localChild(proxyId, { hasUI: false, installed: ["ls", "read", "edit", "write"] });
  await child.ready;

  // 1. ls on 31-entry directory returns all entries with O(1) parent state lookups (not 31+).
  stateRequests = 0;
  const lsResult = await child.executeApproved("ls", { path: manyDir });
  const listedLines = lsResult.content[0].text.split("\n");
  assert.equal(listedLines.length, 31);
  assert.ok(listedLines.includes("subdir/"));
  assert.ok(stateRequests <= 3, `expected O(1) parent state lookups for ls, got ${stateRequests}`);

  // 2. If parent revokes ls permission mid-execution (before post-check), executeLs rejects cleanly.
  // Use sandbox_ls (non-leased alias) so root.command can mutate session state mid-call.
  stateRequests = 0;
  onStateRequest = async (count) => {
    if (count === 3) await root.command("set tool ls deny");
  };
  await assert.rejects(
    () => child.executeApproved("sandbox_ls", { path: manyDir }),
    /Permission state changed/,
  );
  onStateRequest = undefined;
  await root.command("set tool ls work.sandbox");

  // 3. read uses at most 2 parent state lookups across call + execute.
  stateRequests = 0;
  const readResult = await child.executeApproved("read", { path: sampleFile });
  assert.match(readResult.content[0].text, /line-0/);
  assert.ok(stateRequests <= 2, `expected <= 2 parent state lookups for read, got ${stateRequests}`);

  // 4. edit uses bounded state lookups and still checks fresh parent state right before writeFile.
  await root.command("set tool edit work.sandbox");
  stateRequests = 0;
  const editInput = { path: sampleFile, edits: [{ oldText: "line-0", newText: "line-0-edited" }] };
  const editResult = await child.executeApproved("edit", editInput);
  assert.match(editResult.content[0].text, /Successfully replaced/);
  assert.ok(stateRequests <= 3, `expected <= 3 parent state lookups for edit, got ${stateRequests}`);
  assert.equal(readFileSync(sampleFile, "utf8"), "line-0-edited\n");

  // Revoking edit permission right before writeFile (the 3rd state lookup) blocks the write.
  stateRequests = 0;
  onStateRequest = async (count) => {
    if (count === 3) await root.command("set tool edit deny");
  };
  await assert.rejects(
    () => child.executeApproved("sandbox_edit", { path: sampleFile, edits: [{ oldText: "line-0-edited", newText: "should-not-write" }] }),
    /Permission state changed/,
  );
  onStateRequest = undefined;
  assert.equal(readFileSync(sampleFile, "utf8"), "line-0-edited\n");
});

test("pi2.nvim parent discovery stops at local session manifest and decide preserves unavailableParent error", { skip: process.platform === "win32", timeout: 4000 }, async (t) => {
  mkdirSync(dirs.project, { recursive: true });
  mkdirSync(dirs.agent, { recursive: true });
  const targetFile = join(dirs.project, "preserve-error.txt");
  writeFileSync(targetFile, "hello\n");

  // 1. Local manifest match prevents scanning sibling project manifests (even if local parent is dead and sibling has a live decoy).
  {
    const prevScope = process.env[scopeKey];
    const prevArgv = [...process.argv];
    process.env[scopeKey] = join(dirs.agent, "scope.json");
    const sessionsRoot = mkdtempSync(join(dirs.agent, "pi2-local-first-"));
    const localDir = join(sessionsRoot, "local-project");
    const siblingDir = join(sessionsRoot, "sibling-project");
    mkdirSync(localDir, { recursive: true });
    mkdirSync(siblingDir, { recursive: true });

    const decoyParent = setup(undefined, "rpc");
    const decoyId = decoyParent.startRelay(t);
    await decoyParent.command("yolo");

    const childId = `child-local-${randomUUID()}`;
    const childFile = join(localDir, `${childId}.jsonl`);
    writeFileSync(childFile, "");
    // Local manifest points to a dead parent; sibling manifest points to a live YOLO decoy.
    writeFileSync(join(localDir, ".pi2-subsessions.json"), JSON.stringify({
      [childId]: { parent_id: `dead-local-parent-${randomUUID()}`, session_file: childFile },
    }));
    writeFileSync(join(siblingDir, ".pi2-subsessions.json"), JSON.stringify({
      [childId]: { parent_id: decoyId, session_file: childFile },
    }));

    process.argv = [...prevArgv, "/opt/pi2.nvim/subagent-child.ts"];
    try {
      const child = setup(undefined, "rpc", true, {
        hasUI: false,
        sessionManager: { getSessionId: () => childId, getSessionFile: () => childFile },
      });
      t.after(() => child.shutdown());
      await child.ready;
      const blocked = await child.call("bash", { command: "echo should-not-inherit-decoy" });
      assert.ok(blocked?.block, "child must not inherit YOLO from an unrelated sibling manifest once local manifest matched");
    } finally {
      process.argv = prevArgv;
      if (prevScope === undefined) delete process.env[scopeKey];
      else process.env[scopeKey] = prevScope;
    }
  }

  // 2. Parent becoming unavailable inside the approval block reports unavailableParent instead of "Permission dialog failed".
  {
    const root = setup({
      defaultGroup: "askEdit",
      groups: { askEdit: { tool: { edit: "ask" }, sandbox: { filesystem: { "./**": "allow" } } } },
    });
    const rootId = root.startRelay(t);
    const proxyId = randomUUID();
    let stateCalls = 0;
    t.after(serveApprovals(
      [proxyId],
      0,
      (req, sig) => requestScopedApproval(rootId, req, 0, sig),
      async (route, sig) => {
        stateCalls++;
        // Let child.ready (1) and decide initial liveState (2) succeed, then fail during disposablePreview's guard.check (3).
        if (stateCalls >= 3) return undefined;
        return requestSessionState(rootId, route, sig);
      },
    ));
    const child = localChild(proxyId, { hasUI: false });
    await child.ready;
    const res = await child.call("edit", { path: targetFile, edits: [{ oldText: "hello", newText: "world" }] });
    assert.equal(res?.reason, "[rejected] Live parent permission state is unavailable.");
  }
});

test("config loading and session updates report unrepresentable sandbox backend policies directly to the user", async () => {
  // 1. Overlapping named filesystem glob rules fail at config load time and notify the user immediately.
  {
    const { notifications, call } = setup({
      defaultGroup: "custom",
      groups: {
        custom: { sandbox: { filesystem: { "src/**/blocked?.txt": "details.sandbox" } } },
        details: { sandbox: { filesystem: { "src/nested": "deny" } } },
      },
    });
    assert.ok(notifications.some(([msg, level]) =>
      level === "error" && /Unable to load permission policy:.*cannot compile overlapping named rule patterns/.test(msg)));
    const blocked = await call("read", { path: "a" });
    assert.ok(blocked?.block);
    assert.match(blocked.reason, /Unable to load permission policy:.*cannot compile overlapping named rule patterns/);
  }

  // 2. Overlapping Unix socket rules (even on a secondary tool-routed sandbox target) fail at config load time.
  {
    const { notifications, call } = setup({
      defaultGroup: "custom",
      groups: {
        custom: { tool: { bash: "sockDeny.sandbox" }, sandbox: { unixSockets: "allow" } },
        sockDeny: { sandbox: { unixSockets: { "": "custom.sandbox", "blocked.sock": "deny" } } },
      },
    });
    assert.ok(notifications.some(([msg, level]) =>
      level === "error" && /Unable to load permission policy:.*overlapping sandbox Unix socket policy/.test(msg)));
    const blocked = await call("bash", { command: "echo hi" });
    assert.ok(blocked?.block);
    assert.match(blocked.reason, /Unable to load permission policy:.*overlapping sandbox Unix socket policy/);
  }

  // 3. /permission-groups set rejects session updates that produce an unrepresentable sandbox policy without mutating state.
  {
    const { command, notifications } = setup({
      defaultGroup: "custom",
      groups: { custom: { sandbox: { unixSockets: "allow" } } },
    });
    assert.equal(notifications.filter(([, level]) => level === "error").length, 0);
    await command("set sandbox.unixSockets blocked.sock deny");
    assert.equal(notifications.at(-1)[1], "warning");
    assert.match(notifications.at(-1)[0], /overlapping sandbox Unix socket policy/);
    await command("get sandbox.unixSockets blocked.sock");
    assert.match(notifications.at(-1)[0], /-> allow/);
  }
});

test("sandboxAccessRequests validates filesystem, unixSockets, and unauthenticatedSocksProxy strictly", () => {
  assert.deepEqual(sandboxAccessRequests({}, { allowNetworkResources: true }), {
    filesystem: [], unixSockets: [], unauthenticatedSocksProxy: [],
  });
  assert.throws(() => sandboxAccessRequests({ sandboxAccess: [] }, { allowNetworkResources: true }), /must be an object/);
  assert.throws(() => sandboxAccessRequests({ sandboxAccess: {} }, { allowNetworkResources: true }), /at least one non-empty resource array/);
  assert.throws(() => sandboxAccessRequests({ sandboxAccess: { unknown: [] } }, { allowNetworkResources: true }), /unknown field/);
  assert.throws(() => sandboxAccessRequests({ sandboxAccess: { filesystem: [] } }, { allowNetworkResources: false }), /one or more requests/);
  assert.throws(() => sandboxAccessRequests({ sandboxAccess: { unixSockets: [{ path: "/tmp/a.sock", reason: "ipc" }] } }, { allowNetworkResources: false, platform: "darwin" }), /only supports filesystem requests on non-shell tools/);
  assert.throws(() => sandboxAccessRequests({ sandboxAccess: { unauthenticatedSocksProxy: [{ endpoint: "127.0.0.1:*", reason: "proxy" }] } }, { allowNetworkResources: false }), /only supports filesystem requests on non-shell tools/);

  // Filesystem: optional trimmed reason, rejects blank reason or glob.
  assert.deepEqual(sandboxAccessRequests({ sandboxAccess: { filesystem: [{ path: "notes.txt", kind: "read", reason: "  inspect  " }] } }, { allowNetworkResources: false }), {
    filesystem: [{ path: "notes.txt", kind: "read", reason: "inspect" }], unixSockets: [], unauthenticatedSocksProxy: [],
  });
  assert.throws(() => sandboxAccessRequests({ sandboxAccess: { filesystem: [{ path: "notes.txt", kind: "read", reason: "   " }] } }, { allowNetworkResources: false }), /reason must be a non-empty string/);

  // Unix sockets: macOS literal vs Linux wildcard vs unsupported platform.
  assert.deepEqual(sandboxAccessRequests({ sandboxAccess: { unixSockets: [{ path: "/tmp/agent.sock", reason: "  ssh  " }] } }, { allowNetworkResources: true, platform: "darwin" }).unixSockets,
    [{ path: "/tmp/agent.sock", reason: "ssh" }]);
  assert.throws(() => sandboxAccessRequests({ sandboxAccess: { unixSockets: [{ path: "*", reason: "any" }] } }, { allowNetworkResources: true, platform: "darwin" }), /macOS requires an exact literal socket path/);
  assert.throws(() => sandboxAccessRequests({ sandboxAccess: { unixSockets: [{ path: "/tmp/agent.sock", reason: "" }] } }, { allowNetworkResources: true, platform: "darwin" }), /require a non-empty reason/);
  assert.throws(() => sandboxAccessRequests({ sandboxAccess: { unixSockets: [{ path: "/tmp/a.sock", reason: "r1" }, { path: "/tmp/a.sock", reason: "r2" }] } }, { allowNetworkResources: true, platform: "darwin" }), /Duplicate/);

  assert.deepEqual(sandboxAccessRequests({ sandboxAccess: { unixSockets: [{ path: "*", reason: "  dbus ipc  " }] } }, { allowNetworkResources: true, platform: "linux" }).unixSockets,
    [{ path: "*", reason: "dbus ipc" }]);
  assert.throws(() => sandboxAccessRequests({ sandboxAccess: { unixSockets: [{ path: "/run/user/1000/bus", reason: "dbus" }] } }, { allowNetworkResources: true, platform: "linux" }), /Linux cannot filter Unix sockets by path/);
  assert.throws(() => sandboxAccessRequests({ sandboxAccess: { unixSockets: [{ path: "*", reason: "a" }] } }, { allowNetworkResources: true, platform: "win32" }), /not supported on this platform/);

  // Unauthenticated SOCKS proxy: placeholder, wildcard, and exact loopback normalization + dedupe.
  assert.deepEqual(sandboxAccessRequests({
    sandboxAccess: {
      unauthenticatedSocksProxy: [
        { endpoint: "${PI_PERMISSION_GROUPS_SANDBOX_SOCKS_ENDPOINT}", reason: "  managed  " },
        { endpoint: "localhost:*", reason: "wildcard" },
        { endpoint: "localhost:1080", reason: "exact" },
      ],
    },
  }, { allowNetworkResources: true }).unauthenticatedSocksProxy, [
    { endpoint: "${PI_PERMISSION_GROUPS_SANDBOX_SOCKS_ENDPOINT}", reason: "managed" },
    { endpoint: "127.0.0.1:*", reason: "wildcard" },
    { endpoint: "127.0.0.1:1080", reason: "exact" },
  ]);
  assert.throws(() => sandboxAccessRequests({ sandboxAccess: { unauthenticatedSocksProxy: [{ endpoint: "127.0.0.1:1080", reason: "a" }, { endpoint: "localhost:1080", reason: "b" }] } }, { allowNetworkResources: true }), /Duplicate/);
  assert.throws(() => sandboxAccessRequests({ sandboxAccess: { unauthenticatedSocksProxy: [{ endpoint: "0.0.0.0:1080", reason: "bad" }] } }, { allowNetworkResources: true }), /endpoint must be/);
  assert.throws(() => sandboxAccessRequests({ sandboxAccess: { unauthenticatedSocksProxy: [{ endpoint: "127.0.0.1:1080", reason: " " }] } }, { allowNetworkResources: true }), /require a non-empty reason/);
});

test("executeShell pre-launch authorization for sandboxAccess.unixSockets enforces deny, reviewer reason, ask once, and session grant", { skip: process.platform !== "darwin" && process.platform !== "linux", timeout: 8000 }, async (t) => {
  const receivedGrants = [];
  const initialize = await permissionWithSandboxedBash((_fsGrants, _platform, options) => {
    receivedGrants.push(options.unixSocketGrants);
    return { exitCode: 0 };
  });
  const sockPath = process.platform === "darwin" ? join(dirs.project, "ipc.sock") : "*";
  const blockedRulePath = join(dirs.project, "blocked.sock");
  const deniedSockPath = process.platform === "darwin" ? blockedRulePath : "*";

  // 1. Hard deny fails closed before executor without prompting.
  {
    const { workspace, executeApproved, dialogs } = setup({
      defaultGroup: "entry",
      groups: {
        entry: {
          tools: { bash: "pass" },
          sandbox: { unixSockets: { [blockedRulePath]: "deny", "": "ask" } },
        },
      },
    }, "rpc", true, { initialize });
    mkdirSync(workspace, { recursive: true });
    await assert.rejects(
      executeApproved("sandbox_bash", { command: "true", sandboxAccess: { unixSockets: [{ path: deniedSockPath, reason: "connect to ipc" }] } }),
      /Sandbox denied Unix socket access.*cannot be approved/,
    );
    assert.equal(dialogs.length, 0);
    assert.equal(receivedGrants.length, 0);
  }

  // 2. Ask once + session grant passes unixSocketGrants to sandboxedBash and displays reason in prompt.
  {
    const { workspace, executeApproved, nextDialog, dialogs } = setup({
      defaultGroup: "entry",
      groups: {
        entry: {
          tools: { bash: "pass" },
          sandbox: { unixSockets: { "": "ask" } },
        },
      },
    }, "rpc", true, { initialize });
    mkdirSync(workspace, { recursive: true });
    const input = { command: "true", sandboxAccess: { unixSockets: [{ path: sockPath, reason: "talk to local daemon" }] } };

    // Allow once
    const firstShown = nextDialog(t.signal);
    const firstRun = executeApproved("sandbox_bash", input);
    const firstDialog = await firstShown;
    assert.match(firstDialog.title, /sandbox unixSocket/);
    assert.match(firstDialog.title, /talk to local daemon/);
    firstDialog.resolve(firstAllow(firstDialog));
    await firstRun;
    assert.deepEqual(receivedGrants.at(-1), [process.platform === "darwin" ? { kind: "literal", path: sockPath } : { kind: "all" }]);

    // Allow in this session -> subsequent call skips prompt while still forwarding grant
    const secondShown = nextDialog(t.signal);
    const secondRun = executeApproved("sandbox_bash", input);
    const secondDialog = await secondShown;
    secondDialog.resolve(exactSession(secondDialog));
    await secondRun;
    assert.equal(dialogs.length, 2);

    await executeApproved("sandbox_bash", input);
    assert.equal(dialogs.length, 2);
    assert.deepEqual(receivedGrants.at(-1), [process.platform === "darwin" ? { kind: "literal", path: sockPath } : { kind: "all" }]);
  }

  // 3. Reviewer chain receives reason on sandbox.unixSockets request.
  {
    const seenRequests = [];
    const { registerReviewer } = await import("../extensions/api.ts");
    const reviewerName = `test-unix-reviewer-${randomUUID().slice(0, 8)}`;
    registerReviewer({
      name: reviewerName,
      isHuman: false,
      review(_cfg, request) {
        seenRequests.push(request);
        return { decision: "allow", reason: "approved by test reviewer" };
      },
    });
    const { workspace, executeApproved } = setup({
      defaultGroup: "entry",
      groups: {
        entry: {
          tool: { bash: "sandbox" },
          reviewerChains: { checkUnix: { [reviewerName]: {} } },
          sandbox: { unixSockets: { "": "checkUnix" } },
        },
      },
    }, "rpc", true, { initialize });
    mkdirSync(workspace, { recursive: true });
    await executeApproved("sandbox_bash", {
      command: "true",
      sandboxAccess: { unixSockets: [{ path: sockPath, reason: "reviewer-visible rationale" }] },
    });
    assert.equal(seenRequests.length, 1);
    assert.equal(seenRequests[0].kind, "sandbox.unixSockets");
    assert.equal(seenRequests[0].socketPath, sockPath);
    assert.equal(seenRequests[0].reason, "reviewer-visible rationale");
  }
});

test("executeShell pre-launch authorization for sandboxAccess.unauthenticatedSocksProxy layers with live runtime checks and fails closed on port-specific deny", { timeout: 8000 }, async (t) => {
  let capturedAuthorize;
  const initialize = await permissionWithSandboxedBash((_fsGrants, _platform, options) => {
    capturedAuthorize = options.authorizeSocksListener;
    return { exitCode: 0 };
  });

  // 1. Pre-approved once grant authorizes dynamic ephemeral port at runtime without re-prompting,
  //    but STILL fails closed if the actual bound port hits a port-specific deny rule!
  {
    const { workspace, executeApproved, nextDialog, dialogs } = setup({
      defaultGroup: "entry",
      groups: {
        entry: {
          allowedEnvironmentVariables: ["PI_PERMISSION_GROUPS_SANDBOX_SOCKS_ENDPOINT"],
          tools: { bash: "pass" },
          sandbox: {
            unauthenticatedSocksProxy: {
              "127.0.0.1:49999": "deny",
              "${PI_PERMISSION_GROUPS_SANDBOX_SOCKS_ENDPOINT}": "ask",
            },
          },
        },
      },
    }, "rpc", true, { initialize });
    mkdirSync(workspace, { recursive: true });
    const input = {
      command: "true",
      sandboxAccess: {
        unauthenticatedSocksProxy: [{ endpoint: "${PI_PERMISSION_GROUPS_SANDBOX_SOCKS_ENDPOINT}", reason: "local tool needs SOCKS" }],
      },
    };
    const shown = nextDialog(t.signal);
    const run = executeApproved("sandbox_bash", input);
    const dialog = await shown;
    assert.match(dialog.title, /sandbox unauthenticatedSocksProxy/);
    assert.match(dialog.title, /local tool needs SOCKS/);
    dialog.resolve(firstAllow(dialog));
    await run;
    assert.equal(dialogs.length, 1);
    assert.equal(typeof capturedAuthorize, "function");

    // Ephemeral port 41234 matches pre-approved once grant without prompting again!
    const recheckAllowed = await capturedAuthorize("127.0.0.1:41234", t.signal);
    assert.equal(typeof recheckAllowed, "function");
    assert.equal(await recheckAllowed(), true);
    assert.equal(dialogs.length, 1);

    // Port 49999 hits port-specific deny rule -> fails closed even with pre-approved grant!
    const recheckDenied = await capturedAuthorize("127.0.0.1:49999", t.signal);
    assert.equal(recheckDenied, undefined);
    assert.equal(dialogs.length, 1);
  }

  // 2. Inactive network enforcement rejects unixSockets / unauthenticatedSocksProxy in sandboxAccess.
  {
    const { call, command } = setup({ defaultGroup: "entry", groups: { entry: { tools: { bash: "pass" } } } });
    await command("set sandbox.network yolo");
    const blocked = await call("sandbox_bash", {
      command: "true",
      sandboxAccess: { unauthenticatedSocksProxy: [{ endpoint: "127.0.0.1:*", reason: "proxy" }] },
    });
    assert.match(blocked.reason, /Sandbox network enforcement is not active/);
  }
});

test("shellSandboxDenialGuidance covers all 3 diagnostic tiers (exact, fuzzy, none) for unixSockets and unauthenticatedSocksProxy with zero Tier-3 noise", () => {
  const cwd = dirs.project;
  mkdirSync(cwd, { recursive: true });
  config("global", withShippedDefaults({
    defaultGroup: "entry",
    groups: {
      entry: {
        allowedEnvironmentVariables: ["PI_PERMISSION_GROUPS_SANDBOX_SOCKS_ENDPOINT"],
        sandbox: {
          unixSockets: { "": "ask", [join(cwd, "denied.sock")]: "deny" },
          unauthenticatedSocksProxy: { "${PI_PERMISSION_GROUPS_SANDBOX_SOCKS_ENDPOINT}": "ask" },
        },
      },
    },
  }));
  const rules = loadPolicy(cwd).defaultSandbox();
  const retryGuidance = "RETRY_GUIDANCE";

  // Tier 1 (Exact): unixSockets kernel-denial + unauthenticatedSocksProxy proxy-denial (excludes hard-denied socket).
  const tier1 = shellSandboxDenialGuidance({
    cwd,
    rules,
    filesystemGrants: [],
    unixSocketGrants: [],
    report: {
      diagnostics: [
        { resource: "unixSockets", path: join(cwd, "ask.sock"), access: "connect", quality: "kernel-denial" },
        { resource: "unixSockets", path: join(cwd, "denied.sock"), access: "connect", quality: "kernel-denial" },
        { resource: "unauthenticatedSocksProxy", endpoint: "127.0.0.1:41234", quality: "proxy-denial", destinationHost: "example.com", destinationPort: 443 },
      ],
      capabilities: { filesystem: "exact", unixSockets: "exact", unauthenticatedSocksProxy: "exact" },
    },
    commandFailed: true,
    enforceFilesystem: true,
    enforceNetwork: true,
    canApprove: true,
    retryGuidance,
    platform: "darwin",
  });
  assert.match(tier1, /Sandbox kernel denied Unix socket connect access/);
  assert.match(tier1, /Known Unix sockets eligible for a sandboxAccess\.unixSockets request:/);
  assert.ok(tier1.includes(JSON.stringify(join(cwd, "ask.sock"))));
  assert.doesNotMatch(tier1.split("Known Unix sockets eligible")[1], /denied\.sock/);
  assert.match(tier1, /Sandbox refused an unauthenticated SOCKS proxy connection on "127\.0\.0\.1:41234" \(destination example\.com:443\)/);
  assert.match(tier1, /\$\{PI_PERMISSION_GROUPS_SANDBOX_SOCKS_ENDPOINT\}/);

  // Tier 2 (Fuzzy): Linux fuzzy unix socket + fuzzy SOCKS refusal.
  const tier2 = shellSandboxDenialGuidance({
    cwd,
    rules,
    filesystemGrants: [],
    unixSocketGrants: [],
    report: {
      diagnostics: [
        { resource: "unixSockets", quality: "possible-blocked-unix-socket" },
        { resource: "unauthenticatedSocksProxy", quality: "possible-blocked-unauthenticated-socks" },
      ],
      capabilities: { filesystem: "fuzzy", unixSockets: "fuzzy", unauthenticatedSocksProxy: "fuzzy" },
    },
    commandFailed: true,
    enforceFilesystem: true,
    enforceNetwork: true,
    canApprove: true,
    retryGuidance,
    platform: "linux",
  });
  assert.match(tier2, /Sandbox blocked a Unix domain socket attempt/);
  assert.match(tier2, /Policy denies Unix socket access/); // because denied.sock is a narrower deny!
  assert.match(tier2, /Sandbox refused an unauthenticated SOCKS proxy connection \(exact endpoint unavailable/);

  // Tier 3 (None): backend provides no diagnostics -> emits speculative recovery hints on command failure.
  const tier3 = shellSandboxDenialGuidance({
    cwd,
    rules,
    filesystemGrants: [],
    unixSocketGrants: [],
    report: {
      diagnostics: [],
      capabilities: { filesystem: "none", unixSockets: "none", unauthenticatedSocksProxy: "none" },
    },
    commandFailed: true,
    enforceFilesystem: true,
    enforceNetwork: true,
    canApprove: true,
    retryGuidance,
    platform: "darwin",
  });
  assert.match(tier3, /This backend does not provide Unix socket diagnostics/);
  assert.match(tier3, /This backend does not provide unauthenticated SOCKS diagnostics/);

  // Zero Tier-3 spam when capabilities !== "none" and no denial occurred!
  const clean = shellSandboxDenialGuidance({
    cwd,
    rules,
    filesystemGrants: [],
    unixSocketGrants: [],
    report: {
      diagnostics: [],
      capabilities: { filesystem: "exact", unixSockets: "exact", unauthenticatedSocksProxy: "exact" },
    },
    commandFailed: true,
    enforceFilesystem: true,
    enforceNetwork: true,
    canApprove: true,
    retryGuidance,
    platform: "darwin",
  });
  assert.equal(clean, undefined);

  // Tier-3 suppresses Linux unixSockets "*" recommendation when a narrower deny exists (blockedByDeny).
  const tier3LinuxBlocked = shellSandboxDenialGuidance({
    cwd,
    rules,
    filesystemGrants: [],
    unixSocketGrants: [],
    report: {
      diagnostics: [],
      capabilities: { filesystem: "none", unixSockets: "none", unauthenticatedSocksProxy: "none" },
    },
    commandFailed: true,
    enforceFilesystem: true,
    enforceNetwork: true,
    canApprove: true,
    retryGuidance,
    platform: "linux",
  });
  assert.doesNotMatch(tier3LinuxBlocked, /This backend does not provide Unix socket diagnostics/);
  assert.match(tier3LinuxBlocked, /This backend does not provide unauthenticated SOCKS diagnostics/);

  // Tier-3 suppresses both unixSockets and unauthenticatedSocksProxy when hard-denied by policy.
  config("global", withShippedDefaults({
    defaultGroup: "entry",
    groups: {
      entry: {
        sandbox: {
          unixSockets: "deny",
          unauthenticatedSocksProxy: "deny",
        },
      },
    },
  }));
  const deniedRules = loadPolicy(cwd).defaultSandbox();
  for (const plat of ["darwin", "linux"]) {
    const tier3Denied = shellSandboxDenialGuidance({
      cwd,
      rules: deniedRules,
      filesystemGrants: [],
      unixSocketGrants: [],
      report: {
        diagnostics: [],
        capabilities: { filesystem: "none", unixSockets: "none", unauthenticatedSocksProxy: "none" },
      },
      commandFailed: true,
      enforceFilesystem: true,
      enforceNetwork: true,
      canApprove: true,
      retryGuidance,
      platform: plat,
    });
    assert.equal(tier3Denied, undefined);
  }
});

test("unixSocketWildcardDecision detects denied subtrees masked by exact root ask and macOS sandboxAccess denies symlink aliases inside denied subtrees", { timeout: 8000 }, async () => {
  const cwd = dirs.project;
  mkdirSync(cwd, { recursive: true });
  const restricted = join(cwd, "restricted");
  const outside = join(cwd, "outside");
  mkdirSync(restricted, { recursive: true });
  mkdirSync(outside, { recursive: true });
  const realTarget = join(outside, "real.sock");
  writeFileSync(realTarget, "");
  const aliasPath = join(restricted, "alias.sock");
  symlinkSync(realTarget, aliasPath);

  // 1. Subtree deny with exact root ask must still set blockedByDeny = true for Linux wildcard fail-closed.
  config("global", withShippedDefaults({
    defaultGroup: "entry",
    groups: {
      entry: {
        sandbox: {
          unixSockets: {
            "": "ask",
            [`${restricted}/**`]: "deny",
            [restricted]: "ask",
          },
        },
      },
    },
  }));
  const wildcard = loadPolicy(cwd).defaultSandbox().unixSocketWildcardDecision();
  assert.equal(wildcard.action, "ask");
  assert.equal(wildcard.blockedByDeny, true);
  assert.equal(wildcard.hasApprovableRule, true);

  // 2. On macOS, requesting a symlink inside a denied subtree pointing to an ask-eligible socket outside it must be denied.
  if (process.platform === "darwin") {
    const received = [];
    const initialize = await permissionWithSandboxedBash((_fsGrants, _platform, options) => {
      received.push(options.unixSocketGrants);
      return { exitCode: 0 };
    });
    const { executeApproved, dialogs } = setup({
      defaultGroup: "entry",
      groups: {
        entry: {
          tool: { bash: "sandbox" },
          sandbox: {
            unixSockets: {
              "": "ask",
              [`${restricted}/**`]: "deny",
            },
          },
        },
      },
    }, "rpc", true, { initialize });
    await assert.rejects(
      executeApproved("sandbox_bash", {
        command: "true",
        sandboxAccess: { unixSockets: [{ path: aliasPath, reason: "connect via symlink" }] },
      }),
      /Sandbox denied Unix socket access.*cannot be approved/,
    );
    assert.equal(dialogs.length, 0);
    assert.equal(received.length, 0);
  }
});

test("untrusted project cannot bypass global denied directory via built-in allowRead symlink", (t) => {
  mkdirSync(dirs.project, { recursive: true });
  const home = join(dirname(dirs.project), "home");
  const secretsDir = join(home, "secrets");
  mkdirSync(secretsDir, { recursive: true });
  const secretToken = join(secretsDir, "token");
  writeFileSync(secretToken, "SECRET");
  const gitconfig = join(home, ".gitconfig");
  symlinkSync(secretToken, gitconfig);

  const priorHome = process.env.HOME;
  process.env.HOME = home;
  t.after(() => {
    if (priorHome === undefined) delete process.env.HOME;
    else process.env.HOME = priorHome;
  });

  config("global", {
    defaultGroup: "globalEntry",
    groups: {
      globalEntry: {
        tool: { bash: "sandbox" },
        sandbox: {
          filesystem: {
            "": "default.sandbox",
            "~/secrets": "deny",
          },
          network: "default.sandbox",
          unixSockets: "default.sandbox",
          unauthenticatedSocksProxy: "default.sandbox",
        },
      },
    },
  });
  config("project", {
    defaultGroup: "projectEntry",
    groups: {
      projectEntry: {
        tool: { bash: "sandbox" },
        sandbox: {
          filesystem: {
            "": "default.sandbox",
          },
          network: "default.sandbox",
          unixSockets: "default.sandbox",
          unauthenticatedSocksProxy: "default.sandbox",
        },
      },
    },
  });

  const inspection = inspectProjectPolicyLoosening(dirs.project, true);
  assert.equal(inspection.status, "prompt_required");

  const globalRules = loadPolicy(dirs.project, false).sandbox("bash", {});
  assert.equal(globalRules.path([secretToken], true, "read"), "deny");

  const clampedRules = loadPolicy(dirs.project, true).sandbox("bash", {});
  assert.equal(clampedRules.path([secretToken], true, "read"), "deny");
  assert.notEqual(clampedRules.path([gitconfig, secretToken], true, "read"), "allow");

  // Named-group delegated global denial (~/secrets -> locked.sandbox -> "": "deny") must also hold under untrusted clamping.
  config("global", {
    defaultGroup: "globalEntry",
    groups: {
      globalEntry: {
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
          filesystem: {
            "": "deny",
          },
        },
      },
    },
  });

  const delegatedGlobalRules = loadPolicy(dirs.project, false).sandbox("bash", {});
  assert.equal(delegatedGlobalRules.path([secretToken], true, "read"), "deny");
  assert.notEqual(delegatedGlobalRules.path([gitconfig, secretToken], true, "read"), "allow");

  const delegatedClampedRules = loadPolicy(dirs.project, true).sandbox("bash", {});
  assert.equal(delegatedClampedRules.path([secretToken], true, "read"), "deny");
  assert.notEqual(delegatedClampedRules.path([gitconfig, secretToken], true, "read"), "allow");
});

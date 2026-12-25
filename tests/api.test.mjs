import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, beforeEach, test } from "node:test";
import {
  _setEnforcementRefresher,
  BUILTIN_GROUPS,
  BUILTIN_POLICY_TYPES,
  BUILTIN_REVIEWERS,
  getActivePolicy,
  getEnforcement,
  getLiveEnforcement,
  isTypeEnforced,
  listGroups,
  listReviewers,
  listTypes,
  registerGroup,
  registerGroups,
  registerReviewer,
  registerReviewers,
  registerType,
  registerTypes,
  review,
} from "../extensions/api.ts";
import permission from "../extensions/permission.ts";
import { requestScopedApproval, serveApprovals } from "../extensions/approval-relay.ts";
import { emptySessionRules, getProjectConfigHashes, loadPolicy, PolicyConfigurationError, removeTrustedProjectHashes, saveTrustedProjectHashes, updateSessionRules } from "../extensions/policy.ts";
import { isApprovalScope, selectionKey } from "../extensions/session-state.ts";

// Ensure unit tests never connect to a live parent session relay when run inside a subagent.
delete process.env.PI_SUBAGENT_CHILD;
delete process.env.PI_SUBAGENT_PARENT_SESSION;

const agentDirKey = "PI_CODING_AGENT_DIR";
const originalAgentDir = process.env[agentDirKey];
let dirs;

function clearRegistry() {
  const sym = Symbol.for("@brglng/pi-permission-groups:registry");
  const registry = globalThis[sym];
  if (registry) {
    registry.types.clear();
    registry.groups.clear();
    registry.reviewers?.clear();
    registry.slashCommands?.clear();
    registry.activePolicy = undefined;
    registry.activeEnforcement = undefined;
    registry.reviewRunner = undefined;
  }
}

beforeEach((t) => {
  clearRegistry();
  for (const key of ["PI_NVIM_SCOPE_FILE", "PI_NVIM_PICKER_FILE", agentDirKey, "PI_SUBAGENT_CHILD", "PI_SUBAGENT_PARENT_SESSION"]) {
    const previous = process.env[key];
    delete process.env[key];
    t.after(() => {
      if (previous === undefined) delete process.env[key];
      else process.env[key] = previous;
    });
  }
  const resolvedTmp = realpathSync(tmpdir());
  const tempBase = resolvedTmp === "/tmp" || resolvedTmp.startsWith("/tmp/") || resolvedTmp === "/private/tmp" || resolvedTmp.startsWith("/private/tmp/")
    ? homedir() : tmpdir();
  const root = realpathSync(mkdtempSync(join(tempBase, ".pi-permission-groups-api-")));
  dirs = { agent: join(root, "agent"), project: join(root, "project") };
  mkdirSync(dirs.project, { recursive: true });
  process.env[agentDirKey] = dirs.agent;
  t.after(() => {
    clearRegistry();
    rmSync(root, { recursive: true, force: true });
  });
});

afterEach(() => {
  if (originalAgentDir === undefined) delete process.env[agentDirKey];
  else process.env[agentDirKey] = originalAgentDir;
});

function config(scope, value) {
  const root = scope === "global" ? dirs.agent : join(dirs.project, ".pi");
  const path = join(root, "config", "permission-groups.json");
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, typeof value === "string" ? value : JSON.stringify(value));
}

function createPrefixType(name, defaultTarget) {
  return {
    name,
    ...(defaultTarget !== undefined ? { defaultTarget } : {}),
    terminalActions: ["allow", "deny", "ask"],
    validateRules(rules, ctx) {
      if (typeof rules !== "object" || rules === null || Array.isArray(rules)) {
        throw new Error(`${ctx.location}: expected an object`);
      }
      const entries = [];
      const references = [];
      for (const [prefix, target] of Object.entries(rules)) {
        if (typeof target !== "string" || !target.trim()) {
          throw new Error(`${ctx.location}.${prefix}: expected a target string`);
        }
        entries.push([prefix, target]);
        if (!ctx.isTerminalAction(target)) references.push(target);
      }
      return { compiled: entries, references };
    },
    evaluate(compiled, input) {
      const subject = typeof input === "string" ? input : "";
      const candidates = [];
      for (const [prefix, target] of compiled) {
        if (prefix === "") {
          candidates.push({ target, specificity: [2], metadata: { matchedPrefix: "" } });
        } else if (subject === prefix) {
          candidates.push({ target, specificity: [0], metadata: { matchedPrefix: prefix } });
        } else if (subject.startsWith(prefix)) {
          candidates.push({ target, specificity: [1, -prefix.length], metadata: { matchedPrefix: prefix } });
        }
      }
      return candidates;
    },
  };
}

test("group names and policy type names occupy separate namespaces", () => {
  config("global", {
    defaultGroup: "tool",
    groups: {
      tool: {
        tool: { read: "sandbox.sandbox", bash: "allow" },
        userShell: "sandbox.sandbox",
      },
      sandbox: {
        sandbox: { network: "deny", filesystem: { "./**": "allow" } },
      },
    },
  });
  const policy = loadPolicy(dirs.project, false);
  assert.equal(policy.defaultGroup, "tool");
  assert.equal(policy("read", { path: "a.txt" }), "sandbox.sandbox");
  assert.equal(policy("bash", { command: "echo hi" }), "allow");
  assert.equal(policy.userShell(), "sandbox.sandbox");
  assert.equal(policy.sandboxTarget("sandbox.sandbox").domain("example.com"), "deny");

  registerType(createPrefixType("mcp", "mcp.mcp"));
  registerGroup("mcp", { mcp: { "github:": "allow", "": "ask" } });
  const reloaded = loadPolicy(dirs.project, false);
  assert.equal(reloaded.evaluate("mcp", "github:list")?.target, "allow");
  assert.equal(reloaded.evaluate("mcp", "other:list")?.target, "ask");
});

test("group and type names reject dots and retired schema keys are rejected", () => {
  assert.throws(() => registerType(createPrefixType("bad.type")), /must not contain "\."/);
  assert.throws(() => registerGroup("bad.group", { tool: {} }), /must not contain "\."/);
  assert.throws(() => registerType(createPrefixType("allowedEnvironmentVariables")), /reserved key/);
  assert.throws(() => registerType(createPrefixType("filesystem")), /reserved key/);
  assert.throws(() => registerType(createPrefixType("network")), /reserved key/);

  config("global", { defaultGroups: { tool: "default.tool" }, groups: {} });
  assert.throws(() => loadPolicy(dirs.project, false), /unknown key "defaultGroups"/);

  config("global", {
    defaultGroup: "bad.name",
    groups: { "bad.name": { tool: {} } },
  });
  assert.throws(() => loadPolicy(dirs.project, false), /must not contain "\."/);
});

test("immutability prevents redefining or extending built-in, 3rd-party, or global groups and types", () => {
  assert.equal(BUILTIN_POLICY_TYPES.has("tool"), true);
  assert.equal(BUILTIN_POLICY_TYPES.has("userShell"), true);
  assert.equal(BUILTIN_POLICY_TYPES.has("sandbox"), true);
  assert.equal(BUILTIN_GROUPS.has("default"), true);

  assert.throws(() => registerType(createPrefixType("tool")), /cannot redefine policy type "tool"/);
  assert.throws(() => registerType(createPrefixType("userShell")), /cannot redefine policy type "userShell"/);
  assert.throws(() => registerType(createPrefixType("sandbox")), /cannot redefine policy type "sandbox"/);
  assert.throws(() => registerGroup("default", { tool: {} }), /cannot redefine group "default"/);

  registerType(createPrefixType("ext", "extgrp.ext"));
  assert.throws(() => registerType(createPrefixType("ext")), /cannot redefine policy type "ext"/);
  registerGroup("extgrp", { ext: { "": "allow" } });
  assert.throws(() => registerGroup("extgrp", { ext: { "": "deny" } }), /cannot redefine group "extgrp"/);

  config("global", { groups: { default: { tool: {} } } });
  assert.throws(() => loadPolicy(dirs.project, false), /cannot redefine group "default"/);

  config("global", { groups: { extgrp: { tool: {} } } });
  assert.throws(() => loadPolicy(dirs.project, false), /cannot redefine group "extgrp"/);

  config("global", {
    defaultGroup: "corp",
    groups: { corp: { tool: { read: "default.sandbox" } } },
  });
  config("project", {
    groups: { corp: { sandbox: "default.sandbox" } },
  });
  assert.throws(() => loadPolicy(dirs.project, true), /cannot redefine group "corp"/);
});

test("an extension can register multiple groups individually or atomically via registerGroups", () => {
  registerTypes([createPrefixType("t1"), createPrefixType("t2")]);
  registerGroup("myext", { t1: { "": "allow" }, t2: { "": "deny" } });
  registerGroup("myext2", { t1: { "": "ask" } });
  assert.equal(listGroups().has("myext"), true);
  assert.equal(listGroups().has("myext2"), true);

  registerGroups({
    g1: { t1: { "": "allow" } },
    g2: { t1: { "": "deny" }, t2: { "": "ask" } },
  });
  assert.equal(listGroups().has("g1"), true);
  assert.equal(listGroups().has("g2"), true);

  // registerGroups is atomic: if any entry fails validation, none are committed.
  assert.throws(
    () => registerGroups({ g3: { t1: { "": "allow" } }, g1: { t1: { "": "ask" } } }),
    /cannot redefine group "g1"/,
  );
  assert.equal(listGroups().has("g3"), false);

  assert.throws(() => registerGroups(null), /expected an object/);
  assert.throws(() => registerGroups([]), /expected an object/);
});

test("built-in policies reject routes to unsupported target types while custom types validate their own routes", () => {
  // Direct sandbox -> tool / userShell
  config("global", { groups: { bad: { sandbox: { network: "default.tool" } } } });
  assert.throws(() => loadPolicy(dirs.project, false), /sandbox cannot route to tool/);
  config("global", { groups: { bad: { sandbox: { network: "default.userShell" } } } });
  assert.throws(() => loadPolicy(dirs.project, false), /sandbox cannot route to userShell/);

  // Direct userShell -> tool
  config("global", { groups: { bad: { userShell: "default.tool" } } });
  assert.throws(() => loadPolicy(dirs.project, false), /userShell cannot route to tool/);

  // Indirect sandbox -> custom -> tool / userShell is still a configuration error
  registerType(createPrefixType("bridge"));
  config("global", {
    groups: {
      hopToTool: { bridge: { "": "default.tool" } },
      badSb: { sandbox: { network: "hopToTool.bridge" } },
    },
  });
  assert.throws(() => loadPolicy(dirs.project, false), /sandbox cannot route to tool/);

  config("global", {
    groups: {
      hopToShell: { bridge: { "": "default.userShell" } },
      badSb2: { sandbox: { network: "hopToShell.bridge" } },
    },
  });
  assert.throws(() => loadPolicy(dirs.project, false), /sandbox cannot route to userShell/);

  // Built-in userShell cannot route to tool (directly or indirectly via custom types), and tool cannot route to custom types
  config("global", {
    groups: {
      hopToTool: { bridge: { "": "default.tool" } },
      badShell: { userShell: "hopToTool.bridge" },
    },
  });
  assert.throws(() => loadPolicy(dirs.project, false), /userShell cannot route to tool/);

  config("global", {
    groups: {
      hopToSandbox: { bridge: { "": "default.sandbox" } },
      badTool: { tool: { read: "hopToSandbox.bridge" } },
    },
  });
  assert.throws(() => loadPolicy(dirs.project, false), /tool rule cannot target bridge/);

  // Sandbox network and unauthenticatedSocksProxy CAN route to custom types (including multi-hop chains and custom SOCKS fallback)
  const makeValueFilterType = (name) => ({
    name,
    validateRules(rules, ctx) {
      const entries = Object.entries(rules);
      const refs = [];
      for (const [, rawTarget] of entries) {
        const dest = ctx.resolveTarget(rawTarget);
        if (!ctx.isTerminalAction(dest)) refs.push(dest);
      }
      return { compiled: entries.map(([k, v]) => [k, ctx.resolveTarget(v)]), references: refs };
    },
    evaluate(compiled, input) {
      const value = typeof input === "object" && input !== null ? String(input.value ?? "") : String(input ?? "");
      return compiled
        .filter(([prefix]) => prefix === "" || value.startsWith(prefix))
        .map(([prefix, target]) => ({ target, specificity: prefix === "" ? [2] : [1, -prefix.length] }));
    },
  });
  registerTypes([makeValueFilterType("netFilter"), makeValueFilterType("hopFilter")]);
  // OS-compiled sandbox resources (filesystem, unixSockets) reject custom routes so OS confinement cannot lose custom rules.
  config("global", {
    defaultGroup: "badFsCustom",
    groups: { badFsCustom: { hopFilter: { "": "allow" }, sandbox: { filesystem: "hopFilter" } } },
  });
  assert.throws(() => loadPolicy(dirs.project, false), /sandbox\.filesystem cannot route to custom policy type "hopFilter"/);
  config("global", {
    defaultGroup: "badSockCustom",
    groups: { badSockCustom: { hopFilter: { "": "allow" }, sandbox: { unixSockets: "hopFilter" } } },
  });
  assert.throws(() => loadPolicy(dirs.project, false), /sandbox\.unixSockets cannot route to custom policy type "hopFilter"/);

  config("global", {
    defaultGroup: "sbCustom",
    groups: {
      fallbackSb: {
        sandbox: {
          network: { "chained.example": "allow", "": "deny" },
          unauthenticatedSocksProxy: { "127.0.0.1:4100": "allow" },
        },
      },
      sbCustom: {
        hopFilter: { "": "sbCustom.netFilter" },
        netFilter: { "ok.": "allow", "bad.": "deny", "chained.": "fallbackSb.sandbox", "127.0.0.1:4100": "fallbackSb.sandbox", "": "fallbackSb.sandbox" },
        sandbox: {
          network: "hopFilter",
          unauthenticatedSocksProxy: "hopFilter",
        },
      },
    },
  });
  const sbPolicy = loadPolicy(dirs.project, false);
  const sb = sbPolicy.defaultSandbox();
  assert.equal(sb.domain("ok.example"), "allow");
  assert.equal(sb.domain("bad.example"), "deny");
  assert.equal(sb.domain("chained.example"), "allow");
  assert.equal(sb.domain("other.example"), "deny");
  // Custom SOCKS fallback produces an endpoint evaluator and chains through custom -> sandbox.
  const decideSocks = sb.unauthenticatedSocksEndpointDecision();
  assert.equal(typeof decideSocks, "function");
  assert.equal(decideSocks("127.0.0.1:4100").action, "allow");

  // Custom extension type itself may route to tool/userShell/sandbox (extension validates its own routes)
  config("global", {
    defaultGroup: "ok",
    groups: {
      ok: { bridge: { "a:": "default.tool", "b:": "default.userShell", "c:": "default.sandbox" } },
    },
  });
  const policy = loadPolicy(dirs.project, false);
  assert.equal(policy.evaluate("bridge", "a:1")?.target, "default.tool");
  assert.equal(policy.evaluate("bridge", "b:1")?.target, "default.userShell");
  assert.equal(policy.evaluate("bridge", "c:1")?.target, "default.sandbox");
});

test("cross-type routing: same-type specificity beats less-specific cross-type route and first reached cross-type wins", () => {
  config("global", {
    defaultGroup: "entry",
    groups: {
      entry: {
        tool: {
          read: "sb1.sandbox",
          "**": "corp.tool",
        },
        sandbox: "sb2.sandbox",
      },
      corp: {
        tool: {
          read: { "secret/**": "deny", "docs/**": "sb2.sandbox" },
        },
      },
      sb1: { sandbox: { network: "deny", filesystem: { "./**": "allow" } } },
      sb2: { sandbox: { network: "allow", filesystem: { "./**": "allow" } } },
    },
  });
  const policy = loadPolicy(dirs.project, false);
  assert.equal(policy("read", { path: "secret/a.txt" }), "deny");
  assert.equal(policy("read", { path: "docs/guide.md" }), "sb2.sandbox");
  assert.equal(policy.sandbox("read", { path: "docs/guide.md" }).domain("example.com"), "allow");
  assert.equal(policy("read", { path: "src/app.ts" }), "sb1.sandbox");
  assert.equal(policy.sandbox("read", { path: "src/app.ts" }).domain("example.com"), "deny");
});

test("equal-specificity competing cross-type routes preserve first reached target regardless of layer priority", () => {
  config("global", {
    defaultGroup: "globalp",
    groups: {
      globalp: { tool: { read: "sbGlobal.sandbox" } },
      sbGlobal: { sandbox: { network: "allow" } },
    },
  });
  config("project", {
    defaultGroup: "projp",
    groups: {
      projp: { tool: { "r*": "globalp.tool", "*d": "projOther.tool" } },
      projOther: { tool: { read: "sbProj.sandbox" } },
      sbProj: { sandbox: { network: "deny" } },
    },
  });
  const policy = loadPolicy(dirs.project, true);
  assert.equal(policy("read", { path: "file.txt" }), "sbGlobal.sandbox");
  assert.equal(policy.sandbox("read", { path: "file.txt" }).domain("example.com"), "allow");
});

test("session tool rules do not shadow __session__ group and fail closed on non-sandbox or unknown targets", () => {
  config("global", {
    defaultGroup: "__session__",
    groups: {
      __session__: {
        tool: { read: "default.sandbox" },
        sandbox: { network: "deny", filesystem: { "./**": "allow" } },
      },
    },
  });
  const policy = loadPolicy(dirs.project, false);
  assert.equal(policy("read", { path: "a.txt" }), "default.sandbox");

  const badSession = {
    ...emptySessionRules(dirs.project),
    tools: [
      ["read", "missing.sandbox"],
      ["bash", "__session__.tool"],
      ["grep", "__session__.sandbox"],
    ],
  };
  assert.equal(policy("read", { path: "a.txt" }, badSession), "deny");
  assert.equal(policy("bash", { command: "echo hi" }, badSession), "deny");
  assert.equal(policy("grep", { path: "." }, badSession), "__session__.sandbox");

  const updated = updateSessionRules(emptySessionRules(dirs.project), ["tool", "__session__.sandbox", "read"], {
    sandboxTargets: policy.sandboxTargets(),
  });
  assert.equal(policy("read", { path: "a.txt" }, updated), "__session__.sandbox");
});

test("policy.evaluate and policy.evaluateTarget support built-in and custom types plus options.session", () => {
  registerTypes([
    createPrefixType("http", "ext.http"),
    createPrefixType("audit", "ext.audit"),
  ]);
  registerGroup("ext", {
    http: { "https://safe.example/": "allow", "https://audit.example/": "ext.audit", "": "deny" },
    audit: { "": "ask" },
  });
  config("global", {
    defaultGroup: "custom",
    groups: {
      custom: {
        tool: { read: "custom.sandbox", bash: "allow" },
        userShell: "custom.sandbox",
        sandbox: { network: { "example.com": "allow", "": "deny" }, filesystem: { "./**": "allow" } },
        http: { "https://project.example/": "allow", "": "ext.http" },
      },
    },
  });
  const policy = loadPolicy(dirs.project, false);

  assert.equal(policy.evaluate("tool", { tool: "read", input: { path: "a.txt" } })?.target, "custom.sandbox");
  const session = updateSessionRules(emptySessionRules(dirs.project), ["tool", "deny", "read"]);
  assert.equal(policy.evaluate("tool", { tool: "read", input: { path: "a.txt" } }, { session })?.target, "deny");
  assert.equal(policy.evaluate("userShell", {})?.target, "custom.sandbox");
  assert.equal(policy.evaluate("sandbox", { resource: "network", value: "example.com" })?.target, "allow");
  assert.equal(policy.evaluate("sandbox", { resource: "network", value: "other.com" })?.target, "deny");
  const netSession = updateSessionRules(emptySessionRules(dirs.project), ["sandbox", "network", "allow", "other.com"]);
  assert.equal(policy.evaluate("sandbox", { resource: "network", value: "other.com" }, { session: netSession })?.target, "allow");

  assert.equal(policy.evaluate("http", "https://project.example/api")?.target, "allow");
  assert.equal(policy.evaluate("http", "https://safe.example/x")?.target, "allow");
  const cross = policy.evaluate("http", "https://audit.example/x");
  assert.equal(cross?.target, "ext.audit");
  assert.equal(cross?.isTerminal, false);
  assert.equal(cross?.targetType, "audit");
  assert.equal(policy.evaluateTarget("ext.audit", "anything")?.target, "ask");
  assert.equal(policy.evaluate("audit", "anything")?.target, "ask");
});

test("custom evaluator rejects runtime cycles and undeclared non-terminal targets", () => {
  let dynamicTargets = [];
  registerType({
    name: "cyclic",
    defaultTarget: "cyc.cyclic",
    terminalActions: ["allow", "deny"],
    validateRules(rules) {
      return { compiled: rules, references: Array.isArray(rules?.refs) ? rules.refs : [] };
    },
    evaluate() {
      return dynamicTargets;
    },
  });
  registerGroup("cyc", { cyclic: { refs: [] } });
  const policy = loadPolicy(dirs.project, false);
  dynamicTargets = [{ target: "cyc.cyclic", specificity: [0] }];
  assert.throws(() => policy.evaluate("cyclic", "x"), PolicyConfigurationError);
});

test("pi.events registration handles early and late ready listeners, multi-group registration, and late reloads", () => {
  const eventListeners = new Map();
  const events = {
    on(name, fn) {
      if (!eventListeners.has(name)) eventListeners.set(name, []);
      eventListeners.get(name).push(fn);
    },
    emit(name, payload) {
      for (const fn of eventListeners.get(name) ?? []) fn(payload);
    },
  };

  let earlyCount = 0;
  let lateCount = 0;
  events.on("pi-permission-groups:ready", (api) => {
    earlyCount++;
    assert.equal(api.getActivePolicy(), undefined);
    assert.equal(api.getEnforcement().sandbox, true);
    api.registerType(createPrefixType("early", "earlygrp.early"));
    api.registerGroup("earlygrp", { early: { "": "allow" } });
  });

  const hooks = new Map();
  permission({
    events,
    on(name, fn) {
      if (!hooks.has(name)) hooks.set(name, []);
      hooks.get(name).push(fn);
    },
    registerCommand() {},
    registerToolRenderer() {},
    registerTool() {},
    getAllTools: () => [],
    getActiveTools: () => [],
    setActiveTools() {},
  });

  events.on("pi-permission-groups:ready", (api) => {
    lateCount++;
    api.registerType(createPrefixType("late", "lategrp.late"));
    api.registerGroups({
      lategrp: { late: { "": "deny" } },
      lategrp2: { late: { "": "allow" } },
    });
  });

  assert.equal(earlyCount, 0);
  assert.equal(lateCount, 0);

  const ctx = { cwd: dirs.project, hasUI: false, ui: { notify() {} }, isProjectTrusted: () => false };
  for (const fn of hooks.get("session_start") ?? []) fn({ reason: "startup" }, ctx);
  assert.equal(earlyCount, 1);
  assert.equal(lateCount, 1);
  assert.equal(getActivePolicy()?.evaluate("early", "x")?.target, "allow");
  assert.equal(getActivePolicy()?.evaluate("late", "x")?.target, "deny");
  assert.equal(getActivePolicy()?.evaluateTarget("lategrp2.late", "x")?.target, "allow");

  for (const fn of hooks.get("session_start") ?? []) fn({ reason: "reload" }, ctx);
  assert.equal(earlyCount, 1);
  assert.equal(lateCount, 1);

  events.emit("pi-permission-groups:register", {
    types: [createPrefixType("afterStart", "aftergrp.afterStart")],
    groups: {
      aftergrp: { afterStart: { "ok:": "allow", "": "ask" } },
      aftergrp2: { afterStart: { "": "deny" } },
    },
  });
  // Verify the live reloaded policy directly via getActivePolicy() without calling loadPolicy().
  assert.equal(getActivePolicy()?.evaluate("afterStart", "ok:1")?.target, "allow");
  assert.equal(getActivePolicy()?.evaluateTarget("aftergrp2.afterStart", "x")?.target, "deny");

  assert.throws(
    () => events.emit("pi-permission-groups:register", { types: [createPrefixType("early")] }),
    /cannot redefine policy type/,
  );
  // Malformed event fields are rejected rather than silently discarded.
  assert.throws(
    () => events.emit("pi-permission-groups:register", { types: "not-an-array" }),
    /expected types to be an array/,
  );
  assert.throws(
    () => events.emit("pi-permission-groups:register", { groups: [] }),
    /expected groups to be an object/,
  );
  assert.throws(
    () => events.emit("pi-permission-groups:register", {
      groups: { dateGrp: new Date() },
    }),
    /groups\.dateGrp: expected an object/,
  );
  assert.equal(listGroups().has("dateGrp"), false);
  assert.throws(
    () => events.emit("pi-permission-groups:register", {
      types: [createPrefixType("badLate")],
      groups: {
        badLateGrp1: { badLate: { "": "allow" } },
        badLateGrp2: { badLate: { "": "missing.target" } },
      },
    }),
    /unknown policy target "missing\.target"/,
  );
  // Failed late registration rolls back all types and groups and preserves the live policy.
  assert.equal(listTypes().has("badLate"), false);
  assert.equal(listGroups().has("badLateGrp1"), false);
  assert.equal(listGroups().has("badLateGrp2"), false);
  assert.equal(getActivePolicy()?.evaluate("afterStart", "ok:1")?.target, "allow");

  assert.throws(
    () => events.emit("pi-permission-groups:register", {
      types: [createPrefixType("atomicType")],
      groups: { earlygrp: { early: {} } },
    }),
    /cannot redefine group/,
  );
  // Failed event registration must not leave partial types behind; retrying succeeds.
  assert.equal(listTypes().has("atomicType"), false);
  events.emit("pi-permission-groups:register", {
    types: [createPrefixType("atomicType", "atomicgrp.atomicType")],
    groups: { atomicgrp: { atomicType: { "": "allow" } } },
  });
  assert.equal(getActivePolicy()?.evaluate("atomicType", "x")?.target, "allow");
});

test("registered group definitions are deep-cloned and snapshots cannot mutate the registry", () => {
  registerType(createPrefixType("snap", "snapgrp.snap"));
  const rulesInput = { "allow:": "allow", "": "deny" };
  const envInput = ["MY_VAR"];
  registerGroup("snapgrp", {
    allowedEnvironmentVariables: envInput,
    snap: rulesInput,
  });

  rulesInput["allow:"] = "deny";
  rulesInput["injected:"] = "allow";
  envInput.push("EVIL_VAR");

  const snapGroups = listGroups();
  const stored = snapGroups.get("snapgrp");
  assert.deepEqual(stored.snap, { "allow:": "allow", "": "deny" });
  assert.deepEqual(stored.allowedEnvironmentVariables, ["MY_VAR"]);
  assert.equal(Object.isFrozen(stored), true);
  assert.equal(Object.isFrozen(stored.allowedEnvironmentVariables), true);

  snapGroups.clear();
  stored.snap["allow:"] = "deny";
  assert.equal(listGroups().has("snapgrp"), true);
  assert.deepEqual(listGroups().get("snapgrp").snap, { "allow:": "allow", "": "deny" });

  const snapTypes = listTypes();
  const storedType = snapTypes.get("snap");
  assert.equal(Object.isFrozen(storedType), true);
  assert.equal(Object.isFrozen(storedType.terminalActions), true);
  snapTypes.clear();
  assert.equal(listTypes().has("snap"), true);

  const policy = loadPolicy(dirs.project, false);
  assert.equal(policy.evaluate("snap", "allow:1")?.target, "allow");
  assert.equal(policy.evaluate("snap", "injected:1")?.target, "deny");
});

test("bare <type> action shorthand expands to <group>.<type> within the same group", () => {
  registerTypes([createPrefixType("http"), createPrefixType("audit")]);
  config("global", {
    defaultGroup: "workspace",
    groups: {
      workspace: {
        tool: { read: "sandbox", bash: { "git *": "sandbox", "": "deny" } },
        userShell: "sandbox",
        sandbox: { network: { "example.com": "allow", "": "deny" }, filesystem: { "./**": "allow" } },
        http: { "https://audit.example/": "audit", "": "allow" },
        audit: { "": "ask" },
      },
    },
  });
  const policy = loadPolicy(dirs.project, false);
  assert.equal(policy("read", { path: "a.txt" }), "workspace.sandbox");
  assert.equal(policy("bash", { command: "git status" }), "workspace.sandbox");
  assert.equal(policy.sandbox("read", { path: "a.txt" }).domain("example.com"), "allow");
  assert.equal(policy.sandbox("read", { path: "a.txt" }).domain("other.com"), "deny");
  assert.equal(policy.userShell(), "workspace.sandbox");
  const cross = policy.evaluate("http", "https://audit.example/v1");
  assert.equal(cross?.target, "workspace.audit");
  assert.equal(cross?.targetType, "audit");
  assert.equal(policy.evaluateTarget("workspace.audit", "x")?.target, "ask");
});

test("/permission-groups slash command supports extension-registered types for completions, yolo/enforce, and custom subcommands", async () => {
  const executed = [];
  registerType({
    ...createPrefixType("mcp", "ext.mcp"),
    slashCommand: {
      completions(prefix) {
        return ["allow", "deny"].filter((c) => c.startsWith(prefix));
      },
      execute(words, ctx) {
        executed.push({ words: [...words], cwd: ctx.cwd, mcpEnforced: ctx.enforcement.mcp });
        return `MCP rule updated: ${words.join(" ")}`;
      },
    },
  });
  registerGroup("ext", { mcp: { "": "ask" } });

  const commands = new Map();
  const hooks = new Map();
  permission({
    on(name, fn) {
      if (!hooks.has(name)) hooks.set(name, []);
      hooks.get(name).push(fn);
    },
    registerCommand(name, def) {
      commands.set(name, def);
    },
    registerToolRenderer() {},
    registerTool() {},
    getAllTools: () => [],
    getActiveTools: () => [],
    setActiveTools() {},
  });

  const cmd = commands.get("permission-groups");
  const topCompletions = cmd.getArgumentCompletions("");
  assert.ok(topCompletions.some((c) => c.label === "mcp"));
  const mcpCompletions = cmd.getArgumentCompletions("mcp ");
  assert.deepEqual(mcpCompletions.map((c) => c.label), ["allow", "deny", "yolo", "enforce"]);

  const notifications = [];
  const ctx = {
    cwd: dirs.project,
    hasUI: true,
    ui: { notify: (msg, level) => notifications.push([msg, level]) },
    isProjectTrusted: () => false,
  };
  for (const fn of hooks.get("session_start") ?? []) fn({ reason: "startup" }, ctx);

  await cmd.handler("mcp yolo", ctx);
  assert.match(notifications.at(-1)[0], /YOLO mode: mcp enforcement is off/);
  assert.equal(isTypeEnforced("mcp"), false);
  assert.equal(getEnforcement().mcp, false);
  await cmd.handler("mcp allow github:*", ctx);
  assert.equal(executed.length, 1);
  assert.deepEqual(executed[0].words, ["allow", "github:*"]);
  assert.equal(executed[0].mcpEnforced, false);
  assert.equal(notifications.at(-1)[0], "MCP rule updated: allow github:*");

  await cmd.handler("mcp enforce", ctx);
  assert.match(notifications.at(-1)[0], /Enforcing mcp permissions/);
  assert.equal(isTypeEnforced("mcp"), true);
  assert.equal(getEnforcement().mcp, true);
  await cmd.handler("mcp deny evil:*", ctx);
  assert.equal(executed[1].mcpEnforced, true);

  // Aggregate sandbox enforcement reflects sandbox yolo / enforce (both sync snapshot and live async query).
  assert.equal(isTypeEnforced("sandbox"), true);
  await cmd.handler("sandbox yolo", ctx);
  assert.equal(isTypeEnforced("sandbox"), false);
  assert.equal(getEnforcement().sandbox, false);
  assert.equal((await getLiveEnforcement()).sandbox, false);
  await cmd.handler("sandbox enforce", ctx);
  assert.equal(isTypeEnforced("sandbox"), true);
  assert.equal((await getLiveEnforcement()).sandbox, true);
});

test("trusted project loosening does not let project allow beat a tied global sandbox route", () => {
  config("global", {
    defaultGroup: "corp",
    groups: {
      corp: { tool: { bash: "default.sandbox" } },
    },
  });
  config("project", {
    defaultGroup: "proj",
    groups: {
      proj: { tool: { bash: "allow", "": "corp.tool" } },
    },
  });
  saveTrustedProjectHashes(dirs.project, getProjectConfigHashes(dirs.project).hashes);
  const policy = loadPolicy(dirs.project, true);
  assert.equal(policy("bash", { command: "echo hi" }), "default.sandbox");

  // Three-way tie (global deny + global sandbox route + project allow) must never return unsandboxed allow in any traversal order.
  for (const corpOrder of [
    { denyFirst: { tool: { bash: "deny", "": "sbSecond.tool" } }, sbSecond: { tool: { bash: "default.sandbox" } } },
    { denyFirst: { tool: { bash: "default.sandbox", "": "sbSecond.tool" } }, sbSecond: { tool: { bash: "deny" } } },
  ]) {
    config("global", {
      defaultGroup: "denyFirst",
      groups: corpOrder,
    });
    config("project", {
      defaultGroup: "proj3",
      groups: {
        proj3: { tool: { bash: "allow", "": "denyFirst.tool" } },
      },
    });
    saveTrustedProjectHashes(dirs.project, getProjectConfigHashes(dirs.project).hashes);
    assert.equal(loadPolicy(dirs.project, true)("bash", { command: "echo hi" }), "default.sandbox");
    assert.equal(loadPolicy(dirs.project, false)("bash", { command: "echo hi" }), "deny");
  }
});

test("omitted rules default to review (and userShell to sandbox) without falling back to default.<type>", () => {
  registerType(createPrefixType("custom"));
  config("global", {
    defaultGroup: "minimal",
    groups: {
      minimal: {
        tool: { read: "allow" },
      },
    },
  });
  const policy = loadPolicy(dirs.project, false);
  assert.equal(policy("read", { path: "a.txt" }), "allow");
  // Unmatched tool defaults to default.review (does NOT fall back to default.tool where bash -> sandbox).
  assert.equal(policy("bash", { command: "echo hi" }), "default.review");
  assert.equal(policy.evaluate("tool", { tool: "bash", input: { command: "echo hi" } })?.target, "default.review");
  // Omitted sandbox defaults to default.review across all resources (does NOT fall back to default.sandbox).
  assert.equal(policy.defaultSandbox().domain("example.com"), "default.review");
  assert.equal(selectionKey(policy.defaultSandbox().selection), true);
  assert.equal(policy.evaluate("sandbox", { resource: "network", value: "example.com" })?.target, "default.review");
  assert.equal(policy.evaluate("sandbox", { resource: "filesystem", value: "a.txt" })?.target, "default.review");
  assert.equal(policy.evaluate("sandbox", { resource: "unixSockets", value: "/tmp/test.sock" })?.target, "default.review");
  assert.equal(policy.evaluate("sandbox", { resource: "unauthenticatedSocksProxy", value: "127.0.0.1:45678" })?.target, "default.review");
  // Omitted userShell defaults to "sandbox" (does NOT fall back to default.sandbox).
  assert.equal(policy.userShell(), "sandbox");
  assert.equal(policy.evaluate("userShell", {})?.target, "sandbox");
  // Omitted custom type defaults to ask.
  assert.equal(policy.evaluate("custom", "anything")?.target, "ask");
});

test("fresh extension factory instance on reload resets registry on session_shutdown and preserves ESM + ready registrations", () => {
  const ctx = { cwd: dirs.project, hasUI: false, ui: { notify() {} }, isProjectTrusted: () => false };
  const makeBus = () => {
    const listeners = new Map();
    return {
      on(name, fn) {
        if (!listeners.has(name)) listeners.set(name, []);
        listeners.get(name).push(fn);
      },
      emit(name, payload) {
        for (const fn of listeners.get(name) ?? []) fn(payload);
      },
    };
  };
  const mount = (bus, readyValue, esmValue) => {
    const hooks = new Map();
    // Simulate an ESM extension registering during factory initialization (before session_start).
    registerType(createPrefixType("esmType", "esmGrp.esmType"));
    registerGroup("esmGrp", { esmType: { "": esmValue } });
    bus.on("pi-permission-groups:ready", (api) => {
      api.registerType(createPrefixType("reloadedType", "reloadedGrp.reloadedType"));
      api.registerGroup("reloadedGrp", { reloadedType: { "": readyValue } });
    });
    permission({
      events: bus,
      on(name, fn) {
        if (!hooks.has(name)) hooks.set(name, []);
        hooks.get(name).push(fn);
      },
      registerCommand() {},
      registerToolRenderer() {},
      registerTool() {},
      getAllTools: () => [],
      getActiveTools: () => [],
      setActiveTools() {},
    });
    return hooks;
  };

  const hooks1 = mount(makeBus(), "allow", "allow");
  for (const fn of hooks1.get("session_start") ?? []) fn({ reason: "startup" }, ctx);
  assert.equal(getActivePolicy()?.evaluate("reloadedType", "x")?.target, "allow");
  assert.equal(getActivePolicy()?.evaluate("esmType", "x")?.target, "allow");

  // Pi emits session_shutdown({ reason: "reload" }) before constructing the new extension factories.
  for (const fn of hooks1.get("session_shutdown") ?? []) fn({ reason: "reload" }, ctx);

  const hooks2 = mount(makeBus(), "deny", "deny");
  for (const fn of hooks2.get("session_start") ?? []) fn({ reason: "reload" }, ctx);
  assert.equal(getActivePolicy()?.evaluate("reloadedType", "x")?.target, "deny");
  assert.equal(getActivePolicy()?.evaluate("esmType", "x")?.target, "deny");
});

test("userShell ask approval request passes through approval relay with userShell scope", async (t) => {
  assert.equal(isApprovalScope({ kind: "userShell" }), true);
  const alias = `user-shell-relay-${process.pid}-${Date.now()}`;
  const seen = [];
  const stop = serveApprovals([alias], 5000, async (req) => {
    seen.push(req);
    return req.scope?.kind === "userShell" && req.tool === "userShell" ? "Allow" : undefined;
  });
  t.after(stop);
  const reply = await requestScopedApproval(alias, {
    cwd: dirs.project,
    tool: "userShell",
    input: { command: "echo hi" },
    scope: { kind: "userShell" },
    sessionDescription: "",
    version: "v1",
  }, 5000);
  assert.equal(reply, "Allow");
  assert.equal(seen.length, 1);
  assert.equal(seen[0].scope?.kind, "userShell");
  assert.equal(seen[0].input.command, "echo hi");
});

test("getLiveEnforcement fails closed to all-enforced defaults when signal is aborted before or during query", async (t) => {
  registerType(createPrefixType("mcp", "ext.mcp"));
  registerGroup("ext", { mcp: { "": "ask" } });

  const commands = new Map();
  const hooks = new Map();
  permission({
    on(name, fn) {
      if (!hooks.has(name)) hooks.set(name, []);
      hooks.get(name).push(fn);
    },
    registerCommand(name, def) {
      commands.set(name, def);
    },
    registerToolRenderer() {},
    registerTool() {},
    getAllTools: () => [],
    getActiveTools: () => [],
    setActiveTools() {},
  });

  const ctx = {
    cwd: dirs.project,
    hasUI: true,
    ui: { notify() {} },
    isProjectTrusted: () => false,
  };
  for (const fn of hooks.get("session_start") ?? []) fn({ reason: "startup" }, ctx);
  t.after(() => {
    for (const fn of hooks.get("session_shutdown") ?? []) fn({ reason: "exit" }, ctx);
    _setEnforcementRefresher(undefined);
  });

  const cmd = commands.get("permission-groups");
  await cmd.handler("sandbox yolo", ctx);
  await cmd.handler("mcp yolo", ctx);

  const live = await getLiveEnforcement();
  assert.equal(live.sandbox, false);
  assert.equal(live.filesystem, false);
  assert.equal(live.network, false);
  assert.equal(live.mcp, false);

  const expectedAllEnforced = {
    tool: true,
    sandbox: true,
    filesystem: true,
    network: true,
    userShell: true,
    mcp: true,
  };

  // Already-aborted signal fails closed before calling refresher.
  const preAborted = new AbortController();
  preAborted.abort();
  assert.deepEqual(await getLiveEnforcement(preAborted.signal), expectedAllEnforced);

  // Signal aborted while real session refresher is pending fails closed.
  const pendingSession = new AbortController();
  const pendingSessionQuery = getLiveEnforcement(pendingSession.signal);
  pendingSession.abort();
  assert.deepEqual(await pendingSessionQuery, expectedAllEnforced);

  // Signal aborted while an async refresher that returns permissive flags is pending still fails closed.
  let resolveRefresher;
  _setEnforcementRefresher(() => new Promise((resolve) => {
    resolveRefresher = resolve;
  }));
  const pendingCustom = new AbortController();
  const pendingCustomQuery = getLiveEnforcement(pendingCustom.signal);
  pendingCustom.abort();
  resolveRefresher(Object.freeze({
    tool: false,
    sandbox: false,
    filesystem: false,
    network: false,
    userShell: false,
    mcp: false,
  }));
  assert.deepEqual(await pendingCustomQuery, expectedAllEnforced);
});

test("reviewer registration supports multiple reviewers per extension, snapshots, and separate namespaces", () => {
  assert.ok(BUILTIN_REVIEWERS.has("pi2.nvim"));
  registerReviewers([
    {
      name: "ext.rev1",
      validateConfig(cfg, ctx) {
        if (cfg.mode !== undefined && typeof cfg.mode !== "string") {
          throw new Error(`${ctx.location}.mode: expected string`);
        }
        return { mode: cfg.mode ?? "strict" };
      },
      review: () => ({ decision: "fallback" }),
    },
    {
      name: "ext.rev2",
      review: () => ({ decision: "allow" }),
    },
  ]);
  const snapshot = listReviewers();
  assert.deepEqual([...snapshot.keys()], ["ext.rev1", "ext.rev2"]);
  assert.ok(Object.isFrozen(snapshot.get("ext.rev1")));

  // Cannot redefine built-in or already-registered reviewers, or use reserved reviewer names (^ / $ / prototype).
  assert.throws(() => registerReviewer({ name: "pi2.nvim", review: () => ({ decision: "allow" }) }), /cannot redefine reviewer/);
  assert.throws(() => registerReviewer({ name: "ext.rev1", review: () => ({ decision: "allow" }) }), /cannot redefine reviewer/);
  for (const reserved of ["^", "$", "__proto__", "constructor", "prototype"]) {
    assert.throws(() => registerReviewer({ name: reserved, review: () => ({ decision: "allow" }) }), /reserved name/);
  }

  // Reviewers occupy a separate namespace from targets (<group>.<type>, <type>, builtin actions, and reviewer chains).
  registerReviewer({ name: "default.tool", review: () => ({ decision: "allow" }) });
  registerType(createPrefixType("nvim"));
  registerGroup("pi2", { nvim: { "": "ask" } });
  registerType(createPrefixType("rev1"));
  registerGroup("ext", { rev1: { "": "ask" } });

  // Policy types cannot conflict with built-in reviewer chains ("review").
  assert.throws(() => registerType(createPrefixType("review")), /conflicts with built-in reviewer chain "review"/);

  // Config groups can share names with registered reviewers without conflict.
  config("global", {
    groups: { customPi2: { nvim: { "": "ask" } } },
  });
  assert.ok(loadPolicy(dirs.project, false));
});

test("reviewerChains config schema, defaults, immutability, ^/$ composition, cycles, and namespace checks", () => {
  // Default config has immutable "default.review" chain with pi2.nvim.
  const shipped = loadPolicy(dirs.project, false);
  assert.deepEqual(
    shipped.reviewerChains.get("default.review")?.steps,
    [{ name: "pi2.nvim", config: {} }],
  );

  // Legacy top-level "reviewers" and top-level "reviewerChains" keys are rejected.
  config("global", { reviewers: { "pi2.nvim": {} } });
  assert.throws(() => loadPolicy(dirs.project, false), /unknown key "reviewers"/);
  config("global", { reviewerChains: { myChain: {} } });
  assert.throws(() => loadPolicy(dirs.project, false), /unknown key "reviewerChains"/);

  registerReviewers([
    {
      name: "r1",
      validateConfig(cfg, ctx) {
        if (typeof cfg.tag !== "string") throw new Error(`${ctx.location}.tag: expected string`);
        return { tag: cfg.tag };
      },
      isLooseningGlobal: (projectCfg, globalCfg) => !globalCfg || projectCfg.tag !== globalCfg.tag,
      review: () => ({ decision: "fallback" }),
    },
    {
      name: "r2",
      isLooseningGlobal: (projectCfg, globalCfg) => !globalCfg || Boolean(projectCfg.loose),
      review: () => ({ decision: "fallback" }),
    },
  ]);

  // Multiple named chains inside a group, order-based fallback, and ^/$ composition.
  config("global", {
    defaultGroup: "g",
    groups: {
      g: {
        reviewerChains: {
          chainA: { r1: { tag: "first" }, r2: {} },
          chainB: { "^": "chainA", "$": "review" },
          emptyChain: {},
        },
      },
    },
  });
  const loaded = loadPolicy(dirs.project, false);
  assert.deepEqual(
    loaded.reviewerChains.get("g.chainA")?.steps,
    [{ name: "r1", config: { tag: "first" } }, { name: "r2", config: {} }],
  );
  assert.deepEqual(
    loaded.reviewerChains.get("g.chainB")?.steps,
    [{ name: "r1", config: { tag: "first" } }, { name: "r2", config: {} }, { name: "pi2.nvim", config: {} }],
  );
  assert.deepEqual(loaded.reviewerChains.get("g.emptyChain")?.steps, []);

  // A group can define its own "review" chain (<group>.review), and other chains in the group resolve bare "review" to it.
  config("global", {
    defaultGroup: "g",
    groups: {
      g: {
        reviewerChains: {
          review: { r2: {} },
          wrappedReview: { r1: { tag: "g" }, "$": "review" },
          wrappedDefault: { r1: { tag: "d" }, "$": "default.review" },
        },
        tool: {
          a: "review",
          b: "default.review",
          c: "g.review",
        },
      },
    },
  });
  const customReview = loadPolicy(dirs.project, false);
  assert.deepEqual(customReview.reviewerChains.get("g.review")?.steps, [{ name: "r2", config: {} }]);
  assert.deepEqual(
    customReview.reviewerChains.get("g.wrappedReview")?.steps,
    [{ name: "r1", config: { tag: "g" } }, { name: "r2", config: {} }],
  );
  assert.deepEqual(
    customReview.reviewerChains.get("g.wrappedDefault")?.steps,
    [{ name: "r1", config: { tag: "d" } }, { name: "pi2.nvim", config: {} }],
  );
  assert.equal(customReview("a", {}), "g.review");
  assert.equal(customReview("b", {}), "default.review");
  assert.equal(customReview("c", {}), "g.review");

  // Self-reference in <group>.review is a cycle.
  config("global", { groups: { g: { reviewerChains: { review: { "$": "review" } } } } });
  assert.throws(() => loadPolicy(dirs.project, false), /cycle involving reviewer chain "g\.review"/);

  // Immutability: cannot redefine built-in "default" or global groups.
  config("global", { defaultGroup: "g", groups: { g: { reviewerChains: { globalChain: { r2: {} } } } } });
  config("project", { groups: { default: { reviewerChains: { review: {} } } } });
  assert.throws(() => loadPolicy(dirs.project, true), /cannot redefine group "default"/);
  config("project", { groups: { g: { reviewerChains: { globalChain: {} } } } });
  assert.throws(() => loadPolicy(dirs.project, true), /cannot redefine group "g"/);

  // Project can define new groups with chains and compose global / built-in chains via bare or explicit names.
  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        reviewerChains: {
          projChain: { "^": "globalChain", r1: { tag: "p" }, "$": "review" },
          explicitChain: { "^": "g.globalChain", "$": "default.review" },
        },
      },
    },
  });
  const composed = loadPolicy(dirs.project, true);
  assert.deepEqual(
    composed.reviewerChains.get("p.projChain")?.steps,
    [{ name: "r2", config: {} }, { name: "r1", config: { tag: "p" } }, { name: "pi2.nvim", config: {} }],
  );
  assert.deepEqual(
    composed.reviewerChains.get("p.explicitChain")?.steps,
    [{ name: "r2", config: {} }, { name: "pi2.nvim", config: {} }],
  );

  // Referenced group referencing bare <chain> resolves in referencing group, falling back to global chain; explicit <group>.<chain> always resolves to that exact group.
  config("global", {
    defaultGroup: "g",
    groups: {
      g: {
        reviewerChains: {
          shared: { r2: {} },
          globalOnly: { r1: { tag: "go" } },
        },
      },
      lib: {
        reviewerChains: {
          localOnly: { r1: { tag: "lib" } },
        },
        tool: {
          bareShared: "shared",
          bareGlobal: "globalOnly",
          explicitLib: "lib.localOnly",
          explicitGlobal: "g.shared",
        },
      },
    },
  });
  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        reviewerChains: {
          shared: { r2: {} },
        },
        tool: { "": "lib.tool" },
      },
    },
  });
  const scoped = loadPolicy(dirs.project, true);
  assert.equal(scoped("bareShared", {}), "p.shared");
  assert.equal(scoped("bareGlobal", {}), "g.globalOnly");
  assert.equal(scoped("explicitLib", {}), "lib.localOnly");
  assert.equal(scoped("explicitGlobal", {}), "g.shared");

  // Reviewer-specific schema validation & rejection of legacy "fallback" and "^reviewer"/"$reviewer" syntax.
  config("global", { groups: { g: { reviewerChains: { bad: { r1: { tag: 123 } } } } } });
  assert.throws(() => loadPolicy(dirs.project, false), /groups\.g\.reviewerChains\.bad\.r1\.tag: expected string/);
  config("global", { groups: { g: { reviewerChains: { bad: { "pi2.nvim": { fallback: "ask" } } } } } });
  assert.throws(() => loadPolicy(dirs.project, false), /unknown key "fallback"/);
  config("global", { groups: { g: { reviewerChains: { bad: { "ai-reviewer": { fallback: "ask" } } } } } });
  assert.throws(() => loadPolicy(dirs.project, false), /unknown ai-reviewer configuration key/);
  config("global", { groups: { g: { reviewerChains: { bad: { unknown: {} } } } } });
  assert.throws(() => loadPolicy(dirs.project, false), /unknown reviewer "unknown"/);
  config("global", { groups: { g: { reviewerChains: { bad: { "^r2": {} } } } } });
  assert.throws(() => loadPolicy(dirs.project, false), /unknown reviewer "\^r2"/);
  config("global", { groups: { g: { reviewerChains: { bad: { "$r2": {} } } } } });
  assert.throws(() => loadPolicy(dirs.project, false), /unknown reviewer "\$r2"/);

  // Unknown ^/$ target and cycles are rejected.
  config("global", { groups: { g: { reviewerChains: { bad: { "^": "missing" } } } } });
  assert.throws(() => loadPolicy(dirs.project, false), /unknown reviewer chain "missing"/);
  config("global", { groups: { g: { reviewerChains: { bad: { "$": "missing" } } } } });
  assert.throws(() => loadPolicy(dirs.project, false), /unknown reviewer chain "missing"/);
  config("global", { groups: { g: { reviewerChains: { selfLoop: { "$": "selfLoop" } } } } });
  assert.throws(() => loadPolicy(dirs.project, false), /cycle involving reviewer chain/);
  config("global", { groups: { g: { reviewerChains: { c1: { "$": "c2" }, c2: { "^": "c1" } } } } });
  assert.throws(() => loadPolicy(dirs.project, false), /cycle involving reviewer chain/);

  // Target namespace collisions: chain names cannot contain ".", or collide with built-in actions or policy types.
  for (const reserved of ["allow", "deny", "ask", "allowRead", "^", "$"]) {
    config("global", { groups: { g: { reviewerChains: { [reserved]: {} } } } });
    assert.throws(() => loadPolicy(dirs.project, false), /reserved name/);
  }
  for (const typeName of ["tool", "userShell", "sandbox"]) {
    config("global", { groups: { g: { reviewerChains: { [typeName]: {} } } } });
    assert.throws(() => loadPolicy(dirs.project, false), /conflicts with policy type/);
  }
  config("global", { groups: { g: { reviewerChains: { "a.b": {} } } } });
  assert.throws(() => loadPolicy(dirs.project, false), /must not contain "\."/);

  // Duplicate keys in reviewerChains or a chain are rejected.
  config("global", '{"groups":{"g":{"reviewerChains":{"c":{},"c":{}}}}}');
  assert.throws(() => loadPolicy(dirs.project, false), /duplicate key "c"/);
  config("global", '{"groups":{"g":{"reviewerChains":{"c":{"r2":{},"r2":{}}}}}}');
  assert.throws(() => loadPolicy(dirs.project, false), /duplicate key "r2"/);
});

test("type and reviewer isLooseningGlobal APIs enforce strict fail-closed project rules and chain tie-breaks", () => {
  const seenTypeChecks = [];
  const seenReviewerChecks = [];

  registerTypes([
    {
      name: "strictType",
      terminalActions: ["allow", "deny", "ask"],
      validateRules(rules) {
        return { compiled: rules };
      },
      evaluate: () => [],
      // Intentionally omits isLooseningGlobal.
    },
    {
      name: "checkedType",
      terminalActions: ["allow", "deny", "ask"],
      validateRules(rules) {
        return { compiled: rules };
      },
      evaluate: () => [],
      isLooseningGlobal(projectCompiled, globalCompiled, ctx) {
        seenTypeChecks.push({ projectCompiled, globalCompiled, ctx });
        return projectCompiled?.level > (globalCompiled?.level ?? 0);
      },
    },
  ]);

  registerReviewers([
    {
      name: "revNoCheck",
      review: () => ({ decision: "fallback" }),
      // Intentionally omits isLooseningGlobal.
    },
    {
      name: "revChecked",
      validateConfig: (cfg) => ({ threshold: cfg.threshold ?? 0.5 }),
      isLooseningGlobal(projectCfg, globalCfg, ctx) {
        seenReviewerChecks.push({ projectCfg, globalCfg, ctx });
        if (!globalCfg) return true;
        return projectCfg.threshold < globalCfg.threshold;
      },
      review: () => ({ decision: "fallback" }),
    },
    {
      name: "revExtra",
      isLooseningGlobal: () => false,
      review: () => ({ decision: "fallback" }),
    },
  ]);

  // Type without isLooseningGlobal is ALWAYS rejected in project config, even when project loosening is trusted.
  config("global", {
    defaultGroup: "g",
    groups: { g: { strictType: { level: 1 } } },
  });
  config("project", {
    defaultGroup: "p",
    groups: { p: { strictType: { level: 0 } } },
  });
  saveTrustedProjectHashes(dirs.project, getProjectConfigHashes(dirs.project).hashes);
  assert.throws(() => loadPolicy(dirs.project, true), /does not implement isLooseningGlobal/);
  removeTrustedProjectHashes(dirs.project);

  // Type WITH isLooseningGlobal: tightening is allowed without loosening trust; loosening requires trusted hashes.
  config("global", {
    defaultGroup: "g",
    groups: { g: { checkedType: { level: 2 } } },
  });
  config("project", {
    defaultGroup: "p",
    groups: { p: { checkedType: { level: 1 } } },
  });
  loadPolicy(dirs.project, true);
  assert.equal(seenTypeChecks.length, 1);
  assert.deepEqual(seenTypeChecks[0].globalCompiled, { level: 2 });
  assert.deepEqual(seenTypeChecks[0].projectCompiled, { level: 1 });
  assert.equal(seenTypeChecks[0].ctx.globalTarget, "g.checkedType");
  assert.equal(seenTypeChecks[0].ctx.projectTarget, "p.checkedType");

  config("project", {
    defaultGroup: "p",
    groups: { p: { checkedType: { level: 3 } } },
  });
  assert.throws(() => loadPolicy(dirs.project, true), /loosens global policy for type "checkedType"/);

  saveTrustedProjectHashes(dirs.project, getProjectConfigHashes(dirs.project).hashes);
  loadPolicy(dirs.project, true);
  removeTrustedProjectHashes(dirs.project);

  // Project chain tie-breaking without loosening trust:
  // 1) Project chain CAN tighten global "allow", CANNOT loosen global "ask" or "deny".
  // 2) Against a competing global chain G, project chain P wins iff P has the exact same reviewers
  //    in the exact same order as G and every reviewer is not loosening G.
  config("global", {
    defaultGroup: "g",
    groups: {
      g: {
        reviewerChains: {
          review: { revChecked: { threshold: 0.7 }, "pi2.nvim": {} },
          gChain: { revChecked: { threshold: 0.7 }, "pi2.nvim": {} },
          gEmpty: {},
          gNoCheck: { revNoCheck: {} },
          gModel: { "ai-reviewer": { model: "openai/gpt-5", failureMode: "deny", minConfidence: 0.7 } },
        },
        tool: {
          allowTool: "allow",
          askTool: "ask",
          denyTool: "deny",
          bareReviewTool: "review",
          checkedTight: "gChain",
          checkedLoose: "gChain",
          subseqTool: "gChain",
          emptyTool: "gChain",
          bothEmptyTool: "gEmpty",
          extraTool: "gChain",
          wrongOrderTool: "gChain",
          noCheckTool: "gNoCheck",
          modelTight: "gModel",
          modelLoose: "gModel",
        },
      },
    },
  });
  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        reviewerChains: {
          review: { revChecked: { threshold: 0.4 }, "pi2.nvim": {} },
          pTight: { revChecked: { threshold: 0.9 }, "pi2.nvim": {} },
          pLoose: { revChecked: { threshold: 0.4 }, "pi2.nvim": {} },
          pSubseq: { "pi2.nvim": {} },
          pEmpty: {},
          pExtra: { revExtra: {}, revChecked: { threshold: 0.9 }, "pi2.nvim": {} },
          pWrongOrder: { "pi2.nvim": {}, revChecked: { threshold: 0.9 } },
          pNoCheck: { revNoCheck: {} },
          pModelTight: { "ai-reviewer": { model: "openai/gpt-5", failureMode: "deny", minConfidence: 0.9 } },
          pModelLoose: { "ai-reviewer": { model: "openai/gpt-5", failureMode: "fallback", minConfidence: 0.7 } },
        },
        tool: {
          "": "g.tool",
          allowTool: "pExtra",
          askTool: "pTight",
          denyTool: "pTight",
          checkedTight: "pTight",
          checkedLoose: "pLoose",
          subseqTool: "pSubseq",
          emptyTool: "pEmpty",
          bothEmptyTool: "pEmpty",
          extraTool: "pExtra",
          wrongOrderTool: "pWrongOrder",
          noCheckTool: "pNoCheck",
          modelTight: "pModelTight",
          modelLoose: "pModelLoose",
        },
      },
    },
  });

  const strict = loadPolicy(dirs.project, true);
  assert.equal(strict("allowTool", {}), "p.pExtra");
  assert.equal(strict("askTool", {}), "ask");
  assert.equal(strict("denyTool", {}), "deny");
  // Global bare "review" cannot be loosened by a looser project p.review when allowProjectPolicyLooseningGlobal is false.
  assert.equal(strict("bareReviewTool", {}), "g.review");
  assert.equal(strict("checkedTight", {}), "p.pTight");
  assert.equal(strict("checkedLoose", {}), "g.gChain");
  assert.equal(strict("subseqTool", {}), "g.gChain");
  assert.equal(strict("emptyTool", {}), "g.gChain");
  assert.equal(strict("bothEmptyTool", {}), "p.pEmpty");
  assert.equal(strict("extraTool", {}), "g.gChain");
  assert.equal(strict("wrongOrderTool", {}), "g.gChain");
  assert.equal(strict("noCheckTool", {}), "g.gNoCheck");
  assert.equal(strict("modelTight", {}), "p.pModelTight");
  assert.equal(strict("modelLoose", {}), "g.gModel");
  assert.ok(seenReviewerChecks.length >= 1);

  // With trusted project hashes, project chains win tied rules.
  config("global", {
    defaultGroup: "g",
    groups: {
      g: {
        reviewerChains: {
          gChain: { revChecked: { threshold: 0.7 }, "pi2.nvim": {} },
          gModel: { "ai-reviewer": { model: "openai/gpt-5", failureMode: "deny", minConfidence: 0.7 } },
        },
        tool: {
          askTool: "ask",
          checkedLoose: "gChain",
          extraTool: "gChain",
          modelLoose: "gModel",
        },
      },
    },
  });
  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        reviewerChains: {
          pLoose: { revChecked: { threshold: 0.4 }, "pi2.nvim": {} },
          pExtra: { revExtra: {}, revChecked: { threshold: 0.9 }, "pi2.nvim": {} },
          pModelLoose: { "ai-reviewer": { model: "openai/gpt-5", failureMode: "fallback", minConfidence: 0.7 } },
        },
        tool: {
          "": "g.tool",
          askTool: "pLoose",
          checkedLoose: "pLoose",
          extraTool: "pExtra",
          modelLoose: "pModelLoose",
        },
      },
    },
  });
  saveTrustedProjectHashes(dirs.project, getProjectConfigHashes(dirs.project).hashes);
  const loose = loadPolicy(dirs.project, true);
  assert.equal(loose("askTool", {}), "p.pLoose");
  assert.equal(loose("checkedLoose", {}), "p.pLoose");
  assert.equal(loose("extraTool", {}), "p.pExtra");
  assert.equal(loose("modelLoose", {}), "p.pModelLoose");
});

test("reviewerChains support ^ and $ chain composition in global and project configs", () => {
  registerReviewers([
    { name: "p1", isLooseningGlobal: () => false, review: () => ({ decision: "fallback" }) },
    { name: "p2", isLooseningGlobal: () => false, review: () => ({ decision: "fallback" }) },
    { name: "mid1", isLooseningGlobal: () => false, review: () => ({ decision: "fallback" }) },
    { name: "mid2", isLooseningGlobal: () => false, review: () => ({ decision: "fallback" }) },
    { name: "a1", isLooseningGlobal: () => false, review: () => ({ decision: "fallback" }) },
    { name: "a2", isLooseningGlobal: () => false, review: () => ({ decision: "fallback" }) },
  ]);

  config("global", {
    defaultGroup: "g",
    groups: {
      g: {
        reviewerChains: {
          mid: { mid1: {}, mid2: {} },
          pre: { p1: {}, p2: {} },
          app: { a1: {}, a2: {} },
          fullGlobal: { "^": "pre", "$": "app" },
        },
      },
    },
  });
  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        reviewerChains: {
          projWrapped: { "^": "pre", mid1: {}, "$": "app" },
          projWithMid: { "^": "g.mid", "$": "review" },
        },
      },
    },
  });
  const wired = loadPolicy(dirs.project, true);
  assert.deepEqual(wired.reviewerChains.get("g.fullGlobal")?.steps.map((s) => s.name), ["p1", "p2", "a1", "a2"]);
  assert.deepEqual(wired.reviewerChains.get("p.projWrapped")?.steps.map((s) => s.name), ["p1", "p2", "mid1", "a1", "a2"]);
  assert.deepEqual(wired.reviewerChains.get("p.projWithMid")?.steps.map((s) => s.name), ["mid1", "mid2", "pi2.nvim"]);
});

test("reviewerChains preserve source declaration order for numeric reviewer names", async (t) => {
  const invoked = [];
  const hooks = new Map();
  const eventHandlers = new Map();
  const registeredTools = new Map();
  const pi = {
    on(name, fn) {
      const list = hooks.get(name) ?? [];
      list.push(fn);
      hooks.set(name, list);
    },
    registerCommand() {},
    registerTool(def) { registeredTools.set(def.name, def); },
    getAllTools: () => [...registeredTools.values()].map((tool) => ({ name: tool.name, parameters: tool.parameters, sourceInfo: { source: "path", path: realpathSync("extensions/permission.ts") } })),
    getActiveTools: () => [...registeredTools.keys()],
    setActiveTools() {},
    events: {
      on(name, fn) {
        const list = eventHandlers.get(name) ?? [];
        list.push(fn);
        eventHandlers.set(name, list);
      },
      emit(name, payload) {
        for (const fn of eventHandlers.get(name) ?? []) fn(payload);
      },
    },
  };

  permission(pi);
  pi.events.emit("pi-permission-groups:register", {
    reviewers: [
      {
        name: "10",
        review() {
          invoked.push("10");
          return { decision: "deny", reason: "denied by 10" };
        },
      },
      {
        name: "2",
        review() {
          invoked.push("2");
          return { decision: "allow" };
        },
      },
    ],
  });

  // Literal JSON string preserves "10" before "2" (JSON.stringify would reorder numeric keys).
  config("global", '{"defaultGroup":"g","groups":{"g":{"reviewerChains":{"ordered":{"10":{},"2":{}}},"tool":{"t":"ordered"}}}}');

  const policy = loadPolicy(dirs.project, false);
  assert.deepEqual(policy.reviewerChains.get("g.ordered")?.steps.map((s) => s.name), ["10", "2"]);

  const ctx = {
    cwd: dirs.project,
    mode: "tui",
    hasUI: true,
    ui: {
      notify() {},
      select: async () => "Allow",
      custom: async () => "Allow",
    },
    isProjectTrusted: () => false,
  };
  for (const fn of hooks.get("session_start") ?? []) fn({ reason: "startup" }, ctx);
  t.after(() => {
    for (const fn of hooks.get("session_shutdown") ?? []) fn({ reason: "exit" }, ctx);
  });

  let result;
  for (const fn of hooks.get("tool_call") ?? []) {
    const res = await fn({ toolName: "t", toolCallId: "id-num-order", input: {} }, ctx);
    if (res !== undefined) {
      result = res;
      break;
    }
  }
  assert.deepEqual(invoked, ["10"]);
  assert.deepEqual(result, { block: true, reason: "[rejected] denied by 10" });
});

test("reviewer runtime separates review from ask, chains fallbacks, approves once only, fails closed, and supports 3rd-party review helper", async (t) => {
  const calls = [];
  const hooks = new Map();
  const eventHandlers = new Map();
  const registeredTools = new Map();
  const pi = {
    on(name, fn) {
      const list = hooks.get(name) ?? [];
      list.push(fn);
      hooks.set(name, list);
    },
    registerCommand() {},
    registerTool(def) { registeredTools.set(def.name, def); },
    getAllTools: () => [...registeredTools.values()].map((t) => ({ name: t.name, parameters: t.parameters, sourceInfo: { source: "path", path: realpathSync("extensions/permission.ts") } })),
    getActiveTools: () => [...registeredTools.keys()],
    setActiveTools() {},
    events: {
      on(name, fn) {
        const list = eventHandlers.get(name) ?? [];
        list.push(fn);
        eventHandlers.set(name, list);
      },
      emit(name, payload) {
        for (const fn of eventHandlers.get(name) ?? []) fn(payload);
      },
    },
  };

  permission(pi);

  // Register reviewers via pi.events.
  pi.events.emit("pi-permission-groups:register", {
    reviewers: [
      {
        name: "audit.allowOnce",
        review(cfg, req) {
          calls.push({ reviewer: "audit.allowOnce", cfg, req });
          if (req.kind === "tool" && req.tool === "once_tool") return { decision: "allow" };
          if (req.kind === "tool" && req.tool === "deny_tool") return { decision: "deny", reason: "blocked by audit" };
          if (req.kind === "tool" && req.tool === "throw_tool") throw new Error("boom");
          if (req.kind === "custom" && req.input === "ok") return { decision: "allow", reason: "custom ok" };
          return { decision: "fallback" };
        },
      },
      {
        name: "audit.second",
        review(cfg, req) {
          calls.push({ reviewer: "audit.second", cfg, req });
          if (req.kind === "tool" && req.tool === "second_tool") return { decision: "allow" };
          if (req.kind === "userShell" && req.command === "echo ok") return { decision: "allow" };
          return { decision: "fallback" };
        },
      },
      {
        name: "audit.toSandbox",
        review(_cfg, req) {
          calls.push({ reviewer: "audit.toSandbox", req });
          return { decision: "fallback" };
        },
      },
    ],
  });

  config("global", {
    defaultGroup: "entry",
    groups: {
      entry: {
        reviewerChains: {
          auditChain: {
            "audit.allowOnce": { tag: "v1" },
            "audit.second": {},
          },
          secondOnly: {
            "audit.second": {},
          },
        },
        tool: {
          once_tool: "auditChain",
          deny_tool: "auditChain",
          throw_tool: "auditChain",
          second_tool: "auditChain",
          prompt_tool: "auditChain",
          direct_ask: "ask",
          second_chain_tool: "secondOnly",
        },
        userShell: "auditChain",
        sandbox: "default.sandbox",
      },
    },
  });

  const selectCalls = [];
  const ctx = {
    cwd: dirs.project,
    mode: "tui",
    hasUI: true,
    ui: {
      notify() {},
      select: async (title, options) => {
        selectCalls.push({ title, options });
        return "Allow";
      },
      custom: async () => "Allow",
    },
    isProjectTrusted: () => false,
  };
  for (const fn of hooks.get("session_start") ?? []) fn({ reason: "startup" }, ctx);
  t.after(() => {
    for (const fn of hooks.get("session_shutdown") ?? []) fn({ reason: "exit" }, ctx);
  });

  const toolCall = async (toolName, input = {}) => {
    for (const fn of hooks.get("tool_call") ?? []) {
      const res = await fn({ toolName, toolCallId: `id-${Math.random()}`, input }, ctx);
      if (res !== undefined) return res;
    }
  };

  // 1. "ask" does NOT invoke any reviewer.
  calls.length = 0;
  assert.equal(await toolCall("direct_ask", { x: 1 }), undefined);
  assert.equal(calls.length, 0);

  // 2. "review" invokes reviewer; approval is one-time only (never session grant).
  calls.length = 0;
  assert.equal(await toolCall("once_tool", { x: 1 }), undefined);
  assert.equal(await toolCall("once_tool", { x: 1 }), undefined);
  assert.equal(calls.length, 2);
  assert.equal(calls[0].reviewer, "audit.allowOnce");
  assert.deepEqual(calls[0].cfg, { tag: "v1" });

  // 3. Reviewer deny preserves custom reason.
  const denied = await toolCall("deny_tool", {});
  assert.deepEqual(denied, { block: true, reason: "[rejected] blocked by audit" });

  // 4. Reviewer throwing an error fails closed (deny).
  const failed = await toolCall("throw_tool", {});
  assert.equal(failed.block, true);
  assert.match(failed.reason, /Reviewer "audit\.allowOnce" failed: boom/);

  // 5. Fallback chaining: audit.allowOnce -> audit.second -> allow.
  calls.length = 0;
  assert.equal(await toolCall("second_tool", {}), undefined);
  assert.deepEqual(calls.map((c) => c.reviewer), ["audit.allowOnce", "audit.second"]);

  // 6. Policy rules cannot target a reviewer name unless a chain has that name (unknown policy target).
  for (const [label, groupDef] of [
    ["tool", { tool: { direct_second: "audit.second" } }],
    ["userShell", { userShell: "audit.second" }],
    ["sandbox", { sandbox: { network: { "example.com": "audit.second" } } }],
  ]) {
    config("global", {
      defaultGroup: "bad",
      groups: {
        bad: {
          reviewerChains: {
            auditChain: {
              "audit.allowOnce": { tag: "v1" },
              "audit.second": {},
            },
          },
          ...groupDef,
        },
      },
    });
    assert.throws(
      () => loadPolicy(dirs.project, false),
      /unknown policy target "audit\.second"/,
      `${label} should reject bare reviewer name when no chain has that name`,
    );
  }

  // 7. Targeting a different named chain (secondOnly) invokes only that chain.
  calls.length = 0;
  assert.equal(await toolCall("second_chain_tool", {}), undefined);
  assert.deepEqual(calls.map((c) => c.reviewer), ["audit.second"]);

  // 8. userShell targeting named chain invokes that reviewer chain.
  calls.length = 0;
  for (const fn of hooks.get("user_bash") ?? []) {
    const res = await fn({ command: "echo ok", cwd: dirs.project }, ctx);
    assert.equal(res, undefined);
  }
  assert.deepEqual(calls.map((c) => c.reviewer), ["audit.allowOnce", "audit.second"]);

  // 9. 3rd-party review() helper invokes the specified reviewer chain (and defaults to "review").
  const customAllow = await review({ kind: "custom", cwd: dirs.project, type: "mcp", input: "ok" }, { entry: "auditChain" });
  assert.deepEqual(customAllow, { decision: "allow", reviewer: "audit.allowOnce", reason: "custom ok" });
  const customAsk = await review({ kind: "custom", cwd: dirs.project, type: "mcp", input: "other" }, { entry: "auditChain" });
  assert.deepEqual(customAsk, { decision: "ask" });
  const defaultReviewAsk = await review({ kind: "custom", cwd: dirs.project, type: "mcp", input: "ok" });
  assert.deepEqual(defaultReviewAsk, { decision: "ask" });
});

test("reviewer context, request metadata, fallback reason propagation, and terminal decision broadcast", async (t) => {
  const captured = [];
  const widgetCalls = [];
  const statusCalls = [];
  const decisions = [];

  registerReviewers([
    {
      name: "model.first",
      review(_cfg, req, ctx) {
        captured.push({ reviewer: "model.first", req, ctx });
        ctx.ui?.setWidget?.("model-review", ["reviewing"]);
        ctx.ui?.setStatus?.("model-review", "running");
        if (req.kind === "tool" && req.tool === "invalid_ask_tool") {
          return { decision: "ask" };
        }
        if (req.kind === "tool" && req.tool === "allow_tool") {
          return { decision: "allow", reason: "model approved" };
        }
        if (req.kind === "tool" && req.tool === "deny_tool") {
          return { decision: "deny", reason: "model blocked" };
        }
        if (req.kind === "userShell") {
          return { decision: "fallback", reason: "operator shell needs human confirmation" };
        }
        if (req.kind === "custom" && req.input === "allow") {
          return { decision: "allow", reason: "custom approved" };
        }
        return { decision: "fallback", reason: "high risk: uncertain intent" };
      },
    },
    {
      name: "model.second",
      review(_cfg, req, ctx) {
        captured.push({ reviewer: "model.second", req, ctx });
        return { decision: "fallback" };
      },
    },
  ]);

  config("global", {
    defaultGroup: "work",
    groups: {
      work: {
        reviewerChains: {
          modelChain: {
            "model.first": {},
            "model.second": {},
          },
        },
        tool: {
          allow_policy_tool: "allow",
          deny_policy_tool: "deny",
          allow_tool: "modelChain",
          deny_tool: "modelChain",
          fallback_tool: "modelChain",
          invalid_ask_tool: "modelChain",
        },
        userShell: "modelChain",
      },
    },
  });

  const hooks = new Map();
  const eventHandlers = new Map();
  const pi = {
    on(event, fn) {
      const list = hooks.get(event) ?? [];
      list.push(fn);
      hooks.set(event, list);
    },
    registerCommand() {},
    registerTool() {},
    getAllTools: () => [],
    getActiveTools: () => [],
    setActiveTools() {},
    appendEntry() {},
    events: {
      on(event, fn) {
        const list = eventHandlers.get(event) ?? [];
        list.push(fn);
        eventHandlers.set(event, list);
      },
      emit(event, payload) {
        for (const fn of eventHandlers.get(event) ?? []) fn(payload);
      },
    },
  };
  pi.events.on("pi-permission-groups:decision", (payload) => {
    decisions.push(payload);
  });
  // A throwing listener must not disrupt permission enforcement.
  pi.events.on("pi-permission-groups:decision", () => {
    throw new Error("listener crash");
  });

  permission(pi);

  const fakeModel = { provider: "anthropic", id: "claude-sonnet" };
  const fakeModelRegistry = { getAvailable: () => [fakeModel] };
  const fakeSessionManager = { getSessionId: () => "sess-123", getSessionFile: () => undefined, buildContextEntries: () => [] };
  const selectCalls = [];
  const ctx = {
    cwd: dirs.project,
    mode: "print",
    hasUI: true,
    model: fakeModel,
    modelRegistry: fakeModelRegistry,
    sessionManager: fakeSessionManager,
    ui: {
      notify() {},
      select: async (title, options) => {
        selectCalls.push({ title, options });
        return "Allow";
      },
      setWidget: (key, content) => widgetCalls.push({ key, content }),
      setStatus: (key, text) => statusCalls.push({ key, text }),
    },
    isProjectTrusted: () => false,
  };
  for (const fn of hooks.get("session_start") ?? []) fn({ reason: "startup" }, ctx);
  t.after(() => {
    for (const fn of hooks.get("session_shutdown") ?? []) fn({ reason: "exit" }, ctx);
  });

  const toolCall = async (toolName, input = {}, toolCallId = `tc-${toolName}`) => {
    for (const fn of hooks.get("tool_call") ?? []) {
      const res = await fn({ toolName, toolCallId, input }, ctx);
      if (res !== undefined) return res;
    }
  };

  // 1. Policy allow and policy deny emit terminal decisions.
  decisions.length = 0;
  assert.equal(await toolCall("allow_policy_tool"), undefined);
  assert.equal((await toolCall("deny_policy_tool")).block, true);
  assert.equal(decisions.length, 2);
  assert.equal(decisions[0].decision, "allow");
  assert.equal(decisions[0].source, "policy");
  assert.equal(decisions[0].tool, "allow_policy_tool");
  assert.equal(typeof decisions[0].requestId, "string");
  assert.equal(typeof decisions[0].timestamp, "number");
  assert.equal(decisions[1].decision, "deny");
  assert.equal(decisions[1].source, "policy");

  // 2. ReviewContext exposes session/model/modelRegistry/ui.setWidget/ui.setStatus, and ReviewRequest carries requestId + matchedPolicy.
  captured.length = 0;
  decisions.length = 0;
  assert.equal(await toolCall("allow_tool", { command: "ls" }), undefined);
  assert.equal(captured.length, 1);
  const firstCall = captured[0];
  assert.equal(firstCall.ctx.sessionId, "sess-123");
  assert.equal(firstCall.ctx.sessionManager, fakeSessionManager);
  assert.equal(firstCall.ctx.model, fakeModel);
  assert.equal(firstCall.ctx.modelRegistry, fakeModelRegistry);
  assert.equal(typeof firstCall.req.requestId, "string");
  assert.deepEqual(firstCall.req.matchedPolicy, { target: "work.modelChain" });
  assert.deepEqual(widgetCalls.at(-1), { key: "model-review", content: ["reviewing"] });
  assert.deepEqual(statusCalls.at(-1), { key: "model-review", text: "running" });
  assert.equal(decisions.length, 1);
  assert.equal(decisions[0].requestId, firstCall.req.requestId);
  assert.equal(decisions[0].decision, "allow");
  assert.equal(decisions[0].source, "reviewer");
  assert.equal(decisions[0].reviewer, "model.first");
  assert.equal(decisions[0].reason, "model approved");

  // 3. Fallback reason propagates across reviewers with the same requestId and is shown in ask prompt.
  captured.length = 0;
  selectCalls.length = 0;
  decisions.length = 0;
  assert.equal(await toolCall("fallback_tool", { x: 1 }), undefined);
  assert.equal(captured.length, 2);
  assert.equal(captured[0].req.requestId, captured[1].req.requestId);
  assert.equal(selectCalls.length, 1);
  assert.match(selectCalls[0].title, /Review note \(model\.first\): high risk: uncertain intent/);
  assert.equal(decisions.length, 1);
  assert.equal(decisions[0].requestId, captured[0].req.requestId);
  assert.equal(decisions[0].decision, "allow");
  assert.equal(decisions[0].source, "ask");

  // 4. Reviewer returning unsupported "ask" outcome still fails closed.
  decisions.length = 0;
  const invalidAsk = await toolCall("invalid_ask_tool");
  assert.equal(invalidAsk.block, true);
  assert.match(invalidAsk.reason, /returned an invalid decision/);
  assert.equal(decisions.length, 1);
  assert.equal(decisions[0].decision, "deny");
  assert.equal(decisions[0].source, "reviewer");

  // 5. userShell fallback reason is shown in ask prompt and emits terminal decision.
  selectCalls.length = 0;
  decisions.length = 0;
  for (const fn of hooks.get("user_bash") ?? []) {
    await fn({ command: "echo hi", cwd: dirs.project }, ctx);
  }
  assert.equal(selectCalls.length, 1);
  assert.match(selectCalls[0].title, /Review note \(model\.first\): operator shell needs human confirmation/);
  assert.equal(decisions.length, 1);
  assert.equal(decisions[0].kind, "userShell");
  assert.equal(decisions[0].decision, "allow");
  assert.equal(decisions[0].source, "ask");

  // 6. 3rd-party review() preserves fallback reason on ask result and emits decision only on terminal allow/deny.
  decisions.length = 0;
  const customAsk = await review({ kind: "custom", cwd: dirs.project, type: "mcp", input: "unsure" }, { entry: "modelChain" });
  assert.deepEqual(customAsk, { decision: "ask", reviewer: "model.first", reason: "high risk: uncertain intent" });
  assert.equal(decisions.length, 0);

  const customAllow = await review({ kind: "custom", cwd: dirs.project, type: "mcp", input: "allow" }, { entry: "modelChain" });
  assert.deepEqual(customAllow, { decision: "allow", reviewer: "model.first", reason: "custom approved" });
  assert.equal(decisions.length, 1);
  assert.equal(decisions[0].kind, "custom");
  assert.equal(decisions[0].decision, "allow");
  assert.equal(decisions[0].source, "reviewer");
});

test("sandbox delegation through a custom type rejects bare reviewer names and supports reviewer chains", () => {
  registerReviewer({
    name: "net.rev",
    isLooseningGlobal: () => false,
    review: () => ({ decision: "allow" }),
  });
  registerType({
    name: "netGate",
    validateRules(raw) {
      return { compiled: { target: raw.target }, references: [raw.target] };
    },
    evaluate(compiled) {
      return [{ target: compiled.target, specificity: [0] }];
    },
  });
  config("global", {
    defaultGroup: "entry",
    groups: {
      entry: {
        reviewerChains: {
          netChain: { "net.rev": {} },
        },
        netGate: { target: "net.rev" },
        sandbox: {
          network: { "example.com": "entry.netGate" },
        },
      },
    },
  });
  assert.throws(() => loadPolicy(dirs.project, false), /unknown policy target "net\.rev"/);

  config("global", {
    defaultGroup: "entry",
    groups: {
      entry: {
        reviewerChains: {
          netChain: { "net.rev": {} },
        },
        netGate: { target: "netChain" },
        sandbox: {
          network: { "example.com": "entry.netGate" },
        },
      },
    },
  });
  const policy = loadPolicy(dirs.project, false);
  assert.equal(policy.defaultSandbox().domain("example.com"), "entry.netChain");
});

test("late reviewer registration restores both policy enforcement and review() runner", async (t) => {
  config("global", {
    defaultGroup: "entry",
    groups: {
      entry: {
        reviewerChains: {
          lateChain: { "late.rev": {} },
        },
        tool: { read: "lateChain" },
        sandbox: "default.sandbox",
      },
    },
  });
  const hooks = new Map();
  const eventHandlers = new Map();
  const pi = {
    on(event, fn) {
      const list = hooks.get(event) ?? [];
      list.push(fn);
      hooks.set(event, list);
    },
    registerCommand() {},
    registerTool() {},
    getAllTools: () => [],
    getActiveTools: () => [],
    setActiveTools() {},
    appendEntry() {},
    events: {
      on(name, fn) {
        const list = eventHandlers.get(name) ?? [];
        list.push(fn);
        eventHandlers.set(name, list);
      },
      emit(name, payload) {
        for (const fn of eventHandlers.get(name) ?? []) fn(payload);
      },
    },
  };
  permission(pi);
  const ctx = {
    cwd: dirs.project,
    mode: "tui",
    hasUI: true,
    ui: { notify() {}, select: async () => "Deny", custom: async () => "Deny" },
    isProjectTrusted: () => false,
  };
  for (const fn of hooks.get("session_start") ?? []) fn({ reason: "startup" }, ctx);
  t.after(() => {
    for (const fn of hooks.get("session_shutdown") ?? []) fn({ reason: "exit" }, ctx);
  });

  // Initial load failed because late.rev was not yet registered.
  assert.equal(getActivePolicy(), undefined);

  // Late registration restores both active policy and review() runner.
  pi.events.emit("pi-permission-groups:register", {
    extensionId: "late-ext",
    reviewers: [{
      name: "late.rev",
      isLooseningGlobal: () => false,
      review: () => ({ decision: "allow", reason: "late ok" }),
    }],
  });
  assert.ok(getActivePolicy());
  const res = await review({ kind: "custom", cwd: dirs.project, type: "mcp", input: { op: "test" } }, { entry: "lateChain" });
  assert.deepEqual(res, { decision: "allow", reviewer: "late.rev", reason: "late ok" });
});

test("in-flight reviewer cancellation and operator shell state revocation fail closed", async (t) => {
  let resolvePending;
  let notifyStarted;
  let reviewerStarted = new Promise((r) => { notifyStarted = r; });
  registerReviewer({
    name: "slow.rev",
    isLooseningGlobal: () => false,
    review: () => new Promise((resolve) => {
      resolvePending = () => resolve({ decision: "allow", reason: "late allow" });
      notifyStarted();
    }),
  });
  config("global", {
    defaultGroup: "entry",
    groups: {
      entry: {
        reviewerChains: {
          slowChain: { "slow.rev": {} },
        },
        tool: { read: "slowChain" },
        userShell: "slowChain",
        sandbox: "default.sandbox",
      },
    },
  });
  const hooks = new Map();
  const pi = {
    on(event, fn) {
      const list = hooks.get(event) ?? [];
      list.push(fn);
      hooks.set(event, list);
    },
    registerCommand() {},
    registerTool() {},
    getAllTools: () => [],
    getActiveTools: () => [],
    setActiveTools() {},
    appendEntry() {},
    events: { on() {}, emit() {} },
  };
  permission(pi);
  const ctx = {
    cwd: dirs.project,
    mode: "tui",
    hasUI: true,
    ui: { notify() {}, select: async () => "Deny", custom: async () => "Deny" },
    isProjectTrusted: () => false,
  };
  for (const fn of hooks.get("session_start") ?? []) fn({ reason: "startup" }, ctx);
  t.after(() => {
    for (const fn of hooks.get("session_shutdown") ?? []) fn({ reason: "exit" }, ctx);
  });

  // 1. Aborting signal while reviewer is in flight denies even if reviewer resolves allow.
  const controller = new AbortController();
  const reviewPromise = review({ kind: "custom", cwd: dirs.project, type: "mcp", input: {} }, { entry: "slowChain", signal: controller.signal });
  await reviewerStarted;
  controller.abort();
  resolvePending();
  const abortedResult = await reviewPromise;
  assert.equal(abortedResult.decision, "deny");
  assert.match(abortedResult.reason ?? "", /Review cancelled/);

  // 2. State/policy reload while user_bash reviewer is in flight rejects the stale allow.
  reviewerStarted = new Promise((r) => { notifyStarted = r; });
  const userBashHook = (hooks.get("user_bash") ?? [])[0];
  const bashPromise = userBashHook({ command: "echo hi", cwd: dirs.project }, ctx);
  await reviewerStarted;
  // Trigger reload to rotate session state version while review is pending.
  for (const fn of hooks.get("session_start") ?? []) fn({ reason: "reload" }, ctx);
  resolvePending();
  await assert.rejects(bashPromise, /Permission state or working directory changed|Review cancelled/);
});

test("public review() without caller signal denies stale allow on session_shutdown and policy reload", async (t) => {
  let resolvePending;
  let notifyStarted;
  let reviewerStarted = new Promise((r) => { notifyStarted = r; });
  registerReviewer({
    name: "slow.public.rev",
    isLooseningGlobal: () => false,
    review: () => new Promise((resolve) => {
      resolvePending = () => resolve({ decision: "allow", reason: "stale allow" });
      notifyStarted();
    }),
  });
  config("global", {
    defaultGroup: "entry",
    groups: {
      entry: {
        reviewerChains: {
          slowPublic: { "slow.public.rev": {} },
        },
        tool: { read: "slowPublic" },
        sandbox: "default.sandbox",
      },
    },
  });
  const hooks = new Map();
  const emittedDecisions = [];
  const pi = {
    on(event, fn) {
      const list = hooks.get(event) ?? [];
      list.push(fn);
      hooks.set(event, list);
    },
    registerCommand() {},
    registerTool() {},
    getAllTools: () => [],
    getActiveTools: () => [],
    setActiveTools() {},
    appendEntry() {},
    events: {
      on() {},
      emit(name, payload) {
        if (name === "pi-permission-groups:decision") emittedDecisions.push(payload);
      },
    },
  };
  permission(pi);
  const ctx = {
    cwd: dirs.project,
    mode: "tui",
    hasUI: true,
    ui: { notify() {}, select: async () => "Deny", custom: async () => "Deny" },
    isProjectTrusted: () => false,
  };
  for (const fn of hooks.get("session_start") ?? []) fn({ reason: "startup" }, ctx);
  t.after(() => {
    for (const fn of hooks.get("session_shutdown") ?? []) fn({ reason: "exit" }, ctx);
  });

  // (a) Policy reload / session version change while review(request) (no caller signal) is awaiting denies stale allow.
  const reloadPromise = review({ kind: "custom", cwd: dirs.project, type: "mcp", input: { op: "reload" } }, { entry: "slowPublic" });
  await reviewerStarted;
  for (const fn of hooks.get("session_start") ?? []) fn({ reason: "reload" }, ctx);
  resolvePending();
  const reloadResult = await reloadPromise;
  assert.deepEqual(reloadResult, {
    decision: "deny",
    reason: "Review cancelled due to permission state change.",
  });
  assert.equal(emittedDecisions.some((d) => d.decision === "allow"), false);

  // (b) session_shutdown while review(request) (no caller signal) is awaiting denies stale allow.
  reviewerStarted = new Promise((r) => { notifyStarted = r; });
  const shutdownPromise = review({ kind: "custom", cwd: dirs.project, type: "mcp", input: { op: "shutdown" } }, { entry: "slowPublic" });
  await reviewerStarted;
  for (const fn of hooks.get("session_shutdown") ?? []) fn({ reason: "exit" }, ctx);
  resolvePending();
  const shutdownResult = await shutdownPromise;
  assert.deepEqual(shutdownResult, {
    decision: "deny",
    reason: "Review cancelled due to permission state change.",
  });
  assert.equal(emittedDecisions.some((d) => d.decision === "allow"), false);
});

test("bare <type> routes back to referencing group while <group>.<type> routes to exact group", () => {
  registerType({
    name: "netGate",
    validateRules(raw, ctx) {
      const entries = Object.entries(raw);
      return {
        compiled: entries.map(([k, v]) => [k, ctx.resolveTarget(v)]),
        references: entries.map(([, v]) => ctx.resolveTarget(v)).filter((t) => !ctx.isTerminalAction(t)),
      };
    },
    evaluate(compiled, input) {
      const value = typeof input === "object" && input !== null ? String(input.value ?? "") : String(input ?? "");
      return compiled
        .filter(([prefix]) => prefix === "" || value.startsWith(prefix))
        .map(([prefix, target]) => ({ target, specificity: prefix === "" ? [2] : [1, -prefix.length] }));
    },
    isLooseningGlobal: () => false,
  });
  config("global", {
    defaultGroup: "global",
    groups: {
      global: {
        tool: {
          read: "sandbox",
          bash: "global.sandbox",
          "**": "default.tool",
        },
        userShell: "sandbox",
        netGate: { "a.": "allow", "": "deny" },
        sandbox: {
          network: { "gate.example": "netGate", "exact.example": "global.netGate", "": "default.sandbox" },
          filesystem: { "/**": "allowRead", "": "default.sandbox" },
        },
      },
    },
  });
  config("project", {
    defaultGroup: "proj",
    groups: {
      proj: {
        tool: { "**": "global.tool" },
        netGate: { "gate.": "allow", "": "deny" },
        sandbox: {
          network: { "": "global.sandbox" },
          filesystem: { "./extra": "allow", "": "global.sandbox" },
        },
      },
    },
  });

  const policy = loadPolicy(dirs.project, true);
  // Bare "sandbox" in global.tool routes back to proj.sandbox.
  assert.equal(policy("read", { path: "a.txt" }), "proj.sandbox");
  // Bare "sandbox" in default.tool (reached via proj -> global.tool -> default.tool) routes back to proj.sandbox.
  assert.equal(policy("grep", { pattern: "x" }), "proj.sandbox");
  // Explicit "global.sandbox" in global.tool routes to exact global.sandbox.
  assert.equal(policy("bash", { command: "echo hi" }), "global.sandbox");
  // Bare "sandbox" in global.userShell (inherited via omitted proj.userShell) routes back to proj.sandbox.
  assert.equal(policy.userShell(), "proj.sandbox");
  // Bare custom type "netGate" in global.sandbox routes back to proj.netGate; explicit "global.netGate" stays in global.netGate.
  assert.equal(policy.defaultSandbox().domain("gate.example"), "allow");
  assert.equal(policy.defaultSandbox().domain("exact.example"), "deny");
});

test("omitted project <type> routes to global <type>, while declared project tool defaults undeclared tools to review", () => {
  config("global", {
    defaultGroup: "global",
    groups: {
      global: {
        tool: {
          read: "sandbox",
          codemode: "allow",
          "**": "default.tool",
        },
        userShell: "sandbox",
        sandbox: {
          filesystem: { "/**": "allowRead", "": "default.sandbox" },
        },
      },
    },
  });

  // Project omits tool and userShell, defining only sandbox.
  config("project", {
    defaultGroup: "proj",
    groups: {
      proj: {
        sandbox: {
          filesystem: { "./custom": "allow", "": "global.sandbox" },
        },
      },
    },
  });
  let policy = loadPolicy(dirs.project, true);
  assert.equal(policy("read", { path: "a.txt" }), "proj.sandbox");
  assert.equal(policy("write", { path: "a.txt" }), "default.review");
  assert.equal(policy("codemode", {}), "allow");
  assert.equal(policy("unknown_tool", {}), "default.review");
  assert.equal(policy.userShell(), "proj.sandbox");

  // Project declares tool without fallback: undeclared tools default to default.review (not global.tool, not ask).
  config("project", {
    defaultGroup: "projStrict",
    groups: {
      projStrict: {
        tool: {
          read: "sandbox",
        },
      },
    },
  });
  policy = loadPolicy(dirs.project, true);
  // projStrict omits sandbox -> bare "sandbox" routes to global.sandbox.
  assert.equal(policy("read", { path: "a.txt" }), "global.sandbox");
  assert.equal(policy("codemode", {}), "default.review");
  assert.equal(policy("bash", { command: "echo hi" }), "default.review");
  assert.equal(policy.evaluate("tool", { tool: "bash", input: {} })?.target, "default.review");
});

test("userShell defaults to referencing group's sandbox when omitted and supports review, reviewers, and routing", () => {
  registerReviewer({
    name: "shell-rev",
    review: () => ({ decision: "allow" }),
  });

  // 1. Global group omitting userShell and sandbox defaults to bare "sandbox" (not default.sandbox).
  config("global", {
    defaultGroup: "bare",
    groups: {
      bare: { tool: { read: "allow" } },
    },
  });
  let policy = loadPolicy(dirs.project, false);
  assert.equal(policy.userShell(), "sandbox");
  assert.equal(policy.evaluate("userShell", {})?.target, "sandbox");

  // 2. Project omitting userShell while defining proj.sandbox resolves to proj.sandbox
  //    (both when global omits userShell and when global sets userShell: "sandbox").
  config("global", {
    defaultGroup: "global",
    groups: {
      global: { sandbox: { network: "allow" } },
    },
  });
  config("project", {
    defaultGroup: "proj",
    groups: {
      proj: { sandbox: { network: "deny" } },
    },
  });
  policy = loadPolicy(dirs.project, true);
  assert.equal(policy.userShell(), "proj.sandbox");
  assert.equal(policy.evaluate("userShell", {})?.target, "proj.sandbox");

  config("global", {
    defaultGroup: "global",
    groups: {
      global: { userShell: "sandbox", sandbox: { network: "allow" } },
    },
  });
  policy = loadPolicy(dirs.project, true);
  assert.equal(policy.userShell(), "proj.sandbox");

  // 3. Explicit <group>.sandbox in referenced userShell routes to exact group, while bare "sandbox" routes back.
  config("global", {
    defaultGroup: "global",
    groups: {
      global: { userShell: "global.sandbox", sandbox: { network: "allow" } },
    },
  });
  policy = loadPolicy(dirs.project, true);
  assert.equal(policy.userShell(), "global.sandbox");

  config("project", {
    defaultGroup: "proj",
    groups: {
      proj: { userShell: "default.userShell", sandbox: { network: "deny" } },
    },
  });
  policy = loadPolicy(dirs.project, true);
  assert.equal(policy.userShell(), "proj.sandbox");

  // 4. userShell supports reviewer chains and delegation, and rejects bare reviewer names.
  config("global", {
    defaultGroup: "global",
    groups: {
      global: {
        reviewerChains: { shellChain: { "shell-rev": {} } },
        userShell: "shellChain",
        sandbox: { network: "allow" },
      },
      reviewDeleg: { userShell: "global.userShell" },
    },
  });
  config("project", {
    defaultGroup: "proj",
    groups: {
      proj: { sandbox: { network: "deny" } },
    },
  });
  policy = loadPolicy(dirs.project, true);
  assert.equal(policy.userShell(), "global.shellChain");
  assert.equal(policy.evaluate("userShell", {})?.target, "global.shellChain");

  config("project", {
    defaultGroup: "proj",
    groups: {
      proj: { userShell: "reviewDeleg.userShell", sandbox: { network: "deny" } },
    },
  });
  policy = loadPolicy(dirs.project, true);
  assert.equal(policy.userShell(), "global.shellChain");
  assert.equal(policy.evaluate("userShell", {})?.target, "global.shellChain");

  config("global", {
    defaultGroup: "badRevShell",
    groups: {
      badRevShell: {
        reviewerChains: { shellChain: { "shell-rev": {} } },
        userShell: "shell-rev",
      },
    },
  });
  assert.throws(() => loadPolicy(dirs.project, false), /unknown policy target "shell-rev"/);

  // 5. userShell still rejects routing to bare "tool" or "<group>.tool".
  config("global", {
    defaultGroup: "badShell",
    groups: { badShell: { userShell: "tool" } },
  });
  assert.throws(() => loadPolicy(dirs.project, false), /userShell cannot route to tool policy "tool"/);
  config("global", {
    defaultGroup: "badShell",
    groups: { badShell: { userShell: "default.tool" } },
  });
  assert.throws(() => loadPolicy(dirs.project, false), /userShell cannot route to tool policy "default\.tool"/);
});

test("sandbox rejects routing to tool, userShell, <group>.tool, and <group>.userShell directly and indirectly", () => {
  registerType({ ...createPrefixType("sbBridge"), isLooseningGlobal: () => false });

  // Direct sandbox -> bare tool / userShell and explicit <group>.tool / <group>.userShell (both shorthand and resource map).
  for (const [target, expected] of [
    ["tool", /sandbox cannot route to tool policy "tool"/],
    ["userShell", /sandbox cannot route to userShell policy "userShell"/],
    ["default.tool", /sandbox cannot route to tool policy "default\.tool"/],
    ["default.userShell", /sandbox cannot route to userShell policy "default\.userShell"/],
  ]) {
    config("global", { defaultGroup: "bad", groups: { bad: { sandbox: target } } });
    assert.throws(() => loadPolicy(dirs.project, false), expected);
    config("global", { defaultGroup: "bad", groups: { bad: { sandbox: { network: target } } } });
    assert.throws(() => loadPolicy(dirs.project, false), expected);
    config("global", { defaultGroup: "bad", groups: { bad: { sandbox: { filesystem: { "./**": target } } } } });
    assert.throws(() => loadPolicy(dirs.project, false), expected);
  }

  // Indirect sandbox -> bare custom type (including project fallback to global custom type) -> tool / userShell / <group>.tool / <group>.userShell.
  for (const [target, expected] of [
    ["tool", /sandbox cannot route to tool policy "tool"/],
    ["userShell", /sandbox cannot route to userShell policy "userShell"/],
    ["default.tool", /sandbox cannot route to tool policy "default\.tool"/],
    ["default.userShell", /sandbox cannot route to userShell policy "default\.userShell"/],
  ]) {
    config("global", {
      defaultGroup: "g",
      groups: { g: { sbBridge: { "": target }, sandbox: { network: "sbBridge" } } },
    });
    assert.throws(() => loadPolicy(dirs.project, false), expected);

    config("global", {
      defaultGroup: "g",
      groups: { g: { sbBridge: { "": target } } },
    });
    config("project", {
      defaultGroup: "p",
      groups: { p: { sandbox: { network: "sbBridge" } } },
    });
    assert.throws(() => loadPolicy(dirs.project, true), expected);
  }
});

test("sandboxTarget preserves project referencingGroup when handing off inherited global sandbox", () => {
  registerType({
    name: "netGate",
    validateRules(raw) {
      return { compiled: { target: raw.target }, references: [raw.target] };
    },
    evaluate(compiled) {
      return [{ target: compiled.target, specificity: [0] }];
    },
    isLooseningGlobal(projectCompiled, globalCompiled) {
      return projectCompiled.target === "allow" && globalCompiled?.target === "deny";
    },
  });
  config("global", {
    defaultGroup: "g",
    groups: {
      g: {
        netGate: { target: "allow" },
        sandbox: { network: "netGate" },
      },
    },
  });
  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        netGate: { target: "deny" },
      },
    },
  });

  const policy = loadPolicy(dirs.project, true);
  assert.equal(policy.userShell(), "g.sandbox");
  assert.equal(policy.defaultSandbox().domain("example.com"), "deny");
  assert.equal(policy.sandboxTarget(policy.userShell()).domain("example.com"), "deny");
});

test("cycle validation detects cross-group bare-type cycles matching runtime routing", () => {
  registerType({ ...createPrefixType("gate"), isLooseningGlobal: () => false });

  // Global cross-group bare-type cycle: g.sandbox -> h.gate -> bare "sandbox" (resolves to g.sandbox).
  config("global", {
    defaultGroup: "g",
    groups: {
      g: { sandbox: { network: "h.gate" } },
      h: { gate: { "": "sandbox" } },
    },
  });
  assert.throws(() => loadPolicy(dirs.project, false), /cycle involving/);

  // Project-inherited cycle: g.sandbox -> bare "gate" -> p.gate -> bare "sandbox" (resolves to g.sandbox).
  config("global", {
    defaultGroup: "g",
    groups: {
      g: {
        gate: { "": "allow" },
        sandbox: { network: "gate" },
      },
    },
  });
  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        gate: { "": "sandbox" },
      },
    },
  });
  assert.throws(() => loadPolicy(dirs.project, true), /cycle involving/);
});

test("userShell can route to bare and explicit custom policy types while rejecting transitive tool routes", () => {
  const makeCmdFilterType = (name) => ({
    name,
    isLooseningGlobal: () => false,
    validateRules(rules, ctx) {
      const entries = Object.entries(rules);
      const refs = [];
      for (const [, rawTarget] of entries) {
        const dest = ctx.resolveTarget(rawTarget);
        if (!ctx.isTerminalAction(dest)) refs.push(dest);
      }
      return { compiled: entries.map(([k, v]) => [k, ctx.resolveTarget(v)]), references: refs };
    },
    evaluate(compiled, input) {
      const command = typeof input === "object" && input !== null ? String(input.command ?? "") : String(input ?? "");
      return compiled
        .filter(([prefix]) => prefix === "" || command.startsWith(prefix))
        .map(([prefix, target]) => ({ target, specificity: prefix === "" ? [2] : [1, -prefix.length] }));
    },
  });
  registerTypes([makeCmdFilterType("shellFilter"), makeCmdFilterType("shellHop")]);

  // 1. Direct bare and explicit custom targets work, including project group omitting userShell or custom type.
  config("global", {
    defaultGroup: "base",
    groups: {
      shared: {
        shellFilter: { "echo ": "allow", "": "sandbox" },
      },
      base: {
        userShell: "shellFilter",
        shellFilter: { "ls": "allow", "": "default.sandbox" },
        sandbox: { network: "deny", filesystem: { "./**": "allow" } },
      },
      explicit: {
        userShell: "shared.shellFilter",
        sandbox: { network: "deny", filesystem: { "./**": "allow" } },
      },
    },
  });
  const globalPolicy = loadPolicy(dirs.project, false);
  assert.equal(globalPolicy.userShell(), "base.shellFilter");
  assert.equal(globalPolicy.evaluateTarget("explicit.userShell", {})?.target, "shared.shellFilter");

  // Project group omitting custom type falls back to global default group's custom type.
  config("project", {
    defaultGroup: "proj",
    groups: {
      proj: {
        userShell: "shellFilter",
      },
    },
  });
  const projFallbackCustom = loadPolicy(dirs.project, true);
  assert.equal(projFallbackCustom.userShell(), "base.shellFilter");

  // Project group omitting userShell inherits global userShell ("shellFilter") which resolves to proj.shellFilter.
  config("project", {
    defaultGroup: "proj2",
    groups: {
      proj2: {
        shellFilter: { "pwd": "allow", "": "deny" },
      },
    },
  });
  const projFallbackShell = loadPolicy(dirs.project, true);
  assert.equal(projFallbackShell.userShell(), "proj2.shellFilter");

  // 2. Transitive rejection: userShell -> custom -> tool (explicit and bare).
  config("project", { groups: {} });
  config("global", {
    groups: {
      toTool: { shellFilter: { "": "default.tool" } },
      viaHop: { shellHop: { "": "toTool.shellFilter" } },
      badShellExplicit: { userShell: "viaHop.shellHop" },
    },
  });
  assert.throws(() => loadPolicy(dirs.project, false), /userShell cannot route to tool/);

  config("global", {
    groups: {
      badShellBareTool: {
        shellFilter: { "": "tool" },
        userShell: "shellFilter",
      },
    },
  });
  assert.throws(() => loadPolicy(dirs.project, false), /userShell cannot route to tool/);

  // 3. Transitive rejection via project -> global fallback for bare custom type.
  config("global", {
    defaultGroup: "gBase",
    groups: {
      gBase: {
        shellFilter: { "": "default.tool" },
      },
    },
  });
  config("project", {
    defaultGroup: "pBad",
    groups: {
      pBad: {
        userShell: "shellFilter",
      },
    },
  });
  assert.throws(() => loadPolicy(dirs.project, true), /userShell cannot route to tool/);

  // 4. Transitive rejection when project omits userShell (inheriting global userShell -> bare custom) and defines custom -> tool.
  config("global", {
    defaultGroup: "gShell",
    groups: {
      gShell: {
        userShell: "shellFilter",
        shellFilter: { "": "allow" },
      },
    },
  });
  config("project", {
    defaultGroup: "pBad2",
    groups: {
      pBad2: {
        shellFilter: { "": "default.tool" },
      },
    },
  });
  assert.throws(() => loadPolicy(dirs.project, true), /userShell cannot route to tool/);
});

test("user_bash routes through custom policy type to allow, deny, review, sandbox, and fails closed on unmatched", async (t) => {
  const seenInputs = [];
  registerType({
    name: "cmdGate",
    validateRules(rules, ctx) {
      const entries = Object.entries(rules);
      const refs = [];
      for (const [, rawTarget] of entries) {
        const dest = ctx.resolveTarget(rawTarget);
        if (!ctx.isTerminalAction(dest)) refs.push(dest);
      }
      return { compiled: entries.map(([k, v]) => [k, ctx.resolveTarget(v)]), references: refs };
    },
    evaluate(compiled, input) {
      seenInputs.push(input);
      const command = typeof input === "object" && input !== null ? String(input.command ?? "") : "";
      return compiled
        .filter(([prefix]) => command.startsWith(prefix))
        .map(([prefix, target]) => ({ target, specificity: [1, -prefix.length] }));
    },
  });

  const reviewerCalls = [];
  registerReviewer({
    name: "shell.rev",
    isLooseningGlobal: () => false,
    review(_cfg, request) {
      reviewerCalls.push(request);
      return { decision: "allow", reason: "approved by shell.rev" };
    },
  });

  config("global", {
    defaultGroup: "entry",
    groups: {
      altSb: {
        sandbox: { network: "deny", filesystem: { "./**": "allow" } },
      },
      entry: {
        reviewerChains: {
          shellReview: { "shell.rev": {} },
        },
        userShell: "cmdGate",
        cmdGate: {
          "allow-cmd": "allow",
          "deny-cmd": "deny",
          "review-cmd": "shellReview",
          "bare-sb-cmd": "sandbox",
          "explicit-sb-cmd": "altSb.sandbox",
        },
        sandbox: { network: "deny", filesystem: { "./**": "allow" } },
      },
    },
  });

  const hooks = new Map();
  const decisions = [];
  const pi = {
    on(event, fn) {
      const list = hooks.get(event) ?? [];
      list.push(fn);
      hooks.set(event, list);
    },
    registerCommand() {},
    registerTool() {},
    getAllTools: () => [],
    getActiveTools: () => [],
    setActiveTools() {},
    appendEntry() {},
    events: {
      on() {},
      emit(channel, payload) {
        if (channel === "pi-permission-groups:decision") decisions.push(payload);
      },
    },
  };
  permission(pi);
  const ctx = {
    cwd: dirs.project,
    mode: "tui",
    hasUI: true,
    ui: { notify() {}, select: async () => "Deny", custom: async () => "Deny" },
    isProjectTrusted: () => false,
  };
  for (const fn of hooks.get("session_start") ?? []) fn({ reason: "startup" }, ctx);
  t.after(() => {
    for (const fn of hooks.get("session_shutdown") ?? []) fn({ reason: "exit" }, ctx);
  });

  const userBashHook = (hooks.get("user_bash") ?? [])[0];

  // 1. allow
  const allowRes = await userBashHook({ command: "allow-cmd foo", cwd: dirs.project }, ctx);
  assert.equal(allowRes, undefined);
  assert.deepEqual(seenInputs.at(-1), { command: "allow-cmd foo", cwd: dirs.project });

  // 2. deny
  await assert.rejects(
    userBashHook({ command: "deny-cmd foo", cwd: dirs.project }, ctx),
    /Permission policy denied the operator shell/,
  );

  // 3. review -> invokes reviewer chain
  reviewerCalls.length = 0;
  const reviewRes = await userBashHook({ command: "review-cmd foo", cwd: dirs.project }, ctx);
  assert.equal(reviewRes, undefined);
  assert.equal(reviewerCalls.length, 1);
  assert.equal(reviewerCalls[0].command, "review-cmd foo");

  // 4. bare sandbox -> returns sandboxed operations without prompting
  const bareSbRes = await userBashHook({ command: "bare-sb-cmd foo", cwd: dirs.project }, ctx);
  assert.equal(typeof bareSbRes?.operations?.exec, "function");

  // 5. explicit <group>.sandbox -> returns sandboxed operations without prompting
  const explicitSbRes = await userBashHook({ command: "explicit-sb-cmd foo", cwd: dirs.project }, ctx);
  assert.equal(typeof explicitSbRes?.operations?.exec, "function");

  // 6. unmatched command (custom type returns undefined) -> fails closed and emits error deny
  decisions.length = 0;
  await assert.rejects(
    userBashHook({ command: "unmatched-cmd", cwd: dirs.project }, ctx),
    /Permission policy denied the operator shell/,
  );
  assert.equal(decisions.length, 1);
  assert.equal(decisions[0].decision, "deny");
  assert.equal(decisions[0].source, "error");
});

test("omitted defaultGroup selects the first declared group and still enforces project loosening checks", () => {
  registerType({
    ...createPrefixType("guarded"),
    isLooseningGlobal: (projectCompiled, globalCompiled) => {
      if (!globalCompiled) return false;
      return !projectCompiled.some(([k, v]) => k === "secret" && v === "deny");
    },
  });

  // 1. Global with omitted defaultGroup and empty groups falls through to built-in "default".
  config("global", { groups: {} });
  assert.equal(loadPolicy(dirs.project, false).defaultGroup, "default");

  // 2. Global with omitted defaultGroup selects the first declared group.
  config("global", {
    groups: {
      firstGlobal: { tool: { read: "allow" }, guarded: { secret: "deny" } },
      secondGlobal: { tool: { read: "deny" } },
    },
  });
  let policy = loadPolicy(dirs.project, false);
  assert.equal(policy.defaultGroup, "firstGlobal");
  assert.equal(policy("read", {}), "allow");

  // 3. Project with omitted defaultGroup and empty/omitted groups inherits global's defaultGroup.
  config("project", { groups: {} });
  policy = loadPolicy(dirs.project, true);
  assert.equal(policy.defaultGroup, "firstGlobal");

  // 4. Project with omitted defaultGroup selects its first declared group.
  config("project", {
    groups: {
      firstProject: { tool: { write: "allow" } },
      secondProject: { tool: { write: "deny" } },
    },
  });
  policy = loadPolicy(dirs.project, true);
  assert.equal(policy.defaultGroup, "firstProject");
  assert.equal(policy("write", {}), "allow");

  // 5. Explicit defaultGroup still takes precedence over first declared group.
  config("project", {
    defaultGroup: "secondProject",
    groups: {
      firstProject: { tool: { write: "allow" } },
      secondProject: { tool: { write: "deny" } },
    },
  });
  policy = loadPolicy(dirs.project, true);
  assert.equal(policy.defaultGroup, "secondProject");
  assert.equal(policy("write", {}), "deny");

  // 6. Implicit project defaultGroup cannot bypass custom-type loosening checks.
  config("project", {
    groups: {
      looseProject: { guarded: { secret: "allow" } },
    },
  });
  assert.throws(
    () => loadPolicy(dirs.project, true),
    /project config loosens global policy for type "guarded"/,
  );
});

test("universal fallback key targeting same-type <group>.<type> behaves like inline rules", () => {
  registerReviewer({
    name: "fb.rev",
    isLooseningGlobal: () => false,
    review: () => ({ decision: "fallback" }),
  });

  // 1. sandbox.filesystem universal fallback "" preserves exactLiteral (hasExactLiteralReadAsk),
  //    filesystemRoots with bare chain fallback, and specificity vs local rules.
  config("global", {
    defaultGroup: "entry",
    groups: {
      base: {
        sandbox: {
          filesystem: {
            "./secret.txt": "ask",
            "./deep/file.txt": "deny",
            "": "review",
          },
          network: {
            "exact.example.com": "allow",
            "*.example.com": "deny",
          },
        },
        tool: {
          read: "sandbox",
          write: "review",
          bash: { "git status": "allow", "": "ask" },
        },
      },
      entry: {
        reviewerChains: {
          review: { "fb.rev": {} },
        },
        tool: {
          edit: "allow",
          "": "base.tool",
        },
        sandbox: {
          filesystem: {
            "./**": "allow",
            "": "base.sandbox",
          },
          network: {
            "other.test": "allow",
            "": "base.sandbox",
          },
        },
      },
    },
  });

  const delegated = loadPolicy(dirs.project, false);
  const sb = delegated.defaultSandbox();
  // Tool delegation via "" resolves bare "sandbox" and bare "review" in referencing group "entry".
  assert.equal(delegated("read", { path: "a.txt" }), "entry.sandbox");
  assert.equal(delegated("write", { path: "a.txt" }), "entry.review");
  assert.equal(delegated("bash", { command: "git status" }), "allow");
  assert.equal(delegated("bash", { command: "rm -rf /" }), "ask");
  assert.equal(delegated("edit", { path: "a.txt" }), "allow");

  // Sandbox filesystem delegation via "" preserves exactLiteral and specificity against "./**": "allow".
  const secretPath = join(dirs.project, "secret.txt");
  const deepPath = join(dirs.project, "deep", "file.txt");
  assert.equal(sb.path([secretPath], true, "read"), "ask");
  assert.equal(sb.hasExactLiteralReadAsk(secretPath), true);
  assert.equal(sb.path([deepPath], true, "read"), "deny");
  // Bare "review" in delegated "" fallback still emits "/" root in filesystemRoots and resolves to entry.review.
  assert.ok(sb.filesystemRoots().includes("/"));
  assert.equal(sb.path(["/outside-workspace"], true, "read"), "entry.review");

  // Sandbox network delegation via "" preserves exact vs wildcard specificity.
  assert.equal(sb.domain("exact.example.com"), "allow");
  assert.equal(sb.domain("sub.example.com"), "deny");
  assert.equal(sb.domain("other.test"), "allow");
});

test("sandbox non-filesystem custom type returning denyWrite fails closed with PolicyConfigurationError", () => {
  registerType({
    name: "netGate",
    terminalActions: ["allow", "deny", "ask", "allowRead", "denyWrite"],
    validateRules(raw) {
      return { compiled: { action: raw.action }, references: [] };
    },
    evaluate(compiled) {
      return [{ target: compiled.action, specificity: [0] }];
    },
    isLooseningGlobal: () => false,
  });

  config("global", {
    defaultGroup: "g",
    groups: {
      g: {
        netGate: { action: "denyWrite" },
        sandbox: {
          network: { "example.com": "netGate" },
          unauthenticatedSocksProxy: { "127.0.0.1:45678": "netGate" },
        },
      },
    },
  });

  const sb = loadPolicy(dirs.project, false).defaultSandbox();
  assert.throws(() => sb.domain("example.com"), /denyWrite is only valid in sandbox filesystem rules/);
  assert.throws(() => sb.unauthenticatedSocksEndpointDecision()("127.0.0.1:45678"), /denyWrite is only valid in sandbox filesystem rules/);
});

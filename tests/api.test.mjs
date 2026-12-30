import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { registerHooks } from "node:module";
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
  registerSlashCommand,
  registerType,
  registerTypes,
  review,
} from "../extensions/api.ts";
import permission from "../extensions/permission.ts";
import { requestScopedApproval, serveApprovals } from "../extensions/approval-relay.ts";
import { emptySessionRules, getProjectConfigHashes, getTrustedProjectHashes, inspectProjectPolicyLoosening, loadPolicy, PolicyConfigurationError, ProjectPolicyLooseningError, removeTrustedProjectHashes, saveTrustedProjectHashes, updateSessionRules } from "../extensions/policy.ts";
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

test("session tool rules do not shadow __session__ group, support tool/sandbox delegation, and fail closed on unsupported or unknown targets", () => {
  config("global", {
    defaultGroup: "__session__",
    groups: {
      __session__: {
        tool: { read: "default.sandbox", write: "allow" },
        userShell: "allow",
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
      ["bash", "__session__.userShell"],
      ["write", "__session__.tool"],
      ["grep", "__session__.sandbox"],
    ],
  };
  assert.equal(policy("read", { path: "a.txt" }, badSession), "deny");
  assert.equal(policy("bash", { command: "echo hi" }, badSession), "deny");
  assert.equal(policy("write", { path: "a.txt", content: "x" }, badSession), "allow");
  assert.equal(policy("grep", { path: "." }, badSession), "__session__.sandbox");

  const updated = updateSessionRules(emptySessionRules(dirs.project), ["set", "tool", "read", "__session__.sandbox"], policy.sessionRuleOptions());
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
  const session = updateSessionRules(emptySessionRules(dirs.project), ["set", "tool", "read", "deny"], policy.sessionRuleOptions());
  assert.equal(policy.evaluate("tool", { tool: "read", input: { path: "a.txt" } }, { session })?.target, "deny");
  assert.equal(policy.evaluate("userShell", {})?.target, "custom.sandbox");
  const shellSession = updateSessionRules(emptySessionRules(dirs.project), ["set", "userShell", "allow"], policy.sessionRuleOptions());
  assert.equal(policy.evaluate("userShell", {}, { session: shellSession })?.target, "allow");
  assert.equal(policy.evaluate("sandbox", { resource: "network", value: "example.com" })?.target, "allow");
  assert.equal(policy.evaluate("sandbox", { resource: "network", value: "other.com" })?.target, "deny");
  const netSession = updateSessionRules(emptySessionRules(dirs.project), ["set", "sandbox.network", "other.com", "allow"], policy.sessionRuleOptions());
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

test("/permission-groups slash command supports extension-registered types under get/set and custom subcommands via registerSlashCommand", async () => {
  const executed = [];
  registerType(createPrefixType("mcp", "ext.mcp"));
  registerGroup("ext", { mcp: { "github:": "allow", "": "ask" } });
  registerSlashCommand({
    name: "mcp-admin",
    completions(prefix) {
      return ["status", "clear"].filter((c) => c.startsWith(prefix));
    },
    execute(words, ctx) {
      executed.push({ words: [...words], cwd: ctx.cwd, mcpEnforced: ctx.enforcement.mcp });
      return `MCP admin: ${words.join(" ")}`;
    },
  });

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
  assert.ok(topCompletions.some((c) => c.label === "get"));
  assert.ok(topCompletions.some((c) => c.label === "set"));
  assert.ok(topCompletions.some((c) => c.label === "mcp-admin"));
  assert.ok(!topCompletions.some((c) => c.label === "mcp"));
  const setScopeCompletions = cmd.getArgumentCompletions("set ");
  assert.ok(setScopeCompletions.some((c) => c.label === "mcp"));
  const getScopeCompletions = cmd.getArgumentCompletions("get ");
  assert.ok(getScopeCompletions.some((c) => c.label === "mcp"));
  const mcpSetCompletions = cmd.getArgumentCompletions("set mcp ");
  assert.deepEqual(mcpSetCompletions.map((c) => c.label), ["yolo", "enforce"]);

  const notifications = [];
  const ctx = {
    cwd: dirs.project,
    hasUI: true,
    ui: { notify: (msg, level) => notifications.push([msg, level]) },
    isProjectTrusted: () => false,
  };
  for (const fn of hooks.get("session_start") ?? []) fn({ reason: "startup" }, ctx);

  await cmd.handler("set mcp yolo", ctx);
  assert.match(notifications.at(-1)[0], /YOLO mode: mcp enforcement is off/);
  assert.equal(isTypeEnforced("mcp"), false);
  assert.equal(getEnforcement().mcp, false);
  await cmd.handler("get mcp", ctx);
  assert.match(notifications.at(-1)[0], /mcp \(yolo\) -> ext\.mcp/);
  await cmd.handler("get mcp github:issues", ctx);
  assert.match(notifications.at(-1)[0], /mcp github:issues \(yolo\) -> allow/);

  await cmd.handler("mcp-admin status", ctx);
  assert.equal(executed.length, 1);
  assert.deepEqual(executed[0].words, ["status"]);
  assert.equal(executed[0].mcpEnforced, false);
  assert.equal(notifications.at(-1)[0], "MCP admin: status");

  await cmd.handler("set mcp enforce", ctx);
  assert.match(notifications.at(-1)[0], /Enforcing mcp permissions/);
  assert.equal(isTypeEnforced("mcp"), true);
  assert.equal(getEnforcement().mcp, true);
  await cmd.handler("mcp-admin clear", ctx);
  assert.equal(executed[1].mcpEnforced, true);

  // Aggregate sandbox enforcement reflects set sandbox yolo / enforce (both sync snapshot and live async query).
  assert.equal(isTypeEnforced("sandbox"), true);
  await cmd.handler("set sandbox yolo", ctx);
  assert.equal(isTypeEnforced("sandbox"), false);
  assert.equal(getEnforcement().sandbox, false);
  assert.equal((await getLiveEnforcement()).sandbox, false);
  await cmd.handler("set sandbox enforce", ctx);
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
  await cmd.handler("set sandbox yolo", ctx);
  await cmd.handler("set mcp yolo", ctx);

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
       isHuman: true,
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
      isHuman: false,
      review: () => ({ decision: "allow" }),
    },
  ]);
  const snapshot = listReviewers();
  assert.deepEqual([...snapshot.keys()], ["ext.rev1", "ext.rev2"]);
  assert.ok(Object.isFrozen(snapshot.get("ext.rev1")));
  assert.equal(snapshot.get("ext.rev1")?.isHuman, true);
  assert.equal(snapshot.get("ext.rev2")?.isHuman, false);

  // Must provide boolean isHuman.
  assert.throws(() => registerReviewer({ name: "ext.missingHuman", review: () => ({ decision: "allow" }) }), /isHuman: expected a boolean/);
  assert.throws(() => registerReviewer({ name: "ext.badHuman", isHuman: "yes", review: () => ({ decision: "allow" }) }), /isHuman: expected a boolean/);

  // Cannot redefine built-in or already-registered reviewers, or use reserved reviewer names (^ / $ / prototype).
  assert.throws(() => registerReviewer({ name: "pi2.nvim", isHuman: true, review: () => ({ decision: "allow" }) }), /cannot redefine reviewer/);
  assert.throws(() => registerReviewer({ name: "ext.rev1", isHuman: true, review: () => ({ decision: "allow" }) }), /cannot redefine reviewer/);
  for (const reserved of ["^", "$", "__proto__", "constructor", "prototype"]) {
    assert.throws(() => registerReviewer({ name: reserved, isHuman: true, review: () => ({ decision: "allow" }) }), /reserved name/);
  }

  // Reviewers occupy a separate namespace from targets (<group>.<type>, <type>, builtin actions, and reviewer chains).
  registerReviewer({ name: "default.tool", isHuman: false, review: () => ({ decision: "allow" }) });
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
      isHuman: true,
      validateConfig(cfg, ctx) {
        if (typeof cfg.tag !== "string") throw new Error(`${ctx.location}.tag: expected string`);
        return { tag: cfg.tag };
      },
      compareConfigStrictness: (cfg, baseline) => (!baseline ? "incomparable" : cfg.tag === baseline.tag ? "equal" : "incomparable"),
      review: () => ({ decision: "fallback" }),
    },
    {
      name: "r2",
      isHuman: true,
      compareConfigStrictness: (cfg, baseline) => (!baseline ? "incomparable" : Boolean(cfg.loose) ? "looser" : "equal"),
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
  const scoped = loadPolicy(dirs.project, true, { allowProjectLoosening: true });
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

test("type and reviewer compareConfigStrictness APIs enforce strict fail-closed project rules and chain tie-breaks", () => {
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
      // Intentionally omits compareConfigStrictness.
    },
    {
      name: "checkedType",
      terminalActions: ["allow", "deny", "ask"],
      validateRules(rules) {
        return { compiled: rules };
      },
      evaluate: () => [],
      compareConfigStrictness(compiled, baseline, ctx) {
        seenTypeChecks.push({ compiled, baseline, ctx });
        if (!baseline) return "incomparable";
        if (compiled?.level > baseline.level) return "looser";
        return compiled?.level < baseline.level ? "stricter" : "equal";
      },
    },
  ]);

  registerReviewers([
    {
      name: "revNoCheck",
      isHuman: true,
      review: () => ({ decision: "fallback" }),
      // Intentionally omits compareConfigStrictness.
    },
    {
      name: "revChecked",
      isHuman: true,
      validateConfig: (cfg) => ({ threshold: cfg.threshold ?? 0.5 }),
      compareConfigStrictness(cfg, baseline, ctx) {
        seenReviewerChecks.push({ cfg, baseline, ctx });
        if (!baseline) return "incomparable";
        if (cfg.threshold < baseline.threshold) return "looser";
        return cfg.threshold > baseline.threshold ? "stricter" : "equal";
      },
      review: () => ({ decision: "fallback" }),
    },
    {
      name: "revExtra",
      isHuman: true,
      compareConfigStrictness: () => "equal",
      review: () => ({ decision: "fallback" }),
    },
  ]);

  // Type without compareConfigStrictness is ALWAYS rejected in project config, even when project loosening is trusted.
  config("global", {
    defaultGroup: "g",
    groups: { g: { strictType: { level: 1 } } },
  });
  config("project", {
    defaultGroup: "p",
    groups: { p: { strictType: { level: 0 } } },
  });
  saveTrustedProjectHashes(dirs.project, getProjectConfigHashes(dirs.project).hashes);
  assert.throws(() => loadPolicy(dirs.project, true), /does not implement compareConfigStrictness/);
  removeTrustedProjectHashes(dirs.project);

  // Type WITH compareConfigStrictness: tightening is allowed without loosening trust; loosening requires trusted hashes.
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
  assert.deepEqual(seenTypeChecks[0].baseline, { level: 2 });
  assert.deepEqual(seenTypeChecks[0].compiled, { level: 1 });
  assert.equal(seenTypeChecks[0].ctx.baselineTarget, "g.checkedType");
  assert.equal(seenTypeChecks[0].ctx.target, "p.checkedType");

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
          pModelLoose: { "ai-reviewer": { model: "openai/gpt-5", failureMode: "defer", minConfidence: 0.7 } },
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
          pModelLoose: { "ai-reviewer": { model: "openai/gpt-5", failureMode: "defer", minConfidence: 0.7 } },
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
    { name: "p1", isHuman: false, compareConfigStrictness: () => "equal", review: () => ({ decision: "fallback" }) },
    { name: "p2", isHuman: false, compareConfigStrictness: () => "equal", review: () => ({ decision: "fallback" }) },
    { name: "mid1", isHuman: false, compareConfigStrictness: () => "equal", review: () => ({ decision: "fallback" }) },
    { name: "mid2", isHuman: false, compareConfigStrictness: () => "equal", review: () => ({ decision: "fallback" }) },
    { name: "a1", isHuman: false, compareConfigStrictness: () => "equal", review: () => ({ decision: "fallback" }) },
    { name: "a2", isHuman: false, compareConfigStrictness: () => "equal", review: () => ({ decision: "fallback" }) },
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
        isHuman: false,
        review() {
          invoked.push("10");
          return { decision: "deny", reason: "denied by 10" };
        },
      },
      {
        name: "2",
        isHuman: false,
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
        isHuman: false,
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
        isHuman: false,
        review(cfg, req) {
          calls.push({ reviewer: "audit.second", cfg, req });
          if (req.kind === "tool" && req.tool === "second_tool") return { decision: "allow" };
          if (req.kind === "userShell" && req.command === "echo ok") return { decision: "allow" };
          return { decision: "fallback" };
        },
      },
      {
        name: "audit.toSandbox",
        isHuman: false,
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
      isHuman: false,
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
      isHuman: false,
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
    isHuman: false,
    compareConfigStrictness: () => "equal",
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
      isHuman: false,
      compareConfigStrictness: () => "equal",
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
    isHuman: false,
    compareConfigStrictness: () => "equal",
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
    isHuman: false,
    compareConfigStrictness: () => "equal",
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
    compareConfigStrictness: () => "equal",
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

  const policy = loadPolicy(dirs.project, true, { allowProjectLoosening: true });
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
    isHuman: false,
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
  registerType({ ...createPrefixType("sbBridge"), compareConfigStrictness: () => "equal" });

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
    compareConfigStrictness(compiled, baseline) {
      if (compiled.target === "allow" && baseline?.target === "deny") return "looser";
      return compiled.target === baseline?.target ? "equal" : "stricter";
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
  registerType({ ...createPrefixType("gate"), compareConfigStrictness: () => "equal" });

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
    compareConfigStrictness: () => "equal",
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
  assert.equal(projFallbackShell.userShell(), "base.shellFilter");
  assert.equal(loadPolicy(dirs.project, true, { allowProjectLoosening: true }).userShell(), "proj2.shellFilter");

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
    isHuman: false,
    compareConfigStrictness: () => "equal",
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
    compareConfigStrictness: (compiled, baseline) => {
      if (!baseline) return "equal";
      return !compiled.some(([k, v]) => k === "secret" && v === "deny") ? "looser" : "equal";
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

  // 4. Project with omitted defaultGroup selects its first declared group (clamped when untrusted, allowed when loosening is trusted).
  config("project", {
    groups: {
      firstProject: { tool: { write: "allow" } },
      secondProject: { tool: { write: "deny" } },
    },
  });
  policy = loadPolicy(dirs.project, true);
  assert.equal(policy.defaultGroup, "firstProject");
  assert.equal(policy("write", {}), "default.review");
  assert.equal(loadPolicy(dirs.project, true, { allowProjectLoosening: true })("write", {}), "allow");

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
    isHuman: false,
    compareConfigStrictness: () => "equal",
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
    compareConfigStrictness: () => "equal",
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

test("different custom routes on userShell and sandbox.network fail closed in loosening inspection and runtime clamping", async () => {
  registerType({
    name: "r2Filter",
    validateRules(raw) {
      return { compiled: { action: raw.action }, references: [] };
    },
    evaluate(compiled) {
      return [{ target: compiled.action, specificity: [0] }];
    },
    compareConfigStrictness: () => "equal",
  });

  config("global", {
    defaultGroup: "g",
    groups: {
      g: {
        r2Filter: { action: "deny" },
        userShell: "g.r2Filter",
        sandbox: { network: { "target.example": "g.r2Filter" } },
      },
      relaxed: {
        r2Filter: { action: "allow" },
        userShell: "relaxed.r2Filter",
        sandbox: { network: { "target.example": "relaxed.r2Filter" } },
      },
    },
  });
  config("project", {
    defaultGroup: "proj",
    groups: {
      proj: {
        userShell: "relaxed.r2Filter",
        sandbox: { network: { "target.example": "relaxed.r2Filter" } },
      },
    },
  });

  // Inspection must flag switching from g.r2Filter to relaxed.r2Filter as loosening.
  const inspection = inspectProjectPolicyLoosening(dirs.project, true);
  assert.equal(inspection.status, "prompt_required");

  // Unapproved runtime policy clamps userShell and sandbox.network back to global's deny.
  const clamped = loadPolicy(dirs.project, true);
  assert.equal(clamped.userShell(), "g.r2Filter");
  assert.equal(clamped.defaultSandbox().domain("target.example"), "deny");

  // When loosening is explicitly approved, project's relaxed.r2Filter takes effect.
  const approved = loadPolicy(dirs.project, true, { allowProjectLoosening: true });
  assert.equal(approved.userShell(), "relaxed.r2Filter");
  assert.equal(approved.defaultSandbox().domain("target.example"), "allow");

  // Full extension user_bash execution enforces global's deny (not relaxed's allow).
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
  await assert.rejects(
    () => handlers.get("user_bash")?.({ command: "echo hi", cwd: dirs.project, excludeFromContext: false }, ctx),
    /denied/i,
  );
  await handlers.get("session_shutdown")?.({ reason: "quit" }, ctx);
});

test("evaluateTarget on explicit sandbox preserves referencingGroup namespace even when project config is present", () => {
  registerReviewer({
    name: "alt-rev",
    isHuman: false,
    validateConfig() { return {}; },
    async review() { return { decision: "allow" }; },
  });
  config("global", {
    defaultGroup: "default",
    groups: {
      alt: {
        reviewerChains: {
          review: { "alt-rev": {} },
        },
        sandbox: {
          network: { "example.com": "review" },
          filesystem: { "./target.txt": "review" },
          unixSockets: { "/tmp/alt.sock": "review" },
          unauthenticatedSocksProxy: { "127.0.0.1:45678": "review" },
        },
      },
    },
  });
  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        sandbox: {
          filesystem: { "": "default.sandbox", "./extra": "deny" },
        },
      },
    },
  });

  for (const trusted of [false, true]) {
    const policy = loadPolicy(dirs.project, trusted);
    assert.equal(
      policy.evaluateTarget("alt.sandbox", { resource: "network", value: "example.com" }, { referencingGroup: "alt" })?.target,
      "alt.review",
    );
    assert.equal(
      policy.evaluateTarget("alt.sandbox", { resource: "filesystem", value: "./target.txt", access: "read" }, { referencingGroup: "alt" })?.target,
      "alt.review",
    );
    assert.equal(
      policy.evaluateTarget("alt.sandbox", { resource: "unixSockets", value: "/tmp/alt.sock" }, { referencingGroup: "alt" })?.target,
      "alt.review",
    );
    assert.equal(
      policy.evaluateTarget("alt.sandbox", { resource: "unauthenticatedSocksProxy", value: "127.0.0.1:45678" }, { referencingGroup: "alt" })?.target,
      "alt.review",
    );
  }

  // Also verify when global defaultGroup sandbox itself resolves bare "review" to default.review.
  config("global", {
    defaultGroup: "g",
    groups: {
      g: {
        sandbox: { network: "review" },
      },
      alt: {
        reviewerChains: {
          review: { "alt-rev": {} },
        },
        sandbox: {
          network: { "example.com": "review" },
        },
      },
    },
  });
  const clamped = loadPolicy(dirs.project, true);
  assert.equal(
    clamped.evaluateTarget("alt.sandbox", { resource: "network", value: "example.com" }, { referencingGroup: "alt" })?.target,
    "alt.review",
  );
});

test("detectProjectPolicyLoosening traverses declared custom-type references to sandboxes", () => {
  registerType({
    name: "r6Gate",
    validateRules(raw) {
      return { compiled: { onlyHost: raw?.onlyHost }, references: ["restricted.sandbox"] };
    },
    evaluate(compiled, input) {
      if (compiled.onlyHost && input?.value !== compiled.onlyHost) return [];
      return [{ target: "restricted.sandbox", specificity: [0] }];
    },
    compareConfigStrictness: () => "equal",
  });

  config("global", {
    defaultGroup: "g",
    groups: {
      g: {
        r6Gate: {},
        sandbox: { network: { "": "r6Gate" } },
      },
      restricted: {
        sandbox: { network: { "*.example.com": "deny" } },
      },
    },
  });
  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        sandbox: { network: { "": "r6Gate" } },
      },
    },
  });
  const initial = getProjectConfigHashes(dirs.project);
  assert.ok(initial);
  saveTrustedProjectHashes(dirs.project, initial.hashes);
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "trusted");

  // Dropping the custom-type route in project.sandbox.network loosens *.example.com (deny -> default.review).
  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        sandbox: { network: {} },
      },
    },
  });
  const dropped = inspectProjectPolicyLoosening(dirs.project, true);
  assert.equal(dropped.status, "prompt_required");
  assert.deepEqual(getTrustedProjectHashes(dirs.project), initial.hashes);

  // Even when the custom gate is dynamic/opaque and only routes a specific host at runtime,
  // preserving the gate stays not_loosening while dropping it fails closed (prompt_required).
  config("global", {
    defaultGroup: "g",
    groups: {
      g: {
        r6Gate: { onlyHost: "secret.example.com" },
        sandbox: { network: { "": "r6Gate" } },
      },
      restricted: {
        sandbox: { network: { "*.example.com": "deny" } },
      },
    },
  });
  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        sandbox: { network: { "": "r6Gate", "extra.invalid": "deny" } },
      },
    },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "not_loosening");
  const savedAfterTighter = getTrustedProjectHashes(dirs.project);
  assert.ok(savedAfterTighter);

  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        sandbox: { network: {} },
      },
    },
  });
  const droppedDynamic = inspectProjectPolicyLoosening(dirs.project, true);
  assert.equal(droppedDynamic.status, "prompt_required");
  assert.deepEqual(getTrustedProjectHashes(dirs.project), savedAfterTighter);
});

test("detectProjectPolicyLoosening requires preserving the guarded custom route rather than target membership alone", () => {
  registerType({
    name: "r7CustomGate",
    validateRules(raw) {
      return {
        compiled: { onlyHost: raw.onlyHost, target: "restricted.sandbox" },
        references: ["restricted.sandbox"],
      };
    },
    evaluate(compiled, input) {
      if (input?.value !== compiled.onlyHost) return [];
      return [{ target: compiled.target, specificity: [0] }];
    },
    compareConfigStrictness: () => "equal",
  });

  config("global", {
    defaultGroup: "g",
    groups: {
      g: {
        r7CustomGate: { onlyHost: "special.example.com" },
        sandbox: { network: { "": "r7CustomGate" } },
      },
      restricted: {
        sandbox: { network: { "*.example.com": "deny" } },
      },
    },
  });
  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        sandbox: { network: { "": "r7CustomGate" } },
      },
    },
  });
  const initial = getProjectConfigHashes(dirs.project);
  assert.ok(initial);
  saveTrustedProjectHashes(dirs.project, initial.hashes);
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "trusted");

  // Preserving the exact fallback custom route with extra tightening stays not_loosening.
  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        sandbox: { network: { "": "r7CustomGate", "extra.invalid": "deny" } },
      },
    },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "not_loosening");
  const trustedAfterPreserved = getTrustedProjectHashes(dirs.project);
  assert.ok(trustedAfterPreserved);

  // Routing only an unrelated host to restricted.sandbox still includes restricted.sandbox in the project
  // graph, but drops the fallback custom route for special.example.com (deny -> default.review).
  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        sandbox: { network: { "other.example.com": "restricted.sandbox" } },
      },
    },
  });
  const narrowed = inspectProjectPolicyLoosening(dirs.project, true);
  assert.equal(narrowed.status, "prompt_required");
  assert.notEqual(narrowed.hashUpdated, true);
  assert.deepEqual(getTrustedProjectHashes(dirs.project), trustedAfterPreserved);
});

test("detectProjectPolicyLoosening resolves bare custom types in the baseline global referencingGroup", () => {
  registerType({
    name: "Gate",
    validateRules(raw) {
      return {
        compiled: { onlyHost: raw.onlyHost, target: raw.target },
        references: [raw.target],
      };
    },
    evaluate(compiled, input) {
      if (compiled.onlyHost && input?.value !== compiled.onlyHost) return [];
      return [{ target: compiled.target, specificity: [0] }];
    },
    compareConfigStrictness: () => "equal",
  });

  config("global", {
    defaultGroup: "g",
    groups: {
      g: {
        tool: { bash: "outer.sandbox" },
        Gate: { onlyHost: "special.example.com", target: "restricted.sandbox" },
      },
      outer: {
        Gate: { target: "empty.sandbox" },
        sandbox: { network: { "": "Gate" } },
      },
      restricted: {
        sandbox: { network: { "*.example.com": "deny" } },
      },
      empty: {
        sandbox: { network: {} },
      },
    },
  });
  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        tool: { bash: "outer.sandbox" },
      },
    },
  });
  const initial = getProjectConfigHashes(dirs.project);
  assert.ok(initial);
  saveTrustedProjectHashes(dirs.project, initial.hashes);

  // Project switches bash to empty p.sandbox; global baseline resolves bare "Gate" in g (g.Gate -> restricted.sandbox).
  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        tool: { bash: "p.sandbox" },
        sandbox: { network: {} },
      },
    },
  });
  const inspection = inspectProjectPolicyLoosening(dirs.project, true);
  assert.equal(inspection.status, "prompt_required");
  assert.notEqual(inspection.hashUpdated, true);
  assert.deepEqual(getTrustedProjectHashes(dirs.project), initial.hashes);

  // Runtime policy without project loosening clamps special.example.com to deny.
  const runtimePolicy = loadPolicy(dirs.project, false);
  assert.equal(runtimePolicy.sandbox("bash", { command: "true" }).domain("special.example.com"), "deny");
});

test("detectProjectPolicyLoosening catches superseding project rule alongside preserved custom route", () => {
  registerType({
    name: "Gate",
    validateRules(raw) {
      return {
        compiled: { onlyHost: raw.onlyHost, target: "restricted.sandbox" },
        references: ["restricted.sandbox"],
      };
    },
    evaluate(compiled, input) {
      if (input?.resource === "network" && input?.value === compiled.onlyHost) {
        return [{ target: compiled.target, specificity: [0] }];
      }
      return [];
    },
    compareConfigStrictness: () => "equal",
  });

  // Case 1: global has { "": "Gate", "*.example.com": "allow" }, restricted denies *.example.com.
  config("global", {
    defaultGroup: "g",
    groups: {
      g: {
        Gate: { onlyHost: "special.example.com" },
        sandbox: { network: { "": "Gate", "*.example.com": "allow" } },
      },
      restricted: {
        sandbox: { network: { "*.example.com": "deny" } },
      },
    },
  });

  // Delegating directly to g.sandbox preserves global origin and stays not_loosening.
  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        sandbox: { network: { "": "g.sandbox" } },
      },
    },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "not_loosening");

  // Preserving { "": "Gate" } without any superseding project rule stays not_loosening.
  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        sandbox: { network: { "": "Gate" } },
      },
    },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "not_loosening");
  const initialCase1 = getProjectConfigHashes(dirs.project);
  assert.ok(initialCase1);
  saveTrustedProjectHashes(dirs.project, initialCase1.hashes);
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "trusted");

  // Adding a project-origin "*.example.com": "allow" alongside "": "Gate" loosens special.example.com (deny -> allow).
  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        sandbox: { network: { "": "Gate", "*.example.com": "allow" } },
      },
    },
  });
  assert.equal(loadPolicy(dirs.project, false).defaultSandbox().domain("special.example.com"), "deny");
  assert.equal(loadPolicy(dirs.project, true, { allowProjectLoosening: true }).defaultSandbox().domain("special.example.com"), "allow");
  const loosenedCase1 = inspectProjectPolicyLoosening(dirs.project, true);
  assert.equal(loosenedCase1.status, "prompt_required");
  assert.notEqual(loosenedCase1.hashUpdated, true);
  assert.deepEqual(getTrustedProjectHashes(dirs.project), initialCase1.hashes);

  // Case 2: global has { "": "Gate" } only.
  config("global", {
    defaultGroup: "g",
    groups: {
      g: {
        Gate: { onlyHost: "special.example.com" },
        sandbox: { network: { "": "Gate" } },
      },
      restricted: {
        sandbox: { network: { "*.example.com": "deny" } },
      },
    },
  });
  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        sandbox: { network: { "": "Gate" } },
      },
    },
  });
  const initialCase2 = getProjectConfigHashes(dirs.project);
  assert.ok(initialCase2);
  saveTrustedProjectHashes(dirs.project, initialCase2.hashes);
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "trusted");

  // Tightening with an extra deny stays not_loosening.
  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        sandbox: { network: { "": "Gate", "extra.invalid": "deny" } },
      },
    },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "not_loosening");
  const trustedCase2 = getTrustedProjectHashes(dirs.project);
  assert.ok(trustedCase2);

  // Adding "*.example.com": "allow" supersedes the custom route and requires prompting without updating trust.
  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        sandbox: { network: { "": "Gate", "*.example.com": "allow" } },
      },
    },
  });
  const loosenedCase2 = inspectProjectPolicyLoosening(dirs.project, true);
  assert.equal(loosenedCase2.status, "prompt_required");
  assert.notEqual(loosenedCase2.hashUpdated, true);
  assert.deepEqual(getTrustedProjectHashes(dirs.project), trustedCase2);
});

test("clamped explicit sandbox evaluation resolves global baseline in global namespace", () => {
  registerType({
    name: "Gate",
    validateRules(raw) {
      return { compiled: raw ?? {}, references: [] };
    },
    evaluate() {
      return [{ target: "deny", specificity: [0] }];
    },
    compareConfigStrictness: () => "equal",
  });

  config("global", {
    defaultGroup: "g",
    groups: {
      g: {
        Gate: {},
        sandbox: { network: { "": "Gate" } },
      },
    },
  });
  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        sandbox: { network: { "example.com": "allow" } },
      },
    },
  });

  const policy = loadPolicy(dirs.project, true);
  assert.equal(policy.defaultSandbox().domain("example.com"), "deny");
  assert.equal(policy.defaultSandbox(undefined, { referencingGroup: "p" }).domain("example.com"), "deny");
  assert.equal(policy.evaluateTarget("p.sandbox", { resource: "network", value: "example.com" })?.target, "deny");
  assert.equal(policy.sandboxTarget("p.sandbox").domain("example.com"), "deny");
  assert.equal(policy.sandboxTarget("p.sandbox", undefined, { referencingGroup: "p" }).domain("example.com"), "deny");
  assert.equal(
    policy.evaluateTarget("g.sandbox", { resource: "network", value: "example.com" }, { referencingGroup: "p" })?.target,
    "deny",
  );
});

test("detectProjectPolicyLoosening catches superseding rules over custom terminal decisions on network and socks", () => {
  registerType({
    name: "Gate",
    validateRules(raw) {
      return { compiled: { denyHost: raw.denyHost }, references: [] };
    },
    evaluate(compiled, input) {
      if (input?.resource === "network" && input?.value === compiled.denyHost) {
        return [{ target: "deny", specificity: [0] }];
      }
      return [{ target: "allow", specificity: [0] }];
    },
    compareConfigStrictness: () => "equal",
  });
  registerType({
    name: "SocksGate",
    validateRules(raw) {
      return { compiled: { denyEndpoint: raw.denyEndpoint }, references: [] };
    },
    evaluate(compiled, input) {
      if (input?.resource === "unauthenticatedSocksProxy" && input?.value === compiled.denyEndpoint) {
        return [{ target: "deny", specificity: [0] }];
      }
      return [{ target: "allow", specificity: [0] }];
    },
    compareConfigStrictness: () => "equal",
  });

  // Exact R9 P1-1 reproduction on network: Gate has no references and returns terminal deny for special.example.com.
  config("global", {
    defaultGroup: "g",
    groups: {
      g: {
        Gate: { denyHost: "special.example.com" },
        sandbox: { network: { "": "Gate" } },
      },
    },
  });

  // Clean non-loosening cases: preserving Gate, adding deny-only rule, or replacing with unconditional deny.
  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        sandbox: { network: { "": "Gate" } },
      },
    },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "not_loosening");

  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        sandbox: { network: { "": "Gate", "blocked.example.com": "deny" } },
      },
    },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "not_loosening");

  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        sandbox: { network: { "": "deny" } },
      },
    },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "not_loosening");

  // Approve an earlier tool-only loosening while preserving { "": "Gate" }.
  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        tool: { bash: "allow" },
        sandbox: { network: { "": "Gate" } },
      },
    },
  });
  const approvedInitial = getProjectConfigHashes(dirs.project);
  assert.ok(approvedInitial);
  saveTrustedProjectHashes(dirs.project, approvedInitial.hashes);
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "trusted");

  // Remove the tool loosening and add "*.example.com": "allow" alongside "": "Gate".
  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        sandbox: { network: { "": "Gate", "*.example.com": "allow" } },
      },
    },
  });
  assert.equal(loadPolicy(dirs.project, false).defaultSandbox().domain("special.example.com"), "deny");
  assert.equal(loadPolicy(dirs.project, true, { allowProjectLoosening: true }).defaultSandbox().domain("special.example.com"), "allow");
  const loosenedNet = inspectProjectPolicyLoosening(dirs.project, true);
  assert.equal(loosenedNet.status, "prompt_required");
  assert.notEqual(loosenedNet.hashUpdated, true);
  assert.deepEqual(getTrustedProjectHashes(dirs.project), approvedInitial.hashes);

  // Dropping Gate without unconditional deny also requires prompting.
  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        sandbox: { network: {} },
      },
    },
  });
  const droppedNet = inspectProjectPolicyLoosening(dirs.project, true);
  assert.equal(droppedNet.status, "prompt_required");
  assert.notEqual(droppedNet.hashUpdated, true);
  assert.deepEqual(getTrustedProjectHashes(dirs.project), approvedInitial.hashes);

  // Counterpart for unauthenticatedSocksProxy.
  config("global", {
    defaultGroup: "g",
    groups: {
      g: {
        SocksGate: { denyEndpoint: "127.0.0.1:45678" },
        sandbox: { unauthenticatedSocksProxy: { "": "SocksGate" } },
      },
    },
  });
  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        sandbox: { unauthenticatedSocksProxy: { "": "SocksGate" } },
      },
    },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "not_loosening");
  const socksInitial = getProjectConfigHashes(dirs.project);
  assert.ok(socksInitial);
  saveTrustedProjectHashes(dirs.project, socksInitial.hashes);
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "trusted");

  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        sandbox: { unauthenticatedSocksProxy: { "": "SocksGate", "127.0.0.1:9999": "deny" } },
      },
    },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "not_loosening");

  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        sandbox: { unauthenticatedSocksProxy: { "": "deny" } },
      },
    },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "not_loosening");
  const socksTighter = getProjectConfigHashes(dirs.project);
  assert.ok(socksTighter);

  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        sandbox: { unauthenticatedSocksProxy: { "": "SocksGate", "127.0.0.1:*": "allow" } },
      },
    },
  });
  const loosenedSocks = inspectProjectPolicyLoosening(dirs.project, true);
  assert.equal(loosenedSocks.status, "prompt_required");
  assert.notEqual(loosenedSocks.hashUpdated, true);
  assert.deepEqual(getTrustedProjectHashes(dirs.project), socksTighter.hashes);

  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        sandbox: { unauthenticatedSocksProxy: {} },
      },
    },
  });
  const droppedSocks = inspectProjectPolicyLoosening(dirs.project, true);
  assert.equal(droppedSocks.status, "prompt_required");
  assert.notEqual(droppedSocks.hashUpdated, true);
  assert.deepEqual(getTrustedProjectHashes(dirs.project), socksTighter.hashes);
});

test("defaultSandbox and sandboxTarget preserve valid global referencingGroup when clamped", () => {
  registerReviewer({
    name: "rejector",
    isHuman: false,
    validateConfig() { return {}; },
    async review() { return { decision: "deny", reason: "rejected" }; },
  });

  config("global", {
    defaultGroup: "g",
    groups: {
      g: {
        reviewerChains: { review: {} },
        sandbox: { network: "review" },
      },
      alt: {
        reviewerChains: { review: { rejector: {} } },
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
    assert.equal(
      policy.defaultSandbox(undefined, { referencingGroup: "alt" }).domain("example.com"),
      "alt.review",
    );
    assert.equal(
      policy.sandboxTarget("g.sandbox", undefined, { referencingGroup: "alt" }).domain("example.com"),
      "alt.review",
    );
    assert.equal(
      policy.evaluateTarget("g.sandbox", { resource: "network", value: "example.com" }, { referencingGroup: "alt" })?.target,
      "alt.review",
    );
  }
});

test("reviewer-chain-only registered group stays in global namespace without global config", () => {
  registerReviewer({
    name: "chainsOnlyRejector",
    isHuman: false,
    validateConfig() { return {}; },
    async review() { return { decision: "deny", reason: "rejected" }; },
  });
  registerGroup("chainsOnly", {
    reviewerChains: {
      review: { chainsOnlyRejector: {} },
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
    assert.equal(
      policy.evaluateTarget(
        "default.sandbox",
        { resource: "filesystem", value: "/opt/pg-round9-target", access: "write" },
        { referencingGroup: "chainsOnly" },
      )?.target,
      "chainsOnly.review",
    );
    assert.equal(
      policy.defaultSandbox(undefined, { referencingGroup: "chainsOnly" }).path(["/opt/pg-round9-target"], false, "write"),
      "chainsOnly.review",
    );
    assert.equal(
      policy.sandboxTarget("default.sandbox", undefined, { referencingGroup: "chainsOnly" }).path(["/opt/pg-round9-target"], false, "write"),
      "chainsOnly.review",
    );
  }
});

test("custom-route preservation catches specificity loss against inherited sandbox groups on network and socks", () => {
  registerType({
    name: "Gate",
    validateRules(raw) {
      return { compiled: { denyHost: raw.denyHost }, references: [] };
    },
    evaluate(compiled, input) {
      if (input?.resource === "network" && input?.value === compiled.denyHost) {
        return [{ target: "deny", specificity: [0] }];
      }
      return [{ target: "allow", specificity: [0] }];
    },
    compareConfigStrictness: () => "equal",
  });
  registerType({
    name: "SocksGate",
    validateRules(raw) {
      return { compiled: { denyEndpoint: raw.denyEndpoint }, references: [] };
    },
    evaluate(compiled, input) {
      if (input?.resource === "unauthenticatedSocksProxy" && input?.value === compiled.denyEndpoint) {
        return [{ target: "deny", specificity: [0] }];
      }
      return [{ target: "allow", specificity: [0] }];
    },
    compareConfigStrictness: () => "equal",
  });

  // Network reproduction: g routes *.example.com -> Gate and "" -> h.sandbox; h allows *.example.com.
  config("global", {
    defaultGroup: "g",
    groups: {
      g: {
        Gate: { denyHost: "special.example.com" },
        sandbox: { network: { "*.example.com": "Gate", "": "h.sandbox" } },
      },
      h: {
        sandbox: { network: { "": "allow", "*.example.com": "allow" } },
      },
    },
  });

  // Clean preserved routes stay not_loosening.
  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        sandbox: { network: { "": "g.sandbox" } },
      },
    },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "not_loosening");
  const initialNet = getProjectConfigHashes(dirs.project);
  assert.ok(initialNet);
  saveTrustedProjectHashes(dirs.project, initialNet.hashes);
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "trusted");

  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        sandbox: { network: { "*.example.com": "Gate", "": "h.sandbox" } },
      },
    },
  });
  assert.equal(loadPolicy(dirs.project, true, { allowProjectLoosening: true }).defaultSandbox().domain("special.example.com"), "deny");
  const cleanPreservedNet = inspectProjectPolicyLoosening(dirs.project, true);
  assert.equal(cleanPreservedNet.status, "not_loosening");

  // Re-trust { "": "g.sandbox" }, then lower Gate route specificity to "" while routing *.example.com -> h.sandbox.
  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        sandbox: { network: { "": "g.sandbox" } },
      },
    },
  });
  saveTrustedProjectHashes(dirs.project, initialNet.hashes);

  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        sandbox: { network: { "": "Gate", "*.example.com": "h.sandbox" } },
      },
    },
  });
  assert.equal(loadPolicy(dirs.project, false).defaultSandbox().domain("special.example.com"), "deny");
  assert.equal(loadPolicy(dirs.project, true, { allowProjectLoosening: true }).defaultSandbox().domain("special.example.com"), "allow");
  const loosenedNet = inspectProjectPolicyLoosening(dirs.project, true);
  assert.equal(loosenedNet.status, "prompt_required");
  assert.notEqual(loosenedNet.hashUpdated, true);
  assert.deepEqual(getTrustedProjectHashes(dirs.project), initialNet.hashes);

  // SOCKS reproduction: g routes 127.0.0.1:45* -> SocksGate and "" -> h.sandbox; h allows 127.0.0.1:45*.
  config("global", {
    defaultGroup: "g",
    groups: {
      g: {
        SocksGate: { denyEndpoint: "127.0.0.1:45678" },
        sandbox: { unauthenticatedSocksProxy: { "127.0.0.1:45*": "SocksGate", "": "h.sandbox" } },
      },
      h: {
        sandbox: { unauthenticatedSocksProxy: { "": "allow", "127.0.0.1:45*": "allow" } },
      },
    },
  });

  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        sandbox: { unauthenticatedSocksProxy: { "": "g.sandbox" } },
      },
    },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "not_loosening");
  const initialSocks = getProjectConfigHashes(dirs.project);
  assert.ok(initialSocks);
  saveTrustedProjectHashes(dirs.project, initialSocks.hashes);
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "trusted");

  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        sandbox: { unauthenticatedSocksProxy: { "127.0.0.1:45*": "SocksGate", "": "h.sandbox" } },
      },
    },
  });
  assert.equal(
    loadPolicy(dirs.project, true, { allowProjectLoosening: true }).defaultSandbox().unauthenticatedSocksEndpointDecision()?.("127.0.0.1:45678").action,
    "deny",
  );
  const cleanPreservedSocks = inspectProjectPolicyLoosening(dirs.project, true);
  assert.equal(cleanPreservedSocks.status, "not_loosening");

  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        sandbox: { unauthenticatedSocksProxy: { "": "g.sandbox" } },
      },
    },
  });
  saveTrustedProjectHashes(dirs.project, initialSocks.hashes);

  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        sandbox: { unauthenticatedSocksProxy: { "": "SocksGate", "127.0.0.1:45*": "h.sandbox" } },
      },
    },
  });
  assert.equal(
    loadPolicy(dirs.project, false).defaultSandbox().unauthenticatedSocksEndpointDecision()?.("127.0.0.1:45678").action,
    "deny",
  );
  assert.equal(
    loadPolicy(dirs.project, true, { allowProjectLoosening: true }).defaultSandbox().unauthenticatedSocksEndpointDecision()?.("127.0.0.1:45678").action,
    "allow",
  );
  const loosenedSocks = inspectProjectPolicyLoosening(dirs.project, true);
  assert.equal(loosenedSocks.status, "prompt_required");
  assert.notEqual(loosenedSocks.hashUpdated, true);
  assert.deepEqual(getTrustedProjectHashes(dirs.project), initialSocks.hashes);
});

test("evaluateTarget clamps inherited tool, userShell, and custom targets against global targetName while project-only targets clamp against global default", () => {
  registerType({
    name: "CustomType",
    validateRules(raw) {
      return { compiled: { action: raw.action }, references: [] };
    },
    evaluate(compiled) {
      return [{ target: compiled.action, specificity: [0] }];
    },
    compareConfigStrictness: () => "equal",
  });

  config("global", {
    defaultGroup: "g",
    groups: {
      g: {
        tool: { bash: "deny", "**": "ask" },
        userShell: "deny",
        CustomType: { action: "deny" },
      },
      alt: {
        tool: { bash: "allow", "**": "ask" },
        userShell: "allow",
        CustomType: { action: "allow" },
      },
    },
  });

  // Empty project group p: inherited alt.* targets must evaluate to "allow" (not clamped to g.* "deny").
  config("project", {
    defaultGroup: "p",
    groups: {
      p: {},
    },
  });
  for (const trusted of [false, true]) {
    const policy = loadPolicy(dirs.project, trusted);
    assert.equal(policy.evaluateTarget("alt.tool", { tool: "bash", input: {} })?.target, "allow");
    assert.equal(policy.evaluateTarget("alt.userShell", {})?.target, "allow");
    assert.equal(policy.evaluateTarget("alt.CustomType", {})?.target, "allow");
  }

  // Project-only p.* targets not present in global must still clamp against global default g.* ("deny").
  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        tool: { bash: "allow", "**": "ask" },
        userShell: "allow",
        CustomType: { action: "allow" },
      },
    },
  });
  const clamped = loadPolicy(dirs.project, true, { allowProjectLoosening: false });
  assert.equal(clamped.evaluateTarget("alt.tool", { tool: "bash", input: {} })?.target, "allow");
  assert.equal(clamped.evaluateTarget("alt.userShell", {})?.target, "allow");
  assert.equal(clamped.evaluateTarget("alt.CustomType", {})?.target, "allow");
  assert.equal(clamped.evaluateTarget("p.tool", { tool: "bash", input: {} })?.target, "deny");
  assert.equal(clamped.evaluateTarget("p.userShell", {})?.target, "deny");
  assert.equal(clamped.evaluateTarget("p.CustomType", {})?.target, "deny");
});

test("evaluate clamps default custom-type results against globalPolicy including looser reviewer chains and absent project entry", () => {
  registerReviewer({
    name: "gateRev",
    isHuman: false,
    validateConfig(cfg) {
      return { level: cfg.level ?? 1 };
    },
    compareConfigStrictness(cfg, baseline) {
      if (!baseline) return "incomparable";
      if (cfg.level > baseline.level) return "looser";
      return cfg.level < baseline.level ? "stricter" : "equal";
    },
    review: () => ({ decision: "fallback" }),
  });

  registerType({
    name: "Gate",
    terminalActions: ["allow", "deny", "ask"],
    validateRules(raw) {
      return { compiled: { target: raw.target }, references: [] };
    },
    evaluate(compiled) {
      return [{ target: compiled.target, specificity: [0] }];
    },
    compareConfigStrictness(compiled, baseline) {
      return compiled?.target !== baseline?.target ? "incomparable" : "equal";
    },
  });

  // Case 1: Both g.Gate and p.Gate return bare "review", but p.review is looser than g.review.
  config("global", {
    defaultGroup: "g",
    groups: {
      g: {
        reviewerChains: {
          review: { gateRev: { level: 1 } },
        },
        Gate: { target: "review" },
      },
    },
  });
  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        reviewerChains: {
          review: { gateRev: { level: 2 } },
        },
        Gate: { target: "review" },
      },
    },
  });

  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "prompt_required");
  const clamped = loadPolicy(dirs.project, true, { allowProjectLoosening: false });
  assert.equal(clamped.evaluateTarget("p.Gate", {})?.target, "g.review");
  assert.equal(clamped.evaluate("Gate", {})?.target, "g.review");

  const allowed = loadPolicy(dirs.project, true, { allowProjectLoosening: true });
  assert.equal(allowed.evaluate("Gate", {})?.target, "p.review");

  // Case 2: Project custom target returns no matching candidates (raw fallback "ask")
  // while global default returns "deny" -> clamping must clamp "ask" to "deny".
  registerType({
    name: "FallbackGate",
    terminalActions: ["allow", "deny", "ask"],
    validateRules(raw) {
      return { compiled: { action: raw.action }, references: [] };
    },
    evaluate(compiled) {
      return compiled.action ? [{ target: compiled.action, specificity: [0] }] : [];
    },
    compareConfigStrictness: () => "equal",
  });

  config("global", {
    defaultGroup: "g",
    groups: {
      g: {
        FallbackGate: { action: "deny" },
      },
    },
  });
  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        FallbackGate: {},
      },
    },
  });

  assert.equal(loadPolicy(dirs.project, true, { allowProjectLoosening: true }).evaluate("FallbackGate", {})?.target, "ask");
  assert.equal(loadPolicy(dirs.project, true, { allowProjectLoosening: false }).evaluate("FallbackGate", {})?.target, "deny");

  // Case 3: Project switches defaultGroup to an inherited global group omitting Gate while global Gate returns "deny".
  config("global", {
    defaultGroup: "g",
    groups: {
      g: {
        Gate: { target: "deny" },
      },
      alt: {},
    },
  });
  config("project", {
    defaultGroup: "alt",
  });

  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "prompt_required");
  assert.throws(
    () => loadPolicy(dirs.project, true, { allowProjectLoosening: false }),
    /drops global policy for type "Gate"/,
  );
  assert.equal(loadPolicy(dirs.project, true, { allowProjectLoosening: true }).evaluate("Gate", {})?.target, "ask");
});

test("trust refresh fails closed when switching defaultGroup for custom policy types without compareConfigStrictness", () => {
  registerType({
    name: "OpaqueGate",
    terminalActions: ["allow", "deny", "ask"],
    validateRules(raw) {
      return { compiled: { action: raw.action }, references: [] };
    },
    evaluate(compiled) {
      return [{ target: compiled.action, specificity: [0] }];
    },
    // Intentionally omits compareConfigStrictness.
  });

  config("global", {
    defaultGroup: "g",
    groups: {
      g: {
        OpaqueGate: { action: "deny" },
        tool: { bash: "allow" },
      },
      alt: {
        OpaqueGate: { action: "allow" },
        tool: { bash: "allow" },
      },
      emptyAlt: {
        tool: { bash: "allow" },
      },
    },
  });

  // Keeping defaultGroup "g" without modifying OpaqueGate is not loosening and trusts cleanly.
  config("project", { defaultGroup: "g" });
  const initial = inspectProjectPolicyLoosening(dirs.project, true);
  assert.equal(initial.status, "not_loosening");
  saveTrustedProjectHashes(dirs.project, initial.hashes);
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "trusted");
  assert.equal(loadPolicy(dirs.project, true, { allowProjectLoosening: false }).evaluate("OpaqueGate", {})?.target, "deny");

  // Updating project config while keeping defaultGroup "g" and not defining OpaqueGate stays not_loosening.
  config("project", {
    defaultGroup: "g",
    groups: {
      p: { tool: { bash: "deny" } },
    },
  });
  const kept = inspectProjectPolicyLoosening(dirs.project, true);
  assert.equal(kept.status, "not_loosening");
  assert.equal(kept.hashUpdated, true);
  const trustedAfterKeep = getTrustedProjectHashes(dirs.project);

  // Switching defaultGroup to "alt" changes OpaqueGate from deny to allow without compareConfigStrictness -> fail closed.
  config("project", { defaultGroup: "alt" });
  const switched = inspectProjectPolicyLoosening(dirs.project, true);
  assert.equal(switched.status, "prompt_required");
  assert.notEqual(switched.hashUpdated, true);
  assert.ok(switched.reasons.some((r) => r.includes("OpaqueGate") && r.includes("compareConfigStrictness")));
  assert.deepEqual(getTrustedProjectHashes(dirs.project), trustedAfterKeep);
  assert.throws(
    () => loadPolicy(dirs.project, true, { allowProjectLoosening: false }),
    (err) => err instanceof ProjectPolicyLooseningError && /does not implement compareConfigStrictness/.test(err.message),
  );
  // Explicit approval still allows loading the switched defaultGroup.
  assert.equal(loadPolicy(dirs.project, true, { allowProjectLoosening: true }).evaluate("OpaqueGate", {})?.target, "allow");

  // Dropping global OpaqueGate via an inherited group omitting it also fails closed.
  config("project", { defaultGroup: "emptyAlt" });
  const dropped = inspectProjectPolicyLoosening(dirs.project, true);
  assert.equal(dropped.status, "prompt_required");
  assert.notEqual(dropped.hashUpdated, true);
  assert.deepEqual(getTrustedProjectHashes(dirs.project), trustedAfterKeep);
  assert.throws(
    () => loadPolicy(dirs.project, true, { allowProjectLoosening: false }),
    (err) => err instanceof ProjectPolicyLooseningError && /does not implement compareConfigStrictness/.test(err.message),
  );

  // Switching defaultGroup to a project-owned group while global defines OpaqueGate fails closed (bare refs could differ).
  config("project", {
    defaultGroup: "p",
    groups: { p: { tool: { bash: "deny" } } },
  });
  const projectDefault = inspectProjectPolicyLoosening(dirs.project, true);
  assert.equal(projectDefault.status, "prompt_required");
  assert.notEqual(projectDefault.hashUpdated, true);
  assert.deepEqual(getTrustedProjectHashes(dirs.project), trustedAfterKeep);
  assert.throws(
    () => loadPolicy(dirs.project, true, { allowProjectLoosening: false }),
    (err) => err instanceof ProjectPolicyLooseningError && /does not implement compareConfigStrictness/.test(err.message),
  );

  // When neither global nor project configures OpaqueGate, unrelated project changes are NOT flagged.
  config("global", {
    defaultGroup: "g",
    groups: { g: { tool: { bash: "allow" } } },
  });
  config("project", {
    defaultGroup: "p",
    groups: { p: { tool: { bash: "deny" } } },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "not_loosening");
  assert.equal(loadPolicy(dirs.project, true, { allowProjectLoosening: false })("bash", { command: "echo hi" }), "deny");
});

test("custom-routed operator shells preserve project sandbox tightening in userShellSandbox and user_bash", async (t) => {
  registerType({
    name: "ShellGate",
    terminalActions: ["allow", "deny", "ask"],
    validateRules(raw) {
      return { compiled: { target: raw.target }, references: [raw.target] };
    },
    evaluate(compiled) {
      return [{ target: compiled.target, specificity: [0] }];
    },
    compareConfigStrictness: () => "equal",
  });

  config("global", {
    defaultGroup: "g",
    groups: {
      g: {
        ShellGate: { target: "g.sandbox" },
        userShell: "g.ShellGate",
        sandbox: {
          filesystem: { "./**": "allow" },
          network: { "allowed.example": "allow", "": "deny" },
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

  const secretPath = join(dirs.project, "secret.txt");
  const okPath = join(dirs.project, "ok.txt");
  const clamped = loadPolicy(dirs.project, true, { allowProjectLoosening: false });
  assert.equal(clamped.userShell(), "g.ShellGate");
  assert.equal(clamped.userShellSandbox().path([secretPath], false, "read"), "deny");
  assert.equal(clamped.userShellSandbox(undefined, "g.sandbox").path([secretPath], false, "read"), "deny");
  assert.equal(clamped.userShellSandbox(undefined, "g.sandbox").path([okPath], false, "read"), "allow");
  assert.equal(clamped.userShellSandbox(undefined, "g.sandbox").domain("allowed.example"), "deny");

  // Stub sandboxedBash so user_bash is verified without running sandbox-exec.
  const permissionURL = new URL(`../extensions/permission.ts?fixture=${randomUUID()}`, import.meta.url).href;
  const runtimeURL = new URL("../extensions/sandbox-runtime.ts", import.meta.url).href;
  const captured = [];
  const source = `export * from ${JSON.stringify(runtimeURL)};
    let sink;
    export function setSink(fn) { sink = fn; }
    export function sandboxedBash(rules, grants, ask, session, shell, platform, options) {
      sink({ rules, grants, ask, session, shell, platform, options });
      return { async exec(_command, cwd) { await options.beforeLaunch(cwd); return { exitCode: 0 }; } };
    }`;
  const fixtureURL = `data:text/javascript,${encodeURIComponent(source + `\n// ${permissionURL}`)}`;
  const { setSink } = await import(fixtureURL);
  setSink((entry) => captured.push(entry));
  const hook = registerHooks({
    resolve(specifier, context, next) {
      if (context.parentURL === permissionURL && specifier === "./sandbox-runtime.ts") {
        return { url: fixtureURL, shortCircuit: true };
      }
      return next(specifier, context);
    },
  });
  let stubbedPermission;
  try {
    stubbedPermission = (await import(permissionURL)).default;
  } finally {
    hook.deregister();
  }

  const handlers = new Map();
  stubbedPermission({
    events: { on() {}, emit() {} },
    on(event, handler) { handlers.set(event, handler); },
    registerTool() {},
    registerCommand() {},
    registerToolRenderer() {},
    getAllTools: () => [],
    getActiveTools: () => [],
    setActiveTools() {},
  });
  const ctx = {
    cwd: dirs.project,
    hasUI: false,
    mode: "rpc",
    isProjectTrusted: () => true,
    ui: { notify() {}, select: async () => undefined, input: async () => undefined },
  };
  await handlers.get("session_start")?.({ reason: "startup" }, ctx);
  t.after(async () => {
    await handlers.get("session_shutdown")?.({ reason: "quit" }, ctx);
  });

  const shellResult = await handlers.get("user_bash")?.({ command: "cat secret.txt", cwd: dirs.project, excludeFromContext: false }, ctx);
  assert.ok(shellResult && typeof shellResult.operations?.exec === "function");
  assert.equal(captured.length, 1);
  assert.equal(captured[0].rules.path([secretPath], false, "read"), "deny");
  assert.equal(captured[0].rules.path([okPath], false, "read"), "allow");
  await captured[0].options.beforeLaunch(dirs.project);
  assert.equal(await captured[0].ask("allowed.example", new AbortController().signal), false);
});

test("custom-route descendants directly reachable in project are not exempted from competing-route checks on network and socks", () => {
  registerType({
    name: "Gate",
    validateRules(raw) {
      return { compiled: { denyHost: raw.denyHost, target: raw.target }, references: [raw.target] };
    },
    evaluate(compiled, input) {
      if (input?.resource === "network" && input?.value === compiled.denyHost) {
        return [{ target: "deny", specificity: [0] }];
      }
      return [{ target: compiled.target, specificity: [0] }];
    },
    compareConfigStrictness: () => "equal",
  });
  registerType({
    name: "SocksGate",
    validateRules(raw) {
      return { compiled: { denyEndpoint: raw.denyEndpoint, target: raw.target }, references: [raw.target] };
    },
    evaluate(compiled, input) {
      if (input?.resource === "unauthenticatedSocksProxy" && input?.value === compiled.denyEndpoint) {
        return [{ target: "deny", specificity: [0] }];
      }
      return [{ target: compiled.target, specificity: [0] }];
    },
    compareConfigStrictness: () => "equal",
  });

  // Network: Gate returns deny for special.example.com and h.sandbox otherwise; h.sandbox allows *.example.com.
  config("global", {
    defaultGroup: "g",
    groups: {
      g: {
        Gate: { denyHost: "special.example.com", target: "h.sandbox" },
        sandbox: { network: { "": "Gate" } },
      },
      h: {
        sandbox: { network: { "*.example.com": "allow" } },
      },
    },
  });

  // Project delegating solely to g.sandbox keeps h.sandbox unreachable directly -> not_loosening.
  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        sandbox: { network: { "": "g.sandbox" } },
      },
    },
  });
  assert.equal(loadPolicy(dirs.project, true, { allowProjectLoosening: true }).defaultSandbox().domain("special.example.com"), "deny");
  const initialNet = inspectProjectPolicyLoosening(dirs.project, true);
  assert.equal(initialNet.status, "not_loosening");
  saveTrustedProjectHashes(dirs.project, initialNet.hashes);
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "trusted");

  // Adding a direct "*.example.com": "h.sandbox" bypasses Gate for special.example.com (deny -> allow).
  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        sandbox: { network: { "": "g.sandbox", "*.example.com": "h.sandbox" } },
      },
    },
  });
  assert.equal(loadPolicy(dirs.project, false).defaultSandbox().domain("special.example.com"), "deny");
  assert.equal(loadPolicy(dirs.project, true, { allowProjectLoosening: true }).defaultSandbox().domain("special.example.com"), "allow");
  const loosenedNet = inspectProjectPolicyLoosening(dirs.project, true);
  assert.equal(loosenedNet.status, "prompt_required");
  assert.notEqual(loosenedNet.hashUpdated, true);
  assert.deepEqual(getTrustedProjectHashes(dirs.project), initialNet.hashes);

  // SOCKS: SocksGate returns deny for 127.0.0.1:45678 and h.sandbox otherwise; h.sandbox allows 127.0.0.1:45*.
  config("global", {
    defaultGroup: "g",
    groups: {
      g: {
        SocksGate: { denyEndpoint: "127.0.0.1:45678", target: "h.sandbox" },
        sandbox: { unauthenticatedSocksProxy: { "": "SocksGate" } },
      },
      h: {
        sandbox: { unauthenticatedSocksProxy: { "127.0.0.1:45*": "allow" } },
      },
    },
  });

  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        sandbox: { unauthenticatedSocksProxy: { "": "g.sandbox" } },
      },
    },
  });
  assert.equal(
    loadPolicy(dirs.project, true, { allowProjectLoosening: true }).defaultSandbox().unauthenticatedSocksEndpointDecision()?.("127.0.0.1:45678").action,
    "deny",
  );
  const initialSocks = inspectProjectPolicyLoosening(dirs.project, true);
  assert.equal(initialSocks.status, "not_loosening");
  saveTrustedProjectHashes(dirs.project, initialSocks.hashes);
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "trusted");

  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        sandbox: { unauthenticatedSocksProxy: { "": "g.sandbox", "127.0.0.1:45*": "h.sandbox" } },
      },
    },
  });
  assert.equal(
    loadPolicy(dirs.project, false).defaultSandbox().unauthenticatedSocksEndpointDecision()?.("127.0.0.1:45678").action,
    "deny",
  );
  assert.equal(
    loadPolicy(dirs.project, true, { allowProjectLoosening: true }).defaultSandbox().unauthenticatedSocksEndpointDecision()?.("127.0.0.1:45678").action,
    "allow",
  );
  const loosenedSocks = inspectProjectPolicyLoosening(dirs.project, true);
  assert.equal(loosenedSocks.status, "prompt_required");
  assert.notEqual(loosenedSocks.hashUpdated, true);
  assert.deepEqual(getTrustedProjectHashes(dirs.project), initialSocks.hashes);
});

test("registerType rejects custom terminal actions and supports built-in allowRead and denyWrite with evaluation and clamping", () => {
  for (const badTerminalActions of [["full", "redacted"], ["custom"], [""], [123], "allow"]) {
    assert.throws(
      () => registerType({
        name: "BadTerminal",
        terminalActions: badTerminalActions,
        validateRules(raw) {
          return { compiled: raw, references: [] };
        },
        evaluate() {
          return [];
        },
      }),
      /terminalActions/,
    );
  }
  assert.equal(listTypes().has("BadTerminal"), false);

  const defaultChecks = {};
  registerType({
    name: "DefaultTerminals",
    validateRules(raw, ctx) {
      defaultChecks.allow = ctx.isTerminalAction("allow");
      defaultChecks.deny = ctx.isTerminalAction("deny");
      defaultChecks.ask = ctx.isTerminalAction("ask");
      defaultChecks.allowRead = ctx.isTerminalAction("allowRead");
      defaultChecks.denyWrite = ctx.isTerminalAction("denyWrite");
      return { compiled: raw, references: [] };
    },
    evaluate(compiled) {
      return [{ target: compiled.action, specificity: [0] }];
    },
  });

  const readOnlyChecks = {};
  const rank = (action) => ({ deny: 0, ask: 1, denyWrite: 2, allowRead: 3, allow: 4 }[action] ?? 5);
  registerType({
    name: "AccessMode",
    terminalActions: ["allow", "deny", "ask", "allowRead", "denyWrite"],
    validateRules(raw, ctx) {
      readOnlyChecks.allow = ctx.isTerminalAction("allow");
      readOnlyChecks.deny = ctx.isTerminalAction("deny");
      readOnlyChecks.ask = ctx.isTerminalAction("ask");
      readOnlyChecks.allowRead = ctx.isTerminalAction("allowRead");
      readOnlyChecks.denyWrite = ctx.isTerminalAction("denyWrite");
      const actions = Array.isArray(raw.actions) ? raw.actions : [raw.action];
      for (const action of actions) {
        if (!ctx.isTerminalAction(action)) {
          throw new Error(`unexpected non-terminal action ${action}`);
        }
      }
      return { compiled: { actions }, references: [] };
    },
    evaluate(compiled) {
      return compiled.actions.map((action) => ({ target: action, specificity: [0] }));
    },
    compareConfigStrictness(compiled, baseline) {
      if (!baseline) return "incomparable";
      const projRank = Math.min(...compiled.actions.map(rank));
      const globRank = Math.min(...baseline.actions.map(rank));
      if (projRank > globRank) return "looser";
      return projRank < globRank ? "stricter" : "equal";
    },
  });

  // Verify default vs explicit allowRead/denyWrite recognition and equal-specificity tie-breaking.
  config("global", {
    defaultGroup: "g",
    groups: {
      g: {
        DefaultTerminals: { action: "allow" },
        AccessMode: { actions: ["allow", "allowRead"] },
      },
      tieDenyWrite: {
        AccessMode: { actions: ["allow", "allowRead", "denyWrite"] },
      },
      tieDeny: {
        AccessMode: { actions: ["denyWrite", "allowRead", "deny"] },
      },
    },
  });
  const basePolicy = loadPolicy(dirs.project, false);
  assert.deepEqual(defaultChecks, {
    allow: true,
    deny: true,
    ask: true,
    allowRead: false,
    denyWrite: false,
  });
  assert.deepEqual(readOnlyChecks, {
    allow: true,
    deny: true,
    ask: true,
    allowRead: true,
    denyWrite: true,
  });
  assert.deepEqual(
    { target: basePolicy.evaluate("AccessMode", {})?.target, isTerminal: basePolicy.evaluate("AccessMode", {})?.isTerminal },
    { target: "allowRead", isTerminal: true },
  );
  assert.deepEqual(
    { target: basePolicy.evaluateTarget("tieDenyWrite.AccessMode", {})?.target, isTerminal: basePolicy.evaluateTarget("tieDenyWrite.AccessMode", {})?.isTerminal },
    { target: "denyWrite", isTerminal: true },
  );
  assert.deepEqual(
    { target: basePolicy.evaluateTarget("tieDeny.AccessMode", {})?.target, isTerminal: basePolicy.evaluateTarget("tieDeny.AccessMode", {})?.isTerminal },
    { target: "deny", isTerminal: true },
  );

  // Tightening: global allow -> project denyWrite / allowRead is preserved under unapproved clamping.
  config("global", {
    defaultGroup: "g",
    groups: {
      g: { AccessMode: { action: "allow" } },
    },
  });
  config("project", {
    defaultGroup: "p",
    groups: {
      p: { AccessMode: { action: "denyWrite" } },
      pRead: { AccessMode: { action: "allowRead" } },
    },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "not_loosening");
  const clampedTight = loadPolicy(dirs.project, true, { allowProjectLoosening: false });
  assert.equal(clampedTight.evaluate("AccessMode", {})?.target, "denyWrite");
  assert.equal(clampedTight.evaluateTarget("p.AccessMode", {})?.target, "denyWrite");
  assert.equal(clampedTight.evaluateTarget("pRead.AccessMode", {})?.target, "allowRead");

  // Loosening: global denyWrite -> project allowRead or allow is rejected unless approved; global deny beats denyWrite/allowRead.
  config("global", {
    defaultGroup: "g",
    groups: {
      g: { AccessMode: { action: "denyWrite" } },
    },
  });
  config("project", {
    defaultGroup: "p",
    groups: {
      p: { AccessMode: { action: "allowRead" } },
    },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "prompt_required");
  assert.throws(
    () => loadPolicy(dirs.project, true, { allowProjectLoosening: false }),
    (err) => err instanceof ProjectPolicyLooseningError && /loosens global policy for type "AccessMode"/.test(err.message),
  );
  assert.equal(loadPolicy(dirs.project, false).evaluate("AccessMode", {})?.target, "denyWrite");
  assert.equal(loadPolicy(dirs.project, true, { allowProjectLoosening: true }).evaluate("AccessMode", {})?.target, "allowRead");

  // Runtime clamping also clamps denyWrite/allowRead against a stricter global deny even if compareConfigStrictness returns false.
  registerType({
    name: "ClampedAccess",
    terminalActions: ["allow", "deny", "ask", "allowRead", "denyWrite"],
    validateRules(raw) {
      return { compiled: { action: raw.action }, references: [] };
    },
    evaluate(compiled) {
      return [{ target: compiled.action, specificity: [0] }];
    },
    compareConfigStrictness: () => "equal",
  });
  config("global", {
    defaultGroup: "g",
    groups: {
      g: { ClampedAccess: { action: "deny" } },
    },
  });
  config("project", {
    defaultGroup: "p",
    groups: {
      p: { ClampedAccess: { action: "denyWrite" } },
      pRead: { ClampedAccess: { action: "allowRead" } },
    },
  });
  const clampedRuntime = loadPolicy(dirs.project, true, { allowProjectLoosening: false });
  assert.equal(clampedRuntime.evaluate("ClampedAccess", {})?.target, "deny");
  assert.equal(clampedRuntime.evaluateTarget("p.ClampedAccess", {})?.target, "deny");
  assert.equal(clampedRuntime.evaluateTarget("pRead.ClampedAccess", {})?.target, "deny");
});

test("valid late registrations succeed after startup global-only fallback on unapproved project loosening", (t) => {
  const rank = (mode) => (mode === "deny" ? 0 : 1);
  registerType({
    name: "CheckMode",
    terminalActions: ["allow", "deny"],
    validateRules(raw) {
      return { compiled: { mode: raw.mode }, references: [] };
    },
    evaluate(compiled) {
      return [{ target: compiled.mode, specificity: [0] }];
    },
    compareConfigStrictness(compiled, baseline) {
      if (!baseline) return "incomparable";
      const r1 = rank(compiled.mode);
      const r2 = rank(baseline.mode);
      if (r1 > r2) return "looser";
      return r1 < r2 ? "stricter" : "equal";
    },
  });

  config("global", {
    defaultGroup: "g",
    groups: {
      g: {
        CheckMode: { mode: "deny" },
      },
    },
  });
  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        CheckMode: { mode: "allow" },
      },
    },
  });

  const hooks = new Map();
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

  const ctx = {
    cwd: dirs.project,
    hasUI: false,
    ui: { notify() {} },
    isProjectTrusted: () => true,
  };
  for (const fn of hooks.get("session_start") ?? []) fn({ reason: "startup" }, ctx);
  t.after(() => {
    for (const fn of hooks.get("session_shutdown") ?? []) fn({ reason: "exit" }, ctx);
  });

  // Startup without approving loosening falls back to global-only group "g".
  assert.equal(getActivePolicy()?.defaultGroup, "g");
  assert.equal(getActivePolicy()?.evaluate("CheckMode", {})?.target, "deny");

  // An unrelated valid late registration must succeed, keep "late" registered, and stay global-only without loosening.
  events.emit("pi-permission-groups:register", {
    groups: {
      late: {
        tool: { status: "deny" },
      },
    },
  });
  assert.equal(listGroups().has("late"), true);
  assert.equal(getActivePolicy()?.defaultGroup, "g");
  assert.equal(getActivePolicy()?.evaluate("CheckMode", {})?.target, "deny");
  assert.equal(getActivePolicy()?.evaluateTarget("late.tool", { tool: "status", input: {} })?.target, "deny");

  // Invalid late registration still throws and rolls back cleanly.
  assert.throws(
    () => events.emit("pi-permission-groups:register", {
      groups: {
        badLate: {
          tool: { status: "missing.target" },
        },
      },
    }),
    /unknown policy target "missing\.target"/,
  );
  assert.equal(listGroups().has("badLate"), false);
  assert.equal(listGroups().has("late"), true);
  assert.equal(getActivePolicy()?.defaultGroup, "g");
  assert.equal(getActivePolicy()?.evaluate("CheckMode", {})?.target, "deny");
});

test("empty project config preserves inherited custom-routed userShell sandbox confinement", () => {
  registerType({
    name: "ShellRoute",
    terminalActions: ["allow", "deny", "ask"],
    validateRules(raw) {
      return { compiled: { target: raw.target }, references: [raw.target] };
    },
    evaluate(compiled) {
      return [{ target: compiled.target, specificity: [0] }];
    },
    compareConfigStrictness: () => "equal",
  });

  config("global", {
    defaultGroup: "g",
    groups: {
      g: {
        ShellRoute: { target: "alt.sandbox" },
        userShell: "g.ShellRoute",
        sandbox: {
          network: { "": "deny" },
        },
      },
      alt: {
        sandbox: {
          network: { "example.com": "allow", "": "deny" },
        },
      },
    },
  });
  config("project", {});

  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "not_loosening");
  const clamped = loadPolicy(dirs.project, true, { allowProjectLoosening: false });
  assert.equal(clamped.userShell(), "g.ShellRoute");
  assert.equal(clamped.userShellSandbox(undefined, "alt.sandbox").domain("example.com"), "allow");
});

test("registerGroup, registerGroups, and registerType reject reserved denyWrite name without poisoning loadPolicy", () => {
  assert.throws(
    () => registerGroup("denyWrite", {}),
    /groups\.denyWrite: "denyWrite" is reserved and cannot be declared as a group/,
  );
  assert.throws(
    () => registerGroups({ validGroup: {}, denyWrite: {} }),
    /groups\.denyWrite: "denyWrite" is reserved and cannot be declared as a group/,
  );
  assert.throws(
    () => registerGroup("customGroup", { denyWrite: {} }),
    /groups\.customGroup\.denyWrite: reserved key cannot be a policy type name/,
  );
  assert.throws(
    () => registerType(createPrefixType("denyWrite")),
    /policy type "denyWrite": reserved key cannot be a policy type name/,
  );

  assert.equal(listGroups().has("denyWrite"), false);
  assert.equal(listGroups().has("validGroup"), false);
  assert.equal(listGroups().has("customGroup"), false);
  assert.equal(listTypes().has("denyWrite"), false);

  const policy = loadPolicy(dirs.project, false);
  assert.equal(policy.defaultGroup, "default");
});

test("invalid compareConfigStrictness return value fails closed during inspection without refreshing trust", () => {
  registerType({
    name: "probe",
    terminalActions: ["allow", "deny", "ask"],
    validateRules(raw) {
      return { compiled: { action: raw.action }, references: [] };
    },
    evaluate(compiled) {
      return [{ target: compiled.action, specificity: [0] }];
    },
    compareConfigStrictness() {
      return undefined;
    },
  });

  config("global", {
    defaultGroup: "g",
    groups: {
      g: {
        probe: { action: "deny" },
        tool: { bash: "allow" },
      },
      alt: {
        probe: { action: "allow" },
        tool: { bash: "allow" },
      },
    },
  });

  config("project", { defaultGroup: "g" });
  const initial = inspectProjectPolicyLoosening(dirs.project, true);
  assert.equal(initial.status, "not_loosening");
  saveTrustedProjectHashes(dirs.project, initial.hashes);
  const trustedBefore = getTrustedProjectHashes(dirs.project);
  assert.ok(trustedBefore);

  // Switching defaultGroup to "alt" invokes probe.compareConfigStrictness -> undefined must NOT refresh trust or allow loading.
  config("project", { defaultGroup: "alt" });
  assert.throws(
    () => inspectProjectPolicyLoosening(dirs.project, true),
    /policy type "probe"\.compareConfigStrictness must return "stricter", "equal", "looser", or "incomparable"/,
  );
  assert.deepEqual(getTrustedProjectHashes(dirs.project), trustedBefore);
  assert.throws(
    () => loadPolicy(dirs.project, true, { allowProjectLoosening: false }),
    /policy type "probe"\.compareConfigStrictness must return "stricter", "equal", "looser", or "incomparable"/,
  );
  assert.throws(
    () => loadPolicy(dirs.project, true, { allowProjectLoosening: true }),
    /policy type "probe"\.compareConfigStrictness must return "stricter", "equal", "looser", or "incomparable"/,
  );

  // Defining probe in a project group also fails closed on invalid compareConfigStrictness.
  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        probe: { action: "allow" },
      },
    },
  });
  assert.throws(
    () => inspectProjectPolicyLoosening(dirs.project, true),
    /policy type "probe"\.compareConfigStrictness must return "stricter", "equal", "looser", or "incomparable"/,
  );
  assert.deepEqual(getTrustedProjectHashes(dirs.project), trustedBefore);
});

test("reviewer chain loosening treats non-human chains as looser than human-only chains", () => {
  registerReviewers([
    {
      name: "human.a",
      isHuman: true,
      review: () => ({ decision: "fallback" }),
      // Intentionally omits compareConfigStrictness to verify human-only beats non-human without needing it,
      // while still failing closed against another human-only chain.
    },
    {
      name: "human.b",
      isHuman: true,
      compareConfigStrictness: () => "equal",
      review: () => ({ decision: "fallback" }),
    },
    {
      name: "bot.a",
      isHuman: false,
      validateConfig: (cfg) => ({ threshold: cfg.threshold ?? 0.5 }),
      compareConfigStrictness: (p, g) => (!g ? "incomparable" : p.threshold < g.threshold ? "looser" : p.threshold > g.threshold ? "stricter" : "equal"),
      review: () => ({ decision: "fallback" }),
    },
    {
      name: "bot.b",
      isHuman: false,
      compareConfigStrictness: () => "equal",
      review: () => ({ decision: "fallback" }),
    },
  ]);

  // 1. Global chain with non-human reviewer (ai-reviewer or custom bot) vs human-only project chains:
  //    human-only project chains are ALWAYS stricter (not loosening), regardless of reviewer count/names/compareConfigStrictness.
  config("global", {
    defaultGroup: "g",
    groups: {
      g: {
        reviewerChains: {
          review: { "ai-reviewer": { model: "openai/gpt-5", failureMode: "deny" }, "pi2.nvim": {} },
          aiChain: { "ai-reviewer": { model: "openai/gpt-5", failureMode: "deny" }, "pi2.nvim": {} },
          botChain: { "bot.a": { threshold: 0.7 }, "pi2.nvim": {} },
          humanGlobal: { "pi2.nvim": {} },
          humanPair: { "human.b": {}, "pi2.nvim": {} },
          emptyGlobal: {},
        },
        tool: {
          bareReviewAiToPi2: "review",
          aiToPi2: "aiChain",
          aiToEmpty: "aiChain",
          aiToCustomHuman: "aiChain",
          botToHuman: "botChain",
          botToSameBotTight: "botChain",
          botToSameBotLoose: "botChain",
          botToOtherBot: "botChain",
          humanToAi: "humanGlobal",
          humanToBot: "humanGlobal",
          humanToMixed: "humanGlobal",
          emptyToAi: "emptyGlobal",
          humanPairToDifferentHuman: "humanPair",
          humanPairToSameHuman: "humanPair",
        },
      },
    },
  });
  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        reviewerChains: {
          review: { "pi2.nvim": {} },
          pEmpty: {},
          pHumanNoCheck: { "human.a": {} },
          pHumanSame: { "human.b": {}, "pi2.nvim": {} },
          pHumanDiff: { "pi2.nvim": {} },
          pBotTight: { "bot.a": { threshold: 0.9 }, "pi2.nvim": {} },
          pBotLoose: { "bot.a": { threshold: 0.4 }, "pi2.nvim": {} },
          pBotOther: { "bot.b": {}, "pi2.nvim": {} },
          pAi: { "ai-reviewer": { model: "openai/gpt-5", failureMode: "deny" } },
          pMixed: { "pi2.nvim": {}, "bot.b": {} },
        },
        tool: {
          "": "g.tool",
          aiToPi2: "review",
          aiToEmpty: "pEmpty",
          aiToCustomHuman: "pHumanNoCheck",
          botToHuman: "pHumanNoCheck",
          botToSameBotTight: "pBotTight",
          botToSameBotLoose: "pBotLoose",
          botToOtherBot: "pBotOther",
          humanToAi: "pAi",
          humanToBot: "pBotTight",
          humanToMixed: "pMixed",
          emptyToAi: "pAi",
          humanPairToDifferentHuman: "pHumanDiff",
          humanPairToSameHuman: "pHumanSame",
        },
      },
    },
  });

  const strict = loadPolicy(dirs.project, true);
  // Human-only project chains beat global chains containing ai-reviewer or custom non-human reviewer.
  assert.equal(strict("bareReviewAiToPi2", {}), "p.review");
  assert.equal(strict("aiToPi2", {}), "p.review");
  assert.equal(strict("aiToEmpty", {}), "p.pEmpty");
  assert.equal(strict("aiToCustomHuman", {}), "p.pHumanNoCheck");
  assert.equal(strict("botToHuman", {}), "p.pHumanNoCheck");

  // Both chains contain non-human reviewers: existing conventions still apply.
  assert.equal(strict("botToSameBotTight", {}), "p.pBotTight");
  assert.equal(strict("botToSameBotLoose", {}), "g.botChain");
  assert.equal(strict("botToOtherBot", {}), "g.botChain");

  // Non-human project chains always loosen human-only global chains (including empty chain {}).
  assert.equal(strict("humanToAi", {}), "g.humanGlobal");
  assert.equal(strict("humanToBot", {}), "g.humanGlobal");
  assert.equal(strict("humanToMixed", {}), "g.humanGlobal");
  assert.equal(strict("emptyToAi", {}), "g.emptyGlobal");

  // Both chains are human-only: existing conventions still apply.
  assert.equal(strict("humanPairToDifferentHuman", {}), "g.humanPair");
  assert.equal(strict("humanPairToSameHuman", {}), "p.pHumanSame");

  // 2. inspectProjectPolicyLoosening reports non-loosening when project replaces global ai-reviewer chain
  //    with a human-only chain, and reports loosening in the reverse direction.
  config("global", {
    defaultGroup: "g",
    groups: {
      g: {
        reviewerChains: {
          review: { "ai-reviewer": { model: "openai/gpt-5", failureMode: "deny" }, "pi2.nvim": {} },
        },
        tool: { read: "review" },
      },
    },
  });
  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        reviewerChains: {
          review: { "pi2.nvim": {} },
        },
        tool: { read: "review" },
      },
    },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "not_loosening");

  config("global", {
    defaultGroup: "g",
    groups: {
      g: {
        reviewerChains: {
          review: { "pi2.nvim": {} },
        },
        tool: { read: "review" },
      },
    },
  });
  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        reviewerChains: {
          review: { "ai-reviewer": { model: "openai/gpt-5", failureMode: "deny" }, "pi2.nvim": {} },
        },
        tool: { read: "review" },
      },
    },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "prompt_required");
});

test("undeclared sandbox and undeclared rules under each sandbox resource default to review", () => {
  // 1. Undeclared sandbox in global config defaults all four resources to review (default.review or group.review).
  config("global", {
    defaultGroup: "minimal",
    groups: {
      minimal: {
        tool: { bash: "sandbox", read: "sandbox" },
      },
    },
  });
  let policy = loadPolicy(dirs.project, false);
  for (const sb of [policy.defaultSandbox(), policy.sandbox("bash", {}), policy.userShellSandbox()]) {
    assert.equal(sb.domain("example.com"), "default.review");
    assert.equal(sb.path([join(dirs.project, "notes.txt")], false, "read"), "default.review");
    assert.equal(sb.path([join(dirs.project, "notes.txt")], false, "write"), "default.review");
    assert.equal(sb.unixSocket("/tmp/test.sock"), "default.review");
    assert.equal(sb.unauthenticatedSocksEndpointDecision()("127.0.0.1:45678").action, "default.review");
    assert.equal(sb.unauthenticatedSocksEndpointDecision()("127.0.0.2:45678").action, "deny");
    assert.equal(sb.unauthenticatedSocksEndpointDecision(false), undefined);
  }
  assert.equal(policy.evaluate("sandbox", { resource: "network", value: "example.com" })?.target, "default.review");
  assert.equal(policy.evaluate("sandbox", { resource: "filesystem", value: "notes.txt", access: "read" })?.target, "default.review");
  assert.equal(policy.evaluate("sandbox", { resource: "filesystem", value: "notes.txt", access: "write" })?.target, "default.review");
  assert.equal(policy.evaluate("sandbox", { resource: "unixSockets", value: "/tmp/test.sock" })?.target, "default.review");
  assert.equal(policy.evaluate("sandbox", { resource: "unauthenticatedSocksProxy", value: "127.0.0.1:45678" })?.target, "default.review");

  // 2. Group-scoped review chain is used when sandbox or individual sandbox resources are undeclared.
  config("global", {
    defaultGroup: "custom",
    groups: {
      custom: {
        reviewerChains: { review: { "pi2.nvim": {} } },
        tool: { bash: "sandbox" },
      },
    },
  });
  policy = loadPolicy(dirs.project, false);
  for (const sb of [policy.defaultSandbox(), policy.sandbox("bash", {}), policy.userShellSandbox()]) {
    assert.equal(sb.domain("example.com"), "custom.review");
    assert.equal(sb.path([join(dirs.project, "notes.txt")], false, "read"), "custom.review");
    assert.equal(sb.path([join(dirs.project, "notes.txt")], false, "write"), "custom.review");
    assert.equal(sb.unixSocket("/tmp/test.sock"), "custom.review");
    assert.equal(sb.unauthenticatedSocksEndpointDecision()("127.0.0.1:45678").action, "custom.review");
  }

  // 3. Partial sandbox objects default each omitted/unmatched resource to review.
  for (const sandboxConfig of [
    {},
    { network: { "allowed.example": "allow" } },
    { filesystem: { "./allowed.txt": "allow" } },
    { unixSockets: { "/tmp/other.sock": "deny" } },
    { unauthenticatedSocksProxy: { "127.0.0.1:4500": "allow" } },
  ]) {
    config("global", {
      defaultGroup: "partial",
      groups: {
        partial: {
          reviewerChains: { review: { "pi2.nvim": {} } },
          sandbox: sandboxConfig,
        },
      },
    });
    const sb = loadPolicy(dirs.project, false).defaultSandbox();
    assert.equal(sb.domain("unmatched.example"), "partial.review");
    assert.equal(sb.path([join(dirs.project, "unmatched.txt")], false, "read"), "partial.review");
    assert.equal(sb.path([join(dirs.project, "unmatched.txt")], false, "write"), "partial.review");
    assert.equal(sb.unixSocket("/tmp/unmatched.sock"), "partial.review");
    assert.equal(sb.unauthenticatedSocksEndpointDecision()("127.0.0.1:45678").action, "partial.review");
  }

  // 4. Explicit review/ask on unauthenticatedSocksProxy is preserved and overridden by stricter network 127.0.0.1 deny.
  config("global", {
    defaultGroup: "socksRev",
    groups: {
      socksRev: {
        sandbox: {
          network: { "127.0.0.1": "deny" },
          unauthenticatedSocksProxy: "review",
        },
      },
    },
  });
  assert.equal(loadPolicy(dirs.project, false).defaultSandbox().unauthenticatedSocksEndpointDecision()("127.0.0.1:45678").action, "deny");

  config("global", {
    defaultGroup: "socksRevOnly",
    groups: {
      socksRevOnly: {
        sandbox: { unauthenticatedSocksProxy: "review" },
      },
    },
  });
  assert.equal(loadPolicy(dirs.project, false).defaultSandbox().unauthenticatedSocksEndpointDecision()("127.0.0.1:45678").action, "default.review");

  // 5. Loosening detection treats omitted global sandbox and omitted unauthenticatedSocksProxy as review (not deny).
  config("global", {
    defaultGroup: "g",
    groups: {
      g: {
        tool: { bash: "sandbox" },
      },
    },
  });
  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        sandbox: {
          unauthenticatedSocksProxy: "review",
        },
      },
    },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "not_loosening");

  // Global explicit deny on unauthenticatedSocksProxy is caught when project omits unauthenticatedSocksProxy or omits sandbox.
  config("global", {
    defaultGroup: "g",
    groups: {
      g: {
        sandbox: {
          unauthenticatedSocksProxy: "deny",
        },
      },
    },
  });
  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        sandbox: {
          network: "deny",
        },
      },
    },
  });
  assert.equal(inspectProjectPolicyLoosening(dirs.project, true).status, "prompt_required");

  // Project with looser review chain omitting unixSockets / unauthenticatedSocksProxy is caught as loosening.
  config("global", {
    defaultGroup: "g",
    groups: {
      g: {
        reviewerChains: { review: { "pi2.nvim": {} } },
        sandbox: {},
      },
    },
  });
  config("project", {
    defaultGroup: "p",
    groups: {
      p: {
        reviewerChains: { review: { "ai-reviewer": { model: "openai/gpt-5", failureMode: "deny" }, "pi2.nvim": {} } },
        sandbox: {},
      },
    },
  });
  const looseReview = inspectProjectPolicyLoosening(dirs.project, true);
  assert.equal(looseReview.status, "prompt_required");
  assert.ok(looseReview.reasons.some((r) => r.includes("sandbox.unauthenticatedSocksProxy")));
  assert.ok(looseReview.reasons.some((r) => r.includes("sandbox.unixSockets")));
});

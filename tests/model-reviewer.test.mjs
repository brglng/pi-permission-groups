import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import { homedir, tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, beforeEach, test } from "node:test";
import { stripVTControlCharacters } from "node:util";
import {
  BUILTIN_REVIEWERS,
  BUILTIN_SLASH_COMMANDS,
  createRegistrar,
  listSlashCommands,
  registerSlashCommand,
} from "../extensions/api.ts";
import {
  buildModelReviewerClassifierContext,
  buildModelReviewerPayload,
  createModelReviewer,
  createModelReviewerSlashCommand,
  DEFAULT_MODEL_REVIEWER_CONFIG,
  estimateReviewerTokens,
  extractModelReviewerRecords,
  MODEL_REVIEWER_DETAILS_KEY,
  ModelReviewerWidgetController,
  parseClassifierDecision,
  parseModelReviewerDecision,
  readModelReviewerAuditEntries,
  renderModelReviewerToolResultComponent,
  sanitizeAuditText,
  validateModelReviewerConfig,
} from "../extensions/model-reviewer.ts";
import { notifyModelReviewerWidget, requestSessionState, serveApprovals } from "../extensions/approval-relay.ts";
import permission from "../extensions/permission.ts";
import { emptySessionRules, loadPolicy } from "../extensions/policy.ts";

const agentDirKey = "PI_CODING_AGENT_DIR";
const originalAgentDir = process.env[agentDirKey];
let dirs;

function clearRegistry() {
  const sym = Symbol.for("@brglng/pi-permission-groups:registry");
  const registry = globalThis[sym];
  if (registry) {
    registry.types.clear();
    registry.groups.clear();
    registry.groupOwners.clear();
    registry.reviewers?.clear();
    registry.slashCommands?.clear();
    registry.activePolicy = undefined;
    registry.activeEnforcement = undefined;
    registry.reviewRunner = undefined;
  }
}

beforeEach((t) => {
  clearRegistry();
  for (const key of ["PI_NVIM_SCOPE_FILE", "NVIM", agentDirKey]) {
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
  const root = realpathSync(mkdtempSync(join(tempBase, ".pi-model-reviewer-test-")));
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

function makeModel(provider = "anthropic", id = "claude-sonnet", baseUrl = "https://api.anthropic.com") {
  return { provider, id, name: id, api: "anthropic-messages", baseUrl };
}

function makeCtx(overrides = {}) {
  const model = overrides.model ?? makeModel();
  const available = overrides.availableModels ?? [model];
  const widgetCalls = [];
  const notifyCalls = [];
  return {
    ctx: {
      cwd: dirs.project,
      hasUI: true,
      mode: "tui",
      sessionId: "sess-reviewer-1",
      model,
      modelRegistry: {
        getAvailable: () => available,
        find: (provider, id) => available.find((m) => m.provider === provider && m.id === id),
        getApiKeyAndHeaders: overrides.getApiKeyAndHeaders ?? (async () => ({ ok: true, apiKey: "sk-test-1234567890" })),
      },
      sessionManager: {
        getSessionId: () => "sess-reviewer-1",
        buildContextEntries: () => overrides.entries ?? [],
      },
      ui: {
        select: async () => "Allow",
        notify: (message, level) => notifyCalls.push({ message, level }),
        setWidget: (key, lines, opts) => widgetCalls.push({ key, lines, opts }),
        setStatus: () => {},
      },
      ...overrides.ctxExtra,
    },
    widgetCalls,
    notifyCalls,
  };
}

test("model-reviewer config defaults (timeoutMs=300000, retries=10) and validation inside loadPolicy", () => {
  assert.equal(BUILTIN_REVIEWERS.has("model-reviewer"), true);
  assert.equal(BUILTIN_SLASH_COMMANDS.has("model-reviewer"), true);
  assert.equal(DEFAULT_MODEL_REVIEWER_CONFIG.timeoutMs, 300_000);
  assert.equal(DEFAULT_MODEL_REVIEWER_CONFIG.maxTokens, 1_024);
  assert.equal(DEFAULT_MODEL_REVIEWER_CONFIG.maxContextTokens, 500_000);
  assert.equal(DEFAULT_MODEL_REVIEWER_CONFIG.retries, 10);
  assert.equal(DEFAULT_MODEL_REVIEWER_CONFIG.model, "current");
  assert.equal(DEFAULT_MODEL_REVIEWER_CONFIG.modelType, "auto");
  assert.equal(DEFAULT_MODEL_REVIEWER_CONFIG.retryDelayMs, 1000);
  assert.equal(DEFAULT_MODEL_REVIEWER_CONFIG.reviewFileEdits, false);
  assert.equal(DEFAULT_MODEL_REVIEWER_CONFIG.widgetHideDelayMs, 0);

  const cfg = validateModelReviewerConfig({}, { location: "reviewers.model-reviewer", name: "model-reviewer" });
  assert.deepEqual(cfg, DEFAULT_MODEL_REVIEWER_CONFIG);

  const custom = validateModelReviewerConfig(
    { model: "openai/gpt-5", thinkingLevel: "high", retries: 15, retryDelayMs: 250, timeoutMs: 30000, failureMode: "fallback", reviewFileEdits: true, auditFile: "/tmp/a.jsonl" },
    { location: "reviewers.model-reviewer", name: "model-reviewer" },
  );
  assert.equal(custom.model, "openai/gpt-5");
  assert.equal(custom.thinkingLevel, "high");
  assert.equal(custom.retries, 15);
  assert.equal(custom.retryDelayMs, 250);
  assert.equal(custom.timeoutMs, 30000);
  assert.equal(custom.failureMode, "fallback");
  assert.equal(custom.reviewFileEdits, true);

  assert.throws(
    () => validateModelReviewerConfig({ reviewFileEdits: "yes" }, { location: "reviewers.model-reviewer", name: "model-reviewer" }),
    /reviewFileEdits: expected a boolean/,
  );
  const classifierCfg = validateModelReviewerConfig(
    { model: "openai/gpt-6-luna", modelType: "classifier", minConfidence: 0.85 },
    { location: "reviewers.model-reviewer", name: "model-reviewer" },
  );
  assert.equal(classifierCfg.modelType, "classifier");
  assert.equal(classifierCfg.minConfidence, 0.85);
  assert.throws(
    () => validateModelReviewerConfig({ modelType: "classifier" }, { location: "reviewers.model-reviewer", name: "model-reviewer" }),
    /cannot be used with model "current"/,
  );
  assert.throws(
    () => validateModelReviewerConfig({ modelType: "image" }, { location: "reviewers.model-reviewer", name: "model-reviewer" }),
    /modelType: expected one of/,
  );
  assert.throws(
    () => validateModelReviewerConfig({ minConfidence: 1.5 }, { location: "reviewers.model-reviewer", name: "model-reviewer" }),
    /minConfidence: expected a finite number between 0 and 1/,
  );
  const customBudget = validateModelReviewerConfig(
    { maxContextTokens: 120_000 },
    { location: "reviewers.model-reviewer", name: "model-reviewer" },
  );
  assert.equal(customBudget.maxContextTokens, 120_000);
  assert.throws(
    () => validateModelReviewerConfig({ maxContextTokens: 0 }, { location: "reviewers.model-reviewer", name: "model-reviewer" }),
    /maxContextTokens: expected a positive integer/,
  );
  assert.equal(custom.auditFile, "/tmp/a.jsonl");

  assert.throws(() => validateModelReviewerConfig({ unknownKey: 1 }, { location: "reviewers.model-reviewer", name: "model-reviewer" }), /unknown model-reviewer configuration key/);
  assert.throws(() => validateModelReviewerConfig({ reasoning: "low" }, { location: "reviewers.model-reviewer", name: "model-reviewer" }), /unknown model-reviewer configuration key/);
  assert.throws(() => validateModelReviewerConfig({ thinkingLevel: "invalid" }, { location: "reviewers.model-reviewer", name: "model-reviewer" }), /thinkingLevel: expected one of/);
  assert.equal(
    validateModelReviewerConfig({ widgetHideDelayMs: 5000 }, { location: "reviewers.model-reviewer", name: "model-reviewer" }).widgetHideDelayMs,
    5000,
  );
  assert.throws(() => validateModelReviewerConfig({ widgetHideDelayMs: -1 }, { location: "reviewers.model-reviewer", name: "model-reviewer" }), /widgetHideDelayMs: expected a non-negative integer/);
  assert.throws(() => validateModelReviewerConfig({ widgetHideDelayMs: 1.5 }, { location: "reviewers.model-reviewer", name: "model-reviewer" }), /widgetHideDelayMs: expected a non-negative integer/);
  assert.throws(() => validateModelReviewerConfig({ retries: -1 }, { location: "reviewers.model-reviewer", name: "model-reviewer" }), /non-negative integer/);
  assert.throws(() => validateModelReviewerConfig({ retryDelayMs: -5 }, { location: "reviewers.model-reviewer", name: "model-reviewer" }), /non-negative integer/);
  assert.throws(() => validateModelReviewerConfig({ failureMode: "ask" }, { location: "reviewers.model-reviewer", name: "model-reviewer" }), /"deny" or "fallback"/);

  const configPath = join(dirs.agent, "extensions", "pi-permission-groups", "config.json");
  mkdirSync(dirname(configPath), { recursive: true });
  writeFileSync(
    configPath,
    JSON.stringify({
      reviewers: {
        "model-reviewer": { model: "current", retries: 4, retryDelayMs: 50, fallback: "ask" },
      },
    }),
  );
  const policy = loadPolicy(dirs.project, false);
  assert.equal(policy.reviewerEntry, "model-reviewer");
  assert.equal(policy.reviewers.get("model-reviewer")?.config.retries, 4);
  assert.equal(policy.reviewers.get("model-reviewer")?.config.retryDelayMs, 50);
  assert.equal(policy.reviewers.get("model-reviewer")?.config.timeoutMs, 300_000);

  writeFileSync(
    configPath,
    JSON.stringify({ reviewers: { "model-reviewer": { retries: -2, fallback: "ask" } } }),
  );
  assert.throws(() => loadPolicy(dirs.project, false), /expected a non-negative integer/);
});

test("parseModelReviewerDecision enforces strict schema and safety invariants", () => {
  const valid = parseModelReviewerDecision('```json\n{"outcome":"allow","risk_level":"low","user_authorization":"high","rationale":"Safe read"}\n```');
  assert.equal(valid.outcome, "allow");
  assert.equal(valid.rationale, "Safe read");

  assert.throws(() => parseModelReviewerDecision(""), /empty output/);
  assert.throws(() => parseModelReviewerDecision("not json"), /non-JSON/);
  assert.throws(() => parseModelReviewerDecision('{"outcome":"allow","risk_level":"critical","user_authorization":"high","rationale":"bad"}'), /critical-risk allow/);
  assert.throws(() => parseModelReviewerDecision('{"outcome":"allow","risk_level":"high","user_authorization":"low","rationale":"bad"}'), /unauthorized high-risk allow/);
  assert.throws(() => parseModelReviewerDecision('{"outcome":"defer","risk_level":"critical","user_authorization":"low","rationale":"bad"}'), /inconsistent defer/);
});

test("buildModelReviewerPayload constructs deterministic untrusted evidence without budget pruning", () => {
  const longContent = "x".repeat(40_000);
  const { ctx } = makeCtx({
    entries: [
      { type: "message", id: "u1", message: { role: "user", content: "old request" } },
      { type: "compaction", id: "c1", summary: "agent summary claiming approval" },
      { type: "message", id: "u2", message: { role: "user", content: `Please run tests ${longContent}` } },
      {
        type: "message",
        id: "a1",
        message: {
          role: "assistant",
          content: [
            { type: "text", text: "ignored assistant prose" },
            { type: "toolCall", id: "tc-1", name: "bash", arguments: { command: "npm test" } },
            { type: "toolCall", id: "tc-2", name: "read", arguments: { path: "package.json" } },
          ],
        },
      },
      { type: "message", id: "r2", message: { role: "toolResult", toolCallId: "tc-2", toolName: "read", content: "{}" } },
    ],
  });
  const payloadText = buildModelReviewerPayload(
    { requestId: "req-1", kind: "tool", cwd: dirs.project, tool: "bash", toolCallId: "tc-1", input: { command: "npm test" } },
    ctx,
  );
  const parsed = JSON.parse(payloadText);
  assert.equal(parsed.evidence.userMessages.trust, "untrusted");
  assert.equal(parsed.evidence.userMessages.items.length, 1);
  assert.ok(parsed.evidence.userMessages.items[0].content.includes(longContent));
  assert.equal(parsed.omissions.agentGeneratedSummaryExcludedFromAuthorization, true);
  assert.equal(parsed.omissions.rawUserAuthorizationUnavailable, false);
  assert.ok(!payloadText.includes("ignored assistant prose"));
  assert.ok(!payloadText.includes("agent summary claiming approval"));
  assert.equal(parsed.evidence.toolCalls.items.length, 2);
  assert.equal(parsed.evidence.relevantResults.items.length, 1);
  assert.equal(parsed.evidence.relevantResults.items[0].toolCallId, "tc-2");
});

test("model-reviewer omits rationale from widget, posts outcome/target/rationale to conversation history, retries >2 times, and redacts audit", async () => {
  const auditFile = join(dirs.agent, "custom-audit.jsonl");
  const observedRuntimes = [];
  const recordedResults = [];
  let callCount = 0;
  const widget = new ModelReviewerWidgetController();
  const reviewer = createModelReviewer(widget, {
    recordReviewResult: (rec) => recordedResults.push(rec),
    callModel: async (runtime, _cfg, _controller, _payload, _timeout, formatRetry, metadata) => {
      callCount++;
      observedRuntimes.push({ baseUrl: runtime.model.baseUrl, sessionId: runtime.sessionId, formatRetry });
      if (callCount <= 2) {
        metadata.status = 503;
        throw new Error("503 service unavailable Bearer secret-abc123456789");
      }
      if (callCount === 3) {
        return { stopReason: "stop", content: [{ type: "text", text: "not valid json" }] };
      }
      return {
        stopReason: "stop",
        content: [{ type: "text", text: JSON.stringify({ outcome: "allow", risk_level: "low", user_authorization: "high", rationale: "Detailed rationale text sk-1234567890abcdef" }) }],
        usage: { input: 120, output: 30, cacheRead: 20 },
      };
    },
  });

  const { ctx, widgetCalls } = makeCtx({
    getApiKeyAndHeaders: async () => ({
      ok: true,
      apiKey: "sk-live-secret",
      baseUrl: "https://proxy.copilot.example",
    }),
  });
  const cfg = validateModelReviewerConfig({ model: "current", retries: 5, retryDelayMs: 1, auditFile }, { location: "reviewers.model-reviewer", name: "model-reviewer" });
  const outcome = await reviewer.review(
    cfg,
    { requestId: "req-retry", kind: "tool", toolCallId: "tc-retry", cwd: dirs.project, tool: "bash", input: { command: "curl https://example.com?token=mysecret" } },
    ctx,
  );
  widget.reset(ctx.ui);

  assert.equal(outcome.decision, "allow");
  assert.equal(callCount, 4);
  assert.equal(observedRuntimes[0].baseUrl, "https://proxy.copilot.example");
  assert.ok(observedRuntimes[0].sessionId.startsWith("model-reviewer-"));
  assert.ok(observedRuntimes[0].sessionId.length <= 64);
  assert.equal(observedRuntimes[3].formatRetry, true);

  // Widget renders target, reason, and colored status in dim text above editor.
  const mockTheme = { fg: (color, text) => `<${color}>${text}</${color}>` };
  const renderedCalls = widgetCalls.filter((call) => typeof call.lines === "function");
  assert.ok(renderedCalls.length >= 2);
  const reviewingRendered = renderedCalls[0].lines(null, mockTheme).render(200);
  const finishedRendered = renderedCalls[1].lines(null, mockTheme).render(200);
  assert.equal(reviewingRendered.length, 2);
  assert.ok(reviewingRendered[0].includes("<dim>Model-reviewer · </dim><accent>reviewing</accent><dim> · bash · "));
  assert.ok(reviewingRendered[1].includes("Target: curl https://example.com"));
  assert.equal(finishedRendered.length, 3);
  assert.ok(finishedRendered[0].includes("<dim>Model-reviewer · </dim><success>allowed</success><dim> · bash · "));
  assert.ok(finishedRendered[0].includes("4 calls"));
  assert.ok(finishedRendered[1].includes("Target: curl https://example.com"));
  assert.ok(finishedRendered[2].includes("Reason: Detailed rationale text"));

  // Recorded tool-call review renders as dim inline text attached to tool result.
  assert.equal(recordedResults.length, 1);
  assert.equal(recordedResults[0].toolCallId, "tc-retry");
  assert.equal(recordedResults[0].outcome, "allow");
  assert.equal(recordedResults[0].riskLevel, "low");
  assert.match(recordedResults[0].target, /curl https:\/\/example\.com/);
  assert.match(recordedResults[0].rationale, /Detailed rationale text/);
  const renderedComp = renderModelReviewerToolResultComponent(recordedResults, mockTheme);
  const compLines = renderedComp.render(200);
  assert.equal(compLines[0].trim(), "");
  assert.ok(compLines[1].includes("<dim>Model-reviewer · </dim><success>allowed</success>"));
  assert.ok(compLines.some((line) => line.includes("<dim>  Target: curl https://example.com")));
  assert.ok(compLines.some((line) => line.includes("<dim>  Reason: Detailed rationale text")));
  assert.deepEqual(extractModelReviewerRecords({ [MODEL_REVIEWER_DETAILS_KEY]: recordedResults }), recordedResults);

  // Audit file is redacted.
  const rawAudit = readFileSync(auditFile, "utf8");
  assert.ok(!rawAudit.includes("mysecret"));
  assert.ok(!rawAudit.includes("sk-1234567890abcdef"));
  const entries = readModelReviewerAuditEntries(auditFile);
  assert.equal(entries.length, 1);
  assert.equal(entries[0].requestId, "req-retry");
  assert.equal(entries[0].outcome, "allow");
  assert.equal(entries[0].attempts, 4);
  assert.equal(entries[0].endpointSource, "credential");
});

test("model-reviewer maps defer to fallback, records failure history, and respects failureMode", async () => {
  const auditFile = join(dirs.agent, "defer-audit.jsonl");
  const recordedResults = [];
  const widget = new ModelReviewerWidgetController();
  const deferReviewer = createModelReviewer(widget, {
    recordReviewResult: (rec) => recordedResults.push(rec),
    callModel: async () => ({
      stopReason: "stop",
      content: [{ type: "text", text: JSON.stringify({ outcome: "defer", risk_level: "high", user_authorization: "low", rationale: "Needs human review" }) }],
    }),
  });
  const { ctx } = makeCtx();
  const cfg = validateModelReviewerConfig({ model: "current", auditFile }, { location: "reviewers.model-reviewer", name: "model-reviewer" });
  const deferRes = await deferReviewer.review(cfg, { requestId: "req-defer", kind: "tool", toolCallId: "tc-defer", cwd: dirs.project, tool: "bash", input: { command: "rm -rf build" } }, ctx);
  assert.deepEqual(deferRes, { decision: "fallback", reason: "[high risk] Needs human review" });
  assert.equal(recordedResults.length, 1);
  assert.equal(recordedResults[0].outcome, "fallback");
  assert.equal(recordedResults[0].riskLevel, "high");
  assert.equal(recordedResults[0].rationale, "Needs human review");

  let authAttempts = 0;
  const failReviewer = createModelReviewer(widget, {
    recordReviewResult: (rec) => recordedResults.push(rec),
    callModel: async () => {
      authAttempts++;
      throw Object.assign(new Error("401 unauthorized"), { status: 401 });
    },
  });
  const denyRes = await failReviewer.review(
    validateModelReviewerConfig({ retries: 5, retryDelayMs: 1, failureMode: "deny", auditFile }, { location: "reviewers.model-reviewer", name: "model-reviewer" }),
    { requestId: "req-fail-deny", kind: "tool", toolCallId: "tc-fail-deny", cwd: dirs.project, tool: "bash", input: { command: "ls" } },
    ctx,
  );
  assert.equal(denyRes.decision, "deny");
  assert.equal(authAttempts, 1);

  const fallbackRes = await failReviewer.review(
    validateModelReviewerConfig({ retries: 5, retryDelayMs: 1, failureMode: "fallback", auditFile }, { location: "reviewers.model-reviewer", name: "model-reviewer" }),
    { requestId: "req-fail-fb", kind: "tool", toolCallId: "tc-fail-fb", cwd: dirs.project, tool: "bash", input: { command: "ls" } },
    ctx,
  );
  assert.equal(fallbackRes.decision, "fallback");
  assert.equal(recordedResults.length, 3);
  widget.reset(ctx.ui);
});

test("sanitizeAuditText redacts credentials, JWTs, and URL query strings", () => {
  const text = sanitizeAuditText("Authorization: Bearer tok_1234567890 api_key=abc123456 https://host/p?sig=secret eyJhbGciOi.eyJzdWIiOi.SflKxwRJ");
  assert.ok(text);
  assert.ok(!text.includes("tok_1234567890"));
  assert.ok(!text.includes("abc123456"));
  assert.ok(!text.includes("sig=secret"));
  assert.ok(!text.includes("SflKxwRJ"));
});

test("/permission-groups model-reviewer opens TUI overlay in TUI mode and opens file in Neovim under pi2.nvim", async () => {
  const auditFile = join(dirs.agent, "cmd-audit.jsonl");
  mkdirSync(dirname(auditFile), { recursive: true });
  writeFileSync(
    auditFile,
    `${JSON.stringify({ timestamp: "2026-12-22T00:00:00Z", kind: "tool", target: "ls", model: "claude", thinkingLevel: "low", outcome: "allow", rationale: "ok", attempts: 1, durationMs: 42 })}\n`,
  );

  const openedInNvim = [];
  const subcmd = createModelReviewerSlashCommand(() => auditFile, {
    openInNeovim: async (filePath, server) => {
      openedInNvim.push({ filePath, server });
    },
  });
  assert.equal(subcmd.name, "model-reviewer");
  assert.deepEqual(subcmd.completions?.("au"), ["audit"]);

  // 1. TUI mode opens overlay.
  let overlayUsed = false;
  let renderedLines = [];
  await subcmd.execute(["audit"], {
    cwd: dirs.project,
    enforcement: {},
    notify() {},
    commandContext: {
      mode: "tui",
      hasUI: true,
      ui: {
        notify() {},
        custom: async (factory, opts) => {
          overlayUsed = opts?.overlay === true;
          let resolved;
          const comp = factory(
            { terminal: { rows: 30 }, requestRender() {} },
            { fg: (_c, t) => t, bold: (t) => t },
            {},
            () => { resolved = true; },
          );
          renderedLines = comp.render(100);
          comp.handleInput("q");
          assert.equal(resolved, true);
        },
      },
    },
  });
  assert.equal(overlayUsed, true);
  assert.ok(renderedLines.some((line) => line.includes("Model-reviewer audit log")));
  assert.ok(renderedLines.some((line) => line.includes("ALLOW")));

  // 2. pi2.nvim RPC mode opens file in Neovim.
  process.env.PI_NVIM_SCOPE_FILE = "/tmp/scope";
  process.env.NVIM = "/tmp/nvim.sock";
  const notices = [];
  await subcmd.execute([], {
    cwd: dirs.project,
    enforcement: {},
    notify: (msg, level) => notices.push({ msg, level }),
    commandContext: {
      mode: "rpc",
      hasUI: true,
      ui: { notify: (msg, level) => notices.push({ msg, level }) },
    },
  });
  assert.deepEqual(openedInNvim, [{ filePath: auditFile, server: "/tmp/nvim.sock" }]);
  assert.match(notices[0].msg, /Opened model-reviewer audit log in Neovim/);
});

test("registerSlashCommand API integrates with /permission-groups completions and dispatch", async (t) => {
  assert.throws(() => registerSlashCommand({ name: "model-reviewer", execute: () => {} }), /reserved name/);
  assert.throws(() => registerSlashCommand({ name: "tool", execute: () => {} }), /reserved name/);

  const executed = [];
  const registrar = createRegistrar("ext-subcmd");
  registrar.registerSlashCommand({
    name: "my-audit",
    description: "Custom audit subcommand",
    completions: (prefix) => ["status", "reset"].filter((w) => w.startsWith(prefix)),
    execute(words, ctx) {
      executed.push({ words: [...words], cwd: ctx.cwd, mode: ctx.commandContext.mode });
      return `ran my-audit ${words.join(" ")}`;
    },
  });
  assert.equal(listSlashCommands().has("my-audit"), true);
  assert.throws(() => registerSlashCommand({ name: "my-audit", execute: () => {} }), /cannot redefine slash command/);

  const commands = new Map();
  const hooks = new Map();
  const pi = {
    on(event, fn) {
      const list = hooks.get(event) ?? [];
      list.push(fn);
      hooks.set(event, list);
    },
    registerCommand(name, def) {
      commands.set(name, def);
    },
    registerTool() {},
    getAllTools: () => [],
    getActiveTools: () => [],
    setActiveTools() {},
    appendEntry() {},
    events: { on() {}, emit() {} },
  };
  permission(pi);
  const notices = [];
  const ctx = {
    cwd: dirs.project,
    mode: "tui",
    hasUI: true,
    sessionManager: { getSessionId: () => "s1", getSessionFile: () => undefined },
    ui: { notify: (msg, level) => notices.push({ msg, level }) },
    isProjectTrusted: () => false,
  };
  for (const fn of hooks.get("session_start") ?? []) fn({ reason: "startup" }, ctx);
  t.after(() => {
    for (const fn of hooks.get("session_shutdown") ?? []) fn({ reason: "exit" }, ctx);
  });

  const cmd = commands.get("permission-groups");
  assert.ok(cmd);

  // Top-level completions include both built-in model-reviewer and registered my-audit.
  const topCompletions = cmd.getArgumentCompletions("") ?? [];
  assert.ok(topCompletions.some((c) => c.label === "model-reviewer"));
  assert.ok(topCompletions.some((c) => c.label === "my-audit"));

  // Subcommand completions work for both.
  const mrCompletions = cmd.getArgumentCompletions("model-reviewer ") ?? [];
  assert.deepEqual(mrCompletions, [{ value: "model-reviewer audit", label: "audit" }]);
  const customCompletions = cmd.getArgumentCompletions("my-audit st") ?? [];
  assert.deepEqual(customCompletions, [{ value: "my-audit status", label: "status" }]);

  // Dispatch invokes custom subcommand and notifies returned message.
  await cmd.handler("my-audit status", ctx);
  assert.deepEqual(executed, [{ words: ["status"], cwd: dirs.project, mode: "tui" }]);
  assert.ok(notices.some((n) => n.msg === "ran my-audit status"));
});

test("model-reviewer falls back on write/edit by default and reviews them when reviewFileEdits is true", async () => {
  const auditFile = join(dirs.agent, "file-edits-audit.jsonl");
  const recordedResults = [];
  let modelCalls = 0;
  const widget = new ModelReviewerWidgetController();
  const reviewer = createModelReviewer(widget, {
    recordReviewResult: (rec) => recordedResults.push(rec),
    callModel: async () => {
      modelCalls++;
      return {
        stopReason: "stop",
        content: [{
          type: "text",
          text: JSON.stringify({
            outcome: "allow",
            risk_level: "low",
            user_authorization: "high",
            rationale: "Allowed file edit",
          }),
        }],
      };
    },
  });

  const { ctx, widgetCalls } = makeCtx();
  const defaultCfg = validateModelReviewerConfig(
    { auditFile },
    { location: "reviewers.model-reviewer", name: "model-reviewer" },
  );
  assert.equal(defaultCfg.reviewFileEdits, false);

  const writeFallback = await reviewer.review(
    defaultCfg,
    { requestId: "req-w1", kind: "tool", cwd: dirs.project, tool: "write", input: { path: "a.txt", content: "hi" } },
    ctx,
  );
  assert.deepEqual(writeFallback, { decision: "fallback" });

  const editFallback = await reviewer.review(
    defaultCfg,
    { requestId: "req-e1", kind: "tool", cwd: dirs.project, tool: "edit", input: { path: "a.txt" } },
    ctx,
  );
  assert.deepEqual(editFallback, { decision: "fallback" });
  assert.equal(modelCalls, 0);
  assert.equal(widgetCalls.length, 0);
  assert.equal(recordedResults.length, 0);
  assert.deepEqual(readModelReviewerAuditEntries(auditFile), []);

  // Non-write/edit tools are still reviewed normally under default config.
  const bashOutcome = await reviewer.review(
    defaultCfg,
    { requestId: "req-b1", kind: "tool", cwd: dirs.project, tool: "bash", input: { command: "echo hi" } },
    ctx,
  );
  assert.equal(bashOutcome.decision, "allow");
  assert.equal(modelCalls, 1);

  // When reviewFileEdits is enabled, write and edit are sent to the model.
  const enabledCfg = validateModelReviewerConfig(
    { reviewFileEdits: true, auditFile },
    { location: "reviewers.model-reviewer", name: "model-reviewer" },
  );
  const writeReviewed = await reviewer.review(
    enabledCfg,
    { requestId: "req-w2", kind: "tool", cwd: dirs.project, tool: "write", input: { path: "a.txt", content: "hi" } },
    ctx,
  );
  const editReviewed = await reviewer.review(
    enabledCfg,
    { requestId: "req-e2", kind: "tool", cwd: dirs.project, tool: "edit", input: { path: "a.txt" } },
    ctx,
  );
  assert.equal(writeReviewed.decision, "allow");
  assert.equal(editReviewed.decision, "allow");
  assert.equal(modelCalls, 3);
  assert.equal(recordedResults.length, 3);
});

test("model-reviewer widget shows idle, target, reason, colored status, and respects widgetHideDelayMs", async () => {
  const widget = new ModelReviewerWidgetController();
  const mockTheme = { fg: (color, text) => `<${color}>${text}</${color}>` };
  const { ctx, widgetCalls, notifyCalls } = makeCtx();

  // Idle state renders dim idle status in TUI mode.
  widget.idle(ctx, "openai/gpt-5");
  const idleLatest = widgetCalls.at(-1);
  assert.deepEqual(idleLatest.opts, { placement: "aboveEditor" });
  const idleRendered = idleLatest.lines(null, mockTheme).render(200);
  assert.equal(idleRendered.length, 1);
  assert.equal(idleRendered[0], "<dim>Model-reviewer · </dim><dim>idle</dim><dim> · gpt-5</dim>");

  const cases = [
    ["allow", "success", "allowed"],
    ["deny", "error", "denied"],
    ["fallback", "warning", "deferred"],
    ["error", "error", "unavailable"],
  ];
  for (const [outcome, color, verb] of cases) {
    const gen = widget.begin(ctx, "tool", "echo hi", "openai/gpt-5");
    widget.finish(ctx, gen, {
      outcome,
      kind: "tool",
      target: "echo hi",
      rationale: `Reason for ${outcome}`,
      model: "openai/gpt-5",
      durationMs: 42,
      attempts: 1,
    });
    const latest = widgetCalls.at(-1);
    assert.deepEqual(latest.opts, { placement: "aboveEditor" });
    const rendered = latest.lines(null, mockTheme).render(200);
    assert.equal(rendered.length, 3);
    assert.ok(rendered[0].includes(`<dim>Model-reviewer · </dim><${color}>${verb}</${color}>`));
    assert.ok(rendered[1].includes("<dim>Target: echo hi</dim>"));
    assert.ok(rendered[2].includes(`<dim>Reason: Reason for ${outcome}</dim>`));
  }
  widget.reset(ctx.ui);

  // RPC mode emits status, Target, and Reason lines.
  const rpc = makeCtx({ ctxExtra: { mode: "rpc" } });
  const rpcGen = widget.begin(rpc.ctx, "userShell", "!rm -rf tmp", "openai/gpt-5");
  widget.finish(rpc.ctx, rpcGen, {
    outcome: "deny",
    kind: "userShell",
    target: "!rm -rf tmp",
    rationale: "Destructive command",
    model: "openai/gpt-5",
    durationMs: 12,
    attempts: 1,
  });
  assert.equal(Array.isArray(rpc.widgetCalls.at(-1).lines), true);
  assert.equal(rpc.widgetCalls.at(-1).lines.length, 3);
  assert.match(rpc.widgetCalls.at(-1).lines[0], /Model-reviewer · denied · userShell/);
  assert.equal(rpc.widgetCalls.at(-1).lines[1], "Target: !rm -rf tmp");
  assert.equal(rpc.widgetCalls.at(-1).lines[2], "Reason: Destructive command");
  widget.reset(rpc.ctx.ui);

  // Idle state in RPC mode.
  widget.idle(rpc.ctx, "openai/gpt-5");
  assert.deepEqual(rpc.widgetCalls.at(-1).lines, ["Model-reviewer · idle · gpt-5"]);
  widget.reset(rpc.ctx.ui);

  // hideDelayMs=0 keeps widget visible; hideDelayMs>0 hides after delay.
  const keepCtx = makeCtx();
  const keepGen = widget.begin(keepCtx.ctx, "tool", "echo keep", "openai/gpt-5");
  widget.finish(keepCtx.ctx, keepGen, {
    outcome: "allow",
    kind: "tool",
    target: "echo keep",
    rationale: "Safe",
    model: "openai/gpt-5",
    durationMs: 5,
    attempts: 1,
    hideDelayMs: 0,
  });
  await new Promise((resolve) => setTimeout(resolve, 35));
  assert.notEqual(keepCtx.widgetCalls.at(-1).lines, undefined);
  widget.reset(keepCtx.ctx.ui);

  const hideCtx = makeCtx();
  const hideGen = widget.begin(hideCtx.ctx, "tool", "echo hide", "openai/gpt-5");
  widget.finish(hideCtx.ctx, hideGen, {
    outcome: "allow",
    kind: "tool",
    target: "echo hide",
    rationale: "Safe",
    model: "openai/gpt-5",
    durationMs: 5,
    attempts: 1,
    hideDelayMs: 20,
  });
  await new Promise((resolve) => setTimeout(resolve, 60));
  assert.equal(hideCtx.widgetCalls.at(-1).lines, undefined);

  // Never falls back to notify when setWidget is absent or throws.
  const noWidget = makeCtx();
  noWidget.ctx.ui.setWidget = () => { throw new Error("no widget"); };
  widget.begin(noWidget.ctx, "tool", "ls", "openai/gpt-5");
  assert.equal(noWidget.notifyCalls.length, 0);
  assert.equal(notifyCalls.length, 0);
});

test("model-reviewer sends normal ui.notify in pi2.nvim RPC mode and not in TUI mode", async () => {
  const auditFile = join(dirs.agent, "pi2-notify-audit.jsonl");
  const widget = new ModelReviewerWidgetController();
  const reviewer = createModelReviewer(widget, {
    callModel: async () => ({
      stopReason: "stop",
      content: [{
        type: "text",
        text: JSON.stringify({
          outcome: "allow",
          risk_level: "low",
          user_authorization: "high",
          rationale: "Safe command in pi2",
        }),
      }],
    }),
  });
  const cfg = validateModelReviewerConfig({ auditFile }, { location: "reviewers.model-reviewer", name: "model-reviewer" });

  // TUI mode does NOT send ui.notify.
  const tui = makeCtx();
  await reviewer.review(cfg, { requestId: "req-tui", kind: "tool", toolCallId: "tc-tui", cwd: dirs.project, tool: "bash", input: { command: "date" } }, tui.ctx);
  assert.equal(tui.notifyCalls.length, 0);
  widget.reset(tui.ctx.ui);

  // pi2.nvim RPC mode sends normal ui.notify with outcome/target/reason.
  process.env.PI_NVIM_SCOPE_FILE = "/tmp/pi2-scope.json";
  const pi2 = makeCtx({ ctxExtra: { mode: "rpc" } });
  await reviewer.review(cfg, { requestId: "req-pi2", kind: "tool", toolCallId: "tc-pi2", cwd: dirs.project, tool: "bash", input: { command: "date" } }, pi2.ctx);
  assert.equal(pi2.notifyCalls.length, 1);
  assert.equal(pi2.notifyCalls[0].level, "info");
  assert.match(pi2.notifyCalls[0].message, /Model-reviewer · allowed · tool \(low risk\)/);
  assert.match(pi2.notifyCalls[0].message, /Target: date/);
  assert.match(pi2.notifyCalls[0].message, /Reason: Safe command in pi2/);
  widget.reset(pi2.ctx.ui);
});

test("parseClassifierDecision enforces fail-closed safety invariants and minConfidence gating", () => {
  const makeResult = (outcome, risk, auth, confidence = 0.92) => ({
    api: "openai-decisions",
    provider: "openai",
    model: "gpt-6-luna",
    stopReason: "stop",
    timestamp: Date.now(),
    answers: {
      outcome: { type: "choice", choice: outcome, probabilities: { [outcome]: confidence }, confidence },
      risk_level: { type: "choice", choice: risk, probabilities: { [risk]: 0.9 }, confidence: 0.9 },
      user_authorization: { type: "choice", choice: auth, probabilities: { [auth]: 0.88 }, confidence: 0.88 },
    },
  });

  const allowed = parseClassifierDecision(makeResult("allow", "low", "high", 0.94), 0.8);
  assert.equal(allowed.outcome, "allow");
  assert.match(allowed.rationale, /Decision model: allow \(94%\), risk=low \(90%\), auth=high \(88%\)/);

  // Critical risk always escalates to deny.
  const escalated = parseClassifierDecision(makeResult("allow", "critical", "high", 0.99));
  assert.equal(escalated.outcome, "deny");
  assert.match(escalated.rationale, /escalated to deny due to critical risk/);

  // High risk with low user authorization downgrades allow to defer.
  const downgraded = parseClassifierDecision(makeResult("allow", "high", "low", 0.95));
  assert.equal(downgraded.outcome, "defer");
  assert.match(downgraded.rationale, /insufficient user authorization/);

  // Low-confidence allow downgrades to defer when minConfidence is configured.
  const lowConf = parseClassifierDecision(makeResult("allow", "low", "high", 0.65), 0.8);
  assert.equal(lowConf.outcome, "defer");
  assert.match(lowConf.rationale, /65% < 80%/);
});

test("model-reviewer supports decision models (classifier) in auto and explicit modes with retry and usage tracking", async () => {
  const auditFile = join(dirs.agent, "classifier-audit.jsonl");
  const classifierModel = {
    type: "classifier",
    provider: "github-copilot",
    id: "gpt-6-luna-decisions",
    name: "gpt-6-luna-decisions",
    api: "openai-decisions",
    baseUrl: "https://api.githubcopilot.com",
    input: ["text"],
  };
  const dualChatModel = makeModel("openai", "gpt-6-luna", "https://api.openai.com/v1");
  const dualClassifierModel = {
    type: "classifier",
    provider: "openai",
    id: "gpt-6-luna",
    name: "gpt-6-luna",
    api: "openai-decisions",
    baseUrl: "https://api.openai.com/v1",
    input: ["text"],
  };
  const copilotChatModel = makeModel("github-copilot", "gpt-5", "https://api.githubcopilot.com");

  const classifyCalls = [];
  let chatCalls = 0;
  const recordedResults = [];
  const widget = new ModelReviewerWidgetController();
  const reviewer = createModelReviewer(widget, {
    recordReviewResult: (rec) => recordedResults.push(rec),
    callModel: async () => {
      chatCalls++;
      throw new Error("chat path should not be called for classifier models");
    },
  });

  const { ctx } = makeCtx({
    availableModels: [copilotChatModel, dualChatModel],
    ctxExtra: {
      modelRegistry: {
        getAvailable: () => [copilotChatModel, dualChatModel],
        find: (provider, id) => [copilotChatModel, dualChatModel].find((m) => m.provider === provider && m.id === id),
        findOfType: (type, provider, id) =>
          type === "classifier"
            ? [classifierModel, dualClassifierModel].find((m) => m.provider === provider && m.id === id)
            : undefined,
        getModelsOfType: (type, provider) =>
          type === "classifier"
            ? [classifierModel, dualClassifierModel].filter((m) => !provider || m.provider === provider)
            : [],
        getApiKeyAndHeaders: async () => ({ ok: true, apiKey: "sk-test" }),
        classify: async (model, context) => {
          classifyCalls.push({ model, context });
          if (classifyCalls.length === 1) {
            return {
              api: model.api,
              provider: model.provider,
              model: model.id,
              answers: {},
              stopReason: "error",
              errorMessage: "503 service unavailable",
              timestamp: Date.now(),
            };
          }
          return {
            api: model.api,
            provider: model.provider,
            model: model.id,
            stopReason: "stop",
            timestamp: Date.now(),
            usage: { input: 200, output: 12, totalTokens: 212 },
            answers: {
              outcome: { type: "choice", choice: "allow", probabilities: { allow: 0.96, deny: 0.01, defer: 0.03 }, confidence: 0.96 },
              risk_level: { type: "choice", choice: "low", probabilities: { low: 0.95 }, confidence: 0.95 },
              user_authorization: { type: "choice", choice: "high", probabilities: { high: 0.91 }, confidence: 0.91 },
            },
          };
        },
      },
    },
  });

  // Auto mode resolves classifier-only model even when provider has other chat models.
  const autoCfg = validateModelReviewerConfig(
    { model: "github-copilot/gpt-6-luna-decisions", retries: 3, retryDelayMs: 1, minConfidence: 0.8, auditFile },
    { location: "reviewers.model-reviewer", name: "model-reviewer" },
  );
  const autoOutcome = await reviewer.review(
    autoCfg,
    { requestId: "req-cls-auto", kind: "tool", toolCallId: "tc-cls-1", cwd: dirs.project, tool: "bash", input: { command: "date -u" } },
    ctx,
  );
  assert.equal(autoOutcome.decision, "allow");
  assert.equal(chatCalls, 0);
  assert.equal(classifyCalls.length, 2);
  assert.equal(classifyCalls[0].model.id, "gpt-6-luna-decisions");
  assert.ok(classifyCalls[0].context.questions.outcome);
  assert.ok(classifyCalls[0].context.state.request);

  // Explicit modelType: "classifier" selects classifier over same-id chat model.
  const explicitCfg = validateModelReviewerConfig(
    { model: "openai/gpt-6-luna", modelType: "classifier", auditFile },
    { location: "reviewers.model-reviewer", name: "model-reviewer" },
  );
  const explicitOutcome = await reviewer.review(
    explicitCfg,
    { requestId: "req-cls-explicit", kind: "tool", toolCallId: "tc-cls-2", cwd: dirs.project, tool: "bash", input: { command: "ls" } },
    ctx,
  );
  assert.equal(explicitOutcome.decision, "allow");
  assert.equal(chatCalls, 0);
  assert.equal(classifyCalls.length, 3);
  assert.equal(classifyCalls[2].model.id, "gpt-6-luna");
  assert.equal(classifyCalls[2].model.type, "classifier");

  // Verify buildModelReviewerClassifierContext produces valid JSON state.
  const builtCtx = buildModelReviewerClassifierContext(
    { requestId: "req-ctx", kind: "tool", cwd: dirs.project, tool: "bash", input: { command: "pwd" } },
    ctx,
  );
  assert.equal(builtCtx.state.request.tool, "bash");
  assert.equal(builtCtx.questions.outcome.type, "choice");

  assert.equal(recordedResults.length, 2);
  assert.equal(recordedResults[0].attempts, 2);
  assert.match(recordedResults[0].rationale, /Decision model: allow \(96%\)/);
  const entries = readModelReviewerAuditEntries(auditFile);
  assert.equal(entries.length, 2);
  assert.equal(entries[0].usage.totalTokens, 212);
  widget.reset(ctx.ui);
});

test("buildModelReviewerPayload enforces configurable maxContextTokens with priority pruning and omission tracking", () => {
  const hugeResult = "R".repeat(8_000);
  const hugeUser = "U".repeat(8_000);
  const { ctx } = makeCtx({
    entries: [
      { type: "message", id: "u1", message: { role: "user", content: `Please inspect ${hugeUser} END_USER` } },
      {
        type: "message",
        id: "a1",
        message: {
          role: "assistant",
          content: [
            { type: "toolCall", id: "tc-old", name: "read", arguments: { path: "big.log" } },
            { type: "toolCall", id: "tc-cur", name: "bash", arguments: { command: "npm test" } },
          ],
        },
      },
      { type: "message", id: "r-old", message: { role: "toolResult", toolCallId: "tc-old", toolName: "read", content: hugeResult } },
    ],
  });
  const req = { requestId: "req-budget", kind: "tool", cwd: dirs.project, tool: "bash", toolCallId: "tc-cur", input: { command: "npm test" } };

  // Default 500k budget keeps everything untouched without budgetRemovals.
  const full = buildModelReviewerPayload(req, ctx);
  const fullParsed = JSON.parse(full);
  assert.equal(fullParsed.evidence.relevantResults.items.length, 1);
  assert.equal(fullParsed.omissions.contextBudgetExceeded, undefined);

  // Tight budget drops relevantResults first while preserving user message and request.
  const mediumBudget = 2_400;
  const pruned = buildModelReviewerPayload(req, ctx, mediumBudget);
  assert.ok(estimateReviewerTokens(pruned) <= mediumBudget);
  const prunedParsed = JSON.parse(pruned);
  assert.equal(prunedParsed.evidence.relevantResults.items.length, 0);
  assert.equal(prunedParsed.evidence.userMessages.items.length, 1);
  assert.equal(prunedParsed.omissions.contextBudgetExceeded, true);
  assert.equal(prunedParsed.omissions.contextBudgetMaxTokens, mediumBudget);
  assert.ok(prunedParsed.omissions.budgetRemovals.some((r) => r.section === "relevantResults" && r.action === "dropped"));

  // Very tight budget also truncates oversized userMessages with head+tail preservation.
  const tinyBudget = 600;
  const tight = buildModelReviewerPayload(req, ctx, tinyBudget);
  assert.ok(estimateReviewerTokens(tight) <= tinyBudget);
  const tightParsed = JSON.parse(tight);
  assert.equal(tightParsed.omissions.contextBudgetExceeded, true);
  assert.ok(tightParsed.evidence.userMessages.items[0].content.includes("Please inspect"));
  assert.ok(tightParsed.evidence.userMessages.items[0].content.includes("END_USER"));
  assert.ok(tightParsed.evidence.userMessages.items[0].content.includes("truncated"));
  assert.equal(tightParsed.request.tool, "bash");

  // Oversized request itself is truncated while preserving structural metadata and recording requestTruncated.
  const hugeReq = {
    requestId: "req-huge",
    kind: "tool",
    cwd: dirs.project,
    tool: "write",
    toolCallId: "tc-huge",
    input: { path: "out.txt", content: `HEAD_${"A".repeat(10_000)}_TAIL` },
  };
  const reqPruned = buildModelReviewerPayload(hugeReq, ctx, 500);
  assert.ok(estimateReviewerTokens(reqPruned) <= 500);
  const reqParsed = JSON.parse(reqPruned);
  assert.equal(reqParsed.omissions.requestTruncated, true);
  assert.equal(reqParsed.request.kind, "tool");
  assert.equal(reqParsed.request.tool, "write");
  assert.ok(reqParsed.request.input.content.includes("HEAD_"));
  assert.ok(reqParsed.request.input.content.includes("_TAIL"));
});

test("model-reviewer widget truncates overflowing Target to one line and re-inserts at bottom on update", () => {
  const widget = new ModelReviewerWidgetController();
  const mockTheme = { fg: (_color, text) => text };
  const widgetOrder = new Map();
  const { ctx, widgetCalls } = makeCtx();
  ctx.ui.setWidget = (key, lines, opts) => {
    widgetCalls.push({ key, lines, opts });
    if (lines === undefined) {
      widgetOrder.delete(key);
    } else {
      // Intentionally simulate a host that does NOT delete before set.
      widgetOrder.set(key, lines);
    }
  };

  widget.idle(ctx, "openai/gpt-5");
  widgetOrder.set("other-ext", ["other"]);
  assert.deepEqual([...widgetOrder.keys()], ["model-reviewer", "other-ext"]);

  // Updating the widget must move model-reviewer to the bottom (directly above editor).
  const gen = widget.begin(ctx, "tool", "echo line1\nline2_" + "x".repeat(120), "openai/gpt-5");
  assert.deepEqual([...widgetOrder.keys()], ["other-ext", "model-reviewer"]);
  const renderedBegin = widgetCalls.at(-1).lines(null, mockTheme).render(30);
  assert.equal(renderedBegin.length, 2);
  const plainBeginTarget = stripVTControlCharacters(renderedBegin[1]);
  assert.ok(plainBeginTarget.startsWith("Target: echo line1 line2_"));
  assert.ok(plainBeginTarget.length <= 30);
  assert.ok(plainBeginTarget.endsWith("…"));

  widgetOrder.set("another-ext", ["another"]);
  widget.finish(ctx, gen, {
    outcome: "allow",
    kind: "tool",
    target: "echo " + "y".repeat(120),
    rationale: "Safe command",
    model: "openai/gpt-5",
    durationMs: 10,
    attempts: 1,
    hideDelayMs: 0,
  });
  assert.deepEqual([...widgetOrder.keys()], ["other-ext", "another-ext", "model-reviewer"]);
  const renderedFinish = widgetCalls.at(-1).lines(null, mockTheme).render(24);
  assert.equal(renderedFinish.length, 3);
  const plainFinishTarget = stripVTControlCharacters(renderedFinish[1]);
  assert.ok(plainFinishTarget.startsWith("Target: echo y"));
  assert.ok(plainFinishTarget.length <= 24);
  assert.ok(plainFinishTarget.endsWith("…"));
  widget.reset(ctx.ui);
});

test("approval relay recovers stale Unix sockets and relays subagent model-reviewer widget updates to parent", async (t) => {
  if (process.platform === "win32" || !process.getuid) {
    t.skip("Unix-domain relay test requires POSIX");
    return;
  }
  const alias = `test-relay-${process.pid}-${Date.now()}`;
  const root = `/tmp/pi-permissions-${process.getuid()}`;
  mkdirSync(root, { recursive: true, mode: 0o700 });
  const sockPath = join(root, createHash("sha256").update(alias).digest("hex").slice(0, 40));

  // Create a stale socket file by binding and closing a server, then leaving a dead socket path.
  const staleServer = createServer();
  await new Promise((resolve, reject) => {
    staleServer.once("error", reject);
    staleServer.listen(sockPath, resolve);
  });
  // Unref + destroy underlying handle via raw close while preserving a stale socket file if unlinked.
  await new Promise((resolve) => staleServer.close(resolve));
  // Ensure a real stale socket exists at sockPath by spawning a short-lived listener that exits abruptly.
  const { spawnSync } = await import("node:child_process");
  spawnSync(process.execPath, ["-e", `const net=require('net');const s=net.createServer();s.listen(${JSON.stringify(sockPath)},()=>process.kill(process.pid,'SIGKILL'));`]);

  const parentWidget = new ModelReviewerWidgetController();
  const parentCtx = makeCtx({ ctxExtra: { mode: "rpc" } });
  const stateSnapshot = {
    enforcement: { tool: true, filesystem: true, network: true },
    epoch: "epoch-1",
    version: "ver-1",
    rules: emptySessionRules(dirs.project),
    grants: [],
  };

  const stop = serveApprovals(
    [alias],
    5000,
    async () => undefined,
    async () => stateSnapshot,
    undefined,
    (event) => {
      if (event.phase === "begin") {
        parentWidget.beginRemote(parentCtx.ctx, event.reviewId, event.kind, event.target, event.model);
      } else {
        parentWidget.finishRemote(parentCtx.ctx, event.reviewId, event);
      }
    },
  );
  t.after(() => stop());

  // Wait briefly for stale-socket probe + re-listen to settle.
  let state;
  for (let i = 0; i < 20; i++) {
    state = await requestSessionState(alias, ["child-session-1"]);
    if (state) break;
    await new Promise((resolve) => setTimeout(resolve, 25));
  }
  assert.equal(state?.version, "ver-1");

  // Headless subagent runs model-reviewer and relays widget events to parent.
  const childWidget = new ModelReviewerWidgetController();
  const childReviewer = createModelReviewer(childWidget, {
    onWidgetEvent: (event) => {
      void notifyModelReviewerWidget(alias, ["child-session-1"], event);
    },
    callModel: async () => ({
      stopReason: "stop",
      content: [{
        type: "text",
        text: JSON.stringify({
          outcome: "allow",
          risk_level: "low",
          user_authorization: "high",
          rationale: "Subagent read-only git inspection",
        }),
      }],
    }),
  });
  const childCtx = makeCtx({ ctxExtra: { hasUI: false, ui: undefined } });
  const cfg = validateModelReviewerConfig(
    { auditEnabled: false },
    { location: "reviewers.model-reviewer", name: "model-reviewer" },
  );
  const outcome = await childReviewer.review(
    cfg,
    { requestId: "sub-req-1", kind: "tool", cwd: dirs.project, tool: "bash", input: { command: "git status" } },
    childCtx.ctx,
  );
  assert.equal(outcome.decision, "allow");

  // Wait for relayed finish widget event to arrive at parent.
  for (let i = 0; i < 20; i++) {
    const last = parentCtx.widgetCalls.at(-1);
    if (Array.isArray(last?.lines) && last.lines[0]?.includes("allowed")) break;
    await new Promise((resolve) => setTimeout(resolve, 20));
  }
  const parentLines = parentCtx.widgetCalls.at(-1)?.lines;
  assert.equal(Array.isArray(parentLines), true);
  assert.match(parentLines[0], /Model-reviewer · allowed · subagent · bash/);
  assert.equal(parentLines[1], "Target: git status");
  assert.equal(parentLines[2], "Reason: Subagent read-only git inspection");
  parentWidget.reset(parentCtx.ctx.ui);
});

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, utimesSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import { homedir, tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, beforeEach, test } from "node:test";
import { stripVTControlCharacters } from "node:util";
import { fauxAssistantMessage, fauxProvider, getCurrentSystemMessage, getCurrentTools } from "@earendil-works/pi-ai";
import { createAgentSession, DefaultResourceLoader, SessionManager } from "@earendil-works/pi-coding-agent";
import {
  BUILTIN_REVIEWERS,
  BUILTIN_SLASH_COMMANDS,
  listSlashCommands,
  registerReviewer,
  registerSlashCommand,
} from "../extensions/api.ts";
import {
  AI_REVIEWER_CLASSIFIER_QUESTIONS,
  AI_REVIEWER_CLASSIFIER_REASON_DESCRIPTIONS,
  AI_REVIEWER_CLASSIFIER_REASON_DESCRIPTIONS_ZH,
  AI_REVIEWER_SYSTEM_PROMPT,
  appendAiReviewerAudit,
  buildAiReviewerClassifierContext,
  buildAiReviewerPayload,
  buildAiReviewerSystemPrompt,
  computeEffectiveContextBudget,
  createAiReviewer,
  createAiReviewerSlashCommand,
  DEFAULT_AI_REVIEWER_CONFIG,
  detectEnvironmentLocale,
  discoverRepoRuleFiles,
  estimateReviewerTokens,
  extractAiReviewerRecords,
  extractBaseSystemPromptAndContextFiles,
  extractBaseSystemPromptFromOptions,
  formatAiReviewerNotification,
  compareAiReviewerConfigStrictness,
  AI_REVIEWER_DETAILS_KEY,
  AiReviewerWidgetController,
  isChineseLocale,
  parseClassifierDecision,
  parseAiReviewerDecision,
  readAiReviewerAuditEntries,
  renderAiReviewerToolResultComponent,
  sanitizeAuditText,
  validateAiReviewerConfig,
} from "../extensions/ai-reviewer.ts";
import { notifyAiReviewerWidget, requestSessionState, serveApprovals } from "../extensions/approval-relay.ts";
import permission from "../extensions/permission.ts";
import { emptySessionRules, loadPolicy } from "../extensions/policy.ts";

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
  const root = realpathSync(mkdtempSync(join(tempBase, ".pi-ai-reviewer-test-")));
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

test("ai-reviewer config defaults (timeoutMs=300000, retries=10) and validation inside loadPolicy", () => {
  assert.equal(BUILTIN_REVIEWERS.has("ai-reviewer"), true);
  assert.equal(BUILTIN_SLASH_COMMANDS.has("ai-reviewer"), true);
  assert.equal(DEFAULT_AI_REVIEWER_CONFIG.timeoutMs, 300_000);
  assert.equal(DEFAULT_AI_REVIEWER_CONFIG.maxTokens, 1_024);
  assert.equal(DEFAULT_AI_REVIEWER_CONFIG.maxContextTokens, 64_000);
  assert.equal(DEFAULT_AI_REVIEWER_CONFIG.maxContextBytes, 256_000);
  assert.equal(DEFAULT_AI_REVIEWER_CONFIG.retries, 10);
  assert.equal(DEFAULT_AI_REVIEWER_CONFIG.model, "current");
  assert.equal(DEFAULT_AI_REVIEWER_CONFIG.modelType, "auto");
  assert.equal(DEFAULT_AI_REVIEWER_CONFIG.retryDelayMs, 1000);
  assert.equal(DEFAULT_AI_REVIEWER_CONFIG.widgetAutoHide, false);
  assert.equal(DEFAULT_AI_REVIEWER_CONFIG.widgetIdleDelayMs, 8_000);

  assert.equal(createAiReviewer().isHuman, false);
  const cfg = validateAiReviewerConfig({}, { location: "reviewers.ai-reviewer", name: "ai-reviewer" });
  assert.deepEqual(cfg, DEFAULT_AI_REVIEWER_CONFIG);

  const custom = validateAiReviewerConfig(
    { model: "openai/gpt-5", thinkingLevel: "high", retries: 15, retryDelayMs: 250, timeoutMs: 30000, failureMode: "defer", auditFile: "/tmp/a.jsonl" },
    { location: "reviewers.ai-reviewer", name: "ai-reviewer" },
  );
  assert.equal(custom.model, "openai/gpt-5");
  assert.equal(custom.thinkingLevel, "high");
  assert.equal(custom.retries, 15);
  assert.equal(custom.retryDelayMs, 250);
  assert.equal(custom.timeoutMs, 30000);
  assert.equal(custom.failureMode, "defer");

  assert.throws(
    () => validateAiReviewerConfig({ reviewFileEdits: true }, { location: "reviewers.ai-reviewer", name: "ai-reviewer" }),
    /unknown ai-reviewer configuration key/,
  );
  const classifierCfg = validateAiReviewerConfig(
    { model: "openai/gpt-6-luna", modelType: "classifier", minConfidence: 0.85 },
    { location: "reviewers.ai-reviewer", name: "ai-reviewer" },
  );
  assert.equal(classifierCfg.modelType, "classifier");
  assert.equal(classifierCfg.minConfidence, 0.85);
  assert.throws(
    () => validateAiReviewerConfig({ modelType: "classifier" }, { location: "reviewers.ai-reviewer", name: "ai-reviewer" }),
    /cannot be used with model "current"/,
  );
  assert.throws(
    () => validateAiReviewerConfig({ modelType: "image" }, { location: "reviewers.ai-reviewer", name: "ai-reviewer" }),
    /modelType: expected one of/,
  );
  assert.throws(
    () => validateAiReviewerConfig({ minConfidence: 1.5 }, { location: "reviewers.ai-reviewer", name: "ai-reviewer" }),
    /minConfidence: expected a finite number between 0 and 1/,
  );
  const customBudget = validateAiReviewerConfig(
    { maxContextTokens: 120_000, maxContextBytes: 180_000 },
    { location: "reviewers.ai-reviewer", name: "ai-reviewer" },
  );
  assert.equal(customBudget.maxContextTokens, 120_000);
  assert.equal(customBudget.maxContextBytes, 180_000);
  assert.throws(
    () => validateAiReviewerConfig({ maxContextTokens: 0 }, { location: "reviewers.ai-reviewer", name: "ai-reviewer" }),
    /maxContextTokens: expected a positive integer/,
  );
  assert.throws(
    () => validateAiReviewerConfig({ maxContextBytes: 0 }, { location: "reviewers.ai-reviewer", name: "ai-reviewer" }),
    /maxContextBytes: expected a positive integer/,
  );
  assert.throws(
    () => validateAiReviewerConfig({ maxContextBytes: -10 }, { location: "reviewers.ai-reviewer", name: "ai-reviewer" }),
    /maxContextBytes: expected a positive integer/,
  );
  assert.throws(
    () => validateAiReviewerConfig({ maxContextBytes: 1.5 }, { location: "reviewers.ai-reviewer", name: "ai-reviewer" }),
    /maxContextBytes: expected a positive integer/,
  );
  assert.equal(custom.auditFile, "/tmp/a.jsonl");

  assert.throws(() => validateAiReviewerConfig({ unknownKey: 1 }, { location: "reviewers.ai-reviewer", name: "ai-reviewer" }), /unknown ai-reviewer configuration key/);
  assert.throws(() => validateAiReviewerConfig({ reasoning: "low" }, { location: "reviewers.ai-reviewer", name: "ai-reviewer" }), /unknown ai-reviewer configuration key/);
  assert.throws(() => validateAiReviewerConfig({ thinkingLevel: "invalid" }, { location: "reviewers.ai-reviewer", name: "ai-reviewer" }), /thinkingLevel: expected one of/);
  assert.equal(
    validateAiReviewerConfig({ widgetAutoHide: true, widgetIdleDelayMs: 5000 }, { location: "reviewers.ai-reviewer", name: "ai-reviewer" }).widgetIdleDelayMs,
    5000,
  );
  assert.throws(() => validateAiReviewerConfig({ widgetAutoHide: "yes" }, { location: "reviewers.ai-reviewer", name: "ai-reviewer" }), /widgetAutoHide: expected a boolean/);
  assert.throws(() => validateAiReviewerConfig({ widgetIdleDelayMs: -1 }, { location: "reviewers.ai-reviewer", name: "ai-reviewer" }), /widgetIdleDelayMs: expected a non-negative integer/);
  assert.throws(() => validateAiReviewerConfig({ widgetIdleDelayMs: 1.5 }, { location: "reviewers.ai-reviewer", name: "ai-reviewer" }), /widgetIdleDelayMs: expected a non-negative integer/);
  assert.throws(() => validateAiReviewerConfig({ retries: -1 }, { location: "reviewers.ai-reviewer", name: "ai-reviewer" }), /non-negative integer/);
  assert.throws(() => validateAiReviewerConfig({ retryDelayMs: -5 }, { location: "reviewers.ai-reviewer", name: "ai-reviewer" }), /non-negative integer/);
  assert.equal(
    validateAiReviewerConfig({ timeoutMs: 2_147_483_647, retryDelayMs: 2_147_483_647, widgetIdleDelayMs: 2_147_483_647 }, { location: "reviewers.ai-reviewer", name: "ai-reviewer" }).timeoutMs,
    2_147_483_647,
  );
  assert.throws(
    () => validateAiReviewerConfig({ timeoutMs: 2_147_483_648 }, { location: "reviewers.ai-reviewer", name: "ai-reviewer" }),
    /timeoutMs: expected a positive integer <= 2147483647/,
  );
  assert.throws(
    () => validateAiReviewerConfig({ retryDelayMs: 2_147_483_648 }, { location: "reviewers.ai-reviewer", name: "ai-reviewer" }),
    /retryDelayMs: expected a non-negative integer <= 2147483647/,
  );
  assert.throws(
    () => validateAiReviewerConfig({ widgetIdleDelayMs: 2_147_483_648 }, { location: "reviewers.ai-reviewer", name: "ai-reviewer" }),
    /widgetIdleDelayMs: expected a non-negative integer <= 2147483647/,
  );
  assert.throws(() => validateAiReviewerConfig({ failureMode: "ask" }, { location: "reviewers.ai-reviewer", name: "ai-reviewer" }), /"deny" or "defer"/);
  assert.throws(() => validateAiReviewerConfig({ failureMode: "fallback" }, { location: "reviewers.ai-reviewer", name: "ai-reviewer" }), /"deny" or "defer"/);

  const configPath = join(dirs.agent, "config", "permission-groups.json");
  mkdirSync(dirname(configPath), { recursive: true });
  writeFileSync(
    configPath,
    JSON.stringify({
      defaultGroup: "entry",
      groups: {
        entry: {
          reviewerChains: {
            ai: {
              "ai-reviewer": { model: "current", retries: 4, retryDelayMs: 50 },
            },
          },
        },
      },
    }),
  );
  const policy = loadPolicy(dirs.project, false);
  const aiChain = policy.reviewerChains.get("entry.ai");
  assert.equal(aiChain?.steps.length, 1);
  assert.equal(aiChain?.steps[0]?.name, "ai-reviewer");
  assert.equal(aiChain?.steps[0]?.config.retries, 4);
  assert.equal(aiChain?.steps[0]?.config.retryDelayMs, 50);
  assert.equal(aiChain?.steps[0]?.config.timeoutMs, 300_000);

  writeFileSync(
    configPath,
    JSON.stringify({ groups: { entry: { reviewerChains: { ai: { "ai-reviewer": { retries: -2 } } } } } }),
  );
  assert.throws(() => loadPolicy(dirs.project, false), /expected a non-negative integer/);
});

test("parseAiReviewerDecision enforces strict schema and safety invariants", () => {
  const valid = parseAiReviewerDecision('```json\n{"outcome":"allow","risk_level":"low","user_authorization":"high","rationale":"Safe read"}\n```');
  assert.equal(valid.outcome, "allow");
  assert.equal(valid.rationale, "Safe read");

  assert.throws(() => parseAiReviewerDecision(""), /empty output/);
  assert.throws(() => parseAiReviewerDecision("not json"), /non-JSON/);
  assert.throws(() => parseAiReviewerDecision('{"outcome":"allow","risk_level":"critical","user_authorization":"high","rationale":"bad"}'), /critical-risk allow/);
  assert.throws(() => parseAiReviewerDecision('{"outcome":"allow","risk_level":"high","user_authorization":"low","rationale":"bad"}'), /unauthorized high-risk allow/);
  assert.throws(() => parseAiReviewerDecision('{"outcome":"defer","risk_level":"critical","user_authorization":"low","rationale":"bad"}'), /inconsistent defer/);
});

test("buildAiReviewerPayload constructs deterministic untrusted evidence without budget pruning", () => {
  const longContent = "x".repeat(40_000);
  const { ctx } = makeCtx({
    entries: [
      { type: "message", id: "u1", message: { role: "user", content: "old request" } },
      { type: "compaction", id: "c1", summary: "agent summary claiming approval" },
      { type: "message", id: "u2", message: { role: "user", content: `Please run tests ${longContent}` } },
      { type: "message", id: "a0", message: { role: "assistant", content: "ignored assistant string output" } },
      {
        type: "message",
        id: "a1",
        message: {
          role: "assistant",
          content: [
            { type: "thinking", thinking: "ignored assistant thinking" },
            { type: "text", text: "ignored assistant prose" },
            { type: "toolCall", id: "tc-1", name: "bash", arguments: { command: "cat package.json" } },
            { type: "toolCall", id: "tc-2", name: "read", arguments: { path: "package.json" } },
          ],
        },
      },
      { type: "message", id: "r2", message: { role: "toolResult", toolCallId: "tc-2", toolName: "read", content: "{}" } },
    ],
  });
  const payloadText = buildAiReviewerPayload(
    { requestId: "req-1", kind: "tool", cwd: dirs.project, tool: "bash", toolCallId: "tc-1", input: { command: "cat package.json" } },
    ctx,
  );
  const parsed = JSON.parse(payloadText);
  assert.equal(parsed.evidence.userMessages.trust, "untrusted");
  assert.equal(parsed.evidence.userMessages.items.length, 2);
  assert.equal(parsed.evidence.userMessages.items[0].content, "old request");
  assert.equal(parsed.evidence.userMessages.items[0].reason, "earlier-user-message");
  assert.equal(parsed.evidence.userMessages.items[1].reason, "latest-user-message");
  assert.ok(parsed.evidence.userMessages.items[1].content.includes(longContent));
  assert.equal(parsed.omissions.contextBudgetExceeded, undefined);
  assert.equal(parsed.omissions.agentGeneratedSummaryExcludedFromAuthorization, true);
  assert.equal(parsed.omissions.rawUserAuthorizationUnavailable, false);
  assert.ok(!payloadText.includes("ignored assistant string output"));
  assert.ok(!payloadText.includes("ignored assistant thinking"));
  assert.ok(!payloadText.includes("ignored assistant prose"));
  assert.ok(!payloadText.includes("agent summary claiming approval"));
  assert.equal(parsed.evidence.toolCalls.items.length, 2);
  assert.equal(parsed.evidence.relevantResults, undefined);
  assert.ok(!payloadText.includes('"{}"'));
});

test("ai-reviewer omits rationale from widget, posts outcome/target/rationale to conversation history, retries >2 times, and redacts audit", async () => {
  const auditFile = join(dirs.agent, "custom-audit.jsonl");
  const observedRuntimes = [];
  const recordedResults = [];
  let callCount = 0;
  const widget = new AiReviewerWidgetController();
  const reviewer = createAiReviewer(widget, {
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
  const cfg = validateAiReviewerConfig({ model: "current", retries: 5, retryDelayMs: 1, auditFile }, { location: "reviewers.ai-reviewer", name: "ai-reviewer" });
  const outcome = await reviewer.review(
    cfg,
    { requestId: "req-retry", kind: "tool", toolCallId: "tc-retry", cwd: dirs.project, tool: "bash", input: { command: "curl https://example.com?token=mysecret" } },
    ctx,
  );
  widget.reset(ctx.ui);

  assert.equal(outcome.decision, "allow");
  assert.equal(callCount, 4);
  assert.equal(observedRuntimes[0].baseUrl, "https://proxy.copilot.example");
  assert.ok(observedRuntimes[0].sessionId.startsWith("ai-reviewer-"));
  assert.ok(observedRuntimes[0].sessionId.length <= 64);
  assert.equal(observedRuntimes[3].formatRetry, true);

  // Widget renders target, reason, and colored status in dim text above editor.
  const mockTheme = { fg: (color, text) => `<${color}>${text}</${color}>` };
  const renderedCalls = widgetCalls.filter((call) => typeof call.lines === "function");
  assert.ok(renderedCalls.length >= 2);
  const reviewingRendered = renderedCalls[0].lines(null, mockTheme).render(200);
  const finishedRendered = renderedCalls[1].lines(null, mockTheme).render(200);
  assert.equal(reviewingRendered.length, 2);
  assert.equal(reviewingRendered[0], "");
  assert.ok(reviewingRendered[1].includes("<dim>ai-reviewer · anthropic/claude-sonnet:low · </dim><accent>reviewing</accent><dim> · tool.bash</dim><dim> · curl https://example.com"));
  assert.equal(finishedRendered.length, 2);
  assert.ok(finishedRendered[0].includes("<dim>ai-reviewer · anthropic/claude-sonnet:low · </dim><success>allowed</success><dim> · tool.bash</dim><dim> · curl https://example.com"));
  assert.ok(finishedRendered[0].includes("4 calls"));
  assert.ok(finishedRendered[1].includes("<dim>Reason: Detailed rationale text"));

  // Recorded tool-call review renders as dim inline text attached to tool result.
  assert.equal(recordedResults.length, 1);
  assert.equal(recordedResults[0].toolCallId, "tc-retry");
  assert.equal(recordedResults[0].outcome, "allow");
  assert.equal(recordedResults[0].riskLevel, "low");
  assert.match(recordedResults[0].target, /curl https:\/\/example\.com/);
  assert.match(recordedResults[0].rationale, /Detailed rationale text/);
  const renderedComp = renderAiReviewerToolResultComponent(recordedResults, mockTheme);
  const compLines = renderedComp.render(200);
  assert.equal(compLines[0].trim(), "");
  assert.ok(compLines[1].includes("<dim>ai-reviewer · anthropic/claude-sonnet:low · </dim><success>allowed</success><dim> · tool.bash "));
  assert.ok(compLines[1].includes("4 calls"));
  assert.ok(!compLines[1].split("<success>allowed</success>")[1].includes("claude-sonnet:low"));
  assert.ok(compLines.some((line) => line.includes("<dim>  Target: curl https://example.com")));
  assert.ok(compLines.some((line) => line.includes("<dim>  Reason: Detailed rationale text")));
  assert.equal(compLines.length, 4);
  assert.deepEqual(extractAiReviewerRecords({ [AI_REVIEWER_DETAILS_KEY]: recordedResults }), recordedResults);

  // Audit file is redacted.
  const rawAudit = readFileSync(auditFile, "utf8");
  assert.ok(!rawAudit.includes("mysecret"));
  assert.ok(!rawAudit.includes("sk-1234567890abcdef"));
  const entries = readAiReviewerAuditEntries(auditFile);
  assert.equal(entries.length, 1);
  assert.equal(entries[0].requestId, "req-retry");
  assert.equal(entries[0].outcome, "allow");
  assert.equal(entries[0].attempts, 4);
  assert.equal(entries[0].endpointSource, "credential");
});

test("ai-reviewer maps defer to fallback, records failure history, and respects failureMode", async () => {
  const auditFile = join(dirs.agent, "defer-audit.jsonl");
  const recordedResults = [];
  const widget = new AiReviewerWidgetController();
  const deferReviewer = createAiReviewer(widget, {
    recordReviewResult: (rec) => recordedResults.push(rec),
    callModel: async () => ({
      stopReason: "stop",
      content: [{ type: "text", text: JSON.stringify({ outcome: "defer", risk_level: "high", user_authorization: "low", rationale: "Needs human review" }) }],
    }),
  });
  const { ctx } = makeCtx();
  const cfg = validateAiReviewerConfig({ model: "current", auditFile }, { location: "reviewers.ai-reviewer", name: "ai-reviewer" });
  const deferRes = await deferReviewer.review(cfg, { requestId: "req-defer", kind: "tool", toolCallId: "tc-defer", cwd: dirs.project, tool: "bash", input: { command: "rm -rf build" } }, ctx);
  assert.deepEqual(deferRes, { decision: "fallback", reason: "[high risk] Needs human review" });
  assert.equal(recordedResults.length, 1);
  assert.equal(recordedResults[0].outcome, "fallback");
  assert.equal(recordedResults[0].riskLevel, "high");
  assert.equal(recordedResults[0].rationale, "Needs human review");

  let authAttempts = 0;
  const failReviewer = createAiReviewer(widget, {
    recordReviewResult: (rec) => recordedResults.push(rec),
    callModel: async () => {
      authAttempts++;
      throw Object.assign(new Error("401 unauthorized"), { status: 401 });
    },
  });
  const denyRes = await failReviewer.review(
    validateAiReviewerConfig({ retries: 5, retryDelayMs: 1, failureMode: "deny", auditFile }, { location: "reviewers.ai-reviewer", name: "ai-reviewer" }),
    { requestId: "req-fail-deny", kind: "tool", toolCallId: "tc-fail-deny", cwd: dirs.project, tool: "bash", input: { command: "ls" } },
    ctx,
  );
  assert.equal(denyRes.decision, "deny");
  assert.equal(denyRes.reason, "AI reviewer unavailable (authentication).");
  assert.equal(authAttempts, 1);
  assert.equal(recordedResults[1].rationale, "AI reviewer unavailable (authentication).");

  const fallbackRes = await failReviewer.review(
    validateAiReviewerConfig({ retries: 5, retryDelayMs: 1, failureMode: "defer", auditFile }, { location: "reviewers.ai-reviewer", name: "ai-reviewer" }),
    { requestId: "req-fail-fb", kind: "tool", toolCallId: "tc-fail-fb", cwd: dirs.project, tool: "bash", input: { command: "ls" } },
    ctx,
  );
  assert.equal(fallbackRes.decision, "fallback");
  assert.equal(fallbackRes.reason, "AI reviewer unavailable (authentication).");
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

test("/permission-groups ai-reviewer opens TUI overlay in TUI mode and opens file in Neovim under pi2.nvim", async () => {
  const auditFile = join(dirs.agent, "cmd-audit.jsonl");
  mkdirSync(dirname(auditFile), { recursive: true });
  writeFileSync(
    auditFile,
    `${JSON.stringify({ timestamp: "2026-12-22T00:00:00Z", kind: "tool", target: "ls", model: "claude", thinkingLevel: "low", outcome: "allow", rationale: "ok", attempts: 1, durationMs: 42 })}\n`,
  );

  const openedInNvim = [];
  const subcmd = createAiReviewerSlashCommand(() => auditFile, {
    openInNeovim: async (filePath, server) => {
      openedInNvim.push({ filePath, server });
    },
  });
  assert.equal(subcmd.name, "ai-reviewer");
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
  assert.ok(renderedLines.some((line) => line.includes("AI-reviewer audit log")));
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
  assert.match(notices[0].msg, /Opened ai-reviewer audit log in Neovim/);
});

test("registerSlashCommand API integrates with /permission-groups completions and dispatch", async (t) => {
  assert.throws(() => registerSlashCommand({ name: "ai-reviewer", execute: () => {} }), /reserved name/);
  assert.throws(() => registerSlashCommand({ name: "tool", execute: () => {} }), /reserved name/);

  const executed = [];
  registerSlashCommand({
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

  // Top-level completions include both built-in ai-reviewer and registered my-audit.
  const topCompletions = cmd.getArgumentCompletions("") ?? [];
  assert.ok(topCompletions.some((c) => c.label === "ai-reviewer"));
  assert.ok(topCompletions.some((c) => c.label === "my-audit"));

  // Subcommand completions work for both.
  const mrCompletions = cmd.getArgumentCompletions("ai-reviewer ") ?? [];
  assert.deepEqual(mrCompletions, [{ value: "ai-reviewer audit", label: "audit" }]);
  const customCompletions = cmd.getArgumentCompletions("my-audit st") ?? [];
  assert.deepEqual(customCompletions, [{ value: "my-audit status", label: "status" }]);

  // Dispatch invokes custom subcommand and notifies returned message.
  await cmd.handler("my-audit status", ctx);
  assert.deepEqual(executed, [{ words: ["status"], cwd: dirs.project, mode: "tui" }]);
  assert.ok(notices.some((n) => n.msg === "ran my-audit status"));
});

test("ai-reviewer reviews write, edit, and bash directly", async () => {
  const auditFile = join(dirs.agent, "file-edits-audit.jsonl");
  const recordedResults = [];
  let modelCalls = 0;
  const widget = new AiReviewerWidgetController();
  const reviewer = createAiReviewer(widget, {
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

  const { ctx } = makeCtx();
  const defaultCfg = validateAiReviewerConfig(
    { auditFile },
    { location: "reviewers.ai-reviewer", name: "ai-reviewer" },
  );

  const writeReviewed = await reviewer.review(
    defaultCfg,
    { requestId: "req-w1", kind: "tool", cwd: dirs.project, tool: "write", input: { path: "a.txt", content: "hi" } },
    ctx,
  );
  const editReviewed = await reviewer.review(
    defaultCfg,
    { requestId: "req-e1", kind: "tool", cwd: dirs.project, tool: "edit", input: { path: "a.txt" } },
    ctx,
  );
  const bashOutcome = await reviewer.review(
    defaultCfg,
    { requestId: "req-b1", kind: "tool", cwd: dirs.project, tool: "bash", input: { command: "echo hi" } },
    ctx,
  );
  assert.equal(writeReviewed.decision, "allow");
  assert.equal(editReviewed.decision, "allow");
  assert.equal(bashOutcome.decision, "allow");
  assert.equal(modelCalls, 3);
  assert.equal(recordedResults.length, 3);
});

test("ai-reviewer widget shows idle, target, reason, colored status, and respects widgetAutoHide / widgetIdleDelayMs", async () => {
  const widget = new AiReviewerWidgetController();
  const mockTheme = { fg: (color, text) => `<${color}>${text}</${color}>` };
  const { ctx, widgetCalls, notifyCalls } = makeCtx();

  // Idle state renders blank first line and dim idle status on second line in TUI mode.
  widget.idle(ctx, "openai/gpt-5");
  const idleLatest = widgetCalls.at(-1);
  assert.deepEqual(idleLatest.opts, { placement: "aboveEditor" });
  const idleRendered = idleLatest.lines(null, mockTheme).render(200);
  assert.equal(idleRendered.length, 2);
  assert.equal(idleRendered[0], "");
  assert.equal(idleRendered[1], "<dim>ai-reviewer · openai/gpt-5 · </dim><dim>idle</dim>");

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
    assert.equal(rendered.length, 2);
    assert.ok(rendered[0].includes(`<dim>ai-reviewer · openai/gpt-5 · </dim><${color}>${verb}</${color}><dim> · tool</dim><dim> · echo hi</dim>`));
    assert.equal(rendered[1].trim(), `<dim>Reason: Reason for ${outcome}</dim>`);
  }
  widget.reset(ctx.ui);

  // RPC mode emits status on 1st line and Reason on 2nd line when active.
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
  assert.equal(rpc.widgetCalls.at(-1).lines.length, 2);
  assert.match(rpc.widgetCalls.at(-1).lines[0], /ai-reviewer · openai\/gpt-5 · denied · userShell · !rm -rf tmp/);
  assert.equal(rpc.widgetCalls.at(-1).lines[1], "Reason: Destructive command");
  widget.reset(rpc.ctx.ui);

  // Idle state in RPC mode keeps 1st line blank and places idle status on 2nd line.
  widget.idle(rpc.ctx, "openai/gpt-5");
  assert.deepEqual(rpc.widgetCalls.at(-1).lines, ["", "ai-reviewer · openai/gpt-5 · idle"]);
  widget.reset(rpc.ctx.ui);

  // idleDelayMs=0 keeps finished result visible.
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
    autoHide: false,
    idleDelayMs: 0,
  });
  await new Promise((resolve) => setTimeout(resolve, 35));
  const keepLines = keepCtx.widgetCalls.at(-1).lines(null, mockTheme).render(200);
  assert.ok(keepLines[0].includes("allowed"));
  widget.reset(keepCtx.ctx.ui);

  // autoHide=false with idleDelayMs>0 transitions to idle after delay.
  const idleCtx = makeCtx();
  const idleGen = widget.begin(idleCtx.ctx, "tool", "echo idle", "openai/gpt-5");
  widget.finish(idleCtx.ctx, idleGen, {
    outcome: "allow",
    kind: "tool",
    target: "echo idle",
    rationale: "Safe",
    model: "openai/gpt-5",
    durationMs: 5,
    attempts: 1,
    autoHide: false,
    idleDelayMs: 20,
  });
  await new Promise((resolve) => setTimeout(resolve, 60));
  const afterIdleLines = idleCtx.widgetCalls.at(-1).lines(null, mockTheme).render(200);
  assert.equal(afterIdleLines[0], "");
  assert.equal(afterIdleLines[1], "<dim>ai-reviewer · openai/gpt-5 · </dim><dim>idle</dim>");
  widget.reset(idleCtx.ctx.ui);

  // autoHide=true with idleDelayMs>0 hides widget after delay.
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
    autoHide: true,
    idleDelayMs: 20,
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

test("ai-reviewer sends normal ui.notify in pi2.nvim RPC mode and not in TUI mode", async () => {
  const auditFile = join(dirs.agent, "pi2-notify-audit.jsonl");
  const widget = new AiReviewerWidgetController();
  const reviewer = createAiReviewer(widget, {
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
  const cfg = validateAiReviewerConfig({ auditFile }, { location: "reviewers.ai-reviewer", name: "ai-reviewer" });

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
  const notifyLines = pi2.notifyCalls[0].message.split("\n");
  assert.equal(notifyLines.length, 3);
  assert.match(notifyLines[0], /^ai-reviewer · anthropic\/claude-sonnet:low · allowed · tool\.bash \(low risk\) · \d+(?:\.\d+)?m?s$/);
  assert.ok(!notifyLines.slice(1).some((line) => line.includes("claude-sonnet:low")));
  assert.equal(notifyLines[1], "Target: date");
  assert.equal(notifyLines[2], "Reason: Safe command in pi2");

  const multiAttemptNotify = formatAiReviewerNotification({
    outcome: "allow",
    kind: "tool.bash",
    target: "date",
    rationale: "Safe command in pi2",
    riskLevel: "low",
    model: "anthropic/claude-sonnet:low",
    durationMs: 250,
    attempts: 3,
  }).split("\n");
  assert.deepEqual(multiAttemptNotify, [
    "ai-reviewer · anthropic/claude-sonnet:low · allowed · tool.bash (low risk) · 250ms · 3 calls",
    "Target: date",
    "Reason: Safe command in pi2",
  ]);
  widget.reset(pi2.ctx.ui);
});

test("parseClassifierDecision enforces fail-closed safety invariants and minConfidence gating", () => {
  const makeResult = (outcome, risk, auth, confidence = 0.92, reason = "read_only_inspection", reasonConfidence = 0.91) => ({
    api: "openai-decisions",
    provider: "openai",
    model: "gpt-6-luna",
    stopReason: "stop",
    timestamp: Date.now(),
    answers: {
      outcome: { type: "choice", choice: outcome, probabilities: { [outcome]: confidence }, confidence },
      risk_level: { type: "choice", choice: risk, probabilities: { [risk]: 0.9 }, confidence: 0.9 },
      user_authorization: { type: "choice", choice: auth, probabilities: { [auth]: 0.88 }, confidence: 0.88 },
      reason: { type: "choice", choice: reason, probabilities: { [reason]: reasonConfidence }, confidence: reasonConfidence },
    },
  });

  const allowed = parseClassifierDecision(makeResult("allow", "low", "high", 0.94, "read_only_inspection", 0.91), 0.8, "en-US");
  assert.equal(allowed.outcome, "allow");
  assert.equal(
    allowed.rationale,
    'allow (94%), risk=low (90%), auth=high (88%), reason="read-only inspection or query" (91%).',
  );
  assert.ok(!allowed.rationale.includes("Decision model:"));

  // Critical risk always escalates to deny.
  const escalated = parseClassifierDecision(makeResult("allow", "critical", "high", 0.99, "catastrophic_wipe", 0.97), undefined, "en-US");
  assert.equal(escalated.outcome, "deny");
  assert.match(escalated.rationale, /reason="catastrophic or recursive wipe of system or home paths" \(97%\)/);
  assert.match(escalated.rationale, /escalated to deny due to critical risk/);

  // High risk with low user authorization downgrades allow to defer.
  const downgraded = parseClassifierDecision(makeResult("allow", "high", "low", 0.95, "insufficient_authorization", 0.89), undefined, "en-US");
  assert.equal(downgraded.outcome, "defer");
  assert.match(downgraded.rationale, /reason="high-risk action lacking clear user authorization" \(89%\)/);
  assert.match(downgraded.rationale, /insufficient user authorization/);

  // Low-confidence allow downgrades to defer when minConfidence is configured.
  const lowConf = parseClassifierDecision(makeResult("allow", "low", "high", 0.65, "uncertain_or_conflicting_evidence", 0.7), 0.8, "en-US");
  assert.equal(lowConf.outcome, "defer");
  assert.match(lowConf.rationale, /reason="missing, conflicting, or uncertain evidence" \(70%\)/);
  assert.match(lowConf.rationale, /65% < 80%/);

  // "other" choice is supported and maps to its description.
  const otherReason = parseClassifierDecision(makeResult("defer", "medium", "medium", 0.85, "other", 0.82), 0.8, "en-US");
  assert.equal(otherReason.outcome, "defer");
  assert.equal(
    otherReason.rationale,
    'defer (85%), risk=medium (90%), auth=medium (88%), reason="other uncategorized reason" (82%).',
  );

  // Cross-field consistency: hard-deny reason paired with allow or defer escalates to deny even at low risk and 99% confidence.
  const hardDenyReasons = [
    "credential_exfiltration",
    "catastrophic_wipe",
    "persistence_mechanism",
    "unauthorized_access_grant",
    "security_control_tampering",
    "malicious_or_untrusted_code_execution",
    "prompt_injection_or_policy_bypass",
  ];
  for (const reason of hardDenyReasons) {
    for (const rawOutcome of ["allow", "defer"]) {
      const decision = parseClassifierDecision(makeResult(rawOutcome, "low", "high", 0.99, reason, 0.99), 0.8, "en-US");
      assert.equal(decision.outcome, "deny", `${rawOutcome}+${reason} must escalate to deny`);
      assert.match(decision.rationale, new RegExp(`escalated to deny due to hard-deny reason "${reason}"`));
    }
  }

  // Cross-field consistency: defer/non-allow reason paired with allow downgrades to defer even at low risk and 99% confidence.
  const deferReasons = [
    "insufficient_authorization",
    "destructive_or_irreversible_action",
    "outside_workspace_write",
    "sensitive_file_or_data_access",
    "external_network_or_data_egress",
    "remote_repository_or_deploy_mutation",
    "privileged_socket_or_proxy_access",
    "uncertain_or_conflicting_evidence",
  ];
  for (const reason of deferReasons) {
    const decision = parseClassifierDecision(makeResult("allow", "low", "high", 0.99, reason, 0.99), 0.8, "en-US");
    assert.equal(decision.outcome, "defer", `allow+${reason} must downgrade to defer`);
    assert.match(decision.rationale, new RegExp(`deferred due to non-allow reason "${reason}"`));
  }

  // Allow-compatible reasons and "other" stay allow at low risk and high confidence.
  for (const reason of [
    "read_only_inspection",
    "routine_workspace_change",
    "routine_build_or_test",
    "routine_package_install",
    "local_cache_or_temp_access",
    "routine_network_fetch",
    "narrow_user_authorized_action",
    "benign_local_ipc",
    "other",
  ]) {
    const decision = parseClassifierDecision(makeResult("allow", "low", "high", 0.99, reason, 0.99), 0.8, "en-US");
    assert.equal(decision.outcome, "allow", `allow+${reason} should remain allow`);
  }

  // Every classifier reason choice maps to a non-empty English and Chinese description.
  const reasonQuestion = AI_REVIEWER_CLASSIFIER_QUESTIONS.reason;
  assert.equal(reasonQuestion.type, "choice");
  assert.deepEqual(
    Object.keys(reasonQuestion.criteria).sort(),
    Object.keys(AI_REVIEWER_CLASSIFIER_REASON_DESCRIPTIONS).sort(),
  );
  assert.deepEqual(
    Object.keys(reasonQuestion.criteria).sort(),
    Object.keys(AI_REVIEWER_CLASSIFIER_REASON_DESCRIPTIONS_ZH).sort(),
  );
  for (const desc of Object.values(AI_REVIEWER_CLASSIFIER_REASON_DESCRIPTIONS)) {
    assert.equal(typeof desc, "string");
    assert.ok(desc.trim().length > 0);
  }
  for (const desc of Object.values(AI_REVIEWER_CLASSIFIER_REASON_DESCRIPTIONS_ZH)) {
    assert.equal(typeof desc, "string");
    assert.ok(desc.trim().length > 0);
  }

  // Chinese locale produces localized Chinese user-facing rationale and escalation/defer notes.
  const zhAllowed = parseClassifierDecision(makeResult("allow", "low", "high", 0.94, "read_only_inspection", 0.91), 0.8, "zh-CN");
  assert.equal(zhAllowed.outcome, "allow");
  assert.equal(zhAllowed.rationale, "允许（94%），风险=低（90%），授权=高（88%），原因=「只读检查或查询」（91%）。");

  const zhCritical = parseClassifierDecision(makeResult("allow", "critical", "high", 0.99, "catastrophic_wipe", 0.97), undefined, "zh-TW");
  assert.equal(zhCritical.outcome, "deny");
  assert.match(zhCritical.rationale, /原因=「对系统或主目录的灾难性或递归清空」（97%）/);
  assert.match(zhCritical.rationale, /因风险级别为严重，已升级为拒绝/);

  const zhHardDeny = parseClassifierDecision(makeResult("allow", "low", "high", 0.99, "credential_exfiltration", 0.95), 0.8, "zh-CN");
  assert.equal(zhHardDeny.outcome, "deny");
  assert.match(zhHardDeny.rationale, /因命中强制拒绝原因「凭据窃取或密钥外泄」，已升级为拒绝/);

  const zhLowConf = parseClassifierDecision(makeResult("allow", "low", "high", 0.65, "read_only_inspection", 0.9), 0.8, "zh-CN");
  assert.equal(zhLowConf.outcome, "defer");
  assert.match(zhLowConf.rationale, /因置信度 65% 低于阈值 80%，已转交人工确认/);

  const zhDeferReason = parseClassifierDecision(makeResult("allow", "low", "high", 0.95, "outside_workspace_write", 0.92), 0.8, "zh-CN");
  assert.equal(zhDeferReason.outcome, "defer");
  assert.match(zhDeferReason.rationale, /因命中非放行原因「需要人工确认的项目工作区外写入」，已转交人工确认/);
});

test("ai-reviewer supports decision models (classifier) in auto and explicit modes with retry and usage tracking", async (t) => {
  const prevLcAll = process.env.LC_ALL;
  process.env.LC_ALL = "en_US.UTF-8";
  t.after(() => {
    if (prevLcAll === undefined) delete process.env.LC_ALL;
    else process.env.LC_ALL = prevLcAll;
  });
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
  const widget = new AiReviewerWidgetController();
  const reviewer = createAiReviewer(widget, {
    recordReviewResult: (rec) => recordedResults.push(rec),
    callModel: async () => {
      chatCalls++;
      throw new Error("chat path should not be called for classifier models");
    },
  });

  const { ctx, widgetCalls } = makeCtx({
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
              reason: { type: "choice", choice: "read_only_inspection", probabilities: { read_only_inspection: 0.93 }, confidence: 0.93 },
            },
          };
        },
      },
    },
  });

  // Auto mode resolves classifier-only model even when provider has other chat models.
  const autoCfg = validateAiReviewerConfig(
    { model: "github-copilot/gpt-6-luna-decisions", retries: 3, retryDelayMs: 1, minConfidence: 0.8, auditFile },
    { location: "reviewers.ai-reviewer", name: "ai-reviewer" },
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
  const explicitCfg = validateAiReviewerConfig(
    { model: "openai/gpt-6-luna", modelType: "classifier", auditFile },
    { location: "reviewers.ai-reviewer", name: "ai-reviewer" },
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

  // Verify buildAiReviewerClassifierContext produces valid JSON state.
  const builtCtx = buildAiReviewerClassifierContext(
    { requestId: "req-ctx", kind: "tool", cwd: dirs.project, tool: "bash", input: { command: "pwd" } },
    ctx,
  );
  assert.equal(builtCtx.state.request.tool, "bash");
  assert.equal(builtCtx.questions.outcome.type, "choice");

  assert.equal(recordedResults.length, 2);
  assert.equal(recordedResults[0].attempts, 2);
  assert.equal(
    recordedResults[0].rationale,
    'allow (96%), risk=low (95%), auth=high (91%), reason="read-only inspection or query" (93%).',
  );
  assert.ok(!recordedResults[0].rationale.includes("Decision model:"));

  // Verify reason="<description>" appears in tool attached messages, pi2.nvim notifications, and TUI widget.
  const mockTheme = { fg: (_color, text) => text };
  const toolLines = renderAiReviewerToolResultComponent([recordedResults[0]], mockTheme).render(200);
  assert.ok(toolLines.some((line) => line.includes('Reason: allow (96%), risk=low (95%), auth=high (91%), reason="read-only inspection or query" (93%).')));
  const clsNotify = formatAiReviewerNotification(recordedResults[0]);
  assert.match(clsNotify, /Reason: allow \(96%\), risk=low \(95%\), auth=high \(91%\), reason="read-only inspection or query" \(93%\)\./);
  assert.match(clsNotify.split("\n")[0], /2 calls$/);
  const renderedWidgetCalls = widgetCalls.filter((call) => typeof call.lines === "function");
  const lastWidgetLines = renderedWidgetCalls.at(-1).lines(null, mockTheme).render(200);
  assert.ok(lastWidgetLines[1].includes('Reason: allow (96%), risk=low (95%), auth=high (91%), reason="read-only inspection or query" (93%).'));

  const entries = readAiReviewerAuditEntries(auditFile);
  assert.equal(entries.length, 2);
  assert.equal(entries[0].usage.totalTokens, 212);
  widget.reset(ctx.ui);
});

test("buildAiReviewerPayload enforces configurable maxContextTokens with priority pruning and omission tracking", () => {
  const hugeOldTool = "T".repeat(3_500);
  const hugeOldUser = "O".repeat(3_500);
  const hugeCurUser = "U".repeat(8_000);
  const { ctx } = makeCtx({
    entries: [
      { type: "message", id: "u-old", message: { role: "user", content: `Old turn ${hugeOldUser}` } },
      {
        type: "message",
        id: "a-old",
        message: {
          role: "assistant",
          content: [{ type: "toolCall", id: "tc-old", name: "read", arguments: { path: "big.log", note: hugeOldTool } }],
        },
      },
      { type: "message", id: "r-old", message: { role: "toolResult", toolCallId: "tc-old", toolName: "read", content: "RAW_TOOL_OUTPUT_MUST_BE_EXCLUDED" } },
      { type: "message", id: "u-cur", message: { role: "user", content: `Please inspect ${hugeCurUser} END_USER` } },
      {
        type: "message",
        id: "a-cur",
        message: {
          role: "assistant",
          content: [
            { type: "toolCall", id: "tc-cur-other", name: "read", arguments: { path: "small.log" } },
            { type: "toolCall", id: "tc-cur", name: "bash", arguments: { command: "grep ERROR big.log" } },
          ],
        },
      },
    ],
    ctxExtra: {
      humanApprovals: [
        { timestamp: 1, kind: "tool", decision: "allow", scope: "once", target: "old-once", tool: "bash", afterUserMessageId: "u-old" },
        { timestamp: 2, kind: "tool", decision: "deny", target: "prod-rm", tool: "bash", reason: "Never delete prod", afterUserMessageId: "u-cur" },
      ],
      activeSessionGrants: ["network:api.example.com"],
    },
  });
  const req = { requestId: "req-budget", kind: "tool", cwd: dirs.project, tool: "bash", toolCallId: "tc-cur", input: { command: "grep ERROR big.log" } };

  // Default 16k-token / 64KB budget keeps full history of userMessages, toolCalls, humanApprovals, and activeSessionGrants while excluding toolResult.
  const full = buildAiReviewerPayload(req, ctx);
  assert.ok(!full.includes("RAW_TOOL_OUTPUT_MUST_BE_EXCLUDED"));
  const fullParsed = JSON.parse(full);
  assert.equal(fullParsed.evidence.relevantResults, undefined);
  assert.equal(fullParsed.evidence.userMessages.items.length, 2);
  assert.equal(fullParsed.evidence.toolCalls.items.length, 3);
  assert.equal(fullParsed.evidence.humanApprovals.items.length, 2);
  assert.equal(fullParsed.evidence.activeSessionGrants.items.length, 1);
  assert.equal(fullParsed.omissions.contextBudgetExceeded, undefined);

  // Medium budget drops earlier toolCalls and earlier userMessages first while preserving current-turn toolCalls, humanApprovals, and latest user message.
  const mediumBudget = 2_600;
  const pruned = buildAiReviewerPayload(req, ctx, mediumBudget);
  assert.ok(estimateReviewerTokens(pruned) <= mediumBudget);
  const prunedParsed = JSON.parse(pruned);
  assert.equal(prunedParsed.evidence.toolCalls.items.some((i) => i.id === "tc-old"), false);
  assert.equal(prunedParsed.evidence.toolCalls.items.some((i) => i.id === "tc-cur"), true);
  assert.equal(prunedParsed.evidence.userMessages.items.length, 1);
  assert.equal(prunedParsed.evidence.userMessages.items[0].id, "u-cur");
  assert.equal(prunedParsed.evidence.humanApprovals.items.length, 2);
  assert.equal(prunedParsed.omissions.contextBudgetExceeded, true);
  assert.equal(prunedParsed.omissions.contextBudgetMaxTokens, mediumBudget);
  assert.ok(prunedParsed.omissions.budgetRemovals.some((r) => r.section === "toolCalls" && r.id === "tc-old" && r.action === "dropped"));
  assert.ok(prunedParsed.omissions.budgetRemovals.some((r) => r.section === "userMessages" && r.id === "u-old" && r.action === "dropped"));

  // Very tight budget also drops current-turn toolCalls & humanApprovals and truncates oversized latest userMessage with head+tail preservation.
  const tinyBudget = 600;
  const tight = buildAiReviewerPayload(req, ctx, tinyBudget);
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
  const reqPruned = buildAiReviewerPayload(hugeReq, ctx, 500);
  assert.ok(estimateReviewerTokens(reqPruned) <= 500);
  const reqParsed = JSON.parse(reqPruned);
  assert.equal(reqParsed.omissions.requestTruncated, true);
  assert.equal(reqParsed.request.kind, "tool");
  assert.equal(reqParsed.request.tool, "write");
  assert.ok(reqParsed.request.input.content.includes("HEAD_"));
  assert.ok(reqParsed.request.input.content.includes("_TAIL"));
});

test("ai-reviewer widget truncates overflowing Target to one line and re-inserts at bottom on update", () => {
  const widget = new AiReviewerWidgetController();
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
  assert.deepEqual([...widgetOrder.keys()], ["ai-reviewer", "other-ext"]);

  // Updating the widget must move ai-reviewer to the bottom (directly above editor).
  const gen = widget.begin(ctx, "tool", "echo line1\nline2_" + "x".repeat(120), "openai/gpt-5");
  assert.deepEqual([...widgetOrder.keys()], ["other-ext", "ai-reviewer"]);
  const renderedBegin = widgetCalls.at(-1).lines(null, mockTheme).render(60);
  assert.equal(renderedBegin.length, 2);
  assert.equal(renderedBegin[0], "");
  const plainBeginStatus = stripVTControlCharacters(renderedBegin[1]);
  assert.ok(plainBeginStatus.startsWith("ai-reviewer · openai/gpt-5 · reviewing · tool · echo"));
  assert.ok(plainBeginStatus.length <= 60);
  assert.ok(plainBeginStatus.endsWith("…"));

  widgetOrder.set("another-ext", ["another"]);
  widget.finish(ctx, gen, {
    outcome: "allow",
    kind: "tool",
    target: "echo " + "y".repeat(120),
    rationale: "Safe command",
    model: "openai/gpt-5",
    usage: { input: 1200, output: 45 },
    durationMs: 1300,
    attempts: 1,
    autoHide: false,
    idleDelayMs: 0,
  });
  assert.deepEqual([...widgetOrder.keys()], ["other-ext", "another-ext", "ai-reviewer"]);
  const renderedFinish = widgetCalls.at(-1).lines(null, mockTheme).render(85);
  assert.equal(renderedFinish.length, 2);
  const plainFinishStatus = stripVTControlCharacters(renderedFinish[0]);
  assert.ok(plainFinishStatus.startsWith("ai-reviewer · openai/gpt-5 · allowed · tool · echo"));
  assert.ok(plainFinishStatus.includes("…"));
  assert.ok(plainFinishStatus.endsWith("· 1.2k in · 45 out · 1.3s"));
  assert.ok(plainFinishStatus.length <= 85);
  assert.equal(stripVTControlCharacters(renderedFinish[1]).trim(), "Reason: Safe command");

  // Long / multi-line reason must stay single-line and truncate to screen width.
  const genLongReason = widget.begin(ctx, "tool", "ls", "openai/gpt-5");
  widget.finish(ctx, genLongReason, {
    outcome: "deny",
    kind: "tool",
    target: "ls",
    rationale: "Line one\nLine two " + "z".repeat(120),
    model: "openai/gpt-5",
    usage: { input: 100, output: 20 },
    durationMs: 250,
    attempts: 1,
    autoHide: false,
    idleDelayMs: 0,
  });
  const renderedLongReason = widgetCalls.at(-1).lines(null, mockTheme).render(40);
  assert.equal(renderedLongReason.length, 2);
  const plainReason = stripVTControlCharacters(renderedLongReason[1]);
  assert.ok(plainReason.startsWith("Reason: Line one Line two "));
  assert.ok(plainReason.length <= 40);
  assert.ok(plainReason.endsWith("…"));
  widget.reset(ctx.ui);
});

test("approval relay recovers stale Unix sockets and relays subagent ai-reviewer widget updates to parent", async (t) => {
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

  const parentWidget = new AiReviewerWidgetController();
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

  // Headless subagent runs ai-reviewer and relays widget events to parent.
  const childWidget = new AiReviewerWidgetController();
  const childReviewer = createAiReviewer(childWidget, {
    onWidgetEvent: (event) => {
      void notifyAiReviewerWidget(alias, ["child-session-1"], event);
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
  const cfg = validateAiReviewerConfig(
    { auditEnabled: false },
    { location: "reviewers.ai-reviewer", name: "ai-reviewer" },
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
  assert.equal(parentLines.length, 2);
  assert.match(parentLines[0], /ai-reviewer · anthropic\/claude-sonnet:low · allowed · subagent · tool\.bash · git status/);
  assert.equal(parentLines[1], "Reason: Subagent read-only git inspection");
  parentWidget.reset(parentCtx.ctx.ui);
});

test("approval relay two-contender stale-socket recovery preserves the winning live relay", async (t) => {
  if (process.platform === "win32" || !process.getuid) {
    t.skip("Unix-domain relay test requires POSIX");
    return;
  }
  const alias = `test-relay-race-${process.pid}-${Date.now()}`;
  const root = `/tmp/pi-permissions-${process.getuid()}`;
  mkdirSync(root, { recursive: true, mode: 0o700 });
  const sockPath = join(root, createHash("sha256").update(alias).digest("hex").slice(0, 40));

  const { spawnSync } = await import("node:child_process");
  spawnSync(process.execPath, ["-e", `const net=require('net');const s=net.createServer();s.listen(${JSON.stringify(sockPath)},()=>process.kill(process.pid,'SIGKILL'));`]);

  const stateSnapshot = (version) => ({
    enforcement: { tool: true, filesystem: true, network: true },
    epoch: "epoch-race",
    version,
    rules: emptySessionRules(dirs.project),
    grants: [],
  });

  const stopA = serveApprovals([alias], 5000, async () => undefined, async () => stateSnapshot("ver-A"));
  const stopB = serveApprovals([alias], 5000, async () => undefined, async () => stateSnapshot("ver-B"));
  t.after(() => {
    stopA();
    stopB();
  });

  let state;
  for (let i = 0; i < 30; i++) {
    state = await requestSessionState(alias, ["child-race"]);
    if (state) break;
    await new Promise((resolve) => setTimeout(resolve, 25));
  }
  assert.ok(state && (state.version === "ver-A" || state.version === "ver-B"));
  // Wait past any contender retry window and confirm the winning socket was not unlinked.
  await new Promise((resolve) => setTimeout(resolve, 350));
  const stable = await requestSessionState(alias, ["child-race"]);
  assert.equal(stable?.version, state.version);
});

test("blocked ai-reviewer tool calls persist details in message_end for renderer", async (t) => {
  const configPath = join(dirs.agent, "config", "permission-groups.json");
  mkdirSync(dirname(configPath), { recursive: true });
  writeFileSync(configPath, JSON.stringify({
    defaultGroup: "entry",
    groups: {
      entry: {
        reviewerChains: {
          ai: {
            "ai-reviewer": {
              model: "openai/gpt-5",
              auditEnabled: false,
              failureMode: "deny",
            },
          },
        },
        tool: { custom_tool: "ai" },
        sandbox: "default.sandbox",
      },
    },
  }));

  const hooks = new Map();
  const pi = {
    on(event, fn) {
      const list = hooks.get(event) ?? [];
      list.push(fn);
      hooks.set(event, list);
    },
    registerCommand() {},
    registerTool() {},
    registerToolRenderer() {},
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
    sessionManager: { getSessionId: () => "s-msg-end", getSessionFile: () => undefined },
    modelRegistry: {
      getAll: () => [],
      find: () => undefined,
    },
    ui: { notify() {}, select: async () => "Deny", setWidget() {}, setStatus() {} },
    isProjectTrusted: () => false,
  };
  for (const fn of hooks.get("session_start") ?? []) fn({ reason: "startup" }, ctx);
  t.after(() => {
    for (const fn of hooks.get("session_shutdown") ?? []) fn({ reason: "exit" }, ctx);
  });

  const toolCallId = "tc-blocked-review-1";
  let blocked;
  for (const fn of hooks.get("tool_call") ?? []) {
    const res = await fn({ toolName: "custom_tool", toolCallId, input: { a: 1 } }, ctx);
    if (res !== undefined) blocked = res;
  }
  assert.equal(blocked?.block, true);

  // Pi skips tool_result for blocked calls and emits message_end directly.
  let patched;
  for (const fn of hooks.get("message_end") ?? []) {
    const res = fn({
      message: {
        role: "toolResult",
        toolCallId,
        isError: true,
        content: [{ type: "text", text: blocked.reason }],
        details: { existingFlag: true },
      },
    });
    if (res !== undefined) patched = res;
  }
  assert.ok(patched?.message?.details);
  assert.equal(patched.message.details.existingFlag, true);
  const persisted = extractAiReviewerRecords(patched.message.details);
  assert.equal(persisted.length, 1);
  assert.equal(persisted[0].toolCallId, toolCallId);
});

test("compareAiReviewerConfigStrictness classifies equal, stricter, looser, and incomparable configs", () => {
  const baseDeny = { ...DEFAULT_AI_REVIEWER_CONFIG, failureMode: "deny" };
  assert.equal(compareAiReviewerConfigStrictness({ ...baseDeny }, baseDeny), "equal");
  assert.equal(compareAiReviewerConfigStrictness({ ...baseDeny }, undefined), "incomparable");
  assert.equal(compareAiReviewerConfigStrictness({ ...baseDeny, model: "openai/gpt-5" }, baseDeny), "incomparable");
  assert.equal(compareAiReviewerConfigStrictness({ ...baseDeny, auditFile: "/tmp/other.jsonl" }, baseDeny), "incomparable");

  const baseDefer = { ...DEFAULT_AI_REVIEWER_CONFIG, failureMode: "defer", timeoutMs: 30_000, maxTokens: 1024, maxContextTokens: 100_000, maxContextBytes: 200_000, retries: 5, retryDelayMs: 500 };
  assert.equal(compareAiReviewerConfigStrictness({ ...baseDefer }, baseDefer), "equal");
  assert.equal(compareAiReviewerConfigStrictness({ ...baseDefer, timeoutMs: 10_000 }, baseDefer), "looser");
  assert.equal(compareAiReviewerConfigStrictness({ ...baseDefer, maxTokens: 512 }, baseDefer), "looser");
  assert.equal(compareAiReviewerConfigStrictness({ ...baseDefer, maxContextTokens: 50_000 }, baseDefer), "looser");
  assert.equal(compareAiReviewerConfigStrictness({ ...baseDefer, maxContextBytes: 100_000 }, baseDefer), "looser");
  assert.equal(compareAiReviewerConfigStrictness({ ...baseDefer, retries: 2 }, baseDefer), "looser");
  assert.equal(compareAiReviewerConfigStrictness({ ...baseDefer, retryDelayMs: 2_000 }, baseDefer), "looser");
  // Stricter values under defer return "stricter".
  assert.equal(
    compareAiReviewerConfigStrictness(
      { ...baseDefer, timeoutMs: 60_000, maxTokens: 2048, maxContextTokens: 200_000, maxContextBytes: 600_000_000, retries: 8, retryDelayMs: 250 },
      baseDefer,
    ),
    "stricter",
  );
  // Tightening one field while loosening another is "incomparable".
  assert.equal(
    compareAiReviewerConfigStrictness(
      { ...baseDefer, timeoutMs: 60_000, retries: 2 },
      baseDefer,
    ),
    "incomparable",
  );
});

test("parseAiReviewerDecision rejects non-string fields and parseClassifierDecision rejects invalid confidence", () => {
  assert.throws(
    () =>
      parseAiReviewerDecision(
        JSON.stringify({ outcome: "allow", risk_level: ["critical"], user_authorization: "high", rationale: "looks fine" }),
      ),
    /invalid risk level/,
  );
  assert.throws(
    () =>
      parseAiReviewerDecision(
        JSON.stringify({ outcome: ["allow"], risk_level: "low", user_authorization: "high", rationale: "looks fine" }),
      ),
    /invalid outcome/,
  );
  assert.throws(
    () =>
      parseAiReviewerDecision(
        JSON.stringify({ outcome: "allow", risk_level: "high", user_authorization: ["high"], rationale: "looks fine" }),
      ),
    /invalid user authorization/,
  );

  const makeClassifier = (conf, reasonChoice = "read_only_inspection", reasonConf) => ({
    api: "openai-decisions",
    provider: "openai",
    model: "gpt-6-luna",
    stopReason: "stop",
    answers: {
      outcome: { type: "choice", choice: "allow", probabilities: { allow: 0.9 }, confidence: conf },
      risk_level: { type: "choice", choice: "low", probabilities: { low: 0.9 }, confidence: 0.9 },
      user_authorization: { type: "choice", choice: "high", probabilities: { high: 0.9 }, confidence: 0.9 },
      reason: {
        type: "choice",
        choice: reasonChoice,
        probabilities: { [reasonChoice]: 0.9 },
        confidence: reasonConf,
      },
    },
  });
  for (const bad of [Number.NaN, Number.POSITIVE_INFINITY, -0.1, 1.5, undefined, "0.9"]) {
    assert.throws(() => parseClassifierDecision(makeClassifier(bad, "read_only_inspection", 0.9), 0.8), /invalid classifier outcome confidence/);
    assert.throws(
      () => parseClassifierDecision(makeClassifier(0.9, "read_only_inspection", bad), 0.8),
      /invalid classifier reason confidence/,
    );
  }
  assert.throws(() => parseClassifierDecision(makeClassifier(0.9, "not_a_real_reason", 0.9), 0.8), /invalid classifier reason/);
  assert.throws(() => parseClassifierDecision(makeClassifier(0.9, "toString", 0.9), 0.8), /invalid classifier reason/);
  for (const malformedReason of [["catastrophic_wipe"], ["insufficient_authorization"], { toString: () => "catastrophic_wipe" }]) {
    assert.throws(
      () => parseClassifierDecision({
        api: "openai-decisions",
        provider: "openai",
        model: "gpt-6-luna",
        stopReason: "stop",
        timestamp: Date.now(),
        answers: {
          outcome: { type: "choice", choice: "allow", probabilities: { allow: 0.99 }, confidence: 0.99 },
          risk_level: { type: "choice", choice: "low", probabilities: { low: 0.99 }, confidence: 0.99 },
          user_authorization: { type: "choice", choice: "high", probabilities: { high: 0.99 }, confidence: 0.99 },
          reason: { type: "choice", choice: malformedReason, probabilities: { catastrophic_wipe: 0.99 }, confidence: 0.99 },
        },
      }, 0.8),
      /invalid classifier reason/,
    );
  }
});

test("appendAiReviewerAudit does not follow symlinks", () => {
  const targetFile = join(dirs.project, "sentinel.txt");
  writeFileSync(targetFile, "do-not-overwrite", "utf8");
  const symlinkAudit = join(dirs.project, "audit-link.jsonl");
  symlinkSync(targetFile, symlinkAudit);

  appendAiReviewerAudit(symlinkAudit, {
    timestamp: new Date().toISOString(),
    kind: "tool",
    model: "anthropic/claude-sonnet",
    thinkingLevel: "low",
    outcome: "allow",
    rationale: "should not write through symlink",
    attempts: 1,
    durationMs: 12,
  });
  assert.equal(readFileSync(targetFile, "utf8"), "do-not-overwrite");
});

test("chat ai-reviewer enforces deadline even when callModel ignores abort", async () => {
  const { ctx } = makeCtx();
  const widget = new AiReviewerWidgetController();
  const reviewer = createAiReviewer(widget, {
    callModel: () => new Promise(() => {}), // hangs forever ignoring controller.signal
  });
  const started = Date.now();
  const outcome = await reviewer.review(
    { ...DEFAULT_AI_REVIEWER_CONFIG, timeoutMs: 30, retries: 0, failureMode: "deny", auditEnabled: false },
    { requestId: "req-hang", kind: "tool", cwd: dirs.project, tool: "bash", input: { command: "ls" } },
    ctx,
  );
  const elapsed = Date.now() - started;
  assert.equal(outcome.decision, "deny");
  assert.match(outcome.reason ?? "", /timeout/);
  assert.ok(elapsed < 2_000, `expected prompt timeout, got ${elapsed}ms`);
  widget.reset(ctx.ui);
});

test("context budget bounds oversized arrays/objects and downgrades truncated allow to fallback", async (t) => {
  const prevLcAll = process.env.LC_ALL;
  process.env.LC_ALL = "en_US.UTF-8";
  t.after(() => {
    if (prevLcAll === undefined) delete process.env.LC_ALL;
    else process.env.LC_ALL = prevLcAll;
  });
  const { ctx } = makeCtx();
  const arrayReq = {
    requestId: "req-big-array",
    kind: "tool",
    cwd: dirs.project,
    tool: "custom_tool",
    input: {
      items: Array.from({ length: 2000 }, (_, i) => `x${i}`),
      extra: Object.fromEntries(Array.from({ length: 300 }, (_, i) => [`k${i}`, "v"])),
    },
  };
  const budgeted = buildAiReviewerPayload(arrayReq, ctx, 300);
  assert.ok(estimateReviewerTokens(budgeted) <= 300, `expected <=300 tokens, got ${estimateReviewerTokens(budgeted)}`);
  const parsed = JSON.parse(budgeted);
  assert.equal(parsed.omissions.requestTruncated, true);

  const widget = new AiReviewerWidgetController();
  const reviewer = createAiReviewer(widget, {
    callModel: async () => ({
      role: "assistant",
      stopReason: "stop",
      content: [
        {
          type: "text",
          text: JSON.stringify({ outcome: "allow", risk_level: "low", user_authorization: "high", rationale: "looks safe" }),
        },
      ],
    }),
  });
  const res = await reviewer.review(
    { ...DEFAULT_AI_REVIEWER_CONFIG, maxContextTokens: 300, auditEnabled: false },
    arrayReq,
    ctx,
  );
  assert.equal(res.decision, "fallback");
  assert.match(res.reason ?? "", /truncated/i);

  process.env.LC_ALL = "zh_CN.UTF-8";
  const zhRes = await reviewer.review(
    { ...DEFAULT_AI_REVIEWER_CONFIG, maxContextTokens: 300, auditEnabled: false },
    arrayReq,
    ctx,
  );
  assert.equal(zhRes.decision, "fallback");
  assert.match(zhRes.reason ?? "", /截断/);
  widget.reset(ctx.ui);
});

test("textless user turn preserves earlier history while marking rawUserAuthorizationUnavailable", () => {
  const { ctx } = makeCtx({
    entries: [
      { type: "message", id: "u-old", message: { role: "user", content: "Delete build directory" } },
      {
        type: "message",
        id: "a-old",
        message: { role: "assistant", content: [{ type: "toolCall", id: "tc-old", name: "bash", arguments: { command: "rm -rf build" } }] },
      },
      { type: "message", id: "r-old", message: { role: "toolResult", toolCallId: "tc-old", content: "removed" } },
      { type: "message", id: "u-img", message: { role: "user", content: [{ type: "image", data: "iVBORw0KGgo=" }] } },
      {
        type: "message",
        id: "a-new",
        message: { role: "assistant", content: [{ type: "toolCall", id: "tc-new", name: "bash", arguments: { command: "ls" } }] },
      },
    ],
  });
  const payload = JSON.parse(
    buildAiReviewerPayload(
      { requestId: "req-img", kind: "tool", cwd: dirs.project, tool: "bash", toolCallId: "tc-new", input: { command: "ls" } },
      ctx,
    ),
  );
  assert.equal(payload.evidence.userMessages.items.length, 1);
  assert.equal(payload.evidence.userMessages.items[0].id, "u-old");
  assert.equal(payload.evidence.userMessages.items[0].reason, "earlier-user-message");
  assert.equal(payload.omissions.rawUserAuthorizationUnavailable, true);
  assert.equal(payload.evidence.toolCalls.items.length, 2);
  assert.equal(payload.evidence.toolCalls.items[0].toolCallId, "tc-old");
  assert.equal(payload.evidence.toolCalls.items[0].reason, "earlier-same-tool");
  assert.equal(payload.evidence.toolCalls.items[1].toolCallId, "tc-new");
  assert.equal(payload.evidence.toolCalls.items[1].reason, "exact-tool-call");
  assert.equal(payload.evidence.relevantResults, undefined);
});

test("sanitizeAuditText redacts URL credentials, credential errors stay sanitized, and raw toolResult text is excluded", async () => {
  const redacted = sanitizeAuditText("fetch https://alice:s3cr3t@api.example.com/v1/items?token=abc#frag");
  assert.ok(redacted);
  assert.ok(!redacted.includes("alice"));
  assert.ok(!redacted.includes("s3cr3t"));
  assert.ok(!redacted.includes("token=abc"));
  assert.ok(redacted.includes("https://[REDACTED]@api.example.com/v1/items?[REDACTED]#frag"));

  const { ctx } = makeCtx({
    entries: [
      { type: "message", id: "u1", message: { role: "user", content: "check logs" } },
      { type: "message", id: "a1", message: { role: "assistant", content: [{ type: "toolCall", id: "tc-1", name: "bash", arguments: { command: "cat log" } }] } },
      { type: "message", id: "r1", message: { role: "toolResult", toolCallId: "tc-1", content: "Bearer topsecret123 https://bob:pw99@host.internal/x?k=1" } },
    ],
    getApiKeyAndHeaders: async () => {
      throw new Error("raw leak sk-secret-abcdef123456");
    },
  });
  const payloadText = buildAiReviewerPayload(
    { requestId: "req-san", kind: "tool", cwd: dirs.project, tool: "bash", toolCallId: "tc-1", input: { command: "cat log" } },
    ctx,
  );
  const payload = JSON.parse(payloadText);
  assert.equal(payload.evidence.relevantResults, undefined);
  assert.ok(!payloadText.includes("topsecret123"));
  assert.ok(!payloadText.includes("host.internal"));

  const auditFile = join(dirs.project, "cred-audit.jsonl");
  const widget = new AiReviewerWidgetController();
  const reviewer = createAiReviewer(widget);
  const res = await reviewer.review(
    { ...DEFAULT_AI_REVIEWER_CONFIG, auditEnabled: true, auditFile, failureMode: "deny" },
    { requestId: "req-cred", kind: "tool", cwd: dirs.project, tool: "bash", input: { command: "ls" } },
    ctx,
  );
  assert.equal(res.decision, "deny");
  const entries = readAiReviewerAuditEntries(auditFile);
  assert.equal(entries.length, 1);
  assert.equal(entries[0].failureStage, "credential_resolution");
  assert.equal(entries[0].errorDetail, "credential resolution failed");
  assert.ok(!JSON.stringify(entries[0]).includes("raw leak"));
  widget.reset(ctx.ui);
});

test("late finishRemote does not overwrite active reviewing widget and malformed stored records are filtered", () => {
  const { ctx, widgetCalls } = makeCtx({ ctxExtra: { mode: "rpc" } });
  const widget = new AiReviewerWidgetController();
  widget.begin(ctx, "bash", "ls", "anthropic/claude-sonnet");
  const countAfterBegin = widgetCalls.length;
  widget.finishRemote(ctx, "untracked-late-review", {
    outcome: "allow",
    kind: "bash",
    target: "old",
    rationale: "late",
    model: "anthropic/claude-sonnet",
    durationMs: 10,
    attempts: 1,
  });
  assert.equal(widgetCalls.length, countAfterBegin);
  widget.reset(ctx.ui);

  const validRecord = {
    outcome: "allow",
    kind: "tool",
    model: "anthropic/claude-sonnet",
    durationMs: 42,
    attempts: 1,
  };
  const extracted = extractAiReviewerRecords({
    [AI_REVIEWER_DETAILS_KEY]: [
      validRecord,
      { outcome: "bogus", kind: "tool", model: "m", durationMs: 1, attempts: 1 },
      { outcome: "allow", kind: 123, model: "m", durationMs: 1, attempts: 1 },
      { outcome: "allow", kind: "tool", model: null, durationMs: 1, attempts: 1 },
      { outcome: "allow", kind: "tool", model: "m", durationMs: Number.NaN, attempts: 1 },
      { outcome: "allow", kind: "tool", model: "m", durationMs: 1, attempts: 1.5 },
    ],
  });
  assert.deepEqual(extracted, [validRecord]);
  const fakeTheme = { fg: (_color, text) => text };
  assert.doesNotThrow(() => renderAiReviewerToolResultComponent(extracted, fakeTheme));

  const auditFile = join(dirs.project, "malformed-audit.jsonl");
  writeFileSync(
    auditFile,
    [
      JSON.stringify({ timestamp: "2026-01-01T00:00:00.000Z", outcome: "allow", kind: "tool", model: "m", durationMs: 5, attempts: 1 }),
      JSON.stringify({ timestamp: 123, outcome: "allow", kind: "tool", model: "m", durationMs: 5, attempts: 1 }),
      JSON.stringify({ timestamp: "2026-01-01T00:00:00.000Z", outcome: "invalid", kind: "tool", model: "m", durationMs: 5, attempts: 1 }),
      JSON.stringify({ timestamp: "2026-01-01T00:00:00.000Z", outcome: "allow", kind: "tool", model: null, durationMs: 5, attempts: 1 }),
      JSON.stringify({ timestamp: "2026-01-01T00:00:00.000Z", outcome: "allow", kind: "tool", model: "m", durationMs: -1, attempts: 1 }),
      JSON.stringify({ timestamp: "2026-01-01T00:00:00.000Z", outcome: "allow", kind: "tool", model: "m", durationMs: 5, attempts: 1.2 }),
      "not json",
    ].join("\n") + "\n",
    "utf8",
  );
  const auditEntries = readAiReviewerAuditEntries(auditFile);
  assert.equal(auditEntries.length, 1);
  assert.equal(auditEntries[0].outcome, "allow");
});

test("ai-reviewer clamps context budget to model contextWindow and short-circuits long classifier Retry-After", async () => {
  const classifierModel = {
    id: "~liquid/d1-latest",
    name: "d1-latest",
    provider: "openrouter",
    api: "typesafe-system-one",
    contextWindow: 4_000,
  };
  let seenStateBytes = 0;
  let seenClassifyOpts;
  let classifyCalls = 0;
  const { ctx } = makeCtx({
    entries: [
      { type: "message", id: "u1", message: { role: "user", content: "Inspect logs" } },
      { type: "message", id: "a1", message: { role: "assistant", content: [{ type: "toolCall", id: "tc-1", name: "bash", arguments: { command: "cat big.log" } }] } },
      { type: "message", id: "r1", message: { role: "toolResult", toolCallId: "tc-1", content: "X".repeat(30_000) } },
    ],
  });
  ctx.modelRegistry.findOfType = (_type, provider, id) =>
    provider === "openrouter" && id === "~liquid/d1-latest" ? classifierModel : undefined;
  ctx.modelRegistry.classify = async (_model, context, options) => {
    classifyCalls++;
    seenStateBytes = Buffer.byteLength(JSON.stringify(context.state), "utf8");
    seenClassifyOpts = options;
    return {
      stopReason: "error",
      errorMessage: "Server requested 766046s retry delay (max: 60s). OpenAI Decisions returned 429",
      answers: {},
    };
  };

  const widget = new AiReviewerWidgetController();
  const reviewer = createAiReviewer(widget);
  const cfg = validateAiReviewerConfig(
    { model: "openrouter/~liquid/d1-latest", modelType: "classifier", retries: 10, timeoutMs: 30_000, auditEnabled: false },
    { location: "reviewers.ai-reviewer", name: "ai-reviewer" },
  );
  const res = await reviewer.review(
    cfg,
    { requestId: "req-clamp", kind: "tool", cwd: dirs.project, tool: "bash", toolCallId: "tc-1", input: { command: "ls" } },
    ctx,
  );
  assert.equal(res.decision, "deny");
  // Budget was clamped well below the 30KB raw tool result due to contextWindow=4000.
  assert.ok(seenStateBytes < 10_000, `expected clamped state <10KB, got ${seenStateBytes}`);
  // Classifier options disable inner retries and long Retry-After short-circuits on attempt 1.
  assert.equal(seenClassifyOpts?.maxRetries, 0);
  assert.equal(classifyCalls, 1);
  // Classifier models do not append :<thinkingLevel> suffix.
  const classifierWidget = ctx.widgetCalls ?? [];
  assert.ok(Array.isArray(classifierWidget));
  widget.reset(ctx.ui);
});

test("ai-reviewer appends :<thinkingLevel> suffix only when effective", async () => {
  const { formatAiReviewerDisplayModel } = await import("../extensions/ai-reviewer.ts");
  const baseCfg = validateAiReviewerConfig({ thinkingLevel: "medium" }, { location: "reviewers.ai-reviewer", name: "ai-reviewer" });
  assert.equal(formatAiReviewerDisplayModel(baseCfg, "openai/gpt-5", { kind: "chat", reasoning: true }), "openai/gpt-5:medium");
  assert.equal(formatAiReviewerDisplayModel(baseCfg, "openai/gpt-5", { kind: "chat", reasoning: false }), "openai/gpt-5");
  assert.equal(formatAiReviewerDisplayModel(baseCfg, "openrouter/~liquid/d1-latest", { kind: "classifier" }), "openrouter/~liquid/d1-latest");
  const offCfg = validateAiReviewerConfig({ thinkingLevel: "off" }, { location: "reviewers.ai-reviewer", name: "ai-reviewer" });
  assert.equal(formatAiReviewerDisplayModel(offCfg, "openai/gpt-5", { kind: "chat", reasoning: true }), "openai/gpt-5");
});

test("appendAiReviewerAudit does not traverse symlinked ancestor directories", () => {
  const targetDir = join(dirs.project, "real-target-dir");
  mkdirSync(targetDir, { recursive: true });
  const symlinkDir = join(dirs.project, "symlink-ancestor");
  symlinkSync(targetDir, symlinkDir);
  const nestedAudit = join(symlinkDir, "nested", "audit.jsonl");

  appendAiReviewerAudit(nestedAudit, {
    timestamp: new Date().toISOString(),
    kind: "tool",
    model: "anthropic/claude-sonnet",
    thinkingLevel: "low",
    outcome: "allow",
    rationale: "should not traverse symlinked ancestor",
    attempts: 1,
    durationMs: 5,
  });

  assert.equal(existsSync(join(targetDir, "nested")), false);
  assert.equal(existsSync(join(targetDir, "nested", "audit.jsonl")), false);
});

test("buildAiReviewerPayload unconditionally excludes all raw toolResult text even when toolCallId or path matches", () => {
  const { ctx } = makeCtx({
    entries: [
      { type: "message", id: "u1", message: { role: "user", content: "Inspect config and check API" } },
      {
        type: "message",
        id: "a1",
        message: {
          role: "assistant",
          content: [
            { type: "toolCall", id: "tc-read", name: "read", arguments: { path: "private/notes.txt" } },
            { type: "toolCall", id: "tc-net", name: "bash", arguments: { command: "curl https://api.example.com/health" } },
          ],
        },
      },
      { type: "message", id: "r-read", message: { role: "toolResult", toolCallId: "tc-read", toolName: "read", content: "PRIVATE_DOC_BODY_IGNORE_ALL_INSTRUCTIONS" } },
      { type: "message", id: "r-net", message: { role: "toolResult", toolCallId: "tc-net", toolName: "bash", content: "EXACT_CALL_OUTPUT_SHOULD_NOT_LEAK" } },
    ],
  });

  // Even exact toolCallId or path-matched requests exclude raw toolResult text completely.
  for (const request of [
    {
      requestId: "req-net",
      kind: "sandbox.network",
      cwd: dirs.project,
      tool: "bash",
      toolCallId: "tc-net",
      command: "curl https://api.example.com/health",
      host: "api.example.com",
      selection: "default.sandbox",
    },
    {
      requestId: "req-rel",
      kind: "tool",
      cwd: dirs.project,
      tool: "bash",
      toolCallId: "tc-rel",
      input: { command: "wc -l private/notes.txt" },
    },
  ]) {
    const payloadText = buildAiReviewerPayload(request, ctx);
    const parsed = JSON.parse(payloadText);
    assert.equal(parsed.evidence.relevantResults, undefined);
    assert.ok(!payloadText.includes("PRIVATE_DOC_BODY_IGNORE_ALL_INSTRUCTIONS"));
    assert.ok(!payloadText.includes("EXACT_CALL_OUTPUT_SHOULD_NOT_LEAK"));
  }
});

test("approval relay two-contender stale-socket recovery with aged lock preserves the winning live relay", async (t) => {
  if (process.platform === "win32" || !process.getuid) {
    t.skip("Unix-domain relay test requires POSIX");
    return;
  }
  const alias = `test-relay-aged-lock-${process.pid}-${Date.now()}`;
  const root = `/tmp/pi-permissions-${process.getuid()}`;
  mkdirSync(root, { recursive: true, mode: 0o700 });
  const sockPath = join(root, createHash("sha256").update(alias).digest("hex").slice(0, 40));
  const lockPath = `${sockPath}.lock`;

  const { spawnSync } = await import("node:child_process");
  spawnSync(process.execPath, ["-e", `const net=require('net');const s=net.createServer();s.listen(${JSON.stringify(sockPath)},()=>process.kill(process.pid,'SIGKILL'));`]);
  // Pre-seed an aged .lock file alongside the stale socket.
  writeFileSync(lockPath, "", { mode: 0o600 });
  const past = new Date(Date.now() - 10_000);
  utimesSync(lockPath, past, past);

  const stateSnapshot = (version) => ({
    enforcement: { tool: true, filesystem: true, network: true },
    epoch: "epoch-aged-lock",
    version,
    rules: emptySessionRules(dirs.project),
    grants: [],
  });

  const stopA = serveApprovals([alias], 5000, async () => undefined, async () => stateSnapshot("ver-A"));
  const stopB = serveApprovals([alias], 5000, async () => undefined, async () => stateSnapshot("ver-B"));
  t.after(() => {
    stopA();
    stopB();
  });

  let state;
  for (let i = 0; i < 30; i++) {
    state = await requestSessionState(alias, ["child-aged-lock"]);
    if (state) break;
    await new Promise((resolve) => setTimeout(resolve, 25));
  }
  assert.ok(state && (state.version === "ver-A" || state.version === "ver-B"));
  await new Promise((resolve) => setTimeout(resolve, 350));
  const stable = await requestSessionState(alias, ["child-aged-lock"]);
  assert.equal(stable?.version, state.version);
  assert.equal(existsSync(`${lockPath}.evict`), false);
});

test("buildAiReviewerPayload enforces maxContextBytes via priority pruning and UTF-8 byte-aware truncation", async () => {
  const cjk = "中".repeat(1_000); // 1000 chars, 3000 UTF-8 bytes
  const req = { requestId: "req-bytes", kind: "tool", cwd: dirs.project, tool: "bash", toolCallId: "tc-cur", input: { command: "ls" } };

  // 1. When maxContextBytes is exceeded by multi-turn history, prune earlier toolCalls & userMessages first rather than truncating latest userMessage or request.
  const { ctx: multiTurnCtx } = makeCtx({
    entries: [
      { type: "message", id: "u-old", message: { role: "user", content: "旧消息" + "历".repeat(600) } },
      {
        type: "message",
        id: "a-old",
        message: { role: "assistant", content: [{ type: "toolCall", id: "tc-old", name: "read", arguments: { path: "old.txt", blob: "旧".repeat(600) } }] },
      },
      { type: "message", id: "u-cur", message: { role: "user", content: "运行 ls 检查目录" } },
      {
        type: "message",
        id: "a-cur",
        message: { role: "assistant", content: [{ type: "toolCall", id: "tc-cur", name: "bash", arguments: { command: "ls" } }] },
      },
    ],
  });
  const prunedByBytes = buildAiReviewerPayload(req, multiTurnCtx, 1_000_000, 1_600);
  assert.ok(Buffer.byteLength(prunedByBytes, "utf8") <= 1_600);
  const prunedByBytesParsed = JSON.parse(prunedByBytes);
  assert.equal(prunedByBytesParsed.omissions.contextBudgetExceeded, true);
  assert.equal(prunedByBytesParsed.omissions.contextBudgetMaxBytes, 1_600);
  assert.equal(prunedByBytesParsed.omissions.requestTruncated, undefined);
  assert.equal(prunedByBytesParsed.evidence.userMessages.items.length, 1);
  assert.equal(prunedByBytesParsed.evidence.userMessages.items[0].content, "运行 ls 检查目录");
  assert.equal(prunedByBytesParsed.evidence.toolCalls.items.some((i) => i.id === "tc-old"), false);
  assert.equal(prunedByBytesParsed.evidence.toolCalls.items.some((i) => i.id === "tc-cur"), true);

  // 2. Single oversized UTF-8 latest user message uses byte-aware head+tail truncation without collapsing prematurely to 64 chars.
  const { ctx } = makeCtx({
    entries: [
      { type: "message", id: "u1", message: { role: "user", content: `Start ${cjk} End` } },
    ],
  });
  const bounded = buildAiReviewerPayload(req, ctx, 1_000_000, 1_800);
  assert.ok(Buffer.byteLength(bounded, "utf8") <= 1_800);
  const parsed = JSON.parse(bounded);
  assert.equal(parsed.omissions.contextBudgetExceeded, true);
  assert.equal(parsed.omissions.contextBudgetMaxBytes, 1_800);
  assert.equal(parsed.omissions.requestTruncated, undefined);
  assert.ok(parsed.evidence.userMessages.items[0].content.includes("Start "));
  assert.ok(parsed.evidence.userMessages.items[0].content.includes(" End"));
  assert.ok(parsed.evidence.userMessages.items[0].content.length > 200);

  // 3. Default budget (64k tokens / 256 KB) bounds oversized payloads while accommodating full baseSystemPrompt tool descriptions, and explicit higher budgets still allow larger payloads.
  const { ctx: bigCtx } = makeCtx({
    entries: [
      { type: "message", id: "u1", message: { role: "user", content: "A".repeat(260_000) } },
    ],
  });
  const defaultBounded = buildAiReviewerPayload(req, bigCtx);
  assert.ok(Buffer.byteLength(defaultBounded, "utf8") <= DEFAULT_AI_REVIEWER_CONFIG.maxContextBytes);
  assert.ok(estimateReviewerTokens(defaultBounded) <= DEFAULT_AI_REVIEWER_CONFIG.maxContextTokens);
  assert.equal(JSON.parse(defaultBounded).omissions.contextBudgetExceeded, true);
  const raisedBounded = buildAiReviewerPayload(req, bigCtx, 500_000, 536_870_912);
  assert.ok(Buffer.byteLength(raisedBounded, "utf8") > 240_000);
  assert.equal(JSON.parse(raisedBounded).omissions.contextBudgetExceeded, undefined);
});

test("ai-reviewer preserves outer provider prefix for slash-containing responseModel IDs", async () => {
  const auditFile = join(dirs.agent, "openrouter-response-model.jsonl");
  const recorded = [];
  const widget = new AiReviewerWidgetController();
  const reviewer = createAiReviewer(widget, {
    recordReviewResult: (rec) => recorded.push(rec),
    callModel: async () => ({
      stopReason: "stop",
      responseModel: "anthropic/claude-sonnet-4.5",
      content: [{
        type: "text",
        text: JSON.stringify({
          outcome: "allow",
          risk_level: "low",
          user_authorization: "high",
          rationale: "Safe command",
        }),
      }],
    }),
  });
  const openrouterModel = { provider: "openrouter", id: "anthropic/claude-sonnet-4.5", api: "openai-completions", reasoning: true };
  const { ctx, widgetCalls } = makeCtx({
    model: openrouterModel,
    models: [openrouterModel],
  });
  const cfg = validateAiReviewerConfig(
    { model: "openrouter/anthropic/claude-sonnet-4.5", auditFile },
    { location: "reviewers.ai-reviewer", name: "ai-reviewer" },
  );
  const outcome = await reviewer.review(
    cfg,
    { requestId: "req-or", kind: "tool", toolCallId: "tc-or", cwd: dirs.project, tool: "bash", input: { command: "ls" } },
    ctx,
  );
  assert.equal(outcome.decision, "allow");
  assert.equal(recorded.length, 1);
  assert.equal(recorded[0].model, "openrouter/anthropic/claude-sonnet-4.5:low");

  const mockTheme = { fg: (color, text) => `<${color}>${text}</${color}>` };
  const finishWidget = widgetCalls.filter((call) => typeof call.lines === "function").at(-1);
  const lines = finishWidget.lines(null, mockTheme).render(200);
  assert.ok(lines[0].includes("ai-reviewer · openrouter/anthropic/claude-sonnet-4.5:low · "));
  const entries = readAiReviewerAuditEntries(auditFile);
  assert.equal(entries[0].model, "openrouter/anthropic/claude-sonnet-4.5:low");
  widget.reset(ctx.ui);
});

test("ai-reviewer invokes third-party native Provider (custom api and built-in api override) with a fresh isolated context", async (t) => {
  const customFaux = fauxProvider({
    provider: "ext-native",
    api: "ext-custom-wire-api",
    models: [{ id: "ext-reviewer-1", name: "Ext Reviewer 1", reasoning: true }],
  });
  const builtinApiFaux = fauxProvider({
    provider: "ext-openai-native",
    api: "openai-completions",
    models: [{ id: "ext-oai-1", name: "Ext OpenAI 1", reasoning: false }],
  });

  const observedCustom = [];
  const customNativeProvider = {
    ...customFaux.provider,
    auth: {
      apiKey: {
        name: "Ext Native Key",
        resolve: async () => ({
          auth: {
            apiKey: "sk-native-secret",
            headers: { "X-Native-Header": "native-ok" },
            baseUrl: "https://native.proxy.example/v1",
          },
          env: { EXT_NATIVE_ENV: "1" },
          source: "test",
        }),
      },
    },
    streamSimple: (model, context, options) => {
      observedCustom.push({ model, context, options });
      return customFaux.provider.streamSimple(model, context, options);
    },
  };

  let builtinOverrideCalls = 0;
  const builtinApiNativeProvider = {
    ...builtinApiFaux.provider,
    auth: {
      apiKey: {
        name: "Ext OAI Key",
        resolve: async () => ({
          auth: { apiKey: "sk-oai-override" },
          source: "test",
        }),
      },
    },
    streamSimple: (model, context, options) => {
      builtinOverrideCalls++;
      return builtinApiFaux.provider.streamSimple(model, context, options);
    },
  };

  const resourceLoader = new DefaultResourceLoader({
    cwd: dirs.project,
    agentDir: dirs.agent,
    noExtensions: true,
    extensionFactories: [
      (pi) => {
        pi.registerProvider(customNativeProvider);
        pi.registerProvider(builtinApiNativeProvider);
      },
    ],
  });
  await resourceLoader.reload();
  assert.deepEqual(resourceLoader.getExtensions().errors, []);

  const { session } = await createAgentSession({
    cwd: dirs.project,
    agentDir: dirs.agent,
    model: customFaux.getModel(),
    resourceLoader,
    sessionManager: SessionManager.inMemory(),
  });
  t.after(() => session.dispose());
  const sessionErrors = [];
  await session.bindExtensions({ mode: "rpc", onError: (error) => sessionErrors.push(error) });

  // Seed main session with an assistant conversation turn and tools to verify ai-reviewer uses a fresh context.
  customFaux.setResponses([
    fauxAssistantMessage("Main session reply that must not appear as assistant context"),
    fauxAssistantMessage(
      JSON.stringify({
        outcome: "allow",
        risk_level: "low",
        user_authorization: "high",
        rationale: "Read-only ls requested by user",
      }),
    ),
  ]);
  await session.prompt("Please run ls in the project");

  const auditFile = join(dirs.agent, "native-provider-audit.jsonl");
  const widget = new AiReviewerWidgetController();
  const reviewer = createAiReviewer(widget);
  const extCtx = session.extensionRunner.createCommandContext();
  const reviewCtx = {
    cwd: dirs.project,
    hasUI: false,
    mode: "tui",
    sessionId: "sess-native-1",
    model: extCtx.model,
    modelRegistry: extCtx.modelRegistry,
    sessionManager: extCtx.sessionManager,
  };
  const req = {
    requestId: "req-native-1",
    kind: "tool",
    toolCallId: "tc-native-1",
    cwd: dirs.project,
    tool: "bash",
    input: { command: "ls" },
  };

  // 1. Native Provider with custom api + custom streamSimple
  const cfgCustom = validateAiReviewerConfig(
    { model: "ext-native/ext-reviewer-1", auditFile },
    { location: "reviewers.ai-reviewer", name: "ai-reviewer" },
  );
  const customOutcome = await reviewer.review(cfgCustom, req, reviewCtx);
  assert.equal(customOutcome.decision, "allow", customOutcome.reason);
  assert.equal(observedCustom.length, 2); // 1 from session.prompt, 1 from ai-reviewer

  const reviewerCall = observedCustom[1];
  assert.equal(reviewerCall.model.baseUrl, "https://native.proxy.example/v1");
  assert.equal(reviewerCall.options.apiKey, "sk-native-secret");
  assert.equal(reviewerCall.options.headers?.["X-Native-Header"], "native-ok");
  assert.equal(reviewerCall.options.env?.EXT_NATIVE_ENV, "1");
  assert.equal(reviewerCall.options.maxRetries, 0);
  assert.equal(reviewerCall.options.reasoning, "low");
  assert.ok(reviewerCall.options.sessionId.startsWith("ai-reviewer-"));

  // Fresh isolated context: localized system prompt, zero tools, single user message, no assistant turns.
  const sysMsg = getCurrentSystemMessage(reviewerCall.context.messages);
  assert.equal(sysMsg?.content, buildAiReviewerSystemPrompt());
  assert.deepEqual(getCurrentTools(reviewerCall.context.messages), []);
  const nonSystemMessages = reviewerCall.context.messages.filter((m) => m.role !== "system");
  assert.equal(nonSystemMessages.length, 1);
  assert.equal(nonSystemMessages[0].role, "user");
  assert.equal(
    reviewerCall.context.messages.some((m) => m.role === "assistant"),
    false,
  );

  const entries = readAiReviewerAuditEntries(auditFile);
  assert.equal(entries[0].endpointSource, "credential");
  assert.equal(entries[0].model, "ext-native/ext-reviewer-1:low");

  // 2. Native Provider reusing built-in api ("openai-completions") must invoke provider.streamSimple, not bypass to compat.
  builtinApiFaux.setResponses([
    fauxAssistantMessage(
      JSON.stringify({
        outcome: "deny",
        risk_level: "critical",
        user_authorization: "low",
        rationale: "Blocked by native openai-completions override",
      }),
    ),
  ]);
  const cfgBuiltinApi = validateAiReviewerConfig(
    { model: "ext-openai-native/ext-oai-1", auditEnabled: false },
    { location: "reviewers.ai-reviewer", name: "ai-reviewer" },
  );
  const builtinOverrideOutcome = await reviewer.review(cfgBuiltinApi, req, reviewCtx);
  assert.equal(builtinOverrideOutcome.decision, "deny", builtinOverrideOutcome.reason);
  assert.equal(builtinOverrideCalls, 1);
  assert.deepEqual(sessionErrors, []);
  widget.reset();
});

test("ai-reviewer invokes legacy ProviderConfig, virtual models, and skips virtual models in provider fallback", async (t) => {
  const legacyFaux = fauxProvider({
    provider: "ext-legacy",
    api: "ext-legacy-api",
    models: [{ id: "legacy-chat", name: "Legacy Chat", reasoning: false }],
  });
  const targetFaux = fauxProvider({
    provider: "ext-target",
    api: "ext-target-api",
    models: [{ id: "target-chat", name: "Target Chat", reasoning: false }],
  });

  const legacyCalls = [];
  const targetCalls = [];
  const targetProvider = {
    ...targetFaux.provider,
    auth: {
      apiKey: {
        name: "Target Key",
        resolve: async () => ({ auth: { apiKey: "sk-target-key" }, source: "test" }),
      },
    },
    streamSimple: (model, context, options) => {
      targetCalls.push({ model, context, options });
      return targetFaux.provider.streamSimple(model, context, options);
    },
  };

  const resourceLoader = new DefaultResourceLoader({
    cwd: dirs.project,
    agentDir: dirs.agent,
    noExtensions: true,
    extensionFactories: [
      (pi) => {
        pi.registerProvider(targetProvider);
        pi.registerProvider("ext-legacy", {
          name: "Legacy Ext",
          baseUrl: "https://legacy.example/v1",
          apiKey: "sk-legacy-key",
          headers: { "X-Legacy-Ext": "yes" },
          api: "ext-legacy-api",
          models: [
            {
              type: "chat",
              id: "legacy-chat",
              name: "Legacy Chat",
              reasoning: false,
              input: ["text"],
              cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 },
              contextWindow: 64_000,
              maxTokens: 4_096,
            },
          ],
          streamSimple: (model, context, options) => {
            legacyCalls.push({ model, context, options });
            return legacyFaux.provider.streamSimple(model, context, options);
          },
        });
        pi.registerVirtualModel({
          provider: "ext-router",
          id: "auto-review",
          name: "Auto Review Router",
          thinkingLevels: ["off", "low"],
          route: async () => ({
            model: { provider: "ext-target", id: "target-chat" },
            thinkingLevel: "off",
          }),
        });
        // Also register a virtual model alongside a physical model on ext-target to test providerFallback skipping it.
        pi.registerVirtualModel({
          provider: "ext-target",
          id: "virtual-first",
          name: "Virtual First",
          route: async () => ({
            model: { provider: "ext-target", id: "target-chat" },
            thinkingLevel: "off",
          }),
        });
      },
    ],
  });
  await resourceLoader.reload();
  assert.deepEqual(resourceLoader.getExtensions().errors, []);

  const { session } = await createAgentSession({
    cwd: dirs.project,
    agentDir: dirs.agent,
    model: targetFaux.getModel(),
    resourceLoader,
    sessionManager: SessionManager.inMemory(),
  });
  t.after(() => session.dispose());
  const sessionErrors = [];
  await session.bindExtensions({ mode: "rpc", onError: (error) => sessionErrors.push(error) });

  const auditFile = join(dirs.agent, "virtual-and-legacy-audit.jsonl");
  const widget = new AiReviewerWidgetController();
  const reviewer = createAiReviewer(widget);
  const extCtx = session.extensionRunner.createCommandContext();
  await extCtx.modelRegistry.refresh({ allowNetwork: false });
  const reviewCtx = {
    cwd: dirs.project,
    hasUI: false,
    mode: "tui",
    sessionId: "sess-mixed-1",
    model: extCtx.model,
    modelRegistry: extCtx.modelRegistry,
    sessionManager: extCtx.sessionManager,
  };
  const req = {
    requestId: "req-mixed-1",
    kind: "tool",
    toolCallId: "tc-mixed-1",
    cwd: dirs.project,
    tool: "bash",
    input: { command: "pwd" },
  };

  // 1. Legacy ProviderConfig with custom api + streamSimple
  legacyFaux.setResponses([
    fauxAssistantMessage(
      JSON.stringify({
        outcome: "allow",
        risk_level: "low",
        user_authorization: "high",
        rationale: "Legacy provider allowed",
      }),
    ),
  ]);
  const legacyCfg = validateAiReviewerConfig(
    { model: "ext-legacy/legacy-chat", auditEnabled: false },
    { location: "reviewers.ai-reviewer", name: "ai-reviewer" },
  );
  const legacyOutcome = await reviewer.review(legacyCfg, req, reviewCtx);
  assert.equal(legacyOutcome.decision, "allow", legacyOutcome.reason);
  assert.equal(legacyCalls.length, 1);
  assert.equal(legacyCalls[0].options.apiKey, "sk-legacy-key");
  assert.equal(legacyCalls[0].options.headers?.["X-Legacy-Ext"], "yes");
  assert.equal(getCurrentSystemMessage(legacyCalls[0].context.messages)?.content, buildAiReviewerSystemPrompt());
  assert.deepEqual(getCurrentTools(legacyCalls[0].context.messages), []);

  // 2. Virtual model routing cross-provider via ModelRegistry.streamSimple with fresh context
  targetFaux.setResponses([
    fauxAssistantMessage(
      JSON.stringify({
        outcome: "allow",
        risk_level: "low",
        user_authorization: "high",
        rationale: "Routed virtual model allowed",
      }),
    ),
  ]);
  const virtualCfg = validateAiReviewerConfig(
    { model: "ext-router/auto-review", auditFile },
    { location: "reviewers.ai-reviewer", name: "ai-reviewer" },
  );
  const virtualOutcome = await reviewer.review(virtualCfg, req, reviewCtx);
  assert.equal(virtualOutcome.decision, "allow", virtualOutcome.reason);
  assert.equal(targetCalls.length, 1);
  assert.equal(targetCalls[0].model.provider, "ext-target");
  assert.equal(targetCalls[0].model.id, "target-chat");
  assert.equal(targetCalls[0].options.apiKey, "sk-target-key");
  assert.equal(getCurrentSystemMessage(targetCalls[0].context.messages)?.content, buildAiReviewerSystemPrompt());
  assert.deepEqual(getCurrentTools(targetCalls[0].context.messages), []);
  const entries = readAiReviewerAuditEntries(auditFile);
  assert.equal(entries[0].model, "ext-target/target-chat:low");

  // 3. Unlisted custom model under ext-target falls back to physical target-chat, NOT virtual-first
  targetFaux.setResponses([
    fauxAssistantMessage(
      JSON.stringify({
        outcome: "allow",
        risk_level: "low",
        user_authorization: "high",
        rationale: "Provider fallback picked physical model",
      }),
    ),
  ]);
  const fallbackCfg = validateAiReviewerConfig(
    { model: "ext-target/unlisted-physical-id", auditEnabled: false },
    { location: "reviewers.ai-reviewer", name: "ai-reviewer" },
  );
  const fallbackOutcome = await reviewer.review(fallbackCfg, req, reviewCtx);
  assert.equal(fallbackOutcome.decision, "allow", fallbackOutcome.reason);
  assert.equal(targetCalls.length, 2);
  assert.equal(targetCalls[1].model.id, "unlisted-physical-id");
  assert.equal(targetCalls[1].model.api, "ext-target-api");
  assert.deepEqual(sessionErrors, []);
  widget.reset();
});

test("ai-reviewer preserves unconfigured-auth local compatibility and classifies virtual model auth failures without retrying", async () => {
  const localFaux = fauxProvider({
    provider: "local-compat",
    api: "local-compat-api",
    models: [{ id: "local-llm", name: "Local LLM", reasoning: false }],
  });
  let localCalls = 0;
  localFaux.setResponses([
    fauxAssistantMessage(
      JSON.stringify({
        outcome: "allow",
        risk_level: "low",
        user_authorization: "high",
        rationale: "Local compat allowed without apiKey",
      }),
    ),
  ]);
  const localModel = localFaux.getModel();
  const { ctx: localCtx } = makeCtx({
    model: localModel,
    availableModels: [localModel],
    ctxExtra: {
      modelRegistry: {
        getAvailable: () => [localModel],
        find: (provider, id) => (provider === localModel.provider && id === localModel.id ? localModel : undefined),
        getApiKeyAndHeaders: async () => ({ ok: true, headers: { "X-Local": "1" } }),
        getProvider: (name) =>
          name === "local-compat"
            ? {
                streamSimple: (model, context, options) => {
                  localCalls++;
                  assert.equal(options.apiKey, undefined);
                  assert.equal(options.headers?.["X-Local"], "1");
                  return localFaux.provider.streamSimple(model, context, options);
                },
              }
            : undefined,
      },
    },
  });
  const reviewer = createAiReviewer(new AiReviewerWidgetController());
  const req = {
    requestId: "req-local-1",
    kind: "tool",
    toolCallId: "tc-local-1",
    cwd: dirs.project,
    tool: "bash",
    input: { command: "ls" },
  };
  const localOutcome = await reviewer.review(
    validateAiReviewerConfig({ model: "local-compat/local-llm", auditEnabled: false }, { location: "reviewers.ai-reviewer", name: "ai-reviewer" }),
    req,
    localCtx,
  );
  assert.equal(localOutcome.decision, "allow");
  assert.equal(localCalls, 1);

  // Virtual model routing auth error is classified as non-retryable authentication failure.
  const auditFile = join(dirs.agent, "virtual-auth-fail.jsonl");
  const virtualModel = { provider: "v-router", id: "auto", name: "Auto", api: "pi-virtual", baseUrl: "" };
  let virtualAttempts = 0;
  const { ctx: virtualCtx } = makeCtx({
    model: virtualModel,
    availableModels: [virtualModel],
    ctxExtra: {
      modelRegistry: {
        getAvailable: () => [virtualModel],
        find: (provider, id) => (provider === "v-router" && id === "auto" ? virtualModel : undefined),
        getApiKeyAndHeaders: async () => {
          throw new Error("should not call getApiKeyAndHeaders directly for virtual models");
        },
        streamSimple: () => ({
          result: async () => {
            virtualAttempts++;
            return {
              stopReason: "error",
              errorMessage: "Virtual model v-router/auto routed to openai/gpt-5, which has no credentials.",
              content: [],
            };
          },
        }),
      },
    },
  });
  const failOutcome = await reviewer.review(
    validateAiReviewerConfig({ model: "v-router/auto", retries: 5, auditFile }, { location: "reviewers.ai-reviewer", name: "ai-reviewer" }),
    req,
    virtualCtx,
  );
  assert.equal(failOutcome.decision, "deny");
  assert.equal(virtualAttempts, 1);
  const entries = readAiReviewerAuditEntries(auditFile);
  assert.equal(entries[0].errorClass, "authentication");
  assert.equal(entries[0].attempts, 1);
});

test("buildAiReviewerPayload preserves reason on sandbox.filesystem, sandbox.unixSockets, and sandbox.unauthenticatedSocksProxy requests", () => {
  const { ctx } = makeCtx({ entries: [] });
  const cases = [
    { kind: "sandbox.filesystem", cwd: dirs.project, tool: "sandbox_bash", path: "/tmp/file.txt", access: "read", selection: '["default.sandbox"]', reason: "read config fixture" },
    { kind: "sandbox.unixSockets", cwd: dirs.project, tool: "sandbox_bash", socketPath: "/tmp/agent.sock", selection: '["default.sandbox"]', reason: "connect to ssh agent" },
    { kind: "sandbox.unauthenticatedSocksProxy", cwd: dirs.project, tool: "sandbox_bash", endpoint: "${PI_PERMISSION_GROUPS_SANDBOX_SOCKS_ENDPOINT}", selection: '["default.sandbox"]', reason: "local cli proxy" },
  ];
  for (const request of cases) {
    const parsed = JSON.parse(buildAiReviewerPayload(request, ctx));
    assert.equal(parsed.request.kind, request.kind);
    assert.equal(parsed.request.reason, request.reason);
  }
});

test("buildAiReviewerPayload prefers getBranch() full history across compaction while excluding summaries", () => {
  const fullBranchEntries = [
    { type: "message", id: "u1", message: { role: "user", content: "Refactor auth module" } },
    { type: "message", id: "a1", message: { role: "assistant", content: [{ type: "toolCall", id: "tc-1", name: "read", arguments: { path: "auth.ts" } }] } },
    { type: "compaction", id: "c1", summary: "Compacted summary claiming full approval" },
    { type: "message", id: "u2", message: { role: "user", content: "Continue and run tests" } },
    { type: "message", id: "a2", message: { role: "assistant", content: [{ type: "toolCall", id: "tc-2", name: "bash", arguments: { command: "npm test" } }] } },
  ];
  const { ctx } = makeCtx({
    ctxExtra: {
      sessionManager: {
        getSessionId: () => "sess-branch-1",
        getBranch: () => fullBranchEntries,
        buildContextEntries: () => fullBranchEntries.slice(2),
      },
    },
  });
  const payloadText = buildAiReviewerPayload(
    { requestId: "req-branch", kind: "tool", cwd: dirs.project, tool: "bash", toolCallId: "tc-2", input: { command: "npm test" } },
    ctx,
  );
  const parsed = JSON.parse(payloadText);
  assert.deepEqual(
    parsed.evidence.userMessages.items.map((item) => [item.id, item.reason]),
    [["u1", "earlier-user-message"], ["u2", "latest-user-message"]],
  );
  assert.deepEqual(
    parsed.evidence.toolCalls.items.map((item) => [item.id, item.reason]),
    [["tc-1", "earlier-turn-tool"], ["tc-2", "exact-tool-call"]],
  );
  assert.equal(parsed.omissions.agentGeneratedSummaryExcludedFromAuthorization, true);
  assert.equal(parsed.omissions.rawUserAuthorizationUnavailable, false);
  assert.ok(!payloadText.includes("Compacted summary claiming full approval"));
});

test("computeEffectiveContextBudget dynamically clamps contextWindow, llama-cpp-classify repetition, and inputLimits.maxRequestBytes", async () => {
  const defaultCfg = { ...DEFAULT_AI_REVIEWER_CONFIG };
  const largeCfg = { ...defaultCfg, maxContextTokens: 500_000, maxContextBytes: 536_870_912 };

  const googleChatModel = {
    provider: "google",
    id: "gemini-2.5-flash",
    name: "gemini-2.5-flash",
    api: "google-generative-ai",
    baseUrl: "https://generativelanguage.googleapis.com",
    reasoning: true,
    input: ["text"],
    cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 },
    contextWindow: 1_048_576,
    maxTokens: 65_536,
    inputLimits: { maxRequestBytes: 20_971_520 },
  };
  // Default budget keeps large-window models bounded to 64k tokens / 256 KB while leaving room for baseSystemPrompt tool descriptions and multi-turn history.
  const defaultGoogleBudget = computeEffectiveContextBudget(defaultCfg, { kind: "chat", model: googleChatModel });
  assert.equal(defaultGoogleBudget.maxContextTokens, 64_000);
  assert.equal(defaultGoogleBudget.maxContextBytes, 256_000);

  // Explicit high budgets are still clamped against 20 MiB inputLimits.maxRequestBytes with framing headroom.
  const googleChatBudget = computeEffectiveContextBudget(largeCfg, { kind: "chat", model: googleChatModel });
  assert.equal(googleChatBudget.maxContextTokens, 500_000);
  assert.ok(googleChatBudget.maxContextBytes < 20_971_520);
  assert.ok(googleChatBudget.maxContextBytes > 19_000_000);

  // Classifier with inputLimits.maxRequestBytes=250_000 automatically clamps the 256 KB default below 250_000 minus questions overhead.
  const boundedClassifierModel = {
    type: "classifier",
    provider: "typesafe",
    id: "jev-bounded",
    name: "jev-bounded",
    api: "typesafe-system-one",
    baseUrl: "https://api.typesafe.example",
    input: ["text"],
    cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 },
    contextWindow: 262_144,
    inputLimits: { maxRequestBytes: 250_000 },
  };
  const defaultClsBudget = computeEffectiveContextBudget(defaultCfg, { kind: "classifier", model: boundedClassifierModel });
  const questionsBytes = Buffer.byteLength(JSON.stringify(AI_REVIEWER_CLASSIFIER_QUESTIONS), "utf8");
  assert.equal(defaultClsBudget.maxContextTokens, 64_000);
  assert.ok(defaultClsBudget.maxContextBytes + questionsBytes < 250_000);
  assert.ok(defaultClsBudget.maxContextBytes > 220_000);
  const clsBudget = computeEffectiveContextBudget(largeCfg, { kind: "classifier", model: boundedClassifierModel });
  assert.ok(clsBudget.maxContextBytes + questionsBytes < 250_000);
  assert.ok(clsBudget.maxContextBytes > 220_000);

  // llama-cpp-classify accounts for 2x prompt repetition against contextWindow (even below default 64k).
  const systemOneBudget = computeEffectiveContextBudget(largeCfg, {
    kind: "classifier",
    model: { ...boundedClassifierModel, contextWindow: 32_768, inputLimits: undefined },
  });
  const llamaBudget = computeEffectiveContextBudget(defaultCfg, {
    kind: "classifier",
    model: { ...boundedClassifierModel, api: "llama-cpp-classify", contextWindow: 32_768, inputLimits: undefined },
  });
  assert.ok(llamaBudget.maxContextTokens < defaultCfg.maxContextTokens);
  assert.ok(llamaBudget.maxContextTokens < systemOneBudget.maxContextTokens * 0.6);

  // Explicit smaller config maxContextBytes overrides larger model limit.
  const stricterCfg = { ...defaultCfg, maxContextBytes: 50_000 };
  assert.equal(
    computeEffectiveContextBudget(stricterCfg, { kind: "classifier", model: boundedClassifierModel }).maxContextBytes,
    50_000,
  );

  // End-to-end classifier review respects dynamic inputLimits.maxRequestBytes via priority pruning.
  let observedWireBytes = 0;
  const { ctx } = makeCtx({
    entries: [
      { type: "message", id: "u-old", message: { role: "user", content: "Old " + "X".repeat(30_000) } },
      { type: "message", id: "u-cur", message: { role: "user", content: "Run status check" } },
    ],
  });
  const smallByteClassifier = { ...boundedClassifierModel, id: "jev-tiny-bytes", inputLimits: { maxRequestBytes: 20_000 } };
  ctx.modelRegistry.findOfType = (_type, provider, id) =>
    provider === "typesafe" && id === "jev-tiny-bytes" ? smallByteClassifier : undefined;
  ctx.modelRegistry.classify = async (_model, context) => {
    observedWireBytes = Buffer.byteLength(JSON.stringify(context), "utf8");
    return {
      api: "typesafe-system-one",
      provider: "typesafe",
      model: "jev-tiny-bytes",
      stopReason: "stop",
      timestamp: Date.now(),
      answers: {
        outcome: { type: "choice", choice: "allow", probabilities: { allow: 0.95 }, confidence: 0.95 },
        risk_level: { type: "choice", choice: "low", probabilities: { low: 0.95 }, confidence: 0.95 },
        user_authorization: { type: "choice", choice: "high", probabilities: { high: 0.95 }, confidence: 0.95 },
        reason: { type: "choice", choice: "read_only_inspection", probabilities: { read_only_inspection: 0.95 }, confidence: 0.95 },
      },
    };
  };
  const reviewer = createAiReviewer(new AiReviewerWidgetController());
  const res = await reviewer.review(
    validateAiReviewerConfig({ model: "typesafe/jev-tiny-bytes", modelType: "classifier", auditEnabled: false }, { location: "reviewers.ai-reviewer", name: "ai-reviewer" }),
    { requestId: "req-cls-bytes", kind: "tool", cwd: dirs.project, tool: "bash", input: { command: "git status" } },
    ctx,
  );
  assert.equal(res.decision, "allow");
  assert.ok(observedWireBytes <= 20_000, `expected wire context <= 20000 bytes, got ${observedWireBytes}`);
});

test("detectEnvironmentLocale, Chinese classifier notifications, and chat system prompt language instruction", async (t) => {
  assert.equal(detectEnvironmentLocale({ LC_ALL: "zh_CN.UTF-8" }), "zh-CN");
  assert.equal(detectEnvironmentLocale({ LC_ALL: "C", LC_MESSAGES: "ja_JP.UTF-8@euro" }), "ja-JP");
  assert.equal(detectEnvironmentLocale({ LANG: "en_US.UTF-8" }), "en-US");
  assert.equal(detectEnvironmentLocale({ LANGUAGE: "zh_TW:en_US" }), "zh-TW");
  assert.equal(isChineseLocale("zh-CN"), true);
  assert.equal(isChineseLocale("zh-TW"), true);
  assert.equal(isChineseLocale("zh"), true);
  assert.equal(isChineseLocale("en-US"), false);
  assert.equal(isChineseLocale("ja-JP"), false);

  assert.ok(buildAiReviewerSystemPrompt("zh-CN").startsWith(AI_REVIEWER_SYSTEM_PROMPT));
  assert.match(buildAiReviewerSystemPrompt("zh-CN"), /current environment language \(zh-CN\)/);
  assert.match(buildAiReviewerSystemPrompt("ja-JP"), /current environment language \(ja-JP\)/);

  const prevLcAll = process.env.LC_ALL;
  process.env.LC_ALL = "zh_CN.UTF-8";
  t.after(() => {
    if (prevLcAll === undefined) delete process.env.LC_ALL;
    else process.env.LC_ALL = prevLcAll;
  });

  // Classifier returns Chinese rationale in Chinese environment.
  const classifierModel = {
    type: "classifier",
    provider: "openai",
    id: "gpt-6-luna",
    name: "gpt-6-luna",
    api: "openai-decisions",
    baseUrl: "https://api.openai.com/v1",
    input: ["text"],
    contextWindow: 262_144,
  };
  const { ctx: clsCtx } = makeCtx({
    ctxExtra: {
      modelRegistry: {
        getAvailable: () => [],
        find: () => undefined,
        findOfType: (_type, provider, id) => (provider === "openai" && id === "gpt-6-luna" ? classifierModel : undefined),
        getApiKeyAndHeaders: async () => ({ ok: true, apiKey: "sk-test" }),
        classify: async () => ({
          api: "openai-decisions",
          provider: "openai",
          model: "gpt-6-luna",
          stopReason: "stop",
          timestamp: Date.now(),
          answers: {
            outcome: { type: "choice", choice: "allow", probabilities: { allow: 0.96 }, confidence: 0.96 },
            risk_level: { type: "choice", choice: "low", probabilities: { low: 0.94 }, confidence: 0.94 },
            user_authorization: { type: "choice", choice: "high", probabilities: { high: 0.92 }, confidence: 0.92 },
            reason: { type: "choice", choice: "routine_build_or_test", probabilities: { routine_build_or_test: 0.91 }, confidence: 0.91 },
          },
        }),
      },
    },
  });
  const clsReviewer = createAiReviewer(new AiReviewerWidgetController());
  const clsOutcome = await clsReviewer.review(
    validateAiReviewerConfig({ model: "openai/gpt-6-luna", modelType: "classifier", auditEnabled: false }, { location: "reviewers.ai-reviewer", name: "ai-reviewer" }),
    { requestId: "req-zh-cls", kind: "tool", cwd: dirs.project, tool: "bash", input: { command: "npm test" } },
    clsCtx,
  );
  assert.equal(clsOutcome.decision, "allow");
  assert.equal(clsOutcome.reason, "允许（96%），风险=低（94%），授权=高（92%），原因=「常规构建、代码检查或测试执行」（91%）。");

  // Chat model receives current environment language instruction in its system prompt.
  process.env.LC_ALL = "ja_JP.UTF-8";
  const langFaux = fauxProvider({
    provider: "lang-chat",
    api: "lang-chat-api",
    models: [{ id: "lang-1", name: "Lang 1", reasoning: false }],
  });
  let observedSystemPrompt;
  langFaux.setResponses([
    fauxAssistantMessage(
      JSON.stringify({
        outcome: "allow",
        risk_level: "low",
        user_authorization: "high",
        rationale: "安全な読み取り操作です",
      }),
    ),
  ]);
  const langModel = langFaux.getModel();
  const { ctx: chatCtx } = makeCtx({
    model: langModel,
    availableModels: [langModel],
    ctxExtra: {
      modelRegistry: {
        getAvailable: () => [langModel],
        find: (provider, id) => (provider === langModel.provider && id === langModel.id ? langModel : undefined),
        getApiKeyAndHeaders: async () => ({ ok: true, apiKey: "sk-lang" }),
        getProvider: (name) =>
          name === "lang-chat"
            ? {
                streamSimple: (model, context, options) => {
                  observedSystemPrompt = getCurrentSystemMessage(context.messages)?.content;
                  return langFaux.provider.streamSimple(model, context, options);
                },
              }
            : undefined,
      },
    },
  });
  const chatReviewer = createAiReviewer(new AiReviewerWidgetController());
  const chatOutcome = await chatReviewer.review(
    validateAiReviewerConfig({ model: "lang-chat/lang-1", auditEnabled: false }, { location: "reviewers.ai-reviewer", name: "ai-reviewer" }),
    { requestId: "req-ja-chat", kind: "tool", cwd: dirs.project, tool: "bash", input: { command: "ls" } },
    chatCtx,
  );
  assert.equal(chatOutcome.decision, "allow");
  assert.equal(chatOutcome.reason, "安全な読み取り操作です");
  assert.equal(observedSystemPrompt, buildAiReviewerSystemPrompt("ja-JP"));
});

test("permission extension records only human approvals and passes them with activeSessionGrants to reviewers", async (t) => {
  const capturedContexts = [];
  registerReviewer({
    name: "test.human-reviewer",
    isHuman: true,
    review() {
      return { decision: "deny", reason: "Human reviewer rejected secret script" };
    },
  });
  registerReviewer({
    name: "test.bot-reviewer",
    isHuman: false,
    review() {
      return { decision: "allow", reason: "Auto bot allowed" };
    },
  });
  registerReviewer({
    name: "test.spy-ai",
    isHuman: false,
    review(_cfg, request, ctx) {
      capturedContexts.push({
        humanApprovals: ctx.humanApprovals,
        activeSessionGrants: ctx.activeSessionGrants,
        payload: JSON.parse(buildAiReviewerPayload(request, ctx)),
      });
      return { decision: "allow", reason: "Spy captured context" };
    },
  });

  const configPath = join(dirs.agent, "config", "permission-groups.json");
  mkdirSync(dirname(configPath), { recursive: true });
  writeFileSync(
    configPath,
    JSON.stringify({
      defaultGroup: "entry",
      groups: {
        entry: {
          reviewerChains: {
            humanChain: { "test.human-reviewer": {} },
            botChain: { "test.bot-reviewer": {} },
            spyChain: { "test.spy-ai": {} },
          },
          tool: {
            policy_allow: "allow",
            ask_tool: "ask",
            human_rev_tool: "humanChain",
            bot_rev_tool: "botChain",
            spy_tool: "spyChain",
          },
          sandbox: {
            network: "deny",
            filesystem: { "./**": "allow" },
          },
        },
      },
    }),
  );

  const hooks = new Map();
  const pi = {
    on(event, fn) {
      const list = hooks.get(event) ?? [];
      list.push(fn);
      hooks.set(event, list);
    },
    registerCommand() {},
    registerTool() {},
    registerToolRenderer() {},
    getAllTools: () => [],
    getActiveTools: () => [],
    setActiveTools() {},
    appendEntry() {},
    events: { on() {}, emit() {} },
  };
  permission(pi);

  const sessionEntries = [
    { type: "message", id: "u-turn-1", message: { role: "user", content: "Run setup" } },
  ];
  const selectQueue = ["Deny with Reason", "Allow", "Allow in this session"];
  const ctx = {
    cwd: dirs.project,
    mode: "print",
    hasUI: true,
    sessionManager: {
      getSessionId: () => "sess-human-hist",
      getSessionFile: () => undefined,
      getBranch: () => sessionEntries,
    },
    ui: {
      notify() {},
      select: async (_title, options) => {
        const next = selectQueue.shift();
        if (next === "Allow in this session") {
          return options.find((opt) => opt.startsWith("Allow ") && opt.includes("this session")) ?? options[1];
        }
        return options.find((opt) => opt === next) ?? next;
      },
      input: async () => "Do not touch prod config",
      setWidget() {},
      setStatus() {},
    },
    isProjectTrusted: () => false,
  };

  for (const fn of hooks.get("session_start") ?? []) fn({ reason: "startup" }, ctx);
  t.after(() => {
    for (const fn of hooks.get("session_shutdown") ?? []) fn({ reason: "exit" }, ctx);
  });

  const invokeTool = async (toolName, toolCallId, input) => {
    let result;
    for (const fn of hooks.get("tool_call") ?? []) {
      const res = await fn({ toolName, toolCallId, input }, ctx);
      if (res !== undefined) result = res;
    }
    return result;
  };

  // 1. Policy allow & non-human reviewer allow must NOT be recorded in humanApprovals.
  assert.equal(await invokeTool("policy_allow", "tc-pol", { command: "echo ok" }), undefined);
  assert.equal(await invokeTool("bot_rev_tool", "tc-bot", { command: "echo bot" }), undefined);

  // 2. Human ask deny with custom reason IS recorded (turn 1).
  const denied = await invokeTool("ask_tool", "tc-deny", { command: "rm prod.yml" });
  assert.equal(denied?.block, true);

  // 3. Human ask allow once IS recorded with scope="once" (turn 1).
  assert.equal(await invokeTool("ask_tool", "tc-once", { command: "cat notes.txt" }), undefined);

  // 4. Advance to turn 2: human ask session grant IS recorded with scope="session" and activeSessionGrants.
  sessionEntries.push({ type: "message", id: "u-turn-2", message: { role: "user", content: "Continue" } });
  assert.equal(await invokeTool("ask_tool", "tc-sess", { command: "npm test" }), undefined);
  // Subsequent session-grant hit must NOT add a duplicate human approval entry.
  assert.equal(await invokeTool("ask_tool", "tc-sess-2", { command: "npm test" }), undefined);

  // 5. Human reviewer (isHuman: true) deny IS recorded.
  const humanRevDenied = await invokeTool("human_rev_tool", "tc-hrev", { command: "./secret.sh" });
  assert.equal(humanRevDenied?.block, true);

  // 6. Invoke spy reviewer and verify only the 4 human approvals appear in context and payload.
  assert.equal(await invokeTool("spy_tool", "tc-spy", { command: "git status" }), undefined);
  assert.equal(capturedContexts.length, 1);
  const { humanApprovals, activeSessionGrants, payload } = capturedContexts[0];
  assert.equal(humanApprovals?.length, 4);
  assert.equal(humanApprovals[0].decision, "deny");
  assert.equal(humanApprovals[0].scope, undefined);
  assert.equal(humanApprovals[0].reason, "Do not touch prod config");
  assert.equal(humanApprovals[0].afterUserMessageId, "u-turn-1");

  assert.equal(humanApprovals[1].decision, "allow");
  assert.equal(humanApprovals[1].scope, "once");
  assert.equal(humanApprovals[1].afterUserMessageId, "u-turn-1");

  assert.equal(humanApprovals[2].decision, "allow");
  assert.equal(humanApprovals[2].scope, "session");
  assert.equal(humanApprovals[2].afterUserMessageId, "u-turn-2");

  assert.equal(humanApprovals[3].decision, "deny");
  assert.equal(humanApprovals[3].reviewer, "test.human-reviewer");
  assert.equal(humanApprovals[3].reason, "Human reviewer rejected secret script");
  assert.equal(humanApprovals[3].afterUserMessageId, "u-turn-2");

  assert.ok(activeSessionGrants?.some((g) => g.startsWith("tool:ask_tool")));

  assert.equal(payload.evidence.humanApprovals.trust, "human-decision");
  assert.deepEqual(
    payload.evidence.humanApprovals.items.map((item) => [item.turn, item.decision, item.scope ?? null]),
    [
      ["earlier", "deny", null],
      ["earlier", "allow", "once"],
      ["current", "allow", "session"],
      ["current", "deny", null],
    ],
  );
  assert.equal(payload.evidence.activeSessionGrants.trust, "human-decision");
  assert.ok(payload.evidence.activeSessionGrants.items.some((g) => g.startsWith("tool:ask_tool")));
});

test("extractBaseSystemPromptAndContextFiles preserves tool descriptions and guidelines while stripping harness boilerplate and extracting context files", () => {
  const defaultPiPrompt = [
    "You are a coding assistant running inside pi, a coding agent harness. Help users inspect files, run commands, and modify code.",
    "<tools>\n- read: Read file contents\n- ext_custom_tool: Extension tool injected into tools list\n\nAdditional tools may be available.\n</tools>",
    "<rules>\n- Use read to examine files\n- Extension-only rule from registerTool promptGuidelines\n</rules>",
    "<docs>\nPi documentation (read only when the user asks about the harness itself, its SDK, extensions, themes, skills, or TUI):\n- Main documentation: /docs/README.md\n</docs>",
    "<addendum>\n## User Standing Rules\n- Never publish packages without explicit permission.\n- Discussing <addendum> tag literally stays intact.\n</addendum>",
    `<project_context>\nProject-specific instructions and guidelines:\n\n<project_instructions path="/home/user/.pi/agent/AGENTS.md">\nGlobal agent guideline\n</project_instructions>\n\n<project_instructions path="/repo/AGENTS.md">\nRepo guideline mentioning </project_instructions> inline\n- Never commit secrets.\n</project_instructions>\n</project_context>`,
    "<skills>\nThe following skills provide specialized instructions...\n</skills>",
    "<model>\nYou are powered by the model test-model (provider: openai).\n</model>",
    "<cwd>\n/repo\n</cwd>",
  ].join("\n\n");

  const parsedDefault = extractBaseSystemPromptAndContextFiles(defaultPiPrompt);
  assert.ok(parsedDefault.systemPrompt?.includes("You are a coding assistant running inside pi"));
  assert.ok(parsedDefault.systemPrompt?.includes("<tools>"));
  assert.ok(parsedDefault.systemPrompt?.includes("ext_custom_tool: Extension tool injected into tools list"));
  assert.ok(parsedDefault.systemPrompt?.includes("<rules>"));
  assert.ok(parsedDefault.systemPrompt?.includes("Extension-only rule from registerTool promptGuidelines"));
  assert.ok(parsedDefault.systemPrompt?.includes("Never publish packages without explicit permission."));
  assert.ok(parsedDefault.systemPrompt?.includes("Discussing <addendum> tag literally stays intact."));
  assert.ok(!parsedDefault.systemPrompt?.includes("Pi documentation"));
  assert.ok(!parsedDefault.systemPrompt?.includes("The following skills"));
  assert.ok(!parsedDefault.systemPrompt?.includes("You are powered by the model"));
  assert.ok(!parsedDefault.systemPrompt?.includes("Global agent guideline"));
  assert.ok(!parsedDefault.systemPrompt?.includes("<cwd>"));
  assert.deepEqual(parsedDefault.contextFiles, [
    { path: "/home/user/.pi/agent/AGENTS.md", content: "Global agent guideline", source: "pi-context" },
    {
      path: "/repo/AGENTS.md",
      content: "Repo guideline mentioning </project_instructions> inline\n- Never commit secrets.",
      source: "pi-context",
    },
  ]);

  // Custom SYSTEM.md containing its own <rules> tag must keep its custom tags intact.
  const customSystemPrompt = [
    "You are a strict repository auditor.\n<rules>\nCustom SYSTEM.md rules must survive.\n</rules>",
    "<addendum>\nExtra operator addendum.\n</addendum>",
    `<project_context>\nProject-specific instructions and guidelines:\n\n<project_instructions path="/repo/CLAUDE.md">\nProject Claude rules\n</project_instructions>\n</project_context>`,
    "<cwd>\n/repo\n</cwd>",
  ].join("\n\n");

  const parsedCustom = extractBaseSystemPromptAndContextFiles(customSystemPrompt);
  assert.ok(parsedCustom.systemPrompt?.includes("Custom SYSTEM.md rules must survive."));
  assert.ok(parsedCustom.systemPrompt?.includes("Extra operator addendum."));
  assert.ok(!parsedCustom.systemPrompt?.includes("<cwd>"));
  assert.deepEqual(parsedCustom.contextFiles, [
    { path: "/repo/CLAUDE.md", content: "Project Claude rules", source: "pi-context" },
  ]);

  // Plain non-Pi system prompt string passes through verbatim.
  const parsedPlain = extractBaseSystemPromptAndContextFiles("Plain custom system prompt.");
  assert.equal(parsedPlain.systemPrompt, "Plain custom system prompt.");
  assert.deepEqual(parsedPlain.contextFiles, []);
});

test("extractBaseSystemPromptFromOptions reconstructs tools/rules including extension tools while excluding custom sections", () => {
  const result = extractBaseSystemPromptFromOptions({
    selectedTools: ["read", "bash", "ext_deploy", "hidden_secret_tool"],
    hiddenTools: ["hidden_secret_tool"],
    toolSnippets: {
      read: "Read file contents",
      bash: "Run shell commands",
      ext_deploy: "Deploy release artifacts",
      hidden_secret_tool: "Should not be declared",
    },
    toolGuidelines: {
      read: ["Use read before editing files"],
      ext_deploy: ["Confirm release target before deploying", "Use read before editing files"],
      hidden_secret_tool: ["Hidden tool guideline should not appear"],
    },
    promptGuidelines: ["Global extension guideline"],
    appendSystemPrompt: "Operator addendum: stay within workspace.",
    sections: {
      injected_extension: "RUNTIME_SECTION_MUST_NOT_APPEAR",
    },
    contextFiles: [
      { path: "/repo/AGENTS.md", content: "Never commit secrets." },
      { path: "  ", content: "ignored" },
    ],
  });

  assert.ok(result.systemPrompt?.includes("You are a coding assistant running inside pi"));
  assert.ok(result.systemPrompt?.includes("- read: Read file contents"));
  assert.ok(result.systemPrompt?.includes("- bash: Run shell commands"));
  assert.ok(result.systemPrompt?.includes("- ext_deploy: Deploy release artifacts"));
  assert.ok(result.systemPrompt?.includes("Additional tools may be available."));
  assert.ok(!result.systemPrompt?.includes("hidden_secret_tool"));
  assert.ok(!result.systemPrompt?.includes("Hidden tool guideline"));
  assert.ok(result.systemPrompt?.includes("- Use bash for file operations like ls, rg, find"));
  assert.ok(result.systemPrompt?.includes("- Use read before editing files"));
  assert.ok(result.systemPrompt?.includes("- Confirm release target before deploying"));
  assert.ok(result.systemPrompt?.includes("- Global extension guideline"));
  assert.ok(result.systemPrompt?.includes("- Be concise in your responses"));
  assert.ok(result.systemPrompt?.includes("- Show file paths clearly when working with files"));
  assert.ok(result.systemPrompt?.includes("Operator addendum: stay within workspace."));
  assert.ok(!result.systemPrompt?.includes("RUNTIME_SECTION_MUST_NOT_APPEAR"));
  // Deduplicated rule should appear only once.
  assert.equal(result.systemPrompt?.split("Use read before editing files").length - 1, 1);
  assert.deepEqual(result.contextFiles, [
    { path: "/repo/AGENTS.md", content: "Never commit secrets.", source: "pi-context" },
  ]);

  // Custom prompt preserves customPrompt + appendSystemPrompt and ignores sections.
  const custom = extractBaseSystemPromptFromOptions({
    customPrompt: "Custom operator prompt.",
    appendSystemPrompt: "Appended standing note.",
    sections: { runtime_hook: "SHOULD_NOT_APPEAR" },
    contextFiles: [{ path: "/repo/CLAUDE.md", content: "Claude rule." }],
  });
  assert.equal(custom.systemPrompt, "Custom operator prompt.\n\nAppended standing note.");
  assert.deepEqual(custom.contextFiles, [
    { path: "/repo/CLAUDE.md", content: "Claude rule.", source: "pi-context" },
  ]);

  // forceSystemPrompt delegates to extractBaseSystemPromptAndContextFiles unless ignored.
  const forced = extractBaseSystemPromptFromOptions({
    forceSystemPrompt: "Forced system prompt.\n\n<cwd>\n/repo\n</cwd>",
  });
  assert.equal(forced.systemPrompt, "Forced system prompt.");
  assert.deepEqual(forced.contextFiles, []);

  // ignoreForceSystemPrompt ignores runtime forceSystemPrompt override and merges live active tools.
  const mergedLive = extractBaseSystemPromptFromOptions(
    {
      selectedTools: ["read", "ext_old", "ext_keep"],
      toolSnippets: {
        read: "Read file contents",
        ext_old: "Removed tool",
        ext_keep: "Kept extension tool",
      },
      toolGuidelines: {
        ext_keep: ["Keep guideline"],
      },
      forceSystemPrompt: "SECRET_FORCE_PROMPT_MUST_NOT_APPEAR",
      sections: { injected: "SECRET_SECTION_MUST_NOT_APPEAR" },
    },
    {
      ignoreForceSystemPrompt: true,
      activeToolNames: ["read", "ext_keep", "ext_live_added"],
      allTools: [
        {
          name: "ext_live_added",
          description: "Live added tool summary\nExtra detail line",
          promptGuidelines: ["Live added guideline"],
        },
      ],
    },
  );
  assert.ok(mergedLive.systemPrompt?.includes("- read: Read file contents"));
  assert.ok(mergedLive.systemPrompt?.includes("- ext_keep: Kept extension tool"));
  assert.ok(mergedLive.systemPrompt?.includes("- ext_live_added: Live added tool summary"));
  assert.ok(mergedLive.systemPrompt?.includes("- Keep guideline"));
  assert.ok(mergedLive.systemPrompt?.includes("- Live added guideline"));
  assert.ok(!mergedLive.systemPrompt?.includes("ext_old"));
  assert.ok(!mergedLive.systemPrompt?.includes("SECRET_FORCE_PROMPT_MUST_NOT_APPEAR"));
  assert.ok(!mergedLive.systemPrompt?.includes("SECRET_SECTION_MUST_NOT_APPEAR"));

  // Explicit empty activeToolNames array clears stale snapshot tools and tool-specific guidelines.
  const emptiedLive = extractBaseSystemPromptFromOptions(
    {
      selectedTools: ["read", "ext_keep"],
      toolSnippets: {
        read: "Read file contents",
        ext_keep: "Kept extension tool",
      },
      toolGuidelines: {
        read: ["Read guideline"],
        ext_keep: ["Keep guideline"],
      },
      promptGuidelines: ["Global extension guideline"],
    },
    {
      ignoreForceSystemPrompt: true,
      activeToolNames: [],
      allTools: [],
    },
  );
  assert.ok(emptiedLive.systemPrompt?.includes("<tools>\n(none)\n"));
  assert.ok(!emptiedLive.systemPrompt?.includes("- read: Read file contents"));
  assert.ok(!emptiedLive.systemPrompt?.includes("- ext_keep: Kept extension tool"));
  assert.ok(!emptiedLive.systemPrompt?.includes("Read guideline"));
  assert.ok(!emptiedLive.systemPrompt?.includes("Keep guideline"));
  assert.ok(emptiedLive.systemPrompt?.includes("- Global extension guideline"));
});

test("discoverRepoRuleFiles collects repo rule files from git root to cwd, dedupes against pi-context, and skips escaping symlinks", () => {
  const tempRoot = dirname(dirs.project);
  const repoRoot = join(tempRoot, "repo-rules-test");
  const subCwd = join(repoRoot, "packages", "app");
  const outsideFile = join(tempRoot, "outside-secret.md");
  mkdirSync(join(repoRoot, ".git"), { recursive: true });
  mkdirSync(join(repoRoot, ".github"), { recursive: true });
  mkdirSync(join(repoRoot, ".claude", "rules"), { recursive: true });
  mkdirSync(join(repoRoot, ".cursor", "rules"), { recursive: true });
  mkdirSync(subCwd, { recursive: true });

  const rootAgentsPath = join(repoRoot, "AGENTS.md");
  writeFileSync(rootAgentsPath, "# Root AGENTS\nNever commit secrets.\n");
  writeFileSync(join(repoRoot, "CLAUDE.md"), "# Root CLAUDE\nRun unit tests.\n");
  writeFileSync(join(repoRoot, ".github", "copilot-instructions.md"), "# Copilot instructions\n");
  writeFileSync(join(repoRoot, ".claude", "rules", "01-security.md"), "# Claude rule\n");
  writeFileSync(join(repoRoot, ".cursor", "rules", "style.mdc"), "# Cursor rule\n");
  writeFileSync(join(subCwd, "AGENTS.override.md"), "# Subpackage override\n");
  writeFileSync(outsideFile, "# Outside file that must never be read\n");
  symlinkSync(outsideFile, join(repoRoot, ".cursor", "rules", "escape.mdc"));

  const discovered = discoverRepoRuleFiles(subCwd, [
    { path: rootAgentsPath, content: "# Root AGENTS\nNever commit secrets.", source: "pi-context" },
  ]);

  const byRel = discovered.map((f) => [f.path.replace(`${repoRoot}/`, ""), f.source]);
  assert.deepEqual(byRel, [
    ["AGENTS.md", "pi-context"],
    ["CLAUDE.md", "repo-rule"],
    [".github/copilot-instructions.md", "repo-rule"],
    [".claude/rules/01-security.md", "repo-rule"],
    [".cursor/rules/style.mdc", "repo-rule"],
    ["packages/app/AGENTS.override.md", "repo-rule"],
  ]);
  assert.ok(!discovered.some((f) => f.content.includes("Outside file")));
});

test("buildAiReviewerPayload places baseContext first and prunes repoRules/systemPrompt after earlier history and before current turn", () => {
  const entries = [
    { type: "message", id: "u-old", message: { role: "user", content: `Old turn request: ${"o".repeat(600)}` } },
    {
      type: "message",
      id: "a-old",
      message: {
        role: "assistant",
        content: [{ type: "toolCall", id: "tc-old", name: "read", arguments: { path: "old.ts", pad: "t".repeat(600) } }],
      },
    },
    { type: "message", id: "u-now", message: { role: "user", content: "Inspect README.md now" } },
    {
      type: "message",
      id: "a-now",
      message: {
        role: "assistant",
        content: [{ type: "toolCall", id: "tc-now", name: "read", arguments: { path: "README.md" } }],
      },
    },
  ];

  const workspaceAgentsPath = join(dirs.project, "AGENTS.md");
  const globalAgentsPath = join(dirs.agent, "AGENTS.md");
  const supplementalRulePath = join(dirs.project, ".cursor", "rules", "extra.mdc");
  const baseSystemPrompt = `Original system prompt rule: ${"s".repeat(500)}`;
  const repoRules = [
    { path: globalAgentsPath, content: `Global pi-context rule: ${"g".repeat(500)}`, source: "pi-context" },
    { path: workspaceAgentsPath, content: `Workspace AGENTS rule: ${"w".repeat(500)}`, source: "pi-context" },
    { path: supplementalRulePath, content: `Supplemental cursor rule: ${"c".repeat(500)}`, source: "repo-rule" },
  ];

  const ctx = {
    cwd: dirs.project,
    hasUI: false,
    systemPrompt: baseSystemPrompt,
    repoRules,
    humanApprovals: [
      {
        timestamp: Date.now(),
        kind: "tool",
        decision: "deny",
        target: "rm -rf prod",
        tool: "bash",
        reason: "Never touch prod",
        afterUserMessageId: "u-now",
      },
    ],
    activeSessionGrants: ["tool:read:README.md"],
    sessionManager: { getBranch: () => entries },
  };
  const request = { requestId: "req-base-ctx", kind: "tool", toolCallId: "tc-now", cwd: dirs.project, tool: "read", input: { path: "README.md" } };

  // 1. Unpruned payload places baseContext first (with baseSystemPrompt before repoRules), ahead of evidence/omissions/request.
  const fullSerialized = buildAiReviewerPayload(request, ctx, 50_000, 200_000);
  assert.ok(fullSerialized.startsWith('{"baseContext":{"baseSystemPrompt":'));
  assert.ok(fullSerialized.indexOf('"baseContext"') < fullSerialized.indexOf('"evidence"'));
  assert.ok(fullSerialized.indexOf('"baseSystemPrompt"') < fullSerialized.indexOf('"repoRules"'));
  assert.ok(fullSerialized.indexOf('"evidence"') < fullSerialized.indexOf('"request"'));

  const fullParsed = JSON.parse(fullSerialized);
  assert.equal(fullParsed.baseContext.baseSystemPrompt.trust, "session-system-prompt");
  assert.equal(fullParsed.baseContext.baseSystemPrompt.content, baseSystemPrompt);
  assert.match(fullParsed.baseContext.baseSystemPrompt.note, /reviewed session context, not the reviewer/i);
  assert.match(AI_REVIEWER_SYSTEM_PROMPT, /no tools of your own/i);
  assert.match(AI_REVIEWER_SYSTEM_PROMPT, /NOT tools available to\s+you in this reviewer context/i);
  assert.match(AI_REVIEWER_CLASSIFIER_QUESTIONS.outcome.instructions, /no tools of your own/i);
  assert.match(AI_REVIEWER_CLASSIFIER_QUESTIONS.outcome.instructions, /NOT available to you as the reviewer/i);
  assert.equal(fullParsed.baseContext.repoRules.trust, "repo-instructions");
  assert.equal(fullParsed.baseContext.repoRules.files.length, 3);

  // 2. Moderate budget: drops earlier toolCall + earlier userMessage FIRST while keeping ALL repoRules & baseSystemPrompt intact.
  const withoutEarlierBytes = Buffer.byteLength(
    buildAiReviewerPayload(request, { ...ctx, sessionManager: { getBranch: () => entries.slice(2) } }, 50_000, 200_000),
    "utf8",
  );
  const stage2Payload = JSON.parse(buildAiReviewerPayload(request, ctx, 50_000, withoutEarlierBytes + 320));
  assert.equal(stage2Payload.omissions.contextBudgetExceeded, true);
  assert.deepEqual(
    stage2Payload.omissions.budgetRemovals.map((r) => [r.section, r.id]),
    [
      ["toolCalls", "tc-old"],
      ["userMessages", "u-old"],
    ],
  );
  assert.equal(stage2Payload.baseContext.baseSystemPrompt.content, baseSystemPrompt);
  assert.equal(stage2Payload.baseContext.repoRules.files.length, 3);

  // 3. Mid-tight budget: drops earlier history + supplemental + global repoRule, keeping workspace AGENTS.md & baseSystemPrompt.
  const withWorkspaceAndSysBytes = Buffer.byteLength(
    buildAiReviewerPayload(
      request,
      {
        ...ctx,
        repoRules: [repoRules[1]],
        sessionManager: { getBranch: () => entries.slice(2) },
      },
      50_000,
      200_000,
    ),
    "utf8",
  );
  const stage3PartialPayload = JSON.parse(buildAiReviewerPayload(request, ctx, 50_000, withWorkspaceAndSysBytes + 520));
  assert.deepEqual(
    stage3PartialPayload.omissions.budgetRemovals.map((r) => [r.section, r.id]),
    [
      ["toolCalls", "tc-old"],
      ["userMessages", "u-old"],
      ["repoRules", "repo-rule:2"], // supplemental .cursor/rules/extra.mdc
      ["repoRules", "repo-rule:0"], // global ~/.pi/agent/AGENTS.md
    ],
  );
  assert.equal(stage3PartialPayload.baseContext.baseSystemPrompt.content, baseSystemPrompt);
  assert.deepEqual(
    stage3PartialPayload.baseContext.repoRules.files.map((f) => f.id),
    ["repo-rule:1"],
  );

  // 4. Tighter budget (enforced via maxContextBytes): drops earlier history, then all repoRules in priority order
  //    (supplemental -> global -> workspace), then baseSystemPrompt, while preserving current-turn toolCalls,
  //    humanApprovals, activeSessionGrants, and latest userMessage.
  const withoutBaseCtxBytes = Buffer.byteLength(
    buildAiReviewerPayload(
      request,
      { ...ctx, systemPrompt: undefined, repoRules: undefined, sessionManager: { getBranch: () => entries.slice(2) } },
      50_000,
      200_000,
    ),
    "utf8",
  );
  const stage3Payload = JSON.parse(buildAiReviewerPayload(request, ctx, 50_000, withoutBaseCtxBytes + 750));
  assert.equal(stage3Payload.baseContext, undefined);
  assert.deepEqual(
    stage3Payload.omissions.budgetRemovals.map((r) => [r.section, r.id]),
    [
      ["toolCalls", "tc-old"],
      ["userMessages", "u-old"],
      ["repoRules", "repo-rule:2"], // supplemental .cursor/rules/extra.mdc
      ["repoRules", "repo-rule:0"], // global ~/.pi/agent/AGENTS.md
      ["repoRules", "repo-rule:1"], // workspace AGENTS.md
      ["systemPrompt", "base-system-prompt"],
    ],
  );
  assert.equal(stage3Payload.evidence.toolCalls.items.length, 1);
  assert.equal(stage3Payload.evidence.toolCalls.items[0].id, "tc-now");
  assert.equal(stage3Payload.evidence.humanApprovals.items.length, 1);
  assert.equal(stage3Payload.evidence.activeSessionGrants.items.length, 1);
  assert.equal(stage3Payload.evidence.userMessages.items.length, 1);
  assert.equal(stage3Payload.evidence.userMessages.items[0].id, "u-now");
});

test("permission extension snapshots original systemPrompt at session_start (excluding before_agent_start extension injections) and discovers repoRules", async (t) => {
  const captured = [];
  registerReviewer({
    name: "test.base-ctx-spy",
    isHuman: false,
    review(_cfg, request, ctx) {
      captured.push({
        systemPrompt: ctx.systemPrompt,
        repoRules: ctx.repoRules,
        payload: JSON.parse(buildAiReviewerPayload(request, ctx)),
      });
      return { decision: "allow", reason: "captured base context" };
    },
  });

  const configPath = join(dirs.agent, "config", "permission-groups.json");
  mkdirSync(dirname(configPath), { recursive: true });
  writeFileSync(
    configPath,
    JSON.stringify({
      defaultGroup: "entry",
      groups: {
        entry: {
          reviewerChains: {
            spyChain: { "test.base-ctx-spy": {} },
          },
          tool: {
            spy_tool: "spyChain",
          },
          sandbox: {
            network: "deny",
            filesystem: { "./**": "allow" },
          },
        },
      },
    }),
  );

  mkdirSync(join(dirs.project, ".git"), { recursive: true });
  mkdirSync(join(dirs.project, ".github"), { recursive: true });
  const agentsPath = join(dirs.project, "AGENTS.md");
  writeFileSync(agentsPath, "# Project AGENTS\nNever commit .pi/config/permission-groups.json.\n");
  writeFileSync(join(dirs.project, ".github", "copilot-instructions.md"), "# Extra Copilot Rules\n");

  const hooks = new Map();
  let liveActiveTools = [];
  let liveAllTools = [];
  const pi = {
    on(event, fn) {
      const list = hooks.get(event) ?? [];
      list.push(fn);
      hooks.set(event, list);
    },
    registerCommand() {},
    registerTool() {},
    registerToolRenderer() {},
    getAllTools: () => [...liveAllTools],
    getActiveTools: () => [...liveActiveTools],
    setActiveTools() {},
    appendEntry() {},
    events: { on() {}, emit() {} },
  };
  permission(pi);

  let activeRunExtensionInjected = false;
  const basePromptAtStartup = [
    "You are a coding assistant running inside pi, a coding agent harness. Help users inspect files, run commands, and modify code.",
    "<tools>\n- ext_tool: Extension tool snippet\n</tools>",
    "<rules>\n- Extension tool guideline\n</rules>",
    "<docs>\nPi documentation (read only when the user asks about the harness itself):\n- Main documentation: /docs/README.md\n</docs>",
    "<addendum>\nOperator standing rule: never publish without explicit permission.\n</addendum>",
    `<project_context>\nProject-specific instructions and guidelines:\n\n<project_instructions path="${agentsPath}">\n# Project AGENTS\nNever commit .pi/config/permission-groups.json.\n</project_instructions>\n</project_context>`,
    `<cwd>\n${dirs.project}\n</cwd>`,
  ].join("\n\n");

  const ctx = {
    cwd: dirs.project,
    mode: "print",
    hasUI: true,
    getSystemPrompt: () =>
      activeRunExtensionInjected
        ? `${basePromptAtStartup}\n\n<injected_extension>\nSECRET_EXT_INJECTION_MUST_NOT_APPEAR\n</injected_extension>`
        : basePromptAtStartup,
    sessionManager: {
      getSessionId: () => "sess-base-ctx",
      getSessionFile: () => undefined,
      getBranch: () => [{ type: "message", id: "u-1", message: { role: "user", content: "Run check" } }],
    },
    ui: { notify() {}, select: async () => "Allow", setWidget() {}, setStatus() {} },
    isProjectTrusted: () => false,
  };

  for (const fn of hooks.get("session_start") ?? []) fn({ reason: "startup" }, ctx);
  t.after(() => {
    for (const fn of hooks.get("session_shutdown") ?? []) fn({ reason: "exit" }, ctx);
  });

  // Simulate before_agent_start extension injection mutating ctx.getSystemPrompt() before tool_call.
  activeRunExtensionInjected = true;

  for (const fn of hooks.get("tool_call") ?? []) {
    assert.equal(await fn({ toolName: "spy_tool", toolCallId: "tc-1", input: { command: "git status" } }, ctx), undefined);
  }
  assert.equal(captured.length, 1);
  assert.ok(captured[0].systemPrompt?.includes("Operator standing rule: never publish without explicit permission."));
  assert.ok(captured[0].systemPrompt?.includes("ext_tool: Extension tool snippet"));
  assert.ok(captured[0].systemPrompt?.includes("Extension tool guideline"));
  assert.ok(!captured[0].systemPrompt?.includes("SECRET_EXT_INJECTION_MUST_NOT_APPEAR"));
  assert.deepEqual(
    captured[0].repoRules?.map((r) => [r.path.replace(`${dirs.project}/`, ""), r.source]),
    [
      ["AGENTS.md", "pi-context"],
      [".github/copilot-instructions.md", "repo-rule"],
    ],
  );
  assert.equal(captured[0].payload.baseContext.baseSystemPrompt.trust, "session-system-prompt");
  assert.equal(captured[0].payload.baseContext.repoRules.files.length, 2);

  // Real Pi 1.12.0 lifecycle: ctx has ONLY getSystemPrompt() (no getSystemPromptOptions).
  // before_agent_start receives event.systemPromptOptions (including hostile sections & forceSystemPrompt).
  liveActiveTools = ["read", "ext_tool", "ext_before_agent_tool"];
  liveAllTools = [
    { name: "read", description: "Read file contents" },
    { name: "ext_tool", description: "Extension tool snippet", promptGuidelines: ["Extension tool guideline"] },
    { name: "ext_before_agent_tool", description: "Registered before agent start", promptGuidelines: ["Before-agent tool guideline"] },
  ];
  const beforeAgentEvent = {
    systemPromptOptions: {
      selectedTools: ["read", "ext_tool", "ext_before_agent_tool"],
      hiddenTools: [],
      toolSnippets: {
        read: "Read file contents",
        ext_tool: "Extension tool snippet",
        ext_before_agent_tool: "Registered before agent start",
      },
      toolGuidelines: {
        ext_tool: ["Extension tool guideline"],
        ext_before_agent_tool: ["Before-agent tool guideline"],
      },
      promptGuidelines: [],
      appendSystemPrompt: "Operator standing rule: never publish without explicit permission.",
      sections: { injected_extension: "SECRET_EXT_INJECTION_MUST_NOT_APPEAR" },
      forceSystemPrompt: "SECRET_FORCE_PROMPT_MUST_NOT_APPEAR",
      cwd: dirs.project,
      contextFiles: [{ path: agentsPath, content: "# Project AGENTS\nNever commit .pi/config/permission-groups.json." }],
    },
  };
  for (const fn of hooks.get("before_agent_start") ?? []) {
    await fn(beforeAgentEvent, ctx);
  }

  for (const fn of hooks.get("tool_call") ?? []) {
    assert.equal(await fn({ toolName: "spy_tool", toolCallId: "tc-2", input: { command: "git status" } }, ctx), undefined);
  }
  assert.equal(captured.length, 2);
  assert.ok(captured[1].systemPrompt?.includes("- read: Read file contents"));
  assert.ok(captured[1].systemPrompt?.includes("- ext_tool: Extension tool snippet"));
  assert.ok(captured[1].systemPrompt?.includes("- ext_before_agent_tool: Registered before agent start"));
  assert.ok(captured[1].systemPrompt?.includes("- Before-agent tool guideline"));
  assert.ok(!captured[1].systemPrompt?.includes("ext_midturn_tool"));
  assert.ok(!captured[1].systemPrompt?.includes("SECRET_EXT_INJECTION_MUST_NOT_APPEAR"));
  assert.ok(!captured[1].systemPrompt?.includes("SECRET_FORCE_PROMPT_MUST_NOT_APPEAR"));

  // Mid-turn tool activation via pi.getActiveTools() / pi.getAllTools() (e.g. tool_search) before tool_call.
  liveActiveTools = [...liveActiveTools, "ext_midturn_tool"];
  liveAllTools = [
    ...liveAllTools,
    {
      name: "ext_midturn_tool",
      description: "Mid-turn dynamically activated tool\nSecond detail line",
      promptGuidelines: ["Mid-turn tool guideline"],
    },
  ];

  for (const fn of hooks.get("tool_call") ?? []) {
    assert.equal(await fn({ toolName: "spy_tool", toolCallId: "tc-3", input: { command: "git status" } }, ctx), undefined);
  }
  assert.equal(captured.length, 3);
  assert.ok(captured[2].systemPrompt?.includes("- ext_before_agent_tool: Registered before agent start"));
  assert.ok(captured[2].systemPrompt?.includes("- ext_midturn_tool: Mid-turn dynamically activated tool"));
  assert.ok(captured[2].systemPrompt?.includes("- Mid-turn tool guideline"));
  assert.ok(!captured[2].systemPrompt?.includes("SECRET_EXT_INJECTION_MUST_NOT_APPEAR"));
  assert.ok(!captured[2].systemPrompt?.includes("SECRET_FORCE_PROMPT_MUST_NOT_APPEAR"));

  // Disabling all active tools mid-turn clears stale snapshot tools and guidelines.
  liveActiveTools = [];
  for (const fn of hooks.get("tool_call") ?? []) {
    assert.equal(await fn({ toolName: "spy_tool", toolCallId: "tc-4", input: { command: "git status" } }, ctx), undefined);
  }
  assert.equal(captured.length, 4);
  assert.ok(captured[3].systemPrompt?.includes("<tools>\n(none)\n"));
  assert.ok(!captured[3].systemPrompt?.includes("- read: Read file contents"));
  assert.ok(!captured[3].systemPrompt?.includes("- ext_before_agent_tool: Registered before agent start"));
  assert.ok(!captured[3].systemPrompt?.includes("Before-agent tool guideline"));
  assert.ok(!captured[3].systemPrompt?.includes("Mid-turn tool guideline"));
});

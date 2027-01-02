import { randomUUID } from "node:crypto";
import { closeSync, constants, createReadStream, fstatSync, lstatSync, mkdirSync, mkdtempSync, openSync, readdirSync, readFileSync, readSync, realpathSync, rmSync, statSync, writeFileSync } from "node:fs";
import { access, readFile, readdir, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { basename, dirname, isAbsolute, join, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { stripVTControlCharacters } from "node:util";
import { Container, isKeyRepeat, matchesKey, Text, truncateToWidth, visibleWidth, type Component, type TuiMouseEvent, type TuiMouseEventResult } from "@earendil-works/pi-tui";
import { Type, type TSchema } from "typebox";
import { createBashToolDefinition, createPowerShellToolDefinition, SettingsManager, createEditToolDefinition, createWriteToolDefinition, createReadToolDefinition, createFindToolDefinition, createGrepToolDefinition, createLsToolDefinition, detectSupportedImageMimeTypeFromFile, formatReadLineRange, ToolExecutionComponent, type EditToolDetails, type ExtensionAPI, type ExtensionContext, type MessageUpdateEvent, type ToolCallEvent, type ToolCallEventResult, type ToolDefinition, type ToolInfo, type ToolRenderers } from "@earendil-works/pi-coding-agent";
import { applySessionRuleUpdate, emptySessionRules, inspectProjectPolicyLoosening, isRecord, isSocksListenerEndpoint, loadPolicy, normalizeProjectPath, pathSubject, PolicyConfigurationError, ProjectPolicyLooseningError, saveVerifiedTrustedProjectHashes, supportsPathRules, type Policy, type ProjectLooseningOption, type ProjectPolicyLooseningInspection, type SandboxPolicy } from "./policy.ts";
import { _registerEventPayload, _resetRegistryForReload, _setActiveRuntimeState, _setEnforcementRefresher, _setReviewRunner, getEnforcement, listReviewers, listSlashCommands, listTypes, registrationAPI, type HumanApprovalRecord, type PermissionDecisionEvent, type PermissionDecisionSource, type RepoRuleFile, type ReviewChainResult, type ReviewContext, type ReviewerDefinition, type ReviewOptions, type ReviewOutcome, type ReviewRequest, type SlashCommandDefinition } from "./api.ts";
import { createAiReviewer, createAiReviewerSlashCommand, discoverRepoRuleFiles, extractAiReviewerRecords, extractBaseSystemPromptAndContextFiles, extractBaseSystemPromptFromOptions, AI_REVIEWER_DETAILS_KEY, AiReviewerWidgetController, notifyAiReviewerResult, renderAiReviewerToolResultComponent, resolveAiReviewerDisplayModel, sanitizeAuditText, type AiReviewerConfig, type AiReviewerResultRecord, type AiReviewerWidgetEvent, type BaseSystemPromptLiveToolInfo, type BaseSystemPromptOptionsLike } from "./ai-reviewer.ts";

import { notifyAiReviewerWidget, requestCanonicalLease, requestScopedApproval, requestSessionState, serveApprovals, type ApprovalRequest, type CanonicalLeaseRequest, type FilesystemPromptCapabilities, type ScopedApprovalReply } from "./approval-relay.ts";
import { domainHost, filesystemPattern, filesystemPaths, isWithin, nativeAbsolutePath, nativeFilesystemPaths, nativePathVariants } from "./sandbox-policy.ts";
import { filesystemGrantKey, matchesFilesystemGrant, matchesToolGrant, matchesUnixSocketGrant, socksListenerGrantKey, unixSocketGrantKey, permissionCommandCompletions, sessionCommandWords, updateEnforcement, type ApprovalScope, type FilesystemApprovalScope, type SessionGrant, type SessionState, type SocksListenerApprovalScope, type ToolGrant, type UnixSocketApprovalScope } from "./session-state.ts";
import { buildSandboxFilesystem, findSandboxPowerShell, requireExactMacOSFilesystem, sandboxedBash, sandboxPowerShellCommand, sandboxFailureDiagnostic, SandboxBackendError, SandboxExecutorError, SandboxFilesystemGrantError, SandboxFilesystemPolicyError, shellGrantTarget, validatePolicySandboxBackend, type ExactMacOSFilesystem, type FilesystemGrant, type SandboxDiagnostic, type SandboxDiagnosticReport, type SandboxFilesystemDiagnostic, type SandboxProcessStatus, type SandboxUnauthenticatedSocksDiagnostic, type SandboxUnixSocketDiagnostic, type UnixSocketGrant } from "./sandbox-runtime.ts";
import { runSandboxSearch, validateSearchInput } from "./sandbox-search.ts";
import { captureSearchTrust, companionRequest, compileCompanionFilesystem, compileFffFilesystem, fffTools, isFffTool, requireCompanionBackend, requireFffWorkspace, startCompanionWorker, supportsCompanionBackend,
  validateCompanionInput,
  type SearchOwner, type SearchTool } from "./sandbox-companion.ts";

type ShellTool = "bash" | "powershell";
const isShellTool = (tool: string): tool is ShellTool => tool === "bash" || tool === "powershell";
const confinedTools = ["bash", "powershell", "grep", "find", "ls", "read", "write", "edit", ...fffTools] as const;
// FFF originals retain ordinary extension-tool admission with filesystem enforcement off.
const isLeasedOriginal = (name: string) => !isFffTool(name) &&
  confinedTools.some((tool) => tool === name);
type ConfinedTool = typeof confinedTools[number];
const sandboxAlias = (tool: ConfinedTool) => `sandbox_${tool}`;
const selfPath = realpathSync(fileURLToPath(import.meta.url));
const aliasReloadKey = Symbol.for(`${selfPath}:sandbox-alias-reload`);
const aliasReloadState = globalThis as typeof globalThis & {
  [aliasReloadKey]?: WeakMap<ExtensionContext["sessionManager"], { sessionId: string; aliases: string[] }>;
};
// Pi retains the session manager but reloads extension modules. Hand off only
// automatic selection provenance, scoped to that manager and its session ID.
const automaticAliasesOnReload = aliasReloadState[aliasReloadKey] ??= new WeakMap();

function validatePowerShellTimeout(timeout: number | undefined) {
  if (timeout === undefined) return;
  // The stock shell backend validates its Node timer before spawning; custom operations bypass it.
  const maxTimeoutMs = 2_147_483_647;
  if (!Number.isFinite(timeout) || timeout <= 0) throw new Error("Invalid timeout: must be a finite number of seconds");
  if (timeout * 1000 > maxTimeoutMs) throw new Error(`Invalid timeout: maximum is ${maxTimeoutMs / 1000} seconds`);
}

function sandboxLayerActive(tool: string, state: SessionState): boolean {
  return state.enforcement.filesystem || (isShellTool(tool) && state.enforcement.network);
}

type GrantSubject = string | null;
const unavailableParent = "Live parent permission state is unavailable.";
const pendingCanonical = "Canonical sandbox-capable tool calls are still pending or their completion is unknown. Retry after those calls finish or Pi confirms cancellation.";
const transitionCanonical = "Canonical admission is closed for a session transition. If it did not complete, run /reload before retrying the original tool.";
type CanonicalAuthority = { leases: Set<string>; version?: string; retired: Set<string> };
type CanonicalCalls = Map<string, { pending: number; releases: (() => void | Promise<void>)[] }>;
const authorityKey = Symbol.for(`${selfPath}:canonical-authorities`);
type CanonicalProcess = {
  address?: string;
  versions: Map<string, CanonicalAuthority>;
  remote: Map<string, { version: string; authority: CanonicalAuthority }>;
  authorities: Map<string, CanonicalAuthority>;
  calls: Map<string, CanonicalCalls>;
};
const processState = globalThis as typeof globalThis & { [authorityKey]?: CanonicalProcess };
const canonicalProcess: CanonicalProcess = processState[authorityKey] ??= {
  versions: new Map(), remote: new Map(), authorities: new Map(), calls: new Map(),
};
const newCanonicalAuthority = (): CanonicalAuthority => ({ leases: new Set(), retired: new Set() });

function canonicalVersion(authority: CanonicalAuthority, version?: string) {
  if (authority.version === version) return;
  if (authority.version) canonicalProcess.versions.delete(authority.version);
  authority.retired.clear();
  authority.version = version;
  if (version) canonicalProcess.versions.set(version, authority);
}

function handleCanonicalLease({ type, token, version }: CanonicalLeaseRequest): boolean {
  const existing = canonicalProcess.remote.get(token);
  const current = canonicalProcess.versions.get(version);
  if (existing && existing.version !== version) return false;
  if (type === "canonical-release") {
    // Retire even an unseen token so a delayed acquire cannot recreate it.
    current?.retired.add(token);
    existing?.authority.leases.delete(token);
    canonicalProcess.remote.delete(token);
    return true;
  }
  if (existing) return true;
  if (!current || current.retired.has(token)) return false;
  current.leases.add(token);
  canonicalProcess.remote.set(token, { version, authority: current });
  return true;
}

function canonicalEndpoint(): string {
  if (canonicalProcess.address) return canonicalProcess.address;
  const endpoint = randomUUID();
  // This unreferenced in-process relay outlives root reloads and forwarding relays.
  const stop = serveApprovals([endpoint], 0, async () => undefined, undefined, handleCanonicalLease);
  process.once("exit", stop);
  return canonicalProcess.address = endpoint;
}

async function releaseRemoteCanonical(endpoint: string, token: string, version: string) {
  const request = { type: "canonical-release" as const, token, version };
  if (await requestCanonicalLease(endpoint, request) === true) return;
  // Keep confirmed completions retryable, even after the originating runner is gone.
  setTimeout(() => { void releaseRemoteCanonical(endpoint, token, version); }, 1000).unref();
}

const sessionChoice = "Allow in this session";
const missingPathDescription = "No valid path is available; approve this call once.";
const missingExecutionDescription = "No valid command or source code is available; approve this call once.";
const toolSessionDescription = "Approve all calls to this tool for this session, regardless of arguments.";
const denyWithReason = "Deny with Reason";

type PromptChoiceAction =
  | { kind: "allow"; readWrite?: true }
  | { kind: "session"; mode: "exact" | "children" | "subtree" | "tool"; readWrite?: true }
  | { kind: "deny" }
  | { kind: "denyWithReason" };

type PromptHotkey = "a" | "w" | "s" | "e" | "f" | "c" | "t" | "b" | "l" | "d" | "r";

type PromptChoice = {
  key: PromptHotkey;
  label: string;
  description: string;
  action: PromptChoiceAction;
};

function stripTrailingSep(path: string): string {
  let result = path;
  while (result.length > 1 && (result.endsWith("/") || result.endsWith(sep))) result = result.slice(0, -1);
  return result;
}

function formatDirGlob(dir: string, suffix: "*" | "**"): string {
  const clean = stripTrailingSep(dir);
  return clean === "/" ? `/${suffix}` : `${clean}/${suffix}`;
}

function isDirLikePath(path: string, resolved: string): boolean {
  return path.endsWith("/") || path.endsWith(sep) || statSync(resolved, { throwIfNoEntry: false })?.isDirectory() === true;
}

function toolBaseDir(path: string, cwd: string): { display: string; resolved: string } | undefined {
  const resolved = nativeAbsolutePath(cwd, path);
  if (isDirLikePath(path, resolved)) {
    return { display: stripTrailingSep(path), resolved };
  }
  const dir = dirname(path);
  return dir !== path ? { display: dir, resolved: dirname(resolved) } : undefined;
}

function filesystemBaseDir(target: string): string | undefined {
  if (isDirLikePath(target, target)) return stripTrailingSep(target);
  const dir = dirname(target);
  return dir !== target ? dir : undefined;
}

function computeFilesystemCapabilities(
  cwd: string,
  target: string,
  targetPaths: string[],
  rules: SandboxPolicy,
  isFff: boolean,
): FilesystemPromptCapabilities {
  const writeTarget = !isFff && rules.path(targetPaths, true, "write") !== "deny";
  const baseDir = filesystemBaseDir(target);
  if (!baseDir) return { writeTarget, dirRead: false, dirWrite: false };
  const dirPaths = filesystemPaths(cwd, baseDir);
  const dirRead = rules.path(dirPaths, true, "read") !== "deny";
  const dirWrite = !isFff && rules.path(dirPaths, true, "write") !== "deny";
  return { writeTarget, dirRead, dirWrite };
}

function genericPromptChoices(sessionDescription: string): PromptChoice[] {
  return [
    { key: "a", label: "Allow", description: "Approve this call once.", action: { kind: "allow" } },
    { key: "s", label: sessionChoice, description: sessionDescription, action: { kind: "session", mode: "exact" } },
    { key: "d", label: "Deny", description: "Block this call.", action: { kind: "deny" } },
    { key: "r", label: denyWithReason, description: "Block this call with a reason.", action: { kind: "denyWithReason" } },
  ];
}

function supportsParameterMatching(toolName: string): boolean {
  return supportsPathRules(toolName) || toolName === "bash" || toolName === "powershell" || toolName === "codemode";
}

function toolSessionLabel(toolName: string): string {
  return `Allow \`${singleLine(toolName)}\` in this session`;
}

function toolPromptChoices(
  toolName: string,
  cwd: string,
  path: string | undefined,
  sessionDescription: string,
  key?: ToolGrant,
): PromptChoice[] {
  if (!key) return genericPromptChoices(sessionDescription);
  const displayTool = singleLine(toolName);
  if (!supportsParameterMatching(toolName)) {
    return [
      { key: "a", label: "Allow", description: "Approve this call once.", action: { kind: "allow" } },
      { key: "s", label: toolSessionLabel(toolName), description: sessionDescription, action: { kind: "session", mode: "exact" } },
      { key: "d", label: "Deny", description: "Block this call.", action: { kind: "deny" } },
      { key: "r", label: denyWithReason, description: "Block this call with a reason.", action: { kind: "denyWithReason" } },
    ];
  }
  const choices: PromptChoice[] = [
    { key: "a", label: "Allow", description: "Approve this call once.", action: { kind: "allow" } },
  ];
  if (path !== undefined) {
    const displayPath = singleLine(path);
    choices.push(
      { key: "s", label: `Allow \`${displayTool}\` in \`${displayPath}\` in this session`, description: sessionDescription,
        action: { kind: "session", mode: "exact" } },
    );
    const baseDir = toolBaseDir(path, cwd);
    if (baseDir) {
      const dir = singleLine(baseDir.display);
      choices.push(
        { key: "f", label: `Allow \`${displayTool}\` in \`${formatDirGlob(dir, "*")}\` in this session`,
          description: "Approve this tool for direct children in this directory for this session.",
          action: { kind: "session", mode: "children" } },
        { key: "t", label: `Allow \`${displayTool}\` in \`${formatDirGlob(dir, "**")}\` in this session`,
          description: "Approve this tool for this directory and its subtree for this session.",
          action: { kind: "session", mode: "subtree" } },
      );
    }
  } else {
    choices.push(
      { key: "s", label: sessionChoice, description: sessionDescription, action: { kind: "session", mode: "exact" } },
    );
  }
  choices.push(
    { key: "l", label: toolSessionLabel(toolName), description: toolSessionDescription, action: { kind: "session", mode: "tool" } },
    { key: "d", label: "Deny", description: "Block this call.", action: { kind: "deny" } },
    { key: "r", label: denyWithReason, description: "Block this call with a reason.", action: { kind: "denyWithReason" } },
  );
  return choices;
}

function sandboxFilesystemPromptChoices(
  kind: "read" | "write",
  target: string,
  scope: FilesystemApprovalScope,
  capabilities: FilesystemPromptCapabilities,
): PromptChoice[] {
  const displayPath = singleLine(target);
  const baseDir = scope.fffAccess === "index" ? undefined : filesystemBaseDir(target);
  const dir = baseDir === undefined ? undefined : singleLine(baseDir);
  const choices: PromptChoice[] = [];
  if (kind === "write") {
    if (capabilities.writeTarget) {
      choices.push(
        { key: "w", label: `Allow read and write in \`${displayPath}\``, description: "Approve read and write access to this path once.",
          action: { kind: "allow", readWrite: true } },
        { key: "e", label: `Allow read and write in \`${displayPath}\` in this session`,
          description: "Approve read and write access to this path in this session.",
          action: { kind: "session", mode: "exact", readWrite: true } },
      );
    }
    if (dir !== undefined && capabilities.dirWrite) {
      choices.push(
        { key: "c", label: `Allow read and write in \`${formatDirGlob(dir, "*")}\` in this session`,
          description: "Approve read and write access to direct file children in this directory in this session.",
          action: { kind: "session", mode: "children", readWrite: true } },
        { key: "b", label: `Allow read and write in \`${formatDirGlob(dir, "**")}\` in this session`,
          description: "Approve read and write access to this directory and its subtree in this session.",
          action: { kind: "session", mode: "subtree", readWrite: true } },
      );
    }
  } else {
    choices.push(
      { key: "a", label: `Allow read from \`${displayPath}\``, description: "Approve read access to this path once.",
        action: { kind: "allow" } },
      { key: "s", label: `Allow read from \`${displayPath}\` in this session`, description: "Approve read access to this path in this session.",
        action: { kind: "session", mode: "exact" } },
    );
    if (dir !== undefined && capabilities.dirRead) {
      choices.push(
        { key: "f", label: `Allow read from \`${formatDirGlob(dir, "*")}\` in this session`,
          description: "Approve read access to direct file children in this directory in this session.",
          action: { kind: "session", mode: "children" } },
        { key: "t", label: `Allow read from \`${formatDirGlob(dir, "**")}\` in this session`,
          description: "Approve read access to this directory and its subtree in this session.",
          action: { kind: "session", mode: "subtree" } },
      );
    }
  }
  choices.push(
    { key: "d", label: "Deny", description: "Block this access.", action: { kind: "deny" } },
    { key: "r", label: denyWithReason, description: "Block this access with a reason.", action: { kind: "denyWithReason" } },
  );
  return choices;
}

// Make terminal controls visible without interpreting them as part of the UI.
function displayText(text: string): string {
  return text.replace(/\p{Cc}/gu, (char) => {
    if (char === "\n" || char === "\t") return char;
    return `\\u${char.charCodeAt(0).toString(16).padStart(4, "0")}`;
  });
}

function singleLine(text: string, lineBreak = " ↵ "): string {
  return displayText(text.replaceAll("\r\n", "\n")).replaceAll("\n", lineBreak);
}

function formatFields(input: Record<string, unknown>, formatKey: (key: string) => string, inline: boolean): string {
  const valueText = (value: unknown): string => {
    if (typeof value === "string") return inline ? singleLine(value, " ") : displayText(value);
    if (Array.isArray(value)) return `[${value.map(valueText).join(", ")}]`;
    if (isRecord(value)) return `{${fields(value, true)}}`;
    return String(value);
  };
  const fields = (record: Record<string, unknown>, compact: boolean) => {
    const entries = Object.entries(record);
    if (compact) {
      return entries.map(([key, value]) =>
        `${formatKey(inline ? singleLine(key, " ") : singleLine(key))}: ${valueText(value)}`
      ).join(", ");
    }
    const rows = entries.map(([key, value]) => {
      // Text expands tabs to three spaces when rendering.
      const label = singleLine(key).replaceAll("\t", "   ");
      return { label, width: visibleWidth(label), value };
    });
    const widest = rows.reduce((max, row) => Math.max(max, row.width), 0);
    const continuation = `\n${" ".repeat(widest + 2)}`;
    return rows.map(({ label, width, value }) =>
      `${formatKey(label)}:${" ".repeat(widest - width + 1)}${valueText(value).replaceAll("\n", continuation)}`
    ).join("\n");
  };
  const text = fields(input, inline);
  return inline ? `{${text}}` : text;
}

type FilePreviewSource = { renderer?: ToolRenderers; outputPad?: number; hide: () => () => void };
type PermissionCall = Pick<ToolCallEvent, "toolName" | "toolCallId"> & { input: Record<string, unknown>; previewInput?: Record<string, unknown> };
type ReviewNote = { reviewer?: string; reason?: string };
type ForwardedPrompt = { cwd: string; signal: AbortSignal; timeout?: number; reviewNote?: ReviewNote };

function formatReviewNote(note?: ReviewNote): string | undefined {
  const reason = note?.reason?.trim();
  if (!reason) return undefined;
  return note?.reviewer ? `Review note (${note.reviewer}): ${reason}` : `Review note: ${reason}`;
}

const collapsedPreviewLines = 5;

function padToWidth(text: string, width: number): string {
  if (width <= 0) return "";
  const truncated = truncateToWidth(text, width, "...");
  const pad = Math.max(0, width - visibleWidth(truncated));
  return pad > 0 ? `${truncated}${" ".repeat(pad)}` : truncated;
}

function cropPreviewLines(
  lines: readonly string[],
  maxLines: number,
  scrollOffset: number,
  makeTopEllipsis: (hiddenAbove: number) => string,
  makeBottomEllipsis: (hiddenBelow: number, atTop: boolean) => string,
): { lines: string[]; scrollOffset: number; maxScroll: number; pageSize: number; cropped: boolean } {
  if (!Number.isFinite(maxLines) || lines.length <= maxLines) {
    return { lines: [...lines], scrollOffset: 0, maxScroll: 0, pageSize: lines.length, cropped: false };
  }
  if (maxLines <= 0) {
    return { lines: [], scrollOffset: 0, maxScroll: 0, pageSize: 0, cropped: lines.length > 0 };
  }
  if (maxLines === 1) {
    return { lines: [makeBottomEllipsis(lines.length, true)], scrollOffset: 0, maxScroll: 0, pageSize: 1, cropped: true };
  }
  const maxScroll = Math.max(0, lines.length - (maxLines - 1));
  const offset = Math.max(0, Math.min(scrollOffset, maxScroll));
  if (offset === 0) {
    const visibleCount = maxLines - 1;
    const hiddenBelow = lines.length - visibleCount;
    return {
      lines: [...lines.slice(0, visibleCount), makeBottomEllipsis(hiddenBelow, true)],
      scrollOffset: 0,
      maxScroll,
      pageSize: visibleCount,
      cropped: true,
    };
  }
  if (offset >= maxScroll) {
    const visibleCount = maxLines - 1;
    return {
      lines: [makeTopEllipsis(maxScroll), ...lines.slice(maxScroll, maxScroll + visibleCount)],
      scrollOffset: maxScroll,
      maxScroll,
      pageSize: visibleCount,
      cropped: true,
    };
  }
  if (maxLines >= 3) {
    const visibleCount = maxLines - 2;
    const hiddenBelow = lines.length - (offset + visibleCount);
    return {
      lines: [
        makeTopEllipsis(offset),
        ...lines.slice(offset, offset + visibleCount),
        makeBottomEllipsis(hiddenBelow, false),
      ],
      scrollOffset: offset,
      maxScroll,
      pageSize: visibleCount,
      cropped: true,
    };
  }
  return {
    lines: [makeTopEllipsis(offset), lines[offset]!],
    scrollOffset: offset,
    maxScroll,
    pageSize: 1,
    cropped: true,
  };
}

function selectTuiPermission(ctx: ExtensionContext, event: PermissionCall, sessionDescription: string,
  promptChoices: readonly PromptChoice[], source: FilePreviewSource | undefined, cwd: string, signal?: AbortSignal, reviewNote?: ReviewNote) {
  const { toolName, input } = event;
  const title = `Allow \`${singleLine(toolName)}\`?`;
  const isFileCall = toolName === "edit" || toolName === "write";
  const command = (toolName === "bash" || toolName === "powershell") && typeof input.command === "string"
    ? displayText(input.command) : undefined;
  const noteText = formatReviewNote(reviewNote);
  const scopeParts = [
    sessionDescription === missingPathDescription || sessionDescription === missingExecutionDescription ||
      sessionDescription === toolSessionDescription ? sessionDescription : undefined,
    noteText,
  ].filter((part): part is string => Boolean(part));
  const scope = scopeParts.length ? `\n${scopeParts.join("\n")}` : "";
  return ctx.ui.custom<string | undefined>((tui, theme, kb, done) => {
    let selected = 0;
    let bodyCollapsed = false;
    let fileCollapsed = false;
    let scrollOffset = 0;
    let maxScroll = 0;
    let lastPageSize = 0;
    let lastWidth = 0;
    let lastRawPreviewCount = 0;
    let lastPreviewCropped = false;
    let previewStartRow = 0;
    let previewEndRow = 0;
    const bold = (text: string) => theme.bold(text);
    let question = theme.fg("accent", bold(title));
    const compactRead = toolName === "read" && Object.keys(input).every((key) =>
      key === "path" || key === "offset" || key === "limit");
    const readPath = compactRead && typeof input.path === "string" ? input.path : undefined;
    if (toolName === "read" && readPath !== undefined) {
      question += ` \`${singleLine(readPath)}\`${formatReadLineRange(typeof input.offset === "number" ? input.offset : undefined, typeof input.limit === "number" ? input.limit : undefined)}`;
    }
    if (event.previewInput && typeof input.path === "string") question += ` \`${singleLine(input.path)}\``;
    const heading = new Text(`${question}${scope}`, 1, 0);
    const hasBody = command !== undefined || (!isFileCall && readPath === undefined && Object.keys(input).length > 0);
    let previewText: string;
    if (command !== undefined) previewText = command;
    else if (!hasBody) previewText = "";
    else previewText = formatFields(input, bold, false);
    const body = new Text(previewText, 1, 0);
    function createFilePreview(renderer?: ToolRenderers) {
      const resolved = renderer ?? (toolName === "write"
        ? createWriteToolDefinition(cwd) : createEditToolDefinition(cwd));
      const component = new ToolExecutionComponent(toolName, event.toolCallId, event.previewInput ?? input,
        { outputPad: source?.outputPad }, resolved, tui, cwd);
      component.setArgsComplete();
      component.setExpanded(ctx.ui.getToolsExpanded());
      return component;
    }
    let native = isFileCall ? createFilePreview(source?.renderer) : undefined;
    let usingFallback = !source?.renderer;
    // Acquire the transcript slot even if its renderer has not run yet.
    const restoreTranscript = native && source?.hide();
    function renderNativeRaw(width: number): readonly string[] {
      if (!native) return [];
      const lines = native.render(width);
      if (usingFallback || lines.some((line) => stripVTControlCharacters(line).trim() !== "")) return lines;
      usingFallback = true;
      native = createFilePreview();
      return native.render(width);
    }
    function aboveText(hidden: number): string {
      const noun = hidden === 1 ? "line" : "lines";
      return `... (${hidden} ${noun} above)`;
    }
    function ellipsisText(hidden: number, collapsed: boolean, maxWidth: number, showScrollHint: boolean): string {
      const noun = hidden === 1 ? "line" : "lines";
      if (collapsed) {
        return tui.mode === "fullscreen"
          ? `... (${hidden} more ${noun}, click to expand)`
          : `... (${hidden} more ${noun})`;
      }
      const base = `... (${hidden} more ${noun})`;
      if (showScrollHint) {
        const withHint = `${base} · PgUp/PgDn`;
        if (visibleWidth(withHint) + 1 <= maxWidth) return withHint;
      }
      return base;
    }
    function renderBody(width: number, maxPreviewLines: number): readonly string[] {
      if (native) {
        const raw = renderNativeRaw(width);
        lastRawPreviewCount = raw.length;
        const limit = fileCollapsed ? Math.min(maxPreviewLines, collapsedPreviewLines) : maxPreviewLines;
        const cropped = cropPreviewLines(
          raw,
          limit,
          scrollOffset,
          (hidden) => truncateToWidth(theme.fg("muted", ` ${aboveText(hidden)}`), width, "..."),
          (hidden, atTop) => truncateToWidth(theme.fg("muted", ` ${ellipsisText(hidden, fileCollapsed, width, atTop)}`), width, "..."),
        );
        scrollOffset = cropped.scrollOffset;
        maxScroll = cropped.maxScroll;
        lastPageSize = cropped.pageSize;
        lastPreviewCropped = cropped.cropped;
        return cropped.lines;
      }
      if (!hasBody) {
        lastRawPreviewCount = 0;
        scrollOffset = 0;
        maxScroll = 0;
        lastPageSize = 0;
        lastPreviewCropped = false;
        return [];
      }
      if (maxPreviewLines <= 0) {
        lastRawPreviewCount = body.render(width >= 4 ? width - 2 : width).length;
        scrollOffset = 0;
        maxScroll = 0;
        lastPageSize = 0;
        lastPreviewCropped = lastRawPreviewCount > 0;
        return [];
      }
      const boxed = width >= 4 && maxPreviewLines >= 3;
      const contentWidth = boxed ? width - 2 : width;
      const raw = body.render(contentWidth);
      lastRawPreviewCount = raw.length;
      const screenLimit = boxed ? maxPreviewLines - 2 : maxPreviewLines;
      const limit = bodyCollapsed ? Math.min(screenLimit, collapsedPreviewLines) : screenLimit;
      const cropped = cropPreviewLines(
        raw,
        limit,
        scrollOffset,
        (hidden) => {
          const styled = theme.fg("muted", ` ${aboveText(hidden)}`);
          return boxed ? padToWidth(styled, contentWidth) : truncateToWidth(styled, contentWidth, "...");
        },
        (hidden, atTop) => {
          const styled = theme.fg("muted", ` ${ellipsisText(hidden, bodyCollapsed, contentWidth, atTop)}`);
          return boxed ? padToWidth(styled, contentWidth) : truncateToWidth(styled, contentWidth, "...");
        },
      );
      scrollOffset = cropped.scrollOffset;
      maxScroll = cropped.maxScroll;
      lastPageSize = cropped.pageSize;
      lastPreviewCropped = cropped.cropped;
      if (!boxed) return cropped.lines;
      const edge = (text: string) => theme.fg("muted", text);
      const rail = edge("│");
      const horizontal = "─".repeat(width - 2);
      return [
        edge(`╭${horizontal}╮`),
        ...cropped.lines.map((line) => `${rail}${padToWidth(line, contentWidth)}${rail}`),
        edge(`╰${horizontal}╯`),
      ];
    }
    function scrollTo(next: number): boolean {
      if (maxScroll <= 0) return false;
      const clamped = Math.max(0, Math.min(maxScroll, next));
      if (clamped === scrollOffset) return false;
      scrollOffset = clamped;
      tui.requestRender();
      return true;
    }
    function handleScrollKey(data: string): boolean {
      if (maxScroll <= 0) return false;
      if (matchesKey(data, "pageDown")) { scrollTo(scrollOffset + Math.max(1, lastPageSize - 1)); return true; }
      if (matchesKey(data, "pageUp")) { scrollTo(scrollOffset - Math.max(1, lastPageSize - 1)); return true; }
      if (matchesKey(data, "ctrl+d")) { scrollTo(scrollOffset + Math.max(1, Math.floor(lastPageSize / 2))); return true; }
      if (matchesKey(data, "ctrl+u")) { scrollTo(scrollOffset - Math.max(1, Math.floor(lastPageSize / 2))); return true; }
      if (matchesKey(data, "shift+down")) { scrollTo(scrollOffset + 1); return true; }
      if (matchesKey(data, "shift+up")) { scrollTo(scrollOffset - 1); return true; }
      if (matchesKey(data, "home")) { scrollTo(0); return true; }
      if (matchesKey(data, "end")) { scrollTo(maxScroll); return true; }
      return false;
    }
    function togglePreviewExpanded(): boolean {
      scrollOffset = 0;
      if (native) {
        const before = lastWidth > 0 ? renderNativeRaw(lastWidth).length : lastRawPreviewCount;
        const expanded = !ctx.ui.getToolsExpanded();
        ctx.ui.setToolsExpanded(expanded);
        native.setExpanded(expanded);
        const after = lastWidth > 0 ? renderNativeRaw(lastWidth).length : before;
        if (after === before && (before > collapsedPreviewLines || fileCollapsed)) {
          fileCollapsed = !fileCollapsed;
        } else {
          fileCollapsed = false;
        }
        tui.requestRender();
        return true;
      }
      if (!hasBody) return false;
      if (lastRawPreviewCount > collapsedPreviewLines || lastPreviewCropped || bodyCollapsed) {
        bodyCollapsed = !bodyCollapsed;
        tui.requestRender();
        return true;
      }
      return false;
    }
    const choices = new Text("", 1, 0);
    function refresh() {
      const lines = promptChoices.map(({ key, label }, index) =>
        theme.fg(index === selected ? "accent" : "text", `${index === selected ? "→" : " "} [${key}] ${label}`)
      );
      choices.setText(lines.join("\n"));
      tui.requestRender();
    }
    let closed = false;
    function dispose() {
      if (closed) return;
      closed = true;
      signal?.removeEventListener("abort", onAbort);
      restoreTranscript?.();
    }
    function finish(choice?: string) {
      if (closed) return;
      // Pi may not have mounted the component yet, so done() alone may not dispose it.
      dispose();
      done(signal?.aborted ? undefined : choice);
    }
    function onAbort() { finish(); }
    refresh();
    signal?.addEventListener("abort", onAbort, { once: true });
    if (signal?.aborted) onAbort();
    return {
      render(width: number) {
        lastWidth = width;
        const rawPrompt = heading.render(width);
        const options = choices.render(width);
        const terminalRows = tui.terminal?.rows;
        const reservedChrome = tui.mode === "fullscreen" ? 7 : 5;
        const hasFiniteRows = typeof terminalRows === "number" && Number.isFinite(terminalRows) && terminalRows > 0;
        const maxTotalLines = hasFiniteRows
          ? Math.max(1, Math.floor(terminalRows) - reservedChrome)
          : Infinity;
        const maxPromptLines = Number.isFinite(maxTotalLines)
          ? Math.max(1, maxTotalLines - options.length)
          : rawPrompt.length;
        let prompt: readonly string[] = rawPrompt;
        if (rawPrompt.length > maxPromptLines) {
          const kept = rawPrompt.slice(0, maxPromptLines);
          const lastIdx = kept.length - 1;
          const lastLine = (kept[lastIdx] ?? "").replace(/\s+$/, "");
          kept[lastIdx] = width <= 3
            ? truncateToWidth("...", width, "")
            : `${truncateToWidth(lastLine, Math.max(0, width - 3), "")}...`;
          prompt = kept;
        }
        const maxBoundedPreviewLines = hasFiniteRows
          ? Math.min(16, Math.max(6, Math.floor(terminalRows * 0.45)))
          : 16;
        const fixedLines = isFileCall
          ? prompt.length + options.length + 2
          : prompt.length + options.length;
        const maxPreviewLines = Number.isFinite(maxTotalLines)
          ? Math.min(maxBoundedPreviewLines, Math.max(0, maxTotalLines - fixedLines))
          : maxBoundedPreviewLines;
        const preview = renderBody(width, maxPreviewLines);
        if (preview.length === 0) {
          previewStartRow = 0;
          previewEndRow = 0;
          return prompt.length + options.length + 1 <= maxTotalLines
            ? [...prompt, "", ...options]
            : [...prompt, ...options];
        }
        if (isFileCall) {
          previewStartRow = 0;
          previewEndRow = preview.length;
          return [...preview, "", ...prompt, "", ...options];
        }
        previewStartRow = prompt.length;
        previewEndRow = prompt.length + preview.length;
        return [...prompt, ...preview, ...options];
      },
      invalidate: () => { heading.invalidate(); body.invalidate(); native?.invalidate(); choices.invalidate(); },
      dispose,
      handleMouse(event: TuiMouseEvent): TuiMouseEventResult | undefined {
        if (closed || signal?.aborted) return undefined;
        if (previewEndRow <= previewStartRow || event.y < previewStartRow || event.y >= previewEndRow) {
          return undefined;
        }
        if (event.type === "click" && event.button === "left") {
          return togglePreviewExpanded() ? { handled: true, render: true } : undefined;
        }
        if (event.type === "wheel" && maxScroll > 0) {
          return { handled: true, render: scrollTo(scrollOffset + (event.wheelDelta ?? 0)) };
        }
        return undefined;
      },
      handleInput(data) {
        if (closed || signal?.aborted) return;
        if (kb.matches(data, "app.tools.expand")) {
          togglePreviewExpanded();
        } else if (kb.matches(data, "tui.select.cancel")) {
          finish();
        } else if (kb.matches(data, "tui.select.confirm") || data === "\n") {
          if (!isKeyRepeat(data)) finish(promptChoices[selected]?.label);
        } else if (kb.matches(data, "tui.select.up") || matchesKey(data, "k")) {
          selected = Math.max(0, selected - 1);
          refresh();
        } else if (kb.matches(data, "tui.select.down") || matchesKey(data, "j")) {
          selected = Math.min(promptChoices.length - 1, selected + 1);
          refresh();
        } else if (handleScrollKey(data)) {
          return;
        } else {
          const choice = promptChoices.find(({ key }) => matchesKey(data, key));
          if (choice && !isKeyRepeat(data)) finish(choice.label);
        }
      },
    };
  }, { blocked: { kind: "permission", message: title } });
}

async function raceAbort<T>(promise: Promise<T>, signal?: AbortSignal): Promise<T | undefined> {
  if (!signal) return promise;
  if (signal.aborted) {
    promise.catch(() => {});
    return undefined;
  }
  return new Promise<T | undefined>((resolve, reject) => {
    const onAbort = () => {
      promise.catch(() => {});
      resolve(undefined);
    };
    signal.addEventListener("abort", onAbort, { once: true });
    promise.then(
      (value) => { signal.removeEventListener("abort", onAbort); resolve(value); },
      (error) => { signal.removeEventListener("abort", onAbort); reject(error); },
    );
  });
}

async function promptProjectPolicyLoosening(
  ctx: ExtensionContext,
  isPi2Rpc: boolean,
  inspection: Extract<ProjectPolicyLooseningInspection, { status: "prompt_required" }>,
  signal?: AbortSignal,
  timeout?: number,
): Promise<boolean> {
  if (signal?.aborted) return false;
  const changePrefix = inspection.changeKind === "initial"
    ? `Project configuration (${inspection.projectConfigPath}) loosens global permission policies.`
    : inspection.changeKind === "global_changed"
      ? `Global configuration changed and project configuration (${inspection.projectConfigPath}) loosens global permission policies.`
      : inspection.changeKind === "project_changed"
        ? `Project configuration (${inspection.projectConfigPath}) changed and loosens global permission policies.`
        : `Global and project configurations changed and project configuration (${inspection.projectConfigPath}) loosens global permission policies.`;
  const uiOptions = signal || timeout ? { signal, timeout } : undefined;
  if (isPi2Rpc) {
    const maxPi2QuestionWidth = 960;
    const reasonSummary = inspection.reasons.length
      ? `${inspection.reasons.slice(0, 3).map((r) => singleLine(r, " ")).join("; ")}${inspection.reasons.length > 3 ? `; and ${inspection.reasons.length - 3} more` : ""}`
      : "";
    const rawQuestion = `${changePrefix}${reasonSummary ? ` (${reasonSummary})` : ""} Allow this project configuration to loosen global policies?`;
    const question = stripVTControlCharacters(truncateToWidth(singleLine(rawQuestion, " "), maxPi2QuestionWidth, "..."));
    const id = "project_policy_loosening";
    const options = [
      { label: "Allow", description: "Allow this project configuration to loosen global policies for the current configuration hashes" },
      { label: "Deny", description: "Enforce global policies without loosening" },
    ];
    const raw = await raceAbort(ctx.ui.select("__pi_ask__", [JSON.stringify({
      v: 1,
      questions: [{
        id,
        header: "Project Policy",
        question,
        options,
      }],
    })], uiOptions), signal);
    if (typeof raw !== "string") return false;
    let response: unknown;
    try {
      response = JSON.parse(raw);
    } catch {
      return false;
    }
    if (!isRecord(response) || response.v !== 1 || "error" in response || response.cancelled !== false ||
      !Array.isArray(response.answers) || response.answers.length !== 1) return false;
    const [answer] = response.answers as unknown[];
    if (!isRecord(answer) || answer.id !== id || answer.answered !== true ||
      !Array.isArray(answer.selected) || !Array.isArray(answer.labels)) return false;
    if (answer.custom !== undefined && answer.custom !== null) return false;
    if (answer.selected.length !== 1 || answer.labels.length !== 1) return false;
    return answer.selected[0] === 1 && answer.labels[0] === "Allow";
  }
  const details = inspection.reasons.length
    ? `\n\nDetected loosening:\n${inspection.reasons.slice(0, 5).map((r) => `- ${singleLine(r, " ")}`).join("\n")}${inspection.reasons.length > 5 ? `\n- ...and ${inspection.reasons.length - 5} more` : ""}`
    : "";
  const prompt = `${changePrefix}${details}\n\nAllow this project configuration to loosen global policies?`;
  const choice = await raceAbort(ctx.ui.select(prompt, ["Allow", "Deny"], uiOptions), signal);
  return choice === "Allow";
}

async function selectPermission(ctx: ExtensionContext, event: PermissionCall,
  isPi2Rpc: boolean, sessionDescription: string, promptChoices: readonly PromptChoice[],
  source?: FilePreviewSource, forwarded?: ForwardedPrompt): Promise<PromptChoice | { denialReason: string } | undefined> {
  const { toolName, input } = event;
  if (forwarded?.signal.aborted) return;
  if (forwarded && forwarded.cwd !== ctx.cwd) {
    const cwd = forwarded.cwd.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, (char) =>
      `\\u{${char.codePointAt(0)!.toString(16)}}`);
    ctx.ui.notify(`Subagent working directory: ${cwd}`, "info");
  }
  const matchChoice = (label: string | undefined) => label === undefined ? undefined
    : promptChoices.find((choice) => choice.label === label);
  if (ctx.mode === "tui") {
    return matchChoice(await selectTuiPermission(ctx, event, sessionDescription, promptChoices, source, forwarded?.cwd ?? ctx.cwd, forwarded?.signal, forwarded?.reviewNote));
  }
  const noteText = formatReviewNote(forwarded?.reviewNote);
  const optionsForUI = forwarded && { signal: forwarded.signal, timeout: forwarded.timeout };
  if (isPi2Rpc) {
    const maxPi2DetailWidth = 800;
    const maxPi2NoteWidth = 400;
    const options = promptChoices.filter(({ action }) => action.kind !== "denyWithReason")
      .map(({ label, description }) => ({ label, description }));
    const id = "permission";
    const rawDetail = (toolName === "bash" || toolName === "powershell") && typeof input.command === "string"
      ? singleLine(input.command, " ")
      : formatFields(input, (key) => key, true);
    const detail = stripVTControlCharacters(truncateToWidth(rawDetail, maxPi2DetailWidth, "..."));
    const baseQuestion = `Allow \`${singleLine(toolName, " ")}\`? ${detail}`;
    const boundedNote = noteText ? stripVTControlCharacters(truncateToWidth(singleLine(noteText, " "), maxPi2NoteWidth, "...")) : undefined;
    const raw = await ctx.ui.select("__pi_ask__", [JSON.stringify({
      v: 1,
      questions: [{
        id,
        header: "Permission",
        // The float renders the question as one wrapped Neovim buffer line.
        question: boundedNote ? `${baseQuestion} (${boundedNote})` : baseQuestion,
        options,
      }],
    })], optionsForUI);
    if (typeof raw !== "string") return;
    const response: unknown = JSON.parse(raw);
    if (!isRecord(response) || response.v !== 1 || "error" in response || response.cancelled !== false ||
      !Array.isArray(response.answers) || response.answers.length !== 1) return;
    const [answer] = response.answers as unknown[];
    if (!isRecord(answer) || answer.id !== id || answer.answered !== true ||
      !Array.isArray(answer.selected) || !Array.isArray(answer.labels)) return;
    if (answer.custom !== undefined && answer.custom !== null) {
      if (typeof answer.custom !== "string" || answer.selected.length !== 0 || answer.labels.length !== 0) return;
      const denialReason = answer.custom.trim();
      if (denialReason) return { denialReason };
      return;
    }
    if (answer.selected.length !== 1 || answer.labels.length !== 1) return;
    const [index] = answer.selected as unknown[];
    if (typeof index !== "number" || !Number.isInteger(index) ||
      index < 1 || index > options.length) return;
    const label = options[index - 1]?.label;
    return answer.labels[0] === label ? matchChoice(label) : undefined;
  }

  const sessionOption = promptChoices[1];
  const isGeneric = promptChoices.length === 4 && promptChoices[0].label === "Allow" &&
    sessionOption?.action.kind === "session" && sessionOption.action.mode === "exact" &&
    (sessionOption.label === sessionChoice || sessionOption.label === toolSessionLabel(toolName));
  const promptSessionLabel = isGeneric ? sessionOption.label : sessionChoice;
  const prompt = `Allow \`${singleLine(toolName)}\`?${noteText ? `\n${noteText}` : ""}\n\n${JSON.stringify(input, null, 2)}\n\n${promptSessionLabel}: ${sessionDescription}`;
  const labels = isGeneric ? ["Allow", "Deny", sessionOption.label, denyWithReason] : promptChoices.map(({ label }) => label);
  return matchChoice(await ctx.ui.select(prompt, labels, optionsForUI));
}

type DiffTool = "edit" | "write";

function reviewPath(toolName: DiffTool, input: Record<string, unknown>): string | undefined {
  const { path, content, edits } = input;
  if (typeof path !== "string" || path.includes("\0")) return;
  if (toolName === "write") return typeof content === "string" ? path : undefined;
  if (Array.isArray(edits) && edits.length > 0 && [...edits].every((edit: unknown) =>
    isRecord(edit) && typeof edit.oldText === "string" && edit.oldText.length > 0 &&
    typeof edit.newText === "string"
  )) return path;
}

// undefined means malformed; an empty string means there were no notes.
function formatNotes(notes: unknown): string | undefined {
  if (notes === undefined) return "";
  if (!Array.isArray(notes)) return;

  const formatted: string[] = [];
  for (const entry of notes as unknown[]) {
    if (!isRecord(entry)) return;
    const { path, side, lineStart, lineEnd, lines, note } = entry;
    if (
      typeof path !== "string" || !path.trim() ||
      (side !== "current" && side !== "proposed") ||
      typeof lineStart !== "number" || !Number.isSafeInteger(lineStart) || lineStart < 1 ||
      typeof lineEnd !== "number" || !Number.isSafeInteger(lineEnd) || lineEnd < lineStart ||
      !Array.isArray(lines) || lines.length !== lineEnd - lineStart + 1 ||
      !lines.every((line: unknown) => typeof line === "string") ||
      typeof note !== "string" || !note.trim()
    ) return;
    const range = lineStart === lineEnd ? `${lineStart}` : `${lineStart}-${lineEnd}`;
    formatted.push(`- ${path} (${side}:${range}) ${JSON.stringify(lines)}\n  ${note}`);
  }
  return formatted.length > 0 ? `\n\nReview notes:\n${formatted.join("\n")}` : "";
}

function previewFileTool(toolName: string): "edit" | "write" | undefined {
  if (toolName === "edit" || toolName === "sandbox_edit") return "edit";
  if (toolName === "write" || toolName === "sandbox_write") return "write";
}

function showsPreviewBeforeApproval(toolName: string): boolean {
  return previewFileTool(toolName) !== undefined;
}

// Pause only the call body. Pi still owns the row, its shell, and result rendering.
function deferToolPreviews(pi: ExtensionAPI, finishNativeCall: (id: string) => void) {
  type Gate = { toolName: string; status: "pending" | "allowed" | "blocked"; invalidate?: () => void };
  type FileRow = { renderer?: ToolRenderers; outputPad?: number; invalidate?: () => void; hidden?: boolean };
  const fileRows = new Map<string, FileRow>();
  const resolvedFileRenderers = new Map<string, ToolRenderers>();
  const liveEdits = new Set<string>();
  const gates = new Map<string, Gate>();
  const empty = new Text("", 0, 0);
  let enabled = false;
  function track(toolName: string, toolCallId: string) {
    if (!enabled) return;
    if (showsPreviewBeforeApproval(toolName)) {
      if (!fileRows.has(toolCallId)) fileRows.set(toolCallId, {});
      return;
    }
    if (!gates.has(toolCallId)) gates.set(toolCallId, { toolName, status: "pending" });
  }
  function trackMessage({ message }: Pick<MessageUpdateEvent, "message">) {
    if (message.role !== "assistant") return;
    for (const part of message.content) {
      if (part.type === "toolCall") track(part.name, part.id);
    }
  }
  pi.on("message_start", trackMessage);
  pi.on("message_update", trackMessage);
  pi.on("tool_execution_start", (event) => {
    if (!event.parentToolCallId) track(event.toolName, event.toolCallId);
  });
  pi.on("tool_execution_end", ({ toolCallId }) => {
    finishNativeCall(toolCallId);
    fileRows.delete(toolCallId);
    const gate = gates.get(toolCallId);
    if (!gate) return;
    if (gate.status === "pending") gate.status = "blocked";
    gate.invalidate = undefined;
  });
  pi.registerToolRenderer?.((toolName, next) => {
    const renderer = next();
    if (!enabled || !renderer) return renderer;
    const downstream = renderer.renderCall;
    if (showsPreviewBeforeApproval(toolName)) {
      if (!downstream) return renderer;
      resolvedFileRenderers.set(toolName, renderer);
      return {
        ...renderer,
        renderCall(args, theme, context) {
          const row = fileRows.get(context.toolCallId);
          if (row) {
            row.renderer = renderer;
            row.outputPad = context.outputPad;
            row.invalidate = context.invalidate;
            if (row.hidden) return empty;
          }
          if (previewFileTool(toolName) === "edit" && !liveEdits.has(context.toolCallId)) {
            const path = isRecord(args) && typeof args.path === "string" ? ` ${singleLine(args.path)}` : "";
            return new Text(`${toolName}${path}`, 0, 0);
          }
          return downstream(args, theme, context.lastComponent === empty
            ? { ...context, lastComponent: undefined } : context);
        },
      };
    }
    let rowId: string | undefined;
    const renderCall: NonNullable<ToolRenderers["renderCall"]> = (args, theme, context) => {
      rowId = context.toolCallId;
      const gate = gates.get(rowId);
      if (gate && gate.status !== "allowed") {
        if (gate.status === "pending") gate.invalidate = context.invalidate;
        return empty;
      }
      if (!downstream) {
        // A resolver may copy the getter or Pi may reconstruct history while a
        // call is pending. In that case render a generic header rather than
        // repeatedly invalidating the row to get Pi's default header back.
        const title = theme.fg("toolTitle", theme.bold(toolName));
        const fields = isRecord(args) ? formatFields(args, (key) => key, !context.expanded) : "";
        return new Text(fields ? `${title}${context.expanded ? "\n" : " "}${fields}` : title, 0, 0);
      }
      return downstream(args, theme, context.lastComponent === empty
        ? { ...context, lastComponent: undefined } : context);
    };
    return {
      ...renderer,
      get renderCall() {
        if (downstream) return renderCall;
        const gated = rowId === undefined
          ? [...gates.values()].some((gate) => gate.toolName === toolName && gate.status === "pending")
          : gates.has(rowId) && gates.get(rowId)?.status !== "allowed";
        return gated ? renderCall : undefined;
      },
    };
  });
  return {
    reset(ctx: ExtensionContext) {
      enabled = ctx.mode === "tui";
      fileRows.clear();
      resolvedFileRenderers.clear();
      liveEdits.clear();
      gates.clear();
    },
    allowLiveEdit(event: ToolCallEvent) {
      if (enabled && previewFileTool(event.toolName) === "edit") liveEdits.add(event.toolCallId);
    },
    source(event: ToolCallEvent): FilePreviewSource | undefined {
      const canonical = previewFileTool(event.toolName);
      if (event.parentToolCallId || !canonical) return;
      track(event.toolName, event.toolCallId);
      const row = fileRows.get(event.toolCallId);
      if (!row) return;
      return {
        renderer: row.renderer ?? resolvedFileRenderers.get(event.toolName) ?? resolvedFileRenderers.get(canonical),
        outputPad: row.outputPad,
        hide() {
          row.hidden = true;
          row.invalidate?.();
          return () => {
            row.hidden = false;
            row.invalidate?.();
          };
        },
      };
    },
    trackMessage,
    async decide(event: ToolCallEvent, ctx: ExtensionContext, decide: () => Promise<ToolCallEventResult | undefined>) {
      const gate = event.parentToolCallId ? undefined : gates.get(event.toolCallId);
      const decision = await decide();
      if (gate && gates.get(event.toolCallId) === gate) {
        gate.status = decision?.block || ctx.signal?.aborted ? "blocked" : "allowed";
        const invalidate = gate.invalidate;
        gate.invalidate = undefined;
        try {
          if (gate.status === "allowed") invalidate?.();
        } catch {
          // A failed redraw must not change the authorization decision.
        }
      }
      return decision;
    },
  };
}

async function diagnoseRejectedEdit(ctx: ExtensionContext, toolCallId: string, path: string, snapshot: string,
  edits: { oldText: string; newText: string }[]): Promise<string | undefined> {
  const signal = ctx.signal;
  // pi2.nvim uses the same bare Reject for a failed preview and a user rejection.
  // Ask Pi's edit implementation for its original diagnostic, never letting it write.
  const writePrevented = new Error("Diagnostic edit reached the write step");
  const edit = createEditToolDefinition(ctx.cwd, { operations: {
    access: () => access(snapshot, constants.R_OK | constants.W_OK),
    readFile: () => readFile(snapshot),
    writeFile: async () => { throw writePrevented; },
  } });
  try {
    await edit.execute(toolCallId, { path, edits }, signal, undefined, {
      ...ctx,
      tools: [],
      executeTool: async () => { throw new Error("Diagnostic edits cannot call tools"); },
    });
  } catch (error) {
    if (error !== writePrevented && !signal?.aborted) {
      return error instanceof Error ? error.message : String(error);
    }
  }
}

function rejected(reason: string) {
  return { block: true, reason: `[rejected] ${reason}` };
}

const snapshotLimit = 1024 * 1024;

function snapshotFile(path: string): Buffer | undefined {
  let file;
  try { file = openSync(path, constants.O_RDONLY | constants.O_NONBLOCK | (constants.O_NOFOLLOW ?? 0)); }
  catch (error) { if ((error as NodeJS.ErrnoException).code === "ENOENT") return; throw error; }
  try {
    const stat = fstatSync(file);
    if (!stat.isFile() || stat.size > snapshotLimit) throw new Error("Not a reviewable file");
    const bytes = Buffer.alloc(stat.size + 1);
    let offset = 0;
    while (offset < bytes.length) {
      const bytesRead = readSync(file, bytes, offset, bytes.length - offset, offset);
      if (!bytesRead) break;
      offset += bytesRead;
    }
    const result = bytes.subarray(0, offset);
    if (offset !== stat.size || result.includes(0) || !Buffer.from(result.toString("utf8")).equals(result)) {
      throw new Error("Not stable UTF-8 text");
    }
    return result;
  } finally {
    closeSync(file);
  }
}

// Neovim applies accepted native reviews itself. Give it only a disposable
// snapshot: an editor response after child cancellation cannot change the target.
async function reviewForwardedDiff(ctx: ExtensionContext, request: ApprovalRequest, signal: AbortSignal, timeout?: number) {
  const tool = request.tool as DiffTool;
  const path = reviewPath(tool, request.input);
  if (!path) return;
  const target = nativeAbsolutePath(request.cwd, path);
  const before = snapshotFile(target);
  if (signal.aborted || (before === undefined && tool === "edit")) return;
  const dir = mkdtempSync(join(tmpdir(), "pi-subagent-review-"));
  // pi2.nvim labels the review using the path rather than the prompt.
  const name = basename(target).replace(/[^A-Za-z0-9._-]/g, "_").slice(0, 100);
  const snapshot = join(dir, `review-${name}`);
  try {
    if (before !== undefined) writeFileSync(snapshot, before, { mode: 0o600 });
    if (signal.aborted) return;
    const label = singleLine(request.reviewTarget ?? target);
    ctx.ui.notify(`Reviewing subagent ${tool}: ${label} (disposable preview; accept as proposed only)`, "info");
    const title = JSON.stringify({ prompt: `Subagent ${tool}: ${label}`, toolName: tool,
      toolInput: { ...request.input, path: snapshot } });
    const choice = await ctx.ui.select(title, ["Accept", "Reject"], { signal, timeout });
    if (signal.aborted || typeof choice !== "string" || choice === "Reject" || choice === "Accept") return;
    const response: unknown = JSON.parse(choice);
    if (!isRecord(response)) return;
    if (response.result === "AcceptModified") return { denialReason: "Forwarded diff review only supports accepting the proposed change." };
    const notes = formatNotes(response.notes);
    if (notes === undefined || response.content !== undefined) return;
    if (response.result === "Rejected" && notes) return { denialReason: `User rejected the subagent change.${notes}` };
    if (response.result !== "Accepted") return;
    // Reject approvals whose live base changed while the preview was visible.
    const current = snapshotFile(target);
    if (signal.aborted || (before === undefined ? current !== undefined : !current?.equals(before))) return;
    return "Allow" as const;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

type NativeGuard = { subject: string; target: string; cwd: string; input?: string; sandboxTarget?: string; searchGrants?: FilesystemGrant[];
  approvedResult?: { content: { type: "text"; text: string }[]; details?: EditToolDetails };
  companion?: { owner: string; cwd: string; input: string; fff?: {
    grants: FilesystemGrant[];
    requests: { grant: FilesystemGrant; paths: string[] }[];
  } }; check: (path?: string, createParents?: boolean, prefetchedState?: SessionState) => Promise<string[]> };

function formatSandboxPath(path: string): string {
  return JSON.stringify(path).replace(/[\u007f-\u009f\p{Cf}\p{Zl}\p{Zp}]/gu, (character) =>
    character.split("").map((unit) => `\\u${unit.charCodeAt(0).toString(16).padStart(4, "0")}`).join(""));
}

const pi2BashReminder = "sandbox_bash supports only built-in Pi Bash features and arguments, not Pi2 Bash features.";
const sandboxSocksEndpointPlaceholder = "${PI_PERMISSION_GROUPS_SANDBOX_SOCKS_ENDPOINT}";

const sandboxFilesystemAccessItemSchema = Type.Object({
  path: Type.String({ minLength: 1 }),
  kind: Type.Union([Type.Literal("read"), Type.Literal("write")]),
  reason: Type.Optional(Type.String({ minLength: 1 })),
});

const sandboxUnixSocketAccessItemSchema = Type.Object({
  path: Type.String({ minLength: 1 }),
  reason: Type.String({ minLength: 1 }),
});

const sandboxUnauthenticatedSocksAccessItemSchema = Type.Object({
  endpoint: Type.String({ minLength: 1 }),
  reason: Type.String({ minLength: 1 }),
});

const nonShellSandboxAccessSchema = Type.Optional(Type.Object({
  filesystem: Type.Optional(Type.Array(sandboxFilesystemAccessItemSchema, {
    minItems: 1,
    description: "Supervised filesystem access needed by this call. Use exact literal paths and only ask-eligible read or write access.",
  })),
}, {
  additionalProperties: false,
  description: "Supervised sandbox access needed by this call. Declare exact literal filesystem paths and access kinds (`read` or `write`), with an optional reason. Check for partial side effects before retrying a failed call with this field.",
}));

const shellSandboxAccessSchema = Type.Optional(Type.Object({
  filesystem: Type.Optional(Type.Array(sandboxFilesystemAccessItemSchema, {
    minItems: 1,
    description: "Supervised filesystem access needed by this call. Use exact literal paths and only ask-eligible read or write access.",
  })),
  unixSockets: Type.Optional(Type.Array(sandboxUnixSocketAccessItemSchema, {
    minItems: 1,
    description: "Supervised Unix domain socket access needed by this call. On macOS, use exact literal socket paths; on Linux, pass '*' because Linux cannot filter Unix sockets by path. Always include a concrete reason.",
  })),
  unauthenticatedSocksProxy: Type.Optional(Type.Array(sandboxUnauthenticatedSocksAccessItemSchema, {
    minItems: 1,
    description: "Supervised unauthenticated SOCKS proxy access needed by this call. Use '${PI_PERMISSION_GROUPS_SANDBOX_SOCKS_ENDPOINT}', '127.0.0.1:*', or '127.0.0.1:<port>'. Always include a concrete reason.",
  })),
}, {
  additionalProperties: false,
  description: "Supervised sandbox access needed by this call (filesystem, unixSockets, and/or unauthenticatedSocksProxy). Check for partial side effects before retrying a failed call with this field.",
}));

type FilesystemAccess = { path: string; kind: "read" | "write"; reason?: string };
type UnixSocketAccess = { path: string; reason: string };
type UnauthenticatedSocksAccess = { endpoint: string; reason: string };
export type SandboxAccessRequests = {
  filesystem: FilesystemAccess[];
  unixSockets: UnixSocketAccess[];
  unauthenticatedSocksProxy: UnauthenticatedSocksAccess[];
};

function withSandboxAccess<T extends TSchema>(parameters: T, options?: { shell?: boolean }): T {
  const properties = (parameters as TSchema & { properties?: Record<string, TSchema> }).properties;
  return { ...parameters, properties: { ...properties, sandboxAccess: options?.shell ? shellSandboxAccessSchema : nonShellSandboxAccessSchema } };
}

function withoutSandboxAccess<T extends Record<string, unknown>>(input: T): Omit<T, "sandboxAccess"> {
  const { sandboxAccess: _, ...stock } = input;
  return stock;
}

function normalizeSocksAccessEndpoint(raw: string): string | undefined {
  if (raw === sandboxSocksEndpointPlaceholder) return sandboxSocksEndpointPlaceholder;
  if (raw === "127.0.0.1:*" || raw === "localhost:*") return "127.0.0.1:*";
  const normalized = raw.startsWith("localhost:") ? `127.0.0.1:${raw.slice("localhost:".length)}` : raw;
  return isSocksListenerEndpoint(normalized) ? normalized : undefined;
}

export function sandboxAccessRequests(
  input: Record<string, unknown>,
  options: { allowNetworkResources: boolean; platform?: NodeJS.Platform },
): SandboxAccessRequests {
  const raw = input.sandboxAccess;
  if (raw === undefined) return { filesystem: [], unixSockets: [], unauthenticatedSocksProxy: [] };
  if (!isRecord(raw)) throw new Error("Sandbox sandboxAccess must be an object declaring at least one non-empty resource array.");
  const keys = Object.keys(raw);
  if (keys.length === 0) throw new Error("Sandbox sandboxAccess must declare at least one non-empty resource array.");
  for (const key of keys) {
    if (key === "filesystem") continue;
    if (key === "unixSockets" || key === "unauthenticatedSocksProxy") {
      if (!options.allowNetworkResources) {
        throw new Error("Sandbox sandboxAccess only supports filesystem requests on non-shell tools.");
      }
      continue;
    }
    throw new Error(`Sandbox sandboxAccess contains unknown field ${JSON.stringify(key)}.`);
  }

  const filesystem: FilesystemAccess[] = [];
  if (raw.filesystem !== undefined) {
    if (!Array.isArray(raw.filesystem) || raw.filesystem.length === 0) {
      throw new Error("Sandbox sandboxAccess.filesystem must contain one or more requests.");
    }
    for (const request of raw.filesystem) {
      if (!isRecord(request) || Object.keys(request).some((key) => !["path", "kind", "reason"].includes(key)) ||
          typeof request.path !== "string" || !request.path.trim() || !filesystemPattern(request.path) || request.path.endsWith("/**") ||
          (request.kind !== "read" && request.kind !== "write")) {
        throw new Error("Sandbox sandboxAccess.filesystem requests need an exact literal path and a read or write kind.");
      }
      if (request.reason !== undefined && (typeof request.reason !== "string" || !request.reason.trim())) {
        throw new Error("Sandbox sandboxAccess.filesystem reason must be a non-empty string when provided.");
      }
      filesystem.push({
        path: request.path,
        kind: request.kind,
        ...(typeof request.reason === "string" ? { reason: request.reason.trim() } : {}),
      });
    }
  }

  const platform = options.platform ?? process.platform;
  const unixSockets: UnixSocketAccess[] = [];
  if (raw.unixSockets !== undefined) {
    if (!Array.isArray(raw.unixSockets) || raw.unixSockets.length === 0) {
      throw new Error("Sandbox sandboxAccess.unixSockets must contain one or more requests.");
    }
    if (platform !== "darwin" && platform !== "linux" && platform !== "android") {
      throw new Error("Sandbox sandboxAccess.unixSockets is not supported on this platform.");
    }
    const seenUnix = new Set<string>();
    for (const request of raw.unixSockets) {
      if (!isRecord(request) || Object.keys(request).some((key) => !["path", "reason"].includes(key)) ||
          typeof request.path !== "string" || !request.path.trim()) {
        throw new Error("Sandbox sandboxAccess.unixSockets requests need a path and a non-empty reason.");
      }
      if (typeof request.reason !== "string" || !request.reason.trim()) {
        throw new Error("Sandbox sandboxAccess.unixSockets requests require a non-empty reason.");
      }
      if (platform === "darwin") {
        const normalized = filesystemPattern(request.path);
        if (!normalized || normalized === "/" || normalized === "*" || request.path.endsWith("/**")) {
          throw new Error("Sandbox sandboxAccess.unixSockets on macOS requires an exact literal socket path below '/'.");
        }
        if (seenUnix.has(normalized)) throw new Error("Duplicate sandbox sandboxAccess.unixSockets request.");
        seenUnix.add(normalized);
        unixSockets.push({ path: request.path, reason: request.reason.trim() });
      } else {
        if (request.path !== "*") {
          throw new Error('Sandbox sandboxAccess.unixSockets on Linux cannot filter Unix sockets by path; pass path: "*" with a reason describing the expected socket.');
        }
        if (seenUnix.has("*")) throw new Error("Duplicate sandbox sandboxAccess.unixSockets request.");
        seenUnix.add("*");
        unixSockets.push({ path: "*", reason: request.reason.trim() });
      }
    }
  }

  const unauthenticatedSocksProxy: UnauthenticatedSocksAccess[] = [];
  if (raw.unauthenticatedSocksProxy !== undefined) {
    if (!Array.isArray(raw.unauthenticatedSocksProxy) || raw.unauthenticatedSocksProxy.length === 0) {
      throw new Error("Sandbox sandboxAccess.unauthenticatedSocksProxy must contain one or more requests.");
    }
    const seenSocks = new Set<string>();
    for (const request of raw.unauthenticatedSocksProxy) {
      if (!isRecord(request) || Object.keys(request).some((key) => !["endpoint", "reason"].includes(key)) ||
          typeof request.endpoint !== "string" || !request.endpoint.trim()) {
        throw new Error("Sandbox sandboxAccess.unauthenticatedSocksProxy requests need an endpoint and a non-empty reason.");
      }
      if (typeof request.reason !== "string" || !request.reason.trim()) {
        throw new Error("Sandbox sandboxAccess.unauthenticatedSocksProxy requests require a non-empty reason.");
      }
      const normalized = normalizeSocksAccessEndpoint(request.endpoint);
      if (!normalized) {
        throw new Error('Sandbox sandboxAccess.unauthenticatedSocksProxy endpoint must be "${PI_PERMISSION_GROUPS_SANDBOX_SOCKS_ENDPOINT}", "127.0.0.1:*", or "127.0.0.1:<port>".');
      }
      if (seenSocks.has(normalized)) throw new Error("Duplicate sandbox sandboxAccess.unauthenticatedSocksProxy request.");
      seenSocks.add(normalized);
      unauthenticatedSocksProxy.push({ endpoint: normalized, reason: request.reason.trim() });
    }
  }

  return { filesystem, unixSockets, unauthenticatedSocksProxy };
}

export function shellFilesystemRetryGuidance(cwd: string, rules: SandboxPolicy, grants: FilesystemGrant[],
  diagnostics: readonly SandboxDiagnostic[]): string[] {
  const entries: string[] = [];
  for (const diagnostic of diagnostics) {
    if ("resource" in diagnostic && diagnostic.resource !== "filesystem") continue;
    const { path, access: kind, quality } = diagnostic as SandboxFilesystemDiagnostic;
    if (quality !== "kernel-denial" || !isAbsolute(path) || filesystemPattern(path) !== path ||
        grants.some((grant) => grant.path === path && grant.kind === kind)) continue;
    try {
      const paths = filesystemPaths(cwd, path);
      const decision = rules.path(paths, true, kind);
      if (paths.some((spelling) => spelling !== path) || decision === "allow" || decision === "deny") continue;
      const grant = shellGrantTarget(cwd, path, kind);
      buildSandboxFilesystem(rules, cwd, [...grants, grant]);
      entries.push(`- { "path": ${formatSandboxPath(path)}, "kind": "${kind}" }` +
        (grant.directory ? " (a shell directory grant covers its subtree)" : ""));
    } catch { /* Do not suggest a specific grant the backend cannot represent. */ }
  }
  return entries;
}

function kernelDenialDiagnostic(diagnostics: readonly SandboxDiagnostic[], commandFailed: boolean): string | undefined {
  return diagnostics.flatMap((diagnostic) => {
    if ("resource" in diagnostic && diagnostic.resource !== "filesystem") return [];
    const { path, access, quality } = diagnostic as SandboxFilesystemDiagnostic;
    return quality === "kernel-denial"
      ? [`Sandbox kernel denied ${access} access. Failed path: ${formatSandboxPath(path)}`]
      : commandFailed && quality === "possible-blocked-write"
        ? [`Sandbox possible blocked ${access} access. Path hint: ${formatSandboxPath(path)}`] : [];
  }).join("\n") || undefined;
}

export function shellSandboxDenialGuidance(options: {
  cwd: string;
  rules: SandboxPolicy;
  filesystemGrants: readonly FilesystemGrant[];
  unixSocketGrants: readonly UnixSocketGrant[];
  report: SandboxDiagnosticReport;
  commandFailed: boolean;
  enforceFilesystem: boolean;
  enforceNetwork: boolean;
  canApprove: boolean;
  retryGuidance: string;
  platform?: NodeJS.Platform;
}): string | undefined {
  const { cwd, rules, filesystemGrants, unixSocketGrants, report, commandFailed, enforceFilesystem, enforceNetwork, canApprove, retryGuidance } = options;
  const platform = options.platform ?? process.platform;
  const sections: string[] = [];
  const hints: string[] = [];

  if (enforceFilesystem) {
    const fsDiagnostics = report.diagnostics.filter((d): d is SandboxFilesystemDiagnostic => d.resource === "filesystem");
    const fsText = kernelDenialDiagnostic(fsDiagnostics, commandFailed);
    if (fsText) {
      sections.push(fsText);
      const fsEntries = canApprove ? shellFilesystemRetryGuidance(cwd, rules, [...filesystemGrants], fsDiagnostics) : [];
      if (fsEntries.length) {
        hints.push(`\nKnown paths eligible for a sandboxAccess.filesystem ask request:\n${fsEntries.join("\n")}`);
      }
    }
  }

  if (enforceNetwork) {
    const unixDiagnostics = report.diagnostics.filter((d): d is SandboxUnixSocketDiagnostic => d.resource === "unixSockets");
    const exactUnix = unixDiagnostics.filter((d): d is Extract<SandboxUnixSocketDiagnostic, { quality: "kernel-denial" }> => d.quality === "kernel-denial");
    const fuzzyUnix = unixDiagnostics.some((d) => d.quality === "possible-blocked-unix-socket");
    if (exactUnix.length > 0) {
      for (const { path, access } of exactUnix) {
        sections.push(`Sandbox kernel denied Unix socket ${access} access. Failed path: ${formatSandboxPath(path)}`);
      }
      if (canApprove) {
        const unixEntries: string[] = [];
        const seen = new Set<string>();
        for (const { path } of exactUnix) {
          if (seen.has(path) || !isAbsolute(path) || path === "/" || filesystemPattern(path) !== path) continue;
          seen.add(path);
          if (unixSocketGrants.some((g) => g.kind === "all" || (g.kind === "literal" && g.path === path))) continue;
          const decision = rules.unixSocket(path, undefined, { includeEnvOptional: true });
          if (decision === "allow" || decision === "deny") continue;
          unixEntries.push(`- { "path": ${formatSandboxPath(path)}, "reason": "<explain why this Unix socket is needed>" }`);
        }
        if (unixEntries.length) {
          hints.push(`\nKnown Unix sockets eligible for a sandboxAccess.unixSockets request:\n${unixEntries.join("\n")}`);
        }
      }
    } else if (commandFailed && fuzzyUnix) {
      sections.push("Sandbox blocked a Unix domain socket attempt (exact socket path unavailable from this backend).");
      const wildcard = rules.unixSocketWildcardDecision();
      if (platform === "linux" || platform === "android") {
        if (wildcard.action === "deny" || wildcard.blockedByDeny) {
          hints.push("\nPolicy denies Unix socket access; this cannot be approved via sandboxAccess.unixSockets.");
        } else if (canApprove && wildcard.action !== "allow") {
          hints.push('\nLinux cannot filter Unix sockets by path. If safe and permitted by policy, retry with sandboxAccess.unixSockets: [{ "path": "*", "reason": "<explain expected socket/IPC>" }].');
        }
      } else {
        if (!wildcard.hasApprovableRule && wildcard.action === "deny") {
          hints.push("\nPolicy denies Unix socket access; this cannot be approved via sandboxAccess.unixSockets.");
        } else if (canApprove && wildcard.hasApprovableRule) {
          hints.push('\nIf safe and permitted by policy, infer the likely exact Unix socket path, explain the rationale in "reason", and retry with sandboxAccess.unixSockets.');
        }
      }
    } else if (commandFailed && report.capabilities.unixSockets === "none") {
      const wildcard = rules.unixSocketWildcardDecision();
      if (platform === "linux" || platform === "android") {
        if (canApprove && wildcard.action !== "allow" && wildcard.action !== "deny" && !wildcard.blockedByDeny && !unixSocketGrants.some((g) => g.kind === "all")) {
          sections.push('This backend does not provide Unix socket diagnostics. If the failure may be caused by a blocked Unix socket, pass sandboxAccess.unixSockets: [{ "path": "*", "reason": "<explain expected socket/IPC>" }] so the user or reviewer can judge.');
        }
      } else if (canApprove && wildcard.hasApprovableRule) {
        sections.push('This backend does not provide Unix socket diagnostics. If the failure may be caused by a blocked Unix socket, infer the likely exact Unix socket path, explain the rationale in "reason", and retry with sandboxAccess.unixSockets so the user or reviewer can judge.');
      }
    }

    const socksDiagnostics = report.diagnostics.filter((d): d is SandboxUnauthenticatedSocksDiagnostic => d.resource === "unauthenticatedSocksProxy");
    const exactSocks = socksDiagnostics.filter((d): d is Extract<SandboxUnauthenticatedSocksDiagnostic, { quality: "proxy-denial" }> => d.quality === "proxy-denial");
    const fuzzySocks = socksDiagnostics.some((d) => d.quality === "possible-blocked-unauthenticated-socks");
    if (exactSocks.length > 0) {
      for (const { endpoint, destinationHost, destinationPort } of exactSocks) {
        const dest = destinationHost ? ` (destination ${destinationHost}${destinationPort !== undefined ? `:${destinationPort}` : ""})` : "";
        sections.push(`Sandbox refused an unauthenticated SOCKS proxy connection on ${formatSandboxPath(endpoint)}${dest}. Note: the managed SOCKS listener uses an ephemeral port per call.`);
      }
      if (canApprove) {
        const managed = rules.unauthenticatedSocksManagedDecision();
        const socksEntries: string[] = [];
        if (!managed.portSpecific) {
          if (managed.action !== "allow" && managed.action !== "deny") {
            socksEntries.push(`- { "endpoint": "${sandboxSocksEndpointPlaceholder}", "reason": "<explain why unauthenticated SOCKS access is needed>" }`);
          }
        } else {
          const seen = new Set<string>();
          for (const { endpoint } of exactSocks) {
            if (seen.has(endpoint)) continue;
            seen.add(endpoint);
            const match = rules.unauthenticatedSocksEndpointDecision()?.(endpoint);
            if (match && match.action !== "allow" && match.action !== "deny") {
              socksEntries.push(`- { "endpoint": ${formatSandboxPath(endpoint)}, "reason": "<explain why unauthenticated SOCKS access is needed>" }`);
            }
          }
          if (socksEntries.length === 0 && managed.action !== "allow" && managed.action !== "deny") {
            socksEntries.push(`- { "endpoint": "${sandboxSocksEndpointPlaceholder}", "reason": "<explain why unauthenticated SOCKS access is needed>" }`);
          }
        }
        if (socksEntries.length) {
          hints.push(`\nKnown unauthenticated SOCKS proxy requests eligible for sandboxAccess.unauthenticatedSocksProxy:\n${socksEntries.join("\n")}`);
        }
      }
    } else if (commandFailed && fuzzySocks) {
      sections.push("Sandbox refused an unauthenticated SOCKS proxy connection (exact endpoint unavailable from this backend).");
      const managed = rules.unauthenticatedSocksManagedDecision();
      if (!managed.hasApprovableRule && managed.action === "deny") {
        hints.push("\nPolicy denies unauthenticated SOCKS proxy access; this cannot be approved via sandboxAccess.unauthenticatedSocksProxy.");
      } else if (canApprove && managed.hasApprovableRule) {
        hints.push(`\nIf safe and permitted by policy, explain the rationale in "reason" and retry with sandboxAccess.unauthenticatedSocksProxy (using "${sandboxSocksEndpointPlaceholder}" for the managed listener or an exact "127.0.0.1:<port>").`);
      }
    } else if (commandFailed && report.capabilities.unauthenticatedSocksProxy === "none") {
      const managed = rules.unauthenticatedSocksManagedDecision();
      if (canApprove && managed.hasApprovableRule) {
        sections.push(`This backend does not provide unauthenticated SOCKS diagnostics. If the failure may be caused by a refused unauthenticated SOCKS connection, specify "${sandboxSocksEndpointPlaceholder}" (or the likely "127.0.0.1:<port>"), explain the rationale in "reason", and retry with sandboxAccess.unauthenticatedSocksProxy so the user or reviewer can judge.`);
      }
    }
  }

  if (sections.length === 0) return undefined;
  return `${sections.join("\n")}\n\n${retryGuidance}${hints.join("")}`;
}

const failedSandboxCommand = ({ exitCode }: SandboxProcessStatus) => exitCode !== undefined && exitCode !== 0;

const canonicalCwd = (cwd: string) => filesystemPaths(cwd, cwd).at(-1)!;
const withinFffWorkspace = (paths: string[], cwd: string, canonical: string) =>
  paths.every((entry) => isWithin(entry, canonical) || isWithin(entry, cwd));

function filesystemScope(tool: string, path: string, selection: string, current: Policy): FilesystemApprovalScope {
  return { kind: "filesystem", tool, path, selection, policy: current.grantPolicy };
}

function missingWriteParents(target: string, rules: SandboxPolicy | undefined, approved: (paths: string[]) => boolean): string[] {
  const parents: string[] = [];
  for (let dir = dirname(target); ; dir = dirname(dir)) {
    const stat = statSync(dir, { throwIfNoEntry: false });
    if (stat?.isDirectory()) break;
    if (stat || dir === dirname(dir)) throw new Error(`Sandbox cannot use write parent ${formatSandboxPath(dir)}.`);
    if (rules) {
      const paths = filesystemPaths(dirname(target), dir);
      const decision = rules.path(paths, true, "write");
      if (decision === "deny" || (decision !== "allow" && !approved(paths))) {
        throw new Error(`Sandbox access not granted for write parent ${formatSandboxPath(dir)}.`);
      }
    }
    parents.push(dir);
  }
  return parents.reverse();
}

function nativeSubject(tool: string, input: Record<string, unknown>, enforceFilesystem: boolean): string | undefined {
  const { path } = input;
  if (tool === "fff-multi-grep") return ".";
  if (tool === "read" || tool === "edit" || tool === "write") return typeof path === "string" ? path : undefined;
  if (path !== undefined && typeof path !== "string") return;
  if (enforceFilesystem && (tool === "ffgrep" || tool === "fffind") && typeof path === "string" && !/^(?:[A-Za-z0-9_./-]+)?$/.test(path)) return;
  return path || ".";
}

function toolGrant(tool: string, input: Record<string, unknown>, cwd: string): { key?: ToolGrant; description: string } {
  let subject: GrantSubject;
  if (supportsPathRules(tool)) {
    const path = pathSubject(tool, input);
    if (path === undefined || !path.trim() || path.includes("\0")) return { description: missingPathDescription };
    return { key: { tool, subject: path, ...(isAbsolute(path) ? {} : { cwd }) },
      description: "Approve this tool for the same path, regardless of other arguments." };
  }
  if (tool === "bash" || tool === "powershell" || tool === "codemode") {
    const isCode = tool === "codemode";
    const value = isCode ? input.code : input.command;
    if (typeof value !== "string" || !value.trim()) return { description: missingExecutionDescription };
    subject = value;
    return { key: { tool, subject }, description: `Approve this tool for the exact same ${isCode ? "source code" : "command line"}.` };
  }
  return { key: { tool, subject: null }, description: toolSessionDescription };
}

function toolSessionGrants(tool: string, key: ToolGrant, cwd: string, action: Extract<PromptChoiceAction, { kind: "session" }>): SessionGrant[] | undefined {
  if (action.mode === "exact") return [{ kind: "tool", key }];
  if (action.mode === "tool") return [{ kind: "tool", key: { tool, subject: null } }];
  if (!supportsPathRules(tool) || typeof key.subject !== "string") return;
  const baseDir = toolBaseDir(key.subject, cwd);
  if (!baseDir) return;
  return [{ kind: "tool", key: { tool, subject: baseDir.resolved, glob: action.mode === "children" ? "*" : "**" } }];
}

function scopedGrantInfo(request: ApprovalRequest): {
  description: string;
  choices: PromptChoice[];
  grantsFor: (action: Extract<PromptChoiceAction, { kind: "session" }>) => SessionGrant[] | undefined;
} | undefined {
  const { scope, tool, input, cwd } = request;
  if (!scope) return;
  if (scope.kind === "tool") {
    // A forwarded diff can substitute a disposable preview, but its grant is for the original path.
    if (scope.path !== undefined && (!(tool === "edit" || tool === "write") || request.reviewTarget === undefined ||
      nativeAbsolutePath(cwd, scope.path) !== request.reviewTarget)) return;
    if (request.reviewTarget !== undefined && scope.path === undefined) return;
    const { key, description } = toolGrant(tool, scope.path === undefined ? input : { ...input, path: scope.path }, cwd);
    if (!key) return;
    const path = supportsPathRules(tool) && typeof key.subject === "string" ? key.subject : undefined;
    return {
      description,
      choices: toolPromptChoices(tool, cwd, path, description, key),
      grantsFor: (action) => toolSessionGrants(tool, key, cwd, action),
    };
  }
  if (scope.kind === "network") {
    const host = typeof input.target === "string" ? domainHost(input.target) : undefined;
    if (tool === "sandbox network" && host === input.target && host !== undefined) {
      const description = "Approve this exact host for this session.";
      return {
        description,
        choices: genericPromptChoices(description),
        grantsFor: (action) => action.mode === "exact" ? [{ kind: "network", key: host }] : undefined,
      };
    }
    return;
  }
  if (scope.kind === "unixSocket") {
    if (tool !== "sandbox unixSocket" || input.target !== scope.path || input.tool !== scope.tool) return;
    const isWildcard = scope.path === "*";
    const allowLabel = isWildcard
      ? "Allow all Unix sockets (Linux cannot filter by path)"
      : `Allow Unix socket '${singleLine(scope.path)}'`;
    const sessionLabel = isWildcard
      ? "Allow all Unix sockets in this session"
      : `Allow Unix socket '${singleLine(scope.path)}' in this session`;
    const description = isWildcard
      ? "Approve all Unix sockets for this tool in this session, when declared again."
      : "Approve this exact Unix socket for this tool in this session, when declared again.";
    const canonical = canonicalCwd(cwd);
    return {
      description,
      choices: [
        { key: "a", label: allowLabel, description: "Allow once for this call", action: { kind: "allow" } },
        { key: "s", label: sessionLabel, description, action: { kind: "session", mode: "exact" } },
        { key: "d", label: "Deny", description: "Deny this request", action: { kind: "deny" } },
        { key: "r", label: denyWithReason, description: "Deny with a custom reason", action: { kind: "denyWithReason" } },
      ],
      grantsFor: (action) => action.mode === "exact"
        ? [{ kind: "unixSocket", key: unixSocketGrantKey(scope, canonical) }] : undefined,
    };
  }
  if (scope.kind === "socksListener") {
    if (tool !== "sandbox unauthenticatedSocksProxy" || input.target !== scope.endpoint || input.tool !== scope.tool) return;
    const allowLabel = `Allow unauthenticated SOCKS listener '${singleLine(scope.endpoint)}'`;
    const sessionLabel = "Allow unauthenticated SOCKS listener in this session";
    const description = "Approve this unauthenticated SOCKS listener and network rules for this tool in this session.";
    const canonical = canonicalCwd(cwd);
    return {
      description,
      choices: [
        { key: "a", label: allowLabel, description: "Allow once for this call", action: { kind: "allow" } },
        { key: "s", label: sessionLabel, description, action: { kind: "session", mode: "exact" } },
        { key: "d", label: "Deny", description: "Deny this request", action: { kind: "deny" } },
        { key: "r", label: denyWithReason, description: "Deny with a custom reason", action: { kind: "denyWithReason" } },
      ],
      grantsFor: (action) => action.mode === "exact"
        ? [{ kind: "socksListener", key: socksListenerGrantKey(scope, canonical) }] : undefined,
    };
  }
  if (scope.kind !== "filesystem") return;
  const kind = tool === "sandbox write" ? "write" : tool === "sandbox read" ? "read" : undefined;
  if (!kind) return;
  const original = confinedTools.find((name) => sandboxAlias(name) === scope.tool) ?? scope.tool;
  const executorPaths = isShellTool(original) || original === "grep" || original === "find";
  const fff = isFffTool(original) && scope.tool === sandboxAlias(original);
  if (fff ? (kind !== "read" || !scope.fffAccess || (scope.fffAccess === "index" && scope.path !== ".")) : scope.fffAccess !== undefined) return;
  if (!executorPaths && !fff && (!supportsPathRules(original) || nativeSubject(original, { path: scope.path }, true) !== scope.path)) return;
  const paths = executorPaths || fff ? filesystemPaths(cwd, scope.path) : nativeFilesystemPaths(cwd, scope.path, original === "read" && kind === "read");
  const canonical = canonicalCwd(cwd);
  const target = executorPaths || fff ? shellGrantTarget(cwd, scope.path, kind) : undefined;
  const targetPath = target?.path ?? paths[0];
  if (targetPath !== input.target) return;
  const capabilities: FilesystemPromptCapabilities = request.filesystemCapabilities ?? {
    writeTarget: !fff,
    dirRead: true,
    dirWrite: !fff,
  };
  const description = scope.fffAccess === "index" ? "Approve FFF's workspace indexing access for this tool in this session."
    : target?.directory ? "Approve this directory and its subtree for this tool in this session, when declared again."
      : "Approve this exact tool, path, and access type in this session.";
  return {
    description,
    choices: sandboxFilesystemPromptChoices(kind, targetPath, scope, capabilities),
    grantsFor: (action) => {
      if (action.readWrite && (fff || kind !== "write")) return;
      if (!action.readWrite && kind === "write") return;
      const kinds: ("read" | "write")[] = action.readWrite ? ["read", "write"] : [kind];
      if (action.mode === "exact") {
        return kinds.map((grantKind) => {
          const grantPaths = executorPaths || fff ? filesystemPaths(cwd, scope.path)
            : nativeFilesystemPaths(cwd, scope.path, original === "read" && grantKind === "read");
          const grantTarget = executorPaths || fff ? shellGrantTarget(cwd, scope.path, grantKind) : undefined;
          return { kind: "filesystem", key: filesystemGrantKey(scope, canonical, grantKind, grantPaths, grantTarget?.directory) };
        });
      }
      if (scope.fffAccess === "index") return;
      const baseDir = filesystemBaseDir(targetPath);
      if (!baseDir) return;
      const dirPaths = filesystemPaths(cwd, baseDir);
      const glob = action.mode === "children" ? "*" : "**";
      return kinds.map((grantKind) => ({
        kind: "filesystem",
        key: filesystemGrantKey(scope, canonical, grantKind, dirPaths, glob),
      }));
    },
  };
}

function guardedWrite(cwd: string, guard: NativeGuard, initialState?: SessionState) {
  return createWriteToolDefinition(cwd, { operations: {
    async mkdir(dir) {
      if (dir !== dirname(guard.target)) throw new Error("Unexpected native write directory.");
      for (const parent of await guard.check(undefined, true, initialState)) mkdirSync(parent);
    },
    async writeFile(path, content) {
      await guard.check(path);
      await writeFile(path, content);
    },
  } });
}

function guardedEdit(cwd: string, guard: NativeGuard, initialState?: SessionState) {
  return createEditToolDefinition(cwd, { operations: {
    async access(path) { await guard.check(path, undefined, initialState); await access(path, constants.R_OK | constants.W_OK); },
    async readFile(path) { await guard.check(path, undefined, initialState); return readFile(path); },
    async writeFile(path, content) { await guard.check(path); await writeFile(path, content); },
  } });
}

async function disposablePreview(guard: NativeGuard) {
  await guard.check();
  const before = snapshotFile(guard.target);
  const dir = mkdtempSync(join(tmpdir(), "pi-permission-review-"));
  const path = join(dir, basename(guard.target).replace(/[^A-Za-z0-9._-]/g, "_").slice(0, 100) || "file");
  const cleanup = () => rmSync(dir, { recursive: true, force: true });
  try {
    if (before !== undefined) writeFileSync(path, before, { mode: 0o600 });
    return { before, path, cleanup };
  } catch (error) {
    cleanup();
    throw error;
  }
}

function isReviewTarget(action: string | undefined, current?: Policy): action is string {
  return action !== undefined && Boolean(current?.reviewerChains.has(action));
}

function needsApprovalOrReview(action: string | undefined, current: Policy | undefined): boolean {
  return action === "ask" || isReviewTarget(action, current);
}

const aiReviewerWidget = new AiReviewerWidgetController();
let activeAiReviewerResultRecorder: ((record: AiReviewerResultRecord) => void) | undefined;
let activeAiReviewerWidgetRelay: ((event: AiReviewerWidgetEvent) => void) | undefined;
const aiReviewer = createAiReviewer(aiReviewerWidget, {
  recordReviewResult: (record) => activeAiReviewerResultRecorder?.(record),
  onWidgetEvent: (event) => activeAiReviewerWidgetRelay?.(event),
});

const pi2NvimReviewer: ReviewerDefinition<Record<string, unknown>> = {
  name: "pi2.nvim",
  isHuman: true,
  async review(_config, request, ctx): Promise<ReviewOutcome> {
    const isPi2 = ctx.mode === "rpc" && Boolean(process.env.PI_NVIM_SCOPE_FILE);
    if (!isPi2 || !ctx.hasUI || request.kind !== "tool" || (request.tool !== "write" && request.tool !== "edit")) {
      return { decision: "fallback" };
    }
    if (request.forwarded) {
      const forwardedHandler = ctx.internal?.reviewForwardedDiff as (() => Promise<ReviewOutcome>) | undefined;
      if (!forwardedHandler) return { decision: "fallback" };
      return forwardedHandler();
    }
    if (reviewPath(request.tool, request.input) === undefined) {
      return { decision: "fallback" };
    }
    const directHandler = ctx.internal?.reviewDirectDiff as (() => Promise<ReviewOutcome>) | undefined;
    if (!directHandler) return { decision: "fallback" };
    return directHandler();
  },
};

async function runReviewerChain(
  activePolicy: Policy,
  startTarget: string,
  request: ReviewRequest,
  ctx: ReviewContext,
): Promise<ReviewChainResult> {
  const normalizedRequest: ReviewRequest = request.requestId ? request : { ...request, requestId: randomUUID() };
  if (ctx.signal?.aborted) return { decision: "deny", reason: "Review cancelled." };
  if (startTarget === "allow") return { decision: "allow" };
  if (startTarget === "deny") return { decision: "deny" };
  if (startTarget === "ask") return { decision: "ask" };
  const resolvedTarget = activePolicy.resolveReviewerChain(startTarget);
  const chain = resolvedTarget !== undefined ? activePolicy.reviewerChains.get(resolvedTarget) : undefined;
  if (!chain) {
    return { decision: "deny", reason: `Unknown reviewer chain ${JSON.stringify(startTarget)}.` };
  }
  const registered = listReviewers();
  let lastFallbackReason: string | undefined;
  let lastFallbackReviewer: string | undefined;
  for (const step of chain.steps) {
    if (ctx.signal?.aborted) return { decision: "deny", reason: "Review cancelled." };
    const current = step.name;
    const definition = current === "pi2.nvim"
      ? pi2NvimReviewer
      : current === "ai-reviewer"
        ? aiReviewer
        : registered.get(current);
    if (!definition) {
      return { decision: "deny", reviewer: current, reason: `Reviewer ${JSON.stringify(current)} is not registered.` };
    }
    let outcome: ReviewOutcome;
    try {
      outcome = await definition.review(step.config, normalizedRequest, ctx);
    } catch (error) {
      return {
        decision: "deny",
        reviewer: current,
        reason: `Reviewer ${JSON.stringify(current)} failed: ${error instanceof Error ? error.message : String(error)}`,
      };
    }
    if (ctx.signal?.aborted) {
      return { decision: "deny", reviewer: current, reason: "Review cancelled." };
    }
    if (!isRecord(outcome) || typeof outcome.decision !== "string") {
      return { decision: "deny", reviewer: current, reason: `Reviewer ${JSON.stringify(current)} returned an invalid decision.` };
    }
    if (outcome.decision === "allow") {
      return {
        decision: "allow",
        reviewer: current,
        ...(typeof outcome.reason === "string" ? { reason: outcome.reason } : {}),
        ...(outcome.applied === true ? { applied: true } : {}),
        ...(outcome.appliedResult !== undefined ? { appliedResult: outcome.appliedResult } : {}),
      };
    }
    if (outcome.decision === "deny") {
      return {
        decision: "deny",
        reviewer: current,
        ...(typeof outcome.reason === "string" ? { reason: outcome.reason } : {}),
      };
    }
    if (outcome.decision === "fallback") {
      if (current === "pi2.nvim") {
        const onPi2Fallback = ctx.internal?.onPi2Fallback as (() => void) | undefined;
        onPi2Fallback?.();
      }
      if (typeof outcome.reason === "string" && outcome.reason.trim()) {
        lastFallbackReason = outcome.reason.trim();
        lastFallbackReviewer = current;
      }
      continue;
    }
    return { decision: "deny", reviewer: current, reason: `Reviewer ${JSON.stringify(current)} returned an invalid decision.` };
  }
  return {
    decision: "ask",
    ...(lastFallbackReason ? { reason: lastFallbackReason, reviewer: lastFallbackReviewer } : {}),
  };
}

export async function authorizeSocksListener(endpoint: string, tool: string, cwd: string, policy: Policy,
  select: (state: SessionState) => ReturnType<Policy["defaultSandbox"]>, read: () => Promise<SessionState | undefined>,
  approve: (scope: SocksListenerApprovalScope, version: string, reviewNote?: ReviewNote) => Promise<ScopedApprovalReply>,
  reviewAction?: (action: string, selection: string) => Promise<ReviewChainResult>,
  onDecision?: (decision: "allow" | "deny", source: PermissionDecisionSource, info?: { reviewer?: string; reason?: string; humanReason?: string; approvalScope?: "once" | "session"; preapproved?: boolean; selection?: string; target?: string }) => void,
  preapproved?: { version: string; grants: readonly { endpoint: string; rules: string; selection: string }[] }) {
  const decision = async (sandboxOverride?: string) => {
    const state = await read();
    if (!state) return;
    const rules = sandboxOverride ? policy.sandboxTarget(sandboxOverride, state.rules) : select(state);
    const match = rules.unauthenticatedSocksEndpointDecision()?.(endpoint);
    if (!match) return;
    const needsPrompt = needsApprovalOrReview(match.action, policy);
    const scope: SocksListenerApprovalScope | undefined = needsPrompt && "rules" in match ? {
      kind: "socksListener", endpoint, tool, policy: policy.grantPolicy, selection: rules.selection, rules: match.rules,
    } : undefined;
    const key = scope && socksListenerGrantKey(scope, cwd);
    return { action: match.action, selection: rules.selection, scope, key, version: state.version,
      granted: key !== undefined && state.grants.some((entry) => entry.kind === "socksListener" && entry.key === key) };
  };
  const allowed = (action: string) => action === "allow";
  let currentDecision = await decision();
  if (!currentDecision) return;
  const initialVersion = currentDecision.version;
  let once: { version: string; key: string; action: string } | undefined;
  let reviewNote: ReviewNote | undefined;
  if (needsApprovalOrReview(currentDecision.action, policy) && !currentDecision.granted &&
      preapproved && currentDecision.version === preapproved.version && currentDecision.scope) {
    const matchedPreapproved = preapproved.grants.some((grant) =>
      grant.selection === currentDecision!.selection &&
      grant.rules === currentDecision!.scope!.rules &&
      (grant.endpoint === sandboxSocksEndpointPlaceholder || grant.endpoint === "127.0.0.1:*" || grant.endpoint === endpoint));
    if (matchedPreapproved) {
      once = { version: initialVersion, key: currentDecision.key ?? "", action: currentDecision.action };
      onDecision?.("allow", "ask", { approvalScope: "once", preapproved: true, selection: currentDecision.selection, target: currentDecision.action });
    }
  }
  if (!once && isReviewTarget(currentDecision.action, policy)) {
    if (!reviewAction) {
      onDecision?.("deny", "error", { selection: currentDecision.selection, target: currentDecision.action });
      return;
    }
    const reviewed = await reviewAction(currentDecision.action, currentDecision.selection);
    if (reviewed.decision === "allow") {
      const latest = await decision();
      if (!latest || latest.version !== initialVersion || latest.action !== currentDecision.action) {
        onDecision?.("deny", "error", { selection: currentDecision.selection, target: currentDecision.action });
        return;
      }
      once = { version: initialVersion, key: latest.key ?? "", action: latest.action };
      onDecision?.("allow", "reviewer", { reviewer: reviewed.reviewer, reason: reviewed.reason, selection: currentDecision.selection, target: currentDecision.action });
    } else if (reviewed.decision === "deny") {
      onDecision?.("deny", "reviewer", { reviewer: reviewed.reviewer, reason: reviewed.reason, selection: currentDecision.selection, target: currentDecision.action });
      return;
    } else if (reviewed.decision === "ask") {
      if (reviewed.reason) reviewNote = { reviewer: reviewed.reviewer, reason: reviewed.reason };
      currentDecision = { ...currentDecision, action: "ask" };
    } else {
      onDecision?.("deny", "error", { selection: currentDecision.selection, target: currentDecision.action });
      return;
    }
  }
  if (!once) {
    if (currentDecision.action === "ask" && currentDecision.scope && currentDecision.key && !currentDecision.granted) {
      const { scope, key, version } = currentDecision;
      const choice = await approve(scope, version, reviewNote);
      const commit = typeof choice === "object" && "commit" in choice ? choice.commit : undefined;
      if (choice !== "Allow" && !commit) {
        const denialReason = typeof choice === "object" && choice !== null && "denialReason" in choice && typeof choice.denialReason === "string"
          ? choice.denialReason
          : undefined;
        onDecision?.("deny", "ask", {
          ...(denialReason ? { reason: denialReason, humanReason: denialReason } : {}),
          selection: currentDecision.selection,
          target: currentDecision.action,
        });
        return;
      }
      const latest = await decision();
      if (!latest || !needsApprovalOrReview(latest.action, policy) || latest.key !== key || latest.version !== version) {
        onDecision?.("deny", "error", { selection: currentDecision.selection, target: currentDecision.action });
        return;
      }
      if (choice === "Allow") once = { version, key, action: latest.action };
      else {
        if (!await commit?.()) {
          onDecision?.("deny", "error", { selection: currentDecision.selection, target: currentDecision.action });
          return;
        }
        const acknowledged = await decision();
        if (acknowledged?.version !== version || acknowledged.key !== key || !acknowledged.granted) {
          onDecision?.("deny", "error", { selection: currentDecision.selection, target: currentDecision.action });
          return;
        }
      }
      onDecision?.("allow", "ask", { approvalScope: choice === "Allow" ? "once" : "session", selection: currentDecision.selection, target: currentDecision.action });
    } else if (!allowed(currentDecision.action) && !currentDecision.granted) {
      onDecision?.("deny", "policy", { selection: currentDecision.selection, target: currentDecision.action });
      return;
    } else {
      onDecision?.("allow", currentDecision.granted ? "session-grant" : "policy", { selection: currentDecision.selection, target: currentDecision.action });
    }
  }
  // Grant-only updates preserve the version. Any policy revision invalidates
  // the destination decision even if the listener rule did not change.
  return async () => {
    const latest = await decision();
    return latest?.version === initialVersion && (allowed(latest.action) || latest.granted ||
      (once !== undefined && latest.action === once.action && (latest.key ?? "") === once.key && latest.version === once.version));
  };
}

const pi2SubsessionsManifestFile = ".pi2-subsessions.json";

function discoverPi2SubsessionParents(sessionId: string | undefined, sessionFile: string | undefined): string[] {
  if (!sessionId && !sessionFile) return [];
  let canonicalSessionFile: string | undefined;
  const sessionDir = sessionFile ? dirname(sessionFile) : undefined;
  if (sessionFile) {
    try { canonicalSessionFile = realpathSync(sessionFile); } catch { canonicalSessionFile = sessionFile; }
  }
  const matchesSessionFile = (rawFile: unknown): boolean => {
    if (!sessionFile || typeof rawFile !== "string" || !rawFile) return false;
    if (rawFile === sessionFile) return true;
    try { return realpathSync(rawFile) === canonicalSessionFile; } catch { return false; }
  };
  const candidates: string[] = [];
  const seen = new Set<string>();
  const addCandidate = (candidate: string) => {
    if (!candidate || candidate.startsWith("tmp-") || candidate === sessionId || seen.has(candidate)) return;
    seen.add(candidate);
    candidates.push(candidate);
  };
  const seenPaths = new Set<string>();
  const collectFromManifest = (manifestPath: string): boolean => {
    if (seenPaths.has(manifestPath)) return false;
    seenPaths.add(manifestPath);
    let manifest: unknown;
    try {
      const stat = lstatSync(manifestPath, { throwIfNoEntry: false });
      if (!stat || stat.isSymbolicLink() || !stat.isFile()) return false;
      manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
    } catch {
      return false;
    }
    if (!isRecord(manifest)) return false;
    let row: Record<string, unknown> | undefined;
    if (sessionId && !sessionId.startsWith("__") && isRecord(manifest[sessionId])) {
      row = manifest[sessionId] as Record<string, unknown>;
    } else if (sessionFile) {
      for (const [key, value] of Object.entries(manifest)) {
        if (key.startsWith("__") || !isRecord(value)) continue;
        if (matchesSessionFile(value.session_file)) {
          row = value;
          break;
        }
      }
    }
    if (!row || typeof row.parent_id !== "string" || !row.parent_id || row.parent_id === sessionId) return false;
    const parentId = row.parent_id;
    addCandidate(parentId);
    if (isRecord(manifest.__lineage__)) {
      const rootLineage = typeof manifest.__lineage__[parentId] === "string" && manifest.__lineage__[parentId]
        ? manifest.__lineage__[parentId] as string
        : parentId;
      addCandidate(rootLineage);
      for (const [key, lineage] of Object.entries(manifest.__lineage__)) {
        if (lineage !== parentId && lineage !== rootLineage) continue;
        addCandidate(key);
      }
    }
    return candidates.length > 0;
  };
  if (sessionDir) {
    if (collectFromManifest(join(sessionDir, pi2SubsessionsManifestFile))) return candidates;
    const sessionsRoot = dirname(sessionDir);
    if (sessionsRoot && sessionsRoot !== sessionDir) {
      try {
        for (const entry of readdirSync(sessionsRoot, { withFileTypes: true })) {
          if (entry.isDirectory() && collectFromManifest(join(sessionsRoot, entry.name, pi2SubsessionsManifestFile))) {
            return candidates;
          }
        }
      } catch {}
    }
  }
  return candidates;
}

export default function permission(pi: ExtensionAPI) {
  let readyEmitted = false;
  let lastPolicyContext: {
    cwd: string;
    trusted: boolean;
    allowProjectLoosening?: ProjectLooseningOption;
    fallbackGlobalOnLooseningError?: boolean;
  } | undefined;
  const aiReviewerResults = new Map<string, AiReviewerResultRecord[]>();
  activeAiReviewerResultRecorder = (record) => {
    if (!record.toolCallId) return;
    const list = aiReviewerResults.get(record.toolCallId) ?? [];
    list.push(record);
    aiReviewerResults.set(record.toolCallId, list);
  };
  pi.on("tool_result", (event) => {
    const records = aiReviewerResults.get(event.toolCallId);
    if (!records || records.length === 0) return;
    if (event.details === undefined) {
      return { details: { [AI_REVIEWER_DETAILS_KEY]: records } };
    }
    if (isRecord(event.details)) {
      return { details: { ...event.details, [AI_REVIEWER_DETAILS_KEY]: records } };
    }
  });
  pi.registerToolRenderer?.((_toolName, next) => {
    const renderer = next();
    const downstream = renderer?.renderResult;
    const renderResult: NonNullable<ToolRenderers["renderResult"]> = (result, options, theme, context) => {
      const persisted = extractAiReviewerRecords(result.details);
      const records = persisted.length > 0 ? persisted : (aiReviewerResults.get(context.toolCallId) ?? []);
      const state = (context.state ?? {}) as { __aiReviewerBase?: Component };
      const base = downstream
        ? downstream(result, options, theme, { ...context, lastComponent: state.__aiReviewerBase })
        : undefined;
      if (base) state.__aiReviewerBase = base;
      if (records.length === 0) {
        if (base) return base;
        const output = (result.content ?? [])
          .filter((part): part is { type: "text"; text: string } => part.type === "text")
          .map((part) => part.text)
          .join("\n");
        if (!output) return new Text("", 0, 0);
        const lines = output.split("\n");
        const displayLines = options.expanded ? lines : lines.slice(0, 10);
        const remaining = lines.length - displayLines.length;
        let text = displayLines.map((line) => theme.fg("toolOutput", line)).join("\n");
        if (remaining > 0) {
          text += `${theme.fg("muted", `\n... (${remaining} more lines,`)} ${context.keyHint("app.tools.expand", "to expand")}${theme.fg("muted", ")")}`;
        }
        return new Text(text, 0, 0);
      }
      const container = new Container();
      if (base) {
        container.addChild(base);
      } else {
        const output = (result.content ?? [])
          .filter((part): part is { type: "text"; text: string } => part.type === "text")
          .map((part) => part.text)
          .join("\n");
        if (output) {
          const lines = output.split("\n");
          const displayLines = options.expanded ? lines : lines.slice(0, 10);
          const remaining = lines.length - displayLines.length;
          let text = displayLines.map((line) => theme.fg("toolOutput", line)).join("\n");
          if (remaining > 0) {
            text += `${theme.fg("muted", `\n... (${remaining} more lines,`)} ${context.keyHint("app.tools.expand", "to expand")}${theme.fg("muted", ")")}`;
          }
          container.addChild(new Text(text, 0, 0));
        }
      }
      container.addChild(renderAiReviewerToolResultComponent(records, theme));
      return container;
    };
    return renderer ? { ...renderer, renderResult } : { renderResult };
  });
  const aiReviewerSubcommand = createAiReviewerSlashCommand(() => aiReviewer.lastAuditPath());
  const activeSlashCommands = (): ReadonlyMap<string, SlashCommandDefinition> => {
    const map = new Map<string, SlashCommandDefinition>([["ai-reviewer", aiReviewerSubcommand]]);
    for (const [name, def] of listSlashCommands()) map.set(name, def);
    return map;
  };

  function sandboxFor(activePolicy: Policy, toolName: string, input: Record<string, unknown>, state: SessionState): SandboxPolicy {
    return state.enforcement.tool
      ? activePolicy.sandbox(toolName, input, state.rules)
      : activePolicy.defaultSandbox(state.rules);
  }

  let lastReviewContext: ExtensionContext | undefined;
  const maxHumanApprovals = 100;
  let humanApprovals: HumanApprovalRecord[] = [];
  let latestParentGrants: SessionGrant[] = [];
  let lastBaseSystemPromptOptions: BaseSystemPromptOptionsLike | undefined;
  let baseSystemPrompt: string | undefined;
  let basePiContextFiles: RepoRuleFile[] = [];
  let baseRepoRules: RepoRuleFile[] = [];
  let baseRepoRulesCwd: string | undefined;

  function snapshotBaseSystemPromptOptions(options: BaseSystemPromptOptionsLike): BaseSystemPromptOptionsLike {
    return {
      ...(options.customPrompt !== undefined ? { customPrompt: options.customPrompt } : {}),
      ...(options.selectedTools !== undefined ? { selectedTools: [...options.selectedTools] } : {}),
      ...(options.hiddenTools !== undefined ? { hiddenTools: [...options.hiddenTools] } : {}),
      ...(options.toolSnippets !== undefined ? { toolSnippets: { ...options.toolSnippets } } : {}),
      ...(options.toolGuidelines !== undefined ? {
        toolGuidelines: Object.fromEntries(
          Object.entries(options.toolGuidelines).map(([name, list]) => [name, [...list]]),
        ),
      } : {}),
      ...(options.promptGuidelines !== undefined ? { promptGuidelines: [...options.promptGuidelines] } : {}),
      ...(options.appendSystemPrompt !== undefined ? { appendSystemPrompt: options.appendSystemPrompt } : {}),
      ...(options.contextFiles !== undefined ? {
        contextFiles: options.contextFiles.map((file) => ({ path: file.path, content: file.content })),
      } : {}),
    };
  }

  function getLiveToolContext(): { activeToolNames?: string[]; allTools?: readonly BaseSystemPromptLiveToolInfo[] } {
    let activeToolNames: string[] | undefined;
    let allTools: readonly BaseSystemPromptLiveToolInfo[] | undefined;
    try {
      if (typeof pi.getActiveTools === "function") {
        const active = pi.getActiveTools();
        if (Array.isArray(active)) activeToolNames = [...active];
      }
    } catch {
      activeToolNames = undefined;
    }
    try {
      if (typeof pi.getAllTools === "function") {
        const all = pi.getAllTools();
        if (Array.isArray(all)) allTools = all as readonly BaseSystemPromptLiveToolInfo[];
      }
    } catch {
      allTools = undefined;
    }
    return {
      ...(activeToolNames !== undefined ? { activeToolNames } : {}),
      ...(allTools !== undefined ? { allTools } : {}),
    };
  }

  function applyBasePromptSnapshot(extracted: { systemPrompt?: string; contextFiles: RepoRuleFile[] }): void {
    baseSystemPrompt = extracted.systemPrompt;
    if (
      extracted.contextFiles.length !== basePiContextFiles.length ||
      extracted.contextFiles.some((file, index) =>
        file.path !== basePiContextFiles[index]?.path || file.content !== basePiContextFiles[index]?.content,
      )
    ) {
      basePiContextFiles = extracted.contextFiles;
      baseRepoRulesCwd = undefined;
    }
  }

  function extractBasePromptFromContext(
    ctx: ExtensionContext | undefined,
    allowRawFallback: boolean,
  ): { systemPrompt?: string; contextFiles: RepoRuleFile[] } | undefined {
    const liveTools = getLiveToolContext();
    if (lastBaseSystemPromptOptions) {
      return extractBaseSystemPromptFromOptions(lastBaseSystemPromptOptions, {
        ignoreForceSystemPrompt: true,
        ...liveTools,
      });
    }
    const getOptions = (ctx as { getSystemPromptOptions?: () => BaseSystemPromptOptionsLike | undefined } | undefined)?.getSystemPromptOptions;
    if (typeof getOptions === "function") {
      try {
        const options = getOptions.call(ctx);
        if (options && typeof options === "object") {
          return extractBaseSystemPromptFromOptions(options, {
            ignoreForceSystemPrompt: true,
            ...liveTools,
          });
        }
      } catch {
        // Fall back to raw system prompt only when allowed (session_start).
      }
    }
    if (!allowRawFallback) return undefined;
    let rawBaseSystemPrompt: string | undefined;
    try {
      rawBaseSystemPrompt = typeof ctx?.getSystemPrompt === "function" ? ctx.getSystemPrompt() : undefined;
    } catch {
      rawBaseSystemPrompt = undefined;
    }
    return extractBaseSystemPromptAndContextFiles(rawBaseSystemPrompt);
  }

  function refreshBaseRepoRules(cwd: string): RepoRuleFile[] {
    if (baseRepoRulesCwd === cwd) return baseRepoRules;
    baseRepoRules = discoverRepoRuleFiles(cwd, basePiContextFiles);
    baseRepoRulesCwd = cwd;
    return baseRepoRules;
  }

  function isHumanReviewerName(name: string): boolean {
    if (name === "pi2.nvim") return true;
    if (name === "ai-reviewer") return false;
    return listReviewers().get(name)?.isHuman === true;
  }

  function latestUserMessageIdFromContext(ctx: ExtensionContext | undefined): string | undefined {
    const manager = ctx?.sessionManager as {
      getBranch?: () => readonly unknown[];
      buildContextEntries?: () => readonly unknown[];
      getEntries?: () => readonly unknown[];
    } | undefined;
    if (!manager) return undefined;
    let entries: readonly unknown[] = [];
    try {
      if (typeof manager.getBranch === "function") entries = manager.getBranch() ?? [];
      else if (typeof manager.buildContextEntries === "function") entries = manager.buildContextEntries() ?? [];
      else if (typeof manager.getEntries === "function") entries = manager.getEntries() ?? [];
    } catch {
      return undefined;
    }
    for (let i = entries.length - 1; i >= 0; i--) {
      const entry = entries[i];
      if (!entry || typeof entry !== "object") continue;
      const rec = entry as Record<string, unknown>;
      const msg = (rec.type === "message" ? rec.message : rec) as Record<string, unknown> | undefined;
      if (msg && typeof msg === "object" && msg.role === "user") {
        return typeof rec.id === "string" ? rec.id : `user:${i}`;
      }
    }
    return undefined;
  }

  function decisionTargetSummary(event: PermissionDecisionEvent): string {
    let raw: string | undefined;
    switch (event.kind) {
      case "tool":
        raw = event.command ?? event.path ?? event.tool;
        break;
      case "sandbox.filesystem":
        raw = event.path ? `${event.access ?? "access"}:${event.path}` : event.tool;
        break;
      case "sandbox.network":
        raw = event.host ? (event.command ? `${event.host} (${event.command})` : event.host) : event.tool;
        break;
      case "sandbox.unixSockets":
        raw = event.socketPath ?? event.tool;
        break;
      case "sandbox.unauthenticatedSocksProxy":
        raw = event.endpoint ?? event.tool;
        break;
      case "userShell":
        raw = event.command;
        break;
      case "custom":
        raw = event.tool;
        break;
    }
    return sanitizeAuditText(raw, 200) ?? event.kind;
  }

  function formatActiveSessionGrants(grants: readonly SessionGrant[]): string[] {
    const out: string[] = [];
    const seen = new Set<string>();
    for (const grant of grants) {
      let label: string | undefined;
      if (grant.kind === "tool") {
        const subject = grant.key.subject
          ? `${grant.key.subject}${grant.key.glob ? `/${grant.key.glob}` : ""}`
          : undefined;
        label = subject ? `tool:${grant.key.tool}:${subject}` : `tool:${grant.key.tool}`;
      } else if (grant.kind === "network") {
        label = `network:${grant.key}`;
      } else if (grant.kind === "filesystem") {
        try {
          const items = JSON.parse(grant.key) as unknown;
          if (Array.isArray(items) && typeof items[0] === "string" && typeof items[3] === "string" && Array.isArray(items[4]) && typeof items[4][0] === "string") {
            const glob = items[5] === "*" || items[5] === "**" ? `/${items[5]}` : "";
            label = `filesystem:${items[3]}:${items[4][0]}${glob} (${items[0]})`;
          }
        } catch {
          // Ignore malformed grant keys.
        }
      }
      const sanitized = label ? sanitizeAuditText(label, 200) : undefined;
      if (sanitized && !seen.has(sanitized)) {
        seen.add(sanitized);
        out.push(sanitized);
        if (out.length >= 50) break;
      }
    }
    return out;
  }

  function recordHumanApproval(
    event: PermissionDecisionEvent,
    opts?: { skipHumanHistory?: boolean; humanReason?: string },
  ): void {
    if (opts?.skipHumanHistory) return;
    const isHuman =
      event.source === "ask" ||
      (event.source === "reviewer" && typeof event.reviewer === "string" && isHumanReviewerName(event.reviewer));
    if (!isHuman) return;
    const rawReason = opts?.humanReason ?? (event.source === "reviewer" ? event.reason : undefined);
    const reason = sanitizeAuditText(rawReason, 400);
    const scope = event.decision === "allow" ? (event.approvalScope ?? "once") : undefined;
    const afterUserMessageId = latestUserMessageIdFromContext(lastReviewContext);
    humanApprovals.push(Object.freeze({
      timestamp: event.timestamp,
      kind: event.kind,
      decision: event.decision,
      ...(scope ? { scope } : {}),
      target: decisionTargetSummary(event),
      ...(event.tool ? { tool: event.tool } : {}),
      ...(event.reviewer ? { reviewer: event.reviewer } : {}),
      ...(reason ? { reason } : {}),
      ...(afterUserMessageId ? { afterUserMessageId } : {}),
    }));
    if (humanApprovals.length > maxHumanApprovals) {
      humanApprovals.splice(0, humanApprovals.length - maxHumanApprovals);
    }
  }

  function makeReviewContext(ctx: ExtensionContext | undefined, cwd: string, signal?: AbortSignal, internal?: Record<string, unknown>): ReviewContext {
    if (ctx) lastReviewContext = ctx;
    const liveBasePrompt = extractBasePromptFromContext(ctx, false);
    if (liveBasePrompt) applyBasePromptSnapshot(liveBasePrompt);
    const sessionId = ctx?.sessionManager?.getSessionId?.();
    const activeGrants = formatActiveSessionGrants(isChild ? latestParentGrants : sessionState.grants);
    const repoRules = refreshBaseRepoRules(cwd);
    return {
      cwd,
      signal,
      hasUI: ctx?.hasUI ?? false,
      mode: ctx?.mode,
      ...(typeof sessionId === "string" ? { sessionId } : {}),
      ...(ctx?.sessionManager ? { sessionManager: ctx.sessionManager } : {}),
      ...(ctx?.model !== undefined ? { model: ctx.model } : {}),
      ...(ctx?.modelRegistry ? { modelRegistry: ctx.modelRegistry } : {}),
      ...(baseSystemPrompt ? { systemPrompt: baseSystemPrompt } : {}),
      ...(repoRules.length > 0 ? { repoRules: [...repoRules] } : {}),
      ...(humanApprovals.length > 0 ? { humanApprovals: [...humanApprovals] } : {}),
      ...(activeGrants.length > 0 ? { activeSessionGrants: activeGrants } : {}),
      ...(ctx?.hasUI ? {
        ui: {
          select: (title, options, opts) => ctx.ui.select(title, options, opts),
          notify: (message, level) => ctx.ui.notify(message, level),
          ...(typeof ctx.ui.setWidget === "function" ? { setWidget: ctx.ui.setWidget.bind(ctx.ui) } : {}),
          ...(typeof ctx.ui.setStatus === "function" ? { setStatus: ctx.ui.setStatus.bind(ctx.ui) } : {}),
        },
      } : {}),
      ...(internal ? { internal } : {}),
    };
  }

  function emitDecision(
    event: Omit<PermissionDecisionEvent, "timestamp" | "requestId"> & { requestId?: string },
    opts?: { skipHumanHistory?: boolean; humanReason?: string },
  ): void {
    const fullEvent: PermissionDecisionEvent = Object.freeze({
      ...event,
      requestId: event.requestId ?? randomUUID(),
      timestamp: Date.now(),
    });
    try {
      recordHumanApproval(fullEvent, opts);
    } catch {
      // Recording human approval history must never disrupt permission enforcement.
    }
    try {
      pi.events?.emit("pi-permission-groups:decision", fullEvent);
    } catch {
      // Observation listeners must never disrupt permission enforcement.
    }
  }

  function decisionFieldsFromRequest(request: ReviewRequest): Partial<PermissionDecisionEvent> {
    switch (request.kind) {
      case "tool":
        return { tool: request.tool, ...(request.toolCallId ? { toolCallId: request.toolCallId } : {}) };
      case "sandbox.filesystem":
        return {
          tool: request.tool,
          ...(request.toolCallId ? { toolCallId: request.toolCallId } : {}),
          ...(request.command ? { command: request.command } : {}),
          path: request.path,
          access: request.access,
          selection: request.selection,
        };
      case "sandbox.network":
        return {
          tool: request.tool,
          ...(request.toolCallId ? { toolCallId: request.toolCallId } : {}),
          ...(request.command ? { command: request.command } : {}),
          host: request.host,
          selection: request.selection,
        };
      case "sandbox.unixSockets":
        return {
          tool: request.tool,
          ...(request.toolCallId ? { toolCallId: request.toolCallId } : {}),
          ...(request.command ? { command: request.command } : {}),
          socketPath: request.socketPath,
          selection: request.selection,
        };
      case "sandbox.unauthenticatedSocksProxy":
        return {
          tool: request.tool,
          ...(request.toolCallId ? { toolCallId: request.toolCallId } : {}),
          ...(request.command ? { command: request.command } : {}),
          endpoint: request.endpoint,
          selection: request.selection,
        };
      case "userShell":
        return { command: request.command };
      case "custom":
        return { tool: request.type };
    }
  }

  async function resolveReviewTarget(
    current: Policy,
    initialAction: string,
    request: ReviewRequest,
    ctx: ExtensionContext | undefined,
    signal?: AbortSignal,
    _reevaluateSandbox?: (sandboxName: string) => string,
    internal?: Record<string, unknown>,
  ): Promise<{ outcome: "allow" | "ask"; reason?: string; reviewer?: string; applied?: boolean; appliedResult?: { content: { type: "text"; text: string }[]; details?: unknown } } | { outcome: "deny"; reason?: string; reviewer?: string }> {
    const action = initialAction;
    if (isReviewTarget(action, current)) {
      const res = await runReviewerChain(current, action, request, makeReviewContext(ctx, request.cwd, signal, internal));
      if (res.decision === "allow") {
        return { outcome: "allow", reason: res.reason, reviewer: res.reviewer, applied: res.applied, appliedResult: res.appliedResult };
      }
      if (res.decision === "deny") {
        return { outcome: "deny", reason: res.reason, reviewer: res.reviewer };
      }
      if (res.decision === "ask") {
        return {
          outcome: "ask",
          ...(res.reason ? { reason: res.reason, reviewer: res.reviewer } : {}),
        };
      }
      return { outcome: "deny" };
    }
    if (action === "allow") return { outcome: "allow" };
    if (action === "ask") return { outcome: "ask" };
    return { outcome: "deny" };
  }

  function syncAiReviewerWidget(ctx: ExtensionContext | undefined, activePolicy: Policy | undefined): void {
    let compiled: AiReviewerConfig | undefined;
    if (activePolicy) {
      for (const chain of activePolicy.reviewerChains.values()) {
        for (const step of chain.steps) {
          if (step.name === "ai-reviewer") {
            const cfg = step.config as AiReviewerConfig;
            if (!cfg.widgetAutoHide) {
              compiled = cfg;
              break;
            }
          }
        }
        if (compiled) break;
      }
    }
    if (ctx?.hasUI && compiled && !compiled.widgetAutoHide) {
      const reviewCtx = makeReviewContext(ctx, ctx.cwd);
      aiReviewerWidget.idle(reviewCtx, resolveAiReviewerDisplayModel(reviewCtx, compiled));
    } else {
      aiReviewerWidget.reset(ctx?.ui);
    }
  }

  function activatePolicy(next: (Policy & { approvalTimeoutMs: number }) | undefined, error?: string) {
    policy = next;
    policyError = error;
    approvalTimeoutMs = next?.approvalTimeoutMs ?? 0;
    _setActiveRuntimeState(policy, isChild ? undefined : sessionState.enforcement);
    _setReviewRunner(policy ? async (request: ReviewRequest, options?: ReviewOptions) => {
      const activePolicy = policy;
      if (!activePolicy) return { decision: "ask" };
      const combinedSignal = AbortSignal.any([sandboxSession.signal, ...(options?.signal ? [options.signal] : [])]);
      const startState = await liveState(combinedSignal);
      if (!startState || combinedSignal.aborted || policy !== activePolicy) {
        return { decision: "deny", reason: "Review cancelled due to permission state change." };
      }
      const requestId = request.requestId ?? randomUUID();
      const normalizedRequest: ReviewRequest = { ...request, requestId };
      const res = await runReviewerChain(activePolicy, options?.entry ?? "review", normalizedRequest, makeReviewContext(lastReviewContext, request.cwd, combinedSignal));
      if (combinedSignal.aborted || policy !== activePolicy) {
        return { decision: "deny", reason: "Review cancelled due to permission state change." };
      }
      const endState = await liveState(combinedSignal);
      if (!endState || endState.version !== startState.version || combinedSignal.aborted || policy !== activePolicy) {
        return { decision: "deny", reason: "Review cancelled due to permission state change." };
      }
      if (res.decision === "allow" || res.decision === "deny") {
        emitDecision({
          requestId,
          kind: normalizedRequest.kind,
          cwd: normalizedRequest.cwd,
          decision: res.decision,
          source: "reviewer",
          ...decisionFieldsFromRequest(normalizedRequest),
          ...(res.reviewer ? { reviewer: res.reviewer } : {}),
          ...(res.reason ? { reason: res.reason } : {}),
          ...(normalizedRequest.matchedPolicy ? { matchedPolicy: normalizedRequest.matchedPolicy } : {}),
        });
      }
      return res;
    } : undefined);
    syncAiReviewerWidget(lastReviewContext, policy);
  }

  function loadPolicyWithFallback(
    cwd: string,
    trusted: boolean,
    options?: { allowProjectLoosening?: ProjectLooseningOption; fallbackGlobalOnLooseningError?: boolean },
  ): Policy & { approvalTimeoutMs: number } {
    try {
      const loaded = loadPolicy(
        cwd,
        trusted,
        options?.allowProjectLoosening !== undefined ? { allowProjectLoosening: options.allowProjectLoosening } : undefined,
      );
      validatePolicySandboxBackend(loaded, cwd);
      return loaded;
    } catch (error) {
      if (error instanceof ProjectPolicyLooseningError && options?.fallbackGlobalOnLooseningError) {
        const fallback = loadPolicy(cwd, false);
        validatePolicySandboxBackend(fallback, cwd);
        return fallback;
      }
      throw error;
    }
  }

  function reloadPolicy(
    cwd: string,
    trusted: boolean,
    notify?: (msg: string) => void,
    options?: { allowProjectLoosening?: ProjectLooseningOption; fallbackGlobalOnLooseningError?: boolean },
  ): (Policy & { approvalTimeoutMs: number }) | undefined {
    lastPolicyContext = {
      cwd,
      trusted,
      allowProjectLoosening: trusted ? (options?.allowProjectLoosening ?? false) : false,
      fallbackGlobalOnLooseningError: trusted && options?.fallbackGlobalOnLooseningError === true,
    };
    try {
      const loaded = loadPolicyWithFallback(cwd, trusted, options);
      activatePolicy(loaded);
      return loaded;
    } catch (error) {
      const message = `Unable to load permission policy: ${error instanceof Error ? error.message : String(error)}`;
      activatePolicy(undefined, message);
      notify?.(message);
      return undefined;
    }
  }

  pi.events?.on("pi-permission-groups:register", (payload: unknown) => {
    if (lastPolicyContext && (canonicalAuthority.leases.size || canonicalCalls.size)) {
      throw new Error(pendingCanonical);
    }
    let reloaded: (Policy & { approvalTimeoutMs: number }) | undefined;
    _registerEventPayload(payload, lastPolicyContext ? () => {
      const context = lastPolicyContext!;
      reloaded = loadPolicyWithFallback(context.cwd, context.trusted, {
        allowProjectLoosening: context.allowProjectLoosening,
        fallbackGlobalOnLooseningError: context.fallbackGlobalOnLooseningError,
      });
    } : undefined);
    if (reloaded) {
      closeFffWorkers();
      sessionState = { ...sessionState, version: randomUUID() };
      syncCanonicalVersion();
      activatePolicy(reloaded);
    }
  });

  const trustedSearchOwner = captureSearchTrust();
  const nativeCalls = new Map<string, NativeGuard>();
  const callVersions = new Map<string, { version: string; calledName: string; input?: string; policy?: Policy }>();
  const previews = deferToolPreviews(pi, (id) => { nativeCalls.delete(id); shellApprovals.delete(id); callVersions.delete(id); });
  function newSession(cwd: string): SessionState {
    return { enforcement: { tool: true, filesystem: true, network: true },
      epoch: randomUUID(), version: randomUUID(), rules: emptySessionRules(cwd), grants: [] };
  }
  let sessionState = newSession(process.cwd());
  let policy: Policy | undefined;
  let sandboxSession = new AbortController();
  const fffWorkers = new Map<SearchTool, { key: string; owner: string; worker: ReturnType<typeof startCompanionWorker> }>();
  function closeFffWorkers() {
    for (const { worker } of fffWorkers.values()) worker.close();
    fffWorkers.clear();
  }
  const shellApprovals = new Map<string, { version: string; calledName: string; input: string; cwd: string; approved: boolean; policy?: Policy; sandboxTarget?: string }>();
  let policyError: string | undefined;
  let approvalTimeoutMs = 0;
  const approvedDiffs = new Set<string>();
  const isEnvChild = process.env.PI_SUBAGENT_CHILD === "1";
  const envParent = isEnvChild ? process.env.PI_SUBAGENT_PARENT_SESSION : undefined;
  let isChild = isEnvChild;
  let parent: string | undefined = envParent;
  let pi2Subsession = false;
  let currentSessionId: string | undefined;
  let currentSessionFile: string | undefined;
  const isPi2Subsession = (isPi2: boolean) =>
    isPi2 && process.argv.some((arg) => /(?:^|[/\\])subagent-child\.ts$/.test(arg));
  function syncWidgetRelay() {
    const activeParent = parent;
    activeAiReviewerWidgetRelay = isChild && activeParent
      ? (widgetEvent) => { void notifyAiReviewerWidget(activeParent, route(), widgetEvent); }
      : undefined;
  }
  let pendingProjectLooseningTask: Promise<void> | undefined;
  const canRequestApproval = (ctx: ExtensionContext, state: SessionState) => isChild
    ? Boolean(parent) && !state.approvalUnavailable : ctx.hasUI;
  let aliases: string[] = [];
  let stopRelay: (() => void) | undefined;
  let permissionTail = Promise.resolve();
  let canonicalAuthority = newCanonicalAuthority();
  let transitionClosed = false;
  let deferredCanonicalReset = false;
  // Pair all lifecycle starts and ends for a key before releasing any leases
  // under it; even a distinct, blocked call can have the same reported ID.
  let canonicalCalls: CanonicalCalls = new Map();
  const canonicalKey = (event: Pick<ToolCallEvent, "toolName" | "toolCallId" | "parentToolCallId">) =>
    JSON.stringify([event.toolName, event.toolCallId, event.parentToolCallId]);

  pi.on("tool_execution_start", (event) => {
    if (!isLeasedOriginal(event.toolName)) return;
    const key = canonicalKey(event);
    const call = canonicalCalls.get(key);
    if (call) call.pending++;
    else canonicalCalls.set(key, { pending: 1, releases: [] });
  });
  pi.on("tool_execution_end", async (event) => {
    const key = canonicalKey(event);
    const call = canonicalCalls.get(key);
    if (!call || --call.pending > 0) return;
    canonicalCalls.delete(key);
    await Promise.all(call.releases.map((release) => release()));
  });

  function canonicalTransition(ctx: ExtensionContext) {
    // This check and the gate close are synchronous; no relay acquisition can
    // interleave. A veto here leaves admission unchanged.
    if (canonicalAuthority.leases.size || (isChild && canonicalCalls.size)) {
      ctx.ui.notify(pendingCanonical, "warning");
      return { cancel: true };
    }
    transitionClosed = true;
    canonicalVersion(canonicalAuthority);
  }
  pi.on("session_before_switch", (_event, ctx) => canonicalTransition(ctx));
  pi.on("session_before_fork", (_event, ctx) => canonicalTransition(ctx));

  function queue<T>(work: () => Promise<T>): Promise<T> {
    const decision = permissionTail.then(work);
    permissionTail = decision.then(() => {}, () => {});
    return decision;
  }

  function route(previous: string[] = []) {
    return aliases[0] ? [...previous, aliases[0]] : previous;
  }

  async function liveState(signal?: AbortSignal, previous?: string[]) {
    if (signal?.aborted || sandboxSession.signal.aborted) return;
    const sessionSignal = sandboxSession.signal;
    const activeSignal = signal ? AbortSignal.any([sessionSignal, signal]) : sessionSignal;
    if (isEnvChild) {
      if (!parent) return;
      const parentState = await requestSessionState(parent, route(previous), activeSignal);
      if (!sessionSignal.aborted) {
        if (parentState) latestParentGrants = [...parentState.grants];
        _setActiveRuntimeState(policy, parentState ? parentState.enforcement : null);
      }
      return sessionSignal.aborted ? undefined : parentState;
    }
    if (pi2Subsession) {
      if (parent) {
        const parentState = await requestSessionState(parent, route(previous), activeSignal);
        if (parentState) {
          isChild = true;
          latestParentGrants = [...parentState.grants];
          syncWidgetRelay();
          if (!sessionSignal.aborted) _setActiveRuntimeState(policy, parentState.enforcement);
          return sessionSignal.aborted ? undefined : parentState;
        }
      }
      const candidates = discoverPi2SubsessionParents(currentSessionId, currentSessionFile);
      for (const candidate of candidates) {
        if (candidate === parent) continue;
        if (activeSignal.aborted) return;
        const parentState = await requestSessionState(candidate, route(previous), activeSignal);
        if (parentState) {
          parent = candidate;
          isChild = true;
          latestParentGrants = [...parentState.grants];
          syncWidgetRelay();
          if (!sessionSignal.aborted) _setActiveRuntimeState(policy, parentState.enforcement);
          return sessionSignal.aborted ? undefined : parentState;
        }
      }
      if (isChild) {
        if (!sessionSignal.aborted) _setActiveRuntimeState(policy, null);
        return;
      }
    }
    if (deferredCanonicalReset && canonicalAuthority.leases.size) return;
    deferredCanonicalReset = false;
    syncCanonicalVersion();
    return sessionState;
  }

  function syncCanonicalVersion() {
    canonicalVersion(canonicalAuthority, !transitionClosed && !deferredCanonicalReset && !sandboxSession.signal.aborted
      ? sessionState.version : undefined);
    _setActiveRuntimeState(policy, isChild ? undefined : sessionState.enforcement);
  }

  async function admitCanonical(event: ToolCallEvent, state: SessionState, signal: AbortSignal): Promise<boolean> {
    if (signal.aborted || typeof event.toolCallId !== "string" || !event.toolCallId) return false;
    const key = canonicalKey(event);
    const call = canonicalCalls.get(key);
    // Pi emits a start for top-level and nested calls, and emits an end even
    // when a prepared call is blocked by a later hook or never launches.
    if (!call) return false;
    const token = randomUUID();
    let release: () => void | Promise<void>;
    if (transitionClosed) return false;
    if (isChild) {
      const endpoint = state.canonicalAuthority;
      if (!endpoint || state.canonicalAdmissionClosed) return false;
      const request = { type: "canonical-acquire" as const, token, version: state.version };
      release = () => releaseRemoteCanonical(endpoint, token, state.version);
      let acquired = await requestCanonicalLease(endpoint, request);
      if (acquired === undefined && !signal.aborted) acquired = await requestCanonicalLease(endpoint, request);
      if (acquired !== true || signal.aborted || transitionClosed) {
        if (acquired !== false) await release();
        return false;
      }
    } else {
      if (canonicalAuthority.version !== state.version) return false;
      const authority = canonicalAuthority;
      authority.leases.add(token);
      release = () => { authority.leases.delete(token); };
    }
    if (canonicalCalls.get(key) !== call) { await release(); return false; }
    call.releases.push(release);
    return true;
  }

  async function requireState(signal?: AbortSignal) {
    const active = AbortSignal.any([sandboxSession.signal, ...(signal ? [signal] : [])]);
    const state = await liveState(active);
    active.throwIfAborted();
    if (!state) throw new Error(unavailableParent);
    return state;
  }

  function addGrant(version: string, grant: SessionGrant) {
    const layer = grant.kind === "socksListener" || grant.kind === "unixSocket" ? "network" : grant.kind;
    if (isChild || sandboxSession.signal.aborted || !sessionState.enforcement[layer] || sessionState.version !== version) return false;
    if (!sessionState.grants.some((entry) => JSON.stringify(entry) === JSON.stringify(grant))) {
      sessionState.grants.push(grant);
      closeFffWorkers();
    }
    return true;
  }

  function addGrants(version: string, grants: readonly SessionGrant[]) {
    return grants.length > 0 && grants.every((grant) => addGrant(version, grant));
  }

  async function sandboxApproval(ctx: ExtensionContext, state: SessionState, kind: "read" | "write" | "network" | "unixSocket" | "unauthenticatedSocksProxy", target: string,
    scope: ApprovalScope, signal: AbortSignal, validate: () => Promise<boolean>, context?: { reason?: string; command?: string },
    filesystemCapabilities?: FilesystemPromptCapabilities, reviewNote?: ReviewNote): Promise<{ approved: "once" | "session"; readWrite?: true } | { denialReason: string } | undefined> {
    if (signal.aborted) return;
    const current = policy;
    const event: PermissionCall = { toolName: `sandbox ${kind}`,
      input: { ...(scope.kind === "filesystem" || scope.kind === "unixSocket" || scope.kind === "socksListener" ? { tool: scope.tool } : {}), target, ...context }, toolCallId: randomUUID() };
    const request: ApprovalRequest = { cwd: ctx.cwd, tool: event.toolName, input: event.input, scope, version: state.version, sessionDescription: "",
      ...(filesystemCapabilities ? { filesystemCapabilities } : {}), ...(reviewNote ? { reviewNote } : {}) };
    const candidate = scopedGrantInfo(request);
    if (!candidate) return;
    const isPi2 = ctx.mode === "rpc" && Boolean(process.env.PI_NVIM_SCOPE_FILE);
    if (isChild) {
      const reply = parent && await requestScopedApproval(parent, { ...request, route: route() }, approvalTimeoutMs, signal);
      if (typeof reply === "object" && "denialReason" in reply) return reply;
      const commit = typeof reply === "object" && "commit" in reply ? reply.commit : undefined;
      const readWrite = (reply === "Allow read/write" || (typeof reply === "object" && "readWrite" in reply && reply.readWrite === true))
        ? true as const : undefined;
      if ((reply !== "Allow" && reply !== "Allow read/write" && !commit) || signal.aborted || !await validate() || signal.aborted) return;
      if (reply === "Allow" || reply === "Allow read/write") return { approved: "once", ...(readWrite ? { readWrite } : {}) };
      if (commit) {
        if (!await commit() || signal.aborted) return;
        // A successful relay acknowledgment can arrive after the authority has changed.
        const latest = await liveState(signal);
        if (latest?.version === state.version && policy === current && !signal.aborted) {
          return { approved: "session", ...(readWrite ? { readWrite } : {}) };
        }
      }
      return;
    }
    const choice = ctx.hasUI ? await selectPermission(ctx, event, isPi2, candidate.description, candidate.choices, undefined,
      { cwd: ctx.cwd, signal, timeout: approvalTimeoutMs || undefined, ...(reviewNote ? { reviewNote } : {}) }) : undefined;
    if (choice && "denialReason" in choice) return choice;
    if (choice?.action.kind === "denyWithReason" && !signal.aborted) {
      const reason = (await ctx.ui.input(`Reason for denying \`${singleLine(event.toolName)}\``, undefined,
        { signal, timeout: approvalTimeoutMs || undefined }))?.trim();
      if (reason && !signal.aborted) return { denialReason: reason };
      return;
    }
    if (!choice || (choice.action.kind !== "allow" && choice.action.kind !== "session") || signal.aborted || !await validate() || signal.aborted) return;
    const readWrite = choice.action.readWrite ? true as const : undefined;
    if (choice.action.kind === "allow") return { approved: "once", ...(readWrite ? { readWrite } : {}) };
    const grants = candidate.grantsFor(choice.action);
    if (grants && addGrants(state.version, grants)) return { approved: "session", ...(readWrite ? { readWrite } : {}) };
  }

  function takeCallVersion(id: string, state: SessionState, calledName: string, input: Record<string, unknown>) {
    const approval = callVersions.get(id);
    callVersions.delete(id);
    if (approval && (approval.version !== state.version || approval.policy !== policy)) {
      throw new Error("Permission state changed before tool execution.");
    }
    if (approval && (approval.calledName !== calledName || (approval.input !== undefined && approval.input !== JSON.stringify(input)))) {
      throw new Error(`Tool arguments changed before ${calledName} execution.`);
    }
    return approval?.version;
  }

  async function takeNativeGuard(id: string, tool: "read" | "write" | "edit", calledName: string, input: Record<string, unknown>, cwd: string, signal?: AbortSignal): Promise<{ guard: NativeGuard; state: SessionState } | undefined> {
    const grant = nativeCalls.get(id);
    nativeCalls.delete(id);
    const state = await requireState(signal);
    const version = takeCallVersion(id, state, calledName, input);
    if (grant) {
      if (!version || !confinedRouteAvailable(tool, calledName) || (calledName !== tool && !state.enforcement.filesystem)) {
        throw new Error(`No current authorization for guarded ${calledName}.`);
      }
      if (grant.cwd !== canonicalCwd(cwd) || (grant.input !== undefined && grant.input !== JSON.stringify(input)) ||
          nativeSubject(tool, input, state.enforcement.filesystem) !== grant.subject) throw new Error(`Sandbox path changed for ${tool}.`);
      if (grant.approvedResult) return { guard: grant, state };
      await grant.check(undefined, undefined, state);
      return { guard: grant, state };
    }
    if (input.sandboxAccess !== undefined) throw new Error(`No current sandboxAccess approval for ${tool}.`);
    if (calledName !== tool) throw new Error(`No current sandbox approval for ${calledName}.`);
    requireCheckedOwner(tool, version);
    const action = state.enforcement.tool ? policy?.(tool, withoutSandboxAccess(input), state.rules) : undefined;
    if (action === "allow" || (!state.enforcement.filesystem && (!state.enforcement.tool || action === "ask"))) return;
    throw new Error(`No current sandbox approval for ${tool}.`);
  }

  const checkedToolParameters = new Map<string, TSchema>();
  const installCheckedTools: (() => void)[] = [];
  function registerCheckedTool<T extends TSchema, Details>(definition: ToolDefinition<T, Details>) {
    const { name } = definition;
    const parameters = withSandboxAccess(definition.parameters, { shell: isShellTool(name) });
    installCheckedTools.push(() => {
      if (toolInfo(name)?.sourceInfo?.source !== "builtin") return;
      checkedToolParameters.set(name, parameters);
      pi.registerTool({ ...definition, parameters, defaultActive: false });
    });
  }

  const stockRead = createReadToolDefinition(process.cwd());
  async function executeRead(calledName: string, ...[id, params, signal, onUpdate, ctx]: Parameters<typeof stockRead.execute>) {
    const guarded = await takeNativeGuard(id, "read", calledName, params, ctx.cwd, signal);
    const options = guarded && { operations: {
      async access(path: string) { await guarded.guard.check(path, undefined, guarded.state); await access(path, constants.R_OK); },
      async readFile(path: string) { await guarded.guard.check(path, undefined, guarded.state); return readFile(path); },
      async detectImageMimeType(path: string) { await guarded.guard.check(path, undefined, guarded.state); return detectSupportedImageMimeTypeFromFile(path); },
      async *createReadStream(path: string, { signal }: { signal?: AbortSignal }) {
        await guarded.guard.check(path, undefined, guarded.state);
        yield* createReadStream(path, { signal });
      },
    } };
    return createReadToolDefinition(ctx.cwd, options).execute(id, withoutSandboxAccess(params), signal, onUpdate, ctx);
  }
  registerCheckedTool({ ...stockRead, execute: (...args) => executeRead("read", ...args) });
  const stockWrite = createWriteToolDefinition(process.cwd());
  async function executeWrite(calledName: string, ...[id, params, signal, onUpdate, ctx]: Parameters<typeof stockWrite.execute>) {
    const guarded = await takeNativeGuard(id, "write", calledName, params, ctx.cwd, signal);
    if (guarded?.guard.approvedResult) return { content: guarded.guard.approvedResult.content, details: undefined };
    return (guarded ? guardedWrite(ctx.cwd, guarded.guard, guarded.state) : createWriteToolDefinition(ctx.cwd)).execute(id, withoutSandboxAccess(params), signal, onUpdate, ctx);
  }
  registerCheckedTool({ ...stockWrite, execute: (...args) => executeWrite("write", ...args) });
  const stockEdit = createEditToolDefinition(process.cwd());
  async function executeEdit(calledName: string, ...[id, params, signal, onUpdate, ctx]: Parameters<typeof stockEdit.execute>) {
    const guarded = await takeNativeGuard(id, "edit", calledName, params, ctx.cwd, signal);
    if (guarded?.guard.approvedResult) return { content: guarded.guard.approvedResult.content, details: guarded.guard.approvedResult.details };
    return (guarded ? guardedEdit(ctx.cwd, guarded.guard, guarded.state) : createEditToolDefinition(ctx.cwd)).execute(id, withoutSandboxAccess(params), signal, onUpdate, ctx);
  }
  registerCheckedTool({ ...stockEdit, execute: (...args) => executeEdit("edit", ...args) });
  const stockLs = createLsToolDefinition(process.cwd());
  registerCheckedTool({ ...stockLs, execute: (id, params, signal, update, ctx) => executeLs("ls", id, params, signal, update, ctx) });
  const registeredAliases = new Map<string, { parameters: ToolInfo["parameters"]; sourceParameters: ToolInfo["parameters"]; owner?: string }>();
  const companionOwner = (tool: ConfinedTool, registry = pi.getAllTools()) => {
    if (tool !== "grep" && tool !== "find" && !isFffTool(tool)) return;
    const info = registry.find(({ name }) => name === tool);
    if (!info || info.sourceInfo?.source === "builtin" || ownsTool(info, checkedToolParameters.get(tool))) return;
    return trustedSearchOwner(tool, info, sessionState.rules.cwd);
  };
  let pi2RpcSession = false;
  const omittedRunAliases = new Set<string>();
  function needsPi2Companion(tool: ConfinedTool, registry: ToolInfo[]): boolean {
    if (tool !== "grep" && tool !== "find") return false;
    const info = registry.find(({ name }) => name === tool);
    if (trustedSearchOwner.recognizesPi2(info)) return true;
    const source = info?.sourceInfo;
    // In RPC an allowlist can hide the implementation from the registry.
    // Missing ownership and a Pi2-looking owner are reasons to withhold stock, not proof of trust.
    return pi2RpcSession && (!info || (source?.source === "cli" && source.scope === "temporary" && isAbsolute(source.path) &&
      basename(source.path) === "search-tools.ts" && basename(dirname(source.path)) === "extensions"));
  }
  const autoSelectedAliases = new Set<string>();
  let offeredRunAliases: readonly string[] | undefined;
  function ownsTool(info: ToolInfo | undefined, parameters: TSchema | undefined): boolean {
    if (!info || !parameters || info.parameters !== parameters || !isAbsolute(info.sourceInfo?.path ?? "")) return false;
    try { return realpathSync(info.sourceInfo.path) === selfPath; } catch { return false; }
  }

  function ownsAlias(info: ToolInfo | undefined): boolean {
    return ownsTool(info, info && registeredAliases.get(info.name)?.parameters);
  }
  const toolInfo = (name: string) => pi.getAllTools().find((info) => info.name === name);
  const checkedOwner = (name: string) => ownsTool(toolInfo(name), checkedToolParameters.get(name));
  function requireCheckedOwner(name: string, version: string | undefined) {
    if (!version || !checkedOwner(name)) throw new Error(`No current authorization for guarded ${name}.`);
  }
  function requireStockRoute(name: string, version: string | undefined, input: Record<string, unknown>) {
    requireCheckedOwner(name, version);
    if (input.sandboxAccess !== undefined) throw new Error("Sandbox enforcement is not active for sandboxAccess.");
  }
  function confinedRouteAvailable(tool: ConfinedTool, calledName: string): boolean {
    return calledName === tool ? checkedOwner(tool) : aliasAvailable(tool);
  }
  function foreignToolOwner(info: ToolInfo | undefined): string | undefined {
    const source = info?.sourceInfo;
    if (!info || !source?.path || !source.source || source.source === "builtin" ||
        ownsTool(info, checkedToolParameters.get(info.name))) return;
    return JSON.stringify([source.path, source.source, source.scope, source.origin]);
  }

  function registeredRouteSchema(route: string): string | undefined {
    const info = toolInfo(route);
    if (!info || !(ownsAlias(info) || ownsTool(info, checkedToolParameters.get(route)))) return;
    return JSON.stringify(info.parameters);
  }

  function sandboxRetryGuidance(tool: ConfinedTool, calledName: string, state: SessionState, ctx: ExtensionContext): string {
    const active = pi.getActiveTools();
    const alias = sandboxAlias(tool);
    const route = active.includes(calledName) && confinedRouteAvailable(tool, calledName) ? calledName
      : active.includes(alias) && aliasAvailable(tool) ? alias : undefined;
    const schema = route && registeredRouteSchema(route);
    const caution = "Check for partial side effects before retrying. This call is never retried automatically.";
    if (!route || !schema) return `${caution} No trusted sandbox retry route is currently available.`;
    const shell = isShellTool(tool);
    const constraint = isFffTool(tool) ? " Request only reads inside the workspace and restart without a cursor." : "";
    const layerActive = shell ? (state.enforcement.filesystem || state.enforcement.network) : state.enforcement.filesystem;
    const availability = !layerActive
      ? (shell ? " Sandbox enforcement must be enabled to use sandboxAccess." : " Filesystem enforcement must be enabled to use sandboxAccess.")
      : !canRequestApproval(ctx, state) ? " Ask requests require an approval UI, which is unavailable in this session." : "";
    const retryTarget = route === calledName ? `explicitly retry ${route}` : `call ${route} instead`;
    const body = shell
      ? `${caution} If safe and the failure is addressable by sandbox access, ${retryTarget} with sandboxAccess (filesystem, unixSockets, and/or unauthenticatedSocksProxy). ` +
        "For filesystem use exact literal paths and read/write kind; for unixSockets and unauthenticatedSocksProxy always provide a concrete reason. " +
        "Policy still applies: denied access cannot be approved, and ask access requires extension approval."
      : `${caution} If safe and the failure is addressable by filesystem access, ${retryTarget} with sandboxAccess.filesystem. ` +
        "Use an independently known exact literal path and access kind. " +
        "Policy still applies: denied access cannot be approved, and ask access requires extension approval. Do not guess a path.";
    return body + constraint + availability + (pi2RpcSession && tool === "bash" && route === alias ? ` ${pi2BashReminder}` : "") +
      `\nRegistered parameter schema for ${route}: ${schema}`;
  }

  function appendSandboxRetryGuidance(error: unknown, tool: ConfinedTool, calledName: string,
    state: SessionState, ctx: ExtensionContext): void {
    if (!(error instanceof SandboxExecutorError || error instanceof SandboxFilesystemPolicyError || error instanceof SandboxBackendError)) return;
    if (!(error instanceof SandboxExecutorError)) error.message = sandboxFailureDiagnostic(error);
    error.message += `\n\n${sandboxRetryGuidance(tool, calledName, state, ctx)}`;
  }

  function aliasUnavailableReason(tool: ConfinedTool, state: SessionState): string | undefined {
    const alias = sandboxAlias(tool);
    if (!sandboxLayerActive(tool, state)) {
      return `${alias} is not available because sandbox enforcement is disabled for ${tool}. Use ${tool} instead.`;
    }
    const registry = pi.getAllTools();
    const owner = companionOwner(tool, registry)?.identity;
    if (needsPi2Companion(tool, registry) && owner === undefined) {
      return `Cannot use ${alias}: the Pi2 search companion could not be verified. No stock replacement was run.`;
    }
    if (isFffTool(tool) && owner === undefined) {
      return `${alias} is not available: the FFF search companion could not be verified.`;
    }
    if (omittedRunAliases.has(alias)) {
      return `${alias} is not available because it was omitted from this run's active tool list.`;
    }
    if (!ownsAlias(registry.find(({ name }) => name === alias))) {
      return `${alias} is not available because its registration is not owned by this extension.`;
    }
    if (owner !== registeredAliases.get(alias)?.owner) {
      return `${alias} is not available because its companion owner changed.`;
    }
    const selection = pi.getActiveTools();
    if (!selection.includes(alias)) {
      return `${alias} is not available because it is not in the active tool list.`;
    }
    if (autoSelectedAliases.has(alias) && !selection.includes(tool)) {
      return `${alias} is not available because its canonical tool ${tool} is not in the active tool list.`;
    }
  }

  function aliasAvailable(tool: ConfinedTool): boolean {
    const alias = sandboxAlias(tool);
    if (omittedRunAliases.has(alias)) return false;
    const registry = pi.getAllTools();
    const owner = companionOwner(tool, registry)?.identity;
    const selection = pi.getActiveTools();
    const selected = selection.includes(alias) && (!autoSelectedAliases.has(alias) || selection.includes(tool));
    return selected && (owner !== undefined || (!isFffTool(tool) && !needsPi2Companion(tool, registry))) &&
      owner === registeredAliases.get(alias)?.owner &&
      ownsAlias(registry.find(({ name }) => name === alias));
  }

  function registerAlias<T extends TSchema, Details>(tool: ConfinedTool, definition: ToolDefinition<T, Details>, owner?: string) {
    const name = sandboxAlias(tool);
    const sourceParameters = definition.parameters;
    const parameters = withSandboxAccess(sourceParameters, { shell: isShellTool(tool) });
    registeredAliases.set(name, { parameters, sourceParameters, owner });
    pi.registerTool({ ...definition, parameters, name, label: name, defaultActive: false, promptGuidelines: undefined,
      prepareLoadout(loadout) {
        if (!autoSelectedAliases.has(name)) return;
        if (!loadout.declared.some((entry) => entry.name === tool)) return { hiddenDeclarations: [name] };
      },
    });
  }

  function reconcileAliases(selected: string[]): string[] {
    let registry = pi.getAllTools();
    const available = new Set<string>();
    for (const tool of confinedTools) {
      const name = sandboxAlias(tool);
      if (omittedRunAliases.has(name) || (tool === "powershell" && !findSandboxPowerShell())) continue;
      const original = registry.find((entry) => entry.name === tool);
      const originalSelected = original !== undefined && selected.includes(tool);
      const current = registry.find((entry) => entry.name === name);
      const owner = companionOwner(tool, registry);
      const identity = owner?.identity;
      if (!owner && (isFffTool(tool) || needsPi2Companion(tool, registry))) continue;
      const registered = registeredAliases.get(name);
      if ((!current || ownsAlias(current)) && (!registered || registered.owner !== identity ||
          (owner && original?.parameters !== registered.sourceParameters))) {
        if (tool === "bash") registerAlias(tool, bashAliasDefinition);
        else if (tool === "ls") registerAlias(tool, lsAliasDefinition);
        else if (tool === "read") registerAlias(tool, { ...stockRead, execute: (...args) => executeRead("sandbox_read", ...args) });
        else if (tool === "write") registerAlias(tool, { ...stockWrite, execute: (...args) => executeWrite("sandbox_write", ...args) });
        else if (tool === "edit") registerAlias(tool, { ...stockEdit, execute: (...args) => executeEdit("sandbox_edit", ...args) });
        else if (tool === "powershell") registerAlias(tool, powerShellAliasDefinition);
        else if (owner && original && (tool === "grep" || tool === "find" || isFffTool(tool))) registerAlias(tool, {
          name: tool, label: tool, parameters: original.parameters,
          description: `${original.description} Runs in an OS-confined worker. Denied filenames and counts may still be visible.` +
            (isFffTool(tool) ? " The entire current workspace is indexed; use workspace-relative path constraints." +
              (process.platform === "darwin" ? " Reuse the same arguments with a reusable cursor." : " Returned cursors are not reusable.") : ""),
          execute: (id, params, signal, _update, ctx) => {
            if (!isRecord(params)) throw new Error("Invalid confined search arguments.");
            return executeCompanion(tool, owner, id, params, signal, ctx);
          },
        }, owner.identity);
        else if (tool === "grep") registerAlias(tool, grepAliasDefinition);
        else if (tool === "find") registerAlias(tool, findAliasDefinition);
        registry = pi.getAllTools();
      }
      // Pi can activate an explicitly allowlisted alias as soon as it is registered.
      const aliasSelected = pi.getActiveTools().includes(name);
      if (!aliasSelected) autoSelectedAliases.delete(name);
      if (ownsAlias(registry.find((entry) => entry.name === name)) &&
          (originalSelected || (aliasSelected && !autoSelectedAliases.has(name)))) {
        if (!aliasSelected) autoSelectedAliases.add(name);
        available.add(name);
      }
    }
    const next = selected.filter((name) => !confinedTools.some((tool) => sandboxAlias(tool) === name) || available.has(name));
    for (const name of available) if (!next.includes(name)) next.push(name);
    return next;
  }

  function syncAliases() {
    const next = reconcileAliases(pi.getActiveTools());
    const active = pi.getActiveTools();
    if (next.some((name, i) => name !== active[i]) || next.length !== active.length) pi.setActiveTools(next);
    for (const name of autoSelectedAliases) if (!next.includes(name)) autoSelectedAliases.delete(name);
    for (const [tool, { worker, owner }] of fffWorkers) {
      if (worker.closed || !aliasAvailable(tool) || companionOwner(tool)?.identity !== owner) {
        worker.close();
        fffWorkers.delete(tool);
      }
    }
  }

  const sandboxPromptSectionName = "pi-permission-groups";
  function buildSandboxOverridePromptSection(state: SessionState): string | undefined {
    const activeTools = pi.getActiveTools();
    const registry = pi.getAllTools();
    const redirected: { tool: ConfinedTool; alias: string; isFff: boolean }[] = [];
    for (const tool of confinedTools) {
      if (!activeTools.includes(tool) || !sandboxLayerActive(tool, state)) continue;
      const info = registry.find((entry) => entry.name === tool);
      if (foreignToolOwner(info) === undefined || !aliasAvailable(tool)) continue;
      redirected.push({ tool, alias: sandboxAlias(tool), isFff: isFffTool(tool) });
    }
    if (redirected.length === 0) return undefined;
    const lines = [
      "Sandbox enforcement is active for the following tools overridden by third-party extensions. Call the sandbox alias directly instead of the original tool:",
      ...redirected.map(({ tool, alias }) => `- Use \`${alias}\` instead of \`${tool}\`.`),
    ];
    if (state.enforcement.filesystem || state.enforcement.network) {
      const hasShell = redirected.some(({ tool }) => isShellTool(tool));
      if (hasShell && state.enforcement.filesystem && state.enforcement.network) {
        lines.push(
          "If an operation requires sandbox permissions beyond what the active policy allows, pass the `sandboxAccess` parameter (`filesystem` with exact literal paths and `read`/`write`, and on shell tools `unixSockets` or `unauthenticatedSocksProxy` with a required `reason`).",
        );
      } else if (hasShell && state.enforcement.network) {
        lines.push(
          "If a shell operation requires Unix socket or unauthenticated SOCKS proxy access beyond what the active policy allows, pass the `sandboxAccess` parameter (`unixSockets` or `unauthenticatedSocksProxy` with a required `reason`).",
        );
      } else if (state.enforcement.filesystem) {
        lines.push(
          "If an operation requires filesystem access permission beyond what the active sandbox policy already allows, you MUST pass the `sandboxAccess` parameter (`sandboxAccess.filesystem`) with exact literal paths and access kinds (`read` or `write`).",
        );
      }
      if (state.enforcement.filesystem && redirected.some(({ isFff }) => isFff)) {
        lines.push("For FFF aliases (`sandbox_fffind`, `sandbox_ffgrep`, `sandbox_fff-multi-grep`), `sandboxAccess.filesystem` supports only `read` entries inside the current workspace.");
      }
    }
    return lines.join("\n");
  }

  const sandboxPromptSectionTag = /(?:\r?\n){0,2}<pi-permission-groups>[\s\S]*?<\/pi-permission-groups>/g;
  function setSandboxPromptSection(
    options: { sections?: Record<string, string>; forceSystemPrompt?: string },
    section: string | undefined,
  ) {
    options.sections ??= {};
    if (section === undefined) delete options.sections[sandboxPromptSectionName];
    else options.sections[sandboxPromptSectionName] = section;
    if (options.forceSystemPrompt !== undefined) {
      const stripped = options.forceSystemPrompt.replace(sandboxPromptSectionTag, "");
      options.forceSystemPrompt = section === undefined
        ? stripped
        : `${stripped}\n\n<${sandboxPromptSectionName}>\n${section}\n</${sandboxPromptSectionName}>`;
    }
  }

  let installCanonicalWrappersOnNextRun = false;
  pi.on("before_agent_start", (event, ctx) => {
    const apply = () => {
      // After awaited bind/reload, discovery registrations have settled and Pi
      // has not yet chosen the executable loadout for this request.
      if (installCanonicalWrappersOnNextRun) {
        for (const install of installCheckedTools) install();
        installCanonicalWrappersOnNextRun = false;
      }
      // Pi uses the live loadout when the prompt snapshot was not edited. Do not
      // replace that snapshot: another handler may have intentionally edited it.
      omittedRunAliases.clear();
      syncAliases();
      offeredRunAliases = pi.getActiveTools().filter((name) => confinedTools.some((tool) => sandboxAlias(tool) === name));
      if (!event?.systemPromptOptions) return;
      lastBaseSystemPromptOptions = snapshotBaseSystemPromptOptions(event.systemPromptOptions);
      applyBasePromptSnapshot(
        extractBaseSystemPromptFromOptions(lastBaseSystemPromptOptions, {
          ignoreForceSystemPrompt: true,
          ...getLiveToolContext(),
        }),
      );
      if (isChild || pi2Subsession) {
        const active = AbortSignal.any([sandboxSession.signal, ...(ctx?.signal ? [ctx.signal] : [])]);
        return liveState(active).then((state) => {
          setSandboxPromptSection(event.systemPromptOptions, state ? buildSandboxOverridePromptSection(state) : undefined);
        }, () => {
          setSandboxPromptSection(event.systemPromptOptions, undefined);
        });
      }
      setSandboxPromptSection(event.systemPromptOptions, buildSandboxOverridePromptSection(sessionState));
    };
    const pending = pendingProjectLooseningTask;
    return pending && event?.systemPromptOptions ? pending.then(apply, apply) : apply();
  });
  pi.on("agent_start", () => {
    // Pi has now applied the final selection, including edits made by later
    // before_agent_start handlers. Preserve those omissions across requests.
    if (!offeredRunAliases) return;
    const selected = new Set(pi.getActiveTools());
    for (const name of offeredRunAliases) if (!selected.has(name)) omittedRunAliases.add(name);
    for (const tool of confinedTools) {
      const name = sandboxAlias(tool);
      // A later hook can select an original that was inactive during our
      // reconciliation. Its missing alias is also a final run omission.
      if (selected.has(tool) && !selected.has(name)) omittedRunAliases.add(name);
    }
    offeredRunAliases = undefined;
  });
  // Tool execution can register tools before the next assistant turn.
  pi.on("turn_end", syncAliases);

  const socksListenerTool = "sandbox SOCKS listener";
  function promptSocksListener(ctx: ExtensionContext, scope: SocksListenerApprovalScope, cwd: string, signal: AbortSignal, reviewNote?: ReviewNote) {
    const noteText = formatReviewNote(reviewNote);
    return ctx.ui.select(`Allow an unauthenticated SOCKS CONNECT through ${scope.endpoint} for \`${singleLine(scope.tool)}\` in \`${singleLine(cwd)}\`?${noteText ? `\n${noteText}` : ""}
${sessionChoice}: Approve the same listener and network rules for this tool, on verified managed listeners only.`,
      ["Allow", "Deny", sessionChoice], { signal, timeout: approvalTimeoutMs || undefined });
  }

  function authorizeLiveSocksListener(ctx: ExtensionContext, current: Policy, tool: string, cwd: string, cwdUnchanged: () => boolean,
    select: (state: SessionState) => ReturnType<Policy["defaultSandbox"]>, permits: (state: SessionState) => boolean,
    callContext?: { toolCallId?: string; command?: string; toolInput?: Record<string, unknown> },
    preapproved?: { version: string; grants: readonly { endpoint: string; rules: string; selection: string }[] }) {
    return (endpoint: string, signal: AbortSignal) => {
      const requestId = randomUUID();
      const active = () => policy === current && !signal.aborted && !transitionClosed && cwdUnchanged();
      const read = async () => {
        if (!active()) return;
        const state = await liveState(signal);
        if (!state?.enforcement.network || state.canonicalAdmissionClosed || !active() || !permits(state)) return;
        return state;
      };
      return queue(() => authorizeSocksListener(endpoint, tool, cwd, current, select, read,
        async (scope, version, reviewNote) => {
          if (!active()) return;
          if (isChild) {
            if (!parent) return;
            const reply = await requestScopedApproval(parent, {
              cwd, tool: socksListenerTool, input: {}, sessionDescription: "", scope, version, route: route(),
            }, approvalTimeoutMs, signal);
            return typeof reply === "object" && "commit" in reply
              ? { commit: async () => active() && reply.commit() } : reply;
          }
          if (!ctx.hasUI) return;
          const choice = await promptSocksListener(ctx, scope, cwd, signal, reviewNote);
          if (choice === "Allow") return choice;
          if (choice === sessionChoice) return { commit: async () => active() &&
            addGrant(version, { kind: "socksListener", key: socksListenerGrantKey(scope, cwd) }) };
        },
        (action, selection) => runReviewerChain(current, action, {
          requestId, kind: "sandbox.unauthenticatedSocksProxy", cwd, tool, endpoint, selection,
          ...(callContext?.toolCallId ? { toolCallId: callContext.toolCallId } : {}),
          ...(callContext?.command ? { command: callContext.command } : {}),
          ...(callContext?.toolInput ? { toolInput: callContext.toolInput } : {}),
          matchedPolicy: { target: action, group: selection },
        }, makeReviewContext(ctx, cwd, signal)),
        (decision, source, info) => emitDecision({
          requestId, kind: "sandbox.unauthenticatedSocksProxy", cwd, decision, source, tool, endpoint,
          ...(callContext?.toolCallId ? { toolCallId: callContext.toolCallId } : {}),
          ...(callContext?.command ? { command: callContext.command } : {}),
          ...(info?.selection ? { selection: info.selection } : {}),
          ...(info?.reviewer ? { reviewer: info.reviewer } : {}),
          ...(info?.approvalScope ? { approvalScope: info.approvalScope } : {}),
          ...(info?.reason ? { reason: info.reason } : {}),
          ...(info?.target || info?.selection ? { matchedPolicy: { ...(info.target ? { target: info.target } : {}), ...(info.selection ? { group: info.selection } : {}) } } : {}),
        }, {
          ...(info?.preapproved ? { skipHumanHistory: true } : {}),
          ...(info?.humanReason ? { humanReason: info.humanReason } : {}),
        }),
        preapproved));
    };
  }

  pi.on("user_bash", async (event, ctx) => {
    lastReviewContext = ctx;
    if (pendingProjectLooseningTask) await pendingProjectLooseningTask;
    const state = await requireState();
    const current = policy;
    const { filesystem, network, userShell } = state.enforcement;
    if ((!filesystem && !network) || userShell === false) return;
    if (!current) throw new Error(policyError ?? "Permission policy is unavailable.");
    const shellRequestId = randomUUID();
    let shellTarget = current.userShell(state.rules);
    const initialShellTarget = shellTarget;
    const shellSignal = AbortSignal.any([sandboxSession.signal, ...(ctx.signal ? [ctx.signal] : [])]);
    const cwd = canonicalCwd(event.cwd);
    const cwdUnchanged = () => canonicalCwd(ctx.cwd) === cwd && canonicalCwd(event.cwd) === cwd;
    const seenShellRoutes = new Set<string>();
    let shellReviewNote: ReviewNote | undefined;
    let shellDecisionEmitted = false;
    const shellError = (target: string): Error => {
      emitDecision({
        requestId: shellRequestId, kind: "userShell", cwd: event.cwd, decision: "deny", source: "error",
        command: event.command, matchedPolicy: { target },
      });
      return new Error("Permission policy denied the operator shell.");
    };
    while (true) {
      if (shellTarget === "allow" || shellTarget === "deny" || shellTarget === "ask" || shellTarget === "sandbox" || current.sandboxTargets().has(shellTarget)) {
        break;
      }
      if (isReviewTarget(shellTarget, current)) {
        const res = await runReviewerChain(current, shellTarget, {
          requestId: shellRequestId, kind: "userShell", cwd: event.cwd, command: event.command,
          matchedPolicy: { target: shellTarget },
        }, makeReviewContext(ctx, event.cwd, shellSignal));
        if (shellSignal.aborted) {
          throw new Error("Permission state or working directory changed before operator shell review completed.");
        }
        const latest = await requireState(shellSignal);
        if (latest.version !== state.version || policy !== current || !cwdUnchanged() || shellSignal.aborted) {
          throw new Error("Permission state or working directory changed before operator shell review completed.");
        }
        if (res.decision === "allow") {
          emitDecision({
            requestId: shellRequestId, kind: "userShell", cwd: event.cwd, decision: "allow", source: "reviewer",
            command: event.command, ...(res.reviewer ? { reviewer: res.reviewer } : {}), ...(res.reason ? { reason: res.reason } : {}),
            matchedPolicy: { target: shellTarget },
          });
          shellDecisionEmitted = true;
          shellTarget = "allow";
          break;
        }
        if (res.decision === "deny") {
          emitDecision({
            requestId: shellRequestId, kind: "userShell", cwd: event.cwd, decision: "deny", source: "reviewer",
            command: event.command, ...(res.reviewer ? { reviewer: res.reviewer } : {}), ...(res.reason ? { reason: res.reason } : {}),
            matchedPolicy: { target: shellTarget },
          });
          throw new Error(res.reason ?? "Permission policy denied the operator shell.");
        }
        if (res.decision === "ask") {
          if (res.reason) shellReviewNote = { reviewer: res.reviewer, reason: res.reason };
          shellTarget = "ask";
          break;
        }
        throw shellError(shellTarget);
      }
      const targetType = current.targetType(shellTarget);
      if (targetType === "userShell") {
        if (seenShellRoutes.has(shellTarget)) throw shellError(shellTarget);
        seenShellRoutes.add(shellTarget);
        const next = current.evaluateTarget(shellTarget, {}, { referencingGroup: current.defaultGroup, session: state.rules });
        if (!next) throw shellError(shellTarget);
        shellTarget = next.target;
        continue;
      }
      if (targetType && targetType !== "tool" && targetType !== "sandbox") {
        if (seenShellRoutes.has(shellTarget)) throw shellError(shellTarget);
        seenShellRoutes.add(shellTarget);
        let next;
        try {
          next = current.evaluateTarget(shellTarget, { command: event.command, cwd: event.cwd }, { referencingGroup: current.defaultGroup, session: state.rules });
        } catch {
          throw shellError(shellTarget);
        }
        if (!next) throw shellError(shellTarget);
        if (next.isTerminal) {
          if (next.target === "allow" || next.target === "deny" || next.target === "ask" || isReviewTarget(next.target, current)) {
            shellTarget = next.target;
            continue;
          }
          throw shellError(shellTarget);
        }
        if (next.targetType === "tool") throw shellError(shellTarget);
        shellTarget = next.target;
        continue;
      }
      throw shellError(shellTarget);
    }
    if (shellTarget === "deny") {
      emitDecision({
        requestId: shellRequestId, kind: "userShell", cwd: event.cwd, decision: "deny", source: "policy",
        command: event.command, matchedPolicy: { target: initialShellTarget },
      });
      throw new Error("Permission policy denied the operator shell.");
    }
    if (shellTarget === "allow") {
      if (!shellDecisionEmitted) {
        emitDecision({
          requestId: shellRequestId, kind: "userShell", cwd: event.cwd, decision: "allow", source: "policy",
          command: event.command, matchedPolicy: { target: initialShellTarget },
        });
      }
      return;
    }
    if (shellTarget === "ask") {
      let choice: unknown;
      if (isChild) {
        if (!parent) throw new Error("Permission policy requires a live parent UI to approve the operator shell.");
        choice = await requestScopedApproval(parent, {
          cwd: event.cwd,
          tool: "userShell",
          input: { command: event.command },
          scope: { kind: "userShell" },
          sessionDescription: "",
          version: state.version,
          route: route(),
        }, approvalTimeoutMs, shellSignal);
      } else {
        if (!ctx.hasUI) throw new Error("Permission policy requires interactive UI to approve the operator shell.");
        const noteText = formatReviewNote(shellReviewNote);
        choice = await queue(() => ctx.ui.select(
          `Allow operator shell command \`${singleLine(event.command)}\`?${noteText ? `\n${noteText}` : ""}`,
          ["Allow", "Deny"],
          { signal: shellSignal, timeout: approvalTimeoutMs || undefined },
        ));
      }
      if (choice !== "Allow") {
        emitDecision({
          requestId: shellRequestId, kind: "userShell", cwd: event.cwd, decision: "deny", source: "ask",
          command: event.command, matchedPolicy: { target: initialShellTarget },
        });
        throw new Error("Operator shell denied by user.");
      }
      emitDecision({
        requestId: shellRequestId, kind: "userShell", cwd: event.cwd, decision: "allow", source: "ask", approvalScope: "once",
        command: event.command, matchedPolicy: { target: initialShellTarget },
      });
    } else if (!shellDecisionEmitted) {
      emitDecision({
        requestId: shellRequestId, kind: "userShell", cwd: event.cwd, decision: "allow", source: "policy",
        command: event.command, matchedPolicy: { target: shellTarget },
      });
    }
    const shellSandboxTarget = shellTarget === "ask" || shellTarget === "sandbox" || shellTarget === initialShellTarget
      ? undefined
      : shellTarget;
    const select = (latest: SessionState) => current.userShellSandbox(latest.rules, shellSandboxTarget);
    const rules = select(state);
    const signal = shellSignal;
    let launchCwd: string | undefined;
    const launchCwdUnchanged = () => launchCwd !== undefined && cwdUnchanged() && canonicalCwd(launchCwd) === cwd;
    if (!cwdUnchanged()) throw new Error("Working directory changed before operator shell approval.");
    signal.throwIfAborted();
    if ((await requireState(signal)).version !== state.version || policy !== current || !cwdUnchanged()) {
      throw new Error("Permission state or working directory changed before operator shell approval completed.");
    }
    const settings = SettingsManager.create(event.cwd, undefined, { projectTrusted: ctx.isProjectTrusted?.() === true });
    const beforeLaunch = async (actualCwd: string) => {
      if ((await requireState(signal)).version !== state.version || policy !== current || !cwdUnchanged() || canonicalCwd(actualCwd) !== cwd) {
        throw new Error("Permission state or working directory changed before operator shell launch.");
      }
      launchCwd = actualCwd;
    };
    return { operations: sandboxedBash(Object.create(rules, { domain: { value: () => "ask" } }), [], async (host, active) => {
      const canonical = domainHost(host);
      if (canonical === undefined || active.aborted || !launchCwdUnchanged()) return false;
      const latest = await liveState(active);
      if (!latest || policy !== current || active.aborted || !launchCwdUnchanged()) return false;
      if (!latest.enforcement.network) return true;
      const selection = select(latest).selection;
      const decision = select(latest).domain(canonical);
      const netRequestId = randomUUID();
      if (decision === "allow") {
        emitDecision({ requestId: netRequestId, kind: "sandbox.network", cwd, decision: "allow", source: "policy", tool: "operator shell", host: canonical, command: event.command, selection, matchedPolicy: { target: decision, group: selection } });
        return true;
      }
      if (decision === "deny") {
        emitDecision({ requestId: netRequestId, kind: "sandbox.network", cwd, decision: "deny", source: "policy", tool: "operator shell", host: canonical, command: event.command, selection, matchedPolicy: { target: decision, group: selection } });
        return false;
      }
      if (isReviewTarget(decision, current)) {
        const resolved = await resolveReviewTarget(current, decision, {
          requestId: netRequestId, kind: "sandbox.network", cwd, tool: "operator shell", host: canonical, command: event.command, selection,
          matchedPolicy: { target: decision, group: selection },
        }, ctx, active, (sb) => current.userShellSandbox(latest.rules, sb).domain(canonical));
        if (active.aborted || policy !== current || !launchCwdUnchanged()) return false;
        const rechecked = await liveState(active);
        if (!rechecked || rechecked.version !== latest.version || policy !== current || active.aborted || !launchCwdUnchanged()) return false;
        if (resolved.outcome === "allow") {
          emitDecision({ requestId: netRequestId, kind: "sandbox.network", cwd, decision: "allow", source: "reviewer", tool: "operator shell", host: canonical, command: event.command, selection, ...(resolved.reviewer ? { reviewer: resolved.reviewer } : {}), ...(resolved.reason ? { reason: resolved.reason } : {}), matchedPolicy: { target: decision, group: selection } });
          return true;
        }
        if (resolved.outcome === "deny") {
          emitDecision({ requestId: netRequestId, kind: "sandbox.network", cwd, decision: "deny", source: "reviewer", tool: "operator shell", host: canonical, command: event.command, selection, ...(resolved.reviewer ? { reviewer: resolved.reviewer } : {}), ...(resolved.reason ? { reason: resolved.reason } : {}), matchedPolicy: { target: decision, group: selection } });
          return false;
        }
      }
      const granted = latest.grants.some(({ kind, key }) => kind === "network" && key === canonical);
      emitDecision({ requestId: netRequestId, kind: "sandbox.network", cwd, decision: granted ? "allow" : "deny", source: granted ? "session-grant" : "policy", tool: "operator shell", host: canonical, command: event.command, selection, matchedPolicy: { target: decision, group: selection } });
      return granted;
    }, signal, settings.getShellPath(), process.platform, {
      filesystem, network, beforeLaunch, authorizeSocksListener: authorizeLiveSocksListener(ctx, current, "operator shell", cwd, launchCwdUnchanged, select, (latest) => {
        const next = current.userShell(latest.rules);
        return latest.enforcement.userShell !== false && next !== "deny";
      }, { command: event.command }),
    }) };
  });

  const lsAliasDefinition: typeof stockLs = {
    ...stockLs,
    execute: (id, params, signal, update, ctx) => executeLs("sandbox_ls", id, params, signal, update, ctx),
  };
  async function executeLs(calledName: "ls" | "sandbox_ls", ...[id, params, signal, onUpdate, ctx]: Parameters<typeof stockLs.execute>) {
    const guard = nativeCalls.get(id);
    nativeCalls.delete(id);
    const current = policy;
    const active = AbortSignal.any([sandboxSession.signal, ...(signal ? [signal] : [])]);
    const state = await requireState(active);
    const version = takeCallVersion(id, state, calledName, params);
    if (calledName === "ls" && state.enforcement.tool && current?.("ls", withoutSandboxAccess(params), state.rules) === "allow") {
      requireStockRoute(calledName, version, params);
      return createLsToolDefinition(ctx.cwd).execute(id, params, active, onUpdate, ctx);
    }
    if (calledName === "ls" && !state.enforcement.filesystem) {
      requireStockRoute(calledName, version, params);
      if (guard && (guard.cwd !== canonicalCwd(ctx.cwd) || nativeSubject(calledName, params, false) !== guard.subject)) {
        throw new Error(`Sandbox path changed for ${calledName}.`);
      }
      let listed = false;
      const result = await createLsToolDefinition(ctx.cwd, guard && { operations: {
        async exists(path) { await guard.check(path, undefined, state); return access(path).then(() => true, () => false); },
        async stat(path) { if (!listed) await guard.check(undefined, undefined, state); return stat(path); },
        async readdir(path) { await guard.check(path, undefined, state); const entries = await readdir(path); listed = true; return entries; },
      } }).execute(id, params, active, onUpdate, ctx);
      await guard?.check();
      return result;
    }
    if (!version || !confinedRouteAvailable("ls", calledName) || !state.enforcement.filesystem || !guard || !current ||
        guard.cwd !== canonicalCwd(ctx.cwd) || (guard.input !== undefined && guard.input !== JSON.stringify(params)) ||
        nativeSubject("ls", params, true) !== guard.subject) {
      throw new Error(`No current confined ${calledName} approval.`);
    }
    const checkRoot = async (path?: string, prefetchedState?: SessionState) => {
      active.throwIfAborted();
      if (!confinedRouteAvailable("ls", calledName)) throw new Error(`Tool availability changed for ${calledName}.`);
      await guard.check(path, undefined, prefetchedState);
    };
    let listed = false;
    const result = await createLsToolDefinition(ctx.cwd, { operations: {
      async exists(path) { await checkRoot(path, state); return access(path).then(() => true, () => false); },
      async stat(path) { if (!listed) await checkRoot(undefined, state); return stat(path); },
      async readdir(path) { await checkRoot(path, state); const entries = await readdir(path); listed = true; return entries; },
    } }).execute(id, withoutSandboxAccess(params), active, onUpdate, ctx);
    await checkRoot();
    return result;
  }
  const stockBash = createBashToolDefinition(process.cwd());
  const bashAliasDefinition = {
    ...stockBash,
    description: "Execute a standard Pi shell command with OS sandbox enforcement using the bash policy.",
    execute: (id, params, signal, update, ctx) => executeShell("bash", "sandbox_bash", id, params, signal, update, ctx),
  } satisfies typeof stockBash;
  const stockPowerShell = createPowerShellToolDefinition(process.cwd());
  const powerShellAliasDefinition = {
    ...stockPowerShell,
    description: "Execute a standard Pi PowerShell command with OS sandbox enforcement using the powershell policy.",
    execute: (id, params, signal, update, ctx) => executeShell("powershell", "sandbox_powershell", id, params, signal, update, ctx),
  } satisfies typeof stockPowerShell;
  registerCheckedTool({ ...stockBash, execute: (id, params, signal, update, ctx) => executeShell("bash", "bash", id, params, signal, update, ctx) });
  registerCheckedTool({ ...stockPowerShell, execute: (id, params, signal, update, ctx) => executeShell("powershell", "powershell", id, params, signal, update, ctx) });
  async function executeShell(shellTool: ShellTool, calledName: string,
    ...[id, params, signal, onUpdate, ctx]: Parameters<typeof stockBash.execute>) {
    const ticket = shellApprovals.get(id);
    shellApprovals.delete(id);
    const state = await requireState(signal);
    const current = policy;
    const input = JSON.stringify(params);
    const cwd = canonicalCwd(ctx.cwd);
    let launchCwd: string | undefined;
    const cwdUnchanged = () => canonicalCwd(ctx.cwd) === cwd;
    const launchCwdUnchanged = () => launchCwd !== undefined && cwdUnchanged() && canonicalCwd(launchCwd) === cwd;
    const version = takeCallVersion(id, state, calledName, params);
    // Reuse Pi's path normalization without re-reading settings or losing SDK overrides.
    const bashSettings = shellTool === "bash" ? SettingsManager.inMemory(pi.getSettings()) : undefined;
    const bypassed = calledName === shellTool && state.enforcement.tool && current?.(shellTool, withoutSandboxAccess(params), state.rules) === "allow";
    if (calledName === shellTool && (!sandboxLayerActive(shellTool, state) || bypassed)) {
      requireStockRoute(calledName, version, params);
      if (shellTool === "powershell") return createPowerShellToolDefinition(ctx.cwd).execute(id, params, signal, onUpdate, ctx);
      return createBashToolDefinition(ctx.cwd, { shellPath: bashSettings?.getShellPath(), commandPrefix: bashSettings?.getShellCommandPrefix() })
        .execute(id, params, signal, onUpdate, ctx);
    }
    if (!version || ticket?.version !== state.version || ticket.policy !== current || ticket.calledName !== calledName || ticket.input !== input || ticket.cwd !== cwd ||
        !confinedRouteAvailable(shellTool, calledName) || !sandboxLayerActive(shellTool, state)) {
      throw new Error(`No current confined ${calledName} approval.`);
    }
    const { tool, filesystem, network } = state.enforcement;
    if (!current) throw new Error(policyError ?? "Permission policy is unavailable.");
    const stockInput = withoutSandboxAccess(params);
    const action = tool ? current(shellTool, stockInput, state.rules) : undefined;
    const approved = ticket.approved;
    const routedSandbox = ticket.sandboxTarget;
    if (action === "deny") throw new Error(`Permission policy denied ${shellTool}.`);
    if (needsApprovalOrReview(action, current) && !approved && !routedSandbox && !state.grants.some(({ kind, key }) => kind === "tool" && key.tool === shellTool && key.subject === params.command)) {
      throw new Error(`No current approval for ${shellTool}.`);
    }
    if (shellTool === "powershell") validatePowerShellTimeout(params.timeout);
    const shellPath = shellTool === "powershell" ? "/bin/sh" : bashSettings?.getShellPath();
    const powerShell = shellTool === "powershell" ? findSandboxPowerShell() : undefined;
    if (shellTool === "powershell" && !powerShell) {
      const error = new SandboxBackendError("No supported PowerShell executable found. Install pwsh on PATH on macOS or Linux.");
      appendSandboxRetryGuidance(error, shellTool, calledName, state, ctx);
      throw error;
    }
    const selectShellSandbox = (latest: SessionState) => routedSandbox
      ? current.sandboxTarget(routedSandbox, latest.rules)
      : sandboxFor(current, shellTool, stockInput, latest);
    const rules = selectShellSandbox(state);
    const sessionSignal = sandboxSession.signal;
    const active = AbortSignal.any([sessionSignal, ...(signal ? [signal] : [])]);
    const declaredAccess = sandboxAccessRequests(params, { allowNetworkResources: true });
    if (declaredAccess.filesystem.length && !filesystem) throw new Error("Sandbox filesystem enforcement is not active.");
    if ((declaredAccess.unixSockets.length || declaredAccess.unauthenticatedSocksProxy.length) && !network) {
      throw new Error("Sandbox network enforcement is not active.");
    }
    function checkRequests(latest: SessionState) {
      const liveRules = selectShellSandbox(latest);
      const fsChecked = declaredAccess.filesystem.map(({ path, kind, reason }) => {
        const paths = filesystemPaths(ctx.cwd, path);
        const decision = liveRules.path(paths, true, kind);
        if (decision === "deny") throw new Error(`Sandbox denied ${kind} access to requested path ${formatSandboxPath(paths[0])}. This access cannot be approved.`);
        const grant = shellGrantTarget(ctx.cwd, path, kind);
        const scope = filesystemScope(calledName, path, liveRules.selection, current!);
        return { grant, paths, scope, decision, ...(reason ? { reason } : {}), key: filesystemGrantKey(scope, cwd, kind, paths, grant.directory) };
      });
      const unixChecked = declaredAccess.unixSockets.map(({ path, reason }) => {
        if (process.platform === "darwin") {
          const paths = filesystemPaths(ctx.cwd, path);
          const canonicalPath = paths.at(-1)!;
          const decision = liveRules.unixSocket(path, undefined, { includeEnvOptional: true });
          if (decision === "deny") {
            throw new Error(`Sandbox denied Unix socket access to ${formatSandboxPath(paths[0])}. This access cannot be approved.`);
          }
          const scope: UnixSocketApprovalScope = {
            kind: "unixSocket", tool: calledName, path: canonicalPath, selection: liveRules.selection, policy: current!.grantPolicy,
          };
          const grant: UnixSocketGrant = { kind: "literal", path: canonicalPath };
          return { grant, paths, requestedPath: path, scope, decision, reason, key: unixSocketGrantKey(scope, cwd) };
        }
        const wildcard = liveRules.unixSocketWildcardDecision();
        if (wildcard.action === "deny" || wildcard.blockedByDeny) {
          throw new Error("Sandbox denied Unix socket access. This access cannot be approved.");
        }
        const scope: UnixSocketApprovalScope = {
          kind: "unixSocket", tool: calledName, path: "*", selection: liveRules.selection, policy: current!.grantPolicy,
        };
        const grant: UnixSocketGrant = { kind: "all" };
        return { grant, paths: ["*"], requestedPath: "*", scope, decision: wildcard.action, reason, key: unixSocketGrantKey(scope, cwd) };
      });
      const socksChecked = declaredAccess.unauthenticatedSocksProxy.map(({ endpoint, reason }) => {
        let decision: string;
        let rulesDigest: string;
        if (endpoint === sandboxSocksEndpointPlaceholder || endpoint === "127.0.0.1:*") {
          const managed = liveRules.unauthenticatedSocksManagedDecision();
          if (managed.action === "deny") {
            throw new Error(`Sandbox denied unauthenticated SOCKS proxy access for ${formatSandboxPath(endpoint)}. This access cannot be approved.`);
          }
          decision = managed.action;
          rulesDigest = managed.rules ?? "[]";
        } else {
          const match = liveRules.unauthenticatedSocksEndpointDecision()?.(endpoint);
          if (!match || match.action === "deny") {
            throw new Error(`Sandbox denied unauthenticated SOCKS proxy access for ${formatSandboxPath(endpoint)}. This access cannot be approved.`);
          }
          decision = match.action;
          rulesDigest = "rules" in match && match.rules !== undefined ? match.rules : "[]";
        }
        const scope: SocksListenerApprovalScope = {
          kind: "socksListener", endpoint, tool: calledName, policy: current!.grantPolicy, selection: liveRules.selection, rules: rulesDigest,
        };
        return { endpoint, scope, decision, reason, key: socksListenerGrantKey(scope, cwd) };
      });
      return { fsChecked, unixChecked, socksChecked };
    }
    const rethrowRequestError = (error: unknown): never => {
      appendSandboxRetryGuidance(error, shellTool, calledName, state, ctx);
      throw error;
    };
    const { checked, filesystemGrants, unixSocketGrants } = (() => {
      try {
        const checked = checkRequests(state);
        if (new Set(checked.fsChecked.map(({ key }) => key)).size !== checked.fsChecked.length) {
          throw new Error("Duplicate sandbox sandboxAccess.filesystem request.");
        }
        if (new Set(checked.unixChecked.map(({ key }) => key)).size !== checked.unixChecked.length) {
          throw new Error("Duplicate sandbox sandboxAccess.unixSockets request.");
        }
        if (new Set(checked.socksChecked.map(({ key }) => key)).size !== checked.socksChecked.length) {
          throw new Error("Duplicate sandbox sandboxAccess.unauthenticatedSocksProxy request.");
        }
        const filesystemGrants: FilesystemGrant[] = [];
        for (const { decision, grant } of checked.fsChecked) {
          if (needsApprovalOrReview(decision, current)) {
            filesystemGrants.push({ ...grant });
          }
        }
        const unixSocketGrants: UnixSocketGrant[] = [];
        for (const { decision, grant } of checked.unixChecked) {
          if (needsApprovalOrReview(decision, current)) {
            unixSocketGrants.push({ ...grant });
          }
        }
        return { checked, filesystemGrants, unixSocketGrants };
      } catch (error) { return rethrowRequestError(error); }
    })();
    const beforeLaunch = async (actualCwd?: string) => {
      const latest = await requireState(active);
      if (latest.version !== state.version || !confinedRouteAvailable(shellTool, calledName) || policy !== current || !cwdUnchanged() ||
          (actualCwd !== undefined && canonicalCwd(actualCwd) !== cwd) ||
          JSON.stringify(params) !== input || JSON.stringify(checkRequests(latest)) !== JSON.stringify(checked)) {
        throw new Error(`Permission state, tool availability, or sandboxAccess request changed before ${calledName} launch.`);
      }
      if (powerShell && findSandboxPowerShell() !== powerShell) throw new Error("PowerShell executable changed before sandbox launch.");
      launchCwd = actualCwd;
    };
    const onceFs = new Set<string>();
    const onceUnix = new Set<string>();
    const preapprovedSocksOnce: { endpoint: string; rules: string; selection: string }[] = [];
    const shellCommand = typeof params.command === "string" ? params.command : undefined;
    if (checked.fsChecked.length || checked.unixChecked.length || checked.socksChecked.length) await queue(async () => {
      await beforeLaunch();
      for (const { decision, grant, paths, scope, reason, key } of checked.fsChecked) {
        if (!needsApprovalOrReview(decision, current)) continue;
        const now = await requireState(active);
        await beforeLaunch();
        const fsRequestId = randomUUID();
        let fsReviewNote: ReviewNote | undefined;
        if (isReviewTarget(decision, current)) {
          const resolved = await resolveReviewTarget(current, decision, {
            requestId: fsRequestId, kind: "sandbox.filesystem", cwd: ctx.cwd, tool: calledName, toolCallId: id,
            ...(shellCommand ? { command: shellCommand } : {}), toolInput: stockInput,
            path: grant.path, access: grant.kind, selection: scope.selection,
            ...(reason ? { reason } : {}),
            matchedPolicy: { target: decision, group: scope.selection },
          }, ctx, active, (sb) => current.sandboxTarget(sb, now.rules).path(paths, true, grant.kind));
          if (resolved.outcome === "allow") {
            emitDecision({ requestId: fsRequestId, kind: "sandbox.filesystem", cwd: ctx.cwd, decision: "allow", source: "reviewer", tool: calledName, toolCallId: id, ...(shellCommand ? { command: shellCommand } : {}), path: grant.path, access: grant.kind, selection: scope.selection, ...(resolved.reviewer ? { reviewer: resolved.reviewer } : {}), ...(resolved.reason ? { reason: resolved.reason } : {}), matchedPolicy: { target: decision, group: scope.selection } });
            onceFs.add(key); continue;
          }
          if (resolved.outcome === "deny") {
            emitDecision({ requestId: fsRequestId, kind: "sandbox.filesystem", cwd: ctx.cwd, decision: "deny", source: "reviewer", tool: calledName, toolCallId: id, ...(shellCommand ? { command: shellCommand } : {}), path: grant.path, access: grant.kind, selection: scope.selection, ...(resolved.reviewer ? { reviewer: resolved.reviewer } : {}), ...(resolved.reason ? { reason: resolved.reason } : {}), matchedPolicy: { target: decision, group: scope.selection } });
            throw new Error(resolved.reason ?? `Sandbox ${grant.kind} access denied for ${formatSandboxPath(grant.path)}. No command was started.`);
          }
          if (resolved.reason) fsReviewNote = { reviewer: resolved.reviewer, reason: resolved.reason };
        }
        if (onceFs.has(key) || matchesFilesystemGrant(now.grants, scope, cwd, grant.kind, paths, grant.directory)) {
          emitDecision({ requestId: fsRequestId, kind: "sandbox.filesystem", cwd: ctx.cwd, decision: "allow", source: "session-grant", tool: calledName, toolCallId: id, ...(shellCommand ? { command: shellCommand } : {}), path: grant.path, access: grant.kind, selection: scope.selection, matchedPolicy: { target: decision, group: scope.selection } });
          continue;
        }
        const liveRules = selectShellSandbox(now);
        const capabilities = computeFilesystemCapabilities(ctx.cwd, grant.path, paths, liveRules, false);
        const choice = await sandboxApproval(ctx, state, grant.kind, grant.path, scope, active, async () => {
          await beforeLaunch();
          return true;
        }, { ...(reason ? { reason } : {}), ...(shellCommand ? { command: shellCommand } : {}) }, capabilities, fsReviewNote);
        if (choice && "denialReason" in choice) {
          emitDecision({ requestId: fsRequestId, kind: "sandbox.filesystem", cwd: ctx.cwd, decision: "deny", source: "ask", tool: calledName, toolCallId: id, ...(shellCommand ? { command: shellCommand } : {}), path: grant.path, access: grant.kind, selection: scope.selection, reason: choice.denialReason, matchedPolicy: { target: decision, group: scope.selection } }, { humanReason: choice.denialReason });
          throw new Error(choice.denialReason);
        }
        if (!choice) {
          emitDecision({ requestId: fsRequestId, kind: "sandbox.filesystem", cwd: ctx.cwd, decision: "deny", source: "ask", tool: calledName, toolCallId: id, ...(shellCommand ? { command: shellCommand } : {}), path: grant.path, access: grant.kind, selection: scope.selection, matchedPolicy: { target: decision, group: scope.selection } });
          throw new Error(`Sandbox ${grant.kind} access not granted for ${formatSandboxPath(grant.path)}. No command was started.`);
        }
        emitDecision({ requestId: fsRequestId, kind: "sandbox.filesystem", cwd: ctx.cwd, decision: "allow", source: "ask", approvalScope: choice.approved, tool: calledName, toolCallId: id, ...(shellCommand ? { command: shellCommand } : {}), path: grant.path, access: grant.kind, selection: scope.selection, matchedPolicy: { target: decision, group: scope.selection } });
        onceFs.add(key);
      }
      for (const { decision, requestedPath, scope, reason, key } of checked.unixChecked) {
        if (!needsApprovalOrReview(decision, current)) continue;
        const now = await requireState(active);
        await beforeLaunch();
        const unixRequestId = randomUUID();
        let unixReviewNote: ReviewNote | undefined;
        if (isReviewTarget(decision, current)) {
          const resolved = await resolveReviewTarget(current, decision, {
            requestId: unixRequestId, kind: "sandbox.unixSockets", cwd: ctx.cwd, tool: calledName, toolCallId: id,
            ...(shellCommand ? { command: shellCommand } : {}), toolInput: stockInput,
            socketPath: scope.path, selection: scope.selection, reason,
            matchedPolicy: { target: decision, group: scope.selection },
          }, ctx, active, (sb) => {
            const targetRules = current.sandboxTarget(sb, now.rules);
            if (scope.path === "*") {
              const wc = targetRules.unixSocketWildcardDecision();
              return wc.blockedByDeny ? "deny" : wc.action;
            }
            return targetRules.unixSocket(requestedPath, undefined, { includeEnvOptional: true });
          });
          if (resolved.outcome === "allow") {
            emitDecision({ requestId: unixRequestId, kind: "sandbox.unixSockets", cwd: ctx.cwd, decision: "allow", source: "reviewer", tool: calledName, toolCallId: id, ...(shellCommand ? { command: shellCommand } : {}), socketPath: scope.path, selection: scope.selection, ...(resolved.reviewer ? { reviewer: resolved.reviewer } : {}), ...(resolved.reason ? { reason: resolved.reason } : {}), matchedPolicy: { target: decision, group: scope.selection } });
            onceUnix.add(key); continue;
          }
          if (resolved.outcome === "deny") {
            emitDecision({ requestId: unixRequestId, kind: "sandbox.unixSockets", cwd: ctx.cwd, decision: "deny", source: "reviewer", tool: calledName, toolCallId: id, ...(shellCommand ? { command: shellCommand } : {}), socketPath: scope.path, selection: scope.selection, ...(resolved.reviewer ? { reviewer: resolved.reviewer } : {}), ...(resolved.reason ? { reason: resolved.reason } : {}), matchedPolicy: { target: decision, group: scope.selection } });
            throw new Error(resolved.reason ?? `Sandbox Unix socket access denied for ${formatSandboxPath(scope.path)}. No command was started.`);
          }
          if (resolved.reason) unixReviewNote = { reviewer: resolved.reviewer, reason: resolved.reason };
        }
        if (onceUnix.has(key) || matchesUnixSocketGrant(now.grants, scope, cwd)) {
          emitDecision({ requestId: unixRequestId, kind: "sandbox.unixSockets", cwd: ctx.cwd, decision: "allow", source: "session-grant", tool: calledName, toolCallId: id, ...(shellCommand ? { command: shellCommand } : {}), socketPath: scope.path, selection: scope.selection, matchedPolicy: { target: decision, group: scope.selection } });
          continue;
        }
        const choice = await sandboxApproval(ctx, state, "unixSocket", scope.path, scope, active, async () => {
          await beforeLaunch();
          return true;
        }, { reason, ...(shellCommand ? { command: shellCommand } : {}) }, undefined, unixReviewNote);
        if (choice && "denialReason" in choice) {
          emitDecision({ requestId: unixRequestId, kind: "sandbox.unixSockets", cwd: ctx.cwd, decision: "deny", source: "ask", tool: calledName, toolCallId: id, ...(shellCommand ? { command: shellCommand } : {}), socketPath: scope.path, selection: scope.selection, reason: choice.denialReason, matchedPolicy: { target: decision, group: scope.selection } }, { humanReason: choice.denialReason });
          throw new Error(choice.denialReason);
        }
        if (!choice) {
          emitDecision({ requestId: unixRequestId, kind: "sandbox.unixSockets", cwd: ctx.cwd, decision: "deny", source: "ask", tool: calledName, toolCallId: id, ...(shellCommand ? { command: shellCommand } : {}), socketPath: scope.path, selection: scope.selection, matchedPolicy: { target: decision, group: scope.selection } });
          throw new Error(`Sandbox Unix socket access not granted for ${formatSandboxPath(scope.path)}. No command was started.`);
        }
        emitDecision({ requestId: unixRequestId, kind: "sandbox.unixSockets", cwd: ctx.cwd, decision: "allow", source: "ask", approvalScope: choice.approved, tool: calledName, toolCallId: id, ...(shellCommand ? { command: shellCommand } : {}), socketPath: scope.path, selection: scope.selection, matchedPolicy: { target: decision, group: scope.selection } });
        onceUnix.add(key);
      }
      for (const { endpoint, scope, decision, reason, key } of checked.socksChecked) {
        if (!needsApprovalOrReview(decision, current)) continue;
        const now = await requireState(active);
        await beforeLaunch();
        const socksRequestId = randomUUID();
        let socksReviewNote: ReviewNote | undefined;
        if (isReviewTarget(decision, current)) {
          const resolved = await resolveReviewTarget(current, decision, {
            requestId: socksRequestId, kind: "sandbox.unauthenticatedSocksProxy", cwd: ctx.cwd, tool: calledName, toolCallId: id,
            ...(shellCommand ? { command: shellCommand } : {}), toolInput: stockInput,
            endpoint, selection: scope.selection, reason,
            matchedPolicy: { target: decision, group: scope.selection },
          }, ctx, active, (sb) => {
            const targetRules = current.sandboxTarget(sb, now.rules);
            if (endpoint === sandboxSocksEndpointPlaceholder || endpoint === "127.0.0.1:*") {
              return targetRules.unauthenticatedSocksManagedDecision().action;
            }
            return targetRules.unauthenticatedSocksEndpointDecision()?.(endpoint)?.action ?? "deny";
          });
          if (resolved.outcome === "allow") {
            emitDecision({ requestId: socksRequestId, kind: "sandbox.unauthenticatedSocksProxy", cwd: ctx.cwd, decision: "allow", source: "reviewer", tool: calledName, toolCallId: id, ...(shellCommand ? { command: shellCommand } : {}), endpoint, selection: scope.selection, ...(resolved.reviewer ? { reviewer: resolved.reviewer } : {}), ...(resolved.reason ? { reason: resolved.reason } : {}), matchedPolicy: { target: decision, group: scope.selection } });
            preapprovedSocksOnce.push({ endpoint, rules: scope.rules, selection: scope.selection }); continue;
          }
          if (resolved.outcome === "deny") {
            emitDecision({ requestId: socksRequestId, kind: "sandbox.unauthenticatedSocksProxy", cwd: ctx.cwd, decision: "deny", source: "reviewer", tool: calledName, toolCallId: id, ...(shellCommand ? { command: shellCommand } : {}), endpoint, selection: scope.selection, ...(resolved.reviewer ? { reviewer: resolved.reviewer } : {}), ...(resolved.reason ? { reason: resolved.reason } : {}), matchedPolicy: { target: decision, group: scope.selection } });
            throw new Error(resolved.reason ?? `Sandbox unauthenticated SOCKS proxy access denied for ${formatSandboxPath(endpoint)}. No command was started.`);
          }
          if (resolved.reason) socksReviewNote = { reviewer: resolved.reviewer, reason: resolved.reason };
        }
        if (now.grants.some((entry) => entry.kind === "socksListener" && entry.key === key)) {
          emitDecision({ requestId: socksRequestId, kind: "sandbox.unauthenticatedSocksProxy", cwd: ctx.cwd, decision: "allow", source: "session-grant", tool: calledName, toolCallId: id, ...(shellCommand ? { command: shellCommand } : {}), endpoint, selection: scope.selection, matchedPolicy: { target: decision, group: scope.selection } });
          continue;
        }
        const choice = await sandboxApproval(ctx, state, "unauthenticatedSocksProxy", endpoint, scope, active, async () => {
          await beforeLaunch();
          return true;
        }, { reason, ...(shellCommand ? { command: shellCommand } : {}) }, undefined, socksReviewNote);
        if (choice && "denialReason" in choice) {
          emitDecision({ requestId: socksRequestId, kind: "sandbox.unauthenticatedSocksProxy", cwd: ctx.cwd, decision: "deny", source: "ask", tool: calledName, toolCallId: id, ...(shellCommand ? { command: shellCommand } : {}), endpoint, selection: scope.selection, reason: choice.denialReason, matchedPolicy: { target: decision, group: scope.selection } }, { humanReason: choice.denialReason });
          throw new Error(choice.denialReason);
        }
        if (!choice) {
          emitDecision({ requestId: socksRequestId, kind: "sandbox.unauthenticatedSocksProxy", cwd: ctx.cwd, decision: "deny", source: "ask", tool: calledName, toolCallId: id, ...(shellCommand ? { command: shellCommand } : {}), endpoint, selection: scope.selection, matchedPolicy: { target: decision, group: scope.selection } });
          throw new Error(`Sandbox unauthenticated SOCKS proxy access not granted for ${formatSandboxPath(endpoint)}. No command was started.`);
        }
        emitDecision({ requestId: socksRequestId, kind: "sandbox.unauthenticatedSocksProxy", cwd: ctx.cwd, decision: "allow", source: "ask", approvalScope: choice.approved, tool: calledName, toolCallId: id, ...(shellCommand ? { command: shellCommand } : {}), endpoint, selection: scope.selection, matchedPolicy: { target: decision, group: scope.selection } });
        if (choice.approved === "once") {
          preapprovedSocksOnce.push({ endpoint, rules: scope.rules, selection: scope.selection });
        }
      }
      await beforeLaunch();
    }).catch(rethrowRequestError);
    const processDiagnostics: SandboxProcessStatus = {};
    let diagnosticsReport: Promise<SandboxDiagnosticReport> | undefined;
    // Filesystem mounts are fixed at launch; the network callback can recheck each new host decision.
    const operations = sandboxedBash(Object.create(rules, { domain: { value: () => "ask" } }), filesystemGrants, async (host, active) => {
      try {
        return await queue(async () => {
          if (active.aborted || policy !== current || !launchCwdUnchanged()) return false;
          const canonical = domainHost(host);
          if (canonical === undefined) return false;
          const latest = await liveState(active);
          if (!latest || active.aborted || policy !== current || !launchCwdUnchanged()) return false;
          const nextAction = latest.enforcement.tool ? current(shellTool, stockInput, latest.rules) : undefined;
          if (nextAction === "deny" || (needsApprovalOrReview(nextAction, current) && !needsApprovalOrReview(action, current))) return false;
          if (!latest.enforcement.network) return true;
          const liveRules = selectShellSandbox(latest);
          const domain = liveRules.domain(canonical);
          const netRequestId = randomUUID();
          const shellCommand = typeof params.command === "string" ? params.command : undefined;
          if (domain === "deny") {
            emitDecision({ requestId: netRequestId, kind: "sandbox.network", cwd, decision: "deny", source: "policy", tool: calledName, toolCallId: id, ...(shellCommand ? { command: shellCommand } : {}), host: canonical, selection: liveRules.selection, matchedPolicy: { target: domain, group: liveRules.selection } });
            return false;
          }
          if (domain === "allow") {
            emitDecision({ requestId: netRequestId, kind: "sandbox.network", cwd, decision: "allow", source: "policy", tool: calledName, toolCallId: id, ...(shellCommand ? { command: shellCommand } : {}), host: canonical, selection: liveRules.selection, matchedPolicy: { target: domain, group: liveRules.selection } });
            return true;
          }
          let netReviewNote: ReviewNote | undefined;
          if (isReviewTarget(domain, current)) {
            const resolved = await resolveReviewTarget(current, domain, {
              requestId: netRequestId, kind: "sandbox.network", cwd, tool: calledName, toolCallId: id,
              ...(shellCommand ? { command: shellCommand } : {}), toolInput: stockInput,
              host: canonical, selection: liveRules.selection,
              matchedPolicy: { target: domain, group: liveRules.selection },
            }, ctx, active, (sb) => current.sandboxTarget(sb, latest.rules).domain(canonical));
            if (active.aborted || policy !== current || !launchCwdUnchanged()) return false;
            const rechecked = await liveState(active);
            if (!rechecked || rechecked.version !== latest.version || active.aborted || policy !== current || !launchCwdUnchanged()) return false;
            if (resolved.outcome === "allow") {
              emitDecision({ requestId: netRequestId, kind: "sandbox.network", cwd, decision: "allow", source: "reviewer", tool: calledName, toolCallId: id, ...(shellCommand ? { command: shellCommand } : {}), host: canonical, selection: liveRules.selection, ...(resolved.reviewer ? { reviewer: resolved.reviewer } : {}), ...(resolved.reason ? { reason: resolved.reason } : {}), matchedPolicy: { target: domain, group: liveRules.selection } });
              return true;
            }
            if (resolved.outcome === "deny") {
              emitDecision({ requestId: netRequestId, kind: "sandbox.network", cwd, decision: "deny", source: "reviewer", tool: calledName, toolCallId: id, ...(shellCommand ? { command: shellCommand } : {}), host: canonical, selection: liveRules.selection, ...(resolved.reviewer ? { reviewer: resolved.reviewer } : {}), ...(resolved.reason ? { reason: resolved.reason } : {}), matchedPolicy: { target: domain, group: liveRules.selection } });
              return false;
            }
            if (resolved.reason) netReviewNote = { reviewer: resolved.reviewer, reason: resolved.reason };
          }
          if (latest.grants.some(({ kind, key }) => kind === "network" && key === canonical)) {
            emitDecision({ requestId: netRequestId, kind: "sandbox.network", cwd, decision: "allow", source: "session-grant", tool: calledName, toolCallId: id, ...(shellCommand ? { command: shellCommand } : {}), host: canonical, selection: liveRules.selection, matchedPolicy: { target: domain, group: liveRules.selection } });
            return true;
          }
          const choice = await sandboxApproval(ctx, latest, "network", canonical, { kind: "network" }, active, async () => {
            const now = await liveState(active);
            return now?.version === latest.version && policy === current && launchCwdUnchanged();
          }, shellCommand ? { command: shellCommand } : undefined, undefined, netReviewNote);
          const approved = Boolean(choice && "approved" in choice);
          const netHumanReason = choice && "denialReason" in choice ? choice.denialReason : undefined;
          emitDecision({
            requestId: netRequestId, kind: "sandbox.network", cwd, decision: approved ? "allow" : "deny", source: "ask",
            ...(choice && "approved" in choice ? { approvalScope: choice.approved } : {}),
            tool: calledName, toolCallId: id, ...(shellCommand ? { command: shellCommand } : {}), host: canonical, selection: liveRules.selection,
            ...(netHumanReason ? { reason: netHumanReason } : {}), matchedPolicy: { target: domain, group: liveRules.selection },
          }, netHumanReason ? { humanReason: netHumanReason } : undefined);
          return approved;
        });
      } catch { return false; }
    }, sessionSignal, shellPath, process.platform, {
      filesystem, network, unixSocketGrants, beforeLaunch, processDiagnostics, reportExecutorErrors: true,
      onSandboxDiagnostics: (filesystem || network) && supportsCompanionBackend() ? (report) => { diagnosticsReport = report; } : undefined,
      authorizeSocksListener: authorizeLiveSocksListener(ctx, current, calledName, cwd, launchCwdUnchanged, (latest) => selectShellSandbox(latest), (latest) => {
        const next = latest.enforcement.tool ? current(shellTool, stockInput, latest.rules) : undefined;
        return confinedRouteAvailable(shellTool, calledName) && next !== "deny" && (!needsApprovalOrReview(next, current) || needsApprovalOrReview(action, current));
      }, { toolCallId: id, ...(typeof params.command === "string" ? { command: params.command } : {}), toolInput: stockInput },
      preapprovedSocksOnce.length ? { version: state.version, grants: preapprovedSocksOnce } : undefined),
    });
    const definition = powerShell ? createPowerShellToolDefinition(ctx.cwd, {
      operations: { exec: (command, cwd, options) => operations.exec(sandboxPowerShellCommand(powerShell, command), cwd, options) },
      exposeSessionEnvironment: false,
    }) : createBashToolDefinition(ctx.cwd, { operations, shellPath, commandPrefix: bashSettings?.getShellCommandPrefix(),
      exposeSessionEnvironment: false });
    const denialGuidance = async () => {
      const report = await diagnosticsReport?.catch(() => undefined);
      if (!report) return;
      const latest = await liveState(active);
      if (!latest || latest.version !== state.version || (!latest.enforcement.filesystem && !latest.enforcement.network) || policy !== current) return;
      return shellSandboxDenialGuidance({
        cwd,
        rules,
        filesystemGrants,
        unixSocketGrants,
        report,
        commandFailed: failedSandboxCommand(processDiagnostics),
        enforceFilesystem: latest.enforcement.filesystem,
        enforceNetwork: latest.enforcement.network,
        canApprove: canRequestApproval(ctx, state) && launchCwdUnchanged(),
        retryGuidance: sandboxRetryGuidance(shellTool, calledName, state, ctx),
      });
    };
    let result: Awaited<ReturnType<typeof definition.execute>>;
    try {
      result = await definition.execute(id, stockInput, signal, onUpdate, ctx);
    } catch (error) {
      const guidance = await denialGuidance();
      if (guidance && error instanceof Error && !(error instanceof SandboxExecutorError)) error.message += `\n\n${guidance}`;
      else appendSandboxRetryGuidance(error, shellTool, calledName, state, ctx);
      throw error;
    }
    const guidance = await denialGuidance();
    return guidance ? { ...result, content: [...result.content, { type: "text" as const, text: guidance }] } : result;
  }

  async function executeSearch(tool: "grep" | "find", id: string, input: Record<string, unknown>, signal: AbortSignal | undefined,
    ctx: ExtensionContext, executeStock?: () => ReturnType<ReturnType<typeof createGrepToolDefinition>["execute"]>) {
    const calledName = executeStock ? tool : sandboxAlias(tool);
    const current = policy;
    const state = await requireState(signal);
    const guard = nativeCalls.get(id);
    nativeCalls.delete(id);
    const version = takeCallVersion(id, state, calledName, input);
    const bypassed = Boolean(executeStock) && state.enforcement.tool && current?.(tool, withoutSandboxAccess(input), state.rules) === "allow";
    if (executeStock && (!state.enforcement.filesystem || bypassed)) {
      requireStockRoute(calledName, version, input);
      return executeStock();
    }
    if (!version || !confinedRouteAvailable(tool, calledName) || (calledName !== tool && companionOwner(tool)) ||
        !state.enforcement.filesystem || !guard || !current) {
      throw new Error(`No current confined ${calledName} approval.`);
    }
    const stockInput = withoutSandboxAccess(input);
    validateSearchInput(tool, stockInput);
    if (guard.cwd !== canonicalCwd(ctx.cwd) || (guard.input !== undefined && guard.input !== JSON.stringify(input)) || nativeSubject(tool, input, true) !== guard.subject) throw new Error(`Sandbox path changed for ${tool}.`);
    const checkLaunch = async (prefetchedState?: SessionState) => {
      await guard.check(undefined, undefined, prefetchedState);
      if (!confinedRouteAvailable(tool, calledName) || (calledName !== tool && companionOwner(tool))) {
        throw new Error(`Tool availability changed before ${calledName} launch.`);
      }
    };
    const beforeLaunch = () => checkLaunch();
    await checkLaunch(state);
    const root = filesystemPaths(ctx.cwd, guard.target).at(-1)!;
    const rules = guard.sandboxTarget
      ? current.sandboxTarget(guard.sandboxTarget, state.rules)
      : sandboxFor(current, tool, stockInput, state);
    const grants = guard.searchGrants ?? [];
    const processDiagnostics: SandboxProcessStatus = {};
    let diagnosticsReport: Promise<SandboxDiagnosticReport> | undefined;
    const operations = sandboxedBash(rules, grants, async () => false, sandboxSession.signal, undefined, process.platform, {
      filesystem: true, network: state.enforcement.network, beforeLaunch,
      isolatedCommandEnvironment: true, onStderr: () => {}, processDiagnostics, reportExecutorErrors: true,
      onSandboxDiagnostics: supportsCompanionBackend() ? (report) => { diagnosticsReport = report; } : undefined,
    });
    const readable = (path: string) => {
      const paths = filesystemPaths(ctx.cwd, path);
      const access = rules.path(paths, true, "read");
      return access === "allow" || (access !== "deny" && grants.some((grant) => paths.every((entry) =>
        entry === grant.path || (grant.directory && isWithin(entry, grant.path)))));
    };
    const denialGuidance = async () => {
      const report = await diagnosticsReport?.catch(() => undefined);
      const diagnostic = report && kernelDenialDiagnostic(report.diagnostics, failedSandboxCommand(processDiagnostics));
      return diagnostic && `${diagnostic}\n\n${sandboxRetryGuidance(tool, calledName, state, ctx)}`;
    };
    try {
      const result = await runSandboxSearch(tool, stockInput, root, ctx.cwd, operations, signal, readable, processDiagnostics);
      const guidance = await denialGuidance();
      return guidance ? { ...result, content: [...result.content, { type: "text" as const, text: guidance }] } : result;
    } catch (error) {
      const guidance = await denialGuidance();
      if (guidance && error instanceof Error) error.message += `\n\n${guidance}`;
      else appendSandboxRetryGuidance(error, tool, calledName, state, ctx);
      throw error;
    }
  }
  async function executeCompanion(tool: SearchTool, owner: SearchOwner, id: string, input: Record<string, unknown>,
    signal: AbortSignal | undefined, ctx: ExtensionContext) {
    const guard = nativeCalls.get(id);
    nativeCalls.delete(id);
    const current = policy;
    const state = await requireState(signal);
    const fff = isFffTool(tool);
    if (!takeCallVersion(id, state, sandboxAlias(tool), input) || !state.enforcement.filesystem || !guard || !current ||
        guard.cwd !== canonicalCwd(ctx.cwd) || guard.companion?.owner !== owner.identity || guard.companion.cwd !== ctx.cwd || guard.companion.input !== JSON.stringify(input)) {
      throw new Error(`No current confined ${sandboxAlias(tool)} approval.`);
    }
    const stockInput = withoutSandboxAccess(input);
    validateCompanionInput(tool, stockInput);
    const frame = companionRequest(fff ? stockInput : { ...stockInput, path: guard.target }, signal);
    const grants = guard.companion.fff?.grants ?? guard.searchGrants ?? [];
    const exactMacOS = process.platform === "darwin";
    const retainWorker = exactMacOS && fff && grants.length === 0;
    const snapshot = async (prefetchedState?: SessionState) => {
      const latest = prefetchedState ?? await requireState(signal);
      await guard.check(undefined, undefined, latest);
      if (latest.version !== state.version || !latest.enforcement.filesystem || policy !== current ||
          !aliasAvailable(tool) || companionOwner(tool)?.identity !== owner.identity) {
        throw new Error(`Permission state or tool ownership changed for ${sandboxAlias(tool)}.`);
      }
      const cwd = realpathSync(ctx.cwd);
      // Never reuse the policy instance that memoized path resolution on an earlier check.
      const rules = guard.sandboxTarget
        ? current.sandboxTarget(guard.sandboxTarget, latest.rules)
        : sandboxFor(current, tool, stockInput, latest);
      let filesystem: ExactMacOSFilesystem | undefined;
      try {
        if (fff && guard.companion?.fff) {
          for (const { grant, paths } of guard.companion.fff.requests) {
            if (grant.path === "/" && grant.kind === "read") continue;
            if (!withinFffWorkspace(paths, guard.companion.cwd, cwd)) {
              throw new SandboxFilesystemGrantError(
                `Sandbox sandboxAccess.filesystem for ${sandboxAlias(tool)} must stay within its workspace: ${formatSandboxPath(paths[0])}.`,
                grant,
              );
            }
            if (exactMacOS && !grant.directory && paths.length !== 1) {
              throw new SandboxFilesystemGrantError(
                `Cannot enforce an exact file-only FFF grant for ${formatSandboxPath(paths[0])}.`,
                grant,
              );
            }
          }
        }
        if (exactMacOS) filesystem = fff ? compileFffFilesystem(rules, cwd, grants, undefined, "darwin")
          : compileCompanionFilesystem(rules, cwd, grants, undefined, "darwin");
      } catch (error) {
        throw error instanceof SandboxFilesystemPolicyError ? error : new SandboxExecutorError(error);
      }
      const key = JSON.stringify([owner.identity, latest.version, cwd, rules.selection, filesystem, latest.grants]);
      return { key, cwd, rules, filesystem };
    };
    let previous = fffWorkers.get(tool);
    let worker: ReturnType<typeof startCompanionWorker> | undefined;
    let accepted = false;
    try {
      requireCompanionBackend();
      if (exactMacOS) requireExactMacOSFilesystem();
      const { key, cwd, rules, filesystem } = await snapshot(state);
      const check = async () => {
        if ((await snapshot()).key !== key) throw new Error(`Sandbox filesystem policy changed for ${sandboxAlias(tool)}.`);
      };
      previous = fffWorkers.get(tool);
      const reused = retainWorker && previous?.key === key && !previous.worker.closed ? previous.worker : undefined;
      if (!reused && previous) previous.worker.close();
      if (fff && input.cursor !== undefined && !reused) throw new Error("Confined search cursor expired. Restart without a cursor.");
      signal?.throwIfAborted();
      worker = reused ?? startCompanionWorker(tool, owner, cwd, rules, grants, filesystem, state.enforcement.network, sandboxSession.signal, check);
      if (retainWorker) fffWorkers.set(tool, { key, owner: owner.identity, worker });
      const text = await worker.run(frame, signal);
      await check();
      accepted = true;
      const cursorNote = fff && !retainWorker ? "\n\nThe worker was confined to this call; any returned cursor is not reusable." : "";
      return { content: [{ type: "text" as const, text: text + cursorNote }], details: undefined };
    } catch (error) {
      appendSandboxRetryGuidance(error, tool, sandboxAlias(tool), state, ctx);
      throw error;
    } finally {
      if (!retainWorker || !accepted) {
        const discard = worker ?? previous?.worker;
        discard?.close();
        if (fffWorkers.get(tool)?.worker === discard) fffWorkers.delete(tool);
      }
    }
  }
  const stockGrep = createGrepToolDefinition(process.cwd());
  const stockFind = createFindToolDefinition(process.cwd());
  const grepAliasDefinition: typeof stockGrep = {
    ...stockGrep,
    description: "Search file contents with OS filesystem sandbox enforcement using the grep policy. Requires rg on PATH.",
    execute: (id, params, signal, _update, ctx) => executeSearch("grep", id, params, signal, ctx),
  };
  const findAliasDefinition: typeof stockFind = {
    ...stockFind,
    description: "Search for files by glob with OS filesystem sandbox enforcement using the find policy. Requires fd on PATH.",
    execute: (id, params, signal, _update, ctx) => executeSearch("find", id, params, signal, ctx),
  };
  registerCheckedTool({ ...stockGrep, execute: (id, params, signal, update, ctx) => executeSearch("grep", id, params, signal, ctx,
    () => createGrepToolDefinition(ctx.cwd).execute(id, params, signal, update, ctx)) });
  registerCheckedTool({ ...stockFind, execute: (id, params, signal, update, ctx) => executeSearch("find", id, params, signal, ctx,
    () => createFindToolDefinition(ctx.cwd).execute(id, params, signal, update, ctx)) });

  pi.registerCommand("permission-groups", {
    description: "Inspect and manage tool and sandbox permissions for this session",
    getArgumentCompletions: (prefix) => permissionCommandCompletions(prefix, policy?.sessionRuleOptions(), listTypes(), activeSlashCommands()),
    handler: async (args, ctx) => {
      if (isChild) {
        ctx.ui.notify("Manage permissions from the parent session.", "warning");
        return;
      }
      try {
        const words = sessionCommandWords(args);
        const customTypes = listTypes();
        const subcommands = activeSlashCommands();
        if (words.length >= 1 && words[0] === "get") {
          if (!policy) {
            if (words.length === 1) {
              const modes = [
                `tool=${sessionState.enforcement.tool ? "enforce" : "yolo"}`,
                `sandbox.filesystem=${sessionState.enforcement.filesystem ? "enforce" : "yolo"}`,
                `sandbox.network=${sessionState.enforcement.network ? "enforce" : "yolo"}`,
                `userShell=${sessionState.enforcement.userShell !== false ? "enforce" : "yolo"}`,
                ...[...customTypes.keys()].map((name) => `${name}=${sessionState.enforcement.custom?.[name] !== false ? "enforce" : "yolo"}`),
              ];
              ctx.ui.notify(`Policy unavailable (${policyError ?? "not loaded"}).\nenforcement: ${modes.join(", ")}`, "warning");
              return;
            }
            ctx.ui.notify(policyError ?? "Permission policy is unavailable.", "warning");
            return;
          }
          const { text } = policy.inspectCommand(words, { session: sessionState.rules, enforcement: sessionState.enforcement });
          ctx.ui.notify(text, "info");
          return;
        }
        if (words.length >= 1 && subcommands.has(words[0]!)) {
          const cmdDef = subcommands.get(words[0]!)!;
          const message = await cmdDef.execute(words.slice(1), {
            cwd: ctx.cwd,
            enforcement: {
              tool: sessionState.enforcement.tool,
              filesystem: sessionState.enforcement.filesystem,
              network: sessionState.enforcement.network,
              userShell: sessionState.enforcement.userShell,
              ...sessionState.enforcement.custom,
            },
            commandContext: ctx,
            notify: (msg, level = "info") => ctx.ui.notify(msg, level),
          });
          if (typeof message === "string" && message) ctx.ui.notify(message, "info");
          return;
        }
        const enforcement = updateEnforcement(sessionState.enforcement, words, new Set(customTypes.keys()));
        if (enforcement) {
          if (canonicalAuthority.leases.size) {
            ctx.ui.notify(pendingCanonical, "warning");
            return;
          }
          sessionState = { ...sessionState, enforcement, version: randomUUID() };
          closeFffWorkers();
          syncCanonicalVersion();
          const scope = words.length === 1 ? "tool and sandbox" : words[1]!;
          if (words.at(-1) === "enforce") ctx.ui.notify(`Enforcing ${scope} permissions for this session.`, "info");
          else ctx.ui.notify(`YOLO mode: ${scope} enforcement is off for this session.`, "warning");
          return;
        }
        if (words.length >= 1 && words[0] === "set") {
          if (canonicalAuthority.leases.size) {
            ctx.ui.notify(pendingCanonical, "warning");
            return;
          }
          const ruleOptions = policy?.sessionRuleOptions() ?? { customTypes: new Set(customTypes.keys()) };
          const { rules, message } = applySessionRuleUpdate(sessionState.rules, words, ruleOptions);
          if (policy && (words[1] === "sandbox" || words[1]?.startsWith("sandbox."))) {
            validatePolicySandboxBackend(policy, ctx.cwd, {
              session: rules,
              scopes: {
                filesystem: words[1] === "sandbox" || words[1] === "sandbox.filesystem",
                network: words[1] !== "sandbox.filesystem",
              },
            });
          }
          sessionState = { ...sessionState, rules, grants: sessionState.grants.filter(({ kind }) => kind !== "filesystem" && kind !== "socksListener" && kind !== "unixSocket"), version: randomUUID() };
          closeFffWorkers();
          syncCanonicalVersion();
          ctx.ui.notify(message, "info");
          return;
        }
        throw new Error("expected get, set, yolo, enforce, or a registered subcommand");
      } catch (error) {
        ctx.ui.notify(`Usage: /permission-groups get [<type>[.<subtype>] [<pattern> [<param-pattern>]]], /permission-groups set <type>[.<subtype>] [<pattern> [<param-pattern>]] <yolo|enforce|target>, /permission-groups yolo|enforce (${error instanceof Error ? error.message : String(error)})`, "warning");
      }
    },
  });

  // Pi rebinds extensions for new/resumed/forked sessions and on reload.
  pi.on("session_start", (event, ctx) => {
    lastReviewContext = ctx;
    pi2RpcSession = ctx.mode === "rpc" && Boolean(process.env.PI_NVIM_SCOPE_FILE);
    pi2Subsession = !isEnvChild && isPi2Subsession(pi2RpcSession);
    isChild = isEnvChild;
    parent = envParent;
    currentSessionId = ctx.sessionManager?.getSessionId?.();
    currentSessionFile = ctx.sessionManager?.getSessionFile?.();
    syncWidgetRelay();
    installCanonicalWrappersOnNextRun = true;
    const manager = ctx.sessionManager;
    if (manager) {
      const automatic = automaticAliasesOnReload.get(manager);
      if (event.reason === "reload" && automatic && automatic.sessionId === manager.getSessionId()) {
        for (const name of automatic.aliases) autoSelectedAliases.add(name);
      }
      automaticAliasesOnReload.delete(manager);
    }
    stopRelay?.();
    stopRelay = undefined;
    sessionState = newSession(ctx.cwd);
    humanApprovals = [];
    latestParentGrants = [];
    lastBaseSystemPromptOptions = undefined;
    const extractedBasePrompt = extractBasePromptFromContext(ctx, true) ?? { contextFiles: [] };
    baseSystemPrompt = extractedBasePrompt.systemPrompt;
    basePiContextFiles = extractedBasePrompt.contextFiles;
    baseRepoRules = discoverRepoRuleFiles(ctx.cwd, basePiContextFiles);
    baseRepoRulesCwd = ctx.cwd;
    policy = undefined;
    _setActiveRuntimeState(undefined, isChild ? (event.reason === "reload" ? undefined : null) : sessionState.enforcement);
    _setEnforcementRefresher(async (signal) => {
      const sessionSignal = sandboxSession.signal;
      const latest = await liveState(signal);
      if (!latest || sessionSignal.aborted || signal?.aborted) {
        if (!sessionSignal.aborted && isChild) _setActiveRuntimeState(policy, null);
        return undefined;
      }
      return getEnforcement();
    });
    previews.reset(ctx);
    approvedDiffs.clear();
    sandboxSession.abort();
    pendingProjectLooseningTask = undefined;
    closeFffWorkers();
    sandboxSession = new AbortController();
    nativeCalls.clear();
    shellApprovals.clear();
    callVersions.clear();
    if (!readyEmitted) {
      readyEmitted = true;
      pi.events?.emit("pi-permission-groups:ready", registrationAPI);
    }
    const trusted = ctx.isProjectTrusted?.() === true;
    lastPolicyContext = {
      cwd: ctx.cwd,
      trusted,
      allowProjectLoosening: false,
      fallbackGlobalOnLooseningError: trusted,
    };
    let pendingProjectLoosening: Extract<ProjectPolicyLooseningInspection, { status: "prompt_required" }> | undefined;
    let pendingProjectLooseningCwd: string | undefined;
    if (trusted) {
      try {
        const canonicalStartCwd = normalizeProjectPath(ctx.cwd);
        const inspection = inspectProjectPolicyLoosening(ctx.cwd, true);
        if (inspection.status === "prompt_required") {
          if (!isChild && !isPi2Subsession(pi2RpcSession) && ctx.hasUI) {
            pendingProjectLoosening = inspection;
            pendingProjectLooseningCwd = canonicalStartCwd;
          }
          reloadPolicy(ctx.cwd, true, ctx.hasUI ? (msg) => ctx.ui.notify(msg, "error") : undefined, {
            allowProjectLoosening: false,
            fallbackGlobalOnLooseningError: true,
          });
        } else if (inspection.status === "trusted") {
          const loaded = reloadPolicy(ctx.cwd, true, ctx.hasUI ? (msg) => ctx.ui.notify(msg, "error") : undefined, {
            allowProjectLoosening: { expectedCwd: canonicalStartCwd, expectedHashes: inspection.hashes },
            fallbackGlobalOnLooseningError: true,
          });
          if (loaded && !loaded.projectLooseningAllowed) {
            const retryCanonicalCwd = normalizeProjectPath(ctx.cwd);
            const reinspected = inspectProjectPolicyLoosening(ctx.cwd, true);
            if (reinspected.status === "prompt_required" && !isChild && !isPi2Subsession(pi2RpcSession) && ctx.hasUI) {
              pendingProjectLoosening = reinspected;
              pendingProjectLooseningCwd = retryCanonicalCwd;
            }
          }
        } else {
          reloadPolicy(ctx.cwd, true, ctx.hasUI ? (msg) => ctx.ui.notify(msg, "error") : undefined, {
            allowProjectLoosening: false,
            fallbackGlobalOnLooseningError: true,
          });
        }
      } catch (error) {
        const message = `Unable to load permission policy: ${error instanceof Error ? error.message : String(error)}`;
        activatePolicy(undefined, message);
        if (ctx.hasUI) ctx.ui.notify(message, "error");
      }
    } else {
      reloadPolicy(ctx.cwd, false, ctx.hasUI ? (msg) => ctx.ui.notify(msg, "error") : undefined);
    }
    syncAiReviewerWidget(ctx, policy);
    aliases = ctx.sessionManager ? [ctx.sessionManager.getSessionId(), ctx.sessionManager.getSessionFile()]
      .filter((id): id is string => Boolean(id)) : [];
    transitionClosed = false;
    const sessionId = aliases[0];
    if (sessionId && (isChild || pi2Subsession)) {
      const previous = canonicalProcess.calls.get(sessionId);
      if (previous) canonicalCalls = previous;
      else canonicalProcess.calls.set(sessionId, canonicalCalls);
    }
    if (sessionId && !isChild) {
      canonicalVersion(canonicalAuthority);
      const previous = canonicalProcess.authorities.get(sessionId);
      if (previous) canonicalAuthority = previous;
      else canonicalProcess.authorities.set(sessionId, canonicalAuthority);
    }
    deferredCanonicalReset = !isChild && canonicalAuthority.leases.size > 0;
    if (!isChild) syncCanonicalVersion();
    if (aliases.length) {
      const timeout = approvalTimeoutMs || undefined;
      stopRelay = serveApprovals(aliases, approvalTimeoutMs, (request, signal) => {
        // State lookups and headless forwarding must not wait on the prompt queue.
        if (isChild) return parent ? requestScopedApproval(parent, { ...request, route: route(request.route) }, approvalTimeoutMs, signal)
          : Promise.resolve(undefined);
        if (!ctx.hasUI) return Promise.resolve(undefined);
        return queue(async (): Promise<ScopedApprovalReply> => {
          if (signal.aborted) return;
          const { version, enforcement } = sessionState;
          if (request.scope?.kind === "socksListener" && request.tool === socksListenerTool) {
            if (!enforcement.network || version !== request.version || transitionClosed ||
                request.reviewTarget !== undefined || Object.keys(request.input).length || canonicalCwd(request.cwd) !== request.cwd) return;
            const key = socksListenerGrantKey(request.scope, request.cwd);
            const choice = await promptSocksListener(ctx, request.scope, request.cwd, signal);
            if (signal.aborted || transitionClosed || version !== sessionState.version || canonicalCwd(request.cwd) !== request.cwd) return;
            if (choice === "Allow") return choice;
            if (choice === sessionChoice) return { commit: async () => !signal.aborted && !transitionClosed && canonicalCwd(request.cwd) === request.cwd &&
              addGrant(version, { kind: "socksListener", key }) };
            return;
          }
          if (request.scope?.kind === "userShell") {
            if (request.tool !== "userShell" || enforcement.userShell === false || version !== request.version || transitionClosed ||
              typeof request.input.command !== "string") return;
            const choice = await ctx.ui.select(
              `Allow operator shell command \`${singleLine(request.input.command)}\`?`,
              ["Allow", "Deny"],
              { signal, timeout },
            );
            if (signal.aborted || transitionClosed || version !== sessionState.version) return;
            return choice === "Allow" ? "Allow" : undefined;
          }
          const layer = request.scope?.kind === "unixSocket" || request.scope?.kind === "socksListener"
            ? "network"
            : request.scope?.kind ?? "tool";
          if (!enforcement[layer] || (request.scope && version !== request.version)) return;
          const candidate = scopedGrantInfo(request);
          if (request.scope && !candidate) return;
          const isPi2 = ctx.mode === "rpc" && Boolean(process.env.PI_NVIM_SCOPE_FILE);
          const fileReview = request.tool === "write" || request.tool === "edit";
          const hasPi2Reviewer = (p: Policy | undefined) =>
            p !== undefined && [...p.reviewerChains.values()].some((chain) => chain.steps.some((step) => step.name === "pi2.nvim"));
          if (fileReview && request.pi2DiffReview === true && request.reviewTarget !== undefined && hasPi2Reviewer(policy)) {
            if (transitionClosed) return;
            const previewPath = reviewPath(request.tool as DiffTool, request.input);
            if (request.scope?.kind !== "tool" || !candidate || !previewPath || !isAbsolute(previewPath) ||
                nativeAbsolutePath(request.cwd, previewPath) === request.reviewTarget) return;
            const reviewed = await pi2NvimReviewer.review({}, {
              kind: "tool",
              cwd: request.cwd,
              tool: request.tool,
              input: request.input,
              forwarded: true,
              reviewTarget: request.reviewTarget,
            }, makeReviewContext(ctx, request.cwd, signal, {
              reviewForwardedDiff: async (): Promise<ReviewOutcome> => {
                const reply = await reviewForwardedDiff(ctx, request, signal, timeout);
                if (transitionClosed || version !== sessionState.version) return { decision: "deny" };
                if (reply === "Allow") return { decision: "allow" };
                if (reply && typeof reply === "object" && "denialReason" in reply) return { decision: "deny", reason: reply.denialReason };
                return { decision: "deny" };
              },
            }));
            if (reviewed.decision === "allow") return "Allow";
            if (reviewed.decision === "deny") return reviewed.reason ? { denialReason: reviewed.reason } : undefined;
            // Fallback to "ask" falls through to selectPermission below.
          } else if (isPi2 && fileReview && request.pi2DiffReview === true && hasPi2Reviewer(policy)) {
            if (transitionClosed) return;
            // The child sends an unscoped generic request only for a replacement
            // whose applicable sandbox is explicitly off.
            if (enforcement.filesystem || request.scope) return;
          }
          const event: PermissionCall = { toolName: request.tool, toolCallId: `forwarded-${randomUUID()}`,
            input: request.reviewTarget === undefined ? request.input : { ...request.input, path: request.reviewTarget },
            previewInput: request.reviewTarget === undefined ? undefined : request.input };
          const description = candidate?.description ?? request.sessionDescription;
          const choices = candidate?.choices ?? genericPromptChoices(description);
          const choice = await selectPermission(ctx, event, isPi2, description, choices, undefined, { cwd: request.cwd, signal, timeout, ...(request.reviewNote ? { reviewNote: request.reviewNote } : {}) });
          if (signal.aborted || version !== sessionState.version || (fileReview && transitionClosed)) return;
          if (!choice) return;
          if ("denialReason" in choice) return choice;
          if (isPi2 && fileReview && choice.action.kind === "session") return;
          if (choice.action.kind === "session" && candidate) {
            const action = choice.action;
            const grants = candidate.grantsFor(action);
            if (!grants) return;
            return {
              commit: async () => !signal.aborted &&
                JSON.stringify(scopedGrantInfo(request)?.grantsFor(action)) === JSON.stringify(grants) &&
                addGrants(version, grants),
              ...(action.readWrite ? { readWrite: true as const } : {}),
            };
          }
          if (choice.action.kind === "allow") return choice.action.readWrite ? "Allow read/write" : "Allow";
          if (choice.action.kind === "session" && !request.scope) return sessionChoice;
          if (choice.action.kind === "denyWithReason") {
            const reason = (await ctx.ui.input(`Reason for denying \`${singleLine(request.tool)}\``, undefined, { signal, timeout }))?.trim();
            if (reason && !signal.aborted && version === sessionState.version) return { denialReason: reason };
          }
        });
      }, async (previous, signal) => {
        const state = await liveState(signal, previous);
        if (!state || isChild) return state;
        return { ...state, canonicalAuthority: canonicalEndpoint(), ...(transitionClosed && { canonicalAdmissionClosed: true as const }),
          ...(!ctx.hasUI && { approvalUnavailable: true as const }) };
      }, undefined, (widgetEvent, previousRoute) => {
        if (isChild) {
          if (parent) void notifyAiReviewerWidget(parent, route(previousRoute), widgetEvent);
          return;
        }
        if (!ctx.hasUI) return;
        const reviewCtx = makeReviewContext(ctx, ctx.cwd);
        if (widgetEvent.phase === "begin") {
          aiReviewerWidget.beginRemote(reviewCtx, widgetEvent.reviewId, widgetEvent.kind, widgetEvent.target, widgetEvent.model);
        } else {
          aiReviewerWidget.finishRemote(reviewCtx, widgetEvent.reviewId, widgetEvent);
          notifyAiReviewerResult(reviewCtx, {
            outcome: widgetEvent.outcome,
            kind: widgetEvent.kind,
            target: widgetEvent.target,
            rationale: widgetEvent.rationale,
            model: widgetEvent.model,
            durationMs: widgetEvent.durationMs,
            attempts: widgetEvent.attempts,
          });
        }
      });
    }
    if ((isChild && parent) || pi2Subsession) {
      return liveState(sandboxSession.signal).then(() => undefined, () => undefined);
    }
    if (pendingProjectLoosening) {
      const sessionSignal = sandboxSession.signal;
      const sessionEpoch = sessionState.epoch;
      const initialInspection = pendingProjectLoosening;
      let expectedCanonicalCwd = pendingProjectLooseningCwd ?? normalizeProjectPath(ctx.cwd);
      // Do not block session_start: Pi's RPC mode attaches stdin for
      // extension_ui_response only after session_start returns.
      const task = new Promise<void>((resolve) => {
        setImmediate(() => {
          if (sessionSignal.aborted || transitionClosed || sessionState.epoch !== sessionEpoch) {
            if (pendingProjectLooseningTask === task) pendingProjectLooseningTask = undefined;
            resolve();
            return;
          }
          void queue(async () => {
            let currentInspection: Extract<ProjectPolicyLooseningInspection, { status: "prompt_required" }> | undefined = initialInspection;
            while (currentInspection) {
              if (sessionSignal.aborted || transitionClosed || sessionState.epoch !== sessionEpoch) return;
              const expectedHashes = currentInspection.hashes;
              const allowed = await promptProjectPolicyLoosening(ctx, pi2RpcSession, currentInspection, sessionSignal, approvalTimeoutMs || undefined);
              if (sessionSignal.aborted || transitionClosed || sessionState.epoch !== sessionEpoch) return;
              if (!allowed) return;

              if (saveVerifiedTrustedProjectHashes(ctx.cwd, expectedCanonicalCwd, expectedHashes)) {
                closeFffWorkers();
                sessionState = { ...sessionState, version: randomUUID() };
                syncCanonicalVersion();
                const loaded = reloadPolicy(ctx.cwd, true, ctx.hasUI ? (msg) => ctx.ui.notify(msg, "error") : undefined, {
                  allowProjectLoosening: { expectedCwd: expectedCanonicalCwd, expectedHashes },
                  fallbackGlobalOnLooseningError: true,
                });
                syncAiReviewerWidget(ctx, policy);
                if (!loaded || loaded.projectLooseningAllowed) return;
              }

              const currentCanonicalCwd = normalizeProjectPath(ctx.cwd);
              const reinspected = inspectProjectPolicyLoosening(ctx.cwd, true);
              if (sessionSignal.aborted || transitionClosed || sessionState.epoch !== sessionEpoch) return;
              if (reinspected.status === "prompt_required") {
                expectedCanonicalCwd = currentCanonicalCwd;
                currentInspection = reinspected;
                continue;
              }
              closeFffWorkers();
              sessionState = { ...sessionState, version: randomUUID() };
              syncCanonicalVersion();
              const reloaded = reloadPolicy(ctx.cwd, true, ctx.hasUI ? (msg) => ctx.ui.notify(msg, "error") : undefined, {
                allowProjectLoosening: reinspected.status === "trusted"
                  ? { expectedCwd: currentCanonicalCwd, expectedHashes: reinspected.hashes }
                  : false,
                fallbackGlobalOnLooseningError: true,
              });
              syncAiReviewerWidget(ctx, policy);
              if (reinspected.status === "trusted" && reloaded && !reloaded.projectLooseningAllowed) {
                const retry = inspectProjectPolicyLoosening(ctx.cwd, true);
                if (retry.status === "prompt_required") {
                  expectedCanonicalCwd = normalizeProjectPath(ctx.cwd);
                  currentInspection = retry;
                  continue;
                }
              }
              return;
            }
          })
            .catch((error) => {
              if (!sessionSignal.aborted && !transitionClosed && sessionState.epoch === sessionEpoch && ctx.hasUI) {
                ctx.ui.notify(
                  `Project permission policy check failed; keeping restrictive policy: ${error instanceof Error ? error.message : String(error)}`,
                  "error",
                );
              }
            })
            .finally(() => {
              if (pendingProjectLooseningTask === task) pendingProjectLooseningTask = undefined;
              resolve();
            });
        });
      });
      pendingProjectLooseningTask = task;
    }
  });

  pi.on("session_shutdown", (event, ctx) => {
    pendingProjectLooseningTask = undefined;
    if (event?.reason === "reload") {
      const aliases = pi.getActiveTools().filter((name) => autoSelectedAliases.has(name));
      if (aliases.length) automaticAliasesOnReload.set(ctx.sessionManager, { sessionId: ctx.sessionManager.getSessionId(), aliases });
    }
    _resetRegistryForReload();
    aiReviewerWidget.reset(ctx?.ui);
    activeAiReviewerResultRecorder = undefined;
    activeAiReviewerWidgetRelay = undefined;
    aiReviewerResults.clear();
    lastBaseSystemPromptOptions = undefined;
    baseSystemPrompt = undefined;
    basePiContextFiles = [];
    baseRepoRules = [];
    baseRepoRulesCwd = undefined;
    transitionClosed = true;
    if (!isChild) canonicalVersion(canonicalAuthority);
    sandboxSession.abort();
    closeFffWorkers();
    stopRelay?.();
    stopRelay = undefined;
    nativeCalls.clear();
    shellApprovals.clear();
    callVersions.clear();
  });

  async function decide(event: ToolCallEvent, ctx: ExtensionContext) {
    lastReviewContext = ctx;
    const { toolName: calledName, toolCallId } = event;
    const aliasTool = confinedTools.find((name) => sandboxAlias(name) === calledName);
    const matchedOriginal = confinedTools.find((name) => name === calledName);
    const confinedOriginal = matchedOriginal && (!isFffTool(matchedOriginal) || toolInfo(matchedOriginal) !== undefined)
      ? matchedOriginal : undefined;
    const leasedOriginal = isLeasedOriginal(calledName);
    const toolName = aliasTool ?? calledName;
    const isFileTool = toolName === "edit" || toolName === "write";
    const active = AbortSignal.any([sandboxSession.signal, ...(ctx.signal ? [ctx.signal] : [])]);
    // Fetch after queueing so subsequent decisions cannot use a stale parent approval.
    const initialState = await liveState(active);
    if (!initialState || active.aborted) return rejected(deferredCanonicalReset ? pendingCanonical : unavailableParent);
    const state = initialState;
    const { tool, filesystem, network } = state.enforcement;
    if (aliasTool) {
      const unavailable = aliasUnavailableReason(aliasTool, state);
      if (unavailable) return rejected(unavailable);
    }
    const isPi2Rpc = ctx.mode === "rpc" && Boolean(process.env.PI_NVIM_SCOPE_FILE);
    const aliasGuidance = () => {
      if (!confinedOriginal || !aliasAvailable(confinedOriginal) || !sandboxLayerActive(confinedOriginal, state)) {
        return confinedOriginal ? " No sandbox alias is available for this call." : "";
      }
      const alias = sandboxAlias(confinedOriginal);
      const schema = registeredRouteSchema(alias);
      if (!schema) return " No sandbox alias is available for this call.";
      const bashFeatures = isPi2Rpc && calledName === "bash" ? ` ${pi2BashReminder}` : "";
      const approval = canRequestApproval(ctx, state) ? "" : " Sandbox ask requests cannot be approved without an approval UI.";
      return ` Use ${alias} instead, with sandboxAccess if needed and permitted by policy.${bashFeatures}${approval} Check for partial side effects before retrying a previously executed operation.
Registered parameter schema for ${alias}: ${schema}`;
    };
    const original = leasedOriginal ? toolInfo(calledName) : undefined;
    const checked = ownsTool(original, checkedToolParameters.get(calledName));
    // Pi does not expose the dispatch wrapper to this hook. Canonical routing
    // requires stable registrations and fails closed on detectable owner changes.
    const rejectUnownedCanonical = () => {
      const pi2Search = needsPi2Companion(confinedOriginal!, pi.getAllTools());
      const guidance = (isFffTool(confinedOriginal!) || pi2Search) && !supportsCompanionBackend()
        ? " No supported confined route is available on this backend."
        : pi2Search && !companionOwner(confinedOriginal!)
          ? " The Pi2 search companion could not be verified; no stock replacement was run." : aliasGuidance();
      return rejected(`Cannot use canonical ${calledName} with sandbox enforcement active.${guidance}`);
    };
    const stock = original?.sourceInfo?.source === "builtin";
    const replacementOwner = foreignToolOwner(original);
    if (leasedOriginal && !checked && !stock && replacementOwner === undefined) {
      return rejected(`No effective owner is available for ${calledName}.`);
    }
    function originalUnchanged() {
      if (!leasedOriginal) return true;
      const current = toolInfo(calledName);
      return current?.parameters === original?.parameters && (replacementOwner !== undefined
        ? foreignToolOwner(current) === replacementOwner
        : checked ? ownsTool(current, checkedToolParameters.get(calledName)) : current?.sourceInfo?.source === "builtin");
    }
    async function admitOriginal(expectedPolicy: Policy | undefined = policy) {
      const changed = () => rejected(`Tool ownership changed during approval for ${calledName}.`);
      if (!originalUnchanged()) return changed();
      if (policy !== expectedPolicy) return rejected(`Permission state changed for ${toolName}.`);
      if (leasedOriginal && !await admitCanonical(event, state, active)) {
        return rejected(transitionClosed || state.canonicalAdmissionClosed ? transitionCanonical
          : `Could not secure a current authorization for ${calledName}. Retry after the permission state settles.`);
      }
      if (!originalUnchanged()) return changed();
      if (policy !== expectedPolicy) return rejected(`Permission state changed for ${toolName}.`);
    }
    const guardedRoute = checked && sandboxLayerActive(calledName, state);
    const confined = aliasTool ?? (guardedRoute ? confinedOriginal : undefined);
    const supportsSandboxRoute = () => aliasTool !== undefined ? aliasAvailable(aliasTool) && sandboxLayerActive(aliasTool, state)
      : guardedRoute && originalUnchanged();
    const unavailableSandboxRoute = (targetGroup: string) => rejected(`Cannot route ${calledName} to sandbox group ${JSON.stringify(targetGroup)}: no supported sandbox route with the active enforcement layers.${aliasGuidance()} ` +
      (canRequestApproval(ctx, state) ? "Use ask for explicit approval or allow only if unsandboxed execution is intended."
        : "Use allow only if unsandboxed execution is intended."));
    const isGuarded = aliasTool !== undefined || checked;
    const declared = isGuarded && isRecord(event.input) && "sandboxAccess" in event.input && event.input.sandboxAccess !== undefined;
    if (!tool && !filesystem && !network) {
      if (declared) return rejected("Sandbox enforcement is not active.");
      if (isGuarded && typeof toolCallId === "string") callVersions.set(toolCallId, { version: state.version, calledName, input: JSON.stringify(event.input), policy });
      previews.allowLiveEdit(event);
      return admitOriginal();
    }
    const input: unknown = event.input;
    if (!isRecord(input)) return rejected(`Invalid ${toolName} input.`);

    const stockInput = isGuarded ? withoutSandboxAccess(input) : input;
    const needsFileReview = isFileTool && replacementOwner === undefined;
    const path = needsFileReview ? reviewPath(toolName, input) : undefined;
    if (needsFileReview && path === undefined) return rejected(`Invalid ${toolName} input.`);

    const loaded = policy;
    if (!loaded && (tool || (filesystem && supportsPathRules(toolName)) || (isShellTool(toolName) && (filesystem || network)))) {
      return rejected(policyError ?? "Permission policy is unavailable.");
    }
    let guard: NativeGuard | undefined;
    let authorizeFilesystemGuard: ((selectedSandboxTarget?: string) => Promise<ReturnType<typeof rejected> | undefined>) | undefined;
    let stateStale = false;
    const { version } = state;
    const inputSnapshot = JSON.stringify(input);
    const replacementInput = replacementOwner === undefined ? undefined : JSON.stringify(input);
    const replacementInputUnchanged = () => replacementInput === undefined || replacementInput === JSON.stringify(event.input);
    async function checkVersion() {
      if ((await requireState(active)).version !== version || policy !== loaded) {
        throw new Error(`Permission state changed for ${toolName}.`);
      }
    }
    async function permit(toolApproval = false, reviewedInput?: string, confineShell = true, routedSandboxTarget?: string) {
      if (isGuarded && typeof toolCallId === "string") {
        callVersions.set(toolCallId, { version, calledName, input: inputSnapshot, policy: loaded });
        if (guard) nativeCalls.set(toolCallId, guard);
      }
      if (confineShell && confined && isShellTool(confined) && typeof toolCallId === "string") {
        if (JSON.stringify(event.input) !== inputSnapshot) return rejected(`Tool arguments changed during approval for ${calledName}.`);
        shellApprovals.set(toolCallId, {
          version, calledName, input: inputSnapshot, cwd: canonicalCwd(ctx.cwd), approved: toolApproval, policy: loaded,
          ...(routedSandboxTarget ? { sandboxTarget: routedSandboxTarget } : {}),
        });
      }
      const rejection = await admitOriginal(loaded);
      return rejection ?? (!replacementInputUnchanged() || (reviewedInput !== undefined && reviewedInput !== JSON.stringify(event.input))
        ? rejected(`Tool arguments changed during approval for ${calledName}.`) : undefined);
    }
    const toolRequestId = randomUUID();
    let action: string | undefined;
    let initialAction: string | undefined;
    const emitToolDecision = (decision: "allow" | "deny", source: PermissionDecisionSource, info?: { reviewer?: string; approvalScope?: "once" | "session"; reason?: string; humanReason?: string; target?: string }) => {
      emitDecision({
        requestId: toolRequestId,
        kind: "tool",
        cwd: ctx.cwd,
        decision,
        source,
        tool: toolName,
        ...(typeof toolCallId === "string" ? { toolCallId } : {}),
        ...(typeof stockInput.command === "string" ? { command: stockInput.command } : {}),
        ...(typeof stockInput.path === "string" ? { path: stockInput.path } : {}),
        ...(info?.reviewer ? { reviewer: info.reviewer } : {}),
        ...(info?.approvalScope ? { approvalScope: info.approvalScope } : {}),
        ...(info?.reason ? { reason: info.reason } : {}),
        ...(info?.target ?? action ?? initialAction ? { matchedPolicy: { target: info?.target ?? action ?? initialAction } } : {}),
      }, info?.humanReason ? { humanReason: info.humanReason } : undefined);
    };
    try {
      action = tool ? loaded!(toolName, stockInput, state.rules) : undefined;
      initialAction = action;
      const isSandboxRoute = action !== undefined && (action === "sandbox" || loaded!.sandboxTargets().has(action));
      if (action === "deny") {
        emitToolDecision("deny", "policy", { reason: `Permission policy denied ${toolName}.` });
        return rejected(`Permission policy denied ${toolName}.`);
      }
      const parsedAccess = declared ? sandboxAccessRequests(input, { allowNetworkResources: isShellTool(toolName) }) : { filesystem: [], unixSockets: [], unauthenticatedSocksProxy: [] };
      if (parsedAccess.filesystem.length > 0 && !filesystem) return rejected("Sandbox filesystem enforcement is not active.");
      if ((parsedAccess.unixSockets.length > 0 || parsedAccess.unauthenticatedSocksProxy.length > 0) && !network) {
        return rejected("Sandbox network enforcement is not active.");
      }
      const requests = parsedAccess.filesystem;
      if (action === "allow" && !aliasTool) {
        if (declared) return rejected(`Cannot request sandbox access on an unsandboxed ${calledName} call.`);
        previews.allowLiveEdit(event);
        const permitted = await permit(false, undefined, false);
        if (permitted === undefined) emitToolDecision("allow", "policy");
        return permitted;
      }
      if (confinedOriginal && sandboxLayerActive(confinedOriginal, state) && !checked) {
        return rejectUnownedCanonical();
      }
      const workspaceIndex = aliasTool !== undefined && isFffTool(aliasTool);
      const owner = aliasTool && companionOwner(aliasTool);
      if (owner && aliasTool && (aliasTool === "grep" || aliasTool === "find" || isFffTool(aliasTool))) {
        requireCompanionBackend();
        validateCompanionInput(aliasTool, stockInput);
      } else if (confined === "grep" || confined === "find") validateSearchInput(confined, stockInput);
      const pathTool = replacementOwner === undefined && supportsPathRules(toolName);
      const pathForApproval = () => nativeSubject(toolName, stockInput, filesystem);
      const subject = pathTool ? pathForApproval() : undefined;
      if (pathTool && !workspaceIndex && (subject === undefined || subject.includes("\0"))) return rejected(`Invalid or unsupported ${toolName} path.`);
      if (tool && isSandboxRoute && !supportsSandboxRoute()) return unavailableSandboxRoute(action!);
      authorizeFilesystemGuard = async (selectedSandboxTarget?: string) => {
        const selectSandbox = (latest: SessionState) => selectedSandboxTarget
          ? loaded!.sandboxTarget(selectedSandboxTarget, latest.rules)
          : sandboxFor(loaded!, toolName, stockInput, latest);
        if (workspaceIndex && owner) {
        const cwd = ctx.cwd;
        const canonical = canonicalCwd(cwd);
        requireFffWorkspace(canonical);
        if (requests.some(({ kind }) => kind !== "read")) return rejected(`${calledName} supports only read requests in sandboxAccess.filesystem.`);
        const accessRequests: { path: string; reason?: string; fffAccess: NonNullable<FilesystemApprovalScope["fffAccess"]> }[] =
          requests.map(({ path, reason }) => ({ path, ...(reason ? { reason } : {}), fffAccess: "explicit" }));
        if (!accessRequests.some(({ path }) => filesystemPaths(cwd, path).at(-1) === canonical)) {
          accessRequests.unshift({ path: ".", fffAccess: "index", reason: "The index is independent of query filters." });
        }
        const getProfile = (latest: SessionState) => {
          const rules = selectSandbox(latest);
          const targets = accessRequests.map(({ path, reason, fffAccess }) => {
            const paths = filesystemPaths(cwd, path);
            const decision = rules.path(paths, true, "read");
            if (decision === "deny") throw new Error(`Sandbox policy denied ${calledName} read access to requested path ${formatSandboxPath(paths[0])}.`);
            const scope = { ...filesystemScope(calledName, path, rules.selection, loaded!), fffAccess };
            const grant = shellGrantTarget(cwd, path, "read");
            const explanation = grant.path === canonical
              ? (reason ? `Read the entire workspace for FFF indexing. ${reason}` : "Read the entire workspace for FFF indexing.")
              : reason;
            return { grant, paths, scope, reason: explanation, decision, key: filesystemGrantKey(scope, canonical, "read", paths, grant.directory) };
          });
          if (new Set(targets.map(({ grant }) => grant.path)).size !== targets.length) throw new Error("Duplicate sandbox sandboxAccess.filesystem request.");
          const needingApproval = targets.filter(({ decision }) => needsApprovalOrReview(decision, loaded));
          const grants = needingApproval.map(({ grant }) => grant);
          return { targets, needingApproval, grants };
        };
        const profile = getProfile(state);
        const profileKey = JSON.stringify(profile);
        const validate = async (prefetchedState?: SessionState) => {
          if (prefetchedState) active.throwIfAborted();
          const latest = prefetchedState ?? await requireState(active);
          if (latest.version !== version || !latest.enforcement.filesystem || policy !== loaded || canonicalCwd(cwd) !== canonical ||
              JSON.stringify(event.input) !== inputSnapshot || !aliasAvailable(aliasTool) || companionOwner(aliasTool)?.identity !== owner.identity ||
              JSON.stringify(getProfile(latest)) !== profileKey) {
            throw new Error(`Sandbox policy, tool, or filesystem request changed for ${calledName}.`);
          }
          return latest;
        };
        if (profile.grants.length && stockInput.cursor !== undefined) return rejected(`Confined search cursor cannot be used with temporary filesystem grants. Restart without a cursor.`);
        if (profile.needingApproval.length > 0) stateStale = true;
        const once = new Set<string>();
        for (const { decision, grant, paths, scope, reason, key } of profile.needingApproval) {
          const latest = await validate();
          const fsRequestId = randomUUID();
          let fsReviewNote: ReviewNote | undefined;
          if (isReviewTarget(decision, loaded)) {
            const resolved = await resolveReviewTarget(loaded!, decision, {
              requestId: fsRequestId, kind: "sandbox.filesystem", cwd, tool: calledName,
              ...(typeof toolCallId === "string" ? { toolCallId } : {}), toolInput: stockInput,
              path: grant.path, access: "read", selection: scope.selection,
              ...(reason ? { reason } : {}),
              matchedPolicy: { target: decision, group: scope.selection },
            }, ctx, active, (sb) => loaded!.sandboxTarget(sb, latest.rules).path(paths, true, "read"));
            if (resolved.outcome === "allow") {
              emitDecision({ requestId: fsRequestId, kind: "sandbox.filesystem", cwd, decision: "allow", source: "reviewer", tool: calledName, ...(typeof toolCallId === "string" ? { toolCallId } : {}), path: grant.path, access: "read", selection: scope.selection, ...(resolved.reviewer ? { reviewer: resolved.reviewer } : {}), ...(resolved.reason ? { reason: resolved.reason } : {}), matchedPolicy: { target: decision, group: scope.selection } });
              once.add(key); continue;
            }
            if (resolved.outcome === "deny") {
              emitDecision({ requestId: fsRequestId, kind: "sandbox.filesystem", cwd, decision: "deny", source: "reviewer", tool: calledName, ...(typeof toolCallId === "string" ? { toolCallId } : {}), path: grant.path, access: "read", selection: scope.selection, ...(resolved.reviewer ? { reviewer: resolved.reviewer } : {}), ...(resolved.reason ? { reason: resolved.reason } : {}), matchedPolicy: { target: decision, group: scope.selection } });
              return rejected(resolved.reason ?? `Sandbox read access denied for ${formatSandboxPath(grant.path)}. The operation was not started.`);
            }
            if (resolved.reason) fsReviewNote = { reviewer: resolved.reviewer, reason: resolved.reason };
          }
          if (once.has(key) || matchesFilesystemGrant(latest.grants, scope, canonical, "read", paths, grant.directory)) {
            emitDecision({ requestId: fsRequestId, kind: "sandbox.filesystem", cwd, decision: "allow", source: "session-grant", tool: calledName, ...(typeof toolCallId === "string" ? { toolCallId } : {}), path: grant.path, access: "read", selection: scope.selection, matchedPolicy: { target: decision, group: scope.selection } });
            continue;
          }
          const liveRules = selectSandbox(latest);
          const capabilities = computeFilesystemCapabilities(cwd, grant.path, paths, liveRules, true);
          const choice = await sandboxApproval(ctx, state, "read", grant.path, scope, active, async () => Boolean(await validate()), reason ? { reason } : undefined, capabilities, fsReviewNote);
          if (choice && "denialReason" in choice) {
            emitDecision({ requestId: fsRequestId, kind: "sandbox.filesystem", cwd, decision: "deny", source: "ask", tool: calledName, ...(typeof toolCallId === "string" ? { toolCallId } : {}), path: grant.path, access: "read", selection: scope.selection, reason: choice.denialReason, matchedPolicy: { target: decision, group: scope.selection } }, { humanReason: choice.denialReason });
            return rejected(choice.denialReason);
          }
          if (!choice) {
            emitDecision({ requestId: fsRequestId, kind: "sandbox.filesystem", cwd, decision: "deny", source: "ask", tool: calledName, ...(typeof toolCallId === "string" ? { toolCallId } : {}), path: grant.path, access: "read", selection: scope.selection, matchedPolicy: { target: decision, group: scope.selection } });
            return rejected(`Sandbox read access not granted for ${formatSandboxPath(grant.path)}. The operation was not started.`);
          }
          emitDecision({ requestId: fsRequestId, kind: "sandbox.filesystem", cwd, decision: "allow", source: "ask", approvalScope: choice.approved, tool: calledName, ...(typeof toolCallId === "string" ? { toolCallId } : {}), path: grant.path, access: "read", selection: scope.selection, matchedPolicy: { target: decision, group: scope.selection } });
          once.add(key);
        }
        guard = {
          subject: ".", target: canonical, cwd: canonical, input: inputSnapshot,
          ...(selectedSandboxTarget ? { sandboxTarget: selectedSandboxTarget } : {}),
          companion: { owner: owner.identity, cwd, input: inputSnapshot, fff: {
            grants: profile.grants,
            requests: profile.needingApproval.map(({ grant, paths }) => ({ grant, paths })),
          } },
          async check(_path, _createParents, prefetchedState) {
            const latest = await validate(prefetchedState);
            for (const { key, grant, scope, paths } of profile.needingApproval) {
              if (!once.has(key) && !matchesFilesystemGrant(latest.grants, scope, canonical, "read", paths, grant.directory)) {
                throw new Error(`Sandbox read access not granted for ${formatSandboxPath(grant.path)}.`);
              }
            }
            return [];
          },
        };
      // A tool approval still binds to its original path when filesystem rules are off.
      } else if (subject !== undefined && (filesystem || needsApprovalOrReview(action, loaded) || selectedSandboxTarget !== undefined)) {
        const cwd = ctx.cwd;
        const canonical = canonicalCwd(cwd);
        const read = toolName === "read";
        const paths = nativeFilesystemPaths(cwd, subject, read);
        const rules = filesystem ? selectSandbox(state) : undefined;
        const access = isFileTool ? "write" : "read";
        const accessPath = `${access} access to requested path ${formatSandboxPath(paths[0])}`;
        const target = nativePathVariants(cwd, subject, false)[0];
        const createsParents = toolName === "write";
        const search = confined === "find" || confined === "grep";
        const getAccess = (liveRules: SandboxPolicy | undefined) => {
          if (!liveRules) return [];
          const pathEntries = (path: string, kind: FilesystemAccess["kind"]) => search ? filesystemPaths(cwd, path)
            : nativeFilesystemPaths(cwd, path, read && kind === "read");
          const entries = requests.map((request) => ({ ...request, paths: pathEntries(request.path, request.kind) }));
          const operationPaths = pathEntries(subject, access);
          if (!entries.some(({ kind, paths }) => kind === access && JSON.stringify(paths) === JSON.stringify(operationPaths))) {
            entries.unshift({ path: subject, kind: access, paths: operationPaths });
          }
          const checked = entries.map(({ path, kind, reason, paths }) => {
            const decision = liveRules.path(paths, true, kind);
            if (decision === "deny") throw new Error(`Sandbox policy denied ${toolName} ${kind} access to requested path ${formatSandboxPath(paths[0])}.`);
            const scope = filesystemScope(calledName, path, liveRules.selection, loaded!);
            const grant = search && needsApprovalOrReview(decision, loaded) ? shellGrantTarget(cwd, path, kind) : undefined;
            return { paths, decision, scope, kind, ...(reason ? { reason } : {}), grant, key: filesystemGrantKey(scope, canonical, kind, paths, grant?.directory) };
          });
          if (new Set(checked.map(({ key }) => key)).size !== checked.length) throw new Error("Duplicate sandbox sandboxAccess.filesystem request.");
          return checked;
        };
        const checked = getAccess(rules);
        const accessSnapshot = JSON.stringify(checked);
        const asking = checked.filter(({ decision }) => needsApprovalOrReview(decision, loaded));
        const searchGrants: FilesystemGrant[] = [];
        for (const { grant } of asking) {
          if (grant) {
            searchGrants.push({ ...grant });
          }
        }
        const once = new Set<string>();
        const hasGrant = (latest: SessionState, scope: FilesystemApprovalScope, kind: "read" | "write", entryPaths: string[], directory?: boolean) =>
          once.has(filesystemGrantKey(scope, canonical, kind, entryPaths, directory)) ||
          matchesFilesystemGrant(latest.grants, scope, canonical, kind, entryPaths, directory);
        const validate = async (actualPath?: string, prefetchedState?: SessionState) => {
          if (prefetchedState) active.throwIfAborted();
          const latest = prefetchedState ?? await requireState(active);
          if (latest.version !== version) throw new Error(`Permission state changed for ${toolName}.`);
          if (policy !== loaded || canonicalCwd(cwd) !== canonical || !originalUnchanged() || (aliasTool && !aliasAvailable(aliasTool)) ||
              ((declared || asking.length) && JSON.stringify(event.input) !== inputSnapshot) || pathForApproval() !== subject ||
              (tool && loaded!(toolName, stockInput, latest.rules) !== initialAction)) {
            throw new Error(`Sandbox policy changed for ${toolName}.`);
          }
          const current = nativeFilesystemPaths(cwd, subject, read);
          if (JSON.stringify(current) !== JSON.stringify(paths) ||
              (actualPath !== undefined && !nativePathVariants(cwd, subject, read).includes(actualPath))) {
            throw new Error(`Sandbox path changed during approval for ${toolName}.`);
          }
          const liveRules = rules && selectSandbox(latest);
          if (liveRules?.selection !== rules?.selection || JSON.stringify(getAccess(liveRules)) !== accessSnapshot) {
            throw new Error(`Sandbox access not granted for ${toolName}: ${accessPath}.`);
          }
          return { latest, liveRules };
        };
        const parentApproved = (parentPaths: string[], latest: SessionState, pending: boolean) => rules !== undefined &&
          (hasGrant(latest, filesystemScope(calledName, parentPaths[0], rules.selection, loaded!), "write", parentPaths) ||
            (pending && asking.some((entry) => entry.kind === "write" && JSON.stringify(entry.paths) === JSON.stringify(parentPaths))));
        if (createsParents) missingWriteParents(target, rules, (parentPaths) => parentApproved(parentPaths, state, true));
        if (asking.length > 0) stateStale = true;
        guard = {
          subject, target, cwd: canonical,
          input: declared || asking.length ? inputSnapshot : undefined,
          ...(selectedSandboxTarget ? { sandboxTarget: selectedSandboxTarget } : {}),
          searchGrants,
          companion: owner && { owner: owner.identity, cwd, input: inputSnapshot },
          async check(actualPath, createParents = createsParents, prefetchedState) {
            const { latest, liveRules } = await validate(actualPath, prefetchedState);
            for (const { scope, kind, paths: entryPaths, grant } of asking) {
              if (!hasGrant(latest, scope, kind, entryPaths, grant?.directory)) {
                throw new Error(`Sandbox ${kind} access not granted for ${formatSandboxPath(entryPaths[0])}.`);
              }
            }
            return createParents ? missingWriteParents(target, liveRules, (parentPaths) => parentApproved(parentPaths, latest, false)) : [];
          },
        };
        for (const { decision, kind, reason, paths: entryPaths, scope, key, grant } of asking) {
          const { latest, liveRules } = await validate();
          const requestedPath = grant?.path ?? entryPaths[0];
          const fsRequestId = randomUUID();
          let fsReviewNote: ReviewNote | undefined;
          if (isReviewTarget(decision, loaded)) {
            const resolved = await resolveReviewTarget(loaded!, decision, {
              requestId: fsRequestId, kind: "sandbox.filesystem", cwd, tool: calledName,
              ...(typeof toolCallId === "string" ? { toolCallId } : {}),
              ...(typeof stockInput.command === "string" ? { command: stockInput.command } : {}), toolInput: stockInput,
              path: requestedPath, access: kind, selection: scope.selection,
              ...(reason ? { reason } : {}),
              matchedPolicy: { target: decision, group: scope.selection },
            }, ctx, active, (sb) => loaded!.sandboxTarget(sb, latest.rules).path(entryPaths, true, kind));
            if (resolved.outcome === "allow") {
              emitDecision({ requestId: fsRequestId, kind: "sandbox.filesystem", cwd, decision: "allow", source: "reviewer", tool: calledName, ...(typeof toolCallId === "string" ? { toolCallId } : {}), path: requestedPath, access: kind, selection: scope.selection, ...(resolved.reviewer ? { reviewer: resolved.reviewer } : {}), ...(resolved.reason ? { reason: resolved.reason } : {}), matchedPolicy: { target: decision, group: scope.selection } });
              once.add(key); continue;
            }
            if (resolved.outcome === "deny") {
              emitDecision({ requestId: fsRequestId, kind: "sandbox.filesystem", cwd, decision: "deny", source: "reviewer", tool: calledName, ...(typeof toolCallId === "string" ? { toolCallId } : {}), path: requestedPath, access: kind, selection: scope.selection, ...(resolved.reviewer ? { reviewer: resolved.reviewer } : {}), ...(resolved.reason ? { reason: resolved.reason } : {}), matchedPolicy: { target: decision, group: scope.selection } });
              return rejected(resolved.reason ?? `Sandbox access denied for ${toolName}: ${kind} access to requested path ${formatSandboxPath(requestedPath)}. The operation was not started.`);
            }
            if (resolved.reason) fsReviewNote = { reviewer: resolved.reviewer, reason: resolved.reason };
          }
          if (hasGrant(latest, scope, kind, entryPaths, grant?.directory)) {
            emitDecision({ requestId: fsRequestId, kind: "sandbox.filesystem", cwd, decision: "allow", source: "session-grant", tool: calledName, ...(typeof toolCallId === "string" ? { toolCallId } : {}), path: requestedPath, access: kind, selection: scope.selection, matchedPolicy: { target: decision, group: scope.selection } });
            continue;
          }
          if (!canRequestApproval(ctx, state)) {
            emitDecision({ requestId: fsRequestId, kind: "sandbox.filesystem", cwd, decision: "deny", source: "error", tool: calledName, ...(typeof toolCallId === "string" ? { toolCallId } : {}), path: requestedPath, access: kind, selection: scope.selection, matchedPolicy: { target: decision, group: scope.selection } });
            return rejected(`An interactive UI is required to approve sandbox access for ${toolName}: ${kind} access to requested path ${formatSandboxPath(requestedPath)}.`);
          }
          const capabilities = computeFilesystemCapabilities(cwd, requestedPath, entryPaths, liveRules!, false);
          const choice = await sandboxApproval(ctx, state, kind, requestedPath, scope, active, async () => Boolean(await validate()), reason ? { reason } : undefined, capabilities, fsReviewNote);
          if (choice && "denialReason" in choice) {
            emitDecision({ requestId: fsRequestId, kind: "sandbox.filesystem", cwd, decision: "deny", source: "ask", tool: calledName, ...(typeof toolCallId === "string" ? { toolCallId } : {}), path: requestedPath, access: kind, selection: scope.selection, reason: choice.denialReason, matchedPolicy: { target: decision, group: scope.selection } }, { humanReason: choice.denialReason });
            return rejected(choice.denialReason);
          }
          if (!choice) {
            emitDecision({ requestId: fsRequestId, kind: "sandbox.filesystem", cwd, decision: "deny", source: "ask", tool: calledName, ...(typeof toolCallId === "string" ? { toolCallId } : {}), path: requestedPath, access: kind, selection: scope.selection, matchedPolicy: { target: decision, group: scope.selection } });
            return rejected(`Sandbox access not granted for ${toolName}: ${kind} access to requested path ${formatSandboxPath(requestedPath)}. The operation was not started.`);
          }
          emitDecision({ requestId: fsRequestId, kind: "sandbox.filesystem", cwd, decision: "allow", source: "ask", approvalScope: choice.approved, tool: calledName, ...(typeof toolCallId === "string" ? { toolCallId } : {}), path: requestedPath, access: kind, selection: scope.selection, matchedPolicy: { target: decision, group: scope.selection } });
          once.add(key);
        }
      }
      };
      const guardRejection = await authorizeFilesystemGuard();
      if (guardRejection) return guardRejection;
      if (!tool || isSandboxRoute || action === "allow") {
        await guard?.check(undefined, undefined, stateStale ? undefined : state);
        if (tool && isSandboxRoute && !supportsSandboxRoute()) return unavailableSandboxRoute(action!);
        if (isFileTool && !tool) previews.allowLiveEdit(event);
        const permitted = await permit();
        if (permitted === undefined) emitToolDecision("allow", "policy");
        return permitted;
      }
    } catch (error) {
      if (error instanceof PolicyConfigurationError) return rejected(error.message);
      if (error instanceof Error && (confined || error.message.startsWith("Sandbox sandboxAccess"))) {
        if (confined) appendSandboxRetryGuidance(error, confined, calledName, state, ctx);
        return rejected(error.message);
      }
      return rejected(`Permission policy failed for ${toolName}.`);
    }
    let toolReviewNote: ReviewNote | undefined;
    let pi2DiffReview = false;
    if (isReviewTarget(action, loaded)) {
      stateStale = true;
      let rawDirectDenial: string | undefined;
      const directDiffReview = !isChild && ctx.hasUI && path !== undefined
        ? async (): Promise<ReviewOutcome> => {
            const noApprovalReason = `No diff review approval for ${path}.`;
            let preview: Awaited<ReturnType<typeof disposablePreview>> | undefined;
            try {
              if (!guard) return { decision: "deny", reason: noApprovalReason };
              preview = await disposablePreview(guard);
              const reviewInput = JSON.stringify(input);
              const request: Record<string, unknown> = JSON.parse(reviewInput);
              const title = JSON.stringify({ prompt: `${toolName}: ${path}`, toolName, toolInput: { ...withoutSandboxAccess(request), path: preview.path } });
              const choice = await ctx.ui.select(title, ["Accept", "Reject"], { signal: active });
              await checkVersion();
              if (choice === "Reject" && toolName === "edit" && Array.isArray(input.edits)) {
                const reason = await diagnoseRejectedEdit(ctx, toolCallId, path, preview.path, input.edits);
                if (reason) {
                  rawDirectDenial = reason;
                  return { decision: "deny", reason };
                }
              }
              if (typeof choice !== "string" || choice === "Accept" || choice === "Reject") return { decision: "deny", reason: noApprovalReason };
              const response: unknown = JSON.parse(choice);
              if (!isRecord(response)) return { decision: "deny", reason: noApprovalReason };
              const notes = formatNotes(response.notes);
              if (notes === undefined) return { decision: "deny", reason: noApprovalReason };
              const { result, content } = response;
              if (result === "Rejected" && content === undefined) {
                return { decision: "deny", reason: `User rejected ${toolName} to ${path}.${notes}` };
              }
              let reason: string;
              if (result === "Accepted" && content === undefined) {
                reason = `[accepted] User approved ${toolName} to ${path}. Changes applied as proposed.${notes}`;
              } else if (result === "AcceptModified" && typeof content === "string") {
                reason = `[accepted] User approved ${toolName} to ${path} with modifications.${notes}` +
                  `\n\nCurrent content of ${path}:\n\`\`\`\n${content}\n\`\`\``;
              } else {
                return { decision: "deny", reason: noApprovalReason };
              }
              const admission = await admitOriginal();
              if (admission) {
                rawDirectDenial = admission.reason;
                return { decision: "deny", reason: admission.reason };
              }
              await guard.check();
              if (!originalUnchanged() || reviewInput !== JSON.stringify(input)) return { decision: "deny", reason: noApprovalReason };
              const current = snapshotFile(guard.target);
              if (preview.before === undefined ? current !== undefined : !current?.equals(preview.before)) return { decision: "deny", reason: noApprovalReason };
              const toolContext = { ...ctx, tools: [], executeTool: async () => { throw new Error("Review cannot call tools"); } };
              const approvedContent = typeof content === "string" ? content : request.content;
              let appliedDetails: EditToolDetails | undefined;
              if ((typeof content === "string" || toolName === "write") && typeof approvedContent === "string") {
                await guardedWrite(ctx.cwd, guard).execute(toolCallId, { path, content: approvedContent }, ctx.signal, undefined, toolContext);
              } else if (toolName === "edit" && Array.isArray(request.edits)) {
                appliedDetails = (await guardedEdit(ctx.cwd, guard).execute(toolCallId, { path, edits: request.edits }, ctx.signal, undefined, toolContext)).details;
              } else return { decision: "deny", reason: noApprovalReason };
              return {
                decision: "allow",
                applied: true,
                reason,
                appliedResult: { content: [{ type: "text", text: reason }], details: appliedDetails },
              };
            } catch {
              return { decision: "deny", reason: noApprovalReason };
            } finally {
              preview?.cleanup();
            }
          }
        : undefined;
      const reviewed = await runReviewerChain(loaded!, action, {
        requestId: toolRequestId,
        kind: "tool",
        cwd: ctx.cwd,
        tool: toolName,
        toolCallId,
        input: stockInput,
        matchedPolicy: { target: action },
      }, makeReviewContext(ctx, ctx.cwd, active, {
        ...(directDiffReview ? { reviewDirectDiff: directDiffReview } : {}),
        onPi2Fallback: () => { pi2DiffReview = true; },
      }));
      if (reviewed.decision === "allow") {
        if (reviewed.applied) {
          const reason = reviewed.reason ?? `[accepted] User approved ${toolName}.`;
          emitToolDecision("allow", "reviewer", { reviewer: reviewed.reviewer, reason });
          if (isGuarded && guard && typeof toolCallId === "string") {
            guard.input = inputSnapshot;
            guard.approvedResult = (reviewed.appliedResult as NativeGuard["approvedResult"]) ?? { content: [{ type: "text", text: reason }] };
            callVersions.set(toolCallId, { version, calledName, input: inputSnapshot, policy: loaded });
            nativeCalls.set(toolCallId, guard);
            return undefined;
          }
          if (!event.parentToolCallId) approvedDiffs.add(toolCallId);
          return { block: true, reason };
        }
        try {
          if (guard) await guard.check();
          else await checkVersion();
          if (!originalUnchanged() || !replacementInputUnchanged()) {
            emitToolDecision("deny", "error", { reason: `Tool ownership or arguments changed during approval for ${calledName}.` });
            return rejected(`Tool ownership or arguments changed during approval for ${calledName}.`);
          }
          const permitted = await permit(true);
          if (permitted === undefined) emitToolDecision("allow", "reviewer", { reviewer: reviewed.reviewer, reason: reviewed.reason });
          return permitted;
        } catch (error) {
          const msg = error instanceof Error ? error.message : `Permission check failed for ${toolName}.`;
          emitToolDecision("deny", "error", { reason: msg });
          return rejected(msg);
        }
      }
      if (reviewed.decision === "deny") {
        emitToolDecision("deny", "reviewer", { reviewer: reviewed.reviewer, reason: reviewed.reason });
        if (rawDirectDenial !== undefined && reviewed.reason === rawDirectDenial) return { block: true, reason: rawDirectDenial };
        return rejected(reviewed.reason ?? `Permission denied for ${toolName}.`);
      }
      if (reviewed.decision === "ask") {
        if (reviewed.reason) toolReviewNote = { reviewer: reviewed.reviewer, reason: reviewed.reason };
        action = "ask";
      } else {
        emitToolDecision("deny", "error", { reason: `Reviewer chain returned an unsupported decision for ${toolName}.` });
        return rejected(`Reviewer chain returned an unsupported decision for ${toolName}.`);
      }
    }

    if (!canRequestApproval(ctx, state)) {
      return rejected(`An interactive UI is required to approve ${toolName}.`);
    }

    try {
      const grant = toolGrant(toolName, stockInput, ctx.cwd);
      const key = replacementOwner === undefined ? grant.key : undefined;
      const sessionDescription = replacementOwner === undefined ? grant.description : "Session approval is unavailable for an overridden tool.";
      if (key && matchesToolGrant(state.grants, key, ctx.cwd, toolName === "read")) {
        if (guard) await guard.check(undefined, undefined, stateStale ? undefined : state);
        else if (stateStale) await checkVersion();
        const permitted = await permit(true);
        if (permitted === undefined) emitToolDecision("allow", "session-grant");
        return permitted;
      }
      const preview = guard && (toolName === "edit" || (toolName === "write" && isChild)) ? await disposablePreview(guard) : undefined;
      const reviewedInput = isChild && preview ? JSON.stringify(input) : undefined;
      const previewInput = preview ? { ...stockInput, path: preview.path } : stockInput;
      const toolPath = replacementOwner === undefined && supportsPathRules(toolName) && typeof key?.subject === "string"
        ? key.subject : undefined;
      const promptChoices = toolPromptChoices(toolName, ctx.cwd, toolPath, sessionDescription, key);
      let choice: PromptChoice | ScopedApprovalReply;
      try {
        const scope = key && { kind: "tool" as const, path: preview ? path : undefined };
        choice = isChild
          ? await requestScopedApproval(parent!, { cwd: ctx.cwd, tool: toolName, input: previewInput, sessionDescription,
              reviewTarget: preview && guard?.target, ...(pi2DiffReview ? { pi2DiffReview: true } : {}), route: route(), ...(scope ? { scope, version: state.version } : {}), ...(toolReviewNote ? { reviewNote: toolReviewNote } : {}) }, approvalTimeoutMs, active)
          : await selectPermission(ctx, { ...event, toolName, input: stockInput, previewInput: preview ? previewInput : undefined },
              isPi2Rpc, sessionDescription, promptChoices, replacementOwner === undefined ? previews.source(event) : undefined, { cwd: ctx.cwd, signal: active, ...(toolReviewNote ? { reviewNote: toolReviewNote } : {}) });
        const promptChoice = typeof choice === "object" && choice !== null && "action" in choice ? choice : undefined;
        const isSession = choice === sessionChoice || promptChoice?.action.kind === "session";
        if (isSession && replacementOwner !== undefined) {
          return rejected(`Only a one-time approval is supported for overridden ${calledName}.`);
        }
        const isAllowed = choice === "Allow" || isSession || (typeof choice === "object" && choice !== null && "commit" in choice) ||
          promptChoice?.action.kind === "allow";
        if (isAllowed) {
          const latest = await liveState(active);
          if (latest?.version !== state.version || policy !== loaded) return rejected(`Permission state changed for ${toolName}.`);
          await guard?.check(undefined, undefined, latest);
          if (isChild && preview && guard) {
            const current = snapshotFile(guard.target);
            if (preview.before === undefined ? current !== undefined : !current?.equals(preview.before)) {
              return rejected(`Sandbox review target changed for ${toolName}.`);
            }
          }
          if (active.aborted) return rejected(`Permission request cancelled for ${toolName}.`);
          if (!originalUnchanged() || !replacementInputUnchanged()) {
            return rejected(`Tool ownership or arguments changed during approval for ${calledName}.`);
          }
          const commitGrant = typeof choice === "object" && choice !== null && "commit" in choice ? choice.commit : undefined;
          if (commitGrant && !await commitGrant()) {
            return rejected(`Permission state changed for ${toolName}.`);
          }
          if (promptChoice?.action.kind === "session" && !isChild && key) {
            const grants = toolSessionGrants(toolName, key, ctx.cwd, promptChoice.action);
            if (!grants || !addGrants(state.version, grants)) {
              return rejected(`Permission state changed for ${toolName}.`);
            }
          }
          if (commitGrant) await checkVersion();
          const permitted = await permit(true, reviewedInput);
          if (permitted === undefined) emitToolDecision("allow", "ask", { approvalScope: isSession || Boolean(commitGrant) ? "session" : "once" });
          return permitted;
        }
      } finally { preview?.cleanup(); }
      if (typeof choice === "object" && choice !== null && "denialReason" in choice) {
        emitToolDecision("deny", "ask", { reason: choice.denialReason, humanReason: choice.denialReason });
        return rejected(choice.denialReason);
      }
      if (typeof choice === "object" && choice !== null && "action" in choice && choice.action.kind === "denyWithReason") {
        const answer = await ctx.ui.input(`Reason for denying \`${singleLine(toolName)}\``);
        const reason = typeof answer === "string" ? answer.trim() : "";
        if (reason) {
          emitToolDecision("deny", "ask", { reason, humanReason: reason });
          return rejected(reason);
        }
      }
    } catch (error) {
      const msg = error instanceof Error && (
        error.message.startsWith("Sandbox ") ||
        error.message === unavailableParent ||
        error.message.startsWith("Permission state changed")
      ) ? error.message : `Permission dialog failed for ${toolName}.`;
      emitToolDecision("deny", "error", { reason: msg });
      return rejected(msg);
    }
    emitToolDecision("deny", "ask", { reason: `Permission not granted for ${toolName}.` });
    return rejected(`Permission not granted for ${toolName}.`);
  }

  pi.on("tool_call", (event, ctx) => {
    // Hold the turn through diff review or the optional follow-up input, not just select.
    const pending = pendingProjectLooseningTask;
    const run = () => queue(() => {
      syncAliases();
      return previews.decide(event, ctx, () => decide(event, ctx));
    });
    return pending ? pending.then(run, run) : run();
  });

  // Pi 1.7 skips tool_result for blocked calls; fix the finalized message instead.
  pi.on("message_end", (event) => {
    previews.trackMessage(event);
    const { message } = event;
    if (message.role !== "toolResult") return;
    const isApprovedDiff = approvedDiffs.delete(message.toolCallId);
    const records = aiReviewerResults.get(message.toolCallId);
    const existingDetails = (message as { details?: unknown }).details;
    const hasPersisted = extractAiReviewerRecords(existingDetails).length > 0;
    const attachDetails = Boolean(
      records && records.length > 0 && !hasPersisted &&
      (existingDetails === undefined || isRecord(existingDetails)),
    );
    if (!isApprovedDiff && !attachDetails) return;
    return {
      message: {
        ...message,
        ...(isApprovedDiff ? { isError: false } : {}),
        ...(attachDetails
          ? {
              details: {
                ...(isRecord(existingDetails) ? existingDetails : {}),
                [AI_REVIEWER_DETAILS_KEY]: records,
              },
            }
          : {}),
      } as typeof message,
    };
  });
}

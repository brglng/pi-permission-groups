import { randomUUID } from "node:crypto";
import { closeSync, constants, createReadStream, fstatSync, mkdirSync, mkdtempSync, openSync, readSync, realpathSync, rmSync, statSync, writeFileSync } from "node:fs";
import { access, readFile, readdir, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { basename, dirname, isAbsolute, join } from "node:path";
import { fileURLToPath } from "node:url";
import { stripVTControlCharacters } from "node:util";
import { isKeyRepeat, matchesKey, Text, visibleWidth } from "@earendil-works/pi-tui";
import { Type, type TSchema } from "typebox";
import { createBashToolDefinition, createPowerShellToolDefinition, SettingsManager, createEditToolDefinition, createWriteToolDefinition, createReadToolDefinition, createFindToolDefinition, createGrepToolDefinition, createLsToolDefinition, detectSupportedImageMimeTypeFromFile, formatReadLineRange, ToolExecutionComponent, type ExtensionAPI, type ExtensionContext, type MessageUpdateEvent, type ToolCallEvent, type ToolCallEventResult, type ToolDefinition, type ToolInfo, type ToolRenderers } from "@earendil-works/pi-coding-agent";
import { emptySessionRules, isRecord, loadPolicy, pathSubject, supportsPathRules, updateSessionRules, type Policy } from "./policy.ts";

import { requestCanonicalLease, requestScopedApproval, requestSessionState, serveApprovals, type ApprovalRequest, type CanonicalLeaseRequest, type ScopedApprovalReply } from "./approval-relay.ts";
import { domainHost, filesystemPattern, filesystemPaths, isWithin, nativeAbsolutePath, nativeFilesystemPaths, nativePathVariants, unaliasedRegularFile } from "./sandbox-policy.ts";
import { filesystemGrantKey, socksListenerGrantKey, permissionCommandCompletions, sessionCommandWords, updateEnforcement, type ApprovalScope, type FilesystemApprovalScope, type SessionGrant, type SessionState, type SocksListenerApprovalScope, type ToolGrant } from "./session-state.ts";
import { buildSandboxFilesystem, captureSandboxShellOutput, checkSandboxBackend, findSandboxPowerShell, requireExactMacOSFilesystem, sandboxedBash, sandboxPowerShellCommand, shellGrantTarget, supportsMacOSRegularFileReadGrants, type FilesystemGrant, type SandboxFilesystemDiagnostic, type SandboxProcessStatus } from "./sandbox-runtime.ts";
import { runSandboxSearch, validateSearchInput } from "./sandbox-search.ts";
import { companionRequest, compileCompanionFilesystem, compileFffFilesystem, fffTools, isFffTool, requireCompanionBackend, requireFffWorkspace, startCompanionWorker, supportsCompanionBackend,
  startupSearchTrust, validateCompanionInput,
  type SearchOwner, type SearchTool } from "./sandbox-companion.ts";

type ShellTool = "bash" | "powershell";
const isShellTool = (tool: string): tool is ShellTool => tool === "bash" || tool === "powershell";
const confinedTools = ["bash", "powershell", "grep", "find", "ls", ...fffTools] as const;
const guardedFileTools = ["read", "write", "edit"] as const;
// FFF originals retain ordinary extension-tool admission with filesystem enforcement off.
const isLeasedOriginal = (name: string) => !isFffTool(name) &&
  (confinedTools.some((tool) => tool === name) || guardedFileTools.some((tool) => tool === name));
type ConfinedTool = typeof confinedTools[number];
const sandboxAlias = (tool: ConfinedTool) => `sandbox_${tool}`;
const selfPath = realpathSync(fileURLToPath(import.meta.url));
const powerShellReloadKey = Symbol.for(`${selfPath}:powershell-reload`);
const powerShellReloadState = globalThis as typeof globalThis & { [powerShellReloadKey]?: WeakMap<ExtensionContext["sessionManager"], string> };
// Pi retains the session manager but reloads extension modules. Hand off only
// automatic selection provenance, scoped to that manager and its session ID.
const automaticPowerShellOnReload = powerShellReloadState[powerShellReloadKey] ??= new WeakMap();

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
const permissionOptions = [
  { label: "Allow", description: "Approve this call once." },
  { label: "Deny", description: "Block this call." },
  { label: sessionChoice, description: toolSessionDescription },
];
const pi2PermissionOptions = [permissionOptions[0], permissionOptions[2], permissionOptions[1]];
const denyWithReason = "Deny with Reason";
const tuiChoices = [
  { key: "a", label: "Allow" },
  { key: "s", label: sessionChoice },
  { key: "d", label: "Deny" },
  { key: "r", label: denyWithReason },
] as const;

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
  return inline ? `{${text}}` : text || "No arguments";
}

type FilePreviewSource = { renderer?: ToolRenderers; outputPad?: number; hide: () => () => void };
type PermissionCall = Pick<ToolCallEvent, "toolName" | "toolCallId"> & { input: Record<string, unknown>; previewInput?: Record<string, unknown> };
type ForwardedPrompt = { cwd: string; signal: AbortSignal; timeout?: number };

function selectTuiPermission(ctx: ExtensionContext, event: PermissionCall, sessionDescription: string,
  source: FilePreviewSource | undefined, cwd: string, signal?: AbortSignal) {
  const { toolName, input } = event;
  const title = `Allow ${singleLine(toolName)}?`;
  const isFileCall = toolName === "edit" || toolName === "write";
  const command = (toolName === "bash" || toolName === "powershell") && typeof input.command === "string"
    ? displayText(input.command) : undefined;
  const scope = sessionDescription === missingPathDescription || sessionDescription === missingExecutionDescription ||
    sessionDescription === toolSessionDescription ? `\n${sessionDescription}` : "";
  return ctx.ui.custom<string | undefined>((tui, theme, kb, done) => {
    let selected = 0;
    const bold = (text: string) => theme.bold(text);
    let question = theme.fg("accent", bold(title));
    const compactRead = toolName === "read" && Object.keys(input).every((key) =>
      key === "path" || key === "offset" || key === "limit");
    const readPath = compactRead && typeof input.path === "string" ? input.path : undefined;
    if (toolName === "read" && readPath !== undefined) {
      question += ` ${singleLine(readPath)}${formatReadLineRange(typeof input.offset === "number" ? input.offset : undefined, typeof input.limit === "number" ? input.limit : undefined)}`;
    }
    if (event.previewInput && typeof input.path === "string") question += ` ${singleLine(input.path)}`;
    const heading = new Text(`${question}${scope}`, 1, 0);
    let previewText: string;
    if (command !== undefined) previewText = command;
    else if (isFileCall || readPath !== undefined) previewText = "";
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
    function renderBody(width: number): readonly string[] {
      if (native) {
        const lines = native.render(width);
        if (usingFallback || lines.some((line) => stripVTControlCharacters(line).trim() !== "")) return lines;
        usingFallback = true;
        native = createFilePreview();
        return native.render(width);
      }
      if (readPath !== undefined || width < 4) return body.render(width);
      const edge = (text: string) => theme.fg("muted", text);
      const rail = edge("│");
      const horizontal = "─".repeat(width - 2);
      return [edge(`╭${horizontal}╮`), ...body.render(width - 2).map((line) => `${rail}${line}${rail}`),
        edge(`╰${horizontal}╯`)];
    }
    const choices = new Text("", 1, 0);
    function refresh() {
      const lines = tuiChoices.map(({ key, label }, index) =>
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
        const preview = renderBody(width);
        const prompt = heading.render(width);
        const options = choices.render(width);
        if (preview.length === 0) return [...prompt, "", ...options];
        return isFileCall
          ? [...preview, "", ...prompt, "", ...options]
          : [...prompt, ...preview, ...options];
      },
      invalidate: () => { heading.invalidate(); body.invalidate(); native?.invalidate(); choices.invalidate(); },
      dispose,
      handleInput(data) {
        if (closed || signal?.aborted) return;
        if (kb.matches(data, "app.tools.expand")) {
          const expanded = !ctx.ui.getToolsExpanded();
          ctx.ui.setToolsExpanded(expanded);
          native?.setExpanded(expanded);
        } else if (kb.matches(data, "tui.select.cancel")) {
          finish();
        } else if (kb.matches(data, "tui.select.confirm") || data === "\n") {
          if (!isKeyRepeat(data)) finish(tuiChoices[selected]?.label);
        } else if (kb.matches(data, "tui.select.up") || matchesKey(data, "k")) {
          selected = Math.max(0, selected - 1);
          refresh();
        } else if (kb.matches(data, "tui.select.down") || matchesKey(data, "j")) {
          selected = Math.min(tuiChoices.length - 1, selected + 1);
          refresh();
        } else {
          const choice = tuiChoices.find(({ key }) => matchesKey(data, key));
          if (choice && !isKeyRepeat(data)) finish(choice.label);
        }
      },
    };
  }, { blocked: { kind: "permission", message: title } });
}

async function selectPermission(ctx: ExtensionContext, event: PermissionCall,
  isPi2Rpc: boolean, sessionDescription: string, source?: FilePreviewSource, forwarded?: ForwardedPrompt): Promise<string | { denialReason: string } | undefined> {
  const { toolName, input } = event;
  if (forwarded?.signal.aborted) return;
  if (forwarded && forwarded.cwd !== ctx.cwd) {
    const cwd = forwarded.cwd.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, (char) =>
      `\\u{${char.codePointAt(0)!.toString(16)}}`);
    ctx.ui.notify(`Subagent working directory: ${cwd}`, "info");
  }
  if (ctx.mode === "tui") {
    return selectTuiPermission(ctx, event, sessionDescription, source, forwarded?.cwd ?? ctx.cwd, forwarded?.signal);
  }
  const optionsForUI = forwarded && { signal: forwarded.signal, timeout: forwarded.timeout };
  if (isPi2Rpc) {
    const options = pi2PermissionOptions.map((option) => option.label === sessionChoice
      ? { ...option, description: sessionDescription }
      : option);
    const id = "permission";
    const raw = await ctx.ui.select("__pi_ask__", [JSON.stringify({
      v: 1,
      questions: [{
        id,
        header: "Permission",
        // The float renders the question as one wrapped Neovim buffer line.
        question: `Allow ${singleLine(toolName, " ")}? ${
          (toolName === "bash" || toolName === "powershell") && typeof input.command === "string"
            ? singleLine(input.command, " ")
            : formatFields(input, (key) => key, true)
        }`,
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
    return answer.labels[0] === label ? label : undefined;
  }

  const prompt = `Allow ${singleLine(toolName)}?\n\n${JSON.stringify(input, null, 2)}\n\n${sessionChoice}: ${sessionDescription}`;
  return ctx.ui.select(prompt, [...permissionOptions.map(({ label }) => label), denyWithReason], optionsForUI);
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

function showsPreviewBeforeApproval(toolName: string): boolean {
  return toolName === "edit" || toolName === "write";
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
          if (toolName === "edit" && !liveEdits.has(context.toolCallId)) {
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
      if (enabled && event.toolName === "edit") liveEdits.add(event.toolCallId);
    },
    source(event: ToolCallEvent): FilePreviewSource | undefined {
      if (event.parentToolCallId || !showsPreviewBeforeApproval(event.toolName)) return;
      track(event.toolName, event.toolCallId);
      const row = fileRows.get(event.toolCallId);
      if (!row) return;
      return {
        renderer: row.renderer ?? resolvedFileRenderers.get(event.toolName),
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

function rejected(reason: string, terminate = false) {
  const result = { block: true, reason: `[rejected] ${reason}` };
  return terminate ? { ...result, terminate: true } : result;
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

type NativeGuard = { subject: string; target: string; cwd: string; input?: string; searchGrant?: FilesystemGrant;
  companion?: { owner: string; cwd: string; input: string; fff?: {
    grants: FilesystemGrant[]; filesystem: ReturnType<typeof compileCompanionFilesystem>;
  } }; check: (path?: string, createParents?: boolean) => Promise<string[]> };

function formatSandboxPath(path: string): string {
  return JSON.stringify(path).replace(/[\u007f-\u009f\p{Cf}\p{Zl}\p{Zp}]/gu, (character) =>
    character.split("").map((unit) => `\\u${unit.charCodeAt(0).toString(16).padStart(4, "0")}`).join(""));
}

export function formatSandboxFilesystemDiagnostics(diagnostics: readonly SandboxFilesystemDiagnostic[]): string {
  if (diagnostics[0]?.quality === "possible-blocked-write") {
    return `Sandbox filesystem diagnostics (Linux possible blocked writes for this invocation):\n${diagnostics.map(({ path }) =>
      `- write ${formatSandboxPath(path)}`).join("\n")}\nThese are hints: a reported write may have been allowed. They are not denials or permission decisions and do not establish the command's exit cause or eligibility for approval.`;
  }
  if (diagnostics.length) {
    return `Sandbox filesystem diagnostics (macOS kernel-reported denials for this invocation):\n${diagnostics.map(({ path, access }) =>
      `- ${access} ${formatSandboxPath(path)}`).join("\n")}\nThese reports do not establish the command's exit cause or whether access is eligible for approval.`;
  }
  return "Sandbox filesystem diagnostic: cause, path, and access type are unverified. A nonzero exit does not establish a sandbox denial.";
}

const sandboxSideEffects = "Partial side effects may already have occurred. Check for them before retrying.";
const filesystemAccessSchema = Type.Optional(Type.Array(Type.Object({
  path: Type.String({ minLength: 1 }),
  kind: Type.Union([Type.Literal("read"), Type.Literal("write")]),
  reason: Type.String({ minLength: 1 }),
}), { minItems: 1, description: "Supervised filesystem access needed by this call. Use exact literal paths and only ask-eligible read or write access. Check for partial side effects before retrying a failed call with this field." }));

type FilesystemAccess = { path: string; kind: "read" | "write"; reason: string };

function withFilesystemAccess<T extends TSchema>(parameters: T): T {
  const properties = (parameters as TSchema & { properties?: Record<string, TSchema> }).properties;
  return { ...parameters, properties: { ...properties, filesystemAccess: filesystemAccessSchema } };
}

function withoutFilesystemAccess<T extends Record<string, unknown>>(input: T): Omit<T, "filesystemAccess"> {
  const { filesystemAccess: _, ...stock } = input;
  return stock;
}

function filesystemAccessRequests(input: Record<string, unknown>): FilesystemAccess[] {
  const requests = input.filesystemAccess;
  if (requests === undefined) return [];
  if (!Array.isArray(requests) || requests.length === 0) throw new Error("Sandbox filesystemAccess must contain one or more requests.");
  return requests.map((request) => {
    if (!isRecord(request) || Object.keys(request).some((key) => !["path", "kind", "reason"].includes(key)) ||
        typeof request.path !== "string" || !request.path.trim() || !filesystemPattern(request.path) || request.path.endsWith("/**") ||
        (request.kind !== "read" && request.kind !== "write") || typeof request.reason !== "string" || !request.reason.trim()) {
      throw new Error("Sandbox filesystemAccess requests need an exact literal path, read or write kind, and a reason.");
    }
    return { path: request.path, kind: request.kind, reason: request.reason };
  });
}

const canonicalCwd = (cwd: string) => filesystemPaths(cwd, cwd).at(-1)!;
const withinFffWorkspace = (paths: string[], cwd: string, canonical: string) =>
  paths.every((entry) => isWithin(entry, canonical) || isWithin(entry, cwd));

function filesystemScope(tool: string, path: string, selection: string, current: Policy): FilesystemApprovalScope {
  return { kind: "filesystem", tool, path, selection, policy: current.grantPolicy };
}

function missingWriteParents(target: string, rules: ReturnType<Policy["sandbox"]> | undefined, grants: Set<string>, scope?: Extract<ApprovalScope, { kind: "filesystem" }>, cwd?: string): string[] {
  const parents: string[] = [];
  for (let dir = dirname(target); ; dir = dirname(dir)) {
    const stat = statSync(dir, { throwIfNoEntry: false });
    if (stat?.isDirectory()) break;
    if (stat || dir === dirname(dir)) throw new Error(`Sandbox cannot use write parent ${formatSandboxPath(dir)}.`);
    if (rules) {
      const paths = filesystemPaths(dirname(target), dir);
      const decision = rules.path(paths, true, "write");
      if (decision === "deny" || (decision === "ask" && (!scope || !cwd || !grants.has(filesystemGrantKey(scope, cwd, "write", paths))))) {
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

function scopedGrant(request: ApprovalRequest): { grant: SessionGrant; description: string; fffFile?: true } | undefined {
  const { scope, tool, input, cwd } = request;
  if (!scope) return;
  if (scope.kind === "tool") {
    // A forwarded diff can substitute a disposable preview, but its grant is for the original path.
    if (scope.path !== undefined && (!(tool === "edit" || tool === "write") || request.reviewTarget === undefined ||
      nativeAbsolutePath(cwd, scope.path) !== request.reviewTarget)) return;
    if (request.reviewTarget !== undefined && scope.path === undefined) return;
    const { key, description } = toolGrant(tool, scope.path === undefined ? input : { ...input, path: scope.path }, cwd);
    return key && { grant: { kind: "tool", key }, description };
  }
  if (scope.kind === "network") {
    const host = typeof input.target === "string" ? domainHost(input.target) : undefined;
    if (tool === "sandbox network" && host === input.target && host !== undefined) {
      return { grant: { kind: "network", key: host }, description: "Approve this exact host for this session." };
    }
    return;
  }
  if (scope.kind !== "filesystem") return;
  const kind = tool === "sandbox write" ? "write" : tool === "sandbox read" ? "read" : undefined;
  if (!kind) return;
  const original = confinedTools.find((name) => sandboxAlias(name) === scope.tool) ?? scope.tool;
  const shell = isShellTool(original);
  const fff = isFffTool(original) && scope.tool === sandboxAlias(original);
  if (fff ? (kind !== "read" || !scope.fffAccess || (scope.fffAccess === "index" && scope.path !== ".")) : scope.fffAccess !== undefined) return;
  if (!shell && !fff && (!supportsPathRules(original) || nativeSubject(original, { path: scope.path }, true) !== scope.path ||
    (kind === "write") !== (original === "write" || original === "edit"))) return;
  const paths = shell || fff ? filesystemPaths(cwd, scope.path) : nativeFilesystemPaths(cwd, scope.path, original === "read");
  const canonical = canonicalCwd(cwd);
  if (fff && !withinFffWorkspace(paths, cwd, canonical)) return;
  const target = shell || fff ? shellGrantTarget(cwd, scope.path, kind) : undefined;
  if ((target?.path ?? paths[0]) !== input.target) return;
  const fffFile = fff && target && !target.directory;
  if (fffFile && (paths.length !== 1 || !unaliasedRegularFile(target.path))) return;
  return { grant: { kind: "filesystem", key: filesystemGrantKey(scope, canonical, kind, paths, target?.directory) },
    ...(fffFile && { fffFile: true as const }),
    description: scope.fffAccess === "index" ? "Approve FFF's workspace indexing access for this tool in this session."
      : target?.directory ? "Approve this directory and its subtree for this tool in this session, when declared again."
        : "Approve this exact tool, path, and access type in this session." };
}

function guardedWrite(cwd: string, guard: NativeGuard) {
  return createWriteToolDefinition(cwd, { operations: {
    async mkdir(dir) {
      if (dir !== dirname(guard.target)) throw new Error("Unexpected native write directory.");
      for (const parent of await guard.check(undefined, true)) mkdirSync(parent);
    },
    async writeFile(path, content) {
      await guard.check(path);
      await writeFile(path, content);
    },
  } });
}

function guardedEdit(cwd: string, guard: NativeGuard) {
  return createEditToolDefinition(cwd, { operations: {
    async access(path) { await guard.check(path); await access(path, constants.R_OK | constants.W_OK); },
    async readFile(path) { await guard.check(path); return readFile(path); },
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

export async function authorizeSocksListener(endpoint: string, tool: string, cwd: string, policy: Policy,
  select: (state: SessionState) => ReturnType<Policy["defaultSandbox"]>, read: () => Promise<SessionState | undefined>,
  approve: (scope: SocksListenerApprovalScope, version: string) => Promise<ScopedApprovalReply>) {
  const decision = async () => {
    const state = await read();
    if (!state) return;
    const rules = select(state);
    const match = rules.unauthenticatedSocksEndpointDecision()?.(endpoint);
    if (!match) return;
    const scope: SocksListenerApprovalScope | undefined = match.action === "ask" ? {
      kind: "socksListener", endpoint, tool, policy: policy.grantPolicy, selection: rules.selection, rules: match.rules,
    } : undefined;
    const key = scope && socksListenerGrantKey(scope, cwd);
    return { action: match.action, scope, key, version: state.version,
      granted: key !== undefined && state.grants.some((entry) => entry.kind === "socksListener" && entry.key === key) };
  };
  const allowed = (action: string) => action === "allow" || action === "pass";
  const initial = await decision();
  if (!initial) return;
  let once: { version: string; key: string } | undefined;
  if (initial.action === "ask" && initial.scope && initial.key && !initial.granted) {
    const { scope, key, version } = initial;
    const choice = await approve(scope, version);
    const commit = typeof choice === "object" && "commit" in choice ? choice.commit : undefined;
    if (choice !== "Allow" && !commit) return;
    const latest = await decision();
    if (latest?.action !== "ask" || latest.key !== key || latest.version !== version) return;
    if (choice === "Allow") once = { version, key };
    else {
      if (!await commit?.()) return;
      const acknowledged = await decision();
      if (acknowledged?.version !== version || acknowledged.key !== key || !acknowledged.granted) return;
    }
  } else if (!allowed(initial.action) && !initial.granted) return;
  // Grant-only updates preserve the version. Any policy revision invalidates
  // the destination decision even if the listener rule did not change.
  return async () => {
    const latest = await decision();
    return latest?.version === initial.version && (allowed(latest.action) || latest.granted ||
      (latest.action === "ask" && latest.key === once?.key && latest.version === once?.version));
  };
}

export default function permission(pi: ExtensionAPI) {
  const trustedSearchOwner = startupSearchTrust();
  const nativeCalls = new Map<string, NativeGuard>();
  const callVersions = new Map<string, { version: string; calledName: string; input?: string }>();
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
  const shellApprovals = new Map<string, { version: string; calledName: string; input: string; cwd: string; approved: boolean }>();
  let policyError: string | undefined;
  let approvalTimeoutMs = 0;
  const approvedDiffs = new Set<string>();
  const isChild = process.env.PI_SUBAGENT_CHILD === "1";
  const parent = isChild ? process.env.PI_SUBAGENT_PARENT_SESSION : undefined;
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
    if (!isChild) {
      if (deferredCanonicalReset && canonicalAuthority.leases.size) return;
      deferredCanonicalReset = false;
      syncCanonicalVersion();
      return sessionState;
    }
    if (parent) return requestSessionState(parent, route(previous), signal);
  }

  function syncCanonicalVersion() {
    canonicalVersion(canonicalAuthority, !transitionClosed && !deferredCanonicalReset && !sandboxSession.signal.aborted
      ? sessionState.version : undefined);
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
    const layer = grant.kind === "socksListener" ? "network" : grant.kind;
    if (isChild || sandboxSession.signal.aborted || !sessionState.enforcement[layer] || sessionState.version !== version) return false;
    if (!sessionState.grants.some((entry) => JSON.stringify(entry) === JSON.stringify(grant))) {
      sessionState.grants.push(grant);
      closeFffWorkers();
    }
    return true;
  }

  async function sandboxApproval(ctx: ExtensionContext, state: SessionState, kind: "read" | "write" | "network", target: string,
    scope: ApprovalScope, signal: AbortSignal, validate: () => Promise<boolean>, context?: { reason: string; command?: string }) {
    if (signal.aborted) return;
    const current = policy;
    const event: PermissionCall = { toolName: `sandbox ${kind}`,
      input: { ...(scope.kind === "filesystem" ? { tool: scope.tool } : {}), target, ...context }, toolCallId: randomUUID() };
    const request = { cwd: ctx.cwd, tool: event.toolName, input: event.input, scope, version: state.version, sessionDescription: "" };
    const candidate = scopedGrant(request);
    if (!candidate) return;
    const isPi2 = ctx.mode === "rpc" && Boolean(process.env.PI_NVIM_SCOPE_FILE);
    const choice = isChild ? parent && await requestScopedApproval(parent, { ...request, route: route() }, approvalTimeoutMs, signal)
      : ctx.hasUI ? await selectPermission(ctx, event, isPi2, candidate.description, undefined,
          { cwd: ctx.cwd, signal, timeout: approvalTimeoutMs || undefined }) : undefined;
    const commit = typeof choice === "object" && "commit" in choice ? choice.commit : undefined;
    if ((choice !== "Allow" && choice !== sessionChoice && !commit) || signal.aborted || !await validate() || signal.aborted) return;
    if (choice === "Allow") return choice;
    if (commit) {
      if (!await commit() || signal.aborted) return;
      // A successful relay acknowledgment can arrive after the authority has changed.
      const latest = await liveState(signal);
      if (latest?.version === state.version && policy === current && !signal.aborted) return sessionChoice;
    }
    if (!isChild && choice === sessionChoice && addGrant(state.version, candidate.grant)) return sessionChoice;
  }

  function takeCallVersion(id: string, state: SessionState, calledName: string, input: Record<string, unknown>) {
    const approval = callVersions.get(id);
    callVersions.delete(id);
    if (approval && approval.version !== state.version) throw new Error("Permission state changed before tool execution.");
    if (approval && (approval.calledName !== calledName || (approval.input !== undefined && approval.input !== JSON.stringify(input)))) {
      throw new Error(`Tool arguments changed before ${calledName} execution.`);
    }
    return approval?.version;
  }

  async function takeNativeGuard(id: string, tool: string, input: Record<string, unknown>, cwd: string, signal?: AbortSignal) {
    const grant = nativeCalls.get(id);
    nativeCalls.delete(id);
    const state = await requireState(signal);
    const version = takeCallVersion(id, state, tool, input);
    if (grant) {
      requireCheckedOwner(tool, version);
      if (grant.cwd !== canonicalCwd(cwd) || (grant.input !== undefined && grant.input !== JSON.stringify(input)) ||
          nativeSubject(tool, input, state.enforcement.filesystem) !== grant.subject) throw new Error(`Sandbox path changed for ${tool}.`);
      await grant.check();
      return grant;
    }
    if (input.filesystemAccess !== undefined) throw new Error(`No current filesystemAccess approval for ${tool}.`);
    requireCheckedOwner(tool, version);
    const action = state.enforcement.tool ? policy?.(tool, withoutFilesystemAccess(input), state.rules) : "pass";
    if (action === "allow" || (!state.enforcement.filesystem && (action === "pass" || action === "ask"))) return;
    throw new Error(`No current sandbox approval for ${tool}.`);
  }

  const checkedToolParameters = new Map<string, TSchema>();
  const installCheckedTools: (() => void)[] = [];
  function registerCheckedTool<T extends TSchema, Details>(definition: ToolDefinition<T, Details>) {
    const { name } = definition;
    const parameters = withFilesystemAccess(definition.parameters);
    installCheckedTools.push(() => {
      if (toolInfo(name)?.sourceInfo?.source !== "builtin") return;
      checkedToolParameters.set(name, parameters);
      pi.registerTool({ ...definition, parameters, defaultActive: false });
    });
  }

  registerCheckedTool({ ...createReadToolDefinition(process.cwd()), async execute(id, params, signal, onUpdate, ctx) {
    const guard = await takeNativeGuard(id, "read", params, ctx.cwd, signal);
    const options = guard && { operations: {
      async access(path: string) { await guard.check(path); await access(path, constants.R_OK); },
      async readFile(path: string) { await guard.check(path); return readFile(path); },
      async detectImageMimeType(path: string) { await guard.check(path); return detectSupportedImageMimeTypeFromFile(path); },
      async *createReadStream(path: string, { signal }: { signal?: AbortSignal }) {
        await guard.check(path);
        yield* createReadStream(path, { signal });
      },
    } };
    return createReadToolDefinition(ctx.cwd, options).execute(id, withoutFilesystemAccess(params), signal, onUpdate, ctx);
  } });
  registerCheckedTool({ ...createWriteToolDefinition(process.cwd()), async execute(id, params, signal, onUpdate, ctx) {
    const guard = await takeNativeGuard(id, "write", params, ctx.cwd, signal);
    return (guard ? guardedWrite(ctx.cwd, guard) : createWriteToolDefinition(ctx.cwd)).execute(id, withoutFilesystemAccess(params), signal, onUpdate, ctx);
  } });
  registerCheckedTool({ ...createEditToolDefinition(process.cwd()), async execute(id, params, signal, onUpdate, ctx) {
    const guard = await takeNativeGuard(id, "edit", params, ctx.cwd, signal);
    return (guard ? guardedEdit(ctx.cwd, guard) : createEditToolDefinition(ctx.cwd)).execute(id, withoutFilesystemAccess(params), signal, onUpdate, ctx);
  } });
  const stockLs = createLsToolDefinition(process.cwd());
  registerCheckedTool({ ...stockLs, execute: (id, params, signal, update, ctx) => executeLs("ls", id, params, signal, update, ctx) });
  const registeredAliases = new Map<string, { parameters: ToolInfo["parameters"]; sourceParameters: ToolInfo["parameters"]; owner?: string }>();
  const companionOwner = (tool: ConfinedTool, registry = pi.getAllTools()) =>
    !isShellTool(tool) && tool !== "ls" ? trustedSearchOwner(tool, registry.find(({ name }) => name === tool), sessionState.rules.cwd) : undefined;
  const omittedRunAliases = new Set<string>();
  let autoSelectedPowerShellAlias = false;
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
    if (input.filesystemAccess !== undefined) throw new Error("Sandbox filesystem enforcement is not active.");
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

  function aliasAvailable(tool: ConfinedTool): boolean {
    const alias = sandboxAlias(tool);
    if (omittedRunAliases.has(alias)) return false;
    const registry = pi.getAllTools();
    const owner = companionOwner(tool, registry)?.identity;
    const selection = pi.getActiveTools();
    const selected = tool === "powershell" ? selection.includes(alias) && (!autoSelectedPowerShellAlias || selection.includes(tool))
      : selection.includes(tool) && registry.some(({ name }) => name === tool);
    return selected && (!isFffTool(tool) || owner !== undefined) && owner === registeredAliases.get(alias)?.owner &&
      ownsAlias(registry.find(({ name }) => name === alias));
  }

  function registerAlias<T extends TSchema, Details>(tool: ConfinedTool, definition: ToolDefinition<T, Details>, owner?: string) {
    const name = sandboxAlias(tool);
    const sourceParameters = definition.parameters;
    const parameters = withFilesystemAccess(sourceParameters);
    registeredAliases.set(name, { parameters, sourceParameters, owner });
    pi.registerTool({ ...definition, parameters, name, label: name, defaultActive: false, promptGuidelines: undefined,
      prepareLoadout(loadout) {
        if (tool === "powershell" && !autoSelectedPowerShellAlias) return;
        if (!loadout.declared.some((entry) => entry.name === tool)) return { hiddenDeclarations: [name] };
      },
    });
  }

  function reconcileAliases(selected: string[]): string[] {
    let registry = pi.getAllTools();
    const available = new Set<string>();
    // Unix Pi loadouts need not select canonical PowerShell. Register an inactive
    // alias so Pi can honor an explicit selection without enabling the original.
    const powerShellAlias = sandboxAlias("powershell");
    if (findSandboxPowerShell() && !omittedRunAliases.has(powerShellAlias)) {
      if (!registeredAliases.has(powerShellAlias) && !registry.some(({ name }) => name === powerShellAlias)) {
        registerAlias("powershell", powerShellAliasDefinition);
        registry = pi.getAllTools();
      }
      if (ownsAlias(registry.find(({ name }) => name === powerShellAlias))) {
        const aliasSelected = pi.getActiveTools().includes(powerShellAlias);
        const originalSelected = selected.includes("powershell");
        if (!aliasSelected) autoSelectedPowerShellAlias = originalSelected;
        if (originalSelected || (aliasSelected && !autoSelectedPowerShellAlias)) available.add(powerShellAlias);
      }
    }
    for (const tool of confinedTools) {
      if (tool === "powershell") continue;
      if (!selected.includes(tool) || !registry.some(({ name }) => name === tool)) continue;
      const name = sandboxAlias(tool);
      if (omittedRunAliases.has(name)) continue;
      const original = registry.find((entry) => entry.name === tool)!;
      const current = registry.find((entry) => entry.name === name);
      const owner = companionOwner(tool, registry);
      const identity = owner?.identity;
      if (isFffTool(tool) && !owner) continue;
      const registered = registeredAliases.get(name);
      if ((!current || ownsAlias(current)) && (!registered || registered.owner !== identity ||
          (owner && original.parameters !== registered.sourceParameters))) {
        if (tool === "bash") registerAlias(tool, bashAliasDefinition);
        else if (tool === "ls") registerAlias(tool, lsAliasDefinition);
        else if (owner) registerAlias(tool, {
          name: tool, label: tool, parameters: original.parameters,
          description: `${original.description} Runs in an OS-confined worker. Denied filenames and counts may still be visible.` +
            (isFffTool(tool) ? " The entire current workspace is indexed; use workspace-relative path constraints and reuse the same arguments with a returned cursor." : ""),
          execute: (id, params, signal, _update, ctx) => {
            if (!isRecord(params)) throw new Error("Invalid confined search arguments.");
            return executeCompanion(tool, owner, id, params, signal, ctx);
          },
        }, owner.identity);
        else if (tool === "grep") registerAlias(tool, grepAliasDefinition);
        else if (tool === "find") registerAlias(tool, findAliasDefinition);
        registry = pi.getAllTools();
      }
      if (ownsAlias(registry.find((entry) => entry.name === name))) available.add(name);
    }
    const next = selected.filter((name) => !confinedTools.some((tool) => sandboxAlias(tool) === name) || available.has(name));
    for (const name of available) if (!next.includes(name)) next.push(name);
    return next;
  }

  function syncAliases() {
    const next = reconcileAliases(pi.getActiveTools());
    const active = pi.getActiveTools();
    if (next.some((name, i) => name !== active[i]) || next.length !== active.length) pi.setActiveTools(next);
    if (!next.includes(sandboxAlias("powershell"))) autoSelectedPowerShellAlias = false;
    for (const [tool, { worker, owner }] of fffWorkers) {
      if (worker.closed || !aliasAvailable(tool) || companionOwner(tool)?.identity !== owner) {
        worker.close();
        fffWorkers.delete(tool);
      }
    }
  }

  let installCanonicalWrappersOnNextRun = false;
  pi.on("before_agent_start", () => {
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
  function promptSocksListener(ctx: ExtensionContext, scope: SocksListenerApprovalScope, cwd: string, signal: AbortSignal) {
    return ctx.ui.select(`Allow an unauthenticated SOCKS CONNECT through ${scope.endpoint} for ${JSON.stringify(scope.tool)} in ${JSON.stringify(cwd)}?
${sessionChoice}: Approve the same listener and network rules for this tool, on verified managed listeners only.`,
      ["Allow", "Deny", sessionChoice], { signal, timeout: approvalTimeoutMs || undefined });
  }

  function authorizeLiveSocksListener(ctx: ExtensionContext, current: Policy, tool: string, cwd: string, cwdUnchanged: () => boolean,
    select: (state: SessionState) => ReturnType<Policy["defaultSandbox"]>, permits: (state: SessionState) => boolean) {
    return (endpoint: string, signal: AbortSignal) => {
      const active = () => policy === current && !signal.aborted && !transitionClosed && cwdUnchanged();
      const read = async () => {
        if (!active()) return;
        const state = await liveState(signal);
        if (!state?.enforcement.network || state.canonicalAdmissionClosed || !active() || !permits(state)) return;
        return state;
      };
      return queue(() => authorizeSocksListener(endpoint, tool, cwd, current, select, read,
        async (scope, version) => {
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
          const choice = await promptSocksListener(ctx, scope, cwd, signal);
          if (choice === "Allow") return choice;
          if (choice === sessionChoice) return { commit: async () => active() &&
            addGrant(version, { kind: "socksListener", key: socksListenerGrantKey(scope, cwd) }) };
        }));
    };
  }

  pi.on("user_bash", async (event, ctx) => {
    const current = policy;
    const state = await requireState();
    const { filesystem, network, userShell } = state.enforcement;
    if ((!filesystem && !network) || userShell === false) return;
    if (!current) throw new Error(policyError ?? "Permission policy is unavailable.");
    const select = (latest: SessionState) => current.sandbox("bash", { command: event.command }, latest.rules);
    const rules = select(state);
    const action = rules.userShell;
    if (action === "deny") throw new Error("Permission policy denied the operator shell.");
    if (action === "allow" && userShell !== true) return;
    const signal = AbortSignal.any([sandboxSession.signal, ...(ctx.signal ? [ctx.signal] : [])]);
    const cwd = canonicalCwd(event.cwd);
    let launchCwd: string | undefined;
    const cwdUnchanged = () => canonicalCwd(ctx.cwd) === cwd && canonicalCwd(event.cwd) === cwd;
    const launchCwdUnchanged = () => launchCwd !== undefined && cwdUnchanged() && canonicalCwd(launchCwd) === cwd;
    if (!cwdUnchanged()) throw new Error("Working directory changed before operator shell approval.");
    if (action === "ask") {
      if (!ctx.hasUI) throw new Error("An interactive UI is required to approve the operator shell.");
      const choice = await ctx.ui.select(`Run this operator shell command in the sandbox?\n${JSON.stringify(event.command)}`,
        ["Allow", "Deny"], { signal, timeout: approvalTimeoutMs || undefined });
      if (choice !== "Allow") throw new Error("Operator shell command was not approved.");
    }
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
    return { operations: sandboxedBash({ ...rules, domain: () => "ask" }, [], async (host, active) => {
      const canonical = domainHost(host);
      if (canonical === undefined || active.aborted || !launchCwdUnchanged()) return false;
      const latest = await liveState(active);
      if (!latest || policy !== current || active.aborted || !launchCwdUnchanged()) return false;
      if (!latest.enforcement.network) return true;
      const decision = select(latest).domain(canonical);
      return decision === "allow" || decision === "pass" || (decision === "ask" &&
        latest.grants.some(({ kind, key }) => kind === "network" && key === canonical));
    }, signal, settings.getShellPath(), process.platform, {
      filesystem, network, beforeLaunch, authorizeSocksListener: authorizeLiveSocksListener(ctx, current, "operator shell", cwd, launchCwdUnchanged, select, (latest) => {
        const next = select(latest).userShell;
        return latest.enforcement.userShell !== false && next !== "deny" && (next !== "ask" || action === "ask");
      }),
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
    if (calledName === "ls" && !state.enforcement.filesystem) {
      requireStockRoute(calledName, version, params);
      if (guard && (guard.cwd !== canonicalCwd(ctx.cwd) || nativeSubject(calledName, params, false) !== guard.subject)) {
        throw new Error(`Sandbox path changed for ${calledName}.`);
      }
      const result = await createLsToolDefinition(ctx.cwd, guard && { operations: {
        async exists(path) { await guard.check(path); return access(path).then(() => true, () => false); },
        async stat(path) { await guard.check(); return stat(path); },
        async readdir(path) { await guard.check(path); return readdir(path); },
      } }).execute(id, params, active, onUpdate, ctx);
      await guard?.check();
      return result;
    }
    if (!version || !confinedRouteAvailable("ls", calledName) || !state.enforcement.filesystem || !guard || !current ||
        guard.cwd !== canonicalCwd(ctx.cwd) || (guard.input !== undefined && guard.input !== JSON.stringify(params)) ||
        nativeSubject("ls", params, true) !== guard.subject) {
      throw new Error(`No current confined ${calledName} approval.`);
    }
    const checkRoot = async (path?: string) => {
      active.throwIfAborted();
      if (!confinedRouteAvailable("ls", calledName)) throw new Error(`Tool availability changed for ${calledName}.`);
      await guard.check(path);
    };
    const result = await createLsToolDefinition(ctx.cwd, { operations: {
      async exists(path) { await checkRoot(path); return access(path).then(() => true, () => false); },
      async stat(path) { await checkRoot(); return stat(path); },
      async readdir(path) { await checkRoot(path); return readdir(path); },
    } }).execute(id, withoutFilesystemAccess(params), active, onUpdate, ctx);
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
    const current = policy;
    const state = await requireState(signal);
    const input = JSON.stringify(params);
    const cwd = canonicalCwd(ctx.cwd);
    let launchCwd: string | undefined;
    const cwdUnchanged = () => canonicalCwd(ctx.cwd) === cwd;
    const launchCwdUnchanged = () => launchCwd !== undefined && cwdUnchanged() && canonicalCwd(launchCwd) === cwd;
    const version = takeCallVersion(id, state, calledName, params);
    // Reuse Pi's path normalization without re-reading settings or losing SDK overrides.
    const bashSettings = shellTool === "bash" ? SettingsManager.inMemory(pi.getSettings()) : undefined;
    if (calledName === shellTool && !sandboxLayerActive(shellTool, state)) {
      requireStockRoute(calledName, version, params);
      if (shellTool === "powershell") return createPowerShellToolDefinition(ctx.cwd).execute(id, params, signal, onUpdate, ctx);
      return createBashToolDefinition(ctx.cwd, { shellPath: bashSettings?.getShellPath(), commandPrefix: bashSettings?.getShellCommandPrefix() })
        .execute(id, params, signal, onUpdate, ctx);
    }
    if (!version || ticket?.version !== state.version || ticket.calledName !== calledName || ticket.input !== input || ticket.cwd !== cwd ||
        !confinedRouteAvailable(shellTool, calledName) || !sandboxLayerActive(shellTool, state)) {
      throw new Error(`No current confined ${calledName} approval.`);
    }
    const { tool, filesystem, network } = state.enforcement;
    if (!current) throw new Error(policyError ?? "Permission policy is unavailable.");
    const stockInput = withoutFilesystemAccess(params);
    const action = tool ? current(shellTool, stockInput, state.rules) : "pass";
    const approved = ticket.approved;
    if (action === "deny") throw new Error(`Permission policy denied ${shellTool}.`);
    if (action === "ask" && !approved && !state.grants.some(({ kind, key }) => kind === "tool" && key.tool === shellTool && key.subject === params.command)) {
      throw new Error(`No current approval for ${shellTool}.`);
    }
    if (shellTool === "powershell") validatePowerShellTimeout(params.timeout);
    const shellPath = shellTool === "powershell" ? "/bin/sh" : bashSettings?.getShellPath();
    const powerShell = shellTool === "powershell" ? findSandboxPowerShell() : undefined;
    if (shellTool === "powershell" && !powerShell) throw new Error("No supported PowerShell executable found. Install pwsh on PATH on macOS or Linux.");
    const rules = current.sandbox(shellTool, stockInput, state.rules);
    const sessionSignal = sandboxSession.signal;
    const active = AbortSignal.any([sessionSignal, ...(signal ? [signal] : [])]);
    const requests = filesystemAccessRequests(params);
    if (requests.length && !filesystem) throw new Error("Sandbox filesystem enforcement is not active.");
    function checkRequests(latest: SessionState) {
      const liveRules = current!.sandbox(shellTool, stockInput, latest.rules);
      return requests.map(({ path, kind, reason }) => {
        const paths = filesystemPaths(ctx.cwd, path);
        const decision = liveRules.path(paths, true, kind);
        if (decision === "deny") throw new Error(`Sandbox denied ${kind} access to requested path ${formatSandboxPath(paths[0])}. This access cannot be approved.`);
        const grant = shellGrantTarget(ctx.cwd, path, kind);
        const scope = filesystemScope(calledName, path, liveRules.selection, current!);
        return { grant, scope, decision, reason, key: filesystemGrantKey(scope, cwd, kind, paths, grant.directory) };
      });
    }
    const checked = checkRequests(state);
    if (new Set(checked.map(({ key }) => key)).size !== checked.length) throw new Error("Duplicate sandbox filesystemAccess request.");
    const filesystemGrants = checked.flatMap(({ decision, grant }) => decision === "ask" ? [grant] : []);
    const filesystemSnapshot = checked.length ? JSON.stringify(buildSandboxFilesystem(rules, ctx.cwd, filesystemGrants)) : undefined;
    const beforeLaunch = async (actualCwd?: string) => {
      const latest = await requireState(active);
      if (latest.version !== state.version || !confinedRouteAvailable(shellTool, calledName) || policy !== current || !cwdUnchanged() ||
          (actualCwd !== undefined && canonicalCwd(actualCwd) !== cwd) ||
          JSON.stringify(params) !== input || JSON.stringify(checkRequests(latest)) !== JSON.stringify(checked)) {
        throw new Error(`Permission state, tool availability, or filesystem request changed before ${calledName} launch.`);
      }
      if (filesystemSnapshot !== undefined && JSON.stringify(buildSandboxFilesystem(current.sandbox(shellTool, stockInput, latest.rules),
        ctx.cwd, filesystemGrants)) !== filesystemSnapshot) throw new Error(`Sandbox filesystem policy changed before ${calledName} launch.`);
      if (powerShell && findSandboxPowerShell() !== powerShell) throw new Error("PowerShell executable changed before sandbox launch.");
      launchCwd = actualCwd;
    };
    if (checked.length) await queue(async () => {
      await beforeLaunch();
      checkSandboxBackend();
      for (const { decision, grant, scope, reason, key } of checked) {
        if (decision !== "ask") continue;
        const now = await requireState(active);
        await beforeLaunch();
        if (now.grants.some((entry) => entry.kind === "filesystem" && entry.key === key)) continue;
        const choice = await sandboxApproval(ctx, state, grant.kind, grant.path, scope, active, async () => {
          await beforeLaunch();
          return true;
        }, { reason, command: params.command });
        if (!choice) throw new Error(`Sandbox ${grant.kind} access not granted for ${formatSandboxPath(grant.path)}. ${sandboxSideEffects}`);
      }
      await beforeLaunch();
    });
    let diagnosticsReport: Promise<readonly SandboxFilesystemDiagnostic[]> | undefined;
    const shellOutput = captureSandboxShellOutput();
    // Filesystem mounts are fixed at launch; the network callback can recheck each new host decision.
    const operations = sandboxedBash({ ...rules, domain: () => "ask" }, filesystemGrants, async (host, active) => {
      try {
        return await queue(async () => {
          if (active.aborted || policy !== current || !launchCwdUnchanged()) return false;
          const canonical = domainHost(host);
          if (canonical === undefined) return false;
          const latest = await liveState(active);
          if (!latest || active.aborted || policy !== current || !launchCwdUnchanged()) return false;
          const nextAction = latest.enforcement.tool ? current(shellTool, stockInput, latest.rules) : "pass";
          if (nextAction === "deny" || (nextAction === "ask" && action !== "ask")) return false;
          if (!latest.enforcement.network) return true;
          const domain = current.sandbox(shellTool, stockInput, latest.rules).domain(canonical);
          if (domain === "deny") return false;
          if (domain !== "ask" || latest.grants.some(({ kind, key }) => kind === "network" && key === canonical)) return true;
          return (await sandboxApproval(ctx, latest, "network", canonical, { kind: "network" }, active, async () => {
            const now = await liveState(active);
            return now?.version === latest.version && policy === current && launchCwdUnchanged();
          })) !== undefined;
        });
      } catch { return false; }
    }, sessionSignal, shellPath, process.platform, {
      filesystem, network, beforeLaunch,
      processDiagnostics: shellOutput.processDiagnostics,
      onFilesystemDiagnostics: (report) => { diagnosticsReport = report; },
      authorizeSocksListener: authorizeLiveSocksListener(ctx, current, calledName, cwd, launchCwdUnchanged, (latest) => current.sandbox(shellTool, stockInput, latest.rules), (latest) => {
        const next = latest.enforcement.tool ? current(shellTool, stockInput, latest.rules) : "pass";
        return confinedRouteAvailable(shellTool, calledName) && next !== "deny" && (next !== "ask" || action === "ask");
      }),
    });
    const definition = powerShell ? createPowerShellToolDefinition(ctx.cwd, {
      operations: { exec: (command, cwd, options) => operations.exec(sandboxPowerShellCommand(powerShell, command), cwd, options) },
      exposeSessionEnvironment: false,
    }) : createBashToolDefinition(ctx.cwd, { operations, shellPath, commandPrefix: bashSettings?.getShellCommandPrefix(),
      exposeSessionEnvironment: false });
    const result = await shellOutput.execute(() => definition.execute(id, stockInput, signal, onUpdate, ctx));
    const status = result.structuredContent;
    if (!filesystem || active.aborted || !isRecord(status) || typeof status.exit_code !== "number") return result;
    const failed = status.exit_code !== 0;
    let diagnostic: string | undefined;
    try {
      const diagnostics = await diagnosticsReport ?? [];
      if (failed || diagnostics.length) diagnostic = formatSandboxFilesystemDiagnostics(diagnostics);
    } catch { diagnostic = "Sandbox filesystem diagnostics unavailable."; }
    if (active.aborted) return result;
    if (!failed) return diagnostic ? { ...result, content: [...result.content, { type: "text" as const, text: diagnostic }] } : result;

    const latest = (isChild ? Boolean(parent) : ctx.hasUI) ? await liveState(active) : undefined;
    if (active.aborted) return result;
    // Observations are display-only; the next call independently validates a declared request.
    const canRequest = latest?.version === state.version && latest.enforcement.filesystem && policy === current && confinedRouteAvailable(shellTool, calledName);
    const guidance = canRequest
      ? ` Do not request access based only on command output. If you independently identify the exact literal path and read or write access, and confirm it is ask-eligible, add it with a reason to filesystemAccess on an explicit retry of ${calledName} for supervised approval before execution. Never request hard-denied access or writes to read-only paths. ${sandboxSideEffects}`
      : ` ${sandboxSideEffects}`;
    return { ...result, content: [...result.content, { type: "text" as const, text: `${diagnostic}${guidance} This call is never retried automatically.` }] };
  }

  async function executeSearch(tool: "grep" | "find", id: string, input: Record<string, unknown>, signal: AbortSignal | undefined,
    ctx: ExtensionContext, executeStock?: () => ReturnType<ReturnType<typeof createGrepToolDefinition>["execute"]>) {
    const calledName = executeStock ? tool : sandboxAlias(tool);
    const current = policy;
    const state = await requireState(signal);
    const guard = nativeCalls.get(id);
    nativeCalls.delete(id);
    const version = takeCallVersion(id, state, calledName, input);
    if (executeStock && !state.enforcement.filesystem) {
      requireStockRoute(calledName, version, input);
      return executeStock();
    }
    if (!version || !confinedRouteAvailable(tool, calledName) || (calledName !== tool && companionOwner(tool)) ||
        !state.enforcement.filesystem || !guard || !current) {
      throw new Error(`No current confined ${calledName} approval.`);
    }
    const stockInput = withoutFilesystemAccess(input);
    validateSearchInput(tool, stockInput);
    if (guard.cwd !== canonicalCwd(ctx.cwd) || (guard.input !== undefined && guard.input !== JSON.stringify(input)) || nativeSubject(tool, input, true) !== guard.subject) throw new Error(`Sandbox path changed for ${tool}.`);
    const beforeLaunch = async () => {
      await guard.check();
      if (!confinedRouteAvailable(tool, calledName) || (calledName !== tool && companionOwner(tool))) {
        throw new Error(`Tool availability changed before ${calledName} launch.`);
      }
    };
    await beforeLaunch();
    const root = filesystemPaths(ctx.cwd, guard.target).at(-1)!;
    const rules = current.sandbox(tool, stockInput, state.rules);
    const grants = guard.searchGrant ? [guard.searchGrant] : [];
    const processDiagnostics: SandboxProcessStatus = {};
    const operations = sandboxedBash(rules, grants, async () => false, sandboxSession.signal, undefined, process.platform, {
      filesystem: true, network: state.enforcement.network, beforeLaunch,
      isolatedCommandEnvironment: true, onStderr: () => {}, processDiagnostics,
    });
    const readable = (path: string) => {
      const paths = filesystemPaths(ctx.cwd, path);
      const access = rules.path(paths, true, "read");
      return access !== "deny" && (access !== "ask" || grants.some((grant) => paths.every((entry) =>
        entry === grant.path || (grant.directory && isWithin(entry, grant.path)))));
    };
    return runSandboxSearch(tool, stockInput, root, ctx.cwd, operations, signal, readable, processDiagnostics);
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
    const stockInput = withoutFilesystemAccess(input);
    validateCompanionInput(tool, stockInput);
    const frame = companionRequest(fff ? stockInput : { ...stockInput, path: guard.target }, signal);
    const grants = guard.companion.fff?.grants ?? (guard.searchGrant ? [guard.searchGrant] : []);
    const retainWorker = fff && grants.length === 0;
    const snapshot = async () => {
      await guard.check();
      const latest = await requireState(signal);
      if (latest.version !== state.version || !latest.enforcement.filesystem || policy !== current ||
          !aliasAvailable(tool) || companionOwner(tool)?.identity !== owner.identity) {
        throw new Error(`Permission state or tool ownership changed for ${sandboxAlias(tool)}.`);
      }
      const cwd = realpathSync(ctx.cwd);
      // Never reuse the policy instance that memoized path resolution on an earlier check.
      const rules = current.sandbox(tool, stockInput, latest.rules);
      const filesystem = guard.companion!.fff?.filesystem ?? compileCompanionFilesystem(rules, cwd, grants);
      const key = JSON.stringify([owner.identity, latest.version, cwd, rules.selection, filesystem, latest.grants]);
      return { key, cwd, rules, filesystem };
    };
    requireCompanionBackend();
    let previous = fffWorkers.get(tool);
    let worker: ReturnType<typeof startCompanionWorker> | undefined;
    let accepted = false;
    try {
      const { key, cwd, rules, filesystem } = await snapshot();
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
      const cursorNote = fff && !retainWorker ? "\n\nTemporary filesystem access was confined to this call; any returned cursor is not reusable." : "";
      return { content: [{ type: "text" as const, text: text + cursorNote }], details: undefined };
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
    description: "Manage tool and sandbox permissions for this session",
    getArgumentCompletions: permissionCommandCompletions,
    handler: async (args, ctx) => {
      if (isChild) {
        ctx.ui.notify("Manage permissions from the parent session.", "warning");
        return;
      }
      if (canonicalAuthority.leases.size) {
        ctx.ui.notify(pendingCanonical, "warning");
        return;
      }
      try {
        const words = sessionCommandWords(args);
        const enforcement = updateEnforcement(sessionState.enforcement, words);
        if (enforcement) {
          sessionState = { ...sessionState, enforcement, version: randomUUID() };
          closeFffWorkers();
          syncCanonicalVersion();
          const scope = words.slice(0, -1).join(" ") || "tool and sandbox";
          if (words.at(-1) === "enforce") ctx.ui.notify(`Enforcing ${scope} permissions for this session.`, "info");
          else ctx.ui.notify(`YOLO mode: ${scope} enforcement is off for this session.`, "warning");
        } else {
          const rules = updateSessionRules(sessionState.rules, words);
          sessionState = { ...sessionState, rules, grants: sessionState.grants.filter(({ kind }) => kind !== "filesystem" && kind !== "socksListener"), version: randomUUID() };
          closeFffWorkers();
          syncCanonicalVersion();
          ctx.ui.notify("Permission rule updated for this session.", "info");
        }
      } catch (error) {
        ctx.ui.notify(`Usage: /permission-groups [tool|sandbox [filesystem|network|userShell]] yolo|enforce, or ${error instanceof Error ? error.message : String(error)}`, "warning");
      }
    },
  });

  // Pi rebinds extensions for new/resumed/forked sessions and on reload.
  pi.on("session_start", (event, ctx) => {
    installCanonicalWrappersOnNextRun = true;
    const manager = ctx.sessionManager;
    autoSelectedPowerShellAlias = Boolean(event.reason === "reload" && manager &&
      automaticPowerShellOnReload.get(manager) === manager.getSessionId());
    if (manager) automaticPowerShellOnReload.delete(manager);
    stopRelay?.();
    stopRelay = undefined;
    sessionState = newSession(ctx.cwd);
    previews.reset(ctx);
    approvedDiffs.clear();
    sandboxSession.abort();
    closeFffWorkers();
    sandboxSession = new AbortController();
    nativeCalls.clear();
    shellApprovals.clear();
    callVersions.clear();
    policy = undefined;
    policyError = undefined;
    approvalTimeoutMs = 0;
    try {
      const loaded = loadPolicy(ctx.cwd, ctx.isProjectTrusted?.() === true);
      policy = loaded;
      approvalTimeoutMs = loaded.approvalTimeoutMs;
    } catch (error) {
      policyError = `Unable to load permission policy: ${error instanceof Error ? error.message : String(error)}`;
      if (ctx.hasUI) ctx.ui.notify(policyError, "error");
    }
    aliases = ctx.sessionManager ? [ctx.sessionManager.getSessionId(), ctx.sessionManager.getSessionFile()]
      .filter((id): id is string => Boolean(id)) : [];
    transitionClosed = false;
    const sessionId = aliases[0];
    if (sessionId && isChild) {
      const previous = canonicalProcess.calls.get(sessionId);
      if (previous) canonicalCalls = previous;
      else canonicalProcess.calls.set(sessionId, canonicalCalls);
    } else if (sessionId) {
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
          if (request.scope?.kind === "socksListener") {
            if (!enforcement.network || version !== request.version || request.tool !== socksListenerTool || transitionClosed ||
              request.reviewTarget !== undefined || Object.keys(request.input).length || canonicalCwd(request.cwd) !== request.cwd) return;
            const key = socksListenerGrantKey(request.scope, request.cwd);
            const choice = await promptSocksListener(ctx, request.scope, request.cwd, signal);
            if (signal.aborted || transitionClosed || version !== sessionState.version || canonicalCwd(request.cwd) !== request.cwd) return;
            if (choice === "Allow") return choice;
            if (choice === sessionChoice) return { commit: async () => !signal.aborted && !transitionClosed && canonicalCwd(request.cwd) === request.cwd &&
              addGrant(version, { kind: "socksListener", key }) };
            return;
          }
          const layer = request.scope?.kind ?? "tool";
          if (!enforcement[layer] || (request.scope && version !== request.version)) return;
          const candidate = scopedGrant(request);
          if (request.scope && !candidate) return;
          if (candidate?.fffFile && (!await supportsMacOSRegularFileReadGrants() || signal.aborted ||
            sessionState.version !== version || JSON.stringify(scopedGrant(request)) !== JSON.stringify(candidate))) return;
          const isPi2 = ctx.mode === "rpc" && Boolean(process.env.PI_NVIM_SCOPE_FILE);
          const fileReview = request.tool === "write" || request.tool === "edit";
          if (isPi2 && fileReview) {
            if (transitionClosed) return;
            if (request.reviewTarget !== undefined) {
              const previewPath = reviewPath(request.tool as DiffTool, request.input);
              if (request.scope?.kind !== "tool" || !candidate || !previewPath || !isAbsolute(previewPath) ||
                  nativeAbsolutePath(request.cwd, previewPath) === request.reviewTarget) return;
              const reply = await reviewForwardedDiff(ctx, request, signal, timeout);
              if (!transitionClosed && version === sessionState.version) return reply;
              return;
            }
            // The child sends an unscoped generic request only for a replacement
            // whose applicable sandbox is explicitly off.
            if (enforcement.filesystem || request.scope) return;
          }
          const event: PermissionCall = { toolName: request.tool, toolCallId: `forwarded-${randomUUID()}`,
            input: request.reviewTarget === undefined ? request.input : { ...request.input, path: request.reviewTarget },
            previewInput: request.reviewTarget === undefined ? undefined : request.input };
          const description = candidate?.description ?? request.sessionDescription;
          const choice = await selectPermission(ctx, event, isPi2, description, undefined, { cwd: request.cwd, signal, timeout });
          if (signal.aborted || version !== sessionState.version || (fileReview && transitionClosed)) return;
          if (isPi2 && fileReview && choice === sessionChoice) return;
          if (choice === sessionChoice && candidate) {
            return { commit: async () => !signal.aborted &&
              JSON.stringify(scopedGrant(request)) === JSON.stringify(candidate) && addGrant(version, candidate.grant) };
          }
          if (choice === "Allow" || (choice === sessionChoice && !request.scope) || typeof choice === "object") return choice;
          if (choice === denyWithReason) {
            const reason = (await ctx.ui.input(`Reason for denying ${singleLine(request.tool)}`, undefined, { signal, timeout }))?.trim();
            if (reason && !signal.aborted && version === sessionState.version) return { denialReason: reason };
          }
        });
      }, async (previous, signal) => {
        const state = await liveState(signal, previous);
        if (!state || isChild) return state;
        return { ...state, canonicalAuthority: canonicalEndpoint(), ...(transitionClosed && { canonicalAdmissionClosed: true as const }) };
      });
    }
  });

  pi.on("session_shutdown", (event, ctx) => {
    if (event?.reason === "reload" && autoSelectedPowerShellAlias &&
        pi.getActiveTools().includes(sandboxAlias("powershell"))) {
      automaticPowerShellOnReload.set(ctx.sessionManager, ctx.sessionManager.getSessionId());
    }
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
    const { toolName: calledName, toolCallId } = event;
    const aliasTool = confinedTools.find((name) => sandboxAlias(name) === calledName);
    const confinedOriginal = confinedTools.find((name) => name === calledName);
    const leasedOriginal = isLeasedOriginal(calledName);
    const guardedFile = guardedFileTools.some((name) => name === calledName);
    const toolName = aliasTool ?? calledName;
    const isFileTool = toolName === "edit" || toolName === "write";
    const active = AbortSignal.any([sandboxSession.signal, ...(ctx.signal ? [ctx.signal] : [])]);
    // Fetch after queueing so subsequent decisions cannot use a stale parent approval.
    const initialState = await liveState(active);
    if (!initialState || active.aborted) return rejected(deferredCanonicalReset ? pendingCanonical : unavailableParent, isFileTool);
    const state = initialState;
    const { tool, filesystem, network } = state.enforcement;
    if (aliasTool && (!aliasAvailable(aliasTool) || !sandboxLayerActive(aliasTool, state))) {
      return rejected(`${calledName} is not available with active sandbox enforcement. Use ${aliasTool} only if permitted to run without this sandbox.`);
    }
    const isPi2Rpc = ctx.mode === "rpc" && Boolean(process.env.PI_NVIM_SCOPE_FILE);
    const aliasGuidance = () => {
      const alternative = confinedOriginal && aliasAvailable(confinedOriginal) && sandboxLayerActive(confinedOriginal, state)
        ? ` Use ${sandboxAlias(confinedOriginal)} with an applicable policy instead.`
        : confinedOriginal || guardedFile ? " No sandbox alias is available for this call." : "";
      const bashFeatures = calledName === "bash" && isPi2Rpc
        ? " sandbox_bash supports only built-in Pi Bash features, not Pi2 Bash features." : "";
      return alternative + bashFeatures;
    };
    const original = leasedOriginal ? toolInfo(calledName) : undefined;
    const checked = ownsTool(original, checkedToolParameters.get(calledName));
    // Pi does not expose the dispatch wrapper to this hook. Canonical routing
    // requires stable registrations and fails closed on detectable owner changes.
    if (confinedOriginal && sandboxLayerActive(confinedOriginal, state) && !checked) {
      const guidance = isFffTool(confinedOriginal) && !supportsCompanionBackend()
        ? " No supported confined route is available on this backend." : aliasGuidance();
      return rejected(`Cannot use canonical ${calledName} with sandbox enforcement active.${guidance}`, isFileTool);
    }
    if (guardedFile && filesystem && !checked) {
      return rejected(`Cannot use canonical ${calledName} with sandbox enforcement active: the guarded file tool is not the effective registry owner.${aliasGuidance()}`, isFileTool);
    }
    const stock = original?.sourceInfo?.source === "builtin";
    const replacementOwner = foreignToolOwner(original);
    if (leasedOriginal && !checked && !stock && replacementOwner === undefined) {
      return rejected(`No effective owner is available for ${calledName}.`, isFileTool);
    }
    function originalUnchanged() {
      if (!leasedOriginal) return true;
      const current = toolInfo(calledName);
      return current?.parameters === original?.parameters && (replacementOwner !== undefined
        ? foreignToolOwner(current) === replacementOwner
        : checked ? ownsTool(current, checkedToolParameters.get(calledName)) : current?.sourceInfo?.source === "builtin");
    }
    async function admitOriginal() {
      const changed = () => rejected(`Tool ownership changed during approval for ${calledName}.`, isFileTool);
      if (!originalUnchanged()) return changed();
      if (leasedOriginal && !await admitCanonical(event, state, active)) {
        return rejected(transitionClosed || state.canonicalAdmissionClosed ? transitionCanonical
          : `Could not secure a current authorization for ${calledName}. Retry after the permission state settles.`);
      }
      if (!originalUnchanged()) return changed();
    }
    const guardedRoute = checked && sandboxLayerActive(calledName, state);
    const confined = aliasTool ?? (guardedRoute ? confinedOriginal : undefined);
    const supportsPass = () => aliasTool !== undefined ? aliasAvailable(aliasTool) && sandboxLayerActive(aliasTool, state)
      : guardedRoute && originalUnchanged();
    const unavailablePass = () => rejected(`Cannot apply pass to ${calledName}: no supported sandbox route with the active enforcement layers.${aliasGuidance()} ` +
      "Use ask for explicit approval or allow only if unsandboxed execution is intended.", isFileTool);
    const isGuarded = aliasTool !== undefined || checked;
    const declared = isGuarded && isRecord(event.input) && "filesystemAccess" in event.input && event.input.filesystemAccess !== undefined;
    if (declared && !filesystem) return rejected("Sandbox filesystem enforcement is not active.", isFileTool);
    if (!tool && !filesystem && !network) {
      if (isGuarded && typeof toolCallId === "string") callVersions.set(toolCallId, { version: state.version, calledName, input: JSON.stringify(event.input) });
      previews.allowLiveEdit(event);
      return admitOriginal();
    }
    const input: unknown = event.input;
    if (!isRecord(input)) return rejected(`Invalid ${toolName} input.`, isFileTool);

    const stockInput = isGuarded ? withoutFilesystemAccess(input) : input;
    const needsFileReview = isFileTool && replacementOwner === undefined;
    const path = needsFileReview ? reviewPath(toolName, input) : undefined;
    if (needsFileReview && path === undefined) return rejected(`Invalid ${toolName} input.`, true);

    const loaded = policy;
    if (!loaded && (tool || (filesystem && supportsPathRules(toolName)) || (isShellTool(toolName) && (filesystem || network)))) {
      return rejected(policyError ?? "Permission policy is unavailable.", isFileTool);
    }
    let guard: NativeGuard | undefined;
    const { version } = state;
    const inputSnapshot = JSON.stringify(input);
    const replacementInput = replacementOwner === undefined ? undefined : JSON.stringify(input);
    const replacementInputUnchanged = () => replacementInput === undefined || replacementInput === JSON.stringify(event.input);
    async function checkVersion() {
      if ((await requireState(active)).version !== version) throw new Error(`Permission state changed for ${toolName}.`);
    }
    async function permit(toolApproval = false, reviewedInput?: string) {
      if (isGuarded && typeof toolCallId === "string") {
        callVersions.set(toolCallId, { version, calledName, ...(checked && { input: inputSnapshot }) });
        if (guard) nativeCalls.set(toolCallId, guard);
      }
      if (confined && isShellTool(confined) && typeof toolCallId === "string") {
        if (JSON.stringify(event.input) !== inputSnapshot) return rejected(`Tool arguments changed during approval for ${calledName}.`);
        shellApprovals.set(toolCallId, { version, calledName, input: inputSnapshot, cwd: canonicalCwd(ctx.cwd), approved: toolApproval });
      }
      const rejection = await admitOriginal();
      return rejection ?? (!replacementInputUnchanged() || (reviewedInput !== undefined && reviewedInput !== JSON.stringify(event.input))
        ? rejected(`Tool arguments changed during approval for ${calledName}.`, isFileTool) : undefined);
    }
    try {
      const action = tool ? loaded!(toolName, stockInput, state.rules) : "pass";
      if (action === "deny") return rejected(`Permission policy denied ${toolName}.`, isFileTool);
      const requests = declared ? filesystemAccessRequests(input) : [];
      if (action === "allow" && !confined) {
        if (declared) return rejected(`Cannot request filesystem access on an unsandboxed ${calledName} call.`, isFileTool);
        previews.allowLiveEdit(event);
        return permit();
      }
      const workspaceIndex = aliasTool !== undefined && isFffTool(aliasTool);
      const owner = aliasTool && companionOwner(aliasTool);
      if (owner && aliasTool && !isShellTool(aliasTool) && aliasTool !== "ls") {
        requireCompanionBackend();
        validateCompanionInput(aliasTool, stockInput);
      } else if (confined === "grep" || confined === "find") validateSearchInput(confined, stockInput);
      const pathTool = replacementOwner === undefined && supportsPathRules(toolName);
      const pathForApproval = () => nativeSubject(toolName, stockInput, filesystem);
      const subject = pathTool ? pathForApproval() : undefined;
      if (declared && !workspaceIndex && !isShellTool(toolName) && (!pathTool || typeof stockInput.path !== "string" || !stockInput.path)) {
        return rejected(`Sandbox filesystemAccess requires an explicit operation path for ${calledName}.`, isFileTool);
      }
      if (pathTool && !workspaceIndex && (subject === undefined || subject.includes("\0"))) return rejected(`Invalid or unsupported ${toolName} path.`, isFileTool);
      if (tool && action === "pass" && !supportsPass()) return unavailablePass();
      if (workspaceIndex && owner) {
        const cwd = ctx.cwd;
        const canonical = canonicalCwd(cwd);
        requireFffWorkspace(canonical);
        if (requests.some(({ kind }) => kind !== "read")) return rejected(`${calledName} supports only read requests in filesystemAccess.`);
        const accessRequests: { path: string; reason: string; fffAccess: NonNullable<FilesystemApprovalScope["fffAccess"]> }[] =
          requests.map(({ path, reason }) => ({ path, reason, fffAccess: "explicit" }));
        if (!accessRequests.some(({ path }) => filesystemPaths(cwd, path).at(-1) === canonical)) {
          accessRequests.unshift({ path: ".", fffAccess: "index", reason: "The index is independent of query filters." });
        }
        const getProfile = (latest: SessionState) => {
          const rules = loaded!.sandbox(toolName, stockInput, latest.rules);
          const targets = accessRequests.map(({ path, reason, fffAccess }) => {
            const paths = filesystemPaths(cwd, path);
            const decision = rules.path(paths, true, "read");
            if (decision === "deny") throw new Error(`Sandbox policy denied ${calledName} read access to requested path ${formatSandboxPath(paths[0])}.`);
            const scope = { ...filesystemScope(calledName, path, rules.selection, loaded!), fffAccess };
            const grant = shellGrantTarget(cwd, path, "read");
            if (!withinFffWorkspace(paths, cwd, canonical)) {
              throw new Error(`Sandbox filesystemAccess for ${calledName} must stay within its workspace: ${formatSandboxPath(paths[0])}.`);
            }
            if (decision === "ask" && !grant.directory && paths.length !== 1) {
              throw new Error(`Cannot enforce an exact file-only FFF grant for ${formatSandboxPath(paths[0])}.`);
            }
            const explanation = grant.path === canonical ? `Read the entire workspace for FFF indexing. ${reason}` : reason;
            return { grant, scope, reason: explanation, decision, key: filesystemGrantKey(scope, canonical, "read", paths, grant.directory) };
          });
          if (new Set(targets.map(({ grant }) => grant.path)).size !== targets.length) throw new Error("Duplicate sandbox filesystemAccess request.");
          const needingApproval = targets.filter(({ decision }) => decision === "ask");
          const grants = needingApproval.map(({ grant }) => grant);
          let compiled: ReturnType<typeof compileCompanionFilesystem>;
          try { compiled = compileFffFilesystem(rules, canonical, grants); }
          catch (error) {
            throw new Error(`Cannot safely enforce the ${calledName} workspace filesystem profile. ${error instanceof Error ? error.message : ""}`);
          }
          return { targets, needingApproval, grants, filesystem: compiled };
        };
        const profile = getProfile(state);
        const profileKey = JSON.stringify(profile);
        if (profile.filesystem.macOSExactFilesystem.regularFileReadGrants?.length && !await supportsMacOSRegularFileReadGrants()) {
          return rejected("The macOS backend cannot enforce an exact file-only FFF grant. No approval was requested.");
        }
        const validate = async () => {
          const latest = await requireState(active);
          if (latest.version !== version || !latest.enforcement.filesystem || policy !== loaded || canonicalCwd(cwd) !== canonical ||
              JSON.stringify(event.input) !== inputSnapshot || !aliasAvailable(aliasTool) || companionOwner(aliasTool)?.identity !== owner.identity ||
              JSON.stringify(getProfile(latest)) !== profileKey) {
            throw new Error(`Sandbox policy, tool, or filesystem request changed for ${calledName}.`);
          }
          return latest;
        };
        if (declared || profile.grants.length) {
          requireExactMacOSFilesystem();
          checkSandboxBackend();
        }
        if (profile.grants.length && stockInput.cursor !== undefined) return rejected(`Confined search cursor cannot be used with temporary filesystem grants. Restart without a cursor.`);
        const once = new Set<string>();
        for (const { grant, scope, reason, key } of profile.needingApproval) {
          const latest = await validate();
          if (latest.grants.some((entry) => entry.kind === "filesystem" && entry.key === key)) continue;
          const choice = await sandboxApproval(ctx, state, "read", grant.path, scope, active, async () => Boolean(await validate()), { reason });
          if (!choice) return rejected(`Sandbox read access not granted for ${formatSandboxPath(grant.path)}.`);
          if (choice === "Allow") once.add(key);
        }
        guard = {
          subject: ".", target: canonical, cwd: canonical, input: inputSnapshot,
          companion: { owner: owner.identity, cwd, input: inputSnapshot, fff: { grants: profile.grants, filesystem: profile.filesystem } },
          async check() {
            const latest = await validate();
            for (const { key, grant } of profile.needingApproval) {
              if (!once.has(key) && !latest.grants.some((entry) => entry.kind === "filesystem" && entry.key === key)) {
                throw new Error(`Sandbox read access not granted for ${formatSandboxPath(grant.path)}.`);
              }
            }
            return [];
          },
        };
      // A tool approval still binds to its original path when filesystem rules are off.
      } else if (subject !== undefined && (filesystem || action === "ask")) {
        const cwd = ctx.cwd;
        const canonical = canonicalCwd(cwd);
        const read = toolName === "read";
        const paths = nativeFilesystemPaths(cwd, subject, read);
        const rules = filesystem ? loaded!.sandbox(toolName, stockInput, state.rules) : undefined;
        const access = isFileTool ? "write" : "read";
        const accessPath = `${access} access to requested path ${formatSandboxPath(paths[0])}`;
        if (declared && (requests.length !== 1 || requests[0].kind !== access || nativePathVariants(cwd, requests[0].path, false)[0] !== paths[0])) {
          return rejected(`Sandbox filesystemAccess must match the ${access} operation at ${formatSandboxPath(paths[0])}.`, isFileTool);
        }
        const sandbox = rules?.path(paths, true, access);
        if (sandbox === "deny") return rejected(`Sandbox policy denied ${toolName} ${accessPath}.`, isFileTool);
        const scope = rules && filesystemScope(calledName, subject, rules.selection, loaded!);
        const key = scope && filesystemGrantKey(scope, canonical, access, paths);
        const grants = new Set(state.grants.flatMap((grant) => grant.kind === "filesystem" ? [grant.key] : []));
        let onceApproved = false;
        const target = nativePathVariants(cwd, subject, false)[0];
        const createsParents = toolName === "write";
        const searchGrant = (owner || confined === "find" || confined === "grep") && sandbox === "ask"
          ? shellGrantTarget(cwd, target, "read") : undefined;
        if (searchGrant && rules) buildSandboxFilesystem(rules, cwd, [searchGrant]);
        if (createsParents) {
          try { missingWriteParents(target, rules, grants, scope, canonical); }
          catch (error) { return rejected((error as Error).message, isFileTool); }
        }
        guard = {
          subject,
          target,
          cwd: canonical,
          input: declared || sandbox === "ask" ? inputSnapshot : undefined,
          searchGrant,
          companion: owner && { owner: owner.identity, cwd, input: JSON.stringify(input) },
          async check(actualPath, createParents = createsParents) {
            const latest = await requireState(active);
            if (latest.version !== state.version) throw new Error(`Permission state changed for ${toolName}.`);
            if (policy !== loaded || canonicalCwd(cwd) !== canonical || !originalUnchanged() || (aliasTool && !aliasAvailable(aliasTool)) ||
                ((declared || sandbox === "ask") && JSON.stringify(event.input) !== inputSnapshot) || pathForApproval() !== subject ||
                (tool && loaded!(toolName, stockInput, latest.rules) !== action)) {
              throw new Error(`Sandbox policy changed for ${toolName}.`);
            }
            const current = nativeFilesystemPaths(cwd, subject, read);
            if (JSON.stringify(current) !== JSON.stringify(paths) ||
                (actualPath !== undefined && !nativePathVariants(cwd, subject, read).includes(actualPath))) {
              throw new Error(`Sandbox path changed during approval for ${toolName}.`);
            }
            const rulesNow = rules && loaded!.sandbox(toolName, stockInput, latest.rules);
            const decision = rulesNow?.path(current, true, access);
            const currentGrants = new Set(latest.grants.flatMap((grant) => grant.kind === "filesystem" ? [grant.key] : []));
            const hasGrant = (key !== undefined && currentGrants.has(key)) || onceApproved;
            if (rulesNow?.selection !== rules?.selection || decision === "deny" || (decision === "ask" && !hasGrant)) {
              throw new Error(`Sandbox access not granted for ${toolName}: ${accessPath}.`);
            }
            return createParents ? missingWriteParents(target, rulesNow, currentGrants, scope, canonical) : [];
          },
        };
        if (sandbox === "ask" && scope && key !== undefined && !grants.has(key)) {
          if (!ctx.hasUI && !parent) return rejected(`An interactive UI is required to approve sandbox access for ${toolName}: ${accessPath}.`, isFileTool);
          const nativeGuard = guard;
          try {
            const choice = await sandboxApproval(ctx, state, access, paths[0], scope, active, async () => {
              onceApproved = true;
              try {
                await nativeGuard.check();
                return (await liveState(active))?.version === state.version;
              } finally { onceApproved = false; }
            }, declared ? { reason: requests[0].reason } : undefined);
            if (!choice) return rejected(`Sandbox access not granted for ${toolName}: ${accessPath}. ${sandboxSideEffects}`, isFileTool);
            onceApproved = choice === "Allow";
          } catch (error) {
            if (error instanceof Error && error.message.startsWith("Sandbox ")) return rejected(error.message, isFileTool);
            throw error;
          }
        }
      }
      if (action === "pass" || action === "allow") {
        await guard?.check();
        if (tool && action === "pass" && !supportsPass()) return unavailablePass();
        if (isFileTool && !tool) previews.allowLiveEdit(event);
        return permit();
      }
    } catch (error) {
      if (error instanceof Error && (confined || error.message.startsWith("Sandbox filesystemAccess"))) return rejected(error.message, isFileTool);
      return rejected(`Permission policy failed for ${toolName}.`, isFileTool);
    }
    if (!ctx.hasUI && !parent) {
      return rejected(`An interactive UI is required to approve ${toolName}.`, isFileTool);
    }

    if (!isChild && ctx.hasUI && isPi2Rpc && path !== undefined) {
      const noApproval = rejected(`No diff review approval for ${path}.`, true);
      let preview: Awaited<ReturnType<typeof disposablePreview>> | undefined;
      try {
        if (!guard) return noApproval;
        preview = await disposablePreview(guard);
        const reviewInput = JSON.stringify(input);
        const request: Record<string, unknown> = JSON.parse(reviewInput);
        const title = JSON.stringify({ prompt: `${toolName}: ${path}`, toolName, toolInput: { ...withoutFilesystemAccess(request), path: preview.path } });
        const choice = await ctx.ui.select(title, ["Accept", "Reject"], { signal: active });
        await checkVersion();
        if (choice === "Reject" && toolName === "edit" && Array.isArray(input.edits)) {
          // reviewPath already validated each replacement.
          const reason = await diagnoseRejectedEdit(ctx, toolCallId, path, preview.path, input.edits);
          if (reason) return { block: true, reason };
        }
        // A generic select response is not evidence of native diff approval.
        if (typeof choice !== "string" || choice === "Accept" || choice === "Reject") return noApproval;
        const response: unknown = JSON.parse(choice);
        if (!isRecord(response)) return noApproval;
        const notes = formatNotes(response.notes);
        if (notes === undefined) return noApproval;

        const { result, content } = response;
        if (result === "Rejected" && content === undefined) {
          // Keep feedback actionable; on bare rejection use terminate (not abort,
          // which would discard the blocked reason). Pi only stops an all-terminating batch.
          return rejected(`User rejected ${toolName} to ${path}.${notes}`, !notes);
        }

        let reason: string;
        if (result === "Accepted" && content === undefined) {
          reason = `[accepted] User approved ${toolName} to ${path}. Changes applied as proposed.${notes}`;
        } else if (result === "AcceptModified" && typeof content === "string") {
          reason = `[accepted] User approved ${toolName} to ${path} with modifications.${notes}` +
            `\n\nCurrent content of ${path}:\n\`\`\`\n${content}\n\`\`\``;
        } else {
          return noApproval;
        }
        const admission = await admitOriginal();
        if (admission) return admission;
        await guard.check();
        if (!originalUnchanged() || reviewInput !== JSON.stringify(input)) return noApproval;
        const current = snapshotFile(guard.target);
        if (preview.before === undefined ? current !== undefined : !current?.equals(preview.before)) return noApproval;
        const toolContext = { ...ctx, tools: [], executeTool: async () => { throw new Error("Review cannot call tools"); } };
        const approvedContent = typeof content === "string" ? content : request.content;
        if ((typeof content === "string" || toolName === "write") && typeof approvedContent === "string") {
          await guardedWrite(ctx.cwd, guard).execute(toolCallId, { path, content: approvedContent }, ctx.signal, undefined, toolContext);
        } else if (toolName === "edit" && Array.isArray(request.edits)) {
          await guardedEdit(ctx.cwd, guard).execute(toolCallId, { path, edits: request.edits }, ctx.signal, undefined, toolContext);
        } else return noApproval;
        // Nested calls do not get their own transcript tool-result messages.
        if (!event.parentToolCallId) approvedDiffs.add(toolCallId);
        return { block: true, reason };
      } catch {
        return noApproval;
      } finally {
        preview?.cleanup();
      }
    }

    try {
      const grant = toolGrant(toolName, stockInput, ctx.cwd);
      const key = replacementOwner === undefined ? grant.key : undefined;
      const sessionDescription = replacementOwner === undefined ? grant.description : "Session approval is unavailable for an overridden tool.";
      if (key && state.grants.some((grant) => grant.kind === "tool" && grant.key.tool === key.tool &&
          grant.key.subject === key.subject && grant.key.cwd === key.cwd)) {
        await guard?.check();
        await checkVersion();
        return permit(true);
      }
      const preview = guard && (toolName === "edit" || (toolName === "write" && isChild)) ? await disposablePreview(guard) : undefined;
      const reviewedInput = isChild && preview ? JSON.stringify(input) : undefined;
      const previewInput = preview ? { ...stockInput, path: preview.path } : stockInput;
      let choice: string | Exclude<ScopedApprovalReply, string>;
      try {
        const scope = key && { kind: "tool" as const, path: preview ? path : undefined };
        choice = isChild
          ? await requestScopedApproval(parent!, { cwd: ctx.cwd, tool: toolName, input: previewInput, sessionDescription,
              reviewTarget: preview && guard?.target, route: route(), ...(scope ? { scope, version: state.version } : {}) }, approvalTimeoutMs, active)
          : await selectPermission(ctx, { ...event, toolName, input: stockInput, previewInput: preview ? previewInput : undefined },
              isPi2Rpc, sessionDescription, replacementOwner === undefined ? previews.source(event) : undefined, { cwd: ctx.cwd, signal: active });
        if (choice === sessionChoice && replacementOwner !== undefined) {
          return rejected(`Only a one-time approval is supported for overridden ${calledName}.`, isFileTool);
        }
        if (choice === "Allow" || choice === sessionChoice || (typeof choice === "object" && "commit" in choice)) {
          const latest = await liveState(active);
          if (latest?.version !== state.version) return rejected(`Permission state changed for ${toolName}.`, isFileTool);
          await guard?.check();
          if (isChild && preview && guard) {
            const current = snapshotFile(guard.target);
            if (preview.before === undefined ? current !== undefined : !current?.equals(preview.before)) {
              return rejected(`Sandbox review target changed for ${toolName}.`, isFileTool);
            }
          }
          if (active.aborted) return rejected(`Permission request cancelled for ${toolName}.`, isFileTool);
          if (!originalUnchanged() || !replacementInputUnchanged()) {
            return rejected(`Tool ownership or arguments changed during approval for ${calledName}.`, isFileTool);
          }
          if (typeof choice === "object" && !await choice.commit()) return rejected(`Permission state changed for ${toolName}.`, isFileTool);
          if (choice === sessionChoice && !isChild && key && !addGrant(state.version, { kind: "tool", key })) {
            return rejected(`Permission state changed for ${toolName}.`, isFileTool);
          }
          await checkVersion();
          return permit(true, reviewedInput);
        }
      } finally { preview?.cleanup(); }
      if (typeof choice === "object" && "denialReason" in choice) return rejected(choice.denialReason);
      if (choice === denyWithReason) {
        const answer = await ctx.ui.input(`Reason for denying ${toolName}`);
        const reason = typeof answer === "string" ? answer.trim() : "";
        if (reason) return rejected(reason);
      }
    } catch (error) {
      if (error instanceof Error && error.message.startsWith("Sandbox ")) return rejected(error.message, isFileTool);
      return rejected(`Permission dialog failed for ${toolName}.`);
    }
    return rejected(`Permission not granted for ${toolName}.`);
  }

  pi.on("tool_call", (event, ctx) => {
    // Hold the turn through diff review or the optional follow-up input, not just select.
    return queue(() => {
      syncAliases();
      return previews.decide(event, ctx, () => decide(event, ctx));
    });
  });

  // Pi 1.7 skips tool_result for blocked calls; fix the finalized message instead.
  pi.on("message_end", (event) => {
    previews.trackMessage(event);
    const { message } = event;
    if (message.role === "toolResult" && approvedDiffs.delete(message.toolCallId)) {
      return { message: { ...message, isError: false } };
    }
  });
}

import { randomUUID } from "node:crypto";
import { closeSync, constants, createReadStream, fstatSync, mkdirSync, mkdtempSync, openSync, readSync, rmSync, statSync, writeFileSync } from "node:fs";
import { access, readFile, readdir, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { basename, dirname, isAbsolute, join } from "node:path";
import { stripVTControlCharacters } from "node:util";
import { isKeyRepeat, matchesKey, Text, visibleWidth } from "@earendil-works/pi-tui";
import { Type } from "typebox";
import { createBashToolDefinition, createLocalBashOperations, SettingsManager, createEditToolDefinition, createWriteToolDefinition, createReadToolDefinition, createFindToolDefinition, createGrepToolDefinition, createLsToolDefinition, detectSupportedImageMimeTypeFromFile, formatReadLineRange, ToolExecutionComponent, type ExtensionAPI, type ExtensionContext, type MessageUpdateEvent, type ToolCallEvent, type ToolCallEventResult, type ToolRenderers } from "@earendil-works/pi-coding-agent";
import { emptySessionRules, isRecord, loadPolicy, pathSubject, supportsPathRules, updateSessionRules, type Policy } from "./policy.ts";

import { requestScopedApproval, requestSessionState, serveApprovals, type ApprovalRequest, type ScopedApprovalReply } from "./approval-relay.ts";
import { domainHost, filesystemPaths, nativeAbsolutePath, nativeFilesystemPaths, nativePathVariants } from "./sandbox-policy.ts";
import { permissionCommandCompletions, sessionCommandWords, updateEnforcement, type ApprovalScope, type SessionGrant, type SessionState, type ToolGrant } from "./session-state.ts";
import { buildSandboxFilesystem, checkSandboxBackend, matchesShellGrant, sandboxedBash, shellGrantTarget, type ShellGrant } from "./sandbox-runtime.ts";

type GrantSubject = string | null;
const unavailableParent = "Live parent permission state is unavailable.";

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

type NativeGuard = { subject: string; target: string; check: (path?: string, createParents?: boolean) => Promise<string[]> };

function nativeGrantKey(selection: string, write: boolean, paths: string[]): string {
  return JSON.stringify([selection, write, paths]);
}

function missingWriteParents(target: string, rules: ReturnType<Policy["sandbox"]> | undefined, grants: Set<string>): string[] {
  const parents: string[] = [];
  for (let dir = dirname(target); ; dir = dirname(dir)) {
    const stat = statSync(dir, { throwIfNoEntry: false });
    if (stat?.isDirectory()) break;
    if (stat || dir === dirname(dir)) throw new Error(`Sandbox cannot use write parent ${JSON.stringify(dir)}.`);
    if (rules) {
      const paths = filesystemPaths(dirname(target), dir);
      const decision = rules.path(paths, true, "write");
      if (decision === "deny" || (decision === "ask" && !grants.has(nativeGrantKey(rules.selection, true, paths)))) {
        throw new Error(`Sandbox access not granted for write parent ${JSON.stringify(dir)}.`);
      }
    }
    parents.push(dir);
  }
  return parents.reverse();
}

function nativeSubject(tool: string, input: Record<string, unknown>, enforceFilesystem: boolean): string | undefined {
  const { path } = input;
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

function scopedGrant(request: ApprovalRequest): { grant: SessionGrant; description: string } | undefined {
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
  const kind = tool === "sandbox write" ? "write" : tool === "sandbox read" ? "read" : undefined;
  if (!kind) return;
  if (scope.kind === "native") {
    if (!supportsPathRules(scope.tool) || (kind === "write") !== (scope.tool === "write" || scope.tool === "edit") ||
      nativeSubject(scope.tool, { path: scope.subject }, true) !== scope.subject) return;
    const paths = nativeFilesystemPaths(cwd, scope.subject, scope.tool === "read");
    if (paths[0] !== input.target) return;
    return { grant: { kind: "native", key: nativeGrantKey(scope.selection, kind === "write", paths) },
      description: "Approve native tools for this exact path and access type in this session." };
  }
  const { command } = input;
  if (command !== undefined && (typeof command !== "string" || !command.trim())) return;
  const target = shellGrantTarget(cwd, scope.path, kind);
  if (target.path !== input.target) return;
  return { grant: { kind: "shell", key: { ...target, selection: scope.selection, command } },
    description: target.directory ? "Approve this directory and its subtree for sandboxed bash in this session."
      : "Approve this path for sandboxed bash in this session." };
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

export default function permission(pi: ExtensionAPI) {
  const nativeCalls = new Map<string, NativeGuard>();
  const callVersions = new Map<string, string>();
  const previews = deferToolPreviews(pi, (id) => { nativeCalls.delete(id); bashApprovals.delete(id); callVersions.delete(id); });
  function newSession(cwd: string): SessionState {
    return { enforcement: { tool: true, filesystem: true, network: true },
      epoch: randomUUID(), version: randomUUID(), rules: emptySessionRules(cwd), grants: [] };
  }
  let sessionState = newSession(process.cwd());
  let policy: Policy | undefined;
  let sandboxSession = new AbortController();
  let shellOnce: { epoch: string; grant: ShellGrant }[] = [];
  const bashApprovals = new Map<string, { version: string; command: string }>();
  let policyError: string | undefined;
  let approvalTimeoutMs = 0;
  const approvedDiffs = new Set<string>();
  const isChild = process.env.PI_SUBAGENT_CHILD === "1";
  const parent = isChild ? process.env.PI_SUBAGENT_PARENT_SESSION : undefined;
  let aliases: string[] = [];
  let stopRelay: (() => void) | undefined;
  let permissionTail = Promise.resolve();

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
    if (!isChild) return sessionState;
    if (parent) return requestSessionState(parent, route(previous), signal);
  }

  async function requireState(signal?: AbortSignal) {
    const active = AbortSignal.any([sandboxSession.signal, ...(signal ? [signal] : [])]);
    const state = await liveState(active);
    active.throwIfAborted();
    if (!state) throw new Error(unavailableParent);
    return state;
  }

  function addGrant(version: string, grant: SessionGrant) {
    const layer = grant.kind === "native" || grant.kind === "shell" ? "filesystem" : grant.kind;
    if (isChild || sandboxSession.signal.aborted || !sessionState.enforcement[layer] || sessionState.version !== version) return false;
    if (!sessionState.grants.some((entry) => JSON.stringify(entry) === JSON.stringify(grant))) {
      sessionState.grants.push(grant);
    }
    return true;
  }

  async function sandboxApproval(ctx: ExtensionContext, state: SessionState, kind: "read" | "write" | "network", target: string,
    scope: ApprovalScope, signal: AbortSignal, validate: () => Promise<boolean>, context?: { reason: string; command?: string }) {
    if (signal.aborted) return;
    const current = policy;
    const event: PermissionCall = { toolName: `sandbox ${kind}`, input: { target, ...context }, toolCallId: randomUUID() };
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

  function takeCallVersion(id: string, state: SessionState) {
    const version = callVersions.get(id);
    callVersions.delete(id);
    if (version !== undefined && version !== state.version) throw new Error("Permission state changed before tool execution.");
    return version;
  }

  async function takeNativeGuard(id: string, tool: string, input: Record<string, unknown>, signal?: AbortSignal) {
    const grant = nativeCalls.get(id);
    nativeCalls.delete(id);
    const state = await requireState(signal);
    const version = takeCallVersion(id, state);
    if (grant) {
      if (nativeSubject(tool, input, state.enforcement.filesystem) !== grant.subject) throw new Error(`Sandbox path changed for ${tool}.`);
      await grant.check();
      return grant;
    }
    const action = state.enforcement.tool ? policy?.(tool, input, undefined, state.rules) : "pass";
    if (action === "allow" || (!state.enforcement.filesystem && (action === "pass" || (action === "ask" && version)))) return;
    throw new Error(`No current sandbox approval for ${tool}.`);
  }

  pi.registerTool({ ...createReadToolDefinition(process.cwd()), async execute(id, params, signal, onUpdate, ctx) {
    const guard = await takeNativeGuard(id, "read", params, signal);
    const options = guard && { operations: {
      async access(path: string) { await guard.check(path); await access(path, constants.R_OK); },
      async readFile(path: string) { await guard.check(path); return readFile(path); },
      async detectImageMimeType(path: string) { await guard.check(path); return detectSupportedImageMimeTypeFromFile(path); },
      async *createReadStream(path: string, { signal }: { signal?: AbortSignal }) {
        await guard.check(path);
        yield* createReadStream(path, { signal });
      },
    } };
    return createReadToolDefinition(ctx.cwd, options).execute(id, params, signal, onUpdate, ctx);
  } });
  pi.registerTool({ ...createWriteToolDefinition(process.cwd()), async execute(id, params, signal, onUpdate, ctx) {
    const guard = await takeNativeGuard(id, "write", params, signal);
    return (guard ? guardedWrite(ctx.cwd, guard) : createWriteToolDefinition(ctx.cwd)).execute(id, params, signal, onUpdate, ctx);
  } });
  pi.registerTool({ ...createEditToolDefinition(process.cwd()), async execute(id, params, signal, onUpdate, ctx) {
    const guard = await takeNativeGuard(id, "edit", params, signal);
    return (guard ? guardedEdit(ctx.cwd, guard) : createEditToolDefinition(ctx.cwd)).execute(id, params, signal, onUpdate, ctx);
  } });
  pi.registerTool({ ...createGrepToolDefinition(process.cwd()), async execute(id, params, signal, onUpdate, ctx) {
    const guard = await takeNativeGuard(id, "grep", params, signal);
    return createGrepToolDefinition(ctx.cwd, guard && { operations: {
      async isDirectory(path) { await guard.check(path); return (await stat(path)).isDirectory(); },
    } }).execute(id, params, signal, onUpdate, ctx);
  } });
  pi.registerTool({ ...createLsToolDefinition(process.cwd()), async execute(id, params, signal, onUpdate, ctx) {
    const guard = await takeNativeGuard(id, "ls", params, signal);
    return createLsToolDefinition(ctx.cwd, guard && { operations: {
      async exists(path) { await guard.check(path); return access(path).then(() => true, () => false); },
      async stat(path) { await guard.check(); return stat(path); },
      async readdir(path) { await guard.check(path); return readdir(path); },
    } }).execute(id, params, signal, onUpdate, ctx);
  } });
  pi.registerTool({ ...createFindToolDefinition(process.cwd()), async execute(id, params, signal, onUpdate, ctx) {
    await takeNativeGuard(id, "find", params, signal);
    return createFindToolDefinition(ctx.cwd).execute(id, params, signal, onUpdate, ctx);
  } });

  function liveUnauthenticatedSocks(current: Policy, select: (state: SessionState) => ReturnType<Policy["defaultSandbox"]>,
    permits: (state: SessionState) => boolean = () => true, signal = sandboxSession.signal) {
    return async (host: string) => {
      if (policy !== current || signal.aborted) return false;
      const latest = await liveState(signal);
      return Boolean(latest?.enforcement.network && policy === current && !signal.aborted && permits(latest) &&
        select(latest).unauthenticatedSocksFilter()?.(host));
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
    if (!(userShell ?? rules.userShell)) return;
    const signal = sandboxSession.signal;
    const settings = SettingsManager.create(event.cwd, undefined, { projectTrusted: ctx.isProjectTrusted?.() === true });
    const beforeLaunch = async () => {
      if ((await requireState(signal)).version !== state.version || policy !== current) {
        throw new Error("Permission state changed before operator shell launch.");
      }
    };
    return { operations: sandboxedBash({ ...rules, domain: () => "ask" }, [], async (host, active) => {
      const canonical = domainHost(host);
      if (canonical === undefined || active.aborted) return false;
      const latest = await liveState(active);
      if (!latest || policy !== current || active.aborted) return false;
      if (!latest.enforcement.network) return true;
      const decision = select(latest).domain(canonical);
      return decision === "allow" || decision === "pass" || (decision === "ask" &&
        latest.grants.some(({ kind, key }) => kind === "network" && key === canonical));
    }, signal, settings.getShellPath(), process.platform, {
      filesystem, network, beforeLaunch, liveSocksFilter: liveUnauthenticatedSocks(current, select),
    }) };
  });

  const requestTool = "sandbox_request_access";
  pi.registerTool({
    ...createBashToolDefinition(process.cwd()),
    async execute(id, params, signal, onUpdate, ctx) {
      const ticket = bashApprovals.get(id);
      bashApprovals.delete(id);
      const current = policy;
      const state = await requireState(signal);
      takeCallVersion(id, state);
      const { tool, filesystem, network } = state.enforcement;
      if ((tool || filesystem || network) && !current) throw new Error(policyError ?? "Permission policy is unavailable.");
      const action = tool ? current!("bash", params, undefined, state.rules) : "pass";
      const approved = ticket?.version === state.version && ticket.command === params.command;
      if (action === "deny") throw new Error("Permission policy denied bash.");
      if (action === "ask" && !approved && !state.grants.some(({ kind, key }) => kind === "tool" && key.tool === "bash" && key.subject === params.command)) {
        throw new Error("No current approval for bash.");
      }
      const settings = SettingsManager.create(ctx.cwd, undefined, { projectTrusted: ctx.isProjectTrusted?.() === true });
      const shellPath = settings.getShellPath();
      const rules = action !== "allow" && (filesystem || network) ? current!.sandbox("bash", params, state.rules) : undefined;
      const beforeLaunch = async () => {
        if ((await requireState(signal)).version !== state.version) throw new Error("Permission state changed before bash launch.");
      };
      let operations;
      if (rules) {
        const matches = (grant: ShellGrant) => matchesShellGrant(grant, rules.selection, params.command);
        const shared = state.grants.flatMap((grant) => grant.kind === "shell" ? [grant.key] : []);
        const once = shellOnce.filter(({ epoch }) => epoch === state.epoch);
        const filesystemGrants = [...shared.filter(matches), ...once.flatMap(({ grant }) => matches(grant) ? [grant] : [])];
        if (filesystem) shellOnce = once.filter(({ grant }) => !matches(grant));
        // Filesystem mounts are fixed at launch; the network callback can recheck each new host decision.
        operations = sandboxedBash({ ...rules, domain: () => "ask" }, filesystemGrants, (host, active) => queue(async () => {
          if (active.aborted || policy !== current) return false;
          const canonical = domainHost(host);
          if (canonical === undefined) return false;
          const latest = await liveState(active);
          if (!latest || active.aborted) return false;
          const nextAction = latest.enforcement.tool ? current!("bash", params, undefined, latest.rules) : "pass";
          if (nextAction === "deny" || (nextAction === "ask" && action !== "ask")) return false;
          if (!latest.enforcement.network) return true;
          const domain = current!.sandbox("bash", params, latest.rules).domain(canonical);
          if (domain === "deny") return false;
          if (domain !== "ask" || latest.grants.some(({ kind, key }) => kind === "network" && key === canonical)) return true;
          return (await sandboxApproval(ctx, latest, "network", canonical, { kind: "network" }, active, async () => {
            const now = await liveState(active);
            return now?.version === latest.version && policy === current;
          })) !== undefined;
        }).catch(() => false), sandboxSession.signal, shellPath, process.platform, {
          filesystem, network, beforeLaunch,
          liveSocksFilter: liveUnauthenticatedSocks(current!, (latest) => current!.sandbox("bash", params, latest.rules), (latest) => {
            const next = latest.enforcement.tool ? current!("bash", params, undefined, latest.rules) : "pass";
            return next !== "deny" && (next !== "ask" || action === "ask");
          }),
        });
      } else {
        const local = createLocalBashOperations({ shellPath });
        operations = { async exec(...args: Parameters<typeof local.exec>) {
          await beforeLaunch();
          return local.exec(...args);
        } };
      }
      return createBashToolDefinition(ctx.cwd, { operations, shellPath, commandPrefix: settings.getShellCommandPrefix(),
        exposeSessionEnvironment: action === "allow" || (!tool && !filesystem && !network) }).execute(id, params, signal, onUpdate, ctx);
    },
  });

  pi.registerTool({
    name: requestTool,
    label: "Request sandbox filesystem access",
    description: "Request a supervised read or write grant for a literal path needed by sandboxed bash. A directory grant includes its subtree; a once grant applies to the next matching sandboxed bash attempt. Denied access and writes to read-only paths cannot be approved.",
    parameters: Type.Object({
      kind: Type.Union([Type.Literal("read"), Type.Literal("write")]),
      path: Type.String({ minLength: 1 }),
      reason: Type.String({ minLength: 1 }),
      command: Type.Optional(Type.String({ minLength: 1, description: "Exact bash command when its tool rule selects a named sandbox." })),
    }),
    async execute(id, { kind, path, reason, command }, signal, _onUpdate, ctx) {
      const active = AbortSignal.any([sandboxSession.signal, ...(signal ? [signal] : [])]);
      return queue(async () => {
        active.throwIfAborted();
        const state = await requireState(active);
        takeCallVersion(id, state);
        const current = policy;
        if (!state.enforcement.filesystem || !current) throw new Error(policyError ?? "Sandbox filesystem permission checks are not active.");
        if (!reason.trim() || !path.trim()) throw new Error("Sandbox path and reason must not be empty.");
        if (command !== undefined && !command.trim()) throw new Error("Sandbox command must not be empty.");
        const action = command === undefined || !state.enforcement.tool ? undefined : current("bash", { command }, undefined, state.rules);
        if (action === "deny" || action === "allow") throw new Error(`The supplied bash command has tool-level ${action}, not a sandbox decision.`);
        const rules = command === undefined ? current.defaultSandbox(state.rules) : current.sandbox("bash", { command }, state.rules);
        const grant: ShellGrant = { ...shellGrantTarget(ctx.cwd, path, kind), command, selection: rules.selection };
        const target = grant.path;
        const decision = rules.path(filesystemPaths(ctx.cwd, path), true, kind);
        if (decision === "deny") throw new Error(`Sandbox denied access to ${JSON.stringify(target)}.`);
        const shared = state.grants.flatMap((grant) => grant.kind === "shell" ? [grant.key] : []);
        const once = shellOnce.flatMap(({ epoch, grant }) => epoch === state.epoch ? [grant] : []);
        const existing = [...shared, ...once].filter((existing) =>
          matchesShellGrant(existing, grant.selection, command));
        const needsGrant = decision === "ask" && !existing.some((grant) => grant.path === target && (grant.kind === "write" || grant.kind === kind));
        buildSandboxFilesystem(rules, ctx.cwd, needsGrant ? [...existing, grant] : existing);
        checkSandboxBackend();
        if (needsGrant) {
          const choice = await sandboxApproval(ctx, state, kind, target, { kind: "shell", path, selection: grant.selection }, active, async () => {
            const now = await liveState(active);
            const paths = filesystemPaths(ctx.cwd, path);
            const checked = shellGrantTarget(ctx.cwd, path, kind);
            return now?.version === state.version && policy === current && checked.path === target &&
              checked.directory === grant.directory && rules.path(paths, true, kind) !== "deny";
          }, { reason, ...(command === undefined ? {} : { command }) });
          if (!choice || (await requireState(active)).version !== state.version) {
            throw new Error(`Sandbox access not granted for ${JSON.stringify(target)}.`);
          }
          if (choice === "Allow") shellOnce.push({ epoch: state.epoch, grant });
          const scope = choice === sessionChoice ? "for this session" : "for the next matching sandboxed bash attempt";
          return { content: [{ type: "text", text: `Sandbox ${kind} access approved ${scope}: ${JSON.stringify(target)}.` }], details: {} };
        }
        return { content: [{ type: "text", text: `Sandbox ${kind} access already allowed: ${JSON.stringify(target)}.` }], details: {} };
      });
    },
  });

  pi.registerCommand("permission-groups", {
    description: "Manage tool and sandbox permissions for this session",
    getArgumentCompletions: permissionCommandCompletions,
    handler: async (args, ctx) => {
      if (isChild) {
        ctx.ui.notify("Manage permissions from the parent session.", "warning");
        return;
      }
      try {
        const words = sessionCommandWords(args);
        const enforcement = updateEnforcement(sessionState.enforcement, words);
        if (enforcement) {
          sessionState = { ...sessionState, enforcement, version: randomUUID() };
          const scope = words.slice(0, -1).join(" ") || "tool and sandbox";
          if (words.at(-1) === "enforce") ctx.ui.notify(`Enforcing ${scope} permissions for this session.`, "info");
          else ctx.ui.notify(`YOLO mode: ${scope} enforcement is off for this session.`, "warning");
        } else {
          const rules = updateSessionRules(sessionState.rules, words);
          sessionState = { ...sessionState, rules, version: randomUUID() };
          ctx.ui.notify("Permission rule updated for this session.", "info");
        }
      } catch (error) {
        ctx.ui.notify(`Usage: /permission-groups [tool|sandbox [filesystem|network|userShell]] yolo|enforce, or ${error instanceof Error ? error.message : String(error)}`, "warning");
      }
    },
  });

  // Pi rebinds extensions for new/resumed/forked sessions and on reload.
  pi.on("session_start", (_event, ctx) => {
    stopRelay?.();
    stopRelay = undefined;
    sessionState = newSession(ctx.cwd);
    previews.reset(ctx);
    approvedDiffs.clear();
    sandboxSession.abort();
    sandboxSession = new AbortController();
    nativeCalls.clear();
    bashApprovals.clear();
    callVersions.clear();
    shellOnce = [];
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
          const scope = request.scope?.kind ?? "tool";
          const layer = scope === "native" || scope === "shell" ? "filesystem" : scope;
          if (!enforcement[layer] || (request.scope && version !== request.version)) return;
          const candidate = scopedGrant(request);
          if (request.scope && !candidate) return;
          const isPi2 = ctx.mode === "rpc" && Boolean(process.env.PI_NVIM_SCOPE_FILE);
          if (isPi2 && (request.tool === "write" || request.tool === "edit")) {
            const reply = await reviewForwardedDiff(ctx, request, signal, timeout);
            if (version === sessionState.version) return reply;
            return;
          }
          const event: PermissionCall = { toolName: request.tool, toolCallId: `forwarded-${randomUUID()}`,
            input: request.reviewTarget === undefined ? request.input : { ...request.input, path: request.reviewTarget },
            previewInput: request.reviewTarget === undefined ? undefined : request.input };
          const description = candidate?.description ?? request.sessionDescription;
          const choice = await selectPermission(ctx, event, isPi2, description, undefined, { cwd: request.cwd, signal, timeout });
          if (signal.aborted || version !== sessionState.version) return;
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
      }, (previous, signal) => liveState(signal, previous));
    }
  });

  pi.on("session_shutdown", () => {
    sandboxSession.abort();
    stopRelay?.();
    stopRelay = undefined;
    nativeCalls.clear();
    bashApprovals.clear();
    callVersions.clear();
  });

  async function decide(event: ToolCallEvent, ctx: ExtensionContext) {
    const { toolName, toolCallId, input } = event;
    const isFileTool = toolName === "edit" || toolName === "write";
    const active = AbortSignal.any([sandboxSession.signal, ...(ctx.signal ? [ctx.signal] : [])]);
    // Fetch after queueing so subsequent decisions cannot use a stale parent approval.
    const state = await liveState(active);
    if (!state || active.aborted) return rejected(unavailableParent, isFileTool);
    const { tool, filesystem, network } = state.enforcement;
    const isGuarded = toolName === requestTool || ["bash", "read", "write", "edit", "ls", "grep", "find"].includes(toolName);
    if (!tool && !filesystem && !network) {
      if (isGuarded && typeof toolCallId === "string") callVersions.set(toolCallId, state.version);
      previews.allowLiveEdit(event);
      return;
    }
    if (!isRecord(input)) return rejected(`Invalid ${toolName} input.`, isFileTool);

    const isPi2Rpc = ctx.mode === "rpc" && Boolean(process.env.PI_NVIM_SCOPE_FILE);
    const path = isFileTool ? reviewPath(toolName, input) : undefined;
    if (isFileTool && path === undefined) return rejected(`Invalid ${toolName} input.`, true);

    const loaded = policy;
    if (!loaded && (tool || (filesystem && supportsPathRules(toolName)) || (toolName === "bash" && (filesystem || network)))) {
      return rejected(policyError ?? "Permission policy is unavailable.", isFileTool);
    }
    let guard: NativeGuard | undefined;
    const { version } = state;
    async function checkVersion() {
      if ((await requireState(active)).version !== version) throw new Error(`Permission state changed for ${toolName}.`);
    }
    function permit(toolApproval = false): undefined {
      if (isGuarded && typeof toolCallId === "string") {
        callVersions.set(toolCallId, version);
        if (guard) nativeCalls.set(toolCallId, guard);
      }
      if (toolApproval && toolName === "bash" && typeof toolCallId === "string" && typeof input.command === "string") {
        bashApprovals.set(toolCallId, { version, command: input.command });
      }
      return undefined;
    }
    try {
      const action = tool ? loaded!(toolName, input, (message) => {
        if (ctx.hasUI) ctx.ui.notify(message, "warning");
        else process.stderr.write(`${message}\n`);
      }, state.rules) : "pass";
      if (action === "deny") return rejected(`Permission policy denied ${toolName}.`, isFileTool);
      if (action === "allow") {
        previews.allowLiveEdit(event);
        return permit();
      }
      const pathTool = supportsPathRules(toolName);
      const subject = pathTool ? nativeSubject(toolName, input, filesystem) : undefined;
      if (pathTool && (subject === undefined || subject.includes("\0"))) return rejected(`Invalid or unsupported ${toolName} path.`, isFileTool);
      // A tool approval still binds to its original path when filesystem rules are off.
      if (subject !== undefined && (filesystem || action === "ask")) {
        const cwd = ctx.cwd;
        const read = toolName === "read";
        const paths = nativeFilesystemPaths(cwd, subject, read);
        const rules = filesystem ? loaded!.sandbox(toolName, input, state.rules) : undefined;
        const access = isFileTool ? "write" : "read";
        const sandbox = rules?.path(paths, true, access);
        if (sandbox === "deny") return rejected(`Sandbox policy denied ${toolName} access.`, isFileTool);
        const key = rules && nativeGrantKey(rules.selection, isFileTool, paths);
        const grants = new Set(state.grants.flatMap((grant) => grant.kind === "native" ? [grant.key] : []));
        let onceApproved = false;
        const target = nativePathVariants(cwd, subject, false)[0];
        const createsParents = toolName === "write";
        if (createsParents) {
          try { missingWriteParents(target, rules, grants); }
          catch (error) { return rejected((error as Error).message, isFileTool); }
        }
        guard = {
          subject,
          target,
          async check(actualPath, createParents = createsParents) {
            const latest = await requireState(active);
            if (latest.version !== state.version) throw new Error(`Permission state changed for ${toolName}.`);
            if (policy !== loaded || nativeSubject(toolName, input, filesystem) !== subject ||
                (tool && loaded!(toolName, input, undefined, latest.rules) !== action)) {
              throw new Error(`Sandbox policy changed for ${toolName}.`);
            }
            const current = nativeFilesystemPaths(cwd, subject, read);
            if (JSON.stringify(current) !== JSON.stringify(paths) ||
                (actualPath !== undefined && !nativePathVariants(cwd, subject, read).includes(actualPath))) {
              throw new Error(`Sandbox path changed during approval for ${toolName}.`);
            }
            const rulesNow = rules && loaded!.sandbox(toolName, input, latest.rules);
            const decision = rulesNow?.path(current, true, access);
            const currentGrants = new Set(latest.grants.flatMap((grant) => grant.kind === "native" ? [grant.key] : []));
            const hasGrant = (key !== undefined && currentGrants.has(key)) || onceApproved;
            if (rulesNow?.selection !== rules?.selection || decision === "deny" || (decision === "ask" && !hasGrant)) {
              throw new Error(`Sandbox access not granted for ${toolName}.`);
            }
            return createParents ? missingWriteParents(target, rulesNow, currentGrants) : [];
          },
        };
        if (sandbox === "ask" && rules && key !== undefined && !grants.has(key)) {
          if (!ctx.hasUI && !parent) return rejected(`An interactive UI is required to approve sandbox access for ${toolName}.`, isFileTool);
          const nativeGuard = guard;
          try {
            const choice = await sandboxApproval(ctx, state, access, paths[0], { kind: "native", tool: toolName, subject, selection: rules.selection }, active, async () => {
              onceApproved = true;
              try {
                await nativeGuard.check();
                return (await liveState(active))?.version === state.version;
              } finally { onceApproved = false; }
            });
            if (!choice) return rejected(`Sandbox access not granted for ${toolName}.`, isFileTool);
            onceApproved = choice === "Allow";
          } catch (error) {
            if (error instanceof Error && error.message.startsWith("Sandbox ")) return rejected(error.message, isFileTool);
            throw error;
          }
        }
      }
      if (action === "pass") {
        await guard?.check();
        if (isFileTool && !tool) previews.allowLiveEdit(event);
        return permit();
      }
    } catch {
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
        const title = JSON.stringify({ prompt: `${toolName}: ${path}`, toolName, toolInput: { ...input, path: preview.path } });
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
        await guard.check();
        const current = snapshotFile(guard.target);
        if (preview.before === undefined ? current !== undefined : !current?.equals(preview.before)) return noApproval;
        const toolContext = { ...ctx, tools: [], executeTool: async () => { throw new Error("Review cannot call tools"); } };
        const request: Record<string, unknown> = input;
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
      const { key, description: sessionDescription } = toolGrant(toolName, input, ctx.cwd);
      if (key && state.grants.some((grant) => grant.kind === "tool" && grant.key.tool === key.tool &&
          grant.key.subject === key.subject && grant.key.cwd === key.cwd)) {
        await guard?.check();
        await checkVersion();
        return permit(true);
      }
      const preview = guard && (toolName === "edit" || (toolName === "write" && isChild)) ? await disposablePreview(guard) : undefined;
      const previewInput = preview ? { ...input, path: preview.path } : input;
      let choice: string | Exclude<ScopedApprovalReply, string>;
      try {
        const scope = key && { kind: "tool" as const, path: preview ? path : undefined };
        choice = isChild
          ? await requestScopedApproval(parent!, { cwd: ctx.cwd, tool: toolName, input: previewInput, sessionDescription,
              reviewTarget: preview && guard?.target, route: route(), ...(scope ? { scope, version: state.version } : {}) }, approvalTimeoutMs, active)
          : await selectPermission(ctx, { ...event, previewInput: preview ? previewInput : undefined }, isPi2Rpc, sessionDescription, previews.source(event),
              { cwd: ctx.cwd, signal: active });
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
          if (typeof choice === "object" && !await choice.commit()) return rejected(`Permission state changed for ${toolName}.`, isFileTool);
          if (choice === sessionChoice && !isChild && key && !addGrant(state.version, { kind: "tool", key })) {
            return rejected(`Permission state changed for ${toolName}.`, isFileTool);
          }
          await checkVersion();
          return permit(true);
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
    return queue(() => previews.decide(event, ctx, () => decide(event, ctx)));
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

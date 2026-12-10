import { randomUUID } from "node:crypto";
import { constants } from "node:fs";
import { access, mkdtemp, open, readFile, rm, writeFile } from "node:fs/promises";
import { homedir, tmpdir } from "node:os";
import { basename, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { stripVTControlCharacters } from "node:util";
import { isKeyRepeat, matchesKey, Text, visibleWidth } from "@earendil-works/pi-tui";
import { createEditToolDefinition, createWriteToolDefinition, formatReadLineRange, ToolExecutionComponent, type ExtensionAPI, type ExtensionContext, type MessageUpdateEvent, type ToolCallEvent, type ToolCallEventResult, type ToolRenderers } from "@earendil-works/pi-coding-agent";
import { isRecord, loadPolicy, pathSubject, supportsPathRules, type Policy } from "./policy.ts";

import { requestApproval, serveApprovals, type ApprovalRequest } from "./approval-relay.ts";

type GrantSubject = string | null;
type SessionGrant = { tool: string; subject: GrantSubject };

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
type PermissionCall = Pick<ToolCallEvent, "toolName" | "toolCallId" | "input">;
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
      question += ` ${singleLine(readPath)}${formatReadLineRange(input.offset, input.limit)}`;
    }
    const heading = new Text(`${question}${scope}`, 1, 0);
    let previewText: string;
    if (command !== undefined) previewText = command;
    else if (isFileCall || readPath !== undefined) previewText = "";
    else previewText = formatFields(input, bold, false);
    const body = new Text(previewText, 1, 0);
    function createFilePreview(renderer?: ToolRenderers) {
      const resolved = renderer ?? (toolName === "write"
        ? createWriteToolDefinition(cwd) : createEditToolDefinition(cwd));
      const component = new ToolExecutionComponent(toolName, event.toolCallId, input,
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
  if (typeof path !== "string" || !path.trim() || path.includes("\0")) return;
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
function deferToolPreviews(pi: ExtensionAPI) {
  type Gate = { toolName: string; status: "pending" | "allowed" | "blocked"; invalidate?: () => void };
  type FileRow = { renderer?: ToolRenderers; outputPad?: number; invalidate?: () => void; hidden?: boolean };
  const fileRows = new Map<string, FileRow>();
  const resolvedFileRenderers = new Map<string, ToolRenderers>();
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
      gates.clear();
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

async function diagnoseRejectedEdit(ctx: ExtensionContext, toolCallId: string, path: string,
  edits: { oldText: string; newText: string }[]): Promise<string | undefined> {
  const signal = ctx.signal;
  // pi2.nvim uses the same bare Reject for a failed preview and a user rejection.
  // Ask Pi's edit implementation for its original diagnostic, never letting it write.
  const writePrevented = new Error("Diagnostic edit reached the write step");
  const edit = createEditToolDefinition(ctx.cwd, { operations: {
    access: (file) => access(file, constants.R_OK | constants.W_OK),
    readFile,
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

async function snapshotFile(path: string): Promise<Buffer | undefined> {
  const file = await open(path, constants.O_RDONLY | constants.O_NONBLOCK).catch((error: NodeJS.ErrnoException) => {
    if (error.code !== "ENOENT") throw error;
  });
  if (!file) return;
  try {
    const stat = await file.stat();
    if (!stat.isFile() || stat.size > snapshotLimit) throw new Error("Not a reviewable file");
    const bytes = Buffer.alloc(stat.size + 1);
    let offset = 0;
    while (offset < bytes.length) {
      const { bytesRead } = await file.read(bytes, offset, bytes.length - offset, offset);
      if (!bytesRead) break;
      offset += bytesRead;
    }
    const result = bytes.subarray(0, offset);
    if (offset !== stat.size || result.includes(0) || !Buffer.from(result.toString("utf8")).equals(result)) {
      throw new Error("Not stable UTF-8 text");
    }
    return result;
  } finally {
    await file.close();
  }
}

// Neovim applies accepted native reviews itself. Give it only a disposable
// snapshot: an editor response after child cancellation cannot change the target.
async function reviewForwardedDiff(ctx: ExtensionContext, request: ApprovalRequest, signal: AbortSignal, timeout?: number) {
  const tool = request.tool as DiffTool;
  const path = reviewPath(tool, request.input);
  if (!path) return;
  // Match Pi's built-in edit/write path normalization on Unix.
  const normalized = path.replace(/[\u00a0\u2000-\u200a\u202f\u205f\u3000]/g, " ").replace(/^@/, "");
  const target = resolve(request.cwd, normalized === "~" ? homedir()
    : normalized.startsWith("~/") ? join(homedir(), normalized.slice(2))
    : normalized.startsWith("file://") ? fileURLToPath(normalized) : normalized);
  const before = await snapshotFile(target);
  if (signal.aborted || (before === undefined && tool === "edit")) return;
  const dir = await mkdtemp(join(tmpdir(), "pi-subagent-review-"));
  // pi2.nvim labels the review using the path rather than the prompt.
  const name = basename(target).replace(/[^A-Za-z0-9._-]/g, "_").slice(0, 100);
  const snapshot = join(dir, `review-${name}`);
  try {
    if (before !== undefined) await writeFile(snapshot, before, { mode: 0o600 });
    if (signal.aborted) return;
    ctx.ui.notify(`Reviewing subagent ${tool}: ${singleLine(target)} (disposable preview; accept as proposed only)`, "info");
    const title = JSON.stringify({ prompt: `Subagent ${tool}: ${target}`, toolName: tool,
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
    const current = await snapshotFile(target);
    if (signal.aborted || (before === undefined ? current !== undefined : !current?.equals(before))) return;
    return "Allow" as const;
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

export default function permission(pi: ExtensionAPI) {
  const previews = deferToolPreviews(pi);
  let permissionsEnabled = true;
  let sessionGrants: SessionGrant[] = [];
  let policy: Policy = () => "ask";
  let policyError: string | undefined;
  let approvalTimeoutMs = 0;
  const approvedDiffs = new Set<string>();
  const parent = process.env.PI_SUBAGENT_CHILD === "1" ? process.env.PI_SUBAGENT_PARENT_SESSION : undefined;
  let stopRelay: (() => void) | undefined;
  let permissionTail = Promise.resolve();

  pi.registerCommand("permission-groups", {
    description: "Enable or disable tool-call permission checks for this session",
    getArgumentCompletions: (prefix) => {
      const matches = ["enable", "disable"].filter((action) => action.startsWith(prefix));
      return matches.length ? matches.map((action) => ({ value: action, label: action })) : null;
    },
    handler: async (args, ctx) => {
      const action = args.trim();
      if (action === "enable") {
        permissionsEnabled = true;
        ctx.ui.notify("Permission checks enabled for this session.", "info");
      } else if (action === "disable") {
        permissionsEnabled = false;
        ctx.ui.notify("YOLO mode: this extension will not block tool calls or ask for approval.", "warning");
      } else {
        ctx.ui.notify("Usage: /permission-groups enable|disable", "warning");
      }
    },
  });

  // Pi rebinds extensions for new/resumed/forked sessions and on reload.
  pi.on("session_start", (_event, ctx) => {
    stopRelay?.();
    stopRelay = undefined;
    permissionsEnabled = true;
    previews.reset(ctx);
    sessionGrants = [];
    approvedDiffs.clear();
    policy = () => "ask";
    policyError = undefined;
    approvalTimeoutMs = 0;
    try {
      const loaded = loadPolicy(ctx.cwd, ctx.isProjectTrusted?.() === true);
      policy = loaded;
      approvalTimeoutMs = loaded.approvalTimeoutMs;
    } catch (error) {
      policyError = `Unable to load permission policy: ${error instanceof Error ? error.message : String(error)}`;
      if (ctx.hasUI) ctx.ui.notify(policyError, "error");
      return;
    }
    if (ctx.hasUI && ctx.sessionManager) {
      const aliases = [ctx.sessionManager.getSessionId(), ctx.sessionManager.getSessionFile()]
        .filter((id): id is string => Boolean(id));
      const timeout = approvalTimeoutMs || undefined;
      stopRelay = serveApprovals(aliases, approvalTimeoutMs, (request, signal) => {
        const decision = permissionTail.then(async () => {
          if (signal.aborted) return;
          const isPi2 = ctx.mode === "rpc" && Boolean(process.env.PI_NVIM_SCOPE_FILE);
          if (isPi2 && (request.tool === "write" || request.tool === "edit")) {
            return reviewForwardedDiff(ctx, request, signal, timeout);
          }
          const event: PermissionCall = { toolName: request.tool, input: request.input, toolCallId: `forwarded-${randomUUID()}` };
          const choice = await selectPermission(ctx, event, isPi2, request.sessionDescription, undefined, { cwd: request.cwd, signal, timeout });
          if (signal.aborted) return;
          if (choice === "Allow" || choice === sessionChoice || typeof choice === "object") return choice;
          if (choice === denyWithReason) {
            const reason = (await ctx.ui.input(`Reason for denying ${singleLine(request.tool)}`, undefined, { signal, timeout }))?.trim();
            if (reason && !signal.aborted) return { denialReason: reason };
          }
        });
        permissionTail = decision.then(() => {}, () => {});
        return decision;
      });
    }
  });

  pi.on("session_shutdown", () => stopRelay?.());

  async function decide(event: ToolCallEvent, ctx: ExtensionContext) {
    // Check after queueing so the current mode applies and the preview gate still resolves.
    if (!permissionsEnabled) return;
    const { toolName, toolCallId, input } = event;
    const isFileTool = toolName === "edit" || toolName === "write";
    if (!isRecord(input)) return rejected(`Invalid ${toolName} input.`, isFileTool);

    const isPi2Rpc = ctx.mode === "rpc" && Boolean(process.env.PI_NVIM_SCOPE_FILE);
    const path = isFileTool ? reviewPath(toolName, input) : undefined;
    if (isFileTool && !path) return rejected(`Invalid ${toolName} input.`, true);

    if (policyError) return rejected(policyError, isFileTool);
    try {
      const action = policy(toolName, input, (message) => {
        if (ctx.hasUI) ctx.ui.notify(message, "warning");
        else process.stderr.write(`${message}\n`);
      });
      if (action === "deny") return rejected(`Permission policy denied ${toolName}.`, isFileTool);
      if (action === "allow") return;
    } catch {
      return rejected(`Permission policy failed for ${toolName}.`, isFileTool);
    }
    if (!ctx.hasUI && !parent) {
      return rejected(`An interactive UI is required to approve ${toolName}.`, isFileTool);
    }

    if (ctx.hasUI && isPi2Rpc && path !== undefined) {
      const noApproval = rejected(`No diff review approval for ${path}.`, true);
      try {
        // pi2.nvim recognizes this select title and writes approved changes itself.
        const title = JSON.stringify({ prompt: `${toolName}: ${path}`, toolName, toolInput: input });
        const choice = await ctx.ui.select(title, ["Accept", "Reject"]);
        if (choice === "Reject" && toolName === "edit" && Array.isArray(input.edits)) {
          // reviewPath already validated each replacement.
          const reason = await diagnoseRejectedEdit(ctx, toolCallId, path, input.edits);
          if (reason) return { block: true, reason };
        }
        // A generic select response is not evidence that Pi2 applied a change.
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
        // Nested calls do not get their own transcript tool-result messages.
        if (!event.parentToolCallId) approvedDiffs.add(toolCallId);
        return { block: true, reason };
      } catch {
        return noApproval;
      }
    }

    try {
      // Capture this session's list so a late response cannot grant in a new session.
      const grants = sessionGrants;
      let key: GrantSubject | undefined;
      let sessionDescription: string;
      if (supportsPathRules(toolName)) {
        const path = pathSubject(toolName, input);
        if (path === undefined || !path.trim() || path.includes("\0")) {
          sessionDescription = missingPathDescription;
        } else {
          key = path;
          sessionDescription = "Approve this tool for the same path, regardless of other arguments.";
        }
      } else if (toolName === "bash" || toolName === "powershell" || toolName === "codemode") {
        const isCode = toolName === "codemode";
        const value = isCode ? input.code : input.command;
        if (typeof value !== "string" || !value.trim()) {
          sessionDescription = missingExecutionDescription;
        } else {
          key = value;
          sessionDescription = `Approve this tool for the exact same ${isCode ? "source code" : "command line"}.`;
        }
      } else {
        key = null;
        sessionDescription = toolSessionDescription;
      }
      if (key !== undefined && grants.some((grant) => grant.tool === toolName && grant.subject === key)) return;
      const choice = ctx.hasUI
        ? await selectPermission(ctx, event, isPi2Rpc, sessionDescription, previews.source(event))
        : await requestApproval(parent!, { cwd: ctx.cwd, tool: toolName, input, sessionDescription }, approvalTimeoutMs, ctx.signal);
      if (!ctx.hasUI && ctx.signal?.aborted) return rejected(`Permission request cancelled for ${toolName}.`, isFileTool);
      if (choice === "Allow") return;
      if (choice === sessionChoice) {
        if (key !== undefined) grants.push({ tool: toolName, subject: key });
        return;
      }
      if (typeof choice === "object") return rejected(choice.denialReason);
      if (choice === denyWithReason) {
        const answer = await ctx.ui.input(`Reason for denying ${toolName}`);
        const reason = typeof answer === "string" ? answer.trim() : "";
        if (reason) return rejected(reason);
      }
    } catch {
      return rejected(`Permission dialog failed for ${toolName}.`);
    }
    return rejected(`Permission not granted for ${toolName}.`);
  }

  pi.on("tool_call", (event, ctx) => {
    // Hold the turn through diff review or the optional follow-up input, not just select.
    const decision = permissionTail.then(() => previews.decide(event, ctx, () => decide(event, ctx)));
    permissionTail = decision.then(() => {}, () => {});
    return decision;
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

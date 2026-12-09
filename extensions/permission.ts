import { constants } from "node:fs";
import { access, readFile } from "node:fs/promises";
import { isDeepStrictEqual, stripVTControlCharacters } from "node:util";
import { isKeyRepeat, matchesKey, Text, visibleWidth } from "@earendil-works/pi-tui";
import { createEditToolDefinition, createWriteToolDefinition, formatReadLineRange, ToolExecutionComponent, type ExtensionAPI, type ExtensionContext, type MessageUpdateEvent, type ToolCallEvent, type ToolCallEventResult, type ToolRenderers } from "@earendil-works/pi-coding-agent";
import { isRecord, loadPolicy, pathSubject, supportsPathRules, type Policy } from "./policy.ts";

type GrantSubject = string | Record<string, unknown>;
type SessionGrant = { tool: string; subject: GrantSubject };

const sessionChoice = "Allow in this session";
const missingPathDescription = "No valid path is available; approve this call once.";
const ignoredSessionKeys = new Set(["timeout", "timeoutMs", "timeout_ms", "timeoutMinutes", "waitMs", "limit", "maxLines"]);
const filteredSessionDescription = `Approve this call for this session, ignoring ${[...ignoredSessionKeys].join(", ")}.`;
const permissionOptions = [
  { label: "Allow", description: "Approve this call once." },
  { label: "Deny", description: "Block this call." },
  { label: sessionChoice, description: filteredSessionDescription },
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

function selectTuiPermission(ctx: ExtensionContext, event: ToolCallEvent, sessionDescription: string,
  source?: FilePreviewSource) {
  const { toolName, input } = event;
  const title = `Allow ${singleLine(toolName)}?`;
  const isFileCall = toolName === "edit" || toolName === "write";
  const command = (toolName === "bash" || toolName === "powershell") && typeof input.command === "string"
    ? displayText(input.command) : undefined;
  const scope = sessionDescription === missingPathDescription ? `\n${missingPathDescription}` : "";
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
        ? createWriteToolDefinition(ctx.cwd) : createEditToolDefinition(ctx.cwd));
      const component = new ToolExecutionComponent(toolName, event.toolCallId, input,
        { outputPad: source?.outputPad }, resolved, tui, ctx.cwd);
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
    refresh();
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
      dispose: () => restoreTranscript?.(),
      handleInput(data) {
        if (kb.matches(data, "app.tools.expand")) {
          const expanded = !ctx.ui.getToolsExpanded();
          ctx.ui.setToolsExpanded(expanded);
          native?.setExpanded(expanded);
        } else if (kb.matches(data, "tui.select.cancel")) {
          done(undefined);
        } else if (kb.matches(data, "tui.select.confirm") || data === "\n") {
          if (!isKeyRepeat(data)) done(tuiChoices[selected]?.label);
        } else if (kb.matches(data, "tui.select.up") || matchesKey(data, "k")) {
          selected = Math.max(0, selected - 1);
          refresh();
        } else if (kb.matches(data, "tui.select.down") || matchesKey(data, "j")) {
          selected = Math.min(tuiChoices.length - 1, selected + 1);
          refresh();
        } else {
          const choice = tuiChoices.find(({ key }) => matchesKey(data, key));
          if (choice && !isKeyRepeat(data)) done(choice.label);
        }
      },
    };
  }, { blocked: { kind: "permission", message: title } });
}

async function selectPermission(ctx: ExtensionContext, event: ToolCallEvent,
  isPi2Rpc: boolean, sessionDescription: string, source?: FilePreviewSource): Promise<string | { denialReason: string } | undefined> {
  const { toolName, input } = event;
  if (ctx.mode === "tui") return selectTuiPermission(ctx, event, sessionDescription, source);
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
    })]);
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

  const scope = supportsPathRules(toolName) ? `\n\n${sessionChoice}: ${sessionDescription}` : "";
  const prompt = `Allow ${toolName}?\n\n${JSON.stringify(input, null, 2)}${scope}`;
  return ctx.ui.select(prompt, [...permissionOptions.map(({ label }) => label), denyWithReason]);
}

type DiffTool = "edit" | "write";

function snapshotInput(input: Record<string, unknown>): Record<string, unknown> | undefined {
  try {
    const snapshot = structuredClone(input);
    if (isDeepStrictEqual(snapshot, input)) return snapshot;
  } catch {
    // An argument that cannot be copied losslessly is not eligible for a grant.
  }
}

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

export default function permission(pi: ExtensionAPI) {
  const previews = deferToolPreviews(pi);
  let permissionsEnabled = true;
  let sessionGrants: SessionGrant[] = [];
  let policy: Policy = () => "ask";
  let policyError: string | undefined;
  const approvedDiffs = new Set<string>();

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
    permissionsEnabled = true;
    previews.reset(ctx);
    sessionGrants = [];
    approvedDiffs.clear();
    policy = () => "ask";
    policyError = undefined;
    try {
      policy = loadPolicy(ctx.cwd, ctx.isProjectTrusted?.() === true);
    } catch (error) {
      policyError = `Unable to load permission policy: ${error instanceof Error ? error.message : String(error)}`;
      if (ctx.hasUI) ctx.ui.notify(policyError, "error");
    }
  });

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
    if (!ctx.hasUI) {
      return rejected(`An interactive UI is required to approve ${toolName}.`, isFileTool);
    }

    if (isPi2Rpc && path !== undefined) {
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
        } else if (toolName === "grep" || toolName === "find" || toolName === "ffgrep" || toolName === "fffind") {
          key = { path, pattern: input.pattern };
          sessionDescription = "Approve this tool for the same path and pattern, regardless of other arguments.";
        } else {
          key = path;
          sessionDescription = "Approve this tool for the same path, regardless of other arguments.";
        }
      } else {
        key = Object.fromEntries(Object.entries(input).filter(([name]) => !ignoredSessionKeys.has(name)));
        sessionDescription = filteredSessionDescription;
      }
      if (key !== undefined && grants.some((grant) => grant.tool === toolName && isDeepStrictEqual(grant.subject, key))) return;
      const snapshot = isRecord(key) ? snapshotInput(key) : key;
      const choice = await selectPermission(ctx, event, isPi2Rpc, sessionDescription, previews.source(event));
      if (choice === "Allow") return;
      if (choice === sessionChoice) {
        if (snapshot !== undefined) grants.push({ tool: toolName, subject: snapshot });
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

  let permissionTail = Promise.resolve();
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

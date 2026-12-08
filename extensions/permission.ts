import { isDeepStrictEqual } from "node:util";
import type { ExtensionAPI, ExtensionContext, ToolCallEvent } from "@earendil-works/pi-coding-agent";
import { isRecord, loadPolicy, pathSubject, supportsPathRules, type Policy } from "./policy.ts";

type GrantSubject = string | Record<string, unknown>;
type SessionGrant = { tool: string; subject: GrantSubject };

const sessionChoice = "Allow in this session";
const permissionOptions = [
  { label: "Allow", description: "Approve this call once." },
  { label: "Deny", description: "Block this call." },
  { label: sessionChoice, description: "Approve this exact call for this session." },
];
const denyWithReason = "Deny with Reason";

async function selectPermission(ctx: ExtensionContext, toolName: string, input: Record<string, unknown>,
  isPi2Rpc: boolean, sessionDescription: string): Promise<string | { denialReason: string } | undefined> {
  if (isPi2Rpc) {
    const options = permissionOptions.map((option) => option.label === sessionChoice
      ? { ...option, description: sessionDescription }
      : option);
    const id = "permission";
    const raw = await ctx.ui.select("__pi_ask__", [JSON.stringify({
      v: 1,
      questions: [{
        id,
        header: "Permission",
        // The float renders the question as one wrapped Neovim buffer line.
        question: `Allow ${toolName}? ${JSON.stringify(input)}`,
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
      index < 1 || index > permissionOptions.length) return;
    const label = permissionOptions[index - 1]?.label;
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

function rejected(reason: string, terminate = false) {
  const result = { block: true, reason: `[rejected] ${reason}` };
  return terminate ? { ...result, terminate: true } : result;
}

export default function permission(pi: ExtensionAPI) {
  let sessionGrants: SessionGrant[] = [];
  let policy: Policy = () => "ask";
  let policyError: string | undefined;
  const approvedDiffs = new Set<string>();

  // Pi rebinds extensions for new/resumed/forked sessions and on reload.
  pi.on("session_start", (_event, ctx) => {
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
      const pathScoped = supportsPathRules(toolName);
      const subject = pathScoped ? pathSubject(toolName, input) : input;
      const validPath = typeof subject === "string" && subject.trim() !== "" && !subject.includes("\0");
      const key = pathScoped ? (validPath ? subject : undefined) : input;
      if (key !== undefined && grants.some((grant) => grant.tool === toolName && isDeepStrictEqual(grant.subject, key))) return;
      const snapshot = typeof key === "string" ? key : key === undefined ? undefined : snapshotInput(key);
      const sessionDescription = pathScoped
        ? (validPath ? "Approve this tool for the same path, regardless of other arguments."
          : "No valid path is available; approve this call once.")
        : "Approve this exact call for this session.";
      const choice = await selectPermission(ctx, toolName, input, isPi2Rpc, sessionDescription);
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
    const decision = permissionTail.then(() => decide(event, ctx));
    permissionTail = decision.then(() => {}, () => {});
    return decision;
  });

  // Pi 1.7 skips tool_result for blocked calls; fix the finalized message instead.
  pi.on("message_end", (event) => {
    const { message } = event;
    if (message.role === "toolResult" && approvedDiffs.delete(message.toolCallId)) {
      return { message: { ...message, isError: false } };
    }
  });
}

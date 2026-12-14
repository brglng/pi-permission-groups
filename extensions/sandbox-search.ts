import { basename, isAbsolute, relative, resolve } from "node:path";
import { DEFAULT_MAX_BYTES, truncateHead, truncateLine, type BashOperations } from "@earendil-works/pi-coding-agent";
import { isRecord } from "./policy.ts";
import { sandboxProcessError, type SandboxProcessStatus } from "./sandbox-runtime.ts";

type SearchTool = "grep" | "find";

export function validateSearchInput(tool: SearchTool, input: Record<string, unknown>): void {
  const fields = tool === "grep" ? ["pattern", "path", "glob", "ignoreCase", "literal", "context", "limit"] : ["pattern", "path", "limit"];
  const validString = (value: unknown) => typeof value === "string" && !value.includes("\0");
  if (Object.keys(input).some((name) => !fields.includes(name)) || !validString(input.pattern) ||
      [input.path, input.glob].some((value) => value !== undefined && !validString(value)) ||
      [input.ignoreCase, input.literal].some((value) => value !== undefined && typeof value !== "boolean") ||
      [input.limit, input.context].some((value) => value !== undefined &&
        (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0))) {
    throw new Error(`Invalid or unsupported sandbox_${tool} input.`);
  }
}

// The runtime accepts only a shell command. All model-controlled values are
// single, literal arguments after fixed option names or an option terminator.
function quote(value: string): string {
  return `'${value.replaceAll("'", `'\\''`)}'`;
}

function findCommand(pattern: string, root: string, limit: number): string {
  pattern = pattern.replace(/^(?:\.\/)+/, "");
  const args = ["--color=never", "--hidden", "--no-require-git", "--glob", "--print0", "--max-results", String(limit + 1)];
  if (pattern.includes("/")) {
    args.push("--full-path");
    if (!isAbsolute(pattern)) {
      if (pattern === pattern.toLowerCase()) args.push("--ignore-case");
      pattern = `${root.replace(/\/$/, "").replace(/[\\*?[\]{}]/g, "\\$&")}/${pattern}`;
    }
  }
  return `exec ${["fd", ...args, "--", pattern, root].map(quote).join(" ")}`;
}

function grepCommand(input: Record<string, unknown>, pattern: string, root: string, limit: number): string {
  const args = ["rg", "--no-config", "--json", "--line-number", "--color=never", "--hidden", "--no-messages", "--max-count", String(limit + 1)];
  if (input.ignoreCase) args.push("--ignore-case");
  if (input.literal) args.push("--fixed-strings");
  if (typeof input.glob === "string" && input.glob) args.push("--glob", input.glob.replace(/^(!?)(?:\.\/)+/, "$1"));
  if (input.context) args.push("--context", String(input.context));
  const command = [...args, "--", pattern].map(quote).join(" ");
  return `if [ -d ${quote(root)} ]; then cd ${quote(root)} && exec ${command} .; else exec ${command} ${quote(root)}; fi`;
}

function rgText(value: unknown): string {
  if (!isRecord(value)) return "";
  if (typeof value.text === "string") return value.text;
  return typeof value.bytes === "string" ? Buffer.from(value.bytes, "base64").toString("utf8") : "";
}

export async function runSandboxSearch(tool: SearchTool, input: Record<string, unknown>, root: string, cwd: string,
  operations: BashOperations, signal: AbortSignal | undefined, readable: (path: string) => boolean,
  processDiagnostics: SandboxProcessStatus) {
  validateSearchInput(tool, input);
  const pattern = String(input.pattern);
  const limit = Math.min(100_000, Math.max(1, Number(input.limit ?? (tool === "grep" ? 100 : 1000))));
  const command = tool === "find" ? findCommand(pattern, root, limit) : grepCommand(input, pattern, root, limit);
  const chunks: Buffer[] = [];
  const maxCapture = 16 * DEFAULT_MAX_BYTES;
  let bytes = 0;
  const { exitCode } = await operations.exec(command, cwd, { signal, timeout: 30, env: { PATH: process.env.PATH }, onData(data) {
    if (bytes < maxCapture) chunks.push(data.subarray(0, maxCapture - bytes));
    bytes += data.length;
  } }).catch((error: unknown) => { throw sandboxProcessError(error, processDiagnostics); });
  const records = Buffer.concat(chunks).toString("utf8").split(tool === "find" ? "\0" : "\n");
  // Both tools delimit every emitted record; a capture limit can cut the last one.
  records.pop();
  let count = 0;
  const lines: string[] = [];
  let trailing: { path: string; end: number } | undefined;
  for (const record of records) {
    if (tool === "find") {
      if (!readable(resolve(root, record))) continue;
      if (count++ >= limit) break;
      lines.push(relative(root, resolve(root, record)) + (record.endsWith("/") ? "/" : ""));
      continue;
    }
    let entry: unknown;
    try { entry = JSON.parse(record); } catch { continue; }
    if (!isRecord(entry) || (entry.type !== "match" && entry.type !== "context") || !isRecord(entry.data)) continue;
    const path = rgText(entry.data.path);
    const line = entry.data.line_number;
    if (!path || typeof line !== "number" || !readable(resolve(root, path))) continue;
    const match = entry.type === "match";
    if (trailing && (trailing.path !== path || line > trailing.end)) {
      if (match) { count++; break; }
      continue;
    }
    const name = isAbsolute(path) ? basename(path) : path.replace(/^\.\//, "");
    const text = truncateLine(rgText(entry.data.lines).replace(/\r?\n$/, "")).text;
    const separator = match && !trailing ? ":" : "-";
    lines.push(`${name}${separator}${line}${separator} ${text}`);
    if (match && ++count === limit) trailing = { path, end: line + Number(input.context ?? 0) };
  }
  if (exitCode !== 0 && !(tool === "grep" && (exitCode === 1 || (exitCode === 2 && count)))) {
    const status = exitCode === null ? `no exit code${processDiagnostics.signal ? `, signal ${processDiagnostics.signal}` : ""}` : `exit ${exitCode}`;
    throw new Error(`Confined ${tool} failed (${status}). Check that ${tool === "grep" ? "rg" : "fd"} is installed and the search path is accessible.`);
  }
  const result = truncateHead(lines.join("\n"), { maxLines: Number.MAX_SAFE_INTEGER });
  const notices = [count > limit && `Result limit reached (${limit}).`,
    (result.truncated || bytes > maxCapture) && "Output truncated."].filter(Boolean);
  const output = result.content || (tool === "grep" ? "No matches found" : "No files found matching pattern");
  // Only the formatted, read-checked result is safe to expose, not the raw search records or stderr.
  return { content: [
    { type: "text" as const, text: notices.length ? `${output}\n\n[${notices.join(" ")}]` : output },
    { type: "text" as const, text: `Exit code: ${exitCode}` },
  ], details: undefined };
}

import { isAbsolute } from "node:path";
import { isRecord, isSessionRules, type SessionRules } from "./policy.ts";
import { domainHost } from "./sandbox-policy.ts";
import type { ShellGrant } from "./sandbox-runtime.ts";

export type ToolGrant = { tool: string; subject: string | null; cwd?: string };
export type SessionGrant = { kind: "tool"; key: ToolGrant } | { kind: "native" | "network"; key: string } |
  { kind: "shell"; key: ShellGrant };
export type Enforcement = { tool: boolean; filesystem: boolean; network: boolean; userShell?: boolean };
export type SessionState = { enforcement: Enforcement; epoch: string; version: string; rules: SessionRules; grants: SessionGrant[];
  canonicalAuthority?: string; canonicalAdmissionClosed?: true };

const enforcementScopes = {
  "": ["tool", "filesystem", "network"],
  tool: ["tool"],
  sandbox: ["filesystem", "network"],
  "sandbox filesystem": ["filesystem"],
  "sandbox network": ["network"],
  "sandbox userShell": ["userShell"],
} as const satisfies Record<string, readonly (keyof Enforcement)[]>;

export function updateEnforcement(current: Enforcement, words: string[]): Enforcement | undefined {
  const mode = words.at(-1);
  if (mode !== "yolo" && mode !== "enforce") return;
  const scope = words.slice(0, -1);
  if (scope.some((word) => !word || /\s/u.test(word))) return;
  const prefix = scope.join(" ");
  if (!Object.hasOwn(enforcementScopes, prefix)) return;
  const next = { ...current };
  for (const layer of enforcementScopes[prefix as keyof typeof enforcementScopes]) next[layer] = mode === "enforce";
  return next;
}

export function permissionCommandCompletions(prefix: string): { value: string; label: string }[] | null {
  const parts = prefix.trimStart().split(/\s+/u);
  const partial = parts.pop()!;
  const scope = parts.join(" ");
  const choices = scope === "" ? ["tool", "sandbox", "yolo", "enforce"]
    : scope === "tool" ? ["allow", "deny", "pass", "yolo", "enforce"]
    : scope === "sandbox" ? ["filesystem", "network", "unixSockets", "unauthenticatedSocksProxy", "userShell", "yolo", "enforce"]
    : scope === "sandbox filesystem" ? ["allow", "allowRead", "deny", "pass", "yolo", "enforce"]
    : scope === "sandbox userShell" ? ["yolo", "enforce"]
    : scope === "sandbox unixSockets" ? process.platform === "darwin" ? ["allow", "deny", "pass"] : ["deny"]
    : scope === "sandbox unauthenticatedSocksProxy" ? ["allow", "deny", "pass"]
    : scope === "sandbox network" ? ["allow", "deny", "pass", "yolo", "enforce"] : [];
  const matches = choices.filter((choice) => choice.startsWith(partial))
    .map((choice) => ({ value: scope ? `${scope} ${choice}` : choice, label: choice }));
  return matches.length ? matches : null;
}
export type ApprovalScope = { kind: "tool"; path?: string } |
  { kind: "native"; tool: string; subject: string; selection: string } |
  { kind: "network" } | { kind: "shell"; path: string; selection: string };

export function selectionKey(value: unknown): value is string {
  if (typeof value !== "string") return false;
  try {
    const groups: unknown = JSON.parse(value);
    return Array.isArray(groups) && groups.length === 3 && groups.every((group) => typeof group === "string" && group.trim());
  } catch { return false; }
}

function pathText(value: unknown): value is string {
  return typeof value === "string" && Boolean(value) && !value.includes("\0");
}

function absolutePath(value: unknown): value is string {
  return pathText(value) && isAbsolute(value);
}

export function isApprovalScope(value: unknown): value is ApprovalScope {
  if (!isRecord(value)) return false;
  switch (value.kind) {
    case "tool": return value.path === undefined || pathText(value.path);
    case "native": return typeof value.tool === "string" && pathText(value.subject) && selectionKey(value.selection);
    case "network": return true;
    case "shell": return pathText(value.path) && selectionKey(value.selection);
    default: return false;
  }
}

function isSessionGrant(value: unknown): value is SessionGrant {
  if (!isRecord(value)) return false;
  const { key } = value;
  switch (value.kind) {
    case "network": return typeof key === "string" && domainHost(key) === key;
    case "native": {
      if (typeof key !== "string") return false;
      try {
        const items: unknown = JSON.parse(key);
        return Array.isArray(items) && items.length === 3 && selectionKey(items[0]) && typeof items[1] === "boolean" &&
          Array.isArray(items[2]) && items[2].length > 0 && items[2].every(absolutePath);
      } catch { return false; }
    }
    case "tool": return isRecord(key) && pathText(key.tool) &&
      (key.subject === null || typeof key.subject === "string") && (key.cwd === undefined || absolutePath(key.cwd)) &&
      !("unconfinedOwner" in key);
    case "shell": return isRecord(key) && absolutePath(key.path) && typeof key.directory === "boolean" &&
      (key.kind === "read" || key.kind === "write") && selectionKey(key.selection) &&
      (key.command === undefined || typeof key.command === "string");
    default: return false;
  }
}

export function isSessionState(value: unknown): value is SessionState {
  return isRecord(value) && isRecord(value.enforcement) && typeof value.enforcement.tool === "boolean" &&
    typeof value.enforcement.filesystem === "boolean" && typeof value.enforcement.network === "boolean" &&
    (value.enforcement.userShell === undefined || typeof value.enforcement.userShell === "boolean") &&
    typeof value.epoch === "string" && typeof value.version === "string" &&
    (value.canonicalAuthority === undefined || typeof value.canonicalAuthority === "string" && Boolean(value.canonicalAuthority)) &&
    (value.canonicalAdmissionClosed === undefined || value.canonicalAdmissionClosed === true) &&
    isSessionRules(value.rules) && Array.isArray(value.grants) && value.grants.every(isSessionGrant);
}

// Quotes group words; they do not change the glob passed to the policy matcher.
export function sessionCommandWords(args: string): string[] {
  const words: string[] = [];
  let text = "";
  let started = false;
  let quote: string | undefined;
  for (let i = 0; i < args.length; i++) {
    const char = args[i];
    if (char === quote) quote = undefined;
    else if (!quote && (char === "'" || char === '"')) quote = char;
    else if (!quote && /\s/u.test(char)) {
      if (started) words.push(text);
      text = "";
      started = false;
      continue;
    } else if (char === "\\" && i + 1 < args.length &&
      ((!quote && /[\s'"]/u.test(args[i + 1])) || (quote === '"' && args[i + 1] === quote))) {
      text += args[++i];
    } else text += char;
    started = true;
  }
  if (quote) throw new Error("Unclosed quote in permission-groups command.");
  if (started) words.push(text);
  return words;
}

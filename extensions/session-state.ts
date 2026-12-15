import { createHash } from "node:crypto";
import { isAbsolute } from "node:path";
import { isRecord, isSessionRules, isSocksListenerEndpoint, type SessionRules } from "./policy.ts";
import { domainHost } from "./sandbox-policy.ts";

export type ToolGrant = { tool: string; subject: string | null; cwd?: string };
export type SessionGrant = { kind: "tool"; key: ToolGrant } | { kind: "filesystem" | "network" | "socksListener"; key: string };
export type Enforcement = { tool: boolean; filesystem: boolean; network: boolean; userShell?: boolean };
export type SessionState = { enforcement: Enforcement; epoch: string; version: string; rules: SessionRules; grants: SessionGrant[];
  canonicalAuthority?: string; canonicalAdmissionClosed?: true; approvalUnavailable?: true };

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
export type FilesystemApprovalScope = { kind: "filesystem"; tool: string; path: string; selection: string; policy: string;
  fffAccess?: "explicit" | "index" };
export type SocksListenerApprovalScope = { kind: "socksListener"; endpoint: string; tool: string; policy: string; selection: string; rules: string };
export type ApprovalScope = { kind: "tool"; path?: string } | FilesystemApprovalScope | { kind: "network" } | SocksListenerApprovalScope;

export function socksListenerGrantKey(scope: SocksListenerApprovalScope, cwd: string): string {
  // The selected rule chain includes any exact port constraints. Runtime port
  // numbers are not part of the key when the selected rules are port-agnostic.
  return createHash("sha256").update(JSON.stringify([scope.policy, cwd, scope.tool, scope.selection, scope.rules])).digest("hex");
}

export function filesystemGrantKey(scope: FilesystemApprovalScope, cwd: string, kind: "read" | "write", paths: string[], directory?: boolean): string {
  const key = [scope.tool, scope.selection, cwd, kind, paths, directory ?? null, scope.policy];
  // Legacy FFF keys carry neither scope and cannot match a new approval.
  return JSON.stringify(scope.fffAccess === undefined ? key : [...key, scope.fffAccess]);
}

function isFffAccess(value: unknown): value is NonNullable<FilesystemApprovalScope["fffAccess"]> {
  return value === "explicit" || value === "index";
}

export function selectionKey(value: unknown): value is string {
  if (typeof value !== "string") return false;
  try {
    const groups: unknown = JSON.parse(value);
    return Array.isArray(groups) && groups.length > 0 && groups.every((group) => typeof group === "string" && group.trim());
  } catch { return false; }
}

function pathText(value: unknown): value is string {
  return typeof value === "string" && Boolean(value) && !value.includes("\0");
}

function absolutePath(value: unknown): value is string {
  return pathText(value) && isAbsolute(value);
}

function policyDigest(value: unknown): value is string {
  return typeof value === "string" && /^[0-9a-f]{64}$/.test(value);
}

export function isApprovalScope(value: unknown): value is ApprovalScope {
  if (!isRecord(value)) return false;
  switch (value.kind) {
    case "tool": return value.path === undefined || pathText(value.path);
    case "filesystem": return pathText(value.tool) && pathText(value.path) && selectionKey(value.selection) && policyDigest(value.policy) &&
      (value.fffAccess === undefined || isFffAccess(value.fffAccess));
    case "network": return true;
    case "socksListener": return isSocksListenerEndpoint(value.endpoint) && pathText(value.tool) && policyDigest(value.policy) &&
      selectionKey(value.selection) && pathText(value.rules);
    default: return false;
  }
}

function isSessionGrant(value: unknown): value is SessionGrant {
  if (!isRecord(value)) return false;
  const { key } = value;
  switch (value.kind) {
    case "network": return typeof key === "string" && domainHost(key) === key;
    case "socksListener": return policyDigest(key);
    case "filesystem": {
      if (typeof key !== "string") return false;
      try {
        const items: unknown = JSON.parse(key);
        return Array.isArray(items) && (items.length === 7 || (items.length === 8 && isFffAccess(items[7]))) && pathText(items[0]) && selectionKey(items[1]) && absolutePath(items[2]) &&
          (items[3] === "read" || items[3] === "write") && Array.isArray(items[4]) && items[4].length > 0 && items[4].every(absolutePath) &&
          (items[5] === null || typeof items[5] === "boolean") && policyDigest(items[6]);
      } catch { return false; }
    }
    case "tool": return isRecord(key) && pathText(key.tool) &&
      (key.subject === null || typeof key.subject === "string") && (key.cwd === undefined || absolutePath(key.cwd)) &&
      !("unconfinedOwner" in key);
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
    (value.approvalUnavailable === undefined || value.approvalUnavailable === true) &&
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

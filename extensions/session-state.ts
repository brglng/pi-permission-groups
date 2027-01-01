import { createHash } from "node:crypto";
import { statSync } from "node:fs";
import { isAbsolute } from "node:path";
import type { PolicyTypeDefinition, SlashCommandDefinition } from "./api.ts";
import { isRecord, isSessionRules, isSocksListenerEndpoint, supportsArgumentSelector, supportsSandboxRouteSelector, type SessionRuleOptions, type SessionRules } from "./policy.ts";
import { ancestorDistance, domainHost, filesystemPaths, isWithin, nativeFilesystemPaths } from "./sandbox-policy.ts";

export type ToolGrant = { tool: string; subject: string | null; cwd?: string; glob?: "*" | "**" };
export type SessionGrant = { kind: "tool"; key: ToolGrant } | { kind: "filesystem" | "network" | "socksListener" | "unixSocket"; key: string };
export type Enforcement = { tool: boolean; filesystem: boolean; network: boolean; userShell?: boolean; custom?: Record<string, boolean> };
export type SessionState = { enforcement: Enforcement; epoch: string; version: string; rules: SessionRules; grants: SessionGrant[];
  canonicalAuthority?: string; canonicalAdmissionClosed?: true; approvalUnavailable?: true };

const setEnforcementScopes = {
  tool: ["tool"],
  sandbox: ["filesystem", "network"],
  "sandbox.filesystem": ["filesystem"],
  "sandbox.network": ["network"],
  userShell: ["userShell"],
} as const satisfies Record<string, readonly (keyof Enforcement)[]>;

export function updateEnforcement(current: Enforcement, words: readonly string[], customTypes?: ReadonlySet<string>): Enforcement | undefined {
  if (words.length === 1 && (words[0] === "yolo" || words[0] === "enforce")) {
    const enabled = words[0] === "enforce";
    return { ...current, tool: enabled, filesystem: enabled, network: enabled };
  }
  if (words.length === 3 && words[0] === "set") {
    const [, scope, mode] = words;
    if (mode !== "yolo" && mode !== "enforce") return;
    if (!scope || /\s/u.test(scope)) return;
    if (Object.hasOwn(setEnforcementScopes, scope)) {
      const next = { ...current };
      for (const layer of setEnforcementScopes[scope as keyof typeof setEnforcementScopes]) next[layer] = mode === "enforce";
      return next;
    }
    if (customTypes?.has(scope)) {
      return { ...current, custom: { ...current.custom, [scope]: mode === "enforce" } };
    }
  }
}

function splitCompletionPrefix(prefix: string): { completed: string[]; partial: string; basePrefix: string; inQuote: boolean } {
  const trimmed = prefix.trimStart();
  const completed: string[] = [];
  let text = "";
  let started = false;
  let quote: string | undefined;
  let tokenStart = 0;
  for (let i = 0; i < trimmed.length; i++) {
    const char = trimmed[i]!;
    if (char === quote) {
      quote = undefined;
    } else if (!quote && (char === "'" || char === '"')) {
      if (!started) tokenStart = i;
      quote = char;
      started = true;
    } else if (!quote && /\s/u.test(char)) {
      if (started) {
        completed.push(text);
        text = "";
        started = false;
      }
      tokenStart = i + 1;
    } else if (char === "\\" && i + 1 < trimmed.length &&
      ((!quote && /[\s'"]/u.test(trimmed[i + 1]!)) || (quote === '"' && trimmed[i + 1] === quote))) {
      if (!started) tokenStart = i;
      text += trimmed[++i]!;
      started = true;
    } else {
      if (!started) tokenStart = i;
      text += char;
      started = true;
    }
  }
  const basePrefix = trimmed.slice(0, tokenStart);
  return { completed, partial: started ? text : "", basePrefix, inQuote: quote !== undefined };
}

function uniqueStrings(items: Iterable<string>): string[] {
  return [...new Set(items)];
}

export function permissionCommandCompletions(
  prefix: string,
  ruleOptions?: SessionRuleOptions | Iterable<string>,
  customTypes?: ReadonlyMap<string, PolicyTypeDefinition<any, any>>,
  subcommands?: ReadonlyMap<string, SlashCommandDefinition>,
): { value: string; label: string }[] | null {
  const opts: SessionRuleOptions | undefined = ruleOptions === undefined
    ? undefined
    : Symbol.iterator in ruleOptions
      ? { sandboxTargets: new Set(ruleOptions as Iterable<string>) }
      : ruleOptions;
  const { completed, partial, basePrefix, inQuote } = splitCompletionPrefix(prefix);
  if (inQuote) return null;

  if (completed.length >= 1 && subcommands?.has(completed[0]!)) {
    const cmdName = completed[0]!;
    const cmdDef = subcommands.get(cmdName)!;
    const subPrefix = prefix.trimStart().slice(cmdName.length).trimStart();
    const rawChoices = cmdDef.completions?.(subPrefix) ?? [];
    const normalized = rawChoices.map((item) => typeof item === "string"
      ? { value: `${basePrefix}${item}`, label: item }
      : { value: item.value.startsWith(`${cmdName} `) ? item.value : `${cmdName} ${item.value}`, label: item.label });
    const filtered = normalized.filter((item) => item.label.startsWith(partial));
    return filtered.length ? filtered : null;
  }

  const builtinScopes = [
    "tool",
    "userShell",
    "sandbox",
    "sandbox.filesystem",
    "sandbox.network",
    "sandbox.unixSockets",
    "sandbox.unauthenticatedSocksProxy",
  ];
  const customTypeNames = customTypes ? [...customTypes.keys()] : (opts?.customTypes ? [...opts.customTypes] : []);
  const allScopes = uniqueStrings([...builtinScopes, ...customTypeNames]);
  const chainChoices = uniqueStrings([
    ...(opts?.bareReviewerChains ?? (opts?.resolveReviewerChain ? [] : ["review"])),
    ...(opts?.reviewerChains ?? ["default.review"]),
  ]);
  const sandboxTargetChoices = uniqueStrings([
    ...(opts?.resolveBareType ? (opts.resolveBareType("sandbox") ? ["sandbox"] : []) : ["sandbox"]),
    ...(opts?.sandboxTargets ?? []),
  ]);
  const toolTargetChoices = uniqueStrings([
    ...(opts?.resolveBareType ? (opts.resolveBareType("tool") ? ["tool"] : []) : ["tool"]),
    ...(opts?.toolTargets ?? []),
  ]);
  const userShellTargetChoices = uniqueStrings([
    "userShell",
    ...(opts?.userShellTargets ?? []),
  ]);
  const customTargetsFor = (forbidUserShell: boolean): string[] => {
    const result: string[] = [];
    for (const typeName of customTypeNames) {
      if (opts?.resolveBareType?.(typeName) !== undefined &&
          !opts.canRouteToTool?.(typeName) &&
          (!forbidUserShell || !opts.canRouteToUserShell?.(typeName))) {
        result.push(typeName);
      }
    }
    if (opts?.customTargets) {
      for (const targetId of opts.customTargets.keys()) {
        if (!opts.canRouteToTool?.(targetId) &&
            (!forbidUserShell || !opts.canRouteToUserShell?.(targetId))) {
          result.push(targetId);
        }
      }
    }
    return uniqueStrings(result);
  };

  let choices: string[] = [];
  if (completed.length === 0) {
    choices = uniqueStrings(["get", "set", "yolo", "enforce", ...(subcommands ? [...subcommands.keys()] : [])]);
  } else if (completed[0] === "get") {
    if (completed.length === 1) {
      choices = allScopes;
    }
  } else if (completed[0] === "set") {
    if (completed.length === 1) {
      choices = allScopes;
    } else {
      const scope = completed[1]!;
      const argCount = completed.length - 2;
      if (scope === "tool") {
        if (argCount === 0) {
          choices = ["yolo", "enforce"];
        } else if (argCount === 1 || (argCount === 2 && supportsArgumentSelector(completed[2]!))) {
          const toolPattern = completed[2]!;
          choices = uniqueStrings([
            "allow",
            "deny",
            "ask",
            ...chainChoices,
            ...toolTargetChoices,
            ...(supportsSandboxRouteSelector(toolPattern) ? sandboxTargetChoices : []),
          ]);
        }
      } else if (scope === "userShell") {
        if (argCount === 0) {
          choices = uniqueStrings([
            "yolo",
            "enforce",
            "allow",
            "deny",
            "ask",
            ...chainChoices,
            ...sandboxTargetChoices,
            ...userShellTargetChoices,
            ...customTargetsFor(false),
          ]);
        }
      } else if (scope === "sandbox") {
        if (argCount === 0) {
          choices = uniqueStrings([
            "yolo",
            "enforce",
            "allow",
            "deny",
            "ask",
            ...chainChoices,
            ...sandboxTargetChoices,
          ]);
        }
      } else if (scope === "sandbox.filesystem") {
        if (argCount === 0) {
          choices = uniqueStrings([
            "yolo",
            "enforce",
            "allow",
            "allowRead",
            "denyWrite",
            "deny",
            "ask",
            ...chainChoices,
            ...sandboxTargetChoices,
          ]);
        } else if (argCount === 1) {
          choices = uniqueStrings([
            "allow",
            "allowRead",
            "denyWrite",
            "deny",
            "ask",
            ...chainChoices,
            ...sandboxTargetChoices,
          ]);
        }
      } else if (scope === "sandbox.network") {
        if (argCount === 0) {
          choices = uniqueStrings([
            "yolo",
            "enforce",
            "allow",
            "deny",
            "ask",
            ...chainChoices,
            ...sandboxTargetChoices,
            ...customTargetsFor(true),
          ]);
        } else if (argCount === 1) {
          choices = uniqueStrings([
            "allow",
            "deny",
            "ask",
            ...chainChoices,
            ...sandboxTargetChoices,
            ...customTargetsFor(true),
          ]);
        }
      } else if (scope === "sandbox.unixSockets") {
        if (argCount === 0) {
          choices = uniqueStrings([
            "allow",
            "deny",
            "ask",
            ...chainChoices,
            ...sandboxTargetChoices,
          ]);
        } else if (argCount === 1) {
          choices = uniqueStrings([
            ...(process.platform === "darwin" ? ["allow"] : []),
            "deny",
            "ask",
            ...chainChoices,
            ...sandboxTargetChoices,
          ]);
        }
      } else if (scope === "sandbox.unauthenticatedSocksProxy") {
        if (argCount === 0 || argCount === 1) {
          choices = uniqueStrings([
            "allow",
            "deny",
            "ask",
            ...chainChoices,
            ...sandboxTargetChoices,
            ...customTargetsFor(true),
          ]);
        }
      } else if (customTypeNames.includes(scope)) {
        if (argCount === 0) {
          choices = ["yolo", "enforce"];
        }
      }
    }
  }

  const matches = choices.filter((choice) => choice.startsWith(partial))
    .map((choice) => ({ value: `${basePrefix}${choice}`, label: choice }));
  return matches.length ? matches : null;
}
export type FilesystemApprovalScope = { kind: "filesystem"; tool: string; path: string; selection: string; policy: string;
  fffAccess?: "explicit" | "index" };
export type UnixSocketApprovalScope = { kind: "unixSocket"; tool: string; path: string; selection: string; policy: string };
export type SocksListenerApprovalScope = { kind: "socksListener"; endpoint: string; tool: string; policy: string; selection: string; rules: string };
export type ApprovalScope = { kind: "tool"; path?: string } | FilesystemApprovalScope | UnixSocketApprovalScope | { kind: "network" } | { kind: "userShell" } | SocksListenerApprovalScope;

export function socksListenerGrantKey(scope: SocksListenerApprovalScope, cwd: string): string {
  // The selected rule chain includes any exact port constraints. Runtime port
  // numbers are not part of the key when the selected rules are port-agnostic.
  return createHash("sha256").update(JSON.stringify([scope.policy, cwd, scope.tool, scope.selection, scope.rules])).digest("hex");
}

export function unixSocketGrantKey(scope: UnixSocketApprovalScope, cwd: string): string {
  return createHash("sha256").update(JSON.stringify([scope.policy, cwd, scope.tool, scope.selection, scope.path])).digest("hex");
}

export function matchesUnixSocketGrant(grants: readonly SessionGrant[], scope: UnixSocketApprovalScope, cwd: string): boolean {
  const key = unixSocketGrantKey(scope, cwd);
  return grants.some((entry) => entry.kind === "unixSocket" && entry.key === key);
}

export function filesystemGrantKey(scope: FilesystemApprovalScope, cwd: string, kind: "read" | "write", paths: string[], directory?: boolean | "*" | "**"): string {
  const key = [scope.tool, scope.selection, cwd, kind, paths, directory ?? null, scope.policy];
  // Legacy FFF keys carry neither scope and cannot match a new approval.
  return JSON.stringify(scope.fffAccess === undefined ? key : [...key, scope.fffAccess]);
}

export function matchesFilesystemGrant(
  grants: readonly SessionGrant[],
  scope: FilesystemApprovalScope,
  cwd: string,
  kind: "read" | "write",
  paths: string[],
  directory?: boolean,
): boolean {
  const exact = filesystemGrantKey(scope, cwd, kind, paths, directory);
  let isDir: boolean | undefined = directory;
  for (const entry of grants) {
    if (entry.kind !== "filesystem") continue;
    if (entry.key === exact) return true;
    let items: unknown;
    try { items = JSON.parse(entry.key); } catch { continue; }
    if (!Array.isArray(items)) continue;
    const mode = items[5];
    if (mode !== "*" && mode !== "**") continue;
    if (items[0] !== scope.tool || items[1] !== scope.selection || items[2] !== cwd ||
        items[3] !== kind || items[6] !== scope.policy || items[7] !== scope.fffAccess) continue;
    const dirPaths = items[4] as string[];
    if (mode === "*") {
      if (isDir === undefined) {
        isDir = paths.some((path) => statSync(path, { throwIfNoEntry: false })?.isDirectory() === true);
      }
      if (isDir) continue;
      if (paths.every((path) => dirPaths.some((dir) => ancestorDistance(path, dir) === 1))) return true;
    } else if (paths.every((path) => dirPaths.some((dir) => isWithin(path, dir)))) {
      return true;
    }
  }
  return false;
}

export function matchesToolGrant(
  grants: readonly SessionGrant[],
  key: ToolGrant,
  targetCwd: string,
  isRead = false,
): boolean {
  let targetPaths: string[] | undefined;
  for (const entry of grants) {
    if (entry.kind !== "tool" || entry.key.tool !== key.tool) continue;
    if (entry.key.glob === undefined) {
      if (entry.key.subject === null && entry.key.cwd === undefined) return true;
      if (entry.key.subject === key.subject && entry.key.cwd === key.cwd) return true;
      continue;
    }
    if (typeof key.subject !== "string" || typeof entry.key.subject !== "string") continue;
    targetPaths ??= nativeFilesystemPaths(targetCwd, key.subject, isRead);
    const dirPaths = filesystemPaths(targetCwd, entry.key.subject);
    if (entry.key.glob === "*") {
      if (targetPaths.every((path) => dirPaths.some((dir) => ancestorDistance(path, dir) === 1))) return true;
    } else if (targetPaths.every((path) => dirPaths.some((dir) => isWithin(path, dir)))) {
      return true;
    }
  }
  return false;
}

function isFffAccess(value: unknown): value is NonNullable<FilesystemApprovalScope["fffAccess"]> {
  return value === "explicit" || value === "index";
}

export function selectionKey(value: unknown): value is string {
  if (typeof value !== "string") return false;
  try {
    const groups: unknown = JSON.parse(value);
    return Array.isArray(groups) && groups.every((group) => typeof group === "string" && group.trim());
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
    case "userShell": return true;
    case "socksListener": return (isSocksListenerEndpoint(value.endpoint) || value.endpoint === "${PI_PERMISSION_GROUPS_SANDBOX_SOCKS_ENDPOINT}" || value.endpoint === "127.0.0.1:*") &&
      pathText(value.tool) && policyDigest(value.policy) && selectionKey(value.selection) && pathText(value.rules);
    case "unixSocket": return (value.path === "*" || absolutePath(value.path)) && pathText(value.tool) && selectionKey(value.selection) && policyDigest(value.policy);
    default: return false;
  }
}

function isSessionGrant(value: unknown): value is SessionGrant {
  if (!isRecord(value)) return false;
  const { key } = value;
  switch (value.kind) {
    case "network": return typeof key === "string" && domainHost(key) === key;
    case "socksListener": return policyDigest(key);
    case "unixSocket": return policyDigest(key);
    case "filesystem": {
      if (typeof key !== "string") return false;
      try {
        const items: unknown = JSON.parse(key);
        const glob = Array.isArray(items) && (items[5] === "*" || items[5] === "**");
        return Array.isArray(items) && (items.length === 7 || (items.length === 8 && isFffAccess(items[7]))) && pathText(items[0]) && selectionKey(items[1]) && absolutePath(items[2]) &&
          (items[3] === "read" || items[3] === "write") && Array.isArray(items[4]) && items[4].length > 0 && items[4].every(absolutePath) &&
          (items[5] === null || typeof items[5] === "boolean" || (glob && items[7] !== "index")) && policyDigest(items[6]);
      } catch { return false; }
    }
    case "tool": return isRecord(key) && pathText(key.tool) &&
      (key.subject === null || typeof key.subject === "string") && (key.cwd === undefined || absolutePath(key.cwd)) &&
      (key.glob === undefined || ((key.glob === "*" || key.glob === "**") && absolutePath(key.subject) && key.cwd === undefined)) &&
      !("unconfinedOwner" in key);
    default: return false;
  }
}

export function isSessionState(value: unknown): value is SessionState {
  return isRecord(value) && isRecord(value.enforcement) && typeof value.enforcement.tool === "boolean" &&
    typeof value.enforcement.filesystem === "boolean" && typeof value.enforcement.network === "boolean" &&
    (value.enforcement.userShell === undefined || typeof value.enforcement.userShell === "boolean") &&
    (value.enforcement.custom === undefined || (isRecord(value.enforcement.custom) && Object.values(value.enforcement.custom).every((v) => typeof v === "boolean"))) &&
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

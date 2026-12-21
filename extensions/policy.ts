import { createHash } from "node:crypto";
import { lstatSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, isAbsolute, join, posix, resolve as resolvePath, sep } from "node:path";
import defaultConfig from "./default-config.json" with { type: "json" };
import { pathGlobMatcher } from "./path-globs.ts";

import { ancestorDistance, domainHost, domainPattern, expandHome, filesystemPaths, filesystemPattern, isSandboxGlob, isWithin, matchesDomain, nativePathMatcher, nativePathSpelling, nativePathVariants, sandboxFilesystemPattern, sandboxGlobBase, sandboxGlobMatcher, unaliasedPath, unaliasedRegularFile } from "./sandbox-policy.ts";

const actions = ["allow", "deny", "ask", "pass"] as const;
export type Action = typeof actions[number];
type ResolvedAction = Action | "allowRead" | "passRead";

export class PolicyConfigurationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "PolicyConfigurationError";
  }
}

type Rules<T> = Map<string, T>;
type ToolRule = string | { raw: Rules<string>; paths?: [string, string][] };
const resources = ["network", "filesystem", "unixSockets", "unauthenticatedSocksProxy"] as const;
type Resource = typeof resources[number];
type Group = { tools: Rules<ToolRule>; sandbox: Record<Resource, Rules<string>>; userShell?: string; unixSocketsWildcard?: Action; filesystemSubtrees?: ReadonlySet<string> };

function emptySandbox(): Group["sandbox"] {
  return { network: new Map(), filesystem: new Map(), unixSockets: new Map(), unauthenticatedSocksProxy: new Map() };
}
type SocksListenerDecision = { action: Exclude<Action, "ask"> } | { action: "ask"; rules: string };
export type SandboxPolicy = {
  selection: string;
  userShell: Exclude<Action, "ask">;
  unixSocketPaths(optionalEnvironment?: NodeJS.ProcessEnv): { literal: string[]; subtree: string[]; allowAll: boolean };
  unauthenticatedSocksEndpointDecision(includeShipped?: boolean): ((endpoint: string) => SocksListenerDecision) | undefined;
  domain(host: string): Action;
  path(paths: string[], native?: boolean, access?: "read" | "write"): Action;
  literalPath(paths: string[], native?: boolean, access?: "read" | "write"): Action;
  hasExactLiteralReadAsk(path: string): boolean;
  assertUnaliasedFilesystemRules(): void;
  filesystemRoots(exactMacOS?: boolean): string[];
  filesystemCredentialRoots(): string[];
  verifiedFilesystemReadException(path: string, restrictions: string[]): boolean;
  filesystemGlobRules(): { pattern: string; read: Action; write: Action }[];
};
type Config = {
  // Only explicitly selected entries participate in entry selection.
  defaultGroup?: string;
  groups: ReadonlyMap<string, Group>;
  allowProjectPolicyLooseningGlobal: boolean;
  approvalTimeoutMs: number;
  sourceDigest?: string;
};
type SessionAction = Exclude<Action, "ask">;
type SessionArgument = [pattern: string, action: SessionAction, pathPattern?: string];
export type SessionRules = {
  cwd: string;
  tools: [pattern: string, rule: SessionAction | SessionArgument[]][];
  filesystem: [pattern: string, action: SessionAction | "allowRead" | "passRead"][];
  filesystemSubtrees?: string[];
  network: [pattern: string, action: SessionAction][];
  unixSockets: [pattern: string, action: SessionAction][];
  unauthenticatedSocksProxy: [pattern: string, action: SessionAction][];
};

const fileTools = new Set(["read", "write", "edit"]);
const searchTools = new Set(["grep", "find", "fffind", "ffgrep", "fff-multi-grep", "ls"]);
const commandTools = new Set(["bash", "powershell"]);
const sandboxTools = new Set([...fileTools, ...searchTools, ...commandTools]);
const environmentName = /^[A-Za-z_][A-Za-z0-9_]*$/;
const configPath = ["extensions", "pi-permission-groups", "config.json"];

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

const environmentVariablePattern = /^\$\{([A-Za-z_][A-Za-z0-9_]*)\}$/;
const socksEndpointVariable = "PI_PERMISSION_GROUPS_SANDBOX_SOCKS_ENDPOINT";
const socksEndpointVariablePattern = "${" + socksEndpointVariable + "}";
const socksLoopback = "127.0.0.1";
const socksEndpointGlob = /^((?:[\d.*?]|\[\d[\d-]*\])+):((?:[\d*?]|\[\d[\d-]*\])+)$/;

export function isSocksListenerEndpoint(endpoint: unknown): endpoint is string {
  return typeof endpoint === "string" && socksListenerEndpoint(Number(endpoint.split(":")[1])) === endpoint;
}

export function socksListenerEndpoint(port: number | undefined): string | undefined {
  if (port !== undefined && Number.isInteger(port) && port > 0 && port <= 65535) return `${socksLoopback}:${port}`;
}

function socksEndpointPattern(pattern: string): string | undefined {
  const normalized = pattern.replace(/^localhost:/i, socksLoopback + ":");
  const match = socksEndpointGlob.exec(normalized);
  if (!match) return;
  const [, host, port] = match;
  if (/^\d+$/.test(port) && socksListenerEndpoint(Number(port)) !== `${socksLoopback}:${port}`) return;
  try {
    // Reject malformed digit ranges (e.g. [9-0]) before loading a rule.
    for (const part of [host, port]) {
      for (const [bracket] of part.matchAll(/\[[^\]]*\]/g)) new RegExp(bracket);
    }
    if (sandboxGlobMatcher(host, { platform: "linux" }).test(socksLoopback)) return normalized;
  } catch { return; }
}

function resourcePattern(kind: Resource, pattern: string) {
  if (kind === "network") return pattern === "*" ? pattern : domainPattern(pattern);
  if (kind === "unauthenticatedSocksProxy") return socksEndpointPattern(pattern);
  if (kind === "filesystem") return sandboxFilesystemPattern(pattern);
  const path = filesystemPattern(pattern);
  if (path === undefined || path === "/") return;
  return pattern.endsWith("/**") ? `${path}/**` : path;
}

function resourcePatternError(kind: Resource, pattern: string): string {
  const message = `unsupported ${kind} pattern ${JSON.stringify(pattern)}`;
  return kind === "unauthenticatedSocksProxy"
    ? `${message}; use a local listener endpoint glob such as 127.0.0.1:*; put destination host rules under sandbox.network`
    : message;
}

function resourceActionError(kind: Resource, pattern: string, action: string): string | undefined {
  if (kind === "network" && pattern === "*" && action !== "deny") {
    return 'network wildcard "*" is only valid for "deny"; use string shorthand (e.g. "network": "pass") or "" for fallback';
  }
  if (kind === "unixSockets" && process.platform !== "darwin" && (action === "allow" || action === "pass")) {
    return "Unix socket path grants are only supported on macOS";
  }
}

function isAction(name: string): name is Action {
  return actions.some((action) => action === name);
}

function isReadOnlyAction(name: unknown): name is "allowRead" | "passRead" {
  return name === "allowRead" || name === "passRead";
}

function isTerminalAction(name: string): name is ResolvedAction {
  return isAction(name) || isReadOnlyAction(name);
}

function requireSupportedAction(action: ResolvedAction, targetDescription: string): Action {
  if (isReadOnlyAction(action)) {
    throw new PolicyConfigurationError(`${action} is only valid in sandbox filesystem rules, not ${targetDescription}.`);
  }
  return action;
}

function invalid(location: string, message: string): never {
  throw new Error(`${location}: ${message}`);
}

function entries(value: unknown, location: string, allowedKeys?: string[], allowEmptyKey = false) {
  if (!isRecord(value)) invalid(location, "expected an object");
  const result = Object.entries(value);
  for (const [key] of result) {
    if ((allowEmptyKey ? key !== "" && !key.trim() : !key.trim()) || key.includes("\0")) {
      invalid(location, "invalid empty or NUL-containing key");
    }
    if (allowedKeys && !allowedKeys.includes(key)) invalid(location, `unknown key ${JSON.stringify(key)}`);
  }
  return result;
}

function target(value: unknown, location: string): string {
  if (typeof value !== "string" || !value.trim()) invalid(location, "expected a group name");
  return value;
}

function targets(value: unknown, location: string, allowEmptyKey = false): Rules<string> {
  return new Map(entries(value, location, undefined, allowEmptyKey).map(([pattern, name]) => [pattern, target(name, `${location}.${pattern}`)]));
}

function pathGlobSubstitution(value: string, location: string, source: string): string {
  if (!value) invalid(location, `${source} is unset or empty`);
  const path = value.split(sep).join("/");
  // Node's POSIX glob matcher cannot reliably quote arbitrary path text.
  if (/[\\*?\[\]{}(),!+@]/.test(path)) invalid(location, `${source} contains glob metacharacters`);
  return path;
}

function expandPathGlob(pattern: string, location: string, allowedEnvironmentVariables?: ReadonlySet<string>): string {
  const expandHome = pattern === "~" || pattern.startsWith("~/");
  const suffix = (expandHome ? pattern.slice(1) : pattern).replace(/\$\{([A-Za-z_][A-Za-z0-9_]*)\}/g,
    (_, name: string) => {
      if (!allowedEnvironmentVariables?.has(name)) invalid(location, `environment variable ${name} is not allowed in path globs`);
      const value = process.env[name] ?? "";
      if (/[\x00-\x1f\x7f]/.test(value)) invalid(location, `environment variable ${name} contains control characters`);
      return pathGlobSubstitution(value, location, `environment variable ${name}`);
    });
  const home = expandHome ? pathGlobSubstitution(homedir(), location, "home directory") : "";
  return home.endsWith("/") && suffix.startsWith("/") ? home + suffix.slice(1) : home + suffix;
}

function matchesToolSelector(tool: string, pattern: string): boolean {
  return pattern === "" || posix.matchesGlob(tool, pattern);
}

function hasPathSelector(pattern: string) {
  return [...fileTools, ...searchTools].some((tool) => matchesToolSelector(tool, pattern));
}

function supportsPassSelector(pattern: string): boolean {
  return sandboxTools.has(pattern);
}

function toolValue(value: unknown, pattern: string, location: string, allowedEnvironmentVariables: ReadonlySet<string>): ToolRule {
  if (!isRecord(value)) {
    const destination = target(value, location);
    if (destination === "pass" && !supportsPassSelector(pattern)) {
      invalid(location, `pass requires a tool with a supported sandbox route, not ${JSON.stringify(pattern)}`);
    }
    return destination;
  }
  const hasPaths = hasPathSelector(pattern);
  const hasCommands = [...commandTools].some((tool) => matchesToolSelector(tool, pattern));
  const hasSource = matchesToolSelector("codemode", pattern);
  if (!hasPaths && !hasCommands && !hasSource) {
    invalid(location, "object rules must match at least one path, command, or source tool");
  }
  const raw = targets(value, location, true);
  if (!supportsPassSelector(pattern)) {
    for (const [argument, destination] of raw) {
      if (destination === "pass") {
        invalid(`${location}.${argument}`, `pass requires a tool with a supported sandbox route, not ${JSON.stringify(pattern)}`);
      }
    }
  }
  const paths = hasPaths ? [...raw].map(([glob, name]): [string, string] =>
    [glob === "" ? "" : expandPathGlob(glob, location, allowedEnvironmentVariables), name]) : undefined;
  return { raw, paths };
}

export function emptySessionRules(cwd: string): SessionRules {
  return { cwd, tools: [], filesystem: [], network: [], unixSockets: [], unauthenticatedSocksProxy: [] };
}

function sessionAction(value: unknown): value is SessionAction {
  return value === "allow" || value === "deny" || value === "pass";
}

function validPattern(value: unknown): value is string {
  return typeof value === "string" && Boolean(value.trim()) && !value.includes("\0");
}

function validSessionPathGlob(pattern: unknown, expanded: unknown): boolean {
  if (!validPattern(pattern) || !validPattern(expanded)) return false;
  try { return expandPathGlob(pattern, "Session rule") === expanded; }
  catch { return false; }
}

function supportsArgumentSelector(pattern: string): boolean {
  return hasPathSelector(pattern) || [...commandTools, "codemode"].some((tool) => matchesToolSelector(tool, pattern));
}

function uniqueEntries(value: unknown, valid: (entry: unknown[]) => boolean): boolean {
  if (!Array.isArray(value)) return false;
  const seen = new Set<string>();
  for (const entry of value) {
    if (!Array.isArray(entry) || !validPattern(entry[0]) || seen.has(entry[0]) || !valid(entry)) return false;
    seen.add(entry[0]);
  }
  return true;
}

export function isSessionRules(value: unknown): value is SessionRules {
  return isRecord(value) && typeof value.cwd === "string" && isAbsolute(value.cwd) && !value.cwd.includes("\0") &&
    uniqueEntries(value.tools, ([pattern, rule, ...rest]) => !rest.length && typeof pattern === "string" && (
      (sessionAction(rule) && (rule !== "pass" || supportsPassSelector(pattern))) || (supportsArgumentSelector(pattern) &&
        Array.isArray(rule) && rule.length > 0 && uniqueEntries(rule, ([argument, action, pathPattern, ...extra]) => !extra.length &&
          sessionAction(action) && (action !== "pass" || supportsPassSelector(pattern)) &&
          (hasPathSelector(pattern) ? validSessionPathGlob(argument, pathPattern) : pathPattern === undefined))))) &&
    uniqueEntries(value.filesystem, ([pattern, action, ...rest]) => !rest.length && typeof pattern === "string" &&
      sandboxFilesystemPattern(pattern) === pattern && (sessionAction(action) || isReadOnlyAction(action)) &&
      !resourceActionError("filesystem", pattern, action)) &&
    (value.filesystemSubtrees === undefined || (Array.isArray(value.filesystemSubtrees) &&
      new Set(value.filesystemSubtrees).size === value.filesystemSubtrees.length &&
      value.filesystemSubtrees.every((pattern) => typeof pattern === "string" && !isSandboxGlob(pattern) &&
        (value.filesystem as SessionRules["filesystem"]).some(([key]) => key === pattern)))) &&
    (["network", "unixSockets", "unauthenticatedSocksProxy"] as const).every((kind) =>
      uniqueEntries(value[kind], ([pattern, action, ...rest]) => !rest.length && typeof pattern === "string" &&
        resourcePattern(kind, pattern) === pattern && sessionAction(action) && !resourceActionError(kind, pattern, action)));
}

function formatSessionRuleToken(value: string): string {
  return /[\s,"']/u.test(value) ? JSON.stringify(value) : value;
}

function formatSessionRuleMessage(scope: string, targets: string[], action: string): string {
  const noun = targets.length > 1 ? "rules" : "rule";
  const target = targets.length ? ` ${targets.map(formatSessionRuleToken).join(", ")}` : "";
  return `Permission ${noun} updated for this session: ${scope}${target} -> ${action}.`;
}

export function applySessionRuleUpdate(current: SessionRules, [kind, second, third, ...patterns]: string[]): { rules: SessionRules; message: string } {
  const at = "Session rule";
  const [action, selector] = kind === "sandbox" ? [third, second] : [second, third];
  if (!validPattern(selector) || !patterns.every(validPattern)) invalid(at, "expected non-empty patterns without NUL characters");
  if (kind === "tool" && sessionAction(action)) {
    if (action === "pass" && !supportsPassSelector(selector)) {
      invalid(at, `pass requires a tool with a supported sandbox route, not ${JSON.stringify(selector)}`);
    }
    const tools = new Map(current.tools);
    const targets: string[] = [];
    if (!patterns.length) tools.set(selector, action);
    else {
      if (!supportsArgumentSelector(selector)) invalid(at, "object rules must match at least one path, command, or source tool");
      const previous = tools.get(selector);
      const values = new Map((Array.isArray(previous) ? previous : []).map((entry) => [entry[0], entry]));
      const hasPaths = hasPathSelector(selector);
      const seen = new Set<string>();
      for (const pattern of patterns) {
        values.set(pattern, hasPaths ? [pattern, action, expandPathGlob(pattern, at)] : [pattern, action]);
        seen.add(pattern);
      }
      targets.push(...seen);
      tools.set(selector, [...values.values()]);
    }
    return {
      rules: { ...current, tools: [...tools] },
      message: formatSessionRuleMessage(`tool ${formatSessionRuleToken(selector)}`, targets, action),
    };
  }
  if (kind === "sandbox" && patterns.length && selector === "filesystem" && (sessionAction(action) || isReadOnlyAction(action))) {
    const rules = new Map(current.filesystem);
    const subtrees = new Set(current.filesystemSubtrees);
    const targets = new Map<string, string>();
    for (const pattern of patterns) {
      const normalized = sandboxFilesystemPattern(pattern);
      if (normalized === undefined) invalid(at, `unsupported filesystem pattern ${JSON.stringify(pattern)}`);
      const error = resourceActionError("filesystem", normalized, action);
      if (error) invalid(at, error);
      rules.set(normalized, action);
      const subtree = !isSandboxGlob(normalized) && pattern.endsWith("/**");
      if (subtree) subtrees.add(normalized);
      else subtrees.delete(normalized);
      let display = normalized;
      if (subtree) display = normalized === "/" ? "/**" : `${normalized}/**`;
      targets.set(normalized, display);
    }
    return {
      rules: { ...current, filesystem: [...rules], filesystemSubtrees: [...subtrees] },
      message: formatSessionRuleMessage("sandbox filesystem", [...targets.values()], action),
    };
  }
  if (kind === "sandbox" && selector === "unixSockets" && isReadOnlyAction(action)) {
    invalid(at, `Unix socket access cannot be restricted to read-only; ${action} is only valid for sandbox filesystem rules`);
  }
  if (kind === "sandbox" && patterns.length &&
      (selector === "network" || selector === "unixSockets" || selector === "unauthenticatedSocksProxy") && sessionAction(action)) {
    const rules = new Map(current[selector]);
    const targets = new Set<string>();
    for (const pattern of patterns) {
      if (selector === "unauthenticatedSocksProxy" && environmentVariablePattern.test(pattern)) {
        invalid(at, "runtime endpoint variables require an allowlisted config group; use a literal listener endpoint or glob in session rules");
      }
      const normalized = resourcePattern(selector, pattern);
      if (normalized === undefined) invalid(at, resourcePatternError(selector, pattern));
      const error = resourceActionError(selector, normalized, action);
      if (error) invalid(at, error);
      rules.set(normalized, action);
      targets.add(normalized);
    }
    return {
      rules: { ...current, [selector]: [...rules] },
      message: formatSessionRuleMessage(`sandbox ${selector}`, [...targets], action),
    };
  }
  invalid(at, "expected tool allow|deny|pass <tool-pattern> [<argument-pattern> ...], sandbox filesystem allow|allowRead|deny|pass|passRead <path-pattern> ..., or sandbox network|unixSockets|unauthenticatedSocksProxy allow|deny|pass <pattern> ...");
}

export function updateSessionRules(current: SessionRules, words: string[]): SessionRules {
  return applySessionRuleUpdate(current, words).rules;
}

function sessionToolConfig(session: SessionRules): Pick<Config, "groups" | "defaultGroup"> {
  const tools = new Map<string, ToolRule>();
  for (const [selector, rule] of session.tools) {
    if (typeof rule === "string") tools.set(selector, rule);
    else {
      const paths = new Map<string, string>();
      for (const [, action, pattern] of rule) if (pattern !== undefined && !paths.has(pattern)) paths.set(pattern, action);
      tools.set(selector, { raw: new Map(rule.map(([pattern, action]) => [pattern, action])), paths: [...paths] });
    }
  }
  return { defaultGroup: "default", groups: new Map([["default", { tools, sandbox: emptySandbox() }]]) };
}

function parseConfig(value: unknown, global: boolean, inherited?: Config["groups"]): Config {
  const shipped = value === defaultConfig;
  const keys = ["groups", "defaultGroup"];
  if (global) keys.push("allowProjectPolicyLooseningGlobal", "approvalTimeoutMs");
  const root = new Map(entries(value, "config", keys));
  const timeout = root.has("approvalTimeoutMs") ? root.get("approvalTimeoutMs") : defaultConfig.approvalTimeoutMs;
  if (typeof timeout !== "number" || !Number.isInteger(timeout) || timeout < 0 || timeout > 2_147_483_647) {
    invalid("config.approvalTimeoutMs", "expected an integer from 0 to 2147483647");
  }
  const allowProjectPolicyLooseningGlobal = root.get("allowProjectPolicyLooseningGlobal") ?? defaultConfig.allowProjectPolicyLooseningGlobal;
  if (root.has("allowProjectPolicyLooseningGlobal") && typeof root.get("allowProjectPolicyLooseningGlobal") !== "boolean") {
    invalid("config.allowProjectPolicyLooseningGlobal", "expected a boolean");
  }
  const groups = new Map(inherited);
  for (const [name, definition] of root.has("groups") ? entries(root.get("groups"), "groups") : []) {
    const location = `groups.${name}`;
    if (name === "*" || name === "**") invalid(location, "wildcard fallback keys cannot be group names");
    if (isReadOnlyAction(name)) invalid(location, `${name} is a reserved filesystem action`);
    if (groups.has(name)) invalid(location, `cannot redefine group ${JSON.stringify(name)}`);
    if (isAction(name)) invalid(location, "built-in terminal actions cannot be declared as groups");
    const group = new Map(entries(definition, location, ["tools", "sandbox", "userShell", "allowedEnvironmentVariables"]));
    const allowedEnvironmentVariables = new Set<string>();
    if (group.has("allowedEnvironmentVariables")) {
      const allowed = group.get("allowedEnvironmentVariables");
      if (!Array.isArray(allowed) || !allowed.every((name) => typeof name === "string" && environmentName.test(name))) {
        invalid(`${location}.allowedEnvironmentVariables`, "expected an array of shell environment variable names");
      }
      for (const name of allowed) allowedEnvironmentVariables.add(name);
    }
    const value = group.get("tools");
    const toolsLocation = `${location}.tools`;
    const tools = new Map<string, ToolRule>(group.has("tools") ? entries(value, toolsLocation, undefined, true).map(([pattern, rule]) =>
      [pattern, toolValue(rule, pattern, `${toolsLocation}.${pattern}`, allowedEnvironmentVariables)]) : []);
    const userShell = group.has("userShell") ? target(group.get("userShell"), `${location}.userShell`) : undefined;
    const sandbox = emptySandbox();
    const filesystemSubtrees = new Set<string>();
    let unixSocketsWildcard: Action | undefined;
    if (group.has("sandbox")) {
      const sandboxLocation = `${location}.sandbox`;
      const sandboxValue = group.get("sandbox");
      const applySandboxString = (kind: Resource, destination: string, at: string) => {
        if (isReadOnlyAction(destination)) {
          if (kind !== "filesystem") invalid(at, `${destination} is a reserved filesystem action`);
          sandbox.filesystem.set("/", destination);
        } else if (isAction(destination)) {
          if (kind === "network") sandbox.network.set("*", destination);
          else if (kind === "filesystem") sandbox.filesystem.set("/", destination);
          else if (kind === "unauthenticatedSocksProxy") sandbox.unauthenticatedSocksProxy.set("127.0.0.1:*", destination);
          else unixSocketsWildcard = destination;
        } else {
          sandbox[kind].set("", destination);
        }
      };
      if (isRecord(sandboxValue)) {
        const sections = new Map(entries(sandboxValue, sandboxLocation, [...resources]));
        for (const kind of resources) {
          if (!sections.has(kind)) continue;
          const at = `${sandboxLocation}.${kind}`;
          const sectionValue = sections.get(kind);
          if (isRecord(sectionValue)) {
            for (const [pattern, destination] of targets(sectionValue, at, true)) {
              if (pattern === "") {
                sandbox[kind].set("", destination);
                continue;
              }
              const variable = environmentVariablePattern.exec(pattern)?.[1];
              const socketVariable = shipped && name === "default" && kind === "unixSockets" ? variable : undefined;
              const socksVariable = kind === "unauthenticatedSocksProxy" ? variable : undefined;
              if (socketVariable && !allowedEnvironmentVariables.has(socketVariable)) {
                invalid(at, `environment variable ${socketVariable} is not allowed for optional socket rules`);
              }
              if (socksVariable && (socksVariable !== socksEndpointVariable || !allowedEnvironmentVariables.has(socksVariable))) {
                invalid(at, `runtime endpoint variable ${socksVariable} is not allowed for unauthenticatedSocksProxy rules`);
              }
              const optionalSocket = socketVariable !== undefined;
              const normalized = optionalSocket || socksVariable ? pattern : resourcePattern(kind, pattern);
              if (normalized === undefined) invalid(at, resourcePatternError(kind, pattern));
              const error = optionalSocket ? undefined : resourceActionError(kind, normalized, destination);
              if (error) invalid(at, error);
              if (sandbox[kind].has(normalized)) invalid(at, `duplicate pattern ${JSON.stringify(pattern)}`);
              sandbox[kind].set(normalized, destination);
              if (kind === "filesystem" && !isSandboxGlob(normalized) && pattern.endsWith("/**")) filesystemSubtrees.add(normalized);
            }
          } else {
            applySandboxString(kind, target(sectionValue, at), at);
          }
        }
      } else {
        const destination = target(sandboxValue, sandboxLocation);
        if (isReadOnlyAction(destination)) invalid(sandboxLocation, `${destination} is a reserved filesystem action`);
        for (const kind of resources) applySandboxString(kind, destination, sandboxLocation);
      }
    }
    groups.set(name, { tools, sandbox, userShell, unixSocketsWildcard, filesystemSubtrees });
  }

  const defaultGroup = root.has("defaultGroup") ? target(root.get("defaultGroup"), "config.defaultGroup") : undefined;
  if (isReadOnlyAction(defaultGroup)) invalid("config.defaultGroup", `${defaultGroup} is a reserved filesystem action`);
  if (defaultGroup !== undefined && !groups.has(defaultGroup)) invalid("config.defaultGroup", `unknown group ${JSON.stringify(defaultGroup)}`);

  const visiting = new Set<string>();
  const visited = new Set(inherited?.keys());
  function visit(name: string): void {
    if (isTerminalAction(name) || visited.has(name)) return;
    if (visiting.has(name)) invalid("groups", `cycle involving ${JSON.stringify(name)}`);
    const group = groups.get(name);
    if (!group) invalid("groups", `unknown group ${JSON.stringify(name)}`);
    visiting.add(name);
    for (const [, rule] of group.tools) {
      if (typeof rule === "string") visit(rule);
      else for (const next of rule.raw.values()) visit(next);
    }
    if (group.userShell !== undefined) visit(group.userShell);
    for (const rules of Object.values(group.sandbox)) for (const next of rules.values()) visit(next);
    visiting.delete(name);
    visited.add(name);
  }
  for (const name of groups.keys()) visit(name);
  return { defaultGroup, groups, allowProjectPolicyLooseningGlobal: allowProjectPolicyLooseningGlobal === true,
    approvalTimeoutMs: timeout };
}

function globRank(pattern: string): readonly [number, number, number] {
  let globstars = 0;
  let wildcards = 0;
  let literals = 0;
  // Count common glob operators without changing Node's matching semantics.
  const tokens = /\\[\s\S]|\[(?:\\[\s\S]|[^\]\\])+\]|[?*+@!]\(|\{[^{}]*(?:,|\.\.)[^{}]*\}|\*\*|[\s\S]/gu;
  for (const match of pattern.matchAll(tokens)) {
    const [token] = match;
    const end = match.index + token.length;
    if (token === "**" && (match.index === 0 || pattern[match.index - 1] === "/") &&
      (end === pattern.length || pattern[end] === "/")) {
      globstars++;
    } else if (token.startsWith("\\")) {
      literals++;
    } else if (token === "**") {
      wildcards += 2;
    } else if (token === "*" || token === "?" || (token.length > 1 && /^[\[{@!?+*]/.test(token))) {
      wildcards++;
    } else {
      literals++;
    }
  }
  return [globstars, wildcards, -literals];
}

type Specificity = readonly number[];
const builtinOrigin = 0;
const globalOrigin = 1;
const projectOrigin = 2;
const sessionOrigin = 3;
type Origin = typeof builtinOrigin | typeof globalOrigin | typeof projectOrigin | typeof sessionOrigin;
type RankedDecision = { action: ResolvedAction; specificity: Specificity; origin: Origin };
const actionPriority: Record<ResolvedAction, number> = { deny: 0, ask: 1, pass: 2, passRead: 2, allowRead: 3, allow: 3 };

function compareSpecificity(a: Specificity, b: Specificity): number {
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    if ((a[i] ?? 0) !== (b[i] ?? 0)) return (a[i] ?? 0) - (b[i] ?? 0);
  }
  return 0;
}

function compareDecisions(a: RankedDecision, b: RankedDecision, preferProject: boolean): number {
  const project = Number(b.origin === projectOrigin) - Number(a.origin === projectOrigin);
  const action = actionPriority[a.action] - actionPriority[b.action];
  return compareSpecificity(a.specificity, b.specificity) || (preferProject ? project : 0) ||
    action || b.origin - a.origin;
}

const exactSpecificity: Specificity = [0];
const globSpecificity = (pattern: string): Specificity => [1, ...globRank(pattern)];
const unconditionalSpecificity = [2] as const;
function matches<T>(rules: Rules<T>, value: string, applicable: (rule: T) => boolean = () => true,
  fallback: (pattern: string, rule: T) => boolean = () => false,
  fallbackSpecificity: Specificity = globSpecificity("**")) {
  return [...rules].flatMap(([pattern, rule]) => {
    if (!applicable(rule)) return [];
    if (fallback(pattern, rule)) return [{ rule, specificity: fallbackSpecificity }];
    if (pattern === value) return [{ rule, specificity: exactSpecificity }];
    return posix.matchesGlob(value, pattern) ? [{ rule, specificity: globSpecificity(pattern) }] : [];
  }).sort((a, b) => compareSpecificity(a.specificity, b.specificity));
}

function shippedPathMatcher(cwd: string, tool: string, input: Record<string, unknown>): ReturnType<typeof pathGlobMatcher> {
  const subject = pathSubject(tool, input);
  if (!subject || !subject.trim() || subject.includes("\0")) return { valid: false };
  let spellings: string[];
  try {
    spellings = [nativePathSpelling(subject) || ".", ...nativePathVariants(cwd, subject, tool === "read")];
  } catch {
    return { valid: false };
  }
  // Companion tools may interpret the argument relative to the workspace
  // without applying Pi's native normalization.
  if (tool === "fffind" || tool === "ffgrep") spellings.push(subject);
  const matchers = [...new Set(spellings)].map((path) => pathGlobMatcher(cwd, path, { literalSubtrees: true }));
  if (!matchers.every((matcher) => matcher.valid)) return { valid: false };
  return { valid: true, match(pattern, ruleCwd) {
    const matches = matchers.map((matcher) => matcher.match(pattern, ruleCwd));
    const direct = matches.every(({ direct }) => direct);
    return { direct, linked: !direct && matches.every(({ direct, linked }) => direct || linked) };
  } };
}

type GroupOrigins = ReadonlyMap<Group, Origin>;
type ToolSelection = { decision?: RankedDecision; safetyDeny: boolean; sandboxGroups: string[] };

function resolveTools(config: Pick<Config, "groups" | "defaultGroup"> | undefined, tool: string, input: Record<string, unknown>,
  cwd: string, origins: GroupOrigins, preferProject: boolean, session?: SessionRules): ToolSelection {
  const entry = config?.defaultGroup;
  const sandboxGroups = new Set<string>();
  const hasPath = supportsPathRules(tool);
  const hasSource = tool === "codemode";
  const hasSubject = hasPath || hasSource || commandTools.has(tool);
  const subject = hasPath ? pathSubject(tool, input) : hasSource ? input.code : input.command;
  let matcher: ReturnType<typeof pathGlobMatcher> | undefined;
  let shippedMatcher: ReturnType<typeof pathGlobMatcher> | undefined;
  function matcherFor(group: Group) {
    if (group === builtinEntry) return shippedMatcher ??= shippedPathMatcher(cwd, tool, input);
    if (typeof subject !== "string" || !subject || subject.includes("\0")) return { valid: false } as const;
    return matcher ??= pathGlobMatcher(cwd, subject);
  }
  const toolRules = (group: Group) => matches(group.tools, tool, (rule) => hasSubject || typeof rule === "string",
    (pattern) => pattern === "");
  let safetyDeny = false;
  type Target = { name: string; specificity: Specificity; alias?: boolean };
  function toolTargets(group: Group, rule: ToolRule): Target[] {
    if (typeof rule === "string") return [{ name: rule, specificity: unconditionalSpecificity }];
    if (hasSource) {
      const matched: Target[] = [];
      if (typeof subject === "string" && subject !== "") {
        const name = rule.raw.get(subject);
        if (name !== undefined) matched.push({ name, specificity: exactSpecificity });
      }
      const fallback = rule.raw.get("");
      if (fallback !== undefined) matched.push({ name: fallback, specificity: unconditionalSpecificity });
      return matched;
    }
    if (!hasPath) {
      if (typeof subject !== "string") {
        const fallback = rule.raw.get("");
        return fallback === undefined ? [] : [{ name: fallback, specificity: unconditionalSpecificity }];
      }
      return matches(rule.raw, subject, undefined, (pattern) => pattern === "", unconditionalSpecificity)
        .map(({ rule, specificity }) => ({ name: rule, specificity }));
    }
    if (!rule.paths?.length) return [];
    const matcher = matcherFor(group);
    if (!matcher.valid) {
      // An invalid argument cannot fall through a reachable path restriction.
      if (rule.paths.some(([, name]) => potentialRestriction(name))) safetyDeny = true;
      return [];
    }
    return [...rule.paths].flatMap(([pattern, name]) => {
      if (pattern === "") return [{ name, alias: false, specificity: unconditionalSpecificity }];
      const { direct, linked } = matcher.match(pattern, session?.cwd);
      const exact = session ? pattern === subject && (session.cwd === cwd || isAbsolute(pattern)) :
        !/[*?\[\]{}()]/.test(pattern) || pattern === subject;
      return direct || linked ? [{ name, alias: !direct, specificity: exact ? exactSpecificity : globSpecificity(pattern) }] : [];
    }).sort((a, b) => compareSpecificity(a.specificity, b.specificity));
  }
  const restrictions = new Map<string, boolean>();
  function potentialRestriction(name: string): boolean {
    if (isTerminalAction(name)) return name === "deny" || name === "ask";
    const cached = restrictions.get(name);
    if (cached !== undefined) return cached;
    const group = config?.groups.get(name);
    const result = group !== undefined && toolRules(group).some(({ rule }) => typeof rule === "string"
      ? potentialRestriction(rule) : rule.paths !== undefined && rule.paths.some(([, name]) => potentialRestriction(name)));
    restrictions.set(name, result);
    return result;
  }
  type ToolDecisions = { decision?: RankedDecision; strictDecision?: RankedDecision };
  // A group may be reachable through both direct and linked argument matches.
  // Memoize them separately so a named reference cannot erase link provenance.
  const directGroups = new Map<string, ToolDecisions>();
  const linkedGroups = new Map<string, ToolDecisions>();
  let bestStrictDirect: RankedDecision | undefined;
  let matchedLink = false;
  function best(previous: RankedDecision | undefined, next: RankedDecision | undefined, preferProject: boolean) {
    return next && (!previous || (!session && compareDecisions(next, previous, preferProject) < 0)) ? next : previous;
  }
  function choose(name: string, overlay: boolean, throughLink = false): ToolDecisions | undefined {
    const cache = throughLink ? linkedGroups : directGroups;
    if (cache.has(name)) return cache.get(name);
    const group = config?.groups.get(name);
    if (!group) return;
    const origin = session ? sessionOrigin : origins.get(group)!;
    if (overlay && (group.userShell !== undefined || group.unixSocketsWildcard !== undefined || resources.some((kind) => group.sandbox[kind].size))) sandboxGroups.add(name);
    const selected: ToolDecisions = {};
    for (const { rule, specificity: selector } of toolRules(group)) {
      const targets = toolTargets(group, rule);
      const decisions = targets.map(({ name: target, specificity: argument, alias }) => {
        const linked = throughLink || alias === true;
        matchedLink ||= linked;
        if (!isTerminalAction(target)) return choose(target, true, linked);
        // Pad the selector so argument rank is compared only after the whole selector rank.
        const specificity = [selector[0], selector[1] ?? 0, selector[2] ?? 0, selector[3] ?? 0, ...argument];
        const decision = { action: target, specificity, origin };
        if (linked) safetyDeny ||= target === "deny";
        else bestStrictDirect = best(bestStrictDirect, decision, false);
        return { decision, strictDecision: decision };
      });
      // The independent alias guard must not use the project preference.
      if (targets.some(({ alias }) => alias)) {
        const ordinary = targets.findIndex(({ alias }) => !alias);
        safetyDeny ||= ordinary !== -1 && decisions[ordinary]?.strictDecision?.action === "deny";
      }
      for (const next of decisions) {
        selected.decision = best(selected.decision, next?.decision, preferProject);
        selected.strictDecision = best(selected.strictDecision, next?.strictDecision, false);
      }
    }
    cache.set(name, selected);
    return selected;
  }
  const decision = entry === undefined ? undefined : choose(entry, false)?.decision;
  safetyDeny ||= matchedLink && bestStrictDirect?.action === "deny";
  return { decision, safetyDeny, sandboxGroups: [...sandboxGroups] };
}

export function supportsPathRules(tool: string): boolean {
  return fileTools.has(tool) || searchTools.has(tool);
}

export function pathSubject(tool: string, input: Record<string, unknown>): string | undefined {
  const { path } = input;
  if (tool === "fff-multi-grep") return ".";
  if (searchTools.has(tool) && (path === undefined || path === "")) return ".";
  return typeof path === "string" ? path : undefined;
}

const builtinConfig = parseConfig(defaultConfig, true);
const builtinEntry = builtinConfig.groups.get("default")!;

function isMissing(error: unknown): boolean {
  return isRecord(error) && error.code === "ENOENT";
}

function parseConfigSource(source: string, global: boolean, inherited: Config["groups"]): Config {
  const value: unknown = JSON.parse(source);
  // JSON.parse discards duplicate keys. Look at decoded member names in the
  // root and groups objects before accepting the parsed configuration.
  const stack: { location?: string; keys: Set<string>; key?: string }[] = [];
  for (const [token, member] of source.matchAll(/("(?:\\[\s\S]|[^"\\])*")[\t\n\r ]*:|"(?:\\[\s\S]|[^"\\])*"|[{}\[\]]/g)) {
    const parent = stack.at(-1);
    if (token === "{" || token === "[") {
      const location = token !== "{" ? undefined : !parent ? "config" : parent.location === "config" && parent.key === "groups" ? "groups" : undefined;
      stack.push({ location, keys: new Set() });
    } else if (token === "}" || token === "]") stack.pop();
    else if (member !== undefined && parent?.location !== undefined) {
      const key = JSON.parse(member) as string;
      if (parent.keys.has(key)) invalid(parent.location, `duplicate key ${JSON.stringify(key)}`);
      parent.keys.add(key);
      parent.key = key;
    }
  }
  return parseConfig(value, global, inherited);
}

function readConfig(path: string, global: boolean, inherited: Config["groups"]): Config | undefined {
  try {
    let source: string;
    try {
      source = readFileSync(path, "utf8");
    } catch (error) {
      if (isMissing(error)) {
        try {
          lstatSync(path); // A dangling config symlink is not a missing config.
        } catch (statError) {
          if (isMissing(statError)) return;
          throw statError;
        }
      }
      throw error;
    }
    return { ...parseConfigSource(source, global, inherited), sourceDigest: createHash("sha256").update(source).digest("hex") };
  } catch (error) {
    throw new Error(`${path}: ${error instanceof Error ? error.message : String(error)}`);
  }
}

function sandboxPolicy(cwd: string, groups: Config["groups"], origins: GroupOrigins, entries: string[],
  preferProject: boolean, session?: SessionRules): SandboxPolicy {
  const sessionFilesystem = new Map<string, string>(session?.filesystem);
  const sessionNetwork = new Map<string, string>(session?.network);
  const sessionUnixSockets = new Map<string, string>(session?.unixSockets);
  const sessionSocks = new Map<string, string>(session?.unauthenticatedSocksProxy);
  const sessionGroup: Group = { tools: new Map(), filesystemSubtrees: new Set(session?.filesystemSubtrees),
    sandbox: { filesystem: sessionFilesystem, network: sessionNetwork, unixSockets: sessionUnixSockets, unauthenticatedSocksProxy: sessionSocks } };
  const roots = [...new Set(entries)].map((name) => groups.get(name)!);
  type ResourceCandidate = { name: string; specificity: Specificity; uncertain?: true; exactLiteral?: boolean; pattern?: string };
  type ResourceCandidates = (rules: Rules<string>, subtrees?: ReadonlySet<string>, unixSocketsWildcard?: Action) => ResourceCandidate[];
  type Access = "read" | "write";
  type RuleSelector = readonly [group: string | null, pattern: string];
  type ResourceDecision = RankedDecision & { exactLiteral?: boolean; selectors?: readonly RuleSelector[] };
  const groupNames = new Map([...groups].map(([name, group]) => [group, name]));
  const permits = (action: ResolvedAction | undefined) => action === "allow" || action === "pass";
  function bestResource(selected: ResourceDecision | undefined, decision: ResourceDecision): ResourceDecision {
    if (!selected) return decision;
    const best = compareDecisions(decision, selected, preferProject) < 0 ? decision : selected;
    // Equal-specificity, nonliteral asks cannot prove an exact-file grant.
    if (selected.action === "ask" && decision.action === "ask" &&
        compareSpecificity(selected.specificity, decision.specificity) === 0 &&
        (!selected.exactLiteral || !decision.exactLiteral)) return { ...best, exactLiteral: false };
    return best;
  }
  function resourceResolver(kind: Resource, candidates: ResourceCandidates, access: Access) {
    const cache = [new Map<Group, ResourceDecision | undefined>(), new Map<Group, ResourceDecision | undefined>()];
    function resolve(group: Group, uncertain = false): ResourceDecision | undefined {
      const seen = cache[Number(uncertain)];
      if (seen.has(group)) return seen.get(group);
      let selected: ResourceDecision | undefined;
      for (const next of candidates(group.sandbox[kind], group.filesystemSubtrees, group.unixSocketsWildcard)) {
        const decision = target(group, next, uncertain);
        if (decision) selected = bestResource(selected, decision);
      }
      seen.set(group, selected);
      return selected;
    }
    function target(group: Group, next: ResourceCandidate, uncertain = false): ResourceDecision | undefined {
      const { name, specificity, exactLiteral, pattern } = next;
      uncertain ||= next.uncertain === true;
      const origin = group === sessionGroup ? sessionOrigin : origins.get(group)!;
      const action: ResolvedAction | undefined = kind === "filesystem" && isReadOnlyAction(name)
        ? (access === "read" ? (name === "allowRead" ? "allow" : "pass") : "deny")
        : isTerminalAction(name) ? name : undefined;
      const selector: RuleSelector | undefined = pattern === undefined ? undefined : [groupNames.get(group) ?? null, pattern];
      if (action) return uncertain && permits(action) ? undefined : {
        action, origin, specificity, exactLiteral: !uncertain && exactLiteral, selectors: selector && [selector],
      };
      const named = groups.get(name);
      const decision = named && resolve(named, uncertain);
      if (!decision) return;
      if (!selector && !(decision.exactLiteral && !exactLiteral)) return decision;
      return { ...decision, exactLiteral: decision.exactLiteral && exactLiteral,
        selectors: selector && decision.selectors ? [selector, ...decision.selectors] : decision.selectors };
    }
    return { resolve, target };
  }
  function decideResource(kind: Resource, candidates: ResourceCandidates, access: Access): ResourceDecision | undefined {
    const { resolve } = resourceResolver(kind, candidates, access);
    const override = resolve(sessionGroup);
    if (override) return override;
    let selected: ResourceDecision | undefined;
    for (const group of roots) {
      const decision = resolve(group);
      if (decision) selected = bestResource(selected, decision);
    }
    return selected;
  }
  function decide(kind: Resource, candidates: ResourceCandidates, access: Access = "read"): ResolvedAction | undefined {
    return decideResource(kind, candidates, access)?.action;
  }
  function reachesGroup(kind: Resource, sought: Group, candidates: ResourceCandidates): boolean {
    const visited = new Set<Group>();
    function visit(group: Group): boolean {
      if (group === sought) return true;
      if (visited.has(group)) return false;
      visited.add(group);
      return candidates(group.sandbox[kind], group.filesystemSubtrees, group.unixSocketsWildcard).some(({ name, uncertain }) => {
        const target = groups.get(name);
        return !uncertain && target !== undefined && visit(target);
      });
    }
    return roots.some(visit);
  }
  function resourcePatterns(kind: Resource, follow?: (pattern: string, rules: Rules<string>) => boolean) {
    const result: [pattern: string, group: Group, subtree: boolean][] = [];
    const visited = new Set<Group>();
    function collect(group: Group) {
      if (visited.has(group)) return;
      visited.add(group);
      const rules = group.sandbox[kind];
      for (const [pattern, next] of rules) {
        result.push([pattern, group, kind === "filesystem" && group.filesystemSubtrees?.has(pattern) === true]);
        const named = groups.get(next);
        if (named && (!follow || follow(pattern, rules))) collect(named);
      }
    }
    for (const group of [sessionGroup, ...roots]) collect(group);
    return result;
  }
  function hostCandidates(host: string): ResourceCandidates {
    return (rules) => [...rules].flatMap(([pattern, name]) => {
      if (pattern === "") return [{ name, pattern, specificity: [2] }];
      if (pattern === "*" || matchesDomain(host, pattern)) {
        return [{ name, pattern, specificity: pattern === host ? exactSpecificity : pattern === "*" ? [2] : [1, -pattern.length] }];
      }
      return [];
    });
  }
  function resolveUserShell(group: Group): RankedDecision | undefined {
    const name = group.userShell;
    if (name === undefined) return;
    if (isTerminalAction(name)) return { action: name, specificity: [], origin: origins.get(group)! };
    const named = groups.get(name);
    return named && resolveUserShell(named);
  }
  let shell: RankedDecision | undefined;
  for (const group of roots) {
    const decision = resolveUserShell(group);
    if (decision && (!shell || compareDecisions(decision, shell, preferProject) < 0)) shell = decision;
  }
  const shellAction: ResolvedAction = shell?.action ?? "pass";
  let paths: Map<string, string[]> | undefined;
  function rulePaths(pattern: string, rules: Rules<string>): string[] {
    const base = rules === sessionFilesystem || rules === sessionUnixSockets ? session!.cwd : cwd;
    paths ??= new Map();
    const key = JSON.stringify([base, pattern]);
    if (!paths.has(key)) {
      const absolute = resolvePath(base, expandHome(pattern));
      if (isSandboxGlob(pattern)) {
        const prefix = sandboxGlobBase(absolute);
        if (!filesystemPattern(prefix) || !unaliasedPath(prefix)) {
          invalid("Sandbox filesystem", `glob requires an unaliased static directory: ${JSON.stringify(pattern)}`);
        }
        paths.set(key, [absolute]);
      } else paths.set(key, filesystemPaths(base, pattern));
    }
    return paths.get(key)!;
  }
  // The shipped root rule is a baseline, not a custom restriction to mount
  // over the filesystem. Keep it below every other built-in root.
  const builtinRoots = builtinEntry.sandbox.filesystem;
  // Only shipped, literal read-only children of a shipped home denial can
  // be re-exposed as exact files by the sandbox compiler.
  const credentialReadExceptions = new Map([...(builtinRoots ?? [])]
    .filter(([pattern, action]) => isReadOnlyAction(action) && pattern.startsWith("~/") && !isSandboxGlob(pattern) &&
      builtinRoots?.get(posix.dirname(pattern)) === "deny")
    .map(([pattern]) => [expandHome(pattern), pattern]));
  const readException = (pattern: string) => credentialReadExceptions.get(expandHome(pattern)) === pattern;
  const builtinHomeDeny = (pattern: string, rules: Rules<string>) =>
    rules === builtinRoots && pattern.startsWith("~/") && rules.get(pattern) === "deny";
  const builtinDarwinTmp = (pattern: string, rules: Rules<string>) =>
    rules === builtinRoots && pattern === "/tmp" && process.platform === "darwin" &&
    filesystemPaths(cwd, "/tmp").includes("/private/tmp") && unaliasedPath("/private/tmp");
  const literalRoots = (exactMacOS = false) => [...new Set(resourcePatterns("filesystem").flatMap(([pattern, group]) => {
    const rules = group.sandbox.filesystem;
    const destination = rules.get(pattern)!;
    if (pattern === "") return isTerminalAction(destination) && !isReadOnlyAction(destination) ? ["/"] : [];
    if (isSandboxGlob(pattern) ||
        (pattern === "/" && (isReadOnlyAction(destination) || !isTerminalAction(destination))) ||
        (rules === builtinRoots && readException(pattern) && !unaliasedRegularFile(expandHome(pattern)))) return [];
    const resolved = rulePaths(pattern, rules);
    return exactMacOS && (builtinHomeDeny(pattern, rules) || builtinDarwinTmp(pattern, rules)) ? resolved.filter((path) => unaliasedPath(path)) : resolved;
  }))];
  const blocksReadException = (pattern: string, root: string, path: string) =>
    isWithin(path, root) && (root !== dirname(path) || resolvePath(cwd, expandHome(pattern)) !== root);
  const credentialRoots = () => resourcePatterns("filesystem").some(([, group]) => group === builtinEntry) ? [...builtinRoots]
    .flatMap(([pattern, action]) => action === "deny" ? rulePaths(pattern, builtinRoots) : []) : [];
  function filesystemCandidates(path: string, native: boolean, symbolic: boolean, literalOnly: boolean): ResourceCandidates {
    const subject = symbolic ? sandboxGlobBase(path) : path;
    const match = native ? nativePathMatcher(subject) : (root: string): ReturnType<ReturnType<typeof nativePathMatcher>> => {
      const distance = ancestorDistance(subject, root);
      return distance === undefined ? undefined : { distance };
    };
    return (rules, subtrees) => [...rules].flatMap<ResourceCandidate>(([pattern, name]) => {
      if (pattern === "") return [{ name, specificity: [2] }];
      if (rules === builtinRoots && pattern === "/") return [{ name, specificity: [3] }];
      if (rules === builtinRoots && readException(pattern) &&
          (symbolic || path !== expandHome(pattern) || !unaliasedRegularFile(path))) return [];
      return rulePaths(pattern, rules).flatMap((root) => {
        if (isSandboxGlob(pattern)) {
          if (literalOnly) return [];
          const exactMatch = symbolic ? root === path : sandboxGlobMatcher(root).test(path);
          const denySubtreeMatch = !exactMatch && !symbolic && process.platform === "darwin" &&
            sandboxGlobMatcher(root, { denySubtree: true }).test(path);
          if (!exactMatch && !denySubtreeMatch) return [];
          return [{ name, ...(denySubtreeMatch ? { uncertain: true as const } : {}), specificity: [0, ...globRank(root)] }];
        }
        // An alias of a workspace credential directory does not get to reuse
        // a home exception. Duplicate rules on a canonical root can share it.
        const exception = rules === builtinRoots && name === "deny" && credentialReadExceptions.has(path);
        if (exception && blocksReadException(pattern, root, path)) {
          return [{ name, specificity: [-1] }];
        }
        const result = match(root);
        return result ? [{ name, uncertain: result.uncertain, specificity: [1, result.distance], exactLiteral: !symbolic && root === path && !subtrees?.has(pattern) }] : [];
      });
    });
  }
  function filesystemDecision(path: string, native: boolean, access: Access, symbolic: boolean, literalOnly: boolean) {
    return decideResource("filesystem", filesystemCandidates(path, native, symbolic, literalOnly), access);
  }
  function pathDecision(path: string, native: boolean, access: Access, symbolic = false, literalOnly = false): Action {
    return (filesystemDecision(path, native, access, symbolic, literalOnly)?.action as Action | undefined) ?? "ask";
  }
  function subjectDecision(subjects: string[], native: boolean, access: Access, literalOnly = false): Action {
    const decisions = subjects.map((path) => pathDecision(path, native, access, false, literalOnly));
    if (decisions.includes("deny")) return "deny";
    if (!decisions.length || decisions.includes("ask")) return "ask";
    return decisions.includes("pass") ? "pass" : "allow";
  }
  const socksKind = "unauthenticatedSocksProxy";
  const shippedSocks = builtinEntry.sandbox.unauthenticatedSocksProxy;
  function compiledGlobPatterns(): Set<string> {
    type Scope = { path: string; glob: boolean; base: string };
    const patterns = new Set<string>();
    if (!resourcePatterns("filesystem").some(([pattern]) => isSandboxGlob(pattern))) return patterns;
    function relation(a: Scope, b: Scope): "a" | "b" | "disjoint" | "unknown" {
      if (a.path === b.path) return "a";
      if (!b.glob && isWithin(a.base, b.path)) return "a";
      if (!a.glob && isWithin(b.base, a.path)) return "b";
      if (!nativePathMatcher(a.base)(b.base) && !nativePathMatcher(b.base)(a.base)) return "disjoint";
      return "unknown";
    }
    function record(next: Scope[]) {
      if (!next.some(({ glob }) => glob)) return;
      // One backend pattern must describe the whole intersection.
      const narrow = next.find((part) => next.every((other) => relation(part, other) === "a" || part.path === other.path));
      if (!narrow) {
        const overlap = next.find((part) => next.some((other) => relation(part, other) === "unknown"))!;
        const other = next.find((part) => relation(overlap, part) === "unknown")!;
        invalid("Sandbox filesystem", `cannot compile overlapping named rule patterns ${JSON.stringify(overlap.path)} and ${JSON.stringify(other.path)}`);
      }
      if (narrow.glob) patterns.add(narrow.path);
    }
    function visit(group: Group, scopes: Scope[]) {
      const rules = group.sandbox.filesystem;
      for (const [pattern, name] of rules) {
        if (pattern === "") {
          const target = groups.get(name);
          if (target) visit(target, scopes);
          else record(scopes);
          continue;
        }
        const glob = isSandboxGlob(pattern);
        for (const path of rulePaths(pattern, rules)) {
          const scope = { path, glob, base: glob ? sandboxGlobBase(path) : path };
          if (scopes.some((parent) => relation(scope, parent) === "disjoint")) continue;
          const next = [...scopes, scope];
          const target = groups.get(name);
          if (target) visit(target, next);
          else record(next);
        }
      }
    }
    for (const group of [sessionGroup, ...roots]) visit(group, []);
    return patterns;
  }
  return {
    get userShell(): Exclude<Action, "ask"> {
      const action = requireSupportedAction(shellAction, "userShell");
      if (action === "ask") throw new PolicyConfigurationError("ask is not supported for userShell.");
      return action;
    },
    unixSocketPaths(optionalEnvironment) {
      const kind = "unixSockets";
      const socketRule = (pattern: string, rules: Rules<string>) => {
        const subtree = pattern.endsWith("/**");
        const path = resolvePath(rules === sessionUnixSockets ? session!.cwd : cwd, expandHome(subtree ? pattern.slice(0, -3) : pattern));
        if (!filesystemPattern(path) || path === "/" || !unaliasedPath(path)) {
          invalid("Sandbox Unix sockets", `requires an unaliased path below the filesystem root: ${JSON.stringify(pattern)}`);
        }
        return { path, subtree };
      };
      const shippedRules = builtinEntry.sandbox.unixSockets;
      const optionalRule = (pattern: string, rules: Rules<string>) => rules === shippedRules && environmentVariablePattern.test(pattern);
      const entries = resourcePatterns(kind).flatMap(([pattern, group]) => {
        const rules = group.sandbox[kind];
        return pattern === "" || optionalRule(pattern, rules) ? [] : [socketRule(pattern, rules)];
      });
      const candidates = (path: string, subtree: boolean, optionalPattern?: string): ResourceCandidates => (rules, _subtrees, wildcard) => {
        const match = nativePathMatcher(path);
        const matched: ResourceCandidate[] = [...rules].flatMap(([pattern, name]) => {
          if (optionalRule(pattern, rules)) return pattern === optionalPattern ? [{ name, specificity: exactSpecificity }] : [];
          if (pattern === "") return [{ name, specificity: [2] }];
          const root = socketRule(pattern, rules);
          const result = match(root.path);
          return result && (root.subtree || (!subtree && result.distance === 0))
            ? [{ name, uncertain: result.uncertain, specificity: root.subtree ? [1, result.distance] : exactSpecificity }] : [];
        });
        if (wildcard !== undefined) matched.push({ name: wildcard, specificity: [2] });
        return matched;
      };
      const wildcardCandidates: ResourceCandidates = (rules, _subtrees, wildcard) => {
        const matched: ResourceCandidate[] = [...rules].flatMap(([pattern, name]) =>
          pattern === "" ? [{ name, specificity: [2] }] : []);
        if (wildcard !== undefined) matched.push({ name: wildcard, specificity: [2] });
        return matched;
      };
      const wildcardAction = decide(kind, wildcardCandidates);
      if (isReadOnlyAction(wildcardAction)) {
        throw new PolicyConfigurationError(`Unix socket access cannot be restricted to read-only; ${wildcardAction} is only valid in sandbox filesystem rules.`);
      }
      const allowAll = permits(wildcardAction);
      const decisions = entries.map(({ path, subtree }) => ({ path, subtree, action: decide(kind, candidates(path, subtree)) }));
      for (const { action, path } of decisions) {
        if (isReadOnlyAction(action)) {
          throw new PolicyConfigurationError(`Unix socket access cannot be restricted to read-only; ${action} is only valid in sandbox filesystem rules (resolved for ${JSON.stringify(path)}).`);
        }
      }
      if (allowAll) {
        const blocked = decisions.find((block) => !permits(block.action));
        if (blocked) {
          throw new Error(`Cannot enforce overlapping sandbox Unix socket policy at ${JSON.stringify(blocked.path)}.`);
        }
      }
      const allowed = decisions.filter(({ action }) => permits(action));
      for (const grant of allowed) {
        // The backend is an allowlist: a narrower grant inside a default
        // denial is representable, but a hole inside a subtree grant is not.
        if (grant.subtree && decisions.some((block) => !permits(block.action) && nativePathMatcher(block.path)(grant.path))) {
          throw new Error(`Cannot enforce overlapping sandbox Unix socket policy at ${JSON.stringify(grant.path)}.`);
        }
      }
      const optional = resourcePatterns(kind).flatMap(([pattern, group]) => {
        if (!optionalRule(pattern, group.sandbox[kind])) return [];
        const variable = environmentVariablePattern.exec(pattern)?.[1];
        const path = variable && optionalEnvironment?.[variable];
        if (!path || !isAbsolute(path) || path === "/" || filesystemPattern(path) !== path) return [];
        try {
          const stat = lstatSync(path);
          if (!stat.isSocket() || stat.nlink !== 1 || !unaliasedPath(path)) return [];
        } catch { return []; }
        if (!permits(subjectDecision([path], true, "read"))) return [];
        const matched = candidates(path, false, pattern);
        if (!reachesGroup(kind, builtinEntry, matched)) return [];
        const action = decide(kind, matched);
        if (isReadOnlyAction(action)) {
          throw new PolicyConfigurationError(`Unix socket access cannot be restricted to read-only; ${action} is only valid in sandbox filesystem rules (resolved for ${JSON.stringify(path)}).`);
        }
        return permits(action) ? [path] : [];
      });
      return {
        literal: [...new Set([...allowed.filter(({ subtree }) => !subtree).map(({ path }) => path), ...optional])],
        subtree: [...new Set(allowed.filter(({ subtree }) => subtree).map(({ path }) => path))],
        allowAll,
      };
    },
    unauthenticatedSocksEndpointDecision(includeShipped = true) {
      if (!resourcePatterns(socksKind).some(([pattern, group]) => {
        const rules = group.sandbox[socksKind];
        return (pattern !== "" || isTerminalAction(rules.get(pattern)!)) && (includeShipped || rules !== shippedSocks);
      })) return;
      return (endpoint) => {
        if (!isSocksListenerEndpoint(endpoint)) return { action: "deny" };
        const candidates: ResourceCandidates = (rules) => {
          if (!includeShipped && rules === shippedSocks) return [];
          return [...rules].flatMap(([pattern, name]) => {
            // The variable stands for this verified endpoint, not process.env.
            if (pattern === "") return [{ name, pattern, specificity: [2] }];
            if (pattern === socksEndpointVariablePattern) return [{ name, pattern, specificity: [1] }];
            if (pattern === endpoint) return [{ name, pattern, specificity: exactSpecificity }];
            if (!sandboxGlobMatcher(pattern, { platform: "linux" }).test(endpoint)) return [];
            const [, wildcards, literals] = globRank(pattern);
            return [{ name, pattern, specificity: [2, literals, wildcards] }];
          });
        };
        const socks = decideResource(socksKind, candidates, "read");
        if (socks && isReadOnlyAction(socks.action)) {
          throw new PolicyConfigurationError(`${socks.action} is only valid in sandbox filesystem rules, not sandbox.unauthenticatedSocksProxy (${endpoint}).`);
        }
        if (!socks || (socks.action !== "allow" && socks.action !== "pass")) return { action: "deny" };
        // Compare only configured decisions for the listener, never the CONNECT destination.
        const network = decideResource("network", hostCandidates(socksLoopback), "read");
        if (!network || compareSpecificity(network.specificity, socks.specificity) > 0) return { action: socks.action };
        if (isReadOnlyAction(network.action)) {
          throw new PolicyConfigurationError(`${network.action} is only valid in sandbox filesystem rules, not sandbox.network (${socksLoopback}).`);
        }
        if (network.action !== "ask") return { action: network.action };
        return { action: "ask", rules: JSON.stringify([socks.selectors, network.selectors]) };
      };
    },
    selection: JSON.stringify([...new Set(entries)]),
    domain(host) {
      const canonical = domainHost(host);
      if (canonical === undefined) return "deny";
      return requireSupportedAction(decide("network", hostCandidates(canonical)) ?? "ask", `sandbox.network (${canonical})`);
    },
    path: (subjects, native = false, access = "read") => subjectDecision(subjects, native, access),
    literalPath: (subjects, native = false, access = "read") => subjectDecision(subjects, native, access, true),
    hasExactLiteralReadAsk(path) {
      const exactAsk = [false, true].every((literalOnly) => {
        const selected = filesystemDecision(path, true, "read", false, literalOnly);
        return selected?.action === "ask" && selected.exactLiteral === true;
      });
      if (!exactAsk) return false;
      // A matching subtree restriction can share the exact rule's normalized
      // root, so it need not survive as a separate compiled restriction.
      const candidates = filesystemCandidates(path, true, false, true);
      const matches = nativePathMatcher(path);
      const mayReach = (pattern: string, rules: Rules<string>) => {
        if (pattern === "" || isSandboxGlob(pattern)) return true;
        // The compiled restriction covers descendants too. Only prune a named
        // edge if every spelling is disjoint in both directions.
        return rulePaths(pattern, rules).some((root) => {
          if (/[^\x00-\x7f]/.test(root + path) || !unaliasedPath(root)) return true;
          const a = root.toUpperCase();
          const b = path.toUpperCase();
          return isWithin(a, b) || isWithin(b, a) || Boolean(matches(root) || nativePathMatcher(root)(path));
        });
      };
      return !resourcePatterns("filesystem", mayReach).some(([pattern, group, subtree]) => {
        const rules = group.sandbox.filesystem;
        const target = rules.get(pattern)!;
        if (pattern === "" || !subtree || (pattern === "/" && (isReadOnlyAction(target) || !isTerminalAction(target))) || !rulePaths(pattern, rules).some((root) => matches(root))) return false;
        const destination = { name: target, specificity: [] };
        const read = resourceResolver("filesystem", candidates, "read").target(group, destination)?.action;
        const write = resourceResolver("filesystem", candidates, "write").target(group, destination)?.action;
        return read === "ask" || read === "deny" || write === "deny";
      });
    },
    assertUnaliasedFilesystemRules() {
      for (const [pattern, group] of resourcePatterns("filesystem")) {
        if (pattern === "") continue;
        const rules = group.sandbox.filesystem;
        if (rules === builtinRoots && readException(pattern) && !unaliasedRegularFile(expandHome(pattern))) continue;
        if (builtinHomeDeny(pattern, rules) || builtinDarwinTmp(pattern, rules)) continue;
        const base = rules === sessionFilesystem ? session!.cwd : cwd;
        const absolute = resolvePath(base, expandHome(pattern));
        const root = isSandboxGlob(pattern) ? sandboxGlobBase(absolute) : absolute;
        if (!unaliasedPath(root)) {
          invalid("Confined search", `cannot enforce mutable filesystem rule ${JSON.stringify(pattern)}; use an unaliased path`);
        }
      }
    },
    filesystemRoots: literalRoots,
    filesystemCredentialRoots: credentialRoots,
    verifiedFilesystemReadException(path, restrictions) {
      return credentialReadExceptions.has(path) && restrictions.length > 0 &&
        reachesGroup("filesystem", builtinEntry, filesystemCandidates(path, true, false, true)) &&
        restrictions.every((root) => root === dirname(path)) &&
        ![...(builtinRoots ?? [])].some(([pattern, action]) => action === "deny" &&
          rulePaths(pattern, builtinRoots!).some((root) => blocksReadException(pattern, root, path))) &&
        unaliasedRegularFile(path);
    },
    filesystemGlobRules() {
      return [...compiledGlobPatterns()].map((pattern) => ({ pattern,
        read: pathDecision(pattern, false, "read", true), write: pathDecision(pattern, false, "write", true) }));
    },
  };
}

export type Policy = ((tool: string, input: Record<string, unknown>, session?: SessionRules) => Action) & {
  approvalTimeoutMs: number;
  grantPolicy: string;
  sandbox(tool: string, input: Record<string, unknown>, session?: SessionRules): SandboxPolicy;
  defaultSandbox(session?: SessionRules): SandboxPolicy;
};

function userConfigPath(): string {
  const envDir = process.env.PI_CODING_AGENT_DIR;
  let agentDir = envDir || join(homedir(), ".pi", "agent");
  if (envDir === "~") agentDir = homedir();
  else if (envDir?.startsWith("~/")) agentDir = join(homedir(), envDir.slice(2));
  return join(agentDir, ...configPath);
}

export function loadPolicy(cwd: string, trusted: boolean): Policy & { approvalTimeoutMs: number } {
  const global = readConfig(userConfigPath(), true, builtinConfig.groups);
  const project = trusted ? readConfig(join(cwd, ".pi", ...configPath), false, global?.groups ?? builtinConfig.groups) : undefined;
  const origins = new Map<Group, Origin>();
  for (const [origin, config] of [[builtinOrigin, builtinConfig], [globalOrigin, global], [projectOrigin, project]] as const) {
    for (const group of config?.groups.values() ?? []) if (!origins.has(group)) origins.set(group, origin);
  }
  const groups = project?.groups ?? global?.groups ?? builtinConfig.groups;
  const preferProject = global?.allowProjectPolicyLooseningGlobal ?? builtinConfig.allowProjectPolicyLooseningGlobal;
  const entry = project?.defaultGroup ?? global?.defaultGroup ?? builtinConfig.defaultGroup!;
  const config = { groups, defaultGroup: entry };
  const select = (tool: string, input: Record<string, unknown>) => resolveTools(config, tool, input, cwd, origins, preferProject);
  return Object.assign((tool: string, input: Record<string, unknown>, session?: SessionRules): Action => {
    if (session?.tools.length) {
      const override = resolveTools(sessionToolConfig(session), tool, input, cwd, origins, preferProject, session);
      if (override.safetyDeny) return "deny";
      if (override.decision) return requireSupportedAction(override.decision.action, `tool ${JSON.stringify(tool)}`);
    }
    const { decision, safetyDeny } = select(tool, input);
    if (safetyDeny) return "deny";
    return requireSupportedAction(decision?.action ?? "ask", `tool ${JSON.stringify(tool)}`);
  }, {
    approvalTimeoutMs: global?.approvalTimeoutMs ?? builtinConfig.approvalTimeoutMs,
    grantPolicy: createHash("sha256").update(JSON.stringify([defaultConfig, global?.sourceDigest, project?.sourceDigest])).digest("hex"),
    defaultSandbox: (session?: SessionRules) => sandboxPolicy(cwd, groups, origins, [entry], preferProject, session),
    sandbox(tool: string, input: Record<string, unknown>, session?: SessionRules) {
      const { sandboxGroups } = select(tool, input);
      return sandboxPolicy(cwd, groups, origins, [...sandboxGroups, entry], preferProject, session);
    },
  });
}

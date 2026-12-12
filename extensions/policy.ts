import { createHash } from "node:crypto";
import { lstatSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, isAbsolute, join, posix, resolve as resolvePath, sep } from "node:path";
import defaultConfig from "./default-config.json" with { type: "json" };
import { pathGlobMatcher } from "./path-globs.ts";

import { ancestorDistance, domainHost, domainPattern, expandHome, filesystemPaths, filesystemPattern, isSandboxGlob, isWithin, matchesDomain, nativePathMatcher, nativePathSpelling, nativePathVariants, sandboxFilesystemPattern, sandboxGlobBase, sandboxGlobMatcher, unaliasedPath, unaliasedRegularFile } from "./sandbox-policy.ts";

const actions = ["allow", "deny", "ask", "pass"] as const;
export type Action = typeof actions[number];

type Rules<T> = Map<string, T>;
type ToolRule = string | { raw: Rules<string>; paths?: Rules<string> };
const resources = ["network", "filesystem", "unixSockets", "unauthenticatedSocksProxy"] as const;
type Resource = typeof resources[number];
type Group = { tools: Rules<ToolRule> | [string, ToolRule][]; sandbox: Record<Resource, Rules<string>>; userShell?: string; filesystemSubtrees?: ReadonlySet<string> };

function emptySandbox(): Group["sandbox"] {
  return { network: new Map(), filesystem: new Map(), unixSockets: new Map(), unauthenticatedSocksProxy: new Map() };
}
type ToolDecision = { action: Action; sandboxGroup?: string; invalidPath?: true };
export type SandboxPolicy = {
  selection: string;
  userShell: Action;
  unixSocketPaths(optionalEnvironment?: NodeJS.ProcessEnv): { literal: string[]; subtree: string[] };
  unauthenticatedSocksEndpointFilter(includeShipped?: boolean): ((endpoint: string) => boolean) | undefined;
  domain(host: string): Action;
  path(paths: string[], native?: boolean, access?: "read" | "write"): Action;
  literalPath(paths: string[], native?: boolean, access?: "read" | "write"): Action;
  hasExactLiteralReadAsk(path: string): boolean;
  assertUnaliasedFilesystemRules(): void;
  filesystemRoots(): string[];
  filesystemCredentialRoots(): string[];
  verifiedFilesystemReadException(path: string, restrictions: string[]): boolean;
  filesystemGlobRules(): { pattern: string; read: Action; write: Action }[];
};
type Config = {
  // Omission leaves this layer undecided; the built-in layer supplies the fallback.
  defaultGroup?: string;
  groups: ReadonlyMap<string, Group>;
  allowProjectOverrideGlobalDeny: boolean;
  approvalTimeoutMs: number;
  sourceDigest?: string;
};
type Scope = "global" | "project" | "built-in" | "session";
type SessionAction = Exclude<Action, "ask">;
type SessionArgument = [pattern: string, action: SessionAction, pathPattern?: string];
export type SessionRules = {
  cwd: string;
  tools: [pattern: string, rule: SessionAction | SessionArgument[]][];
  filesystem: [pattern: string, action: SessionAction | "allowRead"][];
  filesystemSubtrees?: string[];
  network: [pattern: string, action: SessionAction][];
  unixSockets: [pattern: string, action: SessionAction][];
  unauthenticatedSocksProxy: [pattern: string, action: SessionAction][];
};
type Warn = (message: string) => void;

const fileTools = new Set(["read", "write", "edit"]);
const searchTools = new Set(["grep", "find", "fffind", "ffgrep", "fff-multi-grep", "ls"]);
const commandTools = new Set(["bash", "powershell"]);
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
    sandboxGlobMatcher(port); // Reject malformed digit ranges before loading a rule.
    if (sandboxGlobMatcher(host).test(socksLoopback)) return normalized;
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
  if (kind === "unixSockets" && action === "allowRead") return "Unix socket access cannot be restricted to read-only; allowRead is only valid for sandbox filesystem rules";
  if (kind === "unixSockets" && process.platform !== "darwin" && (action === "allow" || action === "pass")) {
    return "Unix socket path grants are only supported on macOS";
  }
  if (kind === "filesystem" && (process.platform === "linux" || process.platform === "android") &&
      isSandboxGlob(pattern) && isAction(action)) {
    return "Linux rich filesystem globs support only verified allowRead snapshots under a literal read denial";
  }
}

function isAction(name: string): name is Action {
  return actions.some((action) => action === name);
}

function invalid(location: string, message: string): never {
  throw new Error(`${location}: ${message}`);
}

function entries(value: unknown, location: string, allowedKeys?: string[]) {
  if (!isRecord(value)) invalid(location, "expected an object");
  const result = Object.entries(value);
  for (const [key] of result) {
    if (!key.trim() || key.includes("\0")) invalid(location, "invalid empty or NUL-containing key");
    if (allowedKeys && !allowedKeys.includes(key)) invalid(location, `unknown key ${JSON.stringify(key)}`);
  }
  return result;
}

function target(value: unknown, location: string, filesystem = false): string {
  if (typeof value !== "string" || !value.trim()) invalid(location, "expected a group name");
  if (value === "allowRead" && !filesystem) invalid(location, "allowRead is only valid in sandbox filesystem rules");
  return value;
}

function targets(value: unknown, location: string, filesystem = false): Rules<string> {
  return new Map(entries(value, location).map(([pattern, name]) => [pattern, target(name, `${location}.${pattern}`, filesystem)]));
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

function hasPathSelector(pattern: string) {
  return [...fileTools, ...searchTools].some((tool) => posix.matchesGlob(tool, pattern));
}

function toolValue(value: unknown, pattern: string, location: string, allowedEnvironmentVariables: ReadonlySet<string>): ToolRule {
  if (!isRecord(value)) return target(value, location);
  const hasPaths = hasPathSelector(pattern);
  const hasCommands = [...commandTools].some((tool) => posix.matchesGlob(tool, pattern));
  const hasSource = posix.matchesGlob("codemode", pattern);
  if (!hasPaths && !hasCommands && !hasSource) {
    invalid(location, "object rules must match at least one path, command, or source tool");
  }
  const raw = targets(value, location);
  const paths = hasPaths ? new Map<string, string>() : undefined;
  if (paths) {
    for (const [glob, name] of raw) {
      const expanded = expandPathGlob(glob, location, allowedEnvironmentVariables);
      if (!paths.has(expanded)) paths.set(expanded, name);
    }
  }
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
  return hasPathSelector(pattern) || [...commandTools, "codemode"].some((tool) => posix.matchesGlob(tool, pattern));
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
    uniqueEntries(value.tools, ([pattern, rule, ...rest]) => !rest.length && (
      sessionAction(rule) || (typeof pattern === "string" && supportsArgumentSelector(pattern) &&
        Array.isArray(rule) && rule.length > 0 && uniqueEntries(rule, ([argument, action, pathPattern, ...extra]) => !extra.length &&
          sessionAction(action) && (hasPathSelector(pattern) ? validSessionPathGlob(argument, pathPattern) : pathPattern === undefined))))) &&
    uniqueEntries(value.filesystem, ([pattern, action, ...rest]) => !rest.length && typeof pattern === "string" &&
      sandboxFilesystemPattern(pattern) === pattern && (sessionAction(action) || action === "allowRead") &&
      !resourceActionError("filesystem", pattern, action)) &&
    (value.filesystemSubtrees === undefined || (Array.isArray(value.filesystemSubtrees) &&
      new Set(value.filesystemSubtrees).size === value.filesystemSubtrees.length &&
      value.filesystemSubtrees.every((pattern) => typeof pattern === "string" && !isSandboxGlob(pattern) &&
        (value.filesystem as SessionRules["filesystem"]).some(([key]) => key === pattern)))) &&
    (["network", "unixSockets", "unauthenticatedSocksProxy"] as const).every((kind) =>
      uniqueEntries(value[kind], ([pattern, action, ...rest]) => !rest.length && typeof pattern === "string" &&
        resourcePattern(kind, pattern) === pattern && sessionAction(action) && !resourceActionError(kind, pattern, action)));
}

export function updateSessionRules(current: SessionRules, [kind, second, third, ...patterns]: string[]): SessionRules {
  const at = "Session rule";
  const [action, selector] = kind === "sandbox" ? [third, second] : [second, third];
  if (!validPattern(selector) || !patterns.every(validPattern)) invalid(at, "expected non-empty patterns without NUL characters");
  if (kind === "tool" && sessionAction(action)) {
    const tools = new Map(current.tools);
    if (!patterns.length) tools.set(selector, action);
    else {
      if (!supportsArgumentSelector(selector)) invalid(at, "object rules must match at least one path, command, or source tool");
      const previous = tools.get(selector);
      const values = new Map((Array.isArray(previous) ? previous : []).map((entry) => [entry[0], entry]));
      const hasPaths = hasPathSelector(selector);
      for (const pattern of patterns) values.set(pattern, hasPaths ? [pattern, action, expandPathGlob(pattern, at)] : [pattern, action]);
      tools.set(selector, [...values.values()]);
    }
    return { ...current, tools: [...tools] };
  }
  if (kind === "sandbox" && patterns.length && selector === "filesystem" && (sessionAction(action) || action === "allowRead")) {
    const rules = new Map(current.filesystem);
    const subtrees = new Set(current.filesystemSubtrees);
    for (const pattern of patterns) {
      const normalized = sandboxFilesystemPattern(pattern);
      if (normalized === undefined) invalid(at, `unsupported filesystem pattern ${JSON.stringify(pattern)}`);
      const error = resourceActionError("filesystem", normalized, action);
      if (error) invalid(at, error);
      rules.set(normalized, action);
      if (pattern.endsWith("/**")) subtrees.add(normalized);
      else subtrees.delete(normalized);
    }
    return { ...current, filesystem: [...rules], filesystemSubtrees: [...subtrees] };
  }
  if (kind === "sandbox" && selector === "unixSockets" && action === "allowRead") {
    invalid(at, resourceActionError(selector, patterns[0], action)!);
  }
  if (kind === "sandbox" && patterns.length &&
      (selector === "network" || selector === "unixSockets" || selector === "unauthenticatedSocksProxy") && sessionAction(action)) {
    const rules = new Map(current[selector]);
    for (const pattern of patterns) {
      if (selector === "unauthenticatedSocksProxy" && environmentVariablePattern.test(pattern)) {
        invalid(at, "runtime endpoint variables require an allowlisted config group; use a literal listener endpoint or glob in session rules");
      }
      const normalized = resourcePattern(selector, pattern);
      if (normalized === undefined) invalid(at, resourcePatternError(selector, pattern));
      const error = resourceActionError(selector, normalized, action);
      if (error) invalid(at, error);
      rules.set(normalized, action);
    }
    return { ...current, [selector]: [...rules] };
  }
  invalid(at, "expected tool allow|deny|pass <tool-pattern> [<argument-pattern> ...], sandbox filesystem allow|allowRead|deny|pass <path-pattern> ..., or sandbox network|unixSockets|unauthenticatedSocksProxy allow|deny|pass <pattern> ...");
}

function sessionToolConfig(session: SessionRules): Pick<Config, "groups" | "defaultGroup"> {
  const tools = new Map<string, ToolRule>();
  for (const [selector, rule] of session.tools) {
    if (typeof rule === "string") tools.set(selector, rule);
    else {
      const paths = new Map<string, string>();
      for (const [, action, pattern] of rule) if (pattern !== undefined && !paths.has(pattern)) paths.set(pattern, action);
      tools.set(selector, { raw: new Map(rule.map(([pattern, action]) => [pattern, action])), paths });
    }
  }
  return { defaultGroup: "default", groups: new Map([["default", { tools, sandbox: emptySandbox() }]]) };
}

function parseConfig(value: unknown, global: boolean, inherited?: Config["groups"]): Config {
  const shipped = value === defaultConfig;
  const keys = ["groups", "defaultGroup"];
  if (global) keys.push("allowProjectOverrideGlobalDeny", "approvalTimeoutMs");
  const root = new Map(entries(value, "config", keys));
  const timeout = root.has("approvalTimeoutMs") ? root.get("approvalTimeoutMs") : defaultConfig.approvalTimeoutMs;
  if (typeof timeout !== "number" || !Number.isInteger(timeout) || timeout < 0 || timeout > 2_147_483_647) {
    invalid("config.approvalTimeoutMs", "expected an integer from 0 to 2147483647");
  }
  const override = root.get("allowProjectOverrideGlobalDeny") ?? defaultConfig.allowProjectOverrideGlobalDeny;
  if (root.has("allowProjectOverrideGlobalDeny") && typeof root.get("allowProjectOverrideGlobalDeny") !== "boolean") {
    invalid("config.allowProjectOverrideGlobalDeny", "expected a boolean");
  }
  const groups = new Map(inherited);
  for (const [name, definition] of root.has("groups") ? entries(root.get("groups"), "groups") : []) {
    const location = `groups.${name}`;
    if (name === "allowRead") invalid(location, "allowRead is a reserved filesystem action");
    if (groups.has(name)) invalid(location, `cannot redefine group ${JSON.stringify(name)}`);
    if (isAction(name)) invalid(location, "built-in terminal actions cannot be declared as groups");
    const group = new Map(entries(definition, location, ["tools", "sandbox", "allowedEnvironmentVariables"]));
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
    const parseRule = ([pattern, rule]: [string, unknown], at: string): [string, ToolRule] =>
      [pattern, toolValue(rule, pattern, `${at}.${pattern}`, allowedEnvironmentVariables)];
    const tools = Array.isArray(value)
      ? value.map((item, index) => {
        const at = `${toolsLocation}[${index}]`;
        const rules = entries(item, at);
        if (rules.length !== 1) invalid(at, "expected exactly one tool rule");
        return parseRule(rules[0], at);
      })
      : new Map(group.has("tools") ? entries(value, toolsLocation).map((rule) => parseRule(rule, toolsLocation)) : []);
    const sandbox = emptySandbox();
    const filesystemSubtrees = new Set<string>();
    let userShell: string | undefined;
    if (group.has("sandbox")) {
      const sandboxLocation = `${location}.sandbox`;
      const sections = new Map(entries(group.get("sandbox"), sandboxLocation, [...resources, "userShell"]));
      if (sections.has("userShell")) {
        userShell = target(sections.get("userShell"), `${sandboxLocation}.userShell`);
      }
      for (const kind of resources) {
        if (!sections.has(kind)) continue;
        const at = `${sandboxLocation}.${kind}`;
        for (const [pattern, destination] of targets(sections.get(kind), at, kind === "filesystem" || kind === "unixSockets")) {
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
          const error = optionalSocket && destination !== "allowRead" ? undefined : resourceActionError(kind, normalized, destination);
          if (error) invalid(at, error);
          if (sandbox[kind].has(normalized)) invalid(at, `duplicate pattern ${JSON.stringify(pattern)}`);
          sandbox[kind].set(normalized, destination);
          if (kind === "filesystem" && pattern.endsWith("/**")) filesystemSubtrees.add(normalized);
        }
      }
    }
    groups.set(name, { tools, sandbox, userShell, filesystemSubtrees });
  }

  const defaultGroup = root.has("defaultGroup") ? target(root.get("defaultGroup"), "config.defaultGroup") : undefined;
  if (defaultGroup !== undefined && !groups.has(defaultGroup)) invalid("config.defaultGroup", `unknown group ${JSON.stringify(defaultGroup)}`);

  const visiting = new Set<string>();
  const visited = new Set(inherited?.keys());
  function visit(name: string): void {
    if (isAction(name) || name === "allowRead" || visited.has(name)) return;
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
  return { defaultGroup, groups, allowProjectOverrideGlobalDeny: override === true, approvalTimeoutMs: timeout };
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

function compareRanks(a: ReturnType<typeof globRank>, b: ReturnType<typeof globRank>): number {
  return a[0] - b[0] || a[1] - b[1] || a[2] - b[2];
}

function matches<T>(rules: Rules<T>, value: string, applicable: (rule: T) => boolean = () => true): T[] {
  const exact = rules.get(value);
  const ranked: { rule: T; rank: ReturnType<typeof globRank> }[] = [];
  for (const [pattern, rule] of rules) {
    if (pattern === value || !applicable(rule) || !posix.matchesGlob(value, pattern)) continue;
    ranked.push({ rule, rank: globRank(pattern) });
  }
  ranked.sort((a, b) => compareRanks(a.rank, b.rank));
  const result = ranked.map(({ rule }) => rule);
  if (exact !== undefined && applicable(exact)) result.unshift(exact);
  return result;
}

function shippedPathMatcher(cwd: string, tool: string, input: Record<string, unknown>): ReturnType<typeof pathGlobMatcher> {
  const subject = searchTools.has(tool) && input.path === "" ? "." : pathSubject(tool, input);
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

function resolve(config: Pick<Config, "groups" | "defaultGroup"> | undefined, scope: Scope, tool: string, input: Record<string, unknown>,
  pathMatch: (() => ReturnType<typeof pathGlobMatcher>) | undefined, warn?: Warn, ruleCwd?: string,
  subjectCwd?: string, shippedTool = tool): ToolDecision | undefined {
  const entry = config?.defaultGroup === undefined ? undefined : config.groups.get(config.defaultGroup);
  if (!entry) return;
  const hasPath = supportsPathRules(tool);
  const hasSource = tool === "codemode";
  const hasSubject = hasPath || hasSource || commandTools.has(tool);
  const subject = hasPath ? pathSubject(tool, input) : hasSource ? input.code : input.command;
  let shippedMatcher: ReturnType<typeof pathGlobMatcher> | undefined;
  const shippedPathMatch = subjectCwd && supportsPathRules(shippedTool)
    ? () => shippedMatcher ??= shippedPathMatcher(subjectCwd, shippedTool, input) : undefined;
  const matcherFor = (group: Group) => group === builtinEntry ? shippedPathMatch : pathMatch;
  function toolRules(group: Group): ToolRule[] {
    const selector = group === builtinEntry ? shippedTool : tool;
    const applicable = (rule: ToolRule) => (group === builtinEntry ?
      supportsPathRules(selector) || selector === "codemode" || commandTools.has(selector) : hasSubject) || typeof rule === "string";
    if (!Array.isArray(group.tools)) return matches(group.tools, selector, applicable);
    return group.tools.flatMap(([pattern, rule]) =>
      applicable(rule) && (pattern === selector || posix.matchesGlob(selector, pattern)) ? [rule] : []);
  }
  const entryMatcher = matcherFor(entry);
  if (hasPath && entryMatcher) {
    // A path that cannot be safely resolved must not fall through a potential
    // path restriction to a broader grant. No individual glob is matched.
    const visited = [new Set<string>(), new Set<string>()];
    function restrictiveTarget(name: string, pathConditional: boolean): boolean {
      if (isAction(name)) return pathConditional && (name === "deny" || name === "ask");
      const seen = visited[Number(pathConditional)];
      if (seen.has(name)) return false;
      seen.add(name);
      const group = config?.groups.get(name);
      return group !== undefined && toolRules(group).some((rule) => restrictiveRule(rule, pathConditional));
    }
    function restrictiveRule(rule: ToolRule, pathConditional: boolean): boolean {
      return typeof rule === "string" ? restrictiveTarget(rule, pathConditional) :
        rule.paths !== undefined && [...rule.paths.values()].some((name) => restrictiveTarget(name, true));
    }
    if (toolRules(entry).some((rule) => restrictiveRule(rule, false)) && !entryMatcher().valid) {
      return { action: "deny", invalidPath: true };
    }
  }
  type Candidate = { name: string; alias?: boolean };
  function toolTargets(group: Group, rule: ToolRule): Candidate[] {
    if (typeof rule === "string") return [{ name: rule }];
    if (hasSource) {
      const name = typeof subject === "string" ? rule.raw.get(subject) : undefined;
      return name === undefined ? [] : [{ name }];
    }
    if (!hasPath) return typeof subject === "string" ? matches(rule.raw, subject).map((name) => ({ name })) : [];
    const pathMatchForGroup = matcherFor(group);
    if (!rule.paths?.size || !pathMatchForGroup) return [];
    const matcher = pathMatchForGroup();
    if (!matcher.valid) return [];
    return [...rule.paths].flatMap(([pattern, name]) => {
      const { direct, linked } = matcher.match(pattern, ruleCwd);
      const exact = pattern === subject && (ruleCwd === subjectCwd || isAbsolute(pattern));
      return direct || linked ? [{ name, alias: !direct, exact, rank: globRank(pattern) }] : [];
    }).sort((a, b) => Number(b.exact) - Number(a.exact) || compareRanks(a.rank, b.rank));
  }
  const resolved = new Map<string, ToolDecision | undefined>();
  function resolveCandidate(name: string): ToolDecision | undefined {
    if (isAction(name)) return { action: name };
    if (resolved.has(name)) return resolved.get(name);
    const group = config?.groups.get(name);
    const rules = group ? toolRules(group) : [];
    // The immutable default retains its ordinary wildcard fallback when
    // referenced as a named group or selected as the entry group.
    const decision = !group ? undefined : group === builtinEntry || Array.isArray(group.tools)
      ? chooseRules(group, rules, false)
      : choose(rules.length ? toolTargets(group, rules[0]) : [], false);
    const hasSandbox = group && (group.userShell !== undefined || resources.some((kind) => group.sandbox[kind].size));
    const action: ToolDecision | undefined = decision && !decision.sandboxGroup && hasSandbox
      ? { ...decision, sandboxGroup: name }
      : decision ?? (hasSandbox ? { action: "pass", sandboxGroup: name } : undefined);
    resolved.set(name, action);
    return action;
  }
  function choose(candidates: Candidate[], retry: boolean): ToolDecision | undefined {
    const first = candidates[0];
    const ordinary = candidates.find((candidate) => !candidate.alias);
    if (candidates.some(({ alias }) => alias)) {
      if (ordinary && resolveCandidate(ordinary.name)?.action === "deny") return { action: "deny" };
      for (const candidate of candidates) {
        if (candidate.alias && resolveCandidate(candidate.name)?.action === "deny") return { action: "deny" };
      }
    }
    for (const { name } of retry ? candidates : first ? [first] : []) {
      const action = resolveCandidate(name);
      if (action !== undefined) return action;
      if (retry) warn?.(`Permission policy (${scope}): group ${JSON.stringify(name)} could not resolve.`);
    }
  }

  function chooseRules(group: Group, rules: ToolRule[], retry: boolean): ToolDecision | undefined {
    let decision: ToolDecision | undefined;
    for (const rule of rules) {
      const candidates = toolTargets(group, rule);
      if (decision === undefined) decision = choose(candidates, retry);
      else if (candidates.some(({ alias }) => alias) && choose(candidates, false)?.action === "deny") return { action: "deny" };
      if (decision !== undefined && (decision.action === "deny" || !hasPath)) return decision;
    }
    return decision;
  }
  return chooseRules(entry, toolRules(entry), true);
}

export function supportsPathRules(tool: string): boolean {
  return fileTools.has(tool) || searchTools.has(tool);
}

export function pathSubject(tool: string, input: Record<string, unknown>): string | undefined {
  const { path } = input;
  if (tool === "fff-multi-grep") return ".";
  if (searchTools.has(tool) && (path === undefined || (tool === "ls" && path === ""))) return ".";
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

type Layer = { config?: Pick<Config, "groups" | "defaultGroup" | "allowProjectOverrideGlobalDeny">; group?: string };

function sandboxPolicy(cwd: string, global: Layer, project: Layer, builtin: Layer, session?: SessionRules): SandboxPolicy {
  const sessionFilesystem = new Map<string, string>(session?.filesystem);
  const sessionNetwork = new Map<string, string>(session?.network);
  const sessionUnixSockets = new Map<string, string>(session?.unixSockets);
  const sessionSocks = new Map<string, string>(session?.unauthenticatedSocksProxy);
  const sessionLayer: Layer = { config: { defaultGroup: "default", allowProjectOverrideGlobalDeny: false,
    groups: new Map([["default", { tools: new Map(), filesystemSubtrees: new Set(session?.filesystemSubtrees), sandbox: { ...emptySandbox(), filesystem: sessionFilesystem, network: sessionNetwork, unixSockets: sessionUnixSockets, unauthenticatedSocksProxy: sessionSocks } }]]) } };
  const layers = [global, project, builtin];
  type ResourceCandidate = { name: string; distance?: number; uncertain?: true; exactLiteral?: boolean };
  type ResourceCandidates = (rules: Rules<string>, subtrees?: ReadonlySet<string>) => ResourceCandidate[];
  type Access = "read" | "write";
  type ResourceDecision = { action: Action; source?: string; exactLiteral?: boolean };
  function resolveResourceDecision(layer: Layer, name: string, kind: Resource, candidates: ResourceCandidates, access: Access,
    source?: string, exactLiteral = true): ResourceDecision | undefined {
    if (isAction(name)) return { action: name, source, exactLiteral };
    if (name === "allowRead" && kind === "filesystem") return { action: access === "read" ? "allow" : "deny", source };
    const group = layer.config?.groups.get(name);
    // The shipped network default is a last resort, even when an external
    // entry group or resource rule points at the built-in group.
    if (!group || (kind === "network" && group === builtinEntry && layer !== builtin)) return;
    const rules = group.sandbox[kind];
    let selected: ResourceDecision | undefined;
    let selectedDistance: number | undefined;
    for (const next of candidates(rules, group.filesystemSubtrees)) {
      if (selected !== undefined && next.distance !== selectedDistance) break;
      const decision = resolveResourceDecision(layer, next.name, kind, candidates, access, name, exactLiteral && next.exactLiteral === true);
      if (decision?.action === "deny") return decision;
      if (!decision || (next.uncertain && decision.action !== "ask")) continue;
      if (next.distance === undefined) return decision; // Network keeps first-match ordering.
      // A tied, nonliteral ask cannot prove the selected ask is file-only.
      if (selected?.action === "ask" && decision.action === "ask" && !decision.exactLiteral) selected = { ...selected, exactLiteral: false };
      selected ??= decision;
      selectedDistance = next.distance;
    }
    return selected;
  }
  function resolveResource(layer: Layer, name: string, kind: Resource, candidates: ResourceCandidates, access: Access): Action | undefined {
    return resolveResourceDecision(layer, name, kind, candidates, access)?.action;
  }
  function decideResource(kind: Resource, candidates: ResourceCandidates, access: Access): ResourceDecision | undefined {
    const decision = (layer: Layer, group: string | undefined) => group === undefined ? undefined : resolveResourceDecision(layer, group, kind, candidates, access);
    const override = decision(sessionLayer, "default");
    if (override !== undefined) return override;
    const globalDefault = decision(global, global.config?.defaultGroup);
    const globalOverlay = decision(global, global.group);
    const base = globalDefault?.action === "deny" ? globalDefault : globalOverlay ?? globalDefault;
    if (base?.action === "deny" && !global.config?.allowProjectOverrideGlobalDeny) return base;
    return decision(project, project.group) ?? decision(project, project.config?.defaultGroup) ?? base ?? decision(builtin, "default");
  }
  function decide(kind: Resource, candidates: ResourceCandidates, access: Access = "read"): Action | undefined {
    return decideResource(kind, candidates, access)?.action;
  }
  function resourcePatterns(layer: Layer, kind: Resource, follow?: (pattern: string, rules: Rules<string>) => boolean) {
    const result: [pattern: string, rules: Rules<string>, subtree: boolean][] = [];
    const visited = new Set<string>();
    function collect(name: string) {
      if (visited.has(name)) return;
      visited.add(name);
      const group = layer.config?.groups.get(name);
      const rules = group?.sandbox[kind];
      if (rules) for (const [pattern, next] of rules) {
        result.push([pattern, rules, kind === "filesystem" && group?.filesystemSubtrees?.has(pattern) === true]);
        if (!follow || (layer.config?.groups.has(next) && follow(pattern, rules))) collect(next);
      }
    }
    if (layer.group) collect(layer.group);
    if (layer.config?.defaultGroup !== undefined) collect(layer.config.defaultGroup);
    return result;
  }
  function hostCandidates(host: string): ResourceCandidates {
    return (rules) => [...rules].filter(([pattern]) => pattern === "*" || matchesDomain(host, pattern))
      .sort(([a], [b]) => Number(b === host) - Number(a === host) || b.length - a.length)
      .map(([, name]) => ({ name }));
  }
  function resourceLayer(layer: Layer, kind: Resource, candidates: ResourceCandidates) {
    const base = layer.config?.defaultGroup === undefined ? undefined : resolveResourceDecision(layer, layer.config.defaultGroup, kind, candidates, "read");
    const overlay = layer.group ? resolveResourceDecision(layer, layer.group, kind, candidates, "read") : undefined;
    const effective = base?.action === "deny" ? base : overlay ?? base;
    return { effective, hasAsk: base?.action === "ask" || overlay?.action === "ask" };
  }
  const isProjectGroup = (name: string | undefined) => name !== undefined && project.config?.groups.has(name) &&
    !global.config?.groups.has(name) && !builtin.config?.groups.has(name);
  function resolveUserShell(layer: Layer, name: string | undefined, source?: string): ResourceDecision | undefined {
    if (name === undefined) return;
    if (isAction(name)) return { action: name, source };
    return resolveUserShell(layer, layer.config?.groups.get(name)?.userShell, name);
  }
  function userShellRules(layer: Layer) {
    const configured = (name: string | undefined) => layer.config?.groups.get(name ?? "") === builtinEntry
      ? undefined : resolveUserShell(layer, name);
    return { overlay: configured(layer.group), entry: configured(layer.config?.defaultGroup) };
  }
  const globalShellRules = userShellRules(global);
  const globalShell = globalShellRules.overlay ?? globalShellRules.entry;
  const projectShellRules = userShellRules(project);
  const projectShell = projectShellRules.overlay ?? projectShellRules.entry;
  const projectOverridesShellDeny = globalShell?.action === "deny" && global.config?.allowProjectOverrideGlobalDeny &&
    projectShell && isProjectGroup(projectShell.source);
  const globalShellAsk = globalShellRules.overlay?.action === "ask" || globalShellRules.entry?.action === "ask";
  const userShellOverride = projectOverridesShellDeny ? (globalShellAsk && projectShell.action !== "deny" ? "ask" : projectShell.action) : undefined;
  const userShell = userShellOverride ?? globalShell?.action ?? projectShell?.action ?? resolveUserShell(builtin, "default")?.action;
  if (userShell === undefined) invalid("Built-in policy", "missing user shell default");
  let paths: Map<string, string[]> | undefined;
  function rulePaths(pattern: string, rules: Rules<string>): string[] {
    const base = rules === sessionFilesystem || rules === sessionUnixSockets ? session!.cwd : cwd;
    paths ??= new Map();
    const key = JSON.stringify([base, pattern]);
    if (!paths.has(key)) {
      const absolute = resolvePath(base, expandHome(pattern));
      if (isSandboxGlob(pattern)) {
        const prefix = sandboxGlobBase(absolute);
        if (!filesystemPattern(prefix) || prefix.includes("__GLOBSTAR") || !unaliasedPath(prefix)) {
          invalid("Sandbox filesystem", `glob requires an unaliased static directory: ${JSON.stringify(pattern)}`);
        }
        paths.set(key, [absolute]);
      } else paths.set(key, filesystemPaths(base, pattern));
    }
    return paths.get(key)!;
  }
  // The shipped root rule is a baseline, not a custom restriction to mount
  // over the filesystem. Keep it below every other built-in root.
  const builtinRoots = builtin.config?.groups.get("default")?.sandbox.filesystem;
  // Only shipped, literal read-only children of a shipped home denial can
  // be re-exposed as exact files by the sandbox compiler.
  const credentialReadExceptions = new Map([...(builtinRoots ?? [])]
    .filter(([pattern, action]) => action === "allowRead" && pattern.startsWith("~/") && !isSandboxGlob(pattern) &&
      builtinRoots?.get(posix.dirname(pattern)) === "deny")
    .map(([pattern]) => [expandHome(pattern), pattern]));
  const readException = (pattern: string) => credentialReadExceptions.get(expandHome(pattern)) === pattern;
  const filesystemLayers = [sessionLayer, ...layers];
  const literalRoots = () => [...new Set(filesystemLayers.flatMap((layer) => resourcePatterns(layer, "filesystem")
    .flatMap(([pattern, rules]) => isSandboxGlob(pattern) || (rules === builtinRoots && (pattern === "/" ||
      (readException(pattern) && !unaliasedRegularFile(expandHome(pattern))))) ? [] : rulePaths(pattern, rules))))];
  const blocksReadException = (pattern: string, root: string, path: string) =>
    isWithin(path, root) && (root !== dirname(path) || resolvePath(cwd, expandHome(pattern)) !== root);
  const credentialRoots = () => [...(builtinRoots ?? [])]
    .flatMap(([pattern, action]) => action === "deny" ? rulePaths(pattern, builtinRoots!) : []);
  function filesystemCandidates(path: string, native: boolean, symbolic: boolean, literalOnly: boolean): ResourceCandidates {
    const subject = symbolic ? sandboxGlobBase(path) : path;
    const match = native ? nativePathMatcher(subject) : (root: string) => {
      const distance = ancestorDistance(subject, root);
      return distance === undefined ? undefined : { distance };
    };
    type PathCandidate = ResourceCandidate & { distance: number; rank?: ReturnType<typeof globRank> };
    return (rules, subtrees) => [...rules].flatMap<PathCandidate>(([pattern, name]) => {
      if (rules === builtinRoots && pattern === "/") return [{ name, distance: Infinity }];
      if (rules === builtinRoots && readException(pattern) &&
          (symbolic || path !== expandHome(pattern) || !unaliasedRegularFile(path))) return [];
      return rulePaths(pattern, rules).flatMap((root) => {
        if (isSandboxGlob(pattern)) {
          if (literalOnly || !(symbolic ? root === path : sandboxGlobMatcher(root).test(path))) return [];
          if (!symbolic && (process.platform === "linux" || process.platform === "android")) {
            const base = sandboxGlobBase(root);
            if (pathDecision(root, false, "read", true) !== "allow" || pathDecision(root, false, "write", true) !== "deny" ||
                !unaliasedRegularFile(path) || credentialRoots().some((protectedRoot) => isWithin(path, protectedRoot)) ||
                !literalRoots().some((deny) => isWithin(base, deny) && pathDecision(deny, true, "read", false, true) === "deny")) {
              return [{ name: "deny", distance: -1, rank: globRank(root) }];
            }
          }
          return [{ name, distance: -1, rank: globRank(root) }];
        }
        // An alias of a workspace credential directory does not get to reuse
        // a home exception. Duplicate rules on a canonical root can share it.
        const exception = rules === builtinRoots && name === "deny" && credentialReadExceptions.has(path);
        if (exception && blocksReadException(pattern, root, path)) {
          return [{ name, distance: -1 }];
        }
        const result = match(root);
        return result ? [{ name, ...result, exactLiteral: !symbolic && root === path && !subtrees?.has(pattern) }] : [];
      });
    }).sort((a, b) => a.distance - b.distance || (a.rank && b.rank ? compareRanks(a.rank, b.rank) : 0));
  }
  function filesystemDecision(path: string, native: boolean, access: Access, symbolic: boolean, literalOnly: boolean) {
    return decideResource("filesystem", filesystemCandidates(path, native, symbolic, literalOnly), access);
  }
  function pathDecision(path: string, native: boolean, access: Access, symbolic = false, literalOnly = false): Action {
    return filesystemDecision(path, native, access, symbolic, literalOnly)?.action ?? "ask";
  }
  function subjectDecision(subjects: string[], native: boolean, access: Access, literalOnly = false): Action {
    const decisions = subjects.map((path) => pathDecision(path, native, access, false, literalOnly));
    if (decisions.includes("deny")) return "deny";
    if (!decisions.length || decisions.includes("ask")) return "ask";
    return decisions.includes("pass") ? "pass" : "allow";
  }
  const socksKind = "unauthenticatedSocksProxy";
  const resourceLayers = [sessionLayer, ...layers];
  const shippedSocks = builtinEntry.sandbox.unauthenticatedSocksProxy;
  const permits = (action: Action | undefined) => action === "allow" || action === "pass";
  return {
    userShell,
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
      const entries = resourceLayers.flatMap((layer) => resourcePatterns(layer, kind)
        .flatMap(([pattern, rules]) => optionalRule(pattern, rules) ? [] : [socketRule(pattern, rules)]));
      const candidates = (path: string, subtree: boolean): ResourceCandidates => (rules) => {
        const match = nativePathMatcher(path);
        return [...rules].flatMap(([pattern, name]) => {
          if (optionalRule(pattern, rules)) return [];
          const root = socketRule(pattern, rules);
          const result = match(root.path);
          return result && (root.subtree || (!subtree && result.distance === 0))
            ? [{ name, ...result, distance: result.distance * 2 + Number(root.subtree) }] : [];
        }).sort((a, b) => a.distance - b.distance);
      };
      const decisions = entries.map(({ path, subtree }) => ({ path, subtree, action: decide(kind, candidates(path, subtree)) }));
      const allowed = decisions.filter(({ action }) => permits(action));
      for (const grant of allowed) {
        if (decisions.some((block) => !permits(block.action) &&
          ((grant.subtree && nativePathMatcher(block.path)(grant.path)) ||
            (block.subtree && nativePathMatcher(grant.path)(block.path)) ||
            nativePathMatcher(grant.path)(block.path)?.distance === 0))) {
          throw new Error(`Cannot enforce overlapping sandbox Unix socket policy at ${JSON.stringify(grant.path)}.`);
        }
      }
      const optional = [...shippedRules].flatMap(([pattern, name]) => {
        const variable = environmentVariablePattern.exec(pattern)?.[1];
        const path = variable && optionalEnvironment?.[variable];
        if (!path || !isAbsolute(path) || path === "/" || filesystemPattern(path) !== path) return [];
        try {
          const stat = lstatSync(path);
          if (!stat.isSocket() || stat.nlink !== 1 || !unaliasedPath(path)) return [];
        } catch { return []; }
        if (!permits(subjectDecision([path], true, "read"))) return [];
        const match = nativePathMatcher(path);
        if (decisions.some((block) => !permits(block.action) &&
          (block.subtree ? match(block.path) : match(block.path)?.distance === 0))) return [];
        const rules = candidates(path, false);
        const action = decide(kind, rules) ?? resolveResource(builtin, name, kind, rules, "read");
        return permits(action) ? [path] : [];
      });
      return {
        literal: [...new Set([...allowed.filter(({ subtree }) => !subtree).map(({ path }) => path), ...optional])],
        subtree: [...new Set(allowed.filter(({ subtree }) => subtree).map(({ path }) => path))],
      };
    },
    unauthenticatedSocksEndpointFilter(includeShipped = true) {
      if (!resourceLayers.some((layer) => resourcePatterns(layer, socksKind).some(([, rules]) => includeShipped || rules !== shippedSocks))) return;
      return (endpoint) => {
        if (socksListenerEndpoint(Number(endpoint.split(":")[1])) !== endpoint) return false;
        const candidates: ResourceCandidates = (rules) => {
          if (!includeShipped && rules === shippedSocks) return [];
          return [...rules].flatMap(([pattern, name]) => {
            // The variable stands for this verified endpoint, not process.env.
            if (pattern === socksEndpointVariablePattern) return [{ name, rank: [0, 0, 0] as const }];
            if (!sandboxGlobMatcher(pattern).test(endpoint)) return [];
            const [, wildcards, literals] = globRank(pattern);
            return [{ name, rank: [Number(wildcards !== 0), literals, wildcards] as const }];
          }).sort((a, b) => compareRanks(a.rank, b.rank)).map(({ name }) => ({ name }));
        };
        const globalRule = resourceLayer(global, socksKind, candidates);
        const projectRule = resourceLayer(project, socksKind, candidates).effective;
        const projectOverridesSocksDeny = globalRule.effective?.action === "deny" && !globalRule.hasAsk &&
          global.config?.allowProjectOverrideGlobalDeny && permits(projectRule?.action) && isProjectGroup(projectRule?.source);
        const decisions = [projectOverridesSocksDeny ? undefined : globalRule.effective?.action, projectRule?.action,
          resourceLayer(sessionLayer, socksKind, candidates).effective?.action, resourceLayer(builtin, socksKind, candidates).effective?.action]
          .filter((action) => action !== undefined);
        return decisions.length > 0 && decisions.every(permits);
      };
    },
    selection: JSON.stringify(layers.map(({ group }) => group ?? "default")),
    domain(host) {
      const canonical = domainHost(host);
      if (canonical === undefined) return "deny";
      const decision = decide("network", hostCandidates(canonical));
      if (decision === undefined) invalid("Built-in policy", "network fallback did not resolve");
      return decision;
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
        if (isSandboxGlob(pattern)) return true;
        // The compiled restriction covers descendants too. Only prune a named
        // edge if every spelling is disjoint in both directions.
        return rulePaths(pattern, rules).some((root) => {
          if (/[^\x00-\x7f]/.test(root + path) || !unaliasedPath(root)) return true;
          const a = root.toUpperCase();
          const b = path.toUpperCase();
          return isWithin(a, b) || isWithin(b, a) || Boolean(matches(root) || nativePathMatcher(root)(path));
        });
      };
      return !filesystemLayers.some((layer) => resourcePatterns(layer, "filesystem", mayReach).some(([pattern, rules, subtree]) => {
        if (!subtree || (rules === builtinRoots && pattern === "/") || !rulePaths(pattern, rules).some((root) => matches(root))) return false;
        const destination = rules.get(pattern)!;
        const read = resolveResource(layer, destination, "filesystem", candidates, "read");
        const write = resolveResource(layer, destination, "filesystem", candidates, "write");
        return read === "ask" || read === "deny" || write === "deny";
      }));
    },
    assertUnaliasedFilesystemRules() {
      for (const layer of filesystemLayers) {
        for (const [pattern, rules] of resourcePatterns(layer, "filesystem")) {
          if (rules === builtinRoots && readException(pattern) && !unaliasedRegularFile(expandHome(pattern))) continue;
          const base = rules === sessionFilesystem ? session!.cwd : cwd;
          const absolute = resolvePath(base, expandHome(pattern));
          const root = isSandboxGlob(pattern) ? sandboxGlobBase(absolute) : absolute;
          if (!unaliasedPath(root)) {
            invalid("Confined search", `cannot enforce mutable filesystem rule ${JSON.stringify(pattern)}; use an unaliased path`);
          }
        }
      }
    },
    filesystemRoots: literalRoots,
    filesystemCredentialRoots: credentialRoots,
    verifiedFilesystemReadException(path, restrictions) {
      return credentialReadExceptions.has(path) && restrictions.length > 0 &&
        restrictions.every((root) => root === dirname(path)) &&
        ![...(builtinRoots ?? [])].some(([pattern, action]) => action === "deny" &&
          rulePaths(pattern, builtinRoots!).some((root) => blocksReadException(pattern, root, path))) &&
        unaliasedRegularFile(path);
    },
    filesystemGlobRules() {
      const patterns = new Set<string>();
      for (const layer of [sessionLayer, ...layers]) {
        for (const [pattern, rules] of resourcePatterns(layer, "filesystem")) {
          if (isSandboxGlob(pattern)) for (const path of rulePaths(pattern, rules)) patterns.add(path);
        }
      }
      return [...patterns].map((pattern) => ({ pattern,
        read: pathDecision(pattern, false, "read", true), write: pathDecision(pattern, false, "write", true) }));
    },
  };
}

export type Policy = ((tool: string, input: Record<string, unknown>, warn?: Warn, session?: SessionRules, shippedTool?: string) => Action) & {
  approvalTimeoutMs: number;
  filesystemGrantPolicy: string;
  sandbox(tool: string, input: Record<string, unknown>, session?: SessionRules): SandboxPolicy;
  defaultSandbox(session?: SessionRules): SandboxPolicy;
};

export function loadPolicy(cwd: string, trusted: boolean): Policy & { approvalTimeoutMs: number } {
  const envDir = process.env.PI_CODING_AGENT_DIR;
  let agentDir = envDir || join(homedir(), ".pi", "agent");
  if (envDir === "~") agentDir = homedir();
  else if (envDir?.startsWith("~/")) agentDir = join(homedir(), envDir.slice(2));
  const global = readConfig(join(agentDir, ...configPath), true, builtinConfig.groups);
  const project = trusted ? readConfig(join(cwd, ".pi", ...configPath), false, global?.groups ?? builtinConfig.groups) : undefined;
  function select(tool: string, input: Record<string, unknown>, warn?: Warn, shippedTool = tool) {
    const subject = pathSubject(tool, input);
    let matcher: ReturnType<typeof pathGlobMatcher> | undefined;
    const pathMatch = typeof subject === "string" ? () => matcher ??= pathGlobMatcher(cwd, subject) : undefined;
    const base = resolve(global, "global", tool, input, pathMatch, warn, undefined, cwd, shippedTool);
    const local = base?.action === "deny" && (base.invalidPath || !global?.allowProjectOverrideGlobalDeny)
      ? undefined : resolve(project, "project", tool, input, pathMatch, warn, undefined, cwd, shippedTool);
    const builtin = local || base ? undefined : resolve(builtinConfig, "built-in", tool, input, pathMatch, warn, undefined, cwd, shippedTool);
    const decision = local ?? base ?? builtin;
    if (!decision) invalid("Built-in policy", "tool fallback did not resolve");
    return { action: decision.action, base, local, builtin } as const;
  }
  return Object.assign((tool: string, input: Record<string, unknown>, warn?: Warn, session?: SessionRules, shippedTool?: string) => {
    const subject = pathSubject(tool, input);
    let matcher: ReturnType<typeof pathGlobMatcher> | undefined;
    const override = session?.tools.length ? resolve(sessionToolConfig(session), "session", tool, input,
      typeof subject === "string" ? () => matcher ??= pathGlobMatcher(cwd, subject) : undefined, warn, session.cwd, cwd) : undefined;
    return override?.action ?? select(tool, input, warn, shippedTool).action;
  }, {
    approvalTimeoutMs: global?.approvalTimeoutMs ?? builtinConfig.approvalTimeoutMs,
    filesystemGrantPolicy: createHash("sha256").update(JSON.stringify([defaultConfig, global?.sourceDigest, project?.sourceDigest])).digest("hex"),
    defaultSandbox: (session?: SessionRules) => sandboxPolicy(cwd, { config: global }, { config: project }, { config: builtinConfig }, session),
    sandbox(tool: string, input: Record<string, unknown>, session?: SessionRules) {
      const { base, local, builtin } = select(tool, input);
      return sandboxPolicy(cwd, { config: global, group: base?.sandboxGroup }, { config: project, group: local?.sandboxGroup },
        { config: builtinConfig, group: builtin?.sandboxGroup }, session);
    },
  });
}

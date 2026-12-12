import { lstatSync, readFileSync } from "node:fs";
import { isIP } from "node:net";
import { homedir } from "node:os";
import { isAbsolute, join, posix, resolve as resolvePath, sep } from "node:path";
import defaultConfig from "./default-config.json" with { type: "json" };
import { pathGlobMatcher } from "./path-globs.ts";

import { ancestorDistance, domainHost, domainPattern, expandHome, filesystemPaths, filesystemPattern, homeSshPublicFile, isSandboxGlob, isWithin, matchesDomain, nativePathMatcher, sandboxFilesystemPattern, sandboxGlobBase, sandboxGlobMatcher, unaliasedPath, unaliasedRegularFile } from "./sandbox-policy.ts";

const actions = ["allow", "deny", "ask", "pass"] as const;
export type Action = typeof actions[number];

type Rules<T> = Map<string, T>;
type ToolRule = string | { raw: Rules<string>; paths?: Rules<string> };
const resources = ["network", "filesystem", "unixSockets", "unauthenticatedSocksProxy"] as const;
type Resource = typeof resources[number];
type Group = { tools: Rules<ToolRule> | [string, ToolRule][]; sandbox: Record<Resource, Rules<string>>; userShell?: boolean };

function emptySandbox(): Group["sandbox"] {
  return { network: new Map(), filesystem: new Map(), unixSockets: new Map(), unauthenticatedSocksProxy: new Map() };
}
type ToolDecision = { action: Action; sandboxGroup?: string };
export type SandboxPolicy = {
  selection: string;
  userShell: boolean;
  unixSocketPaths(): { literal: string[]; subtree: string[] };
  unauthenticatedSocksFilter(): ((host: string) => boolean) | undefined;
  domain(host: string): Action;
  path(paths: string[], native?: boolean, access?: "read" | "write"): Action;
  literalPath(paths: string[], native?: boolean, access?: "read" | "write"): Action;
  assertUnaliasedFilesystemRules(): void;
  filesystemRoots(): string[];
  filesystemCredentialRoots(): string[];
  filesystemGlobRules(): { pattern: string; read: Action; write: Action }[];
};
type Config = { groups: Map<string, Group>; allowProjectOverrideGlobalDeny: boolean; approvalTimeoutMs: number };
type Scope = "global" | "project" | "built-in" | "session";
type SessionAction = Exclude<Action, "ask">;
type SessionArgument = [pattern: string, action: SessionAction, pathPattern?: string];
export type SessionRules = {
  cwd: string;
  tools: [pattern: string, rule: SessionAction | SessionArgument[]][];
  filesystem: [pattern: string, action: SessionAction | "allowRead"][];
  network: [pattern: string, action: SessionAction][];
  unixSockets: [pattern: string, action: SessionAction][];
  unauthenticatedSocksProxy: [pattern: string, action: SessionAction][];
};
type Warn = (message: string) => void;

const fileTools = new Set(["read", "write", "edit"]);
const searchTools = new Set(["grep", "find", "fffind", "ffgrep", "fff-multi-grep", "ls"]);
const commandTools = new Set(["bash", "powershell"]);
const configPath = ["extensions", "pi-permission-groups", "config.json"];

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function resourcePattern(kind: Resource, pattern: string) {
  if (kind === "network") return domainPattern(pattern);
  if (kind === "unauthenticatedSocksProxy") {
    const host = domainPattern(pattern);
    return host && !isIP(host) ? host : undefined;
  }
  if (kind === "filesystem") return sandboxFilesystemPattern(pattern);
  const path = filesystemPattern(pattern);
  if (path === undefined || path === "/") return;
  return pattern.endsWith("/**") ? `${path}/**` : path;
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

function expandPathGlob(pattern: string, location: string): string {
  const expandHome = pattern === "~" || pattern.startsWith("~/");
  const suffix = (expandHome ? pattern.slice(1) : pattern).replace(/\$\{([A-Za-z_][A-Za-z0-9_]*)\}/g,
    (_, name: string) => pathGlobSubstitution(process.env[name] ?? "", location, `environment variable ${name}`));
  const home = expandHome ? pathGlobSubstitution(homedir(), location, "home directory") : "";
  return home.endsWith("/") && suffix.startsWith("/") ? home + suffix.slice(1) : home + suffix;
}

function hasPathSelector(pattern: string) {
  return [...fileTools, ...searchTools].some((tool) => posix.matchesGlob(tool, pattern));
}

function toolValue(value: unknown, pattern: string, location: string): ToolRule {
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
      const expanded = expandPathGlob(glob, location);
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
        Array.isArray(rule) && rule.length > 0 && uniqueEntries(rule, ([, action, pathPattern, ...extra]) => !extra.length &&
          sessionAction(action) && (hasPathSelector(pattern) ? validPattern(pathPattern) : pathPattern === undefined))))) &&
    uniqueEntries(value.filesystem, ([pattern, action, ...rest]) => !rest.length && typeof pattern === "string" &&
      sandboxFilesystemPattern(pattern) === pattern && (sessionAction(action) || action === "allowRead") &&
      !resourceActionError("filesystem", pattern, action)) &&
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
    for (const pattern of patterns) {
      const normalized = sandboxFilesystemPattern(pattern);
      if (normalized === undefined) invalid(at, `unsupported filesystem pattern ${JSON.stringify(pattern)}`);
      const error = resourceActionError("filesystem", normalized, action);
      if (error) invalid(at, error);
      rules.set(normalized, action);
    }
    return { ...current, filesystem: [...rules] };
  }
  if (kind === "sandbox" && selector === "unixSockets" && action === "allowRead") {
    invalid(at, resourceActionError(selector, patterns[0], action)!);
  }
  if (kind === "sandbox" && patterns.length &&
      (selector === "network" || selector === "unixSockets" || selector === "unauthenticatedSocksProxy") && sessionAction(action)) {
    const rules = new Map(current[selector]);
    for (const pattern of patterns) {
      const normalized = resourcePattern(selector, pattern);
      if (normalized === undefined) invalid(at, `unsupported ${selector} pattern ${JSON.stringify(pattern)}`);
      const error = resourceActionError(selector, normalized, action);
      if (error) invalid(at, error);
      rules.set(normalized, action);
    }
    return { ...current, [selector]: [...rules] };
  }
  invalid(at, "expected tool allow|deny|pass <tool-pattern> [<argument-pattern> ...], sandbox filesystem allow|allowRead|deny|pass <path-pattern> ..., or sandbox network|unixSockets|unauthenticatedSocksProxy allow|deny|pass <pattern> ...");
}

function sessionToolConfig(session: SessionRules): Pick<Config, "groups"> {
  const tools = new Map<string, ToolRule>();
  for (const [selector, rule] of session.tools) {
    if (typeof rule === "string") tools.set(selector, rule);
    else {
      const paths = new Map<string, string>();
      for (const [, action, pattern] of rule) if (pattern !== undefined && !paths.has(pattern)) paths.set(pattern, action);
      tools.set(selector, { raw: new Map(rule.map(([pattern, action]) => [pattern, action])), paths });
    }
  }
  return { groups: new Map([["default", { tools, sandbox: emptySandbox() }]]) };
}

function parseConfig(value: unknown, global: boolean): Config {
  const root = new Map(entries(value, "config", global ? ["groups", "allowProjectOverrideGlobalDeny", "approvalTimeoutMs"] : ["groups"]));
  const timeout = root.has("approvalTimeoutMs") ? root.get("approvalTimeoutMs") : defaultConfig.approvalTimeoutMs;
  if (typeof timeout !== "number" || !Number.isInteger(timeout) || timeout < 0 || timeout > 2_147_483_647) {
    invalid("config.approvalTimeoutMs", "expected an integer from 0 to 2147483647");
  }
  const override = root.get("allowProjectOverrideGlobalDeny") ?? defaultConfig.allowProjectOverrideGlobalDeny;
  if (root.has("allowProjectOverrideGlobalDeny") && typeof root.get("allowProjectOverrideGlobalDeny") !== "boolean") {
    invalid("config.allowProjectOverrideGlobalDeny", "expected a boolean");
  }
  const groups = new Map<string, Group>();
  for (const [name, definition] of entries(root.get("groups"), "groups")) {
    const location = `groups.${name}`;
    if (name === "allowRead") invalid(location, "allowRead is a reserved filesystem action");
    const group = new Map(entries(definition, location, ["tools", "sandbox"]));
    if (isAction(name)) {
      if (group.size > 0) invalid(location, "built-in actions are terminal and cannot have rules");
      continue;
    }
    const value = group.get("tools");
    const toolsLocation = `${location}.tools`;
    const parseRule = ([pattern, rule]: [string, unknown], at: string): [string, ToolRule] =>
      [pattern, toolValue(rule, pattern, `${at}.${pattern}`)];
    const tools = Array.isArray(value)
      ? value.map((item, index) => {
        const at = `${toolsLocation}[${index}]`;
        const rules = entries(item, at);
        if (rules.length !== 1) invalid(at, "expected exactly one tool rule");
        return parseRule(rules[0], at);
      })
      : new Map(group.has("tools") ? entries(value, toolsLocation).map((rule) => parseRule(rule, toolsLocation)) : []);
    const sandbox = emptySandbox();
    let userShell: boolean | undefined;
    if (group.has("sandbox")) {
      const sandboxLocation = `${location}.sandbox`;
      const sections = new Map(entries(group.get("sandbox"), sandboxLocation, [...resources, "userShell"]));
      if (sections.has("userShell")) {
        const enabled = sections.get("userShell");
        if (typeof enabled !== "boolean") invalid(`${sandboxLocation}.userShell`, "expected a boolean");
        userShell = enabled;
      }
      for (const kind of resources) {
        if (!sections.has(kind)) continue;
        const at = `${sandboxLocation}.${kind}`;
        for (const [pattern, destination] of targets(sections.get(kind), at, kind === "filesystem" || kind === "unixSockets")) {
          const normalized = resourcePattern(kind, pattern);
          if (normalized === undefined) invalid(at, `unsupported ${kind} pattern ${JSON.stringify(pattern)}`);
          const error = resourceActionError(kind, normalized, destination);
          if (error) invalid(at, error);
          if (sandbox[kind].has(normalized)) invalid(at, `duplicate pattern ${JSON.stringify(pattern)}`);
          sandbox[kind].set(normalized, destination);
        }
      }
    }
    groups.set(name, { tools, sandbox, userShell });
  }

  const visiting = new Set<string>();
  const visited = new Set<string>();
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
    for (const rules of Object.values(group.sandbox)) for (const next of rules.values()) visit(next);
    visiting.delete(name);
    visited.add(name);
  }
  for (const name of groups.keys()) visit(name);
  return { groups, allowProjectOverrideGlobalDeny: override === true, approvalTimeoutMs: timeout };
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

function resolve(config: Pick<Config, "groups"> | undefined, scope: Scope, tool: string, input: Record<string, unknown>,
  pathMatch: (() => ReturnType<typeof pathGlobMatcher>) | undefined, warn?: Warn, ruleCwd?: string,
  subjectCwd?: string): ToolDecision | undefined {
  const entry = config?.groups.get("default");
  if (!entry) return;
  const hasPath = supportsPathRules(tool);
  const hasSource = tool === "codemode";
  const hasSubject = hasPath || hasSource || commandTools.has(tool);
  const subject = hasPath ? pathSubject(tool, input) : hasSource ? input.code : input.command;
  const applicable = (rule: ToolRule) => hasSubject || typeof rule === "string";
  function toolRules(group: Group): ToolRule[] {
    if (!Array.isArray(group.tools)) return matches(group.tools, tool, applicable);
    return group.tools.flatMap(([pattern, rule]) =>
      applicable(rule) && (pattern === tool || posix.matchesGlob(tool, pattern)) ? [rule] : []);
  }
  type Candidate = { name: string; alias?: boolean };
  function toolTargets(rule: ToolRule): Candidate[] {
    if (typeof rule === "string") return [{ name: rule }];
    if (hasSource) {
      const name = typeof subject === "string" ? rule.raw.get(subject) : undefined;
      return name === undefined ? [] : [{ name }];
    }
    if (!hasPath) return typeof subject === "string" ? matches(rule.raw, subject).map((name) => ({ name })) : [];
    if (!rule.paths?.size || !pathMatch) return [];
    const match = pathMatch();
    return [...rule.paths].flatMap(([pattern, name]) => {
      const { direct, linked } = match(pattern, ruleCwd);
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
    const decision = group && Array.isArray(group.tools)
      ? chooseRules(rules, false)
      : choose(rules.length ? toolTargets(rules[0]) : [], false);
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

  function chooseRules(rules: ToolRule[], retry: boolean): ToolDecision | undefined {
    let decision: ToolDecision | undefined;
    for (const rule of rules) {
      const candidates = toolTargets(rule);
      if (decision === undefined) decision = choose(candidates, retry);
      else if (candidates.some(({ alias }) => alias) && choose(candidates, false)?.action === "deny") return { action: "deny" };
      if (decision !== undefined && (decision.action === "deny" || !hasPath)) return decision;
    }
    return decision;
  }
  return chooseRules(toolRules(entry), true);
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

function isMissing(error: unknown): boolean {
  return isRecord(error) && error.code === "ENOENT";
}

function readConfig(path: string, global: boolean): Config | undefined {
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
    return parseConfig(JSON.parse(source), global);
  } catch (error) {
    throw new Error(`${path}: ${error instanceof Error ? error.message : String(error)}`);
  }
}

type Layer = { config?: Pick<Config, "groups" | "allowProjectOverrideGlobalDeny">; group?: string };

function sandboxPolicy(cwd: string, global: Layer, project: Layer, builtin: Layer, session?: SessionRules): SandboxPolicy {
  const sessionFilesystem = new Map<string, string>(session?.filesystem);
  const sessionNetwork = new Map<string, string>(session?.network);
  const sessionUnixSockets = new Map<string, string>(session?.unixSockets);
  const sessionSocks = new Map<string, string>(session?.unauthenticatedSocksProxy);
  const sessionLayer: Layer = { config: { allowProjectOverrideGlobalDeny: false,
    groups: new Map([["default", { tools: new Map(), sandbox: { ...emptySandbox(), filesystem: sessionFilesystem, network: sessionNetwork, unixSockets: sessionUnixSockets, unauthenticatedSocksProxy: sessionSocks } }]]) } };
  const layers = [global, project, builtin];
  type ResourceCandidate = { name: string; distance?: number; uncertain?: true };
  type ResourceCandidates = (rules: Rules<string>) => ResourceCandidate[];
  type Access = "read" | "write";
  function resolveResource(layer: Layer, name: string, kind: Resource, candidates: ResourceCandidates, access: Access): Action | undefined {
    if (isAction(name)) return name;
    if (name === "allowRead" && kind === "filesystem") return access === "read" ? "allow" : "deny";
    const rules = layer.config?.groups.get(name)?.sandbox[kind];
    if (!rules) return;
    let selected: Action | undefined;
    let selectedDistance: number | undefined;
    for (const next of candidates(rules)) {
      if (selected !== undefined && next.distance !== selectedDistance) break;
      const action = resolveResource(layer, next.name, kind, candidates, access);
      if (action === "deny") return action;
      if (action === undefined || (next.uncertain && action !== "ask")) continue;
      if (next.distance === undefined) return action; // Network keeps first-match ordering.
      selected ??= action;
      selectedDistance = next.distance;
    }
    return selected;
  }
  function decide(kind: Resource, candidates: ResourceCandidates, access: Access = "read"): Action | undefined {
    const decision = (layer: Layer, group: string) => resolveResource(layer, group, kind, candidates, access);
    const override = decision(sessionLayer, "default");
    if (override !== undefined) return override;
    const globalDefault = decision(global, "default");
    const globalOverlay = global.group ? decision(global, global.group) : undefined;
    const base = globalOverlay === "deny" || globalDefault === "deny" ? "deny" : globalOverlay ?? globalDefault;
    if (base === "deny" && !global.config?.allowProjectOverrideGlobalDeny) return base;
    return (project.group ? decision(project, project.group) : undefined) ?? decision(project, "default") ?? base ?? decision(builtin, "default");
  }
  function resourcePatterns(layer: Layer, kind: Resource) {
    const result: [pattern: string, rules: Rules<string>][] = [];
    const visited = new Set<string>();
    function collect(name: string) {
      if (visited.has(name)) return;
      visited.add(name);
      const rules = layer.config?.groups.get(name)?.sandbox[kind];
      if (rules) for (const [pattern, next] of rules) {
        result.push([pattern, rules]);
        collect(next);
      }
    }
    if (layer.group) collect(layer.group);
    collect("default");
    return result;
  }
  function hostCandidates(host: string): ResourceCandidates {
    return (rules) => [...rules].filter(([pattern]) => matchesDomain(host, pattern))
      .sort(([a], [b]) => Number(b === host) - Number(a === host) || b.length - a.length)
      .map(([, name]) => ({ name }));
  }
  function layerDecision(layer: Layer, kind: Resource, candidates: ResourceCandidates): Action | undefined {
    const base = resolveResource(layer, "default", kind, candidates, "read");
    const overlay = layer.group && resolveResource(layer, layer.group, kind, candidates, "read");
    return base === "deny" || overlay === "deny" ? "deny" : overlay || base;
  }
  const userShellSetting = (layer: Layer) => (layer.group ? layer.config?.groups.get(layer.group)?.userShell : undefined)
    ?? layer.config?.groups.get("default")?.userShell;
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
  const homeSsh = resolvePath(homedir(), ".ssh");
  const projectIsHomeSsh = filesystemPaths(cwd, ".ssh").at(-1) === homeSsh;
  const filesystemLayers = [sessionLayer, ...layers];
  const literalRoots = () => [...new Set(filesystemLayers.flatMap((layer) => resourcePatterns(layer, "filesystem")
    .flatMap(([pattern, rules]) => isSandboxGlob(pattern) || (rules === builtinRoots && (pattern === "/" ||
      (pattern.startsWith("~/.ssh/") && !homeSshPublicFile(expandHome(pattern))))) ? [] : rulePaths(pattern, rules))))];
  const credentialRoots = () => [...(builtinRoots ?? [])]
    .flatMap(([pattern, action]) => action === "deny" ? rulePaths(pattern, builtinRoots!) : []);
  function pathDecision(path: string, native: boolean, access: Access, symbolic = false, literalOnly = false): Action {
    const subject = symbolic ? sandboxGlobBase(path) : path;
    const match = native ? nativePathMatcher(subject) : (root: string) => {
      const distance = ancestorDistance(subject, root);
      return distance === undefined ? undefined : { distance };
    };
    type PathCandidate = ResourceCandidate & { distance: number; rank?: ReturnType<typeof globRank> };
    return decide("filesystem", (rules) => [...rules].flatMap<PathCandidate>(([pattern, name]) => {
      if (rules === builtinRoots && pattern === "/") return [{ name, distance: Infinity }];
      if (rules === builtinRoots && pattern.startsWith("~/.ssh/") &&
          (path !== expandHome(pattern) || !homeSshPublicFile(path))) return [];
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
        // When the project is home, both built-in SSH denies cover the same
        // root; the verified exact public-file rule is more specific.
        if (rules === builtinRoots && pattern === ".ssh" && !projectIsHomeSsh &&
            match(root) && homeSshPublicFile(path)) return [{ name, distance: -1 }];
        const result = match(root);
        return result ? [{ name, ...result }] : [];
      });
    }).sort((a, b) => a.distance - b.distance || (a.rank && b.rank ? compareRanks(a.rank, b.rank) : 0)), access) ?? "ask";
  }
  function subjectDecision(subjects: string[], native: boolean, access: Access, literalOnly = false): Action {
    const decisions = subjects.map((path) => pathDecision(path, native, access, false, literalOnly));
    if (decisions.includes("deny")) return "deny";
    if (!decisions.length || decisions.includes("ask")) return "ask";
    return decisions.includes("pass") ? "pass" : "allow";
  }
  const socksKind = "unauthenticatedSocksProxy";
  const resourceLayers = [sessionLayer, ...layers];
  const configuredSocks = resourceLayers.some((layer) => resourcePatterns(layer, socksKind).length > 0);
  const permits = (action: Action | undefined) => action === "allow" || action === "pass";
  return {
    userShell: userShellSetting(global) ?? userShellSetting(project) ?? userShellSetting(builtin) ?? true,
    unixSocketPaths() {
      const kind = "unixSockets";
      const socketRule = (pattern: string, rules: Rules<string>) => {
        const subtree = pattern.endsWith("/**");
        const path = resolvePath(rules === sessionUnixSockets ? session!.cwd : cwd, expandHome(subtree ? pattern.slice(0, -3) : pattern));
        if (!filesystemPattern(path) || path === "/" || !unaliasedPath(path)) {
          invalid("Sandbox Unix sockets", `requires an unaliased path below the filesystem root: ${JSON.stringify(pattern)}`);
        }
        return { path, subtree };
      };
      const entries = resourceLayers.flatMap((layer) => resourcePatterns(layer, kind)
        .map(([pattern, rules]) => socketRule(pattern, rules)));
      const decisions = entries.map(({ path, subtree }) => ({ path, subtree, action: decide(kind, (rules) =>
        [...rules].flatMap(([pattern, name]) => {
          const root = socketRule(pattern, rules);
          const result = nativePathMatcher(path)(root.path);
          return result && (root.subtree || (!subtree && result.distance === 0))
            ? [{ name, ...result, distance: result.distance * 2 + Number(root.subtree) }] : [];
        }).sort((a, b) => a.distance - b.distance)) }));
      const allowed = decisions.filter(({ action }) => permits(action));
      for (const grant of allowed) {
        if (decisions.some((block) => !permits(block.action) &&
          ((grant.subtree && nativePathMatcher(block.path)(grant.path)) ||
            (block.subtree && nativePathMatcher(grant.path)(block.path)) ||
            nativePathMatcher(grant.path)(block.path)?.distance === 0))) {
          throw new Error(`Cannot enforce overlapping sandbox Unix socket policy at ${JSON.stringify(grant.path)}.`);
        }
      }
      return {
        literal: [...new Set(allowed.filter(({ subtree }) => !subtree).map(({ path }) => path))],
        subtree: [...new Set(allowed.filter(({ subtree }) => subtree).map(({ path }) => path))],
      };
    },
    unauthenticatedSocksFilter() {
      if (!configuredSocks) return;
      return (host) => {
        const canonical = domainHost(host);
        if (!canonical || isIP(canonical)) return false;
        const candidates = hostCandidates(canonical);
        const decisions = resourceLayers.map((layer) => layerDecision(layer, socksKind, candidates)).filter((action) => action !== undefined);
        return decisions.length > 0 && decisions.every(permits);
      };
    },
    selection: JSON.stringify(layers.map(({ group }) => group ?? "default")),
    domain(host) {
      const canonical = domainHost(host);
      if (canonical === undefined) return "deny";
      return decide("network", hostCandidates(canonical)) ?? "ask";
    },
    path: (subjects, native = false, access = "read") => subjectDecision(subjects, native, access),
    literalPath: (subjects, native = false, access = "read") => subjectDecision(subjects, native, access, true),
    assertUnaliasedFilesystemRules() {
      for (const layer of filesystemLayers) {
        for (const [pattern, rules] of resourcePatterns(layer, "filesystem")) {
          if (rules === builtinRoots && pattern.startsWith("~/.ssh/") && !homeSshPublicFile(expandHome(pattern))) continue;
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

export type Policy = ((tool: string, input: Record<string, unknown>, warn?: Warn, session?: SessionRules) => Action) & {
  approvalTimeoutMs: number;
  sandbox(tool: string, input: Record<string, unknown>, session?: SessionRules): SandboxPolicy;
  defaultSandbox(session?: SessionRules): SandboxPolicy;
};

export function loadPolicy(cwd: string, trusted: boolean): Policy & { approvalTimeoutMs: number } {
  const envDir = process.env.PI_CODING_AGENT_DIR;
  let agentDir = envDir || join(homedir(), ".pi", "agent");
  if (envDir === "~") agentDir = homedir();
  else if (envDir?.startsWith("~/")) agentDir = join(homedir(), envDir.slice(2));
  const global = readConfig(join(agentDir, ...configPath), true);
  const project = trusted ? readConfig(join(cwd, ".pi", ...configPath), false) : undefined;
  function select(tool: string, input: Record<string, unknown>, warn?: Warn) {
    const subject = pathSubject(tool, input);
    let matcher: ReturnType<typeof pathGlobMatcher> | undefined;
    const pathMatch = typeof subject === "string" ? () => matcher ??= pathGlobMatcher(cwd, subject) : undefined;
    const base = resolve(global, "global", tool, input, pathMatch, warn);
    const local = base?.action === "deny" && !global?.allowProjectOverrideGlobalDeny
      ? undefined : resolve(project, "project", tool, input, pathMatch, warn);
    const builtin = local || base ? undefined : resolve(builtinConfig, "built-in", tool, input, pathMatch, warn);
    return { action: (local ?? base ?? builtin)?.action ?? "ask", base, local, builtin } as const;
  }
  return Object.assign((tool: string, input: Record<string, unknown>, warn?: Warn, session?: SessionRules) => {
    const subject = pathSubject(tool, input);
    let matcher: ReturnType<typeof pathGlobMatcher> | undefined;
    const override = session?.tools.length ? resolve(sessionToolConfig(session), "session", tool, input,
      typeof subject === "string" ? () => matcher ??= pathGlobMatcher(cwd, subject) : undefined, warn, session.cwd, cwd) : undefined;
    return override?.action ?? select(tool, input, warn).action;
  }, {
    approvalTimeoutMs: global?.approvalTimeoutMs ?? builtinConfig.approvalTimeoutMs,
    defaultSandbox: (session?: SessionRules) => sandboxPolicy(cwd, { config: global }, { config: project }, { config: builtinConfig }, session),
    sandbox(tool: string, input: Record<string, unknown>, session?: SessionRules) {
      const { base, local, builtin } = select(tool, input);
      return sandboxPolicy(cwd, { config: global, group: base?.sandboxGroup }, { config: project, group: local?.sandboxGroup },
        { config: builtinConfig, group: builtin?.sandboxGroup }, session);
    },
  });
}

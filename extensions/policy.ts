import { accessSync, lstatSync, readFileSync, realpathSync, statSync } from "node:fs";
import { homedir } from "node:os";
import { isAbsolute, join, posix, relative, resolve as resolvePath, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { linkedPaths, pathGlobMatcher } from "./path-globs.ts";

const actions = ["allow", "deny", "ask"] as const;
export type Action = typeof actions[number];

type Rules<T> = Map<string, T>;
type ToolRule = string | { raw: Rules<string>; paths?: Rules<string> };
type Group = { tools: Rules<ToolRule> | [string, ToolRule][] };
type Config = { groups: Map<string, Group>; allowProjectOverrideGlobalDeny: boolean };
type Scope = "global" | "project";
type Warn = (message: string) => void;

const fileTools = new Set(["read", "write", "edit"]);
const searchTools = new Set(["grep", "find", "fffind", "ffgrep", "ls"]);
const commandTools = new Set(["bash", "powershell"]);
const credentialDirs = new Set([".ssh", ".gnupg", ".aws", ".kube"]);
const credentialFiles = new Set([".env", ".netrc", ".npmrc", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"]);
const configPath = ["extensions", "pi-permission-groups", "config.json"];

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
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

function target(value: unknown, location: string): string {
  if (typeof value !== "string" || !value.trim()) invalid(location, "expected a group name");
  return value;
}

function targets(value: unknown, location: string): Rules<string> {
  return new Map(entries(value, location).map(([pattern, name]) => [pattern, target(name, `${location}.${pattern}`)]));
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

function toolValue(value: unknown, pattern: string, location: string): ToolRule {
  if (!isRecord(value)) return target(value, location);
  const hasPaths = [...fileTools, ...searchTools].some((tool) => posix.matchesGlob(tool, pattern));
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

function parseConfig(value: unknown, global: boolean): Config {
  const root = new Map(entries(value, "config", global ? ["groups", "allowProjectOverrideGlobalDeny"] : ["groups"]));
  const override = root.get("allowProjectOverrideGlobalDeny") ?? false;
  if (root.has("allowProjectOverrideGlobalDeny") && typeof root.get("allowProjectOverrideGlobalDeny") !== "boolean") {
    invalid("config.allowProjectOverrideGlobalDeny", "expected a boolean");
  }
  const groups = new Map<string, Group>();
  for (const [name, definition] of entries(root.get("groups"), "groups")) {
    const location = `groups.${name}`;
    const group = new Map(entries(definition, location, ["tools"]));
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
    groups.set(name, { tools });
  }

  const visiting = new Set<string>();
  const visited = new Set<string>();
  function visit(name: string): void {
    if (isAction(name) || visited.has(name)) return;
    if (visiting.has(name)) invalid("groups", `cycle involving ${JSON.stringify(name)}`);
    const group = groups.get(name);
    if (!group) invalid("groups", `unknown group ${JSON.stringify(name)}`);
    visiting.add(name);
    for (const [, rule] of group.tools) {
      if (typeof rule === "string") visit(rule);
      else for (const next of rule.raw.values()) visit(next);
    }
    visiting.delete(name);
    visited.add(name);
  }
  for (const name of groups.keys()) visit(name);
  return { groups, allowProjectOverrideGlobalDeny: override === true };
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

function resolve(config: Config | undefined, scope: Scope, tool: string, input: Record<string, unknown>,
  pathMatch: (() => ReturnType<typeof pathGlobMatcher>) | undefined, warn?: Warn): Action | undefined {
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
      const { direct, linked } = match(pattern);
      return direct || linked ? [{ name, alias: !direct, exact: pattern === subject, rank: globRank(pattern) }] : [];
    }).sort((a, b) => Number(b.exact) - Number(a.exact) || compareRanks(a.rank, b.rank));
  }
  const resolved = new Map<string, Action | undefined>();
  function resolveCandidate(name: string): Action | undefined {
    if (isAction(name)) return name;
    if (resolved.has(name)) return resolved.get(name);
    const group = config?.groups.get(name);
    const rules = group ? toolRules(group) : [];
    const action = group && Array.isArray(group.tools)
      ? chooseRules(rules, false)
      : choose(rules.length ? toolTargets(rules[0]) : [], false);
    resolved.set(name, action);
    return action;
  }
  function choose(candidates: Candidate[], retry: boolean): Action | undefined {
    const first = candidates[0];
    const ordinary = candidates.find((candidate) => !candidate.alias);
    if (candidates.some(({ alias }) => alias)) {
      if (ordinary && resolveCandidate(ordinary.name) === "deny") return "deny";
      for (const candidate of candidates) {
        if (candidate.alias && resolveCandidate(candidate.name) === "deny") return "deny";
      }
    }
    for (const { name } of retry ? candidates : first ? [first] : []) {
      const action = resolveCandidate(name);
      if (action !== undefined) return action;
      if (retry) warn?.(`Permission policy (${scope}): group ${JSON.stringify(name)} could not resolve.`);
    }
  }

  function chooseRules(rules: ToolRule[], retry: boolean): Action | undefined {
    let decision: Action | undefined;
    for (const rule of rules) {
      const candidates = toolTargets(rule);
      if (decision === undefined) decision = choose(candidates, retry);
      else if (candidates.some(({ alias }) => alias) && choose(candidates, false) === "deny") return "deny";
      if (decision !== undefined && (decision === "deny" || !hasPath)) return decision;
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
  if (searchTools.has(tool) && (path === undefined || (tool === "ls" && path === ""))) return ".";
  return typeof path === "string" ? path : undefined;
}

function isCredentialPath(path: string): boolean {
  const segments = path.toLowerCase().split(/[\\/]/);
  const name = segments.at(-1) ?? "";
  return segments.some((segment) => credentialDirs.has(segment)) || credentialFiles.has(name) ||
    name.startsWith(".env.") || name.endsWith(".pem") || name.endsWith(".key");
}

function readPath(cwd: string, input: string): string {
  // Match the primary path normalization used by Pi's read tool.
  let path = input.replace(/[\u00A0\u2000-\u200A\u202F\u205F\u3000]/g, " ").replace(/^@/, "");
  if (process.platform === "win32" && !path.includes("\\")) {
    path = path.replace(/^\/(?:mnt\/|cygdrive\/)?([a-z])(?:\/(.*))?$/i,
      (_, drive: string, rest?: string) => `${drive}:\\${rest?.replaceAll("/", "\\") ?? ""}`);
  }
  if (path === "~") path = homedir();
  else if (path.startsWith("~/") || (process.platform === "win32" && path.startsWith("~\\"))) {
    path = join(homedir(), path.slice(2));
  } else if (path.startsWith("file://")) path = fileURLToPath(path);
  return resolvePath(cwd, path);
}

function isWithin(root: string, path: string): boolean {
  const child = relative(root, path);
  return !isAbsolute(child) && child !== ".." && !child.startsWith(`..${sep}`);
}

function builtin(cwd: string, tool: string, input: Record<string, unknown>): Action {
  if (tool === "codemode") return "allow";
  const isSearch = searchTools.has(tool);
  if (tool !== "read" && !isSearch) return "ask";
  const scope = isSearch && (input.path === undefined || input.path === "") ? "." : input.path;
  if (typeof scope !== "string" || scope.includes("\0")) return "ask";
  try {
    const isFff = tool === "fffind" || tool === "ffgrep";
    // FFF treats blank constraints as an unfiltered workspace search.
    const literal = isFff ? scope.trim() || "." : scope;
    if (!literal.trim()) return "ask";
    let path = isFff
      ? resolvePath(cwd, literal === "~" || literal.startsWith("~/") ? join(homedir(), literal.slice(1)) : literal)
      : readPath(cwd, literal);
    if (isCredentialPath(path)) return "deny";
    const isFffGlob = isFff && /[*?[{]/.test(literal);
    if (isFff && literal.includes("!")) return "ask";
    if (isFffGlob) {
      // Check the literal directory before the first glob segment, not the glob as a file.
      if (literal.split(sep === "\\" ? /[\\/]/ : "/").includes("..")) return "ask";
      const segments = path.split(sep);
      const boundary = segments.findIndex((segment) => /[*?[{]/.test(segment));
      if (boundary < 0) return "ask";
      path = segments.slice(0, boundary).join(sep) + sep;
      if (!isWithin(cwd, path)) return "ask";
    }
    if (linkedPaths(cwd, path).some(isCredentialPath)) return "deny";
    const real = realpathSync.native(path);
    if (isCredentialPath(real)) return "deny";
    // If the primary path is unavailable, Pi may try alternate filename spellings.
    accessSync(path);
    if (isWithin(realpathSync.native(cwd), real)) {
      const stat = statSync(real);
      if ((!isFffGlob && tool !== "ls" && stat.isFile()) || (isSearch && stat.isDirectory())) return "allow";
    }
  } catch {
    // Never auto-allow a path we cannot resolve or inspect.
  }
  return "ask";
}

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

export type Policy = (tool: string, input: Record<string, unknown>, warn?: Warn) => Action;

export function loadPolicy(cwd: string, trusted: boolean): Policy {
  const envDir = process.env.PI_CODING_AGENT_DIR;
  let agentDir = envDir || join(homedir(), ".pi", "agent");
  if (envDir === "~") agentDir = homedir();
  else if (envDir?.startsWith("~/")) agentDir = join(homedir(), envDir.slice(2));
  const global = readConfig(join(agentDir, ...configPath), true);
  const project = trusted ? readConfig(join(cwd, ".pi", ...configPath), false) : undefined;
  return (tool, input, warn) => {
    const subject = pathSubject(tool, input);
    let matcher: ReturnType<typeof pathGlobMatcher> | undefined;
    const pathMatch = typeof subject === "string" ? () => matcher ??= pathGlobMatcher(cwd, subject) : undefined;
    const base = resolve(global, "global", tool, input, pathMatch, warn);
    if (base === "deny" && !global?.allowProjectOverrideGlobalDeny) return base;
    return resolve(project, "project", tool, input, pathMatch, warn) ?? base ?? builtin(cwd, tool, input);
  };
}

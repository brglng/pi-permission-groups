import { lstatSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join, posix } from "node:path";

const actions = ["allow", "deny", "ask"] as const;
export type Action = typeof actions[number];

type Rules<T> = Map<string, T>;
type ToolRule = string | Rules<string>;
type Group = { filesystem: Rules<string>; tools: Rules<ToolRule> };
type Config = { groups: Map<string, Group>; allowProjectOverrideGlobalDeny: boolean };
type Scope = "global" | "project";
type Warn = (message: string) => void;

const fileTools = new Set(["read", "write", "edit"]);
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

function toolValue(value: unknown, pattern: string, location: string): ToolRule {
  if (!isRecord(value)) return target(value, location);
  if (![...fileTools, ...commandTools].some((tool) => posix.matchesGlob(tool, pattern))) {
    invalid(location, "object rules must match at least one path or command tool");
  }
  return targets(value, location);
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
    const group = new Map(entries(definition, location, ["filesystem", "tools", "fallback"]));
    group.delete("fallback"); // Accepted for compatibility; never validate or follow its value.
    if (isAction(name)) {
      if (group.size > 0) invalid(location, "built-in actions are terminal and cannot have rules");
      continue;
    }
    const filesystem = group.has("filesystem") ? targets(group.get("filesystem"), `${location}.filesystem`) : new Map();
    const tools = new Map<string, ToolRule>();
    if (group.has("tools")) {
      for (const [pattern, rule] of entries(group.get("tools"), `${location}.tools`)) {
        tools.set(pattern, toolValue(rule, pattern, `${location}.tools.${pattern}`));
      }
    }
    groups.set(name, { filesystem, tools });
  }

  const visiting = new Set<string>();
  const visited = new Set<string>();
  function visit(name: string): void {
    if (isAction(name) || visited.has(name)) return;
    if (visiting.has(name)) invalid("groups", `cycle involving ${JSON.stringify(name)}`);
    const group = groups.get(name);
    if (!group) invalid("groups", `unknown group ${JSON.stringify(name)}`);
    visiting.add(name);
    for (const next of group.filesystem.values()) visit(next);
    for (const rule of group.tools.values()) {
      if (typeof rule === "string") visit(rule);
      else for (const next of rule.values()) visit(next);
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
  warn?: Warn): Action | undefined {
  const entry = config?.groups.get("default");
  if (!entry) return;
  const isFile = fileTools.has(tool);
  const hasSubject = isFile || commandTools.has(tool);
  const subject = isFile ? input.path : input.command;
  const toolRules = (group: Group) => matches(group.tools, tool, (rule) => hasSubject || typeof rule === "string");
  function toolTargets(rule: ToolRule): string[] {
    if (typeof rule === "string") return [rule];
    return typeof subject === "string" ? matches(rule, subject) : [];
  }
  const filesystemTargets = (group: Group) => isFile && typeof subject === "string" ?
    matches(group.filesystem, subject) : [];

  const exhausted = new Set<string>();
  function resolveCandidate(candidate: string): Action | undefined {
    if (exhausted.has(candidate)) return;
    let name: string | undefined = candidate;
    while (name !== undefined) {
      if (isAction(name)) return name;
      if (exhausted.has(name)) break;
      exhausted.add(name); // Only failed chains are followed by another entry candidate.
      const group: Group | undefined = config?.groups.get(name);
      if (!group) break;
      const [rule] = toolRules(group);
      name = (rule === undefined ? undefined : toolTargets(rule)[0]) ?? filesystemTargets(group)[0];
    }
    warn?.(`Permission policy (${scope}): group ${JSON.stringify(candidate)} could not resolve.`);
  }

  for (const [index, rule] of toolRules(entry).entries()) {
    const targets = toolTargets(rule);
    // An initial nested miss goes straight to filesystem, as before.
    if (index === 0 && targets.length === 0) break;
    for (const target of targets) {
      const action = resolveCandidate(target);
      if (action !== undefined) return action;
    }
  }
  for (const target of filesystemTargets(entry)) {
    const action = resolveCandidate(target);
    if (action !== undefined) return action;
  }
}

function builtin(cwd: string, tool: string, input: Record<string, unknown>): Action {
  if (!fileTools.has(tool) || typeof input.path !== "string" || !input.path) return "ask";
  const portable = (path: string) => path.replace(/\\/g, "/").replace(/^[A-Za-z]:(?=\/)/, "");
  const path: string = posix.resolve(portable(cwd), portable(input.path));
  const segments = path.split("/");
  const name = segments.at(-1) ?? "";
  if (segments.some((segment) => credentialDirs.has(segment)) || credentialFiles.has(name) ||
    name.startsWith(".env.") || name.endsWith(".pem") || name.endsWith(".key")) return "deny";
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
    const base = resolve(global, "global", tool, input, warn);
    if (base === "deny" && !global?.allowProjectOverrideGlobalDeny) return base;
    return resolve(project, "project", tool, input, warn) ?? base ?? builtin(cwd, tool, input);
  };
}

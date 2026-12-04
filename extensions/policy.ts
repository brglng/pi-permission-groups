import { lstatSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join, posix } from "node:path";

const actions = ["allow", "deny", "ask"] as const;
export type Action = typeof actions[number];

type Rules<T> = Map<string, T>;
type ToolRule = string | Rules<string>;
type Group = { filesystem: Rules<string>; tools: Rules<ToolRule>; fallback?: string };
type Config = { groups: Map<string, Group>; allowProjectOverrideGlobalDeny: boolean };

const fileTools = new Set(["read", "write", "edit"]);
const commandTools = new Set(["bash", "powershell"]);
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
    if (isAction(name)) {
      if (group.size > 0) invalid(location, "built-in actions are terminal and cannot have rules or a fallback");
      continue;
    }
    const filesystem = group.has("filesystem") ? targets(group.get("filesystem"), `${location}.filesystem`) : new Map();
    const tools = new Map<string, ToolRule>();
    if (group.has("tools")) {
      for (const [pattern, rule] of entries(group.get("tools"), `${location}.tools`)) {
        tools.set(pattern, toolValue(rule, pattern, `${location}.tools.${pattern}`));
      }
    }
    const fallback = group.has("fallback") ? target(group.get("fallback"), `${location}.fallback`) : undefined;
    groups.set(name, { filesystem, tools, fallback });
  }

  const visiting = new Set<string>();
  const visited = new Set<string>();
  function visit(name: string): void {
    if (isAction(name) || visited.has(name)) return;
    if (visiting.has(name)) invalid("groups", `cycle involving ${JSON.stringify(name)}`);
    const group = groups.get(name);
    if (!group) invalid("groups", `unknown group ${JSON.stringify(name)}`);
    visiting.add(name);
    if (group.fallback) visit(group.fallback);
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

function lookup<T>(rules: Rules<T>, value: string, applicable: (rule: T) => boolean = () => true): T | undefined {
  const exact = rules.get(value);
  if (exact !== undefined && applicable(exact)) return exact;
  let best: { rule: T; rank: ReturnType<typeof globRank> } | undefined;
  for (const [pattern, rule] of rules) {
    if (!applicable(rule) || !posix.matchesGlob(value, pattern)) continue;
    const rank = globRank(pattern);
    if (!best || compareRanks(rank, best.rank) < 0) best = { rule, rank };
  }
  return best?.rule;
}

function resolve(config: Config | undefined, tool: string, input: Record<string, unknown>): Action | undefined {
  const isFile = fileTools.has(tool);
  const hasSubject = isFile || commandTools.has(tool);
  const subject = isFile ? input.path : input.command;
  let name: string | undefined = "default";
  while (name !== undefined) {
    if (isAction(name)) return name;
    const group: Group | undefined = config?.groups.get(name);
    if (!group) return;
    const rule = lookup(group.tools, tool, (candidate) => hasSubject || typeof candidate === "string");
    let next: string | undefined;
    if (typeof rule === "string") next = rule;
    else if (rule && typeof subject === "string") next = lookup(rule, subject);
    if (next === undefined && isFile && typeof subject === "string") next = lookup(group.filesystem, subject);
    name = next ?? group.fallback;
  }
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

export type Policy = (tool: string, input: Record<string, unknown>) => Action;

export function loadPolicy(cwd: string, trusted: boolean): Policy {
  const envDir = process.env.PI_CODING_AGENT_DIR;
  let agentDir = envDir || join(homedir(), ".pi", "agent");
  if (envDir === "~") agentDir = homedir();
  else if (envDir?.startsWith("~/")) agentDir = join(homedir(), envDir.slice(2));
  const global = readConfig(join(agentDir, ...configPath), true);
  const project = trusted ? readConfig(join(cwd, ".pi", ...configPath), false) : undefined;
  return (tool, input) => {
    const base = resolve(global, tool, input);
    if (base === "deny" && !global?.allowProjectOverrideGlobalDeny) return base;
    return resolve(project, tool, input) ?? base ?? "ask";
  };
}

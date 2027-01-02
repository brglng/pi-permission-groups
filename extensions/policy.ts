import { createHash, randomUUID } from "node:crypto";
import fs, { lstatSync, mkdirSync, readdirSync, readFileSync, realpathSync, renameSync, unlinkSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, isAbsolute, join, posix, resolve as resolvePath, sep } from "node:path";
import { fileURLToPath } from "node:url";
import defaultConfig from "./default-config.json" with { type: "json" };
import {
  BUILTIN_POLICY_TYPES,
  BUILTIN_REVIEWERS,
  listTypes,
  listGroups,
  listReviewers,
  type EvaluateCandidate,
  type EvaluationResult,
  type PolicyTypeDefinition,
  type ReviewerDefinition,
  type Specificity,
} from "./api.ts";
import { compareAiReviewerConfigStrictness, validateAiReviewerConfig, type AiReviewerConfig } from "./ai-reviewer.ts";
import { pathGlobMatcher } from "./path-globs.ts";
import {
  ancestorDistance,
  domainHost,
  domainPattern,
  expandHome,
  filesystemPaths,
  filesystemPattern,
  globMayMatchPathOrDescendant,
  isSandboxGlob,
  isWithin,
  literalFilesystemPath,
  matchesDomain,
  nativePathMatcher,
  nativePathSpelling,
  nativePathVariants,
  networkProbeHosts,
  samplesFromGlob,
  sandboxFilesystemPattern,
  sandboxGlobBase,
  sandboxGlobMatcher,
  unaliasedPath,
  unaliasedRegularFile,
  unixSocketSamples,
} from "./sandbox-policy.ts";

const actions = ["allow", "deny", "ask"] as const;
export type Action = typeof actions[number];
type ReadOnlyAction = "allowRead" | "denyWrite";
type ResolvedAction = Action | ReadOnlyAction;

export type CompiledReviewerStep = {
  name: string;
  config: unknown;
};

export type CompiledReviewerChain = {
  name: string;
  steps: readonly CompiledReviewerStep[];
  origin: Origin;
};

export class PolicyConfigurationError extends Error {
  constructor(message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = "PolicyConfigurationError";
  }
}

export class ProjectPolicyLooseningError extends PolicyConfigurationError {
  constructor(message: string) {
    super(message);
    this.name = "ProjectPolicyLooseningError";
  }
}

type Rules<T> = Map<string, T>;
type ToolRule = string | { raw: Rules<string>; paths?: [string, string][] };
const resources = ["network", "filesystem", "unixSockets", "unauthenticatedSocksProxy"] as const;
type Resource = typeof resources[number];

export type RuleSource = {
  layer: "builtin" | "extension" | "global" | "project" | "session" | "default";
  group: string;
  policyType: string;
  ruleKey?: string;
  paramKey?: string;
  rawTarget: string;
  file?: string;
  line?: number;
};

export type ResolvedRuleInspection = {
  target: string;
  source: RuleSource;
  fromSession?: boolean;
  clampedFrom?: { target: string; source: RuleSource };
  delegatedVia?: readonly RuleSource[];
};

export type PolicyRuleInspection =
  | {
      kind: "overview";
      defaultGroup: string;
      projectLooseningAllowed: boolean;
      enforcement: { tool: boolean; filesystem: boolean; network: boolean; userShell: boolean; custom: Record<string, boolean> };
    }
  | {
      kind: "scope";
      scope: "tool" | "sandbox";
      target?: string;
      source?: RuleSource;
      enforcement: { tool?: boolean; filesystem?: boolean; network?: boolean };
    }
  | {
      kind: "tool";
      pattern: string;
      paramPattern?: string;
      enforced: boolean;
      decision: ResolvedRuleInspection;
      hasArgumentRules?: boolean;
    }
  | {
      kind: "userShell";
      enforced: boolean;
      decision: ResolvedRuleInspection;
    }
  | {
      kind: "sandbox.filesystem";
      pattern: string;
      enforced: boolean;
      read: ResolvedRuleInspection;
      write: ResolvedRuleInspection;
    }
  | {
      kind: "sandbox.network" | "sandbox.unixSockets" | "sandbox.unauthenticatedSocksProxy";
      pattern: string;
      enforced: boolean;
      decision: ResolvedRuleInspection;
    }
  | {
      kind: "custom";
      type: string;
      pattern?: string;
      paramPattern?: string;
      enforced: boolean;
      target?: string;
      source?: RuleSource;
      decision?: ResolvedRuleInspection;
      error?: string;
    };

export type SessionRuleOptions = {
  defaultGroup?: string;
  sandboxTargets?: ReadonlySet<string>;
  toolTargets?: ReadonlySet<string>;
  userShellTargets?: ReadonlySet<string>;
  customTargets?: ReadonlyMap<string, string>;
  customTypes?: ReadonlySet<string>;
  reviewerChains?: ReadonlySet<string>;
  bareReviewerChains?: ReadonlySet<string>;
  resolveBareType?: (typeName: string) => string | undefined;
  resolveReviewerChain?: (target: string) => string | undefined;
  canRouteToTool?: (target: string) => boolean;
  canRouteToUserShell?: (target: string) => boolean;
};

type SourceLineInfo = {
  file?: string;
  layer: "builtin" | "extension" | "global" | "project";
  lines?: ReadonlyMap<string, number>;
};

type ToolGroup = {
  type: "tool";
  tools: Rules<ToolRule>;
  sectionSource?: RuleSource;
  toolSources?: ReadonlyMap<string, RuleSource>;
  toolArgSources?: ReadonlyMap<string, ReadonlyMap<string, RuleSource>>;
  toolPathSources?: ReadonlyMap<string, readonly RuleSource[]>;
};
type UserShellGroup = {
  type: "userShell";
  target: string;
  source?: RuleSource;
};
type SandboxGroup = {
  type: "sandbox";
  sandbox: Record<Resource, Rules<string>>;
  networkWildcard?: string;
  networkWildcardSource?: RuleSource;
  unixSocketsWildcard?: string;
  unixSocketsWildcardSource?: RuleSource;
  filesystemSubtrees?: ReadonlySet<string>;
  sectionSource?: RuleSource;
  ruleSources?: Record<Resource, ReadonlyMap<string, RuleSource>>;
};
type CustomGroup = {
  type: string;
  compiled: unknown;
  references: readonly string[];
  sectionSource?: RuleSource;
};
type Group = ToolGroup | UserShellGroup | SandboxGroup | CustomGroup;

function emptySandbox(): SandboxGroup["sandbox"] {
  return { network: new Map(), filesystem: new Map(), unixSockets: new Map(), unauthenticatedSocksProxy: new Map() };
}

type SocksListenerDecision = { action: "allow" | "deny" } | { action: string; rules: string };
export type SandboxPolicy = {
  selection: string;
  unixSocketPaths(optionalEnvironment?: NodeJS.ProcessEnv): { literal: string[]; subtree: string[]; allowAll: boolean };
  unixSocket(socketPath: string, defaultAction?: string, options?: { includeEnvOptional?: boolean }): string;
  unixSocketWildcardDecision(defaultAction?: string): { action: string; blockedByDeny: boolean; hasApprovableRule: boolean };
  unauthenticatedSocksEndpointDecision(includeShipped?: boolean, defaultAction?: string): ((endpoint: string) => SocksListenerDecision) | undefined;
  unauthenticatedSocksManagedDecision(defaultAction?: string): { action: string; rules?: string; portSpecific: boolean; hasApprovableRule: boolean };
  domain(host: string): string;
  path(paths: string[], native?: boolean, access?: "read" | "write"): string;
  literalPath(paths: string[], native?: boolean, access?: "read" | "write"): string;
  hasExactLiteralReadAsk(path: string): boolean;
  assertUnaliasedFilesystemRules(): void;
  filesystemRoots(exactMacOS?: boolean): string[];
  filesystemCredentialRoots(): string[];
  verifiedFilesystemReadException(path: string, restrictions: string[]): boolean;
  filesystemGlobRules(): { pattern: string; read: string; write: string }[];
};

type Config = {
  defaultGroup?: string;
  groupNames: ReadonlySet<string>;
  definedGroupNames: ReadonlySet<string>;
  groups: ReadonlyMap<string, Group>;
  reviewerChains: ReadonlyMap<string, CompiledReviewerChain>;
  definedReviewerChainNames: ReadonlySet<string>;
  approvalTimeoutMs: number;
  sourceDigest?: string;
};

type TypeResolver = (referencingGroup: string, typeName: string) => string | undefined;
type ChainResolver = (referencingGroup: string, target: string, ruleOrigin?: Origin) => string | undefined;

function bareChainNamesOf(reviewerChains: ReadonlyMap<string, CompiledReviewerChain>): ReadonlySet<string> {
  const names = new Set<string>();
  for (const fullId of reviewerChains.keys()) {
    const dot = fullId.indexOf(".");
    names.add(dot === -1 ? fullId : fullId.slice(dot + 1));
  }
  return names;
}

function isReviewerChainRef(
  dest: string,
  reviewerChains: ReadonlyMap<string, CompiledReviewerChain>,
  bareChainNames?: ReadonlySet<string>,
): boolean {
  if (dest.includes(".")) return reviewerChains.has(dest);
  return (bareChainNames ?? bareChainNamesOf(reviewerChains)).has(dest);
}

function isPolicyType(name: string, registryTypes: ReadonlyMap<string, PolicyTypeDefinition<any, any>>): boolean {
  return BUILTIN_POLICY_TYPES.has(name) || registryTypes.has(name);
}

function groupNameOf(targetId: string): string {
  const dot = targetId.indexOf(".");
  return dot === -1 ? targetId : targetId.slice(0, dot);
}

type SessionArgument = [pattern: string, action: string, pathPattern?: string];
export type SessionRules = {
  cwd: string;
  tools: [pattern: string, rule: string | SessionArgument[]][];
  userShell?: string;
  filesystem: [pattern: string, action: string][];
  filesystemSubtrees?: string[];
  network: [pattern: string, action: string][];
  networkWildcard?: string;
  unixSockets: [pattern: string, action: string][];
  unixSocketsWildcard?: string;
  unauthenticatedSocksProxy: [pattern: string, action: string][];
};

const fileTools = new Set(["read", "write", "edit"]);
const searchTools = new Set(["grep", "find", "fffind", "ffgrep", "fff-multi-grep", "ls"]);
const commandTools = new Set(["bash", "powershell"]);
const sandboxTools = new Set([...fileTools, ...searchTools, ...commandTools]);
const environmentName = /^[A-Za-z_][A-Za-z0-9_]*$/;
const configPath = ["config", "permission-groups.json"];

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

const environmentVariablePattern = /^\$\{([A-Za-z_][A-Za-z0-9_]*)\}$/;
const filesystemEnvPrefixPattern = /^\$\{([A-Za-z_][A-Za-z0-9_]*)\}(\/.*)?$/;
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
    for (const part of [host, port]) {
      if (/\[[^\]]*$/.test(part) || /\[\]/.test(part)) return;
      for (const [bracket] of part.matchAll(/\[[^\]]*\]/g)) new RegExp(bracket);
    }
    if (sandboxGlobMatcher(host, { platform: "linux" }).test(socksLoopback)) return normalized;
  } catch { return; }
}

function expandSandboxFilesystemEnvPattern(
  pattern: string,
  location: string,
  allowedEnvironmentVariables: ReadonlySet<string>,
): string {
  const match = filesystemEnvPrefixPattern.exec(pattern);
  if (!match) invalid(location, resourcePatternError("filesystem", pattern));
  const [, varName, suffix = ""] = match;
  if (!allowedEnvironmentVariables.has(varName)) {
    invalid(location, `environment variable ${varName} is not allowed in sandbox.filesystem rules`);
  }
  if (suffix && /[\x00-\x1f\x7f\\{}()]|\$\{|(?:^|\/)\.\.(?:\/|$)/.test(suffix)) {
    invalid(location, resourcePatternError("filesystem", pattern));
  }
  const rawValue = process.env[varName] ?? "";
  if (!rawValue) invalid(location, `environment variable ${varName} is unset or empty`);
  if (/[\x00-\x1f\x7f]/.test(rawValue)) invalid(location, `environment variable ${varName} contains control characters`);
  const expandedBase = expandHome(rawValue).split(sep).join("/");
  if (/[\\*?\[\]{}()]|\$\{|(?:^|\/)\.\.(?:\/|$)/.test(expandedBase)) {
    invalid(location, `environment variable ${varName} contains invalid filesystem path characters`);
  }
  const combined = expandedBase.endsWith("/") && suffix.startsWith("/")
    ? expandedBase + suffix.slice(1)
    : expandedBase + suffix;
  const normalized = sandboxFilesystemPattern(combined);
  if (normalized === undefined) invalid(location, resourcePatternError("filesystem", pattern));
  return normalized;
}

function resolveRelocationEnvDir(varName: string): string | undefined {
  if (varName !== "PI_CODING_AGENT_DIR") return undefined;
  const rawValue = process.env[varName];
  if (!rawValue) return undefined;
  return expandHome(rawValue);
}

function resolveOptionalBuiltinFilesystemPattern(pattern: string): string | undefined {
  const match = filesystemEnvPrefixPattern.exec(pattern);
  if (!match) return undefined;
  const [, varName, suffix = ""] = match;
  const baseInput = resolveRelocationEnvDir(varName);
  if (baseInput === undefined) return undefined;
  if (/[\x00-\x1f\x7f]/.test(baseInput) || (process.platform !== "win32" && baseInput.includes("\\"))) {
    throw new PolicyConfigurationError(
      `Cannot safely protect relocated policy path from environment variable ${varName}: contains unsupported control or backslash characters`,
    );
  }
  // Match userAgentDir() / trustedProjectsStatePath(): expand leading ~ for PI_CODING_AGENT_DIR,
  // preserve meaningful path whitespace, and resolve relative relocation paths against process.cwd().
  const absBase = resolvePath(process.cwd(), baseInput).split(sep).join("/");
  const combined = absBase.endsWith("/") && suffix.startsWith("/")
    ? absBase + suffix.slice(1)
    : absBase + suffix;
  const normalized = literalFilesystemPath(combined);
  if (normalized === undefined) {
    throw new PolicyConfigurationError(
      `Cannot safely protect relocated policy path from environment variable ${varName}: unsupported path ${JSON.stringify(combined)}`,
    );
  }
  return normalized;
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
    return 'network wildcard "*" is only valid for "deny"; use string shorthand (e.g. "network": "allow") or "" for fallback';
  }
  if (kind === "unixSockets" && process.platform !== "darwin" && action === "allow") {
    return "Unix socket path grants are only supported on macOS";
  }
}

function isAction(name: string): name is Action {
  return actions.some((action) => action === name);
}

function isReadOnlyAction(name: unknown): name is ReadOnlyAction {
  return name === "allowRead" || name === "denyWrite";
}

function isTerminalAction(name: string): name is ResolvedAction {
  return isAction(name) || isReadOnlyAction(name);
}

function typeTerminalActions(typeName: string, registryTypes: ReadonlyMap<string, PolicyTypeDefinition<any, any>>): ReadonlySet<string> {
  if (typeName === "tool") return new Set(["allow", "deny", "ask"]);
  if (typeName === "userShell") return new Set(["allow", "deny", "ask"]);
  if (typeName === "sandbox") return new Set(["allow", "deny", "ask", "allowRead", "denyWrite"]);
  const custom = registryTypes.get(typeName);
  return new Set(custom?.terminalActions ?? ["allow", "deny", "ask"]);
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
  if (typeof value !== "string" || !value.trim() || value.includes("\0")) invalid(location, "expected a group name");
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

export function supportsSandboxRouteSelector(pattern: string): boolean {
  return sandboxTools.has(pattern);
}

function toolValue(value: unknown, pattern: string, location: string, allowedEnvironmentVariables: ReadonlySet<string>): ToolRule {
  if (typeof value === "string") {
    const destination = target(value, location);
    if (isReadOnlyAction(destination)) invalid(location, `${destination} is only valid in sandbox filesystem rules`);
    return destination;
  }
  if (!isRecord(value)) invalid(location, "expected a group name or argument rules object");
  if (!supportsArgumentSelector(pattern)) invalid(location, "object rules must match at least one path, command, or source tool");
  const raw = targets(value, location, true);
  if (!raw.size) invalid(location, "argument rules cannot be empty");
  for (const [argument, destination] of raw) {
    if (isReadOnlyAction(destination)) invalid(`${location}.${argument}`, `${destination} is only valid in sandbox filesystem rules`);
  }
  const hasPaths = hasPathSelector(pattern);
  const paths = hasPaths ? [...raw].map(([argument, destination]): [string, string] =>
    [argument === "" ? "" : expandPathGlob(argument, `${location}.${argument}`, allowedEnvironmentVariables), destination]) : undefined;
  return { raw, paths };
}

export function supportsArgumentSelector(pattern: string) {
  return [...sandboxTools, "codemode"].some((tool) => matchesToolSelector(tool, pattern));
}

function validPattern(value: unknown): value is string {
  return typeof value === "string" && Boolean(value.trim()) && !value.includes("\0");
}

function validRuleKey(value: unknown): value is string {
  return typeof value === "string" && (value === "" || Boolean(value.trim())) && !value.includes("\0");
}

function validSessionTarget(value: unknown, allowReadOnly = false): value is string {
  if (typeof value !== "string" || !value || value.trim() !== value || value.includes("\0")) return false;
  if (value === "*" || value === "**" || value === "yolo" || value === "enforce" || value === "pass" || value === "passRead") return false;
  return allowReadOnly || !isReadOnlyAction(value);
}

export function emptySessionRules(cwd: string): SessionRules {
  return { cwd, tools: [], filesystem: [], network: [], unixSockets: [], unauthenticatedSocksProxy: [] };
}

function validSessionPathGlob(argument: unknown, pathPattern: unknown): boolean {
  if (argument === "") return pathPattern === "";
  if (!validPattern(argument) || typeof pathPattern !== "string" || !pathPattern || pathPattern.includes("\0")) return false;
  if (!argument.startsWith("~") && !argument.includes("${")) return pathPattern === argument;
  try { return pathPattern === expandPathGlob(argument, "Session rule"); } catch { return false; }
}

export function isSessionRules(value: unknown): value is SessionRules {
  const uniqueEntries = (list: unknown, check: (entry: unknown[]) => boolean) => {
    if (!Array.isArray(list)) return false;
    const keys = new Set<string>();
    for (const entry of list) {
      if (!Array.isArray(entry) || !validRuleKey(entry[0]) || keys.has(entry[0]) || !check(entry)) return false;
      keys.add(entry[0]);
    }
    return true;
  };
  return isRecord(value) && typeof value.cwd === "string" && isAbsolute(value.cwd) && !value.cwd.includes("\0") &&
    (value.userShell === undefined || (validSessionTarget(value.userShell) && value.userShell !== "tool")) &&
    (value.networkWildcard === undefined || validSessionTarget(value.networkWildcard)) &&
    (value.unixSocketsWildcard === undefined || validSessionTarget(value.unixSocketsWildcard)) &&
    uniqueEntries(value.tools, ([pattern, rule, ...rest]) => !rest.length && typeof pattern === "string" && (
      validSessionTarget(rule) || (supportsArgumentSelector(pattern) &&
        Array.isArray(rule) && rule.length > 0 && uniqueEntries(rule, ([argument, action, pathPattern, ...extra]) => !extra.length &&
          validSessionTarget(action) &&
          (hasPathSelector(pattern) ? validSessionPathGlob(argument, pathPattern) : pathPattern === undefined))))) &&
    uniqueEntries(value.filesystem, ([pattern, action, ...rest]) => !rest.length && typeof pattern === "string" &&
      (pattern === "" || sandboxFilesystemPattern(pattern) === pattern) && validSessionTarget(action, true) &&
      (pattern === "" || !resourceActionError("filesystem", pattern, action))) &&
    (value.filesystemSubtrees === undefined || (Array.isArray(value.filesystemSubtrees) &&
      new Set(value.filesystemSubtrees).size === value.filesystemSubtrees.length &&
      value.filesystemSubtrees.every((pattern) => typeof pattern === "string" && pattern !== "" && !isSandboxGlob(pattern) &&
        (value.filesystem as SessionRules["filesystem"]).some(([key]) => key === pattern)))) &&
    (["network", "unixSockets", "unauthenticatedSocksProxy"] as const).every((kind) =>
      uniqueEntries(value[kind], ([pattern, action, ...rest]) => !rest.length && typeof pattern === "string" &&
        (pattern === "" || resourcePattern(kind, pattern) === pattern) && validSessionTarget(action) &&
        (pattern === "" || !resourceActionError(kind, pattern, action))));
}

function formatSessionRuleToken(value: string): string {
  return value === "" || /[\s,"']/u.test(value) ? JSON.stringify(value) : value;
}

function formatSessionRuleMessage(scope: string, targets: string[], action: string): string {
  const targetText = targets.length ? ` ${targets.map(formatSessionRuleToken).join(" ")}` : "";
  return `Permission rule updated for this session: ${scope}${targetText} -> ${action}.`;
}

export function applySessionRuleUpdate(
  current: SessionRules,
  words: readonly string[],
  options?: SessionRuleOptions,
): { rules: SessionRules; message: string } {
  const at = "Session rule";
  if (words.length < 3 || words[0] !== "set") {
    invalid(at, "expected set <type>[.<subtype>] [<pattern> [<param-pattern>]] <target>");
  }
  const scope = words[1]!;
  const rest = words.slice(2);
  const action = rest.at(-1)!;
  const args = rest.slice(0, -1);

  if (action === "yolo" || action === "enforce") {
    if (args.length > 0) {
      invalid(at, `${JSON.stringify(action)} is only supported for bare <type>[.<subtype>] without a pattern`);
    }
    invalid(at, `${JSON.stringify(action)} is not supported for ${JSON.stringify(scope)}`);
  }
  if (!validPattern(action) || action.trim() !== action || action === "*" || action === "**" || action === "pass" || action === "passRead") {
    invalid(at, `invalid policy target ${JSON.stringify(action)}`);
  }

  const isKnownReviewerChain = (dest: string): boolean => {
    if (options?.resolveReviewerChain) return options.resolveReviewerChain(dest) !== undefined;
    if (options?.reviewerChains) return dest.includes(".") ? options.reviewerChains.has(dest) : options.bareReviewerChains?.has(dest) === true;
    return dest === "review" || dest === "default.review";
  };
  const isKnownSandboxTarget = (dest: string): boolean => {
    if (dest === "sandbox") return options?.resolveBareType ? options.resolveBareType("sandbox") !== undefined : true;
    return options?.sandboxTargets?.has(dest) === true;
  };
  const isKnownToolTarget = (dest: string): boolean => {
    if (dest === "tool") return options?.resolveBareType ? options.resolveBareType("tool") !== undefined : true;
    return options?.toolTargets?.has(dest) === true;
  };
  const isKnownUserShellTarget = (dest: string): boolean => {
    if (dest === "userShell") return true;
    return options?.userShellTargets?.has(dest) === true;
  };
  const isKnownCustomTarget = (dest: string): boolean => {
    if (options?.customTypes?.has(dest)) return options?.resolveBareType ? options.resolveBareType(dest) !== undefined : false;
    return options?.customTargets?.has(dest) === true;
  };
  const customTypeNameOf = (dest: string): string | undefined =>
    options?.customTypes?.has(dest) ? dest : options?.customTargets?.get(dest);

  if (scope === "tool") {
    if (args.length === 0) {
      invalid(at, "expected set tool <pattern> [<param-pattern>] <target>, or set tool yolo|enforce");
    }
    if (args.length > 2) {
      invalid(at, "expected set tool <pattern> [<param-pattern>] <target>");
    }
    const [selector, paramPattern] = args as [string, string | undefined];
    if (!validRuleKey(selector) || (paramPattern !== undefined && !validRuleKey(paramPattern))) {
      invalid(at, "expected valid patterns without whitespace-only or NUL characters");
    }
    if (isReadOnlyAction(action)) {
      invalid(at, `${action} is only valid in sandbox filesystem rules`);
    }
    if (isAction(action) || isKnownReviewerChain(action) || isKnownToolTarget(action)) {
      // Valid terminal, reviewer chain, or same-type tool delegation.
    } else if (isKnownSandboxTarget(action)) {
      if (!supportsSandboxRouteSelector(selector)) {
        invalid(at, `sandbox policy ${JSON.stringify(action)} requires a tool with a supported sandbox route, not ${JSON.stringify(selector)}`);
      }
    } else if (isKnownUserShellTarget(action)) {
      invalid(at, `tool rule cannot target userShell policy ${JSON.stringify(action)}`);
    } else if (isKnownCustomTarget(action)) {
      invalid(at, `tool rule cannot target ${customTypeNameOf(action) ?? action} policy ${JSON.stringify(action)}`);
    } else {
      invalid(at, `unknown policy target ${JSON.stringify(action)}`);
    }

    const tools = new Map(current.tools);
    if (paramPattern === undefined) {
      tools.set(selector, action);
      return {
        rules: { ...current, tools: [...tools] },
        message: formatSessionRuleMessage("tool", [selector], action),
      };
    }
    if (!supportsArgumentSelector(selector)) {
      invalid(at, "object rules must match at least one path, command, or source tool");
    }
    const previous = tools.get(selector);
    const values = new Map((Array.isArray(previous) ? previous : []).map((entry) => [entry[0], entry]));
    const hasPaths = hasPathSelector(selector);
    const expanded = hasPaths ? (paramPattern === "" ? "" : expandPathGlob(paramPattern, at)) : undefined;
    values.set(paramPattern, hasPaths ? [paramPattern, action, expanded] : [paramPattern, action]);
    tools.set(selector, [...values.values()]);
    return {
      rules: { ...current, tools: [...tools] },
      message: formatSessionRuleMessage("tool", [selector, paramPattern], action),
    };
  }

  if (scope === "userShell") {
    if (args.length > 0) {
      invalid(at, "userShell does not accept a pattern; use set userShell <target>");
    }
    if (isReadOnlyAction(action)) {
      invalid(at, `${action} is only valid in sandbox filesystem rules`);
    }
    if (action === "tool" || isKnownToolTarget(action)) {
      invalid(at, `userShell cannot route to tool policy ${JSON.stringify(action)}`);
    }
    if (isAction(action) || isKnownReviewerChain(action) || isKnownSandboxTarget(action) || isKnownUserShellTarget(action)) {
      // Valid terminal, reviewer chain, sandbox, or userShell delegation.
    } else if (isKnownCustomTarget(action)) {
      if (options?.canRouteToTool?.(action)) {
        invalid(at, `userShell cannot route to tool policy via ${JSON.stringify(action)}`);
      }
    } else {
      invalid(at, `unknown policy target ${JSON.stringify(action)}`);
    }
    return {
      rules: { ...current, userShell: action },
      message: formatSessionRuleMessage("userShell", [], action),
    };
  }

  if (scope === "sandbox") {
    if (args.length > 0) {
      invalid(at, "sandbox does not accept a pattern; use sandbox.filesystem, sandbox.network, sandbox.unixSockets, or sandbox.unauthenticatedSocksProxy");
    }
    if (isReadOnlyAction(action)) {
      invalid(at, `${action} is a reserved filesystem action`);
    }
    const filesystem = new Map(current.filesystem);
    const subtrees = new Set(current.filesystemSubtrees);
    const network = new Map(current.network);
    const unixSockets = new Map(current.unixSockets);
    const unauthenticatedSocksProxy = new Map(current.unauthenticatedSocksProxy);
    let networkWildcard = current.networkWildcard;
    let unixSocketsWildcard = current.unixSocketsWildcard;

    if (isAction(action) || isKnownReviewerChain(action)) {
      filesystem.set("/", action);
      filesystem.delete("");
      subtrees.delete("/");
      network.delete("");
      network.delete("*");
      networkWildcard = action;
      unixSockets.delete("");
      unixSocketsWildcard = action;
      unauthenticatedSocksProxy.set("127.0.0.1:*", action);
      unauthenticatedSocksProxy.delete("");
    } else if (isKnownSandboxTarget(action)) {
      filesystem.set("", action);
      filesystem.delete("/");
      subtrees.delete("/");
      network.set("", action);
      network.delete("*");
      networkWildcard = undefined;
      unixSockets.set("", action);
      unixSocketsWildcard = undefined;
      unauthenticatedSocksProxy.set("", action);
      unauthenticatedSocksProxy.delete("127.0.0.1:*");
    } else if (action === "tool" || action === "userShell" || isKnownToolTarget(action) || isKnownUserShellTarget(action)) {
      invalid(at, `sandbox cannot route to ${action === "tool" || isKnownToolTarget(action) ? "tool" : "userShell"} policy ${JSON.stringify(action)}`);
    } else if (isKnownCustomTarget(action)) {
      invalid(at, `sandbox cannot route to custom policy type ${JSON.stringify(action)}; custom sandbox routes are only supported for sandbox.network and sandbox.unauthenticatedSocksProxy`);
    } else {
      invalid(at, `unknown policy target ${JSON.stringify(action)}`);
    }
    const { networkWildcard: _prevNetWildcard, unixSocketsWildcard: _prevUnixWildcard, ...restCurrent } = current;
    return {
      rules: {
        ...restCurrent,
        filesystem: [...filesystem],
        filesystemSubtrees: [...subtrees],
        network: [...network],
        ...(networkWildcard !== undefined ? { networkWildcard } : {}),
        unixSockets: [...unixSockets],
        ...(unixSocketsWildcard !== undefined ? { unixSocketsWildcard } : {}),
        unauthenticatedSocksProxy: [...unauthenticatedSocksProxy],
      },
      message: formatSessionRuleMessage("sandbox", [], action),
    };
  }

  if (scope.startsWith("sandbox.")) {
    const resource = scope.slice("sandbox.".length);
    if (!resources.includes(resource as Resource)) {
      invalid(at, `unknown sandbox subtype ${JSON.stringify(scope)}`);
    }
    const kind = resource as Resource;
    if (args.length > 1) {
      invalid(at, `expected set ${scope} [<pattern>] <target>`);
    }
    if (isReadOnlyAction(action) && kind !== "filesystem") {
      if (kind === "unixSockets") {
        invalid(at, `Unix socket access cannot be restricted to read-only; ${action} is only valid for sandbox filesystem rules`);
      }
      invalid(at, `${action} is only valid in sandbox filesystem rules`);
    }

    const isTerminalOrChain = isAction(action) || (kind === "filesystem" && isReadOnlyAction(action)) || isKnownReviewerChain(action);
    const isSandboxDelegation = !isTerminalOrChain && isKnownSandboxTarget(action);
    const isCustomDelegation = !isTerminalOrChain && !isSandboxDelegation && isKnownCustomTarget(action);

    if (!isTerminalOrChain && !isSandboxDelegation) {
      if (action === "tool" || action === "userShell" || isKnownToolTarget(action) || isKnownUserShellTarget(action)) {
        invalid(at, `sandbox cannot route to ${action === "tool" || isKnownToolTarget(action) ? "tool" : "userShell"} policy ${JSON.stringify(action)}`);
      }
      if (isCustomDelegation) {
        if (kind === "filesystem" || kind === "unixSockets") {
          invalid(at, `sandbox.${kind} cannot route to custom policy type ${JSON.stringify(customTypeNameOf(action) ?? action)}; custom sandbox routes are only supported for sandbox.network and sandbox.unauthenticatedSocksProxy`);
        }
        if (options?.canRouteToTool?.(action) || options?.canRouteToUserShell?.(action)) {
          invalid(at, `sandbox.${kind} cannot route to tool or userShell policy via ${JSON.stringify(action)}`);
        }
      } else {
        invalid(at, `unknown policy target ${JSON.stringify(action)}`);
      }
    }

    if (kind === "filesystem") {
      const rules = new Map(current.filesystem);
      const subtrees = new Set(current.filesystemSubtrees);
      if (args.length === 0) {
        if (isTerminalOrChain) {
          rules.set("/", action);
          rules.delete("");
          subtrees.delete("/");
        } else {
          rules.set("", action);
          rules.delete("/");
          subtrees.delete("/");
        }
        return {
          rules: { ...current, filesystem: [...rules], filesystemSubtrees: [...subtrees] },
          message: formatSessionRuleMessage("sandbox.filesystem", [], action),
        };
      }
      const pattern = args[0]!;
      if (pattern === "") {
        rules.set("", action);
        return {
          rules: { ...current, filesystem: [...rules], filesystemSubtrees: [...subtrees] },
          message: formatSessionRuleMessage("sandbox.filesystem", [""], action),
        };
      }
      if (!validPattern(pattern)) invalid(at, "expected valid patterns without whitespace-only or NUL characters");
      const normalized = sandboxFilesystemPattern(pattern);
      if (normalized === undefined) invalid(at, `unsupported filesystem pattern ${JSON.stringify(pattern)}`);
      const error = resourceActionError("filesystem", normalized, action);
      if (error) invalid(at, error);
      rules.set(normalized, action);
      const subtree = !isSandboxGlob(normalized) && pattern.endsWith("/**");
      if (subtree) subtrees.add(normalized);
      else subtrees.delete(normalized);
      const display = subtree ? (normalized === "/" ? "/**" : `${normalized}/**`) : normalized;
      return {
        rules: { ...current, filesystem: [...rules], filesystemSubtrees: [...subtrees] },
        message: formatSessionRuleMessage("sandbox.filesystem", [display], action),
      };
    }

    if (kind === "network") {
      const rules = new Map(current.network);
      const { networkWildcard: _prevNetWildcard, ...restCurrent } = current;
      let networkWildcard = current.networkWildcard;
      if (args.length === 0) {
        if (isTerminalOrChain) {
          rules.delete("");
          rules.delete("*");
          networkWildcard = action;
        } else {
          rules.set("", action);
          rules.delete("*");
          networkWildcard = undefined;
        }
        return {
          rules: { ...restCurrent, network: [...rules], ...(networkWildcard !== undefined ? { networkWildcard } : {}) },
          message: formatSessionRuleMessage("sandbox.network", [], action),
        };
      }
      const pattern = args[0]!;
      if (pattern === "") {
        rules.set("", action);
        return {
          rules: { ...restCurrent, network: [...rules] },
          message: formatSessionRuleMessage("sandbox.network", [""], action),
        };
      }
      if (!validPattern(pattern)) invalid(at, "expected valid patterns without whitespace-only or NUL characters");
      const normalized = resourcePattern("network", pattern);
      if (normalized === undefined) invalid(at, resourcePatternError("network", pattern));
      const error = resourceActionError("network", normalized, action);
      if (error) invalid(at, error);
      rules.set(normalized, action);
      if (normalized === "*") networkWildcard = undefined;
      return {
        rules: { ...restCurrent, network: [...rules], ...(networkWildcard !== undefined ? { networkWildcard } : {}) },
        message: formatSessionRuleMessage("sandbox.network", [normalized], action),
      };
    }

    if (kind === "unixSockets") {
      const rules = new Map(current.unixSockets);
      const { unixSocketsWildcard: _prevUnixWildcard, ...restCurrent } = current;
      let unixSocketsWildcard = current.unixSocketsWildcard;
      if (args.length === 0) {
        if (isTerminalOrChain) {
          rules.delete("");
          unixSocketsWildcard = action;
        } else {
          rules.set("", action);
          unixSocketsWildcard = undefined;
        }
        return {
          rules: { ...restCurrent, unixSockets: [...rules], ...(unixSocketsWildcard !== undefined ? { unixSocketsWildcard } : {}) },
          message: formatSessionRuleMessage("sandbox.unixSockets", [], action),
        };
      }
      const pattern = args[0]!;
      if (pattern === "") {
        rules.set("", action);
        return {
          rules: { ...restCurrent, unixSockets: [...rules] },
          message: formatSessionRuleMessage("sandbox.unixSockets", [""], action),
        };
      }
      if (!validPattern(pattern)) invalid(at, "expected valid patterns without whitespace-only or NUL characters");
      const normalized = resourcePattern("unixSockets", pattern);
      if (normalized === undefined) invalid(at, resourcePatternError("unixSockets", pattern));
      const error = resourceActionError("unixSockets", normalized, action);
      if (error) invalid(at, error);
      rules.set(normalized, action);
      return {
        rules: { ...restCurrent, unixSockets: [...rules], ...(unixSocketsWildcard !== undefined ? { unixSocketsWildcard } : {}) },
        message: formatSessionRuleMessage("sandbox.unixSockets", [normalized], action),
      };
    }

    // kind === "unauthenticatedSocksProxy"
    const rules = new Map(current.unauthenticatedSocksProxy);
    if (args.length === 0) {
      if (isTerminalOrChain) {
        rules.set("127.0.0.1:*", action);
        rules.delete("");
      } else {
        rules.set("", action);
        rules.delete("127.0.0.1:*");
      }
      return {
        rules: { ...current, unauthenticatedSocksProxy: [...rules] },
        message: formatSessionRuleMessage("sandbox.unauthenticatedSocksProxy", [], action),
      };
    }
    const pattern = args[0]!;
    if (pattern === "") {
      rules.set("", action);
      return {
        rules: { ...current, unauthenticatedSocksProxy: [...rules] },
        message: formatSessionRuleMessage("sandbox.unauthenticatedSocksProxy", [""], action),
      };
    }
    if (!validPattern(pattern)) invalid(at, "expected valid patterns without whitespace-only or NUL characters");
    if (environmentVariablePattern.test(pattern)) {
      invalid(at, "runtime endpoint variables require an allowlisted config group; use a literal listener endpoint or glob in session rules");
    }
    const normalized = resourcePattern("unauthenticatedSocksProxy", pattern);
    if (normalized === undefined) invalid(at, resourcePatternError("unauthenticatedSocksProxy", pattern));
    const error = resourceActionError("unauthenticatedSocksProxy", normalized, action);
    if (error) invalid(at, error);
    rules.set(normalized, action);
    return {
      rules: { ...current, unauthenticatedSocksProxy: [...rules] },
      message: formatSessionRuleMessage("sandbox.unauthenticatedSocksProxy", [normalized], action),
    };
  }

  if (options?.customTypes?.has(scope)) {
    invalid(at, `custom policy type ${JSON.stringify(scope)} only supports set ${scope} yolo|enforce`);
  }
  invalid(at, "expected set tool <pattern> [<param-pattern>] <target>, set userShell <target>, set sandbox <target>, or set sandbox.<filesystem|network|unixSockets|unauthenticatedSocksProxy> [<pattern>] <target>");
}

export function updateSessionRules(current: SessionRules, words: readonly string[], options?: SessionRuleOptions): SessionRules {
  return applySessionRuleUpdate(current, words, options).rules;
}

function sessionToolGroup(session: SessionRules): ToolGroup {
  const tools = new Map<string, ToolRule>();
  const toolSources = new Map<string, RuleSource>();
  const toolArgSources = new Map<string, Map<string, RuleSource>>();
  const toolPathSources = new Map<string, RuleSource[]>();
  for (const [selector, rule] of session.tools) {
    if (typeof rule === "string") {
      tools.set(selector, rule);
      toolSources.set(selector, {
        layer: "session",
        group: "session",
        policyType: "tool",
        ruleKey: selector,
        rawTarget: rule,
      });
    } else {
      const paths: [string, string][] = [];
      const pathSources: RuleSource[] = [];
      const seenPaths = new Set<string>();
      const argSources = new Map<string, RuleSource>();
      for (const [argPattern, action, pathPattern] of rule) {
        const src: RuleSource = {
          layer: "session",
          group: "session",
          policyType: "tool",
          ruleKey: selector,
          paramKey: argPattern,
          rawTarget: action,
        };
        argSources.set(argPattern, src);
        if (pathPattern !== undefined && !seenPaths.has(pathPattern)) {
          seenPaths.add(pathPattern);
          paths.push([pathPattern, action]);
          pathSources.push(src);
        }
      }
      tools.set(selector, { raw: new Map(rule.map(([pattern, action]) => [pattern, action])), ...(paths.length ? { paths } : {}) });
      toolArgSources.set(selector, argSources);
      if (pathSources.length) toolPathSources.set(selector, pathSources);
    }
  }
  return { type: "tool", tools, toolSources, toolArgSources, toolPathSources };
}

function makeRuleSource(
  sourceInfo: SourceLineInfo | undefined,
  group: string,
  policyType: string,
  rawTarget: string,
  jsonPath: readonly string[],
  ruleKey?: string,
  paramKey?: string,
): RuleSource {
  const line = sourceInfo?.lines?.get(JSON.stringify(jsonPath));
  return {
    layer: sourceInfo?.layer ?? "extension",
    group,
    policyType,
    ...(ruleKey !== undefined ? { ruleKey } : {}),
    ...(paramKey !== undefined ? { paramKey } : {}),
    rawTarget,
    ...(sourceInfo?.file !== undefined ? { file: sourceInfo.file } : {}),
    ...(line !== undefined ? { line } : {}),
  };
}

function parseTypedPolicy(
  groupName: string,
  policyType: string,
  rulesValue: unknown,
  location: string,
  allowedEnvironmentVariables: ReadonlySet<string>,
  shipped: boolean,
  registryTypes: ReadonlyMap<string, PolicyTypeDefinition<any, any>>,
  reviewerChains: ReadonlyMap<string, CompiledReviewerChain>,
  bareChainNames: ReadonlySet<string>,
  sourceInfo?: SourceLineInfo,
): Group {
  const targetId = `${groupName}.${policyType}`;
  if (!BUILTIN_POLICY_TYPES.has(policyType) && !registryTypes.has(policyType)) {
    invalid(location, `unknown policy type ${JSON.stringify(policyType)}`);
  }
  const terminals = typeTerminalActions(policyType, registryTypes);
  const expandTarget = (dest: string): string => dest;
  const sectionSource = makeRuleSource(sourceInfo, groupName, policyType, typeof rulesValue === "string" ? rulesValue : targetId, ["groups", groupName, policyType], policyType);

  if (policyType === "tool") {
    const tools = new Map<string, ToolRule>();
    const toolSources = new Map<string, RuleSource>();
    const toolArgSources = new Map<string, Map<string, RuleSource>>();
    const toolPathSources = new Map<string, RuleSource[]>();
    for (const [pattern, rule] of entries(rulesValue, location, undefined, true)) {
      const parsed = toolValue(rule, pattern, `${location}.${pattern}`, allowedEnvironmentVariables);
      if (typeof parsed === "string") {
        const dest = expandTarget(parsed);
        tools.set(pattern, dest);
        toolSources.set(pattern, makeRuleSource(sourceInfo, groupName, "tool", dest, ["groups", groupName, "tool", pattern], pattern));
      } else {
        const raw = new Map<string, string>();
        const argSources = new Map<string, RuleSource>();
        const pathSources: RuleSource[] = [];
        for (const [k, v] of parsed.raw) {
          const dest = expandTarget(v);
          raw.set(k, dest);
          const src = makeRuleSource(sourceInfo, groupName, "tool", dest, ["groups", groupName, "tool", pattern, k], pattern, k);
          argSources.set(k, src);
          if (parsed.paths) pathSources.push(src);
        }
        tools.set(pattern, {
          raw,
          ...(parsed.paths ? { paths: parsed.paths.map(([p, v]): [string, string] => [p, expandTarget(v)]) } : {}),
        });
        toolArgSources.set(pattern, argSources);
        if (parsed.paths) toolPathSources.set(pattern, pathSources);
      }
    }
    return { type: "tool", tools, sectionSource, toolSources, toolArgSources, toolPathSources };
  }

  if (policyType === "userShell") {
    const destination = expandTarget(target(rulesValue, location));
    if (isReadOnlyAction(destination)) invalid(location, `${destination} is only valid in sandbox filesystem rules`);
    return {
      type: "userShell",
      target: destination,
      source: makeRuleSource(sourceInfo, groupName, "userShell", destination, ["groups", groupName, "userShell"], "userShell"),
    };
  }

  if (policyType === "sandbox") {
    const sandbox = emptySandbox();
    const ruleSources: Record<Resource, Map<string, RuleSource>> = {
      network: new Map(),
      filesystem: new Map(),
      unixSockets: new Map(),
      unauthenticatedSocksProxy: new Map(),
    };
    const filesystemSubtrees = new Set<string>();
    let unixSocketsWildcard: string | undefined;
    let unixSocketsWildcardSource: RuleSource | undefined;
    const applySandboxString = (kind: Resource, rawDestination: string, at: string, jsonPath: readonly string[], ruleKey: string, sourcePolicyType: string) => {
      const destination = expandTarget(rawDestination);
      const src = makeRuleSource(sourceInfo, groupName, sourcePolicyType, destination, jsonPath, ruleKey);
      if (isReadOnlyAction(destination)) {
        if (kind !== "filesystem") invalid(at, `${destination} is a reserved filesystem action`);
        sandbox.filesystem.set("/", destination);
        ruleSources.filesystem.set("/", src);
      } else if (isAction(destination) || isReviewerChainRef(destination, reviewerChains, bareChainNames)) {
        if (kind === "network") {
          sandbox.network.set("*", destination);
          ruleSources.network.set("*", src);
        } else if (kind === "filesystem") {
          sandbox.filesystem.set("/", destination);
          ruleSources.filesystem.set("/", src);
        } else if (kind === "unauthenticatedSocksProxy") {
          sandbox.unauthenticatedSocksProxy.set("127.0.0.1:*", destination);
          ruleSources.unauthenticatedSocksProxy.set("127.0.0.1:*", src);
        } else {
          unixSocketsWildcard = destination;
          unixSocketsWildcardSource = src;
        }
      } else {
        sandbox[kind].set("", destination);
        ruleSources[kind].set("", src);
      }
    };
    if (isRecord(rulesValue)) {
      const sections = new Map(entries(rulesValue, location, [...resources]));
      for (const kind of resources) {
        if (!sections.has(kind)) continue;
        const at = `${location}.${kind}`;
        const sectionValue = sections.get(kind);
        if (isRecord(sectionValue)) {
          for (const [pattern, rawDestination] of targets(sectionValue, at, true)) {
            const destination = expandTarget(rawDestination);
            const src = makeRuleSource(sourceInfo, groupName, `sandbox.${kind}`, destination, ["groups", groupName, "sandbox", kind, pattern], pattern);
            if (pattern === "") {
              sandbox[kind].set("", destination);
              ruleSources[kind].set("", src);
              continue;
            }
            const variable = environmentVariablePattern.exec(pattern)?.[1];
            const socketVariable = shipped && targetId === `${defaultConfig.defaultGroup}.sandbox` && kind === "unixSockets" ? variable : undefined;
            const socksVariable = kind === "unauthenticatedSocksProxy" ? variable : undefined;
            const fsEnvMatch = kind === "filesystem" ? filesystemEnvPrefixPattern.exec(pattern) : null;
            if (socketVariable && !allowedEnvironmentVariables.has(socketVariable)) {
              invalid(at, `environment variable ${socketVariable} is not allowed for optional socket rules`);
            }
            if (socksVariable && (socksVariable !== socksEndpointVariable || !allowedEnvironmentVariables.has(socksVariable))) {
              invalid(at, `runtime endpoint variable ${socksVariable} is not allowed for unauthenticatedSocksProxy rules`);
            }
            const optionalSocket = socketVariable !== undefined;
            let normalized: string | undefined;
            if (fsEnvMatch) {
              const [, fsVarName, fsSuffix = ""] = fsEnvMatch;
              if (!allowedEnvironmentVariables.has(fsVarName)) {
                invalid(at, `environment variable ${fsVarName} is not allowed in sandbox.filesystem rules`);
              }
              if (fsSuffix && /[\x00-\x1f\x7f\\{}()]|\$\{|(?:^|\/)\.\.(?:\/|$)/.test(fsSuffix)) {
                invalid(at, resourcePatternError(kind, pattern));
              }
              if (shipped && targetId === `${defaultConfig.defaultGroup}.sandbox`) {
                normalized = pattern;
              } else {
                normalized = expandSandboxFilesystemEnvPattern(pattern, at, allowedEnvironmentVariables);
              }
            } else {
              normalized = optionalSocket || socksVariable ? pattern : resourcePattern(kind, pattern);
            }
            if (normalized === undefined) invalid(at, resourcePatternError(kind, pattern));
            const error = optionalSocket ? undefined : resourceActionError(kind, normalized, destination);
            if (error) invalid(at, error);
            if (sandbox[kind].has(normalized)) invalid(at, `duplicate pattern ${JSON.stringify(pattern)}`);
            sandbox[kind].set(normalized, destination);
            ruleSources[kind].set(normalized, src);
            if (kind === "filesystem" && !isSandboxGlob(normalized) && pattern.endsWith("/**")) filesystemSubtrees.add(normalized);
          }
        } else {
          applySandboxString(kind, target(sectionValue, at), at, ["groups", groupName, "sandbox", kind], kind, `sandbox.${kind}`);
        }
      }
    } else {
      const destination = expandTarget(target(rulesValue, location));
      if (isReadOnlyAction(destination)) invalid(location, `${destination} is a reserved filesystem action`);
      for (const kind of resources) applySandboxString(kind, destination, location, ["groups", groupName, "sandbox"], "sandbox", "sandbox");
    }
    return { type: "sandbox", sandbox, unixSocketsWildcard, unixSocketsWildcardSource, filesystemSubtrees, sectionSource, ruleSources };
  }

  const customType = registryTypes.get(policyType)!;
  const validated = customType.validateRules(rulesValue, {
    location,
    target: targetId,
    group: groupName,
    type: policyType,
    allowedEnvironmentVariables,
    isTerminalAction: (candidate) => terminals.has(candidate) || isReviewerChainRef(candidate, reviewerChains, bareChainNames),
    resolveTarget: expandTarget,
  });
  if (!isRecord(validated) || !Object.hasOwn(validated, "compiled")) {
    invalid(location, `policy type ${JSON.stringify(policyType)} validateRules must return { compiled, references? }`);
  }
  const refs: string[] = [];
  if (validated.references !== undefined) {
    for (const rawRef of validated.references) {
      if (typeof rawRef !== "string" || !rawRef.trim() || rawRef.includes("\0")) {
        invalid(location, `invalid policy target reference ${JSON.stringify(rawRef)}`);
      }
      const ref = expandTarget(rawRef);
      if (!terminals.has(ref) && !isReviewerChainRef(ref, reviewerChains, bareChainNames)) refs.push(ref);
    }
  }
  return { type: policyType, compiled: validated.compiled, references: refs, sectionSource };
}

function validateGroupName(groupName: string, location: string): void {
  if (groupName.includes(".")) invalid(location, `group name ${JSON.stringify(groupName)} must not contain "."`);
  if (groupName === "*" || groupName === "**") invalid(location, "wildcard fallback keys cannot be group names");
  if (isReadOnlyAction(groupName)) invalid(location, `${groupName} is a reserved filesystem action`);
  if (isAction(groupName)) invalid(location, "built-in terminal actions cannot be declared as groups");
}

function parseGroupBlock(
  groupName: string,
  definition: unknown,
  location: string,
  shipped: boolean,
  registryTypes: ReadonlyMap<string, PolicyTypeDefinition<any, any>>,
  reviewerChains: ReadonlyMap<string, CompiledReviewerChain>,
  bareChainNames: ReadonlySet<string>,
  sourceInfo?: SourceLineInfo,
): Map<string, Group> {
  validateGroupName(groupName, location);
  const group = new Map(entries(definition, location));
  const allowedEnvironmentVariables = new Set<string>();
  if (group.has("allowedEnvironmentVariables")) {
    const allowed = group.get("allowedEnvironmentVariables");
    if (!Array.isArray(allowed) || !allowed.every((entry) => typeof entry === "string" && environmentName.test(entry))) {
      invalid(`${location}.allowedEnvironmentVariables`, "expected an array of shell environment variable names");
    }
    for (const entry of allowed) allowedEnvironmentVariables.add(entry);
  }
  const compiled = new Map<string, Group>();
  for (const [policyType, rulesValue] of group) {
    if (policyType === "allowedEnvironmentVariables" || policyType === "reviewerChains") continue;
    const at = `${location}.${policyType}`;
    if (policyType.includes(".")) invalid(at, `policy type name ${JSON.stringify(policyType)} must not contain "."`);
    const entry = parseTypedPolicy(groupName, policyType, rulesValue, at, allowedEnvironmentVariables, shipped, registryTypes, reviewerChains, bareChainNames, sourceInfo);
    compiled.set(`${groupName}.${policyType}`, entry);
  }
  return compiled;
}

const reservedChainNames = new Set(["allow", "deny", "ask", "allowRead", "denyWrite", "allowedEnvironmentVariables", "reviewerChains", "__proto__", "constructor", "prototype", "*", "**", "^", "$"]);
const reservedReviewerNames = new Set(["^", "$", "__proto__", "constructor", "prototype"]);

function parseSingleReviewerStep(
  name: string,
  rawEntry: unknown,
  location: string,
  registryReviewers: ReadonlyMap<string, ReviewerDefinition<any>>,
): CompiledReviewerStep {
  if (!name || name.trim() !== name || name.includes("\0")) invalid(location, "reviewer name must not be empty or have leading or trailing whitespace");
  if (reservedReviewerNames.has(name)) invalid(location, `reserved name ${JSON.stringify(name)} cannot be a reviewer`);
  const isBuiltin = BUILTIN_REVIEWERS.has(name);
  const def = registryReviewers.get(name);
  if (!isBuiltin && !def) invalid(location, `unknown reviewer ${JSON.stringify(name)}`);
  if (!isRecord(rawEntry)) invalid(location, "expected an object");
  let config: unknown = rawEntry;
  if (name === "ai-reviewer") {
    try {
      config = validateAiReviewerConfig(rawEntry, { location, name });
    } catch (error) {
      invalid(location, error instanceof Error ? error.message : String(error));
    }
  } else if (isBuiltin) {
    const extra = Object.keys(rawEntry);
    if (extra.length > 0) invalid(location, `unknown key ${JSON.stringify(extra[0])}`);
    config = {};
  } else if (def?.validateConfig) {
    config = def.validateConfig(rawEntry, { location, name });
  } else {
    config = structuredClone(rawEntry);
  }
  return { name, config };
}

const VALID_STRICTNESS_COMPARISONS: ReadonlySet<string> = new Set([
  "stricter",
  "equal",
  "looser",
  "incomparable",
]);

function isValidStrictnessComparison(value: unknown): value is "stricter" | "equal" | "looser" | "incomparable" {
  return typeof value === "string" && VALID_STRICTNESS_COMPARISONS.has(value);
}

function isComparisonLoosening(result: "stricter" | "equal" | "looser" | "incomparable"): boolean {
  return result === "looser" || result === "incomparable";
}

function reviewerStrictnessComparator(
  name: string,
  registryReviewers: ReadonlyMap<string, ReviewerDefinition<any>>,
): ((config: unknown, baseline: unknown, ctx: { location: string; name: string }) => unknown) | undefined {
  if (name === "ai-reviewer") {
    return (config, baseline) =>
      compareAiReviewerConfigStrictness(
        config as AiReviewerConfig,
        baseline as AiReviewerConfig | undefined,
      );
  }
  if (name === "pi2.nvim") {
    return () => "equal";
  }
  return registryReviewers.get(name)?.compareConfigStrictness;
}

function isReviewerHuman(
  name: string,
  registryReviewers: ReadonlyMap<string, ReviewerDefinition<any>>,
): boolean | undefined {
  if (name === "pi2.nvim") return true;
  if (name === "ai-reviewer") return false;
  const def = registryReviewers.get(name);
  return typeof def?.isHuman === "boolean" ? def.isHuman : undefined;
}

function isReviewerChainLoosening(
  projectChainName: string,
  globalChainName: string,
  reviewerChains: ReadonlyMap<string, CompiledReviewerChain> | undefined,
  registryReviewers: ReadonlyMap<string, ReviewerDefinition<any>> | undefined,
): boolean {
  if (projectChainName === globalChainName) return false;
  const projectChain = reviewerChains?.get(projectChainName);
  const globalChain = reviewerChains?.get(globalChainName);
  if (!projectChain || !globalChain) return true;
  const pSteps = projectChain.steps;
  const gSteps = globalChain.steps;
  const reviewers = registryReviewers ?? emptyRegistryReviewers;

  let pHasNonHuman = false;
  for (const step of pSteps) {
    const human = isReviewerHuman(step.name, reviewers);
    if (human === undefined) return true;
    if (!human) pHasNonHuman = true;
  }
  let gHasNonHuman = false;
  for (const step of gSteps) {
    const human = isReviewerHuman(step.name, reviewers);
    if (human === undefined) return true;
    if (!human) gHasNonHuman = true;
  }
  if (pHasNonHuman && !gHasNonHuman) return true;
  if (!pHasNonHuman && gHasNonHuman) return false;

  if (pSteps.length !== gSteps.length) return true;

  for (let i = 0; i < pSteps.length; i++) {
    const pStep = pSteps[i]!;
    const gStep = gSteps[i]!;
    if (pStep.name !== gStep.name) return true;
    const comparator = reviewerStrictnessComparator(pStep.name, reviewers);
    if (typeof comparator !== "function") return true;
    try {
      const comparison = comparator(pStep.config, gStep.config, {
        location: `reviewerChains.${projectChainName}.${pStep.name}`,
        name: pStep.name,
      });
      if (!isValidStrictnessComparison(comparison) || isComparisonLoosening(comparison)) return true;
    } catch {
      return true;
    }
  }

  return false;
}

type RawReviewerChain = {
  fullId: string;
  ownerGroup: string;
  chainName: string;
  origin: Origin;
  steps: readonly CompiledReviewerStep[];
  prepend?: string;
  append?: string;
};

function parseGroupReviewerChains(
  groupEntries: readonly [string, unknown][],
  origin: Origin,
  inherited: ReadonlyMap<string, CompiledReviewerChain> | undefined,
  globalDefaultGroup: string | undefined,
  registryTypes: ReadonlyMap<string, PolicyTypeDefinition<any, any>>,
  registryReviewers: ReadonlyMap<string, ReviewerDefinition<any>>,
  chainKeyOrder?: ReadonlyMap<string, readonly string[]>,
): { chains: Map<string, CompiledReviewerChain>; definedNames: Set<string> } {
  const rawNew = new Map<string, RawReviewerChain>();
  const definedNames = new Set<string>();
  for (const [groupName, definition] of groupEntries) {
    const groupLocation = `groups.${groupName}`;
    validateGroupName(groupName, groupLocation);
    const groupMap = new Map(entries(definition, groupLocation));
    if (!groupMap.has("reviewerChains")) continue;
    const chainsLocation = `${groupLocation}.reviewerChains`;
    for (const [chainName, rawChain] of entries(groupMap.get("reviewerChains"), chainsLocation)) {
      const location = `${chainsLocation}.${chainName}`;
      if (!chainName || chainName.trim() !== chainName || chainName.includes("\0")) {
        invalid(location, "reviewer chain name must not be empty or have leading or trailing whitespace");
      }
      if (chainName.includes(".")) {
        invalid(location, `reviewer chain name ${JSON.stringify(chainName)} must not contain "."`);
      }
      if (reservedChainNames.has(chainName)) {
        invalid(location, `reserved name ${JSON.stringify(chainName)} cannot be a reviewer chain`);
      }
      if (isPolicyType(chainName, registryTypes)) {
        invalid(location, `reviewer chain ${JSON.stringify(chainName)} conflicts with policy type ${JSON.stringify(chainName)}`);
      }
      const fullId = `${groupName}.${chainName}`;
      if (inherited?.has(fullId)) {
        invalid(location, `cannot redefine reviewer chain ${JSON.stringify(fullId)}`);
      }
      let prepend: string | undefined;
      let append: string | undefined;
      const steps: CompiledReviewerStep[] = [];
      let chainEntries: [string, unknown][];
      const orderedKeys = chainKeyOrder?.get(fullId);
      if (orderedKeys) {
        if (!isRecord(rawChain)) invalid(location, "expected an object");
        chainEntries = [];
        for (const key of orderedKeys) {
          if (!key.trim() || key.includes("\0")) {
            invalid(location, "invalid empty or NUL-containing key");
          }
          chainEntries.push([key, rawChain[key]]);
        }
      } else {
        chainEntries = entries(rawChain, location);
      }
      for (const [key, val] of chainEntries) {
        const entryLocation = `${location}.${key}`;
        if (key === "^") {
          if (typeof val !== "string" || !val.trim() || val.trim() !== val || val.includes("\0")) {
            invalid(entryLocation, 'expected a non-empty reviewer chain name for "^"');
          }
          prepend = val;
        } else if (key === "$") {
          if (typeof val !== "string" || !val.trim() || val.trim() !== val || val.includes("\0")) {
            invalid(entryLocation, 'expected a non-empty reviewer chain name for "$"');
          }
          append = val;
        } else {
          steps.push(parseSingleReviewerStep(key, val, entryLocation, registryReviewers));
        }
      }
      rawNew.set(fullId, { fullId, ownerGroup: groupName, chainName, origin, steps, prepend, append });
      definedNames.add(fullId);
    }
  }

  const resolved = new Map<string, CompiledReviewerChain>(inherited);
  const visiting = new Set<string>();
  const hasChain = (id: string): boolean => resolved.has(id) || rawNew.has(id);

  function resolveRef(ownerGroup: string, ref: string): string | undefined {
    if (ref.includes(".")) return hasChain(ref) ? ref : undefined;
    const direct = `${ownerGroup}.${ref}`;
    if (hasChain(direct)) return direct;
    if (globalDefaultGroup !== undefined) {
      const globalTarget = `${globalDefaultGroup}.${ref}`;
      if (hasChain(globalTarget)) return globalTarget;
    }
    const builtinTarget = `${defaultConfig.defaultGroup}.${ref}`;
    if (hasChain(builtinTarget)) return builtinTarget;
    return undefined;
  }

  function expand(fullId: string): CompiledReviewerChain {
    const existing = resolved.get(fullId);
    if (existing) return existing;
    if (visiting.has(fullId)) {
      invalid("reviewerChains", `cycle involving reviewer chain ${JSON.stringify(fullId)}`);
    }
    const raw = rawNew.get(fullId)!;
    visiting.add(fullId);
    const expandedSteps: CompiledReviewerStep[] = [];
    if (raw.prepend !== undefined) {
      const targetId = resolveRef(raw.ownerGroup, raw.prepend);
      if (targetId === undefined) {
        invalid(`groups.${raw.ownerGroup}.reviewerChains.${raw.chainName}.^`, `unknown reviewer chain ${JSON.stringify(raw.prepend)}`);
      }
      expandedSteps.push(...expand(targetId).steps);
    }
    expandedSteps.push(...raw.steps);
    if (raw.append !== undefined) {
      const targetId = resolveRef(raw.ownerGroup, raw.append);
      if (targetId === undefined) {
        invalid(`groups.${raw.ownerGroup}.reviewerChains.${raw.chainName}.$`, `unknown reviewer chain ${JSON.stringify(raw.append)}`);
      }
      expandedSteps.push(...expand(targetId).steps);
    }
    visiting.delete(fullId);
    const compiled: CompiledReviewerChain = { name: fullId, steps: expandedSteps, origin: raw.origin };
    resolved.set(fullId, compiled);
    return compiled;
  }

  for (const fullId of rawNew.keys()) expand(fullId);
  return { chains: resolved, definedNames };
}

function groupReferences(
  group: Group,
  reviewerChains: ReadonlyMap<string, CompiledReviewerChain>,
  bareChainNames: ReadonlySet<string>,
): string[] {
  const keep = (dest: string) => !isAction(dest) && !isReviewerChainRef(dest, reviewerChains, bareChainNames);
  if (group.type === "tool") {
    const refs: string[] = [];
    for (const [, rule] of (group as ToolGroup).tools) {
      if (typeof rule === "string") {
        if (keep(rule)) refs.push(rule);
      } else {
        for (const next of rule.raw.values()) if (keep(next)) refs.push(next);
      }
    }
    return refs;
  }
  if (group.type === "userShell") {
    const next = (group as UserShellGroup).target;
    return keep(next) ? [next] : [];
  }
  if (group.type === "sandbox") {
    const refs: string[] = [];
    for (const rules of Object.values((group as SandboxGroup).sandbox)) {
      for (const next of rules.values()) if (!isTerminalAction(next) && !isReviewerChainRef(next, reviewerChains, bareChainNames)) refs.push(next);
    }
    return refs;
  }
  return [...(group as CustomGroup).references];
}

function validateGroupsGraph(
  groups: ReadonlyMap<string, Group>,
  registryTypes: ReadonlyMap<string, PolicyTypeDefinition<any, any>>,
  reviewerChains: ReadonlyMap<string, CompiledReviewerChain>,
  skipNames?: ReadonlySet<string>,
  projectFallback?: { projectGroupNames: ReadonlySet<string>; globalDefaultGroup: string },
): void {
  const bareChainNames = bareChainNamesOf(reviewerChains);
  const resolveSameOrInheritedType = (ownerGroup: string, typeName: string): string | undefined => {
    const direct = `${ownerGroup}.${typeName}`;
    if (groups.has(direct)) return direct;
    if (projectFallback?.projectGroupNames.has(ownerGroup)) {
      const inherited = `${projectFallback.globalDefaultGroup}.${typeName}`;
      if (groups.has(inherited)) return inherited;
    }
    return undefined;
  };
  for (const name of groups.keys()) {
    if (reviewerChains.has(name)) {
      invalid(`groups.${name}`, `policy target ${JSON.stringify(name)} conflicts with reviewer chain ${JSON.stringify(name)}`);
    }
  }
  for (const [name, group] of groups) {
    if (skipNames?.has(name)) continue;
    const location = `groups.${name}`;
    if (group.type === "tool") {
      const checkToolTarget = (pattern: string, dest: string, at: string) => {
        if (isAction(dest) || isReviewerChainRef(dest, reviewerChains, bareChainNames)) return;
        if (isReadOnlyAction(dest)) invalid(at, `${dest} is only valid in sandbox filesystem rules`);
        if (isPolicyType(dest, registryTypes)) {
          if (dest === "tool") invalid(at, `cycle involving ${JSON.stringify(dest)}`);
          if (dest === "sandbox") {
            if (!supportsSandboxRouteSelector(pattern)) {
              invalid(at, `sandbox policy ${JSON.stringify(dest)} requires a tool with a supported sandbox route, not ${JSON.stringify(pattern)}`);
            }
            return;
          }
          invalid(at, `tool rule cannot target ${dest} policy ${JSON.stringify(dest)}`);
        }
        const targetGroup = groups.get(dest);
        if (!targetGroup) invalid(at, `unknown policy target ${JSON.stringify(dest)}`);
        if (targetGroup.type === "tool") return;
        if (targetGroup.type === "sandbox") {
          if (!supportsSandboxRouteSelector(pattern)) {
            invalid(at, `sandbox policy ${JSON.stringify(dest)} requires a tool with a supported sandbox route, not ${JSON.stringify(pattern)}`);
          }
          return;
        }
        invalid(at, `tool rule cannot target ${targetGroup.type} policy ${JSON.stringify(dest)}`);
      };
      for (const [pattern, rule] of (group as ToolGroup).tools) {
        const at = `${location}.${pattern}`;
        if (typeof rule === "string") checkToolTarget(pattern, rule, at);
        else for (const [arg, dest] of rule.raw) checkToolTarget(pattern, dest, `${at}.${arg}`);
      }
    } else if (group.type === "userShell") {
      const dest = (group as UserShellGroup).target;
      const at = location;
      if (!isAction(dest) && !isReviewerChainRef(dest, reviewerChains, bareChainNames)) {
        if (isPolicyType(dest, registryTypes)) {
          if (dest === "userShell") invalid(at, `cycle involving ${JSON.stringify(dest)}`);
          if (dest === "tool") invalid(at, `userShell cannot route to ${dest} policy ${JSON.stringify(dest)}`);
        } else {
          const targetGroup = groups.get(dest);
          if (!targetGroup) invalid(at, `unknown policy target ${JSON.stringify(dest)}`);
          if (targetGroup.type === "tool") {
            invalid(at, `userShell cannot route to ${targetGroup.type} policy ${JSON.stringify(dest)}`);
          }
        }
      }
    } else if (group.type === "sandbox") {
      const sb = (group as SandboxGroup).sandbox;
      for (const kind of resources) {
        for (const [, dest] of sb[kind]) {
          if (isTerminalAction(dest) || isReviewerChainRef(dest, reviewerChains, bareChainNames)) {
            if (isReadOnlyAction(dest) && kind !== "filesystem") {
              invalid(`${location}.${kind}`, `${dest} is only valid in sandbox filesystem rules`);
            }
            continue;
          }
          if (isPolicyType(dest, registryTypes)) {
            if (dest === "sandbox") invalid(`${location}.${kind}`, `cycle involving ${JSON.stringify(dest)}`);
            if (dest === "tool" || dest === "userShell") {
              invalid(`${location}.${kind}`, `sandbox cannot route to ${dest} policy ${JSON.stringify(dest)}`);
            }
            if (kind === "filesystem" || kind === "unixSockets") {
              invalid(`${location}.${kind}`, `sandbox.${kind} cannot route to custom policy type ${JSON.stringify(dest)}; custom sandbox routes are only supported for network and unauthenticatedSocksProxy`);
            }
            continue;
          }
          const targetGroup = groups.get(dest);
          if (!targetGroup) invalid(`${location}.${kind}`, `unknown policy target ${JSON.stringify(dest)}`);
          if (targetGroup.type === "tool" || targetGroup.type === "userShell") {
            invalid(`${location}.${kind}`, `sandbox cannot route to ${targetGroup.type} policy ${JSON.stringify(dest)}`);
          }
          if (targetGroup.type !== "sandbox" && (kind === "filesystem" || kind === "unixSockets")) {
            invalid(`${location}.${kind}`, `sandbox.${kind} cannot route to custom policy type ${JSON.stringify(targetGroup.type)}; custom sandbox routes are only supported for network and unauthenticatedSocksProxy`);
          }
        }
      }
    } else {
      const terminals = typeTerminalActions(group.type, registryTypes);
      for (const ref of (group as CustomGroup).references) {
        if (!terminals.has(ref) && !isReviewerChainRef(ref, reviewerChains, bareChainNames) && !groups.has(ref) && !isPolicyType(ref, registryTypes)) {
          invalid(location, `unknown policy target ${JSON.stringify(ref)}`);
        }
        if (ref === group.type) invalid(location, `cycle involving ${JSON.stringify(ref)}`);
      }
    }
  }

  // Enforce transitive routing restrictions for built-in sandbox and userShell policies:
  // - sandbox cannot route to tool or userShell (directly or indirectly via custom types).
  // - userShell cannot route to tool (directly or indirectly via custom types).
  const checkTransitiveRestriction = (
    name: string,
    group: Group,
    refGroup: string,
    forbidden: ReadonlySet<string>,
    label: string,
  ): void => {
    const seen = new Set<string>();
    const stack = [...groupReferences(group, reviewerChains, bareChainNames)];
    while (stack.length) {
      const next = stack.pop()!;
      if (seen.has(next)) continue;
      seen.add(next);
      if (forbidden.has(next)) {
        invalid(`groups.${name}`, `${label} cannot route to ${next} policy ${JSON.stringify(next)}`);
      }
      const resolvedNext = isPolicyType(next, registryTypes)
        ? resolveSameOrInheritedType(refGroup, next)
        : next;
      const targetGroup = resolvedNext !== undefined ? groups.get(resolvedNext) : undefined;
      if (!targetGroup) continue;
      if (forbidden.has(targetGroup.type)) {
        invalid(`groups.${name}`, `${label} cannot route to ${targetGroup.type} policy ${JSON.stringify(next)}`);
      }
      for (const ref of groupReferences(targetGroup, reviewerChains, bareChainNames)) stack.push(ref);
    }
  };
  const sandboxForbidden = new Set(["tool", "userShell"]);
  const userShellForbidden = new Set(["tool"]);
  for (const [name, group] of groups) {
    if (skipNames?.has(name)) continue;
    if (group.type === "sandbox") {
      checkTransitiveRestriction(name, group, groupNameOf(name), sandboxForbidden, "sandbox");
    } else if (group.type === "userShell") {
      checkTransitiveRestriction(name, group, groupNameOf(name), userShellForbidden, "userShell");
    }
  }
  if (projectFallback) {
    for (const projectGroup of projectFallback.projectGroupNames) {
      for (const [typeName, forbidden, label] of [
        ["sandbox", sandboxForbidden, "sandbox"],
        ["userShell", userShellForbidden, "userShell"],
      ] as const) {
        const resolved = resolveSameOrInheritedType(projectGroup, typeName);
        if (resolved !== undefined && resolved !== `${projectGroup}.${typeName}`) {
          const inheritedGroup = groups.get(resolved);
          if (inheritedGroup) {
            checkTransitiveRestriction(resolved, inheritedGroup, projectGroup, forbidden, label);
          }
        }
      }
    }
  }

  const visiting = new Set<string>();
  const visited = new Set<string>();
  function visit(name: string, refGroup: string): void {
    const key = `${refGroup}\0${name}`;
    if (visited.has(key)) return;
    if (visiting.has(key)) invalid("groups", `cycle involving ${JSON.stringify(name)}`);
    const group = groups.get(name);
    if (group) {
      visiting.add(key);
      for (const next of groupReferences(group, reviewerChains, bareChainNames)) {
        if (isPolicyType(next, registryTypes)) {
          const resolved = resolveSameOrInheritedType(refGroup, next);
          if (resolved !== undefined) visit(resolved, refGroup);
        } else {
          visit(next, refGroup);
        }
      }
      visiting.delete(key);
      visited.add(key);
    }
  }
  for (const name of groups.keys()) visit(name, groupNameOf(name));
  if (projectFallback) {
    for (const projectGroup of projectFallback.projectGroupNames) {
      for (const [name, group] of groups) {
        if (groupNameOf(name) === projectFallback.globalDefaultGroup) {
          const resolved = resolveSameOrInheritedType(projectGroup, group.type);
          if (resolved !== undefined) visit(resolved, projectGroup);
        }
      }
    }
  }
}

function assertProjectCustomTypesAllowed(
  compiledGroups: ReadonlyMap<string, Group>,
  inherited: { defaultGroup?: string; groups: ReadonlyMap<string, Group> } | undefined,
  registryTypes: ReadonlyMap<string, PolicyTypeDefinition<any, any>>,
  allowLoosening: boolean,
): void {
  for (const [targetId, entry] of compiledGroups) {
    if (BUILTIN_POLICY_TYPES.has(entry.type)) continue;
    const typeDef = registryTypes.get(entry.type);
    if (!typeDef) continue;
    const location = `groups.${targetId}`;
    if (typeof typeDef.compareConfigStrictness !== "function") {
      invalid(
        location,
        `policy type ${JSON.stringify(entry.type)} does not implement compareConfigStrictness; project config cannot configure or loosen it`,
      );
    }
    let globalTarget: string | undefined;
    let globalCompiled: unknown;
    if (inherited) {
      const preferredGlobalTarget = inherited.defaultGroup ? `${inherited.defaultGroup}.${entry.type}` : undefined;
      if (preferredGlobalTarget && inherited.groups.get(preferredGlobalTarget)?.type === entry.type) {
        globalTarget = preferredGlobalTarget;
        globalCompiled = (inherited.groups.get(preferredGlobalTarget) as CustomGroup).compiled;
      } else if (typeDef.defaultTarget && inherited.groups.get(typeDef.defaultTarget)?.type === entry.type) {
        globalTarget = typeDef.defaultTarget;
        globalCompiled = (inherited.groups.get(typeDef.defaultTarget) as CustomGroup).compiled;
      }
    }
    let comparison: unknown;
    try {
      comparison = typeDef.compareConfigStrictness((entry as CustomGroup).compiled, globalCompiled, {
        location,
        type: entry.type,
        target: targetId,
        ...(globalTarget ? { baselineTarget: globalTarget } : {}),
      });
    } catch (error) {
      invalid(location, error instanceof Error ? error.message : String(error));
    }
    if (!isValidStrictnessComparison(comparison)) {
      invalid(location, `policy type ${JSON.stringify(entry.type)}.compareConfigStrictness must return "stricter", "equal", "looser", or "incomparable"`);
    }
    if (isComparisonLoosening(comparison) && !allowLoosening) {
      throw new ProjectPolicyLooseningError(
        `${location}: project config loosens global policy for type ${JSON.stringify(entry.type)}`,
      );
    }
  }
}

function assertProjectDefaultGroupCustomTypesAllowed(
  defaultGroup: string,
  groups: ReadonlyMap<string, Group>,
  projectGroupNames: ReadonlySet<string>,
  projectCompiledTargets: ReadonlySet<string>,
  inherited: { defaultGroup?: string; groups: ReadonlyMap<string, Group> },
  registryTypes: ReadonlyMap<string, PolicyTypeDefinition<any, any>>,
  allowLoosening: boolean,
): void {
  const location = "config.defaultGroup";
  for (const [typeName, typeDef] of registryTypes) {
    const globalCandidate = inherited.defaultGroup ? `${inherited.defaultGroup}.${typeName}` : undefined;
    const globalTarget = globalCandidate && inherited.groups.get(globalCandidate)?.type === typeName
      ? globalCandidate
      : (typeDef.defaultTarget && inherited.groups.get(typeDef.defaultTarget)?.type === typeName
          ? typeDef.defaultTarget
          : undefined);
    const projectCandidate = `${defaultGroup}.${typeName}`;
    const projectTarget = groups.get(projectCandidate)?.type === typeName
      ? projectCandidate
      : (projectGroupNames.has(defaultGroup) && globalCandidate && groups.get(globalCandidate)?.type === typeName
          ? globalCandidate
          : (typeDef.defaultTarget && groups.get(typeDef.defaultTarget)?.type === typeName
              ? typeDef.defaultTarget
              : undefined));
    if (typeof typeDef.compareConfigStrictness !== "function") {
      if (!allowLoosening && (projectTarget !== globalTarget || (projectTarget !== undefined && defaultGroup !== inherited.defaultGroup))) {
        throw new ProjectPolicyLooseningError(
          `${location}: policy type ${JSON.stringify(typeName)} does not implement compareConfigStrictness; project defaultGroup cannot change its effective target`,
        );
      }
      continue;
    }
    if (projectTarget === globalTarget) continue;
    if (projectTarget && projectCompiledTargets.has(projectTarget)) continue;
    if (projectTarget === undefined) {
      if (!allowLoosening) {
        throw new ProjectPolicyLooseningError(
          `${location}: project defaultGroup ${JSON.stringify(defaultGroup)} drops global policy for type ${JSON.stringify(typeName)}`,
        );
      }
      continue;
    }
    const projectCompiled = (groups.get(projectTarget) as CustomGroup).compiled;
    const globalCompiled = globalTarget ? (inherited.groups.get(globalTarget) as CustomGroup).compiled : undefined;
    let comparison: unknown;
    try {
      comparison = typeDef.compareConfigStrictness(projectCompiled, globalCompiled, {
        location,
        type: typeName,
        target: projectTarget,
        ...(globalTarget ? { baselineTarget: globalTarget } : {}),
      });
    } catch (error) {
      invalid(location, error instanceof Error ? error.message : String(error));
    }
    if (!isValidStrictnessComparison(comparison)) {
      invalid(location, `policy type ${JSON.stringify(typeName)}.compareConfigStrictness must return "stricter", "equal", "looser", or "incomparable"`);
    }
    if (isComparisonLoosening(comparison) && !allowLoosening) {
      throw new ProjectPolicyLooseningError(
        `${location}: project defaultGroup ${JSON.stringify(defaultGroup)} loosens global policy for type ${JSON.stringify(typeName)}`,
      );
    }
  }
}

function parseConfig(
  value: unknown,
  global: boolean,
  inherited: { defaultGroup?: string; groupNames: ReadonlySet<string>; groups: ReadonlyMap<string, Group>; reviewerChains: ReadonlyMap<string, CompiledReviewerChain> } | undefined,
  registryTypes: ReadonlyMap<string, PolicyTypeDefinition<any, any>>,
  registryReviewers: ReadonlyMap<string, ReviewerDefinition<any>>,
  allowProjectLoosening = false,
  chainKeyOrder?: ReadonlyMap<string, readonly string[]>,
  sourceInfo?: SourceLineInfo,
): Config {
  const shipped = value === defaultConfig;
  const origin: Origin = shipped ? builtinOrigin : global ? globalOrigin : projectOrigin;
  const keys = ["groups", "defaultGroup"];
  if (global) keys.push("approvalTimeoutMs");
  const root = new Map(entries(value, "config", keys));
  const timeout = root.has("approvalTimeoutMs") ? root.get("approvalTimeoutMs") : defaultConfig.approvalTimeoutMs;
  if (typeof timeout !== "number" || !Number.isInteger(timeout) || timeout < 0 || timeout > 2_147_483_647) {
    invalid("config.approvalTimeoutMs", "expected an integer from 0 to 2147483647");
  }

  const groupNames = new Set(inherited?.groupNames);
  const definedGroupNames = new Set<string>();
  const rawGroupEntries = root.has("groups") ? entries(root.get("groups"), "groups") : [];
  for (const [groupName] of rawGroupEntries) {
    const location = `groups.${groupName}`;
    if (groupNames.has(groupName)) invalid(location, `cannot redefine group ${JSON.stringify(groupName)}`);
    validateGroupName(groupName, location);
    groupNames.add(groupName);
    definedGroupNames.add(groupName);
  }

  let defaultGroup: string | undefined;
  if (root.has("defaultGroup")) {
    const at = "config.defaultGroup";
    defaultGroup = target(root.get("defaultGroup"), at);
    if (isReadOnlyAction(defaultGroup)) invalid(at, `${defaultGroup} is a reserved filesystem action`);
    if (!groupNames.has(defaultGroup)) invalid(at, `unknown group ${JSON.stringify(defaultGroup)}`);
  } else if (definedGroupNames.size > 0) {
    defaultGroup = definedGroupNames.values().next().value;
  }

  const globalDefaultForChains = global ? (defaultGroup ?? inherited?.defaultGroup) : inherited?.defaultGroup;
  const parsedChains = parseGroupReviewerChains(
    rawGroupEntries,
    origin,
    inherited?.reviewerChains,
    globalDefaultForChains,
    registryTypes,
    registryReviewers,
    chainKeyOrder,
  );
  const reviewerChains = parsedChains.chains;
  const definedReviewerChainNames = parsedChains.definedNames;
  const bareChainNames = bareChainNamesOf(reviewerChains);

  const groups = new Map(inherited?.groups);
  const projectCompiledTargets = new Set<string>();
  for (const [groupName, definition] of rawGroupEntries) {
    const location = `groups.${groupName}`;
    const compiled = parseGroupBlock(groupName, definition, location, shipped, registryTypes, reviewerChains, bareChainNames, sourceInfo);
    if (!global) {
      assertProjectCustomTypesAllowed(compiled, inherited, registryTypes, allowProjectLoosening);
    }
    for (const [targetId, entry] of compiled) {
      groups.set(targetId, entry);
      if (!global) projectCompiledTargets.add(targetId);
    }
  }

  if (!global && inherited && defaultGroup !== undefined) {
    assertProjectDefaultGroupCustomTypesAllowed(defaultGroup, groups, definedGroupNames, projectCompiledTargets, inherited, registryTypes, allowProjectLoosening);
  }

  validateGroupsGraph(
    groups,
    registryTypes,
    reviewerChains,
    inherited && definedReviewerChainNames.size === 0 ? new Set(inherited.groups.keys()) : undefined,
    !global && inherited?.defaultGroup ? { projectGroupNames: definedGroupNames, globalDefaultGroup: inherited.defaultGroup } : undefined,
  );

  return {
    defaultGroup,
    groupNames,
    definedGroupNames,
    groups,
    reviewerChains,
    definedReviewerChainNames,
    approvalTimeoutMs: timeout,
  };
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

const builtinOrigin = 0;
const globalOrigin = 1;
const projectOrigin = 2;
const sessionOrigin = 3;
type Origin = typeof builtinOrigin | typeof globalOrigin | typeof projectOrigin | typeof sessionOrigin;

type RankedDecision = {
  target: string;
  isTerminal: boolean;
  targetType?: string;
  specificity: Specificity;
  origin: Origin;
  group?: string;
  metadata?: Record<string, unknown>;
  source?: RuleSource;
  delegatedVia?: readonly RuleSource[];
};

type CompareContext = {
  reviewerChains: ReadonlyMap<string, CompiledReviewerChain>;
  registryReviewers: ReadonlyMap<string, ReviewerDefinition<any>>;
};

function decisionPriority(
  decision: Pick<RankedDecision, "target" | "isTerminal">,
  reviewerChains?: ReadonlyMap<string, CompiledReviewerChain>,
): number {
  if (!decision.isTerminal) return 3;
  if (decision.target === "deny") return 0;
  if (decision.target === "ask") return 1;
  if (reviewerChains?.has(decision.target)) return 2;
  if (decision.target === "denyWrite") return 4;
  if (decision.target === "allowRead") return 5;
  return 6;
}

function compareSpecificity(a: Specificity, b: Specificity): number {
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    if ((a[i] ?? 0) !== (b[i] ?? 0)) return (a[i] ?? 0) - (b[i] ?? 0);
  }
  return 0;
}

function compareDecisions(a: RankedDecision, b: RankedDecision, preferProject: boolean, compareCtx?: CompareContext): number {
  const specificity = compareSpecificity(a.specificity, b.specificity);
  if (specificity !== 0) return specificity;
  if (!a.isTerminal && !b.isTerminal) return 0;
  const project = Number(b.origin === projectOrigin) - Number(a.origin === projectOrigin);
  const priorityA = decisionPriority(a, compareCtx?.reviewerChains);
  const priorityB = decisionPriority(b, compareCtx?.reviewerChains);
  const priority = priorityA - priorityB;
  const preferProjectTie = preferProject && a.isTerminal && b.isTerminal;
  if (preferProjectTie && project !== 0) return project;
  if (priority !== 0) return priority;
  if (!preferProject && priorityA === 2 && priorityB === 2 && a.target !== b.target) {
    if (a.origin === projectOrigin && b.origin !== projectOrigin) {
      return isReviewerChainLoosening(a.target, b.target, compareCtx?.reviewerChains, compareCtx?.registryReviewers) ? 1 : -1;
    }
    if (b.origin === projectOrigin && a.origin !== projectOrigin) {
      return isReviewerChainLoosening(b.target, a.target, compareCtx?.reviewerChains, compareCtx?.registryReviewers) ? -1 : 1;
    }
  }
  return b.origin - a.origin;
}

type DecisionBucket = { terminal?: RankedDecision; route?: RankedDecision };

function addToBucket(
  bucket: DecisionBucket,
  candidate: RankedDecision | undefined,
  preferProject: boolean,
  firstWins = false,
  compareCtx?: CompareContext,
): void {
  if (!candidate) return;
  const current = bucket.terminal ?? bucket.route;
  if (current) {
    const spec = compareSpecificity(candidate.specificity, current.specificity);
    if (spec > 0) return;
    if (spec < 0) {
      bucket.terminal = undefined;
      bucket.route = undefined;
    } else if (firstWins) {
      return;
    }
  }
  if (candidate.isTerminal) {
    if (!bucket.terminal || compareDecisions(candidate, bucket.terminal, preferProject, compareCtx) < 0) {
      bucket.terminal = candidate;
    }
  } else if (!bucket.route) {
    bucket.route = candidate;
  }
}

function mergeBucket(
  into: DecisionBucket,
  from: DecisionBucket | undefined,
  preferProject: boolean,
  firstWins = false,
  compareCtx?: CompareContext,
): void {
  if (!from) return;
  addToBucket(into, from.terminal, preferProject, firstWins, compareCtx);
  addToBucket(into, from.route, preferProject, firstWins, compareCtx);
}

function pickBucket(
  bucket: DecisionBucket | undefined,
  reviewerChains?: ReadonlyMap<string, CompiledReviewerChain>,
): RankedDecision | undefined {
  if (!bucket) return undefined;
  if (!bucket.terminal) return bucket.route;
  if (!bucket.route) return bucket.terminal;
  return decisionPriority(bucket.terminal, reviewerChains) <= decisionPriority(bucket.route, reviewerChains) ? bucket.terminal : bucket.route;
}

const exactSpecificity: Specificity = [0];
const globSpecificity = (pattern: string): Specificity => [1, ...globRank(pattern)];
const unconditionalSpecificity = [2] as const;

function matches<T>(rules: Rules<T>, value: string, applicable: (rule: T) => boolean = () => true,
  fallback: (pattern: string, rule: T) => boolean = () => false,
  fallbackSpecificity: Specificity = globSpecificity("**")) {
  return [...rules].flatMap(([pattern, rule]) => {
    if (!applicable(rule)) return [];
    if (fallback(pattern, rule)) return [{ pattern, rule, specificity: fallbackSpecificity }];
    if (pattern === value) return [{ pattern, rule, specificity: exactSpecificity }];
    return posix.matchesGlob(value, pattern) ? [{ pattern, rule, specificity: globSpecificity(pattern) }] : [];
  }).sort((a, b) => compareSpecificity(a.specificity, b.specificity));
}

function globPatternSubsumes(broader: string, narrower: string): boolean {
  if (broader === narrower || broader === "**" || broader === "") return true;
  if (narrower === "**" || narrower === "") return false;
  if (globsDisjoint(broader, narrower)) return false;
  if (!posix.matchesGlob(narrower, broader)) return false;
  if (compareSpecificity(globRank(broader), globRank(narrower)) < 0) return false;
  const samples = samplesFromGlob(narrower, { matcher: (candidate) => posix.matchesGlob(candidate, narrower) });
  return samples.length > 0 && samples.every((sample) => posix.matchesGlob(sample, broader));
}

function sandboxGlobPatternSubsumes(broaderAbs: string, narrowerAbs: string): boolean {
  if (sandboxGlobSubsumes(broaderAbs, narrowerAbs)) return true;
  if (globsDisjoint(broaderAbs, narrowerAbs, process.platform === "win32")) return false;
  if (!sandboxGlobMatcher(broaderAbs).test(narrowerAbs)) return false;
  if (compareSpecificity(globRank(broaderAbs), globRank(narrowerAbs)) < 0) return false;
  const samples = samplesFromGlob(narrowerAbs, { isPath: true, matcher: (c) => sandboxGlobMatcher(narrowerAbs).test(c) });
  return samples.length > 0 && samples.every((s) => sandboxGlobMatcher(broaderAbs).test(s));
}

function socksGlobPatternSubsumes(broader: string, narrower: string): boolean {
  if (broader === narrower) return true;
  if (!sandboxGlobMatcher(broader, { platform: "linux" }).test(narrower)) return false;
  const samples = samplesFromGlob(narrower, { matcher: (c) => sandboxGlobMatcher(narrower, { platform: "linux" }).test(c) });
  return samples.length > 0 && samples.every((s) => sandboxGlobMatcher(broader, { platform: "linux" }).test(s));
}

function hasToolGlobChars(pattern: string): boolean {
  return /[*?\[\]{}()]/.test(pattern);
}

function prependDelegation(bucket: ToolDecisions | undefined, viaSource: RuleSource | undefined): ToolDecisions | undefined {
  if (!bucket || !viaSource) return bucket;
  const wrap = (d: RankedDecision | undefined): RankedDecision | undefined =>
    d ? { ...d, delegatedVia: [viaSource, ...(d.delegatedVia ?? [])] } : undefined;
  return {
    decision: { terminal: wrap(bucket.decision.terminal), route: wrap(bucket.decision.route) },
    strictDecision: { terminal: wrap(bucket.strictDecision.terminal), route: wrap(bucket.strictDecision.route) },
  };
}

type ToolDecisions = { decision: DecisionBucket; strictDecision: DecisionBucket };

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

function resolveTools(
  groups: ReadonlyMap<string, Group>,
  reviewerChains: ReadonlyMap<string, CompiledReviewerChain>,
  registryReviewers: ReadonlyMap<string, ReviewerDefinition<any>>,
  entry: string | ToolGroup | undefined,
  tool: string,
  input: Record<string, unknown>,
  cwd: string,
  origins: GroupOrigins,
  preferProject: boolean,
  session?: SessionRules,
  registryTypes: ReadonlyMap<string, PolicyTypeDefinition<any, any>> = new Map(),
  resolveGroupType?: TypeResolver,
  resolveGroupChain?: ChainResolver,
  referencingGroup?: string,
  inspectOptions?: { inspectPattern?: boolean; omitParam?: boolean; paramPattern?: string },
): { decision?: RankedDecision; safetyDeny: boolean; hasArgumentRules?: boolean } {
  const compareCtx: CompareContext = { reviewerChains, registryReviewers };
  const bareChainNames = bareChainNamesOf(reviewerChains);
  const refGroup = referencingGroup ?? (typeof entry === "string" ? groupNameOf(entry) : undefined);
  const resolveBareType = (dest: string): string | undefined =>
    refGroup !== undefined && resolveGroupType ? resolveGroupType(refGroup, dest) : (refGroup !== undefined && groups.has(`${refGroup}.${dest}`) ? `${refGroup}.${dest}` : undefined);
  const resolveChain = (dest: string, ruleOrigin?: Origin): string | undefined => {
    if (refGroup !== undefined && resolveGroupChain) return resolveGroupChain(refGroup, dest, ruleOrigin);
    if (dest.includes(".")) return reviewerChains.has(dest) ? dest : undefined;
    if (refGroup !== undefined && reviewerChains.has(`${refGroup}.${dest}`)) return `${refGroup}.${dest}`;
    return reviewerChains.has(`${defaultConfig.defaultGroup}.${dest}`) ? `${defaultConfig.defaultGroup}.${dest}` : undefined;
  };
  const inspectPattern = inspectOptions?.inspectPattern === true;
  const omitParam = inspectOptions?.omitParam === true;
  const toolIsGlob = inspectPattern && (tool === "" || hasToolGlobChars(tool));
  const hasPath = toolIsGlob ? hasPathSelector(tool) : supportsPathRules(tool);
  const hasSource = tool === "codemode";
  const hasCommand = toolIsGlob ? [...commandTools].some((t) => matchesToolSelector(t, tool)) : commandTools.has(tool);
  const hasSubject = hasPath || hasSource || hasCommand;
  const subject = inspectPattern
    ? (omitParam ? undefined : inspectOptions?.paramPattern)
    : (hasPath ? pathSubject(tool, input) : hasSource ? input.code : input.command);
  let matcher: ReturnType<typeof pathGlobMatcher> | undefined;
  let shippedMatcher: ReturnType<typeof pathGlobMatcher> | undefined;
  function matcherFor(group: Group) {
    if (!inspectPattern && group === builtinToolEntry) return shippedMatcher ??= shippedPathMatcher(cwd, tool, input);
    if (typeof subject !== "string" || !subject || subject.includes("\0")) return { valid: false } as const;
    return matcher ??= pathGlobMatcher(cwd, subject);
  }
  let safetyDeny = false;
  let hasArgumentRules = false;
  const groupNames = new Map([...groups].map(([name, group]) => [group, name]));

  function toolRules(group: ToolGroup) {
    if (!toolIsGlob) {
      return matches(group.tools, tool, (rule) => hasSubject || typeof rule === "string",
        (pattern) => pattern === "");
    }
    return [...group.tools].flatMap(([pattern, rule]) => {
      if (!hasSubject && typeof rule !== "string") return [];
      if (pattern === "" || pattern === "**") {
        return [{ pattern, rule, specificity: pattern === tool ? exactSpecificity : globSpecificity("**") }];
      }
      if (pattern === tool) return [{ pattern, rule, specificity: exactSpecificity }];
      if (globPatternSubsumes(pattern, tool)) return [{ pattern, rule, specificity: globSpecificity(pattern) }];
      return [];
    }).sort((a, b) => compareSpecificity(a.specificity, b.specificity));
  }

  type Target = { name: string; specificity: Specificity; alias?: boolean; source?: RuleSource };
  function toolTargets(group: ToolGroup, selectorKey: string, rule: ToolRule, isSessionGroup: boolean): Target[] {
    if (typeof rule === "string") {
      return [{ name: rule, specificity: unconditionalSpecificity, source: group.toolSources?.get(selectorKey) }];
    }
    hasArgumentRules = true;
    const argSources = group.toolArgSources?.get(selectorKey);
    const ruleSession = isSessionGroup ? session : undefined;
    if (omitParam) {
      const fallback = rule.raw.get("");
      return fallback === undefined ? [] : [{ name: fallback, specificity: unconditionalSpecificity, source: argSources?.get("") }];
    }
    if (hasSource) {
      const matched: Target[] = [];
      if (typeof subject === "string" && subject !== "") {
        const name = rule.raw.get(subject);
        if (name !== undefined) matched.push({ name, specificity: exactSpecificity, source: argSources?.get(subject) });
      }
      const fallback = rule.raw.get("");
      if (fallback !== undefined) matched.push({ name: fallback, specificity: unconditionalSpecificity, source: argSources?.get("") });
      return matched;
    }
    if (!hasPath) {
      if (typeof subject !== "string") {
        const fallback = rule.raw.get("");
        return fallback === undefined ? [] : [{ name: fallback, specificity: unconditionalSpecificity, source: argSources?.get("") }];
      }
      if (inspectPattern && (subject === "" || hasToolGlobChars(subject))) {
        return [...rule.raw].flatMap(([pattern, name]) => {
          const source = argSources?.get(pattern);
          if (pattern === "") return [{ name, specificity: unconditionalSpecificity, source }];
          if (pattern === subject) return [{ name, specificity: exactSpecificity, source }];
          if (subject !== "" && globPatternSubsumes(pattern, subject)) return [{ name, specificity: globSpecificity(pattern), source }];
          return [];
        }).sort((a, b) => compareSpecificity(a.specificity, b.specificity));
      }
      return matches(rule.raw, subject, undefined, (pattern) => pattern === "", unconditionalSpecificity)
        .map(({ pattern, rule: dest, specificity }) => ({ name: dest, specificity, source: argSources?.get(pattern) }));
    }
    if (!rule.paths?.length) return [];
    const pathSources = group.toolPathSources?.get(selectorKey);
    if (inspectPattern && typeof subject === "string" && (subject === "" || hasToolGlobChars(subject))) {
      const queryBaseCwd = ruleSession?.cwd ?? cwd;
      const expandedQuery = subject === "" ? "" : (subject.startsWith("~") ? expandHome(subject) : subject);
      const queryAbs = subject === "" ? "" : resolvePath(queryBaseCwd, expandedQuery).split(sep).join("/");
      const queryBase = subject === "" ? "" : sandboxGlobBase(queryAbs);
      return [...rule.paths].flatMap(([pattern, name], idx) => {
        const source = pathSources?.[idx];
        if (pattern === "") return [{ name, alias: false, specificity: unconditionalSpecificity, source }];
        if (subject === "") return [];
        const rawKey = source?.paramKey;
        if (rawKey === subject || pattern === expandedQuery) {
          return [{ name, alias: false, specificity: exactSpecificity, source }];
        }
        const ruleAbs = resolvePath(queryBaseCwd, expandHome(pattern)).split(sep).join("/");
        if (ruleAbs === queryAbs) {
          return [{ name, alias: false, specificity: exactSpecificity, source }];
        }
        if (hasToolGlobChars(ruleAbs)) {
          if (sandboxGlobPatternSubsumes(ruleAbs, queryAbs)) {
            return [{ name, alias: false, specificity: globSpecificity(pattern), source }];
          }
          return [];
        }
        const dist = ancestorDistance(queryBase, ruleAbs);
        return dist !== undefined ? [{ name, alias: false, specificity: globSpecificity(pattern), source }] : [];
      }).sort((a, b) => compareSpecificity(a.specificity, b.specificity));
    }
    const pathMatcher = matcherFor(group);
    if (!pathMatcher.valid) {
      // An invalid argument cannot fall through a reachable path restriction.
      if (rule.paths.some(([, name]) => potentialRestriction(name))) safetyDeny = true;
      return [];
    }
    return [...rule.paths].flatMap(([pattern, name], idx) => {
      const source = pathSources?.[idx];
      if (pattern === "") return [{ name, alias: false, specificity: unconditionalSpecificity, source }];
      const { direct, linked } = pathMatcher.match(pattern, ruleSession?.cwd);
      const exact = ruleSession ? pattern === subject && (ruleSession.cwd === cwd || isAbsolute(pattern)) :
        !/[*?\[\]{}()]/.test(pattern) || pattern === subject;
      return direct || linked ? [{ name, alias: !direct, specificity: exact ? exactSpecificity : globSpecificity(pattern), source }] : [];
    }).sort((a, b) => compareSpecificity(a.specificity, b.specificity));
  }

  const restrictions = new Map<string, boolean>();
  function potentialRestriction(name: string): boolean {
    if (isAction(name)) return name === "deny" || name === "ask";
    if (isReviewerChainRef(name, reviewerChains, bareChainNames)) return true;
    if (isPolicyType(name, registryTypes)) {
      const resolved = resolveBareType(name);
      return resolved !== undefined && potentialRestriction(resolved);
    }
    const cached = restrictions.get(name);
    if (cached !== undefined) return cached;
    const group = groups.get(name);
    const result = group !== undefined && group.type === "tool" && toolRules(group as ToolGroup).some(({ rule }) =>
      typeof rule === "string" ? potentialRestriction(rule) : rule.paths !== undefined && rule.paths.some(([, next]) => potentialRestriction(next)));
    restrictions.set(name, result);
    return result;
  }

  // A group may be reachable through both direct and linked argument matches.
  // Memoize them separately so a named reference cannot erase link provenance.
  const directGroups = new Map<string, ToolDecisions>();
  const linkedGroups = new Map<string, ToolDecisions>();
  const bestStrictDirect: DecisionBucket = {};
  let matchedLink = false;
  const singleBucket = (decision: RankedDecision): DecisionBucket =>
    decision.isTerminal ? { terminal: decision } : { route: decision };

  function chooseGroup(group: ToolGroup, throughLink = false, isSessionGroup = false): ToolDecisions {
    const origin = isSessionGroup ? sessionOrigin : origins.get(group)!;
    const selected: ToolDecisions = { decision: {}, strictDecision: {} };
    let bestOuterDecision: Specificity | undefined;
    let bestOuterStrict: Specificity | undefined;
    for (const { pattern: selectorKey, rule, specificity: selector } of toolRules(group)) {
      const targets = toolTargets(group, selectorKey, rule, isSessionGroup);
      const decisions = targets.map(({ name: dest, specificity: argument, alias, source }) => {
        const linked = throughLink || alias === true;
        matchedLink ||= linked;
        const specificity = [selector[0], selector[1] ?? 0, selector[2] ?? 0, selector[3] ?? 0, ...argument];
        const resolvedChain = isReviewerChainRef(dest, reviewerChains, bareChainNames) ? resolveChain(dest, origin) : undefined;
        const isTerminalDest = isAction(dest) || resolvedChain !== undefined;
        const isBareType = !isTerminalDest && isPolicyType(dest, registryTypes);
        const resolvedDest = resolvedChain ?? (isBareType ? (resolveBareType(dest) ?? dest) : dest);
        const targetGroup = !isTerminalDest ? groups.get(resolvedDest) : undefined;
        if (isSessionGroup) {
          if (isTerminalDest) {
            const targetName = resolvedChain ?? dest;
            const decision: RankedDecision = {
              target: targetName,
              isTerminal: true,
              specificity,
              origin: sessionOrigin,
              ...(source ? { source } : {}),
            };
            if (linked) safetyDeny ||= targetName === "deny";
            else addToBucket(bestStrictDirect, decision, false, true, compareCtx);
            const bucket = singleBucket(decision);
            return { decision: bucket, strictDecision: bucket, outerSpecificity: specificity };
          }
          if (targetGroup && targetGroup.type === "tool") {
            const delegated = prependDelegation(choose(resolvedDest, linked), source);
            return delegated ? { ...delegated, outerSpecificity: specificity } : undefined;
          }
          if (targetGroup && targetGroup.type === "sandbox") {
            const decision: RankedDecision = {
              target: resolvedDest,
              isTerminal: false,
              targetType: "sandbox",
              specificity,
              origin: sessionOrigin,
              ...(source ? { source } : {}),
            };
            if (!linked) addToBucket(bestStrictDirect, decision, false, true, compareCtx);
            const bucket = singleBucket(decision);
            return { decision: bucket, strictDecision: bucket, outerSpecificity: specificity };
          }
          // Session tool rules targeting a non-existent or unsupported group fail closed.
          const decision: RankedDecision = {
            target: "deny",
            isTerminal: true,
            specificity,
            origin: sessionOrigin,
            ...(source ? { source } : {}),
          };
          if (linked) safetyDeny = true;
          else addToBucket(bestStrictDirect, decision, false, true, compareCtx);
          const bucket = singleBucket(decision);
          return { decision: bucket, strictDecision: bucket, outerSpecificity: specificity };
        }
        // Same-type (tool -> tool): follow reference and compare by specificity.
        if (targetGroup && targetGroup.type === "tool") return prependDelegation(choose(resolvedDest, linked), source);
        // Terminal action / reviewer chain OR cross-type reference (tool -> sandbox): terminal outcome for tool type.
        const isTerminal = isAction(resolvedDest) || reviewerChains.has(resolvedDest);
        const targetType = targetGroup ? targetGroup.type : isBareType ? dest : undefined;
        const decision: RankedDecision = {
          target: resolvedDest,
          isTerminal,
          ...(targetType ? { targetType } : {}),
          specificity,
          origin,
          group: groupNames.get(group),
          ...(source ? { source } : {}),
        };
        if (linked) safetyDeny ||= resolvedDest === "deny";
        else addToBucket(bestStrictDirect, decision, false, false, compareCtx);
        const bucket = singleBucket(decision);
        return { decision: bucket, strictDecision: bucket };
      });
      // The independent alias guard must not use the project preference.
      if (targets.some(({ alias }) => alias)) {
        const ordinary = targets.findIndex(({ alias }) => !alias);
        safetyDeny ||= ordinary !== -1 && pickBucket(decisions[ordinary]?.strictDecision, reviewerChains)?.target === "deny";
      }
      if (isSessionGroup) {
        for (const next of decisions) {
          if (!next) continue;
          const outerSpec = (next as { outerSpecificity?: Specificity }).outerSpecificity;
          if (next.decision.terminal || next.decision.route) {
            const cmp = bestOuterDecision && outerSpec ? compareSpecificity(outerSpec, bestOuterDecision) : -1;
            if (!bestOuterDecision || cmp < 0) {
              bestOuterDecision = outerSpec;
              selected.decision = {};
              mergeBucket(selected.decision, next.decision, preferProject, true, compareCtx);
            } else if (cmp === 0) {
              mergeBucket(selected.decision, next.decision, preferProject, true, compareCtx);
            }
          }
          if (next.strictDecision.terminal || next.strictDecision.route) {
            const cmp = bestOuterStrict && outerSpec ? compareSpecificity(outerSpec, bestOuterStrict) : -1;
            if (!bestOuterStrict || cmp < 0) {
              bestOuterStrict = outerSpec;
              selected.strictDecision = {};
              mergeBucket(selected.strictDecision, next.strictDecision, false, true, compareCtx);
            } else if (cmp === 0) {
              mergeBucket(selected.strictDecision, next.strictDecision, false, true, compareCtx);
            }
          }
        }
      } else {
        for (const next of decisions) {
          mergeBucket(selected.decision, next?.decision, preferProject, false, compareCtx);
          mergeBucket(selected.strictDecision, next?.strictDecision, false, false, compareCtx);
        }
      }
    }
    return selected;
  }

  function choose(name: string, throughLink = false): ToolDecisions | undefined {
    const cache = throughLink ? linkedGroups : directGroups;
    if (cache.has(name)) return cache.get(name);
    const group = groups.get(name);
    if (!group || group.type !== "tool") return;
    const selected = chooseGroup(group as ToolGroup, throughLink, false);
    cache.set(name, selected);
    return selected;
  }

  const decision = pickBucket(
    entry === undefined
      ? undefined
      : typeof entry === "string"
        ? choose(entry)?.decision
        : chooseGroup(entry, false, true).decision,
    reviewerChains,
  );
  safetyDeny ||= matchedLink && pickBucket(bestStrictDirect, reviewerChains)?.target === "deny";
  return { decision, safetyDeny, hasArgumentRules };
}

function evaluateSandboxInput(cwd: string, sp: SandboxPolicy, input: unknown, defaultReview: string, policyName?: string): EvaluationResult {
  if (!isRecord(input) || typeof input.resource !== "string" || !resources.includes(input.resource as Resource)) {
    invalid("evaluateTarget", `sandbox evaluation requires { resource: ${resources.map((r) => JSON.stringify(r)).join(" | ")}, value: string | string[], access?: "read" | "write", native?: boolean }`);
  }
  const resource = input.resource as Resource;
  let targetAction: string;
  if (resource === "network") {
    if (typeof input.value !== "string") invalid("evaluateTarget", "sandbox network evaluation requires a string value");
    targetAction = sp.domain(input.value);
  } else if (resource === "filesystem") {
    if (input.access !== undefined && input.access !== "read" && input.access !== "write") {
      invalid("evaluateTarget", 'sandbox filesystem evaluation access must be "read" or "write"');
    }
    const access = input.access === "write" ? "write" : "read";
    const native = input.native === true;
    const paths = Array.isArray(input.value)
      ? input.value.filter((v): v is string => typeof v === "string" && v.length > 0)
      : typeof input.value === "string" && input.value.length > 0
        ? filesystemPaths(cwd, input.value)
        : [];
    if (!paths.length) invalid("evaluateTarget", "sandbox filesystem evaluation requires a non-empty string or string[] value");
    targetAction = sp.path(paths, native, access);
  } else if (resource === "unixSockets") {
    if (typeof input.value !== "string" || !input.value.trim()) {
      invalid("evaluateTarget", "sandbox unixSockets evaluation requires a non-empty string value");
    }
    targetAction = sp.unixSocket(input.value, defaultReview);
  } else {
    if (typeof input.value !== "string") {
      invalid("evaluateTarget", "sandbox unauthenticatedSocksProxy evaluation requires a string value");
    }
    const decideSocks = sp.unauthenticatedSocksEndpointDecision(true, defaultReview);
    targetAction = decideSocks ? decideSocks(input.value).action : defaultReview;
  }
  return {
    target: targetAction,
    isTerminal: true,
    specificity: [],
    ...(policyName ? { policy: policyName } : {}),
  };
}

function evaluatePolicyTarget(
  groups: ReadonlyMap<string, Group>,
  origins: GroupOrigins,
  registryTypes: ReadonlyMap<string, PolicyTypeDefinition<any, any>>,
  reviewerChains: ReadonlyMap<string, CompiledReviewerChain>,
  registryReviewers: ReadonlyMap<string, ReviewerDefinition<any>>,
  entryName: string,
  input: unknown,
  cwd: string,
  preferProject: boolean,
  session?: SessionRules,
  resolveGroupType?: TypeResolver,
  resolveGroupChain?: ChainResolver,
  referencingGroup?: string,
): EvaluationResult | undefined {
  const compareCtx: CompareContext = { reviewerChains, registryReviewers };
  const bareChainNames = bareChainNamesOf(reviewerChains);
  const entryGroup = groups.get(entryName);
  if (!entryGroup) invalid("evaluateTarget", `unknown policy target ${JSON.stringify(entryName)}`);
  const typeName = entryGroup.type;
  const terminals = typeTerminalActions(typeName, registryTypes);
  const refGroup = referencingGroup ?? groupNameOf(entryName);
  const resolveBareType = (dest: string): string | undefined =>
    resolveGroupType ? resolveGroupType(refGroup, dest) : (groups.has(`${refGroup}.${dest}`) ? `${refGroup}.${dest}` : undefined);
  const resolveChain = (dest: string, ruleOrigin?: Origin): string | undefined => {
    if (resolveGroupChain) return resolveGroupChain(refGroup, dest, ruleOrigin);
    if (dest.includes(".")) return reviewerChains.has(dest) ? dest : undefined;
    if (reviewerChains.has(`${refGroup}.${dest}`)) return `${refGroup}.${dest}`;
    return reviewerChains.has(`${defaultConfig.defaultGroup}.${dest}`) ? `${defaultConfig.defaultGroup}.${dest}` : undefined;
  };
  const defaultReview = resolveChain("review", builtinOrigin) ?? `${defaultConfig.defaultGroup}.review`;

  if (typeName === "tool") {
    const toolInput = isRecord(input) ? input : {};
    const toolName = typeof toolInput.tool === "string" ? toolInput.tool : "";
    const args = isRecord(toolInput.input) ? toolInput.input : {};
    if (session?.tools.length) {
      const override = resolveTools(groups, reviewerChains, registryReviewers, sessionToolGroup(session), toolName, args, cwd, origins, preferProject, session, registryTypes, resolveGroupType, resolveGroupChain, refGroup);
      if (override.safetyDeny) {
        return { target: "deny", isTerminal: true, specificity: [] };
      }
      if (override.decision) {
        return {
          target: override.decision.target,
          isTerminal: override.decision.isTerminal,
          ...(override.decision.targetType ? { targetType: override.decision.targetType } : {}),
          specificity: override.decision.specificity,
          ...(override.decision.group ? { policy: override.decision.group } : {}),
        };
      }
    }
    const { decision, safetyDeny } = resolveTools(groups, reviewerChains, registryReviewers, entryName, toolName, args, cwd, origins, preferProject, undefined, registryTypes, resolveGroupType, resolveGroupChain, refGroup);
    if (safetyDeny) {
      return { target: "deny", isTerminal: true, specificity: [], policy: entryName };
    }
    if (!decision) return undefined;
    return {
      target: decision.target,
      isTerminal: decision.isTerminal,
      ...(decision.targetType ? { targetType: decision.targetType } : {}),
      specificity: decision.specificity,
      ...(decision.group ? { policy: decision.group } : {}),
    };
  }

  if (typeName === "sandbox") {
    const sp = sandboxPolicy(cwd, groups, origins, registryTypes, reviewerChains, registryReviewers, [entryName], preferProject, session, resolveGroupType, resolveGroupChain, refGroup);
    return evaluateSandboxInput(cwd, sp, input, defaultReview, entryName);
  }

  if (typeName === "userShell") {
    const visited = new Set<string>();
    function resolveShell(name: string): RankedDecision | undefined {
      if (visited.has(name)) return undefined;
      visited.add(name);
      const group = groups.get(name);
      if (!group || group.type !== "userShell") return undefined;
      const dest = (group as UserShellGroup).target;
      const groupOrigin = origins.get(group)!;
      const resolvedChain = isReviewerChainRef(dest, reviewerChains, bareChainNames) ? resolveChain(dest, groupOrigin) : undefined;
      if (isAction(dest) || resolvedChain !== undefined) {
        return { target: resolvedChain ?? dest, isTerminal: true, specificity: [], origin: groupOrigin, group: name };
      }
      if (isPolicyType(dest, registryTypes)) {
        const resolved = resolveBareType(dest);
        if (resolved !== undefined) {
          const resolvedGroup = groups.get(resolved);
          if (resolvedGroup?.type === "userShell") return resolveShell(resolved);
          if (resolvedGroup) {
            return {
              target: resolved,
              isTerminal: false,
              targetType: resolvedGroup.type,
              specificity: [],
              origin: origins.get(group)!,
              group: name,
            };
          }
        }
        return {
          target: dest,
          isTerminal: false,
          targetType: dest,
          specificity: [],
          origin: origins.get(group)!,
          group: name,
        };
      }
      const next = groups.get(dest);
      if (!next) return undefined;
      if (next.type === "userShell") return resolveShell(dest);
      return {
        target: dest,
        isTerminal: false,
        targetType: next.type,
        specificity: [],
        origin: origins.get(group)!,
        group: name,
      };
    }
    const decision = resolveShell(entryName);
    if (!decision) return undefined;
    return {
      target: decision.target,
      isTerminal: decision.isTerminal,
      ...(decision.targetType ? { targetType: decision.targetType } : {}),
      specificity: decision.specificity,
      ...(decision.group ? { policy: decision.group } : {}),
    };
  }

  const customType = registryTypes.get(typeName);
  if (!customType) {
    invalid("evaluateTarget", `unknown policy type ${JSON.stringify(typeName)}`);
  }

  const cache = new Map<string, DecisionBucket>();
  const visiting = new Set<string>();
  function resolveCustom(name: string): DecisionBucket {
    if (cache.has(name)) return cache.get(name)!;
    if (visiting.has(name)) {
      throw new PolicyConfigurationError(`Policy type ${JSON.stringify(typeName)} encountered a runtime cycle involving ${JSON.stringify(name)}.`);
    }
    const group = groups.get(name);
    if (!group || group.type !== typeName) return {};
    const customGroup = group as CustomGroup;
    const declaredRefs = new Set(customGroup.references);
    const origin = origins.get(group)!;
    const dot = name.indexOf(".");
    const groupName = dot >= 0 ? name.slice(0, dot) : name;
    visiting.add(name);
    try {
      const candidates: readonly EvaluateCandidate[] = customType!.evaluate(customGroup.compiled, input, {
        cwd,
        target: name,
        group: groupName,
        type: typeName,
        origin,
      });
      const selected: DecisionBucket = {};
      for (const candidate of candidates) {
        const dest = candidate.target;
        const resolvedChain = isReviewerChainRef(dest, reviewerChains, bareChainNames) ? resolveChain(dest, origin) : undefined;
        if (terminals.has(dest) || resolvedChain !== undefined) {
          addToBucket(selected, {
            target: resolvedChain ?? dest,
            isTerminal: true,
            specificity: candidate.specificity,
            origin,
            group: name,
            ...(candidate.metadata !== undefined ? { metadata: candidate.metadata } : {}),
          }, preferProject, false, compareCtx);
        } else {
          if (!declaredRefs.has(dest)) {
            throw new PolicyConfigurationError(
              `Policy ${JSON.stringify(name)} evaluator returned undeclared target ${JSON.stringify(dest)}.`,
            );
          }
          const isBareType = isPolicyType(dest, registryTypes);
          const resolvedDest = isBareType ? (resolveBareType(dest) ?? dest) : dest;
          const next = groups.get(resolvedDest);
          if (!next) {
            if (isBareType) {
              addToBucket(selected, {
                target: dest,
                isTerminal: false,
                targetType: dest,
                specificity: candidate.specificity,
                origin,
                group: name,
                ...(candidate.metadata !== undefined ? { metadata: candidate.metadata } : {}),
              }, preferProject, false, compareCtx);
              continue;
            }
            throw new PolicyConfigurationError(
              `Policy ${JSON.stringify(name)} evaluator returned unknown target ${JSON.stringify(dest)}.`,
            );
          }
          if (next.type === typeName) {
            mergeBucket(selected, resolveCustom(resolvedDest), preferProject, false, compareCtx);
          } else {
            // Cross-type reference: terminal outcome for this type.
            addToBucket(selected, {
              target: resolvedDest,
              isTerminal: false,
              targetType: next.type,
              specificity: candidate.specificity,
              origin,
              group: name,
              ...(candidate.metadata !== undefined ? { metadata: candidate.metadata } : {}),
            }, preferProject, false, compareCtx);
          }
        }
      }
      cache.set(name, selected);
      return selected;
    } finally {
      visiting.delete(name);
    }
  }

  const decision = pickBucket(resolveCustom(entryName), reviewerChains);
  if (!decision) return undefined;
  return {
    target: decision.target,
    isTerminal: decision.isTerminal,
    ...(decision.targetType ? { targetType: decision.targetType } : {}),
    specificity: decision.specificity,
    ...(decision.group ? { policy: decision.group } : {}),
    ...(decision.metadata !== undefined ? { metadata: decision.metadata } : {}),
  };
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

function scanJsonMetadata(source: string): { chainKeyOrder: Map<string, string[]>; lines: Map<string, number> } {
  const lineStarts = [0];
  for (let i = 0; i < source.length; i++) {
    if (source.charCodeAt(i) === 10) lineStarts.push(i + 1);
  }
  const lineAt = (offset: number): number => {
    let lo = 0;
    let hi = lineStarts.length - 1;
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if (lineStarts[mid]! <= offset) lo = mid;
      else hi = mid - 1;
    }
    return lo + 1;
  };
  const chainKeyOrder = new Map<string, string[]>();
  const lines = new Map<string, number>();
  const stack: {
    kind?: "root" | "groups" | "group" | "reviewerChains" | "reviewerChain" | "reviewer";
    location?: string;
    groupName?: string;
    chainName?: string;
    keys: Set<string>;
    key?: string;
    path?: readonly string[];
  }[] = [];
  for (const match of source.matchAll(/("(?:\\[\s\S]|[^"\\])*")[\t\n\r ]*:|"(?:\\[\s\S]|[^"\\])*"|[{}\[\]]/g)) {
    const [token, member] = match;
    const parent = stack.at(-1);
    if (token === "{" || token === "[") {
      let kind: "root" | "groups" | "group" | "reviewerChains" | "reviewerChain" | "reviewer" | undefined;
      let location: string | undefined;
      let groupName: string | undefined;
      let chainName: string | undefined;
      let path: readonly string[] | undefined;
      if (token === "{") {
        if (!parent) {
          kind = "root";
          location = "config";
          path = [];
        } else {
          if (parent.path !== undefined && parent.key !== undefined && parent.path.length <= 4) {
            path = [...parent.path, parent.key];
          }
          if (parent.kind === "root" && parent.key === "groups") {
            kind = "groups";
            location = "groups";
          } else if (parent.kind === "groups" && parent.key !== undefined) {
            kind = "group";
            location = `groups.${parent.key}`;
            groupName = parent.key;
          } else if (parent.kind === "group" && parent.key === "reviewerChains" && parent.groupName !== undefined) {
            kind = "reviewerChains";
            location = `groups.${parent.groupName}.reviewerChains`;
            groupName = parent.groupName;
          } else if (parent.kind === "reviewerChains" && parent.key !== undefined && parent.groupName !== undefined) {
            kind = "reviewerChain";
            location = `groups.${parent.groupName}.reviewerChains.${parent.key}`;
            groupName = parent.groupName;
            chainName = `${parent.groupName}.${parent.key}`;
            chainKeyOrder.set(chainName, []);
          } else if (parent.kind === "reviewerChain" && parent.key !== undefined) {
            kind = "reviewer";
            location = `${parent.location}.${parent.key}`;
          }
        }
      }
      stack.push({ kind, location, groupName, chainName, keys: new Set(), path });
    } else if (token === "}" || token === "]") stack.pop();
    else if (member !== undefined && parent) {
      const key = JSON.parse(member) as string;
      if (parent.location !== undefined) {
        if (parent.keys.has(key)) invalid(parent.location, `duplicate key ${JSON.stringify(key)}`);
        parent.keys.add(key);
        if (parent.kind === "reviewerChain" && parent.chainName !== undefined) {
          chainKeyOrder.get(parent.chainName)!.push(key);
        }
      }
      parent.key = key;
      if (parent.path !== undefined && parent.path.length <= 4) {
        lines.set(JSON.stringify([...parent.path, key]), lineAt(match.index!));
      }
    }
  }
  return { chainKeyOrder, lines };
}

const emptyRegistryTypes: ReadonlyMap<string, PolicyTypeDefinition<any, any>> = new Map();
const emptyRegistryReviewers: ReadonlyMap<string, ReviewerDefinition<any>> = new Map();
const builtinConfigPath = fileURLToPath(new URL("./default-config.json", import.meta.url));
const builtinConfigMetadata = scanJsonMetadata(readFileSync(builtinConfigPath, "utf8"));
const builtinConfig = parseConfig(
  defaultConfig,
  true,
  undefined,
  emptyRegistryTypes,
  emptyRegistryReviewers,
  false,
  builtinConfigMetadata.chainKeyOrder,
  { file: builtinConfigPath, layer: "builtin", lines: builtinConfigMetadata.lines },
);
const builtinReviewerChains: ReadonlyMap<string, CompiledReviewerChain> = builtinConfig.reviewerChains;
const builtinToolEntry = builtinConfig.groups.get(`${defaultConfig.defaultGroup}.tool`) as ToolGroup;
const builtinSandboxEntry = builtinConfig.groups.get(`${defaultConfig.defaultGroup}.sandbox`) as SandboxGroup;

function isMissing(error: unknown): boolean {
  return isRecord(error) && error.code === "ENOENT";
}

function parseConfigSource(
  source: string,
  global: boolean,
  inherited: { defaultGroup?: string; groupNames: ReadonlySet<string>; groups: ReadonlyMap<string, Group>; reviewerChains: ReadonlyMap<string, CompiledReviewerChain> },
  registryTypes: ReadonlyMap<string, PolicyTypeDefinition<any, any>>,
  registryReviewers: ReadonlyMap<string, ReviewerDefinition<any>>,
  allowProjectLoosening = false,
  filePath?: string,
): Config {
  const value: unknown = JSON.parse(source);
  // JSON.parse discards duplicate keys. Look at decoded member names in the
  // root, groups, group, reviewerChains, chain, and reviewer objects before accepting,
  // record exact source key order for each reviewerChain (Object.entries reorders numeric keys),
  // and record 1-based line numbers for rule provenance inspection.
  const { chainKeyOrder, lines } = scanJsonMetadata(source);
  return parseConfig(
    value,
    global,
    inherited,
    registryTypes,
    registryReviewers,
    allowProjectLoosening,
    chainKeyOrder,
    { file: filePath, layer: global ? "global" : "project", lines },
  );
}

type InternalSandboxPolicy = SandboxPolicy & {
  _domainDecision(host: string): { action: string; fromSession: boolean; source?: RuleSource; delegatedVia?: readonly RuleSource[] };
  _pathDecision(subjects: string[], native: boolean, access: "read" | "write", literalOnly?: boolean): { action: string; fromSession: boolean; source?: RuleSource; delegatedVia?: readonly RuleSource[] };
  _unixSocketDecision(socketPath: string, defaultAction?: string): { action: string; fromSession: boolean; source?: RuleSource; delegatedVia?: readonly RuleSource[] };
  _unixSocketWildcardDecision(defaultAction?: string): { action: string; blockedByDeny: boolean; hasApprovableRule: boolean; allDenied: boolean };
  _socksDecision(endpoint: string, includeShipped?: boolean, defaultAction?: string): { decision: SocksListenerDecision; fromSession: boolean; source?: RuleSource; delegatedVia?: readonly RuleSource[] };
  _unauthenticatedSocksManagedDecision(defaultAction?: string): { action: string; rules?: string; portSpecific: boolean; hasApprovableRule: boolean; allDenied: boolean };
  _inspectFilesystem(pattern: string): { read: ResolvedRuleInspection; write: ResolvedRuleInspection };
  _inspectNetwork(pattern: string): ResolvedRuleInspection;
  _inspectUnixSockets(pattern: string): ResolvedRuleInspection;
  _inspectUnauthenticatedSocksProxy(pattern: string): ResolvedRuleInspection;
};

function defaultRuleSource(policyType: string, rawTarget: string): RuleSource {
  return { layer: "default", group: "default", policyType, rawTarget };
}

function sandboxPolicy(
  cwd: string,
  groups: ReadonlyMap<string, Group>,
  origins: GroupOrigins,
  registryTypes: ReadonlyMap<string, PolicyTypeDefinition<any, any>>,
  reviewerChains: ReadonlyMap<string, CompiledReviewerChain>,
  registryReviewers: ReadonlyMap<string, ReviewerDefinition<any>>,
  entries: string[],
  preferProject: boolean,
  session?: SessionRules,
  resolveGroupType?: TypeResolver,
  resolveGroupChain?: ChainResolver,
  referencingGroup?: string,
): InternalSandboxPolicy {
  const compareCtx: CompareContext = { reviewerChains, registryReviewers };
  const bareChainNames = bareChainNamesOf(reviewerChains);
  const refGroup = referencingGroup ?? (entries.length > 0 ? groupNameOf(entries[0]) : undefined);
  const resolveBareType = (dest: string): string | undefined =>
    refGroup !== undefined && resolveGroupType ? resolveGroupType(refGroup, dest) : (refGroup !== undefined && groups.has(`${refGroup}.${dest}`) ? `${refGroup}.${dest}` : undefined);
  const resolveChain = (dest: string, ruleOrigin?: Origin): string | undefined => {
    if (refGroup !== undefined && resolveGroupChain) return resolveGroupChain(refGroup, dest, ruleOrigin);
    if (dest.includes(".")) return reviewerChains.has(dest) ? dest : undefined;
    if (refGroup !== undefined && reviewerChains.has(`${refGroup}.${dest}`)) return `${refGroup}.${dest}`;
    return reviewerChains.has(`${defaultConfig.defaultGroup}.${dest}`) ? `${defaultConfig.defaultGroup}.${dest}` : undefined;
  };
  const defaultReview = resolveChain("review", builtinOrigin) ?? `${defaultConfig.defaultGroup}.review`;
  const sessionFilesystem = new Map<string, string>(session?.filesystem);
  const sessionNetwork = new Map<string, string>(session?.network);
  const sessionUnixSockets = new Map<string, string>(session?.unixSockets);
  const sessionSocks = new Map<string, string>(session?.unauthenticatedSocksProxy);
  const sessionSubtreeSet = new Set(session?.filesystemSubtrees);
  const sessionRuleSources: Record<Resource, Map<string, RuleSource>> = {
    filesystem: new Map([...sessionFilesystem].map(([k, v]) => {
      const display = sessionSubtreeSet.has(k) ? (k === "/" ? "/**" : `${k}/**`) : k;
      return [k, { layer: "session", group: "session", policyType: "sandbox.filesystem", ruleKey: display, rawTarget: v }];
    })),
    network: new Map([...sessionNetwork].map(([k, v]) => [k, { layer: "session", group: "session", policyType: "sandbox.network", ruleKey: k, rawTarget: v }])),
    unixSockets: new Map([...sessionUnixSockets].map(([k, v]) => [k, { layer: "session", group: "session", policyType: "sandbox.unixSockets", ruleKey: k, rawTarget: v }])),
    unauthenticatedSocksProxy: new Map([...sessionSocks].map(([k, v]) => [k, { layer: "session", group: "session", policyType: "sandbox.unauthenticatedSocksProxy", ruleKey: k, rawTarget: v }])),
  };
  const sessionGroup: SandboxGroup = {
    type: "sandbox",
    filesystemSubtrees: sessionSubtreeSet,
    ...(session?.networkWildcard !== undefined ? {
      networkWildcard: session.networkWildcard,
      networkWildcardSource: { layer: "session", group: "session", policyType: "sandbox.network", ruleKey: "network", rawTarget: session.networkWildcard },
    } : {}),
    ...(session?.unixSocketsWildcard !== undefined ? {
      unixSocketsWildcard: session.unixSocketsWildcard,
      unixSocketsWildcardSource: { layer: "session", group: "session", policyType: "sandbox.unixSockets", ruleKey: "unixSockets", rawTarget: session.unixSocketsWildcard },
    } : {}),
    sandbox: {
      filesystem: sessionFilesystem,
      network: sessionNetwork,
      unixSockets: sessionUnixSockets,
      unauthenticatedSocksProxy: sessionSocks,
    },
    ruleSources: sessionRuleSources,
  };
  const roots = [...new Set(entries)].map((name) => {
    const group = groups.get(name);
    if (!group || group.type !== "sandbox") invalid("sandbox", `unknown sandbox group ${JSON.stringify(name)}`);
    return group as SandboxGroup;
  });

  type ResourceCandidate = { name: string; specificity: Specificity; uncertain?: true; exactLiteral?: boolean; universalFallback?: true; pattern?: string; ruleKey?: string; wildcardSource?: "network" | "unixSockets" };
  type ResourceCandidates = (rules: Rules<string>, subtrees?: ReadonlySet<string>, unixSocketsWildcard?: string, networkWildcard?: string) => ResourceCandidate[];
  type Access = "read" | "write";
  type RuleSelector = readonly [group: string | null, pattern: string];
  type ResourceAction = ResolvedAction | (string & {});
  type ResourceDecision = RankedDecision & { action: ResourceAction; exactLiteral?: boolean; selectors?: readonly RuleSelector[]; fromSession?: boolean };
  const groupNames = new Map([...groups].map(([name, group]) => [group, name]));
  const permits = (action: ResourceAction | undefined) => action === "allow";
  const isPromptOrReview = (action: ResourceAction | undefined) => action === "ask" || (action !== undefined && reviewerChains.has(action));

  function bestResource(selected: ResourceDecision | undefined, decision: ResourceDecision): ResourceDecision {
    if (!selected) return decision;
    const best = compareDecisions(decision, selected, preferProject, compareCtx) < 0 ? decision : selected;
    // Equal-specificity, nonliteral asks cannot prove an exact-file grant.
    if (selected.action === "ask" && decision.action === "ask" &&
        compareSpecificity(selected.specificity, decision.specificity) === 0 &&
        (!selected.exactLiteral || !decision.exactLiteral)) return { ...best, exactLiteral: false };
    return best;
  }

  function resourceResolver(kind: Resource, candidates: ResourceCandidates, access: Access, resourceInput?: unknown) {
    const cache = [new Map<SandboxGroup, ResourceDecision | undefined>(), new Map<SandboxGroup, ResourceDecision | undefined>()];
    const visiting = [new Set<SandboxGroup>(), new Set<SandboxGroup>()];
    function resolve(group: SandboxGroup, uncertain = false): ResourceDecision | undefined {
      const idx = Number(uncertain);
      const seen = cache[idx];
      if (seen.has(group)) return seen.get(group);
      const inProgress = visiting[idx];
      if (inProgress.has(group)) {
        const name = groupNames.get(group) ?? "sandbox";
        throw new PolicyConfigurationError(`Sandbox route encountered a cycle involving ${JSON.stringify(name)}.`);
      }
      inProgress.add(group);
      let selected: ResourceDecision | undefined;
      try {
        if (group === sessionGroup) {
          let bestOuter: { universalFallback: boolean; specificity: Specificity } | undefined;
          for (const next of candidates(group.sandbox[kind], group.filesystemSubtrees, group.unixSocketsWildcard, group.networkWildcard)) {
            const decision = target(group, next, uncertain);
            if (!decision) continue;
            const outer = { universalFallback: next.universalFallback === true, specificity: next.specificity };
            if (!bestOuter) {
              bestOuter = outer;
              selected = decision;
              continue;
            }
            const fbCmp = Number(outer.universalFallback) - Number(bestOuter.universalFallback);
            const specCmp = fbCmp !== 0 ? fbCmp : compareSpecificity(outer.specificity, bestOuter.specificity);
            if (specCmp < 0) {
              bestOuter = outer;
              selected = decision;
            } else if (specCmp === 0) {
              selected = bestResource(selected, decision);
            }
          }
        } else {
          for (const next of candidates(group.sandbox[kind], group.filesystemSubtrees, group.unixSocketsWildcard, group.networkWildcard)) {
            const decision = target(group, next, uncertain);
            if (decision) selected = bestResource(selected, decision);
          }
        }
      } finally {
        inProgress.delete(group);
      }
      seen.set(group, selected);
      return selected;
    }
    function target(group: SandboxGroup, next: ResourceCandidate, uncertain = false): ResourceDecision | undefined {
      const { name, specificity, exactLiteral, pattern, ruleKey, wildcardSource } = next;
      uncertain ||= next.uncertain === true;
      const origin = group === sessionGroup ? sessionOrigin : origins.get(group)!;
      const candidateSource: RuleSource | undefined =
        wildcardSource === "network"
          ? group.networkWildcardSource
          : wildcardSource === "unixSockets"
            ? group.unixSocketsWildcardSource
            : ruleKey !== undefined
              ? group.ruleSources?.[kind]?.get(ruleKey)
              : pattern !== undefined
                ? group.ruleSources?.[kind]?.get(pattern)
                : undefined;
      const toAction = (raw: string, actionOrigin: Origin = origin): ResourceAction | undefined => {
        if (kind === "filesystem" && raw === "allowRead") return access === "read" ? "allow" : undefined;
        if (kind === "filesystem" && raw === "denyWrite") return access === "read" ? "allow" : "deny";
        if (isTerminalAction(raw)) return raw;
        if (isReviewerChainRef(raw, reviewerChains, bareChainNames)) return resolveChain(raw, actionOrigin);
        return undefined;
      };
      const action = toAction(name);
      const selector: RuleSelector | undefined = pattern === undefined ? undefined : [groupNames.get(group) ?? null, pattern];
      if (action) return uncertain && permits(action) ? undefined : {
        target: action,
        isTerminal: true,
        action,
        origin,
        specificity,
        exactLiteral: !uncertain && exactLiteral,
        selectors: selector && [selector],
        ...(candidateSource ? { source: candidateSource } : {}),
      };
      const resolvedName = isPolicyType(name, registryTypes) ? resolveBareType(name) : name;
      if (!resolvedName) return;
      const named = groups.get(resolvedName);
      if (!named) return;
      let decision: ResourceDecision | undefined;
      if (named.type === "sandbox") {
        decision = resolve(named as SandboxGroup, uncertain);
      } else {
        let currentTarget = resolvedName;
        const seenCustom = new Set<string>();
        while (true) {
          if (seenCustom.has(currentTarget)) {
            throw new PolicyConfigurationError(`Sandbox route encountered a cycle involving ${JSON.stringify(currentTarget)}.`);
          }
          seenCustom.add(currentTarget);
          const evaluated = evaluatePolicyTarget(groups, origins, registryTypes, reviewerChains, registryReviewers, currentTarget, resourceInput ?? { resource: kind }, cwd, preferProject, session, resolveGroupType, resolveGroupChain, refGroup);
          if (!evaluated) break;
          if (evaluated.isTerminal) {
            if (kind === "filesystem" && evaluated.target === "allowRead" && access === "write") break;
            const decidingGroup = (evaluated.policy ? groups.get(evaluated.policy) : undefined) ?? groups.get(currentTarget);
            const decidingOrigin = (decidingGroup ? origins.get(decidingGroup) : undefined) ?? origin;
            const customAction = toAction(evaluated.target, decidingOrigin) ?? "deny";
            const customSource = decidingGroup && !BUILTIN_POLICY_TYPES.has(decidingGroup.type) ? (decidingGroup as CustomGroup).sectionSource : candidateSource;
            decision = uncertain && permits(customAction) ? undefined : {
              target: customAction,
              isTerminal: true,
              action: customAction,
              origin: decidingOrigin,
              specificity,
              exactLiteral: !uncertain && exactLiteral,
              selectors: selector && [selector],
              ...(customSource ? { source: customSource } : {}),
            };
            break;
          }
          if (evaluated.targetType === "sandbox") {
            const chained = groups.get(evaluated.target);
            decision = chained && chained.type === "sandbox" ? resolve(chained as SandboxGroup, uncertain) : undefined;
            break;
          }
          const nextCustom = groups.get(evaluated.target);
          if (nextCustom && nextCustom.type !== "sandbox" && !BUILTIN_POLICY_TYPES.has(nextCustom.type)) {
            currentTarget = evaluated.target;
            continue;
          }
          decision = {
            target: "deny",
            isTerminal: true,
            action: "deny",
            origin,
            specificity,
            exactLiteral: !uncertain && exactLiteral,
            selectors: selector && [selector],
            ...(candidateSource ? { source: candidateSource } : {}),
          };
          break;
        }
      }
      if (!decision) return;
      const preservedExactLiteral = next.universalFallback ? decision.exactLiteral : decision.exactLiteral && exactLiteral;
      const delegatedVia = candidateSource ? [candidateSource, ...(decision.delegatedVia ?? [])] : decision.delegatedVia;
      return {
        ...decision,
        exactLiteral: preservedExactLiteral,
        ...(delegatedVia ? { delegatedVia } : {}),
        ...(selector && decision.selectors ? { selectors: [selector, ...decision.selectors] } : {}),
      };
    }
    return { resolve, target };
  }

  function decideResource(kind: Resource, candidates: ResourceCandidates, access: Access, resourceInput?: unknown): ResourceDecision | undefined {
    const { resolve } = resourceResolver(kind, candidates, access, resourceInput);
    const override = resolve(sessionGroup);
    if (override) return { ...override, fromSession: true };
    let selected: ResourceDecision | undefined;
    for (const group of roots) {
      const decision = resolve(group);
      if (decision) selected = bestResource(selected, decision);
    }
    return selected;
  }

  function decide(kind: Resource, candidates: ResourceCandidates, access: Access = "read", resourceInput?: unknown): ResourceAction | undefined {
    return decideResource(kind, candidates, access, resourceInput)?.action;
  }

  function reachesGroup(kind: Resource, sought: SandboxGroup, candidates: ResourceCandidates): boolean {
    const visited = new Set<Group>();
    function visit(group: Group): boolean {
      if (group === sought) return true;
      if (visited.has(group)) return false;
      visited.add(group);
      if (group.type === "sandbox") {
        const sb = group as SandboxGroup;
        return candidates(sb.sandbox[kind], sb.filesystemSubtrees, sb.unixSocketsWildcard).some(({ name, uncertain }) => {
          const resolved = isPolicyType(name, registryTypes) ? resolveBareType(name) : name;
          const next = resolved !== undefined ? groups.get(resolved) : undefined;
          return !uncertain && next !== undefined && visit(next);
        });
      }
      if (!BUILTIN_POLICY_TYPES.has(group.type)) {
        return (group as CustomGroup).references.some((ref) => {
          const resolved = isPolicyType(ref, registryTypes) ? resolveBareType(ref) : ref;
          const next = resolved !== undefined ? groups.get(resolved) : undefined;
          return next !== undefined && visit(next);
        });
      }
      return false;
    }
    return roots.some(visit);
  }

  function resourcePatterns(kind: Resource, follow?: (pattern: string, rules: Rules<string>) => boolean) {
    const result: [pattern: string, group: SandboxGroup, subtree: boolean][] = [];
    const visited = new Set<Group>();
    function collect(group: Group) {
      if (visited.has(group)) return;
      visited.add(group);
      if (group.type === "sandbox") {
        const sb = group as SandboxGroup;
        const rules = sb.sandbox[kind];
        for (const [pattern, next] of rules) {
          result.push([pattern, sb, kind === "filesystem" && sb.filesystemSubtrees?.has(pattern) === true]);
          const resolved = isPolicyType(next, registryTypes) ? resolveBareType(next) : next;
          const named = resolved !== undefined ? groups.get(resolved) : undefined;
          if (named && (!follow || follow(pattern, rules))) collect(named);
        }
      } else if (!BUILTIN_POLICY_TYPES.has(group.type)) {
        for (const ref of (group as CustomGroup).references) {
          const resolved = isPolicyType(ref, registryTypes) ? resolveBareType(ref) : ref;
          const named = resolved !== undefined ? groups.get(resolved) : undefined;
          if (named) collect(named);
        }
      }
    }
    for (const group of [sessionGroup, ...roots]) collect(group);
    return result;
  }

  function hostCandidates(host: string): ResourceCandidates {
    return (rules, _subtrees, _unixWildcard, networkWildcard) => {
      const list: ResourceCandidate[] = [...rules].flatMap(([pattern, name]) => {
        if (pattern === "") return [{ name, pattern, ruleKey: pattern, specificity: [2], universalFallback: true }];
        if (pattern === "*" || matchesDomain(host, pattern)) {
          return [{ name, pattern, ruleKey: pattern, specificity: pattern === host ? exactSpecificity : pattern === "*" ? [2] : [1, -pattern.length] }];
        }
        return [];
      });
      if (networkWildcard !== undefined) {
        list.push({ name: networkWildcard, pattern: "*", wildcardSource: "network", specificity: [2] });
      }
      return list;
    };
  }

  const builtinRoots = builtinSandboxEntry.sandbox.filesystem;
  const optionalBuiltinFilesystem = (pattern: string, rules: Rules<string>) =>
    rules === builtinRoots && filesystemEnvPrefixPattern.test(pattern);
  const isRuleGlob = (pattern: string, rules: Rules<string>) =>
    !optionalBuiltinFilesystem(pattern, rules) && isSandboxGlob(pattern);

  // Only shipped, literal read-only children of a shipped home denial can
  // be re-exposed as exact files by the sandbox compiler.
  const credentialReadExceptions = new Map([...(builtinRoots ?? [])]
    .filter(([pattern, action]) => isReadOnlyAction(action) && pattern.startsWith("~/") && !isSandboxGlob(pattern) &&
      builtinRoots?.get(posix.dirname(pattern)) === "deny")
    .map(([pattern]) => [expandHome(pattern), pattern]));
  const readException = (pattern: string) => credentialReadExceptions.get(expandHome(pattern)) === pattern;
  const isGuardedBuiltinAllowRead = (pattern: string, rules: Rules<string>) =>
    rules === builtinRoots && rules.get(pattern) === "allowRead" && !readException(pattern);

  let paths: Map<string, string[]> | undefined;
  function rulePaths(pattern: string, rules: Rules<string>): string[] {
    const base = rules === sessionFilesystem ? session!.cwd : cwd;
    const guarded = isGuardedBuiltinAllowRead(pattern, rules);
    paths ??= new Map();
    const key = guarded ? JSON.stringify([base, pattern, "builtinAllowRead"]) : JSON.stringify([base, pattern]);
    if (!paths.has(key)) {
      if (optionalBuiltinFilesystem(pattern, rules)) {
        const resolvedPattern = resolveOptionalBuiltinFilesystemPattern(pattern);
        if (resolvedPattern === undefined) paths.set(key, []);
        else if (guarded) {
          try { paths.set(key, filesystemPaths(base, resolvedPattern)); }
          catch { paths.set(key, []); }
        } else paths.set(key, filesystemPaths(base, resolvedPattern));
      } else {
        const absolute = resolvePath(base, expandHome(pattern));
        if (isSandboxGlob(pattern)) {
          const prefix = sandboxGlobBase(absolute);
          if (!filesystemPattern(prefix) || !unaliasedPath(prefix)) {
            invalid("Sandbox filesystem", `glob requires an unaliased static directory: ${JSON.stringify(pattern)}`);
          }
          paths.set(key, [absolute]);
        } else if (guarded) {
          try { paths.set(key, filesystemPaths(base, pattern)); }
          catch { paths.set(key, []); }
        } else paths.set(key, filesystemPaths(base, pattern));
      }
    }
    return paths.get(key)!;
  }

  // Shipped non-project deny/read-only rules in default-config.json (home,
  // env-prefixed, or absolute paths) may cross host OS or dotfile symlinks.
  // For exact macOS compilation, retain only their unaliased canonical paths
  // rather than rejecting the shipped config; user-configured and
  // project-relative rules remain strictly unaliased.
  const builtinCanonicalizedRule = (pattern: string, rules: Rules<string>) =>
    rules === builtinRoots &&
    pattern !== "" &&
    !pattern.startsWith("./") &&
    !isSandboxGlob(pattern) &&
    (rules.get(pattern) === "deny" || isReadOnlyAction(rules.get(pattern)));
  const blocksReadException = (pattern: string, root: string, path: string) =>
    isWithin(path, root) && (root !== dirname(path) || resolvePath(cwd, expandHome(pattern)) !== root);
  const credentialRoots = () => resourcePatterns("filesystem").some(([, group]) => group === builtinSandboxEntry) ? [...builtinRoots]
    .flatMap(([pattern, action]) => action === "deny" ? rulePaths(pattern, builtinRoots) : []) : [];
  const hasNonRootReadRestriction = (candidate: string): boolean => {
    const matchNative = nativePathMatcher(candidate);
    const cache = [new Map<SandboxGroup, boolean>(), new Map<SandboxGroup, boolean>()];
    const visiting = [new Set<SandboxGroup>(), new Set<SandboxGroup>()];
    const resolveReadAction = (raw: string): "allow" | "restrict" | undefined => {
      if (raw === "allow" || raw === "allowRead" || raw === "denyWrite") return "allow";
      if (isTerminalAction(raw) || isReviewerChainRef(raw, reviewerChains, bareChainNames)) return "restrict";
      return undefined;
    };
    const visit = (group: SandboxGroup, scoped: boolean): boolean => {
      const idx = Number(scoped);
      const seen = cache[idx];
      if (seen.has(group)) return seen.get(group)!;
      const inProgress = visiting[idx];
      if (inProgress.has(group)) return false;
      inProgress.add(group);
      let restricted = false;
      try {
        const rules = group.sandbox.filesystem;
        for (const [pat, rawTarget] of rules) {
          if (isGuardedBuiltinAllowRead(pat, rules)) continue;
          if (rules === builtinRoots && readException(pat) &&
              (candidate !== expandHome(pat) || !unaliasedRegularFile(candidate))) continue;

          let matched = false;
          let isRootPattern = true;
          if (pat === "") {
            matched = true;
            isRootPattern = true;
          } else if (isRuleGlob(pat, rules)) {
            for (const root of rulePaths(pat, rules)) {
              if (sandboxGlobMatcher(root).test(candidate) ||
                  (process.platform === "darwin" && sandboxGlobMatcher(root, { denySubtree: true }).test(candidate))) {
                matched = true;
                if (pat !== "/**") isRootPattern = false;
                break;
              }
            }
          } else {
            for (const root of rulePaths(pat, rules)) {
              if (matchNative(root) !== undefined) {
                matched = true;
                if (pat !== "/" && pat !== "/**" && root !== "/") {
                  isRootPattern = false;
                  break;
                }
              }
            }
          }
          if (!matched) continue;

          const nextScoped = scoped || !isRootPattern;
          const direct = resolveReadAction(rawTarget);
          if (direct !== undefined) {
            if (direct !== "allow" && nextScoped) {
              restricted = true;
              break;
            }
            continue;
          }

          const resolvedName = isPolicyType(rawTarget, registryTypes) ? resolveBareType(rawTarget) : rawTarget;
          if (!resolvedName) continue;
          const named = groups.get(resolvedName);
          if (!named) continue;

          if (named.type === "sandbox") {
            if (visit(named as SandboxGroup, nextScoped)) {
              restricted = true;
              break;
            }
          } else {
            let currentTarget = resolvedName;
            const seenCustom = new Set<string>();
            while (true) {
              if (seenCustom.has(currentTarget)) break;
              seenCustom.add(currentTarget);
              const evaluated = evaluatePolicyTarget(
                groups,
                origins,
                registryTypes,
                reviewerChains,
                registryReviewers,
                currentTarget,
                { resource: "filesystem", value: candidate, access: "read", native: true },
                cwd,
                preferProject,
                session,
                resolveGroupType,
                resolveGroupChain,
                refGroup,
              );
              if (!evaluated) break;
              if (evaluated.isTerminal) {
                const customAction = resolveReadAction(evaluated.target) ?? "restrict";
                if (customAction !== "allow" && nextScoped) restricted = true;
                break;
              }
              if (evaluated.targetType === "sandbox") {
                const chained = groups.get(evaluated.target);
                if (chained && chained.type === "sandbox" && visit(chained as SandboxGroup, nextScoped)) {
                  restricted = true;
                }
                break;
              }
              const nextCustom = groups.get(evaluated.target);
              if (nextCustom && nextCustom.type !== "sandbox" && !BUILTIN_POLICY_TYPES.has(nextCustom.type)) {
                currentTarget = evaluated.target;
                continue;
              }
              if (nextScoped) restricted = true;
              break;
            }
            if (restricted) break;
          }
        }
      } finally {
        inProgress.delete(group);
      }
      seen.set(group, restricted);
      return restricted;
    };
    for (const group of [sessionGroup, ...roots]) {
      if (visit(group, false)) return true;
    }
    return false;
  };
  const isSafeBuiltinAllowReadCandidate = (candidate: string): boolean => {
    let info;
    try {
      info = lstatSync(candidate, { throwIfNoEntry: false });
    } catch (error) {
      const code = (error as NodeJS.ErrnoException).code;
      if (code === "ENOENT" || code === "ENOTDIR") return true;
      return false;
    }
    if (!info) return true;
    if (info.isFile()) return info.nlink === 1;
    return info.isDirectory() || info.isSymbolicLink();
  };
  const safeBuiltinAllowReadCache = new Map<string, string[]>();
  const safeBuiltinAllowReadPaths = (pattern: string, rules: Rules<string>): string[] => {
    if (!isGuardedBuiltinAllowRead(pattern, rules)) return rulePaths(pattern, rules);
    const cached = safeBuiltinAllowReadCache.get(pattern);
    if (cached !== undefined) return cached;
    const resolved = rulePaths(pattern, rules);
    const safe = resolved.every((candidate) =>
      isSafeBuiltinAllowReadCandidate(candidate) && !hasNonRootReadRestriction(candidate))
      ? resolved : [];
    safeBuiltinAllowReadCache.set(pattern, safe);
    return safe;
  };
  const literalRoots = (exactMacOS = false) => [...new Set(resourcePatterns("filesystem").flatMap(([pattern, group]) => {
    const rules = group.sandbox.filesystem;
    const destination = rules.get(pattern)!;
    if (pattern === "") return (isTerminalAction(destination) || isReviewerChainRef(destination, reviewerChains, bareChainNames)) && !isReadOnlyAction(destination) ? ["/"] : [];
    if (isRuleGlob(pattern, rules) ||
        (pattern === "/" && (isReadOnlyAction(destination) || (!isTerminalAction(destination) && !isReviewerChainRef(destination, reviewerChains, bareChainNames)))) ||
        (rules === builtinRoots && readException(pattern) && !unaliasedRegularFile(expandHome(pattern)))) return [];
    const resolved = safeBuiltinAllowReadPaths(pattern, rules);
    return exactMacOS && builtinCanonicalizedRule(pattern, rules) ? resolved.filter((path) => unaliasedPath(path)) : resolved;
  }))];

  function filesystemCandidates(path: string, native: boolean, symbolic: boolean, literalOnly: boolean, subsumingGlob = false): ResourceCandidates {
    const subject = symbolic ? sandboxGlobBase(path) : path;
    const match = native ? nativePathMatcher(subject) : (root: string): ReturnType<ReturnType<typeof nativePathMatcher>> => {
      const distance = ancestorDistance(subject, root);
      return distance === undefined ? undefined : { distance };
    };
    return (rules, subtrees) => [...rules].flatMap<ResourceCandidate>(([pattern, name]) => {
      if (pattern === "") return [{ name, ruleKey: pattern, specificity: [2], universalFallback: true }];
      if (rules === builtinRoots && pattern === "/") return [{ name, ruleKey: pattern, specificity: [3] }];
      if (rules === builtinRoots && readException(pattern) &&
          (symbolic || path !== expandHome(pattern) || !unaliasedRegularFile(path))) return [];
      return safeBuiltinAllowReadPaths(pattern, rules).flatMap((root) => {
        if (isRuleGlob(pattern, rules)) {
          if (literalOnly) return [];
          const exactMatch = symbolic
            ? (root === path || (subsumingGlob && sandboxGlobPatternSubsumes(root, path)))
            : sandboxGlobMatcher(root).test(path);
          const denySubtreeMatch = !exactMatch && !symbolic && process.platform === "darwin" &&
            sandboxGlobMatcher(root, { denySubtree: true }).test(path);
          if (!exactMatch && !denySubtreeMatch) return [];
          return [{ name, ruleKey: pattern, ...(denySubtreeMatch ? { uncertain: true as const } : {}), specificity: [0, ...globRank(root)] }];
        }
        // An alias of a workspace credential directory does not get to reuse
        // a home exception. Duplicate rules on a canonical root can share it.
        const exception = rules === builtinRoots && name === "deny" && credentialReadExceptions.has(path);
        if (exception && blocksReadException(pattern, root, path)) {
          return [{ name, ruleKey: pattern, specificity: [-1] }];
        }
        const result = match(root);
        return result ? [{ name, ruleKey: pattern, uncertain: result.uncertain, specificity: [1, result.distance], exactLiteral: !symbolic && root === path && !subtrees?.has(pattern) }] : [];
      });
    });
  }

  const pathDecision = (path: string, native: boolean, access: Access, symbolic = false, literalOnly = false): string =>
    decide("filesystem", filesystemCandidates(path, native, symbolic, literalOnly), access, { resource: "filesystem", value: path, access, native }) ?? defaultReview;
  function compiledGlobPatterns(): Set<string> {
    type Scope = { path: string; glob: boolean; base: string };
    const patterns = new Set<string>();
    if (!resourcePatterns("filesystem").some(([pattern, group]) => isRuleGlob(pattern, group.sandbox.filesystem))) return patterns;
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
    function visit(group: SandboxGroup, scopes: Scope[]) {
      const rules = group.sandbox.filesystem;
      for (const [pattern, name] of rules) {
        const resolved = isPolicyType(name, registryTypes) ? resolveBareType(name) : name;
        const target = resolved !== undefined ? groups.get(resolved) : undefined;
        if (pattern === "") {
          if (target?.type === "sandbox") visit(target as SandboxGroup, scopes);
          else record(scopes);
          continue;
        }
        const glob = isRuleGlob(pattern, rules);
        for (const path of rulePaths(pattern, rules)) {
          const scope = { path, glob, base: glob ? sandboxGlobBase(path) : path };
          if (scopes.some((parent) => relation(scope, parent) === "disjoint")) continue;
          const next = [...scopes, scope];
          if (target?.type === "sandbox") visit(target as SandboxGroup, next);
          else record(next);
        }
      }
    }
    for (const group of [sessionGroup, ...roots]) visit(group, []);
    return patterns;
  }
  const subjectDecisionInfo = (subjects: string[], native: boolean, access: Access, literalOnly = false): { action: string; fromSession: boolean; source?: RuleSource; delegatedVia?: readonly RuleSource[] } => {
    const decisions = subjects.map((path) => {
      const dec = decideResource("filesystem", filesystemCandidates(path, native, false, literalOnly), access, { resource: "filesystem", value: path, access, native });
      return dec
        ? { action: dec.action, fromSession: dec.fromSession === true, source: dec.source, delegatedVia: dec.delegatedVia }
        : { action: defaultReview, fromSession: false };
    });
    const pick = decisions.find((d) => d.action === "deny")
      ?? decisions.find((d) => d.action === "ask")
      ?? decisions.find((d) => reviewerChains.has(d.action))
      ?? decisions[0]
      ?? { action: defaultReview, fromSession: false };
    return pick;
  };
  const subjectDecision = (subjects: string[], native: boolean, access: Access, literalOnly = false): string =>
    subjectDecisionInfo(subjects, native, access, literalOnly).action;
  const shippedSocks = builtinSandboxEntry.sandbox.unauthenticatedSocksProxy;

  const unixSocketDecisionInfo = (socketPath: string, defaultAction: string = defaultReview, includeEnvOptional = false): { action: string; fromSession: boolean; source?: RuleSource; delegatedVia?: readonly RuleSource[] } => {
    const resolvedDefault = isReviewerChainRef(defaultAction, reviewerChains, bareChainNames)
      ? (resolveChain(defaultAction, builtinOrigin) ?? defaultAction)
      : defaultAction;
    const kind = "unixSockets" as const;
    const optionalRule = (pattern: string, rules: Rules<string>) =>
      rules === builtinSandboxEntry.sandbox.unixSockets && environmentVariablePattern.test(pattern);
    const candidates = (path: string): ResourceCandidates => (rules, _, wildcard) => {
      const match = nativePathMatcher(path);
      const list = [...rules].flatMap<ResourceCandidate>(([pattern, name]) => {
        if (pattern === "") return [{ name, ruleKey: pattern, specificity: [2], universalFallback: true }];
        if (optionalRule(pattern, rules)) {
          if (!includeEnvOptional) return [];
          const variable = environmentVariablePattern.exec(pattern)?.[1];
          const envPath = variable ? process.env[variable] : undefined;
          if (!envPath || !isAbsolute(envPath) || envPath === "/" || filesystemPattern(envPath) !== envPath) return [];
          try {
            const stat = lstatSync(envPath);
            if (!stat.isSocket() || stat.nlink !== 1 || !unaliasedPath(envPath)) return [];
          } catch { return []; }
          return filesystemPaths(cwd, envPath).includes(path)
            ? [{ name, ruleKey: pattern, specificity: exactSpecificity }]
            : [];
        }
        const ruleSubtree = pattern.endsWith("/**");
        const base = rules === sessionUnixSockets ? session!.cwd : cwd;
        return filesystemPaths(base, ruleSubtree ? pattern.slice(0, -3) : pattern).flatMap((root) => {
          const result = match(root);
          if (!result) return [];
          if (!ruleSubtree && result.distance > 0) return [];
          return [{ name, ruleKey: pattern, uncertain: result.uncertain, specificity: [1, result.distance, Number(ruleSubtree)] }];
        });
      });
      if (wildcard) list.push({ name: wildcard, wildcardSource: "unixSockets", specificity: [2] });
      return list;
    };
    const decisions = filesystemPaths(cwd, socketPath).map((path) => {
      const dec = decideResource(kind, candidates(path), "read", { resource: kind, value: path });
      if (dec && isReadOnlyAction(dec.action)) {
        throw new PolicyConfigurationError(`Unix socket access cannot be restricted to read-only; ${dec.action} is only valid in sandbox filesystem rules (resolved for ${JSON.stringify(path)}).`);
      }
      return dec
        ? { action: dec.action, fromSession: dec.fromSession === true, source: dec.source, delegatedVia: dec.delegatedVia }
        : { action: resolvedDefault, fromSession: false };
    });
    return decisions.find((d) => d.action === "deny")
      ?? decisions.find((d) => d.action === "ask")
      ?? decisions.find((d) => reviewerChains.has(d.action))
      ?? decisions[0]
      ?? { action: resolvedDefault, fromSession: false };
  };

  const unixSocketSubtreeDecisionInfo = (basePath: string, defaultAction: string = defaultReview): { action: string; fromSession: boolean; source?: RuleSource; delegatedVia?: readonly RuleSource[] } => {
    const resolvedDefault = isReviewerChainRef(defaultAction, reviewerChains, bareChainNames)
      ? (resolveChain(defaultAction, builtinOrigin) ?? defaultAction)
      : defaultAction;
    const kind = "unixSockets" as const;
    const optionalRule = (pattern: string, rules: Rules<string>) =>
      rules === builtinSandboxEntry.sandbox.unixSockets && environmentVariablePattern.test(pattern);
    const candidates = (qPath: string): ResourceCandidates => (rules, _, wildcard) => {
      const match = nativePathMatcher(qPath);
      const list = [...rules].flatMap<ResourceCandidate>(([rulePat, name]) => {
        if (rulePat === "") return [{ name, ruleKey: rulePat, specificity: [2], universalFallback: true }];
        if (optionalRule(rulePat, rules)) return [];
        if (!rulePat.endsWith("/**")) return [];
        const base = rules === sessionUnixSockets ? session!.cwd : cwd;
        return filesystemPaths(base, rulePat.slice(0, -3)).flatMap((root) => {
          const result = match(root);
          return result ? [{ name, ruleKey: rulePat, uncertain: result.uncertain, specificity: [1, result.distance, 1] }] : [];
        });
      });
      if (wildcard) list.push({ name: wildcard, wildcardSource: "unixSockets", specificity: [2] });
      return list;
    };
    const results = filesystemPaths(cwd, basePath).map((qPath) => {
      const dec = decideResource(kind, candidates(qPath), "read", { resource: kind, value: qPath });
      if (dec && isReadOnlyAction(dec.action)) {
        throw new PolicyConfigurationError(`Unix socket access cannot be restricted to read-only; ${dec.action} is only valid in sandbox filesystem rules (resolved for ${JSON.stringify(qPath)}).`);
      }
      return dec
        ? { action: dec.action, fromSession: dec.fromSession === true, source: dec.source, delegatedVia: dec.delegatedVia }
        : { action: resolvedDefault, fromSession: false };
    });
    return results.find((d) => d.action === "deny")
      ?? results.find((d) => d.action === "ask")
      ?? results.find((d) => reviewerChains.has(d.action))
      ?? results[0]
      ?? { action: resolvedDefault, fromSession: false };
  };

  const domainDecisionInfo = (host: string): { action: string; fromSession: boolean; source?: RuleSource; delegatedVia?: readonly RuleSource[] } => {
    const canonical = domainHost(host);
    if (canonical === undefined) return { action: "deny", fromSession: false };
    const dec = decideResource("network", hostCandidates(canonical), "read", { resource: "network", value: canonical });
    if (dec && isReadOnlyAction(dec.action)) {
      throw new PolicyConfigurationError(`${dec.action} is only valid in sandbox filesystem rules, not sandbox.network (${canonical}).`);
    }
    return dec
      ? { action: dec.action, fromSession: dec.fromSession === true, source: dec.source, delegatedVia: dec.delegatedVia }
      : { action: defaultReview, fromSession: false };
  };

  const socksDecisionInfo = (endpoint: string, includeShipped = true, defaultAction: string = defaultReview): { decision: SocksListenerDecision; fromSession: boolean; source?: RuleSource; delegatedVia?: readonly RuleSource[] } => {
    const resolvedDefault = isReviewerChainRef(defaultAction, reviewerChains, bareChainNames)
      ? (resolveChain(defaultAction, builtinOrigin) ?? defaultAction)
      : defaultAction;
    if (!isSocksListenerEndpoint(endpoint)) return { decision: { action: "deny" }, fromSession: false };
    const socksKind = "unauthenticatedSocksProxy" as const;
    const candidates: ResourceCandidates = (rules) => {
      if (!includeShipped && rules === shippedSocks) return [];
      return [...rules].flatMap(([pattern, name]) => {
        // The variable stands for this verified endpoint, not process.env.
        if (pattern === "") return [{ name, pattern, ruleKey: pattern, specificity: [2], universalFallback: true }];
        if (pattern === socksEndpointVariablePattern) return [{ name, pattern, ruleKey: pattern, specificity: [1] }];
        if (pattern === endpoint) return [{ name, pattern, ruleKey: pattern, specificity: exactSpecificity }];
        if (!sandboxGlobMatcher(pattern, { platform: "linux" }).test(endpoint)) return [];
        const [, wildcards, literals] = globRank(pattern);
        return [{ name, pattern, ruleKey: pattern, specificity: [2, literals, wildcards] }];
      });
    };
    const socks = decideResource(socksKind, candidates, "read", { resource: socksKind, value: endpoint });
    if (socks && isReadOnlyAction(socks.action)) {
      throw new PolicyConfigurationError(`${socks.action} is only valid in sandbox filesystem rules, not sandbox.unauthenticatedSocksProxy (${endpoint}).`);
    }
    if (!socks) {
      return {
        decision: isPromptOrReview(resolvedDefault) ? { action: resolvedDefault, rules: "[]" } : { action: resolvedDefault === "allow" ? "allow" : "deny" },
        fromSession: false,
      };
    }
    const fromSession = socks.fromSession === true;
    if (isPromptOrReview(socks.action)) {
      const network = decideResource("network", hostCandidates(socksLoopback), "read", { resource: "network", value: socksLoopback });
      if (network && compareSpecificity(network.specificity, socks.specificity) <= 0) {
        if (isReadOnlyAction(network.action)) {
          throw new PolicyConfigurationError(`${network.action} is only valid in sandbox filesystem rules, not sandbox.network (${socksLoopback}).`);
        }
        if (network.action === "deny") {
          return { decision: { action: "deny" }, fromSession: network.fromSession === true || fromSession, source: network.source, delegatedVia: network.delegatedVia };
        }
        if (network.action === "ask" && socks.action !== "ask") {
          return {
            decision: { action: "ask", rules: JSON.stringify([socks.selectors ?? [], network.selectors ?? []]) },
            fromSession: network.fromSession === true || fromSession,
            source: network.source,
            delegatedVia: network.delegatedVia,
          };
        }
      }
      return { decision: { action: socks.action, rules: JSON.stringify([socks.selectors ?? [], []]) }, fromSession, source: socks.source, delegatedVia: socks.delegatedVia };
    }
    if (socks.action !== "allow") return { decision: { action: "deny" }, fromSession, source: socks.source, delegatedVia: socks.delegatedVia };
    // Compare only configured decisions for the listener, never the CONNECT destination.
    const network = decideResource("network", hostCandidates(socksLoopback), "read", { resource: "network", value: socksLoopback });
    if (!network || compareSpecificity(network.specificity, socks.specificity) > 0) {
      return { decision: { action: "allow" }, fromSession, source: socks.source, delegatedVia: socks.delegatedVia };
    }
    if (isReadOnlyAction(network.action)) {
      throw new PolicyConfigurationError(`${network.action} is only valid in sandbox filesystem rules, not sandbox.network (${socksLoopback}).`);
    }
    if (network.action === "deny") {
      return { decision: { action: "deny" }, fromSession: network.fromSession === true || fromSession, source: network.source, delegatedVia: network.delegatedVia };
    }
    if (isPromptOrReview(network.action)) {
      return {
        decision: { action: network.action, rules: JSON.stringify([socks.selectors ?? [], network.selectors ?? []]) },
        fromSession: network.fromSession === true || fromSession,
        source: network.source,
        delegatedVia: network.delegatedVia,
      };
    }
    return { decision: { action: "allow" }, fromSession, source: socks.source, delegatedVia: socks.delegatedVia };
  };

  const toResolvedInspection = (
    policyType: string,
    dec: { action: string; fromSession: boolean; source?: RuleSource; delegatedVia?: readonly RuleSource[] },
  ): ResolvedRuleInspection => ({
    target: dec.action,
    source: dec.source ?? defaultRuleSource(policyType, dec.action),
    ...(dec.fromSession ? { fromSession: true } : {}),
    ...(dec.delegatedVia?.length ? { delegatedVia: dec.delegatedVia } : {}),
  });

  const inspectFilesystemPattern = (pattern: string): { read: ResolvedRuleInspection; write: ResolvedRuleInspection } => {
    const evalAccess = (access: Access): ResolvedRuleInspection => {
      if (pattern === "") {
        const candidates: ResourceCandidates = (rules) =>
          rules.has("") ? [{ name: rules.get("")!, ruleKey: "", specificity: [2], universalFallback: true }] : [];
        const dec = decideResource("filesystem", candidates, access, { resource: "filesystem", value: "", access, native: false });
        return dec
          ? toResolvedInspection("sandbox.filesystem", { action: dec.action, fromSession: dec.fromSession === true, source: dec.source, delegatedVia: dec.delegatedVia })
          : toResolvedInspection("sandbox.filesystem", { action: defaultReview, fromSession: false });
      }
      const normalized = sandboxFilesystemPattern(pattern);
      if (normalized === undefined) invalid("Query", `unsupported filesystem pattern ${JSON.stringify(pattern)}`);
      if (isSandboxGlob(normalized)) {
        const abs = resolvePath(cwd, expandHome(normalized));
        const dec = decideResource("filesystem", filesystemCandidates(abs, false, true, false, true), access, { resource: "filesystem", value: abs, access, native: false });
        return dec
          ? toResolvedInspection("sandbox.filesystem", { action: dec.action, fromSession: dec.fromSession === true, source: dec.source, delegatedVia: dec.delegatedVia })
          : toResolvedInspection("sandbox.filesystem", { action: defaultReview, fromSession: false });
      }
      const resolved = filesystemPaths(cwd, normalized);
      return toResolvedInspection("sandbox.filesystem", subjectDecisionInfo(resolved, false, access, false));
    };
    return { read: evalAccess("read"), write: evalAccess("write") };
  };

  const inspectNetworkPattern = (pattern: string): ResolvedRuleInspection => {
    if (pattern === "") {
      const candidates: ResourceCandidates = (rules) =>
        rules.has("") ? [{ name: rules.get("")!, pattern: "", ruleKey: "", specificity: [2], universalFallback: true }] : [];
      const dec = decideResource("network", candidates, "read", { resource: "network", value: "" });
      return dec
        ? toResolvedInspection("sandbox.network", { action: dec.action, fromSession: dec.fromSession === true, source: dec.source, delegatedVia: dec.delegatedVia })
        : toResolvedInspection("sandbox.network", { action: defaultReview, fromSession: false });
    }
    if (pattern === "*") {
      const candidates: ResourceCandidates = (rules, _s, _u, networkWildcard) => [
        ...(rules.has("") ? [{ name: rules.get("")!, pattern: "", ruleKey: "", specificity: [2], universalFallback: true as const }] : []),
        ...(rules.has("*") ? [{ name: rules.get("*")!, pattern: "*", ruleKey: "*", specificity: [2] }] : []),
        ...(networkWildcard !== undefined ? [{ name: networkWildcard, pattern: "*", wildcardSource: "network" as const, specificity: [2] }] : []),
      ];
      const dec = decideResource("network", candidates, "read", { resource: "network", value: "*" });
      return dec
        ? toResolvedInspection("sandbox.network", { action: dec.action, fromSession: dec.fromSession === true, source: dec.source, delegatedVia: dec.delegatedVia })
        : toResolvedInspection("sandbox.network", { action: defaultReview, fromSession: false });
    }
    const canonicalHost = domainHost(pattern);
    if (canonicalHost !== undefined) {
      return toResolvedInspection("sandbox.network", domainDecisionInfo(canonicalHost));
    }
    const normalized = domainPattern(pattern);
    if (normalized === undefined) invalid("Query", resourcePatternError("network", pattern));
    const candidates: ResourceCandidates = (rules, _s, _u, networkWildcard) => {
      const list: ResourceCandidate[] = [...rules].flatMap(([rulePat, name]) => {
        if (rulePat === "") return [{ name, pattern: rulePat, ruleKey: rulePat, specificity: [2], universalFallback: true }];
        if (rulePat === "*") return [{ name, pattern: rulePat, ruleKey: rulePat, specificity: [2] }];
        if (rulePat === normalized || (rulePat.startsWith("*.") && normalized.endsWith(rulePat.slice(1)))) {
          return [{ name, pattern: rulePat, ruleKey: rulePat, specificity: [1, -rulePat.length] }];
        }
        return [];
      });
      if (networkWildcard !== undefined) {
        list.push({ name: networkWildcard, pattern: "*", wildcardSource: "network", specificity: [2] });
      }
      return list;
    };
    const dec = decideResource("network", candidates, "read", { resource: "network", value: normalized });
    return dec
      ? toResolvedInspection("sandbox.network", { action: dec.action, fromSession: dec.fromSession === true, source: dec.source, delegatedVia: dec.delegatedVia })
      : toResolvedInspection("sandbox.network", { action: defaultReview, fromSession: false });
  };

  const inspectUnixSocketsPattern = (pattern: string): ResolvedRuleInspection => {
    const kind = "unixSockets" as const;
    if (pattern === "" || pattern === "*") {
      const candidates: ResourceCandidates = (rules, _, wildcard) => [
        ...(rules.has("") ? [{ name: rules.get("")!, ruleKey: "", specificity: [2], universalFallback: true as const }] : []),
        ...(pattern === "*" && wildcard !== undefined ? [{ name: wildcard, wildcardSource: "unixSockets" as const, specificity: [2] }] : []),
      ];
      const dec = decideResource(kind, candidates, "read", { resource: kind, value: pattern });
      return dec
        ? toResolvedInspection("sandbox.unixSockets", { action: dec.action, fromSession: dec.fromSession === true, source: dec.source, delegatedVia: dec.delegatedVia })
        : toResolvedInspection("sandbox.unixSockets", { action: defaultReview, fromSession: false });
    }
    if (environmentVariablePattern.test(pattern)) {
      const candidates: ResourceCandidates = (rules, _, wildcard) => [
        ...(rules.has("") ? [{ name: rules.get("")!, ruleKey: "", specificity: [2], universalFallback: true as const }] : []),
        ...(rules.has(pattern) ? [{ name: rules.get(pattern)!, ruleKey: pattern, specificity: exactSpecificity }] : []),
        ...(wildcard !== undefined ? [{ name: wildcard, wildcardSource: "unixSockets" as const, specificity: [2] }] : []),
      ];
      const dec = decideResource(kind, candidates, "read", { resource: kind, value: pattern });
      return dec
        ? toResolvedInspection("sandbox.unixSockets", { action: dec.action, fromSession: dec.fromSession === true, source: dec.source, delegatedVia: dec.delegatedVia })
        : toResolvedInspection("sandbox.unixSockets", { action: defaultReview, fromSession: false });
    }
    const normalized = resourcePattern("unixSockets", pattern);
    if (normalized === undefined) invalid("Query", resourcePatternError("unixSockets", pattern));
    if (normalized.endsWith("/**")) {
      return toResolvedInspection("sandbox.unixSockets", unixSocketSubtreeDecisionInfo(normalized.slice(0, -3), defaultReview));
    }
    return toResolvedInspection("sandbox.unixSockets", unixSocketDecisionInfo(normalized, defaultReview, true));
  };

  const inspectSocksPattern = (pattern: string): ResolvedRuleInspection => {
    const socksKind = "unauthenticatedSocksProxy" as const;
    if (pattern === "") {
      const candidates: ResourceCandidates = (rules) =>
        rules.has("") ? [{ name: rules.get("")!, pattern: "", ruleKey: "", specificity: [2], universalFallback: true }] : [];
      const dec = decideResource(socksKind, candidates, "read", { resource: socksKind, value: "" });
      return dec
        ? toResolvedInspection("sandbox.unauthenticatedSocksProxy", { action: dec.action, fromSession: dec.fromSession === true, source: dec.source, delegatedVia: dec.delegatedVia })
        : toResolvedInspection("sandbox.unauthenticatedSocksProxy", { action: defaultReview, fromSession: false });
    }
    if (pattern === socksEndpointVariablePattern) {
      const candidates: ResourceCandidates = (rules) => [
        ...(rules.has("") ? [{ name: rules.get("")!, pattern: "", ruleKey: "", specificity: [2], universalFallback: true as const }] : []),
        ...(rules.has(socksEndpointVariablePattern) ? [{ name: rules.get(socksEndpointVariablePattern)!, pattern: socksEndpointVariablePattern, ruleKey: socksEndpointVariablePattern, specificity: [1] }] : []),
      ];
      const dec = decideResource(socksKind, candidates, "read", { resource: socksKind, value: pattern });
      return dec
        ? toResolvedInspection("sandbox.unauthenticatedSocksProxy", { action: dec.action, fromSession: dec.fromSession === true, source: dec.source, delegatedVia: dec.delegatedVia })
        : toResolvedInspection("sandbox.unauthenticatedSocksProxy", { action: defaultReview, fromSession: false });
    }
    const normalized = resourcePattern("unauthenticatedSocksProxy", pattern);
    if (normalized === undefined) invalid("Query", resourcePatternError("unauthenticatedSocksProxy", pattern));
    if (isSocksListenerEndpoint(normalized)) {
      const info = socksDecisionInfo(normalized, true, defaultReview);
      return toResolvedInspection("sandbox.unauthenticatedSocksProxy", {
        action: info.decision.action,
        fromSession: info.fromSession,
        source: info.source,
        delegatedVia: info.delegatedVia,
      });
    }
    const candidates: ResourceCandidates = (rules) => [...rules].flatMap(([rulePat, name]) => {
      if (rulePat === "") return [{ name, pattern: rulePat, ruleKey: rulePat, specificity: [2], universalFallback: true }];
      if (rulePat === socksEndpointVariablePattern) return [];
      if (rulePat === normalized) {
        const [, wildcards, literals] = globRank(rulePat);
        return [{ name, pattern: rulePat, ruleKey: rulePat, specificity: [2, literals, wildcards] }];
      }
      if (!socksGlobPatternSubsumes(rulePat, normalized)) return [];
      const [, wildcards, literals] = globRank(rulePat);
      return [{ name, pattern: rulePat, ruleKey: rulePat, specificity: [2, literals, wildcards] }];
    });
    const dec = decideResource(socksKind, candidates, "read", { resource: socksKind, value: normalized });
    return dec
      ? toResolvedInspection("sandbox.unauthenticatedSocksProxy", { action: dec.action, fromSession: dec.fromSession === true, source: dec.source, delegatedVia: dec.delegatedVia })
      : toResolvedInspection("sandbox.unauthenticatedSocksProxy", { action: defaultReview, fromSession: false });
  };

  const computeUnixSocketWildcardDecision = (defaultAction: string = defaultReview) => {
    const kind = "unixSockets" as const;
    const resolvedDefault = isReviewerChainRef(defaultAction, reviewerChains, bareChainNames)
      ? (resolveChain(defaultAction, builtinOrigin) ?? defaultAction)
      : defaultAction;
    const wildcardCandidates: ResourceCandidates = (rules, _, wildcard) => [
      ...(rules.has("") ? [{ name: rules.get("")!, ruleKey: "", specificity: [2], universalFallback: true as const }] : []),
      ...(wildcard ? [{ name: wildcard, wildcardSource: "unixSockets" as const, specificity: [2] }] : []),
    ];
    const wildcardDec = decideResource(kind, wildcardCandidates, "read", { resource: kind, value: "*" });
    const action = wildcardDec?.action ?? resolvedDefault;
    if (isReadOnlyAction(action)) {
      throw new PolicyConfigurationError(`Unix socket access cannot be restricted to read-only; ${action} is only valid in sandbox filesystem rules.`);
    }
    const optionalRule = (pattern: string, rules: Rules<string>) =>
      rules === builtinSandboxEntry.sandbox.unixSockets && environmentVariablePattern.test(pattern);
    let blockedByDeny = false;
    let hasApprovableRule = isPromptOrReview(action);
    let hasNonDenyRule = action !== "deny";
    for (const [pattern, group] of resourcePatterns(kind, (pattern, rules) => !optionalRule(pattern, rules))) {
      if (pattern === "") continue;
      const subtree = pattern.endsWith("/**");
      const base = group.sandbox[kind] === sessionUnixSockets ? session!.cwd : cwd;
      const rawPath = subtree ? pattern.slice(0, -3) : pattern;
      const resolved = resolvePath(base, expandHome(rawPath));
      if (!filesystemPattern(resolved) || resolved === "/") continue;
      const effective = subtree
        ? unixSocketSubtreeDecisionInfo(resolved, defaultAction).action
        : unixSocketDecisionInfo(resolved, defaultAction, false).action;
      if (effective === "deny") blockedByDeny = true;
      if (isPromptOrReview(effective)) hasApprovableRule = true;
      if (effective !== "deny") hasNonDenyRule = true;
    }
    if (!hasApprovableRule || !hasNonDenyRule) {
      for (const [pattern, group] of resourcePatterns(kind)) {
        if (!optionalRule(pattern, group.sandbox[kind])) continue;
        const variable = environmentVariablePattern.exec(pattern)?.[1];
        const envPath = variable ? process.env[variable] : undefined;
        if (!envPath || !isAbsolute(envPath) || envPath === "/" || filesystemPattern(envPath) !== envPath) continue;
        const effective = unixSocketDecisionInfo(envPath, defaultAction, true).action;
        if (isPromptOrReview(effective)) hasApprovableRule = true;
        if (effective !== "deny") hasNonDenyRule = true;
      }
    }
    return { action, blockedByDeny, hasApprovableRule, allDenied: !hasNonDenyRule };
  };

  const computeUnauthenticatedSocksManagedDecision = (defaultAction: string = defaultReview) => {
    const socksKind = "unauthenticatedSocksProxy" as const;
    const portSpecificPatterns: string[] = [];
    for (const [pattern] of resourcePatterns(socksKind)) {
      if (pattern !== "" && pattern !== socksEndpointVariablePattern && pattern !== "127.0.0.1:*") {
        portSpecificPatterns.push(pattern);
      }
    }
    const portSpecific = portSpecificPatterns.length > 0;
    const matchers = portSpecificPatterns.map((pattern) => sandboxGlobMatcher(pattern, { platform: "linux" }));
    let probeEndpoint = "127.0.0.1:65535";
    for (let port = 65535; port >= 1; port--) {
      const candidate = `127.0.0.1:${port}`;
      if (!matchers.some((matcher) => matcher.test(candidate))) {
        probeEndpoint = candidate;
        break;
      }
    }
    const decision = socksDecisionInfo(probeEndpoint, true, defaultAction).decision;
    let hasApprovableRule = isPromptOrReview(decision.action);
    let hasNonDenyRule = decision.action !== "deny";
    if (portSpecific && (!hasApprovableRule || !hasNonDenyRule)) {
      for (let i = 0; i < portSpecificPatterns.length; i++) {
        const pattern = portSpecificPatterns[i]!;
        let sample: string | undefined;
        if (isSocksListenerEndpoint(pattern)) {
          sample = pattern;
        } else {
          const matcher = matchers[i]!;
          for (let port = 1; port <= 65535; port++) {
            const candidate = `127.0.0.1:${port}`;
            if (!matcher.test(candidate)) continue;
            if (matchers.some((other, idx) => idx !== i && other.test(candidate))) {
              sample ??= candidate;
              continue;
            }
            sample = candidate;
            break;
          }
        }
        if (!sample) continue;
        const sampleAction = socksDecisionInfo(sample, true, defaultAction).decision.action;
        if (isPromptOrReview(sampleAction)) hasApprovableRule = true;
        if (sampleAction !== "deny") hasNonDenyRule = true;
        if (hasApprovableRule && hasNonDenyRule) break;
      }
    }
    return {
      action: decision.action,
      ...("rules" in decision && decision.rules !== undefined ? { rules: decision.rules } : {}),
      portSpecific,
      hasApprovableRule,
      allDenied: !hasNonDenyRule,
    };
  };

  return {
    selection: JSON.stringify([...new Set(entries)]),
    _domainDecision: domainDecisionInfo,
    _pathDecision: subjectDecisionInfo,
    _unixSocketDecision: (socketPath, defaultAction = defaultReview) => unixSocketDecisionInfo(socketPath, defaultAction, false),
    _unixSocketWildcardDecision: computeUnixSocketWildcardDecision,
    _socksDecision: socksDecisionInfo,
    _unauthenticatedSocksManagedDecision: computeUnauthenticatedSocksManagedDecision,
    _inspectFilesystem: inspectFilesystemPattern,
    _inspectNetwork: inspectNetworkPattern,
    _inspectUnixSockets: inspectUnixSocketsPattern,
    _inspectUnauthenticatedSocksProxy: inspectSocksPattern,
    unixSocketPaths(optionalEnvironment) {
      const kind = "unixSockets" as const;
      const socketRule = (pattern: string, rules: Rules<string>) => {
        const subtree = pattern.endsWith("/**");
        const path = resolvePath(rules === sessionUnixSockets ? session!.cwd : cwd, expandHome(subtree ? pattern.slice(0, -3) : pattern));
        if (!filesystemPattern(path) || path === "/" || !unaliasedPath(path)) {
          invalid("Sandbox Unix sockets", `requires an unaliased path below the filesystem root: ${JSON.stringify(pattern)}`);
        }
        return { path, subtree };
      };
      const optionalRule = (pattern: string, rules: Rules<string>) =>
        rules === builtinSandboxEntry.sandbox.unixSockets && environmentVariablePattern.test(pattern);
      const entries = resourcePatterns(kind, (pattern, rules) => !optionalRule(pattern, rules)).flatMap(([pattern, group]) => {
        const rules = group.sandbox[kind];
        return pattern === "" || optionalRule(pattern, rules) ? [] : [socketRule(pattern, rules)];
      });
      const candidates = (path: string, subtree: boolean, optionalPattern?: string): ResourceCandidates => (rules, _subtrees, wildcard) => {
        const match = nativePathMatcher(path);
        const list = [...rules].flatMap<ResourceCandidate>(([pattern, name]) => {
          if (optionalRule(pattern, rules)) return pattern === optionalPattern ? [{ name, specificity: exactSpecificity }] : [];
          if (pattern === "") return [{ name, specificity: [2], universalFallback: true }];
          const root = socketRule(pattern, rules);
          const result = match(root.path);
          return result && (root.subtree || (!subtree && result.distance === 0))
            ? [{ name, uncertain: result.uncertain, specificity: root.subtree ? [1, result.distance] : exactSpecificity }] : [];
        });
        if (wildcard !== undefined) list.push({ name: wildcard, specificity: [2] });
        return list;
      };
      const wildcardCandidates: ResourceCandidates = (rules, _, wildcard) => [
        ...(rules.has("") ? [{ name: rules.get("")!, specificity: [2], universalFallback: true as const }] : []),
        ...(wildcard ? [{ name: wildcard, specificity: [2] }] : []),
      ];
      const wildcardAction = decide(kind, wildcardCandidates, "read", { resource: kind, value: "*" });
      if (isReadOnlyAction(wildcardAction)) {
        throw new PolicyConfigurationError(`Unix socket access cannot be restricted to read-only; ${wildcardAction} is only valid in sandbox filesystem rules.`);
      }
      const allowAll = permits(wildcardAction);
      const decisions = entries.map(({ path, subtree }) => ({ path, subtree, action: decide(kind, candidates(path, subtree), "read", { resource: kind, value: path }) }));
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
        const matched = candidates(path, false, pattern);
        if (!reachesGroup(kind, builtinSandboxEntry, matched)) return [];
        const action = decide(kind, matched, "read", { resource: kind, value: path });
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
    unixSocket(socketPath, defaultAction: string = defaultReview, options?: { includeEnvOptional?: boolean }) {
      return unixSocketDecisionInfo(socketPath, defaultAction, options?.includeEnvOptional === true).action;
    },
    unixSocketWildcardDecision(defaultAction: string = defaultReview) {
      const { action, blockedByDeny, hasApprovableRule } = computeUnixSocketWildcardDecision(defaultAction);
      return { action, blockedByDeny, hasApprovableRule };
    },
    unauthenticatedSocksEndpointDecision(includeShipped = true, defaultAction: string = defaultReview) {
      const resolvedDefault = isReviewerChainRef(defaultAction, reviewerChains, bareChainNames)
        ? (resolveChain(defaultAction, builtinOrigin) ?? defaultAction)
        : defaultAction;
      const socksKind = "unauthenticatedSocksProxy" as const;
      const hasConfiguredRules = resourcePatterns(socksKind).some(([pattern, group]) => {
        const rules = group.sandbox[socksKind];
        const dest = rules.get(pattern)!;
        const resolvedDest = isPolicyType(dest, registryTypes) ? resolveBareType(dest) : dest;
        const destGroup = resolvedDest !== undefined ? groups.get(resolvedDest) : undefined;
        const hasCustomDest = destGroup !== undefined && destGroup.type !== "sandbox";
        return (pattern !== "" || isTerminalAction(dest) || isReviewerChainRef(dest, reviewerChains, bareChainNames) || hasCustomDest) && (includeShipped || rules !== shippedSocks);
      });
      if ((!includeShipped || resolvedDefault === "deny") && !hasConfiguredRules) return;
      return (endpoint) => socksDecisionInfo(endpoint, includeShipped, defaultAction).decision;
    },
    unauthenticatedSocksManagedDecision(defaultAction: string = defaultReview) {
      const { action, rules, portSpecific, hasApprovableRule } = computeUnauthenticatedSocksManagedDecision(defaultAction);
      return {
        action,
        ...(rules !== undefined ? { rules } : {}),
        portSpecific,
        hasApprovableRule,
      };
    },
    domain(host) {
      return domainDecisionInfo(host).action;
    },
    path: (subjects, native = false, access = "read") => subjectDecision(subjects, native, access),
    literalPath: (subjects, native = false, access = "read") => subjectDecision(subjects, native, access, true),
    hasExactLiteralReadAsk(path) {
      const exactAsk = [false, true].every((literalOnly) => {
        const selected = decideResource("filesystem", filesystemCandidates(path, true, false, literalOnly), "read",
          { resource: "filesystem", value: path, access: "read", native: true });
        return selected !== undefined && isPromptOrReview(selected.action) && selected.exactLiteral === true;
      });
      if (!exactAsk) return false;
      // A matching subtree restriction can share the exact rule's normalized
      // root, so it need not survive as a separate compiled restriction.
      const candidates = filesystemCandidates(path, true, false, true);
      const matches = nativePathMatcher(path);
      const mayReach = (pattern: string, rules: Rules<string>) => {
        if (pattern === "" || isRuleGlob(pattern, rules)) return true;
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
        if (pattern === "" || !subtree || (pattern === "/" && (isReadOnlyAction(target) || (!isTerminalAction(target) && !isReviewerChainRef(target, reviewerChains, bareChainNames)))) || !rulePaths(pattern, rules).some((root) => matches(root))) return false;
        const destination = { name: target, specificity: [] };
        const read = resourceResolver("filesystem", candidates, "read", { resource: "filesystem", value: path, access: "read", native: true }).target(group, destination)?.action;
        const write = resourceResolver("filesystem", candidates, "write", { resource: "filesystem", value: path, access: "write", native: true }).target(group, destination)?.action;
        return isPromptOrReview(read) || read === "deny" || write === "deny";
      });
    },
    assertUnaliasedFilesystemRules() {
      for (const [pattern, group] of resourcePatterns("filesystem")) {
        if (pattern === "") continue;
        const rules = group.sandbox.filesystem;
        if (rules === builtinRoots && readException(pattern) && !unaliasedRegularFile(expandHome(pattern))) continue;
        if (isGuardedBuiltinAllowRead(pattern, rules) && safeBuiltinAllowReadPaths(pattern, rules).length === 0) continue;
        if (builtinCanonicalizedRule(pattern, rules)) continue;
        if (optionalBuiltinFilesystem(pattern, rules)) {
          const resolvedPattern = resolveOptionalBuiltinFilesystemPattern(pattern);
          if (resolvedPattern === undefined) continue;
          const absolute = resolvePath(cwd, resolvedPattern);
          if (!unaliasedPath(absolute)) {
            invalid("Confined search", `cannot enforce mutable filesystem rule ${JSON.stringify(pattern)}; use an unaliased path`);
          }
          continue;
        }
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
        reachesGroup("filesystem", builtinSandboxEntry, filesystemCandidates(path, true, false, true)) &&
        restrictions.every((root) => root === dirname(path)) &&
        ![...(builtinRoots ?? [])].some(([pattern, action]) => action === "deny" &&
          rulePaths(pattern, builtinRoots!).some((root) => blocksReadException(pattern, root, path))) &&
        unaliasedRegularFile(path);
    },
    filesystemGlobRules() {
      return [...compiledGlobPatterns()].map((pattern) => ({
        pattern,
        read: pathDecision(pattern, false, "read", true),
        write: pathDecision(pattern, false, "write", true),
      }));
    },
  };
}

export type ProjectLooseningOption =
  | boolean
  | { expectedCwd?: string; expectedHashes: ProjectConfigHashes };

export type Policy = ((tool: string, input: Record<string, unknown>, session?: SessionRules) => string) & {
  approvalTimeoutMs: number;
  grantPolicy: string;
  defaultGroup: string;
  projectLooseningAllowed: boolean;
  reviewerChains: ReadonlyMap<string, CompiledReviewerChain>;
  resolveReviewerChain(target: string): string | undefined;
  targetType(target: string): string | undefined;
  sandboxTargets(): ReadonlySet<string>;
  sessionRuleOptions(): SessionRuleOptions;
  userShell(session?: SessionRules): string;
  userShellSandbox(session?: SessionRules, targetName?: string): SandboxPolicy;
  sandbox(tool: string, input: Record<string, unknown>, session?: SessionRules): SandboxPolicy;
  sandboxTarget(target: string, session?: SessionRules, options?: { referencingGroup?: string }): SandboxPolicy;
  defaultSandbox(session?: SessionRules, options?: { referencingGroup?: string }): SandboxPolicy;
  evaluate(typeName: string, input: unknown, options?: { session?: SessionRules }): EvaluationResult | undefined;
  evaluateTarget(target: string, input: unknown, options?: { session?: SessionRules; referencingGroup?: string }): EvaluationResult | undefined;
  inspectCommand(
    words: readonly string[],
    options?: {
      session?: SessionRules;
      enforcement?: { tool: boolean; filesystem: boolean; network: boolean; userShell?: boolean; custom?: Readonly<Record<string, boolean>> };
    },
  ): { inspection: PolicyRuleInspection; text: string };
};

type InternalPolicy = Policy & {
  _defaultSandboxInternal(session?: SessionRules, options?: { referencingGroup?: string }): InternalSandboxPolicy;
  _sandboxTargetInternal(target: string, session?: SessionRules, options?: { referencingGroup?: string }): InternalSandboxPolicy;
  _sandboxInternal(tool: string, input: Record<string, unknown>, session?: SessionRules): InternalSandboxPolicy;
  _inspectToolRaw(pattern: string, paramPattern: string | undefined, session?: SessionRules): { decision: ResolvedRuleInspection; hasArgumentRules?: boolean };
  _inspectUserShellRaw(session?: SessionRules): ResolvedRuleInspection;
};

function userAgentDir(): string {
  return resolveRelocationEnvDir("PI_CODING_AGENT_DIR") ?? join(homedir(), ".pi", "agent");
}

function userConfigPath(): string {
  return join(userAgentDir(), ...configPath);
}

function projectConfigPath(cwd: string): string {
  return join(cwd, ".pi", ...configPath);
}

type ConfigFileSource = {
  path: string;
  source: string;
  hash: string;
};

function readConfigFileSource(path: string): ConfigFileSource | undefined {
  try {
    let source: string;
    try {
      source = readFileSync(path, "utf8");
    } catch (error) {
      if (isMissing(error)) {
        try {
          lstatSync(path); // A dangling config symlink is not a missing config.
        } catch (statError) {
          if (isMissing(statError)) return undefined;
          throw statError;
        }
      }
      throw error;
    }
    return { path, source, hash: createHash("sha256").update(source).digest("hex") };
  } catch (error) {
    throw new Error(`${path}: ${error instanceof Error ? error.message : String(error)}`);
  }
}

export type ProjectConfigHashes = {
  globalHash: string | null;
  projectHash: string;
};

export type TrustedProjectRecord = {
  globalHash: string | null;
  projectHash: string;
};

export type ProjectPolicyLooseningInspection =
  | { status: "no_project_config" }
  | { status: "trusted"; hashes: ProjectConfigHashes; projectConfigPath: string }
  | { status: "not_loosening"; hashes: ProjectConfigHashes; projectConfigPath: string; hashUpdated: boolean }
  | {
      status: "prompt_required";
      hashes: ProjectConfigHashes;
      projectConfigPath: string;
      reasons: readonly string[];
      changeKind: "initial" | "global_changed" | "project_changed" | "both_changed";
    };

export function normalizeProjectPath(projectPath: string): string {
  const resolved = resolvePath(projectPath);
  try {
    return realpathSync(resolved);
  } catch {
    return resolved;
  }
}

export function trustedProjectsStatePath(): string {
  return join(userAgentDir(), "state", "permission-groups", "trusted-projects.json");
}

function isValidHashString(value: unknown): value is string {
  return typeof value === "string" && value.length > 0;
}

export function readTrustedProjectsState(): Record<string, TrustedProjectRecord> {
  const path = trustedProjectsStatePath();
  let raw: string;
  try {
    raw = readFileSync(path, "utf8");
  } catch {
    return {};
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return {};
  }
  if (!isRecord(parsed)) return {};
  const result: Record<string, TrustedProjectRecord> = {};
  for (const [key, value] of Object.entries(parsed)) {
    if (!key || !isAbsolute(key) || !isRecord(value)) continue;
    const { globalHash, projectHash } = value;
    if ((globalHash === null || isValidHashString(globalHash)) && isValidHashString(projectHash)) {
      result[key] = { globalHash, projectHash };
    }
  }
  return result;
}

const TRUSTED_PROJECTS_LOCK_TIMEOUT_MS = 10_000;
const TRUSTED_PROJECTS_STALE_LOCK_MS = 30_000;
const TICKET_ENTRY_RE = /^ticket\.(\d+)\.([1-9]\d*)\.(.+)$/;
const lockSleepBuffer = new Int32Array(new SharedArrayBuffer(4));

function sleepSync(ms: number): void {
  Atomics.wait(lockSleepBuffer, 0, 0, Math.max(1, ms));
}

function isProcessAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    return (error as NodeJS.ErrnoException)?.code !== "ESRCH";
  }
}

type LockStaleness = "missing" | "live" | "stale";
type ParsedTicket = { num: bigint; pid: number; nonce: string };

function parseTicketEntry(name: string): ParsedTicket | undefined {
  const match = TICKET_ENTRY_RE.exec(name);
  if (!match) return undefined;
  const num = BigInt(match[1]!);
  const pid = Number(match[2]!);
  if (!Number.isSafeInteger(pid) || pid <= 0) return undefined;
  const nonce = match[3]!;
  if (!nonce) return undefined;
  return { num, pid, nonce };
}

function compareTickets(a: ParsedTicket, b: ParsedTicket): number {
  if (a.num !== b.num) return a.num < b.num ? -1 : 1;
  if (a.pid !== b.pid) return a.pid < b.pid ? -1 : 1;
  if (a.nonce !== b.nonce) return a.nonce < b.nonce ? -1 : 1;
  return 0;
}

function evaluateLockStaleness(lockPath: string): LockStaleness {
  let stat;
  try {
    stat = lstatSync(lockPath, { bigint: true, throwIfNoEntry: false });
  } catch {
    return "live";
  }
  if (!stat) return "missing";
  let raw: string;
  try {
    raw = readFileSync(lockPath, "utf8");
  } catch (error) {
    return (error as NodeJS.ErrnoException)?.code === "ENOENT" ? "missing" : "live";
  }
  try {
    const parsed = JSON.parse(raw) as unknown;
    if (isRecord(parsed) && typeof parsed.pid === "number" && Number.isInteger(parsed.pid) && parsed.pid > 0) {
      // Never evict a live owner solely by age.
      if (parsed.pid === process.pid || isProcessAlive(parsed.pid)) {
        return "live";
      }
      return "stale";
    }
  } catch {
    // Malformed or unparseable lock file: only consider stale after age threshold.
  }
  if (Date.now() - Number(stat.mtimeMs) > TRUSTED_PROJECTS_STALE_LOCK_MS) {
    return "stale";
  }
  return "live";
}

function writeLockEntry(lockDir: string, tempName: string, targetName: string, nonce: string): void {
  const tempPath = join(lockDir, tempName);
  const targetPath = join(lockDir, targetName);
  const payload = `${JSON.stringify({ pid: process.pid, nonce, createdAt: Date.now() })}\n`;
  try {
    writeFileSync(tempPath, payload, { encoding: "utf8", mode: 0o600 });
    fs.renameSync(tempPath, targetPath);
  } catch (error) {
    try { unlinkSync(tempPath); } catch { /* Best-effort cleanup of temp lock staging file. */ }
    throw error;
  }
}

function tryUnlinkStaleEntry(entryPath: string): boolean {
  try {
    unlinkSync(entryPath);
    return true;
  } catch (error) {
    return (error as NodeJS.ErrnoException)?.code === "ENOENT";
  }
}

function withTrustedProjectsLock<T>(fn: () => T): T {
  const filePath = trustedProjectsStatePath();
  const lockDir = `${filePath}.lock.d`;
  mkdirSync(lockDir, { recursive: true, mode: 0o700 });
  const nonce = randomUUID();
  const choosingName = `choosing.${process.pid}.${nonce}`;
  const choosingPath = join(lockDir, choosingName);
  const deadline = Date.now() + TRUSTED_PROJECTS_LOCK_TIMEOUT_MS;

  writeLockEntry(lockDir, `.tmp.${process.pid}.${nonce}`, choosingName, nonce);
  let myTicketPath: string | undefined;
  let choosingPublished = true;
  try {
    let maxTicket = 0n;
    for (const entry of readdirSync(lockDir)) {
      const parsed = parseTicketEntry(entry);
      if (parsed && parsed.num > maxTicket) {
        maxTicket = parsed.num;
      }
    }
    const myNum = maxTicket + 1n;
    const myTicket: ParsedTicket = { num: myNum, pid: process.pid, nonce };
    const myTicketName = `ticket.${myNum.toString().padStart(20, "0")}.${process.pid}.${nonce}`;
    myTicketPath = join(lockDir, myTicketName);
    writeLockEntry(lockDir, `.tmp.${process.pid}.${nonce}.ticket`, myTicketName, nonce);
    try {
      unlinkSync(choosingPath);
    } catch (error) {
      if ((error as NodeJS.ErrnoException)?.code !== "ENOENT") throw error;
    }
    choosingPublished = false;

    let attempt = 0;
    while (true) {
      let blocked = false;
      let recheckImmediately = false;
      const choosingEntries = readdirSync(lockDir);
      let sawChoosing = false;
      for (const entry of choosingEntries) {
        if (!entry.startsWith("choosing.")) continue;
        sawChoosing = true;
        const entryPath = join(lockDir, entry);
        const staleness = evaluateLockStaleness(entryPath);
        if (staleness === "stale") {
          if (tryUnlinkStaleEntry(entryPath)) {
            recheckImmediately = true;
          } else {
            blocked = true;
            break;
          }
        } else if (staleness === "missing") {
          recheckImmediately = true;
        } else {
          blocked = true;
          break;
        }
      }
      if (sawChoosing) {
        if (Date.now() >= deadline) {
          throw new Error(`Timed out waiting for lock on ${filePath}`);
        }
        if (blocked) {
          attempt++;
          const backoff = Math.min(50, 4 * attempt) + Math.floor(Math.random() * 8);
          sleepSync(backoff);
        }
        continue;
      }

      // Phase 2: take a fresh snapshot strictly after Phase 1 observed zero choosing.* entries.
      const ticketEntries = readdirSync(lockDir);
      for (const entry of ticketEntries) {
        if (entry === myTicketName) continue;
        if (entry.startsWith(".tmp.")) {
          const tmpPath = join(lockDir, entry);
          if (evaluateLockStaleness(tmpPath) === "stale") {
            tryUnlinkStaleEntry(tmpPath);
          }
          continue;
        }
        if (!entry.startsWith("ticket.")) continue;
        const entryPath = join(lockDir, entry);
        const other = parseTicketEntry(entry);
        if (!other) {
          if (evaluateLockStaleness(entryPath) === "stale") {
            tryUnlinkStaleEntry(entryPath);
          }
          continue;
        }
        if (compareTickets(other, myTicket) < 0) {
          const staleness = evaluateLockStaleness(entryPath);
          if (staleness === "stale") {
            if (tryUnlinkStaleEntry(entryPath)) {
              recheckImmediately = true;
            } else {
              blocked = true;
              break;
            }
          } else if (staleness === "missing") {
            recheckImmediately = true;
          } else {
            blocked = true;
            break;
          }
        }
      }

      if (!blocked && !recheckImmediately) {
        break;
      }
      if (Date.now() >= deadline) {
        throw new Error(`Timed out waiting for lock on ${filePath}`);
      }
      if (blocked) {
        attempt++;
        const backoff = Math.min(50, 4 * attempt) + Math.floor(Math.random() * 8);
        sleepSync(backoff);
      }
    }

    return fn();
  } finally {
    if (myTicketPath) {
      try { unlinkSync(myTicketPath); } catch { /* Best-effort cleanup of our ticket file. */ }
    }
    if (choosingPublished) {
      try { unlinkSync(choosingPath); } catch { /* Best-effort cleanup of our choosing file. */ }
    }
  }
}

function writeTrustedProjectsState(entriesMap: Record<string, TrustedProjectRecord>): void {
  const filePath = trustedProjectsStatePath();
  const dir = dirname(filePath);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const tempPath = join(dir, `.trusted-projects.${process.pid}.${randomUUID()}.tmp`);
  try {
    writeFileSync(tempPath, `${JSON.stringify(entriesMap, null, 2)}\n`, { encoding: "utf8", mode: 0o600 });
    renameSync(tempPath, filePath);
  } catch (error) {
    try { unlinkSync(tempPath); } catch { /* Best-effort cleanup of temp file. */ }
    throw error;
  }
}

export function getTrustedProjectHashes(cwd: string): TrustedProjectRecord | undefined {
  const state = readTrustedProjectsState();
  const target = normalizeProjectPath(cwd);
  return Object.prototype.hasOwnProperty.call(state, target) ? state[target] : undefined;
}

export function saveTrustedProjectHashes(cwd: string, hashes: ProjectConfigHashes): void {
  withTrustedProjectsLock(() => {
    const state = readTrustedProjectsState();
    const target = normalizeProjectPath(cwd);
    state[target] = { globalHash: hashes.globalHash, projectHash: hashes.projectHash };
    writeTrustedProjectsState(state);
  });
}

export function saveVerifiedTrustedProjectHashes(
  cwd: string,
  expectedCanonicalCwd: string,
  expectedHashes: ProjectConfigHashes,
): boolean {
  return withTrustedProjectsLock(() => {
    if (!isAbsolute(expectedCanonicalCwd) || normalizeProjectPath(cwd) !== expectedCanonicalCwd) return false;
    const latest = getProjectConfigHashes(expectedCanonicalCwd);
    if (
      latest === undefined ||
      latest.hashes.globalHash !== expectedHashes.globalHash ||
      latest.hashes.projectHash !== expectedHashes.projectHash
    ) {
      return false;
    }
    const state = readTrustedProjectsState();
    state[expectedCanonicalCwd] = {
      globalHash: expectedHashes.globalHash,
      projectHash: expectedHashes.projectHash,
    };
    writeTrustedProjectsState(state);
    return true;
  });
}

export function removeTrustedProjectHashes(cwd: string): void {
  withTrustedProjectsLock(() => {
    const state = readTrustedProjectsState();
    const target = normalizeProjectPath(cwd);
    if (Object.prototype.hasOwnProperty.call(state, target)) {
      delete state[target];
      writeTrustedProjectsState(state);
    }
  });
}

export function getProjectConfigHashes(cwd: string): { hashes: ProjectConfigHashes; projectConfigPath: string; globalConfigPath?: string } | undefined {
  const projectFile = readConfigFileSource(projectConfigPath(cwd));
  if (!projectFile) return undefined;
  const globalFile = readConfigFileSource(userConfigPath());
  return {
    hashes: { globalHash: globalFile?.hash ?? null, projectHash: projectFile.hash },
    projectConfigPath: projectFile.path,
    ...(globalFile ? { globalConfigPath: globalFile.path } : {}),
  };
}

function hashesMatch(stored: TrustedProjectRecord | undefined, current: ProjectConfigHashes): boolean {
  return stored !== undefined && stored.globalHash === current.globalHash && stored.projectHash === current.projectHash;
}

function compileBaseLayers() {
  const registryTypes = listTypes();
  const registryGroups = listGroups();
  const registryReviewers = listReviewers();

  const baseGroupNames = new Set<string>(builtinConfig.groupNames);
  const baseGroups = new Map<string, Group>(builtinConfig.groups);
  const thirdPartyDigestEntries: [string, unknown][] = [];
  const thirdPartyGroupEntries: [string, unknown][] = [];
  for (const [groupName, definition] of registryGroups) {
    const location = `groups.${groupName}`;
    if (baseGroupNames.has(groupName)) invalid(location, `cannot redefine group ${JSON.stringify(groupName)}`);
    baseGroupNames.add(groupName);
    thirdPartyGroupEntries.push([groupName, definition]);
    thirdPartyDigestEntries.push([groupName, definition]);
  }
  const { chains: baseReviewerChains } = parseGroupReviewerChains(
    thirdPartyGroupEntries,
    builtinOrigin,
    builtinReviewerChains,
    builtinConfig.defaultGroup!,
    registryTypes,
    registryReviewers,
  );
  const baseBareChainNames = bareChainNamesOf(baseReviewerChains);
  for (const [groupName, definition] of thirdPartyGroupEntries) {
    const location = `groups.${groupName}`;
    const compiled = parseGroupBlock(groupName, definition, location, false, registryTypes, baseReviewerChains, baseBareChainNames, { layer: "extension" });
    for (const [targetId, group] of compiled) baseGroups.set(targetId, group);
  }
  validateGroupsGraph(baseGroups, registryTypes, baseReviewerChains, new Set(builtinConfig.groups.keys()));

  for (const [typeName, typeDef] of registryTypes) {
    if (typeDef.defaultTarget !== undefined) {
      const targetGroup = baseGroups.get(typeDef.defaultTarget);
      if (!targetGroup) invalid(`policy type ${JSON.stringify(typeName)}.defaultTarget`, `unknown policy target ${JSON.stringify(typeDef.defaultTarget)}`);
      if (targetGroup.type !== typeName) {
        invalid(`policy type ${JSON.stringify(typeName)}.defaultTarget`,
          `policy target ${JSON.stringify(typeDef.defaultTarget)} has type ${JSON.stringify(targetGroup.type)}, expected ${JSON.stringify(typeName)}`);
      }
    }
  }

  return {
    registryTypes,
    registryReviewers,
    baseGroupNames,
    baseGroups,
    baseReviewerChains,
    thirdPartyDigestEntries,
  };
}

function parseConfigFromFile(
  file: ConfigFileSource,
  global: boolean,
  inherited: { defaultGroup?: string; groupNames: ReadonlySet<string>; groups: ReadonlyMap<string, Group>; reviewerChains: ReadonlyMap<string, CompiledReviewerChain> },
  registryTypes: ReadonlyMap<string, PolicyTypeDefinition<any, any>>,
  registryReviewers: ReadonlyMap<string, ReviewerDefinition<any>>,
  allowProjectLoosening: boolean,
): Config {
  try {
    return {
      ...parseConfigSource(file.source, global, inherited, registryTypes, registryReviewers, allowProjectLoosening, file.path),
      sourceDigest: file.hash,
    };
  } catch (error) {
    if (error instanceof ProjectPolicyLooseningError) {
      throw new ProjectPolicyLooseningError(`${file.path}: ${error.message}`);
    }
    throw new Error(`${file.path}: ${error instanceof Error ? error.message : String(error)}`);
  }
}

function targetStrictnessPriority(
  targetName: string,
  reviewerChains: ReadonlyMap<string, CompiledReviewerChain>,
  bareChainNames: ReadonlySet<string>,
): number {
  if (targetName === "deny") return 0;
  if (targetName === "ask") return 1;
  if (isReviewerChainRef(targetName, reviewerChains, bareChainNames)) return 2;
  if (targetName === "denyWrite") return 4;
  if (targetName === "allowRead") return 5;
  if (targetName === "allow") return 6;
  return 3; // route (e.g. sandbox, <group>.<type>)
}

function isTargetLooserThan(
  projTarget: string,
  globalTarget: string,
  reviewerChains: ReadonlyMap<string, CompiledReviewerChain>,
  bareChainNames: ReadonlySet<string>,
  registryReviewers: ReadonlyMap<string, ReviewerDefinition<any>>,
  resolveProjChain: (target: string) => string | undefined,
  resolveGlobalChain: (target: string) => string | undefined,
  sandboxTargetNames?: ReadonlySet<string>,
): boolean {
  if (projTarget === globalTarget && !(!projTarget.includes(".") && bareChainNames.has(projTarget))) return false;
  const pPrio = targetStrictnessPriority(projTarget, reviewerChains, bareChainNames);
  const gPrio = targetStrictnessPriority(globalTarget, reviewerChains, bareChainNames);
  if (pPrio > gPrio) return true;
  if (pPrio < gPrio) return false;
  if (pPrio === 2) {
    const pChain = resolveProjChain(projTarget);
    const gChain = resolveGlobalChain(globalTarget);
    if (!pChain || !gChain) return true;
    return isReviewerChainLoosening(pChain, gChain, reviewerChains, registryReviewers);
  }
  if (pPrio === 3) {
    // Sandbox routes are compared rule-by-rule in detectProjectPolicyLoosening and intersected at runtime.
    const isSandboxRoute = (t: string) => t === "sandbox" || (sandboxTargetNames?.has(t) ?? false);
    if (isSandboxRoute(projTarget) && isSandboxRoute(globalTarget)) return false;
    // Different non-sandbox routes (e.g. custom policy types or custom vs sandbox) fail closed as loosening.
    return true;
  }
  return false;
}

function literalGlobPrefix(pat: string): string {
  let prefix = "";
  for (let i = 0; i < pat.length; i++) {
    const ch = pat[i]!;
    if (ch === "\\") {
      if (i + 1 >= pat.length) break;
      prefix += pat[i + 1]!;
      i++;
      continue;
    }
    if (/[*?[\]{}!+@()]/.test(ch)) break;
    prefix += ch;
  }
  return prefix;
}

function literalGlobSuffix(pat: string): string {
  let lastMeta = -1;
  for (let i = 0; i < pat.length; i++) {
    const ch = pat[i]!;
    if (ch === "\\") {
      if (i + 1 >= pat.length) {
        lastMeta = i;
        break;
      }
      i++;
      continue;
    }
    if (/[*?[\]{}!+@()]/.test(ch)) {
      lastMeta = i;
    }
  }
  let suffix = "";
  for (let i = lastMeta + 1; i < pat.length; i++) {
    const ch = pat[i]!;
    if (ch === "\\" && i + 1 < pat.length) {
      suffix += pat[i + 1]!;
      i++;
      continue;
    }
    suffix += ch;
  }
  return suffix;
}

function globsDisjoint(a: string, b: string, caseInsensitive = false): boolean {
  if (a.startsWith("!") || b.startsWith("!")) return false;
  const pA = caseInsensitive ? literalGlobPrefix(a).toLowerCase() : literalGlobPrefix(a);
  const pB = caseInsensitive ? literalGlobPrefix(b).toLowerCase() : literalGlobPrefix(b);
  if (pA.length > 0 && pB.length > 0 && !pA.startsWith(pB) && !pB.startsWith(pA)) {
    return true;
  }
  const sA = caseInsensitive ? literalGlobSuffix(a).toLowerCase() : literalGlobSuffix(a);
  const sB = caseInsensitive ? literalGlobSuffix(b).toLowerCase() : literalGlobSuffix(b);
  if (sA.length > 0 && sB.length > 0 && !sA.endsWith(sB) && !sB.endsWith(sA)) {
    return true;
  }
  return false;
}

function sandboxGlobSubsumes(broaderAbs: string, narrowerAbs: string): boolean {
  if (broaderAbs === narrowerAbs) return true;
  const broaderBase = sandboxGlobBase(broaderAbs);
  const narrowerBase = sandboxGlobBase(narrowerAbs);
  const broaderPrefix = broaderBase === "/" ? "/" : `${broaderBase}/`;
  if (broaderAbs === `${broaderPrefix}**`) {
    return isWithin(narrowerBase, broaderBase) && narrowerAbs.startsWith(broaderPrefix);
  }
  if (broaderBase !== narrowerBase) return false;
  if (!broaderAbs.startsWith(broaderPrefix) || !narrowerAbs.startsWith(broaderPrefix)) return false;
  const broaderSeg = broaderAbs.slice(broaderPrefix.length);
  const narrowerSeg = narrowerAbs.slice(broaderPrefix.length);
  if (
    broaderSeg.includes("/") || broaderSeg.includes("**") ||
    narrowerSeg.includes("/") || narrowerSeg.includes("**") ||
    narrowerSeg.includes("[")
  ) {
    return false;
  }
  if (/[?[\]{}]/.test(broaderSeg)) return false;
  const starIdx = broaderSeg.indexOf("*");
  if (starIdx === -1 || broaderSeg.indexOf("*", starIdx + 1) !== -1) return false;
  const prefix = broaderSeg.slice(0, starIdx);
  const suffix = broaderSeg.slice(starIdx + 1);
  return narrowerSeg.length >= prefix.length + suffix.length &&
    narrowerSeg.startsWith(prefix) &&
    narrowerSeg.endsWith(suffix);
}

type ResolvedFsRulePattern = { pattern: string; literalOnly: boolean };

function resolveFilesystemRulePatternForComparison(pattern: string): ResolvedFsRulePattern | undefined {
  if (filesystemEnvPrefixPattern.test(pattern)) {
    const resolved = resolveOptionalBuiltinFilesystemPattern(pattern);
    return resolved === undefined ? undefined : { pattern: resolved, literalOnly: true };
  }
  return { pattern, literalOnly: false };
}

function filesystemPatternsMayOverlap(
  cwd: string,
  pRaw: string | ResolvedFsRulePattern,
  gRaw: string | ResolvedFsRulePattern,
): boolean {
  const pInfo = typeof pRaw === "string" ? resolveFilesystemRulePatternForComparison(pRaw) : pRaw;
  const gInfo = typeof gRaw === "string" ? resolveFilesystemRulePatternForComparison(gRaw) : gRaw;
  if (pInfo === undefined || gInfo === undefined) return false;
  const pPattern = pInfo.pattern;
  const gPattern = gInfo.pattern;
  if (pPattern === "" || pPattern === "/" || pPattern === "/**" ||
      gPattern === "" || gPattern === "/" || gPattern === "/**") {
    return true;
  }
  const pGlob = !pInfo.literalOnly && isSandboxGlob(pPattern);
  const gGlob = !gInfo.literalOnly && isSandboxGlob(gPattern);
  const pPaths = pGlob ? [resolvePath(cwd, expandHome(pPattern))] : filesystemPaths(cwd, pPattern);
  const gPaths = gGlob ? [resolvePath(cwd, expandHome(gPattern))] : filesystemPaths(cwd, gPattern);

  for (const pPath of pPaths) {
    const pBase = pGlob ? sandboxGlobBase(pPath) : pPath;
    for (const gPath of gPaths) {
      const gBase = gGlob ? sandboxGlobBase(gPath) : gPath;
      if (!pGlob && !gGlob) {
        if (isWithin(pPath, gPath) || isWithin(gPath, pPath) ||
            Boolean(nativePathMatcher(pPath)(gPath) || nativePathMatcher(gPath)(pPath))) {
          return true;
        }
      } else if (pGlob && gGlob) {
        // Two globs: fail closed whenever static bases are equal, ancestor/descendant, or aliased,
        // unless normalized path segments prove disjointness.
        const lexicalOverlap = isWithin(pBase, gBase) || isWithin(gBase, pBase);
        const aliasedOverlap = !lexicalOverlap &&
          Boolean(nativePathMatcher(pBase)(gBase) || nativePathMatcher(gBase)(pBase));
        if (aliasedOverlap) return true;
        if (lexicalOverlap) {
          const pSegs = pPath.split("/");
          const gSegs = gPath.split("/");
          const pStarStar = pSegs.findIndex((seg) => seg.includes("**"));
          const gStarStar = gSegs.findIndex((seg) => seg.includes("**"));
          const limit = Math.min(
            pStarStar === -1 ? pSegs.length : pStarStar,
            gStarStar === -1 ? gSegs.length : gStarStar,
          );
          let disjoint = false;
          for (let i = 0; i < limit; i++) {
            if (globsDisjoint(pSegs[i]!, gSegs[i]!, true)) {
              disjoint = true;
              break;
            }
          }
          if (!disjoint) return true;
        }
      } else if (pGlob && !gGlob) {
        if (isWithin(pBase, gPath) || Boolean(nativePathMatcher(pBase)(gPath))) return true;
        if (isWithin(gPath, pBase)) {
          if (globMayMatchPathOrDescendant(pPath, pBase, gPath)) return true;
        } else if (nativePathMatcher(gPath)(pBase)) {
          return true;
        }
      } else {
        if (isWithin(gBase, pPath) || Boolean(nativePathMatcher(gBase)(pPath))) return true;
        if (isWithin(pPath, gBase)) {
          if (globMayMatchPathOrDescendant(gPath, gBase, pPath)) return true;
        } else if (nativePathMatcher(pPath)(gBase)) {
          return true;
        }
      }
    }
  }
  return false;
}

function socksWitnessEndpoints(projectPatterns: Iterable<string>, globalPatterns: Iterable<string>): string[] {
  const endpoints = new Set<string>();
  const exactHosts = new Set<string>([socksLoopback]);
  const exactPorts = new Set<number>();
  const hostPortGlobs: Array<{ hostMatcher: RegExp; portPattern: string; portMatcher: RegExp }> = [];
  const seenGlobKeys = new Set<string>();
  let hasWildcardHost = false;

  const classify = (pattern: string) => {
    if (pattern === "" || pattern === socksEndpointVariablePattern) return;
    const colon = pattern.lastIndexOf(":");
    if (colon === -1) return;
    const hostPart = pattern.slice(0, colon);
    const portPart = pattern.slice(colon + 1);
    const hostIsGlob = /[*?[\]]/.test(hostPart);
    if (hostIsGlob) {
      hasWildcardHost = true;
    } else if (hostPart) {
      exactHosts.add(hostPart);
    }
    if (/^\d+$/.test(portPart)) {
      const port = Number(portPart);
      if (port > 0 && port <= 65535) exactPorts.add(port);
      return;
    }
    if (portPart === "*") return;
    const key = `${hostPart}\0${portPart}`;
    if (seenGlobKeys.has(key)) return;
    seenGlobKeys.add(key);
    try {
      hostPortGlobs.push({
        hostMatcher: sandboxGlobMatcher(hostPart, { platform: "linux" }),
        portPattern: portPart,
        portMatcher: sandboxGlobMatcher(portPart, { platform: "linux" }),
      });
    } catch {
      // Ignore malformed pattern
    }
  };

  for (const p of projectPatterns) classify(p);
  for (const g of globalPatterns) classify(g);

  const hostsToCheck = [...exactHosts];
  if (hasWildcardHost) {
    for (let n = 1; n <= 254; n++) {
      const freshHost = `198.51.100.${n}`;
      if (!exactHosts.has(freshHost)) {
        hostsToCheck.push(freshHost);
        break;
      }
    }
  }

  for (const host of hostsToCheck) {
    for (const port of exactPorts) {
      endpoints.add(`${host}:${port}`);
    }

    const applicablePortMatchers: RegExp[] = [];
    const seenPortPatterns = new Set<string>();
    for (const entry of hostPortGlobs) {
      if (seenPortPatterns.has(entry.portPattern)) continue;
      if (entry.hostMatcher.test(host)) {
        seenPortPatterns.add(entry.portPattern);
        applicablePortMatchers.push(entry.portMatcher);
      }
    }

    if (applicablePortMatchers.length === 0) {
      for (let port = 65535; port >= 1; port--) {
        if (!exactPorts.has(port)) {
          endpoints.add(`${host}:${port}`);
          break;
        }
      }
      continue;
    }

    const count = applicablePortMatchers.length;
    if (count <= 30) {
      const seenMasks = new Set<number>();
      for (let port = 1; port <= 65535; port++) {
        if (exactPorts.has(port)) continue;
        const portStr = String(port);
        let mask = 0;
        for (let i = 0; i < count; i++) {
          if (applicablePortMatchers[i]!.test(portStr)) mask |= (1 << i);
        }
        if (!seenMasks.has(mask)) {
          seenMasks.add(mask);
          endpoints.add(`${host}:${port}`);
        }
      }
    } else {
      const seenSigs = new Set<string>();
      for (let port = 1; port <= 65535; port++) {
        if (exactPorts.has(port)) continue;
        const portStr = String(port);
        let sig = "";
        for (let i = 0; i < count; i++) {
          sig += applicablePortMatchers[i]!.test(portStr) ? "1" : "0";
        }
        if (!seenSigs.has(sig)) {
          seenSigs.add(sig);
          endpoints.add(`${host}:${port}`);
        }
      }
    }
  }

  return [...endpoints];
}

function detectProjectPolicyLoosening(
  cwd: string,
  globalDefaultGroup: string,
  globalInherited: { defaultGroup?: string; groups: ReadonlyMap<string, Group>; reviewerChains: ReadonlyMap<string, CompiledReviewerChain> },
  globalOrigins: ReadonlyMap<Group, Origin>,
  project: Config,
  globalPolicy: InternalPolicy,
  projectPolicy: InternalPolicy,
  registryTypes: ReadonlyMap<string, PolicyTypeDefinition<any, any>>,
  registryReviewers: ReadonlyMap<string, ReviewerDefinition<any>>,
): { loosens: boolean; reasons: string[] } {
  const reasons: string[] = [];
  const groups = project.groups;
  const reviewerChains = project.reviewerChains;
  const bareChainNames = bareChainNamesOf(reviewerChains);
  const projectGroupNames = project.definedGroupNames;
  const projectDefaultGroup = project.defaultGroup ?? globalDefaultGroup;

  const resolveGlobalChain = (dest: string): string | undefined => {
    if (dest.includes(".")) return globalInherited.reviewerChains.has(dest) ? dest : undefined;
    const g = `${globalDefaultGroup}.${dest}`;
    if (globalInherited.reviewerChains.has(g)) return g;
    const b = `${defaultConfig.defaultGroup}.${dest}`;
    return globalInherited.reviewerChains.has(b) ? b : undefined;
  };
  const resolveProjChain = (dest: string, refGroup = projectDefaultGroup): string | undefined => {
    if (dest.includes(".")) return reviewerChains.has(dest) ? dest : undefined;
    const d = `${refGroup}.${dest}`;
    if (reviewerChains.has(d)) return d;
    return resolveGlobalChain(dest);
  };
  const formatGlobalTarget = (dest: string): string =>
    isReviewerChainRef(dest, reviewerChains, bareChainNames)
      ? (resolveGlobalChain(dest) ?? dest)
      : dest;
  const formatProjTarget = (dest: string, refGroup = projectDefaultGroup): string =>
    isReviewerChainRef(dest, reviewerChains, bareChainNames)
      ? (resolveProjChain(dest, refGroup) ?? dest)
      : dest;
  const formatGlobalPair = (pair: { read: string; write: string }): string => {
    const read = formatGlobalTarget(pair.read);
    const write = formatGlobalTarget(pair.write);
    return read === write ? read : `${read}/${write}`;
  };
  const formatProjPair = (pair: { read: string; write: string }, refGroup = projectDefaultGroup): string => {
    const read = formatProjTarget(pair.read, refGroup);
    const write = formatProjTarget(pair.write, refGroup);
    return read === write ? read : `${read}/${write}`;
  };

  // 1. Custom policy types in project groups and defaultGroup
  const projectCompiledTargets = new Set<string>();
  const projectDefinedCustomTypes = new Set<string>();
  for (const [targetId, entry] of groups) {
    if (!projectGroupNames.has(groupNameOf(targetId))) continue;
    projectCompiledTargets.add(targetId);
    if (BUILTIN_POLICY_TYPES.has(entry.type)) continue;
    projectDefinedCustomTypes.add(entry.type);
    const typeDef = registryTypes.get(entry.type);
    if (!typeDef) continue;
    if (typeof typeDef.compareConfigStrictness !== "function") {
      reasons.push(`custom policy type '${entry.type}' cannot be verified without compareConfigStrictness`);
      continue;
    }
    let globalTarget: string | undefined;
    let globalCompiled: unknown;
    const preferredGlobalTarget = `${globalDefaultGroup}.${entry.type}`;
    if (globalInherited.groups.get(preferredGlobalTarget)?.type === entry.type) {
      globalTarget = preferredGlobalTarget;
      globalCompiled = (globalInherited.groups.get(preferredGlobalTarget) as CustomGroup).compiled;
    } else if (typeDef.defaultTarget && globalInherited.groups.get(typeDef.defaultTarget)?.type === entry.type) {
      globalTarget = typeDef.defaultTarget;
      globalCompiled = (globalInherited.groups.get(typeDef.defaultTarget) as CustomGroup).compiled;
    }
    const location = `groups.${targetId}`;
    let comparison: unknown;
    try {
      comparison = typeDef.compareConfigStrictness((entry as CustomGroup).compiled, globalCompiled, {
        location,
        type: entry.type,
        target: targetId,
        ...(globalTarget ? { baselineTarget: globalTarget } : {}),
      });
    } catch (error) {
      invalid(location, error instanceof Error ? error.message : String(error));
    }
    if (!isValidStrictnessComparison(comparison)) {
      invalid(location, `policy type ${JSON.stringify(entry.type)}.compareConfigStrictness must return "stricter", "equal", "looser", or "incomparable"`);
    }
    if (isComparisonLoosening(comparison)) {
      reasons.push(`custom type "${entry.type}" in "${targetId}" loosens global policy`);
    }
  }
  const resolveGlobalType = (refGroup: string, typeName: string, typeDef: PolicyTypeDefinition<any, any>): string | undefined => {
    const candidate = `${refGroup}.${typeName}`;
    if (globalInherited.groups.get(candidate)?.type === typeName) return candidate;
    if (typeDef.defaultTarget && globalInherited.groups.get(typeDef.defaultTarget)?.type === typeName) {
      return typeDef.defaultTarget;
    }
    return undefined;
  };
  const resolveProjectType = (refGroup: string, typeName: string, typeDef: PolicyTypeDefinition<any, any>): string | undefined => {
    const candidate = `${refGroup}.${typeName}`;
    if (groups.get(candidate)?.type === typeName) return candidate;
    if (projectGroupNames.has(refGroup)) {
      const globalCandidate = `${globalDefaultGroup}.${typeName}`;
      if (globalInherited.groups.get(globalCandidate)?.type === typeName) return globalCandidate;
    }
    if (typeDef.defaultTarget && groups.get(typeDef.defaultTarget)?.type === typeName) {
      return typeDef.defaultTarget;
    }
    return undefined;
  };
  for (const [typeName, typeDef] of registryTypes) {
    if (BUILTIN_POLICY_TYPES.has(typeName)) continue;
    const globalTarget = resolveGlobalType(globalDefaultGroup, typeName, typeDef);
    const projectTarget = resolveProjectType(projectDefaultGroup, typeName, typeDef);
    if (typeof typeDef.compareConfigStrictness !== "function") {
      if (projectDefinedCustomTypes.has(typeName)) continue;
      if (
        projectTarget !== globalTarget ||
        (projectTarget !== undefined && projectDefaultGroup !== globalDefaultGroup)
      ) {
        reasons.push(`custom policy type '${typeName}' cannot be verified without compareConfigStrictness`);
      }
      continue;
    }
    if (project.defaultGroup === undefined) continue;
    if (projectTarget === globalTarget) continue;
    if (projectTarget && projectCompiledTargets.has(projectTarget)) continue;
    if (projectTarget === undefined) {
      reasons.push(`defaultGroup "${project.defaultGroup}" drops global policy for type "${typeName}"`);
      continue;
    }
    const projectCompiled = (groups.get(projectTarget) as CustomGroup).compiled;
    const globalCompiled = globalTarget ? (globalInherited.groups.get(globalTarget) as CustomGroup).compiled : undefined;
    const location = "config.defaultGroup";
    let comparison: unknown;
    try {
      comparison = typeDef.compareConfigStrictness(projectCompiled, globalCompiled, {
        location,
        type: typeName,
        target: projectTarget,
        ...(globalTarget ? { baselineTarget: globalTarget } : {}),
      });
    } catch (error) {
      invalid(location, error instanceof Error ? error.message : String(error));
    }
    if (!isValidStrictnessComparison(comparison)) {
      invalid(location, `policy type ${JSON.stringify(typeName)}.compareConfigStrictness must return "stricter", "equal", "looser", or "incomparable"`);
    }
    if (isComparisonLoosening(comparison)) {
      reasons.push(`defaultGroup "${project.defaultGroup}" loosens global policy for type "${typeName}"`);
    }
  }

  // 2. Reviewer chains defined by project or selected via a different inherited defaultGroup
  const checkedBareChains = new Set<string>();
  for (const chainId of project.definedReviewerChainNames) {
    const dot = chainId.indexOf(".");
    const bareName = dot === -1 ? chainId : chainId.slice(dot + 1);
    const globalChain = resolveGlobalChain(bareName);
    if (globalChain && isReviewerChainLoosening(chainId, globalChain, reviewerChains, registryReviewers)) {
      reasons.push(`reviewer chain "${chainId}" loosens global chain "${globalChain}"`);
    }
    checkedBareChains.add(bareName);
  }
  if (projectDefaultGroup !== globalDefaultGroup) {
    for (const chainId of reviewerChains.keys()) {
      const dot = chainId.indexOf(".");
      const bareName = dot === -1 ? chainId : chainId.slice(dot + 1);
      if (checkedBareChains.has(bareName)) continue;
      const projChain = resolveProjChain(bareName, projectDefaultGroup);
      const globalChain = resolveGlobalChain(bareName);
      if (projChain && globalChain && projChain !== globalChain &&
          isReviewerChainLoosening(projChain, globalChain, reviewerChains, registryReviewers)) {
        reasons.push(`defaultGroup "${projectDefaultGroup}" reviewer chain "${projChain}" loosens global chain "${globalChain}"`);
        checkedBareChains.add(bareName);
      }
    }
  }

  // 3. userShell
  const sandboxTargetNames = new Set<string>();
  for (const [name, grp] of groups) {
    if (grp.type === "sandbox") sandboxTargetNames.add(name);
  }
  const globalSandboxEntry = globalInherited.groups.has(`${globalDefaultGroup}.sandbox`) ? `${globalDefaultGroup}.sandbox` : undefined;
  const projectDefaultSandboxEntry = groups.has(`${projectDefaultGroup}.sandbox`)
    ? `${projectDefaultGroup}.sandbox`
    : (projectGroupNames.has(projectDefaultGroup) ? globalSandboxEntry : undefined);

  const resolveProjectSandboxTarget = (targetName: string, refGroup: string): string | undefined => {
    const resolved = targetName === "sandbox"
      ? (groups.has(`${refGroup}.sandbox`) ? `${refGroup}.sandbox` : (projectGroupNames.has(refGroup) ? globalSandboxEntry : undefined))
      : targetName;
    return resolved !== undefined && groups.get(resolved)?.type === "sandbox" ? resolved : undefined;
  };
  const resolveGlobalSandboxTarget = (targetName: string): string | undefined => {
    const resolved = targetName === "sandbox" ? globalSandboxEntry : targetName;
    return resolved !== undefined && globalInherited.groups.get(resolved)?.type === "sandbox" ? resolved : undefined;
  };

  const sandboxPairsToCompare: [projectSandboxTarget: string, globalBaselineSandboxTarget: string | undefined, projectRefGroup: string][] = [];
  const seenSandboxPairs = new Set<string>();
  const omittedGlobalSandboxes = new Set<string>();
  const enqueueSandboxComparison = (
    projectSandboxTarget: string,
    globalBaselineSandboxTarget: string | undefined,
    projectRefGroup: string,
  ) => {
    if (projectSandboxTarget === globalBaselineSandboxTarget && projectRefGroup === globalDefaultGroup) return;
    if (groups.get(projectSandboxTarget)?.type !== "sandbox") return;
    if (globalBaselineSandboxTarget !== undefined && globalInherited.groups.get(globalBaselineSandboxTarget)?.type !== "sandbox") return;
    const key = `${projectSandboxTarget}\0${globalBaselineSandboxTarget ?? ""}\0${projectRefGroup}`;
    if (seenSandboxPairs.has(key)) return;
    seenSandboxPairs.add(key);
    sandboxPairsToCompare.push([projectSandboxTarget, globalBaselineSandboxTarget, projectRefGroup]);
  };

  const gUserShell = globalPolicy.userShell();
  const globalUserShellSandbox = resolveGlobalSandboxTarget(gUserShell) ?? globalSandboxEntry;
  const pUserShell = projectPolicy.userShell();
  if (isTargetLooserThan(pUserShell, gUserShell, reviewerChains, bareChainNames, registryReviewers, resolveProjChain, resolveGlobalChain, sandboxTargetNames)) {
    reasons.push(`userShell loosens global policy ("${formatGlobalTarget(gUserShell)}" -> "${formatProjTarget(pUserShell)}")`);
  }
  if (pUserShell === "sandbox" || sandboxTargetNames.has(pUserShell)) {
    const pShellSb = resolveProjectSandboxTarget(pUserShell, projectDefaultGroup);
    if (pShellSb !== undefined) {
      enqueueSandboxComparison(pShellSb, globalUserShellSandbox, projectDefaultGroup);
    } else if (globalUserShellSandbox !== undefined) {
      omittedGlobalSandboxes.add(globalUserShellSandbox);
    }
  }
  for (const groupName of projectGroupNames) {
    const shellTargetId = `${groupName}.userShell`;
    if (groups.get(shellTargetId)?.type !== "userShell") continue;
    const evalRes = projectPolicy.evaluateTarget(shellTargetId, {}, { referencingGroup: groupName });
    const declaredShell = evalRes?.target ?? (groups.has(`${groupName}.sandbox`) ? `${groupName}.sandbox` : (globalSandboxEntry ?? "sandbox"));
    if (isTargetLooserThan(declaredShell, gUserShell, reviewerChains, bareChainNames, registryReviewers, (t) => resolveProjChain(t, groupName), resolveGlobalChain, sandboxTargetNames)) {
      reasons.push(`userShell "${shellTargetId}" loosens global policy ("${formatGlobalTarget(gUserShell)}" -> "${formatProjTarget(declaredShell, groupName)}")`);
    }
    if (declaredShell === "sandbox" || sandboxTargetNames.has(declaredShell)) {
      const pShellSb = resolveProjectSandboxTarget(declaredShell, groupName);
      if (pShellSb !== undefined) {
        enqueueSandboxComparison(pShellSb, globalUserShellSandbox, groupName);
      } else if (globalUserShellSandbox !== undefined) {
        omittedGlobalSandboxes.add(globalUserShellSandbox);
      }
    }
  }

  // Helpers for built-in tool and sandbox graph traversal
  const isSameTypeDelegation = (dest: string, expectedType: "tool" | "sandbox", map: ReadonlyMap<string, Group>) =>
    dest === expectedType || map.get(dest)?.type === expectedType;

  const globalBareChainNames = bareChainNamesOf(globalInherited.reviewerChains);
  const globalOriginOf = (g: Group): Origin => globalOrigins.get(g) ?? builtinOrigin;
  const projectOriginOf = (g: Group): Origin => globalOrigins.get(g) ?? projectOrigin;
  const isGlobalTerminalTarget = (target: string): boolean =>
    isAction(target) || isReviewerChainRef(target, globalInherited.reviewerChains, globalBareChainNames);
  const isProjectTerminalTarget = (target: string): boolean =>
    isAction(target) || isReviewerChainRef(target, reviewerChains, bareChainNames);
  const globalDecisionPriority = (target: string): number =>
    targetStrictnessPriority(target, globalInherited.reviewerChains, globalBareChainNames);
  const globalRuleShadows = (
    winner: { specificity: Specificity; target: string; origin: Origin },
    candidate: { specificity: Specificity; target: string; origin: Origin },
  ): boolean => {
    const specCmp = compareSpecificity(winner.specificity, candidate.specificity);
    if (specCmp < 0) return true;
    if (specCmp > 0) return false;
    const winnerTerminal = isGlobalTerminalTarget(winner.target);
    const candidateTerminal = isGlobalTerminalTarget(candidate.target);
    if (!winnerTerminal && !candidateTerminal) return false;
    const winnerPrio = globalDecisionPriority(winner.target);
    const candidatePrio = globalDecisionPriority(candidate.target);
    if (winnerPrio < candidatePrio) return true;
    if (winnerTerminal && candidateTerminal && winnerPrio === candidatePrio && winner.origin > candidate.origin) return true;
    return false;
  };
  const projectRuleShadows = (
    winner: { specificity: Specificity; target: string; origin: Origin },
    candidate: { specificity: Specificity; target: string; origin: Origin },
  ): boolean => {
    const specCmp = compareSpecificity(winner.specificity, candidate.specificity);
    if (specCmp < 0) return true;
    if (specCmp > 0) return false;
    const winnerTerminal = isProjectTerminalTarget(winner.target);
    const candidateTerminal = isProjectTerminalTarget(candidate.target);
    if (!winnerTerminal && !candidateTerminal) return false;
    if (winnerTerminal && candidateTerminal) {
      const winnerIsProject = winner.origin === projectOrigin;
      const candidateIsProject = candidate.origin === projectOrigin;
      if (winnerIsProject !== candidateIsProject) return winnerIsProject;
      const winnerPrio = targetStrictnessPriority(winner.target, reviewerChains, bareChainNames);
      const candidatePrio = targetStrictnessPriority(candidate.target, reviewerChains, bareChainNames);
      if (winnerPrio < candidatePrio) return true;
      if (winnerPrio === candidatePrio && winner.origin > candidate.origin) return true;
      return false;
    }
    const winnerPrio = targetStrictnessPriority(winner.target, reviewerChains, bareChainNames);
    const candidatePrio = targetStrictnessPriority(candidate.target, reviewerChains, bareChainNames);
    return winnerPrio < candidatePrio;
  };
  const resolveTypeRef = (
    dest: string,
    refGroup: string,
    groupMap: ReadonlyMap<string, Group>,
    allowGlobalFallback: boolean,
  ): string | undefined => {
    if (isPolicyType(dest, registryTypes)) {
      const direct = `${refGroup}.${dest}`;
      if (groupMap.has(direct)) return direct;
      if (allowGlobalFallback) {
        const fallback = `${globalDefaultGroup}.${dest}`;
        if (groupMap.has(fallback)) return fallback;
      }
      return undefined;
    }
    return dest;
  };
  const isCustomGroup = (g: Group) => g.type !== "tool" && g.type !== "sandbox" && g.type !== "userShell";

  const collectReachableGlobalTargets = (
    start: string | undefined,
    expectedType: "tool" | "sandbox",
    refGroup: string,
  ): Set<string> => {
    const targets = new Set<string>();
    const visited = new Set<string>();
    if (!start) return targets;
    const queue = [start];
    while (queue.length) {
      const curr = queue.pop()!;
      if (visited.has(curr)) continue;
      const g = globalInherited.groups.get(curr);
      if (!g || (g.type !== expectedType && !isCustomGroup(g))) continue;
      visited.add(curr);
      if (g.type === expectedType) targets.add(curr);
      for (const ref of groupReferences(g, globalInherited.reviewerChains, globalBareChainNames)) {
        const resolved = resolveTypeRef(ref, refGroup, globalInherited.groups, false);
        if (!resolved) continue;
        const next = globalInherited.groups.get(resolved);
        if (next && (next.type === expectedType || isCustomGroup(next))) {
          queue.push(resolved);
        }
      }
    }
    return targets;
  };

  type GuardedCustomRoute = {
    pattern: string | undefined;
    edgePattern: string;
    customTarget: string;
    reachedSandbox: string;
  };

  type GuardedCustomTargetRoute = {
    pattern: string | undefined;
    edgePattern: string;
    customTarget: string;
  };

  const isUniversalCustomRoutePattern = (
    kind: "network" | "unauthenticatedSocksProxy",
    pattern: string,
  ): boolean => {
    if (pattern === "" || pattern === "*") return true;
    return kind === "unauthenticatedSocksProxy" && pattern === "*:*";
  };

  const customRoutePatternCovers = (
    kind: "network" | "unauthenticatedSocksProxy",
    broader: string | undefined,
    narrower: string | undefined,
  ): boolean => {
    if (broader === undefined) return false;
    if (isUniversalCustomRoutePattern(kind, broader)) return true;
    if (narrower === undefined || isUniversalCustomRoutePattern(kind, narrower)) return false;
    if (broader === narrower) return true;
    if (kind === "network") {
      if (broader.startsWith("*.")) {
        if (narrower.startsWith("*.")) {
          const bSuffix = broader.slice(2);
          const nSuffix = narrower.slice(2);
          return nSuffix === bSuffix || nSuffix.endsWith(`.${bSuffix}`);
        }
        return matchesDomain(narrower, broader);
      }
      return false;
    }
    if (broader === socksEndpointVariablePattern || narrower === socksEndpointVariablePattern) {
      return broader === narrower;
    }
    const bColon = broader.lastIndexOf(":");
    const nColon = narrower.lastIndexOf(":");
    if (bColon === -1 || nColon === -1) return false;
    const bHost = broader.slice(0, bColon);
    const bPort = broader.slice(bColon + 1);
    const nHost = narrower.slice(0, nColon);
    const nPort = narrower.slice(nColon + 1);
    const hostCovers = bHost === "*" || bHost === nHost ||
      (!/[*?[\]]/.test(nHost) && sandboxGlobMatcher(bHost, { platform: "linux" }).test(nHost));
    const portCovers = bPort === "*" || bPort === nPort ||
      (/^\d+$/.test(nPort) && sandboxGlobMatcher(bPort, { platform: "linux" }).test(nPort));
    return hostCovers && portCovers;
  };

  const customRoutePatternsOverlap = (
    kind: "network" | "unauthenticatedSocksProxy",
    a: string | undefined,
    b: string | undefined,
  ): boolean => {
    if (a === undefined || b === undefined) return true;
    if (isUniversalCustomRoutePattern(kind, a) || isUniversalCustomRoutePattern(kind, b)) return true;
    if (a === b) return true;
    if (kind === "network") {
      if (a.startsWith("*.")) {
        if (b.startsWith("*.")) {
          const aSuffix = a.slice(2);
          const bSuffix = b.slice(2);
          return aSuffix === bSuffix || aSuffix.endsWith(`.${bSuffix}`) || bSuffix.endsWith(`.${aSuffix}`);
        }
        return matchesDomain(b, a);
      }
      if (b.startsWith("*.")) return matchesDomain(a, b);
      return a === b;
    }
    if (a === socksEndpointVariablePattern || b === socksEndpointVariablePattern) return true;
    const aColon = a.lastIndexOf(":");
    const bColon = b.lastIndexOf(":");
    if (aColon === -1 || bColon === -1) return true;
    const globPartOverlaps = (x: string, y: string): boolean => {
      if (x === "*" || y === "*" || x === y) return true;
      const xGlob = /[*?[\]]/.test(x);
      const yGlob = /[*?[\]]/.test(y);
      if (!xGlob && !yGlob) return x === y;
      if (!xGlob) return sandboxGlobMatcher(y, { platform: "linux" }).test(x);
      if (!yGlob) return sandboxGlobMatcher(x, { platform: "linux" }).test(y);
      return true;
    };
    return globPartOverlaps(a.slice(0, aColon), b.slice(0, bColon)) &&
      globPartOverlaps(a.slice(aColon + 1), b.slice(bColon + 1));
  };

  const rulePatternSpecificity = (
    kind: "network" | "unauthenticatedSocksProxy",
    pattern: string,
  ): Specificity => {
    if (kind === "network") {
      if (pattern === "" || pattern === "*") return [2];
      if (pattern.startsWith("*.")) return [1, -pattern.length];
      return exactSpecificity;
    }
    if (pattern === "") return [2];
    if (pattern === socksEndpointVariablePattern) return [1];
    if (!/[*?[\]]/.test(pattern)) return exactSpecificity;
    const [, wildcards, literals] = globRank(pattern);
    return [2, literals, wildcards];
  };

  const collectDirectSandboxGuards = (
    start: string | undefined,
    kind: "network" | "unauthenticatedSocksProxy",
    refGroup: string,
    groupMap: ReadonlyMap<string, Group>,
    allowGlobalFallback: boolean,
    targetReviewerChains: ReadonlyMap<string, CompiledReviewerChain>,
    targetBareChainNames: ReadonlySet<string>,
  ): Map<string, (string | undefined)[]> => {
    const guards = new Map<string, (string | undefined)[]>();
    if (!start) return guards;
    const seenStates = new Set<string>();
    const queue: { name: string; guardPattern: string | undefined }[] = [{ name: start, guardPattern: "" }];
    while (queue.length) {
      const { name: curr, guardPattern } = queue.pop()!;
      const stateKey = `${curr}\0${guardPattern ?? "\u0001compound"}`;
      if (seenStates.has(stateKey)) continue;
      seenStates.add(stateKey);
      const g = groupMap.get(curr);
      if (!g || g.type !== "sandbox") continue;
      let list = guards.get(curr);
      if (!list) {
        list = [];
        guards.set(curr, list);
      }
      list.push(guardPattern);
      for (const [edgePattern, dest] of (g as SandboxGroup).sandbox[kind]) {
        if (isTerminalAction(dest) || isReviewerChainRef(dest, targetReviewerChains, targetBareChainNames)) continue;
        const resolved = resolveTypeRef(dest, refGroup, groupMap, allowGlobalFallback);
        if (!resolved) continue;
        const next = groupMap.get(resolved);
        if (next && next.type === "sandbox") {
          queue.push({ name: resolved, guardPattern: narrowCustomRoutePattern(kind, guardPattern, edgePattern) });
        }
      }
    }
    return guards;
  };

  const narrowCustomRoutePattern = (
    kind: "network" | "unauthenticatedSocksProxy",
    currentGuard: string | undefined,
    edgePattern: string,
  ): string | undefined => {
    if (isUniversalCustomRoutePattern(kind, edgePattern)) return currentGuard;
    if (currentGuard === "") return edgePattern;
    if (currentGuard === undefined) return undefined;
    if (customRoutePatternCovers(kind, currentGuard, edgePattern)) return edgePattern;
    if (customRoutePatternCovers(kind, edgePattern, currentGuard)) return currentGuard;
    return undefined;
  };

  const collectCustomReachedSandboxes = (
    start: string | undefined,
    kind: "network" | "unauthenticatedSocksProxy",
    refGroup: string,
    groupMap: ReadonlyMap<string, Group>,
    allowGlobalFallback: boolean,
    targetReviewerChains: ReadonlyMap<string, CompiledReviewerChain>,
    targetBareChainNames: ReadonlySet<string>,
  ): GuardedCustomRoute[] => {
    const routes: GuardedCustomRoute[] = [];
    if (!start) return routes;
    const seenSandboxStates = new Set<string>();
    const seenRoutes = new Set<string>();
    const sandboxQueue: { name: string; guardPattern: string | undefined }[] = [{ name: start, guardPattern: "" }];

    const collectSandboxesFromCustom = (customTarget: string): Set<string> => {
      const reached = new Set<string>();
      const seenNodes = new Set<string>();
      const innerQueue = [customTarget];
      while (innerQueue.length) {
        const curr = innerQueue.pop()!;
        if (seenNodes.has(curr)) continue;
        seenNodes.add(curr);
        const g = groupMap.get(curr);
        if (!g) continue;
        if (g.type === "sandbox") {
          reached.add(curr);
          for (const dest of (g as SandboxGroup).sandbox[kind].values()) {
            if (isTerminalAction(dest) || isReviewerChainRef(dest, targetReviewerChains, targetBareChainNames)) continue;
            const resolved = resolveTypeRef(dest, refGroup, groupMap, allowGlobalFallback);
            if (!resolved) continue;
            const next = groupMap.get(resolved);
            if (next && (next.type === "sandbox" || isCustomGroup(next))) {
              innerQueue.push(resolved);
            }
          }
        } else if (isCustomGroup(g)) {
          for (const ref of groupReferences(g, targetReviewerChains, targetBareChainNames)) {
            const resolved = resolveTypeRef(ref, refGroup, groupMap, allowGlobalFallback);
            if (!resolved) continue;
            const next = groupMap.get(resolved);
            if (next && (next.type === "sandbox" || isCustomGroup(next))) {
              innerQueue.push(resolved);
            }
          }
        }
      }
      return reached;
    };

    const customTargetCache = new Map<string, Set<string>>();
    while (sandboxQueue.length) {
      const { name: curr, guardPattern } = sandboxQueue.pop()!;
      const stateKey = `${curr}\0${guardPattern ?? "\u0001compound"}`;
      if (seenSandboxStates.has(stateKey)) continue;
      seenSandboxStates.add(stateKey);
      const g = groupMap.get(curr);
      if (!g || g.type !== "sandbox") continue;
      for (const [edgePattern, dest] of (g as SandboxGroup).sandbox[kind]) {
        if (isTerminalAction(dest) || isReviewerChainRef(dest, targetReviewerChains, targetBareChainNames)) continue;
        const resolved = resolveTypeRef(dest, refGroup, groupMap, allowGlobalFallback);
        if (!resolved) continue;
        const next = groupMap.get(resolved);
        if (!next) continue;
        const nextGuard = narrowCustomRoutePattern(kind, guardPattern, edgePattern);
        if (next.type === "sandbox") {
          sandboxQueue.push({ name: resolved, guardPattern: nextGuard });
        } else if (isCustomGroup(next)) {
          let reached = customTargetCache.get(resolved);
          if (!reached) {
            reached = collectSandboxesFromCustom(resolved);
            customTargetCache.set(resolved, reached);
          }
          for (const reachedSandbox of reached) {
            const routeKey = `${nextGuard ?? "\u0001compound"}\0${edgePattern}\0${resolved}\0${reachedSandbox}`;
            if (seenRoutes.has(routeKey)) continue;
            seenRoutes.add(routeKey);
            routes.push({ pattern: nextGuard, edgePattern, customTarget: resolved, reachedSandbox });
          }
        }
      }
    }
    return routes;
  };

  const collectGuardedCustomRoutes = (
    start: string | undefined,
    kind: "network" | "unauthenticatedSocksProxy",
    refGroup: string,
    groupMap: ReadonlyMap<string, Group>,
    allowGlobalFallback: boolean,
    targetReviewerChains: ReadonlyMap<string, CompiledReviewerChain>,
    targetBareChainNames: ReadonlySet<string>,
  ): GuardedCustomTargetRoute[] => {
    const routes: GuardedCustomTargetRoute[] = [];
    if (!start) return routes;
    const seenSandboxStates = new Set<string>();
    const seenRoutes = new Set<string>();
    const sandboxQueue: { name: string; guardPattern: string | undefined }[] = [{ name: start, guardPattern: "" }];
    while (sandboxQueue.length) {
      const { name: curr, guardPattern } = sandboxQueue.pop()!;
      const stateKey = `${curr}\0${guardPattern ?? "\u0001compound"}`;
      if (seenSandboxStates.has(stateKey)) continue;
      seenSandboxStates.add(stateKey);
      const g = groupMap.get(curr);
      if (!g || g.type !== "sandbox") continue;
      for (const [edgePattern, dest] of (g as SandboxGroup).sandbox[kind]) {
        if (isTerminalAction(dest) || isReviewerChainRef(dest, targetReviewerChains, targetBareChainNames)) continue;
        const resolved = resolveTypeRef(dest, refGroup, groupMap, allowGlobalFallback);
        if (!resolved) continue;
        const next = groupMap.get(resolved);
        if (!next) continue;
        const nextGuard = narrowCustomRoutePattern(kind, guardPattern, edgePattern);
        if (next.type === "sandbox") {
          sandboxQueue.push({ name: resolved, guardPattern: nextGuard });
        } else if (isCustomGroup(next)) {
          const routeKey = `${nextGuard ?? "\u0001compound"}\0${edgePattern}\0${resolved}`;
          if (seenRoutes.has(routeKey)) continue;
          seenRoutes.add(routeKey);
          routes.push({ pattern: nextGuard, edgePattern, customTarget: resolved });
        }
      }
    }
    return routes;
  };

  const customRouteResolvesIdentically = (
    customTarget: string,
    kind: "network" | "unauthenticatedSocksProxy",
    projectRefGroup: string,
    globalRefGroup: string,
  ): boolean => {
    const visited = new Set<string>();
    const queue = [customTarget];
    const projAllowGlobalFallback = projectGroupNames.has(projectRefGroup);
    while (queue.length) {
      const curr = queue.pop()!;
      if (visited.has(curr)) continue;
      visited.add(curr);
      const gGroup = globalInherited.groups.get(curr);
      const pGroup = groups.get(curr);
      if (!gGroup || !pGroup || gGroup !== pGroup) return false;
      const checkDest = (dest: string): boolean => {
        if (isTerminalAction(dest)) return true;
        if (isReviewerChainRef(dest, globalInherited.reviewerChains, globalBareChainNames) ||
            isReviewerChainRef(dest, reviewerChains, bareChainNames)) {
          return resolveProjChain(dest, projectRefGroup) === resolveGlobalChain(dest);
        }
        const gResolved = resolveTypeRef(dest, globalRefGroup, globalInherited.groups, false);
        const pResolved = resolveTypeRef(dest, projectRefGroup, groups, projAllowGlobalFallback);
        if (gResolved !== pResolved) return false;
        if (gResolved !== undefined) {
          const next = globalInherited.groups.get(gResolved);
          if (next && (next.type === "sandbox" || isCustomGroup(next))) {
            queue.push(gResolved);
          }
        }
        return true;
      };
      if (gGroup.type === "sandbox") {
        for (const dest of (gGroup as SandboxGroup).sandbox[kind].values()) {
          if (!checkDest(dest)) return false;
        }
      } else if (isCustomGroup(gGroup)) {
        for (const ref of (gGroup as CustomGroup).references) {
          if (!checkDest(ref)) return false;
        }
      }
    }
    return true;
  };

  // 4. Tool rules
  const globalToolEntry = globalInherited.groups.has(`${globalDefaultGroup}.tool`) ? `${globalDefaultGroup}.tool` : undefined;
  const projectToolEntry = groups.has(`${projectDefaultGroup}.tool`)
    ? `${projectDefaultGroup}.tool`
    : (projectGroupNames.has(projectDefaultGroup) ? globalToolEntry : undefined);
  const globalToolTargets = collectReachableGlobalTargets(globalToolEntry, "tool", globalDefaultGroup);
  const defaultReviewTarget = resolveGlobalChain("review") ?? `${defaultConfig.defaultGroup}.review`;
  const projectDefaultReview = resolveProjChain("review", projectDefaultGroup) ?? defaultReviewTarget;

  const toolSampleInput = (toolPattern: string, argPattern?: string): Record<string, unknown> => {
    if (argPattern !== undefined && argPattern !== "") {
      if (toolPattern === "codemode") {
        return { code: argPattern };
      }
      const isGlob = /[*?[\]{}!]/.test(argPattern);
      if (commandTools.has(toolPattern)) {
        const sample = isGlob ? samplesFromGlob(argPattern)[0] : argPattern;
        if (sample !== undefined) return { command: sample };
      } else {
        const sample = isGlob
          ? samplesFromGlob(argPattern, {
              isPath: true,
              matcher: (candidate) => {
                try {
                  const m = pathGlobMatcher(cwd, candidate);
                  return m.valid && m.match(argPattern).direct;
                } catch {
                  return false;
                }
              },
            })[0]
          : argPattern;
        if (sample !== undefined) return { path: sample };
      }
    }
    return {};
  };

  const visitMatchingGlobalToolDecisions = (
    toolPattern: string,
    argPattern: string | undefined,
    onCandidate: (candidate: string) => void,
    shouldSkipOverlappingGlobalRule?: (
      gPattern: string,
      gArg: string | undefined,
      gExpandedPath: string | undefined,
      gTarget: string,
      gCombinedSpec: Specificity,
    ) => boolean,
    shouldSkipSampleDecision?: (
      sample: Record<string, unknown>,
      sampleGlobal: string,
    ) => boolean,
  ) => {
    const combinedToolSpecificity = (toolSpec: Specificity, argSpec: Specificity): Specificity => [
      toolSpec[0], toolSpec[1] ?? 0, toolSpec[2] ?? 0, toolSpec[3] ?? 0, ...argSpec,
    ];
    type SubsumingGlobalRule = { specificity: Specificity; target: string; origin: Origin };
    const recordSubsumingRule = (
      state: { bestSpec: Specificity | undefined; rules: SubsumingGlobalRule[] },
      rule: SubsumingGlobalRule,
    ) => {
      if (state.bestSpec === undefined) {
        state.bestSpec = rule.specificity;
        state.rules = [rule];
        return;
      }
      const cmp = compareSpecificity(rule.specificity, state.bestSpec);
      if (cmp < 0) {
        state.bestSpec = rule.specificity;
        state.rules = [rule];
      } else if (cmp === 0) {
        state.rules.push(rule);
      }
    };
    const isShadowedBySubsuming = (
      state: { rules: readonly SubsumingGlobalRule[] },
      candidate: SubsumingGlobalRule,
    ): boolean => state.rules.some((winner) => globalRuleShadows(winner, candidate));
    const isExactTool = !/[*?[\]{}!]/.test(toolPattern) && toolPattern !== "";
    if (isExactTool) {
      const isExactArg = argPattern !== undefined && (toolPattern === "codemode" || !/[*?[\]{}!]/.test(argPattern)) && argPattern !== "";
      const sample = toolSampleInput(toolPattern, argPattern);
      const sampleGlobal = globalPolicy(toolPattern, sample);
      if (isExactArg || !shouldSkipSampleDecision?.(sample, sampleGlobal)) {
        onCandidate(sampleGlobal);
      }
      if (isExactArg) {
        return;
      }

      const toolHasSubject = supportsPathRules(toolPattern) || toolPattern === "codemode" || commandTools.has(toolPattern);
      const argSpecificityOf = (arg: string): Specificity =>
        arg === ""
          ? unconditionalSpecificity
          : (toolPattern === "codemode" || !/[*?[\]{}!]/.test(arg) ? exactSpecificity : globSpecificity(arg));
      const argSubsumesExactToolArg = (gGroup: ToolGroup, gArg: string, pArg: string | undefined): boolean => {
        if (gArg === "") return true;
        if (pArg === undefined || pArg === "") return false;
        if (gArg === pArg) {
          return !supportsPathRules(toolPattern) || gGroup !== builtinToolEntry;
        }
        if (commandTools.has(toolPattern) && gArg === "**") return true;
        return false;
      };
      const argCouldOverlapExactToolArg = (gArg: string, pArg: string | undefined): boolean => {
        if (pArg === undefined || pArg === "" || gArg === "" || gArg === pArg) return true;
        if (toolPattern === "codemode") return false;
        const gIsGlob = /[*?[\]{}!]/.test(gArg);
        const pIsGlob = /[*?[\]{}!]/.test(pArg);
        if (!gIsGlob && !pIsGlob) return false;
        if (supportsPathRules(toolPattern)) {
          if (!gIsGlob && pIsGlob) {
            try {
              const m = pathGlobMatcher(cwd, gArg);
              return m.valid && (m.match(pArg).direct || m.match(pArg).linked);
            } catch {
              return true;
            }
          }
          return true;
        }
        if (!gIsGlob && pIsGlob) return posix.matchesGlob(gArg, pArg);
        if (gIsGlob && !pIsGlob) return posix.matchesGlob(pArg, gArg);
        const gPref = literalGlobPrefix(gArg);
        const pPref = literalGlobPrefix(pArg);
        if (gPref.length > 0 && pPref.length > 0 && !gPref.startsWith(pPref) && !pPref.startsWith(gPref)) {
          return false;
        }
        return true;
      };

      // Walk subsuming global tool delegations to compute the most specific combined (toolSpec, argSpec)
      // and winning equal-specificity rules that unconditionally cover every call matching (toolPattern, argPattern).
      const bestSubsuming: { bestSpec: Specificity | undefined; rules: SubsumingGlobalRule[] } = {
        bestSpec: undefined,
        rules: [],
      };
      {
        const visited = new Set<string>();
        const queue = globalToolEntry ? [globalToolEntry] : [];
        while (queue.length) {
          const gName = queue.pop()!;
          if (visited.has(gName)) continue;
          const g = globalInherited.groups.get(gName) as ToolGroup | undefined;
          if (!g || g.type !== "tool") continue;
          visited.add(gName);
          const gOrigin = globalOriginOf(g);

          for (const [gPattern, gRule] of g.tools) {
            const normalizedGPattern = gPattern === "" ? "**" : gPattern;
            const matches = normalizedGPattern === "**" ||
              normalizedGPattern === toolPattern ||
              posix.matchesGlob(toolPattern, normalizedGPattern);
            if (!matches) continue;
            const gSpec = normalizedGPattern === "**"
              ? globSpecificity("**")
              : (/[*?[\]{}!]/.test(normalizedGPattern) ? globSpecificity(normalizedGPattern) : exactSpecificity);
            if (typeof gRule === "string") {
              if (isSameTypeDelegation(gRule, "tool", globalInherited.groups)) {
                const nextName = resolveTypeRef(gRule, groupNameOf(gName), globalInherited.groups, true);
                if (nextName !== undefined) queue.push(nextName);
              } else {
                const combined = combinedToolSpecificity(gSpec, unconditionalSpecificity);
                recordSubsumingRule(bestSubsuming, { specificity: combined, target: gRule, origin: gOrigin });
              }
            } else if (toolHasSubject) {
              for (const [gArg, gTarget] of gRule.raw) {
                if (!argSubsumesExactToolArg(g, gArg, argPattern)) continue;
                if (isSameTypeDelegation(gTarget, "tool", globalInherited.groups)) {
                  const nextName = resolveTypeRef(gTarget, groupNameOf(gName), globalInherited.groups, true);
                  if (nextName !== undefined) queue.push(nextName);
                } else {
                  const combined = combinedToolSpecificity(gSpec, argSpecificityOf(gArg));
                  recordSubsumingRule(bestSubsuming, { specificity: combined, target: gTarget, origin: gOrigin });
                }
              }
            }
          }
        }
      }

      const visited = new Set<string>();
      const queue = globalToolEntry ? [globalToolEntry] : [];
      while (queue.length) {
        const gName = queue.pop()!;
        if (visited.has(gName)) continue;
        const g = globalInherited.groups.get(gName) as ToolGroup | undefined;
        if (!g || g.type !== "tool") continue;
        visited.add(gName);
        const gOrigin = globalOriginOf(g);

        for (const [gPattern, gRule] of g.tools) {
          const normalizedGPattern = gPattern === "" ? "**" : gPattern;
          const matches = normalizedGPattern === "**" ||
            normalizedGPattern === toolPattern ||
            posix.matchesGlob(toolPattern, normalizedGPattern);
          if (!matches) continue;
          const gSpec = normalizedGPattern === "**"
            ? globSpecificity("**")
            : (/[*?[\]{}!]/.test(normalizedGPattern) ? globSpecificity(normalizedGPattern) : exactSpecificity);

          if (typeof gRule === "string") {
            if (isSameTypeDelegation(gRule, "tool", globalInherited.groups)) {
              const nextName = resolveTypeRef(gRule, groupNameOf(gName), globalInherited.groups, true);
              if (nextName !== undefined) queue.push(nextName);
            } else {
              const combined = combinedToolSpecificity(gSpec, unconditionalSpecificity);
              if (isShadowedBySubsuming(bestSubsuming, { specificity: combined, target: gRule, origin: gOrigin })) {
                continue;
              }
              onCandidate(gRule);
            }
          } else if (toolHasSubject) {
            const pArgSpec = argPattern !== undefined ? argSpecificityOf(argPattern) : undefined;
            const pathEntries = gRule.paths;
            let argIdx = 0;
            for (const [gArg, gTarget] of gRule.raw) {
              const gExpandedPath = pathEntries?.[argIdx]?.[0];
              argIdx++;
              if (!argCouldOverlapExactToolArg(gArg, argPattern)) continue;
              const gArgSpec = argSpecificityOf(gArg);
              if (pArgSpec !== undefined && compareSpecificity(pArgSpec, gArgSpec) > 0) continue;
              if (isSameTypeDelegation(gTarget, "tool", globalInherited.groups)) {
                const nextName = resolveTypeRef(gTarget, groupNameOf(gName), globalInherited.groups, true);
                if (nextName !== undefined) queue.push(nextName);
              } else {
                const combined = combinedToolSpecificity(gSpec, gArgSpec);
                if (isShadowedBySubsuming(bestSubsuming, { specificity: combined, target: gTarget, origin: gOrigin })) {
                  continue;
                }
                if (!argSubsumesExactToolArg(g, gArg, argPattern) &&
                    shouldSkipOverlappingGlobalRule?.(gPattern, gArg, gExpandedPath, gTarget, combined)) {
                  continue;
                }
                onCandidate(gTarget);
              }
            }
          }
        }
      }
      return;
    }

    const normalizedPPattern = toolPattern === "" ? "**" : toolPattern;
    const globCouldMatchPathTool = normalizedPPattern === "**" ||
      [...fileTools, ...searchTools].some((t) => posix.matchesGlob(t, normalizedPPattern));
    const globArgSpecificityOf = (arg: string): Specificity =>
      arg === ""
        ? unconditionalSpecificity
        : (/[*?[\]{}!]/.test(arg) ? globSpecificity(arg) : exactSpecificity);
    const subsumesToolPattern = (gPat: string, pPat: string): boolean =>
      gPat === "**" || gPat === pPat;
    const argSubsumesGlobToolArg = (gGroup: ToolGroup, gArg: string, pArg: string | undefined): boolean => {
      if (pArg === undefined) return false;
      if (gArg === "") return true;
      if (pArg === "") return false;
      if (gArg === pArg) {
        return !globCouldMatchPathTool || gGroup !== builtinToolEntry;
      }
      return false;
    };
    const argCouldOverlapGlobToolArg = (gArg: string, pArg: string | undefined): boolean => {
      if (pArg === undefined || pArg === "" || gArg === "" || gArg === pArg) return true;
      const gIsGlob = /[*?[\]{}!]/.test(gArg);
      const pIsGlob = /[*?[\]{}!]/.test(pArg);
      if (!gIsGlob && !pIsGlob) return false;
      if (globCouldMatchPathTool) return true;
      if (!gIsGlob && pIsGlob) return posix.matchesGlob(gArg, pArg);
      if (gIsGlob && !pIsGlob) return posix.matchesGlob(pArg, gArg);
      const gPref = literalGlobPrefix(gArg);
      const pPref = literalGlobPrefix(pArg);
      if (gPref.length > 0 && pPref.length > 0 && !gPref.startsWith(pPref) && !pPref.startsWith(gPref)) {
        return false;
      }
      return true;
    };

    // Walk subsuming global tool delegations to compute the most specific combined (toolSpec, argSpec)
    // and winning equal-specificity rules that unconditionally cover every call matching (normalizedPPattern, argPattern).
    const bestSubsuming: { bestSpec: Specificity | undefined; rules: SubsumingGlobalRule[] } = {
      bestSpec: undefined,
      rules: [],
    };
    {
      const visited = new Set<string>();
      const queue = globalToolEntry ? [globalToolEntry] : [];
      while (queue.length) {
        const gName = queue.pop()!;
        if (visited.has(gName)) continue;
        const g = globalInherited.groups.get(gName) as ToolGroup | undefined;
        if (!g || g.type !== "tool") continue;
        visited.add(gName);
        const gOrigin = globalOriginOf(g);

        for (const [gPattern, gRule] of g.tools) {
          const normalizedGPattern = gPattern === "" ? "**" : gPattern;
          if (!subsumesToolPattern(normalizedGPattern, normalizedPPattern)) continue;
          const gSpec = normalizedGPattern === "**"
            ? globSpecificity("**")
            : (/[*?[\]{}!]/.test(normalizedGPattern) ? globSpecificity(normalizedGPattern) : exactSpecificity);
          if (typeof gRule === "string") {
            if (isSameTypeDelegation(gRule, "tool", globalInherited.groups)) {
              const nextName = resolveTypeRef(gRule, groupNameOf(gName), globalInherited.groups, true);
              if (nextName !== undefined) queue.push(nextName);
            } else {
              const combined = combinedToolSpecificity(gSpec, unconditionalSpecificity);
              recordSubsumingRule(bestSubsuming, { specificity: combined, target: gRule, origin: gOrigin });
            }
          } else if (argPattern !== undefined) {
            for (const [gArg, gTarget] of gRule.raw) {
              if (!argSubsumesGlobToolArg(g, gArg, argPattern)) continue;
              if (isSameTypeDelegation(gTarget, "tool", globalInherited.groups)) {
                const nextName = resolveTypeRef(gTarget, groupNameOf(gName), globalInherited.groups, true);
                if (nextName !== undefined) queue.push(nextName);
              } else {
                const combined = combinedToolSpecificity(gSpec, globArgSpecificityOf(gArg));
                recordSubsumingRule(bestSubsuming, { specificity: combined, target: gTarget, origin: gOrigin });
              }
            }
          }
        }
      }
    }

    // Check global rules that could match or tie with toolPattern/argPattern
    for (const gName of globalToolTargets) {
      const g = globalInherited.groups.get(gName) as ToolGroup | undefined;
      if (!g) continue;
      const gOrigin = globalOriginOf(g);
      for (const [gPattern, gRule] of g.tools) {
        const normalizedGPattern = gPattern === "" ? "**" : gPattern;
        const gIsGlob = /[*?[\]{}!]/.test(normalizedGPattern);
        const toolCouldOverlap = normalizedPPattern === "**" || normalizedGPattern === "**" ||
          normalizedGPattern === normalizedPPattern ||
          (!gIsGlob && posix.matchesGlob(normalizedGPattern, normalizedPPattern)) ||
          (gIsGlob && !globsDisjoint(normalizedGPattern, normalizedPPattern));
        if (!toolCouldOverlap) continue;

        const gSpec = normalizedGPattern === "**"
          ? globSpecificity("**")
          : (/[*?[\]{}!]/.test(normalizedGPattern) ? globSpecificity(normalizedGPattern) : exactSpecificity);

        if (typeof gRule === "string") {
          if (isSameTypeDelegation(gRule, "tool", globalInherited.groups)) continue;
          const combined = combinedToolSpecificity(gSpec, unconditionalSpecificity);
          if (isShadowedBySubsuming(bestSubsuming, { specificity: combined, target: gRule, origin: gOrigin })) {
            continue;
          }
          const pSpec = normalizedPPattern === "**" ? globSpecificity("**") : globSpecificity(normalizedPPattern);
          if (compareSpecificity(pSpec, gSpec) <= 0) {
            if (!subsumesToolPattern(normalizedGPattern, normalizedPPattern) &&
                shouldSkipOverlappingGlobalRule?.(gPattern, undefined, undefined, gRule, combined)) {
              continue;
            }
            onCandidate(gRule);
          }
        } else {
          const pArgSpec = argPattern !== undefined ? globArgSpecificityOf(argPattern) : undefined;
          const pathEntries = gRule.paths;
          let argIdx = 0;
          for (const [gArg, gTarget] of gRule.raw) {
            const gExpandedPath = pathEntries?.[argIdx]?.[0];
            argIdx++;
            if (isSameTypeDelegation(gTarget, "tool", globalInherited.groups)) continue;
            if (!argCouldOverlapGlobToolArg(gArg, argPattern)) continue;
            const gArgSpec = globArgSpecificityOf(gArg);
            if (pArgSpec !== undefined && compareSpecificity(pArgSpec, gArgSpec) > 0) continue;
            const combined = combinedToolSpecificity(gSpec, gArgSpec);
            if (isShadowedBySubsuming(bestSubsuming, { specificity: combined, target: gTarget, origin: gOrigin })) {
              continue;
            }
            if ((!subsumesToolPattern(normalizedGPattern, normalizedPPattern) || !argSubsumesGlobToolArg(g, gArg, argPattern)) &&
                shouldSkipOverlappingGlobalRule?.(gPattern, gArg, gExpandedPath, gTarget, combined)) {
              continue;
            }
            onCandidate(gTarget);
          }
        }
      }
    }
  };

  const strictestGlobalToolDecision = (
    toolPattern: string,
    argPattern?: string,
    shouldSkipOverlappingGlobalRule?: (
      gPattern: string,
      gArg: string | undefined,
      gExpandedPath: string | undefined,
      gTarget: string,
      gCombinedSpec: Specificity,
    ) => boolean,
    shouldSkipSampleDecision?: (
      sample: Record<string, unknown>,
      sampleGlobal: string,
    ) => boolean,
  ): string => {
    let strictest: string | undefined;
    visitMatchingGlobalToolDecisions(toolPattern, argPattern, (candidate) => {
      if (isSameTypeDelegation(candidate, "tool", globalInherited.groups)) return;
      if (strictest === undefined) {
        strictest = candidate;
        return;
      }
      if (isTargetLooserThan(strictest, candidate, reviewerChains, bareChainNames, registryReviewers, resolveGlobalChain, resolveGlobalChain, sandboxTargetNames)) {
        strictest = candidate;
      }
    }, shouldSkipOverlappingGlobalRule, shouldSkipSampleDecision);
    return strictest ?? defaultReviewTarget;
  };

  const enqueueToolSandboxComparisons = (projTarget: string, refGroup: string, pattern: string, argPattern?: string) => {
    if (projTarget !== "sandbox" && !sandboxTargetNames.has(projTarget)) return;
    const pSb = resolveProjectSandboxTarget(projTarget, refGroup);
    const matchedGlobalSandboxes = new Set<string | undefined>();
    visitMatchingGlobalToolDecisions(pattern, argPattern, (candidate) => {
      if (candidate === "sandbox" || globalInherited.groups.get(candidate)?.type === "sandbox") {
        matchedGlobalSandboxes.add(resolveGlobalSandboxTarget(candidate));
      }
    });
    for (const gSb of matchedGlobalSandboxes) {
      if (pSb !== undefined) enqueueSandboxComparison(pSb, gSb, refGroup);
      else if (gSb !== undefined) omittedGlobalSandboxes.add(gSb);
    }
  };

  if (projectToolEntry === undefined) {
    if (isTargetLooserThan(projectDefaultReview, defaultReviewTarget, reviewerChains, bareChainNames, registryReviewers, (dest) => resolveProjChain(dest, projectDefaultGroup), resolveGlobalChain, sandboxTargetNames)) {
      reasons.push(`defaultGroup "${projectDefaultGroup}" omits global tool policy and loosens default review ("${formatGlobalTarget(defaultReviewTarget)}" -> "${formatProjTarget(projectDefaultReview, projectDefaultGroup)}")`);
    }
    for (const gName of globalToolTargets) {
      const g = globalInherited.groups.get(gName) as ToolGroup | undefined;
      if (!g) continue;
      for (const [gPattern, gRule] of g.tools) {
        const ruleEntries: [string | undefined, string][] = typeof gRule === "string"
          ? [[undefined, gRule]]
          : [...gRule.raw.entries()];
        for (const [gArg, t] of ruleEntries) {
          if (isSameTypeDelegation(t, "tool", globalInherited.groups)) continue;
          if (isTargetLooserThan(projectDefaultReview, t, reviewerChains, bareChainNames, registryReviewers, (dest) => resolveProjChain(dest, projectDefaultGroup), resolveGlobalChain, sandboxTargetNames)) {
            const label = gArg !== undefined ? `"${gPattern || "**"}" rule "${gArg}"` : `"${gPattern || "**"}"`;
            reasons.push(`defaultGroup "${projectDefaultGroup}" omits global tool policy and loosens tool ${label} ("${formatGlobalTarget(t)}" -> "${formatProjTarget(projectDefaultReview, projectDefaultGroup)}")`);
          }
        }
      }
    }
  }

  const toolRootsToInspect = new Set<string>();
  if (projectToolEntry !== undefined && (projectToolEntry !== globalToolEntry || projectDefaultGroup !== globalDefaultGroup)) {
    toolRootsToInspect.add(projectToolEntry);
  }
  for (const groupName of projectGroupNames) {
    const toolTargetId = `${groupName}.tool`;
    if (groups.get(toolTargetId)?.type === "tool") {
      toolRootsToInspect.add(toolTargetId);
    }
  }

  const toolSampleInputs = (
    sampleTool: string,
    argPattern: string | undefined,
    expandedPathPattern?: string,
  ): Record<string, unknown>[] => {
    if (supportsPathRules(sampleTool)) {
      const effectiveArg = expandedPathPattern ?? argPattern;
      if (effectiveArg === undefined || effectiveArg === "") {
        return [{ path: "./__pg_probe_a__" }];
      }
      if (!/[*?[\]{}!]/.test(effectiveArg)) {
        return [{ path: effectiveArg }];
      }
      const samples = samplesFromGlob(effectiveArg, {
        isPath: true,
        matcher: (candidate) => {
          try {
            const m = pathGlobMatcher(cwd, candidate);
            return m.valid && m.match(effectiveArg).direct;
          } catch {
            return false;
          }
        },
      });
      return samples.length ? samples.map((path) => ({ path })) : [];
    }
    if (commandTools.has(sampleTool)) {
      if (argPattern === undefined || argPattern === "") {
        return [{ command: "__pg_probe_a__" }];
      }
      if (!/[*?[\]{}!]/.test(argPattern)) {
        return [{ command: argPattern }];
      }
      const samples = samplesFromGlob(argPattern);
      return samples.length ? samples.map((command) => ({ command })) : [];
    }
    if (sampleTool === "codemode") {
      if (argPattern === undefined || argPattern === "") {
        return [{ code: "__pg_probe_a__" }];
      }
      return [{ code: argPattern }];
    }
    return [{}];
  };

  type ToolDelegationGate = {
    toolPattern: string;
    argPattern: string | undefined;
    expandedPath: string | undefined;
  };
  type GlobalToolRuleEntry = {
    toolPattern: string;
    argPattern: string | undefined;
    expandedPath: string | undefined;
    target: string;
    origin: Origin;
    isBuiltinToolEntry: boolean;
    gates: readonly ToolDelegationGate[];
  };
  const isUniversalToolGate = (toolPat: string, argPat: string | undefined) =>
    (toolPat === "" || toolPat === "**") && (argPat === undefined || argPat === "");
  const gateKey = (gates: readonly ToolDelegationGate[]) =>
    gates.map((gt) => `${gt.toolPattern}\0${gt.argPattern ?? ""}\0${gt.expandedPath ?? ""}`).join("\x01");
  const globalReachableToolRules: GlobalToolRuleEntry[] = [];
  if (globalToolEntry !== undefined) {
    type GlobalQueueItem = {
      groupName: string;
      gates: readonly ToolDelegationGate[];
      path: ReadonlySet<string>;
    };
    const seen = new Set<string>();
    const queue: GlobalQueueItem[] = [{ groupName: globalToolEntry, gates: [], path: new Set([globalToolEntry]) }];
    while (queue.length) {
      const { groupName: curr, gates, path } = queue.pop()!;
      const stateKey = `${curr}\x02${gateKey(gates)}`;
      if (seen.has(stateKey)) continue;
      const g = globalInherited.groups.get(curr);
      if (!g || g.type !== "tool" || !("tools" in g)) continue;
      seen.add(stateKey);
      const gOrigin = globalOriginOf(g);
      const isBuiltinTool = g === builtinToolEntry;

      for (const [gTool, gRule] of g.tools) {
        if (typeof gRule === "string") {
          if (isSameTypeDelegation(gRule, "tool", globalInherited.groups)) {
            const nextName = resolveTypeRef(gRule, groupNameOf(curr), globalInherited.groups, true);
            if (nextName !== undefined && !path.has(nextName)) {
              const nextGates = isUniversalToolGate(gTool, undefined)
                ? gates
                : [...gates, { toolPattern: gTool, argPattern: undefined, expandedPath: undefined }];
              const nextPath = new Set(path);
              nextPath.add(nextName);
              queue.push({ groupName: nextName, gates: nextGates, path: nextPath });
            }
          } else {
            globalReachableToolRules.push({
              toolPattern: gTool,
              argPattern: undefined,
              expandedPath: undefined,
              target: gRule,
              origin: gOrigin,
              isBuiltinToolEntry: isBuiltinTool,
              gates,
            });
          }
        } else {
          const gPaths = gRule.paths;
          let idx = 0;
          for (const [gArg, gTarget] of gRule.raw) {
            const gExpanded = gPaths?.[idx]?.[0];
            idx++;
            if (isSameTypeDelegation(gTarget, "tool", globalInherited.groups)) {
              const nextName = resolveTypeRef(gTarget, groupNameOf(curr), globalInherited.groups, true);
              if (nextName !== undefined && !path.has(nextName)) {
                const nextGates = isUniversalToolGate(gTool, gArg)
                  ? gates
                  : [...gates, { toolPattern: gTool, argPattern: gArg, expandedPath: gExpanded }];
                const nextPath = new Set(path);
                nextPath.add(nextName);
                queue.push({ groupName: nextName, gates: nextGates, path: nextPath });
              }
            } else {
              globalReachableToolRules.push({
                toolPattern: gTool,
                argPattern: gArg,
                expandedPath: gExpanded,
                target: gTarget,
                origin: gOrigin,
                isBuiltinToolEntry: isBuiltinTool,
                gates,
              });
            }
          }
        }
      }
    }
  }

  for (const rootTool of toolRootsToInspect) {
    const visitedToolGroups = new Set<string>();
    const toolQueue = [rootTool];
    const rootRefGroup = rootTool === projectToolEntry ? projectDefaultGroup : groupNameOf(rootTool);
    const rootDefaultReview = resolveProjChain("review", rootRefGroup) ?? defaultReviewTarget;
    const projectCoversExactToolSample = (
      toolPat: string,
      sample: Record<string, unknown>,
      sampleGlobal: string,
    ): boolean => {
      const sampleProj = projectPolicy.evaluateTarget(
        rootTool,
        { tool: toolPat, input: sample },
        { referencingGroup: rootRefGroup },
      )?.target ?? rootDefaultReview;
      return !isTargetLooserThan(
        sampleProj,
        sampleGlobal,
        reviewerChains,
        bareChainNames,
        registryReviewers,
        (dest) => resolveProjChain(dest, rootRefGroup),
        resolveGlobalChain,
        sandboxTargetNames,
      );
    };

    // Collect all terminal tool rules reachable from rootTool (including global/builtin delegations)
    // so both Pass A (preserved overlapping restrictions) and Pass B (unsampled glob alternatives)
    // can reason about the project's full reachable tool rule set.
    type ProjectToolRuleEntry = {
      toolPattern: string;
      argPattern: string | undefined;
      expandedPath: string | undefined;
      target: string;
      origin: Origin;
      isBuiltinToolEntry: boolean;
      fromGlobalBaseline: boolean;
      gates: readonly ToolDelegationGate[];
    };
    const projectReachableToolRules: ProjectToolRuleEntry[] = [];
    {
      type QueueItem = {
        groupName: string;
        gates: readonly ToolDelegationGate[];
        path: ReadonlySet<string>;
      };
      const seen = new Set<string>();
      const queue: QueueItem[] = [{ groupName: rootTool, gates: [], path: new Set([rootTool]) }];
      while (queue.length) {
        const { groupName: curr, gates, path } = queue.pop()!;
        const stateKey = `${curr}\x02${gateKey(gates)}`;
        if (seen.has(stateKey)) continue;
        const g = groups.get(curr);
        if (!g || g.type !== "tool" || !("tools" in g)) continue;
        seen.add(stateKey);
        const fromGlobalBaseline = globalToolTargets.has(curr);
        const pOrigin = projectOriginOf(g);
        const isBuiltinTool = g === builtinToolEntry;
        for (const [pTool, pRule] of g.tools) {
          if (typeof pRule === "string") {
            if (isSameTypeDelegation(pRule, "tool", groups)) {
              const nextName = resolveTypeRef(pRule, groupNameOf(curr), groups, true);
              if (nextName !== undefined && !path.has(nextName)) {
                const nextGates = isUniversalToolGate(pTool, undefined)
                  ? gates
                  : [...gates, { toolPattern: pTool, argPattern: undefined, expandedPath: undefined }];
                const nextPath = new Set(path);
                nextPath.add(nextName);
                queue.push({ groupName: nextName, gates: nextGates, path: nextPath });
              }
            } else {
              projectReachableToolRules.push({
                toolPattern: pTool,
                argPattern: undefined,
                expandedPath: undefined,
                target: pRule,
                origin: pOrigin,
                isBuiltinToolEntry: isBuiltinTool,
                fromGlobalBaseline,
                gates,
              });
            }
          } else {
            const pPaths = pRule.paths;
            let idx = 0;
            for (const [pArg, pTarget] of pRule.raw) {
              const pExpanded = pPaths?.[idx]?.[0];
              idx++;
              if (isSameTypeDelegation(pTarget, "tool", groups)) {
                const nextName = resolveTypeRef(pTarget, groupNameOf(curr), groups, true);
                if (nextName !== undefined && !path.has(nextName)) {
                  const nextGates = isUniversalToolGate(pTool, pArg)
                    ? gates
                    : [...gates, { toolPattern: pTool, argPattern: pArg, expandedPath: pExpanded }];
                  const nextPath = new Set(path);
                  nextPath.add(nextName);
                  queue.push({ groupName: nextName, gates: nextGates, path: nextPath });
                }
              } else {
                projectReachableToolRules.push({
                  toolPattern: pTool,
                  argPattern: pArg,
                  expandedPath: pExpanded,
                  target: pTarget,
                  origin: pOrigin,
                  isBuiltinToolEntry: isBuiltinTool,
                  fromGlobalBaseline,
                  gates,
                });
              }
            }
          }
        }
      }
    }

    const isGlobPattern = (pat: string) => /[*?[\]{}!]/.test(pat);
    const ruleSpecificity = (toolPat: string, argPat: string | undefined): Specificity => {
      const normTool = toolPat === "" ? "**" : toolPat;
      const tSpec = normTool === "**"
        ? globSpecificity("**")
        : (isGlobPattern(normTool) ? globSpecificity(normTool) : exactSpecificity);
      const aSpec = argPat === undefined || argPat === ""
        ? unconditionalSpecificity
        : (normTool === "codemode" || !isGlobPattern(argPat) ? exactSpecificity : globSpecificity(argPat));
      return [tSpec[0], tSpec[1] ?? 0, tSpec[2] ?? 0, tSpec[3] ?? 0, ...aSpec];
    };
    const toolSubsumes = (pTool: string, gTool: string): boolean => {
      const p = pTool === "" ? "**" : pTool;
      const g = gTool === "" ? "**" : gTool;
      if (p === "**" || p === g) return true;
      if (g !== "**" && !isGlobPattern(g) && isGlobPattern(p)) return posix.matchesGlob(g, p);
      return false;
    };
    const toolsCouldOverlap = (pTool: string, gTool: string): boolean => {
      const p = pTool === "" ? "**" : pTool;
      const g = gTool === "" ? "**" : gTool;
      if (p === "**" || g === "**" || p === g) return true;
      const pGlob = isGlobPattern(p);
      const gGlob = isGlobPattern(g);
      if (!pGlob && !gGlob) return false;
      if (!pGlob && gGlob) return posix.matchesGlob(p, g);
      if (pGlob && !gGlob) return posix.matchesGlob(g, p);
      return !globsDisjoint(g, p);
    };
    const argSubsumes = (
      gTool: string,
      pArg: string | undefined,
      pExpandedPath: string | undefined,
      gArg: string | undefined,
      gExpandedPath: string | undefined,
    ): boolean => {
      if (pArg === undefined || pArg === "") return true;
      if (gArg === undefined || gArg === "") return false;
      if (pArg === gArg) {
        return pExpandedPath === undefined || gExpandedPath === undefined || pExpandedPath === gExpandedPath;
      }
      if (gTool === "codemode") return false;
      if (supportsPathRules(gTool)) {
        const pPat = pExpandedPath ?? pArg;
        const gPat = gExpandedPath ?? gArg;
        if (pPat === gPat) return true;
        if (!isGlobPattern(gPat) && isGlobPattern(pPat)) {
          try {
            const m = pathGlobMatcher(cwd, gPat);
            return m.valid && m.match(pPat).direct;
          } catch {
            return false;
          }
        }
        return false;
      }
      if (pArg === "**" && commandTools.has(gTool)) return true;
      if (!isGlobPattern(gArg) && isGlobPattern(pArg)) return posix.matchesGlob(gArg, pArg);
      return false;
    };
    const argsCouldOverlap = (
      gTool: string,
      pArg: string | undefined,
      pExpandedPath: string | undefined,
      gArg: string | undefined,
      gExpandedPath: string | undefined,
    ): boolean => {
      if (pArg === undefined || pArg === "" || gArg === undefined || gArg === "") return true;
      if (pArg === gArg) return true;
      if (gTool === "codemode") return false;
      if (supportsPathRules(gTool)) {
        const pPat = pExpandedPath ?? pArg;
        const gPat = gExpandedPath ?? gArg;
        if (pPat === gPat) return true;
        const pGlob = isGlobPattern(pPat);
        const gGlob = isGlobPattern(gPat);
        if (!pGlob && !gGlob) return false;
        if (!pGlob && gGlob) {
          try {
            const m = pathGlobMatcher(cwd, pPat);
            return m.valid && (m.match(gPat).direct || m.match(gPat).linked);
          } catch {
            return true;
          }
        }
        if (pGlob && !gGlob) {
          try {
            const m = pathGlobMatcher(cwd, gPat);
            return m.valid && (m.match(pPat).direct || m.match(pPat).linked);
          } catch {
            return true;
          }
        }
        return true;
      }
      const pGlob = isGlobPattern(pArg);
      const gGlob = isGlobPattern(gArg);
      if (!pGlob && !gGlob) return false;
      if (!pGlob && gGlob) return posix.matchesGlob(pArg, gArg);
      if (pGlob && !gGlob) return posix.matchesGlob(gArg, pArg);
      return true;
    };

    const ruleAndGatesSubsume = (
      p: ProjectToolRuleEntry,
      gTool: string,
      gArg: string | undefined,
      gExpanded: string | undefined,
    ): boolean => {
      if (!toolSubsumes(p.toolPattern, gTool) || !argSubsumes(gTool, p.argPattern, p.expandedPath, gArg, gExpanded)) {
        return false;
      }
      for (const gate of p.gates) {
        if (!toolSubsumes(gate.toolPattern, gTool) || !argSubsumes(gTool, gate.argPattern, gate.expandedPath, gArg, gExpanded)) {
          return false;
        }
      }
      return true;
    };
    const ruleAndGatesCouldOverlap = (
      p: ProjectToolRuleEntry,
      gTool: string,
      gArg: string | undefined,
      gExpanded: string | undefined,
    ): boolean => {
      if (!toolsCouldOverlap(p.toolPattern, gTool) || !argsCouldOverlap(gTool, p.argPattern, p.expandedPath, gArg, gExpanded)) {
        return false;
      }
      for (const gate of p.gates) {
        if (!toolsCouldOverlap(gate.toolPattern, gTool) || !argsCouldOverlap(gTool, gate.argPattern, gate.expandedPath, gArg, gExpanded)) {
          return false;
        }
      }
      return true;
    };
    const projectPreservesGlobalToolRuleOver = (
      gPattern: string,
      gArg: string | undefined,
      gExpandedPath: string | undefined,
      gTarget: string,
      gSpec: Specificity,
      pTarget: string,
      pSpec: Specificity,
      pOrigin: Origin,
    ): boolean => {
      if (compareSpecificity(gSpec, pSpec) > 0) return false;
      for (const sub of projectReachableToolRules) {
        if (!ruleAndGatesSubsume(sub, gPattern, gArg, gExpandedPath)) continue;
        if (isTargetLooserThan(sub.target, gTarget, reviewerChains, bareChainNames, registryReviewers, (dest) => resolveProjChain(dest, rootRefGroup), resolveGlobalChain, sandboxTargetNames)) {
          continue;
        }
        const subSpec = ruleSpecificity(sub.toolPattern, sub.argPattern);
        if (compareSpecificity(subSpec, gSpec) > 0) continue;
        if (projectRuleShadows(
          { specificity: subSpec, target: sub.target, origin: sub.origin },
          { specificity: pSpec, target: pTarget, origin: pOrigin },
        )) {
          return true;
        }
      }
      return false;
    };

    const isProjectRuleShadowed = (
      pattern: string,
      argPattern: string | undefined,
      expandedPath: string | undefined,
      pTarget: string,
      pSpec: Specificity,
      pOrigin: Origin,
      pIsBuiltinToolEntry: boolean,
    ): boolean =>
      projectReachableToolRules.some((sub) => {
        if (!ruleAndGatesSubsume(sub, pattern, argPattern, expandedPath)) return false;
        if (sub.argPattern !== undefined && sub.argPattern !== "" &&
            supportsPathRules(pattern) &&
            sub.isBuiltinToolEntry !== pIsBuiltinToolEntry) {
          return false;
        }
        return projectRuleShadows(
          { specificity: ruleSpecificity(sub.toolPattern, sub.argPattern), target: sub.target, origin: sub.origin },
          { specificity: pSpec, target: pTarget, origin: pOrigin },
        );
      });

    while (toolQueue.length) {
      const curr = toolQueue.pop()!;
      if (visitedToolGroups.has(curr)) continue;
      const g = groups.get(curr);
      if (!g || g.type !== "tool" || !("tools" in g)) continue;
      visitedToolGroups.add(curr);
      const isInheritedGlobalRoot = rootTool === globalToolEntry && globalToolTargets.has(curr);
      const currOrigin = projectOriginOf(g);
      const currIsBuiltinToolEntry = g === builtinToolEntry;

      for (const [pattern, rule] of g.tools) {
        const isExactPattern = pattern !== "" && !/[*?[\]{}!]/.test(pattern);
        if (typeof rule === "string") {
          if (globalToolEntry && rule === globalToolEntry) continue;
          if (isSameTypeDelegation(rule, "tool", groups)) {
            const nextName = resolveTypeRef(rule, groupNameOf(curr), groups, true);
            if (nextName !== undefined && nextName !== globalToolEntry) toolQueue.push(nextName);
            continue;
          }
          const pSpec = ruleSpecificity(pattern, undefined);
          if (isProjectRuleShadowed(pattern, undefined, undefined, rule, pSpec, currOrigin, currIsBuiltinToolEntry)) {
            continue;
          }
          const effectiveRule = curr !== rootTool && isExactPattern
            ? (projectPolicy.evaluateTarget(rootTool, { tool: pattern, input: toolSampleInput(pattern) }, { referencingGroup: rootRefGroup })?.target ?? rule)
            : rule;
          enqueueToolSandboxComparisons(effectiveRule, rootRefGroup, pattern);
          if (effectiveRule === "deny") continue;
          const globalTarget = isInheritedGlobalRoot
            ? (curr !== rootTool && isExactPattern ? globalPolicy(pattern, toolSampleInput(pattern)) : rule)
            : strictestGlobalToolDecision(
                pattern,
                undefined,
                (gp, ga, ge, gt, gs) => projectPreservesGlobalToolRuleOver(gp, ga, ge, gt, gs, effectiveRule, pSpec, currOrigin),
                (sample, sampleGlobal) => projectCoversExactToolSample(pattern, sample, sampleGlobal),
              );
          if (isTargetLooserThan(effectiveRule, globalTarget, reviewerChains, bareChainNames, registryReviewers, (t) => resolveProjChain(t, rootRefGroup), resolveGlobalChain, sandboxTargetNames)) {
            reasons.push(`tool "${pattern}" loosens global policy ("${formatGlobalTarget(globalTarget)}" -> "${formatProjTarget(effectiveRule, rootRefGroup)}")`);
          }
        } else {
          const pPaths = rule.paths;
          let argIdx = 0;
          for (const [argPattern, target] of rule.raw) {
            const pExpanded = pPaths?.[argIdx]?.[0];
            argIdx++;
            if (globalToolEntry && target === globalToolEntry) continue;
            if (isSameTypeDelegation(target, "tool", groups)) {
              const nextName = resolveTypeRef(target, groupNameOf(curr), groups, true);
              if (nextName !== undefined && nextName !== globalToolEntry) toolQueue.push(nextName);
              continue;
            }
            const pSpec = ruleSpecificity(pattern, argPattern);
            if (isProjectRuleShadowed(pattern, argPattern, pExpanded, target, pSpec, currOrigin, currIsBuiltinToolEntry)) {
              continue;
            }
            const isExactArg = argPattern !== "" && !/[*?[\]{}!]/.test(argPattern);
            const effectiveTarget = curr !== rootTool && isExactPattern && isExactArg
              ? (projectPolicy.evaluateTarget(rootTool, { tool: pattern, input: toolSampleInput(pattern, argPattern) }, { referencingGroup: rootRefGroup })?.target ?? target)
              : target;
            enqueueToolSandboxComparisons(effectiveTarget, rootRefGroup, pattern, argPattern);
            if (effectiveTarget === "deny") continue;
            const globalTarget = isInheritedGlobalRoot
              ? (curr !== rootTool && isExactPattern && isExactArg ? globalPolicy(pattern, toolSampleInput(pattern, argPattern)) : target)
              : strictestGlobalToolDecision(
                  pattern,
                  argPattern,
                  (gp, ga, ge, gt, gs) => projectPreservesGlobalToolRuleOver(gp, ga, ge, gt, gs, effectiveTarget, pSpec, currOrigin),
                  (sample, sampleGlobal) => projectCoversExactToolSample(pattern, sample, sampleGlobal),
                );
            if (isTargetLooserThan(effectiveTarget, globalTarget, reviewerChains, bareChainNames, registryReviewers, (t) => resolveProjChain(t, rootRefGroup), resolveGlobalChain, sandboxTargetNames)) {
              reasons.push(`tool "${pattern}" rule "${argPattern}" loosens global policy ("${formatGlobalTarget(globalTarget)}" -> "${formatProjTarget(effectiveTarget, rootRefGroup)}")`);
            }
          }
        }
      }
    }

    // Compare project's final effective tool policy against every global rule and unmatched default.
    const checkToolSample = (
      sampleTool: string,
      sampleInput: Record<string, unknown>,
      label: string,
      fallbackGlobalTarget?: string,
    ) => {
      const globalEff = fallbackGlobalTarget ?? globalPolicy(sampleTool, sampleInput);
      const projEff = projectPolicy.evaluateTarget(rootTool, { tool: sampleTool, input: sampleInput }, { referencingGroup: rootRefGroup })?.target ?? rootDefaultReview;
      if (isTargetLooserThan(projEff, globalEff, reviewerChains, bareChainNames, registryReviewers, (dest) => resolveProjChain(dest, rootRefGroup), resolveGlobalChain, sandboxTargetNames)) {
        reasons.push(`tool ${label} in "${rootTool}" loosens global policy ("${formatGlobalTarget(globalEff)}" -> "${formatProjTarget(projEff, rootRefGroup)}")`);
        return true;
      }
      if ((globalEff === "sandbox" || globalInherited.groups.get(globalEff)?.type === "sandbox") &&
          (projEff === "sandbox" || sandboxTargetNames.has(projEff))) {
        const gSb = resolveGlobalSandboxTarget(globalEff);
        const pSb = resolveProjectSandboxTarget(projEff, rootRefGroup);
        if (pSb !== undefined) enqueueSandboxComparison(pSb, gSb, rootRefGroup);
        else if (gSb !== undefined) omittedGlobalSandboxes.add(gSb);
      }
      return false;
    };

    // Always verify unmatched fallback tool behavior against global default.
    checkToolSample("__pg_unmatched_tool__", {}, `"**"`);

    const toolMatchesPattern = (tool: string, pat: string): boolean => {
      const norm = pat === "" ? "**" : pat;
      if (norm === "**" || norm === tool) return true;
      return isGlobPattern(norm) && posix.matchesGlob(tool, norm);
    };
    const inputMatchesConstraint = (
      sampleTool: string,
      sampleInput: Record<string, unknown>,
      c: ToolDelegationGate,
    ): boolean => {
      if (c.argPattern === undefined || c.argPattern === "") return true;
      if (sampleTool === "codemode") return sampleInput.code === c.argPattern;
      if (supportsPathRules(sampleTool)) {
        const pathVal = typeof sampleInput.path === "string" ? sampleInput.path : undefined;
        if (pathVal === undefined) return false;
        const pat = c.expandedPath ?? c.argPattern;
        if (!isGlobPattern(pat)) return pathVal === pat;
        try {
          const m = pathGlobMatcher(cwd, pathVal);
          return m.valid && m.match(pat).direct;
        } catch {
          return false;
        }
      }
      if (commandTools.has(sampleTool)) {
        const cmd = typeof sampleInput.command === "string" ? sampleInput.command : undefined;
        if (cmd === undefined) return false;
        return isGlobPattern(c.argPattern) ? posix.matchesGlob(cmd, c.argPattern) : cmd === c.argPattern;
      }
      return true;
    };
    const ruleAndGatesSubsumeConstraints = (
      p: Pick<ProjectToolRuleEntry, "toolPattern" | "argPattern" | "expandedPath" | "gates">,
      gConstraints: readonly ToolDelegationGate[],
      effTool: string,
    ): boolean => {
      const pConstraints: readonly ToolDelegationGate[] = [
        { toolPattern: p.toolPattern, argPattern: p.argPattern, expandedPath: p.expandedPath },
        ...p.gates,
      ];
      for (const pc of pConstraints) {
        if (!gConstraints.some((gc) => toolSubsumes(pc.toolPattern, gc.toolPattern))) return false;
        if (!gConstraints.some((gc) => argSubsumes(effTool, pc.argPattern, pc.expandedPath, gc.argPattern, gc.expandedPath))) return false;
      }
      return true;
    };
    const ruleAndGatesCouldOverlapConstraints = (
      p: ProjectToolRuleEntry,
      gConstraints: readonly ToolDelegationGate[],
    ): boolean => {
      for (const gc of gConstraints) {
        if (!ruleAndGatesCouldOverlap(p, gc.toolPattern, gc.argPattern, gc.expandedPath)) return false;
      }
      return true;
    };

    for (const gEntry of globalReachableToolRules) {
      const { toolPattern: gPattern, argPattern: gArg, expandedPath, target: t, gates: gGates } = gEntry;
      const gConstraints: readonly ToolDelegationGate[] = [
        { toolPattern: gPattern, argPattern: gArg, expandedPath },
        ...gGates,
      ];

      // Determine the narrowest tool pattern across the global rule and its delegation gates.
      let narrowestToolPattern = gPattern;
      let narrowestToolSpec = ruleSpecificity(gPattern, undefined);
      let constraintsSatisfiable = true;
      for (let i = 0; i < gConstraints.length; i++) {
        const ci = gConstraints[i]!;
        const ciToolSpec = ruleSpecificity(ci.toolPattern, undefined);
        if (compareSpecificity(ciToolSpec, narrowestToolSpec) < 0) {
          narrowestToolSpec = ciToolSpec;
          narrowestToolPattern = ci.toolPattern;
        }
        for (let j = i + 1; j < gConstraints.length; j++) {
          const cj = gConstraints[j]!;
          if (!toolsCouldOverlap(ci.toolPattern, cj.toolPattern)) {
            constraintsSatisfiable = false;
            break;
          }
        }
        if (!constraintsSatisfiable) break;
      }
      if (!constraintsSatisfiable) continue;
      for (let i = 0; i < gConstraints.length; i++) {
        const ci = gConstraints[i]!;
        for (let j = i + 1; j < gConstraints.length; j++) {
          const cj = gConstraints[j]!;
          if (!argsCouldOverlap(narrowestToolPattern, ci.argPattern, ci.expandedPath, cj.argPattern, cj.expandedPath)) {
            constraintsSatisfiable = false;
            break;
          }
        }
        if (!constraintsSatisfiable) break;
      }
      if (!constraintsSatisfiable) continue;

      const gSpec = ruleSpecificity(gPattern, gArg);
      const isShadowedInGlobal = globalReachableToolRules.some((other) => {
        if (other === gEntry) return false;
        if (!ruleAndGatesSubsumeConstraints(other, gConstraints, narrowestToolPattern)) return false;
        if (other.argPattern !== undefined && other.argPattern !== "" &&
            supportsPathRules(narrowestToolPattern) &&
            other.isBuiltinToolEntry !== gEntry.isBuiltinToolEntry) {
          return false;
        }
        return globalRuleShadows(
          { specificity: ruleSpecificity(other.toolPattern, other.argPattern), target: other.target, origin: other.origin },
          { specificity: gSpec, target: t, origin: gEntry.origin },
        );
      });
      if (isShadowedInGlobal) continue;

      const label = gArg !== undefined ? `"${gPattern || "**"}" rule "${gArg}"` : `"${gPattern || "**"}"`;

      // Structural subsumption check: verify whether the project's reachable tool rules provably
      // subsume this global rule (under its delegation gates) without any overlapping looser rule
      // or unmatched fallback loosening it.
      let flagged = false;
      if (t !== "allow") {
        let bestSubSpec: Specificity | undefined;
        const matchingStrictSubsumers: { rule: ProjectToolRuleEntry; spec: Specificity }[] = [];
        let hasAnySubsumer = false;
        const gIsSandbox = t === "sandbox" || globalInherited.groups.get(t)?.type === "sandbox";
        for (const p of projectReachableToolRules) {
          if (!ruleAndGatesSubsumeConstraints(p, gConstraints, narrowestToolPattern)) {
            continue;
          }
          hasAnySubsumer = true;
          if (!isTargetLooserThan(p.target, t, reviewerChains, bareChainNames, registryReviewers, (dest) => resolveProjChain(dest, rootRefGroup), resolveGlobalChain, sandboxTargetNames)) {
            const pSpec = ruleSpecificity(p.toolPattern, p.argPattern);
            matchingStrictSubsumers.push({ rule: p, spec: pSpec });
            if (bestSubSpec === undefined || compareSpecificity(pSpec, bestSubSpec) < 0) {
              bestSubSpec = pSpec;
            }
            if (gIsSandbox && (p.target === "sandbox" || sandboxTargetNames.has(p.target))) {
              const gSb = resolveGlobalSandboxTarget(t);
              const pSb = resolveProjectSandboxTarget(p.target, rootRefGroup);
              if (pSb !== undefined) enqueueSandboxComparison(pSb, gSb, rootRefGroup);
              else if (gSb !== undefined) omittedGlobalSandboxes.add(gSb);
            }
          }
        }
        for (const p of projectReachableToolRules) {
          if (!ruleAndGatesCouldOverlapConstraints(p, gConstraints)) {
            continue;
          }
          if (!isTargetLooserThan(p.target, t, reviewerChains, bareChainNames, registryReviewers, (dest) => resolveProjChain(dest, rootRefGroup), resolveGlobalChain, sandboxTargetNames)) {
            continue;
          }
          const pSpec = ruleSpecificity(p.toolPattern, p.argPattern);
          if (isProjectRuleShadowed(p.toolPattern, p.argPattern, p.expandedPath, p.target, pSpec, p.origin, p.isBuiltinToolEntry)) {
            continue;
          }
          if (bestSubSpec !== undefined) {
            if (compareSpecificity(pSpec, bestSubSpec) > 0) continue;
            if (p.fromGlobalBaseline) continue;
            if (compareSpecificity(pSpec, gSpec) === 0 &&
                matchingStrictSubsumers.some(({ rule: sub, spec: subSpec }) =>
                  compareSpecificity(subSpec, gSpec) <= 0 &&
                  projectRuleShadows(
                    { specificity: subSpec, target: sub.target, origin: sub.origin },
                    { specificity: pSpec, target: p.target, origin: p.origin },
                  )
                )) {
              continue;
            }
          }
          if (compareSpecificity(pSpec, gSpec) < 0) {
            if (p.fromGlobalBaseline) continue;
            const globalForP = strictestGlobalToolDecision(
              p.toolPattern,
              p.argPattern,
              (gp, ga, ge, gt, gs) => projectPreservesGlobalToolRuleOver(gp, ga, ge, gt, gs, p.target, pSpec, p.origin),
              (sample, sampleGlobal) => projectCoversExactToolSample(p.toolPattern, sample, sampleGlobal),
            );
            if (!isTargetLooserThan(p.target, globalForP, reviewerChains, bareChainNames, registryReviewers, (dest) => resolveProjChain(dest, rootRefGroup), resolveGlobalChain, sandboxTargetNames)) {
              continue;
            }
          }
          reasons.push(`tool ${label} in "${rootTool}" loosens global policy ("${formatGlobalTarget(t)}" -> "${formatProjTarget(p.target, rootRefGroup)}")`);
          flagged = true;
          break;
        }
        if (!flagged && bestSubSpec === undefined && !hasAnySubsumer &&
            isTargetLooserThan(rootDefaultReview, t, reviewerChains, bareChainNames, registryReviewers, (dest) => resolveProjChain(dest, rootRefGroup), resolveGlobalChain, sandboxTargetNames)) {
          reasons.push(`tool ${label} in "${rootTool}" loosens global policy ("${formatGlobalTarget(t)}" -> "${formatProjTarget(rootDefaultReview, rootRefGroup)}")`);
          flagged = true;
        }
      }
      if (flagged) continue;

      const rawSampleTools = narrowestToolPattern === "" || narrowestToolPattern === "**"
        ? ["__pg_tool_a__", "__pg_tool_b__"]
        : (/[*?[\]{}!]/.test(narrowestToolPattern) ? samplesFromGlob(narrowestToolPattern) : [narrowestToolPattern]);
      const sampleTools = gGates.length === 0
        ? rawSampleTools
        : rawSampleTools.filter((tool) => gConstraints.every((c) => toolMatchesPattern(tool, c.toolPattern)));

      if (!sampleTools.length) {
        if (gGates.length === 0) {
          checkToolSample("__pg_unmatched_tool__", {}, label, t);
        }
        continue;
      }
      for (const sampleTool of sampleTools) {
        let narrowestArgConstraint: ToolDelegationGate = gConstraints[0]!;
        let narrowestArgSpec = ruleSpecificity(sampleTool, narrowestArgConstraint.argPattern);
        for (let i = 1; i < gConstraints.length; i++) {
          const c = gConstraints[i]!;
          const cSpec = ruleSpecificity(sampleTool, c.argPattern);
          if (compareSpecificity(cSpec, narrowestArgSpec) < 0) {
            narrowestArgSpec = cSpec;
            narrowestArgConstraint = c;
          }
        }
        const rawInputs = toolSampleInputs(sampleTool, narrowestArgConstraint.argPattern, narrowestArgConstraint.expandedPath);
        const inputs = gGates.length === 0
          ? rawInputs
          : rawInputs.filter((inp) => gConstraints.every((c) => inputMatchesConstraint(sampleTool, inp, c)));
        if (!inputs.length) {
          if (gGates.length === 0 && checkToolSample(sampleTool, {}, label, t)) {
            flagged = true;
            break;
          }
          continue;
        }
        for (const sampleInput of inputs) {
          if (checkToolSample(sampleTool, sampleInput, label)) {
            flagged = true;
            break;
          }
        }
        if (flagged) break;
      }
    }
  }

  // 5. Sandbox rules
  if (projectDefaultSandboxEntry !== undefined) {
    enqueueSandboxComparison(projectDefaultSandboxEntry, globalSandboxEntry, projectDefaultGroup);
  } else if (globalSandboxEntry !== undefined) {
    omittedGlobalSandboxes.add(globalSandboxEntry);
  }
  for (const groupName of projectGroupNames) {
    const sbTargetId = `${groupName}.sandbox`;
    if (groups.get(sbTargetId)?.type === "sandbox") {
      enqueueSandboxComparison(sbTargetId, globalSandboxEntry, groupName);
    }
  }

  const globalSandboxBaselineCache = new Map<string, { targets: Set<string>; policy: InternalSandboxPolicy }>();
  const getGlobalSandboxBaseline = (baselineTarget: string) => {
    let cached = globalSandboxBaselineCache.get(baselineTarget);
    if (!cached) {
      cached = {
        targets: collectReachableGlobalTargets(baselineTarget, "sandbox", globalDefaultGroup),
        policy: globalPolicy._sandboxTargetInternal(baselineTarget, undefined, { referencingGroup: globalDefaultGroup }),
      };
      globalSandboxBaselineCache.set(baselineTarget, cached);
    }
    return cached;
  };

  for (const omittedBaseline of omittedGlobalSandboxes) {
    const { targets: baselineTargets } = getGlobalSandboxBaseline(omittedBaseline);
    let omittedStricter = isTargetLooserThan(
      projectDefaultReview,
      defaultReviewTarget,
      reviewerChains,
      bareChainNames,
      registryReviewers,
      (dest) => resolveProjChain(dest, projectDefaultGroup),
      resolveGlobalChain,
      sandboxTargetNames,
    );
    if (!omittedStricter) {
      for (const gName of baselineTargets) {
        const gg = globalInherited.groups.get(gName) as SandboxGroup | undefined;
        if (!gg) continue;
        if (gg.unixSocketsWildcard !== undefined &&
            isTargetLooserThan(projectDefaultReview, gg.unixSocketsWildcard, reviewerChains, bareChainNames, registryReviewers, (dest) => resolveProjChain(dest, projectDefaultGroup), resolveGlobalChain, sandboxTargetNames)) {
          omittedStricter = true;
          break;
        }
        for (const kind of resources) {
          for (const [, gTarget] of gg.sandbox[kind]) {
            if (isSameTypeDelegation(gTarget, "sandbox", globalInherited.groups)) continue;
            if (kind === "filesystem") {
              const gPair = gTarget === "denyWrite" ? { read: "allow", write: "deny" }
                : gTarget === "allowRead" ? { read: "allow", write: defaultReviewTarget }
                  : { read: gTarget, write: gTarget };
              if (isTargetLooserThan(projectDefaultReview, gPair.read, reviewerChains, bareChainNames, registryReviewers, (dest) => resolveProjChain(dest, projectDefaultGroup), resolveGlobalChain, sandboxTargetNames) ||
                  isTargetLooserThan(projectDefaultReview, gPair.write, reviewerChains, bareChainNames, registryReviewers, (dest) => resolveProjChain(dest, projectDefaultGroup), resolveGlobalChain, sandboxTargetNames)) {
                omittedStricter = true;
                break;
              }
            } else if (isTargetLooserThan(projectDefaultReview, gTarget, reviewerChains, bareChainNames, registryReviewers, (dest) => resolveProjChain(dest, projectDefaultGroup), resolveGlobalChain, sandboxTargetNames)) {
              omittedStricter = true;
              break;
            }
          }
          if (omittedStricter) break;
        }
        if (omittedStricter) break;
      }
    }
    if (omittedStricter) {
      reasons.push(`defaultGroup "${projectDefaultGroup}" omits global sandbox "${omittedBaseline}"`);
    }
  }

  const compareProjectSandboxAgainstGlobal = (
    projectSandboxTarget: string,
    globalBaselineSandboxTarget: string | undefined,
    projectRefGroup: string,
  ) => {
    if (projectSandboxTarget === globalBaselineSandboxTarget && projectRefGroup === globalDefaultGroup) return;
    const baseline = globalBaselineSandboxTarget !== undefined ? getGlobalSandboxBaseline(globalBaselineSandboxTarget) : undefined;
    const globalSandboxTargets = baseline?.targets ?? new Set<string>();
    const globalSandbox = baseline?.policy;
    const globalBaselineLabel = globalBaselineSandboxTarget ?? "empty sandbox";
    const projectSandbox = projectPolicy._sandboxTargetInternal(projectSandboxTarget, undefined, { referencingGroup: projectRefGroup });

    const visitedSandboxGroups = new Set<string>();
    const visitedProjectNodes = new Set<string>();
    const sandboxQueue = [projectSandboxTarget];
    while (sandboxQueue.length) {
      const curr = sandboxQueue.pop()!;
      if (visitedProjectNodes.has(curr)) continue;
      const g = groups.get(curr);
      if (!g || (g.type !== "sandbox" && !isCustomGroup(g))) continue;
      visitedProjectNodes.add(curr);
      if (g.type === "sandbox") visitedSandboxGroups.add(curr);
      for (const ref of groupReferences(g, reviewerChains, bareChainNames)) {
        const resolved = resolveTypeRef(ref, projectRefGroup, groups, projectGroupNames.has(projectRefGroup));
        if (!resolved) continue;
        const next = groups.get(resolved);
        if (next && (next.type === "sandbox" || isCustomGroup(next))) {
          sandboxQueue.push(resolved);
        }
      }
    }

    const stricterGlobalDecision = (current: string, candidate: string): string =>
      isTargetLooserThan(current, candidate, reviewerChains, bareChainNames, registryReviewers, resolveGlobalChain, resolveGlobalChain, sandboxTargetNames)
        ? candidate
        : current;

    const unpreservedCustomGlobalSandboxes = (kind: "network" | "unauthenticatedSocksProxy"): SandboxPolicy[] => {
      const globalCustomRoutes = collectGuardedCustomRoutes(
        globalBaselineSandboxTarget,
        kind,
        globalDefaultGroup,
        globalInherited.groups,
        false,
        globalInherited.reviewerChains,
        globalBareChainNames,
      );
      if (!globalCustomRoutes.length) return [];
      const projectCustomRoutes = collectGuardedCustomRoutes(
        projectSandboxTarget,
        kind,
        projectRefGroup,
        groups,
        projectGroupNames.has(projectRefGroup),
        reviewerChains,
        bareChainNames,
      );
      const globalRoutes = collectCustomReachedSandboxes(
        globalBaselineSandboxTarget,
        kind,
        globalDefaultGroup,
        globalInherited.groups,
        false,
        globalInherited.reviewerChains,
        globalBareChainNames,
      );
      const projectRoutes = globalRoutes.length
        ? collectCustomReachedSandboxes(
          projectSandboxTarget,
          kind,
          projectRefGroup,
          groups,
          projectGroupNames.has(projectRefGroup),
          reviewerChains,
          bareChainNames,
        )
        : [];
      const identicalResolutionCache = new Map<string, boolean>();
      const resolvesIdentically = (customTarget: string): boolean => {
        let cached = identicalResolutionCache.get(customTarget);
        if (cached === undefined) {
          cached = customRouteResolvesIdentically(customTarget, kind, projectRefGroup, globalDefaultGroup);
          identicalResolutionCache.set(customTarget, cached);
        }
        return cached;
      };
      const globalDirectGuards = collectDirectSandboxGuards(
        globalBaselineSandboxTarget,
        kind,
        globalDefaultGroup,
        globalInherited.groups,
        false,
        globalInherited.reviewerChains,
        globalBareChainNames,
      );
      const projectDirectGuards = collectDirectSandboxGuards(
        projectSandboxTarget,
        kind,
        projectRefGroup,
        groups,
        projectGroupNames.has(projectRefGroup),
        reviewerChains,
        bareChainNames,
      );
      const customRouteSandboxesCache = new Map<string, ReadonlySet<string>>();
      const customRouteSandboxes = (customTarget: string): ReadonlySet<string> => {
        let cached = customRouteSandboxesCache.get(customTarget);
        if (!cached) {
          const reached = new Set<string>();
          const seenNodes = new Set<string>();
          const queue = [customTarget];
          while (queue.length) {
            const curr = queue.pop()!;
            if (seenNodes.has(curr)) continue;
            seenNodes.add(curr);
            const g = globalInherited.groups.get(curr);
            if (!g) continue;
            if (g.type === "sandbox") {
              reached.add(curr);
              for (const dest of (g as SandboxGroup).sandbox[kind].values()) {
                if (isTerminalAction(dest) || isReviewerChainRef(dest, globalInherited.reviewerChains, globalBareChainNames)) continue;
                const resolved = resolveTypeRef(dest, globalDefaultGroup, globalInherited.groups, false);
                if (!resolved) continue;
                const next = globalInherited.groups.get(resolved);
                if (next && (next.type === "sandbox" || isCustomGroup(next))) queue.push(resolved);
              }
            } else if (isCustomGroup(g)) {
              for (const ref of groupReferences(g, globalInherited.reviewerChains, globalBareChainNames)) {
                const resolved = resolveTypeRef(ref, globalDefaultGroup, globalInherited.groups, false);
                if (!resolved) continue;
                const next = globalInherited.groups.get(resolved);
                if (next && (next.type === "sandbox" || isCustomGroup(next))) queue.push(resolved);
              }
            }
          }
          cached = reached;
          customRouteSandboxesCache.set(customTarget, cached);
        }
        return cached;
      };
      const isProjectGuaranteedDeny = (pattern: string | undefined): boolean => {
        let hasCoveringDeny = false;
        for (const pName of visitedSandboxGroups) {
          const pGroup = groups.get(pName) as SandboxGroup | undefined;
          if (!pGroup) continue;
          const pGuards = projectDirectGuards.get(pName);
          if (pGuards && pGuards.length > 0 && !pGuards.some((pg) => customRoutePatternsOverlap(kind, pg, pattern))) {
            continue;
          }
          for (const [rulePat, dest] of pGroup.sandbox[kind]) {
            if (isSameTypeDelegation(dest, "sandbox", groups)) continue;
            if (!customRoutePatternsOverlap(kind, rulePat, pattern)) continue;
            if (dest !== "deny") return false;
            if (
              pGuards &&
              pGuards.length > 0 &&
              pGuards.some((pg) => customRoutePatternCovers(kind, narrowCustomRoutePattern(kind, pg, rulePat), pattern))
            ) {
              hasCoveringDeny = true;
            }
          }
        }
        return hasCoveringDeny;
      };
      const projectCanSupersedeCustomTargetRoute = (
        gRoute: GuardedCustomTargetRoute,
        pRoute: GuardedCustomTargetRoute,
      ): boolean => {
        const routeSandboxes = customRouteSandboxes(gRoute.customTarget);
        const gRouteSpec = rulePatternSpecificity(kind, gRoute.edgePattern);
        const pRouteSpec = rulePatternSpecificity(kind, pRoute.edgePattern);
        const routeRetainsSpecificity = compareSpecificity(pRouteSpec, gRouteSpec) <= 0;
        for (const pName of visitedSandboxGroups) {
          const pGuards = projectDirectGuards.get(pName);
          if (routeSandboxes.has(pName) && !(pGuards?.length)) continue;
          const pGroup = groups.get(pName) as SandboxGroup | undefined;
          if (!pGroup) continue;
          const isProjectOwned = projectGroupNames.has(groupNameOf(pName));
          if (!isProjectOwned && routeRetainsSpecificity) {
            const gGuards = globalDirectGuards.get(pName);
            if (
              pGuards &&
              pGuards.length > 0 &&
              gGuards &&
              gGuards.length > 0 &&
              pGuards.every((pg) => gGuards.some((gg) => customRoutePatternCovers(kind, gg, pg)))
            ) {
              continue;
            }
          }
          if (pGuards && pGuards.length > 0 && !pGuards.some((pg) => customRoutePatternsOverlap(kind, pg, gRoute.pattern))) {
            continue;
          }
          for (const [rulePat, dest] of pGroup.sandbox[kind]) {
            if (dest === "deny") continue;
            if (isSameTypeDelegation(dest, "sandbox", groups)) continue;
            if (!customRoutePatternsOverlap(kind, rulePat, gRoute.pattern)) continue;
            if (!isTerminalAction(dest) && !isReviewerChainRef(dest, reviewerChains, bareChainNames)) {
              const resolvedDest = resolveTypeRef(dest, projectRefGroup, groups, projectGroupNames.has(projectRefGroup));
              if (resolvedDest === pRoute.customTarget) continue;
              const resolvedGroup = resolvedDest ? groups.get(resolvedDest) : undefined;
              if (resolvedGroup && isCustomGroup(resolvedGroup)) return true;
              continue;
            }
            const ruleSpec = rulePatternSpecificity(kind, rulePat);
            if (compareSpecificity(ruleSpec, pRouteSpec) <= 0) {
              return true;
            }
          }
        }
        return false;
      };
      for (const gRoute of globalCustomRoutes) {
        const preserved = projectCustomRoutes.some((pRoute) =>
          pRoute.customTarget === gRoute.customTarget &&
          customRoutePatternCovers(kind, pRoute.pattern, gRoute.pattern) &&
          resolvesIdentically(gRoute.customTarget) &&
          !projectCanSupersedeCustomTargetRoute(gRoute, pRoute));
        if (!preserved && !isProjectGuaranteedDeny(gRoute.pattern)) {
          reasons.push(`sandbox.${kind} "${gRoute.pattern || "*"}" loosens global "${globalBaselineLabel}" custom route "${gRoute.customTarget}"`);
        }
      }
      if (!globalRoutes.length) return [];
      const projectCanSupersedeRoute = (gRoute: GuardedCustomRoute, pRoute: GuardedCustomRoute): boolean => {
        const reachedGroup = globalInherited.groups.get(gRoute.reachedSandbox) as SandboxGroup | undefined;
        if (!reachedGroup) return false;
        const routeSandboxes = customRouteSandboxes(gRoute.customTarget);
        const gRouteSpec = rulePatternSpecificity(kind, gRoute.edgePattern);
        const pRouteSpec = rulePatternSpecificity(kind, pRoute.edgePattern);
        const routeRetainsSpecificity = compareSpecificity(pRouteSpec, gRouteSpec) <= 0;
        for (const pName of visitedSandboxGroups) {
          const pGuards = projectDirectGuards.get(pName);
          if (routeSandboxes.has(pName) && !(pGuards?.length)) continue;
          const pGroup = groups.get(pName) as SandboxGroup | undefined;
          if (!pGroup) continue;
          const isProjectOwned = projectGroupNames.has(groupNameOf(pName));
          if (!isProjectOwned && routeRetainsSpecificity) {
            const gGuards = globalDirectGuards.get(pName);
            if (
              pGuards &&
              pGuards.length > 0 &&
              gGuards &&
              gGuards.length > 0 &&
              pGuards.every((pg) => gGuards.some((gg) => customRoutePatternCovers(kind, gg, pg)))
            ) {
              continue;
            }
          }
          if (pGuards && pGuards.length > 0 && !pGuards.some((pg) => customRoutePatternsOverlap(kind, pg, gRoute.pattern))) {
            continue;
          }
          for (const [rulePat, dest] of pGroup.sandbox[kind]) {
            if (dest === "deny") continue;
            if (isSameTypeDelegation(dest, "sandbox", groups)) continue;
            if (!customRoutePatternsOverlap(kind, rulePat, gRoute.pattern)) continue;
            if (!isTerminalAction(dest) && !isReviewerChainRef(dest, reviewerChains, bareChainNames)) {
              const resolvedDest = resolveTypeRef(dest, projectRefGroup, groups, projectGroupNames.has(projectRefGroup));
              if (resolvedDest === pRoute.customTarget) continue;
              const resolvedGroup = resolvedDest ? groups.get(resolvedDest) : undefined;
              if (resolvedGroup && isCustomGroup(resolvedGroup)) {
                for (const [rPat, rDest] of reachedGroup.sandbox[kind]) {
                  if (isSameTypeDelegation(rDest, "sandbox", globalInherited.groups)) continue;
                  if (customRoutePatternsOverlap(kind, rulePat, rPat)) return true;
                }
              }
              continue;
            }
            const ruleSpec = rulePatternSpecificity(kind, rulePat);
            for (const [rPat, rDest] of reachedGroup.sandbox[kind]) {
              if (isSameTypeDelegation(rDest, "sandbox", globalInherited.groups)) continue;
              if (!customRoutePatternsOverlap(kind, rulePat, rPat)) continue;
              if (pGuards && pGuards.length > 0 && !pGuards.some((pg) => customRoutePatternsOverlap(kind, pg, rPat))) {
                continue;
              }
              if (!isTerminalAction(rDest) && !isReviewerChainRef(rDest, globalInherited.reviewerChains, globalBareChainNames)) {
                return true;
              }
              if (!isTargetLooserThan(dest, rDest, reviewerChains, bareChainNames, registryReviewers, (t) => resolveProjChain(t, projectRefGroup), resolveGlobalChain, sandboxTargetNames)) {
                continue;
              }
              if (compareSpecificity(ruleSpec, rulePatternSpecificity(kind, rPat)) <= 0) {
                return true;
              }
            }
          }
        }
        return false;
      };
      const unpreserved = new Set<string>();
      for (const gRoute of globalRoutes) {
        const preserved = projectRoutes.some((pRoute) =>
          pRoute.customTarget === gRoute.customTarget &&
          pRoute.reachedSandbox === gRoute.reachedSandbox &&
          customRoutePatternCovers(kind, pRoute.pattern, gRoute.pattern) &&
          resolvesIdentically(gRoute.customTarget) &&
          !projectCanSupersedeRoute(gRoute, pRoute));
        if (!preserved) {
          unpreserved.add(gRoute.reachedSandbox);
        }
      }
      return [...unpreserved].map((gName) => globalPolicy.sandboxTarget(gName, undefined, { referencingGroup: globalDefaultGroup }));
    };

    const customGlobalNetworkSandboxes = unpreservedCustomGlobalSandboxes("network");
    const customGlobalSocksSandboxes = unpreservedCustomGlobalSandboxes("unauthenticatedSocksProxy");

    const isUnmaterializedReadException = (g: SandboxGroup, pattern: string, target: string) =>
      g === builtinSandboxEntry && isReadOnlyAction(target) && pattern.startsWith("~/") && !isSandboxGlob(pattern) &&
      builtinSandboxEntry.sandbox.filesystem.get(posix.dirname(pattern)) === "deny" &&
      !unaliasedRegularFile(expandHome(pattern));

    const pairFromTarget = (t: string): { read: string; write: string } =>
      t === "denyWrite" ? { read: "allow", write: "deny" }
        : t === "allowRead" ? { read: "allow", write: defaultReviewTarget }
          : { read: t, write: t };

    const isPairLooser = (projPair: { read: string; write: string }, globPair: { read: string; write: string }) =>
      isTargetLooserThan(projPair.read, globPair.read, reviewerChains, bareChainNames, registryReviewers, (t) => resolveProjChain(t, projectRefGroup), resolveGlobalChain, sandboxTargetNames) ||
      isTargetLooserThan(projPair.write, globPair.write, reviewerChains, bareChainNames, registryReviewers, (t) => resolveProjChain(t, projectRefGroup), resolveGlobalChain, sandboxTargetNames);

    // 5a. Network: compare final effective decisions on all project, global, and fresh wildcard remainder hosts.
    const fallbackWildcardNetworkDecision = (
      pattern: string,
      groupMap: ReadonlyMap<string, Group>,
      targetSet: ReadonlySet<string>,
      resolveChainFn: (dest: string) => string | undefined,
    ): string => {
      const suffix = pattern.startsWith("*.") ? pattern.slice(2) : pattern;
      let bestRank = -1;
      let bestTarget: string | undefined;
      let bestOrigin: Origin = builtinOrigin;
      const consider = (rank: number, dest: string, origin: Origin) => {
        if (isSameTypeDelegation(dest, "sandbox", groupMap)) return;
        if (rank > bestRank) {
          bestRank = rank;
          bestTarget = dest;
          bestOrigin = origin;
        } else if (rank === bestRank && bestTarget !== undefined) {
          if (groupMap === globalInherited.groups) {
            const candidateRule = { specificity: exactSpecificity, target: dest, origin };
            const currentRule = { specificity: exactSpecificity, target: bestTarget, origin: bestOrigin };
            if (globalRuleShadows(candidateRule, currentRule)) {
              bestTarget = dest;
              bestOrigin = origin;
              return;
            }
            if (globalRuleShadows(currentRule, candidateRule)) return;
          }
          if (isTargetLooserThan(bestTarget, dest, reviewerChains, bareChainNames, registryReviewers, resolveChainFn, resolveChainFn, sandboxTargetNames)) {
            bestTarget = dest;
            bestOrigin = origin;
          }
        }
      };
      for (const name of targetSet) {
        const g = groupMap.get(name) as SandboxGroup | undefined;
        if (!g) continue;
        const gOrigin = globalOriginOf(g);
        for (const [rulePat, dest] of g.sandbox.network) {
          if (rulePat === "" || rulePat === "*") {
            consider(0, dest, gOrigin);
          } else if (rulePat === pattern) {
            consider(suffix.length + 1, dest, gOrigin);
          } else if (rulePat.startsWith("*.")) {
            const ruleSuffix = rulePat.slice(2);
            if (suffix.endsWith(`.${ruleSuffix}`)) {
              consider(ruleSuffix.length + 1, dest, gOrigin);
            }
          }
        }
      }
      return bestTarget ?? resolveChainFn("review") ?? defaultReviewTarget;
    };

    const networkPatterns = new Set<string>([""]);
    for (const pName of visitedSandboxGroups) {
      const g = groups.get(pName) as SandboxGroup | undefined;
      if (!g) continue;
      for (const pattern of g.sandbox.network.keys()) networkPatterns.add(pattern);
    }
    for (const gName of globalSandboxTargets) {
      const g = globalInherited.groups.get(gName) as SandboxGroup | undefined;
      if (!g) continue;
      for (const pattern of g.sandbox.network.keys()) networkPatterns.add(pattern);
    }
    for (const probe of networkProbeHosts(networkPatterns)) {
      const { pattern } = probe;
      let projDec: string;
      let globDec: string;
      if (probe.unprobeable) {
        projDec = fallbackWildcardNetworkDecision(pattern, groups, visitedSandboxGroups, (t) => resolveProjChain(t, projectRefGroup));
        globDec = globalSandbox
          ? fallbackWildcardNetworkDecision(pattern, globalInherited.groups, globalSandboxTargets, resolveGlobalChain)
          : defaultReviewTarget;
      } else {
        const host = probe.host;
        projDec = projectSandbox.domain(host);
        globDec = globalSandbox ? globalSandbox.domain(host) : defaultReviewTarget;
        for (const customSb of customGlobalNetworkSandboxes) {
          globDec = stricterGlobalDecision(globDec, customSb.domain(host));
        }
      }
      if (isTargetLooserThan(projDec, globDec, reviewerChains, bareChainNames, registryReviewers, (t) => resolveProjChain(t, projectRefGroup), resolveGlobalChain, sandboxTargetNames)) {
        reasons.push(`sandbox.network "${pattern || "*"}" loosens global "${globalBaselineLabel}" ("${formatGlobalTarget(globDec)}" -> "${formatProjTarget(projDec, projectRefGroup)}")`);
      }
    }

    // 5b. Unauthenticated SOCKS proxy: evaluate actual effective decisions on exact, wildcard, glob, and intersection endpoints.
    const projectRefReview = resolveProjChain("review", projectRefGroup) ?? defaultReviewTarget;
    const evalSocks = (sp: SandboxPolicy | undefined, endpoint: string, fallback: string): string => {
      if (!sp) return fallback;
      const fn = sp.unauthenticatedSocksEndpointDecision(true);
      if (!fn) return fallback;
      return fn(endpoint).action;
    };
    const projSocksPatterns = new Set<string>();
    for (const pName of visitedSandboxGroups) {
      const g = groups.get(pName) as SandboxGroup | undefined;
      if (!g) continue;
      for (const pattern of g.sandbox.unauthenticatedSocksProxy.keys()) projSocksPatterns.add(pattern);
    }
    const globSocksPatterns = new Set<string>();
    for (const gName of globalSandboxTargets) {
      const g = globalInherited.groups.get(gName) as SandboxGroup | undefined;
      if (!g) continue;
      for (const pattern of g.sandbox.unauthenticatedSocksProxy.keys()) globSocksPatterns.add(pattern);
    }
    for (const endpoint of socksWitnessEndpoints(projSocksPatterns, globSocksPatterns)) {
      const projDec = evalSocks(projectSandbox, endpoint, projectRefReview);
      let globDec = evalSocks(globalSandbox, endpoint, defaultReviewTarget);
      for (const customSb of customGlobalSocksSandboxes) {
        globDec = stricterGlobalDecision(globDec, evalSocks(customSb, endpoint, defaultReviewTarget));
      }
      if (isTargetLooserThan(projDec, globDec, reviewerChains, bareChainNames, registryReviewers, (t) => resolveProjChain(t, projectRefGroup), resolveGlobalChain, sandboxTargetNames)) {
        reasons.push(`sandbox.unauthenticatedSocksProxy "${endpoint}" loosens global "${globalBaselineLabel}" ("${formatGlobalTarget(globDec)}" -> "${formatProjTarget(projDec, projectRefGroup)}")`);
      }
    }

    // 5c. Unix sockets: evaluate actual effective decisions on all project, global, subtree, and catch-all socket paths.
    const unixSocketPatterns = new Set<string>(["*"]);
    const addUnixSocketPatterns = (groupMap: ReadonlyMap<string, Group>, targetSet: Iterable<string>) => {
      for (const name of targetSet) {
        const g = groupMap.get(name) as SandboxGroup | undefined;
        if (!g) continue;
        if (g.unixSocketsWildcard !== undefined) unixSocketPatterns.add("*");
        for (const pattern of g.sandbox.unixSockets.keys()) {
          if (g === builtinSandboxEntry && environmentVariablePattern.test(pattern)) continue;
          unixSocketPatterns.add(pattern);
        }
      }
    };
    addUnixSocketPatterns(groups, visitedSandboxGroups);
    addUnixSocketPatterns(globalInherited.groups, globalSandboxTargets);
    for (const sampleSock of unixSocketSamples(unixSocketPatterns, cwd)) {
      const projDec = projectSandbox.unixSocket(sampleSock);
      const globDec = globalSandbox ? globalSandbox.unixSocket(sampleSock) : defaultReviewTarget;
      if (isTargetLooserThan(projDec, globDec, reviewerChains, bareChainNames, registryReviewers, (t) => resolveProjChain(t, projectRefGroup), resolveGlobalChain, sandboxTargetNames)) {
        reasons.push(`sandbox.unixSockets "${sampleSock}" loosens global "${globalBaselineLabel}" ("${formatGlobalTarget(globDec)}" -> "${formatProjTarget(projDec, projectRefGroup)}")`);
      }
    }
    for (const pattern of builtinSandboxEntry.sandbox.unixSockets.keys()) {
      if (!environmentVariablePattern.test(pattern)) continue;
      const projDec = projectSandbox._inspectUnixSockets(pattern).target;
      const globDec = globalSandbox ? globalSandbox._inspectUnixSockets(pattern).target : defaultReviewTarget;
      if (isTargetLooserThan(projDec, globDec, reviewerChains, bareChainNames, registryReviewers, (t) => resolveProjChain(t, projectRefGroup), resolveGlobalChain, sandboxTargetNames)) {
        reasons.push(`sandbox.unixSockets "${pattern}" loosens global "${globalBaselineLabel}" ("${formatGlobalTarget(globDec)}" -> "${formatProjTarget(projDec, projectRefGroup)}")`);
      }
      const variable = environmentVariablePattern.exec(pattern)?.[1];
      const envPath = variable ? process.env[variable] : undefined;
      if (!envPath || !isAbsolute(envPath) || envPath === "/" || filesystemPattern(envPath) !== envPath) continue;
      try {
        const stat = lstatSync(envPath);
        if (!stat.isSocket() || stat.nlink !== 1 || !unaliasedPath(envPath)) continue;
      } catch { continue; }
      const projActiveDec = projectSandbox._inspectUnixSockets(envPath).target;
      const globActiveDec = globalSandbox ? globalSandbox._inspectUnixSockets(envPath).target : defaultReviewTarget;
      if (isTargetLooserThan(projActiveDec, globActiveDec, reviewerChains, bareChainNames, registryReviewers, (t) => resolveProjChain(t, projectRefGroup), resolveGlobalChain, sandboxTargetNames)) {
        reasons.push(`sandbox.unixSockets "${envPath}" loosens global "${globalBaselineLabel}" ("${formatGlobalTarget(globActiveDec)}" -> "${formatProjTarget(projActiveDec, projectRefGroup)}")`);
      }
    }

    // 5d. Filesystem: compare final effective read/write decisions across literal paths, globs, and descendant glob restrictions.
    const projectGlobRuleMap = new Map(projectSandbox.filesystemGlobRules().map((r) => [r.pattern, r]));
    const globalGlobRuleMap = new Map(globalSandbox ? globalSandbox.filesystemGlobRules().map((r) => [r.pattern, r]) : []);

    const globMayDeferWriteIn = (
      pAbs: string,
      groupMap: ReadonlyMap<string, Group>,
      targetSet: Iterable<string>,
    ): boolean => {
      const checkDelegatedGroup = (startName: string): boolean => {
        const visited = new Set<string>();
        const queue = [startName];
        while (queue.length) {
          const name = queue.pop()!;
          if (visited.has(name)) continue;
          visited.add(name);
          const sg = groupMap.get(name) as SandboxGroup | undefined;
          if (!sg || sg.type !== "sandbox") continue;
          for (const [pat, dest] of sg.sandbox.filesystem) {
            const matchesExact = pat === "" || (() => {
              const info = resolveFilesystemRulePatternForComparison(pat);
              return info !== undefined && !info.literalOnly && isSandboxGlob(info.pattern) &&
                resolvePath(cwd, expandHome(info.pattern)) === pAbs;
            })();
            if (!matchesExact) continue;
            if (dest === "allowRead") return true;
            if (isSameTypeDelegation(dest, "sandbox", groupMap)) {
              const nextName = resolveTypeRef(dest, groupNameOf(name), groupMap, true);
              if (nextName !== undefined) queue.push(nextName);
              continue;
            }
            const resolved = resolveTypeRef(dest, groupNameOf(name), groupMap, true);
            const destGroup = resolved !== undefined ? groupMap.get(resolved) : undefined;
            if (destGroup && isCustomGroup(destGroup)) return true;
          }
        }
        return false;
      };
      for (const name of targetSet) {
        const g = groupMap.get(name) as SandboxGroup | undefined;
        if (!g) continue;
        for (const [pat, dest] of g.sandbox.filesystem) {
          const info = resolveFilesystemRulePatternForComparison(pat);
          if (!info || info.literalOnly || !isSandboxGlob(info.pattern)) continue;
          if (resolvePath(cwd, expandHome(info.pattern)) !== pAbs) continue;
          if (dest === "allowRead") return true;
          if (isSameTypeDelegation(dest, "sandbox", groupMap)) {
            const nextName = resolveTypeRef(dest, groupNameOf(name), groupMap, true);
            if (nextName !== undefined && checkDelegatedGroup(nextName)) return true;
            continue;
          }
          const resolved = resolveTypeRef(dest, groupNameOf(name), groupMap, true);
          const destGroup = resolved !== undefined ? groupMap.get(resolved) : undefined;
          if (destGroup && isCustomGroup(destGroup)) return true;
        }
      }
      return false;
    };

    const projectGlobDefinitelyDefersWrite = (pAbs: string): boolean => {
      let sawTerminal = false;
      const checkDelegatedGroup = (startName: string): boolean => {
        const visited = new Set<string>();
        const queue = [startName];
        while (queue.length) {
          const name = queue.pop()!;
          if (visited.has(name)) continue;
          visited.add(name);
          const sg = groups.get(name) as SandboxGroup | undefined;
          if (!sg || sg.type !== "sandbox") continue;
          for (const [pat, dest] of sg.sandbox.filesystem) {
            const matchesExact = pat === "" || (() => {
              const info = resolveFilesystemRulePatternForComparison(pat);
              return info !== undefined && !info.literalOnly && isSandboxGlob(info.pattern) &&
                resolvePath(cwd, expandHome(info.pattern)) === pAbs;
            })();
            if (!matchesExact) continue;
            if (isSameTypeDelegation(dest, "sandbox", groups)) {
              const nextName = resolveTypeRef(dest, groupNameOf(name), groups, true);
              if (nextName !== undefined) queue.push(nextName);
              continue;
            }
            sawTerminal = true;
            if (dest !== "allowRead") return false;
          }
        }
        return true;
      };
      for (const pName of visitedSandboxGroups) {
        const g = groups.get(pName) as SandboxGroup | undefined;
        if (!g) continue;
        for (const [pat, dest] of g.sandbox.filesystem) {
          const info = resolveFilesystemRulePatternForComparison(pat);
          if (!info || info.literalOnly || !isSandboxGlob(info.pattern)) continue;
          if (resolvePath(cwd, expandHome(info.pattern)) !== pAbs) continue;
          if (isSameTypeDelegation(dest, "sandbox", groups)) {
            const nextName = resolveTypeRef(dest, groupNameOf(pName), groups, true);
            if (nextName !== undefined && !checkDelegatedGroup(nextName)) return false;
            continue;
          }
          sawTerminal = true;
          if (dest !== "allowRead") return false;
        }
      }
      return sawTerminal;
    };

    const projectGlobEffectivePair = (pAbs: string): { read: string; write: string } | undefined => {
      const globRule = projectGlobRuleMap.get(pAbs);
      if (!globRule) return undefined;
      if (!projectGlobDefinitelyDefersWrite(pAbs)) {
        return { read: globRule.read, write: globRule.write };
      }
      let bestRank: readonly [number, number, number] | undefined;
      let bestWrites: string[] = [];
      for (const [otherAbs, otherRule] of projectGlobRuleMap) {
        if (otherAbs === pAbs) continue;
        if (!sandboxGlobSubsumes(otherAbs, pAbs)) continue;
        if (globMayDeferWriteIn(otherAbs, groups, visitedSandboxGroups)) continue;
        const rank = globRank(otherAbs);
        const cmp = bestRank === undefined ? -1 : compareSpecificity(rank, bestRank);
        if (cmp < 0) {
          bestRank = rank;
          bestWrites = [otherRule.write];
        } else if (cmp === 0) {
          bestWrites.push(otherRule.write);
        }
      }
      if (!bestWrites.length) {
        return { read: globRule.read, write: globRule.write };
      }
      let resolvedWrite = bestWrites[0]!;
      for (let i = 1; i < bestWrites.length; i++) {
        const cand = bestWrites[i]!;
        if (cand !== resolvedWrite &&
            targetStrictnessPriority(cand, reviewerChains, bareChainNames) <
              targetStrictnessPriority(resolvedWrite, reviewerChains, bareChainNames)) {
          resolvedWrite = cand;
        }
      }
      return { read: globRule.read, write: resolvedWrite };
    };

    const projectRuleEffectivePair = (
      pInfo: ResolvedFsRulePattern,
      rawTarget: string,
    ): { read: string; write: string } => {
      const pPattern = pInfo.pattern;
      if (pPattern === "" || pPattern === "/" || pPattern === "/**") {
        return {
          read: projectSandbox.path(["/"], false, "read"),
          write: projectSandbox.path(["/"], false, "write"),
        };
      }
      if (!pInfo.literalOnly && isSandboxGlob(pPattern)) {
        const pAbs = resolvePath(cwd, expandHome(pPattern));
        const effPair = projectGlobEffectivePair(pAbs);
        if (effPair) return effPair;
        return pairFromTarget(rawTarget);
      }
      const abs = resolvePath(cwd, expandHome(pPattern));
      return {
        read: projectSandbox.path([abs], false, "read"),
        write: projectSandbox.path([abs], false, "write"),
      };
    };

    // Collect resolved project filesystem rules up front for structural glob coverage, Pass A, and overlap checks.
    const projectFsRules: { pattern: string; info: ResolvedFsRulePattern; pair: { read: string; write: string }; fromGlobalBaseline: boolean }[] = [];
    const projectOwnGlobAbs = new Set<string>();
    for (const pName of visitedSandboxGroups) {
      const g = groups.get(pName) as SandboxGroup | undefined;
      if (!g) continue;
      const fromGlobalBaseline = globalSandboxTargets.has(pName);
      for (const [pattern, target] of g.sandbox.filesystem) {
        if (isSameTypeDelegation(target, "sandbox", groups)) continue;
        if (isUnmaterializedReadException(g, pattern, target)) continue;
        const pInfo = resolveFilesystemRulePatternForComparison(pattern);
        if (pInfo === undefined) continue;
        const pPair = projectRuleEffectivePair(pInfo, target);
        projectFsRules.push({ pattern, info: pInfo, pair: pPair, fromGlobalBaseline });
        if (!fromGlobalBaseline && !pInfo.literalOnly && isSandboxGlob(pInfo.pattern)) {
          projectOwnGlobAbs.add(resolvePath(cwd, expandHome(pInfo.pattern)));
        }
      }
    }

    const freshDescendantUnder = (base: string): string | undefined => {
      const maxAttempts = 64;
      let attempts = 0;
      const collidesWithProjectRule = (candidate: string): boolean => {
        for (const pRule of projectFsRules) {
          const pPat = pRule.info.pattern;
          if (pPat === "" || pPat === "/" || pPat === "/**") continue;
          if (!pRule.info.literalOnly && isSandboxGlob(pPat)) {
            const pAbs = resolvePath(cwd, expandHome(pPat));
            if (sandboxGlobMatcher(pAbs).test(candidate)) return true;
          } else {
            const pAbs = resolvePath(cwd, expandHome(pPat));
            if (!isWithin(base, pAbs) && (isWithin(candidate, pAbs) || candidate === pAbs)) return true;
          }
        }
        return false;
      };
      for (let n = 0; attempts < maxAttempts; n++) {
        const candidates = [
          resolvePath(base, `__pg_fs_rem_f_${n}__`),
          resolvePath(base, `__pg_fs_rem_d_${n}__`, `__pg_fs_rem_f_${n}__`),
          resolvePath(base, `__pg_fs_rem_a_${n}__`, `__pg_fs_rem_b_${n}__`, `__pg_fs_rem_f_${n}__`),
        ];
        for (const candidate of candidates) {
          if (attempts >= maxAttempts) return undefined;
          attempts++;
          if (!collidesWithProjectRule(candidate)) return candidate;
        }
      }
      return undefined;
    };

    const projectFallbackPairForGlobBase = (gAbs: string): { read: string; write: string } | undefined => {
      const fresh = freshDescendantUnder(sandboxGlobBase(gAbs));
      if (fresh === undefined) return undefined;
      return {
        read: projectSandbox.path([fresh], false, "read"),
        write: projectSandbox.path([fresh], false, "write"),
      };
    };

    const isStrictLiteralAncestorOf = (pInfo: ResolvedFsRulePattern, base: string): boolean => {
      const pPat = pInfo.pattern;
      if (pPat === "" || pPat === "/" || pPat === "/**") return base !== "/";
      if (!pInfo.literalOnly && isSandboxGlob(pPat)) return false;
      const pAbs = resolvePath(cwd, expandHome(pPat));
      return pAbs !== base && isWithin(base, pAbs);
    };

    const projectPreservesGlobalGlob = (
      gAbs: string,
      gPair: { read: string; write: string },
      gInfo: ResolvedFsRulePattern,
    ): boolean => {
      const pGlobPair = projectGlobEffectivePair(gAbs);
      if (pGlobPair !== undefined && !isPairLooser(pGlobPair, gPair)) {
        return true;
      }
      const gBase = sandboxGlobBase(gAbs);
      const fallbackPair = projectFallbackPairForGlobBase(gAbs);
      if (fallbackPair === undefined || isPairLooser(fallbackPair, gPair)) return false;
      for (const pRule of projectFsRules) {
        if (isStrictLiteralAncestorOf(pRule.info, gBase)) continue;
        if (!filesystemPatternsMayOverlap(cwd, pRule.info, gInfo)) continue;
        if (isPairLooser(pRule.pair, gPair)) return false;
      }
      return true;
    };

    const strictestGlobalFilesystemDecisions = (
      pattern: string,
      pPair: { read: string; write: string },
      pFromGlobalBaseline: boolean,
    ): { read: string; write: string } => {
      if (!globalSandbox) {
        return { read: defaultReviewTarget, write: defaultReviewTarget };
      }
      let strictestRead: string | undefined;
      let strictestWrite: string | undefined;
      const considerSingle = (current: string | undefined, candidate: string): string => {
        if (isSameTypeDelegation(candidate, "sandbox", globalInherited.groups)) return current ?? candidate;
        if (current === undefined) return candidate;
        return isTargetLooserThan(current, candidate, reviewerChains, bareChainNames, registryReviewers, resolveGlobalChain, resolveGlobalChain, sandboxTargetNames)
          ? candidate
          : current;
      };
      const considerRead = (readDec: string) => {
        if (!isSameTypeDelegation(readDec, "sandbox", globalInherited.groups)) {
          strictestRead = considerSingle(strictestRead, readDec);
        }
      };
      const considerWrite = (writeDec: string) => {
        if (!isSameTypeDelegation(writeDec, "sandbox", globalInherited.groups)) {
          strictestWrite = considerSingle(strictestWrite, writeDec);
        }
      };
      const considerPair = (readDec: string, writeDec: string) => {
        considerRead(readDec);
        considerWrite(writeDec);
      };

      const exactGlobMayDeferWrite = (pAbs: string): boolean =>
        globMayDeferWriteIn(pAbs, globalInherited.groups, globalSandboxTargets);

      const projectPreservesStrictDescendantLiteral = (
        gAbs: string,
        gLitPair: { read: string; write: string },
        gPathPair: { read: string; write: string },
        pBase: string,
      ): boolean => {
        const projLitPair = {
          read: projectSandbox.literalPath([gAbs], false, "read"),
          write: projectSandbox.literalPath([gAbs], false, "write"),
        };
        if (isPairLooser(projLitPair, gLitPair)) return false;
        const projPathPair = {
          read: projectSandbox.path([gAbs], false, "read"),
          write: projectSandbox.path([gAbs], false, "write"),
        };
        if (isPairLooser(projPathPair, gPathPair)) return false;
        let coveredByDescendant = false;
        for (const pRule of projectFsRules) {
          const pPat = pRule.info.pattern;
          if (pPat === "" || pPat === "/" || pPat === "/**") continue;
          if (!pRule.info.literalOnly && isSandboxGlob(pPat)) continue;
          const projLitAbs = resolvePath(cwd, expandHome(pPat));
          if (projLitAbs !== pBase && isWithin(projLitAbs, pBase) && (gAbs === projLitAbs || isWithin(gAbs, projLitAbs))) {
            coveredByDescendant = true;
          }
          if (projLitAbs !== gAbs && isWithin(projLitAbs, gAbs)) {
            const subLitPair = {
              read: projectSandbox.literalPath([projLitAbs], false, "read"),
              write: projectSandbox.literalPath([projLitAbs], false, "write"),
            };
            if (isPairLooser(subLitPair, gLitPair)) return false;
          }
        }
        return coveredByDescendant;
      };

      const pInfo = resolveFilesystemRulePatternForComparison(pattern);
      if (pInfo === undefined) {
        return { read: "allow", write: "allow" };
      }
      const resolvedPattern = pInfo.pattern;
      const isCatchAll = resolvedPattern === "" || resolvedPattern === "/" || resolvedPattern === "/**";
      const pGlob = !isCatchAll && !pInfo.literalOnly && isSandboxGlob(resolvedPattern);

      if (!isCatchAll && !pGlob) {
        const resolved = resolvePath(cwd, expandHome(resolvedPattern));
        considerPair(globalSandbox.path([resolved], false, "read"), globalSandbox.path([resolved], false, "write"));
        // Descendant global glob restrictions inside this literal directory: if the project's
        // final effective policy does not preserve an equally strict or stricter rule for that
        // glob, include the global glob's decision so dropping it is caught as loosening.
        for (const gName of globalSandboxTargets) {
          const g = globalInherited.groups.get(gName) as SandboxGroup | undefined;
          if (!g) continue;
          for (const [gPattern, gTarget] of g.sandbox.filesystem) {
            if (isSameTypeDelegation(gTarget, "sandbox", globalInherited.groups)) continue;
            const gInfo = resolveFilesystemRulePatternForComparison(gPattern);
            if (!gInfo || gInfo.literalOnly || !isSandboxGlob(gInfo.pattern)) continue;
            if (!filesystemPatternsMayOverlap(cwd, pInfo, gInfo)) continue;
            const gAbs = resolvePath(cwd, expandHome(gInfo.pattern));
            const gGlob = globalGlobRuleMap.get(gAbs);
            const gGlobPair = gGlob ? { read: gGlob.read, write: gGlob.write } : pairFromTarget(gTarget);
            if (!projectPreservesGlobalGlob(gAbs, gGlobPair, gInfo)) {
              considerPair(gGlobPair.read, gGlobPair.write);
            }
          }
        }
      } else if (pGlob) {
        const pAbs = resolvePath(cwd, expandHome(resolvedPattern));
        const pBase = sandboxGlobBase(pAbs);
        let bestSubsumingRank: readonly [number, number, number] | undefined;
        let bestSubsumingGlobs: Array<[string, { read: string; write: string }]> = [];
        for (const [gAbs, gGlob] of globalGlobRuleMap) {
          if (!sandboxGlobSubsumes(gAbs, pAbs)) continue;
          const rank = globRank(gAbs);
          const cmp = bestSubsumingRank === undefined ? -1 : compareSpecificity(rank, bestSubsumingRank);
          if (cmp < 0) {
            bestSubsumingRank = rank;
            bestSubsumingGlobs = [[gAbs, gGlob]];
          } else if (cmp === 0) {
            bestSubsumingGlobs.push([gAbs, gGlob]);
          }
        }
        const subsumingGlobCoversRead = bestSubsumingGlobs.length > 0;
        const subsumingGlobCoversWrite = bestSubsumingGlobs.length > 0 &&
          bestSubsumingGlobs.every(([gAbs]) => !exactGlobMayDeferWrite(gAbs));
        for (const [, gGlob] of bestSubsumingGlobs) {
          considerPair(gGlob.read, gGlob.write);
        }
        if (!subsumingGlobCoversRead) considerRead(globalSandbox.path([pBase], false, "read"));
        if (!subsumingGlobCoversWrite) considerWrite(globalSandbox.path([pBase], false, "write"));
        for (const gName of globalSandboxTargets) {
          const g = globalInherited.groups.get(gName) as SandboxGroup | undefined;
          if (!g) continue;
          for (const [gPattern, gTarget] of g.sandbox.filesystem) {
            if (isSameTypeDelegation(gTarget, "sandbox", globalInherited.groups)) continue;
            const gInfo = resolveFilesystemRulePatternForComparison(gPattern);
            if (gInfo === undefined) continue;
            const gResolved = gInfo.pattern;
            if (gResolved === "" || gResolved === "/" || gResolved === "/**") continue;
            if (!gInfo.literalOnly && isSandboxGlob(gResolved)) {
              if (filesystemPatternsMayOverlap(cwd, pInfo, gInfo)) {
                const gAbs = resolvePath(cwd, expandHome(gResolved));
                const gGlob = globalGlobRuleMap.get(gAbs);
                const gPair = gGlob ? { read: gGlob.read, write: gGlob.write } : pairFromTarget(gTarget);
                const rankCmp = compareSpecificity(globRank(gAbs), globRank(pAbs));
                if (gAbs !== pAbs && rankCmp <= 0 &&
                    projectPreservesGlobalGlob(gAbs, gPair, gInfo)) {
                  if (rankCmp < 0) continue;
                  const pGlobPair = projectGlobEffectivePair(gAbs);
                  const canBeatOrigin = pFromGlobalBaseline || projectOwnGlobAbs.has(gAbs);
                  const equalRankBeats = (subDec: string, pDec: string, gDec: string): boolean => {
                    if (!isTargetLooserThan(pDec, gDec, reviewerChains, bareChainNames, registryReviewers, (t) => resolveProjChain(t, projectRefGroup), resolveGlobalChain, sandboxTargetNames)) {
                      return true;
                    }
                    const subPrio = targetStrictnessPriority(subDec, reviewerChains, bareChainNames);
                    const pPrio = targetStrictnessPriority(pDec, reviewerChains, bareChainNames);
                    return subPrio < pPrio;
                  };
                  if (canBeatOrigin && pGlobPair !== undefined) {
                    const shadowedBySubsumingGlob = bestSubsumingRank !== undefined &&
                      compareSpecificity(bestSubsumingRank, globRank(gAbs)) < 0;
                    if ((!shadowedBySubsumingGlob || !subsumingGlobCoversRead) && !equalRankBeats(pGlobPair.read, pPair.read, gPair.read)) {
                      considerRead(gPair.read);
                    }
                    if ((!shadowedBySubsumingGlob || !subsumingGlobCoversWrite) && !equalRankBeats(pGlobPair.write, pPair.write, gPair.write)) {
                      considerWrite(gPair.write);
                    }
                    continue;
                  }
                }
                const shadowedBySubsumingGlob = bestSubsumingRank !== undefined &&
                  compareSpecificity(bestSubsumingRank, globRank(gAbs)) < 0;
                if (!shadowedBySubsumingGlob || !subsumingGlobCoversRead) considerRead(gPair.read);
                if (!shadowedBySubsumingGlob || !subsumingGlobCoversWrite) considerWrite(gPair.write);
              }
            } else {
              const gPaths = filesystemPaths(cwd, gResolved);
              const isStrictDescendant = gPaths.some((gp) =>
                (gp !== pBase && isWithin(gp, pBase)) ||
                ((nativePathMatcher(gp)(pBase)?.distance ?? 0) > 0));
              const isAtBase = gPaths.some((gp) =>
                gp === pBase || nativePathMatcher(gp)(pBase)?.distance === 0);
              if ((isStrictDescendant || isAtBase) && filesystemPatternsMayOverlap(cwd, pInfo, gInfo)) {
                const gAbs = resolvePath(cwd, expandHome(gResolved));
                if (isStrictDescendant) {
                  const gPathPair = {
                    read: globalSandbox.path([gAbs], false, "read"),
                    write: globalSandbox.path([gAbs], false, "write"),
                  };
                  considerPair(gPathPair.read, gPathPair.write);
                  const gLitPair = {
                    read: globalSandbox.literalPath([gAbs], false, "read"),
                    write: globalSandbox.literalPath([gAbs], false, "write"),
                  };
                  if (!projectPreservesStrictDescendantLiteral(gAbs, gLitPair, gPathPair, pBase)) {
                    considerPair(gLitPair.read, gLitPair.write);
                  }
                } else {
                  if (!subsumingGlobCoversRead) considerRead(globalSandbox.path([gAbs], false, "read"));
                  if (!subsumingGlobCoversWrite) considerWrite(globalSandbox.path([gAbs], false, "write"));
                }
              }
            }
          }
        }
      } else {
        // Catch-all ("", "/", "/**"): compare root decision here; narrower global rules are checked below.
        considerPair(globalSandbox.path(["/"], false, "read"), globalSandbox.path(["/"], false, "write"));
      }

      return {
        read: strictestRead ?? defaultReviewTarget,
        write: strictestWrite ?? defaultReviewTarget,
      };
    };

    // Pass A: check each project filesystem rule against the strictest global decision it overlaps.
    for (const { pattern, pair: pPair, fromGlobalBaseline } of projectFsRules) {
      if (pPair.read === "deny" && pPair.write === "deny") continue;
      const gPair = strictestGlobalFilesystemDecisions(pattern, pPair, fromGlobalBaseline);
      if (isPairLooser(pPair, gPair)) {
        reasons.push(`sandbox.filesystem "${pattern || "*"}" loosens global "${globalBaselineLabel}" ("${formatGlobalPair(gPair)}" -> "${formatProjPair(pPair, projectRefGroup)}")`);
      }
    }

    // Pass B: evaluate project's final effective filesystem policy against root "/" and every global rule.
    const rootGlobalPair = globalSandbox
      ? { read: globalSandbox.path(["/"], false, "read"), write: globalSandbox.path(["/"], false, "write") }
      : { read: defaultReviewTarget, write: defaultReviewTarget };
    const rootProjPair = {
      read: projectSandbox.path(["/"], false, "read"),
      write: projectSandbox.path(["/"], false, "write"),
    };
    if (isPairLooser(rootProjPair, rootGlobalPair)) {
      reasons.push(`sandbox.filesystem "/" loosens global "${globalBaselineLabel}" ("${formatGlobalPair(rootGlobalPair)}" -> "${formatProjPair(rootProjPair, projectRefGroup)}")`);
    }

    for (const gName of globalSandboxTargets) {
      const gg = globalInherited.groups.get(gName) as SandboxGroup | undefined;
      if (!gg) continue;
      for (const [gPattern, gTarget] of gg.sandbox.filesystem) {
        if (isSameTypeDelegation(gTarget, "sandbox", globalInherited.groups)) continue;
        if (isUnmaterializedReadException(gg, gPattern, gTarget)) continue;
        const gInfo = resolveFilesystemRulePatternForComparison(gPattern);
        if (gInfo === undefined) continue;
        const gResolved = gInfo.pattern;
        if (gResolved === "" || gResolved === "/" || gResolved === "/**") continue;

        if (!gInfo.literalOnly && isSandboxGlob(gResolved)) {
          const gAbs = resolvePath(cwd, expandHome(gResolved));
          const gGlob = globalGlobRuleMap.get(gAbs);
          const gPair = gGlob ? { read: gGlob.read, write: gGlob.write } : pairFromTarget(gTarget);
          if (projectPreservesGlobalGlob(gAbs, gPair, gInfo)) continue;

          // Project did not structurally cover this global glob: check concrete samples,
          // the effective fallback decision for uncovered remainders under the glob base,
          // and any overlapping project rules.
          let loosened = false;
          const samples = samplesFromGlob(gAbs, {
            isPath: true,
            matcher: (candidate) => sandboxGlobMatcher(gAbs).test(candidate),
          });
          for (const sample of samples) {
            const pSamplePair = {
              read: projectSandbox.path([sample], false, "read"),
              write: projectSandbox.path([sample], false, "write"),
            };
            if (isPairLooser(pSamplePair, gPair)) {
              reasons.push(`sandbox.filesystem "${gPattern}" loosens global "${globalBaselineLabel}" ("${formatGlobalPair(gPair)}" -> "${formatProjPair(pSamplePair, projectRefGroup)}")`);
              loosened = true;
              break;
            }
          }
          if (!loosened) {
            const fallbackPair = projectFallbackPairForGlobBase(gAbs);
            if (fallbackPair === undefined) {
              const gBase = sandboxGlobBase(gAbs);
              const basePair = {
                read: projectSandbox.literalPath([gBase], false, "read"),
                write: projectSandbox.literalPath([gBase], false, "write"),
              };
              if (isPairLooser(basePair, gPair)) {
                reasons.push(`sandbox.filesystem "${gPattern}" loosens global "${globalBaselineLabel}" ("${formatGlobalPair(gPair)}" -> "${formatProjPair(basePair, projectRefGroup)}")`);
                loosened = true;
              }
            } else if (isPairLooser(fallbackPair, gPair)) {
              reasons.push(`sandbox.filesystem "${gPattern}" loosens global "${globalBaselineLabel}" ("${formatGlobalPair(gPair)}" -> "${formatProjPair(fallbackPair, projectRefGroup)}")`);
              loosened = true;
            }
          }
          if (!loosened) {
            const gBase = sandboxGlobBase(gAbs);
            for (const pRule of projectFsRules) {
              if (isStrictLiteralAncestorOf(pRule.info, gBase)) continue;
              if (!filesystemPatternsMayOverlap(cwd, pRule.info, gInfo)) continue;
              if (isPairLooser(pRule.pair, gPair)) {
                reasons.push(`sandbox.filesystem "${gPattern}" loosens global "${globalBaselineLabel}" ("${formatGlobalPair(gPair)}" -> "${formatProjPair(pRule.pair, projectRefGroup)}")`);
                break;
              }
            }
          }
        } else {
          const abs = resolvePath(cwd, expandHome(gResolved));
          const gPair = globalSandbox
            ? { read: globalSandbox.path([abs], false, "read"), write: globalSandbox.path([abs], false, "write") }
            : pairFromTarget(gTarget);
          const pPair = {
            read: projectSandbox.path([abs], false, "read"),
            write: projectSandbox.path([abs], false, "write"),
          };
          if (isPairLooser(pPair, gPair)) {
            reasons.push(`sandbox.filesystem "${gPattern}" loosens global "${globalBaselineLabel}" ("${formatGlobalPair(gPair)}" -> "${formatProjPair(pPair, projectRefGroup)}")`);
          }
        }
      }
    }
  };

  for (const [projSb, globBaseline, projRefGroup] of sandboxPairsToCompare) {
    compareProjectSandboxAgainstGlobal(projSb, globBaseline, projRefGroup);
  }

  return { loosens: reasons.length > 0, reasons };
}

function formatRuleSourceLocation(source: RuleSource): string {
  if (source.layer === "default") {
    return "built-in default (no matching rule)";
  }
  const keyText = source.paramKey !== undefined
    ? `${formatSessionRuleToken(source.ruleKey ?? "")}[${JSON.stringify(source.paramKey)}]: ${JSON.stringify(source.rawTarget)}`
    : source.ruleKey !== undefined
      ? `${JSON.stringify(source.ruleKey)}: ${JSON.stringify(source.rawTarget)}`
      : JSON.stringify(source.rawTarget);
  if (source.layer === "session") {
    return `${keyText} in session`;
  }
  const location = source.file !== undefined
    ? (source.line !== undefined ? `${source.file}:${source.line}` : source.file)
    : "extension-registered";
  return `${keyText} in group ${JSON.stringify(source.group)} (${location})`;
}

function formatDecisionLines(decision: ResolvedRuleInspection, indent = "  "): string[] {
  const lines = [`${indent}matched: ${formatRuleSourceLocation(decision.source)}`];
  if (decision.delegatedVia?.length) {
    for (const hop of decision.delegatedVia) {
      lines.push(`${indent}via: ${formatRuleSourceLocation(hop)}`);
    }
  }
  if (decision.clampedFrom) {
    lines.push(`${indent}clamped from: ${decision.clampedFrom.target} (${formatRuleSourceLocation(decision.clampedFrom.source)})`);
  }
  return lines;
}

export function formatPolicyInspection(inspection: PolicyRuleInspection): string {
  if (inspection.kind === "overview") {
    const modes = [
      `tool=${inspection.enforcement.tool ? "enforce" : "yolo"}`,
      `sandbox.filesystem=${inspection.enforcement.filesystem ? "enforce" : "yolo"}`,
      `sandbox.network=${inspection.enforcement.network ? "enforce" : "yolo"}`,
      `userShell=${inspection.enforcement.userShell ? "enforce" : "yolo"}`,
      ...Object.entries(inspection.enforcement.custom).map(([k, v]) => `${k}=${v ? "enforce" : "yolo"}`),
    ];
    return `defaultGroup: ${inspection.defaultGroup}\nenforcement: ${modes.join(", ")}`;
  }
  if (inspection.kind === "scope") {
    const modeText = inspection.scope === "tool"
      ? (inspection.enforcement.tool ? "enforce" : "yolo")
      : `filesystem=${inspection.enforcement.filesystem ? "enforce" : "yolo"}, network=${inspection.enforcement.network ? "enforce" : "yolo"}`;
    const header = `${inspection.scope} (${modeText})${inspection.target ? ` -> ${inspection.target}` : ""}`;
    if (!inspection.source) return header;
    const loc = inspection.source.file !== undefined
      ? (inspection.source.line !== undefined ? `${inspection.source.file}:${inspection.source.line}` : inspection.source.file)
      : inspection.source.layer === "extension" ? "extension-registered" : inspection.source.layer;
    return `${header}\n  defined in group ${JSON.stringify(inspection.source.group)} (${loc})`;
  }
  if (inspection.kind === "tool") {
    const badge = inspection.enforced ? "" : " [YOLO: tool enforcement is off]";
    const subject = inspection.paramPattern !== undefined
      ? `tool ${formatSessionRuleToken(inspection.pattern)} ${formatSessionRuleToken(inspection.paramPattern)}`
      : `tool ${formatSessionRuleToken(inspection.pattern)}`;
    const lines = [`${subject} -> ${inspection.decision.target}${badge}`, ...formatDecisionLines(inspection.decision)];
    if (inspection.hasArgumentRules && inspection.paramPattern === undefined) {
      lines.push(`  note: argument-specific rules exist for ${JSON.stringify(inspection.pattern)}; pass <param-pattern> to inspect them`);
    }
    return lines.join("\n");
  }
  if (inspection.kind === "userShell") {
    const badge = inspection.enforced ? "enforce" : "yolo";
    return [`userShell (${badge}) -> ${inspection.decision.target}`, ...formatDecisionLines(inspection.decision)].join("\n");
  }
  if (inspection.kind === "sandbox.filesystem") {
    const badge = inspection.enforced ? "" : " [YOLO: sandbox.filesystem enforcement is off]";
    const same = inspection.read.target === inspection.write.target &&
      inspection.read.source.layer === inspection.write.source.layer &&
      inspection.read.source.group === inspection.write.source.group &&
      inspection.read.source.ruleKey === inspection.write.source.ruleKey &&
      inspection.read.source.file === inspection.write.source.file &&
      inspection.read.source.line === inspection.write.source.line &&
      inspection.read.clampedFrom?.target === inspection.write.clampedFrom?.target;
    if (same) {
      return [`sandbox.filesystem ${formatSessionRuleToken(inspection.pattern)} -> ${inspection.read.target}${badge}`, ...formatDecisionLines(inspection.read)].join("\n");
    }
    return [
      `sandbox.filesystem ${formatSessionRuleToken(inspection.pattern)}${badge}`,
      `  read -> ${inspection.read.target}`,
      ...formatDecisionLines(inspection.read, "    "),
      `  write -> ${inspection.write.target}`,
      ...formatDecisionLines(inspection.write, "    "),
    ].join("\n");
  }
  if (inspection.kind === "custom") {
    const mode = inspection.enforced ? "enforce" : "yolo";
    const subject = inspection.pattern !== undefined
      ? `${inspection.type} ${formatSessionRuleToken(inspection.pattern)}${inspection.paramPattern !== undefined ? ` ${formatSessionRuleToken(inspection.paramPattern)}` : ""}`
      : inspection.type;
    if (inspection.error) {
      return `${subject} (${mode}): ${inspection.error}`;
    }
    if (inspection.decision) {
      return [`${subject} (${mode}) -> ${inspection.decision.target}`, ...formatDecisionLines(inspection.decision)].join("\n");
    }
    const header = `${subject} (${mode})${inspection.target ? ` -> ${inspection.target}` : ""}`;
    if (!inspection.source) return header;
    const loc = inspection.source.file !== undefined
      ? (inspection.source.line !== undefined ? `${inspection.source.file}:${inspection.source.line}` : inspection.source.file)
      : inspection.source.layer === "extension" ? "extension-registered" : inspection.source.layer;
    return `${header}\n  defined in group ${JSON.stringify(inspection.source.group)} (${loc})`;
  }
  const badge = inspection.enforced ? "" : " [YOLO: sandbox.network enforcement is off]";
  return [`${inspection.kind} ${formatSessionRuleToken(inspection.pattern)} -> ${inspection.decision.target}${badge}`, ...formatDecisionLines(inspection.decision)].join("\n");
}

function buildPolicy(
  cwd: string,
  baseGroupNames: ReadonlySet<string>,
  baseGroups: ReadonlyMap<string, Group>,
  baseReviewerChains: ReadonlyMap<string, CompiledReviewerChain>,
  thirdPartyDigestEntries: readonly [string, unknown][],
  registryTypes: ReadonlyMap<string, PolicyTypeDefinition<any, any>>,
  registryReviewers: ReadonlyMap<string, ReviewerDefinition<any>>,
  global: Config | undefined,
  project: Config | undefined,
  preferProject: boolean,
): InternalPolicy & { approvalTimeoutMs: number } {
  for (const pattern of builtinSandboxEntry.sandbox.filesystem.keys()) {
    if (filesystemEnvPrefixPattern.test(pattern)) {
      resolveOptionalBuiltinFilesystemPattern(pattern);
    }
  }
  const globalReviewerChains = global?.reviewerChains ?? baseReviewerChains;
  const origins = new Map<Group, Origin>();
  for (const group of baseGroups.values()) origins.set(group, builtinOrigin);
  for (const group of global?.groups.values() ?? []) if (!origins.has(group)) origins.set(group, globalOrigin);
  for (const group of project?.groups.values() ?? []) if (!origins.has(group)) origins.set(group, projectOrigin);

  const groups = project?.groups ?? global?.groups ?? baseGroups;
  const reviewerChains: ReadonlyMap<string, CompiledReviewerChain> = project?.reviewerChains ?? globalReviewerChains;

  const globalDefaultGroup = global?.defaultGroup ?? builtinConfig.defaultGroup!;
  const globalGroupNames = new Set<string>([
    ...(global?.groupNames ?? []),
    ...builtinConfig.groupNames,
    ...baseGroupNames,
    globalDefaultGroup,
    defaultConfig.defaultGroup,
    ...[...baseGroups.keys()].map(groupNameOf),
    ...[...(global?.groups.keys() ?? [])].map(groupNameOf),
    ...[...globalReviewerChains.keys()].map(groupNameOf),
  ]);
  const projectGroupNames = new Set<string>(project?.definedGroupNames);
  const resolveGroupType: TypeResolver = (referencingGroup, typeName) => {
    const direct = `${referencingGroup}.${typeName}`;
    if (groups.has(direct)) return direct;
    if (projectGroupNames.has(referencingGroup)) {
      const globalTarget = `${globalDefaultGroup}.${typeName}`;
      if (groups.has(globalTarget)) return globalTarget;
    }
    return undefined;
  };
  const resolveGroupChain: ChainResolver = (referencingGroup, target, ruleOrigin) => {
    if (target.includes(".")) return reviewerChains.has(target) ? target : undefined;
    const direct = `${referencingGroup}.${target}`;
    const globalTarget = `${globalDefaultGroup}.${target}`;
    const builtinTarget = `${defaultConfig.defaultGroup}.${target}`;
    const globalCandidate = reviewerChains.has(globalTarget)
      ? globalTarget
      : reviewerChains.has(builtinTarget)
        ? builtinTarget
        : undefined;
    if (reviewerChains.has(direct)) {
      if (
        !preferProject &&
        ruleOrigin !== undefined &&
        ruleOrigin !== projectOrigin &&
        projectGroupNames.has(referencingGroup) &&
        globalCandidate !== undefined &&
        globalCandidate !== direct &&
        isReviewerChainLoosening(direct, globalCandidate, reviewerChains, registryReviewers)
      ) {
        return globalCandidate;
      }
      return direct;
    }
    return globalCandidate;
  };

  const defaultGroup = project?.defaultGroup ?? global?.defaultGroup ?? builtinConfig.defaultGroup!;
  const defaultReviewChain = resolveGroupChain(defaultGroup, "review", builtinOrigin) ?? `${defaultConfig.defaultGroup}.review`;
  const toolEntry = resolveGroupType(defaultGroup, "tool");
  const userShellEntry = resolveGroupType(defaultGroup, "userShell");
  const sandboxEntry = resolveGroupType(defaultGroup, "sandbox");

  const sandboxTargetNames = new Set<string>();
  const toolTargetNames = new Set<string>();
  const userShellTargetNames = new Set<string>();
  const customTargetMap = new Map<string, string>();
  for (const [name, group] of groups) {
    if (group.type === "sandbox") sandboxTargetNames.add(name);
    else if (group.type === "tool") toolTargetNames.add(name);
    else if (group.type === "userShell") userShellTargetNames.add(name);
    else customTargetMap.set(name, group.type);
  }

  const select = (tool: string, input: Record<string, unknown>) =>
    toolEntry !== undefined
      ? resolveTools(groups, reviewerChains, registryReviewers, toolEntry, tool, input, cwd, origins, preferProject, undefined, registryTypes, resolveGroupType, resolveGroupChain, defaultGroup)
      : { decision: undefined, safetyDeny: false };

  function evaluateToolRaw(tool: string, input: Record<string, unknown>, session?: SessionRules): { target: string; fromSession: boolean } {
    if (session?.tools.length) {
      const override = resolveTools(groups, reviewerChains, registryReviewers, sessionToolGroup(session), tool, input, cwd, origins, preferProject, session, registryTypes, resolveGroupType, resolveGroupChain, defaultGroup);
      if (override.safetyDeny) return { target: "deny", fromSession: true };
      if (override.decision) return { target: override.decision.target, fromSession: true };
    }
    const { decision, safetyDeny } = select(tool, input);
    if (safetyDeny) return { target: "deny", fromSession: false };
    return { target: decision?.target ?? defaultReviewChain, fromSession: false };
  }

  const defaultUserShellTarget = sandboxEntry ?? "sandbox";
  const bareChainNames = bareChainNamesOf(reviewerChains);

  function resolveUserShellTarget(
    dest: string,
    origin: Origin,
    source: RuleSource,
    visited = new Set<string>(),
    delegatedVia: RuleSource[] = [],
  ): { target: string; source: RuleSource; delegatedVia?: readonly RuleSource[] } {
    const resolvedChain = isReviewerChainRef(dest, reviewerChains, bareChainNames)
      ? resolveGroupChain(defaultGroup, dest, origin)
      : undefined;
    if (isAction(dest) || resolvedChain !== undefined) {
      return { target: resolvedChain ?? dest, source, ...(delegatedVia.length ? { delegatedVia } : {}) };
    }
    if (isPolicyType(dest, registryTypes)) {
      const resolved = resolveGroupType(defaultGroup, dest);
      if (resolved !== undefined) {
        const resolvedGroup = groups.get(resolved);
        if (resolvedGroup?.type === "userShell") {
          return resolveUserShellGroup(resolved, visited, [...delegatedVia, source]);
        }
        if (resolvedGroup) {
          return { target: resolved, source, ...(delegatedVia.length ? { delegatedVia } : {}) };
        }
      }
      return { target: dest === "userShell" ? defaultUserShellTarget : dest, source, ...(delegatedVia.length ? { delegatedVia } : {}) };
    }
    const next = groups.get(dest);
    if (!next) {
      return { target: "deny", source, ...(delegatedVia.length ? { delegatedVia } : {}) };
    }
    if (next.type === "userShell") {
      return resolveUserShellGroup(dest, visited, [...delegatedVia, source]);
    }
    return { target: dest, source, ...(delegatedVia.length ? { delegatedVia } : {}) };
  }

  function resolveUserShellGroup(
    entryName: string,
    visited = new Set<string>(),
    delegatedVia: RuleSource[] = [],
  ): { target: string; source: RuleSource; delegatedVia?: readonly RuleSource[] } {
    if (visited.has(entryName)) {
      return { target: "deny", source: defaultRuleSource("userShell", "deny"), ...(delegatedVia.length ? { delegatedVia } : {}) };
    }
    visited.add(entryName);
    const group = groups.get(entryName);
    if (!group || group.type !== "userShell") {
      return { target: defaultUserShellTarget, source: defaultRuleSource("userShell", defaultUserShellTarget), ...(delegatedVia.length ? { delegatedVia } : {}) };
    }
    const shellGroup = group as UserShellGroup;
    const src = shellGroup.source ?? { layer: "extension", group: groupNameOf(entryName), policyType: "userShell", ruleKey: "userShell", rawTarget: shellGroup.target };
    return resolveUserShellTarget(shellGroup.target, origins.get(group)!, src, visited, delegatedVia);
  }

  function evaluateUserShellRaw(session?: SessionRules): { target: string; fromSession: boolean; source: RuleSource; delegatedVia?: readonly RuleSource[] } {
    if (session?.userShell !== undefined) {
      const src: RuleSource = {
        layer: "session",
        group: "session",
        policyType: "userShell",
        ruleKey: "userShell",
        rawTarget: session.userShell,
      };
      const resolved = resolveUserShellTarget(session.userShell, sessionOrigin, src);
      return { ...resolved, fromSession: true };
    }
    if (userShellEntry === undefined) {
      return { target: defaultUserShellTarget, fromSession: false, source: defaultRuleSource("userShell", defaultUserShellTarget) };
    }
    return { ...resolveUserShellGroup(userShellEntry), fromSession: false };
  }

  const defaultSandboxRoots = sandboxEntry !== undefined ? [sandboxEntry] : [];

  const rawDefaultSandbox = (session?: SessionRules, referencingGroup = defaultGroup): InternalSandboxPolicy =>
    sandboxPolicy(cwd, groups, origins, registryTypes, reviewerChains, registryReviewers, defaultSandboxRoots, preferProject, session, resolveGroupType, resolveGroupChain, referencingGroup);
  const rawSandboxTarget = (targetName: string, session?: SessionRules, referencingGroup = defaultGroup): InternalSandboxPolicy =>
    sandboxPolicy(cwd, groups, origins, registryTypes, reviewerChains, registryReviewers, [targetName], preferProject, session, resolveGroupType, resolveGroupChain, referencingGroup);

  const globalPolicy = project !== undefined && !preferProject
    ? buildPolicy(cwd, baseGroupNames, baseGroups, baseReviewerChains, thirdPartyDigestEntries, registryTypes, registryReviewers, global, undefined, false)
    : undefined;

  const resolveGlobalChain = (dest: string, refGroup = globalDefaultGroup): string | undefined => {
    if (dest.includes(".")) return globalReviewerChains.has(dest) ? dest : undefined;
    const r = `${refGroup}.${dest}`;
    if (globalReviewerChains.has(r)) return r;
    const g = `${globalDefaultGroup}.${dest}`;
    if (globalReviewerChains.has(g)) return g;
    const b = `${defaultConfig.defaultGroup}.${dest}`;
    return globalReviewerChains.has(b) ? b : undefined;
  };
  const resolveProjChain = (dest: string, refGroup = defaultGroup): string | undefined => resolveGroupChain(refGroup, dest);
  const clampDecision = (
    projDecision: string,
    globDecision: string,
    refGroup = defaultGroup,
    globalRefGroup = globalDefaultGroup,
  ): string => {
    if (projDecision === globDecision) return projDecision;
    return isTargetLooserThan(
      projDecision,
      globDecision,
      reviewerChains,
      bareChainNames,
      registryReviewers,
      (dest) => resolveProjChain(dest, refGroup),
      (dest) => resolveGlobalChain(dest, globalRefGroup),
      sandboxTargetNames,
    )
      ? globDecision
      : projDecision;
  };

  const clampInspection = (
    proj: ResolvedRuleInspection,
    glob: ResolvedRuleInspection,
    refGroup = defaultGroup,
    globalRefGroup = globalDefaultGroup,
  ): ResolvedRuleInspection => {
    if (proj.fromSession) return proj;
    if (clampDecision(proj.target, glob.target, refGroup, globalRefGroup) !== proj.target) {
      return { ...glob, clampedFrom: { target: proj.target, source: proj.source } };
    }
    return proj;
  };

  const clampSandboxPolicy = (
    projSp: InternalSandboxPolicy,
    globSp: InternalSandboxPolicy,
    refGroup = defaultGroup,
    globalRefGroup = globalDefaultGroup,
    session?: SessionRules,
  ): InternalSandboxPolicy => {
    const isClampedPromptOrReview = (a: string) => a === "ask" || reviewerChains.has(a);
    const clampedUnixWildcard = (defaultAction?: string) => {
      const p = projSp._unixSocketWildcardDecision(defaultAction);
      const g = globSp._unixSocketWildcardDecision(defaultAction);
      const hasSessionUnix = Boolean(session?.unixSockets.length || session?.unixSocketsWildcard !== undefined);
      const sessionWildcard = hasSessionUnix && projSp._inspectUnixSockets("*").fromSession === true;
      const action = sessionWildcard ? p.action : clampDecision(p.action, g.action, refGroup, globalRefGroup);
      const blockedByDeny = p.blockedByDeny || g.blockedByDeny;
      const allDenied = action === "deny" && (p.allDenied || (!hasSessionUnix && g.allDenied));
      const hasApprovableRule = isClampedPromptOrReview(action)
        ? true
        : allDenied
          ? false
          : (p.hasApprovableRule || g.hasApprovableRule || hasSessionUnix);
      return { action, blockedByDeny, hasApprovableRule, allDenied };
    };
    const clampedSocksManaged = (defaultAction?: string) => {
      const p = projSp._unauthenticatedSocksManagedDecision(defaultAction);
      const g = globSp._unauthenticatedSocksManagedDecision(defaultAction);
      const portSpecific = p.portSpecific || g.portSpecific;
      const hasSessionSocks = Boolean(session?.unauthenticatedSocksProxy.length);
      const sessionManaged = hasSessionSocks && projSp._inspectUnauthenticatedSocksProxy(socksEndpointVariablePattern).fromSession === true;
      const base = sessionManaged
        ? p
        : (clampDecision(p.action, g.action, refGroup, globalRefGroup) === p.action ? p : g);
      const allDenied = base.action === "deny" && (p.allDenied || (!hasSessionSocks && g.allDenied));
      const hasApprovableRule = isClampedPromptOrReview(base.action)
        ? true
        : allDenied
          ? false
          : (p.hasApprovableRule || g.hasApprovableRule || hasSessionSocks);
      return {
        action: base.action,
        ...(base.rules !== undefined ? { rules: base.rules } : {}),
        portSpecific,
        hasApprovableRule,
        allDenied,
      };
    };
    return {
      selection: JSON.stringify([projSp.selection, globSp.selection]),
      _domainDecision(host) {
        const p = projSp._domainDecision(host);
        if (p.fromSession) return p;
        const g = globSp._domainDecision(host);
        return clampDecision(p.action, g.action, refGroup, globalRefGroup) === p.action ? p : g;
      },
      _pathDecision(paths, native, access, literalOnly = false) {
        const p = projSp._pathDecision(paths, native, access, literalOnly);
        if (p.fromSession) return p;
        const g = globSp._pathDecision(paths, native, access, literalOnly);
        return clampDecision(p.action, g.action, refGroup, globalRefGroup) === p.action ? p : g;
      },
      _unixSocketDecision(socketPath, defaultAction) {
        const p = projSp._unixSocketDecision(socketPath, defaultAction);
        if (p.fromSession) return p;
        const g = globSp._unixSocketDecision(socketPath, defaultAction);
        return clampDecision(p.action, g.action, refGroup, globalRefGroup) === p.action ? p : g;
      },
      _unixSocketWildcardDecision(defaultAction) {
        return clampedUnixWildcard(defaultAction);
      },
      _socksDecision(endpoint, includeShipped = true, defaultAction) {
        const p = projSp._socksDecision(endpoint, includeShipped, defaultAction);
        if (p.fromSession) return p;
        const g = globSp._socksDecision(endpoint, includeShipped, defaultAction);
        return clampDecision(p.decision.action, g.decision.action, refGroup, globalRefGroup) === p.decision.action ? p : g;
      },
      _unauthenticatedSocksManagedDecision(defaultAction) {
        return clampedSocksManaged(defaultAction);
      },
      _inspectFilesystem(pattern) {
        const p = projSp._inspectFilesystem(pattern);
        const g = globSp._inspectFilesystem(pattern);
        return {
          read: clampInspection(p.read, g.read, refGroup, globalRefGroup),
          write: clampInspection(p.write, g.write, refGroup, globalRefGroup),
        };
      },
      _inspectNetwork(pattern) {
        return clampInspection(projSp._inspectNetwork(pattern), globSp._inspectNetwork(pattern), refGroup, globalRefGroup);
      },
      _inspectUnixSockets(pattern) {
        return clampInspection(projSp._inspectUnixSockets(pattern), globSp._inspectUnixSockets(pattern), refGroup, globalRefGroup);
      },
      _inspectUnauthenticatedSocksProxy(pattern) {
        return clampInspection(projSp._inspectUnauthenticatedSocksProxy(pattern), globSp._inspectUnauthenticatedSocksProxy(pattern), refGroup, globalRefGroup);
      },
      domain(host) {
        const p = projSp._domainDecision(host);
        if (p.fromSession) return p.action;
        return clampDecision(p.action, globSp.domain(host), refGroup, globalRefGroup);
      },
      path(paths, native = false, access = "read") {
        const p = projSp._pathDecision(paths, native, access, false);
        if (p.fromSession) return p.action;
        return clampDecision(p.action, globSp.path(paths, native, access), refGroup, globalRefGroup);
      },
      literalPath(paths, native = false, access = "read") {
        const p = projSp._pathDecision(paths, native, access, true);
        if (p.fromSession) return p.action;
        return clampDecision(p.action, globSp.literalPath(paths, native, access), refGroup, globalRefGroup);
      },
      hasExactLiteralReadAsk(path) {
        const projInfo = projSp._pathDecision([path], true, "read", true);
        const clampedRead = projInfo.fromSession
          ? projInfo.action
          : clampDecision(projInfo.action, globSp.literalPath([path], true, "read"), refGroup, globalRefGroup);
        if (clampedRead !== "ask" && !reviewerChains.has(clampedRead)) return false;
        const projAsk = projSp.hasExactLiteralReadAsk(path);
        const globAsk = globSp.hasExactLiteralReadAsk(path);
        if (projAsk && (projInfo.fromSession || globSp.path([path], true, "read") === "allow" || globAsk)) return true;
        if (globAsk && projSp.path([path], true, "read") === "allow") return true;
        return false;
      },
      assertUnaliasedFilesystemRules() {
        projSp.assertUnaliasedFilesystemRules();
        globSp.assertUnaliasedFilesystemRules();
      },
      filesystemRoots(exactMacOS = false) {
        return [...new Set([...projSp.filesystemRoots(exactMacOS), ...globSp.filesystemRoots(exactMacOS)])];
      },
      filesystemCredentialRoots() {
        return [...new Set([...projSp.filesystemCredentialRoots(), ...globSp.filesystemCredentialRoots()])];
      },
      verifiedFilesystemReadException(path, restrictions) {
        const p = projSp._pathDecision([path], true, "read", false);
        const eff = p.fromSession ? p.action : clampDecision(p.action, globSp.path([path], true, "read"), refGroup, globalRefGroup);
        return eff === "allow" &&
          (projSp.verifiedFilesystemReadException(path, restrictions) || globSp.verifiedFilesystemReadException(path, restrictions));
      },
      filesystemGlobRules() {
        const resolveMissingRule = (
          pattern: string,
          otherRules: ReadonlyMap<string, { pattern: string; read: string; write: string }>,
          otherSp: SandboxPolicy,
          isProjectOther: boolean,
        ): { read: string; write: string } => {
          let bestRank: readonly [number, number, number] | undefined;
          let bestRules: { pattern: string; read: string; write: string }[] = [];
          for (const candidate of otherRules.values()) {
            if (!sandboxGlobSubsumes(candidate.pattern, pattern)) continue;
            const rank = globRank(candidate.pattern);
            const cmp = bestRank === undefined ? -1 : compareSpecificity(rank, bestRank);
            if (cmp < 0) {
              bestRank = rank;
              bestRules = [candidate];
            } else if (cmp === 0) {
              bestRules.push(candidate);
            }
          }
          if (bestRules.length > 0) {
            const resolveChain = isProjectOther
              ? (dest: string) => resolveProjChain(dest, refGroup)
              : (dest: string) => resolveGlobalChain(dest, globalRefGroup);
            const pickStrictest = (a: string, b: string): string =>
              a === b
                ? a
                : isTargetLooserThan(a, b, reviewerChains, bareChainNames, registryReviewers, resolveChain, resolveChain, sandboxTargetNames)
                  ? b
                  : a;
            let read = bestRules[0]!.read;
            let write = bestRules[0]!.write;
            for (let i = 1; i < bestRules.length; i++) {
              read = pickStrictest(read, bestRules[i]!.read);
              write = pickStrictest(write, bestRules[i]!.write);
            }
            return { read, write };
          }
          const base = sandboxGlobBase(pattern);
          return {
            read: otherSp.path([base], false, "read"),
            write: otherSp.path([base], false, "write"),
          };
        };
        const projRules = new Map(projSp.filesystemGlobRules().map((r) => [r.pattern, r]));
        const globRules = new Map(globSp.filesystemGlobRules().map((r) => [r.pattern, r]));
        const allPatterns = new Set([...projRules.keys(), ...globRules.keys()]);
        const hasSessionFs = Boolean(session?.filesystem.length);
        return [...allPatterns].map((pattern) => {
          const pr = projRules.get(pattern) ?? resolveMissingRule(pattern, projRules, projSp, true);
          const gr = globRules.get(pattern) ?? resolveMissingRule(pattern, globRules, globSp, false);
          const sess = hasSessionFs ? projSp._inspectFilesystem(pattern) : undefined;
          return {
            pattern,
            read: sess?.read.fromSession ? pr.read : clampDecision(pr.read, gr.read, refGroup, globalRefGroup),
            write: sess?.write.fromSession ? pr.write : clampDecision(pr.write, gr.write, refGroup, globalRefGroup),
          };
        });
      },
      unixSocket(socketPath, defaultAction, options) {
        const p = projSp._unixSocketDecision(socketPath, defaultAction);
        if (p.fromSession) return p.action;
        const projAction = options?.includeEnvOptional ? projSp.unixSocket(socketPath, defaultAction, options) : p.action;
        return clampDecision(projAction, globSp.unixSocket(socketPath, defaultAction, options), refGroup, globalRefGroup);
      },
      unixSocketWildcardDecision(defaultAction) {
        const { action, blockedByDeny, hasApprovableRule } = clampedUnixWildcard(defaultAction);
        return { action, blockedByDeny, hasApprovableRule };
      },
      unixSocketPaths(optionalEnvironment) {
        const p = projSp.unixSocketPaths(optionalEnvironment);
        const g = globSp.unixSocketPaths(optionalEnvironment);
        const hasSessionUnix = Boolean(session?.unixSockets.length || session?.unixSocketsWildcard !== undefined);
        const sessionAllowAll = hasSessionUnix && p.allowAll && projSp._inspectUnixSockets("*").fromSession === true;
        const allowAll = sessionAllowAll || (p.allowAll && g.allowAll);
        const isSessionSubtree = (s: string) => hasSessionUnix && projSp._inspectUnixSockets(s === "/" ? "/**" : `${s}/**`).fromSession === true;
        const isSessionLiteral = (l: string) => hasSessionUnix && projSp._unixSocketDecision(l).fromSession === true;
        const subtree = g.allowAll
          ? [...p.subtree]
          : p.allowAll
            ? [...g.subtree]
            : [...new Set([
                ...p.subtree.filter((s) => isSessionSubtree(s) || g.subtree.some((gs) => isWithin(s, gs))),
                ...g.subtree.filter((gs) => p.subtree.some((s) => isWithin(gs, s))),
              ])];
        const literal = [...new Set([
          ...p.literal.filter((l) => isSessionLiteral(l) || g.allowAll || g.literal.includes(l) || g.subtree.some((gs) => isWithin(l, gs))),
          ...g.literal.filter((l) => p.allowAll || p.literal.includes(l) || p.subtree.some((ps) => isWithin(l, ps))),
        ])];
        return { literal, subtree, allowAll };
      },
      unauthenticatedSocksEndpointDecision(includeShipped = true, defaultAction?: string) {
        const pEval = projSp.unauthenticatedSocksEndpointDecision(includeShipped, defaultAction);
        const gEval = globSp.unauthenticatedSocksEndpointDecision(includeShipped, defaultAction);
        if (!pEval && !gEval) return undefined;
        const resolvedProjDefault = defaultAction === undefined
          ? (resolveGroupChain(refGroup, "review", builtinOrigin) ?? `${defaultConfig.defaultGroup}.review`)
          : isReviewerChainRef(defaultAction, reviewerChains, bareChainNames)
            ? (resolveGroupChain(refGroup, defaultAction, builtinOrigin) ?? defaultAction)
            : defaultAction;
        const resolvedGlobDefault = defaultAction === undefined
          ? (resolveGlobalChain("review", globalRefGroup) ?? `${defaultConfig.defaultGroup}.review`)
          : isReviewerChainRef(defaultAction, reviewerChains, bareChainNames)
            ? (resolveGlobalChain(defaultAction, globalRefGroup) ?? defaultAction)
            : defaultAction;
        const hasSessionSocks = Boolean(session?.unauthenticatedSocksProxy.length);
        if (!gEval && resolvedGlobDefault === "deny" && !hasSessionSocks) return undefined;
        const fallbackDec = (action: string): SocksListenerDecision =>
          (action === "ask" || reviewerChains.has(action))
            ? { action, rules: "[]" }
            : { action: action === "allow" ? "allow" : "deny" };
        return (endpoint: string): SocksListenerDecision => {
          if (!isSocksListenerEndpoint(endpoint)) return { action: "deny" };
          const pInfo = projSp._socksDecision(endpoint, includeShipped, defaultAction);
          if (pInfo.fromSession) return pInfo.decision;
          const pDec = pEval ? pEval(endpoint) : fallbackDec(resolvedProjDefault);
          const gDec = gEval ? gEval(endpoint) : fallbackDec(resolvedGlobDefault);
          const clamped = clampDecision(pDec.action, gDec.action, refGroup, globalRefGroup);
          return clamped === pDec.action ? pDec : gDec;
        };
      },
      unauthenticatedSocksManagedDecision(defaultAction) {
        const { action, rules, portSpecific, hasApprovableRule } = clampedSocksManaged(defaultAction);
        return {
          action,
          ...(rules !== undefined ? { rules } : {}),
          portSpecific,
          hasApprovableRule,
        };
      },
    };
  };

  function evaluateTool(tool: string, input: Record<string, unknown>, session?: SessionRules): string {
    const { target, fromSession } = evaluateToolRaw(tool, input, session);
    if (fromSession || !globalPolicy) return target;
    return clampDecision(target, globalPolicy(tool, input));
  }

  function evaluateUserShell(session?: SessionRules): string {
    const { target, fromSession } = evaluateUserShellRaw(session);
    if (fromSession || !globalPolicy) return target;
    return clampDecision(target, globalPolicy.userShell());
  }

  function getUserShellSandbox(session?: SessionRules, targetName?: string): SandboxPolicy {
    const { target: rawShell, fromSession } = evaluateUserShellRaw(session);
    const explicitSessionSandbox = fromSession && sandboxTargetNames.has(rawShell);
    const projShellSp = sandboxTargetNames.has(rawShell)
      ? rawSandboxTarget(rawShell, session)
      : rawDefaultSandbox(session);
    if (explicitSessionSandbox || !globalPolicy) {
      return targetName !== undefined && sandboxTargetNames.has(targetName)
        ? rawSandboxTarget(targetName, session)
        : projShellSp;
    }
    const globShell = globalPolicy.userShell();
    if (targetName !== undefined && sandboxTargetNames.has(targetName)) {
      const hasProjectDefaultSandbox = defaultSandboxRoots.some((root) => {
        const g = groups.get(root);
        return g !== undefined && origins.get(g) === projectOrigin;
      });
      const effectiveProjSp =
        targetName !== rawShell &&
        rawShell !== globShell &&
        (sandboxTargetNames.has(rawShell) || hasProjectDefaultSandbox)
          ? clampSandboxPolicy(rawSandboxTarget(targetName, session), projShellSp, defaultGroup, defaultGroup, session)
          : rawSandboxTarget(targetName, session);
      const globSp = globalPolicy.sandboxTargets().has(targetName)
        ? (globalPolicy.sandboxTargets().has(globShell) && globShell !== targetName
            ? clampSandboxPolicy(globalPolicy._sandboxTargetInternal(targetName, session), globalPolicy._sandboxTargetInternal(globShell, session), globalDefaultGroup, globalDefaultGroup, session)
            : globalPolicy._sandboxTargetInternal(targetName, session))
        : (globalPolicy.sandboxTargets().has(globShell)
            ? globalPolicy._sandboxTargetInternal(globShell, session)
            : globalPolicy._defaultSandboxInternal(session));
      return clampSandboxPolicy(effectiveProjSp, globSp, defaultGroup, globalDefaultGroup, session);
    }
    const globSp = globalPolicy.sandboxTargets().has(globShell)
      ? globalPolicy._sandboxTargetInternal(globShell, session)
      : globalPolicy._defaultSandboxInternal(session);
    return clampSandboxPolicy(projShellSp, globSp, defaultGroup, globalDefaultGroup, session);
  }

  function getDefaultSandboxInternal(session?: SessionRules, options?: { referencingGroup?: string }): InternalSandboxPolicy {
    const refGroup = options?.referencingGroup ?? defaultGroup;
    const projSp = rawDefaultSandbox(session, refGroup);
    if (!globalPolicy) return projSp;
    const globalOptions = options?.referencingGroup !== undefined && globalGroupNames.has(options.referencingGroup)
      ? { referencingGroup: options.referencingGroup }
      : undefined;
    const globalRefGroup = globalOptions?.referencingGroup ?? globalPolicy.defaultGroup;
    return clampSandboxPolicy(projSp, globalPolicy._defaultSandboxInternal(session, globalOptions), refGroup, globalRefGroup, session);
  }

  function getSandboxTargetInternal(targetName: string, session?: SessionRules, options?: { referencingGroup?: string }): InternalSandboxPolicy {
    const refGroup = options?.referencingGroup ?? defaultGroup;
    const projSp = rawSandboxTarget(targetName, session, refGroup);
    if (!globalPolicy) return projSp;
    const globalOptions = options?.referencingGroup !== undefined && globalGroupNames.has(options.referencingGroup)
      ? { referencingGroup: options.referencingGroup }
      : undefined;
    const globalRefGroup = globalOptions?.referencingGroup ?? globalPolicy.defaultGroup;
    const globSp = globalPolicy.sandboxTargets().has(targetName)
      ? globalPolicy._sandboxTargetInternal(targetName, session, globalOptions)
      : globalPolicy._defaultSandboxInternal(session, globalOptions);
    return clampSandboxPolicy(projSp, globSp, refGroup, globalRefGroup, session);
  }

  function getSandboxInternal(tool: string, input: Record<string, unknown>, session?: SessionRules): InternalSandboxPolicy {
    const { target: rawDecision, fromSession } = evaluateToolRaw(tool, input, session);
    const explicitSessionSandbox = fromSession && sandboxTargetNames.has(rawDecision);
    const targetRoots = sandboxTargetNames.has(rawDecision) ? [rawDecision] : defaultSandboxRoots;
    const projSp = sandboxPolicy(cwd, groups, origins, registryTypes, reviewerChains, registryReviewers, targetRoots, preferProject, session, resolveGroupType, resolveGroupChain, defaultGroup);
    if (explicitSessionSandbox || !globalPolicy) return projSp;
    return clampSandboxPolicy(projSp, globalPolicy._sandboxInternal(tool, input, session), defaultGroup, globalDefaultGroup, session);
  }

  function targetCanReachType(startTarget: string, forbidden: ReadonlySet<string>): boolean {
    const resolvedStart = isPolicyType(startTarget, registryTypes) ? resolveGroupType(defaultGroup, startTarget) : startTarget;
    if (!resolvedStart) return false;
    const seen = new Set<string>();
    const stack = [resolvedStart];
    while (stack.length) {
      const next = stack.pop()!;
      if (seen.has(next)) continue;
      seen.add(next);
      if (forbidden.has(next)) return true;
      const targetGroup = groups.get(next);
      if (!targetGroup) continue;
      if (forbidden.has(targetGroup.type)) return true;
      for (const ref of groupReferences(targetGroup, reviewerChains, bareChainNames)) {
        const resolvedRef = isPolicyType(ref, registryTypes) ? resolveGroupType(groupNameOf(next), ref) : ref;
        if (resolvedRef) stack.push(resolvedRef);
        else if (forbidden.has(ref)) return true;
      }
    }
    return false;
  }

  function buildSessionRuleOptions(): SessionRuleOptions {
    const resolvableBareChains = new Set<string>();
    for (const bare of bareChainNames) {
      if (resolveGroupChain(defaultGroup, bare) !== undefined) resolvableBareChains.add(bare);
    }
    const toolOnlyForbidden = new Set(["tool"]);
    const userShellOnlyForbidden = new Set(["userShell"]);
    return {
      defaultGroup,
      sandboxTargets: sandboxTargetNames,
      toolTargets: toolTargetNames,
      userShellTargets: userShellTargetNames,
      customTargets: customTargetMap,
      customTypes: new Set(registryTypes.keys()),
      reviewerChains: new Set(reviewerChains.keys()),
      bareReviewerChains: resolvableBareChains,
      resolveBareType: (typeName: string) => resolveGroupType(defaultGroup, typeName),
      resolveReviewerChain: (targetName: string) => resolveGroupChain(defaultGroup, targetName),
      canRouteToTool: (targetName: string) => targetCanReachType(targetName, toolOnlyForbidden),
      canRouteToUserShell: (targetName: string) => targetCanReachType(targetName, userShellOnlyForbidden),
    };
  }

  function inspectToolRaw(pattern: string, paramPattern: string | undefined, session?: SessionRules): { decision: ResolvedRuleInspection; hasArgumentRules?: boolean } {
    const omitParam = paramPattern === undefined;
    const input: Record<string, unknown> = paramPattern === undefined
      ? {}
      : supportsPathRules(pattern)
        ? { path: paramPattern }
        : pattern === "codemode"
          ? { code: paramPattern }
          : { command: paramPattern };
    const inspectOpts = { inspectPattern: true, omitParam, ...(paramPattern !== undefined ? { paramPattern } : {}) };
    let hasArgumentRules = false;
    if (session?.tools.length) {
      const override = resolveTools(groups, reviewerChains, registryReviewers, sessionToolGroup(session), pattern, input, cwd, origins, preferProject, session, registryTypes, resolveGroupType, resolveGroupChain, defaultGroup, inspectOpts);
      hasArgumentRules ||= override.hasArgumentRules === true;
      if (override.safetyDeny) {
        return {
          decision: { target: "deny", fromSession: true, source: { layer: "session", group: "session", policyType: "tool", ruleKey: pattern, ...(paramPattern !== undefined ? { paramKey: paramPattern } : {}), rawTarget: "deny" } },
          hasArgumentRules,
        };
      }
      if (override.decision) {
        return {
          decision: {
            target: override.decision.target,
            fromSession: true,
            source: override.decision.source ?? { layer: "session", group: "session", policyType: "tool", ruleKey: pattern, ...(paramPattern !== undefined ? { paramKey: paramPattern } : {}), rawTarget: override.decision.target },
            ...(override.decision.delegatedVia?.length ? { delegatedVia: override.decision.delegatedVia } : {}),
          },
          hasArgumentRules,
        };
      }
    }
    const configured = toolEntry !== undefined
      ? resolveTools(groups, reviewerChains, registryReviewers, toolEntry, pattern, input, cwd, origins, preferProject, undefined, registryTypes, resolveGroupType, resolveGroupChain, defaultGroup, inspectOpts)
      : { decision: undefined, safetyDeny: false, hasArgumentRules: false };
    hasArgumentRules ||= configured.hasArgumentRules === true;
    if (configured.safetyDeny) {
      return { decision: { target: "deny", source: defaultRuleSource("tool", "deny") }, hasArgumentRules };
    }
    if (configured.decision) {
      return {
        decision: {
          target: configured.decision.target,
          source: configured.decision.source ?? defaultRuleSource("tool", configured.decision.target),
          ...(configured.decision.delegatedVia?.length ? { delegatedVia: configured.decision.delegatedVia } : {}),
        },
        hasArgumentRules,
      };
    }
    return {
      decision: { target: defaultReviewChain, source: defaultRuleSource("tool", defaultReviewChain) },
      hasArgumentRules,
    };
  }

  function inspectUserShellRaw(session?: SessionRules): ResolvedRuleInspection {
    const raw = evaluateUserShellRaw(session);
    return {
      target: raw.target,
      source: raw.source,
      ...(raw.fromSession ? { fromSession: true } : {}),
      ...(raw.delegatedVia?.length ? { delegatedVia: raw.delegatedVia } : {}),
    };
  }

  function inspectCommand(
    words: readonly string[],
    options?: {
      session?: SessionRules;
      enforcement?: { tool: boolean; filesystem: boolean; network: boolean; userShell?: boolean; custom?: Readonly<Record<string, boolean>> };
    },
  ): { inspection: PolicyRuleInspection; text: string } {
    const at = "Query";
    if (words.length < 1 || words[0] !== "get") {
      invalid(at, "expected get [<type>[.<subtype>] [<pattern> [<param-pattern>]]]");
    }
    const enf = {
      tool: options?.enforcement?.tool ?? true,
      filesystem: options?.enforcement?.filesystem ?? true,
      network: options?.enforcement?.network ?? true,
      userShell: options?.enforcement?.userShell !== false,
      custom: Object.fromEntries([...registryTypes.keys()].map((name) => [name, options?.enforcement?.custom?.[name] !== false])),
    };
    const finish = (inspection: PolicyRuleInspection) => ({ inspection, text: formatPolicyInspection(inspection) });

    if (words.length === 1) {
      return finish({ kind: "overview", defaultGroup, projectLooseningAllowed: preferProject, enforcement: enf });
    }
    const scope = words[1]!;
    const rest = words.slice(2);

    if (scope === "tool") {
      if (rest.length === 0) {
        const tg = toolEntry ? (groups.get(toolEntry) as ToolGroup | undefined) : undefined;
        return finish({
          kind: "scope",
          scope: "tool",
          ...(toolEntry ? { target: toolEntry } : {}),
          ...(tg?.sectionSource ? { source: tg.sectionSource } : {}),
          enforcement: { tool: enf.tool },
        });
      }
      if (rest.length > 2) invalid(at, "expected get tool [<pattern> [<param-pattern>]]");
      const [pattern, paramPattern] = rest as [string, string | undefined];
      if (!validRuleKey(pattern) || (paramPattern !== undefined && !validRuleKey(paramPattern))) {
        invalid(at, "expected valid patterns without whitespace-only or NUL characters");
      }
      const proj = inspectToolRaw(pattern, paramPattern, options?.session);
      const decision = !proj.decision.fromSession && globalPolicy
        ? clampInspection(proj.decision, globalPolicy._inspectToolRaw(pattern, paramPattern).decision)
        : proj.decision;
      return finish({
        kind: "tool",
        pattern,
        ...(paramPattern !== undefined ? { paramPattern } : {}),
        enforced: enf.tool,
        decision,
        ...(proj.hasArgumentRules ? { hasArgumentRules: true } : {}),
      });
    }

    if (scope === "userShell") {
      if (rest.length > 0) invalid(at, "userShell does not accept a pattern; use get userShell");
      const proj = inspectUserShellRaw(options?.session);
      const decision = !proj.fromSession && globalPolicy
        ? clampInspection(proj, globalPolicy._inspectUserShellRaw())
        : proj;
      return finish({ kind: "userShell", enforced: enf.userShell, decision });
    }

    if (scope === "sandbox") {
      if (rest.length > 0) {
        invalid(at, "sandbox does not accept a pattern; use get sandbox.filesystem, sandbox.network, sandbox.unixSockets, or sandbox.unauthenticatedSocksProxy");
      }
      const sg = sandboxEntry ? (groups.get(sandboxEntry) as SandboxGroup | undefined) : undefined;
      return finish({
        kind: "scope",
        scope: "sandbox",
        ...(sandboxEntry ? { target: sandboxEntry } : {}),
        ...(sg?.sectionSource ? { source: sg.sectionSource } : {}),
        enforcement: { filesystem: enf.filesystem, network: enf.network },
      });
    }

    if (scope.startsWith("sandbox.")) {
      const resource = scope.slice("sandbox.".length);
      if (!resources.includes(resource as Resource)) {
        invalid(at, `unknown sandbox subtype ${JSON.stringify(scope)}`);
      }
      if (rest.length > 1) invalid(at, `expected get ${scope} [<pattern>]`);
      const sp = getDefaultSandboxInternal(options?.session);
      if (resource === "filesystem") {
        const pattern = rest.length === 1 ? rest[0]! : "/";
        const { read, write } = sp._inspectFilesystem(pattern);
        return finish({ kind: "sandbox.filesystem", pattern, enforced: enf.filesystem, read, write });
      }
      if (resource === "network") {
        const pattern = rest.length === 1 ? rest[0]! : "*";
        return finish({ kind: "sandbox.network", pattern, enforced: enf.network, decision: sp._inspectNetwork(pattern) });
      }
      if (resource === "unixSockets") {
        const pattern = rest.length === 1 ? rest[0]! : "*";
        return finish({ kind: "sandbox.unixSockets", pattern, enforced: enf.network, decision: sp._inspectUnixSockets(pattern) });
      }
      const pattern = rest.length === 1 ? rest[0]! : "127.0.0.1:*";
      return finish({ kind: "sandbox.unauthenticatedSocksProxy", pattern, enforced: enf.network, decision: sp._inspectUnauthenticatedSocksProxy(pattern) });
    }

    if (registryTypes.has(scope)) {
      const entryName = resolveGroupType(defaultGroup, scope) ?? registryTypes.get(scope)?.defaultTarget;
      const cg = entryName ? (groups.get(entryName) as CustomGroup | undefined) : undefined;
      if (rest.length === 0) {
        return finish({
          kind: "custom",
          type: scope,
          enforced: enf.custom[scope] !== false,
          ...(entryName ? { target: entryName } : {}),
          ...(cg?.sectionSource ? { source: cg.sectionSource } : {}),
        });
      }
      if (rest.length > 2) invalid(at, `expected get ${scope} [<pattern> [<param-pattern>]]`);
      const [pattern, paramPattern] = rest as [string, string | undefined];
      try {
        const evalInput = paramPattern !== undefined ? [pattern, paramPattern] : pattern;
        const result = policyObject.evaluate(scope, evalInput, options?.session ? { session: options.session } : undefined);
        const decidingGroup = result?.policy ? (groups.get(result.policy) as CustomGroup | undefined) : cg;
        const src: RuleSource = decidingGroup?.sectionSource
          ? { ...decidingGroup.sectionSource, rawTarget: result?.target ?? "ask" }
          : defaultRuleSource(scope, result?.target ?? "ask");
        return finish({
          kind: "custom",
          type: scope,
          pattern,
          ...(paramPattern !== undefined ? { paramPattern } : {}),
          enforced: enf.custom[scope] !== false,
          decision: { target: result?.target ?? "ask", source: src },
        });
      } catch (error) {
        return finish({
          kind: "custom",
          type: scope,
          pattern,
          ...(paramPattern !== undefined ? { paramPattern } : {}),
          enforced: enf.custom[scope] !== false,
          error: error instanceof Error ? error.message : String(error),
        });
      }
    }

    invalid(at, `unknown policy type ${JSON.stringify(scope)}`);
  }

  const policyObject: InternalPolicy & { approvalTimeoutMs: number } = Object.assign(
    (tool: string, input: Record<string, unknown>, session?: SessionRules): string => evaluateTool(tool, input, session),
    {
      approvalTimeoutMs: global?.approvalTimeoutMs ?? builtinConfig.approvalTimeoutMs,
      grantPolicy: createHash("sha256")
        .update(JSON.stringify([defaultConfig, thirdPartyDigestEntries, global?.sourceDigest, project?.sourceDigest]))
        .digest("hex"),
      defaultGroup,
      projectLooseningAllowed: preferProject,
      reviewerChains,
      resolveReviewerChain: (target: string): string | undefined => resolveGroupChain(defaultGroup, target),
      targetType: (targetName: string): string | undefined => groups.get(targetName)?.type,
      sandboxTargets: (): ReadonlySet<string> => sandboxTargetNames,
      sessionRuleOptions: buildSessionRuleOptions,
      userShell: evaluateUserShell,
      userShellSandbox: getUserShellSandbox,
      defaultSandbox: (session?: SessionRules, options?: { referencingGroup?: string }): SandboxPolicy => getDefaultSandboxInternal(session, options),
      sandboxTarget: (targetName: string, session?: SessionRules, options?: { referencingGroup?: string }): SandboxPolicy => getSandboxTargetInternal(targetName, session, options),
      sandbox: (tool: string, input: Record<string, unknown>, session?: SessionRules): SandboxPolicy => getSandboxInternal(tool, input, session),
      _defaultSandboxInternal: getDefaultSandboxInternal,
      _sandboxTargetInternal: getSandboxTargetInternal,
      _sandboxInternal: getSandboxInternal,
      _inspectToolRaw: inspectToolRaw,
      _inspectUserShellRaw: inspectUserShellRaw,
      inspectCommand,
      evaluate(typeName: string, input: unknown, options?: { session?: SessionRules }): EvaluationResult | undefined {
        if (!BUILTIN_POLICY_TYPES.has(typeName) && !registryTypes.has(typeName)) {
          throw new PolicyConfigurationError(`Unknown policy type ${JSON.stringify(typeName)}.`);
        }
        const candidate = resolveGroupType(defaultGroup, typeName);
        if (typeName === "tool") {
          const toolInput = isRecord(input) ? input : {};
          const toolName = typeof toolInput.tool === "string" ? toolInput.tool : "";
          const args = isRecord(toolInput.input) ? toolInput.input : {};
          if (options?.session?.tools.length) {
            const override = resolveTools(groups, reviewerChains, registryReviewers, sessionToolGroup(options.session), toolName, args, cwd, origins, preferProject, options.session, registryTypes, resolveGroupType, resolveGroupChain, defaultGroup);
            if (override.safetyDeny) return { target: "deny", isTerminal: true, specificity: [] };
            if (override.decision) {
              return {
                target: override.decision.target,
                isTerminal: override.decision.isTerminal,
                ...(override.decision.targetType ? { targetType: override.decision.targetType } : {}),
                specificity: override.decision.specificity,
                ...(override.decision.group ? { policy: override.decision.group } : {}),
              };
            }
          }
          const rawResult = (candidate !== undefined
            ? evaluatePolicyTarget(groups, origins, registryTypes, reviewerChains, registryReviewers, candidate, input, cwd, preferProject, undefined, resolveGroupType, resolveGroupChain, defaultGroup)
            : undefined) ?? { target: defaultReviewChain, isTerminal: true, specificity: [] };
          if (!globalPolicy) return rawResult;
          const globResult = globalPolicy.evaluate("tool", input);
          if (globResult && clampDecision(rawResult.target, globResult.target) !== rawResult.target) {
            return globResult;
          }
          return rawResult;
        }
        if (typeName === "sandbox") {
          return evaluateSandboxInput(cwd, getDefaultSandboxInternal(options?.session), input, defaultReviewChain, candidate);
        }
        if (typeName === "userShell") {
          if (options?.session?.userShell !== undefined) {
            const raw = evaluateUserShellRaw(options.session);
            const isTerminal = isAction(raw.target) || reviewerChains.has(raw.target);
            const targetGroup = !isTerminal ? groups.get(raw.target) : undefined;
            const targetType = targetGroup ? targetGroup.type : (!isTerminal && isPolicyType(raw.target, registryTypes) ? raw.target : undefined);
            return {
              target: raw.target,
              isTerminal,
              ...(targetType ? { targetType } : {}),
              specificity: [],
            };
          }
          const rawResult = (candidate !== undefined
            ? evaluatePolicyTarget(groups, origins, registryTypes, reviewerChains, registryReviewers, candidate, input, cwd, preferProject, options?.session, resolveGroupType, resolveGroupChain, defaultGroup)
            : undefined) ?? { target: defaultUserShellTarget, isTerminal: false, targetType: "sandbox", specificity: [] };
          if (!globalPolicy) return rawResult;
          const globResult = globalPolicy.evaluate("userShell", input, options);
          if (globResult && clampDecision(rawResult.target, globResult.target) !== rawResult.target) {
            return globResult;
          }
          return rawResult;
        }
        const entryName = candidate ?? registryTypes.get(typeName)?.defaultTarget;
        const rawResult = (entryName !== undefined
          ? evaluatePolicyTarget(groups, origins, registryTypes, reviewerChains, registryReviewers, entryName, input, cwd, preferProject, options?.session, resolveGroupType, resolveGroupChain, defaultGroup)
          : undefined) ?? { target: "ask", isTerminal: true, specificity: [] };
        if (!globalPolicy) return rawResult;
        const globResult = globalPolicy.evaluate(typeName, input, options);
        if (globResult && clampDecision(rawResult.target, globResult.target, defaultGroup, globalPolicy.defaultGroup) !== rawResult.target) {
          return globResult;
        }
        return rawResult;
      },
      evaluateTarget(targetName: string, input: unknown, options?: { session?: SessionRules; referencingGroup?: string }): EvaluationResult | undefined {
        const refGroup = options?.referencingGroup ?? groupNameOf(targetName);
        if (!globalPolicy) {
          return evaluatePolicyTarget(groups, origins, registryTypes, reviewerChains, registryReviewers, targetName, input, cwd, preferProject, options?.session, resolveGroupType, resolveGroupChain, refGroup);
        }
        const targetGroup = groups.get(targetName);
        const globalEvalOptions = options?.session ? { session: options.session } : undefined;
        const globRefOptions = globalGroupNames.has(refGroup) ? { referencingGroup: refGroup } : undefined;
        const globalTargetOptions = options?.session || globRefOptions
          ? { ...(options?.session ? { session: options.session } : {}), ...(globRefOptions ?? {}) }
          : undefined;
        const isGlobalTarget = targetGroup !== undefined && globalPolicy.targetType(targetName) === targetGroup.type;
        if (targetGroup?.type === "sandbox") {
          const evalDefaultReview = resolveGroupChain(refGroup, "review", builtinOrigin) ?? `${defaultConfig.defaultGroup}.review`;
          const projSp = rawSandboxTarget(targetName, options?.session, refGroup);
          const globalRefGroup = globRefOptions?.referencingGroup ?? globalPolicy.defaultGroup;
          const globSp = globalPolicy.sandboxTargets().has(targetName)
            ? globalPolicy._sandboxTargetInternal(targetName, options?.session, globRefOptions)
            : globalPolicy._defaultSandboxInternal(options?.session, globRefOptions);
          return evaluateSandboxInput(cwd, clampSandboxPolicy(projSp, globSp, refGroup, globalRefGroup), input, evalDefaultReview, targetName);
        }
        if (targetGroup?.type === "tool") {
          const toolInput = isRecord(input) ? input : {};
          const toolName = typeof toolInput.tool === "string" ? toolInput.tool : "";
          const args = isRecord(toolInput.input) ? toolInput.input : {};
          if (options?.session?.tools.length) {
            const override = resolveTools(groups, reviewerChains, registryReviewers, sessionToolGroup(options.session), toolName, args, cwd, origins, preferProject, options.session, registryTypes, resolveGroupType, resolveGroupChain, refGroup);
            if (override.safetyDeny) return { target: "deny", isTerminal: true, specificity: [] };
            if (override.decision) {
              return {
                target: override.decision.target,
                isTerminal: override.decision.isTerminal,
                ...(override.decision.targetType ? { targetType: override.decision.targetType } : {}),
                specificity: override.decision.specificity,
                ...(override.decision.group ? { policy: override.decision.group } : {}),
              };
            }
          }
          const rawResult = evaluatePolicyTarget(groups, origins, registryTypes, reviewerChains, registryReviewers, targetName, input, cwd, preferProject, undefined, resolveGroupType, resolveGroupChain, refGroup);
          const globResult = isGlobalTarget
            ? globalPolicy.evaluateTarget(targetName, input, globRefOptions)
            : globalPolicy.evaluate("tool", input);
          if (rawResult) {
            if (globResult && clampDecision(rawResult.target, globResult.target, refGroup) !== rawResult.target) {
              return globResult;
            }
            return rawResult;
          }
          if (globResult && clampDecision(defaultReviewChain, globResult.target, refGroup) !== defaultReviewChain) {
            return globResult;
          }
          return undefined;
        }
        if (targetGroup?.type === "userShell") {
          const rawResult = evaluatePolicyTarget(groups, origins, registryTypes, reviewerChains, registryReviewers, targetName, input, cwd, preferProject, options?.session, resolveGroupType, resolveGroupChain, refGroup);
          const globResult = isGlobalTarget
            ? globalPolicy.evaluateTarget(targetName, input, globalTargetOptions)
            : globalPolicy.evaluate("userShell", input, globalEvalOptions);
          if (rawResult) {
            if (globResult && clampDecision(rawResult.target, globResult.target, refGroup) !== rawResult.target) {
              return globResult;
            }
            return rawResult;
          }
          if (globResult && clampDecision(defaultUserShellTarget, globResult.target, refGroup) !== defaultUserShellTarget) {
            return globResult;
          }
          return undefined;
        }
        const rawResult = evaluatePolicyTarget(groups, origins, registryTypes, reviewerChains, registryReviewers, targetName, input, cwd, preferProject, options?.session, resolveGroupType, resolveGroupChain, refGroup);
        if (targetGroup && !BUILTIN_POLICY_TYPES.has(targetGroup.type)) {
          const globalRefGroup = isGlobalTarget
            ? (globRefOptions?.referencingGroup ?? globalPolicy.defaultGroup)
            : globalPolicy.defaultGroup;
          const globResult = isGlobalTarget
            ? globalPolicy.evaluateTarget(targetName, input, globalTargetOptions)
            : globalPolicy.evaluate(targetGroup.type, input, globalEvalOptions);
          if (rawResult) {
            if (globResult && clampDecision(rawResult.target, globResult.target, refGroup, globalRefGroup) !== rawResult.target) {
              return globResult;
            }
            return rawResult;
          }
          if (globResult && clampDecision("ask", globResult.target, refGroup, globalRefGroup) !== "ask") {
            return globResult;
          }
          return undefined;
        }
        return rawResult;
      },
    },
  );
  return policyObject;
}

export function inspectProjectPolicyLoosening(cwd: string, trusted: boolean): ProjectPolicyLooseningInspection {
  if (!trusted) return { status: "no_project_config" };
  const initialCanonicalCwd = normalizeProjectPath(cwd);
  const projectFile = readConfigFileSource(projectConfigPath(cwd));
  if (!projectFile) return { status: "no_project_config" };
  const globalFile = readConfigFileSource(userConfigPath());
  const hashes: ProjectConfigHashes = {
    globalHash: globalFile?.hash ?? null,
    projectHash: projectFile.hash,
  };
  const stored = getTrustedProjectHashes(cwd);
  if (hashesMatch(stored, hashes)) {
    return { status: "trusted", hashes, projectConfigPath: projectFile.path };
  }

  // Parse configs to check if the project configuration actually loosens global policies.
  const { registryTypes, registryReviewers, baseGroupNames, baseGroups, baseReviewerChains, thirdPartyDigestEntries } = compileBaseLayers();
  const baseInherited = {
    defaultGroup: builtinConfig.defaultGroup,
    groupNames: baseGroupNames,
    groups: baseGroups,
    reviewerChains: baseReviewerChains,
  };
  const global = globalFile
    ? parseConfigFromFile(globalFile, true, baseInherited, registryTypes, registryReviewers, true)
    : undefined;
  const globalReviewerChains = global?.reviewerChains ?? baseReviewerChains;
  const projectInherited = global
    ? {
        defaultGroup: global.defaultGroup ?? builtinConfig.defaultGroup,
        groupNames: global.groupNames,
        groups: global.groups,
        reviewerChains: globalReviewerChains,
      }
    : baseInherited;
  const project = parseConfigFromFile(projectFile, false, projectInherited, registryTypes, registryReviewers, true);
  const globalDefaultGroup = global?.defaultGroup ?? builtinConfig.defaultGroup!;
  const globalPolicy = buildPolicy(cwd, baseGroupNames, baseGroups, baseReviewerChains, thirdPartyDigestEntries, registryTypes, registryReviewers, global, undefined, false);
  const projectPolicy = buildPolicy(cwd, baseGroupNames, baseGroups, baseReviewerChains, thirdPartyDigestEntries, registryTypes, registryReviewers, global, project, true);
  const globalOrigins = new Map<Group, Origin>();
  for (const group of baseGroups.values()) globalOrigins.set(group, builtinOrigin);
  for (const group of global?.groups.values() ?? []) if (!globalOrigins.has(group)) globalOrigins.set(group, globalOrigin);
  const { loosens, reasons } = detectProjectPolicyLoosening(
    cwd,
    globalDefaultGroup,
    projectInherited,
    globalOrigins,
    project,
    globalPolicy,
    projectPolicy,
    registryTypes,
    registryReviewers,
  );

  if (!loosens) {
    if (stored !== undefined) {
      const hashUpdated = saveVerifiedTrustedProjectHashes(cwd, initialCanonicalCwd, hashes);
      return { status: "not_loosening", hashes, projectConfigPath: projectFile.path, hashUpdated };
    }
    return { status: "not_loosening", hashes, projectConfigPath: projectFile.path, hashUpdated: false };
  }

  const changeKind = stored === undefined
    ? "initial"
    : stored.globalHash !== hashes.globalHash && stored.projectHash !== hashes.projectHash
      ? "both_changed"
      : stored.globalHash !== hashes.globalHash
        ? "global_changed"
        : "project_changed";

  return {
    status: "prompt_required",
    hashes,
    projectConfigPath: projectFile.path,
    reasons,
    changeKind,
  };
}

export function loadPolicy(
  cwd: string,
  trusted: boolean,
  options?: { allowProjectLoosening?: ProjectLooseningOption },
): Policy & { approvalTimeoutMs: number } {
  const { registryTypes, registryReviewers, baseGroupNames, baseGroups, baseReviewerChains, thirdPartyDigestEntries } = compileBaseLayers();

  const baseInherited = {
    defaultGroup: builtinConfig.defaultGroup,
    groupNames: baseGroupNames,
    groups: baseGroups,
    reviewerChains: baseReviewerChains,
  };
  const globalFile = readConfigFileSource(userConfigPath());
  const global = globalFile
    ? parseConfigFromFile(globalFile, true, baseInherited, registryTypes, registryReviewers, true)
    : undefined;
  const projectFile = trusted ? readConfigFileSource(projectConfigPath(cwd)) : undefined;
  const actualHashes: ProjectConfigHashes | undefined = projectFile
    ? { globalHash: globalFile?.hash ?? null, projectHash: projectFile.hash }
    : undefined;
  let preferProject: boolean;
  const allowOpt = options?.allowProjectLoosening;
  if (typeof allowOpt === "boolean") {
    preferProject = allowOpt;
  } else if (allowOpt !== undefined) {
    const cwdMatches = allowOpt.expectedCwd === undefined || normalizeProjectPath(cwd) === allowOpt.expectedCwd;
    preferProject = Boolean(
      cwdMatches &&
      actualHashes !== undefined &&
      actualHashes.globalHash === allowOpt.expectedHashes.globalHash &&
      actualHashes.projectHash === allowOpt.expectedHashes.projectHash &&
      hashesMatch(getTrustedProjectHashes(cwd), actualHashes),
    );
  } else {
    preferProject = Boolean(actualHashes && hashesMatch(getTrustedProjectHashes(cwd), actualHashes));
  }
  const globalReviewerChains = global?.reviewerChains ?? baseReviewerChains;
  const projectInherited = global
    ? {
        defaultGroup: global.defaultGroup ?? builtinConfig.defaultGroup,
        groupNames: global.groupNames,
        groups: global.groups,
        reviewerChains: globalReviewerChains,
      }
    : baseInherited;
  const project = projectFile
    ? parseConfigFromFile(projectFile, false, projectInherited, registryTypes, registryReviewers, preferProject)
    : undefined;

  return buildPolicy(cwd, baseGroupNames, baseGroups, baseReviewerChains, thirdPartyDigestEntries, registryTypes, registryReviewers, global, project, preferProject);
}

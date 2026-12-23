import { createHash } from "node:crypto";
import { lstatSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, isAbsolute, join, posix, resolve as resolvePath, sep } from "node:path";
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
import { isModelReviewerLooseningGlobal, validateModelReviewerConfig, type ModelReviewerConfig } from "./model-reviewer.ts";
import { pathGlobMatcher } from "./path-globs.ts";
import {
  ancestorDistance,
  domainHost,
  domainPattern,
  expandHome,
  filesystemPaths,
  filesystemPattern,
  isSandboxGlob,
  isWithin,
  matchesDomain,
  nativePathMatcher,
  nativePathSpelling,
  nativePathVariants,
  sandboxFilesystemPattern,
  sandboxGlobBase,
  sandboxGlobMatcher,
  unaliasedPath,
  unaliasedRegularFile,
} from "./sandbox-policy.ts";

const actions = ["allow", "deny", "ask", "review"] as const;
export type Action = typeof actions[number];
type ResolvedAction = Action | "allowRead";

export type CompiledReviewer = {
  name: string;
  config: unknown;
  fallback: string;
};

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

type ToolGroup = {
  type: "tool";
  tools: Rules<ToolRule>;
};
type UserShellGroup = {
  type: "userShell";
  target: string;
};
type SandboxGroup = {
  type: "sandbox";
  sandbox: Record<Resource, Rules<string>>;
  unixSocketsWildcard?: Action;
  filesystemSubtrees?: ReadonlySet<string>;
};
type CustomGroup = {
  type: string;
  compiled: unknown;
  references: readonly string[];
};
type Group = ToolGroup | UserShellGroup | SandboxGroup | CustomGroup;

function emptySandbox(): SandboxGroup["sandbox"] {
  return { network: new Map(), filesystem: new Map(), unixSockets: new Map(), unauthenticatedSocksProxy: new Map() };
}

type SocksListenerDecision = { action: "allow" | "deny" } | { action: string; rules: string };
export type SandboxPolicy = {
  selection: string;
  unixSocketPaths(optionalEnvironment?: NodeJS.ProcessEnv): { literal: string[]; subtree: string[]; allowAll: boolean };
  unixSocket(socketPath: string, defaultAction?: Action): string;
  unauthenticatedSocksEndpointDecision(includeShipped?: boolean, defaultAction?: Action): ((endpoint: string) => SocksListenerDecision) | undefined;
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
  reviewers?: ReadonlyMap<string, CompiledReviewer>;
  allowProjectPolicyLooseningGlobal: boolean;
  approvalTimeoutMs: number;
  sourceDigest?: string;
};

type TypeResolver = (referencingGroup: string, typeName: string) => string | undefined;

function isPolicyType(name: string, registryTypes: ReadonlyMap<string, PolicyTypeDefinition<any, any>>): boolean {
  return BUILTIN_POLICY_TYPES.has(name) || registryTypes.has(name);
}

function groupNameOf(targetId: string): string {
  const dot = targetId.indexOf(".");
  return dot === -1 ? targetId : targetId.slice(0, dot);
}

type SessionAction = Exclude<Action, "ask" | "review">;
type SessionToolTarget = SessionAction | string;
type SessionArgument = [pattern: string, action: SessionToolTarget, pathPattern?: string];
export type SessionRules = {
  cwd: string;
  tools: [pattern: string, rule: SessionToolTarget | SessionArgument[]][];
  filesystem: [pattern: string, action: SessionAction | "allowRead"][];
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
const configPath = ["config", "permission-groups.json"];
const legacyConfigPath = ["extensions", "pi-permission-groups", "config.json"];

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
    for (const part of [host, port]) {
      if (/\[[^\]]*$/.test(part) || /\[\]/.test(part)) return;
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
    return 'network wildcard "*" is only valid for "deny"; use string shorthand (e.g. "network": "allow") or "" for fallback';
  }
  if (kind === "unixSockets" && process.platform !== "darwin" && action === "allow") {
    return "Unix socket path grants are only supported on macOS";
  }
}

function isAction(name: string): name is Action {
  return actions.some((action) => action === name);
}

function isReadOnlyAction(name: unknown): name is "allowRead" {
  return name === "allowRead";
}

function isTerminalAction(name: string): name is ResolvedAction {
  return isAction(name) || isReadOnlyAction(name);
}

function typeTerminalActions(typeName: string, registryTypes: ReadonlyMap<string, PolicyTypeDefinition<any, any>>): ReadonlySet<string> {
  if (typeName === "tool") return new Set(["allow", "deny", "ask", "review"]);
  if (typeName === "userShell") return new Set(["allow", "deny", "ask", "review"]);
  if (typeName === "sandbox") return new Set(["allow", "deny", "ask", "review", "allowRead"]);
  const custom = registryTypes.get(typeName);
  return new Set(custom?.terminalActions ?? ["allow", "deny", "ask", "review"]);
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

function supportsSandboxRouteSelector(pattern: string): boolean {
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

function supportsArgumentSelector(pattern: string) {
  return [...sandboxTools, "codemode"].some((tool) => matchesToolSelector(tool, pattern));
}

function validPattern(value: unknown): value is string {
  return typeof value === "string" && Boolean(value.trim()) && !value.includes("\0");
}

function sessionAction(value: unknown): value is SessionAction {
  return value === "allow" || value === "deny";
}

function validSessionToolTarget(value: unknown, pattern: string): value is SessionToolTarget {
  if (sessionAction(value)) return true;
  if (!validPattern(value)) return false;
  if (value === "ask" || value === "review" || value === "pass" || value === "allowRead" || value === "*" || value === "**") return false;
  return supportsSandboxRouteSelector(pattern);
}

export function emptySessionRules(cwd: string): SessionRules {
  return { cwd, tools: [], filesystem: [], network: [], unixSockets: [], unauthenticatedSocksProxy: [] };
}

function validSessionPathGlob(argument: unknown, pathPattern: unknown): boolean {
  if (!validPattern(argument) || typeof pathPattern !== "string" || !pathPattern || pathPattern.includes("\0")) return false;
  if (!argument.startsWith("~") && !argument.includes("${")) return pathPattern === argument;
  try { return pathPattern === expandPathGlob(argument, "Session rule"); } catch { return false; }
}

export function isSessionRules(value: unknown): value is SessionRules {
  const uniqueEntries = (list: unknown, check: (entry: unknown[]) => boolean) => {
    if (!Array.isArray(list)) return false;
    const keys = new Set<string>();
    for (const entry of list) {
      if (!Array.isArray(entry) || !validPattern(entry[0]) || keys.has(entry[0]) || !check(entry)) return false;
      keys.add(entry[0]);
    }
    return true;
  };
  return isRecord(value) && typeof value.cwd === "string" && isAbsolute(value.cwd) && !value.cwd.includes("\0") &&
    uniqueEntries(value.tools, ([pattern, rule, ...rest]) => !rest.length && typeof pattern === "string" && (
      validSessionToolTarget(rule, pattern) || (supportsArgumentSelector(pattern) &&
        Array.isArray(rule) && rule.length > 0 && uniqueEntries(rule, ([argument, action, pathPattern, ...extra]) => !extra.length &&
          validSessionToolTarget(action, pattern) &&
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

export function applySessionRuleUpdate(
  current: SessionRules,
  [kind, second, third, ...patterns]: string[],
  options?: { sandboxTargets?: ReadonlySet<string> },
): { rules: SessionRules; message: string } {
  const at = "Session rule";
  const [action, selector] = kind === "sandbox" ? [third, second] : [second, third];
  if (!validPattern(selector) || !patterns.every(validPattern)) invalid(at, "expected non-empty patterns without NUL characters");
  if (kind === "tool" && (sessionAction(action) || (validPattern(action) && options?.sandboxTargets?.has(action)))) {
    if (!sessionAction(action) && !supportsSandboxRouteSelector(selector)) {
      invalid(at, `sandbox policy ${JSON.stringify(action)} requires a tool with a supported sandbox route, not ${JSON.stringify(selector)}`);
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
  invalid(at, "expected tool allow|deny|<sandbox-group> <tool-pattern> [<argument-pattern> ...], sandbox filesystem allow|allowRead|deny <path-pattern> ..., or sandbox network|unixSockets|unauthenticatedSocksProxy allow|deny <pattern> ...");
}

export function updateSessionRules(current: SessionRules, words: string[], options?: { sandboxTargets?: ReadonlySet<string> }): SessionRules {
  return applySessionRuleUpdate(current, words, options).rules;
}

function sessionToolGroup(session: SessionRules): ToolGroup {
  const tools = new Map<string, ToolRule>();
  for (const [selector, rule] of session.tools) {
    if (typeof rule === "string") tools.set(selector, rule);
    else {
      const paths = new Map<string, string>();
      for (const [, action, pattern] of rule) if (pattern !== undefined && !paths.has(pattern)) paths.set(pattern, action);
      tools.set(selector, { raw: new Map(rule.map(([pattern, action]) => [pattern, action])), paths: [...paths] });
    }
  }
  return { type: "tool", tools };
}

function parseTypedPolicy(
  groupName: string,
  policyType: string,
  rulesValue: unknown,
  location: string,
  allowedEnvironmentVariables: ReadonlySet<string>,
  shipped: boolean,
  registryTypes: ReadonlyMap<string, PolicyTypeDefinition<any, any>>,
): Group {
  const targetId = `${groupName}.${policyType}`;
  if (!BUILTIN_POLICY_TYPES.has(policyType) && !registryTypes.has(policyType)) {
    invalid(location, `unknown policy type ${JSON.stringify(policyType)}`);
  }
  const terminals = typeTerminalActions(policyType, registryTypes);
  const expandTarget = (dest: string): string => dest;

  if (policyType === "tool") {
    const tools = new Map<string, ToolRule>(
      entries(rulesValue, location, undefined, true).map(([pattern, rule]) => {
        const parsed = toolValue(rule, pattern, `${location}.${pattern}`, allowedEnvironmentVariables);
        if (typeof parsed === "string") return [pattern, expandTarget(parsed)];
        return [pattern, {
          raw: new Map([...parsed.raw].map(([k, v]) => [k, expandTarget(v)])),
          ...(parsed.paths ? { paths: parsed.paths.map(([p, v]): [string, string] => [p, expandTarget(v)]) } : {}),
        }];
      }),
    );
    return { type: "tool", tools };
  }

  if (policyType === "userShell") {
    const destination = expandTarget(target(rulesValue, location));
    if (isReadOnlyAction(destination)) invalid(location, `${destination} is only valid in sandbox filesystem rules`);
    return { type: "userShell", target: destination };
  }

  if (policyType === "sandbox") {
    const sandbox = emptySandbox();
    const filesystemSubtrees = new Set<string>();
    let unixSocketsWildcard: Action | undefined;
    const applySandboxString = (kind: Resource, rawDestination: string, at: string) => {
      const destination = expandTarget(rawDestination);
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
    if (isRecord(rulesValue)) {
      const sections = new Map(entries(rulesValue, location, [...resources]));
      for (const kind of resources) {
        if (!sections.has(kind)) continue;
        const at = `${location}.${kind}`;
        const sectionValue = sections.get(kind);
        if (isRecord(sectionValue)) {
          for (const [pattern, rawDestination] of targets(sectionValue, at, true)) {
            const destination = expandTarget(rawDestination);
            if (pattern === "") {
              sandbox[kind].set("", destination);
              continue;
            }
            const variable = environmentVariablePattern.exec(pattern)?.[1];
            const socketVariable = shipped && targetId === `${defaultConfig.defaultGroup}.sandbox` && kind === "unixSockets" ? variable : undefined;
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
      const destination = expandTarget(target(rulesValue, location));
      if (isReadOnlyAction(destination)) invalid(location, `${destination} is a reserved filesystem action`);
      for (const kind of resources) applySandboxString(kind, destination, location);
    }
    return { type: "sandbox", sandbox, unixSocketsWildcard, filesystemSubtrees };
  }

  const customType = registryTypes.get(policyType)!;
  const validated = customType.validateRules(rulesValue, {
    location,
    target: targetId,
    group: groupName,
    type: policyType,
    allowedEnvironmentVariables,
    isTerminalAction: (candidate) => terminals.has(candidate),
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
      if (!terminals.has(ref)) refs.push(ref);
    }
  }
  return { type: policyType, compiled: validated.compiled, references: refs };
}

function parseGroupBlock(
  groupName: string,
  definition: unknown,
  location: string,
  shipped: boolean,
  registryTypes: ReadonlyMap<string, PolicyTypeDefinition<any, any>>,
): Map<string, Group> {
  if (groupName.includes(".")) invalid(location, `group name ${JSON.stringify(groupName)} must not contain "."`);
  if (groupName === "*" || groupName === "**") invalid(location, "wildcard fallback keys cannot be group names");
  if (isReadOnlyAction(groupName)) invalid(location, `${groupName} is a reserved filesystem action`);
  if (isAction(groupName)) invalid(location, "built-in terminal actions cannot be declared as groups");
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
    if (policyType === "allowedEnvironmentVariables") continue;
    const at = `${location}.${policyType}`;
    if (policyType.includes(".")) invalid(at, `policy type name ${JSON.stringify(policyType)} must not contain "."`);
    const entry = parseTypedPolicy(groupName, policyType, rulesValue, at, allowedEnvironmentVariables, shipped, registryTypes);
    compiled.set(`${groupName}.${policyType}`, entry);
  }
  return compiled;
}

const reservedReviewerNames = new Set(["allow", "deny", "ask", "review", "allowRead", "__proto__", "constructor", "prototype", "*", "**"]);

function parseSingleReviewerEntry(
  name: string,
  rawEntry: unknown,
  location: string,
  registryReviewers: ReadonlyMap<string, ReviewerDefinition<any>>,
  allowFallbackKey: boolean,
): CompiledReviewer {
  if (!name || name.trim() !== name) invalid(location, "reviewer name must not be empty or have leading or trailing whitespace");
  if (name.startsWith("^") || name.startsWith("$")) {
    invalid(location, `reviewer name ${JSON.stringify(name)} cannot start with "^" or "$"`);
  }
  if (reservedReviewerNames.has(name)) invalid(location, `reserved name ${JSON.stringify(name)} cannot be a reviewer`);
  const isBuiltin = BUILTIN_REVIEWERS.has(name);
  const def = registryReviewers.get(name);
  if (!isBuiltin && !def) invalid(location, `unknown reviewer ${JSON.stringify(name)}`);
  if (!isRecord(rawEntry)) invalid(location, "expected an object");
  let fallback = "ask";
  const rest: Record<string, unknown> = {};
  for (const [key, val] of Object.entries(rawEntry)) {
    if (key === "fallback") {
      if (!allowFallbackKey) {
        invalid(`${location}.fallback`, '"fallback" is not allowed on "^" or "$" reviewer entries; fallback is wired automatically');
      }
      if (val === undefined || val === null) {
        fallback = "ask";
      } else {
        const dest = target(val, `${location}.fallback`);
        if (isReadOnlyAction(dest)) invalid(`${location}.fallback`, `${dest} is only valid in sandbox filesystem rules`);
        fallback = dest;
      }
    } else {
      rest[key] = val;
    }
  }
  let config: unknown = rest;
  if (name === "model-reviewer") {
    try {
      config = validateModelReviewerConfig(rest, { location, name });
    } catch (error) {
      invalid(location, error instanceof Error ? error.message : String(error));
    }
  } else if (isBuiltin) {
    const extra = Object.keys(rest);
    if (extra.length > 0) invalid(location, `unknown key ${JSON.stringify(extra[0])}`);
    config = {};
  } else if (def?.validateConfig) {
    config = def.validateConfig(rest, { location, name });
  } else {
    config = structuredClone(rest);
  }
  return { name, config, fallback };
}

function reviewerLooseningChecker(
  name: string,
  registryReviewers: ReadonlyMap<string, ReviewerDefinition<any>>,
): ((projectConfig: unknown, globalConfig: unknown, ctx: { location: string; name: string }) => boolean) | undefined {
  if (name === "model-reviewer") {
    return (projectConfig, globalConfig) =>
      isModelReviewerLooseningGlobal(
        projectConfig as ModelReviewerConfig,
        globalConfig as ModelReviewerConfig | undefined,
      );
  }
  if (name === "pi2.nvim") {
    return () => false;
  }
  return registryReviewers.get(name)?.isLooseningGlobal;
}

function assertProjectReviewerAllowed(
  compiled: CompiledReviewer,
  location: string,
  inherited: ReadonlyMap<string, CompiledReviewer> | undefined,
  registryReviewers: ReadonlyMap<string, ReviewerDefinition<any>>,
  allowOverride: boolean,
): void {
  const checker = reviewerLooseningChecker(compiled.name, registryReviewers);
  if (typeof checker !== "function") {
    invalid(
      location,
      `reviewer ${JSON.stringify(compiled.name)} does not implement isLooseningGlobal; project config cannot configure or loosen it`,
    );
  }
  let loosens: unknown;
  try {
    loosens = checker(compiled.config, inherited?.get(compiled.name)?.config, { location, name: compiled.name });
  } catch (error) {
    invalid(location, error instanceof Error ? error.message : String(error));
  }
  if (typeof loosens !== "boolean") {
    invalid(location, `reviewer ${JSON.stringify(compiled.name)}.isLooseningGlobal must return a boolean`);
  }
  if (loosens && !allowOverride) {
    invalid(
      location,
      `project config loosens global reviewer ${JSON.stringify(compiled.name)} unless allowProjectPolicyLooseningGlobal is true`,
    );
  }
}

function orderedReviewerChain(reviewers: ReadonlyMap<string, CompiledReviewer> | undefined): { chain: CompiledReviewer[]; tailFallback: string } {
  if (!reviewers || reviewers.size === 0) return { chain: [], tailFallback: "ask" };
  const chain: CompiledReviewer[] = [];
  const seen = new Set<string>();
  let cursor: string | undefined = reviewers.keys().next().value;
  let tailFallback = "ask";
  while (cursor !== undefined && reviewers.has(cursor) && !seen.has(cursor)) {
    seen.add(cursor);
    const node = reviewers.get(cursor)!;
    chain.push({ ...node });
    tailFallback = node.fallback;
    cursor = reviewers.has(node.fallback) ? node.fallback : undefined;
  }
  return { chain, tailFallback };
}

function parseReviewers(
  value: unknown,
  registryReviewers: ReadonlyMap<string, ReviewerDefinition<any>>,
): Map<string, CompiledReviewer> {
  const compiled = new Map<string, CompiledReviewer>();
  if (value === null) return compiled;
  for (const [name, rawEntry] of entries(value, "reviewers")) {
    const location = `reviewers.${name}`;
    if (name.startsWith("^") || name.startsWith("$")) {
      invalid(location, '"^" and "$" reviewer syntax is only valid in project config');
    }
    const entry = parseSingleReviewerEntry(name, rawEntry, location, registryReviewers, true);
    compiled.set(entry.name, entry);
  }
  return compiled;
}

function parseProjectReviewerOverlay(
  value: unknown,
  inherited: ReadonlyMap<string, CompiledReviewer> | undefined,
  registryReviewers: ReadonlyMap<string, ReviewerDefinition<any>>,
  allowOverride: boolean,
): Map<string, CompiledReviewer> {
  if (value === null) return new Map<string, CompiledReviewer>();
  const rawEntries = entries(value, "reviewers");
  if (rawEntries.length === 0) return new Map<string, CompiledReviewer>();

  const removals: [string, unknown][] = [];
  const prepends: [string, unknown][] = [];
  const appends: [string, unknown][] = [];
  const replacements: [string, unknown][] = [];
  for (const entry of rawEntries) {
    const [key, val] = entry;
    if (val === null) {
      if (key.startsWith("^") || key.startsWith("$")) {
        invalid(`reviewers.${key}`, 'cannot combine "^" or "$" prefix with null removal');
      }
      removals.push(entry);
    } else if (key.startsWith("^")) {
      prepends.push(entry);
    } else if (key.startsWith("$")) {
      appends.push(entry);
    } else {
      replacements.push(entry);
    }
  }

  const hasLinkedListEdits = removals.length > 0 || prepends.length > 0 || appends.length > 0;
  if (replacements.length > 0 && hasLinkedListEdits) {
    invalid("reviewers", 'cannot mix full reviewer definitions with null removals or "^"/"$" insertions');
  }

  if ((prepends.length > 0 || appends.length > 0) && !allowOverride) {
    const [first] = prepends[0] ?? appends[0];
    invalid(
      `reviewers.${first}`,
      `project config cannot use "^" or "$" reviewer syntax (${JSON.stringify(first)}) unless allowProjectPolicyLooseningGlobal is true`,
    );
  }

  if (hasLinkedListEdits) {
    const { chain, tailFallback } = orderedReviewerChain(inherited);
    const working = [...chain];
    for (const [targetName] of removals) {
      const location = `reviewers.${targetName}`;
      if (!targetName || targetName.trim() !== targetName) {
        invalid(location, "reviewer name must not be empty or have leading or trailing whitespace");
      }
      const idx = working.findIndex((node) => node.name === targetName);
      if (idx === -1) continue;
      working.splice(idx, 1);
    }

    const existingNames = new Set(working.map((node) => node.name));
    const compiledPrepends: CompiledReviewer[] = [];
    for (const [rawKey, rawVal] of prepends) {
      const name = rawKey.slice(1);
      const location = `reviewers.${rawKey}`;
      if (existingNames.has(name)) {
        invalid(location, `duplicate reviewer ${JSON.stringify(name)} in reviewer chain`);
      }
      const compiled = parseSingleReviewerEntry(name, rawVal, location, registryReviewers, false);
      assertProjectReviewerAllowed(compiled, location, inherited, registryReviewers, allowOverride);
      existingNames.add(name);
      compiledPrepends.push(compiled);
    }

    const compiledAppends: CompiledReviewer[] = [];
    for (const [rawKey, rawVal] of appends) {
      const name = rawKey.slice(1);
      const location = `reviewers.${rawKey}`;
      if (existingNames.has(name)) {
        invalid(location, `duplicate reviewer ${JSON.stringify(name)} in reviewer chain`);
      }
      const compiled = parseSingleReviewerEntry(name, rawVal, location, registryReviewers, false);
      assertProjectReviewerAllowed(compiled, location, inherited, registryReviewers, allowOverride);
      existingNames.add(name);
      compiledAppends.push(compiled);
    }

    const combined = [...compiledPrepends, ...working, ...compiledAppends];
    const next = new Map<string, CompiledReviewer>();
    for (let i = 0; i < combined.length; i++) {
      const node = combined[i]!;
      const fallback = i + 1 < combined.length ? combined[i + 1]!.name : tailFallback;
      next.set(node.name, { ...node, fallback });
    }
    return next;
  }

  const parsed = parseReviewers(value, registryReviewers);
  for (const [name, compiled] of parsed) {
    const location = `reviewers.${name}`;
    assertProjectReviewerAllowed(compiled, location, inherited, registryReviewers, allowOverride);
    const inheritedNode = inherited?.get(name);
    if (!allowOverride) {
      if (!inheritedNode) {
        invalid(
          location,
          `project config cannot add reviewer ${JSON.stringify(name)} unless allowProjectPolicyLooseningGlobal is true`,
        );
      }
      if (compiled.fallback !== inheritedNode.fallback) {
        const allowedTightening =
          compiled.fallback === "deny" ||
          (compiled.fallback === "ask" && inheritedNode.fallback !== "deny");
        if (!allowedTightening) {
          invalid(
            `${location}.fallback`,
            `project config cannot redirect reviewer ${JSON.stringify(name)} fallback unless allowProjectPolicyLooseningGlobal is true`,
          );
        }
      }
    }
  }
  return parsed;
}

function groupReferences(group: Group, includeReview = false): string[] {
  const keep = (dest: string) => (includeReview && dest === "review") || !isAction(dest);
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
      for (const next of rules.values()) if ((includeReview && next === "review") || !isTerminalAction(next)) refs.push(next);
    }
    return refs;
  }
  return [...(group as CustomGroup).references];
}

function validateGroupsGraph(
  groups: ReadonlyMap<string, Group>,
  registryTypes: ReadonlyMap<string, PolicyTypeDefinition<any, any>>,
  reviewers: ReadonlyMap<string, CompiledReviewer>,
  allRegisteredReviewers: ReadonlySet<string>,
  skipNames?: ReadonlySet<string>,
  projectFallback?: { projectGroupNames: ReadonlySet<string>; globalDefaultGroup: string },
): void {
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
    if (reviewers.has(name) || allRegisteredReviewers.has(name)) {
      invalid(`groups.${name}`, `policy target ${JSON.stringify(name)} conflicts with reviewer ${JSON.stringify(name)}`);
    }
  }
  for (const [name, group] of groups) {
    if (skipNames?.has(name)) continue;
    const location = `groups.${name}`;
    if (group.type === "tool") {
      const checkToolTarget = (pattern: string, dest: string, at: string) => {
        if (isAction(dest) || reviewers.has(dest)) return;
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
      if (!isAction(dest) && !reviewers.has(dest)) {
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
          if (isTerminalAction(dest)) {
            if (isReadOnlyAction(dest) && kind !== "filesystem") {
              invalid(`${location}.${kind}`, `${dest} is only valid in sandbox filesystem rules`);
            }
            continue;
          }
          if (reviewers.has(dest)) continue;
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
        if (!terminals.has(ref) && !groups.has(ref) && !reviewers.has(ref) && !isPolicyType(ref, registryTypes)) {
          invalid(location, `unknown policy target ${JSON.stringify(ref)}`);
        }
        if (ref === group.type) invalid(location, `cycle involving ${JSON.stringify(ref)}`);
      }
    }
  }

  for (const [name, reviewer] of reviewers) {
    const at = `reviewers.${name}.fallback`;
    const dest = reviewer.fallback;
    if (!isAction(dest) && !reviewers.has(dest) && !groups.has(dest)) {
      invalid(at, `unknown fallback target ${JSON.stringify(dest)}`);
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
    const stack = [...groupReferences(group)];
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
      for (const ref of groupReferences(targetGroup)) stack.push(ref);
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

  const entryReviewer = reviewers.keys().next().value;
  const visiting = new Set<string>();
  const visited = new Set<string>();
  function visit(name: string, refGroup: string): void {
    const key = `${refGroup}\0${name}`;
    if (visited.has(key)) return;
    if (visiting.has(key)) invalid(reviewers.has(name) ? "reviewers" : "groups", `cycle involving ${JSON.stringify(name)}`);
    const group = groups.get(name);
    if (group) {
      visiting.add(key);
      for (const next of groupReferences(group, true)) {
        if (next === "review") {
          if (entryReviewer !== undefined) visit(entryReviewer, refGroup);
        } else if (isPolicyType(next, registryTypes)) {
          const resolved = resolveSameOrInheritedType(refGroup, next);
          if (resolved !== undefined) visit(resolved, refGroup);
        } else {
          visit(next, refGroup);
        }
      }
      visiting.delete(key);
      visited.add(key);
      return;
    }
    const reviewer = reviewers.get(name);
    if (reviewer) {
      visiting.add(key);
      const next = reviewer.fallback;
      if (next === "review") {
        if (entryReviewer !== undefined) visit(entryReviewer, refGroup);
      } else if (!isAction(next)) {
        visit(next, refGroup);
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
  for (const name of reviewers.keys()) visit(name, "");

  // Enforce that configured reviewers form a single linked list starting at entryReviewer
  // with no unreferenced or disconnected reviewers.
  if (entryReviewer !== undefined) {
    const reachable = new Set<string>();
    let cursor: string | undefined = entryReviewer;
    while (cursor !== undefined && reviewers.has(cursor) && !reachable.has(cursor)) {
      reachable.add(cursor);
      const next: string = reviewers.get(cursor)!.fallback;
      cursor = reviewers.has(next) ? next : undefined;
    }
    for (const name of reviewers.keys()) {
      if (!reachable.has(name)) {
        invalid(
          `reviewers.${name}`,
          `reviewer ${JSON.stringify(name)} is not referenced by the reviewer chain starting at ${JSON.stringify(entryReviewer)}; reviewers must form a single linked list`,
        );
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
    if (typeof typeDef.isLooseningGlobal !== "function") {
      invalid(
        location,
        `policy type ${JSON.stringify(entry.type)} does not implement isLooseningGlobal; project config cannot configure or loosen it`,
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
    let loosens: unknown;
    try {
      loosens = typeDef.isLooseningGlobal((entry as CustomGroup).compiled, globalCompiled, {
        location,
        type: entry.type,
        projectTarget: targetId,
        ...(globalTarget ? { globalTarget } : {}),
      });
    } catch (error) {
      invalid(location, error instanceof Error ? error.message : String(error));
    }
    if (typeof loosens !== "boolean") {
      invalid(location, `policy type ${JSON.stringify(entry.type)}.isLooseningGlobal must return a boolean`);
    }
    if (loosens && !allowLoosening) {
      invalid(
        location,
        `project config loosens global policy for type ${JSON.stringify(entry.type)} unless allowProjectPolicyLooseningGlobal is true`,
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
  if (allowLoosening) return;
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
    if (projectTarget === globalTarget) continue;
    if (projectTarget && projectCompiledTargets.has(projectTarget)) continue;
    if (projectTarget === undefined) {
      invalid(
        location,
        `project defaultGroup ${JSON.stringify(defaultGroup)} drops global policy for type ${JSON.stringify(typeName)} unless allowProjectPolicyLooseningGlobal is true`,
      );
    }
    if (typeof typeDef.isLooseningGlobal !== "function") {
      invalid(
        location,
        `policy type ${JSON.stringify(typeName)} does not implement isLooseningGlobal; project defaultGroup cannot change its effective target`,
      );
    }
    const projectCompiled = (groups.get(projectTarget) as CustomGroup).compiled;
    const globalCompiled = globalTarget ? (inherited.groups.get(globalTarget) as CustomGroup).compiled : undefined;
    let loosens: unknown;
    try {
      loosens = typeDef.isLooseningGlobal(projectCompiled, globalCompiled, {
        location,
        type: typeName,
        projectTarget,
        ...(globalTarget ? { globalTarget } : {}),
      });
    } catch (error) {
      invalid(location, error instanceof Error ? error.message : String(error));
    }
    if (typeof loosens !== "boolean") {
      invalid(location, `policy type ${JSON.stringify(typeName)}.isLooseningGlobal must return a boolean`);
    }
    if (loosens) {
      invalid(
        location,
        `project defaultGroup ${JSON.stringify(defaultGroup)} loosens global policy for type ${JSON.stringify(typeName)} unless allowProjectPolicyLooseningGlobal is true`,
      );
    }
  }
}

function parseConfig(
  value: unknown,
  global: boolean,
  inherited: { defaultGroup?: string; groupNames: ReadonlySet<string>; groups: ReadonlyMap<string, Group>; reviewers: ReadonlyMap<string, CompiledReviewer> } | undefined,
  registryTypes: ReadonlyMap<string, PolicyTypeDefinition<any, any>>,
  registryReviewers: ReadonlyMap<string, ReviewerDefinition<any>>,
  allowProjectLoosening = false,
): Config {
  const shipped = value === defaultConfig;
  const keys = ["groups", "defaultGroup", "reviewers"];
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
  const groupNames = new Set(inherited?.groupNames);
  const definedGroupNames = new Set<string>();
  const groups = new Map(inherited?.groups);
  const projectCompiledTargets = new Set<string>();
  for (const [groupName, definition] of root.has("groups") ? entries(root.get("groups"), "groups") : []) {
    const location = `groups.${groupName}`;
    if (groupNames.has(groupName)) invalid(location, `cannot redefine group ${JSON.stringify(groupName)}`);
    const compiled = parseGroupBlock(groupName, definition, location, shipped, registryTypes);
    if (!global) {
      assertProjectCustomTypesAllowed(compiled, inherited, registryTypes, allowProjectLoosening);
    }
    groupNames.add(groupName);
    definedGroupNames.add(groupName);
    for (const [targetId, entry] of compiled) {
      groups.set(targetId, entry);
      if (!global) projectCompiledTargets.add(targetId);
    }
  }

  const reviewers = root.has("reviewers")
    ? (global
        ? parseReviewers(root.get("reviewers"), registryReviewers)
        : parseProjectReviewerOverlay(root.get("reviewers"), inherited?.reviewers, registryReviewers, allowProjectLoosening))
    : undefined;
  const effectiveReviewers = reviewers ?? inherited?.reviewers ?? new Map<string, CompiledReviewer>();

  let defaultGroup: string | undefined;
  if (root.has("defaultGroup")) {
    const at = "config.defaultGroup";
    defaultGroup = target(root.get("defaultGroup"), at);
    if (isReadOnlyAction(defaultGroup)) invalid(at, `${defaultGroup} is a reserved filesystem action`);
    if (!groupNames.has(defaultGroup)) invalid(at, `unknown group ${JSON.stringify(defaultGroup)}`);
    if (!global && inherited) {
      assertProjectDefaultGroupCustomTypesAllowed(defaultGroup, groups, definedGroupNames, projectCompiledTargets, inherited, registryTypes, allowProjectLoosening);
    }
  }

  const allRegisteredReviewers = new Set<string>([...BUILTIN_REVIEWERS, ...registryReviewers.keys()]);
  validateGroupsGraph(
    groups,
    registryTypes,
    effectiveReviewers,
    allRegisteredReviewers,
    inherited && !reviewers ? new Set(inherited.groups.keys()) : undefined,
    !global && inherited?.defaultGroup ? { projectGroupNames: definedGroupNames, globalDefaultGroup: inherited.defaultGroup } : undefined,
  );

  return {
    defaultGroup,
    groupNames,
    definedGroupNames,
    groups,
    reviewers,
    allowProjectPolicyLooseningGlobal: allowProjectPolicyLooseningGlobal === true,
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
};

function decisionPriority(decision: Pick<RankedDecision, "target" | "isTerminal">): number {
  if (!decision.isTerminal) return 3;
  if (decision.target === "deny") return 0;
  if (decision.target === "ask") return 1;
  if (decision.target === "review") return 2;
  return 4;
}

function compareSpecificity(a: Specificity, b: Specificity): number {
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    if ((a[i] ?? 0) !== (b[i] ?? 0)) return (a[i] ?? 0) - (b[i] ?? 0);
  }
  return 0;
}

function compareDecisions(a: RankedDecision, b: RankedDecision, preferProject: boolean): number {
  const specificity = compareSpecificity(a.specificity, b.specificity);
  if (specificity !== 0) return specificity;
  if (!a.isTerminal && !b.isTerminal) return 0;
  const project = Number(b.origin === projectOrigin) - Number(a.origin === projectOrigin);
  const priority = decisionPriority(a) - decisionPriority(b);
  const preferProjectTie = preferProject && a.isTerminal && b.isTerminal;
  return (preferProjectTie ? project : 0) || priority || b.origin - a.origin;
}

type DecisionBucket = { terminal?: RankedDecision; route?: RankedDecision };

function addToBucket(bucket: DecisionBucket, candidate: RankedDecision | undefined, preferProject: boolean, firstWins = false): void {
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
    if (!bucket.terminal || compareDecisions(candidate, bucket.terminal, preferProject) < 0) {
      bucket.terminal = candidate;
    }
  } else if (!bucket.route) {
    bucket.route = candidate;
  }
}

function mergeBucket(into: DecisionBucket, from: DecisionBucket | undefined, preferProject: boolean, firstWins = false): void {
  if (!from) return;
  addToBucket(into, from.terminal, preferProject, firstWins);
  addToBucket(into, from.route, preferProject, firstWins);
}

function pickBucket(bucket: DecisionBucket | undefined): RankedDecision | undefined {
  if (!bucket) return undefined;
  if (!bucket.terminal) return bucket.route;
  if (!bucket.route) return bucket.terminal;
  return decisionPriority(bucket.terminal) <= decisionPriority(bucket.route) ? bucket.terminal : bucket.route;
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

function resolveTools(
  groups: ReadonlyMap<string, Group>,
  reviewers: ReadonlyMap<string, CompiledReviewer>,
  entry: string | ToolGroup | undefined,
  tool: string,
  input: Record<string, unknown>,
  cwd: string,
  origins: GroupOrigins,
  preferProject: boolean,
  session?: SessionRules,
  registryTypes: ReadonlyMap<string, PolicyTypeDefinition<any, any>> = new Map(),
  resolveGroupType?: TypeResolver,
  referencingGroup?: string,
): { decision?: RankedDecision; safetyDeny: boolean } {
  const refGroup = referencingGroup ?? (typeof entry === "string" ? groupNameOf(entry) : undefined);
  const resolveBareType = (dest: string): string | undefined =>
    refGroup !== undefined && resolveGroupType ? resolveGroupType(refGroup, dest) : (refGroup !== undefined && groups.has(`${refGroup}.${dest}`) ? `${refGroup}.${dest}` : undefined);
  const hasPath = supportsPathRules(tool);
  const hasSource = tool === "codemode";
  const hasSubject = hasPath || hasSource || commandTools.has(tool);
  const subject = hasPath ? pathSubject(tool, input) : hasSource ? input.code : input.command;
  let matcher: ReturnType<typeof pathGlobMatcher> | undefined;
  let shippedMatcher: ReturnType<typeof pathGlobMatcher> | undefined;
  function matcherFor(group: Group) {
    if (group === builtinToolEntry) return shippedMatcher ??= shippedPathMatcher(cwd, tool, input);
    if (typeof subject !== "string" || !subject || subject.includes("\0")) return { valid: false } as const;
    return matcher ??= pathGlobMatcher(cwd, subject);
  }
  let safetyDeny = false;
  const groupNames = new Map([...groups].map(([name, group]) => [group, name]));

  function toolRules(group: ToolGroup) {
    return matches(group.tools, tool, (rule) => hasSubject || typeof rule === "string",
      (pattern) => pattern === "");
  }

  type Target = { name: string; specificity: Specificity; alias?: boolean };
  function toolTargets(group: ToolGroup, rule: ToolRule): Target[] {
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
    const pathMatcher = matcherFor(group);
    if (!pathMatcher.valid) {
      // An invalid argument cannot fall through a reachable path restriction.
      if (rule.paths.some(([, name]) => potentialRestriction(name))) safetyDeny = true;
      return [];
    }
    return [...rule.paths].flatMap(([pattern, name]) => {
      if (pattern === "") return [{ name, alias: false, specificity: unconditionalSpecificity }];
      const { direct, linked } = pathMatcher.match(pattern, session?.cwd);
      const exact = session ? pattern === subject && (session.cwd === cwd || isAbsolute(pattern)) :
        !/[*?\[\]{}()]/.test(pattern) || pattern === subject;
      return direct || linked ? [{ name, alias: !direct, specificity: exact ? exactSpecificity : globSpecificity(pattern) }] : [];
    }).sort((a, b) => compareSpecificity(a.specificity, b.specificity));
  }

  const restrictions = new Map<string, boolean>();
  function potentialRestriction(name: string): boolean {
    if (isAction(name)) return name === "deny" || name === "ask" || name === "review";
    if (reviewers.has(name)) return true;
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

  type ToolDecisions = { decision: DecisionBucket; strictDecision: DecisionBucket };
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
    for (const { rule, specificity: selector } of toolRules(group)) {
      const targets = toolTargets(group, rule);
      const decisions = targets.map(({ name: dest, specificity: argument, alias }) => {
        const linked = throughLink || alias === true;
        matchedLink ||= linked;
        const specificity = [selector[0], selector[1] ?? 0, selector[2] ?? 0, selector[3] ?? 0, ...argument];
        if (isSessionGroup) {
          if (isAction(dest)) {
            const decision: RankedDecision = {
              target: dest,
              isTerminal: true,
              specificity,
              origin: sessionOrigin,
            };
            if (linked) safetyDeny ||= dest === "deny";
            else addToBucket(bestStrictDirect, decision, false, Boolean(session));
            const bucket = singleBucket(decision);
            return { decision: bucket, strictDecision: bucket };
          }
          const targetGroup = groups.get(dest);
          if (targetGroup && targetGroup.type === "sandbox") {
            const decision: RankedDecision = {
              target: dest,
              isTerminal: false,
              targetType: "sandbox",
              specificity,
              origin: sessionOrigin,
            };
            if (!linked) addToBucket(bestStrictDirect, decision, false, Boolean(session));
            const bucket = singleBucket(decision);
            return { decision: bucket, strictDecision: bucket };
          }
          // Session tool rules targeting a non-existent or non-sandbox group fail closed.
          const decision: RankedDecision = {
            target: "deny",
            isTerminal: true,
            specificity,
            origin: sessionOrigin,
          };
          if (linked) safetyDeny = true;
          else addToBucket(bestStrictDirect, decision, false, Boolean(session));
          const bucket = singleBucket(decision);
          return { decision: bucket, strictDecision: bucket };
        }
        const isBareType = !isAction(dest) && !reviewers.has(dest) && isPolicyType(dest, registryTypes);
        const resolvedDest = isBareType ? (resolveBareType(dest) ?? dest) : dest;
        const targetGroup = !isAction(resolvedDest) ? groups.get(resolvedDest) : undefined;
        // Same-type (tool -> tool): follow reference and compare by specificity.
        if (targetGroup && targetGroup.type === "tool") return choose(resolvedDest, linked);
        // Terminal action OR cross-type reference (tool -> sandbox / reviewer): terminal outcome for tool type.
        const isTerminal = isAction(resolvedDest);
        const targetType = targetGroup ? targetGroup.type : isBareType ? dest : reviewers.has(resolvedDest) ? "reviewer" : undefined;
        const decision: RankedDecision = {
          target: resolvedDest,
          isTerminal,
          ...(targetType ? { targetType } : {}),
          specificity,
          origin,
          group: groupNames.get(group),
        };
        if (linked) safetyDeny ||= resolvedDest === "deny";
        else addToBucket(bestStrictDirect, decision, false, Boolean(session));
        const bucket = singleBucket(decision);
        return { decision: bucket, strictDecision: bucket };
      });
      // The independent alias guard must not use the project preference.
      if (targets.some(({ alias }) => alias)) {
        const ordinary = targets.findIndex(({ alias }) => !alias);
        safetyDeny ||= ordinary !== -1 && pickBucket(decisions[ordinary]?.strictDecision)?.target === "deny";
      }
      for (const next of decisions) {
        mergeBucket(selected.decision, next?.decision, preferProject, Boolean(session));
        mergeBucket(selected.strictDecision, next?.strictDecision, false, Boolean(session));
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
  );
  safetyDeny ||= matchedLink && pickBucket(bestStrictDirect)?.target === "deny";
  return { decision, safetyDeny };
}

function evaluateSandboxInput(cwd: string, sp: SandboxPolicy, input: unknown, policyName?: string): EvaluationResult {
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
    targetAction = sp.unixSocket(input.value, "review");
  } else {
    if (typeof input.value !== "string") {
      invalid("evaluateTarget", "sandbox unauthenticatedSocksProxy evaluation requires a string value");
    }
    const decideSocks = sp.unauthenticatedSocksEndpointDecision(true, "review");
    targetAction = decideSocks ? decideSocks(input.value).action : "review";
  }
  const isTerm = isAction(targetAction);
  return {
    target: targetAction,
    isTerminal: isTerm,
    ...(!isTerm ? { targetType: "reviewer" } : {}),
    specificity: [],
    ...(policyName ? { policy: policyName } : {}),
  };
}

function evaluatePolicyTarget(
  groups: ReadonlyMap<string, Group>,
  origins: GroupOrigins,
  registryTypes: ReadonlyMap<string, PolicyTypeDefinition<any, any>>,
  reviewers: ReadonlyMap<string, CompiledReviewer>,
  entryName: string,
  input: unknown,
  cwd: string,
  preferProject: boolean,
  session?: SessionRules,
  resolveGroupType?: TypeResolver,
  referencingGroup?: string,
): EvaluationResult | undefined {
  const entryGroup = groups.get(entryName);
  if (!entryGroup) invalid("evaluateTarget", `unknown policy target ${JSON.stringify(entryName)}`);
  const typeName = entryGroup.type;
  const terminals = typeTerminalActions(typeName, registryTypes);
  const refGroup = referencingGroup ?? groupNameOf(entryName);
  const resolveBareType = (dest: string): string | undefined =>
    resolveGroupType ? resolveGroupType(refGroup, dest) : (groups.has(`${refGroup}.${dest}`) ? `${refGroup}.${dest}` : undefined);

  if (typeName === "tool") {
    const toolInput = isRecord(input) ? input : {};
    const toolName = typeof toolInput.tool === "string" ? toolInput.tool : "";
    const args = isRecord(toolInput.input) ? toolInput.input : {};
    if (session?.tools.length) {
      const override = resolveTools(groups, reviewers, sessionToolGroup(session), toolName, args, cwd, origins, preferProject, session, registryTypes, resolveGroupType, refGroup);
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
    const { decision, safetyDeny } = resolveTools(groups, reviewers, entryName, toolName, args, cwd, origins, preferProject, undefined, registryTypes, resolveGroupType, refGroup);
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
    const sp = sandboxPolicy(cwd, groups, origins, registryTypes, reviewers, [entryName], preferProject, session, resolveGroupType, refGroup);
    return evaluateSandboxInput(cwd, sp, input, entryName);
  }

  if (typeName === "userShell") {
    const visited = new Set<string>();
    function resolveShell(name: string): RankedDecision | undefined {
      if (visited.has(name)) return undefined;
      visited.add(name);
      const group = groups.get(name);
      if (!group || group.type !== "userShell") return undefined;
      const dest = (group as UserShellGroup).target;
      if (isAction(dest)) {
        return { target: dest, isTerminal: true, specificity: [], origin: origins.get(group)!, group: name };
      }
      if (reviewers.has(dest)) {
        return { target: dest, isTerminal: false, targetType: "reviewer", specificity: [], origin: origins.get(group)!, group: name };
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
        if (terminals.has(dest)) {
          addToBucket(selected, {
            target: dest,
            isTerminal: true,
            specificity: candidate.specificity,
            origin,
            group: name,
            ...(candidate.metadata !== undefined ? { metadata: candidate.metadata } : {}),
          }, preferProject);
        } else {
          if (!declaredRefs.has(dest)) {
            throw new PolicyConfigurationError(
              `Policy ${JSON.stringify(name)} evaluator returned undeclared target ${JSON.stringify(dest)}.`,
            );
          }
          if (reviewers.has(dest)) {
            addToBucket(selected, {
              target: dest,
              isTerminal: false,
              targetType: "reviewer",
              specificity: candidate.specificity,
              origin,
              group: name,
              ...(candidate.metadata !== undefined ? { metadata: candidate.metadata } : {}),
            }, preferProject);
            continue;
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
              }, preferProject);
              continue;
            }
            throw new PolicyConfigurationError(
              `Policy ${JSON.stringify(name)} evaluator returned unknown target ${JSON.stringify(dest)}.`,
            );
          }
          if (next.type === typeName) {
            mergeBucket(selected, resolveCustom(resolvedDest), preferProject);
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
            }, preferProject);
          }
        }
      }
      cache.set(name, selected);
      return selected;
    } finally {
      visiting.delete(name);
    }
  }

  const decision = pickBucket(resolveCustom(entryName));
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

const emptyRegistryTypes: ReadonlyMap<string, PolicyTypeDefinition<any, any>> = new Map();
const emptyRegistryReviewers: ReadonlyMap<string, ReviewerDefinition<any>> = new Map();
const builtinConfig = parseConfig(defaultConfig, true, undefined, emptyRegistryTypes, emptyRegistryReviewers);
const builtinReviewers: ReadonlyMap<string, CompiledReviewer> = builtinConfig.reviewers ?? new Map();
const builtinToolEntry = builtinConfig.groups.get(`${defaultConfig.defaultGroup}.tool`) as ToolGroup;
const builtinSandboxEntry = builtinConfig.groups.get(`${defaultConfig.defaultGroup}.sandbox`) as SandboxGroup;

function isMissing(error: unknown): boolean {
  return isRecord(error) && error.code === "ENOENT";
}

function parseConfigSource(
  source: string,
  global: boolean,
  inherited: { groupNames: ReadonlySet<string>; groups: ReadonlyMap<string, Group>; reviewers: ReadonlyMap<string, CompiledReviewer> },
  registryTypes: ReadonlyMap<string, PolicyTypeDefinition<any, any>>,
  registryReviewers: ReadonlyMap<string, ReviewerDefinition<any>>,
  allowProjectReviewers = false,
): Config {
  const value: unknown = JSON.parse(source);
  // JSON.parse discards duplicate keys. Look at decoded member names in the
  // root, groups, group, reviewers, and reviewer objects before accepting.
  const stack: { location?: string; keys: Set<string>; key?: string }[] = [];
  for (const [token, member] of source.matchAll(/("(?:\\[\s\S]|[^"\\])*")[\t\n\r ]*:|"(?:\\[\s\S]|[^"\\])*"|[{}\[\]]/g)) {
    const parent = stack.at(-1);
    if (token === "{" || token === "[") {
      const location = token !== "{" ? undefined
        : !parent ? "config"
        : parent.location === "config" && parent.key === "groups" ? "groups"
        : parent.location === "groups" && parent.key !== undefined ? `groups.${parent.key}`
        : parent.location === "config" && parent.key === "reviewers" ? "reviewers"
        : parent.location === "reviewers" && parent.key !== undefined ? `reviewers.${parent.key}`
        : undefined;
      stack.push({ location, keys: new Set() });
    } else if (token === "}" || token === "]") stack.pop();
    else if (member !== undefined && parent?.location !== undefined) {
      const key = JSON.parse(member) as string;
      if (parent.keys.has(key)) invalid(parent.location, `duplicate key ${JSON.stringify(key)}`);
      parent.keys.add(key);
      parent.key = key;
    }
  }
  return parseConfig(value, global, inherited, registryTypes, registryReviewers, allowProjectReviewers);
}

function readConfig(
  path: string,
  global: boolean,
  inherited: { groupNames: ReadonlySet<string>; groups: ReadonlyMap<string, Group>; reviewers: ReadonlyMap<string, CompiledReviewer> },
  registryTypes: ReadonlyMap<string, PolicyTypeDefinition<any, any>>,
  registryReviewers: ReadonlyMap<string, ReviewerDefinition<any>>,
  allowProjectReviewers = false,
): Config | undefined {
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
    return { ...parseConfigSource(source, global, inherited, registryTypes, registryReviewers, allowProjectReviewers), sourceDigest: createHash("sha256").update(source).digest("hex") };
  } catch (error) {
    throw new Error(`${path}: ${error instanceof Error ? error.message : String(error)}`);
  }
}

function readConfigCandidates(
  paths: readonly string[],
  global: boolean,
  inherited: { groupNames: ReadonlySet<string>; groups: ReadonlyMap<string, Group>; reviewers: ReadonlyMap<string, CompiledReviewer> },
  registryTypes: ReadonlyMap<string, PolicyTypeDefinition<any, any>>,
  registryReviewers: ReadonlyMap<string, ReviewerDefinition<any>>,
  allowProjectReviewers = false,
): Config | undefined {
  for (const path of paths) {
    const config = readConfig(path, global, inherited, registryTypes, registryReviewers, allowProjectReviewers);
    if (config !== undefined) return config;
  }
  return undefined;
}

function sandboxPolicy(
  cwd: string,
  groups: ReadonlyMap<string, Group>,
  origins: GroupOrigins,
  registryTypes: ReadonlyMap<string, PolicyTypeDefinition<any, any>>,
  reviewers: ReadonlyMap<string, CompiledReviewer>,
  entries: string[],
  preferProject: boolean,
  session?: SessionRules,
  resolveGroupType?: TypeResolver,
  referencingGroup?: string,
): SandboxPolicy {
  const refGroup = referencingGroup ?? (entries.length > 0 ? groupNameOf(entries[0]) : undefined);
  const resolveBareType = (dest: string): string | undefined =>
    refGroup !== undefined && resolveGroupType ? resolveGroupType(refGroup, dest) : (refGroup !== undefined && groups.has(`${refGroup}.${dest}`) ? `${refGroup}.${dest}` : undefined);
  const sessionFilesystem = new Map<string, string>(session?.filesystem);
  const sessionNetwork = new Map<string, string>(session?.network);
  const sessionUnixSockets = new Map<string, string>(session?.unixSockets);
  const sessionSocks = new Map<string, string>(session?.unauthenticatedSocksProxy);
  const sessionGroup: SandboxGroup = {
    type: "sandbox",
    filesystemSubtrees: new Set(session?.filesystemSubtrees),
    sandbox: {
      filesystem: sessionFilesystem,
      network: sessionNetwork,
      unixSockets: sessionUnixSockets,
      unauthenticatedSocksProxy: sessionSocks,
    },
  };
  const roots = [...new Set(entries)].map((name) => {
    const group = groups.get(name);
    if (!group || group.type !== "sandbox") invalid("sandbox", `unknown sandbox group ${JSON.stringify(name)}`);
    return group as SandboxGroup;
  });

  type ResourceCandidate = { name: string; specificity: Specificity; uncertain?: true; exactLiteral?: boolean; pattern?: string };
  type ResourceCandidates = (rules: Rules<string>, subtrees?: ReadonlySet<string>, unixSocketsWildcard?: Action) => ResourceCandidate[];
  type Access = "read" | "write";
  type RuleSelector = readonly [group: string | null, pattern: string];
  type ResourceAction = ResolvedAction | (string & {});
  type ResourceDecision = RankedDecision & { action: ResourceAction; exactLiteral?: boolean; selectors?: readonly RuleSelector[] };
  const groupNames = new Map([...groups].map(([name, group]) => [group, name]));
  const permits = (action: ResourceAction | undefined) => action === "allow";
  const isPromptOrReview = (action: ResourceAction | undefined) => action === "ask" || action === "review" || (action !== undefined && reviewers.has(action));

  function bestResource(selected: ResourceDecision | undefined, decision: ResourceDecision): ResourceDecision {
    if (!selected) return decision;
    const best = compareDecisions(decision, selected, preferProject) < 0 ? decision : selected;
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
        for (const next of candidates(group.sandbox[kind], group.filesystemSubtrees, group.unixSocketsWildcard)) {
          const decision = target(group, next, uncertain);
          if (decision) selected = bestResource(selected, decision);
        }
      } finally {
        inProgress.delete(group);
      }
      seen.set(group, selected);
      return selected;
    }
    function target(group: SandboxGroup, next: ResourceCandidate, uncertain = false): ResourceDecision | undefined {
      const { name, specificity, exactLiteral, pattern } = next;
      uncertain ||= next.uncertain === true;
      const origin = group === sessionGroup ? sessionOrigin : origins.get(group)!;
      const toAction = (raw: string): ResourceAction | undefined => kind === "filesystem" && isReadOnlyAction(raw)
        ? (access === "read" ? "allow" : "deny")
        : isTerminalAction(raw) || reviewers.has(raw) ? raw : undefined;
      const action = toAction(name);
      const selector: RuleSelector | undefined = pattern === undefined ? undefined : [groupNames.get(group) ?? null, pattern];
      if (action) return uncertain && permits(action) ? undefined : {
        target: action,
        isTerminal: isTerminalAction(action),
        ...(reviewers.has(action) ? { targetType: "reviewer" } : {}),
        action,
        origin,
        specificity,
        exactLiteral: !uncertain && exactLiteral,
        selectors: selector && [selector],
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
          const evaluated = evaluatePolicyTarget(groups, origins, registryTypes, reviewers, currentTarget, resourceInput ?? { resource: kind }, cwd, preferProject, session, resolveGroupType, refGroup);
          if (!evaluated) break;
          if (evaluated.isTerminal) {
            const customAction = toAction(evaluated.target) ?? "deny";
            const decidingGroup = (evaluated.policy ? groups.get(evaluated.policy) : undefined) ?? groups.get(currentTarget);
            const decidingOrigin = (decidingGroup ? origins.get(decidingGroup) : undefined) ?? origin;
            decision = uncertain && permits(customAction) ? undefined : {
              target: customAction,
              isTerminal: true,
              action: customAction,
              origin: decidingOrigin,
              specificity,
              exactLiteral: !uncertain && exactLiteral,
              selectors: selector && [selector],
            };
            break;
          }
          if (evaluated.targetType === "reviewer" && reviewers.has(evaluated.target)) {
            const decidingGroup = (evaluated.policy ? groups.get(evaluated.policy) : undefined) ?? groups.get(currentTarget);
            const decidingOrigin = (decidingGroup ? origins.get(decidingGroup) : undefined) ?? origin;
            decision = {
              target: evaluated.target,
              isTerminal: false,
              targetType: "reviewer",
              action: evaluated.target,
              origin: decidingOrigin,
              specificity,
              exactLiteral: !uncertain && exactLiteral,
              selectors: selector && [selector],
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
          };
          break;
        }
      }
      if (!decision) return;
      if (!selector && !(decision.exactLiteral && !exactLiteral)) return decision;
      return {
        ...decision,
        exactLiteral: decision.exactLiteral && exactLiteral,
        selectors: selector && decision.selectors ? [selector, ...decision.selectors] : decision.selectors,
      };
    }
    return { resolve, target };
  }

  function decideResource(kind: Resource, candidates: ResourceCandidates, access: Access, resourceInput?: unknown): ResourceDecision | undefined {
    const { resolve } = resourceResolver(kind, candidates, access, resourceInput);
    const override = resolve(sessionGroup);
    if (override) return override;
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
          const next = groups.get(name);
          return !uncertain && next !== undefined && visit(next);
        });
      }
      if (!BUILTIN_POLICY_TYPES.has(group.type)) {
        return (group as CustomGroup).references.some((ref) => {
          const next = groups.get(ref);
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
          const named = groups.get(next);
          if (named && (!follow || follow(pattern, rules))) collect(named);
        }
      } else if (!BUILTIN_POLICY_TYPES.has(group.type)) {
        for (const ref of (group as CustomGroup).references) {
          const named = groups.get(ref);
          if (named) collect(named);
        }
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

  let paths: Map<string, string[]> | undefined;
  function rulePaths(pattern: string, rules: Rules<string>): string[] {
    const base = rules === sessionFilesystem ? session!.cwd : cwd;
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

  const builtinRoots = builtinSandboxEntry.sandbox.filesystem;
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
  const credentialRoots = () => resourcePatterns("filesystem").some(([, group]) => group === builtinSandboxEntry) ? [...builtinRoots]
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

  const pathDecision = (path: string, native: boolean, access: Access, symbolic = false, literalOnly = false): string =>
    decide("filesystem", filesystemCandidates(path, native, symbolic, literalOnly), access, { resource: "filesystem", value: path, access, native }) ?? "review";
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
    function visit(group: SandboxGroup, scopes: Scope[]) {
      const rules = group.sandbox.filesystem;
      for (const [pattern, name] of rules) {
        if (pattern === "") {
          const target = groups.get(name);
          if (target?.type === "sandbox") visit(target as SandboxGroup, scopes);
          else record(scopes);
          continue;
        }
        const glob = isSandboxGlob(pattern);
        for (const path of rulePaths(pattern, rules)) {
          const scope = { path, glob, base: glob ? sandboxGlobBase(path) : path };
          if (scopes.some((parent) => relation(scope, parent) === "disjoint")) continue;
          const next = [...scopes, scope];
          const target = groups.get(name);
          if (target?.type === "sandbox") visit(target as SandboxGroup, next);
          else record(next);
        }
      }
    }
    for (const group of [sessionGroup, ...roots]) visit(group, []);
    return patterns;
  }
  const subjectDecision = (subjects: string[], native: boolean, access: Access, literalOnly = false): string => {
    const decisions = subjects.map((path) => pathDecision(path, native, access, false, literalOnly));
    if (decisions.includes("deny")) return "deny";
    if (decisions.includes("ask")) return "ask";
    const reviewTarget = decisions.find((d) => d === "review" || reviewers.has(d));
    return reviewTarget ?? decisions[0] ?? "review";
  };
  const shippedSocks = builtinSandboxEntry.sandbox.unauthenticatedSocksProxy;

  return {
    selection: JSON.stringify([...new Set(entries)]),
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
          if (pattern === "") return [{ name, specificity: [2] }];
          const root = socketRule(pattern, rules);
          const result = match(root.path);
          return result && (root.subtree || (!subtree && result.distance === 0))
            ? [{ name, uncertain: result.uncertain, specificity: root.subtree ? [1, result.distance] : exactSpecificity }] : [];
        });
        if (wildcard !== undefined) list.push({ name: wildcard, specificity: [2] });
        return list;
      };
      const wildcardCandidates: ResourceCandidates = (rules, _, wildcard) => [
        ...(rules.has("") ? [{ name: rules.get("")!, specificity: [2] }] : []),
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
        if (!permits(subjectDecision([path], true, "read"))) return [];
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
    unixSocket(socketPath, defaultAction: Action = "review") {
      const kind = "unixSockets" as const;
      const optionalRule = (pattern: string, rules: Rules<string>) =>
        rules === builtinSandboxEntry.sandbox.unixSockets && environmentVariablePattern.test(pattern);
      const candidates = (path: string): ResourceCandidates => (rules, _, wildcard) => {
        const match = nativePathMatcher(path);
        const list = [...rules].flatMap<ResourceCandidate>(([pattern, name]) => {
          if (pattern === "") return [{ name, specificity: [2] }];
          if (optionalRule(pattern, rules)) return [];
          const ruleSubtree = pattern.endsWith("/**");
          const base = rules === sessionUnixSockets ? session!.cwd : cwd;
          return filesystemPaths(base, ruleSubtree ? pattern.slice(0, -3) : pattern).flatMap((root) => {
            const result = match(root);
            if (!result) return [];
            if (!ruleSubtree && result.distance > 0) return [];
            return [{ name, uncertain: result.uncertain, specificity: [1, result.distance, Number(ruleSubtree)] }];
          });
        });
        if (wildcard) list.push({ name: wildcard, specificity: [2] });
        return list;
      };
      const decisions = filesystemPaths(cwd, socketPath).map((path) => {
        const action = decide(kind, candidates(path), "read", { resource: kind, value: path });
        if (isReadOnlyAction(action)) {
          throw new PolicyConfigurationError(`Unix socket access cannot be restricted to read-only; ${action} is only valid in sandbox filesystem rules (resolved for ${JSON.stringify(path)}).`);
        }
        return action ?? defaultAction;
      });
      if (decisions.includes("deny")) return "deny";
      if (decisions.includes("ask")) return "ask";
      return decisions.find((d) => d === "review" || reviewers.has(d)) ?? decisions[0] ?? defaultAction;
    },
    unauthenticatedSocksEndpointDecision(includeShipped = true, defaultAction: Action = "deny") {
      const socksKind = "unauthenticatedSocksProxy" as const;
      if (!resourcePatterns(socksKind).some(([pattern, group]) => {
        const rules = group.sandbox[socksKind];
        const dest = rules.get(pattern)!;
        const resolvedDest = isPolicyType(dest, registryTypes) ? resolveBareType(dest) : dest;
        const destGroup = resolvedDest !== undefined ? groups.get(resolvedDest) : undefined;
        const hasCustomDest = destGroup !== undefined && destGroup.type !== "sandbox";
        return (pattern !== "" || isTerminalAction(dest) || hasCustomDest) && (includeShipped || rules !== shippedSocks);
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
        const socks = decideResource(socksKind, candidates, "read", { resource: socksKind, value: endpoint });
        if (socks && isReadOnlyAction(socks.action)) {
          throw new PolicyConfigurationError(`${socks.action} is only valid in sandbox filesystem rules, not sandbox.unauthenticatedSocksProxy (${endpoint}).`);
        }
        if (!socks) return isPromptOrReview(defaultAction) ? { action: defaultAction, rules: "[]" } : { action: defaultAction === "allow" ? "allow" : "deny" };
        if (isPromptOrReview(socks.action)) return isPromptOrReview(defaultAction) ? { action: socks.action, rules: JSON.stringify([socks.selectors ?? [], []]) } : { action: "deny" };
        if (socks.action !== "allow") return { action: "deny" };
        // Compare only configured decisions for the listener, never the CONNECT destination.
        const network = decideResource("network", hostCandidates(socksLoopback), "read", { resource: "network", value: socksLoopback });
        if (!network || compareSpecificity(network.specificity, socks.specificity) > 0) return { action: "allow" };
        if (isReadOnlyAction(network.action)) {
          throw new PolicyConfigurationError(`${network.action} is only valid in sandbox filesystem rules, not sandbox.network (${socksLoopback}).`);
        }
        if (network.action === "deny") return { action: "deny" };
        if (isPromptOrReview(network.action)) return { action: network.action, rules: JSON.stringify([socks.selectors ?? [], network.selectors ?? []]) };
        return { action: "allow" };
      };
    },
    domain(host) {
      const canonical = domainHost(host);
      if (canonical === undefined) return "deny";
      const decision = decide("network", hostCandidates(canonical), "read", { resource: "network", value: canonical });
      if (decision && isReadOnlyAction(decision)) {
        throw new PolicyConfigurationError(`${decision} is only valid in sandbox filesystem rules, not sandbox.network (${canonical}).`);
      }
      return decision ?? "review";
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

export type Policy = ((tool: string, input: Record<string, unknown>, session?: SessionRules) => string) & {
  approvalTimeoutMs: number;
  grantPolicy: string;
  defaultGroup: string;
  reviewers: ReadonlyMap<string, CompiledReviewer>;
  reviewerEntry: string | undefined;
  targetType(target: string): string | undefined;
  sandboxTargets(): ReadonlySet<string>;
  userShell(): string;
  sandbox(tool: string, input: Record<string, unknown>, session?: SessionRules): SandboxPolicy;
  sandboxTarget(target: string, session?: SessionRules): SandboxPolicy;
  defaultSandbox(session?: SessionRules): SandboxPolicy;
  evaluate(typeName: string, input: unknown, options?: { session?: SessionRules }): EvaluationResult | undefined;
  evaluateTarget(target: string, input: unknown, options?: { session?: SessionRules; referencingGroup?: string }): EvaluationResult | undefined;
};

function userAgentDir(): string {
  const envDir = process.env.PI_CODING_AGENT_DIR;
  let agentDir = envDir || join(homedir(), ".pi", "agent");
  if (envDir === "~") agentDir = homedir();
  else if (envDir?.startsWith("~/")) agentDir = join(homedir(), envDir.slice(2));
  return agentDir;
}

function userConfigPaths(): string[] {
  const agentDir = userAgentDir();
  return [join(agentDir, ...configPath), join(agentDir, ...legacyConfigPath)];
}

function projectConfigPaths(cwd: string): string[] {
  return [join(cwd, ".pi", ...configPath), join(cwd, ".pi", ...legacyConfigPath)];
}

export function loadPolicy(cwd: string, trusted: boolean): Policy & { approvalTimeoutMs: number } {
  const registryTypes = listTypes();
  const registryGroups = listGroups();
  const registryReviewers = listReviewers();
  const allRegisteredReviewers = new Set<string>([...BUILTIN_REVIEWERS, ...registryReviewers.keys()]);

  // Compile 3rd-party registered groups on top of built-in groups.
  const baseGroupNames = new Set<string>(builtinConfig.groupNames);
  const baseGroups = new Map<string, Group>(builtinConfig.groups);
  const thirdPartyDigestEntries: [string, unknown][] = [];
  for (const [groupName, definition] of registryGroups) {
    const location = `groups.${groupName}`;
    if (baseGroupNames.has(groupName)) invalid(location, `cannot redefine group ${JSON.stringify(groupName)}`);
    const compiled = parseGroupBlock(groupName, definition, location, false, registryTypes);
    baseGroupNames.add(groupName);
    for (const [targetId, group] of compiled) baseGroups.set(targetId, group);
    thirdPartyDigestEntries.push([groupName, definition]);
  }
  validateGroupsGraph(baseGroups, registryTypes, builtinReviewers, allRegisteredReviewers, new Set(builtinConfig.groups.keys()));

  // Validate 3rd-party type defaultTarget if declared.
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

  const baseInherited = {
    defaultGroup: builtinConfig.defaultGroup,
    groupNames: baseGroupNames,
    groups: baseGroups,
    reviewers: builtinReviewers,
  };
  const global = readConfigCandidates(userConfigPaths(), true, baseInherited, registryTypes, registryReviewers, true);
  const preferProject = global?.allowProjectPolicyLooseningGlobal ?? builtinConfig.allowProjectPolicyLooseningGlobal;
  const globalReviewers = global?.reviewers ?? builtinReviewers;
  const projectInherited = global
    ? {
        defaultGroup: global.defaultGroup ?? builtinConfig.defaultGroup,
        groupNames: global.groupNames,
        groups: global.groups,
        reviewers: globalReviewers,
      }
    : baseInherited;
  const project = trusted
    ? readConfigCandidates(projectConfigPaths(cwd), false, projectInherited, registryTypes, registryReviewers, preferProject)
    : undefined;

  const origins = new Map<Group, Origin>();
  for (const group of baseGroups.values()) origins.set(group, builtinOrigin);
  for (const group of global?.groups.values() ?? []) if (!origins.has(group)) origins.set(group, globalOrigin);
  for (const group of project?.groups.values() ?? []) if (!origins.has(group)) origins.set(group, projectOrigin);

  const groups = project?.groups ?? global?.groups ?? baseGroups;
  const reviewers: ReadonlyMap<string, CompiledReviewer> = project?.reviewers ?? globalReviewers;
  const reviewerEntry = reviewers.keys().next().value;

  const globalDefaultGroup = global?.defaultGroup ?? builtinConfig.defaultGroup!;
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

  const defaultGroup = project?.defaultGroup ?? global?.defaultGroup ?? builtinConfig.defaultGroup!;
  const toolEntry = resolveGroupType(defaultGroup, "tool");
  const userShellEntry = resolveGroupType(defaultGroup, "userShell");
  const sandboxEntry = resolveGroupType(defaultGroup, "sandbox");

  const sandboxTargetNames = new Set<string>();
  for (const [name, group] of groups) {
    if (group.type === "sandbox") sandboxTargetNames.add(name);
  }

  const select = (tool: string, input: Record<string, unknown>) =>
    toolEntry !== undefined
      ? resolveTools(groups, reviewers, toolEntry, tool, input, cwd, origins, preferProject, undefined, registryTypes, resolveGroupType, defaultGroup)
      : { decision: undefined, safetyDeny: false };

  function evaluateTool(tool: string, input: Record<string, unknown>, session?: SessionRules): string {
    if (session?.tools.length) {
      const override = resolveTools(groups, reviewers, sessionToolGroup(session), tool, input, cwd, origins, preferProject, session, registryTypes, resolveGroupType, defaultGroup);
      if (override.safetyDeny) return "deny";
      if (override.decision) return override.decision.target;
    }
    const { decision, safetyDeny } = select(tool, input);
    if (safetyDeny) return "deny";
    return decision?.target ?? "review";
  }

  const defaultUserShellTarget = sandboxEntry ?? "sandbox";

  function evaluateUserShell(): string {
    if (userShellEntry === undefined) return defaultUserShellTarget;
    const result = evaluatePolicyTarget(groups, origins, registryTypes, reviewers, userShellEntry, {}, cwd, preferProject, undefined, resolveGroupType, defaultGroup);
    return result?.target ?? defaultUserShellTarget;
  }

  const defaultSandboxRoots = sandboxEntry !== undefined ? [sandboxEntry] : [];

  return Object.assign(
    (tool: string, input: Record<string, unknown>, session?: SessionRules): string => evaluateTool(tool, input, session),
    {
      approvalTimeoutMs: global?.approvalTimeoutMs ?? builtinConfig.approvalTimeoutMs,
      grantPolicy: createHash("sha256")
        .update(JSON.stringify([defaultConfig, thirdPartyDigestEntries, global?.sourceDigest, project?.sourceDigest]))
        .digest("hex"),
      defaultGroup,
      reviewers,
      reviewerEntry,
      targetType: (targetName: string): string | undefined => reviewers.has(targetName) ? "reviewer" : groups.get(targetName)?.type,
      sandboxTargets: (): ReadonlySet<string> => sandboxTargetNames,
      userShell: evaluateUserShell,
      defaultSandbox: (session?: SessionRules) => sandboxPolicy(cwd, groups, origins, registryTypes, reviewers, defaultSandboxRoots, preferProject, session, resolveGroupType, defaultGroup),
      sandboxTarget: (targetName: string, session?: SessionRules) => sandboxPolicy(cwd, groups, origins, registryTypes, reviewers, [targetName], preferProject, session, resolveGroupType, defaultGroup),
      sandbox(tool: string, input: Record<string, unknown>, session?: SessionRules) {
        const decision = evaluateTool(tool, input, session);
        const targetRoots = sandboxTargetNames.has(decision) ? [decision] : defaultSandboxRoots;
        return sandboxPolicy(cwd, groups, origins, registryTypes, reviewers, targetRoots, preferProject, session, resolveGroupType, defaultGroup);
      },
      evaluate(typeName: string, input: unknown, options?: { session?: SessionRules }): EvaluationResult | undefined {
        if (!BUILTIN_POLICY_TYPES.has(typeName) && !registryTypes.has(typeName)) {
          throw new PolicyConfigurationError(`Unknown policy type ${JSON.stringify(typeName)}.`);
        }
        const candidate = resolveGroupType(defaultGroup, typeName);
        if (typeName === "tool") {
          if (candidate !== undefined) {
            return evaluatePolicyTarget(groups, origins, registryTypes, reviewers, candidate, input, cwd, preferProject, options?.session, resolveGroupType, defaultGroup)
              ?? { target: "review", isTerminal: true, specificity: [] };
          }
          const toolInput = isRecord(input) ? input : {};
          const toolName = typeof toolInput.tool === "string" ? toolInput.tool : "";
          const args = isRecord(toolInput.input) ? toolInput.input : {};
          if (options?.session?.tools.length) {
            const override = resolveTools(groups, reviewers, sessionToolGroup(options.session), toolName, args, cwd, origins, preferProject, options.session, registryTypes, resolveGroupType, defaultGroup);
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
          return { target: "review", isTerminal: true, specificity: [] };
        }
        if (typeName === "sandbox") {
          if (candidate !== undefined) {
            return evaluatePolicyTarget(groups, origins, registryTypes, reviewers, candidate, input, cwd, preferProject, options?.session, resolveGroupType, defaultGroup);
          }
          return evaluateSandboxInput(cwd, sandboxPolicy(cwd, groups, origins, registryTypes, reviewers, [], preferProject, options?.session, resolveGroupType, defaultGroup), input);
        }
        if (typeName === "userShell") {
          if (candidate !== undefined) {
            return evaluatePolicyTarget(groups, origins, registryTypes, reviewers, candidate, input, cwd, preferProject, options?.session, resolveGroupType, defaultGroup)
              ?? { target: defaultUserShellTarget, isTerminal: false, targetType: "sandbox", specificity: [] };
          }
          return { target: defaultUserShellTarget, isTerminal: false, targetType: "sandbox", specificity: [] };
        }
        const entryName = candidate ?? registryTypes.get(typeName)?.defaultTarget;
        if (entryName === undefined) return { target: "ask", isTerminal: true, specificity: [] };
        return evaluatePolicyTarget(groups, origins, registryTypes, reviewers, entryName, input, cwd, preferProject, options?.session, resolveGroupType, defaultGroup)
          ?? { target: "ask", isTerminal: true, specificity: [] };
      },
      evaluateTarget(targetName: string, input: unknown, options?: { session?: SessionRules; referencingGroup?: string }): EvaluationResult | undefined {
        return evaluatePolicyTarget(groups, origins, registryTypes, reviewers, targetName, input, cwd, preferProject, options?.session, resolveGroupType, options?.referencingGroup ?? groupNameOf(targetName));
      },
    },
  );
}

import type { ExtensionCommandContext, ExtensionContext, ExtensionUIContext } from "@earendil-works/pi-coding-agent";
import defaultConfig from "./default-config.json" with { type: "json" };

export type Specificity = readonly number[];

export type ValidateRulesContext = {
  location: string;
  target: string;
  group: string;
  type: string;
  allowedEnvironmentVariables: ReadonlySet<string>;
  isTerminalAction(name: string): boolean;
  resolveTarget(target: string): string;
};

export type ValidatedRules<TCompiled = unknown> = {
  compiled: TCompiled;
  references?: Iterable<string>;
};

export type EvaluateCandidate = {
  target: string;
  specificity: Specificity;
  metadata?: Record<string, unknown>;
};

export type EvaluateRulesContext = {
  cwd: string;
  target: string;
  group: string;
  type: string;
  origin: number;
};

export type PolicySlashCommandContext = {
  cwd: string;
  enforcement: Readonly<Record<string, boolean | undefined>>;
  notify(message: string, level?: "info" | "warning" | "error"): void;
};

export type PolicyTypeSlashCommand = {
  completions?(prefix: string): readonly (string | { value: string; label: string })[] | null;
  execute(words: readonly string[], ctx: PolicySlashCommandContext): string | void | Promise<string | void>;
};

export type SlashCommandContext = {
  cwd: string;
  enforcement: Readonly<Record<string, boolean | undefined>>;
  commandContext: ExtensionCommandContext;
  notify(message: string, level?: "info" | "warning" | "error"): void;
};

export type SlashCommandDefinition = {
  name: string;
  description?: string;
  completions?(prefix: string): readonly (string | { value: string; label: string })[] | null;
  execute(words: readonly string[], ctx: SlashCommandContext): string | void | Promise<string | void>;
};

export type PolicyTypeLooseningContext = {
  location: string;
  type: string;
  projectTarget: string;
  globalTarget?: string;
};

export type ReviewerLooseningContext = {
  location: string;
  name: string;
};

export type PolicyTypeDefinition<TCompiled = unknown, TInput = unknown> = {
  name: string;
  defaultTarget?: string;
  terminalActions?: readonly string[];
  slashCommand?: PolicyTypeSlashCommand;
  validateRules(rules: unknown, ctx: ValidateRulesContext): ValidatedRules<TCompiled>;
  evaluate(compiledRules: TCompiled, input: TInput, ctx: EvaluateRulesContext): readonly EvaluateCandidate[];
  isLooseningGlobal?(
    projectCompiled: TCompiled,
    globalCompiled: TCompiled | undefined,
    ctx: PolicyTypeLooseningContext,
  ): boolean;
};

export type PolicyGroupInput = {
  allowedEnvironmentVariables?: readonly string[];
  [policyType: string]: unknown;
};

export type RegisterGroupOptions = {
  owner: string | symbol;
};

export type EvaluationResult = {
  target: string;
  isTerminal: boolean;
  targetType?: string;
  specificity: Specificity;
  policy?: string;
  metadata?: Record<string, unknown>;
};

export type ActivePolicyView = {
  readonly defaultGroup: string;
  evaluate(typeName: string, input: unknown, options?: { session?: unknown }): EvaluationResult | undefined;
  evaluateTarget(target: string, input: unknown, options?: { session?: unknown }): EvaluationResult | undefined;
};

export type ValidateReviewerConfigContext = {
  location: string;
  name: string;
};

export type ReviewMatchedPolicy = {
  target?: string;
  rule?: string;
  group?: string;
  metadata?: Record<string, unknown>;
};

type ReviewRequestBase = {
  requestId?: string;
  cwd: string;
  matchedPolicy?: ReviewMatchedPolicy;
};

export type ReviewRequest =
  | (ReviewRequestBase & {
      kind: "tool";
      tool: string;
      toolCallId?: string;
      input: Record<string, unknown>;
      forwarded?: boolean;
      reviewTarget?: string;
    })
  | (ReviewRequestBase & {
      kind: "sandbox.filesystem";
      tool: string;
      toolCallId?: string;
      command?: string;
      toolInput?: Record<string, unknown>;
      path: string;
      access: "read" | "write";
      selection: string;
    })
  | (ReviewRequestBase & {
      kind: "sandbox.network";
      tool: string;
      toolCallId?: string;
      command?: string;
      toolInput?: Record<string, unknown>;
      host: string;
      selection: string;
    })
  | (ReviewRequestBase & {
      kind: "sandbox.unixSockets";
      tool: string;
      toolCallId?: string;
      command?: string;
      toolInput?: Record<string, unknown>;
      socketPath: string;
      selection: string;
    })
  | (ReviewRequestBase & {
      kind: "sandbox.unauthenticatedSocksProxy";
      tool: string;
      toolCallId?: string;
      command?: string;
      toolInput?: Record<string, unknown>;
      endpoint: string;
      selection: string;
    })
  | (ReviewRequestBase & {
      kind: "userShell";
      command: string;
    })
  | (ReviewRequestBase & {
      kind: "custom";
      type: string;
      input: unknown;
      policy?: string;
      metadata?: Record<string, unknown>;
    });

export type ReviewContext = {
  cwd: string;
  signal?: AbortSignal;
  hasUI: boolean;
  mode?: string;
  sessionId?: string;
  sessionManager?: ExtensionContext["sessionManager"];
  model?: ExtensionContext["model"];
  modelRegistry?: ExtensionContext["modelRegistry"];
  ui?: {
    select(title: string, options: string[], opts?: { signal?: AbortSignal; timeout?: number }): Promise<string | undefined>;
    notify(message: string, level?: "info" | "warning" | "error"): void;
    setWidget?: ExtensionUIContext["setWidget"];
    setStatus?: ExtensionUIContext["setStatus"];
  };
  internal?: Record<string, unknown>;
};

export type ReviewOutcome =
  | { decision: "allow"; reason?: string; applied?: boolean; appliedResult?: { content: { type: "text"; text: string }[]; details?: unknown } }
  | { decision: "deny"; reason?: string }
  | { decision: "fallback"; reason?: string };

export type ReviewChainResult =
  | { decision: "allow"; reason?: string; reviewer?: string; applied?: boolean; appliedResult?: { content: { type: "text"; text: string }[]; details?: unknown } }
  | { decision: "deny"; reason?: string; reviewer?: string }
  | { decision: "ask"; reason?: string; reviewer?: string }
  | { decision: "route"; target: string; targetType?: string; reason?: string; reviewer?: string };

export type PermissionDecisionSource = "policy" | "session-grant" | "reviewer" | "ask" | "error";

export type PermissionDecisionEvent = {
  requestId: string;
  kind: ReviewRequest["kind"];
  cwd: string;
  decision: "allow" | "deny";
  source: PermissionDecisionSource;
  tool?: string;
  toolCallId?: string;
  path?: string;
  access?: "read" | "write";
  host?: string;
  socketPath?: string;
  endpoint?: string;
  command?: string;
  selection?: string;
  reviewer?: string;
  reason?: string;
  matchedPolicy?: ReviewMatchedPolicy;
  timestamp: number;
};

export type ReviewerDefinition<TConfig = unknown> = {
  name: string;
  validateConfig?(config: Record<string, unknown>, ctx: ValidateReviewerConfigContext): TConfig;
  isLooseningGlobal?(
    projectConfig: TConfig,
    globalConfig: TConfig | undefined,
    ctx: ReviewerLooseningContext,
  ): boolean;
  review(
    compiledConfig: TConfig,
    request: ReviewRequest,
    ctx: ReviewContext,
  ): ReviewOutcome | Promise<ReviewOutcome>;
};

export type ReviewOptions = {
  entry?: string;
  signal?: AbortSignal;
};

export type PolicyRegistrationAPI = {
  registerType<TCompiled = unknown, TInput = unknown>(definition: PolicyTypeDefinition<TCompiled, TInput>): void;
  registerTypes(definitions: readonly PolicyTypeDefinition<any, any>[]): void;
  registerGroup(name: string, definition: PolicyGroupInput, options: RegisterGroupOptions): void;
  registerReviewer<TConfig = unknown>(definition: ReviewerDefinition<TConfig>): void;
  registerReviewers(definitions: readonly ReviewerDefinition<any>[]): void;
  listReviewers(): ReadonlyMap<string, ReviewerDefinition<any>>;
  registerSlashCommand(definition: SlashCommandDefinition): void;
  registerSlashCommands(definitions: readonly SlashCommandDefinition[]): void;
  listSlashCommands(): ReadonlyMap<string, SlashCommandDefinition>;
  review(request: ReviewRequest, options?: ReviewOptions): Promise<ReviewChainResult>;
  createRegistrar(owner: string | symbol): ScopedPolicyRegistrationAPI;
  getActivePolicy(): ActivePolicyView | undefined;
  getEnforcement(): Readonly<Record<string, boolean>>;
  getLiveEnforcement(signal?: AbortSignal): Promise<Readonly<Record<string, boolean>>>;
  isTypeEnforced(typeName: string): boolean;
};

export type ScopedPolicyRegistrationAPI = {
  registerType<TCompiled = unknown, TInput = unknown>(definition: PolicyTypeDefinition<TCompiled, TInput>): void;
  registerTypes(definitions: readonly PolicyTypeDefinition<any, any>[]): void;
  registerGroup(name: string, definition: PolicyGroupInput): void;
  registerReviewer<TConfig = unknown>(definition: ReviewerDefinition<TConfig>): void;
  registerReviewers(definitions: readonly ReviewerDefinition<any>[]): void;
  registerSlashCommand(definition: SlashCommandDefinition): void;
  registerSlashCommands(definitions: readonly SlashCommandDefinition[]): void;
};

export const BUILTIN_POLICY_TYPES: ReadonlySet<string> = new Set(["tool", "userShell", "sandbox"]);
export const BUILTIN_GROUPS: ReadonlySet<string> = new Set(Object.keys(defaultConfig.groups));
export const BUILTIN_REVIEWERS: ReadonlySet<string> = new Set(["pi2.nvim", "model-reviewer"]);
export const BUILTIN_SLASH_COMMANDS: ReadonlySet<string> = new Set(["model-reviewer"]);
const RESERVED_GROUP_NAMES = new Set(["allow", "deny", "ask", "review", "allowRead", "__proto__", "constructor", "prototype", "*", "**"]);
const RESERVED_TYPE_KEYS = new Set(["allowedEnvironmentVariables", "allow", "deny", "ask", "review", "allowRead", "filesystem", "network", "__proto__", "constructor", "prototype", "*", "**"]);
const RESERVED_REVIEWER_NAMES = new Set(["allow", "deny", "ask", "review", "allowRead", "__proto__", "constructor", "prototype", "*", "**"]);
const RESERVED_SLASH_COMMAND_NAMES = new Set(["tool", "sandbox", "userShell", "yolo", "enforce", "model-reviewer", "__proto__", "constructor", "prototype"]);
const ENV_NAME_PATTERN = /^[A-Za-z_][A-Za-z0-9_]*$/;

const REGISTRY_SYMBOL = Symbol.for("@brglng/pi-permission-groups:registry");

type MutableRegistry = {
  types: Map<string, PolicyTypeDefinition<any, any>>;
  groups: Map<string, PolicyGroupInput>;
  groupOwners: Map<string | symbol, string>;
  reviewers: Map<string, ReviewerDefinition<any>>;
  slashCommands: Map<string, SlashCommandDefinition>;
  activePolicy?: ActivePolicyView;
  activeEnforcement?: Readonly<Record<string, boolean>>;
  refreshEnforcement?: (signal?: AbortSignal) => Promise<Readonly<Record<string, boolean>> | undefined>;
  reviewRunner?: (request: ReviewRequest, options?: ReviewOptions) => Promise<ReviewChainResult>;
};

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function assertValidSegment(name: unknown, kind: string): asserts name is string {
  if (typeof name !== "string" || !name.trim() || name.includes("\0")) {
    throw new Error(`${kind}: expected a non-empty string without NUL characters`);
  }
  if (name.includes(".")) {
    throw new Error(`${kind} ${JSON.stringify(name)}: must not contain "."`);
  }
}

function assertValidTarget(name: unknown, kind: string): asserts name is string {
  if (typeof name !== "string" || !name.trim() || name.includes("\0")) {
    throw new Error(`${kind}: expected a non-empty "<group>.<type>" target string`);
  }
  const parts = name.split(".");
  if (parts.length !== 2 || !parts[0].trim() || !parts[1].trim()) {
    throw new Error(`${kind}: expected "<group>.<type>", got ${JSON.stringify(name)}`);
  }
}

function getMutableRegistry(): MutableRegistry {
  const globalStore = globalThis as typeof globalThis & { [REGISTRY_SYMBOL]?: MutableRegistry };
  const existing = globalStore[REGISTRY_SYMBOL];
  if (existing && existing.types instanceof Map && existing.groups instanceof Map && existing.groupOwners instanceof Map) {
    if (!(existing.reviewers instanceof Map)) existing.reviewers = new Map();
    if (!(existing.slashCommands instanceof Map)) existing.slashCommands = new Map();
    return existing;
  }
  const created: MutableRegistry = {
    types: new Map(),
    groups: new Map(),
    groupOwners: new Map(),
    reviewers: new Map(),
    slashCommands: new Map(),
  };
  globalStore[REGISTRY_SYMBOL] = created;
  return created;
}

function cloneReviewerDefinition(def: ReviewerDefinition<any>): ReviewerDefinition<any> {
  return Object.freeze({
    name: def.name,
    ...(def.validateConfig !== undefined ? { validateConfig: def.validateConfig } : {}),
    ...(def.isLooseningGlobal !== undefined ? { isLooseningGlobal: def.isLooseningGlobal } : {}),
    review: def.review,
  });
}

function cloneTypeDefinition(def: PolicyTypeDefinition<any, any>): PolicyTypeDefinition<any, any> {
  return Object.freeze({
    name: def.name,
    ...(def.defaultTarget !== undefined ? { defaultTarget: def.defaultTarget } : {}),
    ...(def.terminalActions !== undefined ? { terminalActions: Object.freeze([...def.terminalActions]) } : {}),
    ...(def.slashCommand !== undefined ? { slashCommand: Object.freeze({ ...def.slashCommand }) } : {}),
    validateRules: def.validateRules,
    evaluate: def.evaluate,
    ...(def.isLooseningGlobal !== undefined ? { isLooseningGlobal: def.isLooseningGlobal } : {}),
  });
}

function cloneGroupDefinition(def: PolicyGroupInput): PolicyGroupInput {
  const copy: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(def)) {
    if (key === "allowedEnvironmentVariables" && Array.isArray(value)) {
      copy[key] = Object.freeze([...value]);
    } else {
      copy[key] = structuredClone(value);
    }
  }
  return Object.freeze(copy) as PolicyGroupInput;
}

export function listTypes(): ReadonlyMap<string, PolicyTypeDefinition<any, any>> {
  const registry = getMutableRegistry();
  const snapshot = new Map<string, PolicyTypeDefinition<any, any>>();
  for (const [name, def] of registry.types) {
    snapshot.set(name, cloneTypeDefinition(def));
  }
  return snapshot;
}

export function listGroups(): ReadonlyMap<string, PolicyGroupInput> {
  const registry = getMutableRegistry();
  const snapshot = new Map<string, PolicyGroupInput>();
  for (const [name, def] of registry.groups) {
    snapshot.set(name, cloneGroupDefinition(def));
  }
  return snapshot;
}

export function listReviewers(): ReadonlyMap<string, ReviewerDefinition<any>> {
  const registry = getMutableRegistry();
  const snapshot = new Map<string, ReviewerDefinition<any>>();
  for (const [name, def] of registry.reviewers) {
    snapshot.set(name, cloneReviewerDefinition(def));
  }
  return snapshot;
}

function cloneSlashCommandDefinition(def: SlashCommandDefinition): SlashCommandDefinition {
  return Object.freeze({
    name: def.name,
    ...(def.description !== undefined ? { description: def.description } : {}),
    ...(def.completions !== undefined ? { completions: def.completions } : {}),
    execute: def.execute,
  });
}

export function listSlashCommands(): ReadonlyMap<string, SlashCommandDefinition> {
  const registry = getMutableRegistry();
  const snapshot = new Map<string, SlashCommandDefinition>();
  for (const [name, def] of registry.slashCommands) {
    snapshot.set(name, cloneSlashCommandDefinition(def));
  }
  return snapshot;
}

function validateSlashCommandDefinition(
  definition: unknown,
  pendingNames?: ReadonlySet<string>,
  pendingTypes?: ReadonlySet<string>,
): SlashCommandDefinition {
  if (!isPlainObject(definition)) {
    throw new Error("slash command definition: expected a plain object");
  }
  const { name, description, completions, execute } = definition;
  if (typeof name !== "string" || !name.trim() || name.trim() !== name || /\s|\0/u.test(name)) {
    throw new Error(`slash command ${JSON.stringify(name)}: expected a non-empty name without whitespace or NUL characters`);
  }
  if (RESERVED_SLASH_COMMAND_NAMES.has(name)) {
    throw new Error(`slash command ${JSON.stringify(name)}: reserved name cannot be registered`);
  }
  const registry = getMutableRegistry();
  if (registry.slashCommands.has(name) || pendingNames?.has(name)) {
    throw new Error(`slash command ${JSON.stringify(name)}: cannot redefine slash command`);
  }
  if (registry.types.has(name) || pendingTypes?.has(name)) {
    throw new Error(`slash command ${JSON.stringify(name)}: conflicts with policy type ${JSON.stringify(name)}`);
  }
  if (description !== undefined && typeof description !== "string") {
    throw new Error(`slash command ${JSON.stringify(name)}.description: expected a string`);
  }
  if (completions !== undefined && typeof completions !== "function") {
    throw new Error(`slash command ${JSON.stringify(name)}.completions: expected a function`);
  }
  if (typeof execute !== "function") {
    throw new Error(`slash command ${JSON.stringify(name)}.execute: expected a function`);
  }
  return cloneSlashCommandDefinition({
    name,
    ...(description !== undefined ? { description } : {}),
    ...(completions !== undefined ? { completions: completions as SlashCommandDefinition["completions"] } : {}),
    execute: execute as SlashCommandDefinition["execute"],
  });
}

export function registerSlashCommand(definition: SlashCommandDefinition): void {
  const validated = validateSlashCommandDefinition(definition);
  getMutableRegistry().slashCommands.set(validated.name, validated);
}

export function registerSlashCommands(definitions: readonly SlashCommandDefinition[]): void {
  if (!Array.isArray(definitions)) {
    throw new Error("registerSlashCommands: expected an array of slash command definitions");
  }
  const pending = new Set<string>();
  const validated: SlashCommandDefinition[] = [];
  for (const def of definitions) {
    const item = validateSlashCommandDefinition(def, pending);
    pending.add(item.name);
    validated.push(item);
  }
  const registry = getMutableRegistry();
  for (const item of validated) {
    registry.slashCommands.set(item.name, item);
  }
}

function builtinPolicyTargetNames(): Set<string> {
  const names = new Set<string>();
  for (const [groupName, groupDef] of Object.entries(defaultConfig.groups)) {
    if (!isPlainObject(groupDef)) continue;
    for (const key of Object.keys(groupDef)) {
      if (key !== "allowedEnvironmentVariables") names.add(`${groupName}.${key}`);
    }
  }
  return names;
}

function validateReviewerDefinition(definition: unknown, pendingNames?: ReadonlySet<string>): ReviewerDefinition<any> {
  if (!isPlainObject(definition)) {
    throw new Error("reviewer definition: expected an object");
  }
  const { name, validateConfig, isLooseningGlobal, review } = definition;
  if (typeof name !== "string" || !name.trim() || name.trim() !== name || name.includes("\0")) {
    throw new Error("reviewer name: expected a non-empty string without leading/trailing whitespace or NUL characters");
  }
  if (name.startsWith("^") || name.startsWith("$")) {
    throw new Error(`reviewer ${JSON.stringify(name)}: reviewer name cannot start with "^" or "$"`);
  }
  if (RESERVED_REVIEWER_NAMES.has(name)) {
    throw new Error(`reviewer ${JSON.stringify(name)}: reserved name cannot be a reviewer name`);
  }
  const registry = getMutableRegistry();
  if (BUILTIN_REVIEWERS.has(name) || registry.reviewers.has(name) || pendingNames?.has(name)) {
    throw new Error(`cannot redefine reviewer ${JSON.stringify(name)}`);
  }
  if (builtinPolicyTargetNames().has(name)) {
    throw new Error(`reviewer ${JSON.stringify(name)}: conflicts with built-in policy target ${JSON.stringify(name)}`);
  }
  for (const [groupName, groupDef] of registry.groups) {
    for (const key of Object.keys(groupDef)) {
      if (key !== "allowedEnvironmentVariables" && `${groupName}.${key}` === name) {
        throw new Error(`reviewer ${JSON.stringify(name)}: conflicts with registered policy target ${JSON.stringify(name)}`);
      }
    }
  }
  if (validateConfig !== undefined && typeof validateConfig !== "function") {
    throw new Error(`reviewer ${JSON.stringify(name)}.validateConfig: expected a function`);
  }
  if (isLooseningGlobal !== undefined && typeof isLooseningGlobal !== "function") {
    throw new Error(`reviewer ${JSON.stringify(name)}.isLooseningGlobal: expected a function`);
  }
  if (typeof review !== "function") {
    throw new Error(`reviewer ${JSON.stringify(name)}.review: expected a function`);
  }
  return cloneReviewerDefinition({
    name,
    ...(validateConfig !== undefined ? { validateConfig: validateConfig as ReviewerDefinition<any>["validateConfig"] } : {}),
    ...(isLooseningGlobal !== undefined ? { isLooseningGlobal: isLooseningGlobal as ReviewerDefinition<any>["isLooseningGlobal"] } : {}),
    review: review as ReviewerDefinition<any>["review"],
  });
}

function validateTypeDefinition(definition: unknown, pendingNames?: ReadonlySet<string>): PolicyTypeDefinition<any, any> {
  if (!isPlainObject(definition)) {
    throw new Error("policy type definition: expected an object");
  }
  const { name, defaultTarget, terminalActions, slashCommand, validateRules, evaluate, isLooseningGlobal } = definition;
  assertValidSegment(name, "policy type name");
  if (RESERVED_TYPE_KEYS.has(name)) {
    throw new Error(`policy type ${JSON.stringify(name)}: reserved key cannot be a policy type name`);
  }
  const registry = getMutableRegistry();
  if (BUILTIN_POLICY_TYPES.has(name) || registry.types.has(name) || pendingNames?.has(name)) {
    throw new Error(`cannot redefine policy type ${JSON.stringify(name)}`);
  }
  if (defaultTarget !== undefined) {
    assertValidTarget(defaultTarget, `policy type ${JSON.stringify(name)}.defaultTarget`);
  }
  if (terminalActions !== undefined) {
    if (!Array.isArray(terminalActions)) {
      throw new Error(`policy type ${JSON.stringify(name)}.terminalActions: expected an array of strings`);
    }
    for (const action of terminalActions) {
      if (typeof action !== "string" || !action.trim() || action.includes("\0")) {
        throw new Error(`policy type ${JSON.stringify(name)}.terminalActions: expected non-empty strings without NUL characters`);
      }
    }
  }
  if (slashCommand !== undefined) {
    if (!isPlainObject(slashCommand) || typeof slashCommand.execute !== "function" ||
      (slashCommand.completions !== undefined && typeof slashCommand.completions !== "function")) {
      throw new Error(`policy type ${JSON.stringify(name)}.slashCommand: expected { execute, completions? }`);
    }
  }
  if (typeof validateRules !== "function") {
    throw new Error(`policy type ${JSON.stringify(name)}.validateRules: expected a function`);
  }
  if (typeof evaluate !== "function") {
    throw new Error(`policy type ${JSON.stringify(name)}.evaluate: expected a function`);
  }
  if (isLooseningGlobal !== undefined && typeof isLooseningGlobal !== "function") {
    throw new Error(`policy type ${JSON.stringify(name)}.isLooseningGlobal: expected a function`);
  }
  return cloneTypeDefinition({
    name,
    ...(defaultTarget !== undefined ? { defaultTarget } : {}),
    ...(terminalActions !== undefined ? { terminalActions: [...terminalActions] } : {}),
    ...(slashCommand !== undefined ? { slashCommand: slashCommand as PolicyTypeSlashCommand } : {}),
    validateRules: validateRules as PolicyTypeDefinition["validateRules"],
    evaluate: evaluate as PolicyTypeDefinition["evaluate"],
    ...(isLooseningGlobal !== undefined ? { isLooseningGlobal: isLooseningGlobal as PolicyTypeDefinition["isLooseningGlobal"] } : {}),
  });
}

function validateGroupDefinition(name: unknown, definition: unknown): [string, PolicyGroupInput] {
  assertValidSegment(name, "group name");
  if (RESERVED_GROUP_NAMES.has(name)) {
    throw new Error(`groups.${name}: ${JSON.stringify(name)} is reserved and cannot be declared as a group`);
  }
  const registry = getMutableRegistry();
  if (BUILTIN_GROUPS.has(name) || registry.groups.has(name)) {
    throw new Error(`groups.${name}: cannot redefine group ${JSON.stringify(name)}`);
  }
  if (!isPlainObject(definition)) {
    throw new Error(`groups.${name}: expected an object`);
  }
  const copy: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(definition)) {
    if (key === "allowedEnvironmentVariables") {
      if (value !== undefined) {
        if (!Array.isArray(value) || !value.every((entry) => typeof entry === "string" && ENV_NAME_PATTERN.test(entry))) {
          throw new Error(`groups.${name}.allowedEnvironmentVariables: expected an array of shell environment variable names`);
        }
        copy[key] = Object.freeze([...value]);
      }
      continue;
    }
    assertValidSegment(key, `groups.${name} policy type`);
    if (RESERVED_TYPE_KEYS.has(key)) {
      throw new Error(`groups.${name}.${key}: reserved key cannot be a policy type name`);
    }
    const targetId = `${name}.${key}`;
    if (BUILTIN_REVIEWERS.has(targetId) || getMutableRegistry().reviewers.has(targetId)) {
      throw new Error(`groups.${name}.${key}: conflicts with reviewer ${JSON.stringify(targetId)}`);
    }
    try {
      copy[key] = structuredClone(value);
    } catch {
      throw new Error(`groups.${name}.${key}: policy rules must be structured-cloneable data`);
    }
  }
  return [name, Object.freeze(copy) as PolicyGroupInput];
}

export function registerType<TCompiled = unknown, TInput = unknown>(
  definition: PolicyTypeDefinition<TCompiled, TInput>,
): void {
  const validated = validateTypeDefinition(definition);
  getMutableRegistry().types.set(validated.name, validated);
}

export function registerTypes(definitions: readonly PolicyTypeDefinition<any, any>[]): void {
  if (!Array.isArray(definitions)) {
    throw new Error("registerTypes: expected an array of policy type definitions");
  }
  const pending = new Set<string>();
  const validated: PolicyTypeDefinition<any, any>[] = [];
  for (const definition of definitions) {
    const item = validateTypeDefinition(definition, pending);
    pending.add(item.name);
    validated.push(item);
  }
  const registry = getMutableRegistry();
  for (const item of validated) {
    registry.types.set(item.name, item);
  }
}

function assertValidOwner(owner: unknown): asserts owner is string | symbol {
  if (typeof owner === "symbol") return;
  if (typeof owner === "string" && owner.trim() && !owner.includes("\0")) return;
  throw new Error("registerGroup: expected a non-empty string or symbol owner");
}

export function registerGroup(
  name: string,
  definition: PolicyGroupInput,
  options: RegisterGroupOptions,
): void {
  const owner = isPlainObject(options) ? options.owner : undefined;
  assertValidOwner(owner);
  const registry = getMutableRegistry();
  if (registry.groupOwners.has(owner)) {
    const existing = registry.groupOwners.get(owner)!;
    throw new Error(`extension has already registered group ${JSON.stringify(existing)}; an extension may register only one group`);
  }
  const [validName, validated] = validateGroupDefinition(name, definition);
  registry.groups.set(validName, validated);
  registry.groupOwners.set(owner, validName);
}

export function registerReviewer<TConfig = unknown>(
  definition: ReviewerDefinition<TConfig>,
): void {
  const validated = validateReviewerDefinition(definition);
  getMutableRegistry().reviewers.set(validated.name, validated);
}

export function registerReviewers(definitions: readonly ReviewerDefinition<any>[]): void {
  if (!Array.isArray(definitions)) {
    throw new Error("registerReviewers: expected an array of reviewer definitions");
  }
  const pending = new Set<string>();
  const validated: ReviewerDefinition<any>[] = [];
  for (const definition of definitions) {
    const item = validateReviewerDefinition(definition, pending);
    pending.add(item.name);
    validated.push(item);
  }
  const registry = getMutableRegistry();
  for (const item of validated) {
    registry.reviewers.set(item.name, item);
  }
}

export async function review(request: ReviewRequest, options?: ReviewOptions): Promise<ReviewChainResult> {
  const runner = getMutableRegistry().reviewRunner;
  if (!runner) {
    if (options?.entry && options.entry !== "review" && options.entry !== "ask") {
      return { decision: "deny", reason: `Reviewer runtime is unavailable for ${JSON.stringify(options.entry)}.` };
    }
    return { decision: "ask" };
  }
  return runner(request, options);
}

export function createRegistrar(owner: string | symbol): ScopedPolicyRegistrationAPI {
  assertValidOwner(owner);
  return Object.freeze({
    registerType,
    registerTypes,
    registerGroup(name: string, definition: PolicyGroupInput) {
      registerGroup(name, definition, { owner });
    },
    registerReviewer,
    registerReviewers,
    registerSlashCommand,
    registerSlashCommands,
  });
}

export function getActivePolicy(): ActivePolicyView | undefined {
  return getMutableRegistry().activePolicy;
}

function defaultEnforcementMap(registry: MutableRegistry): Record<string, boolean> {
  const flat: Record<string, boolean> = { tool: true, sandbox: true, filesystem: true, network: true, userShell: true };
  for (const typeName of registry.types.keys()) flat[typeName] = true;
  return flat;
}

export function getEnforcement(): Readonly<Record<string, boolean>> {
  const registry = getMutableRegistry();
  return Object.freeze({ ...defaultEnforcementMap(registry), ...(registry.activeEnforcement ?? {}) });
}

export async function getLiveEnforcement(signal?: AbortSignal): Promise<Readonly<Record<string, boolean>>> {
  const registry = getMutableRegistry();
  if (signal?.aborted) return Object.freeze(defaultEnforcementMap(registry));
  const refresher = registry.refreshEnforcement;
  if (!refresher) return Object.freeze(defaultEnforcementMap(registry));
  try {
    const result = await refresher(signal);
    if (signal?.aborted) return Object.freeze(defaultEnforcementMap(registry));
    return result ?? Object.freeze(defaultEnforcementMap(registry));
  } catch {
    return Object.freeze(defaultEnforcementMap(registry));
  }
}

export function isTypeEnforced(typeName: string): boolean {
  const current = getMutableRegistry().activeEnforcement;
  if (!current) return true;
  return current[typeName] !== false;
}

export function _registerEventPayload(
  payload: unknown,
  validateAfterCommit?: () => void,
): void {
  if (!isPlainObject(payload)) {
    throw new Error("pi-permission-groups:register: expected a plain object payload");
  }
  if (payload.owner !== undefined) {
    assertValidOwner(payload.owner);
  }
  const registry = getMutableRegistry();
  const pendingTypes = new Set<string>();
  const validatedTypes: PolicyTypeDefinition<any, any>[] = [];
  if (payload.types !== undefined) {
    if (!Array.isArray(payload.types)) {
      throw new Error("pi-permission-groups:register: expected types to be an array");
    }
    for (const def of payload.types) {
      const item = validateTypeDefinition(def, pendingTypes);
      pendingTypes.add(item.name);
      validatedTypes.push(item);
    }
  }
  const pendingReviewers = new Set<string>();
  const validatedReviewers: ReviewerDefinition<any>[] = [];
  if (payload.reviewers !== undefined) {
    if (!Array.isArray(payload.reviewers)) {
      throw new Error("pi-permission-groups:register: expected reviewers to be an array");
    }
    for (const def of payload.reviewers) {
      const item = validateReviewerDefinition(def, pendingReviewers);
      pendingReviewers.add(item.name);
      validatedReviewers.push(item);
    }
  }
  const pendingSlashCommands = new Set<string>();
  const validatedSlashCommands: SlashCommandDefinition[] = [];
  if (payload.slashCommands !== undefined) {
    if (!Array.isArray(payload.slashCommands)) {
      throw new Error("pi-permission-groups:register: expected slashCommands to be an array");
    }
    for (const def of payload.slashCommands) {
      const item = validateSlashCommandDefinition(def, pendingSlashCommands, pendingTypes);
      pendingSlashCommands.add(item.name);
      validatedSlashCommands.push(item);
    }
  }
  let validatedGroup: [string, PolicyGroupInput, string | symbol] | undefined;
  if (payload.group !== undefined) {
    if (!isPlainObject(payload.group) || typeof payload.group.name !== "string" || !isPlainObject(payload.group.definition)) {
      throw new Error("pi-permission-groups:register: expected group to be { name: string, definition: object }");
    }
    assertValidOwner(payload.owner);
    if (registry.groupOwners.has(payload.owner)) {
      const existing = registry.groupOwners.get(payload.owner)!;
      throw new Error(`extension has already registered group ${JSON.stringify(existing)}; an extension may register only one group`);
    }
    const [validName, validated] = validateGroupDefinition(payload.group.name, payload.group.definition);
    for (const key of Object.keys(validated)) {
      if (key !== "allowedEnvironmentVariables" && pendingReviewers.has(`${validName}.${key}`)) {
        throw new Error(`groups.${validName}.${key}: conflicts with reviewer ${JSON.stringify(`${validName}.${key}`)}`);
      }
    }
    validatedGroup = [validName, validated, payload.owner];
  }
  for (const item of validatedTypes) {
    registry.types.set(item.name, item);
  }
  for (const item of validatedReviewers) {
    registry.reviewers.set(item.name, item);
  }
  for (const item of validatedSlashCommands) {
    registry.slashCommands.set(item.name, item);
  }
  if (validatedGroup) {
    registry.groups.set(validatedGroup[0], validatedGroup[1]);
    registry.groupOwners.set(validatedGroup[2], validatedGroup[0]);
  }
  if (validateAfterCommit) {
    try {
      validateAfterCommit();
    } catch (error) {
      for (const item of validatedTypes) {
        registry.types.delete(item.name);
      }
      for (const item of validatedReviewers) {
        registry.reviewers.delete(item.name);
      }
      for (const item of validatedSlashCommands) {
        registry.slashCommands.delete(item.name);
      }
      if (validatedGroup) {
        registry.groups.delete(validatedGroup[0]);
        registry.groupOwners.delete(validatedGroup[2]);
      }
      throw error;
    }
  }
}

export function _resetRegistryForReload(): void {
  const registry = getMutableRegistry();
  registry.types.clear();
  registry.groups.clear();
  registry.groupOwners.clear();
  registry.reviewers.clear();
  registry.slashCommands.clear();
  registry.activePolicy = undefined;
  registry.activeEnforcement = undefined;
  registry.refreshEnforcement = undefined;
  registry.reviewRunner = undefined;
}

export function _setEnforcementRefresher(
  refresher: ((signal?: AbortSignal) => Promise<Readonly<Record<string, boolean>> | undefined>) | undefined,
): void {
  getMutableRegistry().refreshEnforcement = refresher;
}

export function _setReviewRunner(
  runner: ((request: ReviewRequest, options?: ReviewOptions) => Promise<ReviewChainResult>) | undefined,
): void {
  getMutableRegistry().reviewRunner = runner;
}

export function _setActiveRuntimeState(
  activePolicy: ActivePolicyView | undefined,
  enforcement?: { tool: boolean; filesystem: boolean; network: boolean; userShell?: boolean; custom?: Readonly<Record<string, boolean>> } | null,
): void {
  const registry = getMutableRegistry();
  registry.activePolicy = activePolicy;
  if (enforcement === null) {
    registry.activeEnforcement = undefined;
  } else if (enforcement) {
    const flat: Record<string, boolean> = {
      ...(enforcement.custom ?? {}),
      tool: enforcement.tool,
      sandbox: enforcement.filesystem || enforcement.network,
      filesystem: enforcement.filesystem,
      network: enforcement.network,
      userShell: enforcement.userShell !== false,
    };
    registry.activeEnforcement = Object.freeze(flat);
  }
}

export const registrationAPI: PolicyRegistrationAPI = Object.freeze({
  registerType,
  registerTypes,
  registerGroup,
  registerReviewer,
  registerReviewers,
  listReviewers,
  registerSlashCommand,
  registerSlashCommands,
  listSlashCommands,
  review,
  createRegistrar,
  getActivePolicy,
  getEnforcement,
  getLiveEnforcement,
  isTypeEnforced,
});

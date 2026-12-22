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

export type PolicyTypeDefinition<TCompiled = unknown, TInput = unknown> = {
  name: string;
  defaultTarget?: string;
  terminalActions?: readonly string[];
  slashCommand?: PolicyTypeSlashCommand;
  validateRules(rules: unknown, ctx: ValidateRulesContext): ValidatedRules<TCompiled>;
  evaluate(compiledRules: TCompiled, input: TInput, ctx: EvaluateRulesContext): readonly EvaluateCandidate[];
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

export type PolicyRegistrationAPI = {
  registerType<TCompiled = unknown, TInput = unknown>(definition: PolicyTypeDefinition<TCompiled, TInput>): void;
  registerTypes(definitions: readonly PolicyTypeDefinition<any, any>[]): void;
  registerGroup(name: string, definition: PolicyGroupInput, options: RegisterGroupOptions): void;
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
};

export const BUILTIN_POLICY_TYPES: ReadonlySet<string> = new Set(["tool", "userShell", "sandbox"]);
export const BUILTIN_GROUPS: ReadonlySet<string> = new Set(Object.keys(defaultConfig.groups));
const RESERVED_GROUP_NAMES = new Set(["allow", "deny", "ask", "allowRead", "__proto__", "constructor", "prototype", "*", "**"]);
const RESERVED_TYPE_KEYS = new Set(["allowedEnvironmentVariables", "allow", "deny", "ask", "allowRead", "filesystem", "network", "__proto__", "constructor", "prototype", "*", "**"]);
const ENV_NAME_PATTERN = /^[A-Za-z_][A-Za-z0-9_]*$/;

const REGISTRY_SYMBOL = Symbol.for("@brglng/pi-permission-groups:registry");

type MutableRegistry = {
  types: Map<string, PolicyTypeDefinition<any, any>>;
  groups: Map<string, PolicyGroupInput>;
  groupOwners: Map<string | symbol, string>;
  activePolicy?: ActivePolicyView;
  activeEnforcement?: Readonly<Record<string, boolean>>;
  refreshEnforcement?: (signal?: AbortSignal) => Promise<Readonly<Record<string, boolean>> | undefined>;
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
    return existing;
  }
  const created: MutableRegistry = {
    types: new Map(),
    groups: new Map(),
    groupOwners: new Map(),
  };
  globalStore[REGISTRY_SYMBOL] = created;
  return created;
}

function cloneTypeDefinition(def: PolicyTypeDefinition<any, any>): PolicyTypeDefinition<any, any> {
  return Object.freeze({
    name: def.name,
    ...(def.defaultTarget !== undefined ? { defaultTarget: def.defaultTarget } : {}),
    ...(def.terminalActions !== undefined ? { terminalActions: Object.freeze([...def.terminalActions]) } : {}),
    ...(def.slashCommand !== undefined ? { slashCommand: Object.freeze({ ...def.slashCommand }) } : {}),
    validateRules: def.validateRules,
    evaluate: def.evaluate,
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

function validateTypeDefinition(definition: unknown, pendingNames?: ReadonlySet<string>): PolicyTypeDefinition<any, any> {
  if (!isPlainObject(definition)) {
    throw new Error("policy type definition: expected an object");
  }
  const { name, defaultTarget, terminalActions, slashCommand, validateRules, evaluate } = definition;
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
  return cloneTypeDefinition({
    name,
    ...(defaultTarget !== undefined ? { defaultTarget } : {}),
    ...(terminalActions !== undefined ? { terminalActions: [...terminalActions] } : {}),
    ...(slashCommand !== undefined ? { slashCommand: slashCommand as PolicyTypeSlashCommand } : {}),
    validateRules: validateRules as PolicyTypeDefinition["validateRules"],
    evaluate: evaluate as PolicyTypeDefinition["evaluate"],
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

export function createRegistrar(owner: string | symbol): ScopedPolicyRegistrationAPI {
  assertValidOwner(owner);
  return Object.freeze({
    registerType,
    registerTypes,
    registerGroup(name: string, definition: PolicyGroupInput) {
      registerGroup(name, definition, { owner });
    },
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
    validatedGroup = [validName, validated, payload.owner];
  }
  for (const item of validatedTypes) {
    registry.types.set(item.name, item);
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
  registry.activePolicy = undefined;
  registry.activeEnforcement = undefined;
  registry.refreshEnforcement = undefined;
}

export function _setEnforcementRefresher(
  refresher: ((signal?: AbortSignal) => Promise<Readonly<Record<string, boolean>> | undefined>) | undefined,
): void {
  getMutableRegistry().refreshEnforcement = refresher;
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
  createRegistrar,
  getActivePolicy,
  getEnforcement,
  getLiveEnforcement,
  isTypeEnforced,
});

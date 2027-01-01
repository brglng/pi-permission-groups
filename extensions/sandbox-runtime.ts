import { spawn } from "node:child_process";
import { constants, accessSync, lstatSync, realpathSync, statSync } from "node:fs";
import { homedir } from "node:os";
import type { Readable, Writable } from "node:stream";
import { delimiter, isAbsolute, join, resolve } from "node:path";
import * as runtime from "@brglng/sandbox-runtime";
import type { SandboxRuntimeConfig } from "@brglng/sandbox-runtime";
import { getShellConfig, type BashOperations } from "@earendil-works/pi-coding-agent";
import { isSocksListenerEndpoint, PolicyConfigurationError, socksListenerEndpoint, type Policy, type SandboxPolicy, type SessionRules } from "./policy.ts";
import { filesystemPaths, filesystemPattern, isSandboxGlob, isWithin, literalFilesystemPath, sandboxFilesystemPattern } from "./sandbox-policy.ts";

const { createSandboxManager, FilesystemConfigSchema, getDefaultWritePaths, NetworkConfigSchema } = runtime;

export type FilesystemGrant = { kind: "read" | "write"; path: string; directory: boolean };
export class SandboxFilesystemPolicyError extends Error {
  readonly path?: string;

  constructor(message: string, path?: string, options?: ErrorOptions) {
    super(message, options);
    this.path = path;
  }
}

export class SandboxFilesystemGrantError extends SandboxFilesystemPolicyError {
  readonly grant: Pick<FilesystemGrant, "path" | "kind">;

  constructor(message: string, grant: Pick<FilesystemGrant, "path" | "kind">) {
    super(message, grant.path);
    this.grant = grant;
  }
}

export type ShellGrant = FilesystemGrant & { selection: string; command?: string };

export function matchesShellGrant(grant: ShellGrant, selection: string, command?: string): boolean {
  return grant.selection === selection && (grant.command === undefined || grant.command === command);
}
type Filesystem = SandboxRuntimeConfig["filesystem"];
export type FilesystemPathEntry = Filesystem["denyWrite"][number];
type CompiledFilesystem = Omit<Filesystem, "denyRead" | "denyWrite" | "allowRead" | "allowWrite"> & {
  denyRead: FilesystemPathEntry[];
  denyWrite: FilesystemPathEntry[];
  allowRead: FilesystemPathEntry[];
  allowWrite: FilesystemPathEntry[];
};
export type ExactMacOSFilesystem = Omit<Filesystem, "denyRead" | "denyWrite" | "allowRead" | "allowWrite"> & {
  denyRead: string[];
  denyWrite: string[];
  allowRead: string[];
  allowWrite: string[];
  macOSExactFilesystem: { allowReadFiles: string[]; regularFileReadGrants?: string[] };
};

const needsApproval = (action: string) => action !== "allow" && action !== "deny";

export function buildSandboxFilesystem(policy: SandboxPolicy, cwd: string, grants: FilesystemGrant[], platform: NodeJS.Platform,
  exactMacOS: true, runtimePaths?: readonly string[]): ExactMacOSFilesystem;
export function buildSandboxFilesystem(policy: SandboxPolicy, cwd: string, grants: FilesystemGrant[], platform?: NodeJS.Platform,
  exactMacOS?: boolean, runtimePaths?: readonly string[]): CompiledFilesystem & Partial<Pick<ExactMacOSFilesystem, "macOSExactFilesystem">>;
export function buildSandboxFilesystem(policy: SandboxPolicy, cwd: string, grants: FilesystemGrant[], platform = process.platform,
  exactMacOS = false, runtimePaths: readonly string[] = getDefaultWritePaths()): CompiledFilesystem & Partial<Pick<ExactMacOSFilesystem, "macOSExactFilesystem">> {
  const rootRead = policy.literalPath(["/"], true, "read");
  const rootReadGranted = needsApproval(rootRead) && grants.some(({ path }) => path === "/");
  const canonical = (path: string) => filesystemPaths(cwd, path).at(-1)!;
  // The runtime injects these write allowances independently of our config.
  // Keep its scratch and device access, but suppress optional home log writes.
  const optionalLogs = new Set([join(homedir(), ".npm/_logs"), join(homedir(), ".claude/debug")]);
  const optionalWrites = runtimePaths.filter((path) => optionalLogs.has(path));
  // The host's /dev fd aliases can be procfs magic links even when compiling
  // for a different backend. Keep these runtime-owned paths literal on Linux.
  const linuxHost = process.platform === "linux" || process.platform === "android";
  const requiredWrites = runtimePaths.filter((path) => !optionalLogs.has(path))
    .map((path) => linuxHost && isWithin(path, "/dev") ? path : canonical(path));
  const literalDenyRead = new Set<string>();
  const literalDenyWrite = new Set<string>();
  const literalAllowRead = new Set<string>();
  const literalAllowWrite = new Set<string>(exactMacOS ? requiredWrites : []);
  const globDenyRead = new Set<string>();
  const globDenyWrite = new Set<string>();
  const globAllowRead = new Set<string>();
  const globAllowWrite = new Set<string>();
  const allowReadFiles: string[] = [];
  if (rootRead === "deny" || (needsApproval(rootRead) && !rootReadGranted)) {
    literalDenyRead.add("/");
  }
  const permission = (path: string, withGrants = true) => {
    const paths = filesystemPaths(cwd, path);
    const read = policy.literalPath(paths, true, "read");
    if (read === "deny") return "deny";
    const write = policy.literalPath(paths, true, "write");
    const matching = withGrants ? grants.filter((grant) => grant.path === path) : [];
    if (write === "allow" || (needsApproval(write) && matching.some(({ kind }) => kind === "write"))) return "write";
    return !needsApproval(read) || matching.some(({ kind }) => kind === "read") ? "read" : "ask";
  };
  const roots = new Map([...new Set([...policy.filesystemRoots(exactMacOS), ...grants.map(({ path }) => path)])]
    .map((path) => [path, permission(path)] as const)
    .filter(([path, mode]) => !(path === "/" && mode === "read")));
  const restrict = [...roots].filter(([, mode]) => mode === "ask" || mode === "deny").map(([path]) => path);
  const readOnly = [...roots].filter(([, mode]) => mode === "read").map(([path]) => path);
  const cannotCompile = (reason: string, path: string, grant?: FilesystemGrant) => {
    const message = `Cannot enforce sandbox filesystem policy: ${reason} (${JSON.stringify(path)}).`;
    throw grant ? new SandboxFilesystemGrantError(message, grant) : new SandboxFilesystemPolicyError(message, path);
  };
  const isValidLiteralPath = (path: string) =>
    literalFilesystemPath(path) !== undefined && (!exactMacOS || !isSandboxGlob(path, "darwin"));
  for (const path of [...roots.keys(), ...requiredWrites, ...optionalWrites]) {
    if (!isValidLiteralPath(path)) cannotCompile("unsupported characters in resolved path", path);
  }
  for (const grant of grants) {
    const { path, directory } = grant;
    const stat = statSync(path, { throwIfNoEntry: false });
    if (stat && !stat.isDirectory() && !stat.isFile()) {
      throw new SandboxFilesystemGrantError("Sandbox access requests need a regular file or directory.", grant);
    }
    if (canonical(path) !== path || (stat && stat.isDirectory() !== directory)) {
      cannotCompile("approved target changed", path, grant);
    }
  }
  for (const path of restrict) {
    literalDenyRead.add(path);
    if (path !== "/") literalDenyWrite.add(path);
  }
  for (const path of readOnly) {
    // A read approval for a target inside a writable tree must not restore writes.
    literalDenyWrite.add(path);
  }
  for (const path of optionalWrites) {
    const resolved = canonical(path);
    if (!isValidLiteralPath(resolved)) cannotCompile("unsupported characters in runtime log path", resolved);
    if (permission(path) === "write") {
      if (exactMacOS) literalAllowWrite.add(resolved);
      continue;
    }
    literalDenyWrite.add(path);
    literalDenyWrite.add(resolved);
  }
  for (const [path, mode] of roots) {
    if (mode === "ask" || mode === "deny") continue;
    // Exact Seatbelt rules use denyRead's root entry as the read allowlist
    // default, not as an overlapping subtree denial. Keep it in denyRead.
    const restrictions = restrict.filter((root) => !(exactMacOS && root === "/") && isWithin(path, root));
    const verifiedReadException = mode === "read" && policy.verifiedFilesystemReadException(path, restrictions);
    // Seatbelt's literal-config paths are subpath filters. The singleton
    // class forces an anchored runtime regex for this exact file only.
    if (verifiedReadException && exactMacOS) allowReadFiles.push(path);
    else if (verifiedReadException && platform === "darwin") globAllowRead.add(`${path.slice(0, -1)}[${path.at(-1)}]`);
    else literalAllowRead.add(path);
    if (mode === "write") literalAllowWrite.add(path);
  }
  for (const { pattern, read, write } of policy.filesystemGlobRules()) {
    if (sandboxFilesystemPattern(pattern, platform) === undefined) {
      cannotCompile("unsupported glob syntax for backend", pattern);
    }
    if (read === "deny" || needsApproval(read)) {
      globDenyRead.add(pattern);
      globDenyWrite.add(pattern);
    } else {
      globAllowRead.add(pattern);
      if (write === "allow") globAllowWrite.add(pattern);
      else globDenyWrite.add(pattern);
    }
  }
  const formatLiteral = (path: string): FilesystemPathEntry =>
    !exactMacOS && isSandboxGlob(path, "linux") ? { path, literal: true } : path;
  const compiled = {
    denyRead: [...[...literalDenyRead].map(formatLiteral), ...globDenyRead],
    denyWrite: [...[...literalDenyWrite].map(formatLiteral), ...globDenyWrite],
    allowRead: [...[...literalAllowRead].map(formatLiteral), ...globAllowRead],
    allowWrite: [...[...literalAllowWrite].map(formatLiteral), ...globAllowWrite],
    ...(exactMacOS && { macOSExactFilesystem: { allowReadFiles } }),
  };
  const parsed = FilesystemConfigSchema.safeParse(compiled);
  if (!parsed.success) {
    throw new SandboxFilesystemPolicyError(`Cannot compile sandbox filesystem policy for backend: ${parsed.error.issues[0]?.message ?? "invalid filesystem config"}.`);
  }
  return compiled;
}

function requireTrustedSandboxExec(): void {
  const executor = "/usr/bin/sandbox-exec";
  // Check from the root down so an untrusted directory cannot replace a checked entry.
  for (const path of ["/", "/usr", "/usr/bin", executor]) {
    const type = path === executor ? "regular file" : "directory";
    let info;
    try { info = lstatSync(path); }
    catch (cause) { throw new Error(`OS sandbox unavailable: cannot inspect ${path}.`, { cause }); }
    const expectedType = path === executor ? info.isFile() : info.isDirectory();
    if (!expectedType || info.uid !== 0 || (info.mode & 0o022) !== 0) {
      throw new Error(`OS sandbox unavailable: ${path} must be a root-owned ${type} with no group or other write bits.`);
    }
  }
  try { accessSync(executor, constants.X_OK); }
  catch (cause) { throw new Error(`OS sandbox unavailable: ${executor} is not executable.`, { cause }); }
}

function outerShell(platform: NodeJS.Platform): string {
  if (platform === "darwin" || platform === "linux") return "/bin/sh";
  if (platform === "android") return "/system/bin/sh";
  throw new Error(`OS sandbox unavailable on ${platform}.`);
}

type LinuxBackend = { manager: ReturnType<typeof createSandboxManager>; shell: string; env: NodeJS.ProcessEnv;
  assertUnchanged(): void; takeWorkloadData(): Buffer | undefined };
function requireTrustedLinuxRuntime(): typeof runtime.createTrustedLinuxSandboxManager {
  const factory = runtime.createTrustedLinuxSandboxManager;
  if (runtime.supportsTrustedLinuxBootstrap !== true ||
      runtime.supportsPrivateLinuxWorkloadEnvironment !== true || typeof factory !== "function") {
    throw new Error("OS sandbox unavailable: runtime does not support trusted Linux bootstrap with a private workload environment.");
  }
  return factory;
}

// Admission and guidance must not run or memoize a backend probe.
export function checkSandboxPrerequisites(platform = process.platform): void {
  if (platform === "android") throw new Error("OS sandbox unavailable: trusted Linux bootstrap is not supported on Android/Termux.");
  outerShell(platform);
  if (platform === "linux") requireTrustedLinuxRuntime();
  if (platform === "darwin") {
    requireTrustedMacOSRuntime();
    requireTrustedSandboxExec();
  }
}

function trustedLinuxBackend(platform: NodeJS.Platform, workloadEnv?: NodeJS.ProcessEnv): LinuxBackend | undefined {
  if (platform === "android") throw new Error("OS sandbox unavailable: trusted Linux bootstrap is not supported on Android/Termux.");
  if (platform !== "linux") return;
  const factory = requireTrustedLinuxRuntime();
  try { return factory(workloadEnv); }
  catch (error) { throw new Error(`OS sandbox unavailable: ${error instanceof Error ? error.message : String(error)}`, { cause: error }); }
}

export function checkSandboxBackend(platform = process.platform, fixtureManager?: Pick<ReturnType<typeof createSandboxManager>, "checkDependencies">,
  network = true): string {
  const linux = !fixtureManager ? trustedLinuxBackend(platform) : undefined;
  const manager = fixtureManager ?? linux?.manager ?? createSandboxManager();
  if (!network && linux) requireFilesystemOnlyWrap(linux.manager);
  return checkSandboxDependencies(platform, manager, linux?.shell);
}

function linuxCommandShell(configured: string | undefined, path: string | undefined, fallback: string): string {
  for (const candidate of configured ? [resolve(configured)] : ["/bin/bash", ...((path ?? "").split(":"))
    .map((directory) => resolve(directory, "bash")), fallback]) {
    try {
      accessSync(candidate, constants.X_OK);
      if (statSync(candidate).isFile()) return candidate;
    } catch { /* Only resolve paths; do not run a host-side PATH lookup. */ }
  }
  throw new Error("No executable shell found for the confined Linux command.");
}

function requireTrustedMacOSRuntime(): void {
  if (runtime.supportsTrustedMacOSBootstrap !== true) {
    throw new Error("OS sandbox unavailable: runtime does not support trusted macOS bootstrap.");
  }
}

function checkSandboxDependencies(platform: NodeJS.Platform, manager: Pick<ReturnType<typeof createSandboxManager>, "checkDependencies">, trustedShell?: string): string {
  const shell = trustedShell ?? outerShell(platform);
  if (platform === "darwin" || (platform === "linux" && trustedShell)) checkSandboxPrerequisites(platform);
  const { errors, warnings } = manager.checkDependencies();
  const failures = [...errors, ...warnings];
  if (failures.length) throw new Error(`OS sandbox unavailable: ${failures.join(", ")}`);
  return shell;
}

export function sandboxNetworkFilter(policy: SandboxPolicy, ask: (host: string, signal: AbortSignal) => Promise<boolean>, session: AbortSignal) {
  return async ({ host, signal: request }: { host: string; signal?: AbortSignal }) => {
    const signal = request ? AbortSignal.any([session, request]) : session;
    if (signal.aborted) return false;
    const action = policy.domain(host);
    if (action === "deny") return false;
    return action === "allow" || (await ask(host, signal) && !signal.aborted);
  };
}

type RecheckSocksListener = () => boolean | Promise<boolean>;
type AuthorizeSocksListener = (endpoint: string, signal: AbortSignal) => Promise<RecheckSocksListener | undefined>;
export type UnixSocketGrant = { kind: "literal"; path: string } | { kind: "all" };

export function buildSandboxNetwork(policy: SandboxPolicy, platform = process.platform,
  socksListener?: { port: () => number | undefined; authorize?: AuthorizeSocksListener },
  unixSocketGrants?: readonly UnixSocketGrant[]): SandboxRuntimeConfig["network"] {
  // Only the optional shipped endpoint rules depend on this capability.
  // Explicit socket grants are still validated and rejected if unsupported.
  const optionalEnvironment = platform === "darwin" && "allowUnixSocketPaths" in NetworkConfigSchema.shape ? process.env : undefined;
  const { subtree: allowUnixSockets, literal: policyUnixSocketPaths, allowAll: policyAllowAllUnixSockets } = policy.unixSocketPaths(optionalEnvironment);
  let allowAllUnixSockets = policyAllowAllUnixSockets;
  const allowUnixSocketPaths = [...policyUnixSocketPaths];
  for (const grant of unixSocketGrants ?? []) {
    if (grant.kind === "literal") {
      if (platform !== "darwin") {
        throw new Error("Unix socket path grants are only supported on macOS.");
      }
      if (!isAbsolute(grant.path) || grant.path === "/" || filesystemPattern(grant.path) !== grant.path || grant.path.endsWith("/**")) {
        throw new Error(`Invalid sandbox Unix socket grant path: ${JSON.stringify(grant.path)}.`);
      }
      if (policy.unixSocket(grant.path, undefined, { includeEnvOptional: true }) === "deny") {
        throw new Error(`Sandbox policy denied Unix socket grant for ${JSON.stringify(grant.path)}.`);
      }
      if (!allowAllUnixSockets && !allowUnixSocketPaths.includes(grant.path)) {
        allowUnixSocketPaths.push(grant.path);
      }
    } else if (grant.kind === "all") {
      if (platform === "darwin") {
        throw new Error("Wildcard Unix socket grants are not supported on macOS; specify an exact socket path.");
      }
      if (platform !== "linux" && platform !== "android") {
        throw new Error("Unix socket grants are not supported on this platform.");
      }
      const wildcard = policy.unixSocketWildcardDecision();
      if (wildcard.action === "deny" || wildcard.blockedByDeny) {
        throw new Error("Sandbox policy denies Unix socket access; cannot grant allowAllUnixSockets.");
      }
      allowAllUnixSockets = true;
    }
  }
  if (platform !== "darwin" && !allowAllUnixSockets && (allowUnixSockets.length || allowUnixSocketPaths.length)) {
    throw new Error("Unix socket path grants are only supported on macOS.");
  }
  const supportsScopedSocks = (platform === "darwin" || platform === "linux") &&
    "authorizeUnauthenticatedSocksRequest" in NetworkConfigSchema.shape;
  const decide = supportsScopedSocks ? policy.unauthenticatedSocksEndpointDecision() : undefined;
  const network = {
    allowedDomains: [], deniedDomains: [],
    allowUnixSockets: allowAllUnixSockets ? [] : allowUnixSockets,
    ...(allowAllUnixSockets ? { allowAllUnixSockets: true } : allowUnixSocketPaths.length ? { allowUnixSocketPaths } : {}),
  };
  // The runtime retains a separate recheck for each no-auth CONNECT. Only
  // our runtime-owned listening endpoint participates in this gate.
  const authorizeUnauthenticatedSocksRequest = decide && (async (signal: AbortSignal) => {
    if (signal.aborted) return;
    const port = socksListener?.port();
    const endpoint = socksListenerEndpoint(port);
    if (!endpoint) return;
    const active = () => !signal.aborted && socksListener?.port() === port;
    const allowed = () => {
      const { action } = decide(endpoint);
      return action === "allow";
    };
    const recheck = socksListener?.authorize ? await socksListener.authorize(endpoint, signal) : allowed() ? allowed : undefined;
    if (recheck && active()) return async () => active() && await recheck() && active();
  });
  const scopedNetwork = { ...network, ...(authorizeUnauthenticatedSocksRequest && { authorizeUnauthenticatedSocksRequest }) };
  const parsed = NetworkConfigSchema.safeParse(scopedNetwork);
  if (!allowAllUnixSockets && allowUnixSocketPaths.length && (!parsed.success || !("allowUnixSocketPaths" in parsed.data))) {
    throw new Error("Exact sandbox Unix socket grants require a runtime with literal socket path support; the pinned runtime only supports explicit /** subtrees.");
  }
  if (authorizeUnauthenticatedSocksRequest && parsed.success && "authorizeUnauthenticatedSocksRequest" in parsed.data &&
      parsed.data.authorizeUnauthenticatedSocksRequest === authorizeUnauthenticatedSocksRequest) {
    return scopedNetwork;
  }
  if (policy.unauthenticatedSocksEndpointDecision(false)) {
    throw new Error("Configured unauthenticatedSocksProxy requires a sandbox runtime with request-scoped no-auth SOCKS authorization; the installed runtime does not support it.");
  }
  return network;
}

function validateSandboxFilesystem(
  policy: SandboxPolicy,
  cwd: string,
  platform: NodeJS.Platform = process.platform,
  runtimePaths: readonly string[] = getDefaultWritePaths(),
): void {
  policy.literalPath(["/"], true, "read");
  const canonical = (path: string) => filesystemPaths(cwd, path).at(-1)!;
  const optionalLogs = new Set([join(homedir(), ".npm/_logs"), join(homedir(), ".claude/debug")]);
  const optionalWrites = runtimePaths.filter((path) => optionalLogs.has(path));
  const linuxHost = process.platform === "linux" || process.platform === "android";
  const requiredWrites = runtimePaths.filter((path) => !optionalLogs.has(path))
    .map((path) => linuxHost && isWithin(path, "/dev") ? path : canonical(path));
  const cannotCompile = (reason: string, path: string): never => {
    throw new SandboxFilesystemPolicyError(`Cannot enforce sandbox filesystem policy: ${reason} (${JSON.stringify(path)}).`, path);
  };
  const literals = new Set<string>(["/"]);
  for (const path of [...policy.filesystemRoots(false), ...requiredWrites, ...optionalWrites]) {
    if (literalFilesystemPath(path) === undefined) cannotCompile("unsupported characters in resolved path", path);
    literals.add(path);
  }
  for (const path of optionalWrites) {
    const resolved = canonical(path);
    if (literalFilesystemPath(resolved) === undefined) cannotCompile("unsupported characters in runtime log path", resolved);
    literals.add(resolved);
  }
  const globs: string[] = [];
  for (const { pattern } of policy.filesystemGlobRules()) {
    if (sandboxFilesystemPattern(pattern, platform) === undefined) {
      cannotCompile("unsupported glob syntax for backend", pattern);
    }
    globs.push(pattern);
  }
  const entries: FilesystemPathEntry[] = [
    ...[...literals].map((path): FilesystemPathEntry => isSandboxGlob(path, "linux") ? { path, literal: true } : path),
    ...globs,
  ];
  const parsed = FilesystemConfigSchema.safeParse({
    denyRead: entries,
    denyWrite: entries,
    allowRead: entries,
    allowWrite: entries,
  });
  if (!parsed.success) {
    throw new SandboxFilesystemPolicyError(`Cannot compile sandbox filesystem policy for backend: ${parsed.error.issues[0]?.message ?? "invalid filesystem config"}.`);
  }
}

export function validateSandboxBackendPolicy(
  policy: SandboxPolicy,
  cwd: string,
  platform: NodeJS.Platform = process.platform,
  runtimePaths?: readonly string[],
  scopes: { filesystem?: boolean; network?: boolean } = { filesystem: true, network: true },
): void {
  if (scopes.filesystem !== false) validateSandboxFilesystem(policy, cwd, platform, runtimePaths);
  if (scopes.network !== false) buildSandboxNetwork(policy, platform);
}

function flattenSelectionParts(value: unknown): string[] | undefined {
  if (typeof value === "string") {
    try {
      const nested: unknown = JSON.parse(value);
      if (Array.isArray(nested)) {
        const parts = flattenSelectionParts(nested);
        if (parts) return parts;
      }
    } catch { /* literal target name */ }
    return [value];
  }
  if (Array.isArray(value)) {
    const parts: string[] = [];
    for (const item of value) {
      const expanded = flattenSelectionParts(item);
      if (!expanded) return undefined;
      parts.push(...expanded);
    }
    return parts;
  }
  return undefined;
}

function formatSandboxSelection(selection: string): string {
  const parts = flattenSelectionParts(selection);
  return parts?.length ? [...new Set(parts)].join(", ") : selection;
}

export function validatePolicySandboxBackend(
  policy: Policy,
  cwd: string,
  options?: {
    session?: SessionRules;
    platform?: NodeJS.Platform;
    runtimePaths?: readonly string[];
    scopes?: { filesystem?: boolean; network?: boolean };
  },
): void {
  const platform = options?.platform ?? process.platform;
  const session = options?.session;
  const runtimePaths = options?.runtimePaths;
  const scopes = options?.scopes;
  const validated = new Set<string>();
  const check = (sandboxPolicy: SandboxPolicy, label = formatSandboxSelection(sandboxPolicy.selection)) => {
    if (validated.has(sandboxPolicy.selection)) return;
    validated.add(sandboxPolicy.selection);
    try {
      validateSandboxBackendPolicy(sandboxPolicy, cwd, platform, runtimePaths, scopes);
    } catch (error) {
      const detail = error instanceof Error ? error.message : String(error);
      throw new PolicyConfigurationError(`Sandbox policy ${JSON.stringify(label)}: ${detail}`, { cause: error });
    }
  };
  check(policy.defaultSandbox(session));
  check(policy.userShellSandbox(session));
  for (const target of policy.sandboxTargets()) {
    check(policy.sandboxTarget(target, session), target);
  }
}

function supportsFilesystemOnlyWrap(manager: SandboxWrapper): manager is SandboxWrapper & {
  wrapWithFilesystemOnly(command: string, shell: string, filesystem: Filesystem, signal: AbortSignal): Promise<string>;
} {
  return "wrapWithFilesystemOnly" in manager && typeof manager.wrapWithFilesystemOnly === "function";
}

const shellQuote = (value: string) => `'${value.replaceAll("'", "'\\''")}'`;

export function findSandboxPowerShell(platform = process.platform, path = process.env.PATH): string | undefined {
  // Pi's local PowerShell resolver is Windows-only. Do not run a PATH lookup
  // program or resolve relative entries against the workspace on the host.
  if (platform !== "darwin" && platform !== "linux") return;
  for (const directory of (path ?? "").split(delimiter)) {
    if (!isAbsolute(directory)) continue;
    try {
      const executable = realpathSync(join(directory, "pwsh"));
      if (!statSync(executable).isFile()) continue;
      accessSync(executable, constants.X_OK);
      return executable;
    } catch { /* keep looking */ }
  }
}

export function sandboxPowerShellCommand(executable: string, command: string): string {
  if (!isAbsolute(executable) || executable.includes("\0")) throw new Error("Expected an absolute PowerShell executable path.");
  const script = `try { [Console]::OutputEncoding=[System.Text.Encoding]::UTF8 } catch {}\n${command}`;
  const encoded = Buffer.from(script, "utf16le").toString("base64");
  return `exec ${shellQuote(executable)} -NoProfile -NonInteractive -EncodedCommand ${shellQuote(encoded)}`;
}

export function isolatedSandboxCommand(command: string, env: NodeJS.ProcessEnv | undefined, platform: NodeJS.Platform) {
  const variables = Object.entries(env ?? {}).flatMap(([key, value]) => {
    if (value === undefined) return [];
    if (!/^[a-zA-Z_][a-zA-Z_0-9]*$/.test(key) || value.includes("\0")) throw new Error("Invalid confined command environment.");
    return [shellQuote(`${key}=${value}`)];
  });
  const shell = platform === "android" ? "/system/bin/sh" : "/bin/sh";
  const executable = platform === "android" ? "/system/bin/env" : "/usr/bin/env";
  return {
    command: `exec ${[executable, ...variables, shell, "-c", shellQuote(command)].join(" ")}`,
    launcherEnv: { PATH: platform === "darwin" ? "/usr/bin:/bin" : process.env.PATH },
  };
}

export type SandboxDiagnosticPrecision = "exact" | "fuzzy" | "none";
export type SandboxDiagnosticCapabilities = Readonly<{
  filesystem: SandboxDiagnosticPrecision;
  unixSockets: SandboxDiagnosticPrecision;
  unauthenticatedSocksProxy: SandboxDiagnosticPrecision;
}>;
export type SandboxFilesystemDiagnostic = Readonly<{ resource: "filesystem"; path: string } & (
  { access: "read" | "write"; quality: "kernel-denial" } |
  { access: "write"; quality: "possible-blocked-write" }
)>;
export type SandboxUnixSocketDiagnostic = Readonly<
  { resource: "unixSockets"; path: string; access: "connect" | "bind"; quality: "kernel-denial" } |
  { resource: "unixSockets"; quality: "possible-blocked-unix-socket" }
>;
export type SandboxUnauthenticatedSocksDiagnostic = Readonly<
  { resource: "unauthenticatedSocksProxy"; endpoint: string; quality: "proxy-denial"; destinationHost?: string; destinationPort?: number } |
  { resource: "unauthenticatedSocksProxy"; quality: "possible-blocked-unauthenticated-socks" }
>;
export type SandboxDiagnostic = SandboxFilesystemDiagnostic | SandboxUnixSocketDiagnostic | SandboxUnauthenticatedSocksDiagnostic;
export type SandboxDiagnosticReport = Readonly<{
  diagnostics: readonly SandboxDiagnostic[];
  capabilities: SandboxDiagnosticCapabilities;
}>;

export const unavailableSandboxDiagnosticCapabilities: SandboxDiagnosticCapabilities = Object.freeze({
  filesystem: "none",
  unixSockets: "none",
  unauthenticatedSocksProxy: "none",
});

function isDiagnosticPrecision(value: unknown): value is SandboxDiagnosticPrecision {
  return value === "exact" || value === "fuzzy" || value === "none";
}

function normalizeDiagnosticCapabilities(raw: unknown): SandboxDiagnosticCapabilities {
  if (typeof raw !== "object" || raw === null) return unavailableSandboxDiagnosticCapabilities;
  const candidate = raw as Partial<Record<keyof SandboxDiagnosticCapabilities, unknown>>;
  return Object.freeze({
    filesystem: isDiagnosticPrecision(candidate.filesystem) ? candidate.filesystem : "none",
    unixSockets: isDiagnosticPrecision(candidate.unixSockets) ? candidate.unixSockets : "none",
    unauthenticatedSocksProxy: isDiagnosticPrecision(candidate.unauthenticatedSocksProxy) ? candidate.unauthenticatedSocksProxy : "none",
  });
}

type InvocationDiagnostics = { availability: "enabled" | "unavailable"; capabilities?: unknown; finish(): Promise<unknown>; cancel(): void };
type LinuxReport = { fd: 4; helperFd: 5; attach(stream: Readable): void; writeHelper(stream: Writable): void };
type SandboxInvocation = { command: string; diagnostics?: InvocationDiagnostics; linuxReport?: LinuxReport };
type SandboxWrapper = Pick<ReturnType<typeof createSandboxManager>, "wrapWithSandbox"> & {
  wrapWithFilesystemOnlyDiagnostics?: unknown;
  wrapWithSandboxDiagnostics?: unknown;
};

function requireFilesystemOnlyWrap(manager: SandboxWrapper): void {
  if (!supportsFilesystemOnlyWrap(manager)) {
    throw new Error("Linux filesystem enforcement with network YOLO requires a sandbox runtime with filesystem-only wrapping; the pinned runtime cannot disable its Unix socket filter independently.");
  }
}

function isLinuxReport(report: unknown): report is LinuxReport {
  return typeof report === "object" && report !== null &&
    "fd" in report && report.fd === 4 && "helperFd" in report && report.helperFd === 5 &&
    "attach" in report && typeof report.attach === "function" && "writeHelper" in report && typeof report.writeHelper === "function";
}

function defaultDiagnosticsCapability(): boolean {
  return runtime.supportsInvocationFilesystemDiagnostics === true ||
    runtime.supportsInvocationUnixSocketDiagnostics === true ||
    runtime.supportsInvocationUnauthenticatedSocksDiagnostics === true;
}

export async function wrapSandboxCommand(manager: SandboxWrapper,
  command: string, shell: string, config: Partial<SandboxRuntimeConfig> | undefined, active: AbortSignal,
  { collectDiagnostics, platform, linuxFilesystemOnly, capability = defaultDiagnosticsCapability() }:
    { collectDiagnostics: boolean; platform: NodeJS.Platform; linuxFilesystemOnly?: Filesystem; capability?: unknown }): Promise<SandboxInvocation> {
  const wrap: unknown = collectDiagnostics && (platform === "darwin" || platform === "linux") && capability === true
    ? (linuxFilesystemOnly ? manager.wrapWithFilesystemOnlyDiagnostics : manager.wrapWithSandboxDiagnostics) : undefined;
  if (typeof wrap === "function") {
    const invocation: { command?: unknown; diagnostics?: Partial<InvocationDiagnostics>; linuxReport?: unknown } | undefined =
      await wrap.call(manager, command, shell, linuxFilesystemOnly ?? config, active);
    const diagnostics = invocation?.diagnostics;
    const report = invocation?.linuxReport;
    const linux = platform === "linux";
    const linuxReport = linux && isLinuxReport(report) ? report : undefined;
    const caps = diagnostics?.capabilities !== undefined ? normalizeDiagnosticCapabilities(diagnostics.capabilities) : undefined;
    const linuxNeedsPipe = linux && diagnostics?.availability === "enabled" &&
      (caps === undefined || caps.filesystem !== "none" || caps.unixSockets !== "none");
    if (typeof invocation?.command !== "string" || !invocation.command || invocation.command === command ||
        !isInvocationDiagnostics(diagnostics) ||
        (linuxNeedsPipe ? !linuxReport : report !== undefined)) {
      cancelSandboxDiagnostics(diagnostics);
      throw new SandboxBackendError(`OS sandbox unavailable: invalid ${linux ? "Linux" : "macOS"} diagnostics wrapper.`);
    }
    return { command: invocation.command, diagnostics, ...(linuxReport ? { linuxReport } : {}) };
  }
  if (linuxFilesystemOnly) {
    if (!supportsFilesystemOnlyWrap(manager)) {
      throw new Error("Linux filesystem enforcement with network YOLO requires a sandbox runtime with filesystem-only wrapping; the pinned runtime cannot disable its Unix socket filter independently.");
    }
    return { command: await manager.wrapWithFilesystemOnly(command, shell, linuxFilesystemOnly, active) };
  }
  return { command: await manager.wrapWithSandbox(command, shell, config, active) };
}

function isInvocationDiagnostics(diagnostics: Partial<InvocationDiagnostics> | undefined): diagnostics is InvocationDiagnostics {
  return (diagnostics?.availability === "enabled" || diagnostics?.availability === "unavailable") &&
    typeof diagnostics.finish === "function" && typeof diagnostics.cancel === "function";
}

function cancelSandboxDiagnostics(diagnostics: Partial<InvocationDiagnostics> | undefined) {
  try { diagnostics?.cancel?.(); } catch { /* Diagnostics must not change the command result. */ }
}

const diagnosticControlCharPattern = /[\u0000-\u001f\u007f-\u009f\ufffd]/u;

function isValidDiagnosticPath(value: unknown): value is string {
  return typeof value === "string" && value.length > 0 && value.length <= 4096 && value.startsWith("/") && !diagnosticControlCharPattern.test(value);
}

export async function finishSandboxDiagnostics(diagnostics: InvocationDiagnostics | undefined, signal: AbortSignal,
  filesystemQuality: SandboxFilesystemDiagnostic["quality"], reportComplete?: () => boolean): Promise<SandboxDiagnosticReport> {
  let timer: NodeJS.Timeout | undefined;
  let abort: (() => void) | undefined;
  try {
    if (signal.aborted || diagnostics?.availability !== "enabled" || typeof diagnostics.finish !== "function") {
      return { diagnostics: [], capabilities: unavailableSandboxDiagnosticCapabilities };
    }
    const capabilities = normalizeDiagnosticCapabilities(diagnostics.capabilities);
    const deadline = new Promise<undefined>((resolve) => {
      abort = () => resolve(undefined);
      timer = setTimeout(abort, 500);
      signal.addEventListener("abort", abort, { once: true });
    });
    const records = await Promise.race([diagnostics.finish(), deadline]);
    if (signal.aborted || !Array.isArray(records) || (reportComplete && !reportComplete())) {
      return { diagnostics: [], capabilities };
    }
    const candidates = records.slice(0, 64);
    const fsAccepted: SandboxFilesystemDiagnostic[] = [];
    const unixAccepted: SandboxUnixSocketDiagnostic[] = [];
    const socksAccepted: SandboxUnauthenticatedSocksDiagnostic[] = [];
    let fsBytes = 0;
    let unixBytes = 0;
    let socksBytes = 0;

    const fsCandidates = candidates.filter((record) =>
      typeof record === "object" && record !== null &&
      (!("resource" in record) || record.resource === "filesystem"));
    if (filesystemQuality === "possible-blocked-write") {
      // Linux program startup can touch many process and device paths. Keep those
      // hints, but let ordinary file paths use the limited display budget first.
      const virtualPath = (record: unknown) => typeof record === "object" && record !== null &&
        "path" in record && typeof record.path === "string" && /^\/(?:proc|dev)(?:\/|$)/.test(record.path);
      fsCandidates.sort((a, b) => Number(virtualPath(a)) - Number(virtualPath(b)));
    }
    for (const record of fsCandidates) {
      if (fsAccepted.length === 8) break;
      if (record?.quality !== filesystemQuality || (record.access !== "write" && (filesystemQuality !== "kernel-denial" || record.access !== "read")) ||
          !isValidDiagnosticPath(record.path)) continue;
      const size = Buffer.byteLength(record.path);
      if (fsBytes + size > 4096 || fsAccepted.some(({ path, access }) => path === record.path && access === record.access)) continue;
      fsBytes += size;
      if (filesystemQuality === "possible-blocked-write") fsAccepted.push({ resource: "filesystem", path: record.path, access: "write", quality: filesystemQuality });
      else fsAccepted.push({ resource: "filesystem", path: record.path, access: record.access, quality: filesystemQuality });
    }

    for (const record of candidates) {
      if (typeof record !== "object" || record === null) continue;
      if (record.resource === "unixSockets") {
        if (unixAccepted.length === 8) continue;
        if (record.quality === "kernel-denial") {
          if ((record.access !== "connect" && record.access !== "bind") || !isValidDiagnosticPath(record.path)) continue;
          const size = Buffer.byteLength(record.path);
          if (unixBytes + size > 4096 || unixAccepted.some((entry) => entry.quality === "kernel-denial" && entry.path === record.path && entry.access === record.access)) continue;
          unixBytes += size;
          unixAccepted.push({ resource: "unixSockets", path: record.path, access: record.access, quality: "kernel-denial" });
        } else if (record.quality === "possible-blocked-unix-socket") {
          if (unixAccepted.some((entry) => entry.quality === "possible-blocked-unix-socket")) continue;
          unixAccepted.push({ resource: "unixSockets", quality: "possible-blocked-unix-socket" });
        }
      } else if (record.resource === "unauthenticatedSocksProxy") {
        if (socksAccepted.length === 8) continue;
        if (record.quality === "proxy-denial") {
          if (typeof record.endpoint !== "string" || record.endpoint.length > 256 || !isSocksListenerEndpoint(record.endpoint)) continue;
          const destinationHost = typeof record.destinationHost === "string" && record.destinationHost.length > 0 &&
            record.destinationHost.length <= 255 && !/[\u0000-\u001f\u007f-\u009f\ufffd\s]/u.test(record.destinationHost)
            ? record.destinationHost : undefined;
          const destinationPort = typeof record.destinationPort === "number" && Number.isInteger(record.destinationPort) &&
            record.destinationPort >= 1 && record.destinationPort <= 65535
            ? record.destinationPort : undefined;
          const size = Buffer.byteLength(record.endpoint) + (destinationHost ? Buffer.byteLength(destinationHost) : 0);
          if (socksBytes + size > 4096 || socksAccepted.some((entry) =>
            entry.quality === "proxy-denial" && entry.endpoint === record.endpoint &&
            entry.destinationHost === destinationHost && entry.destinationPort === destinationPort)) continue;
          socksBytes += size;
          socksAccepted.push({
            resource: "unauthenticatedSocksProxy",
            endpoint: record.endpoint,
            quality: "proxy-denial",
            ...(destinationHost ? { destinationHost } : {}),
            ...(destinationPort !== undefined ? { destinationPort } : {}),
          });
        } else if (record.quality === "possible-blocked-unauthenticated-socks") {
          if (socksAccepted.some((entry) => entry.quality === "possible-blocked-unauthenticated-socks")) continue;
          socksAccepted.push({ resource: "unauthenticatedSocksProxy", quality: "possible-blocked-unauthenticated-socks" });
        }
      }
    }
    return { diagnostics: [...fsAccepted, ...unixAccepted, ...socksAccepted], capabilities };
  } catch { return { diagnostics: [], capabilities: unavailableSandboxDiagnosticCapabilities }; }
  finally {
    if (timer) clearTimeout(timer);
    if (abort) signal.removeEventListener("abort", abort);
  }
}

export function drainSandboxDiagnostics(diagnostics: InvocationDiagnostics | undefined, signal: AbortSignal, cleanup: () => Promise<void>,
  filesystemQuality: SandboxFilesystemDiagnostic["quality"], reportComplete?: () => boolean): Promise<SandboxDiagnosticReport> {
  return finishSandboxDiagnostics(diagnostics, signal, filesystemQuality, reportComplete).finally(cleanup);
}

export function requireExactMacOSFilesystem() {
  if (runtime.supportsMacOSExactFilesystem !== true) {
    throw new SandboxBackendError("Confined search requires a macOS sandbox runtime that preserves the exact filesystem snapshot.");
  }
}

export type SandboxProcessStatus = {
  spawned?: true;
  exitCode?: number | null;
  signal?: NodeJS.Signals | null;
};

export class SandboxBackendError extends Error {}

export function sandboxFailureDiagnostic(error: unknown): string {
  const message = error instanceof Error ? error.message : String(error);
  let diagnostic = message;
  const causes = new Set<Error>();
  for (let value = error; value instanceof Error && !causes.has(value); value = value.cause) causes.add(value);
  for (const cause of causes) {
    if (cause.message && !diagnostic.includes(cause.message)) diagnostic += `\n\nCause: ${cause.message}`;
  }
  for (const [key, label] of [["code", "Error code"], ["path", "Failed path"], ["hint", "Hint"]] as const) {
    for (const value of causes) {
      const detail = (value as NodeJS.ErrnoException & { hint?: string })[key];
      if (typeof detail === "string" || typeof detail === "number") {
        diagnostic += `\n\n${label}: ${key === "path" ? JSON.stringify(detail) : detail}`;
        break;
      }
    }
  }
  return diagnostic;
}

export class SandboxExecutorError extends Error {
  override name = "SandboxExecutorError";

  constructor(error: unknown, backendPrerequisite = false) {
    const note = backendPrerequisite || error instanceof SandboxBackendError ? "\n\nChanging sandboxAccess cannot fix this sandbox backend failure." : "";
    super(`Sandbox executor failed: ${sandboxFailureDiagnostic(error)}${note}`, { cause: error });
  }
}

export function sandboxedBash(policy: SandboxPolicy, grants: FilesystemGrant[],
  askDomain: (host: string, signal: AbortSignal) => Promise<boolean>, sessionSignal: AbortSignal,
  shellPath?: string, platform = process.platform,
  { filesystem: enforceFilesystem, network: enforceNetwork, unixSocketGrants, beforeLaunch, authorizeSocksListener, onStderr, onStdin,
    onWrapperSpawn, onCleanup, isolatedCommandEnvironment, compiledFilesystem, onSandboxDiagnostics, processDiagnostics, reportExecutorErrors }:
    { filesystem: boolean; network: boolean; unixSocketGrants?: readonly UnixSocketGrant[]; beforeLaunch?: (cwd: string) => Promise<void>; authorizeSocksListener?: AuthorizeSocksListener;
      onStderr?: (data: Buffer) => void; onStdin?: (stdin: Writable) => void;
      onWrapperSpawn?: () => void; onCleanup?: () => void; isolatedCommandEnvironment?: boolean;
      compiledFilesystem?: ExactMacOSFilesystem; onSandboxDiagnostics?: (report: Promise<SandboxDiagnosticReport>) => void;
      processDiagnostics?: SandboxProcessStatus; reportExecutorErrors?: boolean } = { filesystem: true, network: true }): BashOperations {
  return {
    async exec(command, cwd, { onData, signal, timeout, env }) {
      const controller = new AbortController();
      const active = AbortSignal.any([sessionSignal, controller.signal, ...(signal ? [signal] : [])]);
      let manager: ReturnType<typeof createSandboxManager> | undefined;
      let linux: LinuxBackend | undefined;
      let timer: NodeJS.Timeout | undefined;
      let timedOut = false;
      let checkingAdmission = false;
      let checkingBackend = false;
      let failed = false;
      let wrappedCommand = false;
      let diagnostics: InvocationDiagnostics | undefined;
      let cleanupDeferred = false;
      let closeDiagnosticPipes: (() => void) | undefined;
      const cleanup = async () => {
        cancelSandboxDiagnostics(diagnostics);
        closeDiagnosticPipes?.();
        controller.abort();
        if (timer) clearTimeout(timer);
        try {
          linux?.takeWorkloadData()?.fill(0);
          if (wrappedCommand) manager?.cleanupAfterCommand();
        } finally {
          await manager?.reset();
        }
        onCleanup?.();
      };
      try {
        active.throwIfAborted();
        checkingBackend = true;
        if (compiledFilesystem && (!enforceFilesystem || platform !== "darwin" ||
            runtime.supportsMacOSExactFilesystem !== true)) {
          throw new Error("Confined search requires a macOS sandbox runtime that preserves the exact filesystem snapshot.");
        }
        const commandEnv = env ?? process.env;
        linux = trustedLinuxBackend(platform, linuxWorkloadEnvironment(isolatedCommandEnvironment ? env ?? {} : commandEnv));
        manager = linux?.manager ?? createSandboxManager();
        const linuxFilesystemOnly = !enforceNetwork && (platform === "linux" || platform === "android");
        if (linuxFilesystemOnly) requireFilesystemOnlyWrap(manager);
        const wrapperShell = checkSandboxDependencies(platform, manager, linux?.shell);
        checkingBackend = false;
        const confined = isolatedCommandEnvironment && !linux ? isolatedSandboxCommand(command, env, platform) : { command, launcherEnv: env };
        const launcherEnv = linux?.env ?? confined.launcherEnv;
        checkingBackend = true;
        const shell = linux ? (isolatedCommandEnvironment ? linux.shell : linuxCommandShell(shellPath, commandEnv.PATH, linux.shell))
          : getShellConfig(shellPath).shell;
        checkingBackend = false;
        const filesystem: Filesystem = enforceFilesystem ? compiledFilesystem ?? buildSandboxFilesystem(policy, cwd, grants, platform)
          : { disabled: true, denyRead: [], denyWrite: [], allowWrite: [] };
        if (timeout && timeout > 0) timer = setTimeout(() => {
          timedOut = true;
          controller.abort();
        }, timeout * 1000);
        // Initializing with even an empty allowedDomains list enables network isolation.
        if (enforceNetwork) {
          let socksPort: number | undefined;
          const network = buildSandboxNetwork(policy, platform, {
            port: () => active.aborted ? undefined : socksPort,
            authorize: authorizeSocksListener && ((endpoint, request) => authorizeSocksListener(endpoint, AbortSignal.any([active, request]))),
          }, unixSocketGrants);
          await manager.initialize({ network, filesystem }, sandboxNetworkFilter(policy, askDomain, active));
          socksPort = manager.getSocksProxyPort?.();
        }
        const { command: wrapped, diagnostics: collected, linuxReport } = await wrapSandboxCommand(
          manager, confined.command, shell, enforceNetwork ? undefined : { filesystem }, active, {
            collectDiagnostics: (enforceFilesystem || enforceNetwork) && onSandboxDiagnostics !== undefined, platform,
            linuxFilesystemOnly: linuxFilesystemOnly ? filesystem : undefined,
          });
        diagnostics = collected;
        if (wrapped === confined.command) throw new SandboxBackendError("OS sandbox unavailable: runtime did not wrap the command.");
        wrappedCommand = true;
        checkingAdmission = true;
        await beforeLaunch?.(cwd);
        checkingAdmission = false;
        active.throwIfAborted();
        linux?.assertUnchanged();
        const workloadData = linux?.takeWorkloadData();
        if (linux && !Buffer.isBuffer(workloadData)) throw new SandboxBackendError("OS sandbox unavailable: private Linux workload environment was not prepared.");
        try {
          const { exitCode, diagnosticPipes } = await runWrapped(wrapperShell, workloadData ? `exec ${wrapped}` : wrapped, cwd, launcherEnv,
            onData, onStderr ?? onData, active, onStdin, onWrapperSpawn, workloadData,
            linuxReport && { report: linuxReport, discard: () => cancelSandboxDiagnostics(diagnostics) }, processDiagnostics);
          closeDiagnosticPipes = diagnosticPipes?.close;
          if (onSandboxDiagnostics) {
            if (diagnostics) {
              // Time spent draining logs after process exit is not command runtime.
              if (timer) clearTimeout(timer);
              const report = drainSandboxDiagnostics(linux && linuxReport && !diagnosticPipes ? undefined : diagnostics, active, cleanup,
                linux ? "possible-blocked-write" : "kernel-denial", diagnosticPipes?.complete);
              cleanupDeferred = true;
              // Stock may fail to produce a result independently of diagnostics.
              void report.catch(() => {});
              onSandboxDiagnostics(report);
            } else {
              onSandboxDiagnostics(Promise.resolve({ diagnostics: [], capabilities: unavailableSandboxDiagnosticCapabilities }));
            }
          }
          return { exitCode };
        } finally { workloadData?.fill(0); }
      } catch (error) {
        failed = true;
        if (timedOut) throw new Error(`timeout:${timeout}`);
        if (active.aborted) throw new Error("aborted");
        // These exceptions come from executor machinery, not from the workload's exit status or text.
        throw reportExecutorErrors && !checkingAdmission ? new SandboxExecutorError(error, checkingBackend) : error;
      } finally {
        if (!cleanupDeferred) {
          try { await cleanup(); }
          catch (error) {
            if (!reportExecutorErrors) throw error;
            if (!failed) throw new SandboxExecutorError(error);
            // Do not replace the original failure with a secondary cleanup failure.
          }
        }
      }
    },
  };
}

export function linuxWorkloadEnvironment(env: NodeJS.ProcessEnv): NodeJS.ProcessEnv {
  const workload = { ...env };
  for (const key of Object.keys(workload)) {
    if (/^(?:LD_|DYLD_|BASH_FUNC_)|^(?:ENV|BASH_ENV|BASHOPTS|SHELLOPTS|PS4|GCONV_PATH|GLIBC_TUNABLES)$/.test(key)) delete workload[key];
  }
  return workload;
}

export function runWrapped(shell: string, command: string, cwd: string, env: NodeJS.ProcessEnv | undefined,
  onData: (data: Buffer) => void, onStderr: (data: Buffer) => void, signal: AbortSignal,
  onStdin?: (stdin: Writable) => void, onWrapperSpawn?: () => void, workloadData?: Buffer,
  linuxDiagnostics?: { report: LinuxReport; discard(): void }, processDiagnostics?: SandboxProcessStatus): Promise<{
    exitCode: number | null; diagnosticPipes?: { close(): void; complete(): boolean };
  }> {
  return new Promise((resolve, reject) => {
    if (linuxDiagnostics && !workloadData) throw new SandboxBackendError("OS sandbox unavailable: Linux diagnostics require a private workload pipe.");
    // The host shell only parses the runtime's quoted wrapper. Do not load
    // shell startup code from user/configured shell environment on this side.
    const shellEnv = { ...(env ?? process.env) };
    delete shellEnv.ENV;
    delete shellEnv.BASH_ENV;
    const child = spawn(shell, ["-c", command], { cwd, env: shellEnv, detached: true,
      stdio: [onStdin ? "pipe" : "ignore", "pipe", "pipe", ...(workloadData ? ["pipe" as const] : []),
        ...(linuxDiagnostics ? ["pipe", "pipe"] as const : [])] });
    const kill = () => {
      if (child.pid) {
        try { process.kill(-child.pid, "SIGKILL"); } catch { child.kill("SIGKILL"); }
      }
    };
    // Node's stdio typings only declare fixed indices 0-4.
    const report = linuxDiagnostics && child.stdio.at(4);
    const helper = linuxDiagnostics && child.stdio.at(5);
    const closeDiagnosticPipes = () => { report?.destroy(); helper?.destroy(); };
    let reportFailed = false;
    const discardReport = () => {
      if (!linuxDiagnostics || reportFailed) return;
      reportFailed = true;
      linuxDiagnostics.discard();
      closeDiagnosticPipes();
    };
    const workloadChannel = workloadData ? child.stdio[3] : undefined;
    let workloadTransfer: "pending" | "complete" = workloadData ? "pending" : "complete";
    let workloadTransferError: SandboxBackendError | undefined;
    let reportSetupError: SandboxBackendError | undefined;
    let exitCode: number | null | undefined;
    const output = [child.stdout, child.stderr].filter((stream) => stream !== null);
    let openOutput = linuxDiagnostics ? output.length : 0;
    const abort = () => { discardReport(); workloadChannel?.destroy(); kill(); complete(); };
    const done = () => signal.removeEventListener("abort", abort);
    const fail = (error: unknown) => { discardReport(); workloadChannel?.destroy(); done(); reject(error); };
    const complete = () => {
      if (exitCode === undefined || openOutput !== 0) return;
      if (signal.aborted) return fail(new Error("aborted"));
      if (reportSetupError) return fail(reportSetupError);
      if (workloadTransferError) return fail(workloadTransferError);
      if (workloadTransfer === "pending") return;
      done();
      resolve({ exitCode, diagnosticPipes: linuxDiagnostics && {
        close: closeDiagnosticPipes,
        complete: () => !reportFailed && !!report && "readableEnded" in report && report.readableEnded,
      } });
    };
    child.stdout?.on("data", (data: Buffer) => { onData(data); });
    child.stderr?.on("data", (data: Buffer) => { onStderr(data); });
    if (processDiagnostics) {
      child.once("spawn", () => { processDiagnostics.spawned = true; });
      child.once("exit", (code, signal) => {
        processDiagnostics.exitCode = code;
        processDiagnostics.signal = signal;
      });
    }
    child.once("error", fail);
    signal.addEventListener("abort", abort, { once: true });
    if (linuxDiagnostics) {
      // Child "close" also waits for diagnostic FDs 4/5. Stock completion must not.
      for (const stream of output) stream.once("close", () => { openOutput--; complete(); });
      child.once("exit", (code) => { kill(); exitCode = code; complete(); });
      report?.on("error", discardReport);
      helper?.on("error", discardReport);
      if (signal.aborted) { abort(); return; }
      try {
        if (!report || !("readable" in report) || !helper || !("writable" in helper)) throw new Error("Missing diagnostics pipes.");
        report.once("close", () => { if (!report.readableEnded) discardReport(); });
        linuxDiagnostics.report.attach(report);
        linuxDiagnostics.report.writeHelper(helper);
      } catch (cause) {
        reportSetupError = new SandboxBackendError("OS sandbox unavailable: private Linux diagnostics setup failed.", { cause });
        discardReport();
        kill();
        return;
      }
    } else {
      child.once("exit", kill);
      child.once("close", (code) => { exitCode = code; complete(); });
      if (signal.aborted) abort();
    }
    if (workloadData) {
      // FD 3 is required bootstrap data. Wait for its local write, not for diagnostic EOF.
      const transferFailed = (cause?: Error) => {
        if (workloadTransfer !== "pending" || workloadTransferError) return;
        workloadTransferError = new SandboxBackendError("OS sandbox unavailable: private Linux workload transfer failed.", { cause });
        kill();
        complete();
      };
      if (workloadChannel && "end" in workloadChannel) {
        workloadChannel.on("error", transferFailed);
        workloadChannel.once("close", transferFailed);
        workloadChannel.once("finish", () => {
          if (workloadTransfer !== "pending" || workloadTransferError) return;
          workloadTransfer = "complete";
          complete();
        });
        workloadChannel.end(workloadData);
      } else transferFailed();
    }
    if (child.stdin && onStdin) {
      // Managed tasks report pipe closure to the input caller; closing stdin
      // is not itself a reason to terminate the shell.
      child.stdin.on("error", onWrapperSpawn ? () => {} : kill);
      try { onStdin(child.stdin); } catch (error) { kill(); fail(error); }
    }
    if (onWrapperSpawn) child.once("spawn", onWrapperSpawn);
  });
}

export function shellGrantTarget(cwd: string, input: string, kind: FilesystemGrant["kind"]): FilesystemGrant {
  if (!filesystemPattern(input) || input.endsWith("/**")) throw new Error("Sandbox access requests need a literal path.");
  const paths = filesystemPaths(cwd, input);
  const path = paths.at(-1)!;
  const stat = statSync(path, { throwIfNoEntry: false });
  return { kind, path, directory: stat?.isDirectory() === true };
}

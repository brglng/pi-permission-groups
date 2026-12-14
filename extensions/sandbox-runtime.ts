import { spawn, spawnSync } from "node:child_process";
import { constants, accessSync, existsSync, lstatSync, mkdtempSync, readdirSync, realpathSync, rmSync, statSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import type { Readable, Writable } from "node:stream";
import { StringDecoder } from "node:string_decoder";
import { delimiter, isAbsolute, join, resolve } from "node:path";
import * as runtime from "@brglng/sandbox-runtime";
import type { SandboxRuntimeConfig } from "@brglng/sandbox-runtime";
import { getShellConfig, type BashOperations, type createBashToolDefinition } from "@earendil-works/pi-coding-agent";
import { socksListenerEndpoint, type SandboxPolicy } from "./policy.ts";
import { filesystemPaths, filesystemPattern, isWithin, nativePathMatcher, sandboxGlobBase, sandboxGlobMatcher, unaliasedRegularFile } from "./sandbox-policy.ts";

const { createSandboxManager, getDefaultWritePaths, NetworkConfigSchema } = runtime;

export type FilesystemGrant = { kind: "read" | "write"; path: string; directory: boolean };
export type ShellGrant = FilesystemGrant & { selection: string; command?: string };

export function matchesShellGrant(grant: ShellGrant, selection: string, command?: string): boolean {
  return grant.selection === selection && (grant.command === undefined || grant.command === command);
}
type Filesystem = SandboxRuntimeConfig["filesystem"];
export type ExactMacOSFilesystem = Filesystem & { macOSExactFilesystem: { allowReadFiles: string[]; regularFileReadGrants?: string[] } };

export function buildSandboxFilesystem(policy: SandboxPolicy, cwd: string, grants: FilesystemGrant[], platform = process.platform,
  exactMacOS = false, runtimePaths: readonly string[] = getDefaultWritePaths()): Filesystem & Partial<Pick<ExactMacOSFilesystem, "macOSExactFilesystem">> {
  const rootRead = policy.literalPath(["/"], true, "read");
  if (rootRead === "ask" || rootRead === "deny") {
    throw new Error("Cannot enforce sandbox filesystem policy: the backend cannot restrict reads at the filesystem root. " +
      'Explicitly delegate the filesystem baseline (for example, "**": "default") or configure a representable root policy.');
  }
  const linux = platform === "linux" || platform === "android";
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
  const denyRead = new Set<string>();
  const denyWrite = new Set<string>();
  const allowRead = new Set<string>();
  const allowWrite = new Set<string>(exactMacOS ? requiredWrites : []);
  const allowReadFiles: string[] = [];
  const permission = (path: string) => {
    const paths = filesystemPaths(cwd, path);
    const read = policy.literalPath(paths, true, "read");
    if (read === "deny") return "deny";
    const write = policy.literalPath(paths, true, "write");
    const matching = grants.filter((grant) => grant.path === path);
    if (write === "allow" || write === "pass" || (write === "ask" && matching.some(({ kind }) => kind === "write"))) return "write";
    return read !== "ask" || matching.some(({ kind }) => kind === "read") ? "read" : "ask";
  };
  const roots = new Map([...new Set([...policy.filesystemRoots(), ...grants.map(({ path }) => path)])]
    .map((path) => [path, permission(path)] as const));
  const restrict = [...roots].filter(([, mode]) => mode === "ask" || mode === "deny").map(([path]) => path);
  const readOnly = [...roots].filter(([, mode]) => mode === "read").map(([path]) => path);
  const cannotCompile = (reason: string, path: string) => {
    throw new Error(`Cannot enforce sandbox filesystem policy: ${reason} (${JSON.stringify(path)}). Adjust the overlapping rules or explicitly allow the tool to bypass the sandbox.`);
  };
  for (const path of [...roots.keys(), ...requiredWrites, ...optionalWrites]) {
    if (!filesystemPattern(path)) cannotCompile("unsupported characters in resolved path", path);
  }
  for (const { path, directory } of grants) {
    if (canonical(path) !== path || (existsSync(path) && statSync(path).isDirectory() !== directory)) {
      cannotCompile("approved target changed", path);
    }
    const mode = roots.get(path);
    if ((mode === "read" || mode === "write") && restrict.some((root) => root !== path && canonical(root) === path)) {
      cannotCompile("approved target overlaps a restricted path alias; use canonical workspace and policy paths", path);
    }
  }
  for (const path of restrict) {
    if (linux && (isWithin(path, "/dev") || isWithin(path, "/proc"))) cannotCompile("protected runtime mount", path);
    if (requiredWrites.some((root) => isWithin(root, path))) cannotCompile("required runtime write path inside a restriction", path);
    denyRead.add(path);
    denyWrite.add(path);
  }
  for (const path of readOnly) {
    if (linux && (isWithin(path, "/dev") || isWithin(path, "/proc"))) cannotCompile("protected runtime mount", path);
    if (requiredWrites.some((root) => isWithin(root, path))) cannotCompile("required runtime write path inside a read-only grant", path);
    // A read approval for a target inside a writable tree must not restore writes.
    denyWrite.add(path);
  }
  for (const path of optionalWrites) {
    const resolved = canonical(path);
    if (!filesystemPattern(resolved)) cannotCompile("unsupported characters in runtime log path", resolved);
    if (linux && restrict.some((root) => isWithin(resolved, root) || isWithin(path, root))) {
      cannotCompile("runtime log mount inside a read restriction", path);
    }
    if (permission(path) === "write") {
      if (exactMacOS) allowWrite.add(resolved);
      continue;
    }
    if (requiredWrites.some((root) => isWithin(root, resolved))) cannotCompile("runtime log aliases a required write path", path);
    if (resolved !== path && permission(resolved) === "write") cannotCompile("runtime log aliases a writable policy path", path);
    denyWrite.add(path);
    denyWrite.add(resolved);
    readOnly.push(resolved);
  }
  const writableAncestors = linux ? [...new Set([
    ...[...roots].filter(([, mode]) => mode === "write").map(([path]) => path),
    ...runtimePaths.filter((path) => !optionalLogs.has(path) || permission(path) === "write"),
  ])].filter((path) => !isWithin(path, "/dev") && !isWithin(path, "/proc") && existsSync(path) &&
    statSync(path, { throwIfNoEntry: false })?.isDirectory() && canonical(path) === path) : [];
  for (const [path, mode] of roots) {
    if (mode === "ask" || mode === "deny") continue;
    const restrictions = restrict.filter((root) => isWithin(path, root));
    const verifiedReadException = mode === "read" && policy.verifiedFilesystemReadException(path, restrictions);
    if (restrictions.length && !verifiedReadException) cannotCompile("grant inside an explicit ask or deny subtree", path);
    if (mode === "write" && readOnly.some((root) => isWithin(path, root))) cannotCompile("write grant inside a read-only grant", path);
    if (mode === "read" && restrict.some((root) => isWithin(root, path))) cannotCompile("directory read grant contains a restriction", path);
    if (linux && !existsSync(path)) {
      if (grants.some((grant) => grant.path === path)) cannotCompile("Linux can only mount an existing access-grant target", path);
      // Bubblewrap skips absent writable mounts. An existing writable directory
      // can still cover the path unless the overlap checks above rejected it.
      if (mode === "write" && !writableAncestors.some((root) => isWithin(canonical(path), root))) {
        cannotCompile("Linux requires a writable root to exist or have an existing writable ancestor", path);
      }
    }
    // Seatbelt's literal-config paths are subpath filters. The singleton
    // class forces an anchored runtime regex for this exact file only.
    if (verifiedReadException && exactMacOS) allowReadFiles.push(path);
    else allowRead.add(verifiedReadException && platform === "darwin" ? `${path.slice(0, -1)}[${path.at(-1)}]` : path);
    if (mode === "write") allowWrite.add(path);
  }
  const globs = policy.filesystemGlobRules().map((rule) => ({ ...rule, base: sandboxGlobBase(rule.pattern) }));
  const overlaps = (a: string, b: string) => Boolean(nativePathMatcher(a)(b) || nativePathMatcher(b)(a));
  for (const { pattern, base, read, write } of globs) {
    if (base === "/" || [...requiredWrites, ...optionalWrites].some((path) => isWithin(path, base))) {
      cannotCompile("glob may cover a required runtime path", pattern);
    }
    if (linux) {
      const enclosing = restrict.find((root) => isWithin(base, root) &&
        policy.literalPath([root], true, "read") === "deny" && canonical(root) === root &&
        lstatSync(root, { throwIfNoEntry: false })?.isDirectory());
      if (read !== "allow" || write !== "deny" || !enclosing ||
          restrict.some((root) => root !== enclosing && nativePathMatcher(root)(base)) ||
          policy.filesystemCredentialRoots().some((root) => overlaps(root, base))) {
        cannotCompile("Linux only supports read-only glob snapshots inside an existing literal read-denied directory", pattern);
      }
      const matcher = sandboxGlobMatcher(pattern);
      if (!existsSync(base)) continue;
      for (const entry of readdirSync(base, { recursive: true, withFileTypes: true })) {
        const path = join(entry.parentPath, entry.name);
        if (!matcher.test(path)) continue;
        if (!filesystemPattern(path) || !unaliasedRegularFile(path) ||
            policy.path([path], true, "read") !== "allow" || policy.path([path], true, "write") !== "deny") {
          cannotCompile("Linux snapshot match is not an unaliased, read-only regular file", path);
        }
        allowRead.add(path);
      }
      continue;
    }
    if (platform !== "darwin") cannotCompile("filesystem globs are not supported on this platform", pattern);
    if (globs.some((other) => other.pattern !== pattern && overlaps(base, other.base) &&
        (other.read !== read || other.write !== write))) cannotCompile("overlapping globs have different permissions", pattern);
    if (read === "deny" || read === "ask") {
      if ([...allowRead, ...allowWrite].some((path) => Boolean(nativePathMatcher(path)(base)) && path !== base)) {
        cannotCompile("read-deny glob may overlap a narrower access grant", pattern);
      }
      denyRead.add(pattern);
      denyWrite.add(pattern);
    } else {
      if (restrict.some((path) => overlaps(path, base))) cannotCompile("glob grant may overlap a literal read restriction", pattern);
      if (write === "allow" || write === "pass") {
        if (readOnly.some((path) => overlaps(path, base))) cannotCompile("glob write grant may overlap a literal read-only rule", pattern);
        allowWrite.add(pattern);
      } else {
        if ([...allowWrite].some((path) => Boolean(nativePathMatcher(path)(base)) && path !== base)) {
          cannotCompile("read-only glob may overlap a narrower write grant", pattern);
        }
        denyWrite.add(pattern);
      }
    }
  }
  // Only explicit rules or grants can emit a root allowance; the builtin
  // baseline relies on the runtime's default read access. Older runtimes do
  // not preserve nested denies after emitting a root allowance on macOS.
  if (platform === "darwin" && allowRead.has("/") && denyRead.size > 0) {
    cannotCompile("macOS root read grant overlaps read restrictions", "/");
  }
  return { denyRead: [...denyRead], denyWrite: [...denyWrite], allowRead: [...allowRead], allowWrite: [...allowWrite],
    ...(exactMacOS && { macOSExactFilesystem: { allowReadFiles } }) };
}

let macSandboxVerified = false;

export function checkMacSandbox(): void {
  if (macSandboxVerified) return;
  try { accessSync("/usr/bin/sandbox-exec", constants.X_OK); }
  catch { throw new Error("OS sandbox unavailable: /usr/bin/sandbox-exec is not executable."); }
  const dir = mkdtempSync(join(tmpdir(), "pi-sandbox-probe-"));
  try {
    const readable = join(dir, "readable");
    const absent = join(dir, "absent");
    writeFileSync(readable, "sandbox capability probe");
    const root = filesystemPaths(dir, dir).at(-1)!;
    const profile = `(version 1)(allow default)(deny file-read-data (subpath ${JSON.stringify(root)}))(deny file-write* (subpath ${JSON.stringify(root)}))`;
    const probe = spawnSync("/usr/bin/sandbox-exec", ["-p", profile, "/bin/sh", "-c",
      '/bin/echo started; /bin/cat "$1" >/dev/null 2>&1 && exit 1; ( : > "$2" ) 2>/dev/null && exit 1; exit 0', "probe", readable, absent],
      { encoding: "utf8", env: { PATH: "/usr/bin:/bin" }, timeout: 3000 });
    if (probe.status !== 0 || probe.stdout !== "started\n" || existsSync(absent)) {
      throw new Error("OS sandbox unavailable: sandbox-exec did not enforce the macOS filesystem capability probe.");
    }
    macSandboxVerified = true;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

function outerShell(platform: NodeJS.Platform): string {
  if (platform === "darwin") {
    checkMacSandbox();
    return "/bin/sh";
  }
  if (platform === "linux") return "/bin/sh";
  if (platform === "android") return "/system/bin/sh";
  throw new Error(`OS sandbox unavailable on ${platform}.`);
}

type LinuxBackend = { manager: ReturnType<typeof createSandboxManager>; shell: string; env: NodeJS.ProcessEnv;
  assertUnchanged(): void; takeWorkloadData(): Buffer | undefined };
function trustedLinuxBackend(platform: NodeJS.Platform, workloadEnv?: NodeJS.ProcessEnv): LinuxBackend | undefined {
  if (platform === "android") throw new Error("OS sandbox unavailable: trusted Linux bootstrap is not supported on Android/Termux.");
  if (platform !== "linux") return;
  const factory: unknown = Reflect.get(runtime, "createTrustedLinuxSandboxManager");
  if (Reflect.get(runtime, "supportsTrustedLinuxBootstrap") !== true ||
      Reflect.get(runtime, "supportsPrivateLinuxWorkloadEnvironment") !== true || typeof factory !== "function") {
    throw new Error("OS sandbox unavailable: runtime does not support trusted Linux bootstrap with a private workload environment.");
  }
  try { return factory(workloadEnv); }
  catch (error) { throw new Error(`OS sandbox unavailable: ${error instanceof Error ? error.message : String(error)}`); }
}

export function checkSandboxBackend(platform = process.platform, fixtureManager?: Pick<ReturnType<typeof createSandboxManager>, "checkDependencies">): string {
  const linux = !fixtureManager ? trustedLinuxBackend(platform) : undefined;
  return checkSandboxDependencies(platform, fixtureManager ?? linux?.manager ?? createSandboxManager(), linux?.shell);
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

function checkSandboxDependencies(platform: NodeJS.Platform, manager: Pick<ReturnType<typeof createSandboxManager>, "checkDependencies">, trustedShell?: string): string {
  const shell = trustedShell ?? outerShell(platform);
  if (platform === "darwin" && Reflect.get(runtime, "supportsTrustedMacOSBootstrap") !== true) {
    throw new Error("OS sandbox unavailable: runtime does not support trusted macOS bootstrap.");
  }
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
    return action !== "ask" || (await ask(host, signal) && !signal.aborted);
  };
}

type RecheckSocksListener = () => boolean | Promise<boolean>;
type AuthorizeSocksListener = (endpoint: string, signal: AbortSignal) => Promise<RecheckSocksListener | undefined>;

export function buildSandboxNetwork(policy: SandboxPolicy, platform = process.platform,
  socksListener?: { port: () => number | undefined; authorize?: AuthorizeSocksListener }): SandboxRuntimeConfig["network"] {
  // Only the optional shipped endpoint rules depend on this capability.
  // Explicit socket grants are still validated and rejected if unsupported.
  const optionalEnvironment = platform === "darwin" && "allowUnixSocketPaths" in NetworkConfigSchema.shape ? process.env : undefined;
  const { subtree: allowUnixSockets, literal: allowUnixSocketPaths } = policy.unixSocketPaths(optionalEnvironment);
  if (platform !== "darwin" && (allowUnixSockets.length || allowUnixSocketPaths.length)) throw new Error("Unix socket path grants are only supported on macOS.");
  const supportsScopedSocks = (platform === "darwin" || platform === "linux") &&
    "authorizeUnauthenticatedSocksRequest" in NetworkConfigSchema.shape;
  const decide = supportsScopedSocks ? policy.unauthenticatedSocksEndpointDecision() : undefined;
  const network = {
    allowedDomains: [], deniedDomains: [], allowUnixSockets,
    ...(allowUnixSocketPaths.length && { allowUnixSocketPaths }),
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
      return action === "allow" || action === "pass";
    };
    const recheck = socksListener?.authorize ? await socksListener.authorize(endpoint, signal) : allowed() ? allowed : undefined;
    if (recheck && active()) return async () => active() && await recheck() && active();
  });
  const scopedNetwork = { ...network, ...(authorizeUnauthenticatedSocksRequest && { authorizeUnauthenticatedSocksRequest }) };
  const parsed = NetworkConfigSchema.safeParse(scopedNetwork);
  if (allowUnixSocketPaths.length && (!parsed.success || !("allowUnixSocketPaths" in parsed.data))) {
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

export type SandboxFilesystemDiagnostic = Readonly<{ path: string } & (
  { quality: "kernel-denial"; access: "read" | "write" } |
  { quality: "possible-blocked-write"; access: "write" })>;
type InvocationDiagnostics = { availability: "enabled" | "unavailable"; finish(): Promise<unknown>; cancel(): void };
type LinuxReport = { fd: 4; helperFd: 5; attach(stream: Readable): void; writeHelper(stream: Writable): void };
type SandboxInvocation = { command: string; diagnostics?: InvocationDiagnostics; linuxReport?: LinuxReport };
type SandboxWrapper = Pick<ReturnType<typeof createSandboxManager>, "wrapWithSandbox">;

function isLinuxReport(report: unknown): report is LinuxReport {
  return typeof report === "object" && report !== null &&
    "fd" in report && report.fd === 4 && "helperFd" in report && report.helperFd === 5 &&
    "attach" in report && typeof report.attach === "function" && "writeHelper" in report && typeof report.writeHelper === "function";
}

export async function wrapSandboxCommand(manager: SandboxWrapper,
  command: string, shell: string, config: Partial<SandboxRuntimeConfig> | undefined, active: AbortSignal,
  { collectDiagnostics, platform, linuxFilesystemOnly, capability = Reflect.get(runtime, "supportsInvocationFilesystemDiagnostics") }:
    { collectDiagnostics: boolean; platform: NodeJS.Platform; linuxFilesystemOnly?: Filesystem; capability?: unknown }): Promise<SandboxInvocation> {
  const wrap: unknown = collectDiagnostics && (platform === "darwin" || platform === "linux") && capability === true
    ? Reflect.get(manager, linuxFilesystemOnly ? "wrapWithFilesystemOnlyDiagnostics" : "wrapWithSandboxDiagnostics") : undefined;
  if (typeof wrap === "function") {
    const invocation: { command?: unknown; diagnostics?: Partial<InvocationDiagnostics>; linuxReport?: unknown } | undefined =
      await wrap.call(manager, command, shell, linuxFilesystemOnly ?? config, active);
    const diagnostics = invocation?.diagnostics;
    const report = invocation?.linuxReport;
    const linux = platform === "linux";
    const linuxReport = linux && isLinuxReport(report) ? report : undefined;
    if (typeof invocation?.command !== "string" || !invocation.command || invocation.command === command ||
        !isInvocationDiagnostics(diagnostics) ||
        (linux && diagnostics.availability === "enabled" ? !linuxReport : report !== undefined)) {
      cancelFilesystemDiagnostics(diagnostics);
      throw new Error(`OS sandbox unavailable: invalid ${linux ? "Linux" : "macOS"} diagnostics wrapper.`);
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

function cancelFilesystemDiagnostics(diagnostics: Partial<InvocationDiagnostics> | undefined) {
  try { diagnostics?.cancel?.(); } catch { /* Diagnostics must not change the command result. */ }
}

export async function finishFilesystemDiagnostics(diagnostics: InvocationDiagnostics | undefined, signal: AbortSignal,
  quality: SandboxFilesystemDiagnostic["quality"], reportComplete?: () => boolean): Promise<readonly SandboxFilesystemDiagnostic[]> {
  let timer: NodeJS.Timeout | undefined;
  let abort: (() => void) | undefined;
  try {
    if (signal.aborted || diagnostics?.availability !== "enabled" || typeof diagnostics.finish !== "function") return [];
    const deadline = new Promise<undefined>((resolve) => {
      abort = () => resolve(undefined);
      timer = setTimeout(abort, 500);
      signal.addEventListener("abort", abort, { once: true });
    });
    const records = await Promise.race([diagnostics.finish(), deadline]);
    if (signal.aborted || !Array.isArray(records) || (reportComplete && !reportComplete())) return [];
    const accepted: SandboxFilesystemDiagnostic[] = [];
    let bytes = 0;
    const candidates = records.slice(0, 64);
    if (quality === "possible-blocked-write") {
      // Linux program startup can touch many process and device paths. Keep those
      // hints, but let ordinary file paths use the limited display budget first.
      const virtualPath = (record: unknown) => typeof record === "object" && record !== null &&
        "path" in record && typeof record.path === "string" && /^\/(?:proc|dev)(?:\/|$)/.test(record.path);
      candidates.sort((a, b) => Number(virtualPath(a)) - Number(virtualPath(b)));
    }
    for (const record of candidates) {
      if (accepted.length === 8) break;
      if (record?.quality !== quality || (record.access !== "write" && (quality !== "kernel-denial" || record.access !== "read")) ||
          typeof record.path !== "string" || record.path.length > 4096 || !record.path.startsWith("/") ||
          /[\u0000-\u001f\u007f-\u009f\ufffd]/u.test(record.path)) continue;
      const size = Buffer.byteLength(record.path);
      if (bytes + size > 4096 || accepted.some(({ path, access }) => path === record.path && access === record.access)) continue;
      bytes += size;
      if (quality === "possible-blocked-write") accepted.push({ path: record.path, access: "write", quality });
      else accepted.push({ path: record.path, access: record.access, quality });
    }
    return accepted;
  } catch { return []; }
  finally {
    if (timer) clearTimeout(timer);
    if (abort) signal.removeEventListener("abort", abort);
  }
}

export function drainFilesystemDiagnostics(diagnostics: InvocationDiagnostics | undefined, signal: AbortSignal, cleanup: () => Promise<void>,
  quality: SandboxFilesystemDiagnostic["quality"], reportComplete?: () => boolean) {
  return finishFilesystemDiagnostics(diagnostics, signal, quality, reportComplete).finally(cleanup);
}

export function requireExactMacOSFilesystem() {
  if (Reflect.get(runtime, "supportsMacOSExactFilesystem") !== true) {
    throw new Error("Confined search requires a macOS sandbox runtime that preserves the exact filesystem snapshot.");
  }
}

export async function supportsMacOSRegularFileReadGrants(): Promise<boolean> {
  try {
    requireExactMacOSFilesystem();
    const probe: unknown = Reflect.get(runtime, "checkMacOSRegularFileReadGrantSupport");
    return typeof probe === "function" && await probe() === true;
  } catch { return false; }
}

export type SandboxProcessStatus = {
  spawned?: true;
  exitCode?: number | null;
  signal?: NodeJS.Signals | null;
};

type SandboxProcessDiagnostics = SandboxProcessStatus & {
  onOutput?: (stream: "stdout" | "stderr", data: Buffer) => void;
};

function processErrorCode(error: unknown): string | undefined {
  const code = error instanceof Error && "code" in error ? error.code : undefined;
  return typeof code === "string" || typeof code === "number" ? `Error code: ${code}` : undefined;
}

export function sandboxProcessError(error: unknown, status: SandboxProcessStatus) {
  try {
    const diagnostics = [
      status.exitCode == null ? undefined : `Exit code: ${status.exitCode}`,
      status.signal ? `Signal: ${status.signal}` : undefined,
      processErrorCode(error),
    ].filter(Boolean);
    if (!diagnostics.length) return error;
    const enriched = error instanceof Error ? error : new Error(String(error), { cause: error });
    enriched.message += `\n\n${diagnostics.join("\n\n")}`;
    return enriched;
  } catch { return error; }
}

const shellStreamBlockSize = 16 * 1024;
const shellOutputUnavailable = { type: "text" as const, text: "Sandbox shell output diagnostics unavailable." };
type ShellResult = Awaited<ReturnType<ReturnType<typeof createBashToolDefinition>["execute"]>>;

function captureShellStream(name: "stdout" | "stderr") {
  const decoder = new StringDecoder("utf8");
  const blocks: Array<{ type: "text"; text: string }> = [];
  let pending = "";
  const flush = () => {
    const label = blocks.length ? `${name} (continued)` : name;
    blocks.push({ type: "text", text: `${label}:\n${pending}` });
    pending = "";
  };
  const append = (text: string) => {
    // Flush before adding a whole decoded slice so neither a UTF-8 byte
    // sequence nor its decoded surrogate pair is split across blocks.
    if (pending.length + text.length > shellStreamBlockSize) flush();
    pending += text;
  };
  return {
    write(data: Buffer) {
      // Bound decoder input too, even if a single data event is very large.
      const sliceSize = shellStreamBlockSize - 4; // Room for decoder carryover.
      for (let offset = 0; offset < data.length; offset += sliceSize) {
        append(decoder.write(data.subarray(offset, offset + sliceSize)));
      }
    },
    finish() {
      append(decoder.end());
      if (pending || !blocks.length) flush();
      return blocks;
    },
  };
}

export function captureSandboxShellOutput() {
  let streams: Record<"stdout" | "stderr", ReturnType<typeof captureShellStream>> | undefined;
  let observedOutput = false;
  let captureFailed = false;
  const processDiagnostics: SandboxProcessDiagnostics = { onOutput(stream, data) {
    observedOutput = true;
    if (captureFailed) return;
    try {
      streams ??= { stdout: captureShellStream("stdout"), stderr: captureShellStream("stderr") };
      streams[stream].write(data);
    } catch { captureFailed = true; streams = undefined; }
  } };
  const hasDiagnostics = () => processDiagnostics.spawned || observedOutput;
  const appendDiagnostics = (result: ShellResult): ShellResult => {
    try {
      const { exitCode, signal } = processDiagnostics;
      const status = { type: "text" as const, text: `Exit code: ${exitCode === null ? "none" : exitCode ?? "unavailable"}\nSignal: ${signal === null ? "none" : signal ?? "unavailable"}` };
      const content = [...result.content, status];
      try {
        if (captureFailed) content.push(shellOutputUnavailable);
        else {
          streams ??= { stdout: captureShellStream("stdout"), stderr: captureShellStream("stderr") };
          // Copy blocks without a variadic push (which has an argument limit).
          const stdout = streams.stdout.finish(), stderr = streams.stderr.finish();
          for (const block of stdout) content.push(block);
          for (const block of stderr) content.push(block);
        }
      } catch {
        content.length = result.content.length + 1;
        content.push(shellOutputUnavailable);
      }
      return { ...result, content };
    } catch { return result; }
    finally { streams = undefined; }
  };
  return {
    processDiagnostics,
    async execute(execute: () => Promise<ShellResult>): Promise<ShellResult> {
      let result: ShellResult;
      try { result = await execute(); }
      catch (error) {
        if (!hasDiagnostics()) throw sandboxProcessError(error, processDiagnostics);
        // Match Pi's thrown-error result, but keep diagnostics as separate blocks.
        try {
          const message = error instanceof Error ? error.message : String(error);
          const content = [{ type: "text" as const, text: message }];
          try {
            const code = processErrorCode(error);
            if (code) content.push({ type: "text", text: code });
          } catch { /* The original error message is still available. */ }
          const stockError = { content, details: {}, isError: true };
          const enriched = appendDiagnostics(stockError);
          if (enriched !== stockError) return enriched;
        } catch { /* Preserve the original thrown error if it cannot be represented. */ }
        throw error;
      }
      return hasDiagnostics() ? appendDiagnostics(result) : result;
    },
  };
}

export function sandboxedBash(policy: SandboxPolicy, grants: FilesystemGrant[],
  askDomain: (host: string, signal: AbortSignal) => Promise<boolean>, sessionSignal: AbortSignal,
  shellPath?: string, platform = process.platform,
  { filesystem: enforceFilesystem, network: enforceNetwork, beforeLaunch, authorizeSocksListener, onStderr, onStdin,
    onWrapperSpawn, onCleanup, isolatedCommandEnvironment, compiledFilesystem, onFilesystemDiagnostics, processDiagnostics }:
    { filesystem: boolean; network: boolean; beforeLaunch?: (cwd: string) => Promise<void>; authorizeSocksListener?: AuthorizeSocksListener;
      onStderr?: (data: Buffer) => void; onStdin?: (stdin: Writable) => void;
      onWrapperSpawn?: () => void; onCleanup?: () => void; isolatedCommandEnvironment?: boolean;
      compiledFilesystem?: ExactMacOSFilesystem; onFilesystemDiagnostics?: (report: Promise<readonly SandboxFilesystemDiagnostic[]>) => void;
      processDiagnostics?: SandboxProcessDiagnostics } = { filesystem: true, network: true }): BashOperations {
  return {
    async exec(command, cwd, { onData, signal, timeout, env }) {
      const controller = new AbortController();
      const active = AbortSignal.any([sessionSignal, controller.signal, ...(signal ? [signal] : [])]);
      let manager: ReturnType<typeof createSandboxManager> | undefined;
      let linux: LinuxBackend | undefined;
      let timer: NodeJS.Timeout | undefined;
      let timedOut = false;
      let wrappedCommand = false;
      let diagnostics: InvocationDiagnostics | undefined;
      let cleanupDeferred = false;
      let closeDiagnosticPipes: (() => void) | undefined;
      const cleanup = async () => {
        cancelFilesystemDiagnostics(diagnostics);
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
        if (compiledFilesystem && (!enforceFilesystem || platform !== "darwin" ||
            Reflect.get(runtime, "supportsMacOSExactFilesystem") !== true)) {
          throw new Error("Confined search requires a macOS sandbox runtime that preserves the exact filesystem snapshot.");
        }
        const commandEnv = env ?? process.env;
        linux = trustedLinuxBackend(platform, linuxWorkloadEnvironment(isolatedCommandEnvironment ? env ?? {} : commandEnv));
        manager = linux?.manager ?? createSandboxManager();
        const linuxFilesystemOnly = !enforceNetwork && (platform === "linux" || platform === "android");
        if (linuxFilesystemOnly && !supportsFilesystemOnlyWrap(manager)) {
          throw new Error("Linux filesystem enforcement with network YOLO requires a sandbox runtime with filesystem-only wrapping; the pinned runtime cannot disable its Unix socket filter independently.");
        }
        const wrapperShell = checkSandboxDependencies(platform, manager, linux?.shell);
        const confined = isolatedCommandEnvironment && !linux ? isolatedSandboxCommand(command, env, platform) : { command, launcherEnv: env };
        const launcherEnv = linux?.env ?? confined.launcherEnv;
        const shell = linux ? (isolatedCommandEnvironment ? linux.shell : linuxCommandShell(shellPath, commandEnv.PATH, linux.shell))
          : getShellConfig(shellPath).shell;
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
          });
          await manager.initialize({ network, filesystem }, sandboxNetworkFilter(policy, askDomain, active));
          socksPort = manager.getSocksProxyPort?.();
        }
        const { command: wrapped, diagnostics: collected, linuxReport } = await wrapSandboxCommand(
          manager, confined.command, shell, enforceNetwork ? undefined : { filesystem }, active, {
            collectDiagnostics: enforceFilesystem && onFilesystemDiagnostics !== undefined, platform,
            linuxFilesystemOnly: linuxFilesystemOnly ? filesystem : undefined,
          });
        diagnostics = collected;
        if (wrapped === confined.command) throw new Error("OS sandbox unavailable: runtime did not wrap the command.");
        wrappedCommand = true;
        await beforeLaunch?.(cwd);
        active.throwIfAborted();
        linux?.assertUnchanged();
        const workloadData = linux?.takeWorkloadData();
        if (linux && !Buffer.isBuffer(workloadData)) throw new Error("OS sandbox unavailable: private Linux workload environment was not prepared.");
        try {
          const { exitCode, diagnosticPipes } = await runWrapped(wrapperShell, workloadData ? `exec ${wrapped}` : wrapped, cwd, launcherEnv,
            onData, onStderr ?? onData, active, onStdin, onWrapperSpawn, workloadData,
            linuxReport && { report: linuxReport, discard: () => cancelFilesystemDiagnostics(diagnostics) }, processDiagnostics);
          closeDiagnosticPipes = diagnosticPipes?.close;
          if (diagnostics && onFilesystemDiagnostics) {
            // Time spent draining logs after process exit is not command runtime.
            if (timer) clearTimeout(timer);
            const report = drainFilesystemDiagnostics(linux && !diagnosticPipes ? undefined : diagnostics, active, cleanup,
              linux ? "possible-blocked-write" : "kernel-denial", diagnosticPipes?.complete);
            cleanupDeferred = true;
            // Stock may fail to produce a result independently of diagnostics.
            void report.catch(() => {});
            onFilesystemDiagnostics(report);
          }
          return { exitCode };
        } finally { workloadData?.fill(0); }
      } catch (error) {
        if (timedOut) throw new Error(`timeout:${timeout}`);
        if (active.aborted) throw new Error("aborted");
        throw error;
      } finally {
        if (!cleanupDeferred) await cleanup();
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
  linuxDiagnostics?: { report: LinuxReport; discard(): void }, processDiagnostics?: SandboxProcessDiagnostics): Promise<{
    exitCode: number | null; diagnosticPipes?: { close(): void; complete(): boolean };
  }> {
  return new Promise((resolve, reject) => {
    if (linuxDiagnostics && !workloadData) throw new Error("OS sandbox unavailable: Linux diagnostics require a private workload pipe.");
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
    let workloadTransfer: "pending" | "complete" | "failed" = workloadData ? "pending" : "complete";
    let reportSetupFailed = false;
    let exitCode: number | null | undefined;
    const output = [child.stdout, child.stderr].filter((stream) => stream !== null);
    let openOutput = linuxDiagnostics ? output.length : 0;
    const abort = () => { discardReport(); workloadChannel?.destroy(); kill(); complete(); };
    const done = () => signal.removeEventListener("abort", abort);
    const fail = (error: unknown) => { discardReport(); workloadChannel?.destroy(); done(); reject(error); };
    const complete = () => {
      if (exitCode === undefined || openOutput !== 0) return;
      if (signal.aborted) return fail(new Error("aborted"));
      if (reportSetupFailed) return fail(new Error("OS sandbox unavailable: private Linux diagnostics setup failed."));
      if (workloadTransfer === "failed") return fail(new Error("OS sandbox unavailable: private Linux workload transfer failed."));
      if (workloadTransfer === "pending") return;
      done();
      resolve({ exitCode, diagnosticPipes: linuxDiagnostics && {
        close: closeDiagnosticPipes,
        complete: () => !reportFailed && !!report && "readableEnded" in report && report.readableEnded,
      } });
    };
    child.stdout?.on("data", (data: Buffer) => { processDiagnostics?.onOutput?.("stdout", data); onData(data); });
    child.stderr?.on("data", (data: Buffer) => { processDiagnostics?.onOutput?.("stderr", data); onStderr(data); });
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
      } catch {
        reportSetupFailed = true;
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
      const transferFailed = () => {
        if (workloadTransfer !== "pending") return;
        workloadTransfer = "failed";
        kill();
        complete();
      };
      if (workloadChannel && "end" in workloadChannel) {
        workloadChannel.on("error", transferFailed);
        workloadChannel.once("close", transferFailed);
        workloadChannel.once("finish", () => {
          if (workloadTransfer !== "pending") return;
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
  if (stat && !stat.isDirectory() && !stat.isFile()) throw new Error("Sandbox access requests need a regular file or directory.");
  return { kind, path, directory: stat?.isDirectory() === true };
}

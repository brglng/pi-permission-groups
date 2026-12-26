import { accessSync, constants, existsSync, mkdtempSync, readFileSync, realpathSync, rmSync, statSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { basename, delimiter, dirname, isAbsolute, join, resolve } from "node:path";
import type { Writable } from "node:stream";
import { fileURLToPath } from "node:url";
import { getAgentDir, type ToolInfo } from "@earendil-works/pi-coding-agent";
import { isRecord, type SandboxPolicy } from "./policy.ts";
import { isSandboxGlob, isWithin, literalFilesystemPath, unaliasedPath, unaliasedRegularFile } from "./sandbox-policy.ts";
import { buildSandboxFilesystem, sandboxedBash, SandboxBackendError, SandboxExecutorError, SandboxFilesystemGrantError, SandboxFilesystemPolicyError, type ExactMacOSFilesystem, type FilesystemGrant } from "./sandbox-runtime.ts";

export const fffTools = ["fffind", "ffgrep", "fff-multi-grep"] as const;
type FffTool = typeof fffTools[number];
export type SearchTool = "grep" | "find" | FffTool;
export type SearchOwner = { kind: "pi2" | "fff"; entry: string; identity: string };
export const isFffTool = (tool: string): tool is FffTool => fffTools.some((name) => name === tool);
const fffPackage = "@ff-labs/pi-fff";

function pathIdentity(path: string, directory: boolean): string {
  const stat = statSync(path, { bigint: true });
  if (directory ? !stat.isDirectory() : !stat.isFile()) throw new Error("Unexpected companion installation path type.");
  return (directory ? [stat.dev, stat.ino] : [stat.dev, stat.ino, stat.size, stat.ctimeNs]).join(":");
}

type PinnedOwner = {
  entry: string;
  owner: SearchOwner;
  unchanged(): boolean;
};

function pinEntryFile(configured: string, kind: SearchOwner["kind"]): PinnedOwner | undefined {
  if (!isAbsolute(configured)) return;
  try {
    const resolved = resolve(configured);
    const entry = realpathSync.native(resolved);
    if (entry !== resolved) return;
    const readIdentity = () => JSON.stringify([entry, pathIdentity(entry, false)]);
    const identity = readIdentity();
    let revoked = false;
    return {
      entry,
      owner: { kind, entry, identity },
      unchanged() {
        if (revoked) return false;
        revoked = true;
        try {
          if (realpathSync.native(resolved) === entry && readIdentity() === identity) revoked = false;
        } catch { /* stay revoked */ }
        return !revoked;
      },
    };
  } catch { return; }
}

function pinFffPackage(directory: string): PinnedOwner | undefined {
  if (!isAbsolute(directory)) return;
  try {
    const resolvedDir = resolve(directory);
    const canonicalDir = realpathSync.native(resolvedDir);
    const manifest = join(canonicalDir, "package.json");
    const entry = join(canonicalDir, "src", "index.ts");
    const readIdentity = () => JSON.stringify([
      canonicalDir, pathIdentity(canonicalDir, true),
      entry, pathIdentity(entry, false),
      pathIdentity(manifest, false),
    ]);
    const canonical = () =>
      realpathSync.native(resolvedDir) === canonicalDir &&
      realpathSync.native(entry) === entry &&
      realpathSync.native(manifest) === manifest;
    if (canonicalDir !== resolvedDir || !canonical()) return;
    if (statSync(manifest).size > 64 * 1024) return;
    const metadata = JSON.parse(readFileSync(manifest, "utf8"));
    if (metadata.name !== fffPackage || !Array.isArray(metadata.pi?.extensions) ||
        !metadata.pi.extensions.includes("./src/index.ts")) return;
    const identity = readIdentity();
    let revoked = false;
    return {
      entry,
      owner: { kind: "fff", entry, identity },
      unchanged() {
        if (revoked) return false;
        revoked = true;
        try {
          if (canonical() && readIdentity() === identity) revoked = false;
        } catch { /* stay revoked */ }
        return !revoked;
      },
    };
  } catch { return; }
}

function isFffManifest(manifest: string): boolean {
  try {
    if (!existsSync(manifest) || statSync(manifest).size > 64 * 1024) return false;
    const metadata = JSON.parse(readFileSync(manifest, "utf8"));
    return metadata?.name === fffPackage;
  } catch { return false; }
}

export function captureSearchTrust() {
  const pinnedPi2 = new Map<string, PinnedOwner>();
  const pinnedFff = new Map<string, PinnedOwner>();
  const recognizedPi2Paths = new Set<string>();
  let globalFff: { agentDir: string; root: string; pin: PinnedOwner } | undefined;

  function resolveFff(info: ToolInfo, workspace: string): SearchOwner | undefined {
    const source = info.sourceInfo;
    if (source?.path !== undefined) {
      if (!isAbsolute(source.path) || source.source === "builtin") return;
      const resolved = resolve(source.path);
      const existing = pinnedFff.get(resolved);
      if (existing) {
        return existing.unchanged() && !isWithin(existing.entry, workspace) ? existing.owner : undefined;
      }
      const entry = realpathSync.native(resolved);
      if (entry !== resolved || isWithin(entry, workspace)) return;
      let pin: PinnedOwner | undefined;
      if (basename(entry) === "index.ts" && basename(dirname(entry)) === "src") {
        const pkgDir = dirname(dirname(entry));
        const manifest = join(pkgDir, "package.json");
        pin = isFffManifest(manifest) ? pinFffPackage(pkgDir) : pinEntryFile(resolved, "fff");
      } else {
        pin = pinEntryFile(resolved, "fff");
      }
      if (!pin) return;
      pinnedFff.set(resolved, pin);
      return pin.owner;
    }
    // Fallback when sourceInfo.path is absent: lazily pin global @ff-labs/pi-fff outside the workspace.
    const agentDir = getAgentDir();
    if (!globalFff) {
      try {
        const root = realpathSync.native(agentDir);
        const directory = join(root, "npm", "node_modules", fffPackage);
        if (isWithin(root, workspace) || isWithin(directory, workspace)) return;
        const pin = pinFffPackage(directory);
        if (!pin || isWithin(pin.entry, workspace)) return;
        globalFff = { agentDir, root, pin };
      } catch { return; }
    }
    if (globalFff.agentDir !== agentDir) return;
    return globalFff.pin.unchanged() && !isWithin(globalFff.root, workspace) && !isWithin(globalFff.pin.entry, workspace)
      ? globalFff.pin.owner : undefined;
  }

  const owner = (tool: SearchTool, info: ToolInfo | undefined, cwd: string): SearchOwner | undefined => {
    if (!info) return;
    try {
      const workspace = realpathSync.native(cwd);
      if (isFffTool(tool)) return resolveFff(info, workspace);
      const source = info.sourceInfo;
      if (!source || !isAbsolute(source.path) || source.source === "builtin") return;
      const resolved = resolve(source.path);
      const existing = pinnedPi2.get(resolved);
      if (existing) {
        return existing.unchanged() && !isWithin(existing.entry, workspace) ? existing.owner : undefined;
      }
      const entry = realpathSync.native(resolved);
      if (entry !== resolved || isWithin(entry, workspace)) return;
      const pin = pinEntryFile(resolved, "pi2");
      if (!pin) return;
      pinnedPi2.set(resolved, pin);
      recognizedPi2Paths.add(resolved);
      return pin.owner;
    } catch { return; }
  };
  // Classification may survive revocation, but is never used to authorize a worker.
  return Object.assign(owner, { recognizesPi2(info: ToolInfo | undefined): boolean {
    const path = info?.sourceInfo?.path;
    if (!path || !isAbsolute(path)) return false;
    return recognizedPi2Paths.has(resolve(path));
  } });
}

export function validateCompanionInput(tool: SearchTool, input: Record<string, unknown>): void {
  const path = input.path;
  if (path !== undefined && (typeof path !== "string" || path.includes("\0"))) throw new Error("Invalid confined search path.");
  if (isFffTool(tool) && typeof path === "string") {
    const constraint = path.trim();
    if (isAbsolute(constraint) || constraint.startsWith("~") || constraint.split("/").includes("..")) {
      throw new Error("Confined FFF can only search the current workspace; use a relative path constraint.");
    }
  }
}

const workerScript = fileURLToPath(new URL("./sandbox-companion-worker.mjs", import.meta.url));
const maxRequest = 64 * 1024;
const maxResponse = 256 * 1024;

export function companionRequest(input: Record<string, unknown>, signal?: AbortSignal): string {
  signal?.throwIfAborted();
  const frame = `${JSON.stringify(input)}\n`;
  if (Buffer.byteLength(frame) > maxRequest) throw new Error("Confined search input exceeded its limit.");
  return frame;
}

const quote = (value: string) => `'${value.replaceAll("'", `'\\''`)}'`;

export const supportsCompanionBackend = (platform = process.platform) => platform === "darwin" || platform === "linux";

export function requireCompanionBackend(platform = process.platform): void {
  if (!supportsCompanionBackend(platform)) {
    throw new SandboxBackendError("Confined companion search is unavailable on this backend: it cannot guarantee denied-content confinement throughout the scan. No unconfined search was run.");
  }
}

export function compileCompanionFilesystem(policy: SandboxPolicy, cwd: string, grants: FilesystemGrant[],
  runtimePaths: readonly string[] | undefined, platform: "darwin"): ExactMacOSFilesystem;
export function compileCompanionFilesystem(policy: SandboxPolicy, cwd: string, grants: FilesystemGrant[],
  runtimePaths?: readonly string[], platform?: NodeJS.Platform): ReturnType<typeof buildSandboxFilesystem>;
export function compileCompanionFilesystem(policy: SandboxPolicy, cwd: string, grants: FilesystemGrant[],
  runtimePaths?: readonly string[], platform = process.platform) {
  requireCompanionBackend(platform);
  if (platform === "linux") return buildSandboxFilesystem(policy, cwd, grants, platform, false, runtimePaths);
  policy.assertUnaliasedFilesystemRules();
  const filesystem = buildSandboxFilesystem(policy, cwd, grants, "darwin", true, runtimePaths);
  const macOSExactFilesystem = filesystem.macOSExactFilesystem;
  if (!macOSExactFilesystem) throw new SandboxFilesystemPolicyError("Confined search filesystem snapshot is unavailable.");
  for (const path of [...filesystem.denyRead, ...filesystem.denyWrite, ...(filesystem.allowRead ?? []),
    ...filesystem.allowWrite, ...macOSExactFilesystem.allowReadFiles]) {
    if (!isAbsolute(path) || resolve(path) !== path || literalFilesystemPath(path) !== path || isSandboxGlob(path, "darwin") || !unaliasedPath(path)) {
      throw new SandboxFilesystemPolicyError(`Confined search requires a canonical literal filesystem path: ${JSON.stringify(path)}.`, path);
    }
  }
  return { ...filesystem, macOSExactFilesystem };
}

export function compileFffFilesystem(policy: SandboxPolicy, cwd: string, grants: FilesystemGrant[],
  runtimePaths: readonly string[] | undefined, platform: "darwin"): ExactMacOSFilesystem;
export function compileFffFilesystem(policy: SandboxPolicy, cwd: string, grants: FilesystemGrant[],
  runtimePaths?: readonly string[], platform?: NodeJS.Platform): ReturnType<typeof buildSandboxFilesystem>;
export function compileFffFilesystem(policy: SandboxPolicy, cwd: string, grants: FilesystemGrant[],
  runtimePaths?: readonly string[], platform = process.platform) {
  if (platform !== "darwin") return compileCompanionFilesystem(policy, cwd, grants, runtimePaths, platform);
  const filesystem = compileCompanionFilesystem(policy, cwd, grants.filter(({ directory }) => directory), runtimePaths, platform);
  const files = grants.filter(({ directory }) => !directory);
  if (!files.length) return filesystem;
  const { denyRead, denyWrite, macOSExactFilesystem } = filesystem;
  const normalized = (path: string) => path.normalize("NFD").toUpperCase();
  const overlaps = (a: string, b: string) => isWithin(normalized(a), normalized(b)) || isWithin(normalized(b), normalized(a));
  const regularFileReadGrants: string[] = [];
  for (const { path, kind } of files) {
    if (kind !== "read" || !unaliasedRegularFile(path) || !policy.hasExactLiteralReadAsk(path) ||
        policy.path([path], true, "write") === "deny" || policy.literalPath([path], true, "write") === "deny" ||
        !denyRead.includes(path) || !denyWrite.includes(path) ||
        [...denyRead.filter((entry) => entry !== "/" && entry !== path), ...denyWrite.filter((entry) => entry !== "/" && entry !== path),
          ...macOSExactFilesystem.allowReadFiles, ...regularFileReadGrants].some((entry) => overlaps(entry, path))) {
      throw new SandboxFilesystemGrantError(`Cannot enforce an exact file-only FFF grant for ${JSON.stringify(path)}.`, { path, kind });
    }
    regularFileReadGrants.push(path);
  }
  // The exact renderer reinstates both subpath restrictions, then grants only
  // data and metadata reads at the literal path when its vnode is a regular file.
  return { ...filesystem, denyRead: denyRead.filter((path) => !regularFileReadGrants.includes(path)),
    denyWrite: denyWrite.filter((path) => !regularFileReadGrants.includes(path)),
    macOSExactFilesystem: { ...macOSExactFilesystem, regularFileReadGrants } };
}

export function requireFffWorkspace(workspace: string) {
  if (resolve(workspace, "..") === workspace || workspace === realpathSync(homedir())) {
    throw new Error("Confined FFF refuses to index the filesystem root or the user's home. Start Pi in a workspace directory.");
  }
}

export function startCompanionWorker(tool: SearchTool, owner: SearchOwner, cwd: string, policy: SandboxPolicy,
  grants: FilesystemGrant[], compiledFilesystem: ExactMacOSFilesystem | undefined, network: boolean,
  session: AbortSignal, beforeLaunch: () => Promise<void>) {
  requireCompanionBackend();
  session.throwIfAborted();
  const workspace = realpathSync(cwd);
  if (isFffTool(tool)) requireFffWorkspace(workspace);
  const path = (process.env.PATH ?? "/usr/bin:/bin").split(delimiter).flatMap((directory) => {
    if (!isAbsolute(directory)) return [];
    try {
      const physical = realpathSync(directory);
      return isWithin(physical, workspace) ? [] : [physical];
    } catch { return []; }
  });
  const node = process.release.name === "node" && !process.getBuiltinModule("node:sea")?.isSea()
    ? process.execPath : path.map((dir) => join(dir, "node")).find((candidate) => {
      try {
        accessSync(candidate, constants.X_OK);
        return !isWithin(realpathSync(candidate), workspace);
      } catch { return false; }
    });
  if (!node) throw new SandboxBackendError("Confined search needs a standalone Node.js on PATH.");
  const scratch = realpathSync(mkdtempSync(join(tmpdir(), "pi-search-worker-")));
  const stop = new AbortController();
  const signal = AbortSignal.any([stop.signal, session]);
  let stdin: Writable | undefined;
  let closed = false;
  let buffer = Buffer.alloc(0);
  let idle: NodeJS.Timeout | undefined;
  let pending: { frame: string; receive: (error?: Error, text?: string) => void } | undefined;
  const stopWorker = () => stop.abort();
  const armIdle = () => {
    if (idle) clearTimeout(idle);
    idle = setTimeout(stopWorker, 60_000).unref();
  };
  const protocolError = () => {
    pending?.receive(new Error("Invalid or oversized response from confined search."));
    stopWorker();
  };
  // Only framed replies belong to an individual call. Worker stderr and exit status may span calls.
  const operations = sandboxedBash(policy, grants, async () => false, signal, "/bin/sh", process.platform, {
    filesystem: true, network, beforeLaunch, compiledFilesystem: process.platform === "darwin" ? compiledFilesystem : undefined, isolatedCommandEnvironment: true, onStderr: () => {}, reportExecutorErrors: true,
    onStdin(stream) { stdin = stream; if (pending) stdin.write(pending.frame); },
  });
  const command = `exec ${[node, workerScript, owner.entry, tool, scratch].map(quote).join(" ")}`;
  armIdle();
  const done = operations.exec(command, cwd, {
    env: { HOME: scratch, TMPDIR: scratch, XDG_CACHE_HOME: scratch, XDG_CONFIG_HOME: scratch, XDG_DATA_HOME: scratch,
      PI_CODING_AGENT_DIR: scratch, PI_FFF_MULTIGREP: "1", PI_OFFLINE: "1", JITI_FS_CACHE: "false", PATH: path.join(delimiter) },
    onData(chunk) {
      if (!pending || buffer.length + chunk.length > maxResponse) return protocolError();
      buffer = Buffer.concat([buffer, chunk]);
      const end = buffer.indexOf(10);
      if (end < 0) return;
      if (end !== buffer.length - 1) return protocolError();
      let response: unknown;
      try { response = JSON.parse(buffer.subarray(0, end).toString()); }
      catch { return protocolError(); }
      buffer = Buffer.alloc(0);
      if (!isRecord(response) || Object.keys(response).length !== 1) return protocolError();
      if (typeof response.text === "string") pending.receive(undefined, response.text);
      else if (typeof response.error === "string") pending.receive(new Error(response.error));
      else return protocolError();
    },
  }).then(({ exitCode }) => pending?.receive(new SandboxExecutorError(new Error(`Confined search worker stopped before returning a result (exit code: ${exitCode}).`))),
    (error: Error) => pending?.receive(error)).finally(() => {
    closed = true;
    if (idle) clearTimeout(idle);
    rmSync(scratch, { recursive: true, force: true });
  });
  // Cleanup errors cannot leave a rejected, unobserved background promise.
  void done.catch(() => {});
  return {
    get closed() { return closed || signal.aborted; },
    close: stopWorker,
    async run(frame: string, active: AbortSignal | undefined) {
      active?.throwIfAborted();
      if (pending || closed || signal.aborted) throw new Error("Confined search worker is busy or no longer available.");
      if (idle) clearTimeout(idle);
      return new Promise<string>((resolveText, reject) => {
        const abort = () => {
          pending?.receive(new Error("Confined search timed out or was cancelled; any cursor from this worker expired."));
          stopWorker();
        };
        const timer = setTimeout(abort, 30_000).unref();
        pending = { frame, receive(error, text) {
          pending = undefined;
          clearTimeout(timer);
          active?.removeEventListener("abort", abort);
          armIdle();
          if (error) reject(error);
          else resolveText(text!);
        } };
        active?.addEventListener("abort", abort, { once: true });
        if (stdin) stdin.write(frame);
      });
    },
  };
}
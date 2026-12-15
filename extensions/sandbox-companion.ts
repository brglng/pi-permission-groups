import { accessSync, constants, mkdtempSync, readFileSync, realpathSync, rmSync, statSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { delimiter, isAbsolute, join, resolve } from "node:path";
import type { Writable } from "node:stream";
import { fileURLToPath } from "node:url";
import { getAgentDir, type ToolInfo } from "@earendil-works/pi-coding-agent";
import { isRecord, readUserPi2Installation, type SandboxPolicy } from "./policy.ts";
import { filesystemPattern, isWithin, unaliasedPath, unaliasedRegularFile } from "./sandbox-policy.ts";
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

function pinInstallation(configured: string | undefined, kind: SearchOwner["kind"]) {
  if (!configured || !isAbsolute(configured)) return;
  try {
    const realpath = kind === "pi2" ? realpathSync.native : realpathSync;
    const root = realpath(configured);
    const directory = kind === "fff" ? join(root, "npm", "node_modules", fffPackage) : root;
    const manifest = kind === "fff" ? join(directory, "package.json") : undefined;
    const entry = join(directory, kind === "fff" ? "src/index.ts" : "extensions/search-tools.ts");
    const readIdentity = () => JSON.stringify([root, pathIdentity(root, true), directory, pathIdentity(directory, true),
      entry, pathIdentity(entry, false), manifest && pathIdentity(manifest, false)]);
    const canonical = () => realpath(configured) === root && realpath(directory) === directory &&
      realpath(entry) === entry && (!manifest || realpath(manifest) === manifest);
    if (!canonical()) return;
    if (manifest) {
      if (statSync(manifest).size > 64 * 1024) return;
      const metadata = JSON.parse(readFileSync(manifest, "utf8"));
      if (metadata.name !== fffPackage || !Array.isArray(metadata.pi?.extensions) ||
          !metadata.pi.extensions.includes("./src/index.ts")) return;
    }
    const identity = readIdentity();
    let revoked = false;
    return { root, owner: { kind, entry, identity }, unchanged(current: string | undefined) {
      if (revoked) return false;
      revoked = true;
      if (current === configured && canonical() && readIdentity() === identity) revoked = false;
      return !revoked;
    } };
  } catch { return; }
}

function pinPi2Installation(cwd: string) {
  try {
    const workspace = realpathSync.native(cwd);
    const configured = readUserPi2Installation(workspace);
    if (!configured) return;
    const pinned = pinInstallation(configured.root, "pi2");
    if (!pinned) return;
    const paths = [configured.configPath, resolve(configured.root), pinned.root, pinned.owner.entry];
    const outsideWorkspace = (workspace: string) => paths.every((path) => !isWithin(path, workspace));
    if (outsideWorkspace(workspace)) return { pinned, outsideWorkspace, root: configured.root };
  } catch { return; }
}

export function captureSearchTrust(cwd = process.cwd()) {
  const pi2 = pinPi2Installation(cwd);
  const fff = pinInstallation(getAgentDir(), "fff");
  const recognizedPi2Paths = new Set(pi2 ? [pi2.pinned.owner.entry, join(pi2.root, "extensions", "search-tools.ts")] : []);
  const owner = (tool: SearchTool, info: ToolInfo | undefined, cwd: string): SearchOwner | undefined => {
    if (!info) return;
    const fuzzy = isFffTool(tool);
    try {
      if (fuzzy) {
        if (fff?.unchanged(getAgentDir()) && !isWithin(fff.owner.entry, realpathSync(cwd))) return fff.owner;
        return;
      }
      const source = info.sourceInfo;
      if (!source || !isAbsolute(source.path) || source.scope !== "temporary" || source.source !== "cli") return;
      if (pi2?.pinned.unchanged(pi2.root) && realpathSync.native(source.path) === pi2.pinned.owner.entry &&
          pi2.outsideWorkspace(realpathSync.native(cwd))) {
        recognizedPi2Paths.add(resolve(source.path));
        return pi2.pinned.owner;
      }
    } catch { return; }
  };
  // Classification may survive revocation, but is never used to authorize a worker.
  return Object.assign(owner, { recognizesPi2(info: ToolInfo | undefined): boolean {
    const path = info?.sourceInfo?.path;
    if (!pi2 || !path || !isAbsolute(path)) return false;
    if (recognizedPi2Paths.has(resolve(path))) return true;
    try { return realpathSync.native(path) === pi2.pinned.owner.entry; }
    catch { return false; }
  } });
}

const trustKey = Symbol.for(`${realpathSync(fileURLToPath(import.meta.url))}:search-trust`);
const trustProcess = globalThis as typeof globalThis & { [trustKey]?: ReturnType<typeof captureSearchTrust> };
export const startupSearchTrust = () => trustProcess[trustKey] ??= captureSearchTrust();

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
    if (!isAbsolute(path) || resolve(path) !== path || filesystemPattern(path) !== path || !unaliasedPath(path)) {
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
        [...denyRead.filter((entry) => entry !== path), ...denyWrite.filter((entry) => entry !== path),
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
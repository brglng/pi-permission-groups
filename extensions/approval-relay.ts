import { createHash, randomUUID } from "node:crypto";
import { chmodSync, closeSync, constants, fstatSync, lstatSync, mkdirSync, openSync, unlinkSync } from "node:fs";
import { createConnection, createServer, type Socket } from "node:net";
import { join } from "node:path";
import { isRecord } from "./policy.ts";
import { isApprovalScope, isSessionState, type ApprovalScope, type SessionState } from "./session-state.ts";

export type FilesystemPromptCapabilities = { writeTarget: boolean; dirRead: boolean; dirWrite: boolean };
export type RelayReviewNote = { reviewer?: string; reason?: string };
export type AiReviewerWidgetRelayUsage = {
  input?: number;
  output?: number;
  cacheRead?: number;
  cacheWrite?: number;
  totalTokens?: number;
};
export type AiReviewerWidgetRelayEvent =
  | {
      phase: "begin";
      reviewId: string;
      kind: string;
      target?: string;
      model: string;
    }
  | {
      phase: "finish";
      reviewId: string;
      outcome: "allow" | "deny" | "fallback" | "error";
      kind: string;
      target?: string;
      rationale?: string;
      model: string;
      usage?: AiReviewerWidgetRelayUsage;
      durationMs: number;
      attempts: number;
      autoHide?: boolean;
      idleDelayMs?: number;
    };
export type ApprovalRequest = { cwd: string; tool: string; input: Record<string, unknown>; sessionDescription: string; reviewTarget?: string;
  pi2DiffReview?: boolean;
  route?: string[]; scope?: ApprovalScope; version?: string; filesystemCapabilities?: FilesystemPromptCapabilities; reviewNote?: RelayReviewNote };
export type ApprovalReply = "Allow" | "Allow read/write" | "Allow in this session" | { denialReason: string } | undefined;
export type ScopedApprovalReply = ApprovalReply | { commit: () => Promise<boolean>; readWrite?: true };
export type CanonicalLeaseRequest = { type: "canonical-acquire" | "canonical-release"; token: string; version: string };
export type RequestSessionStateOptions = { timeoutMs?: number; retryDelaysMs?: readonly number[] };
const leaseToken = /^[0-9a-f-]{36}$/;
const maxBytes = 1024 * 1024;
const stateTimeoutMs = 5000;
const serverInitialTimeoutMs = 10000;
const commitTimeoutMs = 5000;
const maxActiveSockets = 128;
const maxPendingApprovals = 64;
const stateRetryDelaysMs = [50, 150] as const;
const nonRetryableConnectErrors = new Set(["ENOENT", "ECONNREFUSED", "ENOTSOCK", "EACCES", "EPERM", "ENAMETOOLONG"]);

function startTimer(callback: () => void, timeoutMs: number) {
  return timeoutMs > 0 ? setTimeout(callback, timeoutMs).unref() : undefined;
}

function sleepWithAbort(ms: number, signal?: AbortSignal): Promise<boolean> {
  if (signal?.aborted) return Promise.resolve(false);
  if (ms <= 0) return Promise.resolve(true);
  return new Promise((resolve) => {
    const onAbort = () => {
      clearTimeout(timer);
      resolve(false);
    };
    const timer = startTimer(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve(true);
    }, ms);
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

function address(parent: string) {
  if (!process.getuid || !parent || process.platform === "win32") return;
  // Keep paths short for Unix-domain socket limits, including on macOS.
  const root = `/tmp/pi-permissions-${process.getuid()}`;
  try {
    try { mkdirSync(root, { mode: 0o700 }); } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
    }
    const stat = lstatSync(root);
    if (!stat.isDirectory() || stat.uid !== process.getuid() || (stat.mode & 0o777) !== 0o700) return;
    return join(root, createHash("sha256").update(parent).digest("hex").slice(0, 40));
  } catch { return; }
}

function frames(socket: Socket, onFrame: (value: unknown) => void, onInvalid?: () => void) {
  let chunks: Buffer[] = [];
  let size = 0;
  socket.on("data", (chunk: Buffer) => {
    size += chunk.length;
    if (size > maxBytes) { onInvalid?.(); socket.destroy(); return; }
    const newline = chunk.indexOf(10);
    if (newline < 0) { chunks.push(chunk); return; }
    if (newline !== chunk.length - 1) { onInvalid?.(); socket.destroy(); return; }
    chunks.push(chunk.subarray(0, newline));
    const text = Buffer.concat(chunks).toString("utf8");
    chunks = [];
    size = 0;
    try { onFrame(JSON.parse(text)); } catch { onInvalid?.(); socket.destroy(); }
  });
}

function payload(value: unknown) {
  const line = `${JSON.stringify(value ?? null)}\n`;
  return Buffer.byteLength(line) <= maxBytes ? line : undefined;
}

function routeValid(value: unknown, aliases: string[]): value is string[] {
  return Array.isArray(value) && value.length < 16 && new Set(value).size === value.length &&
    value.every((id) => typeof id === "string" && Boolean(id) && !aliases.includes(id));
}

function validFilesystemCapabilities(value: unknown): value is FilesystemPromptCapabilities {
  return isRecord(value) && typeof value.writeTarget === "boolean" &&
    typeof value.dirRead === "boolean" && typeof value.dirWrite === "boolean";
}

function validReviewNote(value: unknown): value is RelayReviewNote {
  return isRecord(value) &&
    (value.reason === undefined || typeof value.reason === "string") &&
    (value.reviewer === undefined || typeof value.reviewer === "string");
}

function validWidgetUsage(value: unknown): value is AiReviewerWidgetRelayUsage {
  if (!isRecord(value)) return false;
  for (const key of ["input", "output", "cacheRead", "cacheWrite", "totalTokens"] as const) {
    const field = value[key];
    if (field !== undefined && (typeof field !== "number" || !Number.isFinite(field) || field < 0)) return false;
  }
  return true;
}

function validWidgetEvent(value: unknown): value is AiReviewerWidgetRelayEvent {
  if (!isRecord(value)) return false;
  if (typeof value.reviewId !== "string" || !value.reviewId) return false;
  if (typeof value.kind !== "string" || !value.kind) return false;
  if (typeof value.model !== "string" || !value.model) return false;
  if (value.target !== undefined && typeof value.target !== "string") return false;
  if (value.phase === "begin") return true;
  if (value.phase === "finish") {
    return (value.outcome === "allow" || value.outcome === "deny" || value.outcome === "fallback" || value.outcome === "error") &&
      (value.rationale === undefined || typeof value.rationale === "string") &&
      (value.usage === undefined || validWidgetUsage(value.usage)) &&
      typeof value.durationMs === "number" && Number.isFinite(value.durationMs) && value.durationMs >= 0 &&
      typeof value.attempts === "number" && Number.isInteger(value.attempts) && value.attempts >= 0 &&
      (value.autoHide === undefined || typeof value.autoHide === "boolean") &&
      (value.idleDelayMs === undefined || (typeof value.idleDelayMs === "number" && Number.isInteger(value.idleDelayMs) && value.idleDelayMs >= 0));
  }
  return false;
}

function validApproval(value: Record<string, unknown>, aliases: string[]): value is ApprovalRequest & Record<string, unknown> {
  return typeof value.cwd === "string" && value.cwd.startsWith("/") && !value.cwd.includes("\0") &&
    typeof value.tool === "string" && Boolean(value.tool.trim()) && isRecord(value.input) && typeof value.sessionDescription === "string" &&
    (value.reviewTarget === undefined || typeof value.reviewTarget === "string") &&
    (value.pi2DiffReview === undefined || typeof value.pi2DiffReview === "boolean") &&
    !("unconfinedOwner" in value) &&
    (value.route === undefined || routeValid(value.route, aliases)) &&
    (value.scope === undefined ? value.version === undefined : isApprovalScope(value.scope) && typeof value.version === "string") &&
    (value.filesystemCapabilities === undefined ||
      (isRecord(value.scope) && value.scope.kind === "filesystem" && validFilesystemCapabilities(value.filesystemCapabilities))) &&
    (value.reviewNote === undefined || validReviewNote(value.reviewNote));
}

type FileIdentity = { dev: number; ino: number };
const recoveryLockStaleMs = 5000;

function socketIdentity(path: string): FileIdentity | undefined {
  try {
    const stat = lstatSync(path);
    return stat.isSocket() ? { dev: stat.dev, ino: stat.ino } : undefined;
  } catch {
    return undefined;
  }
}

function unlinkFileIfMatches(path: string, expected: FileIdentity): boolean {
  try {
    const stat = lstatSync(path);
    if (stat.dev !== expected.dev || stat.ino !== expected.ino) return false;
    unlinkSync(path);
    return true;
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return true;
  }
  return false;
}

function unlinkSocketIfMatches(path: string, expected?: FileIdentity): boolean {
  try {
    const stat = lstatSync(path);
    if (!stat.isSocket()) return false;
    if (expected && (stat.dev !== expected.dev || stat.ino !== expected.ino)) return false;
    unlinkSync(path);
    return true;
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return true;
  }
  return false;
}

function evictStaleRecoveryLock(lockPath: string, observed: FileIdentity): boolean {
  const evictPath = `${lockPath}.evict`;
  let evictIdentity: FileIdentity | undefined;
  let evictFd: number | undefined;
  try {
    evictFd = openSync(evictPath, constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY, 0o600);
    const evictStat = fstatSync(evictFd);
    evictIdentity = { dev: evictStat.dev, ino: evictStat.ino };
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "EEXIST") {
      try {
        const staleEvict = lstatSync(evictPath);
        if (Date.now() - staleEvict.mtimeMs > recoveryLockStaleMs) {
          unlinkFileIfMatches(evictPath, { dev: staleEvict.dev, ino: staleEvict.ino });
        }
      } catch {
        // Ignore racing eviction cleanup.
      }
    }
    return false;
  } finally {
    if (evictFd !== undefined) {
      try {
        closeSync(evictFd);
      } catch (closeError) {
        if ((closeError as NodeJS.ErrnoException).code !== "EBADF") throw closeError;
      }
    }
  }
  try {
    const current = lstatSync(lockPath);
    if (
      current.dev === observed.dev &&
      current.ino === observed.ino &&
      Date.now() - current.mtimeMs > recoveryLockStaleMs
    ) {
      unlinkFileIfMatches(lockPath, observed);
      return true;
    }
    return false;
  } catch (error) {
    return (error as NodeJS.ErrnoException).code === "ENOENT";
  } finally {
    if (evictIdentity) {
      unlinkFileIfMatches(evictPath, evictIdentity);
    }
  }
}

function acquireRecoveryLock(lockPath: string): (() => void) | undefined {
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      const fd = openSync(lockPath, constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY, 0o600);
      let lockIdentity: FileIdentity | undefined;
      try {
        const stat = fstatSync(fd);
        lockIdentity = { dev: stat.dev, ino: stat.ino };
      } finally {
        try {
          closeSync(fd);
        } catch (closeError) {
          if ((closeError as NodeJS.ErrnoException).code !== "EBADF") throw closeError;
        }
      }
      let released = false;
      return () => {
        if (released) return;
        released = true;
        if (lockIdentity) {
          unlinkFileIfMatches(lockPath, lockIdentity);
        }
      };
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "EEXIST") return undefined;
      if (attempt === 0) {
        try {
          const stat = lstatSync(lockPath);
          if (Date.now() - stat.mtimeMs > recoveryLockStaleMs) {
            if (evictStaleRecoveryLock(lockPath, { dev: stat.dev, ino: stat.ino })) {
              continue;
            }
          }
        } catch (statError) {
          if ((statError as NodeJS.ErrnoException).code === "ENOENT") {
            continue;
          }
        }
      }
      return undefined;
    }
  }
  return undefined;
}

export function serveApprovals(aliases: string[], timeoutMs: number,
  approve: (request: ApprovalRequest, signal: AbortSignal) => Promise<ScopedApprovalReply>,
  state?: (route: string[], signal: AbortSignal) => Promise<SessionState | undefined>,
  canonicalLease?: (request: CanonicalLeaseRequest) => boolean,
  onWidgetEvent?: (event: AiReviewerWidgetRelayEvent, route: string[]) => void) {
  const listeners = [...new Set(aliases)].flatMap((alias) => {
    const path = address(alias);
    if (!path) return [];
    const active = new Set<Socket>();
    const activeApprovals = new Set<Socket>();
    const server = createServer((socket) => {
      if (active.size >= maxActiveSockets) { socket.destroy(); return; }
      active.add(socket);
      const controller = new AbortController();
      socket.on("error", () => socket.destroy());
      let timer = startTimer(() => socket.destroy(), serverInitialTimeoutMs);
      socket.once("close", () => {
        clearTimeout(timer);
        active.delete(socket);
        activeApprovals.delete(socket);
        controller.abort();
      });
      const finish = (reply: unknown) => {
        const line = payload(reply);
        if (!line) socket.destroy();
        else if (!socket.destroyed) socket.end(line);
      };
      let waiting = false;
      let pending: { token: string; commit: () => Promise<boolean> } | undefined;
      frames(socket, (value) => {
        if (waiting) {
          if (!pending || !isRecord(value) || value.commit !== pending.token) { socket.destroy(); return; }
          const { commit } = pending;
          pending = undefined;
          void commit().then(finish, () => socket.destroy());
          return;
        }
        waiting = true;
        if (!isRecord(value)) { socket.destroy(); return; }
        if (value.type === "state") {
          if (!state || !routeValid(value.route, aliases)) { socket.destroy(); return; }
          void state(value.route, controller.signal).then(finish, () => socket.destroy());
          return;
        }
        if (value.type === "canonical-acquire" || value.type === "canonical-release") {
          if (!canonicalLease || typeof value.token !== "string" || !leaseToken.test(value.token) || typeof value.version !== "string") {
            socket.destroy(); return;
          }
          finish(canonicalLease({ type: value.type, token: value.token, version: value.version }));
          return;
        }
        if (value.type === "ai-reviewer-widget") {
          if (!onWidgetEvent || !routeValid(value.route, aliases) || !validWidgetEvent(value.event)) {
            socket.destroy(); return;
          }
          try {
            onWidgetEvent(value.event, value.route);
          } catch {
            // Widget relay notifications are observational only.
          }
          finish(true);
          return;
        }
        if (!validApproval(value, aliases)) { socket.destroy(); return; }
        if (activeApprovals.size >= maxPendingApprovals) { socket.destroy(); return; }
        activeApprovals.add(socket);
        clearTimeout(timer);
        timer = startTimer(() => socket.destroy(), timeoutMs);
        void approve(value, controller.signal).then((reply) => {
          if (socket.destroyed) return;
          if (typeof reply !== "object" || !("commit" in reply)) { finish(reply); return; }
          if (!value.scope) { socket.destroy(); return; }
          pending = { token: randomUUID(), commit: reply.commit };
          clearTimeout(timer);
          timer = startTimer(() => socket.destroy(), commitTimeoutMs);
          socket.write(payload({ token: pending.token, ...(reply.readWrite ? { readWrite: true } : {}) })!);
        }, () => socket.destroy());
      });
    });
    let closed = false;
    let listening = false;
    let retried = false;
    let boundIdentity: FileIdentity | undefined;
    let releaseRecoveryLock: (() => void) | undefined;
    let lockRetryTimer: ReturnType<typeof setTimeout> | undefined;
    const lockPath = `${path}.lock`;
    const clearRecoveryLock = () => {
      const release = releaseRecoveryLock;
      releaseRecoveryLock = undefined;
      release?.();
    };
    const startListening = () => {
      if (closed) {
        clearRecoveryLock();
        return;
      }
      // Socket is already protected by the private directory before chmod.
      server.listen(path, () => {
        boundIdentity = socketIdentity(path);
        clearRecoveryLock();
        if (closed) {
          server.close();
          unlinkSocketIfMatches(path, boundIdentity);
          return;
        }
        listening = true;
        try { chmodSync(path, 0o600); } catch { server.close(); }
      });
    };
    const recoverStaleSocket = (lockWaitRetriesLeft: number) => {
      if (closed) return;
      const release = acquireRecoveryLock(lockPath);
      if (!release) {
        if (lockWaitRetriesLeft > 0) {
          lockRetryTimer = startTimer(() => recoverStaleSocket(lockWaitRetriesLeft - 1), 25);
        }
        return;
      }
      releaseRecoveryLock = release;
      const before = socketIdentity(path);
      if (!before) {
        startListening();
        return;
      }
      // Probe whether another live listener owns the socket before unlinking stale leftovers.
      const probe = createConnection(path);
      let settled = false;
      const probeTimer = startTimer(() => {
        if (settled) return;
        settled = true;
        probe.destroy();
        clearRecoveryLock();
      }, 250);
      probe.once("connect", () => {
        if (settled) return;
        settled = true;
        clearTimeout(probeTimer);
        probe.destroy();
        clearRecoveryLock();
      });
      probe.once("error", (probeErr: NodeJS.ErrnoException) => {
        if (settled) return;
        settled = true;
        clearTimeout(probeTimer);
        probe.destroy();
        if (!closed && (probeErr.code === "ECONNREFUSED" || probeErr.code === "ENOENT")) {
          if (unlinkSocketIfMatches(path, before)) {
            startListening();
            return;
          }
        }
        clearRecoveryLock();
      });
    };
    server.on("error", (error: NodeJS.ErrnoException) => {
      if (closed) {
        clearRecoveryLock();
        return;
      }
      if (retried || error.code !== "EADDRINUSE") {
        clearRecoveryLock();
        return;
      }
      retried = true;
      recoverStaleSocket(10);
    });
    startListening();
    server.unref();
    return [{ server, active, path, close() {
      closed = true;
      clearTimeout(lockRetryTimer);
      clearRecoveryLock();
      if (listening) {
        listening = false;
        unlinkSocketIfMatches(path, boundIdentity);
      }
    } }];
  });
  return () => {
    for (const listener of listeners) {
      listener.close();
      for (const socket of listener.active) socket.destroy();
      listener.server.close();
    }
  };
}

function connect(
  parent: string,
  value: unknown,
  timeoutMs: number,
  signal?: AbortSignal,
  hooks?: { onError?: (error: NodeJS.ErrnoException) => void; onTimeout?: () => void },
) {
  const path = address(parent);
  const line = payload(value);
  if (!path || !line || signal?.aborted) return;
  const socket = createConnection(path);
  const abort = () => socket.destroy();
  const onTimeout = () => {
    hooks?.onTimeout?.();
    abort();
  };
  let timer = startTimer(onTimeout, timeoutMs);
  signal?.addEventListener("abort", abort, { once: true });
  socket.once("connect", () => socket.write(line));
  socket.on("error", (error: NodeJS.ErrnoException) => {
    hooks?.onError?.(error);
    abort();
  });
  socket.once("close", () => {
    clearTimeout(timer);
    signal?.removeEventListener("abort", abort);
  });
  return { socket, resetTimer() { clearTimeout(timer); timer = startTimer(onTimeout, commitTimeoutMs); } };
}

function requestSessionStateOnce(
  parent: string,
  route: string[],
  timeoutMs: number,
  signal?: AbortSignal,
): Promise<{ state?: SessionState; retryable: boolean; timedOut: boolean }> {
  let errorCode: string | undefined;
  let timedOut = false;
  const connection = connect(parent, { type: "state", route }, timeoutMs, signal, {
    onError(error) {
      if (errorCode === undefined) errorCode = error.code;
    },
    onTimeout() {
      timedOut = true;
    },
  });
  if (!connection) return Promise.resolve({ retryable: false, timedOut: false });
  const { socket } = connection;
  return new Promise((resolve) => {
    let settled = false;
    let receivedFrame = false;
    const finish = (result: { state?: SessionState; retryable: boolean; timedOut: boolean }) => {
      if (settled) return;
      settled = true;
      resolve(result);
    };
    socket.once("close", () => {
      const retryable = !signal?.aborted && !receivedFrame &&
        (timedOut || !errorCode || !nonRetryableConnectErrors.has(errorCode));
      finish({ retryable, timedOut });
    });
    frames(socket, (value) => {
      receivedFrame = true;
      finish({ state: !signal?.aborted && isSessionState(value) ? value : undefined, retryable: false, timedOut: false });
      socket.destroy();
    }, () => {
      receivedFrame = true;
    });
  });
}

export async function requestSessionState(
  parent: string,
  route: string[],
  signal?: AbortSignal,
  options?: RequestSessionStateOptions,
): Promise<SessionState | undefined> {
  const timeoutMs = options?.timeoutMs ?? stateTimeoutMs;
  const retryDelays = options?.retryDelaysMs ?? stateRetryDelaysMs;
  let timedOutAttempts = 0;
  for (let attempt = 0; ; attempt++) {
    const result = await requestSessionStateOnce(parent, route, timeoutMs, signal);
    if (result.state) return result.state;
    if (!result.retryable || signal?.aborted) return undefined;
    if (result.timedOut) {
      timedOutAttempts++;
      if (timedOutAttempts >= 2) return undefined;
    }
    if (attempt >= retryDelays.length) return undefined;
    if (!await sleepWithAbort(retryDelays[attempt]!, signal)) return undefined;
  }
}

export function requestCanonicalLease(authority: string, request: CanonicalLeaseRequest): Promise<boolean | undefined> {
  const connection = connect(authority, request, stateTimeoutMs);
  if (!connection) return Promise.resolve(undefined);
  const { socket } = connection;
  return new Promise((resolve) => {
    socket.once("close", () => resolve(undefined));
    frames(socket, (value) => {
      resolve(typeof value === "boolean" ? value : undefined);
      socket.destroy();
    });
  });
}

export function requestScopedApproval(parent: string, request: ApprovalRequest, timeoutMs: number, signal?: AbortSignal): Promise<ScopedApprovalReply> {
  const connection = connect(parent, request, timeoutMs, signal);
  if (!connection) return Promise.resolve(undefined);
  const { socket } = connection;
  return new Promise((resolve) => {
    let confirm: ((accepted: boolean) => void) | undefined;
    let offered = false;
    socket.once("close", () => { resolve(undefined); confirm?.(false); });
    frames(socket, (value) => {
      if (signal?.aborted) { socket.destroy(); return; }
      if (offered) {
        confirm?.(value === true);
      } else if (request.scope && isRecord(value) && typeof value.token === "string") {
        const token = value.token;
        const readWrite = value.readWrite === true ? true as const : undefined;
        offered = true;
        connection.resetTimer();
        resolve({ commit: () => {
          if (confirm || socket.destroyed || signal?.aborted) return Promise.resolve(false);
          return new Promise((done) => { confirm = done; socket.write(payload({ commit: token })!); });
        }, ...(readWrite ? { readWrite } : {}) });
        return;
      } else if (value === "Allow" || value === "Allow read/write" || (!request.scope && value === "Allow in this session")) resolve(value);
      else if (isRecord(value) && typeof value.denialReason === "string") resolve({ denialReason: value.denialReason });
      socket.destroy();
    });
  });
}

export function notifyAiReviewerWidget(parent: string, route: string[], event: AiReviewerWidgetRelayEvent): Promise<boolean> {
  const connection = connect(parent, { type: "ai-reviewer-widget", route, event }, stateTimeoutMs);
  if (!connection) return Promise.resolve(false);
  const { socket } = connection;
  return new Promise((resolve) => {
    let settled = false;
    const done = (ok: boolean) => {
      if (settled) return;
      settled = true;
      resolve(ok);
    };
    socket.once("close", () => done(false));
    frames(socket, (value) => {
      done(value === true);
      socket.destroy();
    });
  });
}

export async function requestApproval(parent: string, request: ApprovalRequest, timeoutMs: number, signal?: AbortSignal): Promise<ApprovalReply> {
  const reply = await requestScopedApproval(parent, request, timeoutMs, signal);
  return typeof reply === "object" && "commit" in reply ? undefined : reply;
}

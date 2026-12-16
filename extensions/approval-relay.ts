import { createHash, randomUUID } from "node:crypto";
import { chmodSync, lstatSync, mkdirSync } from "node:fs";
import { createConnection, createServer, type Socket } from "node:net";
import { join } from "node:path";
import { isRecord } from "./policy.ts";
import { isApprovalScope, isSessionState, type ApprovalScope, type SessionState } from "./session-state.ts";

export type FilesystemPromptCapabilities = { writeTarget: boolean; dirRead: boolean; dirWrite: boolean };
export type ApprovalRequest = { cwd: string; tool: string; input: Record<string, unknown>; sessionDescription: string; reviewTarget?: string;
  route?: string[]; scope?: ApprovalScope; version?: string; filesystemCapabilities?: FilesystemPromptCapabilities };
export type ApprovalReply = "Allow" | "Allow read/write" | "Allow in this session" | { denialReason: string } | undefined;
export type ScopedApprovalReply = ApprovalReply | { commit: () => Promise<boolean>; readWrite?: true };
export type CanonicalLeaseRequest = { type: "canonical-acquire" | "canonical-release"; token: string; version: string };
const leaseToken = /^[0-9a-f-]{36}$/;
const maxBytes = 1024 * 1024;
const stateTimeoutMs = 1500;
const commitTimeoutMs = 5000;

function startTimer(callback: () => void, timeoutMs: number) {
  return timeoutMs > 0 ? setTimeout(callback, timeoutMs).unref() : undefined;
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

function frames(socket: Socket, onFrame: (value: unknown) => void) {
  let chunks: Buffer[] = [];
  let size = 0;
  socket.on("data", (chunk: Buffer) => {
    size += chunk.length;
    if (size > maxBytes) { socket.destroy(); return; }
    const newline = chunk.indexOf(10);
    if (newline < 0) { chunks.push(chunk); return; }
    if (newline !== chunk.length - 1) { socket.destroy(); return; }
    chunks.push(chunk.subarray(0, newline));
    const text = Buffer.concat(chunks).toString("utf8");
    chunks = [];
    size = 0;
    try { onFrame(JSON.parse(text)); } catch { socket.destroy(); }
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

function validApproval(value: Record<string, unknown>, aliases: string[]): value is ApprovalRequest & Record<string, unknown> {
  return typeof value.cwd === "string" && value.cwd.startsWith("/") && !value.cwd.includes("\0") &&
    typeof value.tool === "string" && Boolean(value.tool.trim()) && isRecord(value.input) && typeof value.sessionDescription === "string" &&
    (value.reviewTarget === undefined || typeof value.reviewTarget === "string") &&
    !("unconfinedOwner" in value) &&
    (value.route === undefined || routeValid(value.route, aliases)) &&
    (value.scope === undefined ? value.version === undefined : isApprovalScope(value.scope) && typeof value.version === "string") &&
    (value.filesystemCapabilities === undefined ||
      (isRecord(value.scope) && value.scope.kind === "filesystem" && validFilesystemCapabilities(value.filesystemCapabilities)));
}

export function serveApprovals(aliases: string[], timeoutMs: number,
  approve: (request: ApprovalRequest, signal: AbortSignal) => Promise<ScopedApprovalReply>,
  state?: (route: string[], signal: AbortSignal) => Promise<SessionState | undefined>,
  canonicalLease?: (request: CanonicalLeaseRequest) => boolean) {
  const listeners = [...new Set(aliases)].flatMap((alias) => {
    const path = address(alias);
    if (!path) return [];
    const active = new Set<Socket>();
    const server = createServer((socket) => {
      if (active.size >= 16) { socket.destroy(); return; }
      active.add(socket);
      const controller = new AbortController();
      socket.on("error", () => socket.destroy());
      let timer = startTimer(() => socket.destroy(), stateTimeoutMs);
      socket.once("close", () => { clearTimeout(timer); active.delete(socket); controller.abort(); });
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
        if (!validApproval(value, aliases)) { socket.destroy(); return; }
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
    server.on("error", () => {});
    // Socket is already protected by the private directory before chmod.
    server.listen(path, () => { try { chmodSync(path, 0o600); } catch { server.close(); } });
    server.unref();
    return [{ server, active }];
  });
  return () => {
    for (const { server, active } of listeners) {
      for (const socket of active) socket.destroy();
      server.close();
    }
  };
}

function connect(parent: string, value: unknown, timeoutMs: number, signal?: AbortSignal) {
  const path = address(parent);
  const line = payload(value);
  if (!path || !line || signal?.aborted) return;
  const socket = createConnection(path);
  const abort = () => socket.destroy();
  let timer = startTimer(abort, timeoutMs);
  signal?.addEventListener("abort", abort, { once: true });
  socket.once("connect", () => socket.write(line));
  socket.on("error", abort);
  socket.once("close", () => {
    clearTimeout(timer);
    signal?.removeEventListener("abort", abort);
  });
  return { socket, resetTimer() { clearTimeout(timer); timer = startTimer(abort, commitTimeoutMs); } };
}

export function requestSessionState(parent: string, route: string[], signal?: AbortSignal): Promise<SessionState | undefined> {
  const connection = connect(parent, { type: "state", route }, stateTimeoutMs, signal);
  if (!connection) return Promise.resolve(undefined);
  const { socket } = connection;
  return new Promise((resolve) => {
    socket.once("close", () => resolve(undefined));
    frames(socket, (value) => {
      resolve(!signal?.aborted && isSessionState(value) ? value : undefined);
      socket.destroy();
    });
  });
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

export async function requestApproval(parent: string, request: ApprovalRequest, timeoutMs: number, signal?: AbortSignal): Promise<ApprovalReply> {
  const reply = await requestScopedApproval(parent, request, timeoutMs, signal);
  return typeof reply === "object" && "commit" in reply ? undefined : reply;
}

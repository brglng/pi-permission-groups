import { createHash } from "node:crypto";
import { chmodSync, lstatSync, mkdirSync } from "node:fs";
import { createConnection, createServer, type Socket } from "node:net";
import { join } from "node:path";
import { isRecord } from "./policy.ts";

export type ApprovalRequest = { cwd: string; tool: string; input: Record<string, unknown>; sessionDescription: string };
export type ApprovalReply = "Allow" | "Allow in this session" | { denialReason: string } | undefined;
const maxBytes = 1024 * 1024;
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

function frame(socket: Socket, onFrame: (value: unknown) => void) {
  const chunks: Buffer[] = [];
  let size = 0;
  let received = false;
  socket.on("data", (chunk: Buffer) => {
    size += chunk.length;
    if (received || size > maxBytes) { socket.destroy(); return; }
    const newline = chunk.indexOf(10);
    if (newline < 0) { chunks.push(chunk); return; }
    if (newline !== chunk.length - 1) { socket.destroy(); return; }
    received = true;
    chunks.push(chunk.subarray(0, newline));
    try { onFrame(JSON.parse(Buffer.concat(chunks).toString("utf8"))); } catch { socket.destroy(); }
  });
}

export function serveApprovals(aliases: string[], timeoutMs: number, approve: (request: ApprovalRequest, signal: AbortSignal) => Promise<ApprovalReply>) {
  const listeners = [...new Set(aliases)].flatMap((alias) => {
    const path = address(alias);
    if (!path) return [];
    const active = new Set<Socket>();
    const server = createServer((socket) => {
      if (active.size >= 16) { socket.destroy(); return; }
      active.add(socket);
      const controller = new AbortController();
      socket.on("error", () => socket.destroy());
      const timer = startTimer(() => socket.destroy(), timeoutMs);
      socket.once("close", () => { clearTimeout(timer); active.delete(socket); controller.abort(); });
      frame(socket, (value) => {
        if (!isRecord(value) || typeof value.cwd !== "string" || !value.cwd.startsWith("/") || value.cwd.includes("\0") ||
          typeof value.tool !== "string" || !value.tool.trim() || !isRecord(value.input) ||
          typeof value.sessionDescription !== "string") { socket.destroy(); return; }
        void approve(value as ApprovalRequest, controller.signal).then((reply) => {
          if (!socket.destroyed) socket.end(`${JSON.stringify(reply ?? null)}\n`);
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

export function requestApproval(parent: string, request: ApprovalRequest, timeoutMs: number, signal?: AbortSignal): Promise<ApprovalReply> {
  const path = address(parent);
  if (!path || signal?.aborted) return Promise.resolve(undefined);
  const payload = `${JSON.stringify(request)}\n`;
  if (Buffer.byteLength(payload) > maxBytes) return Promise.resolve(undefined);
  return new Promise((resolve) => {
    const socket = createConnection(path);
    const abort = () => socket.destroy();
    const timer = startTimer(abort, timeoutMs);
    signal?.addEventListener("abort", abort, { once: true });
    socket.once("connect", () => socket.write(payload));
    socket.on("error", abort);
    socket.once("close", () => {
      clearTimeout(timer);
      signal?.removeEventListener("abort", abort);
      resolve(undefined);
    });
    frame(socket, (value) => {
      if (signal?.aborted) { socket.destroy(); return; }
      if (value === "Allow" || value === "Allow in this session") resolve(value);
      else if (isRecord(value) && typeof value.denialReason === "string") resolve({ denialReason: value.denialReason });
      socket.destroy();
    });
  });
}

import { randomUUID } from "node:crypto";
import type { Writable } from "node:stream";
import { stripVTControlCharacters } from "node:util";
import { Type } from "typebox";

export const bashTaskTools = ["sandbox_wait_task", "sandbox_stop_task", "sandbox_task_input", "sandbox_list_tasks"] as const;
const taskId = Type.String({ pattern: "^sbx-[0-9a-f-]{36}$" });
export const bashTaskParameters = {
  sandbox_wait_task: Type.Object({ task_id: taskId, timeout_ms: Type.Optional(Type.Number()), until: Type.Optional(Type.String({ maxLength: 1024 })) }),
  sandbox_stop_task: Type.Object({ task_id: taskId }),
  sandbox_task_input: Type.Object({ task_id: taskId, data: Type.String({ maxLength: 4096 }), newline: Type.Optional(Type.Boolean()) }),
  sandbox_list_tasks: Type.Object({ include_finished: Type.Optional(Type.Boolean()) }),
};
const activeLimit = 8;
const finishedLimit = 32;
const controlLimit = 16;
const outputLimit = 32 * 1024;
const inputLimit = 4096;
const startupMs = 30_000;
const clean = (text: string) => stripVTControlCharacters(text).replace(/[\x00-\x08\x0b-\x1f\x7f-\x9f]/g, "");
const windowMs = (value: number | undefined, fallback: number, min: number, max: number) =>
  value !== undefined && Number.isFinite(value) && value > 0 ? Math.min(max, Math.max(min, Math.round(value))) : fallback;

export type ManagedBashInput = { command: string; timeout?: number; run_in_background?: boolean; deadline_ms?: number };
export function validateManagedBashInput(params: Record<string, unknown>) {
  if (typeof params.command !== "string" || !params.command.trim() || params.command.includes("\0") ||
      Buffer.byteLength(params.command) > 64 * 1024 ||
      (params.run_in_background !== undefined && typeof params.run_in_background !== "boolean") ||
      (params.timeout !== undefined && (typeof params.timeout !== "number" || !Number.isFinite(params.timeout))) ||
      (params.deadline_ms !== undefined && (typeof params.deadline_ms !== "number" || !Number.isFinite(params.deadline_ms) ||
        params.deadline_ms < 500 || params.deadline_ms > 86_400_000))) throw new Error("Invalid managed sandbox_bash arguments.");
}

export class UnconfirmedSandboxCleanup extends Error {}

type LaunchHooks = {
  signal: AbortSignal;
  onOutput: (data: Buffer) => void;
  onWrapperSpawn: () => void;
  onStdin?: (stdin: Writable) => void;
};
type Task = {
  id: string;
  version: string;
  reservationKey: string;
  abort: AbortController;
  spawned: boolean;
  detached: boolean;
  status?: { text: string; isError: boolean };
  output: Buffer;
  truncated: boolean;
  stdin?: Writable;
  writing: boolean;
  deadline?: NodeJS.Timeout;
  changed: Set<() => void>;
  retired: boolean;
};
const result = (text: string, isError = false) => ({ content: [{ type: "text" as const, text }], details: {}, isError });
function change(task: Task) { for (const wake of task.changed) wake(); }
function output(task: Task) {
  return (task.truncated ? "[Output truncated; showing retained tail]\n" : "") + clean(task.output.toString("utf8"));
}
function snapshot(task: Task, label?: string) {
  const status = task.status ?? { text: label ?? (task.abort.signal.aborted ? "Cleanup pending." : "Sandbox wrapper active."), isError: false };
  const text = output(task);
  return result(`${task.id}: ${status.text}${text ? `\n\nSandbox output:\n${text}` : ""}`, status.isError);
}
function waitFor(task: Task, predicate: () => boolean, ms: number, signal?: AbortSignal): Promise<boolean> {
  signal?.throwIfAborted();
  if (predicate()) return Promise.resolve(true);
  return new Promise((resolve, reject) => {
    const done = () => {
      task.changed.delete(wake);
      signal?.removeEventListener("abort", abort);
      clearTimeout(timer);
    };
    const wake = () => { if (predicate()) { done(); resolve(true); } };
    const abort = () => { done(); reject(signal?.reason); };
    const timer = setTimeout(() => { done(); resolve(false); }, ms);
    task.changed.add(wake);
    signal?.addEventListener("abort", abort, { once: true });
  });
}

type Reservations = Map<string, number>;
export function createSandboxBashTasks(reservations: Reservations = new Map(), sessionKey = () => "local") {
  const active = new Set<Task>();
  const detached = new Map<string, Task>();
  let controls = 0;
  function prune() {
    const finished = [...detached.values()].filter((task) => task.status);
    for (const task of finished.slice(0, Math.max(0, finished.length - finishedLimit))) detached.delete(task.id);
  }
  return {
    get busy() { return active.size > 0 || (reservations.get(sessionKey()) ?? 0) > 0; },
    retire() {
      detached.clear();
      for (const task of active) {
        task.retired = true;
        clearTimeout(task.deadline);
        task.abort.abort();
        change(task);
      }
    },
    async start(version: string, input: ManagedBashInput, run: (hooks: LaunchHooks) => Promise<number | null>,
      signal: AbortSignal | undefined, notify: (message: string) => void) {
      signal?.throwIfAborted();
      const key = sessionKey();
      const reserved = reservations.get(key) ?? 0;
      if (reserved > [...active].filter((task) => task.reservationKey === key).length) {
        throw new Error("A previous sandbox Bash registry is still cleaning up. Wait before starting another task.");
      }
      if (active.size >= activeLimit || reserved >= activeLimit) throw new Error("Too many sandbox Bash tasks are active or cleaning up. Wait for cleanup before starting another task.");
      reservations.set(key, reserved + 1);
      const task: Task = { id: `sbx-${randomUUID()}`, version, reservationKey: key, abort: new AbortController(), spawned: false, detached: false,
        output: Buffer.alloc(0), truncated: false, writing: false, changed: new Set(), retired: false };
      active.add(task);
      const report = (text: string) => { if (!task.retired) { try { notify(`${task.id}: ${text}`); } catch { /* UI may have gone away. */ } } };
      const cancel = () => task.abort.abort();
      signal?.addEventListener("abort", cancel, { once: true });
      const hooks: LaunchHooks = {
        signal: task.abort.signal,
        onOutput(data) {
          if (task.retired) return;
          const bytes = task.output.length + data.length;
          task.truncated ||= bytes > outputLimit;
          task.output = data.length >= outputLimit ? Buffer.from(data.subarray(-outputLimit)) :
            Buffer.concat([task.output.subarray(Math.max(0, bytes - outputLimit)), data]);
          change(task);
        },
        onWrapperSpawn() { task.spawned = true; change(task); },
        onStdin: input.run_in_background ? (stdin) => { task.stdin = stdin; } : undefined,
      };
      void (async () => {
        let unconfirmedCleanup = false;
        try {
          const code = await run(hooks);
          task.status = code === null ? { text: "Wrapper exited without an exit code.", isError: true } :
            { text: `Wrapper exited with code ${code}.`, isError: code !== 0 };
        } catch (error) {
          unconfirmedCleanup = error instanceof UnconfirmedSandboxCleanup;
          task.status = { text: task.abort.signal.aborted && !unconfirmedCleanup ? "Sandbox task cancelled." :
            `Sandbox task failed: ${clean(String(error).slice(0, 1024))}`, isError: true };
        } finally {
          clearTimeout(task.deadline);
          task.stdin = undefined;
          if (!unconfirmedCleanup) {
            active.delete(task);
            const remaining = reservations.get(key)! - 1;
            if (remaining) reservations.set(key, remaining);
            else reservations.delete(key);
          }
          prune();
          if (task.detached) report(task.status?.isError ? "Sandbox task ended with an error." : "Sandbox task finished.");
          change(task);
        }
      })();
      try {
        if (!await waitFor(task, () => task.spawned || !!task.status || task.retired, startupMs, signal)) {
          cancel();
          throw new Error("Sandbox wrapper startup was not confirmed; cancellation requested.");
        }
        if (task.retired) throw new Error("Sandbox task retired.");
        if (task.status) return snapshot(task);
        const attachMs = windowMs(input.timeout === undefined ? undefined : input.timeout * 1000, 120_000, 1_000, 600_000);
        if (!input.run_in_background && await waitFor(task, () => !!task.status || task.retired, attachMs, signal)) {
          if (task.retired) throw new Error("Sandbox task retired.");
          return snapshot(task);
        }
        signal?.throwIfAborted();
        if (task.retired) throw new Error("Sandbox task retired.");
        if (task.status) return snapshot(task);
        task.detached = true;
        detached.set(task.id, task);
        if (input.run_in_background && input.deadline_ms !== undefined) task.deadline = setTimeout(() => report("Still active at the requested check-in."), input.deadline_ms).unref();
        return result(`${task.id}: Sandbox wrapper spawned; ${input.run_in_background ? "running detached from this call" : "attach window elapsed; left running"}. Command readiness is not confirmed. Use sandbox_wait_task for output.`);
      } catch (error) { cancel(); throw error; }
      finally { signal?.removeEventListener("abort", cancel); }
    },
    async control(version: string, name: typeof bashTaskTools[number], params: Record<string, unknown>, signal?: AbortSignal) {
      signal?.throwIfAborted();
      if (controls >= controlLimit) throw new Error("Too many concurrent sandbox Bash task controls.");
      controls++;
      try {
        if (name === "sandbox_list_tasks") {
          if (params.include_finished !== undefined && typeof params.include_finished !== "boolean") throw new Error("Invalid include_finished.");
          const rows = [...detached.values()].filter((task) => task.version === version && (params.include_finished || !task.status)).map((task) =>
            `${task.id}: ${task.status ? (task.status.isError ? "error" : "finished") : task.abort.signal.aborted ? "cleanup pending" : "active"}`);
          return result(rows.join("\n") || "No matching sandbox Bash tasks in this session.");
        }
        const task = typeof params.task_id === "string" ? detached.get(params.task_id) : undefined;
        if (!task || task.version !== version) throw new Error("Unknown or expired sandbox Bash task ID for this permission state.");
        if (name === "sandbox_stop_task") {
          if (task.status) return result(`${task.id}: Already finished. Use sandbox_wait_task for output.`);
          task.abort.abort();
          return result(`${task.id}: Stop requested. Use sandbox_wait_task to check completion.`);
        }
        if (name === "sandbox_task_input") {
          if (typeof params.data !== "string" || (params.newline !== undefined && typeof params.newline !== "boolean") ||
              Buffer.byteLength(params.data) + Number(params.newline !== false) > inputLimit) throw new Error("Invalid sandbox Bash task input (maximum 4096 bytes including newline).");
          const stdin = task.stdin;
          if (task.abort.signal.aborted || !stdin?.writable || stdin.destroyed || task.status) throw new Error("Sandbox task has no writable stdin.");
          if (task.writing || stdin.writableLength) throw new Error("Sandbox task stdin is busy.");
          task.writing = true;
          try { stdin.write(params.data + (params.newline === false ? "" : "\n"), () => { task.writing = false; }); }
          catch (error) { task.writing = false; throw error; }
          return result(`${task.id}: Input queued to the sandbox pipe, not confirmed consumed.`);
        }
        const { timeout_ms, until } = params;
        if ((until !== undefined && (typeof until !== "string" || !until || until.length > 1024)) ||
            (timeout_ms !== undefined && (typeof timeout_ms !== "number" || !Number.isFinite(timeout_ms)))) throw new Error("Invalid sandbox task wait arguments.");
        const matched = () => typeof until === "string" && clean(task.output.toString("utf8")).includes(until);
        const ready = await waitFor(task, () => !!task.status || task.retired || matched(), windowMs(timeout_ms, 120_000, 1_000, 1_800_000), signal);
        if (task.retired) throw new Error("Sandbox task retired.");
        return snapshot(task, ready ? "Requested text observed; task still active." : "Wait window elapsed; task still active or cleaning up.");
      } finally { controls--; }
    },
  };
}
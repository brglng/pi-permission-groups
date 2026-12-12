import assert from "node:assert/strict";
import { PassThrough } from "node:stream";
import test from "node:test";
import { createSandboxBashTasks, UnconfirmedSandboxCleanup } from "../extensions/sandbox-bash-tasks.ts";

const text = (result) => result.content[0].text;
const taskId = (result) => text(result).match(/^sbx-[0-9a-f-]{36}/)?.[0];
const version = "fixture policy";
const wait = (tasks, id, params = {}, signal) => tasks.control(version, "sandbox_wait_task", { task_id: id, ...params }, signal);
const list = (tasks, include_finished) => tasks.control(version, "sandbox_list_tasks", { include_finished });

function wrapper(tasks, options = {}, signal, notify = () => {}) {
  const startup = Promise.withResolvers();
  const done = Promise.withResolvers();
  const run = tasks.start(version, { command: "printf fixture", ...options }, (hooks) => {
    startup.resolve(hooks);
    return done.promise;
  }, signal, notify);
  return { hooks: startup.promise, run, done };
}

test("sandbox Bash confirms wrapper spawn, has bounded output and input, and waits through cleanup", async () => {
  const tasks = createSandboxBashTasks();
  const notifications = [];
  const call = new AbortController();
  const job = wrapper(tasks, { run_in_background: true }, call.signal, (msg) => notifications.push(msg));
  const hooks = await job.hooks;
  assert.match(text(await list(tasks)), /No matching/);
  assert.equal(tasks.busy, true);
  const stdin = new PassThrough();
  hooks.onStdin(stdin);
  hooks.onWrapperSpawn();
  const started = await job.run;
  const id = taskId(started);
  assert.ok(id);
  assert.match(text(started), /Wrapper spawned|wrapper spawned/);
  call.abort();
  assert.equal(hooks.signal.aborted, false, "detached task outlives the starting tool call");
  assert.match(text(await list(tasks)), new RegExp(`${id}: active`));
  await assert.rejects(() => tasks.control("next policy", "sandbox_wait_task", { task_id: id }), /Unknown or expired/);
  await assert.rejects(() => wait(tasks, "host-task-fixture"), /Unknown or expired/);
  await assert.rejects(() => tasks.control(version, "sandbox_task_input", { task_id: id, data: "é".repeat(2048) }), /4096 bytes/);
  assert.match(text(await tasks.control(version, "sandbox_task_input", { task_id: id, data: "fixture" })), /not confirmed consumed/);
  assert.equal(stdin.read().toString(), "fixture\n");
  hooks.onOutput(Buffer.from("dropped-prefix" + "a".repeat(40_000) + "\u001b[31mfixture-ready"));
  const ready = text(await wait(tasks, id, { until: "fixture-ready" }));
  assert.match(ready, /Requested text observed/);
  assert.match(ready, /Output truncated/);
  assert.doesNotMatch(ready, /dropped-prefix|\u001b/);
  const waiter = new AbortController();
  const cancelledWait = wait(tasks, id, {}, waiter.signal);
  waiter.abort();
  await assert.rejects(cancelledWait, { name: "AbortError" });
  assert.equal(hooks.signal.aborted, false, "a cancelled wait does not stop the task");
  assert.match(text(await tasks.control(version, "sandbox_stop_task", { task_id: id })), /Stop requested/);
  assert.equal(hooks.signal.aborted, true);
  assert.equal(tasks.busy, true);
  assert.match(text(await list(tasks)), /cleanup pending/);
  const completed = wait(tasks, id);
  job.done.reject(new Error("benign cancellation fixture"));
  assert.match(text(await completed), /Sandbox task cancelled/);
  assert.equal(tasks.busy, false);
  assert.match(text(await list(tasks, true)), new RegExp(`${id}: error`));
  assert.deepEqual(notifications, [`${id}: Sandbox task ended with an error.`]);
});

test("sandbox Bash detaches at the attach window without writable stdin or check-in", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const tasks = createSandboxBashTasks();
  const notifications = [];
  const job = wrapper(tasks, { timeout: 1, deadline_ms: 500 }, undefined, (msg) => notifications.push(msg));
  const hooks = await job.hooks;
  assert.equal(hooks.onStdin, undefined);
  hooks.onWrapperSpawn();
  await Promise.resolve();
  t.mock.timers.tick(1000);
  const result = await job.run;
  const id = taskId(result);
  assert.match(text(result), /attach window elapsed/);
  await assert.rejects(() => tasks.control(version, "sandbox_task_input", { task_id: id, data: "fixture" }), /no writable stdin/);
  t.mock.timers.tick(1000);
  assert.deepEqual(notifications, []);
  tasks.retire();
  assert.equal(hooks.signal.aborted, true);
  assert.equal(tasks.busy, true);
  await assert.rejects(() => wait(tasks, id), /Unknown or expired/);
  job.done.resolve(0);
  await Promise.resolve();
  assert.equal(tasks.busy, false);
  assert.deepEqual(notifications, []);
});

test("sandbox Bash startup failure never reports started, and unconfirmed cleanup holds its slot", async () => {
  const tasks = createSandboxBashTasks();
  const failed = wrapper(tasks, { run_in_background: true });
  await failed.hooks;
  failed.done.reject(new Error("backend fixture unavailable"));
  assert.match(text(await failed.run), /backend fixture unavailable/);
  assert.match(text(await list(tasks, true)), /No matching/);
  assert.equal(tasks.busy, false);
  const brokenCleanup = wrapper(tasks, { run_in_background: true });
  const hooks = await brokenCleanup.hooks;
  hooks.onWrapperSpawn();
  const id = taskId(await brokenCleanup.run);
  const terminal = wait(tasks, id);
  brokenCleanup.done.reject(new UnconfirmedSandboxCleanup("cleanup fixture unconfirmed"));
  assert.match(text(await terminal), /cleanup fixture unconfirmed/);
  assert.equal(tasks.busy, true);
});

test("sandbox Bash attached call cancellation requests cleanup and active admission is bounded", async () => {
  const tasks = createSandboxBashTasks();
  const controller = new AbortController();
  const jobs = Array.from({ length: 8 }, () => wrapper(tasks, {}, controller.signal));
  const hooks = await Promise.all(jobs.map((job) => job.hooks));
  await assert.rejects(() => tasks.start(version, { command: "printf fixture" }, assert.fail), /Too many sandbox Bash tasks/);
  hooks.forEach((hook) => hook.onWrapperSpawn());
  controller.abort();
  await Promise.all(jobs.map((job) => assert.rejects(job.run, { name: "AbortError" })));
  assert.ok(hooks.every(({ signal }) => signal.aborted));
  assert.equal(tasks.busy, true);
  jobs.forEach((job) => job.done.resolve(0));
  await Promise.resolve();
  assert.equal(tasks.busy, false);
});

test("sandbox Bash child replacement shares cleanup reservations but never task results", async () => {
  const reservations = new Map();
  const sessionKey = () => "child fixture";
  const first = createSandboxBashTasks(reservations, sessionKey);
  const job = wrapper(first, { run_in_background: true });
  (await job.hooks).onWrapperSpawn();
  const id = taskId(await job.run);
  first.retire();
  const replacement = createSandboxBashTasks(reservations, sessionKey);
  assert.equal(replacement.busy, true);
  assert.equal(createSandboxBashTasks(reservations, () => "unrelated child").busy, false);
  assert.match(text(await list(replacement, true)), /No matching/);
  await assert.rejects(() => wait(replacement, id), /Unknown or expired/);
  await assert.rejects(() => replacement.start(version, { command: "printf fixture" }, assert.fail), /previous sandbox Bash registry/);
  job.done.resolve(0);
  await Promise.resolve();
  assert.equal(replacement.busy, false);
  assert.equal(reservations.size, 0);
});

test("sandbox Bash explicit deadlines are single advisory notifications", async () => {
  const tasks = createSandboxBashTasks();
  const checkIn = Promise.withResolvers();
  const notifications = [];
  const job = wrapper(tasks, { run_in_background: true, deadline_ms: 500 }, undefined, (message) => {
    notifications.push(message);
    checkIn.resolve();
  });
  (await job.hooks).onWrapperSpawn();
  const id = taskId(await job.run);
  const terminal = wait(tasks, id); // Retain the event loop through the unref'ed advisory timer.
  await checkIn.promise;
  assert.deepEqual(notifications, [`${id}: Still active at the requested check-in.`]);
  job.done.resolve(0);
  await terminal;
  assert.deepEqual(notifications, [`${id}: Still active at the requested check-in.`, `${id}: Sandbox task finished.`]);
});

// Regression for tools that retain a task indefinitely via an accidental record leak.
test("sandbox Bash evicts the oldest finished detached records", async () => {
  const tasks = createSandboxBashTasks();
  const ids = [];
  for (let index = 0; index < 33; index++) {
    const job = wrapper(tasks, { run_in_background: true });
    (await job.hooks).onWrapperSpawn();
    const id = taskId(await job.run);
    ids.push(id);
    job.done.resolve(0);
    await wait(tasks, id);
  }
  await assert.rejects(() => wait(tasks, ids[0]), /Unknown or expired/);
  const rows = text(await list(tasks, true)).split("\n");
  assert.equal(rows.length, 32);
  assert.ok(rows.at(-1).startsWith(ids.at(-1)));
});

// An omitted check-in must not affect ordinary attach completion.
test("sandbox Bash returns an attached command's exit status without creating a detached task", async () => {
  const tasks = createSandboxBashTasks();
  const job = wrapper(tasks);
  (await job.hooks).onWrapperSpawn();
  job.done.resolve(2);
  const terminal = await job.run;
  assert.equal(terminal.isError, true);
  assert.match(text(terminal), /exited with code 2/);
  assert.match(text(await list(tasks, true)), /No matching/);
});

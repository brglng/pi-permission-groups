import { randomUUID } from 'node:crypto';
import { createInterface } from 'node:readline';
import { discoverAndLoadExtensions } from '@earendil-works/pi-coding-agent';
import { Value } from 'typebox/value';

const [entry, tool, scratch] = process.argv.slice(2);
const fff = tool === 'fffind' || tool === 'ffgrep' || tool === 'fff-multi-grep';
const maxRequest = 64 * 1024;
const maxResponse = 256 * 1024;
const send = (response) => {
  const frame = JSON.stringify(response);
  process.stdout.write(Buffer.byteLength(frame) < maxResponse ? `${frame}\n` : '{"error":"Confined search output exceeded its limit."}\n');
};
const result = await discoverAndLoadExtensions([entry], scratch, scratch);
if (result.errors.length || result.extensions.length !== 1 || result.extensions[0].resolvedPath !== entry) {
  send({ error: 'Could not load the trusted search extension inside the sandbox.' });
  process.exit(1);
}
const extension = result.extensions[0];
const runtime = result.runtime;
const ctx = { cwd: process.cwd(), hasUI: false, ui: { notify() {} } };
if (fff) {
  runtime.flagValues.set('fff-mode', 'tools-only');
  runtime.flagValues.set('fff-follow-symlinks', false);
  runtime.flagValues.set('fff-enable-root-scan', false);
  runtime.flagValues.set('fff-enable-home-scan', false);
  runtime.getActiveTools = () => [...extension.tools.keys()];
  runtime.setActiveTools = () => {};
  for (const start of extension.handlers.get('session_start') ?? []) await start({ type: 'session_start', reason: 'startup' }, ctx);
}
const def = extension.tools.get(tool)?.definition;
if (!def) {
  send({ error: 'The trusted installation did not register the requested search tool.' });
  process.exit(1);
}

// Native cursors count from one in each process; namespace issued cursor IDs so
// a stale token can never refer to a new worker's same-numbered cursor.
const nonce = randomUUID();
const issued = new Map();
const queryKey = (input) => JSON.stringify(Object.keys(input).filter((key) => key !== 'cursor').sort().map((key) => [key, input[key]]));
function paginate(input, text) {
  const query = queryKey(input);
  return text.replace(/(\bcursor=")(fff_c\d+|\d+)(")(?=[^\n]*\]\s*$)/g,
    (match, start, cursor, end) => {
      const token = `${nonce}:${cursor}`;
      issued.set(token, { cursor, query });
      if (issued.size > 200) issued.delete(issued.keys().next().value);
      return `${start}${token}${end}`;
    });
}

try {
  // The only writer is the trusted parent, which also bounds frames before sending.
  const requests = createInterface({ input: process.stdin, crlfDelay: Infinity });
  for await (const line of requests) {
    try {
      if (Buffer.byteLength(line) >= maxRequest) throw new Error('oversized');
      const input = JSON.parse(line);
      if (!Value.Check({ ...def.parameters, additionalProperties: false }, input)) {
        send({ error: 'Invalid arguments for the confined search tool.' });
        continue;
      }
      if (fff && input.cursor !== undefined) {
        const saved = issued.get(input.cursor);
        if (!saved || saved.query !== queryKey(input)) {
          send({ error: 'Confined search cursor expired or the search arguments changed. Restart the search without a cursor.' });
          continue;
        }
        input.cursor = saved.cursor;
      }
      const output = await def.execute(randomUUID(), input, undefined, undefined, ctx);
      const text = output.content.filter((entry) => entry.type === 'text').map((entry) => entry.text).join('\n');
      send({ text: fff ? paginate(input, text) : text });
    } catch {
      send({ error: 'Confined search failed inside the worker. Check search inputs and the trusted installation; Pi2 search requires rg/fd on PATH.' });
    }
  }
} finally {
  for (const shutdown of extension.handlers.get('session_shutdown') ?? []) await shutdown({ type: 'session_shutdown' }, ctx);
}
process.exit(0);

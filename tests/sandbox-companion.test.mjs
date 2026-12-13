import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { once } from 'node:events';
import { mkdirSync, mkdtempSync, realpathSync, renameSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { createInterface } from 'node:readline';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { captureSearchTrust, companionRequest, compileCompanionFilesystem, compileFffFilesystem, requireCompanionBackend, validateCompanionInput } from '../extensions/sandbox-companion.ts';
import { emptySessionRules, isSessionRules, loadPolicy, updateSessionRules } from '../extensions/policy.ts';
import * as runtime from '@brglng/sandbox-runtime';
import { isolatedSandboxCommand, sandboxedBash } from '../extensions/sandbox-runtime.ts';

function fixture(t) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'pi-companion-')));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const cwd = join(root, 'project');
  mkdirSync(cwd);
  return { root, cwd };
}

function environment(t, key, value) {
  const previous = process.env[key];
  process.env[key] = value;
  t.after(() => {
    if (previous === undefined) delete process.env[key];
    else process.env[key] = previous;
  });
}

test('trustedSearchOwner requires exact effective Pi2 provenance, not a filename or a project path', (t) => {
  const { root, cwd } = fixture(t);
  const install = join(root, 'pi2');
  const path = join(install, 'extensions', 'search-tools.ts');
  mkdirSync(join(install, 'extensions'), { recursive: true });
  writeFileSync(path, 'export default () => {}');
  environment(t, 'PI_PERMISSION_GROUPS_PI2_ROOT', install);
  const trustedSearchOwner = captureSearchTrust();
  const sourceInfo = { path, source: 'cli', scope: 'temporary', origin: 'top-level' };
  assert.equal(trustedSearchOwner('grep', { sourceInfo }, cwd).entry, path);
  assert.equal(trustedSearchOwner('find', { sourceInfo: { ...sourceInfo, scope: 'project' } }, cwd), undefined);
  assert.equal(trustedSearchOwner('find', { sourceInfo }, root), undefined);
  const lookalike = join(cwd, 'search-tools.ts');
  writeFileSync(lookalike, 'export default () => {}');
  assert.equal(trustedSearchOwner('grep', { sourceInfo: { ...sourceInfo, path: lookalike } }, cwd), undefined);
  rmSync(path);
  symlinkSync(lookalike, path);
  assert.equal(trustedSearchOwner('grep', { sourceInfo }, cwd), undefined);
});

test('trustedSearchOwner accepts FFF only at the global Pi npm installation and package source', (t) => {
  const { root, cwd } = fixture(t);
  environment(t, 'PI_CODING_AGENT_DIR', root);
  const directory = join(root, 'npm', 'node_modules', '@ff-labs', 'pi-fff');
  mkdirSync(join(directory, 'src'), { recursive: true });
  const path = join(directory, 'src', 'index.ts');
  writeFileSync(path, 'export default () => {}');
  writeFileSync(join(directory, 'package.json'), JSON.stringify({ name: '@ff-labs/pi-fff', pi: { extensions: ['./src/index.ts'] } }));
  const trustedSearchOwner = captureSearchTrust();
  const sourceInfo = { path, source: 'npm:@ff-labs/pi-fff@0.11.0', scope: 'user', origin: 'package' };
  assert.equal(trustedSearchOwner('fff-multi-grep', { sourceInfo }, cwd).entry, path);
  assert.equal(trustedSearchOwner('ffgrep', { sourceInfo: { ...sourceInfo, scope: 'project' } }, cwd), undefined);
  assert.equal(trustedSearchOwner('fffind', { sourceInfo: { ...sourceInfo, source: 'cli' } }, cwd), undefined);
  assert.equal(trustedSearchOwner('fffind', { sourceInfo: { ...sourceInfo, path: join(cwd, 'index.ts') } }, cwd), undefined);
  writeFileSync(join(directory, 'package.json'), JSON.stringify({ name: '@ff-labs/pi-fff', pi: { extensions: ['./src/index.ts'] }, version: 'fixture' }));
  assert.equal(trustedSearchOwner('fffind', { sourceInfo }, cwd), undefined);
});

test('captureSearchTrust does not follow a new environment root or replacement installation', (t) => {
  const { root, cwd } = fixture(t);
  const pathFor = (install) => join(install, 'extensions', 'search-tools.ts');
  const create = (install) => {
    mkdirSync(join(install, 'extensions'), { recursive: true });
    writeFileSync(pathFor(install), 'export default () => {}');
  };
  const install = join(root, 'first');
  const other = join(root, 'second');
  create(install);
  create(other);
  environment(t, 'PI_PERMISSION_GROUPS_PI2_ROOT', install);
  const effective = (location) => ({ sourceInfo: { path: pathFor(location), source: 'cli', scope: 'temporary' } });
  const byEnvironment = captureSearchTrust();
  const byIdentity = captureSearchTrust();
  assert.equal(byEnvironment('find', effective(install), cwd).entry, pathFor(install));
  process.env.PI_PERMISSION_GROUPS_PI2_ROOT = other;
  assert.equal(byEnvironment('find', effective(other), cwd), undefined);
  process.env.PI_PERMISSION_GROUPS_PI2_ROOT = install;
  assert.equal(byEnvironment('find', effective(install), cwd), undefined);
  renameSync(install, join(root, 'retired'));
  renameSync(other, install);
  assert.equal(byIdentity('find', effective(install), cwd), undefined);
});

test('compileCompanionFilesystem rechecks restrictive paths and rejects mutable aliases', { skip: process.platform !== 'darwin' }, (t) => {
  const { root, cwd } = fixture(t);
  const agent = join(root, 'agent');
  const config = join(agent, 'extensions', 'pi-permission-groups');
  mkdirSync(config, { recursive: true });
  writeFileSync(join(config, 'config.json'), JSON.stringify({ defaultGroup: 'custom', groups: { custom: { sandbox: { filesystem: { '**': 'default', './restricted': 'deny' } } } } }));
  environment(t, 'PI_CODING_AGENT_DIR', agent);
  const policy = loadPolicy(cwd, false);
  const first = policy.sandbox('grep', {});
  const filesystem = compileCompanionFilesystem(first, cwd, []);
  assert.ok(Array.isArray(filesystem.macOSExactFilesystem.allowReadFiles));
  assert.ok(filesystem.allowRead.includes(cwd));
  assert.ok(filesystem.allowWrite.includes(cwd));
  assert.ok(filesystem.denyRead.includes(join(cwd, 'restricted')));
  assert.ok(filesystem.denyWrite.includes(join(cwd, 'restricted')));
  mkdirSync(join(cwd, 'fixture'));
  symlinkSync('fixture', join(cwd, 'restricted'));
  assert.throws(() => compileCompanionFilesystem(first, cwd, []), /cannot enforce mutable filesystem rule/);
  assert.throws(() => compileCompanionFilesystem(policy.sandbox('grep', {}), cwd, []), /cannot enforce mutable filesystem rule/);
});

test('compileFffFilesystem replaces only an exact file ask without widening its profile', (t) => {
  const { root, cwd } = fixture(t);
  const runtimePaths = [join(root, 'runtime-scratch')];
  const agent = join(root, 'agent');
  const config = join(agent, 'extensions', 'pi-permission-groups');
  const home = join(root, 'home');
  const ssh = join(home, '.ssh');
  const literal = join(ssh, 'known_hosts');
  const candidate = join(cwd, 'notes.txt');
  const directory = join(cwd, 'review');
  mkdirSync(config, { recursive: true });
  mkdirSync(ssh, { recursive: true });
  mkdirSync(directory);
  writeFileSync(literal, 'fixture');
  writeFileSync(candidate, 'fixture');
  writeFileSync(join(cwd, '.env'), 'fixture');
  const readonly = join(cwd, 'read-only.txt');
  writeFileSync(readonly, 'fixture');
  writeFileSync(join(config, 'config.json'), JSON.stringify({ defaultGroup: 'custom', groups: { custom: {
    sandbox: { filesystem: { '**': 'default', './notes.txt': 'ask', './review': 'ask', './read-only.txt': 'allowRead' } },
  } } }));
  environment(t, 'PI_CODING_AGENT_DIR', agent);
  environment(t, 'HOME', home);
  const policy = loadPolicy(cwd, false).sandbox('ffgrep', {});
  const filesystem = compileFffFilesystem(policy, cwd, [{ kind: 'read', path: directory, directory: true }], runtimePaths);
  assert.deepEqual(filesystem.macOSExactFilesystem.allowReadFiles, [literal]);
  assert.ok(filesystem.denyRead.includes(ssh));
  assert.ok(filesystem.denyWrite.includes(literal));
  assert.ok(!filesystem.allowRead.includes(literal));
  assert.ok(filesystem.allowRead.includes(directory));
  assert.ok(filesystem.allowWrite.includes(runtimePaths[0]));
  assert.ok(filesystem.denyRead.includes(candidate));
  const exact = compileFffFilesystem(policy, cwd, [{ kind: 'read', path: candidate, directory: false }], runtimePaths);
  assert.deepEqual(exact.macOSExactFilesystem.regularFileReadGrants, [candidate]);
  assert.deepEqual(exact.macOSExactFilesystem.allowReadFiles, [literal]);
  assert.equal(exact.denyRead.includes(candidate), false);
  assert.equal(exact.denyWrite.includes(candidate), false);
  assert.ok(exact.denyRead.includes(directory));
  assert.ok(exact.denyRead.includes(ssh));
  assert.ok(exact.denyWrite.includes(literal));
  assert.ok(!exact.allowRead.includes(candidate));
  assert.ok(!exact.allowWrite.includes(candidate));
  const inherited = join(directory, 'nested.txt');
  writeFileSync(inherited, 'fixture');
  for (const path of [inherited, readonly, join(cwd, '.env'), join(cwd, 'absent.txt')]) {
    assert.throws(() => compileFffFilesystem(policy, cwd, [{ kind: 'read', path, directory: false }], runtimePaths),
      /cannot enforce an exact file-only FFF grant/i);
  }
  assert.throws(() => compileFffFilesystem(policy, cwd, [{ kind: 'write', path: candidate, directory: false }], runtimePaths),
    /cannot enforce an exact file-only FFF grant/i);
});

test('compileFffFilesystem requires literal ask provenance across config layers and named groups', (t) => {
  const { root, cwd } = fixture(t);
  const runtimePaths = [join(root, 'runtime-scratch')];
  const agent = join(root, 'agent');
  environment(t, 'PI_CODING_AGENT_DIR', agent);
  const relativeConfig = join('extensions', 'pi-permission-groups', 'config.json');
  const globalFile = join(agent, relativeConfig);
  const localFile = join(cwd, '.pi', relativeConfig);
  const candidate = join(cwd, 'notes.txt');
  const grant = { kind: 'read', path: candidate, directory: false };
  mkdirSync(dirname(globalFile), { recursive: true });
  mkdirSync(dirname(localFile), { recursive: true });
  writeFileSync(candidate, 'fixture');
  const config = (filesystem, detail, group = 'entry') => ({ defaultGroup: group, groups: {
    [group]: { sandbox: { filesystem: { "**": "default", ...filesystem } } }, ...(detail && { detail: { sandbox: { filesystem: detail } } }),
  } });
  const global = (filesystem, detail) => writeFileSync(globalFile, JSON.stringify(config(filesystem, detail)));
  const compile = (trusted = false, session) => {
    const policy = loadPolicy(cwd, trusted).sandbox('ffgrep', {}, session);
    if (!session) assert.equal(policy.path([candidate], true, 'read'), 'ask');
    return compileFffFilesystem(policy, cwd, [grant], runtimePaths);
  };
  const refused = /cannot enforce an exact file-only FFF grant/i;
  global({ './notes.txt/**': 'ask' });
  assert.throws(() => compile(), refused);
  global({ './notes.txt': 'detail' }, { './notes.txt/**': 'ask' });
  assert.throws(() => compile(), refused);
  global({ './notes.txt/**': 'detail' }, { './notes.txt': 'ask' });
  assert.throws(() => compile(), refused);
  global({ './notes.txt': 'detail' }, { './notes.txt': 'ask' });
  assert.deepEqual(compile().macOSExactFilesystem.regularFileReadGrants, [candidate]);

  mkdirSync(join(cwd, 'sibling'));
  const subtreeAsk = { './notes.txt/**': 'ask' };
  global({ './notes.txt': 'ask', './sibling': 'detail' }, subtreeAsk);
  assert.deepEqual(compile().macOSExactFilesystem.regularFileReadGrants, [candidate]);
  global({ './notes.txt': 'ask', '.': 'detail' }, subtreeAsk);
  assert.throws(() => compile(), refused);
  global({ './notes.txt': 'ask', './notes.txt/child': 'detail' }, subtreeAsk);
  assert.equal(loadPolicy(cwd, false).sandbox('ffgrep', {}).hasExactLiteralReadAsk(candidate), false);
  assert.throws(() => compile(), /cannot enforce mutable filesystem rule/);
  symlinkSync('notes.txt', join(cwd, 'alias.txt'));
  global({ './notes.txt': 'ask', './alias.txt': 'detail' }, subtreeAsk);
  assert.equal(loadPolicy(cwd, false).sandbox('ffgrep', {}).hasExactLiteralReadAsk(candidate), false);
  assert.throws(() => compile(), /cannot enforce mutable filesystem rule/);

  global({ './notes.txt': 'ask', './notes.txt/**': 'ask' });
  assert.throws(() => loadPolicy(cwd, false), /duplicate pattern/);
  global({ './notes.txt': 'ask', [candidate + '/**']: 'ask' });
  assert.throws(() => compile(), refused);
  global({ './notes.txt/**': 'ask' });
  writeFileSync(localFile, JSON.stringify(config({ './notes.txt': 'ask' }, undefined, 'project')));
  assert.deepEqual(compile(true).macOSExactFilesystem.regularFileReadGrants, [candidate]);
  writeFileSync(localFile, JSON.stringify(config({ '**': 'entry' }, undefined, 'project')));
  assert.throws(() => compile(true), refused);
  global({ './notes.txt': 'ask' });
  assert.throws(() => compile(true), refused); // A universal nonliteral gate is not exact provenance.

  const session = updateSessionRules(emptySessionRules(cwd), ['sandbox', 'filesystem', 'deny', 'notes.txt/**']);
  assert.deepEqual(session.filesystem, [['notes.txt', 'deny']]);
  assert.deepEqual(session.filesystemSubtrees, ['notes.txt']);
  assert.equal(isSessionRules(JSON.parse(JSON.stringify(session))), true);
  assert.equal(isSessionRules({ ...session, filesystemSubtrees: ['unrelated'] }), false);
  assert.throws(() => compile(false, session), refused);
  const overwritten = updateSessionRules(session, ['sandbox', 'filesystem', 'deny', 'notes.txt']);
  assert.deepEqual(overwritten.filesystemSubtrees, []);
  assert.throws(() => compile(false, overwritten), refused);
});

test('compileCompanionFilesystem rejects a deny glob instead of sending it as a literal', (t) => {
  const { root, cwd } = fixture(t);
  const runtimePaths = [join(root, 'runtime-scratch')];
  environment(t, 'PI_CODING_AGENT_DIR', join(root, 'agent'));
  const policy = loadPolicy(cwd, false).sandbox('grep', {});
  const pattern = join(cwd, '*.fixture');
  // Feed the compiler a parsed macOS rule even when the host parser is Linux.
  policy.filesystemGlobRules = () => [{ pattern, read: 'deny', write: 'deny' }];
  assert.throws(() => compileCompanionFilesystem(policy, cwd, [], runtimePaths),
    { message: `Confined search requires a canonical literal filesystem path: ${JSON.stringify(pattern)}.` });
});

test('compiled companion policy refuses a runtime without the exact filesystem capability', {
  skip: Reflect.get(runtime, 'supportsMacOSExactFilesystem') === true,
}, async (t) => {
  const { root, cwd } = fixture(t);
  environment(t, 'PI_CODING_AGENT_DIR', join(root, 'agent'));
  const policy = loadPolicy(cwd, false).sandbox('grep', {});
  const operations = sandboxedBash(policy, [], async () => false, new AbortController().signal, '/bin/sh', 'darwin', {
    filesystem: true, network: false, compiledFilesystem: {
      denyRead: [join(cwd, 'restricted')], denyWrite: [], allowWrite: [], macOSExactFilesystem: { allowReadFiles: [] },
    },
  });
  await assert.rejects(operations.exec('printf fixture', cwd, { onData() {} }), /runtime that preserves the exact filesystem snapshot/);
});

test('companionRequest bounds requests and checks cancellation before launch', () => {
  assert.equal(companionRequest({ pattern: 'fixture' }), '{"pattern":"fixture"}\n');
  assert.throws(() => companionRequest({ pattern: 'x'.repeat(64 * 1024) }), /input exceeded/);
  assert.throws(() => companionRequest({ pattern: 'fixture' }, AbortSignal.abort(new Error('fixture cancelled'))), /fixture cancelled/);
});

test('isolatedSandboxCommand keeps search variables out of the macOS launcher environment', { skip: process.platform === 'win32' }, () => {
  const setup = isolatedSandboxCommand('printf "%s\\n%s\\n" "$PATH" "$MARKER"', {
    PATH: '/fixture/search/bin', MARKER: "a'b c",
  }, 'darwin');
  assert.deepEqual(setup.launcherEnv, { PATH: '/usr/bin:/bin' });
  assert.match(setup.command, /^exec \/usr\/bin\/env /);
  const result = spawnSync('/bin/sh', ['-c', setup.command], { env: setup.launcherEnv, encoding: 'utf8' });
  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.stdout, "/fixture/search/bin\na'b c\n");
});

test('companion backend refuses Linux and FFF rejects auxiliary path scopes', () => {
  assert.throws(() => requireCompanionBackend('linux'), /cannot guarantee denied-content confinement/);
  for (const path of ['../fixture', 'src/../../fixture', '~/fixture', '/tmp/fixture']) {
    assert.throws(() => validateCompanionInput('fffind', { path }), /only search the current workspace/);
  }
  assert.doesNotThrow(() => validateCompanionInput('ffgrep', { path: 'src/*.ts' }));
});

test('companion protocol hosts only its harmless fixture, bounds output, and rejects a stale cursor', { timeout: 10_000 }, async (t) => {
  const { root, cwd } = fixture(t);
  const scratch = join(root, 'private');
  mkdirSync(scratch);
  mkdirSync(join(cwd, '.pi', 'extensions'), { recursive: true });
  writeFileSync(join(cwd, '.pi', 'extensions', 'ambient.ts'), 'throw new Error("ambient extension imported")');
  const entry = join(root, 'fixture.ts');
  writeFileSync(entry, `export default (pi) => {
    let initialized = false;
    pi.on('session_start', () => { initialized = true; });
    pi.registerTool({ name: 'fffind', label: 'fixture', description: 'Harmless fixture', parameters: {
      type: 'object', properties: { pattern: { type: 'string' }, cursor: { type: 'string' } }, required: ['pattern'],
    }, execute: async (_id, input) => ({ content: [{ type: 'text', text: !initialized ? 'not initialized' :
      input.pattern === 'large' ? 'x'.repeat(300_000) : input.cursor ? 'fixture result continued' : 'fixture result\\n\\n[1 more match available. cursor="1" to continue]' }] }) });
  };`);
  const script = fileURLToPath(new URL('../extensions/sandbox-companion-worker.mjs', import.meta.url));
  const workers = [];
  function start() {
    // Only test-fixture code runs in this protocol unit test. Production never
    // invokes the companion entry point except through the OS wrapper.
    const child = spawn(process.execPath, [script, entry, 'fffind', scratch], {
      cwd, env: { HOME: scratch, PI_CODING_AGENT_DIR: scratch, JITI_FS_CACHE: 'false', PATH: '/usr/bin:/bin' },
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    workers.push(child);
    const lines = createInterface({ input: child.stdout })[Symbol.asyncIterator]();
    return { child, async exchange(input) {
      child.stdin.write(`${JSON.stringify(input)}\n`);
      const response = await lines.next();
      assert.equal(response.done, false);
      return JSON.parse(response.value);
    } };
  }
  t.after(() => { for (const child of workers) child.kill(); });
  const first = start();
  assert.match((await first.exchange({ pattern: 'fixture', unexpected: true })).error, /Invalid arguments/);
  const page = await first.exchange({ pattern: 'fixture' });
  assert.match(page.text, /^fixture result/);
  const cursor = page.text.match(/cursor="([^"]+)"/)[1];
  assert.notEqual(cursor, '1');
  assert.deepEqual(await first.exchange({ cursor, pattern: 'fixture' }), { text: 'fixture result continued' });
  assert.match((await first.exchange({ pattern: 'different', cursor })).error, /arguments changed/);
  assert.match((await first.exchange({ pattern: 'large' })).error, /output exceeded/);
  first.child.stdin.end();
  assert.equal((await once(first.child, 'close'))[0], 0);
  const second = start();
  await second.exchange({ pattern: 'fixture' });
  assert.match((await second.exchange({ pattern: 'fixture', cursor })).error, /expired/);
  second.child.stdin.end();
  assert.equal((await once(second.child, 'close'))[0], 0);
});

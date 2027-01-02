import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { once } from 'node:events';
import { mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { createInterface } from 'node:readline';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { captureSearchTrust, companionRequest, compileCompanionFilesystem, compileFffFilesystem, requireCompanionBackend, validateCompanionInput } from '../extensions/sandbox-companion.ts';
import { emptySessionRules, isSessionRules, loadPolicy, updateSessionRules } from '../extensions/policy.ts';
import * as runtime from '@brglng/sandbox-runtime';
import { generateExactFileRules } from '../node_modules/@brglng/sandbox-runtime/dist/sandbox/macos-sandbox-utils.js';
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

const configPath = (agent) => join(agent, 'config', 'permission-groups.json');
const pi2Tool = (install) => ({ sourceInfo: { path: join(install, 'extensions', 'search-tools.ts'),
  source: 'cli', scope: 'temporary', origin: 'top-level' } });

function pi2Installation(install) {
  const { path } = pi2Tool(install).sourceInfo;
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, 'export default () => {}');
  return path;
}

test('captureSearchTrust auto-discovers and pins canonical companion files outside the workspace', (t) => {
  const { root, cwd } = fixture(t);
  const install = join(root, 'pi2');
  const path = pi2Installation(install);
  const trustedSearchOwner = captureSearchTrust();
  const { sourceInfo } = pi2Tool(install);
  assert.equal(trustedSearchOwner('grep', { sourceInfo }, cwd)?.entry, path);
  assert.equal(trustedSearchOwner.recognizesPi2({ sourceInfo }), true);
  assert.equal(trustedSearchOwner('find', { sourceInfo }, root), undefined);
  assert.equal(trustedSearchOwner('grep', { sourceInfo: { ...sourceInfo, source: 'builtin' } }, cwd), undefined);
  assert.equal(trustedSearchOwner('grep', { sourceInfo: { ...sourceInfo, path: 'extensions/search-tools.ts' } }, cwd), undefined);
  const lookalike = join(cwd, 'search-tools.ts');
  writeFileSync(lookalike, 'export default () => {}');
  assert.equal(trustedSearchOwner('grep', { sourceInfo: { ...sourceInfo, path: lookalike } }, cwd), undefined);
  const symlinked = join(root, 'symlink-search-tools.ts');
  symlinkSync(path, symlinked);
  assert.equal(trustedSearchOwner('grep', { sourceInfo: { ...sourceInfo, path: symlinked } }, cwd), undefined);
  rmSync(path);
  symlinkSync(lookalike, path);
  assert.equal(trustedSearchOwner('grep', { sourceInfo }, cwd), undefined);
  assert.equal(trustedSearchOwner.recognizesPi2({ sourceInfo }), true);
});

test('captureSearchTrust auto-discovers and pins FFF tools from sourceInfo.path and global @ff-labs/pi-fff', (t) => {
  const { root, cwd } = fixture(t);
  environment(t, 'PI_CODING_AGENT_DIR', root);
  const directory = join(root, 'npm', 'node_modules', '@ff-labs', 'pi-fff');
  mkdirSync(join(directory, 'src'), { recursive: true });
  const path = join(directory, 'src', 'index.ts');
  writeFileSync(path, 'export default () => {}');
  writeFileSync(join(directory, 'package.json'), JSON.stringify({ name: '@ff-labs/pi-fff', pi: { extensions: ['./src/index.ts'] } }));
  const trustedSearchOwner = captureSearchTrust();
  const sourceInfo = { path, source: 'npm:@ff-labs/pi-fff@0.11.0', scope: 'user', origin: 'package' };
  assert.equal(trustedSearchOwner('fff-multi-grep', undefined, cwd), undefined);
  assert.equal(trustedSearchOwner('fff-multi-grep', { sourceInfo }, cwd)?.entry, path);
  assert.equal(trustedSearchOwner('ffgrep', { sourceInfo: { ...sourceInfo, scope: 'project' } }, cwd)?.entry, path);
  assert.equal(trustedSearchOwner('fffind', { sourceInfo: { ...sourceInfo, source: 'cli' } }, cwd)?.entry, path);
  const localFff = join(cwd, 'index.ts');
  writeFileSync(localFff, 'export default () => {}');
  assert.equal(trustedSearchOwner('fffind', { sourceInfo: { ...sourceInfo, path: localFff } }, cwd), undefined);
  assert.equal(trustedSearchOwner('fffind', {}, cwd)?.entry, path);
  writeFileSync(join(directory, 'package.json'), JSON.stringify({ name: '@ff-labs/pi-fff', pi: { extensions: ['./src/index.ts'] }, version: 'fixture' }));
  assert.equal(trustedSearchOwner('fffind', { sourceInfo }, cwd), undefined);
  assert.equal(trustedSearchOwner('fffind', {}, cwd), undefined);
});

test('captureSearchTrust discovers companion files lazily after startup and revokes tampered identities', (t) => {
  const { root, cwd } = fixture(t);
  // Create trust before any companion extension files exist on disk.
  const trusted = captureSearchTrust();
  const install = join(root, 'late-pi2');
  const entry = pi2Installation(install);
  const tool = pi2Tool(install);
  assert.equal(trusted('find', tool, cwd)?.entry, entry);
  assert.equal(trusted.recognizesPi2(tool), true);
  // Modifying the pinned file revokes trust permanently even if restored.
  writeFileSync(entry, 'export default () => { /* tampered */ }');
  assert.equal(trusted('find', tool, cwd), undefined);
  assert.equal(trusted.recognizesPi2(tool), true);
  writeFileSync(entry, 'export default () => {}');
  assert.equal(trusted('find', tool, cwd), undefined);

  // Late FFF installation created after captureSearchTrust() is also discovered lazily.
  const fffEntry = join(root, 'late-fff', 'index.ts');
  mkdirSync(dirname(fffEntry), { recursive: true });
  writeFileSync(fffEntry, 'export default () => {}');
  const fffInfo = { sourceInfo: { path: fffEntry, source: 'cli', scope: 'user', origin: 'top-level' } };
  assert.equal(trusted('fffind', fffInfo, cwd)?.entry, fffEntry);
  writeFileSync(fffEntry, 'export default () => { /* changed */ }');
  assert.equal(trusted('fffind', fffInfo, cwd), undefined);
});

test('trustedPi2Installation is rejected as an unknown key in both global and project configs', (t) => {
  const { root, cwd } = fixture(t);
  const install = join(root, 'pi2');
  pi2Installation(install);
  const agent = join(root, 'agent');
  environment(t, 'PI_CODING_AGENT_DIR', agent);
  const writeCfg = (file) => {
    mkdirSync(dirname(file), { recursive: true });
    writeFileSync(file, JSON.stringify({ trustedPi2Installation: install }));
  };
  writeCfg(join(cwd, '.pi', 'config', 'permission-groups.json'));
  assert.throws(() => loadPolicy(cwd, true), /unknown key "trustedPi2Installation"/);
  writeCfg(join(agent, 'config', 'permission-groups.json'));
  assert.throws(() => loadPolicy(cwd, false), /unknown key "trustedPi2Installation"/);
});

test('compileCompanionFilesystem rechecks restrictive paths and rejects mutable aliases', { skip: process.platform !== 'darwin' }, (t) => {
  const { root, cwd } = fixture(t);
  const agent = join(root, 'agent');
  const config = join(agent, 'config');
  mkdirSync(config, { recursive: true });
  const home = join(root, 'home');
  const azureTarget = join(root, 'azure-real');
  mkdirSync(home, { recursive: true });
  mkdirSync(azureTarget, { recursive: true });
  symlinkSync(azureTarget, join(home, '.azure'));
  writeFileSync(join(config, 'permission-groups.json'), JSON.stringify({
    defaultGroup: 'custom',
    groups: {
      custom: {
        tool: { grep: 'custom.sandbox', '': 'default.tool' },
        sandbox: { filesystem: { '': 'default.sandbox', '/**': 'allowRead', './restricted': 'deny' } },
      },
    },
  }));
  environment(t, 'PI_CODING_AGENT_DIR', agent);
  environment(t, 'HOME', home);
  const policy = loadPolicy(cwd, false);
  const first = policy.sandbox('grep', {});
  const filesystem = compileCompanionFilesystem(first, cwd, [], undefined, 'darwin');
  assert.ok(Array.isArray(filesystem.macOSExactFilesystem.allowReadFiles));
  assert.ok(filesystem.allowRead.includes(cwd));
  assert.ok(filesystem.allowWrite.includes(cwd));
  assert.ok(filesystem.denyRead.includes(join(cwd, 'restricted')));
  assert.ok(filesystem.denyWrite.includes(join(cwd, 'restricted')));
  assert.ok(filesystem.denyRead.includes(azureTarget));
  assert.ok(filesystem.denyWrite.includes(azureTarget));
  assert.equal(filesystem.denyRead.includes(join(home, '.azure')), false);
  mkdirSync(join(cwd, 'fixture'));
  symlinkSync('fixture', join(cwd, 'restricted'));
  assert.throws(() => compileCompanionFilesystem(first, cwd, [], undefined, 'darwin'), /cannot enforce mutable filesystem rule/);
  assert.throws(() => compileCompanionFilesystem(policy.sandbox('grep', {}), cwd, [], undefined, 'darwin'), /cannot enforce mutable filesystem rule/);
});

test('compileFffFilesystem replaces only an exact file ask without widening its profile', (t) => {
  const { root, cwd } = fixture(t);
  const runtimePaths = [join(root, 'runtime-scratch')];
  const agent = join(root, 'agent');
  const config = join(agent, 'config');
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
  writeFileSync(join(config, 'permission-groups.json'), JSON.stringify({
    defaultGroup: 'custom',
    groups: {
      custom: {
        tool: { ffgrep: 'custom.sandbox', '': 'default.tool' },
        sandbox: { filesystem: { '': 'default.sandbox', '/**': 'allowRead', './notes.txt': 'ask', './review': 'ask', './read-only.txt': 'allowRead' } },
      },
    },
  }));
  environment(t, 'PI_CODING_AGENT_DIR', agent);
  environment(t, 'HOME', home);
  const policy = loadPolicy(cwd, false).sandbox('ffgrep', {});
  const filesystem = compileFffFilesystem(policy, cwd, [{ kind: 'read', path: directory, directory: true }], runtimePaths, 'darwin');
  assert.deepEqual(filesystem.macOSExactFilesystem.allowReadFiles, [literal]);
  assert.ok(filesystem.denyRead.includes(ssh));
  assert.ok(filesystem.denyWrite.includes(literal));
  assert.ok(!filesystem.allowRead.includes(literal));
  assert.ok(filesystem.allowRead.includes(directory));
  assert.ok(filesystem.allowWrite.includes(runtimePaths[0]));
  assert.ok(filesystem.denyRead.includes(candidate));
  const exact = compileFffFilesystem(policy, cwd, [{ kind: 'read', path: candidate, directory: false }], runtimePaths, 'darwin');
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
    assert.throws(() => compileFffFilesystem(policy, cwd, [{ kind: 'read', path, directory: false }], runtimePaths, 'darwin'),
      /cannot enforce an exact file-only FFF grant/i);
  }
  assert.throws(() => compileFffFilesystem(policy, cwd, [{ kind: 'write', path: candidate, directory: false }], runtimePaths, 'darwin'),
    /cannot enforce an exact file-only FFF grant/i);
});

test('compileFffFilesystem requires literal ask provenance across config layers and named groups', (t) => {
  const { root, cwd } = fixture(t);
  const runtimePaths = [join(root, 'runtime-scratch')];
  const agent = join(root, 'agent');
  environment(t, 'PI_CODING_AGENT_DIR', agent);
  const relativeConfig = join('config', 'permission-groups.json');
  const globalFile = join(agent, relativeConfig);
  const localFile = join(cwd, '.pi', relativeConfig);
  const candidate = join(cwd, 'notes.txt');
  const grant = { kind: 'read', path: candidate, directory: false };
  mkdirSync(dirname(globalFile), { recursive: true });
  mkdirSync(dirname(localFile), { recursive: true });
  writeFileSync(candidate, 'fixture');
  const config = (filesystem, detail, provider = 'entry') => ({
    defaultGroup: provider,
    groups: {
      [provider]: {
        tool: { ffgrep: `${provider}.sandbox`, '': 'default.tool' },
        sandbox: { filesystem: { '': 'default.sandbox', '/**': 'allowRead', ...filesystem } },
      },
      ...(detail && { detail: { sandbox: { filesystem: detail } } }),
    },
  });
  const global = (filesystem, detail) => writeFileSync(globalFile, JSON.stringify(config(filesystem, detail)));
  const compile = (trusted = false, session) => {
    const policy = loadPolicy(cwd, trusted, trusted ? { allowProjectLoosening: true } : undefined).sandbox('ffgrep', {}, session);
    if (!session) assert.equal(policy.path([candidate], true, 'read'), 'ask');
    return compileFffFilesystem(policy, cwd, [grant], runtimePaths, 'darwin');
  };
  const refused = /cannot enforce an exact file-only FFF grant/i;
  global({ './notes.txt/**': 'ask' });
  assert.throws(() => compile(), refused);
  global({ './notes.txt': 'detail.sandbox' }, { './notes.txt/**': 'ask' });
  assert.throws(() => compile(), refused);
  global({ './notes.txt/**': 'detail.sandbox' }, { './notes.txt': 'ask' });
  assert.throws(() => compile(), refused);
  global({ './notes.txt': 'detail.sandbox' }, { './notes.txt': 'ask' });
  assert.deepEqual(compile().macOSExactFilesystem.regularFileReadGrants, [candidate]);

  mkdirSync(join(cwd, 'sibling'));
  const subtreeAsk = { './notes.txt/**': 'ask' };
  global({ './notes.txt': 'ask', './sibling': 'detail.sandbox' }, subtreeAsk);
  assert.deepEqual(compile().macOSExactFilesystem.regularFileReadGrants, [candidate]);
  global({ './notes.txt': 'ask', '.': 'detail.sandbox' }, subtreeAsk);
  assert.throws(() => compile(), refused);
  global({ './notes.txt': 'ask', './notes.txt/child': 'detail.sandbox' }, subtreeAsk);
  assert.equal(loadPolicy(cwd, false).sandbox('ffgrep', {}).hasExactLiteralReadAsk(candidate), false);
  assert.throws(() => compile(), /cannot enforce mutable filesystem rule/);
  symlinkSync('notes.txt', join(cwd, 'alias.txt'));
  global({ './notes.txt': 'ask', './alias.txt': 'detail.sandbox' }, subtreeAsk);
  assert.equal(loadPolicy(cwd, false).sandbox('ffgrep', {}).hasExactLiteralReadAsk(candidate), false);
  assert.throws(() => compile(), /cannot enforce mutable filesystem rule/);

  global({ './notes.txt': 'ask', './notes.txt/**': 'ask' });
  assert.throws(() => loadPolicy(cwd, false), /duplicate pattern/);
  global({ './notes.txt': 'ask', [candidate + '/**']: 'ask' });
  assert.throws(() => compile(), refused);
  global({ './notes.txt/**': 'ask' });
  writeFileSync(localFile, JSON.stringify(config({ './notes.txt': 'ask' }, undefined, 'project')));
  assert.deepEqual(compile(true).macOSExactFilesystem.regularFileReadGrants, [candidate]);
  writeFileSync(localFile, JSON.stringify(config({ '/**': 'entry.sandbox' }, undefined, 'project')));
  assert.throws(() => compile(true), refused);
  global({ './notes.txt': 'ask' });
  assert.throws(() => compile(true), refused); // A universal nonliteral gate is not exact provenance.

  const session = updateSessionRules(emptySessionRules(cwd), ['set', 'sandbox.filesystem', 'notes.txt/**', 'deny']);
  assert.deepEqual(session.filesystem, [['notes.txt', 'deny']]);
  assert.deepEqual(session.filesystemSubtrees, ['notes.txt']);
  assert.equal(isSessionRules(JSON.parse(JSON.stringify(session))), true);
  assert.equal(isSessionRules({ ...session, filesystemSubtrees: ['unrelated'] }), false);
  assert.throws(() => compile(false, session), refused);
  const overwritten = updateSessionRules(session, ['set', 'sandbox.filesystem', 'notes.txt', 'deny']);
  assert.deepEqual(overwritten.filesystemSubtrees, []);
  assert.throws(() => compile(false, overwritten), refused);
});

test('compileCompanionFilesystem rejects a deny glob instead of sending it as a literal', (t) => {
  const { root, cwd } = fixture(t);
  const runtimePaths = [join(root, 'runtime-scratch')];
  const agent = join(root, 'agent');
  const config = join(agent, 'config');
  mkdirSync(config, { recursive: true });
  writeFileSync(join(config, 'permission-groups.json'), JSON.stringify({
    defaultGroup: 'custom',
    groups: {
      custom: {
        tool: { grep: 'custom.sandbox', '': 'default.tool' },
        sandbox: { filesystem: { '': 'default.sandbox', '/**': 'allowRead' } },
      },
    },
  }));
  environment(t, 'PI_CODING_AGENT_DIR', agent);
  const policy = loadPolicy(cwd, false).sandbox('grep', {});
  const pattern = join(cwd, '*.fixture');
  // Feed the compiler a parsed macOS rule even when the host parser is Linux.
  policy.filesystemGlobRules = () => [{ pattern, read: 'deny', write: 'deny' }];
  assert.throws(() => compileCompanionFilesystem(policy, cwd, [], runtimePaths, 'darwin'),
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

test('compileCompanionFilesystem and compileFffFilesystem use standard Linux filesystem confinement', (t) => {
  const { root, cwd } = fixture(t);
  const agent = join(root, 'agent');
  environment(t, 'PI_CODING_AGENT_DIR', agent);
  const path = configPath(agent);
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, JSON.stringify({
    defaultGroup: 'entry',
    groups: {
      entry: {
        tool: { grep: 'entry.sandbox', '': 'default.tool' },
        sandbox: { filesystem: {
          '.': 'allow', 'restricted': 'deny', 'review': 'ask',
        } },
      },
    },
  }));
  mkdirSync(join(cwd, 'review'));
  const grant = { kind: 'read', path: join(cwd, 'review'), directory: true };
  const rules = loadPolicy(cwd, false).sandbox('grep', {});
  // The uncommitted shipped default does not currently supply a representable root policy.
  const policy = { ...rules, literalPath: (paths, ...args) => paths[0] === '/' ? 'allowRead' : rules.literalPath(paths, ...args) };
  assert.doesNotThrow(() => requireCompanionBackend('linux'));
  assert.throws(() => requireCompanionBackend('win32'), /cannot guarantee denied-content confinement/);
  const filesystem = compileCompanionFilesystem(policy, cwd, [grant], [], 'linux');
  assert.equal(filesystem.macOSExactFilesystem, undefined);
  assert.ok(filesystem.denyRead.includes(join(cwd, 'restricted')));
  assert.ok(filesystem.allowRead.includes(grant.path));
  assert.deepEqual(compileFffFilesystem(policy, cwd, [grant], [], 'linux'), filesystem);
});

test('compileCompanionFilesystem and compileFffFilesystem accept an approved root read grant when rootRead is ask', (t) => {
  const { root, cwd } = fixture(t);
  const agent = join(root, 'agent');
  environment(t, 'PI_CODING_AGENT_DIR', agent);
  const path = configPath(agent);
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, JSON.stringify({
    defaultGroup: 'entry',
    groups: {
      entry: {
        tool: { fffind: 'entry.sandbox', '': 'default.tool' },
        sandbox: { filesystem: {
          '.': 'allow', 'restricted': 'deny',
        } },
      },
    },
  }));
  const rules = loadPolicy(cwd, false).sandbox('fffind', {});
  const rootGrant = { kind: 'read', path: '/', directory: true };
  for (const platform of ['darwin', 'linux']) {
    const ungranted = compileFffFilesystem(rules, cwd, [], [], platform);
    assert.ok(ungranted.denyRead.includes('/'));
    assert.ok(!ungranted.denyWrite.includes('/'));
    assert.ok(ungranted.denyRead.includes(join(cwd, 'restricted')));
    const compiled = compileFffFilesystem(rules, cwd, [rootGrant], [], platform);
    assert.ok(compiled.denyRead.includes(join(cwd, 'restricted')));
    assert.ok(!compiled.denyWrite.includes('/'));
    assert.ok(!compiled.allowRead.includes('/'));
    assert.ok(!compiled.denyRead.includes('/'));
  }
});

test('compileFffFilesystem accepts an exact regular-file read grant on macOS when rootRead is ask', (t) => {
  const { root, cwd } = fixture(t);
  const agent = join(root, 'agent');
  environment(t, 'PI_CODING_AGENT_DIR', agent);
  const path = configPath(agent);
  mkdirSync(dirname(path), { recursive: true });
  const reviewFile = join(cwd, 'review.txt');
  writeFileSync(reviewFile, 'ok\n');
  writeFileSync(path, JSON.stringify({
    defaultGroup: 'entry',
    groups: {
      entry: {
        tool: { fffind: 'entry.sandbox', '': 'default.tool' },
        sandbox: { filesystem: {
          '.': 'allow', 'review.txt': 'ask',
        } },
      },
    },
  }));
  const rules = loadPolicy(cwd, false).sandbox('fffind', {});
  const fileGrant = { kind: 'read', path: reviewFile, directory: false };
  const compiled = compileFffFilesystem(rules, cwd, [fileGrant], [], 'darwin');
  assert.ok(compiled.denyRead.includes('/'));
  assert.ok(!compiled.denyWrite.includes('/'));
  assert.ok(!compiled.denyRead.includes(reviewFile));
  assert.ok(!compiled.denyWrite.includes(reviewFile));
  assert.deepEqual(compiled.macOSExactFilesystem.regularFileReadGrants, [reviewFile]);
});

test('FFF rejects auxiliary path scopes', () => {
  for (const path of ['../fixture', 'src/../../fixture', '~/fixture', '/tmp/fixture']) {
    assert.throws(() => validateCompanionInput('fffind', { path }), /only search the current workspace/);
  }
  assert.doesNotThrow(() => validateCompanionInput('ffgrep', { path: 'src/*.ts' }));
});

test('compileCompanionFilesystem handles default /etc git/ssh aliases and symlinked ~/.gitconfig on macOS', { skip: process.platform !== 'darwin' }, (t) => {
  const { root, cwd } = fixture(t);
  const home = join(root, 'home');
  const agent = join(root, 'agent');
  mkdirSync(home, { recursive: true });
  environment(t, 'HOME', home);
  environment(t, 'PI_CODING_AGENT_DIR', agent);

  const dotfilesDir = join(home, 'dotfiles');
  mkdirSync(dotfilesDir, { recursive: true });
  const dotfilesGitconfig = join(dotfilesDir, 'gitconfig');
  writeFileSync(dotfilesGitconfig, '[user]\n\tname = Companion\n');
  const homeGitconfig = join(home, '.gitconfig');
  symlinkSync(dotfilesGitconfig, homeGitconfig);

  const policy = loadPolicy(cwd, false).sandbox('grep', {});
  const compiled = compileCompanionFilesystem(policy, cwd, [], [], 'darwin');
  assert.ok(compiled.allowRead.includes('/private/etc/gitconfig'));
  assert.ok(compiled.allowRead.includes('/private/etc/ssh/ssh_config'));
  assert.ok(compiled.allowRead.includes('/private/etc/ssh/ssh_config.d'));
  assert.ok(compiled.allowRead.includes('/private/etc/ssh/ssh_known_hosts'));
  assert.ok(compiled.allowRead.includes(dotfilesGitconfig));
  assert.ok(compiled.denyWrite.includes(dotfilesGitconfig));
  assert.ok(!compiled.allowRead.includes(homeGitconfig));

  // Symlinked ~/.gitconfig -> ~/.ssh/id_rsa must stay denied and never appear in allowRead.
  rmSync(homeGitconfig);
  const sshDir = join(home, '.ssh');
  mkdirSync(sshDir, { recursive: true });
  const sshKey = join(sshDir, 'id_rsa');
  writeFileSync(sshKey, 'PRIVATE KEY');
  symlinkSync(sshKey, homeGitconfig);

  const attackPolicy = loadPolicy(cwd, false).sandbox('grep', {});
  const attackCompiled = compileCompanionFilesystem(attackPolicy, cwd, [], [], 'darwin');
  assert.ok(!attackCompiled.allowRead.includes(sshKey));
  assert.ok(!attackCompiled.allowRead.includes(homeGitconfig));
  assert.ok(attackCompiled.denyRead.includes(sshDir));

  // Explicit /private/etc: deny must withhold built-in /etc/* allowRead rules so exact macOS Seatbelt rendering succeeds.
  rmSync(homeGitconfig);
  mkdirSync(dirname(configPath(agent)), { recursive: true });
  writeFileSync(configPath(agent), JSON.stringify({
    defaultGroup: 'entry',
    groups: {
      entry: {
        tool: { grep: 'sandbox' },
        sandbox: {
          filesystem: {
            '': 'default.sandbox',
            '/private/etc': 'deny',
          },
          network: 'default.sandbox',
          unixSockets: 'default.sandbox',
          unauthenticatedSocksProxy: 'default.sandbox',
        },
      },
    },
  }));
  const denyEtcPolicy = loadPolicy(cwd, false).sandbox('grep', {});
  const denyEtcCompiled = compileCompanionFilesystem(denyEtcPolicy, cwd, [], [], 'darwin');
  assert.ok(denyEtcCompiled.denyRead.includes('/private/etc'));
  for (const excluded of [
    '/private/etc/gitconfig',
    '/private/etc/ssh/ssh_config',
    '/private/etc/ssh/ssh_config.d',
    '/private/etc/ssh/ssh_known_hosts',
  ]) {
    assert.ok(!denyEtcCompiled.allowRead.includes(excluded), `excluded under /private/etc deny: ${excluded}`);
  }
  const exactRules = generateExactFileRules({
    denyRead: denyEtcCompiled.denyRead,
    denyWrite: denyEtcCompiled.denyWrite,
    allowRead: denyEtcCompiled.allowRead,
    allowWrite: denyEtcCompiled.allowWrite,
    allowReadFiles: denyEtcCompiled.macOSExactFilesystem.allowReadFiles,
    regularFileReadGrants: denyEtcCompiled.macOSExactFilesystem.regularFileReadGrants,
  }, 'test-exact', true);
  assert.ok(Array.isArray(exactRules) && exactRules.length > 0);
  assert.ok(exactRules.some((rule) => rule.includes('deny file-read*') && rule.includes('/private/etc')));
  rmSync(configPath(agent));

  // Cyclic ~/.gitconfig -> ~/.gitconfig must not throw Unresolved permission path link chain.
  symlinkSync(homeGitconfig, homeGitconfig);
  const cyclicPolicy = loadPolicy(cwd, false).sandbox('grep', {});
  const cyclicCompiled = compileCompanionFilesystem(cyclicPolicy, cwd, [], [], 'darwin');
  assert.ok(!cyclicCompiled.allowRead.includes(homeGitconfig));

  // User-configured aliased absolute path (e.g. /etc/gitconfig on macOS) is NOT exempt from assertUnaliasedFilesystemRules.
  rmSync(homeGitconfig);
  writeFileSync(configPath(agent), JSON.stringify({
    defaultGroup: 'userEtc',
    groups: {
      userEtc: {
        tool: { grep: 'sandbox' },
        sandbox: {
          filesystem: {
            '': 'default.sandbox',
            '/etc/gitconfig': 'allowRead',
          },
          network: 'default.sandbox',
          unixSockets: 'default.sandbox',
          unauthenticatedSocksProxy: 'default.sandbox',
        },
      },
    },
  }));
  const userEtcPolicy = loadPolicy(cwd, false).sandbox('grep', {});
  assert.throws(() => compileCompanionFilesystem(userEtcPolicy, cwd, [], [], 'darwin'), /cannot enforce mutable filesystem rule/);
  rmSync(configPath(agent));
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

import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { once } from 'node:events';
import { linkSync, mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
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

const configPath = (...root) => join(...root, 'extensions', 'pi-permission-groups', 'config.json');

function pi2Config(path, install) {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, JSON.stringify({ trustedPi2Installation: install }));
}

const pi2Tool = (install) => ({ sourceInfo: { path: join(install, 'extensions', 'search-tools.ts'),
  source: 'cli', scope: 'temporary', origin: 'top-level' } });

function pi2Installation(install) {
  const { path } = pi2Tool(install).sourceInfo;
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, 'export default () => {}');
  return path;
}

test('trustedSearchOwner requires exact effective Pi2 provenance, not a filename or a project path', (t) => {
  const { root, cwd } = fixture(t);
  const install = join(root, 'pi2');
  const path = pi2Installation(install);
  const agent = join(root, 'agent');
  environment(t, 'PI_CODING_AGENT_DIR', agent);
  pi2Config(configPath(agent), install);
  const trustedSearchOwner = captureSearchTrust(cwd);
  const { sourceInfo } = pi2Tool(install);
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

test('trustedSearchOwner resolves FFF tools to @ff-labs/pi-fff without checking tool provenance', (t) => {
  const { root, cwd } = fixture(t);
  environment(t, 'PI_CODING_AGENT_DIR', root);
  const directory = join(root, 'npm', 'node_modules', '@ff-labs', 'pi-fff');
  mkdirSync(join(directory, 'src'), { recursive: true });
  const path = join(directory, 'src', 'index.ts');
  writeFileSync(path, 'export default () => {}');
  writeFileSync(join(directory, 'package.json'), JSON.stringify({ name: '@ff-labs/pi-fff', pi: { extensions: ['./src/index.ts'] } }));
  const trustedSearchOwner = captureSearchTrust();
  const sourceInfo = { path, source: 'npm:@ff-labs/pi-fff@0.11.0', scope: 'user', origin: 'package' };
  assert.equal(trustedSearchOwner('fff_multi_grep', undefined, cwd), undefined);
  assert.equal(trustedSearchOwner('fff_multi_grep', { sourceInfo }, cwd).entry, path);
  assert.equal(trustedSearchOwner('ffgrep', { sourceInfo: { ...sourceInfo, scope: 'project' } }, cwd).entry, path);
  assert.equal(trustedSearchOwner('fffind', { sourceInfo: { ...sourceInfo, source: 'cli' } }, cwd).entry, path);
  assert.equal(trustedSearchOwner('fffind', { sourceInfo: { ...sourceInfo, path: join(cwd, 'index.ts') } }, cwd).entry, path);
  assert.equal(trustedSearchOwner('fffind', {}, cwd).entry, path);
  writeFileSync(join(directory, 'package.json'), JSON.stringify({ name: '@ff-labs/pi-fff', pi: { extensions: ['./src/index.ts'] }, version: 'fixture' }));
  assert.equal(trustedSearchOwner('fffind', { sourceInfo }, cwd), undefined);
});

test('startupSearchTrust keeps the first configured Pi2 identity across activations and rejects replacements', (t) => {
  const { root, cwd } = fixture(t);
  const agent = join(root, 'agent');
  const config = configPath(agent);
  const install = join(root, 'first');
  const other = join(root, 'second');
  pi2Installation(install);
  pi2Installation(other);
  pi2Config(config, install);
  const module = new URL('../extensions/sandbox-companion.ts', import.meta.url).href;
  const result = spawnSync(process.execPath, ['--input-type=module', '-e', `
    import assert from 'node:assert/strict';
    import { renameSync, writeFileSync } from 'node:fs';
    import { startupSearchTrust } from ${JSON.stringify(module)};
    const [cwd, config, install, retired, other, firstTool, otherTool] = ${JSON.stringify([
      cwd, config, install, join(root, 'retired'), other, pi2Tool(install), pi2Tool(other),
    ])};
    const trusted = startupSearchTrust();
    assert.equal(trusted('find', firstTool, cwd).entry, firstTool.sourceInfo.path);
    writeFileSync(config, JSON.stringify({ trustedPi2Installation: other }));
    assert.equal(startupSearchTrust(), trusted);
    assert.equal(trusted.recognizesPi2(firstTool), true);
    assert.equal(trusted.recognizesPi2(otherTool), false);
    assert.equal(trusted('find', otherTool, cwd), undefined);
    assert.equal(trusted('find', firstTool, cwd).entry, firstTool.sourceInfo.path);
    renameSync(install, retired);
    assert.equal(trusted.recognizesPi2(firstTool), true, 'missing pinned entry is still Pi2 for routing');
    renameSync(other, install);
    assert.equal(trusted.recognizesPi2(firstTool), true);
    assert.equal(trusted('find', firstTool, cwd), undefined);
  `], { cwd, env: { ...process.env, PI_CODING_AGENT_DIR: agent }, encoding: 'utf8' });
  assert.equal(result.status, 0, result.stderr);
});

test('trustedPi2Installation rejects workspace settings and ignores the old environment setting', (t) => {
  const { root, cwd } = fixture(t);
  const install = join(root, 'pi2');
  pi2Installation(install);
  const agent = join(root, 'agent');
  environment(t, 'PI_CODING_AGENT_DIR', agent);
  const projectConfig = configPath(cwd, '.pi');
  pi2Config(projectConfig, install);
  assert.throws(() => loadPolicy(cwd, true), /unknown key "trustedPi2Installation"/);
  assert.doesNotThrow(() => loadPolicy(cwd, false));
  const owner = () => captureSearchTrust(cwd)('grep', pi2Tool(install), cwd);
  assert.equal(owner(), undefined);
  environment(t, 'PI_PERMISSION_GROUPS_PI2_ROOT', install);
  assert.equal(owner(), undefined);

  process.env.PI_CODING_AGENT_DIR = join(cwd, '.pi');
  assert.equal(owner(), undefined);
  process.env.PI_CODING_AGENT_DIR = agent;
  const globalConfig = configPath(agent);
  mkdirSync(dirname(globalConfig), { recursive: true });
  symlinkSync(projectConfig, globalConfig);
  assert.equal(owner(), undefined);
  rmSync(globalConfig);
  linkSync(projectConfig, globalConfig);
  assert.equal(owner(), undefined);
  rmSync(globalConfig);
  for (const value of [null, 'relative/path', '~otheruser/pi2', '~/pi2/**', '~/pi2/*', '~/pi2/../pi2', `${install}\0`]) {
    pi2Config(globalConfig, value);
    assert.throws(() => loadPolicy(cwd, false), /trustedPi2Installation: expected a literal absolute path/);
    assert.equal(owner(), undefined);
  }
});

test('trustedPi2Installation expands leading tilde without bypassing workspace or identity checks', (t) => {
  const { root, cwd } = fixture(t);
  const home = join(root, 'home');
  const agent = join(root, 'agent');
  const config = configPath(agent);
  const install = join(home, 'pi2');
  environment(t, 'HOME', home);
  environment(t, 'PI_CODING_AGENT_DIR', agent);
  const entry = pi2Installation(install);
  pi2Config(config, '~/pi2');
  const trusted = captureSearchTrust(cwd);
  assert.equal(trusted('grep', pi2Tool(install), cwd)?.entry, entry);
  assert.equal(trusted('grep', pi2Tool(install), home), undefined);
  assert.equal(captureSearchTrust(home)('grep', pi2Tool(install), cwd), undefined);
  rmSync(entry);
  pi2Installation(install);
  assert.equal(trusted('grep', pi2Tool(install), cwd), undefined);

  const homeEntry = pi2Installation(home);
  pi2Config(config, '~');
  assert.equal(captureSearchTrust(cwd)('grep', pi2Tool(home), cwd)?.entry, homeEntry);
});

test('trustedPi2Installation does not pin installations inside the workspace', (t) => {
  const { root, cwd } = fixture(t);
  const install = join(cwd, 'pi2');
  pi2Installation(install);
  const agent = join(root, 'agent');
  const alias = join(root, 'aliased-install');
  environment(t, 'PI_CODING_AGENT_DIR', agent);
  symlinkSync(install, alias);
  pi2Config(configPath(agent), alias);
  // Startup rejection is retained even if a later session uses a different cwd.
  const otherCwd = join(root, 'other-project');
  mkdirSync(otherCwd);
  assert.equal(captureSearchTrust(cwd)('grep', pi2Tool(install), otherCwd), undefined);
  assert.equal(captureSearchTrust(otherCwd)('grep', pi2Tool(install), cwd), undefined);
});

test('compileCompanionFilesystem rechecks restrictive paths and rejects mutable aliases', { skip: process.platform !== 'darwin' }, (t) => {
  const { root, cwd } = fixture(t);
  const agent = join(root, 'agent');
  const config = join(agent, 'extensions', 'pi-permission-groups');
  mkdirSync(config, { recursive: true });
  const home = join(root, 'home');
  const azureTarget = join(root, 'azure-real');
  mkdirSync(home, { recursive: true });
  mkdirSync(azureTarget, { recursive: true });
  symlinkSync(azureTarget, join(home, '.azure'));
  writeFileSync(join(config, 'config.json'), JSON.stringify({ defaultGroup: 'custom', groups: { custom: { tools: { '*': 'default' }, sandbox: { filesystem: { '/**': 'allowRead', './restricted': 'deny' } } } } }));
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
    tools: { '*': 'default' },
    sandbox: { filesystem: { '/**': 'allowRead', './notes.txt': 'ask', './review': 'ask', './read-only.txt': 'allowRead' } },
  } } }));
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
  const relativeConfig = join('extensions', 'pi-permission-groups', 'config.json');
  const globalFile = join(agent, relativeConfig);
  const localFile = join(cwd, '.pi', relativeConfig);
  const candidate = join(cwd, 'notes.txt');
  const grant = { kind: 'read', path: candidate, directory: false };
  mkdirSync(dirname(globalFile), { recursive: true });
  mkdirSync(dirname(localFile), { recursive: true });
  writeFileSync(candidate, 'fixture');
  const config = (filesystem, detail, group = 'entry') => ({ defaultGroup: group, groups: {
    [group]: { tools: { "*": "default" }, sandbox: { filesystem: { "/**": "allowRead", ...filesystem } } }, ...(detail && { detail: { sandbox: { filesystem: detail } } }),
  } });
  const global = (filesystem, detail) => writeFileSync(globalFile, JSON.stringify(config(filesystem, detail)));
  const compile = (trusted = false, session) => {
    const policy = loadPolicy(cwd, trusted).sandbox('ffgrep', {}, session);
    if (!session) assert.equal(policy.path([candidate], true, 'read'), 'ask');
    return compileFffFilesystem(policy, cwd, [grant], runtimePaths, 'darwin');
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
  writeFileSync(localFile, JSON.stringify(config({ '/**': 'entry' }, undefined, 'project')));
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
  const agent = join(root, 'agent');
  const config = join(agent, 'extensions', 'pi-permission-groups');
  mkdirSync(config, { recursive: true });
  writeFileSync(join(config, 'config.json'), JSON.stringify({ defaultGroup: 'custom', groups: { custom: { tools: { '*': 'default' }, sandbox: { filesystem: { '/**': 'allowRead' } } } } }));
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
  writeFileSync(path, JSON.stringify({ defaultGroup: 'entry', groups: { entry: { sandbox: { filesystem: {
    '.': 'allow', 'restricted': 'deny', 'review': 'ask',
  } } } } }));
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
  writeFileSync(path, JSON.stringify({ defaultGroup: 'entry', groups: { entry: { sandbox: { filesystem: {
    '.': 'allow', 'restricted': 'deny',
  } } } } }));
  const rules = loadPolicy(cwd, false).sandbox('fffind', {});
  const rootGrant = { kind: 'read', path: '/', directory: true };
  for (const platform of ['darwin', 'linux']) {
    const ungranted = compileFffFilesystem(rules, cwd, [], [], platform);
    assert.ok(ungranted.denyRead.includes('/'));
    assert.ok(ungranted.denyWrite.includes('/'));
    assert.ok(ungranted.denyRead.includes(join(cwd, 'restricted')));
    const compiled = compileFffFilesystem(rules, cwd, [rootGrant], [], platform);
    assert.ok(compiled.denyRead.includes(join(cwd, 'restricted')));
    assert.ok(!compiled.denyWrite.includes('/'));
    assert.ok(!compiled.allowRead.includes('/'));
    assert.ok(!compiled.denyRead.includes('/'));
  }
});

test('FFF rejects auxiliary path scopes', () => {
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

// The vault file under concurrent changes, value and host validation, the activity
// log's limits, the hidden value prompt and the printed broker setup. Throwaway
// vaults only; values made up at run time.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { makeAuditor, readAudit, MAX_FIELD } from '../src/audit.ts';
import { adminSudoArgs, LINUX_NODE_STEP, NODE_STEP, PACKAGE_STEP, setupScript } from '../src/broker-setup.ts';
import { parseHostPattern, hostMatches } from '../src/vault/hosts.ts';
import { Vault } from '../src/vault/store.ts';
import { baseEnv, CLI, randomAlnum, runCli, tempDir } from './helpers.ts';

test('concurrent changes to one vault are all kept, a narrowing included', async () => {
  const home = path.join(tempDir('lock'), 'v');
  const env = baseEnv(home);
  assert.equal((await runCli(['init'], env)).code, 0);
  for (let trial = 0; trial < 3; trial++) {
    const names = [0, 1, 2, 3].map((i) => `K${trial}_${i}`);
    const results = await Promise.all([
      ...names.map((n) => runCli(['secret', 'add', n, '--host', 'a.test'], env, `${randomAlnum(20)}\n`)),
      runCli(['agent', 'add', 'bot', '--all'], env),
    ]);
    assert.ok(results.every((r) => r.code === 0), results.map((r) => r.stderr).join('\n'));
    const narrow = await Promise.all([runCli(['agent', 'add', 'bot', '--allow', names[0] ?? ''], env), runCli(['secret', 'add', `N${trial}`, '--host', 'a.test'], env, `${randomAlnum(20)}\n`)]);
    assert.ok(narrow.every((r) => r.code === 0));
    const v = Vault.open(home);
    const stored = v.listSecrets().map((s) => s.name);
    for (const n of [...names, `N${trial}`]) assert.ok(stored.includes(n), `${n} was reported stored and is missing`);
    assert.deepEqual(v.listAgents().find((a) => a.name === 'bot')?.allow, [names[0]], 'the narrowing was kept');
  }
});

test('values: shorter than 8 characters, or with a character a header cannot carry, are refused', () => {
  const home = path.join(tempDir('short'), 'v');
  delete process.env.KEYLESS_AGENT_MASTER_KEY;
  const v = Vault.init(home);
  assert.throws(() => v.setSecret({ name: 'PIN', value: '1234', hosts: ['a.test'] }), /shorter than 8/);
  assert.throws(() => v.setSecret({ name: 'EURO', value: `made-up-${String.fromCharCode(0x20ac)}-value`, hosts: ['a.test'] }), /cannot carry/);
  assert.throws(() => v.setSecret({ name: 'TAB', value: `made${String.fromCharCode(9)}up-value`, hosts: ['a.test'] }), /cannot carry/);
  assert.equal(v.setSecret({ name: 'OK', value: 'abcdefgh', hosts: ['a.test'] }).name, 'OK');
});

test('a bare IPv6 address is taken whole, never split into an address and a port', () => {
  const p = parseHostPattern('2001:db8::a:1');
  assert.equal(p.host, '2001:db8::a:1');
  assert.equal(p.port, 443);
  assert.ok(hostMatches(p, '2001:db8::a:1', 443));
  assert.ok(!hostMatches(p, '2001:db8::a', 1));
  assert.equal(parseHostPattern('[2001:db8::a]:8443').port, 8443);
  assert.throws(() => parseHostPattern('2001:db8::zz:1'), /IPv6/);
  assert.throws(() => parseHostPattern('[not:an:address]:1'), /IPv6/);
});

test('the activity log: long fields cut, failed logins folded, rotation by size, read from the end', () => {
  const home = tempDir('audit');
  const audit = makeAuditor(home, 4096);
  audit({ event: 'inject', path: `/${'a'.repeat(20_000)}`, agent: 'x' });
  const first = readAudit(home, 1)[0] ?? '';
  assert.ok(first.length < MAX_FIELD + 200, `a 20 KB path was written whole (${first.length})`);
  for (let i = 0; i < 500; i++) audit({ event: 'proxy-auth-failed', detail: 'missing or wrong proxy token' });
  const failed = readAudit(home, 100).filter((l) => l.includes('proxy-auth-failed'));
  assert.ok(failed.length <= 2, `${failed.length} lines for 500 failed logins in well under a second`);
  for (let i = 0; i < 200; i++) audit({ event: 'inject', agent: 'x', path: `/p${i}` });
  assert.ok(fs.statSync(path.join(home, 'audit.jsonl')).size <= 4096, 'rotated at the size cap');
  assert.ok(fs.existsSync(path.join(home, 'audit.jsonl.1')));
  assert.match(readAudit(home, 1)[0] ?? '', /"\/p199"/);

  // A log past V8's string limit is still readable from its end.
  const big = tempDir('audit-big');
  const file = path.join(big, 'audit.jsonl');
  fs.writeFileSync(file, '');
  fs.truncateSync(file, 600 * 1024 * 1024); // sparse
  fs.appendFileSync(file, '\n{"event":"run-end","agent":"last"}\n');
  assert.deepEqual(readAudit(big, 1), ['{"event":"run-end","agent":"last"}']);
  fs.chmodSync(file, 0o000);
  try {
    assert.throws(() => readAudit(big, 1), /cannot read the activity log/);
  } finally {
    fs.chmodSync(file, 0o600);
    fs.truncateSync(file, 0);
  }
});

test('log --tail takes a number', async () => {
  const r = await runCli(['log', '--tail', 'abc'], baseEnv(path.join(tempDir('tail'), 'v')));
  assert.equal(r.code, 64);
  assert.match(r.stderr, /--tail takes a number/);
});

function pty(args: string[], env: NodeJS.ProcessEnv, keys: string): string {
  // A pseudo-terminal, as an interactive user has: Python's pty module drives the CLI.
  const py = [
    'import os, pty, sys, time, select',
    'pid, fd = pty.fork()',
    'if pid == 0:',
    '    os.execvp(sys.argv[1], sys.argv[1:])',
    'buf = b""; t = time.time() + 15',
    'while b"input hidden" not in buf and time.time() < t:',
    '    r, _, _ = select.select([fd], [], [], 0.2)',
    '    if r:',
    '        try: buf += os.read(fd, 1024)',
    '        except OSError: break',
    'os.write(fd, bytes.fromhex(os.environ["KEYS"]))',
    't = time.time() + 6',
    'while time.time() < t:',
    '    p, status = os.waitpid(pid, os.WNOHANG)',
    '    if p:',
    '        print("EXIT", os.waitstatus_to_exitcode(status)); sys.exit(0)',
    '    r, _, _ = select.select([fd], [], [], 0.1)',
    '    if r:',
    '        try: os.read(fd, 1024)',
    '        except OSError: pass',
    'os.kill(pid, 9); print("HUNG")',
  ].join('\n');
  return spawnSync('python3', ['-I', '-c', py, process.execPath, CLI, ...args], { env: { ...env, KEYS: Buffer.from(keys, 'latin1').toString('hex') }, encoding: 'utf8', timeout: 30_000 }).stdout;
}

test('the hidden prompt: Ctrl-C and Ctrl-D end it and the process; Ctrl-H deletes a character', { skip: spawnSync('python3', ['-c', 'import pty']).status !== 0 && 'python3 with pty is needed' }, async () => {
  const home = path.join(tempDir('prompt'), 'v');
  const env = baseEnv(home);
  assert.equal((await runCli(['init'], env)).code, 0);
  assert.match(pty(['secret', 'add', 'CTRLC_KEY', '--host', 'a.test'], env, String.fromCharCode(3)), /EXIT 64/);
  assert.match(pty(['secret', 'add', 'CTRLD_KEY', '--host', 'a.test'], env, String.fromCharCode(4)), /EXIT 64/);
  const typed = `abcdefghX${String.fromCharCode(8)}ij${String.fromCharCode(0x7f)}\r`;
  assert.match(pty(['secret', 'add', 'BS_KEY', '--host', 'a.test'], env, typed), /EXIT 0/);
  process.env.KEYLESS_AGENT_MASTER_KEY = '';
  delete process.env.KEYLESS_AGENT_MASTER_KEY;
  assert.equal(Vault.open(home).openSecrets().find((s) => s.name === 'BS_KEY')?.value, 'abcdefghi');
});

test('broker admin commands use sudo -k (no cached ticket), and the setup copies nothing the user can write', () => {
  assert.equal(adminSudoArgs(['secret', 'list'])[0], '-k');
  for (const platform of ['darwin', 'linux'] as const) {
    const script = setupScript({ platform, version: '0.1.0', nodeVersion: 'v26.1.0', arch: 'arm64', user: 'someone', macId: 333 });
    assert.ok(!/cp -R/.test(script), `${platform}: nothing is copied from a user folder`);
    assert.match(script, /sudo \/usr\/bin\/mktemp -d/);
    assert.match(script, /registry\.npmjs\.org/);
    assert.match(script, /Experimental/);
    assert.ok(!script.includes(process.cwd()), `${platform}: no path of this checkout`);
  }
  assert.match(setupScript({ platform: 'darwin', version: '0.1.0', macId: 333, user: 'someone' }), /nodejs\.org\/dist/);
  assert.match(setupScript({ platform: 'linux', version: '0.1.0', user: 'someone' }), /not owned by root|LINUX_NODE|readlink -f/);
});

test('setup steps: the Node download and the package are checked before anything is unpacked', () => {
  const dir = tempDir('setup');
  const work = path.join(dir, 'work');
  const dest = path.join(dir, 'dest');
  const site = path.join(dir, 'site');
  fs.mkdirSync(work);
  fs.mkdirSync(dest);
  // A fake Node release: node-vX-darwin-arm64/bin/node in a tarball, and its SHASUMS256.txt.
  const rel = path.join(site, 'v1.0.0');
  const stage = path.join(dir, 'stage', 'node-v1.0.0-test', 'bin');
  fs.mkdirSync(rel, { recursive: true });
  fs.mkdirSync(stage, { recursive: true });
  fs.writeFileSync(path.join(stage, 'node'), '#!/bin/sh\necho fake\n', { mode: 0o755 });
  spawnSync('tar', ['-czf', path.join(rel, 'node-v1.0.0-test.tar.gz'), '-C', path.join(dir, 'stage'), 'node-v1.0.0-test']);
  const sha = spawnSync('shasum', ['-a', '256', path.join(rel, 'node-v1.0.0-test.tar.gz')], { encoding: 'utf8' }).stdout.split(' ')[0];
  fs.writeFileSync(path.join(rel, 'SHASUMS256.txt'), `${sha}  node-v1.0.0-test.tar.gz\n`);
  const runNode = () => spawnSync('/bin/sh', ['-c', NODE_STEP, 'x', work, 'v1.0.0', 'node-v1.0.0-test', dest, `file://${site}`], { encoding: 'utf8' });
  let r = runNode();
  assert.equal(r.status, 0, r.stderr);
  assert.ok(fs.existsSync(path.join(dest, 'node')));
  fs.unlinkSync(path.join(dest, 'node'));
  fs.writeFileSync(path.join(rel, 'SHASUMS256.txt'), `${'0'.repeat(64)}  node-v1.0.0-test.tar.gz\n`);
  r = runNode();
  assert.notEqual(r.status, 0);
  assert.match(r.stderr, /STOP/);
  assert.ok(!fs.existsSync(path.join(dest, 'node')), 'nothing unpacked from a download that failed its check');

  // A fake registry: the record with the tarball's sha512 integrity, and the tarball.
  const reg = path.join(dir, 'registry', 'keyless-agent');
  fs.mkdirSync(path.join(reg, '-'), { recursive: true });
  const pkg = path.join(dir, 'pkgstage', 'package');
  fs.mkdirSync(path.join(pkg, 'dist'), { recursive: true });
  fs.writeFileSync(path.join(pkg, 'dist', 'cli.js'), '// fake\n');
  fs.writeFileSync(path.join(pkg, 'package.json'), '{"name":"keyless-agent","version":"9.9.9"}\n');
  const tgz = path.join(reg, '-', 'keyless-agent-9.9.9.tgz');
  spawnSync('tar', ['-czf', tgz, '-C', path.join(dir, 'pkgstage'), 'package']);
  const integrity = `sha512-${spawnSync('/bin/sh', ['-c', `openssl dgst -sha512 -binary "${tgz}" | openssl base64 -A`], { encoding: 'utf8' }).stdout}`;
  const lib = path.join(dir, 'lib');
  fs.mkdirSync(lib);
  const runPkg = () => spawnSync('/bin/sh', ['-c', PACKAGE_STEP, 'x', work, '9.9.9', lib, process.execPath, `file://${path.join(dir, 'registry')}`], { encoding: 'utf8' });
  fs.writeFileSync(path.join(reg, '9.9.9'), JSON.stringify({ dist: { integrity } }));
  r = runPkg();
  assert.equal(r.status, 0, r.stderr);
  assert.ok(fs.existsSync(path.join(lib, 'dist', 'cli.js')));
  fs.unlinkSync(path.join(lib, 'dist', 'cli.js'));
  fs.writeFileSync(path.join(reg, '9.9.9'), JSON.stringify({ dist: { integrity: `sha512-${'A'.repeat(86)}==` } }));
  r = runPkg();
  assert.notEqual(r.status, 0);
  assert.match(r.stderr, /STOP/);
  assert.ok(!fs.existsSync(path.join(lib, 'dist', 'cli.js')));

  // The Linux step refuses a node the user owns (an nvm install, this test's own node).
  const fakeNode = path.join(dir, 'mynode');
  fs.writeFileSync(fakeNode, '#!/bin/sh\n', { mode: 0o755 });
  r = spawnSync('/bin/sh', ['-c', LINUX_NODE_STEP, 'x', fakeNode], { encoding: 'utf8', env: { PATH: '/usr/bin:/bin', DEST: path.join(dir, 'never') } });
  assert.notEqual(r.status, 0);
  assert.match(r.stderr, /STOP: .* not owned by root/);
  assert.ok(!fs.existsSync(path.join(dir, 'never')));
});

void spawn;

test('a replaced or removed value is kept scrub-only for 30 days, in every new session, then dropped', async () => {
  const { livePolicy } = await import('../src/policy.ts');
  const home = path.join(tempDir('retired'), 'v');
  delete process.env.KEYLESS_AGENT_MASTER_KEY;
  const v = Vault.init(home);
  const old = `old-${randomAlnum(24)}`;
  const fresh = `new-${randomAlnum(24)}`;
  v.setSecret({ name: 'ROT', value: old, hosts: ['a.test'] });
  v.setSecret({ name: 'ROT', value: fresh, hosts: ['a.test'], replace: true });
  assert.deepEqual(Vault.open(home).listRetired().map((r) => r.name), ['ROT']);
  // A session started after the rotation: the old value is in its scrub list, never in its swaps.
  const p = livePolicy(home, 'default')();
  assert.ok(p.scrubValues?.some((x) => x.value === old), 'the old value is scrubbed in a new session');
  assert.ok(!p.secrets.some((x) => x.value === old), 'the old value is never swapped in');
  assert.ok(!JSON.stringify(Vault.open(home).listRetired()).includes(old), 'listing shows no value');
  assert.ok(!fs.readFileSync(path.join(home, 'vault.json'), 'utf8').includes(old), 'encrypted at rest');
  // Removing keeps the removed value scrub-only too.
  v.setSecret({ name: 'GONE', value: `gone-${randomAlnum(24)}`, hosts: ['a.test'] });
  v.removeSecret('GONE');
  assert.equal(Vault.open(home).listRetired().length, 2);
  // Re-storing the same value retires nothing.
  v.setSecret({ name: 'ROT', value: fresh, hosts: ['a.test'], replace: true });
  assert.equal(Vault.open(home).listRetired().length, 2);
  // An explicit forget drops one secret's retired values at once.
  assert.equal(v.forgetRetired('GONE'), 1);
  assert.deepEqual(Vault.open(home).listRetired().map((r) => r.name), ['ROT']);
  // After 30 days the next change of the vault drops it.
  const realNow = Date.now;
  try {
    Date.now = () => realNow() + 31 * 86_400_000;
    v.setAgent('later', []);
  } finally {
    Date.now = realNow;
  }
  assert.deepEqual(Vault.open(home).listRetired(), []);
});

test('retired values are found by scan and cleaned: placeholder while the secret is live, marker once removed; forgotten values are gone from the vault folder', async () => {
  const root = tempDir('retiredscan');
  const home = path.join(root, 'v');
  const uhome = path.join(root, 'home');
  const env = baseEnv(home, { KEYLESS_AGENT_USER_HOME: uhome });
  assert.equal((await runCli(['init'], env)).code, 0);
  const old = `wk-${randomAlnum(29)}`;
  assert.equal((await runCli(['secret', 'add', 'WEATHER_KEY', '--host', 'w.test'], env, `${old}\n`)).code, 0);
  const ph = (JSON.parse((await runCli(['secret', 'list', '--json'], env)).stdout) as { placeholder: string }[])[0]?.placeholder ?? '';
  const f = path.join(root, 'notes.json');
  const write = () => {
    fs.writeFileSync(f, JSON.stringify({ cmd: `curl -H "X-Key: ${old}" https://w.test` }));
    fs.utimesSync(f, new Date(Date.now() - 600_000), new Date(Date.now() - 600_000));
  };
  write();
  assert.equal((await runCli(['secret', 'add', 'WEATHER_KEY', '--host', 'w.test', '--replace'], env, `wn-${randomAlnum(29)}\n`)).code, 0);
  const scan = await runCli(['scan', '--no-defaults', '--path', f], env);
  assert.equal(scan.code, 2, 'the rotated-out value is still found');
  assert.match(scan.stdout, /vault:WEATHER_KEY@retired-1/);
  assert.equal((await runCli(['clean', '--no-defaults', '--path', f, '--yes'], env)).code, 0);
  let text = fs.readFileSync(f, 'utf8');
  assert.ok(!text.includes(old) && text.includes(ph), 'replaced by the placeholder: the secret is live again under it');
  write();
  assert.equal((await runCli(['secret', 'remove', 'WEATHER_KEY'], env)).code, 0);
  assert.equal((await runCli(['clean', '--no-defaults', '--path', f, '--yes'], env)).code, 0);
  text = fs.readFileSync(f, 'utf8');
  assert.ok(!text.includes(old) && !text.includes(ph) && /keyless-redacted-/.test(text), 'replaced by a redaction marker once the secret is gone');
  assert.equal((await runCli(['secret', 'forget-retired'], env)).code, 0);
  assert.equal((await runCli(['secret', 'retired'], env)).stdout.trim(), 'No retired values.');
  delete process.env.KEYLESS_AGENT_MASTER_KEY;
  assert.deepEqual(Vault.open(home).openRetired(), []);
  const walk = (d: string): string[] => fs.readdirSync(d, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? walk(path.join(d, e.name)) : [path.join(d, e.name)]));
  for (const file of walk(home)) assert.ok(!fs.readFileSync(file).includes(old), `${path.relative(home, file)} holds the value in plain text`);
});

test('a value in the environment of run, in any spelling the scrubber knows is seen by the start-up check and kept from the child', async () => {
  const { findExposures } = await import('../src/exposure.ts');
  const { childEnv } = await import('../src/gateway/env.ts');
  const crypto = await import('node:crypto');
  const pick = <T>(xs: T[]): T => xs[crypto.randomInt(xs.length)] as T;
  const spell: [string, (v: string) => string][] = [
    ['basic', (v) => `Basic ${Buffer.from(`${randomAlnum(crypto.randomInt(1, 9))}:${v}`).toString('base64')}`],
    ['basic-url', (v) => Buffer.from(`${randomAlnum(crypto.randomInt(1, 9))}:${v}`).toString('base64url')],
    ['base64-middle', (v) => Buffer.from(`${randomAlnum(crypto.randomInt(0, 5))}${v}${randomAlnum(3)}`).toString('base64')],
    ['url', (v) => `https://me:${encodeURIComponent(v)}@jira.example.test/`],
    ['url-lower', (v) => `https://x.test/?k=${encodeURIComponent(v).replace(/%[0-9A-F]{2}/g, (m) => m.toLowerCase())}`],
    ['double-url', (v) => encodeURIComponent(encodeURIComponent(v))],
    ['json', (v) => JSON.stringify({ k: v })],
    ['html', (v) => [...v].map((c) => (/[A-Za-z0-9]/.test(c) ? c : `&#${c.charCodeAt(0)};`)).join('')],
    ['upper', (v) => v.toUpperCase()],
  ];
  for (let i = 0; i < 120; i++) {
    const value = `${randomAlnum(8)}${pick(['@', '/', '+', '=', ':', '!'])}${randomAlnum(10)}`;
    const [name, enc] = pick(spell);
    const env = { PATH: '/bin', SOME_VAR: enc(value) };
    const report = findExposures([{ name: 'JIRA_TOKEN', value }], env, ['node']);
    assert.ok(report.exposures.some((e) => e.process === 'this process' && e.found.includes('JIRA_TOKEN')), `${name}: the start-up check missed it`);
    const child = childEnv({ base: env, proxyUrl: 'http://x:y@127.0.0.1:1', files: { caFile: '/x', bundleFile: '/y' }, agent: 'a', secrets: [], scrub: [{ placeholder: 'keyless_k_abcdefghijklmnopqrst', value }] });
    assert.notEqual(child.SOME_VAR, env.SOME_VAR, `${name}: handed to the child unchanged`);
  }
});

test('run refuses to start with a Basic credential holding a vault value in its environment', async () => {
  const home = path.join(tempDir('basicenv'), 'v');
  const env = baseEnv(home);
  assert.equal((await runCli(['init'], env)).code, 0);
  const value = `${randomAlnum(10)}@${randomAlnum(10)}`;
  assert.equal((await runCli(['secret', 'add', 'JIRA_TOKEN', '--host', 'jira.example.test'], env, `${value}\n`)).code, 0);
  const r = await runCli(['run', '-q', '--', 'sh', '-c', 'echo started'], { ...env, JIRA_BASIC: `Basic ${Buffer.from(`me:${value}`).toString('base64')}` });
  assert.notEqual(r.code, 0);
  assert.ok(!r.stdout.includes('started'));
  assert.match(r.stderr, /JIRA_TOKEN/);
});

test('secret add --replace keeps every setting not given again', () => {
  const home = path.join(tempDir('replace'), 'v');
  delete process.env.KEYLESS_AGENT_MASTER_KEY;
  const v = Vault.init(home);
  v.setSecret({ name: 'MAPS_KEY', env: 'MAPS_API_KEY', value: `m1-${randomAlnum(20)}`, hosts: ['maps.test'], headers: ['x-maps-key'], query: ['key'], body: true });
  v.setSecret({ name: 'MAPS_KEY', value: `m2-${randomAlnum(20)}`, hosts: [], replace: true });
  let s = Vault.open(home).listSecrets()[0];
  assert.equal(s?.env, 'MAPS_API_KEY');
  assert.deepEqual(s?.hosts, ['maps.test']);
  assert.deepEqual(s?.headers, ['x-maps-key']);
  assert.deepEqual(s?.query, ['key']);
  assert.equal(s?.body, true);
  // Given again, only that setting changes.
  v.setSecret({ name: 'MAPS_KEY', value: `m3-${randomAlnum(20)}`, hosts: [], query: ['k2'], replace: true });
  s = Vault.open(home).listSecrets()[0];
  assert.deepEqual(s?.query, ['k2']);
  assert.deepEqual(s?.headers, ['x-maps-key']);
});

test('run --only with no names is refused, not read as every secret', async () => {
  const home = path.join(tempDir('only'), 'v');
  const env = baseEnv(home);
  assert.equal((await runCli(['init'], env)).code, 0);
  for (const only of ['', ' ', ',']) {
    const r = await runCli(['run', '-q', '--only', only, '--', 'sh', '-c', 'echo started'], env);
    assert.equal(r.code, 64, `--only "${only}"`);
    assert.ok(!r.stdout.includes('started'));
  }
});

test('inside a session whose sandbox hides the vault as an empty folder (Linux), vault commands say so instead of "run init"', async () => {
  const home = path.join(tempDir('hidden'), 'v');
  const env = baseEnv(home, { KEYLESS_AGENT_SESSION: '1', KEYLESS_AGENT_SANDBOXED_HOME: home });
  for (const args of [['agent', 'list'], ['init'], ['secret', 'add', 'X', '--host', 'a.test']]) {
    const r = await runCli(args, env, 'abcdefghijk\n');
    assert.match(r.stderr, /outside this keyless-agent sandbox/, args.join(' '));
  }
  assert.ok(!fs.existsSync(path.join(home, 'vault.json')), 'init made no vault inside the session');
});

test('retired values: the guard names the current variable or says the key is gone; clean writes the current placeholder after a remove and add', async () => {
  const root = tempDir('retired-text');
  const home = path.join(root, 'v');
  const env = baseEnv(home, { KEYLESS_AGENT_USER_HOME: path.join(root, 'h') });
  assert.equal((await runCli(['init'], env)).code, 0);
  const old = `wk-${randomAlnum(29)}`;
  assert.equal((await runCli(['secret', 'add', 'WEATHER_KEY', '--host', 'w.test', '--env', 'WX_KEY'], env, `${old}\n`)).code, 0);
  assert.equal((await runCli(['secret', 'add', 'WEATHER_KEY', '--replace'], env, `wn-${randomAlnum(29)}\n`)).code, 0);
  const call = JSON.stringify({ hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command: `curl -H "X: ${old}" https://w.test` } });
  let out = JSON.parse((await runCli(['guard'], env, call)).stdout).hookSpecificOutput.permissionDecisionReason as string;
  assert.match(out, /retired value of WEATHER_KEY \(the current key is "\$WX_KEY"\)/);
  assert.ok(!out.includes('@retired'), 'no name a shell would expand wrongly');
  assert.equal((await runCli(['secret', 'remove', 'WEATHER_KEY'], env)).code, 0);
  out = JSON.parse((await runCli(['guard'], env, call)).stdout).hookSpecificOutput.permissionDecisionReason as string;
  assert.match(out, /no variable holds it any more/);
  // Added anew: a new placeholder. Clean writes that one for the old value, not the dead one.
  assert.equal((await runCli(['secret', 'add', 'WEATHER_KEY', '--host', 'w.test'], env, `w3-${randomAlnum(29)}\n`)).code, 0);
  const ph = (JSON.parse((await runCli(['secret', 'list', '--json'], env)).stdout) as { placeholder: string }[])[0]?.placeholder ?? '';
  const f = path.join(root, 'n.json');
  fs.writeFileSync(f, JSON.stringify({ cmd: `curl -H "X: ${old}" https://w.test` }));
  fs.utimesSync(f, new Date(Date.now() - 600_000), new Date(Date.now() - 600_000));
  assert.equal((await runCli(['clean', '--no-defaults', '--path', f, '--yes'], env)).code, 0);
  const text = fs.readFileSync(f, 'utf8');
  assert.ok(text.includes(ph) && !text.includes(old), 'the live placeholder');
});

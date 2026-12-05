// The scanner and cleaner on files as agents and shells really write them: secrets
// inside JSON strings of transcripts, zsh history with non-UTF-8 bytes, files another
// program still has open, folders that cannot be written. Fake homes only; every
// secret is built at run time.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { createDetector } from '../src/scan/detectors.ts';
import { discoverTargets } from '../src/scan/targets.ts';
import { scanTargets, summarize } from '../src/scan/scanner.ts';
import { cleanFiles, restoreBackup } from '../src/scan/clean.ts';
import { baseEnv, fakeGithubToken, randomAlnum, runCli, tempDir } from './helpers.ts';

const upper = (n: number) => randomAlnum(n * 2).replace(/[^A-Z0-9]/g, '').padEnd(n, 'Q').slice(0, n);
const b64u = (o: unknown) => Buffer.from(JSON.stringify(o)).toString('base64url');

function transcriptLine(output: string, command: string): string {
  return JSON.stringify({ type: 'user', message: { content: [{ type: 'tool_result', content: output }] }, toolUseResult: { command } });
}

const opts = (vhome: string, extra: Partial<Parameters<typeof cleanFiles>[1]> = {}) => ({
  vaultHome: vhome,
  backupKey: Buffer.alloc(32, 9),
  fingerprintKey: Buffer.alloc(32, 10),
  detector: createDetector(),
  placeholders: new Map<string, string>(),
  severities: ['high' as const, 'medium' as const],
  includeActive: true,
  openFiles: () => new Set<string>(),
  ...extra,
});

test('transcripts: keys inside JSON strings are found, cleaned in every escaped form, and a rescan finds nothing', async () => {
  const root = tempDir('tx-escapes');
  const awsId = `AKIA${upper(16)}`;
  const gh1 = fakeGithubToken();
  const gh2 = fakeGithubToken();
  const jwt = [b64u({ alg: 'HS256' }), b64u({ sub: randomAlnum(10) }), randomAlnum(30)].join('.');
  const pw = `Zq${randomAlnum(14)}9`;
  const redisPw = `Rr${randomAlnum(16)}7`;
  const lines = [
    transcriptLine(`AccessKeyId\tStatus\n${awsId}\tActive`, 'aws iam list-access-keys --output text'),
    transcriptLine(`${gh1}\n${gh2}\n`, 'cat tokens.txt'),
    transcriptLine(`here it is\n${jwt}\n`, 'cat jwt.txt'),
    // A key-like name right before an escaped line break: the value must not take the escape's letter with it.
    transcriptLine(`TOKEN:\n${randomAlnum(40)}`, 'cat token.txt'),
    transcriptLine('ok', `sshpass -p "${pw}" ssh deploy@box`),
    transcriptLine('ok', `curl -u "admin:${pw}" https://x.test`),
    transcriptLine('ok', `psql --password="${pw}" -h db`),
    transcriptLine('PONG', `redis-cli -u redis://:${redisPw}@cache.internal:6379 ping`),
  ];
  const file = path.join(root, 's.jsonl');
  fs.writeFileSync(file, `${lines.join('\n')}\n`);
  const target = [{ path: file, kind: 'transcript' as const, why: 'test' }];
  const before = await scanTargets(target, createDetector());
  const rules = before[0]?.findings.map((f) => f.rule) ?? [];
  for (const r of ['aws-access-key-id', 'github-token', 'jwt', 'sshpass-password', 'curl-user-password', 'password-flag', 'url-credentials']) assert.ok(rules.includes(r), `${r} not found in ${rules.join(',')}`);
  assert.equal(before[0]?.findings.filter((f) => f.rule === 'github-token').length, 2, 'both tokens on their own output lines');
  assert.equal(before[0]?.findings.find((f) => f.rule === 'password-flag')?.severity, 'high');

  const r = cleanFiles(target, opts(path.join(root, 'v')));
  assert.ok(r.backupId, JSON.stringify(r.results));
  const text = fs.readFileSync(file, 'utf8');
  for (const v of [awsId, gh1, gh2, jwt, pw, redisPw]) assert.ok(!text.includes(v), 'a value survived the clean');
  for (const l of text.trim().split('\n')) JSON.parse(l);
  assert.equal(summarize(await scanTargets(target, createDetector())).findings, 0, 'a rescan after the clean finds nothing');
});

test('zsh history with non-UTF-8 bytes is cleaned, every other byte kept as it was', async () => {
  const root = tempDir('zsh');
  const token = fakeGithubToken();
  // zsh "metafies" non-ASCII: the bytes after 0x83 are not valid UTF-8.
  const before = Buffer.concat([
    Buffer.from(': 1733300000:0;echo caf'),
    Buffer.from([0xc3, 0x83, 0xa9, 0xe2, 0x83, 0xa6, 0x0a]),
    Buffer.from(`: 1733300001:0;git push https://${token}@github.com/a/b\n`),
  ]);
  const file = path.join(root, '.zsh_history');
  fs.writeFileSync(file, before);
  const r = cleanFiles([{ path: file, kind: 'history', why: 'test' }], opts(path.join(root, 'v')));
  assert.ok(r.backupId, JSON.stringify(r.results));
  const after = fs.readFileSync(file);
  assert.ok(!after.includes(token));
  assert.ok(after.subarray(0, 30).equals(before.subarray(0, 30)), 'the non-UTF-8 line is byte for byte the same');
});

test('a file another program has open is not rewritten; once closed it is', async () => {
  const root = tempDir('openfile');
  const file = path.join(root, 'rollout.jsonl');
  fs.writeFileSync(file, `${JSON.stringify({ cmd: `export GITHUB_TOKEN=${fakeGithubToken()}` })}\n`);
  // A writer that keeps the file open, as an agent session writing its log does.
  const writer = spawn(process.execPath, ['-e', `const fd = require('fs').openSync(${JSON.stringify(file)}, 'a'); setTimeout(() => {}, 30000)`], { stdio: 'ignore' });
  try {
    await new Promise((r) => setTimeout(r, 400));
    const o = { ...opts(path.join(root, 'v')) } as Parameters<typeof cleanFiles>[1];
    delete (o as { openFiles?: unknown }).openFiles; // the real check (lsof, /proc)
    const r = cleanFiles([{ path: file, kind: 'transcript', why: 'test' }], o);
    assert.match(r.results[0]?.skipped ?? '', /another program has it open/);
    assert.equal(r.backupId, undefined);
  } finally {
    writer.kill();
  }
  await new Promise((r) => setTimeout(r, 300));
  const o = { ...opts(path.join(root, 'v2')) } as Parameters<typeof cleanFiles>[1];
  delete (o as { openFiles?: unknown }).openFiles;
  const done = cleanFiles([{ path: file, kind: 'transcript', why: 'test' }], o);
  assert.ok(done.backupId, JSON.stringify(done.results));
});

test('one file that cannot be cleaned or restored does not stop the others, and each result is reported as it happens', async () => {
  const root = tempDir('perfile');
  const locked = path.join(root, 'locked');
  const open = path.join(root, 'open');
  fs.mkdirSync(locked);
  fs.mkdirSync(open);
  const a = path.join(locked, 'a.json');
  const b = path.join(open, 'b.json');
  for (const f of [a, b]) fs.writeFileSync(f, JSON.stringify({ env: { GITHUB_TOKEN: fakeGithubToken() } }));
  fs.chmodSync(locked, 0o555);
  const seen: string[] = [];
  let backupAnnounced = '';
  try {
    const r = cleanFiles([{ path: a, kind: 'config', why: 't' }, { path: b, kind: 'config', why: 't' }], opts(path.join(root, 'v'), {
      onResult: (x) => seen.push(`${path.basename(x.path)}:${x.skipped ? 'skipped' : 'cleaned'}`),
      onBackup: (id) => (backupAnnounced = id),
    }));
    assert.deepEqual(seen, ['a.json:skipped', 'b.json:cleaned']);
    assert.match(r.results[0]?.skipped ?? '', /failed/);
    assert.equal(backupAnnounced, r.backupId);
  } finally {
    fs.chmodSync(locked, 0o755);
  }
  // Restore after the second file's folder moved: the first is restored, the second reported.
  const c = path.join(locked, 'c.json');
  fs.writeFileSync(c, JSON.stringify({ env: { GITHUB_TOKEN: fakeGithubToken() } }));
  const twoTargets = [{ path: c, kind: 'config' as const, why: 't' }, { path: b, kind: 'config' as const, why: 't' }];
  fs.writeFileSync(b, JSON.stringify({ env: { GITHUB_TOKEN: fakeGithubToken() } }));
  const r2 = cleanFiles(twoTargets, opts(path.join(root, 'v')));
  assert.ok(r2.backupId);
  fs.renameSync(open, path.join(root, 'moved'));
  const restored = restoreBackup(path.join(root, 'v'), r2.backupId ?? '', Buffer.alloc(32, 9));
  assert.deepEqual(restored.map((x) => x.restored), [true, false]);
  assert.match(restored[1]?.reason ?? '', /no longer exists|failed/);
});

test('scan covers Claude Code tool results and macOS Terminal per-session history', async () => {
  const home = path.join(tempDir('cover'), 'home');
  const tr = path.join(home, '.claude', 'projects', 'p', 'sess', 'tool-results');
  fs.mkdirSync(tr, { recursive: true });
  fs.writeFileSync(path.join(tr, 'toolu_01.txt'), `GITHUB_TOKEN=${fakeGithubToken()}\n`);
  fs.mkdirSync(path.join(home, '.zsh_sessions'), { recursive: true });
  fs.writeFileSync(path.join(home, '.zsh_sessions', 'A1B2.history'), `git push https://${fakeGithubToken()}@github.com/a/b\n`);
  const reports = await scanTargets(await discoverTargets({ home, sources: [], projectProviders: [] }), createDetector());
  const hit = reports.filter((r) => r.findings.length > 0).map((r) => path.basename(r.path)).sort();
  assert.deepEqual(hit, ['A1B2.history', 'toolu_01.txt']);
});

test('clean follows ~/.claude when it is a link to a folder outside home', async () => {
  const root = tempDir('linkdir');
  const home = path.join(root, 'home');
  const elsewhere = path.join(root, 'volume', 'claude');
  fs.mkdirSync(path.join(elsewhere, 'projects', 'p'), { recursive: true });
  fs.mkdirSync(home, { recursive: true });
  fs.symlinkSync(elsewhere, path.join(home, '.claude'));
  const token = fakeGithubToken();
  const file = path.join(elsewhere, 'projects', 'p', 's.jsonl');
  fs.writeFileSync(file, `${JSON.stringify({ command: `git push https://${token}@github.com/a/b` })}\n`);
  const targets = await discoverTargets({ home, projectProviders: [] });
  const r = cleanFiles(targets.filter((t) => t.path.endsWith('s.jsonl')), opts(path.join(root, 'v')));
  assert.ok(r.backupId, JSON.stringify(r.results));
  assert.ok(!fs.readFileSync(file, 'utf8').includes(token));
});

test('the CLI prints the backup id before the per-file lines, so an interrupted clean can be undone', async () => {
  const root = tempDir('cli-clean');
  const env = baseEnv(path.join(root, 'v'), { KEYLESS_AGENT_USER_HOME: path.join(root, 'home') });
  assert.equal((await runCli(['init'], env)).code, 0);
  const f = path.join(root, 'notes.json');
  fs.writeFileSync(f, JSON.stringify({ env: { GITHUB_TOKEN: fakeGithubToken() } }));
  fs.utimesSync(f, new Date(Date.now() - 600_000), new Date(Date.now() - 600_000));
  const r = await runCli(['clean', '--no-defaults', '--path', f, '--yes'], env);
  assert.equal(r.code, 0, r.stderr);
  const lines = r.stdout.trim().split('\n');
  assert.match(lines[0] ?? '', /^Backup .* Undo with: keyless-agent restore /);
  assert.match(lines[1] ?? '', /cleaned/);
});

test('scan also reads ~/.config locations under XDG_CONFIG_HOME', async () => {
  const home = path.join(tempDir('xdg'), 'home');
  const xdg = path.join(path.dirname(home), 'xdgconf');
  fs.mkdirSync(path.join(xdg, 'Claude'), { recursive: true });
  fs.mkdirSync(home, { recursive: true });
  fs.writeFileSync(path.join(xdg, 'Claude', 'claude_desktop_config.json'), JSON.stringify({ mcpServers: { x: { env: { GITHUB_TOKEN: fakeGithubToken() } } } }));
  const targets = await discoverTargets({ home, sources: [], projectProviders: [], xdgConfigHome: xdg });
  assert.ok(targets.some((t) => t.path === path.join(xdg, 'Claude', 'claude_desktop_config.json')));
});

test('a scan with no findings says it is not proof', async () => {
  const root = tempDir('noproof');
  const f = path.join(root, 'empty.txt');
  fs.writeFileSync(f, 'nothing\n');
  const r = await runCli(['scan', '--no-defaults', '--path', f], baseEnv(path.join(root, 'v'), { KEYLESS_AGENT_USER_HOME: root }));
  assert.equal(r.code, 0);
  assert.match(r.stdout, /not proof that no secret is there/);
});

test('lines a program appends while clean runs are kept', async () => {
  const root = tempDir('append');
  const file = path.join(root, '.zsh_history');
  const token = fakeGithubToken();
  const filler = `: 1733300000:0;ls -la ${'x'.repeat(200)}\n`.repeat(120_000);
  fs.writeFileSync(file, `: 1733300000:0;git push https://${token}@github.com/a/b\n${filler}`);
  // A shell appending one line every few milliseconds, as an interactive zsh does.
  const appender = spawn(process.execPath, ['-e', `const fs = require('fs'); let i = 0; const t = setInterval(() => { fs.appendFileSync(${JSON.stringify(file)}, 'typed-' + (++i) + '\\n'); if (i === 3000) { clearInterval(t); } }, 1)`], { stdio: 'ignore' });
  await new Promise((r) => setTimeout(r, 30));
  const r = cleanFiles([{ path: file, kind: 'history', why: 't' }], opts(path.join(root, 'v')));
  await new Promise((resolve) => appender.on('exit', resolve));
  const text = fs.readFileSync(file, 'utf8');
  assert.ok(!text.includes(token));
  const typed = text.split('\n').filter((l) => l.startsWith('typed-'));
  assert.equal(typed.length, 3000, `appended lines lost: ${3000 - typed.length} (${JSON.stringify(r.results)})`);
});

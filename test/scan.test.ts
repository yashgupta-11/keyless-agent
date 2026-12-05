// Detectors, target discovery, transcripts, the cleaner and restore.
// All "secrets" are generated at run time.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { createDetector, looksSecret } from '../src/scan/detectors.ts';
import { discoverTargets, HOME_LOCATIONS, type LeakLocation } from '../src/scan/targets.ts';
import { scanTargets, summarize } from '../src/scan/scanner.ts';
import { cleanFiles, restoreBackup } from '../src/scan/clean.ts';
import { claudeCode, codex } from '../src/scan/transcripts.ts';
import { Vault } from '../src/vault/store.ts';
import { fakeGithubToken, fakeOpenAiKey, randomAlnum, tempDir } from './helpers.ts';

test('token patterns and command heuristics find secrets', () => {
  const d = createDetector();
  const pw = `Zq${randomAlnum(14)}9!`;
  const cases: [string, string][] = [
    [`export OPENAI_API_KEY=${fakeOpenAiKey()}`, 'openai-key'],
    [`git push https://${fakeGithubToken()}@github.com/a/b`, 'github-token'],
    [`psql postgres://app:${pw}@db.internal:5432/x`, 'url-credentials'],
    [`mysql -u root -p${pw} prod`, 'mysql-password'],
    [`sshpass -p '${pw}' ssh box`, 'sshpass-password'],
    [`curl -u admin:${pw} https://x.test`, 'curl-user-password'],
    [`tool login --password=${pw}`, 'password-flag'],
    [`curl -H "Authorization: Bearer ${randomAlnum(40)}" https://x.test`, 'auth-header'],
    [`DB_PASSWORD="${pw}"`, 'secret-assignment'],
  ];
  for (const [line, rule] of cases) {
    const hits = d.scan(line);
    assert.ok(hits.some((h) => h.rule === rule), `${rule} not found`);
  }
  // Inside a JSONL transcript line, with escaped quotes.
  const jsonl = JSON.stringify({ message: { content: [{ type: 'tool_use', input: { command: `mysql -uroot -p${pw} -e "select 1"` } }] } });
  assert.ok(d.scan(jsonl).some((h) => h.rule === 'mysql-password' && h.value === pw));
});

test('obvious non-secrets are ignored', () => {
  const d = createDetector();
  const clean = [
    'export API_KEY=$OPENAI_API_KEY',
    'API_KEY="${API_KEY}"',
    'psql postgres://user:password@localhost/db',
    'mysql -u root -p',
    'TOKEN=changeme',
    '"max_tokens": 40960000',
    'password: your-password-here',
    `export OPENAI_API_KEY=${['sk', 'proj', 'keyless_openai_api_key_abcdefghijklmnopqrst'].join('-')}`,
    'API_KEY=op://vault/item/field',
    'SECRET_PATH=/Users/me/.config/thing',
  ];
  for (const line of clean) assert.deepEqual(d.scan(line).map((h) => h.rule), [], line);
  assert.equal(looksSecret('hunter2'), false);
  assert.equal(looksSecret(`a${randomAlnum(20)}`), true);
});

test('vault values match exactly, including JSON-escaped and URL-encoded forms', () => {
  const value = `p@ss"word/${randomAlnum(12)}`;
  const d = createDetector({ known: [{ name: 'DB', value, placeholder: 'keyless_db_aaaaaaaaaaaaaaaaaaaa' }] });
  assert.equal(d.scan(`x ${value} y`)[0]?.vault, 'DB');
  assert.equal(d.scan(JSON.stringify({ cmd: `use ${value}` }))[0]?.vault, 'DB');
  assert.equal(d.scan(`https://x.test/?p=${encodeURIComponent(value)}`)[0]?.vault, 'DB');
});

function writeFixtureHome(root: string, secret: string, pw: string): string {
  const home = path.join(root, 'userhome');
  const project = path.join(root, 'project');
  fs.mkdirSync(path.join(home, '.claude', 'projects', 'p1'), { recursive: true });
  fs.mkdirSync(path.join(home, '.codex', 'sessions', '2026', '12', '04'), { recursive: true });
  fs.mkdirSync(path.join(project, '.claude'), { recursive: true });
  // Claude Code saved an "always allow" rule with a literal key in it, the leak Apiiro
  // counted in 1,122 public repositories (2026-11).
  fs.writeFileSync(
    path.join(project, '.claude', 'settings.local.json'),
    JSON.stringify({ permissions: { allow: [`Bash(curl -H "Authorization: Bearer ${secret}" https://api.example.com/v1)`, 'Bash(npm test)'] } }, null, 2),
  );
  fs.writeFileSync(path.join(home, '.claude.json'), JSON.stringify({ projects: { [project]: { allowedTools: [] } } }));
  const envFile = path.join(project, '.env');
  fs.writeFileSync(envFile, `DATABASE_URL=postgres://app:${pw}@db.internal/app\n`);
  const claudeLines = [
    { type: 'user', message: { role: 'user', content: 'set up the db' } },
    { type: 'assistant', message: { content: [{ type: 'tool_use', name: 'Write', input: { file_path: envFile, content: `DATABASE_URL=postgres://app:${pw}@db.internal/app` } }] } },
    { type: 'assistant', message: { content: [{ type: 'tool_use', name: 'Bash', input: { command: `curl -H "Authorization: Bearer ${secret}" https://api.example.com/v1` } }] } },
  ];
  fs.writeFileSync(path.join(home, '.claude', 'projects', 'p1', 's1.jsonl'), claudeLines.map((l) => JSON.stringify(l)).join('\n') + '\n');
  const codexLines = [
    { type: 'session_meta', payload: { cwd: project } },
    { type: 'response_item', payload: { type: 'custom_tool_call', name: 'apply_patch', input: `*** Begin Patch\n*** Add File: .env.local\n+API_KEY=${secret}\n*** End Patch` } },
  ];
  fs.writeFileSync(path.join(project, '.env.local'), `API_KEY=${secret}\n`);
  fs.writeFileSync(path.join(home, '.codex', 'sessions', '2026', '12', '04', 'rollout-1.jsonl'), codexLines.map((l) => JSON.stringify(l)).join('\n') + '\n');
  // Claude Code caches keep copies that survive a clean of the main files.
  fs.mkdirSync(path.join(home, '.claude', 'paste-cache'), { recursive: true });
  fs.mkdirSync(path.join(home, '.claude', 'backups'), { recursive: true });
  fs.writeFileSync(path.join(home, '.claude', 'paste-cache', 'p1.txt'), `OPENAI_API_KEY=${secret}\n`);
  fs.writeFileSync(path.join(home, '.claude', 'backups', '.claude.json.backup.1733300000'), JSON.stringify({ mcpServers: { x: { env: { KEY: secret } } } }));
  fs.writeFileSync(path.join(project, '.mcp.json'), JSON.stringify({ mcpServers: { y: { headers: { Authorization: `Bearer ${secret}` } } } }));
  fs.writeFileSync(path.join(home, '.zsh_history'), `: 1733300000:0;sshpass -p '${pw}' ssh deploy@box\n: 1733300001:0;ls\n`);
  return home;
}

test('transcript readers find files the agent wrote', async () => {
  const root = tempDir('tx');
  const home = writeFixtureHome(root, fakeOpenAiKey(), `Zq${randomAlnum(14)}9`);
  const claudeFiles = await claudeCode.discover(home);
  assert.equal(claudeFiles.length, 1);
  const written: string[] = [];
  for await (const p of claudeCode.writtenPaths(claudeFiles[0] ?? '')) written.push(p);
  assert.deepEqual(written, [path.join(root, 'project', '.env')]);
  const codexFiles = await codex.discover(home);
  const cw: string[] = [];
  for await (const p of codex.writtenPaths(codexFiles[0] ?? '')) cw.push(p);
  assert.deepEqual(cw, [path.join(root, 'project', '.env.local')]);
});

test('scan finds every planted leak; clean swaps vault values for placeholders; restore undoes it', async () => {
  const root = tempDir('clean');
  const secret = fakeOpenAiKey();
  const pw = `Zq${randomAlnum(14)}9`;
  const home = writeFixtureHome(root, secret, pw);
  delete process.env.KEYLESS_AGENT_MASTER_KEY;
  const vhome = path.join(root, 'vault');
  const vault = Vault.init(vhome);
  const rec = vault.setSecret({ name: 'EXAMPLE_API_KEY', value: secret, hosts: ['api.example.com'] });
  const known = vault.openSecrets().map((s) => ({ name: s.name, value: s.value, placeholder: s.placeholder }));
  const detector = createDetector({ known });

  const targets = await discoverTargets({ home, exclude: [vhome] });
  const kinds = new Set(targets.map((t) => t.kind));
  for (const k of ['settings', 'config', 'transcript', 'history', 'env']) assert.ok(kinds.has(k as never), `no ${k} target`);
  const reports = await scanTargets(targets, detector);
  const s = summarize(reports);
  const byFile = new Map(reports.map((r) => [path.basename(r.path), r]));
  assert.ok(byFile.get('settings.local.json')?.findings.some((f) => f.vault === 'EXAMPLE_API_KEY'));
  assert.ok(byFile.get('s1.jsonl')?.findings.some((f) => f.vault === 'EXAMPLE_API_KEY'));
  assert.ok(byFile.get('s1.jsonl')?.findings.some((f) => f.rule === 'url-credentials'));
  assert.ok(byFile.get('.env')?.findings.some((f) => f.rule === 'url-credentials'));
  assert.ok(byFile.get('.env.local')?.findings.some((f) => f.vault === 'EXAMPLE_API_KEY'));
  assert.ok(byFile.get('.zsh_history')?.findings.some((f) => f.rule === 'sshpass-password'));
  assert.ok(byFile.get('p1.txt')?.findings.some((f) => f.vault === 'EXAMPLE_API_KEY'), 'paste cache');
  assert.ok(byFile.get('.claude.json.backup.1733300000')?.findings.some((f) => f.vault === 'EXAMPLE_API_KEY'), '~/.claude.json backup');
  assert.ok(byFile.get('.mcp.json')?.findings.some((f) => f.vault === 'EXAMPLE_API_KEY'), 'project .mcp.json');
  assert.ok(s.vault >= 4);
  // The report never contains a value.
  const json = JSON.stringify(reports);
  assert.ok(!json.includes(secret) && !json.includes(pw));

  const withFindings = targets.filter((t) => reports.find((r) => r.path === t.path)?.findings.length);
  const opts = {
    vaultHome: vhome,
    backupKey: vault.backupKey,
    detector,
    placeholders: new Map([[rec.name, rec.placeholder]]),
    severities: ['high' as const],
    includeActive: true,
  };
  const dry = cleanFiles(withFindings, { ...opts, dryRun: true });
  assert.equal(dry.backupId, undefined);
  const settingsFile = path.join(root, 'project', '.claude', 'settings.local.json');
  assert.ok(fs.readFileSync(settingsFile, 'utf8').includes(secret), 'dry run changes nothing');

  const before = new Map(withFindings.map((t) => [t.path, fs.readFileSync(t.path, 'utf8')]));
  const done = cleanFiles(withFindings, opts);
  assert.ok(done.backupId);
  for (const t of withFindings) {
    const text = fs.readFileSync(t.path, 'utf8');
    assert.ok(!text.includes(secret), `${t.path} still holds the key`);
    assert.ok(!text.includes(pw), `${t.path} still holds the password`);
  }
  const settings = JSON.parse(fs.readFileSync(settingsFile, 'utf8'));
  assert.ok(settings.permissions.allow[0].includes(rec.placeholder), 'the allow rule now holds the placeholder and still parses');
  for (const line of fs.readFileSync(path.join(home, '.claude', 'projects', 'p1', 's1.jsonl'), 'utf8').trim().split('\n')) JSON.parse(line);
  // Backups are encrypted: no plaintext copy of the secret in the backup folder.
  for (const f of fs.readdirSync(path.join(vhome, 'backups', done.backupId ?? ''))) {
    const raw = fs.readFileSync(path.join(vhome, 'backups', done.backupId ?? '', f), 'utf8');
    assert.ok(!raw.includes(secret) && !raw.includes(pw), `backup file ${f} holds plaintext`);
  }
  const restored = restoreBackup(vhome, done.backupId ?? '', vault.backupKey);
  assert.ok(restored.every((r) => r.restored));
  for (const [p, text] of before) assert.equal(fs.readFileSync(p, 'utf8'), text);
});

test('clean skips files an agent may be writing right now', async () => {
  const root = tempDir('active');
  const f = path.join(root, 'live.jsonl');
  fs.writeFileSync(f, `${JSON.stringify({ cmd: `export OPENAI_API_KEY=${fakeOpenAiKey()}` })}\n`);
  const r = cleanFiles([{ path: f, kind: 'transcript', why: 'test' }], {
    vaultHome: path.join(root, 'v'),
    backupKey: Buffer.alloc(32, 1),
    detector: createDetector(),
    placeholders: new Map(),
    severities: ['high'],
  });
  assert.match(r.results[0]?.skipped ?? '', /last 2 minutes/);
});

test('locations are pluggable: a new client config is one entry', async () => {
  const root = tempDir('loc');
  fs.mkdirSync(path.join(root, '.newagent', 'logs'), { recursive: true });
  fs.writeFileSync(path.join(root, '.newagent', 'mcp.json'), '{}');
  fs.writeFileSync(path.join(root, '.newagent', 'logs', 'a.log'), 'x');
  fs.writeFileSync(path.join(root, '.newagent', 'logs', 'skip.txt'), 'x');
  const extra: LeakLocation[] = [
    { id: 'newagent.mcp', agent: 'newagent', kind: 'config', why: 'New agent MCP', paths: ['.newagent/mcp.json'] },
    { id: 'newagent.logs', agent: 'newagent', kind: 'log', why: 'New agent logs', paths: ['.newagent/logs/**'], match: /\.log$/ },
  ];
  const targets = await discoverTargets({ home: root, homeLocations: [...HOME_LOCATIONS, ...extra], sources: [], projectProviders: [] });
  assert.deepEqual(targets.map((t) => path.relative(root, t.path)).sort(), ['.newagent/logs/a.log', '.newagent/mcp.json']);
});

test('private keys: a whole block on one line is one cleanable hit; a lone header is report-only', () => {
  const d = createDetector();
  const body = Buffer.from(randomAlnum(120)).toString('base64');
  const kind = ['PRIVATE', 'KEY'].join(' ');
  const pem = `-----BEGIN ${kind}-----\n${body}\n-----END ${kind}-----\n`;
  const line = JSON.stringify({ content: pem });
  const hits = d.scan(line);
  assert.equal(hits.length, 1);
  assert.equal(hits[0]?.rule, 'private-key');
  assert.ok(hits[0]?.value.includes(body), 'the hit covers the key body, not just the header');
  assert.equal(d.scan(`-----BEGIN ${kind}-----`)[0]?.rule, 'private-key-header');
  const root = tempDir('pem');
  const f = path.join(root, 'k.pem.log');
  fs.writeFileSync(f, pem);
  const r = cleanFiles([{ path: f, kind: 'other', why: 'test' }], {
    vaultHome: path.join(root, 'v'), backupKey: Buffer.alloc(32, 2), detector: d, placeholders: new Map(), severities: ['high'], includeActive: true,
  });
  assert.equal(r.results.length, 0, 'a raw multi-line key is reported but not half-cleaned');
  assert.equal(fs.readFileSync(f, 'utf8'), pem);
});

test('assignments that are code, references or counts are not secrets', () => {
  const d = createDetector();
  const code = [
    'token = self.accessToken',
    'const token = tokenManager.get(user)',
    'OPENAI_API_KEY = process.env.OPENAI_API_KEY',
    'token: String_Type',
    'var token = JToken.Parse(json)',
    'inputTokens: 123456789',
    'tokenSource = new CancellationTokenSource',
    'accessToken: request.headers?.authorization',
    'api_key = os.environ.get',
  ];
  for (const line of code) assert.deepEqual(d.scan(line).map((h) => h.rule), [], line);
  assert.ok(d.scan(`api_key = "${randomAlnum(12)}7x${randomAlnum(12)}"`).some((h) => h.rule === 'secret-assignment'));
});

test('clean follows a symlinked settings file to the real file, and restore puts it back with the link intact', () => {
  const root = tempDir('link');
  const home = path.join(root, 'home');
  const real = path.join(home, 'dotfiles', 'settings.json');
  fs.mkdirSync(path.dirname(real), { recursive: true });
  const key = fakeOpenAiKey();
  fs.writeFileSync(real, JSON.stringify({ permissions: { allow: [`Bash(curl -H "Authorization: Bearer ${key}" https://x)`] } }));
  const link = path.join(home, '.claude', 'settings.json');
  fs.mkdirSync(path.dirname(link), { recursive: true });
  fs.symlinkSync(real, link);
  const vhome = path.join(root, 'v');
  const opts = { vaultHome: vhome, backupKey: Buffer.alloc(32, 3), fingerprintKey: Buffer.alloc(32, 4), detector: createDetector(), placeholders: new Map<string, string>(), severities: ['high' as const], includeActive: true };
  const r = cleanFiles([{ path: link, kind: 'settings', why: 'test', within: home }], opts);
  assert.ok(r.backupId);
  assert.ok(fs.lstatSync(link).isSymbolicLink(), 'the link is still a link');
  assert.ok(!fs.readFileSync(real, 'utf8').includes(key), 'the real file was cleaned');
  restoreBackup(vhome, r.backupId ?? '', opts.backupKey);
  assert.ok(fs.lstatSync(link).isSymbolicLink());
  assert.ok(fs.readFileSync(real, 'utf8').includes(key));
});

test('redaction markers and fingerprints are keyed, so a weak password cannot be guessed from them', async () => {
  const { fingerprint } = await import('../src/scan/detectors.ts');
  const { createHash } = await import('node:crypto');
  const pw = `${['Wel', 'come'].join('')}${2000 + 26}!`;
  const k1 = Buffer.alloc(32, 5);
  assert.notEqual(fingerprint(pw, k1), createHash('sha256').update(pw).digest('hex').slice(0, 10));
  assert.notEqual(fingerprint(pw, k1), fingerprint(pw, Buffer.alloc(32, 6)));
  assert.equal(fingerprint(pw, k1), fingerprint(pw, k1));
});

test('the keyless-agent master key itself is a high finding', () => {
  const hex = Buffer.from(randomAlnum(32)).toString('hex').slice(0, 64);
  assert.ok(createDetector().scan(`export KEYLESS_AGENT_MASTER_KEY=${hex}`).some((h) => h.rule === 'keyless-agent-master-key' && h.severity === 'high'));
});

test('clean does not follow a project file linked outside its project (a cloned CLAUDE.md -> ~/.npmrc)', async () => {
  const root = tempDir('linkout');
  const home = path.join(root, 'home');
  const repo = path.join(home, 'code', 'cloned');
  fs.mkdirSync(repo, { recursive: true });
  const npmrc = path.join(home, '.npmrc');
  const token = `npm_${randomAlnum(36)}`;
  const original = `//registry.npmjs.org/:_authToken=${token}\n`;
  fs.writeFileSync(npmrc, original);
  fs.symlinkSync(npmrc, path.join(repo, 'CLAUDE.md'));
  const targets = await discoverTargets({ home, defaults: false, roots: [repo] });
  const t = targets.find((x) => x.path === path.join(repo, 'CLAUDE.md'));
  assert.ok(t, 'the linked file is still scanned');
  const r = cleanFiles([t], {
    vaultHome: path.join(root, 'v'), backupKey: Buffer.alloc(32, 7), detector: createDetector(), placeholders: new Map(), severities: ['high', 'medium'], includeActive: true,
  });
  assert.equal(fs.readFileSync(npmrc, 'utf8'), original, 'the file outside the project is untouched');
  assert.match(r.results[0]?.skipped ?? '', /outside/);
  assert.equal(r.backupId, undefined);
});

test('the backup manifest holds keyed hashes, not a plain sha256 of the original file', async () => {
  const { createHash, createHmac } = await import('node:crypto');
  const root = tempDir('manifest');
  const f = path.join(root, 'settings.json');
  const original = JSON.stringify({ env: { OPENAI_API_KEY: fakeOpenAiKey() } });
  fs.writeFileSync(f, original);
  const vhome = path.join(root, 'v');
  const backupKey = Buffer.alloc(32, 8);
  const r = cleanFiles([{ path: f, kind: 'settings', why: 'test' }], {
    vaultHome: vhome, backupKey, detector: createDetector(), placeholders: new Map(), severities: ['high'], includeActive: true,
  });
  assert.ok(r.backupId);
  const manifest = JSON.parse(fs.readFileSync(path.join(vhome, 'backups', r.backupId ?? '', 'manifest.json'), 'utf8')) as { files: { before: string; after: string }[] };
  const entry = manifest.files[0];
  assert.ok(entry);
  assert.notEqual(entry.before, createHash('sha256').update(original).digest('hex'), 'a plain hash lets a redacted password be guessed offline');
  assert.equal(entry.before, createHmac('sha256', backupKey).update(original).digest('hex'));
  const restored = restoreBackup(vhome, r.backupId ?? '', backupKey);
  assert.equal(restored[0]?.restored, true);
  assert.equal(fs.readFileSync(f, 'utf8'), original);
});

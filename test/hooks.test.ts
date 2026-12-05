import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { decide } from '../src/hooks/guard.ts';
import { checkStaged, isAgentFile } from '../src/hooks/precommit.ts';
import { baseEnv, binShim, fakeOpenAiKey, randomAlnum, runCli, tempDir } from './helpers.ts';

test('guard denies a Bash command with a literal key and allows one using the variable', () => {
  const key = fakeOpenAiKey();
  const bad = decide({ hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command: `curl -H "Authorization: Bearer ${key}" https://api.openai.com` } }, []);
  assert.equal(bad.block, true);
  const out = JSON.stringify(bad.output);
  assert.ok(out.includes('"permissionDecision":"deny"'));
  assert.ok(!out.includes(key), 'the reason never repeats the value');
  const good = decide({ hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command: 'keyless-agent run -- curl -H "Authorization: Bearer $OPENAI_API_KEY" https://api.openai.com' } }, []);
  assert.equal(good.block, false);
});

test('guard catches vault values in file writes and pasted prompts', () => {
  const value = `vault-${randomAlnum(24)}`;
  const known = [{ name: 'STRIPE_KEY', value, placeholder: 'keyless_stripe_key_aaaaaaaaaaaaaaaaaaaa', env: 'STRIPE_KEY' }];
  const write = decide({ hook_event_name: 'PreToolUse', tool_name: 'Write', tool_input: { file_path: '/x/.env', content: `STRIPE=${value}` } }, known);
  assert.equal(write.block, true);
  assert.ok(JSON.stringify(write.output).includes('$STRIPE_KEY'));
  const prompt = decide({ hook_event_name: 'UserPromptSubmit', prompt: `here is my key ${value}` }, known);
  assert.equal(prompt.block, true);
  assert.equal((prompt.output as { decision: string }).decision, 'block');
});

test('agent file paths', () => {
  for (const p of ['.claude/settings.local.json', 'a/.codex/config.toml', '.mcp.json', '.env', '.env.production', 'x/AGENTS.md', '.claude/projects/p/s.jsonl', '.vscode/mcp.json']) assert.ok(isAgentFile(p), p);
  // A *.jsonl outside agent folders is a data file as often as a transcript: high rules only (see below).
  for (const p of ['src/index.ts', 'README.md', 'env.ts', '.envrc.md', 'logs/s.jsonl']) assert.ok(!isAgentFile(p), p);
});

test('pre-commit hook refuses agent files with secrets and vault values anywhere', async () => {
  const root = tempDir('git');
  const repo = path.join(root, 'repo');
  fs.mkdirSync(path.join(repo, '.claude'), { recursive: true });
  const git = (...args: string[]) => execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t', ...args], { cwd: repo, stdio: 'pipe' });
  git('init', '-q', '-b', 'main');
  const env = baseEnv(path.join(root, 'vault'), { KEYLESS_AGENT_MASTER_KEY: 'cd'.repeat(32) });
  // The hook calls the bin by name, as it does after a global install.
  env.PATH = `${binShim(root)}:${env.PATH}`;
  assert.equal((await runCli(['init'], env)).code, 0);
  const vaultValue = `vv-${randomAlnum(30)}`;
  assert.equal((await runCli(['secret', 'add', 'SERVICE_KEY', '--host', 'api.service.test'], env, vaultValue)).code, 0);
  assert.equal((await runCli(['hooks', 'git', '--repo', repo], env)).code, 0);
  const hook = fs.readFileSync(path.join(repo, '.git', 'hooks', 'pre-commit'), 'utf8');
  assert.ok(hook.includes('precommit'));

  const commit = () => {
    try {
      execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t', 'commit', '-q', '-m', 'x'], { cwd: repo, stdio: 'pipe', env: { ...process.env, ...env } });
      return { ok: true, err: '' };
    } catch (e) {
      return { ok: false, err: String((e as { stderr?: Buffer }).stderr ?? '') };
    }
  };
  // 1. An "always allow" rule with a literal key: refused, and the message has no value.
  const key = fakeOpenAiKey();
  fs.writeFileSync(path.join(repo, '.claude', 'settings.local.json'), JSON.stringify({ permissions: { allow: [`Bash(curl -H "Authorization: Bearer ${key}" https://x)`] } }));
  git('add', '-f', '--', '.claude/settings.local.json', ...(fs.existsSync(path.join(repo, 'app.js')) ? ['app.js'] : []));
  let r = commit();
  assert.equal(r.ok, false);
  assert.match(r.err, /settings\.local\.json:1/);
  assert.ok(!r.err.includes(key));
  // 2. A vault value in an ordinary source file: refused.
  fs.writeFileSync(path.join(repo, '.claude', 'settings.local.json'), '{}');
  fs.writeFileSync(path.join(repo, 'app.js'), `const k = "${vaultValue}";\n`);
  git('add', '-f', '--', '.claude/settings.local.json', ...(fs.existsSync(path.join(repo, 'app.js')) ? ['app.js'] : []));
  r = commit();
  assert.equal(r.ok, false);
  assert.match(r.err, /app\.js:1\s+vault:SERVICE_KEY/);
  // 3. Clean files: allowed.
  fs.writeFileSync(path.join(repo, 'app.js'), 'const k = process.env.SERVICE_KEY;\n');
  git('add', '-f', '--', '.claude/settings.local.json', ...(fs.existsSync(path.join(repo, 'app.js')) ? ['app.js'] : []));
  assert.equal(commit().ok, true);
});

test('hooks claude writes the bin-name preset into settings.local.json and replaces an older entry', async () => {
  const root = tempDir('preset');
  const env = baseEnv(path.join(root, 'vault'));
  env.PATH = `${binShim(root)}:${env.PATH}`;
  // An older entry with an absolute path (as earlier builds wrote) and an unrelated hook that
  // merely mentions the word in its command: the first is replaced, the second kept.
  fs.mkdirSync(path.join(root, '.claude'), { recursive: true });
  const stale = '"/old/node" "/old/lib/node_modules/keyless-agent/dist/cli.js" guard';
  const unrelated = 'echo keyless-agent is installed';
  fs.writeFileSync(path.join(root, '.claude', 'settings.local.json'), JSON.stringify({
    permissions: { allow: ['Bash(npm test)'] },
    hooks: { PreToolUse: [{ matcher: 'Bash', hooks: [{ type: 'command', command: stale }] }, { matcher: 'Bash', hooks: [{ type: 'command', command: unrelated }] }] },
  }));
  const r = await runCli(['hooks', 'claude', '--project', root], env);
  assert.equal(r.code, 0, r.stderr);
  assert.ok(!fs.existsSync(path.join(root, '.claude', 'settings.json')), 'the shared, committed settings file is not touched');
  const settings = JSON.parse(fs.readFileSync(path.join(root, '.claude', 'settings.local.json'), 'utf8'));
  const commands = (settings.hooks.PreToolUse as { matcher: string; hooks: { command: string }[] }[]).flatMap((e) => e.hooks.map((h) => h.command));
  assert.deepEqual(commands.sort(), ['echo keyless-agent is installed', 'keyless-agent guard']);
  const ours = (settings.hooks.PreToolUse as { matcher: string; hooks: { command: string }[] }[]).find((e) => e.hooks[0]?.command === 'keyless-agent guard');
  assert.match(ours?.matcher ?? '', /WebFetch/);
  assert.match(ours?.matcher ?? '', /mcp__/);
  assert.deepEqual(settings.permissions.allow, ['Bash(npm test)'], 'other settings are kept');
  assert.ok(!JSON.stringify(settings).includes(root), 'no path of this machine in the settings');
  // The preset's command really works as a hook: a literal key is denied.
  const out = execFileSync('sh', ['-c', 'keyless-agent guard'], {
    input: JSON.stringify({ hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command: `echo ${fakeOpenAiKey()}` } }),
    env: { ...process.env, ...env },
  }).toString();
  assert.ok(out.includes('"permissionDecision":"deny"'));
  // Running it twice does not duplicate the hooks.
  await runCli(['hooks', 'claude', '--project', root], env);
  const again = JSON.parse(fs.readFileSync(path.join(root, '.claude', 'settings.local.json'), 'utf8'));
  assert.equal(again.hooks.PreToolUse.length, 2);
  assert.equal(again.hooks.UserPromptSubmit.length, 1);
});

test('the git hook calls the bin by name and refuses the commit when the bin is missing', async () => {
  const root = tempDir('githook');
  const repo = path.join(root, 'repo');
  fs.mkdirSync(repo, { recursive: true });
  execFileSync('git', ['init', '-q', '-b', 'main'], { cwd: repo });
  const env = baseEnv(path.join(root, 'vault'));
  assert.equal((await runCli(['hooks', 'git', '--repo', repo], env)).code, 0);
  const hook = fs.readFileSync(path.join(repo, '.git', 'hooks', 'pre-commit'), 'utf8');
  assert.match(hook, /exec keyless-agent precommit/);
  assert.ok(!hook.includes(process.execPath) && !hook.includes(root.split(path.sep).slice(0, 3).join(path.sep) + path.sep + 'x'), 'no absolute path to Node or the package');
  fs.writeFileSync(path.join(repo, 'a.txt'), 'x');
  execFileSync('git', ['add', 'a.txt'], { cwd: repo });
  let refused = false;
  try {
    execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t', 'commit', '-q', '-m', 'x'], { cwd: repo, stdio: 'pipe', env: { PATH: '/usr/bin:/bin', HOME: root } });
  } catch (e) {
    refused = true;
    assert.match(String((e as { stderr?: Buffer }).stderr ?? ''), /not on PATH/);
  }
  assert.ok(refused, 'a hook that cannot run its check fails closed');
});

test('guard and the high rules catch common provider keys and long values under key names', () => {
  const hex = (n: number) => [...Array(n)].map(() => '0123456789abcdef'[Math.floor(Math.random() * 16)]).join('');
  const b64ish = (n: number) => randomAlnum(n - 2) + '/+';
  const cases = [
    `export OPENROUTER_API_KEY=${['sk', 'or', 'v1', hex(64)].join('-')}`,
    `export GROQ_API_KEY=${['gsk', randomAlnum(52)].join('_')}`,
    `export XAI_API_KEY=${['xai', randomAlnum(80)].join('-')}`,
    `export DEEPSEEK_API_KEY=${['sk', hex(32)].join('-')}`,
    `aws configure set aws_secret_access_key ${b64ish(40)}`,
    `export AWS_SECRET_ACCESS_KEY=${b64ish(40)}`,
    `export SOME_SERVICE_TOKEN=${randomAlnum(40)}`,
  ];
  for (const command of cases) {
    const d = decide({ hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command } }, []);
    assert.equal(d.block, true, command.split('=')[0]);
  }
  const fetch = decide({ hook_event_name: 'PreToolUse', tool_name: 'WebFetch', tool_input: { url: `https://x.test/?key=${fakeOpenAiKey()}` } }, []);
  assert.equal(fetch.block, true, 'a web fetch URL with a key');
  for (const ok of ['export TOKEN_COUNT=12345678901234567890123456789012345', 'export CACHE_KEY_PREFIX=build']) {
    assert.equal(decide({ hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command: ok } }, []).block, false, ok);
  }
});

test('pre-commit lets public-by-design values through and still refuses secrets beside them', async () => {
  const root = tempDir('public');
  const repo = path.join(root, 'repo');
  fs.mkdirSync(repo, { recursive: true });
  const git = (...args: string[]) => execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t', ...args], { cwd: repo, stdio: 'pipe' });
  git('init', '-q', '-b', 'main');
  const b64u = (o: unknown) => Buffer.from(JSON.stringify(o)).toString('base64url');
  const jwt = (role: string) => [b64u({ alg: 'HS256', typ: 'JWT' }), b64u({ iss: 'supabase', role, ref: randomAlnum(20) }), randomAlnum(43)].join('.');
  fs.writeFileSync(path.join(repo, '.env.production'), `NEXT_PUBLIC_SUPABASE_ANON_KEY=${jwt('anon')}
VITE_PUBLIC_SEARCH_KEY=${randomAlnum(32)}
SUPABASE_ANON=${jwt('anon')}
`);
  git('add', '-f', '.env.production');
  assert.deepEqual(checkStaged(repo, []), [], 'public keys are not refused');
  fs.writeFileSync(path.join(repo, '.env.production'), `NEXT_PUBLIC_SUPABASE_ANON_KEY=${jwt('anon')}
SUPABASE_SERVICE_KEY=${jwt('service_role')}
`);
  git('add', '-f', '.env.production');
  assert.deepEqual(checkStaged(repo, []).map((f) => f.rule), ['jwt'], 'a service-role JWT is still refused');
  // A data file: medium heuristics stay quiet, a real token format does not.
  fs.writeFileSync(path.join(repo, 'events.jsonl'), `${JSON.stringify({ password: `Zq${randomAlnum(14)}9!` })}
`);
  git('add', '-f', 'events.jsonl');
  assert.ok(!checkStaged(repo, []).some((f) => f.file === 'events.jsonl'), 'no medium heuristics on a data file');
  fs.writeFileSync(path.join(repo, 'events.jsonl'), `${JSON.stringify({ note: `token ${fakeOpenAiKey()}` })}
`);
  git('add', '-f', 'events.jsonl');
  assert.ok(checkStaged(repo, []).some((f) => f.file === 'events.jsonl' && f.rule === 'openai-key'));
});

test('a guard that cannot check asks the user about a tool call and warns on a prompt, never silently allows', async () => {
  const root = tempDir('guardfail');
  const env = baseEnv(path.join(root, 'vault'));
  assert.equal((await runCli(['init'], env)).code, 0);
  // A vault the guard cannot open: its integrity check fails.
  const file = path.join(root, 'vault', 'vault.json');
  fs.writeFileSync(file, fs.readFileSync(file, 'utf8').replace('"agents"', '"agents" '));
  const data = JSON.parse(fs.readFileSync(file, 'utf8'));
  data.agents.push({ name: 'x', allow: [], createdAt: 'now' });
  fs.writeFileSync(file, JSON.stringify(data));
  const tool = await runCli(['guard'], env, JSON.stringify({ hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command: 'ls' } }));
  assert.equal(tool.code, 0);
  const t = JSON.parse(tool.stdout);
  assert.equal(t.hookSpecificOutput.permissionDecision, 'ask');
  assert.match(t.hookSpecificOutput.permissionDecisionReason, /could not check/);
  const prompt = await runCli(['guard'], env, JSON.stringify({ hook_event_name: 'UserPromptSubmit', prompt: 'hi' }));
  const pr = JSON.parse(prompt.stdout);
  assert.equal(pr.decision, undefined, 'a prompt is not blocked by a lasting error');
  assert.match(pr.systemMessage, /could not check/);
  const garbage = await runCli(['guard'], env, '{not json');
  assert.equal(JSON.parse(garbage.stdout).hookSpecificOutput.permissionDecision, 'ask');
});

test('a vault that exists but cannot be read is "cannot check" for the guard, not a silent pass', async () => {
  const root = tempDir('guardmode');
  const env = baseEnv(path.join(root, 'vault'));
  assert.equal((await runCli(['init'], env)).code, 0);
  const value = `cv-${randomAlnum(30)}`;
  assert.equal((await runCli(['secret', 'add', 'CUSTOM_KEY', '--host', 'a.test'], env, `${value}\n`)).code, 0);
  const file = path.join(root, 'vault', 'vault.json');
  const call = JSON.stringify({ hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command: `curl -H "X: ${value}" https://a.test` } });
  const control = JSON.parse((await runCli(['guard'], env, call)).stdout);
  assert.equal(control.hookSpecificOutput.permissionDecision, 'deny', 'control: readable vault, the value is denied');
  fs.chmodSync(file, 0o000);
  try {
    const out = JSON.parse((await runCli(['guard'], env, call)).stdout);
    assert.equal(out.hookSpecificOutput.permissionDecision, 'ask');
    assert.match(out.hookSpecificOutput.permissionDecisionReason, /cannot read the vault/);
    const prompt = JSON.parse((await runCli(['guard'], env, JSON.stringify({ hook_event_name: 'UserPromptSubmit', prompt: value }))).stdout);
    assert.match(prompt.systemMessage, /could not check/);
  } finally {
    fs.chmodSync(file, 0o600);
  }
});

test('a second hooks git --force keeps the first saved original', async () => {
  const root = tempDir('hookforce');
  const repo = path.join(root, 'repo');
  fs.mkdirSync(repo, { recursive: true });
  execFileSync('git', ['init', '-q', '-b', 'main'], { cwd: repo });
  const hook = path.join(repo, '.git', 'hooks', 'pre-commit');
  fs.writeFileSync(hook, '#!/bin/sh\n# the user own hook\n', { mode: 0o755 });
  const env = baseEnv(path.join(root, 'vault'));
  assert.equal((await runCli(['hooks', 'git', '--repo', repo, '--force'], env)).code, 0);
  fs.writeFileSync(hook, '#!/bin/sh\n# another tool wrote this\n', { mode: 0o755 });
  const r = await runCli(['hooks', 'git', '--repo', repo, '--force'], env);
  assert.equal(r.code, 0);
  assert.match(fs.readFileSync(`${hook}.before-keyless-agent`, 'utf8'), /the user own hook/);
  assert.match(fs.readFileSync(`${hook}.before-keyless-agent.2`, 'utf8'), /another tool wrote this/);
  assert.match(r.stdout, /before-keyless-agent\.2/);
});

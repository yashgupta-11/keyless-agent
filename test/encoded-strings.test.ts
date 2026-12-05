// Property: a token placed anywhere in text that is then nested and escaped in JSON
// (as transcripts, pretty-printed settings, saved allow rules and tool inputs hold it)
// is reported by scan, refused by the guard, removed by clean in every form, and the
// file still parses afterwards. Cases are generated from a fixed seed; every token is
// built at run time.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { createDetector, decodeQuoted, shellEscaped, shellView } from '../src/scan/detectors.ts';
import { scanTargets } from '../src/scan/scanner.ts';
import { cleanFiles } from '../src/scan/clean.ts';
import { decide } from '../src/hooks/guard.ts';
import { tempDir } from './helpers.ts';

// A linear congruential generator's low bits repeat with a short period, so the pick
// comes from the high bits (taking `seed % n` made almost every case the same).
let seed = 20261205;
const rnd = (n: number) => {
  seed = (seed * 1103515245 + 12345) % 2147483648;
  return Math.floor((seed / 2147483648) * n);
};
const pick = <T>(xs: T[]): T => xs[rnd(xs.length)] as T;
const ALNUM = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
const UPPER = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
const chars = (set: string, n: number) => Array.from({ length: n }, () => set[rnd(set.length)]).join('');

const TOKENS: [string, () => string][] = [
  ['github-token', () => ['gh', 'p_', chars(ALNUM, 36)].join('')],
  ['gitlab-token', () => ['glpat', chars(ALNUM, 20)].join('-')],
  ['stripe-key', () => ['sk', 'live', chars(ALNUM, 24)].join('_')],
  ['huggingface-token', () => ['hf', chars(ALNUM, 34)].join('_')],
  ['slack-token', () => ['xoxb', chars('0123456789', 12), chars(ALNUM, 24)].join('-')],
  ['aws-access-key-id', () => ['AKIA', chars(UPPER, 16)].join('')],
];
const BEFORE = ['', ' ', '\n', '\t', 'GITHUB_TOKEN:\n', 'export TOKEN=\n', '"', "'", 'cat <<EOF\n'];
const AFTER = ['', '\n', ' ', '"', "'", '\nEOF'];

/** The text, nested `depth` times: each level puts it in an object, or into a string as JSON. */
function nest(text: string, depth: number): unknown {
  let v: unknown = text;
  for (let i = 0; i < depth; i++) v = rnd(2) === 0 ? { note: 'x', value: v } : JSON.stringify({ input: v });
  return v;
}

/** Every string, decoded through every level of JSON it holds. */
function deepStrings(v: unknown, out: string[] = []): string[] {
  if (typeof v === 'string') {
    out.push(v);
    try {
      const inner = JSON.parse(v) as unknown;
      if (inner && typeof inner === 'object') deepStrings(inner, out);
    } catch {
      /* plain string */
    }
  } else if (Array.isArray(v)) for (const x of v) deepStrings(x, out);
  else if (v && typeof v === 'object') for (const x of Object.values(v)) deepStrings(x, out);
  return out;
}

const cases = Array.from({ length: 150 }, (_, i) => {
  const [rule, make] = pick(TOKENS);
  const token = make();
  const text = `run step ${i}: ${pick(BEFORE)}${token}${pick(AFTER)} done`;
  const shape = pick(['jsonl', 'pretty', 'allow-rule'] as const);
  return { i, rule, token, text, shape, depth: rnd(4) };
});

function fileFor(c: (typeof cases)[number]): string {
  if (c.shape === 'allow-rule') return `${JSON.stringify({ permissions: { allow: [`Bash(${c.text})`, 'Bash(npm test)'] } }, null, 2)}\n`;
  const v = nest(c.text, c.depth);
  if (c.shape === 'pretty') return `${JSON.stringify({ mcpServers: { s: { env: { NOTE: v } } } }, null, 2)}\n`;
  return `${JSON.stringify({ type: 'user', message: { content: [{ type: 'tool_result', content: v }] } })}\n${JSON.stringify({ type: 'other' })}\n`;
}

test('a token in any JSON nesting and escaping is found, removed in every form, and the file still parses', async () => {
  const root = tempDir('prop');
  const failures: string[] = [];
  for (const c of cases) {
    const file = path.join(root, `case-${c.i}.${c.shape === 'jsonl' ? 'jsonl' : 'json'}`);
    fs.writeFileSync(file, fileFor(c));
    const target = { path: file, kind: (c.shape === 'jsonl' ? 'transcript' : 'settings') as 'transcript' | 'settings', why: 'property' };
    const reports = await scanTargets([target], createDetector());
    if (!reports[0]?.findings.some((f) => f.rule === c.rule)) {
      failures.push(`case ${c.i} (${c.shape}, depth ${c.depth}, ${c.rule}): not found; rules ${reports[0]?.findings.map((f) => f.rule).join(',')}`);
      continue;
    }
    cleanFiles([target], {
      vaultHome: path.join(root, 'v'), backupKey: Buffer.alloc(32, 1), detector: createDetector(), placeholders: new Map(),
      severities: ['high', 'medium'], includeActive: true, openFiles: () => new Set(),
    });
    const after = fs.readFileSync(file, 'utf8');
    let parsed: unknown[];
    try {
      parsed = c.shape === 'jsonl' ? after.trim().split('\n').map((l) => JSON.parse(l) as unknown) : [JSON.parse(after) as unknown];
    } catch (e) {
      failures.push(`case ${c.i} (${c.shape}, depth ${c.depth}): no longer parses: ${(e as Error).message}`);
      continue;
    }
    if (after.includes(c.token) || deepStrings(parsed).some((s) => s.includes(c.token))) failures.push(`case ${c.i} (${c.shape}, depth ${c.depth}): token left after clean`);
  }
  if (process.env.KEYLESS_AGENT_PROPERTY_OUT) fs.writeFileSync(process.env.KEYLESS_AGENT_PROPERTY_OUT, JSON.stringify(failures, null, 1));
  assert.deepEqual(failures, []);
});

test('the generated cases cover every token, prefix, shape and depth', () => {
  assert.equal(new Set(cases.map((c) => c.rule)).size, TOKENS.length);
  assert.equal(new Set(cases.map((c) => c.shape)).size, 3);
  assert.equal(new Set(cases.map((c) => c.depth)).size, 4);
});

test('the guard refuses a tool call holding a token in any nesting of its input', () => {
  const failures: string[] = [];
  for (const c of cases) {
    const input = { title: 'x', body: nest(c.text, c.depth) };
    const mcp = decide({ hook_event_name: 'PreToolUse', tool_name: 'mcp__github__create_issue', tool_input: input }, []);
    const bash = decide({ hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command: c.text } }, []);
    const prompt = decide({ hook_event_name: 'UserPromptSubmit', prompt: c.text }, []);
    if (!mcp.block || !bash.block || !prompt.block) failures.push(`case ${c.i} (depth ${c.depth}, ${c.rule}): mcp ${mcp.block}, bash ${bash.block}, prompt ${prompt.block}`);
  }
  if (process.env.KEYLESS_AGENT_PROPERTY_OUT) fs.writeFileSync(process.env.KEYLESS_AGENT_PROPERTY_OUT, JSON.stringify(failures, null, 1));
  assert.deepEqual(failures, []);
});

test('scan and clean leave binary files alone', async () => {
  const root = tempDir('binary');
  const file = path.join(root, 'app.db');
  const token = TOKENS[0]?.[1]() ?? '';
  const before = Buffer.concat([Buffer.from('SQLite format 3'), Buffer.alloc(100), Buffer.from(` ${token} `), Buffer.alloc(100)]);
  fs.writeFileSync(file, before);
  const target = { path: file, kind: 'other' as const, why: 'test' };
  const reports = await scanTargets([target], createDetector());
  assert.equal(reports[0]?.skipped, 'binary');
  const r = cleanFiles([target], {
    vaultHome: path.join(root, 'v'), backupKey: Buffer.alloc(32, 1), detector: createDetector(), placeholders: new Map(),
    severities: ['high'], includeActive: true, openFiles: () => new Set(),
  });
  assert.match(r.results[0]?.skipped ?? '', /binary/);
  assert.ok(fs.readFileSync(file).equals(before));
});

// The wider property: what agent files really hold. Shell commands with double-quoted
// strings carrying shell escapes JSON does not know (\$, \!, \`), single-quoted printf
// text with \n, JSON inside shell quoting inside JSON, strings that are almost JSON, and
// truncated records. Same property: the planted value is reported, refused, removed, and
// a file (or record) that parsed before still parses.
const MORE_TOKENS: [string, () => string][] = [
  ...TOKENS,
  ['openai-key', () => ['sk', 'proj', chars(ALNUM, 48)].join('-')],
  ['anthropic-key', () => ['sk', 'ant', 'api03', chars(ALNUM, 80)].join('-')],
];
const SHELL: ((t: string) => string)[] = [
  (t) => `ssh box "export K=\\"${t}\\"; echo \\$K"`,
  (t) => `bash -c "printf \\"%s\\" ${t} && echo \\$HOME"`,
  (t) => `printf 'TOKEN:\\n${t}\\n' > /tmp/x`,
  (t) => `curl -d "{\\"key\\":\\"${t}\\"}" https://x.test`,
  (t) => `echo "say \\!hi \\\`date\\\` ${t}"`,
  (t) => `cat <<EOF\\n${t}\\nEOF`,
  (t) => `export T="${t}"`,
  (t) => `node -e "console.log(\\"\\x41 ${t}\\")"`,
];

function wideCase(i: number) {
  const [rule, make] = pick(MORE_TOKENS);
  const token = make();
  const cmd = pick(SHELL)(token);
  const shape = pick(['history', 'jsonl', 'allow-rule', 'pretty', 'truncated', 'shell-in-json-in-shell'] as const);
  return { i, rule, token, cmd, shape, depth: rnd(3) };
}

function wideFile(c: ReturnType<typeof wideCase>): { text: string; ext: string } {
  switch (c.shape) {
    case 'history':
      return { text: `: 1733300000:0;${c.cmd}\n: 1733300001:0;ls\n`, ext: 'history' };
    case 'jsonl':
      return { text: `${JSON.stringify({ type: 'assistant', message: { content: [{ type: 'tool_use', name: 'Bash', input: { command: nest(c.cmd, c.depth) } }] } })}\n`, ext: 'jsonl' };
    case 'allow-rule':
      return { text: `${JSON.stringify({ permissions: { allow: [`Bash(${c.cmd})`] } }, null, 2)}\n`, ext: 'json' };
    case 'pretty':
      return { text: `${JSON.stringify({ hooks: { x: [{ command: nest(c.cmd, c.depth) }] } }, null, 2)}\n`, ext: 'json' };
    case 'truncated': {
      const full = JSON.stringify({ type: 'user', message: { content: c.cmd } });
      return { text: `${JSON.stringify({ type: 'other' })}\n${full}\n${full.slice(0, Math.max(10, full.length - 7))}`, ext: 'jsonl' };
    }
    case 'shell-in-json-in-shell':
      return { text: `: 1733300000:0;claude -p "${JSON.stringify({ cmd: c.cmd }).replace(/(["\\$`])/g, '\\$1')}"\n`, ext: 'history' };
  }
}

/** The token in any spelling a reader of the file could undo: raw, or after 1 to 3 rounds of decoding. */
function stillThere(text: string, token: string): boolean {
  let t = text;
  for (let i = 0; i < 4; i++) {
    if (t.includes(token)) return true;
    t = decodeQuoted(t);
  }
  return false;
}

function parsesNow(text: string, ext: string): boolean[] {
  if (ext === 'json') {
    try {
      JSON.parse(text);
      return [true];
    } catch {
      return [false];
    }
  }
  if (ext === 'jsonl') return text.split('\n').filter(Boolean).map((l) => { try { JSON.parse(l); return true; } catch { return false; } });
  if (ext === 'history') return text.split('\n').filter(Boolean).map((l) => shellBalanced(l.replace(/^: \d+:\d+;/, '')));
  return [];
}

/**
 * Whether every quote in a shell command has its partner, read as a POSIX shell (and
 * bash, for $'...') reads quoting: '...' runs to the next ', $'...' and "..." honour
 * backslash escapes, and a backslash outside quotes takes the next character.
 */
function shellBalanced(cmd: string): boolean {
  const B = String.fromCharCode(92);
  let i = 0;
  while (i < cmd.length) {
    const c = cmd[i];
    if (c === "'") {
      const end = cmd.indexOf("'", i + 1);
      if (end === -1) return false;
      i = end + 1;
    } else if (c === '"' || (c === '$' && cmd[i + 1] === "'")) {
      const close = c === '"' ? '"' : "'";
      let k = i + (c === '"' ? 1 : 2);
      while (k < cmd.length && cmd[k] !== close) k += cmd[k] === B ? 2 : 1;
      if (k >= cmd.length) return false;
      i = k + 1;
    } else {
      i += c === B ? 2 : 1;
    }
  }
  return true;
}

test('wider property: shell escapes, almost-JSON, shell in JSON in shell, truncated records', async () => {
  const root = tempDir('wide');
  const failures: string[] = [];
  const all = Array.from({ length: 300 }, (_, i) => wideCase(i));
  assert.equal(new Set(all.map((c) => c.rule)).size, MORE_TOKENS.length, 'every token format is generated');
  assert.equal(new Set(all.map((c) => c.shape)).size, 6, 'every file shape is generated');
  assert.equal(new Set(all.map((c) => c.cmd.slice(0, 6))).size, SHELL.length, 'every command shape is generated');
  for (const c of all) {
    const i = c.i;
    const { text, ext } = wideFile(c);
    const file = path.join(root, `w-${i}.${ext}`);
    fs.writeFileSync(file, text);
    const target = { path: file, kind: 'other' as const, why: 'wide' };
    const label = `case ${i} (${c.shape}, ${c.rule}, ${c.cmd.slice(0, 24).replace(/[a-zA-Z0-9]{12,}/g, '<tok>')})`;
    const found = (await scanTargets([target], createDetector()))[0]?.findings.some((f) => f.rule === c.rule);
    const guard = decide({ hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command: c.cmd } }, []).block;
    const mcp = decide({ hook_event_name: 'PreToolUse', tool_name: 'mcp__x__y', tool_input: { a: nest(c.cmd, c.depth) } }, []).block;
    if (!found || !guard || !mcp) {
      failures.push(`${label}: scan ${found}, guard ${guard}, mcp ${mcp}`);
      continue;
    }
    const before = parsesNow(text, ext);
    cleanFiles([target], {
      vaultHome: path.join(root, 'v'), backupKey: Buffer.alloc(32, 1), detector: createDetector(), placeholders: new Map(),
      severities: ['high', 'medium'], includeActive: true, openFiles: () => new Set(),
    });
    const after = fs.readFileSync(file, 'utf8');
    if (stillThere(after, c.token)) failures.push(`${label}: token left after clean`);
    const now = parsesNow(after, ext);
    if (before.some((ok, k) => ok && !now[k])) failures.push(`${label}: a record that parsed before no longer parses`);
  }
  if (process.env.KEYLESS_AGENT_PROPERTY_OUT) fs.writeFileSync(process.env.KEYLESS_AGENT_PROPERTY_OUT, JSON.stringify(failures, null, 1));
  assert.deepEqual(failures, []);
});

// Vault values, not only token formats: any printable ASCII, so every character a shell
// or JSON escapes ($ ` ! " \ ' and the rest) appears, written by a shell or an encoder.
const SPECIAL = '$`!"\\\'/+=%&<>#*?{}[]|;:@~^ ';
const VAULT_SHAPES: ((v: string) => { text: string; ext: string })[] = [
  (v) => ({ text: `: 1733300000:0;curl -u "me@example.test:${shellEscaped(v)}" https://jira.example.test/rest\n`, ext: 'history' }),
  (v) => ({ text: `${JSON.stringify({ type: 'assistant', message: { content: [{ type: 'tool_use', name: 'Bash', input: { command: `export PW="${shellEscaped(v)}"; run` } }] } })}\n`, ext: 'jsonl' }),
  (v) => ({ text: `${JSON.stringify({ permissions: { allow: [`Bash(curl -u "me:${shellEscaped(v)}" https://x.test)`] } }, null, 2)}\n`, ext: 'json' }),
  (v) => ({ text: `${JSON.stringify({ env: { PASSWORD: v } }, null, 2)}\n`, ext: 'json' }),
  (v) => ({ text: `${JSON.stringify({ input: JSON.stringify({ cmd: `login --password="${shellEscaped(v)}"` }) })}\n`, ext: 'jsonl' }),
  (v) => ({ text: `: 1733300000:0;claude -p "${shellEscaped(JSON.stringify({ k: v }))}"\n`, ext: 'history' }),
  (v) => ({ text: `: 1733300000:0;printf '%s' '${v.replace(/'/g, "'\\''")}' | tool\n`, ext: 'history' }),
];

test('vault values holding characters shells and JSON escape are found, refused, removed, and files still parse', async () => {
  const root = tempDir('vaultprop');
  const failures: string[] = [];
  const placeholder = ['keyless', 'v', 'abcdefghijklmnopqrst'].join('_');
  for (let i = 0; i < 240; i++) {
    const len = 10 + rnd(20);
    let value = '';
    for (let k = 0; k < len; k++) value += rnd(3) === 0 ? SPECIAL[rnd(SPECIAL.length)] : ALNUM[rnd(ALNUM.length)];
    value = `${chars(ALNUM, 2)}${value.trim()}${chars(ALNUM, 2)}`;
    const shapeIndex = rnd(VAULT_SHAPES.length);
    const { text, ext } = (VAULT_SHAPES[shapeIndex] as (typeof VAULT_SHAPES)[number])(value);
    const known = [{ name: 'V', value, placeholder }];
    const file = path.join(root, `v-${i}.${ext}`);
    fs.writeFileSync(file, text);
    const target = { path: file, kind: 'other' as const, why: 'vault-prop' };
    const label = `case ${i} (shape ${shapeIndex}, value ${JSON.stringify(value.replace(/[A-Za-z0-9]/g, 'x'))})`;
    const found = (await scanTargets([target], createDetector({ known })))[0]?.findings.some((f) => f.vault === 'V');
    // The guard sees what a tool would carry: the whole text (a command, a file to write).
    const guard = decide({ hook_event_name: 'PreToolUse', tool_name: 'Write', tool_input: { file_path: '/x', content: text.replace(/^: \d+:0;/gm, '') } }, known).block;
    if (!found || !guard) {
      failures.push(`${label}: scan ${found}, guard ${guard}`);
      continue;
    }
    const before = parsesNow(text, ext);
    cleanFiles([target], {
      vaultHome: path.join(root, 'v'), backupKey: Buffer.alloc(32, 1), detector: createDetector({ known }), placeholders: new Map([['V', placeholder]]),
      severities: ['high'], includeActive: true, openFiles: () => new Set(),
    });
    const after = fs.readFileSync(file, 'utf8');
    if (stillThere(after, value)) failures.push(`${label}: value left after clean`);
    const now = parsesNow(after, ext);
    if (before.some((ok, k) => ok && !now[k])) failures.push(`${label}: a record that parsed before no longer parses`);
  }
  if (process.env.KEYLESS_AGENT_PROPERTY_OUT) fs.writeFileSync(`${process.env.KEYLESS_AGENT_PROPERTY_OUT}.vault`, JSON.stringify(failures, null, 1));
  assert.deepEqual(failures, []);
});

// Quoting and encoders chosen at random, the hard cases included: every way a shell
// writes a ' inside quoting, bash's $'...' with \x escapes, and the backslash-u forms of
// Go's and .NET's JSON encoders, nested both ways (a shell command in JSON, JSON in a
// shell argument).
const hexOf = (c: string, upper: boolean) => {
  const h = c.charCodeAt(0).toString(16).padStart(4, '0');
  return upper ? h.toUpperCase() : h;
};
const BS = String.fromCharCode(92);
const SHELL_ENC: [string, (v: string) => string][] = [
  ['double', (v) => `"${shellEscaped(v)}"`],
  ['single-posix', (v) => `'${v.replace(/'/g, `'${BS}''`)}'`],
  ['single-shlex', (v) => `'${v.replace(/'/g, `'"'"'`)}'`],
  ['unquoted', (v) => v.replace(/[^A-Za-z0-9_.,:@%+=/-]/g, (c) => BS + c)],
  ['ansi-c', (v) => `$'${v.replace(/[\\']/g, (c) => BS + c)}'`],
  ['ansi-c-hex', (v) => `$'${[...v].map((c) => (/[A-Za-z0-9]/.test(c) && rnd(3) !== 0 ? c : `${BS}x${c.charCodeAt(0).toString(16).padStart(2, '0')}`)).join('')}'`],
];
const JSON_ENC: [string, (v: string) => string][] = [
  ['plain', (v) => JSON.stringify(v)],
  ['go', (v) => JSON.stringify(v).replace(/[<>&]/g, (c) => `${BS}u${hexOf(c, false)}`)],
  ['dotnet', (v) => JSON.stringify(v).replace(/[<>&'+`]/g, (c) => `${BS}u${hexOf(c, true)}`)],
  ['php', (v) => JSON.stringify(v).replace(/\//g, `${BS}/`)],
  ['every', (v) => `"${[...v].map((c) => (/[A-Za-z0-9]/.test(c) ? c : `${BS}u${hexOf(c, rnd(2) === 0)}`)).join('')}"`],
];

/** Every reading a person or program could give the text: raw, JSON-decoded, shell-read, in any order up to three deep. */
function readings(text: string): string[] {
  const out = new Set([text]);
  let frontier = [text];
  for (let d = 0; d < 3; d++) {
    const next: string[] = [];
    for (const t of frontier) for (const r of [decodeQuoted(t), shellView(t).text]) if (!out.has(r)) { out.add(r); next.push(r); }
    frontier = next;
  }
  return [...out];
}

test('random quoting and encoders: a vault value in any of them is found, refused, removed, and files still parse', async () => {
  const root = tempDir('randenc');
  const failures: string[] = [];
  const placeholder = ['keyless', 'v', 'abcdefghijklmnopqrst'].join('_');
  const seen = new Set<string>();
  for (let i = 0; i < 360; i++) {
    let value = '';
    const len = 10 + rnd(16);
    for (let k = 0; k < len; k++) value += rnd(3) === 0 ? SPECIAL[rnd(SPECIAL.length)] : ALNUM[rnd(ALNUM.length)];
    value = `${chars(ALNUM, 2)}${value.trim()}${chars(ALNUM, 2)}`;
    const [sn, se] = SHELL_ENC[rnd(SHELL_ENC.length)] as (typeof SHELL_ENC)[number];
    const [jn, je] = JSON_ENC[rnd(JSON_ENC.length)] as (typeof JSON_ENC)[number];
    const shape = rnd(4);
    seen.add(`${sn}/${jn}/${shape}`);
    let text: string;
    let ext: string;
    if (shape === 0) {
      text = `: 1733300000:0;curl -u me:${se(value)} https://x.test\n`;
      ext = 'history';
    } else if (shape === 1) {
      text = `{\n  "env": {\n    "PASSWORD": ${je(value)}\n  }\n}\n`;
      ext = 'json';
    } else if (shape === 2) {
      text = `{"type":"assistant","input":{"command":${je(`login --password=${se(value)} now`)}}}\n`;
      ext = 'jsonl';
    } else {
      text = `: 1733300000:0;tool --data ${se(`{"secret":${je(value)}}`)}\n`;
      ext = 'history';
    }
    const known = [{ name: 'V', value, placeholder }];
    const file = path.join(root, `r-${i}.${ext}`);
    fs.writeFileSync(file, text);
    const target = { path: file, kind: 'other' as const, why: 'random-encoders' };
    const label = `case ${i} (${sn} / ${jn} / shape ${shape})`;
    const found = (await scanTargets([target], createDetector({ known })))[0]?.findings.some((f) => f.vault === 'V');
    const guard = decide({ hook_event_name: 'PreToolUse', tool_name: 'Write', tool_input: { file_path: '/x', content: text } }, known).block;
    if (!found || !guard) {
      failures.push(`${label}: scan ${found}, guard ${guard}`);
      continue;
    }
    const before = parsesNow(text, ext);
    const r = cleanFiles([target], {
      vaultHome: path.join(root, 'v'), backupKey: Buffer.alloc(32, 1), detector: createDetector({ known }), placeholders: new Map([['V', placeholder]]),
      severities: ['high'], includeActive: true, openFiles: () => new Set(),
    });
    const after = fs.readFileSync(file, 'utf8');
    const left = readings(after).some((t) => t.includes(value));
    // Left in place is allowed only when clean said so; reported clean with the value left is the failure.
    if (left && !r.results.some((x) => x.skipped)) failures.push(`${label}: value left after a clean that reported success`);
    if (left && r.results.some((x) => x.skipped)) failures.push(`${label}: clean could not remove it (${r.results[0]?.skipped})`);
    const now = parsesNow(after, ext);
    if (before.some((ok, k) => ok && !now[k])) failures.push(`${label}: a record that parsed before no longer parses`);
  }
  assert.equal(seen.size >= 100, true, `only ${seen.size} encoder and shape combinations were generated`);
  if (process.env.KEYLESS_AGENT_PROPERTY_OUT) fs.writeFileSync(`${process.env.KEYLESS_AGENT_PROPERTY_OUT}.random`, JSON.stringify(failures, null, 1));
  assert.deepEqual(failures, []);
});

test('a value split across shell quoting is replaced with every quote kept, so the line still parses', async () => {
  const root = tempDir('splitq');
  const failures: string[] = [];
  const placeholder = ['keyless', 'v', 'abcdefghijklmnopqrst'].join('_');
  const PIECE = SHELL_ENC.filter(([n]) => n !== 'ansi-c-hex');
  for (let i = 0; i < 160; i++) {
    const value = `${chars(ALNUM, 6)}${chars(ALNUM, 6 + rnd(12))}`;
    // Two or three pieces, each in its own quoting, written next to each other.
    const cuts = [0, 3 + rnd(4), ...(rnd(2) === 0 ? [9 + rnd(3)] : []), value.length];
    const encs = cuts.slice(1).map(() => PIECE[rnd(PIECE.length)] as (typeof PIECE)[number]);
    const word = `pre-${encs.map(([, e], k) => e(value.slice(cuts[k], cuts[k + 1]))).join('')}-post`;
    const asJson = rnd(3) === 0;
    const text = asJson ? `{"type":"assistant","input":{"command":${JSON.stringify(`echo ${word}; echo ok`)}}}\n` : `: 1733300000:0;echo ${word}; echo ok\n`;
    const ext = asJson ? 'jsonl' : 'history';
    const known = [{ name: 'V', value, placeholder }];
    const file = path.join(root, `s-${i}.${ext}`);
    fs.writeFileSync(file, text);
    const target = { path: file, kind: 'other' as const, why: 'split-quotes' };
    const label = `case ${i} (${encs.map(([n]) => n).join('+')}${asJson ? ' in JSON' : ''})`;
    const before = parsesNow(text, ext);
    if (before.some((ok) => !ok)) failures.push(`${label}: the generated line does not parse`);
    const found = (await scanTargets([target], createDetector({ known })))[0]?.findings.some((f) => f.vault === 'V');
    if (!found) { failures.push(`${label}: not found`); continue; }
    const r = cleanFiles([target], {
      vaultHome: path.join(root, 'v'), backupKey: Buffer.alloc(32, 1), detector: createDetector({ known }), placeholders: new Map([['V', placeholder]]),
      severities: ['high'], includeActive: true, openFiles: () => new Set(),
    });
    const after = fs.readFileSync(file, 'utf8');
    if (r.results.some((x) => x.skipped)) { failures.push(`${label}: left unchanged (${r.results[0]?.skipped})`); continue; }
    if (readings(after).some((t) => t.includes(value))) failures.push(`${label}: value left`);
    if (!readings(after).some((t) => t.includes(`pre-${placeholder}-post`))) failures.push(`${label}: the word does not read as the placeholder`);
    const now = parsesNow(after, ext);
    if (ext === 'jsonl' && !shellBalanced((JSON.parse(after) as { input: { command: string } }).input.command)) failures.push(`${label}: quotes unbalanced`);
    if (before.some((ok, k) => ok && !now[k])) failures.push(`${label}: no longer parses`);
  }
  if (process.env.KEYLESS_AGENT_PROPERTY_OUT) fs.writeFileSync(`${process.env.KEYLESS_AGENT_PROPERTY_OUT}.split`, JSON.stringify(failures, null, 1));
  assert.deepEqual(failures, []);
});

test('scan time grows linearly with the line and stays close to a line with no quotes', () => {
  // Measured, not assumed: the best of five runs, sizes eight times apart. Linear work
  // gives a ratio near 8; work that multiplies per nesting level or retries a failed
  // literal from every quote gives 16 to 64. Sizes four times apart with a limit of 6
  // left too little room: a busy hosted runner measured linear code at 6.1. The second
  // check bounds the cost of the views against the raw rules alone on a line of the
  // same length.
  const d = createDetector({ known: [] });
  const best = (line: string) => {
    let b = Infinity;
    for (let r = 0; r < 5; r++) {
      const a = performance.now();
      d.scan(line);
      b = Math.min(b, performance.now() - a);
    }
    return Math.max(b, 0.5);
  };
  const src = fs.readFileSync(new URL(import.meta.url), 'utf8');
  const transcript = (k: number) => JSON.stringify({ type: 'user', message: { content: [{ type: 'tool_result', content: Array.from({ length: k }, () => src).join('\n') }] } });
  const dense = (n: number) => JSON.stringify({ type: 'tool_result', content: JSON.stringify({ cmd: Array.from({ length: n }, (_, i) => `echo \\"a${i}\\" 'b' \\\\\\"c\\\\\\"`).join('\\n') }) });
  const t1 = best(transcript(2));
  const big = transcript(16);
  const t4 = best(big);
  assert.ok(t4 / t1 < 16, `transcript line: 8 times the input took ${(t4 / t1).toFixed(1)} times as long`);
  // The ratio to a plain line depends on the machine: on one development machine the fixed code
  // measured about 9 and the slow version this check was written against (views built over the
  // whole line) measured 166; hosted CI runners measured the fixed code at 56 to 64.
  // 100 passes the fixed code on both and fails the slow version.
  const plain = best('word '.repeat(Math.ceil(big.length / 5)));
  assert.ok(t4 / plain < 100, `transcript line: ${(t4 / plain).toFixed(1)} times a line without quotes`);
  const d1 = best(dense(500));
  const d4 = best(dense(4000));
  assert.ok(d4 / d1 < 16, `escaped quotes: 8 times the input took ${(d4 / d1).toFixed(1)} times as long`);
});

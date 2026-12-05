// End-to-end proofs of the gateway through the real CLI, with curl, Node fetch,
// Python and git as the child process, against a local TLS echo server.
//
// What each case proves:
//  - the scoped host receives the real value (header, query, JSON body, Basic auth);
//  - a host outside the scope receives the placeholder byte for byte;
//  - the child never sees the real value, even when the server echoes it back
//    (plain and gzip responses);
//  - a placeholder of a secret scoped elsewhere is not swapped;
//  - an agent that is not allowed a secret cannot get it swapped;
//  - the proxy refuses a caller without the run's token;
//  - the activity log names the agent and secret, and never holds a value.
import { after, before, describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { baseEnv, fakeGithubToken, fakeOpenAiKey, randomAlnum, runCli, startEchoServer, tempDir, type EchoServer } from '../helpers.ts';

const ALLOWED = 'api.allowed.test';
const OUTSIDE = 'outside.test';

let dir: string;
let home: string;
let echo: EchoServer;
let env: NodeJS.ProcessEnv;
let mainKey: string;
let otherKey: string;
let mainPh: string;
let otherPh: string;
let bodyKey: string;
let bodyPh: string;

function has(cmd: string): boolean {
  try {
    execFileSync('sh', ['-c', `command -v ${cmd}`], { stdio: 'ignore' });
    return true;
  } catch {
    return false;
  }
}

function lastTo(host: string) {
  const r = [...echo.requests].reverse().find((x) => x.host === host);
  assert.ok(r, `the echo server got no request for ${host}`);
  return r;
}

function assertChildClean(out: string) {
  for (const [label, key] of [['main', mainKey], ['other', otherKey], ['body', bodyKey]] as const) {
    assert.ok(!out.includes(key), `the child saw the real ${label} key`);
    assert.ok(!out.includes(encodeURIComponent(key)), `the child saw the URL-encoded ${label} key`);
    assert.ok(!out.includes(encodeURI(key).replace(/[?#&=+]/g, (c) => encodeURIComponent(c))), `the child saw the ${label} key as the gateway encodes it in URLs`);
    assert.ok(!out.includes(Buffer.from(`me:${key}`).toString('base64')), `the child saw Basic credentials with the ${label} key`);
  }
}

before(async () => {
  dir = tempDir('e2e');
  home = path.join(dir, 'vault');
  echo = await startEchoServer([ALLOWED, OUTSIDE], dir);
  mainKey = fakeOpenAiKey();
  otherKey = fakeGithubToken();
  env = baseEnv(home, {
    KEYLESS_AGENT_RESOLVE: `${ALLOWED}:443=127.0.0.1:${echo.port},${OUTSIDE}:443=127.0.0.1:${echo.port}`,
    KEYLESS_AGENT_EXTRA_CA: echo.caFile,
  });
  assert.equal((await runCli(['init'], env)).code, 0);
  assert.equal((await runCli(['secret', 'add', 'MAIN_KEY', '--host', ALLOWED, '--query', 'key'], env, `${mainKey}\n`)).code, 0);
  assert.equal((await runCli(['secret', 'add', 'OTHER_KEY', '--host', 'elsewhere.test'], env, `${otherKey}\n`)).code, 0);
  bodyKey = `bk-${randomAlnum(20)}+/=${randomAlnum(20)}`;
  assert.equal((await runCli(['secret', 'add', 'BODY_KEY', '--host', ALLOWED, '--body', '--query', 'key'], env, `${bodyKey}\n`)).code, 0);
  assert.equal((await runCli(['agent', 'add', 'limited', '--allow', 'OTHER_KEY'], env)).code, 0);
  const list = JSON.parse((await runCli(['secret', 'list', '--json'], env)).stdout) as { name: string; placeholder: string }[];
  mainPh = list.find((s) => s.name === 'MAIN_KEY')?.placeholder ?? '';
  otherPh = list.find((s) => s.name === 'OTHER_KEY')?.placeholder ?? '';
  bodyPh = list.find((s) => s.name === 'BODY_KEY')?.placeholder ?? '';
  assert.ok(mainPh.startsWith('sk-proj-keyless_'), 'placeholder keeps the public prefix');
});

after(async () => {
  await echo.close();
});

describe('gateway proofs', () => {
  test('curl: header and query swapped for the scoped host, response scrubbed, other placeholder untouched', { skip: !has('curl') }, async () => {
    const r = await runCli(
      ['run', '-q', '--', 'sh', '-c', `curl -sS --fail "https://${ALLOWED}/v1/echo?key=$MAIN_KEY" -H "Authorization: Bearer $MAIN_KEY" -H "X-Other: $OTHER_KEY" -D -`],
      env,
    );
    assert.equal(r.code, 0, r.stderr);
    const seen = lastTo(ALLOWED);
    assert.equal(seen.headers.authorization, `Bearer ${mainKey}`);
    assert.ok(seen.url.includes(`key=${mainKey}`));
    assert.equal(seen.headers['x-other'], otherPh, 'a secret scoped to another host is not swapped');
    assertChildClean(r.stdout + r.stderr);
    assert.ok(r.stdout.includes(`Bearer ${mainPh}`), 'the echoed value came back as the placeholder');
    assert.ok(/x-echo-auth: Bearer sk-proj-keyless_/i.test(r.stdout), 'response headers are scrubbed too');
  });

  test('curl: a host outside the scope gets the placeholder, unchanged', { skip: !has('curl') }, async () => {
    const r = await runCli(['run', '-q', '--', 'sh', '-c', `curl -sS --fail "https://${OUTSIDE}/leak" -H "Authorization: Bearer $MAIN_KEY"`], env);
    assert.equal(r.code, 0, r.stderr);
    const seen = lastTo(OUTSIDE);
    assert.equal(seen.headers.authorization, `Bearer ${mainPh}`);
    assertChildClean(r.stdout);
  });

  test('curl: Basic auth (curl -u) is decoded, swapped and re-encoded', { skip: !has('curl') }, async () => {
    const r = await runCli(['run', '-q', '--', 'sh', '-c', `curl -sS --fail -u "me:$MAIN_KEY" "https://${ALLOWED}/basic"`], env);
    assert.equal(r.code, 0, r.stderr);
    const auth = String(lastTo(ALLOWED).headers.authorization);
    assert.equal(Buffer.from(auth.replace(/^Basic /, ''), 'base64').toString(), `me:${mainKey}`);
    assertChildClean(r.stdout);
  });

  test('curl: a gzip response that echoes the key is decoded and scrubbed', { skip: !has('curl') }, async () => {
    const r = await runCli(['run', '-q', '--', 'sh', '-c', `curl -sS --fail "https://${ALLOWED}/gzip" -H "Authorization: Bearer $MAIN_KEY"`], env);
    assert.equal(r.code, 0, r.stderr);
    assert.equal(lastTo(ALLOWED).headers.authorization, `Bearer ${mainKey}`);
    assertChildClean(r.stdout);
    assert.ok(r.stdout.includes(mainPh));
  });

  test('Node fetch: header swapped; body swapped only for a --body secret; outside host unchanged', async () => {
    const script = `
      const key = process.env.MAIN_KEY;
      const a = await fetch('https://${ALLOWED}/node', { method: 'POST', headers: { authorization: 'Bearer ' + key, 'content-type': 'application/json' }, body: JSON.stringify({ apiKey: key, bodyKey: process.env.BODY_KEY }) });
      const b = await fetch('https://${OUTSIDE}/node', { headers: { authorization: 'Bearer ' + key } });
      console.log(a.status, b.status, await a.text(), await b.text());
    `;
    const r = await runCli(['run', '-q', '--', process.execPath, '--input-type=module', '-e', script], env);
    assert.equal(r.code, 0, r.stderr);
    const seen = [...echo.requests].reverse().find((x) => x.url === '/node' && x.host === ALLOWED);
    assert.ok(seen);
    assert.equal(seen.headers.authorization, `Bearer ${mainKey}`);
    assert.equal(JSON.parse(seen.body).apiKey, mainPh, 'bodies are not swapped by default');
    assert.equal(JSON.parse(seen.body).bodyKey, bodyKey, 'a --body secret is swapped in the body');
    assert.equal(lastTo(OUTSIDE).headers.authorization, `Bearer ${mainPh}`);
    assertChildClean(r.stdout + r.stderr);
  });

  test('Python urllib: header swapped; outside host unchanged', { skip: !has('python3') }, async () => {
    const script = [
      'import os, urllib.request',
      'k = os.environ["MAIN_KEY"]',
      `a = urllib.request.urlopen(urllib.request.Request("https://${ALLOWED}/py", headers={"Authorization": "Bearer " + k})).read().decode()`,
      `b = urllib.request.urlopen(urllib.request.Request("https://${OUTSIDE}/py", headers={"Authorization": "Bearer " + k})).read().decode()`,
      'print(a); print(b)',
    ].join('\n');
    const r = await runCli(['run', '-q', '--', 'python3', '-I', '-c', script], env);
    assert.equal(r.code, 0, r.stderr);
    const seen = [...echo.requests].reverse().find((x) => x.url === '/py' && x.host === ALLOWED);
    assert.equal(seen?.headers.authorization, `Bearer ${mainKey}`);
    assert.equal(lastTo(OUTSIDE).headers.authorization, `Bearer ${mainPh}`);
    assertChildClean(r.stdout + r.stderr);
  });

  test('git: trusts the session CA via GIT_SSL_CAINFO and its Basic credentials are swapped', { skip: !has('git') }, async () => {
    const r = await runCli(
      ['run', '-q', '--', 'sh', '-c', `GIT_TERMINAL_PROMPT=0 git -c credential.helper= ls-remote "https://x-token:$MAIN_KEY@${ALLOWED}/repo.git" 2>&1; true`],
      env,
    );
    const withAuth = [...echo.requests].reverse().find((x) => x.url.startsWith('/repo.git') && x.headers.authorization);
    assert.ok(withAuth, `git never sent credentials through the gateway: ${r.stdout}`);
    assert.match(String(withAuth.headers['user-agent']), /^git\//);
    assert.equal(Buffer.from(String(withAuth.headers.authorization).replace(/^Basic /, ''), 'base64').toString(), `x-token:${mainKey}`);
    assertChildClean(r.stdout + r.stderr);
  });

  test('an agent not allowed the secret cannot get it swapped', { skip: !has('curl') }, async () => {
    const r = await runCli(['run', '-q', '--agent', 'limited', '--', 'sh', '-c', `echo "main=\${MAIN_KEY:-unset}"; curl -sS --fail "https://${ALLOWED}/limited" -H "Authorization: Bearer ${mainPh}"`], env);
    assert.equal(r.code, 0, r.stderr);
    assert.ok(r.stdout.includes('main=unset'), 'the limited agent has no MAIN_KEY in its env');
    assert.equal(lastTo(ALLOWED).headers.authorization, `Bearer ${mainPh}`);
  });

  test('the proxy refuses a caller without the run token (407)', { skip: !has('curl') }, async () => {
    const r = await runCli(['run', '-q', '--', 'sh', '-c', `curl -s -o /dev/null -w "%{http_connect}" -x "http://\${HTTPS_PROXY#*@}" "https://${ALLOWED}/noauth"; true`], env);
    assert.equal(r.stdout.trim(), '407');
  });

  test('the parent environment reaches the child; a real value in it stops run instead (test/e2e/isolation.test.ts)', async () => {
    const r = await runCli(['run', '-q', '--', 'sh', '-c', 'echo "inherited=$PLAIN"'], { ...env, PLAIN: 'hello' });
    assert.equal(r.stdout.trim(), 'inherited=hello');
  });

  test('store then fetch: a key the API stored comes back as the placeholder, even on a request without one', { skip: !has('curl') }, async () => {
    const r = await runCli(['run', '-q', '--', 'sh', '-c', `curl -sS --fail -X POST --data "note: $BODY_KEY and $MAIN_KEY" "https://${ALLOWED}/store" && curl -sS --fail "https://${ALLOWED}/fetch"`], env);
    assert.equal(r.code, 0, r.stderr);
    const stored = [...echo.requests].reverse().find((x) => x.url === '/store');
    assert.equal(stored?.body, `note: ${bodyKey} and ${mainPh}`, 'only the --body secret entered the stored body');
    assert.equal(r.stdout, `note: ${bodyPh} and ${mainPh}`);
    assertChildClean(r.stdout);
  });

  test('URL-encoded values are scrubbed from the echo', { skip: !has('curl') }, async () => {
    const r = await runCli(['run', '-q', '--', 'sh', '-c', `curl -sS --fail "https://${ALLOWED}/q?key=$BODY_KEY"`], env);
    assert.equal(r.code, 0, r.stderr);
    assert.ok(lastTo(ALLOWED).url.includes(encodeURIComponent(bodyKey)) || lastTo(ALLOWED).url.includes(bodyKey.replace(/\+/g, '%2B').replace(/=/g, '%3D')));
    assertChildClean(r.stdout);
  });

  test('a long-lived event stream flows: only a fixed tail waits for more data', { skip: !has('curl') }, async () => {
    const r = await runCli(['run', '-q', '--', 'sh', '-c', `curl -sS -N --max-time 2 "https://${ALLOWED}/sse" -H "Authorization: Bearer $MAIN_KEY"; true`], env);
    assert.match(r.stdout, /"delta":"hello"/);
  });

  test('a Host header naming another site gets no swap (domain fronting)', { skip: !has('curl') }, async () => {
    const r = await runCli(['run', '-q', '--', 'sh', '-c', `curl -sS --fail "https://${ALLOWED}/fronted" -H "Host: ${OUTSIDE}" -H "Authorization: Bearer $MAIN_KEY"`], env);
    assert.equal(r.code, 0, r.stderr);
    const seen = [...echo.requests].reverse().find((x) => x.url === '/fronted');
    assert.equal(seen?.headers.authorization, `Bearer ${mainPh}`);
  });

  test('the child env holds placeholders only, and no master key variable', async () => {
    const r = await runCli(['run', '-q', '--', 'sh', '-c', 'echo "mk=${KEYLESS_AGENT_MASTER_KEY:-unset} main=$MAIN_KEY"'], env);
    assert.equal(r.stdout.trim(), `mk=unset main=${mainPh}`);
  });

  test('the activity log names agent and secret, and holds no value', async () => {
    const log = fs.readFileSync(path.join(home, 'audit.jsonl'), 'utf8');
    assertChildClean(log);
    const events = log.trim().split('\n').map((l) => JSON.parse(l) as Record<string, unknown>);
    assert.ok(events.some((e) => e.event === 'inject' && e.agent === 'default' && e.secret === 'MAIN_KEY' && e.host === ALLOWED));
    assert.ok(events.some((e) => e.event === 'out-of-scope' && e.secret === 'OTHER_KEY' && e.host === ALLOWED));
    assert.ok(events.some((e) => e.event === 'proxy-auth-failed'));
  });

  test('nothing was written to a trust store: session files are gone after the run', async () => {
    const r = await runCli(['run', '-q', '--', 'sh', '-c', 'echo "$SSL_CERT_FILE"'], env);
    const bundle = r.stdout.trim();
    assert.ok(bundle.length > 0);
    assert.equal(fs.existsSync(bundle), false, 'the session CA bundle is removed when the run ends');
  });
});

// Node settings a developer may keep in a shell profile, in the environment of run.
describe("Node settings in run's environment do not weaken the gateway", () => {
  test('an upstream the gateway was not told to trust gets nothing, whatever Node is told to trust', { skip: !has('curl') }, async () => {
    const untrusted: NodeJS.ProcessEnv = { ...env };
    delete untrusted.KEYLESS_AGENT_EXTRA_CA;
    const cases: Record<string, string>[] = [
      {},
      { NODE_TLS_REJECT_UNAUTHORIZED: '0' },
      { NODE_EXTRA_CA_CERTS: echo.caFile },
      // On Linux Node reads its system store from these (macOS: the keychain).
      { SSL_CERT_FILE: echo.caFile },
      { SSL_CERT_FILE: echo.caFile, NODE_OPTIONS: '--use-openssl-ca' },
      { SSL_CERT_FILE: echo.caFile, NODE_OPTIONS: '--use-system-ca' },
    ];
    for (const extra of cases) {
      const before = echo.requests.length;
      const r = await runCli(['run', '-q', '--', 'sh', '-c', `curl -sS -o /dev/null -w '%{http_code}' "https://${ALLOWED}/untrusted" -H "Authorization: Bearer $MAIN_KEY"`], { ...untrusted, ...extra });
      assert.equal(r.stdout.trim(), '502', `${JSON.stringify(extra)}: ${r.stderr.slice(0, 200)}`);
      assert.equal(echo.requests.length, before, `${JSON.stringify(extra)}: the untrusted server got a request`);
    }
  });

  test('a TLS key log or NODE_DEBUG for https in run: run refuses before the child starts', async () => {
    const cases: Record<string, string>[] = [
      { NODE_OPTIONS: `--tls-keylog=${path.join(dir, 'tls-keys.log')}` },
      // Spellings Node also takes.
      { NODE_OPTIONS: `--tls_keylog=${path.join(dir, 'tls-keys.log')}` },
      { NODE_OPTIONS: `"--tls-keylog=${path.join(dir, 'tls-keys.log')}"` },
      { NODE_DEBUG: 'https' },
      { NODE_DEBUG: 'net,http' },
    ];
    for (const extra of cases) {
      const r = await runCli(['run', '-q', '--', 'sh', '-c', 'echo child started'], { ...env, ...extra });
      assert.notEqual(r.code, 0, JSON.stringify(extra));
      assert.ok(!r.stdout.includes('child started'), JSON.stringify(extra));
      assert.match(r.stderr, /refusing to start the gateway/, JSON.stringify(extra));
    }
    // Control: an unrelated NODE_DEBUG category starts.
    const ok = await runCli(['run', '-q', '--', 'sh', '-c', 'echo child started'], { ...env, NODE_DEBUG: 'module' });
    assert.ok(ok.stdout.includes('child started'), ok.stderr.slice(0, 300));
  });
});

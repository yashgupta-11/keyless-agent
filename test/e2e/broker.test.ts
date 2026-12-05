// The broker: the vault and the gateway in a separate process that `run` asks for a
// session over a Unix socket. Here the broker runs as the same OS user (the tests
// cannot create a service user without sudo), so what these prove is the protocol
// and that the run process and its child never hold a value; the cross-user part
// (the kernel keeping the user's processes out of the service's files and memory)
// needs `keyless-agent broker setup` and is not run here.
import { after, before, describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn, type ChildProcess } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { baseEnv, CLI, fakeOpenAiKey, randomAlnum, runCli, startEchoServer, tempDir, type EchoServer } from '../helpers.ts';

const HOST = 'api.broker.test';
let dir: string;
let echo: EchoServer;
let brokerHome: string;
let socket: string;
let broker: ChildProcess;
let adminEnv: NodeJS.ProcessEnv;
let clientEnv: NodeJS.ProcessEnv;
let key: string;
let ph: string;

before(async () => {
  dir = tempDir('broker');
  echo = await startEchoServer([HOST], dir);
  brokerHome = path.join(dir, 'service-vault');
  socket = path.join(dir, 'b.sock');
  const shared = { KEYLESS_AGENT_RESOLVE: `${HOST}:443=127.0.0.1:${echo.port}`, KEYLESS_AGENT_EXTRA_CA: echo.caFile };
  adminEnv = baseEnv(brokerHome, shared);
  key = fakeOpenAiKey();
  assert.equal((await runCli(['init'], adminEnv)).code, 0);
  assert.equal((await runCli(['secret', 'add', 'MAIN_KEY', '--host', HOST], adminEnv, `${key}\n`)).code, 0);
  assert.equal((await runCli(['agent', 'add', 'nothing'], adminEnv)).code, 0);
  broker = spawn(process.execPath, [CLI, 'broker', 'serve', '--socket', socket], { env: adminEnv, stdio: ['ignore', 'ignore', 'pipe'] });
  for (let i = 0; i < 100 && !fs.existsSync(socket); i++) await new Promise((r) => setTimeout(r, 50));
  assert.ok(fs.existsSync(socket), 'the broker is listening');
  // The client: no vault of its own, only the socket.
  clientEnv = baseEnv(path.join(dir, 'no-local-vault'), { KEYLESS_AGENT_BROKER: socket, KEYLESS_AGENT_EXTRA_CA: echo.caFile });
  const list = await runCli(['secret', 'list', '--json'], clientEnv);
  assert.equal(list.code, 0, list.stderr);
  ph = (JSON.parse(list.stdout) as { placeholder: string }[])[0]?.placeholder ?? '';
  assert.ok(ph.includes('keyless_'));
});

after(async () => {
  broker?.kill('SIGTERM');
  await echo.close();
});

describe('run through the broker', () => {
  test('the scoped host gets the real value; the child and the run process hold only placeholders', async () => {
    const pl = 'my $p = 0 + shift; my $m = pack("i3",1,49,$p); my $b = "\\0" x 1048576; my $l = pack("Q", length $b); syscall(202,$m,3,$b,$l,0,0) == 0 or die "procargs: $!"; print substr($b,0,unpack("Q",$l));';
    const parent = process.platform === 'darwin' ? `/usr/bin/perl -e '${pl}' $PPID | tr '\\0' '\\n'` : `tr '\\0' '\\n' < /proc/$PPID/environ`;
    const r = await runCli(['run', '-q', '--', 'sh', '-c', `curl -sS "https://${HOST}/echo" -H "Authorization: Bearer $MAIN_KEY"; echo; ${parent}`], clientEnv);
    assert.equal(r.code, 0, r.stderr);
    const seen = [...echo.requests].reverse().find((x) => x.url === '/echo');
    assert.equal(seen?.headers.authorization, `Bearer ${key}`);
    assert.ok(r.stdout.includes(`Bearer ${ph}`), 'the echo came back as the placeholder');
    assert.ok(r.stdout.includes('KEYLESS_AGENT_BROKER='), 'the probe read the run process (control)');
    assert.ok(!r.stdout.includes(key), 'no real value in the child or in the run process');
  });

  test('the session ends with run: its proxy port is closed afterwards', async () => {
    const r = await runCli(['run', '-q', '--', 'sh', '-c', 'echo "$HTTPS_PROXY"'], clientEnv);
    const port = Number(/:(\d+)$/.exec(r.stdout.trim())?.[1]);
    assert.ok(port > 0);
    await new Promise((res) => setTimeout(res, 200));
    const refused = await new Promise<boolean>((resolve) => {
      const c = net.connect(port, '127.0.0.1');
      c.once('connect', () => {
        c.destroy();
        resolve(false);
      });
      c.once('error', () => resolve(true));
    });
    assert.ok(refused, 'the gateway of a finished session is gone');
  });

  test('a broker folder this user can read is sandboxed like a local vault', { skip: process.platform !== 'darwin' }, async () => {
    const r = await runCli(['run', '-q', '--', 'sh', '-c', `od -An -tx1 "${brokerHome}/master.key"; ls "${brokerHome}" && echo LISTED; true`], clientEnv);
    assert.ok(!r.stdout.includes('LISTED'));
    const master = fs.readFileSync(path.join(brokerHome, 'master.key'));
    assert.ok(!r.stdout.replace(/\s/g, '').includes(master.toString('hex')));
  });

  test('per-agent limits apply, and the socket offers no way to change the vault or read a value', async () => {
    const r = await runCli(['run', '-q', '--agent', 'nothing', '--', 'sh', '-c', 'echo "main=${MAIN_KEY:-unset}"'], clientEnv);
    assert.equal(r.stdout.trim(), 'main=unset');
    for (const req of [{ op: 'add', name: 'X', value: 'y' }, { op: 'get', name: 'MAIN_KEY' }, { op: 'session', agent: 'nobody' }]) {
      const answer = await new Promise<string>((resolve) => {
        const c = net.connect(socket);
        let buf = '';
        c.on('data', (d: Buffer) => (buf += d.toString()));
        c.on('close', () => resolve(buf));
        c.on('connect', () => c.write(`${JSON.stringify(req)}\n`));
      });
      assert.match(answer, /"ok":false/, JSON.stringify(req));
      assert.ok(!answer.includes(key));
    }
  });

  test('list, check and log go through the broker', async () => {
    const check = await runCli(['check', `https://${HOST}/v1`], clientEnv);
    assert.match(check.stdout, /MAIN_KEY \(\$MAIN_KEY\): swapped in \(headers authorization/);
    const log = await runCli(['log', '--tail', '5'], clientEnv);
    assert.match(log.stdout, /"event":"run-end"/);
    assert.ok(!log.stdout.includes(key));
  });
});

describe('broker mode keeps the sandbox', { skip: process.platform !== 'darwin' && 'sandbox probes run on macOS' }, () => {
  test('an old local vault folder left on disk is out of the child\'s reach', async () => {
    const oldHome = String(clientEnv.KEYLESS_AGENT_HOME);
    fs.mkdirSync(oldHome, { recursive: true });
    const secretFile = path.join(oldHome, 'master.key');
    fs.writeFileSync(secretFile, `old-${randomAlnum(24)}`, { mode: 0o600 });
    try {
      const old = fs.readFileSync(secretFile, 'utf8');
      const control = await runCli(['run', '-q', '--no-sandbox', '--', 'sh', '-c', `cat "${secretFile}"; true`], clientEnv);
      assert.ok(control.stdout.includes(old), 'control: without the sandbox the child reads it');
      const r = await runCli(['run', '-q', '--', 'sh', '-c', `cat "${secretFile}"; true`], clientEnv);
      assert.ok(!r.stdout.includes(old));
    } finally {
      fs.unlinkSync(secretFile);
      fs.rmdirSync(oldHome);
    }
  });

  test('the child is sandboxed even when this user cannot list the broker folder', async () => {
    // As set up for real, the broker folder belongs to the service user. Mode 0300 plays
    // that here: the broker (same user) still opens files by name, this user cannot list it.
    // Short paths: a Unix socket path must fit in 104 bytes on macOS, and CI temp folders are long.
    const sock = path.join('/tmp', `ka-p-${process.pid}-${Date.now() % 100000}.sock`);
    const server = net.createServer((c) => c.end('x'));
    await new Promise<void>((res) => server.listen(sock, () => res()));
    fs.chmodSync(brokerHome, 0o300);
    try {
      const probe = `"${process.execPath}" -e 'require("net").connect(${JSON.stringify(sock)}).on("connect",()=>{console.log("CONNECTED");process.exit(0)}).on("error",e=>{console.log("refused "+e.code);process.exit(0)})'`;
      const r = await runCli(['run', '-q', '--', 'sh', '-c', probe], clientEnv);
      assert.equal(r.code, 0, r.stderr);
      assert.match(r.stdout, /refused EPERM/, 'no sandbox: the child reached a Unix socket (and could start sudo)');
    } finally {
      fs.chmodSync(brokerHome, 0o700);
      await new Promise<void>((res) => server.close(() => res()));
    }
  });
});

test('the broker: no more sessions than its limit under simultaneous requests, and idle connections are closed', async () => {
  const home = path.join(dir, `limit-vault-${Date.now()}`);
  const env = baseEnv(home);
  assert.equal((await runCli(['init'], env)).code, 0);
  const { serveBroker } = await import('../../src/broker.ts');
  const sock = path.join('/tmp', `ka-l-${process.pid}-${Date.now() % 100000}.sock`);
  const b = await serveBroker({ home, socket: sock, maxSessions: 2 });
  const prev = process.env.KEYLESS_AGENT_MASTER_KEY;
  delete process.env.KEYLESS_AGENT_MASTER_KEY;
  try {
    const ask = () => new Promise<string>((resolve) => {
      const c = net.connect(sock);
      let buf = '';
      c.on('data', (d: Buffer) => {
        buf += d.toString();
        if (buf.includes('\n')) resolve(buf);
      });
      c.on('close', () => resolve(buf));
      c.on('connect', () => c.write(`${JSON.stringify({ op: 'session', agent: 'default' })}\n`));
    });
    const answers = await Promise.all([ask(), ask(), ask(), ask(), ask()]);
    assert.equal(answers.filter((a) => a.includes('"ok":true')).length, 2, answers.join(' | '));
    const idleClosed = await new Promise<number>((resolve) => {
      const t0 = Date.now();
      const c = net.connect(sock);
      c.on('close', () => resolve(Date.now() - t0));
    });
    assert.ok(idleClosed < 15_000, 'an idle connection is closed');
  } finally {
    if (prev !== undefined) process.env.KEYLESS_AGENT_MASTER_KEY = prev;
    await b.close();
  }
});

test('broker mode with no vault of this user: scan, precommit and clean say values are not looked for', async () => {
  const f = path.join(dir, `bk-${Date.now()}.txt`);
  fs.writeFileSync(f, 'nothing\n');
  const scan = await runCli(['scan', '--no-defaults', '--path', f], clientEnv);
  assert.match(scan.stdout, /broker mode: the vault values are kept by the broker/);
  const clean = await runCli(['clean', '--no-defaults', '--path', f], clientEnv);
  assert.notEqual(clean.code, 0);
  assert.ok(!/init" first/.test(clean.stderr), 'no advice to run init');
  assert.match(clean.stderr, /broker/);
  const guard = await runCli(['guard'], clientEnv, JSON.stringify({ hook_event_name: 'UserPromptSubmit', prompt: 'hi' }));
  assert.match(guard.stderr, /broker mode/);
});

test('broker setup prints the commands and runs none', async () => {
  const r = await runCli(['broker', 'setup'], baseEnv(path.join(dir, 'x')));
  assert.equal(r.code, 0);
  assert.match(r.stdout, process.platform === 'darwin' ? /sudo dscl \. -create \/Users\/_keylessagent UniqueID/ : /sudo useradd --system/);
  assert.match(r.stdout, /Experimental/);
  assert.match(r.stdout, /broker(<\/string><string>| )serve/);
});

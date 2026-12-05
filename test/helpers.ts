// Test helpers: throwaway vault homes, fake secrets, a local TLS echo server
// and a way to run the CLI. Every secret in the tests is generated at run time;
// no real key, and no literal that looks like one, is checked in.
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import https from 'node:https';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import tls from 'node:tls';
import zlib from 'node:zlib';
import { fileURLToPath } from 'node:url';
import { createAuthority, createLeafKey, issueLeaf } from '../src/gateway/x509.ts';

export const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
export const CLI = path.join(ROOT, 'src', 'cli.ts');

export function tempDir(label: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), `keyless-agent-test-${label}-`));
}

const ALNUM = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
export function randomAlnum(n: number): string {
  const bytes = crypto.randomBytes(n);
  let out = '';
  for (const b of bytes) out += ALNUM[b % ALNUM.length];
  return out;
}

/** A fake OpenAI-style project key, built at run time. */
export function fakeOpenAiKey(): string {
  return ['sk', 'proj', randomAlnum(64)].join('-');
}

/** A fake GitHub-style token, built at run time. */
export function fakeGithubToken(): string {
  return ['gh', 'p_', randomAlnum(36)].join('');
}

export interface Recorded {
  host: string;
  method: string;
  url: string;
  headers: Record<string, string | string[] | undefined>;
  body: string;
}

export interface EchoServer {
  port: number;
  caPem: string;
  caFile: string;
  requests: Recorded[];
  close(): Promise<void>;
}

/**
 * An HTTPS server for several host names (by SNI) that records what it got and
 * answers with a JSON echo of it, so the tests can check both what the gateway
 * sent upstream and what the child process saw.
 *  /gzip           echo, gzip-compressed whatever the client asked for
 *  /repo.git/...   401 with a Basic challenge until credentials arrive (git)
 *  POST /store     keeps the body (GET /store?text= keeps the parameter); GET /fetch returns it,
 *                  honouring Range (an API that stores what it is sent)
 *  /upper?text=    the parameter upper-cased (an API that transforms its input)
 *  /status         401 whose reason phrase repeats the Authorization header
 *  /sse            one server-sent event and 16 KiB of comment, then holds the connection open
 */
export async function startEchoServer(hosts: string[], dir: string): Promise<EchoServer> {
  const ca = createAuthority({ permitted: [], unconstrained: true, label: 'test upstream' });
  const key = createLeafKey();
  const contexts = new Map(hosts.map((h) => [h, tls.createSecureContext({ key: key.keyPem, cert: issueLeaf(ca, key, h) })]));
  const requests: Recorded[] = [];
  let stored = '';
  const server = https.createServer(
    {
      SNICallback: (name, cb) => cb(null, contexts.get(name) ?? contexts.get(hosts[0] ?? '')),
      key: key.keyPem,
      cert: issueLeaf(ca, key, hosts[0] ?? 'localhost'),
    },
    (req, res) => {
      const parts: Buffer[] = [];
      req.on('data', (c: Buffer) => parts.push(c));
      req.on('end', () => {
        const rec: Recorded = {
          host: (req.socket as tls.TLSSocket).servername || '',
          method: req.method ?? '',
          url: req.url ?? '',
          headers: req.headers,
          body: Buffer.concat(parts).toString('utf8'),
        };
        requests.push(rec);
        const u = new URL(req.url ?? '/', 'https://x');
        if (u.pathname === '/store') {
          stored = req.method === 'POST' ? rec.body : (u.searchParams.get('text') ?? '');
          res.writeHead(204).end();
          return;
        }
        if (u.pathname === '/fetch') {
          // Honours Range, as most file and blob APIs do.
          const buf = Buffer.from(stored);
          const m = /^bytes=(\d+)-(\d+)$/.exec(String(req.headers.range ?? ''));
          if (m) {
            const s = Number(m[1]);
            const e = Math.min(Number(m[2]), buf.length - 1);
            res.writeHead(206, { 'content-range': `bytes ${s}-${e}/${buf.length}`, 'content-type': 'text/plain' }).end(buf.subarray(s, e + 1));
            return;
          }
          res.writeHead(200, { 'content-type': 'text/plain' }).end(buf);
          return;
        }
        if (u.pathname === '/te-gzip') {
          // The Authorization header echoed back gzip-compressed as a transfer coding.
          res.writeHead(200, { 'content-type': 'application/octet-stream', 'transfer-encoding': 'gzip, chunked' });
          res.end(zlib.gzipSync(Buffer.from(`echo ${String(req.headers.authorization ?? '')}`)));
          return;
        }
        if (u.pathname === '/upper') {
          res.writeHead(200, { 'content-type': 'text/plain' }).end((u.searchParams.get('text') ?? '').toUpperCase());
          return;
        }
        if (u.pathname === '/status') {
          // Some servers put request details in the reason phrase.
          res.statusMessage = `Bad credential ${String(req.headers.authorization ?? '')}`;
          res.writeHead(401, { 'content-type': 'text/plain' }).end('no\n');
          return;
        }
        if (req.url === '/sse') {
          // One event, then more than the scrubber's fixed hold of filler, then the stream
          // stays open: the event must arrive without waiting for the end.
          res.writeHead(200, { 'content-type': 'text/event-stream' });
          res.write('data: {"delta":"hello"}\n\n');
          res.write(`: ${'.'.repeat(16 * 1024)}\n\n`);
          return; // left open on purpose; closeAllConnections ends it
        }
        if ((req.url ?? '').startsWith('/repo.git') && !req.headers.authorization) {
          res.writeHead(401, { 'www-authenticate': 'Basic realm="test"', 'content-type': 'text/plain' }).end('auth needed\n');
          return;
        }
        const body = Buffer.from(JSON.stringify({ seen: rec }));
        if ((req.url ?? '').startsWith('/gzip')) {
          res.writeHead(200, { 'content-type': 'application/json', 'content-encoding': 'gzip', 'x-echo-auth': String(req.headers.authorization ?? '') });
          res.end(zlib.gzipSync(body));
          return;
        }
        res.writeHead(200, { 'content-type': 'application/json', 'content-length': body.length, 'x-echo-auth': String(req.headers.authorization ?? '') });
        res.end(body);
      });
    },
  );
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const caFile = path.join(dir, 'upstream-test-ca.pem');
  fs.writeFileSync(caFile, ca.certPem);
  return {
    port: (server.address() as { port: number }).port,
    caPem: ca.certPem,
    caFile,
    requests,
    close: () =>
      new Promise<void>((resolve) => {
        server.closeAllConnections();
        server.close(() => resolve());
      }),
  };
}

export interface CliResult {
  code: number;
  stdout: string;
  stderr: string;
}

export function runCli(args: string[], env: NodeJS.ProcessEnv, input?: string, cwd?: string): Promise<CliResult> {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [CLI, ...args], { env, cwd, stdio: ['pipe', 'pipe', 'pipe'] });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (d: Buffer) => (stdout += d.toString()));
    child.stderr.on('data', (d: Buffer) => (stderr += d.toString()));
    child.on('error', reject);
    child.on('close', (code) => resolve({ code: code ?? -1, stdout, stderr }));
    child.stdin.end(input ?? '');
  });
}

/** A clean environment for CLI runs: no real proxy settings or vault keys leak in from the developer's shell. */
export function baseEnv(home: string, extra: Record<string, string> = {}): NodeJS.ProcessEnv {
  const keep = ['PATH', 'HOME', 'TMPDIR', 'LANG', 'USER', 'SHELL'];
  const env: NodeJS.ProcessEnv = {};
  for (const k of keep) if (process.env[k]) env[k] = process.env[k];
  return { ...env, KEYLESS_AGENT_HOME: home, ...extra };
}

export const RAW_HOST = 'api.scoped.test';

/** A local TLS server for RAW_HOST with a custom handler, for in-process gateway tests. */
export async function rawUpstream(handler: (req: import('node:http').IncomingMessage, res: import('node:http').ServerResponse) => void) {
  const ca = createAuthority({ permitted: [], unconstrained: true });
  const k = createLeafKey();
  const srv = https.createServer({ key: k.keyPem, cert: issueLeaf(ca, k, RAW_HOST) }, handler);
  await new Promise<void>((r) => srv.listen(0, '127.0.0.1', () => r()));
  return {
    port: (srv.address() as { port: number }).port,
    caPem: ca.certPem,
    close: () => {
      srv.closeAllConnections();
      srv.close();
    },
  };
}

export interface Chunk {
  t: number;
  data: string;
}

/** One raw request through a gateway (CONNECT, TLS, HTTP/1.1); the answer's chunks with arrival times in ms. */
export function rawRequest(gw: { port: number; token: string; caPem: string }, request: string, opts: { host?: string; waitMs?: number } = {}): Promise<Chunk[]> {
  const host = opts.host ?? RAW_HOST;
  return new Promise((resolve, reject) => {
    const c = net.connect(gw.port, '127.0.0.1');
    const auth = Buffer.from(`keyless-agent:${gw.token}`).toString('base64');
    c.write(`CONNECT ${host}:443 HTTP/1.1\r\nHost: ${host}:443\r\nProxy-Authorization: Basic ${auth}\r\n\r\n`);
    c.once('data', (d: Buffer) => {
      if (!/^HTTP\/1\.1 200/.test(d.toString())) return reject(new Error(d.toString()));
      const s = tls.connect({ socket: c, servername: host, ca: gw.caPem });
      const t0 = Date.now();
      const chunks: Chunk[] = [];
      s.on('secureConnect', () => s.write(request));
      s.on('data', (b: Buffer) => chunks.push({ t: Date.now() - t0, data: b.toString('latin1') }));
      s.on('error', () => resolve(chunks));
      s.on('close', () => resolve(chunks));
      if (opts.waitMs) setTimeout(() => s.destroy(), opts.waitMs);
    });
    c.on('error', reject);
  });
}

/** The body of a chunked HTTP/1.1 answer. */
export function dechunk(s: string): string {
  let out = '';
  let rest = s;
  for (;;) {
    const m = /^([0-9a-fA-F]+)\r\n/.exec(rest);
    if (!m) break;
    const n = parseInt(m[1] ?? '0', 16);
    if (n === 0) break;
    out += rest.slice(m[0].length, m[0].length + n);
    rest = rest.slice(m[0].length + n + 2);
  }
  return out;
}

/** A folder holding a `keyless-agent` command that runs this checkout, for hooks that call the bin by name. */
export function binShim(dir: string): string {
  const bin = path.join(dir, 'bin');
  fs.mkdirSync(bin, { recursive: true });
  fs.writeFileSync(path.join(bin, 'keyless-agent'), `#!/bin/sh\nexec "${process.execPath}" "${CLI}" "$@"\n`, { mode: 0o755 });
  return bin;
}

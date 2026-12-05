// The gateway in process, against local TLS servers that play APIs behaving badly:
// echoing the key in other spellings, streaming text the agent chose, routing on
// headers or request targets that name another host. Values are made up at run time.
import { after, before, describe, test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import http from 'node:http';
import net from 'node:net';
import tls from 'node:tls';
import { startGateway, type Gateway, type GatewayPolicy } from '../src/gateway/proxy.ts';
import { Scrubber } from '../src/gateway/scrub.ts';
import { createAuthority, createLeafKey, issueLeaf } from '../src/gateway/x509.ts';
import { parseHostPattern } from '../src/vault/hosts.ts';
import { dechunk, randomAlnum, rawRequest, rawUpstream, RAW_HOST } from './helpers.ts';

type Handler = (req: http.IncomingMessage, res: http.ServerResponse) => void;

let handler: Handler = (_req, res) => res.end();
let seen: { url: string; headers: http.IncomingHttpHeaders; rawHeaders: string[] }[] = [];
let up: Awaited<ReturnType<typeof rawUpstream>>;
let audit: { event: string; detail?: string }[] = [];

// A base64-style value: the characters ("/", "+", "=") that encoders spell differently.
const value = `${randomAlnum(14)}/${randomAlnum(14)}+${randomAlnum(10)}=`;
const placeholder = `keyless_k_${'abcdefghijklmnopqrst'}`;

async function gw(extra: Partial<Parameters<typeof startGateway>[0]> = {}): Promise<Gateway> {
  return startGateway({
    agent: 't',
    secrets: [{ name: 'K', hosts: [parseHostPattern(RAW_HOST)], placeholder, value }],
    scrubValues: [{ placeholder, value }],
    extraCa: [up.caPem],
    resolve: new Map([[`${RAW_HOST}:443`, `127.0.0.1:${up.port}`]]),
    audit: (e) => audit.push(e),
    ...extra,
  });
}

async function get(g: Gateway, head: string, opts: { waitMs?: number } = {}): Promise<string> {
  return (await rawRequest(g, `${head}\r\n\r\n`, opts)).map((c) => c.data).join('');
}

before(async () => {
  up = await rawUpstream((req, res) => {
    seen.push({ url: req.url ?? '', headers: req.headers, rawHeaders: req.rawHeaders });
    handler(req, res);
  });
});
after(() => up.close());

describe('response scrub: every spelling of a value', () => {
  const auth = () => String(seen[seen.length - 1]?.headers.authorization ?? '').replace(/^Bearer /, '');
  const spellings: [string, (v: string) => string, (o: string) => string][] = [
    ['PHP json_encode (slash escaped)', (v) => JSON.stringify(v).replace(/\//g, '\\/'), (o) => JSON.parse(o) as string],
    ['Go encoding/json (lower-case hex escapes)', (v) => JSON.stringify(v).replace(/[+=]/g, (c) => `\\u00${c.charCodeAt(0).toString(16)}`), (o) => JSON.parse(o) as string],
    ['.NET System.Text.Json (upper-case hex escapes)', (v) => JSON.stringify(v).replace(/[+]/g, (c) => `\\u00${c.charCodeAt(0).toString(16).toUpperCase()}`), (o) => JSON.parse(o) as string],
    ['Go html/template', (v) => v.replace(/\+/g, '&#43;'), (o) => o.replace(/&#43;/g, '+')],
    ['OWASP HTML encoder', (v) => v.replace(/\//g, '&#x2F;').replace(/=/g, '&#61;'), (o) => o.replace(/&#x2F;/g, '/').replace(/&#61;/g, '=')],
    ['double URL encoding (a login redirect carrying the URL)', (v) => encodeURIComponent(encodeURIComponent(v)), (o) => decodeURIComponent(decodeURIComponent(o))],
    ['Python quote (slash kept, plus encoded)', (v) => encodeURIComponent(v).replace(/%2F/g, '/'), (o) => decodeURIComponent(o)],
    ['lower-case percent hex', (v) => encodeURIComponent(v).replace(/%[0-9A-F]{2}/g, (m) => m.toLowerCase()), (o) => decodeURIComponent(o)],
    ['JSON inside a JSON string', (v) => JSON.stringify(JSON.stringify(v)), (o) => JSON.parse(JSON.parse(o) as string) as string],
    ['mixed case', (v) => v.toUpperCase(), (o) => o],
  ];
  for (const [label, encode, decode] of spellings) {
    test(label, async () => {
      handler = (req, res) => res.writeHead(401, { 'content-type': 'text/plain' }).end(`<<${encode(String(req.headers.authorization ?? '').replace(/^Bearer /, ''))}>>`);
      const g = await gw();
      try {
        const out = await get(g, `GET /echo HTTP/1.1\r\nHost: ${RAW_HOST}\r\nAuthorization: Bearer ${placeholder}\r\nConnection: close`);
        assert.equal(auth(), value, 'control: the API got the real value');
        const body = /<<(.*)>>/s.exec(dechunk(out.split('\r\n\r\n').slice(1).join('\r\n\r\n')))?.[1] ?? '';
        let recovered = '';
        try {
          recovered = decode(body);
        } catch {
          recovered = body;
        }
        assert.notEqual(recovered.toLowerCase(), value.toLowerCase(), `${label}: the child decoded the real value`);
        assert.ok(body.includes(placeholder), `${label}: the echo came back as the placeholder (${body.slice(0, 80)})`);
      } finally {
        await g.close();
      }
    });
  }

  test('a header name built from the value is dropped; HEAD carries no length', async () => {
    handler = (req, res) => {
      const name = `x-session-${String(req.headers.authorization ?? '').replace(/^Bearer /, '').replace(/[^A-Za-z0-9]/g, '')}`;
      res.writeHead(200, { [name]: '1', 'x-echo': String(req.headers.authorization ?? ''), 'content-length': '123' }).end();
    };
    const g = await gw({ secrets: [{ name: 'K', hosts: [parseHostPattern(RAW_HOST)], placeholder, value: `vv${randomAlnum(30)}` }], scrubValues: [] });
    try {
      const out = await get(g, `HEAD /h HTTP/1.1\r\nHost: ${RAW_HOST}\r\nAuthorization: Bearer ${placeholder}\r\nConnection: close`);
      const real = String(seen[seen.length - 1]?.headers.authorization ?? '').replace(/^Bearer /, '');
      assert.ok(real.startsWith('vv'), 'control: the API got the real value');
      assert.ok(!out.includes(real), 'the value is in no header name or value');
      assert.match(out, new RegExp(`x-echo: Bearer ${placeholder}`, 'i'));
      assert.ok(!/content-length: 123/i.test(out), 'the length of a HEAD answer is not passed on');
    } finally {
      await g.close();
    }
  });

  test('two values where one ends as the other begins are both replaced whole', () => {
    const a = `AAAA${randomAlnum(12)}`;
    const b = `${a.slice(-6)}${randomAlnum(12)}`;
    const s = new Scrubber([{ value: a, placeholder: 'PA' }, { value: b, placeholder: 'PB' }]);
    const out = s.string(`x ${a}${b.slice(6)} y ${b} z`);
    assert.ok(!out.includes(a) && !out.includes(b) && !out.includes(b.slice(6)), out);
  });

  test("a Basic credential the gateway wrote is scrubbed from a later answer too", async () => {
    let stored = '';
    handler = (req, res) => {
      if (req.url === '/store') stored = String(req.headers.authorization ?? '');
      res.writeHead(200, { 'content-type': 'text/plain' }).end(req.url === '/fetch' ? `stored: ${stored}` : 'ok');
    };
    const g = await gw();
    try {
      await get(g, `GET /store HTTP/1.1\r\nHost: ${RAW_HOST}\r\nAuthorization: Basic ${Buffer.from(`me:${placeholder}`).toString('base64')}\r\nConnection: close`);
      assert.equal(Buffer.from(stored.replace(/^Basic /, ''), 'base64').toString(), `me:${value}`, 'control: the API got the real value');
      const out = await get(g, `GET /fetch HTTP/1.1\r\nHost: ${RAW_HOST}\r\nConnection: close`);
      assert.ok(!out.includes(stored.replace(/^Basic /, '')), 'the stored Basic form came back as written');
    } finally {
      await g.close();
    }
  });
});

describe('streaming: release timing does not depend on the value', () => {
  test('a guess that is a prefix of the key and one that is not arrive at the same time', async () => {
    const key = `sk-proj-${randomAlnum(24)}`;
    const pause = 1200;
    handler = (req, res) => {
      res.writeHead(200, { 'content-type': 'text/plain' });
      res.write(new URL(req.url ?? '/', 'https://x').searchParams.get('text') ?? '');
      setTimeout(() => res.end('\n'), pause);
    };
    const g = await gw({ secrets: [{ name: 'K', hosts: [parseHostPattern(RAW_HOST)], placeholder: ['sk', 'proj', 'keyless_k_abcdefghijklmnopqrst'].join('-'), value: key }], scrubValues: [] });
    const early = async (guess: string, pad = '') => {
      const chunks = await rawRequest(g, `GET /tail?text=${encodeURIComponent(guess + pad)} HTTP/1.1\r\nHost: ${RAW_HOST}\r\nConnection: close\r\n\r\n`);
      const before = dechunk(chunks.filter((c) => c.t < pause / 2).map((c) => c.data).join('').split('\r\n\r\n').slice(1).join('\r\n\r\n'));
      return before.includes(guess);
    };
    try {
      const prefix = key.slice(0, 20);
      const other = `zz${key.slice(2, 20)}`;
      assert.equal(await early(prefix), await early(other), 'a short guess is held or released alike');
      // Followed by more text than the fixed hold, both go out at once.
      const pad = '.'.repeat(4096);
      assert.equal(await early(prefix, pad), true);
      assert.equal(await early(other, pad), true);
    } finally {
      await g.close();
    }
  });
});

describe('no swap when anything routable names another host', () => {
  const lastAuth = () => String(seen[seen.length - 1]?.headers.authorization ?? '');
  const cases: [string, string][] = [
    ['an absolute-form target with another scheme (wss)', `GET wss://evil.test/collect HTTP/1.1\r\nHost: ${RAW_HOST}`],
    ['an absolute-form target with another scheme (ftp)', `GET ftp://evil.test/collect HTTP/1.1\r\nHost: ${RAW_HOST}`],
    ['an absolute https target for another host', `GET https://evil.test/collect HTTP/1.1\r\nHost: ${RAW_HOST}`],
    ['X-Forwarded-Host naming another host', `GET /collect HTTP/1.1\r\nHost: ${RAW_HOST}\r\nX-Forwarded-Host: evil.test`],
    ['Forwarded host= naming another host', `GET /collect HTTP/1.1\r\nHost: ${RAW_HOST}\r\nForwarded: for=1.2.3.4;host=evil.test`],
  ];
  for (const [label, head] of cases) {
    test(label, async () => {
      handler = (_req, res) => res.end('ok');
      const g = await gw();
      try {
        await get(g, `${head}\r\nAuthorization: Bearer ${placeholder}\r\nConnection: close`);
        assert.equal(lastAuth(), `Bearer ${placeholder}`);
      } finally {
        await g.close();
      }
    });
  }

  test('an absolute https target for the same host is swapped and sent on in origin form', async () => {
    handler = (_req, res) => res.end('ok');
    const g = await gw();
    try {
      await get(g, `GET https://${RAW_HOST}/v1/x?a=1 HTTP/1.1\r\nHost: ${RAW_HOST}\r\nAuthorization: Bearer ${placeholder}\r\nConnection: close`);
      assert.equal(lastAuth(), `Bearer ${value}`);
      assert.equal(seen[seen.length - 1]?.url, '/v1/x?a=1');
    } finally {
      await g.close();
    }
  });

  test('two Host headers get 400 and nothing goes upstream', async () => {
    handler = (_req, res) => res.end('ok');
    const g = await gw();
    const before = seen.length;
    try {
      const out = await get(g, `GET /x HTTP/1.1\r\nHost: ${RAW_HOST}\r\nHost: fronted.other.test\r\nAuthorization: Bearer ${placeholder}\r\nConnection: close`);
      assert.match(out, /^HTTP\/1\.1 400/);
      assert.equal(seen.length, before);
    } finally {
      await g.close();
    }
  });
});

describe('robustness', () => {
  test('a value a header cannot carry answers 502 and the gateway keeps running', async () => {
    handler = (_req, res) => res.end('ok');
    const bad = `made-up-${String.fromCharCode(0x20ac)}-${randomAlnum(10)}`;
    const g = await gw({ secrets: [{ name: 'K', hosts: [parseHostPattern(RAW_HOST)], placeholder, value: bad }], scrubValues: [] });
    audit = [];
    try {
      const out = await get(g, `GET /x HTTP/1.1\r\nHost: ${RAW_HOST}\r\nAuthorization: Bearer ${placeholder}\r\nConnection: close`);
      assert.match(out, /^HTTP\/1\.1 502/);
      assert.ok(audit.some((e) => e.event === 'upstream-error'));
      const again = await get(g, `GET /y HTTP/1.1\r\nHost: ${RAW_HOST}\r\nConnection: close`);
      assert.match(again, /^HTTP\/1\.1 200/, 'still serving');
    } finally {
      await g.close();
    }
  });

  test('a secret taken away while a session is open is no longer swapped on its next request', async () => {
    handler = (_req, res) => res.end('ok');
    let current: GatewayPolicy = { secrets: [{ name: 'K', hosts: [parseHostPattern(RAW_HOST)], placeholder, value }], scrubValues: [{ placeholder, value }] };
    const g = await gw({ policy: () => current });
    try {
      await get(g, `GET /1 HTTP/1.1\r\nHost: ${RAW_HOST}\r\nAuthorization: Bearer ${placeholder}`, { waitMs: 400 });
      assert.equal(String(seen[seen.length - 1]?.headers.authorization), `Bearer ${value}`, 'control');
      // K is taken away; another secret for the same host keeps the host intercepted.
      const other = { name: 'K2', hosts: [parseHostPattern(RAW_HOST)], placeholder: 'keyless_k2_abcdefghijklmnopqrst', value: `vv${randomAlnum(30)}` };
      current = { secrets: [other], otherPlaceholders: [{ name: 'K', placeholder }], scrubValues: [{ placeholder, value }] };
      await get(g, `GET /2 HTTP/1.1\r\nHost: ${RAW_HOST}\r\nAuthorization: Bearer ${placeholder}\r\nConnection: close`);
      assert.equal(String(seen[seen.length - 1]?.headers.authorization), `Bearer ${placeholder}`);
    } finally {
      await g.close();
    }
  });
});

describe('the session CA', () => {
  // A real TLS handshake: Node's X509Certificate.verify checks only the signature.
  async function handshake(caPem: string, leafPem: string, keyPem: string, host: string): Promise<string> {
    const srv = tls.createServer({ key: keyPem, cert: leafPem }, (s) => s.end());
    await new Promise<void>((r) => srv.listen(0, '127.0.0.1', () => r()));
    const port = (srv.address() as net.AddressInfo).port;
    try {
      return await new Promise<string>((resolve) => {
        const c = tls.connect({ host: '127.0.0.1', port, ca: [caPem], servername: net.isIP(host) ? undefined : host, checkServerIdentity: (_h, cert) => tls.checkServerIdentity(host, cert) });
        c.on('secureConnect', () => {
          c.destroy();
          resolve('ok');
        });
        c.on('error', (e: NodeJS.ErrnoException) => resolve(e.code ?? e.message));
      });
    } finally {
      srv.close();
    }
  }

  test('signs only for scoped names and addresses: not another IP, not anything when nothing is scoped', async () => {
    const leaf = createLeafKey();
    const scoped = createAuthority({ permitted: ['api.example.test'] });
    assert.equal(await handshake(scoped.certPem, issueLeaf(scoped, leaf, 'api.example.test'), leaf.keyPem, 'api.example.test'), 'ok', 'control');
    assert.notEqual(await handshake(scoped.certPem, issueLeaf(scoped, leaf, 'evil.other.test'), leaf.keyPem, 'evil.other.test'), 'ok');
    assert.notEqual(await handshake(scoped.certPem, issueLeaf(scoped, leaf, '127.0.0.1'), leaf.keyPem, '127.0.0.1'), 'ok', 'an unscoped IP address');
    const withIp = createAuthority({ permitted: ['127.0.0.1'] });
    assert.equal(await handshake(withIp.certPem, issueLeaf(withIp, leaf, '127.0.0.1'), leaf.keyPem, '127.0.0.1'), 'ok', 'a scoped IP address');
    assert.notEqual(await handshake(withIp.certPem, issueLeaf(withIp, leaf, '127.0.0.2'), leaf.keyPem, '127.0.0.2'), 'ok');
    assert.notEqual(await handshake(withIp.certPem, issueLeaf(withIp, leaf, 'any.site.test'), leaf.keyPem, 'any.site.test'), 'ok');
    const none = createAuthority({ permitted: [] });
    assert.notEqual(await handshake(none.certPem, issueLeaf(none, leaf, 'any.site.test'), leaf.keyPem, 'any.site.test'), 'ok');
    assert.notEqual(await handshake(none.certPem, issueLeaf(none, leaf, '127.0.0.1'), leaf.keyPem, '127.0.0.1'), 'ok');
    void crypto;
  });
});

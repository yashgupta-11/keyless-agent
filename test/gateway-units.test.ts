import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { Readable } from 'node:stream';
import { createAuthority, createLeafKey, issueLeaf } from '../src/gateway/x509.ts';
import { SwapStream } from '../src/gateway/swap.ts';
import { childEnv } from '../src/gateway/env.ts';
import { startGateway } from '../src/gateway/proxy.ts';
import { Scrubber, ScrubStream } from '../src/gateway/scrub.ts';
import { parseHostPattern } from '../src/vault/hosts.ts';
import { dechunk, randomAlnum, rawRequest, rawUpstream, RAW_HOST } from './helpers.ts';

test('session CA and leaf parse and verify; CA is name-constrained', () => {
  const ca = createAuthority({ permitted: ['api.allowed.test', 'example.com', '127.0.0.1'] });
  const caCert = new crypto.X509Certificate(ca.certPem);
  assert.equal(caCert.ca, true);
  const leaf = createLeafKey();
  const good = new crypto.X509Certificate(issueLeaf(ca, leaf, 'api.allowed.test'));
  assert.ok(good.verify(caCert.publicKey));
  assert.ok(good.checkIssued(caCert));
  assert.equal(good.checkHost('api.allowed.test'), 'api.allowed.test');
  assert.equal(good.ca, false);
  const ip = new crypto.X509Certificate(issueLeaf(ca, leaf, '127.0.0.1'));
  assert.equal(ip.checkIP('127.0.0.1'), '127.0.0.1');
  // Long names: no CN, SAN only.
  const long = `${'a'.repeat(70)}.example.com`;
  assert.equal(new crypto.X509Certificate(issueLeaf(ca, leaf, long)).checkHost(long), long);
});

test('SwapStream finds matches split across chunk boundaries', async () => {
  const from = 'PLACEHOLDER_abcdefghij';
  const to = 'real-value-that-is-longer-than-the-placeholder';
  const input = `start ${from} middle ${from} end`;
  for (let size = 1; size <= input.length; size++) {
    const chunks: Buffer[] = [];
    for (let i = 0; i < input.length; i += size) chunks.push(Buffer.from(input.slice(i, i + size)));
    const out: Buffer[] = [];
    await new Promise<void>((resolve, reject) => {
      Readable.from(chunks).pipe(new SwapStream([{ from, to }])).on('data', (d: Buffer) => out.push(d)).on('end', resolve).on('error', reject);
    });
    assert.equal(Buffer.concat(out).toString(), `start ${to} middle ${to} end`, `chunk size ${size}`);
  }
});

test('child env: placeholders in, real values out, CA vars set, plain HTTP proxy not set', () => {
  const secret = { env: 'API_KEY', placeholder: 'keyless_api_key_aaaaaaaaaaaaaaaaaaaa', value: 'real-secret-value-1234567890' };
  const env = childEnv({
    base: { PATH: '/bin', API_KEY: secret.value, OTHER: `x${secret.value}y` },
    proxyUrl: 'http://keyless-agent:t@127.0.0.1:1',
    files: { caFile: '/tmp/ca.pem', bundleFile: '/tmp/bundle.pem' },
    agent: 'default',
    secrets: [secret],
  });
  assert.equal(env.API_KEY, secret.placeholder);
  assert.equal(env.OTHER, `x${secret.placeholder}y`);
  assert.ok(!Object.values(env).some((v) => v?.includes(secret.value)));
  assert.equal(env.NODE_EXTRA_CA_CERTS, '/tmp/ca.pem');
  for (const k of ['SSL_CERT_FILE', 'REQUESTS_CA_BUNDLE', 'CURL_CA_BUNDLE', 'GIT_SSL_CAINFO']) assert.equal(env[k], '/tmp/bundle.pem');
  assert.equal(env.HTTP_PROXY, undefined);
  assert.equal(env.NODE_USE_ENV_PROXY, '1');
});

test('SwapStream passes a chunk on at once unless its tail could start a pattern', async () => {
  const s = new SwapStream([{ from: 'secret-value-123', to: 'ph' }]);
  const got: string[] = [];
  s.on('data', (d: Buffer) => got.push(d.toString()));
  s.write(Buffer.from('data: {"delta":"hello"}\n\n'));
  await new Promise((r) => setImmediate(r));
  assert.equal(got.join(''), 'data: {"delta":"hello"}\n\n', 'nothing held back');
  s.write(Buffer.from('x secret-'));
  await new Promise((r) => setImmediate(r));
  assert.equal(got.join('').endsWith('x '), true, 'a possible pattern start is held');
  s.end(Buffer.from('value-123 y'));
  await new Promise((r) => s.on('end', r));
  assert.equal(got.join(''), 'data: {"delta":"hello"}\n\nx ph y');
});

// Base64 of a value. The gateway itself writes one (a Basic credential, "user:<value>"
// in base64), and an API that keeps request headers (a request log, a webhook
// inspector) can serve it back in any later answer, in this session or the next.
// The value's bytes can sit at any of three offsets in a base64 group, so the
// scrubber matches each offset, and the one to three characters at each end that
// mix value bits with their neighbours go with it.
const b64Cases = () => {
  const value = `${randomAlnum(13)}/${randomAlnum(9)}+${randomAlnum(7)}`;
  const out: { label: string; full: string; expected: string; value: string }[] = [];
  for (const url of [false, true]) {
    for (let pre = 0; pre <= 5; pre++) {
      for (const post of ['', 'x', 'xy', 'xyz']) {
        const enc = (b: Buffer) => (url ? b.toString('base64url') : b.toString('base64'));
        const prefix = 'u'.repeat(pre) + (pre > 0 ? ':' : '');
        const full = enc(Buffer.from(`${prefix}${value}${post}`));
        // Characters that carry any bit of the value: from floor(8p/6) to ceil(8(p+v)/6).
        const first = Math.floor((8 * prefix.length) / 6);
        const last = Math.ceil((8 * (prefix.length + value.length)) / 6);
        const expected = `${full.slice(0, first)}PH${full.slice(last).replace(/^=+/, '')}`;
        out.push({ label: `${url ? 'base64url' : 'base64'} prefix ${prefix.length} suffix ${post.length}`, full, expected, value });
      }
    }
  }
  return out;
};

test('scrub: base64 of a value at every offset, both alphabets, with no value bits left at either end', () => {
  for (const c of b64Cases()) {
    const s = new Scrubber([{ value: c.value, placeholder: 'PH' }]);
    assert.equal(s.string(`<${c.full}>`), `<${c.expected}>`, c.label);
  }
});

test('scrub: base64 of a value split across chunks of every size is still replaced whole', async () => {
  for (const c of b64Cases().filter((_, i) => i % 7 === 0)) {
    const input = `head ${c.full} tail`;
    for (let size = 1; size <= input.length; size += 3) {
      const chunks: Buffer[] = [];
      for (let i = 0; i < input.length; i += size) chunks.push(Buffer.from(input.slice(i, i + size)));
      const out: Buffer[] = [];
      await new Promise<void>((resolve, reject) => {
        Readable.from(chunks).pipe(new ScrubStream(new Scrubber([{ value: c.value, placeholder: 'PH' }]))).on('data', (d: Buffer) => out.push(d)).on('end', resolve).on('error', reject);
      });
      assert.equal(Buffer.concat(out).toString(), `head ${c.expected} tail`, `${c.label}, chunk size ${size}`);
    }
  }
});

test('a Basic credential the gateway wrote and an API stored is scrubbed when served in the next session', async () => {
  const value = `vv${randomAlnum(34)}`;
  const placeholder = 'keyless_k_abcdefghijklmnopqrst';
  let stored = '';
  const up = await rawUpstream((req, res) => {
    if (req.url === '/store') stored = String(req.headers.authorization ?? '');
    res.writeHead(200, { 'content-type': 'text/plain' }).end(req.url === '/fetch' ? `stored: ${stored}` : 'ok');
  });
  const gw = () =>
    startGateway({
      agent: 't',
      secrets: [{ name: 'K', hosts: [parseHostPattern(RAW_HOST)], placeholder, value }],
      extraCa: [up.caPem],
      resolve: new Map([[`${RAW_HOST}:443`, `127.0.0.1:${up.port}`]]),
    });
  const get = async (g: Awaited<ReturnType<typeof gw>>, head: string) => (await rawRequest(g, `${head}\r\nHost: ${RAW_HOST}\r\nConnection: close\r\n\r\n`)).map((c) => c.data).join('');
  try {
    for (const user of ['me', 'ab', 'xyz']) {
      const g1 = await gw();
      await get(g1, `GET /store HTTP/1.1\r\nAuthorization: Basic ${Buffer.from(`${user}:${placeholder}`).toString('base64')}`);
      await g1.close();
      assert.equal(Buffer.from(stored.replace(/^Basic /, ''), 'base64').toString(), `${user}:${value}`, 'control: the API stored the real value');
      const g2 = await gw();
      const out = await get(g2, 'GET /fetch HTTP/1.1');
      await g2.close();
      const served = /stored: Basic (\S*)/.exec(dechunk(out.split('\r\n\r\n').slice(1).join('\r\n\r\n')))?.[1] ?? '';
      assert.ok(served.includes(placeholder), `user ${user}: served as ${served}`);
      const decoded = Buffer.from(served.replace(placeholder, ''), 'base64').toString('latin1');
      assert.ok(!decoded.includes(value.slice(2, 8)) && !decoded.includes(value.slice(-6)), `user ${user}: no part of the value decodes`);
    }
  } finally {
    up.close();
  }
});

// How long the scrub takes must not depend on how much of a value the text shares:
// a matcher that stops at the first differing character took about 6 times as long
// on text full of 20-character prefixes of the key as on text with none, and the
// difference showed through the gateway as the time to echo a large body. Each body
// is the same length and shape; only how many leading characters of the key each
// guess gets right differs.
test('scrub time does not depend on how many characters of the value a guess gets right', () => {
  const value = `sk-proj-${randomAlnum(40)}`;
  const s = new Scrubber([{ value, placeholder: 'PH' }]);
  const body = (k: number) => {
    const wrong = value[k] === 'a' ? 'b' : 'a';
    const unit = `${value.slice(0, k)}${wrong}${'#'.repeat(40)}`.slice(0, 40) + ' ';
    return Buffer.from(unit.repeat(Math.floor((1 << 20) / unit.length)));
  };
  const time = (b: Buffer) => {
    const t = process.hrtime.bigint();
    let carry = Buffer.alloc(0);
    for (let i = 0; i < b.length; i += 16384) carry = s.process(Buffer.concat([carry, b.subarray(i, i + 16384)]), false).rest;
    s.process(carry, true);
    return Number(process.hrtime.bigint() - t);
  };
  const none = body(0);
  const many = body(30);
  for (let i = 0; i < 2; i++) time(none), time(many);
  const a: number[] = [];
  const b: number[] = [];
  for (let i = 0; i < 15; i++) {
    a.push(time(none));
    b.push(time(many));
  }
  // The fastest of 15 interleaved runs each; the bound leaves room for a loaded machine
  // (other jobs, CI runners), while the matcher that stopped early took about 5 times as long.
  const ratio = Math.min(...b) / Math.min(...a);
  assert.ok(ratio < 2 && ratio > 1 / 2, `30 shared characters took ${ratio.toFixed(2)} times as long as none`);
});

test('scrub: an HTML reference whose "&" is a JSON escape (an HTML page through a JSON encoder)', () => {
  const value = `${randomAlnum(12)}+${randomAlnum(12)}"${randomAlnum(6)}`;
  const s = new Scrubber([{ value, placeholder: 'PH' }]);
  const bs = String.fromCharCode(0x5c);
  const amp = `${bs}u0026`;
  const spellings = [
    value.replace(/\+/g, `${amp}#43;`).replace(/"/g, `${amp}#34;`), // Go html/template, then encoding/json
    value.replace(/\+/g, `${amp}#x2B;`).replace(/"/g, `${amp}quot;`), // .NET HtmlEncode, then System.Text.Json
    value.replace(/\+/g, `${bs}${amp}#43;`).replace(/"/g, `${bs}${amp}#34;`), // the same inside a JSON string again
  ];
  for (const sp of spellings) assert.equal(s.string(`{"e":"${sp}"}`), '{"e":"PH"}', sp);
});

test('scrub: every mix of spellings, one per character, inside random text, is found', () => {
  const bs = String.fromCharCode(0x5c);
  const hex2 = (c: number) => c.toString(16).padStart(2, '0');
  const spell = (ch: string): string[] => {
    const c = ch.charCodeAt(0);
    return [
      ch,
      ch.toUpperCase(),
      `%${hex2(c).toUpperCase()}`,
      `%25${hex2(c)}`,
      `%252525${hex2(c)}`,
      `&#${c};`,
      `&#x00${hex2(c)};`,
      `${bs}u00${hex2(c)}`,
      `${bs}${bs}u00${hex2(c).toUpperCase()}`,
      `${bs}u0026#${c};`,
      ...(ch === '/' ? [`${bs}/`, `${bs}${bs}${bs}/`, '&sol;'] : []),
      ...(ch === '+' ? ['&plus;', `${bs}u0026plus;`] : []),
      ...(ch === ' ' ? ['+'] : []),
    ];
  };
  for (let round = 0; round < 200; round++) {
    const value = `${randomAlnum(6)}/${randomAlnum(5)}+${randomAlnum(4)} ${randomAlnum(3)}`;
    const s = new Scrubber([{ value, placeholder: 'PH' }]);
    const spelled = [...value].map((ch) => {
      const all = spell(ch);
      return all[crypto.randomInt(all.length)] ?? ch;
    }).join('');
    const noise = () => randomAlnum(crypto.randomInt(0, 6)) + ['', '%', '&', bs, '%25', '&#'][crypto.randomInt(6)];
    const text = `${noise()}${spelled}${noise()}`;
    const out = s.string(text);
    assert.ok(out.includes('PH') && !out.includes(spelled), `${spelled} in ${JSON.stringify(text)} gave ${JSON.stringify(out)}`);
  }
});

test('scrub: two overlapping values in long spellings, split into two chunks at every point, leave nothing in clear', async () => {
  // v1's last character is v2's first. Written in 12-byte references the pair is longer
  // than the hold, so a chunk boundary can fall between the two matches.
  const ref = (str: string) => [...str].map((c) => `&#x${c.charCodeAt(0).toString(16).padStart(8, '0')};`).join('');
  for (let round = 0; round < 3; round++) {
    const shared = randomAlnum(1);
    const v1 = randomAlnum(31) + shared;
    const v2 = shared + randomAlnum(31);
    const sc = new Scrubber([{ value: v1, placeholder: 'PH1' }, { value: v2, placeholder: 'PH2' }]);
    const spellings = [ref(v1.slice(0, -1)) + shared + ref(v2.slice(1)), v1 + v2.slice(1), ref(v1) + ref(v2.slice(1))];
    for (const sp of spellings) {
      const text = Buffer.from(`${'x'.repeat(300)}${sp}${'y'.repeat(40)}`, 'latin1');
      const pieces = [ref(v2.slice(8)), v2.slice(8), ref(v1.slice(0, 24)), v1.slice(0, 24)];
      for (let k = 1; k < text.length; k++) {
        const st = new ScrubStream(sc);
        const out: Buffer[] = [];
        st.on('data', (d: Buffer) => out.push(d));
        const done = new Promise((res) => st.on('end', res));
        st.write(text.subarray(0, k));
        st.write(text.subarray(k));
        st.end();
        await done;
        const o = Buffer.concat(out).toString('latin1');
        const left = pieces.find((pc) => o.includes(pc));
        assert.equal(left, undefined, `split at ${k} of ${text.length}: part of a value left in clear`);
      }
    }
  }
});

test('a swapped request goes upstream with the canonical Host, whatever spelling the client used', async () => {
  const value = `vv${randomAlnum(30)}`;
  const placeholder = 'keyless_k_abcdefghijklmnopqrst';
  const seen: { host?: string; auth?: string }[] = [];
  const up = await rawUpstream((req, res) => {
    seen.push({ host: req.headers.host, auth: req.headers.authorization });
    res.end('ok');
  });
  const g = await startGateway({
    agent: 't',
    secrets: [{ name: 'K', hosts: [parseHostPattern(RAW_HOST)], placeholder, value }],
    extraCa: [up.caPem],
    resolve: new Map([[`${RAW_HOST}:443`, `127.0.0.1:${up.port}`]]),
  });
  try {
    for (const head of [`GET /a HTTP/1.1\r\nHost: ${RAW_HOST.toUpperCase()}.`, `GET /b HTTP/1.1\r\nHost: [${RAW_HOST}]`, `GET /c HTTP/1.1\r\nHost: ${RAW_HOST}:8443`, 'GET /d HTTP/1.0']) {
      await rawRequest(g, `${head}\r\nAuthorization: Bearer ${placeholder}\r\nConnection: close\r\n\r\n`);
      const last = seen[seen.length - 1];
      assert.equal(last?.auth, `Bearer ${value}`, `${head}: control, swapped`);
      assert.equal(last?.host, RAW_HOST, `${head}: the Host that went upstream`);
    }
  } finally {
    await g.close();
    up.close();
  }
});

test('a wildcard scope is constrained as ".domain" (subdomains only, a form LibreSSL also matches at a label boundary)', async () => {
  const { execFileSync } = await import('node:child_process');
  const fs = await import('node:fs');
  const openssl = ['/usr/bin/openssl', '/opt/homebrew/opt/openssl@3/bin/openssl'].find((b) => fs.existsSync(b));
  if (!openssl) return;
  const g = await startGateway({ agent: 't', secrets: [{ name: 'K', hosts: [parseHostPattern('*.wild.test'), parseHostPattern('api.exact.test')], placeholder: 'keyless_k_abcdefghijklmnopqrst', value: `vv${randomAlnum(30)}` }] });
  try {
    const dir = (await import('./helpers.ts')).tempDir('nc');
    fs.writeFileSync(`${dir}/ca.pem`, g.caPem);
    const text = execFileSync(openssl, ['x509', '-in', `${dir}/ca.pem`, '-noout', '-text'], { encoding: 'utf8' });
    assert.match(text, /DNS:\.wild\.test/);
    assert.match(text, /DNS:api\.exact\.test/);
    assert.ok(!/DNS:wild\.test/.test(text), 'the apex of a wildcard scope is not permitted');
  } finally {
    await g.close();
  }
});

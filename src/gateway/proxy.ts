// The gateway: a local HTTPS proxy that a child process is pointed at.
//
// For a CONNECT to a host that one of the agent's secrets is scoped to, it
// terminates TLS with a leaf from the session CA, swaps placeholders for real
// values in that request only, forwards it with full upstream certificate
// checks, and scrubs the real value back out of the response. Every other
// CONNECT is a blind byte tunnel: we never see or change that traffic, so a
// placeholder sent anywhere else leaves exactly as the agent wrote it.
import crypto from 'node:crypto';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import tls from 'node:tls';
import util from 'node:util';
import zlib from 'node:zlib';
import { pipeline, type Readable } from 'node:stream';
import type { AuditEvent } from '../audit.ts';
import { hostMatches, normalizeHost, type HostPattern } from '../vault/hosts.ts';
import { createAuthority, createLeafKey, issueLeaf } from './x509.ts';
import { SwapStream, swapString, type Pair } from './swap.ts';
import { positionsOf, swapRequestTarget } from './inject.ts';
import { Scrubber, ScrubStream } from './scrub.ts';

export interface GatewaySecret {
  name: string;
  hosts: HostPattern[];
  placeholder: string;
  /** Also swap inside request bodies (opt-in). */
  body?: boolean;
  /** Header names to swap in (default DEFAULT_HEADERS). */
  headers?: string[];
  /** Query parameter names whose whole value may be the placeholder. */
  query?: string[];
  /** Path templates ("/bot{}/"). */
  paths?: string[];
  value: string;
}

/** What the gateway swaps and scrubs, looked up again for every request. */
export interface GatewayPolicy {
  secrets: GatewaySecret[];
  otherPlaceholders?: { name: string; placeholder: string }[];
  scrubValues?: { placeholder: string; value: string }[];
}

export interface GatewayOptions {
  agent: string;
  /**
   * Secrets this agent may use at the start. They fix the hosts the session CA may
   * sign for; with no policy they are also what every request uses.
   */
  secrets: GatewaySecret[];
  /**
   * The current secrets, placeholders and scrub values, called for every CONNECT and
   * every request: a secret removed, rotated or taken from the agent while a session
   * is open stops being swapped in on its next request.
   */
  policy?: () => GatewayPolicy;
  /** Placeholders of vault secrets this agent may not use, only to log attempts. */
  otherPlaceholders?: { name: string; placeholder: string }[];
  /**
   * Every vault value (allowed for this agent or not), scrubbed from every answer
   * of an intercepted host: a value stored through another agent's session must
   * not come back through this one.
   */
  scrubValues?: { placeholder: string; value: string }[];
  /** Proxy password the child must present; generated when absent. */
  token?: string;
  /** Extra PEM certificates trusted for upstream TLS (corporate roots, tests). */
  extraCa?: string[];
  /** "host:port" -> "addr:port" overrides for where to dial (tests, split DNS). */
  resolve?: Map<string, string>;
  audit?: (e: AuditEvent) => void;
  /** Largest request body (bytes) buffered for placeholder swaps. Larger bodies pass unchanged. */
  maxBodyBytes?: number;
}

export interface Gateway {
  port: number;
  url: string;
  token: string;
  caPem: string;
  close(): Promise<void>;
}

interface Intercept {
  host: string;
  port: number;
}

// Headers that describe one hop, never forwarded as they are.
const HOP = new Set(['proxy-authorization', 'proxy-connection', 'connection', 'keep-alive', 'transfer-encoding', 'te', 'trailer', 'upgrade']);

/**
 * Mozilla's roots plus the OS store. With envChosen false, the OS store is left out
 * when the environment chooses it: on Linux and other systems that use OpenSSL's
 * default store, Node reads that store from SSL_CERT_FILE and SSL_CERT_DIR when they
 * are set (seen on Ubuntu: a CA named in SSL_CERT_FILE was trusted with the real
 * values). The gateway's upstream checks take extra roots only from
 * KEYLESS_AGENT_EXTRA_CA. The child's own bundle (env.ts) keeps them: its traffic
 * carries no real values.
 */
export function systemRoots(envChosen = true): string[] {
  const t = tls as unknown as { getCACertificates?: (kind: string) => string[] };
  const roots = new Set<string>(tls.rootCertificates);
  const fromEnv = process.platform !== 'darwin' && process.platform !== 'win32' && Boolean(process.env.SSL_CERT_FILE || process.env.SSL_CERT_DIR);
  if (fromEnv && !envChosen) return [...roots];
  if (typeof t.getCACertificates === 'function') {
    // Node 22.15+/23.8+: include the OS store, so corporate roots keep working.
    try {
      for (const c of t.getCACertificates('system')) roots.add(c);
    } catch {
      /* not available on this platform */
    }
  }
  return [...roots];
}

function parseAuthority(target: string): { host: string; port: number } | null {
  const v6 = /^\[([^\]]+)\]:(\d+)$/.exec(target);
  const m = v6 ?? /^([^:]+):(\d+)$/.exec(target);
  if (!m || !m[1] || !m[2]) return null;
  const port = Number(m[2]);
  if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
  return { host: normalizeHost(m[1]), port };
}

function dialTarget(opts: GatewayOptions, host: string, port: number): { host: string; port: number } {
  const key = `${host}:${port}`;
  const over = opts.resolve?.get(key);
  if (!over) return { host, port };
  const parsed = parseAuthority(over.startsWith('[') || over.split(':').length === 2 ? over : `[${over}]`);
  return parsed ?? { host, port };
}

function tokenOk(header: string | undefined, token: string): boolean {
  if (!header) return false;
  const m = /^basic\s+(.+)$/i.exec(header.trim());
  if (!m || !m[1]) return false;
  const decoded = Buffer.from(m[1], 'base64').toString('utf8');
  const pass = decoded.slice(decoded.indexOf(':') + 1);
  const a = crypto.createHash('sha256').update(pass).digest();
  const b = crypto.createHash('sha256').update(token).digest();
  return crypto.timingSafeEqual(a, b);
}

/**
 * Swap inside one header value, for the secrets that declare this header.
 * Basic credentials are decoded first, since git and curl -u base64 them.
 */
function swapHeader(name: string, value: string, secrets: GatewaySecret[], hit: (p: Pair) => void): string {
  const pairs = secrets.filter((s) => positionsOf(s).headers.includes(name)).map((s) => ({ from: s.placeholder, to: s.value }));
  if (pairs.length === 0) return value;
  if (name === 'authorization') {
    const m = /^(basic\s+)([A-Za-z0-9+/=]+)\s*$/i.exec(value);
    if (m && m[1] && m[2]) {
      const decoded = Buffer.from(m[2], 'base64').toString('utf8');
      const swapped = swapString(decoded, pairs, hit);
      if (swapped !== decoded) return `${m[1]}${Buffer.from(swapped, 'utf8').toString('base64')}`;
    }
  }
  return swapString(value, pairs, hit);
}

/**
 * Node settings in the environment of the gateway's own process that would weaken it,
 * which no option on a request can undo, or null. Settings that a request option can
 * undo are undone where the upstream request is made (rejectUnauthorized, minVersion,
 * ciphers, an explicit CA list and agent). A Node debugger is refused by the CLI.
 *  - A TLS key log (--tls-keylog in NODE_OPTIONS or the node flags) writes the session
 *    keys of every upstream connection to a file the sandboxed child can read; with a
 *    capture of the traffic (packet capture is open to admin users once Wireshark's
 *    helper is installed) that decrypts the real values.
 *  - NODE_DEBUG naming https (or http, tls, net, fetch, undici, or a wildcard) prints
 *    each upstream request's options, real Authorization header included, to stderr.
 */
export function gatewayProcessRisk(): string | null {
  // Asked of Node itself rather than read from NODE_OPTIONS: Node also takes
  // "--tls_keylog", quoted options and the node flags, and a text check missed those.
  const probe = new tls.TLSSocket(null as unknown as net.Socket);
  const keylog = probe.listenerCount('keylog') > 0;
  probe.destroy();
  if (keylog) return 'a TLS key log is on (--tls-keylog in NODE_OPTIONS or the node flags): it would write the keys of every upstream connection to a file';
  const on = ['https', 'http', 'tls', 'net', 'http2', 'fetch', 'undici'].filter((s) => util.debuglog(s).enabled);
  if (on.length > 0) return `NODE_DEBUG names ${on.join(', ')}: Node would print each upstream request, real values included, to stderr`;
  return null;
}

function decoderFor(encoding: string | undefined): NodeJS.ReadWriteStream | null | 'unsupported' {
  const e = (encoding ?? '').trim().toLowerCase();
  if (e === '' || e === 'identity') return null;
  if (e === 'gzip' || e === 'x-gzip') return zlib.createGunzip();
  if (e === 'deflate') return zlib.createInflate();
  if (e === 'br') return zlib.createBrotliDecompress();
  return 'unsupported';
}

export async function startGateway(opts: GatewayOptions): Promise<Gateway> {
  const risk = gatewayProcessRisk();
  if (risk) throw new Error(`refusing to start the gateway: ${risk}. Unset it in the shell that starts keyless-agent.`);
  const token = opts.token ?? crypto.randomBytes(24).toString('hex');
  const audit = opts.audit ?? (() => {});
  const maxBody = opts.maxBodyBytes ?? 1 << 20;
  const permitted = [...new Set(opts.secrets.flatMap((s) => s.hosts.map((h) => h.host)))];
  // The CA's name constraints: a wildcard scope as ".example.com" (subdomains only, which
  // is what *.example.com means, and the form LibreSSL also matches at a label boundary),
  // an exact scope as its name. LibreSSL (macOS's curl) matches an exact-name constraint
  // as a text suffix, so for it a leaf for "xapi.example.com" would pass a constraint for
  // "api.example.com"; no constraint form fixes that for exact names. The CA key never
  // leaves this process and leaves are issued only for scoped hosts.
  const constraintNames = [...new Set(opts.secrets.flatMap((s) => s.hosts.map((h) => (h.wildcard ? `.${h.host}` : h.host))))];
  const policy = (): GatewayPolicy =>
    opts.policy ? opts.policy() : { secrets: opts.secrets, otherPlaceholders: opts.otherPlaceholders, scrubValues: opts.scrubValues };
  const scopedFor = (secrets: GatewaySecret[], host: string, port: number) => secrets.filter((s) => s.hosts.some((p) => hostMatches(p, host, port)));
  const ca = createAuthority({ permitted: constraintNames, label: opts.agent });
  const leafKey = createLeafKey();
  const contexts = new Map<string, tls.SecureContext>();
  const upstreamCa = [...systemRoots(false), ...(opts.extraCa ?? [])];
  const intercepts = new WeakMap<net.Socket, Intercept>();
  const sockets = new Set<net.Socket>();
  const upstreamAgent = new https.Agent({ keepAlive: true, maxSockets: 32 });

  function contextFor(host: string): tls.SecureContext {
    let ctx = contexts.get(host);
    if (!ctx) {
      ctx = tls.createSecureContext({ key: leafKey.keyPem, cert: issueLeaf(ca, leafKey, host) });
      contexts.set(host, ctx);
    }
    return ctx;
  }

  const track = (s: net.Socket) => {
    sockets.add(s);
    s.once('close', () => sockets.delete(s));
  };

  // ---- intercepted requests ---------------------------------------------

  const inner = http.createServer((req, res) => {
    const ctx = intercepts.get(req.socket);
    if (!ctx) {
      res.writeHead(500).end();
      return;
    }
    const method = req.method ?? 'GET';
    const pathOnly = (req.url ?? '/').split('?')[0] ?? '/';
    // RFC 9112: a request with more than one Host header is answered 400. Node keeps
    // only the first in req.headers.host, so checking that alone let a request name the
    // scoped host first, get the swap, and reach another host behind a shared front end
    // through the second header.
    const hostCount = req.rawHeaders.filter((_, i) => i % 2 === 0 && req.rawHeaders[i]?.toLowerCase() === 'host').length;
    if (hostCount > 1) {
      req.resume();
      res.writeHead(400, { 'content-type': 'text/plain', connection: 'close' }).end('keyless-agent: more than one Host header\n');
      return;
    }
    const now = policy();
    const scopedNow = scopedFor(now.secrets, ctx.host, ctx.port);
    const refusedLogged = new Set<string>();
    // A placeholder outside its declared positions leaves unchanged; say where, so a
    // user whose API wants the key elsewhere can declare that position.
    const refused = (s: GatewaySecret, where: string) => {
      const k = `${s.name}\n${where}`;
      if (refusedLogged.has(k)) return;
      refusedLogged.add(k);
      audit({ event: 'not-swapped', agent: opts.agent, secret: s.name, host: ctx.host, method, path: pathOnly, detail: `placeholder in ${where}, not a declared position` });
    };
    // The real value goes only to the host this tunnel was opened for. It is not swapped in
    // when anything that front ends route on names another host:
    //  - the Host header;
    //  - the request target: only origin form ("/path") and an absolute http(s) URL for
    //    this same host count. Go's net/http (and the Caddy and Traefik fronts built on it)
    //    route on the authority of an absolute target of any scheme, so "wss://other/x"
    //    or "ftp://other/x" would deliver the key to another tenant of a shared front. An
    //    accepted absolute target is sent on in origin form, so the upstream never sees
    //    an authority from the client;
    //  - X-Forwarded-Host, X-Original-Host, X-Host and the host of a Forwarded header,
    //    which some fronts route on.
    const hostHeader = normalizeHost((req.headers.host ?? ctx.host).replace(/:\d+$/, ''));
    const rawTarget = req.url ?? '/';
    let urlHost = ctx.host;
    let originTarget = rawTarget;
    if (!rawTarget.startsWith('/')) {
      urlHost = '';
      if (/^https?:\/\//i.test(rawTarget)) {
        try {
          const u = new URL(rawTarget);
          urlHost = normalizeHost(u.hostname);
          originTarget = `${u.pathname}${u.search}`;
        } catch {
          urlHost = '';
        }
      }
    }
    const forwardedHosts: string[] = [];
    for (let i = 0; i + 1 < req.rawHeaders.length; i += 2) {
      const n = (req.rawHeaders[i] ?? '').toLowerCase();
      const v = req.rawHeaders[i + 1] ?? '';
      if (n === 'x-forwarded-host' || n === 'x-original-host' || n === 'x-host') forwardedHosts.push(...v.split(','));
      if (n === 'forwarded') for (const m of v.matchAll(/host="?([^";,]+)"?/gi)) forwardedHosts.push(m[1] ?? '');
    }
    const forwardedOk = forwardedHosts.every((h) => normalizeHost(h.trim().replace(/:\d+$/, '')) === ctx.host);
    const sameHost = hostHeader === ctx.host && urlHost === ctx.host && forwardedOk;
    const usable = sameHost ? scopedNow : [];
    const toRealBody: Pair[] = usable.filter((s) => s.body).map((s) => ({ from: s.placeholder, to: s.value }));
    const used = new Set<string>();
    const hit = (p: Pair) => used.add(p.from);

    // A placeholder of a secret that is not allowed here stays as it is; log the attempt.
    const others = [
      ...(now.otherPlaceholders ?? []),
      ...now.secrets.filter((s) => !usable.includes(s)).map((s) => ({ name: s.name, placeholder: s.placeholder })),
    ];
    const seen = `${req.url ?? ''}\n${req.rawHeaders.join('\n')}`;
    for (const o of others) {
      if (seen.includes(o.placeholder)) audit({ event: 'out-of-scope', agent: opts.agent, secret: o.name, host: sameHost ? ctx.host : `${ctx.host} (Host: ${hostHeader})`, method, path: pathOnly });
    }

    const headers: string[] = [];
    // A request that gets the swap goes on with the Host the check compared, written the
    // one canonical way: the client's spelling ("API.X.COM.", "[api.x.com]", a port that
    // is not the tunnel's) matched after normalising, but a front end that routes on the
    // raw text could send it to another site. A request with no Host (HTTP/1.0) gets one.
    const canonicalHost = `${net.isIPv6(ctx.host) ? `[${ctx.host}]` : ctx.host}${ctx.port === 443 ? '' : `:${ctx.port}`}`;
    if (sameHost) headers.push('Host', canonicalHost);
    let contentLength: number | null = null;
    let chunked = false;
    for (let i = 0; i + 1 < req.rawHeaders.length; i += 2) {
      const name = req.rawHeaders[i] ?? '';
      const value = req.rawHeaders[i + 1] ?? '';
      const lower = name.toLowerCase();
      if (lower === 'transfer-encoding') chunked = /chunked/i.test(value);
      // Range requests would let an agent fetch a stored copy of a value a few bytes at
      // a time, each piece too short to recognise: intercepted hosts always answer whole.
      if (HOP.has(lower) || lower === 'accept-encoding' || lower === 'range' || lower === 'if-range') continue;
      if (lower === 'host' && sameHost) continue;
      if (lower === 'content-length') {
        contentLength = Number(value);
        continue;
      }
      const swapped = swapHeader(lower, value, usable, hit);
      for (const s of usable) {
        if (swapped.includes(s.placeholder)) refused(s, `header ${lower}`);
      }
      headers.push(name, swapped);
    }
    // Every answer from an intercepted host is scrubbed, so ask for it uncompressed
    // (and decode anyway if the server ignores this).
    headers.push('Accept-Encoding', 'identity');
    const target = swapRequestTarget(sameHost ? originTarget : rawTarget, usable.map((s) => ({ placeholder: s.placeholder, value: s.value, positions: positionsOf(s) })));
    const path = target.url;
    for (const p of target.used) used.add(p);
    for (const r of target.refused) {
      const s = usable.find((x) => x.placeholder === r.placeholder);
      if (s) refused(s, 'url');
    }

    // Scrub list: every vault value, whatever this particular request carried (a key
    // stored by an earlier request, in this session or another, or through another
    // agent's session, can come back in a later answer). Every spelling of each is
    // matched, and so is its base64 (src/gateway/scrub.ts): that covers the forms the
    // gateway itself writes into a request (a Basic credential is base64 of
    // "user:<value>"; a URL value is percent-encoded) without remembering them, so a
    // form written in one session is still caught when an API serves it in the next.
    const scrubber = new Scrubber([...now.secrets, ...(now.scrubValues ?? [])].map((s) => ({ value: s.value, placeholder: s.placeholder })));

    const send = (body: Buffer | Readable | null, length: number | null) => {
      const outHeaders = [...headers];
      if (length !== null) outHeaders.push('Content-Length', String(length));
      else if (body && !Buffer.isBuffer(body)) outHeaders.push('Transfer-Encoding', 'chunked');
      const dest = dialTarget(opts, ctx.host, ctx.port);
      let upReq: http.ClientRequest;
      try {
        upReq = https.request({
        host: dest.host,
        port: dest.port,
        servername: net.isIP(ctx.host) ? undefined : ctx.host,
        method,
        path,
        headers: outHeaders as unknown as http.OutgoingHttpHeaders,
        setHost: false,
        // Set here rather than left to Node's defaults, which the environment of this
        // process can change: NODE_TLS_REJECT_UNAUTHORIZED=0 turns certificate checks off
        // for every request that does not say otherwise (a variable developers keep in a
        // shell profile), and --tls-min-v1.0 or --tls-cipher-list in NODE_OPTIONS lower
        // the defaults. The CA list is explicit too, so NODE_EXTRA_CA_CERTS, SSL_CERT_FILE
        // and --use-openssl-ca add nothing; the agent is our own, so HTTPS_PROXY with
        // NODE_USE_ENV_PROXY does not route this traffic.
        rejectUnauthorized: true,
        minVersion: 'TLSv1.2',
        ciphers: crypto.constants.defaultCoreCipherList,
        ca: upstreamCa,
        agent: dest.host === ctx.host ? upstreamAgent : false,
        checkServerIdentity: (_h, cert) => tls.checkServerIdentity(ctx.host, cert),
      });
      } catch (err) {
        // A header Node will not send (a value with a character a header cannot carry).
        // Thrown synchronously: uncaught, it would end the whole gateway.
        audit({ event: 'upstream-error', agent: opts.agent, host: ctx.host, method, path: pathOnly, detail: (err as NodeJS.ErrnoException).code ?? 'request refused' });
        if (body && !Buffer.isBuffer(body)) body.resume();
        if (!res.headersSent) res.writeHead(502, { 'content-type': 'text/plain' }).end('keyless-agent: the request could not be sent (a header holds a character HTTP cannot carry)\n');
        return;
      }
      upReq.on('response', (upRes) => {
        const resHeaders: string[] = [];
        const noBody = method === 'HEAD' || upRes.statusCode === 204 || upRes.statusCode === 304 || (upRes.statusCode ?? 0) < 200;
        const decoder = noBody ? null : decoderFor(upRes.headers['content-encoding']);
        // Node removes chunked framing and nothing else: a body sent with "Transfer-Encoding:
        // gzip, chunked" arrives still compressed, the header is dropped as hop-by-hop, and the
        // child could inflate a value the scrubber never saw.
        const transferCodings = String(upRes.headers['transfer-encoding'] ?? '').split(',').map((t) => t.trim().toLowerCase()).filter(Boolean);
        const otherTransfer = transferCodings.some((t) => t !== 'chunked');
        for (let i = 0; i + 1 < upRes.rawHeaders.length; i += 2) {
          const name = upRes.rawHeaders[i] ?? '';
          const lower = name.toLowerCase();
          if (HOP.has(lower)) continue;
          // The length goes too for HEAD: it would tell the length of a stored value.
          if (lower === 'content-length' || (!noBody && lower === 'content-encoding')) continue;
          // Header names are server text too (a session header named after the credential).
          // A name the scrub changed is dropped: it would not be a meaningful header.
          if (scrubber.string(name) !== name) continue;
          resHeaders.push(name, scrubber.string(upRes.rawHeaders[i + 1] ?? ''));
        }
        for (const s of usable.filter((x) => used.has(x.placeholder))) {
          audit({ event: 'inject', agent: opts.agent, secret: s.name, host: ctx.host, method, path: pathOnly, status: upRes.statusCode });
        }
        if (decoder === 'unsupported' || otherTransfer) {
          // We cannot read this encoding, so we cannot promise the key is not in it: refuse rather than pass it on.
          upRes.resume();
          res.writeHead(502, { 'content-type': 'text/plain' }).end('keyless-agent: upstream answered in an encoding the gateway cannot check\n');
          return;
        }
        // The reason phrase is server text too: some servers put request details in it.
        res.writeHead(upRes.statusCode ?? 502, scrubber.string(upRes.statusMessage ?? ''), resHeaders as unknown as http.OutgoingHttpHeaders);
        if (noBody) {
          upRes.resume();
          res.end();
          return;
        }
        const fail = (err: Error | null | undefined) => {
          if (err) res.destroy();
        };
        if (decoder) pipeline(upRes, decoder, new ScrubStream(scrubber), res, fail);
        else pipeline(upRes, new ScrubStream(scrubber), res, fail);
      });
      upReq.on('error', (err: NodeJS.ErrnoException) => {
        audit({ event: 'upstream-error', agent: opts.agent, host: ctx.host, method, path: pathOnly, detail: err.code ?? err.message });
        if (!res.headersSent) {
          res.writeHead(502, { 'content-type': 'text/plain' }).end(`keyless-agent: could not reach ${ctx.host}: ${err.code ?? err.message}\n`);
        } else {
          res.destroy();
        }
      });
      if (body === null) upReq.end();
      else if (Buffer.isBuffer(body)) upReq.end(body);
      else pipeline(body, upReq, () => {});
    };

    // Bodies are swapped only for secrets added with --body: content in a body can be stored,
    // transformed or streamed back (an LLM asked to repeat it backwards, SSE deltas split
    // across events), and no response scrub can catch every transformed copy.
    const hasBody = chunked || (contentLength !== null && contentLength > 0);
    if (!hasBody) {
      req.resume();
      send(null, contentLength === 0 ? 0 : null);
    } else if (toRealBody.length === 0) {
      send(req, chunked ? null : contentLength);
    } else if (contentLength !== null && contentLength <= maxBody) {
      const parts: Buffer[] = [];
      req.on('data', (c: Buffer) => parts.push(c));
      req.on('end', () => {
        const body = Buffer.from(swapString(Buffer.concat(parts).toString('latin1'), toRealBody.map((p) => ({ from: p.from, to: Buffer.from(p.to, 'utf8').toString('latin1') })), hit), 'latin1');
        send(body, body.length);
      });
    } else if (chunked) {
      send(req.pipe(new SwapStream(toRealBody, hit)), null);
    } else {
      // Large fixed-length body: forward untouched (a placeholder inside it is not swapped).
      send(req, contentLength);
    }
  });
  inner.on('upgrade', (_req, socket: net.Socket) => {
    socket.end('HTTP/1.1 501 Not Implemented\r\nContent-Length: 0\r\nConnection: close\r\n\r\n');
  });
  inner.on('clientError', (_err, socket: net.Socket) => socket.destroy());

  // ---- the proxy port ----------------------------------------------------

  const server = http.createServer((_req, res) => {
    res.writeHead(405, { 'content-type': 'text/plain' }).end('keyless-agent gateway: only HTTPS (CONNECT) traffic is handled\n');
  });
  server.on('connection', track);
  server.on('clientError', (_err, socket: net.Socket) => socket.destroy());
  server.on('connect', (req: http.IncomingMessage, client: net.Socket, head: Buffer) => {
    client.on('error', () => {});
    if (!tokenOk(req.headers['proxy-authorization'], token)) {
      audit({ event: 'proxy-auth-failed', agent: opts.agent, detail: 'missing or wrong proxy token' });
      client.end('HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm="keyless-agent"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n');
      return;
    }
    const target = parseAuthority(req.url ?? '');
    if (!target) {
      client.end('HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n');
      return;
    }
    // Only hosts the session CA may sign for can be intercepted; of those, the ones a
    // current secret is scoped to are.
    const scoped = scopedFor(policy().secrets, target.host, target.port).filter((s) => s.hosts.some((h) => permitted.includes(h.host)));
    if (scoped.length === 0) {
      const dest = dialTarget(opts, target.host, target.port);
      const upstream = net.connect({ host: dest.host, port: dest.port });
      track(upstream);
      let open = false;
      upstream.once('connect', () => {
        open = true;
        client.write('HTTP/1.1 200 Connection Established\r\n\r\n');
        if (head.length > 0) upstream.write(head);
        upstream.pipe(client);
        client.pipe(upstream);
      });
      upstream.on('error', () => {
        if (!open) client.end('HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n');
        else client.destroy();
      });
      client.on('close', () => upstream.destroy());
      return;
    }
    client.write('HTTP/1.1 200 Connection Established\r\n\r\n');
    if (head.length > 0) client.unshift(head);
    const secure = new tls.TLSSocket(client, { isServer: true, secureContext: contextFor(target.host), ALPNProtocols: ['http/1.1'] });
    secure.on('error', () => client.destroy());
    intercepts.set(secure, { host: target.host, port: target.port });
    inner.emit('connection', secure);
  });

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => resolve());
  });
  const port = (server.address() as net.AddressInfo).port;
  return {
    port,
    token,
    url: `http://keyless-agent:${token}@127.0.0.1:${port}`,
    caPem: ca.certPem,
    close: async () => {
      upstreamAgent.destroy();
      for (const s of sockets) s.destroy();
      inner.close();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}

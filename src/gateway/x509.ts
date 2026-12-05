// A minimal X.509 v3 certificate writer (DER), enough for a session CA and the
// leaf certificates the gateway presents for scoped hosts.
//
// Why our own: Node can make keys and sign but cannot build certificates, and
// the usual libraries (node-forge, @peculiar/x509 and its asn1 stack) would be
// the largest dependency in a security tool. This writes only the fields we
// need, with ECDSA P-256 / SHA-256, and every certificate is parsed back by
// Node's X509Certificate in the tests and verified by curl, Node and Python.
import crypto from 'node:crypto';
import net from 'node:net';

// ---- DER primitives ------------------------------------------------------

function derLength(n: number): Buffer {
  if (n < 0x80) return Buffer.from([n]);
  const bytes: number[] = [];
  let v = n;
  while (v > 0) {
    bytes.unshift(v & 0xff);
    v = Math.floor(v / 256);
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function tlv(tag: number, body: Buffer): Buffer {
  return Buffer.concat([Buffer.from([tag]), derLength(body.length), body]);
}

const seq = (...parts: Buffer[]): Buffer => tlv(0x30, Buffer.concat(parts));
const set = (...parts: Buffer[]): Buffer => tlv(0x31, Buffer.concat(parts));
const octets = (b: Buffer): Buffer => tlv(0x04, b);
const bool = (v: boolean): Buffer => tlv(0x01, Buffer.from([v ? 0xff : 0x00]));
const utf8 = (s: string): Buffer => tlv(0x0c, Buffer.from(s, 'utf8'));
const explicit = (n: number, body: Buffer): Buffer => tlv(0xa0 + n, body);
const bitString = (b: Buffer, unusedBits = 0): Buffer => tlv(0x03, Buffer.concat([Buffer.from([unusedBits]), b]));

function unsignedInt(raw: Buffer): Buffer {
  let i = 0;
  while (i < raw.length - 1 && raw[i] === 0) i++;
  let b = raw.subarray(i);
  if ((b[0] ?? 0) & 0x80) b = Buffer.concat([Buffer.from([0]), b]);
  return tlv(0x02, b);
}

function oid(dotted: string): Buffer {
  const parts = dotted.split('.').map(Number);
  const out: number[] = [40 * (parts[0] ?? 0) + (parts[1] ?? 0)];
  for (const p of parts.slice(2)) {
    const stack = [p & 0x7f];
    let v = Math.floor(p / 128);
    while (v > 0) {
      stack.unshift((v & 0x7f) | 0x80);
      v = Math.floor(v / 128);
    }
    out.push(...stack);
  }
  return tlv(0x06, Buffer.from(out));
}

function time(d: Date): Buffer {
  const p = (n: number) => String(n).padStart(2, '0');
  const body = `${p(d.getUTCMonth() + 1)}${p(d.getUTCDate())}${p(d.getUTCHours())}${p(d.getUTCMinutes())}${p(d.getUTCSeconds())}Z`;
  const y = d.getUTCFullYear();
  // RFC 5280: UTCTime through 2049, GeneralizedTime from 2050.
  return y < 2050 ? tlv(0x17, Buffer.from(`${p(y % 100)}${body}`)) : tlv(0x18, Buffer.from(`${y}${body}`));
}

function name(cn: string | null, org: string): Buffer {
  const rdns = [set(seq(oid('2.5.4.10'), utf8(org)))];
  if (cn) rdns.push(set(seq(oid('2.5.4.3'), utf8(cn))));
  return seq(...rdns);
}

function ipBytes(ip: string): Buffer {
  if (net.isIPv4(ip)) return Buffer.from(ip.split('.').map(Number));
  // Expand an IPv6 literal to 16 bytes.
  const [head = '', tail = ''] = ip.split('::');
  const h = head ? head.split(':') : [];
  const t = ip.includes('::') ? (tail ? tail.split(':') : []) : [];
  const groups = ip.includes('::') ? [...h, ...Array(8 - h.length - t.length).fill('0'), ...t] : h;
  const out = Buffer.alloc(16);
  groups.forEach((g, i) => out.writeUInt16BE(parseInt(g, 16), i * 2));
  return out;
}

/** GeneralName: dNSName [2] or iPAddress [7], both IMPLICIT. */
function generalName(host: string, ipMask = false): Buffer {
  if (net.isIP(host)) {
    const addr = ipBytes(host);
    return tlv(0x87, ipMask ? Buffer.concat([addr, Buffer.alloc(addr.length, 0xff)]) : addr);
  }
  return tlv(0x82, Buffer.from(host, 'ascii'));
}

function extension(id: string, critical: boolean, value: Buffer): Buffer {
  return critical ? seq(oid(id), bool(true), octets(value)) : seq(oid(id), octets(value));
}

const ECDSA_SHA256 = seq(oid('1.2.840.10045.4.3.2'));

function keyId(spki: Buffer): Buffer {
  return crypto.createHash('sha256').update(spki).digest().subarray(0, 20);
}

function serial(): Buffer {
  const b = crypto.randomBytes(16);
  b[0] = ((b[0] ?? 0) & 0x7f) | 0x01;
  return unsignedInt(b);
}

function toPem(der: Buffer): string {
  const b64 = der.toString('base64').match(/.{1,64}/g)?.join('\n') ?? '';
  return `-----BEGIN CERTIFICATE-----\n${b64}\n-----END CERTIFICATE-----\n`;
}

function signCert(tbs: Buffer, key: crypto.KeyObject): Buffer {
  const sig = crypto.sign('sha256', tbs, { key, dsaEncoding: 'der' });
  return seq(tbs, ECDSA_SHA256, bitString(sig));
}

// ---- public API ----------------------------------------------------------

export interface CertAuthority {
  certPem: string;
  key: crypto.KeyObject;
  keyId: Buffer;
  subject: Buffer;
}

export interface CaOptions {
  /** Hosts the CA may sign for (name constraints). Wildcard scopes pass their base domain. */
  permitted: string[];
  days?: number;
  label?: string;
  /** No name constraints at all: only for test servers that stand in for many hosts. */
  unconstrained?: boolean;
}

/**
 * A fresh CA for one gateway session. Its private key exists only in the gateway's
 * memory, and its name constraints limit it to the scoped hosts: a leaf it signs for
 * any other host name or IP address fails verification in clients that check name
 * constraints (OpenSSL, LibreSSL, BoringSSL, Go and others), so even a stolen copy
 * could not impersonate another site to the child process.
 *
 * RFC 5280 constrains each name type on its own: a CA with only dNSName subtrees
 * still validates a leaf for any IP address. So the extension always holds a
 * dNSName subtree (the scoped names, or "invalid", a reserved name that matches
 * nothing, when none is scoped), the scoped IP addresses, and an excluded subtree
 * for every IP address family with no scoped address. With no scoped host at all
 * the CA can sign for nothing anyone would accept.
 */
export function createAuthority(opts: CaOptions): CertAuthority {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const spki = publicKey.export({ type: 'spki', format: 'der' });
  const kid = keyId(spki);
  const now = Date.now();
  const subject = name(`keyless-agent session ${crypto.randomBytes(4).toString('hex')}${opts.label ? ` ${opts.label}` : ''}`, 'keyless-agent');
  const exts: Buffer[] = [
    extension('2.5.29.19', true, seq(bool(true), unsignedInt(Buffer.from([0])))), // CA, pathLen 0
    extension('2.5.29.15', true, bitString(Buffer.from([0x86]), 1)), // digitalSignature, keyCertSign, cRLSign
    extension('2.5.29.14', false, octets(kid)),
  ];
  if (!opts.unconstrained) {
    const hosts = [...new Set(opts.permitted.map((h) => h.toLowerCase()))];
    const names = hosts.filter((h) => !net.isIP(h));
    const ips = hosts.filter((h) => net.isIP(h));
    const permitted = [...(names.length > 0 ? names : ['invalid']), ...ips].map((h) => seq(generalName(h, true)));
    const excluded: Buffer[] = [];
    if (!ips.some((ip) => net.isIPv4(ip))) excluded.push(seq(tlv(0x87, Buffer.alloc(8))));
    if (!ips.some((ip) => net.isIPv6(ip))) excluded.push(seq(tlv(0x87, Buffer.alloc(32))));
    exts.push(extension('2.5.29.30', true, seq(tlv(0xa0, Buffer.concat(permitted)), ...(excluded.length > 0 ? [tlv(0xa1, Buffer.concat(excluded))] : []))));
  }
  const tbs = seq(
    explicit(0, unsignedInt(Buffer.from([2]))),
    serial(),
    ECDSA_SHA256,
    subject,
    seq(time(new Date(now - 5 * 60_000)), time(new Date(now + (opts.days ?? 30) * 86_400_000))),
    subject,
    spki,
    explicit(3, seq(...exts)),
  );
  return { certPem: toPem(signCert(tbs, privateKey)), key: privateKey, keyId: kid, subject };
}

export interface LeafKey {
  key: crypto.KeyObject;
  keyPem: string;
  spki: Buffer;
}

export function createLeafKey(): LeafKey {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  return {
    key: privateKey,
    keyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
    spki: publicKey.export({ type: 'spki', format: 'der' }),
  };
}

/** A server certificate for one host name or IP, signed by the session CA. */
export function issueLeaf(ca: CertAuthority, leaf: LeafKey, host: string, days = 30): string {
  const now = Date.now();
  const cn = !net.isIP(host) && host.length <= 64 ? host : null;
  const exts = [
    extension('2.5.29.19', true, seq()),
    extension('2.5.29.15', true, bitString(Buffer.from([0x80]), 7)), // digitalSignature
    extension('2.5.29.37', false, seq(oid('1.3.6.1.5.5.7.3.1'))), // serverAuth
    extension('2.5.29.17', false, seq(generalName(host))),
    extension('2.5.29.14', false, octets(keyId(leaf.spki))),
    extension('2.5.29.35', false, seq(tlv(0x80, ca.keyId))),
  ];
  const tbs = seq(
    explicit(0, unsignedInt(Buffer.from([2]))),
    serial(),
    ECDSA_SHA256,
    ca.subject,
    seq(time(new Date(now - 5 * 60_000)), time(new Date(now + days * 86_400_000))),
    name(cn, 'keyless-agent'),
    leaf.spki,
    explicit(3, seq(...exts)),
  );
  return toPem(signCert(tbs, ca.key));
}

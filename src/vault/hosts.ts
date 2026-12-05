// Host scope patterns: which destinations a secret may be sent to.
//
// Forms: "api.example.com", "*.example.com" (any subdomain, not the apex),
// either with an optional ":port" (default 443), and IP literals. A bare "*" or
// a wildcard anywhere but the leftmost label is refused: a scope that matches
// everything would turn the gateway into a key-for-anyone service.
import net from 'node:net';

export interface HostPattern {
  raw: string;
  /** Lowercased host without the "*." prefix. */
  host: string;
  wildcard: boolean;
  port: number;
}

const LABEL = /^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$/;

/**
 * Suffixes under which other people get names: two-label public suffixes and common shared
 * hosting domains. A wildcard directly under one of these would send the key to anyone's
 * subdomain, so it is refused. Not the whole Public Suffix List (no dependency); for any
 * other wildcard `secret add` prints what it covers.
 */
export const SHARED_SUFFIXES = new Set([
  'co.uk', 'org.uk', 'me.uk', 'ltd.uk', 'plc.uk', 'net.uk', 'ac.uk', 'gov.uk', 'com.au', 'net.au', 'org.au', 'edu.au',
  'co.nz', 'org.nz', 'co.jp', 'ne.jp', 'or.jp', 'co.in', 'net.in', 'org.in', 'co.za', 'com.br', 'com.cn', 'com.mx',
  'com.ar', 'com.tr', 'com.sg', 'com.hk', 'com.tw', 'co.kr', 'co.il', 'com.my', 'com.ph', 'co.id', 'com.vn',
  'github.io', 'gitlab.io', 'vercel.app', 'netlify.app', 'pages.dev', 'workers.dev', 'herokuapp.com', 'appspot.com',
  'firebaseapp.com', 'web.app', 'supabase.co', 'amazonaws.com', 'cloudfront.net', 'azurewebsites.net', 'blob.core.windows.net',
  'fly.dev', 'onrender.com', 'glitch.me', 'ngrok.io', 'ngrok-free.app', 'ngrok.app', 'repl.co', 'replit.dev', 'railway.app',
  'deno.dev', 'surge.sh', 'run.app', 'cloudfunctions.net', 'azurestaticapps.net', 'trycloudflare.com', 'loca.lt',
]);

export function normalizeHost(host: string): string {
  let h = host.trim().toLowerCase();
  if (h.startsWith('[') && h.endsWith(']')) h = h.slice(1, -1);
  if (h.endsWith('.')) h = h.slice(0, -1);
  return h;
}

export function parseHostPattern(input: string): HostPattern {
  const raw = input.trim();
  if (raw.includes('://') || raw.includes('/')) throw new Error(`host "${raw}" must be a host name, not a URL`);
  let hostPart = raw;
  let port = 443;
  const v6 = /^\[([^\]]+)\](?::(\d+))?$/.exec(raw);
  if (v6) {
    hostPart = v6[1] ?? '';
    if (v6[2]) port = Number(v6[2]);
    if (!net.isIPv6(hostPart)) throw new Error(`"${raw}": [${hostPart}] is not an IPv6 address`);
  } else if ((raw.match(/:/g) ?? []).length >= 2) {
    // Unbracketed with two or more colons: an IPv6 address, taken whole. Splitting off a
    // trailing ":digits" as a port turned "2001:db8::a:1" into 2001:db8::a port 1, a
    // different machine. A port on an IPv6 address needs the [addr]:port form.
    if (!net.isIPv6(raw)) throw new Error(`"${raw}" is not a valid IPv6 address (write a port as [address]:port)`);
    hostPart = raw;
  } else {
    const m = /^(.*?)(?::(\d+))?$/.exec(raw);
    hostPart = m?.[1] ?? raw;
    if (m?.[2]) port = Number(m[2]);
  }
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error(`bad port in "${raw}"`);
  let host = normalizeHost(hostPart);
  let wildcard = false;
  if (host.startsWith('*.')) {
    wildcard = true;
    host = host.slice(2);
  }
  if (net.isIP(host)) {
    if (wildcard) throw new Error(`"${raw}": a wildcard cannot apply to an IP address`);
    return { raw, host, wildcard, port };
  }
  const labels = host.split('.');
  if (host.length === 0 || host.length > 253 || labels.some((l) => !LABEL.test(l))) {
    throw new Error(`"${raw}" is not a valid host pattern (use api.example.com or *.example.com)`);
  }
  if (wildcard && labels.length < 2) throw new Error(`"${raw}" is too broad; wildcards need at least example.com under them`);
  if (wildcard && SHARED_SUFFIXES.has(host)) {
    throw new Error(`"${raw}" covers names other people register or create (${host} is a public suffix or a shared hosting domain); scope your own name instead, for example myproject.${host}`);
  }
  return { raw, host, wildcard, port };
}

export function hostMatches(pattern: HostPattern, host: string, port: number): boolean {
  if (port !== pattern.port) return false;
  const h = normalizeHost(host);
  if (!pattern.wildcard) return h === pattern.host;
  return h.endsWith(`.${pattern.host}`) && h.length > pattern.host.length + 1;
}

export function formatPattern(p: HostPattern): string {
  const host = net.isIPv6(p.host) ? `[${p.host}]` : p.host;
  return `${p.wildcard ? '*.' : ''}${host}${p.port === 443 ? '' : `:${p.port}`}`;
}

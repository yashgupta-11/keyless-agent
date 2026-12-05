// Where in a request a secret may be swapped in.
//
// Each secret declares its positions: header names, query parameter names and
// path templates (plus request bodies with --body). Anywhere else, the
// placeholder leaves unchanged. Without this, an agent could put the
// placeholder in any field that the API stores, transforms or forwards (a
// "text" parameter that is echoed upper-cased, a webhook URL the API calls, a
// note it reads back later through another host name) and get the real value
// back in a form no response scrub can recognise. Auth headers are the one
// place APIs do not hand back, so they are the default.

/** Headers swapped when a secret declares none. */
export const DEFAULT_HEADERS = ['authorization', 'x-api-key', 'api-key', 'x-goog-api-key'];

const HEADER_NAME = /^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,64}$/;
const QUERY_NAME = /^[A-Za-z0-9._~-]{1,64}$/;
// Headers that must never carry a secret: hop-by-hop, routing and framing.
const REFUSED_HEADERS = new Set([
  'host', 'content-length', 'transfer-encoding', 'connection', 'proxy-authorization', 'proxy-connection',
  'keep-alive', 'te', 'trailer', 'upgrade', 'range', 'if-range', 'content-type', 'accept-encoding',
]);

export interface Positions {
  headers: string[];
  query: string[];
  paths: string[];
  body: boolean;
}

export function parseHeaderName(name: string): string {
  const n = name.trim().toLowerCase();
  if (!HEADER_NAME.test(n)) throw new Error(`"${name}" is not a header name`);
  if (REFUSED_HEADERS.has(n)) throw new Error(`a secret cannot be swapped into the ${n} header`);
  return n;
}

export function parseQueryName(name: string): string {
  const n = name.trim();
  if (!QUERY_NAME.test(n)) throw new Error(`"${name}" is not a query parameter name (letters, digits, . _ ~ -)`);
  return n;
}

/**
 * A path template is a path prefix with "{}" where the secret goes, e.g.
 * "/bot{}/" for https://api.telegram.org/bot<token>/sendMessage. The request
 * path must start with the template, so the value lands only in that one segment.
 */
export function parsePathTemplate(template: string): string {
  const t = template.trim();
  if (!t.startsWith('/')) throw new Error(`path template "${template}" must start with /`);
  if (t.split('{}').length !== 2) throw new Error(`path template "${template}" must hold "{}" exactly once`);
  if (/[?#\s]/.test(t)) throw new Error(`path template "${template}" must not hold ?, # or spaces`);
  return t;
}

export function positionsOf(s: { headers?: string[]; query?: string[]; paths?: string[]; body?: boolean }): Positions {
  return {
    headers: s.headers && s.headers.length > 0 ? s.headers : DEFAULT_HEADERS,
    query: s.query ?? [],
    paths: s.paths ?? [],
    body: s.body === true,
  };
}

export function describePositions(p: Positions): string {
  const parts = [`headers ${p.headers.join(', ')}`];
  if (p.query.length > 0) parts.push(`query ${p.query.join(', ')}`);
  if (p.paths.length > 0) parts.push(`path ${p.paths.join(', ')}`);
  if (p.body) parts.push('body');
  return parts.join('; ');
}

/** Percent-encode for one path segment, keeping the characters a segment may hold raw. */
export function encodePathSegment(v: string): string {
  return encodeURIComponent(v).replace(/%(3A|40|21|24|26|27|28|29|2A|2B|2C|3B|3D)/g, (m) => decodeURIComponent(m));
}

function safeDecode(s: string): string {
  try {
    return decodeURIComponent(s.replace(/\+/g, ' '));
  } catch {
    return s;
  }
}

export interface UrlSecret {
  placeholder: string;
  value: string;
  positions: Positions;
}

export interface UrlSwap {
  url: string;
  /** Placeholders swapped in. */
  used: Set<string>;
  /** Placeholders seen in the URL outside a declared position (left as they are). */
  refused: { placeholder: string; where: string }[];
}

/**
 * Swap placeholders in a request target (origin form "/p?q" or absolute form),
 * only in declared query parameters (the whole value) and path templates.
 */
export function swapRequestTarget(target: string, secrets: UrlSecret[]): UrlSwap {
  const out: UrlSwap = { url: target, used: new Set(), refused: [] };
  let origin = '';
  let rest = target;
  const abs = /^(https?:\/\/[^/?#]*)(.*)$/i.exec(target);
  if (abs) {
    origin = abs[1] ?? '';
    rest = abs[2] || '/';
  }
  const q = rest.indexOf('?');
  let pathPart = q === -1 ? rest : rest.slice(0, q);
  let query = q === -1 ? null : rest.slice(q + 1);

  for (const s of secrets) {
    for (const t of s.positions.paths) {
      const [pre = '', post = ''] = t.split('{}');
      const expect = `${pre}${s.placeholder}${post}`;
      if (pathPart.startsWith(expect)) {
        pathPart = `${pre}${encodePathSegment(s.value)}${post}${pathPart.slice(expect.length)}`;
        out.used.add(s.placeholder);
        break;
      }
    }
  }
  if (query !== null) {
    const pieces = query.split('&').map((piece) => {
      const eq = piece.indexOf('=');
      if (eq === -1) return piece;
      const name = safeDecode(piece.slice(0, eq));
      const value = safeDecode(piece.slice(eq + 1));
      const s = secrets.find((x) => x.placeholder === value && x.positions.query.includes(name));
      if (!s) return piece;
      out.used.add(s.placeholder);
      return `${piece.slice(0, eq)}=${encodeURIComponent(s.value)}`;
    });
    query = pieces.join('&');
  }
  out.url = `${origin}${pathPart}${query === null ? '' : `?${query}`}`;
  for (const s of secrets) {
    if (out.url.includes(s.placeholder)) out.refused.push({ placeholder: s.placeholder, where: 'url' });
  }
  return out;
}

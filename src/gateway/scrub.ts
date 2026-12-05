// The response scrubber: every spelling of every vault value in an answer from an
// intercepted host becomes that value's placeholder. This module owns "every spelling
// we scrub"; the limits below are the stated limit of the product.
//
// Matching is done on a decoded view of the bytes, not on a list of spellings. The
// scrubber reads "units", each of which stands for one character of a value in one of
// these spellings, and a value matches when its characters can be read one unit after
// another:
//  - the character itself, in either letter case (an API that upper- or lower-cases
//    what it echoes);
//  - percent-encoding, any hex case, also encoded again up to three more times
//    ("%2F", "%2f", "%252F", "%25252F"), each character on its own, so a partly
//    encoded value (Python's quote() keeps "/" and encodes "+") matches too;
//  - "+" for a space (form encoding);
//  - HTML character references: decimal and hex numeric ("&#43;", "&#x2B;", with
//    leading zeros) and the named ones for & < > " ' / + = (Go html/template, OWASP
//    encoders, framework error pages);
//  - JSON escapes, single and nested once (JSON inside a JSON string): backslash-slash
//    (PHP), escaped quote and backslash, and backslash-u with four hex digits in any
//    case (Go, Gson and .NET write < > & = ' + and others this way);
//  - an HTML character reference whose "&" is itself a JSON backslash-u escape, single
//    or nested (an HTML-escaped page passed through Go's encoding/json or .NET's
//    System.Text.Json, which write "&" that way: "&#43;" becomes backslash-u0026 "#43;"),
//    with a reference body of at most 5 bytes ("#43;", "#x2B;", "amp;", "quot;");
// and any mix of these within one value. Escapes decode to ASCII only: vault values
// are printable ASCII (src/vault/store.ts).
//
// Base64 of a value, in the standard and the URL alphabet, wherever the value sits in
// the encoded bytes. The gateway itself writes one: a Basic credential is base64 of
// "user:<value>", with a user name the agent chose. An API that keeps request headers
// (a request log, a webhook inspector) can serve that form back in any later answer,
// in this session or a later one, so remembering the forms written in one session is
// not enough. Base64 turns each 3 bytes into 4 characters, so a value starting at byte
// offset 0, 1 or 2 of a group has three different encodings. For each offset the
// scrubber matches the characters made only of value bytes (the "core", 4 characters
// per 3 bytes), and on a match also takes the up to 3 characters before and after it
// that mix value bits with the neighbouring bytes, plus "=" padding, so no bit of the
// value is left in clear. Those edge characters are taken only in their plain
// spelling; the core matches in every spelling above.
//
// Not covered, and not coverable by matching: any other transformation of a value
// (hex or another encoding of it, reversed, split across separate answers, hashed,
// encrypted, text in UTF-16 or UTF-32, quoted inside a compressed format the proxy
// does not decode). Values are therefore put only into declared request positions
// (src/gateway/inject.ts), which APIs do not usually transform and send back.
//
// Timing. Nothing the scrubber does may take a time that depends on a value, or an
// agent able to make a scoped host echo text of its choice could learn the value by
// timing guesses. Two things are held to that:
//  - When bytes are released. A streaming answer is scrubbed as it flows, so the
//    scrubber keeps back the end of what it has seen until it knows no value starts
//    there. It always keeps back the same number of bytes, HOLD, whatever they are,
//    and releases them when more arrive or the answer ends. Keeping back only a tail
//    that looked like the start of a value let an agent learn, guess by guess,
//    whether its text was a prefix of the key. The cost: the last HOLD bytes of a
//    stream that pauses wait until it goes on or ends (HOLD is MAX_UNIT times the
//    longest pattern, the base64 core of the longest value, plus EDGE: about 1 KB for
//    a 64-character key). HOLD depends on the length of the longest vault value, so
//    an agent can learn that length; key lengths are fixed by the key's format.
//  - How long the search takes. A matcher that tries each position and stops at the
//    first character that differs takes longer on text that shares more of a value,
//    and that difference was measurable through the gateway (a few ms over an 8 MB
//    echo, enough to rank a key's next character). The search here is a bit-parallel
//    automaton (shift-and, extended to the escape spellings): for every byte it does
//    the same word operations over a bit set that holds, for every pattern and every
//    character position in it, whether the text so far ends in a spelling of that
//    prefix. Which operations run depends only on the bytes of the text (an escape
//    lead such as "%" or "&" starts the escape steps), never on what the bit set
//    holds. The words hold 29 bits so every value stays a small integer in V8, and
//    the work per byte grows with the total length of the vault's values, not with
//    the text. Only a complete match costs more (finding where it starts), and a
//    complete match is replaced by the placeholder in plain view anyway.
import { Transform, type TransformCallback } from 'node:stream';

export interface ScrubPair {
  /** A real value. */
  value: string;
  placeholder: string;
}

/**
 * Longest raw spelling of one character: "&#x0000002F;" (12), "%25252F", or a nested
 * JSON "&" with a short reference body (2 backslashes, "u0026", up to 5 bytes).
 */
export const MAX_UNIT = 12;

const NAMED: Record<string, number> = {
  amp: 0x26, lt: 0x3c, gt: 0x3e, quot: 0x22, apos: 0x27, sol: 0x2f, plus: 0x2b, equals: 0x3d, num: 0x23, percnt: 0x25,
};

/**
 * Bytes past a match that the scrubber may still take: a base64 core is followed by up
 * to 3 edge characters and 2 "=", and preceded by up to 3.
 */
const EDGE_BEFORE = 3;
const EDGE = EDGE_BEFORE + 5;

/** Reference bodies: digits and name letters, plain and after a JSON-escaped "&". */
const LIMITS = { plain: { dec: 8, hex: 8, name: 7 }, json: { dec: 3, hex: 2, name: 4 } } as const;
type Limits = (typeof LIMITS)[keyof typeof LIMITS];

/** Base64 characters (both alphabets) and padding: what a base64 edge may hold. */
const B64 = new Uint8Array(256);
for (const c of 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/-_') B64[c.charCodeAt(0)] = 1;

const PCT = 0x25; // %
const AMP = 0x26; // &
const HASH = 0x23; // #
const SEMI = 0x3b; // ;
const BSL = 0x5c; // backslash
const PLUS = 0x2b;
const SLASH = 0x2f;
const QUOTE = 0x22;

function fold(b: number): number {
  return b >= 0x41 && b <= 0x5a ? b + 0x20 : b;
}

function hexVal(b: number | undefined): number {
  if (b === undefined) return -1;
  if (b >= 0x30 && b <= 0x39) return b - 0x30;
  const f = fold(b);
  if (f >= 0x61 && f <= 0x66) return f - 0x61 + 10;
  return -1;
}

function decVal(b: number | undefined): number {
  return b !== undefined && b >= 0x30 && b <= 0x39 ? b - 0x30 : -1;
}

function isLetter(b: number | undefined): boolean {
  const f = fold(b ?? 0);
  return f >= 0x61 && f <= 0x7a;
}

/**
 * The base64 cores of a value: for each count d (0, 1, 2) of value bytes before the
 * first whole 3-byte group, the encoding of the whole groups that hold only value
 * bytes, with how many edge characters before (lead) and after (trail) also carry value
 * bits. A group [x x v] encodes v in its last 2 characters, [x v v] in its last 3;
 * [v x x] in its first 2, [v v x] in its first 3. Standard alphabet only: the matcher
 * treats "-" as "+" and "_" as "/" inside a core, which covers the URL alphabet.
 */
function base64Cores(value: Buffer): { core: string; lead: number; trail: number }[] {
  const out: { core: string; lead: number; trail: number }[] = [];
  for (let d = 0; d < 3; d++) {
    const groups = Math.floor((value.length - d) / 3);
    // Two groups (8 characters) at least: shorter cores would match unrelated text.
    if (groups < 2) continue;
    out.push({
      core: value.subarray(d, d + groups * 3).toString('base64'),
      lead: [0, 2, 3][d] ?? 0,
      trail: [0, 2, 3][(value.length - d) % 3] ?? 0,
    });
  }
  return out;
}

// ---- finding where a match starts ------------------------------------------------
//
// The automaton below says where a match ends. Where it starts is found by reading
// back with the units one at a time; this runs only for a complete match. unitsAt and
// the automaton must accept exactly the same spellings.

interface Unit {
  byte: number;
  len: number;
}

/** A character reference body after "&" at q: its code point and where it ends, or null. */
function entityAt(buf: Buffer, q: number, end: number, lim: Limits): { cp: number; end: number } | null {
  if (buf[q] === HASH) {
    q++;
    const hex = fold(buf[q] ?? 0) === 0x78;
    if (hex) q++;
    const max = hex ? lim.hex : lim.dec;
    let n = 0;
    let digits = 0;
    while (q < end && digits < max) {
      const d = hex ? hexVal(buf[q]) : decVal(buf[q]);
      if (d < 0) break;
      n = n * (hex ? 16 : 10) + d;
      digits++;
      q++;
    }
    return digits > 0 && q < end && buf[q] === SEMI ? { cp: n, end: q + 1 } : null;
  }
  let name = '';
  while (q < end && name.length < lim.name && isLetter(buf[q])) name += String.fromCharCode(fold(buf[q++] ?? 0));
  const cp = NAMED[name];
  return name.length > 0 && q < end && buf[q] === SEMI && cp !== undefined ? { cp, end: q + 1 } : null;
}

/** Every way the bytes at p (before end) can be read as one ASCII character. */
function unitsAt(buf: Buffer, p: number, end: number): Unit[] {
  const b = buf[p];
  if (b === undefined || p >= end) return [];
  const out: Unit[] = [{ byte: b, len: 1 }];
  if (b === PLUS) out.push({ byte: 0x20, len: 1 });
  if (b === PCT) {
    // "%" then "25" zero to three times, then two hex digits.
    let q = p + 1;
    for (let depth = 0; depth < 4; depth++) {
      const h = hexVal(buf[q]);
      const l = hexVal(buf[q + 1]);
      if (q + 1 < end && h >= 0 && l >= 0) out.push({ byte: h * 16 + l, len: q + 2 - p });
      if (buf[q] === 0x32 && buf[q + 1] === 0x35) q += 2;
      else break;
    }
  }
  if (b === AMP) {
    const e = entityAt(buf, p + 1, end, LIMITS.plain);
    if (e && e.cp <= 0x7f) out.push({ byte: e.cp, len: e.end - p });
  }
  if (b === BSL) {
    // JSON escapes, single level and nested once.
    let run = 0;
    while (buf[p + run] === BSL && run < 4) run++;
    const after = buf[p + run];
    if (run === 1 || run === 2) {
      if (after === SLASH) out.push({ byte: SLASH, len: run + 1 }); // \/ and \\/
      if (after === 0x75 || after === 0x55) {
        const ds = [1, 2, 3, 4].map((i) => hexVal(buf[p + run + i]));
        if (ds.every((d) => d >= 0) && p + run + 5 <= end) {
          const cp = ds.reduce((a, d) => a * 16 + d, 0);
          if (cp <= 0x7f) out.push({ byte: cp, len: run + 5 });
          // An HTML reference whose "&" was written as a JSON escape.
          if (cp === AMP) {
            const e = entityAt(buf, p + run + 5, end, LIMITS.json);
            if (e && e.cp <= 0x7f) out.push({ byte: e.cp, len: e.end - p });
          }
        }
      }
    }
    if (run === 1 && after === QUOTE) out.push({ byte: QUOTE, len: 2 }); // \"
    if (run >= 2) out.push({ byte: BSL, len: 2 }); // \\
    if (run === 3 && after === QUOTE) out.push({ byte: QUOTE, len: 4 }); // \\\" (quote, nested)
    if (run === 3 && after === SLASH) out.push({ byte: SLASH, len: 4 }); // \\\/ (PHP, nested)
    if (run === 4) out.push({ byte: BSL, len: 4 }); // \\\\ (backslash, nested)
  }
  return out.filter((u) => p + u.len <= end);
}

function same(c: number, w: number, b64: boolean): boolean {
  const f = fold(c);
  return f === w || (b64 && ((f === 0x2d && w === PLUS) || (f === 0x5f && w === SLASH)));
}

/** Whether buf[p..end) reads as pattern v from its character i on. */
function matchTo(buf: Buffer, p: number, end: number, v: Buffer, b64: boolean, i: number): boolean {
  if (i === v.length) return p === end;
  if (p >= end) return false;
  for (const u of unitsAt(buf, p, end)) {
    if (same(u.byte, v[i] ?? -1, b64) && matchTo(buf, p + u.len, end, v, b64, i + 1)) return true;
  }
  return false;
}

// ---- the automaton --------------------------------------------------------------

const WB = 29;
const TOP = WB - 1;
const MASK = (1 << WB) - 1;

interface Pattern {
  /** Folded bytes to match. */
  v: Buffer;
  to: Buffer;
  /** A base64 core: "-" and "_" also match "+" and "/"; edge characters go with it. */
  b64: boolean;
  lead: number;
  trail: number;
  /** The bit that says "a whole match ends here". */
  doneWord: number;
  doneBit: number;
}

/** N |= (S shifted up one bit across words: each pattern's next character) & M[base..]. */
function stepInto(N: Int32Array, S: Int32Array, M: Int32Array, base: number, W: number): void {
  let carry = 0;
  for (let w = 0; w < W; w++) {
    const v = S[w] as number;
    N[w] = (N[w] as number) | ((((v << 1) & MASK) | carry) & (M[base + w] as number));
    carry = (v >>> TOP) & 1;
  }
}

export class Scrubber {
  private readonly patterns: Pattern[] = [];
  /** Words in a bit set. */
  private readonly W: number;
  /** For each folded byte c: the bits (pattern, i + 1) where character i of the pattern is c. */
  private readonly M: Int32Array;
  /** Bit (pattern, 0) of every pattern: a match may start at every byte. */
  private readonly START: Int32Array;
  /** Bit (pattern, length) of every pattern: a whole match ends here. */
  private readonly DONE: Int32Array;
  readonly hold: number;

  constructor(pairs: ScrubPair[]) {
    const seen = new Set<string>();
    const kept = pairs.filter((p) => p.value.length > 0 && !seen.has(p.value.toLowerCase()) && seen.add(p.value.toLowerCase()));
    const specs: { v: Buffer; to: Buffer; b64: boolean; lead: number; trail: number }[] = [];
    for (const p of kept) {
      const raw = Buffer.from(p.value, 'utf8');
      const to = Buffer.from(p.placeholder, 'utf8');
      specs.push({ v: Buffer.from([...raw].map(fold)), to, b64: false, lead: 0, trail: 0 });
      for (const c of base64Cores(raw)) specs.push({ v: Buffer.from([...Buffer.from(c.core, 'latin1')].map(fold)), to, b64: true, lead: c.lead, trail: c.trail });
    }
    const bits = specs.reduce((a, s) => a + s.v.length + 1, 0);
    this.W = Math.max(1, Math.ceil(bits / WB));
    this.M = new Int32Array(256 * this.W);
    this.START = new Int32Array(this.W);
    this.DONE = new Int32Array(this.W);
    let off = 0;
    const set = (arr: Int32Array, base: number, bit: number) => {
      arr[base + Math.floor(bit / WB)] = (arr[base + Math.floor(bit / WB)] ?? 0) | (1 << bit % WB);
    };
    for (const s of specs) {
      set(this.START, 0, off);
      for (let i = 0; i < s.v.length; i++) {
        const c = s.v[i] ?? 0;
        set(this.M, c * this.W, off + i + 1);
        if (s.b64 && c === PLUS) set(this.M, 0x2d * this.W, off + i + 1);
        if (s.b64 && c === SLASH) set(this.M, 0x5f * this.W, off + i + 1);
      }
      const done = off + s.v.length;
      set(this.DONE, 0, done);
      this.patterns.push({ ...s, doneWord: Math.floor(done / WB), doneBit: done % WB });
      off = done + 1;
    }
    this.hold = specs.length > 0 ? Math.max(...specs.map((s) => s.v.length)) * MAX_UNIT + EDGE : 0;
  }

  /**
   * Every place in buf where a pattern match ends: pattern index and end offset.
   * The same word operations run for every byte whatever the patterns hold; the
   * escape steps run when the text (not the bit set) says an escape is open.
   */
  private ends(buf: Buffer): { j: number; end: number }[] {
    const W = this.W;
    const M = this.M;
    const START = this.START;
    const pats = this.patterns;
    const found: { j: number; end: number }[] = [];
    // R: the set before this byte; N: after it. stepInto (N |= shift(S) & M[c]) adds the
    // units of an open escape that end at this byte. No closure here: V8 keeps a
    // variable a closure captures in a heap context, which slowed every access.
    let R = Int32Array.from(START);
    let N = new Int32Array(W);
    // Percent: P[d] after "%" and d "25"s; H[d] after one more hex digit (its value in hv[d]).
    const P = [0, 1, 2, 3].map(() => new Int32Array(W));
    const H = [0, 1, 2, 3].map(() => new Int32Array(W));
    const pl = new Uint8Array(4);
    const hl = new Uint8Array(4);
    const hv = new Int32Array(4);
    // Character reference: one open at a time ("&" ends any other).
    const E = new Int32Array(W);
    let es = 0; // 0 none, 1 after "&", 2 after "&#", 3 decimal digits, 4 after "&#x", 5 hex digits, 6 name
    let en = 0;
    let ed = 0;
    let ename = '';
    let elim: Limits = LIMITS.plain;
    // JSON: B[k] after k backslashes (k = 1..4); U after a run of 1 or 2 and "u", ud hex digits read.
    const B = [0, 1, 2, 3, 4].map(() => new Int32Array(W));
    const bl = new Uint8Array(5);
    const U = new Int32Array(W);
    let ul = false;
    let ucp = 0;
    let ud = 0;
    let open = false;
    const DONE = this.DONE;

    for (let t = 0; t < buf.length; t++) {
      const b = buf[t] as number;
      // Plain character, every byte: N = shift(R) & M[b] | START, and whether any
      // pattern's last bit is set in it.
      let any = 0;
      {
        const base = fold(b) * W;
        let carry = 0;
        for (let w = 0; w < W; w++) {
          const v = R[w] as number;
          const n = ((((v << 1) & MASK) | carry) & (M[base + w] as number)) | (START[w] as number);
          N[w] = n;
          any |= n & (DONE[w] as number);
          carry = (v >>> TOP) & 1;
        }
      }
      const escapes = open || b === PCT || b === AMP || b === BSL;
      if (b === PLUS) stepInto(N, R, M, fold(0x20) * W, W);
      // The escape steps run when an escape is open or this byte opens one: decided by
      // the text alone.
      if (escapes) {
      const hb = hexVal(b);

      // Percent. Units that end here first, then the open states move on, last first so
      // each is read before it is overwritten.
      for (let d = 0; d < 4; d++) if (hl[d] === 1 && hb >= 0) stepInto(N, H[d] as Int32Array, M, fold((hv[d] as number) * 16 + hb) * W, W);
      for (let d = 3; d >= 0; d--) {
        hl[d] = pl[d] === 1 && hb >= 0 ? 1 : 0;
        if (hl[d] === 1) {
          (H[d] as Int32Array).set(P[d] as Int32Array);
          hv[d] = hb;
        }
        if (d > 0) {
          const nest = hl[d - 1] === 1 && hv[d - 1] === 2 && b === 0x35;
          pl[d] = nest ? 1 : 0;
          if (nest) (P[d] as Int32Array).set(H[d - 1] as Int32Array);
        }
      }
      pl[0] = b === PCT ? 1 : 0;
      if (b === PCT) (P[0] as Int32Array).set(R);

      // Character reference.
      const was = es;
      es = 0;
      if (was === 1) {
        if (b === HASH) es = 2;
        else if (isLetter(b) && elim.name > 0) {
          es = 6;
          ename = String.fromCharCode(fold(b));
        }
      } else if (was === 2) {
        if (fold(b) === 0x78) {
          es = 4;
        } else if (decVal(b) >= 0) {
          es = 3;
          en = decVal(b);
          ed = 1;
        }
      } else if (was === 3 || was === 5) {
        const hex = was === 5;
        const d = hex ? hb : decVal(b);
        if (d >= 0 && ed < (hex ? elim.hex : elim.dec)) {
          es = was;
          en = en * (hex ? 16 : 10) + d;
          ed++;
        } else if (b === SEMI && en <= 0x7f) stepInto(N, E, M, fold(en) * W, W);
      } else if (was === 4) {
        if (hb >= 0) {
          es = 5;
          en = hb;
          ed = 1;
        }
      } else if (was === 6) {
        if (isLetter(b) && ename.length < elim.name) {
          es = 6;
          ename += String.fromCharCode(fold(b));
        } else if (b === SEMI) {
          const cp = NAMED[ename];
          if (cp !== undefined) stepInto(N, E, M, fold(cp) * W, W);
        }
      }
      if (b === AMP) {
        es = 1;
        elim = LIMITS.plain;
        E.set(R);
      }

      // JSON escapes.
      if (ul) {
        ul = false;
        if (hb >= 0) {
          ucp = ucp * 16 + hb;
          ud++;
          if (ud < 4) ul = true;
          else {
            if (ucp <= 0x7f) stepInto(N, U, M, fold(ucp) * W, W);
            if (ucp === AMP) {
              es = 1;
              elim = LIMITS.json;
              E.set(U);
            }
          }
        }
      }
      if (b === BSL) {
        if (bl[1] === 1) stepInto(N, B[1] as Int32Array, M, fold(BSL) * W, W);
        if (bl[3] === 1) stepInto(N, B[3] as Int32Array, M, fold(BSL) * W, W);
        for (let k = 4; k >= 2; k--) {
          bl[k] = bl[k - 1] as number;
          if (bl[k] === 1) (B[k] as Int32Array).set(B[k - 1] as Int32Array);
        }
        bl[1] = 1;
        (B[1] as Int32Array).set(R);
      } else {
        if (b === SLASH) for (let k = 1; k <= 3; k++) if (bl[k] === 1) stepInto(N, B[k] as Int32Array, M, fold(SLASH) * W, W);
        if (b === QUOTE) {
          if (bl[1] === 1) stepInto(N, B[1] as Int32Array, M, fold(QUOTE) * W, W);
          if (bl[3] === 1) stepInto(N, B[3] as Int32Array, M, fold(QUOTE) * W, W);
        }
        if ((b === 0x75 || b === 0x55) && (bl[1] === 1 || bl[2] === 1)) {
          ul = true;
          ucp = 0;
          ud = 0;
          const b1 = bl[1] === 1 ? (B[1] as Int32Array) : null;
          const b2 = bl[2] === 1 ? (B[2] as Int32Array) : null;
          for (let w = 0; w < W; w++) U[w] = (b1 ? (b1[w] as number) : 0) | (b2 ? (b2[w] as number) : 0);
        }
        bl.fill(0);
      }
      open = ul || es !== 0 || bl[1] === 1 || pl[0] === 1 || pl[1] === 1 || pl[2] === 1 || pl[3] === 1 || hl[0] === 1 || hl[1] === 1 || hl[2] === 1 || hl[3] === 1;
      }

      // Steps after the plain one may have ended a match too: look again, as the text says.
      if (escapes || b === PLUS) for (let w = 0; w < W; w++) any |= (N[w] as number) & (DONE[w] as number);
      if (any !== 0) {
        for (let j = 0; j < pats.length; j++) {
          const pt = pats[j] as Pattern;
          if ((((N[pt.doneWord] as number) >>> pt.doneBit) & 1) === 1) found.push({ j, end: t + 1 });
        }
      }
      const swap = R;
      R = N;
      N = swap;
    }
    return found;
  }

  /** End of a match of x that ended at e, with the base64 edge characters after it. */
  private static tail(buf: Buffer, e: number, x: Pattern): number {
    let end = e;
    for (let k = 0; k < x.trail && B64[buf[end] ?? 0] === 1; k++) end++;
    for (let k = 0; x.trail > 0 && k < 2 && buf[end] === 0x3d; k++) end++;
    return end;
  }

  /**
   * Scrub buf. When not final, the last `hold` bytes are released only if a match
   * that starts before them covers them, and are returned as `rest`, to be put in
   * front of the next chunk.
   */
  process(buf: Buffer, final: boolean): { out: Buffer; rest: Buffer } {
    if (this.patterns.length === 0) return { out: buf, rest: Buffer.alloc(0) };
    const limit = final ? buf.length : Math.max(0, buf.length - this.hold);
    const spans: { s: number; e: number; to: Buffer }[] = [];
    for (const { j, end } of this.ends(buf)) {
      const x = this.patterns[j] as Pattern;
      // The earliest start that reads as the whole pattern up to end. Should no start
      // read back (the two readers disagreeing would be a bug), take the longest span a
      // match can have: too much text replaced, never a value left in clear.
      const first = Math.max(0, end - x.v.length * MAX_UNIT);
      let s = first;
      while (s < end && !matchTo(buf, s, end, x.v, x.b64, 0)) s++;
      if (s >= end) s = first;
      for (let k = 0; k < x.lead && s > 0 && B64[buf[s - 1] ?? 0] === 1; k++) s--;
      spans.push({ s, e: Scrubber.tail(buf, end, x), to: x.to });
    }
    // HOLD lets every match that starts before limit end inside buf, and a base64 core
    // whose leading edge starts before limit end inside buf too, so whatever is
    // released here is final.
    spans.sort((a, b) => a.s - b.s || b.e - a.e);
    const parts: Buffer[] = [];
    let from = 0;
    let i = 0;
    let held = -1;
    while (i < spans.length && (spans[i] as (typeof spans)[number]).s < limit) {
      const first = spans[i] as (typeof spans)[number];
      let e = first.e;
      i++;
      // Overlapping matches (one value's end is another's start) go as one run, or the
      // tail of the second would be left in clear.
      while (i < spans.length && (spans[i] as (typeof spans)[number]).s < e) {
        e = Math.max(e, (spans[i] as (typeof spans)[number]).e);
        i++;
      }
      // A run that reaches past limit may still grow: a second value starting inside it
      // may end beyond this buffer, and releasing the first placeholder now would leave
      // that value's tail to go out unmatched. Keep the whole run for the next chunk.
      // Only a full match moves the release point this way.
      if (!final && e > limit) {
        held = first.s;
        break;
      }
      parts.push(buf.subarray(from, first.s), first.to);
      from = e;
    }
    const cut = held >= 0 ? held : Math.max(from, limit);
    parts.push(buf.subarray(from, cut));
    return { out: Buffer.concat(parts), rest: Buffer.from(buf.subarray(cut)) };
  }

  /** Scrub a whole string (headers, the reason phrase), read as latin1 bytes as HTTP carries them. */
  string(text: string): string {
    return this.process(Buffer.from(text, 'latin1'), true).out.toString('latin1');
  }
}

/** Scrubber as a stream: a fixed HOLD is kept back between chunks (see the header). */
export class ScrubStream extends Transform {
  private carry: Buffer = Buffer.alloc(0);
  private readonly scrubber: Scrubber;

  constructor(scrubber: Scrubber) {
    super();
    this.scrubber = scrubber;
  }

  override _transform(chunk: Buffer, _enc: BufferEncoding, cb: TransformCallback): void {
    const { out, rest } = this.scrubber.process(this.carry.length > 0 ? Buffer.concat([this.carry, chunk]) : chunk, false);
    this.carry = rest;
    if (out.length > 0) this.push(out);
    cb();
  }

  override _flush(cb: TransformCallback): void {
    const { out } = this.scrubber.process(this.carry, true);
    if (out.length > 0) this.push(out);
    cb();
  }
}

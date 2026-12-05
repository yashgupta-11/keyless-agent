// What counts as a secret in agent-owned text.
//
// Three layers, strongest first:
//  1. exact matches of vault values (and their JSON- and URL-escaped forms):
//     zero false positives, and the cleaner knows the right placeholder;
//  2. token formats with a fixed public prefix (Anthropic, OpenAI, GitHub ...);
//  3. heuristics for passwords typed into commands and config: URL userinfo,
//     --password flags, mysql -p, sshpass, curl -u, auth headers, KEY=value.
// Layer 3 runs every candidate through looksSecret() to drop "changeme",
// "${TOKEN}", paths and other obvious non-secrets.
//
// Transcripts and other JSON hold most text inside JSON strings, where a line break
// is the two characters "\n" and a quote is "\"": the rules, written for plain
// text, miss a token right after an escaped line break (\b sees the letter n) and
// a password in escaped quotes. scanDeep() therefore also scans the decoded strings
// of a JSON line and reports each hit in the form it has in the raw line, so the
// cleaner replaces exactly what is on disk.
import crypto from 'node:crypto';
import { PLACEHOLDER_MARK } from '../vault/placeholder.ts';

export type Severity = 'high' | 'medium';

export interface Hit {
  start: number;
  end: number;
  rule: string;
  severity: Severity;
  /** Vault secret name when the hit is an exact vault value. */
  vault?: string;
  /** The matched secret, as written in the scanned text. Kept in memory for cleaning; never printed. */
  value: string;
  /** For a hit inside a JSON string: the decoded value (value is its escaped form). */
  decoded?: string;
  /**
   * Raw ranges inside [start, end) that are shell quote delimiters, not part of the
   * value: a value written as 'pre-AAAA'"BBBB-post" spans the closing ' and opening ".
   * clean writes them back after the placeholder so the line keeps its quoting.
   */
  quotes?: [number, number][];
}

export interface KnownSecret {
  name: string;
  value: string;
  placeholder: string;
  env?: string;
}

interface Rule {
  id: string;
  severity: Severity;
  re: RegExp;
  /** Capture group holding the secret (0 = whole match). */
  group: number;
  /** A cheap substring test that must pass before the regex runs. */
  gate?: (line: string) => boolean;
  check?: (value: string, match: RegExpExecArray) => boolean;
}

const STOPWORDS = new Set([
  'password', 'passwd', 'changeme', 'example', 'placeholder', 'redacted', 'secret', 'token', 'apikey', 'api_key',
  'null', 'undefined', 'true', 'false', 'none', 'dummy', 'test', 'testing', 'sample', 'xxxxxxxx', 'yourpassword',
  'your_password', 'your-password', 'your_api_key', 'your-api-key', 'mypassword', 'hunter2', 'letmein', 'admin', 'pass',
  'string', 'required', 'optional', 'bearer', 'basic', 'value', 'default',
]);

function entropy(s: string): number {
  const counts = new Map<string, number>();
  for (const ch of s) counts.set(ch, (counts.get(ch) ?? 0) + 1);
  let h = 0;
  for (const n of counts.values()) {
    const p = n / s.length;
    h -= p * Math.log2(p);
  }
  return h;
}

/** Filter for heuristic candidates: true when the string plausibly is a real secret. */
export function looksSecret(v: string, minLength = 8): boolean {
  if (v.length < minLength || v.length > 512) return false;
  const lower = v.toLowerCase();
  if (STOPWORDS.has(lower)) return false;
  if (lower.includes(PLACEHOLDER_MARK) || lower.includes('keyless-redacted')) return false;
  if (/^[$%{<\[(*]/.test(v) || v.includes('${') || v.includes('{{')) return false; // references and templates
  if (/^(\/|\.\/|~\/|\.\.\/)/.test(v)) return false; // paths
  if (/^(your|my|some|the|<|\[)[-_a-z]*$/i.test(v)) return false;
  if (/^(x+|\*+|\.+|-+|_+|0+|1234\d*)$/i.test(v)) return false;
  if (/^[a-z]+$/.test(v) && v.length < 16) return false; // a plain word
  if (/^[a-z]+([-_][a-z]+)+$/i.test(v)) return false; // kebab or snake words
  if (/^(op|bw|vault|keychain|env|file|ssm|arn):/i.test(v)) return false; // secret-manager references
  if (/^[A-Z][A-Z0-9_]+$/.test(v)) return false; // another variable's name
  const classes = [/[a-z]/, /[A-Z]/, /[0-9]/, /[^A-Za-z0-9]/].filter((r) => r.test(v)).length;
  if (classes < 2 && v.length < 20) return false;
  return entropy(v) >= 2.8;
}

// Variable names that hold token counts, types, managers or settings, not secrets.
const NOT_SECRET_NAME = /tokens$|tokens_|tokenizer|(?:manager|source|type|count|ttl|url|uri|path|file|name|endpoint|length|limit|expiry|expires(?:at|in)?|header|id|index|kind|field|key_?id|prefix|env|var|ref)$/i;

/** True for values that are code (identifiers, member access, calls), not literals. */
function looksLikeCode(v: string): boolean {
  if (/[([{]/.test(v) || v.startsWith(':')) return true;
  if (/^[A-Za-z_][A-Za-z_.?]*[!?]$/.test(v)) return true; // accessToken! or user?.token?
  if (/^[A-Za-z_][A-Za-z0-9_]*(?:\??\.[A-Za-z_][A-Za-z0-9_]*)+$/.test(v)) return true; // self.token, process.env.API_KEY
  if (/^[A-Za-z_]+$/.test(v) && v.length < 32) return true; // a bare identifier (accessToken, JToken)
  if (/^(?:[A-Z][a-z]+){2,}$/.test(v)) return true; // PascalCase type names (letters only: random keys mix in digits)
  return false;
}

const tokenRule = (id: string, re: RegExp, prefixes: string[]): Rule => ({
  id,
  severity: 'high',
  re,
  group: 0,
  gate: (line) => prefixes.some((p) => line.includes(p)),
});

const RULES: Rule[] = [
  tokenRule('anthropic-key', /sk-ant-[a-z0-9]{2,10}-[A-Za-z0-9_-]{60,}/g, ['sk-ant-']),
  tokenRule('openai-key', /sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{40,}|sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}/g, ['sk-']),
  tokenRule('github-token', /\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{60,255})/g, ['gh', 'github_pat_']),
  tokenRule('gitlab-token', /\bglpat-[A-Za-z0-9_-]{20,}/g, ['glpat-']),
  tokenRule('slack-token', /\bxox[abposr]-[A-Za-z0-9-]{10,}/g, ['xox']),
  tokenRule('stripe-key', /\b(?:sk|rk)_live_[A-Za-z0-9]{20,}/g, ['_live_']),
  tokenRule('google-api-key', /\bAIza[0-9A-Za-z_-]{35}\b/g, ['AIza']),
  {
    id: 'keyless-agent-master-key',
    severity: 'high',
    re: /KEYLESS_AGENT_MASTER_KEY\\?['"]?\s*[=:]\s*\\?['"]?([0-9a-fA-F]{64}|[A-Za-z0-9+/]{43}=)/g,
    group: 1,
    gate: (l) => l.includes('KEYLESS_AGENT_MASTER_KEY'),
  },
  tokenRule('aws-access-key-id', /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g, ['AKIA', 'ASIA']),
  tokenRule('huggingface-token', /\bhf_[A-Za-z0-9]{30,}/g, ['hf_']),
  tokenRule('npm-token', /\bnpm_[A-Za-z0-9]{36}\b/g, ['npm_']),
  tokenRule('sendgrid-key', /\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b/g, ['SG.']),
  tokenRule('openrouter-key', /\bsk-or-v1-[a-f0-9]{64}\b/g, ['sk-or-v1-']),
  tokenRule('groq-key', /\bgsk_[A-Za-z0-9]{48,}\b/g, ['gsk_']),
  tokenRule('xai-key', /\bxai-[A-Za-z0-9]{70,}\b/g, ['xai-']),
  tokenRule('perplexity-key', /\bpplx-[A-Za-z0-9]{40,}\b/g, ['pplx-']),
  tokenRule('replicate-token', /\br8_[A-Za-z0-9]{37,}\b/g, ['r8_']),
  // DeepSeek and some other providers: "sk-" and 32 lower-case hex characters.
  tokenRule('hex-sk-key', /\bsk-[a-f0-9]{32}\b/g, ['sk-']),
  {
    id: 'aws-secret-access-key',
    severity: 'high',
    re: /aws_secret_access_key\\?['"]?\s*[=:\s]\s*\\?['"]?([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+])/gi,
    group: 1,
    gate: (l) => /aws_secret_access_key/i.test(l),
  },
  // A whole PEM key on one line (as it appears JSON-escaped in transcripts): cleanable as one unit.
  tokenRule('private-key', /-----BEGIN ((?:[A-Z]+ )*)PRIVATE KEY-----[A-Za-z0-9+/=\s\\]{40,}?-----END \1PRIVATE KEY-----/g, ['PRIVATE KEY-----']),
  // Only the header on this line (a raw multi-line PEM file): reported, never auto-cleaned,
  // because replacing the header alone would leave the key body behind.
  tokenRule('private-key-header', /-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----/g, ['PRIVATE KEY-----']),
  {
    id: 'url-credentials',
    severity: 'high',
    re: /\b[a-z][a-z0-9+.-]{1,20}:\/\/[^\s/:@'"\\]{0,64}:([^\s/@'"\\]{1,256})@[A-Za-z0-9.-]/g,
    group: 1,
    gate: (l) => l.includes('://') && l.includes('@'),
    check: (v) => looksSecret(decodeSafe(v), 6),
  },
  {
    id: 'password-flag',
    severity: 'high',
    re: /(?:^|[\s'"])--(?:password|passwd|pass|token|api-key|apikey|secret|client-secret|auth-token|access-token)(?:=|\s+)(['"]?)([^\s'"\\]{6,})\1/gi,
    group: 2,
    gate: (l) => l.includes('--'),
    check: (v) => looksSecret(v, 6),
  },
  {
    id: 'mysql-password',
    severity: 'high',
    re: /\bmysql(?:dump|admin)?\b[^\n|;&]{0,200}?\s-p([^\s'"\\-][^\s'"\\]{3,})/g,
    group: 1,
    gate: (l) => l.includes('mysql'),
    check: (v) => looksSecret(v, 4),
  },
  {
    id: 'sshpass-password',
    severity: 'high',
    re: /\bsshpass\s+-p\s*(['"]?)([^\s'"\\]{4,})\1/g,
    group: 2,
    gate: (l) => l.includes('sshpass'),
    check: (v) => looksSecret(v, 4),
  },
  {
    id: 'curl-user-password',
    severity: 'high',
    re: /(?:\s-u|--user)\s+(['"]?)[^\s:'"\\]{1,64}:([^\s'"\\@]{4,})\1/g,
    group: 2,
    gate: (l) => l.includes('-u') || l.includes('--user'),
    check: (v) => looksSecret(v, 4),
  },
  {
    id: 'auth-header',
    severity: 'high',
    re: /\b(?:authorization|x-api-key|api-key|x-auth-token|private-token|x-access-token)\s*:\s*(?:bearer\s+|token\s+|basic\s+)?([A-Za-z0-9._~+/=-]{20,})/gi,
    group: 1,
    gate: (l) => /authorization|api-key|-token/i.test(l),
    check: (v) => looksSecret(v, 20),
  },
  {
    id: 'secret-assignment',
    severity: 'medium',
    re: /\b([A-Za-z0-9_]*(?:API_?KEY|APIKEY|ACCESS_?KEY|SECRET|TOKEN|PASSWORD|PASSWD|CREDENTIALS?|PRIVATE_?KEY)[A-Za-z0-9_]*)\\?['"]?\s*[=:]\s*\\?(['"]?)([^\s'"\\$`,;)}\]]{8,})/gi,
    group: 3,
    gate: (l) => /key|secret|token|passw|credential/i.test(l),
    check: (v, m) => looksSecret(v) && !looksLikeCode(v) && !NOT_SECRET_NAME.test(m[1] ?? ''),
  },
  {
    // A long random value under a key-like name is a key whatever its format (AWS
    // secret keys, provider keys without a fixed prefix): high, so the guard blocks it
    // and a default clean removes it.
    id: 'long-secret-assignment',
    severity: 'high',
    re: /\b([A-Za-z0-9_]*(?:API_?KEY|APIKEY|ACCESS_?KEY|SECRET|TOKEN|PASSWORD|PASSWD|CREDENTIALS?|PRIVATE_?KEY)[A-Za-z0-9_]*)\\?['"]?\s*[=:]\s*\\?(['"]?)([A-Za-z0-9+/_.~-]{32,512})(?![A-Za-z0-9+/_.~-])/gi,
    group: 3,
    gate: (l) => /key|secret|token|passw|credential/i.test(l),
    check: (v, m) => looksSecret(v) && entropy(v) >= 4 && !looksLikeCode(v) && !NOT_SECRET_NAME.test(m[1] ?? '') && !/^[a-f0-9]{32,}$/i.test(v) || /^[A-Za-z0-9/+]{40}$/.test(v) && /aws/i.test(m[1] ?? '') && entropy(v) >= 4,
  },
  {
    id: 'jwt',
    severity: 'medium',
    re: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{16,}/g,
    group: 0,
    gate: (l) => l.includes('eyJ'),
  },
];

function decodeSafe(v: string): string {
  try {
    return decodeURIComponent(v);
  } catch {
    return v;
  }
}

/** The forms a value takes inside JSON strings and URLs, so escaped copies are found too. */
export function valueForms(value: string): string[] {
  const forms = new Set([value]);
  const json = JSON.stringify(value).slice(1, -1);
  forms.add(json);
  forms.add(JSON.stringify(json).slice(1, -1)); // JSON inside a JSON string (tool inputs in transcripts)
  forms.add(encodeURIComponent(value));
  // Inside a double-quoted shell string a backslash, a quote, $, a backtick and (zsh) !
  // are written with a backslash: a password with a $ in a saved curl -u "user:pa\$s"
  // command is in the file in that spelling. Also that spelling inside JSON.
  const shell = shellEscaped(value);
  forms.add(shell);
  forms.add(JSON.stringify(shell).slice(1, -1));
  return [...forms].filter((f) => f.length > 0);
}

/** A value as it is written inside a double-quoted shell string. */
export function shellEscaped(value: string): string {
  return value.replace(/[\\"$`!]/g, (c) => `\\${c}`);
}

// Without a vault key, fingerprints use a key that lives only for this process:
// they still match across files within one report, and cannot be brute-forced
// back to a weak password afterwards.
const PROCESS_FINGERPRINT_KEY = crypto.randomBytes(32);

export function fingerprint(value: string, key: Buffer = PROCESS_FINGERPRINT_KEY): string {
  return crypto.createHmac('sha256', key).update(value).digest('hex').slice(0, 10);
}

export const MIN_EXACT_LENGTH = 8;

/** Rules whose hits are reported but never rewritten by clean (see private-key-header). */
export const REPORT_ONLY = new Set(['private-key-header']);

export interface Detector {
  /**
   * Secrets in one line of text, including inside the quoted, escaped strings of JSON
   * and similar formats. Hits found in a decoded string carry the value as it is
   * written in the raw line, and `decoded` with the plain value.
   */
  scan(line: string): Hit[];
  readonly known: KnownSecret[];
}

export interface DetectorOptions {
  known?: KnownSecret[];
  /** Skip the medium-severity heuristics (the guard and pre-commit use high only by default). */
  highOnly?: boolean;
}

export function createDetector(opts: DetectorOptions = {}): Detector {
  // Very short values would match unrelated text everywhere; the CLI warns about them at `secret add`.
  const known = (opts.known ?? []).filter((k) => k.value.length >= MIN_EXACT_LENGTH);
  const exact = known.flatMap((k) => valueForms(k.value).map((form) => ({ form, k })));
  // Fresh RegExp objects per detector (lastIndex is per object), with match indices ("d").
  const rules = (opts.highOnly ? RULES.filter((r) => r.severity === 'high') : RULES).map((r) => ({
    ...r,
    re: new RegExp(r.re.source, r.re.flags.includes('d') ? r.re.flags : `${r.re.flags}d`),
  }));
  // Rules on one piece of plain text.
  const scanPlain = (line: string): Hit[] => {
      const hits: Hit[] = [];
      for (const { form, k } of exact) {
        let i = line.indexOf(form);
        while (i !== -1) {
          hits.push({ start: i, end: i + form.length, rule: `vault:${k.name}`, severity: 'high', vault: k.name, value: form });
          i = line.indexOf(form, i + form.length);
        }
      }
      for (const rule of rules) {
        if (rule.gate && !rule.gate(line)) continue;
        rule.re.lastIndex = 0;
        let m: RegExpExecArray | null;
        while ((m = rule.re.exec(line)) !== null) {
          if (m[0].length === 0) {
            rule.re.lastIndex++;
            continue;
          }
          const value = m[rule.group];
          if (!value) continue;
          if (value.includes(PLACEHOLDER_MARK) || value.includes('keyless-redacted')) continue;
          if (rule.check && !rule.check(value, m)) continue;
          const start = m.indices?.[rule.group]?.[0] ?? m.index;
          hits.push({ start, end: start + value.length, rule: rule.id, severity: rule.severity, value });
        }
      }
      return dedupe(hits);
  };

  /**
   * The one place where text inside encoded strings becomes text the rules see. Every
   * caller (scan, clean, the pre-commit check, the guard) goes through it.
   *
   * A line of a transcript, a pretty-printed settings file, a TOML config or a saved
   * shell command holds much of its text inside quoted strings with escapes: a line
   * break is the two characters backslash and n, a quote is backslash and quote. Rules
   * written for plain text then miss a token right after an escaped line break (\b sees
   * the letter n) and passwords in escaped quotes, and worse, a rule can take the
   * escape's letter into its value, so replacing it leaves a lone backslash that breaks
   * the file. So:
   *  1. every double-quoted string literal in the line that holds an escape is decoded
   *     (JSON string syntax; a literal that is not valid JSON is left alone), and the
   *     rules run on each decoded line of it, recursively for JSON inside a string;
   *  2. each such hit is reported at the spelling it has in the raw line (the value
   *     itself, or its escaped or doubly escaped form), so clean replaces exactly that;
   *  3. rule hits on the raw line are kept only where they do not start inside or right
   *     after an escape sequence; vault values, matched in all their escaped forms, are
   *     always kept.
   */
  const scanText = (line: string, depth = 0, fromShell = false): Hit[] => {
    const raw = scanPlain(line);
    if (!/[\\'"]/.test(line)) return raw;
    // Past the nesting limit, raw hits only, without any that took an escape's letter.
    if (depth > 5) return raw.filter((h) => h.vault || line[h.start - 1] !== '\\');
    // Views of the line: text a reader of it would decode, each with a map from every
    // decoded character back to where it sits in the raw line. Rules run on each view
    // (recursively, for JSON inside a string inside a shell command), and every hit is
    // reported, and later replaced by clean, at its raw span, whatever spelling that span
    // is in. So any encoding a view can read is covered by construction, and nothing
    // depends on guessing which spellings of a value to look for.
    //
    // Cost. Every view is about as long as its input, so each view kind may only be
    // entered where it changes something, or the work multiplies with the depth (three
    // full-length views at five levels is 243 passes over the line). So: the split view
    // only when the line has a written \n, \t or \r; JSON literals only where they hold
    // an escape or a single quote (each literal is a part of the line); the shell view
    // only when a single quote or a backslash stands outside every double-quoted literal
    // (inside one, the literal view reads it) or a literal is glued to other text, and
    // never on a shell view's own output, which a shell has already read. Each path then holds at most one split and one shell view between literal
    // decodings, and the literal decodings shrink the text, so the work stays linear in
    // the length of the line. A view's text is made with one replace; its offset map,
    // which costs an array entry per character, only when a hit in it needs mapping.
    const views: LazyView[] = [];
    // The line split at written escapes for a line break or tab, wherever they are.
    if (/\\[ntr]/.test(line)) views.push({ text: line.replace(/\\[ntr]/g, '\n'), build: () => splitView(line) });
    // Every double-quoted string literal holding an escape, decoded as JSON reads it, with
    // any other backslash pair read as the character (as a shell reads "\$").
    let outside = '';
    let last = 0;
    // A literal with no escape is decoded too when it holds a single quote: its text is
    // then a shell command whose own quoting the shell view reads one level down.
    let glued = false;
    for (const m of quotedLiterals(line)) {
      const body = line.slice(m.start + 1, m.end - 1);
      if (m.escaped || body.includes("'")) views.push({ text: decodeBody(body), build: () => jsonLiteralView(body, m.start + 1) });
      // A literal written against other text ("AB"CD, x"AB") is shell word gluing, not
      // JSON, where a literal stands between punctuation and spaces.
      if (/[^\s:,{}[\]]/.test(line[m.start - 1] ?? ' ') || /[^\s:,{}[\]]/.test(line[m.end] ?? ' ')) glued = true;
      outside += line.slice(last, m.start);
      last = m.end;
    }
    outside += line.slice(last);
    // The line as a POSIX shell reads it: single quotes, double quotes with their
    // escapes, backslashes outside quotes, and bash's $'...' quoting.
    if (!fromShell && (glued || /['\\]/.test(outside))) {
      const sv = shellView(line);
      views.push({ text: sv.text, build: () => sv, shell: true });
    }
    const extra: Hit[] = [];
    for (const lazy of views) {
      let built: View | undefined;
      let partStart = 0;
      for (const part of lazy.text.split('\n')) {
        const inner = scanText(part, depth + 1, lazy.shell === true);
        if (inner.length > 0) built ??= lazy.build();
        const v = built as View;
        for (const h of inner) {
          const rs = v.map[partStart + h.start] ?? 0;
          const re = v.ends[partStart + h.end - 1] ?? line.length;
          if (re <= rs) continue;
          // A hit that starts with an escape read as its own letter (a shell reads \n
          // outside quotes as "n") took a JSON or printf escape for text: replacing from
          // there would leave a lone backslash. The view that reads the escape as a line
          // break finds the real value.
          const first = v.text[partStart + h.start] ?? '';
          if (line[rs] === '\\' && /[nrtbfu]/.test(first) && line[rs + 1] === first) continue;
          // Quote delimiters inside the raw span: the inner hit's, mapped out, and this
          // view's own (a shell view drops them from its text).
          const quotes: [number, number][] = (h.quotes ?? []).map(([a, b]) => [v.map[partStart + a] ?? a, v.ends[partStart + b - 1] ?? b]);
          for (const q of v.quotes ?? []) if (q[0] >= rs && q[1] <= re) quotes.push(q);
          quotes.sort((a, b) => a[0] - b[0]);
          extra.push({ ...h, start: rs, end: re, value: line.slice(rs, re), decoded: h.decoded ?? h.value, ...(quotes.length > 0 ? { quotes } : { quotes: undefined }) });
        }
        partStart += part.length + 1;
      }
    }
    // Dropped: a raw hit that starts right after a backslash (it took an escape's letter),
    // and one that only partly overlaps a decoded hit (it runs across an escape or a
    // quote). A raw hit that wholly contains a decoded hit (a private key block whose
    // line breaks are escapes) stays: it is the larger, correct match.
    const clash = (h: Hit) => extra.some((x) => h.start < x.end && x.start < h.end && !(h.start <= x.start && x.end <= h.end));
    const kept = raw.filter((h) => h.vault || (line[h.start - 1] !== '\\' && !clash(h)));
    return dedupe([...kept, ...extra]);
  };
  return { known, scan: (line: string) => scanText(line) };
}

/** A view whose offset map is built only when needed. */
interface LazyView {
  text: string;
  build: () => View;
  shell?: boolean;
}

/** jsonLiteralView's text alone, in one pass (the same reading). */
function decodeBody(body: string): string {
  return body.replace(/\\(u[0-9a-fA-F]{4}|[\s\S])/g, (_m, g: string) => (g.length === 5 ? String.fromCharCode(parseInt(g.slice(1), 16)) : (CTRL[g] ?? g)));
}

/**
 * Every double-quoted literal of a line (a quote, then characters other than a quote, a
 * backslash or a line break, or a backslash pair, then a quote), left to right, in time
 * linear in the line. A regular expression for this is quadratic on a line full of
 * escaped quotes: each failed attempt runs to the end of the line and is retried one
 * character later. Here a failed attempt ends the search up to where it failed, which
 * is safe: every later quote before that point is the second half of a backslash pair
 * in the failed attempt, and an attempt from it falls into step with the failed one one
 * character later, so it fails at the same place.
 */
export function quotedLiterals(line: string): { start: number; end: number; escaped: boolean }[] {
  const out: { start: number; end: number; escaped: boolean }[] = [];
  let i = line.indexOf('"');
  while (i !== -1) {
    let k = i + 1;
    let escaped = false;
    for (;;) {
      const c = line[k];
      if (c === undefined || c === '\n') break;
      if (c === '"') break;
      if (c === '\\') {
        // A backslash at the end or before a line break ends the attempt there.
        if (k + 1 >= line.length) { k = line.length; break; }
        if (line[k + 1] === '\n') { k++; break; }
        escaped = true;
        k += 2;
        continue;
      }
      k++;
    }
    if (line[k] === '"') {
      out.push({ start: i, end: k + 1, escaped });
      i = line.indexOf('"', k + 1);
    } else {
      i = k >= line.length ? -1 : line.indexOf('"', k + 1);
    }
  }
  return out;
}

/**
 * Decoded text and, for each decoded character, where the raw text it was read from
 * starts (`map`) and ends (`ends`, exclusive), so a decoded span maps to exactly the raw
 * span that spells it, without a closing quote or the next escape.
 */
export interface View {
  text: string;
  map: number[];
  ends: number[];
  /** Raw ranges of quote delimiters the view dropped (shell view only). */
  quotes?: [number, number][];
}

/**
 * The text of a double-quoted string body: JSON escapes (\n, \t, \r, \b, \f, \", \\,
 * \/, \uXXXX) as JSON reads them, and any other backslash-character pair as the
 * character, as a shell reads a double-quoted string (\$, \!, \`).
 */
export function decodeQuoted(body: string): string {
  return jsonLiteralView(body, 0).text;
}

const CTRL: Record<string, string> = { n: '\n', t: '\t', r: '\r', b: '\b', f: '\f' };

/** A double-quoted literal's body decoded; `offset` is where the body starts in the raw line. */
export function jsonLiteralView(body: string, offset: number): View {
  let text = '';
  const map: number[] = [];
  const ends: number[] = [];
  for (let i = 0; i < body.length; ) {
    if (body[i] === '\\' && i + 1 < body.length) {
      const u = /^u([0-9a-fA-F]{4})/.exec(body.slice(i + 1, i + 6));
      if (u) {
        text += String.fromCharCode(parseInt(u[1] ?? '0', 16));
        map.push(offset + i);
        ends.push(offset + i + 6);
        i += 6;
        continue;
      }
      const c = body[i + 1] ?? '';
      text += CTRL[c] ?? c;
      map.push(offset + i);
      ends.push(offset + i + 2);
      i += 2;
      continue;
    }
    text += body[i];
    map.push(offset + i);
    ends.push(offset + i + 1);
    i++;
  }
  return { text, map, ends };
}

/** The line with written \n, \t, \r turned into real ones (two raw characters become one). */
function splitView(line: string): View {
  let text = '';
  const map: number[] = [];
  const ends: number[] = [];
  for (let i = 0; i < line.length; ) {
    if (line[i] === '\\' && /[ntr]/.test(line[i + 1] ?? '')) {
      text += '\n';
      map.push(i);
      ends.push(i + 2);
      i += 2;
      continue;
    }
    text += line[i];
    map.push(i);
    ends.push(i + 1);
    i++;
  }
  return { text, map, ends };
}

const ANSI_C: Record<string, string> = { n: '\n', t: '\t', r: '\r', a: '\x07', b: '\b', e: '\x1b', E: '\x1b', f: '\f', v: '\v' };

/**
 * The line as a POSIX shell (and bash, for $'...') reads its words: quotes removed,
 * single-quoted text kept as it is, backslash escapes inside double quotes (\$ \` \" \\
 * \! and a line break) and outside quotes read, $'...' escapes (\n, \', \xHH, octal,
 * \uXXXX) read. So 'a'\''b', 'a'"'"'b', a\'b and $'a\'b' all read as a'b.
 */
export function shellView(line: string): View {
  let text = '';
  const map: number[] = [];
  const ends: number[] = [];
  const put = (s: string, at: number, end = at + 1) => {
    for (const ch of s) {
      text += ch;
      map.push(at);
      ends.push(end);
    }
  };
  const quotes: [number, number][] = [];
  const delim = (at: number, len = 1) => { if (at < line.length) quotes.push([at, at + len]); };
  let i = 0;
  while (i < line.length) {
    const c = line[i] ?? '';
    if (c === '\'') {
      const end = line.indexOf('\'', i + 1);
      const stop = end === -1 ? line.length : end;
      delim(i);
      for (let k = i + 1; k < stop; k++) put(line[k] ?? '', k);
      if (end !== -1) delim(end);
      i = end === -1 ? line.length : end + 1;
    } else if (c === '$' && line[i + 1] === '\'') {
      delim(i, 2);
      let k = i + 2;
      while (k < line.length && line[k] !== '\'') {
        if (line[k] === '\\' && k + 1 < line.length) {
          const n = line[k + 1] ?? '';
          const hex = /^x([0-9a-fA-F]{1,2})/.exec(line.slice(k + 1, k + 4));
          const uni = /^u([0-9a-fA-F]{1,4})/.exec(line.slice(k + 1, k + 6));
          const oct = /^([0-7]{1,3})/.exec(line.slice(k + 1, k + 4));
          if (hex) { const n2 = 1 + (hex[0]?.length ?? 1); put(String.fromCharCode(parseInt(hex[1] ?? '0', 16)), k, k + n2); k += n2; continue; }
          if (uni) { const n2 = 1 + (uni[0]?.length ?? 1); put(String.fromCharCode(parseInt(uni[1] ?? '0', 16)), k, k + n2); k += n2; continue; }
          if (oct) { const n2 = 1 + (oct[0]?.length ?? 1); put(String.fromCharCode(parseInt(oct[1] ?? '0', 8)), k, k + n2); k += n2; continue; }
          put(ANSI_C[n] ?? n, k, k + 2);
          k += 2;
          continue;
        }
        put(line[k] ?? '', k);
        k++;
      }
      delim(k);
      i = k < line.length ? k + 1 : line.length;
    } else if (c === '"') {
      delim(i);
      let k = i + 1;
      while (k < line.length && line[k] !== '"') {
        if (line[k] === '\\' && /[$`"\\!\n]/.test(line[k + 1] ?? '')) {
          if (line[k + 1] !== '\n') put(line[k + 1] ?? '', k, k + 2);
          k += 2;
          continue;
        }
        put(line[k] ?? '', k);
        k++;
      }
      delim(k);
      i = k < line.length ? k + 1 : line.length;
    } else if (c === '\\' && i + 1 < line.length) {
      // A shell reads \n outside quotes as "n", but such text is nearly always a written
      // line break that lost its quoting (printf, JSON text): read as a separator, so two
      // values around it are never joined into one.
      put(/[ntr]/.test(line[i + 1] ?? '') ? '\n' : (line[i + 1] ?? ''), i, i + 2);
      i += 2;
    } else {
      put(c, i);
      i++;
    }
  }
  return { text, map, ends, quotes };
}

/** Every string leaf of a parsed JSON value (tool inputs, settings). */
export function stringLeaves(v: unknown, out: string[] = [], depth = 0): string[] {
  if (depth > 64) return out;
  if (typeof v === 'string') out.push(v);
  else if (Array.isArray(v)) for (const x of v) stringLeaves(x, out, depth + 1);
  else if (v && typeof v === 'object') for (const x of Object.values(v)) stringLeaves(x, out, depth + 1);
  return out;
}


/** Overlapping hits keep the strongest: vault, then high, then the longest. */
function dedupe(hits: Hit[]): Hit[] {
  const rank = (h: Hit) => (h.vault ? 0 : h.severity === 'high' ? 1 : 2);
  const sorted = [...hits].sort((a, b) => rank(a) - rank(b) || b.end - b.start - (a.end - a.start));
  const kept: Hit[] = [];
  for (const h of sorted) {
    if (!kept.some((k) => h.start < k.end && k.start < h.end)) kept.push(h);
  }
  return kept.sort((a, b) => a.start - b.start);
}

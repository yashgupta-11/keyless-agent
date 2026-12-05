// Placeholders: what an agent holds instead of a key.
//
// A placeholder is stable for the life of a secret (rotation keeps it), so
// cleaned transcripts, settings files and agent configs keep working after a
// key changes. It keeps the key's public prefix ("sk-proj-", "ghp_" ...) because
// many SDKs check that prefix before sending anything. The fixed marker and the
// random tail make it impossible to confuse with a real key and easy to find.
import crypto from 'node:crypto';

const PUBLIC_PREFIXES = [
  'sk-ant-api03-', 'sk-ant-admin01-', 'sk-ant-oat01-', 'sk-proj-', 'sk-svcacct-', 'sk-admin-',
  'github_pat_', 'ghp_', 'gho_', 'ghu_', 'ghs_', 'ghr_', 'glpat-', 'xoxb-', 'xoxp-', 'xapp-',
  'sk_live_', 'sk_test_', 'rk_live_', 'rk_test_', 'hf_', 'npm_', 'AIza', 'sk-',
].sort((a, b) => b.length - a.length);

export const PLACEHOLDER_MARK = 'keyless_';
/** Matches any keyless-agent placeholder, whatever its prefix. */
export const PLACEHOLDER_RE = /keyless_[a-z0-9_]{1,64}_[a-z2-7]{20}/g;

const BASE32 = 'abcdefghijklmnopqrstuvwxyz234567';

function randomTail(n: number): string {
  const bytes = crypto.randomBytes(n);
  let out = '';
  for (const b of bytes) out += BASE32[b & 31];
  return out;
}

export function publicPrefix(value: string): string {
  return PUBLIC_PREFIXES.find((p) => value.startsWith(p) && value.length > p.length + 8) ?? '';
}

export function makePlaceholder(name: string, value: string): string {
  const slug = name.toLowerCase().replace(/[^a-z0-9]+/g, '_').replace(/^_+|_+$/g, '').slice(0, 64) || 'key';
  return `${publicPrefix(value)}${PLACEHOLDER_MARK}${slug}_${randomTail(20)}`;
}

export function containsPlaceholder(text: string): boolean {
  return text.includes(PLACEHOLDER_MARK);
}

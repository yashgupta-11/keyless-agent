// Key material and authenticated encryption for the vault.
//
// One 32-byte master key (a 0600 file next to the vault, or KEYLESS_AGENT_MASTER_KEY
// for CI; `run` refuses to start while that variable is set, since every process
// below it could read it) is never used directly: HKDF derives separate keys for
// secret values, the whole-file MAC, cleaner backups and fingerprints, so a bug in
// one use cannot be turned against another.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { ensurePrivateDir } from '../util/fsx.ts';

export interface Sealed {
  iv: string;
  ct: string;
  tag: string;
}

export interface Keys {
  values: Buffer;
  mac: Buffer;
  backups: Buffer;
  /** Keys fingerprints and redaction markers, so a weak password cannot be guessed from them. */
  fingerprints: Buffer;
}

const ENV_KEY = 'KEYLESS_AGENT_MASTER_KEY';

export function masterKeyFile(home: string): string {
  return path.join(home, 'master.key');
}

function parseEnvKey(raw: string): Buffer {
  const trimmed = raw.trim();
  const key = /^[0-9a-fA-F]{64}$/.test(trimmed) ? Buffer.from(trimmed, 'hex') : Buffer.from(trimmed, 'base64');
  if (key.length !== 32) throw new Error(`${ENV_KEY} must be 32 bytes (64 hex characters or base64)`);
  return key;
}

export function keySource(home: string): 'env' | 'file' | 'none' {
  if (process.env[ENV_KEY]) return 'env';
  return fs.existsSync(masterKeyFile(home)) ? 'file' : 'none';
}

export function createMasterKey(home: string): void {
  if (process.env[ENV_KEY]) return; // CI and tests bring their own key
  ensurePrivateDir(home);
  const file = masterKeyFile(home);
  // 'wx' refuses to overwrite: losing the master key loses every secret.
  const fd = fs.openSync(file, 'wx', 0o600);
  try {
    fs.writeFileSync(fd, crypto.randomBytes(32));
  } finally {
    fs.closeSync(fd);
  }
}

export function loadMasterKey(home: string): Buffer {
  const env = process.env[ENV_KEY];
  if (env) return parseEnvKey(env);
  const file = masterKeyFile(home);
  let st: fs.Stats;
  try {
    st = fs.statSync(file);
  } catch {
    throw new Error(`no vault key at ${file}; run "keyless-agent init" first`);
  }
  if ((st.mode & 0o077) !== 0) {
    throw new Error(`${file} is readable by other users (mode ${(st.mode & 0o777).toString(8)}); run: chmod 600 ${file}`);
  }
  if (typeof process.getuid === 'function' && st.uid !== process.getuid()) {
    throw new Error(`${file} is owned by another user`);
  }
  const key = fs.readFileSync(file);
  if (key.length !== 32) throw new Error(`${file} is not a 32-byte key`);
  return key;
}

function hkdf(master: Buffer, info: string): Buffer {
  return Buffer.from(crypto.hkdfSync('sha256', master, Buffer.alloc(0), Buffer.from(info), 32));
}

export function deriveKeys(master: Buffer): Keys {
  return {
    values: hkdf(master, 'keyless-agent/v1 secret values'),
    mac: hkdf(master, 'keyless-agent/v1 vault file mac'),
    backups: hkdf(master, 'keyless-agent/v1 cleaner backups'),
    fingerprints: hkdf(master, 'keyless-agent/v1 fingerprints'),
  };
}

export function seal(key: Buffer, plaintext: Buffer, aad: string): Sealed {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(Buffer.from(aad));
  const ct = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  return { iv: iv.toString('base64'), ct: ct.toString('base64'), tag: cipher.getAuthTag().toString('base64') };
}

export function open(key: Buffer, box: Sealed, aad: string): Buffer {
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(box.iv, 'base64'));
  decipher.setAAD(Buffer.from(aad));
  decipher.setAuthTag(Buffer.from(box.tag, 'base64'));
  return Buffer.concat([decipher.update(Buffer.from(box.ct, 'base64')), decipher.final()]);
}

export function hmac(key: Buffer, data: string): string {
  return crypto.createHmac('sha256', key).update(data).digest('base64');
}

export function macEqual(a: string, b: string): boolean {
  const x = Buffer.from(a);
  const y = Buffer.from(b);
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}

/** JSON with sorted object keys, so a MAC does not depend on key order. */
export function canonicalJson(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  if (value && typeof value === 'object') {
    const entries = Object.entries(value as Record<string, unknown>)
      .filter(([, v]) => v !== undefined)
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
    return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${canonicalJson(v)}`).join(',')}}`;
  }
  return JSON.stringify(value);
}

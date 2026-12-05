// The vault file: secrets (encrypted), their host scopes and placeholders, and
// the agents allowed to use them.
//
// Integrity: each value's AES-GCM associated data binds its name, env name,
// placeholder and host list, so a ciphertext cannot be moved to another entry
// and a scope cannot be widened by editing the JSON. The agents list and the
// rest of the file are covered by an HMAC; a file that fails it is refused.
//
// Concurrency: every change takes an exclusive lock file next to the vault, re-reads
// vault.json inside the lock and writes it back before letting go. Without that, two
// commands at once (two `secret add`, or a narrowing while a secret is added) each
// rewrote the file from their own stale copy and one change was lost while both
// printed success.
import fs from 'node:fs';
import path from 'node:path';
import { atomicWrite, ensurePrivateDir } from '../util/fsx.ts';
import {
  canonicalJson, createMasterKey, deriveKeys, hmac, keySource, loadMasterKey, macEqual, open, seal,
  type Keys, type Sealed,
} from './crypto.ts';
import { formatPattern, parseHostPattern, type HostPattern } from './hosts.ts';
import { makePlaceholder } from './placeholder.ts';
import { withLock } from './lock.ts';
import { parseHeaderName, parsePathTemplate, parseQueryName } from '../gateway/inject.ts';

export const FORMAT = 'keyless-agent/1';
export const ALL = '*';

export interface SecretRecord {
  name: string;
  env: string;
  hosts: string[];
  placeholder: string;
  /** Also swap the placeholder inside request bodies (opt-in: see the gateway notes). */
  body?: boolean;
  /** Header names the placeholder is swapped in (default: the usual auth headers). */
  headers?: string[];
  /** Query parameter names whose whole value may be the placeholder. */
  query?: string[];
  /** Path templates with "{}" where the value goes, e.g. "/bot{}/". */
  paths?: string[];
  createdAt: string;
  updatedAt: string;
  box: Sealed;
}

export interface AgentRecord {
  name: string;
  /** Secret names, or ["*"] for every secret. */
  allow: string[];
  createdAt: string;
}

/**
 * A value that was replaced (`secret add --replace`) or removed. Kept, encrypted like a
 * live value, only so every session scrubs it from answers: an API may have stored the
 * old value and serve it again. Never swapped into a request. Dropped RETIRED_DAYS after
 * it was retired, at the next change of the vault, or at once with
 * `secret forget-retired`.
 */
export interface RetiredRecord {
  name: string;
  placeholder: string;
  retiredAt: string;
  box: Sealed;
}

export const RETIRED_DAYS = 30;

interface VaultFile {
  format: string;
  secrets: SecretRecord[];
  agents: AgentRecord[];
  retired?: RetiredRecord[];
  mac?: string;
}

/** A secret as the gateway and cleaner need it: decrypted, scopes parsed. */
export interface OpenSecret {
  name: string;
  env: string;
  hosts: HostPattern[];
  placeholder: string;
  body: boolean;
  headers?: string[];
  query?: string[];
  paths?: string[];
  value: string;
}

/**
 * Shortest value accepted. The gateway scrubs every vault value, in every case and
 * escape form, from every answer of a scoped host, and scan and the hooks match vault
 * values exactly: a 4-character PIN would rewrite every occurrence of those four
 * characters in API answers and match unrelated text everywhere.
 */
export const MIN_VALUE_LENGTH = 8;

const SECRET_NAME = /^[A-Z][A-Z0-9_]{0,63}$/;
const AGENT_NAME = /^[a-z0-9][a-z0-9._-]{0,63}$/;

export function vaultFile(home: string): string {
  return path.join(home, 'vault.json');
}

type Meta = Pick<SecretRecord, 'name' | 'env' | 'hosts' | 'placeholder' | 'body' | 'headers' | 'query' | 'paths'>;

// The swap positions are bound in too, so editing the file to add "text" to a
// secret's query names fails to decrypt like a widened host list does.
function aadFor(s: Meta): string {
  const positions = { body: s.body === true, headers: s.headers ?? [], query: s.query ?? [], paths: s.paths ?? [] };
  return canonicalJson([FORMAT, 'secret', s.name, s.env, [...s.hosts].sort(), s.placeholder, positions]);
}

function macBody(v: VaultFile): string {
  return canonicalJson({ format: v.format, secrets: v.secrets, agents: v.agents, retired: v.retired });
}

function retiredAad(r: Pick<RetiredRecord, 'name' | 'placeholder' | 'retiredAt'>): string {
  return canonicalJson([FORMAT, 'retired', r.name, r.placeholder, r.retiredAt]);
}

function openValue(key: Buffer, s: SecretRecord): string {
  try {
    return open(key, s.box, aadFor(s)).toString('utf8');
  } catch {
    throw new Error(`secret ${s.name} failed to decrypt: its value, hosts or placeholder were changed outside keyless-agent`);
  }
}

export class Vault {
  readonly home: string;
  private data: VaultFile;
  private keys: Keys;

  private constructor(home: string, data: VaultFile, keys: Keys) {
    this.home = home;
    this.data = data;
    this.keys = keys;
  }

  static exists(home: string): boolean {
    return fs.existsSync(vaultFile(home));
  }

  static init(home: string): Vault {
    if (Vault.exists(home)) throw new Error(`a vault already exists at ${vaultFile(home)}`);
    ensurePrivateDir(home);
    return withLock(home, () => {
      if (Vault.exists(home)) throw new Error(`a vault already exists at ${vaultFile(home)}`);
      if (keySource(home) === 'none') createMasterKey(home);
      const keys = deriveKeys(loadMasterKey(home));
      const now = new Date().toISOString();
      const vault = new Vault(home, { format: FORMAT, secrets: [], agents: [{ name: 'default', allow: [ALL], createdAt: now }] }, keys);
      vault.save();
      return vault;
    });
  }

  static open(home: string): Vault {
    const { data, keys } = Vault.read(home);
    return new Vault(home, data, keys);
  }

  private static read(home: string): { data: VaultFile; keys: Keys } {
    const file = vaultFile(home);
    let raw: string;
    try {
      raw = fs.readFileSync(file, 'utf8');
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code === 'EPERM' || code === 'EACCES') {
        throw new Error(
          process.env.KEYLESS_AGENT_SESSION === '1'
            ? `the vault at ${home} is outside this sandbox; run this command in your own terminal, not inside keyless-agent run`
            : `cannot read ${file} (${code}); it belongs to another user or its permissions were changed`,
        );
      }
      throw new Error(`no vault at ${file}; run "keyless-agent init" first`);
    }
    const data = JSON.parse(raw) as VaultFile;
    if (data.format !== FORMAT) throw new Error(`${file}: unknown format ${String(data.format)}`);
    const keys = deriveKeys(loadMasterKey(home));
    if (!data.mac || !macEqual(data.mac, hmac(keys.mac, macBody(data)))) {
      throw new Error(`${file} failed its integrity check: it was edited outside keyless-agent or the key does not match`);
    }
    return { data, keys };
  }

  /** Re-read the file under the lock, apply one change, write it, let go. */
  private change<T>(fn: () => T): T {
    return withLock(this.home, () => {
      const fresh = Vault.read(this.home);
      this.data = fresh.data;
      this.keys = fresh.keys;
      const out = fn();
      const cutoff = Date.now() - RETIRED_DAYS * 86_400_000;
      if (this.data.retired) {
        this.data.retired = this.data.retired.filter((r) => Date.parse(r.retiredAt) >= cutoff);
        if (this.data.retired.length === 0) delete this.data.retired;
      }
      this.save();
      return out;
    });
  }

  /** Keep a value that is going out of use, for scrubbing only (see RetiredRecord). */
  private retire(s: SecretRecord): void {
    const value = openValue(this.keys.values, s);
    const meta = { name: s.name, placeholder: s.placeholder, retiredAt: new Date().toISOString() };
    (this.data.retired ??= []).push({ ...meta, box: seal(this.keys.values, Buffer.from(value, 'utf8'), retiredAad(meta)) });
  }

  /** Names and dates of retired values (never the values). */
  listRetired(): Omit<RetiredRecord, 'box'>[] {
    return (this.data.retired ?? []).map(({ box: _box, ...rest }) => rest);
  }

  /** Retired values, decrypted, for the response scrub. Never used for a swap. */
  openRetired(): { name: string; placeholder: string; value: string }[] {
    return (this.data.retired ?? []).map((r) => {
      let value: string;
      try {
        value = open(this.keys.values, r.box, retiredAad(r)).toString('utf8');
      } catch {
        throw new Error(`a retired value of ${r.name} failed to decrypt: it was changed outside keyless-agent`);
      }
      return { name: r.name, placeholder: r.placeholder, value };
    });
  }

  /** Drop retired values now (all, or one secret's). Returns how many were dropped. */
  forgetRetired(name?: string): number {
    return this.change(() => {
      const before = this.data.retired?.length ?? 0;
      this.data.retired = (this.data.retired ?? []).filter((r) => name !== undefined && r.name !== name);
      if (this.data.retired.length === 0) delete this.data.retired;
      return before - (this.data.retired?.length ?? 0);
    });
  }

  get backupKey(): Buffer {
    return this.keys.backups;
  }

  get fingerprintKey(): Buffer {
    return this.keys.fingerprints;
  }

  save(): void {
    this.data.mac = hmac(this.keys.mac, macBody(this.data));
    atomicWrite(vaultFile(this.home), `${JSON.stringify(this.data, null, 2)}\n`, 0o600);
  }

  // ---- secrets ---------------------------------------------------------

  listSecrets(): Omit<SecretRecord, 'box'>[] {
    return this.data.secrets.map(({ box: _box, ...rest }) => rest);
  }

  setSecret(input: {
    name: string; value: string; hosts: string[]; env?: string; replace?: boolean; body?: boolean;
    headers?: string[]; query?: string[]; paths?: string[];
  }): Omit<SecretRecord, 'box'> {
    if (!SECRET_NAME.test(input.name)) throw new Error(`secret name "${input.name}" must be like OPENAI_API_KEY (A-Z, 0-9, _)`);
    if (input.env !== undefined && !/^[A-Za-z_][A-Za-z0-9_]*$/.test(input.env)) throw new Error(`env name "${input.env}" is not a valid variable name`);
    if (input.value.length === 0) throw new Error('empty value');
    if (input.value.length < MIN_VALUE_LENGTH) throw new Error(`the value has ${input.value.length} characters; values shorter than ${MIN_VALUE_LENGTH} are refused, because they would match unrelated text in scans and in API answers`);
    if (/[\r\n]/.test(input.value)) throw new Error('value contains a line break; store one line per secret');
    // Values go into HTTP headers, which carry printable ASCII only: a value with any
    // other character makes the request impossible to send.
    if (/[^\x20-\x7e]/.test(input.value)) throw new Error('the value holds a character an HTTP header cannot carry (only printable ASCII is accepted)');
    const hosts = [...new Set(input.hosts.map((h) => formatPattern(parseHostPattern(h))))].sort();
    const headers = input.headers ? [...new Set(input.headers.map(parseHeaderName))].sort() : undefined;
    const query = input.query ? [...new Set(input.query.map(parseQueryName))].sort() : undefined;
    const paths = input.paths ? [...new Set(input.paths.map(parsePathTemplate))].sort() : undefined;
    return this.change(() => this.applySecret(input, hosts, headers, query, paths));
  }

  /**
   * A replace keeps every setting not given again (env name, hosts, header, query and path
   * positions, --body): rotating a key with `secret add NAME --replace` must not quietly
   * move it to the default positions or another variable.
   */
  private applySecret(
    input: { name: string; value: string; env?: string; replace?: boolean; body?: boolean },
    givenHosts: string[], givenHeaders?: string[], givenQuery?: string[], givenPaths?: string[],
  ): Omit<SecretRecord, 'box'> {
    const existing = this.data.secrets.find((s) => s.name === input.name);
    if (existing && !input.replace) throw new Error(`secret ${input.name} exists; pass --replace to change it`);
    const env = input.env ?? existing?.env ?? input.name;
    const hosts = givenHosts.length > 0 ? givenHosts : (existing?.hosts ?? []);
    if (hosts.length === 0) throw new Error('give at least one --host the secret may be sent to');
    const headers = givenHeaders ?? existing?.headers ?? [];
    const query = givenQuery ?? existing?.query ?? [];
    const paths = givenPaths ?? existing?.paths ?? [];
    const body = input.body ?? existing?.body ?? false;
    if (existing && openValue(this.keys.values, existing) !== input.value) this.retire(existing);
    if (this.data.secrets.some((s) => s.name !== input.name && s.env === env)) throw new Error(`another secret already uses env ${env}`);
    const now = new Date().toISOString();
    // Rotation keeps the placeholder so every agent config and cleaned file still works.
    const placeholder = existing?.placeholder ?? makePlaceholder(input.name, input.value);
    const meta: Meta = {
      name: input.name, env, hosts, placeholder,
      ...(body ? { body: true } : {}),
      ...(headers.length > 0 ? { headers } : {}),
      ...(query.length > 0 ? { query } : {}),
      ...(paths.length > 0 ? { paths } : {}),
    };
    const record: SecretRecord = {
      ...meta,
      createdAt: existing?.createdAt ?? now,
      updatedAt: now,
      box: seal(this.keys.values, Buffer.from(input.value, 'utf8'), aadFor(meta)),
    };
    this.data.secrets = [...this.data.secrets.filter((s) => s.name !== input.name), record].sort((a, b) => a.name.localeCompare(b.name));
    const { box: _box, ...rest } = record;
    return rest;
  }

  removeSecret(name: string): void {
    this.change(() => {
      const gone = this.data.secrets.find((s) => s.name === name);
      if (!gone) throw new Error(`no secret named ${name}`);
      this.retire(gone);
      this.data.secrets = this.data.secrets.filter((s) => s.name !== name);
    });
  }

  /** Decrypt secrets. Only the gateway, the cleaner and the hooks call this. */
  openSecrets(names?: string[]): OpenSecret[] {
    const wanted = names ? new Set(names) : null;
    return this.data.secrets
      .filter((s) => !wanted || wanted.has(s.name))
      .map((s) => ({
        name: s.name,
        env: s.env,
        hosts: s.hosts.map(parseHostPattern),
        placeholder: s.placeholder,
        body: s.body === true,
        headers: s.headers,
        query: s.query,
        paths: s.paths,
        value: openValue(this.keys.values, s),
      }));
  }

  // ---- agents ----------------------------------------------------------

  listAgents(): AgentRecord[] {
    return this.data.agents.map((a) => ({ ...a, allow: [...a.allow] }));
  }

  getAgent(name: string): AgentRecord {
    const agent = this.data.agents.find((a) => a.name === name);
    if (!agent) throw new Error(`no agent named ${name}; add it with "keyless-agent agent add ${name}"`);
    return agent;
  }

  setAgent(name: string, allow: string[]): AgentRecord {
    if (!AGENT_NAME.test(name)) throw new Error(`agent name "${name}" must be lowercase letters, digits, ".", "_" or "-"`);
    for (const s of allow) {
      if (s !== ALL && !SECRET_NAME.test(s)) throw new Error(`"${s}" is not a secret name`);
    }
    return this.change(() => {
      const existing = this.data.agents.find((a) => a.name === name);
      const record: AgentRecord = { name, allow: [...new Set(allow)].sort(), createdAt: existing?.createdAt ?? new Date().toISOString() };
      this.data.agents = [...this.data.agents.filter((a) => a.name !== name), record].sort((a, b) => a.name.localeCompare(b.name));
      return record;
    });
  }

  removeAgent(name: string): void {
    this.change(() => {
      const before = this.data.agents.length;
      this.data.agents = this.data.agents.filter((a) => a.name !== name);
      if (this.data.agents.length === before) throw new Error(`no agent named ${name}`);
    });
  }

  /** Names of the secrets an agent may use. */
  allowedFor(agentName: string): string[] {
    const agent = this.getAgent(agentName);
    const all = this.data.secrets.map((s) => s.name);
    return agent.allow.includes(ALL) ? all : all.filter((n) => agent.allow.includes(n));
  }
}

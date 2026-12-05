// Cleaning: replace each found secret in a file with its placeholder (vault
// values) or a redaction marker (everything else), after an encrypted backup.
//
// Backups are sealed with a key derived from the vault master key, so cleaning
// never creates a new plaintext copy of the secrets it removes.
//
// How a file is rewritten, and why:
//  - in two streaming passes (find, then replace), a chunk at a time: transcripts
//    run to hundreds of megabytes, past the largest string V8 can hold;
//  - on bytes, not decoded text: zsh writes non-ASCII characters in its own
//    "metafied" form, which is not valid UTF-8, and a UTF-8 round trip would change
//    every such byte. Each value is replaced as its UTF-8 bytes; all other bytes stay
//    exactly as they were;
//  - every form of a found value is replaced (raw, JSON-escaped, doubly escaped,
//    URL-encoded), and anywhere in the file, not only where the rule matched: a
//    password found in an sshpass command is also removed where it appears bare;
//  - into a new file that is renamed over the old one, so a crash never leaves half a
//    file. A program that still has the old file open would keep writing into the
//    replaced copy and its later writes would be lost, so a file that any other
//    process has open is skipped (checked with lsof on macOS, /proc on Linux), as is
//    one changed in the last two minutes;
//  - each file on its own: a file that cannot be read, written or backed up is
//    reported and skipped, and the rest go on. Results are reported as they happen.
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { atomicWrite, ensurePrivateDir } from '../util/fsx.ts';
import { fingerprint, REPORT_ONLY, valueForms, type Detector, type Severity } from './detectors.ts';
import type { Target } from './targets.ts';
import { isBinaryFile } from './scanner.ts';

export interface CleanOptions {
  vaultHome: string;
  backupKey: Buffer;
  /** Keys the redaction marker (an unkeyed hash of a weak password can be guessed back). */
  fingerprintKey?: Buffer;
  detector: Detector;
  /** Placeholder per vault secret name. */
  placeholders: Map<string, string>;
  severities: Severity[];
  /** Files changed within this window are skipped: an agent may be writing them right now. */
  activeWindowMs?: number;
  includeActive?: boolean;
  dryRun?: boolean;
  /** Called for each file as soon as it is done (or skipped). */
  onResult?: (r: CleanResult) => void;
  /** Called once, before the first file is changed, with the backup id. */
  onBackup?: (id: string) => void;
  /** Which of these files another process has open (default: lsof or /proc). Tests replace it. */
  openFiles?: (files: string[]) => Set<string>;
}

export interface CleanResult {
  path: string;
  replaced: number;
  values: number;
  skipped?: string;
}

interface ManifestFile {
  path: string;
  mode: number;
  /** HMAC-SHA256, keyed with the backup key, of the file before and after cleaning. */
  before: string;
  after: string;
  blob: string;
}

interface Manifest {
  id: string;
  createdAt: string;
  files: ManifestFile[];
}

const CHUNK = 1 << 20;

/** True when real is base itself or inside it (both resolved through symlinks). */
function inside(real: string, base: string): boolean {
  let b: string;
  try {
    b = fs.realpathSync(base);
  } catch {
    b = path.resolve(base);
  }
  return real === b || real.startsWith(b.endsWith(path.sep) ? b : b + path.sep);
}

export function backupsDir(home: string): string {
  return path.join(home, 'backups');
}

export function redactionMarker(value: string, key?: Buffer): string {
  return `keyless-redacted-${fingerprint(value, key)}`;
}

/** Each line of a file as bytes, a chunk at a time, from byte `from` up to byte `to` (default: the end). */
function* lines(file: string, from = 0, to = Infinity): Generator<Buffer> {
  const fd = fs.openSync(file, 'r');
  try {
    let carry = Buffer.alloc(0);
    const buf = Buffer.alloc(CHUNK);
    let pos = from;
    for (;;) {
      if (pos >= to) break;
      const n = fs.readSync(fd, buf, 0, Math.min(CHUNK, to - pos), pos);
      pos += n;
      if (n === 0) break;
      let data = carry.length > 0 ? Buffer.concat([carry, buf.subarray(0, n)]) : Buffer.from(buf.subarray(0, n));
      let nl = data.indexOf(0x0a);
      while (nl !== -1) {
        yield data.subarray(0, nl + 1);
        data = data.subarray(nl + 1);
        nl = data.indexOf(0x0a);
      }
      carry = Buffer.from(data);
    }
    if (carry.length > 0) yield carry;
  } finally {
    fs.closeSync(fd);
  }
}

/** Replacements (as latin1 strings of UTF-8 bytes) for every secret found in a file. */
interface Plan {
  /** Replacements, as latin1 strings of UTF-8 bytes. */
  plan: Map<string, string>;
  /** Index of every line with a planned hit, for the check after replacement. */
  hitLines: Set<number>;
  /** The plain values planned for replacement. */
  bases: Set<string>;
}

function hitBase(hit: { vault?: string; decoded?: string; value: string }, known: Map<string, string>): string {
  return (hit.vault ? known.get(hit.vault) : undefined) ?? hit.decoded ?? hit.value;
}

function planFile(file: string, opts: CleanOptions): Plan {
  const plan = new Map<string, string>();
  const hitLines = new Set<number>();
  const bases = new Set<string>();
  const known = new Map(opts.detector.known.map((k) => [k.name, k.value]));
  let index = -1;
  for (const raw of lines(file)) {
    index++;
    const text = raw.toString('utf8');
    for (const hit of opts.detector.scan(text)) {
      if (!opts.severities.includes(hit.severity)) continue;
      if (REPORT_ONLY.has(hit.rule)) continue;
      hitLines.add(index);
      // A hit in a line that is not valid UTF-8 can hold a replacement character; its
      // bytes are not in the file, and the survival check below would catch it.
      const base = hitBase(hit, known);
      bases.add(base);
      const marker = redactionMarker(base, opts.fingerprintKey);
      const to = hit.vault ? (opts.placeholders.get(hit.vault) ?? marker) : marker;
      for (const form of new Set([hit.value, ...valueForms(base)])) {
        if (form.length > 0) plan.set(Buffer.from(form, 'utf8').toString('latin1'), Buffer.from(to, 'utf8').toString('latin1'));
      }
      // A value written across shell quoting ('pre-AAAA'"BBBB-post") spans the quotes
      // between its pieces. Those quotes are written back after the placeholder
      // ('pre-<placeholder>'"-post"), so every quote keeps its partner and the line still
      // parses. The survival check below still applies.
      if (hit.quotes && hit.quotes.length > 0) {
        const keep = hit.quotes.map(([a, b]) => text.slice(a, b)).join('');
        plan.set(Buffer.from(hit.value, 'utf8').toString('latin1'), Buffer.from(to + keep, 'utf8').toString('latin1'));
      }
    }
  }
  return { plan, hitLines, bases };
}

/**
 * After replacement, a line that had a hit is scanned again: a value still found in it
 * (in a spelling the replacement did not reach) means the file is left unchanged and
 * reported, never reported clean.
 */
function stillHolds(text: string, opts: CleanOptions, bases: Set<string>): boolean {
  const known = new Map(opts.detector.known.map((k) => [k.name, k.value]));
  return opts.detector.scan(text).some((h) => opts.severities.includes(h.severity) && !REPORT_ONLY.has(h.rule) && bases.has(hitBase(h, known)));
}

function parses(text: string): boolean {
  const t = text.trim();
  if (!t) return false;
  try {
    JSON.parse(t);
    return true;
  } catch {
    return false;
  }
}

function applyLine(line: string, sorted: [string, string][]): { text: string; count: number } {
  let text = line;
  let count = 0;
  for (const [from, to] of sorted) {
    if (!text.includes(from)) continue;
    const parts = text.split(from);
    count += parts.length - 1;
    text = parts.join(to);
  }
  return { text, count };
}

/** Which of these files a process other than this one has open. Throws when it cannot tell. */
export function filesOpenElsewhere(files: string[]): Set<string> {
  const open = new Set<string>();
  if (files.length === 0) return open;
  if (process.platform === 'linux') {
    const wanted = new Map<string, string>();
    for (const f of files) {
      const st = fs.statSync(f);
      wanted.set(`${st.dev}:${st.ino}`, f);
    }
    for (const pid of fs.readdirSync('/proc').filter((d) => /^\d+$/.test(d) && Number(d) !== process.pid)) {
      let fds: string[];
      try {
        fds = fs.readdirSync(`/proc/${pid}/fd`);
      } catch {
        continue; // another user's process, or gone
      }
      for (const fd of fds) {
        try {
          const st = fs.statSync(`/proc/${pid}/fd/${fd}`);
          const f = wanted.get(`${st.dev}:${st.ino}`);
          if (f) open.add(f);
        } catch {
          /* closed meanwhile */
        }
      }
    }
    return open;
  }
  if (process.platform === 'darwin') {
    let out = '';
    try {
      out = execFileSync('/usr/sbin/lsof', ['-F', 'pn', '--', ...files], { encoding: 'utf8', maxBuffer: 64 << 20, stdio: ['ignore', 'pipe', 'ignore'] });
    } catch (err) {
      // lsof exits 1 when no file is open, and prints what it found for the rest.
      const e = err as { status?: number; stdout?: string };
      if (e.status !== 1) throw new Error('lsof failed');
      out = e.stdout ?? '';
    }
    let pid = 0;
    for (const line of out.split('\n')) {
      if (line.startsWith('p')) pid = Number(line.slice(1));
      else if (line.startsWith('n') && pid !== process.pid) open.add(line.slice(1));
    }
    return open;
  }
  throw new Error(`cannot check open files on ${process.platform}`);
}

export function cleanFiles(targets: Target[], opts: CleanOptions): { backupId?: string; results: CleanResult[] } {
  const results: CleanResult[] = [];
  const report = (r: CleanResult) => {
    results.push(r);
    opts.onResult?.(r);
  };
  const window = opts.activeWindowMs ?? 120_000;
  const id = `${new Date().toISOString().replace(/[:.]/g, '-')}-${crypto.randomBytes(3).toString('hex')}`;
  const dir = path.join(backupsDir(opts.vaultHome), id);
  const manifest: Manifest = { id, createdAt: new Date().toISOString(), files: [] };
  const done = new Set<string>();

  // Resolve every target first, so the open-file check is one lsof run.
  const resolved: { target: Target; real: string }[] = [];
  for (const target of targets) {
    // Clean the file a symlink points at (dotfile setups link ~/.claude/settings.json):
    // replacing the link itself would leave the secret in the real file.
    let real: string;
    try {
      real = fs.realpathSync(target.path);
    } catch {
      report({ path: target.path, replaced: 0, values: 0, skipped: 'missing' });
      continue;
    }
    if (target.within && !inside(real, target.within)) {
      report({
        path: target.path, replaced: 0, values: 0,
        skipped: `links to ${real}, outside ${target.within}; if that file or its folder is yours to change, name it with --path (a folder works too)`,
      });
      continue;
    }
    if (done.has(real)) continue;
    done.add(real);
    resolved.push({ target, real });
  }
  let openElsewhere: Set<string> | null = null;
  let openCheckError = '';
  if (!opts.dryRun) {
    try {
      openElsewhere = (opts.openFiles ?? filesOpenElsewhere)(resolved.map((r) => r.real));
    } catch (err) {
      openCheckError = (err as Error).message;
    }
  }

  for (const { target, real } of resolved) {
    try {
      const r = cleanOne(target, real, opts, window, openElsewhere, openCheckError, () => {
        if (manifest.files.length === 0) {
          ensurePrivateDir(dir);
          opts.onBackup?.(id);
        }
        return { dir, manifest, id };
      });
      if (r) report(r);
    } catch (err) {
      report({ path: target.path, replaced: 0, values: 0, skipped: `failed: ${(err as NodeJS.ErrnoException).code ?? (err as Error).message}` });
    }
  }
  return { backupId: manifest.files.length > 0 ? id : undefined, results };
}

function cleanOne(
  target: Target, real: string, opts: CleanOptions, window: number,
  openElsewhere: Set<string> | null, openCheckError: string,
  backup: () => { dir: string; manifest: Manifest; id: string },
): CleanResult | null {
  const st = fs.statSync(real);
  if (!opts.includeActive && Date.now() - st.mtimeMs < window) {
    return { path: real, replaced: 0, values: 0, skipped: 'changed in the last 2 minutes (an agent may be writing it)' };
  }
  if (isBinaryFile(real)) return { path: real, replaced: 0, values: 0, skipped: 'binary file, not cleaned' };
  // A file that is JSON as a whole (settings, MCP configs) must still parse afterwards.
  let wholeJson = false;
  if (st.size < 64 << 20 && /\.json$/i.test(real)) {
    try {
      JSON.parse(fs.readFileSync(real, 'utf8'));
      wholeJson = true;
    } catch {
      /* not JSON as a whole */
    }
  }
  const { plan, hitLines, bases } = planFile(real, opts);
  if (plan.size === 0) return null;
  const sorted = [...plan].sort((a, b) => b[0].length - a[0].length);
  const viaLink = fs.lstatSync(target.path).isSymbolicLink();
  const shown = viaLink ? `${target.path} -> ${real}` : target.path;
  if (opts.dryRun) {
    let count = 0;
    for (const raw of lines(real)) count += applyLine(raw.toString('latin1'), sorted).count;
    return { path: shown, replaced: count, values: plan.size };
  }
  if (!openElsewhere) return { path: shown, replaced: 0, values: plan.size, skipped: `could not check whether another program has it open (${openCheckError}); left unchanged` };
  if (openElsewhere.has(real)) return { path: shown, replaced: 0, values: plan.size, skipped: 'another program has it open (an agent session?); close it and run clean again' };

  const { dir, manifest, id } = backup();
  const blob = `${manifest.files.length}.bin`;
  const blobPath = path.join(dir, blob);
  const tmp = path.join(path.dirname(real), `.${path.basename(real)}.keyless-agent-${crypto.randomBytes(6).toString('hex')}.tmp`);
  const mode = st.mode & 0o7777;
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', opts.backupKey, iv);
  cipher.setAAD(Buffer.from(`${id}\n${real}`));
  const before = crypto.createHmac('sha256', opts.backupKey);
  const after = crypto.createHmac('sha256', opts.backupKey);
  let count = 0;
  let survived = false;
  let broken = false;
  /** Bytes of the original copied so far. */
  let done = 0;
  const blobFd = fs.openSync(blobPath, 'wx', 0o600);
  let outFd: number | undefined;
  try {
    fs.writeSync(blobFd, Buffer.alloc(28)); // iv and tag, written at the end
    outFd = fs.openSync(tmp, 'wx', mode);
    // A program may append to the file while it is copied (a shell writing history).
    // Copy up to the size seen at the start, then, until the size stops changing, the
    // bytes added since; only then rename. What remains is the moment between the last
    // check and the rename.
    let index = -1;
    for (let round = 0; round < 20; round++) {
      const size = fs.statSync(real).size;
      if (size < done) throw new Error('the file shrank while it was cleaned');
      if (size === done && round > 0) break;
      for (const raw of lines(real, done, size)) {
        before.update(raw);
        fs.writeSync(blobFd, cipher.update(raw));
        const r = applyLine(raw.toString('latin1'), sorted);
        count += r.count;
        index++;
        if (sorted.some(([from]) => r.text.includes(from))) survived = true;
        if (!survived && round === 0 && hitLines.has(index) && stillHolds(Buffer.from(r.text, 'latin1').toString('utf8'), opts, bases)) survived = true;
        // A JSONL record that parsed before must parse after.
        if (r.count > 0 && raw.length < 16 << 20 && !broken && parses(raw.toString('utf8')) && !parses(Buffer.from(r.text, 'latin1').toString('utf8'))) broken = true;
        const out = Buffer.from(r.text, 'latin1');
        after.update(out);
        fs.writeSync(outFd, out);
      }
      done = size;
    }

    fs.writeSync(blobFd, cipher.final());
    fs.writeSync(blobFd, Buffer.concat([iv, cipher.getAuthTag()]), 0, 28, 0);
    fs.fsyncSync(blobFd);
    fs.fsyncSync(outFd);
  } catch (err) {
    if (outFd !== undefined) fs.closeSync(outFd);
    fs.closeSync(blobFd);
    for (const f of [tmp, blobPath]) {
      try { fs.unlinkSync(f); } catch { /* not made */ }
    }
    throw err;
  }
  fs.closeSync(outFd);
  fs.closeSync(blobFd);
  if (!broken && wholeJson && !parses(fs.readFileSync(tmp, 'utf8'))) broken = true;
  if (broken) {
    for (const f of [tmp, blobPath]) {
      try { fs.unlinkSync(f); } catch { /* gone */ }
    }
    return { path: shown, replaced: 0, values: plan.size, skipped: 'the cleaned file would no longer parse as JSON; left unchanged' };
  }
  if (survived) {
    for (const f of [tmp, blobPath]) {
      try { fs.unlinkSync(f); } catch { /* gone */ }
    }
    return { path: shown, replaced: 0, values: plan.size, skipped: 'a value survived replacement; left unchanged' };
  }
  manifest.files.push({ path: real, mode, before: before.digest('hex'), after: after.digest('hex'), blob });
  atomicWrite(path.join(dir, 'manifest.json'), JSON.stringify(manifest, null, 2), 0o600);
  fs.chmodSync(tmp, mode);
  // Bytes appended between the last copy and the rename land in the old file: keep it
  // open across the rename, then carry what was added to it over to the new file (after
  // the same replacements). A line appended by path after the rename already goes to the
  // new file; such a line and a carried-over one may end up in swapped order.
  const oldFd = fs.openSync(real, 'r');
  try {
    fs.renameSync(tmp, real);
    for (let round = 0; round < 3; round++) {
      const size = fs.fstatSync(oldFd).size;
      if (size > done) {
        const tail = Buffer.alloc(size - done);
        fs.readSync(oldFd, tail, 0, tail.length, done);
        const r = applyLine(tail.toString('latin1'), sorted);
        fs.appendFileSync(real, Buffer.from(r.text, 'latin1'));
        count += r.count;
        done = size;
      }
      if (round < 2) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 20);
    }
  } finally {
    fs.closeSync(oldFd);
  }
  return { path: shown, replaced: count, values: plan.size };
}

export function listBackups(home: string): Manifest[] {
  const root = backupsDir(home);
  let ids: string[] = [];
  try {
    ids = fs.readdirSync(root);
  } catch {
    return [];
  }
  return ids
    .map((id) => {
      try {
        return JSON.parse(fs.readFileSync(path.join(root, id, 'manifest.json'), 'utf8')) as Manifest;
      } catch {
        return null;
      }
    })
    .filter((m): m is Manifest => m !== null)
    .sort((a, b) => a.createdAt.localeCompare(b.createdAt));
}

function hmacFile(file: string, key: Buffer): string {
  const h = crypto.createHmac('sha256', key);
  for (const raw of lines(file)) h.update(raw);
  return h.digest('hex');
}

export interface RestoreResult {
  path: string;
  restored: boolean;
  reason?: string;
}

/** Put a backup back, file by file; one file that fails does not stop the others. */
export function restoreBackup(home: string, id: string, backupKey: Buffer, force = false, onResult?: (r: RestoreResult) => void): RestoreResult[] {
  if (!/^[A-Za-z0-9-]+$/.test(id)) throw new Error('bad backup id');
  const dir = path.join(backupsDir(home), id);
  const manifest = JSON.parse(fs.readFileSync(path.join(dir, 'manifest.json'), 'utf8')) as Manifest;
  const out: RestoreResult[] = [];
  for (const f of manifest.files) {
    let r: RestoreResult;
    try {
      r = restoreOne(dir, id, f, backupKey, force);
    } catch (err) {
      r = { path: f.path, restored: false, reason: `failed: ${(err as NodeJS.ErrnoException).code ?? (err as Error).message}` };
    }
    out.push(r);
    onResult?.(r);
  }
  return out;
}

function restoreOne(dir: string, id: string, f: ManifestFile, key: Buffer, force: boolean): RestoreResult {
  let current: string | null = null;
  try {
    current = hmacFile(f.path, key);
  } catch {
    current = null;
  }
  if (!force && current !== null && current !== f.after) {
    return { path: f.path, restored: false, reason: 'changed since cleaning; pass --force to overwrite' };
  }
  if (!fs.existsSync(path.dirname(f.path))) return { path: f.path, restored: false, reason: `its folder ${path.dirname(f.path)} no longer exists` };
  const blobPath = path.join(dir, f.blob);
  const fd = fs.openSync(blobPath, 'r');
  const tmp = path.join(path.dirname(f.path), `.${path.basename(f.path)}.keyless-agent-${crypto.randomBytes(6).toString('hex')}.tmp`);
  let outFd: number | undefined;
  try {
    const head = Buffer.alloc(28);
    fs.readSync(fd, head, 0, 28, 0);
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, head.subarray(0, 12));
    decipher.setAAD(Buffer.from(`${id}\n${f.path}`));
    decipher.setAuthTag(head.subarray(12, 28));
    const h = crypto.createHmac('sha256', key);
    outFd = fs.openSync(tmp, 'wx', 0o600);
    const buf = Buffer.alloc(CHUNK);
    let pos = 28;
    for (;;) {
      const n = fs.readSync(fd, buf, 0, CHUNK, pos);
      if (n === 0) break;
      pos += n;
      const plain = decipher.update(buf.subarray(0, n));
      h.update(plain);
      fs.writeSync(outFd, plain);
    }
    const last = decipher.final(); // throws when the blob was changed
    h.update(last);
    fs.writeSync(outFd, last);
    fs.fsyncSync(outFd);
    fs.closeSync(outFd);
    outFd = undefined;
    if (h.digest('hex') !== f.before) {
      fs.unlinkSync(tmp);
      return { path: f.path, restored: false, reason: 'backup does not match its manifest' };
    }
    fs.chmodSync(tmp, f.mode);
    fs.renameSync(tmp, f.path);
    return { path: f.path, restored: true };
  } catch (err) {
    if (outFd !== undefined) fs.closeSync(outFd);
    try { fs.unlinkSync(tmp); } catch { /* not made */ }
    throw err;
  } finally {
    fs.closeSync(fd);
  }
}

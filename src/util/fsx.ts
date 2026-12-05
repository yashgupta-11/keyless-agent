// Small file helpers shared by the vault, the cleaner and the hooks.
// Every write that replaces a file goes through atomicWrite: a crash mid-write
// must never leave a half-written vault, settings file or transcript behind.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { StringDecoder } from 'node:string_decoder';

export function ensurePrivateDir(dir: string): void {
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  // mkdirSync's mode is masked by umask and ignored for existing dirs; force it.
  fs.chmodSync(dir, 0o700);
}

/** Write to a temp file in the same directory, then rename over the target. */
export function atomicWrite(file: string, data: string | Buffer, mode?: number): void {
  const dir = path.dirname(file);
  const tmp = path.join(dir, `.${path.basename(file)}.keyless-agent-${crypto.randomBytes(6).toString('hex')}.tmp`);
  let finalMode = mode;
  if (finalMode === undefined) {
    try {
      finalMode = fs.statSync(file).mode & 0o7777;
    } catch {
      finalMode = 0o600;
    }
  }
  const fd = fs.openSync(tmp, 'wx', finalMode);
  try {
    fs.writeFileSync(fd, data);
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  fs.chmodSync(tmp, finalMode);
  try {
    fs.renameSync(tmp, file);
  } catch (err) {
    try { fs.unlinkSync(tmp); } catch { /* already gone */ }
    throw err;
  }
}

export function sha256Hex(data: string | Buffer): string {
  return crypto.createHash('sha256').update(data).digest('hex');
}

export interface Line {
  text: string;
  /** 1-based line number. */
  no: number;
}

/**
 * Stream a text file line by line without loading it whole. Agent transcripts
 * run to hundreds of megabytes and single JSONL lines to several megabytes, so
 * this splits raw chunks itself instead of using readline's per-line overhead.
 */
export async function* readLines(file: string): AsyncGenerator<Line> {
  const stream = fs.createReadStream(file, { highWaterMark: 1 << 20 });
  const decoder = new StringDecoder('utf8');
  let carry = '';
  let no = 0;
  for await (const chunk of stream as AsyncIterable<Buffer>) {
    const text = carry + decoder.write(chunk);
    let start = 0;
    let idx: number;
    while ((idx = text.indexOf('\n', start)) !== -1) {
      no++;
      yield { text: text.slice(start, idx), no };
      start = idx + 1;
    }
    carry = text.slice(start);
  }
  carry += decoder.end();
  if (carry.length > 0) {
    no++;
    yield { text: carry, no };
  }
}

export function exists(file: string): boolean {
  try {
    fs.accessSync(file);
    return true;
  } catch {
    return false;
  }
}

export function isFile(file: string): boolean {
  try {
    return fs.statSync(file).isFile();
  } catch {
    return false;
  }
}

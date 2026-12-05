// Append-only JSONL activity log: which agent used which secret where.
// Values never enter it; only names, hosts, methods, paths without query strings
// and outcomes.
//
// The child of a session is the party the log watches, so it must not be able to
// flood the log until the owner cannot read it:
//  - every text field is cut to MAX_FIELD characters (a request path can be 16 KiB);
//  - failed proxy logins (anyone on this machine can connect to the gateway port
//    without the token) are written at most once per second per gateway, with a
//    count of the ones folded in;
//  - the file is rotated at MAX_BYTES, keeping KEEP older files (audit.jsonl.1 ...);
//  - `log` reads from the end of the file, so its size never stops it, and a read
//    error is reported, not shown as an empty log.
import fs from 'node:fs';
import path from 'node:path';

export interface AuditEvent {
  event: 'inject' | 'out-of-scope' | 'not-swapped' | 'proxy-auth-failed' | 'upstream-error' | 'run-start' | 'run-end';
  agent?: string;
  secret?: string;
  host?: string;
  method?: string;
  path?: string;
  status?: number;
  detail?: string;
  /** Events of this kind folded into this line (rate-limited kinds). */
  count?: number;
}

export const MAX_FIELD = 300;
export const MAX_BYTES = 20 * 1024 * 1024;
const KEEP = 3;
/** Longest line readAudit accepts: every field is cut to MAX_FIELD, so real entries stay far below. */
const MAX_LINE = 64 * 1024;

export function auditFile(home: string): string {
  return path.join(home, 'audit.jsonl');
}

function cut(v: unknown): unknown {
  return typeof v === 'string' && v.length > MAX_FIELD ? `${v.slice(0, MAX_FIELD)}...(${v.length} chars)` : v;
}

function rotate(file: string): void {
  for (let i = KEEP - 1; i >= 1; i--) {
    try {
      fs.renameSync(`${file}.${i}`, `${file}.${i + 1}`);
    } catch {
      /* not there */
    }
  }
  fs.renameSync(file, `${file}.1`);
}

export function makeAuditor(home: string, maxBytes = MAX_BYTES): (e: AuditEvent) => void {
  const file = auditFile(home);
  let lastFailed = 0;
  let folded = 0;
  const write = (e: AuditEvent) => {
    try {
      const line = `${JSON.stringify(Object.fromEntries(Object.entries({ time: new Date().toISOString(), ...e }).map(([k, v]) => [k, cut(v)])))}\n`;
      try {
        if (fs.statSync(file).size + line.length > maxBytes) rotate(file);
      } catch {
        /* no file yet */
      }
      fs.appendFileSync(file, line, { mode: 0o600 });
    } catch {
      // The log must never break a request.
    }
  };
  return (e) => {
    if (e.event === 'proxy-auth-failed') {
      const now = Date.now();
      if (now - lastFailed < 1000) {
        folded++;
        return;
      }
      lastFailed = now;
      const count = folded + 1;
      folded = 0;
      write(count > 1 ? { ...e, count } : e);
      return;
    }
    write(e);
  };
}

/** The last `tail` lines of the log, read from the end. Throws when the log cannot be read. */
export function readAudit(home: string, tail: number): string[] {
  const file = auditFile(home);
  let fd: number;
  try {
    fd = fs.openSync(file, 'r');
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return [];
    throw new Error(`cannot read the activity log ${file}: ${(err as NodeJS.ErrnoException).code ?? (err as Error).message}`);
  }
  try {
    const size = fs.fstatSync(fd).size;
    const lines: string[] = [];
    let pos = size;
    let carry = Buffer.alloc(0);
    const chunk = 64 * 1024;
    while (pos > 0 && lines.length < tail) {
      const len = Math.min(chunk, pos);
      pos -= len;
      const buf = Buffer.alloc(len);
      fs.readSync(fd, buf, 0, len, pos);
      let data = carry.length > 0 ? Buffer.concat([buf, carry]) : buf;
      let nl = data.lastIndexOf(0x0a);
      // Peel whole lines off the end; keep the partial first line for the next read.
      while (nl !== -1 && lines.length < tail) {
        const line = data.subarray(nl + 1).toString('utf8');
        if (line) lines.push(line);
        data = data.subarray(0, nl);
        nl = data.lastIndexOf(0x0a);
      }
      // A "line" longer than any entry can be is not one (a damaged or padded file):
      // drop it rather than read the whole file into memory looking for its start.
      carry = data.length > MAX_LINE ? Buffer.alloc(0) : Buffer.from(data);
    }
    if (pos === 0 && carry.length > 0 && lines.length < tail) lines.push(carry.toString('utf8'));
    return lines.slice(0, tail).reverse();
  } finally {
    fs.closeSync(fd);
  }
}

// An exclusive lock for changes to one vault folder: a file created with O_EXCL.
//
// Why a lock file and not flock: Node has no flock, and O_EXCL creation is atomic
// on every local file system. The file holds the pid and host of its owner, so a
// lock left by a process that crashed is recognised and taken over: a dead pid on
// this host, or a lock older than STALE_MS (a change takes milliseconds).
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const WAIT_MS = 15_000;
const STALE_MS = 60_000;

const sleeper = new Int32Array(new SharedArrayBuffer(4));
function sleep(ms: number): void {
  Atomics.wait(sleeper, 0, 0, ms);
}

export function lockFile(home: string): string {
  return path.join(home, 'vault.lock');
}

function stale(file: string): boolean {
  try {
    const st = fs.statSync(file);
    if (Date.now() - st.mtimeMs > STALE_MS) return true;
    const [pid, host] = fs.readFileSync(file, 'utf8').split('\n');
    if (host !== os.hostname() || !pid) return false;
    try {
      process.kill(Number(pid), 0);
      return false;
    } catch (err) {
      return (err as NodeJS.ErrnoException).code === 'ESRCH';
    }
  } catch {
    return false;
  }
}

export function withLock<T>(home: string, fn: () => T): T {
  const file = lockFile(home);
  const deadline = Date.now() + WAIT_MS;
  let fd: number | undefined;
  let delay = 5;
  while (fd === undefined) {
    try {
      fd = fs.openSync(file, 'wx', 0o600);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== 'EEXIST') throw err;
      if (stale(file)) {
        try {
          fs.unlinkSync(file);
        } catch {
          /* another process took it over first */
        }
        continue;
      }
      if (Date.now() > deadline) throw new Error(`the vault is locked by another keyless-agent command (${file}); try again`);
      sleep(delay);
      delay = Math.min(delay * 2, 100);
    }
  }
  try {
    fs.writeSync(fd, `${process.pid}\n${os.hostname()}\n`);
    return fn();
  } finally {
    fs.closeSync(fd);
    try {
      fs.unlinkSync(file);
    } catch {
      /* already gone */
    }
  }
}

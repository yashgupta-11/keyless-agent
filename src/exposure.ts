// Before `keyless-agent run` starts a child: is a real value already where the child
// can read it?
//
// Any process can read the command line and the start-up environment of other
// processes of the same user: /proc/<pid>/environ on Linux, the KERN_PROCARGS2
// sysctl on macOS. On macOS no sandbox rule blocks that sysctl (checked on macOS 27
// with `(deny sysctl-read)` in place), and the sandboxed child reads it for every
// process of the user, not only the ones above it: a key in the arguments or
// start-up environment of a dev server in another terminal tab is readable too.
// So `run` looks, before the child starts:
//  - in its own environment and arguments, and those of every process above it:
//    the master key, its variable name and every vault value. A hit there refuses
//    the run (no override: the child would hold the value);
//  - on macOS, in the arguments and start-up environment of every other process of
//    the same user: the master key and every vault value. A hit refuses the run
//    unless the user passes --ignore-other-processes, accepting that the child can
//    read those processes. On Linux the bubblewrap sandbox gives the child its own
//    PID namespace, so other processes are not visible to it and are not checked.
//
// What this cannot see: a process started after the check, while the child runs.
// A value given to such a process on its command line or in its environment is
// readable by the child (macOS) from then on.
//
// The start-up environment is what counts: a shell that exported a key after it
// started does not show it here, but every child of that shell inherits it, and
// the check of `run`'s own environment catches that. bash wipes a variable from
// that memory on `unset`, so a shell that unset a key is not exposed.
//
// When the check cannot run (no /usr/bin/perl, `ps` cannot start because `run` is
// itself inside a sandbox, /proc is unreadable), the report says so and `run`
// refuses unless --no-process-check is given: a check that silently passes is
// worse than none.
import { execFileSync } from 'node:child_process';
import { Scrubber } from './gateway/scrub.ts';
import fs from 'node:fs';

export interface Exposure {
  pid: number;
  /** "this process" or the process's name. */
  process: string;
  /** Names of what was found ("the master key", secret names). */
  found: string[];
}

export interface Needle {
  name: string;
  value: string;
  /** Only searched in this process and its ancestors (a variable name, which any vault's key would match). */
  ancestorsOnly?: boolean;
}

/** Shortest value searched for: shorter strings match by chance. */
const MIN_NEEDLE = 8;

/**
 * Which needles a text holds, in any spelling the response scrubber knows (src/gateway/
 * scrub.ts: case, percent and HTML encodings, JSON escapes, base64 at every offset, so a
 * Basic credential or a password inside a URL counts). One function owns "every
 * spelling of a value"; the start-up check and the child environment use it too, so the
 * three cannot disagree. A needle that is only a variable name (ancestorsOnly) is matched
 * as written.
 */
function scanText(text: Buffer | string, needles: Needle[]): string[] {
  const hay = Buffer.isBuffer(text) ? text : Buffer.from(text, 'utf8');
  const found: string[] = [];
  const plain = needles.filter((n) => n.value.length >= MIN_NEEDLE && n.ancestorsOnly);
  for (const n of plain) if (hay.includes(n.value) && !found.includes(n.name)) found.push(n.name);
  const values = needles.filter((n) => n.value.length >= MIN_NEEDLE && !n.ancestorsOnly);
  if (values.length === 0) return found;
  const marker = (i: number) => `\u0001keyless-needle-${i}\u0001`;
  const out = new Scrubber(values.map((n, i) => ({ value: n.value, placeholder: marker(i) }))).process(hay, true).out.toString('latin1');
  values.forEach((n, i) => {
    if (out.includes(marker(i)) && !found.includes(n.name)) found.push(n.name);
  });
  return found;
}

interface ProcRow {
  pid: number;
  ppid: number;
  uid: number;
  name: string;
}

/** Every process on macOS, from one `ps` run. */
function macProcessTable(): Map<number, ProcRow> {
  const table = execFileSync('/bin/ps', ['-A', '-o', 'pid=,ppid=,uid=,comm='], { encoding: 'utf8', maxBuffer: 16 << 20 });
  const rows = new Map<number, ProcRow>();
  for (const line of table.split('\n')) {
    const m = /^\s*(\d+)\s+(\d+)\s+(\d+)\s+(.*)$/.exec(line);
    if (m) rows.set(Number(m[1]), { pid: Number(m[1]), ppid: Number(m[2]), uid: Number(m[3]), name: (m[4] ?? '').trim() });
  }
  if (rows.size === 0) throw new Error('ps listed no processes');
  return rows;
}

interface Ancestor {
  pid: number;
  name: string;
  /** Runs as this user. Another user's process (login, sudo) cannot be read by the child either. */
  mine: boolean;
}

/** Ancestors from the parent up to (not including) pid 1, with their names. */
function linuxAncestors(): Ancestor[] {
  const out: Ancestor[] = [];
  const uid = process.getuid?.() ?? -1;
  let pid = process.ppid;
  for (let i = 0; i < 64 && pid > 1; i++) {
    const stat = fs.readFileSync(`/proc/${pid}/stat`, 'utf8');
    // The command as started (comm is often a thread name, such as Node's "MainThread").
    let name = stat.slice(stat.indexOf('(') + 1, stat.lastIndexOf(')'));
    try {
      name = fs.readFileSync(`/proc/${pid}/cmdline`, 'utf8').split('\0')[0] || name;
    } catch {
      /* keep comm */
    }
    out.push({ pid, name, mine: fs.statSync(`/proc/${pid}`).uid === uid });
    pid = Number(stat.slice(stat.lastIndexOf(')') + 2).split(' ')[1]);
  }
  return out;
}

function macAncestors(rows: Map<number, ProcRow>): Ancestor[] {
  const out: Ancestor[] = [];
  const uid = process.getuid?.() ?? -1;
  let pid = process.ppid;
  for (let i = 0; i < 64 && pid > 1; i++) {
    const row = rows.get(pid);
    if (!row) throw new Error(`parent process ${pid} is not in the process list`);
    out.push({ pid, name: row.name, mine: row.uid === uid });
    pid = row.ppid;
  }
  return out;
}

// Reads KERN_PROCARGS2 (arguments and start-up environment) for each pid given,
// the same way any same-user process can. Perl ships with macOS and can make the
// sysctl call; Node cannot without a native module.
const PROCARGS_PL = `
binmode STDOUT;
my $size = 0 + shift;
my $buf = "\\0" x $size;
for my $pid (@ARGV) {
  my $mib = pack("i3", 1, 49, 0 + $pid); my $len = pack("Q", $size);
  my $r = syscall(202, $mib, 3, $buf, $len, 0, 0);
  my $n = $r == 0 ? unpack("Q", $len) : 0;
  print "keyless-agent-procargs $pid $n\\n", substr($buf, 0, $n);
}
`;

function procArgs(pids: number[]): Map<number, Buffer> {
  const out = new Map<number, Buffer>();
  if (pids.length === 0) return out;
  if (process.platform === 'linux') {
    for (const pid of pids) out.set(pid, Buffer.concat([fs.readFileSync(`/proc/${pid}/cmdline`), fs.readFileSync(`/proc/${pid}/environ`)]));
    return out;
  }
  // The buffer must not be larger than kern.argmax: the call fails with EINVAL then.
  let argmax = 1 << 20;
  try {
    argmax = Number(execFileSync('/usr/sbin/sysctl', ['-n', 'kern.argmax'], { encoding: 'utf8' }).trim()) || argmax;
  } catch {
    /* keep the default */
  }
  const raw = execFileSync('/usr/bin/perl', ['-e', PROCARGS_PL, String(argmax), ...pids.map(String)], { maxBuffer: 256 << 20 });
  let pos = 0;
  while (pos < raw.length) {
    const nl = raw.indexOf(0x0a, pos);
    if (nl === -1) break;
    const m = /^keyless-agent-procargs (\d+) (\d+)$/.exec(raw.subarray(pos, nl).toString('latin1'));
    if (!m) throw new Error('could not parse the process arguments');
    const n = Number(m[2]);
    out.set(Number(m[1]), raw.subarray(nl + 1, nl + 1 + n));
    pos = nl + 1 + n;
  }
  return out;
}

export interface ExposureReport {
  /** This process and its ancestors: always refused. */
  exposures: Exposure[];
  /** Other processes of the same user (macOS): refused unless the user accepts it. */
  others: Exposure[];
  /** Set when the processes could not be checked (the caller refuses unless told to skip). */
  unchecked?: string;
}

/**
 * Where the child could read a needle: this process's environment and arguments,
 * the arguments and start-up environment of every process above it, and on macOS
 * those of every other process of the same user.
 */
export function findExposures(needles: Needle[], env: NodeJS.ProcessEnv = process.env, argv: string[] = process.argv): ExposureReport {
  const report: ExposureReport = { exposures: [], others: [] };
  const own = [...Object.entries(env).map(([k, v]) => `${k}=${v ?? ''}`), ...argv].join('\0');
  const ownFound = scanText(own, needles);
  if (ownFound.length > 0) report.exposures.push({ pid: process.pid, process: 'this process', found: ownFound });
  if (process.platform !== 'darwin' && process.platform !== 'linux') {
    report.unchecked = `processes cannot be checked on ${process.platform}`;
    return report;
  }
  const valueNeedles = needles.filter((n) => !n.ancestorsOnly);
  try {
    let chain: Ancestor[];
    let others: { pid: number; name: string }[] = [];
    if (process.platform === 'darwin') {
      const rows = macProcessTable();
      chain = macAncestors(rows);
      const uid = process.getuid?.() ?? -1;
      const skip = new Set([process.pid, ...chain.map((a) => a.pid)]);
      others = [...rows.values()].filter((r) => r.uid === uid && !skip.has(r.pid)).map((r) => ({ pid: r.pid, name: r.name }));
    } else {
      chain = linuxAncestors();
    }
    chain = chain.filter((a) => a.mine);
    const args = procArgs([...chain, ...others].map((a) => a.pid));
    for (const a of chain) {
      const blob = args.get(a.pid);
      // An ancestor whose arguments cannot be read is not a pass: the check stops here.
      if (!blob || blob.length === 0) throw new Error(`could not read process ${a.pid} (${a.name})`);
      const found = scanText(blob, needles);
      if (found.length > 0) report.exposures.push({ pid: a.pid, process: a.name, found });
    }
    for (const o of others) {
      // Other processes come and go between ps and the read; one that is gone holds nothing.
      const blob = args.get(o.pid);
      if (!blob || blob.length === 0) continue;
      const found = scanText(blob, valueNeedles);
      if (found.length > 0) report.others.push({ pid: o.pid, process: o.name, found });
    }
  } catch (err) {
    report.unchecked = `could not read the other processes of this user (${(err as Error).message.split('\n')[0]})`;
  }
  return report;
}

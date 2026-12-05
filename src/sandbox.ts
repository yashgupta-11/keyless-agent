// The sandbox `keyless-agent run` puts the child in, on by default (local vault and
// broker alike).
//
// The child runs as the same OS user as the vault, so file permissions alone do
// not keep it out of ~/.keyless-agent. The sandbox does, and closes the ways a
// same-user process gets a command run outside its sandbox. Each macOS rule below
// was checked on macOS 27 with a probe that succeeds without it (the probes live in
// test/e2e/isolation.test.ts, each with an unsandboxed control):
//  - the vault folder (key, vault file, backups, log): no read, no write, no
//    listing, no clone; also through /System/Volumes/Data, /.vol inode paths and
//    hard links;
//  - every folder above the vault folder: no rename, no delete, no clone. Without
//    this, a child renames the vault's parent (any folder the user may rename, such
//    as a project or temp folder holding KEYLESS_AGENT_HOME) and reads the vault at
//    its new path, which the subpath rule no longer names; or it clones a folder
//    above the vault with clonefile(2), which copies the whole tree, vault included,
//    while the sandbox checks only the folder it was asked to clone;
//  - signals to processes outside the sandbox (SIGUSR1 opens a Node process's debugger,
//    which runs any code sent to it: run itself, or another Node program of the user);
//  - task ports of other processes (the gateway's memory);
//  - LaunchServices (open, .app bundles, .command files start outside the sandbox),
//    Apple events (Terminal "do script");
//  - TIOCSTI, which types into the terminal the user's shell reads once the child exits;
//  - Unix sockets other than name resolution and logging: tmux, screen, Docker,
//    ssh-agent and terminal apps listen on them and act for any same-user client.
// launchd already refuses job submission from a sandboxed process, and setuid
// programs (sudo, crontab, ps) do not start inside one.
//
// What a same-user sandbox cannot stop: a child that writes a file the user later
// runs outside it (a shell profile, a git hook, a project script), and a TCP server
// on localhost that runs commands. The separate-user broker (src/broker.ts) is the
// design for those; it is experimental and has not been run across users.
//
// Linux (bubblewrap) is experimental and not verified by the maintainers: see
// bwrapArgs for what it does and does not cover.
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

export type SandboxKind = 'seatbelt' | 'bwrap';

export interface SandboxOptions {
  /** Folders the child may neither read nor write (the vault home). */
  protect: string[];
  /** Unix sockets the child may still connect to (only the ones the user names). */
  allowSockets?: string[];
}

// _IOW('t', 114, char) on Darwin.
const TIOCSTI_DARWIN = 0x80017472;

function sbString(s: string): string {
  return `"${s.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;
}

/** The path as given (made absolute) and through every symlink, when it exists. */
function forms(p: string): string[] {
  const out = new Set<string>([path.resolve(p)]);
  try {
    out.add(fs.realpathSync(p));
  } catch {
    /* not there yet */
  }
  return [...out];
}

/** Every folder above p, up to and including the root. */
function ancestorsOf(p: string): string[] {
  const out: string[] = [];
  let cur = path.dirname(p);
  for (;;) {
    out.push(cur);
    const up = path.dirname(cur);
    if (up === cur) break;
    cur = up;
  }
  return out;
}

export function seatbeltProfile(o: SandboxOptions): string {
  const protect = [...new Set(o.protect.flatMap(forms))];
  // Both spellings of each ancestor (as given and resolved), so a symlinked folder
  // in the path cannot be renamed or replaced either.
  const ancestors = [...new Set(protect.flatMap(ancestorsOf))].filter((a) => !protect.includes(a));
  const sockets = ['/private/var/run/mDNSResponder', '/private/var/run/syslog', ...(o.allowSockets ?? []).flatMap(forms)];
  const lines = ['(version 1)', '(allow default)'];
  // An empty filter list would deny every file: only write the rule when there is something to protect.
  if (protect.length > 0) {
    lines.push(`(deny file-read* file-write* file-clone ${protect.map((p) => `(subpath ${sbString(p)})`).join(' ')})`);
  }
  if (ancestors.length > 0) {
    // literal, not subpath: only the folders themselves, so everything else inside them
    // (the user's project, the temp folder) stays fully usable.
    lines.push(`(deny file-write-unlink file-clone ${ancestors.map((a) => `(literal ${sbString(a)})`).join(' ')})`);
  }
  lines.push(
    // Signals only within the sandbox. A Node process opens its debugger on 127.0.0.1:9229
    // when it receives SIGUSR1; a child that could signal `run` itself or any other Node
    // process of the user would get code running outside the sandbox through it. The
    // child can still signal itself and its own children.
    '(deny signal)',
    '(allow signal (target same-sandbox))',
    '(deny mach-priv-task-port)',
    '(deny appleevent-send)',
    // launchservicesd alone is not enough: with only it denied, open falls back to a local
    // path that still starts the app outside the sandbox (seen on macOS 27).
    '(deny mach-lookup (global-name-prefix "com.apple.coreservices.") (global-name-prefix "com.apple.lsd."))',
    `(deny file-ioctl (ioctl-command #x${TIOCSTI_DARWIN.toString(16)}))`,
    '(deny network-outbound (remote unix-socket))',
    // One (remote ...) per socket: filters inside a single (remote unix-socket ...) must all match.
    `(allow network-outbound ${sockets.map((s) => `(remote unix-socket (path-literal ${sbString(s)}))`).join(' ')})`,
    '',
  );
  return lines.join('\n');
}

/**
 * bubblewrap on Linux (experimental, not verified by the maintainers): the whole
 * filesystem as it is, with the vault folder replaced by an empty tmpfs, and hidden:
 * the user's runtime folder (D-Bus and systemd --user, which start commands outside
 * the sandbox), tmux and screen sockets, the X11 socket folder and the Docker and
 * Podman sockets. A new PID namespace, so no other process (the gateway, the shells
 * above it, the user's other programs) is visible; a new IPC namespace; a new
 * session, so the child cannot type into the terminal (TIOCSTI).
 *
 * Not covered on Linux: abstract-namespace Unix sockets (an X11 server listens on
 * one, as do some D-Bus buses), which no filesystem rule reaches, and a network
 * namespace cannot be used because the gateway listens on loopback. On an X11
 * desktop the child can therefore reach the X server and send input to other
 * windows. Other Unix sockets outside the hidden folders also stay reachable.
 */
export function bwrapArgs(o: SandboxOptions): string[] {
  const args = ['--dev-bind', '/', '/'];
  // The vault folder in its real form only (see real() below for why).
  for (const p of new Set(o.protect.map((x) => { try { return fs.realpathSync(x); } catch { return path.resolve(x); } }))) args.push('--tmpfs', p);
  const uid = typeof process.getuid === 'function' ? process.getuid() : -1;
  const user = process.env.USER ?? '';
  // bwrap cannot mount at a path that runs through a symlink (/var/run is a link to /run
  // on most distributions): each path is used in its real form, once.
  const real = (p: string): string | null => {
    try {
      return fs.realpathSync(p);
    } catch {
      return null;
    }
  };
  const hide = [`/run/user/${uid}`, `/tmp/tmux-${uid}`, '/tmp/.X11-unix', `/run/screen/S-${user}`, `/var/run/screen/S-${user}`, `/tmp/screens/S-${user}`];
  for (const d of new Set(hide.map(real).filter((p): p is string => p !== null))) args.push('--tmpfs', d);
  for (const sock of new Set(['/var/run/docker.sock', '/run/docker.sock', '/run/podman/podman.sock'].map(real).filter((p): p is string => p !== null))) {
    args.push('--ro-bind', '/dev/null', sock);
  }
  for (const s of o.allowSockets ?? []) {
    // A socket under a hidden folder is bound back in.
    const r = real(s);
    if (r) args.push('--bind', r, r);
  }
  args.push('--unshare-pid', '--unshare-ipc', '--proc', '/proc', '--new-session', '--die-with-parent');
  return args;
}

function onPath(cmd: string): string | null {
  for (const dir of (process.env.PATH ?? '').split(path.delimiter)) {
    if (!dir) continue;
    const full = path.join(dir, cmd);
    try {
      fs.accessSync(full, fs.constants.X_OK);
      return full;
    } catch {
      /* next */
    }
  }
  return null;
}

export type SandboxPlan = { kind: SandboxKind; argv: string[] } | { kind: null; reason: string };

export function sandboxCommand(command: string[], o: SandboxOptions, platform: NodeJS.Platform = process.platform): SandboxPlan {
  if (platform === 'darwin') {
    const exe = '/usr/bin/sandbox-exec';
    if (!fs.existsSync(exe)) return { kind: null, reason: `${exe} is missing` };
    return { kind: 'seatbelt', argv: [exe, '-p', seatbeltProfile(o), ...command] };
  }
  if (platform === 'linux') {
    const exe = onPath('bwrap');
    if (!exe) return { kind: null, reason: 'bubblewrap (bwrap) is not installed; install it from your distribution' };
    // bwrap needs unprivileged user namespaces. Ubuntu 23.10 and later restrict them
    // with AppArmor, and then bwrap fails with a terse error inside every run; try it
    // once here so the refusal says why.
    const probe = spawnSync(exe, ['--dev-bind', '/', '/', '--unshare-pid', '--proc', '/proc', '--', 'true'], { encoding: 'utf8', timeout: 10_000 });
    if (probe.status !== 0) {
      const why = (probe.stderr || probe.error?.message || `exit ${probe.status}`).trim().split('\n')[0];
      let apparmor = false;
      try {
        apparmor = fs.readFileSync('/proc/sys/kernel/apparmor_restrict_unprivileged_userns', 'utf8').trim() === '1';
      } catch {
        /* not an AppArmor kernel */
      }
      return {
        kind: null,
        reason: apparmor
          ? `bubblewrap cannot create a sandbox here (${why}): AppArmor restricts unprivileged user namespaces (kernel.apparmor_restrict_unprivileged_userns=1, the Ubuntu 24.04 default). Set it to 0 (sudo sysctl kernel.apparmor_restrict_unprivileged_userns=0) or give bwrap an AppArmor profile that allows userns`
          : `bubblewrap cannot create a sandbox here (${why}); unprivileged user namespaces may be disabled`,
      };
    }
    return { kind: 'bwrap', argv: [exe, ...bwrapArgs(o), '--', ...command] };
  }
  return { kind: null, reason: `no sandbox for ${platform}` };
}

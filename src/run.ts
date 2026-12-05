// `keyless-agent run`: start a session, run one command behind its gateway, end the session.
//
// A session comes from one of two places:
//  - the local vault (default): this process decrypts the vault and runs the
//    gateway. Before the child starts, run refuses if a real value or the master
//    key is already where the child could read it (src/exposure.ts);
//  - the broker (src/broker.ts, experimental), when one is set up: the vault and the
//    gateway live in a process of another OS user, and this process only ever holds
//    placeholders, a proxy token and the session CA.
// Either way the child runs in a sandbox (src/sandbox.ts). Without one, run refuses
// unless --no-sandbox says otherwise. In broker mode the sandbox matters too: it is
// what keeps the child from running sudo (a cached sudo ticket in this terminal would
// otherwise let it act as the service user), and from reading an old local vault
// folder still on disk.
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { makeAuditor } from './audit.ts';
import { brokerRequest, type SessionGrant, type SessionSecret } from './broker.ts';
import { startGateway } from './gateway/proxy.ts';
import { livePolicy } from './policy.ts';
import { childEnv, writeSessionFiles } from './gateway/env.ts';
import { positionsOf } from './gateway/inject.ts';
import { findExposures, type Needle } from './exposure.ts';
import { sandboxCommand, type SandboxKind } from './sandbox.ts';
import { loadMasterKey } from './vault/crypto.ts';
import { formatPattern } from './vault/hosts.ts';
import { Vault } from './vault/store.ts';

export interface RunOptions {
  home: string;
  agent: string;
  only?: string[];
  command: string[];
  quiet?: boolean;
  /** Run the child without a sandbox (it can then read the vault folder). Default false. */
  noSandbox?: boolean;
  /** Extra Unix sockets the sandboxed child may connect to (ssh-agent included: none by default). */
  allowSockets?: string[];
  /** Skip the check of this process's parents and the user's other processes. */
  noProcessCheck?: boolean;
  /** Start even when a value is in another (non-ancestor) process of the user. */
  ignoreOtherProcesses?: boolean;
  /** Broker socket: take the session from the broker instead of the local vault. */
  broker?: string;
}

/** What a session's child may know about its secrets (no values), for `secret list` and `check` inside it. */
export interface SessionInfo {
  agent: string;
  secrets: SessionSecret[];
}

/**
 * KEYLESS_AGENT_RESOLVE="host:port=addr:port,...": where the gateway dials a host.
 * Used by the tests (a local server stands in for an API) and useful for split DNS.
 * Whoever can set run's environment can point a scoped host at a server of their
 * choice, but only together with KEYLESS_AGENT_EXTRA_CA, since upstream TLS is
 * always verified; and in same-user mode that person can read the vault anyway.
 */
export function resolveOverrides(): Map<string, string> | undefined {
  const raw = process.env.KEYLESS_AGENT_RESOLVE;
  if (!raw) return undefined;
  const map = new Map<string, string>();
  for (const entry of raw.split(',')) {
    const [from, to] = entry.split('=');
    if (from && to) map.set(from.trim().toLowerCase(), to.trim());
  }
  return map;
}

/** KEYLESS_AGENT_EXTRA_CA=<pem file>: an extra trusted root for upstream TLS (corporate roots, tests). */
export function extraCa(): string[] {
  const file = process.env.KEYLESS_AGENT_EXTRA_CA;
  return file ? [fs.readFileSync(file, 'utf8')] : [];
}

export class ExposedError extends Error {}

interface Session {
  agent: string;
  proxyUrl: string;
  caPem: string;
  extraCa: string[];
  info: SessionInfo;
  /** Folders a sandbox must keep the child out of. */
  protect: string[];
  /** For the child env: placeholders, and real values a parent might have exported (local vault only). */
  envSecrets: { env: string; placeholder: string; value: string }[];
  scrub: { placeholder: string; value: string }[];
  audit: (e: Parameters<ReturnType<typeof makeAuditor>>[0]) => void;
  close(): Promise<void>;
}

function exposureNeedles(home: string, all: { name: string; value: string }[]): Needle[] {
  const master = loadMasterKey(home);
  return [
    { name: 'the master key', value: master.toString('hex') },
    { name: 'the master key', value: master.toString('base64') },
    { name: 'KEYLESS_AGENT_MASTER_KEY', value: 'KEYLESS_AGENT_MASTER_KEY=', ancestorsOnly: true },
    ...all.map((s) => ({ name: s.name, value: s.value })),
  ];
}

function checkProcesses(opts: RunOptions, needles: Needle[]): void {
  const report = findExposures(needles);
  const describe = (e: { pid: number; process: string; found: string[] }) =>
    `  ${e.process === 'this process' ? 'this keyless-agent process' : `process ${e.pid} (${e.process})`}: ${e.found.join(', ')}`;
  if (report.exposures.length > 0) {
    throw new ExposedError(
      `refusing to start: real values are in the arguments or environment of a process the child could read:\n${report.exposures.map(describe).join('\n')}\n` +
        'Remove them from where they are exported (shell profile, launcher, CI step), start a new shell, and run again.',
    );
  }
  if (opts.noProcessCheck) {
    process.stderr.write('keyless-agent: --no-process-check: the parent processes and the other processes of this user were not checked for real values\n');
    return;
  }
  if (report.unchecked) {
    throw new ExposedError(
      `refusing to start: ${report.unchecked}, so a real value the child could read there would go unnoticed. ` +
        'Run from an ordinary terminal, or pass --no-process-check to start without this check.',
    );
  }
  if (report.others.length > 0) {
    const text = `real values are in the arguments or start-up environment of other processes of this user, which the child can read:\n${report.others.map(describe).join('\n')}\n`;
    if (!opts.ignoreOtherProcesses) {
      throw new ExposedError(`refusing to start: ${text}Stop those processes or start them without the values, or pass --ignore-other-processes to accept the risk.`);
    }
    process.stderr.write(`keyless-agent: warning: ${text}`);
  }
}

async function localSession(opts: RunOptions): Promise<Session> {
  const vault = Vault.open(opts.home);
  let names = vault.allowedFor(opts.agent);
  if (opts.only) {
    const missing = opts.only.filter((n) => !names.includes(n));
    if (missing.length > 0) throw new Error(`agent ${opts.agent} may not use: ${missing.join(', ')}`);
    names = opts.only;
  }
  const all = vault.openSecrets();
  checkProcesses(opts, exposureNeedles(opts.home, [...all, ...vault.openRetired()]));

  const secrets = all.filter((s) => names.includes(s.name));
  const audit = makeAuditor(opts.home);
  const extra = extraCa();
  const gateway = await startGateway({
    agent: opts.agent,
    secrets,
    policy: livePolicy(opts.home, opts.agent, opts.only),
    extraCa: extra,
    resolve: resolveOverrides(),
    audit,
  });
  return {
    agent: opts.agent,
    proxyUrl: gateway.url,
    caPem: gateway.caPem,
    extraCa: extra,
    info: {
      agent: opts.agent,
      secrets: secrets.map((s) => ({ name: s.name, env: s.env, hosts: s.hosts.map(formatPattern), placeholder: s.placeholder, positions: positionsOf(s) })),
    },
    protect: [opts.home],
    envSecrets: secrets,
    scrub: [...all, ...vault.openRetired()],
    audit,
    close: () => gateway.close(),
  };
}

function readable(dir: string): boolean {
  try {
    fs.readdirSync(dir);
    return true;
  } catch {
    return false;
  }
}

async function brokerSession(opts: RunOptions, socket: string): Promise<Session> {
  const { result: grant, close } = await brokerRequest<SessionGrant>(socket, { op: 'session', agent: opts.agent, only: opts.only });
  // Set up as designed, the broker's folder belongs to another user and is not readable
  // here. A local vault folder left from before the move to the broker is, and the
  // child must not read it either.
  const protect = [...(readable(grant.home) ? [grant.home] : []), ...(fs.existsSync(opts.home) ? [opts.home] : [])];
  return {
    agent: grant.agent,
    proxyUrl: grant.proxyUrl,
    caPem: grant.caPem,
    extraCa: [...grant.extraCa, ...extraCa()],
    info: { agent: grant.agent, secrets: grant.secrets },
    protect,
    envSecrets: grant.secrets.map((s) => ({ env: s.env, placeholder: s.placeholder, value: '' })),
    scrub: [],
    audit: () => {},
    close: async () => close(),
  };
}

export async function run(opts: RunOptions): Promise<number> {
  const [cmd, ...args] = opts.command;
  if (!cmd) throw new Error('nothing to run; usage: keyless-agent run [--agent name] -- <command> [args]');
  if (process.env.KEYLESS_AGENT_MASTER_KEY) {
    throw new ExposedError(
      'KEYLESS_AGENT_MASTER_KEY is set in this environment, and every process can read the environment of the processes above it. ' +
        'run takes the key from the vault folder only: unset it, and keep it out of the shell that starts agents.',
    );
  }
  const session = opts.broker ? await brokerSession(opts, opts.broker) : await localSession(opts);
  try {
    let argv: string[] = [cmd, ...args];
    let kind: SandboxKind | null = null;
    if (!opts.noSandbox) {
      // ssh-agent is not passed in unless named: with it the child could use every SSH
      // identity the user has loaded (push code, log in to servers, or to localhost
      // when Remote Login is on, which runs commands outside the sandbox). The broker
      // socket is not passed in either: the child has no use for it.
      const plan = sandboxCommand(argv, { protect: session.protect, allowSockets: opts.allowSockets ?? [] });
      if (plan.kind === null) {
        throw new Error(`no sandbox for the child: ${plan.reason}. Without one the child can read the vault folder. Run with --no-sandbox only if you accept that.`);
      }
      argv = plan.argv;
      kind = plan.kind;
    }

    const files = writeSessionFiles(session.caPem, session.extraCa);
    const infoFile = path.join(files.dir, 'session.json');
    fs.writeFileSync(infoFile, `${JSON.stringify(session.info, null, 2)}\n`, { mode: 0o600 });
    const env = childEnv({ base: process.env, proxyUrl: session.proxyUrl, files, agent: session.agent, secrets: session.envSecrets, scrub: session.scrub });
    env.KEYLESS_AGENT_SESSION_INFO = infoFile;
    // For messages inside the session: which folders the sandbox keeps out of reach.
    if (kind) env.KEYLESS_AGENT_SANDBOXED_HOME = session.protect.map((p) => path.resolve(p)).join(path.delimiter);
    const where = opts.broker ? 'broker' : 'local vault';
    const names = session.info.secrets.map((s) => s.env);
    if (!opts.quiet) {
      process.stderr.write(
        `keyless-agent: agent ${session.agent} (${where}), ${names.length} secret(s) behind the gateway${names.length ? `: ${names.join(', ')}` : ''}${kind ? '' : ', NO SANDBOX'}\n`,
      );
    } else if (!kind) {
      process.stderr.write('keyless-agent: running without a sandbox: the child can read the vault folder\n');
    }
    session.audit({ event: 'run-start', agent: session.agent, detail: `${cmd}${kind ? ` (sandbox: ${kind})` : ' (no sandbox)'}` });
    const child = spawn(argv[0] ?? cmd, argv.slice(1), { stdio: 'inherit', env });
    const forward = (sig: NodeJS.Signals) => () => child.kill(sig);
    const handlers = (['SIGINT', 'SIGTERM', 'SIGHUP'] as NodeJS.Signals[]).map((s) => [s, forward(s)] as const);
    for (const [s, h] of handlers) process.on(s, h);
    // If this process fails while the child runs (a bug in the proxy), the child must not
    // go on alone: it would run with no proxy, its session files left behind and no end
    // in the activity log. Stop it, clean up, and exit with an error.
    const onFatal = (err: unknown) => {
      process.stderr.write(`keyless-agent: internal error, stopping ${cmd}: ${(err as Error)?.message ?? String(err)}\n`);
      try { child.kill('SIGKILL'); } catch { /* gone */ }
      session.audit({ event: 'run-end', agent: session.agent, detail: 'stopped after an internal error' });
      try { fs.unlinkSync(infoFile); } catch { /* gone */ }
      files.cleanup();
      process.exit(70);
    };
    process.on('uncaughtException', onFatal);
    process.on('unhandledRejection', onFatal);
    const code = await new Promise<number>((resolve) => {
      child.on('error', (err) => {
        process.stderr.write(`keyless-agent: could not start ${cmd}: ${err.message}\n`);
        resolve(127);
      });
      child.on('exit', (c, sig) => resolve(c ?? (sig ? 128 + (os.constants.signals[sig] ?? 1) : 1)));
    });
    for (const [s, h] of handlers) process.off(s, h);
    process.off('uncaughtException', onFatal);
    process.off('unhandledRejection', onFatal);
    session.audit({ event: 'run-end', agent: session.agent, status: code });
    try {
      fs.unlinkSync(infoFile);
    } catch {
      /* gone */
    }
    files.cleanup();
    return code;
  } finally {
    await session.close();
  }
}

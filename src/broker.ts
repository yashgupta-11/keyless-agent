// The broker (experimental: implemented and tested as the same user only; the
// separate-user setup has not been run by the maintainers): the vault and the
// gateway in a process of another OS user.
//
// Why: in the default mode the vault belongs to the same OS user as the agent,
// and a sandbox keeps the agent's process out of it. A sandbox cannot cover
// everything that user can do later: a child that writes a shell profile, a git
// hook or a project script gets that code run outside the sandbox the next time
// the user runs it, and from there the vault folder is one read away. With the
// broker, the vault, its key and the process holding the decrypted values belong
// to a separate service user (_keylessagent on macOS, keylessagent on Linux). The
// kernel refuses file reads, process-argument reads and task ports across users, so
// a process of the user's own account cannot read them, as long as it cannot act as
// the service user: admin commands use `sudo -k -u <service user>`, which asks for the
// password every time and leaves no sudo ticket behind, and the child of `run` stays
// in the sandbox, where setuid programs such as sudo do not start. The user's
// processes get only what any session gets: a proxy port, a token, the session CA
// and placeholders.
//
// Protocol: one JSON request line per connection on a Unix socket; the answer is
// one JSON line. A "session" connection stays open for the life of the session,
// and closing it (run exits, or is killed) stops that session's gateway.
// Nothing on this socket returns a value, changes a scope or adds a secret.
// A connection that sends no complete request within REQUEST_TIMEOUT_MS is closed.
//
// Who may connect: the socket is group-readable for the service group, which the
// user joins at setup. Every process of that user outside the sandbox can open a
// session for any agent name; per-agent limits stop mistakes, not a hostile process
// of the user. The values still never leave the broker.
//
// Changes made with sudo apply to open sessions on their next request: each session's
// gateway looks up its agent's current secrets whenever vault.json changes
// (livePolicy in src/run.ts). A host added to a secret needs a new session.
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { makeAuditor, readAudit } from './audit.ts';
import { startGateway } from './gateway/proxy.ts';
import { livePolicy } from './policy.ts';
import { positionsOf } from './gateway/inject.ts';
import { formatPattern, hostMatches, parseHostPattern } from './vault/hosts.ts';
import { Vault } from './vault/store.ts';
import { systemPaths } from './broker-setup.ts';

export const DEFAULT_BROKER_SOCKET = systemPaths().socket;

/** The socket `run` uses: $KEYLESS_AGENT_BROKER, else the system one if it exists. */
export function brokerSocket(): string | null {
  const env = process.env.KEYLESS_AGENT_BROKER;
  if (env) return env;
  try {
    return fs.statSync(DEFAULT_BROKER_SOCKET).isSocket() ? DEFAULT_BROKER_SOCKET : null;
  } catch {
    return null;
  }
}

export interface SessionSecret {
  name: string;
  env: string;
  hosts: string[];
  placeholder: string;
  positions: ReturnType<typeof positionsOf>;
}

export interface SessionGrant {
  agent: string;
  proxyUrl: string;
  caPem: string;
  extraCa: string[];
  secrets: SessionSecret[];
  /** The broker's vault folder, so the client can tell whether its own user can read it. */
  home: string;
}

type Request =
  | { op: 'session'; agent?: string; only?: string[] }
  | { op: 'list' }
  | { op: 'check'; url?: string; agent?: string }
  | { op: 'log'; tail?: number };

export interface BrokerOptions {
  home: string;
  socket: string;
  extraCa?: string[];
  resolve?: Map<string, string>;
  /** Most sessions open at once (each holds a listening port). */
  maxSessions?: number;
}

export interface Broker {
  close(): Promise<void>;
}

const MAX_REQUEST = 64 * 1024;
const REQUEST_TIMEOUT_MS = 10_000;

export async function serveBroker(opts: BrokerOptions): Promise<Broker> {
  const audit = makeAuditor(opts.home);
  const maxSessions = opts.maxSessions ?? 64;
  let open = 0;
  const conns = new Set<net.Socket>();

  async function handle(req: Request, conn: net.Socket): Promise<unknown> {
    // Re-read the vault for every request, so admin changes made with sudo are seen.
    const vault = Vault.open(opts.home);
    if (req.op === 'list') {
      return { secrets: vault.listSecrets().map((s) => ({ ...s, positions: positionsOf(s) })), agents: vault.listAgents() };
    }
    if (req.op === 'log') {
      return { lines: readAudit(opts.home, Math.min(Math.max(Number(req.tail) || 50, 1), 1000)) };
    }
    if (req.op === 'check') {
      const url = new URL(String(req.url ?? ''));
      const agent = String(req.agent ?? 'default');
      const allowed = new Set(vault.allowedFor(agent));
      const port = url.port ? Number(url.port) : 443;
      const rows = vault.listSecrets().filter((s) => url.protocol === 'https:' && s.hosts.some((h) => hostMatches(parseHostPattern(h), url.hostname, port)));
      return { rows: rows.map((s) => ({ name: s.name, env: s.env, allowed: allowed.has(s.name), positions: positionsOf(s) })) };
    }
    if (req.op === 'session') {
      if (open >= maxSessions) throw new Error(`the broker has ${open} sessions open; close some first`);
      // Counted before the first await, so simultaneous requests cannot all pass the check.
      open++;
      let counted = true;
      const release = () => {
        if (counted) {
          counted = false;
          open--;
        }
      };
      try {
        return await openSession(vault, req, conn, release);
      } catch (err) {
        release();
        throw err;
      }
    }
    throw new Error('unknown request');
  }

  async function openSession(vault: Vault, req: { agent?: string; only?: string[] }, conn: net.Socket, release: () => void): Promise<SessionGrant> {
    {
      const agent = String(req.agent ?? 'default');
      let names = vault.allowedFor(agent);
      if (Array.isArray(req.only)) {
        const missing = req.only.filter((n) => !names.includes(n));
        if (missing.length > 0) throw new Error(`agent ${agent} may not use: ${missing.join(', ')}`);
        names = req.only.map(String);
      }
      const all = vault.openSecrets();
      const secrets = all.filter((s) => names.includes(s.name));
      const only = Array.isArray(req.only) ? names : undefined;
      const gateway = await startGateway({ agent, secrets, policy: livePolicy(opts.home, agent, only), extraCa: opts.extraCa, resolve: opts.resolve, audit });
      audit({ event: 'run-start', agent, detail: 'broker session' });
      let closed = false;
      const end = () => {
        if (closed) return;
        closed = true;
        release();
        audit({ event: 'run-end', agent, detail: 'broker session' });
        void gateway.close();
      };
      conn.once('close', end);
      conn.once('error', end);
      // The client may have hung up while the gateway started.
      if (conn.destroyed) end();
      const grant: SessionGrant = {
        agent,
        proxyUrl: gateway.url,
        caPem: gateway.caPem,
        extraCa: opts.extraCa ?? [],
        home: opts.home,
        secrets: secrets.map((s) => ({ name: s.name, env: s.env, hosts: s.hosts.map(formatPattern), placeholder: s.placeholder, positions: positionsOf(s) })),
      };
      return grant;
    }
  }

  const server = net.createServer((conn) => {
    conns.add(conn);
    conn.once('close', () => conns.delete(conn));
    conn.on('error', () => {});
    let buf = '';
    const idle = setTimeout(() => conn.destroy(), REQUEST_TIMEOUT_MS);
    conn.once('close', () => clearTimeout(idle));
    const onData = (d: Buffer) => {
      buf += d.toString('utf8');
      if (buf.length > MAX_REQUEST) {
        conn.end(`${JSON.stringify({ ok: false, error: 'request too large' })}\n`);
        return;
      }
      const nl = buf.indexOf('\n');
      if (nl === -1) return;
      conn.off('data', onData);
      clearTimeout(idle);
      let req: Request;
      try {
        req = JSON.parse(buf.slice(0, nl)) as Request;
      } catch {
        conn.end(`${JSON.stringify({ ok: false, error: 'bad request' })}\n`);
        return;
      }
      handle(req, conn).then(
        (result) => {
          const line = `${JSON.stringify({ ok: true, result })}\n`;
          if (req.op === 'session') conn.write(line);
          else conn.end(line);
        },
        (err: Error) => conn.end(`${JSON.stringify({ ok: false, error: err.message })}\n`),
      );
    };
    conn.on('data', onData);
  });

  // A stale socket from a crashed broker is replaced; a live one is not.
  if (fs.existsSync(opts.socket)) {
    const live = await new Promise<boolean>((resolve) => {
      const c = net.connect(opts.socket);
      c.once('connect', () => {
        c.destroy();
        resolve(true);
      });
      c.once('error', () => resolve(false));
    });
    if (live) throw new Error(`a broker is already listening on ${opts.socket}`);
    fs.unlinkSync(opts.socket);
  }
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(opts.socket, () => resolve());
  });
  // The service user and the members of its group may connect; nobody else.
  fs.chmodSync(opts.socket, 0o660);
  return {
    close: async () => {
      for (const c of conns) c.destroy();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}

export interface BrokerClient<T> {
  result: T;
  /** For sessions: closing ends the session. */
  close(): void;
}

/** One request to the broker. A session keeps the connection until close(). */
export function brokerRequest<T>(socket: string, req: Request): Promise<BrokerClient<T>> {
  return new Promise((resolve, reject) => {
    const conn = net.connect(socket);
    let buf = '';
    let done = false;
    const fail = (err: Error) => {
      if (done) return;
      done = true;
      conn.destroy();
      reject(err);
    };
    conn.once('error', (err: NodeJS.ErrnoException) =>
      fail(new Error(`cannot reach the keyless-agent broker at ${socket}: ${err.code ?? err.message}${err.code === 'EACCES' ? ' (is this user in the service group? log out and in after setup)' : ''}`)),
    );
    conn.once('connect', () => conn.write(`${JSON.stringify(req)}\n`));
    conn.on('data', (d: Buffer) => {
      if (done) return;
      buf += d.toString('utf8');
      const nl = buf.indexOf('\n');
      if (nl === -1) return;
      done = true;
      let answer: { ok: boolean; result?: T; error?: string };
      try {
        answer = JSON.parse(buf.slice(0, nl));
      } catch {
        conn.destroy();
        reject(new Error('the broker sent a bad answer'));
        return;
      }
      if (!answer.ok) {
        conn.destroy();
        reject(new Error(`broker: ${answer.error ?? 'refused'}`));
        return;
      }
      if (req.op !== 'session') conn.end();
      resolve({ result: answer.result as T, close: () => conn.destroy() });
    });
    conn.once('close', () => fail(new Error('the broker closed the connection')));
  });
}

/** The service's vault folder (see systemPaths in src/broker-setup.ts). */
export const SYSTEM_VAULT = systemPaths().vault;

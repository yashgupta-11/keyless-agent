#!/usr/bin/env node
// keyless-agent: command line entry.
import { execFileSync, spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import inspector from 'node:inspector';
import { parseArgs } from 'node:util';
import { readAudit } from './audit.ts';
import { vaultHome, userHome } from './paths.ts';
import { extraCa, resolveOverrides, run, type SessionInfo } from './run.ts';
import { brokerRequest, brokerSocket, DEFAULT_BROKER_SOCKET, serveBroker, SYSTEM_VAULT } from './broker.ts';
import { adminSudoArgs, serviceInstalled, setupScript } from './broker-setup.ts';
import { createDetector, type KnownSecret } from './scan/detectors.ts';
import { discoverTargets, type Target } from './scan/targets.ts';
import { scanTargets, summarize, type FileReport } from './scan/scanner.ts';
import { cleanFiles, listBackups, restoreBackup } from './scan/clean.ts';
import { decide, guardFailure, withGuardHooks, type HookInput } from './hooks/guard.ts';
import { checkStaged } from './hooks/precommit.ts';
import { hostMatches, parseHostPattern } from './vault/hosts.ts';
import { describePositions, positionsOf, type Positions } from './gateway/inject.ts';
import { ALL, RETIRED_DAYS, Vault, vaultFile, type SecretRecord } from './vault/store.ts';

// A JavaScript listener for SIGUSR1 keeps Node from opening its debugger on that signal.
// The debugger would run any code sent to it inside this process, which holds the
// decrypted vault (`run`, `broker serve`). The sandbox already refuses signals from the
// child; this covers any other process of the user. (--disable-sigusr1 needs Node 22.14.)
process.on('SIGUSR1', () => {});

const HERE = path.dirname(fileURLToPath(import.meta.url));
const PKG_ROOT = path.resolve(HERE, '..');
const VERSION = (JSON.parse(fs.readFileSync(path.join(PKG_ROOT, 'package.json'), 'utf8')) as { version: string }).version;

const HELP = `keyless-agent ${VERSION}: keys stay in a local vault; a local proxy adds them to
requests for the hosts they belong to, so the agent only ever holds placeholders.

Vault
  init                                   Create the vault (~/.keyless-agent, or $KEYLESS_AGENT_HOME)
  secret add NAME --host HOST [--host HOST ...] [--env VAR] [--replace]
             [--header NAME ...] [--query NAME ...] [--path-template T ...] [--body]
                                         Store a secret (8 characters or more); the value is read
                                         from stdin or asked for. It is put into requests only
                                         where declared: by default the Authorization, X-Api-Key,
                                         Api-Key and X-Goog-Api-Key headers; --header replaces that
                                         list, --query names a parameter whose whole value is the
                                         placeholder, --path-template a path prefix such as
                                         "/bot{}/". --body also puts it into request bodies: only
                                         for hosts that do not store what they are sent.
                                         --replace keeps every setting not given again.
                                         A wildcard host covers every name under it, also
                                         names others control; it is refused over public
                                         suffixes and shared hosting domains
  secret list [--json]                   Names, hosts and placeholders (never values)
  secret remove NAME                     Remove a secret (its value stays scrub-only for 30 days)
  secret retired | forget-retired [NAME] Replaced and removed values kept only to be scrubbed
  agent add NAME [--allow A,B | --all]   Create or change an agent and the secrets it may use
  agent list [--json]
  agent remove NAME

Proxy
  run [--agent NAME] [--only A,B] [--allow-socket PATH ...] [--no-sandbox]
      [--no-process-check] [--ignore-other-processes] -- COMMAND [ARGS]
                                         Run COMMAND with placeholders in its environment and its
                                         HTTPS through the proxy. COMMAND runs in a sandbox that
                                         keeps it out of the vault folder and refuses Unix sockets
                                         (ssh-agent too) unless named with --allow-socket. run
                                         refuses to start without a sandbox, when a real value is
                                         in the arguments or environment of a process COMMAND
                                         could read, or when it cannot check that
  check URL [--agent NAME]               Which secrets would be put into requests to this URL
  log [--tail N]                         The activity log (last N lines, default 50)

Leak cleaner
  scan [--root DIR ...] [--path FILE ...] [--no-defaults] [--details] [--json]
                                         Find secrets in agent-owned files (read-only); exit code 2
                                         when something is found
  clean [same options] [--medium] [--include-active] [--yes]
                                         Replace them: vault values with placeholders, others with
                                         a redaction marker. Without --yes it only shows the plan.
                                         Quit running agents first
  backups                                List cleaner backups
  restore ID [--force]                   Put a cleaner backup back

Broker (experimental: implemented and tested as the same user only; the
separate-user setup has not been run by the maintainers). In broker mode scan,
clean, precommit and guard check token formats only: the values stay with the broker
  broker setup                           Print the one-time commands (sudo) that move the vault to
                                         a service user; keyless-agent runs none of them
  broker status                          Whether run uses a broker, and what it holds
  broker serve [--socket PATH]           The service itself (started by launchd or systemd)

Hooks and skill
  hooks claude [--project DIR]           Print the Claude Code hook preset, or write it into
                                         DIR/.claude/settings.local.json (the hook runs
                                         "keyless-agent guard", so the bin must be on PATH)
  hooks git [--repo DIR] [--force]       Install the git pre-commit check
  guard                                  Claude Code hook entry (reads the event on stdin). Inside
                                         keyless-agent run, and in broker mode, it checks token
                                         formats only: the vault values are out of its reach
  precommit                              Git pre-commit entry
  skill path | skill install --dir DIR   The bundled agent skill

Platforms
  macOS: Tested. The sandbox is sandbox-exec, which Apple marks deprecated.
  Linux: Experimental. bubblewrap sandbox, not verified by the maintainers.
  Windows: Unsupported. Every command refuses to run.
  Node 22.13 or later. Child processes on Node need 22.21 or 24.5 or later to send
  their HTTPS through the proxy (older ones go direct and send only the placeholder).
`;

class UsageError extends Error {}

function fail(msg: string): never {
  throw new UsageError(msg);
}

/**
 * `run` and `broker serve` hold decrypted values. A debugger open in them (NODE_OPTIONS
 * or a flag with --inspect, which a developer may keep in a shell profile) would run any
 * code sent to it over a local TCP port, which the sandboxed child can reach.
 */
function refuseWithDebugger(what: string): void {
  if (inspector.url()) fail(`${what} refuses to run with the Node debugger open (--inspect in NODE_OPTIONS or the node flags): the sandboxed child could reach it and run code in this process`);
}

/** Bytes that end or edit the hidden value prompt. */
const CTRL_C = String.fromCharCode(3);
const CTRL_D = String.fromCharCode(4);
const BACKSPACES = new Set([String.fromCharCode(0x7f), String.fromCharCode(8)]);

/**
 * Read a value without echo. In a terminal: raw mode, restored on every way out
 * (Enter, Ctrl-C, Ctrl-D on an empty line, an error), so the terminal is never left
 * raw and the process exits. Backspace arrives as DEL or as Ctrl-H depending on the
 * terminal; both delete a character instead of becoming part of the value. Other
 * control characters are dropped.
 */
async function readValue(name: string, stdin: NodeJS.ReadStream = process.stdin): Promise<string> {
  if (stdin.isTTY) {
    // Raw mode before the prompt: a key typed the moment the prompt shows is read raw.
    stdin.setRawMode(true);
    stdin.resume();
    process.stderr.write(`Value for ${name} (input hidden): `);
    let onData: ((d: Buffer) => void) | undefined;
    try {
      return await new Promise<string>((resolve, reject) => {
        let buf = '';
        onData = (d: Buffer) => {
          for (const ch of d.toString('utf8')) {
            if (ch === '\r' || ch === '\n') return resolve(buf);
            if (ch === CTRL_C || (ch === CTRL_D && buf.length === 0)) return reject(new UsageError('cancelled'));
            if (BACKSPACES.has(ch)) buf = buf.slice(0, -1);
            else if (ch >= ' ') buf += ch;
          }
        };
        stdin.on('data', onData);
      });
    } finally {
      if (onData) stdin.off('data', onData);
      stdin.setRawMode(false);
      stdin.pause();
      process.stderr.write('\n');
    }
  }
  const chunks: Buffer[] = [];
  for await (const c of stdin) chunks.push(c as Buffer);
  return Buffer.concat(chunks).toString('utf8').replace(/\r?\n$/, '');
}

/**
 * Inside the sandbox of `keyless-agent run` the vault folder cannot be read; the hooks
 * then fall back to token patterns, which need no vault.
 */
function vaultReadable(home: string): boolean {
  try {
    fs.closeSync(fs.openSync(vaultFile(home), 'r'));
    return true;
  } catch {
    return false;
  }
}

/** Inside a session whose sandbox keeps this command away from the vault (not merely: no vault there yet). */
function sandboxedSession(home: string): boolean {
  if (process.env.KEYLESS_AGENT_SESSION !== '1') return false;
  // run names the folders its sandbox hides: on Linux bubblewrap shows them as empty, so
  // the vault looks missing rather than refused. Used for messages only.
  if ((process.env.KEYLESS_AGENT_SANDBOXED_HOME ?? '').split(path.delimiter).includes(path.resolve(home))) return true;
  try {
    fs.closeSync(fs.openSync(vaultFile(home), 'r'));
    return false;
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    return code === 'EPERM' || code === 'EACCES';
  }
}

function refuseInSession(home: string, what: string): void {
  if (sandboxedSession(home)) {
    fail(`${what} needs the vault, which is outside this keyless-agent sandbox; run it in your own terminal, not inside keyless-agent run`);
  }
}

/**
 * The vault values scan, clean, the pre-commit check and the guard look for: live ones,
 * and retired ones (replaced or removed in the last 30 days), so "the key leaked, rotate
 * it, then clean" still finds the old key. A retired value is named NAME@retired-N; clean
 * writes the live secret's placeholder for it when NAME is live again (rotation keeps
 * the placeholder, so references stay valid), and a redaction marker otherwise.
 *
 * No vault yet: nothing to look for. A vault the sandbox of `keyless-agent run` keeps out
 * of reach: token formats only, by design, so the child has no way to ask whether a
 * string is a vault value. Any other vault that exists and cannot be read is an error:
 * the caller must not pass for "checked" (the guard answers "cannot check").
 */
/**
 * Broker mode with no vault of this user: the values sit with the broker's service user,
 * and nothing here may ask the broker whether a string is a vault value (any process of
 * the user could then confirm guesses). Scan, the pre-commit check and the guard look
 * for token formats only, and say so once.
 */
function brokerWithoutLocalVault(home: string): boolean {
  return Boolean(brokerMode()) && !fs.existsSync(vaultFile(home));
}

const BROKER_NOTE = 'broker mode: the vault values are kept by the broker and are not looked for here; only token formats are checked';

function knownSecrets(home: string): KnownSecret[] {
  if (sandboxedSession(home)) return [];
  if (!vaultReadable(home)) {
    if (!fs.existsSync(vaultFile(home))) return [];
    throw new Error(`cannot read the vault at ${vaultFile(home)}; its values cannot be looked for`);
  }
  return knownFrom(Vault.open(home));
}

function knownFrom(vault: Vault): KnownSecret[] {
  const open = vault.openSecrets();
  const live = open.map((s) => ({ name: s.name, value: s.value, placeholder: s.placeholder, env: s.env }));
  const byName = new Map(open.map((s) => [s.name, s]));
  // A retired value of a secret that exists again carries that secret's current env and
  // placeholder (a secret removed and added anew has a new placeholder); otherwise no env.
  const retired = vault.openRetired().map((r, i) => {
    const now = byName.get(r.name);
    return { name: `${r.name}@retired-${i + 1}`, value: r.value, placeholder: now?.placeholder ?? r.placeholder, env: now?.env };
  });
  return [...live, ...retired];
}

/** clean's placeholder per known name: a retired value gets its secret's current placeholder only while that secret exists. */
function placeholdersFor(known: KnownSecret[], live: Set<string>): Map<string, string> {
  const map = new Map<string, string>();
  for (const k of known) {
    const base = k.name.split('@')[0] ?? k.name;
    if (live.has(base)) map.set(k.name, k.placeholder);
  }
  return map;
}

/**
 * The broker socket to use: $KEYLESS_AGENT_BROKER, else the system broker when one is set
 * up and $KEYLESS_AGENT_HOME does not name a local vault.
 */
function brokerMode(): string | undefined {
  if (process.env.KEYLESS_AGENT_BROKER) return process.env.KEYLESS_AGENT_BROKER;
  if (process.env.KEYLESS_AGENT_HOME) return undefined;
  return brokerSocket() ?? undefined;
}

/**
 * Commands that change the broker's vault run as the service user, through sudo -k:
 * it asks for the user's password every time and keeps no ticket (adminSudoArgs).
 */
function adminViaSudo(argv: string[]): Promise<number> {
  return new Promise((resolve) => {
    const child = spawn('/usr/bin/sudo', adminSudoArgs(argv), { stdio: 'inherit' });
    child.on('error', (err) => {
      console.error(`keyless-agent: could not run sudo: ${err.message}`);
      resolve(1);
    });
    child.on('exit', (code) => resolve(code ?? 1));
  });
}

/** Inside `keyless-agent run`, when the vault folder is out of reach: the session's own description. */
function sessionInfo(home: string): SessionInfo | null {
  const file = process.env.KEYLESS_AGENT_SESSION_INFO;
  if (!file || vaultReadable(home)) return null;
  try {
    return JSON.parse(fs.readFileSync(file, 'utf8')) as SessionInfo;
  } catch {
    return null;
  }
}

function list(v: string | undefined): string[] | undefined {
  return v ? v.split(',').map((s) => s.trim()).filter(Boolean) : undefined;
}

function tailCount(v: string | undefined): number {
  if (v === undefined) return 50;
  if (!/^\d+$/.test(v) || Number(v) < 1 || Number(v) > 100_000) fail(`--tail takes a number from 1 to 100000, not "${v}"`);
  return Number(v);
}

function printReports(reports: FileReport[], details: boolean): void {
  const s = summarize(reports);
  const mb = (s.bytes / 1e6).toFixed(1);
  console.log(`Scanned ${s.files} files (${mb} MB): ${s.findings} findings (${s.high} high, ${s.medium} medium, ${s.vault} vault values) in ${s.filesWithFindings} files.`);
  if (s.binary > 0) console.log(`Skipped ${s.binary} binary files (scan and clean read text only).`);
  if (s.findings > 0) {
    console.log('By rule: ' + Object.entries(s.byRule).sort((a, b) => b[1] - a[1]).map(([r, n]) => `${r} ${n}`).join(', '));
    console.log('By kind: ' + Object.entries(s.byKind).filter(([, k]) => k.findings > 0).map(([k, v]) => `${k} ${v.findings} in ${v.files} files`).join(', '));
  }
  for (const r of reports) {
    if (r.error) console.log(`  could not read ${r.path}: ${r.error}`);
    if (r.findings.length === 0) continue;
    const high = r.findings.filter((f) => f.severity === 'high').length;
    const rules = [...new Set(r.findings.map((f) => f.rule))].join(', ');
    console.log(`  ${r.path} (${r.why}): ${high} high, ${r.findings.length - high} medium [${rules}]`);
    if (details) {
      for (const f of r.findings) console.log(`      line ${f.line}, col ${f.column}: ${f.rule}, ${f.severity}, fingerprint ${f.fingerprint}, ${f.length} chars`);
    }
  }
}

async function gatherTargets(home: string, values: Record<string, unknown>): Promise<Target[]> {
  return discoverTargets({
    home: userHome(),
    defaults: !values['no-defaults'],
    roots: (values.root as string[] | undefined) ?? [],
    paths: (values.path as string[] | undefined) ?? [],
    exclude: [home],
  });
}

const PRECOMMIT_SCRIPT = [
  '#!/bin/sh',
  '# keyless-agent pre-commit check',
  'if ! command -v keyless-agent >/dev/null 2>&1; then',
  '  echo "keyless-agent pre-commit: keyless-agent is not on PATH, so this commit was not checked; install it (npm install -g keyless-agent) or commit with --no-verify" >&2',
  '  exit 1',
  'fi',
  'exec keyless-agent precommit',
  '',
].join('\n');

async function main(argv: string[]): Promise<number> {
  // argv is kept whole for adminViaSudo.
  const home = vaultHome();
  const dashdash = argv.indexOf('--');
  const head = dashdash === -1 ? argv : argv.slice(0, dashdash);
  const tail = dashdash === -1 ? [] : argv.slice(dashdash + 1);
  const { values, positionals } = parseArgs({
    args: head,
    allowPositionals: true,
    strict: true,
    options: {
      help: { type: 'boolean', short: 'h' },
      version: { type: 'boolean' },
      host: { type: 'string', multiple: true },
      env: { type: 'string' },
      replace: { type: 'boolean' },
      body: { type: 'boolean' },
      header: { type: 'string', multiple: true },
      query: { type: 'string', multiple: true },
      'path-template': { type: 'string', multiple: true },
      json: { type: 'boolean' },
      allow: { type: 'string' },
      all: { type: 'boolean' },
      agent: { type: 'string' },
      only: { type: 'string' },
      tail: { type: 'string' },
      root: { type: 'string', multiple: true },
      path: { type: 'string', multiple: true },
      'no-defaults': { type: 'boolean' },
      details: { type: 'boolean' },
      medium: { type: 'boolean' },
      'include-active': { type: 'boolean' },
      yes: { type: 'boolean' },
      force: { type: 'boolean' },
      project: { type: 'string' },
      repo: { type: 'string' },
      dir: { type: 'string' },
      quiet: { type: 'boolean', short: 'q' },
      'no-sandbox': { type: 'boolean' },
      'no-process-check': { type: 'boolean' },
      'ignore-other-processes': { type: 'boolean' },
      'allow-socket': { type: 'string', multiple: true },
      socket: { type: 'string' },
    },
  });
  const [cmd, sub, arg] = positionals;
  if (values.version) {
    console.log(VERSION);
    return 0;
  }
  if (values.help || !cmd) {
    console.log(HELP);
    return cmd ? 0 : 1;
  }
  if (process.platform === 'win32') {
    // The vault key's file permissions, the sandbox and the process check do not exist
    // there; a command that ran anyway would promise protection it cannot give.
    fail('Windows is unsupported: keyless-agent runs on macOS (tested) and Linux (experimental).');
  }

  switch (cmd) {
    case 'init': {
      refuseInSession(home, 'init');
      const vault = Vault.init(home);
      console.log(`Created the vault at ${vault.home} with agent "default" (may use every secret).`);
      return 0;
    }

    case 'secret': {
      const inSession = sub === 'list' ? sessionInfo(home) : null;
      if (inSession) {
        // Inside `keyless-agent run` the vault folder is out of reach; the session lists its own secrets.
        if (values.json) console.log(JSON.stringify(inSession.secrets, null, 2));
        else for (const s of inSession.secrets) console.log(`${s.name}  env ${s.env}  hosts ${s.hosts.join(', ')}  in ${describePositions(s.positions)}  placeholder ${s.placeholder}`);
        if (!values.json && inSession.secrets.length === 0) console.log(`This session (agent ${inSession.agent}) has no secrets.`);
        return 0;
      }
      refuseInSession(home, `secret ${sub ?? ''}`.trim());
      const broker = brokerMode();
      if (broker && sub === 'list') {
        const { result } = await brokerRequest<{ secrets: (Omit<SecretRecord, 'box'> & { positions: Positions })[] }>(broker, { op: 'list' });
        if (values.json) console.log(JSON.stringify(result.secrets, null, 2));
        else if (result.secrets.length === 0) console.log('No secrets in the broker yet. Add one with: keyless-agent secret add NAME --host api.example.com');
        else for (const s of result.secrets) console.log(`${s.name}  env ${s.env}  hosts ${s.hosts.join(', ')}  in ${describePositions(s.positions)}  placeholder ${s.placeholder}`);
        return 0;
      }
      if (broker && serviceInstalled() && !process.env.KEYLESS_AGENT_HOME) return adminViaSudo(argv);
      const vault = Vault.open(home);
      if (sub === 'add') {
        if (!arg) fail('usage: keyless-agent secret add NAME --host HOST');
        const value = await readValue(arg);
        const rec = vault.setSecret({
          name: arg, value, hosts: values.host ?? [], env: values.env, replace: values.replace, body: values.body,
          headers: values.header, query: values.query, paths: values['path-template'],
        });
        console.log(`Stored ${rec.name} for ${rec.hosts.join(', ')} (${describePositions(positionsOf(rec))}). Agents see $${rec.env}=${rec.placeholder}`);
        if (values.replace && vault.listRetired().some((r) => r.name === rec.name && Date.now() - Date.parse(r.retiredAt) < 60_000)) {
          console.error(`note: the old value is still scrubbed from answers for ${RETIRED_DAYS} days; revoke it at its provider.`);
        }
        for (const h of rec.hosts.filter((x) => x.startsWith('*.'))) {
          console.error(`note: ${h} sends the key to every name under ${h.slice(2)}, including any a third party controls there.`);
        }
        if (rec.body) {
          console.error('note: --body puts the value into any request body to these hosts. If one of them stores what it is sent and serves it again (a file, a note, a log), an agent can read it back through another host name, where the proxy does not look. Use --body only for hosts that do not.');
        }
        return 0;
      }
      if (sub === 'list') {
        const rows = vault.listSecrets();
        if (values.json) console.log(JSON.stringify(rows, null, 2));
        else if (rows.length === 0) console.log('No secrets yet. Add one with: keyless-agent secret add NAME --host api.example.com');
        else for (const s of rows) console.log(`${s.name}  env ${s.env}  hosts ${s.hosts.join(', ')}  in ${describePositions(positionsOf(s))}  placeholder ${s.placeholder}`);
        return 0;
      }
      if (sub === 'remove') {
        if (!arg) fail('usage: keyless-agent secret remove NAME');
        vault.removeSecret(arg);
        console.log(`Removed ${arg}. Its value is still scrubbed from answers for ${RETIRED_DAYS} days (keyless-agent secret forget-retired ${arg} drops it now); revoke the key at its provider.`);
        return 0;
      }
      if (sub === 'retired') {
        const rows = vault.listRetired();
        if (values.json) console.log(JSON.stringify(rows, null, 2));
        else if (rows.length === 0) console.log('No retired values.');
        else for (const r of rows) console.log(`${r.name}  retired ${r.retiredAt}  scrubbed until ${new Date(Date.parse(r.retiredAt) + RETIRED_DAYS * 86_400_000).toISOString().slice(0, 10)}`);
        return 0;
      }
      if (sub === 'forget-retired') {
        const n = vault.forgetRetired(arg);
        console.log(`Dropped ${n} retired value(s)${arg ? ` of ${arg}` : ''}.`);
        return 0;
      }
      fail('usage: keyless-agent secret add|list|remove|retired|forget-retired');
    }

    case 'agent': {
      refuseInSession(home, `agent ${sub ?? ''}`.trim());
      const broker = brokerMode();
      if (broker && sub === 'list') {
        const { result } = await brokerRequest<{ agents: { name: string; allow: string[] }[] }>(broker, { op: 'list' });
        if (values.json) console.log(JSON.stringify(result.agents, null, 2));
        else for (const a of result.agents) console.log(`${a.name}  may use ${a.allow.join(', ') || 'nothing'}`);
        return 0;
      }
      if (broker && serviceInstalled() && !process.env.KEYLESS_AGENT_HOME) return adminViaSudo(argv);
      const vault = Vault.open(home);
      if (sub === 'add') {
        if (!arg) fail('usage: keyless-agent agent add NAME [--allow A,B | --all]');
        const allow = values.all ? [ALL] : (list(values.allow) ?? []);
        const rec = vault.setAgent(arg, allow);
        console.log(`Agent ${rec.name} may use: ${rec.allow.length ? rec.allow.join(', ') : 'nothing yet'}.`);
        return 0;
      }
      if (sub === 'list') {
        const rows = vault.listAgents();
        if (values.json) console.log(JSON.stringify(rows, null, 2));
        else for (const a of rows) console.log(`${a.name}  may use ${a.allow.join(', ') || 'nothing'}`);
        return 0;
      }
      if (sub === 'remove') {
        if (!arg) fail('usage: keyless-agent agent remove NAME');
        vault.removeAgent(arg);
        console.log(`Removed agent ${arg}.`);
        return 0;
      }
      fail('usage: keyless-agent agent add|list|remove');
    }

    case 'run': {
      if (tail.length === 0) fail('usage: keyless-agent run [--agent NAME] -- COMMAND [ARGS]');
      // An empty --only (a script's "$NAMES" left empty) must not mean "no restriction".
      if (values.only !== undefined && (list(values.only) ?? []).length === 0) fail('--only names no secret; give at least one name, or leave --only out');
      refuseWithDebugger('run');
      return run({
        home,
        agent: values.agent ?? process.env.KEYLESS_AGENT_NAME ?? 'default',
        only: list(values.only),
        command: tail,
        quiet: values.quiet,
        noSandbox: values['no-sandbox'],
        noProcessCheck: values['no-process-check'],
        ignoreOtherProcesses: values['ignore-other-processes'],
        allowSockets: values['allow-socket'],
        broker: brokerMode(),
      });
    }

    case 'check': {
      if (!sub) fail('usage: keyless-agent check URL [--agent NAME]');
      const url = new URL(sub);
      if (url.protocol !== 'https:') {
        console.log('Only https URLs get secrets; this one goes out unchanged.');
        return 0;
      }
      const inSession = sessionInfo(home);
      if (inSession) {
        const port = url.port ? Number(url.port) : 443;
        const rows = inSession.secrets.filter((s) => s.hosts.some((h) => hostMatches(parseHostPattern(h), url.hostname, port)));
        if (rows.length === 0) console.log(`No secret of this session is scoped to ${url.host}: traffic there passes through untouched.`);
        for (const s of rows) console.log(`${s.name} ($${s.env}): swapped in (${describePositions(s.positions)})`);
        return 0;
      }
      refuseInSession(home, 'check');
      const agent = values.agent ?? 'default';
      const broker = brokerMode();
      let rows: { name: string; env: string; allowed: boolean; positions: Positions }[];
      if (broker) {
        rows = (await brokerRequest<{ rows: typeof rows }>(broker, { op: 'check', url: url.href, agent })).result.rows;
      } else {
        const vault = Vault.open(home);
        const allowed = new Set(vault.allowedFor(agent));
        const port = url.port ? Number(url.port) : 443;
        rows = vault
          .listSecrets()
          .filter((s) => s.hosts.some((h) => hostMatches(parseHostPattern(h), url.hostname, port)))
          .map((s) => ({ name: s.name, env: s.env, allowed: allowed.has(s.name), positions: positionsOf(s) }));
      }
      if (rows.length === 0) console.log(`No secret is scoped to ${url.host}: traffic there passes through untouched.`);
      for (const s of rows) console.log(`${s.name} ($${s.env}): ${s.allowed ? `swapped in (${describePositions(s.positions)})` : `not allowed for agent ${agent}`}`);
      return 0;
    }

    case 'log': {
      const n = tailCount(values.tail);
      const broker = brokerMode();
      if (!broker) refuseInSession(home, 'log');
      const lines = broker ? (await brokerRequest<{ lines: string[] }>(broker, { op: 'log', tail: n })).result.lines : readAudit(home, n);
      for (const line of lines) console.log(line);
      return 0;
    }

    case 'broker': {
      if (sub === 'serve') {
        refuseWithDebugger('broker serve');
        const socket = values.socket ?? DEFAULT_BROKER_SOCKET;
        const broker = await serveBroker({ home, socket, extraCa: extraCa(), resolve: resolveOverrides() });
        process.stderr.write(`keyless-agent broker: vault ${home}, listening on ${socket}\n`);
        await new Promise<void>((resolve) => {
          for (const sig of ['SIGINT', 'SIGTERM'] as const) process.once(sig, () => resolve());
        });
        await broker.close();
        return 0;
      }
      if (sub === 'setup') {
        process.stdout.write(setupScript({ version: VERSION }));
        return 0;
      }
      if (sub === 'status') {
        const socket = brokerMode();
        if (!socket) {
          console.log(`No broker: the vault is ${home}, readable by this user (keyless-agent broker setup moves it to a service user).`);
          return 1;
        }
        const { result } = await brokerRequest<{ secrets: unknown[]; agents: unknown[] }>(socket, { op: 'list' });
        const mine = (() => {
          try {
            fs.readdirSync(SYSTEM_VAULT);
            return true;
          } catch {
            return false;
          }
        })();
        console.log(`Broker at ${socket}: ${result.secrets.length} secret(s), ${result.agents.length} agent(s).${socket === DEFAULT_BROKER_SOCKET && mine ? ' Warning: this user can read the broker vault folder.' : ''}`);
        return 0;
      }
      fail('usage: keyless-agent broker serve|setup|status');
    }

    case 'scan': {
      const targets = await gatherTargets(home, values);
      // Inside a session the vault cannot be read: scan with the token patterns alone.
      const readable = vaultReadable(home);
      const fpKey = readable ? Vault.open(home).fingerprintKey : undefined;
      const reports = await scanTargets(targets, createDetector({ known: knownSecrets(home) }), 4, fpKey);
      if (values.json) console.log(JSON.stringify({ summary: summarize(reports), files: reports.filter((r) => r.findings.length > 0 || r.error) }, null, 2));
      else printReports(reports, Boolean(values.details));
      if (sandboxedSession(home) && !values.json) console.log('(Inside a keyless-agent session: vault values were not looked for.)');
      if (brokerWithoutLocalVault(home) && !values.json) console.log(`(${BROKER_NOTE}.)`);
      // A safety notice, not a verdict: the scanner knows a set of formats and files.
      if (!values.json && summarize(reports).findings === 0) console.log('No findings in the files and formats keyless-agent checks. This is not proof that no secret is there.');
      return summarize(reports).findings > 0 ? 2 : 0;
    }

    case 'clean': {
      refuseInSession(home, 'clean');
      if (brokerWithoutLocalVault(home)) {
        fail(`clean needs a vault of this user, for its encrypted backups; in broker mode the vault belongs to the broker's service user, and its values are not looked for here. To clean token formats, give clean its own vault for the backups: KEYLESS_AGENT_HOME=~/.keyless-agent-clean keyless-agent init, then the same clean command with that KEYLESS_AGENT_HOME`);
      }
      const vault = Vault.open(home);
      const known = knownFrom(vault);
      const detector = createDetector({ known });
      const targets = await gatherTargets(home, values);
      const reports = await scanTargets(targets, detector, 4, vault.fingerprintKey);
      const withFindings = new Set(reports.filter((r) => r.findings.length > 0).map((r) => r.path));
      const result = cleanFiles(targets.filter((t) => withFindings.has(t.path)), {
        vaultHome: home,
        backupKey: vault.backupKey,
        fingerprintKey: vault.fingerprintKey,
        detector,
        placeholders: placeholdersFor(known, new Set(vault.listSecrets().map((s) => s.name))),
        severities: values.medium ? ['high', 'medium'] : ['high'],
        includeActive: values['include-active'],
        dryRun: !values.yes,
        // Printed as soon as known, so a clean stopped halfway still says how to undo it.
        onBackup: (id) => console.log(`Backup ${id}. Undo with: keyless-agent restore ${id}`),
        onResult: (r) => console.log(r.skipped ? `  skipped ${r.path}: ${r.skipped}` : `  ${values.yes ? 'cleaned' : 'would clean'} ${r.path}: ${r.replaced} replacements of ${r.values} values`),
      });
      if (!values.yes) console.log('Nothing changed. Run again with --yes to clean (originals are backed up, encrypted).');
      else if (!result.backupId) console.log('Nothing cleaned.');
      return result.results.some((r) => r.skipped?.startsWith('failed')) ? 1 : 0;
    }

    case 'backups': {
      refuseInSession(home, 'backups');
      for (const b of listBackups(home)) console.log(`${b.id}  ${b.files.length} files`);
      return 0;
    }

    case 'restore': {
      if (!sub) fail('usage: keyless-agent restore ID [--force]');
      refuseInSession(home, 'restore');
      const vault = Vault.open(home);
      const results = restoreBackup(home, sub, vault.backupKey, values.force, (r) => console.log(r.restored ? `  restored ${r.path}` : `  kept ${r.path}: ${r.reason}`));
      return results.every((r) => r.restored) ? 0 : 1;
    }

    case 'guard': {
      let event: string | undefined;
      try {
        const chunks: Buffer[] = [];
        for await (const c of process.stdin) chunks.push(c as Buffer);
        const input = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}') as HookInput;
        event = input.hook_event_name;
        // Said on stderr, which Claude Code keeps out of the conversation: no noise per call.
        if (brokerWithoutLocalVault(home)) console.error(`keyless-agent guard: ${BROKER_NOTE}.`);
        const decision = decide(input, knownSecrets(home));
        if (decision.output) console.log(JSON.stringify(decision.output));
      } catch (err) {
        console.log(JSON.stringify(guardFailure(event, (err as Error).message)));
      }
      return 0;
    }

    case 'precommit': {
      const repo = values.repo ?? process.cwd();
      if (brokerWithoutLocalVault(home)) console.error(`keyless-agent precommit: ${BROKER_NOTE}.`);
      const findings = checkStaged(repo, knownSecrets(home), vaultReadable(home) ? Vault.open(home).fingerprintKey : undefined);
      if (findings.length === 0) return 0;
      console.error('keyless-agent: this commit holds secrets:');
      for (const f of findings) console.error(`  ${f.file}:${f.line}  ${f.rule}  fingerprint ${f.fingerprint}`);
      console.error('Remove them (keyless-agent clean --path <file>), or commit with --no-verify if you are sure.');
      return 1;
    }

    case 'hooks': {
      if (sub === 'claude') {
        if (!values.project) {
          console.log(JSON.stringify(withGuardHooks({}), null, 2));
          return 0;
        }
        // settings.local.json, not settings.json: the shared file is committed, and a hook
        // that needs this tool installed would fail for every teammate without it.
        const file = path.join(path.resolve(values.project), '.claude', 'settings.local.json');
        let settings: { hooks?: Record<string, unknown> } = {};
        if (fs.existsSync(file)) {
          try {
            settings = JSON.parse(fs.readFileSync(file, 'utf8'));
          } catch (err) {
            fail(`${file} is not valid JSON (${(err as Error).message}); fix it first`);
          }
        }
        fs.mkdirSync(path.dirname(file), { recursive: true });
        fs.writeFileSync(file, `${JSON.stringify(withGuardHooks(settings), null, 2)}\n`);
        console.log(`Wrote the keyless-agent hooks into ${file} (they run "keyless-agent guard": keep the bin on PATH).`);
        return 0;
      }
      if (sub === 'git') {
        const repo = path.resolve(values.repo ?? process.cwd());
        const hooksDir = path.resolve(repo, execFileSync('git', ['rev-parse', '--git-path', 'hooks'], { cwd: repo }).toString().trim());
        const file = path.join(hooksDir, 'pre-commit');
        if (fs.existsSync(file) && !fs.readFileSync(file, 'utf8').includes('# keyless-agent pre-commit check')) {
          if (!values.force) fail(`${file} exists; pass --force to replace it (the old one is kept as pre-commit.before-keyless-agent)`);
          // A saved original is never overwritten: a later one gets the next free number.
          let saved = `${file}.before-keyless-agent`;
          for (let n = 2; fs.existsSync(saved); n++) saved = `${file}.before-keyless-agent.${n}`;
          fs.renameSync(file, saved);
          console.log(`Kept the hook that was there as ${saved}.`);
        }
        fs.mkdirSync(hooksDir, { recursive: true });
        fs.writeFileSync(file, PRECOMMIT_SCRIPT, { mode: 0o755 });
        console.log(`Installed ${file}.`);
        return 0;
      }
      fail('usage: keyless-agent hooks claude|git');
    }

    case 'skill': {
      const src = path.join(PKG_ROOT, 'skill', 'keyless-agent');
      if (sub === 'path') {
        console.log(src);
        return 0;
      }
      if (sub === 'install') {
        if (!values.dir) fail('usage: keyless-agent skill install --dir <skills folder, e.g. .claude/skills>');
        const dest = path.join(path.resolve(values.dir), 'keyless-agent');
        fs.mkdirSync(dest, { recursive: true });
        fs.copyFileSync(path.join(src, 'SKILL.md'), path.join(dest, 'SKILL.md'));
        console.log(`Installed the skill at ${dest}.`);
        return 0;
      }
      fail('usage: keyless-agent skill path|install --dir DIR');
    }

    default:
      fail(`unknown command "${cmd}"; run keyless-agent --help`);
  }
}

main(process.argv.slice(2)).then(
  (code) => {
    process.exitCode = code;
  },
  (err: Error) => {
    console.error(`keyless-agent: ${err.message}`);
    process.exitCode = err instanceof UsageError ? 64 : 1;
  },
);

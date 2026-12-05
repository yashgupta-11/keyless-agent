// `keyless-agent broker setup`: the one-time commands that put the vault under its
// own OS user. They need sudo, so keyless-agent prints them for the user to read and
// run; it never runs them itself (it only lists the existing user and group ids with
// `dscl . -list` on macOS, read-only, to pick a free one).
//
// Broker mode is experimental: implemented and tested as the same user only; the
// separate-user setup has not been run by the maintainers.
//
// The service must not run code that the user's account can change: any process of
// that account (an agent included) could otherwise put code into the service. So
// every input to the setup is fetched and checked as root, inside a folder made by
// root with mktemp, and nothing is copied from a folder the user can write:
//  - Node (macOS): the official build for this Node version, downloaded as root,
//    its SHA-256 checked as root against the release's SHASUMS256.txt, then
//    unpacked into the root-owned service folder. Homebrew's node loads libraries
//    from /opt/homebrew, which the user owns, so it is not used.
//  - Node (Linux): the system's own node, only if the binary and its folder are
//    owned by root and writable by no one else (a node under the user's home, such
//    as nvm, is refused).
//  - keyless-agent: this version's tarball from the npm registry, its sha512 checked
//    as root against the integrity the registry records for it, then unpacked into
//    the root-owned service folder. The user's own installation (an npm global
//    folder, an npx cache, a checkout) is never copied: the user's processes can
//    change it at any moment, including between a check and a copy.
// The checks guard against a changed or damaged download and against the user's
// own processes; they trust nodejs.org and registry.npmjs.org over HTTPS.
// Run the setup with no agents running: the printed lines run in the user's
// terminal, and sudo there is what makes them root.
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

type Platform = 'darwin' | 'linux';

export function systemPaths(platform: NodeJS.Platform = process.platform) {
  const mac = platform === 'darwin';
  const root = mac ? '/Library/Application Support/keyless-agent' : '/opt/keyless-agent';
  return {
    root,
    vault: mac ? path.join(root, 'vault') : '/var/lib/keyless-agent',
    socket: mac ? path.join(root, 'run', 'broker.sock') : '/run/keyless-agent/broker.sock',
    node: path.join(root, 'bin', 'node'),
    cli: path.join(root, 'lib', 'dist', 'cli.js'),
    user: mac ? '_keylessagent' : 'keylessagent',
  };
}

const HERE_PATHS = systemPaths();
export const SERVICE_USER = HERE_PATHS.user;
export const SERVICE_NODE = HERE_PATHS.node;
export const SERVICE_CLI = HERE_PATHS.cli;
const LABEL = 'keyless-agent.broker';

/**
 * How admin commands reach the service user's vault. -k: sudo ignores any cached
 * ticket and does not create one, so it asks for the password every time and leaves
 * nothing behind that a later process in this terminal could use without it.
 */
export function adminSudoArgs(argv: string[]): string[] {
  return ['-k', '-u', SERVICE_USER, '/usr/bin/env', `KEYLESS_AGENT_HOME=${HERE_PATHS.vault}`, SERVICE_NODE, SERVICE_CLI, ...argv];
}

function q(s: string): string {
  return `'${s.replace(/'/g, `'\\''`)}'`;
}

/**
 * Root step: download Node, check it against SHASUMS256.txt, unpack the binary.
 * $1 folder (root-owned), $2 version (v26.1.0), $3 tarball base name, $4 destination
 * folder, $5 download base URL.
 */
export const NODE_STEP = [
  'set -eu',
  'cd "$1"',
  '/usr/bin/curl -fsSLo node.tar.gz "$5/$2/$3.tar.gz"',
  '/usr/bin/curl -fsSLo SHASUMS256.txt "$5/$2/SHASUMS256.txt"',
  'if [ -x /usr/bin/sha256sum ]; then got=$(/usr/bin/sha256sum node.tar.gz); else got=$(/usr/bin/shasum -a 256 node.tar.gz); fi',
  'got=${got%% *}',
  'want=$(/usr/bin/awk -v f="$3.tar.gz" \'$2 == f { print $1 }\' SHASUMS256.txt)',
  'if [ -z "$want" ] || [ "$want" != "$got" ]; then echo "STOP: the Node download does not match its SHASUMS256.txt" >&2; exit 1; fi',
  '/usr/bin/tar -xzf node.tar.gz -C "$4" --strip-components=2 "$3/bin/node"',
  'echo "node checked and installed"',
].join('\n');

/**
 * Root step: download this version of keyless-agent from the registry, check its
 * sha512 against the integrity in the registry's record, unpack it.
 * $1 folder (root-owned), $2 version, $3 destination folder, $4 node to read JSON
 * with (the root-owned service node), $5 registry base URL.
 */
export const PACKAGE_STEP = [
  'set -eu',
  'cd "$1"',
  '/usr/bin/curl -fsSLo meta.json "$5/keyless-agent/$2"',
  '/usr/bin/curl -fsSLo pkg.tgz "$5/keyless-agent/-/keyless-agent-$2.tgz"',
  'want=$("$4" -e \'const m = JSON.parse(require("fs").readFileSync("meta.json", "utf8")); process.stdout.write(String((m.dist && m.dist.integrity) || ""))\')',
  'got="sha512-$(/usr/bin/openssl dgst -sha512 -binary pkg.tgz | /usr/bin/openssl base64 -A)"',
  'if [ -z "$want" ] || [ "$want" != "$got" ]; then echo "STOP: the package does not match the integrity the registry records for it" >&2; exit 1; fi',
  '/usr/bin/tar -xzf pkg.tgz -C "$3" --strip-components=1 package/dist package/package.json',
  'echo "keyless-agent checked and installed"',
].join('\n');

/**
 * Root step (Linux): copy the system node only when it and its folder belong to root
 * and no one else may write them. $1 the node on PATH, $2 destination file.
 */
export const LINUX_NODE_STEP = [
  'set -eu',
  'n=$(readlink -f "$1")',
  'for p in "$n" "$(dirname "$n")"; do',
  '  set -- $(ls -lnd "$p")',
  '  if [ "$3" != 0 ]; then echo "STOP: $p is not owned by root; install Node from your distribution (a node under your home, such as nvm, would let your account change the service)" >&2; exit 1; fi',
  '  case "$1" in ?????w????*|????????w?*) echo "STOP: $p is writable by its group or by others" >&2; exit 1;; esac',
  'done',
  'install -m 755 "$n" "$DEST"',
  'echo "node checked and installed"',
].join('\n');

/** First id in 300-399 free as both a user id and a group id (macOS). */
function freeMacId(): number {
  const used = new Set<number>();
  for (const kind of [['/Users', 'UniqueID'], ['/Groups', 'PrimaryGroupID']] as const) {
    try {
      const out = execFileSync('/usr/bin/dscl', ['.', '-list', kind[0], kind[1]], { encoding: 'utf8' });
      for (const line of out.split('\n')) {
        const n = Number(line.trim().split(/\s+/).pop());
        if (Number.isInteger(n)) used.add(n);
      }
    } catch {
      /* fall through to the default */
    }
  }
  for (let id = 300; id < 400; id++) if (!used.has(id)) return id;
  return 399;
}

export interface SetupOptions {
  platform?: Platform;
  /** keyless-agent version to install from the registry. */
  version: string;
  /** Node version for the service (macOS), e.g. "v26.1.0". */
  nodeVersion?: string;
  arch?: string;
  user?: string;
  /** Free id for the service user and group (macOS); looked up when absent. */
  macId?: number;
}

export function setupScript(o: SetupOptions): string {
  const platform: Platform = o.platform ?? (process.platform === 'darwin' ? 'darwin' : 'linux');
  const p = systemPaths(platform);
  const me = o.user ?? os.userInfo().username;
  const lines: string[] = [];
  const say = (...l: string[]) => lines.push(...l);
  say(
    '# keyless-agent broker: one-time setup. Experimental: implemented and tested as the same user only;',
    '# the separate-user setup has not been run by the maintainers.',
    '# Read it, then run it one step at a time in a terminal with no agents running, and stop at the',
    '# first error or STOP. keyless-agent runs none of it.',
    '',
    '# A folder made by root for the downloads: nothing below passes through a folder your account can write.',
    "d=$(sudo /usr/bin/mktemp -d /tmp/keyless-agent-setup.XXXXXX)",
  );
  const lib = path.join(p.root, 'lib');
  const bin = path.join(p.root, 'bin');
  const pkgStep = `sudo /bin/sh -c ${q(PACKAGE_STEP)} keyless-agent-setup "$d" ${q(o.version)} ${q(lib)} ${q(p.node)} https://registry.npmjs.org`;
  if (platform === 'darwin') {
    const id = o.macId ?? freeMacId();
    const ver = o.nodeVersion ?? process.version;
    const arch = (o.arch ?? process.arch) === 'arm64' ? 'arm64' : 'x64';
    const tarball = `node-${ver}-darwin-${arch}`;
    const plist = [
      '<?xml version="1.0" encoding="UTF-8"?>',
      '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
      '<plist version="1.0"><dict>',
      `  <key>Label</key><string>${LABEL}</string>`,
      `  <key>UserName</key><string>${p.user}</string>`,
      `  <key>GroupName</key><string>${p.user}</string>`,
      `  <key>ProgramArguments</key><array><string>${p.node}</string><string>${p.cli}</string><string>broker</string><string>serve</string></array>`,
      `  <key>EnvironmentVariables</key><dict><key>KEYLESS_AGENT_HOME</key><string>${p.vault}</string></dict>`,
      '  <key>Umask</key><integer>63</integer>',
      '  <key>RunAtLoad</key><true/>',
      '  <key>KeepAlive</key><true/>',
      `  <key>StandardErrorPath</key><string>${path.join(p.vault, 'broker.log')}</string>`,
      '</dict></plist>',
    ];
    say(
      '',
      `# 1. A hidden service user and group (id ${id}), with no login shell; you join the group to reach the broker.`,
      `sudo dscl . -create /Groups/${p.user}`,
      `sudo dscl . -create /Groups/${p.user} PrimaryGroupID ${id}`,
      `sudo dscl . -create /Groups/${p.user} RealName keyless-agent`,
      `sudo dscl . -create /Users/${p.user}`,
      `sudo dscl . -create /Users/${p.user} UniqueID ${id}`,
      `sudo dscl . -create /Users/${p.user} PrimaryGroupID ${id}`,
      `sudo dscl . -create /Users/${p.user} UserShell /usr/bin/false`,
      `sudo dscl . -create /Users/${p.user} NFSHomeDirectory /var/empty`,
      `sudo dscl . -create /Users/${p.user} RealName keyless-agent`,
      `sudo dscl . -create /Users/${p.user} IsHidden 1`,
      `sudo dseditgroup -o edit -a ${q(me)} -t user ${p.user}`,
      '',
      '# 2. Folders: code owned by root, the vault owned by the service (700), the socket folder open to the group (750).',
      `sudo mkdir -p ${q(bin)} ${q(lib)} ${q(p.vault)} ${q(path.dirname(p.socket))}`,
      `sudo chown -R root:wheel ${q(p.root)} && sudo chmod 755 ${q(p.root)} ${q(bin)} ${q(lib)}`,
      `sudo chown ${p.user}:${p.user} ${q(p.vault)} && sudo chmod 700 ${q(p.vault)}`,
      `sudo chown ${p.user}:${p.user} ${q(path.dirname(p.socket))} && sudo chmod 750 ${q(path.dirname(p.socket))}`,
      '',
      `# 3. Node ${ver}, the official build, downloaded and checked against its SHASUMS256.txt as root.`,
      `sudo /bin/sh -c ${q(NODE_STEP)} keyless-agent-setup "$d" ${q(ver)} ${q(tarball)} ${q(bin)} https://nodejs.org/dist`,
      '',
      `# 4. keyless-agent ${o.version} from the npm registry, checked against the registry's integrity record as root.`,
      pkgStep,
      `sudo chown -R root:wheel ${q(bin)} ${q(lib)} && sudo chmod -R go-w ${q(bin)} ${q(lib)}`,
      '',
      '# 5. The vault, created by the service user.',
      `sudo -u ${p.user} /usr/bin/env KEYLESS_AGENT_HOME=${q(p.vault)} ${q(p.node)} ${q(p.cli)} init`,
      '',
      '# 6. The service.',
      `sudo tee /Library/LaunchDaemons/${LABEL}.plist >/dev/null <<'PLIST'`,
      ...plist,
      'PLIST',
      `sudo launchctl bootstrap system /Library/LaunchDaemons/${LABEL}.plist`,
    );
  } else {
    const unit = [
      '[Unit]',
      'Description=keyless-agent broker',
      '[Service]',
      `User=${p.user}`,
      `Group=${p.user}`,
      `Environment=KEYLESS_AGENT_HOME=${p.vault}`,
      `ExecStart=${p.node} ${p.cli} broker serve`,
      'StateDirectory=keyless-agent',
      'StateDirectoryMode=0700',
      'RuntimeDirectory=keyless-agent',
      'RuntimeDirectoryMode=0750',
      'UMask=0077',
      'NoNewPrivileges=yes',
      'ProtectSystem=strict',
      'ProtectHome=yes',
      'PrivateTmp=yes',
      'Restart=on-failure',
      '[Install]',
      'WantedBy=multi-user.target',
    ];
    say(
      '',
      '# 1. A system user and group with no login shell; you join the group to reach the broker.',
      `sudo useradd --system --no-create-home --shell /usr/sbin/nologin --user-group ${p.user}`,
      `sudo usermod -aG ${p.user} ${q(me)}`,
      '',
      '# 2. The service folder, owned by root.',
      `sudo mkdir -p ${q(bin)} ${q(lib)} && sudo chown -R root:root ${q(p.root)} && sudo chmod 755 ${q(p.root)} ${q(bin)} ${q(lib)}`,
      '',
      '# 3. Node: the system node, copied only if it and its folder belong to root and no one else may write them.',
      `sudo DEST=${q(p.node)} /bin/sh -c ${q(LINUX_NODE_STEP)} keyless-agent-setup "$(command -v node)"`,
      '',
      `# 4. keyless-agent ${o.version} from the npm registry, checked against the registry's integrity record as root.`,
      pkgStep,
      `sudo chown -R root:root ${q(p.root)} && sudo chmod -R go-w ${q(p.root)}`,
      '',
      '# 5. The vault, created by the service user.',
      `sudo install -d -o ${p.user} -g ${p.user} -m 700 ${q(p.vault)}`,
      `sudo -u ${p.user} env KEYLESS_AGENT_HOME=${q(p.vault)} ${q(p.node)} ${q(p.cli)} init`,
      '',
      '# 6. The service.',
      `sudo tee /etc/systemd/system/keyless-agent-broker.service >/dev/null <<'UNIT'`,
      ...unit,
      'UNIT',
      'sudo systemctl daemon-reload && sudo systemctl enable --now keyless-agent-broker',
    );
  }
  say(
    '',
    '# Then: log out and in (group membership), and check with: keyless-agent broker status',
    '# Move each secret into the broker: keyless-agent secret add NAME --host HOST (it asks for your password through sudo every time).',
    '# Values cannot be exported from the old vault; enter each again, then move ~/.keyless-agent to the Trash.',
    '',
  );
  return lines.join('\n');
}

/** True when this machine has the service's own copy, so admin commands go through sudo. */
export function serviceInstalled(): boolean {
  return fs.existsSync(SERVICE_NODE) && fs.existsSync(SERVICE_CLI);
}

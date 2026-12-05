// The environment a child process gets under `keyless-agent run`.
//
// Trust for the session CA goes to this child only, through the variables each
// runtime reads. Nothing is installed in the system or login trust store.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { systemRoots } from './proxy.ts';
import { Scrubber } from './scrub.ts';

/** Variables that take a full CA bundle (they replace the runtime's default roots). */
export const BUNDLE_VARS = [
  'SSL_CERT_FILE', // OpenSSL: Python ssl, httpx, Ruby, PHP, many CLIs
  'REQUESTS_CA_BUNDLE', // Python requests
  'CURL_CA_BUNDLE', // curl
  'GIT_SSL_CAINFO', // git over HTTPS
  'AWS_CA_BUNDLE', // AWS CLI and SDKs
  'PIP_CERT', // pip
  'CARGO_HTTP_CAINFO', // cargo
  'NPM_CONFIG_CAFILE', // npm
  'DENO_CERT', // Deno
  'GRPC_DEFAULT_SSL_ROOTS_FILE_PATH', // gRPC C core
];
/** Never passed to the child: the master key plus the vault file decrypts every secret. */
const CHILD_BLOCKED = new Set(['KEYLESS_AGENT_MASTER_KEY']);

/** Variables that add certificates on top of the runtime's own roots. */
export const EXTRA_VARS = ['NODE_EXTRA_CA_CERTS']; // Node, Bun

export interface SessionFiles {
  dir: string;
  caFile: string;
  bundleFile: string;
  cleanup(): void;
}

export function writeSessionFiles(caPem: string, extraCa: string[] = []): SessionFiles {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'keyless-agent-'));
  fs.chmodSync(dir, 0o700);
  const caFile = path.join(dir, 'session-ca.pem');
  const bundleFile = path.join(dir, 'ca-bundle.pem');
  // NODE_EXTRA_CA_CERTS adds to Node's own roots, so this file holds the session CA and
  // the extra upstream roots (KEYLESS_AGENT_EXTRA_CA: a corporate root for hosts that are
  // tunnelled, not intercepted). Some Node builds (Homebrew's) also read SSL_CERT_FILE;
  // the official builds do not, so this file must be complete on its own.
  fs.writeFileSync(caFile, [caPem, ...extraCa].map((c) => c.trim()).join('\n') + '\n', { mode: 0o600 });
  fs.writeFileSync(bundleFile, [...systemRoots(), ...extraCa, caPem].map((c) => c.trim()).join('\n') + '\n', { mode: 0o600 });
  return {
    dir,
    caFile,
    bundleFile,
    cleanup: () => {
      for (const f of [caFile, bundleFile]) {
        try { fs.unlinkSync(f); } catch { /* gone */ }
      }
      try { fs.rmdirSync(dir); } catch { /* not empty or gone */ }
    },
  };
}

export interface ChildEnvInput {
  base: NodeJS.ProcessEnv;
  proxyUrl: string;
  files: Pick<SessionFiles, 'caFile' | 'bundleFile'>;
  agent: string;
  /** Secrets this agent may use: their env vars get placeholders. */
  secrets: { env: string; placeholder: string; value: string }[];
  /** Every vault secret: any of these values inherited from the parent becomes its placeholder. */
  scrub?: { placeholder: string; value: string }[];
}

export function childEnv(input: ChildEnvInput): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {};
  // Every spelling of every value (the response scrubber's matcher): a Basic credential or
  // a URL holding a value percent-encoded is replaced by its placeholder too.
  const pairs = [...input.secrets, ...(input.scrub ?? [])].filter((s) => s.value.length > 0);
  const scrubber = pairs.length > 0 ? new Scrubber(pairs.map((s) => ({ value: s.value, placeholder: s.placeholder }))) : null;
  // A real value the parent shell already exported must not reach the child either,
  // whether or not this agent may use that secret.
  for (const [k, v] of Object.entries(input.base)) {
    if (v === undefined || CHILD_BLOCKED.has(k)) continue;
    let out = v;
    if (scrubber) {
      const b = Buffer.from(out, 'utf8');
      const r = scrubber.process(b, true).out;
      if (!r.equals(b)) out = r.toString('utf8');
    }
    env[k] = out;
  }
  for (const s of input.secrets) env[s.env] = s.placeholder;
  env.HTTPS_PROXY = input.proxyUrl;
  env.https_proxy = input.proxyUrl;
  // Plain HTTP is left alone on purpose: secrets are never sent over it.
  env.NODE_USE_ENV_PROXY = '1';
  for (const v of BUNDLE_VARS) env[v] = input.files.bundleFile;
  for (const v of EXTRA_VARS) env[v] = input.files.caFile;
  env.KEYLESS_AGENT_NAME = input.agent;
  env.KEYLESS_AGENT_SESSION = '1';
  return env;
}

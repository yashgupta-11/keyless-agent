import os from 'node:os';
import path from 'node:path';

/** Where the vault, key, audit log and backups live. */
export function vaultHome(): string {
  const env = process.env.KEYLESS_AGENT_HOME;
  return env ? path.resolve(env) : path.join(os.homedir(), '.keyless-agent');
}

/** The user's home, overridable so tests and the real-world check can aim scans elsewhere. */
export function userHome(): string {
  return process.env.KEYLESS_AGENT_USER_HOME ? path.resolve(process.env.KEYLESS_AGENT_USER_HOME) : os.homedir();
}

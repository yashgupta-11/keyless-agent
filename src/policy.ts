// The live view of what one agent may use, shared by `run` (local vault) and the broker.
import fs from 'node:fs';
import type { GatewayPolicy } from './gateway/proxy.ts';
import { Vault, vaultFile } from './vault/store.ts';

/**
 * The secrets an agent may use right now, re-read whenever vault.json changes, so a
 * secret removed, rotated or taken from the agent stops being swapped in on the next
 * request of a session that is already open. Hosts added later are not intercepted
 * until a new session: the session CA is limited to the hosts known at its start.
 * Used by `run` (local vault) and by the broker for each of its sessions.
 */
export function livePolicy(home: string, agent: string, only?: string[]): () => GatewayPolicy {
  let stamp = '';
  let current: GatewayPolicy = { secrets: [], otherPlaceholders: [], scrubValues: [] };
  // Values once in this session's vault stay in its scrub list after removal or
  // rotation: an API may still hold and echo the old value.
  const retired = new Map<string, { placeholder: string; value: string }>();
  const load = () => {
    const vault = Vault.open(home);
    let names: string[];
    try {
      names = vault.allowedFor(agent);
    } catch {
      names = []; // the agent was removed
    }
    if (only) names = names.filter((n) => only.includes(n));
    const all = vault.openSecrets();
    for (const s of [...all, ...vault.openRetired()]) retired.set(`${s.placeholder}\n${s.value}`, { placeholder: s.placeholder, value: s.value });
    current = {
      secrets: all.filter((s) => names.includes(s.name)),
      otherPlaceholders: all.filter((s) => !names.includes(s.name)).map((s) => ({ name: s.name, placeholder: s.placeholder })),
      scrubValues: [...retired.values()],
    };
  };
  return () => {
    let now: string;
    try {
      const st = fs.statSync(vaultFile(home));
      now = `${st.mtimeMs}:${st.size}:${st.ino}`;
    } catch {
      now = 'missing';
    }
    if (now !== stamp) {
      try {
        load();
        stamp = now;
      } catch {
        // A vault that cannot be read or fails its check grants nothing until it can.
        current = { secrets: [], otherPlaceholders: [], scrubValues: [...retired.values()] };
      }
    }
    return current;
  };
}

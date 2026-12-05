// Read-only leak scan of the real agent files of the user who runs it, with a planted
// control: a throwaway vault holds one generated secret, a throwaway file holds
// it (in a Claude Code "always allow" rule) plus a generated sshpass password,
// and the run counts only if both are found in that same pass.
//
// Prints counts and file paths only: no values, no fingerprints. Nothing it
// scans is written to (the scanner only reads).
//   node scripts/real-world-scan.ts [out.json]
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createDetector } from '../src/scan/detectors.ts';
import { discoverTargets } from '../src/scan/targets.ts';
import { scanTargets, summarize } from '../src/scan/scanner.ts';
import { Vault } from '../src/vault/store.ts';

const started = Date.now();
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'keyless-agent-realscan-'));
process.env.KEYLESS_AGENT_MASTER_KEY = crypto.randomBytes(32).toString('hex');
const vhome = path.join(tmp, 'vault');
const vault = Vault.init(vhome);
const planted = `planted-${crypto.randomBytes(18).toString('base64url')}`;
const plantedPw = `Pw${crypto.randomBytes(9).toString('base64url')}7`;
vault.setSecret({ name: 'PLANTED_CONTROL', value: planted, hosts: ['control.invalid'] });
const controlFile = path.join(tmp, 'project', '.claude', 'settings.local.json');
fs.mkdirSync(path.dirname(controlFile), { recursive: true });
fs.writeFileSync(controlFile, JSON.stringify({ permissions: { allow: [`Bash(curl -H "Authorization: Bearer ${planted}" https://control.invalid)`, `Bash(sshpass -p '${plantedPw}' ssh box)`] } }, null, 2));

const known = vault.openSecrets().map((s) => ({ name: s.name, value: s.value, placeholder: s.placeholder }));
const targets = await discoverTargets({ home: os.homedir(), paths: [controlFile], exclude: [vhome] });
const reports = await scanTargets(targets, createDetector({ known }), 6);

const control = reports.find((r) => r.path === controlFile);
const controlOk = Boolean(control?.findings.some((f) => f.vault === 'PLANTED_CONTROL') && control?.findings.some((f) => f.rule === 'sshpass-password'));
const real = reports.filter((r) => r.path !== controlFile);
const s = summarize(real);
const out = {
  control: controlOk ? 'found the planted vault value and the planted password in this run' : 'FAILED: the planted secret was not found; the scan below does not count',
  seconds: Math.round((Date.now() - started) / 1000),
  summary: s,
  files: real
    .filter((r) => r.findings.length > 0 || r.error)
    .map((r) => {
      const byRule: Record<string, number> = {};
      for (const f of r.findings) byRule[f.rule] = (byRule[f.rule] ?? 0) + 1;
      return { path: r.path, kind: r.kind, why: r.why, high: r.findings.filter((f) => f.severity === 'high').length, medium: r.findings.filter((f) => f.severity === 'medium').length, byRule, error: r.error };
    }),
};
const dest = process.argv[2];
if (dest) fs.writeFileSync(dest, JSON.stringify(out, null, 2));
console.log(JSON.stringify({ control: out.control, seconds: out.seconds, summary: out.summary }, null, 2));
// Remove what this run made: the control file, the throwaway vault and their folders.
for (const f of [controlFile, path.join(vhome, 'vault.json'), path.join(vhome, 'vault.lock')]) {
  try { fs.unlinkSync(f); } catch { /* not there */ }
}
for (const d of [path.dirname(controlFile), path.join(tmp, 'project'), vhome, tmp]) {
  try { fs.rmdirSync(d); } catch { /* not empty or gone */ }
}
process.exitCode = controlOk ? 0 : 1;

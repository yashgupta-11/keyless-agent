// Git pre-commit check: refuse to commit agent files that hold secrets, and
// refuse a vault value in any staged file.
//
// What runs where:
//  - agent files (agent folders, MCP configs, .env files, agent instruction files):
//    every rule, high and medium;
//  - other *.jsonl files (data files as often as transcripts): the high rules only,
//    since the medium heuristics flag ordinary data;
//  - every other file: vault values only.
// Values meant to be public are not refused: a variable whose name says the framework
// ships it to the browser (NEXT_PUBLIC_, VITE_, EXPO_PUBLIC_ ...) holding a JWT or a
// key-like value, and a JWT whose payload says role "anon" (Supabase anon keys). A
// fixed-prefix secret (sk_live_, ghp_ ...) is still refused there: a secret key under
// a public name is a mistake worth stopping.
import { execFileSync } from 'node:child_process';
import path from 'node:path';
import { createDetector, fingerprint, type Hit, type KnownSecret } from '../scan/detectors.ts';

/** Files that coding agents own or write, by path inside a repo. */
export function isAgentFile(rel: string): boolean {
  const p = rel.split(path.sep).join('/');
  const base = path.posix.basename(p);
  return (
    /(^|\/)\.(claude|codex|cursor|gemini|agents|windsurf|continue)\//.test(p) ||
    base === '.mcp.json' ||
    /(^|\/)\.vscode\/mcp\.json$/.test(p) ||
    /^\.env(\..+)?$/.test(base) ||
    ['CLAUDE.md', 'CLAUDE.local.md', 'AGENTS.md', 'GEMINI.md', '.cursorrules', '.windsurfrules'].includes(base)
  );
}

const PUBLIC_VAR = /^\s*(?:export\s+)?(?:NEXT_PUBLIC_|VITE_|EXPO_PUBLIC_|NUXT_PUBLIC_|PUBLIC_|REACT_APP_|GATSBY_)[A-Za-z0-9_]*\s*[=:]/;

function anonJwt(value: string): boolean {
  const payload = value.split('.')[1];
  if (!payload) return false;
  try {
    return (JSON.parse(Buffer.from(payload, 'base64url').toString('utf8')) as { role?: unknown }).role === 'anon';
  } catch {
    return false;
  }
}

/** Hits that are public by design (see the header). */
function publicByDesign(line: string, h: Hit): boolean {
  if (h.vault) return false;
  if (h.rule === 'jwt' && anonJwt(h.decoded ?? h.value)) return true;
  return PUBLIC_VAR.test(line) && ['jwt', 'secret-assignment', 'long-secret-assignment'].includes(h.rule);
}

export interface StagedFinding {
  file: string;
  line: number;
  rule: string;
  fingerprint: string;
}

export function checkStaged(repo: string, known: KnownSecret[], fingerprintKey?: Buffer): StagedFinding[] {
  const git = (args: string[]) => execFileSync('git', args, { cwd: repo, maxBuffer: 1 << 30 });
  const names = git(['diff', '--cached', '--name-only', '--diff-filter=ACMR', '-z']).toString('utf8').split('\0').filter(Boolean);
  const full = createDetector({ known });
  const exactOnly = createDetector({ known, highOnly: true });
  const findings: StagedFinding[] = [];
  for (const file of names) {
    if (/\.(example|sample|template)$/.test(file)) continue;
    const agentFile = isAgentFile(file);
    const jsonl = !agentFile && file.endsWith('.jsonl');
    let content: Buffer;
    try {
      content = git(['show', `:${file}`]);
    } catch {
      continue;
    }
    if (content.subarray(0, 8000).includes(0)) continue; // binary
    content.toString('utf8').split('\n').forEach((text, i) => {
      const hits = agentFile ? full.scan(text) : jsonl ? exactOnly.scan(text) : exactOnly.scan(text).filter((h) => h.vault);
      for (const h of hits) {
        if (publicByDesign(text, h)) continue;
        findings.push({ file, line: i + 1, rule: h.rule, fingerprint: fingerprint(h.decoded ?? h.value, fingerprintKey) });
      }
    });
  }
  return findings;
}

// Readers for agent transcript stores, behind one small interface.
//
// The scanner treats transcripts as plain text lines (format-agnostic matching
// keeps it working when a vendor changes its schema). It needs a reader for
// two things only: where the transcript files are, and which files the agent
// wrote, so it can find .env files an agent created. A shared transcript-reader
// library may replace these later; until then the two formats are read here.
import fs from 'node:fs';
import path from 'node:path';
import { readLines } from '../util/fsx.ts';

export interface TranscriptSource {
  /** Agent id, e.g. "claude-code" or "codex". */
  readonly agent: string;
  /** Transcript files under a user home directory. */
  discover(home: string): Promise<string[]>;
  /** Absolute paths of files the agent wrote or edited in one transcript. */
  writtenPaths(file: string): AsyncIterable<string>;
}

export function walkFiles(dir: string, accept: (name: string) => boolean, out: string[] = [], depth = 0): string[] {
  if (depth > 12) return out;
  let entries: fs.Dirent[];
  try {
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch {
    return out;
  }
  for (const e of entries) {
    const full = path.join(dir, e.name);
    if (e.isDirectory()) walkFiles(full, accept, out, depth + 1);
    else if (e.isFile() && accept(e.name)) out.push(full);
  }
  return out;
}

const jsonl = (name: string) => name.endsWith('.jsonl');

function parse(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}

/** Claude Code: ~/.claude/projects/<project>/<session>.jsonl, subagents included. */
export const claudeCode: TranscriptSource = {
  agent: 'claude-code',
  async discover(home) {
    return walkFiles(path.join(home, '.claude', 'projects'), jsonl);
  },
  async *writtenPaths(file) {
    for await (const { text } of readLines(file)) {
      if (!text.includes('"tool_use"') || !(text.includes('"file_path"') || text.includes('"notebook_path"'))) continue;
      const rec = parse(text) as { message?: { content?: unknown } } | null;
      const content = rec?.message?.content;
      if (!Array.isArray(content)) continue;
      for (const item of content as { type?: string; name?: string; input?: Record<string, unknown> }[]) {
        if (item?.type !== 'tool_use' || !['Write', 'Edit', 'MultiEdit', 'NotebookEdit'].includes(item.name ?? '')) continue;
        const p = item.input?.file_path ?? item.input?.notebook_path;
        if (typeof p === 'string' && path.isAbsolute(p)) yield p;
      }
    }
  },
};

/** Codex CLI: ~/.codex/sessions/YYYY/MM/DD/rollout-*.jsonl (and archived_sessions). */
export const codex: TranscriptSource = {
  agent: 'codex',
  async discover(home) {
    const root = path.join(home, '.codex');
    const files = [...walkFiles(path.join(root, 'sessions'), jsonl), ...walkFiles(path.join(root, 'archived_sessions'), jsonl)];
    const history = path.join(root, 'history.jsonl');
    if (fs.existsSync(history)) files.push(history);
    return files;
  },
  async *writtenPaths(file) {
    let cwd = '';
    for await (const { text } of readLines(file)) {
      if (text.includes('"session_meta"') || text.includes('"turn_context"')) {
        const rec = parse(text) as { payload?: { cwd?: unknown } } | null;
        if (typeof rec?.payload?.cwd === 'string') cwd = rec.payload.cwd;
      }
      if (!text.includes('*** ')) continue;
      // apply_patch bodies sit inside JSON strings, so newlines appear as "\n" and end the path.
      const re = /\*\*\* (?:Add|Update) File: ([^\n\\"]+)/g;
      let m: RegExpExecArray | null;
      while ((m = re.exec(text)) !== null) {
        const p = (m[1] ?? '').trim();
        if (!p) continue;
        if (path.isAbsolute(p)) yield p;
        else if (cwd) yield path.join(cwd, p);
      }
    }
  },
};

export const defaultSources: TranscriptSource[] = [claudeCode, codex];

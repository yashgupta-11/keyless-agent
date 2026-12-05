// Which files the leak scanner reads: files that coding agents own or write.
//
// Locations are data, not code paths: each one is a LeakLocation entry in
// HOME_LOCATIONS (under the user's home) or PROJECT_LOCATIONS (inside every
// project an agent has worked in). Adding a client's MCP config, permission
// cache or log is one entry; callers can also pass their own lists.
// Transcript stores come from TranscriptSource readers (transcripts.ts), and
// project folders from ProjectDirProvider functions.
import fs from 'node:fs';
import path from 'node:path';
import { isFile } from '../util/fsx.ts';
import { defaultSources, walkFiles, type TranscriptSource } from './transcripts.ts';

export type FileKind = 'settings' | 'config' | 'transcript' | 'history' | 'env' | 'log' | 'other';

export interface Target {
  path: string;
  kind: FileKind;
  /** Why this file is scanned, e.g. "Claude Code settings" or "written by codex". */
  why: string;
  /**
   * The folder this file was found under (home, a project, a --root). clean follows a
   * symlink only when its real file stays inside it: a cloned repo's CLAUDE.md linked to
   * ~/.npmrc must not get the user's npm token rewritten. Absent: the user named the file.
   */
  within?: string;
}

export interface LeakLocation {
  /** Stable id, "<agent>.<what>". */
  id: string;
  agent: string;
  kind: FileKind;
  why: string;
  /** Paths relative to the base folder (home or project). A trailing "/**" walks that folder for files matching `match`. */
  paths: string[];
  /** File-name filter for walked folders. */
  match?: RegExp;
  /** Path filter for walked folders (tested on the path below the base folder, with "/"). */
  pathMatch?: RegExp;
}

export const HOME_LOCATIONS: LeakLocation[] = [
  { id: 'claude-code.user-settings', agent: 'claude-code', kind: 'settings', why: 'Claude Code user settings', paths: ['.claude/settings.json', '.claude/settings.local.json'] },
  { id: 'claude-code.state', agent: 'claude-code', kind: 'config', why: 'Claude Code state (MCP servers, per-project allow lists)', paths: ['.claude.json'] },
  { id: 'codex.config', agent: 'codex', kind: 'config', why: 'Codex config (MCP servers)', paths: ['.codex/config.toml'] },
  { id: 'cursor.mcp', agent: 'cursor', kind: 'config', why: 'Cursor MCP servers', paths: ['.cursor/mcp.json'] },
  { id: 'gemini.settings', agent: 'gemini-cli', kind: 'config', why: 'Gemini CLI settings', paths: ['.gemini/settings.json'] },
  { id: 'shell.history', agent: 'shell', kind: 'history', why: 'shell history', paths: ['.zsh_history', '.bash_history', '.local/share/fish/fish_history'] },
  { id: 'shell.zsh-sessions', agent: 'shell', kind: 'history', why: 'macOS Terminal per-session zsh history', paths: ['.zsh_sessions/**'], match: /\.history$/ },
  // Claude Code caches (docs/leak-locations.md, section C): copies here survive a clean of the main files.
  { id: 'claude-code.prompt-history', agent: 'claude-code', kind: 'history', why: 'Claude Code prompt history', paths: ['.claude/history.jsonl'] },
  { id: 'claude-code.paste-cache', agent: 'claude-code', kind: 'other', why: 'Claude Code paste cache', paths: ['.claude/paste-cache/**'] },
  { id: 'claude-code.file-history', agent: 'claude-code', kind: 'other', why: 'Claude Code pre-edit file snapshots', paths: ['.claude/file-history/**'] },
  { id: 'claude-code.state-backups', agent: 'claude-code', kind: 'config', why: 'Claude Code backups of ~/.claude.json', paths: ['.claude/backups/**'], match: /^\.claude\.json/ },
  { id: 'claude-code.shell-snapshots', agent: 'claude-code', kind: 'other', why: 'Claude Code shell snapshots', paths: ['.claude/shell-snapshots/**'] },
  // Large tool outputs Claude Code keeps next to a transcript (any extension).
  { id: 'claude-code.tool-results', agent: 'claude-code', kind: 'transcript', why: 'Claude Code tool results', paths: ['.claude/projects/**'], pathMatch: /\/tool-results\// },
  { id: 'claude-code.notes', agent: 'claude-code', kind: 'other', why: 'Claude Code plans, todos and memory notes', paths: ['.claude/plans/**', '.claude/todos/**', '.claude/tasks/**', '.claude/projects/**'], match: /\.(md|json)$/ },
  { id: 'claude-code.debug', agent: 'claude-code', kind: 'log', why: 'Claude Code debug logs', paths: ['.claude/debug/**'], match: /\.txt$/ },
  { id: 'claude-desktop.config', agent: 'claude-desktop', kind: 'config', why: 'Claude Desktop MCP servers', paths: ['Library/Application Support/Claude/claude_desktop_config.json', '.config/Claude/claude_desktop_config.json'] },
  { id: 'vscode.user-mcp', agent: 'vscode', kind: 'config', why: 'VS Code MCP servers (user)', paths: ['Library/Application Support/Code/User/mcp.json', '.config/Code/User/mcp.json'] },
];

export const PROJECT_LOCATIONS: LeakLocation[] = [
  { id: 'claude-code.project-settings', agent: 'claude-code', kind: 'settings', why: 'Claude Code project settings', paths: ['.claude/settings.json'] },
  { id: 'claude-code.local-settings', agent: 'claude-code', kind: 'settings', why: 'Claude Code local settings ("always allow" rules)', paths: ['.claude/settings.local.json'] },
  { id: 'mcp.project', agent: 'mcp', kind: 'config', why: 'MCP servers (project)', paths: ['.mcp.json'] },
  { id: 'cursor.project-mcp', agent: 'cursor', kind: 'config', why: 'Cursor MCP servers (project)', paths: ['.cursor/mcp.json'] },
  { id: 'vscode.project-mcp', agent: 'vscode', kind: 'config', why: 'VS Code MCP servers (project)', paths: ['.vscode/mcp.json'] },
  { id: 'codex.project-config', agent: 'codex', kind: 'config', why: 'Codex config (project)', paths: ['.codex/config.toml'] },
  { id: 'agents.instructions', agent: 'any', kind: 'other', why: 'agent instruction files', paths: ['CLAUDE.md', 'CLAUDE.local.md', 'AGENTS.md', 'GEMINI.md'] },
  { id: 'claude-code.agent-memory', agent: 'claude-code', kind: 'other', why: 'Claude Code agent memory (project)', paths: ['.claude/agent-memory/**'] },
];

/** Finds project folders agents have worked in, from a user home. */
export type ProjectDirProvider = (home: string) => string[];

export const claudeProjects: ProjectDirProvider = (home) => {
  try {
    const data = JSON.parse(fs.readFileSync(path.join(home, '.claude.json'), 'utf8')) as { projects?: Record<string, unknown> };
    return Object.keys(data.projects ?? {}).filter((p) => path.isAbsolute(p));
  } catch {
    return [];
  }
};

export const DEFAULT_PROJECT_PROVIDERS: ProjectDirProvider[] = [claudeProjects];

export interface TargetOptions {
  home: string;
  /** Include the built-in locations, transcripts and projects (default true). */
  defaults?: boolean;
  homeLocations?: LeakLocation[];
  projectLocations?: LeakLocation[];
  projectProviders?: ProjectDirProvider[];
  sources?: TranscriptSource[];
  /** Directories to walk for project agent files and .env files. */
  roots?: string[];
  /** Extra individual files or folders. */
  paths?: string[];
  /** Directories never scanned (the vault home and its backups). */
  exclude?: string[];
  /** Find .env files the agents wrote by reading their transcripts (default true). */
  agentEnvFiles?: boolean;
  /** Where ~/.config lives (default $XDG_CONFIG_HOME). */
  xdgConfigHome?: string;
}

export const ENV_NAME = /^\.env(\..+)?$|\.env$/;
const TEMPLATE = /\.(example|sample|template|dist)$/;
const SKIP_DIRS = new Set(['node_modules', '.git', 'dist', 'build', '.venv', 'venv', '__pycache__', '.next', 'target', '.cache', 'Library']);

/**
 * The folder a location's files must stay inside for clean to follow a link: the
 * base folder, or, when the location's top folder (~/.claude, ~/.codex) is itself a
 * link (an agent folder kept on another volume or in a dotfiles repo), that folder's
 * real path. The user made that link for the agent's whole folder.
 */
function withinFor(base: string, rel: string): string {
  const top = path.join(base, rel.split('/')[0] ?? '');
  try {
    if (top !== base && fs.lstatSync(top).isSymbolicLink() && fs.statSync(top).isDirectory()) return fs.realpathSync(top);
  } catch {
    /* not there */
  }
  return base;
}

export function expandLocation(base: string, loc: LeakLocation): Target[] {
  const out: Target[] = [];
  for (const rel of loc.paths) {
    const within = withinFor(base, rel);
    if (rel.endsWith('/**')) {
      const dir = path.join(base, rel.slice(0, -3));
      for (const f of walkFiles(dir, (n) => !loc.match || loc.match.test(n))) {
        if (loc.pathMatch && !loc.pathMatch.test(`/${path.relative(dir, f).split(path.sep).join('/')}`)) continue;
        out.push({ path: f, kind: loc.kind, why: loc.why, within });
      }
    } else {
      const p = path.join(base, rel);
      if (isFile(p)) out.push({ path: p, kind: loc.kind, why: loc.why, within });
    }
  }
  return out;
}

function walkRoot(root: string, locations: LeakLocation[], out: Target[], depth = 0, top = root): void {
  if (depth > 8) return;
  let entries: fs.Dirent[];
  try {
    entries = fs.readdirSync(root, { withFileTypes: true });
  } catch {
    return;
  }
  for (const loc of locations) out.push(...expandLocation(root, loc).map((t) => ({ ...t, within: top })));
  for (const e of entries) {
    const full = path.join(root, e.name);
    if (e.isDirectory()) {
      if (!SKIP_DIRS.has(e.name) && e.name !== '.claude') walkRoot(full, locations, out, depth + 1, top);
    } else if (e.isFile() && ENV_NAME.test(e.name) && !TEMPLATE.test(e.name)) {
      out.push({ path: full, kind: 'env', why: '.env file under a scanned root', within: top });
    }
  }
}

export async function discoverTargets(opts: TargetOptions): Promise<Target[]> {
  const home = opts.home;
  const sources = opts.sources ?? defaultSources;
  const projectLocations = opts.projectLocations ?? PROJECT_LOCATIONS;
  const found: Target[] = [];
  const transcripts: { file: string; source: TranscriptSource }[] = [];
  if (opts.defaults !== false) {
    for (const loc of opts.homeLocations ?? HOME_LOCATIONS) found.push(...expandLocation(home, loc));
    // Linux: XDG_CONFIG_HOME moves ~/.config. Locations under .config are also read there.
    const xdg = opts.xdgConfigHome ?? process.env.XDG_CONFIG_HOME;
    if (xdg && path.isAbsolute(xdg) && path.resolve(xdg) !== path.join(home, '.config')) {
      for (const loc of opts.homeLocations ?? HOME_LOCATIONS) {
        const inConfig = loc.paths.filter((p) => p.startsWith('.config/')).map((p) => p.slice('.config/'.length));
        if (inConfig.length > 0) found.push(...expandLocation(path.resolve(xdg), { ...loc, paths: inConfig }));
      }
    }
    for (const provider of opts.projectProviders ?? DEFAULT_PROJECT_PROVIDERS) {
      for (const dir of provider(home)) for (const loc of projectLocations) found.push(...expandLocation(dir, loc));
    }
    for (const source of sources) {
      for (const file of await source.discover(home)) {
        transcripts.push({ file, source });
        found.push({ path: file, kind: 'transcript', why: `${source.agent} transcript`, within: withinFor(home, path.relative(home, file).split(path.sep).join('/')) });
      }
    }
  }
  for (const root of opts.roots ?? []) walkRoot(path.resolve(root), projectLocations, found);
  for (const p of opts.paths ?? []) {
    const abs = path.resolve(p);
    if (fs.existsSync(abs) && fs.statSync(abs).isDirectory()) {
      for (const f of walkFiles(abs, () => true)) found.push({ path: f, kind: kindOf(f), why: 'given on the command line', within: abs });
    } else if (isFile(abs)) {
      found.push({ path: abs, kind: kindOf(abs), why: 'given on the command line' });
    }
  }
  if (opts.agentEnvFiles !== false) {
    for (const { file, source } of transcripts) {
      for await (const written of source.writtenPaths(file)) {
        const base = path.basename(written);
        if (ENV_NAME.test(base) && !TEMPLATE.test(base) && isFile(written)) found.push({ path: written, kind: 'env', why: `.env written by ${source.agent}`, within: path.dirname(written) });
      }
    }
  }
  const exclude = (opts.exclude ?? []).map((d) => path.resolve(d) + path.sep);
  const seen = new Set<string>();
  return found.filter((t) => {
    const real = path.resolve(t.path);
    if (seen.has(real) || exclude.some((d) => real.startsWith(d))) return false;
    seen.add(real);
    return true;
  });
}

export function kindOf(file: string): FileKind {
  const base = path.basename(file);
  if (ENV_NAME.test(base)) return 'env';
  if (base.endsWith('.jsonl')) return 'transcript';
  if (/history$/.test(base)) return 'history';
  if (/\.log$/.test(base)) return 'log';
  if (/^settings(\.local)?\.json$/.test(base)) return 'settings';
  if (/\.(json|toml|ya?ml)$/.test(base)) return 'config';
  return 'other';
}

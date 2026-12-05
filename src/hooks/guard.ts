// Claude Code hook: stop a literal secret before it is run, written or sent.
//
// PreToolUse: a Bash command, a file write or edit, a web fetch or an MCP tool call
// whose input contains a vault value or a high-confidence secret is denied, with a
// reason that tells the agent to refer to the key by its variable instead. That keeps
// the key out of the command Claude Code would otherwise run and out of the "always
// allow" rule it saves when the user approves a command for later.
// UserPromptSubmit: a prompt that pastes a secret is answered with a block decision,
// which Claude Code's hook interface documents as stopping the prompt before the
// model gets it. Whether Claude Code still records the blocked prompt anywhere (its
// prompt history, ~/.claude/history.jsonl) has not been verified in a real session.
// When the guard itself fails (an unreadable vault, a broken input), see guardFailure:
// a tool call is put to the user to approve, a prompt goes through with a visible
// warning. The guard is a seat belt for mistakes, not a wall: an agent can write a key
// in a form no rule matches.
import { createDetector, stringLeaves, type Hit, type KnownSecret } from '../scan/detectors.ts';

export interface HookInput {
  hook_event_name?: string;
  tool_name?: string;
  tool_input?: Record<string, unknown>;
  prompt?: string;
}

export interface GuardDecision {
  block: boolean;
  /** JSON to print on stdout for Claude Code. */
  output?: Record<string, unknown>;
  hits: Hit[];
}

function textsFor(input: HookInput): string[] {
  const ti = input.tool_input ?? {};
  switch (input.tool_name) {
    case 'Bash':
      return [String(ti.command ?? '')];
    case 'Write':
      return [String(ti.content ?? '')];
    case 'Edit':
      return [String(ti.new_string ?? '')];
    case 'MultiEdit':
      return Array.isArray(ti.edits) ? (ti.edits as { new_string?: unknown }[]).map((e) => String(e.new_string ?? '')) : [];
    case 'NotebookEdit':
      return [String(ti.new_source ?? '')];
    case 'WebFetch':
      return [String(ti.url ?? ''), String(ti.prompt ?? '')];
    default:
      // The string values themselves, not the JSON text of the input: in JSON text a line
      // break is an escape, and a token right after it would not be seen as a token.
      return stringLeaves(ti);
  }
}

function describe(hits: Hit[], known: KnownSecret[]): string {
  const vaultNames = [...new Set(hits.filter((h) => h.vault).map((h) => h.vault as string))];
  const rules = [...new Set(hits.filter((h) => !h.vault).map((h) => h.rule))];
  const parts: string[] = [];
  for (const n of vaultNames) {
    const k = known.find((x) => x.name === n);
    const base = n.split('@')[0] ?? n;
    if (n.includes('@retired') && !k?.env) parts.push(`an old, retired value of ${base} (no variable holds it any more; it should be revoked)`);
    else if (n.includes('@retired')) parts.push(`an old, retired value of ${base} (the current key is "$${k?.env}")`);
    else parts.push(`the real value of ${base} (refer to it as "$${k?.env ?? base}" instead)`);
  }
  if (rules.length > 0) parts.push(`what looks like a secret (${rules.join(', ')})`);
  return parts.join(' and ');
}

export function decide(input: HookInput, known: KnownSecret[]): GuardDecision {
  const detector = createDetector({ known, highOnly: true });
  if (input.hook_event_name === 'UserPromptSubmit') {
    const hits = (input.prompt ?? '').split('\n').flatMap((l) => detector.scan(l));
    if (hits.length === 0) return { block: false, hits };
    return {
      block: true,
      hits,
      output: {
        decision: 'block',
        reason: `keyless-agent stopped this prompt: it contains ${describe(hits, known)}. Store the key with "keyless-agent secret add NAME --host api.example.com" in your own terminal, then ask again without it.`,
      },
    };
  }
  const hits = textsFor(input).flatMap((t) => t.split('\n').flatMap((l) => detector.scan(l)));
  if (hits.length === 0) return { block: false, hits };
  return {
    block: true,
    hits,
    output: {
      hookSpecificOutput: {
        hookEventName: 'PreToolUse',
        permissionDecision: 'deny',
        permissionDecisionReason: `keyless-agent: this ${input.tool_name ?? 'tool call'} contains ${describe(hits, known)}. Write the environment variable in its place (for example "$OPENAI_API_KEY") and run the command under "keyless-agent run -- sh -c '...'": the variable holds a placeholder there, and the proxy puts the key into requests to the hosts it belongs to. If there is no variable for this key, ask the user to store it with "keyless-agent secret add" in their own terminal.`,
      },
    },
  };
}

/**
 * The hook command, by bin name. An absolute path (this Node binary, this package's
 * folder) breaks when Node is upgraded or an npx cache is pruned, and Claude Code
 * treats a hook that cannot start as a non-blocking error: the guard would stop
 * guarding without a word. It also must not put one user's home path into a settings
 * file. The bin must be on PATH (a global install); if it is not, the hook fails to
 * start, which Claude Code reports.
 */
export const GUARD_COMMAND = 'keyless-agent guard';
export const GUARD_MATCHER = 'Bash|Write|Edit|MultiEdit|NotebookEdit|WebFetch|mcp__.*';

type HookEntry = { matcher?: string; hooks?: { type?: string; command?: string }[] };

/** A hook command this package wrote, in this or an earlier form (absolute paths to its cli.js included). */
function ours(command: unknown): boolean {
  return typeof command === 'string' && /(^|[\s/"'])keyless-agent(\/dist\/cli\.js)?["']?\s+guard\s*$/.test(command.trim());
}

/** Settings with the guard hooks added, replacing any earlier keyless-agent guard entry. */
export function withGuardHooks(settings: { hooks?: Record<string, unknown> }): { hooks: Record<string, unknown> } {
  const preset: Record<string, HookEntry[]> = {
    PreToolUse: [{ matcher: GUARD_MATCHER, hooks: [{ type: 'command', command: GUARD_COMMAND }] }],
    UserPromptSubmit: [{ hooks: [{ type: 'command', command: GUARD_COMMAND }] }],
  };
  const hooks: Record<string, unknown> = { ...(settings.hooks ?? {}) };
  for (const [event, entries] of Object.entries(preset)) {
    const current = Array.isArray(hooks[event]) ? (hooks[event] as HookEntry[]) : [];
    const kept = current
      .map((e) => ({ ...e, hooks: (e.hooks ?? []).filter((h) => !ours(h.command)) }))
      .filter((e) => e.hooks.length > 0);
    hooks[event] = [...kept, ...entries];
  }
  return { ...settings, hooks };
}

/**
 * What the hook answers when it could not check (an unreadable or damaged vault, input
 * it cannot parse). Claude Code reads a hook's JSON on exit code 0:
 *  - a tool call gets permissionDecision "ask": the user sees the reason and decides.
 *    Allowing it silently would let an unchecked key through; denying it would block
 *    every tool call for as long as the error lasts;
 *  - a prompt has no "ask": it goes through, with a systemMessage the user sees, so a
 *    lasting error never blocks every prompt and never passes unnoticed.
 * An unknown event is treated as a tool call.
 */
export function guardFailure(event: string | undefined, message: string): Record<string, unknown> {
  const why = `keyless-agent could not check this for secrets (${message}).`;
  if (event === 'UserPromptSubmit') return { systemMessage: `${why} The prompt was sent unchecked.` };
  return {
    systemMessage: why,
    hookSpecificOutput: {
      hookEventName: 'PreToolUse',
      permissionDecision: 'ask',
      permissionDecisionReason: `${why} Approve it only if it holds no key.`,
    },
  };
}

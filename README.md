# keyless-agent

keyless-agent is a local tool that lets coding agents use API keys without holding them, and that finds and removes keys already written into the files agents own. It combines an encrypted vault, a sandboxed runner, a local HTTPS proxy, a leak cleaner, and git and Claude Code hooks. It ships as the `keyless-agent` npm package (version 0.1.0) with zero runtime dependencies. It runs locally without Docker or a server, and needs no account.

Coding agents write keys into files during normal work. When a user approves a command in Claude Code with "Yes, and don't ask again", Claude Code saves it verbatim in `.claude/settings.local.json` at the repository root. A command with a literal key, such as `Bash(curl -H "Authorization: Bearer ...")`, keeps the key in that file.

Claude Code's documentation also states that transcripts and history are not encrypted at rest: if a tool reads a `.env` file or a command prints a credential, the value is written to the session transcript under `~/.claude/projects/`. See [docs/leak-locations.md](docs/leak-locations.md) for the full list of locations.

## What it does

- Gateway: for scoped hosts, the proxy inserts real keys into declared positions (by default `Authorization`, `X-Api-Key`, `Api-Key`, and `X-Goog-Api-Key`) and scrubs answers, leaving other hosts untouched.
- Sandboxed `run`: with `keyless-agent run -- <command>`, the command gets placeholders in its environment instead of keys, runs inside a sandbox that keeps it out of the vault folder, and routes HTTPS through the gateway.
- Leak cleaner: `scan`, `clean`, and `restore` find keys that already leaked into agent files and replace them, keeping encrypted backups in the vault folder.
- Hooks: a git pre-commit hook refuses commits with keys, and a Claude Code hook blocks calls and prompts with literal keys.

An ESM-only library API (`import { createDetector, discoverTargets, scanTargets, Vault } from 'keyless-agent'`) ships in the package: `require()` works from Node 22.12+, TypeScript users need `@types/node`, and 0.x minor releases may change it. An agent skill ships at `skill/keyless-agent/SKILL.md`.

## Read this first

In the default mode (same-user mode), the protection holds only for an agent that was itself started under `keyless-agent run` (for example `keyless-agent run -- claude`). An agent started any other way can read the vault folder like any program of the user.

A full Claude Code session as the child of `run` was not tried. The proxy path is tested with curl, Node fetch, Python urllib, and git.

## Install and a first session

Install with `npm install -g keyless-agent` (default vault `~/.keyless-agent`). The agent skill installs with `npx skills add yashgupta-11/keyless-agent --skill keyless-agent`, or in Claude Code with `/plugin marketplace add yashgupta-11/keyless-agent` followed by `/plugin install keyless-agent@keyless-agent`; both need the `keyless-agent` command installed as above. A [pre-commit](https://pre-commit.com) hook is in `.pre-commit-hooks.yaml` (hook id `keyless-agent`); like `keyless-agent precommit`, it checks staged changes only, so `pre-commit run --all-files` with nothing staged checks nothing.

The session below ran on macOS from the packed tarball with `KEYLESS_AGENT_HOME` and `KEYLESS_AGENT_USER_HOME` pointing at throwaway folders, shown as `<home>` and `<project>`, with a key made up at run time. In a real session, `secret add` asks for the value without echo.

```console
$ keyless-agent init
Created the vault at <home>/.keyless-agent with agent "default" (may use every secret).

$ keyless-agent secret add OPENAI_API_KEY --host api.openai.com
Stored OPENAI_API_KEY for api.openai.com (headers authorization, x-api-key, api-key, x-goog-api-key). Agents see $OPENAI_API_KEY=sk-proj-keyless_openai_api_key_troo253euyuo5u6zgoko

$ keyless-agent secret list
OPENAI_API_KEY  env OPENAI_API_KEY  hosts api.openai.com  in headers authorization, x-api-key, api-key, x-goog-api-key  placeholder sk-proj-keyless_openai_api_key_troo253euyuo5u6zgoko

$ keyless-agent check https://api.openai.com/v1/models
OPENAI_API_KEY ($OPENAI_API_KEY): swapped in (headers authorization, x-api-key, api-key, x-goog-api-key)

$ keyless-agent run -- sh -c 'echo "$OPENAI_API_KEY"'
keyless-agent: agent default (local vault), 1 secret(s) behind the gateway: OPENAI_API_KEY
sk-proj-keyless_openai_api_key_troo253euyuo5u6zgoko

$ keyless-agent run -q -- sh -c 'cat "$0/master.key"' "$KEYLESS_AGENT_HOME"
cat: <home>/.keyless-agent/master.key: Operation not permitted

$ keyless-agent log --tail 2
{"time":"2026-12-05T02:55:13.723Z","event":"run-start","agent":"default","detail":"sh (sandbox: seatbelt)"}
{"time":"2026-12-05T02:55:13.737Z","event":"run-end","agent":"default","status":1}
```

These commands create the vault, add a key, list metadata, check a URL, show the child gets only the placeholder, confirm the macOS sandbox blocks `master.key` for a child of `run`, and print the log (timestamps are UTC as the log writes them). No real API was called: tests use local TLS servers.

For daily use, run `keyless-agent run -- claude`. For one command, run `keyless-agent run -- sh -c 'curl -sS https://api.openai.com/v1/models -H "Authorization: Bearer $OPENAI_API_KEY"'`. The `sh -c '...'` wrapper matters: written as `keyless-agent run -- curl ... "$OPENAI_API_KEY"`, the user's own shell expands the variable before keyless-agent starts and the request carries no key.

Rotate a key with `keyless-agent secret add NAME --replace`. It stores the new value under the same placeholder and keeps every setting not given again (env name, hosts, header, query, and path positions, `--body`), while any setting given with it replaces only that setting. The old value stays encrypted in the vault as a scrub-only entry for 30 days, so an API that stored it cannot serve it back in clear in any session, and it is never put into a request. During those 30 days, `scan`, `clean`, the pre-commit check, and the guard also look for the old value (shown as `vault:NAME@retired-1`). `clean` writes the secret's current placeholder for it while a secret of that name exists (including one removed and added again, which has a new placeholder), and a redaction marker when none does. The guard names it as an old, retired value of `NAME` and points to the current variable, or says no variable holds it when the secret is gone.

`keyless-agent secret retired` lists names and dates (never values), and `keyless-agent secret forget-retired [NAME]` removes the encrypted entry from the vault file at once. A value removed with `secret remove` is kept the same way. Cleaner backups made earlier still hold encrypted copies of the files they backed up until those backups are deleted. Revoke rotated or removed keys at their provider: keyless-agent cannot do that, and old keys keep working there until revoked.

Next, an "always allow" rule holding that key was planted in `<home>/.claude/settings.local.json`:

```console
$ keyless-agent scan
Scanned 1 files (0.0 MB): 1 findings (1 high, 0 medium, 1 vault values) in 1 files.
By rule: vault:OPENAI_API_KEY 1
By kind: settings 1 in 1 files
  <home>/.claude/settings.local.json (Claude Code user settings): 1 high, 0 medium [vault:OPENAI_API_KEY]
(exit 2)

$ keyless-agent clean
  would clean <home>/.claude/settings.local.json: 1 replacements of 1 values
Nothing changed. Run again with --yes to clean (originals are backed up, encrypted).

$ keyless-agent clean --yes
Backup 2026-12-05T02-55-14-096Z-1e14d5. Undo with: keyless-agent restore 2026-12-05T02-55-14-096Z-1e14d5
  cleaned <home>/.claude/settings.local.json: 1 replacements of 1 values

$ keyless-agent scan
Scanned 1 files (0.0 MB): 0 findings (0 high, 0 medium, 0 vault values) in 0 files.
No findings in the files and formats keyless-agent checks. This is not proof that no secret is there.
(exit 0)

$ keyless-agent hooks claude --project <project>
Wrote the keyless-agent hooks into <project>/.claude/settings.local.json (they run "keyless-agent guard": keep the bin on PATH).
```

The file holds PreToolUse (matcher `Bash|Write|Edit|MultiEdit|NotebookEdit|WebFetch|mcp__.*`) and UserPromptSubmit hooks running `"command": "keyless-agent guard"`. The key appears in none of the output and not in the cleaned file.

## Platforms and modes

| Platform or mode | Status | Reason |
| --- | --- | --- |
| macOS | Tested | The whole suite runs in CI on `macos-latest` with Node 22, 24, and 26. The sandbox is `sandbox-exec`, which Apple's man page marks deprecated, so a macOS release could change or remove it. |
| Linux | Experimental | Linux uses a bubblewrap sandbox. The suite runs in CI on `ubuntu-latest` with Node 22, 24, and 26, with bubblewrap installed and `kernel.apparmor_restrict_unprivileged_userns=0`. On Linux, macOS-only probes skip and a Linux sandbox subset runs instead. It was not verified by the maintainers on a desktop Linux. |
| Windows | Unsupported | The package installs, but every command except `--help` and `--version` refuses to run with `"Windows is unsupported"`. There is no sandbox, no key-file permission check, and no process check there. |
| Same-user mode | Tested on macOS, Experimental on Linux | This is the default mode with no setup, and its status follows the platform. |
| Broker mode | Experimental | Broker mode is implemented and tested as the same user only. The separate-user setup needs `sudo` and has not been run by the maintainers, so cross-user isolation is not verified. |

On Ubuntu 23.10 and later, AppArmor restricts unprivileged user namespaces bubblewrap needs. keyless-agent refuses to run (never falling back to no sandbox) and names the sysctl: `sudo sysctl kernel.apparmor_restrict_unprivileged_userns=0`, or an AppArmor profile granting `userns` to bwrap. This refusal path is code in `src/sandbox.ts` and was not seen on a restricted machine.

## Requirements

keyless-agent requires Node 22.13 or later, and Node children need 22.21+ or 24.5+ for `NODE_USE_ENV_PROXY`. Older Node children go direct and send only the placeholder, so the request fails and the key does not leak.

- curl, Node fetch, Python urllib, and git are tested on macOS and Linux CI.
- Clients that ignore `HTTPS_PROXY` or CA variables, and Go programs on macOS such as `gh` and `terraform` (which verify with the keychain, seen with Go 1.27), send only the placeholder and fail.
- Java, Rust (webpki roots), Bun, Ruby, and Electron apps were not tried.

The proxy handles HTTP/1.1 only: gRPC and HTTP/2-only clients fail, scoped WebSockets get 501, and there is no upstream proxy support.

## How it works

| Component | Behaviour |
| --- | --- |
| Vault | AES-256-GCM encrypts values at rest. The whole file is HMAC-checked, and editing a scope or a position makes the vault refuse to open. Two commands changing the vault at once both take effect. Values under 8 characters, or with characters outside printable ASCII, are refused at `secret add`, and no command prints a value. |
| Placeholders | Each secret gives the child a placeholder in its environment instead of the key. |
| Scoped hosts | The proxy intercepts only scoped hosts. Scope forms are exact, `*.x.com`, port, and IP (a bare IPv6 address is one address, and a port is written only as `[addr]:port`). A bare `*`, a wildcard directly under a single label, a listed two-label public suffix (`co.uk`, `com.au`, and 33 more), or a listed shared hosting domain (`github.io`, `vercel.app`, `supabase.co`, `amazonaws.com`, and 27 more) is refused. `secret add` prints for every wildcard that it covers names others may control. Removals, rotations, or narrowing apply to an open session on its next request (tested locally, not separately tested for broker). |
| Declared positions | Keys swap only into default auth headers, `--header`, `--query`, `--path-template`, or `--body`, leaving undeclared placeholders unchanged. No swap happens when the `Host` header, the request target, `X-Forwarded-Host`, `X-Original-Host`, `X-Host`, or a `Forwarded` header names another host, and two `Host` headers get 400. A header Node cannot send answers 502 and the proxy keeps running. |
| Response scrubbing | The proxy scrubs every answer from an intercepted host of every vault value (including values this agent may not use and retired values) in the status line, headers, and body, decoding `gzip`, `br`, and `deflate`. Overlapping values are replaced whole across chunks. `Range` and `If-Range` are dropped, and `HEAD` answers carry no `Content-Length`. Stream release and scrub time do not depend on vault values. The table below lists covered spellings. |
| Per-run CA and upstream TLS | Each run holds an in-memory CA trusted only through child environment variables, and the proxy itself issues leaves only for scoped hosts. Its name constraints hold for OpenSSL, BoringSSL, and Go. LibreSSL (macOS's `/usr/bin/curl` and `openssl`) matches an exact-name constraint as a text suffix, so a leaf for `xapi.example.com` passes a constraint for `api.example.com`, and no constraint form fixes that. A wildcard scope is written as `".example.com"`, which LibreSSL matches at a label boundary. The CA key never leaves the `run` process, so this matters only if that process is compromised. Upstream TLS is verified explicitly, so `NODE_TLS_REJECT_UNAUTHORIZED=0` or `NODE_OPTIONS` cannot weaken it. Extra upstream roots come only from `KEYLESS_AGENT_EXTRA_CA`. When `SSL_CERT_FILE` or `SSL_CERT_DIR` is set, the OS store is left out of upstream checks. The proxy refuses to start with a TLS key log or `NODE_DEBUG` for https. |
| Agents | Named agents have allowlists and a per-run proxy token, and callers without it get 407. `run --only` with no names (empty, blank, or only commas) is refused. |
| Process check | `run` refuses when the master key or a live or retired value is in the arguments or start-up environment of `run`, its ancestors, or (macOS) another process of the same user (the override is `--ignore-other-processes`), or when it cannot check (the override is `--no-process-check`). The check covers every spelling the response scrub knows (a Basic credential, base64 at any offset, percent, JSON, and HTML escapes, in either case), and the same matcher keeps such spellings out of the child's environment. |
| macOS sandbox (`sandbox-exec`, Tested) | The child of `run` cannot read, list, write, or clone the vault folder by any path, cannot rename a folder above it, and is kept from the other paths listed under "Protects against" (task ports and Apple events lack a dedicated test). Inside a session, `scan` runs with token formats only. |
| Audit log | `keyless-agent log` records agent, secret, host, method, and path, never values. |
| Broker mode (Experimental) | A service user owns the vault and decrypted values, so `run` holds none. The broker opens no more sessions than its limit under simultaneous requests. |

Response scrubbing and the start-up process check cover the spellings below.

| Covered spelling | Detail |
| --- | --- |
| Letter case | The value itself in either letter case. |
| Percent-encoding | Any hex case, percent-encoded again up to three more times (`%2F`, `%2f`, `%252F`, `%25252F`), each character on its own, plus `+` for a space. |
| HTML character references | Decimal and hex numeric references with leading zeros (`&#43;`, `&#x2B;`, `&#0043;`), plus named references for `&`, `<`, `>`, `"`, `'`, `/`, `+`, and `=`. |
| JSON escapes | Single and nested once (`\/`, `\"`, `\\`, and `\u` with four hex digits in either case), along with their doubly escaped forms. |
| JSON-escaped HTML references | An HTML character reference whose `&` is itself a JSON backslash-u escape. |
| Mixed spellings | Any mix of the spellings above within one value. |
| Base64 | Base64 of the value in both the standard and URL alphabets, at every byte offset, wherever it sits in the encoded bytes (a Basic credential is base64 of `user:<value>`), so a Basic credential an API stored comes back scrubbed in any later session. |

## Threat model

The attacker is the agent, or code it runs, running as the user. Root, the kernel, the OS, and the user's own terminal, when the user types into it, are trusted.

### Same-user mode

Protects against (for an agent started under `keyless-agent run`):

- A key entering model context, transcripts, settings, logs, or commits through the agent (inside `run`, the guard recognises keys by format only, so it does not stop a key of another format).
- A key sent outside its host scope or declared positions (it leaves as the placeholder).
- An API echoing a key, or a retired key, back in the covered spellings.
- The child reading the vault or master key.
- The child reading values from arguments or start-up environment of `run`, ancestors, or (macOS) another process of the same user present when `run` starts.
- The child getting code run outside the sandbox via signals, a Node debugger, LaunchServices, Apple events, the terminal, or Unix sockets.

Does not protect against:

- An agent not started under `run`: it can read the vault.
- A child writing a file the user runs outside the sandbox (shell profile, git hook, LaunchAgent, project script), which then reads the vault.
- A localhost TCP service running commands (`sshd` with user keys, Jupyter, IDE servers, or any Node program started with `--inspect`).
- Values given to a process of the same user started after `run` began (readable by the child on macOS).
- The user's other secrets (`~/.ssh`, `~/.aws`, `~/.npmrc`, keychain items via `/usr/bin/security`, and browser data).
- Direct network exits: the child can bypass the proxy, with no network enforcement yet.
- Root.

### Either mode

Does not protect against:

- A copy an API stores and serves under another host passes through a blind tunnel unscrubbed. Without `--body`, keys enter only declared positions (default auth headers are rarely stored). Use `--body` only for hosts that do not store what they are sent.
- Values transformed outside covered spellings: hex or another encoding, reversed, split across answers, hashed, encrypted, UTF-16 or UTF-32, or in an undecoded compression format.
- The longest vault value's length can be learned from the scrubber's hold. Nothing else about a value can be learned from scrubber timing.
- Only a full match changes the answer (the value becomes its placeholder, or a header whose name holds a value is dropped), and a full match needs the whole value.
- A monitoring agent loaded into `run` through `NODE_OPTIONS` `--require` or `--import` could record upstream URLs that carry a query-position value. `OPENSSL_CONF` is not checked.
- A `kill -9` of `run` leaves the child running and the session folder behind. If `run` fails while the child runs, it stops the child. This is code that was not tested by forcing a crash.
- Any method and path on a scoped host gets the key (method and path rules are not built).
- A wildcard scope sends the key to every name under it. Only a short built-in list of public suffixes and shared hosting domains is refused, not the whole Public Suffix List. Under any other domain where third parties get names, a wildcard sends the key to them.
- In broker mode, `scan`, `clean`, the pre-commit check, and the guard do not look for vault values, because the values stay with the broker and nothing answers whether a string is one. They find token formats only.
- Per-agent limits stop mistakes, not a hostile process of the same user: any process of the same user outside the sandbox can open a session for any agent name.
- A user typing their password into a prompt an agent arranged.
- Rotated or removed keys keep working at their provider until revoked. keyless-agent scrubs old values for 30 days, nothing more.

### Linux

Linux support is Experimental. For a child of `run`, bubblewrap isolates PID and IPC namespaces, starts a new session, and hides the vault and the runtime, tmux, screen, X11, Docker, and Podman sockets. Filesystem rules cannot reach abstract-namespace Unix sockets (an X11 server listens on one, so on an X11 desktop the child can reach the X server and send input to other windows, and some D-Bus buses use them) or other Unix sockets outside the hidden folders. A network namespace cannot be used because the proxy listens on loopback.

### Broker mode

Broker mode is Experimental. The kernel keeps the user's processes out of the service user's files, arguments, and memory while nothing in the user's account can act as the service user (not verified across users because setup was never run under `sudo`). It does not protect against values the user exported in the shell, because `run` holds none to compare, or against anything listed under Either mode.

### Options that weaken it

| Option | Warning |
| --- | --- |
| `--no-sandbox` | The child can read the vault folder. |
| `--allow-socket PATH` | The child can use that socket (`ssh-agent` exposes every loaded SSH identity, and `ssh` to localhost when Remote Login is on runs commands outside the sandbox). |
| `--ignore-other-processes` | The child can read the values named in those processes. |
| `--no-process-check` | Values in parent processes and other processes are not checked. |
| `--body` | Stored bodies can be served back under another host (see Either mode). Bodies over 1 MiB with `Content-Length` pass without a swap. |
| `KEYLESS_AGENT_RESOLVE`, `KEYLESS_AGENT_EXTRA_CA` | In the environment of `run` (or a shell profile), these variables let whoever set them send scoped requests to a chosen server trusted through a chosen root, intercepting every key. In same-user mode that actor could read the vault anyway, while the broker reads them only from its own service environment. |
| `KEYLESS_AGENT_MASTER_KEY` | This variable is for CI only, and `run` refuses to start while it is set. |

## Leak cleaner

`keyless-agent scan` reads Claude Code and Codex transcripts, Claude Code tool results, settings and "always allow" rules, MCP configs, shell history, macOS Terminal per-session history, agent-written `.env` files, `~/.claude.json` projects, and `~/.config` under `$XDG_CONFIG_HOME` (see [docs/leak-locations.md](docs/leak-locations.md)). It follows linked agent folders on another volume, can read gigabytes, prints paths only, and exits 2 on findings. `scan`, `clean`, the pre-commit check, and the guard also look for retired values. Scan time grows linearly with the length of a line, and lines full of nested escaped quotes do not grow faster than linearly. The guard and the pre-commit check use the same detector. A clean scan is not a verdict: it checks known formats only and says zero findings is not proof.

| Cleaner coverage | Detail |
| --- | --- |
| Values | The cleaner covers token formats and vault values (live and retired) of any printable ASCII, including `$`, a backtick, `!`, quotes, and backslashes. |
| File and record shapes | It finds keys in JSON nested and escaped up to three levels, double-quoted shell strings, single-quoted printf text after a written `\n`, JSON inside shell quoting inside JSON, one-line heredocs, and truncated records. |
| Shell quotings | It handles double quotes, single quotes (`'\''` and `'"'"'` forms), unquoted text with backslashes, and ANSI-C `$'...'` with plain and `\xHH` escapes. |
| JSON encodings | It handles JSON written plain, by Go, .NET, or PHP encoders, or with every character as a `\uXXXX` escape. |
| Replaced escaped forms | `clean` replaces JSON, doubly escaped JSON, URL, and a shell's double-quoted spellings. |
| Span mapping and split values | A key found in a decoded reading is reported and replaced at the raw span it maps back to. A value written across shell quoting is replaced with the quotes between its pieces written back after the placeholder (`'pre-AAAA'"BBBB-post"` becomes `'pre-<placeholder>'"-post"`), so every quote keeps its partner. |

`clean` previews edits. `clean --yes` prints the backup ID first, then replaces vault values with placeholders and other secrets with a redaction marker across the escaped forms above. It renames a new file over the old one (other hard links, extended attributes and ACLs keep the old content), keeps every other byte exact, such as zsh history with non-UTF-8 bytes, and keeps appended lines (two may swap order). It leaves a file unchanged when the cleaned result would no longer parse as JSON, or when a value survives replacement (reporting "a value survived replacement"), and one file that cannot be cleaned or restored does not stop the others.

Quit agents before cleaning, because an agent that holds a file's content in memory can write a key back. A key that leaked should also be rotated at its provider. `scan` and `clean` skip binary files (NUL in the first 8000 bytes, like SQLite or protobuf), and `scan` reports how many it skipped. `clean` skips open files and files changed within 2 minutes. Windows paths are not covered. For files over 512 MB, the code streams them, though cleaning was not tested at that size. `restore ID` checks the encrypted backup before restoring, refusing changed files without `--force`. In broker mode, `clean` refuses because it needs a vault of the user for its backups: to clean token formats, make a separate vault (`KEYLESS_AGENT_HOME=~/.keyless-agent-clean keyless-agent init`) and clean with that `KEYLESS_AGENT_HOME`.

## Hooks

`keyless-agent hooks claude --project DIR` writes the Claude Code hook to `DIR/.claude/settings.local.json` (not shared `settings.json`), replacing older entries and keeping unrelated hooks. `PreToolUse` and `UserPromptSubmit` run `keyless-agent guard` on `Bash`, `Write`, `Edit`, `MultiEdit`, `NotebookEdit`, `WebFetch`, MCP calls, and prompts. The guard reads tool-input strings, denies calls or blocks prompts with literal keys, and tells the user to use the variable.

| Guard context | Behaviour |
| --- | --- |
| Outside `keyless-agent run` | The guard knows common provider formats, long random values under key-like names, and the user's vault values (live and retired). The fallback when it cannot check applies outside `run` only: for a vault that exists but cannot be read, a damaged vault, or input it cannot parse, it puts tool calls to the user to approve ("ask", with the reason) and lets prompts through with a warning, never silently allowing and never blocking every call while the error lasts. |
| Inside `keyless-agent run` | The sandbox keeps the guard, like the agent, away from the vault on purpose. It knows token formats and key-like assignments only, does not recognise a vault value of another format, and checks token formats only. Nothing gives the child a way to ask whether a string is a vault value. |
| Broker mode | The guard looks for token formats only and says once that vault values are not looked for. |

When the bin is not on `PATH`, the hook cannot start, Claude Code treats that as non-blocking, and calls run unchecked, so keep the bin installed. It was tested at the hook interface (run as Claude Code runs it), not in a real Claude Code session, and whether Claude Code records blocked prompts in history was not verified.

The git pre-commit hook runs `keyless-agent precommit`. It refuses staged agent files with secrets and vault values in any staged file, allows public-by-design values (`NEXT_PUBLIC_` and similar names, Supabase anon JWTs), and applies high rules only to other `*.jsonl` files. In broker mode, it looks for token formats only and says once that vault values are not looked for. `hooks git --force` moves a hook that was there to `pre-commit.before-keyless-agent` (or the next free `.2`, `.3`), never overwrites a saved one, and prints the name. When the bin is not on `PATH`, it refuses commits, and `git commit --no-verify` bypasses it.

## Costs and known limits

- Answers from a scoped host are scrubbed in the proxy, so throughput through a scoped host is lower than a direct connection and falls as the longest vault value grows. API JSON and streamed answers are unaffected in practice, a large download through a scoped host is slow, and unscoped hosts are not affected.
- The scrubber holds 12 bytes per character of its longest pattern (base64 core of the longest value, about 4/3 its length) plus 8 (1,016 bytes for a 64-character key). A stream that pauses shows its last kilobyte or so only when it goes on or ends.
- `run` refuses while a vault value sits in the arguments or environment of another process of the same user (macOS), and when it cannot check. A process started later is not checked.
- That start-up check ignores letter case, like the response scrub, so a stored value that is an ordinary word or name (a folder name, a password made of words) can match `PATH` or another variable and make `run` refuse to start. keyless-agent is meant for random API keys, and such a value should be removed from the vault (`keyless-agent secret remove NAME`) and kept elsewhere.
- Hosts added to a secret need a new session, and removals and rotations apply to open sessions on their next request.
- After a rotation or removal, the old value is scrubbed, and looked for by `scan`, `clean`, the pre-commit check, and the guard, for 30 days. Revoke the old key at its provider. Cleaner backups made earlier keep encrypted copies until they are deleted.
- `scripts/real-world-scan.ts` prints user file paths, so do not paste its output into issues.

## Stability

In 0.x, a change that breaks the command line, the library API, or a file format on disk bumps the minor version (0.1 to 0.2) and is listed under "Breaking" in [CHANGELOG.md](CHANGELOG.md). Fixes bump the patch.

## Development

```console
$ npm ci --ignore-scripts
$ npm run build
$ npm run typecheck
$ npm test
$ npm run check
```

`npm run check` runs typecheck then tests. macOS runs the full suite, while Linux runs a subset (macOS-only probes skip). Tests use throwaway vaults (`KEYLESS_AGENT_HOME` and `KEYLESS_AGENT_USER_HOME` pointed at throwaway folders) and never contain key-shaped literals: build fake values at run time. See [CONTRIBUTING.md](CONTRIBUTING.md), [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) (Contributor Covenant), and [SECURITY.md](SECURITY.md).

## Licence

keyless-agent is licensed under Apache-2.0 (see [LICENSE](LICENSE) and [NOTICE](NOTICE)). The repository is at https://github.com/yashgupta-11/keyless-agent.


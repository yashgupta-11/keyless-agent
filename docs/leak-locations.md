# Leak locations: where coding agents and their tools keep secrets in plain text

Researched 2026-12-04. This file maps the places on disk where coding agents, MCP clients and the tools around them store secrets as plain text, with the evidence for each. No secret value was read for this research: paths marked as observed on a macOS install were checked by listing file and folder names only. GitHub counts are counts of files, never values.

## How to read this

- Each entry gives: tool, paths (macOS / Linux / Windows), format, the fields where secrets land, how they get there, whether the file is commonly committed, the safe rewrite (env var or keychain form the tool already understands), and sources.
- "Source says" facts carry a link. Lines marked **(inference)** are not from a vendor source; lines marked **(unverified)** come from a third-party page or from file names observed on a macOS install, not from the vendor.
- Paths use `~` for the home folder. On Windows `~` means `%USERPROFILE%`. `<VSC>` is the VS Code family user folder: macOS `~/Library/Application Support/Code/User`, Linux `~/.config/Code/User`, Windows `%APPDATA%\Code\User` (swap `Code` for `Cursor`, `Windsurf`, `Code - Insiders`, `VSCodium` for forks).

### Covered by `keyless-agent scan` today

This list is the only statement of scanner coverage in this file; entries below describe the locations, not the scanner.

- Under the user's home: Claude Code user settings (`~/.claude/settings.json`, `~/.claude/settings.local.json`), `~/.claude.json`, `~/.codex/config.toml`, `~/.cursor/mcp.json`, `~/.gemini/settings.json`, shell history (`~/.zsh_history`, `~/.bash_history`, `~/.local/share/fish/fish_history`), `~/.claude/history.jsonl`, `~/.claude/paste-cache/`, `~/.claude/file-history/`, `~/.claude/backups/.claude.json*`, `~/.claude/shell-snapshots/`, Claude Code notes (`.md` and `.json` under `~/.claude/plans/`, `todos/`, `tasks/`, `projects/`), `~/.claude/debug/*.txt`, Claude Desktop `claude_desktop_config.json` (macOS and Linux paths), VS Code user `mcp.json` (macOS and Linux paths).
- Transcripts: Claude Code (`~/.claude/projects/**/*.jsonl`, subagents included) and Codex (`~/.codex/sessions/`, `~/.codex/archived_sessions/`, `~/.codex/history.jsonl`).
- In every project listed in `~/.claude.json`, and under any folder given with `--root`: `.claude/settings.json`, `.claude/settings.local.json`, `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `.codex/config.toml`, `CLAUDE.md`, `CLAUDE.local.md`, `AGENTS.md`, `GEMINI.md`, `.claude/agent-memory/`.
- `.env` files: those under a `--root` folder, and those an agent wrote according to its Claude Code or Codex transcripts.
- Not covered: binary stores (SQLite, protobuf, heap snapshots, crash dumps), Windows paths, and every other location in this file. `keyless-agent clean` rewrites only UTF-8 text files.

### GitHub code search counts: method and limits

Counts come from the GitHub REST code search (`gh api search/code`, `total_count` only), run 2026-12-04. That index covers default branches only, skips large files, and matches tokens, not regexes, so:
- A count is "public files of that name containing the term", not "files with a live secret". Placeholders such as `ghp_xxx` or `YOUR_API_KEY` match too, and so do env references such as `${API_KEY}`.
- Prefix searches such as `"ghp_"` or `"sk-ant-api03"` show the shape exists in committed files, not how many are live.
- Deleted or force-pushed history, forks and non-default branches are not counted. The vendor studies below (GitGuardian, Apiiro) scan the commit stream and are the better measure of real leaks.

## The headline evidence (what outside research already measured)

| Study | Date | Finding |
| --- | --- | --- |
| GitGuardian, "Claude Code settings.local.json Secrets: 17 months of exposure on GitHub, & Docker Hub" | 2026-11-09 | `.claude/settings.local.json`: 71,525 occurrences, 31,088 distinct secrets, 23,276 repos, 5,343 valid at detection. `.claude/settings.json`: 8,271 distinct, 1,283 valid. `CLAUDE.md`: 6,155 distinct, 2,537 valid. `.claude/.credentials.json`: 1,366 tokens in 371 repos. `.codex/auth.json`: 1,064 tokens in 536 repos. Docker Hub: 613 distinct, 99 valid. About 50% of placed secrets were in `Bash(curl ...)` rules, 15% in env prefixes (`PGPASSWORD=`, `DATABASE_URL=`), 5% `export`, 4% database CLIs, 1% `WebFetch(url:https://user:pass@...)` and `Read(/path/with/token)`. None sat in deny rules. |
| Apiiro | 2026-11-05 | 104,185 public copies of `.claude/settings.local.json` in 103,617 repos; 1,122 held a real secret (1,379 distinct). Wider scan: 2,539 real secrets in 1,994 repos, mostly in files written by AI coding agents. |
| Lakera (Check Point) | 2026-04-22 | About 46,500 npm packages scanned; 428 shipped `.claude/settings.local.json`; 33 files in 30 packages held live credentials (about one in thirteen). Neither `.npmignore` defaults nor `files` exclude `.claude/`. |
| GitGuardian, State of Secrets Sprawl 2026 | 2026-03-17 | 24,008 unique secrets in MCP-related config files on public GitHub, 2,117 valid. "Popular MCP setup guides often recommend putting API keys directly into configuration files." Claude Code-assisted commits leak at 3.2% against a 1.5% baseline. |

GitGuardian reported (https://blog.gitguardian.com/claude-code-settings-local-json-secrets-docker-hub/) that Anthropic said Claude Code had not historically scrubbed secrets, that secret scanning and auto mode were being prototyped, and that the file is gitignored when Claude Code creates it. No fix had shipped as of these articles. Claude Code's own docs (claude-directory page, https://code.claude.com/docs/en/claude-directory) now say: "Transcripts and history are not encrypted at rest... If a tool reads a `.env` file or a command prints a credential, that value is written to `projects/<project>/<session>.jsonl`."

---

## A. Permission allowlists and approved-command caches

These are the highest-yield files: one click writes the whole command, secret included, and the file often sits inside the repo.

### A1. Claude Code project and user settings
- Paths: `<repo>/.claude/settings.local.json` (written on "Yes, and don't ask again"), `<repo>/.claude/settings.json`, `~/.claude/settings.json`, managed `managed-settings.json` (macOS `/Library/Application Support/ClaudeCode/`, Linux `/etc/claude-code/`, Windows `C:\Program Files\ClaudeCode\`). Same relative paths on all three OSes; `CLAUDE_CONFIG_DIR` moves the home ones.
- Format: strict JSON.
- Secret fields: `permissions.allow[]` strings such as `Bash(curl -H "Authorization: Bearer ...")`, `Bash(PGPASSWORD=... psql ...)`, `Bash(export KEY=...)`, `WebFetch(url:https://user:pass@...)`, `Read(/path/with/token)`; `env{}` values (`ANTHROPIC_AUTH_TOKEN`, `ANTHROPIC_API_KEY`, gateway keys); `apiKeyHelper` and hook `command` strings when they inline a key.
- How: the agent runs a command with a literal secret, the user approves "don't ask again", Claude Code saves the command verbatim. Since v2.1.211 the local file is written at the repo root, and Claude Code adds `**/.claude/settings.local.json` to the global git excludes the first time it writes it. In VS Code the approval card can write to the shared `settings.json` instead.
- Committed: very often (studies above). GitHub search: 88,320 public `.claude/settings.local.json` with `permissions`; 3,552 contain `Bash(export`; 1,120 contain `Bash(curl` plus `Authorization`; 846 contain `PGPASSWORD`; 677 contain `postgresql://`; 944 contain `sk-`; 469 contain `API_KEY=`; 58 contain `ghp_`. `.claude/settings.json`: 372 contain `ANTHROPIC_AUTH_TOKEN`, 239 contain `ANTHROPIC_API_KEY`.
- Safe rewrite: for an allow rule, drop the literal and narrow to a prefix rule (`Bash(curl https://api.x.com/*)`) or delete the rule; for `env`, remove the literal and supply the variable from the process environment, or use `apiKeyHelper` (a script that prints the key, e.g. `security find-generic-password -w ...`). Claude Code reads `ANTHROPIC_API_KEY`, `ANTHROPIC_AUTH_TOKEN` and `CLAUDE_CODE_OAUTH_TOKEN` from the process environment.
- Sources: code.claude.com/docs/en/settings; blog.gitguardian.com/claude-code-settings-local-json-secrets-docker-hub/.

### A2. Codex CLI execpolicy rules
- Paths: `~/.codex/rules/default.rules` (user layer; `CODEX_HOME` moves it; Windows `%USERPROFILE%\.codex\rules\default.rules`), `<repo>/.codex/rules/*.rules` (project, loaded only when trusted), team config layers.
- Format: Starlark, one `prefix_rule(pattern=[...], decision="allow"|"prompt"|"forbidden", ...)` per rule.
- Secret fields: string literals inside `pattern=[...]`, also `match=[...]` example commands.
- How: "When you add a command to the allow list in the TUI, Codex writes to the user layer at `~/.codex/rules/default.rules`." Smart approvals can also propose a `prefix_rule` built from the escalated command. If the agent ran `curl -H "Authorization: Bearer sk-..."` and the user accepts the proposed prefix, the token can end up in the pattern **(inference: same mechanism as Claude Code; not measured by any study)**.
- Committed: the user file lives in the home folder, so rarely; project `.codex/rules` is meant to be committed. GitHub: 481 public `.codex/**/default.rules` files with `prefix_rule`.
- Safe rewrite: shorten the pattern to the tokens before the secret (prefix rules match leading tokens, so `["curl", "https://api.x.com"]` stays useful); never keep a literal after `-H`, `-u`, `--password`.
- Sources: learn.chatgpt.com/docs/agent-configuration/rules (formerly developers.openai.com/codex/rules).

### A3. Gemini CLI / Antigravity CLI permission rules
- Paths: Antigravity CLI `~/.gemini/antigravity-cli/settings.json` (mode 0600, "plain JSON format"); legacy Gemini CLI `~/.gemini/settings.json` and `<repo>/.gemini/settings.json` (`tools.allowed`, `tools.core`); Gemini CLI system settings (macOS `/Library/Application Support/GeminiCli/settings.json`, Linux `/etc/gemini-cli/settings.json`, Windows `C:\ProgramData\gemini-cli\settings.json`) **(unverified for 2026 builds)**. Windows home equivalents under `%USERPROFILE%\.gemini\`.
- Format: JSON.
- Secret fields: `permissions.allow|ask|deny[]` with rules like `command(git status)`; legacy `tools.allowed[]` shell prefixes.
- How: "choosing to always allow or deny an action at a permission prompt writes to `settings.json`" (Antigravity settings doc). Gemini CLI was replaced by Antigravity CLI on 2026-06-18 per the Gemini CLI docs banner, but the old files stay on disk.
- Committed: project `.gemini/settings.json` often (2,764 public files with `mcpServers`; 181 contain `API_KEY`; 113 contain `tools` and `allowed`). The Antigravity CLI user file is in the home folder.
- Safe rewrite: as A1, cut the rule to the command prefix.
- Sources: antigravity.google/docs/settings; geminicli.com/docs/tools/mcp-server/.

### A4. GitHub Copilot in VS Code: terminal and URL auto-approve
- Paths: `<VSC>/settings.json` (user) and `<repo>/.vscode/settings.json` (workspace). Remote and Agent Host sessions keep their own approvals.
- Format: JSONC.
- Secret fields: keys of `chat.tools.terminal.autoApprove` (command string or `/regex/` mapped to true/false); keys of `chat.tools.urls.autoApprove` (URLs, which can carry `?api_key=` or `user:pass@`).
- How: "Always Allow" on a terminal prompt "updates chat.tools.terminal.autoApprove"; the Local harness can save the rule to User or Workspace settings; "Always Allow Fetching" writes to `chat.tools.urls.autoApprove`.
- Committed: workspace `.vscode/settings.json` is commonly committed. GitHub: 9,520 public `.vscode/settings.json` contain `chat.tools.terminal.autoApprove`. No study has measured secrets in them yet **(inference: same leak shape as Claude Code, smaller volume because VS Code rules are usually command prefixes)**.
- Safe rewrite: replace the full command key with its prefix as a regex (`"/^curl https:\\/\\/api\\.x\\.com\\//": true`) or remove it.
- Sources: code.visualstudio.com/docs/agents/approvals (page dated 2026-12-02).

### A5. Cursor CLI permissions
- Paths: `~/.cursor/cli-config.json` (Windows `%USERPROFILE%\.cursor\cli-config.json`), `<repo>/.cursor/cli.json`.
- Format: JSON, `permissions.allow[]` / `deny[]` with `Shell(commandBase)`, `Read(...)`, `Write(...)`, `Mcp(...)`, `WebFetch(...)`.
- Secret fields: mostly safe because `Shell(...)` keeps only the first token ("the commandBase is the first token in the command line"); `Read(path)` and `WebFetch(url)` can still carry a token in a path or URL.
- How: "Always allow" writes to the global file even when the project has a `cli.json` (Cursor forum, confirmed by staff).
- Committed: GitHub 185 public `.cursor/cli.json` with `permissions`; 20 public `.cursor/cli-config.json`.
- Sources: cursor.com/docs/cli/reference/permissions; forum.cursor.com thread "Permission allowlist written to global config".

### A6. GitHub Copilot CLI permissions
- Paths: `~/.copilot/permissions-config.json` ("saved tool and directory permission decisions, organized by project location"); `COPILOT_HOME` moves it; Windows `$HOME\.copilot\`.
- Format: JSON. Secret fields: approved shell tool patterns **(field names unverified)**.
- How: approving a tool for later runs. Committed: home folder, rarely.
- Sources: docs.github.com/en/copilot/reference/copilot-cli-reference/cli-config-dir-reference.

### A7. Other agents with saved approvals (lower volume)
- Amp: `~/.config/amp/settings.json` and `<repo>/.amp/settings.json`, `amp.commands.allowlist` **(key name unverified; docs confirm the files)**. GitHub: 198 public `.amp/settings.json` with `amp.mcpServers`.
- Kiro: `autoApprove` lists tool names only (no arguments), so low risk; `~/.kiro/settings/cli.json` holds `kiroAgent.mcpApprovedEnvVars` (names, not values).
- Antigravity IDE and app: terminal allowlist and project permissions exist, storage path not documented (antigravity.google/docs/settings).
- Cline / Roo Code: auto-approve is a set of toggles plus `allowedCommands` prefixes in VS Code global state (inside `state.vscdb`, see C) **(unverified)**.

---

## B. MCP client configs (keys in `env`, `headers`, `args` and URLs)

Common shape for all of these: `mcpServers.<name>.env.<VAR>` for stdio servers, `headers.Authorization` (or `X-API-Key`) for HTTP servers, and sometimes the key in `args` (`--api-key=...`), in the URL query (`?apiKey=`) or in a connection string (`postgresql://user:pass@host/db`). GitGuardian found Postgres connection strings to be 14% of MCP-config leaks.

How they get there:
- The server's README tells people to paste the key. GitHub's own MCP server README uses a literal `"<YOUR_TOKEN>"` for the from-source install and notes "Some applications (like Windsurf) require hardcoded tokens in config files" (its other install paths use VS Code `${input:...}` prompts).
- `claude mcp add -e KEY=value`, `--header "Authorization: Bearer ..."`, `gemini mcp add -e API_KEY=123` write the literal into the config.
- One-click "Add to Cursor" style deep links and registry installers embed the value.
- The agent edits the file itself when the user says "set up the X MCP server" and hands it the key in chat (the key then also sits in the transcript, section C).

### B1. Claude Code `.mcp.json` (project) and `~/.claude.json` (user and local scope)
- Paths: `<repo>/.mcp.json`; `~/.claude.json` (top-level `mcpServers` for user scope, `projects["<abs path>"].mcpServers` for local scope); backups `~/.claude/backups/.claude.json.*` (five newest kept, each a full copy, so a cleaned secret survives there). Windows `%USERPROFILE%\.claude.json`. Plugins: `.mcp.json` inside `~/.claude/plugins/...`.
- Format: JSON.
- Secret fields: `env`, `headers`, `args`, `url`, `command`. `headersHelper` is a command, not a secret.
- How: `claude mcp add --env AIRTABLE_API_KEY=YOUR_KEY ...` and `--header "Authorization: Bearer your-token"` (doc examples). "Claude Code automatically creates or updates" `.mcp.json` for project scope, and the docs say "Check `.mcp.json` into version control".
- Committed: `.mcp.json` by design. GitHub: 89,088 public `.mcp.json`; 5,784 contain `API_KEY`; 4,568 contain `Authorization` and `Bearer`; 607 contain `postgresql://`; token prefixes: `ghp_` 114, `github_pat_` 56, `AIza` 27, `sk-or-v1` 15, `xoxb-` 13, `sk-ant-api03` 10, `AKIA` 10, `sk-proj-` 8. For contrast, 16,480 contain `${` (env references, so many users already use the safe form; this token search is loose and likely over-counts).
- Safe rewrite: `${VAR}` and `${VAR:-default}` expand in `command`, `args`, `env`, `url`, `headers`. Credential variables such as `ANTHROPIC_API_KEY` are read as empty in remote `url`/`headers`. Unset vars stay as literal `${VAR}` text, so a rewrite to `${VAR}` works only where the variable is set in the environment Claude Code starts from. For a dynamic token use `headersHelper`.
- Sources: code.claude.com/docs/en/mcp; code.claude.com/docs/en/claude-directory.

### B2. Claude Desktop
- Paths: macOS `~/Library/Application Support/Claude/claude_desktop_config.json`; Windows `%APPDATA%\Claude\claude_desktop_config.json`; Linux `~/.config/Claude/claude_desktop_config.json` (the MCP docs now list a Linux build).
- Format: JSON, `mcpServers.<name>.{command,args,env}`.
- Secret fields: `env`, `args`.
- How: every MCP quickstart from 2024 to 2026 starts by editing this file; READMEs paste keys into `env`.
- Committed: through dotfiles repos and repos that share an MCP setup. GitHub: 4,264 public files with `mcpServers`; 706 contain `API_KEY`; 71 contain `postgresql://`; 44 contain `ghp_`.
- Safe rewrite: Claude Desktop does **not** document `${VAR}` expansion in this file **(inference from the docs; test before rewriting)**. Options: (a) move the server to a desktop extension (MCPB) whose `user_config` field has `"sensitive": true`, which Claude Desktop stores "using the operating system's secure storage (Keychain on macOS, Credential Manager on Windows)" and injects via `${user_config.api_key}`; (b) wrap the server: `"command": "keyless-agent", "args": ["run", "--", "npx", ...]` with a placeholder in `env` **(untested with Claude Desktop)**.
- Related: `~/Library/Application Support/Claude/Claude Extensions Settings/` holds extension settings; sensitive fields go to the keychain, non-sensitive stay in JSON **(inference; an extension that does not mark its key sensitive leaves it in plain JSON)**.
- Sources: modelcontextprotocol.io/docs/develop/connect-local-servers; anthropic.com/engineering/desktop-extensions; support.claude.com/en/articles/10949351.

### B3. Cursor
- Paths: `~/.cursor/mcp.json` (Windows `%USERPROFILE%\.cursor\mcp.json`), `<repo>/.cursor/mcp.json`.
- Format: JSON, `mcpServers` with `env`, `headers`, `envFile`, `auth` (`CLIENT_ID`, `CLIENT_SECRET`).
- How: README paste, "Add to Cursor" install links, agent edits.
- Committed: project file commonly. GitHub: 7,392 public `.cursor/mcp.json`; 714 contain `API_KEY`; 171 contain `postgresql://`; `AIza` 26, `sk-ant-api03` 22, `ghp_` 17, `github_pat_` 16, `sk-proj-` 13.
- Safe rewrite: `${env:NAME}` in `command`, `args`, `env`, `url`, `headers`; `envFile` (stdio only) for a gitignored file. Docs: "Use environment variables for secrets, never hardcode them." Note: cursor.com/docs/context/mcp now redirects to docs.grok.com ("Grok Build"), which still documents the `.cursor/` paths.
- Sources: docs.grok.com/build/agents-window/mcp.

### B4. VS Code and GitHub Copilot (editor)
- Paths: `<repo>/.vscode/mcp.json`; user `<VSC>/mcp.json` (per profile: `<VSC>/profiles/<id>/mcp.json`); remote user config on the remote host. Legacy: an `mcp` block inside `settings.json`. Copilot portable configs: `<repo>/.github/mcp.json` and `.mcp.json` (also read by Copilot CLI).
- Format: JSONC, top-level `servers` and `inputs`.
- Secret fields: `env`, `headers`, `args`.
- How: users skip the `inputs` prompt and paste the literal; MCP gallery installs.
- Committed: `.vscode/mcp.json` commonly. GitHub: 17,072 public `.vscode/mcp.json`; 1,158 contain `API_KEY`. `.github/mcp.json` with `mcpServers`: 499.
- Safe rewrite: `${input:id}` with a `promptString` input and `"password": true` ("The value is then securely stored for subsequent use", in VS Code secret storage); `${env:NAME}`; `envFile`. Portable Copilot files: "Don't store literal credentials in shared files."
- Sources: code.visualstudio.com/docs/copilot/reference/mcp-configuration.

### B5. Windsurf, now Devin Desktop
- Paths: Windsurf `~/.codeium/windsurf/mcp_config.json` (Next: `~/.codeium/windsurf-next/mcp_config.json`; one docs page says `~/.codeium/mcp_config.json`); Windows `%USERPROFILE%\.codeium\windsurf\mcp_config.json`. Devin Desktop (docs.windsurf.com now redirects to docs.devin.ai): `~/.config/devin/mcp_config.json`, `<repo>/.devin/mcp_config.json` (committed by design), `<repo>/.devin/mcp_config.local.json` (gitignored).
- Format: JSON, `mcpServers` with `env`, `headers`, `serverUrl`.
- How: GitHub's MCP README says Windsurf "require[s] hardcoded tokens"; that was true for older builds.
- Committed: GitHub 11 public Windsurf `mcp_config.json` with `API_KEY`; 85 public `.devin/mcp_config.json`; 1,420 public `mcp_config.json` with `mcpServers` and `serverUrl` (Windsurf and Antigravity shape).
- Safe rewrite: `${env:VAR}` in `command`, `args`, `env`, `serverUrl`, `url`, `headers`.
- Sources: docs.devin.ai/desktop/cascade/mcp; docs.devin.ai/windsurf/plugins/cascade/mcp.

### B6. Cline (VS Code extension and CLI)
- Paths: extension `<VSC>/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json`; CLI `~/.cline/data/settings/cline_mcp_settings.json` (`CLINE_DIR`, `CLINE_DATA_DIR` move it; Windows `%USERPROFILE%\.cline\data\...`).
- Secret fields: `mcpServers.<name>.env`, `headers`, `args`.
- Committed: rarely (outside the repo). GitHub: 326 public files.
- Safe rewrite: no documented env expansion **(unverified)**. Wrapping the server command with `keyless-agent run --` and a placeholder in `env` is one option **(untested with Cline)**.
- Sources: docs.cline.bot/cline-cli/configuration.

### B7. Roo Code (and Kilo Code fork)
- Paths: `<VSC>/globalStorage/rooveterinaryinc.roo-cline/settings/mcp_settings.json` (some versions `cline_mcp_settings.json`); project `<repo>/.roo/mcp.json`. Kilo Code uses `kilocode.kilo-code` in the same place **(unverified)**.
- Committed: `.roo/mcp.json` often. GitHub: 631 public `.roo/mcp.json`.
- Safe rewrite: `${env:VARIABLE_NAME}` (docs.roocode.com, using-mcp-in-roo).

### B8. Continue
- Paths: `~/.continue/config.yaml` (Windows `%USERPROFILE%\.continue\config.yaml`), legacy `~/.continue/config.json`; project `<repo>/.continue/mcpServers/*.yaml`, `<repo>/.continue/models/*.yaml`; secrets files `~/.continue/.env` and the workspace `.env`.
- Secret fields: `models[].apiKey`, `mcpServers[].env`, `requestOptions.headers`; the `.env` files themselves.
- Committed: GitHub 272 public `.continue/config.yaml` with `apiKey`; 110 with `mcpServers`; 8 public `.continue/.env`.
- Safe rewrite: `${{ secrets.NAME }}` resolved from `~/.continue/.env` or the workspace `.env` (so the secret moves to a dotenv file, which then also needs guarding), or Hub secrets via `inputs`.
- Sources: docs.continue.dev/customize/deep-dives/configuration; docs.continue.dev/reference; docs.continue.dev/customize/deep-dives/mcp.

### B9. Zed
- Paths: macOS and Linux `~/.config/zed/settings.json` (`$XDG_CONFIG_HOME/zed`), Windows `%APPDATA%\Zed\settings.json`; project `<repo>/.zed/settings.json`.
- Secret fields: `context_servers.<name>.env`, `context_servers.<name>.headers` (doc example `"Authorization": "Bearer <token>"`), extension `settings` blocks (the GitHub extension asks for a PAT in its setup modal).
- LLM provider keys: stored in the system keychain, not in settings.json; env vars take precedence.
- Committed: GitHub 284 public `.zed/settings.json` with `context_servers`.
- Safe rewrite: no env expansion documented for `context_servers` **(unverified)**. Wrapping the server command with `keyless-agent run --` and a placeholder in `env` is one option **(untested with Zed)**.
- Sources: zed.dev/docs/ai/mcp; zed.dev/docs/ai/use-api-access.

### B10. Gemini CLI (legacy) and Antigravity CLI / IDE
- Paths: legacy `~/.gemini/settings.json` and `<repo>/.gemini/settings.json` (`mcpServers`); Antigravity global `~/.gemini/config/mcp_config.json` (observed on a macOS install), workspace `<repo>/.agents/mcp_config.json`; Antigravity IDE `~/.gemini/antigravity/mcp_config.json` (third-party); generated copies under `~/.gemini/antigravity-cli/mcp/` ("Dynamically generated", so stale copies can keep a cleaned secret). Windows under `%USERPROFILE%\.gemini\`.
- Secret fields: `env`, `headers`, `httpUrl` / `serverUrl`.
- How: `gemini mcp add -e API_KEY=123 ...` (doc example).
- Committed: GitHub 2,764 public `.gemini/settings.json` with `mcpServers`, 181 with `API_KEY`; 2,172 public `.agents/mcp_config.json`.
- Safe rewrite: legacy Gemini CLI expands `$VAR` / `${VAR}` (and `%VAR%` on Windows); unset resolves to empty string. It also redacts `*TOKEN*`, `*KEY*`, `*SECRET*` and similar from the inherited env, except variables listed in a server's `env`. Antigravity: syntax not documented on the migration page **(unverified)**.
- Sources: geminicli.com/docs/tools/mcp-server/; antigravity.google/docs/cli/gcli-migration; antigravity.google/docs/settings.

### B11. Codex config.toml
- Paths: `~/.codex/config.toml` and profiles `~/.codex/<name>.config.toml` (`CODEX_HOME`; Windows `%USERPROFILE%\.codex\`); project `<repo>/.codex/config.toml`.
- Format: TOML. Secret fields: `[mcp_servers.<id>].env`, `http_headers`, `args`; `[model_providers.<id>].http_headers`; `shell_environment_policy.set` (explicit values injected into every command). `env_key` holds a name, not a value.
- Committed: GitHub 7,312 public `.codex/config.toml` with `mcp_servers`; 542 with `API_KEY`; 319 with `http_headers`; 327 mention `bearer_token` (most likely the safe `bearer_token_env_var`).
- Safe rewrite: Codex has first-class env forms: `env_vars = ["NAME"]` (pass-through), `bearer_token_env_var = "NAME"`, `env_http_headers = { "X-Api-Key" = "NAME" }`. A literal `http_headers` entry maps one to one onto `env_http_headers`.
- Sources: learn.chatgpt.com/docs/config-file/config-reference.

### B12. OpenCode
- Paths: `~/.config/opencode/opencode.json` or `.jsonc` (Windows: same XDG path under `%USERPROFILE%` **(unverified)**); project `opencode.json(c)` or `.opencode/opencode.json(c)`; managed `/Library/Application Support/opencode`, `/etc/opencode`, `%ProgramData%\opencode`.
- Secret fields: `mcp.servers.<name>.environment`, `headers`, `oauth.client_secret`; provider `apiKey`.
- Committed: GitHub 18,528 public `opencode.json` mentioning `mcp`; 4,616 with `apiKey`; 1,450 with `Bearer`.
- Safe rewrite: `{env:NAME}` and `{file:path}` inside JSON strings. Docs: "Store secrets in environment variables rather than in the file."
- Sources: opencode.ai/docs/config/; opencode.ai/docs/mcp-servers/.

### B13. Other MCP clients
- GitHub Copilot CLI: `~/.copilot/mcp-config.json`, plus project `.mcp.json` / `.github/mcp.json`; expands `$VAR`, `${VAR}`, `${VAR:-default}`; fallback secret stores `~/.copilot/mcp-secrets/` and `~/.copilot/mcp-oauth-config/` are plain files "when keychain-backed storage is unavailable" (Linux without a keyring, containers).
- Kiro: `~/.kiro/settings/mcp.json`, `<repo>/.kiro/settings/mcp.json`; `${VARIABLE_NAME}` expansion gated by an approved-vars list. GitHub: 162 public `.kiro/settings/mcp.json` with `API_KEY`.
- Amp: `amp.mcpServers` in `~/.config/amp/settings.json` and `.amp/settings.json`.
- Goose: `extensions.<name>.envs` in `~/.config/goose/config.yaml` (Windows `%APPDATA%\Block\goose\config\config.yaml`) **(field name unverified)**.
- JetBrains AI Assistant and Junie, Visual Studio, Xcode, Eclipse: MCP JSON in IDE settings (the GitHub MCP README lists each); not mapped here.

---

## C. Transcripts, prompt history, paste caches and file snapshots

Any secret the user pastes, the agent prints, or a tool reads (`cat .env`) lands here. These are not meant to be committed, but they get committed when people version a home folder or dotfiles, and they are the main target for local malware.

| Tool | Path (macOS / Linux; Windows under `%USERPROFILE%` unless noted) | Format | Notes |
| --- | --- | --- | --- |
| Claude Code | `~/.claude/projects/<project>/<session>.jsonl`, `.../<session>/subagents/*.jsonl`, `.../<session>/tool-results/*` | JSONL | Full session records. Also holds the system prompt and loaded CLAUDE.md. Swept after `cleanupPeriodDays` (default 30). |
| Claude Code | `~/.claude/history.jsonl` | JSONL | Every typed prompt, including `!` shell commands. Never swept (except under HIPAA config). GitHub: 140 public copies. |
| Claude Code | `~/.claude/paste-cache/*.txt` | text | "Contents of large pastes": a pasted `.env` lands here whole. |
| Claude Code | `~/.claude/file-history/<session>/` | raw file copies | Pre-edit snapshots of files Claude changed, so an edited `.env` or config keeps its old secret here. Up to 100 checkpoints. |
| Claude Code | `~/.claude/plans/`, `~/.claude/tasks/`, `~/.claude/todos/` (legacy), `~/.claude/usage-data/`, `~/.claude/feedback/drafts/`, `~/.claude/projects/*/memory/*.md`, `<repo>/.claude/agent-memory/` | md / JSON | Agent-written notes can quote a secret. `.claude/agent-memory/` is meant to be committed. |
| Claude Code | `~/.claude/backups/.claude.json.*` | JSON | Copies of `~/.claude.json`, so MCP `env` keys survive a clean of the main file. |
| Claude Code | `*.heapsnapshot` from `/heapdump` | V8 heap | "Contains the full conversation and any credentials the process held"; not swept. |
| Claude Code | scratchpad `/private/tmp/claude-<uid>/<project>/<session>/scratchpad/`; images under `CLAUDE_CODE_TMPDIR` | any | Temp, cleared on reboot. |
| Claude Desktop / Cowork | `~/Library/Application Support/Claude/claude-code-sessions/` **(observed on a macOS install; contents unverified)** | JSONL | Desktop-run Claude Code sessions are kept at any age unless `desktopSessionCleanupPeriodDays` is set. |
| Codex | `~/.codex/sessions/YYYY/MM/DD/rollout-*.jsonl`, `~/.codex/archived_sessions/` | JSONL | Full session records. |
| Codex | `~/.codex/history.jsonl` | JSONL | Typed prompts; `history.persistence = "none"` turns it off; `history.max_bytes` caps it. |
| Codex | `~/.codex/memories/`, `memories_1.sqlite`, `attachments/`, `dictation-history/` **(observed on a macOS install)** | SQLite / files | Memories are opt-in (`features.memories`). |
| Gemini CLI | `~/.gemini/tmp/<project-hash>/chats/*.json`, `logs.json` **(unverified)** | JSON | Prompt log and saved chats. |
| Antigravity CLI / IDE | `~/.gemini/antigravity-cli/conversations/`, `brain/`, `conversation_summaries.db`; same under `~/.gemini/antigravity/` **(names observed on a macOS install)** | protobuf / SQLite | Binary formats: reading them needs string extraction, and a text rewrite of protobuf in place breaks its length-prefixed encoding **(inference)**. |
| Cursor | `<Cursor User>/globalStorage/state.vscdb` (table `cursorDiskKV`, keys `composerData:*`, `bubbleId:*`), `workspaceStorage/<hash>/state.vscdb` | SQLite | Every agent chat and tool output. Can reach tens of GB. Edit only with Cursor closed. |
| Cursor CLI | `~/.cursor/chats/` **(unverified)** | SQLite | |
| Cline | `<VSC>/globalStorage/saoudrizwan.claude-dev/tasks/<id>/api_conversation_history.json`, `ui_messages.json`; CLI `~/.cline/data/sessions/`, `db/sessions.db` | JSON / SQLite | Full API payloads. |
| Roo / Kilo | same layout under their globalStorage ids | JSON | |
| Continue | `~/.continue/sessions/*.json` **(unverified)** | JSON | |
| Copilot CLI | `~/.copilot/session-state/<id>/events.jsonl`, `command-history-state/`, `session-store.db` | JSONL / SQLite | |
| VS Code Copilot Chat | `<VSC>/workspaceStorage/<hash>/chatSessions/*.json`, `state.vscdb` **(unverified)** | JSON / SQLite | |
| OpenCode | `~/.local/share/opencode/storage/` (v1 JSON) or SQLite (v2) **(unverified)** | JSON / SQLite | |
| Aider | `<repo>/.aider.chat.history.md`, `<repo>/.aider.input.history`, `<repo>/.aider.llm.history` | markdown / text | **Inside the repo.** Aider offers to add `.aider*` to `.gitignore` on first run (third-party sources), yet GitHub shows 5,608 public `.aider.chat.history.md` and 417 `.aider.input.history`. |
| Goose | `~/.local/share/goose/sessions/` **(unverified)** | JSONL / SQLite | |

Safe rewrite for all of C: replace the value with a placeholder or a redaction marker, keep the file structure valid (one JSON object per line, same SQLite row). No tool reads secrets back from these files, so redaction does not break the agent.

---

## D. Logs and debug dumps

| Tool | Path | What leaks |
| --- | --- | --- |
| Claude Desktop | macOS `~/Library/Logs/Claude/mcp.log`, `mcp-server-<NAME>.log`; Windows `%APPDATA%\Claude\logs\`; Linux `~/.config/Claude/logs/` | stderr of every MCP server ("these files are not limited to errors"), which often prints its config, auth errors with the key, or request URLs with `?api_key=`. |
| Claude Code | `~/.claude/debug/<session>.txt` and `debug/latest` (when `--debug` or `/debug`) | Request and MCP traffic logs. |
| Codex | `~/.codex/log/codex-tui.log` (opt-in), `~/.codex/log/codex-login.log`, `~/.codex/logs_2.sqlite` **(observed on a macOS install)** | TUI and login traces. |
| Copilot CLI | `~/.copilot/logs/process-<ts>-<pid>.log` | Session process log. |
| Cline CLI | `~/.cline/data/logs/cline.log` | |
| Antigravity CLI | `~/.gemini/antigravity-cli/cli.log`, `log/`, `crashes/` | |
| OpenCode | `~/.local/share/opencode/log/` | |
| VS Code family | `<VSC>/../logs/<date>/window*/exthost/` (MCP output channels) **(unverified)** | MCP server stderr. |
| Any Electron agent | `Crashpad/` dumps | Memory snapshots can hold keys (binary). |

Safe rewrite: redact in place, or move the log to the Trash since logs are disposable. Rotated logs (`.1`, `.gz`) need the same treatment.

---

## E. Agents' own credential files

These hold the agent's login, not a third-party key. Wiping one logs the user out; the keychain or env forms in the last column keep the login without a plain file.

| Tool | Path | Format and field | Keychain or env alternative |
| --- | --- | --- | --- |
| Claude Code | Linux `~/.claude/.credentials.json` (0600); Windows `%USERPROFILE%\.claude\.credentials.json`; macOS only as a fallback when the Keychain write fails (SSH sessions) | JSON, OAuth tokens or API key | macOS Keychain by default; `ANTHROPIC_API_KEY`, `CLAUDE_CODE_OAUTH_TOKEN`, `apiKeyHelper`. GitHub: 21 public `.claude/.credentials.json` (GitGuardian commit stream: 1,366 tokens in 371 repos). |
| Anthropic CLI profiles | `~/.config/anthropic/configs/`, `credentials/` (Windows `%APPDATA%\Anthropic`) | JSON | `ant auth login` profiles; OAuth. |
| Codex | `~/.codex/auth.json` | JSON: `OPENAI_API_KEY`, `tokens` (id, access, refresh) | `cli_auth_credentials_store = "keyring"`; a community test found `file` is the default and `auto` falls back to the file silently. GitHub: 61 public `.codex/auth.json` (GitGuardian: 1,064 tokens in 536 repos). |
| Codex MCP OAuth | a file under `~/.codex/` when `mcp_oauth_credentials_store = "file"` **(file name unverified)** | JSON | `keyring`. |
| Gemini CLI | `~/.gemini/oauth_creds.json`, `~/.gemini/mcp-oauth-tokens.json`, `~/.gemini/google_accounts.json` | JSON | Antigravity migrates tokens to the OS keyring. GitHub: 9 public `.gemini/oauth_creds.json`. |
| Gemini CLI | `~/.gemini/.env`, `<repo>/.gemini/.env` (searched upward, then `~/.env`) | dotenv: `GEMINI_API_KEY`, `GOOGLE_API_KEY` | Shell env or keychain. GitHub: 117 public `.gemini/.env`. |
| OpenCode | `~/.local/share/opencode/auth.json` (legacy; v2 moves credentials to SQLite) | JSON `{provider: {type: "api", key}}` | Env vars take precedence over stored credentials. |
| Cline CLI | `~/.cline/data/settings/providers.json` | JSON, provider API keys | The VS Code extension uses SecretStorage (keychain-backed). |
| Copilot CLI | `~/.copilot/config.json` (auth data), `mcp-oauth-config/`, `mcp-secrets/` (fallbacks) | JSON | OS keychain when available. |
| Goose | `~/.config/goose/secrets.yaml` when `GOOSE_DISABLE_KEYRING` is set | YAML "in plain text" | OS keyring by default. |
| Amp | `~/.local/share/amp/secrets.json` **(unverified)** | JSON | `AMP_API_KEY`. |
| Aider | `~/.aider.conf.yml`, `<repo>/.aider.conf.yml`, `<repo>/.env` | YAML `api-key`, `openai-api-key`, `anthropic-api-key`; dotenv | Shell env. |
| Continue | `~/.continue/.env` | dotenv | |
| VS Code family on Linux without a keyring | SecretStorage falls back to `--password-store=basic` (weak obfuscation in `state.vscdb`) **(inference)** | SQLite | gnome-keyring or KWallet. |
| Claude Code IDE bridge | `~/.claude/ide/<port>.lock` | JSON `authToken` for the local IDE WebSocket **(unverified)** | Short-lived. |

---

## F. Terminal and shell integrations

| Location | Path | Notes |
| --- | --- | --- |
| zsh | `~/.zsh_history` (or `$HISTFILE`), `~/.zsh_sessions/*.history` (macOS Terminal per-session) | Agents' Bash tools usually run non-interactive shells that write no history, but the user's own `export KEY=...` and `curl -H` lines do. GitHub: 568 public `.zsh_history`. |
| bash | `~/.bash_history` | GitHub: 836 public `.bash_history` containing `export`. |
| fish | `~/.local/share/fish/fish_history` | YAML-like. |
| PowerShell (PSReadLine) | Windows `%APPDATA%\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt`; macOS/Linux `~/.local/share/powershell/PSReadLine/ConsoleHost_history.txt` | Skips lines containing `password`, `asplaintext`, `token` (newer builds also `key`, `secret`, per a third-party source), so some key assignments may still be written depending on version. |
| Atuin | `~/.local/share/atuin/history.db` | SQLite; default-on `secrets_filter` for common providers, going forward only; `atuin history prune` removes old matches. |
| Claude Code shell snapshots | `~/.claude/shell-snapshots/snapshot-*.sh` | Aliases, functions and shell options captured from the user's rc files. A function or alias with an inline token is copied here. Not touched by `claude purge`. |
| Claude Code session env | `~/.claude/session-env/<session>/` | "Per-session environment metadata" **(contents unverified)**. |
| Antigravity persistent terminals | `~/.gemini/antigravity-cli/persistent_terminals/`, `~/.gemini/antigravity/persistent_terminals/` | Terminal state of agent-run shells **(contents unverified)**. |
| Shell rc files | `~/.zshrc`, `~/.zprofile`, `~/.bashrc`, `~/.bash_profile`, `~/.config/fish/config.fish`, PowerShell `$PROFILE` | Agents commonly append `export OPENAI_API_KEY=...` when told "set my key". Rewrite to a keychain lookup: macOS `export X="$(security find-generic-password -s X -w)"`, Linux `secret-tool lookup service X`. |
| Warp | macOS `~/Library/Group Containers/2BBY89MBSN.dev.warp/Library/Application Support/dev.warp.Warp-Stable/warp.sqlite` **(unverified)** | Command blocks with output; Warp's agent and MCP config. |
| VS Code terminal | persistent terminal buffers in `state.vscdb` **(unverified)** | |
| tmux scrollback | resurrect files such as `~/.local/share/tmux/resurrect/*.txt` when the plugin is used | Pane contents. |

---

## G. `.env` and config files agents commonly write

Agents write these when asked to "set up" a project or a CLI. An agent's own transcript records which of these files it wrote; files with no such record may hold values the user put there on purpose.

| File | Secret fields | Committed? | Safe alternative |
| --- | --- | --- | --- |
| `.env`, `.env.local`, `.env.development`, `.env.production` | every value | `.env` is usually ignored; a filled-in `.env.example` or `.env.production` slips through | `keyless-agent` placeholders, with the app started under `keyless-agent run --`; dotenvx or varlock for encrypted env. |
| `docker-compose.yml` / `compose.yaml` | `environment:` values, `POSTGRES_PASSWORD` | yes | `env_file:` or `${VAR}` interpolation. |
| `wrangler.toml` / `wrangler.jsonc` | `[vars]` values | yes | `wrangler secret put`; `.dev.vars` (ignored). |
| `~/.npmrc`, `<repo>/.npmrc` | `//registry.npmjs.org/:_authToken=` | project file yes | `_authToken=${NPM_TOKEN}` (npm expands env vars in `.npmrc`). |
| `~/.pypirc` | `password` | rarely | keyring backend. |
| `~/.netrc`, `~/.git-credentials` | `password` | no | `credential.helper osxkeychain` / `libsecret` / `manager`. |
| `~/.docker/config.json` | `auths.<registry>.auth` (base64) | no | `credsStore: "osxkeychain"` / `desktop`. |
| `~/.config/gh/hosts.yml` | `oauth_token` (only with `--insecure-storage` or no keyring) | no | gh keyring default. |
| `~/.aws/credentials`, `~/.kube/config` | `aws_secret_access_key`, tokens, client keys | no | SSO, `credential_process`, exec plugins. |
| `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `.cursor/rules/*.mdc`, `.github/copilot-instructions.md` | agents and users write keys as "context" | yes, by design | Remove; refer to the env var name. GitGuardian: 6,155 distinct secrets in public `CLAUDE.md`, 2,537 valid. |
| Agent-written scripts in `scratch/`, `scripts/`, notebooks | inline keys from the chat | often | Read from env. |

---

## H. Safe rewrite cheat sheet (what each tool understands instead of a literal)

| Tool / file | Env var form | Keychain or helper form |
| --- | --- | --- |
| Claude Code `.mcp.json`, `~/.claude.json` | `${VAR}`, `${VAR:-default}` in command, args, env, url, headers | `headersHelper` command; `apiKeyHelper` for Claude's own key; macOS Keychain for login |
| Claude Code settings `env` | none (values are literal) | process environment; `apiKeyHelper` |
| Claude Desktop config | none documented | MCPB extension with `"sensitive": true` (Keychain / Credential Manager); `keyless-agent run` wrapper **(untested)** |
| Cursor `mcp.json` | `${env:NAME}`, `envFile` | none documented |
| VS Code / Copilot `mcp.json` | `${env:NAME}`, `envFile` | `${input:id}` with `"password": true` (secret storage) |
| Windsurf / Devin | `${env:VAR}` | none documented |
| Roo Code | `${env:VAR}` | none documented |
| Cline | none documented | extension SecretStorage for provider keys only |
| Continue | `${{ secrets.NAME }}` from `.env` files | Hub secrets |
| Zed | none documented for context servers | Keychain for LLM keys |
| Gemini CLI | `$VAR`, `${VAR}`, `%VAR%` | OS keyring (Antigravity) |
| Codex | `env_vars`, `bearer_token_env_var`, `env_http_headers`, `env_key` | `keyring` stores for login and MCP OAuth |
| OpenCode | `{env:NAME}`, `{file:path}` | OAuth via `opencode mcp` auth |
| Copilot CLI | `$VAR`, `${VAR}`, `${VAR:-default}` | Keychain, with plain-file fallback |
| Kiro | `${VAR}` with approved-vars list | none documented |
| Goose | env vars first | OS keyring by default |

### Implications for cleaning tools (inference)

1. A rewrite the tool already understands (an env reference) keeps the agent working; a redaction marker in a config file breaks the server that needed the value. Files with no env syntax (Claude Desktop, Cline, Zed) have no documented in-file alternative to a literal.
2. Backups and copies defeat a clean: `~/.claude/backups/`, `file-history/`, `paste-cache/`, generated `~/.gemini/antigravity-cli/mcp/`, rotated logs, system backups and git history. A secret already pushed or copied off the machine needs rotating, not only removing.
3. Binary stores (`state.vscdb`, `*.sqlite`, protobuf `.pb`, Crashpad) are safe to scan read-only; a write needs the owning app closed, and only SQLite text columns can be rewritten without re-encoding.
4. An allow-rule rewrite keeps the rule useful when it cuts to the prefix before the secret (Claude Code `Bash(curl https://api.x.com:*)`, Codex `prefix_rule` tokens, VS Code key regex).
5. Own-login files (section E) are better reported than rewritten.
6. Where sources disagree on a path (see "Where sources disagree"), checking every candidate avoids a miss.

---

## I. Ranking by how many people each location likely exposes

Ranking weighs (a) users of the tool, (b) whether the file sits inside the repo and gets committed, (c) measured public leaks, (d) how often secrets land there by default. This ranking weighs the evidence above and is not a measurement. Exposure to local malware is a separate axis: every location in C to F is readable by any process running as the user.

1. **Claude Code `.claude/settings.local.json` and `.claude/settings.json` allow rules and `env`** (A1). 31,088 distinct public secrets, 5,343 valid (GitGuardian); written on one click; inside the repo; also shipped in npm and Docker images.
2. **Claude Code transcripts, `history.jsonl`, `paste-cache`, `file-history`, `backups/`** (C). Every Claude Code user; secrets land there by default whenever a key is pasted or a `.env` is read; local, rarely committed.
3. **Project MCP configs: `.mcp.json`, `.vscode/mcp.json`, `.cursor/mcp.json`, `.agents/mcp_config.json`, `.gemini/settings.json`, `.roo/mcp.json`, `.devin/mcp_config.json`, `.github/mcp.json`, `opencode.json`, `.codex/config.toml`** (B). 24,008 public MCP-config secrets (GitGuardian 2026); 89k `.mcp.json`, 18k `opencode.json`, 17k `.vscode/mcp.json`, 7k each `.cursor/mcp.json` and `.codex/config.toml`, thousands containing `API_KEY` or `Bearer`; READMEs tell people to paste keys.
4. **User MCP configs: `~/.claude.json`, `claude_desktop_config.json`, `~/.cursor/mcp.json`, VS Code user `mcp.json`, Windsurf `mcp_config.json`, Cline and Roo settings, `~/.codex/config.toml`, `~/.config/opencode/opencode.json`, Zed `settings.json`, `~/.gemini/config/mcp_config.json`** (B). Present for nearly every MCP user, often with literal keys; leak publicly through dotfiles repos (`claude_desktop_config.json`: 706 public with `API_KEY`).
5. **`CLAUDE.md` / `AGENTS.md` and other instruction files** (G). 6,155 distinct public secrets in `CLAUDE.md` alone; committed by design.
6. **Shell history and rc files** (F). Universal; users and agents put keys there; leaks via dotfiles repos and is among the first files infostealers read (MITRE T1552.003).
7. **Cursor `state.vscdb` and other IDE agent chat stores** (C). Very large user base; every pasted key and tool output; local only.
8. **`.env` family and project config files agents write** (G). Huge volume, and general secret scanners already cover them; the agent-specific part is the set of files an agent's transcripts show it wrote.
9. **Agents' own credential files** (E): `~/.codex/auth.json` (plain file by default per one test), `~/.claude/.credentials.json` on Linux and Windows, `~/.gemini/oauth_creds.json`, `~/.gemini/.env`, OpenCode `auth.json`, Cline CLI `providers.json`. Every Linux and Windows user of these tools; public leaks in the low thousands (GitGuardian: 1,064 Codex tokens, 1,366 Claude tokens).
10. **Codex `default.rules`, VS Code `chat.tools.terminal.autoApprove`, Gemini and Antigravity `permissions`, Cursor `cli.json`** (A2 to A5). Same leak shape as item 1, newer and not yet measured; 9,520 public `.vscode/settings.json` with terminal auto-approve rules.
11. **Aider history files inside repos** (C). Smaller user base, but the files sit in the repo: 5,608 public `.aider.chat.history.md`.
12. **Agent logs and debug dumps** (D). Claude Desktop `mcp-server-*.log` is the biggest; local only.
13. **Long tail**: Copilot CLI fallbacks, Goose `secrets.yaml`, Amp, Kiro, Warp, Atuin, tmux scrollback, Crashpad dumps.

---

## GitHub code search counts (2026-12-04, files not values)

All rows: `gh api search/code` `total_count`. See the method section for limits.

| Query | Public files |
| --- | --- |
| `filename:.mcp.json mcpServers` | 89,088 |
| `filename:.mcp.json "${"` (env references; loose token match) | 16,480 |
| `filename:.mcp.json API_KEY` | 5,784 |
| `filename:.mcp.json Authorization Bearer` | 4,568 |
| `filename:.mcp.json postgresql://` | 607 |
| `filename:.mcp.json "ghp_"` / `"github_pat_"` / `"AIza"` / `"sk-or-v1"` / `"xoxb-"` / `"sk-ant-api03"` / `"AKIA"` / `"sk-proj-"` | 114 / 56 / 27 / 15 / 13 / 10 / 10 / 8 |
| `filename:mcp.json path:.cursor mcpServers` | 7,392 |
| `filename:mcp.json path:.cursor API_KEY` | 714 |
| `filename:mcp.json path:.cursor postgresql://` | 171 |
| `filename:mcp.json path:.cursor "AIza"` / `"sk-ant-api03"` / `"ghp_"` / `"github_pat_"` / `"sk-proj-"` | 26 / 22 / 17 / 16 / 13 |
| `filename:mcp.json path:.vscode servers` | 17,072 |
| `filename:mcp.json path:.vscode API_KEY` | 1,158 |
| `filename:mcp.json path:.github mcpServers` | 499 |
| `filename:mcp.json path:.roo mcpServers` | 631 |
| `filename:mcp_settings.json path:.roo API_KEY` | 0 |
| `filename:mcp_config.json path:.agents` | 2,172 |
| `filename:mcp_config.json path:.devin` | 85 |
| `filename:mcp_config.json mcpServers serverUrl` | 1,420 |
| `filename:mcp_config.json windsurf API_KEY` | 11 |
| `filename:claude_desktop_config.json mcpServers` | 4,264 |
| `filename:claude_desktop_config.json API_KEY` | 706 |
| `filename:claude_desktop_config.json postgresql://` | 71 |
| `filename:claude_desktop_config.json "ghp_"` | 44 |
| `filename:settings.local.json path:.claude permissions` | 88,320 |
| `filename:settings.local.json path:.claude "Bash(export"` | 3,552 |
| `filename:settings.local.json path:.claude "Bash(curl" Authorization` | 1,120 |
| `filename:settings.local.json path:.claude "sk-"` | 944 |
| `filename:settings.local.json path:.claude PGPASSWORD` | 846 |
| `filename:settings.local.json path:.claude postgresql://` | 677 |
| `filename:settings.local.json path:.claude "API_KEY="` | 469 |
| `filename:settings.local.json path:.claude "ghp_"` | 58 |
| `filename:settings.json path:.claude ANTHROPIC_AUTH_TOKEN` | 372 |
| `filename:settings.json path:.claude "ANTHROPIC_API_KEY"` | 239 |
| `filename:settings.json path:.gemini mcpServers` | 2,764 |
| `filename:settings.json path:.gemini API_KEY` | 181 |
| `filename:settings.json path:.gemini tools allowed` | 113 |
| `filename:.env path:.gemini` | 117 |
| `filename:config.toml path:.codex mcp_servers` | 7,312 |
| `filename:config.toml path:.codex API_KEY` | 542 |
| `filename:config.toml path:.codex bearer_token` | 327 |
| `filename:config.toml path:.codex http_headers` | 319 |
| `filename:default.rules path:.codex prefix_rule` | 481 |
| `filename:settings.json path:.vscode chat.tools.terminal.autoApprove` | 9,520 |
| `filename:settings.json path:.amp amp.mcpServers` | 198 |
| `filename:settings.json path:.zed context_servers` | 284 |
| `filename:opencode.json mcp` | 18,528 |
| `filename:opencode.json apiKey` | 4,616 |
| `filename:opencode.json Bearer` | 1,450 |
| `filename:cline_mcp_settings.json mcpServers` | 326 |
| `filename:config.yaml path:.continue apiKey` | 272 |
| `filename:config.yaml path:.continue mcpServers` | 110 |
| `filename:.env path:.continue` | 8 |
| `filename:mcp.json path:.kiro API_KEY` | 162 |
| `filename:cli.json path:.cursor permissions` | 185 |
| `filename:cli-config.json path:.cursor permissions` | 20 |
| `filename:.aider.chat.history.md` | 5,608 |
| `filename:.aider.input.history` | 417 |
| `filename:history.jsonl path:.claude` | 140 |
| `filename:auth.json path:.codex` | 61 |
| `filename:.credentials.json path:.claude` | 21 |
| `filename:oauth_creds.json path:.gemini` | 9 |
| `filename:.zsh_history` | 568 |
| `filename:.bash_history export` | 836 |

---

## Sources (newest first; all read 2026-12-04)

- VS Code, Manage approvals and permissions (dated 2026-12-02): https://code.visualstudio.com/docs/agents/approvals
- InfoWorld / CSO, "Claude Code's don't ask again button has a secrets-spilling problem" (2026-11-11): https://www.infoworld.com/article/4247344/claude-codes-dont-ask-again-button-has-a-secrets-spilling-problem.html
- GitGuardian, Claude Code settings.local.json secrets on GitHub and Docker Hub (2026-11-09): https://blog.gitguardian.com/claude-code-settings-local-json-secrets-docker-hub/
- Apiiro findings as reported (2026-11-05/06): https://infoq.com/news/2026/11/claude-code-leaking-secrets and https://runtimewire.com/article/claude-code-dont-ask-again-secrets-public-github-settings-files
- Lakera / Check Point, Claude Code settings in npm packages (2026-04-22), as reported: https://nhimg.org/articles/claude-code-leaks-api-keys-through-published-package-files/ and https://itbrief.co.uk/story/claude-code-can-leak-secrets-in-public-npm-packages
- GitGuardian, State of Secrets Sprawl 2026 (2026-03-17): https://blog.gitguardian.com/the-state-of-secrets-sprawl-2026/
- Claude Code docs (undated, current): settings https://code.claude.com/docs/en/settings ; .claude directory and application data https://code.claude.com/docs/en/claude-directory ; MCP https://code.claude.com/docs/en/mcp ; authentication https://code.claude.com/docs/en/authentication
- MCP docs, Connect to local servers (Claude Desktop paths and logs): https://modelcontextprotocol.io/docs/develop/connect-local-servers
- Anthropic, Desktop extensions (`sensitive` user_config): https://www.anthropic.com/engineering/desktop-extensions ; https://support.claude.com/en/articles/10949351
- Codex config reference: https://learn.chatgpt.com/docs/config-file/config-reference ; Codex rules: https://learn.chatgpt.com/docs/agent-configuration/rules ; Codex auth: https://developers.openai.com/codex/auth ; classmethod write-up on auth.json and keyring: https://dev.classmethod.jp/articles/codex-cli-credentials-store-keyring/
- Cursor MCP (now served as Grok Build docs): https://docs.grok.com/build/agents-window/mcp ; Cursor CLI permissions: https://cursor.com/docs/cli/reference/permissions ; forum on allowlist location: https://forum.cursor.com/t/cli-permission-allowlist-written-to-global-config-instead-of-project-level-cursor-cli-json/160343
- VS Code MCP configuration reference: https://code.visualstudio.com/docs/copilot/reference/mcp-configuration
- Devin Desktop (formerly Windsurf) MCP: https://docs.devin.ai/desktop/cascade/mcp ; https://docs.devin.ai/windsurf/plugins/cascade/mcp
- Gemini CLI MCP: https://geminicli.com/docs/tools/mcp-server/ ; Antigravity settings: https://antigravity.google/docs/settings ; Antigravity migration: https://antigravity.google/docs/cli/gcli-migration
- OpenCode config: https://opencode.ai/docs/config/ ; OpenCode MCP: https://opencode.ai/docs/mcp-servers/ ; providers: https://opencode.ai/docs/cli/providers/
- Cline CLI configuration: https://docs.cline.bot/cline-cli/configuration ; Cline task history: https://docs.cline.bot/troubleshooting/task-history-recovery
- Roo Code MCP: https://docs.roocode.com/features/mcp/using-mcp-in-roo
- Continue: https://docs.continue.dev/customize/deep-dives/configuration ; https://docs.continue.dev/reference ; https://docs.continue.dev/customize/deep-dives/mcp
- Zed MCP: https://zed.dev/docs/ai/mcp ; Zed API keys: https://zed.dev/docs/ai/use-api-access
- GitHub Copilot CLI config directory: https://docs.github.com/en/copilot/reference/copilot-cli-reference/cli-config-dir-reference
- Amp settings: https://ampcode.com/docs/cli/settings ; Kiro MCP: https://kiro.dev/docs/mcp/configuration/ ; https://kiro.dev/docs/mcp/security/
- Goose config and secrets: https://block.github.io/goose/docs/guides/config-files
- Aider: https://aider.chat/docs/config/api-keys.html ; https://aider.chat/docs/config/aider_conf.html
- GitHub MCP server README (install guides with `<YOUR_TOKEN>`): https://github.com/github/github-mcp-server
- PSReadLine: https://learn.microsoft.com/en-us/powershell/module/psreadline/about/about_psreadline ; Atuin secrets filter: https://blog.atuin.sh/release-v17/ ; https://docs.atuin.sh/main/guide/excluding-commands/
- Cursor chat storage (community): https://forum.cursor.com/t/update-wiped-agent-chat-history-cursordiskkv-agents-window-empty-restore-crashes/168900
- MITRE ATT&CK T1552.003 Unsecured Credentials: Shell History: https://attack.mitre.org/techniques/T1552/003/

## Where sources disagree

- Windsurf MCP path: `~/.codeium/windsurf/mcp_config.json` (most sources, Devin discovery) against `~/.codeium/mcp_config.json` (one Windsurf docs page). Both paths are worth checking.
- Antigravity global MCP path: `~/.gemini/config/mcp_config.json` (Google migration guide, settings doc, and observed on a macOS install) against `~/.gemini/antigravity-cli/mcp_config.json` (Arm guide). Both are worth checking, plus `~/.gemini/antigravity/mcp_config.json`.
- Roo Code global file name: `mcp_settings.json` against `cline_mcp_settings.json` in some versions. Both are worth checking.
- Copilot CLI trusted folders and settings: `config.json` (older docs) against `settings.json` (current reference).
- Codex credential default: the visible docs list `file | keyring | auto | ephemeral` without the default; a 2026 community test found `file`.
- OpenCode credentials: legacy `auth.json` against the v2 SQLite store.
- Gemini CLI `.env` search order differs between two doc versions.
- Settings-file leak counts: Apiiro (1,379 distinct, default-branch snapshot) against GitGuardian (31,088 distinct, full commit stream since January 2025). They measure different things and agree on the mechanism.
- Lakera's date: one summary placed a related GitGuardian study in November 2025; GitGuardian's own post is dated 2026-11-09.

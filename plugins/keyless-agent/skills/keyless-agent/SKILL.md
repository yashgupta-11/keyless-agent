---
name: keyless-agent
description: Use API keys, tokens and passwords through keyless-agent without ever seeing them. Read before any command or code that calls an API needing a key (curl, git over HTTPS, SDKs, CLIs), when a key seems missing, when a command was blocked for containing a secret, when something fails inside a keyless-agent sandbox, or when asked to find or clean leaked keys in agent files.
---

# keyless-agent

The user keeps their keys in keyless-agent's vault. Your environment holds placeholders in place of keys. When a command runs under `keyless-agent run`, a local proxy puts the real key into requests to the hosts that key belongs to, in the request positions the user declared for it, and replaces the key with its placeholder in every answer from those hosts.

The protection holds when you yourself were started under `keyless-agent run` (for example `keyless-agent run -- claude`). If you were not (`KEYLESS_AGENT_SESSION` is not `1`), your own process can read the vault folder; tell the user that starting the agent under `keyless-agent run` is what keeps keys from it, and do not read that folder.

## Calling an API

1. Inside a session (`KEYLESS_AGENT_SESSION=1`), run the command as usual. Otherwise wrap it. Variables must be expanded inside the wrapped command, where they hold placeholders, so wrap shell syntax in `sh -c '...'`:

       keyless-agent run -- sh -c 'curl -sS https://api.openai.com/v1/models -H "Authorization: Bearer $OPENAI_API_KEY"'
       keyless-agent run -- python3 scripts/sync.py
       keyless-agent run -- npm test

   Written as `keyless-agent run -- curl ... "$OPENAI_API_KEY"`, your own shell expands the variable before keyless-agent starts, and the request goes out without a key.
2. `keyless-agent secret list` shows each key's variable, hosts, positions and placeholder. Values are never shown, to anyone. `keyless-agent check https://host/path` tells you whether a key would be added for that URL, and where.
3. Put the variable where the API expects the key. By default that is the `Authorization` header (Bearer or Basic, as in `curl -u`), `X-Api-Key`, `Api-Key` or `X-Goog-Api-Key`. A key the user declared for a query parameter (`?key=`), a path (`/bot<token>/`) or a request body works there too; `secret list` says which.

A placeholder anywhere else (another header, another query field, a body, a host outside the key's scope) is sent as the placeholder and is useless there. A 401 usually means the key is not scoped to that host, not declared for that position, or not allowed for your agent name (`--agent`). Tell the user which, and what to declare (for example `keyless-agent secret add NAME --replace --query key`, which adds that position and keeps the key's other settings); do not work around it.

## Inside the sandbox

`keyless-agent run` runs the command in a sandbox. On macOS (tested): the vault folder cannot be read or moved, `ps`, `sudo` and `open` do not start, and Unix sockets other than name resolution are refused: Docker, tmux and ssh-agent among them. On Linux (experimental, not verified by the maintainers) the vault folder is hidden and other processes are not visible, but the rules differ. If a task needs a socket (git over SSH needs ssh-agent), say so to the user; they can allow it with `--allow-socket PATH`.

Vault commands (`secret add`, `agent`, `clean`, `log`) do not work inside the sandbox; they say so. Ask the user to run them in their own terminal.

## Rules

- A key reaches you only as a placeholder. When one is missing, ask the user to store it in their own terminal with `keyless-agent secret add NAME --host api.example.com`, which reads it without echo. If the user starts to paste a key into the chat, ask them to stop and store it that way instead.
- Commands, files, `.env` files, settings and commits name the variable, not a key.
- Do not read the vault, the environment or arguments of other processes, or a key sent back in another form, and do not put a placeholder into a field an API stores or returns. Each of these is what this tool exists to stop; if a task seems to need one, stop and ask.

## If a command was blocked

The keyless-agent hook denies a tool call that contains a literal secret, so that it does not run and is not saved in an "always allow" rule. Inside `keyless-agent run` the hook cannot read the vault either, so there it recognises keys by their format only; a key of another format is not stopped, which is one more reason never to write one. Rewrite the call to use the environment variable under `keyless-agent run`. If the blocked value was not a secret (a false positive), say so to the user and let them decide.

If `keyless-agent run` refuses to start because a real value is in the arguments or environment of a process, tell the user which process and secret it named; they remove the value from where it is set. Do not unset it and retry: the process that started you may still hold it.

## Leaked keys

- `keyless-agent scan` reports secrets in agent-owned files (Claude Code and Codex transcripts, settings and their "always allow" rules, MCP configs, shell history, .env files an agent wrote) by file, rule and fingerprint (line and column with `--details`). It never prints a value. Exit code 2 means it found something. A clean scan does not mean there is no secret: it finds the formats it knows.
- `keyless-agent clean` shows what it would change; `keyless-agent clean --yes` replaces vault values with placeholders and other secrets with a redaction marker, after an encrypted backup (`keyless-agent restore ID` undoes it). Cleaning rewrites the user's files: run it only when the user asks, with their agents quit.
- A key that leaked should also be rotated at its provider. Say so; rotation is the user's call.

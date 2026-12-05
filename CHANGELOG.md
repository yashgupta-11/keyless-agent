# Changelog

All notable changes to keyless-agent are listed here. While the version is 0.x, a
change that breaks the command line, the library API or a file format on disk bumps
the minor version (0.1 to 0.2) and is listed under "Breaking"; fixes bump the patch.

## 0.1.0 (unreleased)

First release.

- Vault: secrets encrypted at rest (AES-256-GCM) with their name, hosts, placeholder
  and request positions bound in; the whole file checked with an HMAC; changes taken
  under a lock.
- Proxy (`keyless-agent run`): the command gets placeholders; a local HTTPS proxy puts
  the real value into declared request positions for the secret's hosts only, and
  replaces every vault value in the answers of those hosts with its placeholder.
- Sandbox for the command: macOS (sandbox-exec, tested), Linux (bubblewrap,
  experimental). Windows is unsupported.
- Leak cleaner: `scan`, `clean` (with encrypted backups) and `restore` for secrets in
  agent-owned files.
- Claude Code hook preset and git pre-commit check.
- Broker mode (experimental): the vault under a separate OS user.

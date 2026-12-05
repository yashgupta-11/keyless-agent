# Security policy

## Supported versions

Only the latest 0.x release of keyless-agent is supported.

## How to report

Report a possible vulnerability through GitHub private vulnerability reporting at https://github.com/yashgupta-11/keyless-agent (Security tab, "Report a vulnerability").

Do not open a public issue for a security report. There is no email address for reports.

Reports are read by the maintainer. There is no promised response time and no bounty.

## What to include in a report

Include these details to help reproduce the issue:

- Mode: same-user mode or broker mode (Experimental).
- Platform and status: macOS (Tested), Linux (Experimental), or Windows (Unsupported), with the OS version.
- Node version (Node 22.13 or later) and keyless-agent version from `keyless-agent --version`.
- Reproduction steps, including the command and flags, using made-up values.

Never include a real key in a report. Do not paste output from `scripts/real-world-scan.ts`, which lists local file paths.

## What counts as a vulnerability

In scope for a security report:

- Anything that lets a child of `keyless-agent run` obtain a real value, read the vault, act outside the sandbox, or get a key sent to an unscoped host or undeclared request position, within the stated threat model.
- A real value in any output, log (`keyless-agent log`), backup, or error.
- Anything that makes `scan` or `clean` print, keep, or lose a value or user data, including `clean` or `restore` losing or corrupting a file.
- A published npm package for `keyless-agent` that differs from https://github.com/yashgupta-11/keyless-agent.

## Known limits

The "Does not protect against" items in [Threat model](README.md#threat-model) are known limits, not vulnerabilities. They include:

- Anything requiring root or the user's password, including a prompt arranged by an agent.
- Windows (Unsupported), where every command except `--help` and `--version` refuses to run.
- In same-user mode: an agent not started under `keyless-agent run`, a child writing a file the user later runs outside the sandbox, a localhost TCP service running commands (including Node started with `--inspect`), a value given to another user process started after `run` began on macOS, other secrets outside the vault (`~/.ssh`, `~/.aws`, `~/.npmrc`, keychain items), and network connections outside the proxy. Inside `run`, the guard recognises keys by format only and does not stop other formats.
- In either mode: a value stored by a scoped host and served from another, a value transformed outside covered scrubber spellings (hex or other encodings, reversed, split across answers, hashed, encrypted, UTF-16 or UTF-32), longest vault value length learned from scrubber holdback, a full match changing the answer, a `NODE_OPTIONS` monitoring agent in `run` recording query-position URLs, unchecked `OPENSSL_CONF`, `kill -9` of `run` leaving the child running, any method or path on a scoped host getting the key, a wildcard scope sending the key to every name under it (only a short built-in list of public suffixes and shared hosting domains is refused, not the whole Public Suffix List), per-agent limits against a hostile same-user process outside the sandbox, a rotated or removed key working until revoked at its provider, and opt-ins weakening isolation (`--no-sandbox`, `--allow-socket PATH`, `--ignore-other-processes`, `--no-process-check`, `--body`, `KEYLESS_AGENT_RESOLVE`, `KEYLESS_AGENT_EXTRA_CA` in `run`'s environment).
- On Linux (Experimental): abstract-namespace Unix sockets and Unix sockets outside hidden folders.
- In broker mode (Experimental): values exported in the user's shell environment, which `run` cannot check because it holds no values. `scan`, `clean`, the pre-commit check, and the guard do not look for vault values and find token formats only. Cross-user broker isolation has not been verified under sudo by the maintainers.


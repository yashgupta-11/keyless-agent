# Contributing to keyless-agent

## Build and test

keyless-agent requires Node 22.13 or later. Child processes that are Node programs need Node 22.21+ or 24.5+ to send their HTTPS through the proxy (`NODE_USE_ENV_PROXY`).

Install dependencies, build and run the suite from the repository root:

```console
$ npm ci --ignore-scripts
$ npm run build
$ npm run typecheck
$ npm test
```

Run `npm run check` to run typecheck then test.

macOS (Tested) runs the full test suite. The whole suite runs in CI on `macos-latest` with Node 22, 24 and 26.

Linux (Experimental) runs a subset of the suite: macOS-only probes skip there, and Linux sandbox tests run instead. The suite runs in CI on `ubuntu-latest` with Node 22, 24 and 26, bubblewrap installed and `kernel.apparmor_restrict_unprivileged_userns=0`. On Ubuntu 23.10 and later, AppArmor blocks the unprivileged user namespaces bubblewrap needs. Run `sudo sysctl kernel.apparmor_restrict_unprivileged_userns=0`, or add an AppArmor profile that grants `userns` to bwrap, before running the suite.

Windows is Unsupported. Every command except `--help` and `--version` refuses to run there.

## Tests

Tests use throwaway vaults with `KEYLESS_AGENT_HOME` and `KEYLESS_AGENT_USER_HOME` pointed at throwaway folders, and made-up values built at run time. Never put a key-shaped literal in a file: build fake values at run time.

Every behaviour change comes with a test that fails without it. A security-relevant claim in the README needs a test. A claim without one is worded as not verified.

## Welcome pull requests

Pull requests and reports in these areas are welcome:

- New leak locations: add entries to [docs/leak-locations.md](docs/leak-locations.md) and update the scanner to cover them.
- New key formats: add patterns for the scanner.
- Client compatibility reports: report which clients work through the gateway and which fail closed. Tested clients are curl, Node fetch, Python urllib and git. Clients not tried yet include Java, Rust (webpki roots), Bun, Ruby, Electron apps and a full Claude Code session as the child of `run`.
- Platform testing on Linux: Linux is Experimental and has not been verified by the maintainers on a desktop Linux machine. The Ubuntu 23.10+ AppArmor refusal path has not been seen on a restricted machine. Broker mode is Experimental, and its separate-user setup under sudo has not been run by the maintainers.

Do not paste scan output into issues. Scan output, and the output of `scripts/real-world-scan.ts` in particular, lists the user's own file paths.

## Conduct

This project uses the Contributor Covenant. Read [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

## Vulnerabilities

Do not open a public issue for a vulnerability. See [SECURITY.md](SECURITY.md).


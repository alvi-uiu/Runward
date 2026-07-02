# Security Policy

## Threat model — read this first

AgentGuard is a **seatbelt, not a sandbox.** Being explicit about this is part of the security posture, not a disclaimer bolted on.

**What AgentGuard defends against:** *accidental* execution of dangerous shell commands by an AI coding agent (or a human) — a hallucinated `rm -rf /`, a copy-pasted `curl … | bash`, an errant `git push --force`, a `.env` piped to the network. It inspects each command with a curated ruleset and blocks/asks before the command runs.

**What AgentGuard does NOT defend against:**

- A **determined or prompt-injected adversary.** It is pattern matching over command text and can be obfuscated around (variable indirection, `$IFS`, backslashes, base64, evaluated env vars, etc.).
- **Non-shell interpreter code** (`python -c`, `node -e`, …) — surfaced as *ask*, not analyzed.
- **Staged execution** — writing a script via a non-Bash tool and running it later.
- **File-write side effects** and **already-running processes** — it is not a sandbox.

For real isolation, run your agent in a container, VM, or restricted user account with least privilege. AgentGuard complements that; it does not replace it.

## What counts as a vulnerability

Because of the threat model above, **obfuscated bypasses are known limitations, not vulnerabilities.** We still welcome them as issues to improve coverage, but they are not treated as security holes.

We *do* consider these security issues:

1. A **plain, non-obfuscated dangerous command** that a reasonable ruleset should catch but slips through (a false negative in scope).
2. A way for an **untrusted project `.agentguard.json`** to weaken protection (the trust model guarantees project config can only *strengthen* rules).
3. A crash/hang (e.g. catastrophic regex backtracking) that lets a crafted command **disable the guard** or stall the agent.
4. AgentGuard itself introducing a risk (e.g. writing world-readable secrets, executing untrusted input).

## Reporting

- **In scope for a fix (categories 1–4):** please use [GitHub Security Advisories](https://github.com/alvi-uiu/AgentGuard/security/advisories/new) for anything sensitive, or open a regular issue if it's a simple false negative.
- **A bypass you'd like covered:** open a [bypass report](https://github.com/alvi-uiu/AgentGuard/issues/new?template=bypass_report.md).

Please include the exact command, the verdict you got, and the verdict you expected. There is no formal bounty, but every valid finding is credited in the changelog.

## Supported versions

AgentGuard is pre-1.0; fixes land on `main` and the latest release. Pin a tag if you need stability.

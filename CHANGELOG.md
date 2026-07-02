# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres
to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] — 2026-07-02

Initial public release.

### Added

- **`PreToolUse` hook for Claude Code** (`agentguard hook`) — allow / ask / deny with an explanation, using the current hook JSON schema.
- **Universal, agent-agnostic CLI** (`agentguard check`) with exit codes `0` allow / `1` ask / `2` deny, plus `--json` and `--quiet`.
- **`agentguard init`** — writes a default config and registers the hook in `settings.json` (merges existing settings, backs up, idempotent).
- **`agentguard doctor`** — self-test that runs the real hook end-to-end and detects a silently-disabled guard (e.g. `node` not on PATH under nvm/fnm).
- **26 default rules** across filesystem, network, secrets, disk, privilege, git, exec, supply-chain, system, persistence, and audit categories.
- **`bash -c` / `eval` payload unwrapping** and `$( … )` substitution inspection, so the inner command is judged.
- **Project-config trust model** — an untrusted `.agentguard.json` can only *strengthen* rules, never weaken them (poisoned-repo defense); full trust is opt-in via `trustProject` in global config.
- **Audit log** of flagged commands at `~/.config/agentguard/audit.log`.
- Layered JSON config (built-in → global → project), `enforce`/`audit` modes, and `open`/`closed` fail modes.

[Unreleased]: https://github.com/alvi-uiu/AgentGuard/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/alvi-uiu/AgentGuard/releases/tag/v0.1.0

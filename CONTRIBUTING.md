# Contributing to AgentGuard

Thanks for helping make AI coding agents safer to run. Contributions of all sizes are welcome — especially new rules and in-scope bypass reports.

## Guiding principles

Every change should respect the three things that make AgentGuard useful:

1. **Seatbelt, not a sandbox.** We catch accidents and honest mistakes. We don't pretend to stop a determined adversary — and we don't add rules that only *look* like security. See [SECURITY.md](SECURITY.md).
2. **Low false positives.** An annoying guardrail gets uninstalled. A rule that flags common, safe commands (`rm -rf node_modules`, `bash -c 'ls'`) is a bug. When in doubt, prefer `ask` over `block`.
3. **Zero dependencies.** The runtime stays dependency-free. Please don't add npm packages.

## Development

```bash
git clone https://github.com/alvi-uiu/AgentGuard && cd AgentGuard
node --test        # run the full suite (engine, hook, trust model, adversarial cases)
```

Requires Node ≥ 18. There is no build step.

### Project layout

| Path | Role |
|---|---|
| `bin/agentguard.js` | CLI entry point |
| `src/cli.js` | Command router |
| `src/rules.js` | The default ruleset (most contributions go here) |
| `src/engine.js` | Segment splitting + evaluation |
| `src/config.js` | Layered config + the project-config trust model |
| `src/commands/` | `init`, `doctor`, `check`, `hook`, `rules` |
| `test/` | `node:test` suites |

## Adding or changing a rule

Rules live in `DEFAULT_RULES` in `src/rules.js`. Each is:

```js
{
  id: 'kebab-case-id',
  category: 'filesystem',            // grouping only
  action: 'block',                   // 'block' (deny) or 'ask' (confirm)
  title: 'Short human title',
  explain: 'One or two sentences: what it does and why it is dangerous.',
  match(seg) { return /…/.test(seg); } // tested against each command segment
}
```

Checklist for a rule PR:

- [ ] `action: 'block'` only for **irreversible damage or clear exfiltration**; otherwise `ask`.
- [ ] Add **positive tests** (it fires) and **negative tests** (a nearby safe command does *not* fire) in `test/engine.test.js`.
- [ ] Confirm the false-positive sweep still passes (`node --test`).
- [ ] Keep the regex simple; avoid nested quantifiers that could backtrack.

## Reporting a bypass

If a **plain, non-obfuscated** dangerous command slips through, please open a [bypass report](https://github.com/alvi-uiu/AgentGuard/issues/new?template=bypass_report.md) with the command, the verdict you got, and the verdict you expected. (Obfuscated bypasses are known limitations — see SECURITY.md — but still useful to file.)

## Pull requests

- Keep PRs focused and describe the motivation.
- Make sure `node --test` is green (CI runs it on Node 18/20/22, Linux + macOS).
- By contributing you agree your work is licensed under the project's [MIT License](LICENSE).

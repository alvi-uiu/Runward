// `agentguard check "<command>"` — evaluate a command from the CLI.
//
// This is the universal, agent-agnostic interface: any tool can shell out to
// it and act on the exit code.
//   exit 0 -> allow
//   exit 1 -> ask (risky, confirm)
//   exit 2 -> deny (blocked)
// Use --json for a machine-readable verdict, --quiet for exit code only.
//
// Only agentguard's own flags are stripped; everything else is treated as the
// command — so `agentguard check rm -rf /` works even unquoted. Use `--` to end
// flag parsing if your command literally contains --json/--quiet.
import { load } from '../config.js';
import { evaluate } from '../engine.js';
import { renderVerdict } from '../format.js';
import { record } from '../audit.js';

const EXIT = { allow: 0, ask: 1, deny: 2 };
const KNOWN_FLAGS = new Set(['--json', '--quiet', '-q']);

function parseArgs(args) {
  let json = false;
  let quiet = false;
  let endFlags = false;
  const parts = [];
  for (const a of args) {
    if (!endFlags && a === '--') {
      endFlags = true;
      continue;
    }
    if (!endFlags && KNOWN_FLAGS.has(a)) {
      if (a === '--json') json = true;
      else quiet = true;
      continue;
    }
    parts.push(a);
  }
  return { json, quiet, command: parts.join(' ').trim() };
}

export function checkCommand(args) {
  const { json, quiet, command } = parseArgs(args);

  if (!command) {
    process.stderr.write('usage: agentguard check "<command>"\n');
    return 2;
  }

  const { config, rules, warnings } = load();
  for (const w of warnings) process.stderr.write(`agentguard: ${w}\n`);

  const verdict = evaluate(command, { rules, allow: config.allow, mode: config.mode });

  if (config.log && verdict.matched.length) {
    record(verdict, { source: 'check' });
  }

  if (json) {
    process.stdout.write(
      JSON.stringify(
        {
          decision: verdict.decision,
          action: verdict.action,
          command: verdict.command,
          allowlisted: verdict.allowlisted,
          mode: verdict.mode,
          matched: verdict.matched.map((r) => ({
            id: r.id,
            action: r.action,
            category: r.category,
            title: r.title,
            explain: r.explain,
          })),
        },
        null,
        2,
      ) + '\n',
    );
  } else if (!quiet) {
    process.stdout.write(renderVerdict(verdict) + '\n');
  }

  return EXIT[verdict.decision] ?? 0;
}

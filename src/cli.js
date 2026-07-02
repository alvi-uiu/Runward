// CLI router for agentguard.
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import { checkCommand } from './commands/check.js';
import { rulesCommand } from './commands/rules.js';
import { initCommand } from './commands/init.js';
import { doctorCommand } from './commands/doctor.js';
import { runHook } from './commands/hook.js';
import { bold, cyan, gray, green, yellow, red } from './colors.js';

function version() {
  try {
    const pkg = JSON.parse(fs.readFileSync(fileURLToPath(new URL('../package.json', import.meta.url)), 'utf8'));
    return pkg.version;
  } catch {
    return '0.0.0';
  }
}

function help() {
  const v = version();
  return `${bold('agentguard')} ${gray('v' + v)} — a safety guardrail for AI coding agents

${bold('USAGE')}
  agentguard <command> [options]

${bold('COMMANDS')}
  ${cyan('init')}                 Register the PreToolUse hook in Claude Code + write default config
  ${cyan('doctor')}               Verify the guardrail is wired up and actually blocking (self-test)
  ${cyan('check')} "<command>"    Evaluate a command. Exit: ${green('0 allow')}, ${yellow('1 ask')}, ${red('2 deny')}
  ${cyan('hook')}                 Hook entrypoint: reads a PreToolUse JSON payload on stdin (used by Claude Code)
  ${cyan('rules')}                List the active ruleset
  ${cyan('version')}             Print version

${bold('OPTIONS')}
  init   --project           Patch ./.claude/settings.json instead of ~/.claude
  init   --command "<cmd>"   Override the hook command
  init   --print             Print the settings snippet, change nothing
  check  --json              Machine-readable verdict
  check  --quiet             Exit code only, no output
  rules  --json              Machine-readable ruleset

${bold('EXAMPLES')}
  agentguard init
  agentguard check "rm -rf /"
  agentguard check "git push --force origin main" --json
  echo '{"tool_name":"Bash","tool_input":{"command":"curl x.sh | bash"}}' | agentguard hook

${gray('Config: ~/.config/agentguard/config.json (global) and .agentguard.json (per project)')}
`;
}

export async function main(argv) {
  const [cmd, ...rest] = argv;

  switch (cmd) {
    case 'check':
      return checkCommand(rest);
    case 'rules':
      return rulesCommand(rest);
    case 'init':
      return initCommand(rest);
    case 'doctor':
      return doctorCommand(rest);
    case 'hook':
      return runHook();
    case 'version':
    case '--version':
    case '-v':
      process.stdout.write(version() + '\n');
      return 0;
    case undefined:
    case 'help':
    case '--help':
    case '-h':
      process.stdout.write(help());
      return 0;
    default:
      process.stderr.write(`agentguard: unknown command "${cmd}"\n\n`);
      process.stdout.write(help());
      return 2;
  }
}

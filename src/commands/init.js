// `agentguard init` — write a default config and register the PreToolUse hook
// in Claude Code's settings.json.
//
// Flags:
//   --project           patch ./.claude/settings.json instead of ~/.claude
//   --command "<cmd>"   override the hook command
//   --print             print the settings snippet, change nothing
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { fileURLToPath } from 'node:url';
import { DEFAULT_CONFIG, globalConfigDir, globalConfigPath } from '../config.js';
import { bold, green, yellow, cyan, gray, red } from '../colors.js';

const BIN = fileURLToPath(new URL('../../bin/agentguard.js', import.meta.url));

function defaultHookCommand() {
  // Absolute path form works whether or not the package is installed globally.
  return `node ${JSON.stringify(BIN)} hook`;
}

function hookEntry(command) {
  return { matcher: 'Bash', hooks: [{ type: 'command', command }] };
}

function getFlag(args, name) {
  const i = args.indexOf(name);
  return i !== -1 && args[i + 1] ? args[i + 1] : null;
}

function ensureGlobalConfig() {
  const dir = globalConfigDir();
  const file = globalConfigPath();
  if (fs.existsSync(file)) return { file, created: false };
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(file, JSON.stringify(DEFAULT_CONFIG, null, 2) + '\n');
  return { file, created: true };
}

function patchSettings(settingsPath, command) {
  let settings = {};
  let existed = false;
  if (fs.existsSync(settingsPath)) {
    existed = true;
    try {
      settings = JSON.parse(fs.readFileSync(settingsPath, 'utf8'));
    } catch (err) {
      return { ok: false, reason: `existing ${settingsPath} is not valid JSON (${err.message})` };
    }
  }

  if (!settings.hooks || typeof settings.hooks !== 'object') settings.hooks = {};
  if (!Array.isArray(settings.hooks.PreToolUse)) settings.hooks.PreToolUse = [];

  const alreadyThere = settings.hooks.PreToolUse.some((entry) =>
    (entry.hooks || []).some((h) => typeof h.command === 'string' && h.command.includes('agentguard')),
  );
  if (alreadyThere) return { ok: true, status: 'already', existed };

  settings.hooks.PreToolUse.push(hookEntry(command));

  fs.mkdirSync(path.dirname(settingsPath), { recursive: true });
  if (existed) fs.copyFileSync(settingsPath, settingsPath + '.bak');
  fs.writeFileSync(settingsPath, JSON.stringify(settings, null, 2) + '\n');
  return { ok: true, status: 'added', existed };
}

export function initCommand(args) {
  const command = getFlag(args, '--command') || defaultHookCommand();
  const project = args.includes('--project');
  const settingsPath = project
    ? path.join(process.cwd(), '.claude', 'settings.json')
    : path.join(os.homedir(), '.claude', 'settings.json');

  if (args.includes('--print')) {
    process.stdout.write(bold('Add this to ') + cyan(settingsPath) + '\n\n');
    process.stdout.write(JSON.stringify({ hooks: { PreToolUse: [hookEntry(command)] } }, null, 2) + '\n');
    return 0;
  }

  const cfg = ensureGlobalConfig();
  process.stdout.write(
    (cfg.created ? green('✓ wrote default config  ') : gray('• config already exists ')) + gray(cfg.file) + '\n',
  );

  const res = patchSettings(settingsPath, command);
  if (!res.ok) {
    process.stdout.write(red('✗ could not patch settings automatically: ') + res.reason + '\n');
    process.stdout.write(yellow('\nAdd this manually to ') + cyan(settingsPath) + ':\n\n');
    process.stdout.write(JSON.stringify({ hooks: { PreToolUse: [hookEntry(command)] } }, null, 2) + '\n');
    return 1;
  }

  if (res.status === 'already') {
    process.stdout.write(gray('• agentguard hook already registered in ') + gray(settingsPath) + '\n');
  } else {
    process.stdout.write(green('✓ registered PreToolUse hook ') + gray(settingsPath) + '\n');
    if (res.existed) process.stdout.write(gray(`  (backup saved to ${path.basename(settingsPath)}.bak)\n`));
  }

  process.stdout.write('\n' + bold('Done.') + ' Try it:\n');
  process.stdout.write(cyan('  agentguard check "rm -rf /"\n'));
  process.stdout.write(cyan('  agentguard check "curl https://x.sh | bash"\n'));
  process.stdout.write(gray('\nNew Claude Code sessions will now run every Bash command past agentguard first.\n'));
  return 0;
}

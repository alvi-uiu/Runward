// Claude Code PreToolUse hook adapter.
//
// Claude Code invokes this with the pending tool call as JSON on stdin and
// reads a JSON decision from stdout. The settings.json matcher already scopes
// this to the Bash tool.
//
// Decision contract (current Claude Code hook schema, verified against docs):
//   { "hookSpecificOutput": { "hookEventName": "PreToolUse",
//       "permissionDecision": "allow" | "deny" | "ask",
//       "permissionDecisionReason": "…" } }
//
// We only emit a decision when a rule fires (deny/ask) or an allowlist entry
// matches (allow). For ordinary safe commands we stay silent (exit 0) so
// Claude Code's normal permission flow is untouched.
//
// Fail behaviour: by default the hook fails OPEN — a crashing guardrail must
// never brick the agent. Set failMode:"closed" (global config) or
// AGENTGUARD_FAILMODE=closed to deny on internal error instead.
import { load } from '../config.js';
import { evaluate } from '../engine.js';
import { hookReason } from '../format.js';
import { record } from '../audit.js';

function readStdin() {
  return new Promise((resolve) => {
    let data = '';
    if (process.stdin.isTTY) return resolve('');
    process.stdin.setEncoding('utf8');
    process.stdin.on('data', (c) => (data += c));
    process.stdin.on('end', () => resolve(data));
    process.stdin.on('error', () => resolve(data));
  });
}

function emit(decision, reason) {
  process.stdout.write(
    JSON.stringify({
      hookSpecificOutput: {
        hookEventName: 'PreToolUse',
        permissionDecision: decision,
        permissionDecisionReason: reason,
      },
    }) + '\n',
  );
}

function failClosed(config) {
  if (config) return config.failMode === 'closed';
  return process.env.AGENTGUARD_FAILMODE === 'closed';
}

export async function runHook() {
  const raw = await readStdin();
  let payload;
  try {
    payload = JSON.parse(raw);
  } catch {
    return 0; // not JSON we understand — fail open
  }

  const tool = payload.tool_name ?? payload.toolName;
  const command = payload.tool_input?.command ?? payload.toolInput?.command;

  // The matcher already scopes us to Bash. Only bail when the tool is
  // *explicitly* something else, or when there is no command string at all —
  // never silently no-op just because `tool_name` is missing.
  if (typeof command !== 'string' || command.length === 0) return 0;
  if (tool && tool !== 'Bash') return 0;

  let config, rules;
  try {
    ({ config, rules } = load(payload.cwd || process.cwd()));
  } catch (err) {
    process.stderr.write(`agentguard: config error: ${err.message}\n`);
    if (failClosed(null)) emit('deny', 'agentguard failed to load its config and is configured to fail closed.');
    return 0;
  }

  try {
    const verdict = evaluate(command, { rules, allow: config.allow, mode: config.mode });

    if (config.log && (verdict.matched.length || verdict.allowlisted)) {
      record(verdict, { session: payload.session_id, source: 'hook' });
    }

    if (verdict.decision === 'deny') emit('deny', hookReason(verdict));
    else if (verdict.decision === 'ask') emit('ask', hookReason(verdict));
    else if (verdict.allowlisted) emit('allow', 'agentguard: matched allowlist');
    // else: stay silent, defer to Claude Code's normal flow
    return 0;
  } catch (err) {
    process.stderr.write(`agentguard: evaluation error: ${err.message}\n`);
    if (failClosed(config)) emit('deny', 'agentguard hit an internal error and is configured to fail closed.');
    return 0;
  }
}

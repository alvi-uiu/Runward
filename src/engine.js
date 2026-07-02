// The evaluation engine: given a raw command string and a set of rules,
// decide whether to allow / ask / deny, and explain why.

// Cap the amount of text any single regex sees. Bounds worst-case matching
// cost and keeps a pathological command from stalling the hook.
export const MAX_COMMAND_LENGTH = 10000;

// Inline-code payloads we unwrap so the *inner* command is inspected:
//   sh/bash/zsh/dash/ksh/ash -c '<payload>'      (and -lc, -xc, etc.)
//   eval '<payload>'
const SHELL_C =
  /\b(?:ba|z|d|k|a)?sh\s+(?:-[a-zA-Z]+\s+)*-[a-zA-Z]*c\b\s*(?:'([^']*)'|"([^"]*)"|(\S+))/gi;
const EVAL_C = /\beval\s+(?:'([^']*)'|"([^"]*)"|(\S+))/gi;

function extractInner(command) {
  const inners = [];
  for (const re of [SHELL_C, EVAL_C]) {
    re.lastIndex = 0;
    let m;
    while ((m = re.exec(command)) !== null) {
      const inner = m[1] ?? m[2] ?? m[3];
      if (inner) inners.push(inner);
      if (m.index === re.lastIndex) re.lastIndex++; // guard against zero-length matches
    }
  }
  return inners;
}

/**
 * Split a compound command into segments that are evaluated independently, so
 * `echo hi && rm -rf /` is caught on its second segment.
 *
 * We split on statement separators (`;`, `&&`, `||`, newlines) but keep pipes
 * intact within a segment (patterns like `curl … | bash` need the pipe). We
 * also unwrap `$(…)` / backticks and `bash -c`/`eval` payloads as their own
 * segments. Recursion is bounded by depth and de-duplicated via `acc`.
 */
export function splitSegments(command, depth = 0, acc = new Set()) {
  if (typeof command !== 'string' || command.length === 0) return [...acc];
  const cmd = command.length > MAX_COMMAND_LENGTH ? command.slice(0, MAX_COMMAND_LENGTH) : command;

  acc.add(cmd);
  for (const part of cmd.split(/;|&&|\|\||\n/)) {
    const t = part.trim();
    if (t) acc.add(t);
  }

  if (depth >= 4) return [...acc]; // stop unwrapping too deep

  // Unwrap command substitutions.
  const subRe = /\$\(([^()]*)\)|`([^`]*)`/g;
  let m;
  while ((m = subRe.exec(cmd)) !== null) {
    const inner = (m[1] ?? m[2] ?? '').trim();
    if (inner && !acc.has(inner)) splitSegments(inner, depth + 1, acc);
  }

  // Unwrap inline interpreter/eval payloads.
  for (const inner of extractInner(cmd)) {
    const t = inner.trim();
    if (t && !acc.has(t)) splitSegments(t, depth + 1, acc);
  }

  return [...acc];
}

function safeRegex(pattern) {
  try {
    return pattern instanceof RegExp ? pattern : new RegExp(pattern, 'i');
  } catch {
    return null;
  }
}

function ruleMatches(rule, segment) {
  try {
    if (typeof rule.match === 'function') return rule.match(segment);
    if (rule.pattern) {
      const re = safeRegex(rule.pattern);
      return re ? re.test(segment) : false;
    }
  } catch {
    return false;
  }
  return false;
}

/**
 * Evaluate a command.
 *
 * @param {string} command
 * @param {object} opts
 * @param {Array}  opts.rules  active rules
 * @param {string[]} [opts.allow] regex strings that force an allow
 * @param {'enforce'|'audit'} [opts.mode]
 * @returns {{decision:'allow'|'ask'|'deny', action:'allow'|'ask'|'block',
 *           matched:Array, allowlisted:boolean, mode:string, command:string}}
 */
export function evaluate(command, { rules = [], allow = [], mode = 'enforce' } = {}) {
  const cmd = typeof command === 'string' ? command : '';

  // Explicit allowlist wins over everything.
  for (const pattern of allow) {
    const re = safeRegex(pattern);
    if (re && re.test(cmd)) {
      return { decision: 'allow', action: 'allow', matched: [], allowlisted: true, mode, command: cmd };
    }
  }

  const segments = splitSegments(cmd);
  const matched = [];
  for (const rule of rules) {
    if (segments.some((seg) => ruleMatches(rule, seg))) matched.push(rule);
  }

  if (matched.length === 0) {
    return { decision: 'allow', action: 'allow', matched: [], allowlisted: false, mode, command: cmd };
  }

  const strongest = matched.some((r) => r.action === 'block') ? 'block' : 'ask';
  let decision = strongest === 'block' ? 'deny' : 'ask';

  // Audit mode observes but never interrupts.
  if (mode === 'audit') decision = 'allow';

  // Report the most severe rules first.
  matched.sort((a, b) => (a.action === b.action ? 0 : a.action === 'block' ? -1 : 1));

  return { decision, action: strongest, matched, allowlisted: false, mode, command: cmd };
}

// Human-readable rendering of a verdict, shared by `check` and the hook's
// stderr diagnostics.
import { red, yellow, green, bold, dim, gray, cyan } from './colors.js';

const DECISION_STYLE = {
  deny: { icon: '⛔', label: 'BLOCK', color: red },
  ask: { icon: '⚠️ ', label: 'CONFIRM', color: yellow },
  allow: { icon: '✅', label: 'ALLOW', color: green },
};

/** One-line reason string for a rule. */
export function reasonLine(rule) {
  const tag = rule.action === 'block' ? red('block') : yellow('ask');
  return `${tag} ${bold(rule.title)} ${gray(`[${rule.id}]`)}\n      ${dim(rule.explain)}`;
}

/** Multi-line, colorized report for a verdict. */
export function renderVerdict(verdict) {
  const style = DECISION_STYLE[verdict.decision] || DECISION_STYLE.allow;
  const lines = [];
  lines.push(`${style.icon} ${style.color(bold(style.label))}  ${cyan(verdict.command)}`);

  if (verdict.mode === 'audit' && verdict.matched.length) {
    lines.push(dim('   (audit mode: reporting only, not blocking)'));
  }
  if (verdict.allowlisted) {
    lines.push(gray('   matched your allowlist'));
  }
  for (const rule of verdict.matched) {
    lines.push('   • ' + reasonLine(rule));
  }
  if (!verdict.matched.length && !verdict.allowlisted) {
    lines.push(gray('   no rules matched'));
  }
  return lines.join('\n');
}

/** Short reason used inside the hook decision shown to the agent/user. */
export function hookReason(verdict) {
  if (!verdict.matched.length) return 'agentguard: allowed';
  const head = verdict.matched
    .slice(0, 3)
    .map((r) => `• ${r.title} — ${r.explain}`)
    .join('\n');
  const verb = verdict.decision === 'deny' ? 'blocked' : 'flagged';
  return `agentguard ${verb} this command:\n${head}`;
}

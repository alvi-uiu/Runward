// `agentguard rules` — list the active ruleset (defaults + config), grouped by
// category. Use --json for machine output.
import { load } from '../config.js';
import { bold, red, yellow, gray, cyan, dim } from '../colors.js';

export function rulesCommand(args) {
  const json = args.includes('--json');
  const { rules, sources } = load();

  if (json) {
    process.stdout.write(
      JSON.stringify(
        rules.map((r) => ({
          id: r.id,
          action: r.action,
          category: r.category,
          title: r.title,
          explain: r.explain,
          custom: Boolean(r.custom),
        })),
        null,
        2,
      ) + '\n',
    );
    return 0;
  }

  const byCategory = new Map();
  for (const rule of rules) {
    if (!byCategory.has(rule.category)) byCategory.set(rule.category, []);
    byCategory.get(rule.category).push(rule);
  }

  const blocks = rules.filter((r) => r.action === 'block').length;
  const asks = rules.length - blocks;
  process.stdout.write(
    `${bold('agentguard rules')}  ${gray(`(${rules.length} active — ${blocks} block, ${asks} ask)`)}\n`,
  );
  if (sources.length) process.stdout.write(gray(`config: ${sources.join(', ')}\n`));
  process.stdout.write('\n');

  for (const [category, list] of byCategory) {
    process.stdout.write(cyan(bold(category)) + '\n');
    for (const rule of list) {
      const tag = rule.action === 'block' ? red('block') : yellow(' ask ');
      const custom = rule.custom ? gray(' (custom)') : '';
      process.stdout.write(`  ${tag}  ${bold(rule.title)} ${gray(`[${rule.id}]`)}${custom}\n`);
      process.stdout.write(`         ${dim(rule.explain)}\n`);
    }
    process.stdout.write('\n');
  }
  return 0;
}

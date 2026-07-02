#!/usr/bin/env node
// agentguard — a safety guardrail for AI coding agents.
// Entry point: delegates to the CLI router in src/cli.js.
import { main } from '../src/cli.js';

main(process.argv.slice(2)).then(
  (code) => process.exit(code ?? 0),
  (err) => {
    // Never let an internal crash silently block the agent: report and fail open.
    process.stderr.write(`agentguard: internal error: ${err?.stack || err}\n`);
    process.exit(0);
  },
);

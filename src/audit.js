// Append-only audit log. Every non-allow verdict (and, in audit mode, every
// match) is recorded as one JSON object per line — giving users a searchable
// history of the risky commands their agent tried to run.
import fs from 'node:fs';
import path from 'node:path';
import { auditLogPath, globalConfigDir } from './config.js';

export function record(verdict, extra = {}) {
  try {
    const dir = globalConfigDir();
    fs.mkdirSync(dir, { recursive: true });
    const entry = {
      ts: new Date().toISOString(),
      decision: verdict.decision,
      action: verdict.action,
      command: verdict.command,
      rules: verdict.matched.map((r) => r.id),
      ...extra,
    };
    fs.appendFileSync(auditLogPath(), JSON.stringify(entry) + '\n');
  } catch {
    // Logging must never break the guardrail; ignore failures.
  }
}

export { auditLogPath };

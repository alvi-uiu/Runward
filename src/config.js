// Configuration loading and rule resolution.
//
// Config is layered:
//   1. built-in defaults
//   2. GLOBAL config  ~/.config/agentguard/config.json  (or $AGENTGUARD_CONFIG) — fully trusted
//   3. PROJECT config  .agentguard.json (searched from cwd upward) — UNTRUSTED
//
// Trust model: the project config lives inside the very repository agentguard
// is meant to protect you from. A hostile repo must not be able to weaken your
// protection. So an untrusted project config may only *strengthen* rules:
//   allowed  -> add custom `rules`, strengthen an override to "block", force `mode: enforce`
//   ignored  -> `allow`, `disabledRules`, weakening overrides, `mode: audit`, `failMode`, `trustProject`
// Set `"trustProject": true` in the GLOBAL config to opt a machine into fully
// trusting project configs.
//
// Everything is plain JSON so the tool stays dependency-free.

import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { DEFAULT_RULES, compileConfigRule } from './rules.js';

export const DEFAULT_CONFIG = {
  mode: 'enforce', // 'enforce' | 'audit'
  failMode: 'open', // 'open' (never break the agent on error) | 'closed'
  log: true, // append verdicts to the audit log
  trustProject: false, // trust project-level .agentguard.json fully
  disabledRules: [], // rule ids to turn off
  overrides: {}, // ruleId -> 'block' | 'ask' | 'off'
  allow: [], // regex strings that force an allow
  rules: [], // custom rules ({ id, action, category, title, explain, pattern, flags })
};

export function globalConfigDir() {
  if (process.env.AGENTGUARD_CONFIG) return path.dirname(process.env.AGENTGUARD_CONFIG);
  const base = process.env.XDG_CONFIG_HOME || path.join(os.homedir(), '.config');
  return path.join(base, 'agentguard');
}

export function globalConfigPath() {
  return process.env.AGENTGUARD_CONFIG || path.join(globalConfigDir(), 'config.json');
}

export function auditLogPath() {
  return path.join(globalConfigDir(), 'audit.log');
}

function readJson(file) {
  try {
    return JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch (err) {
    if (err.code === 'ENOENT') return null;
    throw new Error(`could not parse ${file}: ${err.message}`);
  }
}

/** Walk up from `dir` looking for a project-level .agentguard.json. */
function findProjectConfig(dir) {
  let cur = path.resolve(dir);
  while (true) {
    const candidate = path.join(cur, '.agentguard.json');
    if (fs.existsSync(candidate)) return candidate;
    const parent = path.dirname(cur);
    if (parent === cur) return null;
    cur = parent;
  }
}

/** Global (trusted) merge: every field is honored. */
function mergeGlobal(base, next) {
  if (!next) return base;
  return {
    mode: next.mode ?? base.mode,
    failMode: next.failMode ?? base.failMode,
    log: next.log ?? base.log,
    trustProject: next.trustProject ?? base.trustProject,
    disabledRules: [...base.disabledRules, ...(next.disabledRules || [])],
    overrides: { ...base.overrides, ...(next.overrides || {}) },
    allow: [...base.allow, ...(next.allow || [])],
    rules: [...base.rules, ...(next.rules || [])],
  };
}

/** Project (untrusted) merge: may only strengthen. Records what it ignored. */
function mergeProject(base, next, warnings) {
  if (!next) return base;
  const out = { ...base, overrides: { ...base.overrides } };

  // Custom rules: safe to accept — they can only add restrictions.
  out.rules = [...base.rules, ...(next.rules || [])];

  // Overrides: accept only strengthening to "block".
  for (const [id, value] of Object.entries(next.overrides || {})) {
    if (value === 'block') out.overrides[id] = 'block';
    else warnings.push(`ignored project override ${id}="${value}" (a project config cannot weaken a rule)`);
  }

  // Mode: accept only tightening to enforce.
  if (next.mode && next.mode !== base.mode) {
    if (next.mode === 'enforce') out.mode = 'enforce';
    else warnings.push(`ignored project mode="${next.mode}" (a project config cannot disable enforcement)`);
  }

  // Weakening fields are ignored outright.
  if ((next.allow || []).length) warnings.push('ignored project "allow" (a project config cannot add an allowlist)');
  if ((next.disabledRules || []).length)
    warnings.push('ignored project "disabledRules" (a project config cannot disable rules)');
  if (next.failMode && next.failMode !== base.failMode) warnings.push('ignored project "failMode"');
  if (next.trustProject) warnings.push('ignored project "trustProject" (a repo cannot trust itself)');

  return out;
}

/** Apply disable/override config to the default rules and append custom rules. */
export function resolveRules(config) {
  const resolved = [];
  for (const rule of DEFAULT_RULES) {
    if (config.disabledRules.includes(rule.id)) continue;
    const override = config.overrides[rule.id];
    if (override === 'off') continue;
    if (override === 'block' || override === 'ask') {
      resolved.push({ ...rule, action: override });
    } else {
      resolved.push(rule);
    }
  }
  for (const raw of config.rules) {
    try {
      resolved.push(compileConfigRule(raw));
    } catch (err) {
      process.stderr.write(`agentguard: skipping invalid custom rule: ${err.message}\n`);
    }
  }
  return resolved;
}

/**
 * Load merged config + resolved rules.
 * @param {string} [cwd]
 * @returns {{config, rules, sources:string[], warnings:string[]}}
 */
export function load(cwd = process.cwd()) {
  let config = { ...DEFAULT_CONFIG };
  const sources = [];
  const warnings = [];

  const gPath = globalConfigPath();
  const gConf = readJson(gPath);
  if (gConf) {
    config = mergeGlobal(config, gConf);
    sources.push(gPath);
  }

  const pPath = findProjectConfig(cwd);
  if (pPath) {
    const pConf = readJson(pPath);
    config = config.trustProject ? mergeGlobal(config, pConf) : mergeProject(config, pConf, warnings);
    sources.push(pPath + (config.trustProject ? ' (trusted)' : ' (untrusted)'));
  }

  return { config, rules: resolveRules(config), sources, warnings };
}

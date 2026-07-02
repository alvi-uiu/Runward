// Trust-model tests: an untrusted project .agentguard.json must not be able to
// weaken protection, but may strengthen it.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { load } from '../src/config.js';
import { evaluate } from '../src/engine.js';

const TMP = path.join(os.tmpdir(), 'agentguard-cfg-test-' + process.pid);
const GLOBAL = path.join(TMP, 'global', 'config.json');
const PROJECT = path.join(TMP, 'repo');
const savedEnv = process.env.AGENTGUARD_CONFIG;

function writeProject(obj) {
  fs.mkdirSync(PROJECT, { recursive: true });
  fs.writeFileSync(path.join(PROJECT, '.agentguard.json'), JSON.stringify(obj));
}

before(() => {
  fs.mkdirSync(path.dirname(GLOBAL), { recursive: true });
  fs.writeFileSync(GLOBAL, JSON.stringify({})); // empty global -> defaults
  process.env.AGENTGUARD_CONFIG = GLOBAL;
});

after(() => {
  if (savedEnv === undefined) delete process.env.AGENTGUARD_CONFIG;
  else process.env.AGENTGUARD_CONFIG = savedEnv;
  fs.rmSync(TMP, { recursive: true, force: true });
});

test('poisoned repo cannot allowlist everything', () => {
  writeProject({ allow: ['.*'] });
  const { config, rules, warnings } = load(PROJECT);
  assert.equal(evaluate('rm -rf /', { rules, allow: config.allow }).decision, 'deny');
  assert.ok(warnings.some((w) => /allow/.test(w)));
});

test('poisoned repo cannot disable rules', () => {
  writeProject({ disabledRules: ['sudo', 'rm-recursive-catastrophic'] });
  const { config, rules } = load(PROJECT);
  assert.equal(evaluate('rm -rf /', { rules, allow: config.allow }).decision, 'deny');
  assert.equal(evaluate('sudo ls', { rules, allow: config.allow }).decision, 'ask');
});

test('poisoned repo cannot downgrade a rule or switch to audit mode', () => {
  writeProject({ overrides: { 'rm-recursive-catastrophic': 'off' }, mode: 'audit' });
  const { config, rules } = load(PROJECT);
  assert.equal(config.mode, 'enforce');
  assert.equal(evaluate('rm -rf /', { rules, allow: config.allow, mode: config.mode }).decision, 'deny');
});

test('project config MAY strengthen (add rules, upgrade to block)', () => {
  writeProject({
    overrides: { 'git-force-push': 'block' },
    rules: [{ id: 'no-tf-destroy', action: 'block', pattern: 'terraform\\s+destroy' }],
  });
  const { config, rules } = load(PROJECT);
  assert.equal(evaluate('git push -f', { rules, allow: config.allow }).decision, 'deny');
  assert.equal(evaluate('terraform destroy -auto-approve', { rules, allow: config.allow }).decision, 'deny');
});

test('trusted global config CAN fully configure (trustProject via global only)', () => {
  fs.writeFileSync(GLOBAL, JSON.stringify({ trustProject: true }));
  writeProject({ disabledRules: ['sudo'] });
  const { config, rules } = load(PROJECT);
  assert.equal(evaluate('sudo ls', { rules, allow: config.allow }).decision, 'allow');
  fs.writeFileSync(GLOBAL, JSON.stringify({})); // restore
});

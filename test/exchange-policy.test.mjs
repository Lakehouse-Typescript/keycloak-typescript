import assert from 'node:assert/strict';
import { test } from 'node:test';
import { checkSubjectPolicies } from '../dist/clients/client-policies.js';
import { claimRule } from './exchange-policy-contract.mjs';

test('Claim presence accepts false and zero and only considers own top-level properties', () => {
  const claims = { enabled: false, count: 0, empty: null, profile: { name: 'Alice' } };
  checkSubjectPolicies([claimRule('enabled'), claimRule('count', '0')], claims);
  for (const name of ['constructor', 'toString', 'empty', 'profile.name']) {
    assert.throws(() => checkSubjectPolicies([claimRule(name)], claims), /missing from the token/);
  }
  checkSubjectPolicies([claimRule('profile.name', 'Alice')], { 'profile.name': 'Alice' });
});

test('All configured claim checks must pass, including pattern compilation', () => {
  const claims = { azp: 'terminal', role: 'reader' };
  const first = claimRule('azp', 'terminal');
  assert.throws(() => checkSubjectPolicies([first, claimRule('role', 'editor')], claims), /not allowed/);
  for (const pattern of ['[', '(?=reader)reader', true]) {
    assert.throws(
      () => checkSubjectPolicies([first, claimRule('role', pattern)], claims),
      /Invalid configuration/,
    );
  }
});

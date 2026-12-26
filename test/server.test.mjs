import { test } from 'node:test';
import { fixture } from './fixture.mjs';
import { suites } from './suites.mjs';

for (const [name, suite] of suites) {
  test(name, async (t) => {
    const { baseUrl, bootstrapAdmin } = await fixture(t);
    await suite(baseUrl, bootstrapAdmin.username, bootstrapAdmin.password);
  });
}

import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { TOTP } from 'otpauth';
import { createKeycloakServer } from '../dist/index.js';
import { post } from './fixture.mjs';
import { cookie } from './forms.mjs';
const html = (page) => page.clone().text();
const address = async (page) => (await html(page)).match(/action="([^"]+)"/)[1];
export async function concurrentEnrollment(admin, id, baseUrl, storage, form) {
  const password = randomUUID();
  const options = { port: 0, hostname: baseUrl, storage };
  const replica = await createKeycloakServer(options);
  let next;
  try {
    const origin = await replica.listen();
    const secret = (await html(form)).match(/id="kc-totp-secret-key">([A-Z2-7]+)</)[1];
    const otp = new TOTP({ secret }).generate();
    const url = await address(form);
    const results = await Promise.all(
      [baseUrl, origin].map((o) => post(url.replace(baseUrl, o), { otp }, { cookie: cookie(form) })),
    );
    assert.deepEqual(results.map((r) => r.status).sort(), [200, 400]);
    next = results.find((r) => r.status === 200);
    assert.match(await html(next), /password-new/);
  } finally {
    await replica.close();
  }
  const restart = await createKeycloakServer(options);
  try {
    const origin = await restart.listen();
    const done = await post(
      (await address(next)).replace(baseUrl, origin),
      { 'password-new': password, 'password-confirm': password },
      {
        cookie: cookie(next),
      },
    );
    assert.match(await html(done), /Account updated/);
  } finally {
    await restart.close();
  }
  assert.equal((await admin.users.getCredentials({ id })).filter((c) => c.type === 'otp').length, 1);
}

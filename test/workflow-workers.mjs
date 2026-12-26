import { strict as assert } from 'node:assert';
import { randomUUID } from 'node:crypto';
import { setTimeout as wait } from 'node:timers/promises';
import { fixture, tenant } from './fixture.mjs';

export async function competingWorkers(storage, bootstrapAdmin) {
  const received = [],
    errors = [];
  const options = {
    storage,
    ...(bootstrapAdmin ? { bootstrapAdmin } : {}),
    workflowIntervalMs: 0,
    sendEmail: async ({ to }) => {
      received.push(to);
      await wait(15);
    },
    onError: (e) => errors.push(e.code ?? e.name),
  };
  const first = await fixture(null, options);
  const { admin } = first;
  const realm = 'jobs-' + randomUUID();
  let second;
  try {
    second = await fixture(null, { ...options, bootstrapAdmin: first.bootstrapAdmin });
    await tenant(admin, realm);
    await admin.workflows.create({
      name: 'Greeting',
      on: 'user-created',
      steps: [{ uses: 'notify-user', with: { subject: 'Hello', message: 'Welcome!' } }],
    });
    const emails = ['one@example.org', 'two@example.org', 'three@example.org'];
    for (const email of emails)
      await admin.users.create({ username: email.split('@')[0], email, enabled: true });
    const counts = await Promise.all([first.server.runWorkflows(), second.server.runWorkflows()]);
    assert.deepEqual(received.sort(), [...emails].sort());
    assert.equal(counts[0] + counts[1], emails.length);
    assert.deepEqual(errors, []);
    return 'Two independent workflow workers delivered each scheduled message once';
  } finally {
    try {
      await admin.realms.del({ realm });
    } finally {
      await Promise.all([first.server.close(), second?.server.close()]);
    }
  }
}

import { strict as assert } from 'node:assert';
import { randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { createServer } from 'node:http';
import Admin from '@keycloak/keycloak-admin-client';
import { SMTPServer } from 'smtp-server';
import { masterAdmin, tenant } from './fixture.mjs';

export async function oauthInbox({ tls, secure = false } = {}) {
  const stats = { requests: 0, auth: 0, messages: 0 };
  const tokens = new Set();
  const controls = { reject: 0, challenge: false, refuseData: false, reply: undefined };
  const senders = [],
    recipients = [],
    encrypted = [];
  const smtpServer = {
    host: '127.0.0.1',
    from: 'notifications@example.org',
    envelopeFrom: '<>',
    user: 'test-mail',
    auth: 'true',
    authType: 'token',
    authTokenClientId: 'mail',
    authTokenClientSecret: randomUUID(),
    authTokenScope: 'mail.send',
    ssl: String(secure),
    starttls: String(Boolean(tls && !secure)),
  };
  const service = createServer(async (req, res) => {
    stats.requests++;
    let bytes = '';
    for await (const d of req) bytes += d;
    const body = new URLSearchParams(bytes);
    if (
      req.method !== 'POST' ||
      req.url !== '/token' ||
      !req.headers['content-type']?.startsWith('application/x-www-form-urlencoded') ||
      body.get('grant_type') !== 'client_credentials' ||
      body.get('scope') !== smtpServer.authTokenScope ||
      body.get('client_id') !== smtpServer.authTokenClientId ||
      body.get('client_secret') !== smtpServer.authTokenClientSecret
    )
      return res.writeHead(400).end();
    if (controls.reply) return controls.reply(res);
    const token = randomUUID();
    tokens.add(token);
    res
      .writeHead(200, { 'content-type': 'application/json' })
      .end(JSON.stringify({ access_token: token, expires_in: 600, token_type: 'Bearer' }));
  });
  const server = new SMTPServer({
    ...tls,
    secure,
    disabledCommands: tls ? [] : ['STARTTLS'],
    authMethods: ['XOAUTH2'],
    allowInsecureAuth: !tls,
    disableReverseLookup: true,
    onAuth(auth, session, done) {
      stats.auth++;
      if (auth.method !== 'XOAUTH2' || auth.username !== smtpServer.user || !tokens.has(auth.accessToken))
        return done(new Error('Invalid'));
      if (controls.reject > 0) {
        controls.reject--;
        tokens.delete(auth.accessToken);
        return controls.challenge ? done(null, { data: { status: '401' } }) : done(new Error('Expired'));
      }
      done(null, { user: auth.username });
    },
    onData(stream, session, done) {
      stream.on('end', () => {
        stats.messages++;
        senders.push(session.envelope.mailFrom.address);
        recipients.push(session.envelope.rcptTo.map(({ address }) => address));
        encrypted.push(session.secure);
        done(controls.refuseData ? new Error('Message refused') : null);
      });
      stream.resume();
    },
  });
  server.on('error', (error) => {
    if (!tls) throw error;
  });
  server.listen(0, '127.0.0.1');
  await once(server.server, 'listening');
  service.listen(0, '127.0.0.1');
  await once(service, 'listening');
  const origin = 'http://127.0.0.1:' + service.address().port;
  smtpServer.port = String(server.server.address().port);
  smtpServer.authTokenUrl = origin + '/token';
  return {
    origin,
    smtpServer,
    stats,
    controls,
    recipients,
    senders,
    encrypted,
    async close() {
      service.closeAllConnections();
      await Promise.all([
        new Promise((resolve) => server.close(resolve)),
        new Promise((resolve) => service.close(resolve)),
      ]);
    },
  };
}

export async function mailManager(admin, realm, id, password) {
  const [management] = await admin.clients.find({ clientId: 'realm-management' });
  const role = await admin.clients.findRole({ id: management.id, roleName: 'manage-realm' });
  await admin.users.addClientRoleMappings({ id, clientUniqueId: management.id, roles: [role] });
  const manager = new Admin({ baseUrl: admin.baseUrl, realmName: realm });
  await manager.auth({ username: 'alice', password, clientId: 'admin-cli', grantType: 'password' });
  return manager;
}

export async function smtpOAuthContract(baseUrl, username, password, inbox) {
  const admin = await masterAdmin(baseUrl, username, password),
    realm = 'smtp-' + randomUUID();
  const { id, password: localPassword } = await tenant(admin, realm);
  const { smtpServer, stats, controls, recipients } = inbox;
  try {
    await admin.realms.update({ realm }, { smtpServer });
    const saved = (await admin.realms.findOne({ realm })).smtpServer;
    assert.ok(saved.authTokenClientSecret === '**********');
    await admin.realms.update({ realm }, { smtpServer: saved });
    const manager = await mailManager(admin, realm, id, localPassword);
    const test = () => manager.realms.testSMTPConnection({ realm }, saved);
    await test();
    await test();
    await admin.users.sendVerifyEmail({ id });
    assert.deepEqual(stats, { requests: 1, auth: 3, messages: 3 });
    controls.reject = 1;
    await test();
    assert.deepEqual(stats, { requests: 2, auth: 5, messages: 4 });
    assert.deepEqual(
      recipients,
      Array.from({ length: 4 }, () => ['alice@example.org']),
    );
    assert.deepEqual(inbox.senders, ['', '', '', '']);
    return 'SMTP client credentials, masked settings, XOAUTH2, account mail, token reuse and retry passed';
  } finally {
    await admin.realms.del({ realm });
  }
}

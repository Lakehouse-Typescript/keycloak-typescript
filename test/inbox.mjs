import { SMTPServer } from 'smtp-server';
import { simpleParser } from 'mailparser';
import { once } from 'node:events';
import { strict as assert } from 'node:assert';
import { randomUUID } from 'node:crypto';
import { setTimeout as delay } from 'node:timers/promises';

export async function inbox() {
  const messages = [];
  const password = randomUUID();
  const server = new SMTPServer({
    disabledCommands: ['STARTTLS'],
    allowInsecureAuth: true,
    authOptional: false,
    disableReverseLookup: true,
    onAuth(auth, session, done) {
      if (auth.username === 'test-mail' && auth.password === password)
        return done(null, { user: auth.username });
      done(new Error('Use the test mailbox'));
    },
    onData(stream, session, done) {
      simpleParser(stream).then((message) => {
        messages.push(message);
        done();
      }, done);
    },
  });
  server.listen(0, '127.0.0.1');
  await once(server.server, 'listening');
  const smtpServer = {
    host: '127.0.0.1',
    port: String(server.server.address().port),
    from: 'notifications@example.org',
    fromDisplayName: 'Portal',
    auth: 'true',
    user: 'test-mail',
    password,
    ssl: 'false',
    starttls: 'false',
  };
  return {
    smtpServer,
    messages,
    async next(address) {
      for (let i = 0; i < 200 && !messages.length; i++) await delay(50);
      const email = messages.shift();
      assert.ok(email, 'Expected a message in the local SMTP inbox');
      assert.deepEqual(
        email.to.value.map((e) => e.address),
        [address],
      );
      assert.equal(email.from.value[0].address, smtpServer.from);
      return email;
    },
    async link(address, issuer) {
      const message = await this.next(address);
      const url = message.text.match(/https?:\/\/[^\s<>]+\/login-actions\/action-token\?[^\s<>]+/)?.[0];
      assert.ok(
        url && url.startsWith(issuer + '/login-actions/action-token?key='),
        'Expected a link to the test issuer',
      );
      assert.ok(message.html.includes('/login-actions/action-token?'));
      return url;
    },
    close: () => new Promise((resolve) => server.close(resolve)),
  };
}

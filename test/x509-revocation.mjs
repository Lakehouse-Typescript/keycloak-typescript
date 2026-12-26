import { execFile } from 'node:child_process';
import { once } from 'node:events';
import { readFile, writeFile, mkdtemp, rm } from 'node:fs/promises';
import { createServer } from 'node:http';
import { randomUUID, X509Certificate } from 'node:crypto';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { tmpdir } from 'node:os';
import assert from 'node:assert/strict';

const run = promisify(execFile);
export async function revocationFixture(certs) {
  const cwd = await mkdtemp(join(tmpdir(), 'kc-status-'));
  const execute = (...args) => run('openssl', args, { cwd, timeout: 6000 });
  const file = (name) => join(cwd, name);
  const ca = (name) => join(certs.folder, name);
  const hits = [];
  const directories = [];
  let origin, lastReply;
  const server = createServer(async (req, res) => {
    try {
      const url = new URL(req.url, origin);
      hits.push(url.pathname);
      if (url.pathname === '/redirect') return res.writeHead(302, { location: origin + '/good.crl' }).end();
      if (url.pathname === '/down') return res.writeHead(503).end();
      if (url.pathname === '/broken') return res.end('malformed');
      if (url.pathname.endsWith('.crl')) {
        const name = url.pathname.slice(1);
        if (!['good.crl', 'revoked.crl', 'expired.crl', 'other.crl', 'intermediate.crl'].includes(name))
          return res.writeHead(404).end();
        return res.writeHead(200, { 'content-type': 'application/pkix-crl' }).end(await readFile(file(name)));
      }
      if (req.method !== 'POST' || req.headers['content-type'] !== 'application/ocsp-request')
        return res.writeHead(400).end();
      const chunks = [];
      for await (const b of req) chunks.push(b);
      if (url.pathname === '/repeat' && lastReply)
        return res.writeHead(200, { 'content-type': 'application/ocsp-response' }).end(lastReply);
      const key = randomUUID();
      await writeFile(file(key + '.req'), Buffer.concat(chunks));
      if (url.pathname === '/different')
        await execute(
          'ocsp',
          '-no_nonce',
          '-issuer',
          ca('ca.pem'),
          '-cert',
          ca('client.pem'),
          '-reqout',
          key + '.req',
        );
      const signer =
        url.pathname === '/other'
          ? 'second'
          : ['/delegated', '/pinned'].includes(url.pathname)
            ? 'responder'
            : 'ca';
      const index = url.pathname === '/revoked' ? 'revoked' : url.pathname === '/unknown' ? 'empty' : 'good';
      const args = [
        'ocsp',
        '-index',
        index + '.idx',
        '-CA',
        ca('ca.pem'),
        '-rsigner',
        signer === 'responder' ? file('responder.pem') : ca(signer + '.pem'),
        '-rkey',
        signer === 'responder' ? file('responder.key') : ca(signer + '.key'),
        '-reqin',
        key + '.req',
        '-respout',
        key + '.res',
        '-ndays',
        '1',
      ];
      if (['/no-certs', '/pinned', '/altered'].includes(url.pathname)) args.push('-resp_no_certs');
      if (url.pathname === '/key-id') args.push('-resp_key_id');
      await execute(...args);
      const bytes = await readFile(file(key + '.res'));
      if (url.pathname === '/repeat') lastReply = bytes;
      if (url.pathname === '/altered') bytes[bytes.length - 1] ^= 1;
      res.writeHead(200, { 'content-type': 'application/ocsp-response' }).end(bytes);
    } catch {
      res.writeHead(500).end();
    }
  });
  const close = async () => {
    await Promise.all(directories.map((d) => d.close()));
    if (server.listening)
      await new Promise((resolve) => {
        server.close(resolve);
        server.closeAllConnections();
      });
    await rm(cwd, { recursive: true });
  };
  try {
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    origin = 'http://127.0.0.1:' + server.address().port;
    const issue = async (name, cn, extensions) => {
      await execute(
        'req',
        '-new',
        '-nodes',
        '-newkey',
        'ec',
        '-pkeyopt',
        'ec_paramgen_curve:P-256',
        '-subj',
        '/O=Example/CN=' + cn,
        '-keyout',
        name + '.key',
        '-out',
        name + '.csr',
      );
      await writeFile(
        file(name + '.ext'),
        'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n' + extensions + '\n',
      );
      await execute(
        'x509',
        '-req',
        '-in',
        name + '.csr',
        '-CA',
        ca('ca.pem'),
        '-CAkey',
        ca('ca.key'),
        '-extfile',
        name + '.ext',
        '-days',
        '2',
        '-out',
        name + '.pem',
      );
      return { cert: await readFile(file(name + '.pem')), key: await readFile(file(name + '.key')) };
    };
    const responder = await issue('responder', 'Responder', 'extendedKeyUsage=critical,OCSPSigning');
    const listed = await issue(
      'listed',
      'Worker',
      'extendedKeyUsage=clientAuth\ncrlDistributionPoints=URI:' +
        origin +
        '/good.crl\nauthorityInfoAccess=OCSP;URI:' +
        origin +
        '/good',
    );
    const revoked = await issue(
      'removed',
      'Worker',
      'extendedKeyUsage=clientAuth\ncrlDistributionPoints=URI:' +
        origin +
        '/revoked.crl\nauthorityInfoAccess=OCSP;URI:' +
        origin +
        '/revoked',
    );
    const date = (ms) => new Date(Date.now() + ms).toISOString().replace(/\D/g, '').slice(2, 14) + 'Z';
    const line = (cert, bad) =>
      [
        bad ? 'R' : 'V',
        date(86400000),
        bad ? date(-60000) : '',
        new X509Certificate(cert).serialNumber,
        'unknown',
        '/CN=Worker',
      ].join('\t') + '\n';
    await writeFile(file('empty.idx'), '');
    for (const [name, issuer] of [
      ['good', 'ca'],
      ['revoked', 'ca'],
      ['expired', 'ca'],
      ['other', 'second'],
      ['intermediate', 'intermediate'],
    ]) {
      const rows = [certs.client, certs.alice, listed, revoked]
        .map((c) => line(c.cert, name === 'revoked' || c === revoked))
        .join('');
      await writeFile(file(name + '.idx.attr'), 'unique_subject = no\n');
      await writeFile(file(name + '.idx'), issuer === 'ca' ? rows : '');
      await writeFile(
        file(name + '.cnf'),
        [
          '[ca]',
          'default_ca=check',
          '[check]',
          'unique_subject=no',
          'database=' + name + '.idx',
          'default_md=sha256',
          'default_crl_days=1',
          'certificate=' + ca(issuer + '.pem'),
          'private_key=' + ca(issuer + '.key'),
        ].join('\n'),
      );
      await execute(
        'ca',
        '-gencrl',
        '-config',
        name + '.cnf',
        '-out',
        name + '.pem',
        ...(name === 'expired'
          ? ['-crl_lastupdate', date(-86400000), '-crl_nextupdate', date(-3600000)]
          : []),
      );
      await execute('crl', '-in', name + '.pem', '-outform', 'DER', '-out', name + '.crl');
    }
    if (process.env.LDAP_TEST_JAR) {
      const { directoryFixture } = await import('./ldap-fixture.mjs');
      const { Client, Attribute } = await import('ldapts');
      for (const mode of process.env.REFERENCE_URL ? [undefined] : [undefined, 'ldaps']) {
        const service = await directoryFixture(mode, certs.folder);
        directories.push(service);
        const client = new Client({ url: service.url, ...(mode ? { tlsOptions: { ca: certs.ca } } : {}) });
        try {
          await client.bind(service.settings.bindDn, service.settings.bindCredential);
          for (const name of ['good', 'revoked']) {
            const cn = name + ' CRL';
            await client.add('cn=' + cn + ',dc=example,dc=org', [
              new Attribute({ type: 'objectClass', values: ['top', 'cRLDistributionPoint'] }),
              new Attribute({ type: 'cn', values: [cn] }),
              new Attribute({
                type: 'certificateRevocationList;binary',
                values: [await readFile(file(name + '.crl'))],
              }),
            ]);
          }
        } finally {
          await client.unbind();
        }
        service.path = (name) => service.url + '/cn=' + name + '%20CRL,dc=example,dc=org';
        service.leaf = await issue(
          mode ?? 'ldap',
          'Worker',
          'extendedKeyUsage=clientAuth\ncrlDistributionPoints=URI:' +
            service.path('good').replaceAll(',', '%2C'),
        );
      }
    }
    return { origin, listed, revoked, responder, hits, file, close, directories };
  } catch (err) {
    await close();
    throw err;
  }
}

export function revocationProperties(description) {
  assert.equal(description.properties.length, 21);
  assert.deepEqual(
    description.properties.filter((p) => p.required).map((p) => p.name),
    ['x509-cert-auth.casubjectdn'],
  );
  for (const item of description.properties) {
    if (item.type === 'boolean' && item.defaultValue !== undefined)
      assert.ok(['true', 'false'].includes(item.defaultValue));
  }
  const properties = description.properties.filter((p) => /crl|ocsp/.test(p.name));
  assert.deepEqual(
    properties.map((p) => [p.name.replace('x509-cert-auth.', ''), p.type, p.defaultValue]),
    [
      ['crl-checking-enabled', 'boolean', undefined],
      ['crldp-checking-enabled', 'boolean', 'false'],
      ['crl-relative-path', 'MultivaluedString', 'crl.pem'],
      ['x509-cert-auth-crl-abort-if-non-updated', 'boolean', 'true'],
      ['ocsp-checking-enabled', 'boolean', undefined],
      ['ocsp-fail-open', 'boolean', 'false'],
      ['ocsp-responder-uri', 'String', undefined],
      ['ocsp-responder-certificate', 'Text', undefined],
    ],
  );
}

export async function revocationContract(certs, configure, grant, ok, worker) {
  const { origin, listed, revoked, responder } = certs.status;
  const crl = { 'crl-checking-enabled': 'true' };
  const lists = (...names) => ({
    ...crl,
    'crl-relative-path': names.map((n) => origin + '/' + n).join('##'),
  });
  const dp = { ...crl, 'crldp-checking-enabled': 'true' };
  const ocsp = { 'ocsp-checking-enabled': 'true' };
  const lookup = (name) => ({ ...ocsp, 'ocsp-responder-uri': origin + '/' + name });
  const requireCurrent = 'x509-cert-auth-crl-abort-if-non-updated';
  const deny = async (peer, reason) => {
    const result = await grant(peer);
    assert.equal(result.status, 401, reason?.source);
    assert.equal(result.json().error, 'invalid_request');
    if (reason) assert.match(result.json().error_description, reason);
  };
  for (const directory of certs.status.directories) {
    const use = (name) => configure({ ...crl, 'crl-relative-path': directory.path(name) });
    await use('good');
    await ok(certs.client, worker);
    await use('revoked');
    await deny(certs.client, /Certificate has been revoked/);
    await use('missing');
    await deny(certs.client);
    await configure(dp);
    await ok(directory.leaf, worker);
    console.log(
      new URL(directory.url).protocol.slice(0, -1).toUpperCase() +
        ' certificate lists and distribution points passed.',
    );
  }
  await configure(lists('good.crl'));
  await ok(certs.client, worker);
  await configure(lists('intermediate.crl'));
  await ok(certs.chain, worker);
  await configure(lists('revoked.crl'));
  await deny(certs.client, /Certificate has been revoked/);
  await configure(lists('good.crl', 'revoked.crl'));
  await deny(certs.client, /Certificate has been revoked/);
  await configure({ ...lists('expired.crl'), [requireCurrent]: 'true' });
  await deny(certs.client, /CRL is not refreshed/);
  await configure({ ...lists('expired.crl'), [requireCurrent]: 'false' });
  await ok(certs.client, worker);
  await configure(lists('broken'));
  await deny(certs.client, /Unable to load CRL/);
  await configure({ 'crldp-checking-enabled': 'true' });
  await ok(certs.client, worker);
  await configure(dp);
  await ok(listed, worker);
  await deny(revoked, /Certificate has been revoked/);
  await deny(certs.client, /Could not find any CRL distribution points/);
  await configure(ocsp);
  await ok(listed, worker);
  await deny(revoked, /been revoked/);
  for (const endpoint of ['good', 'delegated', 'no-certs', 'key-id']) {
    await configure(lookup(endpoint));
    await ok(certs.client, worker);
  }
  await configure({
    ...lookup('pinned'),
    'ocsp-responder-certificate': new X509Certificate(responder.cert).raw.toString('base64'),
  });
  await ok(certs.client, worker);
  for (const endpoint of ['unknown', 'down', 'broken', 'other', 'altered']) {
    await configure(lookup(endpoint));
    await deny(certs.client);
  }
  for (const endpoint of ['down', 'unknown']) {
    await configure({ ...lookup(endpoint), 'ocsp-fail-open': 'true' });
    await ok(certs.client, worker);
  }
  await configure({ ...lookup('revoked'), 'ocsp-fail-open': 'true' });
  await deny(certs.client, /been revoked/);
  await configure({ ...lists('good.crl'), ...lookup('revoked') });
  await deny(certs.client, /been revoked/);
  await configure({ ...lists('revoked.crl'), ...lookup('good') });
  await deny(certs.client, /Certificate has been revoked/);
  await configure({});
  console.log(
    'Signed CRLs, distribution points, OCSP, delegated signing, combined checks and fail-open behavior passed.',
  );
}

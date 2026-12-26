import { randomUUID, X509Certificate } from 'node:crypto';
import { createServer, request } from 'node:https';
import { once } from 'node:events';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import assert from 'node:assert/strict';
import { decodeJwt } from 'jose';
import { tenant } from './fixture.mjs';
import { fingerprint, tlsRequest } from './mtls-fixture.mjs';
import { binding, certificateSettings } from './mtls-contract.mjs';
import { browserApp, browserProvider, certificateConfig } from './x509-browser-contract.mjs';
import { execution } from './post-broker-contract.mjs';

export const providers = ['rfc9440', 'nginx', 'apache', 'haproxy', 'envoy', 'traefik'];
export function lookupOptions(provider, certs) {
  return {
    provider,
    certificateChainLength: 3,
    trustedAddresses: ['127.0.0.0/8', '::1'],
    trustedProxyCertificates: [certs.client.cert],
    ...(['apache', 'nginx', 'haproxy'].includes(provider) ? { sslClientCert: 'X-Edge-Client' } : {}),
    ...(['apache', 'nginx'].includes(provider) ? { sslCertChainPrefix: 'X-Edge-Chain' } : {}),
    ...(provider === 'haproxy' ? { sslCertChain: 'X-Edge-Chain' } : {}),
    ...(provider === 'nginx'
      ? { intermediates: [readFileSync(join(certs.folder, 'intermediate.pem'))] }
      : {}),
  };
}

export function encodeProxy(provider, certificates) {
  if (!certificates.length) return {};
  const [leaf, ...chain] = certificates;
  const b64 = (c) => c.raw.toString('base64');
  const item = (c) => ':' + b64(c) + ':';
  const escaped = (c) => encodeURIComponent(c.toString());
  switch (provider) {
    case 'rfc9440':
      return {
        'Client-Cert': item(leaf),
        ...(chain.length ? { 'Client-Cert-Chain': chain.map(item).join(', ') } : {}),
      };
    case 'nginx':
      return { 'X-Edge-Client': escaped(leaf), 'SSL-Client-Verify': 'SUCCESS' };
    case 'apache':
      return {
        'X-Edge-Client': b64(leaf),
        ...Object.fromEntries(chain.map((c, i) => ['X-Edge-Chain_' + i, b64(c)])),
      };
    case 'haproxy':
      return {
        'X-Edge-Client': b64(leaf),
        ...(chain.length
          ? { 'X-Edge-Chain': Buffer.concat(chain.map((c) => c.raw)).toString('base64') }
          : {}),
      };
    case 'envoy':
      return {
        'X-Forwarded-Client-Cert':
          'By=spiffe://test/proxy;Cert="' +
          escaped(leaf) +
          '";Chain="' +
          certificates.map(escaped).join('') +
          '"',
      };
    case 'traefik':
      return { 'X-Forwarded-Tls-Client-Cert': certificates.map(b64).join(',') };
    default:
      throw Error();
  }
}

// Terminate real mutual TLS. Only the verified peer of this connection
// supplies the outgoing certificate fields.
async function edge(base, certs, provider) {
  const upstream = new URL(base);
  const server = createServer(
    { ...certs.server, ca: certs.ca, requestCert: true, rejectUnauthorized: false },
    (req, res) => {
      const chain = [];
      let cert = req.socket.getPeerX509Certificate();
      if (cert && !req.socket.authorized) return res.writeHead(403).end();
      while (cert && !cert.raw.equals(new X509Certificate(certs.ca).raw)) {
        chain.push(cert);
        cert = cert.issuerCertificate;
        if (chain.length > 4) return res.writeHead(400).end();
      }
      const headers = encodeProxy(provider, chain);
      for (const name of ['authorization', 'content-type', 'cookie', 'accept'])
        if (req.headers[name]) headers[name] = req.headers[name];
      const outgoing = request(
        upstream,
        {
          method: req.method,
          path: req.url,
          headers,
          ca: certs.ca,
          ...certs.client,
          agent: false,
        },
        (reply) => {
          res.writeHead(reply.statusCode, reply.headers);
          reply.pipe(res);
        },
      );
      outgoing.on('error', () => res.writeHead(502).end());
      req.pipe(outgoing);
    },
  );
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const origin = 'https://127.0.0.1:' + server.address().port;
  return {
    send(ca, url, ...args) {
      const target = new URL(url);
      assert.equal(target.origin, upstream.origin);
      return tlsRequest(ca, origin + target.pathname + target.search, ...args);
    },
    async close() {
      server.close();
      server.closeAllConnections();
      await once(server, 'close');
    },
  };
}

export async function proxyContract(admin, base, certs, provider, reference, openProxy = edge) {
  const realm = 'edge-' + randomUUID();
  const alice = await tenant(admin, realm);
  let proxy;
  try {
    proxy = await openProxy(base, certs, provider);
    const root = base + '/realms/' + realm + '/protocol/openid-connect/';
    const client_id = 'edge-service';
    await admin.clients.create({
      clientId: client_id,
      clientAuthenticatorType: 'client-x509',
      serviceAccountsEnabled: true,
      directAccessGrantsEnabled: true,
      attributes: { ...certificateSettings, [binding]: 'true' },
    });
    const grant = (peer, extra = {}) =>
      proxy.send(certs.ca, root + 'token', peer, { client_id, grant_type: 'client_credentials', ...extra });
    for (const peer of [certs.client, certs.chain]) {
      const res = await grant(peer);
      assert.equal(
        res.status,
        200,
        provider +
          ' ' +
          (peer === certs.chain ? 'intermediate' : 'direct') +
          ' ' +
          res.json().error_description,
      );
      assert.deepEqual(decodeJwt(res.json().access_token).cnf, { 'x5t#S256': fingerprint(peer) });
    }
    assert.equal((await grant()).status, 401);
    assert.equal((await grant(certs.other)).status, 401);
    const pair = await grant(certs.client, {
      grant_type: 'password',
      username: 'alice',
      password: alice.password,
      scope: 'openid',
    });
    assert.equal(pair.status, 200);
    const { access_token, refresh_token } = pair.json();
    const userinfo = (peer) =>
      proxy.send(certs.ca, root + 'userinfo', peer, undefined, { authorization: 'Bearer ' + access_token });
    assert.equal((await userinfo(certs.client)).json().sub, alice.id);
    assert.equal((await userinfo(certs.renewed)).status, 401);
    const refresh = { grant_type: 'refresh_token', refresh_token };
    assert.equal((await grant(certs.renewed, refresh)).status, 401);
    assert.equal((await grant(certs.client, refresh)).status, 200);
    const api = admin.authenticationManagement;
    async function flow(alias, method) {
      const { id } = await api.createFlow({
        alias,
        providerId: 'basic-flow',
        topLevel: true,
        builtIn: false,
      });
      await execution(admin, alias, method, 'REQUIRED', certificateConfig);
      return id;
    }
    const direct = await flow('Edge grant', 'direct-grant-auth-x509-username');
    await admin.clients.create({
      clientId: 'edge-user',
      publicClient: true,
      directAccessGrantsEnabled: true,
      authenticationFlowBindingOverrides: { direct_grant: direct },
    });
    const user = await grant(certs.alice, {
      client_id: 'edge-user',
      grant_type: 'password',
      scope: 'openid',
    });
    assert.equal(user.status, 200, provider + ' user grant ' + user.json().error_description);
    assert.equal(decodeJwt(user.json().id_token).sub, alice.id);
    const { browser, redeem } = await browserApp(
      admin,
      base,
      realm,
      certs,
      await flow('Edge browser', browserProvider),
      {},
      proxy.send,
    );
    const portal = browser(certs.alice);
    const page = await portal.start();
    assert.equal(page.status, 200);
    assert.ok(page.text().includes('id="kc-x509-login-info"'));
    await redeem(await portal.submit(page, { login: 'Continue' }), alice, ['x509']);
    if (!reference) {
      const pending = browser(certs.alice);
      assert.equal((await pending.submit(await pending.start(), { login: 'Continue' }, null)).status, 400);
    }
    console.log(
      provider +
        ' passed proxy TLS, CA chains, token binding, UserInfo, refresh, direct grants and browser sign-in.',
    );
  } finally {
    await proxy?.close();
    await admin.realms.del({ realm });
  }
}

import { strict as assert } from 'node:assert';
import { randomUUID, X509Certificate } from 'node:crypto';
import { DOMParser } from '@xmldom/xmldom';
import { masterAdmin, tenant, post } from './fixture.mjs';

export async function providerMetadataContract(baseUrl, username, password) {
  const admin = await masterAdmin(baseUrl, username, password);
  const realm = 'metadata-' + randomUUID();
  const alice = await tenant(admin, realm);
  const api = admin.identityProviders,
    master = baseUrl + '/realms/master',
    root = baseUrl + '/realms/' + realm;
  const path = baseUrl + '/admin/realms/' + realm + '/identity-provider/';
  const discovery = master + '/.well-known/openid-configuration';
  const request = async (suffix, init = {}, token) =>
    fetch(path + suffix, {
      ...init,
      headers: { ...init.headers, authorization: 'Bearer ' + (token ?? (await admin.getAccessToken())) },
    });
  try {
    for (const providerId of ['oidc', 'keycloak-oidc', 'saml']) {
      const saml = providerId === 'saml',
        alias = 'source-' + providerId;
      const fromUrl = saml ? master + '/protocol/saml/descriptor' : discovery;
      const { metadataDescriptorUrl, ...settings } = await api.importFromUrl({ providerId, fromUrl });
      assert.equal(metadataDescriptorUrl, fromUrl);
      assert.equal(settings.validateSignature, 'true');
      const form = new FormData();
      form.set('providerId', providerId);
      form.set('file', await (await fetch(fromUrl)).blob(), saml ? 'metadata.xml' : 'metadata.json');
      const uploaded = await request('import-config', { method: 'POST', body: form });
      assert.equal(uploaded.status, 200);
      assert.deepEqual(await uploaded.json(), settings);
      if (saml) {
        assert.equal(settings.idpEntityId, master);
        assert.equal(settings.singleSignOnServiceUrl, master + '/protocol/saml');
        assert.equal(settings.postBindingAuthnRequest, 'true');
        assert.equal(settings.postBindingResponse, 'true');
        assert.equal(settings.postBindingLogout, 'true');
        assert.equal(settings.wantAuthnRequestsSigned, 'true');
        assert.match(settings.nameIDPolicyFormat, /:persistent$/);
        assert.ok(settings.signingCertificate.length > 256);
      } else {
        const endpoint = master + '/protocol/openid-connect/';
        assert.deepEqual(settings, {
          issuer: master,
          authorizationUrl: endpoint + 'auth',
          tokenUrl: endpoint + 'token',
          tokenIntrospectionUrl: endpoint + 'token/introspect',
          userInfoUrl: endpoint + 'userinfo',
          jwksUrl: endpoint + 'certs',
          logoutUrl: endpoint + 'logout',
          useJwksUrl: 'true',
          validateSignature: 'true',
        });
      }
      const config = saml
        ? { ...settings, entityId: 'urn:school:portal', wantAssertionsSigned: 'true' }
        : { ...settings, clientId: 'portal' };
      await api.create({ alias, providerId, enabled: true, config });
      const catalog = await api.findMapperTypes({ alias });
      assert.equal(Object.keys(catalog).length, providerId === 'keycloak-oidc' ? 11 : 10);
      for (const [id, m] of Object.entries(catalog)) {
        assert.equal(m.id, id);
        assert.ok(m.category && m.name && m.helpText);
        assert.ok(m.properties.every((p) => p.name && p.type));
      }
      assert.equal(catalog['hardcoded-attribute-idp-mapper'].properties[0].name, 'attribute');
      if (!saml) assert.equal(catalog['oidc-user-attribute-idp-mapper'].properties[2].defaultValue, 'false');
      assert.equal(await api.reloadKeys({ alias }), !saml);
      const res = await request('instances/' + alias + '/export');
      assert.equal(res.status, saml ? 200 : 204);
      if (saml) {
        const dynamic = {
          ...config,
          metadataDescriptorUrl: fromUrl,
          useMetadataDescriptorUrl: 'true',
          signingCertificate: '',
        };
        await api.update({ alias }, { alias, providerId, enabled: true, config: dynamic });
        assert.equal(await api.reloadKeys({ alias }), true);
        await admin.cache.clearKeysCache();
        assert.match(res.headers.get('content-type'), /xml/);
        const entity = new DOMParser().parseFromString(await res.text(), 'application/xml').documentElement;
        assert.equal(entity.getAttribute('entityID'), config.entityId);
        const elements = (name) =>
          Array.from(entity.getElementsByTagNameNS('urn:oasis:names:tc:SAML:2.0:metadata', name));
        const sp = elements('SPSSODescriptor')[0];
        assert.equal(sp.getAttribute('AuthnRequestsSigned'), 'true');
        assert.equal(sp.getAttribute('WantAssertionsSigned'), 'true');
        assert.ok(elements('KeyDescriptor').some((k) => k.getAttribute('use') === 'signing'));
        assert.equal(elements('NameIDFormat')[0].textContent, settings.nameIDPolicyFormat);
        const services = elements('AssertionConsumerService');
        assert.equal(services.length, 3);
        assert.match(services[0].getAttribute('Binding'), /HTTP-POST$/);
        assert.equal(services[0].getAttribute('isDefault'), 'true');
        assert.ok(
          services.every((e) => e.getAttribute('Location') === root + '/broker/' + alias + '/endpoint'),
        );
      }
    }
    const { keys } = await (await fetch(master + '/protocol/openid-connect/certs')).json();
    const certificate = keys.find((k) => k.use === 'sig' && k.x5c).x5c[0];
    const cert = new X509Certificate(Buffer.from(certificate, 'base64'));
    const form = new FormData();
    form.set('keystoreFormat', 'Certificate PEM');
    form.set('file', new Blob([cert.toString()]), 'identity.pem');
    const uploaded = await request('upload-certificate', { method: 'POST', body: form });
    assert.equal(uploaded.status, 200);
    assert.deepEqual(await uploaded.json(), {
      certificate,
      publicKey: cert.publicKey.export({ format: 'der', type: 'spki' }).toString('base64'),
    });
    await api.create({
      alias: 'static',
      providerId: 'oidc',
      config: { clientId: 'portal', useJwksUrl: 'false' },
    });
    assert.equal(await api.reloadKeys({ alias: 'static' }), false);
    for (const useJwksUrl of ['true', 'false']) {
      await assert.rejects(
        api.create({
          alias: 'missing-key-' + useJwksUrl,
          providerId: 'oidc',
          enabled: true,
          config: { clientId: 'portal', validateSignature: 'true', useJwksUrl },
        }),
        (e) => e.response?.status === 400,
      );
    }
    const [management] = await admin.clients.find({ clientId: 'realm-management' });
    for (const [name, read, manage] of [
      ['view-identity-providers', 200, 403],
      ['manage-identity-providers', 200, 200],
      ['view-realm', 403, 403],
      ['manage-realm', 403, 403],
    ]) {
      const role = await admin.clients.findRole({ id: management.id, roleName: name });
      const link = { id: alice.id, clientUniqueId: management.id, roles: [role] };
      await admin.users.addClientRoleMappings(link);
      const grant = await post(root + '/protocol/openid-connect/token', {
        username: 'alice',
        password: alice.password,
        client_id: 'admin-cli',
        grant_type: 'password',
      });
      assert.equal(grant.status, 200);
      const { access_token } = await grant.json();
      for (const [suffix, status] of [
        ['instances/source-oidc/mapper-types', read],
        ['instances/source-oidc/reload-keys', manage],
        ['instances/source-saml/export', read],
        ['import-config', manage],
      ]) {
        const init =
          suffix === 'import-config'
            ? {
                method: 'POST',
                headers: { 'content-type': 'application/json' },
                body: JSON.stringify({ providerId: 'oidc', fromUrl: discovery }),
              }
            : {};
        const res = await request(suffix, init, access_token);
        await res.arrayBuffer();
        assert.equal(res.status, status, name + ' ' + suffix);
      }
      const clear = await fetch(baseUrl + '/admin/realms/' + realm + '/clear-keys-cache', {
        method: 'POST',
        headers: { authorization: 'Bearer ' + access_token },
      });
      assert.equal(clear.status, name === 'manage-realm' ? 204 : 403, name + ' clear keys');
      await admin.users.delClientRoleMappings(link);
    }
    return 'Provider discovery, certificate upload, mapper catalogs, key reload, SAML export and access checks passed';
  } finally {
    await admin.realms.del({ realm });
  }
}

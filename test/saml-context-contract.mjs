import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { SAML, ValidateInResponseTo } from '@node-saml/node-saml';
import { masterAdmin, tenant } from './fixture.mjs';
import { submit } from './forms.mjs';
import { certificate, serviceProvider } from './saml-contract.mjs';

export async function samlContextContract(base, username, password) {
  const admin = await masterAdmin(base, username, password);
  const realm = 'saml-context-' + randomUUID();
  const alice = await tenant(admin, realm);
  try {
    const issuer = base + '/realms/' + realm,
      entryPoint = issuer + '/protocol/saml';
    const entity = 'https://services.example.org/sp',
      acs = 'https://services.example.org/acs';
    const config = serviceProvider(entity, acs);
    const app = await admin.clients.create(config);
    const idpCert = certificate(await (await fetch(entryPoint + '/descriptor')).text(), issuer).toString();
    const low = 'urn:level:low',
      basic = 'urn:level:normal',
      strong = 'urn:level:high',
      unknown = 'urn:level:unknown';
    async function check(contexts, expected, comparison = 'exact') {
      const sp = new SAML({
        issuer: entity,
        callbackUrl: acs,
        entryPoint,
        idpCert,
        idpIssuer: issuer,
        audience: entity,
        wantAssertionsSigned: true,
        wantAuthnResponseSigned: true,
        validateInResponseTo: ValidateInResponseTo.always,
        authnContext: contexts,
        racComparison: comparison,
      });
      const page = await fetch(await sp.getAuthorizeUrlAsync('return', {}));
      const result =
        expected === 'invalid' ? page : await submit(page, { username: 'alice', password: alice.password });
      if (expected === 'insufficient') {
        assert.equal(result.status, 400);
        return;
      }
      assert.equal(result.status, 200);
      const SAMLResponse = (await result.text()).match(/name="SAMLResponse" value="([^"]+)"/)?.[1];
      assert.ok(SAMLResponse);
      if (expected === 'invalid') {
        const xml = Buffer.from(SAMLResponse, 'base64').toString();
        assert.match(xml, /status:NoAuthnContext/);
        assert.doesNotMatch(xml, /<(?:\w+:)?Assertion[ >]/);
        return;
      }
      const { profile } = await sp.validatePostResponseAsync({ SAMLResponse });
      assert.equal(profile.nameID, 'alice@example.org');
      assert.match(profile.getAssertionXml(), /ac:classes:unspecified/);
    }
    await check([unknown], 'ok');
    await admin.realms.update(
      { realm },
      {
        attributes: {
          'acr.loa.map': JSON.stringify({ normal: 1, strong: 2 }),
          'acr.uri.map': JSON.stringify({ normal: basic, strong }),
        },
      },
    );
    await check([unknown], 'invalid');
    await check([strong], 'insufficient');
    await check([unknown, basic], 'ok');
    await admin.clients.update(app, {
      attributes: {
        ...config.attributes,
        'acr.loa.map': JSON.stringify({ [basic]: 1, [low]: 0, [strong]: 2 }),
        'minimum.acr.value': basic,
      },
    });
    await check([low], 'invalid');
    await check([low], 'ok', 'minimum');
    await check([low], 'invalid', 'maximum');
    await check([low], 'ok', 'better');
    await check([strong], 'invalid', 'better');
    await check([basic], 'insufficient', 'better');
    return 'SAML requested authentication contexts, realm and application maps, minimum levels and comparisons passed';
  } finally {
    await admin.realms.del({ realm });
  }
}

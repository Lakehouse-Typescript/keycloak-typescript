import { directoryFixture } from '../test/ldap-fixture.mjs';
import { ldapContract, competingDirectorySync } from '../test/ldap-contract.mjs';
import { oauthInbox, smtpOAuthContract } from '../test/smtp-oauth-contract.mjs';
import { concurrentGrants } from '../test/jwt-grant-contract.mjs';
import { cibaConcurrency } from '../test/ciba-contract.mjs';
import { concurrentSamlReturns } from '../test/saml-frontchannel-contract.mjs';
import { concurrentArtifacts } from '../test/saml-artifact-contract.mjs';
import { scopedPreview } from '../test/authorization-attributes-contract.mjs';
import { concurrentRotation } from '../test/refresh-rotation-contract.mjs';
import { concurrentShares } from '../test/sharing-contract.mjs';
import { masterAdmin } from '../test/fixture.mjs';
import { competingProofs } from '../test/dpop-contract.mjs';
import { competingAssertions } from '../test/client-assertion-contract.mjs';
import { managementContract, legacy, concurrentPermissions } from '../test/management-contract.mjs';
import { clientTypeContract } from '../test/client-type-contract.mjs';
import { competingWorkers } from '../test/workflow-workers.mjs';
import { simultaneousRotations } from '../test/client-policy-contract.mjs';
import { registrationConcurrency } from '../test/registration-contract.mjs';
import { suites } from '../test/suites.mjs';
import { randomUUID } from 'node:crypto';
import { createKeycloakServer } from '../dist/index.js';
const { TEST_DB_TYPE: type, TEST_DB_URL: url } = process.env;
if (!['postgres', 'mysql'].includes(type) || !url || !new URL(url).pathname.endsWith('_test'))
  throw Error('Set TEST_DB_TYPE and TEST_DB_URL for a dedicated database ending in _test');
const bootstrapAdmin = { username: 'local-check', password: process.env.TEST_ADMIN_PASSWORD || randomUUID() };
console.log(await concurrentSamlReturns({ type, url }, bootstrapAdmin));
console.log(await concurrentArtifacts({ type, url }, bootstrapAdmin));
console.log(await competingWorkers({ type, url }, bootstrapAdmin));
console.log(await competingAssertions({ type, url }, bootstrapAdmin));
console.log(await competingProofs({ type, url }, bootstrapAdmin));
console.log(await concurrentRotation({ type, url }, bootstrapAdmin));
console.log(await cibaConcurrency({ type, url }, bootstrapAdmin));
console.log(await concurrentGrants({ type, url }, bootstrapAdmin));
if (process.env.LDAP_TEST_JAR) {
  const service = await directoryFixture();
  try {
    console.log(await competingDirectorySync({ type, url }, bootstrapAdmin, service));
    const directory = await createKeycloakServer({
      storage: { type, url },
      bootstrapAdmin,
      port: 0,
      ldapOrigins: [service.url],
    });
    try {
      console.log(
        await ldapContract(
          await directory.listen(),
          bootstrapAdmin.username,
          bootstrapAdmin.password,
          service,
        ),
      );
    } finally {
      await directory.close();
    }
  } finally {
    await service.close();
  }
}
const inbox = await oauthInbox();
try {
  const server = await createKeycloakServer({
    smtpTokenOrigins: [inbox.origin],
    port: 0,
    features: ['client-types', legacy],
    storage: { type, url },
    bootstrapAdmin,
    onError: (e) => console.error(e.code),
  });
  try {
    const baseUrl = await server.listen();
    console.log(await smtpOAuthContract(baseUrl, bootstrapAdmin.username, bootstrapAdmin.password, inbox));
    console.log(await managementContract(baseUrl, bootstrapAdmin.username, bootstrapAdmin.password));
    console.log(await scopedPreview(baseUrl, bootstrapAdmin.username, bootstrapAdmin.password));
    console.log(
      await concurrentShares(await masterAdmin(baseUrl, bootstrapAdmin.username, bootstrapAdmin.password)),
    );
    console.log(await concurrentPermissions(baseUrl, bootstrapAdmin.username, bootstrapAdmin.password));
    console.log(await clientTypeContract(baseUrl, bootstrapAdmin.username, bootstrapAdmin.password));
    console.log(await simultaneousRotations(baseUrl, bootstrapAdmin.username, bootstrapAdmin.password));
    console.log(await registrationConcurrency(baseUrl, bootstrapAdmin.username, bootstrapAdmin.password));
    for (const suite of suites.values())
      console.log(await suite(baseUrl, bootstrapAdmin.username, bootstrapAdmin.password));
  } finally {
    await server.close();
  }
} finally {
  await inbox.close();
}

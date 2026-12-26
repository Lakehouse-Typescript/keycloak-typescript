import { oauthInbox, smtpOAuthContract } from '../test/smtp-oauth-contract.mjs';
import { fixture } from '../test/fixture.mjs';

const { REFERENCE_URL, REFERENCE_USER, REFERENCE_PASSWORD } = process.env;
const service = await oauthInbox();
try {
  if (REFERENCE_URL) {
    if (
      !['localhost', '127.0.0.1', '[::1]'].includes(new URL(REFERENCE_URL).hostname) ||
      !REFERENCE_USER ||
      !REFERENCE_PASSWORD
    )
      throw Error('Use a loopback reference server with test credentials');
    console.log(await smtpOAuthContract(REFERENCE_URL, REFERENCE_USER, REFERENCE_PASSWORD, service));
  } else {
    const { server, baseUrl, bootstrapAdmin } = await fixture(null, {
      smtpTokenOrigins: [service.origin],
    });
    try {
      console.log(
        await smtpOAuthContract(baseUrl, bootstrapAdmin.username, bootstrapAdmin.password, service),
      );
    } finally {
      await server.close();
    }
  }
} finally {
  await service.close();
}

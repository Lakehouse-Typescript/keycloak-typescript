import { channelFixture, cibaContract } from '../test/ciba-contract.mjs';
import { fixture } from '../test/fixture.mjs';

const { REFERENCE_URL, REFERENCE_USER, REFERENCE_PASSWORD } = process.env;
const service = await channelFixture(REFERENCE_URL ? Number(process.env.CIBA_TEST_PORT ?? 19652) : 0);
try {
  if (REFERENCE_URL) {
    if (
      !['localhost', '127.0.0.1', '[::1]'].includes(new URL(REFERENCE_URL).hostname) ||
      !REFERENCE_USER ||
      !REFERENCE_PASSWORD
    )
      throw Error('Use a loopback reference server with test credentials');
    console.log(await cibaContract(REFERENCE_URL, REFERENCE_USER, REFERENCE_PASSWORD, service));
  } else {
    const { server, baseUrl, bootstrapAdmin } = await fixture(null, {
      cibaAuthenticationChannel: service.origin + '/approve',
      cibaNotificationOrigins: [service.origin],
    });
    try {
      console.log(await cibaContract(baseUrl, bootstrapAdmin.username, bootstrapAdmin.password, service));
    } finally {
      await server.close();
    }
  }
} finally {
  await service.close();
}

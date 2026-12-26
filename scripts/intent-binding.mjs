import { intentEndpoint, intentContract } from '../test/intent-binding-contract.mjs';
import { fixture } from '../test/fixture.mjs';

const { REFERENCE_URL, REFERENCE_USER, REFERENCE_PASSWORD } = process.env;
const service = await intentEndpoint();
try {
  if (REFERENCE_URL) {
    if (
      !['localhost', '127.0.0.1', '[::1]'].includes(new URL(REFERENCE_URL).hostname) ||
      !REFERENCE_USER ||
      !REFERENCE_PASSWORD
    )
      throw Error('Use a loopback reference server with test credentials');
    console.log(await intentContract(REFERENCE_URL, REFERENCE_USER, REFERENCE_PASSWORD, service));
  } else {
    const { server, baseUrl, bootstrapAdmin } = await fixture(null, {
      intentBindingOrigins: [service.origin],
    });
    try {
      console.log(await intentContract(baseUrl, bootstrapAdmin.username, bootstrapAdmin.password, service));
    } finally {
      await server.close();
    }
  }
} finally {
  await service.close();
}

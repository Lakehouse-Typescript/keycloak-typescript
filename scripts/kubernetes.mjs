import { fixture } from '../test/fixture.mjs';
import { privateCluster, privateContract } from '../test/kubernetes-contract.mjs';
const { TEST_DB_TYPE: type, TEST_DB_URL: url } = process.env;
if (
  (type || url) &&
  (!['postgres', 'mysql'].includes(type) || !url || !new URL(url).pathname.endsWith('_test'))
)
  throw Error('Use a dedicated test database');
const cluster = await privateCluster();
let app;
try {
  app = await fixture(null, {
    kubernetesClusters: [cluster.options],
    ...(type ? { storage: { type, url } } : {}),
  });
  await privateContract(app.admin, cluster);
} finally {
  await app?.server.close();
  await cluster.close();
}

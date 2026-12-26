import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { randomUUID } from 'node:crypto';
import { logoutFixture } from './logout-browser-fixture.mjs';
import { post } from '../test/fixture.mjs';
import { hardcoded } from '../test/authorization-attributes-contract.mjs';
import { audienceMapper } from '../test/exchange.mjs';
const adapter = new URL(import.meta.resolve('keycloak-js'));
const files = new Map(
  await Promise.all(
    ['keycloak.js', 'deprecations.js', 'keycloak-authz.js'].map(async (name) => [
      '/' + name,
      await readFile(new URL(name, adapter)),
    ]),
  ),
);
let config;
function receive(req, res) {
  if (files.has(req.url)) {
    res.setHeader('content-type', 'application/javascript');
    return res.end(files.get(req.url));
  }
  if (req.url !== '/app') {
    res.writeHead(404);
    return res.end();
  }
  res.setHeader('content-type', 'text/html');
  res.end(`<!doctype html><main>Signing in</main><script type="module">
 import Keycloak from '/keycloak.js';
 import Authorization from '/keycloak-authz.js';
 const kc=new Keycloak(${JSON.stringify(config)});
 if(!await kc.init({checkLoginIframe:false,pkceMethod:'S256'})){
 await kc.login();
 }else{
 const authz=new Authorization(kc);
 window.ask=(input)=>new Promise((resolve,reject)=>{
 const request=input.ticket?authz.authorize(input):authz.entitlement('reports',input);
 request.then(value=>{
 const token=JSON.parse(atob(value.split('.')[1].replaceAll('-','+').replaceAll('_','/')));
 resolve({aud:token.aud,azp:token.azp,permissions:token.authorization.permissions,stored:value===authz.rpt});
 },()=>resolve('denied'),()=>reject(Error('Authorization request failed')));
 });
 window.billing=()=>[kc.tokenParsed.billing,kc.idTokenParsed.billing];
 window.renew=()=>kc.updateToken(-1);
 window.share=async(id,scopes)=>{
 const url=kc.authServerUrl+'/realms/'+kc.realm+'/account/resources/'+id+'/permissions';
 const headers={authorization:'Bearer '+kc.token,accept:'application/json','content-type':'application/json'};
 const response=await fetch(url,{method:'PUT',headers,body:JSON.stringify([{username:'bob',scopes}])});
 if(response.status!==204)throw Error('Share update failed');
 const result=await fetch(url,{headers});
 if(!result.ok)throw Error('Permission query failed');
 return (await result.json()).map(({username,scopes})=>({username,scopes}));
 };
 document.querySelector('main').textContent='Ready';
 }
 </script>`);
}
await logoutFixture(async ({ admin, id, realm, origin, browser, password, root }) => {
  config = { realm, url: new URL(root).origin, clientId: 'portal' };
  const clients = admin.clients,
    client_secret = randomUUID();
  const server = await clients.create({
    clientId: 'reports',
    secret: client_secret,
    directAccessGrantsEnabled: true,
    serviceAccountsEnabled: true,
    authorizationServicesEnabled: true,
  });
  const view = await clients.createAuthorizationScope(server, { name: 'view' }),
    edit = await clients.createAuthorizationScope(server, { name: 'edit' }),
    publish = await clients.createAuthorizationScope(server, { name: 'publish' });
  const report = await clients.createResource(server, {
    name: 'Report',
    type: 'urn:app:report',
    scopes: [view, edit, publish],
  });
  await admin.realms.update({ realm }, { userManagedAccessAllowed: true });
  const bobPassword = randomUUID();
  const bob = await admin.users.create({
    username: 'bob',
    enabled: true,
    firstName: 'Bob',
    lastName: 'Jones',
    email: 'bob@example.org',
    credentials: [{ type: 'password', value: bobPassword, temporary: false }],
  });
  const shared = await clients.createResource(server, {
    name: 'Team notes',
    owner: { id: bob.id },
    ownerManagedAccess: true,
    scopes: [view, edit],
  });
  const owned = await clients.createResource(server, {
    name: 'Personal report',
    owner: { id },
    ownerManagedAccess: true,
    scopes: [view, edit],
  });
  const region = await clients.createPolicy(
    { ...server, type: 'regex' },
    {
      name: 'Billing region',
      type: 'regex',
      targetClaim: 'billing.region',
      pattern: 'eu',
      targetContextAttributes: false,
    },
  );
  const policy = await clients.createPolicy(
    { ...server, type: 'user' },
    { type: 'user', name: 'Reporter', users: [id] },
  );
  await clients.createPermission(
    { ...server, type: 'scope' },
    {
      name: 'Report access',
      type: 'scope',
      resources: [report._id],
      scopes: [view.id, edit.id],
      policies: [policy.id, region.id],
    },
  );
  const approval = await clients.createPolicy(
    { ...server, type: 'regex' },
    {
      type: 'regex',
      name: 'Review state',
      targetClaim: 'review',
      pattern: 'approved',
      targetContextAttributes: true,
    },
  );
  await clients.createPermission(
    { ...server, type: 'scope' },
    {
      type: 'scope',
      name: 'Release reviewed reports',
      resources: [report._id],
      scopes: [publish.id],
      policies: [approval.id],
    },
  );
  await clients.create({
    clientId: config.clientId,
    publicClient: true,
    redirectUris: [origin + '/app'],
    webOrigins: [origin],
    protocolMappers: [
      audienceMapper('reports'),
      hardcoded('billing.region', 'eu'),
      hardcoded('billing.total', '42', 'int'),
    ],
  });
  const pat = await (
    await post(root + 'token', { grant_type: 'client_credentials', client_id: 'reports', client_secret })
  ).json();
  const ticket = async (scope = 'edit', claims, resource_id = report._id) => {
    const r = await fetch(config.url + '/realms/' + realm + '/authz/protection/permission', {
      method: 'POST',
      headers: { authorization: 'Bearer ' + pat.access_token, 'content-type': 'application/json' },
      body: JSON.stringify([{ resource_id, resource_scopes: [scope], claims }]),
    });
    assert.equal(r.status, 201);
    return (await r.json()).ticket;
  };
  const page = await browser.newPage();
  page.setDefaultTimeout(12000);
  let discoveries = 0;
  page.on('response', (r) => {
    if (r.url().endsWith('/.well-known/uma2-configuration') && r.status() === 200) discoveries++;
  });
  await page.goto(origin + '/app');
  await page.locator('#username').fill('alice');
  await page.locator('#password').fill(password);
  await page.locator('#kc-login').click();
  await page.getByText('Ready', { exact: true }).waitFor();
  const billing = { region: 'eu', total: 42 };
  const checkMapped = async () =>
    assert.deepEqual(await page.evaluate(() => window.billing()), [billing, billing]);
  await checkMapped();
  const ask = (data) => page.evaluate((input) => window.ask(input), data);
  const direct = (scope) => ask({ permissions: [{ id: report._id, scopes: [scope] }] });
  assert.equal(await direct('publish'), 'denied');
  const check = (grant, scopes) => {
    assert.equal(grant.stored, true);
    assert.equal(grant.azp, 'portal');
    assert.equal(grant.aud, 'reports');
    assert.equal(grant.permissions.length, 1);
    assert.equal(grant.permissions[0].rsid, report._id);
    assert.deepEqual(grant.permissions[0].scopes.sort(), scopes);
  };
  // The adapter sends its cached RPT on every entitlement request.
  const byType = () => ask({ permissions: [{ id: 'resource-type:urn:app:report', scopes: ['view'] }] });
  check(await byType(), ['view']);
  assert.equal(await byType(), 'denied');
  check(await direct('view'), ['view']);
  assert.equal(await page.evaluate(() => window.renew()), true);
  await checkMapped();
  check(await ask({ ticket: await ticket() }), ['edit', 'view']);
  check(await ask({ ticket: await ticket(), metadata: { responsePermissionsLimit: 1 } }), ['edit']);
  check(await ask({ ticket: await ticket(), incrementalAuthorization: false }), ['edit']);
  const claims = { review: ['approved'] };
  assert.equal(
    await ask({
      permissions: [{ id: report._id, scopes: ['publish'] }],
      claimToken: Buffer.from(JSON.stringify(claims)).toString('base64url'),
      claimTokenFormat: 'urn:ietf:params:oauth:token-type:jwt',
      incrementalAuthorization: false,
    }),
    'denied',
  );
  const approved = await ask({ ticket: await ticket('publish', claims), incrementalAuthorization: false });
  check(approved, ['publish']);
  assert.deepEqual(approved.permissions[0].claims, claims);
  check(await ask({ ticket: await ticket('edit', undefined, 'Report'), incrementalAuthorization: false }), [
    'edit',
  ]);
  check(await ask({ ticket: await ticket('publish', claims, null), incrementalAuthorization: false }), [
    'publish',
  ]);
  const policyUrl = config.url + '/realms/' + realm + '/authz/protection/uma-policy/';
  const bobLogin = await post(root + 'token', {
    grant_type: 'password',
    username: 'bob',
    password: bobPassword,
    client_id: 'reports',
    client_secret,
  });
  assert.equal(bobLogin.status, 200);
  const headers = {
    authorization: 'Bearer ' + (await bobLogin.json()).access_token,
    'content-type': 'application/json',
  };
  const notes = async () =>
    ask({
      ticket: await ticket('view', undefined, shared._id),
      submitRequest: false,
      incrementalAuthorization: false,
    });
  assert.equal(await notes(), 'denied');
  const created = await fetch(policyUrl + shared._id, {
    method: 'POST',
    headers,
    body: JSON.stringify({ name: 'Notes readers', users: ['alice'], scopes: ['view'] }),
  });
  assert.equal(created.status, 200);
  const permission = await created.json();
  // Entitlement sends the prior RPT. The new request has no review approval.
  const added = await ask({ permissions: [{ id: shared._id, scopes: ['view'] }] });
  assert.deepEqual(added.permissions, [{ rsid: shared._id, rsname: 'Team notes', scopes: ['view'] }]);
  const grant = await notes();
  assert.deepEqual(grant.permissions, [{ rsid: shared._id, rsname: 'Team notes', scopes: ['view'] }]);
  assert.equal((await fetch(policyUrl + permission.id, { method: 'DELETE', headers })).status, 204);
  assert.equal(await notes(), 'denied');
  assert.equal(discoveries, 1);
  const share = (scopes) =>
    page.evaluate(({ id, scopes }) => window.share(id, scopes), { id: owned._id, scopes });
  assert.deepEqual(await share(['view']), [{ username: 'bob', scopes: ['view'] }]);
  assert.deepEqual(await share([]), []);
  console.log(
    'Chrome and keycloak-js verified nested token claims, UMA discovery, denial, entitlements, renewal, incremental grants, permission limits, resource types, named and scope tickets, claims, owner policies and cross-origin sharing',
  );
}, receive);

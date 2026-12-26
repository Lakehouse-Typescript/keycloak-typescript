import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { logoutFixture } from './logout-browser-fixture.mjs';

const adapter = new URL(import.meta.resolve('keycloak-js'));
const files = new Map(
  await Promise.all(
    ['keycloak.js', 'deprecations.js'].map(async (name) => [
      '/' + name,
      await readFile(new URL(name, adapter)),
    ]),
  ),
);
let settings;
const visits = [];
function receive(req, res) {
  if (files.has(req.url)) {
    res.setHeader('content-type', 'application/javascript');
    return res.end(files.get(req.url));
  }
  if (!['/implicit', '/hybrid'].includes(req.url)) {
    if (req.url !== '/favicon.ico') visits.push(new URL(req.url, 'http://localhost').searchParams.size);
    res.writeHead(404);
    return res.end();
  }
  res.setHeader('content-type', 'text/html');
  const flow = req.url.slice(1);
  res.end(`<!doctype html><main>Starting</main><script type="module">
    import Keycloak from '/keycloak.js';
    const output=document.querySelector('main');
    const flow=${JSON.stringify(flow)};
    const kc=new Keycloak({... ${JSON.stringify(settings)},clientId:flow});
    const fields=new URLSearchParams(location.hash.slice(1));
    const received=[...fields.keys()].sort();
    try{
      const ready=await kc.init({flow,pkceMethod:'S256',checkLoginIframe:false,scope:'email'});
      if (!ready) await kc.login();
      else{
        const info=await kc.loadUserInfo();
        const hasRefresh=!!kc.refreshToken;
        const idMatch=kc.idTokenParsed.sub===info.sub&&kc.tokenParsed.sub===info.sub;
        const refreshed=hasRefresh?await kc.updateToken(-1):false;
        output.textContent=JSON.stringify({received,hasRefresh,refreshed,idMatch,email:info.email,clean:!location.search&&!location.hash});
        output.id='ready';
      }
    }catch(e){output.textContent=e.name;output.id='failed';}
  </script>`);
}
await logoutFixture(async ({ admin, origin, realm, root, password, browser }) => {
  settings = { url: new URL(root).origin, realm };
  for (const flow of ['implicit', 'hybrid']) {
    const hybrid = flow === 'hybrid';
    const redirect_uri = origin + '/' + flow;
    await admin.clients.create({
      clientId: flow,
      implicitFlowEnabled: true,
      standardFlowEnabled: hybrid,
      publicClient: true,
      webOrigins: [origin],
      redirectUris: [redirect_uri],
      attributes: { 'pkce.code.challenge.method': 'S256' },
    });
    const page = await browser.newPage();
    page.setDefaultTimeout(10000);
    await page.goto(redirect_uri);
    await page.locator('#username').fill('alice');
    await page.locator('#password').fill(password);
    await page.locator('#kc-login').click();
    const output = page.locator('#ready,#failed');
    await output.waitFor();
    assert.equal(await output.getAttribute('id'), 'ready');
    const result = JSON.parse(await output.textContent());
    assert.ok(result.clean && result.idMatch);
    assert.equal(result.email, 'alice@example.org');
    assert.equal(result.hasRefresh, hybrid);
    assert.equal(result.refreshed, hybrid);
    assert.equal(result.received.includes('code'), hybrid);
    for (const name of ['id_token', 'access_token', 'state', 'session_state', 'expires_in', 'token_type'])
      assert.ok(result.received.includes(name));
    assert.equal(result.received.includes('refresh_token'), false);
    assert.equal(visits.length, 0);
    await page.close();
    console.log(
      'Keycloak JavaScript ' + flow + ' sign-in, fragment cleanup, UserInfo and refresh behavior passed',
    );
  }
}, receive);

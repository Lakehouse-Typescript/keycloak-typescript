import { strict as assert } from 'node:assert';
import { logoutFixture } from './logout-browser-fixture.mjs';
await logoutFixture(
  async ({
    id,
    admin,
    realm,
    browser,
    root,
    client_secret,
    redirect_uri,
    visit,
    exchange,
    submit,
    cookies,
    sessions,
    logout,
  }) => {
    for (const clientId of ['one', 'two'])
      await admin.clients.create({
        clientId,
        secret: client_secret,
        redirectUris: [redirect_uri],
        attributes: { 'post.logout.redirect.uris': '+' },
      });
    const first = await browser.newPage(),
      second = await browser.newPage();
    await visit(first);
    const one = await submit(first);
    await visit(second);
    const other = await submit(second);
    const state = 'app /?& =ü';
    const fields = { client_id: 'one', post_logout_redirect_uri: redirect_uri, state };
    await logout(first, { ...fields, id_token_hint: other.id_token });
    assert.equal(await first.locator('#kc-logout').count(), 1);
    assert.equal((await sessions()).length, 2);
    await first.locator('#kc-logout').click();
    await first.waitForURL(redirect_uri + '*');
    assert.equal(new URL(first.url()).searchParams.get('state'), state);
    const remaining = await sessions();
    assert.ok(remaining.includes(one.session_state));
    assert.ok(!remaining.includes(other.session_state));
    assert.equal((await cookies(first)).length, 0);
    await admin.users.logout({ id });
    await visit(first);
    const fresh = await submit(first);
    await visit(first, {}, 'two');
    const again = await exchange(first, 'two');
    assert.ok(again.session_state === fresh.session_state);
    const endpoint = root + 'logout';
    await Promise.all([
      first.waitForURL(endpoint),
      first.evaluate(
        ({ endpoint, fields }) => {
          const form = document.createElement('form');
          form.method = 'post';
          form.acceptCharset = 'UTF-8';
          form.action = endpoint;
          for (const [name, value] of Object.entries(fields)) {
            const input = document.createElement('input');
            input.type = 'hidden';
            input.name = name;
            input.value = value;
            form.append(input);
          }
          document.body.append(form);
          form.submit();
        },
        { endpoint, fields },
      ),
    ]);
    assert.equal(await first.locator('#kc-logout').count(), 1);
    assert.equal((await sessions()).length, 1);
    await first.locator('#kc-logout').click();
    await first.waitForURL(redirect_uri + '*');
    assert.equal(new URL(first.url()).searchParams.get('state'), state);
    assert.equal((await sessions()).length, 0);
    assert.equal((await cookies(first)).length, 0);
    await visit(first);
    await submit(first);
    await logout(first, {});
    const action = new URL(
      await first.locator('form[action*="logout-confirm"]').getAttribute('action'),
      first.url(),
    );
    action.searchParams.set('kc_locale', 'en');
    await first.goto(action.href);
    await first.locator('#kc-logout').click();
    assert.ok((await first.locator('body').innerText()).includes('You are logged out'));
    assert.equal((await sessions()).length, 0);
    const revisited = await first.goto(action.href);
    assert.equal(revisited.status(), 400);
    assert.ok((await first.locator('body').innerText()).includes('You are logged out'));
    await admin.realms.update({ realm }, { accessTokenLifespan: 1 });
    await visit(first);
    const short = await submit(first);
    assert.ok(short.expires_in <= 1);
    await new Promise((resolve) => setTimeout(resolve, 2100));
    await logout(first, { ...fields, id_token_hint: short.id_token });
    await first.waitForURL(redirect_uri + '*');
    assert.equal((await sessions()).length, 0);
    assert.equal((await cookies(first)).length, 0);
    console.log('Confirmed browser logout, independent sessions and linked clients passed');
  },
);

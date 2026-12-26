import { strict as assert } from 'node:assert';

export async function localizationContract(admin, baseUrl, realm) {
  const root = baseUrl + '/admin/realms/' + realm + '/localization/';
  const selectedLocale = 'de';
  const request = async (path, method = 'GET', body, status = 204) => {
    const res = await fetch(root + path, {
      method,
      headers: {
        authorization: 'Bearer ' + (await admin.getAccessToken()),
        ...(body === undefined ? {} : { 'content-type': 'application/json' }),
      },
      body: JSON.stringify(body),
    });
    assert.equal(res.status, status, method + ' ' + path);
    return res;
  };
  await admin.realms.update(
    { realm },
    { internationalizationEnabled: true, supportedLocales: ['en', 'de', 'de-AT'], defaultLocale: 'en' },
  );
  assert.deepEqual((await admin.realms.findOne({ realm })).supportedLocales.sort(), ['de', 'de-AT', 'en']);
  await request('en', 'POST', { doLogIn: 'Enter', password: 'Passphrase' });
  await request('de', 'POST', { doLogIn: 'Einloggen', username: 'Name' });
  await request('de', 'POST', { username: 'Benutzername' });
  await admin.realms.addLocalization({ realm, selectedLocale, key: 'doLogIn' }, 'Anmelden');
  const text = await request('de/doLogIn', 'GET', undefined, 200);
  assert.match(text.headers.get('content-type'), /^text\/plain/);
  assert.equal(await text.text(), 'Anmelden');
  assert.deepEqual((await admin.realms.getRealmSpecificLocales({ realm })).sort(), ['de', 'en']);
  assert.deepEqual(await admin.realms.getRealmLocalizationTexts({ realm, selectedLocale }), {
    doLogIn: 'Anmelden',
    username: 'Benutzername',
  });
  assert.deepEqual(
    await (await request('de?useRealmDefaultLocaleFallback=true', 'GET', undefined, 200)).json(),
    { password: 'Passphrase', doLogIn: 'Anmelden', username: 'Benutzername' },
  );
  await admin.realms.deleteRealmLocalizationTexts({ realm, selectedLocale, key: 'username' });
  await request('de/username', 'GET', undefined, 404);
  await request('de', 'DELETE');
  await request('de', 'DELETE', undefined, 404);
  await request('en', 'DELETE');
  assert.deepEqual(await admin.realms.getRealmSpecificLocales({ realm }), []);
}

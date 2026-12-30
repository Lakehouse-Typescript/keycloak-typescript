import { vcEnabled } from '../oidc/vc-config.js';
import { version } from '../version.js';
import { actionEnabled, authentication, deleteAccountAction } from '../browser/flows.js';
import { translations, selectLocale, setThemeMessages } from '../browser/localization.js';
import type { Realm } from '../model.js';
import { createHash } from 'node:crypto';
import { readFile, mkdir, writeFile, rename } from 'node:fs/promises';
import { join } from 'node:path';
import { unzipSync } from 'fflate';
import { getProperties } from 'properties-file';
import type { FastifyInstance, FastifyReply } from 'fastify';
import { digest, fail, now, random } from '../http.js';
import type { DB } from '../database.js';
import { account, requireAccountClient } from '../account/account.js';
import { Tokens } from '../oidc/tokens.js';
import { Directory, realmByName } from '../model.js';

const artifacts = {
  'keycloak-account-ui': 'b10f6a4f6088a81308ec4b1e78a47aaa86b9c75e9274b3b4d9c19f4224ed3b9f',
  'keycloak-admin-ui': '97f22ec5000b206d0dae9d0a8732d7c1ba2e31fa58983e5793509d15c5095e80',
  'keycloak-themes': 'bb174cbfa8e4a13af0987a18127547f3fd2c83adc6e39bb87f913987629a20ae',
  'keycloak-themes-vendor': '036ce17a2676f57d37ca760195df5371507ef62db973c51d00cce054c6cfca75',
};
type Bundle = keyof typeof artifacts;
const bundles = Object.keys(artifacts) as Bundle[];
const filename = (bundle: Bundle) => bundle + '-' + version + '.jar';
function verify(bundle: Bundle, bytes: Uint8Array) {
  if (createHash('sha256').update(bytes).digest('hex') !== artifacts[bundle])
    throw Error('Unexpected checksum for ' + bundle);
}
export async function installConsoles(directory: string) {
  await mkdir(directory, { recursive: true });
  for (const name of bundles) {
    const file = filename(name);
    const response = await fetch(
      'https://repo.maven.apache.org/maven2/org/keycloak/' + name + '/' + version + '/' + file,
      { signal: AbortSignal.timeout(90000) },
    );
    if (!response.ok) throw Error('Could not load ' + file + ' (' + response.status + ')');
    const bytes = new Uint8Array(await response.arrayBuffer());
    verify(name, bytes);
    const temp = join(directory, file + '.' + random());
    await writeFile(temp, bytes, { flag: 'wx' });
    await rename(temp, join(directory, file));
  }
}
type UI = 'admin' | 'account';
const types: Record<string, string> = {
  js: 'text/javascript',
  css: 'text/css',
  woff2: 'font/woff2',
  woff: 'font/woff',
  svg: 'image/svg+xml',
  png: 'image/png',
  json: 'application/json',
  ico: 'image/x-icon',
  gif: 'image/gif',
  jpg: 'image/jpeg',
};
const uiTheme = { admin: 'keycloak.v2', account: 'keycloak.v3' };
const root = '/resources/' + version + '/';
// Save the console route in this tab. OAuth redirect URIs must be fragment-free.
const preserveRoute = `(() => {
  const url = new URL(location.href);
  const param = 'kc_console_route';
  const key = param + ':' + url.pathname;
  const callback = url.searchParams.has('state') && (url.searchParams.has('code') || url.searchParams.has('error'));
  if (callback && url.searchParams.has(param)) {
    const saved = sessionStorage.getItem(key);
    const id = url.searchParams.get(param);
    url.searchParams.delete(param);
    if (id && saved?.startsWith(id + '#/')) {
      url.hash = saved.slice(id.length);
      sessionStorage.removeItem(key);
    }
  } else if (!callback && url.hash.startsWith('#/')) {
    const id = crypto.randomUUID();
    sessionStorage.setItem(key, id + url.hash);
    url.hash = '';
    url.searchParams.set(param, id);
  } else return;
  history.replaceState(history.state, '', url);
})();`;
export async function registerConsoles(app: FastifyInstance, db: DB, base: () => string, directory: string) {
  const assets = new Map<string, Buffer>();
  const messages = new Map<string, Record<string, string>>();
  for (const bundle of bundles) {
    const bytes = await readFile(join(directory, filename(bundle)));
    verify(bundle, bytes);
    const contents = unzipSync(bytes, {
      filter: (entry) =>
        /^theme\/(?:base|keycloak|keycloak\.v2)\/login\/messages\/messages_[\w-]+\.properties$/.test(
          entry.name,
        ) ||
        /^theme\/(?:keycloak\.v[23]|base)\/(?:admin|account)\/(?:messages|resources)\//.test(entry.name) ||
        /^theme\/keycloak\/common\/resources\/vendor\/react(-dom)?\//.test(entry.name),
    });
    for (const [name, value] of Object.entries(contents)) {
      const [, theme, ui, group, ...rest] = name.split('/');
      if (!theme || !ui) continue;
      const file = rest.join('/');
      if (group === 'messages' && file.endsWith('.properties')) {
        messages.set(theme + '/' + ui + '/' + file, getProperties(Buffer.from(value)));
      } else if (group === 'resources' && Object.hasOwn(types, file.split('.').pop() ?? '')) {
        assets.set(ui + '/' + theme + '/' + file, Buffer.from(value));
      }
    }
  }
  setThemeMessages(db, messages);
  app.get(root + '*', async (req, reply) => {
    const file = (req.params as { '*': string })['*'];
    const bytes = assets.get(file);
    if (!bytes) fail(404, 'Asset not found');
    reply.header('cache-control', 'public, max-age=31536000, immutable');
    return reply.type(types[file.split('.').pop()!]!).send(bytes);
  });
  app.get('/resources/:realm/:ui/:locale', async (req) => {
    const { realm: name, ui, locale } = req.params as { realm: string; ui: UI; locale: string };
    const realm = await realmByName(db, name);
    if (!realm || (!realm.enabled && ui !== 'account')) fail(404, 'Realm not found');
    if (!Object.hasOwn(uiTheme, ui)) fail(404, 'Theme not found');
    const values = await translations(db, realm, locale, true, ui);
    return Object.entries(values).map(([key, value]) => ({ key, value }));
  });
  async function render(reply: FastifyReply, info: Realm, ui: UI, locale: string) {
    const realm = info.realm;
    const nonce = random(),
      admin = ui === 'admin',
      resourceUrl = root + ui + '/' + uiTheme[ui];
    const state = admin ? undefined : await authentication(db, info.id);
    let deleteAccountAllowed = false,
      isViewGroupsEnabled = false,
      isViewApplicationsEnabled = false,
      isOid4VciEnabled = false;
    const cookie = reply.request.cookies.KEYCLOAK_IDENTITY;
    if (cookie && state) {
      const row = await db('sessions')
        .where({ realm: info.id, sso: digest(cookie) })
        .whereNull('offline_scope_id')
        .where('expires', '>', now())
        .orderBy('last_access', 'desc')
        .first('user_id');
      if (row) {
        const dir = new Directory(db, info);
        const client = await dir.byName('client', 'account');
        const roles = new Set(
          (await dir.roles(row.user_id))
            .filter((r) => r.clientRole && r.containerId === client?.id)
            .map((r) => r.name),
        );
        const can = (role: string) => roles.has('manage-account') || roles.has(role);
        deleteAccountAllowed = actionEnabled(state, deleteAccountAction) && can('delete-account');
        isViewApplicationsEnabled = can('view-applications');
        isViewGroupsEnabled = can('view-groups') && (await dir.targets(row.user_id, 'group')).length > 0;
        isOid4VciEnabled =
          vcEnabled(db) && info.verifiableCredentialsEnabled && can('view-verifiable-credentials');
      }
    }
    const vendor = root + 'common/keycloak/vendor/';
    const imports = {
      react: vendor + 'react/react.production.min.js',
      'react/jsx-runtime': vendor + 'react/react-jsx-runtime.production.min.js',
      'react-dom': vendor + 'react-dom/react-dom.production.min.js',
    };
    const entry = (suffix: string) =>
      root +
      [...assets.keys()].find(
        (k) => k.startsWith(ui + '/' + uiTheme[ui] + '/assets/main-') && k.endsWith(suffix),
      );
    const env = {
      serverBaseUrl: base(),
      authUrl: base() + (admin ? '' : '/'),
      authServerUrl: base() + (admin ? '' : '/'),
      realm,
      resourceUrl,
      logo: '',
      logoUrl: '',
      darkMode: true,
      ...(admin
        ? {
            adminBaseUrl: base(),
            clientId: 'security-admin-console',
            consoleBaseUrl: '/admin/' + realm + '/console/',
            masterRealm: 'master',
            resourceVersion: version,
          }
        : {
            clientId: 'account-console',
            baseUrl: base() + '/realms/' + realm + '/account/',
            locale,
            referrerName: '',
            referrerUrl: '',
            scope: '',
            features: {
              isRegistrationEmailAsUsername: info.registrationEmailAsUsername,
              isEditUserNameAllowed: false,
              isInternationalizationEnabled: info.internationalizationEnabled,
              isLinkedAccountsEnabled: !!(await db('identity_providers').where({ realm: info.id }).first()),
              isMyResourcesEnabled: !!info.userManagedAccessAllowed,
              isViewOrganizationsEnabled: info.organizationsEnabled,
              deleteAccountAllowed,
              updateEmailFeatureEnabled: true,
              updateEmailActionEnabled: actionEnabled(state!, 'UPDATE_EMAIL'),
              isViewApplicationsEnabled,
              isViewGroupsEnabled,
              isOid4VciEnabled,
            },
          }),
    };
    reply.header(
      'Content-Security-Policy',
      "default-src 'self'; script-src 'self' 'nonce-" +
        nonce +
        "'; style-src 'self' 'unsafe-inline'; font-src 'self' data:; img-src 'self' data: blob:; frame-ancestors 'self'; object-src 'none'; base-uri 'self'",
    );
    return reply.type('text/html; charset=utf-8')
      .send(`<!doctype html><html lang="${locale}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
    <link rel="icon" href="${resourceUrl}/favicon.svg"><title>${admin ? 'Keycloak Administration Console' : 'Account Management'}</title><style>body,#app{margin:0;height:100%}</style>
    <script type="importmap" nonce="${nonce}">${JSON.stringify({ imports })}</script><link rel="stylesheet" href="${entry('.css')}"></head>
    <body data-page-id="${ui}"><div id="app"></div><script type="application/json" id="environment">${JSON.stringify(env).replaceAll('<', '\\u003c')}</script>
    <script nonce="${nonce}">${preserveRoute}</script>
    <script type="module" src="${entry('.js')}"></script></body></html>`);
  }
  app.get('/', (_req, reply) => reply.redirect('/admin/master/console/'));
  app.get('/admin', (_req, reply) => reply.redirect('/admin/master/console/'));
  for (const ui of ['admin', 'account'] as const) {
    const path = ui === 'admin' ? '/admin/:realm/console/' : '/realms/:realm/account/';
    app.get(path + '*', async (req, reply) => {
      const name = (req.params as { realm: string }).realm;
      const realm = await realmByName(db, name);
      if (!realm || (!realm.enabled && ui !== 'account')) fail(404, 'Realm not found');
      if (ui === 'account') {
        const tail = (req.params as { '*': string })['*'];
        const dir = new Directory(db, realm);
        if (!req.headers.accept?.includes('text/html') || /^v\d[\w-]*(?:\/|$)/.test(tail))
          return account(req, reply, new Tokens(dir, base() + '/realms/' + name), tail);
        await requireAccountClient(dir);
      }
      return render(
        reply,
        realm,
        ui,
        selectLocale(realm, undefined, req.headers['accept-language'], req.cookies.KEYCLOAK_LOCALE),
      );
    });
  }
}

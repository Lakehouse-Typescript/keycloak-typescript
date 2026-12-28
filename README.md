# Keycloak TypeScript — OpenID Connect and SAML server for Node.js

Test application sign-in with a local Keycloak-compatible identity server. Create realms, register OpenID Connect or SAML clients and explore the claims each application receives.

Node.js 22.15+ · [`keycloak-protocol` on npm](https://www.npmjs.com/package/keycloak-protocol) · [Quick start](#quick-start) · [Features](https://github.com/Lakehouse-Typescript/keycloak-typescript/blob/main/FEATURES.md) · [Guide](https://github.com/Lakehouse-Typescript/keycloak-typescript/blob/main/GUIDE.md) · [Ecosystem](https://github.com/Lakehouse-Typescript/lakehouse-ecosystem-docs) · [Apache 2.0](LICENSE)

<a id="start-locally"></a>

## Quick start

From this checkout, build the server and prepare the browser consoles. For the HTTP APIs and sign-in forms alone, use `npm run build` in place of `npm run consoles`.

```sh
npm ci
npm run consoles
```

In Bash, choose an initial administrator password. Input stays hidden.

```bash
read -rs -p 'Initial administrator password: ' admin_password
echo
KC_BOOTSTRAP_ADMIN_USERNAME=admin KC_BOOTSTRAP_ADMIN_PASSWORD="$admin_password" npm start
unset admin_password
```

Open the [admin console](http://127.0.0.1:8080/admin/master/console/) and sign in as `admin`. Create a realm for your application. Subsequent runs of `npm start` reopen `data/keycloak.sqlite` with your saved account.

## Guides

- [Connect an application](https://github.com/Lakehouse-Typescript/keycloak-typescript/blob/main/CLIENTS.md) and [preview token claims](https://github.com/Lakehouse-Typescript/keycloak-typescript/blob/main/CLIENTS.md#preview-claims-for-a-user).
- [Manage sessions and client policies](https://github.com/Lakehouse-Typescript/keycloak-typescript/blob/main/SESSIONS.md) or [configure authorization and SAML](https://github.com/Lakehouse-Typescript/keycloak-typescript/blob/main/AUTHORIZATION.md).
- [Connect LDAP](https://github.com/Lakehouse-Typescript/keycloak-typescript/blob/main/DIRECTORY.md), [customize sign-in](https://github.com/Lakehouse-Typescript/keycloak-typescript/blob/main/SIGN-IN.md) or [link an identity provider](https://github.com/Lakehouse-Typescript/keycloak-typescript/blob/main/PROVIDERS.md).
- [Embed and operate the server](https://github.com/Lakehouse-Typescript/keycloak-typescript/blob/main/GUIDE.md) or [check protocol compatibility](docs/compatibility.md).

Keycloak is a trademark of Red Hat, Inc. See the [source and console licenses](https://github.com/Lakehouse-Typescript/keycloak-typescript/blob/main/GUIDE.md#license).

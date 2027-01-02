# Keycloak TypeScript - Test OpenID Connect and SAML sign-in locally

Test sign-in locally with a Keycloak-compatible server running in Node.js. Create a realm, register an OpenID Connect or SAML client and inspect the claims your application receives.

Node.js 22.15+ · [`keycloak-protocol` on npm](https://www.npmjs.com/package/keycloak-protocol) · [Quick start](#quick-start) · [Install from source](#install-from-source) · [CLI](#command-line) · [Features](https://github.com/Lakehouse-Typescript/keycloak-typescript/blob/main/FEATURES.md) · [Guide](https://github.com/Lakehouse-Typescript/keycloak-typescript/blob/main/GUIDE.md) · [Ecosystem](https://github.com/Lakehouse-Typescript/lakehouse-ecosystem-docs) · [Apache 2.0](LICENSE)

<a id="start-locally"></a>

## Quick start

Build the server and its browser consoles, then sign in with the initial administrator account. Run the build from the repository root. For HTTP APIs and sign-in forms alone, use `npm run build` in place of `npm run consoles`.

```sh
npm ci
npm run consoles
```

Start the server in Bash. The prompt hides your initial administrator password as you type.

```bash
read -rs -p 'Initial administrator password: ' admin_password
echo
KC_BOOTSTRAP_ADMIN_USERNAME=admin KC_BOOTSTRAP_ADMIN_PASSWORD="$admin_password" npm start
unset admin_password
```

Sign in to the [admin console](http://127.0.0.1:8080/admin/master/console/) as `admin` with that password, then create a realm for your application.

Press Ctrl+C to stop the server. Run `npm start` again to reopen your account and realm from `data/keycloak.sqlite`.

SQLite comes with `keycloak-protocol`. For PostgreSQL, run `npm install pg`. For MySQL, run `npm install mysql2`. [Choose a storage backend](GUIDE.md#storage-drivers) when starting the CLI or embedding the server.

## Command line

In the checkout, run `node dist/cli.js --help` for server options or `node dist/cli.js --version` to check the version.

The package name is `keycloak-protocol` and the server command is `keycloak`. Use `KC_HTTP_HOST` and `KC_HTTP_PORT` to set the listener before running `start-dev`.

## Install from source

### Run the local CLI

After `npm install` and `npm run build` in the repository root, use these commands to see the options and version for `keycloak`.

```sh
npm run --silent cli -- --help
npm run --silent cli -- --version
```

### Test the npm archive

Pack the checkout and install the archive in a temporary project. The final command prints the version of `keycloak` from that project.

```sh
npm install
app=$(mktemp -d)
npm pack --silent --pack-destination "$app"
npm --prefix "$app" install "$app"/*.tgz
"$app/node_modules/.bin/keycloak" --version
```

## Guides

- [Connect an application](https://github.com/Lakehouse-Typescript/keycloak-typescript/blob/main/CLIENTS.md) and [preview token claims](https://github.com/Lakehouse-Typescript/keycloak-typescript/blob/main/CLIENTS.md#preview-claims-for-a-user).
- [Manage sessions and client policies](https://github.com/Lakehouse-Typescript/keycloak-typescript/blob/main/SESSIONS.md) or [configure authorization and SAML](https://github.com/Lakehouse-Typescript/keycloak-typescript/blob/main/AUTHORIZATION.md).
- [Connect LDAP](https://github.com/Lakehouse-Typescript/keycloak-typescript/blob/main/DIRECTORY.md), [customize sign-in](https://github.com/Lakehouse-Typescript/keycloak-typescript/blob/main/SIGN-IN.md) or [link an identity provider](https://github.com/Lakehouse-Typescript/keycloak-typescript/blob/main/PROVIDERS.md).
- [Embed and operate the server](https://github.com/Lakehouse-Typescript/keycloak-typescript/blob/main/GUIDE.md) or [check protocol compatibility](docs/compatibility.md).

Keycloak is a trademark of Red Hat, Inc. See the [source and console licenses](https://github.com/Lakehouse-Typescript/keycloak-typescript/blob/main/GUIDE.md#license).

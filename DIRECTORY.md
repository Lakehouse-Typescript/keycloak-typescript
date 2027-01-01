# LDAP directory integration and user profiles

[Project overview](README.md) · [Quick start](README.md#quick-start) · [CLI](README.md#command-line) · [Features](FEATURES.md) · [Guide](GUIDE.md)

## Connect a read-only LDAP directory

Approve each directory endpoint on the server before starting it. For a private CA, add its PEM file to `KC_TRUSTSTORE_PATHS`. Embedded deployments can set `ldapOrigins` and `ldapTlsCa`.

```sh
export KC_LDAP_ORIGINS=ldaps://directory.example.org:636
npm start
```

Use an authenticated Keycloak admin client and an existing realm. Give the directory reader access to the selected users, their mapped fields, stable identifiers and timestamps. Keep its password in the application’s secret store. The database holds the reader credential, so protect database access and backups.

```js
const { id: parentId } = await admin.realms.findOne({ realm });
admin.setConfig({ realmName: realm });
const ref = await admin.components.create({
  name: 'Directory',
  providerType: 'org.keycloak.storage.UserStorageProvider',
  providerId: 'ldap',
  parentId,
  config: {
    enabled: ['true'],
    editMode: ['READ_ONLY'],
    importEnabled: ['true'],
    removeInvalidUsersEnabled: ['true'],
    connectionUrl: ['ldaps://directory.example.org:636'],
    usersDn: ['ou=people,dc=example,dc=org'],
    bindDn: ['cn=reader,dc=example,dc=org'],
    bindCredential: [process.env.DIRECTORY_BIND_PASSWORD],
    authType: ['simple'],
    usernameLDAPAttribute: ['uid'],
    uuidLDAPAttribute: ['entryUUID'],
    rdnLDAPAttribute: ['uid'],
    userObjectClasses: ['inetOrgPerson'],
    searchScope: ['2'],
    pagination: ['true'],
    batchSizeForSync: ['500'],
    fullSyncPeriod: ['86400'],
    changedSyncPeriod: ['300'],
  },
});
const result = await admin.userStorageProvider.sync({ ...ref, action: 'triggerFullSync' });
console.log(result.added, result.updated, result.failed);
```

This example imports users daily and checks for changes every five minutes. Set a period to `-1` for manual operation. Use `triggerChangedUsersSync` for an immediate incremental import. With `uid` as the relative distinguished name (RDN), the default text mappers read the first name from `cn`, last name from `sn` and email from `mail`. Edit the first name mapper to use `givenName` if your directory stores it separately.

**Each full or incremental sync refreshes LDAP groups and roles first.** This applies to manual and scheduled runs, including runs that find zero changed users. The result counts users only. Use a separate mapper sync for group or role counts. Review [group cleanup settings](#map-ldap-groups-and-inherited-roles) before enabling scheduled imports.

Mapper edits and changes to the schedule preserve the last successful import time. Run a full sync to apply new mappings to existing profiles or to repopulate accounts after `removeImportedUsers`. Switching to a new directory source starts a fresh import.

Users can also sign in before their first sync. The server checks each password directly with LDAP and retains only a reference to the directory credential. Manage passwords and mapped fields in the directory. Full sync adds and updates accounts. For a departed user, disable the local account and end its sessions as part of offboarding.

Deleting the provider removes its linked local accounts. To keep them, call `await admin.userStorageProvider.unlinkUsers(ref)` first and arrange a local sign-in method. Use `removeImportedUsers(ref)` to clear all imports while keeping the provider. See [directory behavior and checks](docs/compatibility.md#ldap-user-federation) for supported modes and test setup.

### Keep LDAP changes local with UNSYNCED

To let users edit their imported profiles and set local passwords, use these settings in the provider configuration above. The directory reader needs the same read access as in `READ_ONLY` mode.

```js
const localProfileSettings = {
  editMode: ['UNSYNCED'],
  importEnabled: ['true'],
  syncRegistrations: ['false'],
};
```

New providers in this mode use stored values for all default text mappers. Changing an existing provider’s mode preserves its mapper settings. Set `always.read.value.from.ldap` to `false` for fields that should display local edits. Give users edit permission for custom fields in the realm’s user profile. When an admin update includes `attributes`, send the complete set of optional fields you want to retain.

**Synchronization can replace local edits.** Full and changed-user sync refresh mapped fields for each entry they receive. Signing in with the original directory email after a local email change can also import the mapped values again. The stable directory ID keeps the same account, local-only fields and local password.

The first password comes from LDAP. An admin password reset or the browser’s `UPDATE_PASSWORD` action sets a local password that takes precedence. Each linked account still needs a live directory identity check at sign-in and refresh. Switching to `READ_ONLY` preserves an existing local password and blocks further resets. Removing the local password while linked restores directory authentication. Unlinking preserves the local password for independent sign-in.

### Find directory users before synchronization

An administrator can find users before their first sign-in or scheduled import. The server reads matching local accounts first, then visits enabled LDAP providers in priority order until it fills the requested page. **Listing users can create local accounts.** With an offset, the server also imports directory matches it passes over to reach the page. Existing accounts keep their local IDs and ownership. Use synchronization to update the stored names and fields used for local searches.

```js
const [river] = await admin.users.find({ username: 'river', exact: true });
const team = await admin.users.find({ search: 'ri ex', first: 0, max: 10 });
const localCount = await admin.users.count({ lastName: 'Example' });
```

Each word in `search` matches a prefix in the username, email, first name or last name. For example, `ri ex` matches River Example. Use `*ive*` for a substring and `"river"` for a complete value. Separate field filters combine with AND and accept substrings by default. Set `exact: true` for complete values. Use `q: 'department:Research'` for an exact match on a mapped text attribute.

Ordinary counts cover local records, including previous imports. Direct lookups with `search: 'username:river'` or `search: 'email:river@example.org'` can import a match even during a count. Use `search: 'id:' + river.id` for a local ID lookup.

### Choose which LDAP attributes to read live

In `READ_ONLY` mode, the default individual mappers read first name, last name, creation time and modification time from LDAP on each validated read. Username and email use the last imported values. The server tracks moves by stable directory ID and saves the current distinguished name in `LDAP_ENTRY_DN`.

For example, to use the latest directory email in profiles and new tokens, update the email mapper on the provider created above.

```js
const mappers = await admin.components.find({
  parent: ref.id,
  type: 'org.keycloak.storage.ldap.mappers.LDAPStorageMapper',
});
const emailMapper = mappers.find((m) => m.config['user.model.attribute']?.[0] === 'email');
await admin.components.update(
  { id: emailMapper.id },
  { ...emailMapper, config: { ...emailMapper.config, 'always.read.value.from.ldap': ['true'] } },
);
```

A changed live email inherits verification only when the provider has `trustEmail` enabled. Enable this setting for directories that verify the addresses they publish. Keep the regular sync schedule for username and email lookups.

A returning sign-in or a local profile edit preserves the last import. Set the flag to `false` to serve the stored value again. Run a full sync to refresh the stored values. Live text attributes can have multiple values. Removing an attribute in LDAP clears it from the next live profile and UserInfo response. Already issued tokens retain the claims they carried at issuance.

### Map binary LDAP attributes and directory GUIDs

Choose the vendor when creating the provider. For Active Directory, use `vendor: ['ad']` and `uuidLDAPAttribute: ['objectGUID']`. For eDirectory, use `vendor: ['edirectory']` and `uuidLDAPAttribute: ['guid']`. These are the default identifier attributes for those vendors. Set the username attribute, RDN, object classes and search base to match your directory.

Both formats appear in `LDAP_ID` as a dashed GUID. The server converts the GUID back to the directory’s byte order for sign-in, validation and group or role lookups. The local user ID stays the same when a directory entry moves.

To expose the Active Directory identifier as a named profile field, add a live mapper to the provider.

```js
await admin.components.create({
  name: 'Directory identifier',
  parentId: ref.id,
  providerType: 'org.keycloak.storage.ldap.mappers.LDAPStorageMapper',
  providerId: 'user-attribute-ldap-mapper',
  config: {
    'user.model.attribute': ['directoryId'],
    'ldap.attribute': ['objectGUID'],
    'read.only': ['true'],
    'always.read.value.from.ldap': ['true'],
    'is.binary.attribute': ['true'],
    'binary.attribute.decoder': ['auto'],
  },
});
```

| Decoder | Result |
| --- | --- |
| `auto` (default) | Uses the directory’s GUID format for the configured identifier and Base64 for other fields. |
| `base64` | Returns the original bytes as Base64, including for `objectGUID`. |
| `uuid` | Uses the provider’s GUID format for any 16-byte value. Other sizes and providers with text identifiers use Base64. |

Binary mappers read each value directly from LDAP. The local profile stores the stable identifier and leaves fields such as `jpegPhoto` in the directory. Set profile permissions for the field and use an OpenID Connect user attribute mapper to include it in selected tokens. Keep large images out of tokens to limit HTTP header size.

New Active Directory providers use `whenCreated` and `whenChanged` for incremental sync. Their **MSAD account controls** mapper reads the disabled bit in `userAccountControl`. With `READ_ONLY`, account status follows live directory changes. With `UNSYNCED`, the default mapper updates status at import and sync. Set `always.read.enabled.value.from.ldap` on that mapper to choose live status checks explicitly.

### Import a full name from one LDAP field

When `rdnLDAPAttribute` is `cn` and the username comes from a different field, new read-only providers use the full name mapper for `cn` and a separate surname mapper for `sn`. When both the RDN and username use `cn`, the first name comes from `givenName`.

To use one field for both names, select the full name mapper and remove the separate first and last name mappers in the provider settings. A dedicated name mapper takes precedence for its own field. For example, a directory with `displayName` can use this configuration when adding the full name mapper.

```js
await admin.components.create({
  parentId: ref.id,
  name: 'Full name',
  providerType: 'org.keycloak.storage.ldap.mappers.LDAPStorageMapper',
  providerId: 'full-name-ldap-mapper',
  config: {
    'ldap.full.name.attribute': ['displayName'],
    'read.only': ['true'],
    'write.only': ['false'],
  },
});
await admin.userStorageProvider.sync({ ...ref, action: 'triggerFullSync' });
```

The mapper splits at the final space during import. `River Middle Hill` becomes `River Middle` and `Hill`. A one-word name sets the surname and preserves any existing first name. A blank or missing full name preserves both fields. For directory discovery, use `admin.users.find({ firstName: 'River Middle', lastName: 'Hill', exact: true })`. The full name mapper joins the supplied fields for an exact lookup.

### Assign a fixed value to directory users

Use a hardcoded attribute mapper for a value common to every account from this provider. The following example supplies a department to user attribute protocol mappers.

```js
await admin.components.create({
  parentId: ref.id,
  name: 'Department',
  providerType: 'org.keycloak.storage.ldap.mappers.LDAPStorageMapper',
  providerId: 'hardcoded-attribute-mapper',
  config: {
    'user.model.attribute': ['department'],
    'attribute.value': ['Operations'],
  },
});
```

After a mapper update, new tokens and UserInfo use the current fixed value. The admin profile and local attribute searches use the value saved by the last import. Run a full sync to bring them up to date.

**A fixed `enabled` or `emailVerified` value overrides the individual account flag for every validated user of that provider.** In particular, `enabled=true` can activate a locally disabled account. Choose individual account flags when administrators manage access per user. A disabled provider or missing directory identity still blocks sign-in. Sync saves the configured flags, and removing a mapper exposes the stored values.

### Choose how to handle missing directory users

**The default setting removes a local import when the directory confirms its stable ID is outside the configured search.** This includes entries excluded by a new filter, search scope or change in reader visibility. Review those settings before rollout. Full and changed sync add and update accounts. Validation runs on demand during admin user reads, sign-in and token use.

To preserve local IDs and assignments during a directory migration, set `removeInvalidUsersEnabled` to `false` before changing the search scope.

```js
const directory = await admin.components.findOne(ref);
await admin.components.update(ref, {
  ...directory,
  config: { ...directory.config, removeInvalidUsersEnabled: ['false'] },
});
```

A retained account stays disabled until its directory entry returns. Once the same directory ID returns, the server uses the saved local enabled state. With removal enabled, cleanup ends sessions and removes the local account. A subsequent import gets a new local ID. A failed bind, directory outage or disabled provider preserves the local account and temporarily blocks authentication.

### Map LDAP groups and inherited roles

Choose `READ_ONLY` to combine current directory memberships with local group grants. For example, a role on `/Directory/research` also applies to members of `/Directory/research/analysis`. The next sign-in or token refresh reflects changes to directory membership. An issued access token keeps its claims until it expires.

Use the LDAP provider reference from the previous example. Create the destination group once, or select an existing group path. Run the mapper sync to create groups and update their mapped attributes.

```js
await admin.groups.create({ name: 'Directory' });
const mapper = await admin.components.create({
  name: 'Teams',
  parentId: ref.id,
  providerType: 'org.keycloak.storage.ldap.mappers.LDAPStorageMapper',
  providerId: 'group-ldap-mapper',
  config: {
    mode: ['READ_ONLY'],
    'groups.dn': ['ou=teams,dc=example,dc=org'],
    'groups.path': ['/Directory'],
    'group.name.ldap.attribute': ['cn'],
    'group.object.classes': ['groupOfNames'],
    'membership.ldap.attribute': ['member'],
    'membership.attribute.type': ['DN'],
    'preserve.group.inheritance': ['true'],
    'mapped.group.attributes': ['description'],
    'drop.non.existing.groups.during.sync': ['false'],
  },
});
const groups = await admin.userStorageProvider.mappersSync({
  parentId: ref.id,
  id: mapper.id,
  direction: 'fedToKeycloak',
});
console.log(groups.status);
```

Choose `IMPORT` before the first user import to copy memberships once and manage them locally afterward. With either mode, both mapper syncs and user syncs update the group structure and mapped group attributes.

**Cleanup is optional and applies to scheduled user syncs too.** Keep `drop.non.existing.groups.during.sync` at `false` for a shared group path. Setting it to `true` removes every group under the selected path that falls outside the mapper’s results, including local groups and groups excluded by a filter. Use a dedicated group path when enabling cleanup. At `/`, cleanup covers every realm group.

### Map LDAP entries to realm and client roles

Use a role mapper when the directory stores a role as an entry with a list of members. This example grants the `publish` role on an existing client named `notebook`. Use the LDAP provider reference from [directory setup](#connect-a-read-only-ldap-directory).

```js
const roles = await admin.components.create({
  parentId: ref.id,
  providerType: 'org.keycloak.storage.ldap.mappers.LDAPStorageMapper',
  providerId: 'role-ldap-mapper',
  name: 'Notebook publishing',
  config: {
    mode: ['READ_ONLY'],
    'roles.dn': ['ou=grants,dc=example,dc=org'],
    'role.object.classes': ['groupOfNames'],
    'role.name.ldap.attribute': ['cn'],
    'roles.ldap.filter': ['(cn=publish)'],
    'membership.ldap.attribute': ['member'],
    'membership.attribute.type': ['DN'],
    'use.realm.roles.mapping': ['false'],
    'client.id': ['notebook'],
  },
});
const roleSync = await admin.userStorageProvider.mappersSync({
  parentId: ref.id,
  id: roles.id,
  direction: 'fedToKeycloak',
});
console.log(roleSync.status);
```

Set `use.realm.roles.mapping` to `['true']` and omit `client.id` for realm roles. For client roles, use the application's public client ID. Choose a narrow directory base and filter. A matching name grants the existing role, including any composite roles it contains. Sync creates missing roles and preserves the descriptions, IDs and composites of existing roles.

Choose `READ_ONLY` for live membership. Sign-in and refresh resolve current grants and apply the requesting client’s scope. Choose `IMPORT` before creating users to copy role grants once and manage them locally afterward. Mapper syncs and user syncs update role definitions. The first user import assigns the one-time grants.

To give every user of this provider the same existing role, select `hardcoded-ldap-role-mapper` and set `config` to `{ role: ['staff'] }` for a realm role or `{ role: ['notebook.publish'] }` for a client role. For a fixed group assignment, use `hardcoded-ldap-group-mapper` with `{ group: ['/Employees/Office'] }`. Removing a fixed mapper ends the assignment it provided.

### Resolve nested Active Directory memberships

For an Active Directory provider (`vendor: ['ad']`), select the recursive retrieval strategy when you want the directory to follow nested group links. For example, if River belongs to Analysis and Analysis belongs to Research, the recursive strategy returns both groups. Listing Research members also finds River.

Use the following settings in an LDAP group mapper. The provider defaults to the `group` object class for Active Directory. Set the search base and filter to the entries you want to grant.

```js
const nested = await admin.components.create({
  parentId: ref.id,
  providerType: 'org.keycloak.storage.ldap.mappers.LDAPStorageMapper',
  providerId: 'group-ldap-mapper',
  name: 'Nested teams',
  config: {
    mode: ['READ_ONLY'],
    'groups.dn': ['ou=teams,dc=example,dc=org'],
    'groups.path': ['/Directory'],
    'membership.attribute.type': ['DN'],
    'membership.ldap.attribute': ['member'],
    'memberof.ldap.attribute': ['memberOf'],
    'user.roles.retrieve.strategy': ['LOAD_GROUPS_BY_MEMBER_ATTRIBUTE_RECURSIVELY'],
    'preserve.group.inheritance': ['false'],
  },
});
```

Create the `/Directory` group first. With these settings, Analysis and Research appear side by side. Set `preserve.group.inheritance` to `true` for a directory tree with one parent per group. This setting controls the group paths independently of how the directory resolves membership.

For a [realm or client role mapper](#map-ldap-entries-to-realm-and-client-roles), set `user.roles.retrieve.strategy` to `['LOAD_ROLES_BY_MEMBER_ATTRIBUTE_RECURSIVELY']`. The directory evaluates the matching rule `1.2.840.113556.1.4.1941` on `member` for a user’s grants and on `memberOf` for a group or role’s members. Keep direct membership as the default for directories that support only direct links.

**Listing members can import users.** In `READ_ONLY` mode, the admin API returns local grants first and can import matching LDAP accounts as it fills the requested page. The offset can cause earlier directory matches to be imported too. A zero page size imports nobody. With `IMPORT`, membership is copied at first user import and member lists use local assignments.

## Configure a user profile

Use the official admin client with the target realm selected. This example adds a required region to registration, browser sign-in and the account console. An administrator can create an account before the user chooses a region.

```js
const profile = await admin.users.getProfile()
const editors = ['admin', 'user']
const region = {
  name: 'region',
  displayName: 'Region',
  permissions: { view: editors, edit: editors },
  required: { roles: ['user'] },
  annotations: { inputType: 'select' },
  validations: { options: { options: ['east', 'west'] } },
}
await admin.users.updateProfile({
  ...profile,
  attributes: [...profile.attributes.filter(field => field.name !== region.name), region],
})
```

With **Verify Profile** enabled, users fill in missing required fields at the next interactive sign-in. Complete the profile before requesting a password grant. Use `admin.users.findOne({ id, userProfileMetadata: true })` to inspect the fields and permissions for an existing account.

New realms store declared attributes by default. Upgraded realms keep existing custom attributes under `ADMIN_EDIT`, which gives administrators access. Declare a field with user view permission to show it in the account console. See the [profile workflow](test/profile-contract.mjs) for examples of editing and validating values.

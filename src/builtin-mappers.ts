const access = { 'access.token.claim': 'true', 'introspection.token.claim': 'true' };
const identity = { ...access, 'id.token.claim': 'true' };
const all = { ...identity, 'userinfo.token.claim': 'true' };
const mapper = (name: string, type: string, config: Record<string, string>) => ({
  name,
  protocolMapper: 'oidc-' + type + '-mapper',
  config,
});
const attribute = (name: string, key: string, claim = key, type = 'String', property = false) =>
  mapper(name, property ? 'usermodel-property' : 'usermodel-attribute', {
    ...all,
    'user.attribute': key,
    'claim.name': claim,
    'jsonType.label': type,
  });
const note = (name: string, key: string, claim = key, targets: Record<string, string> = identity) =>
  mapper(name, 'usersessionmodel-note', {
    ...targets,
    'user.session.note': key,
    'claim.name': claim,
    'jsonType.label': 'String',
  });
export const noteTemplates = [
  note('Impersonator Username', 'IMPERSONATOR_USERNAME', 'impersonator.username'),
  note('Impersonator User ID', 'IMPERSONATOR_ID', 'impersonator.id'),
  note('gss delegation credential', 'gss_delegation_credential', 'gss_delegation_credential', access),
];
const role = (kind: string, claim: string, name = kind + ' roles', targets = access) =>
  mapper(name, 'usermodel-' + kind + '-role', {
    ...targets,
    'claim.name': claim,
    'jsonType.label': 'String',
    multivalued: 'true',
    'user.attribute': 'foo',
  });
const acr = mapper('acr loa level', 'acr', identity);
export const addressFields = ['formatted', 'country', 'postal_code', 'street', 'region', 'locality'];

export function builtinMappers(scope: string, upgrade = false) {
  switch (scope) {
    case 'basic':
      return [
        mapper('sub', 'sub', access),
        mapper('auth_time', 'usersessionmodel-note', {
          ...identity,
          'user.session.note': 'AUTH_TIME',
          'claim.name': 'auth_time',
          'jsonType.label': 'long',
        }),
        ...(upgrade ? [acr] : []),
      ];
    case 'acr':
      return [acr];
    case 'web-origins':
      return [mapper('allowed web origins', 'allowed-origins', access)];
    case 'microprofile-jwt':
      return [attribute('upn', 'username', 'upn'), role('realm', 'groups', 'groups', identity)];
    case 'service_account':
      return [
        note('Client Host', 'clientHost'),
        note('Client ID', 'client_id'),
        note('Client IP Address', 'clientAddress'),
      ];
    case 'roles':
      return [
        role('realm', 'realm_access.roles'),
        role('client', 'resource_access.${client_id}.roles'),
        mapper('audience resolve', 'audience-resolve', access),
      ];
    case 'profile':
      return [
        attribute('username', 'username', 'preferred_username'),
        attribute('family name', 'lastName', 'family_name'),
        attribute('given name', 'firstName', 'given_name'),
        mapper('full name', 'full-name', all),
        // Upgrades keep the original set of disclosed user attributes.
        ...(upgrade
          ? []
          : [
              attribute('updated at', 'updatedAt', 'updated_at', 'long'),
              attribute('middle name', 'middleName', 'middle_name'),
              ...[
                'locale',
                'website',
                'zoneinfo',
                'profile',
                'gender',
                'picture',
                'nickname',
                'birthdate',
              ].map((k) => attribute(k, k)),
            ]),
      ];
    case 'email':
      return [
        attribute('email', 'email'),
        attribute('email verified', 'emailVerified', 'email_verified', 'boolean', true),
      ];
    case 'phone':
      return [
        attribute('phone number', 'phoneNumber', 'phone_number'),
        attribute('phone number verified', 'phoneNumberVerified', 'phone_number_verified', 'boolean'),
      ];
    case 'address':
      return [
        mapper('address', 'address', {
          ...all,
          ...Object.fromEntries(addressFields.map((k) => ['user.attribute.' + k, k])),
        }),
      ];
    default:
      return [];
  }
}

export const samlDefaults = [
  {
    name: 'role_list',
    description: 'SAML role list',
    attributes: {
      'consent.screen.text': '${samlRoleListScopeConsentText}',
      'display.on.consent.screen': 'true',
    },
    mapper: {
      name: 'role list',
      protocolMapper: 'saml-role-list-mapper',
      config: { single: 'false', 'attribute.nameformat': 'Basic', 'attribute.name': 'Role' },
    },
  },
  {
    name: 'saml_organization',
    description: 'Organization Membership',
    attributes: { 'display.on.consent.screen': 'false' },
    mapper: { name: 'organization', protocolMapper: 'saml-organization-membership-mapper', config: {} },
  },
  {
    name: 'AuthnContextClassRef',
    description: 'AuthnContextClassRef Level of Authentiation',
    attributes: {},
    mapper: {
      name: 'AuthnContextClassRef',
      protocolMapper: 'saml-authn-context-class-ref-mapper',
      config: {},
    },
  },
] as const;

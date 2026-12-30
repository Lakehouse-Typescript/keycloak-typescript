import { formats } from '../saml/saml-xml.js';
import { addressFields, builtinMappers, noteTemplates, samlDefaults } from './builtin-mappers.js';
import { builtIns } from './scopes.js';

function field(name: string, label: string, type = 'String', defaultValue?: string, options?: string[]) {
  return { name, label, type, defaultValue, options, required: false, secret: false, readOnly: false };
}
const toggle = (name: string, label: string, enabled = true) =>
  field(name, label, 'boolean', String(enabled));
const access = toggle('access.token.claim', 'Add to access token');
const id = toggle('id.token.claim', 'Add to ID token');
const userInfo = toggle('userinfo.token.claim', 'Add to userinfo');
const all = [id, access, userInfo];
const claim = field('claim.name', 'Token claim name');
const json = field('jsonType.label', 'Claim JSON type', 'List', undefined, [
  'String',
  'long',
  'int',
  'boolean',
  'JSON',
]);
const attribute = field('user.attribute', 'User attribute', 'UserProfileAttributeList');
const multi = toggle('multivalued', 'Multivalued');
function oidc(type: string, name: string, properties: ReturnType<typeof field>[], priority = 0) {
  const fields = [...properties];
  if (fields.includes(access)) {
    fields.splice(
      fields.indexOf(access) + 1,
      0,
      toggle('lightweight.claim', 'Add to lightweight access token', false),
    );
    if (type !== 'amr' && !fields.some((p) => p.name === 'introspection.token.claim'))
      fields.push(toggle('introspection.token.claim', 'Add to token introspection'));
  }
  return { id: 'oidc-' + type + '-mapper', category: 'Token mapper', name, priority, properties: fields };
}
export const parameterMappers = [
  oidc('parameterized-scope', 'Parameterized Scope Parameter', [claim, json, id, access]),
  oidc('parameterized-scope-user-property', 'Parameterized Scope User Property', [
    attribute,
    claim,
    json,
    id,
    access,
  ]),
  oidc('parameterized-scope-audience', 'Parameterized Scope Audience', [id, access]),
  oidc('parameterized-scope-client-sub', 'Parameterized Scope Client Sub', [id, access]),
];
const attributeStatement = 'AttributeStatement Mapper';
function saml(
  type: string,
  name: string,
  properties: ReturnType<typeof field>[],
  category = attributeStatement,
  priority = 0,
) {
  return { id: 'saml-' + type + '-mapper', name, properties, category, priority };
}
const friendly = field('friendly.name', 'Friendly name');
const attributeName = (name?: string) => field('attribute.name', 'SAML attribute name', 'String', name);
const format = field('attribute.nameformat', 'Name format', 'List', undefined, [
  'Basic',
  'URI Reference',
  'Unspecified',
]);
const statementFields = [friendly, attributeName(), format];
const roleField = field('role', 'Role', 'Role');
export const mapperTypes = {
  'openid-connect': [
    oidc('sha256-pairwise-sub', 'Pairwise subject identifier', [
      field('sectorIdentifierUri', 'Sector Identifier URI'),
      field('pairwiseSubAlgorithmSalt', 'Salt'),
    ]),
    oidc('acr', 'Authentication Context Class Reference (ACR)', [id, access]),
    oidc('amr', 'Authentication Method Reference (AMR)', [id, access]),
    oidc(
      'role-name',
      'Role Name Mapper',
      [field('role', 'Role', 'Role'), field('new.role.name', 'New Role Name')],
      10,
    ),
    oidc('hardcoded-role', 'Hardcoded Role', [field('role', 'Role', 'Role')], 20),
    oidc('admin-api-audience', 'Admin API Audience', [access]),
    oidc('nonce-backwards-compatible', 'Nonce backwards compatible', []),
    oidc('session-state', 'Session State (session_state)', all),
    oidc('allowed-origins', 'Allowed Web Origins', [access]),
    oidc('audience', 'Audience', [
      field('included.client.audience', 'Included client audience', 'ClientList'),
      field('included.custom.audience', 'Included custom audience'),
      toggle('id.token.claim', 'Add to ID token', false),
      access,
    ]),
    oidc('audience-resolve', 'Audience Resolve', [access], 30),
    oidc('address', 'User Address', [
      ...all,
      ...addressFields.map((k) => field('user.attribute.' + k, k, 'String', k)),
    ]),
    oidc('full-name', "User's full name", all),
    oidc('group-membership', 'Group Membership', [claim, toggle('full.path', 'Full group path'), ...all]),
    oidc('claims-param-token', 'Claims parameter Token', [id, userInfo]),
    oidc('claims-param-value-idtoken', 'Claims parameter with value ID Token', [claim, id]),
    oidc('hardcoded-claim', 'Hardcoded claim', [
      claim,
      field('claim.value', 'Claim value'),
      json,
      ...all,
      toggle('access.tokenResponse.claim', 'Add to access token response', false),
    ]),
    oidc('organization-membership', 'Organization Membership', [
      claim,
      ...all,
      { ...json, defaultValue: 'String', options: ['String', 'JSON'] },
      multi,
      ...['Id', 'Attributes', 'Domain'].map((k) =>
        toggle('addOrganization' + k, 'Add organization ' + k.toLowerCase(), false),
      ),
    ]),
    oidc(
      'organization-group-membership',
      'Organization Group Membership',
      [...all, toggle('addGroupRoleMappings', 'Add group roles', false)],
      10,
    ),
    oidc('sub', 'Subject (sub)', [access], -10),
    oidc('usermodel-attribute', 'User Attribute', [
      attribute,
      claim,
      json,
      ...all,
      field('multivalued', 'Multivalued', 'boolean'),
      field('aggregate.attrs', 'Aggregate attribute values', 'boolean'),
    ]),
    oidc('usermodel-property', 'User Property', [field('user.attribute', 'Property'), claim, json, ...all]),
    oidc('usersessionmodel-note', 'User Session Note', [
      field('user.session.note', 'User session note'),
      claim,
      json,
      ...all,
      toggle('access.tokenResponse.claim', 'Add to access token response', false),
      toggle('introspection.token.claim', 'Add to token introspection'),
    ]),
    oidc(
      'usermodel-realm-role',
      'User Realm Role',
      [field('usermodel.realmRoleMapping.rolePrefix', 'Realm role prefix'), multi, claim, json, ...all],
      40,
    ),
    oidc(
      'usermodel-client-role',
      'User Client Role',
      [
        field('usermodel.clientRoleMapping.clientId', 'Client ID', 'ClientList'),
        field('usermodel.clientRoleMapping.rolePrefix', 'Client role prefix'),
        multi,
        claim,
        json,
        ...all,
      ],
      40,
    ),
  ],
  saml: [
    saml(
      'user-attribute-nameid',
      'User Attribute Mapper For NameID',
      [field('mapper.nameid.format', 'NameID format', 'List', undefined, Object.values(formats)), attribute],
      'NameID Mapper',
    ),
    saml('authn-context-class-ref', 'AuthnContextClassRef mapper', [], 'AuthnContextClassRef mapper'),
    saml('audience-resolve', 'Audience Resolve', [], 'Audience mapper'),
    saml(
      'audience',
      'Audience',
      [
        field('included.client.audience', 'Included client audience', 'ClientList'),
        field('included.custom.audience', 'Included custom audience'),
      ],
      'Audience mapper',
    ),
    saml('organization-membership', 'Organization Membership', []),
    saml(
      'organization-group-membership',
      'Organization Group Membership',
      [toggle('addGroupRoleMappings', 'Add group roles', false)],
      attributeStatement,
      10,
    ),
    saml(
      'group-membership',
      'Group list',
      [
        attributeName('member'),
        friendly,
        format,
        toggle('single', 'Single group attribute'),
        toggle('full.path', 'Full group path'),
      ],
      'Group Mapper',
    ),
    saml(
      'role-name',
      'Role Name Mapper',
      [roleField, field('new.role.name', 'New role name')],
      'Role Mapper',
    ),
    saml(
      'role-list',
      'Role list',
      [attributeName('Role'), friendly, format, toggle('single', 'Single role attribute')],
      'Role Mapper',
    ),
    saml('hardcode-role', 'Hardcoded role', [roleField]),
    saml('user-session-note', 'User Session Note', [field('note', 'User session note'), ...statementFields]),
    saml('user-attribute', 'User Attribute', [
      attribute,
      ...statementFields,
      field('aggregate.attrs', 'Aggregate attribute values', 'boolean'),
    ]),
    saml('user-property', 'User Property', [attribute, ...statementFields]),
    saml('hardcode-attribute', 'Hardcoded attribute', [
      ...statementFields,
      field('attribute.value', 'Attribute value'),
    ]),
  ],
};
function x500(key: string, friendly: string, oid: string) {
  return {
    name: 'X500 ' + friendly,
    protocolMapper: 'saml-user-property-mapper',
    config: {
      'attribute.nameformat': 'urn:oasis:names:tc:SAML:2.0:attrname-format:uri',
      'user.attribute': key,
      'friendly.name': friendly,
      'attribute.name': 'urn:oid:' + oid,
    },
  };
}
export const builtinProtocolMappers = {
  'openid-connect': [
    ...[...builtIns, 'phone', 'address', 'microprofile-jwt'].flatMap((name) => builtinMappers(name)),
    ...noteTemplates,
  ].map((m) => ({ ...m, protocol: 'openid-connect', consentRequired: false })),
  saml: [
    ...samlDefaults.map((s) => s.mapper),
    x500('email', 'email', '1.2.840.113549.1.9.1'),
    x500('firstName', 'givenName', '2.5.4.42'),
    x500('lastName', 'surname', '2.5.4.4'),
  ].map((m) => ({ ...m, protocol: 'saml', consentRequired: false })),
};

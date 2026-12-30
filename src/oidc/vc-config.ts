import type { DB } from '../database.js';

const servers = new WeakSet<object>();
export function enableVerifiableCredentials(db: DB) {
  servers.add(db.client.config);
}
export function vcEnabled(db: DB) {
  return servers.has(db.client.config);
}
export const vcRoles = ['view-verifiable-credentials', 'manage-verifiable-credentials'];

function property(
  name: string,
  label: string,
  type = 'String',
  defaultValue?: string | boolean,
  options?: string[],
) {
  return { name, label, type, defaultValue, options, secret: false, required: false, readOnly: false };
}
const claim = (name?: string) => property('claim.name', 'Claim name', 'String', name);
const attr = (name?: string) => property('userAttribute', 'User attribute', 'String', name);
function mapper(id: string, name: string, ...fields: ReturnType<typeof property>[]) {
  return {
    id: 'oid4vc-' + id + '-mapper',
    name,
    category: 'OID4VC Mapper',
    priority: 0,
    properties: [
      property('vc.mandatory', 'Mandatory Claim', 'boolean', false),
      property('vc.display', 'Claim Display Information', 'ClaimDisplay'),
      property('mdoc.namespace', 'mDoc Namespace'),
      ...fields,
    ],
  };
}
export const vcMapperTypes = [
  mapper('target-role', 'Target-Role Mapper', property('clientId', 'Client ID', 'String', 'roles')),
  mapper(
    'context',
    'Credential Context Mapper',
    property('context', 'Context', 'String', 'https://www.w3.org/2018/credentials/v1'),
  ),
  mapper(
    'user-attribute',
    'User Attribute Mapper',
    claim(),
    attr(),
    property('aggregateAttributes', 'Aggregate attributes', 'boolean'),
  ),
  mapper('generated-id', 'Generated ID Mapper', claim('id')),
  mapper('vc-type', 'Credential Type Mapper', property('vcTypeProperty', 'Credential type')),
  mapper('subject-id', 'CredentialSubject ID Mapper', claim('id'), attr('username')),
  mapper('static-claim', 'Static Claim Mapper', claim(), property('staticValue', 'Static value')),
  mapper(
    'issued-at-time-claim',
    'Issuance Date Claim Mapper',
    claim('iat'),
    property('truncateToTimeUnit', 'Truncate to time unit'),
    property('valueSource', 'Value source', 'String', 'COMPUTE'),
  ),
];
export const vcBuiltins = (
  [
    ['subject-id', 'id', 'username'],
    ['email', 'email', 'email'],
    ['first-name', 'firstName', 'firstName'],
    ['username', 'username', 'username'],
    ['last-name', 'familyName', 'lastName'],
  ] as const
).map(([name, key, userAttribute]) => ({
  name,
  protocol: 'oid4vc',
  protocolMapper: name === 'subject-id' ? 'oid4vc-subject-id-mapper' : 'oid4vc-user-attribute-mapper',
  consentRequired: false,
  config: {
    'claim.name': key,
    userAttribute,
    ...(name === 'subject-id' ? {} : { aggregateAttributes: 'false' }),
  },
}));
export function naturalPersonScopes() {
  const type = 'oid4vc_natural_person';
  return ['jwt', 'sd'].map((suffix) => {
    const name = type + '_' + suffix,
      sd = suffix === 'sd',
      format = sd ? 'dc+sd-jwt' : 'jwt_vc_json';
    return {
      name,
      protocol: 'oid4vc',
      description: 'OID4VCI credential scope that represents a natural person in format: ' + format,
      attributes: {
        'vc.credential_configuration_id': name,
        'vc.credential_contexts': type,
        'vc.supported_credential_types': type,
        'vc.verifiable_credential_type': type,
        'vc.format': format,
        'vc.binding_required_proof_types': 'attestation,jwt',
        'include.in.token.scope': 'true',
        'vc.display': JSON.stringify([{ name: 'Natural person verifiable credential', locale: 'en' }]),
        'vc.cryptographic_binding_methods_supported': 'jwk',
        'vc.expiry_in_seconds': '31536000',
        'vc.include_in_metadata': 'true',
        'vc.binding_required': 'true',
        'vc.credential_build_config.token_jws_type': sd ? format : 'vc+jwt',
        'vc.credential_build_config.hash_algorithm': 'SHA-256',
        'consent.screen.text': '${naturalPersonScopeConsentText}',
        'display.on.consent.screen': 'true',
        ...(sd
          ? {
              'vc.credential_build_config.sd_jwt.visible_claims': 'id,iat,nbf,exp,jti',
              'vc.sd_jwt.number_of_decoys': '10',
            }
          : {}),
      },
      protocolMappers: vcBuiltins.filter((m) => m.name !== 'username'),
    };
  });
}

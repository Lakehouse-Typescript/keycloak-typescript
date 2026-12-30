export const browserCertificate = 'auth-x509-client-username-form';
export const certificateGrant = 'direct-grant-auth-x509-username';
export const prefix = 'x509-cert-auth.';
export const sources = {
  subject: 'Match SubjectDN using regular expression',
  email: "Subject's e-mail",
  san: "Subject's Alternative Name E-mail",
  upn: "Subject's Alternative Name otherName (UPN)",
  cn: "Subject's Common Name",
  issuer: 'Match IssuerDN using regular expression',
  serial: 'Certificate Serial Number',
  pair: 'Certificate Serial Number and IssuerDN',
  thumbprint: 'SHA-256 Thumbprint',
  pem: 'Full Certificate in PEM format',
};
export const customMapper = 'Custom Attribute Mapper',
  nameMapper = 'Username or Email';
export const defaultPattern = '(.*?)(?:$)';
function property(key: string, label: string, type: string, defaultValue?: string, options?: string[]) {
  return {
    name: key === abortStaleCrl ? key : prefix + key,
    label,
    type,
    defaultValue,
    options,
    required: key === 'casubjectdn',
    secret: false,
    readOnly: false,
  };
}
export const abortStaleCrl = 'x509-cert-auth-crl-abort-if-non-updated';
export const certificateProperties = [
  property(
    'mapping-source-selection',
    'User Identity Source',
    'List',
    sources.subject,
    Object.values(sources),
  ),
  property('canonical-dn-enabled', 'Canonical DN representation enabled', 'boolean', 'false'),
  property('serialnumber-hex-enabled', 'Enable Serial Number hexadecimal representation', 'boolean', 'false'),
  property('regular-expression', 'A regular expression to extract user identity', 'String', defaultPattern),
  property('mapper-selection', 'User mapping method', 'List', customMapper, [customMapper, nameMapper]),
  property(
    'mapper-selection.user-attribute-name',
    'A name of user attribute',
    'MultivaluedString',
    'usercertificate',
  ),
  property('timestamp-validation-enabled', 'Check certificate validity', 'boolean', 'true'),
  property('crl-checking-enabled', 'CRL Checking Enabled', 'boolean'),
  property(
    'crldp-checking-enabled',
    'Enable CRL Distribution Point to check certificate revocation status',
    'boolean',
    'false',
  ),
  property('crl-relative-path', 'CRL Path', 'MultivaluedString', 'crl.pem'),
  property(abortStaleCrl, 'CRL abort if non updated', 'boolean', 'true'),
  property('ocsp-checking-enabled', 'OCSP Checking Enabled', 'boolean'),
  property('ocsp-fail-open', 'OCSP Fail-Open Behavior', 'boolean', 'false'),
  property('ocsp-responder-uri', 'OCSP Responder Uri', 'String'),
  property('ocsp-responder-certificate', 'OCSP Responder Certificate', 'Text'),
  property('keyusage', 'Validate Key Usage', 'String'),
  property('extendedkeyusage', 'Validate Extended Key Usage', 'String'),
  property('confirmation-page-disallowed', 'Bypass identity confirmation', 'boolean'),
  property('casubjectdn', 'Certificate Authority subject DN', 'MultivaluedString'),
  property('certificate-policy', 'Validate Certificate Policy', 'String'),
  property('certificate-policy-mode', 'Certificate Policy Validation Mode', 'List', 'All', ['All', 'Any']),
];

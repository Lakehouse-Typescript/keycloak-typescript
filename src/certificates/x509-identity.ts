import { checkRevocation } from './x509-revocation.js';
import type { FastifyRequest } from 'fastify';
import { BitString, Constructed, ObjectIdentifier, Utf8String, PrintableString, Set as Rdn } from 'asn1js';
import {
  AltName,
  Certificate,
  CertificatePolicies,
  id_CertificatePolicies,
  id_KeyUsage,
  id_SubjectAltName,
} from 'pkijs';
import { RE2JS } from 're2js';
import { fail, HttpError, GrantError } from '../http.js';
import { anchored, verifiedPeer } from './mtls.js';
import { customMapper, defaultPattern, nameMapper, prefix, sources } from './x509-config.js';
import { discover } from '../ldap/ldap-search.js';
import { validatedUser } from '../ldap/ldap-validation.js';
import { valuesOf } from '../account/user-profile.js';
import type { Directory, User } from '../model.js';

type Settings = Record<string, string>;
const invalid = (reason: string): never => fail(401, reason, 'invalid_request');
const missing = 'Unable to extract user identity from specified certificate';
const denied = (): never => {
  throw new GrantError('Invalid user credentials', 'invalid_user_credentials');
};
const usages = [
  'digitalSignature',
  'nonRepudiation',
  'keyEncipherment',
  'dataEncipherment',
  'keyAgreement',
  'keyCertSign',
  'cRLSign',
  'encipherOnly',
  'decipherOnly',
];

function validate(cert: Certificate, extended: string[] | undefined, config: Settings) {
  const list = (key: string) =>
    (config[prefix + key] ?? '')
      .split(',')
      .map((x) => x.trim())
      .filter(Boolean);
  const ext = (oid: string) => cert.extensions?.find((e) => e.extnID === oid)?.parsedValue;
  for (const usage of list('keyusage')) {
    const i = usages.indexOf(usage);
    const bits = ext(id_KeyUsage);
    if (
      i < 0 ||
      !(bits instanceof BitString) ||
      !((bits.valueBlock.valueHexView[i >> 3] ?? 0) & (128 >> (i % 8)))
    )
      invalid("Key Usage bit '" + usage + "' is not set.");
  }
  for (const oid of list('extendedkeyusage'))
    if (!extended?.includes(oid)) invalid("Extended Key Usage '" + oid + "' is missing.");
  const expected = list('certificate-policy');
  if (!expected.length) return;
  const policies = ext(id_CertificatePolicies);
  if (!(policies instanceof CertificatePolicies))
    return invalid(
      'Certificate Policy validation was expected, but no certificate policy extensions were found',
    );
  const found = policies.certificatePolicies.map((p) => p.policyIdentifier);
  if (config[prefix + 'certificate-policy-mode'] === 'Any') {
    if (!expected.some((oid) => found.includes(oid)))
      invalid(
        "Certificate Policy check failed: mode = ANY, found = '" +
          found.join(',') +
          "', expected = '" +
          expected.join(',') +
          "'.",
      );
  } else
    for (const oid of expected)
      if (!found.includes(oid))
        invalid("Certificate Policy check failed: mode = ALL, certificate policy '" + oid + "' is missing.");
}

function unique(values: unknown[]) {
  const distinct = [...new Set(values)];
  const value = distinct[0];
  if (distinct.length !== 1 || typeof value !== 'string' || !value.trim() || /[\0\r\n]/.test(value))
    return invalid(missing);
  return value;
}
function alternative(cert: Certificate, upn: boolean) {
  // Read GeneralNames from DER. Commas and labels inside a SAN are data.
  const names = cert.extensions?.find((e) => e.extnID === id_SubjectAltName)?.parsedValue;
  if (!(names instanceof AltName)) return invalid(missing);
  if (!upn) return unique(names.altNames.filter((n) => n.type === 1).map((n) => n.value));
  const values: string[] = [];
  for (const name of names.altNames) {
    if (name.type !== 0 || !(name.value instanceof Constructed)) continue;
    const [oid, wrapper] = name.value.valueBlock.value;
    if (!(oid instanceof ObjectIdentifier) || oid.valueBlock.toString() !== '1.3.6.1.4.1.311.20.2.3')
      continue;
    if (
      !(wrapper instanceof Constructed) ||
      wrapper.idBlock.tagClass !== 3 ||
      wrapper.idBlock.tagNumber !== 0 ||
      wrapper.valueBlock.value.length !== 1
    )
      return invalid(missing);
    const value = wrapper.valueBlock.value[0];
    if (!(value instanceof Utf8String)) return invalid(missing);
    values.push(value.valueBlock.value);
  }
  return unique(values);
}

// X500Principal renders RDNs in reverse order, preserving attributes in the same set.
const dnLabels = new Map(
  Object.entries({
    '2.5.4.3': 'CN',
    '2.5.4.6': 'C',
    '2.5.4.7': 'L',
    '2.5.4.8': 'ST',
    '2.5.4.9': 'STREET',
    '2.5.4.10': 'O',
    '2.5.4.11': 'OU',
    '0.9.2342.19200300.100.1.25': 'DC',
    '0.9.2342.19200300.100.1.1': 'UID',
  }),
);
const displayLabels = new Map([
  ...dnLabels,
  ['1.2.840.113549.1.9.1', 'EMAILADDRESS'],
  ['2.5.4.5', 'SERIALNUMBER'],
]);
function distinguishedName(name: Certificate['subject'], canonical: boolean) {
  let index = 0;
  const sets = name.toSchema().valueBlock.value.map((set) => {
    if (!(set instanceof Rdn)) return invalid(missing);
    const items = set.valueBlock.value.map(() => {
      const { type, value } = name.typesAndValues[index++]!;
      const key = (canonical ? dnLabels : displayLabels).get(type);
      const raw = value.valueBlock.value;
      if (
        !key ||
        typeof raw !== 'string' ||
        (canonical && !(value instanceof Utf8String || value instanceof PrintableString))
      )
        return (
          (key ?? (canonical ? '' : 'OID.') + type) + '=#' + Buffer.from(value.toBER(false)).toString('hex')
        );
      if (/[\0\r\n]/.test(raw)) return invalid(missing);
      if (canonical)
        return (
          key +
          '=' +
          raw
            .trim()
            .replace(/ +/g, ' ')
            .replace(/(^#|[,+"\\<>;])/g, '\\$1')
        );
      const text = /(^ | $| {2}|[,+"\\<>;=#])/.test(raw) ? '"' + raw.replace(/["\\]/g, '\\$&') + '"' : raw;
      return key + '=' + text;
    });
    return canonical ? items.sort().join('+') : items.join(' + ');
  });
  const dn = sets.reverse().join(canonical ? ',' : ', ');
  return canonical ? dn.toUpperCase().toLowerCase().normalize('NFKD') : dn;
}

export function certificateSubject(req: FastifyRequest) {
  const peer = verifiedPeer(req);
  if (!peer) return invalid('X509 client certificate is missing.');
  return distinguishedName(Certificate.fromBER(peer.leaf.raw).subject, false);
}
async function extract(req: FastifyRequest, config: Settings | undefined) {
  const peer = verifiedPeer(req);
  if (!peer) return invalid('X509 client certificate is missing.');
  if (!config) return invalid('Configuration is missing.');
  const yes = (key: string) => config[prefix + key]?.toLowerCase() === 'true';
  const issuers = config[prefix + 'casubjectdn']
    ?.split('##')
    .map((x) => x.trim())
    .filter(Boolean);
  if (issuers?.length && !issuers.some((ca) => anchored(peer, ca)))
    return invalid('Invalid trust anchor for the certificate');
  const leaf = peer.leaf;
  // The TLS handshake can precede this request on a persistent connection.
  const at = Date.now();
  if (
    config[prefix + 'timestamp-validation-enabled']?.toLowerCase() !== 'false' &&
    (at < leaf.validFromDate.getTime() || at > leaf.validToDate.getTime())
  )
    return invalid('Certificate outside its validity period');
  const cert = Certificate.fromBER(leaf.raw);
  validate(cert, leaf.keyUsage, config);
  await checkRevocation(peer, cert, config, () => distinguishedName(cert.subject, false));
  const dn = (name: Certificate['subject']) => distinguishedName(name, yes('canonical-dn-enabled'));
  const rdn = (oid: string) =>
    unique(cert.subject.typesAndValues.filter((a) => a.type === oid).map((a) => a.value.valueBlock.value));
  const serial = () =>
    yes('serialnumber-hex-enabled')
      ? Buffer.from(cert.serialNumber.valueBlock.valueHexView).toString('hex')
      : BigInt('0x' + leaf.serialNumber).toString();
  const source = config[prefix + 'mapping-source-selection'] ?? sources.subject;
  switch (source) {
    case sources.cn:
      return [rdn('2.5.4.3')];
    case sources.email:
      return [rdn('1.2.840.113549.1.9.1')];
    case sources.san:
    case sources.upn:
      return [alternative(cert, source === sources.upn)];
    case sources.serial:
      return [serial()];
    case sources.pair:
      return [serial(), dn(cert.issuer)];
    case sources.thumbprint:
      return [leaf.fingerprint256.replaceAll(':', '').toLowerCase()];
    case sources.pem:
      return [leaf.raw.toString('base64')];
    case sources.subject:
    case sources.issuer: {
      const expression = config[prefix + 'regular-expression'] ?? defaultPattern;
      if (expression.length > 4096) return invalid(missing);
      const pattern = RE2JS.compile(expression, RE2JS.CASE_INSENSITIVE);
      const matcher = pattern.matcher(dn(source === sources.subject ? cert.subject : cert.issuer));
      if (pattern.groupCount() !== 1 || !matcher.find()) return invalid(missing);
      return [unique([matcher.group(1)])];
    }
    default:
      return invalid(missing);
  }
}

async function byName(dir: Directory, value: string) {
  const name = value.toLowerCase();
  for (const field of dir.realm.loginWithEmailAllowed && name.includes('@')
    ? ['email', 'username']
    : ['username']) {
    const key = field === 'email' ? 'email' : 'name';
    const rows = await dir
      .table('user')
      .where({ [key]: name })
      .limit(2)
      .select('data');
    const matches: User[] = rows.map((row) => JSON.parse(row.data));
    if (!matches.length && dir.ldap?.endpoints.size)
      matches.push(
        ...(await discover(
          dir,
          { exact: true, attributes: new Map([[field, name]]) },
          2,
          await dir.list('user'),
        )),
      );
    if (matches.length > 1) return denied();
    const user = matches[0];
    if (user && (field === 'email' ? user.email : user.username)?.toLowerCase() === name) return user;
  }
}

async function byAttribute(dir: Directory, config: Settings, identity: string[]) {
  const names = (config[prefix + 'mapper-selection.user-attribute-name'] ?? 'usercertificate').split('##');
  if (names.length !== identity.length || names.some((n) => !n.trim())) return denied();
  // A profile owner must not be able to choose their own certificate mapping.
  for (const name of names) {
    const field = dir.realm.profile.attributes.find((f) => f.name === name);
    if (
      field
        ? field.permissions?.edit.includes('user')
        : dir.realm.profile.unmanagedAttributePolicy === 'ENABLED'
    )
      return denied();
  }
  const matches = (user: User) =>
    names.every((name, i) =>
      i === 0 ? valuesOf(user, name).includes(identity[i]!) : valuesOf(user, name)[0] === identity[i],
    );
  const local = await dir.list('user');
  const candidates = local.filter(matches);
  if (!candidates.length && dir.ldap?.endpoints.size) {
    const attributes = new Map(names.map((name, i) => [name, identity[i]!]));
    candidates.push(...(await discover(dir, { attributes, exact: true }, 2, local)).filter(matches));
  }
  if (candidates.length !== 1) return denied();
  const user = await validatedUser(dir, candidates[0]!);
  return user && matches(user) ? user : undefined;
}

export async function certificateUser(dir: Directory, req: FastifyRequest, config: Settings | undefined) {
  let identity: string[];
  try {
    identity = await extract(req, config);
  } catch (error) {
    if (error instanceof HttpError) throw error;
    return invalid(missing);
  }
  if (!config) return invalid('Configuration is missing.');
  const mapper = config[prefix + 'mapper-selection'] ?? customMapper;
  let user: User | undefined;
  if (mapper === nameMapper && identity.length === 1) {
    const candidate = await byName(dir, identity[0]!);
    if (candidate) {
      user = await validatedUser(dir, candidate);
      const name = identity[0]!.toLowerCase();
      if (
        user?.username.toLowerCase() !== name &&
        (!dir.realm.loginWithEmailAllowed || user?.email?.toLowerCase() !== name)
      )
        return denied();
    }
  } else if (mapper === customMapper) user = await byAttribute(dir, config, identity);
  if (!user || user.serviceAccountClientId) return denied();
  if (!user.enabled) throw new GrantError('Account disabled', 'user_disabled', user.id);
  if (dir.realm.bruteForceProtected && (await dir.status(user.id)).disabled) return denied();
  return user;
}

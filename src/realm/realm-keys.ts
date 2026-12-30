import {
  createHash,
  createPrivateKey,
  createPublicKey,
  randomBytes,
  randomUUID,
  X509Certificate,
  type KeyObject,
} from 'node:crypto';
import { generate } from 'selfsigned';
import {
  generateKeyPair,
  exportJWK,
  importJWK,
  SignJWT,
  decodeProtectedHeader,
  jwtVerify,
  type JWK,
  type JWTPayload,
} from 'jose';
import { fail, object, string, strings, found } from '../http.js';
import type { Realm, Client, Data } from '../model.js';
import type { DB } from '../database.js';

export const providerType = 'org.keycloak.keys.KeyProvider';
export const rsaSigning = ['RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512'];
const curves = ['P-256', 'P-384', 'P-521'],
  ecSigning = ['ES256', 'ES384', 'ES512'];
export const signatureAlgorithms = [...rsaSigning, ...ecSigning, 'EdDSA'];
const encryption = ['RSA-OAEP', 'RSA-OAEP-256'],
  mac = ['HS256', 'HS384', 'HS512'];
const mask = '**********';
function property(
  name: string,
  label: string,
  type: string,
  defaultValue: unknown,
  options?: string[],
  secret = false,
) {
  return {
    name,
    label,
    type,
    defaultValue,
    options,
    secret,
    required: false,
    readOnly: false,
    helpText: label,
  };
}
const common = [
  property('priority', 'Priority', 'String', '0'),
  property('enabled', 'Enabled', 'boolean', 'true'),
  property('active', 'Active', 'boolean', 'true'),
];
const size = property('keySize', 'Key size', 'List', 2048, ['2048', '3072', '4096']);
const files = [
  property('privateKey', 'Private RSA key', 'File', undefined, undefined, true),
  property('certificate', 'X.509 certificate', 'File', undefined),
];
const algorithm = (options: string[], value = options[0]) =>
  property('algorithm', 'Algorithm', 'List', value, options);
const ecCert = property('ecGenerateCertificate', 'Generate certificate', 'boolean', false);
const definitions: Record<string, ReturnType<typeof property>[]> = {
  'rsa-generated': [size, algorithm(rsaSigning)],
  rsa: [...files, algorithm(rsaSigning)],
  'rsa-enc-generated': [size, algorithm(encryption)],
  'rsa-enc': [...files, algorithm(encryption)],
  'hmac-generated': [
    property('secretSize', 'Secret size', 'List', '128', ['32', '64', '128', '256', '512']),
    algorithm(mac, 'HS512'),
  ],
  'aes-generated': [property('secretSize', 'Secret size', 'List', '32', ['16', '24', '32'])],
  'ecdsa-generated': [ecCert, property('ecdsaEllipticCurveKey', 'Elliptic curve', 'List', 'P-256', curves)],
  'eddsa-generated': [property('eddsaEllipticCurveKey', 'Elliptic curve', 'List', 'Ed25519', ['Ed25519'])],
  'ecdh-generated': [
    ecCert,
    property('ecdhEllipticCurveKey', 'Elliptic curve', 'List', 'P-256', curves),
    property('ecdhAlgorithm', 'Algorithm', 'List', 'ECDH-ES', [
      'ECDH-ES',
      'ECDH-ES+A128KW',
      'ECDH-ES+A192KW',
      'ECDH-ES+A256KW',
    ]),
  ],
};
export const keyTypes = Object.entries(definitions).map(([id, fields]) => ({
  id,
  helpText: 'Realm key provider for ' + id,
  properties: [...common, ...fields],
  metadata: {},
}));
export interface KeyRecord {
  id: string;
  name: string;
  providerId: string;
  config: Record<string, string[]>;
  key: JWK;
  certificate?: string;
  validTo?: number;
}
export type RealmKeys = KeyRecord[];
export function priority(record: KeyRecord) {
  return Number(record.config.priority?.[0] ?? 0);
}
export function status(record: KeyRecord) {
  if (
    record.config.enabled?.[0] === 'false' ||
    (record.validTo !== undefined && record.validTo <= Date.now())
  )
    return 'DISABLED';
  return record.config.active?.[0] === 'false' ? 'PASSIVE' : 'ACTIVE';
}
export function ordered(records: RealmKeys) {
  return [...records].sort((a, b) => priority(b) - priority(a) || a.id.localeCompare(b.id));
}
export function activeKey(realm: Realm, alg: string) {
  return ordered(realm.signing).find((r) => status(r) === 'ACTIVE' && r.key.alg === alg);
}
export function component(realm: Realm, record: KeyRecord) {
  return {
    id: record.id,
    name: record.name,
    parentId: realm.id,
    providerType,
    providerId: record.providerId,
    config: record.config,
  };
}
function publicPart(key: JWK) {
  const { kty, kid, use, alg, n, e, x, y, crv } = key;
  return Object.fromEntries(
    Object.entries({ kty, kid, use, alg, n, e, x, y, crv }).filter(([, v]) => v !== undefined),
  ) as JWK;
}
function thumb(certificate: string, alg: string) {
  return createHash(alg).update(Buffer.from(certificate, 'base64')).digest('base64url');
}
export function publicKeys(realm: Realm) {
  return ordered(realm.signing)
    .filter((r) => r.key.kty !== 'oct' && status(r) !== 'DISABLED')
    .sort(
      (a, b) =>
        Number(a.key.use !== 'sig') - Number(b.key.use !== 'sig') ||
        Number(status(a) !== 'ACTIVE') - Number(status(b) !== 'ACTIVE'),
    )
    .map(({ key, certificate }) => ({
      ...publicPart(key),
      ...(certificate
        ? { x5c: [certificate], x5t: thumb(certificate, 'sha1'), 'x5t#S256': thumb(certificate, 'sha256') }
        : {}),
    }));
}
export function publicKeyPem(key: JWK) {
  return createPublicKey({ key: publicPart(key), format: 'jwk' })
    .export({ format: 'der', type: 'spki' })
    .toString('base64');
}
export function keyMetadata(realm: Realm) {
  const active: Record<string, string> = {};
  const keys = ordered(realm.signing).map((r) => {
    const { key, certificate } = r;
    if (status(r) === 'ACTIVE') active[key.alg!] ??= key.kid!;
    const publicKey = key.kty === 'oct' ? undefined : publicKeyPem(key);
    return {
      providerId: r.id,
      providerPriority: priority(r),
      status: status(r),
      kid: key.kid,
      type: key.kty?.toUpperCase(),
      algorithm: key.alg,
      use: key.use?.toUpperCase(),
      publicKey,
      certificate,
      validTo: r.validTo,
    };
  });
  return { active, keys };
}
async function certificateFor(name: string, key: KeyObject, encrypt: boolean) {
  const pair = await generate([{ name: 'commonName', value: name }], {
    algorithm: 'sha256',
    ...(key.asymmetricKeyType === 'ec'
      ? { keyType: 'ec' as const, curve: key.export({ format: 'jwk' }).crv as 'P-256' | 'P-384' | 'P-521' }
      : {}),
    notBeforeDate: new Date(Date.now() - 60000),
    notAfterDate: new Date(Date.now() + 3 * 365 * 86400000),
    keyPair: {
      privateKey: key.export({ format: 'pem', type: 'pkcs8' }).toString(),
      publicKey: createPublicKey(key).export({ type: 'spki', format: 'pem' }).toString(),
    },
    extensions: [{ name: 'keyUsage', digitalSignature: !encrypt, keyEncipherment: encrypt }],
  });
  return new X509Certificate(pair.cert).raw.toString('base64');
}
function imported(privateKey: string, certificate?: string) {
  try {
    const key = privateKey.includes('BEGIN')
      ? createPrivateKey(privateKey)
      : createPrivateKey({ key: Buffer.from(privateKey, 'base64'), type: 'pkcs8', format: 'der' });
    if (key.asymmetricKeyType !== 'rsa' || (key.asymmetricKeyDetails?.modulusLength ?? 0) < 2048)
      throw Error();
    const cert = certificate
      ? new X509Certificate(certificate.includes('BEGIN') ? certificate : Buffer.from(certificate, 'base64'))
      : undefined;
    if (
      cert &&
      (!cert.checkPrivateKey(key) ||
        Date.parse(cert.validTo) <= Date.now() ||
        Date.parse(cert.validFrom) > Date.now())
    )
      throw Error();
    return { key, cert };
  } catch {
    return fail(400, 'Expected a valid RSA private key and matching certificate');
  }
}
function configuration(providerId: string, raw: unknown, previous?: KeyRecord) {
  const fields = keyTypes.find((p) => p.id === providerId)?.properties;
  if (!fields) fail(400, 'Unsupported key provider');
  const config: Record<string, string[]> = { ...previous?.config };
  for (const [key, value] of Object.entries(object(raw ?? {}))) {
    const field = fields.find((f) => f.name === key);
    if (!field) fail(400, 'Unknown key provider setting');
    // The console submits numerical defaults as numbers and edited fields as strings.
    const entries = strings(
        Array.isArray(value)
          ? value.map((entry) => {
              if (field.type === 'boolean' && typeof entry === 'boolean') return String(entry);
              if (['keySize', 'secretSize', 'priority'].includes(key) && Number.isSafeInteger(entry))
                return String(entry);
              return entry;
            })
          : value,
      ),
      v = entries[0];
    if (!entries.length || v === '') {
      delete config[key];
      continue;
    }
    if (
      entries.length !== 1 ||
      !v ||
      (field.options && !field.options.includes(v)) ||
      (field.type === 'boolean' && !['true', 'false'].includes(v)) ||
      (key === 'priority' && (!/^-?\d+$/.test(v) || !Number.isSafeInteger(Number(v))))
    )
      fail(400, 'Invalid key provider setting');
    config[key] = [v];
  }
  return config;
}
export async function makeProvider(
  realm: string,
  body: Data,
  previous?: KeyRecord,
  legacy?: { key: JWK; certificate?: string },
): Promise<KeyRecord> {
  const name = string(body.name ?? previous?.name, 'provider name'),
    providerId = string(body.providerId ?? previous?.providerId, 'providerId');
  if (previous && previous.providerId !== providerId) fail(400, 'Key provider type cannot change');
  const config = configuration(providerId, body.config, previous);
  const id = previous?.id ?? randomUUID();
  const value = (key: string) => config[key]?.[0];
  const encrypt =
    providerId.includes('-enc') || providerId === 'aes-generated' || providerId === 'ecdh-generated';
  const use = encrypt ? 'enc' : 'sig';
  let alg = value('algorithm') ?? (encrypt ? 'RSA-OAEP' : 'RS256');
  const symmetric = providerId === 'hmac-generated' || providerId === 'aes-generated';
  if (symmetric) alg = encrypt ? 'AES' : (value('algorithm') ?? 'HS512');
  if (providerId === 'ecdsa-generated')
    alg = ecSigning[curves.indexOf(value('ecdsaEllipticCurveKey') ?? 'P-256')]!;
  if (providerId === 'ecdh-generated') alg = value('ecdhAlgorithm') ?? 'ECDH-ES';
  if (providerId === 'eddsa-generated') alg = 'EdDSA';
  const changed = (key: string) => {
    const defaultValue = definitions[providerId]!.find((field) => field.name === key)?.defaultValue;
    const fallback = defaultValue === undefined ? undefined : String(defaultValue);
    return (previous?.config[key]?.[0] ?? fallback) !== (value(key) ?? fallback);
  };
  const material = [
    'keySize',
    'secretSize',
    'ecdsaEllipticCurveKey',
    'ecdhEllipticCurveKey',
    'privateKey',
    'certificate',
  ];
  const length = Number(value('secretSize') ?? (encrypt ? 32 : 128));
  if (symmetric && !encrypt && length < Number(alg.slice(2)) / 8)
    fail(400, 'Secret size is too small for the selected algorithm');
  if (previous && !material.some(changed)) {
    const updated = { ...previous, name, config, key: { ...previous.key, alg } };
    if (changed('ecGenerateCertificate')) {
      if (value('ecGenerateCertificate') === 'true') {
        const privateKey = createPrivateKey({ key: previous.key, format: 'jwk' });
        Object.assign(updated, certificateData(await certificateFor(realm, privateKey, encrypt)));
      } else {
        delete updated.certificate;
        delete updated.validTo;
      }
    }
    return updated;
  }
  if (symmetric) {
    return {
      id,
      name,
      providerId,
      config,
      key: { kty: 'oct', use, alg, kid: randomUUID(), k: randomBytes(length).toString('base64url') },
    };
  }
  let privateKey: KeyObject,
    certificate = legacy?.certificate;
  if (providerId === 'rsa' || providerId === 'rsa-enc') {
    const input = value('privateKey');
    if (!input) fail(400, 'A private RSA key is required');
    const pem =
      input === mask && previous
        ? createPrivateKey({ key: previous.key, format: 'jwk' })
            .export({ format: 'pem', type: 'pkcs8' })
            .toString()
        : input;
    const pair = imported(pem, value('certificate'));
    privateKey = pair.key;
    certificate = pair.cert?.raw.toString('base64');
    config.privateKey = [mask];
    if (pair.cert) config.certificate = [pair.cert.toString()];
  } else if (legacy) privateKey = createPrivateKey({ key: legacy.key, format: 'jwk' });
  else {
    const pair = await generateKeyPair(alg, {
      extractable: true,
      modulusLength: Number(value('keySize') ?? 2048),
      ...(providerId === 'ecdh-generated' ? { crv: value('ecdhEllipticCurveKey') ?? 'P-256' } : {}),
    });
    privateKey = createPrivateKey({ key: await exportJWK(pair.privateKey), format: 'jwk' });
  }
  const pub = createPublicKey(privateKey).export({ type: 'spki', format: 'der' });
  const kid = legacy?.key.kid ?? createHash('sha256').update(pub).digest('base64url');
  const key: JWK = { ...privateKey.export({ format: 'jwk' }), alg, kid, use };
  if (!certificate && (key.kty === 'RSA' || value('ecGenerateCertificate') === 'true'))
    certificate = await certificateFor(realm, privateKey, encrypt);
  return { id, name, providerId, config, key, ...(certificate ? certificateData(certificate) : {}) };
}
function certificateData(certificate: string) {
  return {
    certificate,
    validTo: Date.parse(new X509Certificate(Buffer.from(certificate, 'base64')).validTo),
  };
}
export async function renewCertificates(db: DB, realm: Realm) {
  const threshold = Date.now() + 30 * 86400000;
  const due = (record: KeyRecord) =>
    record.validTo !== undefined &&
    record.validTo <= threshold &&
    !record.config.certificate &&
    record.config.enabled?.[0] !== 'false';
  if (!realm.signing.some(due)) return;
  const { keys } = await changeKeys(db, realm, async (records) => {
    for (const record of records.filter(due)) {
      const key = createPrivateKey({ key: record.key, format: 'jwk' });
      const certificate = await certificateFor(realm.realm, key, record.key.use === 'enc');
      Object.assign(record, certificateData(certificate));
    }
  });
  realm.signing = keys;
}
export async function realmKeys(
  name: string,
  legacy?: { key: JWK; certificate?: string },
): Promise<RealmKeys> {
  const defaults = (providerId: string, algorithm?: string) => ({
    name: providerId === 'hmac-generated' ? 'hmac-generated-hs512' : providerId,
    providerId,
    config: { priority: ['100'], ...(algorithm ? { algorithm: [algorithm] } : {}) },
  });
  return Promise.all([
    makeProvider(name, defaults('rsa-generated'), undefined, legacy),
    makeProvider(name, defaults('rsa-enc-generated', 'RSA-OAEP')),
    makeProvider(name, defaults('hmac-generated', 'HS512')),
    makeProvider(name, defaults('aes-generated')),
  ]);
}
export async function changeKeys<T>(db: DB, realm: Realm, fn: (keys: RealmKeys) => Promise<T>) {
  return db.transaction(async (tx) => {
    const row = found(await tx('realms').where({ id: realm.id }).forUpdate().first(), 'Realm');
    const keys: RealmKeys = JSON.parse(row.signing);
    const result = await fn(keys);
    if (new Set(keys.map((k) => k.key.kid)).size !== keys.length) fail(409, 'Key already configured');
    await tx('realms')
      .where({ id: realm.id })
      .update({ signing: JSON.stringify(keys) });
    return { result, keys };
  });
}
export async function selectKey(db: DB, realm: Realm, alg: string) {
  const active = activeKey(realm, alg);
  if (active) return active;
  if (!signatureAlgorithms.includes(alg) && alg !== 'HS512') fail(400, 'Unsupported signing algorithm');
  const { result, keys } = await changeKeys(db, realm, async (records) => {
    const current = activeKey({ ...realm, signing: records }, alg);
    if (current) return current;
    const ec = ecSigning.indexOf(alg);
    const providerId =
      ec >= 0
        ? 'ecdsa-generated'
        : alg === 'EdDSA'
          ? 'eddsa-generated'
          : alg === 'HS512'
            ? 'hmac-generated'
            : 'rsa-generated';
    const config =
      ec >= 0 ? { ecdsaEllipticCurveKey: [curves[ec]] } : alg === 'EdDSA' ? {} : { algorithm: [alg] };
    const record = await makeProvider(realm.realm, {
      name: providerId + '-fallback-' + alg.toLowerCase(),
      providerId,
      config: { priority: ['-100'], ...config },
    });
    records.push(record);
    return record;
  });
  realm.signing = keys;
  return result;
}
export function tokenAlgorithm(realm: Realm, client: Client, typ: unknown) {
  if (typ === 'Refresh' || typ === 'Offline') return 'HS512';
  const alg =
    client.attributes[typ === 'ID' ? 'id.token.signed.response.alg' : 'access.token.signed.response.alg'] ||
    realm.defaultSignatureAlgorithm;
  if (!signatureAlgorithms.includes(alg)) fail(400, 'Unsupported signature algorithm');
  return alg;
}
export async function signToken(
  db: DB,
  realm: Realm,
  client: Client,
  claims: JWTPayload,
  jti: string = randomUUID(),
) {
  const alg = tokenAlgorithm(realm, client, claims.typ);
  return signClaims(db, realm, alg, { ...claims, jti });
}
export async function claimSigner(db: DB, realm: Realm, alg: string, typ = 'JWT') {
  const { key } = await selectKey(db, realm, alg);
  const signing = await importJWK(key, alg);
  return (claims: JWTPayload) =>
    new SignJWT(claims).setProtectedHeader({ alg, typ, kid: key.kid! }).sign(signing);
}
export async function signClaims(db: DB, realm: Realm, alg: string, claims: JWTPayload) {
  const sign = await claimSigner(db, realm, alg);
  return sign(claims);
}
export function accessHash(access: string, alg: string) {
  const hash = createHash(alg === 'EdDSA' ? 'sha512' : 'sha' + alg.slice(2))
    .update(access)
    .digest();
  return hash.subarray(0, hash.length / 2).toString('base64url');
}
export async function verifyToken(realm: Realm, issuer: string, token: string, type: string) {
  const { kid, alg } = decodeProtectedHeader(token);
  if (
    !kid ||
    !alg ||
    (type === 'Refresh' || type === 'Offline' ? alg !== 'HS512' : !signatureAlgorithms.includes(alg))
  )
    return;
  const provider = realm.signing.find(
    (r) => r.key.kid === kid && r.key.alg === alg && r.key.use === 'sig' && status(r) !== 'DISABLED',
  );
  if (!provider) return;
  const key = provider.key.kty === 'oct' ? provider.key : publicPart(provider.key);
  const { payload } = await jwtVerify(token, await importJWK(key, alg), {
    issuer,
    algorithms: [alg],
    // Access and refresh subjects are checked against the signed grant context
    // and live session. ID tokens always carry their own subject and session.
    requiredClaims: ['exp', 'iat', 'jti', ...(type === 'ID' ? ['sub', 'sid'] : [])],
  });
  return payload;
}

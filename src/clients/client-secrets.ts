import type { Client, Directory } from '../model.js';
import { equal, fail, now, random, string } from '../http.js';
import type { Executor } from './client-policy-catalog.js';

const created = 'client.secret.creation.time',
  expires = 'client.secret.expiration.time',
  previousCreated = 'client.secret.rotated.creation.time',
  previousExpires = 'client.secret.rotated.expiration.time';
const managed = [
  created,
  expires,
  previousCreated,
  previousExpires,
  'client.secret.rotated',
  'client.secret.rotation.enabled',
];

export async function clientCredential(
  dir: Directory,
  client: Client,
  existing: Client | undefined,
  value: unknown,
  rules: Executor[],
  dynamic: boolean,
) {
  const a = (client.attributes = { ...client.attributes });
  for (const key of managed) delete a[key];
  // The admin console reads the managed secret even for certificate and federated clients.
  if (client.protocol !== 'openid-connect' || client.publicClient) {
    if (existing && !existing.publicClient)
      await dir.db('rotated_client_secrets').where({ client_id: client.id }).del();
    return undefined;
  }
  const t = now();
  const config = rules.find((e) => e.executor === 'secret-rotation')?.configuration;
  const expiration = Number(existing?.attributes[expires] ?? 0);
  // MySQL's transaction snapshot may precede a concurrent rotation. Read the
  // credential under the same row lock as its lifetime and the replacement.
  const row =
    existing && !existing.publicClient
      ? await dir.table('client').where({ id: client.id }).forUpdate().first('credential')
      : undefined;
  const old: string | null = row?.credential ?? null;
  const renew =
    config &&
    expiration &&
    (expiration <= t || (dynamic && expiration - t <= Number(config['remaining-rotation-period'])));
  const provided = value === undefined || value === '**********' ? undefined : string(value, 'secret');
  const secret = renew ? random() : (provided ?? old ?? random());
  const changed = !old || !equal(old, secret);
  const start = changed ? t : Number(existing?.attributes[created] ?? t);
  if (config || existing?.attributes[created]) a[created] = String(start);
  if (config)
    a[expires] = String(!changed && expiration ? expiration : t + Number(config['expiration-period']));
  else if (!changed && expiration) a[expires] = String(expiration);
  if (!existing) return secret;
  const previous = dir.db('rotated_client_secrets').where({ client_id: client.id });
  if (changed) {
    await previous.del();
    const grace = Number(config?.['rotated-expiration-period'] ?? 0);
    if (old && grace > 0 && (!expiration || expiration > t)) {
      const until = t + grace;
      await dir
        .db('rotated_client_secrets')
        .insert({ client_id: client.id, credential: old, expires: until });
      a[previousCreated] = String(t);
      a[previousExpires] = String(until);
    }
  } else if (Number(existing.attributes[previousExpires]) > t) {
    a[previousCreated] = existing.attributes[previousCreated]!;
    a[previousExpires] = existing.attributes[previousExpires]!;
  } else if (existing.attributes[previousExpires]) await previous.del();
  return secret;
}

export function matchesSecret(dir: Directory, client: Client, secret: string) {
  return verifySecret(dir, client, (stored) => equal(secret, stored));
}
export async function verifySecret(
  dir: Directory,
  client: Client,
  verify: (secret: string) => boolean | Promise<boolean>,
) {
  const row = await dir.table('client').where({ id: client.id }).first('credential', 'data');
  if (!row?.credential) return false;
  const current: Client = JSON.parse(row.data);
  if (
    !current.enabled ||
    current.publicClient ||
    current.clientAuthenticatorType === 'federated-jwt' ||
    current.clientAuthenticatorType === 'client-x509' ||
    current.clientId !== client.clientId ||
    current.clientAuthenticatorType !== client.clientAuthenticatorType
  )
    return false;
  const expiry = Number(current.attributes[expires] ?? 0);
  if ((!expiry || expiry > now()) && (await verify(row.credential))) return true;
  if (!current.attributes[previousExpires]) return false;
  const old = await dir
    .db('rotated_client_secrets')
    .where({ client_id: client.id })
    .where('expires', '>', now())
    .first('credential');
  return !!old && (await verify(old.credential));
}

export async function clientSecretOperation(dir: Directory, id: string, rotated: boolean, method: string) {
  const row = await dir.table('client').where({ id }).forUpdate().first();
  if (!row) fail(404, 'Client not found');
  const client: Client = JSON.parse(row.data);
  if (rotated) {
    const record = dir.db('rotated_client_secrets').where({ client_id: id });
    if (method === 'DELETE') {
      await record.del();
      delete client.attributes[previousCreated];
      delete client.attributes[previousExpires];
      await dir.update('client', client, client.clientId);
      return null;
    }
    const old = await record.where('expires', '>', now()).forUpdate().first();
    if (!old) fail(404, 'Client does not have a rotated secret');
    return { type: 'secret', value: old.credential };
  }
  if (client.publicClient || client.protocol !== 'openid-connect') fail(400, 'Client has no secret');
  if (method === 'POST') await dir.client({ secret: random() }, client, { source: 'ByAuthenticatedUser' });
  // Existing certificate clients can predate secret storage. A read leaves those rows unchanged.
  const value =
    method === 'POST'
      ? (await dir.table('client').where({ id }).forUpdate().first('credential')).credential
      : row.credential;
  return { type: 'secret', ...(value ? { value } : {}) };
}

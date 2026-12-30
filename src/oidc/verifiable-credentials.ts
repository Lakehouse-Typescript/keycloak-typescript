import { randomUUID } from 'node:crypto';
import type { FastifyReply, FastifyRequest } from 'fastify';
import { noContent } from '../admin/admin-helpers.js';
import { effectiveUrl } from '../account/consent.js';
import { duplicate } from '../database.js';
import { fail, object, string, strings } from '../http.js';
import type { Client, Data, Directory, User } from '../model.js';
import type { ClientScope } from '../claims/scopes.js';
import { profileFields, properties, valuesOf, visibleUser } from '../account/user-profile.js';
import { vcEnabled } from './vc-config.js';

function requireFeature(dir: Directory) {
  if (!vcEnabled(dir.db)) fail(400, 'Feature oid4vc-vci not enabled');
  if (!dir.realm.verifiableCredentialsEnabled) fail(400, 'Verifiable credentials not enabled for the realm');
}

function snapshot(dir: Directory, user: User) {
  const visible = visibleUser(dir.realm, user);
  const names = new Set(profileFields(dir.realm, 'admin').map((f) => f.name));
  const attributes: Record<string, string[]> = Object.create(null);
  for (const name of properties) {
    const values = valuesOf(user, name);
    if (names.has(name) && values.length) attributes[name] = values;
  }
  for (const [key, values] of Object.entries(visible.attributes)) {
    if (
      !key.startsWith('LDAP_') &&
      !key.startsWith('kc.') &&
      !['createTimestamp', 'modifyTimestamp'].includes(key)
    )
      attributes[key] = values;
  }
  return attributes;
}

function suppliedAttributes(value: unknown) {
  return Object.fromEntries(
    Object.entries(object(value)).map(([key, v]) => {
      if (['__proto__', 'constructor', 'prototype'].includes(key)) fail(400, 'Invalid attribute name');
      return [string(key, 'attribute name'), strings(v)];
    }),
  );
}
function timestamp(input: unknown, fallback: number) {
  if (input == null) return fallback;
  if (typeof input !== 'number' || !Number.isSafeInteger(input) || input < 0)
    fail(400, 'Invalid credential timestamp');
  return input;
}
interface Grant {
  id: string;
  user_id: string;
  scope_id: string;
  revision: string;
  created: number | string;
  updated: number | string;
  attributes: string;
}
function representation(row: Grant, scope: ClientScope, account: boolean) {
  return {
    credentialScopeName: scope.name,
    credentialConfigurationId: scope.attributes['vc.credential_configuration_id'] || scope.name,
    revision: row.revision,
    createdDate: Number(row.created),
    updatedDate: Number(row.updated),
    ...(account ? {} : { userAttributes: JSON.parse(row.attributes) }),
  };
}
async function grant(dir: Directory, user: User, data: Data, restore = false) {
  if (!restore) {
    if (data.createdDate != null) fail(400, 'Created date not expected to be specified');
    if (data.revision != null) fail(400, 'Revision not expected to be specified');
  }
  const scope =
    typeof data.credentialScopeName === 'string'
      ? await dir.byName('scope', data.credentialScopeName)
      : undefined;
  if (!scope) fail(400, 'Client scope does not exists');
  if (scope.protocol !== 'oid4vc') fail(400, 'Client scope has incorrect protocol');
  const created = timestamp(data.createdDate, Date.now());
  const row = {
    id: randomUUID(),
    user_id: user.id,
    scope_id: scope.id,
    revision: data.revision == null ? randomUUID() : string(data.revision, 'revision'),
    created,
    updated: timestamp(data.updatedDate, created),
    attributes: JSON.stringify(
      data.userAttributes == null ? snapshot(dir, user) : suppliedAttributes(data.userAttributes),
    ),
  };
  try {
    await dir.db('vc_grants').insert(row);
  } catch (e) {
    if (duplicate(e)) fail(409, 'Verifiable credential already exists');
    throw e;
  }
  return representation(row, scope, false);
}
async function refresh(dir: Directory, user: User, scope: ClientScope) {
  const query = () => dir.db('vc_grants').where({ user_id: user.id, scope_id: scope.id });
  const current: Grant | undefined = await query().first();
  if (!current) fail(404, 'Verifiable credential not found');
  const patch = {
    revision: randomUUID(),
    updated: Date.now(),
    attributes: JSON.stringify(snapshot(dir, user)),
  };
  if (!(await query().where({ revision: current.revision }).update(patch)))
    fail(409, 'The verifiable credential was modified by another request. Please retry.');
  return representation({ ...current, ...patch }, scope, false);
}

// A single page of users is read at once for offline export. Account requests select only public columns.
export async function credentialRecords(
  dir: Directory,
  ids: string[],
  account = false,
  kind: 'grants' | 'issued' | 'both' = 'both',
) {
  const grants =
    kind === 'issued'
      ? []
      : await dir
          .db('vc_grants as g')
          .join('entities as s', 's.id', 'g.scope_id')
          .where({ 's.realm': dir.realm.id, 's.kind': 'scope' })
          .whereIn('g.user_id', ids)
          .orderBy('g.scope_id')
          .select(
            'g.user_id',
            'g.revision',
            'g.created',
            'g.updated',
            's.data as scope',
            ...(account ? [] : ['g.attributes']),
          );
  const issued =
    kind === 'grants'
      ? []
      : await dir
          .db('vc_issued as i')
          .join('vc_grants as g', 'g.id', 'i.grant_id')
          .join('entities as s', 's.id', 'g.scope_id')
          .where({ 's.realm': dir.realm.id, 's.kind': 'scope' })
          .leftJoin('entities as c', function () {
            this.on('c.id', 'i.client_id').andOnVal('c.realm', dir.realm.id).andOnVal('c.kind', 'client');
          })
          .whereIn('g.user_id', ids)
          .select('g.user_id', 'i.*', 's.name as scope', ...(account ? ['c.data as client'] : []))
          .orderBy('i.issued', 'desc');
  return (id: string) => {
    const verifiableCredentials = grants
      .filter((row) => row.user_id === id)
      .map((row) => representation(row, JSON.parse(row.scope), account));
    const issuedVerifiableCredentials = issued
      .filter((row) => row.user_id === id)
      .map((row) => {
        const client: Client | undefined = row.client ? JSON.parse(row.client) : undefined;
        return {
          id: row.id,
          userId: id,
          credentialType: row.scope,
          revision: row.revision,
          issuedAt: Number(row.issued),
          ...(row.expires == null ? {} : { expiresAt: Number(row.expires) }),
          ...(row.client_id ? { clientId: row.client_id } : {}),
          ...(client
            ? { clientName: client.name || client.clientId, clientBaseUrl: effectiveUrl(client) }
            : {}),
        };
      });
    return {
      ...(verifiableCredentials.length ? { verifiableCredentials } : {}),
      ...(issuedVerifiableCredentials.length ? { issuedVerifiableCredentials } : {}),
    };
  };
}

export async function restoreVerifiableCredentials(
  dir: Directory,
  user: User,
  grants: Data[],
  issued: Data[],
  clientId: (source: string) => string | undefined,
) {
  for (const data of grants) await grant(dir, user, data, true);
  for (const record of issued) {
    if (record.userId != null && record.userId !== user.id) fail(400, 'Credential user does not match');
    const scope = await dir.byName('scope', string(record.credentialType, 'credential type'));
    const parent =
      scope && (await dir.db('vc_grants').where({ user_id: user.id, scope_id: scope.id }).first());
    if (!parent) fail(400, 'Missing credential grant');
    const client =
      record.clientId == null
        ? null
        : (clientId(string(record.clientId, 'wallet client')) ?? fail(400, 'Unknown wallet client'));
    await dir.db('vc_issued').insert({
      id: record.id == null ? randomUUID() : string(record.id, 'credential ID', 64),
      grant_id: parent.id,
      client_id: client,
      revision: record.revision == null ? parent.revision : string(record.revision, 'revision'),
      issued: timestamp(record.issuedAt, Date.now()),
      expires: record.expiresAt == null ? null : timestamp(record.expiresAt, 0),
    });
  }
}

async function access(
  dir: Directory,
  user: User,
  req: FastifyRequest,
  reply: FastifyReply,
  account: boolean,
  issued: boolean,
  id?: string,
) {
  requireFeature(dir);
  if (req.method === 'GET' && !id) {
    const list = await credentialRecords(dir, [user.id], account, issued ? 'issued' : 'grants');
    const record = list(user.id);
    return (issued ? record.issuedVerifiableCredentials : record.verifiableCredentials) ?? [];
  }
  if (!account && !issued && req.method === 'POST' && !id) return grant(dir, user, object(req.body));
  if (id && req.method === 'DELETE') {
    if (issued) {
      const owned = dir.db('vc_grants').where({ user_id: user.id }).select('id');
      if (!(await dir.db('vc_issued').where({ id }).whereIn('grant_id', owned).del()))
        fail(404, 'Issued verifiable credential not found');
    } else {
      const scope = (await dir.byName('scope', id)) ?? fail(404, 'Client scope not found: ' + id);
      if (!(await dir.db('vc_grants').where({ user_id: user.id, scope_id: scope.id }).del()))
        fail(404, 'Verifiable credential not found');
    }
    return noContent(reply);
  }
  if (!account && !issued && id && req.method === 'PUT') {
    if (id === 'send-credential-offer') fail(404, 'Credential offers unavailable');
    const scope = (await dir.byName('scope', id)) ?? fail(404, 'Client scope not found: ' + id);
    return refresh(dir, user, scope);
  }
  fail(405, 'Method not allowed');
}
export function vcAdmin(
  dir: Directory,
  user: User,
  req: FastifyRequest,
  reply: FastifyReply,
  operation?: string,
  id?: string,
) {
  if (operation !== 'credentials' && operation !== 'issued-credentials')
    fail(404, 'Unknown credential operation');
  return access(dir, user, req, reply, false, operation === 'issued-credentials', id);
}
export function vcAccount(
  dir: Directory,
  user: User,
  req: FastifyRequest,
  reply: FastifyReply,
  roles: Set<string>,
  issued: boolean,
  id?: string,
) {
  if (
    !roles.has('manage-account') &&
    !roles.has('manage-verifiable-credentials') &&
    !(req.method === 'GET' && roles.has('view-verifiable-credentials'))
  )
    fail(403, 'Credential access required', 'insufficient_scope');
  return access(dir, user, req, reply, true, issued, id);
}

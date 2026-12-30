import { randomUUID } from 'node:crypto';
import type { FastifyReply, FastifyRequest } from 'fastify';
import { noContent, type Query } from './admin-helpers.js';
import { allowed, escape, browserPage, cookieOptions } from '../browser/browser-page.js';
import { digest, equal, fail, form, found, now, pagination, params, random, string } from '../http.js';
import { deliver, validMailbox } from '../mail/mail.js';
import { userEvent } from '../observability/events.js';
import { Directory, type Client, type User } from '../model.js';
import type { Organization } from './organizations.js';
import type { Tokens } from '../oidc/tokens.js';

interface Row {
  id: string;
  email: string;
  organization_id: string;
  client_id: string;
  user_id: string | null;
  redirect: string;
  first_name: string | null;
  last_name: string | null;
  hash: string;
  sent: number;
  expires: number;
}
function view(row: Row, clock = now()) {
  return {
    id: row.id,
    organizationId: row.organization_id,
    email: row.email,
    firstName: row.first_name ?? undefined,
    lastName: row.last_name ?? undefined,
    sentDate: row.sent,
    expiresAt: row.expires,
    status: row.expires < clock ? 'EXPIRED' : 'PENDING',
  };
}
function target(client: Client, org: Organization, issuer: string) {
  if (!client.enabled || client.bearerOnly || client.protocol !== 'openid-connect')
    fail(400, 'Invalid invitation client');
  const account = client.clientId === 'account';
  const origin = new URL(issuer).origin;
  const candidates = [
    account ? org.redirectUrl : undefined,
    client.baseUrl,
    client.redirectUris.length === 1 ? client.redirectUris[0]?.replace(/\/\*$/, '/') : undefined,
    account ? issuer + '/account/' : undefined,
  ];
  for (const uri of candidates) {
    if (!uri) continue;
    const root = client.rootUrl || origin;
    if (!URL.canParse(root, origin) || !URL.canParse(uri, new URL(root, origin))) continue;
    const url = new URL(uri, new URL(root, origin)).href;
    if (allowed(url, client.redirectUris, issuer)) return url;
  }
  fail(400, 'Configure a registered home URL or a single redirect URI for this client');
}
function name(value?: string) {
  return value?.trim() ? string(value.trim(), 'name') : null;
}
async function send(
  tokens: Tokens,
  org: Organization,
  input: { email: string; firstName?: string | undefined; lastName?: string | undefined },
  client: Client,
) {
  if (!org.enabled) fail(400, 'Organization is disabled');
  const redirect = target(client, org, tokens.issuer);
  const { dir, db, realm } = tokens;
  const email = input.email.trim().toLowerCase();
  if (!validMailbox(email) || !email.split('@')[1]?.includes('.')) fail(400, 'Invalid email address');
  const existing = await db('organization_invitations').where({ organization_id: org.id, email }).first();
  if (existing) {
    if (existing.expires >= now()) fail(409, 'User already has a pending invitation');
    await db('organization_invitations').where({ id: existing.id }).del();
  }
  const record = await dir.table('user').where({ email }).first();
  const user: User | undefined = record && JSON.parse(record.data);
  if (user) {
    if (!user.enabled || user.serviceAccountClientId) fail(400, 'Expected an enabled user');
    if (await db('organization_members').where({ organization_id: org.id, user_id: user.id }).first())
      fail(409, 'User already belongs to the organization');
  } else if (!client.standardFlowEnabled) fail(400, 'Registration requires standard flow');
  const key = 'org.' + random(),
    sent = now();
  const row: Row = {
    id: randomUUID(),
    organization_id: org.id,
    email,
    client_id: client.id,
    user_id: user?.id ?? null,
    first_name: name(user ? user.firstName : input.firstName),
    last_name: name(user ? user.lastName : input.lastName),
    hash: digest(key),
    redirect,
    sent,
    expires: sent + realm.actionTokenGeneratedByAdminLifespan,
  };
  await db('organization_invitations').insert(row);
  const link =
    tokens.issuer +
    (user
      ? '/login-actions/action-token?key=' + key
      : '/protocol/openid-connect/registrations?' +
        new URLSearchParams({
          response_type: 'code',
          client_id: client.clientId,
          token: key,
          redirect_uri: redirect,
        }));
  const subject = 'Invitation to join the ' + org.name.replace(/[\r\n]/g, ' ') + ' organization';
  const intro = user
    ? 'Confirm your membership in ' + org.name + '.'
    : 'Create an account to join ' + org.name + '.';
  const expires = 'This invitation expires on ' + new Date(row.expires * 1000).toUTCString() + '.';
  await deliver(
    realm,
    email,
    subject,
    intro + '\n\n' + link + '\n\n' + expires,
    '<p>' +
      escape(intro) +
      '</p><p><a href="' +
      escape(link) +
      '">Join ' +
      escape(org.name) +
      '</a></p><p>' +
      expires +
      '</p>',
    tokens.mailDelivery,
  );
}
export async function invitationRoutes(
  tokens: Tokens,
  org: Organization,
  req: FastifyRequest,
  reply: FastifyReply,
  parts: string[],
  q: Query,
) {
  const [resource, id, op] = parts;
  const { dir, db } = tokens;
  const invitations = () => db('organization_invitations').where({ organization_id: org.id });
  if (resource === 'members' && parts.length === 2 && req.method === 'POST') {
    const data = req.headers['content-type']?.startsWith('multipart/form-data')
      ? params(req.body)
      : form(req);
    const client = await dir.byName('client', q.client_id?.trim() || 'account');
    if (!client || client.protocol !== 'openid-connect') fail(400, 'Unknown invitation client');
    let email = data.email;
    if (id === 'invite-existing-user') {
      const account = await dir
        .table('user')
        .where({ id: string(data.id, 'user ID') })
        .first();
      if (!account?.email) fail(400, 'An existing user with an email address is required');
      email = account.email;
    }
    await send(
      tokens,
      org,
      {
        email: string(email, 'email'),
        ...(data.firstName && data.lastName ? { firstName: data.firstName, lastName: data.lastName } : {}),
      },
      client,
    );
    return noContent(reply);
  }
  if (resource !== 'invitations' || parts.length > 3) fail(404, 'Unknown invitation endpoint');
  if (!id && req.method === 'GET') {
    if (q.status && !['PENDING', 'EXPIRED'].includes(q.status)) fail(400, 'Invalid invitation status');
    const clock = now();
    const query = invitations();
    if (q.status) query.where('expires', q.status === 'PENDING' ? '>=' : '<', clock);
    const columns = { email: 'email', firstName: 'first_name', lastName: 'last_name' };
    for (const [field, column] of Object.entries(columns)) {
      if (q[field] !== undefined) query.whereRaw('lower(??) = ?', [column, q[field].toLowerCase()]);
    }
    if (q.search) {
      const pattern = '%' + q.search.toLowerCase().replace(/[!%_]/g, '!$&').replaceAll('*', '%') + '%';
      query.where(function () {
        for (const column of Object.values(columns))
          this.orWhereRaw("lower(??) like ? escape '!'", [column, pattern]);
      });
    }
    const { start, limit } = pagination(q, Number.MAX_SAFE_INTEGER);
    if (start) query.offset(start);
    if (q.max !== undefined) query.limit(limit);
    const rows: Row[] = await query.orderBy('id');
    return rows.map((row) => view(row, clock));
  }
  if (!id) fail(405, 'Method not allowed');
  const row: Row = found(await invitations().where({ id }).first(), 'Invitation');
  if (!op && req.method === 'GET') return view(row);
  const resend = op === 'resend' && req.method === 'POST';
  if (resend || (!op && req.method === 'DELETE')) {
    await invitations().where({ id }).del();
    if (resend) await send(tokens, org, view(row), await dir.get('client', row.client_id));
    return noContent(reply);
  }
  fail(404, 'Unknown invitation endpoint');
}

export interface InviteRegistration {
  hash: string;
  email: string;
  organizationId: string;
  organizationName: string;
}
async function resolve(dir: Directory, hash: string, issuer: string, lock = false) {
  if (!dir.realm.organizationsEnabled) fail(400, 'Organizations are disabled');
  const orgQuery = dir
    .db('organizations')
    .where({ realm: dir.realm.id })
    .whereIn('id', dir.db('organization_invitations').where({ hash }).select('organization_id'));
  if (lock) orgQuery.forUpdate();
  const stored = await orgQuery.first();
  if (!stored) fail(400, 'Invitation is no longer available');
  const org: Organization = JSON.parse(stored.data);
  if (!org.enabled) fail(400, 'Organization is disabled');
  const query = dir
    .db('organization_invitations')
    .where({ hash, organization_id: org.id })
    .where('expires', '>=', now());
  if (lock) query.forUpdate();
  const row: Row | undefined = await query.first();
  if (!row) fail(400, 'Invitation expired or cancelled');
  const client = await dir.get('client', row.client_id);
  if (!client.enabled || client.bearerOnly || !allowed(row.redirect, client.redirectUris, issuer))
    fail(400, 'Invitation client is unavailable');
  return { row, org, client };
}
export async function invitedSignup(tokens: Tokens, q: Query) {
  const { row, org, client } = await resolve(tokens.dir, digest(q.token ?? ''), tokens.issuer);
  if (
    row.user_id ||
    !client.standardFlowEnabled ||
    q.client_id !== client.clientId ||
    q.redirect_uri !== row.redirect ||
    q.response_type !== 'code'
  )
    fail(400, 'Invalid invitation');
  const invitation: InviteRegistration = {
    hash: row.hash,
    email: row.email,
    organizationId: org.id,
    organizationName: org.name,
  };
  return { clientId: client.id, redirect: row.redirect, invitation };
}
async function join(dir: Directory, row: Row, user: User, client: Client, ip: string) {
  if (
    !user.enabled ||
    user.serviceAccountClientId ||
    user.email !== row.email ||
    (row.user_id && row.user_id !== user.id)
  )
    fail(400, 'Account does not match the invitation');
  const membership = { organization_id: row.organization_id, user_id: user.id };
  if (
    !(await dir
      .db('organization_invitations')
      .where({ id: row.id, hash: row.hash })
      .where('expires', '>=', now())
      .del())
  )
    fail(400, 'Invitation expired or cancelled');
  await dir
    .db('organization_members')
    .insert({ ...membership, membership_type: row.user_id ? 'UNMANAGED' : 'MANAGED' });
  await userEvent(dir, ip, 'INVITE_ORG', {
    clientId: client.clientId,
    userId: user.id,
    details: { org_id: row.organization_id, username: user.username },
  });
}
export async function joinOnRegistration(
  dir: Directory,
  invitation: InviteRegistration,
  user: User,
  issuer: string,
  ip: string,
) {
  const { row, client } = await resolve(dir, invitation.hash, issuer, true);
  if (row.user_id || row.organization_id !== invitation.organizationId)
    fail(400, 'Invalid registration invitation');
  await join(dir, row, user, client, ip);
}
export async function verifyJoined(dir: Directory, id: string, userId: string) {
  const record = await dir.db('organizations').where({ id, realm: dir.realm.id }).first();
  if (
    !dir.realm.organizationsEnabled ||
    !record ||
    !JSON.parse(record.data).enabled ||
    !(await dir.db('organization_members').where({ organization_id: id, user_id: userId }).first())
  )
    fail(400, 'Organization membership is no longer active');
}
export async function acceptInvitation(
  tokens: Tokens,
  req: FastifyRequest,
  reply: FastifyReply,
  key: string,
) {
  const hash = digest(key);
  if (req.method === 'GET') {
    const { row, org } = await resolve(tokens.dir, hash, tokens.issuer);
    if (!row.user_id) fail(400, 'Registration required');
    const user = await tokens.dir.get('user', row.user_id);
    if (!user.enabled || user.email !== row.email) fail(400, 'Account no longer eligible');
    const binding = random();
    reply.setCookie('KC_INVITE_SESSION', binding, cookieOptions(tokens, 600));
    const action = escape(tokens.issuer + '/login-actions/action-token?key=' + encodeURIComponent(key));
    return browserPage(
      reply,
      'en',
      escape(tokens.realm.displayName ?? tokens.realm.realm),
      'Join ' + escape(org.name),
      `<div id="kc-info-message"><p>Confirm that you want to join ${escape(org.name)} as ${escape(row.email)}.</p>
    <form id="kc-invitation-form" action="${action}" method="post"><input type="hidden" name="confirmation" value="${digest(binding + key)}">
    <button type="submit">Join organization</button></form></div>`,
    );
  }
  const cookie = req.cookies.KC_INVITE_SESSION;
  if (!cookie || !equal(form(req).confirmation ?? '', digest(cookie + key)))
    fail(400, 'Confirm the invitation in the same browser');
  const redirect = await tokens.db.transaction(async (tx) => {
    const dir = new Directory(tx, tokens.realm);
    const { row, client } = await resolve(dir, hash, tokens.issuer, true);
    if (!row.user_id) fail(400, 'Registration required');
    const account = await dir.table('user').where({ id: row.user_id }).forUpdate().first();
    if (!account) fail(400, 'Account unavailable');
    await join(dir, row, JSON.parse(account.data), client, req.ip);
    return row.redirect;
  });
  reply.clearCookie('KC_INVITE_SESSION', cookieOptions(tokens, 0));
  return reply.redirect(redirect, 302);
}

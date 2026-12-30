import {
  notifySaml,
  samlLogoutTarget,
  type SamlNotification,
  type SamlStep,
} from '../saml/saml-backchannel.js';
import { randomUUID } from 'node:crypto';
import type { Knex } from 'knex';
import type { DB } from '../database.js';
import { now } from '../http.js';
import { Directory, realmByName, type Client, type Realm } from '../model.js';
import { Tokens } from '../oidc/tokens.js';
import { notifyUpstream, upstreamLogout, type ProviderSession } from '../broker/upstream-logout.js';
import { claimSigner, tokenAlgorithm } from '../realm/realm-keys.js';

type Message = { provider: ProviderSession; sid: string } | ApplicationMessage | SamlNotification;
interface ApplicationMessage {
  url: string;
  client: Client;
  subject: string;
  sid?: string | undefined;
  revoke: boolean;
}
type Member = ProviderSession & {
  id: string;
  sign_in: string | null;
  client_id: string;
  user_id: string;
  pairwise_sub: string | null;
  expires: number;
  client_expires: number;
};
export const logoutEvent = 'http://schemas.openid.net/event/backchannel-logout';

function destination(client: Client, origins: ReadonlySet<string>) {
  if (!client.enabled || client.frontchannelLogout || client.protocol !== 'openid-connect') return;
  const value = client.attributes['backchannel.logout.url'];
  if (!value || /[#\\\s]/.test(value)) return;
  const url = URL.parse(value) ?? (client.rootUrl ? URL.parse(value, client.rootUrl) : null);
  if (
    !url ||
    !['https:', 'http:'].includes(url.protocol) ||
    url.username ||
    url.password ||
    !origins.has(url.origin)
  )
    return;
  return url.href;
}

interface Participant {
  saml?: SamlNotification;
  client: Client;
  sid: string;
  subject: string;
}
// Resolve both channels from the same locked sign-in, including grants added by token exchange.
async function logoutParticipants(tx: Knex.Transaction, realm: Realm, rows: Member[]) {
  const live = rows.filter((r) => r.expires > now() && r.client_expires > now());

  const targets = new Map(
    live.map((row) => [row.id, new Map([[row.client_id, row.pairwise_sub ?? row.user_id]])]),
  );
  for (let i = 0; i < live.length; i += 250) {
    const links = await tx('exchanges')
      .whereIn(
        'session_id',
        live.slice(i, i + 250).map((r) => r.id),
      )
      .select('session_id', 'client_id', 'pairwise_sub');
    for (const link of links) targets.get(link.session_id)?.set(link.client_id, link.pairwise_sub);
  }
  const ids = [...new Set([...targets.values()].flatMap((s) => [...s.keys()]))];
  const clients = new Map<string, Client>();
  for (let i = 0; i < ids.length; i += 250) {
    const records = await tx('entities')
      .where({ realm: realm.id, kind: 'client' })
      .whereIn('id', ids.slice(i, i + 250))
      .select('data');
    for (const record of records) {
      const client: Client = JSON.parse(record.data);
      clients.set(client.id, client);
    }
  }
  const bindings = new Map<string, string>();
  const samlIds = live.filter((row) => clients.get(row.client_id)?.protocol === 'saml').map((row) => row.id);
  for (let i = 0; i < samlIds.length; i += 250) {
    const records = await tx('saml_sessions')
      .whereIn('session_id', samlIds.slice(i, i + 250))
      .whereNotNull('logout_binding')
      .select('session_id', 'logout_binding');
    for (const record of records) bindings.set(record.session_id, record.logout_binding);
  }
  const participants = new Map<string, Participant>();
  for (const row of live) {
    const sid = row.sign_in ?? row.id;
    for (const [id, subject] of targets.get(row.id)!) {
      const client = clients.get(id);
      if (!client) continue;
      const binding = bindings.get(row.id);
      if (client.protocol === 'saml' && id === row.client_id && binding) {
        // Each assertion has its own SessionIndex, even for repeated visits to the same application.
        participants.set('saml/' + row.id, {
          client,
          subject: row.user_id,
          sid,
          saml: { client, session: row.id, binding },
        });
      } else participants.set(sid + '/' + id, { client, subject: subject ?? row.user_id, sid });
    }
  }
  return participants;
}

// A batch belongs to a single request. Resolve its targets while the grants still exist,
// then sign and deliver only after the database has committed the removals.
export class LogoutBatch {
  private pending: { realm: Realm; messages: Map<string, Message>; committed: Promise<boolean> }[] = [];
  constructor(
    private readonly db: DB,
    private readonly base: string,
    private readonly origins: ReadonlySet<string>,
    private readonly onError?: (error: unknown) => void,
    private readonly providerOrigins: ReadonlySet<string> = new Set(),
    private readonly clientKeyOrigins: ReadonlySet<string> = new Set(),
  ) {}
  get hasApplications() {
    return this.origins.size > 0;
  }
  stage(
    tx: Knex.Transaction,
    realm: Realm,
    participants: Map<string, Participant>,
    providers: Member[],
    initiatingSamlClient?: string,
  ) {
    const messages = new Map<string, Message>();
    for (const [key, { client, subject, sid, saml }] of participants) {
      if (saml) {
        const target = samlLogoutTarget(client);
        if (target && client.id !== initiatingSamlClient && this.origins.has(target.url.origin))
          messages.set(key, saml);
        continue;
      }
      const url = destination(client, this.origins);
      if (!url) continue;
      messages.set(key, {
        url,
        client,
        subject,
        sid: client.attributes['backchannel.logout.session.required'] === 'true' ? sid : undefined,
        revoke: client.attributes['backchannel.logout.revoke.offline.tokens'] === 'true',
      });
    }
    // Keep just the sealed binding while the transaction is pending, once per public sign-in.
    for (const row of providers) {
      if (!row.broker_logout || !row.broker_sub || row.expires <= now()) continue;
      const sid = row.sign_in ?? row.id;
      messages.set('provider/' + sid, {
        sid,
        provider: { broker_logout: row.broker_logout, broker_sub: row.broker_sub },
      });
    }
    if (messages.size)
      this.pending.push({
        realm,
        messages,
        committed: tx.executionPromise.then(
          () => true,
          () => false,
        ),
      });
  }
  async send() {
    const unique = new Map<string, { realm: Realm; message: Message }>();
    for (const batch of this.pending.splice(0)) {
      if (await batch.committed)
        for (const [key, message] of batch.messages) unique.set(key, { realm: batch.realm, message });
    }
    if (!unique.size) return true;
    let delivered = true;
    const deadline = AbortSignal.timeout(10000);
    const signers = new Map<string, ReturnType<typeof claimSigner>>();
    const queue = unique.values();
    const contexts = new Map<string, Promise<Tokens | undefined>>();
    const context = async (realm: Realm) => {
      const current = await realmByName(this.db, realm.realm);
      if (current?.id !== realm.id) return;
      return new Tokens(
        new Directory(this.db, current),
        this.base + '/realms/' + encodeURIComponent(current.realm),
        undefined,
        this.providerOrigins,
        this.clientKeyOrigins,
      );
    };
    const worker = async () => {
      for (const { realm, message: m } of queue) {
        try {
          if (deadline.aborted) throw Error();
          if ('provider' in m || 'binding' in m) {
            // The destination and the key may have changed since sign-in, including in this transaction.
            if (!contexts.has(realm.id)) contexts.set(realm.id, context(realm));
            const tokens = await contexts.get(realm.id);
            if (!tokens) continue;
            if ('binding' in m) {
              await notifySaml(tokens, m, this.origins, deadline);
              continue;
            }
            const target = await upstreamLogout(tokens, m.provider);
            if (!target?.backchannel || !target.url.searchParams.has('id_token_hint')) continue;
            if (!(await notifyUpstream(target.url, m.sid, deadline))) throw Error();
            continue;
          }
          const alg = tokenAlgorithm(realm, m.client, 'ID');
          const key = realm.id + '/' + alg;
          let signing = signers.get(key);
          if (!signing) {
            signing = claimSigner(this.db, realm, alg, 'logout+jwt');
            signers.set(key, signing);
          }
          const sign = await signing,
            iat = now();
          const token = await sign({
            iss: this.base + '/realms/' + encodeURIComponent(realm.realm),
            sub: m.subject,
            aud: m.client.clientId,
            typ: 'Logout',
            jti: randomUUID(),
            iat,
            exp: iat + 120,
            sid: m.sid,
            events: { [logoutEvent]: {}, ...(m.revoke ? { revoke_offline_access: true } : {}) },
          });
          const response = await fetch(m.url, {
            method: 'POST',
            body: new URLSearchParams({ logout_token: token }),
            redirect: 'error',
            signal: AbortSignal.any([deadline, AbortSignal.timeout(3000)]),
          });
          await response.body?.cancel();
          if (response.status !== 200 && response.status !== 204) throw Error();
        } catch {
          delivered = false;
          // The sign-in is already closed. Keep the token and endpoint out of diagnostic output.
          try {
            await this.onError?.(
              new Error(
                'provider' in m
                  ? 'Upstream provider logout delivery failed'
                  : 'Back-channel logout delivery failed for client ' + m.client.clientId,
              ),
            );
          } catch {
            // A failed diagnostic handler must also leave the logout response intact.
          }
        }
      }
    };
    await Promise.all(Array.from({ length: Math.min(4, unique.size) }, worker));
    return delivered;
  }
}

export interface LogoutContext {
  realm: Realm;
  logoutBatch?: LogoutBatch | undefined;
}
export interface LogoutOptions {
  initiatingSamlClient?: string;
  samlSteps?: SamlStep[] | undefined;
  notifyProvider?: boolean;
  visitSession?: (sid: string) => void;
  visitClient?: ((client: Client) => void) | undefined;
}
export async function removeSessions(
  db: DB,
  query: Knex.QueryBuilder,
  context: LogoutContext,
  { notifyProvider, visitClient, visitSession, initiatingSamlClient, samlSteps }: LogoutOptions = {},
) {
  const { realm, logoutBatch } = context;
  const applications = logoutBatch?.hasApplications || visitClient || samlSteps;
  const providers = logoutBatch && notifyProvider;
  if (!applications && !providers && !visitSession) return query.del();
  async function remove(tx: Knex.Transaction) {
    const select = query.clone().transacting(tx).where({ realm: realm.id });
    // SQLite needs a write lock before the snapshot, including when two processes log out together.
    if (tx.client.config.client === 'better-sqlite3')
      await select.clone().update({ expires: tx.ref('expires') });
    const rows: Member[] = await select
      .forUpdate()
      .select(
        'id',
        'sign_in',
        'client_id',
        'user_id',
        'pairwise_sub',
        'expires',
        'client_expires',
        ...(providers ? ['broker_logout', 'broker_sub'] : []),
      );
    if (!rows.length) return 0;
    if (visitSession) for (const row of rows) if (row.expires > now()) visitSession(row.sign_in ?? row.id);
    const participants = applications
      ? await logoutParticipants(tx, realm, rows)
      : new Map<string, Participant>();
    for (const { client, saml } of participants.values()) {
      visitClient?.(client);
      if (saml && client.frontchannelLogout && client.id !== initiatingSamlClient)
        samlSteps?.push({
          id: client.id,
          entity: client.clientId,
          session: saml.session,
          binding: saml.binding,
        });
    }
    logoutBatch?.stage(tx, realm, participants, providers ? rows : [], initiatingSamlClient);
    let total = 0;
    for (let i = 0; i < rows.length; i += 250)
      total += await tx('sessions')
        .where({ realm: realm.id })
        .whereIn(
          'id',
          rows.slice(i, i + 250).map((r) => r.id),
        )
        .del();
    return total;
  }
  return db.isTransaction ? remove(db as Knex.Transaction) : db.transaction(remove);
}

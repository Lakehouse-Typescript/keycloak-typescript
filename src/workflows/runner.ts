import type { Knex } from 'knex';
import { Directory, realmByName, type User } from '../model.js';
import { escape, allowed } from '../browser/browser-page.js';
import { deliver, type MailDelivery } from '../mail/mail.js';
import { issueEmail } from '../mail/email-actions.js';
import { Tokens } from '../oidc/tokens.js';
import { fail, found } from '../http.js';
import { removeClient } from '../realm/realm-import.js';
import { findGroup } from '../realm/realm-export.js';
import { delay, kind, values, type Step, type Workflow } from './definition.js';
import { activate, changeGroup, changeLink, model, signal, type Job, type Trigger } from './state.js';

interface Context {
  issuer: string;
  mailDelivery: MailDelivery | undefined;
}
async function userStep(
  dir: Directory,
  user: User,
  step: Step,
  context: Context,
  changes: Trigger[],
  next?: Step,
) {
  const { uses } = step;
  const get = (key: string) => values(step, key)[0];
  switch (uses) {
    case 'delete-user':
      await dir.deleteUsers([user.id]);
      return;
    case 'disable-user':
      user.enabled = false;
      break;
    case 'set-user-attribute':
      for (const key of Object.keys(step.with ?? {})) user.attributes[key] = values(step, key);
      break;
    case 'remove-user-attribute':
      for (const key of values(step, 'attribute')) if (!key.startsWith('kc.')) delete user.attributes[key];
      break;
    case 'add-required-action':
    case 'remove-required-action': {
      const actions = new Set(user.requiredActions);
      for (const action of values(step, 'action'))
        if (uses === 'add-required-action') actions.add(action);
        else actions.delete(action);
      user.requiredActions = [...actions];
      break;
    }
    case 'join-group':
    case 'leave-group':
      for (const path of values(step, 'group')) {
        const group = await findGroup(dir, path);
        const remove = uses === 'leave-group';
        if (await changeGroup(dir, user.id, group.id, remove))
          changes.push({
            name: remove ? 'user-group-membership-removed' : 'user-group-membership-added',
            parameter: group.path,
          });
      }
      return;
    case 'grant-role':
    case 'revoke-role': {
      for (const role of values(step, 'role')) {
        const split = role.indexOf('/');
        const container =
          split < 0 ? dir.realm.id : found(await dir.byName('client', role.slice(0, split)), 'Client').id;
        const target = found(await dir.byName('role', role.slice(split + 1), container), 'Role');
        const remove = uses === 'revoke-role';
        if (await changeLink(dir, user.id, target.id, remove))
          changes.push({ name: remove ? 'user-role-revoked' : 'user-role-granted', parameter: role });
      }
      return;
    }
    case 'unlink-user': {
      const aliases = values(step, 'idp');
      const providers = dir
        .db('identity_providers')
        .where({ realm: dir.realm.id })
        .select('id', 'alias')
        .whereIn('id', dir.db('federated_identities').where({ user_id: user.id }).select('provider_id'));
      if (!aliases.includes('*')) providers.whereIn('alias', aliases);
      for (const provider of await providers) {
        if (await dir.db('federated_identities').where({ user_id: user.id, provider_id: provider.id }).del())
          changes.push({ name: 'user-federated-identity-removed', parameter: provider.alias });
      }
      return;
    }
    case 'notify-user': {
      const recipient = get('to') ?? user.email;
      if (!recipient) return;
      const render = (text: string) =>
        text.replace(/\$\{(realm|user|workflow)\.([\w.-]+)\}/g, (_, owner: string, key: string) => {
          if (owner === 'realm')
            return key === 'name'
              ? dir.realm.realm
              : key === 'displayName'
                ? (dir.realm.displayName ?? '')
                : '';
          if (owner === 'workflow')
            return key === 'daysUntilNextStep' ? String(Math.floor(delay(next?.after) / 86400000)) : '';
          if (key.startsWith('kc.')) return '';
          if (key === 'username' || key === 'email' || key === 'firstName' || key === 'lastName')
            return user[key] ?? '';
          return Object.hasOwn(user.attributes, key) ? (user.attributes[key]?.[0] ?? '') : '';
        });
      const subject = render(get('subject') ?? 'Account notification');
      const message = render(get('message') ?? 'Please review your account.');
      await deliver(
        dir.realm,
        recipient,
        subject,
        message,
        '<p>' + escape(message) + '</p>',
        context.mailDelivery,
      );
      return;
    }
    case 'invite-user': {
      const client = found(await dir.byName('client', get('client-id') ?? 'account'), 'Client');
      const redirect = get('redirect-uri');
      if (
        !client.enabled ||
        client.protocol !== 'openid-connect' ||
        (redirect && !allowed(redirect, client.redirectUris, context.issuer))
      )
        fail(400, 'Invalid invitation client');
      const actions = values(step, 'actions');
      await issueEmail(
        new Tokens(dir, context.issuer, context.mailDelivery),
        user,
        client,
        'execute',
        actions.length ? actions : ['UPDATE_PASSWORD', 'VERIFY_EMAIL'],
        '',
        { redirect, ttl: dir.realm.actionTokenGeneratedByAdminLifespan },
      );
      return;
    }
    default:
      fail(400, 'Unsupported user step');
  }
  await dir.update('user', user, user.username);
}
async function execute(dir: Directory, w: Workflow, job: Job, ctx: Context) {
  const id = job.resource_id,
    type = kind(w),
    key = { workflow_id: w.id, resource_id: id };
  const row = await dir.table(type).where({ id }).forUpdate().first();
  const index = w.steps.findIndex((s) => s.id === job.step_id);
  const step = w.steps[index];
  if (!step || !row) {
    await dir.db('workflow_jobs').where(key).del();
    return;
  }
  const changes: Trigger[] = [];
  let next = index + 1;
  if (step.uses === 'restart') next = Number(values(step, 'position')[0] ?? 0);
  else if (type === 'user') await userStep(dir, JSON.parse(row.data), step, ctx, changes, w.steps[next]);
  else {
    const client = JSON.parse(row.data);
    if (step.uses === 'delete-client') await removeClient(dir, client);
    else if (step.uses === 'disable-client' && client.enabled)
      await dir.update('client', { ...client, enabled: false }, client.clientId);
  }
  const following = w.steps[next];
  if (!following) await dir.db('workflow_jobs').where(key).del();
  else
    await dir
      .db('workflow_jobs')
      .where(key)
      .update({ step_id: following.id, due: Date.now() + delay(following.after), attempts: 0 });
  // Evaluate downstream triggers against the state left by this step.
  for (const event of changes) await signal(dir, event.name, id, event.parameter);
}

// SQLite ignores FOR UPDATE. Acquire the write lock before reading a job or sending mail.
// A competing worker should yield immediately, including when both share one event loop.
async function reserve(tx: Knex.Transaction, id: string) {
  if (tx.client.config.client !== 'better-sqlite3') return true;
  await tx.raw('PRAGMA busy_timeout = 0');
  try {
    return !!(await tx('workflows').where({ id, enabled: true }).update({ enabled: true }));
  } catch (error) {
    if (error instanceof Error && 'code' in error && error.code === 'SQLITE_BUSY') return false;
    throw error;
  } finally {
    await tx.raw('PRAGMA busy_timeout = 5000');
  }
}
async function schedule(db: Knex) {
  const rows = await db('workflows')
    .where({ enabled: true })
    .where('next_run', '<=', Date.now())
    .orderBy('next_run')
    .limit(25)
    .select('id');
  for (const { id } of rows)
    await db.transaction(async (tx) => {
      if (!(await reserve(tx, id))) return;
      const row = await tx('workflows')
        .where({ id, enabled: true })
        .where('next_run', '<=', Date.now())
        .forUpdate()
        .first();
      if (!row) return;
      const w = model(row);
      if (!w.schedule) return;
      const realmRow = await tx('realms').where({ id: row.realm }).first('name');
      const realm = realmRow && (await realmByName(tx, realmRow.name));
      await tx('workflows')
        .where({ id })
        .update({ next_run: Date.now() + delay(w.schedule.after) });
      if (!realm?.enabled) return;
      const dir = new Directory(tx, realm);
      let cursor = '';
      let remaining = w.schedule['batch-size'] ?? 100;
      while (remaining > 0) {
        const page = await dir
          .table(kind(w))
          .where('id', '>', cursor)
          .whereNotIn('id', tx('workflow_jobs').select('resource_id').where({ workflow_id: w.id }))
          .orderBy('id')
          .select('id')
          .limit(100);
        for (const resource of page) {
          if ((await activate(dir, w, resource.id)) && --remaining === 0) break;
        }
        if (page.length < 100) break;
        cursor = page.at(-1).id;
      }
    });
}

export function workflowRunner(
  db: Knex,
  base: () => string,
  mailDelivery: MailDelivery | undefined,
  onError: ((e: unknown) => void) | undefined,
) {
  async function drain() {
    await schedule(db);
    let count = 0;
    for (let round = 0; round < 256 && count < 1000; round++) {
      const due: Job[] = await db('workflow_jobs as j')
        .join('workflows as w', 'j.workflow_id', 'w.id')
        .where({ 'w.enabled': true })
        .where('j.due', '<=', Date.now())
        .orderBy('j.due')
        .limit(100)
        .select('j.*');
      if (!due.length) break;
      const startCount = count;
      for (const candidate of due) {
        const { workflow_id, resource_id } = candidate;
        const key = { workflow_id, resource_id };
        try {
          const done = await db.transaction(async (tx) => {
            if (!(await reserve(tx, workflow_id))) return false;
            const row = await tx('workflows').where({ id: workflow_id, enabled: true }).forUpdate().first();
            if (!row) return false;
            const job: Job = await tx('workflow_jobs')
              .where(key)
              .where('due', '<=', Date.now())
              .forUpdate()
              .first();
            if (!job || job.step_id !== candidate.step_id || Number(job.due) !== Number(candidate.due))
              return false;
            const record = await tx('realms').where({ id: row.realm }).first('name');
            const realm = record && (await realmByName(tx, record.name));
            if (!realm?.enabled) {
              await tx('workflow_jobs')
                .where(key)
                .update({ due: Date.now() + 60000 });
              return false;
            }
            await execute(new Directory(tx, realm), model(row), job, {
              issuer: base() + '/realms/' + encodeURIComponent(record.name),
              mailDelivery,
            });
            return true;
          });
          if (done) count++;
        } catch (error) {
          await db('workflow_jobs')
            .where({ ...key, step_id: candidate.step_id, due: candidate.due })
            .update({
              attempts: candidate.attempts + 1,
              due: Date.now() + Math.min(3600000, 5000 * 2 ** Math.min(10, candidate.attempts)),
            });
          onError?.(error);
        }
      }
      if (count === startCount) break;
    }
    return count;
  }
  return drain;
}

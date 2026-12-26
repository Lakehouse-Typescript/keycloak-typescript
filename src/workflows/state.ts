import { Directory } from '../model.js';
import { fail } from '../http.js';
import { delay, kind, startTime, type Workflow } from './definition.js';
import { expression } from './expression.js';

export interface Job {
  workflow_id: string;
  resource_id: string;
  step_id: string;
  due: number | string;
  attempts: number;
}
export const definitions = (dir: Directory) => dir.db('workflows').where({ realm: dir.realm.id });
export const model = (row: { data: string }): Workflow => JSON.parse(row.data);
const groupPath = (value: string) => (value.startsWith('/') ? value : '/' + value);
export async function eligible(dir: Directory, w: Workflow, id: string) {
  if (!w.if) return true;
  const user = await dir.get('user', id);
  const roles = new Set<string>();
  if (w.if.includes('has-role'))
    for (const role of await dir.roles(id)) {
      const prefix = role.clientRole ? (await dir.get('client', role.containerId)).clientId + '/' : '';
      roles.add(prefix + role.name);
    }
  const groups = w.if.includes('is-member-of') ? (await dir.targets(id, 'group')).map((g) => g.path) : [];
  const aliases: string[] = w.if.includes('has-identity-provider-link')
    ? await dir
        .db('federated_identities as f')
        .join('identity_providers as p', 'p.id', 'f.provider_id')
        .where({ 'f.user_id': id, 'p.realm': dir.realm.id })
        .pluck('p.alias')
    : [];
  return expression(
    w.if,
    true,
  )((name, arg) => {
    if (name === 'has-role') return roles.has(arg);
    if (name === 'is-member-of') return groups.includes(groupPath(arg));
    if (name === 'has-identity-provider-link') return aliases.includes(arg);
    const separator = arg.search(/[:=]/);
    const key = (separator < 0 ? arg : arg.slice(0, separator)).trim();
    const wanted = separator < 0 ? '' : arg.slice(separator + 1).trim();
    const actual = Object.hasOwn(user.attributes, key)
      ? user.attributes[key]!
      : key === 'username' || key === 'email' || key === 'firstName' || key === 'lastName'
        ? [user[key]].filter(Boolean)
        : [];
    if (!wanted) return actual.length > 0;
    const expected = wanted
      .split(',')
      .map((v) => v.trim())
      .sort();
    return actual.length === expected.length && [...actual].sort().every((v, i) => v === expected[i]);
  });
}
export async function changeGroup(dir: Directory, source: string, target: string, remove: boolean) {
  if ((await dir.directoryGrants(source)).groups.includes(target)) {
    if (remove) fail(400, 'Directory group membership is read-only');
    return false;
  }
  return changeLink(dir, source, target, remove);
}
export async function changeLink(dir: Directory, source: string, target: string, remove: boolean) {
  if ((await dir.directoryGrants(source)).roles.some((r) => r.id === target)) {
    if (remove) fail(400, 'Directory role membership is read-only');
    return false;
  }
  const exists = await dir.db('links').where({ source, target }).first('target');
  if (!!exists !== remove) return false;
  await dir.link(source, target, remove);
  return true;
}
export interface Trigger {
  name: string;
  parameter?: string;
}
export async function activate(
  dir: Directory,
  w: Workflow,
  resource: string,
  event?: Trigger,
  notBefore?: string,
) {
  if (w.enabled === false) return;
  const matches = (value: string) =>
    expression(value)(
      (name, arg) =>
        name === event?.name &&
        (!arg ||
          (name.includes('group-membership')
            ? groupPath(arg) === groupPath(event?.parameter ?? '')
            : arg === event?.parameter)),
    );
  const key = { workflow_id: w.id, resource_id: resource };
  const job = await dir.db('workflow_jobs').where(key).forUpdate().first();
  const starts = !event || (!!w.on && matches(w.on));
  if (job) {
    const check = async (field: string) => {
      const rule = w.concurrency?.[field];
      if (!rule || rule === 'false') return false;
      return rule === 'true' ? !!w.on && starts && (await eligible(dir, w, resource)) : matches(rule);
    };
    if (!(await check('restart-in-progress'))) {
      if (await check('cancel-in-progress')) await dir.db('workflow_jobs').where(key).delete();
      return;
    }
  } else if (!starts || !(await eligible(dir, w, resource))) return;
  const first = w.steps[0]!;
  const state = { step_id: first.id, due: startTime(notBefore, first), attempts: 0 };
  if (job) await dir.db('workflow_jobs').where(key).update(state);
  else
    await dir
      .db('workflow_jobs')
      .insert({ ...key, ...state })
      .onConflict(['workflow_id', 'resource_id'])
      .ignore();
  return true;
}
export async function signal(dir: Directory, name: string, resource: string, parameter?: string) {
  if (!dir.db.isTransaction)
    return dir.db.transaction(async (tx) => submit(new Directory(tx, dir.realm), name, resource, parameter));
  return submit(dir, name, resource, parameter);
}
async function submit(dir: Directory, name: string, resource: string, parameter?: string) {
  const type = name.startsWith('client-') ? 'client' : 'user';
  const rows = await definitions(dir).where({ enabled: true }).orderBy('id').select('data');
  for (const row of rows) {
    const w = model(row);
    if (kind(w) !== type || (!w.on && !w.concurrency)) continue;
    const locked = await definitions(dir).where({ id: w.id, enabled: true }).forUpdate().first();
    if (!locked) continue;
    const current = model(locked);
    if (kind(current) !== type) continue;
    if (!(await dir.table(type).where({ id: resource }).first('id'))) return;
    await activate(dir, current, resource, { name, ...(parameter ? { parameter } : {}) });
  }
}
export async function scheduled(dir: Directory, resource: string) {
  const rows = await dir
    .db('workflow_jobs as j')
    .join('workflows as w', 'w.id', 'j.workflow_id')
    .where({ 'w.realm': dir.realm.id, 'j.resource_id': resource })
    .orderBy('w.id')
    .select('w.data', 'j.step_id', 'j.due');
  return rows.map((row: Job & { data: string }) => {
    const w = model(row);
    const index = w.steps.findIndex((s) => s.id === row.step_id);
    let due = Number(row.due);
    return {
      ...w,
      steps: w.steps.map((s, i) => {
        if (i < index) return { ...s, status: 'COMPLETED' };
        if (i > index) due += delay(s.after);
        return { ...s, 'scheduled-at': due, status: 'PENDING' };
      }),
    };
  });
}
export async function migrate(dir: Directory, from?: string, to?: string) {
  if (!from || !to) fail(400, 'Both step IDs are required');
  if (from === to) return;
  const defs: Workflow[] = (await definitions(dir).orderBy('id').forUpdate().select('data')).map(model);
  const source = defs.find((w) => w.steps.some((s) => s.id === from));
  const target = defs.find((w) => w.steps.some((s) => s.id === to));
  if (!source || !target || kind(source) !== kind(target)) fail(400, 'Incompatible workflow migration');
  const step = target.steps.find((s) => s.id === to)!;
  const jobs: Job[] = await dir
    .db('workflow_jobs')
    .where({ workflow_id: source.id, step_id: from })
    .forUpdate();
  for (const job of jobs) {
    if (source.id !== target.id) {
      if (!(await eligible(dir, target, job.resource_id)))
        fail(400, 'Resource does not meet destination conditions');
      if (
        await dir.db('workflow_jobs').where({ workflow_id: target.id, resource_id: job.resource_id }).first()
      )
        fail(400, 'Resource already scheduled at destination');
    }
  }
  await dir
    .db('workflow_jobs')
    .where({ workflow_id: source.id, step_id: from })
    .update({ workflow_id: target.id, step_id: to, due: startTime(undefined, step), attempts: 0 });
}

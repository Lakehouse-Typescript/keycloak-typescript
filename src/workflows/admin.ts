import type { FastifyReply, FastifyRequest } from 'fastify';
import { parseDocument, stringify } from 'yaml';
import { created, noContent, type Query } from '../admin/admin-helpers.js';
import { digest, fail, found, page } from '../http.js';
import type { Directory } from '../model.js';
import { definition, delay, kind, type Workflow } from './definition.js';
import { activate, definitions, migrate, model, scheduled } from './state.js';
import { allowed } from '../browser/browser-page.js';

function input(req: FastifyRequest) {
  if (typeof req.body !== 'string' || !req.headers['content-type']?.startsWith('application/yaml'))
    return req.body;
  try {
    const doc = parseDocument(req.body, { schema: 'core', uniqueKeys: true, logLevel: 'silent' });
    if (doc.errors.length || doc.warnings.length) throw Error();
    return doc.toJS({ maxAliasCount: 0 });
  } catch {
    fail(400, 'Invalid YAML workflow');
  }
}
export async function saveWorkflow(dir: Directory, body: unknown, issuer: string, prior?: Workflow) {
  const w = definition(body, prior?.id);
  const name_key = digest(w.name);
  if (await definitions(dir).where({ name_key }).whereNot({ id: w.id }).first())
    fail(400, 'Workflow name must be unique');
  if (prior && (await dir.db('workflow_jobs').where({ workflow_id: w.id }).first())) {
    if (
      w.on !== prior.on ||
      prior.steps.length !== w.steps.length ||
      prior.steps.some((s, i) => s.uses !== w.steps[i]!.uses)
    )
      fail(400, 'Cannot change triggers or step order with pending executions');
    w.steps.forEach((step, i) => (step.id = prior.steps[i]!.id));
  }
  for (const step of w.steps)
    if (step.uses === 'invite-user') {
      const clientId = step.with?.['client-id'],
        redirect = step.with?.['redirect-uri'];
      const client = typeof clientId === 'string' ? await dir.byName('client', clientId) : undefined;
      if (
        (clientId && !client) ||
        (redirect &&
          (!client || typeof redirect !== 'string' || !allowed(redirect, client.redirectUris, issuer)))
      )
        fail(400, 'Invalid invitation client or redirect');
    }
  const enabled = w.enabled !== false;
  const row = {
    name_key,
    enabled,
    data: JSON.stringify(w),
    next_run: enabled && w.schedule ? Date.now() + delay(w.schedule.after) : null,
  };
  if (prior) await definitions(dir).where({ id: w.id }).update(row);
  else await dir.db('workflows').insert({ ...row, id: w.id, realm: dir.realm.id });
  return w;
}
export async function workflowRoutes(
  dir: Directory,
  req: FastifyRequest,
  reply: FastifyReply,
  parts: string[],
  q: Query,
  url: string,
  issuer: string,
) {
  const [id, op, type, resource] = parts;
  const { method } = req;
  const send = (data: unknown) =>
    req.headers.accept?.split(',')[0]?.trim().startsWith('application/yaml')
      ? reply.type('application/yaml; charset=utf-8').send(stringify(data))
      : data;
  if (!id) {
    if (method === 'POST') return created(reply, url, (await saveWorkflow(dir, input(req), issuer)).id);
    if (method !== 'GET') fail(405, 'Method not allowed');
    const rows: Workflow[] = (await definitions(dir).select('data')).map(model);
    const search = q.search ?? '';
    const filtered = rows.filter(
      (w) =>
        !search.trim() ||
        (q.exact === 'true' ? w.name === search : w.name.toLowerCase().includes(search.toLowerCase())),
    );
    return send(
      page(
        filtered.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0)),
        q,
        10,
      ),
    );
  }
  if (id === 'scheduled' && method === 'GET' && op && !type) return scheduled(dir, op);
  if (id === 'migrate' && method === 'POST' && !op) {
    await migrate(dir, q.from, q.to);
    return noContent(reply);
  }
  const row = found(await definitions(dir).where({ id }).forUpdate().first(), 'Workflow');
  const w = model(row);
  if (!op) {
    if (method === 'GET')
      return send(
        q.includeId === 'false' ? { ...w, id: undefined, steps: w.steps.map(({ id, ...s }) => s) } : w,
      );
    if (method === 'DELETE') await definitions(dir).where({ id }).delete();
    else if (method === 'PUT') await saveWorkflow(dir, input(req), issuer, w);
    else fail(405, 'Method not allowed');
    return noContent(reply);
  }
  if (
    method !== 'POST' ||
    !resource ||
    parts.length !== 4 ||
    !['activate', 'deactivate'].includes(op ?? '') ||
    !['USERS', 'CLIENTS'].includes(type ?? '')
  )
    fail(404, 'Unknown workflow operation');
  const entity = type === 'USERS' ? 'user' : 'client';
  if (kind(w) !== entity || !(await dir.table(entity).where({ id: resource }).first('id')))
    fail(400, 'Invalid workflow resource');
  if (op === 'activate') await activate(dir, w, resource, undefined, q.notBefore);
  else await dir.db('workflow_jobs').where({ workflow_id: id, resource_id: resource }).delete();
  return noContent(reply);
}

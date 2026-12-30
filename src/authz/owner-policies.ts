import { randomUUID } from 'node:crypto';
import type { FastifyReply, FastifyRequest } from 'fastify';
import { matches, noContent } from '../admin/admin-helpers.js';
import { fail, object, page, params, string, strings } from '../http.js';
import type { Client, Data, Directory } from '../model.js';
import { identityEntries, policyTargets, references } from './policies.js';
import {
  choice,
  editServer,
  readServer,
  strategy,
  textFields,
  type OwnerPolicy,
  type Policy,
  type Resource,
  type Server,
} from './store.js';

const kinds = ['user', 'group', 'role', 'client'] as const;
function invalid(message: string): never {
  return fail(400, message, 'invalid_request');
}

async function represent(dir: Directory, server: Server, policies: OwnerPolicy[]) {
  const scopes = new Map(server.scopes.map((s) => [s.id, s.name]));
  const names = new Map<string, Map<string, string>>();
  for (const kind of kinds) {
    if (policies.some((p) => p.conditions.some((c) => c.type === kind))) {
      names.set(kind, new Map((await identityEntries(dir, kind)).map((i) => [i.id, i.name])));
    }
  }
  return policies.map(({ conditions, resource, scopes: ids, ...rest }) => {
    const result: Data = { ...rest, type: 'uma' };
    result.scopes = ids.map((id) => scopes.get(id));
    for (const condition of conditions) {
      const entries = names.get(condition.type)!;
      const values = references(condition)
        .map((ref) => entries.get(ref.id))
        .filter(Boolean);
      if (values.length) result[condition.type + 's'] = values;
    }
    return result;
  });
}

async function conditions(dir: Directory, body: Data) {
  const result: Policy[] = [];
  for (const type of kinds) {
    const key = type + 's';
    const values = strings(body[key] ?? []);
    if (!values.length) continue;
    const entries = await identityEntries(dir, type);
    const byName = new Map(entries.map((i) => [i.name, i.id]));
    const ids = new Set(
      values.map((v) => {
        const name = type === 'group' && !v.startsWith('/') ? '/' + v : v;
        return byName.get(name) ?? invalid('Unknown ' + type + ' in permission');
      }),
    );
    // Use the same ID-based checks as administrator policies. Renaming a subject
    // preserves its grants and reusing a deleted name grants nothing.
    result.push({
      id: randomUUID(),
      name: key,
      type,
      logic: 'POSITIVE',
      decisionStrategy: 'UNANIMOUS',
      config: { [key]: JSON.stringify([...ids]) },
      resources: [],
      scopes: [],
      policies: [],
    });
  }
  return result;
}

async function save(dir: Directory, server: Server, resource: Resource, body: Data, current?: OwnerPolicy) {
  if (body.resourceType != null) invalid('Resource type cannot be set on a user-managed permission');
  if (body.condition != null || body.policies != null || body.config != null)
    invalid('Unsupported policy condition');
  const resources = strings(body.resources ?? []);
  if (resources.length && (resources.length !== 1 || resources[0] !== resource._id))
    invalid('Invalid resource');
  const name = string(body.name ?? current?.name, 'name');
  const policies = (server.ownerPolicies ??= []);
  if (policies.some((p) => p !== current && p.name === name) || server.policies.some((p) => p.name === name))
    fail(409, 'Conflicting policy', 'Policy with name [' + name + '] already exists');
  const available = new Map(
    server.scopes.filter((s) => resource.scopes.includes(s.id)).map((s) => [s.name, s.id]),
  );
  const requested = strings(body.scopes ?? []);
  const scopes =
    requested.length || (current && body.scopes != null)
      ? [...new Set(requested.map((n) => available.get(n) ?? invalid('Invalid resource scope')))]
      : [...(current?.scopes ?? resource.scopes)];
  const policy: OwnerPolicy = {
    id: current?.id ?? randomUUID(),
    name,
    ...textFields(body, 'description'),
    resource: resource._id,
    owner: resource.owner.id,
    scopes,
    logic: choice(body.logic, ['POSITIVE', 'NEGATIVE'] as const, 'POSITIVE'),
    decisionStrategy: strategy(body.decisionStrategy),
    conditions: await conditions(dir, body),
  };
  if (current) policies[policies.indexOf(current)] = policy;
  else policies.push(policy);
  return policy;
}

export async function ownerPolicies(
  dir: Directory,
  client: Client,
  owner: string,
  req: FastifyRequest,
  reply: FastifyReply,
  id: string | undefined,
) {
  const handle = async (tx: Directory, server: Server) => {
    const policies = server.ownerPolicies ?? [];
    if (!id) {
      if (req.method !== 'GET') fail(405, 'Method not allowed');
      const q = params(req.query);
      const targets = policyTargets(server, { ...q, owner });
      if (!targets) return noContent(reply);
      const visible = policies.filter(
        (p) =>
          p.owner === owner &&
          matches(p.name, q.name) &&
          (!targets.resourceId || targets.resourceId === p.resource) &&
          (!targets.scopeId || p.scopes.includes(targets.scopeId)),
      );
      return represent(
        tx,
        server,
        page(
          visible.sort((a, b) => a.name.localeCompare(b.name)),
          q,
        ),
      );
    }
    const create = req.method === 'POST';
    const policy = create ? undefined : policies.find((p) => p.id === id);
    if (!create && !policy) fail(404, 'Policy does not exist', 'invalid_request');
    const resource =
      server.resources.find((r) => r._id === (policy?.resource ?? id)) ?? invalid('Resource cannot be found');
    if (resource.owner.id !== owner || (policy && policy.owner !== owner))
      invalid('Only the resource owner can manage policies');
    if (!resource.ownerManagedAccess) invalid('Owner managed access required');
    if (!server.allowRemoteResourceManagement)
      fail(403, 'Remote resource management disabled', 'request_not_supported');
    if (create) {
      const body = object(req.body);
      if (body.id != null) invalid('New policies must omit the id');
      return (await represent(tx, server, [await save(tx, server, resource, body)]))[0];
    }
    if (policy) {
      if (req.method === 'GET') return (await represent(tx, server, [policy]))[0];
      if (req.method === 'DELETE') {
        policies.splice(policies.indexOf(policy), 1);
        return noContent(reply);
      }
      if (req.method === 'PUT') {
        await save(tx, server, resource, object(req.body), policy);
        reply.code(201);
        return null;
      }
    }
    return fail(405, 'Method not allowed');
  };
  if (req.method === 'GET') return handle(dir, await readServer(dir, client));
  return editServer(dir, client, handle);
}

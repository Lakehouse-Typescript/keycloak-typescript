import { validatedUser } from '../ldap/ldap-validation.js';
import { Resources } from './resources.js';
import type { PermissionClaims } from './claims.js';
import { sharedScopes } from './sharing.js';
import { RE2JS } from 're2js';
import { policyAttribute, previewAttributes } from './attributes.js';
import { fail, found, object, string } from '../http.js';
import type { Client, Directory, User, Data } from '../model.js';
import { exampleToken } from '../oidc/oidc-claims.js';
import { effective } from '../claims/scopes.js';
import {
  array,
  permission,
  resolve,
  type Server,
  type Resource,
  type Strategy,
  type Policy,
} from './store.js';
import { policyView, references, timeUnits, timeValue } from './policies.js';

export interface Grant {
  claims?: PermissionClaims;
  rsid?: string;
  rsname?: string;
  scopes?: string[];
}
export interface Selection {
  claims?: PermissionClaims;
  resource?: Resource;
  scopes: string[];
}
export interface Identity {
  user: User;
  client: Client;
  claims: Data;
  scope: string;
  attributes?: Data;
  roles?: string[];
}
function decide(values: boolean[], strategy: Strategy) {
  if (!values.length) return false;
  if (strategy === 'UNANIMOUS') return values.every(Boolean);
  if (strategy === 'AFFIRMATIVE') return values.some(Boolean);
  return values.filter(Boolean).length > values.length / 2;
}
function clock(config: Record<string, string>, date: Date) {
  if (config.notBefore && date.getTime() < timeValue(config.notBefore)) return false;
  if (config.notOnOrAfter && date.getTime() >= timeValue(config.notOnOrAfter)) return false;
  const values = {
    year: date.getUTCFullYear(),
    month: date.getUTCMonth() + 1,
    dayMonth: date.getUTCDate(),
    hour: date.getUTCHours(),
    minute: date.getUTCMinutes(),
  };
  for (const key of Object.keys(timeUnits) as (keyof typeof timeUnits)[]) {
    if (!config[key]) continue;
    if (values[key] < Number(config[key]) || values[key] > Number(config[key + 'End'] ?? config[key]))
      return false;
  }
  return true;
}
function required(refs: ReturnType<typeof references>, held: Set<string>) {
  return refs.some((r) => held.has(r.id)) && refs.every((r) => !r.required || held.has(r.id));
}
export type DecisionIdentity = Omit<Identity, 'client'> & { client: Pick<Client, 'id'> };
export async function decisions(
  dir: Directory,
  server: Server,
  identity: DecisionIdentity,
  restrictRoles = false,
) {
  const { user, client, scope, claims } = identity;
  const roles = new Set(identity.roles ?? []);
  if (!restrictRoles) {
    const clientNames = new Map((await dir.list('client')).map((c) => [c.id, c.clientId]));
    for (const r of await dir.roles(user.id)) {
      const name = clientNames.get(r.containerId);
      const resource = claims.resource_access as Record<string, unknown> | undefined;
      const access = r.clientRole ? name && resource?.[name] : claims.realm_access;
      if (
        !identity.roles &&
        !(
          access &&
          Array.isArray((access as Data).roles) &&
          ((access as Data).roles as string[]).includes(r.name)
        )
      )
        continue;
      roles.add(r.id);
    }
  }
  const activeScopes = new Set(
    (await dir.list('scope')).filter((s) => scope.split(' ').includes(s.name)).map((s) => s.id),
  );
  const direct = await dir.targets(user.id, 'group'),
    parents = new Set<string>();
  const groups = new Map((await dir.list('group')).map((g) => [g.id, g]));
  for (const group of direct) {
    let current = group.parentId;
    while (current && !parents.has(current)) {
      parents.add(current);
      current = groups.get(current)?.parentId;
    }
  }
  const date = new Date(),
    fallback = new Map<string, boolean>();
  // Prior grants in a refreshed RPT can have different policy inputs.
  const contexts = new WeakMap<PermissionClaims, Map<string, boolean>>();
  const test = (p: Policy, context?: PermissionClaims): boolean => {
    let cache = context ? contexts.get(context) : fallback;
    if (!cache) {
      cache = new Map<string, boolean>();
      contexts.set(context!, cache);
    }
    if (cache.has(p.id)) return cache.get(p.id)!;
    const refs = references(p);
    let granted = false;
    switch (p.type) {
      case 'role':
        granted = required(refs, roles);
        break;
      case 'user':
        granted = refs.some((r) => r.id === user.id);
        break;
      case 'client':
        granted = refs.some((r) => r.id === client.id);
        break;
      case 'client-scope':
        granted = required(refs, activeScopes);
        break;
      case 'group':
        granted = refs.some(
          (r) => direct.some((g) => g.id === r.id) || (!!r.extendChildren && parents.has(r.id)),
        );
        break;
      case 'time':
        granted = clock(p.config, date);
        break;
      case 'regex': {
        const value = policyAttribute(
          p.config.targetContextAttributes === 'true' ? (identity.attributes ?? context ?? {}) : claims,
          p.config.targetClaim!,
        );
        const regex = RE2JS.compile(p.config.pattern!);
        granted = value !== undefined && regex.matches(value);
        break;
      }
      case 'aggregate':
      case 'resource':
      case 'scope':
        granted = decide(
          p.policies.map((id) => test(resolve(server.policies, id), context)),
          p.decisionStrategy,
        );
        break;
      default:
        return false;
    }
    const result = p.logic === 'NEGATIVE' ? !granted : granted;
    cache.set(p.id, result);
    return result;
  };
  return test;
}
const status = (value: boolean) => (value ? 'PERMIT' : 'DENY');
export async function evaluate(
  dir: Directory,
  resources: Resources,
  identity: Identity,
  selections: Selection[],
  shares: Map<string, Set<string>>,
  explain = false,
) {
  const { server } = resources;
  const test = await decisions(dir, server, identity);
  const grants: Grant[] = [],
    results: Data[] = [];
  const short = (id: string) => ({ id, name: resolve(server.scopes, id).name });
  let traceSize = 0;
  const trace = (p: Policy): Data => {
    if (++traceSize > 4096) fail(400, 'Evaluation preview is too large');
    return {
      policy: {
        ...policyView(p),
        config: {},
        resources: p.resources.map((id) => resolve(server.resources, id).name),
        scopes: p.scopes.map((id) => short(id).name),
      },
      status: status(test(p)),
      associatedPolicies: p.policies.map((id) => trace(resolve(server.policies, id))),
      scopes: [],
    };
  };
  for (const { resource, scopes, claims } of selections) {
    const matches = server.policies.filter((p) => permission(p) && resources.applies(p, resource));
    const managed = resource?.ownerManagedAccess
      ? server.ownerPolicies?.filter((p) => p.resource === resource._id && p.owner === resource.owner.id)
      : undefined;
    const check = (scope?: string) => {
      if (resource?.ownerManagedAccess && shares.get(resource._id)?.has(scope ?? '')) return true;
      if (server.policyEnforcementMode === 'DISABLED') return true;
      if (
        managed?.some(
          (p) =>
            (scope ? p.scopes.includes(scope) : !p.scopes.length) &&
            (identity.user.id === p.owner ||
              decide(
                p.conditions.map((condition) => test(condition, claims)),
                p.decisionStrategy,
              )),
        )
      )
        return true;
      const applicable = matches.filter((p) => p.type === 'resource' || (scope && p.scopes.includes(scope)));
      return applicable.length
        ? decide(
            applicable.map((p) => test(p, claims)),
            server.decisionStrategy,
          )
        : server.policyEnforcementMode === 'PERMISSIVE' && !resource?.ownerManagedAccess;
    };
    const allowed = scopes.filter(check),
      granted = scopes.length ? allowed.length > 0 : check();
    if (granted)
      grants.push({
        ...(resource ? { rsid: resource._id, rsname: resource.name } : {}),
        ...(claims ? { claims } : {}),
        ...(allowed.length ? { scopes: allowed.map((id) => short(id).name) } : {}),
      });
    if (explain && resource) {
      const label = scopes.length
        ? ' with scopes [' + scopes.map((id) => short(id).name).join(', ') + ']'
        : '';
      results.push({
        resource: { name: resource.name + label, _id: resource._id },
        scopes: scopes.map(short),
        policies: matches.map(trace),
        status: status(granted),
        allowedScopes: allowed.map(short),
        deniedScopes: scopes.filter((id) => !allowed.includes(id)).map(short),
      });
    }
  }
  return { grants, results };
}
export async function previewUser(dir: Directory, subject: string): Promise<User | undefined> {
  const row = await dir.table('user').where({ id: subject }).first('data');
  return row ? JSON.parse(row.data) : dir.byName('user', subject.toLowerCase());
}
export async function preview(
  dir: Directory,
  server: Server,
  resourceServer: Client,
  body: Data,
  issuer: string,
) {
  const subject = string(body.userId, 'userId');
  const user = found(await validatedUser(dir, found(await previewUser(dir, subject), 'User')), 'User');
  const client = body.clientId ? await dir.get('client', string(body.clientId, 'clientId')) : resourceServer;
  const catalog = new Resources(server, resourceServer.id);
  const selections: Selection[] = [];
  for (const item of array(body.resources).map(object)) {
    const resources =
      item._id || item.id || item.name
        ? [resolve(server.resources, item)]
        : server.resources.filter((r) => !item.type || item.type === r.type);
    const ids = array(item.scopes).map((s) => resolve(server.scopes, s).id);
    for (const resource of resources) {
      const available = catalog.scopes(resource);
      if (ids.length && !ids.every((id) => available.includes(id))) continue;
      selections.push({ resource, scopes: ids.length ? ids : available });
    }
  }
  if (!array(body.resources).length)
    for (const resource of server.resources) selections.push({ resource, scopes: catalog.scopes(resource) });
  const attributes = previewAttributes(object(body.context ?? {}).attributes);
  const scope = client.defaultClientScopes.join(' ');
  const scopes = await effective(dir, client, scope, user, null);
  const { iss, ...claims } = await exampleToken(dir, client, user, issuer, scopes);
  if (Object.keys(attributes).length) for (const item of selections) item.claims = attributes;
  const identity = {
    user,
    client,
    scope,
    claims,
    attributes,
    roles: array(body.roleIds).map((v) => string(v, 'role')),
  };
  const { grants, results } = await evaluate(
    dir,
    catalog,
    identity,
    selections,
    await sharedScopes(dir, resourceServer, user, server),
    true,
  );
  return {
    results,
    entitlements: false,
    status: status(grants.length > 0),
    rpt: { ...claims, aud: resourceServer.clientId, authorization: { permissions: grants } },
  };
}

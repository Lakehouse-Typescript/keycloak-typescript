import {
  brokerLookup,
  externalRoleMapper,
  matches,
  conditions,
  type VerifiedClaims,
} from './broker-conditions.js';
import { mapperMode, type BrokerMapper } from './broker-mappers.js';
import { HttpError } from '../http.js';
import type { Data, Directory, Role } from '../model.js';
import type { Provider } from '../providers/providers.js';
import { findGroup } from '../realm/realm-export.js';
import { changeGroup, changeLink, signal } from '../workflows/state.js';

// Only decisions cross the review and account-linking steps. Resolve local targets at commit.
export interface AccessDecision {
  kind: 'role' | 'group';
  target: string;
  matches: boolean;
  update: boolean;
}

export function roleParts(role: string) {
  const index = role.lastIndexOf('.');
  return { clientId: index < 0 ? undefined : role.slice(0, index), name: role.slice(index + 1) };
}

export function mappedAccess(p: Provider, mappers: BrokerMapper[], claims: Data, tokens?: VerifiedClaims) {
  const decisions: AccessDecision[] = [];
  const saml = p.providerId === 'saml';
  const verifiedAccess = p.providerId === 'keycloak-oidc' ? tokens?.access : undefined;
  const lookup = brokerLookup(p, claims, tokens);
  for (const mapper of mappers) {
    const { identityProviderMapper: type, config } = mapper;
    const kind = type.endsWith('-group-idp-mapper') ? 'group' : 'role';
    const target = config[kind];
    if (!target) continue;
    const mode = mapperMode(p, mapper);
    let applies: boolean;
    let legacy = true;
    switch (type) {
      case 'oidc-hardcoded-group-idp-mapper':
      case 'oidc-hardcoded-role-idp-mapper':
        applies = true;
        legacy = kind === 'group';
        break;
      case externalRoleMapper: {
        if (p.providerId !== 'keycloak-oidc' || !config['external.role'] || !verifiedAccess) continue;
        const { clientId, name } = roleParts(config['external.role']);
        const resource =
          clientId === undefined
            ? verifiedAccess.realm_access
            : (verifiedAccess.resource_access as Data | undefined)?.[clientId];
        const roles = (resource as Data | undefined)?.roles;
        applies = Array.isArray(roles) && roles.includes(name);
        legacy = false;
        break;
      }
      case 'oidc-role-idp-mapper':
        if (saml || !config.claim || config['claim.value'] === undefined) continue;
        applies = matches(lookup(config.claim), config['claim.value']);
        legacy = !applies;
        break;
      case 'saml-role-idp-mapper': {
        const name = config['attribute.name']?.trim(),
          friendly = config['attribute.friendly.name']?.trim();
        if (!saml || (!name && !friendly) || config['attribute.value'] === undefined) continue;
        applies =
          Array.isArray(claims.samlAttributes) &&
          claims.samlAttributes.some(
            (a) =>
              (!name || a.name === name) &&
              (!friendly || a.friendly === friendly) &&
              matches(a.values, config['attribute.value']!),
          );
        break;
      }
      case 'oidc-advanced-group-idp-mapper':
      case 'oidc-advanced-role-idp-mapper':
      case 'saml-advanced-group-idp-mapper':
      case 'saml-advanced-role-idp-mapper':
        if (saml !== type.startsWith('saml-')) continue;
        const rules = conditions(config, saml);
        applies = rules.length > 0 && rules.every((rule) => rule.test(lookup(rule.key)));
        legacy = saml || kind === 'group' || !applies;
        break;
      default:
        continue;
    }
    decisions.push({
      kind,
      target,
      matches: applies,
      update: mode === 'FORCE' || (mode === 'LEGACY' && legacy),
    });
  }
  return decisions;
}

async function resolve(dir: Directory, { kind, target }: AccessDecision) {
  if (kind === 'group') {
    try {
      const group = await findGroup(dir, target);
      return { id: group.id, parameter: group.path };
    } catch (error) {
      if (error instanceof HttpError && error.status === 404) return;
      throw error;
    }
  }
  const { clientId, name } = roleParts(target);
  const client = clientId === undefined ? undefined : await dir.byName('client', clientId);
  if (clientId !== undefined && !client) return;
  const role = await dir.byName('role', name, client?.id);
  if (role) return { id: role.id, role, parameter: client ? client.clientId + '/' + name : name };
}

export async function applyAccess(
  dir: Directory,
  userId: string,
  decisions: AccessDecision[] = [],
  creating = false,
) {
  const targets = new Map<
    string,
    { kind: AccessDecision['kind']; role?: Role; parameter: string; grant: boolean }
  >();
  for (const decision of decisions) {
    if (creating ? !decision.matches : !decision.update) continue;
    const target = await resolve(dir, decision);
    if (!target || targets.get(target.id)?.grant) continue;
    targets.set(target.id, { ...target, kind: decision.kind, grant: decision.matches });
  }
  if (!targets.size) return;
  const management = await dir.byName('client', 'realm-management');
  const administrative = (role: Role) =>
    role.clientRole
      ? role.containerId === management?.id
      : dir.realm.realm === 'master' && ['admin', 'create-realm'].includes(role.name);
  for (const [id, { kind, role, parameter, grant }] of targets) {
    if ((role && administrative(role)) || (await dir.roles(id)).some(administrative)) continue;
    const change = kind === 'group' ? changeGroup : changeLink;
    if (!(await change(dir, userId, id, !grant))) continue;
    const event =
      kind === 'group'
        ? grant
          ? 'user-group-membership-added'
          : 'user-group-membership-removed'
        : grant
          ? 'user-role-granted'
          : 'user-role-revoked';
    await signal(dir, event, userId, parameter);
  }
}

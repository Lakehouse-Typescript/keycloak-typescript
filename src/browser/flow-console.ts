import { authentication, deleteAccountAction } from './flows.js';
import { fail, found, page } from '../http.js';
import type { Directory } from '../model.js';
import type { Provider } from '../providers/providers.js';

interface Reference {
  id: string;
  clientId: string;
}
const preview = 9;

export async function flowConsole(dir: Directory, parts: string[], query: Record<string, string>) {
  const { realm, db } = dir;
  const state = await authentication(db, realm.id);
  const [type, id] = parts;
  if (type === 'required-actions' && parts.length === 1)
    return state.actions
      .slice()
      .sort((a, b) => a.priority - b.priority)
      .map((action) => ({ ...action, configurable: action.alias !== deleteAccountAction }));
  const listing = type === 'flows' && parts.length === 1;
  if (!listing && (parts.length !== 2 || (type !== 'clients' && type !== 'idp')))
    fail(404, 'Unknown authentication view');
  const target = listing
    ? undefined
    : found(
        state.flows.find((f) => f.id === id),
        'Flow',
      );
  const search = query.search ?? '';
  const browser = new Map<string, Reference[]>(),
    direct = new Map<string, Reference[]>(),
    providers = new Map<string, string[]>();
  function add<T>(index: Map<string, T[]>, key: string | undefined, value: T) {
    if (!key) return;
    let rows = index.get(key);
    if (!rows) index.set(key, (rows = []));
    if (rows.length < preview) rows.push(value);
  }
  if (listing || type === 'clients') {
    const clients = await dir.list('client');
    if (target)
      return page(
        clients
          .filter((c) => {
            const links = c.authenticationFlowBindingOverrides;
            return (
              (links?.browser === target.id || links?.direct_grant === target.id) &&
              c.clientId.includes(search)
            );
          })
          .map((c) => ({ id: c.id, label: c.clientId })),
        query,
        10,
      );
    for (const { id, clientId, authenticationFlowBindingOverrides: links } of clients) {
      add(browser, links?.browser, { id, clientId });
      add(direct, links?.direct_grant, { id, clientId });
    }
  }
  const aliases: string[] = [];
  for (const row of await db('identity_providers')
    .where({ realm: realm.id })
    .orderBy('alias')
    .select('data')) {
    const provider: Provider = JSON.parse(row.data);
    const links = new Set([provider.firstBrokerLoginFlowAlias, provider.postBrokerLoginFlowAlias]);
    if (target) {
      if (links.has(target.alias) && provider.alias.includes(search)) aliases.push(provider.alias);
    } else for (const link of links) add(providers, link, provider.alias);
  }
  if (target)
    return page(
      aliases.map((label) => ({ label })),
      query,
      10,
    );
  const bindings = new Set([
    realm.browserFlow,
    realm.directGrantFlow,
    realm.registrationFlow,
    realm.resetCredentialsFlow,
    realm.clientAuthenticationFlow,
    realm.firstBrokerLoginFlow,
    realm.dockerAuthenticationFlow,
  ]);
  return state.flows.map(({ id, alias, description, builtIn }) => {
    const flow = { id, alias, description, builtIn };
    if (bindings.has(alias)) return { ...flow, usedBy: { type: 'DEFAULT', values: [alias] } };
    const refs = [...(browser.get(id) ?? []), ...(direct.get(id) ?? [])];
    if (refs.length) {
      const clientRefs = [...new Map(refs.map((ref) => [ref.id, ref])).values()].slice(0, preview);
      return {
        ...flow,
        usedBy: { type: 'SPECIFIC_CLIENTS', values: clientRefs.map((c) => c.clientId), clientRefs },
      };
    }
    const values = providers.get(alias);
    return values ? { ...flow, usedBy: { type: 'SPECIFIC_PROVIDERS', values } } : flow;
  });
}

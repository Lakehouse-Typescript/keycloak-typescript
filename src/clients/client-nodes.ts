import { checkNodePolicies } from './client-policies.js';
import { randomUUID } from 'node:crypto';
import { isIP } from 'node:net';
import { fail, found, now, object } from '../http.js';
import type { Client, Data, Directory } from '../model.js';
import { claimSigner } from '../realm/realm-keys.js';

export function timestamp(value: unknown, name: string, minimum = 0) {
  if (typeof value !== 'number' || !Number.isInteger(value) || value < minimum || value > 2147483647)
    fail(400, 'Invalid ' + name);
  return value;
}

function host(value: unknown) {
  if (typeof value !== 'string' || !value.trim())
    fail(400, 'Client cluster host not specified', 'invalid_request');
  const name = value;
  if (name.length > 253 || name.includes('%')) fail(400, 'Invalid node hostname', 'invalid_request');
  if (isIP(name) || (name.startsWith('[') && name.endsWith(']') && isIP(name.slice(1, -1)) === 6))
    return name;
  if (!name.split('.').every((label) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(label)))
    fail(400, 'Invalid node hostname', 'invalid_request');
  if (URL.parse('https://' + name)?.hostname !== name.toLowerCase())
    fail(400, 'Invalid node hostname', 'invalid_request');
  return name;
}
export async function nodeSettings(
  dir: Directory,
  client: Client,
  body: Data,
  existing: Client | undefined,
  dynamic: boolean,
) {
  if (!dynamic && body.notBefore != null) client.notBefore = timestamp(body.notBefore, 'notBefore');
  if (!dynamic && body.nodeReRegistrationTimeout != null)
    client.nodeReRegistrationTimeout = timestamp(
      body.nodeReRegistrationTimeout,
      'nodeReRegistrationTimeout',
      -1,
    );
  if (body.registeredNodes != null) {
    const nodes = new Map(Object.entries(client.registeredNodes ?? {}));
    const added: string[] = [];
    for (const [key, value] of Object.entries(object(body.registeredNodes))) {
      const name = host(key);
      if (dynamic || !nodes.has(name)) added.push(name);
      nodes.set(name, timestamp(value, 'registration time'));
    }
    await checkNodePolicies(dir, existing ?? client, added, !existing);
    if (nodes.size) client.registeredNodes = Object.fromEntries(nodes);
  }
}
async function locked(dir: Directory, id: string): Promise<Client> {
  const row = found(await dir.table('client').where({ id }).forUpdate().first(), 'Client');
  return JSON.parse(row.data);
}
export async function registerNode(
  dir: Directory,
  id: string,
  value: unknown,
  remove: boolean,
  adapter = false,
) {
  const submitted = host(value);
  const name = adapter && submitted.startsWith('[') ? submitted.slice(1, -1) : submitted;
  const client = await locked(dir, id);
  if (
    adapter &&
    (!client.enabled || client.publicClient || client.bearerOnly || client.protocol !== 'openid-connect')
  )
    fail(401, 'Invalid client', 'invalid_client');
  const nodes = new Map(Object.entries(client.registeredNodes ?? {}));
  if (remove) {
    if (!nodes.delete(name)) {
      if (adapter) return;
      fail(404, 'Client does not have node');
    }
  } else {
    await checkNodePolicies(dir, client, [name]);
    nodes.set(name, now());
  }
  if (nodes.size) client.registeredNodes = Object.fromEntries(nodes);
  else delete client.registeredNodes;
  await dir.update('client', client, client.clientId);
}

async function destinations(dir: Directory, client: Client) {
  if (!client.adminUrl) return [];
  const base = client.adminUrl;
  let address: URL;
  try {
    address = URL.canParse(base) ? new URL(base) : new URL(base, client.rootUrl);
    if (
      address.username ||
      address.password ||
      address.search ||
      address.hash ||
      !['http:', 'https:'].includes(address.protocol)
    )
      return [];
  } catch {
    return [];
  }
  let nodes = Object.keys(client.registeredNodes ?? {});
  if (nodes.length && (client.nodeReRegistrationTimeout ?? -1) > 0) {
    const current = await locked(dir, client.id);
    if (current.adminUrl !== client.adminUrl || current.rootUrl !== client.rootUrl) return [];
    const timeout = current.nodeReRegistrationTimeout ?? -1;
    const entries = Object.entries(current.registeredNodes ?? {});
    const live = entries.filter(([, at]) => timeout <= 0 || at + timeout >= now());
    if (live.length !== entries.length) {
      if (live.length) current.registeredNodes = Object.fromEntries(live);
      else delete current.registeredNodes;
      await dir.update('client', current, current.clientId);
    }
    nodes = live.map(([name]) => name);
  }
  if (!nodes.length) return [address.href];
  return nodes.sort().map((name) => {
    const url = new URL(address);
    url.hostname = isIP(name) === 6 ? '[' + name + ']' : name;
    return url.href;
  });
}

interface Notification {
  location: string;
  resource: string;
  notBefore?: number;
}
// Dispatch only after the transaction commits, so a callback can safely query this server.
export class AdapterNotifications {
  constructor(
    private readonly messages: Notification[],
    private readonly sign: Awaited<ReturnType<typeof claimSigner>>,
  ) {}
  async send(origins: ReadonlySet<string>) {
    const deadline = AbortSignal.timeout(10000);
    const results: boolean[] = [];
    let next = 0;
    const worker = async () => {
      while (next < this.messages.length) {
        const i = next++,
          message = this.messages[i]!;
        results[i] = false;
        if (deadline.aborted || !origins.has(new URL(message.location).origin)) continue;
        try {
          const test = message.notBefore === undefined;
          const path = test ? '/k_test_available' : '/k_push_not_before';
          const body = await this.sign({
            id: randomUUID(),
            expiration: now() + 30,
            resource: message.resource,
            action: test ? 'TEST_AVAILABILITY' : 'PUSH_NOT_BEFORE',
            notBefore: message.notBefore,
          });
          const response = await fetch(message.location.replace(/\/$/, '') + path, {
            method: 'POST',
            redirect: 'error',
            signal: AbortSignal.any([deadline, AbortSignal.timeout(3000)]),
            headers: { 'content-type': 'text/plain; charset=ISO-8859-1' },
            body,
          });
          results[i] = response.ok;
          await response.body?.cancel();
        } catch {}
      }
    };
    await Promise.all(Array.from({ length: Math.min(4, this.messages.length) }, worker));
    const report: { successRequests?: string[]; failedRequests?: string[] } = {};
    this.messages.forEach(({ location }, i) =>
      (report[results[i] ? 'successRequests' : 'failedRequests'] ??= []).push(location),
    );
    return report;
  }
}
export async function notifications(dir: Directory, client?: Client, test = false) {
  const messages: Notification[] = [];
  for (const target of client ? [client] : await dir.list('client')) {
    for (const location of await destinations(dir, target)) {
      messages.push({
        location,
        resource: target.clientId,
        ...(test ? {} : { notBefore: (client ?? dir.realm).notBefore ?? 0 }),
      });
    }
  }
  if (!messages.length) return {};
  return new AdapterNotifications(messages, await claimSigner(dir.db, dir.realm, 'RS256'));
}

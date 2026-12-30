import { readFileSync } from 'node:fs';
import { parse } from 'yaml';
import { digest, now } from '../http.js';
import type { Directory, Client } from '../model.js';
import { groupSignIns } from '../sessions/session-count.js';
import { ssoLimits } from '../sessions/session-policy.js';
import type { Session } from '../oidc/tokens.js';

export interface Device {
  os: string;
  osVersion: string;
  device: string;
  browser?: string;
  mobile: boolean;
}
const unknown: Device = { os: 'Other', osVersion: 'Unknown', device: 'Other', mobile: false };
type Rule = { regex: string; regex_flag?: string } & Record<string, string | undefined>;
function loadRules() {
  const data = parse(readFileSync(new URL(import.meta.resolve('uap-core/regexes.yaml')), 'utf8'), {
    schema: 'failsafe',
  });
  function compile(rules: Rule[], keys: string[]) {
    const patterns = rules.map((rule) => ({
      pattern: new RegExp(rule.regex, rule.regex_flag),
      replacements: keys.map((k) => rule[k + '_replacement']),
    }));
    return (header: string) => {
      for (const { pattern, replacements } of patterns) {
        const match = pattern.exec(header);
        if (!match) continue;
        return replacements.map((value, index) =>
          (value?.replace(/\$(\d+)/g, (_, n) => match[Number(n)] ?? '') ?? match[index + 1] ?? '').trim(),
        );
      }
      return [];
    };
  }
  return {
    browser: compile(data.user_agent_parsers, ['family', 'v1', 'v2', 'v3']),
    os: compile(data.os_parsers, ['os', 'os_v1', 'os_v2', 'os_v3', 'os_v4']),
    device: compile(data.device_parsers, ['device']),
  };
}
let parsers: ReturnType<typeof loadRules> | undefined;
const labels = new Map<string, string>();
export function deviceInfo(header?: string) {
  if (!header || header.length > 512) return null;
  const key = digest(header);
  const saved = labels.get(key);
  if (saved) return saved;
  parsers ??= loadRules();
  const [browser, ...browserParts] = parsers.browser(header);
  const [os, ...osParts] = parsers.os(header);
  const version = browserParts.filter(Boolean).join('.') || 'Unknown';
  // Mobile Safari can report a newer version than the OS field on iOS.
  const useBrowser =
    os === 'iOS' && /safari/i.test(browser ?? '') && Number(browserParts[0]) > Number(osParts[0]);
  const value: Device = {
    os: os || 'Other',
    osVersion: useBrowser ? version : osParts.filter(Boolean).join('.') || 'Unknown',
    device: parsers.device(header)[0] || 'Other',
    browser: (browser || 'Other') + '/' + version,
    mobile: /mobile/i.test(header),
  };
  const result = JSON.stringify(value);
  if (labels.size >= 256) labels.delete(labels.keys().next().value!);
  labels.set(key, result);
  return result;
}

type Row = Pick<
  Session,
  | 'id'
  | 'sign_in'
  | 'sso'
  | 'client_id'
  | 'started'
  | 'last_access'
  | 'client_expires'
  | 'ip_address'
  | 'device_info'
  | 'remember_me'
  | 'offline_scope_id'
> & { app: string };
function sessionViews(
  rows: Row[],
  dir: Directory,
  current: Session,
  time: number,
  linked?: Map<string, Row[]>,
) {
  const { realm } = dir;
  return [...groupSignIns(rows).values()].map(({ id, started, last, members }) => {
    const first = members[0]!;
    const device: Device = first.device_info ? JSON.parse(first.device_info) : unknown;
    const lifetime = first.offline_scope_id
      ? realm.offlineSessionMaxLifespanEnabled
        ? realm.offlineSessionMaxLifespan
        : realm.offlineSessionIdleTimeout
      : ssoLimits(realm, !!first.remember_me).max;
    const clients = new Map<string, Pick<Client, 'clientId' | 'name'>>();
    // The online session also lists applications that requested offline access in this browser.
    for (const row of [...members, ...(linked?.get(id) ?? [])])
      if (row.client_expires > time && !clients.has(row.client_id))
        clients.set(row.client_id, JSON.parse(row.app));
    return {
      device,
      session: {
        id,
        started,
        lastAccess: last,
        expires: started + lifetime,
        ipAddress: first.ip_address ?? undefined,
        browser: device.browser,
        ...(members.some((m) => m.id === current.id) ? { current: true } : {}),
        clients: [...clients.values()].map(({ clientId, name }) => ({
          clientId,
          clientName: name,
          userConsentRequired: false,
          inUse: false,
          offlineAccess: false,
        })),
      },
    };
  });
}

export async function accountSessions(dir: Directory, current: Session, devices: boolean) {
  const time = now();
  const query = dir
    .db('sessions as s')
    .join('entities as c', 's.client_id', 'c.id')
    .where({
      's.realm': dir.realm.id,
      's.user_id': current.user_id,
      'c.realm': dir.realm.id,
      'c.kind': 'client',
    })
    .where('s.expires', '>', time)
    .orderBy('s.started', 'desc')
    .orderBy('s.id')
    .select(
      's.id',
      's.sign_in',
      's.sso',
      's.client_id',
      's.started',
      's.last_access',
      's.client_expires',
      's.ip_address',
      's.device_info',
      's.remember_me',
      's.offline_scope_id',
      'c.data as app',
    );
  if (!devices) query.where((q) => q.whereNull('s.offline_scope_id').orWhereNotNull('s.sign_in'));
  const rows: Row[] = await query;
  const grants = rows.filter((row) => row.offline_scope_id);
  const linked = new Map<string, Row[]>();
  for (const row of grants) {
    if (!row.sign_in) continue;
    const members = linked.get(row.sign_in) ?? [];
    members.push(row);
    linked.set(row.sign_in, members);
  }
  const online = sessionViews(
    rows.filter((row) => !row.offline_scope_id),
    dir,
    current,
    time,
    linked,
  );
  if (!devices) return online.map(({ session }) => session);
  // Online and offline sessions can share a public id. Keep their current flags independent.
  const offline = sessionViews(grants, dir, current, time);
  type Activity = Omit<Device, 'browser'> & {
    lastAccess: number;
    current?: boolean;
    sessions: (typeof online)[number]['session'][];
  };
  const groups = new Map<string, Activity>();
  for (const {
    session,
    device: { os, osVersion, device, mobile },
  } of [...online, ...offline]) {
    const key = JSON.stringify([os, osVersion]);
    let group = groups.get(key);
    if (!group) {
      group = { os, osVersion, device, mobile, lastAccess: 0, sessions: [] };
      groups.set(key, group);
    }
    if (session.current) group.current = true;
    group.lastAccess = Math.max(group.lastAccess, session.lastAccess);
    group.sessions.push(session);
  }
  return [...groups.values()];
}

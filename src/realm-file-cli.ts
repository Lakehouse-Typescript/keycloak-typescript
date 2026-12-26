import { parseArgs } from 'node:util';
import type { RealmExport, RealmImport, UserExportStrategy } from './realm-files.js';

export function realmFileCommand(args: string[], env: NodeJS.ProcessEnv) {
  const [action, ...rest] = args;
  if (!action || action === 'install-consoles') return;
  if (action === 'start' || action === 'start-dev' || action === '--import-realm') {
    const { values } = parseArgs({
      args: action === '--import-realm' ? args : rest,
      options: { 'import-realm': { type: 'boolean' } },
    });
    return { action: 'start' as const, importRealm: !!values['import-realm'] };
  }
  if (action !== 'import' && action !== 'export') throw Error('Unexpected argument ' + action);
  const { values } = parseArgs({
    args: rest,
    options: {
      dir: { type: 'string' },
      file: { type: 'string' },
      realm: { type: 'string' },
      override: { type: 'string' },
      users: { type: 'string' },
      'users-per-file': { type: 'string' },
    },
  });
  const file = values.file ?? env.KC_FILE,
    dir = values.dir ?? env.KC_DIR,
    realm = values.realm ?? env.KC_REALM;
  if (file !== undefined && dir !== undefined) throw Error('Choose one of --file and --dir');
  if (file === '' || dir === '' || realm === '') throw Error('Expected a nonempty path or realm name');
  const location = file ? { file } : { dir: dir ?? 'data/export' };
  const common = { ...location, ...(realm ? { realm } : {}) };
  if (action === 'import') {
    if (values.users !== undefined || values['users-per-file'] !== undefined)
      throw Error('User layout options apply to export');
    const raw = (values.override ?? env.KC_OVERRIDE ?? 'true').toLowerCase();
    if (raw !== 'true' && raw !== 'false') throw Error('Set --override to true or false');
    const options: RealmImport = { ...common, override: raw === 'true' };
    return { action, options } as const;
  }
  if (values.override !== undefined) throw Error('Use --override with import');
  const users = (values.users ?? env.KC_USERS ?? 'different_files').toLowerCase();
  if (!['skip', 'realm_file', 'same_file', 'different_files'].includes(users))
    throw Error('Unknown user export strategy');
  if (
    file &&
    (values.users !== undefined ||
      env.KC_USERS !== undefined ||
      values['users-per-file'] !== undefined ||
      env.KC_USERS_PER_FILE !== undefined)
  )
    throw Error('Use --dir to select a user export layout');
  const raw = values['users-per-file'] ?? env.KC_USERS_PER_FILE ?? '50';
  if (!/^\d+$/.test(raw) || Number(raw) < 1 || Number(raw) > 2147483647)
    throw Error('Invalid --users-per-file');
  const options: RealmExport = file
    ? common
    : { ...common, users: users as UserExportStrategy, usersPerFile: Number(raw) };
  return { action, options } as const;
}

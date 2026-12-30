import { constants } from 'node:fs';
import { open, type FileHandle } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import type { DB } from '../database.js';
import { fail } from '../http.js';
import { PasswordBloom } from './password-bloom.js';

export interface PasswordBlacklistOptions {
  directory?: string;
  checkIntervalSeconds?: number;
  falsePositiveProbability?: number;
}
interface Snapshot {
  filter: PasswordBloom;
  version: string;
  checked: number;
}
const registry = new WeakMap<object, PasswordLists>();
export function configurePasswordLists(db: DB, options?: PasswordBlacklistOptions) {
  registry.set(db.client.config, new PasswordLists(options));
}
export function passwordList(db: DB, name: string) {
  const config = registry.get(db.client.config);
  if (!config) fail(400, 'Password list directory unavailable');
  return config.load(name);
}

async function version(file: FileHandle) {
  const stat = await file.stat({ bigint: true });
  if (!stat.isFile()) fail(400, 'Expected a regular password list file');
  return [stat.dev, stat.ino, stat.size, stat.mtimeNs, stat.ctimeNs].join('/');
}
async function fromLines(file: FileHandle, probability: number) {
  const options = { start: 0, autoClose: false, crlfDelay: Infinity };
  let count = 0;
  for await (const line of file.readLines(options)) {
    if (line.includes('\0')) fail(400, 'Expected a text password list');
    count++;
  }
  const filter = PasswordBloom.create(count, probability);
  for await (const line of file.readLines(options)) filter.check(line, true);
  return filter;
}

class PasswordLists {
  private readonly directory: string;
  private readonly interval: number;
  private readonly probability: number;
  private readonly cache = new Map<string, Snapshot>();
  private readonly pending = new Map<string, Promise<PasswordBloom>>();
  constructor(options: PasswordBlacklistOptions = {}) {
    this.directory = resolve(options.directory ?? 'data/password-blacklists');
    const seconds = options.checkIntervalSeconds ?? 60;
    this.probability = options.falsePositiveProbability ?? 0.0001;
    if (
      !Number.isSafeInteger(seconds) ||
      seconds < 0 ||
      seconds > 2147483647 ||
      !(this.probability > 0 && this.probability < 1) ||
      options.directory === ''
    )
      throw Error('Invalid password list settings');
    this.interval = seconds * 1000;
  }
  async load(name: string) {
    if (!name || name === '.' || name === '..' || /[\\/\0]/.test(name))
      fail(400, 'Invalid password list file name');
    const cached = this.cache.get(name);
    if (cached && (!this.interval || Date.now() - cached.checked < this.interval)) return cached.filter;
    const active = this.pending.get(name);
    if (active) return active;
    const job = this.refresh(name, cached);
    this.pending.set(name, job);
    try {
      return await job;
    } finally {
      this.pending.delete(name);
    }
  }
  private async refresh(name: string, cached?: Snapshot) {
    try {
      const file = await open(
        join(this.directory, name),
        constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK,
      );
      try {
        const before = await version(file);
        const filter =
          cached?.version === before
            ? cached.filter
            : name.endsWith('.bloom')
              ? PasswordBloom.read(await file.readFile())
              : await fromLines(file, this.probability);
        if (before !== (await version(file))) fail(400, 'Password list changed during loading');
        this.cache.set(name, { filter, version: before, checked: Date.now() });
        return filter;
      } finally {
        await file.close();
      }
    } catch {
      // A temporary reload failure retains the last complete version, as in Keycloak.
      if (cached) {
        cached.checked = Date.now();
        return cached.filter;
      }
      return fail(400, 'Password list unavailable or malformed');
    }
  }
}

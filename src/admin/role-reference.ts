import type { Directory } from '../model.js';

export async function lookupRole(dir: Directory, value: string) {
  // A client ID and its role name can both contain dots. Prefer the longest matching client ID.
  let split = value.lastIndexOf('.');
  for (let n = 0; split > 0 && n < 25; n++, split = value.lastIndexOf('.', split - 1)) {
    const client = await dir.byName('client', value.slice(0, split));
    if (client) return dir.byName('role', value.slice(split + 1), client.id);
    if (n === 24) return;
  }
  return dir.byName('role', value);
}

import { claimPath } from '../claims/claim-mapping.js';
import { fail, object } from '../http.js';
import type { Data } from '../model.js';
import type { PermissionClaims } from './claims.js';

export function previewAttributes(raw: unknown): PermissionClaims {
  const result: PermissionClaims = Object.create(null);
  for (const [key, value] of Object.entries(object(raw ?? {}))) {
    if (value == null) continue;
    if (typeof value !== 'string') fail(400, 'Expected a comma-separated attribute');
    const values = value.split(',');
    if (value) while (values.at(-1) === '') values.pop();
    result[key] = [...new Set(values)];
  }
  return result;
}

function text(value: unknown) {
  if (value == null) return;
  return typeof value === 'object' ? JSON.stringify(value) : String(value);
}

// A top-level attribute has one or more strings. A path starts inside
// the first value, which may be a mapped object or JSON carried by a ticket.
export function policyAttribute(data: Data, key: string): string | undefined {
  const [root, ...path] = claimPath(key);
  const name = path.length ? root! : key;
  if (!Object.hasOwn(data, name)) return;
  let value: unknown = data[name];
  if (Array.isArray(value)) value = value[0];
  if (!path.length) return text(value);
  if (typeof value === 'string') {
    try {
      value = JSON.parse(value);
    } catch {
      return;
    }
  }
  for (const component of path) {
    if (!value || typeof value !== 'object' || Array.isArray(value)) return;
    const indexed = /^(.+?)\[\s*(\d+)\s*\]$/.exec(component);
    if (!indexed && component.endsWith(']')) return;
    const field = indexed ? indexed[1]!.trim() : component;
    if (!field || !Object.hasOwn(value, field)) return;
    value = (value as Data)[field];
    if (indexed) {
      if (!Array.isArray(value)) return;
      value = value[Number(indexed[2])];
    }
  }
  if (Array.isArray(value))
    return value.length ? '[' + value.map((item) => text(item) ?? 'null').join(', ') + ']' : undefined;
  return text(value)?.trim() || undefined;
}

import { fail } from '../http.js';
import type { Resource } from './store.js';

export function validateUri(uri: string) {
  const literal = uri.replace(/\{[^{}\/]+\}/g, '');
  if (/[{}]/.test(literal) || uri.replace(/\/\*(?:\.[^/*]+)?$/, '').includes('*'))
    fail(400, 'Invalid resource URI template', 'invalid_request');
}

// Normalize the path independently of the authority. Matrix parameters and
// dot segments may appear in either the original or the decoded path.
function clean(path: string) {
  const parts: string[] = [];
  for (const raw of path.split('/')) {
    const part = raw.split(';', 1)[0];
    if (!part || part === '.') continue;
    if (part === '..') parts.pop();
    else parts.push(part);
  }
  return (path.startsWith('/') ? '/' : '') + parts.join('/');
}
function normalize(uri: string) {
  const raw = uri.split(/[?#]/, 1)[0]!;
  if (/[\s\\\u0000-\u001f]/.test(raw)) return;
  const authority = raw.match(/^[a-z][a-z\d+.\-]*:\/\/[^/]+/i)?.[0] ?? '';
  if (!authority && /^[^/]+:/.test(raw)) return;
  try {
    return authority + clean(decodeURIComponent(clean(raw.slice(authority.length))));
  } catch {
    return;
  }
}

function segmentMatches(pattern: string, value: string) {
  // Java resolves a parameter with the rest of its path segment.
  const start = pattern.indexOf('{');
  if (start < 0) return pattern === value;
  return (
    pattern.endsWith('}') &&
    pattern.indexOf('}') === pattern.length - 1 &&
    value.length > start &&
    value.startsWith(pattern.slice(0, start))
  );
}
function matches(pattern: string[], path: string[]) {
  for (let i = 0; i < pattern.length; i++) {
    const segment = pattern[i]!;
    if (i === pattern.length - 1) {
      if (segment === '*') return true;
      if (segment.startsWith('*.')) return i < path.length && path.at(-1)!.endsWith(segment.slice(1));
    }
    if (i >= path.length || !segmentMatches(segment, path[i]!)) return false;
  }
  return pattern.length === path.length;
}
const strength = (part: string) => (part.startsWith('*') ? 0 : part.includes('{') ? 1 : 2);
function moreSpecific(candidate: string[], current: string[]) {
  for (let i = 0; i < Math.min(candidate.length, current.length); i++) {
    const a = candidate[i]!,
      b = current[i]!;
    if (strength(a) !== strength(b)) return strength(a) > strength(b);
    if (!strength(a) && a.length !== b.length) return a.length > b.length;
  }
  return candidate.length === current.length
    ? candidate.join('/') < current.join('/')
    : candidate.length < current.length;
}

export function uriResources(resources: Resource[], client: string, uri: string, matching: boolean) {
  const exact = resources.filter((r) => r.uris.includes(uri));
  if (exact.length || !matching) return exact;
  const path = normalize(uri)?.split('/');
  if (!path) return [];
  let best: { pattern: string[]; resource: Resource } | undefined;
  for (const resource of resources) {
    if (resource.owner.id !== client) continue;
    for (const raw of resource.uris) {
      const pattern = raw.split('/');
      if (raw && matches(pattern, path) && (!best || moreSpecific(pattern, best.pattern)))
        best = { pattern, resource };
    }
  }
  return best ? [best.resource] : [];
}

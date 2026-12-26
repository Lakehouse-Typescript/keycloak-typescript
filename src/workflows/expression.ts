import { fail } from '../http.js';
const events = new Set([
  'user-created',
  'client-created',
  'user-authenticated',
  'client-authenticated',
  'user-role-granted',
  'user-role-revoked',
  'user-group-membership-added',
  'user-group-membership-removed',
  'user-federated-identity-added',
  'user-federated-identity-removed',
]);
const conditions = new Set(['has-user-attribute', 'is-member-of', 'has-role', 'has-identity-provider-link']);
type Predicate = (name: string, arg: string) => boolean;
type Expression = (predicate: Predicate) => boolean;

// Parse calls and boolean operators without evaluating input as JavaScript.
export function expression(value: string, condition = false): Expression {
  const choices = condition ? conditions : events;
  let offset = 0;
  function consume(pattern: RegExp) {
    const matched = pattern.exec(value.slice(offset));
    if (!matched) return;
    offset += matched[0].length;
    return matched[0].trim();
  }
  const invalid = () => fail(400, 'Invalid workflow expression');
  function unary(depth: number): Expression {
    if (depth > 32) return invalid();
    if (consume(/^\s*not\b/i)) {
      const inner = unary(depth + 1);
      return (p) => !inner(p);
    }
    if (consume(/^\s*\(/)) {
      const inner = or(depth + 1);
      if (!consume(/^\s*\)/)) return invalid();
      return inner;
    }
    const name = consume(/^\s*[\w-]+/);
    if (!name || !choices.has(name)) return invalid();
    let arg = '';
    if (consume(/^\s*\(/)) {
      const end = value.indexOf(')', offset);
      if (end < 0) return invalid();
      arg = value.slice(offset, end).trim();
      if (arg.includes('(')) return invalid();
      if ((arg.startsWith('"') && arg.endsWith('"')) || (arg.startsWith("'") && arg.endsWith("'")))
        arg = arg.slice(1, -1);
      offset = end + 1;
    }
    if (condition && !arg) return invalid();
    return (p) => p(name, arg);
  }
  function and(depth: number): Expression {
    const children = [unary(depth)];
    while (consume(/^\s*and\b/i)) children.push(unary(depth));
    return (p) => children.every((child) => child(p));
  }
  function or(depth: number): Expression {
    const children = [and(depth)];
    while (consume(/^\s*or\b/i)) children.push(and(depth));
    return (p) => children.some((child) => child(p));
  }
  const result = or(0);
  if (value.slice(offset).trim()) return invalid();
  return result;
}

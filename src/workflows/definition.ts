import { randomUUID } from 'node:crypto';
import { fail, object, string } from '../http.js';
import { expression } from './expression.js';

export interface Step {
  id: string;
  uses: string;
  after?: string;
  with?: Record<string, string | string[]>;
}
export interface Workflow {
  id: string;
  name: string;
  enabled?: boolean;
  on?: string;
  if?: string;
  schedule?: { after: string; 'batch-size'?: number };
  concurrency?: Record<string, string>;
  steps: Step[];
}
const userSteps = new Set([
  'disable-user',
  'delete-user',
  'add-required-action',
  'remove-required-action',
  'set-user-attribute',
  'remove-user-attribute',
  'grant-role',
  'revoke-role',
  'join-group',
  'leave-group',
  'unlink-user',
  'notify-user',
  'invite-user',
]);
const clientSteps = new Set(['disable-client', 'delete-client']);
export const kind = (w: Workflow) => (clientSteps.has(w.steps[0]!.uses) ? 'client' : 'user');
export function values(step: Step, name: string) {
  const v = step.with?.[name];
  return typeof v === 'string' ? [v] : Array.isArray(v) ? v : [];
}
export function delay(value?: string) {
  if (value == null) return 0;
  const simple = /^(\d+)(ms|s|m|h|d)?$/i.exec(value);
  const parts = /^P(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?(?:(\d+(?:\.\d{1,3})?)S)?)?$/i.exec(value);
  const units: Record<string, number> = { ms: 1, s: 1000, m: 60000, h: 3600000, d: 86400000 };
  const ms = simple
    ? Number(simple[1]) * units[simple[2]?.toLowerCase() ?? 's']!
    : parts && /\d/.test(value) && !/T$/i.test(value)
      ? Math.round(
          (((Number(parts[1] ?? 0) * 24 + Number(parts[2] ?? 0)) * 60 + Number(parts[3] ?? 0)) * 60 +
            Number(parts[4] ?? 0)) *
            1000,
        )
      : NaN;
  if (!Number.isSafeInteger(ms) || ms > 8640000000000000) fail(400, 'Invalid workflow duration');
  return ms;
}
export function startTime(value: string | undefined, step: Step) {
  if (value && /^\d{4}-\d\d-\d\dT/.test(value)) {
    const at = Date.parse(value);
    if (!Number.isFinite(at)) fail(400, 'Invalid workflow start time');
    return at;
  }
  return Date.now() + (delay(value) || delay(step.after));
}
function scalar(v: unknown) {
  if (typeof v === 'boolean' || (typeof v === 'number' && Number.isFinite(v))) return String(v);
  return string(v, 'workflow setting', 16384);
}
function step(value: unknown): Step {
  const raw = object(value);
  const uses = string(raw.uses, 'step provider');
  if (!userSteps.has(uses) && !clientSteps.has(uses) && uses !== 'restart')
    fail(400, 'Unknown workflow step');
  const out: Step = { id: randomUUID(), uses };
  if (raw.after != null) {
    out.after = scalar(raw.after);
    delay(out.after);
  }
  const config: Record<string, string | string[]> = Object.create(null);
  for (const [key, v] of Object.entries({ ...raw, ...object(raw.with ?? {}) })) {
    if (['id', 'uses', 'after', 'priority', 'with', 'scheduled-at', 'status'].includes(key)) continue;
    if (
      !key ||
      key.length > 255 ||
      ['__proto__', 'prototype', 'constructor'].includes(key) ||
      key.startsWith('kc.')
    )
      fail(400, 'Invalid workflow setting name');
    if (v == null) continue;
    const items = (Array.isArray(v) ? v : [v]).map(scalar);
    if (items.length) config[key] = items.length === 1 ? items[0]! : items;
  }
  if (Object.keys(config).length) out.with = config;
  return out;
}
export function definition(body: unknown, id = randomUUID() as string): Workflow {
  const input = object(body);
  const name = string(input.name, 'workflow name');
  if (!Array.isArray(input.steps) || !input.steps.length || input.steps.length > 256)
    fail(400, 'Expected workflow steps');
  const steps = input.steps.map(step);
  const result: Workflow = { id, name, steps };
  const type = kind(result);
  for (const [i, s] of steps.entries()) {
    if (s.uses === 'restart') {
      const pos = Number(values(s, 'position')[0] ?? 0);
      if (
        i !== steps.length - 1 ||
        !Number.isInteger(pos) ||
        pos < 0 ||
        pos >= i ||
        !steps.slice(pos).some((item) => delay(item.after) > 0)
      )
        fail(400, 'Restart must follow a delayed step and reference a valid position');
    } else if (clientSteps.has(s.uses) !== (type === 'client')) fail(400, 'Incompatible workflow steps');
  }
  if (input.enabled != null) {
    if (typeof input.enabled !== 'boolean') fail(400, 'Expected boolean enabled');
    result.enabled = input.enabled;
  }
  for (const k of ['if', 'on'] as const)
    if (input[k] != null) {
      if (k === 'if' && type === 'client') fail(400, 'Conditions require a user workflow');
      const v = string(input[k], k, 4096);
      expression(v, k === 'if');
      result[k] = v;
    }
  if (input.concurrency != null) {
    const config = object(input.concurrency);
    const concurrency: Record<string, string> = {};
    for (const k of ['restart-in-progress', 'cancel-in-progress']) {
      if (config[k] == null) continue;
      const v = scalar(config[k]);
      if (v !== 'true' && v !== 'false') expression(v);
      concurrency[k] = v;
    }
    if (Object.keys(concurrency).length) result.concurrency = concurrency;
  }
  if (input.schedule != null) {
    const config = object(input.schedule);
    const after = scalar(config.after);
    if (!delay(after)) fail(400, 'Schedule requires a positive duration');
    result.schedule = { after };
    if (config['batch-size'] != null) {
      const size = Number(config['batch-size']);
      if (!Number.isSafeInteger(size) || size < 1) fail(400, 'Invalid workflow batch size');
      result.schedule['batch-size'] = size;
    }
  }
  return result;
}

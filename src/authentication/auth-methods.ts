import { activeFlow, authentication, steps, type Authentication } from '../browser/flows.js';
import { now } from '../http.js';
import type { Directory } from '../model.js';

export type Completed = Record<string, number>;

// Keep execution IDs and timestamps. Administrators can change a reference or its lifetime after login.
export function completed(state: Authentication, alias: string, providers: string[], prior: Completed = {}) {
  const result = { ...prior };
  const enabled = steps(activeFlow(state, alias), true);
  for (const provider of providers) {
    const matching = enabled.filter(({ step }) => step.providerId === provider);
    // An ambiguous step cannot establish which configured reference was used.
    if (matching.length === 1) result[matching[0]!.step.id] = now();
  }
  return result;
}

export async function methodReferences(dir: Directory, raw?: string | null) {
  const result: string[] = [];
  if (!raw) return result;
  const history: Completed = JSON.parse(raw);
  const state = await authentication(dir.db, dir.realm.id);
  const configs = new Map(state.configs.map((c) => [c.id, c.config]));
  const at = now();
  for (const flow of state.flows)
    for (const { step } of steps(flow)) {
      if (!Object.hasOwn(history, step.id) || !step.configId) continue;
      const config = configs.get(step.configId);
      const name = config?.['default.reference.value'];
      const maxAge = config?.['default.reference.maxAge'] ?? '0';
      if (!name || !/^[+]?\d+$/.test(maxAge)) continue;
      const seconds = Number(maxAge);
      if (seconds <= 2147483647 && history[step.id]! + seconds >= at) result.push(name);
    }
  return result;
}

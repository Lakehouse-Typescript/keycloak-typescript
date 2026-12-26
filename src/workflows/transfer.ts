import type { Data, Directory } from '../model.js';
import { fail, object, strings } from '../http.js';
import { saveWorkflow } from './admin.js';
import { kind, type Workflow } from './definition.js';

export const workflowProvider = 'org.keycloak.models.workflow.WorkflowProvider';
const stepProvider = 'org.keycloak.models.workflow.WorkflowStepProvider';
function config(input: Data) {
  const result: Record<string, string[]> = Object.create(null);
  for (const [key, value] of Object.entries(input))
    if (value != null) result[key] = Array.isArray(value) ? strings(value) : [String(value)];
  return result;
}
export function workflowComponent(w: Workflow, offline: boolean) {
  return {
    id: w.id,
    providerId: 'default',
    config: offline
      ? config({
          name: w.name,
          enabled: w.enabled,
          on: w.on,
          conditions: w.if,
          supports: kind(w) === 'client' ? 'CLIENTS' : 'USERS',
          'schedule.after': w.schedule?.after,
          'schedule.batch-size': w.schedule?.['batch-size'],
          ...w.concurrency,
        })
      : {},
    subComponents: {
      [stepProvider]: w.steps.map((s, i) => ({
        id: s.id,
        providerId: s.uses,
        config: offline ? config({ ...s.with, after: s.after, priority: i + 1 }) : {},
        subComponents: {},
      })),
    },
  };
}
function read(config: unknown) {
  const result: Data = Object.create(null);
  for (const [key, value] of Object.entries(object(config ?? {}))) {
    const values = strings(value);
    result[key] = values.length === 1 ? values[0] : values;
  }
  return result;
}
export async function restoreWorkflows(dir: Directory, components: Data[]) {
  for (const item of components) {
    if (item.providerId !== 'default') fail(400, 'Unsupported workflow provider');
    const settings = read(item.config);
    // Partial exports carry only provider IDs and no executable configuration.
    if (!Object.keys(settings).length) continue;
    if (settings.enabled != null && settings.enabled !== 'true' && settings.enabled !== 'false')
      fail(400, 'Invalid workflow enabled flag');
    const raw = object(item.subComponents ?? {})[stepProvider];
    if (!Array.isArray(raw)) fail(400, 'Expected workflow steps');
    const steps = raw
      .map((value, index) => {
        const step = object(value);
        const { priority, after, ...params } = read(step.config);
        const position = Number(priority ?? index + 1);
        if (!Number.isSafeInteger(position) || position < 1) fail(400, 'Invalid workflow step priority');
        return { uses: step.providerId, priority: position, after, with: params };
      })
      .sort((a, b) => a.priority - b.priority);
    await saveWorkflow(
      dir,
      {
        name: settings.name,
        on: settings.on,
        if: settings.conditions,
        ...(settings.enabled != null ? { enabled: settings.enabled === 'true' } : {}),
        ...(settings['schedule.after']
          ? { schedule: { after: settings['schedule.after'], 'batch-size': settings['schedule.batch-size'] } }
          : {}),
        concurrency: {
          'cancel-in-progress': settings['cancel-in-progress'],
          'restart-in-progress': settings['restart-in-progress'],
        },
        steps,
      },
      '',
    );
  }
}

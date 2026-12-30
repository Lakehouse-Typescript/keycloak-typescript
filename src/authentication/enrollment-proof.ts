import { AsyncLocalStorage } from 'node:async_hooks';
import type { ActionProof } from './action-age.js';
import { factorProof } from './credentials.js';
import type { DB } from '../database.js';
import { random } from '../http.js';

// A confirmed email authorizes just the requested enrollment in the current
// transaction. The handle is never an account credential or a sign-in proof.
const current = new AsyncLocalStorage<{ userId: string; action: string; handle: string }>();
export function withEmailEnrollment<T>(userId: string, action: string, work: (handle: string) => Promise<T>) {
  const handle = 'email:' + random();
  return current.run({ userId, action, handle }, () => work(handle));
}
export function enrollmentProof(
  db: DB,
  userId: string,
  credential: ActionProof,
  link: string | undefined,
  action: string,
) {
  if (typeof credential === 'string' && credential.startsWith('email:')) {
    const scope = current.getStore();
    return !link && scope?.handle === credential && scope.userId === userId && scope.action === action;
  }
  return factorProof(db, userId, credential, link, true);
}

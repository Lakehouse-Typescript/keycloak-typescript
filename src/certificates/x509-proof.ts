import { AsyncLocalStorage } from 'node:async_hooks';

// This scope exists only while processing a verified browser request. No
// certificate or reusable credential is inserted into the user's account.
interface Proof {
  userId: string;
  credential: string;
}
const current = new AsyncLocalStorage<Proof>();
export function withCertificateProof<T>(proof: Proof, work: () => Promise<T>) {
  return current.run({ userId: proof.userId, credential: proof.credential }, work);
}
export function currentCertificateProof(userId: string, credential: string) {
  const proof = current.getStore();
  return proof?.userId === userId && proof.credential === credential;
}

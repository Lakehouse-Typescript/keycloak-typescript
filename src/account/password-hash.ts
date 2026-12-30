import { hash, verify } from '@node-rs/argon2';
import { randomBytes, timingSafeEqual, pbkdf2 } from 'node:crypto';
import { promisify } from 'node:util';
import { fail, object, string } from '../http.js';
import type { Data } from '../model.js';

const derive = promisify(pbkdf2);
const pbkdf = {
  'pbkdf2-sha512': { digest: 'sha512', iterations: 210000, length: 64, order: 200 },
  'pbkdf2-sha256': { digest: 'sha256', iterations: 600000, length: 32, order: 100 },
  pbkdf2: { digest: 'sha1', iterations: 1300000, length: 64, order: -100 },
} as const;
type Pbkdf = keyof typeof pbkdf;
export type HashAlgorithm = 'argon2' | Pbkdf;
export interface HashPolicy {
  algorithm: HashAlgorithm;
  iterations: number;
}
const argon = { memoryCost: 7168, timeCost: 5, parallelism: 1, outputLen: 32 };
const maxPbkdfIterations = 10000000;
export const passwordProviders = {
  argon2: { order: 300 },
  ...Object.fromEntries(Object.entries(pbkdf).map(([name, { order }]) => [name, { order }])),
};
function isPbkdf(value: unknown): value is Pbkdf {
  return typeof value === 'string' && Object.hasOwn(pbkdf, value);
}
export function hashPolicy(algorithm: string, iterations = -1): HashPolicy {
  if (algorithm !== 'argon2' && !isPbkdf(algorithm)) fail(400, 'Unsupported password hashing provider');
  if (iterations === -1) iterations = algorithm === 'argon2' ? argon.timeCost : pbkdf[algorithm].iterations;
  return { algorithm, iterations: integer(iterations, 1, algorithm === 'argon2' ? 32 : maxPbkdfIterations) };
}
function encodePbkdf(algorithm: Pbkdf, iterations: number, salt: Buffer, derived: Buffer) {
  return ['', algorithm, iterations, salt.toString('base64'), derived.toString('base64')].join('$');
}
function base64(value: unknown) {
  const text = string(value, 'encoded credential', 1024);
  const bytes = Buffer.from(text, 'base64');
  if (
    !bytes.length ||
    (bytes.toString('base64') !== text && bytes.toString('base64').replace(/=+$/, '') !== text)
  )
    fail(400, 'Invalid credential encoding');
  return bytes;
}
export function integer(value: unknown, min: number, max: number) {
  if (typeof value !== 'number' && (typeof value !== 'string' || !/^\d+$/.test(value)))
    fail(400, 'Invalid credential parameters');
  const n = Number(value);
  if (!Number.isSafeInteger(n) || n < min || n > max) fail(400, 'Invalid credential parameters');
  return n;
}
export function importPassword(data: Data, secret: Data) {
  if (isPbkdf(data.algorithm)) {
    const iterations = integer(data.hashIterations, 1, maxPbkdfIterations);
    const salt = base64(secret.salt),
      derived = base64(secret.value);
    if (salt.length < 8 || salt.length > 64 || derived.length < 16 || derived.length > 128)
      fail(400, 'Invalid PBKDF2 credential');
    return encodePbkdf(data.algorithm, iterations, salt, derived);
  }
  const parameters = object(data.additionalParameters);
  const param = (name: string) => {
    const v = parameters[name];
    if (!Array.isArray(v) || v.length !== 1) fail(400, 'Invalid Argon2 parameters');
    return v[0];
  };
  if (data.algorithm !== 'argon2' || param('type') !== 'id' || param('version') !== '1.3')
    fail(400, 'Expected an Argon2id 1.3 password record');
  const parallel = integer(param('parallelism'), 1, 32);
  const memory = integer(param('memory'), 8 * parallel, 262144);
  const time = integer(data.hashIterations, 1, 32);
  const salt = base64(secret.salt),
    hash = base64(secret.value);
  if (salt.length < 8 || salt.length > 64 || integer(param('hashLength'), 16, 128) !== hash.length)
    fail(400, 'Invalid password credential');
  const raw = (v: Buffer) => v.toString('base64').replace(/=+$/, '');
  return '$argon2id$v=19$m=' + memory + ',t=' + time + ',p=' + parallel + '$' + raw(salt) + '$' + raw(hash);
}
interface Parsed {
  algorithm: HashAlgorithm;
  iterations: number;
  salt: Buffer;
  derived: Buffer;
  memory: number;
  parallelism: number;
}
function parse(encoded: string): Parsed {
  const parts = encoded.split('$');
  const algorithm = parts[1];
  if (parts[0] === '' && parts.length === 5 && isPbkdf(algorithm)) {
    return {
      algorithm,
      iterations: integer(parts[2], 1, maxPbkdfIterations),
      salt: base64(parts[3]),
      derived: base64(parts[4]),
      memory: 0,
      parallelism: 0,
    };
  }
  const match = /^\$argon2id\$v=19\$m=(\d+),t=(\d+),p=(\d+)\$([A-Za-z0-9+/]+)\$([A-Za-z0-9+/]+)$/.exec(
    encoded,
  );
  if (!match) fail(400, 'Unsupported password credential');
  const [, memory, time, parallel, salt, value] = match;
  return {
    algorithm: 'argon2',
    iterations: Number(time),
    memory: Number(memory),
    parallelism: Number(parallel),
    salt: base64(salt),
    derived: base64(value),
  };
}
export function passwordRecord(encoded: string) {
  const { algorithm, iterations, memory, parallelism, salt, derived } = parse(encoded);
  return {
    credentialData: JSON.stringify({
      hashIterations: iterations,
      algorithm,
      additionalParameters:
        algorithm === 'argon2'
          ? {
              memory: [String(memory)],
              parallelism: [String(parallelism)],
              hashLength: [String(derived.length)],
              type: ['id'],
              version: ['1.3'],
            }
          : {},
    }),
    secretData: JSON.stringify({
      value: derived.toString('base64'),
      salt: salt.toString('base64'),
      additionalParameters: {},
    }),
  };
}
export async function passwordHash(password: string, policy = hashPolicy('argon2'), previousMemory = 0) {
  const { algorithm, iterations } = policy;
  if (algorithm === 'argon2')
    return hash(password, {
      ...argon,
      timeCost: iterations,
      memoryCost: Math.max(previousMemory, argon.memoryCost),
    });
  const { digest, length } = pbkdf[algorithm];
  const salt = randomBytes(16);
  return encodePbkdf(algorithm, iterations, salt, await derive(password, salt, iterations, length, digest));
}
export async function verifyPassword(encoded: string, raw: string) {
  if (encoded.startsWith('$argon2id$')) return verify(encoded, raw);
  const { algorithm, salt, iterations, derived } = parse(encoded);
  if (algorithm === 'argon2') return false;
  const expected = await derive(raw, salt, iterations, derived.length, pbkdf[algorithm].digest);
  return timingSafeEqual(derived, expected);
}
export function passwordParameters(encoded: string, policy: HashPolicy) {
  const { algorithm, iterations, memory, parallelism, derived } = parse(encoded);
  const strength =
    algorithm === 'argon2'
      ? 'Argon2id-1.3[m=' + memory + ',t=' + iterations + ',p=' + parallelism + ']'
      : String(iterations);
  // Preserve the higher memory cost of records generated by previous releases.
  const refresh =
    algorithm !== policy.algorithm ||
    iterations !== policy.iterations ||
    (algorithm === 'argon2'
      ? memory < argon.memoryCost || parallelism !== argon.parallelism || derived.length !== argon.outputLen
      : derived.length !== pbkdf[algorithm].length);
  return { algorithm, strength, memory, refresh };
}

import { fail } from '../http.js';

// Guava's MURMUR128_MITZ_64 layout uses MurmurHash3 x64 with a zero seed.
const mask = (1n << 64n) - 1n;
const c1 = 0x87c37b91114253d5n,
  c2 = 0x4cf5ad432745937fn;
function rotate(x: bigint, n: bigint) {
  return ((x << n) & mask) | (x >> (64n - n));
}
function mix(x: bigint) {
  x = ((x ^ (x >> 33n)) * 0xff51afd7ed558ccdn) & mask;
  x = ((x ^ (x >> 33n)) * 0xc4ceb9fe1a85ec53n) & mask;
  return x ^ (x >> 33n);
}
function offsets(value: string) {
  const bytes = Buffer.from(value.toLowerCase());
  let a = 0n,
    b = 0n,
    i = 0;
  const first = (v: bigint) => (rotate((v * c1) & mask, 31n) * c2) & mask;
  const second = (v: bigint) => (rotate((v * c2) & mask, 33n) * c1) & mask;
  for (; i + 16 <= bytes.length; i += 16) {
    a = ((rotate(a ^ first(bytes.readBigUInt64LE(i)), 27n) + b) * 5n + 0x52dce729n) & mask;
    b = ((rotate(b ^ second(bytes.readBigUInt64LE(i + 8)), 31n) + a) * 5n + 0x38495ab5n) & mask;
  }
  if (i !== bytes.length) {
    const tail = Buffer.alloc(16);
    bytes.copy(tail, 0, i);
    a ^= first(tail.readBigUInt64LE(0));
    b ^= second(tail.readBigUInt64LE(8));
  }
  a ^= BigInt(bytes.length);
  b ^= BigInt(bytes.length);
  a = (a + b) & mask;
  b = (b + a) & mask;
  b = mix(b);
  a = (mix(a) + b) & mask;
  return [a, (b + a) & mask] as const;
}

export class PasswordBloom {
  private constructor(
    private data: Buffer,
    private probes: number,
  ) {}
  static read(bytes: Buffer) {
    if (bytes.length < 14 || bytes[0] !== 1 || !bytes[1] || bytes.readUInt32BE(2) * 8 !== bytes.length - 6)
      fail(400, 'Invalid Keycloak Bloom filter');
    return new PasswordBloom(bytes.subarray(6), bytes[1]);
  }
  static create(count: number, probability: number) {
    const n = Math.max(count, 1);
    const bits = Math.max(1, Math.floor((-n * Math.log(probability)) / (Math.LN2 * Math.LN2)));
    const probes = Math.max(1, Math.round((bits / n) * Math.LN2));
    if (probes > 255) fail(400, 'Invalid Bloom filter probability');
    return new PasswordBloom(Buffer.alloc(8 * Math.ceil(bits / 64)), probes);
  }
  check(value: string, insert = false) {
    const [start, step] = offsets(value);
    const size = BigInt(this.data.length) * 8n;
    for (let i = 0, index = start; i < this.probes; i++, index += step) {
      const bit = Number((index & 0x7fffffffffffffffn) % size);
      // Guava serializes each 64-bit word most significant byte first.
      const offset = Math.floor(bit / 64) * 8 + 7 - (Math.floor(bit / 8) % 8);
      const flag = 1 << (bit % 8);
      if (insert) this.data[offset] = this.data[offset]! | flag;
      else if (!(this.data[offset]! & flag)) return false;
    }
    return true;
  }
}

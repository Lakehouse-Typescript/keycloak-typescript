import { HttpError } from '../http.js';
import { lookup, lookupService } from 'node:dns/promises';
import { isIP, SocketAddress } from 'node:net';
import { domainToASCII } from 'node:url';

function address(value: string) {
  const raw = value.startsWith('[') && value.endsWith(']') ? value.slice(1, -1) : value;
  if (raw.includes('%')) return;
  if (isIP(raw) === 4) return value === raw ? raw : undefined;
  if (isIP(raw) !== 6) return;
  const ip = new SocketAddress({ address: raw, family: 'ipv6' }).address;
  return ip.startsWith('::ffff:') ? ip.slice(7) : ip;
}

function domain(value: string) {
  if (!value || /[\s\\/:@?#%*\[\]]/.test(value)) return;
  const ascii = domainToASCII(value).toLowerCase();
  if (!ascii || isIP(ascii) || ascii.length > 253) return;
  if (ascii.split('.').every((label) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))) return ascii;
}

// URI trust compares the configured names themselves. A shared IP does not make two sites equivalent.
export function trustedName(host: string, patterns: string[]) {
  const ip = address(host);
  if (ip) return patterns.some((p) => address(p) === ip);
  const name = domain(host);
  if (!name) return false;
  return patterns.some((pattern) => {
    const wildcard = pattern.startsWith('*.');
    const suffix = domain(wildcard ? pattern.slice(2) : pattern);
    return !!suffix && (name === suffix || (wildcard && name.endsWith('.' + suffix)));
  });
}

const systemResolver = {
  async forward(name: string) {
    const records = await lookup(name, { all: true, order: 'ipv4first' });
    return records.map((r) => r.address);
  },
  async reverse(ip: string) {
    return (await lookupService(ip, 0)).hostname;
  },
};

// A single registration can consult several policies. Share answers only within that request.
export class SourceHost {
  private readonly ip: string | undefined;
  private readonly answers = new Map<string, Promise<string[]>>();
  private reverseName?: Promise<string | undefined>;
  private deadline?: number;
  constructor(
    remote: string,
    private readonly resolver = systemResolver,
  ) {
    this.ip = address(remote);
  }
  // Bound the time spent waiting on the system resolver while a client write holds database locks.
  private async resolve<T>(query: () => Promise<T>) {
    const remaining = (this.deadline ??= performance.now() + 5000) - performance.now();
    const timeout = new HttpError(503, 'Host lookup timed out', 'temporarily_unavailable');
    if (remaining <= 0) throw timeout;
    let timer: NodeJS.Timeout | undefined;
    try {
      return await Promise.race([
        query().catch(() => undefined),
        new Promise<never>((_, reject) => {
          timer = setTimeout(() => reject(timeout), remaining);
        }),
      ]);
    } finally {
      clearTimeout(timer);
    }
  }
  private forward(name: string) {
    let result = this.answers.get(name);
    if (!result) {
      result = this.resolve(() => this.resolver.forward(name)).then((records) => records ?? []);
      this.answers.set(name, result);
    }
    return result;
  }
  private async confirmedName(ip: string) {
    const host = await this.resolve(() => this.resolver.reverse(ip));
    const name = host && domain(host);
    if (name && (await this.forward(name)).some((a) => address(a) === ip)) return name;
  }
  async matches(patterns: string[], registration = false) {
    const ip = this.ip;
    if (!ip || !patterns.length) return false;
    if (patterns.some((p) => address(p) === ip)) return true;
    const domains = patterns.filter((p) => p.startsWith('*.'));
    const local = registration && (ip.startsWith('127.') || ip === '::1');
    if (local && trustedName('localhost', patterns)) return true;
    for (const pattern of patterns) {
      const name = domain(pattern);
      if (!name) continue;
      const [first] = await this.forward(name);
      if (first && address(first) === ip) return true;
    }
    if (local) return false;
    const allowed = registration ? patterns : domains;
    if (!allowed.some((p) => domain(p.startsWith('*.') ? p.slice(2) : p))) return false;
    const name = await (this.reverseName ??= this.confirmedName(ip));
    return !!name && trustedName(name, allowed);
  }
}

import { BlockList, isIP } from 'node:net';
import type { FastifyRequest } from 'fastify';

export function addresses(values: readonly string[]) {
  const allowed = new BlockList();
  for (const value of values) {
    const [address, mask, ...rest] = value.trim().split('/');
    const family = address && isIP(address);
    if (!family || rest.length || (mask !== undefined && !/^\d{1,3}$/.test(mask)))
      throw Error('Use IP addresses or CIDR ranges for trusted proxies');
    const kind = family === 4 ? 'ipv4' : 'ipv6';
    if (mask === undefined) allowed.addAddress(address, kind);
    else allowed.addSubnet(address, Number(mask), kind);
  }
  return (address?: string) => !!address && allowed.check(address, isIP(address) === 6 ? 'ipv6' : 'ipv4');
}

const trusted = new WeakSet<FastifyRequest>();
export function proxyTrust(mode: 'forwarded' | 'xforwarded' | undefined, peers: readonly string[]) {
  if (mode !== undefined && mode !== 'forwarded' && mode !== 'xforwarded')
    throw Error('Choose forwarded or xforwarded for proxy headers');
  const allowed = addresses(peers);
  return (request: FastifyRequest) => {
    if (mode && allowed(request.socket.remoteAddress)) trusted.add(request);
  };
}

export function trustedProxy(request: FastifyRequest) {
  return trusted.has(request);
}

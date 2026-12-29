import { parseIp } from './ip.js';

/** The fields this library uses from a decoded @kldzj/proxy-protocol header. No Node.js types are required. */
export interface ProxyProtocolHeader {
  readonly version: 1 | 2;
  readonly command: 'proxy' | 'local';
  readonly family: 'ipv4' | 'ipv6' | 'unix' | 'unspec';
  readonly transport: 'tcp' | 'udp' | 'unspec';
  readonly source?: { readonly address: string; readonly port?: number } | { readonly path: string };
}

/**
 * The TCP source reported by a trusted PROXY protocol decoder, ready to pass as `{ peer }`.
 * Restrict senders at the decoder. If this returns null, handle the missing source before looking up
 * the visitor. The socket can still carry the load balancer's address, even in strict mode.
 */
export function proxyProtocolPeer(header: ProxyProtocolHeader | null | undefined): { readonly address: string } | null {
  try {
    if (header == null || !Object.hasOwn(header, 'source')) return null;
    const { version, command, family, transport } = header;
    if ((version !== 1 && version !== 2) || command !== 'proxy' || transport !== 'tcp') return null;
    if (family !== 'ipv4' && family !== 'ipv6') return null;
    const source = header.source;
    if (!source || !('address' in source) || !Object.hasOwn(source, 'address')) return null;
    const address = source.address;
    const ip = parseIp(address, 'address');
    if (!ip.ok || ip.text === '0.0.0.0' || ip.text === '::') return null;
    // A v1 line can mix families. For v2 check the original spelling, since mapped IPv6 normalises to IPv4.
    if (version === 2 && address.includes(':') !== (family === 'ipv6')) return null;
    return Object.freeze({ address: ip.text });
  } catch {
    return null;
  }
}

// Reading a request: which of the supported shapes it is, one header's value with that shape's semantics, and the
// peer, resolved into one of four states. Raw text only: addresses are parsed elsewhere.

import { firstPeer, rememberPeer } from './internal/registry.js';

/** A Node.js request (IncomingMessage, Express, Koa, Fastify's .raw, a Pages API route), a Fetch request, or Headers. */
export type RequestLike =
  | {
      readonly headers: Readonly<Record<string, string | readonly string[] | undefined>>;
      readonly socket?: SocketLike | null;
    }
  | { readonly headers: { get(name: string): string | null } }
  | { get(name: string): string | null };

/** The node:net Socket fields this library reads. An open Unix socket has no remote address and no local port. */
export interface SocketLike {
  readonly remoteAddress?: string | undefined;
  readonly localPort?: number | undefined;
  readonly destroyed?: boolean;
}

/** Objects only, so passing a header string as the peer is a type error. */
export type PeerLike =
  | { readonly address?: string } // Bun server.requestIP(req), Hono getConnInfo(c).remote, proxyProtocolPeer(header)
  | SocketLike // a node:net Socket
  | { readonly transport: string; readonly hostname?: string }; // Deno info.remoteAddr ('tcp' or 'unix'); Hono on Deno

/**
 * Without a `peer` key, a Node.js request's socket is read, and a Fetch request or Headers has no peer. A `peer` of
 * null, undefined or an object without an address counts as lost, unless it is a Unix socket.
 */
export interface PeerOption {
  peer?: PeerLike | null | undefined;
}

/** Which form a request was read in, in the order they are detected. */
export type RequestShape = 'node' | 'fetch' | 'headers';

/**
 * The request's peer, the address that connected to the app. `none` means the runtime has none, which only a Fetch
 * request or Headers without a `peer` key says. `unix` is a Unix socket; a Node.js request read on one stays Unix after
 * the socket closes. `lost` is every other absence, such as a client that reset. Its `socket` is false only for null,
 * undefined, or an object without an address, `transport`, `destroyed` or `localPort`, such as Bun's requestIP() or
 * Hono's getConnInfo() without an address. Under `at: 'unix'`, a lost peer passes as the socket only when `socket` is
 * false. `address` is the raw text, zone included.
 */
export type Peer =
  | { readonly state: 'none' }
  | { readonly state: 'unix' }
  | { readonly state: 'lost'; readonly socket: boolean }
  | { readonly state: 'address'; readonly address: string };

export interface ReadRequest {
  readonly shape: RequestShape;
  /**
   * The first reading of header `name` (lower case), or undefined when it is absent. Lines kept apart (a `string[]` in a
   * Node.js record) are joined with `', '`, as Node.js and `Headers.get()` join duplicate lines themselves.
   */
  header(name: string): string | undefined;
  /**
   * The peer, resolved on the first call; read it before the first `await`, as a reset client loses its address. A
   * Node.js request's first reading of its own socket stands for every later reader.
   */
  peer(): Peer;
}

type Getter = (name: string) => unknown;

const NONE: Peer = Object.freeze({ state: 'none' });
const UNIX: Peer = Object.freeze({ state: 'unix' });
const LOST: Peer = Object.freeze({ state: 'lost', socket: false });
const LOST_SOCKET: Peer = Object.freeze({ state: 'lost', socket: true });

const { hasOwn } = Object;
const { apply } = Reflect;

/** `object[key]`, or undefined when reading it throws (a getter or a Proxy trap). */
function property(object: object, key: string): unknown {
  try {
    return (object as Record<string, unknown>)[key];
  } catch {
    return undefined;
  }
}

function isObject(value: unknown): value is object {
  return typeof value === 'object' && value !== null;
}

/** A Node.js header value: a string, or lines joined with ', ' (an entry that isn't a string still leaves its comma). */
function nodeValue(value: unknown): string | undefined {
  if (typeof value === 'string') return value;
  if (!Array.isArray(value)) return undefined;
  if (value.length === 0) return undefined;
  let joined = '';
  for (let i = 0; i < value.length; i++) {
    const line: unknown = value[i];
    joined += (i === 0 ? '' : ', ') + (typeof line === 'string' ? line : '');
  }
  return joined;
}

/** A value from a `get()`: a string, or nothing. */
function gotten(target: object, get: Getter, name: string): string | undefined {
  try {
    const value: unknown = apply(get, target, [name]);
    return typeof value === 'string' ? value : undefined;
  } catch {
    return undefined;
  }
}

/** The first non-empty string among a peer's `address`, `remoteAddress` and `hostname`, in that order. */
function addressOf(peer: object): string | undefined {
  for (const key of ['address', 'remoteAddress', 'hostname']) {
    const value = (peer as Record<string, unknown>)[key];
    if (typeof value === 'string' && value !== '') return value;
  }
  return undefined;
}

/**
 * A peer's state. An address string wins, then Deno's `transport`. A Node.js socket is told by its boolean `destroyed`.
 * Open, without a remote address or a local port, it is a Unix socket if it has the `remoteAddress` property, as the
 * sockets of node:net, node:tls, HTTP/2's compatibility layer and Bun's and Deno's node:http do. A stream handed to
 * node:http with emit('connection') lacks it and might carry TCP. node:https and node:http2 wrap such a stream in a
 * socket that has it, and nothing public tells that socket from a pipe. A closed socket can't be told from a TCP one
 * that reset, so it is lost. Null, undefined and an object with no address, string `transport`, boolean `destroyed` or
 * numeric `localPort` are lost without a socket. Anything else without an address is a lost socket.
 */
export function peerState(peer: unknown): Peer {
  if (!isObject(peer)) return peer === null || peer === undefined ? LOST : LOST_SOCKET;
  try {
    const address = addressOf(peer);
    if (address !== undefined) return Object.freeze({ state: 'address', address });
    const { transport } = peer as { transport?: unknown };
    if (typeof transport === 'string') return transport === 'unix' ? UNIX : LOST_SOCKET;
    const { destroyed, localPort } = peer as SocketLike;
    // a pipe shows no port, though Node.js can show a bound one's path as its localAddress
    const tcp = typeof localPort === 'number';
    if (destroyed === false && !tcp && 'remoteAddress' in peer) return UNIX;
    return typeof destroyed === 'boolean' || tcp ? LOST_SOCKET : LOST;
  } catch {
    // A failed address lookup cannot establish that the connection is Unix.
    return LOST_SOCKET;
  }
}

/** Whether `value` is a peer this library remembers for a request, in any copy: Unix, a lost socket or an address. */
function isRemembered(value: unknown): value is Peer {
  if (!isObject(value)) return false;
  const state = property(value, 'state');
  if (state === 'unix') return true;
  if (state === 'lost') return property(value, 'socket') === true;
  if (state !== 'address') return false;
  const address = property(value, 'address');
  return typeof address === 'string' && address !== '';
}

/**
 * How `request` is read, or undefined when it is none of the supported shapes. Detection order: a `headers` record
 * without a `get` function (Node.js; Express and Koa requests also have a `get()`, which is why this comes first), then
 * `headers.get` (a Fetch request), then `get` (Headers). `options.peer`, when the key is present, replaces the socket.
 * Never throws, whatever the objects' getters do.
 */
export function readRequest(request: unknown, options?: unknown): ReadRequest | undefined {
  if (!isObject(request) && typeof request !== 'function') return undefined;
  const headers = property(request, 'headers');
  let shape: RequestShape;
  let header: (name: string) => string | undefined;
  const headerGet = isObject(headers) ? property(headers, 'get') : undefined;
  if (isObject(headers) && typeof headerGet !== 'function') {
    shape = 'node';
    header = (name) => {
      try {
        if (!hasOwn(headers, name)) return undefined;
        return nodeValue(name === 'get' ? headerGet : (headers as Record<string, unknown>)[name]);
      } catch {
        return undefined;
      }
    };
  } else if (isObject(headers)) {
    shape = 'fetch';
    header = (name) => gotten(headers, headerGet as Getter, name);
  } else {
    const get = property(request, 'get');
    if (typeof get !== 'function') return undefined;
    shape = 'headers';
    header = (name) => gotten(request, get as Getter, name);
  }

  let values: Map<string, string | undefined> | undefined;
  let peer: Peer | undefined;
  const resolve = (): Peer => {
    try {
      if (isObject(options) && hasOwn(options, 'peer')) return peerState((options as PeerOption).peer);
    } catch {
      // An unreadable override cannot identify a Unix socket or give way to the request's own socket.
      return LOST_SOCKET;
    }
    if (shape !== 'node') return NONE;
    // a request keeps its connection, so its first reading stands, as Node.js keeps a TCP address it read
    const first = firstPeer(request);
    if (isRemembered(first)) return first;
    // Node.js and Bun always attach a socket: a request without one, or with one that shows nothing, isn't Unix
    const state = peerState(property(request, 'socket'));
    const read = state.state === 'lost' ? LOST_SOCKET : state;
    // a value this copy doesn't know, perhaps a later version's, stays for the copy that wrote it
    if (first === undefined) rememberPeer(request, read);
    return read;
  };
  return Object.freeze({
    shape,
    header(name: string) {
      values ??= new Map();
      if (values.has(name)) return values.get(name);
      const value = header(name);
      values.set(name, value);
      return value;
    },
    peer: () => (peer ??= resolve()),
  });
}

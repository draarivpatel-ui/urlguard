/** Node.js DNS adapter using node:dns/promises. Import only in Node runtimes. */
export declare function nodeResolve(hostname: string): Promise<string[]>;
export default nodeResolve;

/** PEM trust material accepted by node:tls. */
export type PinnedCa = string | Uint8Array | readonly (string | Uint8Array)[];

type PinnedStringList = readonly string[] | ReadonlySet<string> | string;

interface PinnedHostPolicy {
  readonly allow?: PinnedStringList;
  readonly deny?: PinnedStringList;
  readonly allowPublicSuffix?: boolean;
}

/**
 * URL and DNS policy for the pinned transport. This mirrors ValidateOptions
 * without a cross-module import so the ESM and CommonJS declaration files can stay identical.
 */
export interface PinnedFetchOptions {
  readonly allowedSchemes?: readonly string[];
  readonly allowUserinfo?: boolean;
  readonly allowedPorts?: readonly number[] | 'default-only' | 'any';
  readonly hostPolicy?: PinnedHostPolicy;
  readonly allowSingleLabelHostnames?: boolean;
  /** Explicitly permit loopback for tests and trusted local services. Other private ranges stay refused. */
  readonly allowLoopback?: boolean;
  readonly dns?: ((hostname: string) => Promise<readonly (string | { address: string; family?: number })[]>) | false;
  readonly checkRebinding?: boolean;
  readonly rebindDelayMs?: number;
  readonly maxInputLength?: number;
  readonly idna?: 'ascii-only' | 'allow-unicode';
  readonly denyCidrs?: PinnedStringList;
  readonly allowCidrs?: PinnedStringList;
  readonly maxRedirects?: number;
  /** Total limit in milliseconds across DNS, connection, TLS, upload, response and redirects. Default 10000. */
  readonly timeoutMs?: number;
  /** Decoded response body limit in bytes. Default 1048576. */
  readonly maxBodyBytes?: number;
  /** Trusted roots for private test or company certificate authorities, with Node.js CA semantics. Certificate checks stay on. */
  readonly ca?: PinnedCa;
  /** Extra header names removed before a cross-origin redirect. */
  readonly sensitiveHeaders?: PinnedStringList;
}

export interface PinnedResponse extends Response {
  readonly url: string;
  /** Remote address of the socket that answered, after family selection by Node. */
  readonly pinnedIp: string;
  /** Redirect source URLs in follow order. */
  readonly redirects: readonly string[];
}

/**
 * Create a fetch-shaped Node transport that connects only to checked addresses.
 * Available only through @aarivbuildz/urlguard/runtime/node so edge runtimes never load node:http.
 */
export declare function createPinnedFetch(
  options?: PinnedFetchOptions
): (input: string | Request | { url: string }, init?: RequestInit) => Promise<PinnedResponse>;

// ADR-0003: single choke point for DAST target authorization. Default-deny, fail-closed.

export interface AllowlistConfig {
  /** Exact host:port entries. No wildcards, no subdomain matching. */
  hosts: string[];
  allow_non_local: boolean;
  reason: string | null;
  /** ISO date/time; the non-local allowance is only valid strictly before this. */
  expires: string | null;
}

/** Branded string: only `assertAllowedTarget` can mint one. */
export type AllowedUrl = string & { readonly __brand: 'AllowedUrl' };

export class AllowlistViolationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'AllowlistViolationError';
  }
}

const LOCAL_HOSTNAMES = new Set(['localhost', '127.0.0.1', '::1']);

/**
 * Authorize a target URL against the allowlist. Returns a branded AllowedUrl or throws.
 *
 * Rules (ADR-0003):
 *  - only http(s);
 *  - host:port must match an allowlist entry exactly;
 *  - local hosts (localhost/127.0.0.1/::1) are always allowed, ignoring expires;
 *  - non-local requires allow_non_local + reason + a future expires (all fail-closed).
 */
export function assertAllowedTarget(
  rawUrl: string,
  config: AllowlistConfig,
  now: Date,
): AllowedUrl {
  let url: URL;
  try {
    url = new URL(rawUrl);
  } catch {
    throw new AllowlistViolationError(`invalid URL: ${rawUrl}`);
  }

  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new AllowlistViolationError(`scheme not allowed: ${url.protocol} (${rawUrl})`);
  }

  // WHATWG URL drops the scheme's default port from url.host (443 for https, 80 for
  // http); re-attach it so comparison is always against an explicit host:port.
  const defaultPort = url.protocol === 'https:' ? '443' : '80';
  const hostKey = url.port !== '' ? url.host : `${url.host}:${defaultPort}`;
  if (!config.hosts.includes(hostKey)) {
    throw new AllowlistViolationError(`target not in allowlist: ${hostKey}`);
  }

  // url.hostname keeps brackets on IPv6 literals (e.g. "[::1]"); strip them to compare.
  const hostname = url.hostname.replace(/^\[(.*)\]$/, '$1');
  const isLocal = LOCAL_HOSTNAMES.has(hostname);
  if (isLocal) {
    return rawUrl as AllowedUrl;
  }

  if (!config.allow_non_local) {
    throw new AllowlistViolationError(`non-local target requires allow_non_local: ${url.host}`);
  }
  if (!config.reason || config.reason.trim().length === 0) {
    throw new AllowlistViolationError(`non-local target requires a reason: ${url.host}`);
  }
  if (!config.expires) {
    throw new AllowlistViolationError(`non-local target requires an expiry: ${url.host}`);
  }
  const expiresAt = new Date(config.expires);
  if (Number.isNaN(expiresAt.getTime())) {
    throw new AllowlistViolationError(`non-local target has an invalid expiry: ${config.expires}`);
  }
  if (expiresAt.getTime() <= now.getTime()) {
    throw new AllowlistViolationError(`non-local allowance expired on ${config.expires}`);
  }

  return rawUrl as AllowedUrl;
}

// ADR-0003 §7 (ZAP): "ZAP: context の include/exclude を allowlist から機械生成し、allowlist 外ホストは
// spider/scan 対象から除外する。" This derives that context mechanically from the authorized
// host:port list so a ZAP session can only ever spider/scan allowlisted targets — fail-closed:
// anything not explicitly included is excluded, including when the list is empty.

export interface ZapContext {
  contextName: string;
  /** One positive regex per allowlisted host:port — a node is in-context only if it matches one. */
  include: string[];
  /**
   * A single negative-lookahead catch-all that excludes every URL NOT matching an include. ZAP
   * keeps a node in context only when it matches an include AND no exclude, so this makes the
   * allowlist authoritative: an empty allowlist excludes everything (`.*`).
   */
  exclude: string[];
}

/** Escape a host:port literal for safe embedding in a RegExp source. */
function escapeRegex(literal: string): string {
  return literal.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/**
 * Build ZAP context include/exclude regexes from the allowlist host:port entries. Each include
 * matches `http(s)://<host:port>` with any path; the lone exclude drops everything else.
 */
export function deriveZapContext(hosts: string[], contextName = 'secscan'): ZapContext {
  const include = hosts.map((h) => `^https?://${escapeRegex(h)}(/.*)?$`);
  const exclude =
    hosts.length > 0
      ? [`^(?!https?://(?:${hosts.map(escapeRegex).join('|')})(/.*)?$).*$`]
      : ['^.*$'];
  return { contextName, include, exclude };
}

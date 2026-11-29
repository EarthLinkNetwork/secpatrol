// Shared helpers for scanner adapters.
import { createHash } from 'node:crypto';

/** Collapse whitespace and trim, then sha256 — used for ADR-0004 stableId rule (c). */
export function normalizedTextHash(text: string): string {
  const normalized = text.replace(/\s+/g, ' ').trim();
  return createHash('sha256').update(normalized).digest('hex').slice(0, 16);
}

/** Last path segment of an advisory URL, e.g. ".../advisories/GHSA-x" -> "GHSA-x". */
export function lastUrlSegment(url: string): string {
  const parts = url.split('/').filter((p) => p.length > 0);
  return parts[parts.length - 1] ?? url;
}

/** Strip a single leading slash so "/main.tf" -> "main.tf". */
export function stripLeadingSlash(path: string): string {
  return path.replace(/^\/+/, '');
}

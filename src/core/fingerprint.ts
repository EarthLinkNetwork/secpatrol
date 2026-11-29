// ADR-0004: stable finding fingerprint and DAST URL normalization.
import { createHash } from 'node:crypto';

export interface FingerprintInput {
  scanner: string;
  ruleId: string;
  /** Repo-relative path, or a normalized URL for DAST findings. Never a line number. */
  path: string;
  /** Line-independent stable identifier (tool-native fp, package@vulnId, or text hash). */
  stableId: string;
}

/**
 * sha256 over an unambiguously delimited encoding of the four components,
 * truncated to the first 16 bytes (32 lowercase hex chars).
 *
 * JSON-array encoding avoids naive-concatenation collisions: {scanner:'a',ruleId:'bc'}
 * and {scanner:'ab',ruleId:'c'} serialize to different strings. Line numbers are
 * deliberately excluded so a finding keeps its identity when it moves within a file.
 */
export function computeFingerprint(input: FingerprintInput): string {
  const encoded = JSON.stringify([input.scanner, input.ruleId, input.path, input.stableId]);
  return createHash('sha256').update(encoded).digest('hex').slice(0, 32);
}

/**
 * Normalize a URL into a dedup key: scheme + host(:port) + path + sorted query KEY
 * names only. Query values and the fragment are dropped so that reflected payloads
 * (e.g. ?name=<script>) collapse onto the same logical endpoint.
 */
export function normalizeUrlForKey(raw: string): string {
  const u = new URL(raw);
  const keys = [...new Set([...u.searchParams.keys()])].sort();
  const query = keys.length > 0 ? `?${keys.join('&')}` : '';
  return `${u.protocol}//${u.host}${u.pathname}${query}`;
}

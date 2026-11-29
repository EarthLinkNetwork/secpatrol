// ADR-0006: secret redaction. Mask = first4…sha256first8hex, applied before storage.
import { createHash } from 'node:crypto';

/**
 * Scanners whose raw output may carry plaintext secrets and must be redacted on ingest.
 * gitleaks: Secret/Match/Line masked here; checkov: the secret-bearing code_block is
 * dropped entirely in its adapter (there is nothing to mask — the snippet has no value
 * in stored artifacts).
 */
export const REDACTED_SCANNERS = ['gitleaks', 'checkov'] as const;

const ELLIPSIS = '…';

/**
 * Mask a secret as `<first 4 chars>…<sha256 first 8 hex>`.
 * Deterministic (correlatable across runs) and never contains the plaintext.
 */
export function redactSecret(secret: string): string {
  const digest = createHash('sha256').update(secret).digest('hex').slice(0, 8);
  return `${secret.slice(0, 4)}${ELLIPSIS}${digest}`;
}

/**
 * Redact a single gitleaks finding object: mask Secret/Match/Line (the secret-bearing
 * fields) while preserving RuleID/File/StartLine for traceability. Pure; returns a copy.
 */
export function redactGitleaksRaw(leak: Record<string, unknown>): Record<string, unknown> {
  const out = { ...leak };
  const secret = typeof leak.Secret === 'string' ? leak.Secret : null;
  if (!secret) return out;

  const masked = redactSecret(secret);
  out.Secret = masked;
  if (typeof leak.Match === 'string') out.Match = leak.Match.split(secret).join(masked);
  if (typeof leak.Line === 'string') out.Line = leak.Line.split(secret).join(masked);
  return out;
}

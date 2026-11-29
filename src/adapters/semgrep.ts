// Semgrep JSON adapter. severity: ERROR→high, WARNING→medium, INFO→info/low.
import { buildFinding, normalizeSeverity, type Finding } from '../core/finding.js';
import { normalizedTextHash } from './util.js';

const PLACEHOLDER = 'requires login';

interface SemgrepResult {
  check_id: string;
  path: string;
  start: { line: number; col: number };
  extra: {
    message?: string;
    severity?: string;
    fingerprint?: string;
    lines?: string;
  };
}

/**
 * ADR-0004 stableId for Semgrep:
 *  (a) tool-native fingerprint when present,
 *  (c) normalized-line-text hash otherwise.
 * Semgrep CE without login masks BOTH fields as "requires login"; in that degenerate
 * case we disambiguate by (check_id, line, col), which is unique per result. This is a
 * documented, accepted loss of move-stability for CE-without-login scans (ADR-0004).
 */
function semgrepStableId(r: SemgrepResult): string {
  const fp = r.extra.fingerprint;
  if (fp && fp !== PLACEHOLDER) return `fp:${fp}`;
  const lines = r.extra.lines;
  if (lines && lines !== PLACEHOLDER) return `norm:${normalizedTextHash(lines)}`;
  return `loc:${r.start.line}:${r.start.col}`;
}

export function parse(raw: string): Finding[] {
  const data = JSON.parse(raw) as { results?: SemgrepResult[] };
  const results = data.results ?? [];
  return results.map((r) => {
    const severity = normalizeSeverity(r.extra.severity, 'low');
    // ADR-0006: semgrep's `extra.lines` carries the raw matched source text, which
    // for a secret-detection rule IS the plaintext secret. stableId is computed from it ABOVE
    // (semgrepStableId → hashed), so the plaintext is never needed downstream. Allowlist only
    // known-safe identifying fields into the stored raw — never spread the result object, so
    // `extra.lines` (and any future source-bearing field) can never leak into an artifact.
    const rawSafe = {
      check_id: r.check_id,
      path: r.path,
      start: r.start,
      extra: {
        message: r.extra.message,
        severity: r.extra.severity,
        fingerprint: r.extra.fingerprint,
      },
    };
    return buildFinding({
      scanner: 'semgrep',
      ruleId: r.check_id,
      title: r.extra.message?.trim() || r.check_id,
      severity,
      message: r.extra.message?.trim() || r.check_id,
      fpPath: r.path,
      stableId: semgrepStableId(r),
      location: { path: r.path, line: r.start.line },
      raw: rawSafe,
    });
  });
}

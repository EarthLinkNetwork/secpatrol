// Collapse findings sharing a fingerprint (ADR-0004). Fingerprint already encodes
// scanner+ruleId+path+stableId, so a collision is a genuine duplicate of the same issue.
import type { Finding } from './finding.js';

/**
 * Deduplicate by fingerprint. Keeps the first occurrence but unions its `notes`
 * with any later duplicate's notes so no annotation is lost. Input order of the
 * first occurrences is preserved.
 */
export function dedup(findings: Finding[]): Finding[] {
  const byFp = new Map<string, Finding>();
  for (const f of findings) {
    const existing = byFp.get(f.fingerprint);
    if (existing === undefined) {
      byFp.set(f.fingerprint, f);
      continue;
    }
    const mergedNotes = unionNotes(existing.notes, f.notes);
    if (mergedNotes !== undefined) existing.notes = mergedNotes;
  }
  return [...byFp.values()];
}

function unionNotes(a: string[] | undefined, b: string[] | undefined): string[] | undefined {
  if (a === undefined && b === undefined) return undefined;
  const set = new Set<string>([...(a ?? []), ...(b ?? [])]);
  return [...set];
}

// Diff current findings against prior state + ignore rules (ADR-0004 §3).
// Only genuinely-new, non-ignored findings drive the exit-1 signal (SDD §4).
import type { Finding } from './finding.js';
import type { IgnorePredicate } from './ignore.js';
import type { ScanState } from './state.js';

export type DiffState = 'new' | 'continuing' | 'ignored' | 'resolved';

export interface ResolvedFinding {
  fingerprint: string;
  severity: string;
  firstSeen: string;
  lastSeen: string;
}

export interface DiffResult {
  /** Current findings, each annotated with its diffState (new/continuing/ignored). */
  findings: Finding[];
  /** Fingerprints present in prior state but absent now. */
  resolved: ResolvedFinding[];
  counts: Record<DiffState, number>;
  /** True iff at least one finding is diffState === 'new' (exit 1 trigger). */
  hasNew: boolean;
}

/**
 * Classify each current finding and compute resolved entries.
 * Precedence per finding: ignored > continuing (in prior state) > new.
 *
 * `resolvable` limits which ABSENT prior entries may be reported
 * resolved — entries whose scanner failed/skipped this run must not resolve. It applies only to
 * the resolved computation: a prior entry re-detected this run is 'continuing' regardless, so
 * suppressing its resolution never reclassifies it as 'new'.
 */
export function diffFindings(
  current: Finding[],
  prev: ScanState,
  isIgnored: IgnorePredicate,
  _now: Date,
  resolvable: (fingerprint: string) => boolean = () => true,
): DiffResult {
  const counts: Record<DiffState, number> = { new: 0, continuing: 0, ignored: 0, resolved: 0 };
  const currentFps = new Set<string>();
  const findings = current.map((f) => {
    currentFps.add(f.fingerprint);
    let state: Exclude<DiffState, 'resolved'>;
    if (isIgnored(f)) {
      state = 'ignored';
    } else if (prev.findings[f.fingerprint] !== undefined) {
      state = 'continuing';
    } else {
      state = 'new';
    }
    counts[state] += 1;
    return { ...f, diffState: state };
  });

  const resolved: ResolvedFinding[] = [];
  for (const [fp, entry] of Object.entries(prev.findings)) {
    if (!currentFps.has(fp) && resolvable(fp)) {
      resolved.push({
        fingerprint: fp,
        severity: entry.severity,
        firstSeen: entry.firstSeen,
        lastSeen: entry.lastSeen,
      });
    }
  }
  counts.resolved = resolved.length;

  return { findings, resolved, counts, hasNew: counts.new > 0 };
}

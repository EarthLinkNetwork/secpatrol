// Diff current findings against prior state + ignore rules (ADR-0004 §3).
// Only genuinely-new, non-ignored findings drive the exit-1 signal (SDD §4).
import type { Finding } from './finding.js';
import type { IgnorePredicate } from './ignore.js';
import type { ScanState } from './state.js';

export type DiffState = 'new' | 'continuing' | 'ignored' | 'excluded' | 'resolved';

/**
 * The counts as stored in report.json and run records. `excluded` is optional because reports and
 * records written before exclude_paths (ADR-0011) do not have it (read as 0).
 */
export type DiffCounts = Record<Exclude<DiffState, 'excluded'>, number> & { excluded?: number };

/**
 * The one place that decides whether a finding's diffState is an open hole (ADR-0011, work scope 1).
 * `new`, `continuing` and a missing state (a finding not yet classified) are holes; `ignored`,
 * `excluded` and `resolved` are not. Callers must not test `!== 'ignored'`: a new state would then
 * silently count as a hole.
 */
export function isOpenHole(diffState: string | undefined): boolean {
  return diffState === undefined || diffState === 'new' || diffState === 'continuing';
}

export interface ResolvedFinding {
  fingerprint: string;
  severity: string;
  firstSeen: string;
  lastSeen: string;
}

/** exclude_paths predicate (ADR-0011): true when the finding sits in an excluded place. */
export type ExcludePredicate = (f: Finding) => boolean;

export interface DiffResult {
  /** Current findings, each annotated with its diffState (new/continuing/ignored/excluded). */
  findings: Finding[];
  /** Fingerprints present in prior state but absent now. */
  resolved: ResolvedFinding[];
  counts: Record<DiffState, number>;
  /** True iff at least one finding is diffState === 'new' (exit 1 trigger). */
  hasNew: boolean;
}

/**
 * Classify each current finding and compute resolved entries.
 * Precedence per finding: excluded > ignored > continuing (in prior state) > new.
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
  isExcluded: ExcludePredicate = () => false,
): DiffResult {
  const counts: Record<DiffState, number> = { new: 0, continuing: 0, ignored: 0, excluded: 0, resolved: 0 };
  const currentFps = new Set<string>();
  const findings = current.map((f) => {
    currentFps.add(f.fingerprint);
    let state: Exclude<DiffState, 'resolved'>;
    if (isExcluded(f)) {
      state = 'excluded';
    } else if (isIgnored(f)) {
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

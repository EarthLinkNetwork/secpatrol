// SDD §6: priority score and banding.
import type { Finding, Severity } from './finding.js';

const BASE: Record<Severity, number> = {
  critical: 8,
  high: 6,
  medium: 4,
  low: 2,
  info: 0,
};

/** priority = base(severity) + KEV(+3) + EPSS(≥0.5:+2, ≥0.1:+1) + externallyReachable(+2). */
export function computePriority(f: Pick<Finding, 'severity' | 'kev' | 'epss' | 'externallyReachable'>): number {
  let score = BASE[f.severity];
  if (f.kev) score += 3;
  if (typeof f.epss === 'number') {
    if (f.epss >= 0.5) score += 2;
    else if (f.epss >= 0.1) score += 1;
  }
  if (f.externallyReachable) score += 2;
  return score;
}

export type PriorityBand = 'P1' | 'P2' | 'P3' | 'P4';

/** P1 ≥ 10, P2 ≥ 7, P3 ≥ 4, else P4. */
export function priorityBand(score: number): PriorityBand {
  if (score >= 10) return 'P1';
  if (score >= 7) return 'P2';
  if (score >= 4) return 'P3';
  return 'P4';
}

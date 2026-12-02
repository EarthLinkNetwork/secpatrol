// Normalized finding model (SDD §5, ADR-0004 fingerprint).
import { computeFingerprint } from './fingerprint.js';
import { computePriority } from './priority.js';

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export interface Finding {
  fingerprint: string;
  scanner: string;
  ruleId: string;
  title: string;
  severity: Severity;
  priority: number;
  location: { path?: string; line?: number; url?: string };
  package?: { name: string; version: string; vulnId: string };
  kev: boolean;
  epss?: number;
  externallyReachable?: boolean;
  message: string;
  raw: unknown;
  /** service×region partial-scan carry-forward unit (prowler); absent for repo scanners. */
  scope?: string;
  diffState?: 'new' | 'resolved' | 'continuing' | 'ignored' | 'excluded';
  notes?: string[];
  // ADR-0008: set in report.json after the baseline is classified (absent in older reports).
  /** First time this fingerprint was seen (the saved baseline's value, ISO). */
  firstSeen?: string;
  /** Indexes of the active acceptance rules that hit it (accepted findings only). */
  acceptedBy?: number[];
  /** The linked fix task (ADR-0007). `stalled` is set only for holes (never for accepted findings). */
  remediation?: { task: string; since: string; due?: string; stalled: boolean };
}

export interface BuildFindingInput {
  scanner: string;
  ruleId: string;
  title: string;
  severity: Severity;
  message: string;
  /** Path component fed into the fingerprint (repo-relative path or normalized URL). */
  fpPath: string;
  /** Line-independent stable identifier (ADR-0004 stableId). */
  stableId: string;
  // Adapters may pass explicit `undefined` for absent fields; buildFinding strips them.
  location: { path?: string | undefined; line?: number | undefined; url?: string | undefined };
  package?: { name: string; version: string; vulnId: string };
  kev?: boolean;
  epss?: number;
  externallyReachable?: boolean;
  raw: unknown;
  scope?: string;
  notes?: string[];
}

/** Build a fully-formed Finding: fills fingerprint (ADR-0004) and priority (SDD §6). */
export function buildFinding(input: BuildFindingInput): Finding {
  const fingerprint = computeFingerprint({
    scanner: input.scanner,
    ruleId: input.ruleId,
    path: input.fpPath,
    stableId: input.stableId,
  });
  // exactOptionalPropertyTypes: assign optional keys only when defined.
  const location: Finding['location'] = {};
  if (input.location.path !== undefined) location.path = input.location.path;
  if (input.location.line !== undefined) location.line = input.location.line;
  if (input.location.url !== undefined) location.url = input.location.url;

  const finding: Finding = {
    fingerprint,
    scanner: input.scanner,
    ruleId: input.ruleId,
    title: input.title,
    severity: input.severity,
    priority: 0,
    location,
    kev: input.kev ?? false,
    message: input.message,
    raw: input.raw,
  };
  if (input.package !== undefined) finding.package = input.package;
  if (input.epss !== undefined) finding.epss = input.epss;
  if (input.externallyReachable !== undefined) finding.externallyReachable = input.externallyReachable;
  if (input.scope !== undefined) finding.scope = input.scope;
  if (input.notes !== undefined) finding.notes = input.notes;

  finding.priority = computePriority(finding);
  return finding;
}

const CANONICAL: Record<string, Severity> = {
  critical: 'critical',
  high: 'high',
  error: 'high',
  medium: 'medium',
  moderate: 'medium',
  warning: 'medium',
  low: 'low',
  info: 'info',
  informational: 'info',
  information: 'info',
  unknown: 'info',
  none: 'info',
};

/** Map a scanner-native severity word to the canonical scale; `fallback` when unmapped/empty. */
export function normalizeSeverity(raw: string | null | undefined, fallback: Severity = 'info'): Severity {
  if (!raw) return fallback;
  return CANONICAL[raw.trim().toLowerCase()] ?? fallback;
}

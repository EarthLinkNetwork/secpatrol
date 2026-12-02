// Shared report input (SDD §7). Reports are a pure function of this model.
import type { Finding } from '../core/finding.js';
import type { DiffCounts, ResolvedFinding } from '../core/diff.js';
import type { ExcludedPathRow, ExcludedPathsSummary } from '../core/exclude.js';

export interface SkippedScanner {
  scanner: string;
  reason: string;
}

/** A secpatrol-written note on a scanner that ran (e.g. zizmor with nothing to audit). */
export interface ScannerNote {
  scanner: string;
  note: string;
}

/**
 * A single service×region scope a scanner could not inspect this run (e.g. AccessDenied
 * mid-run). Its prior baseline was carried forward instead of being diffed.
 */
export interface UninspectedScope {
  scanner: string;
  /** `<service>:<region>` (e.g. `s3:us-east-1`). */
  scope: string;
  /** Why the scope could not be inspected; absent when the scanner gave no classifiable error. */
  reason?: UninspectedReason;
}

/** Coarse class of the error that left a scope uninspected. */
export type UninspectedReasonKind =
  | 'access-denied'
  | 'opt-in-required'
  | 'endpoint-unavailable'
  | 'throttling'
  | 'other';

export interface UninspectedReason {
  kind: UninspectedReasonKind;
  /** IAM actions named in the error (e.g. `lambda:ListFunctions`), sorted, capped. */
  actions?: string[];
  /** API operations that failed (e.g. `ListFunctions`), sorted, capped. */
  operations?: string[];
  /** AWS error code of the representative error (e.g. `AccessDeniedException`). */
  code?: string;
  /** Short representative message with ARNs, account IDs and resource names masked; length-capped. */
  sample?: string;
  /** How many error lines fell into this scope. */
  errors?: number;
}

/**
 * Something a scanner deliberately does not inspect, by design and with a stated reason (e.g. a
 * check that would read data such as function code or log contents). Unlike an uninspected scope
 * this is not a failure: it is the same on every run and is listed so nothing is left out silently.
 */
export interface ExcludedByDesign {
  scanner: string;
  /** `check`: a check that is never run. `action`: an API call the audit role is not granted, or one AWS has disabled. */
  kind: 'check' | 'action';
  /** Check ID (e.g. `awslambda_function_no_secrets_in_code`) or IAM action (e.g. `glue:GetConnections`). */
  name: string;
  /** Plain-language reason shown in the report. */
  reason: string;
  /** For `action`: the service×region scopes where the denied call was seen this run, sorted. */
  scopes?: string[];
}

export interface ReportInput {
  profile: string;
  /** ISO timestamp of the scan. */
  generatedAt: string;
  /** Current findings, annotated with diffState, sorted most-urgent first. */
  findings: Finding[];
  resolved: ResolvedFinding[];
  counts: DiffCounts;
  scannersRun: string[];
  scannersSkipped: SkippedScanner[];
  /** Scanners that executed but errored this run; their prior baseline was carried forward. */
  scannersFailed: SkippedScanner[];
  /**
   * Per-scope partial-failure handling (the missed count is always reported): service×region scopes that errored mid-run and so
   * were NOT inspected this run (their prior baseline was carried forward). Always present;
   * empty => nothing was missed.
   */
  uninspectedScopes: UninspectedScope[];
  /**
   * Checks and API calls left out on purpose, with the reason (never silently). Always present;
   * listed only for scanners that ran this time.
   */
  excludedByDesign: ExcludedByDesign[];
  /** Audit-vs-trivy dependency cross-check notes; absent when not applicable. */
  crossCheckNotes?: string[];
  /** Notes on scanners that ran (scanner ids), e.g. zizmor "no GitHub Actions workflows to audit". */
  scannerNotes?: ScannerNote[];
  // ADR-0008 (dashboard): optional additions. Reports written before them stay valid; the
  // dashboard says "not in this report (older version)" where one is missing.
  /** Scanner ids (config keys) set to `enabled: false` in this profile. */
  scannersDisabled?: string[];
  /** Distinct checks executed this run, by scanner id — only scanners that return a count (prowler). */
  executedChecks?: Record<string, number>;
  /** Every acceptance (ignore) rule read this run, expired ones included, with baseline hit counts. */
  acceptance?: { rules: AcceptanceRule[] };
  /**
   * Baseline entries saved this run that are NOT among this run's findings (kept from a scanner
   * that failed / was skipped, or a scope it could not inspect), grouped. Classified by the same
   * function as the headline counts (classifyEntries), so list + carriedForward = headline.
   */
  carriedForward?: CarriedForwardGroup[];
  /**
   * ADR-0011: one row per `target.exclude_paths` glob (0-finding globs included), with the counts of
   * findings this run kept out of the open count. Absent in reports written before it (the dashboard
   * says "not in this version"); a new report always has it, empty when no glob is configured.
   */
  excludedPaths?: ExcludedPathRow[];
  /** ADR-0011: excluded share of the repo scanners' findings (50% note) and the lifted-exclusion count. */
  excludedPathsSummary?: ExcludedPathsSummary;
}

/** An acceptance rule as stored in report.json (ADR-0008 §4). */
export interface AcceptanceRule {
  /** Position in the ignore file. Findings name it in `acceptedBy`. */
  index: number;
  kind: 'fingerprint' | 'path' | 'pathGlob';
  ruleId?: string;
  /** The fingerprint, path or pathGlob the rule names. */
  target: string;
  reason: string;
  /** ISO date as written in the file; null = no expiry. */
  expires: string | null;
  /** False once expired (an expired rule accepts nothing and has 0 hits). */
  active: boolean;
  /** Baseline entries (carried-forward ones included) accepted with this rule among their hits. */
  hits: number;
  /**
   * ADR-0011: baseline entries this rule would have accepted but that an exclude_paths glob took first
   * (excluded > ignored), so they are not in `hits`. Optional: older reports lack it.
   */
  hitsExcluded?: number;
}

/** Carried-forward baseline entries grouped by scanner × scope × severity (ADR-0008 §4). */
export interface CarriedForwardGroup {
  scanner: string;
  scope?: string;
  severity: string;
  holes: number;
  ignored: number;
  tasked: number;
  stalled: number;
  /** ADR-0011: carried entries kept out by exclude_paths. Optional: older reports lack it. */
  excluded?: number;
}

/** Standing report notes (SDD §7) — always shown, regardless of result. */
export const STANDING_NOTES: readonly string[] = [
  '0 件は安全の証明ではない / Zero findings is not proof of safety — only that the configured scanners found nothing.',
  'Semgrep CE はクロスファイル解析に制限があります / Semgrep Community Edition has limited cross-file (interfile) analysis.',
  'スキャナがスキップされた場合、その領域は未検査です / Skipped scanners mean those areas were not inspected (see list below).',
];

/** Sort most-urgent first: priority desc, then severity rank, then fingerprint for stability. */
export function sortForReport(findings: Finding[]): Finding[] {
  const sevRank: Record<string, number> = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
  return [...findings].sort((a, b) => {
    if (b.priority !== a.priority) return b.priority - a.priority;
    const sr = (sevRank[b.severity] ?? 0) - (sevRank[a.severity] ?? 0);
    if (sr !== 0) return sr;
    return a.fingerprint.localeCompare(b.fingerprint);
  });
}

// Results of a UI project (docs/specs/admin-ui-min.md §3.6): counts by severity and the findings list of
// the project's latest report, each marked new or existing. The store is read with the dashboard's own
// loadStore / buildDashboardData, so the admin shows what the CLI wrote and has no report parser of its own.
// LoadedProfile.problems carries fixed Japanese text; it never leaves this module: each problem becomes a
// reason code that the UI translates.
import type { Severity } from '../core/finding.js';
import { buildDashboardData, DEFAULT_MAX_FINDINGS, type DashboardData } from '../dashboard/data.js';
import { loadStore } from '../dashboard/load.js';
import { profileName } from './projects.js';

export const SEVERITIES: readonly Severity[] = ['critical', 'high', 'medium', 'low', 'info'];

/** Why the results of a project cannot be shown in full (fixed codes; the UI translates them). */
export type ResultsProblem = 'report_missing' | 'report_unreadable' | 'index_missing' | 'index_unreadable';
export const RESULTS_PROBLEMS: readonly ResultsProblem[] = ['report_missing', 'report_unreadable', 'index_missing', 'index_unreadable'];

/** "new" = scan state new; "existing" = continuing (the report has no other open state). */
export type ScanMark = 'new' | 'existing';

export interface ResultFinding {
  severity: Severity;
  mark: ScanMark;
  scanner: string;
  rule: string;
  title: string;
  /** `path:line`, `path` or a URL, as the dashboard shows it; '' when the report has none. */
  location: string;
  firstSeen: string | null;
}

/** One exclude_paths glob with this run's counts (ADR-0011). `newCount` = first seen in the latest run. */
export interface ResultExcludedPath {
  glob: string;
  reason: string;
  total: number;
  newCount: number;
}

export interface ResultsSummary {
  /** generatedAt of the report the numbers come from; null when there is none. */
  reportAt: string | null;
  bySeverity: Record<Severity, { total: number; new: number }>;
  /** Open findings: new + existing. Accepted (ignored) findings are counted apart and not listed. */
  open: number;
  new: number;
  existing: number;
  ignored: number;
  /** Findings kept out of the open count by the project's exclude_paths (ADR-0011); not listed. */
  excluded: number;
  /** Per-glob counts of the exclude_paths. [] when nothing is excluded or the report predates it. */
  excludedPaths: ResultExcludedPath[];
  /** Notes of the latest report (ADR-0011): null when the report predates exclude_paths. */
  excludedNotes: { overHalf: boolean; returned: number } | null;
  resolved: number;
  /** Findings in the report / findings read (at most DEFAULT_MAX_FINDINGS, §2.5). */
  total: number;
  shown: number;
  problems: ResultsProblem[];
}

export interface ProjectResults {
  summary: ResultsSummary;
  findings: ResultFinding[];
}

/** Maps a problem line of loadProfile / buildDashboardData to its code (the text itself is dropped). */
export function problemCode(line: string): ResultsProblem {
  const report = line.startsWith('reports/report.json');
  const missing = /: 無い$/.test(line);
  if (report) return missing ? 'report_missing' : 'report_unreadable';
  return missing ? 'index_missing' : 'index_unreadable';
}

function emptyBySeverity(): Record<Severity, { total: number; new: number }> {
  const out = {} as Record<Severity, { total: number; new: number }>;
  for (const s of SEVERITIES) out[s] = { total: 0, new: 0 };
  return out;
}

function isSeverity(v: string): v is Severity {
  return (SEVERITIES as readonly string[]).includes(v);
}

/** Builds the results from the dashboard data of one profile (exported for tests). */
export function resultsFromDashboard(data: DashboardData, profile: string): ProjectResults {
  const view = data.profiles.find((p) => p.name === profile);
  const problems = [...new Set((view?.problems ?? ['reports/report.json: 無い']).map(problemCode))].sort(
    (a, b) => RESULTS_PROBLEMS.indexOf(a) - RESULTS_PROBLEMS.indexOf(b),
  );
  const bySeverity = emptyBySeverity();
  const findings: ResultFinding[] = [];
  let ignored = 0;
  for (const row of data.findings) {
    const group = data.groups[row.g];
    if (!group || group.profile !== profile) continue;
    if (row.st === 'ignored') {
      ignored += 1;
      continue;
    }
    // 'excluded' is counted from the report's counts below (the row list may be capped).
    if (row.st !== 'new' && row.st !== 'continuing') continue;
    if (!isSeverity(row.sev)) continue;
    const mark: ScanMark = row.st === 'new' ? 'new' : 'existing';
    bySeverity[row.sev].total += 1;
    if (mark === 'new') bySeverity[row.sev].new += 1;
    findings.push({
      severity: row.sev,
      mark,
      scanner: group.scanner,
      rule: group.ruleId,
      title: row.title,
      location: row.loc,
      firstSeen: row.firstSeen,
    });
  }
  const newCount = findings.filter((f) => f.mark === 'new').length;
  return {
    summary: {
      reportAt: view?.reportAt ?? null,
      bySeverity,
      open: findings.length,
      new: newCount,
      existing: findings.length - newCount,
      ignored,
      excluded: view?.counts?.excluded ?? 0,
      excludedNotes: view?.excludedPathsSummary ? { overHalf: view.excludedPathsSummary.overHalf, returned: view.excludedPathsSummary.returned } : null,
      excludedPaths: (view?.excludedPaths ?? []).map((r) => ({ glob: r.glob, reason: r.reason, total: r.total, newCount: r.newCount })),
      resolved: view?.counts?.resolved ?? 0,
      total: view?.findingsTotal ?? 0,
      shown: view?.findingsShown ?? 0,
      problems,
    },
    findings,
  };
}

/** Reads `<stateDir>/p-<id>/` (reports/report.json and runs/index.json) the way the dashboard does. */
export function projectResults(stateDir: string, projectId: string, now: Date, maxFindings = DEFAULT_MAX_FINDINGS): ProjectResults {
  const profile = profileName(projectId);
  const loaded = loadStore(stateDir, [profile]);
  const data = buildDashboardData(loaded, { now, maxFindings, profileFilter: [profile] });
  return resultsFromDashboard(data, profile);
}

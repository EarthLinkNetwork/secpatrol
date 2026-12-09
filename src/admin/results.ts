// Results of a UI project (docs/specs/admin-ui-min.md §3.6): counts by severity and the findings list of
// the project's latest report, each marked new or existing. The store is read with the dashboard's own
// loadStore / buildDashboardData, so the admin shows what the CLI wrote and has no report parser of its own.
// LoadedProfile.problems carries fixed Japanese text; it never leaves this module: each problem becomes a
// reason code that the UI translates.
import type { Severity } from '../core/finding.js';
import type { ReasonCategory } from '../core/history.js';
import { buildDashboardData, DEFAULT_MAX_FINDINGS, type CellState, type DashboardData } from '../dashboard/data.js';
import { loadStore } from '../dashboard/load.js';
import { SCANNER_FINDING_NAMES } from '../core/pipeline.js';
import { DEFAULTED_SCANNERS } from '../config/schema.js';
import { ALL_SCANNERS, type ScannerChoice } from '../init/wizard.js';
import type { RunStatus } from './launch.js';
import { profileName, SCOPE_IDS, SCOPE_SCANNERS, type ScopeId } from './projects.js';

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
  /** §10.9: the ScannerChoice of `scanner` (the UI shows its plain name); null when unknown. */
  scannerId: ScannerChoice | null;
  /** The finding's fingerprint, as the dashboard has it: the key of an open "Show all" row (§10.9). */
  fingerprint: string;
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
  excludedNotes: { overHalf: boolean; returned: number; excluded: number; repoFindings: number } | null;
  resolved: number;
  /** Findings in the report / findings read (at most DEFAULT_MAX_FINDINGS, §2.5). */
  total: number;
  shown: number;
  problems: ResultsProblem[];
}

/**
 * Per scanner of the report: the cell state and the ADR-0008 reason category only (an allow-list: the
 * cell's `head`, `note`, `uninspected` and `executedChecks` are dropped, so no new Cell field can leak).
 */
export type ScannerCells = Record<string, { state: CellState; category: ReasonCategory | null }>;

export interface ProjectResults {
  summary: ResultsSummary;
  findings: ResultFinding[];
  /** null when there is no readable report (report_missing / report_unreadable). Not sent as is. */
  cells: ScannerCells | null;
}

// ---------------------------------------------------------------- coverage (§10.1)

export type ScannerRowState = 'ran' | 'partial' | 'skipped' | 'failed' | 'disabled' | 'not_implemented' | 'no_record';
export type ScannerRowReason = ReasonCategory | 'no_lockfile' | 'no_git' | 'not_checked';

export interface ScannerRow {
  id: ScannerChoice;
  scope: ScopeId;
  state: ScannerRowState;
  /** Set for skipped, failed and disabled; null otherwise. */
  reason: ScannerRowReason | null;
}

export interface Coverage {
  /** runId of the latest run when the readable report is its report (run done or failed, reportAt >= startedAt). */
  ofRun: string | null;
  outcome: 'complete' | 'partial' | 'none' | 'unknown';
  /** [] when outcome is 'unknown'. */
  scanners: ScannerRow[];
}

/** What coverage needs of a project: the chosen scope rows, the scanners used and the facts saved at create (§10.7). */
export interface CoverageProject {
  id: string;
  scope: readonly ScopeId[];
  scanners: readonly ScannerChoice[];
  /** Absent in a project made before the facts were saved: its left-out scanners read `not_checked`. */
  facts?: { gitRepo: boolean; npmLockfile: boolean } | null;
}

export interface ProjectSummary extends ResultsSummary {
  coverage: Coverage;
}

/** Cell state → row state, one to one (`unreadable` cannot occur with a readable report; it reads as no record). */
const ROW_STATE: Readonly<Record<CellState, ScannerRowState>> = {
  ran: 'ran',
  partial: 'partial',
  skipped: 'skipped',
  failed: 'failed',
  disabled: 'disabled',
  'not-implemented': 'not_implemented',
  'no-record': 'no_record',
  unreadable: 'no_record',
};

/** Why a scanner of a chosen scope row is off: only what the saved facts say; no facts → not_checked. */
function disabledReason(id: ScannerChoice, facts: CoverageProject['facts']): ScannerRowReason {
  if (!facts) return 'not_checked';
  if (id === 'npm_audit' && facts.npmLockfile === false) return 'no_lockfile';
  if (id === 'gitleaks' && facts.gitRepo === false) return 'no_git';
  return 'not_checked';
}

/**
 * A defaulted scanner the project record does not list but the report shows working: a key-less install_guard /
 * osv_scanner of a project made before those keys existed runs by the config default (spec 2026-12-09 §D1,
 * §D3), so the screen shows what the report says instead of "disabled".
 */
function ranByDefault(id: ScannerChoice, cells: ScannerCells, project: CoverageProject): boolean {
  if (project.scanners.includes(id) || !(DEFAULTED_SCANNERS as readonly string[]).includes(id)) return false;
  const state = cells[id]?.state;
  return state !== undefined && state !== 'disabled' && state !== 'no-record' && state !== 'unreadable';
}

function rowOf(id: ScannerChoice, scope: ScopeId, cells: ScannerCells, project: CoverageProject): ScannerRow {
  if (!project.scanners.includes(id) && !ranByDefault(id, cells, project)) {
    return { id, scope, state: 'disabled', reason: disabledReason(id, project.facts) };
  }
  const cell = cells[id] ?? { state: 'no-record' as const, category: null };
  const state = ROW_STATE[cell.state];
  if (state === 'skipped' || state === 'failed') return { id, scope, state, reason: cell.category ?? 'other' };
  if (state === 'disabled') return { id, scope, state, reason: disabledReason(id, project.facts) };
  return { id, scope, state, reason: null };
}

/** §10.1: the scanners of the chosen scope with their state in the report, and the derived outcome. */
export function coverageOf(cells: ScannerCells | null, reportAt: string | null, project: CoverageProject, run: RunStatus): Coverage {
  if (cells === null || reportAt === null) return { ofRun: null, outcome: 'unknown', scanners: [] };
  const scanners: ScannerRow[] = [];
  for (const scope of project.scope) for (const id of SCOPE_SCANNERS[scope]) scanners.push(rowOf(id, scope, cells, project));
  // A scanner running by the config default counts when it ran or failed (a failure must not read "complete");
  // one it skipped or could not run (e.g. not implemented) does not lower a project that never asked for it.
  // That holds whether or not its scope row was chosen: a key-less install_guard / osv_scanner runs whenever a
  // repo-reading scanner does (§D1), so one outside the chosen rows gets a row of its own scope here.
  const byDefault = ALL_SCANNERS.filter((id) => ranByDefault(id, cells, project)).filter((id) => {
    const s = ROW_STATE[cells[id]!.state];
    return s === 'ran' || s === 'partial' || s === 'failed';
  });
  const shown = new Set(scanners.map((r) => r.id));
  for (const id of byDefault) {
    if (shown.has(id)) continue;
    const scope = SCOPE_IDS.find((s) => SCOPE_SCANNERS[s].includes(id));
    if (scope !== undefined) scanners.push(rowOf(id, scope, cells, project));
  }
  const used = [...project.scanners, ...byDefault].map((id) => ROW_STATE[(cells[id] ?? { state: 'no-record' as const }).state]);
  const allRan = used.every((s) => s === 'ran');
  const someRan = used.some((s) => s === 'ran' || s === 'partial');
  let outcome: Coverage['outcome'] = 'none';
  if (allRan) outcome = 'complete';
  if (!allRan && someRan) outcome = 'partial';
  // The report is this run's only when the run has ended and the report was written after it started.
  const ofRun = (run.state === 'done' || run.state === 'failed') && Date.parse(reportAt) >= Date.parse(run.startedAt) ? run.runId : null;
  return { ofRun, outcome, scanners };
}

/**
 * The summary and findings of a project with its coverage: the one builder of both GET /api/projects/:id
 * and GET /api/projects/:id/findings, so the two answers carry the same coverage (§10.1 API).
 */
export function projectResultsFor(
  stateDir: string,
  project: CoverageProject,
  run: RunStatus,
  now: Date,
  maxFindings = DEFAULT_MAX_FINDINGS,
): { summary: ProjectSummary; findings: ResultFinding[] } {
  const r = projectResults(stateDir, project.id, now, maxFindings);
  return { summary: { ...r.summary, coverage: coverageOf(r.cells, r.summary.reportAt, project, run) }, findings: r.findings };
}

/** §10.9: the ScannerChoice whose finding name is `name` (the reverse of SCANNER_FINDING_NAMES); null when none. */
export function scannerIdOf(name: string): ScannerChoice | null {
  for (const id of ALL_SCANNERS) if (SCANNER_FINDING_NAMES[id] === name) return id;
  return null;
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
      scannerId: scannerIdOf(group.scanner),
      fingerprint: row.fp,
      rule: group.ruleId,
      title: row.title,
      location: row.loc,
      firstSeen: row.firstSeen,
    });
  }
  const newCount = findings.filter((f) => f.mark === 'new').length;
  const readable = view !== undefined && !problems.includes('report_missing') && !problems.includes('report_unreadable');
  let cells: ScannerCells | null = null;
  if (readable) {
    cells = {};
    for (const [id, c] of Object.entries(view.cells)) cells[id] = { state: c.state, category: c.category ?? null };
  }
  return {
    cells,
    summary: {
      reportAt: view?.reportAt ?? null,
      bySeverity,
      open: findings.length,
      new: newCount,
      existing: findings.length - newCount,
      ignored,
      excluded: view?.counts?.excluded ?? 0,
      excludedNotes: view?.excludedPathsSummary ? { overHalf: view.excludedPathsSummary.overHalf, returned: view.excludedPathsSummary.returned, excluded: view.excludedPathsSummary.excluded, repoFindings: view.excludedPathsSummary.repoFindings } : null,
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

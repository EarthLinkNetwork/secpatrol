// Run orchestration (SDD §1). Pure wiring: enabled scanners are executed through an injected
// ScanExecutor (so unit tests never touch external binaries), their output is normalized by the
// per-scanner adapter, then deduped, diffed against prior state + ignore rules, and shaped into
// a ReportInput. ADR-0003: DAST targets pass through the allowlist choke point before any scan.
import type { Profile } from '../config/schema.js';
import type { Finding } from './finding.js';
import { dedup } from './dedup.js';
import { diffFindings, type DiffResult } from './diff.js';
import { buildExcludeIndex, buildExcludedPaths, type ExcludeIndex } from './exclude.js';
import type { IgnorePredicate } from './ignore.js';
import { assertAllowedTarget } from './allowlist.js';
import {
  sortForReport,
  type ReportInput,
  type SkippedScanner,
  type ScannerNote,
  type ExcludedByDesign,
  type UninspectedReason,
  type UninspectedScope,
} from '../report/model.js';
import { stateFromFindings, type ScanState, type ScannerMetaEntry, type StateEntry } from './state.js';
import { auditCrossCheckNotes } from './crosscheck.js';

import { parse as parseSemgrep } from '../adapters/semgrep.js';
import { parse as parseGitleaks } from '../adapters/gitleaks.js';
import { parse as parseNpmAudit } from '../adapters/npm-audit.js';
import { parse as parseTrivyFs } from '../adapters/trivy-fs.js';
import { parse as parseTrivyConfig } from '../adapters/trivy-config.js';
import { parse as parseCheckov } from '../adapters/checkov.js';
import { parse as parseZizmor } from '../adapters/zizmor.js';
import { parse as parseNuclei } from '../adapters/nuclei.js';
import { parse as parseZap } from '../adapters/zap.js';
import { parse as parseProwler } from '../adapters/prowler.js';
import { parse as parseInstallGuard } from '../adapters/install-guard.js';
import { parse as parseOsvScanner } from '../adapters/osv-scanner.js';

export type ScannerId = keyof Profile['scanners'];

/** Skip reason of an enabled scanner that has no adapter in this build (dashboard: "not implemented"). */
export const NO_ADAPTER_REASON = 'no adapter implemented in this build';

/** Adapters implemented in this build. Enabled scanners without an entry here are skipped. */
const ADAPTERS: Partial<Record<ScannerId, (raw: string) => Finding[]>> = {
  semgrep: parseSemgrep,
  gitleaks: parseGitleaks,
  npm_audit: parseNpmAudit,
  trivy_fs: parseTrivyFs,
  trivy_config: parseTrivyConfig,
  checkov: parseCheckov,
  zizmor: parseZizmor,
  nuclei: parseNuclei,
  zap: parseZap,
  prowler: parseProwler,
  install_guard: parseInstallGuard,
  osv_scanner: parseOsvScanner,
};

// Partial-failure safety net: a current run whose distinct executed-check count collapsed below this
// ratio of the previous run is treated as a failed run (whole baseline kept). A conservative
// default: only a collapse to under half the previous check count trips it.
const CHECK_COUNT_DROP_RATIO = 0.5;

/** Scanners that probe live URL targets; their targets must pass the allowlist (ADR-0003). */
export const DAST_SCANNERS: ReadonlySet<ScannerId> = new Set(['zap', 'nuclei']);

/**
 * ScannerId (config key) → finding-level `scanner` name emitted by the adapter. Used to
 * decide which prior-state entries belong to scanners that did NOT execute this run, so
 * their baseline is carried forward instead of being reported "resolved".
 */
export const SCANNER_FINDING_NAMES: Record<string, string> = {
  semgrep: 'semgrep',
  gitleaks: 'gitleaks',
  npm_audit: 'npm-audit',
  trivy_fs: 'trivy-fs',
  trivy_config: 'trivy-config',
  checkov: 'checkov',
  zizmor: 'zizmor',
  nuclei: 'nuclei',
  zap: 'zap',
  prowler: 'prowler',
  osv_scanner: 'osv-scanner',
  install_guard: 'install-guard',
};

export interface ScanExecResult {
  scanner: ScannerId;
  ok: boolean;
  raw?: string;
  /** Why the scanner was not executed (binary missing, no target, …). Baseline is kept. */
  skippedReason?: string;
  /** The scanner ran and errored (non-zero exit, no output). Baseline is kept; run exits 2. */
  failedReason?: string;
  /**
   * Service×region scopes that errored mid-run. Prior findings in these scopes are
   * carried forward instead of being diffed (so they are never falsely "resolved").
   */
  carryForwardScopes?: string[];
  /** Why each carry-forward scope errored, keyed by scope (subset of carryForwardScopes). */
  scopeReasons?: Record<string, UninspectedReason>;
  /** Distinct checks executed this run (check-count drop safety net). */
  executedChecks?: number;
  /** Checks / API calls the scanner leaves out on purpose, with the reason (shown in the report). */
  excludedByDesign?: Omit<ExcludedByDesign, 'scanner'>[];
  /**
   * A secpatrol-written note on a run that counts as ran (e.g. zizmor: "no GitHub Actions
   * workflows to audit"). Shown in the report next to the scanner; never scanner output.
   */
  note?: string;
  /**
   * The scanner ran but left part of the repo unread on purpose (checkov: files it cannot open or
   * crashed on, named in `note`). Its prior findings not seen this run are carried forward, never
   * "resolved" — the state stores no paths, so the left-out files' findings cannot be told apart
   * (ADR-0004 Amendment 1: a scanner that could not look must not turn findings into fixes).
   */
  partial?: boolean;
}

export interface ScanExecutor {
  run(scanner: ScannerId, profile: Profile): Promise<ScanExecResult>;
}

export interface RunScanOptions {
  profile: Profile;
  profileName: string;
  prev: ScanState;
  ignores: IgnorePredicate;
  /**
   * The same ignore index's globKeysOf (ADR-0004 Amendment 5): stored on each baseline entry so a
   * carried-forward entry stays accepted. Must come from the same rules and `now` as `ignores`.
   */
  globKeysOf?: (f: Finding) => string[];
  now: Date;
  executor: ScanExecutor;
  /**
   * One line per scanner start and end (with seconds and outcome), e.g. to stderr — so a job that
   * stalls shows which scanner it stalled in.
   */
  progress?: (line: string) => void;
}

export interface RunScanResult {
  /** The exclude_paths index this run diffed with; finalizeRun classifies the baseline with the same one. */
  excludes: ExcludeIndex;
  diff: DiffResult;
  reportInput: ReportInput;
  nextState: ScanState;
  scannersRun: ScannerId[];
  scannersSkipped: SkippedScanner[];
  /** Scanners that executed but errored. Non-empty => the run must exit 2. */
  scannersFailed: SkippedScanner[];
}

export interface ExitOptions {
  /** Map the "new findings" signal (1) down to 0 — useful in non-gating schedules. */
  exitZeroOnFindings?: boolean;
}

function enabledScanners(profile: Profile): ScannerId[] {
  return (Object.keys(profile.scanners) as ScannerId[]).filter((id) => profile.scanners[id].enabled);
}

export async function runScan(opts: RunScanOptions): Promise<RunScanResult> {
  const { profile, profileName, prev, ignores, globKeysOf, now, executor } = opts;
  const enabled = enabledScanners(profile);

  // ADR-0003: authorize every DAST target up front. A violation aborts the whole run
  // (fail-closed) before any scanner is executed.
  const dastEnabled = enabled.some((id) => DAST_SCANNERS.has(id));
  if (dastEnabled) {
    for (const url of profile.target.urls) {
      assertAllowedTarget(url, profile.allowlist, now);
    }
  }

  const scannersRun: ScannerId[] = [];
  const scannersSkipped: SkippedScanner[] = [];
  const scannersFailed: SkippedScanner[] = [];
  const scannerNotes: ScannerNote[] = [];
  const collected: Finding[] = [];
  // Finding-level scanner name → service×region scopes that errored this run.
  const erroredScopes = new Map<string, Set<string>>();
  // Scanners that ran over part of the target only (ScanExecResult.partial).
  const partialScanners = new Set<string>();
  const erroredReasons = new Map<string, Record<string, UninspectedReason>>();
  const excludedByScanner = new Map<string, Omit<ExcludedByDesign, 'scanner'>[]>();
  const newScannerMeta: Record<string, ScannerMetaEntry> = {};
  // ADR-0008: executed-check counts of the scanners that ran, by scanner id (report.json only).
  const executedChecks: Record<string, number> = {};

  for (const id of enabled) {
    const adapter = ADAPTERS[id];
    if (adapter === undefined) {
      scannersSkipped.push({ scanner: id, reason: NO_ADAPTER_REASON });
      continue;
    }
    opts.progress?.(`scanner ${id}: started`);
    const startedAt = Date.now();
    const result = await executor.run(id, profile);
    const secs = Math.round((Date.now() - startedAt) / 1000);
    const outcome = result.failedReason !== undefined ? 'failed' : result.ok ? 'ran' : 'skipped';
    opts.progress?.(`scanner ${id}: ${outcome} in ${secs}s`);
    if (result.failedReason !== undefined) {
      scannersFailed.push({ scanner: id, reason: result.failedReason });
      continue;
    }
    if (!result.ok || result.raw === undefined) {
      scannersSkipped.push({ scanner: id, reason: result.skippedReason ?? 'scanner produced no output' });
      continue;
    }
    // Check-count safety net: a run that executed far fewer distinct checks than last
    // time most likely broke silently (API outage, truncated run) — treat it as FAILED and
    // keep the whole baseline rather than mass-"resolving" findings.
    const findingName = SCANNER_FINDING_NAMES[id]!;
    if (result.executedChecks !== undefined) {
      const prevChecks = prev.scannerMeta?.[findingName]?.executedChecks;
      if (prevChecks !== undefined && result.executedChecks < prevChecks * CHECK_COUNT_DROP_RATIO) {
        scannersFailed.push({
          scanner: id,
          reason: `executed check count dropped sharply (${result.executedChecks} vs previous ${prevChecks}); treating as a failed run and keeping the whole baseline`,
        });
        continue;
      }
      // No previous count to compare (state from before executed checks were recorded), so the drop net
      // can't fire. An empty run that would mass-"resolve" an existing baseline cannot be
      // confirmed as a completed scan — fail it on its own evidence. With no prior findings
      // there is nothing to lose, so the run counts and seeds the first trusted count.
      if (prevChecks === undefined && result.executedChecks === 0) {
        const priorFindings = Object.values(prev.findings).filter((e) => e.scanner === findingName).length;
        if (priorFindings > 0) {
          scannersFailed.push({
            scanner: id,
            reason: `empty run (0 executed checks) with no previous check count to compare against ${priorFindings} baseline finding(s); treating as a failed run and keeping the whole baseline`,
          });
          continue;
        }
      }
      newScannerMeta[findingName] = { executedChecks: result.executedChecks };
      executedChecks[id] = result.executedChecks;
    }
    if (result.carryForwardScopes !== undefined && result.carryForwardScopes.length > 0) {
      erroredScopes.set(findingName, new Set(result.carryForwardScopes));
      if (result.scopeReasons !== undefined) erroredReasons.set(findingName, result.scopeReasons);
    }
    if (result.excludedByDesign !== undefined && result.excludedByDesign.length > 0) {
      excludedByScanner.set(findingName, result.excludedByDesign);
    }
    if (result.partial === true) partialScanners.add(findingName);
    // An acceptable exit with empty output means "ran, found nothing" — a real run
    // with zero findings, so the scanner counts as having run (its baseline is diffed). Skip
    // the adapter: JSON parsers (semgrep/zap) throw on an empty string.
    if (result.raw.trim() === '') {
      scannersRun.push(id);
      if (result.note !== undefined) scannerNotes.push({ scanner: id, note: result.note });
      continue;
    }
    // The executor validated the exit code, but partial/garbage stdout from a tool
    // that nominally "succeeded" would still crash the adapter. A parse failure is a scanner
    // failure, not a run-aborting exception: record it (run exits 2) and keep the baseline.
    try {
      const parsed = adapter(result.raw);
      collected.push(...parsed);
      scannersRun.push(id);
      if (result.note !== undefined) scannerNotes.push({ scanner: id, note: result.note });
    } catch (err) {
      const detail = err instanceof Error ? err.message : String(err);
      scannersFailed.push({ scanner: id, reason: `output parse failed: ${detail}` });
      // Un-register partial-failure bookkeeping: a failed scanner keeps its whole baseline (the generic
      // not-ran carry-forward below) and must not poison the next run's check-count compare.
      delete newScannerMeta[findingName];
      delete executedChecks[id];
      erroredScopes.delete(findingName);
      erroredReasons.delete(findingName);
      excludedByScanner.delete(findingName);
      partialScanners.delete(findingName);
    }
  }

  // A scanner that failed or skipped produced no findings this run — that is NOT
  // evidence its prior findings were fixed. Diff only against prior entries belonging to
  // scanners that actually ran; everything else is carried forward into the next state
  // untouched.
  // Pre-0.2 state entries (no `scanner` field) can't be
  // attributed to a scanner; letting them resolve when their scanner failed would let a
  // false-zero run mark every baseline finding fixed. So a legacy entry
  // may resolve only in a run where EVERY enabled scanner actually ran (no failures, no
  // skips); otherwise it is carried forward like an attributed entry whose scanner is down.
  // Diff against the FULL prior state so a carried-forward entry that IS
  // re-detected this run still matches as "continuing" (excluding it would make it diff as "new").
  // Carry-forward only suppresses RESOLUTION: resolution-suppression ≠ matching-exclusion.
  const ranNames = new Set(scannersRun.map((id) => SCANNER_FINDING_NAMES[id]));
  // Legacy-entry rule: a pre-0.2 entry without a scanner name is resolvable only when every
  // enabled scanner actually ran this cycle (nothing failed or was skipped).
  // A partial run (ScanExecResult.partial) did not look at everything either.
  const allEnabledRan = scannersFailed.length === 0 && scannersSkipped.length === 0 && partialScanners.size === 0;
  const deduped = dedup(collected);
  const currentFps = new Set(deduped.map((f) => f.fingerprint));
  const carriedForward: Record<string, StateEntry> = {};
  for (const [fp, entry] of Object.entries(prev.findings)) {
    const resolvable = entry.scanner !== undefined ? ranNames.has(entry.scanner) : allEnabledRan;
    if (!resolvable) {
      carriedForward[fp] = entry;
      continue;
    }
    // The scanner ran, but some of its service×region scopes errored mid-run. Prior
    // findings in those scopes are carried forward, not diffed. Fail-safe: a scope-less entry
    // of a scanner with errored scopes can't be attributed, so it is carried forward too.
    // A partial run (some files left unread) cannot show a prior finding was fixed: carry forward
    // every prior entry of that scanner not seen this run (a re-detected one stays "continuing").
    if (entry.scanner !== undefined && partialScanners.has(entry.scanner)) {
      if (!currentFps.has(fp)) carriedForward[fp] = entry;
      continue;
    }
    const scopes = entry.scanner !== undefined ? erroredScopes.get(entry.scanner) : undefined;
    if (scopes !== undefined && (entry.scope === undefined || scopes.has(entry.scope))) {
      // When the finding was ALSO captured this run, the fresh observation wins —
      // leave the prior entry diffable so it classifies as "continuing", not carried + "new".
      if (!currentFps.has(fp)) {
        carriedForward[fp] = entry;
      }
    }
  }

  // Diff against the FULL prior state so a carried-forward entry re-detected
  // this run still matches as "continuing"; the predicate only suppresses RESOLUTION of entries
  // we deliberately carried forward. resolution-suppression ≠ matching-exclusion.
  // exclude_paths (ADR-0011): the operator's own config only, never a file of the scanned repo.
  const excludeIndex = buildExcludeIndex(profile.target.exclude_paths ?? []);
  const diff = diffFindings(deduped, prev, ignores, now, (fp) => !(fp in carriedForward), excludeIndex.isExcluded);
  const mergedMeta = { ...(prev.scannerMeta ?? {}), ...newScannerMeta };
  const nextState = stateFromFindings(
    profileName,
    diff.findings,
    prev,
    now,
    carriedForward,
    Object.keys(mergedMeta).length > 0 ? mergedMeta : undefined,
    globKeysOf,
    excludeIndex.keysOf,
  );

  const crossCheckNotes = auditCrossCheckNotes(deduped, scannersRun);

  // Surface every service×region scope a scanner could
  // not inspect this run — even when the run stayed within the safety-net threshold and otherwise
  // succeeded. Empty array => nothing was missed. Sorted for deterministic reports.
  const uninspectedScopes: UninspectedScope[] = [];
  for (const [scanner, scopes] of erroredScopes) {
    const reasons = erroredReasons.get(scanner);
    for (const scope of scopes) {
      const reason = reasons !== undefined && Object.hasOwn(reasons, scope) ? reasons[scope] : undefined;
      uninspectedScopes.push({ scanner, scope, ...(reason !== undefined ? { reason } : {}) });
    }
  }
  uninspectedScopes.sort(
    (a, b) => a.scanner.localeCompare(b.scanner) || a.scope.localeCompare(b.scope),
  );

  // Left out on purpose (not failures): listed so nothing is dropped silently. Sorted for
  // deterministic reports.
  const excludedByDesign: ExcludedByDesign[] = [];
  for (const [scanner, items] of excludedByScanner) {
    for (const item of items) excludedByDesign.push({ scanner, ...item });
  }
  excludedByDesign.sort(
    (a, b) => a.scanner.localeCompare(b.scanner) || a.kind.localeCompare(b.kind) || a.name.localeCompare(b.name),
  );

  const excludedPaths = buildExcludedPaths({
    index: excludeIndex,
    findings: diff.findings,
    prevFingerprints: new Set(Object.keys(prev.findings)),
    prevExcludedFingerprints: new Set(
      Object.entries(prev.findings)
        .filter(([, e]) => (e.excludeKeys ?? []).length > 0)
        .map(([fp]) => fp),
    ),
  });

  const reportInput: ReportInput = {
    profile: profileName,
    generatedAt: now.toISOString(),
    findings: sortForReport(diff.findings),
    resolved: diff.resolved,
    counts: diff.counts,
    scannersRun,
    scannersSkipped,
    scannersFailed,
    uninspectedScopes,
    excludedByDesign,
    excludedPaths: excludedPaths.rows,
    excludedPathsSummary: excludedPaths.summary,
    ...(crossCheckNotes.length > 0 ? { crossCheckNotes } : {}),
    ...(scannerNotes.length > 0 ? { scannerNotes } : {}),
    scannersDisabled: (Object.keys(profile.scanners) as ScannerId[]).filter((id) => !profile.scanners[id].enabled),
    ...(Object.keys(executedChecks).length > 0 ? { executedChecks } : {}),
  };

  return { excludes: excludeIndex, diff, reportInput, nextState, scannersRun, scannersSkipped, scannersFailed };
}

/** CLI exit code: 0 = clean, 1 = new findings, 2 = error (raised separately). */
export function exitCodeFor(res: RunScanResult, opts: ExitOptions): 0 | 1 {
  if (!res.diff.hasNew) return 0;
  return opts.exitZeroOnFindings ? 0 : 1;
}

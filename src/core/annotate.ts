// ADR-0008 §4 / §5: add the dashboard's fields to report.json from ONE classification of the
// saved baseline (classifyEntries) — the same one the headline counts come from — so the page
// never re-derives a decision and "this run's list + carriedForward = headline" holds.
import type { AcceptanceRuleInfo, IgnoreIndex } from './ignore.js';
import { classifyEntries, summarizeRemediation, type EntryClass, type RemediationRule, type RemediationSummary } from './remediation.js';
import type { ScanState } from './state.js';
import type { RunScanResult } from './pipeline.js';
import { buildRunRecord, type RunRecord } from './history.js';
import type { AcceptanceRule, CarriedForwardGroup, ReportInput } from '../report/model.js';

export interface AnnotateInput {
  report: ReportInput;
  /** The baseline about to be saved (classification keys). */
  next: ScanState;
  classified: ReadonlyMap<string, EntryClass>;
  /** Every rule read (from the ignore index), in file order. */
  rules: readonly AcceptanceRuleInfo[];
  /** The ignore index's rulesOf (same rules and `now` as the classification). */
  rulesOf: (fingerprint: string, matchKey: string | undefined, globKeys?: readonly string[] | undefined) => number[];
}

const iso = (t: number): string => new Date(t).toISOString();

/** Mutates `report`: per-finding firstSeen / acceptedBy / remediation, carriedForward, acceptance. */
export function annotateReport(input: AnnotateInput): void {
  const { report, next, classified, rulesOf } = input;
  const hits = new Map<number, number>();
  const hitsExcluded = new Map<number, number>();
  const ruleIdsOf = (fp: string): number[] => {
    const e = next.findings[fp];
    return rulesOf(fp, e?.matchKey, e?.globKeys);
  };

  // Hits are counted over the whole saved baseline (carried-forward entries included), like `ignored`.
  for (const [fp, c] of classified) {
    if (c.excluded) {
      // excluded > ignored (ADR-0011): the rule no longer hits it, but a reader must see why it reads 0.
      for (const i of ruleIdsOf(fp)) hitsExcluded.set(i, (hitsExcluded.get(i) ?? 0) + 1);
      continue;
    }
    if (!c.ignored) continue;
    for (const i of ruleIdsOf(fp)) hits.set(i, (hits.get(i) ?? 0) + 1);
  }

  const current = new Set<string>();
  for (const f of report.findings) {
    current.add(f.fingerprint);
    const entry = next.findings[f.fingerprint];
    if (entry !== undefined) f.firstSeen = entry.firstSeen;
    const c = classified.get(f.fingerprint);
    if (c === undefined) continue;
    if (c.ignored) f.acceptedBy = ruleIdsOf(f.fingerprint);
    if (c.rule) {
      f.remediation = {
        task: c.rule.task,
        since: iso(c.rule.since),
        ...(c.rule.due !== undefined ? { due: iso(c.rule.due) } : {}),
        stalled: c.stalled,
      };
    }
  }

  const groups = new Map<string, CarriedForwardGroup>();
  for (const [fp, c] of classified) {
    if (current.has(fp)) continue;
    const e = next.findings[fp];
    if (e === undefined) continue;
    const scanner = e.scanner ?? 'unknown';
    const key = `${scanner}\0${e.scope ?? ''}\0${e.severity}`;
    let g = groups.get(key);
    if (g === undefined) {
      g = { scanner, ...(e.scope !== undefined ? { scope: e.scope } : {}), severity: e.severity, holes: 0, ignored: 0, tasked: 0, stalled: 0, excluded: 0 };
      groups.set(key, g);
    }
    if (c.excluded) {
      g.excluded = (g.excluded ?? 0) + 1;
      continue;
    }
    if (c.ignored) {
      g.ignored += 1;
      continue;
    }
    g.holes += 1;
    if (c.rule) g.tasked += 1;
    if (c.stalled) g.stalled += 1;
  }
  report.carriedForward = [...groups.values()].sort(
    (a, b) => a.scanner.localeCompare(b.scanner) || (a.scope ?? '').localeCompare(b.scope ?? '') || a.severity.localeCompare(b.severity),
  );

  const rules: AcceptanceRule[] = input.rules.map((r) => ({
    index: r.index,
    kind: r.kind,
    ...(r.ruleId !== undefined ? { ruleId: r.ruleId } : {}),
    target: r.target,
    reason: r.reason,
    expires: r.expires,
    active: r.active,
    hits: r.active ? (hits.get(r.index) ?? 0) : 0,
    hitsExcluded: r.active ? (hitsExcluded.get(r.index) ?? 0) : 0,
  }));
  report.acceptance = { rules };
}

export interface FinalizeInput {
  profile: string;
  now: Date;
  /** Baseline read at the start of the run. */
  prev: ScanState;
  res: RunScanResult;
  ignores: IgnoreIndex;
  remediation: { rules: RemediationRule[]; loaded: boolean };
}

/**
 * The steps between the scan and writing anything (cli `run`): classify the baseline to save
 * once, count the headline from it (ADR-0007), add the dashboard fields to report.json from the
 * same classification (ADR-0008 §5), and build this run's record. Mutates res.nextState.totals
 * and res.reportInput. Reports must be written AFTER this.
 */
export function finalizeRun(input: FinalizeInput): { summary: RemediationSummary; runRecord: RunRecord } {
  const { profile, now, prev, res, ignores, remediation } = input;
  // The index the scan itself used (RunScanResult.excludes): there is no second one to forget to pass.
  const isExcluded = res.excludes.entryExcluded;
  const classified = classifyEntries({
    profile,
    now,
    next: res.nextState,
    isIgnored: ignores.entry,
    rules: remediation.rules,
    isExcluded,
  });
  const { summary, totals } = summarizeRemediation({
    profile,
    now,
    prev,
    next: res.nextState,
    resolvedFingerprints: res.diff.resolved.map((r) => r.fingerprint),
    isIgnored: ignores.entry,
    rules: remediation.rules,
    isExcluded,
    remediationFileLoaded: remediation.loaded,
    uninspected: res.reportInput.uninspectedScopes.length,
    globRulesExpiringSoon: ignores.globRulesExpiringSoon,
    classified,
  });
  res.nextState.totals = totals;
  annotateReport({ report: res.reportInput, next: res.nextState, classified, rules: ignores.rules, rulesOf: ignores.rulesOf });
  const runRecord = buildRunRecord({
    runAt: now,
    profile,
    findings: res.diff.findings,
    counts: res.diff.counts,
    baselineEntries: Object.values(res.nextState.findings),
    remediation: summary,
    scannersRun: res.scannersRun,
    scannersSkipped: res.scannersSkipped,
    scannersFailed: res.scannersFailed,
  });
  return { summary, runRecord };
}

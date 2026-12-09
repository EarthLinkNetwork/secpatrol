// Run history (ADR-0004 decision 5 / Amendment 4). Each run leaves a small machine-readable
// record next to latest.json so people and dashboards can see how a profile evolves over time:
//
//   <state_dir>/<profile>/runs/<runAt>.json   one record per run (counts only, no finding details)
//   <state_dir>/<profile>/runs/index.json     every kept record, newest first (for dashboards)
//   <state_dir>/<profile>/history.md          the same, as a Markdown table (for humans on GitHub)
//
// Records hold counts, severities, scanner names and a FIXED reason category only — never
// finding titles, paths, rule ids, scanner stderr or secrets (the free-text skip/failure reason
// can carry stderr or a JSON.parse snippet of the report, so it is classified, not stored).
import { existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import type { Severity } from './finding.js';
import type { RemediationSummary } from './remediation.js';

const SEVERITIES: readonly Severity[] = ['critical', 'high', 'medium', 'low', 'info'];
/** Default number of run records kept per profile (older record files are pruned). */
export const DEFAULT_HISTORY_KEEP = 90;
/** toISOString() shape; anything else is not a record this module wrote. */
const ISO_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;

export const REASON_CATEGORIES = [
  'not-configured',
  'unavailable',
  'credential',
  'unreadable-target',
  'timeout',
  'parse-failed',
  'empty-report',
  'check-count-drop',
  'partial-scan',
  'exit-code',
  'no-output',
  'other',
] as const;
export type ReasonCategory = (typeof REASON_CATEGORIES)[number];

/**
 * Map a skip/failure reason to a fixed category (the text itself is never kept). Only the
 * secpatrol-authored head — the text before the first ": " — is classified: what follows is
 * scanner stderr, an error message or a JSON.parse snippet, whose content is unbounded and must
 * not steer the category. Every reason secpatrol emits is pinned in
 * tests/unit/history.test.ts; anything unrecognised falls back to `other`.
 */
export function classifyReason(reason: string): ReasonCategory {
  const sep = reason.indexOf(': ');
  const head = (sep >= 0 ? reason.slice(0, sep) : reason).toLowerCase();
  if (/timeout/.test(head)) return 'timeout';
  if (/parse failed|report unreadable|report is not json|report has no results array|result without a source path|file outside the scan target/.test(head)) return 'parse-failed';
  if (/findings exit code|\(findings\) but wrote no|but the report is empty|but the report holds no/.test(head)) return 'empty-report';
  if (/check count|empty run/.test(head)) return 'check-count-drop';
  if (/^target\.aws\.|no target configured|_url unset|deferred/.test(head)) return 'not-configured';
  if (/aws の資格|credentials|caller identity|role arn/.test(head)) return 'credential';
  if (/error log has .* cannot be attributed|scopes errored|could not read part of the input/.test(head)) return 'partial-scan';
  if (/^(scan )?target .* (is (empty|unreadable)|is not a git repository|has a \.git|has an unreadable \.git|points at gitdir)/.test(head)) return 'unreadable-target';
  if (/cannot run|no adapter|no runner|daemon unavailable|is not installed/.test(head)) return 'unavailable';
  if (/ exited | exited$|killed by|exited with no status|daemon run failed/.test(head)) return 'exit-code';
  if (/produced no output/.test(head)) return 'no-output';
  return 'other';
}

export interface ScannerOutcome {
  scanner: string;
  category: ReasonCategory;
}

export interface RunRecord {
  schema: 1;
  /** ISO 8601 time the run started (same `now` the pipeline used). */
  runAt: string;
  profile: string;
  /**
   * `failed` when any enabled scanner ran and errored. This is about scanners only: a run that
   * exits 2 for another reason (e.g. notification delivery) is still `ok` here.
   */
  status: 'ok' | 'failed';
  /** `excluded` (ADR-0011) is absent in records written before exclude_paths (read as 0). */
  counts: { new: number; continuing: number; ignored: number; resolved: number; excluded?: number };
  /** Findings seen THIS run that are open (new + continuing), by severity. */
  open: Record<Severity, number>;
  /** Severity breakdown of this run's NEW findings. */
  newBySeverity: Record<Severity, number>;
  /**
   * Every finding in the saved baseline, by severity — includes findings carried forward from
   * scanners that failed or were skipped this run (so a failing scanner does not look like a
   * fix) and ignored findings (the baseline keeps them so an expired ignore re-surfaces).
   */
  baseline: Record<Severity, number>;
  scanners: { ran: string[]; skipped: ScannerOutcome[]; failed: ScannerOutcome[] };
  /** ADR-0007 counts (baseline based). Absent in records written before ADR-0007. */
  remediation?: RemediationSummary;
}

export interface RunRecordInput {
  runAt: Date;
  profile: string;
  findings: ReadonlyArray<{ severity: Severity; diffState?: string }>;
  counts: { new: number; continuing: number; ignored: number; resolved: number; excluded?: number };
  /** The state saved as the new baseline (its entries include carried-forward findings). */
  baselineEntries: ReadonlyArray<{ severity: Severity }>;
  scannersRun: readonly string[];
  scannersSkipped: ReadonlyArray<{ scanner: string; reason: string }>;
  scannersFailed: ReadonlyArray<{ scanner: string; reason: string }>;
  remediation?: RemediationSummary;
}

function zeroBySeverity(): Record<Severity, number> {
  return { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
}

function outcome(s: { scanner: string; reason: string }): ScannerOutcome {
  return { scanner: s.scanner, category: classifyReason(s.reason) };
}

export function buildRunRecord(input: RunRecordInput): RunRecord {
  const open = zeroBySeverity();
  const newBySeverity = zeroBySeverity();
  const baseline = zeroBySeverity();
  for (const f of input.findings) {
    if (f.diffState === 'new' || f.diffState === 'continuing') open[f.severity] += 1;
    if (f.diffState === 'new') newBySeverity[f.severity] += 1;
  }
  for (const e of input.baselineEntries) {
    if (e.severity in baseline) baseline[e.severity] += 1;
  }
  return {
    schema: 1,
    runAt: input.runAt.toISOString(),
    profile: input.profile,
    status: input.scannersFailed.length > 0 ? 'failed' : 'ok',
    counts: {
      new: input.counts.new,
      continuing: input.counts.continuing,
      ignored: input.counts.ignored,
      resolved: input.counts.resolved,
      excluded: input.counts.excluded ?? 0,
    },
    open,
    newBySeverity,
    baseline,
    scanners: {
      ran: [...input.scannersRun],
      skipped: input.scannersSkipped.map(outcome),
      failed: input.scannersFailed.map(outcome),
    },
    ...(input.remediation !== undefined ? { remediation: pickRemediation(input.remediation) } : {}),
  };
}

const REMEDIATION_COUNTS = [
  'holes',
  'tasked',
  'untriaged',
  'stalled',
  'ignored',
  'ignoredNoExpiry',
  'fixedThisRun',
  'fixedTotal',
  'ignoredGoneTotal',
  'foundTotal',
  'uninspected',
] as const;

/**
 * ADR-0007 Amendment 1 counts. Optional: records written before them must stay valid (a required
 * key would drop every older record from index.json and history.md).
 */
const OPTIONAL_REMEDIATION_COUNTS = ['ignoredByGlob', 'ignoredButTasked', 'globRulesExpiringSoon', 'excluded', 'excludedGoneTotal'] as const;

const isCount = (x: unknown): boolean => Number.isInteger(x) && (x as number) >= 0;

/** Copy only the known numeric keys (+ the loaded flag): nothing else can ride into a record. */
function pickRemediation(r: RemediationSummary): RemediationSummary {
  const out = { remediationFileLoaded: r.remediationFileLoaded } as RemediationSummary;
  for (const k of REMEDIATION_COUNTS) out[k] = r[k];
  for (const k of OPTIONAL_REMEDIATION_COUNTS) {
    const v = r[k];
    if (v !== undefined) out[k] = v;
  }
  return out;
}

function isRemediation(v: unknown): v is RemediationSummary {
  if (typeof v !== 'object' || v === null) return false;
  const r = v as Record<string, unknown>;
  return (
    REMEDIATION_COUNTS.every((k) => isCount(r[k])) &&
    OPTIONAL_REMEDIATION_COUNTS.every((k) => r[k] === undefined || isCount(r[k])) &&
    typeof r.remediationFileLoaded === 'boolean'
  );
}

export type Health = 'failed' | 'partial' | 'ok';
export type Progress = 'unknown' | 'unverified' | 'untriaged' | 'stalled' | 'tasked' | 'zero';

export interface Headline {
  /** runAt of the newest record. Readers treat a headline older than 2 days as stale-data. */
  asOf: string;
  health: Health;
  progress: Progress;
  holes: number | null;
  /** holes minus the previous record's holes (null when either side lacks remediation). */
  holesDelta: number | null;
  tasked: number | null;
  untriaged: number | null;
  stalled: number | null;
  ignored: number | null;
  fixedTotal: number | null;
  foundTotal: number | null;
  /** ADR-0007 Amendment 1 (null when the latest record predates it). */
  ignoredByGlob: number | null;
  ignoredButTasked: number | null;
  globRulesExpiringSoon: number | null;
}

/** ADR-0007 §4: two axes; `zero` only when health is ok. `records` is newest first. */
export function buildHeadline(records: readonly RunRecord[]): Headline | null {
  const latest = records[0];
  if (latest === undefined) return null;
  const health: Health =
    latest.status === 'failed'
      ? 'failed'
      : latest.scanners.skipped.length > 0 || (latest.remediation?.uninspected ?? 0) > 0
        ? 'partial'
        : 'ok';
  const rem = latest.remediation;
  let progress: Progress;
  if (rem === undefined) progress = 'unknown';
  else if (rem.untriaged > 0) progress = 'untriaged';
  else if (rem.stalled > 0) progress = 'stalled';
  else if (rem.holes > 0) progress = 'tasked';
  // No holes, but the run cannot vouch for it (a scanner failed / was skipped / scopes missed).
  else progress = health === 'ok' ? 'zero' : 'unverified';
  const prevRem = records.slice(1).find((r) => r.remediation !== undefined)?.remediation;
  return {
    asOf: latest.runAt,
    health,
    progress,
    holes: rem?.holes ?? null,
    holesDelta: rem !== undefined && prevRem !== undefined ? rem.holes - prevRem.holes : null,
    tasked: rem?.tasked ?? null,
    untriaged: rem?.untriaged ?? null,
    stalled: rem?.stalled ?? null,
    ignored: rem?.ignored ?? null,
    fixedTotal: rem?.fixedTotal ?? null,
    foundTotal: rem?.foundTotal ?? null,
    ignoredByGlob: rem?.ignoredByGlob ?? null,
    ignoredButTasked: rem?.ignoredButTasked ?? null,
    globRulesExpiringSoon: rem?.globRulesExpiringSoon ?? null,
  };
}

const PROGRESS_TEXT: Record<Progress, string> = {
  zero: '0 件（今は穴が無い）',
  tasked: '0 に向けて対応中（全部に修正の task があり、止まっていない）',
  stalled: '停滞（修正の task が 3 時間を超えて、または期限を過ぎて解消していない）',
  untriaged: '未着手あり（修正の task が無い穴がある）',
  unknown: '不明（対応の件数を持つ記録が無い）',
  unverified: '確かめられない（穴は 0 件と出ているが、この回の検査は完全ではない）',
};
const HEALTH_TEXT: Record<Health, string> = {
  ok: '',
  partial: 'partial — skip した検査器か検査できなかった範囲があり、0 件とは言えない。',
  failed: 'failed — 検査器が失敗した回で、数は信用できない。',
};

function headlineMarkdown(h: Headline): string[] {
  const delta = h.holesDelta === null ? '' : `（前の回から ${h.holesDelta >= 0 ? '+' : ''}${h.holesDelta}）`;
  const counts =
    h.holes === null
      ? ''
      : `穴 ${h.holes}${delta}・対応中 ${h.tasked}・未着手 ${h.untriaged}・停滞 ${h.stalled}・誤報 ${h.ignored}・修正できた累計 ${h.fixedTotal}・見つかった累計 ${h.foundTotal}` +
          (h.ignoredByGlob === null ? '' : `・型で受け入れ ${h.ignoredByGlob}`) +
          (h.ignoredButTasked === null ? '' : `・task があるのに受け入れ ${h.ignoredButTasked}`) +
          (h.globRulesExpiringSoon === null ? '' : `・14 日以内に期限が切れる型の規則 ${h.globRulesExpiringSoon}`);
  // ADR-0007 §4: when health is not ok, it comes first.
  const lines = [
    ...(HEALTH_TEXT[h.health] ? [`**${HEALTH_TEXT[h.health]}**`, ''] : []),
    `**現在: ${PROGRESS_TEXT[h.progress]}**`,
    '',
    ...(counts ? [counts, ''] : []),
    `時点: ${h.asOf}（この時刻が 2 日より古い時は、検査が止まっているので、この見出しを信用しない）`,
    '',
  ];
  return lines;
}

/** File name for a record: the ISO time with `:` replaced so it is portable (`2026-11-06T12-06-29.539Z.json`). */
export function runFileName(runAt: string): string {
  return `${runAt.replace(/:/g, '-')}.json`;
}

function isBySeverity(v: unknown): v is Record<Severity, number> {
  if (typeof v !== 'object' || v === null) return false;
  return SEVERITIES.every((s) => Number.isInteger((v as Record<string, unknown>)[s]));
}

function isOutcomeList(v: unknown): v is ScannerOutcome[] {
  return (
    Array.isArray(v) &&
    v.every(
      (o) =>
        typeof o === 'object' &&
        o !== null &&
        typeof (o as ScannerOutcome).scanner === 'string' &&
        (REASON_CATEGORIES as readonly string[]).includes((o as ScannerOutcome).category),
    )
  );
}

/** Full shape check: anything a dashboard or the Markdown renderer reads must be present. */
export function isRunRecord(v: unknown): v is RunRecord {
  if (typeof v !== 'object' || v === null) return false;
  const r = v as Partial<RunRecord>;
  const c = r.counts as Record<string, unknown> | undefined;
  return (
    r.schema === 1 &&
    typeof r.runAt === 'string' &&
    ISO_RE.test(r.runAt) &&
    typeof r.profile === 'string' &&
    (r.status === 'ok' || r.status === 'failed') &&
    typeof c === 'object' &&
    c !== null &&
    ['new', 'continuing', 'ignored', 'resolved'].every((k) => Number.isInteger(c[k])) &&
    isBySeverity(r.open) &&
    isBySeverity(r.newBySeverity) &&
    isBySeverity(r.baseline) &&
    typeof r.scanners === 'object' &&
    r.scanners !== null &&
    Array.isArray(r.scanners.ran) &&
    r.scanners.ran.every((s) => typeof s === 'string') &&
    isOutcomeList(r.scanners.skipped) &&
    isOutcomeList(r.scanners.failed) &&
    (r.remediation === undefined || isRemediation(r.remediation))
  );
}

interface StoredRecord {
  file: string;
  record: RunRecord;
}

/** Valid records with their ACTUAL file names, newest first; invalid files are left alone. */
function readRecords(runsDir: string): StoredRecord[] {
  if (!existsSync(runsDir)) return [];
  const out: StoredRecord[] = [];
  for (const file of readdirSync(runsDir)) {
    if (file === 'index.json' || !file.endsWith('.json')) continue;
    try {
      const rec: unknown = JSON.parse(readFileSync(join(runsDir, file), 'utf8'));
      if (isRunRecord(rec)) out.push({ file, record: rec });
    } catch {
      // Unreadable JSON: skipped here; it never reaches the index or the Markdown.
    }
  }
  return out.sort((a, b) => (a.record.runAt < b.record.runAt ? 1 : a.record.runAt > b.record.runAt ? -1 : 0));
}

function sev(r: Record<Severity, number>): string {
  return SEVERITIES.map((s) => r[s]).join(' / ');
}

/** A remediation count, or `-` for records written before ADR-0007. */
function rc(r: RunRecord, k: (typeof REMEDIATION_COUNTS)[number]): string {
  return r.remediation === undefined ? '-' : String(r.remediation[k]);
}

function outcomes(list: readonly ScannerOutcome[]): string {
  return list.map((o) => `${o.scanner}: ${o.category}`).join(', ');
}

export function renderHistoryMarkdown(profile: string, records: readonly RunRecord[]): string {
  const headline = buildHeadline(records);
  const lines = [
    `# secscan history — ${profile}`,
    '',
    ...(headline ? headlineMarkdown(headline) : []),
    'Newest first. Counts only (details are in `reports/` of each run). ' +
      'Severity columns are critical / high / medium / low / info. ' +
      '"baseline" includes findings kept from scanners that failed or were skipped this run.',
    '',
    '| run (UTC) | status | holes | tasked | untriaged | stalled | fixed total | new | continuing | resolved | ignored | excluded | open (this run) | baseline | new by severity | scanners ran | skipped | failed |',
    '| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- | --- | --- | ---: | --- | --- |',
  ];
  for (const r of records) {
    lines.push(
      `| ${r.runAt} | ${r.status} | ${rc(r, 'holes')} | ${rc(r, 'tasked')} | ${rc(r, 'untriaged')} | ${rc(r, 'stalled')} | ${rc(r, 'fixedTotal')} | ${r.counts.new} | ${r.counts.continuing} | ${r.counts.resolved} | ${r.counts.ignored} | ${r.counts.excluded ?? 0} | ` +
        `${sev(r.open)} | ${sev(r.baseline)} | ${sev(r.newBySeverity)} | ${r.scanners.ran.length} | ` +
        `${outcomes(r.scanners.skipped)} | ${outcomes(r.scanners.failed)} |`,
    );
  }
  return `${lines.join('\n')}\n`;
}

/**
 * Write this run's record, prune valid records beyond `keep` (by their actual file names), and
 * rewrite index.json + history.md. Returns the absolute paths written.
 */
export function writeHistory(stateDir: string, record: RunRecord, keep: number = DEFAULT_HISTORY_KEEP): string[] {
  if (!isRunRecord(record)) throw new Error('history: refusing to write an invalid run record');
  const profileDir = join(stateDir, record.profile);
  const runsDir = join(profileDir, 'runs');
  mkdirSync(runsDir, { recursive: true });
  const recordPath = join(runsDir, runFileName(record.runAt));
  writeFileSync(recordPath, `${JSON.stringify(record, null, 2)}\n`, 'utf8');

  const all = readRecords(runsDir);
  const kept = all.slice(0, Math.max(1, keep));
  for (const old of all.slice(kept.length)) {
    rmSync(join(runsDir, old.file), { force: true });
  }

  const runs = kept.map((k) => k.record);
  const indexPath = join(runsDir, 'index.json');
  writeFileSync(
    indexPath,
    `${JSON.stringify({ schema: 1, profile: record.profile, headline: buildHeadline(runs), runs }, null, 2)}\n`,
    'utf8',
  );
  const mdPath = join(profileDir, 'history.md');
  writeFileSync(mdPath, renderHistoryMarkdown(record.profile, runs), 'utf8');
  return [recordPath, indexPath, mdPath];
}

/**
 * Best-effort wrapper used by the stores: a history problem must never block saving the
 * baseline, reports or the notify queue. Returns an error message (no secrets) or null.
 */
export function tryWriteHistory(stateDir: string, record: RunRecord): string | null {
  // Returned to the store, which reports it in CommitResult.historyError (no string matching).
  try {
    writeHistory(stateDir, record);
    return null;
  } catch (e) {
    return `history not updated: ${(e as Error).message.slice(0, 200)}`;
  }
}

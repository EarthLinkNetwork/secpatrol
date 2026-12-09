// The dashboard's data (ADR-0008): a pure function of the loaded store. Everything that
// enters the page is picked here field by field (§9); no report object is spread, and
// `raw` never enters. The page script only filters and draws what this builds.
import { SCANNER_IDS } from '../config/schema.js';
import { classifyReason, type ReasonCategory } from '../core/history.js';
import { NO_ADAPTER_REASON, SCANNER_FINDING_NAMES } from '../core/pipeline.js';
import { isOpenHole } from '../core/diff.js';
import type { ExcludedPathRow, ExcludedPathsSummary } from '../core/exclude.js';
import type { Finding } from '../core/finding.js';
import { STANDING_NOTES, sortForReport, type CarriedForwardGroup, type ReportInput } from '../report/model.js';
import type { LoadedProfile } from './load.js';
import { IDENTITY_MASKER, maskNet, type Masker } from './mask.js';

/** The twelve checks the README documents (ADR-0008 §8). Pinned against the README in a test. */
export const DOCUMENTED_SCANNERS = [
  'gitleaks',
  'semgrep',
  'trivy_fs',
  'npm_audit',
  'zizmor',
  'checkov',
  'trivy_config',
  'prowler',
  'zap',
  'nuclei',
  'osv_scanner',
  'install_guard',
] as const;

/** A profile whose latest run is older than this is shown as stopped (ADR-0007 §4). */
export const STALE_DAYS = 2;
export const DEFAULT_MAX_FINDINGS = 50_000;
const DAY_MS = 24 * 60 * 60 * 1000;
const MESSAGE_MAX = 500;
const NOTE_MAX = 300;
const REASON_HEAD_MAX = 200;

export type CellState = 'ran' | 'partial' | 'skipped' | 'failed' | 'disabled' | 'not-implemented' | 'no-record' | 'unreadable';

export interface Cell {
  state: CellState;
  /** For skipped / failed: the fixed category and the secpatrol-written head only (§9). */
  category?: ReasonCategory;
  head?: string;
  /** For ran / partial: uninspected scopes of this scanner. */
  uninspected?: number;
  executedChecks?: number;
  /** For ran / partial: the secpatrol-written note on the run (e.g. zizmor with nothing to audit). */
  note?: string;
}

export interface Verdict {
  scanner: string;
  status: 'ok' | 'not-ran' | 'unknown';
  /** Profiles that ran it with no reported gap / profiles that enable it. */
  okProfiles: number;
  enabledProfiles: number;
  /** excludedByDesign items of this scanner over the profiles used. */
  excluded: number;
  /** Profiles the verdict was made from. */
  profiles: string[];
  reasons: string[];
}

export interface TrendDay {
  day: string;
  runs: number;
  holes: number | null;
  ignored: number | null;
  stalled: number | null;
  fixedTotal: number | null;
  /** Sum of counts.new over the day's runs. */
  new: number;
}

export interface ReconcileRow {
  name: 'holes' | 'ignored' | 'tasked' | 'stalled';
  list: number;
  carried: number;
  headline: number | null;
  ok: boolean;
}

export interface ProfileView {
  name: string;
  readable: boolean;
  problems: string[];
  reportAt: string | null;
  recordAt: string | null;
  /** null when one of the two files is missing. */
  sameRun: boolean | null;
  stale: boolean;
  headline: Record<string, string | number | null> | null;
  /** `excluded` is 0 for a report written before exclude_paths (ADR-0011). */
  counts: { new: number; continuing: number; ignored: number; resolved: number; excluded: number } | null;
  /** ADR-0011: per-glob rows. null = the report has no such field (older version). */
  excludedPaths: ExcludedPathRow[] | null;
  excludedPathsSummary: ExcludedPathsSummary | null;
  trend: TrendDay[];
  cells: Record<string, Cell>;
  uninspected: { scanner: string; scope: string; kind: string | null; actions: string[]; operations: string[]; code: string | null; sample: string | null; errors: number | null }[];
  excluded: { scanner: string; kind: string; name: string; reason: string; scopes: string[] }[];
  crossCheckNotes: string[];
  carried: CarriedForwardGroup[] | null;
  reconcile: ReconcileRow[] | null;
  /** Fields this profile's report.json lacks (written by an older version). */
  missingFields: string[];
  findingsTotal: number;
  findingsShown: number;
}

export interface GroupView {
  profile: string;
  scanner: string;
  ruleId: string;
  /** `${state}|${severity}` → [count, tasked holes, stalled holes] over ALL findings of the group. */
  cells: Record<string, [number, number, number]>;
  total: number;
  maxPriority: number;
  /** Findings of this group embedded in the page (may be fewer than total over --max-findings). */
  shown: number;
}

export interface FindingRow {
  g: number;
  sev: string;
  pr: number;
  st: string;
  title: string;
  loc: string;
  url: string | null;
  scope: string | null;
  pkg: string | null;
  kev: boolean;
  epss: number | null;
  fp: string;
  firstSeen: string | null;
  task: { url: string; since: string; due: string | null; stalled: boolean } | null;
  acc: number[];
  msg: string | null;
  notes: string[];
}

export interface AcceptanceRow {
  profile: string;
  index: number;
  kind: string;
  ruleId: string | null;
  target: string;
  reason: string;
  expires: string | null;
  active: boolean;
  hits: number;
  /** ADR-0011: baseline entries this rule would hit that an exclude_paths glob took first (not in `hits`). */
  hitsExcluded: number;
  /** Whole days until expiry (negative = expired); null = no expiry. */
  daysLeft: number | null;
  mark: 'expired' | 'within7' | 'within14' | 'none' | 'ok';
}

export interface DashboardData {
  schema: 1;
  generatedAt: string;
  staleDays: number;
  masked: boolean;
  profileFilter: string[] | null;
  maxFindings: number;
  scanners: { id: string; findingName: string; documented: boolean }[];
  standingNotes: string[];
  profiles: ProfileView[];
  verdicts: Verdict[];
  verdictSummary: { ok: number; total: number };
  groups: GroupView[];
  findings: FindingRow[];
  acceptance: AcceptanceRow[];
}

export interface BuildOptions {
  now: Date;
  masker?: Masker;
  maxFindings?: number;
  /** The --profile list, when the page was narrowed (shown as "judged on some profiles only"). */
  profileFilter?: string[] | null;
}

const findingNameOf = (id: string): string => SCANNER_FINDING_NAMES[id] ?? id;

/** Only the secpatrol-written head of a skip / failure reason (§9): text before the first ": ". */
export function reasonHead(reason: string): string {
  const sep = reason.indexOf(': ');
  return (sep >= 0 ? reason.slice(0, sep) : reason).slice(0, REASON_HEAD_MAX);
}

function isStale(at: string | null, now: Date): boolean {
  if (at === null) return true;
  const t = Date.parse(at);
  return Number.isNaN(t) || now.getTime() - t > STALE_DAYS * DAY_MS;
}

/** The 7 cell states of one scanner in one report (§7). */
export function cellFor(report: ReportInput, id: string): Cell {
  const failed = report.scannersFailed.find((s) => s.scanner === id);
  if (failed) return { state: 'failed', category: classifyReason(failed.reason), head: reasonHead(failed.reason) };
  const skipped = report.scannersSkipped.find((s) => s.scanner === id);
  if (skipped) {
    if (skipped.reason === NO_ADAPTER_REASON) return { state: 'not-implemented' };
    return { state: 'skipped', category: classifyReason(skipped.reason), head: reasonHead(skipped.reason) };
  }
  if (report.scannersRun.includes(id)) {
    const name = findingNameOf(id);
    const uninspected = Array.isArray(report.uninspectedScopes) ? report.uninspectedScopes.filter((u) => u.scanner === name).length : 0;
    const checks = report.executedChecks?.[id];
    const note = Array.isArray(report.scannerNotes) ? report.scannerNotes.find((n) => n.scanner === id)?.note : undefined;
    return {
      state: uninspected > 0 ? 'partial' : 'ran',
      uninspected,
      ...(checks !== undefined ? { executedChecks: checks } : {}),
      ...(note !== undefined ? { note: String(note).slice(0, NOTE_MAX) } : {}),
    };
  }
  if (Array.isArray(report.scannersDisabled) && report.scannersDisabled.includes(id)) return { state: 'disabled' };
  return { state: 'no-record' };
}

/** Daily trend from runs/index.json (ADR-0007 §5): last run of the day for levels, sum for new. */
export function buildTrend(runs: readonly { runAt: string; counts: { new: number }; remediation?: { holes: number; ignored: number; stalled: number; fixedTotal: number } }[]): TrendDay[] {
  const byDay = new Map<string, typeof runs[number][]>();
  for (const r of runs) {
    const day = r.runAt.slice(0, 10);
    const list = byDay.get(day) ?? [];
    list.push(r);
    byDay.set(day, list);
  }
  return [...byDay.entries()]
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([day, list]) => {
      const last = [...list].sort((a, b) => (a.runAt < b.runAt ? 1 : -1))[0]!;
      const rem = last.remediation;
      return {
        day,
        runs: list.length,
        holes: rem?.holes ?? null,
        ignored: rem?.ignored ?? null,
        stalled: rem?.stalled ?? null,
        fixedTotal: rem?.fixedTotal ?? null,
        new: list.reduce((n, r) => n + r.counts.new, 0),
      };
    });
}

/**
 * --max-findings (§11): an equal share per profile; a profile with fewer findings than its share
 * takes all of them and the rest goes to the others. Returns how many to embed per profile.
 */
export function allocateFindings(totals: readonly number[], limit: number): number[] {
  const out = totals.map(() => 0);
  let left = Math.max(0, Math.floor(limit));
  let open = totals.map((_, i) => i).filter((i) => totals[i]! > 0);
  while (left > 0 && open.length > 0) {
    const share = Math.max(1, Math.floor(left / open.length));
    const still: number[] = [];
    for (const i of open) {
      if (left === 0) break;
      const want = totals[i]! - out[i]!;
      const give = Math.min(want, share, left);
      out[i]! += give;
      left -= give;
      if (out[i]! < totals[i]!) still.push(i);
    }
    open = still;
  }
  return out;
}

function locOf(f: Finding): string {
  if (f.location.url) return f.location.url;
  if (f.location.path) return f.location.line ? `${f.location.path}:${f.location.line}` : f.location.path;
  return '';
}

/** "list + carriedForward = headline" (§5), only for same-run profiles with carriedForward. */
export function reconcile(report: ReportInput, headline: Record<string, unknown> | null): ReconcileRow[] | null {
  if (!Array.isArray(report.carriedForward) || headline === null) return null;
  const list = { holes: 0, ignored: 0, tasked: 0, stalled: 0 };
  for (const f of report.findings) {
    // An excluded finding (ADR-0011) is neither a hole nor an accepted one: it is in none of the four rows.
    if (f.diffState === 'excluded') continue;
    if (f.diffState === 'ignored') {
      list.ignored += 1;
      continue;
    }
    list.holes += 1;
    if (f.remediation) {
      list.tasked += 1;
      if (f.remediation.stalled) list.stalled += 1;
    }
  }
  const carried = { holes: 0, ignored: 0, tasked: 0, stalled: 0 };
  for (const g of report.carriedForward) {
    carried.holes += g.holes;
    carried.ignored += g.ignored;
    carried.tasked += g.tasked;
    carried.stalled += g.stalled;
  }
  return (['holes', 'ignored', 'tasked', 'stalled'] as const).map((name) => {
    const h = headline[name];
    const hv = typeof h === 'number' ? h : null;
    return { name, list: list[name], carried: carried[name], headline: hv, ok: hv !== null && list[name] + carried[name] === hv };
  });
}

/** §8: the documented checks (DOCUMENTED_SCANNERS; the page reads their count from verdictSummary.total), judged over every profile that enables them. */
export function buildVerdicts(profiles: readonly ProfileView[], reports: ReadonlyMap<string, ReportInput>, now: Date): Verdict[] {
  const blocked = profiles.filter((p) => !p.readable || p.sameRun === false);
  return DOCUMENTED_SCANNERS.map((id) => {
    const name = findingNameOf(id);
    const used = profiles.map((p) => p.name);
    let excluded = 0;
    for (const r of reports.values()) excluded += (r.excludedByDesign ?? []).filter((e) => e.scanner === name).length;
    if (blocked.length > 0) {
      return {
        scanner: id,
        status: 'unknown' as const,
        okProfiles: 0,
        enabledProfiles: 0,
        excluded,
        profiles: used,
        reasons: blocked.map((p) => `${p.name}: ${!p.readable ? '読めない profile がある' : '報告と記録の回が違う'}（有効にしていたかが分からない）`),
      };
    }
    let enabled = 0;
    let ok = 0;
    let notRan = false;
    const reasons: string[] = [];
    for (const p of profiles) {
      const report = reports.get(p.name)!;
      const cell = p.cells[id]!;
      if (cell.state === 'disabled') continue;
      enabled += 1;
      const stale = isStale(report.generatedAt, now);
      const label = (s: string): void => {
        reasons.push(`${p.name}: ${s}`);
      };
      if (cell.state === 'failed') {
        notRan = true;
        label(`失敗（${cell.category}）`);
      } else if (cell.state === 'skipped') {
        notRan = true;
        label(`飛ばした（${cell.category}）`);
      } else if (cell.state === 'not-implemented') {
        notRan = true;
        label('この版に実装が無い');
      } else if (cell.state === 'no-record') {
        label('記録が無い（報告の版が古い）');
      } else if (stale) {
        notRan = true;
        label(`最新の回が ${STALE_DAYS} 日より古い（${report.generatedAt}）`);
      } else if (!Array.isArray(report.uninspectedScopes)) {
        label('見られなかった範囲の記録が無い（報告の版が古い）');
      } else if (cell.state === 'partial') {
        notRan = true;
        label(`見られなかった範囲 ${cell.uninspected} 件`);
      } else if (cell.executedChecks === 0) {
        label('検査の数が 0');
      } else {
        ok += 1;
      }
    }
    if (enabled === 0) {
      return { scanner: id, status: 'not-ran' as const, okProfiles: 0, enabledProfiles: 0, excluded, profiles: used, reasons: ['どの profile でも止めている'] };
    }
    const status = ok === enabled ? ('ok' as const) : notRan ? ('not-ran' as const) : ('unknown' as const);
    return { scanner: id, status, okProfiles: ok, enabledProfiles: enabled, excluded, profiles: used, reasons };
  });
}

function acceptanceRows(profile: string, report: ReportInput, now: Date, m: Masker): AcceptanceRow[] {
  const rules = report.acceptance?.rules ?? [];
  return rules.map((r) => {
    const t = r.expires === null ? null : Date.parse(r.expires);
    const daysLeft = t === null || Number.isNaN(t) ? null : Math.floor((t - now.getTime()) / DAY_MS);
    const msLeft = t === null || Number.isNaN(t) ? null : t - now.getTime();
    const mark: AcceptanceRow['mark'] =
      msLeft === null ? 'none' : !r.active || msLeft <= 0 ? 'expired' : msLeft <= 7 * DAY_MS ? 'within7' : msLeft <= 14 * DAY_MS ? 'within14' : 'ok';
    return {
      profile,
      index: r.index,
      kind: r.kind,
      ruleId: r.ruleId ?? null,
      target: m.id(r.target),
      reason: m.enabled ? m.id(r.reason) : r.reason,
      expires: r.expires,
      active: r.active,
      hits: r.active ? r.hits : 0,
      hitsExcluded: r.active ? (r.hitsExcluded ?? 0) : 0,
      daysLeft,
      mark,
    };
  });
}

function pickHeadline(h: NonNullable<NonNullable<LoadedProfile['index']>['headline']>): Record<string, string | number | null> {
  return {
    asOf: h.asOf,
    health: h.health,
    progress: h.progress,
    holes: h.holes,
    holesDelta: h.holesDelta,
    tasked: h.tasked,
    untriaged: h.untriaged,
    stalled: h.stalled,
    ignored: h.ignored,
    fixedTotal: h.fixedTotal,
    foundTotal: h.foundTotal,
    ignoredByGlob: h.ignoredByGlob,
    ignoredButTasked: h.ignoredButTasked,
    globRulesExpiringSoon: h.globRulesExpiringSoon,
  };
}

// executedChecks is left out: it is absent whenever no scanner that ran returns a count.
const OPTIONAL_FIELDS = ['scannersDisabled', 'acceptance', 'carriedForward', 'excludedPaths'] as const;

/**
 * §1: one profile whose files parse but whose inner shape is broken (`findings: [null]`, a
 * carried group that is not an object, …) must not stop the page. Each profile is first built
 * alone; if that throws, its report is dropped and the profile is shown as unreadable with the
 * file name and kind only (never the exception's message, which can quote the file's content).
 */
export function buildDashboardData(loaded: readonly LoadedProfile[], opts: BuildOptions): DashboardData {
  const safe = loaded.map((lp) => {
    if (lp.report === null) return lp;
    try {
      buildUnchecked([lp], opts);
      return lp;
    } catch {
      return { ...lp, report: null, problems: [...lp.problems, 'reports/report.json: 中身の形が違う（画面を作れない）'] };
    }
  });
  return buildUnchecked(safe, opts);
}

function buildUnchecked(loaded: readonly LoadedProfile[], opts: BuildOptions): DashboardData {
  const { now } = opts;
  const m = opts.masker ?? IDENTITY_MASKER;
  const maxFindings = opts.maxFindings ?? DEFAULT_MAX_FINDINGS;
  const reports = new Map<string, ReportInput>();
  const profiles: ProfileView[] = [];

  for (const lp of loaded) {
    const report = lp.report;
    const headline = lp.index?.headline ? pickHeadline(lp.index.headline) : null;
    const reportAt = report?.generatedAt ?? null;
    const recordAt = lp.index?.headline?.asOf ?? null;
    const sameRun = report !== null && lp.index !== null ? reportAt === recordAt : null;
    const cells: Record<string, Cell> = {};
    for (const id of SCANNER_IDS) cells[id] = report ? cellFor(report, id) : { state: 'unreadable' };
    if (report) reports.set(lp.name, report);
    profiles.push({
      name: lp.name,
      // §8: both files are needed to judge a profile; a missing or broken index is as unreadable as the report.
      readable: report !== null && lp.index !== null,
      problems: [...lp.problems],
      reportAt,
      recordAt,
      sameRun,
      stale: isStale(recordAt ?? reportAt, now),
      headline,
      counts: report
        ? { new: report.counts.new, continuing: report.counts.continuing, ignored: report.counts.ignored, resolved: report.counts.resolved, excluded: report.counts.excluded ?? 0 }
        : null,
      excludedPaths: report && Array.isArray(report.excludedPaths)
        ? report.excludedPaths.map((r) => ({
            glob: m.enabled ? m.id(r.glob) : r.glob,
            reason: m.enabled ? m.id(r.reason) : r.reason,
            total: r.total,
            newCount: r.newCount,
            bySeverity: { ...r.bySeverity },
            byScanner: { ...r.byScanner },
          }))
        : null,
      excludedPathsSummary: report?.excludedPathsSummary ? { ...report.excludedPathsSummary } : null,
      trend: lp.index ? buildTrend(lp.index.runs) : [],
      cells,
      uninspected: (report?.uninspectedScopes ?? []).map((u) => ({
        scanner: u.scanner,
        scope: u.scope,
        kind: u.reason?.kind ?? null,
        actions: [...(u.reason?.actions ?? [])],
        operations: [...(u.reason?.operations ?? [])],
        code: u.reason?.code ?? null,
        sample: u.reason?.sample ?? null,
        errors: u.reason?.errors ?? null,
      })),
      excluded: (report?.excludedByDesign ?? []).map((e) => ({ scanner: e.scanner, kind: e.kind, name: e.name, reason: e.reason, scopes: [...(e.scopes ?? [])] })),
      crossCheckNotes: [...(report?.crossCheckNotes ?? [])],
      carried: report && Array.isArray(report.carriedForward)
        ? report.carriedForward.map((g) => ({ scanner: g.scanner, ...(g.scope !== undefined ? { scope: g.scope } : {}), severity: g.severity, holes: g.holes, ignored: g.ignored, tasked: g.tasked, stalled: g.stalled, ...(g.excluded !== undefined ? { excluded: g.excluded } : {}) }))
        : null,
      reconcile: report && sameRun === true ? reconcile(report, headline) : null,
      missingFields: report ? OPTIONAL_FIELDS.filter((k) => report[k] === undefined) : [],
      findingsTotal: report?.findings.length ?? 0,
      findingsShown: 0,
    });
  }

  // Groups over ALL findings; rows embedded up to the per-profile allocation.
  const groups: GroupView[] = [];
  const groupIndex = new Map<string, number>();
  const sorted = profiles.map((p) => (reports.has(p.name) ? sortForReport(reports.get(p.name)!.findings) : []));
  const alloc = allocateFindings(sorted.map((s) => s.length), maxFindings);
  const findings: FindingRow[] = [];
  profiles.forEach((p, pi) => {
    const list = sorted[pi]!;
    list.forEach((f, fi) => {
      const key = `${p.name}\0${f.scanner}\0${f.ruleId}`;
      let gi = groupIndex.get(key);
      if (gi === undefined) {
        gi = groups.length;
        groupIndex.set(key, gi);
        groups.push({ profile: p.name, scanner: f.scanner, ruleId: f.ruleId, cells: {}, total: 0, maxPriority: f.priority, shown: 0 });
      }
      const g = groups[gi]!;
      const state = f.diffState ?? 'new';
      const ck = `${state}|${f.severity}`;
      const cell = g.cells[ck] ?? [0, 0, 0];
      cell[0] += 1;
      if (isOpenHole(state) && f.remediation) {
        cell[1] += 1;
        if (f.remediation.stalled) cell[2] += 1;
      }
      g.cells[ck] = cell;
      g.total += 1;
      if (f.priority > g.maxPriority) g.maxPriority = f.priority;
      if (fi >= alloc[pi]!) return;
      g.shown += 1;
      p.findingsShown += 1;
      const url = f.location.url ?? null;
      findings.push({
        g: gi,
        sev: f.severity,
        pr: f.priority,
        st: state,
        title: f.title,
        loc: m.enabled ? maskLoc(f, m) : locOf(f),
        url: url === null ? null : m.id(url),
        scope: f.scope ?? null,
        pkg: f.package ? `${f.package.name}@${f.package.version} ${f.package.vulnId}` : null,
        kev: f.kev === true,
        epss: typeof f.epss === 'number' ? f.epss : null,
        fp: m.id(f.fingerprint),
        firstSeen: typeof f.firstSeen === 'string' ? f.firstSeen : null,
        task: f.remediation
          ? { url: m.id(f.remediation.task), since: f.remediation.since, due: f.remediation.due ?? null, stalled: f.remediation.stalled === true }
          : null,
        acc: Array.isArray(f.acceptedBy) ? f.acceptedBy.filter((x) => Number.isInteger(x)) : [],
        msg: m.enabled || typeof f.message !== 'string' ? null : f.message.slice(0, MESSAGE_MAX),
        notes: m.enabled ? [] : (f.notes ?? []).map((n) => String(n).slice(0, NOTE_MAX)),
      });
    });
  });
  groups.sort((a, b) => b.maxPriority - a.maxPriority || a.profile.localeCompare(b.profile) || a.scanner.localeCompare(b.scanner) || a.ruleId.localeCompare(b.ruleId));
  // Re-point rows at the sorted group order.
  const order = new Map<number, number>();
  groups.forEach((g, i) => order.set(groupIndex.get(`${g.profile}\0${g.scanner}\0${g.ruleId}`)!, i));
  for (const f of findings) f.g = order.get(f.g)!;

  const acceptance = profiles
    .filter((p) => reports.has(p.name))
    .flatMap((p) => acceptanceRows(p.name, reports.get(p.name)!, now, m))
    .sort((a, b) => {
      const ta = a.expires === null ? Number.POSITIVE_INFINITY : Date.parse(a.expires);
      const tb = b.expires === null ? Number.POSITIVE_INFINITY : Date.parse(b.expires);
      return ta - tb || a.profile.localeCompare(b.profile) || a.index - b.index;
    });

  const verdicts = buildVerdicts(profiles, reports, now);
  const data: DashboardData = {
    schema: 1,
    generatedAt: now.toISOString(),
    staleDays: STALE_DAYS,
    masked: m.enabled,
    profileFilter: opts.profileFilter && opts.profileFilter.length > 0 ? [...opts.profileFilter] : null,
    maxFindings,
    scanners: SCANNER_IDS.map((id) => ({ id, findingName: findingNameOf(id), documented: (DOCUMENTED_SCANNERS as readonly string[]).includes(id) })),
    standingNotes: [...STANDING_NOTES],
    profiles,
    verdicts,
    verdictSummary: { ok: verdicts.filter((v) => v.status === 'ok').length, total: DOCUMENTED_SCANNERS.length },
    groups,
    findings,
    acceptance,
  };
  return m.enabled ? maskNet(data, m) : data;
}

function maskLoc(f: Finding, m: Masker): string {
  if (f.location.url) return m.id(f.location.url);
  if (f.location.path) return f.location.line ? `${m.id(f.location.path)}:${f.location.line}` : m.id(f.location.path);
  return '';
}

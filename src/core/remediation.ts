// .secscan-remediation.yaml handling (ADR-0007). Links open findings to the task that fixes them,
// so a run can count holes as tasked / untriaged / stalled. Matching mirrors the ignore file:
//   - `fingerprint:` — one finding identity.
//   - `match: {ruleId, path}` — wide; matched through the entry's matchKey so it also applies to
//     findings carried forward from a scanner that failed this run.
//   - `match: {ruleId, pathGlob}` is NOT supported here (ignore file only; ADR-0004 Amendment 5).
// Error messages name the entry index and field only — never values (task URLs, notes).
import { parse as parseYaml } from 'yaml';
import { matchKeyOf } from './state.js';

/** A task stuck longer than this without `due` counts as stalled. */
export const STALL_AFTER_MS = 3 * 60 * 60 * 1000;
const ISO_TIME_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d+)?)?(Z|[+-]\d{2}:\d{2})$/;

export interface RemediationRule {
  profile: string;
  fingerprint?: string;
  /** sha256(ruleId \0 path) prefix, precomputed from `match:`. */
  matchKey?: string;
  /** The fix task (an https:// URL, validated at parse). Shown on the dashboard (ADR-0008). */
  task: string;
  since: number;
  due?: number;
}

export interface RemediationParseResult {
  ok: boolean;
  rules: RemediationRule[];
  errors: string[];
}

/** An ISO 8601 date-time string; a date alone (`2026-11-07`) is rejected (ADR-0007 §1). */
function timeOf(v: unknown): number | null {
  if (typeof v !== 'string' || !ISO_TIME_RE.test(v.trim())) return null;
  const t = Date.parse(v);
  return Number.isNaN(t) ? null : t;
}

/** Parse the remediation file. Empty/absent content is valid (zero rules). */
export function parseRemediations(raw: string, now: Date): RemediationParseResult {
  const errors: string[] = [];
  let doc: unknown;
  try {
    doc = parseYaml(raw);
  } catch {
    // The YAML error text can quote the offending line (a URL or note): do not echo it.
    return { ok: false, rules: [], errors: ['YAML parse error'] };
  }
  if (doc === null || doc === undefined) return { ok: true, rules: [], errors: [] };
  const list = (doc as { remediations?: unknown }).remediations;
  if (list === undefined) return { ok: true, rules: [], errors: [] };
  if (!Array.isArray(list)) return { ok: false, rules: [], errors: ['remediations: must be a list'] };

  const rules: RemediationRule[] = [];
  list.forEach((item, i) => {
    const at = `remediations[${i}]`;
    if (item === null || typeof item !== 'object' || Array.isArray(item)) {
      errors.push(`${at}: must be a mapping`);
      return;
    }
    const e = item as Record<string, unknown>;
    if (typeof e.profile !== 'string' || e.profile.trim() === '') {
      errors.push(`${at}: profile is required`);
      return;
    }
    const hasFp = typeof e.fingerprint === 'string' && e.fingerprint.trim() !== '';
    const m = e.match as { ruleId?: unknown; path?: unknown; pathGlob?: unknown } | undefined;
    if (m !== undefined && m !== null && typeof m === 'object' && 'pathGlob' in m) {
      errors.push(`${at}: match.pathGlob is not supported in the remediation file (use path or fingerprint)`);
      return;
    }
    const hasMatch =
      m !== undefined && m !== null && typeof m === 'object' && typeof m.ruleId === 'string' && typeof m.path === 'string';
    if (hasFp === hasMatch) {
      errors.push(`${at}: exactly one of fingerprint or match {ruleId, path} is required`);
      return;
    }
    if (typeof e.task !== 'string' || !/^https:\/\/\S+$/.test(e.task)) {
      errors.push(`${at}: task must be an https:// URL`);
      return;
    }
    const since = timeOf(e.since);
    if (since === null) {
      errors.push(`${at}: since must be an ISO 8601 date-time (a date alone is not enough)`);
      return;
    }
    if (since > now.getTime()) {
      errors.push(`${at}: since is in the future`);
      return;
    }
    let due: number | undefined;
    if (e.due !== undefined && e.due !== null) {
      const d = timeOf(e.due);
      if (d === null) {
        errors.push(`${at}: due must be an ISO 8601 date-time`);
        return;
      }
      due = d;
    }
    rules.push({
      profile: e.profile,
      ...(hasFp ? { fingerprint: (e.fingerprint as string).trim() } : { matchKey: matchKeyOf(m!.ruleId as string, m!.path as string) }),
      task: e.task,
      since,
      ...(due !== undefined ? { due } : {}),
    });
  });
  return { ok: errors.length === 0, rules: errors.length === 0 ? rules : [], errors };
}

export interface RemediationTarget {
  fingerprint: string;
  matchKey?: string | undefined;
  firstSeen: string;
}

/** The task linked to an open finding, or null. A rule never links a finding first seen after `since`. */
export function findRemediation(
  rules: readonly RemediationRule[],
  profile: string,
  target: RemediationTarget,
): RemediationRule | null {
  const firstSeen = Date.parse(target.firstSeen);
  for (const r of rules) {
    if (r.profile !== profile) continue;
    const hit =
      (r.fingerprint !== undefined && r.fingerprint === target.fingerprint) ||
      (r.matchKey !== undefined && target.matchKey !== undefined && r.matchKey === target.matchKey);
    if (!hit) continue;
    if (!Number.isNaN(firstSeen) && firstSeen > r.since) continue;
    return r;
  }
  return null;
}

/** Stalled: past `due`, or (no `due`) more than STALL_AFTER_MS since `since`. */
export function isStalled(rule: RemediationRule, now: Date): boolean {
  if (rule.due !== undefined) return now.getTime() > rule.due;
  return now.getTime() - rule.since > STALL_AFTER_MS;
}

export interface RemediationSummary {
  holes: number;
  tasked: number;
  untriaged: number;
  stalled: number;
  ignored: number;
  ignoredNoExpiry: number;
  fixedThisRun: number;
  fixedTotal: number;
  ignoredGoneTotal: number;
  /**
   * ADR-0011. Optional so run records written before it stay valid. Every summary this module builds
   * sets them. excluded: baseline entries kept out of the count by exclude_paths (not holes, not
   * ignored). excludedGoneTotal: cumulative entries that disappeared while excluded (never counted as fixed).
   */
  excluded?: number;
  excludedGoneTotal?: number;
  foundTotal: number;
  uninspected: number;
  /**
   * ADR-0007 Amendment 1. Optional so run records written before it stay valid. Every summary
   * this module builds sets them.
   * ignoredByGlob: baseline entries counted as `ignored` that carry an active glob key (also when a
   * fingerprint/path rule hits them too). ignoredButTasked: `ignored` entries with a remediation
   * task. globRulesExpiringSoon: active glob rules expiring within 14 days.
   */
  ignoredByGlob?: number;
  ignoredButTasked?: number;
  globRulesExpiringSoon?: number;
  /** false when the remediation file was missing or invalid this run (everything counts as untriaged). */
  remediationFileLoaded: boolean;
}

export interface SummaryInput {
  profile: string;
  now: Date;
  /** Baseline read at the start of the run (its entries are the ones that may have been resolved). */
  prev: {
    findings: Record<string, { matchKey?: string; globKeys?: string[]; excludeKeys?: string[] }>;
    totals?: { fixedTotal: number; ignoredGoneTotal: number; excludedGoneTotal?: number };
  };
  /** Baseline about to be saved. */
  next: { findings: Record<string, { firstSeen: string; matchKey?: string; globKeys?: string[]; excludeKeys?: string[] }> };
  resolvedFingerprints: readonly string[];
  isIgnored: (
    fingerprint: string,
    matchKey: string | undefined,
    globKeys?: readonly string[] | undefined,
  ) => { noExpiry: boolean; byGlob?: boolean } | null;
  rules: readonly RemediationRule[];
  /**
   * exclude_paths (ADR-0011): true when any stored excludeKey is a glob configured now. Absent =>
   * nothing is excluded. Precedence excluded > ignored: an excluded entry is neither a hole nor ignored.
   */
  isExcluded?: (excludeKeys?: readonly string[] | undefined) => boolean;
  remediationFileLoaded: boolean;
  uninspected: number;
  /** From the ignore index (ADR-0007 Amendment 1). Absent => 0. */
  globRulesExpiringSoon?: number;
  /** classifyEntries over the same input, when the caller already has it (computed otherwise). */
  classified?: ReadonlyMap<string, EntryClass>;
}

/** How one baseline entry counts (ADR-0007 §3): accepted, or a hole with / without a task. */
export interface EntryClass {
  /** The ignore hit (accepted), or null (a hole). */
  ignored: { noExpiry: boolean; byGlob?: boolean } | null;
  /** The remediation rule linked to the entry (also set for accepted entries: ignoredButTasked). */
  rule: RemediationRule | null;
  /** A hole whose task is stalled. Always false for accepted entries. */
  stalled: boolean;
  /** Kept out of the count by exclude_paths (ADR-0011). Then `ignored` is null and `stalled` false. */
  excluded: boolean;
}

export type ClassifyInput = Pick<SummaryInput, 'profile' | 'now' | 'next' | 'isIgnored' | 'rules' | 'isExcluded'>;

/**
 * The one place that decides how each baseline entry counts (ADR-0008 §5). The headline counts,
 * the per-finding notes in report.json and the carried-forward summary are all built from this.
 */
export function classifyEntries(input: ClassifyInput): Map<string, EntryClass> {
  const out = new Map<string, EntryClass>();
  for (const [fp, entry] of Object.entries(input.next.findings)) {
    const excluded = input.isExcluded?.(entry.excludeKeys) === true;
    const ig = excluded ? null : input.isIgnored(fp, entry.matchKey, entry.globKeys);
    const rule = findRemediation(input.rules, input.profile, { fingerprint: fp, matchKey: entry.matchKey, firstSeen: entry.firstSeen });
    out.set(fp, { ignored: ig, rule, stalled: !excluded && !ig && rule !== null && isStalled(rule, input.now), excluded });
  }
  return out;
}

/**
 * Count holes / tasked / untriaged / stalled over the saved baseline and update the cumulative
 * totals (ADR-0007 §3). Returns the summary and the totals to store with the new baseline.
 */
export function summarizeRemediation(input: SummaryInput): {
  summary: RemediationSummary;
  totals: { fixedTotal: number; ignoredGoneTotal: number; excludedGoneTotal: number };
} {
  let excludedCount = 0;
  let holes = 0;
  let tasked = 0;
  let stalled = 0;
  let ignored = 0;
  let ignoredNoExpiry = 0;
  let ignoredByGlob = 0;
  let ignoredButTasked = 0;
  const classified = input.classified ?? classifyEntries(input);
  for (const c of classified.values()) {
    if (c.excluded) {
      excludedCount += 1;
      continue;
    }
    if (c.ignored) {
      ignored += 1;
      if (c.ignored.noExpiry) ignoredNoExpiry += 1;
      if (c.ignored.byGlob === true) ignoredByGlob += 1;
      if (c.rule) ignoredButTasked += 1;
      continue;
    }
    holes += 1;
    if (c.rule) {
      tasked += 1;
      if (c.stalled) stalled += 1;
    }
  }
  let fixedThisRun = 0;
  let ignoredGone = 0;
  let excludedGone = 0;
  for (const fp of input.resolvedFingerprints) {
    const prevEntry = input.prev.findings[fp];
    // Excluded first: a finding that disappears from an excluded place is not "fixed" (ADR-0011). This looks
    // at the keys the entry carried LAST run, not at today's config: a glob removed in the same run in which
    // the file is deleted must not turn the finding into a fix.
    if ((prevEntry?.excludeKeys ?? []).length > 0) excludedGone += 1;
    else if (input.isIgnored(fp, prevEntry?.matchKey, prevEntry?.globKeys)) ignoredGone += 1;
    else fixedThisRun += 1;
  }
  const fixedTotal = (input.prev.totals?.fixedTotal ?? 0) + fixedThisRun;
  const ignoredGoneTotal = (input.prev.totals?.ignoredGoneTotal ?? 0) + ignoredGone;
  const excludedGoneTotal = (input.prev.totals?.excludedGoneTotal ?? 0) + excludedGone;
  return {
    summary: {
      holes,
      tasked,
      untriaged: holes - tasked,
      stalled,
      ignored,
      ignoredNoExpiry,
      fixedThisRun,
      fixedTotal,
      ignoredGoneTotal,
      excluded: excludedCount,
      excludedGoneTotal,
      // Everything ever found: what was fixed, what went away accepted or excluded, and what is still here.
      foundTotal: fixedTotal + ignoredGoneTotal + excludedGoneTotal + holes + ignored + excludedCount,
      uninspected: input.uninspected,
      ignoredByGlob,
      ignoredButTasked,
      globRulesExpiringSoon: input.globRulesExpiringSoon ?? 0,
      remediationFileLoaded: input.remediationFileLoaded,
    },
    totals: { fixedTotal, ignoredGoneTotal, excludedGoneTotal },
  };
}

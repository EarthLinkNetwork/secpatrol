// exclude_paths (ADR-0011): places whose findings are kept out of the open count.
// A finding in such a place is classified `excluded` by diffFindings (it stays in the baseline);
// it never reaches exit 1 or a notification. Matching is the `*`-only globMatch of ADR-0004
// Amendment 5. The baseline stores a hash of the glob (never the path, ADR-0007).
import { createHash } from 'node:crypto';
import type { Finding, Severity } from './finding.js';
import { globMatch } from './ignore.js';

/**
 * Finding-level names of the scanners that read the repository tree (cmd.kind === 'path' in
 * exec.ts, plus the in-process install_guard). Only these findings carry a repo-relative path an exclude glob can name. prowler (the
 * path is an ARN), zap and nuclei (URLs) are not here and are never excluded.
 */
export const REPO_FINDING_NAMES: ReadonlySet<string> = new Set([
  'semgrep',
  'gitleaks',
  'npm-audit',
  'trivy-fs',
  'trivy-config',
  'checkov',
  'zizmor',
  'osv-scanner',
  'install-guard',
]);

/** A report is flagged when more than this share of the repo scanners' findings is excluded. */
export const EXCLUDED_SHARE_WARN = 0.5;

export interface ExcludeRule {
  glob: string;
  reason: string;
}

/** Baseline key of an exclude glob: sha256("exclude\0" glob) prefix. Path is never stored. */
export function excludeKeyOf(glob: string): string {
  return createHash('sha256').update(`exclude\0${glob}`).digest('hex').slice(0, 16);
}

export interface ExcludeIndex {
  /** Sorted keys of every configured glob that matches the finding's path (empty = not excluded). */
  keysOf: (f: Finding) => string[];
  isExcluded: (f: Finding) => boolean;
  /** For baseline entries: excluded when any stored key is a glob configured now. */
  entryExcluded: (excludeKeys?: readonly string[] | undefined) => boolean;
  rules: readonly ExcludeRule[];
  /** The configured globs that match the finding, in configuration order. */
  globsOf: (f: Finding) => string[];
}

/** The path as the glob sees it: a leading `./` is dropped (adapters do not emit `\`). */
export function pathForGlob(p: string): string {
  let out = p;
  while (out.startsWith('./')) out = out.slice(2);
  return out;
}

export function buildExcludeIndex(rules: readonly ExcludeRule[]): ExcludeIndex {
  const entries = rules.map((r) => ({ glob: r.glob, key: excludeKeyOf(r.glob) }));
  const active = new Set(entries.map((e) => e.key));
  const globsOf = (f: Finding): string[] => {
    if (entries.length === 0 || !REPO_FINDING_NAMES.has(f.scanner)) return [];
    const path = f.location.path;
    if (path === undefined) return [];
    const p = pathForGlob(path);
    return entries.filter((e) => globMatch(e.glob, p)).map((e) => e.glob);
  };
  const keysOf = (f: Finding): string[] => [...new Set(globsOf(f).map(excludeKeyOf))].sort();
  return {
    keysOf,
    isExcluded: (f) => globsOf(f).length > 0,
    entryExcluded: (keys) => keys !== undefined && keys.some((k) => active.has(k)),
    rules,
    globsOf,
  };
}

export interface ExcludedPathRow {
  glob: string;
  reason: string;
  /** Findings of this run kept out by this glob (a finding matching two globs counts in both). */
  total: number;
  /** Of those, the ones that were not in the baseline before this run (first seen now). */
  newCount: number;
  bySeverity: Record<Severity, number>;
  byScanner: Record<string, number>;
}

export interface ExcludedPathsSummary {
  /** Findings of this run in state `excluded`. */
  excluded: number;
  /** Findings of this run from the repo-reading scanners (all states). */
  repoFindings: number;
  /** True when excluded / repoFindings is above EXCLUDED_SHARE_WARN. */
  overHalf: boolean;
  /** Findings that were excluded last run and are open holes now (the exclusion was lifted). */
  returned: number;
}

function zeroBySeverity(): Record<Severity, number> {
  return { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
}

export interface BuildExcludedInput {
  index: ExcludeIndex;
  /** This run's findings, already annotated with diffState. */
  findings: readonly Finding[];
  /** Fingerprints that were not in the baseline before this run. */
  prevFingerprints: ReadonlySet<string>;
  /** Fingerprints whose baseline entry carried excludeKeys (excluded last run). */
  prevExcludedFingerprints: ReadonlySet<string>;
}

/** The per-glob rows (0-row globs included) and the report-level numbers. */
export function buildExcludedPaths(input: BuildExcludedInput): { rows: ExcludedPathRow[]; summary: ExcludedPathsSummary } {
  const rows = input.index.rules.map<ExcludedPathRow>((r) => ({
    glob: r.glob,
    reason: r.reason,
    total: 0,
    newCount: 0,
    bySeverity: zeroBySeverity(),
    byScanner: {},
  }));
  const byGlob = new Map(rows.map((r) => [r.glob, r]));
  let excluded = 0;
  let repoFindings = 0;
  let returned = 0;
  for (const f of input.findings) {
    if (REPO_FINDING_NAMES.has(f.scanner)) repoFindings += 1;
    if (f.diffState === 'excluded') {
      excluded += 1;
      const isNew = !input.prevFingerprints.has(f.fingerprint);
      for (const g of input.index.globsOf(f)) {
        const row = byGlob.get(g);
        if (row === undefined) continue;
        row.total += 1;
        if (isNew) row.newCount += 1;
        row.bySeverity[f.severity] += 1;
        row.byScanner[f.scanner] = (row.byScanner[f.scanner] ?? 0) + 1;
      }
    } else if ((f.diffState === 'new' || f.diffState === 'continuing') && input.prevExcludedFingerprints.has(f.fingerprint)) {
      returned += 1;
    }
  }
  return {
    rows,
    summary: { excluded, repoFindings, overHalf: repoFindings > 0 && excluded / repoFindings > EXCLUDED_SHARE_WARN, returned },
  };
}

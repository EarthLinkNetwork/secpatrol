// Scan state persistence (ADR-0004 §4). Stored at <state_dir>/<profile>/latest.json.
// Tracks per-fingerprint first/last-seen (for diff) plus an AI spend ledger (ADR-0005).
import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync, existsSync } from 'node:fs';
import { dirname, join } from 'node:path';
import type { Finding, Severity } from './finding.js';

export interface StateEntry {
  firstSeen: string;
  lastSeen: string;
  severity: Severity;
  /** Finding-level scanner name (e.g. 'npm-audit'). Absent in pre-0.2 state files. */
  scanner?: string;
  /** service×region carry-forward unit (partial-failure scopes, prowler only). Absent for repo scanners. */
  scope?: string;
  /**
   * sha256(ruleId \0 path) prefix (ADR-0007 §2): lets `match: {ruleId, path}` ignore and
   * remediation rules apply to entries carried forward from a scanner that did not run. The
   * path itself is never stored. Absent for findings without a path and in older state files.
   */
  matchKey?: string;
  /**
   * Keys (globKeyOf) of the active `match: {ruleId, pathGlob}` ignore rules that hit this finding
   * when it was last seen (ADR-0004 Amendment 5 / ADR-0007 Amendment 1). Sorted. Carried forward
   * verbatim with the entry, so a carried entry stays accepted while ANY of these rules is active.
   * Absent when no glob rule hit (and in older state files).
   */
  globKeys?: string[];
  /**
   * Keys (excludeKeyOf) of the `target.exclude_paths` globs that hit this finding when it was last
   * seen (ADR-0011). Sorted. Carried forward verbatim, so a carried entry stays `excluded` while
   * ANY of these globs is still configured. Absent when no glob hit (and in older state files).
   */
  excludeKeys?: string[];
}

/** Cumulative counters kept with the baseline (ADR-0007 §3): never derived from the history. */
export interface StateTotals {
  /** Findings that disappeared while NOT ignored. */
  fixedTotal: number;
  /** Findings that disappeared while ignored. */
  ignoredGoneTotal: number;
  /** Findings that disappeared while excluded (ADR-0011). Absent in older state files (read as 0). */
  excludedGoneTotal?: number;
}

/** matchKey for a (ruleId, path) pair — the same value ignore/remediation `match:` rules compute. */
export function matchKeyOf(ruleId: string, path: string): string {
  return createHash('sha256').update(`${ruleId}\0${path}`).digest('hex').slice(0, 16);
}

/** Per-scanner run metadata persisted across runs (partial-failure safety nets). */
export interface ScannerMetaEntry {
  /** Distinct checks the scanner executed last run (prowler check-count drop net). */
  executedChecks?: number;
}

export interface SpendEntry {
  at: string;
  usd: number;
  note: string;
}

export interface ScanState {
  version: 1;
  profile: string;
  generatedAt: string;
  findings: Record<string, StateEntry>;
  spend: { totalUsd: number; entries: SpendEntry[] };
  /** Keyed by finding-level scanner name (e.g. 'prowler'). Absent in pre-0.3 state files. */
  scannerMeta?: Record<string, ScannerMetaEntry>;
  /** ADR-0007 cumulative counters. Absent in older state files (read as zero). */
  totals?: StateTotals;
}

export function emptyState(profile: string): ScanState {
  return {
    version: 1,
    profile,
    generatedAt: new Date(0).toISOString(),
    findings: {},
    spend: { totalUsd: 0, entries: [] },
  };
}

/** latest.json path for a profile under a state directory. */
export function statePath(stateDir: string, profile: string): string {
  return join(stateDir, profile, 'latest.json');
}

/** Read prior state; returns an empty state (never throws) when no file exists. */
export function readState(stateDir: string, profile: string): ScanState {
  const path = statePath(stateDir, profile);
  if (!existsSync(path)) return emptyState(profile);
  const parsed = JSON.parse(readFileSync(path, 'utf8')) as Partial<ScanState>;
  const base = emptyState(profile);
  return {
    version: 1,
    profile: parsed.profile ?? profile,
    generatedAt: parsed.generatedAt ?? base.generatedAt,
    findings: parsed.findings ?? {},
    spend: parsed.spend ?? base.spend,
    ...(parsed.scannerMeta !== undefined ? { scannerMeta: parsed.scannerMeta } : {}),
    ...(isTotals(parsed.totals) ? { totals: parsed.totals } : {}),
  };
}

function isTotals(v: unknown): v is StateTotals {
  if (typeof v !== 'object' || v === null) return false;
  const t = v as Record<string, unknown>;
  return (
    Number.isInteger(t.fixedTotal) &&
    Number.isInteger(t.ignoredGoneTotal) &&
    (t.excludedGoneTotal === undefined || Number.isInteger(t.excludedGoneTotal))
  );
}

export function writeState(stateDir: string, profile: string, state: ScanState): void {
  const path = statePath(stateDir, profile);
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, JSON.stringify(state, null, 2) + '\n', 'utf8');
}

/**
 * Derive the new state from current findings, carrying `firstSeen` forward from
 * `prev` for fingerprints that persist. `spend` is carried over unchanged.
 *
 * `carriedForward` holds prior-state entries whose scanner did NOT execute this run
 * (failed or skipped). They are preserved verbatim so a broken scanner never silently
 * "resolves" its own baseline. Current findings win on fingerprint collision.
 */
export function stateFromFindings(
  profile: string,
  findings: Finding[],
  prev: ScanState,
  now: Date,
  carriedForward: Record<string, StateEntry> = {},
  scannerMeta?: Record<string, ScannerMetaEntry>,
  /** The ignore index's globKeysOf (one place decides; Amendment 5). Omitted => no glob keys. */
  globKeysOf?: (f: Finding) => string[],
  /** The exclude index's keysOf (ADR-0011). Omitted => no exclude keys. */
  excludeKeysOf?: (f: Finding) => string[],
): ScanState {
  const nowIso = now.toISOString();
  const findingsState: Record<string, StateEntry> = { ...carriedForward };
  for (const f of findings) {
    const priorEntry = prev.findings[f.fingerprint];
    const globKeys = globKeysOf?.(f) ?? [];
    const excludeKeys = excludeKeysOf?.(f) ?? [];
    findingsState[f.fingerprint] = {
      firstSeen: priorEntry?.firstSeen ?? nowIso,
      lastSeen: nowIso,
      severity: f.severity,
      scanner: f.scanner,
      ...(f.scope !== undefined ? { scope: f.scope } : {}),
      ...(f.location.path !== undefined ? { matchKey: matchKeyOf(f.ruleId, f.location.path) } : {}),
      ...(globKeys.length > 0 ? { globKeys } : {}),
      ...(excludeKeys.length > 0 ? { excludeKeys } : {}),
    };
  }
  return {
    version: 1,
    profile,
    generatedAt: nowIso,
    findings: findingsState,
    spend: prev.spend,
    ...(scannerMeta !== undefined ? { scannerMeta } : {}),
    // Carried as-is; the CLI adds this run's fixes before saving (ADR-0007 §3).
    ...(prev.totals !== undefined ? { totals: { ...prev.totals } } : {}),
  };
}

// osv-scanner run rules (docs/review/2026-12-09-supply-chain-guard-scope.md §B2–§B5, §D2).
//
// osv-scanner v2.7.1 has exits 0 (nothing found), 1 (found), 127 (general error — also when the DB is
// missing, with stdout `{"results":[]}`) and 128 (no package sources). A DB that is partly missing or
// broken, and a lockfile it cannot read, do NOT reliably change the exit: it keeps 0/1/128 (or 127 when a
// lockfile it could not read is the only error and nothing was found) and writes
// "Error during extraction" / "could not load db" / "could not extract" to stderr, and that part is
// silently missing from the report. So stderr is judged before the exit and the report (§B4).
import { realpathSync } from 'node:fs';
import { join } from 'node:path';
import type { Profile } from '../config/schema.js';
import { globMatch } from './ignore.js';
import { pathForGlob } from './exclude.js';

/** secpatrol's own (empty) osv-scanner config in the scanner scratch dir: the repo's osv-scanner.toml is never read (ADR-0010). */
export const OSV_OWN_CONFIG = 'osv-scanner.toml';

/** Where the README tells how to install osv-scanner (§E2). */
export const OSV_INSTALL_HINT = 'README "Supply-chain attacks at install time"';

/** §D2: the skip reason of a key-less (implicit) osv_scanner whose binary is not installed. */
export const OSV_NOT_INSTALLED_NOTE = `osv-scanner is not installed; install it or set osv_scanner.enabled (${OSV_INSTALL_HINT})`;

/** §B4: the note of an exit 128 that only says "No package sources found". */
export const OSV_NO_LOCKFILE_NOTE = 'no lockfile osv-scanner reads (a symlinked lockfile is not read)';

/** The stderr lines that mean part of the scan is missing from the report (§B4). */
const OSV_ERROR_LINE = /Error during extraction|could not load db|could not extract/;

/**
 * The DB cache dir handed to osv-scanner (§B3): the operator's OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY,
 * else $XDG_CACHE_HOME/osv-scanner, else $HOME/.cache/osv-scanner — the order trivy's cache uses —
 * so moving HOME into the scratch dir does not download the DB again on every run. Nothing else
 * from the parent env is passed.
 */
export function osvEnv(parent: NodeJS.ProcessEnv): Record<string, string | undefined> {
  const cache =
    parent.OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY ||
    (parent.XDG_CACHE_HOME ? join(parent.XDG_CACHE_HOME, 'osv-scanner') : undefined) ||
    (parent.HOME ? join(parent.HOME, '.cache', 'osv-scanner') : undefined);
  return { OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY: cache };
}

/** The roots a path osv-scanner prints may start with: the target as given and its real path. */
function rootsOf(cwd: string): string[] {
  const out = [cwd.replace(/\/+$/, '')];
  try {
    out.push(realpathSync(cwd).replace(/\/+$/, ''));
  } catch {
    // the target vanished: only the given path
  }
  return [...new Set(out)];
}

/** `abs` relative to the scan target, or null when it is not inside it. */
export function relativeToTarget(abs: string, cwd: string): string | null {
  for (const root of rootsOf(cwd)) {
    if (root === '') continue;
    if (abs.startsWith(`${root}/`)) {
      const rel = abs.slice(root.length + 1);
      if (rel === '' || rel.split('/').includes('..')) return null;
      return rel;
    }
  }
  return null;
}

/**
 * The file an extraction-error line names, as an absolute path, or null when the line names no
 * file (a DB that could not be loaded). osv-scanner walks from `/` and prints the path without the
 * leading slash: `Error during extraction: (extracting as javascript/packagelockjson)
 * private/tmp/x/package-lock.json: could not extract: …`.
 */
export function extractionErrorFile(line: string): string | null {
  if (/could not load db/.test(line)) return null;
  const m = /\(extracting as [^)]*\) (?:failed resolution for )?(.+?): (?:could not extract|package )/.exec(line) ?? /^\s*(.+?): could not extract\b/.exec(line);
  if (!m) return null;
  const p = m[1]!.trim();
  return p.startsWith('/') ? p : `/${p}`;
}

export type OsvStderrVerdict = { failed: string } | { note: string; acceptExit?: number[] } | null;

/** Any other stderr line that reads as a failure: its presence keeps an exit 127 FAILED (§B4). */
const OSV_OTHER_FAILURE_LINE = /error|fail|fatal|panic|unable|could not|cannot/i;

/**
 * §B4: any "Error during extraction" / "could not load db" / "could not extract" line FAILS the run,
 * whatever the exit. The only exception is a file osv-scanner could not read that the operator's
 * exclude_paths (ADR-0011 — secpatrol config, never a file of the scanned repo) leaves out: those are
 * named in a note. One line that is not such a file keeps the run FAILED.
 *
 * osv-scanner v2.7.1 exits 127 (not 0) when such an extraction error is all that went wrong and nothing
 * was found (measured: a broken lockfile next to a clean one gives exit 127, `{"results":[]}`, and that one
 * stderr line). So when every error line is an excluded file and no other stderr line reads as a failure,
 * the note also accepts exit 127; the report must still parse with a results array (relativizeOsvReport)
 * and be non-empty, or the run is FAILED as before.
 */
export function osvStderrVerdict(stderr: string, cwd: string, profile: Profile): OsvStderrVerdict {
  const all = stderr.split(/\r?\n/);
  const lines = all.filter((l) => OSV_ERROR_LINE.test(l));
  if (lines.length === 0) return null;
  const globs = (profile.target.exclude_paths ?? []).map((e) => e.glob);
  const excluded: string[] = [];
  for (const line of lines) {
    const abs = extractionErrorFile(line);
    const rel = abs === null ? null : relativeToTarget(abs, cwd);
    const p = rel === null ? null : pathForGlob(rel);
    if (p === null || !globs.some((g) => globMatch(g, p))) {
      return { failed: `osv-scanner could not read part of the input, so its report is incomplete: ${line.trim().slice(0, 400)}` };
    }
    excluded.push(p);
  }
  const note = `osv-scanner could not read these files, left out by exclude_paths: ${[...new Set(excluded)].join(', ')}`;
  const otherFailure = all.some((l) => !OSV_ERROR_LINE.test(l) && OSV_OTHER_FAILURE_LINE.test(l));
  return otherFailure ? { note } : { note, acceptExit: [127] };
}

/** §B4: exit 128 is "ran, nothing to scan" only when stderr says "No package sources found". */
export function osvNothingScannedExit(status: number, stderr: string): string | null {
  if (status !== 128) return null;
  if (!/No package sources found/.test(stderr)) return null;
  return OSV_NO_LOCKFILE_NOTE;
}

interface OsvResult {
  source?: { path?: unknown };
  packages?: { vulnerabilities?: unknown[] }[];
}

/**
 * §B5: the report with every `results[].source.path` (absolute in osv-scanner's output) made
 * relative to the scan target, so the fingerprint does not depend on where the repo was cloned.
 * Throws — the run is FAILED — when the report is not an osv-scanner JSON report, when a path is
 * outside the target, or when exit 1 ("found") comes with no vulnerability at all.
 */
export function relativizeOsvReport(text: string, cwd: string, status: number): string {
  let data: unknown;
  try {
    data = JSON.parse(text);
  } catch {
    throw new Error('osv-scanner report is not JSON');
  }
  if (data === null || typeof data !== 'object' || !Array.isArray((data as { results?: unknown }).results)) {
    throw new Error('osv-scanner report has no results array');
  }
  const results = (data as { results: OsvResult[] }).results;
  let vulns = 0;
  for (const r of results) {
    const p = r?.source?.path;
    if (typeof p !== 'string' || p === '') throw new Error('osv-scanner report has a result without a source path');
    const rel = p.startsWith('/') ? relativeToTarget(p, cwd) : null;
    if (rel === null) throw new Error(`osv-scanner reported a file outside the scan target: ${p.slice(0, 200)}`);
    r.source!.path = rel;
    for (const pkg of r.packages ?? []) vulns += pkg?.vulnerabilities?.length ?? 0;
  }
  if (status === 1 && vulns === 0) {
    throw new Error('osv-scanner exited 1 (found) but the report holds no vulnerability — partial or unreadable scan');
  }
  return JSON.stringify(data);
}

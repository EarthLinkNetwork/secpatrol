// Results of scans that ran elsewhere, read-only (docs/specs/admin-schedule-and-external-store.md §4.3, S-7).
//
// The directory is the one `secscan store pull` writes (`<dir>` = `<out>/current`). The admin has a `:ro`
// mount and no write path to it. Each load:
//   1. resolves realpath(<dir>) once, and reads every file of the load under that resolved directory (one
//      load never mixes two generations);
//   2. lists the sub-directories of `<resolved>/<prefix>` whose names match the profile pattern;
//   3. opens a file only when lstat shows a regular file and realpath shows it inside <resolved>
//      (a link swapped in after `store pull` is refused), with O_NOFOLLOW, and takes at most 50 MiB;
//   4. hands the two files a profile has to the dashboard's own loadStore / buildDashboardData (through a
//      private temp copy, so the loader never follows a path the checks above did not see).
import { closeSync, constants, fstatSync, lstatSync, mkdirSync, mkdtempSync, openSync, readFileSync, readdirSync, realpathSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, sep } from 'node:path';
import { buildDashboardData, DEFAULT_MAX_FINDINGS } from '../dashboard/data.js';
import { loadStore, type LoadedProfile } from '../dashboard/load.js';
import { resultsFromDashboard, type ResultFinding, type ResultsProblem, type ResultsSummary } from './results.js';
import type { Severity } from '../core/finding.js';

export const EXTERNAL_PROFILE_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
export const DEFAULT_EXTERNAL_PREFIX = 'secpatrol';
/** §3.5: an external profile not scanned for longer than this is "not scanned recently". */
export const EXTERNAL_STALE_MS = 2 * 24 * 60 * 60 * 1000;
export const EXTERNAL_RECHECK_MS = 60_000;
const MAX_FILE_BYTES = 50 * 1024 * 1024;

export interface ExternalProfileSummary {
  profile: string;
  /** `runAt` of the newest runs/index.json entry in which a scanner finished (§3.5); null = never scanned. */
  lastScannedAt: string | null;
  neverScanned: boolean;
  /** Not scanned within EXTERNAL_STALE_MS (or never). */
  stale: boolean;
  /** Some checks of the latest report did not run (partial / skipped / failed scanners). */
  partial: boolean;
  reportAt: string | null;
  open: number | null;
  new: number;
  existing: number;
  bySeverity: Record<Severity, { total: number; new: number }>;
  problems: ResultsProblem[];
}

export interface ExternalDetail {
  profile: ExternalProfileSummary;
  summary: ResultsSummary;
  findings: ResultFinding[];
}

/** §3.5 for an external profile: never scanned → stale; else older than two days. */
export function externalStaleness(lastScannedAt: string | null, nowMs: number): { neverScanned: boolean; stale: boolean } {
  if (lastScannedAt === null) return { neverScanned: true, stale: true };
  const t = Date.parse(lastScannedAt);
  if (Number.isNaN(t)) return { neverScanned: true, stale: true };
  return { neverScanned: false, stale: nowMs - t > EXTERNAL_STALE_MS };
}

/**
 * §3.5: the newest `runAt` of an index entry in which at least one scanner finished; `report.generatedAt`
 * only when the index is missing or unreadable (`index === null`); an index with no such entry → null.
 */
export function lastScannedOf(lp: LoadedProfile): string | null {
  if (lp.index !== null) {
    let best: number | null = null;
    for (const r of lp.index.runs) {
      if (!Array.isArray(r.scanners?.ran) || r.scanners.ran.length === 0) continue;
      const t = Date.parse(r.runAt);
      if (!Number.isNaN(t) && (best === null || t > best)) best = t;
    }
    return best === null ? null : new Date(best).toISOString();
  }
  if (lp.report !== null) {
    const t = Date.parse(lp.report.generatedAt);
    return Number.isNaN(t) ? null : new Date(t).toISOString();
  }
  return null;
}

function insideResolved(root: string, real: string): boolean {
  return real === root || real.startsWith(root.endsWith(sep) ? root : root + sep);
}

/** Reads a regular file that stays inside `root` (already realpath'd); null for anything else. */
export function readSafeFile(root: string, path: string): Buffer | null {
  try {
    if (!lstatSync(path).isFile()) return null;
    if (!insideResolved(root, realpathSync(path))) return null;
    const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW);
    try {
      const st = fstatSync(fd);
      if (!st.isFile() || st.size > MAX_FILE_BYTES) return null;
      return readFileSync(fd);
    } finally {
      closeSync(fd);
    }
  } catch {
    return null;
  }
}

interface Snapshot {
  key: string;
  details: Map<string, ExternalDetail>;
  /** The profile names of the generation, sorted. */
  names: string[];
}

export interface ExternalStoreOptions {
  /** `SECPATROL_ADMIN_EXTERNAL_STORE`: normally `<out>/current`. */
  dir: string;
  prefix?: string;
  now?: () => number;
  /** Where the private copy is made (default os.tmpdir()). */
  tmpRoot?: string;
  recheckMs?: number;
}

export class ExternalStore {
  private readonly dir: string;
  private readonly prefix: string[];
  private readonly now: () => number;
  private readonly tmpRoot: string;
  private readonly recheckMs: number;
  private snap: Snapshot | null = null;
  private checkedAt = Number.NEGATIVE_INFINITY;
  /** False while the directory cannot be read (store-sync has not finished once). */
  available = false;

  constructor(opts: ExternalStoreOptions) {
    this.dir = opts.dir;
    this.prefix = (opts.prefix ?? DEFAULT_EXTERNAL_PREFIX).split('/').filter((s) => s !== '');
    this.now = opts.now ?? Date.now;
    this.tmpRoot = opts.tmpRoot ?? tmpdir();
    this.recheckMs = opts.recheckMs ?? EXTERNAL_RECHECK_MS;
  }

  /** Every valid profile, sorted by name. */
  list(): ExternalProfileSummary[] {
    const s = this.snapshot();
    return s.names.map((n) => this.fresh(s.details.get(n)!.profile));
  }

  get(profile: string): ExternalDetail | null {
    if (!EXTERNAL_PROFILE_RE.test(profile)) return null;
    const d = this.snapshot().details.get(profile);
    return d ? { ...d, profile: this.fresh(d.profile) } : null;
  }

  /** Staleness is judged at the time of the request, the rest at the time of the load. */
  private fresh(p: ExternalProfileSummary): ExternalProfileSummary {
    return { ...p, ...externalStaleness(p.lastScannedAt, this.now()) };
  }

  private snapshot(): Snapshot {
    const t = this.now();
    if (this.snap !== null && t - this.checkedAt < this.recheckMs) return this.snap;
    this.checkedAt = t;
    let resolved: string;
    try {
      resolved = realpathSync(this.dir);
      if (!statSync(resolved).isDirectory()) throw new Error('not a directory');
    } catch {
      this.available = false;
      this.snap = { key: '', details: new Map(), names: [] };
      return this.snap;
    }
    this.available = true;
    const key = `${resolved}|${dirMtime(resolved)}|${dirMtime(join(resolved, ...this.prefix))}`;
    if (this.snap !== null && this.snap.key === key) return this.snap;
    this.snap = this.load(resolved, key);
    return this.snap;
  }

  private load(resolved: string, key: string): Snapshot {
    const empty: Snapshot = { key, details: new Map(), names: [] };
    let prefixDir: string;
    try {
      prefixDir = realpathSync(join(resolved, ...this.prefix));
      if (!insideResolved(resolved, prefixDir) || !statSync(prefixDir).isDirectory()) return empty;
    } catch {
      return empty;
    }
    let names: string[];
    try {
      names = readdirSync(prefixDir, { withFileTypes: true })
        .filter((d) => d.isDirectory() && EXTERNAL_PROFILE_RE.test(d.name))
        .map((d) => d.name)
        .sort();
    } catch {
      return empty;
    }
    if (names.length === 0) return empty;
    const copy = mkdtempSync(join(this.tmpRoot, 'secpatrol-external-'));
    try {
      for (const name of names) {
        for (const rel of [['reports', 'report.json'], ['runs', 'index.json']] as const) {
          const body = readSafeFile(resolved, join(prefixDir, name, ...rel));
          if (body === null) continue;
          mkdirSync(join(copy, name, rel[0]), { recursive: true });
          writeFileSync(join(copy, name, ...rel), body);
        }
        mkdirSync(join(copy, name), { recursive: true });
      }
      const nowDate = new Date(this.now());
      const details = new Map<string, ExternalDetail>();
      for (const lp of loadStore(copy, names)) {
        const data = buildDashboardData([lp], { now: nowDate, maxFindings: DEFAULT_MAX_FINDINGS, profileFilter: [lp.name] });
        const r = resultsFromDashboard(data, lp.name);
        const last = lastScannedOf(lp);
        const partial = r.cells !== null && Object.values(r.cells).some((c) => c.state === 'partial' || c.state === 'skipped' || c.state === 'failed');
        const profile: ExternalProfileSummary = {
          profile: lp.name,
          lastScannedAt: last,
          ...externalStaleness(last, nowDate.getTime()),
          partial,
          reportAt: r.summary.reportAt,
          open: r.summary.reportAt === null ? null : r.summary.open,
          new: r.summary.new,
          existing: r.summary.existing,
          bySeverity: r.summary.bySeverity,
          problems: r.summary.problems,
        };
        details.set(lp.name, { profile, summary: r.summary, findings: r.findings });
      }
      return { key, details, names };
    } finally {
      rmSync(copy, { recursive: true, force: true });
    }
  }
}

function dirMtime(p: string): number {
  try {
    return statSync(p).mtimeMs;
  } catch {
    return 0;
  }
}

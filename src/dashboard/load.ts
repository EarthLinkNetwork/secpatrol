// Read a store for the dashboard (ADR-0008 §1). Per profile only `reports/report.json` and
// `runs/index.json` are read. No git, no network. A broken or missing file never stops the
// whole page: it is recorded as a problem of that profile (file name and kind only — never the
// parser's message, which can quote the file's content).
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import type { ReportInput } from '../report/model.js';
import { isRunRecord, type Headline, type RunRecord } from '../core/history.js';
import { reportShapeProblem } from './shape.js';

export interface RunIndex {
  headline: Headline | null;
  /** Valid records only, newest first (as written). */
  runs: RunRecord[];
}

export interface LoadedProfile {
  name: string;
  report: ReportInput | null;
  index: RunIndex | null;
  /** Human-readable problems ("reports/report.json: JSON として読めない"). */
  problems: string[];
}

const REPORT = join('reports', 'report.json');
const INDEX = join('runs', 'index.json');

function isReport(v: unknown): v is ReportInput {
  if (typeof v !== 'object' || v === null) return false;
  const r = v as Record<string, unknown>;
  const c = r.counts as Record<string, unknown> | undefined;
  return (
    typeof r.profile === 'string' &&
    typeof r.generatedAt === 'string' &&
    !Number.isNaN(Date.parse(r.generatedAt)) &&
    Array.isArray(r.findings) &&
    Array.isArray(r.scannersRun) &&
    Array.isArray(r.scannersSkipped) &&
    Array.isArray(r.scannersFailed) &&
    typeof c === 'object' &&
    c !== null &&
    ['new', 'continuing', 'ignored', 'resolved'].every((k) => Number.isInteger(c[k]))
  );
}

const HEADLINE_NUMS = [
  'holes',
  'holesDelta',
  'tasked',
  'untriaged',
  'stalled',
  'ignored',
  'fixedTotal',
  'foundTotal',
  'ignoredByGlob',
  'ignoredButTasked',
  'globRulesExpiringSoon',
] as const;

/** Copy only the known headline keys (numbers / null and the two enums). */
function pickHeadline(v: unknown): Headline | null {
  if (typeof v !== 'object' || v === null) return null;
  const h = v as Record<string, unknown>;
  if (typeof h.asOf !== 'string' || Number.isNaN(Date.parse(h.asOf))) return null;
  const health = h.health === 'ok' || h.health === 'partial' || h.health === 'failed' ? h.health : null;
  const progresses = ['unknown', 'unverified', 'untriaged', 'stalled', 'tasked', 'zero'];
  const progress = typeof h.progress === 'string' && progresses.includes(h.progress) ? (h.progress as Headline['progress']) : null;
  if (health === null || progress === null) return null;
  const out = { asOf: h.asOf, health, progress } as Headline;
  for (const k of HEADLINE_NUMS) {
    const x = h[k];
    (out as unknown as Record<string, number | null>)[k] = typeof x === 'number' && Number.isFinite(x) ? x : null;
  }
  return out;
}

function readJson(path: string): { ok: true; value: unknown } | { ok: false; problem: string } {
  try {
    return { ok: true, value: JSON.parse(readFileSync(path, 'utf8')) as unknown };
  } catch (e) {
    const code = (e as NodeJS.ErrnoException).code;
    return { ok: false, problem: code !== undefined ? `読めない（${code}）` : 'JSON として読めない' };
  }
}

/** Profile dirs under `storeDir`: direct children holding reports/report.json or runs/index.json. */
export function listProfiles(storeDir: string): string[] {
  if (!existsSync(storeDir) || !statSync(storeDir).isDirectory()) return [];
  return readdirSync(storeDir, { withFileTypes: true })
    .filter((d) => d.isDirectory() && (existsSync(join(storeDir, d.name, REPORT)) || existsSync(join(storeDir, d.name, INDEX))))
    .map((d) => d.name)
    .sort();
}

export function loadProfile(storeDir: string, name: string): LoadedProfile {
  const problems: string[] = [];
  let report: ReportInput | null = null;
  let index: RunIndex | null = null;
  const dir = join(storeDir, name);

  const reportPath = join(dir, REPORT);
  if (!existsSync(reportPath)) problems.push('reports/report.json: 無い');
  else {
    const r = readJson(reportPath);
    if (!r.ok) problems.push(`reports/report.json: ${r.problem}`);
    else if (!isReport(r.value)) problems.push('reports/report.json: 形が違う（secscan の報告でない）');
    else {
      // Every value the page uses is type-checked here, so a broken one never reaches the page (§1).
      const at = reportShapeProblem(r.value);
      if (at !== null) problems.push(`reports/report.json: 形が違う（${at}）`);
      else report = r.value;
    }
  }

  const indexPath = join(dir, INDEX);
  if (!existsSync(indexPath)) problems.push('runs/index.json: 無い');
  else {
    const r = readJson(indexPath);
    if (!r.ok) problems.push(`runs/index.json: ${r.problem}`);
    else {
      const v = r.value as { headline?: unknown; runs?: unknown } | null;
      if (typeof v !== 'object' || v === null || !Array.isArray(v.runs)) problems.push('runs/index.json: 形が違う');
      else index = { headline: pickHeadline(v.headline), runs: v.runs.filter(isRunRecord) };
    }
  }
  return { name, report, index, problems };
}

export function loadStore(storeDir: string, only?: readonly string[]): LoadedProfile[] {
  const names = only !== undefined && only.length > 0 ? [...only].sort() : listProfiles(storeDir);
  return names.map((n) => loadProfile(storeDir, n));
}

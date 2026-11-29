// docs/specs/admin-ui-min.md §3.6 and m23 "counts and list match the report of the run": the project
// results come from the dashboard's loadStore / buildDashboardData over a store written by the real run
// steps; the fixed Japanese problem text of the loader never reaches the API; two projects with the same
// finding stay apart. Every value is fictional.
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { problemCode, projectResults, RESULTS_PROBLEMS, SEVERITIES } from '../../src/admin/results.js';
import type { ReportInput } from '../../src/report/model.js';
import { profileWith, repoExecutor, runInto, REPO_SCANNERS } from '../helpers/dashboard-store.js';

const T1 = new Date('2026-11-10T09:00:00.000Z');
const T2 = new Date('2026-11-11T08:00:00.000Z');
const NOW = new Date('2026-11-11T09:00:00.000Z');
const JAPANESE = /[぀-ヿ一-鿿]/;

let root: string;
let stateDir: string;
let shop: ReportInput;
let blog: ReportInput;

beforeAll(async () => {
  root = mkdtempSync(join(tmpdir(), 'secpatrol-results-'));
  stateDir = join(root, 'state');
  // shop: a first run with gitleaks only, then all repo scanners → gitleaks findings are existing.
  await runInto({ stateDir, outDir: join(root, 'out-shop'), name: 'p-shop', profile: profileWith(['gitleaks']), executor: repoExecutor(), now: T1 });
  shop = (await runInto({ stateDir, outDir: join(root, 'out-shop'), name: 'p-shop', profile: profileWith(REPO_SCANNERS), executor: repoExecutor(), now: T2 })).reportInput;
  // blog: one run over the same fixtures, so its findings have the same ids as shop's.
  blog = (await runInto({ stateDir, outDir: join(root, 'out-blog'), name: 'p-blog', profile: profileWith(REPO_SCANNERS), executor: repoExecutor(), now: T1 })).reportInput;
  mkdirSync(join(stateDir, 'p-broken', 'reports'), { recursive: true });
  writeFileSync(join(stateDir, 'p-broken', 'reports', 'report.json'), '{ not json');
});
afterAll(() => rmSync(root, { recursive: true, force: true }));

function expectedBySeverity(report: ReportInput): Record<string, { total: number; new: number }> {
  const out: Record<string, { total: number; new: number }> = {};
  for (const s of SEVERITIES) out[s] = { total: 0, new: 0 };
  for (const f of report.findings) {
    if (f.diffState !== 'new' && f.diffState !== 'continuing') continue;
    out[f.severity]!.total += 1;
    if (f.diffState === 'new') out[f.severity]!.new += 1;
  }
  return out;
}

describe('projectResults', () => {
  it('counts by severity and new/existing match the report of the run', () => {
    const r = projectResults(stateDir, 'shop', NOW);
    expect(shop.counts.new).toBeGreaterThan(0);
    expect(shop.counts.continuing).toBeGreaterThan(0);
    expect(r.summary.new).toBe(shop.counts.new);
    expect(r.summary.existing).toBe(shop.counts.continuing);
    expect(r.summary.ignored).toBe(shop.counts.ignored);
    expect(r.summary.resolved).toBe(shop.counts.resolved);
    expect(r.summary.open).toBe(shop.counts.new + shop.counts.continuing);
    expect(r.summary.bySeverity).toEqual(expectedBySeverity(shop));
    expect(r.summary.reportAt).toBe(shop.generatedAt);
    expect(r.summary.problems).toEqual([]);
    expect(r.summary.shown).toBe(r.summary.total);
  });

  it('lists every open finding once with its mark, rule, location and severity', () => {
    const r = projectResults(stateDir, 'shop', NOW);
    expect(r.findings).toHaveLength(r.summary.open);
    const want = shop.findings
      .filter((f) => f.diffState === 'new' || f.diffState === 'continuing')
      .map((f) => [f.scanner, f.ruleId, f.severity, f.diffState === 'new' ? 'new' : 'existing'].join('|'))
      .sort();
    expect(r.findings.map((f) => [f.scanner, f.rule, f.severity, f.mark].join('|')).sort()).toEqual(want);
    const leak = r.findings.find((f) => f.scanner === 'gitleaks')!;
    expect(leak.mark).toBe('existing');
    expect(leak.location).toMatch(/^[^:]+:\d+$/);
    expect(r.findings.filter((f) => f.scanner === 'semgrep').every((f) => f.mark === 'new')).toBe(true);
  });

  it('keeps two projects with the same finding ids apart', () => {
    const a = projectResults(stateDir, 'shop', NOW);
    const b = projectResults(stateDir, 'blog', NOW);
    const shared = shop.findings.filter((f) => blog.findings.some((g) => g.fingerprint === f.fingerprint));
    expect(shared.length).toBeGreaterThan(0);
    expect(b.summary.new).toBe(blog.counts.new);
    expect(b.summary.existing).toBe(0);
    expect(b.findings.every((f) => f.mark === 'new')).toBe(true);
    expect(a.summary.existing).toBeGreaterThan(0);
  });

  it('gives fixed codes, never the loader text, when a project has no or a broken report', () => {
    const none = projectResults(stateDir, 'never-ran', NOW);
    expect(none.summary.reportAt).toBeNull();
    expect(none.summary.problems).toEqual(['report_missing', 'index_missing']);
    expect(none.findings).toEqual([]);
    const broken = projectResults(stateDir, 'broken', NOW);
    expect(broken.summary.problems).toEqual(['report_unreadable', 'index_missing']);
    for (const r of [none, broken, projectResults(stateDir, 'shop', NOW)]) {
      for (const p of r.summary.problems) expect(RESULTS_PROBLEMS).toContain(p);
      expect(JSON.stringify(r)).not.toMatch(JAPANESE);
    }
  });

  it('maps each loader problem line to a code', () => {
    expect(problemCode('reports/report.json: 無い')).toBe('report_missing');
    expect(problemCode('reports/report.json: JSON として読めない')).toBe('report_unreadable');
    expect(problemCode('reports/report.json: 形が違う（secscan の報告でない）')).toBe('report_unreadable');
    expect(problemCode('runs/index.json: 無い')).toBe('index_missing');
    expect(problemCode('runs/index.json: 形が違う')).toBe('index_unreadable');
  });

  it('reads at most maxFindings rows and says so', () => {
    const r = projectResults(stateDir, 'shop', NOW, 2);
    expect(r.summary.shown).toBe(2);
    expect(r.summary.total).toBe(shop.findings.length);
    expect(r.findings.length).toBeLessThanOrEqual(2);
  });
});

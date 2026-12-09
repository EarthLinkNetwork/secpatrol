// docs/specs/admin-ui-min.md §3.6 and m23 "counts and list match the report of the run": the project
// results come from the dashboard's loadStore / buildDashboardData over a store written by the real run
// steps; the fixed Japanese problem text of the loader never reaches the API; two projects with the same
// finding stay apart. Every value is fictional.
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { problemCode, projectResults, projectResultsFor, RESULTS_PROBLEMS, scannerIdOf, SEVERITIES } from '../../src/admin/results.js';
import type { ReportInput } from '../../src/report/model.js';
import { profileWith, repoExecutor, runInto, REPO_SCANNERS } from '../helpers/dashboard-store.js';
import { parseConfig } from '../../src/config/schema.js';
import type { ScanExecutor } from '../../src/core/pipeline.js';
import { OSV_NOT_INSTALLED_NOTE } from '../../src/core/osv-run.js';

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

  it('§10.9: each finding names its scanner as a ScannerChoice (null when unknown) and carries its fingerprint', () => {
    const want: Record<string, string> = {
      semgrep: 'semgrep', gitleaks: 'gitleaks', 'npm-audit': 'npm_audit', 'trivy-fs': 'trivy_fs',
      'trivy-config': 'trivy_config', checkov: 'checkov', zizmor: 'zizmor',
    };
    for (const [name, id] of Object.entries(want)) expect(scannerIdOf(name), name).toBe(id);
    for (const name of ['nuclei', 'zap', 'prowler', 'npm_audit', '', 'unknown-tool']) expect(scannerIdOf(name), name).toBeNull();
    const r = projectResults(stateDir, 'shop', NOW);
    expect(r.findings.length).toBeGreaterThan(0);
    for (const f of r.findings) {
      expect(f.scannerId).toBe(scannerIdOf(f.scanner));
      expect(f.scannerId).not.toBeNull();
      expect(f.fingerprint).toMatch(/\S/);
    }
    expect(new Set(r.findings.map((f) => f.fingerprint)).size).toBe(r.findings.length);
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

// §10.1 P0-1: which checks of the chosen scope ran in the report of the latest run. Built from the report
// only; per scanner only the state and the ADR-0008 reason category leave the server (no head, no note,
// no stderr). The run record and RunState do not change; "partial" is derived here.
describe('coverage (§10.1)', () => {
  const STDERR = 'SECRET-STDERR-1';
  const ALL_SCOPE = ['codeBugs', 'leaks', 'parts', 'infraCode'] as const;
  const ALL7 = ['npm_audit', 'semgrep', 'gitleaks', 'trivy_fs', 'zizmor', 'checkov', 'trivy_config'] as const;
  const T3 = new Date('2026-11-12T08:00:00.000Z');
  const doneAt = (startedAt: Date, state: 'done' | 'failed' = 'done', reason: 'ok' | 'scan_failed' | 'timeout' = 'ok') =>
    ({ runId: 'run-1', state, reason, startedAt: startedAt.toISOString(), endedAt: T3.toISOString() }) as const;
  const before = (d: Date) => new Date(d.getTime() - 60_000);
  const allProject = { id: 'x', scope: [...ALL_SCOPE], scanners: [...ALL7], facts: { gitRepo: true, npmLockfile: true } };

  beforeAll(async () => {
    const run = (name: string, scanners: typeof REPO_SCANNERS, opts: Parameters<typeof repoExecutor>[0] = {}) =>
      runInto({ stateDir, outDir: join(root, 'out-' + name), name: 'p-' + name, profile: profileWith(scanners), executor: repoExecutor(opts), now: T3 });
    await run('trivyfail', REPO_SCANNERS, { fail: ['trivy_fs'], failReason: `trivy exited 1: ${STDERR} database download timed out` });
    await run('allfail', REPO_SCANNERS, { fail: [...REPO_SCANNERS] });
    await run('skip', REPO_SCANNERS, { skip: ['zizmor'] });
    await run('parts', ['trivy_fs']);
    // spec 2026-12-09 §D3: a project made before install_guard / osv_scanner. Its YAML has no such keys, so both run by
    // the default (the repo scanners are on); install_guard ran (or failed), osv_scanner is not installed here, so it
    // is skipped with the §D2 note (never failed: the project did not ask for it by name).
    const legacy = (name: string, guard: 'ran' | 'failed') => {
      const lines = REPO_SCANNERS.map((id) => `      ${id}: { enabled: true }`)
        .concat(['terraformer', 'prowler', 'zap', 'nuclei', 'strix', 'hexstrike'].map((id) => `      ${id}: { enabled: false }`));
      const parsed = parseConfig(`version: 1\nprofiles:\n  p:\n    scanners:\n${lines.join('\n')}\n`);
      if (!parsed.ok) throw new Error(parsed.errors.join('; '));
      const base = repoExecutor();
      const executor: ScanExecutor = {
        async run(scanner, profile) {
          if (scanner === 'osv_scanner') return { scanner, ok: false, skippedReason: OSV_NOT_INSTALLED_NOTE };
          if (scanner !== 'install_guard') return base.run(scanner, profile);
          return guard === 'ran' ? { scanner, ok: true, raw: '{"findings":[]}' } : { scanner, ok: false, failedReason: 'install_guard: fictional failure' };
        },
      };
      return runInto({ stateDir, outDir: join(root, 'out-' + name), name: 'p-' + name, profile: parsed.config!.profiles.p!, executor, now: T3 });
    };
    await legacy('legacy', 'ran');
    await legacy('legacyfail', 'failed');
    // A readable report with no runs/index.json.
    await run('noindex', REPO_SCANNERS);
    rmSync(join(stateDir, 'p-noindex', 'runs', 'index.json'));
  });

  it('all ran → complete, ofRun set, a row per scanner of each scope row', () => {
    const c = projectResultsFor(stateDir, { ...allProject, id: 'blog' }, doneAt(before(T1)), NOW).summary.coverage;
    expect(c.outcome).toBe('complete');
    expect(c.ofRun).toBe('run-1');
    expect(c.scanners.map((r) => `${r.scope}:${r.id}:${r.state}:${r.reason}`)).toEqual([
      'codeBugs:semgrep:ran:null',
      'leaks:gitleaks:ran:null',
      'parts:npm_audit:ran:null',
      'parts:trivy_fs:ran:null',
      'parts:osv_scanner:disabled:not_checked',
      'infraCode:checkov:ran:null',
      'infraCode:trivy_config:ran:null',
      'infraCode:zizmor:ran:null',
      'infraCode:install_guard:disabled:not_checked',
    ]);
  });

  it('a failed trivy_fs → row failed / exit-code, outcome partial, no stderr, no head', () => {
    const r = projectResultsFor(stateDir, { ...allProject, id: 'trivyfail' }, doneAt(before(T3)), NOW);
    const c = r.summary.coverage;
    expect(c.outcome).toBe('partial');
    expect(c.scanners.find((x) => x.id === 'trivy_fs')).toEqual({ id: 'trivy_fs', scope: 'parts', state: 'failed', reason: 'exit-code' });
    const json = JSON.stringify(r);
    expect(json).not.toContain(STDERR);
    expect(json).not.toContain('trivy exited');
    for (const row of c.scanners) expect(Object.keys(row).sort()).toEqual(['id', 'reason', 'scope', 'state']);
  });

  it('all failed → none; a skip → partial with its category', () => {
    expect(projectResultsFor(stateDir, { ...allProject, id: 'allfail' }, doneAt(before(T3), 'failed', 'scan_failed'), NOW).summary.coverage.outcome).toBe('none');
    const s = projectResultsFor(stateDir, { ...allProject, id: 'skip' }, doneAt(before(T3)), NOW).summary.coverage;
    expect(s.outcome).toBe('partial');
    expect(s.scanners.find((x) => x.id === 'zizmor')).toMatchObject({ state: 'skipped', reason: 'not-configured' });
  });

  it('a scanner the admin left out is disabled with the reason from the saved facts, or not_checked without facts', () => {
    const withFacts = projectResultsFor(stateDir, { id: 'parts', scope: ['parts'], scanners: ['trivy_fs'], facts: { gitRepo: true, npmLockfile: false } }, doneAt(before(T3)), NOW).summary.coverage;
    expect(withFacts.scanners).toEqual([
      { id: 'npm_audit', scope: 'parts', state: 'disabled', reason: 'no_lockfile' },
      { id: 'trivy_fs', scope: 'parts', state: 'ran', reason: null },
      { id: 'osv_scanner', scope: 'parts', state: 'disabled', reason: 'not_checked' },
    ]);
    expect(withFacts.outcome).toBe('complete');
    const noFacts = projectResultsFor(stateDir, { id: 'parts', scope: ['parts'], scanners: ['trivy_fs'] }, doneAt(before(T3)), NOW).summary.coverage;
    expect(noFacts.scanners[0]).toEqual({ id: 'npm_audit', scope: 'parts', state: 'disabled', reason: 'not_checked' });
    const noGit = projectResultsFor(stateDir, { id: 'blog', scope: ['leaks'], scanners: [], facts: { gitRepo: false, npmLockfile: true } }, doneAt(before(T1)), NOW).summary.coverage;
    expect(noGit.scanners).toEqual([{ id: 'gitleaks', scope: 'leaks', state: 'disabled', reason: 'no_git' }]);
    const noGitNoFacts = projectResultsFor(stateDir, { id: 'blog', scope: ['leaks'], scanners: [] }, doneAt(before(T1)), NOW).summary.coverage;
    expect(noGitNoFacts.scanners).toEqual([{ id: 'gitleaks', scope: 'leaks', state: 'disabled', reason: 'not_checked' }]);
  });

  it('§D3: a project made before the two keys shows what the report says (never "disabled" for a check that runs)', () => {
    const c = projectResultsFor(stateDir, { ...allProject, id: 'legacy' }, doneAt(before(T3)), NOW).summary.coverage;
    expect(c.scanners.find((x) => x.id === 'install_guard')).toEqual({ id: 'install_guard', scope: 'infraCode', state: 'ran', reason: null });
    expect(c.scanners.find((x) => x.id === 'osv_scanner')).toEqual({ id: 'osv_scanner', scope: 'parts', state: 'skipped', reason: 'unavailable' });
    // the project never asked for osv_scanner: its missing binary does not lower the outcome
    expect(c.outcome).toBe('complete');
    const f = projectResultsFor(stateDir, { ...allProject, id: 'legacyfail' }, doneAt(before(T3)), NOW).summary.coverage;
    expect(f.scanners.find((x) => x.id === 'install_guard')).toMatchObject({ state: 'failed' });
    // a failure of a check that runs by the default is not hidden behind "complete"
    expect(f.outcome).toBe('partial');
    // the same report read for a project whose scope does not show install_guard: it still ran by the default (§D1),
    // so its failure is counted and gets a row of its own scope — never "complete"
    const codeOnly = projectResultsFor(stateDir, { id: 'legacyfail', scope: ['codeBugs'], scanners: ['semgrep'] }, doneAt(before(T3)), NOW).summary.coverage;
    expect(codeOnly.outcome).not.toBe('complete');
    expect(codeOnly.outcome).toBe('partial');
    expect(codeOnly.scanners).toEqual([
      { id: 'semgrep', scope: 'codeBugs', state: 'ran', reason: null },
      { id: 'install_guard', scope: 'infraCode', state: 'failed', reason: 'other' },
    ]);
    // one that ran by the default outside the chosen rows is shown and keeps "complete"; a skipped one
    // (osv_scanner without its binary) is neither shown nor counted
    const codeOnlyRan = projectResultsFor(stateDir, { id: 'legacy', scope: ['codeBugs'], scanners: ['semgrep'] }, doneAt(before(T3)), NOW).summary.coverage;
    expect(codeOnlyRan.outcome).toBe('complete');
    expect(codeOnlyRan.scanners.map((r) => `${r.scope}:${r.id}:${r.state}`)).toEqual(['codeBugs:semgrep:ran', 'infraCode:install_guard:ran']);
  });

  it('a report older than the latest run, or a run still going, has ofRun null', () => {
    const after = new Date(T3.getTime() + 60_000);
    const old = projectResultsFor(stateDir, { ...allProject, id: 'trivyfail' }, doneAt(after, 'failed', 'scan_failed'), NOW).summary.coverage;
    expect(old.ofRun).toBeNull();
    expect(old.outcome).toBe('partial');
    const running = projectResultsFor(stateDir, { ...allProject, id: 'trivyfail' }, { runId: 'run-2', state: 'running', reason: 'ok', startedAt: before(T3).toISOString(), endedAt: null }, NOW).summary.coverage;
    expect(running.ofRun).toBeNull();
    const idle = projectResultsFor(stateDir, { ...allProject, id: 'trivyfail' }, { state: 'idle' }, NOW).summary.coverage;
    expect(idle.ofRun).toBeNull();
  });

  it('no report → unknown, ofRun null, no rows; a broken report → unknown', () => {
    for (const id of ['never-ran', 'broken']) {
      const c = projectResultsFor(stateDir, { ...allProject, id }, doneAt(before(T1)), NOW).summary.coverage;
      expect(c).toEqual({ ofRun: null, outcome: 'unknown', scanners: [] });
    }
  });

  it('a readable report without the index gives coverage as usual', () => {
    const r = projectResultsFor(stateDir, { ...allProject, id: 'noindex' }, doneAt(before(T3)), NOW).summary;
    expect(r.problems).toEqual(['index_missing']);
    expect(r.coverage.outcome).toBe('complete');
    expect(r.coverage.ofRun).toBe('run-1');
  });
});

// tier: A — ADR-0011 on the surfaces that read a report: the dashboard's shape check and data (excluded
// is neither a hole nor an accepted finding; the headline and the reconcile table do not count it; an
// older report still builds), the admin results, and the admin project input / generated config.
// Every value is fictional.
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildDashboardData, reconcile, type DashboardData } from '../../src/dashboard/data.js';
import { loadStore } from '../../src/dashboard/load.js';
import { reportShapeProblem } from '../../src/dashboard/shape.js';
import { CLIENT_JS } from '../../src/dashboard/client.js';
import { projectResults } from '../../src/admin/results.js';
import { MAX_EXCLUDE_PATHS, parseConfig } from '../../src/config/schema.js';
import { buildProjectConfig, renderProjectConfig, validateProjectInput, type ProjectRecord } from '../../src/admin/projects.js';
import { APP_JS } from '../../src/admin/ui/assets.js';
import { renderConfig } from '../../src/init/wizard.js';
import type { ReportInput } from '../../src/report/model.js';
import type { ScanExecutor } from '../../src/core/pipeline.js';
import { profileWith, runInto } from '../helpers/dashboard-store.js';

const T1 = new Date('2026-11-10T09:00:00.000Z');
const T2 = new Date('2026-11-11T08:00:00.000Z');
const NOW = new Date('2026-11-11T09:00:00.000Z');

function semgrep(items: { id: string; path: string }[]): ScanExecutor {
  const raw = JSON.stringify({
    results: items.map((i) => ({ check_id: i.id, path: i.path, start: { line: 3 }, end: { line: 3 }, extra: { message: 'fictional', severity: 'ERROR', metadata: {} } })),
  });
  return {
    async run(scanner) {
      return scanner === 'semgrep' ? { scanner, ok: true, raw } : { scanner, ok: false, skippedReason: 'not under test' };
    },
  };
}

const ITEMS = [
  { id: 'rules.a', path: 'e2e-targets/vuln/app.js' },
  { id: 'rules.b', path: 'src/b.js' },
];
const RULES = [{ glob: 'e2e-targets/*', reason: 'teaching targets' }];

let root: string;
let stateDir: string;
let report: ReportInput;
let data: DashboardData;

beforeAll(async () => {
  root = mkdtempSync(join(tmpdir(), 'secpatrol-excl-surfaces-'));
  stateDir = join(root, 'state');
  const base = profileWith(['semgrep']);
  await runInto({ stateDir, outDir: join(root, 'out'), name: 'p-shop', profile: base, executor: semgrep(ITEMS), now: T1 });
  const excluding = { ...base, target: { ...base.target, exclude_paths: RULES } };
  report = (await runInto({ stateDir, outDir: join(root, 'out'), name: 'p-shop', profile: excluding, executor: semgrep(ITEMS), now: T2 })).reportInput;
  data = buildDashboardData(loadStore(stateDir, ['p-shop']), { now: NOW });
});

afterAll(() => rmSync(root, { recursive: true, force: true }));

describe('dashboard shape check', () => {
  it('accepts the new fields and states, and reads an older report that has none of them', () => {
    expect(reportShapeProblem(JSON.parse(JSON.stringify(report)))).toBeNull();
    const old = JSON.parse(JSON.stringify(report)) as Record<string, unknown>;
    delete old.excludedPaths;
    delete old.excludedPathsSummary;
    delete (old.counts as Record<string, unknown>).excluded;
    expect(reportShapeProblem(old)).toBeNull();
  });

  it('names the place of a wrong value in the new fields', () => {
    const bad = JSON.parse(JSON.stringify(report)) as { findings: { diffState: string }[]; excludedPaths: { total: unknown }[] };
    bad.findings[0]!.diffState = 'bogus';
    expect(reportShapeProblem(bad)).toBe('findings[0].diffState');
    const bad2 = JSON.parse(JSON.stringify(report)) as { excludedPaths: { total: unknown }[] };
    bad2.excludedPaths[0]!.total = 'x';
    expect(reportShapeProblem(bad2)).toMatch(/^excludedPaths\[0\]\.total/);
  });
});

describe('dashboard data', () => {
  const view = (): DashboardData['profiles'][number] => data.profiles.find((p) => p.name === 'p-shop')!;

  it('counts excluded apart: not in the holes, not in the accepted number', () => {
    expect(view().counts).toEqual({ new: 0, continuing: 1, ignored: 0, resolved: 0, excluded: 1 });
    expect(view().headline).toMatchObject({ holes: 1, ignored: 0 });
    const row = data.findings.find((f) => f.st === 'excluded')!;
    expect(row).toBeDefined();
    // an excluded finding never counts as a task-linked hole
    const g = data.groups[row.g]!;
    expect(Object.keys(g.cells)).toContain('excluded|high');
    expect(g.cells['excluded|high']![1]).toBe(0);
  });

  it('the reconcile table does not count excluded findings and still adds up', () => {
    expect(view().reconcile!.every((r) => r.ok)).toBe(true);
    const rows = reconcile(report, { holes: 1, ignored: 0, tasked: 0, stalled: 0 });
    expect(rows!.find((r) => r.name === 'holes')).toMatchObject({ list: 1, headline: 1, ok: true });
  });

  it('carries the per-glob rows and the summary, and the page script draws them', () => {
    expect(view().excludedPaths).toEqual([
      { glob: 'e2e-targets/*', reason: 'teaching targets', total: 1, newCount: 0, bySeverity: { critical: 0, high: 1, medium: 0, low: 0, info: 0 }, byScanner: { semgrep: 1 } },
    ]);
    expect(view().excludedPathsSummary).toMatchObject({ excluded: 1, repoFindings: 2, overHalf: false, returned: 0 });
    expect(view().missingFields).not.toContain('excludedPaths');
    for (const needle of ["'excluded'", '外した置き場', 'excludedPaths', 'hitsExcluded']) expect(CLIENT_JS).toContain(needle);
  });

  it('an older report builds: excluded 0, no rows, and the page says the field is not in this version', () => {
    const loaded = loadStore(stateDir, ['p-shop']);
    const old = JSON.parse(JSON.stringify(loaded[0]!.report)) as Record<string, unknown>;
    delete old.excludedPaths;
    delete old.excludedPathsSummary;
    delete (old.counts as Record<string, unknown>).excluded;
    const d = buildDashboardData([{ ...loaded[0]!, report: old as unknown as ReportInput }], { now: NOW });
    const v = d.profiles[0]!;
    expect(v.readable).toBe(true);
    expect(v.counts!.excluded).toBe(0);
    expect(v.excludedPaths).toBeNull();
    expect(v.missingFields).toContain('excludedPaths');
  });

  it('the acceptance table says why a rule reads 0 hits when a glob took the finding first', async () => {
    const dir = join(root, 'acc');
    const base = profileWith(['semgrep']);
    const ignoreYaml = `ignores:\n  - match: { ruleId: rules.a, pathGlob: "e2e-targets/*" }\n    reason: "fictional"\n    expires: 2026-12-01T00:00:00Z\n`;
    await runInto({ stateDir: dir, outDir: join(dir, 'o'), name: 'p-acc', profile: { ...base, target: { ...base.target, exclude_paths: RULES } }, executor: semgrep(ITEMS), now: T2, ignoreYaml });
    const d = buildDashboardData(loadStore(dir, ['p-acc']), { now: NOW });
    expect(d.acceptance[0]).toMatchObject({ hits: 0, hitsExcluded: 1 });
  });
});

describe('admin results', () => {
  it('lists only open findings and shows the excluded number and the per-glob rows', () => {
    const r = projectResults(stateDir, 'shop', NOW);
    expect(r.summary.excluded).toBe(1);
    expect(r.summary.open).toBe(1);
    expect(r.findings.map((f) => f.location)).toEqual(['src/b.js:3']);
    expect(r.summary.excludedPaths).toEqual([{ glob: 'e2e-targets/*', reason: 'teaching targets', total: 1, newCount: 0 }]);
  });

  it('carries the report notes (over half, lifted exclusions) and the page script shows them', () => {
    expect(projectResults(stateDir, 'shop', NOW).summary.excludedNotes).toEqual({ overHalf: false, returned: 0, excluded: 1, repoFindings: 2 });
    // the over-half note carries the counts (n of total) and says a deliberate exclusion is fine
    expect(APP_JS).toContain("t('results.excludedOverHalf', { n: fmtNum(summary.excludedNotes.excluded), total: fmtNum(summary.excludedNotes.repoFindings) })");
    for (const needle of ['excludedNotes.overHalf', 'results.excludedOverHalf', 'results.excludedReturned', "apiS('PATCH'", 'excl.save']) expect(APP_JS).toContain(needle);
  });

  it('is 0 / [] for a project that excludes nothing', async () => {
    const dir = join(root, 'none');
    await runInto({ stateDir: dir, outDir: join(dir, 'o'), name: 'p-none', profile: profileWith(['semgrep']), executor: semgrep(ITEMS), now: T1 });
    const r = projectResults(dir, 'none', NOW);
    expect(r.summary.excluded).toBe(0);
    expect(r.summary.excludedPaths).toEqual([]);
    expect(r.summary.open).toBe(2);
  });
});

describe('admin project input and generated config', () => {
  const good = {
    id: 'acme-shop',
    description: '',
    components: [{ name: 'web', path: 'web', languages: ['javascript'] }],
    scope: ['leaks'],
  };

  it('keeps clean rows, treats a missing field as none, and names excludePaths when a row is bad', () => {
    expect(validateProjectInput({ ...good, excludePaths: [{ glob: 'tests/fixtures/*', reason: 'fake secrets' }] })).toMatchObject({
      ok: true,
      value: { excludePaths: [{ glob: 'tests/fixtures/*', reason: 'fake secrets' }] },
    });
    expect(validateProjectInput(good)).toMatchObject({ ok: true, value: { excludePaths: [] } });
    const bad = [
      [{ glob: '*.ts', reason: 'x' }], [{ glob: 'src*', reason: 'x' }], [{ glob: '*test*', reason: 'x' }], [{ glob: '*/x', reason: 'x' }],
      [{ glob: '/a/*', reason: 'x' }], [{ glob: './a/*', reason: 'x' }], [{ glob: 'a/../b/*', reason: 'x' }], [{ glob: 'a\\b/*', reason: 'x' }],
      [{ glob: 'a/*\n', reason: 'x' }], [{ glob: 'a/\0*', reason: 'x' }], [{ glob: 'a/' + 'x'.repeat(199), reason: 'x' }],
      [{ glob: 'a/*', reason: '' }], [{ glob: 'a/*', reason: 'two\nlines' }], [{ glob: 'a/*' }], [null], ['a/*'], 'a/*', {},
      Array.from({ length: MAX_EXCLUDE_PATHS + 1 }, (_, i) => ({ glob: `d${i}/*`, reason: 'r' })),
    ];
    for (const rows of bad) expect(validateProjectInput({ ...good, excludePaths: rows }), JSON.stringify(rows).slice(0, 60)).toEqual({ ok: false, fields: ['excludePaths'] });
    expect(validateProjectInput({ ...good, excludePaths: Array.from({ length: MAX_EXCLUDE_PATHS }, (_, i) => ({ glob: `d${i}/*`, reason: 'r' })) }).ok).toBe(true);
  });

  const rec = (excludePaths: ProjectRecord['excludePaths']): Pick<ProjectRecord, 'id' | 'source' | 'scanners' | 'excludePaths'> => ({
    id: 'shop',
    source: { kind: 'path', path: 'shop', realPath: '/scan/shop' },
    scanners: ['semgrep'],
    ...(excludePaths !== undefined ? { excludePaths } : {}),
  });

  it('renderProjectConfig writes the rows with JSON.stringify, so a hostile reason stays a string', () => {
    const nasty = [{ glob: 'tests/fixtures/*', reason: 'x": [ { # not a comment: scanners: {} ] } \\ ' }];
    const yaml = renderProjectConfig(rec(nasty));
    expect(yaml).toContain(`exclude_paths: ${JSON.stringify(nasty)}`);
    const parsed = parseConfig(yaml);
    expect(parsed.ok, parsed.errors.join('; ')).toBe(true);
    expect(parsed.config!.profiles['p-shop']!.target.exclude_paths).toEqual(nasty);
    expect(Object.keys(parsed.config!.profiles)).toEqual(['p-shop']);
    // A line break (validation refuses it first) cannot start a new YAML key either: the config is
    // refused by the schema, never reinterpreted.
    const breaking = [{ glob: 'tests/fixtures/*', reason: 'x"\n  scanners: {}\n' }];
    expect(renderProjectConfig(rec(breaking))).toContain(JSON.stringify(breaking));
    expect(buildProjectConfig(rec(breaking))).toEqual({ ok: false, reason: 'config_invalid' });
  });

  it('writes no line when there are no rows (the YAML of an existing project is unchanged)', () => {
    expect(renderProjectConfig(rec(undefined))).not.toContain('exclude_paths');
    expect(renderProjectConfig(rec([]))).not.toContain('exclude_paths');
    expect(buildProjectConfig(rec([{ glob: 'a/*', reason: 'r' }])).ok).toBe(true);
    expect(buildProjectConfig(rec([{ glob: '*.ts', reason: 'r' }])).ok).toBe(false); // config_invalid: the schema refuses it too
  });

  it('`secscan init` output is unchanged', () => {
    expect(renderConfig({ targetPath: '.', scanners: ['semgrep'], issues: false, actions: false })).not.toContain('exclude_paths');
  });

  it('the wizard script has the same checks and sends the rows; the YAML for CI is built there', () => {
    for (const needle of ['exclGlobOk', 'exclReasonOk', 'excludePaths: exclRows(w)', "t('excl.err')", 'exclYaml(ex)']) expect(APP_JS).toContain(needle);
  });
});

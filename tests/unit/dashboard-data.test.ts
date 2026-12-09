// tier: A — ADR-0008 dashboard data, pure functions over made-up reports: the 7 scanner cell
// states, the documented-check verdict edge cases (one profile failing, uninspected scopes, a
// stale run, an unreadable profile, a run mismatch, 0 executed checks, --profile), the daily
// trend, the --max-findings share, an empty / broken store, and large finding counts.
import { describe, expect, it } from 'vitest';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  allocateFindings,
  buildDashboardData,
  buildTrend,
  cellFor,
  DOCUMENTED_SCANNERS,
  reasonHead,
} from '../../src/dashboard/data.js';
import { listProfiles, loadStore, type LoadedProfile } from '../../src/dashboard/load.js';
import { reportShapeProblem } from '../../src/dashboard/shape.js';
import { NO_ADAPTER_REASON } from '../../src/core/pipeline.js';
import { SCANNER_IDS } from '../../src/config/schema.js';
import type { Finding, Severity } from '../../src/core/finding.js';
import type { ReportInput } from '../../src/report/model.js';
import type { Headline, RunRecord } from '../../src/core/history.js';

const HERE = dirname(fileURLToPath(import.meta.url));
const NOW = new Date('2026-11-11T09:00:00.000Z');
const RECENT = '2026-11-11T08:00:00.000Z';
const OLD = '2026-11-08T08:00:00.000Z';
const REPO_IDS = ['semgrep', 'gitleaks', 'trivy_fs', 'npm_audit', 'zizmor', 'checkov', 'trivy_config'];

function report(over: Partial<ReportInput> = {}): ReportInput {
  return {
    profile: 'x',
    generatedAt: RECENT,
    findings: [],
    resolved: [],
    counts: { new: 0, continuing: 0, ignored: 0, resolved: 0 },
    scannersRun: [...REPO_IDS],
    scannersSkipped: [],
    scannersFailed: [],
    uninspectedScopes: [],
    excludedByDesign: [],
    scannersDisabled: SCANNER_IDS.filter((id) => !REPO_IDS.includes(id)),
    carriedForward: [],
    ...over,
  };
}

function headline(asOf: string, over: Partial<Headline> = {}): Headline {
  return {
    asOf,
    health: 'ok',
    progress: 'zero',
    holes: 0,
    holesDelta: null,
    tasked: 0,
    untriaged: 0,
    stalled: 0,
    ignored: 0,
    fixedTotal: 0,
    foundTotal: 0,
    ignoredByGlob: 0,
    ignoredButTasked: 0,
    globRulesExpiringSoon: 0,
    ...over,
  };
}

function loaded(name: string, r: ReportInput | null, asOf: string | null = r?.generatedAt ?? null): LoadedProfile {
  return { name, report: r ? { ...r, profile: name } : null, index: asOf === null ? null : { headline: headline(asOf), runs: [] }, problems: r ? [] : ['reports/report.json: 無い'] };
}

let fpSeq = 0;
function finding(over: Partial<Finding> = {}): Finding {
  fpSeq += 1;
  return {
    fingerprint: `fp${fpSeq.toString(16).padStart(12, '0')}`,
    scanner: 'semgrep',
    ruleId: 'rule.a',
    title: 'fictional title',
    severity: 'high',
    priority: 50,
    location: { path: 'src/a.ts', line: 3 },
    kev: false,
    message: 'fictional message',
    raw: { secretish: 'RAW-MUST-NOT-APPEAR' },
    diffState: 'new',
    ...over,
  };
}

describe('scanner cells (7 states, §7)', () => {
  it('maps each outcome to one state', () => {
    const r = report({
      scannersRun: ['gitleaks', 'prowler'],
      scannersSkipped: [
        { scanner: 'zap', reason: 'ZAP daemon unavailable (ZAP_API_URL unset); DAST deferred to the integration compose run' },
        { scanner: 'strix', reason: NO_ADAPTER_REASON },
      ],
      scannersFailed: [{ scanner: 'semgrep', reason: 'semgrep exited 2: AKIA-LIKE-STDERR-TAIL' }],
      uninspectedScopes: [{ scanner: 'prowler', scope: 's3:us-east-1' }],
      scannersDisabled: ['checkov'],
      executedChecks: { prowler: 120 },
    });
    expect(cellFor(r, 'gitleaks')).toEqual({ state: 'ran', uninspected: 0 });
    expect(cellFor(r, 'prowler')).toEqual({ state: 'partial', uninspected: 1, executedChecks: 120 });
    expect(cellFor(r, 'zap')).toEqual({ state: 'skipped', category: 'not-configured', head: 'ZAP daemon unavailable (ZAP_API_URL unset); DAST deferred to the integration compose run' });
    expect(cellFor(r, 'strix')).toEqual({ state: 'not-implemented' });
    expect(cellFor(r, 'semgrep')).toEqual({ state: 'failed', category: 'exit-code', head: 'semgrep exited 2' });
    expect(cellFor(r, 'checkov')).toEqual({ state: 'disabled' });
    expect(cellFor(r, 'nuclei')).toEqual({ state: 'no-record' });
  });

  it('NO_ADAPTER_REASON is what the pipeline writes for an enabled scanner without an adapter', async () => {
    const src = readFileSync(join(HERE, '../../src/core/pipeline.ts'), 'utf8');
    expect(src).toContain('reason: NO_ADAPTER_REASON');
    expect(NO_ADAPTER_REASON).toBe('no adapter implemented in this build');
  });

  it('reasonHead keeps only the text before the first ": " and caps it', () => {
    expect(reasonHead('cannot run gitleaks: spawn gitleaks ENOENT')).toBe('cannot run gitleaks');
    expect(reasonHead("output parse failed: Unexpected token 'A', \"AKIAQ3EGPMZ7TBWOQ5JD\"...")).toBe('output parse failed');
    expect(reasonHead('x'.repeat(500))).toHaveLength(200);
  });
});

describe('documented-check verdict (§8)', () => {
  const verdict = (profiles: LoadedProfile[], filter: string[] | null = null) =>
    Object.fromEntries(buildDashboardData(profiles, { now: NOW, profileFilter: filter }).verdicts.map((v) => [v.scanner, v]));

  it('DOCUMENTED_SCANNERS are twelve schema ids and the README lists exactly them (EN and JA)', () => {
    expect(DOCUMENTED_SCANNERS).toHaveLength(12);
    for (const id of DOCUMENTED_SCANNERS) expect(SCANNER_IDS).toContain(id);
    const readme = readFileSync(join(HERE, '../../README.md'), 'utf8');
    for (const marker of ['<!-- documented-checks:en -->', '<!-- documented-checks:ja -->']) {
      const at = readme.indexOf(marker);
      expect(at, marker).toBeGreaterThan(0);
      const line = readme.slice(at + marker.length).split('\n').find((l) => l.trim() !== '')!;
      const ids = [...line.matchAll(/`([a-z_]+)`/g)].map((m) => m[1]);
      expect(ids.sort()).toEqual([...DOCUMENTED_SCANNERS].sort());
    }
  });

  it('ok only when every enabling profile ran it recently with no gap', () => {
    const v = verdict([loaded('a', report()), loaded('b', report())]);
    expect(v.gitleaks).toMatchObject({ status: 'ok', okProfiles: 2, enabledProfiles: 2, profiles: ['a', 'b'] });
  });

  it('a failure on one of two profiles makes it "not-ran"', () => {
    const v = verdict([loaded('a', report()), loaded('b', report({ scannersRun: REPO_IDS.filter((x) => x !== 'gitleaks'), scannersFailed: [{ scanner: 'gitleaks', reason: 'gitleaks exited 1: tail' }] }))]);
    expect(v.gitleaks).toMatchObject({ status: 'not-ran', okProfiles: 1, enabledProfiles: 2 });
    expect(v.gitleaks!.reasons.join(' ')).toContain('b: 失敗（exit-code）');
    expect(v.gitleaks!.reasons.join(' ')).not.toContain('tail');
  });

  it('uninspected scopes, a skip and a stale run are "not-ran"', () => {
    const partial = verdict([loaded('a', report({ scannersRun: ['prowler'], scannersDisabled: SCANNER_IDS.filter((x) => x !== 'prowler'), uninspectedScopes: [{ scanner: 'prowler', scope: 'iam:us-east-1' }] }))]);
    expect(partial.prowler!.status).toBe('not-ran');
    const skipped = verdict([loaded('a', report({ scannersRun: REPO_IDS.filter((x) => x !== 'zizmor'), scannersSkipped: [{ scanner: 'zizmor', reason: 'no target configured' }] }))]);
    expect(skipped.zizmor!.status).toBe('not-ran');
    const stale = verdict([loaded('a', report({ generatedAt: OLD }))]);
    expect(stale.gitleaks!.status).toBe('not-ran');
    expect(stale.gitleaks!.reasons[0]).toContain('2 日より古い');
  });

  it('0 executed checks, an old report and a missing uninspectedScopes field are "unknown", never ok', () => {
    const zero = verdict([loaded('a', report({ scannersRun: ['prowler'], scannersDisabled: SCANNER_IDS.filter((x) => x !== 'prowler'), executedChecks: { prowler: 0 } }))]);
    expect(zero.prowler!.status).toBe('unknown');
    const old = report();
    delete (old as Partial<ReportInput>).scannersDisabled;
    const v = verdict([loaded('a', old)]);
    expect(v.prowler!.status).toBe('unknown');
    expect(v.gitleaks!.status).toBe('ok');
    const noScopes = report();
    delete (noScopes as Partial<ReportInput>).uninspectedScopes;
    expect(verdict([loaded('a', noScopes)]).gitleaks!.status).toBe('unknown');
  });

  it('an unreadable profile or a run mismatch turns every documented check "unknown"', () => {
    const v1 = verdict([loaded('a', report()), loaded('broken', null, null)]);
    for (const id of DOCUMENTED_SCANNERS) expect(v1[id]!.status).toBe('unknown');
    const v2 = verdict([loaded('a', report()), loaded('b', report(), '2026-11-11T07:00:00.000Z')]);
    for (const id of DOCUMENTED_SCANNERS) expect(v2[id]!.status).toBe('unknown');
  });

  it('a scanner no profile enables is "not-ran" (all stopped), and --profile is reported', () => {
    const d = buildDashboardData([loaded('a', report())], { now: NOW, profileFilter: ['a'] });
    expect(d.verdicts.find((v) => v.scanner === 'zap')).toMatchObject({ status: 'not-ran', reasons: ['どの profile でも止めている'] });
    expect(d.profileFilter).toEqual(['a']);
    expect(d.verdictSummary).toEqual({ ok: 7, total: 12 });
  });
});

describe('profiles: same run, stale, broken files (§1, §5, §8)', () => {
  it('flags a run mismatch and drops the reconcile view for that profile', () => {
    const d = buildDashboardData([loaded('a', report(), '2026-11-11T07:00:00.000Z')], { now: NOW });
    expect(d.profiles[0]).toMatchObject({ sameRun: false, reconcile: null, reportAt: RECENT, recordAt: '2026-11-11T07:00:00.000Z' });
  });

  it('marks a profile whose latest run is older than 2 days as stale', () => {
    const d = buildDashboardData([loaded('a', report({ generatedAt: OLD }))], { now: NOW });
    expect(d.profiles[0]!.stale).toBe(true);
    expect(buildDashboardData([loaded('a', report())], { now: NOW }).profiles[0]!.stale).toBe(false);
  });

  it('a readable report with a missing or broken runs/index.json keeps every documented check "unknown"', () => {
    const missing = buildDashboardData([loaded('a', report(), null)], { now: NOW });
    expect(missing.profiles[0]!.readable).toBe(false);
    expect(missing.verdictSummary.ok).toBe(0);
    for (const v of missing.verdicts) expect(v.status).toBe('unknown');
    const dir = mkdtempSync(join(tmpdir(), 'secscan-dash-noindex-'));
    try {
      mkdirSync(join(dir, 'a', 'reports'), { recursive: true });
      writeFileSync(join(dir, 'a', 'reports', 'report.json'), JSON.stringify({ ...report(), profile: 'a' }), 'utf8');
      mkdirSync(join(dir, 'a', 'runs'), { recursive: true });
      writeFileSync(join(dir, 'a', 'runs', 'index.json'), '{"runs": [', 'utf8');
      const d = buildDashboardData(loadStore(dir), { now: NOW });
      expect(d.profiles[0]).toMatchObject({ readable: false, problems: ['runs/index.json: JSON として読めない'] });
      expect(d.verdictSummary.ok).toBe(0);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('a profile whose report parses but has a broken inner shape does not stop the page', () => {
    const broken = { ...report({ findings: [null as unknown as Finding] }), carriedForward: [null] } as unknown as ReportInput;
    const d = buildDashboardData([loaded('good', report({ findings: [finding()] })), loaded('bad', broken)], { now: NOW });
    expect(d.profiles.map((p) => [p.name, p.readable])).toEqual([['good', true], ['bad', false]]);
    expect(d.profiles[1]!.problems).toEqual(['reports/report.json: 中身の形が違う（画面を作れない）']);
    expect(d.profiles[1]!.cells.gitleaks!.state).toBe('unreadable');
    expect(d.findings).toHaveLength(1);
    for (const v of d.verdicts) expect(v.status).toBe('unknown');
  });

  it('a value of the wrong type anywhere the page uses leaves only that profile out, by place only', () => {
    const dir = mkdtempSync(join(tmpdir(), 'secscan-dash-shape-'));
    const put = (name: string, r: unknown): void => {
      mkdirSync(join(dir, name, 'reports'), { recursive: true });
      mkdirSync(join(dir, name, 'runs'), { recursive: true });
      writeFileSync(join(dir, name, 'reports', 'report.json'), JSON.stringify(r), 'utf8');
      writeFileSync(join(dir, name, 'runs', 'index.json'), JSON.stringify({ headline: headline(RECENT), runs: [] }), 'utf8');
    };
    try {
      put('good', { ...report({ findings: [finding({ ruleId: 'rule.good' })] }), profile: 'good' });
      put('num-rule', { ...report({ findings: [finding({ ruleId: 42 as unknown as string })] }), profile: 'num-rule' });
      put('obj-scope', { ...report({ uninspectedScopes: [{ scanner: 'prowler', scope: { region: 'PLANTED-REGION' } as unknown as string }] }), profile: 'obj-scope' });
      put('bad-rule', { ...report({ acceptance: { rules: [{ index: 0, kind: 'path', target: 't', reason: 'PLANTED-REASON', expires: 7 as unknown as string, active: true, hits: 1 }] } }), profile: 'bad-rule' });
      const loadedProfiles = loadStore(dir);
      expect(loadedProfiles.map((p) => [p.name, p.report !== null, p.problems])).toEqual([
        ['bad-rule', false, ['reports/report.json: 形が違う（acceptance.rules[0].expires）']],
        ['good', true, []],
        ['num-rule', false, ['reports/report.json: 形が違う（findings[0].ruleId）']],
        ['obj-scope', false, ['reports/report.json: 形が違う（uninspectedScopes[0].scope）']],
      ]);
      const d = buildDashboardData(loadedProfiles, { now: NOW });
      expect(d.groups.map((g) => [g.profile, g.ruleId])).toEqual([['good', 'rule.good']]);
      expect(JSON.stringify(d)).not.toMatch(/PLANTED-REGION|PLANTED-REASON/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('every report written by the real run steps passes the shape check', () => {
    expect(reportShapeProblem({ ...report({ findings: [finding({ remediation: { task: 'https://x.invalid/t', since: RECENT, stalled: false } })] }) })).toBeNull();
  });

  it('an empty store has no profiles; a broken file is shown as a problem, never its content', () => {
    const dir = mkdtempSync(join(tmpdir(), 'secscan-dash-empty-'));
    try {
      expect(listProfiles(dir)).toEqual([]);
      expect(loadStore(dir)).toEqual([]);
      expect(listProfiles(join(dir, 'missing'))).toEqual([]);
      mkdirSync(join(dir, 'bad', 'reports'), { recursive: true });
      writeFileSync(join(dir, 'bad', 'reports', 'report.json'), '{"x": "PLANTED-IN-BROKEN-JSON" ', 'utf8');
      mkdirSync(join(dir, 'odd', 'runs'), { recursive: true });
      writeFileSync(join(dir, 'odd', 'runs', 'index.json'), '{"runs": 3}', 'utf8');
      mkdirSync(join(dir, 'not-a-profile'), { recursive: true });
      const profiles = loadStore(dir);
      expect(profiles.map((p) => p.name)).toEqual(['bad', 'odd']);
      expect(profiles[0]!.problems).toEqual(['reports/report.json: JSON として読めない', 'runs/index.json: 無い']);
      expect(profiles[1]!.problems).toEqual(['reports/report.json: 無い', 'runs/index.json: 形が違う']);
      const d = buildDashboardData(profiles, { now: NOW });
      expect(d.profiles.every((p) => !p.readable)).toBe(true);
      expect(d.profiles[0]!.cells.gitleaks!.state).toBe('unreadable');
      expect(JSON.stringify(d)).not.toContain('PLANTED-IN-BROKEN-JSON');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('daily trend', () => {
  const rec = (runAt: string, n: number, holes?: number): Pick<RunRecord, 'runAt' | 'counts' | 'remediation'> => ({
    runAt,
    counts: { new: n, continuing: 0, ignored: 0, resolved: 0 },
    ...(holes !== undefined
      ? { remediation: { holes, tasked: 0, untriaged: holes, stalled: 0, ignored: 1, ignoredNoExpiry: 0, fixedThisRun: 0, fixedTotal: 2, ignoredGoneTotal: 0, foundTotal: holes + 3, uninspected: 0, remediationFileLoaded: true } }
      : {}),
  });

  it('sums new over the day, takes levels from the last run, and breaks the line for old records', () => {
    const days = buildTrend([
      rec('2026-11-11T08:00:00.000Z', 1, 5),
      rec('2026-11-11T02:00:00.000Z', 4, 9),
      rec('2026-11-10T08:00:00.000Z', 2),
      rec('2026-11-09T08:00:00.000Z', 3, 7),
    ] as never);
    expect(days.map((d) => [d.day, d.runs, d.new, d.holes])).toEqual([
      ['2026-11-09', 1, 3, 7],
      ['2026-11-10', 1, 2, null],
      ['2026-11-11', 2, 5, 5],
    ]);
  });
});

describe('large stores and --max-findings (§11)', () => {
  it('gives each profile an equal share and passes the unused share on', () => {
    expect(allocateFindings([10, 110], 100)).toEqual([10, 90]);
    expect(allocateFindings([300, 300, 300], 100)).toEqual([34, 33, 33]);
    expect(allocateFindings([5, 0], 100)).toEqual([5, 0]);
    expect(allocateFindings([7, 7], 0)).toEqual([0, 0]);
    const a = allocateFindings([1, 1000, 40], 501);
    expect(a.reduce((x, y) => x + y, 0)).toBe(501);
    expect(a[0]).toBe(1);
    expect(a[2]).toBe(40);
  });

  it('keeps counts over every finding while embedding only the allowed number, highest priority first', () => {
    const sevs: Severity[] = ['critical', 'high', 'medium', 'low', 'info'];
    const many = Array.from({ length: 60_000 }, (_, i) =>
      finding({ scanner: 'prowler', ruleId: `check_${i % 140}`, severity: sevs[i % 5]!, priority: i % 100, diffState: i % 3 === 0 ? 'continuing' : 'new', location: { path: `arn:aws:s3:::fictional-${i}` } }),
    );
    const few = Array.from({ length: 30 }, () => finding());
    const big = report({ findings: many, counts: { new: 40_000, continuing: 20_000, ignored: 0, resolved: 0 } });
    const small = report({ findings: few, counts: { new: 30, continuing: 0, ignored: 0, resolved: 0 } });
    const t0 = Date.now();
    const d = buildDashboardData([loaded('aws', big), loaded('repo', small)], { now: NOW });
    const ms = Date.now() - t0;
    expect(d.findings).toHaveLength(50_000);
    const aws = d.profiles.find((p) => p.name === 'aws')!;
    expect(aws).toMatchObject({ findingsTotal: 60_000, findingsShown: 49_970 });
    expect(d.profiles.find((p) => p.name === 'repo')).toMatchObject({ findingsTotal: 30, findingsShown: 30 });
    const awsGroups = d.groups.filter((g) => g.profile === 'aws');
    expect(awsGroups).toHaveLength(140);
    expect(awsGroups.reduce((n, g) => n + g.total, 0)).toBe(60_000);
    expect(awsGroups.reduce((n, g) => n + g.shown, 0)).toBe(49_970);
    // The cut drops the lowest priorities first.
    const shownMin = Math.min(...d.findings.filter((f) => d.groups[f.g]!.profile === 'aws').map((f) => f.pr));
    expect(shownMin).toBeGreaterThanOrEqual(15);
    expect(JSON.stringify(d.findings.slice(0, 50))).not.toContain('RAW-MUST-NOT-APPEAR');
    expect(ms).toBeLessThan(15_000);
  });
});

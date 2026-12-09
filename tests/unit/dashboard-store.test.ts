// tier: A — ADR-0008 end to end over a made-up folder store written by the real run steps
// (scan → finalizeRun → report.json → LocalStore.commit): the fields added to report.json, the
// aggregation invariants, the scanner table, the documented-check
// verdict, and that older report.json files still render. Every value is fictional.
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildDashboardData, type DashboardData } from '../../src/dashboard/data.js';
import { loadStore } from '../../src/dashboard/load.js';
import { renderMarkdown } from '../../src/report/markdown.js';
import { renderHtml } from '../../src/report/html.js';
import { renderSarif } from '../../src/report/sarif.js';
import type { ReportInput } from '../../src/report/model.js';
import { awsItems, profileWith, prowlerExecutor, repoExecutor, runInto, REPO_SCANNERS } from '../helpers/dashboard-store.js';

const T1 = new Date('2026-11-10T09:00:00.000Z');
const T2 = new Date('2026-11-11T08:00:00.000Z');
const NOW = new Date('2026-11-11T09:00:00.000Z');

let root: string;
let stateDir: string;
let data: DashboardData;
let webReport: ReportInput;
let awsReport: ReportInput;
let semgrepAcceptedFp: string;
let semgrepTaskedFp: string;

beforeAll(async () => {
  root = mkdtempSync(join(tmpdir(), 'secscan-dash-'));
  stateDir = join(root, 'state');
  const web = profileWith(REPO_SCANNERS);
  const r1 = await runInto({ stateDir, outDir: join(root, 'out-web'), name: 'web-repo', profile: web, executor: repoExecutor(), now: T1 });
  const checkov = r1.reportInput.findings.find((f) => f.scanner === 'checkov' && f.location.path !== undefined)!;
  const semgrep = r1.reportInput.findings.filter((f) => f.scanner === 'semgrep');
  semgrepAcceptedFp = semgrep[0]!.fingerprint;
  semgrepTaskedFp = semgrep[1]!.fingerprint;
  const trivyFs = r1.reportInput.findings.find((f) => f.scanner === 'trivy-fs')!;
  const ignoreYaml = `ignores:
  - match: { ruleId: ${JSON.stringify(checkov.ruleId)}, path: ${JSON.stringify(checkov.location.path)} }
    reason: "fictional: accepted for the test"
    expires: 2026-11-16T00:00:00Z
  - fingerprint: ${semgrepAcceptedFp}
    reason: "fictional: false positive"
    expires: null
  - fingerprint: ${trivyFs.fingerprint}
    reason: "fictional: expired rule"
    expires: 2026-11-01T00:00:00Z
  - match: { ruleId: unpinned-uses, pathGlob: ".github/*" }
    reason: "fictional: glob rule"
    expires: 2026-11-22T00:00:00Z
`;
  const remediationYaml = `remediations:
  - profile: web-repo
    fingerprint: ${trivyFs.fingerprint}
    task: https://tasks.example.invalid/fictional/1
    since: 2026-11-10T09:00:00Z
  - profile: web-repo
    fingerprint: ${semgrepTaskedFp}
    task: https://tasks.example.invalid/fictional/2
    since: 2026-11-10T09:00:00Z
`;
  const r2 = await runInto({
    stateDir,
    outDir: join(root, 'out-web'),
    name: 'web-repo',
    profile: web,
    executor: repoExecutor({ fail: ['semgrep'] }),
    now: T2,
    ignoreYaml,
    remediationYaml,
  });
  webReport = r2.reportInput;

  const aws = profileWith(['prowler']);
  await runInto({ stateDir, outDir: join(root, 'out-aws'), name: 'aws-account', profile: aws, executor: prowlerExecutor({ items: awsItems() }), now: T1 });
  const items = awsItems().filter((i) => i.service !== 'lambda');
  const r4 = await runInto({
    stateDir,
    outDir: join(root, 'out-aws'),
    name: 'aws-account',
    profile: aws,
    executor: prowlerExecutor({ items, executedChecks: 3, carryForwardScopes: ['lambda:us-east-1'] }),
    now: T2,
  });
  awsReport = r4.reportInput;
  data = buildDashboardData(loadStore(stateDir), { now: NOW });
});

afterAll(() => rmSync(root, { recursive: true, force: true }));

describe('report.json additions (ADR-0008 §4)', () => {
  it('the folder store copies reports into <state_dir>/<profile>/reports/ (§6)', () => {
    expect(existsSync(join(stateDir, 'web-repo', 'reports', 'report.json'))).toBe(true);
    expect(existsSync(join(stateDir, 'web-repo', 'runs', 'index.json'))).toBe(true);
  });

  it('records disabled scanners, executed checks, acceptance rules and carried-forward groups', () => {
    expect(webReport.scannersDisabled).toEqual(expect.arrayContaining(['prowler', 'zap', 'nuclei', 'terraformer']));
    expect(webReport.scannersDisabled).not.toContain('semgrep');
    expect(awsReport.executedChecks).toEqual({ prowler: 3 });
    const rules = webReport.acceptance!.rules;
    expect(rules.map((r) => [r.index, r.kind, r.active])).toEqual([
      [0, 'path', true],
      [1, 'fingerprint', true],
      [2, 'fingerprint', false],
      [3, 'pathGlob', true],
    ]);
    // An expired rule accepts nothing.
    expect(rules[2]!.hits).toBe(0);
    // The fingerprint rule hits the semgrep entry that was carried forward (semgrep failed).
    expect(rules[1]!.hits).toBe(1);
    const semgrepCarried = webReport.carriedForward!.filter((g) => g.scanner === 'semgrep');
    expect(semgrepCarried.reduce((n, g) => n + g.ignored, 0)).toBe(1);
    expect(semgrepCarried.reduce((n, g) => n + g.tasked, 0)).toBe(1);
  });

  it('acceptedBy names exactly the rules the diff used (same index, same now)', () => {
    const accepted = webReport.findings.filter((f) => f.diffState === 'ignored');
    expect(accepted.length).toBeGreaterThan(0);
    for (const f of accepted) expect(f.acceptedBy!.length).toBeGreaterThan(0);
    for (const f of webReport.findings.filter((x) => x.diffState !== 'ignored')) expect(f.acceptedBy).toBeUndefined();
    const hitsFromFindings = new Map<number, number>();
    for (const f of accepted) for (const i of f.acceptedBy!) hitsFromFindings.set(i, (hitsFromFindings.get(i) ?? 0) + 1);
    const rules = webReport.acceptance!.rules;
    // current-run hits + carried hits = rule hits (the only carried accepted entry is rule 1's).
    expect(hitsFromFindings.get(0)).toBe(rules[0]!.hits);
    expect(hitsFromFindings.get(3)).toBe(rules[3]!.hits);
    expect((hitsFromFindings.get(1) ?? 0) + 1).toBe(rules[1]!.hits);
  });

  it('firstSeen and remediation (task, stalled) are set from the saved baseline', () => {
    for (const f of webReport.findings) expect(typeof f.firstSeen).toBe('string');
    const tasked = webReport.findings.filter((f) => f.remediation !== undefined);
    expect(tasked).toHaveLength(1);
    expect(tasked[0]!.remediation).toEqual({ task: 'https://tasks.example.invalid/fictional/1', since: '2026-11-10T09:00:00.000Z', stalled: true });
  });

  it('remediation.stalled in the list + carriedForward.stalled = the ADR-0007 stalled count', () => {
    const index = JSON.parse(readFileSync(join(stateDir, 'web-repo', 'runs', 'index.json'), 'utf8')) as { headline: { stalled: number } };
    const list = webReport.findings.filter((f) => f.diffState !== 'ignored' && f.remediation?.stalled === true).length;
    const carried = webReport.carriedForward!.reduce((n, g) => n + g.stalled, 0);
    expect(list + carried).toBe(index.headline.stalled);
    // both tasks have no due and started > 3h before the run: the current trivy-fs one and the carried semgrep one.
    expect(list).toBe(1);
    expect(carried).toBe(1);
  });

  it('an older report.json (without the new fields) still renders in every existing format', () => {
    const old = JSON.parse(JSON.stringify(webReport)) as ReportInput & Record<string, unknown>;
    for (const k of ['scannersDisabled', 'executedChecks', 'acceptance', 'carriedForward']) delete old[k];
    for (const f of old.findings) {
      delete f.firstSeen;
      delete f.acceptedBy;
      delete f.remediation;
    }
    for (const input of [old, webReport]) {
      expect(renderMarkdown(input)).toContain('web-repo');
      expect(renderHtml(input)).toContain('web-repo');
      expect(JSON.parse(renderSarif(input)).runs).toBeDefined();
    }
  });
});

describe('aggregation invariants', () => {
  it('sum of the group cells = per-state counts = report.json counts', () => {
    for (const [name, report] of [['web-repo', webReport], ['aws-account', awsReport]] as const) {
      const byState: Record<string, number> = { new: 0, continuing: 0, ignored: 0 };
      let total = 0;
      for (const g of data.groups.filter((x) => x.profile === name)) {
        for (const [k, c] of Object.entries(g.cells)) {
          byState[k.split('|')[0]!]! += c[0];
          total += c[0];
        }
      }
      expect(byState).toEqual({ new: report.counts.new, continuing: report.counts.continuing, ignored: report.counts.ignored });
      expect(total).toBe(report.findings.length);
    }
  });

  it('this run\'s list + carriedForward = headline, for holes / ignored / tasked / stalled', () => {
    for (const p of data.profiles) {
      expect(p.sameRun, p.name).toBe(true);
      expect(p.reconcile, p.name).not.toBeNull();
      for (const row of p.reconcile!) expect(row.ok, `${p.name} ${row.name}`).toBe(true);
    }
    const web = data.profiles.find((p) => p.name === 'web-repo')!;
    // semgrep failed this run, so its whole baseline was carried forward.
    expect(web.reconcile!.find((r) => r.name === 'holes')!.carried).toBeGreaterThan(0);
  });

  it('a reconcile mismatch is reported, not hidden', async () => {
    const loaded = loadStore(stateDir);
    const web = loaded.find((l) => l.name === 'web-repo')!;
    web.index!.headline!.holes = (web.index!.headline!.holes ?? 0) + 1;
    const d = buildDashboardData(loaded, { now: NOW });
    const row = d.profiles.find((p) => p.name === 'web-repo')!.reconcile!.find((r) => r.name === 'holes')!;
    expect(row.ok).toBe(false);
  });
});

describe('scanner table and the documented-check verdict', () => {
  it('shows every schema scanner per profile, failures and disabled ones included', () => {
    const web = data.profiles.find((p) => p.name === 'web-repo')!;
    expect(Object.keys(web.cells)).toHaveLength(15);
    expect(web.cells.semgrep).toEqual({ state: 'failed', category: 'exit-code', head: 'semgrep exited 2' });
    expect(web.cells.gitleaks!.state).toBe('ran');
    expect(web.cells.prowler!.state).toBe('disabled');
    expect(web.cells.terraformer!.state).toBe('disabled');
    const aws = data.profiles.find((p) => p.name === 'aws-account')!;
    expect(aws.cells.prowler).toEqual({ state: 'partial', uninspected: 1, executedChecks: 3 });
    expect(aws.uninspected).toEqual([
      expect.objectContaining({ scanner: 'prowler', scope: 'lambda:us-east-1', kind: 'access-denied', actions: ['lambda:ListFunctions'] }),
    ]);
    expect(aws.excluded).toEqual([expect.objectContaining({ scanner: 'prowler', kind: 'check', name: 'awslambda_function_no_secrets_in_code' })]);
  });

  it('judges the twelve documented checks without making them look better than they are', () => {
    const v = Object.fromEntries(data.verdicts.map((x) => [x.scanner, x]));
    expect(data.verdicts).toHaveLength(12);
    expect(v.gitleaks!.status).toBe('ok');
    expect(v.gitleaks!.okProfiles).toBe(1);
    expect(v.gitleaks!.enabledProfiles).toBe(1);
    expect(v.semgrep!.status).toBe('not-ran');
    expect(v.prowler!.status).toBe('not-ran');
    expect(v.prowler!.excluded).toBe(1);
    expect(v.zap!.status).toBe('not-ran');
    expect(v.zap!.reasons).toEqual(['どの profile でも止めている']);
    expect(data.verdictSummary).toEqual({ ok: 6, total: 12 });
  });

  it('an older report without the new fields is "unknown", never "ran"', () => {
    const loaded = loadStore(stateDir);
    const web = loaded.find((l) => l.name === 'web-repo')!.report! as ReportInput & Record<string, unknown>;
    delete web.scannersDisabled;
    delete (web as Record<string, unknown>).uninspectedScopes;
    const d = buildDashboardData(loaded, { now: NOW });
    const p = d.profiles.find((x) => x.name === 'web-repo')!;
    expect(p.missingFields).toContain('scannersDisabled');
    expect(p.cells.prowler!.state).toBe('no-record');
    const v = Object.fromEntries(d.verdicts.map((x) => [x.scanner, x]));
    expect(v.gitleaks!.status).toBe('unknown');
    expect(v.zap!.status).toBe('unknown');
  });
});

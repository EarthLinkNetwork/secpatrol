// tier: A — ADR-0011 exclude_paths: the glob rules, the diff precedence excluded > ignored > continuing
// > new, the baseline over several runs (no "fixed" on the first excluded run, a removed glob brings
// the findings back with their first-seen date, the cumulative excludedGoneTotal), which scanners a
// glob can reach, and that older state / report / run records still read. Every value is fictional.
import { describe, expect, it } from 'vitest';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { excludeGlobProblem, excludeReasonProblem, parseConfig, type Profile } from '../../src/config/schema.js';
import { buildExcludeIndex, excludeKeyOf, REPO_FINDING_NAMES, type ExcludeRule } from '../../src/core/exclude.js';
import { diffFindings, isOpenHole } from '../../src/core/diff.js';
import { buildFinding, type Finding } from '../../src/core/finding.js';
import { buildIgnoreIndex, parseIgnores } from '../../src/core/ignore.js';
import { finalizeRun } from '../../src/core/annotate.js';
import { runScan, exitCodeFor, SCANNER_FINDING_NAMES, type RunScanResult, type ScanExecutor } from '../../src/core/pipeline.js';
import { SCANNER_CMDS } from '../../src/core/exec.js';
import { emptyState, readState, statePath, type ScanState } from '../../src/core/state.js';
import { renderMarkdown } from '../../src/report/markdown.js';
import { renderSarif } from '../../src/report/sarif.js';
import { renderHtml } from '../../src/report/html.js';
import { buildRunRecord, isRunRecord, renderHistoryMarkdown } from '../../src/core/history.js';
import { summarizeRemediation } from '../../src/core/remediation.js';
import { profileWith } from '../helpers/dashboard-store.js';

const T1 = new Date('2026-11-10T09:00:00.000Z');
const T2 = new Date('2026-11-11T09:00:00.000Z');
const T3 = new Date('2026-11-12T09:00:00.000Z');

// ---------------------------------------------------------------- the glob rules

describe('exclude_paths glob shape (one schema, §決定 1)', () => {
  it('accepts a first directory written out, then anything', () => {
    for (const g of ['e2e-targets/*', 'tests/fixtures/*', 'a/b', 'vendor/*/node_modules/*', 'docs/*.md']) {
      expect(excludeGlobProblem(g), g).toBeNull();
    }
  });

  it('refuses every wide or ambiguous form', () => {
    const bad = [
      '*.ts', 'src*', '*test*', '*/x', '/a/*', './a/*', 'a/../b/*', '../a/*', 'a\\b/*', 'a/*\n', 'a/\0*', 'a\r/*',
      '', 'noslash', 'x'.repeat(201) + '/*',
    ];
    for (const g of bad) expect(excludeGlobProblem(g), JSON.stringify(g)).not.toBeNull();
    expect(excludeGlobProblem(5)).not.toBeNull();
    expect(excludeGlobProblem('a/' + 'x'.repeat(198))).toBeNull(); // 200 characters is the limit
  });

  it('reason is required, one line, at most 200 characters', () => {
    expect(excludeReasonProblem('test fixtures with fake secrets')).toBeNull();
    for (const r of ['', '   ', 'a\nb', 'a\0b', 'x'.repeat(201), 5, undefined]) expect(excludeReasonProblem(r)).not.toBeNull();
  });

  it('secscan validate (parseConfig) applies the same rules and names the field, not the value', () => {
    const cfg = (rows: unknown): ReturnType<typeof parseConfig> => {
      const scanners = [
        'semgrep', 'gitleaks', 'trivy_fs', 'npm_audit', 'zizmor', 'checkov', 'trivy_config', 'osv_scanner', 'install_guard', 'terraformer', 'prowler', 'zap', 'nuclei', 'strix', 'hexstrike',
      ].map((id) => `      ${id}: { enabled: false }`).join('\n');
      return parseConfig(`version: 1\nprofiles:\n  p:\n    target:\n      exclude_paths: ${JSON.stringify(rows)}\n    scanners:\n${scanners}\n`);
    };
    const ok = cfg([{ glob: 'e2e-targets/*', reason: 'teaching targets' }, { glob: 'tests/fixtures/*', reason: 'fake secrets' }]);
    expect(ok.ok).toBe(true);
    expect(ok.config!.profiles.p!.target.exclude_paths).toHaveLength(2);
    expect(cfg(undefined).config?.profiles.p?.target.exclude_paths ?? []).toEqual([]);
    const wide = cfg([{ glob: '*.ts', reason: 'x' }]);
    expect(wide.ok).toBe(false);
    expect(wide.errors.join(' ')).toContain('target.exclude_paths.0.glob');
    expect(cfg([{ glob: 'a/*', reason: '' }]).ok).toBe(false);
    expect(cfg([{ glob: 'a/*' }]).ok).toBe(false);
    expect(cfg([{ glob: 'a/*', reason: 'r', extra: 1 }]).ok).toBe(false);
    const fifty = Array.from({ length: 50 }, (_, i) => ({ glob: `d${i}/*`, reason: 'r' }));
    expect(cfg(fifty).ok).toBe(true);
    expect(cfg([...fifty, { glob: 'd50/*', reason: 'r' }]).ok).toBe(false);
  });

  it('a profile without exclude_paths gets an empty list', () => {
    expect(profileWith(['semgrep']).target.exclude_paths).toEqual([]);
  });
});

// ---------------------------------------------------------------- which findings a glob reaches

function mk(scanner: string, path: string | undefined, id = 'rule.a', extra: Partial<Finding> = {}): Finding {
  return buildFinding({
    scanner,
    ruleId: id,
    title: id,
    severity: 'high',
    message: id,
    fpPath: path ?? 'none',
    stableId: `${id}:${path}`,
    location: path === undefined ? {} : { path },
    raw: {},
    ...extra,
  });
}

const RULES: ExcludeRule[] = [
  { glob: 'e2e-targets/*', reason: 'teaching targets' },
  { glob: 'tests/fixtures/*', reason: 'fake secrets' },
];

describe('buildExcludeIndex', () => {
  const index = buildExcludeIndex(RULES);

  it('matches * as any characters including /, case-sensitively, after dropping a leading ./', () => {
    expect(index.isExcluded(mk('semgrep', 'e2e-targets/a/b/c.js'))).toBe(true);
    expect(index.isExcluded(mk('semgrep', './e2e-targets/a.js'))).toBe(true);
    expect(index.isExcluded(mk('gitleaks', 'tests/fixtures/key.txt'))).toBe(true);
    expect(index.isExcluded(mk('semgrep', 'E2E-targets/a.js'))).toBe(false);
    expect(index.isExcluded(mk('semgrep', 'src/e2e-targets/a.js'))).toBe(false);
    expect(index.isExcluded(mk('semgrep', 'e2e-targetsX/a.js'))).toBe(false);
    expect(index.isExcluded(mk('semgrep', undefined))).toBe(false);
  });

  it('never reaches prowler, zap or nuclei findings, even when their path looks like a match', () => {
    for (const s of ['prowler', 'zap', 'nuclei']) {
      expect(index.isExcluded(mk(s, 'e2e-targets/arn-looks-like-a-path'))).toBe(false);
      expect(index.keysOf(mk(s, 'e2e-targets/x'))).toEqual([]);
    }
  });

  it('REPO_FINDING_NAMES is exactly the scanners that read the repository tree (cmd.kind path, and the in-process install_guard)', () => {
    const fromCmds = new Set<string>();
    for (const [id, cmd] of Object.entries(SCANNER_CMDS)) {
      if (cmd?.kind === 'path') fromCmds.add(SCANNER_FINDING_NAMES[id]!);
    }
    // install_guard reads the workflows in-process (exec.ts branch, not SCANNER_CMDS).
    fromCmds.add(SCANNER_FINDING_NAMES.install_guard!);
    expect(SCANNER_CMDS.osv_scanner?.kind).toBe('path');
    expect(new Set(REPO_FINDING_NAMES)).toEqual(fromCmds);
    for (const s of ['prowler', 'zap', 'nuclei']) expect(REPO_FINDING_NAMES.has(s)).toBe(false);
  });

  it('keys are the glob hash only (never the path), sorted, and the same for the same glob', () => {
    const keys = index.keysOf(mk('semgrep', 'e2e-targets/a.js'));
    expect(keys).toEqual([excludeKeyOf('e2e-targets/*')]);
    expect(keys[0]).toMatch(/^[0-9a-f]{16}$/);
    expect(excludeKeyOf('a/*')).not.toBe(excludeKeyOf('b/*'));
    const both = buildExcludeIndex([{ glob: 'e2e-targets/*', reason: 'r' }, { glob: 'e2e-*/a.js', reason: 'r' }]).keysOf(mk('semgrep', 'e2e-targets/a.js'));
    expect(both).toEqual([...both].sort());
    expect(both).toHaveLength(2);
  });

  it('an entry is excluded while ANY stored key is a glob configured now', () => {
    expect(index.entryExcluded([excludeKeyOf('gone/*'), excludeKeyOf('tests/fixtures/*')])).toBe(true);
    expect(index.entryExcluded([excludeKeyOf('gone/*')])).toBe(false);
    expect(index.entryExcluded(undefined)).toBe(false);
    expect(index.entryExcluded([])).toBe(false);
  });
});

// ---------------------------------------------------------------- diff precedence

describe('diffFindings with exclude (excluded > ignored > continuing > new)', () => {
  const inE2e = mk('semgrep', 'e2e-targets/a.js', 'r.1');
  const plain = mk('semgrep', 'src/b.js', 'r.2');
  const index = buildExcludeIndex(RULES);

  it('excluded wins over ignored, continuing and new', () => {
    const prev: ScanState = {
      ...emptyState('p'),
      findings: { [inE2e.fingerprint]: { firstSeen: 'x', lastSeen: 'x', severity: 'high' } },
    };
    const res = diffFindings([inE2e, plain], prev, () => true, T1, () => true, index.isExcluded);
    const byFp = new Map(res.findings.map((f) => [f.fingerprint, f.diffState]));
    expect(byFp.get(inE2e.fingerprint)).toBe('excluded'); // continuing + ignored + excluded
    expect(byFp.get(plain.fingerprint)).toBe('ignored'); // the ignore rule still applies outside the glob
    expect(res.counts).toEqual({ new: 0, continuing: 0, ignored: 1, excluded: 1, resolved: 0 });
    expect(res.hasNew).toBe(false);
  });

  it('a new finding inside an excluded place is excluded, not new: it never sets the exit-1 signal', () => {
    const res = diffFindings([inE2e], emptyState('p'), () => false, T1, () => true, index.isExcluded);
    expect(res.counts.new).toBe(0);
    expect(res.counts.excluded).toBe(1);
    expect(res.hasNew).toBe(false);
  });

  it('without an exclude predicate the result is the same as before', () => {
    const res = diffFindings([inE2e, plain], emptyState('p'), () => false, T1);
    expect(res.counts).toEqual({ new: 2, continuing: 0, ignored: 0, excluded: 0, resolved: 0 });
  });

  it('isOpenHole: only new / continuing / not-yet-classified are holes', () => {
    expect(isOpenHole('new')).toBe(true);
    expect(isOpenHole('continuing')).toBe(true);
    expect(isOpenHole(undefined)).toBe(true);
    expect(isOpenHole('ignored')).toBe(false);
    expect(isOpenHole('excluded')).toBe(false);
    expect(isOpenHole('resolved')).toBe(false);
  });
});

// ---------------------------------------------------------------- several runs

function semgrepOut(items: { id: string; path: string; severity?: string }[]): string {
  return JSON.stringify({
    results: items.map((i) => ({
      check_id: i.id,
      path: i.path,
      start: { line: 7 },
      end: { line: 7 },
      extra: { message: `fictional ${i.id}`, severity: i.severity ?? 'ERROR', metadata: {} },
    })),
  });
}

function profileExcluding(rules: ExcludeRule[]): Profile {
  const p = profileWith(['semgrep']);
  return { ...p, target: { ...p.target, exclude_paths: rules } };
}

function semgrepExecutor(raw: string | { fail: true }): ScanExecutor {
  return {
    async run(scanner) {
      if (scanner !== 'semgrep') return { scanner, ok: false, skippedReason: 'not under test' };
      if (typeof raw !== 'string') return { scanner, ok: false, failedReason: 'semgrep exited 2: fictional' };
      return { scanner, ok: true, raw };
    },
  };
}

interface Step {
  res: RunScanResult;
  summary: ReturnType<typeof finalizeRun>['summary'];
  state: ScanState;
}

/** One run: scan → finalizeRun (the same steps as cli.ts `run`), like the dashboard-store helper. */
async function step(prev: ScanState, profile: Profile, raw: string | { fail: true }, now: Date, ignoreYaml = ''): Promise<Step> {
  const parsed = parseIgnores(ignoreYaml, now);
  if (!parsed.ok) throw new Error(parsed.errors.join('; '));
  const ignores = buildIgnoreIndex(parsed.rules, now);
  const res = await runScan({
    profile,
    profileName: 'p',
    prev,
    ignores: ignores.predicate,
    globKeysOf: ignores.globKeysOf,
    now,
    executor: semgrepExecutor(raw),
  });
  const { summary } = finalizeRun({
    profile: 'p',
    now,
    prev,
    res,
    ignores,
    remediation: { rules: [], loaded: false },
  });
  return { res, summary, state: res.nextState };
}

const A = { id: 'rules.a', path: 'e2e-targets/vuln/app.js' };
const B = { id: 'rules.b', path: 'src/b.js' };

describe('the baseline over several runs', () => {
  it('the first run that excludes a place: excluded, not fixed; exit 0; the baseline keeps the entry', async () => {
    const s1 = await step(emptyState('p'), profileExcluding([]), semgrepOut([A, B]), T1);
    expect(s1.res.diff.counts.new).toBe(2);
    expect(exitCodeFor(s1.res, {})).toBe(1);

    const s2 = await step(s1.state, profileExcluding(RULES), semgrepOut([A, B]), T2);
    expect(s2.res.diff.counts).toMatchObject({ new: 0, continuing: 1, excluded: 1, resolved: 0 });
    expect(exitCodeFor(s2.res, {})).toBe(0);
    expect(s2.summary).toMatchObject({ holes: 1, excluded: 1, fixedThisRun: 0, fixedTotal: 0, ignoredGoneTotal: 0, excludedGoneTotal: 0 });
    // found = still here (holes + excluded) so the cumulative count does not drop when a place is excluded
    expect(s2.summary.foundTotal).toBe(2);
    const entries = Object.values(s2.state.findings);
    expect(entries).toHaveLength(2);
    expect(entries.filter((e) => (e.excludeKeys ?? []).length > 0)).toHaveLength(1);
    expect(entries.find((e) => e.excludeKeys !== undefined)!.firstSeen).toBe(T1.toISOString());
  });

  it('the state file stores the glob hash and no path (ADR-0007)', async () => {
    const s1 = await step(emptyState('p'), profileExcluding(RULES), semgrepOut([A, B]), T1);
    const text = JSON.stringify(s1.state);
    expect(text).not.toContain('e2e-targets');
    expect(text).not.toContain('app.js');
    expect(text).toContain(excludeKeyOf('e2e-targets/*'));
  });

  it('a finding that disappears from an excluded place is excludedGone, never fixed or ignoredGone', async () => {
    const s1 = await step(emptyState('p'), profileExcluding(RULES), semgrepOut([A, B]), T1);
    const s2 = await step(s1.state, profileExcluding(RULES), semgrepOut([B]), T2);
    expect(s2.res.diff.counts.resolved).toBe(1);
    expect(s2.summary).toMatchObject({ fixedThisRun: 0, fixedTotal: 0, ignoredGoneTotal: 0, excludedGoneTotal: 1, excluded: 0 });
    expect(s2.state.totals).toEqual({ fixedTotal: 0, ignoredGoneTotal: 0, excludedGoneTotal: 1 });
    // the cumulative counter survives the next run
    const s3 = await step(s2.state, profileExcluding(RULES), semgrepOut([B]), T3);
    expect(s3.state.totals?.excludedGoneTotal).toBe(1);
  });

  it('removing the glob in the SAME run in which the file is deleted is excludedGone, not fixed', async () => {
    const s1 = await step(emptyState('p'), profileExcluding(RULES), semgrepOut([A, B]), T1);
    const s2 = await step(s1.state, profileExcluding([]), semgrepOut([B]), T2);
    expect(s2.res.diff.counts.resolved).toBe(1);
    expect(s2.summary).toMatchObject({ fixedThisRun: 0, fixedTotal: 0, excludedGoneTotal: 1 });
  });

  it('finalizeRun classifies with the index the scan used (RunScanResult.excludes), nothing to pass', async () => {
    const s1 = await step(emptyState('p'), profileExcluding(RULES), semgrepOut([A, B]), T1);
    expect(s1.res.excludes.rules).toEqual(RULES);
    expect(s1.summary.excluded).toBe(1);
  });

  it('removing the glob brings the finding back as continuing with the original firstSeen, and says so', async () => {
    const s1 = await step(emptyState('p'), profileExcluding([]), semgrepOut([A, B]), T1);
    const s2 = await step(s1.state, profileExcluding(RULES), semgrepOut([A, B]), T2);
    const s3 = await step(s2.state, profileExcluding([]), semgrepOut([A, B]), T3);
    expect(s3.res.diff.counts).toMatchObject({ new: 0, continuing: 2, excluded: 0 });
    expect(exitCodeFor(s3.res, {})).toBe(0); // no "new weakness" alarm
    const back = s3.res.reportInput.findings.find((f) => f.location.path === A.path)!;
    expect(back.diffState).toBe('continuing');
    expect(back.firstSeen).toBe(T1.toISOString());
    expect(s3.res.reportInput.excludedPathsSummary).toMatchObject({ returned: 1, excluded: 0 });
    expect(Object.values(s3.state.findings).every((e) => e.excludeKeys === undefined)).toBe(true);
  });

  it('a finding that first appears inside an excluded place shows in newCount and bySeverity, not in the exit code', async () => {
    const s1 = await step(emptyState('p'), profileExcluding(RULES), semgrepOut([B]), T1);
    const s2 = await step(
      s1.state,
      profileExcluding(RULES),
      semgrepOut([B, { id: 'rules.secret', path: 'e2e-targets/new/leak.js', severity: 'ERROR' }, { id: 'rules.old', path: 'e2e-targets/old.js', severity: 'WARNING' }]),
      T2,
    );
    expect(exitCodeFor(s2.res, {})).toBe(0);
    const rows = s2.res.reportInput.excludedPaths!;
    const e2e = rows.find((r) => r.glob === 'e2e-targets/*')!;
    expect(e2e.total).toBe(2);
    expect(e2e.newCount).toBe(2);
    expect(e2e.bySeverity.high + e2e.bySeverity.medium).toBe(2);
    expect(e2e.byScanner).toEqual({ semgrep: 2 });
    // the glob that matched nothing is still listed (a stale glob can be noticed)
    expect(rows.find((r) => r.glob === 'tests/fixtures/*')).toMatchObject({ total: 0, newCount: 0, byScanner: {} });
    expect(rows).toHaveLength(2);
    // a third run: the same two are no longer new
    const s3 = await step(s2.state, profileExcluding(RULES), semgrepOut([B, { id: 'rules.secret', path: 'e2e-targets/new/leak.js' }, { id: 'rules.old', path: 'e2e-targets/old.js' }]), T3);
    expect(s3.res.reportInput.excludedPaths!.find((r) => r.glob === 'e2e-targets/*')).toMatchObject({ total: 2, newCount: 0 });
  });

  it('the share note: more than half of the repo scanners findings excluded', async () => {
    const mostly = await step(emptyState('p'), profileExcluding(RULES), semgrepOut([A, { id: 'r.c', path: 'e2e-targets/c.js' }, B]), T1);
    expect(mostly.res.reportInput.excludedPathsSummary).toEqual({ excluded: 2, repoFindings: 3, overHalf: true, returned: 0 });
    const half = await step(emptyState('p'), profileExcluding(RULES), semgrepOut([A, B]), T1);
    expect(half.res.reportInput.excludedPathsSummary).toMatchObject({ excluded: 1, repoFindings: 2, overHalf: false }); // exactly 50% is not over
    const md = renderMarkdown(mostly.res.reportInput);
    expect(md).toContain('50%');
    expect(renderMarkdown(half.res.reportInput)).not.toContain('50%');
  });

  it('a scanner that did not run keeps its excluded entries excluded while the glob is configured, and a hole when it is gone', async () => {
    const s1 = await step(emptyState('p'), profileExcluding(RULES), semgrepOut([A, B]), T1);
    const kept = await step(s1.state, profileExcluding(RULES), { fail: true }, T2);
    expect(kept.summary).toMatchObject({ holes: 1, excluded: 1, fixedThisRun: 0 });
    expect(kept.res.reportInput.carriedForward!.reduce((n, g) => n + (g.excluded ?? 0), 0)).toBe(1);
    const dropped = await step(s1.state, profileExcluding([]), { fail: true }, T2);
    expect(dropped.summary).toMatchObject({ holes: 2, excluded: 0 });
    expect(dropped.res.reportInput.carriedForward!.reduce((n, g) => n + (g.excluded ?? 0), 0)).toBe(0);
  });

  it('an ignore rule that also matches an excluded finding reads 0 hits, with the excluded count apart', async () => {
    const ignoreYaml = `ignores:\n  - match: { ruleId: rules.a, pathGlob: "e2e-targets/*" }\n    reason: "fictional"\n    expires: 2026-12-01T00:00:00Z\n`;
    const s1 = await step(emptyState('p'), profileExcluding([]), semgrepOut([A, B]), T1, ignoreYaml);
    expect(s1.res.reportInput.acceptance!.rules[0]).toMatchObject({ hits: 1, hitsExcluded: 0 });
    const s2 = await step(s1.state, profileExcluding(RULES), semgrepOut([A, B]), T2, ignoreYaml);
    expect(s2.res.reportInput.acceptance!.rules[0]).toMatchObject({ hits: 0, hitsExcluded: 1 });
    expect(s2.summary).toMatchObject({ ignored: 0, excluded: 1 });
  });

  it('reports: markdown / sarif / html list holes only, with the excluded count and the path table', async () => {
    const s = await step(emptyState('p'), profileExcluding(RULES), semgrepOut([A, B]), T1);
    const input = s.res.reportInput;
    const md = renderMarkdown(input);
    expect(md).toContain('- Excluded (exclude_paths): 1');
    expect(md).toContain('## 外した置き場 / Excluded paths');
    expect(md).toContain('`e2e-targets/*`');
    const findingsSection = md.slice(md.indexOf('## Findings'));
    expect(findingsSection).toContain('src/b.js');
    expect(findingsSection).not.toContain('e2e-targets/vuln/app.js');
    const sarif = JSON.parse(renderSarif(input)) as { runs: { results: unknown[] }[] };
    expect(sarif.runs[0]!.results).toHaveLength(1);
    const html = renderHtml(input);
    expect(html).toContain('Excluded (exclude_paths): 1');
    expect(html).not.toContain('e2e-targets/vuln/app.js');
  });

  it('a profile with no exclude_paths changes nothing but adds empty report fields', async () => {
    const s = await step(emptyState('p'), profileExcluding([]), semgrepOut([A, B]), T1);
    expect(s.res.diff.counts).toEqual({ new: 2, continuing: 0, ignored: 0, excluded: 0, resolved: 0 });
    expect(s.res.reportInput.excludedPaths).toEqual([]);
    expect(renderMarkdown(s.res.reportInput)).not.toContain('Excluded paths');
  });
});

// ---------------------------------------------------------------- older files

describe('older state, report and run records still read', () => {
  it('a state file without excludeKeys / excludedGoneTotal reads, and the totals start from 0', () => {
    const dir = mkdtempSync(join(tmpdir(), 'secpatrol-excl-'));
    try {
      const file = statePath(dir, 'p');
      mkdirSync(join(dir, 'p'), { recursive: true });
      writeFileSync(
        file,
        JSON.stringify({
          version: 1,
          profile: 'p',
          generatedAt: T1.toISOString(),
          findings: { fp1: { firstSeen: T1.toISOString(), lastSeen: T1.toISOString(), severity: 'high', scanner: 'semgrep' } },
          spend: { totalUsd: 0, entries: [] },
          totals: { fixedTotal: 4, ignoredGoneTotal: 1 },
        }),
      );
      const st = readState(dir, 'p');
      expect(st.totals).toEqual({ fixedTotal: 4, ignoredGoneTotal: 1 });
      expect(st.findings.fp1!.excludeKeys).toBeUndefined();
      const out = summarizeRemediation({
        profile: 'p',
        now: T2,
        prev: st,
        next: st,
        resolvedFingerprints: [],
        isIgnored: () => null,
        rules: [],
        remediationFileLoaded: false,
        uninspected: 0,
      });
      expect(out.totals).toEqual({ fixedTotal: 4, ignoredGoneTotal: 1, excludedGoneTotal: 0 });
      expect(out.summary).toMatchObject({ holes: 1, excluded: 0 });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('a run record without counts.excluded / remediation.excluded is valid and prints 0 in history.md', () => {
    const rec = buildRunRecord({
      runAt: T1,
      profile: 'p',
      findings: [],
      counts: { new: 0, continuing: 0, ignored: 0, resolved: 0 },
      baselineEntries: [],
      scannersRun: ['semgrep'],
      scannersSkipped: [],
      scannersFailed: [],
    });
    const old = JSON.parse(JSON.stringify(rec)) as { counts: Record<string, number> };
    delete old.counts.excluded;
    expect(isRunRecord(old)).toBe(true);
    expect(isRunRecord(rec)).toBe(true);
    const md = renderHistoryMarkdown('p', [old as unknown as typeof rec]);
    expect(md).toContain('| excluded |');
  });

  it('a run record counts excluded and keeps it out of open', () => {
    const rec = buildRunRecord({
      runAt: T1,
      profile: 'p',
      findings: [{ severity: 'high', diffState: 'excluded' }, { severity: 'high', diffState: 'new' }],
      counts: { new: 1, continuing: 0, ignored: 0, resolved: 0, excluded: 1 },
      baselineEntries: [{ severity: 'high' }, { severity: 'high' }],
      scannersRun: [],
      scannersSkipped: [],
      scannersFailed: [],
    });
    expect(rec.counts.excluded).toBe(1);
    expect(rec.open.high).toBe(1);
  });
});

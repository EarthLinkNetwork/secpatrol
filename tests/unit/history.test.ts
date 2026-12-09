// Run history (ADR-0004 Amendment 4): per-run records, index.json, history.md, pruning, the
// reason classification (free text never stored), shape validation, and git-store accumulation.
import { describe, expect, it } from 'vitest';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  buildRunRecord,
  classifyReason,
  isRunRecord,
  renderHistoryMarkdown,
  runFileName,
  writeHistory,
  type RunRecordInput,
} from '../../src/core/history.js';
import { createStore } from '../../src/core/store.js';
import { emptyState } from '../../src/core/state.js';
import type { StoreConfig } from '../../src/config/schema.js';

function input(overrides: Partial<RunRecordInput> = {}): RunRecordInput {
  return {
    runAt: new Date('2026-11-06T12:06:29.539Z'),
    profile: 'org-target',
    findings: [
      { severity: 'critical', diffState: 'new' },
      { severity: 'high', diffState: 'new' },
      { severity: 'high', diffState: 'continuing' },
      { severity: 'low', diffState: 'ignored' },
    ],
    counts: { new: 2, continuing: 1, ignored: 1, resolved: 3 },
    baselineEntries: [{ severity: 'critical' }, { severity: 'high' }, { severity: 'high' }],
    scannersRun: ['semgrep', 'gitleaks'],
    scannersSkipped: [{ scanner: 'zap', reason: 'ZAP daemon unavailable (ZAP_API_URL unset); DAST deferred' }],
    scannersFailed: [],
    ...overrides,
  };
}

describe('buildRunRecord', () => {
  it('counts open (new + continuing) and new findings by severity; ignored is not open', () => {
    const r = buildRunRecord(input());
    expect(r.open).toEqual({ critical: 1, high: 2, medium: 0, low: 0, info: 0 });
    expect(r.newBySeverity).toEqual({ critical: 1, high: 1, medium: 0, low: 0, info: 0 });
    expect(r.counts).toEqual({ new: 2, continuing: 1, ignored: 1, resolved: 3, excluded: 0 });
    expect(r.status).toBe('ok');
    expect(r.runAt).toBe('2026-11-06T12:06:29.539Z');
    expect(r.scanners.skipped).toEqual([{ scanner: 'zap', category: 'not-configured' }]);
  });

  it('keeps findings carried forward from a failed scanner visible in `baseline`', () => {
    // gitleaks failed this run: its 5 prior criticals are not in this run's findings (open = 0)
    // but are still in the saved baseline — the record must not look like a fix.
    const r = buildRunRecord(
      input({
        findings: [],
        counts: { new: 0, continuing: 0, ignored: 0, resolved: 0 },
        baselineEntries: Array.from({ length: 5 }, () => ({ severity: 'critical' as const })),
        scannersFailed: [{ scanner: 'gitleaks', reason: 'gitleaks exited 2: boom' }],
      }),
    );
    expect(r.status).toBe('failed');
    expect(r.open.critical).toBe(0);
    expect(r.baseline.critical).toBe(5);
    expect(renderHistoryMarkdown('p', [r])).toContain('| 0 / 0 / 0 / 0 / 0 | 5 / 0 / 0 / 0 / 0 |');
  });

  it('stores a fixed reason category, never the free text (stderr / parse snippets / paths)', () => {
    const secretish = 'AKIAABCDEFGHIJKLMNOP';
    const r = buildRunRecord(
      input({
        scannersFailed: [
          { scanner: 'gitleaks', reason: `output parse failed: Unexpected token 'A', "${secretish}"... is not valid JSON` },
          { scanner: 'trivy_fs', reason: 'trivy exited 3: /home/runner/work/target/secret.env: permission denied' },
        ],
        scannersSkipped: [{ scanner: 'semgrep', reason: 'scan target /tmp/x is empty (no scannable files)' }],
      }),
    );
    const json = JSON.stringify(r);
    expect(json).not.toContain(secretish);
    expect(json).not.toContain('/home/runner');
    expect(json).not.toContain('/tmp/x');
    expect(r.scanners.failed).toEqual([
      { scanner: 'gitleaks', category: 'parse-failed' },
      { scanner: 'trivy_fs', category: 'exit-code' },
    ]);
    expect(r.scanners.skipped).toEqual([{ scanner: 'semgrep', category: 'unreadable-target' }]);
  });

  it('never carries finding details (only severity/diffState are read)', () => {
    const r = buildRunRecord(
      input({
        findings: [
          {
            severity: 'high',
            diffState: 'new',
            title: 'NEVER-IN-HISTORY',
            ruleId: 'rule.never',
            location: { path: 'src/secret.ts' },
            raw: { Secret: 'sekrit-value' },
          } as never,
        ],
      }),
    );
    const json = JSON.stringify(r);
    for (const s of ['NEVER-IN-HISTORY', 'rule.never', 'src/secret.ts', 'sekrit-value']) {
      expect(json).not.toContain(s);
    }
  });
});

describe('classifyReason', () => {
  // Every reason text secpatrol itself emits (pipeline.ts / exec.ts / prowler-runner.ts / ZAP),
  // with stderr-like tails where the code appends one. Pinned so a new or changed reason that
  // lands in the wrong category fails here.
  it.each([
    ['no adapter implemented in this build', 'unavailable'],
    ['no runner wired for this scanner', 'unavailable'],
    ['no target configured', 'not-configured'],
    ['scanner produced no output', 'no-output'],
    ['executed check count dropped sharply (3 vs previous 300); treating as a failed run and keeping the whole baseline', 'check-count-drop'],
    ['empty run (0 executed checks) with no previous check count to compare against 4 baseline finding(s); treating as a failed run and keeping the whole baseline', 'check-count-drop'],
    ["output parse failed: Unexpected token 'A', \"AKIAABCDEF\"... is not valid JSON", 'parse-failed'],
    ['semgrep exceeded the 600000ms timeout and was killed', 'timeout'],
    ['gitleaks exited 1 (a findings exit code) but the report is empty — partial or unreadable scan, output untrustworthy', 'empty-report'],
    ['trivy produced no output on an accepted exit (expected a report; treating as a crashed run)', 'no-output'],
    ['cannot run gitleaks: spawn gitleaks ENOENT', 'unavailable'],
    ['zizmor killed by SIGKILL: out of memory', 'exit-code'],
    ['zizmor exited with no status', 'exit-code'],
    ['scan target /tmp/x is empty (no scannable files); refusing to report a clean scan', 'unreadable-target'],
    ['scan target /tmp/x is unreadable (treating as an empty scan): EACCES: permission denied', 'unreadable-target'],
    ['ZAP daemon run failed: connect ECONNREFUSED', 'exit-code'],
    ['ZAP daemon unavailable (ZAP_API_URL unset); DAST deferred to the integration compose run', 'not-configured'],
    ['target.aws.regions is empty; an explicit region list is required for per-service×region partial-scan accounting', 'not-configured'],
    ['AWS の資格が無い (no AWS credentials in the environment)', 'credential'],
    ['AWS の資格が無い (long-term keys without target.aws.role_arn_env; refusing to scan with the original principal)', 'credential'],
    ['target.aws.expected_role_name is required to scan: without it the caller-identity assertion is skipped', 'not-configured'],
    ['role ARN from SECPATROL_AWS_ROLE_ARN names role other, expected secpatrol-audit', 'credential'],
    ['target.aws.external_id_env is set but X is empty; the role trust requires an ExternalId for AssumeRole', 'not-configured'],
    ['caller identity check failed: ExpiredToken', 'credential'],
    ['cannot run prowler: spawn prowler ENOENT', 'unavailable'],
    ['prowler exited 3 (findings) but wrote no OCSF report', 'empty-report'],
    ['OCSF report unreadable: Unexpected end of JSON input', 'parse-failed'],
    ['target /tmp/x is not a git repository (no .git); gitleaks would report an empty partial scan', 'unreadable-target'],
    ['target /tmp/x has a .git that is neither a directory nor a regular file; gitleaks cannot resolve it as a git repository', 'unreadable-target'],
    ['target /tmp/x has an unreadable .git gitfile (cannot verify its gitdir pointer)', 'unreadable-target'],
    ['target /tmp/x has a .git gitfile without a gitdir pointer', 'unreadable-target'],
    ['target /tmp/x points at gitdir /tmp/y, which does not exist (worktree checkout whose repository is not mounted)', 'unreadable-target'],
    ['prowler error log has 2 line(s) that cannot be attributed to a service (first: "x"); treating as a failed run and keeping the whole baseline', 'partial-scan'],
    ['5 of 6 service×region scopes errored (ratio 0.83 > 0.5); treating as a failed run and keeping the whole baseline', 'partial-scan'],
    ['osv-scanner is not installed; install it or set osv_scanner.enabled (README "Supply-chain attacks at install time")', 'unavailable'],
    ['osv-scanner could not read part of the input, so its report is incomplete: Error during extraction: (extracting as x) a: could not extract: y', 'partial-scan'],
    ['osv-scanner exited 1 (found) but the report holds no vulnerability — partial or unreadable scan', 'empty-report'],
    ['osv-scanner reported a file outside the scan target: /elsewhere/package-lock.json', 'parse-failed'],
    ['osv-scanner report is not JSON', 'parse-failed'],
    ['osv-scanner report has no results array', 'parse-failed'],
    ['osv-scanner report has a result without a source path', 'parse-failed'],
    ['something nobody emits', 'other'],
  ])('%s → %s', (reason, category) => {
    expect(classifyReason(reason)).toBe(category);
  });

  it.each([
    // stderr after "exited N: " mentions words of other categories — it must not steer the result
    ["yarn exited 1: SyntaxError: Unexpected token '<'", 'exit-code'],
    ['semgrep exited 2: [ERROR] rule not found; timeout while fetching', 'exit-code'],
    ['trivy exited 1: role credentials expired; report is empty', 'exit-code'],
    ['prowler exited 1: AccessDenied for role/secpatrol-audit', 'exit-code'],
  ])('ignores the stderr tail: %s → %s', (reason, category) => {
    expect(classifyReason(reason)).toBe(category);
  });
});

describe('writeHistory', () => {
  it('writes the record, a newest-first index.json and history.md', () => {
    const dir = mkdtempSync(join(tmpdir(), 'secscan-history-'));
    writeHistory(dir, buildRunRecord(input({ runAt: new Date('2026-11-06T12:00:00.000Z') })));
    const paths = writeHistory(dir, buildRunRecord(input({ runAt: new Date('2026-11-06T13:00:00.000Z') })));
    expect(paths.every((p) => existsSync(p))).toBe(true);

    const index = JSON.parse(readFileSync(join(dir, 'org-target', 'runs', 'index.json'), 'utf8'));
    expect(index.runs.map((r: { runAt: string }) => r.runAt)).toEqual([
      '2026-11-06T13:00:00.000Z',
      '2026-11-06T12:00:00.000Z',
    ]);
    const md = readFileSync(join(dir, 'org-target', 'history.md'), 'utf8');
    expect(md.indexOf('2026-11-06T13:00:00.000Z')).toBeLessThan(md.indexOf('2026-11-06T12:00:00.000Z'));
    expect(md).toContain('| ok | - | - | - | - | - | 2 | 1 | 3 | 1 |');
  });

  it('prunes record files beyond keep and keeps the index at keep entries', () => {
    const dir = mkdtempSync(join(tmpdir(), 'secscan-history-'));
    for (let h = 0; h < 5; h++) {
      writeHistory(dir, buildRunRecord(input({ runAt: new Date(Date.UTC(2026, 10, 6, h)) })), 3);
    }
    const files = readdirSync(join(dir, 'org-target', 'runs')).filter((n) => n !== 'index.json');
    expect(files.sort()).toEqual(
      [2, 3, 4].map((h) => runFileName(new Date(Date.UTC(2026, 10, 6, h)).toISOString())).sort(),
    );
    const index = JSON.parse(readFileSync(join(dir, 'org-target', 'runs', 'index.json'), 'utf8'));
    expect(index.runs).toHaveLength(3);
  });

  it('prunes by the ACTUAL file name, never a path derived from the record content', () => {
    const dir = mkdtempSync(join(tmpdir(), 'secscan-history-'));
    const runsDir = join(dir, 'org-target', 'runs');
    mkdirSync(runsDir, { recursive: true });
    // an old record stored under a name that does not match its runAt
    const old = buildRunRecord(input({ runAt: new Date('2026-01-01T00:00:00.000Z') }));
    writeFileSync(join(runsDir, 'renamed-by-hand.json'), JSON.stringify(old));
    writeFileSync(join(dir, 'org-target', 'latest.json'), '{"keep":"me"}');
    writeHistory(dir, buildRunRecord(input({ runAt: new Date('2026-11-06T13:00:00.000Z') })), 1);
    expect(existsSync(join(runsDir, 'renamed-by-hand.json'))).toBe(false);
    expect(existsSync(join(dir, 'org-target', 'latest.json'))).toBe(true);
  });

  it('ignores corrupt JSON and records with missing fields, instead of failing the run', () => {
    const dir = mkdtempSync(join(tmpdir(), 'secscan-history-'));
    const runsDir = join(dir, 'org-target', 'runs');
    writeHistory(dir, buildRunRecord(input({ runAt: new Date('2026-11-06T12:00:00.000Z') })));
    writeFileSync(join(runsDir, 'broken.json'), '{not json');
    writeFileSync(join(runsDir, 'partial.json'), JSON.stringify({ schema: 1, runAt: '2026-11-06T12:30:00.000Z' }));
    writeFileSync(
      join(runsDir, 'bad-time.json'),
      JSON.stringify({ ...buildRunRecord(input()), runAt: '0000/../../latest' }),
    );
    expect(() => writeHistory(dir, buildRunRecord(input({ runAt: new Date('2026-11-06T13:00:00.000Z') })))).not.toThrow();
    const index = JSON.parse(readFileSync(join(runsDir, 'index.json'), 'utf8'));
    expect(index.runs).toHaveLength(2);
  });

  it('isRunRecord rejects a record missing scanners / baseline / an unknown category', () => {
    const good = buildRunRecord(input());
    expect(isRunRecord(good)).toBe(true);
    expect(isRunRecord({ ...good, scanners: undefined })).toBe(false);
    expect(isRunRecord({ ...good, baseline: { critical: 1 } })).toBe(false);
    expect(isRunRecord({ ...good, scanners: { ...good.scanners, failed: [{ scanner: 'x', category: 'free text' }] } })).toBe(false);
  });

  it('renders the failed scanners with their category in history.md', () => {
    const md = renderHistoryMarkdown('p', [
      buildRunRecord(input({ scannersFailed: [{ scanner: 'trivy_fs', reason: 'trivy exited 3' }] })),
    ]);
    expect(md).toContain('| failed |');
    expect(md).toContain('trivy_fs: exit-code');
  });
});

describe('stores write the history next to latest.json', () => {
  it('local store: commit(..., run) adds runs/ and history.md under the state dir', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'secscan-history-store-'));
    const store = createStore({ kind: 'local' } as never, { stateDir: dir, env: {} });
    await store.commit('org-target', emptyState('org-target'), [], buildRunRecord(input()));
    expect(existsSync(join(dir, 'org-target', 'latest.json'))).toBe(true);
    expect(existsSync(join(dir, 'org-target', 'runs', 'index.json'))).toBe(true);
    expect(existsSync(join(dir, 'org-target', 'history.md'))).toBe(true);
  });

  it('local store: a history failure never blocks saving the baseline', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'secscan-history-store-'));
    // a FILE where the runs/ directory must go makes writeHistory throw
    mkdirSync(join(dir, 'org-target'), { recursive: true });
    writeFileSync(join(dir, 'org-target', 'runs'), 'not a dir');
    const store = createStore({ kind: 'local' } as never, { stateDir: dir, env: {} });
    const res = await store.commit('org-target', emptyState('org-target'), [], buildRunRecord(input()));
    expect(existsSync(join(dir, 'org-target', 'latest.json'))).toBe(true);
    expect(res.detail).toContain('history not updated');
    expect(res.historyError).toMatch(/^history not updated/);
  });

  it('git store (real git): the history rides the baseline commit and accumulates across fresh clones', async () => {
    const root = mkdtempSync(join(tmpdir(), 'secscan-history-git-'));
    const bare = join(root, 'remote.git');
    try {
      execFileSync('git', ['init', '--bare', '-b', 'main', bare]);
      const cfg = {
        kind: 'git',
        git: { repo: bare, branch: 'state', token_env: null, path_prefix: 'secpatrol' },
      } as unknown as StoreConfig;
      for (const hour of [12, 13]) {
        const store = createStore(cfg, { stateDir: 'unused', env: process.env });
        store.readBaseline('org-target');
        await store.commit(
          'org-target',
          { ...emptyState('org-target'), generatedAt: new Date(Date.UTC(2026, 10, 6, hour)).toISOString() },
          [],
          buildRunRecord(input({ runAt: new Date(Date.UTC(2026, 10, 6, hour)) })),
        );
        store.cleanup();
      }
      const verify = join(root, 'verify');
      execFileSync('git', ['clone', '-q', '--branch', 'state', bare, verify]);
      const index = JSON.parse(readFileSync(join(verify, 'secpatrol', 'org-target', 'runs', 'index.json'), 'utf8'));
      expect(index.runs.map((r: { runAt: string }) => r.runAt)).toEqual([
        '2026-11-06T13:00:00.000Z',
        '2026-11-06T12:00:00.000Z',
      ]);
      // each run's commit carries BOTH the baseline and that run's history files
      const files = execFileSync('git', ['-C', verify, 'show', '--name-only', '--format=', 'HEAD'], { encoding: 'utf8' });
      expect(files).toContain('secpatrol/org-target/latest.json');
      expect(files).toContain('secpatrol/org-target/runs/index.json');
      expect(files).toContain('secpatrol/org-target/history.md');
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});

// ADR-0008 §9: the dashboard shows a skip / failure reason only up to the first ": " (the
// part secpatrol writes). This pins that rule for every reason in the source, present and future:
// any `${...}` that can land BEFORE the first ": " must be one of the values below — none of them
// is scanner stderr, an error message or a parser snippet (those always follow ": ").
describe('reason heads never carry outside text (dashboard rule)', () => {
  const HERE = dirname(fileURLToPath(import.meta.url));
  const FILES = ['src/core/pipeline.ts', 'src/core/exec.ts', 'src/core/osv-run.ts', 'src/cspm/prowler-runner.ts'];
  const ALLOWED_HEAD_VALUES = new Set([
    'bin', // the scanner binary name from the command table
    'cwd', // the configured scan target path
    'gitdir', // the gitdir path written in the target's .git file
    'timeoutMs', // the scanner's wall-clock cap (a secpatrol number)
    'status',
    'proc.status',
    'how', // 'killed by <signal>' | 'exited with no status'
    'result.executedChecks',
    'prevChecks',
    'priorFindings',
    'errored.length',
    'touched.size',
    'ratio.toFixed(2)',
    'ERROR_SCOPE_RATIO_LIMIT',
    'logParse.unattributable.length',
    'aws.role_arn_env', // an env var NAME
    'aws.external_id_env', // an env var NAME
    'aws.expected_role_name', // config
    "roleName ?? '(unparseable)'", // role name parsed from the configured role ARN
    'arn', // the STS caller identity ARN (an identifier; --mask-ids masks it)
    'cmd.argv(targets[0]!, profile, env, cwd)[0]', // the binary name
  ]);
  const CONTEXT = /([Rr]eason:|failed\(|skipped\(|return)\s*$/;

  interface Tpl { at: number; parts: ({ lit: string } | { expr: string })[] }

  /** Template literals of a TS source (nested ones inside ${} included), comments and quotes skipped. */
  function templates(src: string): Tpl[] {
    const out: Tpl[] = [];
    let i = 0;
    const skipQuoted = (q: string): void => {
      i += 1;
      while (i < src.length && src[i] !== q) i += src[i] === '\\' ? 2 : 1;
      i += 1;
    };
    const readTemplate = (): Tpl => {
      const tpl: Tpl = { at: i, parts: [] };
      i += 1;
      let lit = '';
      while (i < src.length && src[i] !== '`') {
        if (src[i] === '\\') {
          lit += src.slice(i, i + 2);
          i += 2;
        } else if (src[i] === '$' && src[i + 1] === '{') {
          tpl.parts.push({ lit });
          lit = '';
          i += 2;
          const start = i;
          let depth = 1;
          while (i < src.length && depth > 0) {
            const c = src[i]!;
            if (c === '`') {
              out.push(readTemplate());
              continue;
            }
            if (c === "'" || c === '"') {
              skipQuoted(c);
              continue;
            }
            if (c === '{') depth += 1;
            if (c === '}') depth -= 1;
            i += 1;
          }
          tpl.parts.push({ expr: src.slice(start, i - 1).trim() });
        } else {
          lit += src[i];
          i += 1;
        }
      }
      tpl.parts.push({ lit });
      i += 1;
      return tpl;
    };
    while (i < src.length) {
      const c = src[i]!;
      if (c === '/' && src[i + 1] === '/') i = src.indexOf('\n', i) === -1 ? src.length : src.indexOf('\n', i);
      else if (c === '/' && src[i + 1] === '*') i = src.indexOf('*/', i) + 2;
      else if (c === "'" || c === '"') skipQuoted(c);
      else if (c === '`') out.push(readTemplate());
      else i += 1;
    }
    return out;
  }

  /** `${...}` values that come before the first ": " of the literal text. */
  function headValues(t: Tpl): string[] {
    const vals: string[] = [];
    for (const p of t.parts) {
      if ('lit' in p) {
        if (p.lit.includes(': ')) return vals;
        continue;
      }
      // `${x ? `: ${x}` : ''}` puts x after ": " — the tail starts here.
      if (/^\w+ \? `: /.test(p.expr)) return vals;
      vals.push(p.expr);
    }
    return vals;
  }

  it('finds the reason templates it is meant to check', () => {
    const src = readFileSync(join(HERE, '../../src/core/exec.ts'), 'utf8');
    const reasons = templates(src).filter((t) => CONTEXT.test(src.slice(Math.max(0, t.at - 40), t.at)));
    expect(reasons.length).toBeGreaterThan(8);
    const texts = reasons.map((t) => t.parts.map((p) => ('lit' in p ? p.lit : '${}')).join(''));
    expect(texts).toContain('${} exited ${}${}');
    expect(texts).toContain('cannot run ${}: ${}');
    // A value before ": " is caught; one after it (or in a `: ${x}` tail) is not.
    expect(headValues(templates('r = { failedReason: `${stderr} broke: ${y}` }')[0]!)).toEqual(['stderr']);
    expect(headValues(templates('r = `${bin} exited ${s}${e ? `: ${e}` : \'\'}`')[1]!)).toEqual(['bin', 's']);
  });

  it.each(FILES)('%s: only allowed values before the first ": "', (file) => {
    const src = readFileSync(join(HERE, '../..', file), 'utf8');
    for (const t of templates(src)) {
      if (!CONTEXT.test(src.slice(Math.max(0, t.at - 40), t.at))) continue;
      for (const v of headValues(t)) {
        expect(ALLOWED_HEAD_VALUES.has(v), `${file}: \`${v}\` before the first ": " in a reason`).toBe(true);
      }
    }
  });
});

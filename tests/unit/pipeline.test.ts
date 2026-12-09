// tier: A — SDD §1 / §4 run orchestration (`secscan run`). Scanner execution is injected (no external binaries),
// so this exercises the full normalize->dedup->ignore->diff->report wiring deterministically.
import { describe, it, expect } from 'vitest';
import { parseConfig, type Profile } from '../../src/config/schema.js';
import { emptyState } from '../../src/core/state.js';
import { AllowlistViolationError } from '../../src/core/allowlist.js';
import { runScan, exitCodeFor, type ScanExecResult, type ScanExecutor } from '../../src/core/pipeline.js';
import { renderMarkdown } from '../../src/report/markdown.js';

const NOW = new Date('2026-11-02T12:00:00.000Z');

function profile(yamlBody: string): Profile {
  const r = parseConfig(`version: 1\nprofiles:\n  default:\n${yamlBody}`);
  if (!r.ok) throw new Error('bad test config: ' + r.errors.join('; '));
  return r.config!.profiles.default!;
}

const SCANNERS = `
    scanners:
      semgrep: { enabled: true }
      gitleaks: { enabled: false }
      trivy_fs: { enabled: false }
      npm_audit: { enabled: false }
      zizmor: { enabled: false }
      checkov: { enabled: false }
      trivy_config: { enabled: false }
      osv_scanner: { enabled: false }
      install_guard: { enabled: false }
      terraformer: { enabled: false }
      prowler: { enabled: false }
      zap: { enabled: false }
      nuclei: { enabled: false }
      strix: { enabled: false }
      hexstrike: { enabled: false }`;

const SEMGREP_OUT = JSON.stringify({
  results: [
    {
      check_id: 'rules.sql-injection',
      path: 'app.js',
      start: { line: 42 },
      end: { line: 42 },
      extra: { message: 'tainted input reaches query', severity: 'ERROR', metadata: {} },
    },
  ],
});

function executor(outputs: Record<string, string>): ScanExecutor {
  return {
    async run(scanner) {
      const raw = outputs[scanner];
      if (raw === undefined) return { scanner, ok: false, skippedReason: 'binary not available' };
      return { scanner, ok: true, raw };
    },
  };
}

describe('run pipeline (SDD §1, §4)', () => {
  it('runs enabled scanners, normalizes, and marks a first-seen finding new', async () => {
    const res = await runScan({
      profile: profile(SCANNERS),
      profileName: 'default',
      prev: emptyState('default'),
      ignores: () => false,
      now: NOW,
      executor: executor({ semgrep: SEMGREP_OUT }),
    });
    expect(res.scannersRun).toContain('semgrep');
    expect(res.diff.counts.new).toBe(1);
    expect(res.diff.hasNew).toBe(true);
    expect(res.reportInput.findings[0]!.ruleId).toContain('sql-injection');
  });

  it('records scanners with no adapter / unavailable binary as skipped (not inspected)', async () => {
    const res = await runScan({
      profile: profile(SCANNERS.replace('prowler: { enabled: false }', 'prowler: { enabled: true }')),
      profileName: 'default',
      prev: emptyState('default'),
      ignores: () => false,
      now: NOW,
      executor: executor({ semgrep: SEMGREP_OUT }),
    });
    const skipped = res.reportInput.scannersSkipped.map((s) => s.scanner);
    expect(skipped).toContain('prowler');
  });

  it('a finding already in prior state is continuing, not new (exit 0)', async () => {
    const first = await runScan({
      profile: profile(SCANNERS),
      profileName: 'default',
      prev: emptyState('default'),
      ignores: () => false,
      now: NOW,
      executor: executor({ semgrep: SEMGREP_OUT }),
    });
    const second = await runScan({
      profile: profile(SCANNERS),
      profileName: 'default',
      prev: first.nextState,
      ignores: () => false,
      now: NOW,
      executor: executor({ semgrep: SEMGREP_OUT }),
    });
    expect(second.diff.counts.continuing).toBe(1);
    expect(second.diff.hasNew).toBe(false);
    expect(exitCodeFor(second, {})).toBe(0);
  });

  it('ADR-0003: a DAST profile targeting a non-local host without allowance is rejected', async () => {
    const dast = profile(`
    target:
      urls:
        - https://evil.example.com/
${SCANNERS.replace('zap: { enabled: false }', 'zap: { enabled: true }')}`);
    await expect(
      runScan({
        profile: dast,
        profileName: 'default',
        prev: emptyState('default'),
        ignores: () => false,
        now: NOW,
        executor: executor({ semgrep: SEMGREP_OUT, zap: '{}' }),
      }),
    ).rejects.toBeInstanceOf(AllowlistViolationError);
  });

  it('a local DAST target is allowed when listed in the allowlist', async () => {
    const dast = profile(`
    target:
      urls:
        - http://localhost:3000/
    allowlist:
      hosts: ['localhost:3000']
${SCANNERS.replace('zap: { enabled: false }', 'zap: { enabled: true }')}`);
    const res = await runScan({
      profile: dast,
      profileName: 'default',
      prev: emptyState('default'),
      ignores: () => false,
      now: NOW,
      executor: executor({ semgrep: SEMGREP_OUT, zap: JSON.stringify({ site: [] }) }),
    });
    expect(res.scannersRun).toContain('zap');
  });

  it('exit code is 1 on new findings and overridden to 0 with --exit-zero-on-findings', async () => {
    const res = await runScan({
      profile: profile(SCANNERS),
      profileName: 'default',
      prev: emptyState('default'),
      ignores: () => false,
      now: NOW,
      executor: executor({ semgrep: SEMGREP_OUT }),
    });
    expect(exitCodeFor(res, {})).toBe(1);
    expect(exitCodeFor(res, { exitZeroOnFindings: true })).toBe(0);
  });

  it('a scanner that FAILS does not resolve its prior findings (baseline carried forward)', async () => {
    const first = await runScan({
      profile: profile(SCANNERS),
      profileName: 'default',
      prev: emptyState('default'),
      ignores: () => false,
      now: NOW,
      executor: executor({ semgrep: SEMGREP_OUT }),
    });
    const fp = first.reportInput.findings[0]!.fingerprint;
    expect(first.nextState.findings[fp]).toBeDefined();

    const failing: ScanExecutor = {
      async run(scanner) {
        return { scanner, ok: false, failedReason: 'semgrep exited 2: boom' };
      },
    };
    const second = await runScan({
      profile: profile(SCANNERS),
      profileName: 'default',
      prev: first.nextState,
      ignores: () => false,
      now: NOW,
      executor: failing,
    });
    // The failure is surfaced (run must exit 2) ...
    expect(second.scannersFailed.map((s) => s.scanner)).toContain('semgrep');
    expect(second.reportInput.scannersFailed.map((s) => s.scanner)).toContain('semgrep');
    // ... and the prior finding is neither "resolved" nor dropped from state.
    expect(second.diff.resolved).toHaveLength(0);
    expect(second.diff.counts.resolved).toBe(0);
    expect(second.nextState.findings[fp]).toEqual(first.nextState.findings[fp]);
  });

  it('a SKIPPED scanner (binary missing) also keeps its baseline, without failing the run', async () => {
    const first = await runScan({
      profile: profile(SCANNERS),
      profileName: 'default',
      prev: emptyState('default'),
      ignores: () => false,
      now: NOW,
      executor: executor({ semgrep: SEMGREP_OUT }),
    });
    const fp = first.reportInput.findings[0]!.fingerprint;
    const second = await runScan({
      profile: profile(SCANNERS),
      profileName: 'default',
      prev: first.nextState,
      ignores: () => false,
      now: NOW,
      executor: executor({}), // semgrep binary unavailable -> skip
    });
    expect(second.scannersFailed).toHaveLength(0);
    expect(second.scannersSkipped.map((s) => s.scanner)).toContain('semgrep');
    expect(second.diff.resolved).toHaveLength(0);
    expect(second.nextState.findings[fp]).toEqual(first.nextState.findings[fp]);
  });

  // Baseline entries written by a pre-0.2 build have no `scanner`
  // field, so the failed-scanner carry-forward could not attribute them and left them eligible for
  // "resolved" even in a run where their scanner saw nothing. A legacy entry may only resolve in a
  // run where EVERY enabled scanner actually ran (no failures, no skips).
  it('legacy-entry hole: a legacy state entry (no scanner field) is NOT resolved when any enabled scanner failed', async () => {
    const first = await runScan({
      profile: profile(SCANNERS),
      profileName: 'default',
      prev: emptyState('default'),
      ignores: () => false,
      now: NOW,
      executor: executor({ semgrep: SEMGREP_OUT }),
    });
    const fp = first.reportInput.findings[0]!.fingerprint;
    // strip the scanner attribution to simulate a pre-0.2 baseline entry
    const { scanner: _attribution, ...legacyEntry } = first.nextState.findings[fp]!;
    const prev = { ...first.nextState, findings: { [fp]: legacyEntry } };

    const failing: ScanExecutor = {
      async run(scanner) {
        return { scanner, ok: false, failedReason: 'gitleaks exited 1 but the report is empty' };
      },
    };
    const second = await runScan({
      profile: profile(SCANNERS),
      profileName: 'default',
      prev,
      ignores: () => false,
      now: NOW,
      executor: failing,
    });
    expect(second.diff.resolved).toHaveLength(0);
    expect(second.diff.counts.resolved).toBe(0);
    expect(second.nextState.findings[fp]).toEqual(legacyEntry);
  });

  it('legacy-entry hole control: a legacy entry IS resolvable in a run where every enabled scanner succeeded', async () => {
    const first = await runScan({
      profile: profile(SCANNERS),
      profileName: 'default',
      prev: emptyState('default'),
      ignores: () => false,
      now: NOW,
      executor: executor({ semgrep: SEMGREP_OUT }),
    });
    const fp = first.reportInput.findings[0]!.fingerprint;
    const { scanner: _attribution, ...legacyEntry } = first.nextState.findings[fp]!;
    const prev = { ...first.nextState, findings: { [fp]: legacyEntry } };

    const second = await runScan({
      profile: profile(SCANNERS),
      profileName: 'default',
      prev,
      ignores: () => false,
      now: NOW,
      // semgrep runs fine and genuinely reports nothing — the finding really is gone
      executor: executor({ semgrep: JSON.stringify({ results: [] }) }),
    });
    expect(second.scannersFailed).toHaveLength(0);
    expect(second.scannersSkipped).toHaveLength(0);
    expect(second.diff.counts.resolved).toBe(1);
    expect(second.nextState.findings[fp]).toBeUndefined();
  });

  // Carry-forward must only suppress RESOLUTION, not continuation
  // matching. Excluding carried-forward entries from the diff baseline made a re-detected
  // finding diff as "new" (false exit-1 alarm) whenever another enabled scanner was down.
  it('a carried-forward legacy entry re-detected this run is "continuing", not "new"', async () => {
    const first = await runScan({
      profile: profile(SCANNERS),
      profileName: 'default',
      prev: emptyState('default'),
      ignores: () => false,
      now: NOW,
      executor: executor({ semgrep: SEMGREP_OUT }),
    });
    const fp = first.reportInput.findings[0]!.fingerprint;
    const { scanner: _attribution, ...legacyEntry } = first.nextState.findings[fp]!;
    const prev = { ...first.nextState, findings: { [fp]: legacyEntry } };

    // gitleaks enabled but unavailable -> skipped -> allEnabledRan false -> legacy entry is
    // carried forward; semgrep still runs and re-detects the exact same finding.
    const second = await runScan({
      profile: profile(SCANNERS.replace('gitleaks: { enabled: false }', 'gitleaks: { enabled: true }')),
      profileName: 'default',
      prev,
      ignores: () => false,
      now: NOW,
      executor: executor({ semgrep: SEMGREP_OUT }),
    });
    expect(second.scannersSkipped.map((s) => s.scanner)).toContain('gitleaks');
    expect(second.diff.counts.new).toBe(0);
    expect(second.diff.counts.continuing).toBe(1);
    expect(second.diff.hasNew).toBe(false);
    expect(second.diff.counts.resolved).toBe(0);
    // re-detection refreshes the entry but keeps its original firstSeen
    expect(second.nextState.findings[fp]!.firstSeen).toBe(legacyEntry.firstSeen);
  });

  it('control: the same carried-forward entry NOT re-detected is neither resolved nor lost', async () => {
    const first = await runScan({
      profile: profile(SCANNERS),
      profileName: 'default',
      prev: emptyState('default'),
      ignores: () => false,
      now: NOW,
      executor: executor({ semgrep: SEMGREP_OUT }),
    });
    const fp = first.reportInput.findings[0]!.fingerprint;
    const { scanner: _attribution, ...legacyEntry } = first.nextState.findings[fp]!;
    const prev = { ...first.nextState, findings: { [fp]: legacyEntry } };

    const second = await runScan({
      profile: profile(SCANNERS.replace('gitleaks: { enabled: false }', 'gitleaks: { enabled: true }')),
      profileName: 'default',
      prev,
      ignores: () => false,
      now: NOW,
      // semgrep runs clean, gitleaks skipped -> entry must survive untouched, not resolve
      executor: executor({ semgrep: JSON.stringify({ results: [] }) }),
    });
    expect(second.diff.counts.resolved).toBe(0);
    expect(second.diff.resolved).toHaveLength(0);
    expect(second.nextState.findings[fp]).toEqual(legacyEntry);
  });
});

// ---------------------------------------------------------------------------------------------
// Per-scope partial failure: service×region carry-forward + check-count safety net for prowler.
// ---------------------------------------------------------------------------------------------

const PROWLER_ONLY = SCANNERS.replace('semgrep: { enabled: true }', 'semgrep: { enabled: false }').replace(
  'prowler: { enabled: false }',
  'prowler: { enabled: true }',
);

function ocsfItem(check: string, service: string, region: string, uid: string) {
  return {
    metadata: { event_code: check },
    cloud: { region },
    severity: 'High',
    status_code: 'FAIL',
    status_detail: 'misconfigured',
    finding_info: { title: check, uid: `prowler-${check}` },
    resources: [{ uid, group: { name: service } }],
  };
}

const PROWLER_RUN1 = JSON.stringify([
  ocsfItem('s3_bucket_public_access_block', 's3', 'us-east-1', 'arn:aws:s3:::fixture-bucket'),
  ocsfItem('ec2_securitygroup_open_ingress', 'ec2', 'ap-northeast-1', 'sg-0fixture'),
]);

function prowlerExecutor(result: { raw: string } & Partial<ScanExecResult>): ScanExecutor {
  return {
    async run(scanner) {
      return { scanner, ok: true, ...result };
    },
  };
}

async function prowlerBaselineRun() {
  const first = await runScan({
    profile: profile(PROWLER_ONLY),
    profileName: 'default',
    prev: emptyState('default'),
    ignores: () => false,
    now: NOW,
    executor: prowlerExecutor({ raw: PROWLER_RUN1, executedChecks: 2 }),
  });
  const s3fp = first.reportInput.findings.find((f) => f.ruleId.startsWith('s3_'))!.fingerprint;
  const ec2fp = first.reportInput.findings.find((f) => f.ruleId.startsWith('ec2_'))!.fingerprint;
  return { first, s3fp, ec2fp };
}

describe('prowler scope carry-forward and safety nets', () => {
  it('persists per-scanner executedChecks and per-finding scope into state', async () => {
    const { first, s3fp } = await prowlerBaselineRun();
    expect(first.nextState.scannerMeta?.prowler?.executedChecks).toBe(2);
    expect(first.nextState.findings[s3fp]?.scanner).toBe('prowler');
    expect(first.nextState.findings[s3fp]?.scope).toBe('s3:us-east-1');
  });

  it('carries findings in errored scopes forward while ok-scope findings still resolve', async () => {
    const { first, s3fp, ec2fp } = await prowlerBaselineRun();
    // Run 2: empty report, but the ec2/ap-northeast-1 scope errored mid-run.
    const second = await runScan({
      profile: profile(PROWLER_ONLY),
      profileName: 'default',
      prev: first.nextState,
      ignores: () => false,
      now: NOW,
      executor: prowlerExecutor({ raw: '[]', executedChecks: 2, carryForwardScopes: ['ec2:ap-northeast-1'] }),
    });
    expect(second.scannersFailed).toHaveLength(0);
    // s3 scope scanned cleanly and the finding is gone -> genuinely resolved.
    expect(second.diff.counts.resolved).toBe(1);
    expect(second.nextState.findings[s3fp]).toBeUndefined();
    // ec2 scope errored -> its finding is carried forward untouched, never falsely resolved.
    expect(second.nextState.findings[ec2fp]).toEqual(first.nextState.findings[ec2fp]);
  });

  it('fail-safe: a scope-less prior entry of a scanner with errored scopes is carried forward', async () => {
    const { first, s3fp } = await prowlerBaselineRun();
    const prev = structuredClone(first.nextState);
    delete prev.findings[s3fp]!.scope; // unattributable entry
    const second = await runScan({
      profile: profile(PROWLER_ONLY),
      profileName: 'default',
      prev,
      ignores: () => false,
      now: NOW,
      executor: prowlerExecutor({ raw: '[]', executedChecks: 2, carryForwardScopes: ['ec2:ap-northeast-1'] }),
    });
    // Absent from the report, but we cannot prove it belongs to a clean scope -> keep it.
    expect(second.nextState.findings[s3fp]).toBeDefined();
    expect(second.diff.resolved.map((f) => f.fingerprint)).not.toContain(s3fp);
  });

  it('check-count collapse (< 0.5x previous) fails the scanner and keeps the whole baseline', async () => {
    const { first, s3fp, ec2fp } = await prowlerBaselineRun();
    const inflated = structuredClone(first.nextState);
    inflated.scannerMeta = { prowler: { executedChecks: 10 } };
    const second = await runScan({
      profile: profile(PROWLER_ONLY),
      profileName: 'default',
      prev: inflated,
      ignores: () => false,
      now: NOW,
      executor: prowlerExecutor({ raw: '[]', executedChecks: 4 }),
    });
    expect(second.scannersFailed.map((s) => s.scanner)).toContain('prowler');
    expect(second.scannersFailed[0]!.reason).toContain('dropped sharply');
    expect(second.diff.resolved).toHaveLength(0);
    expect(second.nextState.findings[s3fp]).toBeDefined();
    expect(second.nextState.findings[ec2fp]).toBeDefined();
    // The collapsed count must not overwrite the trusted previous count.
    expect(second.nextState.scannerMeta?.prowler?.executedChecks).toBe(10);
  });

  it('a finding re-observed this run stays "continuing" even when its scope also errored', async () => {
    const { first, s3fp, ec2fp } = await prowlerBaselineRun();
    // Run 2: the ec2 finding is captured again AND its scope errored mid-run (the error hit
    // after the check already produced output). The fresh observation must win: the finding
    // is "continuing", never carried forward + re-diffed as "new".
    const run2 = JSON.stringify([
      ocsfItem('ec2_securitygroup_open_ingress', 'ec2', 'ap-northeast-1', 'sg-0fixture'),
    ]);
    const second = await runScan({
      profile: profile(PROWLER_ONLY),
      profileName: 'default',
      prev: first.nextState,
      ignores: () => false,
      now: NOW,
      executor: prowlerExecutor({ raw: run2, executedChecks: 2, carryForwardScopes: ['ec2:ap-northeast-1'] }),
    });
    expect(second.diff.counts.new).toBe(0);
    expect(second.diff.hasNew).toBe(false);
    expect(second.diff.counts.continuing).toBe(1);
    expect(second.nextState.findings[ec2fp]?.firstSeen).toBe(first.nextState.findings[ec2fp]!.firstSeen);
    // s3's scope is clean and its finding is gone -> genuinely resolved.
    expect(second.diff.counts.resolved).toBe(1);
    expect(second.nextState.findings[s3fp]).toBeUndefined();
  });

  it('an empty run reporting executedChecks 0 trips the check-count net and keeps the baseline', async () => {
    const { first, s3fp, ec2fp } = await prowlerBaselineRun();
    // Runner contract: exit 0 with no OCSF report => ok with raw '' and executedChecks 0,
    // so the drop net (0 < 2 * 0.5) must fail the scanner instead of mass-resolving findings.
    const second = await runScan({
      profile: profile(PROWLER_ONLY),
      profileName: 'default',
      prev: first.nextState,
      ignores: () => false,
      now: NOW,
      executor: prowlerExecutor({ raw: '', executedChecks: 0 }),
    });
    expect(second.scannersFailed.map((s) => s.scanner)).toContain('prowler');
    expect(second.scannersFailed[0]!.reason).toContain('dropped sharply');
    expect(second.diff.resolved).toHaveLength(0);
    expect(second.nextState.findings[s3fp]).toBeDefined();
    expect(second.nextState.findings[ec2fp]).toBeDefined();
  });

  it('an empty run with no previous check count still fails safe when a baseline exists', async () => {
    const { first, s3fp, ec2fp } = await prowlerBaselineRun();
    // Legacy state: findings exist but scannerMeta was never recorded, so the drop-ratio
    // net has nothing to compare against. The empty run must fail on its own evidence instead
    // of mass-"resolving" the baseline.
    const prev = structuredClone(first.nextState);
    delete prev.scannerMeta;
    const second = await runScan({
      profile: profile(PROWLER_ONLY),
      profileName: 'default',
      prev,
      ignores: () => false,
      now: NOW,
      executor: prowlerExecutor({ raw: '', executedChecks: 0 }),
    });
    expect(second.scannersFailed.map((s) => s.scanner)).toContain('prowler');
    expect(second.scannersFailed[0]!.reason).toContain('keeping the whole baseline');
    expect(second.diff.resolved).toHaveLength(0);
    expect(second.nextState.findings[s3fp]).toBeDefined();
    expect(second.nextState.findings[ec2fp]).toBeDefined();
    // The empty run's count must not become the next run's trusted baseline either.
    expect(second.nextState.scannerMeta?.prowler).toBeUndefined();
  });

  it('a first-ever empty run (no baseline, no meta) stays ok — there is nothing to lose', async () => {
    const res = await runScan({
      profile: profile(PROWLER_ONLY),
      profileName: 'default',
      prev: emptyState('default'),
      ignores: () => false,
      now: NOW,
      executor: prowlerExecutor({ raw: '', executedChecks: 0 }),
    });
    expect(res.scannersFailed).toHaveLength(0);
    expect(res.scannersRun).toContain('prowler');
    expect(res.nextState.scannerMeta?.prowler?.executedChecks).toBe(0);
  });

  it('missed scopes are reported: an un-inspected (AccessDenied) scope surfaces in report.json and report.md', async () => {
    const { first } = await prowlerBaselineRun();
    // Run 2 completes normally within the safety-net threshold, but ec2/ap-northeast-1 could
    // not be inspected (e.g. AccessDenied mid-run). The report must say so — count and range.
    const second = await runScan({
      profile: profile(PROWLER_ONLY),
      profileName: 'default',
      prev: first.nextState,
      ignores: () => false,
      now: NOW,
      executor: prowlerExecutor({ raw: '[]', executedChecks: 2, carryForwardScopes: ['ec2:ap-northeast-1'] }),
    });
    // the run did NOT fail — it is a "normal" completion that still left a scope un-inspected.
    expect(second.scannersFailed).toHaveLength(0);
    // report.json is JSON.stringify(reportInput): the range list and its count must be present.
    expect(second.reportInput.uninspectedScopes).toEqual([
      { scanner: 'prowler', scope: 'ec2:ap-northeast-1' },
    ]);
    const json = JSON.parse(JSON.stringify(second.reportInput)) as typeof second.reportInput;
    expect(json.uninspectedScopes).toHaveLength(1);
    // report.md summary surfaces "検査できなかった範囲: N 件（service:region を列挙）".
    const md = renderMarkdown(second.reportInput);
    expect(md).toContain('検査できなかった範囲');
    expect(md).toMatch(/Uninspected scopes: 1 件/);
    expect(md).toContain('ec2:ap-northeast-1');
  });

  it('missed scopes are reported: a run with nothing missed reports an empty list / 0 件', async () => {
    const { first } = await prowlerBaselineRun();
    // Run 2: every scope inspected cleanly, no carry-forward. The list must be empty (present),
    // and the summary must read 0 件 rather than omitting the line.
    const second = await runScan({
      profile: profile(PROWLER_ONLY),
      profileName: 'default',
      prev: first.nextState,
      ignores: () => false,
      now: NOW,
      executor: prowlerExecutor({ raw: PROWLER_RUN1, executedChecks: 2 }),
    });
    expect(second.reportInput.uninspectedScopes).toEqual([]);
    expect(JSON.stringify(second.reportInput)).toContain('"uninspectedScopes":[]');
    const md = renderMarkdown(second.reportInput);
    expect(md).toMatch(/Uninspected scopes: 0 件/);
  });
});

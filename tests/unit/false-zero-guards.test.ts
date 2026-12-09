// tier: A — verifies the empty-scan ("false zero") guard: gitleaks identity, scannability,
// preflight and report guards, and resolution suppression.
// Four verified behaviors:
//   V1 (5): gitleaks identity is sha256(secret value) with Secret→Match→RuleID:File fallback;
//       the native Fingerprint (commit SHA + line, clone-shape dependent) is NEVER an input,
//       and neither the secret nor any stableId field is serialized on the Finding.
//   V2 (6): a target with nothing a scanner could open (empty dir, only empty subdirs, only
//       .git plumbing, dangling symlink, FIFO-only) FAILS — failedReason, never a clean 0 —
//       while a real file passes (no over-blocking).
//   V3 (4): gitleaks preflight/report guards — no .git, unresolvable gitdir, and the false-zero
//       signature (findings exit + empty/whitespace report) all FAIL; clean exit + [] stays ok.
//   V4 (3): resolution suppression — diffFindings' resolvable predicate gates resolved ONLY
//       (re-detected is always continuing); a FAILED scanner carries its baseline forward;
//       legacy (no-scanner) entries resolve only when every enabled scanner ran.
import { describe, it, expect } from 'vitest';
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync, chmodSync, symlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { parseConfig, getProfile, type Profile } from '../../src/config/schema.js';
import { realExecutor } from '../../src/core/exec.js';
import { parse as parseGitleaks } from '../../src/adapters/gitleaks.js';
import { computeFingerprint } from '../../src/core/fingerprint.js';
import { diffFindings } from '../../src/core/diff.js';
import { runScan, type ScanExecutor, type ScanExecResult, type ScannerId } from '../../src/core/pipeline.js';
import type { Finding } from '../../src/core/finding.js';
import type { ScanState, StateEntry } from '../../src/core/state.js';

const ALL_SCANNERS = [
  'semgrep', 'gitleaks', 'trivy_fs', 'npm_audit', 'zizmor', 'checkov', 'trivy_config',
  'osv_scanner',
  'install_guard',
  'terraformer', 'prowler', 'zap', 'nuclei', 'strix', 'hexstrike',
] as const;

function makeProfile(enabled: Record<string, boolean>): Profile {
  const lines = ALL_SCANNERS.map((s) => `      ${s}: { enabled: ${enabled[s] ? 'true' : 'false'} }`).join('\n');
  const yaml = `version: 1\nprofiles:\n  default:\n    scanners:\n${lines}\n`;
  const res = parseConfig(yaml);
  if (!res.ok) throw new Error(res.errors.join('; '));
  return getProfile(res.config!, 'default')!;
}

function shimDir(name: string, script: string): string {
  const dir = mkdtempSync(join(tmpdir(), 'secscan-fzguard-shim-'));
  const bin = join(dir, name);
  writeFileSync(bin, script);
  chmodSync(bin, 0o755);
  return dir;
}

// gitleaks fake: writes `reportJson` to the --report-path file, then exits `code`.
function gitleaksShim(reportJson: string, code: number): string {
  return (
    '#!/bin/sh\n' +
    'while [ $# -gt 0 ]; do\n' +
    '  if [ "$1" = "--report-path" ]; then shift; printf \'%s\' \'' + reportJson + '\' > "$1"; fi\n' +
    '  shift\n' +
    'done\n' +
    'exit ' + code + '\n'
  );
}

// Always-clean semgrep: if a scannability guard failed to fire, this would turn the case into
// a false ok; if the guard over-blocked, the control case would turn into a false FAIL.
const SEMGREP_CLEAN_SHIM = '#!/bin/sh\nprintf \'[]\'\nexit 0\n';

function envWith(shim: string): NodeJS.ProcessEnv {
  return { PATH: `${shim}:/usr/bin:/bin` };
}

// ---------------------------------------------------------------------------------------------
describe('V1: gitleaks fingerprints are clone-shape independent (identity = secret value)', () => {
  const leak = (over: Record<string, unknown>) =>
    JSON.stringify([
      { RuleID: 'generic-api-key', Description: 'Generic API Key', File: 'lib/auth.py', StartLine: 3,
        Secret: 'sk_live_iv5sample000000001', Match: 'sk_live_iv5sample000000001',
        Fingerprint: '0123abcd:lib/auth.py:generic-api-key:3', ...over },
    ]);

  it('A1: fingerprint is exactly computeFingerprint over sha256(secret) — not derived from Fingerprint', () => {
    const stableId =
      'gitleaks:secret-sha256:' + createHash('sha256').update('sk_live_iv5sample000000001').digest('hex').slice(0, 32);
    const expected = computeFingerprint({ scanner: 'gitleaks', ruleId: 'generic-api-key', path: 'lib/auth.py', stableId });
    expect(parseGitleaks(leak({}))[0]!.fingerprint).toBe(expected);
  });

  it('A2: shallow-clone shape change (different commit SHA + line in Fingerprint) keeps the fingerprint identical', () => {
    // A shallow clone re-attributes findings to a graft commit, so the native Fingerprint
    // changes while the secret does not.
    const full = parseGitleaks(leak({ Fingerprint: 'abc1234f:lib/auth.py:generic-api-key:3', StartLine: 3 }));
    const shallow = parseGitleaks(leak({ Fingerprint: 'graft0000:lib/auth.py:generic-api-key:841', StartLine: 841 }));
    expect(full[0]!.fingerprint).toBe(shallow[0]!.fingerprint);
  });

  it('A3: a different secret value is a different identity', () => {
    const a = parseGitleaks(leak({}));
    const b = parseGitleaks(leak({ Secret: 'sk_live_iv5other0000000002', Match: 'sk_live_iv5other0000000002' }));
    expect(a[0]!.fingerprint).not.toBe(b[0]!.fingerprint);
  });

  it('A4: fallback chain is Secret→Match→RuleID:File and never reaches the native Fingerprint', () => {
    // Secret empty → Match is the basis; differing Fingerprints must not matter.
    const m1 = parseGitleaks(leak({ Secret: '', Match: 'xoxb-fallback-token', Fingerprint: 'aaaa:1', StartLine: 1 }));
    const m2 = parseGitleaks(leak({ Secret: '', Match: 'xoxb-fallback-token', Fingerprint: 'bbbb:99', StartLine: 99 }));
    expect(m1[0]!.fingerprint).toBe(m2[0]!.fingerprint);
    // Secret AND Match empty → RuleID:File is the basis; still Fingerprint-independent,
    // and a different File is then a distinct identity.
    const r1 = parseGitleaks(leak({ Secret: '', Match: '', Fingerprint: 'cccc:1', StartLine: 1 }));
    const r2 = parseGitleaks(leak({ Secret: '', Match: '', Fingerprint: 'dddd:50', StartLine: 50 }));
    expect(r1[0]!.fingerprint).toBe(r2[0]!.fingerprint);
    const stableId =
      'gitleaks:secret-sha256:' + createHash('sha256').update('generic-api-key:lib/auth.py').digest('hex').slice(0, 32);
    expect(r1[0]!.fingerprint).toBe(
      computeFingerprint({ scanner: 'gitleaks', ruleId: 'generic-api-key', path: 'lib/auth.py', stableId }));
    expect(r1[0]!.fingerprint).not.toBe(parseGitleaks(leak({ Secret: '', Match: '', File: 'lib/other.py' }))[0]!.fingerprint);
  });

  it('A5: neither the raw secret nor any stableId field is serialized on the Finding (ADR-0006)', () => {
    const finding = parseGitleaks(leak({}))[0]!;
    const json = JSON.stringify(finding);
    expect(json).not.toContain('sk_live_iv5sample000000001');
    // The secret-derived stableId feeds the fingerprint hash only; it must not be a field.
    expect('stableId' in (finding as unknown as Record<string, unknown>)).toBe(false);
    expect(json).not.toContain('stableId');
  });
});

// ---------------------------------------------------------------------------------------------
describe('V2: a scan that could open nothing is FAILED — never a clean 0-findings result', () => {
  async function runSemgrepOn(build: (repoDir: string) => void): Promise<ScanExecResult> {
    const shim = shimDir('semgrep', SEMGREP_CLEAN_SHIM);
    const repoDir = mkdtempSync(join(tmpdir(), 'secscan-fzguard-'));
    try {
      build(repoDir);
      return await realExecutor(repoDir, envWith(shim)).run('semgrep', makeProfile({ semgrep: true }));
    } finally {
      rmSync(shim, { recursive: true, force: true });
      rmSync(repoDir, { recursive: true, force: true });
    }
  }
  function expectFailed(res: ScanExecResult) {
    expect(res.ok).toBe(false);
    expect(res.skippedReason).toBeUndefined();
    expect(res.failedReason ?? '').toMatch(/empty|no scannable files/i);
  }

  it('B1: completely empty target dir => FAILED', async () => {
    expectFailed(await runSemgrepOn(() => {}));
  });

  it('B2: only empty subdirectories => FAILED', async () => {
    expectFailed(await runSemgrepOn((d) => {
      mkdirSync(join(d, 'a'));
      mkdirSync(join(d, 'b', 'c'), { recursive: true });
    }));
  });

  it('B3: only .git plumbing => FAILED (git metadata is not scannable content)', async () => {
    expectFailed(await runSemgrepOn((d) => {
      mkdirSync(join(d, '.git', 'refs'), { recursive: true });
      writeFileSync(join(d, '.git', 'HEAD'), 'ref: refs/heads/main\n');
    }));
  });

  it('B4: only a dangling symlink => FAILED', async () => {
    expectFailed(await runSemgrepOn((d) => symlinkSync(join(d, 'gone'), join(d, 'dead'))));
  });

  it('B5: only a FIFO (non-regular file) => FAILED', async () => {
    expectFailed(await runSemgrepOn((d) => execFileSync('mkfifo', [join(d, 'pipe')])));
  });

  it('B6: CONTROL — one real file (even nested) is scannable, guard does not over-block', async () => {
    const res = await runSemgrepOn((d) => {
      mkdirSync(join(d, 'deep', 'er'), { recursive: true });
      writeFileSync(join(d, 'deep', 'er', 'main.go'), 'package main\n');
    });
    expect(res.ok).toBe(true);
    expect(res.failedReason).toBeUndefined();
  });
});

// ---------------------------------------------------------------------------------------------
describe('V3: gitleaks preflight + empty-report guards (the false-zero signature)', () => {
  async function runGitleaks(report: string, code: number, build: (repoDir: string) => void): Promise<ScanExecResult> {
    const shim = shimDir('gitleaks', gitleaksShim(report, code));
    const repoDir = mkdtempSync(join(tmpdir(), 'secscan-fzguard-gl-'));
    try {
      writeFileSync(join(repoDir, 'app.py'), 'x = 1\n'); // scannable — isolates the git/report guards
      build(repoDir);
      return await realExecutor(repoDir, envWith(shim)).run('gitleaks', makeProfile({ gitleaks: true }));
    } finally {
      rmSync(shim, { recursive: true, force: true });
      rmSync(repoDir, { recursive: true, force: true });
    }
  }
  const realReport = '[{"RuleID":"aws","Secret":"AKIAIV5CTRL","File":"a","StartLine":1,"Fingerprint":"f"}]';

  it('C1: no .git at all => FAILED before gitleaks can manufacture a zero', async () => {
    const res = await runGitleaks(realReport, 1, () => {});
    expect(res.ok).toBe(false);
    expect(res.skippedReason).toBeUndefined();
    expect(res.failedReason ?? '').toMatch(/not a git repository/i);
  });

  it('C2: .git gitfile pointing at a nonexistent worktree gitdir => FAILED (the compose-mount shape)', async () => {
    const res = await runGitleaks('[]', 1, (d) =>
      writeFileSync(join(d, '.git'), 'gitdir: /nonexistent/repos/x.git/worktrees/y\n'));
    expect(res.ok).toBe(false);
    expect(res.skippedReason).toBeUndefined();
    expect(res.failedReason ?? '').toMatch(/gitdir|does not exist/i);
  });

  it('C3: findings exit (1) with an empty/whitespace report => FAILED, never "0 findings"', async () => {
    const empty = await runGitleaks('[]', 1, (d) => mkdirSync(join(d, '.git')));
    expect(empty.ok).toBe(false);
    expect(empty.failedReason ?? '').toMatch(/report is empty/i);
    const padded = await runGitleaks('[   ]', 1, (d) => mkdirSync(join(d, '.git')));
    expect(padded.ok).toBe(false);
    expect(padded.failedReason ?? '').toMatch(/report is empty/i);
  });

  it('C4: CONTROL — clean exit (0) with [] is a legitimate 0-findings run, and a real report is kept', async () => {
    const clean = await runGitleaks('[]', 0, (d) => mkdirSync(join(d, '.git')));
    expect(clean.ok).toBe(true);
    expect(clean.failedReason).toBeUndefined();
    expect(clean.raw).toBe('[]');
    const withFinding = await runGitleaks(realReport, 1, (d) => mkdirSync(join(d, '.git')));
    expect(withFinding.ok).toBe(true);
    expect(withFinding.raw).toBe(realReport);
  });
});

// ---------------------------------------------------------------------------------------------
describe('V4: resolution suppression — resolvable predicate + runScan carry-forward', () => {
  const now = new Date('2026-11-05T00:00:00.000Z');
  const mkFinding = (fp: string): Finding => ({
    fingerprint: fp, scanner: 'gitleaks', ruleId: 'r', title: 't', severity: 'high',
    priority: 0, location: {}, kev: false, message: 'm', raw: {},
  });
  const prevWith = (findings: Record<string, StateEntry>): ScanState => ({
    version: 1, profile: 'default', generatedAt: new Date(0).toISOString(), findings,
    spend: { totalUsd: 0, entries: [] },
  });
  const entry = (scanner?: string): StateEntry => ({
    firstSeen: '2020-01-01T00:00:00.000Z', lastSeen: '2020-01-01T00:00:00.000Z', severity: 'high',
    ...(scanner !== undefined ? { scanner } : {}),
  });
  function stubExecutor(results: Partial<Record<string, ScanExecResult>>): ScanExecutor {
    return {
      async run(scanner: ScannerId): Promise<ScanExecResult> {
        return results[scanner] ?? { scanner, ok: false, skippedReason: 'no stub wired' };
      },
    };
  }
  const ignores = () => false;

  it('D1: the predicate gates RESOLUTION only — absent entries obey it, re-detected stay continuing', () => {
    const prev = prevWith({ fpA: entry('gitleaks') });
    // absent + predicate false => carried, not resolved; predicate true => resolved
    expect(diffFindings([], prev, () => false, now, () => false).resolved).toHaveLength(0);
    expect(diffFindings([], prev, () => false, now, () => true).resolved).toHaveLength(1);
    // re-detected + predicate false => continuing (never "new"), still not resolved
    const redetected = diffFindings([mkFinding('fpA')], prev, () => false, now, () => false);
    expect(redetected.findings[0]!.diffState).toBe('continuing');
    expect(redetected.counts.new).toBe(0);
    expect(redetected.resolved).toHaveLength(0);
  });

  it('D2: a FAILED scanner resolves nothing — its baseline is carried forward intact', async () => {
    const prev = prevWith({ fpG: entry('gitleaks') });
    const res = await runScan({
      profile: makeProfile({ gitleaks: true }), profileName: 'default', prev, ignores, now,
      executor: stubExecutor({ gitleaks: { scanner: 'gitleaks', ok: false, failedReason: 'exit 2' } }),
    });
    expect(res.scannersFailed).toHaveLength(1);
    expect(res.diff.resolved).toHaveLength(0);
    expect(res.diff.counts.resolved).toBe(0);
    expect(res.nextState.findings.fpG).toBeDefined();
  });

  it('D3: legacy (no-scanner) entries resolve only when every enabled scanner ran', async () => {
    const allRan = await runScan({
      profile: makeProfile({ gitleaks: true }), profileName: 'default',
      prev: prevWith({ legacy: entry() }), ignores, now,
      executor: stubExecutor({ gitleaks: { scanner: 'gitleaks', ok: true, raw: '[]' } }),
    });
    expect(allRan.diff.resolved.map((r) => r.fingerprint)).toContain('legacy');
    expect(allRan.nextState.findings.legacy).toBeUndefined();

    const notAllRan = await runScan({
      profile: makeProfile({ gitleaks: true, semgrep: true }), profileName: 'default',
      prev: prevWith({ legacy: entry() }), ignores, now,
      executor: stubExecutor({
        gitleaks: { scanner: 'gitleaks', ok: true, raw: '[]' },
        semgrep: { scanner: 'semgrep', ok: false, failedReason: 'exit 2' },
      }),
    });
    expect(notAllRan.scannersFailed).toHaveLength(1);
    expect(notAllRan.diff.resolved).toHaveLength(0);
    expect(notAllRan.nextState.findings.legacy).toBeDefined();
  });
});

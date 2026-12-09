// tier: A — the empty-scan ("false zero") guard. Four guaranteed behaviors are asserted
// directly against the source:
//   1. gitleaks fingerprints are clone-shape independent — identity is sha256(secret value),
//      with a Secret→Match→RuleID:File fallback that NEVER uses the native Fingerprint.
//   2. realExecutor FAILS (not clean / not skip) when a path-kind target has nothing a scanner
//      could open (empty dir, only-empty-subdirs, only .git plumbing, dangling symlink,
//      symlink-to-empty-dir) and passes on a real file / resolvable file symlink.
//   3. gitleaks preflight + report guards: no .git / unresolvable gitdir / findings-exit with an
//      empty-or-whitespace report => FAILED; resolvable gitdir and a real report => ok.
//   4. diffFindings' `resolvable` predicate and runScan's carry-forward only suppress RESOLUTION
//      (a failed scanner never resolves its baseline; a re-detected finding is always continuing,
//      never new; legacy entries resolve only when every enabled scanner ran).
import { describe, it, expect } from 'vitest';
import { createHash } from 'node:crypto';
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

// Build a profile enabling exactly the named scanners. realExecutor runs whichever id it is
// handed regardless of the flag, but the pipeline only iterates enabled ones.
function makeProfile(enabled: Record<string, boolean>): Profile {
  const lines = ALL_SCANNERS.map((s) => `      ${s}: { enabled: ${enabled[s] ? 'true' : 'false'} }`).join('\n');
  const yaml = `version: 1\nprofiles:\n  default:\n    scanners:\n${lines}\n`;
  const res = parseConfig(yaml);
  if (!res.ok) throw new Error(res.errors.join('; '));
  return getProfile(res.config!, 'default')!;
}

// Write an executable fake binary `name` into a fresh dir; return the dir (for PATH).
function shimDir(name: string, script: string): string {
  const dir = mkdtempSync(join(tmpdir(), 'secscan-rig-shim-'));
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

// A semgrep fake that always reports "clean" if ever spawned — so a scannability guard that
// FAILED to fire would be caught as a false ok, and a guard that over-blocks would be caught
// as a false FAIL.
const SEMGREP_CLEAN_SHIM = '#!/bin/sh\nprintf \'[]\'\nexit 0\n';

function envWith(shim: string): NodeJS.ProcessEnv {
  return { PATH: `${shim}:/usr/bin:/bin` };
}

// ---------------------------------------------------------------------------------------------
describe('RIG-1: gitleaks fingerprint identity = sha256(secret), never the native Fingerprint', () => {
  const leak = (over: Record<string, unknown>) =>
    JSON.stringify([
      { RuleID: 'aws-access-key', Description: 'AWS Access Key', File: 'src/config.js', StartLine: 1,
        Secret: 'AKIAIOSFODNN7EXAMPLE', Match: 'AKIAIOSFODNN7EXAMPLE', Fingerprint: 'deadbeef:src/config.js:aws:1', ...over },
    ]);

  it('fingerprint equals computeFingerprint over the sha256-of-secret stableId (exact identity)', () => {
    const expectedStableId =
      'gitleaks:secret-sha256:' + createHash('sha256').update('AKIAIOSFODNN7EXAMPLE').digest('hex').slice(0, 32);
    const expectedFp = computeFingerprint({ scanner: 'gitleaks', ruleId: 'aws-access-key', path: 'src/config.js', stableId: expectedStableId });
    expect(parseGitleaks(leak({}))[0]!.fingerprint).toBe(expectedFp);
  });

  it('same secret with a DIFFERENT native Fingerprint + line yields the SAME fingerprint', () => {
    const a = parseGitleaks(leak({ Fingerprint: 'aaaa:src/config.js:aws:12', StartLine: 12 }));
    const b = parseGitleaks(leak({ Fingerprint: 'bbbb:src/config.js:aws:9000', StartLine: 9000 }));
    expect(a[0]!.fingerprint).toBe(b[0]!.fingerprint);
  });

  it('a different secret value yields a different fingerprint', () => {
    const a = parseGitleaks(leak({}));
    const b = parseGitleaks(leak({ Secret: 'AKIADIFFERENTVALUE99', Match: 'AKIADIFFERENTVALUE99' }));
    expect(a[0]!.fingerprint).not.toBe(b[0]!.fingerprint);
  });

  it('empty Secret falls back to Match — not the native Fingerprint (differing Fingerprint stays equal)', () => {
    const a = parseGitleaks(leak({ Secret: '', Match: 'ghp_sametoken', Fingerprint: 'xxxx:1', StartLine: 1 }));
    const b = parseGitleaks(leak({ Secret: '', Match: 'ghp_sametoken', Fingerprint: 'yyyy:77', StartLine: 77 }));
    expect(a[0]!.fingerprint).toBe(b[0]!.fingerprint);
    // And the basis really was Match, not the native Fingerprint:
    const expectedStableId =
      'gitleaks:secret-sha256:' + createHash('sha256').update('ghp_sametoken').digest('hex').slice(0, 32);
    const expectedFp = computeFingerprint({ scanner: 'aws-access-key'.replace('aws-access-key', 'gitleaks'), ruleId: 'aws-access-key', path: 'src/config.js', stableId: expectedStableId });
    expect(a[0]!.fingerprint).toBe(expectedFp);
  });

  it('empty Secret AND empty Match falls back to RuleID:File — still independent of Fingerprint', () => {
    const a = parseGitleaks(leak({ Secret: '', Match: '', Fingerprint: 'pppp:1', StartLine: 1 }));
    const b = parseGitleaks(leak({ Secret: '', Match: '', Fingerprint: 'qqqq:5', StartLine: 5 }));
    expect(a[0]!.fingerprint).toBe(b[0]!.fingerprint);
    const expectedStableId =
      'gitleaks:secret-sha256:' + createHash('sha256').update('aws-access-key:src/config.js').digest('hex').slice(0, 32);
    const expectedFp = computeFingerprint({ scanner: 'gitleaks', ruleId: 'aws-access-key', path: 'src/config.js', stableId: expectedStableId });
    expect(a[0]!.fingerprint).toBe(expectedFp);
    // A different file under the same empty-Secret/empty-Match fallback is a distinct identity:
    const other = parseGitleaks(leak({ Secret: '', Match: '', File: 'src/other.js' }));
    expect(a[0]!.fingerprint).not.toBe(other[0]!.fingerprint);
  });

  it('the raw secret value is never serialized into the finding', () => {
    expect(JSON.stringify(parseGitleaks(leak({})))).not.toContain('AKIAIOSFODNN7EXAMPLE');
  });
});

// ---------------------------------------------------------------------------------------------
describe('RIG-2: a path-kind scanner with nothing scannable FAILS (never a clean 0-findings run)', () => {
  // Each case asserts ok===false AND failedReason (not skippedReason) AND a reason naming "empty"
  // or "no scannable files". The semgrep shim would print a clean report if the guard let it run.
  async function expectEmptyFail(build: (repoDir: string) => void) {
    const shim = shimDir('semgrep', SEMGREP_CLEAN_SHIM);
    const repoDir = mkdtempSync(join(tmpdir(), 'secscan-rig-'));
    try {
      build(repoDir);
      const res = await realExecutor(repoDir, envWith(shim)).run('semgrep', makeProfile({ semgrep: true }));
      expect(res.ok).toBe(false);
      expect(res.skippedReason).toBeUndefined();
      expect(res.failedReason ?? '').toMatch(/empty|no scannable files/i);
    } finally {
      rmSync(shim, { recursive: true, force: true });
      rmSync(repoDir, { recursive: true, force: true });
    }
  }

  it('a completely empty target dir', async () => {
    await expectEmptyFail(() => {});
  });

  it('a target made of ONLY empty subdirectories', async () => {
    await expectEmptyFail((d) => {
      mkdirSync(join(d, 'sub1'));
      mkdirSync(join(d, 'sub2', 'deep'), { recursive: true });
    });
  });

  it('a target reduced to ONLY .git plumbing', async () => {
    await expectEmptyFail((d) => {
      mkdirSync(join(d, '.git'));
      writeFileSync(join(d, '.git', 'HEAD'), 'ref: refs/heads/main\n');
    });
  });

  it('a target whose only entry is a dangling symlink', async () => {
    await expectEmptyFail((d) => symlinkSync(join(d, 'does-not-exist'), join(d, 'dead')));
  });

  it('a target whose only entry is a symlink to an empty directory', async () => {
    await expectEmptyFail((d) => {
      mkdirSync(join(d, 'empty'));
      symlinkSync(join(d, 'empty'), join(d, 'link'));
    });
  });

  it('CONTROL: a real file in a subdirectory is scannable (guard does not over-block)', async () => {
    const shim = shimDir('semgrep', SEMGREP_CLEAN_SHIM);
    const repoDir = mkdtempSync(join(tmpdir(), 'secscan-rig-ok-'));
    try {
      mkdirSync(join(repoDir, 'src'));
      writeFileSync(join(repoDir, 'src', 'app.js'), 'const x = 1;\n');
      const res = await realExecutor(repoDir, envWith(shim)).run('semgrep', makeProfile({ semgrep: true }));
      expect(res.ok).toBe(true);
      expect(res.failedReason).toBeUndefined();
    } finally {
      rmSync(shim, { recursive: true, force: true });
      rmSync(repoDir, { recursive: true, force: true });
    }
  });

  it('CONTROL: a symlink whose target is an actual FILE counts as scannable', async () => {
    const shim = shimDir('semgrep', SEMGREP_CLEAN_SHIM);
    const external = mkdtempSync(join(tmpdir(), 'secscan-rig-ext-'));
    const repoDir = mkdtempSync(join(tmpdir(), 'secscan-rig-link-'));
    try {
      const realFile = join(external, 'real.js');
      writeFileSync(realFile, 'const y = 2;\n');
      symlinkSync(realFile, join(repoDir, 'link.js')); // only entry is a link-to-file
      const res = await realExecutor(repoDir, envWith(shim)).run('semgrep', makeProfile({ semgrep: true }));
      expect(res.ok).toBe(true);
      expect(res.failedReason).toBeUndefined();
    } finally {
      rmSync(shim, { recursive: true, force: true });
      rmSync(external, { recursive: true, force: true });
      rmSync(repoDir, { recursive: true, force: true });
    }
  });
});

// ---------------------------------------------------------------------------------------------
describe('RIG-3: gitleaks preflight + empty-report guards', () => {
  async function runGitleaks(report: string, code: number, build: (repoDir: string) => void): Promise<ScanExecResult> {
    const shim = shimDir('gitleaks', gitleaksShim(report, code));
    const repoDir = mkdtempSync(join(tmpdir(), 'secscan-rig-gl-'));
    try {
      writeFileSync(join(repoDir, 'app.js'), 'x\n'); // scannable, so the empty-guard is not what trips
      build(repoDir);
      return await realExecutor(repoDir, envWith(shim)).run('gitleaks', makeProfile({ gitleaks: true }));
    } finally {
      rmSync(shim, { recursive: true, force: true });
      rmSync(repoDir, { recursive: true, force: true });
    }
  }
  const realReport = '[{"RuleID":"aws","Secret":"AKIAZZZZ","File":"a","StartLine":1,"Fingerprint":"f"}]';

  it('no .git => FAILED (not a git repository), before the scan can manufacture a zero', async () => {
    const res = await runGitleaks(realReport, 1, () => {}); // shim WOULD emit a finding if spawned
    expect(res.ok).toBe(false);
    expect(res.skippedReason).toBeUndefined();
    expect(res.failedReason ?? '').toMatch(/not a git repository/i);
  });

  it('a .git gitfile whose gitdir resolves nowhere => FAILED', async () => {
    const res = await runGitleaks('[]', 1, (d) =>
      writeFileSync(join(d, '.git'), 'gitdir: /nonexistent/repo/.git/worktrees/x\n'));
    expect(res.ok).toBe(false);
    expect(res.skippedReason).toBeUndefined();
    expect(res.failedReason ?? '').toMatch(/gitdir|does not exist/i);
  });

  it('findings exit (1) with an empty [] report => FAILED (contradiction, not "0 findings")', async () => {
    const res = await runGitleaks('[]', 1, (d) => mkdirSync(join(d, '.git')));
    expect(res.ok).toBe(false);
    expect(res.skippedReason).toBeUndefined();
    expect(res.failedReason ?? '').toMatch(/report is empty/i);
  });

  it('findings exit (1) with a WHITESPACE-variant [ ] report => still FAILED', async () => {
    const res = await runGitleaks('[ ]', 1, (d) => mkdirSync(join(d, '.git')));
    expect(res.ok).toBe(false);
    expect(res.failedReason ?? '').toMatch(/report is empty/i);
  });

  it('CONTROL: resolvable gitdir + a real report => ok (preflight passes, finding kept)', async () => {
    const shim = shimDir('gitleaks', gitleaksShim(realReport, 1));
    const repoDir = mkdtempSync(join(tmpdir(), 'secscan-rig-glok-'));
    try {
      writeFileSync(join(repoDir, 'app.js'), 'x\n');
      const gitdirTarget = join(repoDir, 'realgitdir');
      mkdirSync(gitdirTarget);
      writeFileSync(join(repoDir, '.git'), `gitdir: ${gitdirTarget}\n`);
      const res = await realExecutor(repoDir, envWith(shim)).run('gitleaks', makeProfile({ gitleaks: true }));
      expect(res.ok).toBe(true);
      expect(res.failedReason).toBeUndefined();
      expect(res.raw).toBe(realReport);
    } finally {
      rmSync(shim, { recursive: true, force: true });
      rmSync(repoDir, { recursive: true, force: true });
    }
  });

  it('CONTROL: clean exit (0) with a [] report => ok, 0 findings (legit, not a failure)', async () => {
    const res = await runGitleaks('[]', 0, (d) => mkdirSync(join(d, '.git')));
    expect(res.ok).toBe(true);
    expect(res.failedReason).toBeUndefined();
    expect(res.raw).toBe('[]');
  });
});

// ---------------------------------------------------------------------------------------------
describe('RIG-4: resolution-suppression — diffFindings predicate + runScan carry-forward', () => {
  const now = new Date('2026-11-04T00:00:00.000Z');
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

  it('an absent prior entry resolves ONLY when the predicate allows it', () => {
    const prev = prevWith({ fpA: entry('gitleaks') });
    expect(diffFindings([], prev, () => false, now, () => false).resolved).toHaveLength(0);
    expect(diffFindings([], prev, () => false, now, () => true).resolved).toHaveLength(1);
  });

  it('a re-detected prior entry is "continuing" even when the predicate forbids resolution (never "new")', () => {
    const prev = prevWith({ fpA: entry('gitleaks') });
    const res = diffFindings([mkFinding('fpA')], prev, () => false, now, () => false);
    expect(res.findings[0]!.diffState).toBe('continuing');
    expect(res.counts.new).toBe(0);
    expect(res.resolved).toHaveLength(0);
  });

  it('the default predicate (omitted) preserves the old behavior — absent entries resolve', () => {
    const prev = prevWith({ fpA: entry('gitleaks') });
    expect(diffFindings([], prev, () => false, now).resolved).toHaveLength(1);
  });

  function stubExecutor(results: Partial<Record<string, ScanExecResult>>): ScanExecutor {
    return {
      async run(scanner: ScannerId): Promise<ScanExecResult> {
        return results[scanner] ?? { scanner, ok: false, skippedReason: 'no stub wired' };
      },
    };
  }
  const ignores = () => false;

  it('a FAILED scanner resolves nothing and carries its whole baseline forward', async () => {
    const prev = prevWith({ fpG: entry('gitleaks') });
    const res = await runScan({
      profile: makeProfile({ gitleaks: true }), profileName: 'default', prev, ignores, now,
      executor: stubExecutor({ gitleaks: { scanner: 'gitleaks', ok: false, failedReason: 'boom' } }),
    });
    expect(res.scannersFailed).toHaveLength(1);
    expect(res.diff.resolved).toHaveLength(0);
    expect(res.diff.counts.resolved).toBe(0);
    expect(res.nextState.findings.fpG).toBeDefined(); // carried forward, not dropped
  });

  it('a legacy (no-scanner) entry resolves ONLY when every enabled scanner ran', async () => {
    // all-ran: single enabled scanner ran clean => legacy entry may resolve
    const allRan = await runScan({
      profile: makeProfile({ gitleaks: true }), profileName: 'default', prev: prevWith({ legacy: entry() }),
      ignores, now,
      executor: stubExecutor({ gitleaks: { scanner: 'gitleaks', ok: true, raw: '[]' } }),
    });
    expect(allRan.diff.resolved.map((r) => r.fingerprint)).toContain('legacy');
    expect(allRan.nextState.findings.legacy).toBeUndefined();

    // not-all-ran: one enabled scanner FAILED => legacy entry must be carried forward, not resolved
    const notAllRan = await runScan({
      profile: makeProfile({ gitleaks: true, semgrep: true }), profileName: 'default',
      prev: prevWith({ legacy: entry() }), ignores, now,
      executor: stubExecutor({
        gitleaks: { scanner: 'gitleaks', ok: true, raw: '[]' },
        semgrep: { scanner: 'semgrep', ok: false, failedReason: 'boom' },
      }),
    });
    expect(notAllRan.scannersFailed).toHaveLength(1);
    expect(notAllRan.diff.resolved).toHaveLength(0);
    expect(notAllRan.nextState.findings.legacy).toBeDefined();
  });
});

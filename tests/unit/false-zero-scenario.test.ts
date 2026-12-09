// tier: A — verification of the false-zero fix. Re-derives each guaranteed behavior from the
// failure scenario (NOT from the implementation's own tests): (1) gitleaks finding identity must be clone-shape independent and
// never lean on the native Fingerprint; (2) a scanner that saw nothing (empty dir, non-repo,
// unmounted worktree gitdir, findings-exit + empty report) must FAIL instead of reporting a
// phantom clean scan; (3) an absent prior entry may only resolve when its scanner really ran,
// and a re-detected entry is 'continuing' regardless; (4) pre-0.2 legacy entries (no `scanner`
// field) resolve only when EVERY enabled scanner ran. Positive controls assert the guards do not
// over-fire on healthy scans.
import { describe, it, expect } from 'vitest';
import { chmodSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { parseConfig, getProfile, type Profile } from '../../src/config/schema.js';
import { parse as parseGitleaks } from '../../src/adapters/gitleaks.js';
import { realExecutor } from '../../src/core/exec.js';
import { diffFindings } from '../../src/core/diff.js';
import { runScan, type ScanExecutor, type ScanExecResult, type ScannerId } from '../../src/core/pipeline.js';
import { emptyState, type ScanState, type StateEntry } from '../../src/core/state.js';
import { buildFinding, type Finding } from '../../src/core/finding.js';

const ALL_SCANNERS = [
  'semgrep',
  'gitleaks',
  'trivy_fs',
  'npm_audit',
  'zizmor',
  'checkov',
  'trivy_config',
  'osv_scanner',
  'install_guard',
  'terraformer',
  'prowler',
  'zap',
  'nuclei',
  'strix',
  'hexstrike',
] as const;

/** Profile with exactly `enabled` scanners on, everything else off. */
function profileWith(...enabled: string[]): Profile {
  const yaml =
    'version: 1\nprofiles:\n  default:\n    scanners:\n' +
    ALL_SCANNERS.map((s) => `      ${s}: { enabled: ${enabled.includes(s)} }\n`).join('');
  const res = parseConfig(yaml);
  if (!res.ok) throw new Error(res.errors.join('; '));
  return getProfile(res.config!, 'default')!;
}

const SECRET = 'AKIAIOSFODNN7EXAMPLE';

/** A gitleaks leak as emitted from one particular clone shape; overrides simulate another. */
function leak(over: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    RuleID: 'aws-access-key',
    Description: 'AWS Access Key',
    File: 'src/config.ts',
    StartLine: 12,
    Secret: SECRET,
    Match: `aws_key = ${SECRET}`,
    Fingerprint: `0123abcd0123abcd0123abcd0123abcd0123abcd:src/config.ts:aws-access-key:12`,
    ...over,
  };
}

describe('false-zero verifier: gitleaks identity is clone-shape independent', () => {
  it('same leak seen from different clone shapes (different native Fingerprint + commit + line) keeps one fingerprint', () => {
    // Full clone attributes the leak to commit X line 12; a shallow/worktree clone of the same
    // repo attributes it to commit Y line 30. Identity must not move.
    const fullClone = parseGitleaks(JSON.stringify([leak()]));
    const shallowClone = parseGitleaks(
      JSON.stringify([
        leak({
          Fingerprint: 'ffff9999ffff9999ffff9999ffff9999ffff9999:src/config.ts:aws-access-key:30',
          StartLine: 30,
        }),
      ]),
    );
    expect(fullClone).toHaveLength(1);
    expect(shallowClone).toHaveLength(1);
    expect(shallowClone[0]!.fingerprint).toBe(fullClone[0]!.fingerprint);
  });

  it('distinct secrets in the same file/rule get distinct fingerprints (hash really feeds identity)', () => {
    const a = parseGitleaks(JSON.stringify([leak()]));
    const b = parseGitleaks(JSON.stringify([leak({ Secret: 'AKIAI44QH8DHBEXAMPLE', Match: 'other' })]));
    expect(a[0]!.fingerprint).not.toBe(b[0]!.fingerprint);
  });

  it('empty Secret falls back to Match — still ignoring the native Fingerprint', () => {
    const a = parseGitleaks(JSON.stringify([leak({ Secret: '', Match: 'generic-token-context' })]));
    const b = parseGitleaks(
      JSON.stringify([
        leak({
          Secret: '',
          Match: 'generic-token-context',
          Fingerprint: 'aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111:src/config.ts:aws-access-key:99',
          StartLine: 99,
        }),
      ]),
    );
    expect(a[0]!.fingerprint).toBe(b[0]!.fingerprint);
    // And a different Match is a different identity.
    const c = parseGitleaks(JSON.stringify([leak({ Secret: '', Match: 'another-context' })]));
    expect(c[0]!.fingerprint).not.toBe(a[0]!.fingerprint);
  });

  it('empty Secret AND Match falls back to rule+file, never the clone-shaped native Fingerprint', () => {
    const a = parseGitleaks(JSON.stringify([leak({ Secret: '', Match: '' })]));
    const b = parseGitleaks(
      JSON.stringify([
        leak({
          Secret: '',
          Match: '',
          Fingerprint: 'bbbb2222bbbb2222bbbb2222bbbb2222bbbb2222:src/config.ts:aws-access-key:7',
          StartLine: 7,
        }),
      ]),
    );
    expect(a[0]!.fingerprint).toBe(b[0]!.fingerprint);
  });

  it('ADR-0006: the plaintext secret never appears anywhere in the serialized finding', () => {
    const [f] = parseGitleaks(JSON.stringify([leak()]));
    expect(JSON.stringify(f)).not.toContain(SECRET);
  });
});

// ---------------------------------------------------------------------------------------------
// realExecutor guards. Shell shims stand in for scanner binaries (same technique as
// exec.test.ts); PATH is restricted to the shim dir + system dirs so the real tools never run.
// ---------------------------------------------------------------------------------------------

function shimDir(name: string, script: string): string {
  const dir = mkdtempSync(join(tmpdir(), 'secscan-verifier-shim-'));
  const bin = join(dir, name);
  writeFileSync(bin, script);
  chmodSync(bin, 0o755);
  return dir;
}

function shimEnv(dir: string): NodeJS.ProcessEnv {
  return { PATH: `${dir}:/usr/bin:/bin` };
}

/** gitleaks shim: writes `report` to the --report-path file and exits `code`. */
function gitleaksShim(code: number, report: string): string {
  return (
    '#!/bin/sh\n' +
    'rp=""\nprev=""\n' +
    'for a in "$@"; do\n' +
    '  if [ "$prev" = "--report-path" ]; then rp="$a"; fi\n' +
    '  prev="$a"\n' +
    'done\n' +
    `printf '%s' '${report}' > "$rp"\n` +
    `exit ${code}\n`
  );
}

const OK_SEMGREP_SHIM = '#!/bin/sh\necho \'{"results": [], "errors": []}\'\nexit 0\n';

describe('false-zero verifier: a scan that saw nothing is FAILED, never clean', () => {
  it('empty target dir -> FAILED with the refusing-to-report-clean reason (shim never consulted)', async () => {
    const shims = shimDir('semgrep', OK_SEMGREP_SHIM);
    const repo = mkdtempSync(join(tmpdir(), 'secscan-verifier-empty-'));
    try {
      const res = await realExecutor(repo, shimEnv(shims)).run('semgrep', profileWith('semgrep'));
      expect(res.ok).toBe(false);
      expect(res.skippedReason).toBeUndefined();
      expect(res.failedReason).toContain('is empty (no scannable files); refusing to report a clean scan');
    } finally {
      rmSync(shims, { recursive: true, force: true });
      rmSync(repo, { recursive: true, force: true });
    }
  });

  it('target made of only empty subdirectories -> FAILED (top-level readdir is not enough)', async () => {
    const shims = shimDir('semgrep', OK_SEMGREP_SHIM);
    const repo = mkdtempSync(join(tmpdir(), 'secscan-verifier-subdirs-'));
    mkdirSync(join(repo, 'a', 'b'), { recursive: true });
    mkdirSync(join(repo, 'c'), { recursive: true });
    try {
      const res = await realExecutor(repo, shimEnv(shims)).run('semgrep', profileWith('semgrep'));
      expect(res.failedReason).toContain('no scannable files');
    } finally {
      rmSync(shims, { recursive: true, force: true });
      rmSync(repo, { recursive: true, force: true });
    }
  });

  it('target reduced to .git plumbing + a dangling symlink -> FAILED', async () => {
    const shims = shimDir('semgrep', OK_SEMGREP_SHIM);
    const repo = mkdtempSync(join(tmpdir(), 'secscan-verifier-plumbing-'));
    mkdirSync(join(repo, '.git'));
    writeFileSync(join(repo, '.git', 'HEAD'), 'ref: refs/heads/main\n'); // .git contents are not scanner input
    symlinkSync(join(repo, 'does-not-exist'), join(repo, 'app.js')); // dangling: nothing to open
    try {
      const res = await realExecutor(repo, shimEnv(shims)).run('semgrep', profileWith('semgrep'));
      expect(res.failedReason).toContain('no scannable files');
    } finally {
      rmSync(shims, { recursive: true, force: true });
      rmSync(repo, { recursive: true, force: true });
    }
  });

  it('positive control: a resolvable symlink IS scannable content — the guard must not over-fire', async () => {
    const shims = shimDir('semgrep', OK_SEMGREP_SHIM);
    const repo = mkdtempSync(join(tmpdir(), 'secscan-verifier-symlink-'));
    const outside = mkdtempSync(join(tmpdir(), 'secscan-verifier-linktarget-'));
    writeFileSync(join(outside, 'real.js'), 'const x = 1;\n');
    symlinkSync(join(outside, 'real.js'), join(repo, 'app.js'));
    try {
      const res = await realExecutor(repo, shimEnv(shims)).run('semgrep', profileWith('semgrep'));
      expect(res.failedReason).toBeUndefined();
      expect(res.ok).toBe(true);
    } finally {
      rmSync(shims, { recursive: true, force: true });
      rmSync(repo, { recursive: true, force: true });
      rmSync(outside, { recursive: true, force: true });
    }
  });

  it('gitleaks preflight: source files but no .git -> FAILED naming the non-repo', async () => {
    const shims = shimDir('gitleaks', gitleaksShim(0, '[]'));
    const repo = mkdtempSync(join(tmpdir(), 'secscan-verifier-norepo-'));
    writeFileSync(join(repo, 'app.js'), 'const x = 1;\n');
    try {
      const res = await realExecutor(repo, shimEnv(shims)).run('gitleaks', profileWith('gitleaks'));
      expect(res.ok).toBe(false);
      expect(res.failedReason).toContain('not a git repository');
    } finally {
      rmSync(shims, { recursive: true, force: true });
      rmSync(repo, { recursive: true, force: true });
    }
  });

  it('gitleaks preflight: worktree gitfile whose gitdir target is not mounted -> FAILED', async () => {
    const shims = shimDir('gitleaks', gitleaksShim(0, '[]'));
    const repo = mkdtempSync(join(tmpdir(), 'secscan-verifier-worktree-'));
    writeFileSync(join(repo, 'app.js'), 'const x = 1;\n');
    writeFileSync(join(repo, '.git'), 'gitdir: /nonexistent/repo/.git/worktrees/job\n');
    try {
      const res = await realExecutor(repo, shimEnv(shims)).run('gitleaks', profileWith('gitleaks'));
      expect(res.ok).toBe(false);
      expect(res.failedReason).toContain('does not exist');
    } finally {
      rmSync(shims, { recursive: true, force: true });
      rmSync(repo, { recursive: true, force: true });
    }
  });

  function gitRepoDir(): string {
    const repo = mkdtempSync(join(tmpdir(), 'secscan-verifier-repo-'));
    writeFileSync(join(repo, 'app.js'), 'const x = 1;\n');
    mkdirSync(join(repo, '.git'));
    writeFileSync(join(repo, '.git', 'HEAD'), 'ref: refs/heads/main\n');
    return repo;
  }

  it('gitleaks exit 1 (asserts findings) + whitespace-variant empty report -> FAILED as contradictory', async () => {
    // `[ ]` is the regression shape: not the literal '[]', still an empty JSON report,
    // so only a parse-based emptiness check catches it.
    const shims = shimDir('gitleaks', gitleaksShim(1, '[ ]'));
    const repo = gitRepoDir();
    try {
      const res = await realExecutor(repo, shimEnv(shims)).run('gitleaks', profileWith('gitleaks'));
      expect(res.ok).toBe(false);
      expect(res.failedReason).toContain('findings exit code');
    } finally {
      rmSync(shims, { recursive: true, force: true });
      rmSync(repo, { recursive: true, force: true });
    }
  });

  it('positive control: gitleaks exit 1 with a NON-empty report is a healthy findings run', async () => {
    const report = JSON.stringify([leak()]);
    const shims = shimDir('gitleaks', gitleaksShim(1, report));
    const repo = gitRepoDir();
    try {
      const res = await realExecutor(repo, shimEnv(shims)).run('gitleaks', profileWith('gitleaks'));
      expect(res.failedReason).toBeUndefined();
      expect(res.ok).toBe(true);
      expect(parseGitleaks(res.raw!)).toHaveLength(1);
    } finally {
      rmSync(shims, { recursive: true, force: true });
      rmSync(repo, { recursive: true, force: true });
    }
  });

  it('positive control: gitleaks exit 0 with an empty report is a genuine clean run, not FAILED', async () => {
    const shims = shimDir('gitleaks', gitleaksShim(0, '[]'));
    const repo = gitRepoDir();
    try {
      const res = await realExecutor(repo, shimEnv(shims)).run('gitleaks', profileWith('gitleaks'));
      expect(res.failedReason).toBeUndefined();
      expect(res.ok).toBe(true);
    } finally {
      rmSync(shims, { recursive: true, force: true });
      rmSync(repo, { recursive: true, force: true });
    }
  });
});

// ---------------------------------------------------------------------------------------------
// diffFindings resolvable predicate: suppression of resolution must never reclassify.
// ---------------------------------------------------------------------------------------------

function finding(ruleId: string, scanner = 'gitleaks'): Finding {
  return buildFinding({
    scanner,
    ruleId,
    title: ruleId,
    severity: 'high',
    message: `${ruleId} detected`,
    fpPath: 'src/config.ts',
    stableId: `test:${ruleId}`,
    location: { path: 'src/config.ts', line: 1 },
    raw: {},
  });
}

function stateWith(entries: Array<[string, StateEntry]>): ScanState {
  const s = emptyState('default');
  for (const [fp, e] of entries) s.findings[fp] = e;
  return s;
}

const ENTRY: StateEntry = { firstSeen: '2026-11-01T00:00:00.000Z', lastSeen: '2026-11-03T00:00:00.000Z', severity: 'high', scanner: 'gitleaks' };
const NOW = new Date('2026-11-04T00:00:00.000Z');
const NO_IGNORES = () => false;

describe('false-zero verifier: diffFindings resolvable predicate', () => {
  it('an absent prior entry whose fingerprint is not resolvable is NOT reported resolved', () => {
    const present = finding('rule-a');
    const absentFp = finding('rule-b').fingerprint;
    const prev = stateWith([
      [present.fingerprint, ENTRY],
      [absentFp, ENTRY],
    ]);
    const diff = diffFindings([present], prev, NO_IGNORES, NOW, (fp) => fp !== absentFp);
    expect(diff.resolved).toEqual([]);
    expect(diff.counts.resolved).toBe(0);
    expect(diff.findings[0]!.diffState).toBe('continuing');
    // Same run with the default predicate DOES resolve it — the suppression is the only delta.
    const unrestricted = diffFindings([present], prev, NO_IGNORES, NOW);
    expect(unrestricted.resolved.map((r) => r.fingerprint)).toEqual([absentFp]);
  });

  it('a re-detected prior entry is continuing even when marked non-resolvable (never reclassified new)', () => {
    const f = finding('rule-a');
    const prev = stateWith([[f.fingerprint, ENTRY]]);
    const diff = diffFindings([f], prev, NO_IGNORES, NOW, () => false);
    expect(diff.findings[0]!.diffState).toBe('continuing');
    expect(diff.hasNew).toBe(false);
    expect(diff.resolved).toEqual([]);
  });
});

// ---------------------------------------------------------------------------------------------
// runScan: the end-to-end false-zero scenario — a failed scanner must carry its baseline forward,
// and legacy (pre-0.2) entries resolve only when every enabled scanner ran.
// ---------------------------------------------------------------------------------------------

function fakeExecutor(results: Partial<Record<ScannerId, ScanExecResult>>): ScanExecutor {
  return {
    async run(scanner): Promise<ScanExecResult> {
      const r = results[scanner];
      if (!r) throw new Error(`unexpected scanner executed: ${scanner}`);
      return r;
    },
  };
}

describe('false-zero verifier: runScan baseline protection', () => {
  const LEGACY_ENTRY: StateEntry = { firstSeen: '2026-10-01T00:00:00.000Z', lastSeen: '2026-11-03T00:00:00.000Z', severity: 'high' };

  it('reproduces the false-zero scenario: gitleaks FAILED -> zero resolved, every baseline entry carried forward, run marked failed', async () => {
    const prev = stateWith(
      Array.from({ length: 10 }, (_, i) => [finding(`rule-${i}`).fingerprint, ENTRY] as [string, StateEntry]),
    );
    const res = await runScan({
      profile: profileWith('gitleaks'),
      profileName: 'default',
      prev,
      ignores: NO_IGNORES,
      now: NOW,
      executor: fakeExecutor({
        gitleaks: { scanner: 'gitleaks', ok: false, failedReason: 'scan target is empty (no scannable files); refusing to report a clean scan' },
      }),
    });
    expect(res.scannersFailed).toHaveLength(1);
    expect(res.diff.resolved).toEqual([]);
    expect(Object.keys(res.nextState.findings)).toHaveLength(10);
    expect(res.nextState.findings[Object.keys(prev.findings)[0]!]).toEqual(ENTRY);
  });

  it('legacy entry (no scanner field) does not resolve while any enabled scanner failed', async () => {
    const legacyFp = finding('legacy-rule').fingerprint;
    const prev = stateWith([[legacyFp, LEGACY_ENTRY]]);
    const res = await runScan({
      profile: profileWith('gitleaks', 'semgrep'),
      profileName: 'default',
      prev,
      ignores: NO_IGNORES,
      now: NOW,
      executor: fakeExecutor({
        semgrep: { scanner: 'semgrep', ok: true, raw: '' }, // ran clean
        gitleaks: { scanner: 'gitleaks', ok: false, failedReason: 'preflight failed' },
      }),
    });
    expect(res.diff.resolved).toEqual([]);
    expect(res.nextState.findings[legacyFp]).toEqual(LEGACY_ENTRY);
  });

  it('legacy entry resolves only in a fully-healthy run (every enabled scanner ran)', async () => {
    const legacyFp = finding('legacy-rule').fingerprint;
    const prev = stateWith([[legacyFp, LEGACY_ENTRY]]);
    const res = await runScan({
      profile: profileWith('gitleaks'),
      profileName: 'default',
      prev,
      ignores: NO_IGNORES,
      now: NOW,
      executor: fakeExecutor({
        gitleaks: { scanner: 'gitleaks', ok: true, raw: '' }, // genuine clean run
      }),
    });
    expect(res.scannersFailed).toEqual([]);
    expect(res.scannersSkipped).toEqual([]);
    expect(res.diff.resolved.map((r) => r.fingerprint)).toEqual([legacyFp]);
    expect(res.nextState.findings[legacyFp]).toBeUndefined();
  });

  it('attributed entry whose scanner ran clean resolves normally (carry-forward is not sticky)', async () => {
    const fp = finding('rule-x').fingerprint;
    const prev = stateWith([[fp, ENTRY]]);
    const res = await runScan({
      profile: profileWith('gitleaks'),
      profileName: 'default',
      prev,
      ignores: NO_IGNORES,
      now: NOW,
      executor: fakeExecutor({ gitleaks: { scanner: 'gitleaks', ok: true, raw: '[]' } }),
    });
    expect(res.diff.resolved.map((r) => r.fingerprint)).toEqual([fp]);
    expect(res.nextState.findings[fp]).toBeUndefined();
  });

  it('at pipeline level: a carried-forward entry re-detected by another scanner is continuing, not new', async () => {
    // Prior entry attributed to gitleaks; gitleaks FAILS this run, but the same fingerprint is
    // re-emitted (gitleaks raw replay via semgrep slot is not possible — use gitleaks raw on a
    // second enabled scanner is wrong; instead re-detect through gitleaks itself is impossible
    // when it failed, so drive the diff with a prev entry attributed to a FAILED scanner whose
    // fingerprint is also produced by the scanner that ran).
    const report = JSON.stringify([leak()]);
    const [redetected] = parseGitleaks(report);
    const prev = stateWith([
      [redetected!.fingerprint, { ...ENTRY, scanner: 'semgrep' }], // attributed to the scanner that fails
    ]);
    const res = await runScan({
      profile: profileWith('gitleaks', 'semgrep'),
      profileName: 'default',
      prev,
      ignores: NO_IGNORES,
      now: NOW,
      executor: fakeExecutor({
        semgrep: { scanner: 'semgrep', ok: false, failedReason: 'died' },
        gitleaks: { scanner: 'gitleaks', ok: true, raw: report },
      }),
    });
    const f = res.diff.findings.find((x) => x.fingerprint === redetected!.fingerprint);
    expect(f?.diffState).toBe('continuing'); // matching-exclusion would have made this 'new'
    expect(res.diff.hasNew).toBe(false);
    expect(res.diff.resolved).toEqual([]);
  });
});

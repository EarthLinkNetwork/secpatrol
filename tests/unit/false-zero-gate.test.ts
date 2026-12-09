// tier: A — verification gate for the false-zero fix. These tests assert the behaviors
// the fix MUST guarantee, derived from the failure scenario, not from the patch:
//   (1) gitleaks finding identity is clone-shape independent (native Fingerprint never used),
//   (2) a gitleaks run that cannot have seen anything (empty target, non-git target, dangling
//       worktree gitdir, findings-exit + empty report) is FAILED — never "ran, 0 findings",
//   (3) a FAILED/skipped scanner never resolves its own baseline (attributed or legacy entries),
//       while re-detected entries still match as continuing.
import { describe, it, expect, afterAll } from 'vitest';
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { parseConfig, type Profile } from '../../src/config/schema.js';
import { realExecutor } from '../../src/core/exec.js';
import { parse as parseGitleaks } from '../../src/adapters/gitleaks.js';
import { diffFindings } from '../../src/core/diff.js';
import { emptyState, stateFromFindings, type ScanState } from '../../src/core/state.js';
import { buildFinding } from '../../src/core/finding.js';
import { runScan, type ScanExecutor } from '../../src/core/pipeline.js';

const NOW = new Date('2026-11-04T12:00:00.000Z');

function profile(): Profile {
  const r = parseConfig(
    'version: 1\nprofiles:\n  default:\n' +
      '    scanners:\n' +
      '      semgrep: { enabled: false }\n' +
      '      gitleaks: { enabled: true }\n' +
      '      trivy_fs: { enabled: false }\n' +
      '      npm_audit: { enabled: false }\n' +
      '      zizmor: { enabled: false }\n' +
      '      checkov: { enabled: false }\n' +
      '      trivy_config: { enabled: false }\n' +
      '      osv_scanner: { enabled: false }\n' +
      '      install_guard: { enabled: false }\n' +
      '      terraformer: { enabled: false }\n' +
      '      prowler: { enabled: false }\n' +
      '      zap: { enabled: false }\n' +
      '      nuclei: { enabled: false }\n' +
      '      strix: { enabled: false }\n' +
      '      hexstrike: { enabled: false }\n',
  );
  if (!r.ok) throw new Error(r.errors.join('; '));
  return r.config!.profiles.default!;
}

const tmpDirs: string[] = [];
afterAll(() => {
  for (const d of tmpDirs) rmSync(d, { recursive: true, force: true });
});

function tmp(prefix: string): string {
  const d = mkdtempSync(join(tmpdir(), prefix));
  tmpDirs.push(d);
  return d;
}

// ---------------------------------------------------------------------------
// (1) gitleaks adapter: clone-shape independent identity (ADR-0004 Amendment 3)
// ---------------------------------------------------------------------------

const SECRET = 'sk_live_0123456789abcdefFEDCBA';

function leak(over: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    RuleID: 'generic-api-key',
    Description: 'Generic API Key',
    File: 'src/config.ts',
    StartLine: 12,
    Secret: SECRET,
    Match: `apiKey = "${SECRET}"`,
    Fingerprint: 'deadbeefcafe:src/config.ts:generic-api-key:12',
    ...over,
  };
}

describe('gitleaks fingerprints are clone-shape independent (native Fingerprint is never the identity)', () => {
  it('same leak, different commit attribution/line (shallow vs full clone) → same fingerprint', () => {
    const full = parseGitleaks(JSON.stringify([leak()]))[0]!;
    const shallow = parseGitleaks(
      JSON.stringify([
        leak({ Fingerprint: '0123456789ab:src/config.ts:generic-api-key:99', StartLine: 99 }),
      ]),
    )[0]!;
    expect(shallow.fingerprint).toBe(full.fingerprint);
  });

  it('empty Secret falls back to Match — still ignoring the native Fingerprint', () => {
    const a = parseGitleaks(JSON.stringify([leak({ Secret: '', Fingerprint: 'fp-one:1' })]))[0]!;
    const b = parseGitleaks(JSON.stringify([leak({ Secret: '', Fingerprint: 'fp-two:2', StartLine: 7 })]))[0]!;
    expect(b.fingerprint).toBe(a.fingerprint);
    // and a different Match is a different identity
    const c = parseGitleaks(JSON.stringify([leak({ Secret: '', Match: 'other = "zzz"' })]))[0]!;
    expect(c.fingerprint).not.toBe(a.fingerprint);
  });

  it('empty Secret AND Match falls back to rule+file, never the native Fingerprint', () => {
    const a = parseGitleaks(JSON.stringify([leak({ Secret: '', Match: '', Fingerprint: 'x:1' })]))[0]!;
    const b = parseGitleaks(JSON.stringify([leak({ Secret: '', Match: '', Fingerprint: 'y:2' })]))[0]!;
    expect(b.fingerprint).toBe(a.fingerprint);
  });

  it('distinct secrets in the same rule+file stay distinct', () => {
    const a = parseGitleaks(JSON.stringify([leak()]))[0]!;
    const b = parseGitleaks(JSON.stringify([leak({ Secret: 'completely-different-secret-value' })]))[0]!;
    expect(b.fingerprint).not.toBe(a.fingerprint);
  });

  it('ADR-0006: the plaintext secret never appears anywhere in the serialized finding', () => {
    const f = parseGitleaks(JSON.stringify([leak()]))[0]!;
    expect(JSON.stringify(f)).not.toContain(SECRET);
  });
});

// ---------------------------------------------------------------------------
// (2) realExecutor: a gitleaks run that saw nothing is FAILED (an empty run is not a clean run)
// ---------------------------------------------------------------------------

/** PATH dir with a `gitleaks` shim that writes `report` to the --report-path arg and exits `code`. */
function gitleaksShim(report: string, code: number): string {
  const dir = tmp('secscan-gate-shim-');
  const script =
    '#!/bin/sh\n' +
    'out=""\nprev=""\n' +
    'for a in "$@"; do\n' +
    '  if [ "$prev" = "--report-path" ]; then out="$a"; fi\n' +
    '  prev="$a"\n' +
    'done\n' +
    `if [ -n "$out" ]; then printf '%s' '${report}' > "$out"; fi\n` +
    `exit ${code}\n`;
  writeFileSync(join(dir, 'gitleaks'), script);
  chmodSync(join(dir, 'gitleaks'), 0o755);
  return dir;
}

function gitRepoDir(): string {
  const dir = tmp('secscan-gate-repo-');
  writeFileSync(join(dir, 'app.js'), 'const x = 1;\n');
  mkdirSync(join(dir, '.git'));
  return dir;
}

function env(shim: string): NodeJS.ProcessEnv {
  return { PATH: `${shim}:/usr/bin:/bin` };
}

describe('realExecutor refuses to report a clean gitleaks scan it cannot trust', () => {
  const GOOD_REPORT = JSON.stringify([leak()]);

  it('empty target directory → FAILED, not 0 findings', async () => {
    const repo = tmp('secscan-gate-empty-');
    const res = await realExecutor(repo, env(gitleaksShim('[]', 0))).run('gitleaks', profile());
    expect(res.ok).toBe(false);
    // gitleaks scans git HISTORY, so its scannability gate is git-repo
    // validity (preflight), not working-tree files. An empty dir with no .git still FAILs —
    // now via the preflight reason. The no-scannable-files gate for working-tree scanners is
    // covered in history-scanner-preflight.test.ts. Safety outcome (FAILED) is unchanged.
    expect(res.failedReason).toMatch(/not a git repository/);
    expect(res.skippedReason).toBeUndefined();
  });

  it('target made only of empty subdirectories → FAILED', async () => {
    const repo = tmp('secscan-gate-emptysub-');
    mkdirSync(join(repo, 'a', 'b'), { recursive: true });
    mkdirSync(join(repo, 'c'));
    const res = await realExecutor(repo, env(gitleaksShim('[]', 0))).run('gitleaks', profile());
    expect(res.ok).toBe(false);
    // Empty-subdir tree has no .git → FAILED via preflight (history scanner).
    expect(res.failedReason).toMatch(/not a git repository/);
  });

  it('non-git target (no .git) → FAILED before spawning gitleaks', async () => {
    const repo = tmp('secscan-gate-nogit-');
    writeFileSync(join(repo, 'app.js'), 'x\n');
    const res = await realExecutor(repo, env(gitleaksShim('[]', 0))).run('gitleaks', profile());
    expect(res.ok).toBe(false);
    expect(res.failedReason).toMatch(/not a git repository/);
  });

  it('worktree gitfile whose gitdir pointer does not resolve → FAILED', async () => {
    const repo = tmp('secscan-gate-dangling-');
    writeFileSync(join(repo, 'app.js'), 'x\n');
    writeFileSync(join(repo, '.git'), 'gitdir: /nonexistent/repo/.git/worktrees/job\n');
    const res = await realExecutor(repo, env(gitleaksShim('[]', 0))).run('gitleaks', profile());
    expect(res.ok).toBe(false);
    expect(res.failedReason).toMatch(/does not exist/);
  });

  it('worktree gitfile whose gitdir pointer DOES resolve passes preflight', async () => {
    const repo = tmp('secscan-gate-worktree-');
    writeFileSync(join(repo, 'app.js'), 'x\n');
    const gitdir = tmp('secscan-gate-gitdir-');
    writeFileSync(join(repo, '.git'), `gitdir: ${gitdir}\n`);
    const res = await realExecutor(repo, env(gitleaksShim('[]', 0))).run('gitleaks', profile());
    expect(res.ok).toBe(true);
  });

  it('exit 1 (findings asserted) + empty report `[]` → FAILED contradiction, not clean', async () => {
    const res = await realExecutor(gitRepoDir(), env(gitleaksShim('[]', 1))).run('gitleaks', profile());
    expect(res.ok).toBe(false);
    expect(res.failedReason).toMatch(/findings exit code.*report is empty/);
  });

  it('exit 1 + whitespace-variant empty report `[ \\n ]` → still FAILED', async () => {
    const res = await realExecutor(gitRepoDir(), env(gitleaksShim('[ \n ]', 1))).run('gitleaks', profile());
    expect(res.ok).toBe(false);
    expect(res.failedReason).toMatch(/findings exit code.*report is empty/);
  });

  it('control: exit 1 with a real report is OK and the report is passed through', async () => {
    const res = await realExecutor(gitRepoDir(), env(gitleaksShim(GOOD_REPORT, 1))).run('gitleaks', profile());
    expect(res.ok).toBe(true);
    expect(res.raw).toContain('generic-api-key');
  });

  it('control: exit 0 with an empty report is a legitimate clean run', async () => {
    const res = await realExecutor(gitRepoDir(), env(gitleaksShim('[]', 0))).run('gitleaks', profile());
    expect(res.ok).toBe(true);
  });
});

// ---------------------------------------------------------------------------
// (3) diff + pipeline: a scanner that did not run never resolves its baseline
// ---------------------------------------------------------------------------

function mkFinding(stableId: string) {
  return buildFinding({
    scanner: 'gitleaks',
    ruleId: 'r1',
    title: 'r1',
    severity: 'high',
    message: 'r1',
    fpPath: 'app.js',
    stableId,
    location: { path: 'app.js' },
    raw: {},
  });
}

describe('diffFindings resolvable predicate (suppression ≠ matching-exclusion)', () => {
  it('absent prior entries resolve only when resolvable says so', () => {
    const f1 = mkFinding('s1');
    const f2 = mkFinding('s2');
    const prev = stateFromFindings('default', [f1, f2], emptyState('default'), NOW);
    const d = diffFindings([], prev, () => false, NOW, (fp) => fp === f1.fingerprint);
    expect(d.resolved.map((r) => r.fingerprint)).toEqual([f1.fingerprint]);
    expect(d.counts.resolved).toBe(1);
  });

  it('a re-detected entry is continuing even when marked non-resolvable — never new', () => {
    const f1 = mkFinding('s1');
    const prev = stateFromFindings('default', [f1], emptyState('default'), NOW);
    const d = diffFindings([f1], prev, () => false, NOW, () => false);
    expect(d.counts.continuing).toBe(1);
    expect(d.counts.new).toBe(0);
    expect(d.hasNew).toBe(false);
    expect(d.resolved).toHaveLength(0);
  });

  it('default resolvable keeps the old behavior: every absent entry resolves', () => {
    const f1 = mkFinding('s1');
    const prev = stateFromFindings('default', [f1], emptyState('default'), NOW);
    const d = diffFindings([], prev, () => false, NOW);
    expect(d.resolved).toHaveLength(1);
  });
});

const GITLEAKS_OUT = JSON.stringify([leak()]);

function stub(result: { ok: boolean; raw?: string; failedReason?: string }): ScanExecutor {
  return {
    async run(scanner) {
      if (result.failedReason !== undefined) return { scanner, ok: false, failedReason: result.failedReason };
      return { scanner, ok: result.ok, raw: result.raw };
    },
  };
}

describe('runScan: the false-zero scenario end to end (baseline kept on failure)', () => {
  async function baseline(): Promise<ScanState> {
    const first = await runScan({
      profile: profile(),
      profileName: 'default',
      prev: emptyState('default'),
      ignores: () => false,
      now: NOW,
      executor: stub({ ok: true, raw: GITLEAKS_OUT }),
    });
    expect(first.diff.counts.new).toBe(1);
    return first.nextState;
  }

  it('gitleaks FAILED → zero resolved, baseline entry carried forward verbatim', async () => {
    const prev = await baseline();
    const fp = Object.keys(prev.findings)[0]!;
    const second = await runScan({
      profile: profile(),
      profileName: 'default',
      prev,
      ignores: () => false,
      now: new Date('2026-11-04T13:00:00.000Z'),
      executor: stub({ ok: false, failedReason: 'scan target is empty (no scannable files)' }),
    });
    expect(second.scannersFailed.map((s) => s.scanner)).toContain('gitleaks');
    expect(second.diff.resolved).toHaveLength(0);
    expect(second.diff.counts.resolved).toBe(0);
    expect(second.nextState.findings[fp]).toEqual(prev.findings[fp]);
  });

  it('control: gitleaks genuinely ran clean → the baseline entry really resolves', async () => {
    const prev = await baseline();
    const second = await runScan({
      profile: profile(),
      profileName: 'default',
      prev,
      ignores: () => false,
      now: new Date('2026-11-04T13:00:00.000Z'),
      executor: stub({ ok: true, raw: '[]' }),
    });
    expect(second.scannersFailed).toHaveLength(0);
    expect(second.diff.resolved).toHaveLength(1);
  });

  it('legacy entry (no scanner field) is NOT resolvable when any enabled scanner failed', async () => {
    const prev = emptyState('default');
    prev.findings['legacy-fp'] = { firstSeen: '2026-10-01T00:00:00.000Z', lastSeen: '2026-11-03T00:00:00.000Z', severity: 'high' };
    const res = await runScan({
      profile: profile(),
      profileName: 'default',
      prev,
      ignores: () => false,
      now: NOW,
      executor: stub({ ok: false, failedReason: 'gitleaks exited 1 but the report is empty' }),
    });
    expect(res.diff.resolved).toHaveLength(0);
    expect(res.nextState.findings['legacy-fp']).toEqual(prev.findings['legacy-fp']);
  });

  it('legacy entry resolves only in a run where every enabled scanner actually ran', async () => {
    const prev = emptyState('default');
    prev.findings['legacy-fp'] = { firstSeen: '2026-10-01T00:00:00.000Z', lastSeen: '2026-11-03T00:00:00.000Z', severity: 'high' };
    const res = await runScan({
      profile: profile(),
      profileName: 'default',
      prev,
      ignores: () => false,
      now: NOW,
      executor: stub({ ok: true, raw: '[]' }),
    });
    expect(res.scannersFailed).toHaveLength(0);
    expect(res.scannersSkipped).toHaveLength(0);
    expect(res.diff.resolved.map((r) => r.fingerprint)).toEqual(['legacy-fp']);
  });
});

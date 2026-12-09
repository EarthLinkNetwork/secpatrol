// tier: A — the false-zero guard:
// a scanner that SAW NOTHING must record FAILED, never a clean "0 findings" that diffs the
// baseline and marks prior findings resolved; and gitleaks fingerprints must be clone-shape
// independent (sha256 of the secret value, not gitleaks's commit/line Fingerprint).
// These tests are derived from the guaranteed behavior, not from the implementation.
import { describe, it, expect } from 'vitest';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync, chmodSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { parseConfig, getProfile, type Profile } from '../../src/config/schema.js';
import { realExecutor } from '../../src/core/exec.js';
import { parse as parseGitleaks } from '../../src/adapters/gitleaks.js';

// Minimal profile: enable both path-kind scanners we exercise (semgrep + gitleaks). realExecutor
// runs whichever scanner id it is handed regardless of the enabled flag, but keep both true so
// nothing short-circuits on "not configured".
function profile(): Profile {
  const yaml =
    'version: 1\nprofiles:\n  default:\n' +
    '    scanners:\n' +
    '      semgrep: { enabled: true }\n' +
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
    '      hexstrike: { enabled: false }\n';
  const res = parseConfig(yaml);
  if (!res.ok) throw new Error(res.errors.join('; '));
  return getProfile(res.config!, 'default')!;
}

// Write an executable fake binary `name` into a fresh dir and return that dir (for PATH).
function shimDir(name: string, script: string): string {
  const dir = mkdtempSync(join(tmpdir(), 'secscan-sawnothing-shim-'));
  const bin = join(dir, name);
  writeFileSync(bin, script);
  chmodSync(bin, 0o755);
  return dir;
}

// A gitleaks fake that writes `reportJson` to the file named after --report-path, then exits
// `code`. Mirrors the real tool's --report-path + exit-1-on-leaks contract.
function gitleaksShim(reportJson: string, code: number): string {
  return (
    '#!/bin/sh\n' +
    'while [ $# -gt 0 ]; do\n' +
    '  if [ "$1" = "--report-path" ]; then shift; printf \'%s\' \'' +
    reportJson +
    '\' > "$1"; fi\n' +
    '  shift\n' +
    'done\n' +
    'exit ' +
    code +
    '\n'
  );
}

describe('a scanner that saw nothing must FAIL, not report a clean scan', () => {
  it('path-kind scanner against an EMPTY target dir is FAILED (0 entries), before any spawn', async () => {
    // A fake semgrep that would happily report "clean" if it were ever run — proves the empty
    // guard fires before the scanner can manufacture a false zero.
    const dir = shimDir('semgrep', '#!/bin/sh\nprintf \'[]\'\nexit 0\n');
    const repoDir = mkdtempSync(join(tmpdir(), 'secscan-sawnothing-empty-')); // intentionally empty
    try {
      const res = await realExecutor(repoDir, { PATH: `${dir}:/usr/bin:/bin` }).run('semgrep', profile());
      expect(res.ok).toBe(false);
      expect(res.skippedReason).toBeUndefined(); // FAILED, not a benign skip
      expect(res.failedReason ?? '').toMatch(/empty/i);
    } finally {
      rmSync(dir, { recursive: true, force: true });
      rmSync(repoDir, { recursive: true, force: true });
    }
  });

  it('gitleaks against a dir with NO .git is FAILED by preflight (not a git repository)', async () => {
    // Shim would emit a real finding + exit 1 if invoked; if the result is still FAILED on the
    // git-repo reason, the preflight short-circuited before the scan — that is the point.
    const dir = shimDir('gitleaks', gitleaksShim('[{"RuleID":"aws","Secret":"AKIAZZZZ","File":"a","StartLine":1,"Fingerprint":"f"}]', 1));
    const repoDir = mkdtempSync(join(tmpdir(), 'secscan-sawnothing-nogit-'));
    writeFileSync(join(repoDir, 'app.js'), 'x\n'); // non-empty so the empty-guard isn't what trips
    try {
      const res = await realExecutor(repoDir, { PATH: `${dir}:/usr/bin:/bin` }).run('gitleaks', profile());
      expect(res.ok).toBe(false);
      expect(res.skippedReason).toBeUndefined();
      expect(res.failedReason ?? '').toMatch(/not a git repository/i);
    } finally {
      rmSync(dir, { recursive: true, force: true });
      rmSync(repoDir, { recursive: true, force: true });
    }
  });

  it('gitleaks against a worktree whose .git gitdir points nowhere is FAILED (gitdir)', async () => {
    const dir = shimDir('gitleaks', gitleaksShim('[]', 1));
    const repoDir = mkdtempSync(join(tmpdir(), 'secscan-sawnothing-dangling-'));
    // worktree-style gitfile pointing at a repo that is not mounted — the false-zero shape.
    writeFileSync(join(repoDir, '.git'), 'gitdir: /nonexistent/repo/.git/worktrees/x\n');
    writeFileSync(join(repoDir, 'app.js'), 'x\n');
    try {
      const res = await realExecutor(repoDir, { PATH: `${dir}:/usr/bin:/bin` }).run('gitleaks', profile());
      expect(res.ok).toBe(false);
      expect(res.skippedReason).toBeUndefined();
      expect(res.failedReason ?? '').toMatch(/gitdir/i);
    } finally {
      rmSync(dir, { recursive: true, force: true });
      rmSync(repoDir, { recursive: true, force: true });
    }
  });

  it('gitleaks exit 1 (findings code) with an EMPTY [] report is FAILED, not "0 findings"', async () => {
    const dir = shimDir('gitleaks', gitleaksShim('[]', 1));
    const repoDir = mkdtempSync(join(tmpdir(), 'secscan-sawnothing-emptyreport-'));
    mkdirSync(join(repoDir, '.git')); // real .git dir so preflight passes — isolate the report check
    writeFileSync(join(repoDir, 'app.js'), 'x\n');
    try {
      const res = await realExecutor(repoDir, { PATH: `${dir}:/usr/bin:/bin` }).run('gitleaks', profile());
      expect(res.ok).toBe(false);
      expect(res.skippedReason).toBeUndefined();
      expect(res.failedReason ?? '').toMatch(/report is empty/i);
    } finally {
      rmSync(dir, { recursive: true, force: true });
      rmSync(repoDir, { recursive: true, force: true });
    }
  });

  it('control: gitleaks exit 1 with a NON-empty report still succeeds (guard does not over-block real findings)', async () => {
    const report = '[{"RuleID":"aws","Secret":"AKIAZZZZ","File":"a","StartLine":1,"Fingerprint":"f"}]';
    const dir = shimDir('gitleaks', gitleaksShim(report, 1));
    const repoDir = mkdtempSync(join(tmpdir(), 'secscan-sawnothing-realfind-'));
    mkdirSync(join(repoDir, '.git'));
    writeFileSync(join(repoDir, 'app.js'), 'x\n');
    try {
      const res = await realExecutor(repoDir, { PATH: `${dir}:/usr/bin:/bin` }).run('gitleaks', profile());
      expect(res.ok).toBe(true);
      expect(res.failedReason).toBeUndefined();
      expect(res.raw).toBe(report);
    } finally {
      rmSync(dir, { recursive: true, force: true });
      rmSync(repoDir, { recursive: true, force: true });
    }
  });
});

describe('gitleaks fingerprints are clone-shape independent (secret-value identity)', () => {
  // Same secret + same rule + same file, but gitleaks native Fingerprint and StartLine differ
  // (full vs shallow vs worktree clone attribute the leak to different commits/lines). The
  // normalized fingerprint MUST be identical across both so the diff sees "continuing", not
  // "resolved + new".
  const leak = (fingerprint: string, startLine: number) =>
    JSON.stringify([
      {
        RuleID: 'aws-access-key',
        Description: 'AWS Access Key',
        File: 'src/config.js',
        StartLine: startLine,
        Secret: 'AKIAIOSFODNN7EXAMPLE',
        Match: 'AKIAIOSFODNN7EXAMPLE',
        Fingerprint: fingerprint,
      },
    ]);

  it('the same secret yields the same fingerprint across differing commit SHA / line', () => {
    const a = parseGitleaks(leak('aaaa1111:src/config.js:aws-access-key:12', 12));
    const b = parseGitleaks(leak('bbbb2222:src/config.js:aws-access-key:40', 40));
    expect(a[0]!.fingerprint).toBe(b[0]!.fingerprint);
  });

  it('a different secret value yields a different fingerprint', () => {
    const a = parseGitleaks(leak('aaaa1111:src/config.js:aws-access-key:12', 12));
    const other = JSON.stringify([
      {
        RuleID: 'aws-access-key',
        Description: 'AWS Access Key',
        File: 'src/config.js',
        StartLine: 12,
        Secret: 'AKIADIFFERENTSECRET9',
        Match: 'AKIADIFFERENTSECRET9',
        Fingerprint: 'aaaa1111:src/config.js:aws-access-key:12',
      },
    ]);
    expect(a[0]!.fingerprint).not.toBe(parseGitleaks(other)[0]!.fingerprint);
  });

  it('the masked secret value is never serialized into the finding', () => {
    const findings = parseGitleaks(leak('aaaa1111:src/config.js:aws-access-key:12', 12));
    expect(JSON.stringify(findings)).not.toContain('AKIAIOSFODNN7EXAMPLE');
  });
});

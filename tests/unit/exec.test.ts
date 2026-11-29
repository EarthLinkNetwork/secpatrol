// tier: A — SDD §1 scanner adapters: argv construction. ADR-0003 §7: nuclei MUST always run with
// interactsh disabled (-ni); there is no config switch to re-enable it.
import { describe, it, expect } from 'vitest';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync, chmodSync, symlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { parseConfig, getProfile, type Profile } from '../../src/config/schema.js';
import { SCANNER_CMDS, realExecutor } from '../../src/core/exec.js';

function profile(yamlBody = ''): Profile {
  const yaml =
    'version: 1\nprofiles:\n  default:\n' +
    '    scanners:\n' +
    '      semgrep: { enabled: true }\n' +
    '      gitleaks: { enabled: false }\n' +
    '      trivy_fs: { enabled: false }\n' +
    '      npm_audit: { enabled: false }\n' +
    '      zizmor: { enabled: false }\n' +
    '      checkov: { enabled: false }\n' +
    '      trivy_config: { enabled: false }\n' +
    '      terraformer: { enabled: false }\n' +
    '      prowler: { enabled: false }\n' +
    '      zap: { enabled: false }\n' +
    '      nuclei: { enabled: true }\n' +
    '      strix: { enabled: false }\n' +
    '      hexstrike: { enabled: false }\n' +
    yamlBody;
  const res = parseConfig(yaml);
  if (!res.ok) throw new Error(res.errors.join('; '));
  return getProfile(res.config!, 'default')!;
}

describe('nuclei argv (ADR-0003 §7)', () => {
  it('always carries -ni (interactsh disabled) and -duc (no template auto-update)', () => {
    const argv = SCANNER_CMDS.nuclei!.argv('http://localhost:3000', profile(), {});
    expect(argv[0]).toBe('nuclei');
    expect(argv).toContain('-ni');
    expect(argv).toContain('-duc');
    expect(argv).toContain('-u');
    expect(argv[argv.indexOf('-u') + 1]).toBe('http://localhost:3000');
  });

  it('keeps -ni even with the most permissive allowlist — no config opt-out exists', () => {
    const permissive = profile(
      '    allowlist:\n' +
        '      hosts: ["example.com"]\n' +
        '      allow_non_local: true\n' +
        '      reason: "test"\n' +
        '      expires: "2027-01-01T00:00:00Z"\n',
    );
    const argv = SCANNER_CMDS.nuclei!.argv('http://example.com', permissive, {});
    expect(argv).toContain('-ni');
    expect(argv).toContain('-duc');
  });

  it('uses pinned templates from NUCLEI_TEMPLATES_DIR when set (ADR-0002)', () => {
    const withDir = SCANNER_CMDS.nuclei!.argv('http://x', profile(), {
      NUCLEI_TEMPLATES_DIR: '/opt/nuclei-templates',
    });
    const i = withDir.indexOf('-t');
    expect(i).toBeGreaterThan(-1);
    expect(withDir[i + 1]).toBe('/opt/nuclei-templates');

    const without = SCANNER_CMDS.nuclei!.argv('http://x', profile(), {});
    expect(without).not.toContain('-t');
  });
});

describe('npm_audit argv — lockfile-aware package-manager selection', () => {
  function dirWith(files: string[]): string {
    const dir = mkdtempSync(join(tmpdir(), 'secscan-audit-test-'));
    for (const f of files) writeFileSync(join(dir, f), '');
    return dir;
  }

  it('pnpm-lock.yaml selects `pnpm audit --json` (a pnpm workspace has no package-lock.json, so npm audit ENOLOCKs)', () => {
    const dir = dirWith(['pnpm-lock.yaml', 'package.json']);
    try {
      expect(SCANNER_CMDS.npm_audit!.argv('.', profile(), {}, dir)).toEqual(['pnpm', 'audit', '--json']);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('pnpm-lock.yaml wins even when a stray package-lock.json coexists', () => {
    const dir = dirWith(['pnpm-lock.yaml', 'package-lock.json']);
    try {
      expect(SCANNER_CMDS.npm_audit!.argv('.', profile(), {}, dir)[0]).toBe('pnpm');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('yarn.lock selects `yarn audit --json`', () => {
    const dir = dirWith(['yarn.lock']);
    try {
      expect(SCANNER_CMDS.npm_audit!.argv('.', profile(), {}, dir)).toEqual(['yarn', 'audit', '--json']);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('falls back to `npm audit --json` for package-lock.json or no lockfile', () => {
    const withNpmLock = dirWith(['package-lock.json']);
    const bare = dirWith([]);
    try {
      expect(SCANNER_CMDS.npm_audit!.argv('.', profile(), {}, withNpmLock)).toEqual(['npm', 'audit', '--json']);
      expect(SCANNER_CMDS.npm_audit!.argv('.', profile(), {}, bare)).toEqual(['npm', 'audit', '--json']);
    } finally {
      rmSync(withNpmLock, { recursive: true, force: true });
      rmSync(bare, { recursive: true, force: true });
    }
  });
});

describe('realExecutor — missing binary is FAILED, not SKIP', () => {
  // A configured scanner whose binary cannot be spawned is a scan gap, not a benign degraded-env
  // skip: it must surface as `failedReason` (baseline kept, run exits 2), never `skippedReason`
  // (which would let a disappeared scanner read as "clean"). We force an ENOENT by handing the
  // executor an env whose PATH points only at an empty directory, so no scanner binary resolves.
  it('semgrep binary unresolvable -> failedReason naming the binary, no skippedReason', async () => {
    const emptyPathDir = mkdtempSync(join(tmpdir(), 'secscan-emptypath-'));
    const repoDir = mkdtempSync(join(tmpdir(), 'secscan-repo-'));
    writeFileSync(join(repoDir, 'app.js'), 'x\n');
    try {
      const exec = realExecutor(repoDir, { PATH: emptyPathDir });
      const res = await exec.run('semgrep', profile());
      expect(res.ok).toBe(false);
      expect(res.skippedReason).toBeUndefined();
      expect(res.failedReason).toBeDefined();
      expect(res.failedReason).toContain('semgrep');
    } finally {
      rmSync(emptyPathDir, { recursive: true, force: true });
      rmSync(repoDir, { recursive: true, force: true });
    }
  });
});

describe('realExecutor — a scanner that dies mid-run is FAILED, not clean', () => {
  // These exercise two coercions: a signal-terminated process
  // (status === null), which a `status ?? 0` reading would take as a clean exit, and an
  // acceptable-exit run that flushed NO output (which trusting empty stdout would read as "0 findings").
  // Both must surface as `failedReason` (baseline kept, run exits 2), never ok or a skip. We drive
  // real subprocesses by putting a fake `semgrep` first on PATH; profile() enables semgrep (a
  // path-kind scanner), so the executor spawns our stub in repoDir.
  function shimDir(semgrepScript: string): string {
    const dir = mkdtempSync(join(tmpdir(), 'secscan-shim-'));
    const bin = join(dir, 'semgrep');
    writeFileSync(bin, semgrepScript);
    chmodSync(bin, 0o755);
    return dir;
  }

  it('a signal-killed scanner (status === null) is FAILED naming the signal, not coerced to a clean exit 0', async () => {
    // Stub terminates itself with SIGTERM before writing anything: spawnSync reports
    // signal='SIGTERM', status=null — exactly the OOM/SIGSEGV/SIGTERM-mid-scan case.
    const dir = shimDir('#!/bin/sh\nkill -TERM $$\n');
    const repoDir = mkdtempSync(join(tmpdir(), 'secscan-repo-'));
    writeFileSync(join(repoDir, 'app.js'), 'x\n');
    try {
      const exec = realExecutor(repoDir, { PATH: dir });
      const res = await exec.run('semgrep', profile());
      expect(res.ok).toBe(false);
      expect(res.skippedReason).toBeUndefined();
      expect(res.failedReason).toBeDefined();
      expect(res.failedReason).toContain('semgrep');
      expect(res.failedReason).toContain('SIGTERM');
      // never silently reported as a clean/empty result
      expect(res.raw).toBeUndefined();
    } finally {
      rmSync(dir, { recursive: true, force: true });
      rmSync(repoDir, { recursive: true, force: true });
    }
  });

  it('an accepted exit with empty stdout (non-allowEmpty tool) is FAILED, not read as 0 findings', async () => {
    // Stub exits 0 (within semgrep's okExit <=1) but prints nothing. semgrep is not allowEmpty,
    // so an empty report after an accepted exit means it died before writing — must FAIL.
    const dir = shimDir('#!/bin/sh\nexit 0\n');
    const repoDir = mkdtempSync(join(tmpdir(), 'secscan-repo-'));
    writeFileSync(join(repoDir, 'app.js'), 'x\n');
    try {
      const exec = realExecutor(repoDir, { PATH: dir });
      const res = await exec.run('semgrep', profile());
      expect(res.ok).toBe(false);
      expect(res.skippedReason).toBeUndefined();
      expect(res.failedReason).toBeDefined();
      expect(res.failedReason).toContain('produced no output');
      expect(res.raw).toBeUndefined();
    } finally {
      rmSync(dir, { recursive: true, force: true });
      rmSync(repoDir, { recursive: true, force: true });
    }
  });

  it('nuclei (allowEmpty) with empty output IS a clean zero-findings run, not a failure', async () => {
    // The mirror of the case above: a streaming matcher that legitimately goes silent on a clean
    // scan must return ok with raw='' so the baseline is diffed, not carried forward. Guards
    // against an over-broad empty-output rule that would also fail legitimate silent scans.
    const dir = mkdtempSync(join(tmpdir(), 'secscan-shim-'));
    const bin = join(dir, 'nuclei');
    writeFileSync(bin, '#!/bin/sh\nexit 0\n');
    chmodSync(bin, 0o755);
    const repoDir = mkdtempSync(join(tmpdir(), 'secscan-repo-'));
    try {
      const exec = realExecutor(repoDir, { PATH: dir });
      // nuclei is url-kind; profile() enables it. The executor reads only profile.target.urls
      // (allowlist enforcement is the pipeline's job, not realExecutor's), so a target URL is all
      // it needs to attempt the scan.
      const prof = profile('    target:\n      urls: ["http://localhost:3000"]\n');
      const res = await exec.run('nuclei', prof);
      expect(res.ok).toBe(true);
      expect(res.failedReason).toBeUndefined();
      expect(res.skippedReason).toBeUndefined();
      expect(res.raw).toBe('');
    } finally {
      rmSync(dir, { recursive: true, force: true });
      rmSync(repoDir, { recursive: true, force: true });
    }
  });
});

describe('semgrep argv (config rulesets are honored)', () => {
  it('passes each configured ruleset as a --config pair', () => {
    expect(profile().scanners.semgrep.rulesets).toEqual(['p/security-audit', 'p/default']);
    const res = parseConfig(
      'version: 1\nprofiles:\n  default:\n    scanners:\n' +
        '      semgrep: { enabled: true, rulesets: [p/owasp-top-ten, p/nodejs] }\n' +
        '      gitleaks: { enabled: false }\n      trivy_fs: { enabled: false }\n' +
        '      npm_audit: { enabled: false }\n      zizmor: { enabled: false }\n' +
        '      checkov: { enabled: false }\n      trivy_config: { enabled: false }\n' +
        '      terraformer: { enabled: false }\n      prowler: { enabled: false }\n' +
        '      zap: { enabled: false }\n      nuclei: { enabled: false }\n' +
        '      strix: { enabled: false }\n      hexstrike: { enabled: false }\n',
    );
    if (!res.ok) throw new Error(res.errors.join('; '));
    const prof = getProfile(res.config!, 'default')!;
    const argv = SCANNER_CMDS.semgrep!.argv('/scan/target', prof, {});
    expect(argv.join(' ')).toContain('--config p/owasp-top-ten');
    expect(argv.join(' ')).toContain('--config p/nodejs');
    expect(argv[argv.length - 1]).toBe('/scan/target');
  });
});

describe('realExecutor — gitleaks writes its report to a temp file, not /dev/stdout', () => {
  it('argv carries the REPORT_PATH placeholder, never /dev/stdout', () => {
    const argv = SCANNER_CMDS.gitleaks!.argv('.', profile(), {}, '.', '/scratch');
    expect(argv).not.toContain('/dev/stdout');
    expect(argv[argv.indexOf('--report-path') + 1]).toBe('{report-path}');
  });

  it('reads the report from the file the tool wrote and removes the temp dir', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'secscan-shim-'));
    const bin = join(dir, 'gitleaks');
    // fake gitleaks: write the report to the --report-path argument, print nothing on stdout, exit 1 (leaks found)
    writeFileSync(
      bin,
      '#!/bin/sh\nwhile [ $# -gt 0 ]; do if [ "$1" = "--report-path" ]; then shift; printf \'[{"RuleID":"x"}]\' > "$1"; echo "$1" > "' +
        join(dir, 'seen') +
        '"; fi; shift; done\nexit 1\n',
    );
    chmodSync(bin, 0o755);
    const repoDir = mkdtempSync(join(tmpdir(), 'secscan-repo-'));
    mkdirSync(join(repoDir, '.git'));
    writeFileSync(join(repoDir, 'app.js'), 'x\n');
    try {
      const exec = realExecutor(repoDir, { PATH: `${dir}:/usr/bin:/bin` });
      const res = await exec.run('gitleaks', profile());
      expect(res.ok).toBe(true);
      expect(res.raw).toBe('[{"RuleID":"x"}]');
      const seen = readFileSync(join(dir, 'seen'), 'utf8').trim();
      expect(seen).not.toBe('/dev/stdout');
      expect(existsSync(seen)).toBe(false);
    } finally {
      rmSync(dir, { recursive: true, force: true });
      rmSync(repoDir, { recursive: true, force: true });
    }
  });
});

describe('realExecutor — false-zero class: a scan that saw nothing must FAIL, not report clean', () => {
  // gitleaks handed a target it cannot read as git performs a ~0-byte partial scan, writes `[]`,
  // and exits 1. okExit (<=1) alone would accept that and the pipeline would read it as "ran,
  // 0 findings, all resolved". Exit 1 means "leaks found", so exit 1 plus an empty report is a
  // contradiction and must surface as failedReason (baseline kept, exit 2).
  function gitleaksShim(dir: string, script: string): void {
    const bin = join(dir, 'gitleaks');
    writeFileSync(bin, script);
    chmodSync(bin, 0o755);
  }
  // writes `[]` to --report-path, exits with the given code
  function emptyReportShim(exit: number): string {
    return (
      '#!/bin/sh\nwhile [ $# -gt 0 ]; do if [ "$1" = "--report-path" ]; then shift; printf \'[]\' > "$1"; fi; shift; done\nexit ' +
      exit +
      '\n'
    );
  }

  it('gitleaks exit 1 with an empty `[]` report is FAILED (findings asserted but report empty), never ok-0-findings', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'secscan-shim-'));
    gitleaksShim(dir, emptyReportShim(1));
    const repoDir = mkdtempSync(join(tmpdir(), 'secscan-repo-'));
    mkdirSync(join(repoDir, '.git'));
    writeFileSync(join(repoDir, 'app.js'), 'x\n');
    try {
      const exec = realExecutor(repoDir, { PATH: `${dir}:/usr/bin:/bin` });
      const res = await exec.run('gitleaks', profile());
      expect(res.ok).toBe(false);
      expect(res.skippedReason).toBeUndefined();
      expect(res.failedReason).toBeDefined();
      expect(res.failedReason).toContain('report is empty');
      expect(res.raw).toBeUndefined();
    } finally {
      rmSync(dir, { recursive: true, force: true });
      rmSync(repoDir, { recursive: true, force: true });
    }
  });

  it('gitleaks against a directory with no .git at all is FAILED before the scan', async () => {
    // Shim exits 0 writing `[]` — a shape the contradiction check would NOT catch — so this
    // isolates the preflight: without it the result would be ok with raw='[]'.
    const dir = mkdtempSync(join(tmpdir(), 'secscan-shim-'));
    gitleaksShim(dir, emptyReportShim(0));
    const repoDir = mkdtempSync(join(tmpdir(), 'secscan-repo-'));
    writeFileSync(join(repoDir, 'app.js'), 'x\n');
    try {
      const exec = realExecutor(repoDir, { PATH: `${dir}:/usr/bin:/bin` });
      const res = await exec.run('gitleaks', profile());
      expect(res.ok).toBe(false);
      expect(res.skippedReason).toBeUndefined();
      expect(res.failedReason).toBeDefined();
      expect(res.failedReason).toContain('not a git repository');
      expect(res.raw).toBeUndefined();
    } finally {
      rmSync(dir, { recursive: true, force: true });
      rmSync(repoDir, { recursive: true, force: true });
    }
  });

  it('gitleaks against a worktree whose .git gitfile points outside the mount is FAILED (an unreadable gitdir is not a clean scan)', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'secscan-shim-'));
    gitleaksShim(dir, emptyReportShim(0));
    const repoDir = mkdtempSync(join(tmpdir(), 'secscan-repo-'));
    // host-side worktree checkout mounted ro into the container: the gitfile's target is not mounted
    writeFileSync(join(repoDir, '.git'), 'gitdir: /nonexistent/repo/.git/worktrees/x\n');
    writeFileSync(join(repoDir, 'app.js'), 'x\n');
    try {
      const exec = realExecutor(repoDir, { PATH: `${dir}:/usr/bin:/bin` });
      const res = await exec.run('gitleaks', profile());
      expect(res.ok).toBe(false);
      expect(res.skippedReason).toBeUndefined();
      expect(res.failedReason).toBeDefined();
      expect(res.failedReason).toContain('gitdir');
      expect(res.raw).toBeUndefined();
    } finally {
      rmSync(dir, { recursive: true, force: true });
      rmSync(repoDir, { recursive: true, force: true });
    }
  });

  it('a path-kind scanner pointed at an EMPTY target directory is FAILED, not a clean 0-findings run', async () => {
    // Shim prints a well-formed empty result set and exits 0 — exactly what several tools do on an
    // empty dir — so only the target-sanity check can catch that nothing was actually inspected.
    const dir = mkdtempSync(join(tmpdir(), 'secscan-shim-'));
    const bin = join(dir, 'semgrep');
    writeFileSync(bin, '#!/bin/sh\necho \'{"results":[]}\'\nexit 0\n');
    chmodSync(bin, 0o755);
    const repoDir = mkdtempSync(join(tmpdir(), 'secscan-repo-'));
    try {
      const exec = realExecutor(repoDir, { PATH: `${dir}:/usr/bin:/bin` });
      const res = await exec.run('semgrep', profile());
      expect(res.ok).toBe(false);
      expect(res.skippedReason).toBeUndefined();
      expect(res.failedReason).toBeDefined();
      expect(res.failedReason).toContain('empty');
      expect(res.raw).toBeUndefined();
    } finally {
      rmSync(dir, { recursive: true, force: true });
      rmSync(repoDir, { recursive: true, force: true });
    }
  });

  it('a target containing ONLY empty subdirectories is FAILED like an empty dir (readdir length > 0 is not scannability)', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'secscan-shim-'));
    const bin = join(dir, 'semgrep');
    writeFileSync(bin, '#!/bin/sh\necho \'{"results":[]}\'\nexit 0\n');
    chmodSync(bin, 0o755);
    const repoDir = mkdtempSync(join(tmpdir(), 'secscan-repo-'));
    // non-zero readdir count at top level, but nothing a scanner could ever inspect
    mkdirSync(join(repoDir, 'src', 'deep'), { recursive: true });
    mkdirSync(join(repoDir, 'docs'));
    try {
      const exec = realExecutor(repoDir, { PATH: `${dir}:/usr/bin:/bin` });
      const res = await exec.run('semgrep', profile());
      expect(res.ok).toBe(false);
      expect(res.skippedReason).toBeUndefined();
      expect(res.failedReason).toBeDefined();
      expect(res.failedReason).toContain('empty');
      expect(res.raw).toBeUndefined();
    } finally {
      rmSync(dir, { recursive: true, force: true });
      rmSync(repoDir, { recursive: true, force: true });
    }
  });

  it('a target containing ONLY a .git directory is FAILED like an empty dir (git plumbing is not scanner input)', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'secscan-shim-'));
    const bin = join(dir, 'semgrep');
    writeFileSync(bin, '#!/bin/sh\necho \'{"results":[]}\'\nexit 0\n');
    chmodSync(bin, 0o755);
    const repoDir = mkdtempSync(join(tmpdir(), 'secscan-repo-'));
    // broken checkout shape: git metadata present (with files inside), zero working-tree content
    mkdirSync(join(repoDir, '.git', 'refs'), { recursive: true });
    writeFileSync(join(repoDir, '.git', 'HEAD'), 'ref: refs/heads/main\n');
    writeFileSync(join(repoDir, '.git', 'config'), '[core]\n');
    try {
      const exec = realExecutor(repoDir, { PATH: `${dir}:/usr/bin:/bin` });
      const res = await exec.run('semgrep', profile());
      expect(res.ok).toBe(false);
      expect(res.skippedReason).toBeUndefined();
      expect(res.failedReason).toBeDefined();
      expect(res.failedReason).toContain('empty');
      expect(res.raw).toBeUndefined();
    } finally {
      rmSync(dir, { recursive: true, force: true });
      rmSync(repoDir, { recursive: true, force: true });
    }
  });

  it('a target containing ONLY dangling symlinks is FAILED like an empty dir (a link no scanner can open proves nothing)', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'secscan-shim-'));
    const bin = join(dir, 'semgrep');
    writeFileSync(bin, '#!/bin/sh\necho \'{"results":[]}\'\nexit 0\n');
    chmodSync(bin, 0o755);
    const repoDir = mkdtempSync(join(tmpdir(), 'secscan-repo-'));
    // host-side checkout mounted into the container: link targets live outside the mount
    symlinkSync('/nonexistent/app.js', join(repoDir, 'app.js'));
    mkdirSync(join(repoDir, 'src'));
    symlinkSync('../also/not/mounted/index.ts', join(repoDir, 'src', 'index.ts'));
    try {
      const exec = realExecutor(repoDir, { PATH: `${dir}:/usr/bin:/bin` });
      const res = await exec.run('semgrep', profile());
      expect(res.ok).toBe(false);
      expect(res.skippedReason).toBeUndefined();
      expect(res.failedReason).toBeDefined();
      expect(res.failedReason).toContain('empty');
      expect(res.raw).toBeUndefined();
    } finally {
      rmSync(dir, { recursive: true, force: true });
      rmSync(repoDir, { recursive: true, force: true });
    }
  });

  it('a .git directory NEXT TO real files does not trip the emptiness check (positive control)', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'secscan-shim-'));
    const bin = join(dir, 'semgrep');
    writeFileSync(bin, '#!/bin/sh\necho \'{"results":[]}\'\nexit 0\n');
    chmodSync(bin, 0o755);
    const repoDir = mkdtempSync(join(tmpdir(), 'secscan-repo-'));
    mkdirSync(join(repoDir, '.git'));
    writeFileSync(join(repoDir, '.git', 'HEAD'), 'ref: refs/heads/main\n');
    writeFileSync(join(repoDir, 'app.js'), 'x\n');
    try {
      const exec = realExecutor(repoDir, { PATH: `${dir}:/usr/bin:/bin` });
      const res = await exec.run('semgrep', profile());
      expect(res.failedReason).toBeUndefined();
      expect(res.ok).toBe(true);
    } finally {
      rmSync(dir, { recursive: true, force: true });
      rmSync(repoDir, { recursive: true, force: true });
    }
  });

  it('a RESOLVABLE symlink counts as scannable (positive control: only dangling links are excluded)', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'secscan-shim-'));
    const bin = join(dir, 'semgrep');
    writeFileSync(bin, '#!/bin/sh\necho \'{"results":[]}\'\nexit 0\n');
    chmodSync(bin, 0o755);
    const linkTargetDir = mkdtempSync(join(tmpdir(), 'secscan-linked-'));
    writeFileSync(join(linkTargetDir, 'real.js'), 'x\n');
    const repoDir = mkdtempSync(join(tmpdir(), 'secscan-repo-'));
    symlinkSync(join(linkTargetDir, 'real.js'), join(repoDir, 'app.js'));
    try {
      const exec = realExecutor(repoDir, { PATH: `${dir}:/usr/bin:/bin` });
      const res = await exec.run('semgrep', profile());
      expect(res.failedReason).toBeUndefined();
      expect(res.ok).toBe(true);
    } finally {
      rmSync(dir, { recursive: true, force: true });
      rmSync(linkTargetDir, { recursive: true, force: true });
      rmSync(repoDir, { recursive: true, force: true });
    }
  });

  it('a target containing ONLY a symlink to an EMPTY directory is FAILED (a resolvable link to zero files is not scannable content)', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'secscan-shim-'));
    const bin = join(dir, 'semgrep');
    writeFileSync(bin, '#!/bin/sh\necho \'{"results":[]}\'\nexit 0\n');
    chmodSync(bin, 0o755);
    // the link resolves (statSync succeeds), but what it resolves TO holds zero files
    const linkTargetDir = mkdtempSync(join(tmpdir(), 'secscan-linked-'));
    const repoDir = mkdtempSync(join(tmpdir(), 'secscan-repo-'));
    symlinkSync(linkTargetDir, join(repoDir, 'vendored'));
    try {
      const exec = realExecutor(repoDir, { PATH: `${dir}:/usr/bin:/bin` });
      const res = await exec.run('semgrep', profile());
      expect(res.ok).toBe(false);
      expect(res.skippedReason).toBeUndefined();
      expect(res.failedReason).toBeDefined();
      expect(res.failedReason).toContain('empty');
      expect(res.raw).toBeUndefined();
    } finally {
      rmSync(dir, { recursive: true, force: true });
      rmSync(linkTargetDir, { recursive: true, force: true });
      rmSync(repoDir, { recursive: true, force: true });
    }
  });

  it('a symlink to a directory CONTAINING a real file counts as scannable (positive control for symlinked directories)', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'secscan-shim-'));
    const bin = join(dir, 'semgrep');
    writeFileSync(bin, '#!/bin/sh\necho \'{"results":[]}\'\nexit 0\n');
    chmodSync(bin, 0o755);
    const linkTargetDir = mkdtempSync(join(tmpdir(), 'secscan-linked-'));
    writeFileSync(join(linkTargetDir, 'real.js'), 'x\n');
    const repoDir = mkdtempSync(join(tmpdir(), 'secscan-repo-'));
    symlinkSync(linkTargetDir, join(repoDir, 'vendored'));
    try {
      const exec = realExecutor(repoDir, { PATH: `${dir}:/usr/bin:/bin` });
      const res = await exec.run('semgrep', profile());
      expect(res.failedReason).toBeUndefined();
      expect(res.ok).toBe(true);
    } finally {
      rmSync(dir, { recursive: true, force: true });
      rmSync(linkTargetDir, { recursive: true, force: true });
      rmSync(repoDir, { recursive: true, force: true });
    }
  });

  it('a directory-symlink CYCLE with no real file terminates and is FAILED (following links must not loop)', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'secscan-shim-'));
    const bin = join(dir, 'semgrep');
    writeFileSync(bin, '#!/bin/sh\necho \'{"results":[]}\'\nexit 0\n');
    chmodSync(bin, 0o755);
    const repoDir = mkdtempSync(join(tmpdir(), 'secscan-repo-'));
    // a/loop -> b, b/loop -> a: every entry resolves, none is a file
    mkdirSync(join(repoDir, 'a'));
    mkdirSync(join(repoDir, 'b'));
    symlinkSync(join(repoDir, 'b'), join(repoDir, 'a', 'loop'));
    symlinkSync(join(repoDir, 'a'), join(repoDir, 'b', 'loop'));
    try {
      const exec = realExecutor(repoDir, { PATH: `${dir}:/usr/bin:/bin` });
      const res = await exec.run('semgrep', profile());
      expect(res.ok).toBe(false);
      expect(res.skippedReason).toBeUndefined();
      expect(res.failedReason).toBeDefined();
      expect(res.failedReason).toContain('empty');
      expect(res.raw).toBeUndefined();
    } finally {
      rmSync(dir, { recursive: true, force: true });
      rmSync(repoDir, { recursive: true, force: true });
    }
  });

  it('a file anywhere below the target (only in a subdirectory) counts as scannable — no false FAIL', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'secscan-shim-'));
    const bin = join(dir, 'semgrep');
    writeFileSync(bin, '#!/bin/sh\necho \'{"results":[]}\'\nexit 0\n');
    chmodSync(bin, 0o755);
    const repoDir = mkdtempSync(join(tmpdir(), 'secscan-repo-'));
    mkdirSync(join(repoDir, 'src', 'deep'), { recursive: true });
    writeFileSync(join(repoDir, 'src', 'deep', 'app.js'), 'x\n');
    try {
      const exec = realExecutor(repoDir, { PATH: `${dir}:/usr/bin:/bin` });
      const res = await exec.run('semgrep', profile());
      expect(res.failedReason).toBeUndefined();
      expect(res.ok).toBe(true);
    } finally {
      rmSync(dir, { recursive: true, force: true });
      rmSync(repoDir, { recursive: true, force: true });
    }
  });

  it('a target containing ONLY a FIFO is FAILED (a special file is not scannable content)', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'secscan-shim-'));
    const bin = join(dir, 'semgrep');
    writeFileSync(bin, '#!/bin/sh\necho \'{"results":[]}\'\nexit 0\n');
    chmodSync(bin, 0o755);
    const repoDir = mkdtempSync(join(tmpdir(), 'secscan-repo-'));
    const fifo = spawnSync('mkfifo', [join(repoDir, 'pipe')]);
    try {
      if (fifo.status !== 0) return; // mkfifo unavailable on this platform; nothing to assert
      const exec = realExecutor(repoDir, { PATH: `${dir}:/usr/bin:/bin` });
      const res = await exec.run('semgrep', profile());
      expect(res.ok).toBe(false);
      expect(res.skippedReason).toBeUndefined();
      expect(res.failedReason).toBeDefined();
      expect(res.failedReason).toContain('empty');
      expect(res.raw).toBeUndefined();
    } finally {
      rmSync(dir, { recursive: true, force: true });
      rmSync(repoDir, { recursive: true, force: true });
    }
  });

  it('a target containing ONLY a symlink to /dev/null is FAILED (a resolvable link to a non-file is not scannable content)', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'secscan-shim-'));
    const bin = join(dir, 'semgrep');
    writeFileSync(bin, '#!/bin/sh\necho \'{"results":[]}\'\nexit 0\n');
    chmodSync(bin, 0o755);
    const repoDir = mkdtempSync(join(tmpdir(), 'secscan-repo-'));
    // statSync resolves (/dev/null exists), but the target is a character device, not a file
    symlinkSync('/dev/null', join(repoDir, 'devnull'));
    try {
      const exec = realExecutor(repoDir, { PATH: `${dir}:/usr/bin:/bin` });
      const res = await exec.run('semgrep', profile());
      expect(res.ok).toBe(false);
      expect(res.skippedReason).toBeUndefined();
      expect(res.failedReason).toBeDefined();
      expect(res.failedReason).toContain('empty');
      expect(res.raw).toBeUndefined();
    } finally {
      rmSync(dir, { recursive: true, force: true });
      rmSync(repoDir, { recursive: true, force: true });
    }
  });

  it('a FIFO NEXT TO a real file does not mask it — target stays scannable (positive control for special files)', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'secscan-shim-'));
    const bin = join(dir, 'semgrep');
    writeFileSync(bin, '#!/bin/sh\necho \'{"results":[]}\'\nexit 0\n');
    chmodSync(bin, 0o755);
    const repoDir = mkdtempSync(join(tmpdir(), 'secscan-repo-'));
    spawnSync('mkfifo', [join(repoDir, 'pipe')]);
    writeFileSync(join(repoDir, 'app.js'), 'x\n');
    try {
      const exec = realExecutor(repoDir, { PATH: `${dir}:/usr/bin:/bin` });
      const res = await exec.run('semgrep', profile());
      expect(res.failedReason).toBeUndefined();
      expect(res.ok).toBe(true);
    } finally {
      rmSync(dir, { recursive: true, force: true });
      rmSync(repoDir, { recursive: true, force: true });
    }
  });

  it('a symlink to a REGULAR FILE counts as scannable (positive control for links to non-files)', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'secscan-shim-'));
    const bin = join(dir, 'semgrep');
    writeFileSync(bin, '#!/bin/sh\necho \'{"results":[]}\'\nexit 0\n');
    chmodSync(bin, 0o755);
    const linkTargetDir = mkdtempSync(join(tmpdir(), 'secscan-linked-'));
    writeFileSync(join(linkTargetDir, 'real.js'), 'x\n');
    const repoDir = mkdtempSync(join(tmpdir(), 'secscan-repo-'));
    symlinkSync(join(linkTargetDir, 'real.js'), join(repoDir, 'vendored.js'));
    try {
      const exec = realExecutor(repoDir, { PATH: `${dir}:/usr/bin:/bin` });
      const res = await exec.run('semgrep', profile());
      expect(res.failedReason).toBeUndefined();
      expect(res.ok).toBe(true);
    } finally {
      rmSync(dir, { recursive: true, force: true });
      rmSync(linkTargetDir, { recursive: true, force: true });
      rmSync(repoDir, { recursive: true, force: true });
    }
  });

  it('gitleaks exit 1 with a WHITESPACE-variant empty report (`[ ]`, newlines) is FAILED too (parse, not string-compare)', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'secscan-shim-'));
    // writes an empty JSON array with internal whitespace — a literal '[]' comparison would miss it
    gitleaksShim(
      dir,
      '#!/bin/sh\nwhile [ $# -gt 0 ]; do if [ "$1" = "--report-path" ]; then shift; printf \'[\\n  ]\\n\' > "$1"; fi; shift; done\nexit 1\n',
    );
    const repoDir = mkdtempSync(join(tmpdir(), 'secscan-repo-'));
    mkdirSync(join(repoDir, '.git'));
    writeFileSync(join(repoDir, 'app.js'), 'x\n');
    try {
      const exec = realExecutor(repoDir, { PATH: `${dir}:/usr/bin:/bin` });
      const res = await exec.run('gitleaks', profile());
      expect(res.ok).toBe(false);
      expect(res.skippedReason).toBeUndefined();
      expect(res.failedReason).toBeDefined();
      expect(res.failedReason).toContain('report is empty');
      expect(res.raw).toBeUndefined();
    } finally {
      rmSync(dir, { recursive: true, force: true });
      rmSync(repoDir, { recursive: true, force: true });
    }
  });

  it('gitleaks exit 1 with a NON-empty whitespace-padded report stays ok (parse failure of garbage is the adapter\'s job)', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'secscan-shim-'));
    const report = '[\n  {"RuleID":"generic-api-key"}\n]\n';
    gitleaksShim(
      dir,
      '#!/bin/sh\nwhile [ $# -gt 0 ]; do if [ "$1" = "--report-path" ]; then shift; printf \'%b\' \'' +
        report.replace(/\n/g, '\\n') +
        '\' > "$1"; fi; shift; done\nexit 1\n',
    );
    const repoDir = mkdtempSync(join(tmpdir(), 'secscan-repo-'));
    mkdirSync(join(repoDir, '.git'));
    writeFileSync(join(repoDir, 'app.js'), 'x\n');
    try {
      const exec = realExecutor(repoDir, { PATH: `${dir}:/usr/bin:/bin` });
      const res = await exec.run('gitleaks', profile());
      expect(res.failedReason).toBeUndefined();
      expect(res.ok).toBe(true);
      expect(res.raw).toContain('generic-api-key');
    } finally {
      rmSync(dir, { recursive: true, force: true });
      rmSync(repoDir, { recursive: true, force: true });
    }
  });
});

describe('realExecutor — npm_audit is bounded by a timeout so a hung registry cannot stall the pipeline', () => {
  // `npm audit` backs off on an unreachable registry with no internal deadline of its own, so
  // ScannerCmd.timeoutMs SIGTERM-kills it at the cap; the kill must land
  // as FAILED (baseline kept, run exits 2), never a silent clean run. We prove that path with a
  // `npm` shim that sleeps well past a deliberately tiny cap — no 60s wait in the test.
  function npmAuditProfile(): Profile {
    const yaml =
      'version: 1\nprofiles:\n  default:\n    scanners:\n' +
      '      npm_audit: { enabled: true }\n' +
      '      semgrep: { enabled: false }\n' +
      '      gitleaks: { enabled: false }\n' +
      '      trivy_fs: { enabled: false }\n' +
      '      zizmor: { enabled: false }\n' +
      '      checkov: { enabled: false }\n' +
      '      trivy_config: { enabled: false }\n' +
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

  it('a scanner that runs past timeoutMs is FAILED naming the deadline, not coerced to clean', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'secscan-shim-'));
    const bin = join(dir, 'npm');
    // Sleep far past the cap; the executor must kill it long before it would exit.
    writeFileSync(bin, '#!/bin/sh\nsleep 30\nexit 0\n');
    chmodSync(bin, 0o755);
    const repoDir = mkdtempSync(join(tmpdir(), 'secscan-repo-'));
    // No pnpm/yarn lockfile -> argv selects `npm`; package.json makes the repo scannable.
    writeFileSync(join(repoDir, 'package.json'), '{"name":"t","version":"1.0.0"}\n');
    const original = SCANNER_CMDS.npm_audit!.timeoutMs;
    SCANNER_CMDS.npm_audit!.timeoutMs = 300;
    const started = Date.now();
    try {
      const exec = realExecutor(repoDir, { PATH: `${dir}:/usr/bin:/bin` });
      const res = await exec.run('npm_audit', npmAuditProfile());
      expect(res.ok).toBe(false);
      expect(res.skippedReason).toBeUndefined();
      expect(res.failedReason).toBeDefined();
      expect(res.failedReason).toContain('npm');
      expect(res.failedReason).toContain('timeout');
      expect(res.raw).toBeUndefined();
      // The cap actually bounded the wall clock: nowhere near the 30s the shim would have slept.
      expect(Date.now() - started).toBeLessThan(5_000);
    } finally {
      SCANNER_CMDS.npm_audit!.timeoutMs = original;
      rmSync(dir, { recursive: true, force: true });
      rmSync(repoDir, { recursive: true, force: true });
    }
  });
});

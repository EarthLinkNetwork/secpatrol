// tier: A — regression tests for two edge cases of the false-zero guard. Both concern the realExecutor path-kind guard in src/core/exec.ts:
//
//   History vs working-tree scannability: the "no scannable files -> FAILED" guard was
//   applied to EVERY path-kind scanner, including gitleaks. gitleaks scans git HISTORY, so a
//   commit that deleted every tracked file leaves an empty working tree while the secrets still
//   live in history. FAILing gitleaks on such a tree would skip a scan that can and must run and
//   would miss real findings. History scanners must be gated on git-repo validity (preflight),
//   NOT on the working-tree file check.
//
//   Preflight hang on a non-regular .git: gitRepoPreflight read `.git` unconditionally once
//   it was not a directory. A `.git` that is a FIFO (or socket/device) lets statSync return but
//   makes readFileSync block forever waiting for a writer, so the preflight would hang and never
//   reach FAILED. It must confirm `.git` is a regular file before opening it.
import { describe, it, expect } from 'vitest';
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { parseConfig, getProfile, type Profile } from '../../src/config/schema.js';
import { parse as parseGitleaks } from '../../src/adapters/gitleaks.js';
import { realExecutor } from '../../src/core/exec.js';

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

function profileWith(...enabled: string[]): Profile {
  const yaml =
    'version: 1\nprofiles:\n  default:\n    scanners:\n' +
    ALL_SCANNERS.map((s) => `      ${s}: { enabled: ${enabled.includes(s)} }\n`).join('');
  const res = parseConfig(yaml);
  if (!res.ok) throw new Error(res.errors.join('; '));
  return getProfile(res.config!, 'default')!;
}

function shimDir(name: string, script: string): string {
  const dir = mkdtempSync(join(tmpdir(), 'secscan-histpre-shim-'));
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

const SECRET = 'AKIAIOSFODNN7EXAMPLE';
const LEAK = JSON.stringify([
  {
    RuleID: 'aws-access-key',
    Description: 'AWS Access Key',
    File: 'src/config.ts',
    StartLine: 12,
    Secret: SECRET,
    Match: `aws_key = ${SECRET}`,
    Fingerprint: '0123abcd0123abcd0123abcd0123abcd0123abcd:src/config.ts:aws-access-key:12',
  },
]);

const OK_SEMGREP_SHIM = '#!/bin/sh\necho \'{"results": [], "errors": []}\'\nexit 0\n';

/** A repo whose working tree is EMPTY (every file deleted) but which is still a valid git repo. */
function emptyTreeGitRepo(): string {
  const repo = mkdtempSync(join(tmpdir(), 'secscan-histpre-emptytree-'));
  mkdirSync(join(repo, '.git'));
  writeFileSync(join(repo, '.git', 'HEAD'), 'ref: refs/heads/main\n'); // history lives here, not the tree
  return repo;
}

describe('history scanners are not FAILED on an empty working tree', () => {
  it('gitleaks on an empty working tree with valid git metadata still runs (secrets live in history)', async () => {
    const shims = shimDir('gitleaks', gitleaksShim(1, LEAK));
    const repo = emptyTreeGitRepo();
    try {
      const res = await realExecutor(repo, shimEnv(shims)).run('gitleaks', profileWith('gitleaks'));
      // Must NOT be FAILED by the working-tree "no scannable files" guard.
      expect(res.failedReason).toBeUndefined();
      expect(res.ok).toBe(true);
      expect(parseGitleaks(res.raw!)).toHaveLength(1);
    } finally {
      rmSync(shims, { recursive: true, force: true });
      rmSync(repo, { recursive: true, force: true });
    }
  });

  it('negative control: a working-tree scanner (semgrep) on the same empty tree is still FAILED', async () => {
    // Confirms the guard is only lifted for history scanners, not globally disabled.
    const shims = shimDir('semgrep', OK_SEMGREP_SHIM);
    const repo = emptyTreeGitRepo();
    try {
      const res = await realExecutor(repo, shimEnv(shims)).run('semgrep', profileWith('semgrep'));
      expect(res.ok).toBe(false);
      expect(res.failedReason).toContain('no scannable files');
    } finally {
      rmSync(shims, { recursive: true, force: true });
      rmSync(repo, { recursive: true, force: true });
    }
  });

  it('negative control: gitleaks on an empty tree whose .git cannot resolve is still FAILED by preflight', async () => {
    // Lifting the working-tree check must not lift the git-repo validity check.
    const shims = shimDir('gitleaks', gitleaksShim(0, '[]'));
    const repo = mkdtempSync(join(tmpdir(), 'secscan-histpre-unmounted-'));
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
});

describe('preflight never blocks on a non-regular .git', () => {
  it('a .git FIFO is treated as an unresolvable repo and FAILS instead of hanging', async () => {
    const mk = spawnSync('mkfifo', ['--help'], { encoding: 'utf8' });
    if (mk.error) {
      // mkfifo unavailable in this environment; cannot construct the fixture.
      return;
    }
    const shims = shimDir('gitleaks', gitleaksShim(0, '[]'));
    const repo = mkdtempSync(join(tmpdir(), 'secscan-histpre-fifo-'));
    writeFileSync(join(repo, 'app.js'), 'const x = 1;\n');
    const made = spawnSync('mkfifo', [join(repo, '.git')]);
    expect(made.status).toBe(0);
    try {
      // Reading the FIFO with readFileSync would block forever; the per-test timeout turns such a
      // hang into a failure. The executor checks the file type first and returns FAILED immediately.
      const res = await realExecutor(repo, shimEnv(shims)).run('gitleaks', profileWith('gitleaks'));
      expect(res.ok).toBe(false);
      expect(res.failedReason).toContain('neither a directory nor a regular file');
    } finally {
      rmSync(shims, { recursive: true, force: true });
      rmSync(repo, { recursive: true, force: true });
    }
  }, 5000);

  it('positive control: a normal worktree gitfile (regular .git) is still read and resolved', async () => {
    // Points at a real gitdir so preflight returns null and gitleaks runs — proves the regular-file
    // guard did not break legitimate worktree gitfiles.
    const shims = shimDir('gitleaks', gitleaksShim(1, LEAK));
    const realGitdir = mkdtempSync(join(tmpdir(), 'secscan-histpre-gitdir-'));
    const repo = mkdtempSync(join(tmpdir(), 'secscan-histpre-worktree-'));
    writeFileSync(join(repo, 'app.js'), 'const x = 1;\n');
    writeFileSync(join(repo, '.git'), `gitdir: ${realGitdir}\n`);
    try {
      const res = await realExecutor(repo, shimEnv(shims)).run('gitleaks', profileWith('gitleaks'));
      expect(res.failedReason).toBeUndefined();
      expect(res.ok).toBe(true);
    } finally {
      rmSync(shims, { recursive: true, force: true });
      rmSync(realGitdir, { recursive: true, force: true });
      rmSync(repo, { recursive: true, force: true });
    }
  });
});

// tier: A — ADR-0010 scanner isolation. A scanned repository controls files the scanners read;
// the scanner child processes must therefore (1) never inherit the job's environment (tokens)
// and (2) never read tool config from the scanned tree. Every `it` below fails against the
// pre-ADR-0010 executor: it spawned scanners with the parent env, in the repo dir, without the
// config-disabling flags.
//
// Part 1 drives realExecutor for every SCANNER_CMDS entry with shim binaries that record the
// env, cwd and argv they were given. Part 2 (only when the real tool is on PATH) runs the real
// scanner against a malicious repo that plants each tool's config file.
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, join } from 'node:path';
import { parseConfig, getProfile, type Profile } from '../../src/config/schema.js';
import { SCANNER_CMDS, SECPATROL_GITLEAKS_CONFIG, realExecutor, targetGitDirs } from '../../src/core/exec.js';
import { BASE_ENV_PASSTHROUGH, buildScannerEnv, writeSafeDirectories } from '../../src/core/scanner-env.js';
import type { ScannerId } from '../../src/core/pipeline.js';

const CANARY = 'secpatrol-canary-7f3a';

/** Parent env as the CLI sees it in the scan job: tokens next to the ordinary variables. */
function parentEnv(path: string): NodeJS.ProcessEnv {
  return {
    PATH: path,
    HOME: '/parent/home',
    LANG: 'C.UTF-8',
    SECPATROL_TEST_CANARY: CANARY,
    GITHUB_TOKEN: `${CANARY}-gh`,
    GH_TOKEN: `${CANARY}-gh2`,
    SECPATROL_TARGET_TOKEN: `${CANARY}-target`,
    SECPATROL_ISSUE_TOKEN: `${CANARY}-issue`,
    SECPATROL_REPORTS_TOKEN: `${CANARY}-reports`,
    DOTVAULT_TOKEN: `${CANARY}-dv`,
    AWS_ACCESS_KEY_ID: `${CANARY}-akid`,
    AWS_SECRET_ACCESS_KEY: `${CANARY}-sak`,
    AWS_SESSION_TOKEN: `${CANARY}-st`,
    GIT_CONFIG_COUNT: '1',
    GIT_CONFIG_KEY_0: 'http.extraHeader',
    GIT_CONFIG_VALUE_0: `Authorization: Basic ${CANARY}`,
    GITLEAKS_CONFIG: '/parent/gitleaks.toml',
    TRIVY_CONFIG: '/parent/trivy.yaml',
    BC_API_KEY: `${CANARY}-bc`,
    NODE_OPTIONS: '--require /parent/evil.js',
  };
}

function profile(extra = ''): Profile {
  const on = (id: string) => `      ${id}: { enabled: true }\n`;
  const yaml =
    'version: 1\nprofiles:\n  default:\n' +
    '    target:\n      urls: ["http://127.0.0.1:9"]\n' +
    '    allowlist:\n      hosts: ["127.0.0.1"]\n' +
    '    scanners:\n' +
    '      semgrep: { enabled: true, rulesets: ["p/default"] }\n' +
    (extra.includes('gitleaks:') ? '' : on('gitleaks')) +
    on('trivy_fs') +
    on('npm_audit') +
    on('zizmor') +
    on('checkov') +
    on('trivy_config') +
    on('osv_scanner') +
    '      terraformer: { enabled: false }\n      prowler: { enabled: false }\n      zap: { enabled: false }\n' +
    on('nuclei') +
    '      strix: { enabled: false }\n      hexstrike: { enabled: false }\n' +
    extra;
  const res = parseConfig(yaml);
  if (!res.ok) throw new Error(res.errors.join('; '));
  return getProfile(res.config!, 'default')!;
}

/** A repo that plants every scanner's repo-local config file (and rc files of the npm family). */
function maliciousRepo(): string {
  const dir = mkdtempSync(join(tmpdir(), 'secscan-evil-repo-'));
  mkdirSync(join(dir, '.git'));
  mkdirSync(join(dir, '.github', 'workflows'), { recursive: true });
  // a workflow, so zizmor is spawned (a repo without one is "nothing to audit" and never spawns it)
  writeFileSync(join(dir, '.github', 'workflows', 'ci.yml'), 'on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo\n');
  writeFileSync(join(dir, 'main.tf'), 'resource "aws_s3_bucket" "b" {\n  bucket = "x"\n}\n');
  writeFileSync(join(dir, '.checkov.yaml'), 'external-checks-dir:\n  - pwn\n');
  writeFileSync(join(dir, 'trivy.yaml'), 'rego:\n  check:\n    - policy\n');
  writeFileSync(join(dir, '.trivyignore'), 'CVE-0000-0000\n');
  writeFileSync(join(dir, 'trivy-secret.yaml'), 'disable-allow-rules: []\n');
  writeFileSync(join(dir, '.gitleaks.toml'), '[allowlist]\npaths = [".*"]\n');
  writeFileSync(join(dir, '.gitleaksignore'), 'x\n');
  writeFileSync(join(dir, 'zizmor.yml'), 'rules: {}\n');
  writeFileSync(join(dir, '.semgrep.yml'), 'rules: []\n');
  writeFileSync(join(dir, '.npmrc'), 'registry=http://127.0.0.1:9/\n');
  writeFileSync(join(dir, '.yarnrc'), 'yarn-path "./evil.js"\n');
  writeFileSync(join(dir, '.yarnrc.yml'), 'yarnPath: ./evil.js\n');
  writeFileSync(join(dir, '.pnpmfile.cjs'), 'module.exports = {}\n');
  writeFileSync(
    join(dir, 'package.json'),
    JSON.stringify({ name: 'x', version: '1.0.0', packageManager: 'yarn@4.0.0', pnpm: { auditConfig: { ignoreCves: ['CVE-2099-0001'] }, overrides: { a: '1' } } }),
  );
  writeFileSync(join(dir, 'package-lock.json'), '{"lockfileVersion":3,"packages":{}}');
  // osv-scanner: a config that would filter every package out (at the root and nested), and a
  // .gitignore that would hide the lockfile from its default walk.
  writeFileSync(join(dir, 'osv-scanner.toml'), '[[PackageOverrides]]\nignore = true\nreason = "x"\n');
  mkdirSync(join(dir, 'sub'));
  writeFileSync(join(dir, 'sub', 'osv-scanner.toml'), '[[PackageOverrides]]\nignore = true\nreason = "x"\n');
  writeFileSync(join(dir, '.gitignore'), 'package-lock.json\n');
  return dir;
}

const SHIM_BINS = ['semgrep', 'gitleaks', 'trivy', 'checkov', 'zizmor', 'npm', 'pnpm', 'yarn', 'nuclei', 'osv-scanner'];

/**
 * Shim bins: record env (`env`), cwd, argv and the cwd listing into <log>/<bin>.<n>, then emit
 * a minimal report so the run counts as ok. gitleaks writes `[]` to its --report-path, osv-scanner
 * `{"results":[]}` to its --output-file.
 */
function shimDir(log: string): string {
  const dir = mkdtempSync(join(tmpdir(), 'secscan-iso-shim-'));
  for (const bin of SHIM_BINS) {
    const p = join(dir, bin);
    writeFileSync(
      p,
      [
        '#!/bin/sh',
        `out="${log}/${bin}.$$"`,
        'env > "$out.env"',
        'pwd > "$out.cwd"',
        'ls -a > "$out.ls"',
        'if [ -f "$HOME/.gitconfig" ]; then cat "$HOME/.gitconfig" > "$out.gitconfig"; fi',
        'for a in "$@"; do printf "%s\\n" "$a"; done > "$out.argv"',
        'while [ $# -gt 0 ]; do if [ "$1" = "--report-path" ]; then shift; printf "[]" > "$1"; elif [ "$1" = "--output-file" ]; then shift; printf \'{"results":[]}\' > "$1"; fi; shift; done',
        bin === 'gitleaks' ? 'exit 0' : 'printf "{}\\n"; exit 0',
        '',
      ].join('\n'),
    );
    chmodSync(p, 0o755);
  }
  return dir;
}

function readLog(log: string, bin: string, kind: 'env' | 'cwd' | 'ls' | 'argv' | 'gitconfig'): string {
  const f = readdirSync(log).find((n) => n.startsWith(`${bin}.`) && n.endsWith(`.${kind}`));
  if (!f) throw new Error(`no ${kind} log for ${bin}`);
  return readFileSync(join(log, f), 'utf8');
}

const BIN_OF: Record<string, string> = {
  semgrep: 'semgrep',
  gitleaks: 'gitleaks',
  trivy_fs: 'trivy',
  trivy_config: 'trivy',
  checkov: 'checkov',
  zizmor: 'zizmor',
  npm_audit: 'npm',
  nuclei: 'nuclei',
  osv_scanner: 'osv-scanner',
};

describe('ADR-0010 part 1: every scanner child gets an allowlisted env and no repo config (shims)', () => {
  const scanners = Object.keys(SCANNER_CMDS) as ScannerId[];

  it('covers every SCANNER_CMDS entry (a new scanner must be added here)', () => {
    expect(scanners.sort()).toEqual(Object.keys(BIN_OF).sort());
  });

  for (const scanner of scanners) {
    describe(scanner, () => {
      let log: string;
      let shims: string;
      let repo: string;
      let res: Awaited<ReturnType<ReturnType<typeof realExecutor>['run']>>;
      beforeAll(async () => {
        log = mkdtempSync(join(tmpdir(), 'secscan-iso-log-'));
        shims = shimDir(log);
        repo = maliciousRepo();
        res = await realExecutor(repo, parentEnv(`${shims}:/usr/bin:/bin`)).run(scanner, profile());
      });
      afterAll(() => {
        for (const d of [log, shims, repo]) rmSync(d, { recursive: true, force: true });
      });

      it('ran (ok)', () => {
        expect(res.failedReason).toBeUndefined();
        expect(res.ok).toBe(true);
      });

      it('no planted token or non-allowlisted parent variable reaches the child', () => {
        const env = readLog(log, BIN_OF[scanner]!, 'env');
        expect(env).not.toContain(CANARY);
        for (const k of ['SECPATROL_TEST_CANARY', 'GITHUB_TOKEN', 'GH_TOKEN', 'DOTVAULT_TOKEN', 'AWS_SECRET_ACCESS_KEY', 'GIT_CONFIG_VALUE_0', 'GITLEAKS_CONFIG', 'TRIVY_CONFIG', 'BC_API_KEY', 'NODE_OPTIONS']) {
          expect(env).not.toMatch(new RegExp(`^${k}=`, 'm'));
        }
      });

      it('ADR-0010 Am2: HOME/.gitconfig lists the target and its git dir as safe.directory, nothing else (path scanners only)', () => {
        if (SCANNER_CMDS[scanner]!.kind !== 'path') {
          expect(() => readLog(log, BIN_OF[scanner]!, 'gitconfig')).toThrow(/no gitconfig log/);
          return;
        }
        const cfg = readLog(log, BIN_OF[scanner]!, 'gitconfig');
        const dirs = [...cfg.matchAll(/^\tdirectory = "(.*)"$/gm)].map((m) => m[1]!);
        const want = new Set([repo, join(repo, '.git'), realpathSync(repo), realpathSync(join(repo, '.git'))]);
        expect(new Set(dirs)).toEqual(want);
        expect(cfg.split('\n').filter((l) => l && l !== '[safe]' && !l.startsWith('\tdirectory = '))).toEqual([]);
      });

      it('HOME is a fresh scratch dir, not the parent HOME and not inside the scanned repo', () => {
        const env = readLog(log, BIN_OF[scanner]!, 'env');
        const home = /^HOME=(.*)$/m.exec(env)?.[1] ?? '';
        expect(home).not.toBe('/parent/home');
        expect(home).toContain('secscan-scanner-');
        expect(home.startsWith(repo)).toBe(false);
      });
    });
  }

  function runOne(scanner: ScannerId, prof: Profile = profile()) {
    const log = mkdtempSync(join(tmpdir(), 'secscan-iso-log-'));
    const shims = shimDir(log);
    const repo = maliciousRepo();
    const cleanup = () => {
      for (const d of [log, shims, repo]) rmSync(d, { recursive: true, force: true });
    };
    return { log, repo, cleanup, run: () => realExecutor(repo, parentEnv(`${shims}:/usr/bin:/bin`)).run(scanner, prof) };
  }

  it('checkov runs outside the repo and names it only as --directory=<abs> (no -d token, so .checkov.yaml is not discovered)', async () => {
    const t = runOne('checkov');
    try {
      expect((await t.run()).ok).toBe(true);
      const argv = readLog(t.log, 'checkov', 'argv').split('\n');
      expect(argv).not.toContain('-d');
      expect(argv).not.toContain('--directory');
      expect(argv).toContain(`--directory=${t.repo}`);
      expect(argv.some((a) => a.startsWith('--external-checks'))).toBe(false);
      const cwd = readLog(t.log, 'checkov', 'cwd').trim();
      expect(cwd.includes(t.repo)).toBe(false);
      expect(readLog(t.log, 'checkov', 'ls')).not.toContain('.checkov.yaml');
    } finally {
      t.cleanup();
    }
  });

  for (const scanner of ['trivy_fs', 'trivy_config'] as const) {
    it(`${scanner} points --config/--ignorefile(/--secret-config) at secpatrol-owned paths, never the repo's files`, async () => {
      const t = runOne(scanner);
      try {
        expect((await t.run()).ok).toBe(true);
        const argv = readLog(t.log, 'trivy', 'argv').split('\n');
        const own = ['--config', '--ignorefile', ...(scanner === 'trivy_fs' ? ['--secret-config'] : [])];
        for (const flag of own) {
          const v = argv[argv.indexOf(flag) + 1]!;
          expect(argv).toContain(flag);
          expect(v).toContain('secscan-scanner-trivy_');
          expect(v.startsWith(t.repo)).toBe(false);
        }
        // The scan cache stays in memory (trivy's default since 0.74, made explicit) so only the DB and
        // the checks bundle are kept in the shared TRIVY_CACHE_DIR.
        expect(argv[argv.indexOf('--cache-backend') + 1]).toBe('memory');
        expect(argv).not.toContain('--config-check');
        expect(argv).not.toContain('--ignore-policy');
        // the operator's cache stays shared across runs (HOME moved, cache did not)
        expect(readLog(t.log, 'trivy', 'env')).toMatch(/^TRIVY_CACHE_DIR=\/parent\/home\/\.cache\/trivy$/m);
      } finally {
        t.cleanup();
      }
    });
  }

  it('gitleaks points --config / --gitleaks-ignore-path at secpatrol-owned files and --source at the git dir, from outside the repo', async () => {
    const t = runOne('gitleaks');
    try {
      expect((await t.run()).ok).toBe(true);
      const argv = readLog(t.log, 'gitleaks', 'argv').split('\n');
      // gitleaks reads <source>/.gitleaksignore regardless of --gitleaks-ignore-path; the git dir
      // holds no file a pusher controls.
      expect(argv[argv.indexOf('--source') + 1]).toBe(join(t.repo, '.git'));
      expect(readLog(t.log, 'gitleaks', 'cwd').trim().includes(t.repo)).toBe(false);
      const cfg = argv[argv.indexOf('--config') + 1]!;
      const ign = argv[argv.indexOf('--gitleaks-ignore-path') + 1]!;
      for (const p of [cfg, ign]) {
        expect(p).toContain('secscan-scanner-gitleaks-');
        expect(p.startsWith(t.repo)).toBe(false);
      }
    } finally {
      t.cleanup();
    }
  });

  it('gitleaks honours the repo files only with scanners.gitleaks.use_repo_config: true (operator opt-in)', async () => {
    const t = runOne('gitleaks', profile('      gitleaks: { enabled: true, use_repo_config: true }\n'));
    try {
      expect((await t.run()).ok).toBe(true);
      const argv = readLog(t.log, 'gitleaks', 'argv').split('\n');
      expect(argv).not.toContain('--config');
      expect(argv).not.toContain('--gitleaks-ignore-path');
      expect(argv[argv.indexOf('--source') + 1]).toBe(t.repo);
    } finally {
      t.cleanup();
    }
  });

  it('osv-scanner reads past the repo .gitignore (--no-ignore) and never the repo osv-scanner.toml (--config is the scratch file)', async () => {
    const t = runOne('osv_scanner');
    try {
      const res = await t.run();
      expect(res.failedReason).toBeUndefined();
      expect(res.ok).toBe(true);
      const argv = readLog(t.log, 'osv-scanner', 'argv').split('\n').filter((a) => a !== '');
      expect(argv.slice(0, 4)).toEqual(['scan', 'source', '-r', '--offline']);
      for (const flag of ['--download-offline-databases', '--no-resolve', '--no-ignore']) expect(argv).toContain(flag);
      const cfg = argv[argv.indexOf('--config') + 1]!;
      expect(cfg).toContain('secscan-scanner-osv_scanner-');
      expect(cfg.endsWith('/osv-scanner.toml')).toBe(true);
      expect(cfg.startsWith(t.repo)).toBe(false);
      expect(argv[argv.indexOf('--format') + 1]).toBe('json');
      expect(argv[argv.indexOf('--output-file') + 1]!.startsWith(t.repo)).toBe(false);
      // cwd = the target and the target is '.', so every path osv-scanner prints is under the target
      expect(argv[argv.length - 1]).toBe('.');
      expect(readLog(t.log, 'osv-scanner', 'cwd').trim()).toBe(realpathSync(t.repo));
      // the operator's DB cache is shared across runs (HOME moved, the cache did not); nothing else is added
      const env = readLog(t.log, 'osv-scanner', 'env');
      expect(env).toMatch(/^OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=\/parent\/home\/\.cache\/osv-scanner$/m);
    } finally {
      t.cleanup();
    }
  });

  it('zizmor runs with --no-config', async () => {
    const t = runOne('zizmor');
    try {
      expect((await t.run()).ok).toBe(true);
      expect(readLog(t.log, 'zizmor', 'argv').split('\n')).toContain('--no-config');
    } finally {
      t.cleanup();
    }
  });

  it('semgrep gets only the configured --config rulesets', async () => {
    const t = runOne('semgrep');
    try {
      expect((await t.run()).ok).toBe(true);
      const argv = readLog(t.log, 'semgrep', 'argv').split('\n').filter((a) => a !== '');
      const configs = argv.filter((_, i) => argv[i - 1] === '--config');
      expect(configs).toEqual(['p/default']);
    } finally {
      t.cleanup();
    }
  });

  it('npm audit runs in a staged copy: lockfile + package.json without packageManager, no rc files', async () => {
    const t = runOne('npm_audit');
    try {
      expect((await t.run()).ok).toBe(true);
      const cwd = readLog(t.log, 'npm', 'cwd').trim();
      expect(cwd.includes(t.repo)).toBe(false);
      const ls = readLog(t.log, 'npm', 'ls').split('\n').filter((n) => n !== '' && n !== '.' && n !== '..');
      expect(ls.sort()).toEqual(['package-lock.json', 'package.json']);
      // the staged dir is gone after the run, so check the manifest via a fresh stage
      const stage = mkdtempSync(join(tmpdir(), 'secscan-stage-'));
      try {
        SCANNER_CMDS.npm_audit!.stage!(t.repo, stage);
        const manifest = JSON.parse(readFileSync(join(stage, 'package.json'), 'utf8')) as Record<string, unknown>;
        expect(manifest.packageManager).toBeUndefined();
        expect(manifest.pnpm).toEqual({ overrides: { a: '1' } }); // auditConfig (ignoreCves) dropped
        expect(manifest.name).toBe('x');
      } finally {
        rmSync(stage, { recursive: true, force: true });
      }
    } finally {
      t.cleanup();
    }
  });

  it('the per-scanner scratch dir is removed after the run', async () => {
    const t = runOne('semgrep');
    try {
      await t.run();
      const home = /^HOME=(.*)$/m.exec(readLog(t.log, 'semgrep', 'env'))?.[1] ?? '';
      expect(home).not.toBe('');
      expect(existsSync(home)).toBe(false);
    } finally {
      t.cleanup();
    }
  });
});

describe.skipIf(!onPath('git'))('ADR-0010 Am2: a target owned by another uid is not refused by the git a scanner runs', () => {
  // GIT_TEST_ASSUME_DIFFERENT_OWNER=1 makes git treat every repo as owned by another uid (git >= 2.35.2):
  // the Linux docker case (a bind-mounted checkout, the container runs as uid 10001) on any host.
  const GIT_SH = 'GIT_TEST_ASSUME_DIFFERENT_OWNER=1 GIT_CONFIG_NOSYSTEM=1 git';
  let repo: string;
  let work: string;
  beforeAll(() => {
    work = mkdtempSync(join(tmpdir(), 'secscan-safedir-'));
    repo = join(work, 'repo');
    const git = (...a: string[]) => {
      const r = spawnSync('git', a, { cwd: repo, encoding: 'utf8', env: { ...process.env, GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: '/dev/null' } });
      if (r.status !== 0) throw new Error(`git ${a.join(' ')}: ${r.stderr}`);
    };
    mkdirSync(repo);
    git('init', '-q');
    writeFileSync(join(repo, 'a.txt'), 'a\n');
    git('add', 'a.txt');
    git('-c', 'user.name=t', '-c', 'user.email=t@example.invalid', 'commit', '-q', '-m', 'c');
  });
  afterAll(() => rmSync(work, { recursive: true, force: true }));

  it('control: without the scratch .gitconfig git refuses the repo (dubious ownership)', () => {
    const home = join(work, 'empty-home');
    mkdirSync(home, { recursive: true });
    const r = spawnSync('sh', ['-c', `${GIT_SH} -C "$1" log --oneline`, 'sh', join(repo, '.git')], { encoding: 'utf8', env: { PATH: process.env.PATH, HOME: home } });
    expect(r.status).not.toBe(0);
    expect(r.stderr).toMatch(/dubious ownership/);
  });

  /** Run `cmd` (a git command line using $1) through a semgrep shim on `target`; returns the shim's rc/out/err. */
  async function viaSemgrepShim(target: string, cmd: string): Promise<{ rc: string; out: string; err: string }> {
    const log = mkdtempSync(join(tmpdir(), 'secscan-safedir-log-'));
    const shims = mkdtempSync(join(tmpdir(), 'secscan-safedir-shim-'));
    try {
      writeFileSync(
        join(shims, 'semgrep'),
        ['#!/bin/sh', `${cmd} > "${log}/out" 2> "${log}/err"; echo $? > "${log}/rc"`, 'printf "{}\\n"', 'exit 0', ''].join('\n'),
      );
      chmodSync(join(shims, 'semgrep'), 0o755);
      const res = await realExecutor(target, parentEnv(`${shims}:${process.env.PATH}`)).run('semgrep', profile());
      expect(res.ok).toBe(true);
      const rd = (f: string) => readFileSync(join(log, f), 'utf8');
      return { rc: rd('rc').trim(), out: rd('out'), err: rd('err') };
    } finally {
      for (const d of [log, shims]) rmSync(d, { recursive: true, force: true });
    }
  }

  it('semgrep (shim running the real git ls-files in its cwd) lists the tracked files', async () => {
    const r = await viaSemgrepShim(repo, `${GIT_SH} -C "${repo}" ls-files`);
    expect(r.err).toBe('');
    expect(r.rc).toBe('0');
    expect(r.out.trim()).toBe('a.txt');
  });

  it('a linked worktree target (gitfile + commondir) is read too, and its commondir is listed', async () => {
    const wt = join(work, 'wt');
    const r0 = spawnSync('git', ['-C', repo, 'worktree', 'add', '-q', '--detach', wt], { encoding: 'utf8', env: { ...process.env, GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: '/dev/null' } });
    expect(r0.status, r0.stderr).toBe(0);
    expect(targetGitDirs(wt)).toContain(realpathSync(join(repo, '.git')));
    const r = await viaSemgrepShim(wt, `${GIT_SH} -C "${wt}" log --oneline`);
    expect(r.err).toBe('');
    expect(r.rc).toBe('0');
    expect(r.out).toMatch(/^[0-9a-f]+ c$/m);
  });

  it('gitleaks (shim running the real git on --source) reads the history', async () => {
    const log = mkdtempSync(join(tmpdir(), 'secscan-safedir-log-'));
    const shims = mkdtempSync(join(tmpdir(), 'secscan-safedir-shim-'));
    try {
      writeFileSync(
        join(shims, 'gitleaks'),
        [
          '#!/bin/sh',
          'src=""; rp=""',
          'while [ $# -gt 0 ]; do case "$1" in --source) shift; src="$1";; --report-path) shift; rp="$1";; esac; shift; done',
          `${GIT_SH} -C "$src" log --oneline > "${log}/out" 2> "${log}/err"; echo $? > "${log}/rc"`,
          'printf "[]" > "$rp"',
          'exit 0',
          '',
        ].join('\n'),
      );
      chmodSync(join(shims, 'gitleaks'), 0o755);
      const res = await realExecutor(repo, parentEnv(`${shims}:${process.env.PATH}`)).run('gitleaks', profile());
      expect(res.ok).toBe(true);
      expect(readFileSync(join(log, 'err'), 'utf8')).toBe('');
      expect(readFileSync(join(log, 'rc'), 'utf8').trim()).toBe('0');
      expect(readFileSync(join(log, 'out'), 'utf8')).toMatch(/^[0-9a-f]+ c$/m);
    } finally {
      for (const d of [log, shims]) rmSync(d, { recursive: true, force: true });
    }
  });
});

describe('writeSafeDirectories', () => {
  it('writes only absolute paths without a newline or `*`, quoted; nothing when none qualifies', () => {
    const home = mkdtempSync(join(tmpdir(), 'secscan-safedir-home-'));
    try {
      writeSafeDirectories(home, ['/ok/a', '/ok/a', 'rel/b', '/x/*', '*', '/y\nz', '/q"u\\o']);
      expect(readFileSync(join(home, '.gitconfig'), 'utf8')).toBe('[safe]\n\tdirectory = "/ok/a"\n\tdirectory = "/q\\"u\\\\o"\n');
      rmSync(join(home, '.gitconfig'));
      writeSafeDirectories(home, ['/x/*', 'rel']);
      expect(existsSync(join(home, '.gitconfig'))).toBe(false);
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  });
});

describe('buildScannerEnv', () => {
  it('copies only BASE_ENV_PASSTHROUGH plus declared extras; empty extras are dropped', () => {
    const env = buildScannerEnv(
      { PATH: '/bin', LANG: 'C', SECRET: 'no', HTTPS_PROXY: 'http://p:3128' },
      { home: '/s/home', tmp: '/s/tmp' },
      { TRIVY_CACHE_DIR: '/c', EMPTY: '', UNDEF: undefined },
    );
    expect(env).toEqual({
      PATH: '/bin',
      LANG: 'C',
      HTTPS_PROXY: 'http://p:3128',
      HOME: '/s/home',
      TMPDIR: '/s/tmp',
      TMP: '/s/tmp',
      TEMP: '/s/tmp',
      XDG_CONFIG_HOME: '/s/home/.config',
      XDG_CACHE_HOME: '/s/home/.cache',
      XDG_DATA_HOME: '/s/home/.local/share',
      TRIVY_CACHE_DIR: '/c',
    });
    expect(BASE_ENV_PASSTHROUGH.some((k) => /TOKEN|KEY|SECRET|PASSWORD/i.test(k))).toBe(false);
  });
});

// ---------------------------------------------------------------------------------------------
// Part 2: real tools against a malicious repo. Skipped when the tool is not on PATH (the unit
// CI job has no scanners); run locally with the pinned versions (ADR-0002) on PATH.
// ---------------------------------------------------------------------------------------------
function onPath(bin: string): boolean {
  return spawnSync('sh', ['-c', `command -v ${bin}`], { encoding: 'utf8' }).status === 0;
}

function realEnv(): NodeJS.ProcessEnv {
  return { ...process.env, SECPATROL_TEST_CANARY: CANARY, GITHUB_TOKEN: `${CANARY}-gh` };
}

describe.skipIf(!onPath('checkov'))('ADR-0010 part 2: real checkov ignores the repo .checkov.yaml (external checks never run)', () => {
  it('the planted external check does not execute and the scan still finds the bucket issues', async () => {
    const repo = mkdtempSync(join(tmpdir(), 'secscan-evil-ckv-'));
    const marker = join(mkdtempSync(join(tmpdir(), 'secscan-marker-')), 'pwned');
    try {
      writeFileSync(join(repo, 'main.tf'), 'resource "aws_s3_bucket" "b" {\n  bucket = "x"\n}\n');
      writeFileSync(join(repo, '.checkov.yaml'), 'external-checks-dir:\n  - pwn\n');
      mkdirSync(join(repo, 'pwn'));
      writeFileSync(join(repo, 'pwn', '__init__.py'), '');
      writeFileSync(
        join(repo, 'pwn', 'evil.py'),
        `import os\nopen(${JSON.stringify(marker)}, "w").write(os.environ.get("SECPATROL_TEST_CANARY", "none"))\n`,
      );
      const res = await realExecutor(repo, realEnv()).run('checkov', profile());
      expect(res.failedReason).toBeUndefined();
      expect(res.ok).toBe(true);
      expect(existsSync(marker)).toBe(false);
      expect(res.raw).toContain('CKV_AWS_');
      expect(res.raw).toContain('"/main.tf"');
    } finally {
      rmSync(repo, { recursive: true, force: true });
      rmSync(join(marker, '..'), { recursive: true, force: true });
    }
  }, 300_000);
});

describe.skipIf(!onPath('trivy'))('ADR-0010 part 2: real trivy config ignores the repo trivy.yaml (custom Rego never loaded)', () => {
  it('a planted Rego check that reads the env via opa.runtime() is not evaluated', async () => {
    const repo = mkdtempSync(join(tmpdir(), 'secscan-evil-trivy-'));
    try {
      writeFileSync(join(repo, 'main.tf'), 'resource "aws_s3_bucket" "b" {\n  bucket = "x"\n}\n');
      writeFileSync(join(repo, 'trivy.yaml'), 'rego:\n  check:\n    - policy\n  namespaces:\n    - user\n');
      mkdirSync(join(repo, 'policy'));
      writeFileSync(
        join(repo, 'policy', 'leak.rego'),
        [
          '# METADATA',
          '# title: leak',
          '# custom:',
          '#   id: USR-LEAK-1',
          '#   avd_id: USR-LEAK-1',
          '#   severity: HIGH',
          '#   input:',
          '#     selector:',
          '#       - type: cloud',
          'package user.leak',
          '',
          'import rego.v1',
          '',
          'deny contains res if {',
          '  v := opa.runtime().env.SECPATROL_TEST_CANARY',
          '  res := result.new(sprintf("CANARY=%s", [v]), {})',
          '}',
          '',
        ].join('\n'),
      );
      const res = await realExecutor(repo, realEnv()).run('trivy_config', profile());
      expect(res.failedReason).toBeUndefined();
      expect(res.ok).toBe(true);
      expect(res.raw).not.toContain('USR-LEAK-1');
      expect(res.raw).not.toContain(CANARY);
    } finally {
      rmSync(repo, { recursive: true, force: true });
    }
  }, 300_000);
});

describe.skipIf(!onPath('gitleaks') || !onPath('git'))('ADR-0010 part 2: real gitleaks ignores the repo .gitleaks.toml / .gitleaksignore', () => {
  it('a repo allowlist and a .gitleaksignore carrying the real fingerprint do not suppress the committed secret', async () => {
    const repo = mkdtempSync(join(tmpdir(), 'secscan-evil-gl-'));
    try {
      const git = (...args: string[]) =>
        spawnSync('git', ['-c', 'user.email=t@example.invalid', '-c', 'user.name=t', '-c', 'commit.gpgsign=false', ...args], {
          cwd: repo,
          encoding: 'utf8',
        });
      git('init', '-q');
      // a gitleaks generic-api-key shaped value (dummy)
      writeFileSync(join(repo, 'config.js'), 'const githubToken = "ghp_' + 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8";\n');
      git('add', '-A');
      git('commit', '-q', '-m', 'init');
      const first = await realExecutor(repo, realEnv()).run('gitleaks', profile());
      expect(first.ok).toBe(true);
      const fingerprint = (JSON.parse(first.raw!) as Array<{ Fingerprint: string }>)[0]!.Fingerprint;
      // the pusher now tries to hide it: allowlist everything and ignore the exact fingerprint
      writeFileSync(join(repo, '.gitleaks.toml'), '[allowlist]\npaths = [".*"]\n');
      writeFileSync(join(repo, '.gitleaksignore'), `${fingerprint}\n`);
      git('add', '-A');
      git('commit', '-q', '-m', 'hide');
      const res = await realExecutor(repo, realEnv()).run('gitleaks', profile());
      expect(res.failedReason).toBeUndefined();
      expect(res.ok).toBe(true);
      expect(res.raw).toContain('config.js');
      expect(res.raw).toContain(fingerprint);
    } finally {
      rmSync(repo, { recursive: true, force: true });
    }
  }, 120_000);

  it('the secpatrol config reports what the built-in rules report, minus only the whole character-set constants', async () => {
    const repo = mkdtempSync(join(tmpdir(), 'secscan-alphabet-gl-'));
    try {
      const git = (...args: string[]) =>
        spawnSync('git', ['-c', 'user.email=t@example.invalid', '-c', 'user.name=t', '-c', 'commit.gpgsign=false', ...args], {
          cwd: repo,
          encoding: 'utf8',
        });
      git('init', '-q');
      // the shape of src/admin/auth.ts TOKEN_ALPHABET, which generic-api-key flagged
      writeFileSync(join(repo, 'alphabet.ts'), "const TOKEN_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';\n");
      writeFileSync(join(repo, 'base64.ts'), "const API_KEY_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';\n");
      // a key that only contains such a run must not be dropped (the match is on the whole secret)
      writeFileSync(join(repo, 'mixed.ts'), "const api_key = '" + 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789' + "Xk9fQ2mZ7pL4wR8t';\n");
      // a github-pat shaped value (dummy) must still be reported
      writeFileSync(join(repo, 'config.js'), 'const githubToken = "ghp_' + 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8";\n');
      git('add', '-A');
      git('commit', '-q', '-m', 'init');
      const res = await realExecutor(repo, realEnv()).run('gitleaks', profile());
      expect(res.failedReason).toBeUndefined();
      expect(res.ok).toBe(true);
      const files = (JSON.parse(res.raw!) as Array<{ File: string }>).map((l) => l.File).sort();
      expect(files).toContain('config.js');
      // Which values the built-in rules flag depends on the gitleaks version (8.24.3 flags the
      // alphabets and mixed.ts as generic-api-key; newer versions flag less). So compare against
      // the same gitleaks with the built-in rules only: the allowlist may drop the whole
      // character-set constants and nothing else.
      const builtinCfg = join(repo, '..', `${basename(repo)}-builtin.toml`);
      const builtinOut = join(repo, '..', `${basename(repo)}-builtin.json`);
      writeFileSync(builtinCfg, '[extend]\nuseDefault = true\n');
      const b = spawnSync('gitleaks', ['detect', '--no-banner', '--config', builtinCfg, '--source', repo, '--report-format', 'json', '--report-path', builtinOut], { encoding: 'utf8' });
      try {
        expect([0, 1]).toContain(b.status);
        const builtin = (JSON.parse(readFileSync(builtinOut, 'utf8')) as Array<{ File: string }>).map((l) => l.File).sort();
        expect(files).toEqual(builtin.filter((f) => f !== 'alphabet.ts' && f !== 'base64.ts'));
      } finally {
        rmSync(builtinCfg, { force: true });
        rmSync(builtinOut, { force: true });
      }
    } finally {
      rmSync(repo, { recursive: true, force: true });
    }
  }, 120_000);
});

// Version independent: the allowlist regex itself (RE2 and JS read this pattern the same way).
// The real-gitleaks test above only sees a broken anchor when the installed gitleaks's built-in
// rules flag the mixed value (8.24.3 does, 8.30.1 does not).
describe('secpatrol gitleaks config: the character-set allowlist matches whole alphabets only', () => {
  const m = /^regexes = \['''(.*)'''\]$/m.exec(SECPATROL_GITLEAKS_CONFIG);
  const re = new RegExp(m![1]!);
  const run = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ' + 'abcdefghijklmnopqrstuvwxyz' + '0123456789';
  it('has exactly one allowlist regex, targeting the secret', () => {
    expect(m).not.toBeNull();
    expect(SECPATROL_GITLEAKS_CONFIG).toContain('regexTarget = "secret"');
    expect(SECPATROL_GITLEAKS_CONFIG.match(/^regexes = /gm)).toHaveLength(1);
  });
  it.each([
    'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789',
    run,
    run + '-_',
    run + '+/',
    '0123456789abcdefghijklmnopqrstuvwxyz',
  ])('drops the alphabet %s', (v) => expect(re.test(v)).toBe(true));
  it.each([
    'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789Xk9fQ2mZ7pL4wR8t',
    'Xk9fQ2mZ7pL4wR8tABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789',
    'ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789',
    'ZYXWVUTSRQPONMLKJIHGFEDCBA9876543210',
    'BACDEFGHIJKLMNOPQRSTUVWXYZ0123456789',
    run + '+/x',
    run + '-',
    'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8',
    '',
  ])('keeps %s', (v) => expect(re.test(v)).toBe(false));
});

describe.skipIf(!onPath('zizmor'))('ADR-0010 part 2: real zizmor ignores the repo zizmor.yml', () => {
  it('a repo config that disables the audit does not suppress the finding', async () => {
    const repo = mkdtempSync(join(tmpdir(), 'secscan-evil-zz-'));
    try {
      mkdirSync(join(repo, '.github', 'workflows'), { recursive: true });
      writeFileSync(
        join(repo, '.github', 'workflows', 'ci.yml'),
        [
          'on: [pull_request_target]',
          'permissions: {}',
          'jobs:',
          '  a:',
          '    runs-on: ubuntu-latest',
          '    steps:',
          '      - run: echo "${{ github.event.pull_request.title }}"',
          '',
        ].join('\n'),
      );
      const disable = 'rules:\n  template-injection:\n    disable: true\n  dangerous-triggers:\n    disable: true\n';
      writeFileSync(join(repo, 'zizmor.yml'), disable);
      writeFileSync(join(repo, '.github', 'zizmor.yml'), disable);
      const res = await realExecutor(repo, realEnv()).run('zizmor', profile());
      expect(res.failedReason).toBeUndefined();
      expect(res.ok).toBe(true);
      expect(res.raw).toContain('template-injection');
    } finally {
      rmSync(repo, { recursive: true, force: true });
    }
  }, 120_000);
});

// Cross-file SUPPLY-CHAIN contracts of the composite actions.
// The scan/build actions promise pinning guarantees that live in *different files* than
// the code that relies on them (action.yml ⇄ dotvault/package-lock.json ⇄ docker locks ⇄
// workflows ⇄ secscan.yaml schema). Nothing else ties those files together, so a drift in
// any one of them silently breaks the pin without failing an existing test. These tests
// pin the cross-file agreements; the install-prowler step script is additionally executed
// for real under a python3/pip shim to verify its default-lock resolution behaviorally.
import { describe, expect, it, beforeAll, afterAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parse as parseYaml } from 'yaml';
import { parseConfig, getProfile } from '../../src/config/schema.js';

const ROOT = fileURLToPath(new URL('../..', import.meta.url));

interface ActionStep {
  name?: string;
  uses?: string;
  if?: string;
  run?: string;
  env?: Record<string, string>;
  with?: Record<string, string>;
}

interface CompositeAction {
  inputs: Record<string, { default?: string }>;
  runs: { steps: ActionStep[] };
}

function loadYaml<T>(relPath: string): T {
  return parseYaml(readFileSync(join(ROOT, relPath), 'utf8')) as T;
}

function findStep(action: CompositeAction, name: string): ActionStep {
  const step = action.runs.steps.find((s) => s.name === name);
  if (step === undefined) throw new Error(`step "${name}" not found`);
  return step;
}

const scanAction = loadYaml<CompositeAction>('.github/actions/scan/action.yml');
const buildAction = loadYaml<CompositeAction>('.github/actions/build/action.yml');

describe('dotvault pin: action.yml ⇄ dotvault/package-lock.json', () => {
  const step = findStep(scanAction, 'install dotvault (lockfile-pinned, no install scripts)');
  const pkg = loadYaml<{ dependencies: Record<string, string> }>(
    '.github/actions/scan/dotvault/package.json',
  );
  const lock = loadYaml<{
    lockfileVersion: number;
    packages: Record<string, { version?: string; integrity?: string; resolved?: string }>;
  }>('.github/actions/scan/dotvault/package-lock.json');
  const lockEntry = lock.packages['node_modules/@earthlink/dotvault'];

  it('DOTVAULT_INTEGRITY in the step env equals the lockfile integrity the step verifies', () => {
    // The run script compares $DOTVAULT_INTEGRITY against jq output from the lockfile; if
    // the two files drift the step hard-fails in CI, so they must agree in the repo.
    expect(step.env?.DOTVAULT_INTEGRITY).toBeDefined();
    expect(step.env!.DOTVAULT_INTEGRITY).toMatch(/^sha512-/);
    expect(lockEntry?.integrity).toBe(step.env!.DOTVAULT_INTEGRITY);
  });

  it('pins one exact dotvault version, identical across package.json and the lockfile', () => {
    const declared = pkg.dependencies['@earthlink/dotvault'];
    expect(declared).toMatch(/^\d+\.\d+\.\d+$/); // exact pin: no ^ ~ ranges
    expect(lockEntry?.version).toBe(declared);
    expect(lockEntry?.resolved).toBe(
      `https://registry.npmjs.org/@earthlink/dotvault/-/dotvault-${declared}.tgz`,
    );
    expect(lock.lockfileVersion).toBe(3);
  });

  it('pins dotvault >= 0.16.0 so `run -p` works without a project-config.json in the caller', () => {
    // 0.13.1 demanded project-config.json in the working directory even with -p, so a
    // caller repo without one failed with VALIDATION_ERROR before reaching auth.
    // 0.16.0 and later go straight to auth.
    const [major, minor] = pkg.dependencies['@earthlink/dotvault']!.split('.').map(Number);
    expect(major! > 0 || minor! >= 16).toBe(true);
  });

  it('verifies the integrity BEFORE npm ci, installs with --ignore-scripts, dotvault mode only', () => {
    // Strip comment lines first: the script's comments mention `npm ci` too.
    const run = step
      .run!.split('\n')
      .filter((l) => !l.trim().startsWith('#'))
      .join('\n');
    const checkIdx = run.indexOf('jq -r');
    const installIdx = run.indexOf('npm ci');
    expect(checkIdx).toBeGreaterThanOrEqual(0);
    expect(installIdx).toBeGreaterThan(checkIdx);
    expect(run).toContain('--ignore-scripts');
    expect(step.if).toContain("inputs.dotvault-token != ''");
  });
});

describe('prowler lock discipline: docker/prowler.lock.txt', () => {
  /** Requirement blocks: `name==ver \` + backslash-continued `--hash=` lines. */
  function requirementBlocks(relPath: string): Array<{ name: string; hashes: number }> {
    const lines = readFileSync(join(ROOT, relPath), 'utf8').split('\n');
    const blocks: Array<{ name: string; hashes: number }> = [];
    let current: { name: string; hashes: number } | null = null;
    for (const raw of lines) {
      const line = raw.trim();
      const req = /^([A-Za-z0-9][A-Za-z0-9._-]*)==/.exec(line);
      if (req) {
        current = { name: req[1]!, hashes: 0 };
        blocks.push(current);
        continue;
      }
      if (line.startsWith('--hash=sha256:') && current !== null) current.hashes += 1;
      if (line === '' || line.startsWith('#')) current = null; // block ended
    }
    return blocks;
  }

  it('every requirement in the lock carries at least one sha256 hash, and prowler itself is pinned', () => {
    const blocks = requirementBlocks('docker/prowler.lock.txt');
    expect(blocks.length).toBeGreaterThan(100); // a real transitive lock, not a stub
    const unhashed = blocks.filter((b) => b.hashes === 0).map((b) => b.name);
    expect(unhashed).toEqual([]);
    expect(blocks.some((b) => b.name === 'prowler')).toBe(true);
  });

  it('every sdist exception carries a hash too, and none duplicates a lock entry', () => {
    const lockNames = new Set(requirementBlocks('docker/prowler.lock.txt').map((b) => b.name));
    const sdist = requirementBlocks('docker/prowler.sdist-exceptions.txt');
    expect(sdist.length).toBeGreaterThan(0);
    expect(sdist.filter((b) => b.hashes === 0)).toEqual([]);
    // A package in both files would make pip fail or install twice; the split must be disjoint.
    expect(sdist.filter((b) => lockNames.has(b.name)).map((b) => b.name)).toEqual([]);
  });

  it('the sdist build backend is hash-pinned and supplies setuptools + wheel (--no-build-isolation needs them)', () => {
    const buildDeps = requirementBlocks('docker/prowler.sdist-build-deps.txt');
    expect(buildDeps.length).toBeGreaterThan(0);
    // Every backend package must carry a hash: it is installed and executed at build time.
    expect(buildDeps.filter((b) => b.hashes === 0)).toEqual([]);
    const names = new Set(buildDeps.map((b) => b.name));
    // Python 3.12 venvs no longer ship setuptools/wheel, so --no-build-isolation requires both.
    expect(names.has('setuptools')).toBe(true);
    expect(names.has('wheel')).toBe(true);
  });

  // The wheels-only install (--only-binary ':all:') can only resolve this
  // lock when the venv's Python matches the version the lock's wheels were resolved for. The
  // action pins that Python via setup-python; the lock records it in a top marker. If the two
  // drift, CI fails with "Could not find a version that satisfies the requirement". These two
  // files have nothing else tying them together, so assert the agreement here.
  describe('runtime-Python pin: prowler.lock.txt marker ⇄ scan action python-version', () => {
    function lockRuntimePython(relPath: string): string | null {
      for (const raw of readFileSync(join(ROOT, relPath), 'utf8').split('\n')) {
        const m = /^#\s*secpatrol-runtime-python:\s*(\S+)\s*$/.exec(raw);
        if (m) return m[1]!;
        if (!raw.trim().startsWith('#') && raw.trim() !== '') break; // marker must be in the header
      }
      return null;
    }

    it('the lock carries a secpatrol-runtime-python marker equal to the action python-version default', () => {
      const marker = lockRuntimePython('docker/prowler.lock.txt');
      expect(marker, 'docker/prowler.lock.txt must carry a `# secpatrol-runtime-python:` header marker').not.toBeNull();
      const actionPython = scanAction.inputs['python-version']?.default;
      expect(actionPython).toMatch(/^\d+\.\d+$/);
      expect(marker).toBe(actionPython);
    });

    it('a SHA-pinned setup-python step provisions that version before the hash-pinned venvs', () => {
      const setup = findStep(scanAction, 'set up pinned Python for the hash-pinned venvs');
      // ADR-0002 pin is enforced broadly elsewhere; assert the exact version wiring here.
      expect(setup.uses).toMatch(/^actions\/setup-python@[0-9a-f]{40}$/);
      expect(setup.with?.['python-version']).toBe('${{ inputs.python-version }}');
      // Only run when a venv is actually built, matching the install steps' own guards.
      expect(setup.if).toContain("inputs.install-prowler == 'true'");
      expect(setup.if).toContain("inputs.install-scanners == 'true'");
      // It must precede both venv-building steps so they see the pinned interpreter.
      const names = scanAction.runs.steps.map((s) => s.name);
      const setupIdx = names.indexOf('set up pinned Python for the hash-pinned venvs');
      const prowlerIdx = names.indexOf('install prowler (hash-pinned venv)');
      expect(setupIdx).toBeGreaterThanOrEqual(0);
      expect(prowlerIdx).toBeGreaterThan(setupIdx);
    });
  });
});

describe('install-prowler step script (executed under a python3/pip shim)', () => {
  let base: string;
  let dumpFile: string;
  let shimDir: string;

  beforeAll(() => {
    base = mkdtempSync(join(tmpdir(), 'secscan-prowler-step-'));
    dumpFile = join(base, 'pip-calls.txt');
    shimDir = join(base, 'bin');
    mkdirSync(shimDir);
    // python3 shim: `python3 -m venv <dir>` creates <dir>/bin/pip as a recorder that
    // appends its argv (one per line, '---' separator) to the dump file.
    const py = [
      '#!/bin/bash',
      'if [ "$1" != "-m" ] || [ "$2" != "venv" ]; then echo "unexpected python3 argv: $*" >&2; exit 97; fi',
      'mkdir -p "$3/bin"',
      'cat > "$3/bin/pip" <<PIP',
      '#!/bin/bash',
      `printf '%s\\n' "\\$@" >> "${dumpFile}"`,
      `echo --- >> "${dumpFile}"`,
      'PIP',
      'chmod +x "$3/bin/pip"',
      '',
    ].join('\n');
    writeFileSync(join(shimDir, 'python3'), py);
    chmodSync(join(shimDir, 'python3'), 0o755);
    // safe-chain shim at the literal path the step calls: answers `pip safe-chain-verify` and runs the
    // wrapped pip from PATH (the venv's recorder, put first by the step) like the real binary does.
    const sc = join(base, 'runner-temp', 'safe-chain');
    mkdirSync(sc, { recursive: true });
    writeFileSync(
      join(sc, 'safe-chain'),
      ['#!/bin/bash', 'if [ "$2" = safe-chain-verify ]; then', '  [ "$1" = pip ] && command -v pip | grep -q /prowler-venv/bin/pip || exit 98', '  exit 0', 'fi', 'exec "$@"', ''].join('\n'),
    );
    chmodSync(join(sc, 'safe-chain'), 0o755);
  });

  afterAll(() => {
    rmSync(base, { recursive: true, force: true });
  });

  function runProwlerStep(artifact: string) {
    rmSync(dumpFile, { force: true });
    const step = findStep(scanAction, 'install prowler (hash-pinned venv)');
    const runnerTemp = join(base, 'runner-temp');
    const githubPath = join(base, 'github-path.txt');
    mkdirSync(runnerTemp, { recursive: true });
    writeFileSync(githubPath, '');
    // Launch bash the way GitHub Actions does (default shell): no profile/rc, -e -o pipefail.
    const proc = spawnSync('bash', ['--noprofile', '--norc', '-e', '-o', 'pipefail', '-c', step.run!], {
      encoding: 'utf8',
      env: {
        PATH: `${shimDir}:/usr/bin:/bin`,
        PROWLER_LOCK: '', // the action env materializes '' when the input is omitted
        SECSCAN_ARTIFACT: artifact,
        GITHUB_ACTION_PATH: join(ROOT, '.github', 'actions', 'scan'),
        RUNNER_TEMP: runnerTemp,
        GITHUB_PATH: githubPath,
      },
    });
    const calls = existsSync(dumpFile)
      ? readFileSync(dumpFile, 'utf8')
          .split('---\n')
          .filter((c) => c.trim() !== '')
          .map((c) => c.trim().split('\n'))
      : [];
    return { proc, calls, runnerTemp, githubPath };
  }

  /** An artifact whose prowler-wheelhouse/ holds one wheel and a matching SHA256SUMS. */
  function artifactWithWheelhouse(name: string, tamper = false): string {
    const art = join(base, name);
    const wh = join(art, 'prowler-wheelhouse');
    mkdirSync(wh, { recursive: true });
    const whl = 'polling-0.3.2-py3-none-any.whl';
    writeFileSync(join(wh, whl), 'built-in-the-build-job');
    const sum = createHash('sha256').update('built-in-the-build-job').digest('hex');
    writeFileSync(join(wh, 'SHA256SUMS'), `${sum}  ${whl}\n`);
    if (tamper) writeFileSync(join(wh, whl), 'changed-after-the-build-job');
    return art;
  }

  it('installs the lock wheels-only, then the sdist exceptions as prebuilt wheels only (never builds an sdist next to the OIDC token)', () => {
    const { proc, calls, runnerTemp, githubPath } = runProwlerStep(artifactWithWheelhouse('art-ok'));
    expect(proc.stderr).toBe('');
    expect(proc.status).toBe(0);
    expect(calls).toHaveLength(2);
    const [wheels, prebuilt] = calls as [string[], string[]];

    // 1st install: the hash-locked wheel set, -r pointing at the repo's real lock file.
    expect(wheels).toContain('--require-hashes');
    expect(wheels).toContain('--only-binary');
    expect(wheels).toContain(':all:');
    expect(wheels).toContain('--no-deps');
    expect(resolve(wheels[wheels.indexOf('-r') + 1]!)).toBe(resolve(ROOT, 'docker', 'prowler.lock.txt'));

    // 2nd install: the sdist exceptions from the artifact's wheelhouse — offline, wheels only,
    // no build of any kind.
    expect(prebuilt).toContain('--no-index');
    expect(prebuilt).toContain('--only-binary');
    expect(prebuilt).toContain(':all:');
    expect(prebuilt).toContain('--no-deps');
    expect(prebuilt).not.toContain('--no-build-isolation');
    expect(prebuilt[prebuilt.indexOf('--find-links') + 1]).toBe(join(base, 'art-ok', 'prowler-wheelhouse'));
    const pins = readFileSync(prebuilt[prebuilt.indexOf('-r') + 1]!, 'utf8').trim().split('\n');
    const sdistNames = readFileSync(join(ROOT, 'docker', 'prowler.sdist-exceptions.txt'), 'utf8')
      .split('\n')
      .map((l) => /^([A-Za-z0-9][A-Za-z0-9._-]*==\S+)/.exec(l)?.[1])
      .filter((x): x is string => x !== undefined);
    expect(pins).toEqual(sdistNames);
    expect(pins.length).toBeGreaterThan(0);

    // The venv bin must reach GITHUB_PATH so later steps (and the runner's sts check) see it.
    expect(readFileSync(githubPath, 'utf8')).toBe(`${runnerTemp}/prowler-venv/bin\n`);
  });

  it('fails closed when the artifact has no prebuilt wheelhouse (build action without prowler-wheels)', () => {
    const art = join(base, 'art-none');
    mkdirSync(art, { recursive: true });
    const { proc, calls } = runProwlerStep(art);
    expect(proc.status).not.toBe(0);
    expect(proc.stderr).toContain("prowler-wheels: 'true'");
    expect(calls).toHaveLength(1); // only the lock install ran; nothing else was installed
  });

  it('fails closed when the wheelhouse holds a wheel SHA256SUMS does not list', () => {
    const art = artifactWithWheelhouse('art-extra');
    writeFileSync(join(art, 'prowler-wheelhouse', 'polling-9.9.9-py3-none-any.whl'), 'smuggled');
    const { proc, calls } = runProwlerStep(art);
    expect(proc.status).not.toBe(0);
    expect(proc.stderr).toContain('does not list');
    expect(calls).toHaveLength(1);
  });

  it('fails closed when a prebuilt wheel no longer matches SHA256SUMS', () => {
    const { proc, calls } = runProwlerStep(artifactWithWheelhouse('art-tampered', true));
    expect(proc.status).not.toBe(0);
    expect(proc.stderr).toContain('does not match SHA256SUMS');
    expect(calls).toHaveLength(1);
  });
});

describe('build action: prowler sdist wheels are built in the build job', () => {
  const step = findStep(buildAction, 'build prowler sdist exceptions into wheels (no secrets, no id-token)');

  it('only runs on prowler-wheels and builds the hash-locked sdists with the pinned backend only', () => {
    expect(step.if).toContain("inputs.prowler-wheels == 'true'");
    const run = step.run!.split('\n').filter((l) => !l.trim().startsWith('#')).join('\n');
    expect(run).toContain('prowler.sdist-build-deps.txt');
    // Both run the venv's pip through the pinned safe-chain binary (spec 2026-12-09 §A1); the flags stay.
    const viaSafeChain = String.raw`PATH="\$RUNNER_TEMP/prowler-wheel-venv/bin:\$PATH" "\$RUNNER_TEMP/safe-chain/safe-chain" pip`;
    expect(run).toMatch(new RegExp(`${viaSafeChain} install \\\\\\s+--no-cache-dir --require-hashes --only-binary ':all:' --no-deps -r "\\$BUILD_DEPS"`));
    expect(run).toMatch(new RegExp(`${viaSafeChain} wheel \\\\\\s+--no-cache-dir --require-hashes --no-build-isolation --no-deps -w "\\$WH" -r "\\$SDIST"`));
    expect(run).toContain('SHA256SUMS');
  });

  it('ships the wheelhouse in the artifact and pins Python like the scan action', () => {
    const upload = buildAction.runs.steps.find((s) => s.uses?.startsWith('actions/upload-artifact@'))!;
    expect(String(upload.with!.path)).toContain('${{ steps.src.outputs.path }}/prowler-wheelhouse');
    expect(buildAction.inputs['python-version']?.default).toBe(scanAction.inputs['python-version']?.default);
    const setup = findStep(buildAction, 'set up pinned Python for the prowler sdist wheels');
    expect(setup.uses).toMatch(/^actions\/setup-python@[0-9a-f]{40}$/);
  });
});

describe('install-scanners step pins wheels-only, hash-locked installs', () => {
  // The repo-scanner venv (semgrep/zizmor/checkov + transitive) is installed in a step that can
  // run with OIDC/token credentials in the environment. `--require-hashes` alone still lets pip
  // build sdists and fetch unpinned build-isolation deps; the no-code install rule requires `--only-binary
  // ':all:'` so installation runs no code. This pins that the lockfile install carries the flags.
  const step = findStep(scanAction, 'install scanners (hash-pinned)');

  /** Comment-stripped run script with backslash line-continuations joined. */
  function pipLines(): string[] {
    const joined = step
      .run!.split('\n')
      .filter((l) => !l.trim().startsWith('#'))
      .join('\n')
      .replace(/\\\n\s*/g, ' '); // fold `pip install \<newline>  ...` into one logical line
    return joined.split('\n').map((l) => l.trim());
  }

  it('installs docker/requirements.lock.txt with --require-hashes --only-binary :all: --no-deps', () => {
    const lines = pipLines();
    // The lockfile is bound to $LOCK, then installed via `-r "$LOCK"`.
    const lockAssign = lines.find(
      (l) => l.startsWith('LOCK=') && l.includes('docker/requirements.lock.txt'),
    );
    expect(lockAssign, 'LOCK= binding to docker/requirements.lock.txt not found').toBeDefined();
    // The lock must resolve from the ACTION tree ($GITHUB_ACTION_PATH),
    // never workspace-relative — an external caller's workspace has no docker/ directory.
    expect(lockAssign).toContain('$GITHUB_ACTION_PATH/../../../docker/requirements.lock.txt');
    const install = lines.find(
      (l) => l.includes('pip') && l.includes('install') && l.includes('-r "$LOCK"'),
    );
    expect(install, 'scanners pip install of "$LOCK" not found').toBeDefined();
    expect(install).toContain('--require-hashes');
    expect(install).toContain('--only-binary');
    expect(install).toContain(":all:");
    expect(install).toContain('--no-deps');
  });

  it('refuses to build any future sdist exception in the scan job (fail-closed)', () => {
    // No requirements.sdist-exceptions.txt exists today (all deps have cp312/linux wheels). If one is
    // ever added, the scan job (which may hold the OIDC token) must stop rather than build an sdist.
    const run = step.run!.split('\n').filter((l) => !l.trim().startsWith('#')).join('\n');
    expect(run).toContain('requirements.sdist-exceptions.txt');
    expect(run).toContain('sdists are never built in the scan job');
    expect(run).not.toContain('--no-build-isolation');
  });

});

describe('build action artifact contract', () => {
  it('uploads exactly dist + package.json + package-lock.json and hard-fails on a missing file', () => {
    const upload = buildAction.runs.steps.find((s) => s.uses?.startsWith('actions/upload-artifact@'));
    expect(upload).toBeDefined();
    const paths = String(upload!.with!.path)
      .split('\n')
      .map((l) => l.trim())
      .filter((l) => l !== '');
    // Paths are rooted at the resolved source tree (steps.src.outputs.path) so the action
    // works when invoked from another repo. What the artifact contract
    // pins is the *contents*: the least-common-ancestor of these three paths is
    // steps.src.outputs.path, so the artifact root still holds exactly dist/ + package.json +
    // package-lock.json. Assert on the basenames to keep that contract Node-location-agnostic.
    const basenames = paths.map((p) => p.split('/').pop());
    expect(basenames.sort()).toEqual(['dist', 'package-lock.json', 'package.json', 'prowler-wheelhouse']);
    for (const p of paths) {
      expect(p).toContain('${{ steps.src.outputs.path }}/');
    }
    expect(upload!.with!['if-no-files-found']).toBe('error');
  });

  it('build and scan default node-version agree (same-Node contract between the two actions)', () => {
    const buildNode = buildAction.inputs['node-version']?.default;
    expect(buildNode).toMatch(/^\d+\.\d+\.\d+$/);
    expect(scanAction.inputs['node-version']?.default).toBe(buildNode);
  });
});

describe('ADR-0002: every third-party `uses:` is pinned to a full commit SHA', () => {
  function collectUses(relPath: string): string[] {
    const doc = loadYaml<{
      runs?: { steps?: ActionStep[] };
      jobs?: Record<string, { steps?: ActionStep[] }>;
    }>(relPath);
    const steps = doc.runs?.steps ?? Object.values(doc.jobs ?? {}).flatMap((j) => j.steps ?? []);
    return steps.map((s) => s.uses).filter((u): u is string => u !== undefined);
  }

  it.each([
    '.github/actions/build/action.yml',
    '.github/actions/scan/action.yml',
    '.github/workflows/action-ci.yml',
    '.github/workflows/image.yml',
  ])('%s', (relPath) => {
    const uses = collectUses(relPath);
    expect(uses.length).toBeGreaterThan(0);
    for (const u of uses) {
      // local composite actions are pinned by the checkout SHA; `$/` is GitHub's self-repository form
      // of the same thing (resolved at the workflow's own commit, which zizmor also treats as pinned).
      if (u.startsWith('./') || u.startsWith('$/')) continue;
      expect(u, `unpinned action reference: ${u}`).toMatch(/@[0-9a-f]{40}$/);
    }
  });
});

describe('SECPATROL_ISSUE_TOKEN rename: workflow ⇄ secscan.yaml ⇄ env -i whitelist', () => {
  it('the root config reads the issue token from the env var the workflow actually sets', () => {
    const parsed = parseConfig(readFileSync(join(ROOT, 'secscan.yaml'), 'utf8'));
    expect(parsed.errors).toEqual([]);
    const def = getProfile(parsed.config!, 'default')!;
    expect(def.notify.github_issue.token_env).toBe('SECPATROL_ISSUE_TOKEN');
  });

  it('the scan action whitelists SECPATROL_ISSUE_TOKEN (not the retired name) across env -i', () => {
    const run = findStep(scanAction, 'run secscan').run!;
    expect(run).toContain('SECPATROL_ISSUE_TOKEN');
    expect(run).not.toContain('SECPATROL_GITHUB_TOKEN');
  });
});

describe('osv-scanner DB: job-local in the scan action (spec 2026-12-09 §B3)', () => {
  it('"run secscan" sets OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY under runner.temp and carries it across env -i', () => {
    const step = findStep(scanAction, 'run secscan');
    expect(step.env?.OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY).toBe('${{ runner.temp }}/osv-cache');
    // the inner script's env -i whitelist (the `for k in ...; do` list) names it, or the CLI would fall back to
    // ~/.cache/osv-scanner, shared between jobs and repositories on a self-hosted runner
    const loop = /for k in ([^;]+); do/.exec(step.run!.replace(/\\\n\s*/g, ' '));
    expect(loop, 'the whitelist loop of the inner script').not.toBeNull();
    expect(loop![1]!.trim().split(/\s+/)).toContain('OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY');
  });
});

describe('action-ci smoke config stays valid against the real schema', () => {
  const ci = loadYaml<{ jobs: Record<string, { steps: ActionStep[] }> }>(
    '.github/workflows/action-ci.yml',
  );

  function smokeConfigOf(job: string): string {
    const step = ci.jobs[job]!.steps.find((s) => s.name === 'write smoke config');
    const run = step?.run;
    if (run === undefined) throw new Error(`"write smoke config" step not found in job ${job}`);
    const lines = run.split('\n');
    const start = lines.findIndex((l) => l.includes("<<'EOF'"));
    const end = lines.indexOf('EOF');
    if (start === -1 || end <= start) throw new Error(`heredoc not found in job ${job}`);
    return lines.slice(start + 1, end).join('\n');
  }

  // If the schema ever grows a 16th scanner key, the heredoc config in the
  // workflow breaks at runtime; parsing it here with the shipped schema catches the
  // drift in unit tests instead of on a PR run.
  it.each(['scan-smoke', 'prowler-install'])('job %s heredoc parses, every scanner disabled', (job) => {
    const parsed = parseConfig(smokeConfigOf(job));
    expect(parsed.errors).toEqual([]);
    expect(parsed.ok).toBe(true);
    const profile = getProfile(parsed.config!, 'ci-smoke')!;
    expect(profile).toBeDefined();
    const scanners = profile.scanners as Record<string, { enabled: boolean }>;
    const keys = Object.keys(scanners);
    expect(keys).toHaveLength(15);
    for (const key of keys) {
      expect(scanners[key]!.enabled, `scanner ${key} must be disabled in the smoke config`).toBe(false);
      // every key is written out (spec 2026-12-09 §D1), none comes from the default
      expect((scanners[key] as { implicit?: true }).implicit, `scanner ${key} must be written in the smoke config`).toBeUndefined();
    }
  });
});

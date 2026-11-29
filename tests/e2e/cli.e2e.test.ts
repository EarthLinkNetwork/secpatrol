// tier: A — end-to-end against the BUILT CLI binary (node dist/cli.js) and a real
// vulnerable fixture repo (e2e-targets/vuln-repo). This exercises argv parsing, the real
// subprocess scan executor, report writing, state persistence, and process exit codes.
//
// `npm audit` is a genuinely-real scanner here (it queries the live advisory DB). The other
// scanner binaries are not installed in this environment; an enabled scanner whose binary is
// missing is a FAILURE (exit 2, baseline preserved), never a silent clean.
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, cpSync, symlinkSync, rmSync, writeFileSync, existsSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
const CLI = join(ROOT, 'dist', 'cli.js');
// The checked-in fixture is a plain SUBDIRECTORY of the secpatrol repo: it has no `.git` of its
// own. That is the correct shape for exercising gitleaks's "not a git repository" preflight
// FAILURE (see the dedicated no-.git test below), but it is NOT the shape of a real scan target.
// A real target is a cloned repository whose root carries a `.git`. `vulnRepoGit` (built in
// beforeAll) is that shape — a copy of VULN_REPO turned into a one-commit git repo — and the main
// "run scans vuln-repo" test points at it so gitleaks's preflight passes whether or not the
// gitleaks binary is installed on the host.
const VULN_REPO = join(ROOT, 'e2e-targets', 'vuln-repo');

interface ReportJson {
  profile: string;
  counts: Record<string, number>;
  findings: { scanner: string; ruleId: string; fingerprint: string; location?: { path?: string } }[];
  scannersRun: string[];
  scannersSkipped: { scanner: string; reason: string }[];
  scannersFailed: { scanner: string; reason: string }[];
}

/** True when the given scanner binary resolves on PATH in this environment. */
function hasBin(bin: string): boolean {
  return (spawnSync(bin, ['--version'], { encoding: 'utf8' }).status ?? -1) === 0;
}

let work: string;
// A git-initialized copy of VULN_REPO, created in beforeAll — the realistic "cloned repo" target.
let vulnRepoGit: string;

/** Run the built CLI, returning exit status and stdout (never throws on non-zero exit). */
function runCli(
  args: string[],
  env: Record<string, string> = {},
): { status: number; stdout: string; stderr: string } {
  const r = spawnSync('node', [CLI, ...args], {
    cwd: ROOT,
    encoding: 'utf8',
    env: { ...process.env, ...env },
  });
  return { status: r.status ?? -1, stdout: r.stdout ?? '', stderr: r.stderr ?? '' };
}

function writeConfig(name: string, body: string): string {
  const p = join(work, name);
  writeFileSync(p, body, 'utf8');
  return p;
}

const SCANNERS = `
      npm_audit: { enabled: true }
      semgrep: { enabled: true }
      gitleaks: { enabled: true }
      trivy_fs: { enabled: false }
      zizmor: { enabled: false }
      checkov: { enabled: false }
      trivy_config: { enabled: false }
      terraformer: { enabled: false }
      prowler: { enabled: false }
      zap: { enabled: false }
      nuclei: { enabled: false }
      strix: { enabled: false }
      hexstrike: { enabled: false }`;

// With notify.github_issue enabled (the default) and no token in
// the environment, a run with NEW findings now queues the event and exits 2. The pre-existing
// tests below assert scan/baseline semantics, not notification, so they disable the channel to
// keep their exit-code expectations deterministic; the dedicated outbox e2e exercises the
// enabled-but-unconfigured path explicitly.
const NOTIFY_OFF = `    notify:\n      github_issue: { enabled: false }\n`;

beforeAll(() => {
  // Ensure the binary under test reflects current source. Build output is captured (not
  // discarded) so an environmental failure here — the one class of problem these tests can't
  // distinguish from a product bug (validate exits only 0 or 2; exit 1 can only come from a
  // node-level startup failure) — surfaces its own diagnostics.
  const build = spawnSync('npm', ['run', 'build'], { cwd: ROOT, encoding: 'utf8' });
  if ((build.status ?? -1) !== 0) {
    throw new Error(
      `e2e beforeAll: npm run build failed (status ${build.status})\nstdout:\n${build.stdout}\nstderr:\n${build.stderr}`,
    );
  }
  if (!existsSync(CLI)) {
    throw new Error(`e2e beforeAll: build succeeded but ${CLI} does not exist`);
  }
  work = mkdtempSync(join(tmpdir(), 'secscan-e2e-'));

  // A real scan target is a CLONED repository — its root carries a `.git`.
  // The checked-in fixture is only a subdirectory of the secpatrol repo (no `.git`), so copy it to
  // a temp dir and `git init` / `add` / `commit` it into the same shape a real target has. gitleaks
  // scans git history, so without this its preflight FAILs the target (exit 2) on any host where
  // the gitleaks binary is installed — the exact regression this guards against. Identity is passed
  // with `-c` so the commit never depends on the host's global git config.
  vulnRepoGit = join(work, 'vuln-repo-git');
  cpSync(VULN_REPO, vulnRepoGit, { recursive: true });
  const gitId = ['-c', 'user.name=secpatrol e2e', '-c', 'user.email=e2e@secpatrol.local'];
  const gitSteps: string[][] = [
    ['init', '-b', 'main'],
    ['add', '-A'],
    [...gitId, 'commit', '-m', 'vuln-repo fixture (e2e git-init copy)'],
  ];
  for (const argv of gitSteps) {
    const r = spawnSync('git', argv, { cwd: vulnRepoGit, encoding: 'utf8' });
    if ((r.status ?? -1) !== 0) {
      throw new Error(
        `e2e beforeAll: git ${argv.join(' ')} failed (status ${r.status})\nstdout:\n${r.stdout}\nstderr:\n${r.stderr}`,
      );
    }
  }
  if (!existsSync(join(vulnRepoGit, '.git'))) {
    throw new Error(`e2e beforeAll: git-init copy at ${vulnRepoGit} has no .git`);
  }
}, 120_000);

afterAll(() => {
  if (work && existsSync(work)) rmSync(work, { recursive: true, force: true });
});

describe('secscan CLI e2e (built binary + real vuln-repo)', () => {
  it('validate accepts a well-formed config and rejects a broken one', () => {
    const good = writeConfig(
      'good.yaml',
      `version: 1\nprofiles:\n  default:\n    scanners:${SCANNERS}\n`,
    );
    // Include stderr in the assertion context: src/cli.ts exits only 0 or 2 for validate, so
    // any other status (e.g. 1) is a node/environment startup failure whose message would
    // otherwise be invisible in the test report.
    const goodRes = runCli(['validate', '-c', good]);
    expect({ status: goodRes.status, stderr: goodRes.stderr }).toMatchObject({ status: 0 });

    const bad = writeConfig('bad.yaml', 'version: 1\nprofiles: "not-an-object"\n');
    const badRes = runCli(['validate', '-c', bad]);
    expect({ status: badRes.status, stderr: badRes.stderr }).toMatchObject({ status: 2 });

    const missingRes = runCli(['validate', '-c', join(work, 'missing.yaml')]);
    expect({ status: missingRes.status, stderr: missingRes.stderr }).toMatchObject({ status: 2 });
  });

  it('run scans vuln-repo: npm_audit executes; missing scanner binaries are FAILED (exit 2), reports still written', () => {
    const out = join(work, 'out');
    const state = join(work, 'state');
    // Scan the git-initialized COPY (a real "cloned repo" shape with a `.git`),
    // not the bare fixture subdirectory — otherwise gitleaks's git-repo preflight FAILs the target
    // on any host that has the gitleaks binary, regardless of the actual source.
    const cfg = writeConfig(
      'run.yaml',
      `version: 1\nprofiles:\n  default:\n    target:\n      repo:\n        path: ${vulnRepoGit}\n` +
        `    report:\n      out_dir: ${out}\n      formats: [markdown, sarif]\n` +
        `    state_dir: ${state}\n${NOTIFY_OFF}    scanners:${SCANNERS}\n`,
    );

    // Enabled scanners whose binary is absent in this environment (commonly semgrep/gitleaks).
    const missingBins = ['semgrep', 'gitleaks'].filter((b) => !hasBin(b));

    const first = runCli(['run', '-c', cfg]);
    const reportPath = join(out, 'report.json');
    expect(existsSync(reportPath)).toBe(true);
    const report = JSON.parse(readFileSync(reportPath, 'utf8')) as ReportJson;
    const failed = report.scannersFailed.map((s) => s.scanner);

    // `secscan run` names each phase and each scanner's
    // start and outcome on stderr, and those lines carry only the id, seconds and outcome.
    const progress = first.stderr.split('\n').filter((l) => l.startsWith('secscan: '));
    expect(progress.slice(0, 2)).toEqual(['secscan: reading the baseline', 'secscan: preparing the scan target']);
    for (const id of [...report.scannersRun, ...failed]) {
      expect(progress).toContain(`secscan: scanner ${id}: started`);
    }
    for (const l of progress.slice(2)) {
      expect(l).toMatch(/^secscan: scanner [a-z_]+: (started|(ran|failed|skipped) in \d+s)$/);
    }

    // The two environments are asserted EXPLICITLY, so the same test is
    // meaningful whether or not the scanner binaries are installed on the host.
    if (missingBins.length > 0) {
      // An enabled scanner that cannot run is a FAILURE — never a clean exit. Each
      // absent binary is recorded as a failure, not a benign skip.
      expect(first.status).toBe(2);
      expect(first.stderr).toContain('scanner failed');
      for (const bin of missingBins) {
        expect(failed).toContain(bin);
      }
    } else {
      // Every enabled scanner binary is present. Because the target is now a real git repo, gitleaks
      // and semgrep both run instead of failing — so neither is recorded as FAILED, gitleaks is
      // accounted for as run, and the only remaining exit codes are 0 (no new) or 1 (new findings).
      expect([0, 1]).toContain(first.status);
      expect(failed).not.toContain('gitleaks');
      expect(failed).not.toContain('semgrep');
      expect(report.scannersRun).toContain('gitleaks');
    }

    // npm_audit is enabled and npm IS installed here, so it must never silently
    // vanish — it has to be ACCOUNTED FOR as either run or failed, and never mis-filed as a benign
    // skip (it has a lockfile target to scan). The old test asserted findings only *inside* an
    // `if (scannersRun.includes('npm_audit'))` guard, so a regression that dropped the required
    // scanner entirely left every npm assertion un-exercised and the suite still green (no Red
    // transition). These two assertions are unconditional: a vanished/mis-skipped required scan
    // now turns this test red.
    const npmRan = report.scannersRun.includes('npm_audit');
    const npmFailed = report.scannersFailed.some((s) => s.scanner === 'npm_audit');
    expect(npmRan || npmFailed).toBe(true);
    expect(report.scannersSkipped.some((s) => s.scanner === 'npm_audit')).toBe(false);

    // npm is installed, so npm_audit either ran (online) or failed with a recorded reason.
    if (npmRan) {
      expect(report.counts.new).toBeGreaterThan(0);
      const npmFindings = report.findings.filter((f) => f.scanner === 'npm-audit');
      expect(npmFindings.length).toBeGreaterThan(0);
      expect(npmFindings.every((f) => f.location?.path === 'package.json')).toBe(true);
    } else {
      // The only non-run outcome allowed is a recorded FAILURE (registry unreachable offline, etc.)
      // that forced exit 2 — never a clean pass. This is the Red→Green boundary for a missing scanner.
      const rec = report.scannersFailed.find((s) => s.scanner === 'npm_audit');
      expect(rec?.reason).toBeTruthy();
      expect(first.status).toBe(2);
    }

    // Even on a failed run, the sibling report formats were emitted alongside report.json.
    expect(existsSync(join(out, 'report.md'))).toBe(true);
    expect(existsSync(join(out, 'report.sarif'))).toBe(true);

    // Second run reuses persisted state: findings present in run 1 become "continuing", not "new".
    // We derive the expected new/continuing counts from the actual run1↔run2 fingerprint sets
    // rather than asserting a fixed 0, because the live npm advisory DB can legitimately return a
    // slightly different finding set between two sequential queries. What the baseline-reuse
    // guarantee actually requires is: every fingerprint seen in both runs is classified
    // "continuing" (never re-counted as "new"), and anything new in run 2 is exactly the set
    // that was absent from run 1. The intersection being non-empty proves the baseline was read.
    const second = runCli(['run', '-c', cfg]);
    const report2 = JSON.parse(readFileSync(reportPath, 'utf8')) as ReportJson;
    if (report.scannersRun.includes('npm_audit') && report2.scannersRun.includes('npm_audit')) {
      const fp1 = new Set(report.findings.map((f) => f.fingerprint));
      const fp2 = report2.findings.map((f) => f.fingerprint);
      const continuingFps = fp2.filter((fp) => fp1.has(fp));
      const newFps = fp2.filter((fp) => !fp1.has(fp));
      expect(report2.counts.continuing).toBe(continuingFps.length);
      expect(report2.counts.new).toBe(newFps.length);
      // The baseline was genuinely reused: at least one run-1 finding carried over as continuing.
      expect(continuingFps.length).toBeGreaterThan(0);
      // Scanner failures still force exit 2 on the second run; otherwise a clean 0.
      expect(second.status).toBe(missingBins.length > 0 ? 2 : 0);
    }
  });

  // Pin the exact regression shape — a scan target that is a repository
  // SUBDIRECTORY (no `.git` of its own) must make gitleaks FAILED, never a silent clean scan.
  // gitleaks is a git-HISTORY scanner, so src/core/exec.ts runs its git-repo preflight BEFORE
  // spawning the binary; this failure is therefore deterministic and host-independent — it holds
  // identically whether or not the gitleaks binary is installed (the reason differs: preflight
  // "not a git repository" when the preflight gate trips, which it does first for this target).
  it('pins repo-subdirectory (no .git) → gitleaks FAILED, exit 2, no silent clean scan', () => {
    const out = join(work, 'out-nogit');
    const state = join(work, 'state-nogit');
    // gitleaks is the only enabled scanner, so the run's outcome is governed solely by it.
    const gitleaksOnly = SCANNERS.replace('npm_audit: { enabled: true }', 'npm_audit: { enabled: false }')
      .replace('semgrep: { enabled: true }', 'semgrep: { enabled: false }');
    const cfg = writeConfig(
      'run-nogit.yaml',
      // The bare fixture (VULN_REPO) is a subdirectory of the secpatrol repo with no `.git`.
      `version: 1\nprofiles:\n  default:\n    target:\n      repo:\n        path: ${VULN_REPO}\n` +
        `    report:\n      out_dir: ${out}\n      formats: [markdown]\n` +
        `    state_dir: ${state}\n${NOTIFY_OFF}    scanners:${gitleaksOnly}\n`,
    );

    // Guard the premise: the fixture must genuinely lack a `.git` of its own, or the test is void.
    expect(existsSync(join(VULN_REPO, '.git'))).toBe(false);

    const r = runCli(['run', '-c', cfg]);
    expect(r.status).toBe(2);
    expect(r.stderr).toContain('scanner failed');

    const report = JSON.parse(readFileSync(join(out, 'report.json'), 'utf8')) as ReportJson;
    // gitleaks is FAILED (not run, not a benign skip): a scan that could not read history must not
    // read as "0 findings". The failure reason names the git-repo preflight.
    const gl = report.scannersFailed.find((s) => s.scanner === 'gitleaks');
    expect(gl).toBeTruthy();
    expect(gl!.reason).toContain('not a git repository');
    expect(report.scannersRun).not.toContain('gitleaks');
    expect(report.scannersSkipped.some((s) => s.scanner === 'gitleaks')).toBe(false);
  });

  it('ADR-0003: a DAST run against a non-local host with no allowance exits 2 (fail-closed)', () => {
    const cfg = writeConfig(
      'dast.yaml',
      `version: 1\nprofiles:\n  default:\n    target:\n      urls:\n        - https://scanme.example.com/\n` +
        `    scanners:\n` +
        `      nuclei: { enabled: true }\n      npm_audit: { enabled: false }\n` +
        `      semgrep: { enabled: false }\n      gitleaks: { enabled: false }\n` +
        `      trivy_fs: { enabled: false }\n      zizmor: { enabled: false }\n` +
        `      checkov: { enabled: false }\n      trivy_config: { enabled: false }\n` +
        `      terraformer: { enabled: false }\n      prowler: { enabled: false }\n` +
        `      zap: { enabled: false }\n      strix: { enabled: false }\n      hexstrike: { enabled: false }\n`,
    );
    const r = runCli(['run', '-c', cfg]);
    expect(r.status).toBe(2);
    expect(r.stderr).toContain('allowlist');
  });

  it('validate goes beyond schema — DAST allowlist and ignore-file semantics', () => {
    const dastScanners =
      `      nuclei: { enabled: true }\n      npm_audit: { enabled: false }\n` +
      `      semgrep: { enabled: false }\n      gitleaks: { enabled: false }\n` +
      `      trivy_fs: { enabled: false }\n      zizmor: { enabled: false }\n` +
      `      checkov: { enabled: false }\n      trivy_config: { enabled: false }\n` +
      `      terraformer: { enabled: false }\n      prowler: { enabled: false }\n` +
      `      zap: { enabled: false }\n      strix: { enabled: false }\n      hexstrike: { enabled: false }\n`;

    // Schema-valid, but the DAST target is non-local with no allowance: must fail (ADR-0003).
    const nonLocal = writeConfig(
      'validate-nonlocal.yaml',
      `version: 1\nprofiles:\n  default:\n    target:\n      urls:\n        - https://scanme.example.com/\n    scanners:\n${dastScanners}`,
    );
    const r1 = runCli(['validate', '-c', nonLocal]);
    expect(r1.status).toBe(2);
    expect(r1.stderr).toContain('allowlist');

    // DAST enabled but no target URLs at all is also a semantic error.
    const noUrls = writeConfig(
      'validate-nourls.yaml',
      `version: 1\nprofiles:\n  default:\n    scanners:\n${dastScanners}`,
    );
    const r2 = runCli(['validate', '-c', noUrls]);
    expect(r2.status).toBe(2);
    expect(r2.stderr).toContain('target.urls');

    // Allowlisted localhost target passes.
    const local = writeConfig(
      'validate-local.yaml',
      `version: 1\nprofiles:\n  default:\n    target:\n      urls:\n        - http://localhost:3000/\n` +
        `    allowlist:\n      hosts: ['localhost:3000']\n    scanners:\n${dastScanners}`,
    );
    expect(runCli(['validate', '-c', local]).status).toBe(0);

    // A malformed ignore file is a validation error even when the config itself is fine.
    const badIgnore = join(work, 'bad-ignore.yaml');
    writeFileSync(badIgnore, 'ignores:\n  - reason: missing fingerprint\n', 'utf8');
    const r3 = runCli(['validate', '-c', local, '--ignore-file', badIgnore]);
    expect(r3.status).toBe(2);
    expect(r3.stderr).toContain('fingerprint');

    // ADR-0004 Amendment 5: a pathGlob rule must expire within 180 days of the run.
    const day = 24 * 60 * 60 * 1000;
    const globIgnore = (days: number): string => {
      const f = join(work, `glob-ignore-${days}.yaml`);
      const exp = new Date(Date.now() + days * day).toISOString();
      writeFileSync(f, `ignores:\n  - match: { ruleId: r, pathGlob: "arn:*" }\n    reason: e2e\n    expires: ${exp}\n`, 'utf8');
      return f;
    };
    const r4 = runCli(['validate', '-c', local, '--ignore-file', globIgnore(181)]);
    expect(r4.status).toBe(2);
    expect(r4.stderr).toContain('180 days');
    expect(runCli(['validate', '-c', local, '--ignore-file', globIgnore(30)]).status).toBe(0);
    // `run` loads the same table first and stops with exit 2 before any scanner runs.
    const r5 = runCli(['run', '-c', local, '--ignore-file', globIgnore(181)]);
    expect(r5.status).toBe(2);
    expect(r5.stderr).toContain('180 days');
  });

  // An earlier e2e only checked the failure path WHEN a binary happened to be
  // missing in the host environment — so on a box that had every tool installed the whole
  // required-scan-failed branch was skipped and the suite went green without ever proving a failed
  // scan is treated as a failure. This test forces the failure deterministically (independent of
  // what is installed) by running the CLI with a PATH that resolves `node` but nothing else, so an
  // enabled scanner's binary (npm, for npm_audit) cannot be found. It asserts the run goes RED
  // (exit 2, recorded failure) and — the security-critical part — that a failed scan does NOT
  // overwrite a previously-good baseline with a silent "zero findings".
  it('a required scan that cannot run forces exit 2 and preserves the baseline (Red)', () => {
    const out = join(work, 'out-required-fail');
    const state = join(work, 'state-required-fail');
    // npm_audit only: its binary (npm) is a required scanner for this profile.
    const npmOnly = SCANNERS.replace('semgrep: { enabled: true }', 'semgrep: { enabled: false }')
      .replace('gitleaks: { enabled: true }', 'gitleaks: { enabled: false }');
    const cfg = writeConfig(
      'run-required-fail.yaml',
      `version: 1\nprofiles:\n  default:\n    target:\n      repo:\n        path: ${VULN_REPO}\n` +
        `    report:\n      out_dir: ${out}\n      formats: [markdown, sarif]\n` +
        `    state_dir: ${state}\n${NOTIFY_OFF}    scanners:${npmOnly}\n`,
    );

    // A PATH shim that resolves `node` (so the CLI itself launches) but hides every scanner binary.
    const shim = join(work, 'bin-shim');
    mkdirSync(shim, { recursive: true });
    symlinkSync(process.execPath, join(shim, 'node'));
    const shimEnv = { PATH: shim };

    // Red run on a pristine state: npm cannot be found → npm_audit is FAILED, not a clean scan.
    const failRun = runCli(['run', '-c', cfg], shimEnv);
    expect(failRun.status).toBe(2);
    expect(failRun.stderr).toContain('scanner failed');

    // Reports are still written on a failed run, and the failure is recorded as a failure.
    const reportPath = join(out, 'report.json');
    expect(existsSync(reportPath)).toBe(true);
    const failReport = JSON.parse(readFileSync(reportPath, 'utf8')) as ReportJson;
    expect(failReport.scannersFailed.map((s) => s.scanner)).toContain('npm_audit');
    expect(failReport.scannersRun).not.toContain('npm_audit');

    // Green baseline + preservation (needs the live npm advisory DB): establish a real baseline with
    // npm present, then prove the forced-failure run does NOT overwrite it with a clean set.
    const outG = join(work, 'out-required-green');
    const stateG = join(work, 'state-required-green');
    const cfgG = writeConfig(
      'run-required-green.yaml',
      `version: 1\nprofiles:\n  default:\n    target:\n      repo:\n        path: ${VULN_REPO}\n` +
        `    report:\n      out_dir: ${outG}\n      formats: [markdown, sarif]\n` +
        `    state_dir: ${stateG}\n${NOTIFY_OFF}    scanners:${npmOnly}\n`,
    );
    const green = runCli(['run', '-c', cfgG]);
    const greenReport = JSON.parse(readFileSync(join(outG, 'report.json'), 'utf8')) as ReportJson;
    const latest = join(stateG, 'default', 'latest.json');
    // Only assert preservation when the green run genuinely recorded a baseline of findings.
    if ([0, 1].includes(green.status) && greenReport.scannersRun.includes('npm_audit') && existsSync(latest)) {
      const findingsBefore = JSON.parse(readFileSync(latest, 'utf8')).findings as Record<string, unknown>;
      expect(Object.keys(findingsBefore).length).toBeGreaterThan(0); // a real baseline exists to protect
      const failAgain = runCli(['run', '-c', cfgG], shimEnv);
      expect(failAgain.status).toBe(2);
      // The failed scan must carry the prior findings forward untouched — a scan gap is not "now
      // clean". (The top-level `generatedAt` is deterministically bumped to the run time on every
      // write, including this one; that records when the run happened and is not a loss of baseline.)
      const findingsAfter = JSON.parse(readFileSync(latest, 'utf8')).findings as Record<string, unknown>;
      expect(findingsAfter).toEqual(findingsBefore);
    }
  });

  it('honors SECSCAN_STATE_DIR and suppresses ignored findings on a second run', () => {
    const out = join(work, 'out-env');
    const envStateDir = join(work, 'env-state');
    // Only npm_audit is enabled here: its binary (npm) is always present, so this run can
    // never hit the missing-binary failure path and the exit code stays deterministic (0/1).
    const npmOnly = SCANNERS.replace('semgrep: { enabled: true }', 'semgrep: { enabled: false }')
      .replace('gitleaks: { enabled: true }', 'gitleaks: { enabled: false }');
    const cfg = writeConfig(
      'run-envstate.yaml',
      `version: 1\nprofiles:\n  default:\n    target:\n      repo:\n        path: ${VULN_REPO}\n` +
        `    report:\n      out_dir: ${out}\n      formats: [markdown]\n${NOTIFY_OFF}    scanners:${npmOnly}\n`,
    );

    const first = runCli(['run', '-c', cfg], { SECSCAN_STATE_DIR: envStateDir });
    expect([0, 1]).toContain(first.status);
    // No state_dir in the config, so state must land under the env-provided directory.
    expect(existsSync(join(envStateDir, 'default', 'latest.json'))).toBe(true);

    // ADR-0008: the folder store also keeps the reports under <state_dir>/<profile>/reports/, so the
    // built CLI's `dashboard` works straight off the state dir and writes one self-contained page.
    expect(existsSync(join(envStateDir, 'default', 'reports', 'report.json'))).toBe(true);
    const page = join(work, 'dashboard.html');
    const dash = runCli(['dashboard', '--store', envStateDir, '--out', page]);
    expect(dash.status, dash.stderr).toBe(0);
    expect(dash.stdout).toContain('1 profile(s)');
    const html = readFileSync(page, 'utf8');
    expect(html).toContain("Content-Security-Policy");
    expect(html).toContain('"name":"default"');
    expect(html.replace(/<script type="application\/json" id="data">[\s\S]*?<\/script>/, '')).not.toMatch(/src=|href=|url\(/);
    expect(runCli(['dashboard', '--store', join(work, 'no-such-store'), '--out', page]).status).toBe(2);
    expect(runCli(['dashboard', '--store', envStateDir, '--out', page, '--profile', '../etc']).status).toBe(2);
    expect(runCli(['dashboard', '--store', envStateDir, '--out', join(work, 'missing-dir', 'x.html')]).status).toBe(2);
    expect(runCli(['dashboard', '--store', envStateDir, '--out', page, '--max-findings=abc']).status).toBe(2);

    const report = JSON.parse(readFileSync(join(out, 'report.json'), 'utf8')) as ReportJson;
    if (report.counts.new > 0) {
      // Ignore one real finding by fingerprint; the second run must count it as ignored,
      // and with every other finding now continuing, the run exits 0.
      const fp = report.findings[0]!.fingerprint;
      const ignoreFile = join(work, 'ignores.yaml');
      writeFileSync(ignoreFile, `ignores:\n  - fingerprint: ${fp}\n    reason: accepted for e2e\n    expires: null\n`, 'utf8');
      const second = runCli(['run', '-c', cfg, '--ignore-file', ignoreFile], {
        SECSCAN_STATE_DIR: envStateDir,
      });
      const report2 = JSON.parse(readFileSync(join(out, 'report.json'), 'utf8')) as ReportJson;
      expect(report2.counts.ignored).toBeGreaterThan(0);
      expect(report2.findings.some((f) => f.fingerprint === fp && (f as { diffState?: string }).diffState === 'ignored')).toBe(true);
      // The chosen fingerprint is suppressed; everything carried over from run 1 is "continuing".
      // Any genuinely-new finding would come only from live npm advisory-DB drift between the two
      // sequential queries, so derive the expected "new" count from the actual fingerprint sets
      // instead of hard-coding 0. In the common (no-drift) case this is exactly 0, and the run
      // exits clean; if drift introduces a new fingerprint, exit 1 (new findings present) — both
      // are correct behaviour, and the assertion stays deterministic either way.
      const fp1 = new Set(report.findings.map((f) => f.fingerprint));
      const newExpected = report2.findings.filter(
        (f) => f.fingerprint !== fp && !fp1.has(f.fingerprint),
      ).length;
      expect(report2.counts.new).toBe(newExpected);
      expect(second.status).toBe(newExpected > 0 ? 1 : 0);

      // ADR-0004 Amendment 5 through the built CLI: a pathGlob rule accepts the whole kind, its key
      // lands on the baseline entry (run wiring), and the history counts it in ignoredByGlob.
      const target = report.findings.find((f) => f.location?.path !== undefined);
      if (target !== undefined) {
        const globFile = join(work, 'ignores-glob.yaml');
        const exp = new Date(Date.now() + 30 * 24 * 60 * 60 * 1000).toISOString();
        writeFileSync(
          globFile,
          `ignores:\n  - match: { ruleId: ${JSON.stringify(target.ruleId)}, pathGlob: "*" }\n    reason: e2e\n    expires: ${exp}\n`,
          'utf8',
        );
        runCli(['run', '-c', cfg, '--ignore-file', globFile], { SECSCAN_STATE_DIR: envStateDir });
        const report3 = JSON.parse(readFileSync(join(out, 'report.json'), 'utf8')) as ReportJson;
        const hit = report3.findings.filter((f) => f.ruleId === target.ruleId && f.location?.path !== undefined);
        expect(hit.length).toBeGreaterThan(0);
        expect(hit.every((f) => (f as { diffState?: string }).diffState === 'ignored')).toBe(true);
        const latestState = JSON.parse(readFileSync(join(envStateDir, 'default', 'latest.json'), 'utf8')) as {
          findings: Record<string, { globKeys?: string[] }>;
        };
        expect(hit.every((f) => (latestState.findings[f.fingerprint]?.globKeys ?? []).length === 1)).toBe(true);
        const index = JSON.parse(readFileSync(join(envStateDir, 'default', 'runs', 'index.json'), 'utf8')) as {
          headline: { ignoredByGlob: number | null };
        };
        expect(index.headline.ignoredByGlob).toBe(hit.length);
      }
    }
  });

  // End-to-end: notify.github_issue is enabled by default, but no
  // token is available — the built CLI must persist the due event into the state-dir outbox
  // BEFORE deciding it cannot send, go red (exit 2), and keep holding the event on later runs
  // until the configuration is restored. runCli merges over process.env, so empty strings are
  // used to force the token/repo vars into the "missing" state regardless of the host env
  // (planNotifications treats '' as absent).
  it('new findings with notify enabled but no token exit 2 and persist the event in the outbox', () => {
    const out = join(work, 'out-outbox');
    const state = join(work, 'state-outbox');
    const npmOnly = SCANNERS.replace('semgrep: { enabled: true }', 'semgrep: { enabled: false }')
      .replace('gitleaks: { enabled: true }', 'gitleaks: { enabled: false }');
    const cfg = writeConfig(
      'run-outbox.yaml',
      `version: 1\nprofiles:\n  default:\n    target:\n      repo:\n        path: ${VULN_REPO}\n` +
        `    report:\n      out_dir: ${out}\n      formats: [markdown]\n` +
        `    state_dir: ${state}\n    scanners:${npmOnly}\n`,
    );
    const noToken = { SECPATROL_ISSUE_TOKEN: '', GITHUB_TOKEN: '', GITHUB_REPOSITORY: '', SECSCAN_NOTIFY_REPO: '' };

    const first = runCli(['run', '-c', cfg], noToken);
    const report = JSON.parse(readFileSync(join(out, 'report.json'), 'utf8')) as ReportJson;
    // Needs the live npm advisory DB to produce new findings; without them there is no due event.
    if (report.counts.new === 0) return;

    // Red run: the event was due but undeliverable — and it is PERSISTED, not dropped.
    expect(first.status).toBe(2);
    expect(first.stderr).toContain('queued event(s) held');
    // The queue is named per profile (`notify-outbox.<profile>.json`),
    // and this run uses the default profile, so the file is notify-outbox.default.json.
    const outboxFile = join(state, 'notify-outbox.default.json');
    expect(existsSync(outboxFile)).toBe(true);
    const entries = JSON.parse(readFileSync(outboxFile, 'utf8')) as { event: { generatedAt: string } }[];
    expect(entries).toHaveLength(1);

    // Run 2: the baseline now classifies the findings as "continuing" (no new due event), but the
    // queued event from run 1 is still held — the run stays red and the entry survives, so
    // restoring the token later still delivers it (the restored-delivery path itself is covered
    // by unit tests; e2e cannot reach the real GitHub API).
    const second = runCli(['run', '-c', cfg], noToken);
    expect(second.status).toBe(2);
    expect(second.stderr).toContain('queued event(s) held');
    const entriesAfter = JSON.parse(readFileSync(outboxFile, 'utf8')) as { event: { generatedAt: string } }[];
    expect(entriesAfter).toHaveLength(1);
    expect(entriesAfter[0]!.event.generatedAt).toBe(entries[0]!.event.generatedAt);
  });

  // --exit-zero-on-findings must NOT downgrade an undelivered
  // notification to a green run. The flag only governs whether FINDINGS fail the pipeline; a
  // notification that could not be sent is a hard failure regardless, so the operator sees it.
  // The due event is still persisted in the outbox for retry next run.
  it('an undelivered notification exits 2 even under --exit-zero-on-findings, and the event is persisted', () => {
    const out = join(work, 'out-outbox-exitzero');
    const state = join(work, 'state-outbox-exitzero');
    const npmOnly = SCANNERS.replace('semgrep: { enabled: true }', 'semgrep: { enabled: false }')
      .replace('gitleaks: { enabled: true }', 'gitleaks: { enabled: false }');
    const cfg = writeConfig(
      'run-outbox-exitzero.yaml',
      `version: 1\nprofiles:\n  default:\n    target:\n      repo:\n        path: ${VULN_REPO}\n` +
        `    report:\n      out_dir: ${out}\n      formats: [markdown]\n` +
        `    state_dir: ${state}\n    scanners:${npmOnly}\n`,
    );
    const noToken = { SECPATROL_ISSUE_TOKEN: '', GITHUB_TOKEN: '', GITHUB_REPOSITORY: '', SECSCAN_NOTIFY_REPO: '' };

    const run = runCli(['run', '-c', cfg, '--exit-zero-on-findings'], noToken);
    const report = JSON.parse(readFileSync(join(out, 'report.json'), 'utf8')) as ReportJson;
    // Needs the live npm advisory DB to produce new findings; without them there is no due event.
    if (report.counts.new === 0) return;

    // Red run despite --exit-zero-on-findings: the notification was undeliverable.
    expect(run.status).toBe(2);
    expect(run.stderr).toContain('notification delivery failed');
    // The event is STILL persisted so a later run with a token can deliver it.
    const outboxFile = join(state, 'notify-outbox.default.json');
    expect(existsSync(outboxFile)).toBe(true);
    const entries = JSON.parse(readFileSync(outboxFile, 'utf8')) as { event: { generatedAt: string } }[];
    expect(entries).toHaveLength(1);
  });
});

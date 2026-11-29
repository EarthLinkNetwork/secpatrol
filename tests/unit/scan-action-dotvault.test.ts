// Executes the real "run secscan" step script in DOTVAULT mode: a stub `dotvault` shim on PATH records the argv it receives, then
// execs the wrapped command with SECPATROL_TARGET_TOKEN injected — the same contract the
// real `dotvault run` provides. The tests assert the mode switch, the guard bypass, and
// that the injected token crosses env -i while DOTVAULT_* / DV_* / canaries do not.
import { describe, expect, it, beforeAll, afterAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { parse as parseYaml } from 'yaml';

const ACTION_PATH = new URL('../../.github/actions/scan/action.yml', import.meta.url);

interface ActionStep {
  name?: string;
  run?: string;
}

function runStepScript(): string {
  const doc = parseYaml(readFileSync(ACTION_PATH, 'utf8')) as {
    runs: { steps: ActionStep[] };
  };
  const step = doc.runs.steps.find((s) => s.name === 'run secscan');
  if (step?.run === undefined) throw new Error('"run secscan" step not found in action.yml');
  return step.run;
}

let base: string;
let dumpDir: string;
let shimDir: string;

beforeAll(() => {
  base = mkdtempSync(join(tmpdir(), 'secscan-action-dv-test-'));
  dumpDir = join(base, 'dump');
  shimDir = join(base, 'bin');
  mkdirSync(dumpDir);
  mkdirSync(shimDir);
  // env -i wipes the environment, so dump paths are baked into the shim files.
  const nodeShim = [
    '#!/bin/bash',
    `/usr/bin/printenv > "${dumpDir}/env.txt"`,
    `printf '%s\\n' "$@" > "${dumpDir}/argv.txt"`,
    'exit 0',
    '',
  ].join('\n');
  writeFileSync(join(shimDir, 'node'), nodeShim);
  chmodSync(join(shimDir, 'node'), 0o755);
  // Stub dotvault: dump argv, then exec everything after `--` with the token injected —
  // the observable contract of `dotvault run -p <project> -E <env> -- <cmd...>`.
  const dotvaultShim = [
    '#!/bin/bash',
    `printf '%s\\n' "$@" > "${dumpDir}/dotvault-argv.txt"`,
    'args=(); seen=0',
    'for a in "$@"; do',
    '  if [ $seen -eq 1 ]; then args+=("$a"); fi',
    '  if [ "$a" = "--" ]; then seen=1; fi',
    'done',
    // FIXTURE_DV_INJECT='' simulates dotvault injecting nothing (missing / withheld key).
    `SECPATROL_TARGET_TOKEN="\${FIXTURE_DV_INJECT-fixture-dotvault-injected-token}" exec "\${args[@]}"`,
    '',
  ].join('\n');
  writeFileSync(join(shimDir, 'dotvault'), dotvaultShim);
  chmodSync(join(shimDir, 'dotvault'), 0o755);
});

afterAll(() => {
  rmSync(base, { recursive: true, force: true });
});

/** Env the composite action's `env:` mapping would materialize (dotvault mode). */
function stepEnv(overrides: Record<string, string> = {}): Record<string, string> {
  const runnerTemp = join(base, 'runner-temp');
  mkdirSync(runnerTemp, { recursive: true });
  return {
    PATH: `${shimDir}:/usr/bin:/bin`,
    HOME: base,
    RUNNER_TEMP: runnerTemp,
    GITHUB_REPOSITORY: 'fixture-org/fixture-repo',
    // dotvault mode: the token input is set, the target token is NOT (dotvault injects it).
    DOTVAULT_TOKEN: 'fixture-dotvault-token',
    TMPDIR: runnerTemp,
    AWS_ACCESS_KEY_ID: '',
    AWS_SECRET_ACCESS_KEY: '',
    AWS_SESSION_TOKEN: '',
    SECSCAN_NOTIFY_REPO: '',
    SECPATROL_TARGET_TOKEN: '',
    SECPATROL_ISSUE_TOKEN: 'fixture-issue-token',
    SECPATROL_REPORTS_TOKEN: 'fixture-reports-token',
    SECSCAN_PROFILE: 'default',
    SECSCAN_CONFIG: 'secscan.yaml',
    SECSCAN_ARTIFACT: join(base, 'artifact'),
    SECSCAN_EXIT_ZERO: 'false',
    SECSCAN_REQUIRE_TARGET_TOKEN: 'true',
    DV_PROJECT: 'example-project',
    DV_ENV: 'development',
    // Canaries: present in the runner's env but NOT in the env whitelist.
    GITHUB_TOKEN: 'canary-github-token',
    SECSCAN_CANARY: 'canary-should-not-leak',
    ...overrides,
  };
}

function runStep(overrides: Record<string, string> = {}) {
  rmSync(join(dumpDir, 'env.txt'), { force: true });
  rmSync(join(dumpDir, 'argv.txt'), { force: true });
  rmSync(join(dumpDir, 'dotvault-argv.txt'), { force: true });
  // Launch bash the way GitHub Actions does (no profile/rc, -e -o pipefail) so a developer's
  // ~/.bashrc can't leak into stderr. env is a closed whitelist (no BASH_ENV/ENV).
  return spawnSync('bash', ['--noprofile', '--norc', '-e', '-o', 'pipefail', '-c', runStepScript()], {
    encoding: 'utf8',
    env: stepEnv(overrides),
  });
}

function dumpedEnv(): Map<string, string> {
  const map = new Map<string, string>();
  for (const line of readFileSync(join(dumpDir, 'env.txt'), 'utf8').split('\n')) {
    const eq = line.indexOf('=');
    if (eq > 0) map.set(line.slice(0, eq), line.slice(eq + 1));
  }
  return map;
}

describe('scan action "run secscan" step (dotvault mode)', () => {
  it('launches the inner script through dotvault run -p <project> -E <env>', () => {
    const proc = runStep();
    expect(proc.status, proc.stderr).toBe(0);
    const argv = readFileSync(join(dumpDir, 'dotvault-argv.txt'), 'utf8').trim().split('\n');
    expect(argv).toEqual([
      'run',
      '-p',
      'example-project',
      '-E',
      'development',
      '--',
      'bash',
      join(base, 'runner-temp', 'secscan-inner.sh'),
    ]);
  });

  it('refuses dotvault mode without a dotvault-project (no built-in default)', () => {
    // tier: A — the input has no default, so a caller that omits it must fail loudly before
    // dotvault runs, instead of reaching some other project's secrets.
    const proc = runStep({ DV_PROJECT: '' });
    expect(proc.status).toBe(1);
    expect(proc.stdout + proc.stderr).toContain('dotvault mode requires the dotvault-project input');
    expect(existsSync(join(dumpDir, 'dotvault-argv.txt'))).toBe(false);
  });

  it('bypasses the require-target-token guard: dotvault injects the token later', () => {
    // Direct mode with this exact env (empty SECPATROL_TARGET_TOKEN, require=true) exits 1;
    // a non-empty DOTVAULT_TOKEN must take the dotvault branch instead and succeed.
    const proc = runStep();
    expect(proc.status, proc.stderr).toBe(0);
    expect(`${proc.stdout}${proc.stderr}`).not.toContain('::error::direct mode requires target-token');
  });

  it('fails when dotvault injected no SECPATROL_TARGET_TOKEN and require-target-token is true', () => {
    // A missing or withheld key must not turn into a "successful" scan that never read the target.
    const proc = runStep({ FIXTURE_DV_INJECT: '' });
    expect(proc.status).toBe(1);
    expect(`${proc.stdout}${proc.stderr}`).toContain('SECPATROL_TARGET_TOKEN is empty after secret injection');
    expect(existsSync(join(dumpDir, 'argv.txt')), 'the scanner must not start').toBe(false);
  });

  it('still runs when dotvault injected no target token and require-target-token is false', () => {
    // Profiles that never read the target repo (e.g. aws) must not be blocked by the guard.
    const proc = runStep({ FIXTURE_DV_INJECT: '', SECSCAN_REQUIRE_TARGET_TOKEN: 'false' });
    expect(proc.status, proc.stderr).toBe(0);
    expect(existsSync(join(dumpDir, 'argv.txt')), 'the scanner must start').toBe(true);
  });

  it('passes the dotvault-injected token through env -i and strips dotvault plumbing', () => {
    const proc = runStep();
    expect(proc.status, proc.stderr).toBe(0);
    const env = dumpedEnv();
    // The token dotvault injected AFTER the guard ran must reach the scanner.
    expect(env.get('SECPATROL_TARGET_TOKEN')).toBe('fixture-dotvault-injected-token');
    expect(env.get('SECPATROL_ISSUE_TOKEN')).toBe('fixture-issue-token');
    // dotvault plumbing and canaries must be stripped by env -i.
    for (const k of ['DOTVAULT_TOKEN', 'DV_PROJECT', 'DV_ENV', 'GITHUB_TOKEN', 'SECSCAN_CANARY']) {
      expect(env.has(k), `${k} must not reach the scanner`).toBe(false);
    }
    const argv = readFileSync(join(dumpDir, 'argv.txt'), 'utf8').trim().split('\n');
    expect(argv).toEqual([join(base, 'artifact', 'dist', 'cli.js'), 'run', '-c', 'secscan.yaml', '-p', 'default']);
  });
});

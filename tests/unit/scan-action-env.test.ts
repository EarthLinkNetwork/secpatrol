// Executes the real "run secscan" step script from .github/actions/scan/action.yml under
// bash. A stub `node` shim on PATH
// dumps the environment and argv it receives, so the tests assert what actually crosses
// the env -i boundary — not what the YAML claims.
import { describe, expect, it, beforeAll, afterAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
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
  base = mkdtempSync(join(tmpdir(), 'secscan-action-test-'));
  dumpDir = join(base, 'dump');
  shimDir = join(base, 'bin');
  mkdirSync(dumpDir);
  mkdirSync(shimDir);
  // env -i wipes the environment, so the dump path must be baked into the shim file —
  // it cannot arrive via an env var.
  const shim = [
    '#!/bin/bash',
    `/usr/bin/printenv > "${dumpDir}/env.txt"`,
    `printf '%s\\n' "$@" > "${dumpDir}/argv.txt"`,
    'exit 0',
    '',
  ].join('\n');
  writeFileSync(join(shimDir, 'node'), shim);
  chmodSync(join(shimDir, 'node'), 0o755);
});

afterAll(() => {
  rmSync(base, { recursive: true, force: true });
});

/** Env the composite action's `env:` mapping would materialize for the step (direct mode). */
function stepEnv(overrides: Record<string, string> = {}): Record<string, string> {
  const runnerTemp = join(base, 'runner-temp');
  mkdirSync(runnerTemp, { recursive: true });
  return {
    // PATH whitelisted through env -i: shim dir first so `node` resolves to the dump stub.
    PATH: `${shimDir}:/usr/bin:/bin`,
    HOME: base,
    RUNNER_TEMP: runnerTemp,
    GITHUB_REPOSITORY: 'fixture-org/fixture-repo',
    // Values the action's env mapping sets from inputs (direct mode: no DOTVAULT_TOKEN).
    DOTVAULT_TOKEN: '',
    TMPDIR: runnerTemp,
    AWS_ACCESS_KEY_ID: '',
    AWS_SECRET_ACCESS_KEY: '',
    AWS_SESSION_TOKEN: '',
    SECSCAN_NOTIFY_REPO: '',
    SECPATROL_TARGET_TOKEN: 'fixture-target-token',
    SECPATROL_ISSUE_TOKEN: 'fixture-issue-token',
    SECPATROL_REPORTS_TOKEN: 'fixture-reports-token',
    SECSCAN_PROFILE: 'default',
    SECSCAN_CONFIG: 'secscan.yaml',
    SECSCAN_ARTIFACT: join(base, 'artifact'),
    SECSCAN_EXIT_ZERO: 'false',
    SECSCAN_REQUIRE_TARGET_TOKEN: 'true',
    DV_PROJECT: 'example-project',
    DV_ENV: 'development',
    // Canaries: present in the runner's env but NOT in the env whitelist — they must
    // never reach the scanner process.
    GITHUB_TOKEN: 'canary-github-token',
    SECSCAN_CANARY: 'canary-should-not-leak',
    ...overrides,
  };
}

function runStep(overrides: Record<string, string> = {}) {
  rmSync(join(dumpDir, 'env.txt'), { force: true });
  rmSync(join(dumpDir, 'argv.txt'), { force: true });
  // Launch bash the way GitHub Actions does (no profile/rc, -e -o pipefail) so a developer's
  // ~/.bashrc can't leak into stderr. env is a closed whitelist (no BASH_ENV/ENV).
  return spawnSync('bash', ['--noprofile', '--norc', '-e', '-o', 'pipefail', '-c', runStepScript()], {
    encoding: 'utf8',
    env: stepEnv(overrides),
  });
}

function dumpedEnvKeys(): string[] {
  return readFileSync(join(dumpDir, 'env.txt'), 'utf8')
    .split('\n')
    .filter((l) => l.includes('='))
    .map((l) => l.slice(0, l.indexOf('=')));
}

describe('scan action "run secscan" step (env whitelist, direct mode)', () => {
  it('passes exactly the whitelisted env to node and invokes the artifact CLI', () => {
    const proc = runStep();
    expect(proc.status, proc.stderr).toBe(0);

    const keys = dumpedEnvKeys();
    for (const k of [
      'PATH',
      'HOME',
      'RUNNER_TEMP',
      'GITHUB_REPOSITORY',
      'SECPATROL_TARGET_TOKEN',
      'SECPATROL_ISSUE_TOKEN',
      'SECPATROL_REPORTS_TOKEN',
    ]) {
      expect(keys, `whitelisted ${k} must reach the scanner`).toContain(k);
    }
    for (const k of [
      'GITHUB_TOKEN',
      'SECSCAN_CANARY',
      'DOTVAULT_TOKEN',
      'DV_PROJECT',
      'DV_ENV',
      'SECSCAN_CONFIG',
      'SECSCAN_PROFILE',
      'SECSCAN_ARTIFACT',
      'SECSCAN_EXIT_ZERO',
      'SECSCAN_REQUIRE_TARGET_TOKEN',
      'TMPDIR',
    ]) {
      expect(keys, `${k} must be stripped by env -i`).not.toContain(k);
    }
    // Empty AWS inputs must not materialize as empty AWS_* vars in the child.
    expect(keys).not.toContain('AWS_ACCESS_KEY_ID');

    const argv = readFileSync(join(dumpDir, 'argv.txt'), 'utf8').trim().split('\n');
    expect(argv).toEqual([join(base, 'artifact', 'dist', 'cli.js'), 'run', '-c', 'secscan.yaml', '-p', 'default']);
  });

  it('passes the job-local osv-scanner DB dir through the whitelist (spec 2026-12-09 §B3)', () => {
    const dir = join(base, 'runner-temp', 'osv-cache');
    const proc = runStep({ OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY: dir });
    expect(proc.status, proc.stderr).toBe(0);
    const line = readFileSync(join(dumpDir, 'env.txt'), 'utf8').split('\n').find((l) => l.startsWith('OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY='));
    expect(line).toBe(`OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=${dir}`);
  });

  it('passes non-empty AWS session credentials through the whitelist', () => {
    const proc = runStep({
      AWS_ACCESS_KEY_ID: 'ASIAFIXTURE',
      AWS_SECRET_ACCESS_KEY: 'fixture-secret',
      AWS_SESSION_TOKEN: 'fixture-session',
    });
    expect(proc.status, proc.stderr).toBe(0);
    const keys = dumpedEnvKeys();
    expect(keys).toContain('AWS_ACCESS_KEY_ID');
    expect(keys).toContain('AWS_SECRET_ACCESS_KEY');
    expect(keys).toContain('AWS_SESSION_TOKEN');
  });

  it('appends --exit-zero-on-findings when SECSCAN_EXIT_ZERO is true', () => {
    const proc = runStep({ SECSCAN_EXIT_ZERO: 'true' });
    expect(proc.status, proc.stderr).toBe(0);
    const argv = readFileSync(join(dumpDir, 'argv.txt'), 'utf8').trim().split('\n');
    expect(argv.at(-1)).toBe('--exit-zero-on-findings');
  });

  it('fails fast in direct mode when target-token is required but empty', () => {
    const proc = runStep({ SECPATROL_TARGET_TOKEN: '' });
    expect(proc.status).toBe(1);
    expect(`${proc.stdout}${proc.stderr}`).toContain('::error::direct mode requires target-token');
  });

  it('skips the guard when require-target-token is false (e.g. the aws profile)', () => {
    const proc = runStep({ SECPATROL_TARGET_TOKEN: '', SECSCAN_REQUIRE_TARGET_TOKEN: 'false' });
    expect(proc.status, proc.stderr).toBe(0);
    const keys = dumpedEnvKeys();
    // Empty token must not materialize as an empty env var either.
    expect(keys).not.toContain('SECPATROL_TARGET_TOKEN');
  });
});

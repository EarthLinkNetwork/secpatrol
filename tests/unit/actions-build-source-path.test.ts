// Regression tests for the build action's source-path resolution.
// When the action is invoked from a *consumer* repo via
// `uses: EarthLinkNetwork/secpatrol/.github/actions/build@<SHA>`, the build must target the
// action's own source tree ($GITHUB_ACTION_PATH/../../..), NOT the caller's workspace — and an
// explicit `source-path` input must override that default. The shipped run script is executed
// for real under an npm shim (same pattern as actions-supply-chain.test.ts), with the bash cwd
// set to a separate "consumer workspace" dir so a workspace-relative regression cannot pass.
import { describe, expect, it, beforeEach, afterEach } from 'vitest';
import { spawnSync } from 'node:child_process';
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parse as parseYaml } from 'yaml';

const ROOT = fileURLToPath(new URL('../..', import.meta.url));
const REAL_ROOT = realpathSync(ROOT);

interface ActionStep {
  name?: string;
  run?: string;
  env?: Record<string, string>;
}

interface CompositeAction {
  inputs: Record<string, { default?: string }>;
  runs: { steps: ActionStep[] };
}

const buildAction = parseYaml(
  readFileSync(join(ROOT, '.github/actions/build/action.yml'), 'utf8'),
) as CompositeAction;
const buildStep = buildAction.runs.steps.find((s) => s.name === 'build secscan');

describe('build action source-path wiring (static)', () => {
  it('the build step receives inputs.source-path as SOURCE_PATH, defaulting to empty', () => {
    expect(buildStep).toBeDefined();
    // The run script branches on $SOURCE_PATH; if the env wiring is dropped the input is
    // silently ignored and the override path dies. Pin the exact expression.
    expect(buildStep!.env?.SOURCE_PATH).toBe('${{ inputs.source-path }}');
    expect(buildAction.inputs['source-path']?.default).toBe('');
  });
});

describe('build action run script (executed under an npm shim)', () => {
  let base: string;
  let consumerWs: string;
  let dumpFile: string;
  let githubEnv: string;
  let shimDir: string;

  beforeEach(() => {
    base = mkdtempSync(join(tmpdir(), 'secscan-build-step-'));
    // Stands in for the consumer repo's $GITHUB_WORKSPACE: the bash cwd during the step.
    consumerWs = join(base, 'consumer-ws');
    mkdirSync(consumerWs);
    dumpFile = join(base, 'npm-calls.txt');
    githubEnv = join(base, 'github-env.txt');
    writeFileSync(githubEnv, '');
    shimDir = join(base, 'bin');
    mkdirSync(shimDir);
    // npm shim: records its working directory + argv (one per line, '---' separator).
    const npm = [
      '#!/bin/bash',
      `{ pwd; printf '%s\\n' "$@"; echo ---; } >> "${dumpFile}"`,
      '',
    ].join('\n');
    writeFileSync(join(shimDir, 'npm'), npm);
    chmodSync(join(shimDir, 'npm'), 0o755);
  });

  afterEach(() => {
    rmSync(base, { recursive: true, force: true });
  });

  /** Launch bash the way GitHub Actions does (same flags as the prowler-step test). */
  function runStep(sourcePath: string): ReturnType<typeof spawnSync<string>> {
    return spawnSync('bash', ['--noprofile', '--norc', '-e', '-o', 'pipefail', '-c', buildStep!.run!], {
      encoding: 'utf8',
      cwd: consumerWs,
      env: {
        PATH: `${shimDir}:/usr/bin:/bin`,
        SOURCE_PATH: sourcePath,
        GITHUB_ACTION_PATH: join(ROOT, '.github', 'actions', 'build'),
        GITHUB_ENV: githubEnv,
      },
    });
  }

  function npmCalls(): string[][] {
    return readFileSync(dumpFile, 'utf8')
      .split('---\n')
      .filter((c) => c.trim() !== '')
      .map((c) => c.trim().split('\n'));
  }

  it('empty source-path builds the action repo tree, not the consumer workspace (default)', () => {
    // Decoy: the consumer workspace has its OWN package.json at its root. The old
    // (workspace-relative) behaviour would happily build this instead of secpatrol — the
    // guard alone would not catch the regression, so assert on the npm cwd below.
    writeFileSync(join(consumerWs, 'package.json'), '{"name":"consumer-decoy"}');
    const proc = runStep('');
    expect(proc.stderr).toBe('');
    expect(proc.status).toBe(0);

    // npm ci then npm run build, both executed inside the action's own source tree.
    const calls = npmCalls();
    expect(calls).toHaveLength(2);
    const [ci, build] = calls as [string[], string[]];
    expect(ci[0]).toBe(REAL_ROOT);
    expect(ci.slice(1)).toEqual(['ci']);
    expect(build[0]).toBe(REAL_ROOT);
    expect(build.slice(1)).toEqual(['run', 'build']);

    // The absolute resolved tree is handed to upload-artifact via GITHUB_ENV.
    expect(readFileSync(githubEnv, 'utf8')).toBe(`SECSCAN_SOURCE=${REAL_ROOT}\n`);
  });

  it('a workspace-relative source-path overrides the default and roots the upload there', () => {
    const src = join(consumerWs, 'vendored-secscan');
    mkdirSync(src);
    writeFileSync(join(src, 'package.json'), '{"name":"vendored"}');
    const proc = runStep('vendored-secscan'); // relative to the consumer workspace (bash cwd)
    expect(proc.stderr).toBe('');
    expect(proc.status).toBe(0);

    // npm must run in the explicitly-specified dir — NOT in the action tree the default
    // would pick ($GITHUB_ACTION_PATH/../../.. also has a package.json, so a lost override
    // would still exit 0; only the cwd assertion catches it).
    const realSrc = realpathSync(src);
    const calls = npmCalls();
    expect(calls).toHaveLength(2);
    expect(calls[0]![0]).toBe(realSrc);
    expect(calls[1]![0]).toBe(realSrc);
    // ...and the same location (absolutised) feeds the upload paths via SECSCAN_SOURCE.
    expect(readFileSync(githubEnv, 'utf8')).toBe(`SECSCAN_SOURCE=${realSrc}\n`);
  });

  it('an absolute source-path is honoured as-is', () => {
    const src = join(base, 'elsewhere');
    mkdirSync(src);
    writeFileSync(join(src, 'package.json'), '{"name":"elsewhere"}');
    const proc = runStep(src);
    expect(proc.stderr).toBe('');
    expect(proc.status).toBe(0);
    const realSrc = realpathSync(src);
    const calls = npmCalls();
    expect(calls).toHaveLength(2);
    expect(calls[0]![0]).toBe(realSrc);
    expect(readFileSync(githubEnv, 'utf8')).toBe(`SECSCAN_SOURCE=${realSrc}\n`);
  });

  it('fails fast with ::error:: when source-path has no package.json — no npm, no GITHUB_ENV write', () => {
    const proc = runStep('no-such-dir');
    expect(proc.status).toBe(1);
    expect(proc.stdout).toContain("::error::source-path 'no-such-dir' has no package.json");
    // Failing BEFORE npm and before the SECSCAN_SOURCE export is the contract: a later
    // upload-artifact step must never see a half-built or stale source location.
    expect(existsSync(dumpFile)).toBe(false);
    expect(readFileSync(githubEnv, 'utf8')).toBe('');
  });
});

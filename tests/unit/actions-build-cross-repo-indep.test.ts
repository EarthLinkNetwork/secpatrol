// Cross-repo verification: the build
// composite action must be callable from a *different* repo via
// `uses: EarthLinkNetwork/secpatrol/.github/actions/build@<SHA>`, building the action's own source tree.
//
// Unlike the implementation's own test (which points GITHUB_ACTION_PATH into this repo's
// working tree), these tests reconstruct the layout GitHub Actions actually materializes
// for a pinned external action — `<runner>/_actions/<owner>/<repo>/<sha>/.github/actions/build`
// with the repo root 3 levels up — so the `$GITHUB_ACTION_PATH/../../..` walk is proven to
// land on the *action repo's* checkout root even when neither the bash cwd (the consumer
// workspace) nor the real secpatrol working tree is involved. The shipped run script is
// extracted from action.yml and executed for real under an npm shim. (tier: A — a
// workspace-relative regression, a dropped override, or a broken `../../..` walk each
// fails a distinct assertion here.)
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

interface ActionStep {
  name?: string;
  uses?: string;
  run?: string;
  env?: Record<string, string>;
  with?: Record<string, string>;
}

interface CompositeAction {
  inputs: Record<string, { description?: string; required?: boolean; default?: string }>;
  runs: { steps: ActionStep[] };
}

function loadAction(relPath: string): CompositeAction {
  return parseYaml(readFileSync(join(ROOT, relPath), 'utf8')) as CompositeAction;
}

const buildAction = loadAction('.github/actions/build/action.yml');
const buildRunStep = buildAction.runs.steps.find((s) => s.name === 'build secscan');

describe('build action cross-repo contract (static)', () => {
  it('declares an optional source-path input defaulting to empty (= use the action tree)', () => {
    const input = buildAction.inputs['source-path'];
    expect(input).toBeDefined();
    expect(input!.required).toBe(false);
    expect(input!.default).toBe('');
  });

  it('feeds inputs.source-path into the run script as $SOURCE_PATH', () => {
    expect(buildRunStep).toBeDefined();
    expect(buildRunStep!.env?.SOURCE_PATH).toBe('${{ inputs.source-path }}');
    // The script must actually consume it — otherwise the input is dead wiring.
    expect(buildRunStep!.run).toContain('SOURCE_PATH');
    expect(buildRunStep!.run).toContain('GITHUB_ACTION_PATH');
  });

  it('roots every upload-artifact path at steps.src.outputs.path and keeps the 3-file contract (+ the optional prowler wheelhouse)', () => {
    const upload = buildAction.runs.steps.find((s) => s.uses?.startsWith('actions/upload-artifact@'));
    expect(upload).toBeDefined();
    const paths = (upload!.with!.path as string)
      .split('\n')
      .map((l) => l.trim())
      .filter((l) => l !== '');
    expect(paths).toHaveLength(4);
    for (const p of paths) {
      // A bare relative path here would silently fall back to the consumer workspace.
      expect(p.startsWith('${{ steps.src.outputs.path }}/')).toBe(true);
    }
    const basenames = paths.map((p) => p.split('/').pop()).sort();
    // prowler-wheelhouse only exists when built with prowler-wheels: 'true'.
    expect(basenames).toEqual(['dist', 'package-lock.json', 'package.json', 'prowler-wheelhouse']);
    expect(upload!.with!['if-no-files-found']).toBe('error');
  });
});

describe('scan action resolves scanner locks from the action tree, not the workspace (static)', () => {
  const scanAction = loadAction('.github/actions/scan/action.yml');
  const scripts = scanAction.runs.steps
    .filter((s) => typeof s.run === 'string')
    .map((s) => s.run as string);

  it.each([
    ['prowler', 'docker/prowler.lock.txt'],
    ['scanners', 'docker/requirements.lock.txt'],
  ])('the %s lock default is $GITHUB_ACTION_PATH-relative', (_name, lock) => {
    const hits = scripts.filter((r) => r.includes(lock));
    expect(hits.length).toBeGreaterThan(0);
    for (const script of hits) {
      const lines = script.split('\n').filter((l) => l.includes(lock));
      for (const line of lines) {
        // An external caller's workspace has no docker/ dir; a cwd-relative default
        // (LOCK="docker/...") would only work from secpatrol's own checkout.
        expect(line).toContain(`$GITHUB_ACTION_PATH/../../../${lock}`);
      }
    }
  });
});

describe('build run script under the GitHub _actions layout (behavioral)', () => {
  let base: string;
  let consumerWs: string;
  let actionRepoRoot: string;
  let actionPath: string;
  let npmLog: string;
  let githubEnv: string;

  beforeEach(() => {
    base = mkdtempSync(join(tmpdir(), 'secpatrol-indep-'));
    // The consumer repo's checkout ($GITHUB_WORKSPACE = bash cwd). Its own package.json
    // is a decoy: a workspace-relative build would build THIS and still exit 0.
    consumerWs = join(base, 'work', 'consumer', 'consumer');
    mkdirSync(consumerWs, { recursive: true });
    writeFileSync(join(consumerWs, 'package.json'), '{"name":"consumer-own-app"}\n');
    // What GitHub materializes for uses: EarthLinkNetwork/secpatrol/...@<sha>.
    actionRepoRoot = join(base, '_actions', 'EarthLinkNetwork', 'secpatrol', 'deadbeef'.repeat(5));
    actionPath = join(actionRepoRoot, '.github', 'actions', 'build');
    mkdirSync(actionPath, { recursive: true });
    writeFileSync(join(actionRepoRoot, 'package.json'), '{"name":"secscan-pinned-checkout"}\n');
    npmLog = join(base, 'npm.log');
    githubEnv = join(base, 'github.env');
    writeFileSync(githubEnv, '');
    const bin = join(base, 'bin');
    mkdirSync(bin);
    writeFileSync(
      join(bin, 'npm'),
      `#!/bin/bash\nprintf '%s|%s\\n' "$(pwd)" "$*" >> "${npmLog}"\n`,
    );
    chmodSync(join(bin, 'npm'), 0o755);
    // safe-chain shim at the literal path the step calls: answers the verify, runs the wrapped npm.
    mkdirSync(join(base, 'runner-temp', 'safe-chain'), { recursive: true });
    writeFileSync(
      join(base, 'runner-temp', 'safe-chain', 'safe-chain'),
      '#!/bin/bash\nif [ "$2" = safe-chain-verify ]; then exit 0; fi\nexec "$@"\n',
    );
    chmodSync(join(base, 'runner-temp', 'safe-chain', 'safe-chain'), 0o755);
  });

  afterEach(() => {
    rmSync(base, { recursive: true, force: true });
  });

  function runStep(sourcePath: string) {
    return spawnSync(
      'bash',
      ['--noprofile', '--norc', '-e', '-o', 'pipefail', '-c', buildRunStep!.run!],
      {
        encoding: 'utf8',
        cwd: consumerWs,
        env: {
          PATH: `${join(base, 'bin')}:/usr/bin:/bin`,
          SOURCE_PATH: sourcePath,
          GITHUB_ACTION_PATH: actionPath,
          GITHUB_OUTPUT: githubEnv,
          RUNNER_TEMP: join(base, 'runner-temp'),
        },
      },
    );
  }

  /** The npm ci argv the safe-chain shim hands to npm (spec 2026-12-09 §A1-2). */
  function npmCi(): string {
    return `ci --ignore-scripts --cache ${join(base, 'runner-temp', 'npm-cache')} --no-audit --no-fund`;
  }

  function npmCalls(): Array<{ cwd: string; args: string }> {
    if (!existsSync(npmLog)) return [];
    return readFileSync(npmLog, 'utf8')
      .split('\n')
      .filter((l) => l !== '')
      .map((l) => {
        const [cwd, args] = l.split('|');
        return { cwd: cwd!, args: args! };
      });
  }

  it('default: builds the pinned action checkout root, never the consumer workspace', () => {
    const proc = runStep('');
    expect(proc.status).toBe(0);
    const realActionRoot = realpathSync(actionRepoRoot);
    const calls = npmCalls();
    expect(calls.map((c) => c.args)).toEqual([npmCi(), 'run build']);
    for (const c of calls) {
      expect(c.cwd).toBe(realActionRoot);
      expect(c.cwd).not.toBe(realpathSync(consumerWs));
    }
    // upload-artifact consumes SECSCAN_SOURCE: it must be the absolute action repo root.
    expect(readFileSync(githubEnv, 'utf8')).toBe(`path=${realActionRoot}\n`);
  });

  it('override: a workspace-relative source-path wins over the action-tree default', () => {
    const vendored = join(consumerWs, 'third_party', 'secscan');
    mkdirSync(vendored, { recursive: true });
    writeFileSync(join(vendored, 'package.json'), '{"name":"vendored-secscan"}\n');
    const proc = runStep('third_party/secscan');
    expect(proc.status).toBe(0);
    const realVendored = realpathSync(vendored);
    const calls = npmCalls();
    expect(calls.map((c) => c.args)).toEqual([npmCi(), 'run build']);
    // Both the action root and the override dir have a package.json, so only the npm cwd
    // distinguishes "override honoured" from "override silently dropped".
    for (const c of calls) expect(c.cwd).toBe(realVendored);
    expect(readFileSync(githubEnv, 'utf8')).toBe(`path=${realVendored}\n`);
  });

  it('guard: a source-path without package.json fails before npm and before the step output', () => {
    const proc = runStep('definitely/missing');
    expect(proc.status).not.toBe(0);
    expect(proc.stdout).toContain('::error::');
    expect(proc.stdout).toContain('definitely/missing');
    expect(npmCalls()).toEqual([]);
    expect(readFileSync(githubEnv, 'utf8')).toBe('');
  });

  it('guard: the default also fails fast when the action checkout lacks package.json', () => {
    // E.g. a sparse/corrupted _actions materialization: better a ::error than npm's own
    // ENOENT later, and crucially no half-written SECSCAN_SOURCE for upload-artifact.
    rmSync(join(actionRepoRoot, 'package.json'));
    const proc = runStep('');
    expect(proc.status).not.toBe(0);
    expect(proc.stdout).toContain('::error::');
    expect(npmCalls()).toEqual([]);
    expect(readFileSync(githubEnv, 'utf8')).toBe('');
  });
});

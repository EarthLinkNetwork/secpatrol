// install_guard (docs/review/2026-12-09-supply-chain-guard-scope.md §C): the lexical rules, the guard rules,
// composite expansion, the fingerprint, and the false-zero guarantees (empty / unreadable target, symlink,
// huge file, too many files, broken YAML → partial, no workflow → note).
import { describe, it, expect, afterEach } from 'vitest';
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync, chmodSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { parseConfig, getProfile, type Profile } from '../../src/config/schema.js';
import {
  INSTALL_GUARD_MAX_FILES,
  INSTALL_GUARD_MAX_FILE_BYTES,
  INSTALL_GUARD_NOTHING_NOTE,
  classifyCommand,
  isInstallCommand,
  pathEffect,
  runInstallGuard,
  scanInstallGuard,
  shellScriptCommands,
  splitCommands,
  stripLeading,
} from '../../src/core/install-guard.js';
import { parse } from '../../src/adapters/install-guard.js';
import { realExecutor } from '../../src/core/exec.js';
import { runScan, type ScanExecutor } from '../../src/core/pipeline.js';
import { emptyState } from '../../src/core/state.js';

const dirs: string[] = [];
afterEach(() => {
  while (dirs.length > 0) rmSync(dirs.pop()!, { recursive: true, force: true });
});

/** A fresh target with the given files (path → text). */
function repo(files: Record<string, string>): string {
  const d = mkdtempSync(join(tmpdir(), 'secscan-ig-'));
  dirs.push(d);
  for (const [p, text] of Object.entries(files)) {
    mkdirSync(dirname(join(d, p)), { recursive: true });
    writeFileSync(join(d, p), text);
  }
  return d;
}

/** A workflow with one job `build` whose steps are the given YAML step lines (already indented 6). */
function workflow(steps: string[], job = 'build'): string {
  return `name: ci\non: push\njobs:\n  ${job}:\n    runs-on: ubuntu-latest\n    steps:\n${steps.join('\n')}\n`;
}
const CHECKOUT = '      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683';
const run = (cmd: string) => `      - run: ${cmd}`;
const runBlock = (...lines: string[]) => `      - run: |\n${lines.map((l) => `          ${l}`).join('\n')}`;

function hits(files: Record<string, string>) {
  return scanInstallGuard(repo(files)).findings;
}
const wf = (steps: string[]) => hits({ '.github/workflows/ci.yml': workflow(steps) });

describe('lexing (§C2)', () => {
  it('joins `\\` lines, drops comments, splits on newline && || ; |, removes quotes', () => {
    const cmds = splitCommands('npm \\\n  ci # npm install\nfoo && "npm" \'ci\' || bar; baz | qux\n# npm ci');
    expect(cmds.map((c) => c.words)).toEqual([['npm', 'ci'], ['foo'], ['npm', 'ci'], ['bar'], ['baz'], ['qux']]);
    expect(cmds[0]!.line).toBe(0);
    expect(cmds[2]!.line).toBe(2);
  });

  it('a # inside a word or quotes is not a comment', () => {
    expect(splitCommands('echo a#b "c # d"').map((c) => c.words)).toEqual([['echo', 'a#b', 'c # d']]);
  });

  it('skips VAR=x, sudo, env, time at the head', () => {
    expect(stripLeading(['FOO=1', 'sudo', '-E', 'env', 'A=b', 'time', 'npm', 'ci'])).toEqual(['npm', 'ci']);
    expect(stripLeading(['sudo', '-u', 'me', 'pip', 'install', 'x'])).toEqual(['pip', 'install', 'x']);
  });
});

describe('what counts as an install (§C2)', () => {
  const yes = [
    'npm ci', 'npm install', 'npm i', 'npm add x', 'npm --prefix x ci', 'npm -C x install', 'npm --prefix=x ci', 'npm -w pkg ci',
    'pnpm install', 'pnpm -C x i', 'pnpm --filter x add y', 'pnpm --dir x install',
    'yarn', 'yarn --frozen-lockfile', 'yarn install', 'yarn add x', 'yarn --cwd x',
    'bun install', 'bun i', 'bun add x',
    'pip install x', 'pip3 install -r r.txt', 'pip wheel .', 'pip download x', 'pip3.12 install x',
    'python -m pip install x', 'python3 -m pip wheel .', 'python3.11 -I -m pip download x',
    'uv pip install x', 'uv sync', 'uv add x', 'poetry install', 'poetry add x', 'pipx install x', 'pdm install', 'pdm add x',
    '/opt/venv/bin/pip install x', './node_modules/.bin/pnpm install',
  ];
  const no = [
    'npm test', 'npm run build', 'npx vitest', 'yarn build', 'yarn --version', 'pnpm run x', 'bun run x', 'pip list', 'pip freeze',
    'python -m venv .venv', 'python script.py install', 'uv run x', 'poetry run x', 'pipx run x', 'echo npm ci',
    'npm i -g @aikidosec/safe-chain', 'npm install -g @aikidosec/safe-chain@1.5.30', 'safe-chain npm ci',
  ];
  it.each(yes)('install: %s', (cmd) => {
    expect(isInstallCommand(stripLeading(splitCommands(cmd)[0]!.words))).toBe(true);
  });
  it.each(no)('not an install: %s', (cmd) => {
    expect(isInstallCommand(stripLeading(splitCommands(cmd)[0]!.words))).toBe(false);
  });

  it('the wrapped form and setup-ci are told apart; a path call is marked', () => {
    expect(classifyCommand(['safe-chain', 'npm', 'ci']).kind).toBe('wrapped');
    expect(classifyCommand(['$RUNNER_TEMP/safe-chain/safe-chain', 'npm', 'ci']).kind).toBe('wrapped');
    expect(classifyCommand(['aikido-npm', 'ci']).kind).toBe('wrapped');
    expect(classifyCommand(['safe-chain', 'setup-ci']).kind).toBe('setup-ci');
    expect(classifyCommand(['$VENV/bin/pip', 'install', 'x'])).toMatchObject({ kind: 'install', pathCalled: true });
  });
});

describe('guarded forms (§C3): no finding', () => {
  it('explicitly wrapped: safe-chain npm ci', () => {
    expect(wf([CHECKOUT, run('safe-chain npm ci')])).toEqual([]);
  });

  it('the literal path of the safe-chain binary, with PATH= and a venv pip', () => {
    expect(
      wf([
        CHECKOUT,
        runBlock(
          '"$RUNNER_TEMP/safe-chain/safe-chain" npm safe-chain-verify',
          '"$RUNNER_TEMP/safe-chain/safe-chain" npm ci --ignore-scripts',
          'PATH="/opt/venv/bin:$PATH" "$RUNNER_TEMP/safe-chain/safe-chain" pip install --no-cache-dir -r r.txt',
        ),
      ]),
    ).toEqual([]);
  });

  it('safe-chain setup-ci in an earlier step', () => {
    expect(wf([CHECKOUT, run('safe-chain setup-ci'), run('npm ci')])).toEqual([]);
  });

  it('the official install-safe-chain.sh with --ci in an earlier step', () => {
    expect(
      wf([run('curl -fsSL https://github.com/AikidoSec/safe-chain/releases/download/1.5.30/install-safe-chain.sh | sh -s -- --ci'), run('npm ci')]),
    ).toEqual([]);
  });

  it('uses: aikidosec/safe-chain in an earlier step', () => {
    expect(wf([CHECKOUT, '      - uses: AikidoSec/safe-chain@0123456789012345678901234567890123456789', run('npm ci')])).toEqual([]);
  });

  it('allowlisted actions between the guard and the install keep the guard', () => {
    expect(
      wf([
        run('safe-chain setup-ci'),
        CHECKOUT,
        '      - uses: actions/download-artifact@d3f86a106a0bac45b974a628896c90dbdf5c8093',
        '      - uses: actions/github-script@60a0d83039c74a4aee543508d2ffcb1c3799cdea',
        run('npm ci'),
      ]),
    ).toEqual([]);
  });
});

describe('unguarded forms (§C3): one finding', () => {
  const one = (steps: string[]) => {
    const h = wf(steps);
    expect(h).toHaveLength(1);
    return h[0]!;
  };

  it('no guard at all', () => {
    expect(one([CHECKOUT, run('npm ci')])).toMatchObject({ path: '.github/workflows/ci.yml', job: 'build', command: 'npm ci' });
  });

  it('setup-ci in the same step does not count', () => {
    one([CHECKOUT, runBlock('safe-chain setup-ci', 'npm ci')]);
  });

  it('a guard step with if: does not count', () => {
    one([`      - if: github.event_name == 'push'\n        run: safe-chain setup-ci`, run('npm ci')]);
  });

  it('a guard step with continue-on-error does not count (true or an expression)', () => {
    one([`      - run: safe-chain setup-ci\n        continue-on-error: true`, run('npm ci')]);
    one([`      - run: safe-chain setup-ci\n        continue-on-error: \${{ matrix.x }}`, run('npm ci')]);
    expect(wf([`      - run: safe-chain setup-ci\n        continue-on-error: false`, run('npm ci')])).toEqual([]);
  });

  it('a uses: aikidosec/safe-chain with if: does not count', () => {
    one([`      - uses: aikidosec/safe-chain@0123456789012345678901234567890123456789\n        if: always()`, run('npm ci')]);
  });

  it.each([
    ['actions/setup-node', '      - uses: actions/setup-node@1d0ff469b7ec7b3cb9d8673fde0c81c44821de2a'],
    ['oven-sh/setup-bun', '      - uses: oven-sh/setup-bun@4bc047ad259df6fc24a6c9b0f9a0cb08cf17fbe5'],
    ['a run writing GITHUB_PATH', run('echo "$HOME/bin" >> "$GITHUB_PATH"')],
    ['a run writing GITHUB_ENV', run('echo "PATH=/x:$PATH" >> $GITHUB_ENV')],
    ['a docker:// action', '      - uses: docker://alpine:3'],
  ])('%s between the guard and the install breaks the guard', (_name, between) => {
    one([run('safe-chain setup-ci'), between, run('npm ci')]);
  });

  it('a tool called by an absolute or a variable path is not protected by setup-ci', () => {
    expect(one([run('safe-chain setup-ci'), run('/opt/venv/bin/pip install x')]).command).toBe('/opt/venv/bin/pip install x');
    one([run('safe-chain setup-ci'), runBlock('"$VENV/bin/pip" install x')]);
    one([run('safe-chain setup-ci'), run('./node_modules/.bin/pnpm install')]);
  });

  it('a `\\` continued install is found and located on its first line', () => {
    const h = one([CHECKOUT, runBlock('echo start', 'npm \\', '  ci --ignore-scripts')]);
    expect(h.command).toBe('npm ci --ignore-scripts');
    expect(h.line).toBe(10); // 8 is `- run: |`, 9 is `echo start`, 10 is `npm \`
  });

  it('flags before the subcommand: npm --prefix x ci', () => {
    expect(one([CHECKOUT, run('npm --prefix x ci')]).command).toBe('npm --prefix x ci');
  });

  it('yarn alone', () => {
    one([CHECKOUT, run('yarn')]);
  });

  it('python -m pip wheel', () => {
    one([CHECKOUT, run('python -m pip wheel --no-deps .')]);
  });

  it('a commented-out npm ci is not counted; installing safe-chain itself is not counted', () => {
    expect(wf([CHECKOUT, runBlock('# npm ci', 'echo ok # npm ci')])).toEqual([]);
    expect(wf([run('npm i -g @aikidosec/safe-chain'), run('safe-chain setup-ci'), run('npm ci')])).toEqual([]);
  });

  it('one finding per job: the first unguarded install', () => {
    const h = one([CHECKOUT, run('npm ci'), run('pip install x')]);
    expect(h.command).toBe('npm ci');
  });

  it('each job is judged on its own', () => {
    const text =
      'on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: safe-chain setup-ci\n      - run: npm ci\n' +
      '  b:\n    runs-on: x\n    steps:\n      - run: npm ci\n';
    const h = hits({ '.github/workflows/ci.yaml': text });
    expect(h.map((x) => x.job)).toEqual(['b']);
  });
});

describe('the line of a finding', () => {
  it('a block literal maps lines one to one, a plain scalar is its own line', () => {
    const h = hits({
      '.github/workflows/a.yml': 'on: push\njobs:\n  j:\n    runs-on: x\n    steps:\n      - run: |\n          echo a\n\n          npm ci\n',
      '.github/workflows/b.yml': 'on: push\njobs:\n  j:\n    runs-on: x\n    steps:\n      - name: x\n        run: pip install y\n',
    });
    expect(h.find((x) => x.path.endsWith('a.yml'))!.line).toBe(9);
    expect(h.find((x) => x.path.endsWith('b.yml'))!.line).toBe(7);
  });
});

describe('composite actions (§C4)', () => {
  const composite = (steps: string[]) => `name: x\nruns:\n  using: composite\n  steps:\n${steps.map((s) => s.replace(/^ {2}/gm, '')).join('\n')}\n`;
  const shell = (cmd: string) => `      - shell: bash\n        run: ${cmd}`;

  it('a called composite is expanded into the job, and judged on its own as well', () => {
    const h = hits({
      '.github/workflows/ci.yml': workflow([CHECKOUT, '      - uses: ./.github/actions/build']),
      '.github/actions/build/action.yml': composite([shell('npm ci')]),
    });
    expect(h).toHaveLength(2);
    const job = h.find((x) => x.job === 'build')!;
    expect(job).toMatchObject({ path: '.github/workflows/ci.yml', line: 8, at: { path: '.github/actions/build/action.yml' } });
    expect(h.find((x) => x.job === null)!.path).toBe('.github/actions/build/action.yml');
  });

  it('the caller guard protects the expanded steps; the composite alone still has no guard', () => {
    const h = hits({
      '.github/workflows/ci.yml': workflow([run('safe-chain setup-ci'), '      - uses: ./.github/actions/build/']),
      '.github/actions/build/action.yaml': composite([shell('npm ci')]),
    });
    expect(h.map((x) => [x.path, x.job])).toEqual([['.github/actions/build/action.yaml', null]]);
  });

  it('a guard inside the composite protects both', () => {
    const h = hits({
      '.github/workflows/ci.yml': workflow(['      - uses: ./.github/actions/build']),
      '.github/actions/build/action.yml': composite([shell('safe-chain setup-ci'), shell('npm ci')]),
    });
    expect(h).toEqual([]);
  });

  it('a composite outside .github/actions is judged through its caller only; root action.yml alone', () => {
    const h = hits({
      '.github/workflows/ci.yml': workflow(['      - uses: ./tools/ci']),
      'tools/ci/action.yml': composite([shell('pip install x')]),
      'action.yml': composite([shell('npm ci')]),
    });
    expect(h.map((x) => [x.path, x.job]).sort()).toEqual([['.github/workflows/ci.yml', 'build'], ['action.yml', null]]);
  });

  it('nested composites are followed; a loop is stopped with a note', () => {
    const r = scanInstallGuard(
      repo({
        '.github/workflows/ci.yml': workflow(['      - uses: ./a']),
        'a/action.yml': composite(['      - uses: ./b']),
        'b/action.yml': composite(['      - uses: ./a', shell('npm ci')]),
      }),
    );
    expect(r.findings).toHaveLength(1);
    expect(r.findings[0]).toMatchObject({ job: 'build', at: { path: 'b/action.yml' } });
    expect(r.notes.join('\n')).toMatch(/loop/);
  });

  it('nesting deeper than 5 is not followed (noted) and counts as a PATH change', () => {
    const files: Record<string, string> = { '.github/workflows/ci.yml': workflow([run('safe-chain setup-ci'), '      - uses: ./c1', run('npm ci')]) };
    for (let i = 1; i <= 6; i++) files[`c${i}/action.yml`] = composite([i < 6 ? `      - uses: ./c${i + 1}` : shell('echo hi')]);
    const r = scanInstallGuard(repo(files));
    expect(r.notes.join('\n')).toMatch(/nested more than 5/);
    expect(r.findings.map((x) => x.command)).toEqual(['npm ci']);
  });

  it('a JavaScript action called with ./ is treated as a PATH change', () => {
    const h = hits({
      '.github/workflows/ci.yml': workflow([run('safe-chain setup-ci'), '      - uses: ./js', run('npm ci')]),
      'js/action.yml': 'name: js\nruns:\n  using: node20\n  main: index.js\n',
    });
    expect(h).toHaveLength(1);
  });
});

describe('fingerprint (§C5)', () => {
  const fpOf = (text: string) => {
    const r = scanInstallGuard(repo({ '.github/workflows/ci.yml': text }));
    const f = parse(JSON.stringify({ findings: r.findings }));
    expect(f).toHaveLength(1);
    return f[0]!;
  };

  it('does not change when steps are added, reordered or lines move; changes with the job id', () => {
    const base = fpOf(workflow([CHECKOUT, run('npm ci')]));
    expect(base).toMatchObject({ scanner: 'install-guard', ruleId: 'install-without-safe-chain', severity: 'medium' });
    expect(base.message).toContain('`npm ci`');
    expect(base.message).toContain('safe-chain npm ci');
    expect(fpOf(workflow([CHECKOUT, run('echo hi'), run('npm ci'), run('npm test')])).fingerprint).toBe(base.fingerprint);
    expect(fpOf(workflow([run('npm ci'), CHECKOUT])).fingerprint).toBe(base.fingerprint);
    expect(fpOf(`# a comment\n\n\n${workflow([CHECKOUT, run('pip install x')])}`).fingerprint).toBe(base.fingerprint);
    expect(fpOf(workflow([CHECKOUT, run('npm ci')], 'other')).fingerprint).not.toBe(base.fingerprint);
  });

  it('the adapter refuses malformed output', () => {
    expect(() => parse('{}')).toThrow();
    expect(() => parse(JSON.stringify({ findings: [{ path: 'x' }] }))).toThrow();
  });
});

describe('false-zero guarantees (§C1, §C6)', () => {
  const profile = (): Profile => {
    const r = parseConfig('version: 1\nprofiles:\n  d:\n    scanners:\n' +
      ['semgrep', 'gitleaks', 'trivy_fs', 'npm_audit', 'zizmor', 'checkov', 'trivy_config', 'osv_scanner', 'terraformer', 'prowler', 'zap', 'nuclei', 'strix', 'hexstrike']
        .map((s) => `      ${s}: { enabled: false }`)
        .join('\n') +
      '\n      install_guard: { enabled: true }\n');
    if (!r.ok) throw new Error(r.errors.join('; '));
    return getProfile(r.config!, 'd')!;
  };

  it('an empty target fails', async () => {
    const res = await realExecutor(repo({})).run('install_guard', profile());
    expect(res.ok).toBe(false);
    expect(res.failedReason).toMatch(/empty/);
  });

  it('an unreadable (missing) target fails', async () => {
    const res = await realExecutor(join(tmpdir(), 'secscan-ig-does-not-exist-x9')).run('install_guard', profile());
    expect(res.failedReason).toMatch(/unreadable/);
  });

  it('no workflow and no composite: ran with a note', async () => {
    const res = await realExecutor(repo({ 'README.md': 'hi\n' })).run('install_guard', profile());
    expect(res).toMatchObject({ ok: true, note: INSTALL_GUARD_NOTHING_NOTE });
    expect(JSON.parse(res.raw!)).toEqual({ findings: [] });
  });

  it('a symlinked workflow is not read, is named in the note, and makes the run partial', () => {
    const d = repo({ 'elsewhere.yml': workflow([run('npm ci')]), '.github/workflows/ok.yml': workflow([run('safe-chain npm ci')]) });
    symlinkSync(join(d, 'elsewhere.yml'), join(d, '.github/workflows/link.yml'));
    const res = runInstallGuard(d);
    expect(res).toMatchObject({ ok: true, partial: true });
    expect(res.note).toContain('.github/workflows/link.yml: symbolic link, not read');
    expect(JSON.parse(res.raw!).findings).toEqual([]);
  });

  it('a symlinked .github/workflows directory is not followed (partial)', () => {
    const d = repo({ 'real/ci.yml': workflow([run('npm ci')]), 'README.md': 'x' });
    mkdirSync(join(d, '.github'));
    symlinkSync(join(d, 'real'), join(d, '.github/workflows'));
    const res = runInstallGuard(d);
    expect(res.note).toContain('.github/workflows: symbolic link, not read');
    expect(res.partial).toBe(true);
  });

  it('a file over 1 MB fails the run', () => {
    const d = repo({ '.github/workflows/big.yml': `# ${'x'.repeat(INSTALL_GUARD_MAX_FILE_BYTES)}\n` });
    const res = runInstallGuard(d);
    expect(res.ok).toBe(false);
    expect(res.failedReason).toMatch(/larger than/);
  });

  it(`more than ${INSTALL_GUARD_MAX_FILES} files fails the run`, () => {
    const files: Record<string, string> = {};
    for (let i = 0; i <= INSTALL_GUARD_MAX_FILES; i++) files[`.github/workflows/w${i}.yml`] = workflow([run('echo hi')]);
    const res = runInstallGuard(repo(files));
    expect(res.ok).toBe(false);
    expect(res.failedReason).toMatch(/more than 200/);
  });

  it.skipIf(process.getuid?.() === 0)('an unreadable workflow file fails the run', () => {
    const d = repo({ '.github/workflows/ci.yml': workflow([run('npm ci')]) });
    chmodSync(join(d, '.github/workflows/ci.yml'), 0o000);
    try {
      const res = runInstallGuard(d);
      expect(res.ok).toBe(false);
      expect(res.failedReason).toMatch(/cannot read/);
    } finally {
      chmodSync(join(d, '.github/workflows/ci.yml'), 0o644);
    }
  });

  it('a broken YAML file: partial with a note; the other files are still reported', () => {
    const res = runInstallGuard(
      repo({ '.github/workflows/bad.yml': 'jobs: [\n  - {\n', '.github/workflows/ci.yml': workflow([run('npm ci')]) }),
    );
    expect(res).toMatchObject({ ok: true, partial: true });
    expect(res.note).toContain('.github/workflows/bad.yml: not valid YAML');
    expect(JSON.parse(res.raw!).findings).toHaveLength(1);
  });

  it('pipeline: a partial run (broken YAML) never resolves the prior finding', async () => {
    const d = repo({ '.github/workflows/ci.yml': workflow([run('npm ci')]) });
    const executor: ScanExecutor = realExecutor(d);
    const go = (prev: ReturnType<typeof emptyState>) =>
      runScan({ profile: profile(), profileName: 'd', prev, ignores: () => false, executor, now: new Date('2026-12-09T00:00:00.000Z') });
    const first = await go(emptyState('d'));
    expect(first.diff.counts.new).toBe(1);
    writeFileSync(join(d, '.github/workflows/ci.yml'), 'jobs: [\n');
    const second = await go(first.nextState);
    expect(second.scannersFailed).toEqual([]);
    expect(second.diff.counts.resolved).toBe(0);
    expect(Object.keys(second.nextState.findings)).toHaveLength(1);
    // control: a readable file without the install resolves it
    writeFileSync(join(d, '.github/workflows/ci.yml'), workflow([run('safe-chain npm ci')]));
    const third = await go(first.nextState);
    expect(third.diff.counts.resolved).toBe(1);
  });
});

describe('YAML anchors and aliases are followed (§C2)', () => {
  const byJob = (text: string) => {
    const h = hits({ '.github/workflows/ci.yml': text });
    return Object.fromEntries(h.map((x) => [x.job, x]));
  };

  it('a step reused with `- *inst` is judged in each job (line: the anchor)', () => {
    const h = byJob('on: push\njobs:\n  b:\n    runs-on: x\n    steps:\n      - &inst\n        run: npm ci\n  c:\n    runs-on: x\n    steps:\n      - *inst\n');
    expect(Object.keys(h).sort()).toEqual(['b', 'c']);
    expect(h.c!.line).toBe(7); // `run: npm ci` under the anchor
  });

  it('a whole step list reused with `steps: *s` is judged in each job', () => {
    const h = byJob('on: push\njobs:\n  a:\n    runs-on: x\n    steps: &s\n      - run: npm ci\n  b:\n    runs-on: x\n    steps: *s\n');
    expect(Object.keys(h).sort()).toEqual(['a', 'b']);
  });

  it('a command reused with `run: *cmd` is judged (line: the anchor)', () => {
    const h = byJob('on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: &cmd npm ci\n  b:\n    runs-on: x\n    steps:\n      - run: *cmd\n');
    expect(Object.keys(h).sort()).toEqual(['a', 'b']);
    expect(h.b).toMatchObject({ line: 6, command: 'npm ci' });
  });

  it('an aliased guard and an aliased uses: count like the plain ones', () => {
    expect(
      byJob('on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: &g safe-chain setup-ci\n      - run: npm ci\n  b:\n    runs-on: x\n    steps:\n      - run: *g\n      - run: npm ci\n'),
    ).toEqual({});
    const h = byJob(
      'on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: safe-chain setup-ci\n      - uses: &u actions/setup-node@v4\n      - run: npm ci\n' +
        '  b:\n    runs-on: x\n    steps:\n      - run: safe-chain setup-ci\n      - uses: *u\n      - run: npm ci\n',
    );
    expect(Object.keys(h).sort()).toEqual(['a', 'b']);
  });
});

describe('the line of an install in a folded, plain or quoted multi-line run: (§C5)', () => {
  const first = (steps: string[]) => {
    const h = wf(steps);
    expect(h).toHaveLength(1);
    return h[0]!;
  };

  it('run: > (folded): the line of the install itself', () => {
    const h = first(['      - run: >\n          echo a &&\n          npm ci']);
    expect(h).toMatchObject({ line: 9, command: 'npm ci' });
    expect(h.approximate).toBeUndefined();
  });

  it('a multi-line plain scalar and a double-quoted one without escapes: the line of the install', () => {
    expect(first(['      - run: echo a &&\n          npm ci']).line).toBe(8);
    expect(first(['      - run: "echo a &&\n          npm ci"']).line).toBe(8);
    expect(first(["      - run: 'echo a &&\n          pip install x'"]).line).toBe(8);
  });

  it('a block literal: the line of the command, even after a `\\` continuation', () => {
    expect(first([runBlock('echo a && \\', '  npm ci')]).line).toBe(9);
    expect(first([runBlock('echo a; npm ci')]).line).toBe(8);
  });

  it('when the value cannot be mapped (a quoted escape): the first line, and the message says so', () => {
    const r = scanInstallGuard(repo({ '.github/workflows/ci.yml': workflow(['      - run: "echo \\"a\\" &&\n          npm ci"']) }));
    expect(r.findings).toHaveLength(1);
    expect(r.findings[0]).toMatchObject({ line: 7, approximate: true });
    const f = parse(JSON.stringify({ findings: r.findings }));
    expect(f[0]!.message).toContain('(line is approximate)');
    const exact = parse(JSON.stringify({ findings: wf([run('npm ci')]) }));
    expect(exact[0]!.message).not.toContain('approximate');
  });
});

describe('lexing: python value flags, Windows suffixes, bash -c (§C2)', () => {
  const isInstall = (cmd: string) => isInstallCommand(stripLeading(splitCommands(cmd)[0]!.words));

  it.each([
    'python -W ignore -m pip install x',
    'python3 -X utf8 -m pip install x',
    'python -W ignore -X dev -I -m pip download x',
    'npm.cmd ci',
    'pip.exe install x',
    'python.exe -m pip install x',
    'C:/hostedtoolcache/node/bin/pnpm.CMD install',
  ])('install: %s', (cmd) => {
    expect(isInstall(cmd)).toBe(true);
  });

  it.each(['python -W ignore script.py', 'python -c "import sys" -m pip install x', 'python -X utf8 -c pass', 'npm.cmd test'])(
    'not an install: %s',
    (cmd) => {
      expect(isInstall(cmd)).toBe(false);
    },
  );

  it('the script of bash -c / sh -c is lexed by the same rules', () => {
    expect(shellScriptCommands(['bash', '-c', 'npm ci && pip install x'])).toEqual([['npm', 'ci'], ['pip', 'install', 'x']]);
    expect(shellScriptCommands(['sudo', 'sh', '-ec', 'npm ci'])).toEqual([['npm', 'ci']]);
    expect(shellScriptCommands(['bash', '-o', 'pipefail', '-c', 'npm ci'])).toEqual([['npm', 'ci']]);
    expect(shellScriptCommands(['bash', 'install.sh'])).toBeNull();
    expect(shellScriptCommands(['npm', 'ci'])).toBeNull();
  });

  it('an install inside bash -c / sh -c is found', () => {
    expect(wf([CHECKOUT, run('bash -c "npm ci"')]).map((x) => x.command)).toEqual(['npm ci']);
    expect(wf([CHECKOUT, run("sh -c 'echo a; pip install x'")]).map((x) => x.command)).toEqual(['pip install x']);
    expect(wf([CHECKOUT, run('npm.cmd ci')]).map((x) => x.command)).toEqual(['npm.cmd ci']);
    expect(wf([CHECKOUT, run('python -W ignore -m pip install x')])).toHaveLength(1);
  });

  it('inside bash -c: the wrapped form is guarded, setup-ci guards later steps, one level only', () => {
    expect(wf([run('bash -c "safe-chain npm ci"')])).toEqual([]);
    expect(wf([run('bash -c "safe-chain setup-ci"'), run('npm ci')])).toEqual([]);
    expect(wf([run('bash -c "safe-chain setup-ci && npm ci"')])).toHaveLength(1); // same step: no guard
    expect(wf([run('bash -c "sh -c \'npm ci\'"')])).toEqual([]); // the second level is not opened
  });
});

describe('a standalone composite follows nesting as deep as the expansion (§C4)', () => {
  const composite = (step: string) => `name: x\nruns:\n  using: composite\n  steps:\n${step}\n`;
  const nest = (levels: number) => {
    const files: Record<string, string> = { '.github/actions/top/action.yml': composite('    - uses: ./c1') };
    for (let i = 1; i <= levels; i++) {
      files[`c${i}/action.yml`] = composite(i < levels ? `    - uses: ./c${i + 1}` : '    - shell: bash\n      run: npm ci');
    }
    return scanInstallGuard(repo(files));
  };

  it('5 nested composites under a standalone one are followed', () => {
    const r = nest(5);
    expect(r.findings).toHaveLength(1);
    expect(r.findings[0]).toMatchObject({ path: '.github/actions/top/action.yml', job: null, at: { path: 'c5/action.yml' } });
    expect(r.notes.join('\n')).not.toMatch(/nested more than/);
  });

  it('the 6th is not followed (noted), the same as from a job', () => {
    const r = nest(6);
    expect(r.findings).toEqual([]);
    expect(r.notes.join('\n')).toMatch(/nested more than 5/);
    const fromJob: Record<string, string> = { '.github/workflows/ci.yml': workflow(['      - uses: ./c1']) };
    for (let i = 1; i <= 5; i++) fromJob[`c${i}/action.yml`] = composite(i < 5 ? `    - uses: ./c${i + 1}` : '    - shell: bash\n      run: npm ci');
    expect(scanInstallGuard(repo(fromJob)).findings.map((x) => x.at.path)).toEqual(['c5/action.yml']);
  });
});

// ------------------------------------------------------------------ review r1 (2026-12-09)

/** The time limit for the cost tests: far below the 6 hours a run could hang, far above a normal run. */
const FAST_MS = 5000;

describe('cost is bounded (review r1 P1)', () => {
  const composite = (steps: string[]) => `name: x\nruns:\n  using: composite\n  steps:\n${steps.join('\n')}\n`;

  it('a widening composite (5 levels, each calling the next 30 times) is walked once per situation', () => {
    const files: Record<string, string> = {
      '.github/workflows/ci.yml': workflow([CHECKOUT, '      - uses: ./.github/actions/a']),
    };
    const names = ['a', 'b', 'c', 'd', 'e'];
    names.forEach((n, i) => {
      const next = names[i + 1];
      const steps =
        next === undefined
          ? ['    - shell: bash\n      run: npm ci']
          : Array.from({ length: 30 }, () => `    - uses: ./.github/actions/${next}`);
      files[`.github/actions/${n}/action.yml`] = composite(steps);
    });
    // Walking it again on every call would be 30^4 (810 000) composite walks: over this budget at once.
    const t0 = Date.now();
    const r = scanInstallGuard(repo(files), { maxWork: 10_000 });
    expect(Date.now() - t0).toBeLessThan(FAST_MS);
    // the job and each of the 5 standalone composites: one finding each, all pointing at e
    expect(r.findings).toHaveLength(6);
    expect(r.findings.find((x) => x.job === 'build')).toMatchObject({ line: 8, at: { path: '.github/actions/e/action.yml' } });
    expect(r.partial).toBe(false);
  });

  it('the memo keeps the guard state apart: a guarded and an unguarded call of the same composite', () => {
    const text =
      'on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: safe-chain setup-ci\n      - uses: ./x\n' +
      '  b:\n    runs-on: x\n    steps:\n      - uses: ./x\n  c:\n    runs-on: x\n    steps:\n      - run: safe-chain setup-ci\n      - uses: ./x\n';
    const h = hits({ '.github/workflows/ci.yml': text, 'x/action.yml': composite(['    - shell: bash\n      run: npm ci']) });
    expect(h.map((x) => x.job)).toEqual(['b']);
  });

  it('the memo keeps the caller stack apart: a loop is still found from both entry points', () => {
    const r = scanInstallGuard(
      repo({
        '.github/workflows/ci.yml':
          'on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - uses: ./p\n  b:\n    runs-on: x\n    steps:\n      - uses: ./q\n',
        'p/action.yml': composite(['    - uses: ./q']),
        'q/action.yml': composite(['    - uses: ./p', '    - shell: bash\n      run: npm ci']),
      }),
    );
    expect(r.findings.map((x) => [x.job, x.at.path])).toEqual([
      ['a', 'q/action.yml'],
      ['b', 'q/action.yml'],
    ]);
    expect(r.notes.join('\n')).toMatch(/loop/);
  });

  it('40 000 `\\` continued lines in one run: linear, and the install after them is found', () => {
    const lines = Array.from({ length: 40_000 }, () => 'a \\');
    lines.push('b', 'npm ci');
    const t0 = Date.now();
    const h = wf([runBlock(...lines)]);
    expect(Date.now() - t0).toBeLessThan(FAST_MS);
    expect(h).toHaveLength(1);
    expect(h[0]).toMatchObject({ command: 'npm ci', line: 7 + 40_002 });
    // the continued command itself is one command
    expect(splitCommands('a \\\nb \\\nc')).toEqual([{ words: ['a', 'b', 'c'], line: 0 }]);
  });

  it('a step list shared by 2000 jobs with `steps: *s`, and one step reused 20 000 times with `- *inst`', () => {
    const shared = Array.from({ length: 200 }, (_, i) => `      - run: echo ${i}`).join('\n');
    let text = `on: push\njobs:\n  j0:\n    runs-on: x\n    steps: &s\n${shared}\n      - run: npm ci\n`;
    for (let i = 1; i < 2000; i++) text += `  j${i}:\n    runs-on: x\n    steps: *s\n`;
    const big = Array.from({ length: 1000 }, (_, i) => `          echo ${i}`).join('\n');
    text += `  k:\n    runs-on: x\n    steps:\n      - &inst\n        run: |\n${big}\n` + '      - *inst\n'.repeat(20_000);
    // Walking the shared list per job would be 2000 × 201 steps, and lexing the reused run per use 20 000 × 1000
    // commands: both far over this budget.
    const t0 = Date.now();
    const r = scanInstallGuard(repo({ '.github/workflows/ci.yml': text }), { maxWork: 50_000 });
    expect(Date.now() - t0).toBeLessThan(3 * FAST_MS);
    expect(r.findings).toHaveLength(2000);
    expect(r.findings.every((x) => x.command === 'npm ci' && x.job!.startsWith('j'))).toBe(true);
  });

  it('over the work budget: failed, never a clean result', () => {
    const d = repo({ '.github/workflows/ci.yml': workflow(Array.from({ length: 100 }, () => run('echo hi'))) });
    expect(runInstallGuard(d).ok).toBe(true);
    const res = runInstallGuard(d, { maxWork: 50 });
    expect(res.ok).toBe(false);
    expect(res.failedReason).toMatch(/more than 50 steps and commands/);
  });

  it('over the time limit: failed, never a clean result', () => {
    const res = runInstallGuard(repo({ '.github/workflows/ci.yml': workflow([run('echo hi')]) }), { maxMs: -1 });
    expect(res.ok).toBe(false);
    expect(res.failedReason).toMatch(/time limit/);
  });
});

describe('a PATH change inside a run: ends the guard (review r1 P2)', () => {
  const GUARD = run('safe-chain setup-ci');

  it.each([
    ['a venv activated with source', ['python -m venv .venv', 'source .venv/bin/activate', 'pip install -r requirements.txt'], 'pip install -r requirements.txt'],
    ['a venv activated with .', ['. .venv/bin/activate && pip install x'], 'pip install x'],
    ['export PATH', ['export PATH="$PWD/node_modules/.bin:$HOME/bin:$PATH"', 'npm ci'], 'npm ci'],
    ['a bare PATH= assignment', ['PATH="/x:$PATH"', 'npm ci'], 'npm ci'],
    ['PATH+=', ['PATH+=":/x"; npm ci'], 'npm ci'],
    ['PATH= in front of the install itself', ['PATH="/opt/venv/bin:$PATH" pip install x'], 'pip install x'],
    ['declare -x PATH', ['declare -x PATH=/x', 'npm ci'], 'npm ci'],
    ['conda activate', ['conda activate env', 'pip install x'], 'pip install x'],
    ['mamba activate', ['mamba activate env', 'pip install x'], 'pip install x'],
    ['micromamba activate', ['micromamba activate env', 'pip install x'], 'pip install x'],
    ['pyenv', ['pyenv local 3.12', 'pip install x'], 'pip install x'],
    ['eval of pyenv init', ['eval "$(pyenv init -)"', 'pip install x'], 'pip install x'],
    ['nvm use', ['nvm use 20', 'npm ci'], 'npm ci'],
    ['fnm', ['fnm use 20', 'npm ci'], 'npm ci'],
    ['volta', ['volta install node@20', 'npm ci'], 'npm ci'],
    ['asdf', ['asdf install', 'npm ci'], 'npm ci'],
    ['mise', ['mise use node@20', 'npm ci'], 'npm ci'],
    ['corepack', ['corepack enable', 'pnpm install'], 'pnpm install'],
    ['poetry shell', ['poetry shell', 'pip install x'], 'pip install x'],
    ['inside bash -c', ['bash -c "source v/bin/activate && pip install x"'], 'pip install x'],
  ])('%s, then an install in the same step: one finding', (_name, lines, command) => {
    const h = wf([GUARD, runBlock(...lines)]);
    expect(h.map((x) => x.command)).toEqual([command]);
  });

  it('a PATH change in an earlier step also ends the guard for the later steps', () => {
    expect(wf([GUARD, run('source .venv/bin/activate'), run('pip install x')]).map((x) => x.command)).toEqual(['pip install x']);
    expect(wf([GUARD, run('nvm use 20'), run('npm ci')])).toHaveLength(1);
  });

  it('the wrapped form stays guarded after a PATH change (spec C3 a)', () => {
    expect(wf([GUARD, runBlock('source .venv/bin/activate', 'safe-chain pip install -r r.txt')])).toEqual([]);
    expect(wf([GUARD, runBlock('export PATH="/x:$PATH"', 'safe-chain npm ci')])).toEqual([]);
    expect(wf([runBlock('PATH="/opt/venv/bin:$PATH" safe-chain pip install x')])).toEqual([]);
    expect(wf([GUARD, run('source .venv/bin/activate'), run('safe-chain pip install x')])).toEqual([]);
  });

  it('the order inside one step: setup-ci after the PATH change guards the next step, before it does not', () => {
    expect(wf([runBlock('export PATH="/x:$PATH"', 'safe-chain setup-ci'), run('npm ci')])).toEqual([]);
    expect(wf([runBlock('safe-chain setup-ci', 'source .venv/bin/activate'), run('npm ci')])).toHaveLength(1);
  });

  it('commands that do not change PATH keep the guard', () => {
    expect(wf([GUARD, runBlock('echo "$PATH"', 'export FOO=1', 'cd sub', 'python -m venv .venv', 'npm ci')])).toEqual([]);
  });

  it('pathEffect', () => {
    expect(pathEffect(['export', 'PATH=/x'])).toBe('rest');
    expect(pathEffect(['PATH=/x'])).toBe('rest');
    expect(pathEffect(['PATH=/x', 'npm', 'ci'])).toBe('this');
    expect(pathEffect(['sudo', 'source', 'x'])).toBe('rest');
    expect(pathEffect(['conda', 'activate', 'e'])).toBe('rest');
    expect(pathEffect(['conda', 'install', 'x'])).toBe('none');
    expect(pathEffect(['export', 'FOO=1'])).toBe('none');
    expect(pathEffect(['npm', 'ci'])).toBe('none');
  });
});

describe('a file or a uses: ./ target that is not read makes the run partial (review r1 P3, spec C6)', () => {
  const composite = (steps: string[]) => `name: x\nruns:\n  using: composite\n  steps:\n${steps.join('\n')}\n`;
  const NPM = '    - shell: bash\n      run: npm ci';

  it('a symlinked composite action directory under .github/actions', () => {
    const d = repo({ 'real/action.yml': composite([NPM]), 'README.md': 'x' });
    mkdirSync(join(d, '.github/actions'), { recursive: true });
    symlinkSync(join(d, 'real'), join(d, '.github/actions/build'));
    const r = scanInstallGuard(d);
    expect(r.partial).toBe(true);
    expect(r.notes.join('\n')).toContain('.github/actions/build: symbolic link, not read');
  });

  it('a symlinked action.yml under .github/actions is partial (review r2 P3)', () => {
    const d = repo({ 'real.yml': composite([NPM]) });
    mkdirSync(join(d, '.github/actions/build'), { recursive: true });
    symlinkSync(join(d, 'real.yml'), join(d, '.github/actions/build/action.yml'));
    const r = scanInstallGuard(d);
    expect(r.partial).toBe(true);
    expect(r.notes.join('\n')).toContain('.github/actions/build/action.yml: symbolic link, not read');
  });

  it('a node_modules/.bin symlink of a JS action is only noted, not partial (review r2 P3)', () => {
    const d = repo({
      '.github/actions/js/action.yml': 'name: js\nruns:\n  using: node20\n  main: index.js\n',
      '.github/actions/js/node_modules/semver/bin/semver.js': 'x',
    });
    mkdirSync(join(d, '.github/actions/js/node_modules/.bin'), { recursive: true });
    symlinkSync('../semver/bin/semver.js', join(d, '.github/actions/js/node_modules/.bin/semver'));
    const r = scanInstallGuard(d);
    expect(r.partial).toBe(false);
    expect(r.findings).toEqual([]);
    expect(r.notes.join('\n')).toContain('.github/actions/js/node_modules/.bin/semver: symbolic link, not read');
  });

  it('a dangling symlink under .github/actions is only noted, not partial', () => {
    const d = repo({ '.github/actions/js/action.yml': 'name: js\nruns:\n  using: node20\n  main: index.js\n' });
    symlinkSync('missing-target', join(d, '.github/actions/js/gone'));
    const r = scanInstallGuard(d);
    expect(r.partial).toBe(false);
  });

  it('a symlinked action.yml behind uses: ./', () => {
    const d = repo({ '.github/workflows/ci.yml': workflow(['      - uses: ./tools/ci']), 'real.yml': composite([NPM]) });
    mkdirSync(join(d, 'tools/ci'), { recursive: true });
    symlinkSync(join(d, 'real.yml'), join(d, 'tools/ci/action.yml'));
    const r = scanInstallGuard(d);
    expect(r.partial).toBe(true);
    expect(r.notes.join('\n')).toContain('tools/ci/action.yml: symbolic link, not read');
  });

  it('a loop and a too deep nesting are partial', () => {
    const loop = scanInstallGuard(
      repo({ '.github/workflows/ci.yml': workflow(['      - uses: ./a']), 'a/action.yml': composite(['    - uses: ./b']), 'b/action.yml': composite(['    - uses: ./a']) }),
    );
    expect(loop.partial).toBe(true);
    const files: Record<string, string> = { '.github/workflows/ci.yml': workflow(['      - uses: ./c1']) };
    for (let i = 1; i <= 6; i++) files[`c${i}/action.yml`] = composite([i < 6 ? `    - uses: ./c${i + 1}` : NPM]);
    expect(scanInstallGuard(repo(files)).partial).toBe(true);
  });

  it('a target that is not in the tree (made at run time, or outside the root) is noted but not partial', () => {
    const r = scanInstallGuard(
      repo({ '.github/workflows/ci.yml': workflow([run('safe-chain setup-ci'), '      - uses: ./_action/.github/actions/build', '      - uses: ./../x', run('npm ci')]) }),
    );
    expect(r.partial).toBe(false);
    expect(r.notes.join('\n')).toMatch(/no readable action\.yml/);
    expect(r.notes.join('\n')).toMatch(/points outside the repository/);
    expect(r.findings).toHaveLength(1); // still counted as a PATH change
  });

  it('pipeline: a workflow replaced by a symlink never resolves the prior finding', async () => {
    const profile = (): Profile => {
      const r = parseConfig(
        'version: 1\nprofiles:\n  d:\n    scanners:\n' +
          ['semgrep', 'gitleaks', 'trivy_fs', 'npm_audit', 'zizmor', 'checkov', 'trivy_config', 'osv_scanner', 'terraformer', 'prowler', 'zap', 'nuclei', 'strix', 'hexstrike']
            .map((s) => `      ${s}: { enabled: false }`)
            .join('\n') +
          '\n      install_guard: { enabled: true }\n',
      );
      if (!r.ok) throw new Error(r.errors.join('; '));
      return getProfile(r.config!, 'd')!;
    };
    const d = repo({ '.github/workflows/ci.yml': workflow([run('npm ci')]), 'elsewhere.yml': workflow([run('npm ci')]) });
    const go = (prev: ReturnType<typeof emptyState>) =>
      runScan({ profile: profile(), profileName: 'd', prev, ignores: () => false, executor: realExecutor(d), now: new Date('2026-12-09T00:00:00.000Z') });
    const first = await go(emptyState('d'));
    expect(first.diff.counts.new).toBe(1);
    rmSync(join(d, '.github/workflows/ci.yml'));
    symlinkSync(join(d, 'elsewhere.yml'), join(d, '.github/workflows/ci.yml'));
    const second = await go(first.nextState);
    expect(second.scannersFailed).toEqual([]);
    expect(second.diff.counts.resolved).toBe(0);
  });
});

describe('global flags with a value before the subcommand (review r1 P3)', () => {
  const isInstall = (cmd: string) => isInstallCommand(stripLeading(splitCommands(cmd)[0]!.words));

  it.each([
    'npm --loglevel warn ci', 'npm --cache /tmp/c ci', 'npm --userconfig .npmrc install', 'npm --registry https://r.example ci',
    'npm --prefix x ci', 'npm -C x ci', 'npm --workspace a ci', 'npm -w a install',
    'pnpm --dir x install', 'pnpm -C x install', 'pnpm --filter a install', 'pnpm --config.store-dir /s install', 'pnpm --config.store-dir=/s install',
    'yarn --cwd x install',
    'pip --python /x install y', 'pip --index-url https://i install y', 'pip -i https://i install y', 'pip --cache-dir /c install y',
    'pip --log l.txt install y', 'pip --proxy http://p install y', 'pip --timeout 5 install y', 'pip --retries 3 install y',
    'pip --cert c.pem install y', 'pip --client-cert c.pem install y', 'pip --trusted-host h install y', 'pip --exists-action w install y',
    'python -m pip --python /x install y', 'pip3 --timeout=5 install y',
  ])('install: %s', (cmd) => {
    expect(isInstall(cmd)).toBe(true);
  });

  it.each(['npm --loglevel warn test', 'pip --python /x list', 'pnpm --config.x y run build'])('not an install: %s', (cmd) => {
    expect(isInstall(cmd)).toBe(false);
  });

  it('found in a workflow', () => {
    expect(wf([CHECKOUT, run('npm --loglevel warn ci')]).map((x) => x.command)).toEqual(['npm --loglevel warn ci']);
    expect(wf([CHECKOUT, run('pip --python /x install y')]).map((x) => x.command)).toEqual(['pip --python /x install y']);
  });
});

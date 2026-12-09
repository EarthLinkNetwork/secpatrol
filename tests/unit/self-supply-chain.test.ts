// secpatrol's own installs run through safe-chain (spec 2026-12-09 §A): every npm/pip install of the
// image build, the composite actions and the CI workflow calls the pinned safe-chain binary by its
// literal path, after safe-chain's own verify, npm with --ignore-scripts; one safe-chain version and
// sha256 everywhere; nothing of safe-chain in the runtime image; and install_guard (the same check
// secpatrol runs on other repos) finds nothing in this repo's .github.
import { describe, expect, it } from 'vitest';
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parse as parseYaml } from 'yaml';
import { scanInstallGuard } from '../../src/core/install-guard.js';
import {
  IMAGE_SAFE_CHAIN,
  SAFE_CHAIN_SHA256,
  SAFE_CHAIN_URL,
  SAFE_CHAIN_VERSION,
  checkScript,
  checkWorkflow,
  countOf,
  dockerStages,
  npxCalls,
  pinsIn,
  problemsOf,
  retryProblems,
  yamlJobs,
  type InstallUse,
} from '../helpers/safe-chain-wrap.js';

const ROOT = fileURLToPath(new URL('../..', import.meta.url));
const read = (rel: string) => readFileSync(join(ROOT, rel), 'utf8');

describe('self supply chain: the image build (docker/Dockerfile, spec 2026-12-09 §A1, §A3)', () => {
  const dockerfile = read('docker/Dockerfile');
  const stages = dockerStages(dockerfile);

  it('every npm/pip install of every stage runs through /opt/safe-chain/safe-chain after the verify, npm with --ignore-scripts', () => {
    const all: InstallUse[] = [];
    const problems: string[] = [];
    stages.forEach((stage, s) => {
      const runs = stage.filter((i) => i.keyword === 'RUN').map((i) => i.body).join('\n');
      const check = checkScript(runs);
      all.push(...check.installs);
      problems.push(...problemsOf(`stage ${s}`, check, IMAGE_SAFE_CHAIN, false));
    });
    expect(problems).toEqual([]);
    // the extraction found the real installs (not a vacuous pass): npm ci in build, pip install in pyvenv
    expect(countOf(all, 'npm')).toBe(1);
    expect(countOf(all, 'pip')).toBe(1);
  });

  it('a wrong line is caught: an unwrapped install, a missing verify, npm without --ignore-scripts', () => {
    const bad = checkScript('npm ci\n/opt/safe-chain/safe-chain npm ci --ignore-scripts\n');
    expect(problemsOf('x', bad, IMAGE_SAFE_CHAIN, false)).toHaveLength(2);
    const noFlag = checkScript('/opt/safe-chain/safe-chain npm safe-chain-verify\n/opt/safe-chain/safe-chain npm ci\n');
    expect(problemsOf('x', noFlag, IMAGE_SAFE_CHAIN, false)).toEqual(['x: /opt/safe-chain/safe-chain npm ci — npm without --ignore-scripts']);
    const otherPath = checkScript('"$RUNNER_TEMP/sc/safe-chain" npm safe-chain-verify\n"$RUNNER_TEMP/sc/safe-chain" npm ci --ignore-scripts\n');
    expect(problemsOf('x', otherPath, IMAGE_SAFE_CHAIN, false)).toHaveLength(1);
    const pipNoVenv = checkScript('/opt/safe-chain/safe-chain pip safe-chain-verify\n/opt/safe-chain/safe-chain pip install --no-cache-dir -r r.txt\n');
    expect(problemsOf('x', pipNoVenv, IMAGE_SAFE_CHAIN, false)).toHaveLength(1);
  });

  it('safe-chain comes from the checksum-verified tools stage, at the pinned version', () => {
    expect(dockerfile).toMatch(new RegExp(`^ARG SAFE_CHAIN_VERSION=${SAFE_CHAIN_VERSION.replace(/\./g, '\\.')}$`, 'm'));
    expect(dockerfile).toContain(SAFE_CHAIN_URL);
    const sums = read('docker/checksums.txt').split('\n').filter((l) => /safe-chain/.test(l));
    expect(sums).toEqual([`${SAFE_CHAIN_SHA256}  safe-chain-linuxstatic-x64`]);
    const tools = stages[0]!.map((i) => i.body).join('\n');
    expect(tools.indexOf('sha256sum -c checksums.txt')).toBeGreaterThan(tools.indexOf('safe-chain-linuxstatic-x64'));
    expect(tools).toContain('/out/safe-chain/safe-chain');
    // never into /out/bin, which the runtime copies whole
    for (const line of dockerfile.split('\n')) if (line.includes('safe-chain') && !line.trim().startsWith('#')) expect(line).not.toContain('/out/bin');
  });

  it('the last (runtime) stage holds no safe-chain, ~/.safe-chain or ~/.aikido; the venv comes from its own stage', () => {
    const last = stages[stages.length - 1]!;
    expect(last[0]!.body).toMatch(/ AS runtime$/);
    const text = last.map((i) => `${i.keyword} ${i.body}`).join('\n');
    expect(text).not.toMatch(/safe-chain|\.aikido/);
    expect(text).toContain('COPY --from=pyvenv /opt/venv /opt/venv');
    // the runtime's python3 is the version that built the venv (the build stops otherwise)
    expect(text).toContain('/opt/venv/pyvenv.cfg');
    expect(text).toContain('test "$built" = "$here"');
    // same base image (digest) for the venv stage and the runtime
    const from = (i: number) => stages[i]![0]!.body.split(' ')[0];
    const pyvenv = stages.findIndex((st) => / AS pyvenv$/.test(st[0]!.body));
    expect(pyvenv).toBeGreaterThan(0);
    expect(from(pyvenv)).toBe(from(stages.length - 1));
    expect(from(pyvenv)).toMatch(/@sha256:[0-9a-f]{64}$/);
  });
});

describe('self supply chain: the DAST target vuln-app (docker/compose.yaml)', () => {
  const compose = parseYaml(read('docker/compose.yaml')) as {
    services: Record<string, { build?: { dockerfile_inline?: string } }>;
  };
  const inline = compose.services['vuln-app']!.build!.dockerfile_inline!;
  const instructions = dockerStages(inline).flat();

  it('its lockfile-less npm install runs through safe-chain, fetched with the same pin', () => {
    const runs = instructions.filter((i) => i.keyword === 'RUN').map((i) => i.body).join('\n');
    const check = checkScript(runs);
    expect(problemsOf('vuln-app', check, IMAGE_SAFE_CHAIN, false)).toEqual([]);
    expect(countOf(check.installs, 'npm')).toBe(1);
  });

  it('safe-chain and the npm cache live in one RUN only: fetched, sha256-checked, used, removed (no layer keeps them)', () => {
    // No ADD/COPY brings safe-chain in: an ADD leaves the binary in its own layer even when a later RUN deletes it.
    expect(instructions.filter((i) => i.keyword !== 'RUN' && i.body.includes('safe-chain'))).toEqual([]);
    const withSafeChain = instructions.filter((i) => i.keyword === 'RUN' && i.body.includes('safe-chain'));
    expect(withSafeChain).toHaveLength(1);
    const run = withSafeChain[0]!.body;
    const url = SAFE_CHAIN_URL.replace('${SAFE_CHAIN_VERSION}', SAFE_CHAIN_VERSION);
    const at = (s: string) => {
      const i = run.indexOf(s);
      expect(i, s).toBeGreaterThanOrEqual(0);
      return i;
    };
    const fetched = at(`${url} ${IMAGE_SAFE_CHAIN};`);
    const checked = at(`echo "${SAFE_CHAIN_SHA256}  ${IMAGE_SAFE_CHAIN}" | sha256sum -c -;`);
    const verified = at(`${IMAGE_SAFE_CHAIN} npm safe-chain-verify;`);
    const installed = at(`${IMAGE_SAFE_CHAIN} npm install --omit=dev --ignore-scripts --cache /tmp/npm-cache `);
    const removed = at('rm -rf /opt/safe-chain /tmp/npm-cache /root/.npm /root/.safe-chain /root/.aikido');
    expect(fetched < checked && checked < verified && verified < installed && installed < removed).toBe(true);
    // the remove is the RUN's last command
    expect(run.trimEnd().endsWith('/root/.aikido')).toBe(true);
    expect(run).toMatch(/^set -eu;/);
  });

  it('the install is retried up to 3 times ($$ is compose\'s escape for $)', () => {
    const runs = instructions.filter((i) => i.keyword === 'RUN').map((i) => i.body).join('\n');
    expect(retryProblems('vuln-app', runs)).toEqual({ problems: [], wrapped: 1 });
  });
});

describe('self supply chain: transient install failures are retried, blocks still fail (3 tries)', () => {
  it.each([
    ['docker/Dockerfile', 2],
    ['.github/actions/build/action.yml', 3],
    ['.github/actions/scan/action.yml', 5],
    ['.github/workflows/action-ci.yml', 3],
  ])('%s: every safe-chain install sits in the 3-try loop', (rel, wrapped) => {
    const text = read(rel);
    const scripts = rel.endsWith('Dockerfile')
      ? dockerStages(text).map((st) => st.filter((i) => i.keyword === 'RUN').map((i) => i.body).join('\n'))
      : [...yamlJobs(text).values()].flat().map((s) => s.run);
    const all = scripts.map((s) => retryProblems(rel, s));
    expect(all.flatMap((r) => r.problems)).toEqual([]);
    expect(all.reduce((n, r) => n + r.wrapped, 0)).toBe(wrapped);
  });

  it('a wrong loop is caught: no loop, no break, no exit on the 3rd failure, no sleep', () => {
    const sc = '"$RUNNER_TEMP/safe-chain/safe-chain" npm ci --ignore-scripts';
    expect(retryProblems('x', `${sc}\n`).problems).toHaveLength(4);
    const good = `for attempt in 1 2 3; do\n  ${sc} && break\n  if [ "$attempt" = 3 ]; then exit 1; fi\n  sleep 10\ndone\n`;
    expect(retryProblems('x', good)).toEqual({ problems: [], wrapped: 1 });
    expect(retryProblems('x', good.replace(' && break', '')).problems.some((p) => p.endsWith('not followed by "&& break"'))).toBe(true);
    expect(retryProblems('x', good.replace('exit 1', 'true')).problems).toHaveLength(1);
    expect(retryProblems('x', good.replace('  sleep 10\n', '')).problems).toHaveLength(1);
  });
});

describe('self supply chain: npx never fetches a package (npx --no-install)', () => {
  // After a failed (or safe-chain-blocked) npm ci, a later step such as the browser test
  // (if: !cancelled()) would otherwise let npx download the missing package from the registry.
  const files = (): string[] => {
    const out = ['docker/Dockerfile', 'docker/compose.yaml'];
    for (const f of readdirSync(join(ROOT, '.github/workflows'))) if (/\.ya?ml$/.test(f)) out.push(`.github/workflows/${f}`);
    for (const d of readdirSync(join(ROOT, '.github/actions'))) {
      for (const f of ['action.yml', 'action.yaml']) if (existsSync(join(ROOT, '.github/actions', d, f))) out.push(`.github/actions/${d}/${f}`);
    }
    return out;
  };

  it('every npx of every workflow, action and Dockerfile is npx --no-install', () => {
    let calls = 0;
    const bad: string[] = [];
    for (const rel of files()) {
      const r = npxCalls(read(rel));
      calls += r.calls.length;
      bad.push(...r.bad.map((l) => `${rel}: ${l}`));
    }
    expect(bad).toEqual([]);
    // action-ci.yml: vitest run, 2 x 2 playwright install, 2 browser vitest runs (not a vacuous pass)
    expect(calls).toBe(7);
  });

  it('a bare npx is caught', () => {
    expect(npxCalls('  npx vitest run\n  # npx in a comment\n  x && npx --no-install tsc\n').bad).toEqual(['npx vitest run']);
  });
});

describe('self supply chain: composite actions and the CI workflow (spec 2026-12-09 §A1, §A2)', () => {
  // [file, npm installs, pip installs] — the counts keep the check from passing on an empty extraction.
  it.each([
    ['.github/actions/build/action.yml', 1, 2],
    ['.github/actions/scan/action.yml', 2, 3],
    ['.github/workflows/action-ci.yml', 3, 0],
  ])('%s: every install is wrapped, verified first, after a pinned fetch', (rel, npm, pip) => {
    const { installs, problems, fetches } = checkWorkflow(rel, read(rel));
    expect(problems).toEqual([]);
    expect(countOf(installs, 'npm')).toBe(npm);
    expect(countOf(installs, 'pip')).toBe(pip);
    expect(fetches.length).toBeGreaterThan(0);
    for (const env of fetches) {
      expect(env.SAFE_CHAIN_VERSION).toBe(SAFE_CHAIN_VERSION);
      expect(env.SAFE_CHAIN_SHA256).toBe(SAFE_CHAIN_SHA256);
    }
  });

  it("every pip install of every file (image and actions) has --only-binary ':all:' and --no-deps: wheels only, nothing resolved at install time", () => {
    const pipInstalls: { where: string; raw: string[] }[] = [];
    const dockerRuns = dockerStages(read('docker/Dockerfile'))
      .flat()
      .filter((i) => i.keyword === 'RUN')
      .map((i) => i.body)
      .join('\n');
    for (const u of checkScript(dockerRuns).installs) pipInstalls.push({ where: 'docker/Dockerfile', raw: u.raw });
    for (const rel of ['.github/actions/build/action.yml', '.github/actions/scan/action.yml', '.github/workflows/action-ci.yml']) {
      for (const u of checkWorkflow(rel, read(rel)).installs) pipInstalls.push({ where: rel, raw: u.raw });
    }
    const installs = pipInstalls.filter(({ raw }) => {
      const pip = raw.findIndex((w) => /(^|\/)pip(3(\.\d+)?)?$/.test(w));
      return pip >= 0 && raw[pip + 1] === 'install';
    });
    const bad = installs
      .filter(({ raw }) => raw[raw.indexOf('--only-binary') + 1] !== ':all:' || !raw.includes('--only-binary') || !raw.includes('--no-deps'))
      .map(({ where, raw }) => `${where}: ${raw.join(' ')}`);
    expect(bad).toEqual([]);
    // not a vacuous pass: the image's venv, the build action's backend, the scan action's prowler, its wheelhouse and its scanners
    expect(installs.map((i) => i.where).sort()).toEqual([
      '.github/actions/build/action.yml',
      '.github/actions/scan/action.yml',
      '.github/actions/scan/action.yml',
      '.github/actions/scan/action.yml',
      'docker/Dockerfile',
    ]);
  });

  it('every file pins the same safe-chain version and sha256 (checksums.txt included)', () => {
    const files = [
      'docker/Dockerfile',
      'docker/checksums.txt',
      'docker/compose.yaml',
      '.github/actions/build/action.yml',
      '.github/actions/scan/action.yml',
      '.github/workflows/action-ci.yml',
    ];
    for (const rel of files) {
      const { versions, sha256s } = pinsIn(read(rel));
      expect(versions.length + sha256s.length, `${rel} pins nothing`).toBeGreaterThan(0);
      for (const v of versions) expect(v, rel).toBe(SAFE_CHAIN_VERSION);
      for (const s of sha256s) expect(s, rel).toBe(SAFE_CHAIN_SHA256);
    }
  });

  it('install_guard (the same check secpatrol runs on other repos) finds nothing in this repo', () => {
    const report = scanInstallGuard(ROOT);
    expect(report.findings).toEqual([]);
    expect(report.partial).toBe(false);
    // it judged the 2 workflows and the 2 composite actions (not a vacuous "nothing to check")
    expect(report.units).toBe(4);
  });
});

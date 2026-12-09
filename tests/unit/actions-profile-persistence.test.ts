// tier: A — verification of the actions profile persistence, from the
// observable-outcome angle: WHERE does the actions profile actually persist?
//   - store.git.repo=null must resolve to the EXECUTING repo (GITHUB_REPOSITORY) and
//     push the baseline to ITS `state` branch — checked on the real git argv
//     (clone URL + `push origin HEAD:state`) and the commit detail, not just config echo.
//   - an explicit store.git.repo (e.g. a central reports repo) must always win over the env,
//     so a forked runner's GITHUB_REPOSITORY can never redirect a cross-repo store.
//   - the shipped secscan.yaml `actions` profile must wire exactly that: self-repo
//     state-branch store, issues in the scanned repo, and only the $0 static scanner set.
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { createStore, type GitRunner, type GitRunResult } from '../../src/core/store.js';
import { parseConfig, getProfile, type StoreConfig } from '../../src/config/schema.js';
import { buildFinding } from '../../src/core/finding.js';
import { stateFromFindings, emptyState } from '../../src/core/state.js';

const ROOT = join(__dirname, '..', '..');

function gitCfg(over: Partial<StoreConfig['git']> = {}): StoreConfig {
  return {
    kind: 'git',
    git: { repo: null, branch: 'state', token_env: 'SECPATROL_REPORTS_TOKEN', path_prefix: 'secpatrol', ...over },
  };
}

/** Recording git runner; every git call succeeds (the clone dir is a real mkdtemp dir). */
function recordingRunner() {
  const calls: { args: string[]; cwd: string | undefined }[] = [];
  const runner: GitRunner = (args, opts): GitRunResult => {
    calls.push({ args: [...args], cwd: opts.cwd });
    return { status: 0, stdout: '', stderr: '' };
  };
  return { runner, calls };
}

function sampleState(profile: string) {
  const finding = buildFinding({
    scanner: 'semgrep',
    ruleId: 'rule-xxxx',
    title: 'shape-only fixture finding',
    severity: 'high',
    message: 'redacted',
    fpPath: 'src/redacted.ts',
    stableId: 'rule-xxxx',
    location: { path: 'src/redacted.ts' },
    raw: {},
  });
  return stateFromFindings(profile, [finding], emptyState(profile), new Date('2026-11-05T00:00:00Z'));
}

function loadConfig(path: string) {
  const parsed = parseConfig(readFileSync(join(ROOT, path), 'utf8'));
  expect(parsed.errors).toEqual([]);
  expect(parsed.ok).toBe(true);
  return parsed.config!;
}

describe('GitStore persistence target: repo=null → GITHUB_REPOSITORY', () => {
  it('clones the EXECUTING repo and pushes its state branch when repo is null', async () => {
    const { runner, calls } = recordingRunner();
    const store = createStore(gitCfg(), {
      stateDir: '/unused',
      env: { GITHUB_REPOSITORY: 'EarthLinkNetwork/secpatrol' },
      runner,
    });
    try {
      const res = await store.commit('actions', sampleState('actions'), []);

      // The commit detail names the executing repo + the configured branch — this is the
      // line the Actions log shows, so it must not point anywhere else.
      expect(res.committed).toBe(true);
      expect(res.detail).toContain('EarthLinkNetwork/secpatrol@state');

      const clone = calls.find((c) => c.args[0] === 'clone')!;
      expect(clone).toBeDefined();
      expect(clone.args).toContain('https://github.com/EarthLinkNetwork/secpatrol.git');
      expect(clone.args.join(' ')).toContain('--branch state');

      const push = calls.find((c) => c.args[0] === 'push')!;
      expect(push).toBeDefined();
      expect(push.args).toEqual(['push', 'origin', 'HEAD:state']);
    } finally {
      store.cleanup();
    }
  });

  it('an explicit store.git.repo always beats GITHUB_REPOSITORY (a cross-repo store stays cross-repo)', async () => {
    const { runner, calls } = recordingRunner();
    const store = createStore(gitCfg({ repo: 'example-org/secscan-reports' }), {
      stateDir: '/unused',
      env: { GITHUB_REPOSITORY: 'attacker/fork' },
      runner,
    });
    try {
      const res = await store.commit('aws', sampleState('aws'), []);
      expect(res.detail).toContain('example-org/secscan-reports@state');

      const clone = calls.find((c) => c.args[0] === 'clone')!;
      expect(clone.args).toContain('https://github.com/example-org/secscan-reports.git');
      // The env-provided repo must not leak into ANY git invocation.
      expect(JSON.stringify(calls.map((c) => c.args))).not.toContain('attacker/fork');
    } finally {
      store.cleanup();
    }
  });

  it('repo=null without GITHUB_REPOSITORY fails fast and names the missing env var', () => {
    const { runner } = recordingRunner();
    expect(() => createStore(gitCfg(), { stateDir: '/unused', env: {}, runner })).toThrow(/GITHUB_REPOSITORY/);
  });
});

describe('secscan.yaml actions profile wiring', () => {
  it('persists to the executing repo itself: git store, repo=null, branch=state', () => {
    const p = getProfile(loadConfig('secscan.yaml'), 'actions')!;
    expect(p).toBeDefined();
    expect(p.store.kind).toBe('git');
    expect(p.store.git.repo).toBeNull();
    expect(p.store.git.branch).toBe('state');
    expect(p.store.git.token_env).toBe('SECPATROL_REPORTS_TOKEN');
    expect(p.store.git.path_prefix).toBe('secpatrol');
  });

  it('opens issues in the scanned repo itself with its own token env', () => {
    const p = getProfile(loadConfig('secscan.yaml'), 'actions')!;
    expect(p.notify.github_issue.enabled).toBe(true);
    expect(p.notify.github_issue.repo).toBeNull();
    expect(p.notify.github_issue.token_env).toBe('SECPATROL_ISSUE_TOKEN');
  });

  it('enables exactly the $0 static/dependency scanner set — no AWS, no DAST, no AI', () => {
    const p = getProfile(loadConfig('secscan.yaml'), 'actions')!;
    const enabled = Object.entries(p.scanners)
      .filter(([, s]) => s.enabled)
      .map(([name]) => name)
      .sort();
    expect(enabled).toEqual(['gitleaks', 'install_guard', 'npm_audit', 'osv_scanner', 'semgrep', 'trivy_fs', 'zizmor']);
    expect(p.ai.enabled).toBe(false);
    expect(p.target.urls).toEqual([]);
    expect(p.target.repo.token_env).toBe('SECPATROL_TARGET_TOKEN');
  });

  it('its store config fed to createStore clones the executing repo at the state branch', () => {
    const p = getProfile(loadConfig('secscan.yaml'), 'actions')!;
    const { runner, calls } = recordingRunner();
    const store = createStore(p.store, {
      stateDir: '/unused',
      env: { GITHUB_REPOSITORY: 'EarthLinkNetwork/secpatrol' },
      runner,
    });
    try {
      store.readBaseline('actions');
      const clone = calls.find((c) => c.args[0] === 'clone')!;
      expect(clone).toBeDefined();
      expect(clone.args).toContain('https://github.com/EarthLinkNetwork/secpatrol.git');
      expect(clone.args.join(' ')).toContain('--branch state');
    } finally {
      store.cleanup();
    }
  });
});

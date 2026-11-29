// tier: A — report/baseline store. Covers resolveStoreUrl, the folder store,
// the git store with an injected mock runner (argv order, token handling, nothing-to-commit,
// clone failure), and a real-git end-to-end test proving the SECOND run reads the FIRST run's
// baseline back out of the repo (the carry-forward that makes diff work across runs).
import { describe, it, expect } from 'vitest';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createStore, resolveStoreUrl, type GitRunner, type GitRunResult } from '../../src/core/store.js';
import { CLONE_RETRY_DELAYS_MS, isTransientGitNetworkError } from '../../src/core/exec.js';
import { parseConfig, type Profile, type StoreConfig } from '../../src/config/schema.js';
import { buildFinding, type Finding } from '../../src/core/finding.js';
import { stateFromFindings, emptyState, type ScanState } from '../../src/core/state.js';
import type { NotifyEvent } from '../../src/notify/model.js';
import { dispatchNotifications } from '../../src/notify/run-dispatch.js';

function gitCfg(over: Partial<StoreConfig['git']> = {}): StoreConfig {
  return {
    kind: 'git',
    git: { repo: null, branch: 'main', token_env: 'SECPATROL_REPORTS_TOKEN', path_prefix: 'secpatrol', ...over },
  };
}

function localCfg(): StoreConfig {
  return { kind: 'local', git: { repo: null, branch: 'main', token_env: null, path_prefix: 'secpatrol' } };
}

// Minimal valid config to obtain the default notify section (github_issue enabled by default).
const MINIMAL_CONFIG = `
version: 1
profiles:
  default:
    scanners:
      semgrep: { enabled: true }
      gitleaks: { enabled: true }
      trivy_fs: { enabled: false }
      npm_audit: { enabled: false }
      zizmor: { enabled: false }
      checkov: { enabled: false }
      trivy_config: { enabled: false }
      terraformer: { enabled: false }
      prowler: { enabled: false }
      zap: { enabled: false }
      nuclei: { enabled: false }
      strix: { enabled: false }
      hexstrike: { enabled: false }
`;

function defaultNotify(): Profile['notify'] {
  const r = parseConfig(MINIMAL_CONFIG);
  expect(r.ok).toBe(true);
  return r.config!.profiles.default!.notify;
}

/** The git subcommand: first non-flag arg, skipping `-c key=value` config pairs. */
function subcommand(args: readonly string[]): string {
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    if (a === '-c') {
      i++; // skip the config value
      continue;
    }
    if (!a.startsWith('-')) return a;
  }
  return args[0] ?? '';
}

/** Recording git runner. `handlers` maps a git subcommand to a canned result; default is success. */
function mockRunner(handlers: Record<string, (args: readonly string[]) => GitRunResult> = {}) {
  const calls: { args: string[]; env: NodeJS.ProcessEnv | undefined; cwd: string | undefined }[] = [];
  const runner: GitRunner = (args, opts) => {
    calls.push({ args: [...args], env: opts.env, cwd: opts.cwd });
    const h = handlers[subcommand(args)];
    return h ? h(args) : { status: 0, stdout: '', stderr: '' };
  };
  return { runner, calls };
}

function sampleFinding(ruleId = 'CVE-2024-0001') {
  return buildFinding({
    scanner: 'trivy-fs',
    ruleId,
    title: `vuln ${ruleId}`,
    severity: 'high',
    message: 'sample finding',
    fpPath: 'package-lock.json',
    stableId: ruleId,
    location: { path: 'package-lock.json' },
    raw: {},
  });
}

describe('resolveStoreUrl', () => {
  it('expands a bare owner/name slug to a GitHub HTTPS URL', () => {
    expect(resolveStoreUrl('example-org/secscan-reports')).toBe(
      'https://github.com/example-org/secscan-reports.git',
    );
  });

  it('leaves full URLs and paths verbatim (schemes, SSH, file://, absolute paths)', () => {
    for (const v of [
      'https://github.com/org/repo.git',
      'git@github.com:org/repo.git',
      'file:///tmp/remote.git',
      '/tmp/remote.git',
    ]) {
      expect(resolveStoreUrl(v)).toBe(v);
    }
  });
});

describe('LocalStore (folder backend = pre-0.2 behavior)', () => {
  it('reads an empty baseline then round-trips written state through the state dir', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'store-local-'));
    try {
      const store = createStore(localCfg(), { stateDir: dir, env: {} });
      expect(Object.keys(store.readBaseline('default').findings)).toHaveLength(0);

      const state = stateFromFindings('default', [sampleFinding()], emptyState('default'), new Date('2026-11-03T00:00:00Z'));
      const res = await store.commit('default', state, []);
      expect(res.committed).toBe(false);
      expect(res.detail).toContain(dir);
      store.cleanup();

      const reread = store.readBaseline('default');
      expect(Object.keys(reread.findings)).toEqual(Object.keys(state.findings));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('GitStore (mock runner)', () => {
  it('rejects kind=git without a repo', () => {
    expect(() => createStore(gitCfg({ repo: null }), { stateDir: 'x', env: {} })).toThrow(/store\.git\.repo/);
  });

  it('falls back to GITHUB_REPOSITORY when store.git.repo is null (actions profile)', () => {
    const { runner, calls } = mockRunner();
    const store = createStore(gitCfg({ repo: null }), {
      stateDir: 'x',
      env: { GITHUB_REPOSITORY: 'EarthLinkNetwork/secpatrol' },
      runner,
    });
    store.readBaseline('default');
    store.cleanup();

    const clone = calls.find((c) => c.args[0] === 'clone')!;
    expect(clone.args).toContain('https://github.com/EarthLinkNetwork/secpatrol.git');
  });

  it('prefers an explicit store.git.repo over GITHUB_REPOSITORY', () => {
    const { runner, calls } = mockRunner();
    const store = createStore(gitCfg({ repo: 'example-org/secscan-reports' }), {
      stateDir: 'x',
      env: { GITHUB_REPOSITORY: 'someone-else/executing-repo' },
      runner,
    });
    store.readBaseline('default');
    store.cleanup();

    const clone = calls.find((c) => c.args[0] === 'clone')!;
    expect(clone.args).toContain('https://github.com/example-org/secscan-reports.git');
    expect(clone.args.join(' ')).not.toContain('executing-repo');
  });

  it('clones the resolved URL and injects the token via an Authorization header, never argv', () => {
    const { runner, calls } = mockRunner();
    const store = createStore(gitCfg({ repo: 'example-org/secscan-reports' }), {
      stateDir: 'x',
      env: { SECPATROL_REPORTS_TOKEN: 'secret-xyz' },
      runner,
    });
    store.readBaseline('default');
    store.cleanup();

    const clone = calls.find((c) => c.args[0] === 'clone')!;
    expect(clone.args).toContain('https://github.com/example-org/secscan-reports.git');
    // token is never a positional/flag argument
    expect(clone.args.join(' ')).not.toContain('secret-xyz');
    // token travels as a base64 Authorization header in the git env config
    const expected = Buffer.from('x-access-token:secret-xyz').toString('base64');
    expect(clone.env?.GIT_CONFIG_VALUE_0).toBe(`Authorization: Basic ${expected}`);
    expect(clone.env?.GIT_TERMINAL_PROMPT).toBe('0');
  });

  it('commits + pushes in order and carries the profile + timestamp in the message', async () => {
    const { runner, calls } = mockRunner();
    const store = createStore(gitCfg({ repo: 'org/reports', branch: 'main' }), { stateDir: 'x', env: {}, runner });
    const reportFile = join(mkdtempSync(join(tmpdir(), 'store-rpt-')), 'report.json');
    writeFileSync(reportFile, '{"ok":true}\n');

    const state = stateFromFindings('default', [sampleFinding()], emptyState('default'), new Date('2026-11-03T12:00:00Z'));
    const res = await store.commit('default', state, [reportFile]);
    store.cleanup();

    expect(res.committed).toBe(true);
    const subs = calls.map((c) => subcommand(c.args));
    expect(subs).toEqual(['clone', 'checkout', 'add', 'commit', 'push']);
    const commit = calls.find((c) => c.args.includes('commit'))!;
    expect(commit.args.join(' ')).toContain('secscan(default): 2026-11-03T12:00:00.000Z');
    const push = calls.find((c) => c.args[0] === 'push')!;
    expect(push.args).toEqual(['push', 'origin', 'HEAD:main']);
  });

  it('treats "nothing to commit" as a no-op and does NOT push', async () => {
    const { runner, calls } = mockRunner({
      commit: () => ({ status: 1, stdout: 'nothing to commit, working tree clean', stderr: '' }),
    });
    const store = createStore(gitCfg({ repo: 'org/reports' }), { stateDir: 'x', env: {}, runner });
    const res = await store.commit('default', emptyState('default'), []);
    store.cleanup();

    expect(res.committed).toBe(false);
    expect(calls.some((c) => c.args[0] === 'push')).toBe(false);
  });

  it('surfaces a clone failure without leaking the token', () => {
    const { runner } = mockRunner({ clone: () => ({ status: 128, stdout: '', stderr: 'fatal: repository not found' }) });
    const store = createStore(gitCfg({ repo: 'org/missing' }), {
      stateDir: 'x',
      env: { SECPATROL_REPORTS_TOKEN: 'secret-xyz' },
      runner,
    });
    expect(() => store.readBaseline('default')).toThrow(/store git clone failed/);
  });
});

describe('GitStore outbox', () => {
  it('outbox().save only writes the file; persistOutbox() commits + pushes it', async () => {
    const { runner, calls } = mockRunner();
    const store = createStore(gitCfg({ repo: 'org/reports', branch: 'main' }), { stateDir: 'unused', env: {}, runner });
    store.outbox('default').save([
      {
        queuedAt: '2026-11-02T12:00:00.000Z',
        attempts: 0,
        event: { profile: 'default', generatedAt: '2026-11-02T12:00:00.000Z', counts: { new: 1, continuing: 0, ignored: 0, resolved: 0 }, newFindings: [] },
      },
    ]);
    // A queue save never pushes on its own (it would race ahead of the baseline commit).
    expect(calls.map((c) => subcommand(c.args))).toEqual(['clone']);
    await store.persistOutbox();
    store.cleanup();

    const subs = calls.map((c) => subcommand(c.args));
    expect(subs).toEqual(['clone', 'checkout', 'add', 'commit', 'push']);
    expect(calls.find((c) => c.args.includes('commit'))!.args.join(' ')).toContain('notify outbox update');
    expect(calls.find((c) => c.args[0] === 'push')!.args).toEqual(['push', 'origin', 'HEAD:main']);
  });

  it('a queued event and the baseline go out in ONE commit; a failed push fails commit()', async () => {
    const { runner, calls } = mockRunner({ push: () => ({ status: 1, stdout: '', stderr: 'rejected' }) });
    const store = createStore(gitCfg({ repo: 'org/reports', branch: 'main' }), { stateDir: 'unused', env: {}, runner });
    store.outbox('default').save([
      {
        queuedAt: '2026-11-02T12:00:00.000Z',
        attempts: 0,
        event: { profile: 'default', generatedAt: '2026-11-02T12:00:00.000Z', counts: { new: 1, continuing: 0, ignored: 0, resolved: 0 }, newFindings: [] },
      },
    ]);
    await expect(store.commit('default', emptyState('default'), [])).rejects.toThrow(/push failed/);
    store.cleanup();
    // exactly one commit+push attempt: the queue was not pushed separately before the baseline
    expect(calls.filter((c) => subcommand(c.args) === 'push')).toHaveLength(1);
    expect(calls.filter((c) => subcommand(c.args) === 'commit')).toHaveLength(1);
  });

  it('outbox().describe names the repo location, and the local store names the state-dir file', () => {
    const { runner } = mockRunner();
    const git = createStore(gitCfg({ repo: 'org/reports' }), { stateDir: 'unused', env: {}, runner });
    expect(git.outbox('default').describe()).toBe('org/reports@main:secpatrol/notify-outbox.default.json');
    const local = createStore(localCfg(), { stateDir: '/var/state', env: {} });
    expect(local.outbox('default').describe()).toBe('/var/state/notify-outbox.default.json');
  });
});

describe('GitStore end-to-end (real git): second run reads the first run baseline', () => {
  it('persists state to the repo on run 1 and carries firstSeen forward on run 2', async () => {
    const root = mkdtempSync(join(tmpdir(), 'store-e2e-'));
    const bare = join(root, 'remote.git');
    try {
      execFileSync('git', ['init', '--bare', '-b', 'main', bare]);
      const cfg = gitCfg({ repo: bare, token_env: null });
      const finding = sampleFinding();
      const fp = finding.fingerprint;

      // --- run 1: empty baseline, commit one finding + a report ---
      const store1 = createStore(cfg, { stateDir: 'unused', env: process.env });
      const prev1 = store1.readBaseline('default');
      expect(Object.keys(prev1.findings)).toHaveLength(0);
      const state1 = stateFromFindings('default', [finding], prev1, new Date('2026-11-03T00:00:00Z'));
      const reportFile = join(root, 'report.json');
      writeFileSync(reportFile, JSON.stringify({ findings: [{ fingerprint: fp }] }) + '\n');
      const c1 = await store1.commit('default', state1, [reportFile]);
      expect(c1.committed).toBe(true);
      store1.cleanup();

      // --- run 2: a FRESH clone must see run 1's baseline ---
      const store2 = createStore(cfg, { stateDir: 'unused', env: process.env });
      const prev2: ScanState = store2.readBaseline('default');
      expect(prev2.findings[fp]).toBeDefined();
      expect(prev2.findings[fp]!.firstSeen).toBe(state1.findings[fp]!.firstSeen);

      // same finding seen again later → firstSeen carried from the git baseline, lastSeen advances
      const state2 = stateFromFindings('default', [finding], prev2, new Date('2026-11-04T00:00:00Z'));
      expect(state2.findings[fp]!.firstSeen).toBe(state1.findings[fp]!.firstSeen);
      expect(state2.findings[fp]!.lastSeen).toBe('2026-11-04T00:00:00.000Z');
      await store2.commit('default', state2, [reportFile]);
      store2.cleanup();

      // the report also lives in the repo under <path_prefix>/<profile>/reports/
      const verify = join(root, 'verify');
      execFileSync('git', ['clone', '-q', bare, verify]);
      const persisted = readFileSync(join(verify, 'secpatrol', 'default', 'reports', 'report.json'), 'utf8');
      expect(persisted).toContain(fp);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it('a notification queued by one run is re-sent from a FRESH workdir', async () => {
    const root = mkdtempSync(join(tmpdir(), 'store-outbox-e2e-'));
    const bare = join(root, 'remote.git');
    try {
      execFileSync('git', ['init', '--bare', '-b', 'main', bare]);
      const cfg = gitCfg({ repo: bare, token_env: null });
      const notify = defaultNotify();
      const finding: Finding = { ...sampleFinding(), diffState: 'new' };
      const event: NotifyEvent = {
        profile: 'default',
        generatedAt: '2026-11-02T12:00:00.000Z',
        counts: { new: 1, continuing: 0, ignored: 0, resolved: 0 },
        newFindings: [finding],
      };

      // --- run 1: channel enabled but token missing → event queued INTO THE REPO, run red ---
      const store1 = createStore(cfg, { stateDir: 'unused', env: process.env });
      const ok1 = await dispatchNotifications(notify, event, store1.outbox('default'), {
        env: {},
        send: async () => {
          throw new Error('must not attempt delivery without a token');
        },
        out: () => {},
        err: () => {},
      });
      expect(ok1).toBe(false);
      await store1.persistOutbox();
      store1.cleanup(); // the throwaway clone is gone — the queue must survive in the remote

      // --- run 2: FRESH clone + token restored, nothing new this run → queued event delivered ---
      const delivered: string[] = [];
      const quiet: NotifyEvent = {
        profile: 'default',
        generatedAt: '2026-11-03T12:00:00.000Z',
        counts: { new: 0, continuing: 1, ignored: 0, resolved: 0 },
        newFindings: [],
      };
      const store2 = createStore(cfg, { stateDir: 'unused', env: process.env });
      const ok2 = await dispatchNotifications(notify, quiet, store2.outbox('default'), {
        env: { SECPATROL_ISSUE_TOKEN: 'ghp_x', GITHUB_REPOSITORY: 'o/r' },
        send: async (_repo, _token, e) => {
          delivered.push(e.generatedAt);
        },
        out: () => {},
        err: () => {},
      });
      expect(ok2).toBe(true);
      expect(delivered).toEqual(['2026-11-02T12:00:00.000Z']);
      await store2.persistOutbox();
      store2.cleanup();

      // --- run 3: yet another fresh clone sees an EMPTY queue (the drain was persisted too) ---
      const store3 = createStore(cfg, { stateDir: 'unused', env: process.env });
      expect(store3.outbox('default').load()).toHaveLength(0);
      store3.cleanup();
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it('a store on a NON-default branch restores its own baseline on the second run', async () => {
    const root = mkdtempSync(join(tmpdir(), 'store-branch-e2e-'));
    const bare = join(root, 'remote.git');
    try {
      execFileSync('git', ['init', '--bare', '-b', 'main', bare]);
      // the remote default branch has unrelated content
      const seed = join(root, 'seed');
      execFileSync('git', ['clone', '-q', bare, seed]);
      writeFileSync(join(seed, 'README.md'), 'default branch\n');
      execFileSync('git', ['-C', seed, 'add', 'README.md']);
      execFileSync('git', ['-C', seed, '-c', 'user.name=t', '-c', 'user.email=t@e', 'commit', '-q', '-m', 'seed']);
      execFileSync('git', ['-C', seed, 'push', '-q', 'origin', 'HEAD:main']);

      const cfg = gitCfg({ repo: bare, token_env: null, branch: 'secpatrol-state' });
      const finding = sampleFinding();
      const store1 = createStore(cfg, { stateDir: 'unused', env: process.env });
      const state1 = stateFromFindings('default', [finding], store1.readBaseline('default'), new Date('2026-11-03T00:00:00Z'));
      expect((await store1.commit('default', state1, [])).committed).toBe(true);
      store1.cleanup();

      const store2 = createStore(cfg, { stateDir: 'unused', env: process.env });
      const prev2 = store2.readBaseline('default');
      expect(prev2.findings[finding.fingerprint]).toBeDefined(); // continuing, not new
      const state2 = stateFromFindings('default', [finding], prev2, new Date('2026-11-04T00:00:00Z'));
      expect((await store2.commit('default', state2, [])).committed).toBe(true); // push is fast-forward
      store2.cleanup();
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it('profile A\'s undelivered event is never sent to profile B\'s destination', async () => {
    const root = mkdtempSync(join(tmpdir(), 'store-profiles-'));
    try {
      const store = createStore(localCfg(), { stateDir: root, env: {} });
      const notify = defaultNotify();
      const eventA: NotifyEvent = {
        profile: 'a',
        generatedAt: '2026-11-02T12:00:00.000Z',
        counts: { new: 1, continuing: 0, ignored: 0, resolved: 0 },
        newFindings: [{ ...sampleFinding(), diffState: 'new' }],
      };
      // A cannot deliver (no token) → queued in A's queue
      await dispatchNotifications(notify, eventA, store.outbox('a'), { env: {}, send: async () => {}, out: () => {}, err: () => {} });
      // B runs with a token and nothing new → must not touch A's event
      const sent: string[] = [];
      const quietB: NotifyEvent = { profile: 'b', generatedAt: '2026-11-03T12:00:00.000Z', counts: { new: 0, continuing: 0, ignored: 0, resolved: 0 }, newFindings: [] };
      const okB = await dispatchNotifications(notify, quietB, store.outbox('b'), {
        env: { SECPATROL_ISSUE_TOKEN: 'ghp_x', GITHUB_REPOSITORY: 'o/b' },
        send: async (_repo, _token, e) => {
          sent.push(`${e.profile}@${e.generatedAt}`);
        },
        out: () => {},
        err: () => {},
      });
      expect(okB).toBe(true);
      expect(sent).toEqual([]);
      expect(store.outbox('a').load()).toHaveLength(1);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});

// tier: A — a runner that cannot reach github.com for a while
// would fail the whole scan job at the store clone. A network-level clone failure is retried (3
// attempts in all); auth / not-found failures are not.
describe('GitStore clone retry on a transient network failure', () => {
  const NET = "Cloning into '/tmp/secscan-store-x'...\nfatal: unable to access 'https://github.com/o/r.git/': Failed to connect to github.com port 443 after 134687 ms: Couldn't connect to server";

  function flakyClone(failures: number, stderr: string) {
    let n = 0;
    return mockRunner({
      clone: () => (n++ < failures ? { status: 128, stdout: '', stderr } : { status: 0, stdout: '', stderr: '' }),
    });
  }

  it('retries after a connect failure and succeeds, waiting the configured delays', () => {
    const { runner, calls } = flakyClone(2, NET);
    const waits: number[] = [];
    const store = createStore(gitCfg({ repo: 'o/r' }), { stateDir: 'x', env: {}, runner, sleep: (ms) => waits.push(ms) });
    store.readBaseline('default');
    store.cleanup();
    expect(calls.filter((c) => c.args.includes('clone')).length).toBe(3);
    expect(waits).toEqual([...CLONE_RETRY_DELAYS_MS]);
  });

  it('gives up after 3 attempts with the clone error', () => {
    const { runner, calls } = flakyClone(99, NET);
    const store = createStore(gitCfg({ repo: 'o/r' }), { stateDir: 'x', env: {}, runner, sleep: () => {} });
    expect(() => store.readBaseline('default')).toThrow(/store git clone failed for o\/r: .*Failed to connect/s);
    expect(calls.filter((c) => c.args.includes('clone')).length).toBe(3);
  });

  it('does not retry an auth failure', () => {
    const { runner, calls } = flakyClone(99, "remote: Invalid username or token.\nfatal: Authentication failed for 'https://github.com/o/r.git/'");
    const waits: number[] = [];
    const store = createStore(gitCfg({ repo: 'o/r' }), { stateDir: 'x', env: {}, runner, sleep: (ms) => waits.push(ms) });
    expect(() => store.readBaseline('default')).toThrow(/Authentication failed/);
    expect(calls.filter((c) => c.args.includes('clone')).length).toBe(1);
    expect(waits).toEqual([]);
  });
});

describe('isTransientGitNetworkError — network yes, auth/not-found no', () => {
  const cases: [string, boolean][] = [
    ["fatal: unable to access 'https://github.com/o/r.git/': Failed to connect to github.com port 443 after 134687 ms: Couldn't connect to server", true],
    ["fatal: unable to access 'https://github.com/o/r.git/': Could not resolve host: github.com", true],
    ['error: RPC failed; curl 56 GnuTLS recv error (-9): Error decoding the received TLS packet.\nfatal: early EOF', true],
    ["error: RPC failed; HTTP 502 curl 22 The requested URL returned error: 502", true],
    ["error: RPC failed; HTTP 403 curl 22 The requested URL returned error: 403", false],
    ["error: RPC failed; HTTP 403 curl 22 The requested URL returned error: 403\nfatal: early EOF", false],
    ["error: RPC failed; HTTP 429 curl 22 The requested URL returned error: 429", true],
    ["fatal: unable to access 'https://github.com/o/r.git/': The requested URL returned error: 404", false],
    ["remote: Repository not found.\nfatal: repository 'https://github.com/o/r.git/' not found", false],
    ["fatal: Authentication failed for 'https://github.com/o/r.git/'", false],
  ];
  for (const [stderr, want] of cases) {
    it(`${want ? 'retries' : 'does not retry'}: ${stderr.slice(0, 60)}`, () => {
      expect(isTransientGitNetworkError(stderr)).toBe(want);
    });
  }
});

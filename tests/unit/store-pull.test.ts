// `secscan store pull` (docs/specs/admin-schedule-and-external-store.md §4.1, §7). Every test uses a local
// bare repository (file://); no network is touched.
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { execFileSync } from 'node:child_process';
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, readlinkSync, rmSync, symlinkSync, utimesSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import {
  checkPathPrefix,
  defaultGit,
  globToRegExp,
  insideDir,
  repoUrl,
  safeTreePath,
  storePull,
  type GitRun,
  type StorePullOptions,
} from '../../src/cli/store-pull.js';

const GIT_ENV = {
  PATH: process.env.PATH ?? '',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@example.com',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@example.com',
};
const git = (cwd: string, ...args: string[]): string => execFileSync('git', args, { cwd, env: GIT_ENV, encoding: 'utf8' });

let root: string;
let bare: string;
let out: string;
let seq = 0;

beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), 'store-pull-test-'));
  bare = join(root, 'remote.git');
  out = join(root, 'out');
  git(root, 'init', '--bare', '-q', '-b', 'main', bare);
});
afterEach(() => rmSync(root, { recursive: true, force: true }));

interface Seed {
  files?: Record<string, string>;
  symlinks?: Record<string, string>;
  gitlinks?: string[];
}

/** Commits `seed` as the whole tree of `branch` and pushes it to the bare repository. */
function seed(branch: string, s: Seed): void {
  const work = join(root, `work-${seq++}`);
  mkdirSync(work);
  git(work, 'init', '-q', '-b', branch);
  for (const [p, c] of Object.entries(s.files ?? {})) {
    mkdirSync(dirname(join(work, p)), { recursive: true });
    writeFileSync(join(work, p), c);
  }
  for (const [p, target] of Object.entries(s.symlinks ?? {})) {
    mkdirSync(dirname(join(work, p)), { recursive: true });
    symlinkSync(target, join(work, p));
  }
  git(work, 'add', '-A');
  for (const p of s.gitlinks ?? []) git(work, 'update-index', '--add', '--cacheinfo', `160000,${'a'.repeat(40)},${p}`);
  git(work, 'commit', '-q', '-m', 'seed');
  git(work, 'push', '-q', '-f', `file://${bare}`, `${branch}:${branch}`);
}

const profile = (name: string, extra: Record<string, string> = {}): Record<string, string> => ({
  [`secpatrol/${name}/reports/report.json`]: JSON.stringify({ profile: name }),
  [`secpatrol/${name}/runs/index.json`]: JSON.stringify({ runs: [] }),
  ...extra,
});

let clock = Date.UTC(2026, 11, 4, 12, 0, 0);
function pull(o: Partial<StorePullOptions> = {}, logs: string[] = []): ReturnType<typeof storePull> {
  clock += 60_000;
  return storePull({
    repo: `file://${bare}`,
    out,
    branches: [],
    branchGlobs: [],
    env: { PATH: process.env.PATH ?? '' },
    log: (l) => logs.push(l),
    sleep: async () => {},
    now: () => clock,
    ...o,
  });
}

const read = (p: string): string => readFileSync(join(out, p), 'utf8');
const gens = (): string[] => readdirSync(out).filter((n) => n.startsWith('gen-')).sort();

describe('store pull: a normal pull', () => {
  it('copies every profile of a --branch into gen-*/ and points current at it (exit 0)', async () => {
    seed('main', { files: { ...profile('alpha'), ...profile('beta') } });
    const r = await pull({ branches: ['main'] });
    expect(r.exit).toBe(0);
    expect(lstatSync(join(out, 'current')).isSymbolicLink()).toBe(true);
    expect(readlinkSync(join(out, 'current'))).toBe(r.generation);
    expect(JSON.parse(read('current/secpatrol/alpha/reports/report.json'))).toEqual({ profile: 'alpha' });
    expect(existsSync(join(out, 'current/secpatrol/beta/runs/index.json'))).toBe(true);
    const m = JSON.parse(read('current/manifest.json')) as { profiles: Record<string, { branch: string; commit: string; carriedOver: boolean }> };
    expect(Object.keys(m.profiles).sort()).toEqual(['alpha', 'beta']);
    expect(m.profiles.alpha).toMatchObject({ branch: 'main', carriedOver: false });
    expect(m.profiles.alpha!.commit).toMatch(/^[0-9a-f]{40}$/);
  });

  it('refuses to run while another pull holds the lock, and takes over a lock older than 40 minutes', async () => {
    seed('main', { files: profile('alpha') });
    mkdirSync(out, { recursive: true });
    writeFileSync(join(out, '.pull.lock'), 'x');
    const fresh = new Date(clock);
    utimesSync(join(out, '.pull.lock'), fresh, fresh);
    const busy = await pull({ branches: ['main'] });
    expect(busy.exit).toBe(2);
    expect(existsSync(join(out, 'current'))).toBe(false);
    const old = new Date(clock - 41 * 60_000);
    utimesSync(join(out, '.pull.lock'), old, old);
    const r = await pull({ branches: ['main'] });
    expect(r.exit).toBe(0);
    expect(existsSync(join(out, '.pull.lock'))).toBe(false);
  });

  it('--path-prefix selects another directory of the repository', async () => {
    seed('main', { files: { 'ci/store/p1/reports/report.json': '{}' } });
    const r = await pull({ branches: ['main'], pathPrefix: 'ci/store' });
    expect(r.exit).toBe(0);
    expect(existsSync(join(out, 'current/ci/store/p1/reports/report.json'))).toBe(true);
  });

  it('keeps only the previous generation: after three pulls two gen-* directories remain', async () => {
    seed('main', { files: profile('alpha') });
    await pull({ branches: ['main'] });
    await pull({ branches: ['main'] });
    expect(gens()).toHaveLength(2);
    const r3 = await pull({ branches: ['main'] });
    const left = gens();
    expect(left).toHaveLength(2);
    expect(left).toContain(r3.generation);
  });

  it('skips profile names that do not match the pattern, and says so', async () => {
    seed('main', { files: { ...profile('good'), ...profile('_underscore'), ...profile('has space'), ...profile('x'.repeat(65)) } });
    const logs: string[] = [];
    const r = await pull({ branches: ['main'] }, logs);
    expect(r.exit).toBe(0);
    expect(readdirSync(join(out, 'current/secpatrol'))).toEqual(['good']);
    expect(logs.join('\n')).toMatch(/invalid name/);
  });

  it('a --branches glob picks the matching branches', async () => {
    seed('state-a', { files: profile('a') });
    seed('state-b', { files: profile('b') });
    seed('other', { files: profile('c') });
    const r = await pull({ branchGlobs: ['state-*'] });
    expect(r.exit).toBe(0);
    expect(readdirSync(join(out, 'current/secpatrol')).sort()).toEqual(['a', 'b']);
  });
});

describe('store pull: refusals (S-8)', () => {
  it('a branch with a symlinked report.json is refused whole; the others are copied; exit 1', async () => {
    seed('main', { files: profile('good') });
    seed('evil', { files: profile('bad'), symlinks: { 'secpatrol/bad2/reports/report.json': '/etc/passwd' } });
    const logs: string[] = [];
    const r = await pull({ branches: ['main', 'evil'] }, logs);
    expect(r.exit).toBe(1);
    expect(readdirSync(join(out, 'current/secpatrol'))).toEqual(['good']);
    expect(logs.join('\n')).toMatch(/branch evil is refused \(it has a symlink\)/);
    expect(r.manifest!.branches.evil!.status).toBe('refused');
  });

  it('a link or a submodule outside the path prefix still refuses the whole branch', async () => {
    seed('main', { files: profile('good') });
    seed('link', { files: profile('l1'), symlinks: { 'elsewhere/x': '/etc/passwd' } });
    seed('sub', { files: profile('s1'), gitlinks: ['vendor/mod'] });
    const logs: string[] = [];
    const r = await pull({ branches: ['main', 'link', 'sub'] }, logs);
    expect(r.exit).toBe(1);
    expect(readdirSync(join(out, 'current/secpatrol'))).toEqual(['good']);
    expect(r.manifest!.branches.link!.status).toBe('refused');
    expect(r.manifest!.branches.sub!.status).toBe('refused');
  });

  it('a branch with a submodule is refused whole', async () => {
    seed('main', { files: profile('good') });
    seed('sub', { files: profile('bad'), gitlinks: ['secpatrol/bad/vendor'] });
    const r = await pull({ branches: ['main', 'sub'] });
    expect(r.exit).toBe(1);
    expect(readdirSync(join(out, 'current/secpatrol'))).toEqual(['good']);
    expect(r.manifest!.branches.sub!.status).toBe('refused');
  });

  it('every path check: names that leave the directory, and a link-looking path, are not safe', () => {
    for (const bad of ['', '/etc/passwd', '../x', 'a/../../x', 'a//b', 'a/./b', 'a\\b', 'a\0b']) expect(safeTreePath(bad), JSON.stringify(bad)).toBe(false);
    expect(safeTreePath('secpatrol/p/reports/report.json')).toBe(true);
    expect(insideDir('/out/gen', '/out/gen/a/b')).toBe(true);
    expect(insideDir('/out/gen', '/out/gen')).toBe(true);
    expect(insideDir('/out/gen', '/out/gen-other/a')).toBe(false);
    expect(insideDir('/out/gen', '/out/gen/../etc')).toBe(false);
    expect(checkPathPrefix('secpatrol')).toBe('secpatrol');
    expect(checkPathPrefix('a/b')).toBe('a/b');
    for (const bad of ['..', '../a', '/abs', 'a/..', 'a//b', '.', '']) expect(checkPathPrefix(bad), bad).toBeNull();
  });

  it('--repo: only an owner/name slug; another URL form is refused; file:// is refused when a token is set', async () => {
    expect(repoUrl('acme/store', true)).toEqual({ ok: true, url: 'https://github.com/acme/store.git', protocols: 'https' });
    for (const bad of ['https://evil.example/acme/store.git', 'https://github.com/acme/store', 'git@github.com:acme/store.git', 'http://github.com/a/b', '/local/path', 'git+x://github.com/a/b', 'a/b/c', '../x/y']) {
      expect(repoUrl(bad, false).ok, bad).toBe(false);
    }
    expect(repoUrl('file:///tmp/x.git', false).ok).toBe(true);
    expect(repoUrl('file:///tmp/x.git', true).ok).toBe(false);
    seed('main', { files: profile('a') });
    const r = await pull({ branches: ['main'], env: { PATH: process.env.PATH ?? '', SECPATROL_REPORTS_TOKEN: 'tok-123' } });
    expect(r.exit).toBe(2);
    expect(existsSync(join(out, 'current'))).toBe(false);
  });

  it('the token goes to git only as GIT_CONFIG_* env; it is in no argument, log or manifest', async () => {
    const token = 'ghp_SECRETSECRETSECRET123';
    const basic = Buffer.from(`x-access-token:${token}`).toString('base64');
    const calls: { args: readonly string[]; env: NodeJS.ProcessEnv }[] = [];
    const fake: GitRun = (args, opts) => {
      calls.push({ args, env: opts.env });
      if (args[0] === 'init') return { status: 0, stdout: Buffer.alloc(0), stderr: '' };
      // Every call fails and echoes the secret back, as a careless git error could.
      return { status: 128, stdout: Buffer.alloc(0), stderr: `fatal: bad credentials ${token} ${basic}` };
    };
    const logs: string[] = [];
    const r = await pull(
      { repo: 'acme/store', branches: ['main'], git: fake, env: { PATH: process.env.PATH ?? '', SECPATROL_REPORTS_TOKEN: token } },
      logs,
    );
    expect(r.exit).toBe(2);
    expect(calls.length).toBeGreaterThan(0);
    const remoteCalls = calls.filter((c) => c.args.includes('https://github.com/acme/store.git'));
    expect(remoteCalls.length).toBeGreaterThan(0);
    for (const c of calls) {
      expect(c.args.join(' ')).not.toContain(token);
      expect(c.args.join(' ')).not.toContain(basic);
      expect(c.env.SECPATROL_REPORTS_TOKEN).toBeUndefined();
      expect(c.env.GIT_ALLOW_PROTOCOL).toBe('https');
    }
    expect(remoteCalls[0]!.env.GIT_CONFIG_VALUE_0).toBe(`Authorization: Basic ${basic}`);
    // the header goes to https://github.com/ only, and git follows no redirect (S-8)
    expect(remoteCalls[0]!.env.GIT_CONFIG_KEY_0).toBe('http.https://github.com/.extraHeader');
    expect(remoteCalls[0]!.env.GIT_CONFIG_COUNT).toBe('2');
    expect(remoteCalls[0]!.env.GIT_CONFIG_KEY_1).toBe('http.followRedirects');
    expect(remoteCalls[0]!.env.GIT_CONFIG_VALUE_1).toBe('false');
    expect(logs.join('\n')).not.toContain(token);
    expect(logs.join('\n')).not.toContain(basic);
    // retried twice after the first failure (waits are no-ops in the test)
    expect(calls.filter((c) => c.args[0] === 'ls-remote')).toHaveLength(3);
    const written = existsSync(out) ? readdirSync(out) : [];
    expect(written.filter((n) => n.startsWith('gen-'))).toEqual([]);
  });

  it('invalid arguments end with exit 2 and write nothing', async () => {
    expect((await pull({ branches: [] })).exit).toBe(2);
    expect((await pull({ branches: ['-x'] })).exit).toBe(2);
    expect((await pull({ branches: ['main'], pathPrefix: '../x' })).exit).toBe(2);
    expect((await pull({ branches: ['main'], tokenEnv: 'PATH' })).exit).toBe(2);
    expect(globToRegExp('state-*').test('state-a')).toBe(true);
    expect(globToRegExp('state-*').test('state-a/b')).toBe(false);
  });
});

describe('store pull: which copy wins, and what is kept when a branch fails', () => {
  it('state-<x> wins over the --branch copy and replaces the folder (nothing is overlaid)', async () => {
    seed('main', { files: { ...profile('p1', { 'secpatrol/p1/reports/only-in-main.txt': 'old' }), ...profile('p2') } });
    seed('state-p1', { files: { 'secpatrol/p1/reports/report.json': '{"from":"state"}', 'secpatrol/p1/runs/index.json': '{"runs":[]}', 'secpatrol/other/reports/report.json': '{}' } });
    const logs: string[] = [];
    const r = await pull({ branches: ['main'], branchGlobs: ['state-*'] }, logs);
    expect(r.exit).toBe(0);
    expect(read('current/secpatrol/p1/reports/report.json')).toBe('{"from":"state"}');
    expect(existsSync(join(out, 'current/secpatrol/p1/reports/only-in-main.txt'))).toBe(false);
    expect(existsSync(join(out, 'current/secpatrol/p2/reports/report.json'))).toBe(true);
    // a state-<x> branch contributes only profile <x>
    expect(existsSync(join(out, 'current/secpatrol/other'))).toBe(false);
    expect(r.manifest!.profiles.p1!.branch).toBe('state-p1');
    expect(logs.join('\n')).toMatch(/profile p1 is in branch main and branch state-p1; state-p1 is used/);
  });

  it('a branch that fails to fetch keeps its profiles from the previous manifest (carried over, exit 1)', async () => {
    seed('main', { files: profile('m1') });
    seed('state-s1', { files: { 'secpatrol/s1/reports/report.json': '{"v":1}', 'secpatrol/s1/runs/index.json': '{"runs":[]}' } });
    expect((await pull({ branches: ['main'], branchGlobs: ['state-*'] })).exit).toBe(0);
    seed('main', { files: profile('m1') });
    seed('state-s1', { files: { 'secpatrol/s1/reports/report.json': '{"v":2}', 'secpatrol/s1/runs/index.json': '{"runs":[]}' } });
    const failing: GitRun = (args, opts) =>
      args[0] === 'fetch' && args.some((a) => a.includes('state-s1')) ? { status: 128, stdout: Buffer.alloc(0), stderr: 'boom' } : defaultGit(args, opts);
    const logs: string[] = [];
    const r = await pull({ branches: ['main'], branchGlobs: ['state-*'], git: failing }, logs);
    expect(r.exit).toBe(1);
    expect(read('current/secpatrol/s1/reports/report.json')).toBe('{"v":1}');
    expect(r.manifest!.profiles.s1).toMatchObject({ branch: 'state-s1', carriedOver: true });
    expect(r.manifest!.profiles.m1).toMatchObject({ branch: 'main', carriedOver: false });
    expect(logs.join('\n')).toMatch(/profile s1 of branch state-s1 is carried over/);
  });

  it('a carried-over state-<x> copy still wins over a fresh --branch copy of <x>', async () => {
    seed('main', { files: profile('x', { 'secpatrol/x/reports/report.json': '{"from":"main-1"}' }) });
    seed('state-x', { files: { 'secpatrol/x/reports/report.json': '{"from":"state-1"}' } });
    await pull({ branches: ['main'], branchGlobs: ['state-*'] });
    seed('main', { files: profile('x', { 'secpatrol/x/reports/report.json': '{"from":"main-2"}' }) });
    const failing: GitRun = (args, opts) =>
      args[0] === 'fetch' && args.some((a) => a.includes('state-x')) ? { status: 1, stdout: Buffer.alloc(0), stderr: '' } : defaultGit(args, opts);
    const r = await pull({ branches: ['main'], branchGlobs: ['state-*'], git: failing });
    expect(r.exit).toBe(1);
    expect(read('current/secpatrol/x/reports/report.json')).toBe('{"from":"state-1"}');
    expect(r.manifest!.profiles.x!.carriedOver).toBe(true);
  });

  it('a refused branch also keeps its previous copy', async () => {
    seed('b1', { files: profile('keep') });
    await pull({ branches: ['b1'] });
    seed('b1', { files: profile('keep'), symlinks: { 'secpatrol/keep/reports/link': '/etc/hosts' } });
    const r = await pull({ branches: ['b1'] });
    // the only branch was refused, nothing could be read: exit 2 and current is unchanged
    expect(r.exit).toBe(2);
    expect(existsSync(join(out, 'current/secpatrol/keep/reports/report.json'))).toBe(true);
  });

  it('no branch readable: exit 2 and current is not switched', async () => {
    seed('main', { files: profile('a') });
    const r1 = await pull({ branches: ['main'] });
    const before = readlinkSync(join(out, 'current'));
    const failAll: GitRun = (args) => ({ status: 128, stdout: Buffer.alloc(0), stderr: 'down' + args[0] });
    const r2 = await pull({ branches: ['main'], git: failAll });
    expect(r2.exit).toBe(2);
    expect(readlinkSync(join(out, 'current'))).toBe(before);
    expect(r1.generation).toBe(before);
    expect(existsSync(join(out, 'current/secpatrol/a/reports/report.json'))).toBe(true);
  });

  it('a named branch that is not in the repository keeps its old copy and gives exit 1; a glob with no match is exit 2', async () => {
    seed('main', { files: profile('a') });
    seed('keepme', { files: profile('k') });
    expect((await pull({ branches: ['main', 'keepme'] })).exit).toBe(0);
    git(bare, 'branch', '-D', 'keepme');
    const r = await pull({ branches: ['main', 'keepme'] });
    expect(r.exit).toBe(1);
    expect(r.manifest!.profiles.k).toMatchObject({ branch: 'keepme', carriedOver: true });
    expect((await pull({ branchGlobs: ['zzz-*'] })).exit).toBe(2);
  });
});

describe('store pull: current switches atomically', () => {
  it('a reader during a pull sees the old tree whole, then the new tree whole, never a mix', async () => {
    seed('main', { files: profile('a', { 'secpatrol/a/reports/extra.txt': 'v1' }) });
    await pull({ branches: ['main'] });
    seed('main', { files: profile('a', { 'secpatrol/a/reports/extra.txt': 'v2' }) });
    const seen: string[] = [];
    const watching: GitRun = (args, opts) => {
      // Called many times while the new generation is built.
      const p = join(out, 'current/secpatrol/a/reports/extra.txt');
      seen.push(existsSync(p) ? readFileSync(p, 'utf8') : 'MISSING');
      return defaultGit(args, opts);
    };
    await pull({ branches: ['main'], git: watching });
    expect(seen.length).toBeGreaterThan(3);
    expect(new Set(seen)).toEqual(new Set(['v1']));
    expect(read('current/secpatrol/a/reports/extra.txt')).toBe('v2');
    expect(existsSync(join(out, 'current.tmp'))).toBe(false);
  });
});

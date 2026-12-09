// docs/specs/admin-ui-min.md §3.5, G-9..G-12 and §8.1 "Launcher (with a stub CLI)".
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { spawn } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, renameSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildScannerEnv } from '../../src/core/scanner-env.js';
import {
  ChildProcessLauncher,
  RUN_ID_RE,
  classifyExit,
  cleanupStaleRuns,
  latestRun,
  lockFile,
  runRecordFile,
  type RunRecord,
} from '../../src/admin/launch.js';
import { ProjectStore, type ProjectSource } from '../../src/admin/projects.js';
import { adminStateDir, ensureAdminStateDir } from '../../src/admin/store.js';
import { checkPathSource, type Resolver } from '../../src/admin/source.js';

const MARKER = 'STDERR-MARKER-5f2c';
let base: string;
let stateDir: string;
let outRoot: string;
let scanRoot: string;

beforeEach(() => {
  base = mkdtempSync(join(tmpdir(), 'secpatrol-launch-'));
  stateDir = join(base, 'state');
  outRoot = join(base, 'out');
  scanRoot = join(base, 'target');
  mkdirSync(join(scanRoot, 'a'), { recursive: true });
  mkdirSync(join(scanRoot, 'b'), { recursive: true });
  ensureAdminStateDir(stateDir);
});
afterEach(() => {
  rmSync(base, { recursive: true, force: true });
});

/**
 * A stand-in for dist/cli.js: records its argv and environment in the run's out dir, writes a report
 * under <state>/<profile>/reports/, prints a marker on stderr, optionally waits for a release file,
 * then exits with the given code.
 */
function stubCli(opts: { exit: number; waitFor?: string; stderr?: string; sleepMs?: number }): string {
  const p = join(base, `cli-${Math.random().toString(16).slice(2)}.cjs`);
  writeFileSync(
    p,
    `const fs = require('fs'); const path = require('path');
const argv = process.argv.slice(2);
const profile = argv[argv.indexOf('--profile') + 1];
const out = process.env.SECSCAN_OUT_DIR;
fs.writeFileSync(path.join(out, 'argv.json'), JSON.stringify(argv));
fs.writeFileSync(path.join(out, 'env.json'), JSON.stringify(process.env));
fs.writeFileSync(path.join(out, 'report.md'), profile);
const rep = path.join(process.env.SECSCAN_STATE_DIR, profile, 'reports');
fs.mkdirSync(rep, { recursive: true });
fs.writeFileSync(path.join(rep, 'report.json'), JSON.stringify({ profile, out }));
process.stderr.write(${JSON.stringify(opts.stderr ?? MARKER)} + '\\n');
const finish = () => process.exit(${opts.exit});
const wait = ${JSON.stringify(opts.waitFor ?? null)};
if (wait) { const t = setInterval(() => { if (fs.existsSync(wait)) { clearInterval(t); finish(); } }, 20); }
else setTimeout(finish, ${opts.sleepMs ?? 0});
`,
  );
  return p;
}

async function makeProject(id: string, source: ProjectSource): Promise<void> {
  const r = await new ProjectStore(stateDir).create(
    { id, description: '', components: [{ name: 'app', path: '.', languages: ['javascript'] }], scope: ['leaks'] },
    source,
    { npmLockfile: false, githubWorkflows: false, infraAsCode: false, gitRepo: true },
  );
  expect(r.ok).toBe(true);
}

function pathSource(rel: string): ProjectSource {
  const c = checkPathSource(scanRoot, rel);
  if (!c.ok) throw new Error(c.reason);
  return { kind: 'path', path: c.path, realPath: c.realPath };
}

const PARENT_ENV: NodeJS.ProcessEnv = {
  PATH: process.env.PATH,
  LANG: 'C.UTF-8',
  HTTPS_PROXY: 'http://proxy.example:3128',
  SECPATROL_TEST_SECRET: 'must-not-reach-the-child',
  GITHUB_TOKEN: 'also-not',
  SECSCAN_STATE_DIR: '/elsewhere',
};

function launcher(cliPath: string, extra: Partial<ConstructorParameters<typeof ChildProcessLauncher>[0]> = {}): ChildProcessLauncher {
  const store = new ProjectStore(stateDir);
  return new ChildProcessLauncher({ stateDir, outRoot, scanRoot, getProject: (id) => store.get(id), cliPath, parentEnv: PARENT_ENV, ...extra });
}

function filesUnder(dir: string): string[] {
  const out: string[] = [];
  const walk = (d: string): void => {
    for (const n of readdirSync(d)) {
      const p = join(d, n);
      if (statSync(p).isDirectory()) walk(p);
      else out.push(p);
    }
  };
  walk(dir);
  return out;
}

describe('classifyExit (reason table)', () => {
  it('maps exit codes and the clone line to fixed codes', () => {
    expect(classifyExit(0, false, '')).toEqual({ state: 'done', reason: 'ok' });
    expect(classifyExit(1, false, '')).toEqual({ state: 'done', reason: 'ok' });
    expect(classifyExit(2, false, 'error: git clone failed for https://x/: fatal')).toEqual({ state: 'failed', reason: 'clone_failed' });
    expect(classifyExit(2, false, 'anything')).toEqual({ state: 'failed', reason: 'scan_failed' });
    expect(classifyExit(null, true, '')).toEqual({ state: 'failed', reason: 'timeout' });
    expect(classifyExit(137, false, '')).toEqual({ state: 'failed', reason: 'scan_failed' });
  });
});

describe('ChildProcessLauncher', () => {
  it('exit codes 0, 1 and 2 give done, done and failed', async () => {
    await makeProject('proj-a', pathSource('a'));
    for (const [exit, state, reason] of [[0, 'done', 'ok'], [1, 'done', 'ok'], [2, 'failed', 'scan_failed']] as const) {
      const l = launcher(stubCli({ exit }));
      const r = await l.start('proj-a');
      expect('runId' in r && RUN_ID_RE.test(r.runId)).toBe(true);
      await l.settled('proj-a');
      expect(await l.status('proj-a')).toMatchObject({ state, reason });
      expect(existsSync(lockFile(stateDir, 'proj-a'))).toBe(false);
    }
  });

  it('runs the CLI with the generated config, the profile p-<id> and --exit-zero-on-findings', async () => {
    await makeProject('proj-a', pathSource('a'));
    const l = launcher(stubCli({ exit: 0 }));
    const r = (await l.start('proj-a')) as { runId: string };
    await l.settled('proj-a');
    const out = join(outRoot, 'admin', 'proj-a', r.runId);
    const argv = JSON.parse(readFileSync(join(out, 'argv.json'), 'utf8')) as string[];
    expect(argv).toEqual(['run', '--config', join(adminStateDir(stateDir), 'projects', 'proj-a.yaml'), '--profile', 'p-proj-a', '--exit-zero-on-findings']);
    expect(existsSync(join(stateDir, 'p-proj-a', 'reports', 'report.json'))).toBe(true);
  });

  it('the child env is exactly the buildScannerEnv allowlist plus the five variables', async () => {
    await makeProject('proj-a', pathSource('a'));
    const l = launcher(stubCli({ exit: 0 }));
    const r = (await l.start('proj-a')) as { runId: string };
    await l.settled('proj-a');
    const out = join(outRoot, 'admin', 'proj-a', r.runId);
    const env = JSON.parse(readFileSync(join(out, 'env.json'), 'utf8')) as Record<string, string>;
    const trivyCache = join(adminStateDir(stateDir), 'trivy-cache');
    const osvCache = join(adminStateDir(stateDir), 'osv-cache');
    const expected = buildScannerEnv(PARENT_ENV, { home: '/h', tmp: '/t' }, { SECSCAN_STATE_DIR: stateDir, SECSCAN_OUT_DIR: out, NO_COLOR: '1', TRIVY_CACHE_DIR: trivyCache, OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY: osvCache });
    // Platform-added variables of the child itself (none on Linux) are ignored by name prefix.
    const keys = Object.keys(env).filter((k) => !k.startsWith('__CF'));
    expect(keys.sort()).toEqual(Object.keys(expected).sort());
    expect(env.SECPATROL_TEST_SECRET).toBeUndefined();
    expect(env.GITHUB_TOKEN).toBeUndefined();
    expect(env.SECSCAN_STATE_DIR).toBe(stateDir);
    expect(env.SECSCAN_OUT_DIR).toBe(out);
    expect(env.NO_COLOR).toBe('1');
    expect(env.HTTPS_PROXY).toBe('http://proxy.example:3128');
    // The trivy DB lives outside the scratch dir (SDD image-and-trivy-cache A.1): a 1.8 GB DB does
    // not fit the admin's 2g tmpfs, and it survives the run so the next run does not download it again.
    expect(env.TRIVY_CACHE_DIR).toBe(trivyCache);
    expect(statSync(trivyCache).isDirectory()).toBe(true);
    // osv-scanner's DBs likewise (spec 2026-12-09 §B3).
    expect(env.OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY).toBe(osvCache);
    expect(statSync(osvCache).isDirectory()).toBe(true);
    // The scratch home of the run is gone afterwards.
    expect(existsSync(env.HOME!)).toBe(false);
  });

  it("the admin's own TRIVY_CACHE_DIR wins over the default under the state dir", async () => {
    await makeProject('proj-a', pathSource('a'));
    const own = join(base, 'trivy-cache-volume');
    const l = launcher(stubCli({ exit: 0 }), { parentEnv: { ...PARENT_ENV, TRIVY_CACHE_DIR: own } });
    const r = (await l.start('proj-a')) as { runId: string };
    await l.settled('proj-a');
    const env = JSON.parse(readFileSync(join(outRoot, 'admin', 'proj-a', r.runId, 'env.json'), 'utf8')) as Record<string, string>;
    expect(env.TRIVY_CACHE_DIR).toBe(own);
    expect(statSync(own).isDirectory()).toBe(true);
    expect(existsSync(join(adminStateDir(stateDir), 'trivy-cache'))).toBe(false);
  });

  it("the admin's own OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY wins over the default under the state dir", async () => {
    await makeProject('proj-a', pathSource('a'));
    const own = join(base, 'osv-cache-volume');
    const l = launcher(stubCli({ exit: 0 }), { parentEnv: { ...PARENT_ENV, OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY: own } });
    const r = (await l.start('proj-a')) as { runId: string };
    await l.settled('proj-a');
    const env = JSON.parse(readFileSync(join(outRoot, 'admin', 'proj-a', r.runId, 'env.json'), 'utf8')) as Record<string, string>;
    expect(env.OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY).toBe(own);
    expect(statSync(own).isDirectory()).toBe(true);
    expect(existsSync(join(adminStateDir(stateDir), 'osv-cache'))).toBe(false);
  });

  it('the lock stops a second run of the same project until the first ends', async () => {
    await makeProject('proj-a', pathSource('a'));
    const release = join(base, 'release');
    const l = launcher(stubCli({ exit: 0, waitFor: release }));
    const first = await l.start('proj-a');
    expect('runId' in first).toBe(true);
    expect(await l.start('proj-a')).toEqual({ skipped: 'already_running' });
    // Another launcher (a second request path) sees the same lock file.
    expect(await launcher(stubCli({ exit: 0 })).start('proj-a')).toEqual({ skipped: 'already_running' });
    writeFileSync(release, '');
    await l.settled('proj-a');
    expect(await l.status('proj-a')).toMatchObject({ state: 'done', runId: (first as { runId: string }).runId });
    const again = await l.start('proj-a');
    expect('runId' in again).toBe(true);
    await l.settled('proj-a');
  });

  it('two projects at once write only their own out dir and /state/p-<id>/', async () => {
    await makeProject('proj-a', pathSource('a'));
    await makeProject('proj-b', pathSource('b'));
    const l = launcher(stubCli({ exit: 1, sleepMs: 150 }));
    const [ra, rb] = (await Promise.all([l.start('proj-a'), l.start('proj-b')])) as Array<{ runId: string }>;
    expect((await l.status('proj-a')).state).toMatch(/queued|running/);
    await Promise.all([l.settled('proj-a'), l.settled('proj-b')]);
    for (const [id, r] of [['proj-a', ra!], ['proj-b', rb!]] as const) {
      const out = join(outRoot, 'admin', id, r.runId);
      expect(readFileSync(join(out, 'report.md'), 'utf8')).toBe(`p-${id}`);
      expect(readdirSync(join(outRoot, 'admin', id))).toEqual([r.runId]);
      expect(JSON.parse(readFileSync(join(stateDir, `p-${id}`, 'reports', 'report.json'), 'utf8'))).toEqual({ profile: `p-${id}`, out });
      expect(await l.status(id)).toMatchObject({ runId: r.runId, state: 'done', reason: 'ok' });
    }
  });

  it('stores no stderr text anywhere under <state>/admin/ (only the reason code)', async () => {
    await makeProject('proj-a', pathSource('a'));
    const l = launcher(stubCli({ exit: 2, stderr: `${MARKER} error: git clone failed for https://good.example/x.git` }));
    await l.start('proj-a');
    await l.settled('proj-a');
    expect(await l.status('proj-a')).toMatchObject({ state: 'failed', reason: 'clone_failed' });
    for (const f of filesUnder(adminStateDir(stateDir))) expect(readFileSync(f, 'utf8'), f).not.toContain(MARKER);
    expect(JSON.stringify(await l.status('proj-a'))).not.toContain(MARKER);
  });

  it('a path source moved outside the root after creation fails with source_moved, without running', async () => {
    await makeProject('proj-a', pathSource('a'));
    const outside = mkdtempSync(join(tmpdir(), 'secpatrol-launch-out-'));
    try {
      renameSync(join(scanRoot, 'a'), join(scanRoot, 'a-old'));
      symlinkSync(outside, join(scanRoot, 'a'));
      const l = launcher(stubCli({ exit: 0 }));
      const r = (await l.start('proj-a')) as { runId: string };
      await l.settled('proj-a');
      expect(await l.status('proj-a')).toMatchObject({ state: 'failed', reason: 'source_moved' });
      expect(existsSync(join(outRoot, 'admin', 'proj-a', r.runId, 'argv.json'))).toBe(false);
      expect(existsSync(lockFile(stateDir, 'proj-a'))).toBe(false);
    } finally {
      rmSync(outside, { recursive: true, force: true });
    }
  });

  it('a URL source whose name now resolves to a private address fails with source_address_refused', async () => {
    await makeProject('proj-u', { kind: 'url', url: 'https://good.example/a.git' });
    const resolver: Resolver = async () => ['10.0.0.7'];
    const l = launcher(stubCli({ exit: 0 }), { resolver });
    await l.start('proj-u');
    await l.settled('proj-u');
    expect(await l.status('proj-u')).toMatchObject({ state: 'failed', reason: 'source_address_refused' });
  });

  it('after stopAll no new run starts (stopping)', async () => {
    await makeProject('proj-a', pathSource('a'));
    const l = launcher(stubCli({ exit: 0 }));
    await l.stopAll();
    expect(await l.start('proj-a')).toEqual({ skipped: 'stopping' });
    expect(existsSync(lockFile(stateDir, 'proj-a'))).toBe(false);
  });

  it('a run still checking its source when stopAll runs ends without spawning (admin_restarted)', async () => {
    await makeProject('proj-u', { kind: 'url', url: 'https://good.example/a.git' });
    let answer!: (a: string[]) => void;
    const resolver: Resolver = () => new Promise((r) => (answer = r));
    const marker = join(base, 'spawned');
    const l = launcher(stubCli({ exit: 0, waitFor: marker }), { resolver });
    await l.start('proj-u');
    await new Promise((r) => setTimeout(r, 20));
    const stopped = l.stopAll();
    answer(['93.184.216.34']);
    await stopped;
    expect(await l.status('proj-u')).toMatchObject({ state: 'failed', reason: 'admin_restarted' });
    expect(existsSync(lockFile(stateDir, 'proj-u'))).toBe(false);
  });

  it('kills a run past the deadline (timeout)', async () => {
    await makeProject('proj-a', pathSource('a'));
    const l = launcher(stubCli({ exit: 0, sleepMs: 30_000 }), { deadlineMs: 300 });
    await l.start('proj-a');
    await l.settled('proj-a');
    expect(await l.status('proj-a')).toMatchObject({ state: 'failed', reason: 'timeout' });
    expect(existsSync(lockFile(stateDir, 'proj-a'))).toBe(false);
  });

  it.skipIf(process.platform === 'win32')('the deadline kills the scanners the CLI started too (the whole process group)', async () => {
    await makeProject('proj-a', pathSource('a'));
    const pidFile = join(base, 'grandchild.pid');
    const cli = join(base, 'cli-grandchild.cjs');
    writeFileSync(
      cli,
      `const { spawn } = require('child_process'); const fs = require('fs');
const g = spawn(process.execPath, ['-e', 'setTimeout(() => {}, 60000)'], { stdio: 'ignore' });
fs.writeFileSync(${JSON.stringify(pidFile)}, String(g.pid));
setTimeout(() => {}, 60000);
`,
    );
    const l = launcher(cli, { deadlineMs: 500 });
    await l.start('proj-a');
    await l.settled('proj-a');
    expect(await l.status('proj-a')).toMatchObject({ state: 'failed', reason: 'timeout' });
    const pid = Number(readFileSync(pidFile, 'utf8'));
    const alive = (): boolean => {
      try {
        process.kill(pid, 0);
        return true;
      } catch {
        return false;
      }
    };
    for (let i = 0; i < 50 && alive(); i++) await new Promise((r) => setTimeout(r, 20));
    if (alive()) process.kill(pid, 'SIGKILL');
    expect(alive()).toBe(false);
  });

  it('starts the CLI in its own process group (detached)', async () => {
    await makeProject('proj-a', pathSource('a'));
    let seen: unknown;
    const l = launcher(stubCli({ exit: 0 }), {
      spawnFn: (cmd, args, so) => {
        seen = so.detached;
        return spawn(cmd, args, so);
      },
    });
    await l.start('proj-a');
    await l.settled('proj-a');
    expect(seen).toBe(true);
  });

  it('a project with no run is idle; an unknown project is refused', async () => {
    await makeProject('proj-a', pathSource('a'));
    const l = launcher(stubCli({ exit: 0 }));
    expect(await l.status('proj-a')).toEqual({ state: 'idle' });
    await expect(l.start('nope')).rejects.toThrow();
  });
});

describe('startup cleanup (G-12)', () => {
  it('removes the locks and marks queued and running runs failed / admin_restarted', () => {
    const runs = join(adminStateDir(stateDir), 'runs');
    mkdirSync(join(runs, 'proj-a'), { recursive: true });
    writeFileSync(lockFile(stateDir, 'proj-a'), '{}');
    const rec = (runId: string, state: RunRecord['state']): RunRecord => ({ runId, state, reason: 'ok', startedAt: '2026-11-29T00:00:00.000Z', endedAt: null });
    const ids = ['20261129T000000000Z-00000001', '20261129T000001000Z-00000002', '20261129T000002000Z-00000003'];
    writeFileSync(runRecordFile(stateDir, 'proj-a', ids[0]!), JSON.stringify({ ...rec(ids[0]!, 'done'), endedAt: '2026-11-29T00:01:00.000Z' }));
    writeFileSync(runRecordFile(stateDir, 'proj-a', ids[1]!), JSON.stringify(rec(ids[1]!, 'queued')));
    writeFileSync(runRecordFile(stateDir, 'proj-a', ids[2]!), JSON.stringify(rec(ids[2]!, 'running')));
    expect(cleanupStaleRuns(stateDir, Date.UTC(2026, 10, 29, 1))).toBe(2);
    expect(existsSync(lockFile(stateDir, 'proj-a'))).toBe(false);
    const read = (id: string): RunRecord => JSON.parse(readFileSync(runRecordFile(stateDir, 'proj-a', id), 'utf8')) as RunRecord;
    expect(read(ids[0]!).state).toBe('done');
    expect(read(ids[1]!)).toMatchObject({ state: 'failed', reason: 'admin_restarted', endedAt: '2026-11-29T01:00:00.000Z' });
    expect(read(ids[2]!)).toMatchObject({ state: 'failed', reason: 'admin_restarted' });
    expect(latestRun(stateDir, 'proj-a')).toMatchObject({ runId: ids[2], state: 'failed', reason: 'admin_restarted' });
    expect(cleanupStaleRuns(stateDir)).toBe(0);
  });
});

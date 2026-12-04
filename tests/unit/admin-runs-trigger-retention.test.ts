// tier: A — docs/specs/admin-schedule-and-external-store.md §3.3 (trigger, D-9), §2.4 (run retention), S-3.
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  ChildProcessLauncher,
  DEFAULT_KEEP_RUNS,
  lastDoneRun,
  newRunId,
  pruneRuns,
  runOutDir,
  runRecordFile,
  runTrigger,
  latestRun,
  type RunRecord,
} from '../../src/admin/launch.js';
import { ProjectStore } from '../../src/admin/projects.js';
import { auditFile } from '../../src/admin/audit.js';
import { ensureAdminStateDir } from '../../src/admin/store.js';
import { checkPathSource } from '../../src/admin/source.js';

let base: string;
let stateDir: string;
let outRoot: string;
let scanRoot: string;

beforeEach(() => {
  base = mkdtempSync(join(tmpdir(), 'secpatrol-runs-'));
  stateDir = join(base, 'state');
  outRoot = join(base, 'out');
  scanRoot = join(base, 'target');
  mkdirSync(join(scanRoot, 'a'), { recursive: true });
  ensureAdminStateDir(stateDir);
});
afterEach(() => {
  rmSync(base, { recursive: true, force: true });
});

function stubCli(): string {
  const p = join(base, 'cli.cjs');
  writeFileSync(
    p,
    `const fs = require('fs'); const path = require('path');
const profile = process.argv[process.argv.indexOf('--profile') + 1];
fs.writeFileSync(path.join(process.env.SECSCAN_OUT_DIR, 'report.md'), profile);
process.exit(0);
`,
  );
  return p;
}

async function makeProject(id: string): Promise<void> {
  const c = checkPathSource(scanRoot, 'a');
  if (!c.ok) throw new Error(c.reason);
  const r = await new ProjectStore(stateDir).create(
    { id, description: '', components: [{ name: 'app', path: '.', languages: ['javascript'] }], scope: ['leaks'], excludePaths: [] },
    { kind: 'path', path: c.path, realPath: c.realPath },
    { npmLockfile: false, githubWorkflows: false, infraAsCode: false, gitRepo: true },
  );
  expect(r.ok).toBe(true);
}

function launcher(extra: Partial<ConstructorParameters<typeof ChildProcessLauncher>[0]> = {}): ChildProcessLauncher {
  const store = new ProjectStore(stateDir);
  return new ChildProcessLauncher({ stateDir, outRoot, scanRoot, getProject: (id) => store.get(id), cliPath: stubCli(), parentEnv: { PATH: process.env.PATH }, ...extra });
}

/** Writes a finished run record and its report folder, `n` seconds after a fixed start. */
function fakeRun(id: string, n: number, state: RunRecord['state'] = 'done'): string {
  const runId = newRunId(Date.UTC(2026, 0, 1, 0, 0, n));
  mkdirSync(join(stateDir, 'admin', 'runs', id), { recursive: true });
  writeFileSync(runRecordFile(stateDir, id, runId), JSON.stringify({ runId, state, reason: 'ok', startedAt: '2026-01-01T00:00:00Z', endedAt: '2026-01-01T00:01:00Z' } satisfies RunRecord));
  mkdirSync(runOutDir(outRoot, id, runId), { recursive: true });
  writeFileSync(join(runOutDir(outRoot, id, runId), 'report.md'), 'x');
  return runId;
}

describe('RunRecord.trigger (D-9)', () => {
  it('a run started by hand is "manual", with the actor in the audit log', async () => {
    await makeProject('proj-a');
    const l = launcher();
    const r = (await l.start('proj-a', { actor: 'user-1' })) as { runId: string };
    await l.settled('proj-a');
    const rec = latestRun(stateDir, 'proj-a')!;
    expect(rec.runId).toBe(r.runId);
    expect(rec.trigger).toBe('manual');
    const audit = readFileSync(auditFile(stateDir), 'utf8');
    expect(audit).toContain('"actor":"user-1"');
    expect(audit).toContain('"target":"proj-a (manual)"');
  });

  it('records "schedule" and "catch_up" and the scheduler as actor (S-3: an ordinary run otherwise)', async () => {
    await makeProject('proj-a');
    const l = launcher();
    for (const trigger of ['schedule', 'catch_up'] as const) {
      await l.start('proj-a', { actor: 'scheduler', trigger });
      await l.settled('proj-a');
      const rec = latestRun(stateDir, 'proj-a')!;
      expect(rec.trigger).toBe(trigger);
      expect(rec.state).toBe('done');
      expect(existsSync(join(runOutDir(outRoot, 'proj-a', rec.runId), 'report.md'))).toBe(true);
    }
    const audit = readFileSync(auditFile(stateDir), 'utf8');
    expect(audit).toContain('"actor":"scheduler","event":"run.started","target":"proj-a (schedule)"');
    expect(audit).toContain('"target":"proj-a (catch_up)"');
  });

  it('an old record without `trigger` reads as manual', () => {
    expect(runTrigger({})).toBe('manual');
    expect(runTrigger({ trigger: 'schedule' })).toBe('schedule');
  });
});

describe('run retention (§2.4)', () => {
  it('the default is 30', () => {
    expect(DEFAULT_KEEP_RUNS).toBe(30);
  });

  it('the 31st finished run removes the oldest record and its directory', () => {
    const ids: string[] = [];
    for (let i = 0; i < 31; i++) ids.push(fakeRun('proj-a', i));
    const removed = pruneRuns(stateDir, outRoot, 'proj-a', 30);
    expect(removed).toEqual([ids[0]]);
    expect(existsSync(runRecordFile(stateDir, 'proj-a', ids[0]!))).toBe(false);
    expect(existsSync(runOutDir(outRoot, 'proj-a', ids[0]!))).toBe(false);
    for (const id of ids.slice(1)) {
      expect(existsSync(runRecordFile(stateDir, 'proj-a', id))).toBe(true);
      expect(existsSync(runOutDir(outRoot, 'proj-a', id))).toBe(true);
    }
    expect(pruneRuns(stateDir, outRoot, 'proj-a', 30)).toEqual([]);
  });

  it('never removes a run still queued or running, the latest run, or the newest finished (done) run', () => {
    const done = fakeRun('proj-a', 0, 'done'); // the only done run, and the oldest
    const running = fakeRun('proj-a', 1, 'running');
    const failed = [2, 3, 4].map((n) => fakeRun('proj-a', n, 'failed'));
    const removed = pruneRuns(stateDir, outRoot, 'proj-a', 2);
    expect(removed).toEqual([failed[0]]); // not `done` (kept for staleness), not `running`
    expect(existsSync(runRecordFile(stateDir, 'proj-a', done))).toBe(true);
    expect(existsSync(runRecordFile(stateDir, 'proj-a', running))).toBe(true);
    expect(lastDoneRun(stateDir, 'proj-a')!.runId).toBe(done);
    expect(existsSync(runRecordFile(stateDir, 'proj-a', failed[2]!))).toBe(true); // the latest
  });

  it('the launcher prunes after each finished run (keepRuns: 2)', async () => {
    await makeProject('proj-a');
    const l = launcher({ keepRuns: 2 });
    const ids: string[] = [];
    for (let i = 0; i < 3; i++) {
      const r = (await l.start('proj-a')) as { runId: string };
      ids.push(r.runId);
      await l.settled('proj-a');
    }
    expect(existsSync(runRecordFile(stateDir, 'proj-a', ids[0]!))).toBe(false);
    expect(existsSync(runOutDir(outRoot, 'proj-a', ids[0]!))).toBe(false);
    expect(existsSync(runRecordFile(stateDir, 'proj-a', ids[1]!))).toBe(true);
    expect(existsSync(runRecordFile(stateDir, 'proj-a', ids[2]!))).toBe(true);
  });
});

// tier: A — docs/specs/admin-schedule-and-external-store.md §3.2 (scheduler), S-1, S-2, S-5, §7 (Unit).
// The scheduler runs against a fake launcher and a fake clock; the state files are real files in a temp dir.
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Scheduler, readScheduleState, scheduleStateFile, type ScheduleState } from '../../src/admin/scheduler.js';
import { ProjectStore } from '../../src/admin/projects.js';
import { projectFiles } from '../../src/admin/projects.js';
import { auditFile } from '../../src/admin/audit.js';
import { ensureAdminStateDir, writeFileAtomic } from '../../src/admin/store.js';
import { newRunId, runRecordFile, type RunStatus, type ScanLauncher, type StartOptions, type StartResult } from '../../src/admin/launch.js';
import type { ScheduleInput } from '../../src/admin/schedule.js';

const Z = (s: string): number => Date.parse(s);
const H = 3600_000;
let base: string;
let stateDir: string;
let now: number;
let store: ProjectStore;

class FakeLauncher implements ScanLauncher {
  starts: Array<{ id: string; opts: StartOptions | undefined }> = [];
  running = new Set<string>();
  answer: (id: string) => StartResult | Error = () => ({ runId: 'r' + this.starts.length });
  async start(id: string, opts?: StartOptions): Promise<StartResult> {
    this.starts.push({ id, opts });
    const a = this.answer(id);
    if (a instanceof Error) throw a;
    if ('runId' in a) this.running.add(id);
    return a;
  }
  async status(id: string): Promise<RunStatus> {
    return this.running.has(id) ? { runId: 'r', state: 'running', reason: 'ok', startedAt: '', endedAt: null } : { state: 'idle' };
  }
}

const DAILY3: ScheduleInput = { kind: 'daily', time: '03:00', weekday: null, tz: 'UTC', enabled: true };

async function mk(id: string, schedule: ScheduleInput | null = DAILY3): Promise<void> {
  const r = await store.create(
    { id, description: '', components: [{ name: 'app', path: '.', languages: ['javascript'] }], scope: ['leaks'], excludePaths: [] },
    { kind: 'url', url: 'https://example.com/a/b.git' },
    { npmLockfile: false, githubWorkflows: false, infraAsCode: false, gitRepo: true },
    schedule ?? undefined,
  );
  expect(r.ok).toBe(true);
}

function make(l: FakeLauncher, extra: Partial<ConstructorParameters<typeof Scheduler>[0]> = {}): Scheduler {
  return new Scheduler({ stateDir, launcher: l, projects: store, now: () => now, tickMs: 1e9, maxParallel: 2, ...extra });
}

const stateOf = (id: string): ScheduleState => readScheduleState(stateDir, id);
const auditLines = (): string[] => {
  try {
    return readFileSync(auditFile(stateDir), 'utf8').trim().split('\n');
  } catch {
    return [];
  }
};

beforeEach(() => {
  base = mkdtempSync(join(tmpdir(), 'secpatrol-sched-'));
  stateDir = join(base, 'state');
  ensureAdminStateDir(stateDir);
  now = Z('2026-12-04T01:00:00Z');
  store = new ProjectStore(stateDir, () => now);
});
afterEach(() => {
  rmSync(base, { recursive: true, force: true });
});

describe('a due time starts one scan (S-1, S-3)', () => {
  it('starts at the due time with trigger "schedule" and records lastStarted', async () => {
    await mk('proj-a');
    const l = new FakeLauncher();
    const s = make(l);
    s.start();
    now = Z('2026-12-04T02:59:30Z');
    await s.tick();
    await s.idle();
    expect(l.starts).toHaveLength(0);
    now = Z('2026-12-04T03:00:10Z');
    await s.tick();
    await s.idle();
    expect(l.starts).toEqual([{ id: 'proj-a', opts: { actor: 'scheduler', trigger: 'schedule' } }]);
    expect(stateOf('proj-a')).toEqual({ pending: null, lastStarted: '2026-12-04T03:00:00.000Z', lastSkipped: null });
    // the same due time never starts again
    l.running.clear();
    now = Z('2026-12-04T03:01:00Z');
    await s.tick();
    await s.idle();
    expect(l.starts).toHaveLength(1);
    s.stop();
  });

  it('manual-only and paused schedules never start', async () => {
    await mk('proj-m', { kind: 'manual', time: '03:00', weekday: null, tz: 'UTC', enabled: true });
    await mk('proj-p', { ...DAILY3, enabled: false });
    await mk('proj-old', null); // no schedule at all: a record of before schedules
    const l = new FakeLauncher();
    const s = make(l);
    s.start();
    now = Z('2026-12-06T12:00:00Z');
    await s.tick();
    await s.idle();
    expect(l.starts).toHaveLength(0);
    s.stop();
  });

  it('the next day starts again', async () => {
    await mk('proj-a');
    const l = new FakeLauncher();
    const s = make(l);
    s.start();
    for (const t of ['2026-12-04T03:00:10Z', '2026-12-05T03:00:10Z']) {
      now = Z(t);
      await s.tick();
      await s.idle();
      l.running.clear();
    }
    expect(l.starts).toHaveLength(2);
    expect(stateOf('proj-a').lastStarted).toBe('2026-12-05T03:00:00.000Z');
    s.stop();
  });
});

describe('S-5: no surprise runs', () => {
  it('a schedule created after today\'s time does not start today', async () => {
    now = Z('2026-12-04T04:00:00Z');
    await mk('proj-a');
    const l = new FakeLauncher();
    const s = make(l);
    s.start();
    now = Z('2026-12-04T04:00:40Z');
    await s.tick();
    now = Z('2026-12-04T20:00:00Z');
    await s.tick();
    await s.idle();
    expect(l.starts).toHaveLength(0);
    now = Z('2026-12-05T03:00:05Z');
    await s.tick();
    await s.idle();
    expect(l.starts).toHaveLength(1);
    s.stop();
  });

  it('changing the time or resuming after today\'s time does not start today', async () => {
    await mk('proj-a');
    const l = new FakeLauncher();
    const s = make(l);
    s.start();
    now = Z('2026-12-04T05:00:00Z');
    // pause, then resume after 03:00: the due time of 03:00 has passed and must not start
    await store.setSchedule('proj-a', { ...DAILY3, enabled: false });
    s.settingsChanged('proj-a');
    now = Z('2026-12-04T06:00:00Z');
    await s.tick();
    await store.setSchedule('proj-a', DAILY3);
    s.settingsChanged('proj-a');
    now = Z('2026-12-04T06:00:40Z');
    await s.tick();
    await s.idle();
    expect(l.starts).toHaveLength(0);
    // change the time to 04:00 (already past): still nothing today
    await store.setSchedule('proj-a', { ...DAILY3, time: '04:00' });
    s.settingsChanged('proj-a');
    now = Z('2026-12-04T07:00:00Z');
    await s.tick();
    await s.idle();
    expect(l.starts).toHaveLength(0);
    // a change to a time still ahead today does start today
    await store.setSchedule('proj-a', { ...DAILY3, time: '09:00' });
    s.settingsChanged('proj-a');
    now = Z('2026-12-04T09:00:20Z');
    await s.tick();
    await s.idle();
    expect(l.starts).toHaveLength(1);
    s.stop();
  });

  it('a repeated identical PUT keeps `since` (nothing is skipped by it)', async () => {
    await mk('proj-a');
    const before = store.get('proj-a')!.schedule!.since;
    now += H;
    const r = await store.setSchedule('proj-a', DAILY3);
    expect(r.ok && r.change).toBe('none');
    expect(store.get('proj-a')!.schedule!.since).toBe(before);
  });

  it('the 24-hour limit applies on a normal tick: a host that slept starts nothing older than 24 h', async () => {
    await mk('proj-w', { kind: 'weekly', time: '03:00', weekday: 1, tz: 'UTC', enabled: true }); // Mondays; created Fri 12-04
    const l = new FakeLauncher();
    const s = make(l);
    s.start();
    // the host slept over Monday 12-07 03:00 and wakes on Wednesday
    now = Z('2026-12-09T10:00:00Z');
    await s.tick();
    await s.idle();
    expect(l.starts).toHaveLength(0);
    expect(stateOf('proj-w')).toEqual({ pending: null, lastStarted: null, lastSkipped: { due: '2026-12-07T03:00:00.000Z', reason: 'too_old' } });
    expect(auditLines().some((x) => x.includes('"schedule.skipped"') && x.includes('proj-w (too_old)'))).toBe(true);
    s.stop();
  });

  it('a host that slept for days starts at most one catch-up per project', async () => {
    await mk('proj-a');
    const l = new FakeLauncher();
    const s = make(l);
    s.start();
    now = Z('2026-12-10T03:30:00Z'); // six days later: the latest due time (12-10 03:00) is 30 minutes old
    await s.tick();
    await s.idle();
    expect(l.starts).toEqual([{ id: 'proj-a', opts: { actor: 'scheduler', trigger: 'catch_up' } }]);
    s.stop();
  });
});

describe('S-1: a restart between pending and lastStarted', () => {
  it('does not run a due time again when its scan already finished but lastStarted was never written', async () => {
    await mk('proj-a');
    mkdirSync(join(stateDir, 'admin', 'schedules'), { recursive: true });
    writeFileAtomic(scheduleStateFile(stateDir, 'proj-a'), JSON.stringify({ pending: '2026-12-04T03:00:00.000Z', lastStarted: null, lastSkipped: null }));
    const runId = newRunId(Z('2026-12-04T03:00:10Z'));
    const rec = runRecordFile(stateDir, 'proj-a', runId);
    mkdirSync(join(rec, '..'), { recursive: true });
    writeFileSync(rec, JSON.stringify({ runId, state: 'done', reason: 'ok', startedAt: '2026-12-04T03:00:10.000Z', endedAt: '2026-12-04T03:02:00.000Z', trigger: 'schedule' }));
    // a manual run finished after it: the newest done record is not the scheduled one
    const manualId = newRunId(Z('2026-12-04T03:03:00Z'));
    writeFileSync(runRecordFile(stateDir, 'proj-a', manualId), JSON.stringify({ runId: manualId, state: 'done', reason: 'ok', startedAt: '2026-12-04T03:03:00.000Z', endedAt: '2026-12-04T03:04:00.000Z', trigger: 'manual' }));
    now = Z('2026-12-04T03:05:00Z');
    const l = new FakeLauncher();
    const s = make(l);
    s.start();
    await s.idle();
    expect(l.starts).toEqual([]);
    expect(stateOf('proj-a').lastStarted).toBe('2026-12-04T03:00:00.000Z');
    expect(stateOf('proj-a').pending).toBeNull();
    s.stop();
  });

  it('starts the due time once more at start-up with trigger catch_up, and never a third time', async () => {
    await mk('proj-a');
    // the previous process wrote `pending` and stopped before `lastStarted`
    mkdirSync(join(stateDir, 'admin', 'schedules'), { recursive: true });
    writeFileAtomic(scheduleStateFile(stateDir, 'proj-a'), JSON.stringify({ pending: '2026-12-04T03:00:00.000Z', lastStarted: null, lastSkipped: null }));
    now = Z('2026-12-04T03:05:00Z');
    const l = new FakeLauncher();
    const s = make(l);
    s.start();
    await s.idle();
    expect(l.starts).toEqual([{ id: 'proj-a', opts: { actor: 'scheduler', trigger: 'catch_up' } }]);
    expect(stateOf('proj-a').lastStarted).toBe('2026-12-04T03:00:00.000Z');
    expect(stateOf('proj-a').pending).toBeNull();
    s.stop();
    // another restart: nothing more
    const l2 = new FakeLauncher();
    const s2 = make(l2);
    s2.start();
    now = Z('2026-12-04T03:06:00Z');
    await s2.tick();
    await s2.idle();
    expect(l2.starts).toHaveLength(0);
    s2.stop();
  });

  it('a pending older than 24 h becomes too_old at start-up', async () => {
    await mk('proj-a');
    mkdirSync(join(stateDir, 'admin', 'schedules'), { recursive: true });
    writeFileAtomic(scheduleStateFile(stateDir, 'proj-a'), JSON.stringify({ pending: '2026-12-04T03:00:00.000Z', lastStarted: null, lastSkipped: null }));
    now = Z('2026-12-05T04:00:00Z');
    const l = new FakeLauncher();
    const s = make(l);
    s.start();
    await s.idle();
    expect(l.starts).toHaveLength(0);
    expect(stateOf('proj-a').lastSkipped).toEqual({ due: '2026-12-04T03:00:00.000Z', reason: 'too_old' });
    expect(stateOf('proj-a').pending).toBeNull();
    s.stop();
  });

  it('a pending older than a settings change is cleared at start-up, and one of a paused or manual schedule too', async () => {
    await mk('proj-chg');
    await mk('proj-pause');
    await mk('proj-man');
    mkdirSync(join(stateDir, 'admin', 'schedules'), { recursive: true });
    for (const id of ['proj-chg', 'proj-pause', 'proj-man']) {
      writeFileAtomic(scheduleStateFile(stateDir, id), JSON.stringify({ pending: '2026-12-04T03:00:00.000Z', lastStarted: null, lastSkipped: null }));
    }
    now = Z('2026-12-04T03:30:00Z');
    // proj-chg: the settings were changed after that due time (due <= since)
    const rec = store.get('proj-chg')!;
    writeFileAtomic(projectFiles(stateDir, 'proj-chg').json, JSON.stringify({ ...rec, schedule: { ...rec.schedule, since: '2026-12-04T03:10:00.000Z' } }));
    await store.setSchedule('proj-pause', { ...DAILY3, enabled: false });
    await store.setSchedule('proj-man', { kind: 'manual', time: '03:00', weekday: null, tz: 'UTC', enabled: true });
    const l = new FakeLauncher();
    const s = make(l);
    s.start();
    await s.idle();
    expect(l.starts).toHaveLength(0);
    for (const id of ['proj-chg', 'proj-pause', 'proj-man']) expect(stateOf(id).pending).toBeNull();
    s.stop();
  });

  it('trigger is catch_up for a due time missed while the service was down', async () => {
    await mk('proj-a');
    now = Z('2026-12-05T03:00:00Z');
    const l = new FakeLauncher();
    // the service starts at 03:00:00 of the next day, the due time 12-05 03:00 is not older than the start-up...
    now = Z('2026-12-05T08:00:00Z');
    const s = make(l);
    s.start();
    await s.tick();
    await s.idle();
    expect(l.starts[0]!.opts).toEqual({ actor: 'scheduler', trigger: 'catch_up' }); // due 03:00 is older than the previous tick (start-up, 08:00)
    s.stop();
  });
});

describe('S-2 and the launcher answers (§3.2 table)', () => {
  it('already_running writes lastSkipped and no run record', async () => {
    await mk('proj-a');
    const l = new FakeLauncher();
    l.answer = () => ({ skipped: 'already_running' });
    const s = make(l);
    s.start();
    now = Z('2026-12-04T03:00:10Z');
    await s.tick();
    await s.idle();
    expect(stateOf('proj-a')).toEqual({ pending: null, lastStarted: null, lastSkipped: { due: '2026-12-04T03:00:00.000Z', reason: 'already_running' } });
    expect(auditLines().some((x) => x.includes('proj-a (already_running)'))).toBe(true);
    expect(() => readFileSync(join(stateDir, 'admin', 'runs', 'proj-a'))).toThrow();
    // the skipped due time is not tried again, the next day's is
    now = Z('2026-12-04T03:05:00Z');
    await s.tick();
    await s.idle();
    expect(l.starts).toHaveLength(1);
    s.stop();
  });

  it('stopping leaves pending in place, and the next start catches it up', async () => {
    await mk('proj-a');
    const l = new FakeLauncher();
    l.answer = () => ({ skipped: 'stopping' });
    const s = make(l);
    s.start();
    now = Z('2026-12-04T03:00:10Z');
    await s.tick();
    await s.idle();
    expect(stateOf('proj-a')).toEqual({ pending: '2026-12-04T03:00:00.000Z', lastStarted: null, lastSkipped: null });
    s.stop();
    const l2 = new FakeLauncher();
    const s2 = make(l2);
    s2.start();
    await s2.idle();
    expect(l2.starts).toEqual([{ id: 'proj-a', opts: { actor: 'scheduler', trigger: 'catch_up' } }]);
    s2.stop();
  });

  it('an exception writes start_failed and never blocks later due times', async () => {
    await mk('proj-a');
    const l = new FakeLauncher();
    l.answer = () => new Error('boom');
    const s = make(l);
    s.start();
    now = Z('2026-12-04T03:00:10Z');
    await s.tick();
    await s.idle();
    expect(stateOf('proj-a')).toEqual({ pending: null, lastStarted: null, lastSkipped: { due: '2026-12-04T03:00:00.000Z', reason: 'start_failed' } });
    l.answer = () => ({ runId: 'ok' });
    now = Z('2026-12-05T03:00:10Z');
    await s.tick();
    await s.idle();
    expect(stateOf('proj-a').lastStarted).toBe('2026-12-05T03:00:00.000Z');
    s.stop();
  });

  it('an error in one schedule does not stop the others (a stored zone that fails in Intl)', async () => {
    await mk('proj-bad');
    await mk('proj-good');
    const rec = store.get('proj-bad')!;
    writeFileAtomic(projectFiles(stateDir, 'proj-bad').json, JSON.stringify({ ...rec, schedule: { ...rec.schedule, tz: 'Gone/Zone' } }));
    const logs: string[] = [];
    const l = new FakeLauncher();
    const s = make(l, { log: (x) => logs.push(x) });
    s.start();
    now = Z('2026-12-04T03:00:10Z');
    await s.tick();
    await s.idle();
    expect(l.starts.map((x) => x.id)).toEqual(['proj-good']);
    expect(s.errorCount).toBeGreaterThan(0);
    expect(logs.some((x) => x.includes('proj-bad'))).toBe(true);
    expect(s.health().ok).toBe(true);
    s.stop();
  });
});

describe('the queue', () => {
  async function twoDue(l: FakeLauncher, s: Scheduler): Promise<void> {
    await mk('proj-a');
    await mk('proj-b');
    s.start();
    now = Z('2026-12-04T03:00:10Z');
    await s.tick();
    await s.idle();
    expect(l.starts.map((x) => x.id)).toEqual(['proj-a']); // maxParallel 1: b waits
  }

  it('starts at most maxParallel at a time, the rest when a slot frees', async () => {
    const l = new FakeLauncher();
    const s = make(l, { maxParallel: 1 });
    await twoDue(l, s);
    expect(stateOf('proj-b').pending).toBe('2026-12-04T03:00:00.000Z');
    l.running.clear(); // a finished
    now = Z('2026-12-04T03:00:40Z');
    await s.tick();
    await s.idle();
    expect(l.starts.map((x) => x.id)).toEqual(['proj-a', 'proj-b']);
    expect(stateOf('proj-b').pending).toBeNull();
    s.stop();
  });

  it('an item is dropped when its schedule is paused before it starts (settingsChanged)', async () => {
    const l = new FakeLauncher();
    const s = make(l, { maxParallel: 1 });
    await twoDue(l, s);
    await store.setSchedule('proj-b', { ...DAILY3, enabled: false });
    s.settingsChanged('proj-b');
    expect(stateOf('proj-b').pending).toBeNull();
    l.running.clear();
    now = Z('2026-12-04T03:00:40Z');
    await s.tick();
    await s.idle();
    expect(l.starts.map((x) => x.id)).toEqual(['proj-a']);
    s.stop();
  });

  it('an item is dropped by the re-check when its schedule changed and the loop was not told', async () => {
    const l = new FakeLauncher();
    const s = make(l, { maxParallel: 1 });
    await twoDue(l, s);
    now = Z('2026-12-04T03:00:20Z');
    await store.setSchedule('proj-b', { ...DAILY3, time: '05:00' }); // new `since`
    l.running.clear();
    now = Z('2026-12-04T03:00:40Z');
    await s.tick();
    await s.idle();
    expect(l.starts.map((x) => x.id)).toEqual(['proj-a']);
    expect(stateOf('proj-b').pending).toBeNull();
    s.stop();
  });

  it('a queued item whose due time passes 24 h before a slot frees is recorded as too_old and not started', async () => {
    const l = new FakeLauncher();
    const s = make(l, { maxParallel: 1 });
    await twoDue(l, s);
    now = Z('2026-12-05T03:30:00Z'); // 24.5 h later; a is still "running"
    await s.tick(); // proj-b has pending: not looked at again
    l.running.clear();
    await s.tick();
    await s.idle();
    expect(l.starts.filter((x) => x.id === 'proj-b')).toHaveLength(0);
    expect(stateOf('proj-b').lastSkipped).toEqual({ due: '2026-12-04T03:00:00.000Z', reason: 'too_old' });
    expect(stateOf('proj-b').pending).toBeNull();
    s.stop();
  });
});

describe('state writes that fail (§3.2)', () => {
  it('keeps the change in memory, retries on each tick and reports state_write_failing meanwhile', async () => {
    await mk('proj-a');
    let fail = true;
    const l = new FakeLauncher();
    const s = make(l, {
      writeState: (p, d) => {
        if (fail) throw Object.assign(new Error('disk'), { code: 'ENOSPC' });
        writeFileAtomic(p, d);
      },
    });
    s.start();
    now = Z('2026-12-04T03:00:10Z');
    await s.tick();
    await s.idle();
    // `pending` could not be written: the scan is not started yet (S-1 needs it on disk first)
    expect(l.starts).toHaveLength(0);
    expect(s.health()).toEqual({ ok: false, reason: 'state_write_failing' });
    fail = false;
    now = Z('2026-12-04T03:00:40Z');
    await s.tick(); // flush, then the pending is queued
    await s.idle();
    expect(l.starts).toHaveLength(1);
    expect(stateOf('proj-a')).toEqual({ pending: null, lastStarted: '2026-12-04T03:00:00.000Z', lastSkipped: null });
    expect(s.health().ok).toBe(true);
    s.stop();
  });

  it('a failed lastStarted write after the run id is retried until it is on disk', async () => {
    await mk('proj-a');
    let n = 0;
    const l = new FakeLauncher();
    const s = make(l, {
      writeState: (p, d) => {
        n++;
        if (n === 2) throw new Error('disk'); // the write of lastStarted (the first one is `pending`)
        writeFileAtomic(p, d);
      },
    });
    s.start();
    now = Z('2026-12-04T03:00:10Z');
    await s.tick();
    await s.idle();
    expect(l.starts).toHaveLength(1);
    expect(stateOf('proj-a').pending).toBe('2026-12-04T03:00:00.000Z'); // still the old file
    expect(s.health()).toEqual({ ok: false, reason: 'state_write_failing' });
    now = Z('2026-12-04T03:00:40Z');
    await s.tick();
    expect(stateOf('proj-a')).toEqual({ pending: null, lastStarted: '2026-12-04T03:00:00.000Z', lastSkipped: null });
    expect(s.health().ok).toBe(true);
    expect(l.starts).toHaveLength(1);
    s.stop();
  });
});

describe('health (§3.6)', () => {
  it('reports the tick age, and a stalled timer after 120 s', async () => {
    const l = new FakeLauncher();
    const s = make(l);
    s.start();
    now += 30_000;
    expect(s.health()).toEqual({ ok: true, tickAgeSeconds: 30 });
    await s.tick();
    expect(s.health()).toEqual({ ok: true, tickAgeSeconds: 0 });
    now += 121_000;
    expect(s.health()).toEqual({ ok: false, reason: 'scheduler_stalled' });
    s.stop();
  });
});

describe('start-up with a state file of nobody', () => {
  it('a corrupt state file reads as empty and does not stop the start', async () => {
    await mk('proj-a');
    mkdirSync(join(stateDir, 'admin', 'schedules'), { recursive: true });
    writeFileSync(scheduleStateFile(stateDir, 'proj-a'), '{not json');
    const l = new FakeLauncher();
    const s = make(l);
    expect(() => s.start()).not.toThrow();
    s.stop();
  });
});

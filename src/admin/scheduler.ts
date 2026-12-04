// The scheduler of the admin process (docs/specs/admin-schedule-and-external-store.md §3.2, S-1..S-5).
// One timer, one in-process queue, and one state file per project (<state>/admin/schedules/<id>.json) whose
// only writer is this class. The settings live in the project record; the HTTP handler never writes the state,
// it calls settingsChanged().
//
// Every state change is made in memory first and then written; a write that fails is kept and retried on each
// tick, and while one is waiting /healthz answers 503 state_write_failing (§3.2).
import { existsSync, mkdirSync, readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { appendAudit } from './audit.js';
import { DIR_MODE, adminStateDir, writeFileAtomic } from './store.js';
import { PROJECT_ID_RE, type ProjectRecord } from './projects.js';
import { CATCH_UP_LIMIT_MS, isActive, latestDue, scheduleOf, type ScheduleSettings } from './schedule.js';
import { finishedScheduledRunSince, type RunStatus, type RunTrigger, type ScanLauncher } from './launch.js';

export type SkipReason = 'already_running' | 'too_old' | 'start_failed';

export interface ScheduleState {
  /** A due time handed to the launcher's queue and not yet started. */
  pending: string | null;
  lastStarted: string | null;
  lastSkipped: { due: string; reason: SkipReason } | null;
}

export const EMPTY_STATE: Readonly<ScheduleState> = { pending: null, lastStarted: null, lastSkipped: null };
export const TICK_MS = 30_000;
export const DEFAULT_MAX_PARALLEL = 2;
/** §3.6: the timer counts as stalled when its last tick is older than this. */
export const STALL_AFTER_MS = 120_000;
/** A due time started later than this is a catch-up, not an on-time run (the service was down or the host slept). */
export const LATE_MS = 2 * TICK_MS;

export function schedulesDir(stateDir: string): string {
  return join(adminStateDir(stateDir), 'schedules');
}
export function scheduleStateFile(stateDir: string, id: string): string {
  return join(schedulesDir(stateDir), `${id}.json`);
}

function iso(ms: number): string {
  return new Date(ms).toISOString();
}

function parseSkip(v: unknown): ScheduleState['lastSkipped'] {
  if (!v || typeof v !== 'object') return null;
  const o = v as Record<string, unknown>;
  const reasons: readonly unknown[] = ['already_running', 'too_old', 'start_failed'];
  return typeof o.due === 'string' && reasons.includes(o.reason) ? { due: o.due, reason: o.reason as SkipReason } : null;
}

/** Reads a state file; a missing or unreadable one reads as empty. */
export function readScheduleState(stateDir: string, id: string): ScheduleState {
  try {
    const v = JSON.parse(readFileSync(scheduleStateFile(stateDir, id), 'utf8')) as Record<string, unknown>;
    return {
      pending: typeof v.pending === 'string' ? v.pending : null,
      lastStarted: typeof v.lastStarted === 'string' ? v.lastStarted : null,
      lastSkipped: parseSkip(v.lastSkipped),
    };
  } catch {
    return { ...EMPTY_STATE };
  }
}

export interface SchedulerOptions {
  stateDir: string;
  launcher: ScanLauncher;
  /** The project records (settings come from them, read again whenever they are needed). */
  projects: { list(): ProjectRecord[]; get(id: string): ProjectRecord | null };
  now?: () => number;
  tickMs?: number;
  maxParallel?: number;
  log?: (line: string) => void;
  /** Tests: replaces the file write of a state file (to make it fail). */
  writeState?: (path: string, data: string) => void;
}

interface QueueItem {
  id: string;
  due: number;
  settingsSince: string;
  trigger: RunTrigger;
}

export type SchedulerHealth = { ok: true; tickAgeSeconds: number } | { ok: false; reason: 'scheduler_stalled' | 'state_write_failing' };

export class Scheduler {
  private readonly o: Required<Omit<SchedulerOptions, 'writeState'>> & Pick<SchedulerOptions, 'writeState'>;
  private readonly states = new Map<string, ScheduleState>();
  /** State files whose last write failed: the memory copy is the truth and is written again on each tick. */
  private readonly dirty = new Set<string>();
  private queue: QueueItem[] = [];
  /** Projects with an item in the queue or in launcher.start(). */
  private readonly queued = new Set<string>();
  private readonly inFlight = new Set<string>();
  /** Projects whose scheduled run was started and has not been seen finished yet (they hold a parallel slot). */
  private readonly busy = new Set<string>();
  private timer: NodeJS.Timeout | null = null;
  private lastTickAt: number;
  private prevTickAt: number;
  private stopped = false;
  private pumping = false;
  private repump = false;
  private errors = 0;

  constructor(opts: SchedulerOptions) {
    this.o = {
      stateDir: opts.stateDir,
      launcher: opts.launcher,
      projects: opts.projects,
      now: opts.now ?? (() => Date.now()),
      tickMs: opts.tickMs ?? TICK_MS,
      maxParallel: Math.max(1, opts.maxParallel ?? DEFAULT_MAX_PARALLEL),
      log: opts.log ?? (() => undefined),
      ...(opts.writeState ? { writeState: opts.writeState } : {}),
    };
    this.lastTickAt = this.o.now();
    this.prevTickAt = this.lastTickAt;
  }

  // ---------------------------------------------------------------- life cycle

  /** Start-up (§3.2, after the G-12 clean-up): handles the pending due times of the previous start, then ticks. */
  start(): void {
    mkdirSync(schedulesDir(this.o.stateDir), { recursive: true, mode: DIR_MODE });
    this.recoverPending();
    this.lastTickAt = this.o.now();
    this.prevTickAt = this.lastTickAt;
    this.timer = setInterval(() => void this.tick(), this.o.tickMs);
    this.timer.unref();
    void this.pump();
  }

  stop(): void {
    this.stopped = true;
    if (this.timer) clearInterval(this.timer);
    this.timer = null;
  }

  health(): SchedulerHealth {
    const age = this.o.now() - this.lastTickAt;
    if (age > STALL_AFTER_MS) return { ok: false, reason: 'scheduler_stalled' };
    if (this.dirty.size > 0) return { ok: false, reason: 'state_write_failing' };
    return { ok: true, tickAgeSeconds: Math.max(0, Math.round(age / 1000)) };
  }

  /** Number of schedule errors since start (also logged). */
  get errorCount(): number {
    return this.errors;
  }

  /** The state of a project for the screen (memory copy, which is never older than the file). */
  stateOf(id: string): ScheduleState {
    return { ...this.state(id) };
  }

  // ---------------------------------------------------------------- state

  private state(id: string): ScheduleState {
    let s = this.states.get(id);
    if (!s) {
      s = readScheduleState(this.o.stateDir, id);
      this.states.set(id, s);
    }
    return s;
  }

  /** Changes the state in memory, then writes it; a failed write is kept for the next tick. */
  private update(id: string, patch: Partial<ScheduleState>): void {
    const next = { ...this.state(id), ...patch };
    this.states.set(id, next);
    this.dirty.add(id);
    this.flush(id);
  }

  private flush(id: string): boolean {
    try {
      mkdirSync(schedulesDir(this.o.stateDir), { recursive: true, mode: DIR_MODE });
      const write = this.o.writeState ?? writeFileAtomic;
      write(scheduleStateFile(this.o.stateDir, id), JSON.stringify(this.state(id), null, 2) + '\n');
      this.dirty.delete(id);
      return true;
    } catch (e) {
      this.dirty.add(id);
      this.o.log(`schedule state write failed for ${id}: ${(e as NodeJS.ErrnoException).code ?? 'error'}`);
      return false;
    }
  }

  private audit(id: string, event: 'schedule.skipped', reason: SkipReason): void {
    try {
      appendAudit(this.o.stateDir, 'scheduler', event, `${id} (${reason})`, this.o.now());
    } catch {
      /* an audit write that fails must not stop the schedule */
    }
  }

  private skip(id: string, due: number, reason: SkipReason): void {
    this.update(id, { lastSkipped: { due: iso(due), reason }, pending: null });
    this.audit(id, 'schedule.skipped', reason);
  }

  // ---------------------------------------------------------------- start-up

  private recoverPending(): void {
    const dir = schedulesDir(this.o.stateDir);
    if (!existsSync(dir)) return;
    const now = this.o.now();
    for (const name of readdirSync(dir)) {
      if (!name.endsWith('.json')) continue;
      const id = name.slice(0, -5);
      if (!PROJECT_ID_RE.test(id)) continue;
      try {
        const st = this.state(id);
        if (st.pending === null) continue;
        const due = Date.parse(st.pending);
        const p = this.o.projects.get(id);
        const s = p ? scheduleOf(p) : null;
        const done = Number.isNaN(due) ? null : finishedScheduledRunSince(this.o.stateDir, id, due);
        if (!s || !isActive(s) || Number.isNaN(due) || due <= Date.parse(s.since)) {
          this.update(id, { pending: null });
        } else if (done) {
          // S-1: the due time already led to a finished scan whose lastStarted write never landed; never run it twice.
          this.update(id, { lastStarted: iso(due), pending: null });
        } else if (now - due >= CATCH_UP_LIMIT_MS) {
          this.skip(id, due, 'too_old');
        } else {
          this.enqueue({ id, due, settingsSince: s.since, trigger: 'catch_up' });
        }
      } catch (e) {
        this.fail(id, e);
      }
    }
  }

  // ---------------------------------------------------------------- tick

  private fail(id: string, e: unknown): void {
    this.errors++;
    this.o.log(`schedule error for ${id}: ${e instanceof Error ? e.name : 'error'}`);
  }

  /** One pass over all schedules (§3.2 steps 1-3). Each schedule has its own try. */
  async tick(): Promise<void> {
    if (this.stopped) return;
    const now = this.o.now();
    for (const id of [...this.dirty]) this.flush(id);
    let records: ProjectRecord[] = [];
    try {
      records = this.o.projects.list();
    } catch (e) {
      this.fail('*', e);
    }
    for (const p of records) {
      try {
        this.tickOne(p, now);
      } catch (e) {
        this.fail(p.id, e);
      }
    }
    this.prevTickAt = now;
    this.lastTickAt = this.o.now();
    void this.pump();
  }

  private tickOne(p: ProjectRecord, now: number): void {
    const s = scheduleOf(p);
    if (!isActive(s)) return;
    const id = p.id;
    if (this.dirty.has(id)) return; // wait until the state is on disk (S-1)
    const st = this.state(id);
    if (st.pending !== null) {
      // A pending whose item is gone (its first write had failed, then went through): queue it now.
      if (!this.queued.has(id) && !this.inFlight.has(id)) {
        const due = Date.parse(st.pending);
        if (!Number.isNaN(due)) this.enqueue({ id, due, settingsSince: s.since, trigger: 'catch_up' });
      }
      return;
    }
    const due = latestDue(s, now);
    if (due === null) return;
    const seen = Math.max(
      Date.parse(s.since) || 0,
      st.lastStarted ? Date.parse(st.lastStarted) || 0 : 0,
      st.lastSkipped ? Date.parse(st.lastSkipped.due) || 0 : 0,
    );
    if (due <= seen) return;
    if (now - due >= CATCH_UP_LIMIT_MS) {
      this.skip(id, due, 'too_old');
      return;
    }
    this.update(id, { pending: iso(due) });
    if (this.dirty.has(id)) return; // the write failed: queued by the tick that flushes it
    this.enqueue({ id, due, settingsSince: s.since, trigger: due <= this.prevTickAt || now - due > LATE_MS ? 'catch_up' : 'schedule' });
  }

  private enqueue(item: QueueItem): void {
    if (this.queued.has(item.id)) return;
    this.queued.add(item.id);
    this.queue.push(item);
  }

  /**
   * The HTTP handler changed a project's settings (`since` is new). A pending due time whose item has not started
   * is cleared and its item dropped; an item already inside launcher.start() is left to its own re-check.
   */
  settingsChanged(id: string): void {
    if (this.inFlight.has(id)) return;
    if (this.queued.has(id)) {
      this.queue = this.queue.filter((q) => q.id !== id);
      this.queued.delete(id);
    }
    if (this.state(id).pending !== null) this.update(id, { pending: null });
  }

  // ---------------------------------------------------------------- queue

  private async refreshBusy(): Promise<void> {
    for (const id of [...this.busy]) {
      let st: RunStatus;
      try {
        st = await this.o.launcher.status(id);
      } catch {
        this.busy.delete(id);
        continue;
      }
      if (st.state !== 'queued' && st.state !== 'running') this.busy.delete(id);
    }
  }

  /** Starts queued items while a slot is free (SECPATROL_ADMIN_MAX_PARALLEL scheduled scans at a time). */
  private async pump(): Promise<void> {
    if (this.stopped) return;
    if (this.pumping) {
      this.repump = true; // asked again while a pass was running: that pass goes round once more
      return;
    }
    this.pumping = true;
    try {
      do {
        this.repump = false;
        await this.refreshBusy();
        while (!this.stopped && this.queue.length > 0 && this.busy.size + this.inFlight.size < this.o.maxParallel) {
          const item = this.queue.shift()!;
          this.queued.delete(item.id);
          this.inFlight.add(item.id);
          void this.run(item)
            .catch((e) => this.fail(item.id, e))
            .finally(() => {
              this.inFlight.delete(item.id);
              void this.pump();
            });
        }
      } while (this.repump && !this.stopped);
    } finally {
      this.pumping = false;
    }
  }

  /** The re-check right before the launcher is called, then the launcher's answer (§3.2 table). */
  private async run(item: QueueItem): Promise<void> {
    const { id, due } = item;
    const st = this.state(id);
    const p = this.o.projects.get(id);
    const s: ScheduleSettings | null = p ? scheduleOf(p) : null;
    const dueIso = iso(due);
    if (!s || !isActive(s) || s.since !== item.settingsSince || st.pending !== dueIso) {
      if (st.pending === dueIso) this.update(id, { pending: null });
      return;
    }
    if (this.o.now() - due >= CATCH_UP_LIMIT_MS) {
      this.skip(id, due, 'too_old');
      return;
    }
    let answer: Awaited<ReturnType<ScanLauncher['start']>>;
    try {
      answer = await this.o.launcher.start(id, { actor: 'scheduler', trigger: item.trigger });
    } catch (e) {
      this.fail(id, e);
      this.skip(id, due, 'start_failed');
      return;
    }
    if ('runId' in answer) {
      this.busy.add(id);
      this.update(id, { lastStarted: dueIso, pending: null });
      void this.o.launcher.settled?.(id)?.then(() => void this.pump());
      return;
    }
    if (answer.skipped === 'already_running') {
      this.skip(id, due, 'already_running');
      return;
    }
    // 'stopping': the service is shutting down. `pending` stays; the start-up catch-up handles it.
    this.stopped = true;
  }

  /** Tests: runs the queue to the end (every item answered). */
  async idle(): Promise<void> {
    for (let i = 0; i < 200 && (this.queue.length > 0 || this.inFlight.size > 0 || this.pumping); i++) {
      await new Promise((r) => setTimeout(r, 5));
    }
  }
}

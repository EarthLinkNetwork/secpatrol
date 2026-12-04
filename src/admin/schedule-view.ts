// What the API shows of a project's schedule and of its "not scanned recently" state
// (docs/specs/admin-schedule-and-external-store.md §3.4, §3.5, §3.6).
import { lastDoneRun } from './launch.js';
import type { ProjectRecord } from './projects.js';
import { isActive, nextDue, scheduleOf, staleness, type Staleness } from './schedule.js';
import type { SchedulerHealth, Scheduler } from './scheduler.js';

export interface ScheduleView {
  kind: string;
  time: string;
  weekday: number | null;
  tz: string;
  enabled: boolean;
  since: string;
  /** The next due time (ISO), or null for manual only, paused or a zone Intl no longer accepts. */
  nextRun: string | null;
  lastStarted: string | null;
  lastSkipped: { due: string; reason: string } | null;
}

export function scheduleView(p: ProjectRecord, scheduler: Scheduler | null, now: number): ScheduleView {
  const s = scheduleOf(p);
  let nextRun: string | null = null;
  if (isActive(s)) {
    try {
      const n = nextDue(s, now);
      nextRun = n === null ? null : new Date(n).toISOString();
    } catch {
      nextRun = null; // a zone that fails in Intl: shown without a next time, never an error page
    }
  }
  const st = scheduler?.stateOf(p.id) ?? null;
  return {
    kind: s.kind,
    time: s.time,
    weekday: s.weekday,
    tz: s.tz,
    enabled: s.enabled,
    since: s.since,
    nextRun,
    lastStarted: st?.lastStarted ?? null,
    lastSkipped: st?.lastSkipped ?? null,
  };
}

/** S-6: from the newest finished scan (`endedAt` of the newest `done` run) and nothing else. */
export function stalenessOf(stateDir: string, p: ProjectRecord, now: number): Staleness {
  const done = lastDoneRun(stateDir, p.id);
  const ended = done?.endedAt ? Date.parse(done.endedAt) : NaN;
  return staleness(scheduleOf(p), Number.isNaN(ended) ? null : ended, now);
}

/** The body of GET /healthz (§3.6). In view mode there is no scheduler: always 200. */
export function healthResponse(scheduler: Scheduler | null, mode: 'full' | 'view' = 'full'): { status: number; body: Record<string, unknown> } {
  if (mode === 'view') return { status: 200, body: { ok: true, mode: 'view' } };
  if (!scheduler) return { status: 200, body: { ok: true } };
  const h: SchedulerHealth = scheduler.health();
  if (h.ok) return { status: 200, body: { ok: true, schedulerTickAgeSeconds: h.tickAgeSeconds } };
  return { status: 503, body: { ok: false, reason: h.reason } };
}

// Schedules of UI projects (docs/specs/admin-schedule-and-external-store.md §3.1, §3.5): the settings model,
// their validation, the due-time computation (Intl only, no dependency) and the "not scanned recently" rule.
// Pure functions: no file access and no clock of their own, so every case is a unit test.

export const SCHEDULE_KINDS = ['manual', 'daily', 'weekly'] as const;
export type ScheduleKind = (typeof SCHEDULE_KINDS)[number];

export interface ScheduleSettings {
  kind: ScheduleKind;
  /** "HH:MM" in `tz`. */
  time: string;
  /** 0 (Sunday) - 6; only for `weekly`, else null. */
  weekday: number | null;
  /** An IANA zone name accepted by Intl.DateTimeFormat. */
  tz: string;
  enabled: boolean;
  /** ISO time of the last create / change / resume: only due times after it start (S-5). */
  since: string;
}

export const DEFAULT_TIME = '03:00';
export const DAY_MS = 24 * 60 * 60 * 1000;
/** S-5: a due time older than this is never started. */
export const CATCH_UP_LIMIT_MS = DAY_MS;
/** §3.5: the allowed age of the newest finished scan. */
export const STALE_DAILY_MS = 2 * DAY_MS;
export const STALE_WEEKLY_MS = 8 * DAY_MS;
export const STALE_EXTERNAL_MS = 2 * DAY_MS;

/** Projects made before schedules existed read as manual only; nothing starts on its own after an upgrade. */
export function scheduleOf(rec: { schedule?: ScheduleSettings | undefined; createdAt?: string }): ScheduleSettings {
  return rec.schedule ?? { kind: 'manual', time: DEFAULT_TIME, weekday: null, tz: 'UTC', enabled: true, since: rec.createdAt ?? new Date(0).toISOString() };
}

/** Is a schedule one the scheduler acts on (not manual, not paused)? */
export function isActive(s: ScheduleSettings): boolean {
  return s.kind !== 'manual' && s.enabled;
}

// ---------------------------------------------------------------- input

export type ScheduleField = 'kind' | 'time' | 'weekday' | 'tz' | 'enabled';

export interface ScheduleInput {
  kind: ScheduleKind;
  time: string;
  weekday: number | null;
  tz: string;
  enabled: boolean;
}

const TIME_RE = /^([01]\d|2[0-3]):([0-5]\d)$/;

/** True when Intl accepts the zone name. */
export function validTimeZone(tz: unknown): tz is string {
  if (typeof tz !== 'string' || tz.length === 0 || tz.length > 64) return false;
  try {
    new Intl.DateTimeFormat('en-US', { timeZone: tz });
    return true;
  } catch {
    return false;
  }
}

/**
 * Checks an untrusted schedule body (§3.4): `kind` one of three; `time` HH:MM 00:00-23:59; `weekday` an integer
 * 0-6, given only for weekly; `tz` accepted by Intl; `enabled` a boolean when given (default true).
 * For `manual` the other fields are optional and, when given, still checked.
 */
export function validateScheduleInput(raw: unknown): { ok: true; value: ScheduleInput } | { ok: false; fields: ScheduleField[] } {
  const o = raw && typeof raw === 'object' && !Array.isArray(raw) ? (raw as Record<string, unknown>) : null;
  if (o === null) return { ok: false, fields: ['kind'] };
  const bad: ScheduleField[] = [];
  const kind = (SCHEDULE_KINDS as readonly unknown[]).includes(o.kind) ? (o.kind as ScheduleKind) : null;
  if (kind === null) bad.push('kind');
  const manual = kind === 'manual';
  const present = (v: unknown): boolean => v !== undefined && v !== null;

  let time = DEFAULT_TIME;
  if (present(o.time) || (kind !== null && !manual)) {
    if (typeof o.time === 'string' && TIME_RE.test(o.time)) time = o.time;
    else bad.push('time');
  }
  let weekday: number | null = null;
  if (kind === 'weekly') {
    if (typeof o.weekday === 'number' && Number.isInteger(o.weekday) && o.weekday >= 0 && o.weekday <= 6) weekday = o.weekday;
    else bad.push('weekday');
  } else if (present(o.weekday)) bad.push('weekday');
  let tz = 'UTC';
  if (present(o.tz) || (kind !== null && !manual)) {
    if (validTimeZone(o.tz)) tz = o.tz;
    else bad.push('tz');
  }
  let enabled = true;
  if (present(o.enabled)) {
    if (typeof o.enabled === 'boolean') enabled = o.enabled;
    else bad.push('enabled');
  }
  if (bad.length > 0 || kind === null) return { ok: false, fields: bad };
  return { ok: true, value: { kind, time, weekday, tz, enabled } };
}

/** The same settings (everything but `since`)? A repeated PUT with nothing new must not move `since`. */
export function sameSchedule(a: ScheduleSettings, b: ScheduleInput): boolean {
  return a.kind === b.kind && a.time === b.time && a.weekday === b.weekday && a.tz === b.tz && a.enabled === b.enabled;
}

// ---------------------------------------------------------------- time

interface Wall {
  y: number;
  mo: number; // 1-12
  d: number;
  h: number;
  mi: number;
}

const formatters = new Map<string, Intl.DateTimeFormat>();
function formatter(tz: string): Intl.DateTimeFormat {
  let f = formatters.get(tz);
  if (!f) {
    // hourCycle h23: midnight is 00, not 24. A bad zone throws RangeError here (the caller isolates it).
    f = new Intl.DateTimeFormat('en-US', { timeZone: tz, hourCycle: 'h23', year: 'numeric', month: 'numeric', day: 'numeric', hour: 'numeric', minute: 'numeric' });
    formatters.set(tz, f);
  }
  return f;
}

/** The wall-clock reading of a UTC instant in a zone. */
export function wallClock(utcMs: number, tz: string): Wall {
  const p: Record<string, number> = {};
  for (const part of formatter(tz).formatToParts(new Date(utcMs))) {
    if (part.type !== 'literal') p[part.type] = Number(part.value);
  }
  return { y: p.year!, mo: p.month!, d: p.day!, h: p.hour!, mi: p.minute! };
}

/** Offset of the zone at an instant, in ms (local wall time read as UTC, minus the instant), to the minute. */
function offsetAt(utcMs: number, tz: string): number {
  const w = wallClock(utcMs, tz);
  return Date.UTC(w.y, w.mo - 1, w.d, w.h, w.mi) - Math.floor(utcMs / 60000) * 60000;
}

/**
 * S-4: the instant at which the wall clock of `tz` reads y-mo-d hh:mm. A time that exists twice gives the first
 * occurrence; a time inside a spring-forward gap gives the first minute after the gap.
 */
export function zonedInstant(y: number, mo: number, d: number, h: number, mi: number, tz: string): number {
  const wanted = Date.UTC(y, mo - 1, d, h, mi);
  const before = offsetAt(wanted - DAY_MS, tz);
  const after = offsetAt(wanted + DAY_MS, tz);
  const cands = new Set<number>([wanted - before, wanted - after]);
  const valid = [...cands].filter((u) => offsetAt(u, tz) === wanted - u).sort((a, b) => a - b);
  if (valid.length > 0) return valid[0]!;
  // Not a time of that day: a gap. The first minute after it is where the offset changes.
  let lo = wanted - DAY_MS - before; // offset `before` still applies
  let hi = wanted + DAY_MS - after; // offset `after` applies
  lo = Math.floor(lo / 60000) * 60000;
  hi = Math.ceil(hi / 60000) * 60000;
  while (hi - lo > 60000) {
    const mid = lo + Math.floor((hi - lo) / 120000) * 60000;
    if (offsetAt(mid, tz) === before) lo = mid;
    else hi = mid;
  }
  return hi;
}

function parseTime(time: string): { h: number; mi: number } {
  const m = TIME_RE.exec(time);
  if (!m) throw new RangeError('bad time');
  return { h: Number(m[1]), mi: Number(m[2]) };
}

function weekdayOf(y: number, mo: number, d: number): number {
  return new Date(Date.UTC(y, mo - 1, d)).getUTCDay();
}

/** The civil date `back` days before (negative: after) y-mo-d. */
function shiftDay(y: number, mo: number, d: number, back: number): { y: number; mo: number; d: number } {
  const t = new Date(Date.UTC(y, mo - 1, d - back));
  return { y: t.getUTCFullYear(), mo: t.getUTCMonth() + 1, d: t.getUTCDate() };
}

function dueOnDay(s: ScheduleSettings, day: { y: number; mo: number; d: number }): number | null {
  if (s.kind === 'weekly' && weekdayOf(day.y, day.mo, day.d) !== s.weekday) return null;
  const { h, mi } = parseTime(s.time);
  return zonedInstant(day.y, day.mo, day.d, h, mi, s.tz);
}

/** The latest due time `<= now`, or null for manual schedules. Throws RangeError for a zone Intl no longer accepts. */
export function latestDue(s: ScheduleSettings, now: number): number | null {
  if (s.kind === 'manual') return null;
  const w = wallClock(now, s.tz);
  // One day of margin for the zone's date, then 7 days back covers the weekly case.
  for (let back = 0; back <= 8; back++) {
    const due = dueOnDay(s, shiftDay(w.y, w.mo, w.d, back));
    if (due !== null && due <= now) return due;
  }
  return null;
}

/** The first due time `> now`, or null for manual schedules. */
export function nextDue(s: ScheduleSettings, now: number): number | null {
  if (s.kind === 'manual') return null;
  const w = wallClock(now, s.tz);
  for (let ahead = -1; ahead <= 8; ahead++) {
    const due = dueOnDay(s, shiftDay(w.y, w.mo, w.d, -ahead));
    if (due !== null && due > now) return due;
  }
  return null;
}

// ---------------------------------------------------------------- staleness (§3.5)

export type Staleness = { stale: false } | { stale: true; reason: 'old' | 'never'; lastScanned: string | null };

/** The allowed age of a UI project's newest finished scan, or null when it is never listed (manual only or paused). */
export function allowedAgeMs(s: ScheduleSettings): number | null {
  if (!isActive(s)) return null;
  return s.kind === 'weekly' ? STALE_WEEKLY_MS : STALE_DAILY_MS;
}

/**
 * S-6: "not scanned recently" from finished scans only. `lastScanned` is the time of the newest finished scan
 * (UI: `endedAt` of the newest `done` run; external: see §3.5), or null when there is none. A UI project with no
 * finished scan is "never scanned" once `now - since` exceeds the allowed age.
 */
export function staleness(s: ScheduleSettings, lastScanned: number | null, now: number): Staleness {
  const allowed = allowedAgeMs(s);
  if (allowed === null) return { stale: false };
  if (lastScanned !== null) {
    return now - lastScanned > allowed ? { stale: true, reason: 'old', lastScanned: new Date(lastScanned).toISOString() } : { stale: false };
  }
  const since = Date.parse(s.since);
  return Number.isNaN(since) || now - since > allowed ? { stale: true, reason: 'never', lastScanned: null } : { stale: false };
}

/** The age rule alone, for external projects (allowed age 2 days, no schedule). */
export function externalStaleness(lastScanned: number | null, now: number): Staleness {
  if (lastScanned === null) return { stale: true, reason: 'never', lastScanned: null };
  return now - lastScanned > STALE_EXTERNAL_MS ? { stale: true, reason: 'old', lastScanned: new Date(lastScanned).toISOString() } : { stale: false };
}

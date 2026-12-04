// tier: A — docs/specs/admin-schedule-and-external-store.md §3.1 (settings), §3.4 (input checks), §3.5
// (staleness), S-4 (due times across zones and summer time), S-6 (one staleness rule).
import { describe, expect, it } from 'vitest';
import {
  DAY_MS,
  externalStaleness,
  latestDue,
  nextDue,
  scheduleOf,
  staleness,
  validTimeZone,
  validateScheduleInput,
  zonedInstant,
  type ScheduleSettings,
} from '../../src/admin/schedule.js';

const Z = (s: string): number => Date.parse(s);
const daily = (time: string, tz: string, since = '2026-01-01T00:00:00Z'): ScheduleSettings => ({ kind: 'daily', time, weekday: null, tz, enabled: true, since });
const weekly = (weekday: number, time: string, tz: string): ScheduleSettings => ({ kind: 'weekly', time, weekday, tz, enabled: true, since: '2026-01-01T00:00:00Z' });
const iso = (n: number | null): string | null => (n === null ? null : new Date(n).toISOString());

describe('zonedInstant (S-4)', () => {
  it('a daily 03:00 stays 03:00 local across the spring change (New York, 2026-03-08)', () => {
    expect(iso(zonedInstant(2026, 3, 7, 3, 0, 'America/New_York'))).toBe('2026-03-07T08:00:00.000Z'); // EST, UTC-5
    expect(iso(zonedInstant(2026, 3, 8, 3, 0, 'America/New_York'))).toBe('2026-03-08T07:00:00.000Z'); // EDT, UTC-4
    expect(iso(zonedInstant(2026, 3, 9, 3, 0, 'America/New_York'))).toBe('2026-03-09T07:00:00.000Z');
  });

  it('a local time that does not exist runs at the first minute after the gap', () => {
    expect(iso(zonedInstant(2026, 3, 8, 2, 30, 'America/New_York'))).toBe('2026-03-08T07:00:00.000Z'); // 03:00 EDT
    expect(iso(zonedInstant(2026, 3, 29, 2, 30, 'Europe/Berlin'))).toBe('2026-03-29T01:00:00.000Z'); // 03:00 CEST
    expect(iso(zonedInstant(2026, 10, 4, 2, 15, 'Australia/Sydney'))).toBe('2026-10-03T16:00:00.000Z'); // 03:00 AEDT
  });

  it('a local time that exists twice runs at the first occurrence (autumn change)', () => {
    expect(iso(zonedInstant(2026, 11, 1, 1, 30, 'America/New_York'))).toBe('2026-11-01T05:30:00.000Z'); // EDT, not EST (06:30Z)
    expect(iso(zonedInstant(2026, 10, 25, 2, 30, 'Europe/Berlin'))).toBe('2026-10-25T00:30:00.000Z'); // CEST, not CET (01:30Z)
  });

  it('works for zones without summer time and with half-hour offsets', () => {
    expect(iso(zonedInstant(2026, 12, 4, 3, 0, 'Asia/Tokyo'))).toBe('2026-12-03T18:00:00.000Z');
    expect(iso(zonedInstant(2026, 12, 4, 3, 0, 'Asia/Kolkata'))).toBe('2026-12-03T21:30:00.000Z');
    expect(iso(zonedInstant(2026, 12, 4, 0, 0, 'UTC'))).toBe('2026-12-04T00:00:00.000Z');
  });
});

describe('latestDue / nextDue', () => {
  it('daily: the latest due time at or before now, the next one after it', () => {
    const s = daily('03:00', 'UTC');
    expect(iso(latestDue(s, Z('2026-12-04T12:00:00Z')))).toBe('2026-12-04T03:00:00.000Z');
    expect(iso(latestDue(s, Z('2026-12-04T02:59:00Z')))).toBe('2026-12-03T03:00:00.000Z');
    expect(iso(latestDue(s, Z('2026-12-04T03:00:00Z')))).toBe('2026-12-04T03:00:00.000Z');
    expect(iso(nextDue(s, Z('2026-12-04T12:00:00Z')))).toBe('2026-12-05T03:00:00.000Z');
    expect(iso(nextDue(s, Z('2026-12-04T03:00:00Z')))).toBe('2026-12-05T03:00:00.000Z');
    expect(iso(nextDue(s, Z('2026-12-04T02:00:00Z')))).toBe('2026-12-04T03:00:00.000Z');
  });

  it('daily in a zone whose date differs from UTC', () => {
    const s = daily('03:00', 'Asia/Tokyo'); // 18:00Z the day before
    expect(iso(latestDue(s, Z('2026-12-04T12:00:00Z')))).toBe('2026-12-03T18:00:00.000Z');
    expect(iso(nextDue(s, Z('2026-12-04T12:00:00Z')))).toBe('2026-12-04T18:00:00.000Z');
  });

  it('weekly: the latest and next chosen weekday (2026-12-04 is a Friday)', () => {
    const mon = weekly(1, '09:00', 'UTC');
    expect(iso(latestDue(mon, Z('2026-12-04T12:00:00Z')))).toBe('2026-11-30T09:00:00.000Z');
    expect(iso(nextDue(mon, Z('2026-12-04T12:00:00Z')))).toBe('2026-12-07T09:00:00.000Z');
    const fri = weekly(5, '09:00', 'UTC');
    expect(iso(latestDue(fri, Z('2026-12-04T12:00:00Z')))).toBe('2026-12-04T09:00:00.000Z');
    expect(iso(latestDue(fri, Z('2026-12-04T08:00:00Z')))).toBe('2026-11-27T09:00:00.000Z');
    expect(iso(nextDue(fri, Z('2026-12-04T12:00:00Z')))).toBe('2026-12-11T09:00:00.000Z');
    const sun = weekly(0, '00:00', 'UTC');
    expect(iso(latestDue(sun, Z('2026-12-04T12:00:00Z')))).toBe('2026-11-29T00:00:00.000Z');
  });

  it('a daily schedule across the autumn change keeps the local time', () => {
    const s = daily('03:00', 'Europe/Berlin');
    expect(iso(latestDue(s, Z('2026-10-25T12:00:00Z')))).toBe('2026-10-25T02:00:00.000Z'); // CET after the change
    expect(iso(latestDue(s, Z('2026-10-24T12:00:00Z')))).toBe('2026-10-24T01:00:00.000Z'); // CEST before it
  });

  it('manual schedules have no due time', () => {
    const m: ScheduleSettings = { kind: 'manual', time: '03:00', weekday: null, tz: 'UTC', enabled: true, since: '2026-01-01T00:00:00Z' };
    expect(latestDue(m, Date.now())).toBeNull();
    expect(nextDue(m, Date.now())).toBeNull();
  });

  it('a zone Intl does not accept throws (the scheduler isolates it per schedule)', () => {
    expect(() => latestDue(daily('03:00', 'Mars/Olympus'), Date.now())).toThrow();
  });
});

describe('validateScheduleInput (§3.4)', () => {
  const ok = { kind: 'daily', time: '03:00', tz: 'Asia/Tokyo' };
  it('accepts daily, weekly and manual', () => {
    expect(validateScheduleInput(ok)).toEqual({ ok: true, value: { kind: 'daily', time: '03:00', weekday: null, tz: 'Asia/Tokyo', enabled: true } });
    expect(validateScheduleInput({ kind: 'weekly', time: '23:59', weekday: 6, tz: 'UTC', enabled: false })).toEqual({
      ok: true,
      value: { kind: 'weekly', time: '23:59', weekday: 6, tz: 'UTC', enabled: false },
    });
    expect(validateScheduleInput({ kind: 'manual' }).ok).toBe(true);
  });

  it.each([
    ['kind', { ...ok, kind: 'hourly' }],
    ['kind', { ...ok, kind: undefined }],
    ['time', { ...ok, time: '24:00' }],
    ['time', { ...ok, time: '3:00' }],
    ['time', { ...ok, time: '03:60' }],
    ['time', { ...ok, time: undefined }],
    ['tz', { ...ok, tz: 'Mars/Olympus' }],
    ['tz', { ...ok, tz: '' }],
    ['tz', { ...ok, tz: undefined }],
    ['weekday', { ...ok, weekday: 1 }], // only for weekly
    ['weekday', { kind: 'weekly', time: '03:00', tz: 'UTC' }],
    ['weekday', { kind: 'weekly', time: '03:00', tz: 'UTC', weekday: 7 }],
    ['weekday', { kind: 'weekly', time: '03:00', tz: 'UTC', weekday: -1 }],
    ['weekday', { kind: 'weekly', time: '03:00', tz: 'UTC', weekday: 1.5 }],
    ['weekday', { kind: 'weekly', time: '03:00', tz: 'UTC', weekday: '1' }],
    ['enabled', { ...ok, enabled: 'yes' }],
  ])('refuses a bad %s', (field, body) => {
    const r = validateScheduleInput(body);
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.fields).toContain(field);
  });

  it('refuses a body that is not an object', () => {
    expect(validateScheduleInput(null).ok).toBe(false);
    expect(validateScheduleInput([]).ok).toBe(false);
    expect(validateScheduleInput('daily').ok).toBe(false);
  });

  it('validTimeZone follows Intl', () => {
    expect(validTimeZone('Europe/Paris')).toBe(true);
    expect(validTimeZone('Nope/Zone')).toBe(false);
    expect(validTimeZone(5)).toBe(false);
  });
});

describe('scheduleOf', () => {
  it('a record made before schedules reads as manual only', () => {
    expect(scheduleOf({ createdAt: '2026-01-01T00:00:00Z' }).kind).toBe('manual');
  });
});

describe('staleness (§3.5, S-6)', () => {
  const now = Z('2026-12-10T12:00:00Z');
  const since = '2026-11-01T00:00:00Z';
  const d = daily('03:00', 'UTC', since);
  const w = weekly(1, '03:00', 'UTC');

  it('daily: listed after 2 days, not before', () => {
    expect(staleness(d, now - 2 * DAY_MS + 1000, now)).toEqual({ stale: false });
    const r = staleness(d, now - 2 * DAY_MS - 1000, now);
    expect(r).toMatchObject({ stale: true, reason: 'old' });
  });

  it('weekly: listed after 8 days, not before', () => {
    expect(staleness(w, now - 7 * DAY_MS, now)).toEqual({ stale: false });
    expect(staleness(w, now - 8 * DAY_MS - 1000, now)).toMatchObject({ stale: true, reason: 'old' });
  });

  it('manual only and paused schedules are never listed', () => {
    const manual: ScheduleSettings = { ...d, kind: 'manual' };
    expect(staleness(manual, now - 400 * DAY_MS, now)).toEqual({ stale: false });
    expect(staleness(manual, null, now)).toEqual({ stale: false });
    expect(staleness({ ...d, enabled: false }, now - 400 * DAY_MS, now)).toEqual({ stale: false });
  });

  it('no finished scan: "never scanned" once now - since exceeds the allowed age', () => {
    expect(staleness({ ...d, since: new Date(now - DAY_MS).toISOString() }, null, now)).toEqual({ stale: false });
    expect(staleness(d, null, now)).toEqual({ stale: true, reason: 'never', lastScanned: null });
    expect(staleness({ ...w, since: new Date(now - 7 * DAY_MS).toISOString() }, null, now)).toEqual({ stale: false });
    expect(staleness({ ...w, since: new Date(now - 9 * DAY_MS).toISOString() }, null, now).stale).toBe(true);
  });

  it('external projects: 2 days, and never scanned is listed', () => {
    expect(externalStaleness(now - DAY_MS, now)).toEqual({ stale: false });
    expect(externalStaleness(now - 3 * DAY_MS, now)).toMatchObject({ stale: true, reason: 'old' });
    expect(externalStaleness(null, now)).toEqual({ stale: true, reason: 'never', lastScanned: null });
  });
});

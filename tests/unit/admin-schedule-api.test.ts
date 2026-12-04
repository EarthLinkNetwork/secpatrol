// tier: A — docs/specs/admin-schedule-and-external-store.md §3.4 (GET/PUT /api/projects/:id/schedule, create with a
// schedule), §3.5 (staleness in the API), §3.6 (/healthz), S-3 (a scheduled run without any click).
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { request } from 'node:http';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { startAdmin, type StartedAdmin } from '../../src/admin/server.js';
import type { ScryptParams } from '../../src/admin/auth.js';
import type { RunStatus, ScanLauncher, StartOptions, StartResult } from '../../src/admin/launch.js';
import { newRunId, runRecordFile } from '../../src/admin/launch.js';
import { projectFiles } from '../../src/admin/projects.js';
import { auditFile } from '../../src/admin/audit.js';
import type { Scheduler } from '../../src/admin/scheduler.js';

const FAST: ScryptParams = { N: 1024, r: 8, p: 1, keylen: 64, maxmem: 32 * 1024 * 1024 };
const Z = (s: string): number => Date.parse(s);

interface Res {
  status: number;
  json: Record<string, unknown>;
  cookies: string[];
}

function call(port: number, method: string, path: string, opts: { headers?: Record<string, string>; body?: unknown } = {}): Promise<Res> {
  return new Promise((done, fail) => {
    const payload = opts.body === undefined ? undefined : JSON.stringify(opts.body);
    const headers: Record<string, string> = { ...(opts.headers ?? {}) };
    if (payload !== undefined) {
      headers['Content-Type'] = 'application/json';
      headers['Content-Length'] = String(Buffer.byteLength(payload));
    }
    const req = request({ host: '127.0.0.1', port, path, method, headers }, (res) => {
      let body = '';
      res.setEncoding('utf8');
      res.on('data', (c: string) => (body += c));
      res.on('end', () => {
        let json: Record<string, unknown> = {};
        try {
          json = JSON.parse(body) as Record<string, unknown>;
        } catch {
          /* not JSON */
        }
        const sc = res.headers['set-cookie'];
        done({ status: res.statusCode ?? 0, json, cookies: Array.isArray(sc) ? sc : sc ? [sc] : [] });
      });
    });
    req.on('error', fail);
    if (payload !== undefined) req.write(payload);
    req.end();
  });
}

function cookieValue(cookies: string[], name: string): string | undefined {
  for (const c of cookies) {
    const m = new RegExp(`^${name}=([^;]*)`).exec(c);
    if (m) return m[1];
  }
  return undefined;
}

class StubLauncher implements ScanLauncher {
  starts: Array<{ id: string; opts: StartOptions | undefined }> = [];
  async start(id: string, opts?: StartOptions): Promise<StartResult> {
    this.starts.push({ id, opts });
    return { runId: `r${this.starts.length}` };
  }
  async status(): Promise<RunStatus> {
    return { state: 'idle' };
  }
}

let base: string;
let stateDir: string;
let scanRoot: string;
let admin: StartedAdmin;
let lines: string[];
let origin: string;
let sid: string;
let csrf: string;
let clock: number;
let launcher: StubLauncher;

async function start(tickMs = 1e9): Promise<void> {
  lines = [];
  launcher = new StubLauncher();
  admin = await startAdmin({
    host: '127.0.0.1',
    port: 0,
    stateDir,
    cliConfigPath: join(base, 'none.yaml'),
    log: (l) => lines.push(l),
    scryptParams: FAST,
    scanRoot,
    outRoot: join(base, 'out'),
    launcher,
    now: () => clock,
    scheduler: { tickMs },
  });
  origin = `http://localhost:${admin.port}`;
  const pre = await call(admin.port, 'GET', '/api/setup');
  const c = pre.json.csrf as string;
  const token = lines.map((l) => /SETUP-[A-Z0-9]{4}-[A-Z0-9]{4}/.exec(l)?.[0]).find(Boolean)!;
  const r = await call(admin.port, 'POST', '/api/setup', {
    headers: { Origin: origin, 'X-CSRF-Token': c, Cookie: `sp_csrf=${c}` },
    body: { token, name: 'Alex', email: 'admin@example.com', password: 'correct horse battery' },
  });
  expect(r.status).toBe(201);
  sid = cookieValue(r.cookies, 'sp_session')!;
  const s = await call(admin.port, 'GET', '/api/session', { headers: { Cookie: `sp_session=${sid}` } });
  csrf = s.json.csrf as string;
}

function api(method: string, path: string, body?: unknown, opts: { csrf?: boolean; session?: boolean } = {}): Promise<Res> {
  const headers: Record<string, string> = {};
  if (opts.session !== false) headers.Cookie = `sp_session=${sid}`;
  if (method !== 'GET') {
    headers.Origin = origin;
    if (opts.csrf !== false) headers['X-CSRF-Token'] = csrf;
  }
  return call(admin.port, method, path, { headers, ...(body === undefined ? {} : { body }) });
}

const DAILY = { kind: 'daily', time: '03:00', tz: 'UTC' };
const project = (id: string, extra: Record<string, unknown> = {}) => ({
  id,
  description: '',
  source: { kind: 'path', path: 'shop' },
  components: [{ name: 'web', path: 'web', languages: ['javascript'] }],
  scope: ['leaks'],
  ...extra,
});

beforeEach(async () => {
  base = mkdtempSync(join(tmpdir(), 'secpatrol-schedapi-'));
  stateDir = join(base, 'state');
  scanRoot = join(base, 'target');
  mkdirSync(join(scanRoot, 'shop', 'web'), { recursive: true });
  writeFileSync(join(scanRoot, 'shop', 'web', 'index.ts'), '');
  mkdirSync(join(scanRoot, 'shop', '.git'));
  clock = Z('2026-12-04T02:00:00Z');
  await start();
});
afterEach(async () => {
  await admin.close();
  rmSync(base, { recursive: true, force: true });
});

describe('create with a schedule', () => {
  it('stores the wizard\'s schedule with since = now, and shows the next run', async () => {
    const r = await api('POST', '/api/projects', project('shop', { schedule: DAILY }));
    expect(r.status).toBe(201);
    const g = await api('GET', '/api/projects/shop');
    expect(g.json.schedule).toMatchObject({ kind: 'daily', time: '03:00', tz: 'UTC', enabled: true, since: '2026-12-04T02:00:00.000Z', nextRun: '2026-12-04T03:00:00.000Z', lastStarted: null, lastSkipped: null });
  });

  it('without a schedule the project is manual only and nothing starts on its own', async () => {
    await api('POST', '/api/projects', project('shop'));
    const g = await api('GET', '/api/projects/shop');
    expect(g.json.schedule).toMatchObject({ kind: 'manual', enabled: true, nextRun: null });
    expect(g.json.staleness).toEqual({ stale: false });
  });

  it('a bad schedule answers 400 invalid_schedule and creates nothing', async () => {
    const r = await api('POST', '/api/projects', project('shop', { schedule: { kind: 'daily', time: '25:00', tz: 'UTC' } }));
    expect(r.status).toBe(400);
    expect(r.json).toEqual({ error: 'invalid_schedule', fields: ['time'] });
    expect((await api('GET', '/api/projects/shop')).status).toBe(404);
  });
});

describe('PUT /api/projects/:id/schedule', () => {
  beforeEach(async () => {
    expect((await api('POST', '/api/projects', project('shop', { schedule: DAILY }))).status).toBe(201);
  });

  it('changes the schedule, moves `since`, and audits schedule.changed / paused / resumed', async () => {
    clock = Z('2026-12-04T05:00:00Z');
    const r = await api('PUT', '/api/projects/shop/schedule', { kind: 'weekly', weekday: 1, time: '09:30', tz: 'Asia/Tokyo' });
    expect(r.status).toBe(200);
    expect((r.json.schedule as Record<string, unknown>)).toMatchObject({ kind: 'weekly', weekday: 1, time: '09:30', tz: 'Asia/Tokyo', since: '2026-12-04T05:00:00.000Z' });
    expect((r.json.schedule as Record<string, unknown>).nextRun).toBe('2026-12-07T00:30:00.000Z');
    clock += 1000;
    await api('PUT', '/api/projects/shop/schedule', { kind: 'weekly', weekday: 1, time: '09:30', tz: 'Asia/Tokyo', enabled: false });
    clock += 1000;
    const res = await api('PUT', '/api/projects/shop/schedule', { kind: 'weekly', weekday: 1, time: '09:30', tz: 'Asia/Tokyo', enabled: true });
    expect((res.json.schedule as Record<string, unknown>).nextRun).not.toBeNull();
    const events = readFileSync(auditFile(stateDir), 'utf8').trim().split('\n').map((l) => (JSON.parse(l) as { event: string }).event).filter((e) => e.startsWith('schedule.'));
    expect(events).toEqual(['schedule.changed', 'schedule.paused', 'schedule.resumed']);
  });

  it('a paused schedule has no next run; switching to manual only is accepted', async () => {
    const p = await api('PUT', '/api/projects/shop/schedule', { ...DAILY, enabled: false });
    expect((p.json.schedule as Record<string, unknown>)).toMatchObject({ enabled: false, nextRun: null });
    const m = await api('PUT', '/api/projects/shop/schedule', { kind: 'manual' });
    expect(m.status).toBe(200);
    expect((m.json.schedule as Record<string, unknown>)).toMatchObject({ kind: 'manual', nextRun: null });
  });

  it('an identical PUT changes nothing and writes no audit line', async () => {
    const before = readFileSync(auditFile(stateDir), 'utf8');
    const r = await api('PUT', '/api/projects/shop/schedule', DAILY);
    expect(r.status).toBe(200);
    expect(readFileSync(auditFile(stateDir), 'utf8')).toBe(before);
  });

  it.each([
    ['kind', { ...DAILY, kind: 'monthly' }],
    ['time', { ...DAILY, time: '24:00' }],
    ['time', { ...DAILY, time: 'noon' }],
    ['weekday', { ...DAILY, weekday: 3 }],
    ['weekday', { kind: 'weekly', time: '03:00', tz: 'UTC', weekday: 9 }],
    ['tz', { ...DAILY, tz: 'Not/AZone' }],
  ])('a bad %s answers 400 invalid_schedule and keeps the schedule', async (field, body) => {
    const r = await api('PUT', '/api/projects/shop/schedule', body);
    expect(r.status).toBe(400);
    expect(r.json.error).toBe('invalid_schedule');
    expect(r.json.fields).toContain(field);
    const g = await api('GET', '/api/projects/shop/schedule');
    expect(g.json.schedule).toMatchObject({ kind: 'daily', time: '03:00', tz: 'UTC' });
  });

  it('needs a session and the CSRF token, and an unknown project is 404', async () => {
    expect((await api('PUT', '/api/projects/shop/schedule', DAILY, { session: false, csrf: false })).status).toBe(401);
    expect((await api('PUT', '/api/projects/shop/schedule', DAILY, { csrf: false })).status).toBe(403);
    expect((await api('GET', '/api/projects/shop/schedule', undefined, { session: false })).status).toBe(401);
    expect((await api('PUT', '/api/projects/nope-x/schedule', DAILY)).status).toBe(404);
    expect((await api('GET', '/api/projects/nope-x/schedule')).status).toBe(404);
  });
});

describe('a scheduled run needs no click (S-3)', () => {
  it('a daily schedule one minute ahead starts a run with trigger "schedule" on the timer alone', async () => {
    await admin.close();
    clock = Z('2026-12-04T02:59:00Z');
    rmSync(join(stateDir), { recursive: true, force: true });
    await start(20); // a short tick: the real timer runs, the clock is fake
    expect((await api('POST', '/api/projects', project('shop', { schedule: DAILY }))).status).toBe(201);
    await new Promise((r) => setTimeout(r, 120));
    expect(launcher.starts).toHaveLength(0); // before the due time nothing starts
    clock = Z('2026-12-04T03:00:05Z');
    for (let i = 0; i < 100 && launcher.starts.length === 0; i++) await new Promise((r) => setTimeout(r, 20));
    expect(launcher.starts).toEqual([{ id: 'shop', opts: { actor: 'scheduler', trigger: 'schedule' } }]);
    const g = await api('GET', '/api/projects/shop');
    expect((g.json.schedule as Record<string, unknown>).lastStarted).toBe('2026-12-04T03:00:00.000Z');
  });
});

describe('staleness in the API (§3.5)', () => {
  const finished = (id: string, endedAt: string, state: 'done' | 'failed'): void => {
    const runId = newRunId(Date.parse(endedAt) - 1000);
    mkdirSync(join(stateDir, 'admin', 'runs', id), { recursive: true });
    writeFileSync(runRecordFile(stateDir, id, runId), JSON.stringify({ runId, state, reason: 'ok', startedAt: endedAt, endedAt }));
  };

  /** Moves `since` back (the session lives only 12 h, so the fake clock stays put). */
  const setSince = (since: string): void => {
    const f = projectFiles(stateDir, 'shop').json;
    const rec = JSON.parse(readFileSync(f, 'utf8')) as { schedule: { since: string } };
    rec.schedule.since = since;
    writeFileSync(f, JSON.stringify(rec));
  };

  beforeEach(async () => {
    expect((await api('POST', '/api/projects', project('shop', { schedule: DAILY }))).status).toBe(201);
  });

  it('a daily project with no finished scan is "never scanned" once `since` is more than 2 days old', async () => {
    expect((await api('GET', '/api/projects/shop')).json.staleness).toEqual({ stale: false }); // created just now
    setSince('2026-12-01T00:00:00.000Z');
    expect((await api('GET', '/api/projects/shop')).json.staleness).toEqual({ stale: true, reason: 'never', lastScanned: null });
  });

  it('is computed from the newest finished scan only: done counts, failed does not', async () => {
    setSince('2026-11-01T00:00:00.000Z');
    finished('shop', '2026-12-03T03:05:00Z', 'done'); // 23 h ago: fine
    finished('shop', '2026-12-04T01:00:00Z', 'failed'); // newer, but nothing finished
    expect((await api('GET', '/api/projects/shop')).json.staleness).toEqual({ stale: false });
  });

  it('a done run older than 2 days lists the project as "old", with the time of that scan', async () => {
    setSince('2026-11-01T00:00:00.000Z');
    finished('shop', '2026-11-30T03:05:00Z', 'done');
    finished('shop', '2026-12-04T01:00:00Z', 'failed');
    const s = (await api('GET', '/api/projects/shop')).json.staleness as Record<string, unknown>;
    expect(s).toEqual({ stale: true, reason: 'old', lastScanned: '2026-11-30T03:05:00.000Z' });
  });

  it('the list carries schedule and staleness for each project', async () => {
    setSince('2026-11-01T00:00:00.000Z');
    const l = await api('GET', '/api/projects');
    const p = (l.json.projects as Array<Record<string, unknown>>)[0]!;
    expect(p.schedule).toMatchObject({ kind: 'daily' });
    expect(p.staleness).toMatchObject({ stale: true });
  });

  it('a project record of before schedules is manual and never listed', async () => {
    const f = projectFiles(stateDir, 'shop').json;
    const rec = JSON.parse(readFileSync(f, 'utf8')) as Record<string, unknown>;
    delete rec.schedule;
    writeFileSync(f, JSON.stringify(rec));
    const g = await api('GET', '/api/projects/shop');
    expect(g.json.schedule).toMatchObject({ kind: 'manual' });
    expect(g.json.staleness).toEqual({ stale: false });
  });
});

describe('/healthz (§3.6)', () => {
  it('answers JSON 200 with the tick age', async () => {
    const r = await call(admin.port, 'GET', '/healthz');
    expect(r.status).toBe(200);
    expect(r.json).toEqual({ ok: true, schedulerTickAgeSeconds: expect.any(Number) });
  });

  it('answers 503 scheduler_stalled when the last tick is older than 120 s', async () => {
    clock += 121_000;
    const r = await call(admin.port, 'GET', '/healthz');
    expect(r.status).toBe(503);
    expect(r.json).toEqual({ ok: false, reason: 'scheduler_stalled' });
  });

  it('answers 503 state_write_failing while a state write is waiting', async () => {
    const s = admin.app.scheduler as Scheduler;
    const real = s.health.bind(s);
    s.health = () => ({ ok: false, reason: 'state_write_failing' });
    const r = await call(admin.port, 'GET', '/healthz');
    expect(r.status).toBe(503);
    expect(r.json).toEqual({ ok: false, reason: 'state_write_failing' });
    s.health = real;
  });

  it('carries no project data', async () => {
    await api('POST', '/api/projects', project('shop', { schedule: DAILY }));
    const r = await call(admin.port, 'GET', '/healthz');
    expect(JSON.stringify(r.json)).not.toContain('shop');
  });
});

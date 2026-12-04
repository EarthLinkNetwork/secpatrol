// Part R of docs/specs/admin-schedule-and-external-store.md (§5, S-9, §7 "Part R"): view mode, the allowed hosts,
// the start-up refusal (one function), and the trusted proxy for the rate-limit key.
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { request } from 'node:http';
import { existsSync, mkdirSync, mkdtempSync, rmSync } from 'node:fs';
import { ProjectStore } from '../../src/admin/projects.js';
import { ensureAdminStateDir, writeFileAtomic } from '../../src/admin/store.js';
import { scheduleStateFile } from '../../src/admin/scheduler.js';
import type { ScanLauncher } from '../../src/admin/launch.js';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { startAdmin, isAllowedHost, isAllowedOrigin, resolveRemoteConfig, type StartedAdmin } from '../../src/admin/server.js';
import {
  ViewOnlyLauncher,
  clientAddress,
  normalizeAddress,
  parseAdminMode,
  parseAllowedHosts,
  parseTrustedProxy,
  remoteAccessError,
  VIEW_MODE_BLOCKED,
} from '../../src/admin/mode.js';
import type { ScryptParams } from '../../src/admin/auth.js';

const FAST: ScryptParams = { N: 1024, r: 8, p: 1, keylen: 64, maxmem: 32 * 1024 * 1024 };

interface Res {
  status: number;
  json: Record<string, unknown>;
  body: string;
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
        done({ status: res.statusCode ?? 0, json, body, cookies: Array.isArray(sc) ? sc : sc ? [sc] : [] });
      });
    });
    req.on('error', fail);
    if (payload !== undefined) req.write(payload);
    req.end();
  });
}

describe('the pure pieces', () => {
  it('parseAdminMode: empty and full are full; view is view; anything else is refused', () => {
    expect(parseAdminMode(undefined)).toBe('full');
    expect(parseAdminMode('')).toBe('full');
    expect(parseAdminMode('full')).toBe('full');
    expect(parseAdminMode('VIEW')).toBe('view');
    expect(parseAdminMode('readonly')).toBeNull();
  });

  it('parseAllowedHosts: plain names only', () => {
    expect(parseAllowedHosts(undefined)).toEqual([]);
    expect(parseAllowedHosts('')).toEqual([]);
    expect(parseAllowedHosts('Admin.Example.com, team.example.com,admin.example.com')).toEqual(['admin.example.com', 'team.example.com']);
    for (const bad of ['admin.example.com:8443', '*.example.com', 'https://admin.example.com', 'a/b', 'a b', 'admin.example.com,', '-x.example.com', 'a..b']) {
      expect(parseAllowedHosts(bad), bad).toBeNull();
    }
  });

  it('remoteAccessError is the one decision: it needs SECURE_COOKIE=1 and (until option A) MODE=view', () => {
    const hosts = ['admin.example.com'];
    expect(remoteAccessError({ mode: 'full', allowedHosts: [], secureCookie: false })).toBeNull();
    expect(remoteAccessError({ mode: 'view', allowedHosts: hosts, secureCookie: true })).toBeNull();
    expect(remoteAccessError({ mode: 'view', allowedHosts: hosts, secureCookie: false })).toMatch(/SECURE_COOKIE=1/);
    expect(remoteAccessError({ mode: 'full', allowedHosts: hosts, secureCookie: true })).toMatch(/MODE=view/);
    const both = remoteAccessError({ mode: 'full', allowedHosts: hosts, secureCookie: false })!;
    expect(both).toMatch(/SECURE_COOKIE=1/);
    expect(both).toMatch(/MODE=view/);
  });

  it('the Host and Origin checks accept an added host, with or without a port, and nothing else', () => {
    const extra = ['admin.example.com'];
    expect(isAllowedHost('admin.example.com', extra)).toBe(true);
    expect(isAllowedHost('Admin.Example.com:8443', extra)).toBe(true);
    expect(isAllowedHost('evil.example.com', extra)).toBe(false);
    expect(isAllowedHost('admin.example.com.evil.net', extra)).toBe(false);
    expect(isAllowedHost('admin.example.com', [])).toBe(false);
    expect(isAllowedHost('localhost:8787', extra)).toBe(true);
    expect(isAllowedOrigin({ origin: 'https://admin.example.com' }, extra)).toBe(true);
    expect(isAllowedOrigin({ origin: 'https://evil.example.com' }, extra)).toBe(false);
    expect(isAllowedOrigin({ origin: 'https://admin.example.com' }, [])).toBe(false);
    expect(isAllowedOrigin({ origin: 'https://user:pw@admin.example.com' }, extra)).toBe(false);
  });

  it('parseTrustedProxy: one IP; a range or a name is refused; empty is none', () => {
    expect(parseTrustedProxy(undefined)).toBeUndefined();
    expect(parseTrustedProxy('')).toBeUndefined();
    expect(parseTrustedProxy('172.30.87.2')).toBe('172.30.87.2');
    for (const bad of ['172.30.87.0/24', 'proxy', '172.30.87', '*']) expect(parseTrustedProxy(bad), bad).toBeNull();
  });

  it('clientAddress: X-Forwarded-For counts only from the trusted proxy, and only its last address', () => {
    const proxy = '172.30.87.2';
    expect(clientAddress('172.30.87.2', '203.0.113.9', proxy)).toBe('203.0.113.9');
    // the proxy appends the peer it saw: the last entry is the one to trust, earlier ones can be forged
    expect(clientAddress('172.30.87.2', '1.1.1.1, 203.0.113.9', proxy)).toBe('203.0.113.9');
    expect(clientAddress('::ffff:172.30.87.2', '203.0.113.9', proxy)).toBe('203.0.113.9');
    expect(clientAddress('172.30.87.2', undefined, proxy)).toBe('172.30.87.2');
    expect(clientAddress('172.30.87.2', 'not-an-ip', proxy)).toBe('172.30.87.2');
    // the gateway address (requests through the published 127.0.0.1 port) is not the proxy: the header is ignored
    expect(clientAddress('172.30.87.1', '203.0.113.9', proxy)).toBe('172.30.87.1');
    expect(clientAddress('127.0.0.1', '203.0.113.9', null)).toBe('127.0.0.1');
    expect(clientAddress(undefined, '203.0.113.9', proxy)).toBe('-');
    expect(normalizeAddress('::FFFF:10.0.0.1')).toBe('10.0.0.1');
  });

  it('the blocked routes of view mode name the wizard, Run now, the schedule routes and project settings', () => {
    for (const r of ['POST /api/detect', 'POST /api/projects', 'POST /api/projects/:id/runs', 'GET /api/projects/:id/schedule', 'PUT /api/projects/:id/schedule', 'PATCH /api/projects/:id']) {
      expect(VIEW_MODE_BLOCKED.has(r), r).toBe(true);
    }
    expect(VIEW_MODE_BLOCKED.has('GET /api/projects')).toBe(false);
  });
});

describe('start-up', () => {
  let base: string;
  let stateDir: string;
  beforeEach(() => {
    base = mkdtempSync(join(tmpdir(), 'secpatrol-remote-'));
    stateDir = join(base, 'state');
  });
  afterEach(() => rmSync(base, { recursive: true, force: true }));

  const start = (extra: Partial<Parameters<typeof startAdmin>[0]>, env: NodeJS.ProcessEnv = {}): Promise<StartedAdmin> =>
    startAdmin({
      host: '127.0.0.1',
      port: 0,
      stateDir,
      cliConfigPath: join(base, 'none.yaml'),
      log: () => {},
      scryptParams: FAST,
      scanRoot: join(base, 'target'),
      outRoot: join(base, 'out'),
      parentEnv: { PATH: process.env.PATH, ...env },
      ...extra,
    });

  it('a start that cannot bind its port starts no scheduled scan before it releases the service lock (G-9, G-12)', async () => {
    const first = await start({});
    try {
      const other = join(base, 'state2');
      ensureAdminStateDir(other);
      // the project (and its schedule's `since`) is older than the pending due time, so a started scheduler would run it
      const store = new ProjectStore(other, () => Date.parse('2026-12-04T02:00:00Z'));
      const made = await store.create(
        { id: 'proj-a', description: '', components: [{ name: 'app', path: '.', languages: ['javascript'] }], scope: ['leaks'], excludePaths: [] },
        { kind: 'url', url: 'https://example.com/a/b.git' },
        { npmLockfile: false, githubWorkflows: false, infraAsCode: false, gitRepo: true },
        { kind: 'daily', time: '03:00', weekday: null, tz: 'UTC', enabled: true },
      );
      expect(made.ok).toBe(true);
      mkdirSync(join(other, 'admin', 'schedules'), { recursive: true });
      writeFileAtomic(scheduleStateFile(other, 'proj-a'), JSON.stringify({ pending: '2026-12-04T03:00:00.000Z', lastStarted: null, lastSkipped: null }));
      const starts: string[] = [];
      const launcher: ScanLauncher = {
        async start(id) { starts.push(id); return { runId: 'r1' }; },
        async status() { return { state: 'idle' }; },
      };
      await expect(
        startAdmin({
          host: '127.0.0.1', port: first.port, stateDir: other, cliConfigPath: join(base, 'none.yaml'), log: () => {},
          scryptParams: FAST, scanRoot: join(base, 'target'), outRoot: join(base, 'out'), parentEnv: { PATH: process.env.PATH },
          launcher, now: () => Date.parse('2026-12-04T03:05:00Z'),
        }),
      ).rejects.toThrow();
      await new Promise((r) => setTimeout(r, 50));
      expect(starts).toEqual([]);
    } finally {
      await first.close();
    }
  });

  it('refuses ALLOWED_HOSTS without SECURE_COOKIE=1, and without MODE=view, and writes nothing', async () => {
    await expect(start({}, { SECPATROL_ADMIN_ALLOWED_HOSTS: 'admin.example.com', SECPATROL_ADMIN_MODE: 'view' })).rejects.toThrow(/SECURE_COOKIE=1/);
    await expect(start({}, { SECPATROL_ADMIN_ALLOWED_HOSTS: 'admin.example.com', SECPATROL_ADMIN_SECURE_COOKIE: '1' })).rejects.toThrow(/MODE=view/);
    await expect(start({}, { SECPATROL_ADMIN_ALLOWED_HOSTS: 'admin.example.com', SECPATROL_ADMIN_SECURE_COOKIE: '1', SECPATROL_ADMIN_MODE: 'full' })).rejects.toThrow(/MODE=view/);
    await expect(start({}, { SECPATROL_ADMIN_ALLOWED_HOSTS: 'admin.example.com' })).rejects.toThrow(/SECURE_COOKIE=1.*MODE=view/);
    expect(existsSync(stateDir), 'a refused start creates no state').toBe(false);
  });

  it('refuses a mode, a host list or a proxy address it cannot read', async () => {
    await expect(start({}, { SECPATROL_ADMIN_MODE: 'readonly' })).rejects.toThrow(/SECPATROL_ADMIN_MODE/);
    await expect(start({}, { SECPATROL_ADMIN_ALLOWED_HOSTS: '*.example.com', SECPATROL_ADMIN_MODE: 'view', SECPATROL_ADMIN_SECURE_COOKIE: '1' })).rejects.toThrow(/ALLOWED_HOSTS/);
    await expect(start({}, { SECPATROL_ADMIN_TRUSTED_PROXY: '10.0.0.0/8' })).rejects.toThrow(/TRUSTED_PROXY/);
    expect(existsSync(stateDir)).toBe(false);
  });

  it('without ALLOWED_HOSTS nothing changes: full mode, no extra hosts, plain cookies allowed', async () => {
    const a = await start({});
    try {
      expect(a.app.launcher).not.toBeInstanceOf(ViewOnlyLauncher);
      expect(a.app.scheduler).toBeDefined();
      expect((await call(a.port, 'GET', '/healthz', { headers: { Host: 'admin.example.com' } })).status).toBe(421);
      const h = await call(a.port, 'GET', '/healthz');
      expect(h.status).toBe(200);
      expect(JSON.parse(h.body)).toMatchObject({ ok: true });
      expect(JSON.parse(h.body).mode).toBeUndefined();
    } finally {
      await a.close();
    }
  });

  it('resolveRemoteConfig reads the environment the service gets', () => {
    const c = resolveRemoteConfig({ host: '', port: 0, stateDir: '', parentEnv: { SECPATROL_ADMIN_MODE: 'view', SECPATROL_ADMIN_ALLOWED_HOSTS: 'a.example.com', SECPATROL_ADMIN_SECURE_COOKIE: '1', SECPATROL_ADMIN_TRUSTED_PROXY: '172.30.87.2' } });
    expect(c).toEqual({ mode: 'view', allowedHosts: ['a.example.com'], trustedProxy: '172.30.87.2', secureCookie: true });
  });
});

describe('a view-only admin with an added host', () => {
  let base: string;
  let admin: StartedAdmin;
  let lines: string[];
  let sid = '';
  let csrf = '';
  const HOST = 'admin.example.com';
  const PUBLIC = `https://${HOST}`;

  beforeEach(async () => {
    base = mkdtempSync(join(tmpdir(), 'secpatrol-view-'));
    lines = [];
    admin = await startAdmin({
      host: '127.0.0.1',
      port: 0,
      stateDir: join(base, 'state'),
      cliConfigPath: join(base, 'none.yaml'),
      log: (l) => lines.push(l),
      scryptParams: FAST,
      scanRoot: join(base, 'target'),
      outRoot: join(base, 'out'),
      mode: 'view',
      allowedHosts: [HOST],
      secureCookie: true,
      parentEnv: { PATH: process.env.PATH },
    });
    const h = { Host: HOST };
    const pre = await call(admin.port, 'GET', '/api/setup', { headers: h });
    const c = pre.json.csrf as string;
    const token = lines.map((l) => /SETUP-[A-Z0-9]{4}-[A-Z0-9]{4}/.exec(l)?.[0]).find(Boolean)!;
    const r = await call(admin.port, 'POST', '/api/setup', {
      headers: { ...h, Origin: PUBLIC, 'X-CSRF-Token': c, Cookie: `sp_csrf=${c}` },
      body: { token, name: 'Alex', email: 'admin@example.com', password: 'correct horse battery' },
    });
    expect(r.status).toBe(201);
    expect(r.cookies.join('\n')).toMatch(/Secure/);
    sid = /sp_session=([^;]*)/.exec(r.cookies.join('\n'))![1]!;
    csrf = (await call(admin.port, 'GET', '/api/session', { headers: { ...h, Cookie: `sp_session=${sid}` } })).json.csrf as string;
  });
  afterEach(async () => {
    await admin.close();
    rmSync(base, { recursive: true, force: true });
  });
  const api = (method: string, path: string, body?: unknown): Promise<Res> => {
    const headers: Record<string, string> = { Host: HOST, Cookie: `sp_session=${sid}` };
    if (method !== 'GET') {
      headers.Origin = PUBLIC;
      headers['X-CSRF-Token'] = csrf;
    }
    return call(admin.port, method, path, { headers, ...(body === undefined ? {} : { body }) });
  };

  it('makes no launcher and says so in the session and /healthz', async () => {
    expect(admin.app.launcher).toBeInstanceOf(ViewOnlyLauncher);
    // ADR-0009 Amendment F: a remotely reachable view-only admin runs no scheduler either.
    expect(admin.app.scheduler).toBeUndefined();
    expect(lines.join('\n')).toMatch(/view mode: no scanner and no scheduler/);
    const s = await api('GET', '/api/session');
    expect(s.json.mode).toBe('view');
    const h = await call(admin.port, 'GET', '/healthz', { headers: { Host: HOST } });
    expect(h.status).toBe(200);
    expect(h.json).toEqual({ ok: true, mode: 'view' });
    expect(Object.keys(h.json)).not.toContain('schedulerTickAgeSeconds');
  });

  it('answers 409 view_only on the wizard, Run now, project settings and the schedule routes', async () => {
    for (const [m, p] of [
      ['POST', '/api/detect'],
      ['POST', '/api/projects'],
      ['PATCH', '/api/projects/shop'],
      ['POST', '/api/projects/shop/runs'],
      ['PUT', '/api/projects/shop/schedule'],
    ] as const) {
      const r = await api(m, p, {});
      // a route this build does not have yet (the schedule) is a 404/405 of the router, never a started scan
      if (p.endsWith('/schedule')) expect([404, 405, 409]).toContain(r.status);
      else {
        expect(r.status, `${m} ${p}`).toBe(409);
        expect(r.json.error).toBe('view_only');
      }
    }
    expect((await api('GET', '/api/projects')).status).toBe(200);
    expect((await api('GET', '/api/projects')).json.projects).toEqual([]);
  });

  it('a view-only admin still needs the session and CSRF before it answers 409', async () => {
    const noSession = await call(admin.port, 'POST', '/api/projects/shop/runs', { headers: { Host: HOST, Origin: PUBLIC }, body: {} });
    expect(noSession.status).toBe(401);
    const noCsrf = await call(admin.port, 'POST', '/api/projects/shop/runs', { headers: { Host: HOST, Origin: PUBLIC, Cookie: `sp_session=${sid}` }, body: {} });
    expect(noCsrf.status).toBe(403);
  });

  it('the added host passes the Host check; every other host still gets 421; the Origin check applies to it', async () => {
    expect((await call(admin.port, 'GET', '/healthz', { headers: { Host: HOST } })).status).toBe(200);
    expect((await call(admin.port, 'GET', '/healthz', { headers: { Host: `${HOST}:8443` } })).status).toBe(200);
    expect((await call(admin.port, 'GET', '/healthz', { headers: { Host: 'evil.example.com' } })).status).toBe(421);
    expect((await call(admin.port, 'GET', '/healthz', { headers: { Host: `${HOST}.evil.net` } })).status).toBe(421);
    expect((await call(admin.port, 'GET', '/healthz', { headers: { Host: 'localhost' } })).status).toBe(200);
    // a write with the right Host but another Origin is refused as CSRF
    const bad = await call(admin.port, 'POST', '/api/logout', { headers: { Host: HOST, Origin: 'https://evil.example.com', Cookie: `sp_session=${sid}`, 'X-CSRF-Token': csrf }, body: {} });
    expect(bad.status).toBe(403);
    expect(bad.json.error).toBe('csrf');
  });
});

describe('X-Forwarded-For and the login rate limit', () => {
  let base: string;
  let admin: StartedAdmin;

  async function boot(trustedProxy: string | null): Promise<void> {
    base = mkdtempSync(join(tmpdir(), 'secpatrol-xff-'));
    admin = await startAdmin({
      host: '127.0.0.1',
      port: 0,
      stateDir: join(base, 'state'),
      cliConfigPath: join(base, 'none.yaml'),
      log: () => {},
      scryptParams: FAST,
      scanRoot: join(base, 'target'),
      outRoot: join(base, 'out'),
      trustedProxy,
      parentEnv: { PATH: process.env.PATH },
    });
  }
  afterEach(async () => {
    await admin.close();
    rmSync(base, { recursive: true, force: true });
  });

  async function login(email: string, xff?: string): Promise<number> {
    const pre = await call(admin.port, 'GET', '/api/setup');
    const c = pre.json.csrf as string;
    const r = await call(admin.port, 'POST', '/api/login', {
      headers: { Origin: `http://localhost:${admin.port}`, 'X-CSRF-Token': c, Cookie: `sp_csrf=${c}`, ...(xff ? { 'X-Forwarded-For': xff } : {}) },
      body: { email, password: 'wrong password here' },
    });
    return r.status;
  }

  it('from the trusted proxy, users behind it are counted apart: one bad address does not lock another', async () => {
    await boot('127.0.0.1');
    for (let i = 0; i < 5; i++) expect(await login(`u${i}@example.com`, '203.0.113.9')).toBe(401);
    expect(await login('u9@example.com', '203.0.113.9'), 'the sixth try from that address').toBe(429);
    expect(await login('u10@example.com', '198.51.100.7'), 'another address behind the same proxy').toBe(401);
  });

  it('from any other address the header is ignored: the socket address is the key', async () => {
    await boot('172.30.87.2'); // not the address the test connects from (127.0.0.1)
    for (let i = 0; i < 5; i++) expect(await login(`u${i}@example.com`, `203.0.113.${i}`)).toBe(401);
    expect(await login('u9@example.com', '198.51.100.7'), 'a new forged address does not escape the lock').toBe(429);
  });

  it('without a trusted proxy the header is never used', async () => {
    await boot(null);
    for (let i = 0; i < 5; i++) expect(await login(`u${i}@example.com`, `203.0.113.${i}`)).toBe(401);
    expect(await login('u9@example.com', '198.51.100.7')).toBe(429);
  });
});

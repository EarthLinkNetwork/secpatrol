// docs/specs/admin-ui-min.md §4 (Host header, Headers, Logs, Request limits), §6 (static, /healthz,
// 404/405) and §3.3 (state folder mode) for the m18 server.
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { request } from 'node:http';
import { mkdtempSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  REQUEST_TIMEOUT_MS,
  SECURITY_HEADERS,
  createAdminServer,
  isAllowedHost,
  reservedProfileNames,
  startAdmin,
  type StartedAdmin,
} from '../../src/admin/server.js';
import { ensureAdminStateDir, writeFileAtomic } from '../../src/admin/store.js';
import { AdminAuth } from '../../src/admin/auth.js';
import { APP_JS, INDEX_HTML, STYLES_CSS } from '../../src/admin/ui/assets.js';

interface Res {
  status: number;
  headers: Record<string, string | string[] | undefined>;
  body: string;
}

function call(port: number, path: string, opts: { method?: string; host?: string | null } = {}): Promise<Res> {
  return new Promise((resolveRes, rejectRes) => {
    const headers: Record<string, string> = {};
    const req = request(
      { host: '127.0.0.1', port, path, method: opts.method ?? 'GET', headers, setHost: opts.host === undefined },
      (res) => {
        let body = '';
        res.setEncoding('utf8');
        res.on('data', (c: string) => (body += c));
        res.on('end', () => resolveRes({ status: res.statusCode ?? 0, headers: res.headers, body }));
      },
    );
    if (typeof opts.host === 'string') req.setHeader('Host', opts.host);
    req.on('error', rejectRes);
    req.end();
  });
}

describe('isAllowedHost', () => {
  it('allows localhost and 127.0.0.1 with any port or none', () => {
    for (const h of ['localhost', 'localhost:8787', '127.0.0.1', '127.0.0.1:1', '127.0.0.1:65535', 'LOCALHOST:80']) {
      expect(isAllowedHost(h), h).toBe(true);
    }
  });
  it('refuses every other host, a bad port and a missing header', () => {
    for (const h of [undefined, '', 'evil.example', 'localhost.evil.example', '127.0.0.2', '[::1]', '[::1]:8787', '0.0.0.0', 'localhost:0', 'localhost:99999', 'localhost:', 'localhost:80:80', 'user@localhost', '127.0.0.1.nip.io']) {
      expect(isAllowedHost(h), String(h)).toBe(false);
    }
  });
});

describe('admin server', () => {
  let dir: string;
  let admin: StartedAdmin;
  const lines: string[] = [];

  beforeAll(async () => {
    dir = mkdtempSync(join(tmpdir(), 'secpatrol-admin-'));
    admin = await startAdmin({ host: '127.0.0.1', port: 0, stateDir: join(dir, 'state'), cliConfigPath: join(dir, 'none.yaml'), log: (l) => lines.push(l) });
  });
  afterAll(async () => {
    await admin.close();
    rmSync(dir, { recursive: true, force: true });
  });

  it('creates <state>/admin with mode 0700', () => {
    expect(statSync(join(dir, 'state', 'admin')).mode & 0o777).toBe(0o700);
  });

  it('/healthz answers 200 JSON with the scheduler tick age and no project data (§3.6)', async () => {
    const r = await call(admin.port, '/healthz');
    expect(r.status).toBe(200);
    expect(r.headers['content-type']).toMatch(/^application\/json/);
    expect(JSON.parse(r.body)).toEqual({ ok: true, schedulerTickAgeSeconds: expect.any(Number) });
    expect(r.headers['cache-control']).toBe('no-store');
  });

  it('serves the page and its assets from the generated module', async () => {
    const page = await call(admin.port, '/');
    expect(page.status).toBe(200);
    expect(page.headers['content-type']).toBe('text/html; charset=utf-8');
    expect(page.body).toBe(INDEX_HTML);
    const js = await call(admin.port, '/assets/app.js');
    expect(js.headers['content-type']).toBe('text/javascript; charset=utf-8');
    expect(js.body).toBe(APP_JS);
    const css = await call(admin.port, '/assets/styles.css?v=1');
    expect(css.headers['content-type']).toBe('text/css; charset=utf-8');
    expect(css.body).toBe(STYLES_CSS);
  });

  it('sends the security headers on every response, including errors', async () => {
    for (const [path, host] of [['/', undefined], ['/healthz', undefined], ['/nope', undefined], ['/', 'evil.example']] as const) {
      const r = await call(admin.port, path, { host });
      for (const [k, v] of Object.entries(SECURITY_HEADERS)) expect(r.headers[k.toLowerCase()], `${k} on ${path}`).toBe(v);
    }
    expect(SECURITY_HEADERS['Content-Security-Policy']).toBe(
      "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
    );
  });

  it('refuses other Host headers with 421 and allows localhost', async () => {
    expect((await call(admin.port, '/healthz', { host: 'evil.example' })).status).toBe(421);
    expect((await call(admin.port, '/healthz', { host: 'attacker.example:8787' })).status).toBe(421);
    expect((await call(admin.port, '/', { host: 'rebind.example' })).body).not.toContain('<html');
    expect((await call(admin.port, '/healthz', { host: `localhost:${admin.port}` })).status).toBe(200);
  });

  it('refuses a request with no Host header with 421', async () => {
    // HTTP/1.1 requires Host; node's server would answer 400 itself, so send HTTP/1.0 to reach the handler.
    const net = await import('node:net');
    const raw = await new Promise<string>((resolveRaw, rejectRaw) => {
      const s = net.connect(admin.port, '127.0.0.1', () => s.write('GET /healthz HTTP/1.0\r\n\r\n'));
      let buf = '';
      s.on('data', (d) => (buf += d.toString('utf8')));
      s.on('end', () => resolveRaw(buf));
      s.on('error', rejectRaw);
    });
    expect(raw.split('\r\n')[0]).toMatch(/^HTTP\/1\.[01] 421 /);
  });

  it('unknown routes are 404 (JSON under /api) and a wrong method is 405 with Allow', async () => {
    const page = await call(admin.port, '/does-not-exist');
    expect(page.status).toBe(404);
    const api = await call(admin.port, '/api/nothing');
    expect(api.status).toBe(404);
    expect(api.headers['content-type']).toBe('application/json; charset=utf-8');
    expect(api.headers['cache-control']).toBe('no-store');
    expect(JSON.parse(api.body)).toEqual({ error: 'not_found' });
    const wrong = await call(admin.port, '/healthz', { method: 'POST' });
    expect(wrong.status).toBe(405);
    expect(wrong.headers.allow).toBe('GET');
    expect((await call(admin.port, '/healthz', { method: 'HEAD' })).status).toBe(200);
  });

  it('logs method, route template, status and duration only (no query, no raw path)', async () => {
    lines.length = 0;
    await call(admin.port, '/assets/app.js?token=SECRET-VALUE');
    await call(admin.port, '/api/x/SECRET-PATH');
    await call(admin.port, '/healthz', { host: 'evil.example' });
    expect(lines).toHaveLength(3);
    expect(lines[0]).toMatch(/^GET \/assets\/app\.js 200 \d+ms$/);
    expect(lines[1]).toMatch(/^GET \* 404 \d+ms$/);
    expect(lines[2]).toMatch(/^GET \* 421 \d+ms$/);
    for (const l of lines) expect(l).not.toContain('SECRET');
  });

  it('sets the 30 s request timeout', () => {
    const s = createAdminServer({ log: () => {}, auth: new AdminAuth({ stateDir: join(dir, 'state') }) });
    expect(s.requestTimeout).toBe(REQUEST_TIMEOUT_MS);
    expect(s.headersTimeout).toBeLessThanOrEqual(REQUEST_TIMEOUT_MS);
  });
});

describe('admin state helpers', () => {
  it('ensureAdminStateDir forces 0700 on an existing folder; writeFileAtomic writes 0600 and leaves no temp file', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'secpatrol-admin-store-'));
    try {
      const { mkdirSync, readdirSync, readFileSync } = await import('node:fs');
      mkdirSync(join(dir, 'admin'), { mode: 0o755 });
      const a = ensureAdminStateDir(dir);
      expect(statSync(a).mode & 0o777).toBe(0o700);
      const f = join(a, 'x.json');
      writeFileAtomic(f, '{"a":1}');
      writeFileAtomic(f, '{"a":2}');
      expect(readFileSync(f, 'utf8')).toBe('{"a":2}');
      expect(statSync(f).mode & 0o777).toBe(0o600);
      expect(readdirSync(a)).toEqual(['x.json']);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('reservedProfileNames', () => {
  it('lists CLI profiles that use the p- prefix and ignores a missing or broken file', () => {
    const dir = mkdtempSync(join(tmpdir(), 'secpatrol-admin-cfg-'));
    try {
      const f = join(dir, 'secscan.yaml');
      writeFileSync(f, 'version: 1\nprofiles:\n  default: {}\n  p-web: {}\n  prod: {}\n');
      expect(reservedProfileNames(f)).toEqual(['p-web']);
      writeFileSync(f, ': : not yaml [');
      expect(reservedProfileNames(f)).toEqual([]);
      expect(reservedProfileNames(join(dir, 'missing.yaml'))).toEqual([]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('startAdmin warns in its log about a reserved profile name', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'secpatrol-admin-warn-'));
    const lines: string[] = [];
    const f = join(dir, 'secscan.yaml');
    writeFileSync(f, 'profiles:\n  p-x: {}\n');
    const a = await startAdmin({ host: '127.0.0.1', port: 0, stateDir: join(dir, 's'), cliConfigPath: f, log: (l) => lines.push(l) });
    try {
      expect(lines.some((l) => l.startsWith('warning:') && l.includes('p-x'))).toBe(true);
    } finally {
      await a.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

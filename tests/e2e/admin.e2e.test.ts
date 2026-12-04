// tier: A — docs/specs/admin-ui-min.md §8.2 (first bullet), m23 and m24: the BUILT CLI's `admin` service
// (node dist/cli.js admin) is started in-process-free as a child of the test, against a temporary state dir
// and a git copy of e2e-targets/vuln-repo, then driven over its HTTP API only:
// setup → sign out → login → detect → create two projects (scope "leaked secrets", run now) → both runs at
// once → each project's counts and findings come from its own report.json. Afterwards the CLI `run` and
// `dashboard` still pass on the same store. No docker. The scan uses gitleaks only (no network); when the
// gitleaks binary is not on PATH the scan part is skipped and says so, unless SECPATROL_REQUIRE_GITLEAKS=1 (CI).
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { spawn, spawnSync, type ChildProcess } from 'node:child_process';
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync } from 'node:fs';
import { createServer, request } from 'node:http';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { requireBuilt } from './built.js';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
const CLI = join(ROOT, 'dist', 'cli.js');
const VULN_REPO = join(ROOT, 'e2e-targets', 'vuln-repo');
const HAS_GITLEAKS = (spawnSync('gitleaks', ['version'], { encoding: 'utf8' }).status ?? -1) === 0;
const PASSWORD = 'fictional horse battery staple';
const EMAIL = 'admin@example.com';

interface Res {
  status: number;
  json: Record<string, unknown>;
  text: string;
  cookies: string[];
}

let base: string;
let stateDir: string;
let outDir: string;
let scanRoot: string;
let port: number;
let origin: string;
let child: ChildProcess;
let stdout = '';
let sid = '';
let csrf = '';

function call(method: string, path: string, opts: { headers?: Record<string, string>; body?: unknown } = {}): Promise<Res> {
  return new Promise((done, fail) => {
    const payload = opts.body === undefined ? undefined : JSON.stringify(opts.body);
    const headers: Record<string, string> = { Host: `localhost:${port}`, ...(opts.headers ?? {}) };
    if (payload !== undefined) {
      headers['Content-Type'] = 'application/json';
      headers['Content-Length'] = String(Buffer.byteLength(payload));
    }
    const req = request({ host: '127.0.0.1', port, path, method, headers }, (res) => {
      let text = '';
      res.setEncoding('utf8');
      res.on('data', (c: string) => (text += c));
      res.on('end', () => {
        let json: Record<string, unknown> = {};
        try {
          json = JSON.parse(text) as Record<string, unknown>;
        } catch {
          /* not JSON */
        }
        const sc = res.headers['set-cookie'];
        done({ status: res.statusCode ?? 0, json, text, cookies: Array.isArray(sc) ? sc : sc ? [sc] : [] });
      });
    });
    req.on('error', fail);
    if (payload !== undefined) req.write(payload);
    req.end();
  });
}

function cookieValue(cookies: string[], name: string): string {
  for (const c of cookies) {
    const m = new RegExp(`^${name}=([^;]*)`).exec(c);
    if (m) return m[1]!;
  }
  return '';
}

/** A call with the session cookie, and Origin + CSRF on changes (§4). */
function api(method: string, path: string, body?: unknown): Promise<Res> {
  const headers: Record<string, string> = { Cookie: `sp_session=${sid}` };
  if (method !== 'GET') {
    headers.Origin = origin;
    headers['X-CSRF-Token'] = csrf;
  }
  return call(method, path, { headers, ...(body === undefined ? {} : { body }) });
}

async function freePort(): Promise<number> {
  return new Promise((done) => {
    const s = createServer();
    s.listen(0, '127.0.0.1', () => {
      const a = s.address();
      const p = typeof a === 'object' && a ? a.port : 0;
      s.close(() => done(p));
    });
  });
}

async function waitFor<T>(what: string, fn: () => Promise<T | null>, timeoutMs: number): Promise<T> {
  const end = Date.now() + timeoutMs;
  for (;;) {
    const v = await fn();
    if (v !== null) return v;
    if (Date.now() > end) throw new Error(`timed out waiting for ${what}`);
    await new Promise((r) => setTimeout(r, 200));
  }
}

function git(cwd: string, args: string[]): void {
  const r = spawnSync('git', ['-c', 'user.name=fixture', '-c', 'user.email=fixture@example.invalid', '-c', 'commit.gpgsign=false', ...args], { cwd, encoding: 'utf8' });
  if (r.status !== 0) throw new Error(`git ${args[0]} failed: ${r.stderr}`);
}

/** A target folder: a one-commit git copy of vuln-repo (the shape of a real cloned repository). */
function makeTarget(name: string): void {
  const dir = join(scanRoot, name);
  cpSync(VULN_REPO, dir, { recursive: true });
  git(dir, ['init', '-q', '-b', 'main']);
  git(dir, ['add', '-A']);
  git(dir, ['commit', '-q', '-m', 'fixture']);
}

beforeAll(async () => {
  requireBuilt(ROOT);
  base = mkdtempSync(join(tmpdir(), 'secpatrol-admin-e2e-'));
  stateDir = join(base, 'state');
  outDir = join(base, 'scan-out');
  scanRoot = join(base, 'target');
  mkdirSync(scanRoot, { recursive: true });
  makeTarget('shop');
  makeTarget('blog');
  makeTarget('nightly');
  port = await freePort();
  origin = `http://localhost:${port}`;
  child = spawn(
    process.execPath,
    [CLI, 'admin', '--host', '127.0.0.1', '--port', String(port), '--state-dir', stateDir, '--scan-root', scanRoot, '--out-dir', outDir],
    { cwd: base, env: { PATH: process.env.PATH ?? '', HOME: base, NO_COLOR: '1' }, stdio: ['ignore', 'pipe', 'pipe'] },
  );
  child.stdout!.setEncoding('utf8');
  child.stdout!.on('data', (c: string) => (stdout += c));
  child.stderr!.resume();
  await waitFor('the admin to listen', async () => (/listening on/.test(stdout) ? true : null), 20_000);
}, 180_000);

afterAll(async () => {
  if (child && child.exitCode === null) {
    const exited = new Promise((r) => child.once('exit', r));
    child.kill('SIGTERM');
    await exited;
  }
  if (base) rmSync(base, { recursive: true, force: true });
});

describe('admin service over its API (built CLI, no docker)', () => {
  it('serves the page, the catalogs and healthz, and refuses the API without a session', async () => {
    const health = await call('GET', '/healthz');
    expect(health.status).toBe(200);
    expect(health.json).toEqual({ ok: true, schedulerTickAgeSeconds: expect.any(Number) });
    const page = await call('GET', '/');
    expect(page.status).toBe(200);
    expect(page.text).toContain('<script src="/assets/i18n.js"></script>');
    const i18n = await call('GET', '/assets/i18n.js');
    expect(i18n.status).toBe(200);
    expect(i18n.text).toContain('"ja":{');
    for (const path of ['/api/projects', '/api/projects/shop', '/api/projects/shop/findings']) {
      expect((await call('GET', path)).status, path).toBe(401);
    }
  });

  it('setup creates the first admin; sign out and sign in again work', async () => {
    const pre = await call('GET', '/api/setup');
    expect(pre.json.needed).toBe(true);
    const c = pre.json.csrf as string;
    const token = /SETUP-[A-Z0-9]{4}-[A-Z0-9]{4}/.exec(stdout)?.[0];
    expect(token).toBeDefined();
    const setup = await call('POST', '/api/setup', {
      headers: { Origin: origin, 'X-CSRF-Token': c, Cookie: `sp_csrf=${c}` },
      body: { token, name: 'Alex', email: EMAIL, password: PASSWORD },
    });
    expect(setup.status).toBe(201);
    sid = cookieValue(setup.cookies, 'sp_session');
    csrf = (await api('GET', '/api/session')).json.csrf as string;
    expect((await api('POST', '/api/logout', {})).status).toBe(200);
    expect((await api('GET', '/api/session')).status).toBe(401);

    const pre2 = await call('GET', '/api/setup');
    expect(pre2.json.needed).toBe(false);
    const c2 = pre2.json.csrf as string;
    const login = await call('POST', '/api/login', {
      headers: { Origin: origin, 'X-CSRF-Token': c2, Cookie: `sp_csrf=${c2}` },
      body: { email: EMAIL, password: PASSWORD },
    });
    expect(login.status).toBe(200);
    sid = cookieValue(login.cookies, 'sp_session');
    const s = await api('GET', '/api/session');
    expect(s.status).toBe(200);
    csrf = s.json.csrf as string;
  });

  it('detects the target and creates two projects with scope "leaked secrets"', async () => {
    const det = await api('POST', '/api/detect', { source: { kind: 'path', path: 'shop' } });
    expect(det.status).toBe(200);
    const components = det.json.components as { name: string; path: string; languages: string[] }[];
    expect(components.length).toBeGreaterThan(0);
    expect(components.flatMap((c) => c.languages)).toContain('javascript');
    for (const id of ['shop', 'blog']) {
      const r = await api('POST', '/api/projects', {
        id,
        description: `Fictional ${id}`,
        source: { kind: 'path', path: id },
        components: components.map((c) => ({ name: c.name, path: c.path, languages: c.languages })),
        scope: ['leaks'],
        runNow: false,
      });
      expect(r.status, JSON.stringify(r.json)).toBe(201);
    }
    const list = await api('GET', '/api/projects');
    const projects = list.json.projects as { id: string; open: number | null; scanners: string[] }[];
    expect(projects.map((p) => p.id).sort()).toEqual(['blog', 'shop']);
    for (const p of projects) {
      expect(p.scanners).toEqual(['gitleaks']);
      expect(p.open).toBeNull();
    }
    const before = await api('GET', '/api/projects/shop/findings');
    expect(before.status).toBe(200);
    expect((before.json.summary as { reportAt: string | null; problems: string[] }).reportAt).toBeNull();
    expect((before.json.summary as { problems: string[] }).problems).toEqual(['report_missing', 'index_missing']);
  });

  // CI installs gitleaks and sets SECPATROL_REQUIRE_GITLEAKS=1: there the two scans below must run, so a
  // missing binary fails instead of skipping (same rule as SECPATROL_REQUIRE_COMPOSE).
  if (!HAS_GITLEAKS && process.env.SECPATROL_REQUIRE_GITLEAKS === '1') {
    it('gitleaks is required here', () => {
      throw new Error('SECPATROL_REQUIRE_GITLEAKS=1 but `gitleaks` is not on PATH');
    });
  }

  it.skipIf(!HAS_GITLEAKS)('runs both scans at once; each project shows the counts and findings of its own report', async () => {
    const starts = await Promise.all(['shop', 'blog'].map((id) => api('POST', `/api/projects/${id}/runs`, {})));
    for (const s of starts) expect(s.status).toBe(202);
    for (const id of ['shop', 'blog']) {
      const run = await waitFor(
        `the run of ${id}`,
        async () => {
          const r = await api('GET', `/api/projects/${id}`);
          const st = (r.json.run as { state: string }).state;
          return st === 'done' || st === 'failed' ? (r.json.run as { state: string; reason: string }) : null;
        },
        240_000,
      );
      expect(run, id).toEqual(expect.objectContaining({ state: 'done', reason: 'ok' }));
    }
    for (const id of ['shop', 'blog']) {
      const report = JSON.parse(readFileSync(join(stateDir, `p-${id}`, 'reports', 'report.json'), 'utf8')) as {
        profile: string;
        generatedAt: string;
        counts: { new: number; continuing: number };
        findings: { scanner: string; ruleId: string; severity: string; diffState: string; location: { path?: string; line?: number } }[];
      };
      expect(report.profile).toBe(`p-${id}`);
      expect(report.counts.new).toBeGreaterThan(0);
      const r = await api('GET', `/api/projects/${id}/findings`);
      expect(r.status).toBe(200);
      const summary = r.json.summary as { reportAt: string; new: number; existing: number; open: number; bySeverity: Record<string, { total: number }> };
      const findings = r.json.findings as { scanner: string; rule: string; severity: string; mark: string; location: string }[];
      expect(summary.reportAt).toBe(report.generatedAt);
      expect(summary.new).toBe(report.counts.new);
      expect(summary.existing).toBe(report.counts.continuing);
      expect(findings).toHaveLength(report.counts.new + report.counts.continuing);
      const sevTotal = Object.values(summary.bySeverity).reduce((a, b) => a + b.total, 0);
      expect(sevTotal).toBe(summary.open);
      const want = report.findings
        .filter((f) => f.diffState === 'new' || f.diffState === 'continuing')
        .map((f) => `${f.scanner}|${f.ruleId}|${f.severity}|${f.location.path}:${f.location.line}`)
        .sort();
      expect(findings.map((f) => `${f.scanner}|${f.rule}|${f.severity}|${f.location}`).sort()).toEqual(want);
      expect(findings.every((f) => f.mark === 'new')).toBe(true);
      // The page header data carries the same summary.
      const page = await api('GET', `/api/projects/${id}`);
      expect((page.json.results as { open: number }).open).toBe(summary.open);
      // Each run wrote its own report folder.
      const runs = readdirSync(join(outDir, 'admin', id));
      expect(runs).toHaveLength(1);
    }
    const list = await api('GET', '/api/projects');
    for (const p of list.json.projects as { open: number | null }[]) expect(p.open).toBeGreaterThan(0);
  });

  it.skipIf(!HAS_GITLEAKS)('the CLI run and dashboard still pass on the same store; a second run marks findings existing', async () => {
    const env = { PATH: process.env.PATH ?? '', HOME: base, NO_COLOR: '1', SECSCAN_STATE_DIR: stateDir, SECSCAN_OUT_DIR: join(base, 'cli-out') };
    const run = spawnSync(process.execPath, [CLI, 'run', '--config', join(stateDir, 'admin', 'projects', 'shop.yaml'), '--profile', 'p-shop', '--exit-zero-on-findings'], { cwd: base, env, encoding: 'utf8' });
    expect(run.status, run.stderr).toBe(0);
    const html = join(base, 'dashboard.html');
    const dash = spawnSync(process.execPath, [CLI, 'dashboard', '--store', stateDir, '--out', html], { cwd: base, env, encoding: 'utf8' });
    expect(dash.status, dash.stderr).toBe(0);
    expect(existsSync(html)).toBe(true);
    const r = await api('GET', '/api/projects/shop/findings');
    const summary = r.json.summary as { new: number; existing: number };
    const findings = r.json.findings as { mark: string }[];
    expect(summary.new).toBe(0);
    expect(summary.existing).toBe(findings.length);
    expect(findings.every((f) => f.mark === 'existing')).toBe(true);
  });

  // docs/specs/admin-schedule-and-external-store.md §7 (End to end): a project with a daily schedule a minute or two
  // ahead shows a new run in its results without any click. The real clock and the real 30 s timer are used (no hook).
  it.skipIf(!HAS_GITLEAKS)('a daily schedule a minute ahead starts a scan by itself: a "schedule" run with results, no click', async () => {
    const det = await api('POST', '/api/detect', { source: { kind: 'path', path: 'nightly' } });
    expect(det.status).toBe(200);
    const components = det.json.components as { name: string; path: string; languages: string[] }[];
    const due = new Date(Date.now() + (new Date().getUTCSeconds() < 20 ? 60_000 : 120_000));
    const time = `${String(due.getUTCHours()).padStart(2, '0')}:${String(due.getUTCMinutes()).padStart(2, '0')}`;
    const created = await api('POST', '/api/projects', {
      id: 'nightly',
      description: 'Fictional nightly',
      source: { kind: 'path', path: 'nightly' },
      components: components.map((c) => ({ name: c.name, path: c.path, languages: c.languages })),
      scope: ['leaks'],
      runNow: false,
      schedule: { kind: 'daily', time, tz: 'UTC' },
    });
    expect(created.status, JSON.stringify(created.json)).toBe(201);
    const before = await api('GET', '/api/projects/nightly');
    expect((before.json.run as { state: string }).state).toBe('idle');
    // The run appears with nobody pressing anything: within the due minute plus one 30 s tick plus the scan.
    const run = await waitFor(
      'the scheduled run of nightly',
      async () => {
        const r = await api('GET', '/api/projects/nightly');
        const st = (r.json.run as { state: string }).state;
        return st === 'done' || st === 'failed' ? (r.json.run as { state: string; reason: string }) : null;
      },
      240_000,
    );
    expect(run).toEqual(expect.objectContaining({ state: 'done', reason: 'ok' }));
    const runs = readdirSync(join(stateDir, 'admin', 'runs', 'nightly')).filter((f) => f.endsWith('.json'));
    expect(runs).toHaveLength(1);
    const rec = JSON.parse(readFileSync(join(stateDir, 'admin', 'runs', 'nightly', runs[0]!), 'utf8')) as { trigger: string };
    expect(rec.trigger).toBe('schedule');
    const after = await api('GET', '/api/projects/nightly');
    expect((after.json.schedule as { lastStarted: string | null }).lastStarted).not.toBeNull();
    expect((after.json.results as { open: number; reportAt: string | null }).reportAt).not.toBeNull();
    expect((after.json.results as { open: number }).open).toBeGreaterThan(0);
    // The scan just finished: nothing is stale.
    expect(after.json.staleness).toEqual({ stale: false });
    expect((await call('GET', '/healthz')).status).toBe(200);
  }, 300_000);

  it('sign out ends the session: the API answers 401 again', async () => {
    expect((await api('POST', '/api/logout', {})).status).toBe(200);
    expect((await api('GET', '/api/projects/shop/findings')).status).toBe(401);
  });
});

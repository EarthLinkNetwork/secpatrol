// docs/specs/admin-ui-min.md §10.1 (P0-1), API half: GET /api/projects/:id and GET /api/projects/:id/findings
// carry the same `coverage` (one function builds both summaries, so the UI keeps the badge and the warnings
// after the findings list replaces `data.results`); GET /api/projects adds `outcome` per item; the stderr
// part of a failed scanner's reason never reaches the API. A stub launcher holds the run state; no CLI runs.
// Every value is fictional.
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { request } from 'node:http';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { startAdmin, type StartedAdmin } from '../../src/admin/server.js';
import type { ScryptParams } from '../../src/admin/auth.js';
import type { RunStatus, ScanLauncher, StartResult } from '../../src/admin/launch.js';
import { ADMIN_SCANNERS, profileWith, repoExecutor, runInto } from '../helpers/dashboard-store.js';

const FAST: ScryptParams = { N: 1024, r: 8, p: 1, keylen: 64, maxmem: 32 * 1024 * 1024 };
const STDERR = 'SECRET-STDERR-1';
const REPORT_AT = new Date('2026-11-12T08:00:00.000Z');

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

/** The stub launcher: the test sets each project's status; start() only records the call. */
class StubLauncher implements ScanLauncher {
  readonly states = new Map<string, RunStatus>();
  async start(): Promise<StartResult> {
    return { runId: 'run-new' };
  }
  async status(id: string): Promise<RunStatus> {
    return this.states.get(id) ?? { state: 'idle' };
  }
}

let base: string;
let stateDir: string;
let admin: StartedAdmin;
let launcher: StubLauncher;
let lines: string[];
let origin: string;
let sid: string;
let csrf: string;

function api(method: string, path: string, body?: unknown): Promise<Res> {
  const headers: Record<string, string> = { Cookie: `sp_session=${sid}` };
  if (method !== 'GET') {
    headers.Origin = origin;
    headers['X-CSRF-Token'] = csrf;
  }
  return call(admin.port, method, path, { headers, ...(body === undefined ? {} : { body }) });
}

beforeEach(async () => {
  base = mkdtempSync(join(tmpdir(), 'secpatrol-coverage-'));
  stateDir = join(base, 'state');
  const scanRoot = join(base, 'target');
  mkdirSync(join(scanRoot, 'shop', '.git'), { recursive: true });
  writeFileSync(join(scanRoot, 'shop', 'package.json'), '{}');
  writeFileSync(join(scanRoot, 'shop', 'package-lock.json'), '{}');
  writeFileSync(join(scanRoot, 'shop', 'index.ts'), '');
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
    outRoot: join(base, 'scan-out'),
    launcher,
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
  csrf = (await call(admin.port, 'GET', '/api/session', { headers: { Cookie: `sp_session=${sid}` } })).json.csrf as string;
  const made = await api('POST', '/api/projects', {
    id: 'shop',
    description: '',
    source: { kind: 'path', path: 'shop' },
    components: [{ name: 'web', path: '.', languages: ['typescript'] }],
    scope: ['codeBugs', 'leaks', 'parts', 'infraCode'],
    runNow: false,
  });
  expect(made.status).toBe(201);
  // The report of a run whose trivy_fs failed with a stderr tail in its reason.
  await runInto({
    stateDir,
    outDir: join(base, 'out'),
    name: 'p-shop',
    profile: profileWith(ADMIN_SCANNERS),
    executor: repoExecutor({ fail: ['trivy_fs'], failReason: `trivy exited 1: ${STDERR} timed out` }),
    now: REPORT_AT,
  });
});
afterEach(async () => {
  await admin.close();
  rmSync(base, { recursive: true, force: true });
});

const startedBefore = new Date(REPORT_AT.getTime() - 60_000).toISOString();

describe('coverage in the API (§10.1)', () => {
  it('GET /api/projects/:id and /findings carry equal coverage; no stderr anywhere', async () => {
    launcher.states.set('shop', { runId: 'run-1', state: 'done', reason: 'ok', startedAt: startedBefore, endedAt: REPORT_AT.toISOString() });
    const one = await api('GET', '/api/projects/shop');
    const list = await api('GET', '/api/projects/shop/findings');
    expect(one.status).toBe(200);
    expect(list.status).toBe(200);
    const cov = (one.json.results as { coverage: { ofRun: string | null; outcome: string; scanners: { id: string; state: string; reason: string | null }[] } }).coverage;
    expect(cov.ofRun).toBe('run-1');
    expect(cov.outcome).toBe('partial');
    expect(cov.scanners.find((s) => s.id === 'trivy_fs')).toMatchObject({ state: 'failed', reason: 'exit-code' });
    // Partial because of trivy_fs alone: every other check the project chose ran (the two added on 2026-12-09 too).
    for (const s of cov.scanners.filter((x) => x.id !== 'trivy_fs')) expect(`${s.id}:${s.state}`).toBe(`${s.id}:ran`);
    expect(cov.scanners.map((s) => s.id).sort()).toEqual([...ADMIN_SCANNERS].sort());
    expect((list.json.summary as { coverage: unknown }).coverage).toEqual(cov);
    for (const r of [one, list, await api('GET', '/api/projects')]) {
      expect(JSON.stringify(r.json)).not.toContain(STDERR);
      expect(JSON.stringify(r.json)).not.toContain('trivy exited');
    }
  });

  it('GET /api/projects gives the outcome per item, or null when the report is not of the latest run', async () => {
    launcher.states.set('shop', { runId: 'run-1', state: 'failed', reason: 'scan_failed', startedAt: startedBefore, endedAt: REPORT_AT.toISOString() });
    let items = (await api('GET', '/api/projects')).json.projects as { id: string; outcome: string | null }[];
    expect(items.find((p) => p.id === 'shop')!.outcome).toBe('partial');
    launcher.states.set('shop', { runId: 'run-2', state: 'running', reason: 'ok', startedAt: new Date(REPORT_AT.getTime() + 60_000).toISOString(), endedAt: null });
    items = (await api('GET', '/api/projects')).json.projects as { id: string; outcome: string | null }[];
    expect(items.find((p) => p.id === 'shop')!.outcome).toBeNull();
  });
});

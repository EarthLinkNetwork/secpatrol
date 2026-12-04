// Part A of docs/specs/admin-schedule-and-external-store.md (§3.5 external rows, §4.3, S-7): the admin reads the
// directory `secscan store pull` writes, read-only, in its own id space. Every value is fictional.
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { request } from 'node:http';
import { cpSync, mkdirSync, mkdtempSync, renameSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { ExternalStore, EXTERNAL_STALE_MS, externalStaleness, lastScannedOf, readSafeFile } from '../../src/admin/external.js';
import { loadProfile } from '../../src/dashboard/load.js';
import { startAdmin, type StartedAdmin } from '../../src/admin/server.js';
import type { ScryptParams } from '../../src/admin/auth.js';
import type { ScanLauncher } from '../../src/admin/launch.js';
import { profileWith, repoExecutor, runInto, REPO_SCANNERS } from '../helpers/dashboard-store.js';

const FAST: ScryptParams = { N: 1024, r: 8, p: 1, keylen: 64, maxmem: 32 * 1024 * 1024 };
const T1 = new Date('2026-12-01T03:00:00.000Z');
const T2 = new Date('2026-12-02T03:00:00.000Z');
const T3 = new Date('2026-12-03T03:00:00.000Z');
const ALL_ON = profileWith(REPO_SCANNERS);

let root: string;
let ext: string; // the directory the admin is given: <root>/ext/current -> gen-1
let gen1: string;

async function writeProfile(gen: string, name: string, runs: { at: Date; fail?: boolean }[], prefix = 'secpatrol'): Promise<void> {
  const stateDir = join(gen, prefix);
  for (const r of runs) {
    await runInto({
      stateDir,
      outDir: join(root, 'out', name),
      name,
      profile: ALL_ON,
      executor: repoExecutor(r.fail ? { fail: REPO_SCANNERS } : {}),
      now: r.at,
    });
  }
}

beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), 'secpatrol-ext-'));
  gen1 = join(root, 'ext', 'gen-20261203T000000Z-aaaaaa');
  mkdirSync(gen1, { recursive: true });
  ext = join(root, 'ext', 'current');
  symlinkSync(gen1, ext);
});
afterEach(() => rmSync(root, { recursive: true, force: true }));

describe('ExternalStore: results and §3.5 staleness for external profiles', () => {
  it('lists every valid profile with counts, the last scan and the two-day rule', async () => {
    await writeProfile(gen1, 'ci-app', [{ at: T1 }, { at: T2 }]);
    await writeProfile(gen1, 'ci-old', [{ at: new Date('2026-11-20T03:00:00.000Z') }]);
    mkdirSync(join(gen1, 'secpatrol', '_bad name'), { recursive: true });
    const now = T2.getTime() + 60 * 60 * 1000;
    const store = new ExternalStore({ dir: ext, now: () => now });
    const list = store.list();
    expect(list.map((p) => p.profile)).toEqual(['ci-app', 'ci-old']);
    const app = list[0]!;
    expect(app.lastScannedAt).toBe(T2.toISOString());
    expect(app.stale).toBe(false);
    expect(app.neverScanned).toBe(false);
    expect(app.open).toBeGreaterThan(0);
    expect(app.new + app.existing).toBe(app.open);
    expect(list[1]!.stale).toBe(true);
    const detail = store.get('ci-app')!;
    expect(detail.findings.length).toBe(detail.summary.open);
    expect(detail.findings.every((f) => f.mark === 'new' || f.mark === 'existing')).toBe(true);
    expect(store.get('nope')).toBeNull();
    expect(store.get('../x')).toBeNull();
  });

  it('staleness follows the clock of the request, not of the load', async () => {
    await writeProfile(gen1, 'ci-app', [{ at: T1 }]);
    let now = T1.getTime() + 3600_000;
    const store = new ExternalStore({ dir: ext, now: () => now });
    expect(store.list()[0]!.stale).toBe(false);
    now = T1.getTime() + EXTERNAL_STALE_MS + 1000;
    expect(store.list()[0]!.stale).toBe(true);
    expect(externalStaleness(T1.toISOString(), T1.getTime() + EXTERNAL_STALE_MS).stale).toBe(false);
    expect(externalStaleness(null, 0)).toEqual({ neverScanned: true, stale: true });
  });

  it('a run in which no scanner finished does not reset staleness (the index entry is skipped)', async () => {
    await writeProfile(gen1, 'ci-app', [{ at: T1 }, { at: T3, fail: true }]);
    const lp = loadProfile(join(gen1, 'secpatrol'), 'ci-app');
    expect(lp.index!.runs.some((r) => r.runAt === T3.toISOString() && r.scanners.ran.length === 0)).toBe(true);
    expect(lastScannedOf(lp)).toBe(T1.toISOString());
    // T1 is Dec 1 03:00; "now" is Dec 3 02:00, 47 hours later: the failed run of Dec 3 03:00 changes nothing.
    const store = new ExternalStore({ dir: ext, now: () => T3.getTime() - 3600_000 });
    expect(store.list()[0]!.lastScannedAt).toBe(T1.toISOString());
    expect(store.list()[0]!.stale).toBe(false);
    const later = new ExternalStore({ dir: ext, now: () => T3.getTime() + 3600_000 });
    expect(later.list()[0]!.stale, 'two days and an hour after the last finished scan').toBe(true);
  });

  it('an index with no finished scan means never scanned, even when the report has a date', async () => {
    await writeProfile(gen1, 'ci-never', [{ at: T1, fail: true }]);
    const store = new ExternalStore({ dir: ext, now: () => T1.getTime() + 1000 });
    const p = store.list()[0]!;
    expect(p.lastScannedAt).toBeNull();
    expect(p.neverScanned).toBe(true);
    expect(p.stale).toBe(true);
  });

  it('report.generatedAt is used only when runs/index.json is missing', async () => {
    await writeProfile(gen1, 'ci-app', [{ at: T2 }]);
    rmSync(join(gen1, 'secpatrol', 'ci-app', 'runs', 'index.json'));
    const store = new ExternalStore({ dir: ext, now: () => T2.getTime() + 1000 });
    const p = store.list()[0]!;
    expect(p.lastScannedAt).toBe(T2.toISOString());
    expect(p.problems).toContain('index_missing');
  });

  it('a partial run counts as scanned and is marked "some checks did not run"', async () => {
    await writeProfile(gen1, 'ci-full', [{ at: T2 }]);
    // one scanner failed: a run in which the others finished
    await runInto({
      stateDir: join(gen1, 'secpatrol'),
      outDir: join(root, 'out', 'ci-part'),
      name: 'ci-part',
      profile: ALL_ON,
      executor: repoExecutor({ fail: ['semgrep'] }),
      now: T2,
    });
    const store = new ExternalStore({ dir: ext, now: () => T2.getTime() + 1000 });
    const byName = Object.fromEntries(store.list().map((p) => [p.profile, p]));
    expect(byName['ci-part']!.partial).toBe(true);
    expect(byName['ci-part']!.lastScannedAt).toBe(T2.toISOString());
    expect(byName['ci-part']!.stale).toBe(false);
    expect(byName['ci-full']!.partial).toBe(false);
  });

  it('reads every file of one load under the one resolved generation, and re-reads when current moves (at most once a minute)', async () => {
    await writeProfile(gen1, 'ci-one', [{ at: T1 }]);
    const gen2 = join(root, 'ext', 'gen-20261203T010000Z-bbbbbb');
    mkdirSync(gen2);
    await writeProfile(gen2, 'ci-two', [{ at: T2 }]);
    let now = T2.getTime();
    const store = new ExternalStore({ dir: ext, now: () => now });
    expect(store.list().map((p) => p.profile)).toEqual(['ci-one']);
    // switch current the way `store pull` does: a new link renamed over the old one
    symlinkSync(gen2, join(root, 'ext', 'current.tmp'));
    renameSync(join(root, 'ext', 'current.tmp'), ext);
    now += 30_000;
    expect(store.list().map((p) => p.profile), 'within a minute: still the generation of the last check').toEqual(['ci-one']);
    now += 31_000;
    expect(store.list().map((p) => p.profile)).toEqual(['ci-two']);
  });

  it('a missing directory is "not available", not an error', () => {
    const store = new ExternalStore({ dir: join(root, 'nothing-here') });
    expect(store.list()).toEqual([]);
    expect(store.available).toBe(false);
  });
});

describe('ExternalStore: links placed in the directory are not followed (S-7)', () => {
  async function outsideReport(): Promise<string> {
    await runInto({ stateDir: join(root, 'outside'), outDir: join(root, 'out', 'x'), name: 'secret-profile', profile: ALL_ON, executor: repoExecutor(), now: T2 });
    return join(root, 'outside', 'secret-profile');
  }

  it('a report.json replaced by a symlink after the pull is read as missing', async () => {
    const outside = await outsideReport();
    await writeProfile(gen1, 'ci-app', [{ at: T1 }]);
    const file = join(gen1, 'secpatrol', 'ci-app', 'reports', 'report.json');
    rmSync(file);
    symlinkSync(join(outside, 'reports', 'report.json'), file);
    const store = new ExternalStore({ dir: ext, now: () => T2.getTime() });
    const p = store.get('ci-app')!;
    expect(p.summary.problems).toContain('report_missing');
    expect(p.findings).toEqual([]);
    expect(p.summary.reportAt).toBeNull();
    expect(readSafeFile(gen1, file)).toBeNull();
  });

  it('a profile folder that is a symlink to elsewhere is not listed, and its files are not read', async () => {
    const outside = await outsideReport();
    await writeProfile(gen1, 'ci-app', [{ at: T1 }]);
    symlinkSync(outside, join(gen1, 'secpatrol', 'linked'));
    const store = new ExternalStore({ dir: ext, now: () => T2.getTime() });
    expect(store.list().map((p) => p.profile)).toEqual(['ci-app']);
    expect(store.get('linked')).toBeNull();
  });

  it('a real profile folder holding a symlinked runs/ directory reads the index as missing', async () => {
    const outside = await outsideReport();
    await writeProfile(gen1, 'ci-app', [{ at: T1 }]);
    rmSync(join(gen1, 'secpatrol', 'ci-app', 'runs'), { recursive: true });
    symlinkSync(join(outside, 'runs'), join(gen1, 'secpatrol', 'ci-app', 'runs'));
    const p = new ExternalStore({ dir: ext, now: () => T2.getTime() }).get('ci-app')!;
    expect(p.summary.problems).toContain('index_missing');
  });

  it('a symlinked prefix directory lists nothing', async () => {
    const outside = await outsideReport();
    rmSync(join(gen1, 'secpatrol'), { recursive: true, force: true });
    symlinkSync(join(root, 'outside'), join(gen1, 'secpatrol'));
    expect(outside).toContain('secret-profile');
    expect(new ExternalStore({ dir: ext }).list()).toEqual([]);
  });

  it('a prefix with several levels (--path-prefix ci/store) is read from the same place', async () => {
    await writeProfile(gen1, 'deep', [{ at: T1 }], 'ci/store');
    expect(new ExternalStore({ dir: ext, prefix: 'ci/store', now: () => T1.getTime() }).list().map((p) => p.profile)).toEqual(['deep']);
    expect(new ExternalStore({ dir: ext, now: () => T1.getTime() }).list()).toEqual([]);
  });
});

// ---------------------------------------------------------------- the HTTP side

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

describe('the external API and its separation from UI projects', () => {
  let admin: StartedAdmin;
  let lines: string[];
  let sid = '';
  let csrf = '';
  let origin = '';
  const stubLauncher: ScanLauncher = { start: () => Promise.resolve({ runId: 'x' }), status: () => Promise.resolve({ state: 'idle' }) };

  async function boot(extra: Partial<Parameters<typeof startAdmin>[0]>): Promise<void> {
    lines = [];
    const scanRoot = join(root, 'target');
    mkdirSync(join(scanRoot, 'shop', 'web'), { recursive: true });
    writeFileSync(join(scanRoot, 'shop', 'web', 'package.json'), '{}');
    writeFileSync(join(scanRoot, 'shop', 'web', 'index.ts'), '');
    mkdirSync(join(scanRoot, 'shop', '.git'), { recursive: true });
    admin = await startAdmin({
      host: '127.0.0.1',
      port: 0,
      stateDir: join(root, 'state'),
      cliConfigPath: join(root, 'none.yaml'),
      log: (l) => lines.push(l),
      scryptParams: FAST,
      scanRoot,
      outRoot: join(root, 'scan-out'),
      launcher: stubLauncher,
      parentEnv: { PATH: process.env.PATH },
      ...extra,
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
    sid = /sp_session=([^;]*)/.exec(r.cookies.join('\n'))![1]!;
    csrf = ((await call(admin.port, 'GET', '/api/session', { headers: { Cookie: `sp_session=${sid}` } })).json.csrf as string);
  }
  const api = (method: string, path: string, body?: unknown): Promise<Res> => {
    const headers: Record<string, string> = { Cookie: `sp_session=${sid}` };
    if (method !== 'GET') {
      headers.Origin = origin;
      headers['X-CSRF-Token'] = csrf;
    }
    return call(admin.port, method, path, { headers, ...(body === undefined ? {} : { body }) });
  };
  afterEach(async () => {
    await admin.close();
  });

  it('without SECPATROL_ADMIN_EXTERNAL_STORE the external routes answer 404 and the session says so', async () => {
    await boot({});
    expect((await api('GET', '/api/external')).status).toBe(404);
    expect((await api('GET', '/api/external/anything')).status).toBe(404);
    expect((await api('GET', '/api/session')).json.external).toBe(false);
  });

  it('needs a session', async () => {
    await writeProfile(gen1, 'ci-app', [{ at: T1 }]);
    await boot({ externalStore: ext });
    expect((await call(admin.port, 'GET', '/api/external')).status).toBe(401);
    expect((await call(admin.port, 'GET', '/api/external/ci-app')).status).toBe(401);
  });

  it('serves the list and one result; an unknown or invalid profile name is 404; the route is read-only', async () => {
    await writeProfile(gen1, 'ci-app', [{ at: T1 }]);
    await boot({ externalStore: ext });
    expect((await api('GET', '/api/session')).json.external).toBe(true);
    const list = await api('GET', '/api/external');
    expect(list.status).toBe(200);
    expect((list.json.profiles as { profile: string }[]).map((p) => p.profile)).toEqual(['ci-app']);
    expect(list.json.available).toBe(true);
    const one = await api('GET', '/api/external/ci-app');
    expect(one.status).toBe(200);
    expect((one.json.findings as unknown[]).length).toBeGreaterThan(0);
    expect((await api('GET', '/api/external/nope')).status).toBe(404);
    expect((await api('GET', '/api/external/..%2Fx')).status).toBe(404);
    for (const m of ['POST', 'PATCH', 'DELETE']) expect([404, 405, 403]).toContain((await api(m, '/api/external/ci-app', {})).status);
  });

  it('an external profile named like a UI project does not change that project, and UI routes answer 404 for external-only names', async () => {
    await writeProfile(gen1, 'shop', [{ at: T1 }]);
    await writeProfile(gen1, 'only-elsewhere', [{ at: T1 }]);
    await boot({ externalStore: ext });
    const det = await api('POST', '/api/detect', { source: { kind: 'path', path: 'shop' } });
    expect(det.status).toBe(200);
    const created = await api('POST', '/api/projects', {
      id: 'shop',
      description: 'The UI shop',
      source: { kind: 'path', path: 'shop' },
      components: [{ name: 'web', path: 'web', languages: ['javascript'] }],
      scope: ['leaks'],
      detectionId: det.json.detectionId,
    });
    expect(created.status).toBe(201);
    const uiPage = await api('GET', '/api/projects/shop');
    expect(uiPage.status).toBe(200);
    expect((uiPage.json.project as { description: string }).description).toBe('The UI shop');
    expect((uiPage.json.results as { reportAt: string | null }).reportAt).toBeNull(); // the external 'shop' report is not its report
    expect(((await api('GET', '/api/projects')).json.projects as { id: string }[]).map((p) => p.id)).toEqual(['shop']);
    expect((await api('GET', '/api/projects/shop/findings')).json.findings).toEqual([]);
    // the same name is served by the external API with the external data
    expect((await api('GET', '/api/external/shop')).status).toBe(200);
    for (const path of ['/api/projects/only-elsewhere', '/api/projects/only-elsewhere/findings']) expect((await api('GET', path)).status, path).toBe(404);
    expect((await api('POST', '/api/projects/only-elsewhere/runs', {})).status).toBe(404);
    expect((await api('PATCH', '/api/projects/only-elsewhere', { excludePaths: [] })).status).toBe(404);
  });

  it('the admin has no write path: a copy of the directory is byte-identical after reads', async () => {
    await writeProfile(gen1, 'ci-app', [{ at: T1 }]);
    await boot({ externalStore: ext });
    const before = join(root, 'snapshot');
    cpSync(gen1, before, { recursive: true });
    await api('GET', '/api/external');
    await api('GET', '/api/external/ci-app');
    const { execFileSync } = await import('node:child_process');
    expect(execFileSync('diff', ['-r', before, gen1], { encoding: 'utf8' })).toBe('');
  });
});

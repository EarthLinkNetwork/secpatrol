// docs/specs/admin-ui-min.md §6 (POST /api/detect, /api/projects, /api/projects/:id, /api/projects/:id/runs),
// m21 "a project created from the UI has a valid projects/<id>.yaml with profile p-<id>" and m22
// "Run now produces /state/p-<id>/reports/report.json and reports in /scan-out/admin/<id>/<runId>/".
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { spawn } from 'node:child_process';
import { request } from 'node:http';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { startAdmin, type StartedAdmin } from '../../src/admin/server.js';
import type { ScryptParams } from '../../src/admin/auth.js';
import { ChildProcessLauncher, lockFile, runRecordFile } from '../../src/admin/launch.js';
import { parseConfig } from '../../src/config/schema.js';
import type { Resolver, SpawnFn } from '../../src/admin/source.js';

const FAST: ScryptParams = { N: 1024, r: 8, p: 1, keylen: 64, maxmem: 32 * 1024 * 1024 };
const MARKER = 'STDERR-MARKER-91ab';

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

let base: string;
let stateDir: string;
let outRoot: string;
let scanRoot: string;
let admin: StartedAdmin;
let lines: string[];
let origin: string;
let sid: string;
let csrf: string;
let release: string;

const resolver: Resolver = async (host) => {
  if (host === 'good.example') return ['140.82.112.3'];
  if (host === 'mixed.example') return ['140.82.112.3', '10.0.0.1'];
  throw new Error('ENOTFOUND');
};

/** A fake `git clone` (node) that makes a small repo with a package-lock.json in the clone dir. */
const fakeClone: SpawnFn = (_cmd, args, opts) =>
  spawn(
    process.execPath,
    ['-e', "const fs=require('fs');const d=process.argv[1];fs.mkdirSync(d+'/.git',{recursive:true});fs.writeFileSync(d+'/package.json','{}');fs.writeFileSync(d+'/package-lock.json','{}');fs.writeFileSync(d+'/app.ts','');", args[args.length - 1]!],
    { env: opts.env, cwd: opts.cwd, stdio: 'ignore' },
  );

function stubCli(): string {
  const p = join(base, 'cli.cjs');
  writeFileSync(
    p,
    `const fs = require('fs'); const path = require('path');
const argv = process.argv.slice(2);
const profile = argv[argv.indexOf('--profile') + 1];
const out = process.env.SECSCAN_OUT_DIR;
fs.writeFileSync(path.join(out, 'report.md'), profile);
const rep = path.join(process.env.SECSCAN_STATE_DIR, profile, 'reports');
fs.mkdirSync(rep, { recursive: true });
fs.writeFileSync(path.join(rep, 'report.json'), JSON.stringify({ profile }));
process.stderr.write(${JSON.stringify(MARKER)} + '\\n');
const wait = ${JSON.stringify(join(base, 'release'))};
const t = setInterval(() => { if (fs.existsSync(wait)) { clearInterval(t); process.exit(1); } }, 20);
`,
  );
  return p;
}

let spawnedDirs: string[] = [];

async function start(extra: Partial<Parameters<typeof startAdmin>[0]> = {}): Promise<void> {
  lines = [];
  spawnedDirs = [];
  admin = await startAdmin({
    host: '127.0.0.1',
    port: 0,
    stateDir,
    cliConfigPath: join(base, 'none.yaml'),
    log: (l) => lines.push(l),
    scryptParams: FAST,
    scanRoot,
    outRoot,
    cliPath: stubCli(),
    resolver,
    cloneOptions: { spawnFn: fakeClone, onSpawn: (_args, dir) => spawnedDirs.push(dir) },
    parentEnv: { PATH: process.env.PATH, SECPATROL_TEST_SECRET: 'x' },
    ...extra,
  });
  origin = `http://localhost:${admin.port}`;
}

async function signIn(): Promise<void> {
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

function api(method: string, path: string, body?: unknown): Promise<Res> {
  const headers: Record<string, string> = { Cookie: `sp_session=${sid}` };
  if (method !== 'GET') {
    headers.Origin = origin;
    headers['X-CSRF-Token'] = csrf;
  }
  return call(admin.port, method, path, { headers, ...(body === undefined ? {} : { body }) });
}

beforeEach(async () => {
  base = mkdtempSync(join(tmpdir(), 'secpatrol-api-'));
  stateDir = join(base, 'state');
  outRoot = join(base, 'scan-out');
  scanRoot = join(base, 'target');
  release = join(base, 'release');
  mkdirSync(join(scanRoot, 'shop', 'web'), { recursive: true });
  writeFileSync(join(scanRoot, 'shop', 'web', 'package.json'), '{}');
  writeFileSync(join(scanRoot, 'shop', 'web', 'index.ts'), '');
  mkdirSync(join(scanRoot, 'shop', '.git'));
  mkdirSync(join(scanRoot, 'blog'), { recursive: true });
  writeFileSync(join(scanRoot, 'blog', 'go.mod'), 'module x');
  await start();
  await signIn();
});
afterEach(async () => {
  writeFileSync(release, '');
  await admin.close();
  for (const id of ['shop', 'blog', 'remote']) await (admin.app.launcher as ChildProcessLauncher).settled(id);
  rmSync(base, { recursive: true, force: true });
});

const project = (id: string, source: unknown, extra: Record<string, unknown> = {}) => ({
  id,
  description: 'A shop',
  source,
  components: [{ name: 'web', path: 'web', languages: ['javascript', 'typescript'] }],
  scope: ['leaks', 'codeBugs'],
  ...extra,
});

describe('POST /api/detect', () => {
  it('detects a path source and recommends the scope', async () => {
    const r = await api('POST', '/api/detect', { source: { kind: 'path', path: 'shop' } });
    expect(r.status).toBe(200);
    expect(r.json.components).toEqual([{ name: 'web', path: 'web', languages: ['javascript', 'typescript'], fromManifest: 'web/package.json' }]);
    expect(r.json.scope).toEqual(['codeBugs', 'leaks', 'parts']);
    expect(r.json.detectionId).toMatch(/^[0-9a-f]{32}$/);
  });

  it('§10.7: answers the facts the scope step needs (gitRepo, npmLockfile)', async () => {
    const shop = await api('POST', '/api/detect', { source: { kind: 'path', path: 'shop' } });
    expect(shop.json.facts).toEqual({ gitRepo: true, npmLockfile: false });
    const blog = await api('POST', '/api/detect', { source: { kind: 'path', path: 'blog' } });
    expect(blog.json.facts).toEqual({ gitRepo: false, npmLockfile: false });
    expect(blog.json.scope).not.toContain('leaks');
    const url = await api('POST', '/api/detect', { source: { kind: 'url', url: 'https://good.example/acme/shop.git' } });
    expect(url.json.facts).toEqual({ gitRepo: true, npmLockfile: true });
  });

  it('refuses a bad path or URL with a reason code and never echoes the value', async () => {
    for (const [source, reason] of [
      [{ kind: 'path', path: '../etc' }, 'path_invalid'],
      [{ kind: 'path', path: '/etc' }, 'path_invalid'],
      [{ kind: 'path', path: 'missing' }, 'path_not_found'],
      [{ kind: 'url', url: 'http://good.example/a.git' }, 'url_invalid'],
      [{ kind: 'url', url: 'https://169.254.169.254/a.git' }, 'address_refused'],
      [{ kind: 'url', url: 'https://mixed.example/a.git' }, 'address_refused'],
      [{ kind: 'url', url: 'https://nowhere.example/a.git' }, 'resolve_failed'],
      [{ kind: 'ftp' }, 'source_invalid'],
    ] as const) {
      const r = await api('POST', '/api/detect', { source });
      expect(r.status, JSON.stringify(source)).toBe(400);
      expect(r.json).toEqual({ error: 'invalid_source', reason });
    }
  });

  it('clones a URL source for detection and removes the clone afterwards', async () => {
    const r = await api('POST', '/api/detect', { source: { kind: 'url', url: 'https://good.example/acme/shop.git' } });
    expect(r.status).toBe(200);
    expect(r.json.components).toEqual([{ name: 'app', path: '.', languages: ['javascript', 'typescript'], fromManifest: 'package.json' }]);
    expect(r.json.scope).toEqual(['codeBugs', 'leaks', 'parts']);
    // Only this request's clone dir (from onSpawn), not a count of the shared tmpdir: other test files
    // create and remove their own dirs there at the same time.
    expect(spawnedDirs.length).toBeGreaterThan(0);
    for (const d of spawnedDirs) expect(existsSync(d), d).toBe(false);
  });
});

describe('POST /api/projects', () => {
  it('creates projects/<id>.yaml with the one profile p-<id>, valid for parseConfig', async () => {
    const d = await api('POST', '/api/detect', { source: { kind: 'path', path: 'shop' } });
    const r = await api('POST', '/api/projects', project('shop', { kind: 'path', path: 'shop' }, { detectionId: d.json.detectionId, scope: ['parts', 'leaks'] }));
    expect(r.status).toBe(201);
    expect(r.json).toEqual({ id: 'shop', run: null });
    const yaml = readFileSync(join(stateDir, 'admin', 'projects', 'shop.yaml'), 'utf8');
    const parsed = parseConfig(yaml);
    expect(parsed.ok, parsed.errors.join('\n')).toBe(true);
    expect(Object.keys(parsed.config!.profiles)).toEqual(['p-shop']);
    const p = parsed.config!.profiles['p-shop']!;
    expect(p.target.repo.path).toBe(join(realScanRoot(), 'shop'));
    expect(p.notify.github_issue.enabled).toBe(false);
    // No lockfile in the folder: npm_audit is left out of "parts". osv_scanner stays: without a lockfile it runs
    // and says so in a note instead of failing (spec 2026-12-09 §B4).
    const on = Object.entries(p.scanners).filter(([, v]) => (v as { enabled: boolean }).enabled).map(([k]) => k);
    expect(on.sort()).toEqual(['gitleaks', 'osv_scanner', 'trivy_fs']);

    const g = await api('GET', '/api/projects/shop');
    expect(g.status).toBe(200);
    expect(g.json.project).toMatchObject({ id: 'shop', source: { kind: 'path', path: 'shop' }, scope: ['leaks', 'parts'] });
    expect(JSON.stringify(g.json)).not.toContain(base);
    expect(g.json.run).toEqual({ state: 'idle' });

    const list = await api('GET', '/api/projects');
    expect((list.json.projects as Array<{ id: string }>).map((x) => x.id)).toEqual(['shop']);
    const audit = readFileSync(join(stateDir, 'admin', 'audit.jsonl'), 'utf8');
    expect(audit).toContain('"event":"project.created","target":"shop"');
  });

  it('§10.7: a URL source without a known detection answers 409 detection_expired and writes nothing', async () => {
    const src = { kind: 'url', url: 'https://good.example/acme/shop.git' };
    for (const detectionId of [undefined, 'f'.repeat(32)]) {
      const r = await api('POST', '/api/projects', project('remote', src, { detectionId, scope: ['leaks'] }));
      expect(r.status).toBe(409);
      expect(r.json).toEqual({ error: 'detection_expired' });
    }
    expect(existsSync(join(stateDir, 'admin', 'projects', 'remote.json'))).toBe(false);
    expect(existsSync(join(stateDir, 'admin', 'projects', 'remote.yaml'))).toBe(false);
  });

  it('§10.7: a path source without a detection is looked at again and its facts are saved', async () => {
    const r = await api('POST', '/api/projects', project('blog', { kind: 'path', path: 'blog' }, { components: [{ name: 'app', path: '.', languages: ['go'] }], scope: ['leaks', 'codeBugs'] }));
    expect(r.status).toBe(201);
    const rec = JSON.parse(readFileSync(join(stateDir, 'admin', 'projects', 'blog.json'), 'utf8')) as Record<string, unknown>;
    expect(rec.facts).toEqual({ gitRepo: false, npmLockfile: false });
    expect(rec.scanners).toEqual(['semgrep']);
    const g = await api('GET', '/api/projects/blog');
    expect(g.json.project).toMatchObject({ scope: ['codeBugs', 'leaks'], scanners: ['semgrep'] });
  });

  it('uses the lockfile seen by the URL detection for npm_audit', async () => {
    const src = { kind: 'url', url: 'https://good.example/acme/shop.git' };
    const d = await api('POST', '/api/detect', { source: src });
    const r = await api('POST', '/api/projects', project('remote', src, { detectionId: d.json.detectionId, scope: ['parts'] }));
    expect(r.status).toBe(201);
    const p = parseConfig(readFileSync(join(stateDir, 'admin', 'projects', 'remote.yaml'), 'utf8')).config!.profiles['p-remote']!;
    expect(p.target.repo.url).toBe('https://good.example/acme/shop.git');
    expect(p.scanners.npm_audit.enabled).toBe(true);
  });

  it('ADR-0011: exclude_paths of a new project go into the generated YAML as JSON, and bad rows are refused (400, no files)', async () => {
    const rows = [
      { glob: 'e2e-targets/*', reason: 'teaching targets: "quoted" # not a comment' },
      { glob: 'tests/fixtures/*', reason: 'fake secrets' },
    ];
    const r = await api('POST', '/api/projects', project('shop', { kind: 'path', path: 'shop' }, { excludePaths: rows }));
    expect(r.status).toBe(201);
    const yaml = readFileSync(join(stateDir, 'admin', 'projects', 'shop.yaml'), 'utf8');
    expect(yaml).toContain(`exclude_paths: ${JSON.stringify(rows)}`);
    expect(parseConfig(yaml).config!.profiles['p-shop']!.target.exclude_paths).toEqual(rows);
    expect((await api('GET', '/api/projects/shop')).json.project).toMatchObject({ excludePaths: rows });
    // a project made without the field has none, and its YAML has no such line
    expect((await api('POST', '/api/projects', project('plain', { kind: 'path', path: 'shop' }))).status).toBe(201);
    expect(readFileSync(join(stateDir, 'admin', 'projects', 'plain.yaml'), 'utf8')).not.toContain('exclude_paths');
    expect((await api('GET', '/api/projects/plain')).json.project).toMatchObject({ excludePaths: [] });
    for (const bad of [[{ glob: '*.ts', reason: 'x' }], [{ glob: 'a/*', reason: '' }], 'a/*', [{ glob: 'a/*', reason: 'x', extra: 1 }]]) {
      expect(await api('POST', '/api/projects', project('bad-one', { kind: 'path', path: 'shop' }, { excludePaths: bad }))).toMatchObject({
        status: 400,
        json: { error: 'invalid_input', fields: ['excludePaths'] },
      });
    }
    expect(existsSync(join(stateDir, 'admin', 'projects', 'bad-one.json'))).toBe(false);
  });

  it('ADR-0011: PATCH changes only the exclude_paths of an existing project: add, remove, YAML rewritten, others untouched', async () => {
    expect((await api('POST', '/api/projects', project('shop', { kind: 'path', path: 'shop' }))).status).toBe(201);
    expect((await api('POST', '/api/projects', { ...project('blog', { kind: 'path', path: 'blog' }), components: [{ name: 'app', path: '.', languages: ['go'] }] })).status).toBe(201);
    const files = (id: string) => ({ yaml: join(stateDir, 'admin', 'projects', `${id}.yaml`), json: join(stateDir, 'admin', 'projects', `${id}.json`) });
    const blogBefore = [readFileSync(files('blog').yaml, 'utf8'), readFileSync(files('blog').json, 'utf8')];
    const shopJsonBefore = JSON.parse(readFileSync(files('shop').json, 'utf8')) as Record<string, unknown>;

    const rows = [{ glob: 'e2e-targets/*', reason: 'teaching targets' }];
    const add = await api('PATCH', '/api/projects/shop', { excludePaths: rows });
    expect(add).toMatchObject({ status: 200, json: { project: { id: 'shop', excludePaths: rows } } });
    expect(parseConfig(readFileSync(files('shop').yaml, 'utf8')).config!.profiles['p-shop']!.target.exclude_paths).toEqual(rows);
    const shopJson = JSON.parse(readFileSync(files('shop').json, 'utf8')) as Record<string, unknown>;
    expect({ ...shopJson, excludePaths: shopJsonBefore.excludePaths }).toEqual(shopJsonBefore); // nothing else changed
    expect((await api('GET', '/api/projects/shop')).json.project).toMatchObject({ excludePaths: rows });

    const remove = await api('PATCH', '/api/projects/shop', { excludePaths: [] });
    expect(remove.status).toBe(200);
    expect(readFileSync(files('shop').yaml, 'utf8')).not.toContain('exclude_paths');
    expect((await api('GET', '/api/projects/shop')).json.project).toMatchObject({ excludePaths: [] });

    expect([readFileSync(files('blog').yaml, 'utf8'), readFileSync(files('blog').json, 'utf8')]).toEqual(blogBefore);
    expect(readFileSync(join(stateDir, 'admin', 'audit.jsonl'), 'utf8')).toContain('"event":"project.excludes_changed","target":"shop"');
  });

  it('ADR-0011: PATCH refuses bad rows (400, nothing written), a missing field, an unknown project (404) and a missing CSRF token (403)', async () => {
    expect((await api('POST', '/api/projects', project('shop', { kind: 'path', path: 'shop' }, { excludePaths: [{ glob: 'a/*', reason: 'keep' }] }))).status).toBe(201);
    const yaml = join(stateDir, 'admin', 'projects', 'shop.yaml');
    const before = readFileSync(yaml, 'utf8');
    for (const bad of [[{ glob: '*.ts', reason: 'x' }], [{ glob: 'a/*', reason: '' }], 'a/*', [{ glob: 'a/*', reason: 'x', extra: 1 }], undefined]) {
      expect(await api('PATCH', '/api/projects/shop', bad === undefined ? {} : { excludePaths: bad }), JSON.stringify(bad)).toMatchObject({
        status: 400,
        json: { error: 'invalid_input', fields: ['excludePaths'] },
      });
    }
    expect(readFileSync(yaml, 'utf8')).toBe(before);
    expect((await api('PATCH', '/api/projects/nope', { excludePaths: [] })).status).toBe(404);
    // no CSRF header, and a wrong one
    const noCsrf = await call(admin.port, 'PATCH', '/api/projects/shop', { headers: { Cookie: `sp_session=${sid}`, Origin: origin }, body: { excludePaths: [] } });
    expect(noCsrf).toMatchObject({ status: 403, json: { error: 'csrf' } });
    const wrong = await call(admin.port, 'PATCH', '/api/projects/shop', { headers: { Cookie: `sp_session=${sid}`, Origin: origin, 'X-CSRF-Token': 'x'.repeat(40) }, body: { excludePaths: [] } });
    expect(wrong.status).toBe(403);
    // no session
    const anon = await call(admin.port, 'PATCH', '/api/projects/shop', { headers: { Origin: origin }, body: { excludePaths: [] } });
    expect(anon.status).toBe(401);
    expect(readFileSync(yaml, 'utf8')).toBe(before);
  });

  it('ADR-0011: PATCH answers 409 while a scan of that project is queued or running, and works once it ends', async () => {
    const r = await api('POST', '/api/projects', project('shop', { kind: 'path', path: 'shop' }, { runNow: true }));
    expect(r.status).toBe(201);
    expect(await api('PATCH', '/api/projects/shop', { excludePaths: [] })).toMatchObject({ status: 409, json: { error: 'already_running' } });
    writeFileSync(release, '');
    await (admin.app.launcher as ChildProcessLauncher).settled('shop');
    expect((await api('PATCH', '/api/projects/shop', { excludePaths: [{ glob: 'a/*', reason: 'r' }] })).status).toBe(200);
  });

  it('refuses a taken id (409), an id whose state folder exists (409), bad fields (400) and a bad source (400)', async () => {
    expect((await api('POST', '/api/projects', project('shop', { kind: 'path', path: 'shop' }))).status).toBe(201);
    expect(await api('POST', '/api/projects', project('shop', { kind: 'path', path: 'shop' }))).toMatchObject({ status: 409, json: { error: 'exists' } });
    mkdirSync(join(stateDir, 'p-taken'));
    expect(await api('POST', '/api/projects', project('taken', { kind: 'path', path: 'shop' }))).toMatchObject({ status: 409, json: { error: 'exists' } });
    expect(await api('POST', '/api/projects', project('Bad', { kind: 'path', path: 'shop' }))).toMatchObject({ status: 400, json: { error: 'invalid_input', fields: ['id'] } });
    expect(await api('POST', '/api/projects', project('ok-id', { kind: 'path', path: '../x' }))).toMatchObject({ status: 400, json: { error: 'invalid_source', reason: 'path_invalid' } });
    expect(existsSync(join(stateDir, 'admin', 'projects', 'ok-id.json'))).toBe(false);
  });
});

function realScanRoot(): string {
  return realpathSync(scanRoot);
}

describe('runs', () => {
  it('"Run now" writes /state/p-<id>/reports/report.json and <out>/admin/<id>/<runId>/; a second start is 409', async () => {
    const r = await api('POST', '/api/projects', project('shop', { kind: 'path', path: 'shop' }, { runNow: true }));
    expect(r.status).toBe(201);
    const runId = (r.json.run as { runId: string }).runId;
    expect(runId).toBeTruthy();
    expect(await api('POST', '/api/projects/shop/runs', {})).toMatchObject({ status: 409, json: { error: 'already_running' } });
    expect(((await api('GET', '/api/projects/shop')).json.run as { state: string }).state).toMatch(/queued|running/);
    writeFileSync(release, '');
    await (admin.app.launcher as ChildProcessLauncher).settled('shop');
    const g = await api('GET', '/api/projects/shop');
    expect(g.json.run).toMatchObject({ runId, state: 'done', reason: 'ok' });
    expect(JSON.stringify(g.json)).not.toContain(MARKER);
    expect(existsSync(join(stateDir, 'p-shop', 'reports', 'report.json'))).toBe(true);
    expect(readFileSync(join(outRoot, 'admin', 'shop', runId, 'report.md'), 'utf8')).toBe('p-shop');
    const again = await api('POST', '/api/projects/shop/runs', {});
    expect(again.status).toBe(202);
    expect(again.json.runId).not.toBe(runId);
    expect(readFileSync(join(stateDir, 'admin', 'audit.jsonl'), 'utf8').match(/"event":"run.started"/g)).toHaveLength(2);
  });

  it('two projects started at once keep their reports apart', async () => {
    expect((await api('POST', '/api/projects', project('shop', { kind: 'path', path: 'shop' }))).status).toBe(201);
    const blog = { ...project('blog', { kind: 'path', path: 'blog' }), components: [{ name: 'app', path: '.', languages: ['go'] }] };
    expect((await api('POST', '/api/projects', blog)).status).toBe(201);
    const [a, b] = await Promise.all([api('POST', '/api/projects/shop/runs', {}), api('POST', '/api/projects/blog/runs', {})]);
    expect(a!.status).toBe(202);
    expect(b!.status).toBe(202);
    writeFileSync(release, '');
    const l = admin.app.launcher as ChildProcessLauncher;
    await Promise.all([l.settled('shop'), l.settled('blog')]);
    for (const [id, res] of [['shop', a!], ['blog', b!]] as const) {
      const runId = res.json.runId as string;
      expect(readFileSync(join(outRoot, 'admin', id, runId, 'report.md'), 'utf8')).toBe(`p-${id}`);
      expect(JSON.parse(readFileSync(join(stateDir, `p-${id}`, 'reports', 'report.json'), 'utf8'))).toEqual({ profile: `p-${id}` });
    }
  });

  it('unknown project → 404; without a session → 401', async () => {
    expect(await api('POST', '/api/projects/nope/runs', {})).toMatchObject({ status: 404, json: { error: 'not_found' } });
    expect(await api('GET', '/api/projects/nope')).toMatchObject({ status: 404 });
    expect((await call(admin.port, 'GET', '/api/projects/shop')).status).toBe(401);
  });

  it('close() stops the running scans before it releases the service lock', async () => {
    expect((await api('POST', '/api/projects', project('shop', { kind: 'path', path: 'shop' }, { runNow: true }))).status).toBe(201);
    const runId = ((await api('GET', '/api/projects/shop')).json.run as { runId: string }).runId;
    expect(existsSync(lockFile(stateDir, 'shop'))).toBe(true);
    await admin.close();
    // The run was killed and settled before close() returned: no lock, no record left "running".
    expect(existsSync(lockFile(stateDir, 'shop'))).toBe(false);
    const rec = JSON.parse(readFileSync(runRecordFile(stateDir, 'shop', runId), 'utf8')) as { state: string };
    expect(rec.state).toBe('failed');
    await start();
  });

  it('a restart clears a left-over lock and marks the unfinished run failed / admin_restarted', async () => {
    expect((await api('POST', '/api/projects', project('shop', { kind: 'path', path: 'shop' }, { runNow: true }))).status).toBe(201);
    const runId = ((await api('GET', '/api/projects/shop')).json.run as { runId: string }).runId;
    await admin.close();
    // Simulated crash: the lock and a "running" record are left behind as if the service had died.
    const file = runRecordFile(stateDir, 'shop', runId);
    const rec = JSON.parse(readFileSync(file, 'utf8')) as Record<string, unknown>;
    writeFileSync(file, JSON.stringify({ ...rec, state: 'running', reason: 'ok', endedAt: null }));
    writeFileSync(lockFile(stateDir, 'shop'), JSON.stringify({ runId }));
    await start();
    expect(existsSync(lockFile(stateDir, 'shop'))).toBe(false);
    expect(lines.some((l) => l.includes('admin_restarted'))).toBe(true);
    // The session survives the restart (it is on disk); the API shows the fixed code.
    expect((await api('GET', '/api/projects/shop')).json.run).toMatchObject({ runId, state: 'failed', reason: 'admin_restarted' });
  });
});

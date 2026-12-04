// tier: A — docs/specs/admin-ui-min.md §8.2 (second bullet), m25: the admin UI from a FRESH CLONE, in a real
// browser (chromium via playwright) against the real container (`docker compose up -d admin`):
// git clone → SCAN_TARGET = a git copy of e2e-targets/vuln-repo → `docker compose -f docker/compose.yaml up -d
// --build admin` on a free port under its own compose project → healthy → setup token from `docker compose logs
// admin` → setup screen → sign out → login → "Add project" wizard (path source, detected languages, scope "leaked
// secrets" only, review, create with "run now") → wait for the run → the project page shows severity counts and
// the findings list with new/existing marks, equal to the run's report.json → sign out returns to login → an API
// call without the cookie gets 401. Once in `en` and once in `ja`, each under its own compose project, which is
// removed with `down -v` at the end. Also: the port answers on 127.0.0.1, and `docker compose config` with an
// empty environment publishes no other address for `admin` (G-1).
// Check against the mock (pass line (2) of §8.2): on each screen the "Kept" elements of §5.1 are in the DOM
// (found by the mock's class names and the text of their key) and the "Removed" ones are not. Screenshots are
// written to a temporary dir for human review only.
//
// The clone source is SECPATROL_E2E_REPO (a git URL or a local dir); by default the tree this file is in. When
// that tree is not a git root (a sub-folder of a bigger repo), its files are copied into a temporary dir and
// committed there first, so the test always starts from `git clone`.
// Needs docker with compose v2. Run: npx vitest run -c vitest.browser.config.ts tests/browser/admin.browser.ts
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { spawn, spawnSync, type ChildProcess } from 'node:child_process';
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync } from 'node:fs';
import { createServer, request } from 'node:http';
import { hostname, networkInterfaces, tmpdir } from 'node:os';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { chromium, type Browser, type Page } from 'playwright';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
const SOURCE = process.env.SECPATROL_E2E_REPO || ROOT;
const PASSWORD = 'fictional horse battery staple';
const EMAIL = 'admin@example.com';
const ADMIN_NAME = 'Fictional Admin';
const PROJECT_ID = 'vuln-shop';
const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'] as const;
/**
 * Who owns a compose project of this test: SECPATROL_E2E_OWNER (CI sets the run id) or this host's
 * name. Left-overs are only removed for the same owner, so a run on another host or container that
 * shares the docker engine (another pid namespace) is never touched.
 */
const OWNER = (process.env.SECPATROL_E2E_OWNER || hostname()).toLowerCase().replace(/[^a-z0-9]/g, '').slice(0, 24) || 'local';
const RUN_ID = `${process.pid}-${Date.now().toString(36)}`;
const TOKEN_RE = /SETUP-[A-Z0-9]{4}-[A-Z0-9]{4}/g;
/** Each docker call of Stack.diagnose: short, so a hung docker cannot turn the assertion into a test timeout. */
const DIAG_TIMEOUT = 20_000;
/** Where a removed element would show its name: headings, table headers, buttons, tabs, field labels, legends. */
const CONTROLS = 'main :is(h1, h2, h3, th, button, [role=tab], label, legend, .stp)';

type Catalog = Record<string, string>;
type Locale = 'en' | 'ja';

let work: string;
let clone: string;
let shots: string;
let browser: Browser;
/** Every compose project this file started; each is removed with `down -v` in afterAll. */
const projects = new Set<string>();

function run(cmd: string, args: string[], opts: { cwd?: string; env?: NodeJS.ProcessEnv; timeout?: number } = {}): { status: number; stdout: string; stderr: string } {
  const r = spawnSync(cmd, args, { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, ...opts });
  return { status: r.status ?? -1, stdout: r.stdout ?? '', stderr: r.stderr ?? (r.error ? String(r.error) : '') };
}

/** The running `compose up`, so that a signal can stop it before the clean-up. */
let upChild: ChildProcess | null = null;

function runAsync(cmd: string, args: string[], opts: { cwd: string; env: NodeJS.ProcessEnv }, timeout: number): Promise<{ status: number; stdout: string; stderr: string }> {
  return new Promise((resolve) => {
    const child = spawn(cmd, args, { ...opts, stdio: ['ignore', 'pipe', 'pipe'] });
    upChild = child;
    let stdout = '';
    let stderr = '';
    child.stdout!.on('data', (d: Buffer) => { stdout = (stdout + d.toString()).slice(-64 * 1024); });
    child.stderr!.on('data', (d: Buffer) => { stderr = (stderr + d.toString()).slice(-64 * 1024); });
    const timer = setTimeout(() => child.kill('SIGKILL'), timeout);
    const done = (status: number, extra = ''): void => {
      clearTimeout(timer);
      if (upChild === child) upChild = null;
      resolve({ status, stdout, stderr: stderr + extra });
    };
    child.on('error', (e) => done(-1, String(e)));
    child.on('close', (code) => done(code ?? -1));
  });
}

function git(cwd: string, args: string[]): string {
  const r = run('git', ['-c', 'user.name=fixture', '-c', 'user.email=fixture@example.invalid', '-c', 'commit.gpgsign=false', ...args], { cwd });
  if (r.status !== 0) throw new Error(`git ${args[0]} failed: ${r.stderr}`);
  return r.stdout;
}

/** The git URL to clone: SOURCE itself, or a one-commit copy of its files when it is not a git root. */
function cloneSource(): string {
  if (!existsSync(SOURCE)) return SOURCE; // a URL
  const top = run('git', ['rev-parse', '--show-toplevel'], { cwd: SOURCE });
  if (top.status === 0 && resolve(top.stdout.trim()) === resolve(SOURCE)) return SOURCE;
  // Not a git root: copy the files git would keep (tracked + untracked, not ignored), or, outside any repo,
  // everything but the build output and installed packages.
  const copy = join(work, 'source');
  mkdirSync(copy);
  if (top.status === 0) {
    const files = run('git', ['ls-files', '-z', '--cached', '--others', '--exclude-standard'], { cwd: SOURCE }).stdout.split('\0').filter(Boolean);
    for (const f of files) {
      if (!existsSync(join(SOURCE, f))) continue; // deleted in the working tree
      mkdirSync(dirname(join(copy, f)), { recursive: true });
      cpSync(join(SOURCE, f), join(copy, f));
    }
  } else {
    const skip = new Set(['node_modules', 'dist', '.git', 'secscan-out', '.secscan']);
    cpSync(SOURCE, copy, { recursive: true, filter: (p) => !relative(SOURCE, p).split('/').some((s) => skip.has(s)) });
  }
  git(copy, ['init', '-q', '-b', 'main']);
  git(copy, ['add', '-A']);
  git(copy, ['commit', '-q', '-m', 'admin browser test source']);
  return copy;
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

/** One HTTP call with nothing but the given headers (no cookie unless given). */
function call(host: string, port: number, method: string, path: string, headers: Record<string, string> = {}): Promise<{ status: number; text: string }> {
  return new Promise((done, fail) => {
    const req = request({ host, port, path, method, headers, timeout: 5_000 }, (res) => {
      let text = '';
      res.setEncoding('utf8');
      res.on('data', (c: string) => (text += c));
      res.on('end', () => done({ status: res.statusCode ?? 0, text }));
    });
    req.on('timeout', () => req.destroy(new Error('timeout')));
    req.on('error', fail);
    req.end();
  });
}

function loadCatalog(path: string): Catalog {
  return JSON.parse(readFileSync(path, 'utf8')) as Catalog;
}

function fill(s: string, vars: Record<string, string | number>): string {
  return s.replace(/\{(\w+)\}/g, (m, k: string) => (vars[k] === undefined ? m : String(vars[k])));
}

/** A compose project of this file: one admin service on its own port, state and scan target. */
class Stack {
  readonly name: string;
  port = 0;
  constructor(readonly locale: Locale) {
    this.name = `${PROJECT_PREFIX}${OWNER}-${RUN_ID}-${locale}`.toLowerCase().replace(/[^a-z0-9_-]/g, '-');
  }
  /** The scan target of this project (under the work dir, made in beforeAll). */
  get target(): string {
    return join(work, `target-${this.locale}`);
  }
  /**
   * The image this project builds, named after the project: compose's default is the published
   * ghcr.io/earthlinknetwork/secpatrol:main, which a test build must not overwrite on a developer's
   * machine. `down --rmi all` removes it again.
   */
  get image(): string {
    return `secpatrol-e2e-${this.name}:local`;
  }

  compose(args: string[], timeout = 120_000): { status: number; stdout: string; stderr: string } {
    return run('docker', ['compose', '-f', join(clone, 'docker', 'compose.yaml'), '-p', this.name, ...args], {
      cwd: clone,
      timeout,
      env: { ...process.env, SCAN_TARGET: this.target, SECPATROL_ADMIN_PORT: String(this.port), SECPATROL_IMAGE: this.image },
    });
  }
  async up(): Promise<void> {
    // The scan target: a one-commit git copy of vuln-repo (gitleaks reads git history).
    cpSync(join(clone, 'e2e-targets', 'vuln-repo'), this.target, { recursive: true });
    git(this.target, ['init', '-q', '-b', 'main']);
    git(this.target, ['add', '-A']);
    git(this.target, ['commit', '-q', '-m', 'fixture']);
    this.port = await freePort();
    projects.add(this.name);
    // Not spawnSync: a signal during the long build must be able to stop it and take the stack down.
    const r = await runAsync(
      'docker',
      ['compose', '-f', join(clone, 'docker', 'compose.yaml'), '-p', this.name, 'up', '-d', '--build', '--wait', '--wait-timeout', '600', 'admin'],
      { cwd: clone, env: { ...process.env, SCAN_TARGET: this.target, SECPATROL_ADMIN_PORT: String(this.port), SECPATROL_IMAGE: this.image } },
      40 * 60_000,
    );
    if (r.status !== 0) throw new Error(`compose up failed (${r.status}): ${r.stderr.slice(-4000)}`);
  }
  /** The setup token the service printed once to its log (never printed by this test). */
  setupToken(): string {
    const logs = this.compose(['logs', '--no-color', 'admin']).stdout;
    const all = logs.match(TOKEN_RE) ?? [];
    if (!all.length) throw new Error('no setup token in `docker compose logs admin`');
    return all[all.length - 1]!;
  }
  readReport(): { generatedAt: string; scannersRun: string[]; counts: { new: number; continuing: number }; findings: { severity: string; diffState: string; title: string }[] } {
    const r = this.compose(['exec', '-T', 'admin', 'cat', `/state/p-${PROJECT_ID}/reports/report.json`]);
    if (r.status !== 0) throw new Error(`cannot read report.json: ${r.stderr}`);
    return JSON.parse(r.stdout) as ReturnType<Stack['readReport']>;
  }
  /**
   * What a failed run left behind, for the assertion message: the run records, the failed scanners
   * of report.json and the end of the admin log (setup tokens masked). Never throws.
   */
  diagnose(): string {
    const out: string[] = [];
    const runs = this.compose(['exec', '-T', 'admin', 'sh', '-c', `cat /state/admin/runs/${PROJECT_ID}/*.json 2>&1`], DIAG_TIMEOUT);
    out.push(`run records:\n${(runs.stdout + runs.stderr).slice(-2000)}`);
    const rep = this.compose(['exec', '-T', 'admin', 'cat', `/state/p-${PROJECT_ID}/reports/report.json`], DIAG_TIMEOUT);
    if (rep.status === 0) {
      try {
        const j = JSON.parse(rep.stdout) as { scannersRun?: string[]; scannersFailed?: { scanner: string; reason?: string }[] };
        out.push(`scanners run: ${JSON.stringify(j.scannersRun ?? [])}`);
        out.push(`scanners failed: ${JSON.stringify(j.scannersFailed ?? []).slice(0, 3000)}`);
      } catch (e) {
        out.push(`report.json is unreadable: ${String(e)}`);
      }
    } else {
      out.push(`no report.json: ${rep.stderr.slice(-500)}`);
    }
    const logs = this.compose(['logs', '--no-color', '--tail', '80', 'admin'], DIAG_TIMEOUT);
    out.push(`admin log (last 80 lines):\n${(logs.stdout + logs.stderr).replace(TOKEN_RE, 'SETUP-****-****').slice(-6000)}`);
    return out.join('\n');
  }
  down(): void {
    const r = this.compose(['down', '-v', '--rmi', 'all', '--remove-orphans'], 300_000);
    if (r.status !== 0) process.stderr.write(`compose down of ${this.name} failed: ${r.stderr}\n`);
    else projects.delete(this.name);
  }
}

const PROJECT_PREFIX = 'secpatrol-admin-e2e-';

/** Is the process with this pid still running (a test run that may still use its compose project)? */
function alive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (e) {
    return (e as NodeJS.ErrnoException).code === 'EPERM';
  }
}

/** `down -v` of every compose project this test made, without a compose file (by project name). */
function downAll(): void {
  for (const name of [...projects]) {
    const r = run('docker', ['compose', '-p', name, 'down', '-v', '--rmi', 'all', '--remove-orphans'], { timeout: 300_000 });
    if (r.status === 0) projects.delete(name);
    else process.stderr.write(`compose down of ${name} failed: ${r.stderr}\n`);
  }
}

/**
 * Left-overs of an earlier run that was killed before afterAll (a guard, a cancelled job): compose
 * projects with our prefix and our owner whose test process is gone. A project of a run that is
 * still going (its pid is alive) and a project of another owner are left alone.
 */
function downLeftovers(): void {
  const r = run('docker', ['compose', 'ls', '--all', '--format', 'json']);
  if (r.status !== 0) return;
  for (const { Name } of JSON.parse(r.stdout || '[]') as { Name: string }[]) {
    const m = new RegExp(`^${PROJECT_PREFIX}${OWNER}-(\\d+)-`).exec(Name);
    if (!m || alive(Number(m[1]))) continue;
    const d = run('docker', ['compose', '-p', Name, 'down', '-v', '--rmi', 'all', '--remove-orphans'], { timeout: 300_000 });
    if (d.status !== 0) process.stderr.write(`compose down of the left-over ${Name} failed: ${d.stderr}\n`);
  }
}

// A signal (a load guard, Ctrl-C, a cancelled job) skips afterAll: take the containers down first.
for (const sig of ['SIGTERM', 'SIGINT', 'SIGHUP'] as const) {
  process.once(sig, () => {
    upChild?.kill('SIGKILL');
    downAll();
    process.exit(128 + ({ SIGHUP: 1, SIGINT: 2, SIGTERM: 15 } as const)[sig]);
  });
}

beforeAll(() => {
  downLeftovers();
  // Work dirs of earlier local runs (only their screenshots are left) are removed after a day.
  for (const n of readdirSync(tmpdir())) {
    if (!n.startsWith('secpatrol-admin-browser-')) continue;
    const d = join(tmpdir(), n);
    try {
      if (Date.now() - statSync(d).mtimeMs > 24 * 3_600_000) rmSync(d, { recursive: true, force: true });
    } catch {
      // gone already
    }
  }
  work = mkdtempSync(join(tmpdir(), 'secpatrol-admin-browser-'));
  // CI sets SECPATROL_E2E_SHOTS (under RUNNER_TEMP) and uploads it as an artifact.
  shots = process.env.SECPATROL_E2E_SHOTS ? resolve(process.env.SECPATROL_E2E_SHOTS) : join(work, 'screenshots');
  mkdirSync(shots, { recursive: true });
  clone = join(work, 'clone');
  const r = run('git', ['clone', '-q', '--depth', '1', cloneSource(), clone], { timeout: 300_000 });
  if (r.status !== 0) throw new Error(`git clone failed: ${r.stderr}`);
}, 600_000);

afterAll(async () => {
  await browser?.close();
  downAll();
  process.stdout.write(`admin browser test: screenshots kept in ${shots}\n`);
  // The screenshots stay for human review (§8.2); everything else of the work dir goes.
  for (const d of ['clone', 'source', 'target-en', 'target-ja']) rmSync(join(work, d), { recursive: true, force: true });
}, 900_000);

describe('compose file (G-1)', () => {
  it('`docker compose config` with an empty environment publishes admin on 127.0.0.1 only', () => {
    const r = run('env', ['-i', `PATH=${process.env.PATH ?? ''}`, 'docker', 'compose', '-f', 'docker/compose.yaml', 'config', '--format', 'json'], { cwd: clone });
    expect(r.status, r.stderr).toBe(0);
    const cfg = JSON.parse(r.stdout) as { services: Record<string, { ports?: { host_ip?: string; published?: string; target?: number }[]; networks?: Record<string, unknown> }> };
    const ports = cfg.services.admin?.ports ?? [];
    expect(ports).toHaveLength(1);
    expect(ports.map((p) => p.host_ip)).toEqual(['127.0.0.1']);
    expect(ports[0]?.target).toBe(8787);
    expect(Object.keys(cfg.services.admin?.networks ?? {})).toEqual(['admin-net']);
    for (const [name, svc] of Object.entries(cfg.services)) {
      if (name !== 'admin') expect(Object.keys(svc.networks ?? {}), name).not.toContain('admin-net');
    }
  });
});

describe.each(['en', 'ja'] as const)('admin UI from a fresh clone, locale %s', (locale) => {
  const stack = new Stack(locale);
  let ui: Catalog;
  let mock: Catalog;
  let page: Page;
  const errors: string[] = [];

  /** The shipped text of a key (admin-ui/i18n), with {vars}. */
  const t = (key: string, vars: Record<string, string | number> = {}): string => {
    const s = ui[key];
    if (s === undefined) throw new Error(`no key ${key} in the ${locale} catalog`);
    return fill(s, vars);
  };
  /** The mock's text of a key (docs/mocks/admin-ui/i18n); for kept keys it must equal the shipped one. */
  const mt = (key: string): string => {
    const s = mock[key];
    if (s === undefined) throw new Error(`no key ${key} in the ${locale} mock catalog`);
    return s;
  };
  const shot = async (screen: string): Promise<void> => {
    await page.screenshot({ path: join(shots, `${locale}-${screen}.png`), fullPage: true });
  };
  /** Kept: present, with the mock's text where the mock has the key. */
  const kept = async (selector: string, key?: string, vars?: Record<string, string | number>): Promise<void> => {
    const text = key ? (key.startsWith('admin.') ? t(key, vars) : fill(mt(key), vars ?? {})) : '';
    const loc = key ? page.locator(selector, { hasText: text }) : page.locator(selector);
    expect(await loc.count(), `kept: ${selector}${key ? ` "${key}"` : ''}`).toBeGreaterThan(0);
    if (key && !key.startsWith('admin.')) expect(t(key), `kept text of ${key} equals the mock`).toBe(mt(key));
  };
  const removedSel = async (selector: string): Promise<void> => {
    expect(await page.locator(selector).count(), `removed: ${selector}`).toBe(0);
  };
  /** Removed: the text of a mock key is in none of the elements matched by `within` (headings, buttons, ...). */
  const removedText = async (key: string, within = 'body'): Promise<void> => {
    const text = (await page.locator(within).allInnerTexts()).join('\n').replace(/\s+/g, ' ');
    expect(text.includes(mt(key)), `removed: "${key}" (${mt(key)}) in ${within}`).toBe(false);
  };
  const removedMockOnly = async (): Promise<void> => {
    await removedSel('.mock-banner');
    await removedSel('.mock-flag');
    await removedSel('#role-switch');
  };
  /** Kept elements of the shell (§5.1 row 1) and its removed ones. */
  const checkShell = async (): Promise<void> => {
    await kept('header.topbar');
    // §10.10: the mock's menu button (shown at 800 px and below) opens the side menu on a narrow screen.
    await kept(`header.topbar button.icon-btn.menu-btn[aria-label="${t('nav.menu')}"][aria-expanded="false"]`);
    await kept('header.topbar a.brand');
    await kept('header.topbar .top-right select#locale-picker');
    expect(await page.locator('#locale-picker option').evaluateAll((os) => os.map((o) => (o as HTMLOptionElement).value))).toEqual(['en', 'ja']);
    await kept('header.topbar .top-right button.btn.ghost', 'auth.signOut');
    await kept('nav.sidenav a', 'nav.projects');
    expect(await page.locator('nav.sidenav ul li').count(), 'nav has Projects only').toBe(1);
    const foot = await page.locator('nav.sidenav .nav-foot').innerText();
    expect(foot).toContain(t('nav.signedInAs', { name: ADMIN_NAME, role: t('role.admin') }));
    expect(foot).toMatch(/v\d+\.\d+\.\d+/);
    await removedMockOnly();
    for (const k of ['nav.findings', 'nav.runs', 'nav.reports', 'nav.tools', 'nav.integrations', 'nav.audit', 'nav.settings', 'nav.schedules', 'nav.credentials', 'nav.users']) {
      await removedText(k, 'nav.sidenav');
    }
  };

  /** §10.5: `document.title` is `{screen} - {app}`, the screen named by its key's text or the project id. */
  const expectTitle = async (screen: string): Promise<void> => {
    // The title is set when the screen renders, which can come a moment after the element the caller waited for.
    await expect.poll(() => page.title(), { message: `title of ${screen}`, timeout: 5000 }).toBe(t('admin.docTitle', { screen, app: t('app.title') }));
  };

  beforeAll(async () => {
    ui = loadCatalog(join(clone, 'admin-ui', 'i18n', `${locale}.json`));
    mock = loadCatalog(join(clone, 'docs', 'mocks', 'admin-ui', 'i18n', `${locale}.json`));
    await stack.up();
    if (!browser) {
      const executablePath = process.env.SECPATROL_CHROMIUM_PATH;
      browser = await chromium.launch(executablePath ? { executablePath } : {});
    }
    const ctx = await browser.newContext({ locale: locale === 'ja' ? 'ja-JP' : 'en-US', viewport: { width: 1280, height: 900 } });
    page = await ctx.newPage();
    page.on('pageerror', (e) => errors.push(e.message));
    page.on('console', (m) => {
      // A 401/403 answer is logged by chromium as a failed resource; that is the expected API answer.
      if (m.type() === 'error' && !/Failed to load resource/.test(m.text())) errors.push(m.text());
    });
    page.on('dialog', (d) => {
      errors.push(`dialog: ${d.message()}`);
      void d.dismiss();
    });
  }, 45 * 60_000);

  afterAll(async () => {
    await page?.context().close();
    stack.down();
  }, 600_000);

  it('the port answers on 127.0.0.1 and on no other address of this host', async () => {
    const r = await call('127.0.0.1', stack.port, 'GET', '/healthz');
    expect(r.status).toBe(200);
    const pub = stack.compose(['port', 'admin', '8787']).stdout.trim();
    expect(pub).toBe(`127.0.0.1:${stack.port}`);
    const others = Object.values(networkInterfaces())
      .flat()
      .filter((a): a is NonNullable<typeof a> => !!a && a.family === 'IPv4' && !a.internal)
      .map((a) => a.address);
    for (const addr of others) {
      const res = await call(addr, stack.port, 'GET', '/healthz').then((x) => x.status, () => 'refused');
      expect(res, `admin must not answer on ${addr}`).toBe('refused');
    }
  });

  it('setup → login → wizard → scan → project page → sign out, matching the mock', async () => {
    const base = `http://127.0.0.1:${stack.port}`;

    // ---- login before setup: the link to setup is there (Kept "link to setup").
    await page.goto(`${base}/#/login`);
    await page.locator('.auth-card h1').waitFor();
    expect(await page.evaluate(() => document.documentElement.lang)).toBe(locale);
    await expectTitle(t('auth.signInTitle'));
    await kept('.auth-card h1', 'auth.signInTitle');
    await kept('.auth-foot a[href="#/setup"]', 'auth.goSetup');
    await removedText('auth.mockHint');
    await removedMockOnly();

    // ---- setup screen.
    await page.locator('.auth-foot a[href="#/setup"]').click();
    await page.waitForURL(/#\/setup$/);
    await page.locator('.auth-card h1', { hasText: t('setup.title') }).waitFor();
    await kept('form.auth-card h1', 'setup.title');
    await kept('form.auth-card p.muted', 'setup.sub');
    await expectTitle(t('setup.title'));
    // §10.8: no start command; one logs command that works from the clone's root, with a Copy button.
    await kept('form.auth-card ol.steps li code');
    expect(await page.locator('ol.steps li code').innerText()).toBe('docker compose -f docker/compose.yaml logs admin');
    expect(await page.locator('ol.steps li').count()).toBe(3);
    await kept('ol.steps li', 'admin.setup.step1');
    await kept('ol.steps li button#setup-copy.btn.small', 'common.copy');
    await kept('ol.steps li', 'admin.setup.step2');
    await kept('ol.steps li', 'setup.step3');
    for (const k of ['setup.step1', 'setup.step2']) await removedText(k, 'ol.steps');
    for (const k of ['setup.token', 'users.name', 'auth.email', 'auth.password', 'setup.pwConfirm']) await kept('.field label', k);
    await kept('form.auth-card button.btn.primary', 'setup.create');
    await kept('.auth-foot a[href="#/login"]', 'setup.backToLogin');
    await kept('.auth-foot select#setup-locale');
    for (const k of ['setup.mockHint', 'setup.mockReset', 'setup.showFresh']) await removedText(k);
    await removedMockOnly();
    await shot('setup');

    await page.getByLabel(t('setup.token'), { exact: true }).fill(stack.setupToken());
    await page.getByLabel(t('users.name'), { exact: true }).fill(ADMIN_NAME);
    await page.getByLabel(t('auth.email'), { exact: true }).fill(EMAIL);
    await page.getByLabel(t('auth.password'), { exact: true }).fill(PASSWORD);
    await page.getByLabel(t('setup.pwConfirm'), { exact: true }).fill(PASSWORD);
    await page.locator('form.auth-card button[type=submit]').click();
    await page.waitForURL(/#\/projects$/);
    await page.locator('header.topbar').waitFor();

    // ---- sign out, then setup is closed and sign-in works.
    await page.locator('header.topbar button', { hasText: t('auth.signOut') }).click();
    await page.waitForURL(/#\/login$/);
    await page.goto(`${base}/#/setup`);
    await page.locator('.auth-card .alert.info').waitFor();
    await kept('.auth-card .alert.info', 'setup.alreadyDone');
    await page.locator('.auth-card a.btn.primary[href="#/login"]').click();
    await page.waitForURL(/#\/login$/);
    await page.locator('form.auth-card').waitFor();
    await kept('form.auth-card h1', 'auth.signInTitle');
    await kept('form.auth-card p.muted', 'auth.signInSub');
    await kept('.field label', 'auth.email');
    await kept('.field label', 'auth.password');
    await kept('form.auth-card p.help', 'auth.rateLimitNote');
    // §10.2: how to reset a forgotten password.
    await kept('form.auth-card p.help', 'admin.auth.forgot');
    expect(await page.locator('form.auth-card p.help', { hasText: t('admin.auth.forgot') }).locator('code').innerText()).toBe(
      'docker compose -f docker/compose.yaml exec admin secscan admin reset-password --email <email>',
    );
    await expectTitle(t('auth.signInTitle'));
    await kept('form.auth-card button.btn.primary.block', 'auth.signIn');
    await kept('.auth-foot select#login-locale');
    await removedText('auth.mockHint');
    await removedMockOnly();
    await shot('login');
    await page.getByLabel(t('auth.email'), { exact: true }).fill(EMAIL);
    await page.getByLabel(t('auth.password'), { exact: true }).fill(PASSWORD);
    await page.locator('form.auth-card button[type=submit]').click();
    await page.waitForURL(/#\/projects$/);

    // ---- projects (landing page after login) and the shell.
    await page.locator('main .page-head h1', { hasText: t('projects.title') }).waitFor();
    await page.locator('main .card .empty').waitFor();
    await expectTitle(t('projects.title'));
    await checkShell();
    await kept('main .page-head h1', 'projects.title');
    await kept('main .page-head .actions button.btn.primary', 'projects.add');
    for (const k of ['easy.expertShort', 'tpl.title', 'easy.cardTitle', 'projects.howTitle', 'projects.clouds', 'projects.envs']) await removedText(k, CONTROLS);
    await shot('projects-empty');

    // ---- wizard, step 1: source.
    await page.locator('main .page-head .actions button', { hasText: t('projects.add') }).click();
    await page.waitForURL(/#\/projects\/new$/);
    await page.locator('ol.stepper').waitFor();
    await kept('main .page-head h1', 'wiz.title');
    await expectTitle(t('wiz.title'));
    expect(await page.locator('ol.stepper li.stp').allInnerTexts().then((xs) => xs.map((x) => x.replace(/^\S+\s*/, '').trim()))).toEqual([
      t('wiz.step.source'),
      t('wiz.step.components'),
      t('admin.wiz.step.scope'),
      t('wiz.step.schedule'),
      t('wiz.step.review'),
    ]);
    await kept('ol.stepper li.stp.cur');
    await kept('.wiz-nav button.btn.primary', 'wiz.next');
    for (const k of ['wiz.step.clouds', 'wiz.step.envs']) await removedText(k, 'ol.stepper');
    for (const k of ['wiz.saveExit', 'tpl.title', 'project.gitCred']) await removedText(k, CONTROLS);
    await kept('.field label', 'projects.id');
    await kept('fieldset.checks.kind legend', 'wiz.srcType');
    await kept('fieldset.checks.kind label.check', 'wiz.srcRepo');
    await kept('fieldset.checks.kind label.check', 'wiz.srcPath');
    await shot('wizard-source');
    await page.getByLabel(t('projects.id'), { exact: true }).fill(PROJECT_ID);
    await page.locator('fieldset.checks.kind label.check', { hasText: t('wiz.srcPath') }).locator('input').check();
    await page.getByLabel(t('wiz.localPath'), { exact: true }).fill('.');
    await page.locator('.wiz-nav button', { hasText: t('wiz.next') }).click();

    // ---- step 2: detected languages, confirmed as detected.
    // §10.6 P2-1: a folder source is "the code", not a repository (the mock's wiz.detectTitle is not used).
    await page.locator('.subcard h3', { hasText: t('admin.wiz.detectTitle') }).waitFor();
    await kept('.subcard h3', 'admin.wiz.detectTitle');
    await removedText('wiz.detectTitle', '.subcard h3');
    await page.locator('.subcard button', { hasText: t('wiz.detect') }).click();
    await page.locator('.subcard .alert.info').waitFor({ timeout: 60_000 });
    await kept('.subcard .alert.info', 'admin.wiz.detectedN', { n: await page.locator('ul.wc-list li.wc').count() });
    const comps = page.locator('ul.wc-list li.wc');
    expect(await comps.count()).toBeGreaterThan(0);
    const checked = await comps
      .first()
      .locator('fieldset.checks label.check')
      .evaluateAll((ls) => ls.filter((l) => (l.querySelector('input') as HTMLInputElement).checked).map((l) => l.textContent));
    expect(checked).toContain(t('lang.javascript'));
    await kept('fieldset.checks legend', 'comp.langs');
    await shot('wizard-components');
    await page.locator('.wiz-nav button', { hasText: t('wiz.next') }).click();

    // ---- step 3: scope = "leaked secrets" only.
    await page.locator('ul.plan-list').waitFor();
    // §10.7: the scan target is a git copy, so its history can be read and "leaked secrets" can be chosen.
    expect(await page.locator('#wiz-scope-leaks').isDisabled()).toBe(false);
    expect((await page.locator('ul.plan-list').innerText()).includes(t('admin.wiz.leaksNoGit'))).toBe(false);
    for (const k of ['easy.plan.codeBugs', 'easy.plan.leaks', 'easy.plan.parts', 'easy.plan.infraCode']) await kept('ul.plan-list li.plan strong', k);
    for (const id of ['codeBugs', 'leaks', 'parts', 'infraCode']) {
      const box = page.locator('ul.plan-list li.plan', { has: page.locator('strong', { hasText: t(`easy.plan.${id}`) }) }).locator('input[type=checkbox]');
      if (id === 'leaks') await box.check();
      else await box.uncheck();
    }
    expect(await page.locator('ul.plan-list li.plan.on strong').allInnerTexts()).toEqual([t('easy.plan.leaks')]);
    await shot('wizard-scope');
    await page.locator('.wiz-nav button', { hasText: t('wiz.next') }).click();

    // ---- step 4: schedule (docs/specs/admin-schedule-and-external-store.md §1.1 item 1): the default is every day at 03:00.
    await page.locator('#wiz-sched-kind-daily').waitFor();
    expect(await page.locator('#wiz-sched-kind-daily').isChecked()).toBe(true);
    expect(await page.locator('#wiz-sched-time').inputValue()).toBe('03:00');
    await shot('wizard-schedule');
    await page.locator('.wiz-nav button', { hasText: t('wiz.next') }).click();

    // ---- step 5: review, create with "run now".
    await page.locator('dl.kv').waitFor();
    const dts = await page.locator('dl.kv dt').allInnerTexts();
    // The row after the places kept out of the open count (ADR-0011) is the schedule.
    expect(dts).toEqual([t('projects.id'), t('admin.wiz.source'), t('projects.components'), t('admin.wiz.scope'), t('excl.title'), t('wiz.step.schedule')]);
    expect(await page.locator('dl.kv dd').allInnerTexts()).toEqual([PROJECT_ID, '.', expect.any(String), t('easy.plan.leaks'), '—', expect.stringContaining('03:00')]);
    await kept('.alert.info', 'admin.wiz.notCovered');
    await kept('label.toggle', 'wiz.runNow');
    expect(await page.locator('label.toggle input').isChecked()).toBe(true);
    await removedSel('.yaml');
    await shot('wizard-review');
    // §10.6 P2-2: every toast from here on, to check that create with "run now" shows exactly one.
    await page.evaluate(() => {
      const w = window as unknown as { __toasts: string[] };
      w.__toasts = [];
      new MutationObserver((ms) => {
        for (const m of ms) m.addedNodes.forEach((n) => w.__toasts.push(n.textContent ?? ''));
      }).observe(document.getElementById('toasts')!, { childList: true });
    });
    const toasts = (): Promise<string[]> => page.evaluate(() => (window as unknown as { __toasts: string[] }).__toasts);
    await page.locator('.wiz-nav button.btn.primary', { hasText: t('wiz.create') }).click();
    await page.waitForURL(new RegExp(`#/projects/${PROJECT_ID}$`));

    // ---- project page: wait for the run (the page polls while it runs).
    await page.locator('main .page-head h1', { hasText: PROJECT_ID }).waitFor();
    await expectTitle(PROJECT_ID);
    await page.locator('#toasts .toast').first().waitFor();
    // The one toast names the project, not the run id (it equals the catalog text exactly).
    expect(await toasts()).toEqual([t('admin.runs.createdStarted', { id: PROJECT_ID })]);
    // §10.1: an ended run shows one of the outcome classes (a partial run never reads "succeeded").
    const ended = 'main .card .badge.run:is(.run-succeeded, .run-partial, .run-failed)';
    await page.locator(ended).first().waitFor({ timeout: 10 * 60_000 });
    // A failed screenshot must not hide the run's outcome (diagnose below).
    await shot('project-run').catch((e: unknown) => process.stderr.write(`screenshot project-run failed: ${String(e)}\n`));
    const runBadge = page.locator('main .card .badge.run').first();
    const badge = `${(await runBadge.getAttribute('class')) ?? ''}|${await runBadge.innerText()}`;
    const want = `badge run run-succeeded|${t('runStatus.succeeded')}`;
    expect(badge, badge === want ? '' : stack.diagnose()).toBe(want);
    await page.locator('ul.f-list li.f-row').first().waitFor({ timeout: 30_000 });

    const report = stack.readReport();
    const open = report.findings.filter((f) => f.diffState === 'new' || f.diffState === 'continuing');
    expect(open.length).toBeGreaterThan(0);
    expect(open.length).toBe(report.counts.new + report.counts.continuing);

    // §10.3: the run ended while the page was open: one end message with the open count in the status region.
    expect(await page.locator('#run-status[role=status][aria-live=polite]').innerText()).toBe(
      t('admin.run.ended', { n: new Intl.NumberFormat(locale).format(open.length) }),
    );
    // No toast after the one of create (the end of the run is not a toast).
    expect(await toasts()).toEqual([t('admin.runs.createdStarted', { id: PROJECT_ID })]);

    // Kept: header with "Run now" and the latest run state; severity tiles; the findings list.
    await kept('main .page-head .actions button', 'sched.runNow');
    await kept('main .card .card-head h2', 'projects.lastRun');
    await kept('main dl.kv dt', 'runs.reason');
    const lastRun = page.locator('main section.card', { has: page.locator('.card-head h2', { hasText: t('projects.lastRun') }) });
    expect(await lastRun.locator('dl.kv dt', { hasText: t('runs.reason') }).locator('xpath=following-sibling::dd[1]').innerText()).toBe(t('admin.reason.ok'));
    // §10.1: "Checks of this run": one row per scanner of the chosen scope (leaks → gitleaks), and it ran.
    expect(report.scannersRun).toContain('gitleaks');
    await kept('main .card h3', 'admin.run.checks');
    const checks = lastRun.locator('table.tbl');
    expect(await checks.locator('thead th').allInnerTexts()).toEqual([t('admin.run.check'), t('admin.run.scopeCol'), t('admin.run.result'), t('runs.reason')]);
    const checkRows = await checks.locator('tbody tr').evaluateAll((trs) =>
      trs.map((tr) => Array.from(tr.querySelectorAll('td')).map((td) => `${td.querySelector('.badge')?.className ?? ''}|${td.textContent ?? ''}`)),
    );
    expect(checkRows).toEqual([[`|${t('admin.scanner.gitleaks')}`, `|${t('easy.plan.leaks')}`, `badge cell cell-ran|${t('cell.ran')}`, '|—']]);
    // A complete run: no partial or none-ran warning.
    const mainText = await page.locator('main').innerText();
    for (const k of ['admin.results.partialNote', 'admin.results.noneNote', 'admin.run.partial', 'admin.run.noneRan']) {
      expect(mainText.includes(t(k)), `not shown: ${k}`).toBe(false);
    }
    // §10.6 P2-5: source, components and checks under "What is scanned".
    await kept('main .card .card-head h2', 'admin.project.what');
    expect(await page.locator('.tiles .tile.sev-tile').count()).toBe(5);
    for (const s of SEVERITIES) {
      const tile = page.locator(`.tiles .tile.sev-tile.sev-${s}`);
      expect(await tile.locator('.tile-label').innerText()).toBe(t(`sev.${s}`));
      const want = open.filter((f) => f.severity === s);
      expect(await tile.locator('.tile-num').innerText(), `tile ${s}`).toBe(new Intl.NumberFormat(locale).format(want.length));
      expect(await tile.locator('.tile-sub').innerText(), `tile ${s} new`).toBe(
        t('overview.newCount', { n: new Intl.NumberFormat(locale).format(want.filter((f) => f.diffState === 'new').length) }),
      );
    }
    await kept('main .card .card-head h2', 'findings.list');
    expect(await page.locator('.f-head .muted').innerText()).toBe(t('ff.count', { n: new Intl.NumberFormat(locale).format(open.length) }));
    // §10.9: above the list, the text is the tool's own (English) and the most urgent come first.
    const results = page.locator('main section.card', { has: page.locator('.card-head h2', { hasText: t('findings.list') }) });
    expect(await results.locator('p.help').allInnerTexts()).toEqual(expect.arrayContaining([t('admin.results.toolText'), t('admin.results.order')]));
    const rows = page.locator('ul.f-list li.f-row');
    expect(await rows.count()).toBe(open.length);
    const seen = await rows.evaluateAll((lis) =>
      lis.map((li) => ({
        title: li.querySelector('.f-title')?.textContent ?? '',
        sev: (li.querySelector('.badge.sev')?.className ?? '').replace(/.*sev-(\w+).*/, '$1'),
        mark: li.querySelector('.badge.scan')?.className.includes('scan-new') ? 'new' : li.querySelector('.badge.scan')?.className.includes('scan-continuing') ? 'continuing' : '',
        markText: li.querySelector('.badge.scan')?.textContent ?? '',
        loc: li.querySelector('.f-sub .muted')?.textContent ?? '',
        chip: li.querySelector('.f-meta .chip')?.textContent ?? '',
        edge: li.className,
      })),
    );
    for (const r of seen) {
      // §10.10: the product's row is `f-row plain` (no checkbox and actions columns of the mock).
      expect(r.edge).toBe(`f-row plain sev-edge-${r.sev}`);
      // §10.9: the scanner chip is the plain name with the tool in brackets (only gitleaks runs here).
      expect(r.chip).toBe(t('admin.scanner.gitleaks'));
      expect(r.markText).toBe(t(`scan.${r.mark}`));
      expect(r.loc).not.toBe('');
    }
    const key = (x: { title: string; sev: string; mark: string }): string => `${x.sev}|${x.mark}|${x.title}`;
    // §10.9: a title longer than 140 characters is shown cut there with "…" (and a Show all button).
    const shown = (s: string): string => (s.length > 140 ? `${s.slice(0, 140)}…` : s);
    expect(seen.map(key).sort()).toEqual(open.map((f) => key({ title: shown(f.title), sev: f.severity, mark: f.diffState })).sort());
    // This is the first run: every finding is new.
    expect(seen.every((r) => r.mark === 'new')).toBe(true);
    // Removed on the project page.
    for (const sel of ['.tabs', '.filters', '.bulk', '.f-actions', 'ul.f-list input[type=checkbox]', '.f-head input[type=checkbox]', '.seg', 'details.group']) await removedSel(sel);
    for (const k of ['project.dangerTitle', 'project.delete', 'common.discard', 'pstatus.title', 'project.tabClouds', 'project.tabEnvs']) await removedText(k, CONTROLS);
    // The mock's save is the page-head bar that saves the whole edited project: gone. The card of the
    // places kept out of the open count (ADR-0011 decision 6) has its own save button with the same text.
    await removedText('common.save', 'main .page-head');
    expect(await page.locator('main .card h2, main .card h3').allInnerTexts()).toContain(t('excl.title'));
    // As strong as before: the one button with the save text in main is the card's own.
    const saves = page.locator('main button', { hasText: mt('common.save') });
    expect(await saves.count()).toBe(1);
    expect(await saves.locator('xpath=ancestor::section[contains(concat(" ", @class, " "), " card ")]//h2').innerText()).toBe(t('excl.title'));
    await checkShell();
    await shot('project');

    // ---- projects list now shows the columns of the kept design.
    await page.locator('nav.sidenav a', { hasText: t('nav.projects') }).click();
    await page.waitForURL(/#\/projects$/);
    // The project page also has a `table.tbl` (its checks): wait for the list page itself, which has no other.
    await page.locator('main .page-head h1', { hasText: t('projects.title') }).waitFor();
    await page.locator('table.tbl tbody tr').waitFor();
    await expectTitle(t('projects.title'));
    expect(await page.locator('table.tbl').count()).toBe(1);
    expect(await page.locator('table.tbl thead th').allInnerTexts()).toEqual([t('projects.name'), t('projects.components'), t('projects.open'), t('projects.lastRun')]);
    for (const k of ['projects.name', 'projects.components', 'projects.open', 'projects.lastRun']) expect(t(k)).toBe(mt(k));
    const cells = await page.locator('table.tbl tbody tr').first().locator('td').allInnerTexts();
    expect(cells[0]).toBe(PROJECT_ID);
    expect(cells[2]).toBe(new Intl.NumberFormat(locale).format(open.length));
    expect(cells[3]).toBe(t('runStatus.succeeded'));
    for (const k of ['projects.clouds', 'projects.envs', 'pstatus.title']) await removedText(k, CONTROLS);
    await shot('projects');

    // ---- sign out returns to login; the API refuses a call without the cookie, and the old cookie.
    const cookie = (await page.context().cookies()).find((c) => c.name === 'sp_session');
    expect(cookie?.httpOnly).toBe(true);
    await page.locator('header.topbar button', { hasText: t('auth.signOut') }).click();
    await page.waitForURL(/#\/login$/);
    await page.locator('form.auth-card h1', { hasText: t('auth.signInTitle') }).waitFor();
    for (const path of ['/api/projects', `/api/projects/${PROJECT_ID}`, `/api/projects/${PROJECT_ID}/findings`, '/api/session']) {
      const r = await call('127.0.0.1', stack.port, 'GET', path);
      expect(r.status, path).toBe(401);
      expect(JSON.parse(r.text)).toEqual({ error: 'unauthenticated' });
      const old = await call('127.0.0.1', stack.port, 'GET', path, { Cookie: `sp_session=${cookie?.value ?? ''}` });
      expect(old.status, `${path} with the signed-out cookie`).toBe(401);
    }
    // A signed-out browser is sent back to login from a data route.
    await page.goto(`${base}/#/projects/${PROJECT_ID}`);
    await page.waitForURL(/#\/login$/);
    expect(await page.locator('ul.f-list').count()).toBe(0);

    expect(errors).toEqual([]);
  }, 20 * 60_000);
});

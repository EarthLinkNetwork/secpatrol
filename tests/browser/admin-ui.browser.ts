// tier: A — docs/specs/admin-ui-min.md §10.11: the admin UI in a real browser (chromium via playwright) against
// an in-process `startAdmin` with a stub ScanLauncher, so a run can be held in a given state and a chosen
// report served. No docker, no network, no real scan. Run with
//   npx playwright install chromium && npx vitest run -c vitest.browser.config.ts tests/browser/admin-ui.browser.ts
// Accepted limit (§10.11): this proves the page against a stub, not the real launcher or the docker image (the
// docker test of §8.2 covers those). The reports are written by the real run steps (tests/helpers/dashboard-store)
// at the start of the test instead of copied from tests/fixtures/admin-ui/, so they always match the current
// report format. Every value here is fictional.
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { chromium, type Browser, type BrowserContext, type Page } from 'playwright';
import { startAdmin, type StartedAdmin } from '../../src/admin/server.js';
import type { RunStatus, ScanLauncher, StartResult } from '../../src/admin/launch.js';
import type { ScryptParams } from '../../src/admin/auth.js';
import type { ScanExecutor } from '../../src/core/pipeline.js';
import { ADMIN_SCANNERS, profileWith, repoExecutor, runInto } from '../helpers/dashboard-store.js';
import { loadFixture } from '../helpers/fixtures.js';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
type Catalog = Record<string, string>;
const cat = (loc: 'en' | 'ja'): Catalog => JSON.parse(readFileSync(join(root, 'admin-ui', 'i18n', loc + '.json'), 'utf8')) as Catalog;
const T = { en: cat('en'), ja: cat('ja') };
const LOCALES = ['en', 'ja'] as const;
type Loc = (typeof LOCALES)[number];
/** A catalog text; a missing key fails the test at once. */
function tx(loc: Loc, key: string): string {
  const v = T[loc][key];
  if (v === undefined) throw new Error(loc + ' lacks ' + key);
  return v;
}

const FAST: ScryptParams = { N: 1024, r: 8, p: 1, keylen: 64, maxmem: 32 * 1024 * 1024 };
const EMAIL = 'admin@example.com';
const PW = 'correct horse battery';
const LOGS_CMD = 'docker compose -f docker/compose.yaml logs admin';
const POLL_MS = 3000;

/** §10.11: the stub never spawns a process; the test sets what status() and start() answer. */
class StubLauncher implements ScanLauncher {
  states = new Map<string, RunStatus>();
  startAnswer: StartResult = { runId: '20261203T080000000Z-0a1b2c3d' };
  starts: string[] = [];
  async start(id: string): Promise<StartResult> {
    this.starts.push(id);
    if ('runId' in this.startAnswer) this.states.set(id, { runId: this.startAnswer.runId, state: 'running', reason: 'ok', startedAt: new Date().toISOString(), endedAt: null });
    return this.startAnswer;
  }
  async status(id: string): Promise<RunStatus> {
    return this.states.get(id) ?? { state: 'idle' };
  }
}

interface Instance { admin: StartedAdmin; launcher: StubLauncher; stateDir: string; base: string; token: string }

let tmp: string;
let browser: Browser;
let main: Instance;

async function start(name: string, scanRoot: string): Promise<Instance> {
  const stateDir = join(tmp, 'state-' + name);
  mkdirSync(stateDir, { recursive: true });
  const lines: string[] = [];
  const launcher = new StubLauncher();
  const admin = await startAdmin({
    host: '127.0.0.1', port: 0, stateDir, scanRoot, outRoot: join(tmp, 'out-' + name),
    cliConfigPath: join(tmp, 'none.yaml'), log: (l) => lines.push(l), scryptParams: FAST, launcher,
  });
  const token = lines.map((l) => /SETUP-[A-Z0-9]{4}-[A-Z0-9]{4}/.exec(l)?.[0]).find(Boolean) ?? '';
  return { admin, launcher, stateDir, base: `http://127.0.0.1:${admin.port}`, token };
}

/** A small cookie-keeping client for the fixture steps done through the API (setup, detect, create). */
async function apiClient(inst: Instance) {
  const jar = new Map<string, string>();
  let csrf = '';
  const call = async (method: string, path: string, body?: unknown): Promise<{ status: number; json: Record<string, unknown> }> => {
    const headers: Record<string, string> = { Origin: inst.base, Cookie: [...jar].map(([k, v]) => `${k}=${v}`).join('; ') };
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    if (csrf) headers['X-CSRF-Token'] = csrf;
    const r = await fetch(inst.base + path, { method, headers, ...(body !== undefined ? { body: JSON.stringify(body) } : {}) });
    for (const c of r.headers.getSetCookie()) { const m = /^([^=]+)=([^;]*)/.exec(c); if (m) jar.set(m[1]!, m[2]!); }
    return { status: r.status, json: (await r.json().catch(() => ({}))) as Record<string, unknown> };
  };
  const pre = await call('GET', '/api/setup');
  csrf = String(pre.json.csrf ?? '');
  return {
    async setup() {
      const r = await call('POST', '/api/setup', { token: inst.token, name: 'Alex', email: EMAIL, password: PW });
      expect(r.status).toBe(201);
      csrf = String((await call('GET', '/api/session')).json.csrf);
    },
    async createProject(id: string, folder: string, scope: string[] = ['codeBugs', 'leaks', 'parts', 'infraCode']) {
      const d = await call('POST', '/api/detect', { source: { kind: 'path', path: folder } });
      expect(d.status).toBe(200);
      const r = await call('POST', '/api/projects', {
        id, description: 'Fictional ' + id, source: { kind: 'path', path: folder }, detectionId: d.json.detectionId, runNow: false,
        components: [{ name: 'app', path: '.', languages: ['javascript'] }], scope, excludePaths: [],
      });
      expect(r.status).toBe(201);
    },
  };
}

/** Writes p-<id>/reports/report.json and runs/index.json with the real run steps; returns the report time. */
async function writeReport(inst: Instance, id: string, fail: Array<(typeof ADMIN_SCANNERS)[number]>, executor?: ScanExecutor): Promise<Date> {
  const now = new Date();
  await runInto({ stateDir: inst.stateDir, outDir: join(tmp, 'rep-' + id + '-' + now.getTime()), name: 'p-' + id, profile: profileWith(ADMIN_SCANNERS), executor: executor ?? repoExecutor({ fail }), now });
  return now;
}
/** §10.9: a finding title of exactly 300 characters (fictional). */
const LONG_TITLE = 'Fictional finding whose title goes on and on to test the cut of long titles. '.repeat(5).slice(0, 299) + '.';
/** The real fixtures, with semgrep cut down to one finding whose title is LONG_TITLE. */
function longTitleExecutor(): ScanExecutor {
  const base = repoExecutor();
  const sg = JSON.parse(loadFixture('semgrep/semgrep.json')) as { results: Array<{ extra: Record<string, unknown> }> };
  const first = sg.results[0]!;
  sg.results = [{ ...first, extra: { ...first.extra, message: LONG_TITLE } }];
  return {
    async run(scanner, profile) {
      if (scanner === 'semgrep') return { scanner, ok: true, raw: JSON.stringify(sg) };
      return base.run(scanner, profile);
    },
  };
}
/** §10.1: semgrep and npm audit ran and found nothing, trivy_fs failed: partial with no open findings. */
function emptyPartialExecutor(): ScanExecutor {
  return {
    async run(scanner) {
      if (scanner === 'semgrep') return { scanner, ok: true, raw: '{"results":[],"errors":[]}' };
      if (scanner === 'npm_audit') return { scanner, ok: true, raw: '{"vulnerabilities":{}}' };
      if (scanner === 'trivy_fs') return { scanner, ok: false, failedReason: 'trivy_fs exited 2: fictional stderr tail' };
      return { scanner, ok: false, skippedReason: 'not under test' };
    },
  };
}
const ended = (state: 'done' | 'failed', startedAt: Date): RunStatus =>
  ({ runId: '20261203T070000000Z-00000001', state, reason: 'ok', startedAt: startedAt.toISOString(), endedAt: new Date().toISOString() });
const running = (startedAt: Date): RunStatus =>
  ({ runId: '20261203T080000000Z-0000000a', state: 'running', reason: 'ok', startedAt: startedAt.toISOString(), endedAt: null });
/** A catalog text with its {placeholders} filled. */
function fill(loc: Loc, key: string, vars: Record<string, string | number>): string {
  return tx(loc, key).replace(/\{(\w+)\}/g, (m, k: string) => (vars[k] === undefined ? m : String(vars[k])));
}
/** The id of the focused element, or its tag name when it has none (BODY means focus was lost). */
const activeId = (page: Page): Promise<string | null> =>
  page.evaluate(() => (document.activeElement ? document.activeElement.id || document.activeElement.tagName : null));
/** The open count of a project as the API gives it (the number the end message names). */
const openOf = (page: Page, id: string): Promise<number> =>
  page.evaluate((pid) => fetch('/api/projects/' + pid).then((r) => r.json()).then((j: { results: { open: number } }) => j.results.open), id);
/** Waits until the sign-in welcome toast is gone, so a test counts only its own toasts. */
async function noToasts(page: Page): Promise<void> {
  await page.locator('.toast').first().waitFor({ state: 'detached', timeout: 6000 }).catch(() => undefined);
  expect(await page.locator('.toast').count()).toBe(0);
}
/** Goes through the wizard to the review step with a folder source (Detect on step 2, defaults after it). */
async function wizardToReview(page: Page, id: string, folder: string): Promise<void> {
  await page.goto('/#/projects/new');
  await page.locator('#wiz-id').fill(id);
  await page.locator('#wiz-src-kind-path').check();
  await page.locator('#wiz-src-path').fill(folder);
  await page.locator('#wiz-next').click();
  await page.locator('#wiz-detect').click();
  await page.locator('#comp-0-name').waitFor();
  await page.locator('#wiz-next').click();
  await page.locator('#wiz-scope-codeBugs').waitFor();
  await page.locator('#wiz-next').click();
  await page.locator('#wiz-sched-kind-manual').waitFor();
  await page.locator('#wiz-next').click();
  await page.locator('#wiz-create').waitFor();
}

async function newPage(inst: Instance, loc: Loc, opts: { width?: number; signIn?: boolean } = {}): Promise<{ ctx: BrowserContext; page: Page; errors: string[] }> {
  const ctx = await browser.newContext({ viewport: { width: opts.width ?? 1280, height: 900 }, baseURL: inst.base });
  await ctx.addInitScript((l) => { try { localStorage.setItem('secpatrol-admin.locale', l); } catch { /* ignore */ } }, loc);
  const page = await ctx.newPage();
  const errors: string[] = [];
  page.on('pageerror', (e) => errors.push(String(e)));
  await page.goto('/#/login');
  if (opts.signIn !== false) {
    await page.locator('#login-email').fill(EMAIL);
    await page.locator('#login-password').fill(PW);
    await page.locator('#login-submit').click();
    await page.waitForURL(/#\/projects$/);
  }
  return { ctx, page, errors };
}

beforeAll(async () => {
  tmp = mkdtempSync(join(tmpdir(), 'secpatrol-admin-ui-'));
  const scanRoot = join(tmp, 'scan');
  // One folder with .git and package-lock.json, one with neither (§10.11).
  for (const [f, git] of [['withgit', true], ['nogit', false]] as const) {
    const d = join(scanRoot, f);
    mkdirSync(d, { recursive: true });
    writeFileSync(join(d, 'package.json'), '{"name":"fictional","version":"1.0.0"}\n');
    writeFileSync(join(d, 'index.js'), 'console.log(1);\n');
    if (git) { mkdirSync(join(d, '.git')); writeFileSync(join(d, 'package-lock.json'), '{"lockfileVersion":3,"packages":{}}\n'); }
  }
  writeFileSync(join(tmp, 'none.yaml'), 'version: 1\nprofiles: {}\n');
  browser = await chromium.launch();
  main = await start('main', scanRoot);
  const c = await apiClient(main);
  await c.setup();
  for (const id of ['acme-shop', 'trivyfail', 'polling', 'polling-ja', 'longtitle']) await c.createProject(id, 'withgit');
  for (const loc of LOCALES) for (const k of ['complete', 'none', 'nores']) await c.createProject('end-' + k + '-' + loc, 'withgit');
  await c.createProject('emptypart', 'withgit', ['codeBugs', 'parts']);
  await c.createProject('noneran', 'withgit');
  const tenMinAgo = new Date(Date.now() - 600_000);
  await writeReport(main, 'acme-shop', []);
  await writeReport(main, 'trivyfail', ['trivy_fs']);
  await writeReport(main, 'emptypart', [], emptyPartialExecutor());
  await writeReport(main, 'noneran', [...ADMIN_SCANNERS]);
  await writeReport(main, 'longtitle', [], longTitleExecutor());
  // An earlier report, so the run of the "complete" case reads as a new run over earlier results.
  for (const loc of LOCALES) await writeReport(main, 'end-complete-' + loc, []);
  for (const id of ['acme-shop', 'trivyfail', 'emptypart']) main.launcher.states.set(id, ended('done', tenMinAgo));
  main.launcher.states.set('noneran', ended('failed', tenMinAgo));
});

afterAll(async () => {
  await browser?.close();
  await main?.admin.close();
  rmSync(tmp, { recursive: true, force: true });
});

describe('admin UI harness (§10.11)', () => {
  it('smoke: sign in and see the projects list', async () => {
    const { ctx, page, errors } = await newPage(main, 'en');
    // The list is drawn when GET /api/projects answers, after the URL changes: wait for it, then count
    // (count() alone does not wait and read 0 on a slower runner).
    await page.locator('main table').first().waitFor();
    for (const id of ['acme-shop', 'trivyfail', 'polling']) {
      const link = page.getByRole('link', { name: id, exact: true });
      await link.first().waitFor();
      await expect(link.count()).resolves.toBe(1);
    }
    expect(errors).toEqual([]);
    await ctx.close();
  });

  for (const loc of LOCALES) {
    it(`§10.1 ${loc}: a failed trivy_fs shows Partial, the row, and the warning above the tiles after the findings answer`, async () => {
      const { ctx, page } = await newPage(main, loc);
      const findings = page.waitForResponse((r) => r.url().endsWith('/api/projects/trivyfail/findings'));
      await page.goto('/#/projects/trivyfail');
      await findings;
      await page.locator('.tiles').waitFor();
      await expect(page.locator('.run-partial').first().textContent()).resolves.toBe(tx(loc, 'runStatus.partial'));
      const warn = page.locator('.alert.warn', { hasText: tx(loc, 'admin.results.partialNote') });
      const [w, tiles] = [await warn.boundingBox(), await page.locator('.tiles').boundingBox()];
      expect(w!.y).toBeLessThan(tiles!.y);
      const row = page.locator('tr', { hasText: tx(loc, 'admin.scanner.trivy_fs') });
      await expect(row.textContent()).resolves.toContain(tx(loc, 'cell.failed'));
      await expect(row.textContent()).resolves.toContain(tx(loc, 'admin.scanHint.trivy_fs'));
      // Review of 2026-12-03: the column heads of the checks table are all different.
      const heads = await page.locator('h3', { hasText: tx(loc, 'admin.run.checks') }).locator('xpath=following-sibling::*[1]').locator('th').allTextContents();
      expect(heads.length).toBe(4);
      expect(new Set(heads).size).toBe(4);
      await ctx.close();
    });
  }

  for (const loc of LOCALES) it(`§10.3 + §10.5 ${loc}: while running, the status node is kept and unchanged and an exclusion input keeps focus and caret over three polls; the end writes endedPartial once`, async () => {
    const pid = loc === 'en' ? 'polling' : 'polling-ja';
    main.launcher.states.set(pid, running(new Date(Date.now() - 150_000)));
    const { ctx, page } = await newPage(main, loc);
    await page.goto('/#/projects/' + pid);
    await page.locator('#run-status').waitFor({ state: 'attached' });
    await page.getByText(tx(loc, 'admin.results.running')).first().waitFor();
    expect(await page.locator('.tiles').count()).toBe(0);
    // The progress line: the elapsed minutes and, with no report yet, the first-run estimate; not a live region.
    const progress = page.locator('p.help', { hasText: fill(loc, 'admin.run.elapsed', { min: 2 }) });
    await expect(progress.textContent()).resolves.toBe(fill(loc, 'admin.run.elapsed', { min: 2 }) + (loc === 'ja' ? '' : ' ') + tx(loc, 'admin.run.firstEstimate'));
    await expect(progress.getAttribute('role')).resolves.toBeNull();
    await expect(progress.getAttribute('aria-live')).resolves.toBeNull();
    const before = await page.locator('#run-status').elementHandle();
    await page.evaluate(() => {
      const w = window as unknown as { __muts: number };
      w.__muts = 0;
      new MutationObserver((m) => { w.__muts += m.length; }).observe(document.getElementById('run-status')!, { childList: true, characterData: true, subtree: true, attributes: true });
    });
    await page.locator('#excl-add').click();
    await page.locator('#excl-0-glob').fill('fixtures/abcdef');
    await page.locator('#excl-0-glob').evaluate((el: HTMLInputElement) => el.setSelectionRange(9, 9));
    await page.waitForTimeout(POLL_MS * 3 + 800);
    expect(await page.evaluate(() => document.activeElement && document.activeElement.id)).toBe('excl-0-glob');
    expect(await page.locator('#excl-0-glob').evaluate((el: HTMLInputElement) => el.selectionStart)).toBe(9);
    expect(await page.evaluate((el) => el === document.getElementById('run-status'), before)).toBe(true);
    expect(await page.evaluate(() => (window as unknown as { __muts: number }).__muts)).toBe(0);
    // The run ends with a report whose trivy_fs failed.
    const startedAt = new Date(Date.now() - 1000);
    main.launcher.states.set(pid, ended('done', startedAt));
    await writeReport(main, pid, ['trivy_fs']);
    await page.locator('.tiles').waitFor({ timeout: POLL_MS * 3 });
    const open = await openOf(page, pid);
    await expect(page.locator('#run-status').textContent()).resolves.toBe(fill(loc, 'admin.run.endedPartial', { n: open }));
    expect(await page.evaluate(() => (window as unknown as { __muts: number }).__muts)).toBe(1);
    // Later draws (the findings answer) do not write it again.
    await page.waitForTimeout(POLL_MS + 500);
    expect(await page.evaluate(() => (window as unknown as { __muts: number }).__muts)).toBe(1);
    await ctx.close();
  });

  for (const loc of LOCALES) {
    it(`§10.1 ${loc}: a partial report with no open findings says so, not "well done"`, async () => {
      const { ctx, page } = await newPage(main, loc);
      const findings = page.waitForResponse((r) => r.url().endsWith('/api/projects/emptypart/findings'));
      await page.goto('/#/projects/emptypart');
      await findings;
      await page.getByText(tx(loc, 'admin.results.emptyPartial')).waitFor();
      await expect(page.locator('.run-partial').first().textContent()).resolves.toBe(tx(loc, 'runStatus.partial'));
      expect(await page.locator('main').textContent()).not.toContain(tx(loc, 'ff.emptyClean'));
      await ctx.close();
    });

    // Review of 2026-12-03: with no check finished, the page said 「一部」 and "the checks that ran" beside 0 tiles.
    for (const width of [1280, 390]) it(`§10.1 ${loc} at ${width} px: a report where no check finished says so, with no tiles and no partial texts`, async () => {
      const { ctx, page } = await newPage(main, loc, { width });
      const findings = page.waitForResponse((r) => r.url().endsWith('/api/projects/noneran/findings'));
      await page.goto('/#/projects/noneran');
      await findings;
      await page.getByText(tx(loc, 'admin.results.emptyNone')).waitFor();
      await page.locator('.alert.warn', { hasText: tx(loc, 'admin.results.noneNote') }).waitFor();
      await expect(page.locator('.run-failed').first().textContent()).resolves.toBe(tx(loc, 'runStatus.failed'));
      expect(await page.locator('.tiles').count()).toBe(0);
      const text = (await page.locator('main').textContent()) ?? '';
      for (const k of ['admin.results.partialNote', 'admin.results.emptyPartial', 'ff.emptyClean']) expect(text, k).not.toContain(tx(loc, k));
      for (const w of await page.locator('.alert.warn').allTextContents()) expect(w).not.toContain(loc === 'ja' ? '一部' : 'Not every');
      // Review of 2026-12-03: in ja no reason cell has a space after 「。」.
      const cells = await page.locator('h3', { hasText: tx(loc, 'admin.run.checks') }).locator('xpath=following-sibling::*[1]').locator('td').allTextContents();
      expect(cells.join('|')).toContain(tx(loc, 'admin.scanHint.retry'));
      if (loc === 'ja') for (const c of cells) expect(c).not.toContain('。 ');
      await ctx.close();
    });

    it(`§10.2 ${loc}: a sign-out that cannot reach the admin says so and stays signed in`, async () => {
      const { ctx, page } = await newPage(main, loc);
      await noToasts(page);
      await page.route('**/api/logout', (route) => route.abort());
      await page.locator('.topbar .btn.ghost').click();
      await page.locator('.toast.error', { hasText: tx(loc, 'admin.errNetwork') }).waitFor();
      expect(page.url()).toMatch(/#\/projects$/);
      expect(await page.locator('.toast', { hasText: tx(loc, 'auth.signedOut') }).count()).toBe(0);
      await page.unroute('**/api/logout');
      await page.reload();
      await page.locator('.topbar').waitFor();
      expect(page.url()).toMatch(/#\/projects$/);
      await ctx.close();
    });

    // §10.3: one case per row of the end-message table (the partial row is the test above).
    const endCases: Array<{ k: string; state: 'done' | 'failed'; report: 'none' | 'all' | 'nothing'; key: string; withN: boolean }> = [
      { k: 'complete', state: 'done', report: 'all', key: 'admin.run.ended', withN: true },
      { k: 'none', state: 'failed', report: 'nothing', key: 'admin.run.endedNone', withN: false },
      { k: 'nores', state: 'failed', report: 'none', key: 'admin.run.endedNoResults', withN: false },
    ];
    for (const ec of endCases) {
      it(`§10.3 ${loc}: a run that ends ${ec.k === 'complete' ? 'with every check' : ec.k === 'none' ? 'with no check finished' : 'without a report'} writes ${ec.key}`, async () => {
        const pid = 'end-' + ec.k + '-' + loc;
        // Started now: the earlier report (written when the harness started) is older than this run.
        const startedAt = new Date();
        main.launcher.states.set(pid, running(startedAt));
        const { ctx, page } = await newPage(main, loc);
        await page.goto('/#/projects/' + pid);
        await page.locator('.run-running').first().waitFor();
        if (ec.k === 'complete') {
          // A new run over an earlier report: the results card says these are the earlier results.
          await page.getByText(tx(loc, 'admin.results.earlier').replace(/\{when\}.*$/, '')).first().waitFor();
        }
        await expect(page.locator('#run-status').textContent()).resolves.toBe('');
        if (ec.report === 'all') await writeReport(main, pid, []);
        if (ec.report === 'nothing') await writeReport(main, pid, [...ADMIN_SCANNERS]);
        main.launcher.states.set(pid, ended(ec.state, startedAt));
        await page.waitForFunction(() => (document.getElementById('run-status')?.textContent ?? '') !== '', undefined, { timeout: POLL_MS * 3 });
        const want = ec.withN ? fill(loc, ec.key, { n: await openOf(page, pid) }) : tx(loc, ec.key);
        await expect(page.locator('#run-status').textContent()).resolves.toBe(want);
        await ctx.close();
      });
    }
  }

  for (const loc of LOCALES) {
    it(`§10.2 ${loc}: a slow sign-in shows busy, keeps focus, sends one request across Enter and a language change, then is usable after 401`, async () => {
      const { ctx, page } = await newPage(main, loc, { signIn: false });
      let count = 0;
      await page.route('**/api/login', async (route) => { count += 1; await new Promise((r) => setTimeout(r, 2000)); await route.continue(); });
      await page.locator('#login-email').fill(EMAIL);
      await page.locator('#login-password').fill('a wrong password');
      await page.locator('#login-password').press('Enter');
      const btn = page.locator('#login-submit');
      await expect(btn.getAttribute('aria-disabled')).resolves.toBe('true');
      await expect(btn.textContent()).resolves.toContain(tx(loc, 'admin.auth.signingIn'));
      await btn.focus();
      await page.keyboard.press('Enter');
      expect(await page.evaluate(() => document.activeElement && document.activeElement.id)).toBe('login-submit');
      await page.locator('#login-locale').selectOption(loc === 'en' ? 'ja' : 'en');
      await page.locator('#login-locale').selectOption(loc);
      await page.locator('.alert.error').waitFor({ timeout: 5000 });
      expect(count).toBe(1);
      await expect(page.locator('.alert.error').textContent()).resolves.toBe(tx(loc, 'auth.errInvalid'));
      await expect(page.locator('#login-submit').getAttribute('aria-disabled')).resolves.toBeNull();
      // A request that fails (network) says so. (The language change rebuilt the form, so the fields are empty.)
      await page.unroute('**/api/login');
      await page.route('**/api/login', (route) => route.abort());
      await page.locator('#login-email').fill(EMAIL);
      await page.locator('#login-password').fill('a wrong password');
      await page.locator('#login-submit').click();
      await expect(page.locator('.alert.error').textContent()).resolves.toBe(tx(loc, 'admin.errNetwork'));
      await ctx.close();
    });
  }

  for (const loc of LOCALES) {
    it(`§10.10 ${loc} at 390 px: the menu opens with focus on the first link, Escape closes it, a closed menu takes no focus, and unsaved exclusion text stays`, async () => {
      const { ctx, page } = await newPage(main, loc, { width: 390 });
      await page.goto('/#/projects/acme-shop');
      await page.locator('.tiles').waitFor();
      const menu = page.locator('.menu-btn');
      expect(await menu.isVisible()).toBe(true);
      // A text typed into an exclusion row, not saved.
      await page.locator('#excl-add').click();
      await page.locator('#excl-0-glob').fill('fixtures/*');
      await menu.click();
      await expect(page.locator('.sidenav').getAttribute('class')).resolves.toContain('open');
      await expect(menu.getAttribute('aria-expanded')).resolves.toBe('true');
      expect(await page.evaluate(() => document.activeElement && document.activeElement.closest('.sidenav') !== null)).toBe(true);
      await page.waitForTimeout(300);
      expect(await page.locator('.nav-foot .muted').isVisible()).toBe(true);
      // With the menu open, nothing covers the menu button or the first link (a click reaches each).
      const hits = await page.evaluate(() => ['.menu-btn', '.sidenav a'].map((sel) => {
        const el = document.querySelector(sel)!;
        const r = el.getBoundingClientRect();
        const top = document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2);
        return top !== null && (top === el || el.contains(top));
      }));
      expect(hits).toEqual([true, true]);
      await page.keyboard.press('Escape');
      expect(await page.evaluate(() => document.activeElement && document.activeElement.classList.contains('menu-btn'))).toBe(true);
      await expect(menu.getAttribute('aria-expanded')).resolves.toBe('false');
      await expect(page.locator('#excl-0-glob').inputValue()).resolves.toBe('fixtures/*');
      // Opening and closing with the button keeps it too, and returns focus to the button.
      await menu.click();
      await menu.click();
      await expect(page.locator('.sidenav').getAttribute('class')).resolves.not.toContain('open');
      expect(await page.evaluate(() => document.activeElement && document.activeElement.classList.contains('menu-btn'))).toBe(true);
      await expect(page.locator('#excl-0-glob').inputValue()).resolves.toBe('fixtures/*');
      await page.waitForTimeout(300);
      // Review of 2026-12-03: with the menu closed, Tab never lands on an element that is off screen.
      for (let i = 0; i < 8; i++) {
        await page.keyboard.press('Tab');
        const box = await page.evaluate(() => {
          const el = document.activeElement as HTMLElement | null;
          if (!el || el === document.body) return null;
          const r = el.getBoundingClientRect();
          return { left: r.left, right: r.right, inNav: el.closest('.sidenav') !== null };
        });
        if (box === null) continue;
        expect(box.inNav).toBe(false);
        expect(box.right).toBeGreaterThan(0);
        expect(box.left).toBeLessThan(390);
      }
      // P2-16: one column; the title box is wide and the date stands under the text.
      const row = page.locator('.f-row').first();
      const mainBox = await row.locator('.f-main').boundingBox();
      expect(mainBox!.width).toBeGreaterThan(200);
      expect(await row.locator('.f-title').evaluate((el) => el.getBoundingClientRect().width)).toBeGreaterThan(200);
      const whenBox = await row.locator('.f-when').boundingBox();
      expect(whenBox!.y).toBeGreaterThanOrEqual(mainBox!.y + mainBox!.height - 1);
      await ctx.close();
    });

    // Review of 2026-12-03: Tab from the open menu moved focus to a link hidden behind it.
    it(`§10.10 ${loc} at 390 px: Tab out of the open menu closes it and the focused element is not covered`, async () => {
      const { ctx, page } = await newPage(main, loc, { width: 390 });
      await page.goto('/#/projects/trivyfail');
      await page.locator('.tiles').waitFor();
      const menu = page.locator('.menu-btn');
      await menu.click();
      expect(await page.evaluate(() => document.activeElement && document.activeElement.closest('.sidenav') !== null)).toBe(true);
      await page.keyboard.press('Tab');
      await expect(page.locator('.sidenav').getAttribute('class')).resolves.not.toContain('open');
      await expect(menu.getAttribute('aria-expanded')).resolves.toBe('false');
      await page.waitForTimeout(300);
      const seen = await page.evaluate(() => {
        const el = document.activeElement as HTMLElement | null;
        if (!el || el === document.body) return null;
        const r = el.getBoundingClientRect();
        const top = document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2);
        return { inNav: el.closest('.sidenav') !== null, visible: top !== null && (top === el || el.contains(top)) };
      });
      expect(seen).toEqual({ inNav: false, visible: true });
      // The button still opens and closes it after that (a click on the button keeps the toggle, not a focusout close).
      await menu.click();
      await expect(page.locator('.sidenav').getAttribute('class')).resolves.toContain('open');
      await menu.click();
      await expect(page.locator('.sidenav').getAttribute('class')).resolves.not.toContain('open');
      expect(await page.evaluate(() => document.activeElement && document.activeElement.classList.contains('menu-btn'))).toBe(true);
      await ctx.close();
    });

    it(`§10.10 ${loc} at 390 px: a click on the link of the current route closes the menu, and a badge in the projects table keeps its own width`, async () => {
      const { ctx, page } = await newPage(main, loc, { width: 390 });
      await page.locator('table td .badge').first().waitFor();
      // P2-17: the stacked table does not stretch the badge to the cell.
      const cells = await page.locator('table td').evaluateAll((tds) => tds
        .filter((td) => td.querySelector(':scope > .badge') !== null)
        .map((td) => ({ cell: td.getBoundingClientRect().width, badge: td.querySelector(':scope > .badge')!.getBoundingClientRect().width })));
      expect(cells.length).toBeGreaterThan(0);
      for (const c of cells) expect(c.badge).toBeLessThan(c.cell);
      const menu = page.locator('.menu-btn');
      await menu.click();
      await expect(page.locator('.sidenav').getAttribute('class')).resolves.toContain('open');
      await page.locator('.sidenav a[href="#/projects"]').click();
      await expect(page.locator('.sidenav').getAttribute('class')).resolves.not.toContain('open');
      await expect(menu.getAttribute('aria-expanded')).resolves.toBe('false');
      await ctx.close();
    });

    it(`§10.7 + §10.6 ${loc}: leaks ticked on a folder with .git, then the source changed to one without: the scope step looks again by itself, leaks is off with its text and left out of the review, and create with run now shows one toast with no run id`, async () => {
      const pid = loc === 'en' ? 'nogit-app' : 'nogit-app-ja';
      const { ctx, page } = await newPage(main, loc);
      await page.goto('/#/projects/new');
      await page.locator('#wiz-id').fill(pid);
      await page.locator('#wiz-src-kind-path').check();
      await page.locator('#wiz-src-path').fill('withgit');
      await page.locator('#wiz-next').click();
      await page.locator('#wiz-detect').click();
      await page.getByText(tx(loc, 'admin.wiz.detectedN').replace(/\{n\}.*$/, '')).first().waitFor();
      await page.locator('#wiz-next').click();
      const leaks = page.locator('#wiz-scope-leaks');
      await leaks.waitFor();
      expect(await leaks.isDisabled()).toBe(false);
      // Ticked by the admin (scopeSet), not only by the detection.
      if (await leaks.isChecked()) await leaks.click();
      await leaks.click();
      expect(await leaks.isChecked()).toBe(true);
      await page.locator('#wiz-step-0').click();
      await page.locator('#wiz-src-path').fill('nogit');
      await page.locator('#wiz-next').click();
      await page.locator('#comp-0-name').waitFor();
      await page.locator('#wiz-next').click();
      await leaks.waitFor();
      expect(await leaks.isDisabled()).toBe(true);
      expect(await leaks.isChecked()).toBe(false);
      await page.getByText(tx(loc, 'admin.wiz.leaksNoGit')).waitFor();
      await page.locator('#wiz-next').click();
      await page.locator('#wiz-sched-kind-manual').waitFor();
      await page.locator('#wiz-next').click();
      await page.locator('#wiz-create').waitFor();
      expect(await page.locator('main').textContent()).not.toContain(tx(loc, 'easy.plan.leaks'));
      // The welcome toast of the sign-in goes first, so only the toasts of the create are counted.
      await noToasts(page);
      await page.locator('#wiz-create').click();
      await page.waitForURL(new RegExp('#/projects/' + pid + '$'));
      await page.locator('.toast').first().waitFor();
      const toasts = await page.locator('.toast').allTextContents();
      expect(toasts).toEqual([fill(loc, 'admin.runs.createdStarted', { id: pid })]);
      expect(toasts[0]).not.toContain('runId' in main.launcher.startAnswer ? main.launcher.startAnswer.runId : 'x');
      await ctx.close();
    });

    it(`§10.6 ${loc}: when the admin is stopping, create with run now shows the one "not started" toast, and Run now says stopping; a started Run now shows one toast with no run id`, async () => {
      const pid = 'stop-' + loc;
      const runAnswer = main.launcher.startAnswer;
      const runId = 'runId' in runAnswer ? runAnswer.runId : 'x';
      main.launcher.startAnswer = { skipped: 'stopping' };
      const { ctx, page } = await newPage(main, loc);
      try {
        await wizardToReview(page, pid, 'withgit');
        await noToasts(page);
        await page.locator('#wiz-create').click();
        await page.waitForURL(new RegExp('#/projects/' + pid + '$'));
        await page.locator('.toast').first().waitFor();
        expect(await page.locator('.toast').allTextContents()).toEqual([fill(loc, 'admin.runs.createdNotStarted', { id: pid })]);
        await expect(page.locator('.toast').first().getAttribute('class')).resolves.toContain('warn');
        await page.locator('#proj-run').click();
        await page.locator('.toast', { hasText: tx(loc, 'admin.runStopping') }).waitFor();
      } finally {
        main.launcher.startAnswer = runAnswer;
      }
      await noToasts(page);
      await page.locator('#proj-run').click();
      await page.locator('.toast').first().waitFor();
      const toasts = await page.locator('.toast').allTextContents();
      expect(toasts).toEqual([tx(loc, 'admin.runs.started')]);
      expect(toasts[0]).not.toContain(runId);
      await ctx.close();
    });

    it(`§10.5 ${loc}: Space on a scope checkbox, Enter on Remove, and Enter on Back from the last step keep focus on the expected element`, async () => {
      const { ctx, page } = await newPage(main, loc);
      await page.goto('/#/projects/new');
      await page.locator('#wiz-id').fill('focus-' + loc);
      await page.locator('#wiz-src-kind-path').check();
      await page.locator('#wiz-src-path').fill('withgit');
      await page.locator('#wiz-next').click();
      await page.locator('#wiz-detect').click();
      await page.locator('#comp-0-name').waitFor();
      await page.locator('#wiz-next').click();
      const cb = page.locator('#wiz-scope-codeBugs');
      await cb.waitFor();
      const was = await cb.isChecked();
      await cb.focus();
      await page.keyboard.press('Space');
      await expect.poll(() => cb.isChecked()).toBe(!was);
      expect(await activeId(page)).toBe('wiz-scope-codeBugs');
      await page.keyboard.press('Space');
      await expect.poll(() => cb.isChecked()).toBe(was);
      expect(await activeId(page)).toBe('wiz-scope-codeBugs');
      // Remove of the last row: that id is gone, so focus goes to the list's add button.
      await page.locator('#excl-add').click();
      await page.locator('#excl-add').click();
      await page.locator('#excl-1-remove').focus();
      await page.keyboard.press('Enter');
      await page.locator('#excl-1-glob').waitFor({ state: 'detached' });
      expect(await activeId(page)).toBe('excl-add');
      await page.locator('#excl-0-remove').focus();
      await page.keyboard.press('Enter');
      await page.locator('#excl-0-glob').waitFor({ state: 'detached' });
      expect(await activeId(page)).toBe('excl-add');
      // Back from the review step to step 1: Back keeps focus while it exists, then Next takes it.
      await page.locator('#wiz-next').click();
      await page.locator('#wiz-sched-kind-manual').waitFor();
      await page.locator('#wiz-next').click();
      await page.locator('#wiz-create').waitFor();
      await page.locator('#wiz-back').focus();
      await page.keyboard.press('Enter');
      await page.locator('#wiz-sched-kind-manual').waitFor();
      expect(await activeId(page)).toBe('wiz-back');
      await page.keyboard.press('Enter');
      await cb.waitFor();
      expect(await activeId(page)).toBe('wiz-back');
      await page.keyboard.press('Enter');
      await page.locator('#comp-0-name').waitFor();
      expect(await activeId(page)).toBe('wiz-back');
      await page.keyboard.press('Enter');
      await page.locator('#wiz-id').waitFor();
      expect(await activeId(page)).toBe('wiz-next');
      await ctx.close();
    });

    it(`§10.5 ${loc}: an empty sign-in keeps focus on the button, a project link leaves focus on the h1 after the data loads, and each screen has its title`, async () => {
      const title = (screen: string): string => fill(loc, 'admin.docTitle', { screen, app: tx(loc, 'app.title') });
      const { ctx, page } = await newPage(main, loc, { signIn: false });
      await expect.poll(() => page.title(), { timeout: 5000 }).toBe(title(tx(loc, 'auth.signInTitle')));
      await page.locator('#login-submit').focus();
      await page.keyboard.press('Enter');
      await page.locator('.alert.error').waitFor();
      await expect(page.locator('.alert.error').textContent()).resolves.toBe(tx(loc, 'auth.errRequired'));
      expect(await activeId(page)).toBe('login-submit');
      // This instance already has its admin, so the setup screen says so; its title is the same.
      await page.goto('/#/setup');
      await page.getByText(tx(loc, 'setup.alreadyDone')).waitFor();
      await expect.poll(() => page.title(), { timeout: 5000 }).toBe(title(tx(loc, 'setup.title')));
      await page.goto('/#/login');
      await page.locator('#login-email').fill(EMAIL);
      await page.locator('#login-password').fill(PW);
      await page.locator('#login-submit').click();
      await page.waitForURL(/#\/projects$/);
      await expect.poll(() => page.title(), { timeout: 5000 }).toBe(title(tx(loc, 'projects.title')));
      const link = page.getByRole('link', { name: 'acme-shop', exact: true });
      await link.focus();
      const findings = page.waitForResponse((r) => r.url().endsWith('/api/projects/acme-shop/findings'));
      await page.keyboard.press('Enter');
      await page.waitForURL(/#\/projects\/acme-shop$/);
      // The route change (hashchange) renders the page and puts focus on its h1.
      await expect.poll(() => activeId(page), { timeout: 2000 }).toBe('page-h1');
      await findings;
      await page.locator('.tiles').waitFor();
      await page.locator('.f-row').first().waitFor();
      expect(await activeId(page)).toBe('page-h1');
      await expect.poll(() => page.title(), { timeout: 5000 }).toBe(title('acme-shop'));
      await page.goto('/#/projects/new');
      await page.locator('#wiz-id').waitFor();
      await expect.poll(() => page.title(), { timeout: 5000 }).toBe(title(tx(loc, 'wiz.title')));
      await ctx.close();
    });

    it(`§10.9 ${loc}: a 300-character title is cut at 140 with Show all, which shows it whole and stays open over three polls`, async () => {
      main.launcher.states.set('longtitle', running(new Date(Date.now() - 60_000)));
      const { ctx, page } = await newPage(main, loc);
      let polls = 0;
      page.on('request', (r) => { if (r.url().endsWith('/api/projects/longtitle')) polls += 1; });
      const findings = page.waitForResponse((r) => r.url().endsWith('/api/projects/longtitle/findings'));
      await page.goto('/#/projects/longtitle');
      await findings;
      await page.getByText(tx(loc, 'admin.results.toolText')).waitFor();
      await page.getByText(tx(loc, 'admin.results.order')).waitFor();
      const row = page.locator('.f-row', { hasText: LONG_TITLE.slice(0, 100) });
      await row.waitFor();
      expect(LONG_TITLE.length).toBe(300);
      await expect(row.locator('.f-title').textContent()).resolves.toBe(LONG_TITLE.slice(0, 140) + '…');
      const more = row.locator('button[aria-expanded]');
      await expect(more.getAttribute('aria-expanded')).resolves.toBe('false');
      await expect(more.textContent()).resolves.toBe(tx(loc, 'admin.results.more'));
      await more.click();
      await expect(row.locator('.f-title').textContent()).resolves.toBe(LONG_TITLE);
      await expect(more.getAttribute('aria-expanded')).resolves.toBe('true');
      const before = polls;
      await page.waitForTimeout(POLL_MS * 3 + 800);
      expect(polls - before).toBeGreaterThanOrEqual(3);
      await expect(row.locator('.f-title').textContent()).resolves.toBe(LONG_TITLE);
      await expect(more.getAttribute('aria-expanded')).resolves.toBe('true');
      await expect(more.textContent()).resolves.toBe(tx(loc, 'admin.results.less'));
      await more.click();
      await expect(row.locator('.f-title').textContent()).resolves.toBe(LONG_TITLE.slice(0, 140) + '…');
      await ctx.close();
    });
  }
});

// §10.2 and §10.8 need a service with no admin yet: one instance per test, so each starts from setup.
describe('first-admin screen (§10.2, §10.8 and the review of 2026-12-03)', () => {
  let fresh: Instance;
  let n = 0;
  const startFresh = async () => { n += 1; fresh = await start('fresh' + n, join(tmp, 'scan')); };
  const stopFresh = async () => { await fresh.admin.close(); };

  it('a sign-in still waiting does not make the setup screen busy', async () => {
    await startFresh();
    const { ctx, page } = await newPage(fresh, 'en', { signIn: false });
    await page.route('**/api/login', async (route) => { await new Promise((r) => setTimeout(r, 3000)); await route.continue(); });
    await page.locator('#login-email').fill(EMAIL);
    await page.locator('#login-password').fill(PW);
    await page.locator('#login-submit').click();
    await expect(page.locator('#login-submit').getAttribute('aria-disabled')).resolves.toBe('true');
    await page.locator('a[href="#/setup"]').click();
    await page.locator('#setup-submit').waitFor();
    await expect(page.locator('#setup-submit').getAttribute('aria-disabled')).resolves.toBeNull();
    await expect(page.locator('form.auth-card').getAttribute('aria-busy')).resolves.toBeNull();
    await expect(page.locator('#setup-submit').textContent()).resolves.toBe(tx('en', 'setup.create'));
    await page.waitForTimeout(3500);
    await expect(page.locator('#setup-submit').getAttribute('aria-disabled')).resolves.toBeNull();
    await ctx.close();
    await stopFresh();
  });

  for (const loc of LOCALES) {
    it(`${loc}: a refused setup answer that comes after a language change shows its error and keeps the typed values`, async () => {
      await startFresh();
      const { ctx, page } = await newPage(fresh, loc === 'en' ? 'ja' : 'en', { signIn: false });
      await page.goto('/#/setup');
      await page.route('**/api/setup', async (route) => {
        if (route.request().method() === 'POST') await new Promise((r) => setTimeout(r, 1500));
        await route.continue();
      });
      await page.locator('#setup-token').fill('SETUP-AAAA-AAAA');
      await page.locator('#setup-name').fill('Alex');
      await page.locator('#setup-email').fill(EMAIL);
      await page.locator('#setup-pw').fill(PW);
      await page.locator('#setup-pw2').fill(PW);
      await page.locator('#setup-submit').click();
      await expect(page.locator('#setup-submit').getAttribute('aria-disabled')).resolves.toBe('true');
      await page.locator('#setup-locale').selectOption(loc);
      await page.getByText(tx(loc, 'setup.errToken')).waitFor({ timeout: 5000 });
      await expect(page.locator('#setup-name').inputValue()).resolves.toBe('Alex');
      await expect(page.locator('#setup-email').inputValue()).resolves.toBe(EMAIL);
      await expect(page.locator('#setup-submit').getAttribute('aria-disabled')).resolves.toBeNull();
      await ctx.close();
      await stopFresh();
    });
  }

  it('§10.8: the Copy button puts the exact logs command on the clipboard', async () => {
    await startFresh();
    const { ctx, page } = await newPage(fresh, 'en', { signIn: false });
    await ctx.grantPermissions(['clipboard-read', 'clipboard-write'], { origin: fresh.base });
    await page.goto('/#/setup');
    await page.locator('#setup-copy').click();
    await page.locator('.toast').first().waitFor();
    expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(LOGS_CMD);
    await ctx.close();
    await stopFresh();
  });
});

// tier: A — docs/specs/admin-schedule-and-external-store.md §3.5, §4.3, §5: the "Scanned elsewhere" section and a
// view-only admin in a real browser (chromium via playwright) against an in-process `startAdmin`. Run with
//   npx playwright install chromium && npx vitest run -c vitest.browser.config.ts tests/browser/admin-external.browser.ts
// The external store is written by the real run steps (tests/helpers/dashboard-store). Every value is fictional.
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { chromium, type Browser, type Page } from 'playwright';
import { startAdmin, type StartedAdmin } from '../../src/admin/server.js';
import type { ScryptParams } from '../../src/admin/auth.js';
import { profileWith, repoExecutor, runInto, REPO_SCANNERS } from '../helpers/dashboard-store.js';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
type Catalog = Record<string, string>;
const cat = (loc: 'en' | 'ja'): Catalog => JSON.parse(readFileSync(join(root, 'admin-ui', 'i18n', loc + '.json'), 'utf8')) as Catalog;
const T = { en: cat('en'), ja: cat('ja') };
const tx = (loc: 'en' | 'ja', key: string): string => {
  const v = T[loc][key];
  if (v === undefined) throw new Error(loc + ' lacks ' + key);
  return v;
};
const FAST: ScryptParams = { N: 1024, r: 8, p: 1, keylen: 64, maxmem: 32 * 1024 * 1024 };
const EMAIL = 'admin@example.com';
const PW = 'correct horse battery';
const DAY = 24 * 60 * 60 * 1000;

let tmp: string;
let browser: Browser;
let admin: StartedAdmin;
let base: string;

async function signIn(loc: 'en' | 'ja'): Promise<{ page: Page; errors: string[] }> {
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 900 }, baseURL: base });
  await ctx.addInitScript((l) => { try { localStorage.setItem('secpatrol-admin.locale', l); } catch { /* ignore */ } }, loc);
  const page = await ctx.newPage();
  const errors: string[] = [];
  page.on('pageerror', (e) => errors.push(String(e)));
  await page.goto('/#/login');
  await page.locator('#login-email').fill(EMAIL);
  await page.locator('#login-password').fill(PW);
  await page.locator('#login-submit').click();
  await page.waitForURL(/#\/projects$/);
  return { page, errors };
}

beforeAll(async () => {
  tmp = mkdtempSync(join(tmpdir(), 'secpatrol-ext-ui-'));
  const gen = join(tmp, 'ext', 'gen-20261204T000000Z-aaaaaa');
  mkdirSync(gen, { recursive: true });
  symlinkSync(gen, join(tmp, 'ext', 'current'));
  const write = (name: string, at: Date, fail: Array<(typeof REPO_SCANNERS)[number]> = []): Promise<unknown> =>
    runInto({ stateDir: join(gen, 'secpatrol'), outDir: join(tmp, 'rep-' + name), name, profile: profileWith(REPO_SCANNERS), executor: repoExecutor({ fail }), now: at });
  await write('ci-app', new Date(Date.now() - 3600_000));
  await write('ci-old', new Date(Date.now() - 10 * DAY));
  await write('ci-part', new Date(Date.now() - 3600_000), ['semgrep']);
  const lines: string[] = [];
  admin = await startAdmin({
    host: '127.0.0.1', port: 0, stateDir: join(tmp, 'state'), scanRoot: join(tmp, 'scan'), outRoot: join(tmp, 'out'),
    cliConfigPath: join(tmp, 'none.yaml'), log: (l) => lines.push(l), scryptParams: FAST,
    mode: 'view', externalStore: join(tmp, 'ext', 'current'), parentEnv: { PATH: process.env.PATH },
  });
  base = `http://127.0.0.1:${admin.port}`;
  const token = lines.map((l) => /SETUP-[A-Z0-9]{4}-[A-Z0-9]{4}/.exec(l)?.[0]).find(Boolean) ?? '';
  const pre = await fetch(base + '/api/setup');
  const csrf = String(((await pre.json()) as { csrf: string }).csrf);
  const jar = pre.headers.getSetCookie().map((c) => c.split(';')[0]).join('; ');
  const r = await fetch(base + '/api/setup', {
    method: 'POST',
    headers: { Origin: base, 'Content-Type': 'application/json', 'X-CSRF-Token': csrf, Cookie: jar },
    body: JSON.stringify({ token, name: 'Alex', email: EMAIL, password: PW }),
  });
  expect(r.status).toBe(201);
  browser = await chromium.launch();
});
afterAll(async () => {
  await browser?.close();
  await admin?.close();
  rmSync(tmp, { recursive: true, force: true });
});

describe('Scanned elsewhere, in a view-only admin', () => {
  for (const loc of ['en', 'ja'] as const) {
    it(`${loc}: the list shows every profile with its marks, and no way to add a project`, async () => {
      const { page, errors } = await signIn(loc);
      await page.getByRole('heading', { name: tx(loc, 'admin.ext.title') }).waitFor();
      const rows = page.locator('section.card', { hasText: tx(loc, 'admin.ext.sub') }).locator('tbody tr');
      expect(await rows.count()).toBe(3);
      const row = (name: string) => rows.filter({ hasText: name });
      expect(await row('ci-old').innerText()).toContain(tx(loc, 'admin.ext.stale'));
      expect(await row('ci-part').innerText()).toContain(tx(loc, 'admin.ext.partial'));
      const app = await row('ci-app').innerText();
      expect(app).not.toContain(tx(loc, 'admin.ext.stale'));
      expect(app).not.toContain(tx(loc, 'admin.ext.partial'));
      // view only: no "Add project" and no Run now anywhere on the page
      expect(await page.getByRole('button', { name: tx(loc, 'projects.add') }).count()).toBe(0);
      expect(await page.getByRole('button', { name: tx(loc, 'sched.runNow') }).count()).toBe(0);
      expect(await page.locator('.page-head .muted').first().innerText()).toBe(tx(loc, 'admin.viewOnly.sub'));
      if (process.env.SECPATROL_SHOT_DIR) await page.screenshot({ path: join(process.env.SECPATROL_SHOT_DIR, `external-list-${loc}.png`), fullPage: true });
      expect(errors).toEqual([]);
      await page.context().close();
    });
  }

  it('a result page shows tiles and the findings with new / existing marks, and no Run now', async () => {
    const { page, errors } = await signIn('en');
    await page.getByRole('link', { name: 'ci-app' }).click();
    await page.waitForURL(/#\/external\/ci-app$/);
    await page.locator('.tile').first().waitFor();
    expect(await page.locator('.tile').count()).toBe(5);
    expect(await page.locator('.f-row').count()).toBeGreaterThan(0);
    expect(await page.getByRole('button', { name: tx('en', 'sched.runNow') }).count()).toBe(0);
    expect(await page.locator('.alert.warn').count()).toBe(0);
    expect(errors).toEqual([]);
    await page.context().close();
  });

  it('a stale profile and a partial one say so above the numbers', async () => {
    const { page } = await signIn('en');
    await page.goto('/#/external/ci-old');
    await page.locator('.alert.warn').first().waitFor();
    expect(await page.locator('.alert.warn').first().innerText()).toMatch(/more than 2 days ago/);
    await page.goto('/#/external/ci-part');
    await page.locator('.alert.warn').first().waitFor();
    expect(await page.locator('.alert.warn').first().innerText()).toBe(tx('en', 'admin.ext.partialAlert'));
    if (process.env.SECPATROL_SHOT_DIR) await page.screenshot({ path: join(process.env.SECPATROL_SHOT_DIR, 'external-result-partial-en.png'), fullPage: true });
    await page.goto('/#/external/nothing-here');
    await page.getByText(tx('en', 'admin.ext.notFound')).waitFor();
    await page.context().close();
  });

  it('the wizard route goes back to the list', async () => {
    const { page } = await signIn('en');
    await page.goto('/#/projects/new');
    await page.waitForURL(/#\/projects$/);
    await page.context().close();
  });
});

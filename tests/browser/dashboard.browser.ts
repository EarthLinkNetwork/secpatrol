// tier: A — ADR-0008 (measured values) in a real browser (chromium via playwright): the generated page opens
// from file://, makes no network request, logs no error, draws and filters 5,000 made-up
// findings within 1 second, never turns a javascript: value into a link, and still opens with
// 50,000 findings (the JSON.parse and first-draw times are printed for ADR-0008).
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { chromium, type Browser, type Page } from 'playwright';
import { buildDashboardData, DOCUMENTED_SCANNERS } from '../../src/dashboard/data.js';
import { renderDashboardHtml } from '../../src/dashboard/render.js';
import type { LoadedProfile } from '../../src/dashboard/load.js';
import type { Finding, Severity } from '../../src/core/finding.js';
import type { ReportInput } from '../../src/report/model.js';
import { SCANNER_IDS } from '../../src/config/schema.js';

const NOW = new Date('2026-11-11T09:00:00.000Z');
const SEVS: Severity[] = ['critical', 'high', 'medium', 'low', 'info'];

function fakeReport(name: string, n: number, scanner: string, runIds: string[]): ReportInput {
  const findings: Finding[] = Array.from({ length: n }, (_, i) => ({
    fingerprint: `${name}-${i.toString(16).padStart(10, '0')}`,
    scanner,
    ruleId: `${scanner}_check_${i % 140}`,
    title: `Fictional finding ${i}`,
    severity: SEVS[i % 5]!,
    priority: (i * 7) % 100,
    location: scanner === 'prowler' ? { path: `arn:aws:s3:::fictional-bucket-${i}` } : { path: `src/file${i % 50}.ts`, line: i % 300 },
    kev: i % 97 === 0,
    message: `Fictional message ${i}`,
    raw: {},
    diffState: i % 11 === 0 ? 'ignored' : i % 3 === 0 ? 'continuing' : 'new',
    firstSeen: '2026-11-01T00:00:00.000Z',
    ...(i % 13 === 0 ? { remediation: { task: `https://tasks.example.invalid/fictional/${i}`, since: '2026-11-10T00:00:00.000Z', stalled: i % 26 === 0 } } : {}),
    ...(i === 1 ? { location: { url: 'javascript:alert(1)' } } : {}),
  }));
  const count = (s: string): number => findings.filter((f) => f.diffState === s).length;
  return {
    profile: name,
    generatedAt: '2026-11-11T08:00:00.000Z',
    findings,
    resolved: [],
    counts: { new: count('new'), continuing: count('continuing'), ignored: count('ignored'), resolved: 0 },
    scannersRun: runIds,
    scannersSkipped: [],
    scannersFailed: [],
    uninspectedScopes: scanner === 'prowler' ? [{ scanner: 'prowler', scope: 'lambda:us-east-1', reason: { kind: 'access-denied', actions: ['lambda:ListFunctions'] } }] : [],
    excludedByDesign: [],
    scannersDisabled: SCANNER_IDS.filter((x) => !runIds.includes(x)),
    carriedForward: [],
    acceptance: { rules: [{ index: 0, kind: 'path', ruleId: 'r', target: 'src/a.ts', reason: 'javascript:alert(2)', expires: '2026-11-15T00:00:00Z', active: true, hits: 0 }] },
  };
}

function store(nAws: number): LoadedProfile[] {
  const runs = Array.from({ length: 10 }, (_, d) => ({
    schema: 1 as const,
    runAt: new Date(Date.UTC(2026, 10, 2 + d, 8)).toISOString(),
    profile: 'aws-account',
    status: 'ok' as const,
    counts: { new: d, continuing: 0, ignored: 0, resolved: 0 },
    open: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
    newBySeverity: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
    baseline: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
    scanners: { ran: ['prowler'], skipped: [], failed: [] },
    ...(d < 3 ? {} : { remediation: { holes: 100 - d, tasked: d, untriaged: 100 - 2 * d, stalled: 1, ignored: 5, ignoredNoExpiry: 0, fixedThisRun: 1, fixedTotal: d, ignoredGoneTotal: 0, foundTotal: 110, uninspected: 1, remediationFileLoaded: true } }),
  })).reverse();
  return [
    { name: 'aws-account', report: fakeReport('aws-account', nAws, 'prowler', ['prowler']), index: { headline: null, runs }, problems: [] },
    { name: 'web-repo', report: fakeReport('web-repo', 40, 'semgrep', ['semgrep', 'gitleaks']), index: null, problems: [] },
  ];
}

let browser: Browser;
let dir: string;

beforeAll(async () => {
  dir = mkdtempSync(join(tmpdir(), 'secscan-dash-browser-'));
  const executablePath = process.env.SECPATROL_CHROMIUM_PATH;
  browser = await chromium.launch(executablePath ? { executablePath } : {});
});

afterAll(async () => {
  await browser?.close();
  rmSync(dir, { recursive: true, force: true });
});

async function open(n: number): Promise<{ page: Page; requests: string[]; errors: string[]; ms: number; url: string }> {
  const file = join(dir, `dash-${n}.html`);
  writeFileSync(file, renderDashboardHtml(buildDashboardData(store(n), { now: NOW })), 'utf8');
  const url = pathToFileURL(file).href;
  const page = await browser.newPage();
  const requests: string[] = [];
  const errors: string[] = [];
  page.on('request', (r) => {
    if (r.url() !== url) requests.push(r.url());
  });
  page.on('console', (m) => {
    if (m.type() === 'error') errors.push(m.text());
  });
  page.on('pageerror', (e) => errors.push(e.message));
  page.on('dialog', (d) => {
    errors.push(`dialog: ${d.message()}`);
    void d.dismiss();
  });
  const t0 = Date.now();
  await page.goto(url, { waitUntil: 'load' });
  await page.waitForSelector('tr.grp');
  return { page, requests, errors, ms: Date.now() - t0, url };
}

describe('dashboard in chromium (ADR-0008 measured values)', () => {
  it('5,000 findings: draws and filters within 1 second, no request, no error, no unsafe link', async () => {
    const { page, requests, errors, ms } = await open(5_000);
    expect(requests).toEqual([]);
    expect(errors).toEqual([]);
    expect(ms).toBeLessThan(1_000);
    await expect(page.locator('h2').allTextContents()).resolves.toEqual(
      expect.arrayContaining([`資料の ${DOCUMENTED_SCANNERS.length} 検査`, '見出し（profile ごと）', '日ごとの推移', '検査器ごとの状態（最新の回）', '指摘', '受け入れの規則と期限']),
    );
    await expect(page.locator(`text=資料の ${DOCUMENTED_SCANNERS.length} 検査のうち`).first().textContent()).resolves.toContain('報告された抜け無しで回った');

    const sev = page.locator('section:has(h2:text("指摘")) select').first();
    const t1 = Date.now();
    await sev.selectOption('critical');
    const info = await page.locator('section:has(h2:text("指摘")) p.muted').first().textContent();
    expect(Date.now() - t1).toBeLessThan(1_000);
    expect(info).toContain('種類ごとのまとめ');
    // 1,000 critical findings in the prowler profile + 8 in the repo profile.
    expect(info).toMatch(/・1008 件/);

    await page.locator('tr.grp').first().click();
    await expect(page.locator('tr.open').count()).resolves.toBe(1);
    const search = page.locator('input[placeholder="題名・ruleId・場所"]');
    const t2 = Date.now();
    await search.fill('Fictional finding 4999');
    expect(Date.now() - t2).toBeLessThan(1_000);
    await expect(page.locator('section:has(h2:text("指摘")) p.muted').first().textContent()).resolves.toContain('（0 件）');
    await sev.selectOption('');
    await search.fill('Fictional finding 1');
    await expect(page.locator('a[href^="javascript:"]').count()).resolves.toBe(0);
    expect(await page.locator('a[href^="https://tasks.example.invalid/"]').count()).toBeGreaterThan(0);
    expect(await page.locator('a').evaluateAll((as) => as.every((a) => a.getAttribute('rel') === 'noopener noreferrer'))).toBe(true);
    expect(errors).toEqual([]);
    expect(requests).toEqual([]);
    await page.close();
  });

  it('50,000 findings: still opens (time printed for ADR-0008)', async () => {
    const { page, requests, errors, ms } = await open(50_000);
    const parseMs = await page.evaluate(() => {
      const t = performance.now();
      JSON.parse(document.getElementById('data')!.textContent!);
      return performance.now() - t;
    });
    process.stdout.write(`dashboard 50,000 findings: open + first draw ${ms} ms, JSON.parse ${Math.round(parseMs)} ms\n`);
    expect(requests).toEqual([]);
    expect(errors).toEqual([]);
    expect(ms).toBeLessThan(60_000);
    await page.close();
  });
});

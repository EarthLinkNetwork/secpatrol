// tier: A — the page script (CLIENT_JS) run against a tiny fake DOM (no browser): what it draws
// for a profile whose report and record are from different runs (ADR-0008 §5: that stops only the
// reconcile; the carried breakdown is still shown). Every value is fictional.
import { describe, expect, it } from 'vitest';
import { runInNewContext } from 'node:vm';
import { CLIENT_JS } from '../../src/dashboard/client.js';
import { buildDashboardData, DOCUMENTED_SCANNERS } from '../../src/dashboard/data.js';
import type { LoadedProfile } from '../../src/dashboard/load.js';
import type { ReportInput } from '../../src/report/model.js';
import { SCANNER_IDS } from '../../src/config/schema.js';

interface FakeNode { tag: string; nodeType: number; text: string; children: FakeNode[] }

function fakeDocument(json: string): { document: unknown; root: FakeNode } {
  const make = (tag: string): FakeNode & Record<string, unknown> => {
    const n: FakeNode & Record<string, unknown> = {
      tag,
      nodeType: 1,
      text: '',
      children: [],
      value: '',
      disabled: false,
      setAttribute() {},
      addEventListener() {},
      appendChild(c: FakeNode) {
        // like the real DOM: only nodes can be appended
        if (typeof c !== 'object' || c === null || typeof (c as unknown as { nodeType?: unknown }).nodeType !== 'number') throw new TypeError('not a Node');
        n.children.push(c);
        return c;
      },
      removeChild(c: FakeNode) { n.children = n.children.filter((x) => x !== c); return c; },
    };
    Object.defineProperty(n, 'firstChild', { get: () => n.children[0] ?? null });
    Object.defineProperty(n, 'textContent', {
      get: () => n.text,
      set: (v: string) => { n.text = String(v); n.children = []; },
    });
    return n;
  };
  const root = make('div');
  const data = make('script');
  data.text = json;
  const document = {
    getElementById: (id: string) => (id === 'data' ? data : id === 'app' ? root : null),
    createElement: (t: string) => make(t),
    createElementNS: (_ns: string, t: string) => make(t),
    createTextNode: (t: string) => { const n = make('#text'); n.text = String(t); return n; },
  };
  return { document, root };
}

function allText(n: FakeNode): string {
  return n.text + n.children.map(allText).join('');
}

describe('page script: carried breakdown without a reconcile', () => {
  it('shows the carried groups even when the report and the record are from different runs', () => {
    const report = {
      profile: 'a',
      generatedAt: '2026-11-11T08:00:00.000Z',
      findings: [],
      resolved: [],
      counts: { new: 0, continuing: 0, ignored: 0, resolved: 0 },
      scannersRun: [],
      scannersSkipped: [],
      scannersFailed: [{ scanner: 'prowler', reason: 'prowler exited 3' }],
      uninspectedScopes: [],
      excludedByDesign: [],
      scannersDisabled: SCANNER_IDS.filter((id) => id !== 'prowler'),
      carriedForward: [{ scanner: 'prowler', scope: 'iam:global', severity: 'critical', holes: 7, ignored: 2, tasked: 1, stalled: 0 }],
    } as unknown as ReportInput;
    const lp: LoadedProfile = {
      name: 'a',
      report,
      index: { headline: { asOf: '2026-11-11T07:00:00.000Z', health: 'failed', progress: 'untriaged' } as never, runs: [] },
      problems: [],
    };
    const data = buildDashboardData([lp], { now: new Date('2026-11-11T09:00:00.000Z') });
    expect(data.profiles[0]).toMatchObject({ sameRun: false, reconcile: null });
    const { document, root } = fakeDocument(JSON.stringify(data));
    runInNewContext(CLIENT_JS, { document, console });
    const text = allText(root);
    expect(text).toContain('引き継いだ指摘（報告 2026-11-11T08:00:00.000Z の時点');
    expect(text).toContain('iam:global');
    expect(text).toContain('照合しない');
  });
});

function baseReport(over: Record<string, unknown> = {}): ReportInput {
  return {
    profile: 'x',
    generatedAt: '2026-11-11T08:00:00.000Z',
    findings: [],
    resolved: [],
    counts: { new: 0, continuing: 0, ignored: 0, resolved: 0 },
    scannersRun: ['prowler'],
    scannersSkipped: [],
    scannersFailed: [],
    uninspectedScopes: [],
    excludedByDesign: [],
    scannersDisabled: SCANNER_IDS.filter((id) => id !== 'prowler'),
    carriedForward: [],
    ...over,
  } as unknown as ReportInput;
}

function lp(name: string, report: ReportInput): LoadedProfile {
  return {
    name,
    report: { ...report, profile: name },
    index: { headline: { asOf: report.generatedAt, health: 'ok', progress: 'zero' } as never, runs: [] },
    problems: [],
  };
}

let lastErrors: string[] = [];

function draw(data: unknown): string {
  const { document, root } = fakeDocument(JSON.stringify(data));
  const errors: string[] = [];
  runInNewContext(CLIENT_JS, { document, console: { error: (m: string) => errors.push(String(m)) } });
  lastErrors = errors;
  return allText(root);
}

describe('page script: a broken value only breaks itself', () => {
  it('an object where a string was expected is drawn as text and the later sections still draw', () => {
    const broken = baseReport({ uninspectedScopes: [{ scanner: 'prowler', scope: { region: 'PLANTED-REGION' } }] });
    const data = buildDashboardData([lp('good', baseReport()), lp('bad', broken)], { now: new Date('2026-11-11T09:00:00.000Z') });
    const text = draw(data);
    expect(text).toContain('PLANTED-REGION');
    expect(text).not.toContain('描けませんでした');
    expect(lastErrors).toEqual([]);
    expect(text).toContain('いつも出す注記');
  });

  it('a section that throws shows one line and the next sections still draw', () => {
    const data = buildDashboardData([lp('good', baseReport())], { now: new Date('2026-11-11T09:00:00.000Z') });
    (data.profiles[0] as unknown as { trend: unknown }).trend = null;
    const text = draw(data);
    expect(text).toContain('「日ごとの推移」の節は描けませんでした');
    expect(lastErrors).toEqual(['secscan dashboard: section "日ごとの推移" could not be drawn']);
    expect(text).toContain('いつも出す注記');
  });
});

describe('page script: the findings list redraw', () => {
  it('a finding row that breaks the list shows one line and a console error, not an empty list', () => {
    const data = buildDashboardData([lp('good', baseReport())], { now: new Date('2026-11-11T09:00:00.000Z') });
    (data as unknown as { groups: unknown }).groups = [{ profile: 'good', scanner: 'prowler', ruleId: 'r', cells: { 'new|high': null }, total: 1, maxPriority: 1, shown: 0 }];
    const text = draw(data);
    expect(text).toContain('指摘の一覧は描けませんでした');
    expect(lastErrors).toContain('secscan dashboard: the findings list could not be drawn');
    expect(text).toContain('いつも出す注記');
  });
});

describe('page script: the documented checks are counted, never a number written in the script', () => {
  it('the heading, the summary and the "outside" mark all read the documented list length', () => {
    const data = buildDashboardData([lp('good', baseReport())], { now: new Date('2026-11-11T09:00:00.000Z') });
    const n = DOCUMENTED_SCANNERS.length;
    expect(data.verdictSummary.total).toBe(n);
    const text = draw(data);
    expect(lastErrors).toEqual([]);
    expect(text).toContain(`資料の ${n} 検査のうち ${data.verdictSummary.ok} 個が`);
    // a scanner outside the documented list (DAST tools are not documented) carries the same count
    expect(SCANNER_IDS.some((id) => !(DOCUMENTED_SCANNERS as readonly string[]).includes(id))).toBe(true);
    expect(text).toContain(`資料の ${n} 検査の外`);
    expect(text).not.toMatch(/資料の 10 検査/);
    expect(CLIENT_JS).not.toMatch(/資料の \d+ 検査/);
  });
});

// docs/specs/admin-ui-min.md §10.1 (P0-1), §10.3 (P1-2) and §10.6 P2-2, UI half. The decisions of the
// project page are small pure functions of admin-ui/app.js; this test takes their source out of the shipped
// APP_JS and runs it, so the tables of the spec are checked against the code that ships (no test hook in
// the page). The rest is static: where the tiles, the status region and the progress line are built.
import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { APP_JS } from '../../src/admin/ui/assets.js';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
const read = (p: string): Record<string, string> => JSON.parse(readFileSync(join(root, p), 'utf8')) as Record<string, string>;
const shipped = { en: read('admin-ui/i18n/en.json'), ja: read('admin-ui/i18n/ja.json') };

/** The source of `function name(...) { ... }` in `src` (braces matched; the helpers hold no brace in a string). */
function fnSource(src: string, name: string): string {
  const start = src.indexOf(`function ${name}(`);
  expect(start, `function ${name} in app.js`).toBeGreaterThanOrEqual(0);
  const open = src.indexOf('{', start);
  let depth = 0;
  for (let i = open; i < src.length; i++) {
    if (src[i] === '{') depth += 1;
    if (src[i] === '}') depth -= 1;
    if (depth === 0) return src.slice(start, i + 1);
  }
  throw new Error(`unbalanced ${name}`);
}

const RUN_STATUS_LINE = /var RUN_STATUS = \{[^}]*\};/.exec(APP_JS)?.[0] ?? '';
type Line = { key: string; vars?: Record<string, unknown> };
type View = { badge: string | null; lines: Line[] };
const errors: unknown[][] = [];
const fakeConsole = { error: (...a: unknown[]) => errors.push(a) };
// eslint-disable-next-line @typescript-eslint/no-implied-eval
const load = <T>(name: string): T => new Function('console', `${RUN_STATUS_LINE}\n${fnSource(APP_JS, name)}\nreturn ${name};`)(fakeConsole) as T;

const runView = load<(run: unknown, ofRun: string | null, outcome: string | null) => View>('runView');
const endMessage = load<(ofRun: string | null, outcome: string, open: number) => Line>('endMessage');
const createdToast = load<(run: unknown) => { key: string; kind: string }>('createdToast');
const elapsedMin = load<(startedAt: string, now: number) => number>('elapsedMin');

const ended = (state: string, reason = 'ok') => ({ runId: 'r1', state, reason, startedAt: '2026-11-12T08:00:00.000Z', endedAt: '2026-11-12T08:10:00.000Z' });

describe('run badge and reason lines (§10.1 table)', () => {
  const rows: [string, unknown, string | null, string | null, View][] = [
    ['idle', { state: 'idle' }, null, null, { badge: null, lines: [] }],
    ['no run', null, null, null, { badge: null, lines: [] }],
    ['queued', { runId: 'r1', state: 'queued', reason: 'ok', startedAt: 'x', endedAt: null }, null, null, { badge: 'queued', lines: [] }],
    ['running with an older outcome', { runId: 'r1', state: 'running', reason: 'ok', startedAt: 'x', endedAt: null }, 'r0', 'partial', { badge: 'running', lines: [] }],
    ['done, ofRun null', ended('done'), null, 'complete', { badge: 'succeeded', lines: [{ key: 'admin.reason.ok' }] }],
    ['failed, ofRun null', ended('failed', 'clone_failed'), null, null, { badge: 'failed', lines: [{ key: 'admin.reason.clone_failed' }] }],
    ['done complete', ended('done'), 'r1', 'complete', { badge: 'succeeded', lines: [{ key: 'admin.reason.ok' }] }],
    ['failed complete', ended('failed', 'timeout'), 'r1', 'complete', { badge: 'failed', lines: [{ key: 'admin.reason.timeout' }] }],
    ['done partial', ended('done'), 'r1', 'partial', { badge: 'partial', lines: [{ key: 'admin.run.partial' }] }],
    ['failed partial, scan_failed', ended('failed', 'scan_failed'), 'r1', 'partial', { badge: 'partial', lines: [{ key: 'admin.run.partial' }] }],
    ['failed partial, timeout', ended('failed', 'timeout'), 'r1', 'partial', { badge: 'partial', lines: [{ key: 'admin.run.partial' }, { key: 'admin.reason.timeout' }] }],
    ['done none', ended('done'), 'r1', 'none', { badge: 'failed', lines: [{ key: 'admin.run.noneRan' }] }],
    ['failed none, restarted', ended('failed', 'admin_restarted'), 'r1', 'none', { badge: 'failed', lines: [{ key: 'admin.run.noneRan' }, { key: 'admin.reason.admin_restarted' }] }],
  ];
  for (const [name, run, ofRun, outcome, want] of rows) {
    it(name, () => {
      errors.length = 0;
      expect(runView(run, ofRun, outcome)).toEqual(want);
      expect(errors).toEqual([]);
    });
  }

  it('any other combination: the state as today and console.error with the three values', () => {
    errors.length = 0;
    expect(runView(ended('done'), 'r1', 'unknown')).toEqual({ badge: 'succeeded', lines: [{ key: 'admin.reason.ok' }] });
    expect(errors).toHaveLength(1);
    errors.length = 0;
    expect(runView({ ...ended('done'), state: 'weird' }, 'r1', 'complete')).toEqual({ badge: 'failed', lines: [{ key: 'admin.reason.ok' }] });
    expect(errors).toHaveLength(1);
  });

  it('never "Succeeded" when a chosen check did not run fully', () => {
    for (const st of ['done', 'failed']) for (const o of ['partial', 'none']) expect(runView(ended(st), 'r1', o).badge).not.toBe('succeeded');
  });
});

describe('end-of-run message (§10.3 table)', () => {
  it('one message per row', () => {
    errors.length = 0;
    expect(endMessage('r1', 'complete', 3)).toEqual({ key: 'admin.run.ended', vars: { n: 3 } });
    expect(endMessage('r1', 'partial', 2)).toEqual({ key: 'admin.run.endedPartial', vars: { n: 2 } });
    expect(endMessage('r1', 'none', 0)).toEqual({ key: 'admin.run.endedNone' });
    expect(endMessage(null, 'complete', 0)).toEqual({ key: 'admin.run.endedNoResults' });
    expect(endMessage(null, 'unknown', 0)).toEqual({ key: 'admin.run.endedNoResults' });
    expect(errors).toEqual([]);
  });
});

describe('the toast after create (§10.6 P2-2)', () => {
  it('one toast, picked by explicit conditions, never with a run id', () => {
    errors.length = 0;
    expect(createdToast({ runId: 'r-123' })).toEqual({ key: 'admin.runs.createdStarted', kind: 'ok' });
    expect(createdToast(null)).toEqual({ key: 'wiz.created', kind: 'ok' });
    expect(createdToast({ skipped: 'stopping' })).toEqual({ key: 'admin.runs.createdNotStarted', kind: 'warn' });
    expect(createdToast({ skipped: 'already_running' })).toEqual({ key: 'admin.runs.createdStarted', kind: 'ok' });
    expect(errors).toEqual([]);
    expect(createdToast({ odd: true })).toEqual({ key: 'wiz.created', kind: 'ok' });
    expect(errors).toHaveLength(1);
  });

  it('no toast names a run id; Run now says the scan has started; runs.queued is gone', () => {
    expect(APP_JS).not.toMatch(/toast\([^\n]*runId/);
    expect(APP_JS).not.toContain('runs.queued');
    expect(fnSource(APP_JS, 'screenProject')).toMatch(/r\.status === 202\) toast\(t\('admin\.runs\.started'\), 'ok'\)/);
    expect(shipped.en).not.toHaveProperty(['runs.queued']);
    expect(shipped.ja).not.toHaveProperty(['runs.queued']);
    expect(shipped.en['admin.runs.createdStarted']).not.toMatch(/\{(runId|run)\}/);
  });
});

describe('progress while a scan runs (§10.3)', () => {
  it('elapsed minutes from startedAt, never negative', () => {
    const t0 = Date.parse('2026-11-12T08:00:00.000Z');
    expect(elapsedMin('2026-11-12T08:00:00.000Z', t0 + 3 * 60_000 + 5_000)).toBe(3);
    expect(elapsedMin('2026-11-12T08:00:00.000Z', t0 - 60_000)).toBe(0);
    expect(elapsedMin('not a date', t0)).toBe(0);
  });

  it('the severity tiles are built only when a report exists', () => {
    const calls = [...APP_JS.matchAll(/sevTiles\(/g)].length;
    expect(calls).toBe(3); // the definition, the project page, and the "Scanned elsewhere" page (§3.5: only with a report)
    expect(APP_JS).toMatch(/var none = p\.neverScanned \|\| summary\.reportAt === null;\n\s+if \(!none\) wrap\.appendChild\(sevTiles\(summary\)\)/);
    // Review of 2026-12-03: and not when no check finished (outcome 'none').
    expect(APP_JS).toMatch(/if \(data\.results && data\.results\.reportAt !== null && !\(cov && cov\.outcome === 'none'\)\) wrap\.appendChild\(sevTiles\(data\.results\)\)/);
  });

  it('the status region is made once, outside draw, and draw never touches it; the progress line has no role', () => {
    const screen = fnSource(APP_JS, 'screenProject');
    expect(screen).toMatch(/h\('p', \{ class: 'help', id: 'run-status', role: 'status', 'aria-live': 'polite' \}\)/);
    const draw = fnSource(screen, 'drawNow');
    expect(draw).not.toMatch(/statusEl|run-status|role: 'status'/);
    const elapsedLine = APP_JS.split('\n').find((l) => l.includes("'admin.run.elapsed'"));
    expect(elapsedLine).toBeDefined();
    expect(elapsedLine).not.toMatch(/role|aria-live/);
    // The end message is written in load(), with textContent, only on a change from queued/running to done/failed.
    expect(fnSource(screen, 'load')).toMatch(/statusEl\.textContent = /);
  });

  it('the results card does not tell the reader to run a scan while one runs', () => {
    expect(shipped.en['admin.results.none']).toBe('No scan results yet.');
    expect(shipped.ja['admin.results.none']).toBe('検査の結果はまだありません。');
    expect(fnSource(APP_JS, 'resultsCard')).toMatch(/admin\.results\.running/);
  });
});

describe('checks of the run (§10.1 screen)', () => {
  it('the empty list says well done only for a complete outcome', () => {
    const card = fnSource(APP_JS, 'resultsCard');
    expect(card).toMatch(/outcome === 'complete'\) listEl = empty\('ff\.emptyClean'\)/);
    expect(card).toMatch(/outcome === 'partial'\) listEl = empty\('admin\.results\.emptyPartial'\)/);
    // Review of HEAD a9cc15b (P3): a report whose checks cannot be read still says something, never 'clean'.
    expect(card).toMatch(/outcome === 'unknown'\) listEl = empty\('admin\.results\.emptyPartial'\)/);
    // Review of 2026-12-03: with no check finished, the list does not speak of "the checks that ran".
    expect(card).toMatch(/outcome === 'none'\) listEl = empty\('admin\.results\.emptyNone'\)/);
  });

  it('no check finished: its own warning before where the tiles go, no tiles, and texts that do not say "some"', () => {
    const draw = fnSource(fnSource(APP_JS, 'screenProject'), 'drawNow');
    expect(draw).toMatch(/cov\.outcome === 'partial'\) wrap\.appendChild\(h\('div', \{ class: 'alert warn' \}, t\('admin\.results\.partialNote'\)\)\)/);
    expect(draw).toMatch(/cov\.outcome === 'none'\) wrap\.appendChild\(h\('div', \{ class: 'alert warn' \}, t\('admin\.results\.noneNote'\)\)\)/);
    expect(draw.indexOf("'admin.results.noneNote'")).toBeLessThan(draw.indexOf('sevTiles('));
    expect(draw).toMatch(/!\(cov && cov\.outcome === 'none'\)\) wrap\.appendChild\(sevTiles\(/);
    expect(shipped.ja['admin.results.noneNote']).not.toContain('一部');
    expect(shipped.ja['admin.results.emptyNone']).not.toContain('動いた検査');
    expect(shipped.en['admin.results.emptyNone']).not.toMatch(/checks that ran/);
  });

  it('sentences on one line: a space in en, none after 「。」 in ja', () => {
    // eslint-disable-next-line @typescript-eslint/no-implied-eval
    const gap = (loc: string) => (new Function('locale', `${fnSource(APP_JS, 'sentenceGap')}\nreturn sentenceGap;`)(loc) as () => string)();
    expect(gap('en')).toBe(' ');
    expect(gap('ja')).toBe('');
    expect(fnSource(APP_JS, 'scanReasonText')).toMatch(/parts\.join\(sentenceGap\(\)\)/);
    expect(APP_JS).toMatch(/noReport \? sentenceGap\(\) \+ t\('admin\.run\.firstEstimate'\)/);
  });

  it('the partial warning stands before the tiles', () => {
    const draw = fnSource(fnSource(APP_JS, 'screenProject'), 'drawNow');
    const warn = draw.indexOf("'admin.results.partialNote'");
    expect(warn).toBeGreaterThan(0);
    expect(warn).toBeLessThan(draw.indexOf('sevTiles('));
  });

  it('every admin.* key written in full in app.js is in both shipped catalogs', () => {
    const keys = new Set([...APP_JS.matchAll(/'(admin\.[\w.-]*[\w-])'/g)].map((m) => m[1]!));
    expect(keys.size).toBeGreaterThan(20);
    for (const k of keys) {
      expect(shipped.en, `en lacks ${k}`).toHaveProperty([k]);
      expect(shipped.ja, `ja lacks ${k}`).toHaveProperty([k]);
    }
  });
});

// Review of 2026-12-03: the second column read 「検査」 like the first, and a disabled check said 'Off in config'
// although the server also turns a check off for a missing lockfile or git history.
describe('checks table of the run (§10.1): column heads and the off state', () => {
  type Col = { head: string; cell: (r: Record<string, unknown>) => unknown };
  const build = (loc: 'en' | 'ja') => {
    const t = (k: string) => {
      expect(shipped[loc], `${loc} lacks ${k}`).toHaveProperty([k]);
      return shipped[loc][k]!;
    };
    const table = (cols: Col[]) => cols;
    const h = (_tag: string, _a: unknown, ...kids: unknown[]) => kids;
    const badge = (text: string, cls: string) => ({ text, cls });
    // eslint-disable-next-line @typescript-eslint/no-implied-eval
    const fn = new Function('t', 'h', 'table', 'badge', 'scanReasonText', `${fnSource(APP_JS, 'checksTable')}\nreturn checksTable;`)(
      t, h, table, badge, () => '—') as (rows: unknown[]) => unknown[];
    return (fn([]) as unknown[])[1] as Col[];
  };
  for (const loc of ['en', 'ja'] as const) {
    it(`${loc}: every column head is different`, () => {
      const heads = build(loc).map((c) => c.head);
      expect(heads).toHaveLength(4);
      expect(new Set(heads).size).toBe(heads.length);
    });
    it(`${loc}: a disabled check reads a plain Off and keeps the mock's cell-disabled class`, () => {
      const result = build(loc)[2]!;
      expect(result.cell({ state: 'disabled' })).toEqual({ text: loc === 'en' ? 'Off' : 'オフ', cls: 'cell cell-disabled' });
      expect(result.cell({ state: 'failed' })).toEqual({ text: shipped[loc]['cell.failed'], cls: 'cell cell-failed' });
    });
  }
  it('the end message without a report names the "Last run" card by its title', () => {
    expect(shipped.en['admin.run.endedNoResults']).toContain(`"${shipped.en['projects.lastRun']}"`);
    expect(shipped.ja['admin.run.endedNoResults']).toContain(`「${shipped.ja['projects.lastRun']}」`);
    expect(shipped.ja['admin.run.endedNoResults']).not.toContain('前回');
  });
});

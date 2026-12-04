// docs/specs/admin-ui-min.md §10.2 (P1-1: show that sign-in is working) and §10.5 (P1-4: keep keyboard focus,
// a title per screen). The small decisions (`api()` on a failed fetch, `redraw()` choosing where focus goes)
// are taken out of the shipped APP_JS and run against stubs; the wiring of the screens is checked in the
// source, and the texts against the spec's tables. The browser checks of these sections belong to the
// harness of §10.11.
import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { APP_JS, STYLES_CSS } from '../../src/admin/ui/assets.js';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
const read = (p: string): Record<string, string> => JSON.parse(readFileSync(join(root, p), 'utf8')) as Record<string, string>;
const shipped = { en: read('admin-ui/i18n/en.json'), ja: read('admin-ui/i18n/ja.json') };

/** The source of `function name(...) { ... }` in `src` (braces matched; these helpers hold no brace in a string). */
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

// ---------------------------------------------------------------- §10.2 P1-1

type Answer = { status: number; data: Record<string, unknown> };
type Api = (method: string, path: string, body?: unknown, csrf?: string) => Promise<Answer>;
// eslint-disable-next-line @typescript-eslint/no-implied-eval
const apiWith = (fetchStub: unknown): Api => new Function('fetch', `${fnSource(APP_JS, 'api')}\nreturn api;`)(fetchStub) as Api;

describe('§10.2 api() turns a failed fetch into status 0', () => {
  it('a rejected fetch answers { status: 0, data: {} } instead of rejecting', async () => {
    const api = apiWith(() => Promise.reject(new TypeError('Failed to fetch')));
    await expect(api('POST', '/api/login', { email: 'a', password: 'b' })).resolves.toEqual({ status: 0, data: {} });
  });
  it('an answer keeps its status and body; a body that is not JSON reads as {}', async () => {
    const ok = apiWith(() => Promise.resolve({ status: 401, json: () => Promise.resolve({ error: 'invalid' }) }));
    await expect(ok('POST', '/api/login', {})).resolves.toEqual({ status: 401, data: { error: 'invalid' } });
    const bad = apiWith(() => Promise.resolve({ status: 502, json: () => Promise.reject(new SyntaxError('x')) }));
    await expect(bad('GET', '/api/session')).resolves.toEqual({ status: 502, data: {} });
  });
});

describe('§10.2 sign-in and first-admin forms while the request is out', () => {
  const login = fnSource(APP_JS, 'screenLogin');
  const setup = fnSource(APP_JS, 'screenSetup');

  it('the busy flag lives in S (kept across a language change), not in the screen', () => {
    expect(APP_JS).toMatch(/var S = \{[^}]*authBusy: null/);
    expect(login).not.toMatch(/var authBusy/);
    expect(setup).not.toMatch(/var authBusy/);
  });

  // Review of 2026-12-03: one shared flag made the setup screen show 'Creating the admin…' while a sign-in was out.
  it('each screen reads and sets only its own value of S.authBusy', () => {
    expect(login).toContain("var busy = S.authBusy === 'login';");
    expect(setup).toContain("var busy = S.authBusy === 'setup';");
    for (const [src, own, other] of [[login, 'login', 'setup'], [setup, 'setup', 'login']] as const) {
      expect(src).not.toContain(`'${other}'; draw();`);
      expect(src).toContain(`S.authBusy = '${own}'; draw();`);
      expect(src).not.toMatch(/S\.authBusy \?|if \(S\.authBusy\)|S\.authBusy = (true|false)/);
    }
  });

  for (const [name, src, busyKey, own] of [['sign-in', login, 'admin.auth.signingIn', 'login'], ['first-admin', setup, 'admin.setup.creating', 'setup']] as const) {
    it(`${name}: a second submit sends nothing, the flag is set before the request and cleared on every answer`, () => {
      // The early return comes before any request and before the local checks of the form.
      const submit = src.slice(src.indexOf('onsubmit'));
      const early = submit.indexOf(`if (S.authBusy === '${own}') return;`);
      expect(early).toBeGreaterThan(0);
      expect(early).toBeLessThan(submit.indexOf("api('POST'"));
      expect(submit).toMatch(new RegExp(`S\\.authBusy = '${own}';[^\\n]*\\n?[^\\n]*api\\('POST'`));
      // The answer (any status, also 0 from a failed fetch) clears the flag first — only its own value, so a
      // request of the other screen sent meanwhile keeps its busy mark (review of HEAD a9cc15b, P3).
      expect(submit).toMatch(new RegExp(`api\\('POST', [^\\n]*\\.then\\(function \\(r\\) \\{\\s*(//[^\\n]*\\s*)?if \\(S\\.authBusy === '${own}'\\) S\\.authBusy = null;`));
      expect(submit).not.toMatch(/\{\s*S\.authBusy = null;/);
      expect(src).toMatch(/r\.status === 0/);
      expect(src).toMatch(/t\('admin\.errNetwork'\)/);
    });
    it(`${name}: aria-busy on the form, aria-disabled (not disabled) on the button, a spinner and the busy text`, () => {
      expect(src).toMatch(/'aria-busy': busy \? 'true' : null/);
      expect(src).toMatch(/'aria-disabled': busy \? 'true' : null/);
      expect(src).not.toMatch(/disabled: (S\.authBusy|busy) /);
      expect(APP_JS).toMatch(/function busyLabel\(/);
      expect(fnSource(APP_JS, 'busyLabel')).toMatch(/h\('span', \{ class: 'spinner', 'aria-hidden': 'true' \}\)/);
      expect(src).toContain(`t('${busyKey}')`);
    });
    it(`${name}: an answer that comes after a language change redraws the screen now shown`, () => {
      expect(src).toMatch(/wrap\.isConnected/);
      expect(src).toMatch(/render\(\)/);
    });
  }

  it('sign-in: the error of an answer that came after a language change is shown on the new screen', () => {
    expect(APP_JS).toMatch(/var S = \{[^}]*authErr: null/);
    expect(login).toMatch(/err = S\.authErr;\s*S\.authErr = null;/);
    expect(fnSource(login, 'redrawLogin')).toMatch(/S\.authErr = err; render\(\);/);
  });

  // Review of 2026-12-03: the first-admin answer (errors and typed values) was lost when a language change rebuilt it.
  it('first-admin: the form and the errors of an answer that came after a language change go to the new screen', () => {
    expect(APP_JS).toMatch(/var S = \{[^}]*setupCarry: null/);
    expect(setup).toMatch(/var st = S\.setupCarry \|\|/);
    expect(setup).toMatch(/S\.setupCarry = null;\s*S\.setupDraft = st;/);
    expect(fnSource(setup, 'redrawSetup')).toMatch(/S\.setupCarry = st; render\(\);/);
  });

  // Review of HEAD a9cc15b (P3): a language change with no request out rebuilt the form empty.
  it('first-admin: a language change with no request out keeps the token, name and email, never the passwords', () => {
    expect(APP_JS).toMatch(/var S = \{[^}]*setupDraft: null/);
    expect(setup).toMatch(/draft \? \{ token: draft\.token, name: draft\.name, email: draft\.email, pw: '', pw2: '', errors: \{\} \}/);
    // A created admin drops the draft.
    expect(setup).toMatch(/S\.setupNeeded = false; S\.setupDraft = null;/);
  });

  it('the sign-in screen says how to reset a forgotten password, under the rate-limit note', () => {
    const note = login.indexOf("t('auth.rateLimitNote')");
    const forgot = login.indexOf("t('admin.auth.forgot')");
    expect(note).toBeGreaterThan(0);
    expect(forgot).toBeGreaterThan(note);
    expect(login).toContain("code('docker compose -f docker/compose.yaml exec admin secscan admin reset-password --email <email>')");
  });

  it('the stylesheet has the spinner, without the turning under reduced motion (shipped and mock)', () => {
    const mockCss = readFileSync(join(root, 'docs', 'mocks', 'admin-ui', 'styles.css'), 'utf8');
    for (const css of [STYLES_CSS, mockCss]) {
      expect(css).toMatch(/\.spinner \{[^}]*inline-size: 12px;[^}]*animation: spin 1s linear infinite;/);
      expect(css).toMatch(/@keyframes spin \{/);
      expect(css).toMatch(/@media \(prefers-reduced-motion: reduce\) \{\s*\.spinner \{ animation: none; \}/);
      expect(css).toMatch(/\.btn\[aria-disabled="true"\]/);
    }
  });

  it('the README says sign-in can take about a minute on Apple silicon (en and ja)', () => {
    const readme = readFileSync(join(root, 'README.md'), 'utf8');
    expect(readme).toContain('On Apple silicon, signing in and creating the admin can take about a minute, because the password check runs through emulation of the Intel image.');
    expect(readme).toContain('Apple silicon の Mac では、Intel 向けの image を変換しながら動かすため、サインインと管理者の作成に 1 分ほどかかることがあります。');
  });
});

// ---------------------------------------------------------------- §10.5 P1-4

/** A tiny stand-in for the DOM: elements by id, one active element, `contains` by a flag. */
type El = {
  id: string; isConnected: boolean; focusable: boolean; inRoot: boolean; attrs: Record<string, string>;
  selectionStart: number | null; selectionEnd: number | null; caretSet: [number, number] | null;
  focus: () => void; getAttribute: (k: string) => string | null; setSelectionRange: (a: number, b: number) => void;
};
function fakeDoc() {
  const byId = new Map<string, El>();
  const body = { id: '', isConnected: true } as unknown as El;
  const doc = {
    body,
    activeElement: body as El,
    getElementById: (id: string) => (id === 'root' ? rootEl : (byId.get(id) ?? null)),
  };
  const rootEl = { contains: (el: El) => el !== body && el.inRoot === true };
  function el(id: string, opts: Partial<Pick<El, 'focusable' | 'selectionStart' | 'selectionEnd'>> & { attrs?: Record<string, string> } = {}): El {
    const e: El = {
      id, isConnected: true, focusable: opts.focusable ?? true, inRoot: true, attrs: opts.attrs ?? {},
      selectionStart: opts.selectionStart ?? null, selectionEnd: opts.selectionEnd ?? null, caretSet: null,
      focus() { if (e.focusable && e.isConnected) doc.activeElement = e; },
      getAttribute(k) { return Object.prototype.hasOwnProperty.call(e.attrs, k) ? e.attrs[k]! : null; },
      setSelectionRange(a, b) { e.caretSet = [a, b]; },
    };
    if (id) byId.set(id, e);
    return e;
  }
  /** What draw() does: the old elements leave the page and new ones (same ids where given) come in. */
  function rebuild(ids: string[], make: (id: string) => El = (id) => el(id)): Record<string, El> {
    for (const e of byId.values()) e.isConnected = false;
    if (doc.activeElement !== body && !doc.activeElement.isConnected) doc.activeElement = body;
    byId.clear();
    const out: Record<string, El> = {};
    for (const id of ids) out[id] = make(id);
    return out;
  }
  return { doc, el, rebuild, body };
}
type Redraw = (fn: () => void) => void;
// eslint-disable-next-line @typescript-eslint/no-implied-eval
const redrawWith = (doc: unknown): Redraw => new Function('document', `${['caretOf', 'setCaret', 'redraw'].map((n) => fnSource(APP_JS, n)).join('\n')}\nreturn redraw;`)(doc) as Redraw;

describe('§10.5 redraw() puts focus back after draw() rebuilt the screen', () => {
  it('the same id again, with the caret of a text input', () => {
    const d = fakeDoc();
    const old = d.el('excl-1-glob', { selectionStart: 3, selectionEnd: 5 });
    d.el('page-h1');
    old.focus();
    let fresh: Record<string, El> = {};
    redrawWith(d.doc)(() => { fresh = d.rebuild(['page-h1', 'excl-1-glob']); });
    expect(d.doc.activeElement).toBe(fresh['excl-1-glob']);
    expect(fresh['excl-1-glob']!.caretSet).toEqual([3, 5]);
  });

  it('the fallback the lost element named (read before draw) when its id is gone', () => {
    const d = fakeDoc();
    const remove = d.el('excl-2-remove', { attrs: { 'data-focus-fallback': 'excl-add' } });
    remove.focus();
    let fresh: Record<string, El> = {};
    redrawWith(d.doc)(() => { fresh = d.rebuild(['page-h1', 'excl-add']); });
    expect(d.doc.activeElement).toBe(fresh['excl-add']);
  });

  it('page-h1 when neither exists, also when the element with the id cannot take focus (disabled)', () => {
    const d = fakeDoc();
    d.el('wiz-detect').focus();
    let fresh: Record<string, El> = {};
    redrawWith(d.doc)(() => { fresh = d.rebuild(['page-h1', 'wiz-detect'], (id) => d.el(id, { focusable: id !== 'wiz-detect' })); });
    expect(d.doc.activeElement).toBe(fresh['page-h1']);
    const e = fakeDoc();
    e.el('gone').focus();
    let fresh2: Record<string, El> = {};
    redrawWith(e.doc)(() => { fresh2 = e.rebuild(['page-h1']); });
    expect(e.doc.activeElement).toBe(fresh2['page-h1']);
  });

  it('leaves focus alone when it was on <body>, or on an element draw() did not rebuild', () => {
    const d = fakeDoc();
    d.el('page-h1');
    redrawWith(d.doc)(() => { d.rebuild(['page-h1']); });
    expect(d.doc.activeElement).toBe(d.body);
    const e = fakeDoc();
    const picker = e.el('locale-picker');
    const signOut = e.el('');
    signOut.focus();
    redrawWith(e.doc)(() => { /* the screen below the top bar is rebuilt; the top bar stays */ });
    expect(e.doc.activeElement).toBe(signOut);
    picker.focus();
    redrawWith(e.doc)(() => {});
    expect(e.doc.activeElement).toBe(picker);
  });
});

describe('§10.5 every screen draws through redraw() and has stable ids', () => {
  const screens = ['screenLogin', 'screenSetup', 'screenWizard', 'screenProject', 'screenExternal'];
  for (const name of screens) {
    it(`${name}: draw is redraw(drawNow)`, () => {
      const src = fnSource(APP_JS, name);
      expect(src).toMatch(/function drawNow\(\) \{/);
      expect(src).toMatch(/function draw\(\) \{ redraw\(drawNow\); \}/);
    });
  }
  it('drawNow is never called other than through redraw', () => {
    const uses = [...APP_JS.matchAll(/drawNow/g)].length;
    const defs = [...APP_JS.matchAll(/function drawNow\(\)/g)].length;
    const through = [...APP_JS.matchAll(/redraw\(drawNow\)/g)].length;
    expect(defs).toBe(5);
    expect(through).toBe(5);
    expect(uses).toBe(defs + through);
  });

  it('every h1 has id page-h1 and tabindex -1 (pageHead, sign-in, setup)', () => {
    expect(fnSource(APP_JS, 'pageHead')).toMatch(/h\('h1', \{ id: 'page-h1', tabindex: '-1', text: title \}\)/);
    const h1s = [...APP_JS.matchAll(/h\('h1', \{([^}]*)\}/g)].map((m) => m[1]!);
    expect(h1s.length).toBeGreaterThanOrEqual(4);
    for (const a of h1s) expect(a).toMatch(/id: 'page-h1', tabindex: '-1'/);
  });

  it('the controls a draw builds have the ids of the spec', () => {
    // The setup inputs are setup-token, setup-name, setup-email, setup-pw and setup-pw2 (one maker, `mk(k, …)`).
    expect(fnSource(fnSource(APP_JS, 'screenSetup'), 'mk')).toMatch(/id: 'setup-' \+ k/);
    const fixed = ['login-email', 'login-password', 'login-submit', 'setup-submit',
      'wiz-id', 'wiz-desc', 'wiz-src-path', 'wiz-src-repo', 'wiz-detect', 'comp-add', 'excl-add', 'wiz-back', 'wiz-next', 'wiz-create', 'wiz-retry',
      'wiz-run-now', 'proj-run', 'excl-save'];
    for (const id of fixed) expect(APP_JS, id).toContain(`'${id}'`);
    for (const re of [/'wiz-scope-' \+ id/, /'comp-' \+ i \+ '-lang-' \+ l/, /'comp-' \+ i \+ '-name'/, /'comp-' \+ i \+ '-path'/, /'comp-' \+ i \+ '-remove'/,
      /'excl-' \+ i \+ '-glob'/, /'excl-' \+ i \+ '-reason'/, /'excl-' \+ i \+ '-remove'/, /'wiz-step-' \+ i/, /'f-' \+ i \+ '-more'/]) expect(APP_JS).toMatch(re);
  });

  it('a Remove button names its list\'s add button, Back names Next', () => {
    expect(APP_JS).toMatch(/'comp-' \+ i \+ '-remove', fallback: 'comp-add'/);
    expect(APP_JS.match(/'excl-' \+ i \+ '-remove', fallback: 'excl-add'/g)?.length).toBe(2);
    expect(APP_JS).toMatch(/id: 'wiz-back', fallback: 'wiz-next'/);
    expect(fnSource(APP_JS, 'btn')).toMatch(/'data-focus-fallback': o\.fallback \|\| null/);
  });

  it('after a route change page-h1 gets focus; a language change keeps the focused control', () => {
    const render = fnSource(APP_JS, 'render');
    expect(render).toMatch(/focusHead\(\)/);
    expect(fnSource(APP_JS, 'focusHead')).toMatch(/getElementById\('page-h1'\)/);
    expect(fnSource(APP_JS, 'setLocale')).toMatch(/redraw\(render\)/);
  });
});

describe('§10.5 document.title per screen', () => {
  it('render sets {screen} - {app} for each screen', () => {
    const render = fnSource(APP_JS, 'render');
    for (const k of ['auth.signInTitle', 'setup.title', 'projects.title', 'wiz.title']) expect(render).toContain(`setTitle(t('${k}'))`);
    expect(render).toMatch(/setTitle\(m\[1\]\)/);
    expect(fnSource(APP_JS, 'setTitle')).toMatch(/document\.title = t\('admin\.docTitle', \{ screen: screen, app: t\('app\.title'\) \}\)/);
  });
});

describe('texts of §10.2 and §10.5', () => {
  const keys: Record<string, [string, string]> = {
    'admin.auth.signingIn': ['Signing in… On a Mac with Apple silicon this can take about a minute.', 'サインインしています…（Apple silicon の Mac では 1 分ほどかかることがあります）'],
    'admin.setup.creating': ['Creating the admin… On a Mac with Apple silicon this can take about a minute.', '管理者を作成しています…（Apple silicon の Mac では 1 分ほどかかることがあります）'],
    'admin.auth.forgot': ['Forgot the password? Run this on the computer where secpatrol runs:', 'パスワードを忘れた時は、secpatrol を動かしているパソコンで次を実行します：'],
    'admin.errNetwork': ['Could not reach the admin. Check that it is running, then try again.', '管理画面に接続できませんでした。動いているか確かめてから、もう一度試してください。'],
    'admin.docTitle': ['{screen} - {app}', '{screen} - {app}'],
  };
  it('admin keys: en and ja as in the spec', () => {
    for (const [k, [en, ja]] of Object.entries(keys)) {
      expect(shipped.en[k], `en ${k}`).toBe(en);
      expect(shipped.ja[k], `ja ${k}`).toBe(ja);
    }
  });
});

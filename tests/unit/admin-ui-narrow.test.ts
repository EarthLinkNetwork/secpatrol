// docs/specs/admin-ui-min.md §10.10 (P2-15, P2-16, P2-17): narrow screens. The menu button and its toggle are
// checked in the shipped APP_JS (the toggle is also run against a small stand-in DOM), the CSS in both the shipped
// and the mock stylesheet, and the button's text against the mock catalog.
import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { APP_JS, STYLES_CSS } from '../../src/admin/ui/assets.js';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
const read = (p: string): Record<string, string> => JSON.parse(readFileSync(join(root, p), 'utf8')) as Record<string, string>;
const mockCss = readFileSync(join(root, 'docs', 'mocks', 'admin-ui', 'styles.css'), 'utf8');

/** The source of `function name(...) { ... }` in `src` (braces matched; these functions hold no brace in a string). */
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

/** A stand-in for the few DOM calls the toggle makes. */
class El {
  classes = new Set<string>();
  attrs: Record<string, string> = {};
  focused = false;
  kids: El[] = [];
  style: Record<string, string> = {};
  bottom = 0;
  classList = {
    toggle: (c: string, on: boolean): void => { if (on) this.classes.add(c); if (!on) this.classes.delete(c); },
    contains: (c: string): boolean => this.classes.has(c),
  };
  setAttribute(k: string, v: string): void { this.attrs[k] = v; }
  focus(): void { this.focused = true; }
  getBoundingClientRect(): { bottom: number } { return { bottom: this.bottom }; }
  querySelector(sel: string): El | null { return sel === 'a' ? (this.kids[0] ?? null) : null; }
}

describe('§10.10 P2-15 the menu button on narrow screens', () => {
  it('the shell puts the mock\'s menu button first in the topbar, with aria-label nav.menu and aria-expanded', () => {
    const shell = fnSource(APP_JS, 'shell');
    expect(shell).toMatch(/class: 'topbar' },\s*h\('button', \{ class: 'icon-btn menu-btn', type: 'button', 'aria-label': t\('nav\.menu'\), 'aria-expanded': navOpen \? 'true' : 'false'/);
    expect(shell).toMatch(/class: 'sidenav' \+ \(navOpen \? ' open' : ''\)/);
  });

  it('the toggle calls neither render( nor draw(, and render() closes the menu before it builds the next screen', () => {
    const setNav = fnSource(APP_JS, 'setNav');
    expect(setNav).not.toMatch(/render\(|draw\(/);
    const shell = fnSource(APP_JS, 'shell');
    expect(shell).toMatch(/onclick: function \(\) \{ setNav\(!navOpen, true\); \}/);
    const render = fnSource(APP_JS, 'render');
    expect(render.indexOf('navOpen = false;')).toBeGreaterThan(0);
    expect(render.indexOf('navOpen = false;')).toBeLessThan(render.indexOf("shell('projects'"));
  });

  it('a nav link click and Escape close it; Escape returns focus to the button', () => {
    const shell = fnSource(APP_JS, 'shell');
    expect(shell).toMatch(/h\('a', \{ href: '#\/projects', onclick: function \(\) \{ setNav\(false, false\); \}/);
    expect(APP_JS).toMatch(/document\.addEventListener\('keydown', function \(e\) \{ if \(e\.key === 'Escape' && navOpen\) setNav\(false, true\); \}\);/);
  });

  it('opening moves focus to the first link, closing with focus back returns it to the button, the class and aria follow', () => {
    const nav = new El();
    const link = new El();
    nav.kids.push(link);
    const btn = new El();
    const bar = new El();
    bar.bottom = 97.4;
    const doc = { querySelector: (sel: string): El | null => (sel === '.sidenav' ? nav : sel === '.menu-btn' ? btn : sel === '.topbar' ? bar : null) };
    // eslint-disable-next-line @typescript-eslint/no-implied-eval
    const make = new Function('document', `var navOpen = false;\n${fnSource(APP_JS, 'setNav')}\nreturn { setNav: setNav, open: function () { return navOpen; } };`);
    const api = make(doc) as { setNav: (open: boolean, back: boolean) => void; open: () => boolean };
    api.setNav(true, true);
    expect(api.open()).toBe(true);
    expect(nav.classes.has('open')).toBe(true);
    expect(btn.attrs['aria-expanded']).toBe('true');
    expect(link.focused).toBe(true);
    expect(btn.focused).toBe(false);
    // The links start below the topbar, which stays above the open menu (a wrapped topbar is taller than 64 px).
    expect(nav.style.paddingBlockStart).toBe('98px');
    api.setNav(false, true);
    expect(api.open()).toBe(false);
    expect(nav.classes.has('open')).toBe(false);
    expect(btn.attrs['aria-expanded']).toBe('false');
    expect(btn.focused).toBe(true);
    btn.focused = false;
    api.setNav(true, true);
    api.setNav(false, false);
    expect(btn.focused).toBe(false);
  });

  it('nav.menu is the mock\'s text in both shipped catalogs', () => {
    for (const loc of ['en', 'ja'] as const) {
      const mock = read(`docs/mocks/admin-ui/i18n/${loc}.json`);
      expect(read(`admin-ui/i18n/${loc}.json`)['nav.menu']).toBe(mock['nav.menu']);
    }
    expect(read('admin-ui/i18n/en.json')['nav.menu']).toBe('Menu');
    expect(read('admin-ui/i18n/ja.json')['nav.menu']).toBe('メニュー');
  });

  it('both stylesheets keep the mock\'s .menu-btn and .sidenav.open', () => {
    for (const css of [STYLES_CSS, mockCss]) {
      expect(css).toMatch(/@media \(max-width: 800px\) \{\s*\.menu-btn \{ display: inline-block; \}/);
      expect(css).toContain('.sidenav.open, [dir="rtl"] .sidenav.open { transform: none; }');
    }
  });

  // Review of 2026-12-03: the closed menu was only moved off screen, so Tab still reached its links.
  it('both stylesheets hide the closed menu at 800px and below, so its links take no focus', () => {
    for (const css of [STYLES_CSS, mockCss]) {
      const block = css.slice(css.indexOf('@media (max-width: 800px)'), css.indexOf('@media (max-width: 560px)'));
      expect(block).toContain('.sidenav { visibility: hidden; transition: transform .2s, visibility 0s linear .2s; }');
      expect(block).toContain('.sidenav.open { visibility: visible; transition: transform .2s, visibility 0s; }');
      // Wide screens keep the menu visible: no visibility rule outside the narrow block.
      expect(css.replace(block, '')).not.toMatch(/visibility: hidden/);
    }
  });
});

describe('§10.10 P2-16 and P2-17 findings rows and table badges', () => {
  it('a finding row has the class plain', () => {
    expect(fnSource(APP_JS, 'findingRow')).toContain("class: 'f-row plain sev-edge-' + x.severity");
  });

  it('both stylesheets: plain rows are 1fr auto, one column at 560px and below, and a table badge keeps its width', () => {
    for (const css of [STYLES_CSS, mockCss]) {
      expect(css).toContain('.f-row.plain { grid-template-columns: 1fr auto; }');
      expect(css).toContain('.tbl td > .badge { justify-self: start; }');
      const narrow = css.slice(css.indexOf('@media (max-width: 560px) {'));
      expect(narrow).toMatch(/\.f-row\.plain \{ grid-template-columns: 1fr; \}\s*\.f-row\.plain \.f-when \{ grid-column: 1; \}/);
      // The plain rules come after the mock's four-column .f-row, so they win at equal or higher specificity.
      expect(css.indexOf('.f-row.plain { grid-template-columns: 1fr auto; }')).toBeGreaterThan(css.indexOf('.f-row { display: grid;'));
    }
  });
});

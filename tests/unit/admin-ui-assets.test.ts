// docs/specs/admin-ui-min.md §3.1 and §5.2: the UI string module is generated from admin-ui/* and up to
// date; no mock-only element ships; the page never uses innerHTML or inline script/style (CSP 'self').
import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { APP_JS, INDEX_HTML, STYLES_CSS } from '../../src/admin/ui/assets.js';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');

describe('admin UI assets', () => {
  it('src/admin/ui/assets.ts matches admin-ui/* (run `npm run gen:admin-ui`)', async () => {
    const mod = (await import(join(root, 'admin-ui', 'build.mjs'))) as { renderModule: () => string; OUT_FILE: string };
    expect(readFileSync(mod.OUT_FILE, 'utf8')).toBe(mod.renderModule());
  });

  it('ships no mock-only element', () => {
    for (const text of [INDEX_HTML, APP_JS, STYLES_CSS]) {
      expect(text).not.toMatch(/mock-banner|mock-flag|mock\.|mockHint|mockReset|showFresh/);
    }
  });

  it('uses no innerHTML / outerHTML / insertAdjacentHTML / document.write / eval', () => {
    expect(APP_JS).not.toMatch(/innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\s*\(|new Function/);
  });

  it('the page has no inline script or style (CSP script-src/style-src self)', () => {
    expect(INDEX_HTML).not.toMatch(/<script(?![^>]*\bsrc=)[^>]*>/);
    expect(INDEX_HTML).not.toMatch(/<style|\sstyle=|\son[a-z]+=/i);
    expect(INDEX_HTML).toContain('<script src="/assets/app.js"></script>');
    expect(INDEX_HTML).toContain('<link rel="stylesheet" href="/assets/styles.css">');
  });

  it('§10.10: at 800 px and below the topbar stands above the open menu, so the menu button can close it', () => {
    const block = /@media \(max-width: 800px\) \{([\s\S]*?)\n\}/.exec(STYLES_CSS)?.[1] ?? '';
    const z = (sel: string): number => Number(new RegExp('^\\s*' + sel.replace('.', '\\.') + ' \\{[^}]*z-index: (\\d+)', 'm').exec(block)?.[1] ?? NaN);
    expect(z('.sidenav')).toBeGreaterThan(0);
    expect(z('.topbar')).toBeGreaterThan(z('.sidenav'));
  });

  it('keeps the mock stylesheet otherwise unchanged (same class names apply)', () => {
    const mock = readFileSync(join(root, 'docs', 'mocks', 'admin-ui', 'styles.css'), 'utf8');
    const mockRules = mock.split('\n').filter((l) => !/mock/.test(l));
    // Line 1 is the file's own header comment (the mock's says "mock" and is filtered above).
    const shipped = STYLES_CSS.split('\n').slice(1);
    expect(shipped).toEqual(mockRules);
  });
});

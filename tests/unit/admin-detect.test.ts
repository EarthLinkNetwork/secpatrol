// docs/specs/admin-ui-min.md §3.7 and §8.1 "Language detection": fixtures for JS/TS, Python, Go, Java,
// Terraform and workflows; symlinks not followed; the maxEntries stop; skipped folders.
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { detectLanguages } from '../../src/admin/detect.js';

let dir: string;
beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'secpatrol-detect-'));
});
afterEach(() => {
  rmSync(dir, { recursive: true, force: true });
});

function put(rel: string, body = ''): void {
  const p = join(dir, rel);
  mkdirSync(dirname(p), { recursive: true });
  writeFileSync(p, body);
}

describe('detectLanguages', () => {
  it('finds one component per manifest folder with the languages under it', () => {
    put('web/package.json', '{}');
    put('web/tsconfig.json', '{}');
    put('web/src/app.ts');
    put('api/go.mod', 'module x');
    put('api/main.go');
    put('worker/pyproject.toml');
    put('worker/run.py');
    put('legacy/pom.xml');
    put('legacy/src/Main.java');
    put('infra/main.tf');
    put('.github/workflows/ci.yml', 'on: push');
    const r = detectLanguages(dir);
    expect(r.truncated).toBe(false);
    expect(r.components).toEqual([
      // infra/main.tf and the workflow sit above every component: a root component without a manifest.
      { name: 'app', path: '.', languages: ['terraform'], fromManifest: null },
      { name: 'api', path: 'api', languages: ['go'], fromManifest: 'api/go.mod' },
      { name: 'legacy', path: 'legacy', languages: ['java'], fromManifest: 'legacy/pom.xml' },
      { name: 'web', path: 'web', languages: ['javascript', 'typescript'], fromManifest: 'web/package.json' },
      { name: 'worker', path: 'worker', languages: ['python'], fromManifest: 'worker/pyproject.toml' },
    ]);
  });

  it('a root manifest owns the loose files; nested manifests own their own folders', () => {
    put('package.json', '{}');
    put('index.js');
    put('scripts/build.ts');
    put('services/billing/requirements.txt');
    put('services/billing/app.py');
    put('deploy/main.tf');
    const r = detectLanguages(dir);
    expect(r.components).toEqual([
      { name: 'app', path: '.', languages: ['javascript', 'typescript', 'terraform'], fromManifest: 'package.json' },
      { name: 'billing', path: 'services/billing', languages: ['python'], fromManifest: 'services/billing/requirements.txt' },
    ]);
  });

  it('skips node_modules, vendor, dist, build and .git', () => {
    put('package.json', '{}');
    put('node_modules/dep/package.json', '{}');
    put('node_modules/dep/index.py');
    put('vendor/lib/go.mod');
    put('dist/bundle.rb');
    put('build/out.rs');
    put('.git/hooks/pre-commit.py');
    const r = detectLanguages(dir);
    expect(r.components).toEqual([{ name: 'app', path: '.', languages: ['javascript'], fromManifest: 'package.json' }]);
  });

  it('does not follow symlinks (to a folder or a manifest)', () => {
    const outside = mkdtempSync(join(tmpdir(), 'secpatrol-detect-out-'));
    try {
      mkdirSync(join(outside, 'secret'));
      writeFileSync(join(outside, 'secret', 'go.mod'), 'module x');
      writeFileSync(join(outside, 'Cargo.toml'), '');
      put('app/composer.json', '{}');
      symlinkSync(join(outside, 'secret'), join(dir, 'linked'));
      symlinkSync(join(outside, 'Cargo.toml'), join(dir, 'app', 'Cargo.toml'));
      const r = detectLanguages(dir);
      expect(r.components).toEqual([{ name: 'app', path: 'app', languages: ['php'], fromManifest: 'app/composer.json' }]);
    } finally {
      rmSync(outside, { recursive: true, force: true });
    }
  });

  it('stops at maxEntries and says so', () => {
    for (let i = 0; i < 30; i++) put(`f${String(i).padStart(2, '0')}.js`);
    put('zz/go.mod');
    const r = detectLanguages(dir, 10);
    expect(r.truncated).toBe(true);
    expect(r.components.some((c) => c.languages.includes('go'))).toBe(false);
    expect(detectLanguages(dir).truncated).toBe(false);
  });

  it('*.csproj, Gemfile, Cargo.toml and build.gradle.kts', () => {
    put('a/App.csproj');
    put('b/Gemfile');
    put('c/Cargo.toml');
    put('d/build.gradle.kts');
    put('d/src/Main.kt');
    const r = detectLanguages(dir);
    expect(r.components.map((c) => [c.path, c.languages])).toEqual([
      ['a', ['csharp']],
      ['b', ['ruby']],
      ['c', ['rust']],
      ['d', ['kotlin']],
    ]);
  });

  it('gives distinct names to folders with the same base name; an empty tree has no components', () => {
    expect(detectLanguages(dir)).toEqual({ components: [], truncated: false });
    put('x/api/package.json', '{}');
    put('y/api/package.json', '{}');
    expect(detectLanguages(dir).components.map((c) => c.name)).toEqual(['api', 'api-2']);
  });
});

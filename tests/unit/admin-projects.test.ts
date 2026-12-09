// docs/specs/admin-ui-min.md §3.4 and §8.1 "Config generation": renderProfile output passes parseConfig;
// renderConfig output unchanged; notify.github_issue.enabled false; profile p-<id>; scope → scanners;
// an id whose /state/p-<id>/ exists is refused.
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseConfig } from '../../src/config/schema.js';
import { renderConfig, renderProfile } from '../../src/init/wizard.js';
import {
  DetectionCache,
  DETECTION_TTL_MS,
  ProjectStore,
  buildProjectConfig,
  projectFiles,
  renderProjectConfig,
  scannersForScope,
  scopeFromScanners,
  validateProjectInput,
  type ProjectSource,
} from '../../src/admin/projects.js';

const fixtures = resolve(dirname(fileURLToPath(import.meta.url)), '..', 'fixtures', 'init');
const NO_LOCK = { npmLockfile: false, githubWorkflows: false, infraAsCode: false, gitRepo: true };
const LOCK = { ...NO_LOCK, npmLockfile: true };

let dir: string;
beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'secpatrol-projects-'));
});
afterEach(() => {
  rmSync(dir, { recursive: true, force: true });
});

describe('renderConfig after renderProfile was extracted', () => {
  it('writes exactly what it wrote before (golden files made with the previous code)', () => {
    expect(renderConfig({ targetPath: '.', scanners: ['npm_audit', 'semgrep', 'gitleaks', 'trivy_fs'], issues: true, actions: true })).toBe(
      readFileSync(join(fixtures, 'render-config-actions.yaml'), 'utf8'),
    );
    expect(renderConfig({ targetPath: '../app', scanners: ['semgrep', 'gitleaks', 'zizmor', 'checkov'], issues: false, actions: false })).toBe(
      readFileSync(join(fixtures, 'render-config-local.yaml'), 'utf8'),
    );
  });

  it('renderProfile writes repo.url when given', () => {
    expect(renderProfile('x', { targetPath: '.', scanners: [], issues: false, repoUrl: 'https://good.example/a.git' })).toContain(
      'url: "https://good.example/a.git"',
    );
    expect(renderProfile('x', { targetPath: '.', scanners: [], issues: false })).toContain('url: null');
  });
});

describe('project config', () => {
  const pathSource: ProjectSource = { kind: 'path', path: 'apps/shop', realPath: '/scan/target/apps/shop' };
  const urlSource: ProjectSource = { kind: 'url', url: 'https://good.example/acme/shop.git' };

  it('one profile p-<id>, valid for parseConfig, issues off, path or URL as the target', () => {
    for (const source of [pathSource, urlSource]) {
      const r = buildProjectConfig({ id: 'acme-shop', source, scanners: ['semgrep', 'gitleaks'] });
      expect(r.ok).toBe(true);
      const parsed = parseConfig(renderProjectConfig({ id: 'acme-shop', source, scanners: ['semgrep', 'gitleaks'] }));
      expect(parsed.ok, parsed.errors.join('\n')).toBe(true);
      expect(Object.keys(parsed.config!.profiles)).toEqual(['p-acme-shop']);
      const p = parsed.config!.profiles['p-acme-shop']!;
      expect(p.notify.github_issue.enabled).toBe(false);
      expect(p.store.kind).toBe('local');
      expect(p.state_dir).toBeNull();
      const enabled = Object.entries(p.scanners).filter(([, v]) => (v as { enabled: boolean }).enabled).map(([k]) => k);
      expect(enabled.sort()).toEqual(['gitleaks', 'semgrep']);
      if (source.kind === 'path') {
        expect(p.target.repo.path).toBe('/scan/target/apps/shop');
        expect(p.target.repo.url).toBeNull();
      } else expect(p.target.repo.url).toBe('https://good.example/acme/shop.git');
    }
    expect(renderProjectConfig({ id: 'acme-shop', source: pathSource, scanners: ['semgrep'] })).toMatch(/github_issue:\n\s+enabled: false/);
  });

  it('maps the scope rows to scanners; npm_audit only with a lockfile', () => {
    expect(scannersForScope(['codeBugs'], LOCK)).toEqual(['semgrep']);
    expect(scannersForScope(['leaks'], LOCK)).toEqual(['gitleaks']);
    expect(scannersForScope(['parts'], LOCK)).toEqual(['npm_audit', 'trivy_fs', 'osv_scanner']);
    expect(scannersForScope(['parts'], NO_LOCK)).toEqual(['trivy_fs', 'osv_scanner']);
    expect(scannersForScope(['parts'], { ...LOCK, npmLockfile: false })).toEqual(['trivy_fs', 'osv_scanner']);
    expect(scannersForScope(['infraCode'], LOCK)).toEqual(['zizmor', 'checkov', 'trivy_config', 'install_guard']);
    expect(scannersForScope(['infraCode', 'codeBugs', 'leaks', 'parts'], LOCK)).toEqual(['npm_audit', 'semgrep', 'gitleaks', 'trivy_fs', 'zizmor', 'checkov', 'trivy_config', 'osv_scanner', 'install_guard']);
    // §10.7: gitleaks reads the git history, so a folder whose history cannot be read leaves it out.
    expect(scannersForScope(['leaks'], { ...LOCK, gitRepo: false })).toEqual([]);
    expect(scannersForScope(['leaks', 'codeBugs'], { ...LOCK, gitRepo: false })).toEqual(['semgrep']);
    expect(scannersForScope(['leaks'], { ...LOCK, gitRepo: true })).toEqual(['gitleaks']);
    expect(scopeFromScanners(['semgrep', 'trivy_fs'])).toEqual(['codeBugs', 'parts']);
    expect(scopeFromScanners(['npm_audit', 'semgrep', 'gitleaks', 'trivy_fs', 'zizmor'])).toEqual(['codeBugs', 'leaks', 'parts', 'infraCode']);
  });
});

describe('validateProjectInput', () => {
  const good = { id: 'acme-shop', description: 'Shop', components: [{ name: 'web', path: 'web', languages: ['typescript', 'javascript'] }], scope: ['leaks', 'codeBugs'] };

  it('keeps clean values in a fixed order', () => {
    expect(validateProjectInput(good)).toEqual({
      ok: true,
      value: { id: 'acme-shop', description: 'Shop', components: [{ name: 'web', path: 'web', languages: ['javascript', 'typescript'] }], scope: ['codeBugs', 'leaks'], excludePaths: [] },
    });
  });

  it('names the bad fields', () => {
    for (const id of ['A', 'a', '-ab', 'admin', 'a_b', 'x'.repeat(42), 5]) {
      expect(validateProjectInput({ ...good, id }), String(id)).toEqual({ ok: false, fields: ['id'] });
    }
    const comp = (c: unknown) => validateProjectInput({ ...good, components: c });
    for (const c of [[], 'x', [{ name: '', path: 'a', languages: ['go'] }], [{ name: 'a', path: '../x', languages: ['go'] }], [{ name: 'a', path: '/x', languages: ['go'] }], [{ name: 'a', path: 'a', languages: [] }], [{ name: 'a', path: 'a', languages: ['cobol'] }], [{ name: 'a', path: 'a', languages: ['go'] }, { name: 'a', path: 'b', languages: ['go'] }]]) {
      expect(comp(c), JSON.stringify(c)).toEqual({ ok: false, fields: ['components'] });
    }
    for (const scope of [[], ['nope'], 'leaks']) expect(validateProjectInput({ ...good, scope })).toEqual({ ok: false, fields: ['scope'] });
    expect(validateProjectInput({ ...good, description: 'a\nb' })).toEqual({ ok: false, fields: ['description'] });
  });
});

describe('ProjectStore', () => {
  const input = { id: 'acme-shop', description: '', components: [{ name: 'web', path: '.', languages: ['javascript' as const] }], scope: ['leaks' as const], excludePaths: [] };
  const source: ProjectSource = { kind: 'path', path: '.', realPath: '/scan/target' };

  it('writes the record and a valid YAML (0600), and refuses the same id again', async () => {
    const store = new ProjectStore(dir, () => Date.UTC(2026, 10, 29));
    const r = await store.create(input, source, NO_LOCK);
    expect(r).toMatchObject({ ok: true, project: { id: 'acme-shop', scanners: ['gitleaks'], createdAt: '2026-11-29T00:00:00.000Z' } });
    const files = projectFiles(dir, 'acme-shop');
    expect(statSync(files.yaml).mode & 0o777).toBe(0o600);
    expect(statSync(files.json).mode & 0o777).toBe(0o600);
    const parsed = parseConfig(readFileSync(files.yaml, 'utf8'));
    expect(parsed.ok).toBe(true);
    expect(Object.keys(parsed.config!.profiles)).toEqual(['p-acme-shop']);
    expect(await store.create(input, source, NO_LOCK)).toEqual({ ok: false, error: 'exists' });
    expect(store.get('acme-shop')?.id).toBe('acme-shop');
    expect(store.list().map((p) => p.id)).toEqual(['acme-shop']);
  });

  it('§10.7: saves the two facts the project page reads (gitRepo, npmLockfile) in the record', async () => {
    const store = new ProjectStore(dir);
    const r = await store.create({ ...input, scope: ['leaks', 'parts'] }, source, { ...NO_LOCK, gitRepo: false, githubWorkflows: true });
    expect(r).toMatchObject({ ok: true, project: { scanners: ['trivy_fs', 'osv_scanner'], facts: { gitRepo: false, npmLockfile: false } } });
    const saved = JSON.parse(readFileSync(projectFiles(dir, 'acme-shop').json, 'utf8')) as Record<string, unknown>;
    expect(saved.facts).toEqual({ gitRepo: false, npmLockfile: false });
  });

  it('refuses an id whose /state/p-<id>/ already exists without a record', async () => {
    mkdirSync(join(dir, 'p-acme-shop'));
    const store = new ProjectStore(dir);
    expect(await store.create(input, source, NO_LOCK)).toEqual({ ok: false, error: 'exists' });
    expect(existsSync(projectFiles(dir, 'acme-shop').yaml)).toBe(false);
  });

  it('of two concurrent creates of one id exactly one wins', async () => {
    const store = new ProjectStore(dir);
    const rs = await Promise.all([store.create(input, source, NO_LOCK), store.create(input, source, NO_LOCK)]);
    expect(rs.filter((r) => r.ok)).toHaveLength(1);
  });

  it('a scope that leaves no scanner writes nothing', async () => {
    const store = new ProjectStore(dir);
    expect(await store.create({ ...input, scope: [] }, source, NO_LOCK)).toEqual({ ok: false, error: 'config_invalid' });
    expect(existsSync(projectFiles(dir, 'acme-shop').json)).toBe(false);
  });
});

describe('DetectionCache', () => {
  it('keeps a detection for 30 minutes under a random id', () => {
    let t = 1000;
    const c = new DetectionCache(() => t);
    const id = c.put({ kind: 'url', url: 'https://good.example/a.git' }, LOCK);
    expect(id).toMatch(/^[0-9a-f]{32}$/);
    expect(c.get(id)?.facts).toEqual(LOCK);
    expect(c.get('nope')).toBeNull();
    expect(c.get(5)).toBeNull();
    t += DETECTION_TTL_MS;
    expect(c.get(id)).toBeNull();
  });
});

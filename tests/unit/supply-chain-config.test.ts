// The two supply-chain keys in secscan.yaml (docs/review/2026-12-09-supply-chain-guard-scope.md §D1–§D3): a
// key-less install_guard / osv_scanner follows the repo-reading scanners and carries `implicit: true`; every
// shipped config writes the keys out; an admin project made before the keys keeps them out when written again.
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parse as parseYaml } from 'yaml';
import { DEFAULTED_SCANNERS, REPO_READING_SCANNERS, SCANNER_IDS, getProfile, parseConfig } from '../../src/config/schema.js';
import { ProjectStore, keysLeftOut, projectFiles, type ProjectSource } from '../../src/admin/projects.js';

const OLD_KEYS = ['semgrep', 'gitleaks', 'trivy_fs', 'npm_audit', 'zizmor', 'checkov', 'trivy_config', 'terraformer', 'prowler', 'zap', 'nuclei', 'strix', 'hexstrike'];

function scannersOf(lines: string[]) {
  const r = parseConfig(`version: 1\nprofiles:\n  p:\n    scanners:\n${lines.map((l) => `      ${l}`).join('\n')}\n`);
  if (!r.ok) throw new Error(r.errors.join('; '));
  return getProfile(r.config!, 'p')!.scanners;
}
const oldKeys = (on: readonly string[]) => OLD_KEYS.map((id) => `${id}: { enabled: ${on.includes(id)} }`);

describe('§D1: the key-less default', () => {
  it('the schema knows 15 scanners, the two new ones after trivy_config', () => {
    expect(SCANNER_IDS).toHaveLength(15);
    expect(SCANNER_IDS.slice(6, 9)).toEqual(['trivy_config', 'osv_scanner', 'install_guard']);
  });

  it.each(REPO_READING_SCANNERS)('key-less: on (implicit) when %s is the only repo scanner on', (id) => {
    const s = scannersOf(oldKeys([id]));
    expect(s.install_guard).toEqual({ enabled: true, implicit: true });
    expect(s.osv_scanner).toEqual({ enabled: true, implicit: true });
  });

  it('key-less: off (implicit) for an aws-only, a dast-only and an all-off profile', () => {
    for (const on of [['prowler'], ['zap', 'nuclei'], []]) {
      const s = scannersOf(oldKeys(on));
      expect(s.install_guard).toEqual({ enabled: false, implicit: true });
      expect(s.osv_scanner).toEqual({ enabled: false, implicit: true });
    }
  });

  it('a written key wins and has no implicit mark', () => {
    const s = scannersOf([...oldKeys(['semgrep']), 'install_guard: { enabled: false }', 'osv_scanner: { enabled: true }']);
    expect(s.install_guard).toEqual({ enabled: false });
    expect(s.osv_scanner).toEqual({ enabled: true });
    const t = scannersOf([...oldKeys([]), 'install_guard: { enabled: true }']);
    expect(t.install_guard).toEqual({ enabled: true });
    expect(t.osv_scanner).toEqual({ enabled: false, implicit: true });
  });

  it('`implicit` cannot be written by hand, and unknown keys are refused', () => {
    const bad = parseConfig(`version: 1\nprofiles:\n  p:\n    scanners:\n${[...oldKeys([]), 'osv_scanner: { enabled: false, implicit: true }'].map((l) => `      ${l}`).join('\n')}\n`);
    expect(bad.ok).toBe(false);
    expect(bad.errors.join('\n')).toMatch(/osv_scanner\.implicit/);
    const typo = parseConfig(`version: 1\nprofiles:\n  p:\n    scanners:\n${[...oldKeys([]), 'install_guard: { enabled: true, extra: 1 }'].map((l) => `      ${l}`).join('\n')}\n`);
    expect(typo.ok).toBe(false);
  });
});

describe('§D1: every shipped config writes both keys', () => {
  const here = dirname(fileURLToPath(import.meta.url));
  const pub = resolve(here, '..', '..');
  const files = ['secscan.yaml', 'docker/secscan.yaml', 'examples/github-actions/external-user.secscan.yaml', 'examples/github-actions/external-central.secscan.yaml'];

  it.each(files)('%s: every profile has both keys written, on exactly when a repo scanner is on', (file) => {
    const raw = parseYaml(readFileSync(join(pub, file), 'utf8')) as { profiles: Record<string, { scanners: Record<string, { enabled: boolean }> }> };
    const parsed = parseConfig(readFileSync(join(pub, file), 'utf8'));
    expect(parsed.errors).toEqual([]);
    for (const [name, p] of Object.entries(raw.profiles)) {
      const repoOn = REPO_READING_SCANNERS.some((id) => p.scanners[id]?.enabled === true);
      for (const id of DEFAULTED_SCANNERS) {
        expect(p.scanners[id], `${file} ${name} ${id}`).toBeDefined();
        expect(p.scanners[id]!.enabled, `${file} ${name} ${id}`).toBe(repoOn);
      }
    }
  });
});

describe('§D3: an admin project made before the keys', () => {
  let dir: string;
  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'secpatrol-sc-config-'));
  });
  afterEach(() => {
    rmSync(dir, { recursive: true, force: true });
  });
  const input = { id: 'old-shop', description: '', components: [{ name: 'web', path: '.', languages: ['javascript' as const] }], scope: ['codeBugs' as const], excludePaths: [] };
  const source: ProjectSource = { kind: 'path', path: '.', realPath: '/scan/target' };
  const NO_FACTS = { npmLockfile: false, githubWorkflows: false, infraAsCode: false, lockfile: false, gitRepo: true };

  it('a new project writes both keys; an old YAML without them keeps them out when exclude_paths changes', async () => {
    const store = new ProjectStore(dir);
    const r = await store.create(input, source, NO_FACTS);
    expect(r.ok).toBe(true);
    const yamlPath = projectFiles(dir, 'old-shop').yaml;
    expect(keysLeftOut(yamlPath, 'p-old-shop', {})).toEqual([]);
    // make it look like a project written before the two keys existed
    const old = readFileSync(yamlPath, 'utf8').split('\n').filter((l) => !/^\s+(osv_scanner|install_guard):/.test(l)).join('\n');
    writeFileSync(yamlPath, old);
    // a readable YAML decides, whatever the record's mark says
    expect(keysLeftOut(yamlPath, 'p-old-shop', {})).toEqual(['osv_scanner', 'install_guard']);
    expect(keysLeftOut(yamlPath, 'p-old-shop', { scannerKeysV: 2 })).toEqual(['osv_scanner', 'install_guard']);
    const set = await store.setExcludePaths('old-shop', [{ glob: 'vendor/*', reason: 'third party' }], async () => false);
    expect(set.ok).toBe(true);
    const after = readFileSync(yamlPath, 'utf8');
    expect(after).toContain('vendor/*');
    expect(after).not.toMatch(/^\s+(osv_scanner|install_guard):/m);
    const p = getProfile(parseConfig(after).config!, 'p-old-shop')!;
    // semgrep is on: both run by the default, as before the change of exclude_paths
    expect(p.scanners.install_guard).toEqual({ enabled: true, implicit: true });
  });

  it('a missing, unreadable or broken YAML: the record mark decides — no mark (old) leaves both keys out, the mark writes them', () => {
    const broken = join(dir, 'broken.yaml');
    writeFileSync(broken, 'profiles: [unclosed\n  - {');
    const wrongShape = join(dir, 'shape.yaml');
    writeFileSync(wrongShape, 'version: 1\nprofiles:\n  p-other: {}\n');
    for (const path of [join(dir, 'missing.yaml'), broken, wrongShape]) {
      // an old record (no mark): both left out
      expect(keysLeftOut(path, 'p-x', {}), path).toEqual(['osv_scanner', 'install_guard']);
      // a record made with the keys (the mark): written from the record
      expect(keysLeftOut(path, 'p-x', { scannerKeysV: 2 }), path).toEqual([]);
    }
  });

  it('a new project (marked) that did not choose the two checks: a broken YAML still gets them written as off (review r2 P3)', async () => {
    const store = new ProjectStore(dir);
    const r = await store.create(input, source, NO_FACTS);
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.project.scannerKeysV).toBe(2);
    expect(r.project.scanners).not.toContain('osv_scanner');
    expect(r.project.scanners).not.toContain('install_guard');
    const files = projectFiles(dir, 'old-shop');
    expect(JSON.parse(readFileSync(files.json, 'utf8')).scannerKeysV).toBe(2);
    writeFileSync(files.yaml, ':: not yaml [');
    const fresh = new ProjectStore(dir);
    const set = await fresh.setExcludePaths('old-shop', [{ glob: 'vendor/*', reason: 'third party' }], async () => false);
    expect(set.ok).toBe(true);
    const after = readFileSync(files.yaml, 'utf8');
    const p = getProfile(parseConfig(after).config!, 'p-old-shop')!;
    expect(p.scanners.install_guard?.enabled).toBe(false);
    expect(p.scanners.osv_scanner?.enabled).toBe(false);
  });

  it('an old project whose YAML is broken: changing exclude_paths does not write the two keys as off', async () => {
    const store = new ProjectStore(dir);
    expect((await store.create(input, source, NO_FACTS)).ok).toBe(true);
    const files = projectFiles(dir, 'old-shop');
    // the record of a project made before the two keys, and a YAML that cannot be read
    const rec = JSON.parse(readFileSync(files.json, 'utf8')) as { scanners: string[]; scannerKeysV?: number };
    rec.scanners = rec.scanners.filter((s) => s !== 'osv_scanner' && s !== 'install_guard');
    delete rec.scannerKeysV;
    writeFileSync(files.json, JSON.stringify(rec, null, 2) + '\n');
    writeFileSync(files.yaml, ':: not yaml [');
    const fresh = new ProjectStore(dir);
    const set = await fresh.setExcludePaths('old-shop', [{ glob: 'vendor/*', reason: 'third party' }], async () => false);
    expect(set.ok).toBe(true);
    const after = readFileSync(files.yaml, 'utf8');
    expect(after).not.toMatch(/^\s+(osv_scanner|install_guard):/m);
    const p = getProfile(parseConfig(after).config!, 'p-old-shop')!;
    expect(p.scanners.install_guard).toEqual({ enabled: true, implicit: true });
    expect(p.scanners.osv_scanner).toEqual({ enabled: true, implicit: true });
  });
});

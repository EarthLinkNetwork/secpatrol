// tier: A — `secscan init` (src/init/wizard.ts): the scanners it proposes follow the repository,
// and every config and workflow it writes is valid as written (strict schema, pinned actions).
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { parse as parseYaml } from 'yaml';
import { getProfile, parseConfig } from '../../src/config/schema.js';
import { OSV_INSTALL_HINT } from '../../src/core/osv-run.js';
import { SUPPLY_CHAIN_README, detectProject, recommendScanners, renderConfig, renderWorkflow, supplyChainAdvice } from '../../src/init/wizard.js';

const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});
function repo(files: Record<string, string>): string {
  const d = mkdtempSync(join(tmpdir(), 'init-wizard-'));
  dirs.push(d);
  for (const [p, body] of Object.entries(files)) {
    mkdirSync(join(d, p, '..'), { recursive: true });
    writeFileSync(join(d, p), body);
  }
  return d;
}
const SHA = 'a'.repeat(40);

describe('detectProject / recommendScanners', () => {
  it('a file named .github/workflows does not crash, and symlinks are not followed out of the repo', () => {
    const outside = repo({ 'main.tf': 'resource "x" "y" {}\n' });
    const d = repo({ '.github/workflows': 'not a dir\n' });
    symlinkSync(outside, join(d, 'link-out'));
    expect(detectProject(d)).toMatchObject({ githubWorkflows: false, infraAsCode: false });
  });

  it('an empty folder gets the scanners that need nothing: semgrep and trivy_fs', () => {
    expect(recommendScanners(detectProject(repo({ 'README.md': '# x\n' })))).toEqual(['semgrep', 'trivy_fs']);
  });

  it('adds npm_audit for an npm lockfile, gitleaks for git, zizmor + install_guard for workflows, checkov + trivy_config for IaC, osv_scanner for a lockfile', () => {
    const d = repo({
      'package-lock.json': '{}',
      '.git/HEAD': 'ref: refs/heads/main\n',
      '.github/workflows/ci.yml': 'on: push\n',
      'infra/main.tf': 'resource "x" "y" {}\n',
    });
    expect(recommendScanners(detectProject(d))).toEqual([
      'npm_audit', 'semgrep', 'gitleaks', 'trivy_fs', 'zizmor', 'checkov', 'trivy_config', 'osv_scanner', 'install_guard',
    ]);
  });

  it('osv_scanner for any lockfile osv-scanner reads, also deeper in the tree; never inside node_modules', () => {
    expect(recommendScanners(detectProject(repo({ 'svc/api/poetry.lock': '' })))).toEqual(['semgrep', 'trivy_fs', 'osv_scanner']);
    expect(detectProject(repo({ 'web/yarn.lock': '' }))).toMatchObject({ lockfile: true, npmLockfile: false });
    expect(detectProject(repo({ 'node_modules/x/package-lock.json': '{}' })).lockfile).toBe(false);
  });

  it('install_guard (and zizmor) only when there is a workflow', () => {
    expect(recommendScanners(detectProject(repo({ '.github/workflows/ci.yaml': 'on: push\n' })))).toEqual(['semgrep', 'trivy_fs', 'zizmor', 'install_guard']);
  });

  it('supplyChainAdvice: CI advice only with workflows, the own-machine advice always, both pointing at the README section', () => {
    const withWf = supplyChainAdvice(detectProject(repo({ '.github/workflows/ci.yml': 'on: push\n' })));
    expect(withWf).toHaveLength(2);
    expect(withWf[0]).toMatch(/^CI: wrap the dependency installs .*safe-chain npm ci.*install_guard/);
    expect(withWf[1]).toMatch(/^Your own machine: install safe-chain/);
    const without = supplyChainAdvice(detectProject(repo({ 'README.md': '# x\n' })));
    expect(without).toHaveLength(1);
    expect(without[0]).toMatch(/^Your own machine:/);
    for (const l of withWf) expect(l).toContain(SUPPLY_CHAIN_README);
  });

  it('SUPPLY_CHAIN_README and the osv install hint name a README section that exists', () => {
    const readme = readFileSync(join(__dirname, '..', '..', 'README.md'), 'utf8');
    const title = /"([^"]+)"/.exec(SUPPLY_CHAIN_README)![1]!;
    expect(readme).toMatch(new RegExp(`^## ${title}`, 'm'));
    expect(OSV_INSTALL_HINT).toBe(SUPPLY_CHAIN_README);
    expect(readme).toMatch(/^### On your own machine/m);
  });

  it('does not look inside node_modules for IaC', () => {
    expect(detectProject(repo({ 'node_modules/x/Dockerfile': 'FROM x\n' })).infraAsCode).toBe(false);
    expect(detectProject(repo({ 'docker/Dockerfile': 'FROM x\n' })).infraAsCode).toBe(true);
  });
});

describe('renderConfig', () => {
  it('local only: a valid config whose default profile is local, $0, no issues, with the chosen scanners', () => {
    const parsed = parseConfig(renderConfig({ targetPath: '.', scanners: ['semgrep', 'gitleaks'], issues: true, actions: false }));
    expect(parsed.errors).toEqual([]);
    const p = getProfile(parsed.config!, 'default')!;
    expect(p.target.repo.path).toBe('.');
    expect(p.store.kind).toBe('local');
    expect(p.notify.github_issue.enabled).toBe(false);
    expect(p.ai.enabled).toBe(false);
    expect(p.scanners.semgrep.enabled).toBe(true);
    expect(p.scanners.gitleaks.enabled).toBe(true);
    expect(p.scanners.npm_audit.enabled).toBe(false);
    expect(p.scanners.zap.enabled).toBe(false);
    // the two supply-chain keys are left out, so the §D1 default (on) applies
    expect(p.scanners.install_guard).toEqual({ enabled: true, implicit: true });
    expect(p.scanners.osv_scanner).toEqual({ enabled: true, implicit: true });
    expect(getProfile(parsed.config!, 'actions')).toBeUndefined();
  });

  it('never writes osv_scanner / install_guard (spec 2026-12-09 §D1): on by default in every profile, also with no workflow or lockfile at init', () => {
    const noFacts = recommendScanners({ npmLockfile: false, githubWorkflows: false, infraAsCode: false, lockfile: false, gitRepo: false });
    const allFacts = recommendScanners({ npmLockfile: true, githubWorkflows: true, infraAsCode: true, lockfile: true, gitRepo: true });
    // (every recommendation has semgrep; a profile with no repo scanner on at all is covered by the §D1 schema tests)
    expect(noFacts).toContain('semgrep');
    for (const scanners of [noFacts, allFacts]) {
      for (const actions of [false, true]) {
        const text = renderConfig({ targetPath: '.', scanners, issues: false, actions });
        expect(text).not.toMatch(/^\s*(osv_scanner|install_guard):/m);
        expect(text).toMatch(/^\s*# osv_scanner, install_guard: left out, so on by default/m);
        const parsed = parseConfig(text);
        expect(parsed.errors).toEqual([]);
        for (const name of actions ? ['default', 'actions'] : ['default']) {
          const p = getProfile(parsed.config!, name)!;
          expect(p.scanners.install_guard, `${name} install_guard`).toEqual({ enabled: true, implicit: true });
          expect(p.scanners.osv_scanner, `${name} osv_scanner`).toEqual({ enabled: true, implicit: true });
        }
      }
    }
  });

  it('with Actions: adds the `actions` profile — git store on branch state of this repo, issues as chosen', () => {
    const parsed = parseConfig(renderConfig({ targetPath: 'app', scanners: ['trivy_fs'], issues: true, actions: true }));
    expect(parsed.errors).toEqual([]);
    expect(getProfile(parsed.config!, 'default')!.target.repo.path).toBe('app');
    const a = getProfile(parsed.config!, 'actions')!;
    expect(a.target.repo.path).toBe('.');
    expect(a.store.kind).toBe('git');
    expect(a.store.git.repo).toBeNull();
    expect(a.store.git.branch).toBe('state');
    expect(a.notify.github_issue.enabled).toBe(true);
    expect(a.notify.github_issue.repo).toBeNull();
    // the workflow lives in the repository the `actions` profile scans, so zizmor is always on there, and only there
    expect(a.scanners.zizmor.enabled).toBe(true);
    expect(getProfile(parsed.config!, 'default')!.scanners.zizmor.enabled).toBe(false);
    expect(getProfile(parseConfig(renderConfig({ targetPath: '.', scanners: [], issues: false, actions: true })).config!, 'actions')!.notify.github_issue.enabled).toBe(false);
  });

  it('quotes an odd target path instead of breaking the YAML', () => {
    const parsed = parseConfig(renderConfig({ targetPath: 'my repo: "x"', scanners: [], issues: false, actions: false }));
    expect(parsed.errors).toEqual([]);
    expect(getProfile(parsed.config!, 'default')!.target.repo.path).toBe('my repo: "x"');
  });
});

describe('renderWorkflow', () => {
  it('pins both secpatrol actions to the given commit and every other action to a full SHA', () => {
    const text = renderWorkflow(SHA, 'secscan.yaml');
    const wf = parseYaml(text) as { jobs: Record<string, { steps: { uses?: string; with?: Record<string, string> }[] }> };
    const uses = Object.values(wf.jobs).flatMap((j) => j.steps.map((s) => s.uses).filter(Boolean)) as string[];
    expect(uses).toContain(`EarthLinkNetwork/secpatrol/.github/actions/build@${SHA}`);
    expect(uses).toContain(`EarthLinkNetwork/secpatrol/.github/actions/scan@${SHA}`);
    for (const u of uses) expect(u).toMatch(/@[0-9a-f]{40}$/);
    const scan = wf.jobs.scan!.steps.find((s) => s.uses?.includes('/scan@'))!;
    expect(scan.with).toMatchObject({ profile: 'actions', config: 'secscan.yaml' });
  });
});

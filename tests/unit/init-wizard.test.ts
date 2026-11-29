// tier: A — `secscan init` (src/init/wizard.ts): the scanners it proposes follow the repository,
// and every config and workflow it writes is valid as written (strict schema, pinned actions).
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { parse as parseYaml } from 'yaml';
import { getProfile, parseConfig } from '../../src/config/schema.js';
import { detectProject, recommendScanners, renderConfig, renderWorkflow } from '../../src/init/wizard.js';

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

  it('adds npm_audit for an npm lockfile, gitleaks for git, zizmor for workflows, checkov + trivy_config for IaC', () => {
    const d = repo({
      'package-lock.json': '{}',
      '.git/HEAD': 'ref: refs/heads/main\n',
      '.github/workflows/ci.yml': 'on: push\n',
      'infra/main.tf': 'resource "x" "y" {}\n',
    });
    expect(recommendScanners(detectProject(d))).toEqual(['npm_audit', 'semgrep', 'gitleaks', 'trivy_fs', 'zizmor', 'checkov', 'trivy_config']);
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
    expect(getProfile(parsed.config!, 'actions')).toBeUndefined();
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

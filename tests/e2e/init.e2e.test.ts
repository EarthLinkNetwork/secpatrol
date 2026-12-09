// tier: A — the first five minutes, with the built CLI: `secscan init --yes` in a fresh copy of the
// sample repo writes a config that `validate` accepts, `run` scans with it and writes reports, and
// `dashboard` turns the result into a page. Missing scanner binaries may make `run` exit 2 (they
// are reported as failed); the flow must still produce the report and the dashboard.
import { spawnSync } from 'node:child_process';
import { cpSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { parse as parseYaml } from 'yaml';
import { requireBuilt } from './built.js';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
const CLI = join(ROOT, 'dist', 'cli.js');
let work = '';

const cli = (cwd: string, ...args: string[]) =>
  spawnSync('node', [CLI, ...args], { cwd, encoding: 'utf8', env: { ...process.env, NO_COLOR: '1' }, input: '' });

beforeAll(() => {
  requireBuilt(ROOT);
  work = mkdtempSync(join(tmpdir(), 'init-e2e-'));
  cpSync(join(ROOT, 'e2e-targets', 'vuln-repo'), join(work, 'repo'), { recursive: true });
  for (const args of [['init', '-q'], ['add', '-A'], ['-c', 'user.name=t', '-c', 'user.email=t@example.com', 'commit', '-qm', 'sample']]) {
    spawnSync('git', args, { cwd: join(work, 'repo') });
  }
});
afterAll(() => {
  if (work) rmSync(work, { recursive: true, force: true });
});

describe('secscan init → validate → run → dashboard', () => {
  it('works end to end in a fresh repository', () => {
    const repo = join(work, 'repo');
    const init = cli(repo, 'init', '--yes');
    expect(init.status, init.stderr).toBe(0);
    expect(init.stdout).toContain('wrote secscan.yaml');
    expect(init.stdout).toContain('npm_audit'); // the sample has a package-lock.json
    expect(init.stdout).toContain('secscan run -c secscan.yaml');
    // spec 2026-12-09 §E3: the safe-chain advice comes before "Next:"
    const advice = init.stdout.indexOf('Your own machine: install safe-chain');
    expect(advice).toBeGreaterThan(-1);
    expect(advice).toBeLessThan(init.stdout.indexOf('\nNext:'));

    const validate = cli(repo, 'validate');
    expect(validate.status, validate.stderr).toBe(0);

    const run = cli(repo, 'run');
    expect([0, 1, 2]).toContain(run.status);
    expect(existsSync(join(repo, 'secscan-out', 'report.json'))).toBe(true);

    expect(readFileSync(join(repo, '.gitignore'), 'utf8')).toMatch(/^secscan-out\/$/m);
    // a second run sees nothing new: its own reports and dashboard are not scanned
    const again = cli(repo, 'run');
    expect([0, 2]).toContain(again.status);
    expect(JSON.parse(readFileSync(join(repo, 'secscan-out', 'report.json'), 'utf8')).counts.new).toBe(0);

    const dash = cli(repo, 'dashboard', '--store', '.secscan-state', '--out', 'secscan-out/dashboard.html');
    expect(dash.status, dash.stderr).toBe(0);
    expect(readFileSync(join(repo, 'secscan-out', 'dashboard.html'), 'utf8')).toContain('<html');
    // and a third run after the dashboard was written is still clean
    cli(repo, 'run');
    expect(JSON.parse(readFileSync(join(repo, 'secscan-out', 'report.json'), 'utf8')).counts.new).toBe(0);
  });

  it('refuses to overwrite an existing config unless --force', () => {
    const d = mkdtempSync(join(work, 'again-'));
    writeFileSync(join(d, 'secscan.yaml'), 'keep me\n');
    const r = cli(d, 'init', '--yes');
    expect(r.status).not.toBe(0);
    expect(r.stderr).toContain('already exists');
    expect(readFileSync(join(d, 'secscan.yaml'), 'utf8')).toBe('keep me\n');
    expect(cli(d, 'init', '--yes', '--force').status).toBe(0);
  });

  it('--actions writes a daily workflow pinned to --action-ref, and a config with the actions profile', () => {
    const d = mkdtempSync(join(work, 'actions-'));
    const sha = 'b'.repeat(40);
    const r = cli(d, 'init', '--yes', '--actions', '--issues', '--action-ref', sha);
    expect(r.status, r.stderr).toBe(0);
    const wf = readFileSync(join(d, '.github', 'workflows', 'secpatrol.yml'), 'utf8');
    expect(wf).toContain(`EarthLinkNetwork/secpatrol/.github/actions/scan@${sha}`);
    expect(cli(d, 'validate').status).toBe(0);
    expect(readFileSync(join(d, 'secscan.yaml'), 'utf8')).toContain('  actions:');
  });

  it('--actions also proposes zizmor (the wizard adds a workflow), and the workflow keeps no token in .git', () => {
    const d = mkdtempSync(join(work, 'zizmor-'));
    const r = cli(d, 'init', '--yes', '--actions', '--action-ref', 'c'.repeat(40), '-c', 'a #b: c.yaml');
    expect(r.status, r.stderr).toBe(0);
    expect(readFileSync(join(d, 'a #b: c.yaml'), 'utf8')).toMatch(/zizmor: +\{ enabled: true/);
    const wf = parseYaml(readFileSync(join(d, '.github', 'workflows', 'secpatrol.yml'), 'utf8'));
    const steps = wf.jobs.scan.steps;
    expect(steps[0].with).toEqual({ 'persist-credentials': false, 'fetch-depth': 0 });
    expect(steps[2].with.config).toBe('a #b: c.yaml');
    expect(r.stdout).toContain('.gitignore');
    expect(r.stdout).toContain('On a public repository everyone can read them');
  });

  it('a config in a sub dir: the target and .gitignore are taken from the current directory, as run does', () => {
    const d = mkdtempSync(join(work, 'sub-'));
    writeFileSync(join(d, 'package-lock.json'), '{"lockfileVersion":3,"packages":{}}\n');
    writeFileSync(join(d, '.gitignore'), 'node_modules\r\n/secscan-out\r\n');
    const r = cli(d, 'init', '--yes', '-c', 'cfg/secscan.yaml');
    expect(r.status, r.stderr).toBe(0);
    expect(readFileSync(join(d, 'cfg', 'secscan.yaml'), 'utf8')).toMatch(/npm_audit: +\{ enabled: true/);
    expect(existsSync(join(d, 'cfg', '.gitignore'))).toBe(false);
    // `/secscan-out` already means secscan-out/; the new line keeps the file's CRLF
    expect(readFileSync(join(d, '.gitignore'), 'utf8')).toBe('node_modules\r\n/secscan-out\r\n# secpatrol reports and baseline (secscan init)\r\n.secscan-state/\r\n');
  });
});

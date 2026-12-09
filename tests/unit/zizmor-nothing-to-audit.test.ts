// tier: A — zizmor exits 3 "no inputs collected" on a repo without GitHub Actions workflows,
// which would otherwise be reported as a FAILED scanner. A target with
// nothing for zizmor to audit is "ran, 0 findings" with a note; every other exit 3 stays FAILED.
// The executor tests drive real subprocesses through a fake `zizmor` first on PATH.
import { describe, it, expect } from 'vitest';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { parseConfig, getProfile, type Profile } from '../../src/config/schema.js';
import {
  realExecutor,
  hasZizmorCandidate,
  zizmorNothingScannedExit,
  ZIZMOR_NOTHING_NOTE,
} from '../../src/core/exec.js';
import { emptyState } from '../../src/core/state.js';
import { runScan, type ScanExecutor } from '../../src/core/pipeline.js';
import { renderMarkdown } from '../../src/report/markdown.js';
import { cellFor } from '../../src/dashboard/data.js';
import { reportShapeProblem } from '../../src/dashboard/shape.js';

const OFF = ['semgrep', 'gitleaks', 'trivy_fs', 'npm_audit', 'checkov', 'trivy_config', 'osv_scanner', 'install_guard', 'terraformer', 'prowler', 'zap', 'nuclei', 'strix', 'hexstrike'];

function zizmorProfile(): Profile {
  const yaml =
    'version: 1\nprofiles:\n  default:\n    scanners:\n      zizmor: { enabled: true }\n' +
    OFF.map((id) => `      ${id}: { enabled: false }\n`).join('');
  const res = parseConfig(yaml);
  if (!res.ok) throw new Error(res.errors.join('; '));
  return getProfile(res.config!, 'default')!;
}

// zizmor 1.31.1's real stderr for a repo with no workflow (`zizmor --no-config
// --format json <dir>` on a dir holding only a text file).
const NO_INPUTS_STDERR =
  ' INFO zizmor: 🌈 zizmor v1.31.1\nfatal: no audit was performed\nerror: no inputs collected\n  |\n' +
  '  = help: collection yielded no auditable inputs\n  = help: at least one valid, auditable input must be given\n\n' +
  'Caused by:\n    no inputs collected\n';
// The same exit when the only workflow is broken YAML: zizmor WARNs and drops it.
const BROKEN_WORKFLOW_STDERR =
  ' INFO zizmor: 🌈 zizmor v1.31.1\n WARN collect_inputs: zizmor::registry::input: failed to parse input: did not find expected \',\' or \']\'\n' +
  'fatal: no audit was performed\nerror: no inputs collected\n\nCaused by:\n    no inputs collected\n';

function tmp(prefix: string): string {
  return mkdtempSync(join(tmpdir(), prefix));
}

/** A fake zizmor that records it was spawned, prints `stderr` and exits `code`. */
function fakeZizmor(code: number, stderr: string, stdout = ''): { dir: string; marker: string } {
  const dir = tmp('secscan-zizmor-shim-');
  const marker = join(dir, 'spawned');
  writeFileSync(join(dir, 'stderr.txt'), stderr);
  writeFileSync(join(dir, 'stdout.txt'), stdout);
  writeFileSync(
    join(dir, 'zizmor'),
    `#!/bin/sh\ntouch "${marker}"\ncat "${join(dir, 'stderr.txt')}" >&2\ncat "${join(dir, 'stdout.txt')}"\nexit ${code}\n`,
  );
  chmodSync(join(dir, 'zizmor'), 0o755);
  return { dir, marker };
}

function repoWith(files: Record<string, string>): string {
  const repo = tmp('secscan-zizmor-repo-');
  mkdirSync(join(repo, '.git'));
  for (const [rel, body] of Object.entries(files)) {
    mkdirSync(join(repo, rel, '..'), { recursive: true });
    writeFileSync(join(repo, rel), body);
  }
  return repo;
}

const WORKFLOW = 'on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo\n';

describe('hasZizmorCandidate — superset of what zizmor collects', () => {
  const cases: [string, Record<string, string>, boolean][] = [
    ['plain app repo', { 'src/app.ts': 'x', 'README.md': 'x', 'config.yml': 'a: 1' }, false],
    ['workflow', { '.github/workflows/ci.yml': WORKFLOW }, true],
    ['workflow .yaml', { '.github/workflows/ci.yaml': WORKFLOW }, true],
    ['nested workflow dir', { '.github/workflows/sub/ci.yml': WORKFLOW }, true],
    ['dependabot only', { '.github/dependabot.yml': 'version: 2\n' }, true],
    ['root composite action', { 'action.yml': 'runs: {}' }, true],
    ['nested action.yaml', { 'actions/x/action.yaml': 'runs: {}' }, true],
    ['action in a subproject .github', { 'pkg/.github/workflows/w.yml': WORKFLOW }, true],
    ['uppercase action file', { 'x/Action.YML': 'runs: {}' }, true],
    ['.github with only non-yaml files', { '.github/CODEOWNERS': '* @x', '.github/ISSUE_TEMPLATE.md': 'x' }, false],
  ];
  for (const [name, files, want] of cases) {
    it(`${name} -> ${want}`, () => {
      const repo = repoWith(files);
      try {
        expect(hasZizmorCandidate(repo)).toBe(want);
      } finally {
        rmSync(repo, { recursive: true, force: true });
      }
    });
  }

  it('ignores files inside .git (git plumbing is not zizmor input)', () => {
    const repo = repoWith({ 'src/a.ts': 'x', '.git/action.yml': 'x', '.git/.github/workflows/w.yml': WORKFLOW });
    try {
      expect(hasZizmorCandidate(repo)).toBe(false);
    } finally {
      rmSync(repo, { recursive: true, force: true });
    }
  });

  it('a symlink to a directory counts (not followed; zizmor decides)', () => {
    const repo = repoWith({ 'src/a.ts': 'x' });
    const outside = tmp('secscan-zizmor-outside-');
    try {
      symlinkSync(outside, join(repo, 'linked'));
      expect(hasZizmorCandidate(repo)).toBe(true);
    } finally {
      rmSync(repo, { recursive: true, force: true });
      rmSync(outside, { recursive: true, force: true });
    }
  });
});

describe('zizmorNothingScannedExit — only the bare "no inputs collected" exit 3', () => {
  it('maps exit 3 + "error: no inputs collected" with no WARN to the note', () => {
    expect(zizmorNothingScannedExit(3, NO_INPUTS_STDERR)).toBe(ZIZMOR_NOTHING_NOTE);
  });
  it('keeps a broken-workflow exit 3 (WARN collect_inputs) as a failure', () => {
    expect(zizmorNothingScannedExit(3, BROKEN_WORKFLOW_STDERR)).toBeNull();
  });
  it('keeps any other exit 3 as a failure', () => {
    expect(zizmorNothingScannedExit(3, 'fatal: no audit was performed\nerror: could not read config\n')).toBeNull();
  });
  it('never maps another exit code, even with the same message', () => {
    expect(zizmorNothingScannedExit(1, NO_INPUTS_STDERR)).toBeNull();
    expect(zizmorNothingScannedExit(2, NO_INPUTS_STDERR)).toBeNull();
  });
});

describe('realExecutor — zizmor with nothing to audit', () => {
  it('a repo with no workflow/action/dependabot file is ran + 0 findings + note, without spawning zizmor', async () => {
    const shim = fakeZizmor(3, NO_INPUTS_STDERR);
    const repo = repoWith({ 'src/app.ts': 'x\n' });
    try {
      const res = await realExecutor(repo, { PATH: `${shim.dir}:/usr/bin:/bin` }).run('zizmor', zizmorProfile());
      expect(res).toEqual({ scanner: 'zizmor', ok: true, raw: '', note: ZIZMOR_NOTHING_NOTE });
      expect(existsSync(shim.marker)).toBe(false);
    } finally {
      rmSync(shim.dir, { recursive: true, force: true });
      rmSync(repo, { recursive: true, force: true });
    }
  });

  it('defence in depth: zizmor spawned on a candidate tree that exits 3 "no inputs collected" is ran + note', async () => {
    const shim = fakeZizmor(3, NO_INPUTS_STDERR);
    // A nested workflow dir passes the superset check, but zizmor 1.31.1 collects nothing from it.
    const repo = repoWith({ '.github/workflows/sub/ci.yml': WORKFLOW });
    try {
      const res = await realExecutor(repo, { PATH: `${shim.dir}:/usr/bin:/bin` }).run('zizmor', zizmorProfile());
      expect(existsSync(shim.marker)).toBe(true);
      expect(res.failedReason).toBeUndefined();
      expect(res).toMatchObject({ ok: true, raw: '', note: ZIZMOR_NOTHING_NOTE });
    } finally {
      rmSync(shim.dir, { recursive: true, force: true });
      rmSync(repo, { recursive: true, force: true });
    }
  });

  it('a broken workflow (exit 3 after a WARN) stays FAILED', async () => {
    const shim = fakeZizmor(3, BROKEN_WORKFLOW_STDERR);
    const repo = repoWith({ '.github/workflows/ci.yml': 'not: [valid' });
    try {
      const res = await realExecutor(repo, { PATH: `${shim.dir}:/usr/bin:/bin` }).run('zizmor', zizmorProfile());
      expect(res.ok).toBe(false);
      expect(res.failedReason).toMatch(/^zizmor exited 3/);
      expect(res.note).toBeUndefined();
    } finally {
      rmSync(shim.dir, { recursive: true, force: true });
      rmSync(repo, { recursive: true, force: true });
    }
  });

  it('a real internal error (exit 1) on a repo with workflows stays FAILED', async () => {
    const shim = fakeZizmor(1, 'error: something broke\n');
    const repo = repoWith({ '.github/workflows/ci.yml': WORKFLOW });
    try {
      const res = await realExecutor(repo, { PATH: `${shim.dir}:/usr/bin:/bin` }).run('zizmor', zizmorProfile());
      expect(res.ok).toBe(false);
      expect(res.failedReason).toMatch(/^zizmor exited 1/);
    } finally {
      rmSync(shim.dir, { recursive: true, force: true });
      rmSync(repo, { recursive: true, force: true });
    }
  });

  it('a repo with workflows still runs zizmor and returns its report (no note)', async () => {
    const shim = fakeZizmor(0, ' INFO zizmor: 🌈 zizmor v1.31.1\n', '[]');
    const repo = repoWith({ '.github/workflows/ci.yml': WORKFLOW });
    try {
      const res = await realExecutor(repo, { PATH: `${shim.dir}:/usr/bin:/bin` }).run('zizmor', zizmorProfile());
      expect(existsSync(shim.marker)).toBe(true);
      expect(res).toEqual({ scanner: 'zizmor', ok: true, raw: '[]' });
    } finally {
      rmSync(shim.dir, { recursive: true, force: true });
      rmSync(repo, { recursive: true, force: true });
    }
  });

  it('an empty working tree still FAILS (the empty-target rule is unchanged)', async () => {
    const shim = fakeZizmor(3, NO_INPUTS_STDERR);
    const repo = repoWith({});
    try {
      const res = await realExecutor(repo, { PATH: `${shim.dir}:/usr/bin:/bin` }).run('zizmor', zizmorProfile());
      expect(res.ok).toBe(false);
      expect(res.failedReason).toMatch(/empty \(no scannable files\)/);
    } finally {
      rmSync(shim.dir, { recursive: true, force: true });
      rmSync(repo, { recursive: true, force: true });
    }
  });
});

describe('the note reaches the report and the dashboard as "ran"', () => {
  it('pipeline -> scannersRun + scannerNotes; markdown lists it; dashboard cell is ran with the note', async () => {
    const exec: ScanExecutor = {
      async run(scanner) {
        return { scanner, ok: true, raw: '', note: ZIZMOR_NOTHING_NOTE };
      },
    };
    const res = await runScan({
      profile: zizmorProfile(),
      profileName: 'default',
      prev: emptyState(),
      ignores: () => false,
      executor: exec,
      now: new Date('2026-11-12T00:00:00.000Z'),
    });
    expect(res.scannersRun).toEqual(['zizmor']);
    expect(res.scannersFailed).toEqual([]);
    expect(res.reportInput.scannerNotes).toEqual([{ scanner: 'zizmor', note: ZIZMOR_NOTHING_NOTE }]);
    expect(renderMarkdown(res.reportInput)).toContain(`- \`zizmor\`: ${ZIZMOR_NOTHING_NOTE}`);
    const json = JSON.parse(JSON.stringify(res.reportInput));
    expect(reportShapeProblem(json)).toBeNull();
    expect(cellFor(json, 'zizmor')).toMatchObject({ state: 'ran', note: ZIZMOR_NOTHING_NOTE });
  });
});

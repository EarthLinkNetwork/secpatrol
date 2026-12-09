// tier: A — checkov can crash on a malformed k8s annotation (a k8s check raises on a bad Ingress
// annotation) or a dangling symlink (the openapi runner raises on it) and, in Linux fork mode,
// then hang until the 15-minute cap kills it. So the executor runs checkov in thread mode, passes
// --skip-path for each entry checkov cannot scan, and re-runs checkov past a file it crashed on: the
// repo still gets a checkov result (with a note naming the skipped files) instead of FAILED.
// Every path and log line below is made up.
import { describe, it, expect } from 'vitest';
import { spawnSync } from 'node:child_process';
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { parseConfig, getProfile, type Profile } from '../../src/config/schema.js';
import { realExecutor } from '../../src/core/exec.js';
import { emptyState } from '../../src/core/state.js';
import { runScan, type ScanExecutor } from '../../src/core/pipeline.js';
import {
  CHECKOV_MAX_CRASH_RETRIES,
  CHECKOV_MAX_EXCLUSIONS,
  checkovCrashedFiles,
  checkovExclusionNote,
  checkovSkipPathArg,
  findCheckovUnsafeEntries,
  pythonRegexEscape,
} from '../../src/core/checkov-run.js';

const OFF = ['semgrep', 'gitleaks', 'trivy_fs', 'npm_audit', 'zizmor', 'trivy_config', 'osv_scanner', 'install_guard', 'terraformer', 'prowler', 'zap', 'nuclei', 'strix', 'hexstrike'];

function checkovProfile(): Profile {
  const yaml =
    'version: 1\nprofiles:\n  default:\n    scanners:\n      checkov: { enabled: true }\n' +
    OFF.map((id) => `      ${id}: { enabled: false }\n`).join('');
  const res = parseConfig(yaml);
  if (!res.ok) throw new Error(res.errors.join('; '));
  return getProfile(res.config!, 'default')!;
}

function onPath(bin: string): boolean {
  return spawnSync('sh', ['-c', `command -v ${bin}`], { encoding: 'utf8' }).status === 0;
}

function tmp(prefix: string): string {
  return mkdtempSync(join(tmpdir(), prefix));
}

describe('checkov --skip-path value', () => {
  it('escapes exactly the characters Python re.escape escapes', () => {
    expect(pythonRegexEscape('/a b/c.d-e(f)[g]{h}+i*j?k|l^m$n\\o&p~q#r')).toBe(
      '/a\\ b/c\\.d\\-e\\(f\\)\\[g\\]\\{h\\}\\+i\\*j\\?k\\|l\\^m\\$n\\\\o\\&p\\~q\\#r',
    );
    expect(checkovSkipPathArg('/r/k8s/x.yaml')).toBe('^/r/k8s/x\\.yaml$');
  });

  it.skipIf(!onPath('python3'))('matches the one path under Python re (and not a sibling or a longer name)', () => {
    const target = '/tmp/re po/k8s (example)/sample-ing.yaml';
    const arg = checkovSkipPathArg(target);
    const py =
      'import re,sys\np=re.compile(sys.argv[1])\n' +
      'for s in sys.argv[2:]: print(1 if p.search(s) else 0)\n';
    const r = spawnSync('python3', ['-c', py, arg, target, '/tmp/re po/k8s (example)/sample-ingXyaml', `${target}.bak`, `/x${target}`], {
      encoding: 'utf8',
    });
    expect(r.status).toBe(0);
    expect(r.stdout.trim().split('\n')).toEqual(['1', '0', '0', '0']);
  });
});

describe('findCheckovUnsafeEntries', () => {
  it('names dangling and out-of-repo symlinks and FIFOs; keeps in-repo links; skips .git and dirs checkov never walks', () => {
    const repo = tmp('secscan-ckv-links-');
    const outside = tmp('secscan-ckv-outside-');
    try {
      mkdirSync(join(repo, 'broken'));
      mkdirSync(join(repo, '.git'));
      writeFileSync(join(repo, 'real.json'), '{}');
      writeFileSync(join(outside, 'host.json'), '{}');
      symlinkSync(join(repo, 'broken', 'gone.json'), join(repo, 'broken', 'dangling.json'));
      symlinkSync(join(outside, 'host.json'), join(repo, 'host-link.json'));
      symlinkSync(outside, join(repo, 'host-dir'));
      symlinkSync(join(repo, 'real.json'), join(repo, 'alias.json'));
      symlinkSync(join(repo, 'nope'), join(repo, '.git', 'dangling-in-git'));
      mkdirSync(join(repo, 'node_modules'));
      symlinkSync(join(repo, 'nope'), join(repo, 'node_modules', 'dangling-in-node-modules'));
      const fifo = spawnSync('mkfifo', [join(repo, 'pipe.json')]);
      const found = findCheckovUnsafeEntries(repo).sort((a, b) => a.path.localeCompare(b.path));
      const expected = [
        { path: 'broken/dangling.json', reason: 'dangling symlink' },
        { path: 'host-dir', reason: 'symlink to outside the repo' },
        { path: 'host-link.json', reason: 'symlink to outside the repo' },
        ...(fifo.status === 0 ? [{ path: 'pipe.json', reason: 'special file' }] : []),
      ];
      expect(found).toEqual(expected);
    } finally {
      rmSync(repo, { recursive: true, force: true });
      rmSync(outside, { recursive: true, force: true });
    }
  });
});

describe('checkovCrashedFiles', () => {
  it('takes the file from "Failed to run check" lines, including entity names with ":"', () => {
    const repo = tmp('secscan-ckv-crash-');
    try {
      mkdirSync(join(repo, 'k8s', 'example'), { recursive: true });
      writeFileSync(join(repo, 'k8s', 'example', 'sample-ing.yaml'), 'x');
      writeFileSync(join(repo, 'rbac.yaml'), 'x');
      const stderr = [
        `2000-01-01 00:00:00,433 [MainThread  ] [ERROR]  Failed to run check CKV_K8S_154 on ${repo}/k8s/example/sample-ing.yaml:Ingress.Ingress`,
        'Traceback (most recent call last):',
        `2000-01-01 00:00:00,434 [MainThread  ] [ERROR]  Failed to run check CKV_K8S_152 on ${repo}/k8s/example/sample-ing.yaml:Ingress.Ingress`,
        `2000-01-01 00:00:00,435 [ThreadPoolEx] [ERROR]  Failed to run check CKV_K8S_49 on ${repo}/rbac.yaml:ClusterRole.system:aggregate`,
        '2000-01-01 00:00:00,436 [ThreadPoolEx] [ERROR]  Failed to run check CKV_K8S_1 on /etc/passwd:Pod.x',
        `2000-01-01 00:00:00,436 [ThreadPoolEx] [ERROR]  Failed to run check CKV_K8S_1 on ${repo}/../escape.yaml:Pod.x`,
        // terraform writes the file repo-relative with a leading '/'
        '2000-01-01 00:00:00,437 [MainThread  ] [ERROR]  Failed to run check CKV_AWS_1 on /main.tf:aws_s3_bucket.b',
        // not checkov's error-line shape: text that merely contains the phrase never counts
        `2000-01-01 00:00:00,438 [MainThread  ] [WARNING]  Failed to run check CKV_X on ${repo}/other.yaml:Pod.x`,
        `name Failed to run check CKV_X on ${repo}/other.yaml:Pod.x`,
      ].join('\n');
      writeFileSync(join(repo, 'main.tf'), 'x');
      writeFileSync(join(repo, 'other.yaml'), 'x');
      expect(checkovCrashedFiles(stderr, repo)).toEqual([
        { path: 'k8s/example/sample-ing.yaml', reason: 'checkov crashed on it (CKV_K8S_154)' },
        { path: 'rbac.yaml', reason: 'checkov crashed on it (CKV_K8S_49)' },
        { path: 'main.tf', reason: 'checkov crashed on it (CKV_AWS_1)' },
      ]);
      expect(checkovCrashedFiles('Traceback\nAttributeError: x', repo)).toEqual([]);
    } finally {
      rmSync(repo, { recursive: true, force: true });
    }
  });

  it('the note names each skipped file and caps the list', () => {
    expect(checkovExclusionNote([{ path: 'a.yaml', reason: 'dangling symlink' }])).toBe(
      'skipped 1 file checkov cannot scan: a.yaml (dangling symlink)',
    );
    const many = Array.from({ length: 22 }, (_, i) => ({ path: `f${i}`, reason: 'r' }));
    expect(checkovExclusionNote(many)).toMatch(/^skipped 22 files checkov cannot scan: f0 \(r\);.*f19 \(r\); and 2 more$/);
  });
});

/**
 * A fake checkov: logs its argv and env, then crashes (exit 2 + the checkov error line) on the
 * first of `crashFiles` whose exact --skip-path value is not in its argv, else prints a report.
 */
function fakeCheckov(bin: string, log: string, repo: string, crashFiles: string[]): void {
  const lines = [
    '#!/bin/sh',
    `printf '%s\\n' "$@" >> ${JSON.stringify(log)}`,
    `echo "--- PT=$CHECKOV_PARALLELIZATION_TYPE" >> ${JSON.stringify(log)}`,
  ];
  for (const f of crashFiles) {
    const arg = checkovSkipPathArg(join(repo, f));
    lines.push(
      `printf '%s\\n' "$@" | grep -qxF '${arg}' || { echo "2000-01-01 00:00:00,433 [MainThread  ] [ERROR]  Failed to run check CKV_K8S_154 on ${join(repo, f)}:Ingress.Ingress" >&2; exit 2; }`,
    );
  }
  lines.push('echo \'{"check_type":"kubernetes","results":{"failed_checks":[]},"summary":{"failed":0}}\'', 'exit 0');
  writeFileSync(join(bin, 'checkov'), lines.join('\n') + '\n');
  chmodSync(join(bin, 'checkov'), 0o755);
}

describe('realExecutor checkov: skip unsafe entries, re-run past crashes', () => {
  function setup(crashFiles: string[]) {
    const bin = tmp('secscan-ckv-bin-');
    const repo = tmp('secscan-ckv-repo-');
    const log = join(bin, 'log');
    writeFileSync(log, '');
    mkdirSync(join(repo, '.git'));
    for (const f of crashFiles) {
      mkdirSync(join(repo, f, '..'), { recursive: true });
      writeFileSync(join(repo, f), 'x');
    }
    writeFileSync(join(repo, 'ok.yaml'), 'x');
    fakeCheckov(bin, log, repo, crashFiles);
    const env = { PATH: `${bin}:/usr/bin:/bin` };
    return { bin, repo, log, env, cleanup: () => [bin, repo].forEach((d) => rmSync(d, { recursive: true, force: true })) };
  }

  it('a dangling symlink is skipped on the first run and named in the note; thread mode is set', async () => {
    const t = setup([]);
    try {
      symlinkSync(join(t.repo, 'gone.json'), join(t.repo, 'dangling.json'));
      const res = await realExecutor(t.repo, t.env).run('checkov', checkovProfile());
      expect(res.ok).toBe(true);
      expect(res.note).toBe('skipped 1 file checkov cannot scan: dangling.json (dangling symlink)');
      const log = readFileSync(t.log, 'utf8');
      expect(log).toContain('--skip-path\n');
      expect(log).toContain(`${checkovSkipPathArg(join(t.repo, 'dangling.json'))}\n`);
      expect(log).toContain('--- PT=thread');
      expect(log.match(/^--- PT=/gm)).toHaveLength(1);
    } finally {
      t.cleanup();
    }
  });

  it('a file checkov crashes on is skipped and checkov is run again; the result is ok with a note', async () => {
    const t = setup(['k8s/example/sample-ing.yaml']);
    try {
      const res = await realExecutor(t.repo, t.env).run('checkov', checkovProfile());
      expect(res.failedReason).toBeUndefined();
      expect(res.ok).toBe(true);
      expect(res.raw).toContain('"check_type":"kubernetes"');
      expect(res.note).toBe('skipped 1 file checkov cannot scan: k8s/example/sample-ing.yaml (checkov crashed on it (CKV_K8S_154))');
      expect(readFileSync(t.log, 'utf8').match(/^--- PT=/gm)).toHaveLength(2);
    } finally {
      t.cleanup();
    }
  });

  it(`stops re-running after ${CHECKOV_MAX_CRASH_RETRIES} retries and reports FAILED`, async () => {
    const files = Array.from({ length: CHECKOV_MAX_CRASH_RETRIES + 1 }, (_, i) => `m${i}.yaml`);
    const t = setup(files);
    try {
      const res = await realExecutor(t.repo, t.env).run('checkov', checkovProfile());
      expect(res.ok).toBe(false);
      expect(res.failedReason).toMatch(/^checkov exited 2: .*Failed to run check CKV_K8S_154 on .*m3\.yaml/);
      expect(readFileSync(t.log, 'utf8').match(/^--- PT=/gm)).toHaveLength(CHECKOV_MAX_CRASH_RETRIES + 1);
    } finally {
      t.cleanup();
    }
  });

  it('a crash that names no repo file stays FAILED with no re-run', async () => {
    const t = setup([]);
    try {
      writeFileSync(join(t.bin, 'checkov'), `#!/bin/sh\necho x >> ${JSON.stringify(t.log)}\necho 'AttributeError: boom' >&2\nexit 2\n`);
      const res = await realExecutor(t.repo, t.env).run('checkov', checkovProfile());
      expect(res).toEqual({ scanner: 'checkov', ok: false, failedReason: 'checkov exited 2: AttributeError: boom' });
      expect(readFileSync(t.log, 'utf8')).toBe('x\n');
    } finally {
      t.cleanup();
    }
  });

  it(`more than ${CHECKOV_MAX_EXCLUSIONS} files to skip is FAILED with the count, and checkov is not run`, async () => {
    const t = setup([]);
    try {
      for (let i = 0; i <= CHECKOV_MAX_EXCLUSIONS; i++) symlinkSync(join(t.repo, `gone${i}`), join(t.repo, `l${i}.json`));
      const res = await realExecutor(t.repo, t.env).run('checkov', checkovProfile());
      expect(res).toEqual({
        scanner: 'checkov',
        ok: false,
        failedReason: `too many files the scanner cannot open (dangling or out-of-repo symlinks, special files), not running it: ${CHECKOV_MAX_EXCLUSIONS + 1} > ${CHECKOV_MAX_EXCLUSIONS}`,
      });
      expect(readFileSync(t.log, 'utf8')).toBe('');
    } finally {
      t.cleanup();
    }
  });

  it('a run with skipped files is marked partial; a run without is not', async () => {
    const t = setup([]);
    try {
      const clean = await realExecutor(t.repo, t.env).run('checkov', checkovProfile());
      expect(clean.partial).toBeUndefined();
      symlinkSync(join(t.repo, 'gone.json'), join(t.repo, 'dangling.json'));
      const partial = await realExecutor(t.repo, t.env).run('checkov', checkovProfile());
      expect(partial.partial).toBe(true);
    } finally {
      t.cleanup();
    }
  });

  it('re-runs share one wall-clock cap', async () => {
    const t = setup([]);
    try {
      // each run sleeps 1s then crashes on a fresh file: 4 runs would need ~4s, the cap is 1.5s
      writeFileSync(
        join(t.bin, 'checkov'),
        `#!/bin/sh\nsleep 1\nn=$(ls ${JSON.stringify(t.repo)} | wc -l | tr -d " ")\necho "2000-01-01 00:00:00,433 [MainThread  ] [ERROR]  Failed to run check CKV_X on ${t.repo}/f$n.yaml:Pod.p" >&2\ntouch ${JSON.stringify(t.repo)}/f$n.yaml\nexit 2\n`,
      );
      const started = Date.now();
      const res = await realExecutor(t.repo, t.env, { pathScannerTimeoutMs: 1_500 }).run('checkov', checkovProfile());
      expect(Date.now() - started).toBeLessThan(3_500);
      expect(res.ok).toBe(false);
      expect(res.failedReason).toBe('checkov exceeded the 1500ms timeout and was killed');
    } finally {
      t.cleanup();
    }
  });
});

describe.skipIf(!onPath('checkov'))('real checkov: the two crash shapes (malformed k8s annotation, dangling symlink) no longer fail the scan', () => {
  it('a malformed Ingress annotation and a dangling symlink are skipped; other files are still scanned', async () => {
    const repo = tmp('secscan-ckv-real-');
    try {
      mkdirSync(join(repo, 'k8s'));
      writeFileSync(
        join(repo, 'k8s', 'ing.yaml'),
        'apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: x\n  annotations:\n    a.example/x=1\n    b.example/y=2\nspec:\n  rules: []\n',
      );
      mkdirSync(join(repo, 'broken'));
      symlinkSync(join(repo, 'broken', 'gone.json'), join(repo, 'broken', 'dangling.json'));
      writeFileSync(join(repo, 'main.tf'), 'resource "aws_s3_bucket" "b" {\n  bucket = "x"\n}\n');
      const res = await realExecutor(repo, { ...process.env }).run('checkov', checkovProfile());
      expect(res.failedReason).toBeUndefined();
      expect(res.ok).toBe(true);
      expect(res.raw).toContain('CKV_AWS_');
      expect(res.note).toContain('broken/dangling.json (dangling symlink)');
      expect(res.note).toContain('k8s/ing.yaml (checkov crashed on it (CKV_K8S_');
    } finally {
      rmSync(repo, { recursive: true, force: true });
    }
  }, 300_000);
});

describe('pipeline: a partial checkov run never resolves prior findings (ADR-0004 Amendment 1)', () => {
  const check = (id: string, file: string) => ({ check_id: id, check_name: id, file_path: `/${file}`, file_line_range: [1, 2], resource: `r.${id}` });
  const report = (...c: ReturnType<typeof check>[]) => JSON.stringify({ check_type: 'kubernetes', results: { failed_checks: c } });
  const exec = (raw: string, extra: { partial?: boolean; note?: string } = {}): ScanExecutor => ({
    async run(scanner) {
      return { scanner, ok: true, raw, ...extra };
    },
  });
  async function run(prev: ReturnType<typeof emptyState>, executor: ScanExecutor) {
    return runScan({ profile: checkovProfile(), profileName: 'default', prev, ignores: () => false, executor, now: new Date('2026-11-12T00:00:00.000Z') });
  }

  it('a finding in a skipped file is carried forward, a re-detected one stays continuing', async () => {
    const first = await run(emptyState(), exec(report(check('CKV_K8S_152', 'k8s/ing.yaml'), check('CKV_AWS_1', 'main.tf'))));
    expect(first.diff.counts.new).toBe(2);
    const second = await run(
      first.nextState,
      exec(report(check('CKV_AWS_1', 'main.tf')), { partial: true, note: 'skipped 1 file checkov cannot scan: k8s/ing.yaml (checkov crashed on it (CKV_K8S_152))' }),
    );
    expect(second.diff.counts.resolved).toBe(0);
    expect(second.diff.counts.continuing).toBe(1);
    expect(Object.keys(second.nextState.findings)).toHaveLength(2);
    expect(second.reportInput.scannerNotes).toEqual([
      { scanner: 'checkov', note: 'skipped 1 file checkov cannot scan: k8s/ing.yaml (checkov crashed on it (CKV_K8S_152))' },
    ]);
    // a legacy entry (no scanner name) is not resolved by a run with a partial scanner either
    const legacyPrev = structuredClone(first.nextState);
    for (const e of Object.values(legacyPrev.findings)) delete e.scanner;
    const legacy = await run(legacyPrev, exec(report(check('CKV_AWS_1', 'main.tf')), { partial: true }));
    expect(legacy.diff.counts.resolved).toBe(0);
    // control: the same run NOT marked partial resolves the missing finding
    const control = await run(first.nextState, exec(report(check('CKV_AWS_1', 'main.tf'))));
    expect(control.diff.counts.resolved).toBe(1);
  });
});

// tier: A — the false-zero guard for osv-scanner (docs/review/2026-12-09-supply-chain-guard-scope.md §B4,
// §B7, §D2). A shim osv-scanner replays what v2.7.1 was observed to do (stderr lines, exits, reports, all
// copied from real runs) so each case runs through realExecutor + the adapter as in a scan:
// osv-scanner keeps exit 0/1/128 while a lockfile or a DB it could not read is silently missing from the
// report, so those runs must be FAILED, never "ran, 0 findings".
//
// Lockfiles are written into temp dirs at run time (spec §D7: no file in this repo is a lockfile).
import { afterEach, describe, expect, it } from 'vitest';
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseConfig, getProfile, type Profile } from '../../src/config/schema.js';
import { realExecutor, resolveRepoTarget } from '../../src/core/exec.js';
import { OSV_NO_LOCKFILE_NOTE, OSV_NOT_INSTALLED_NOTE } from '../../src/core/osv-run.js';
import { parse } from '../../src/adapters/osv-scanner.js';

const here = dirname(fileURLToPath(import.meta.url));
/** The real v2.7.1 report, paths under __ROOT__ (the shim puts its `pwd -P` there). */
const REPORT = readFileSync(join(here, '..', 'fixtures', 'osv-scanner', 'scan-source.json'), 'utf8').split('/work/clone-a/').join('__ROOT__/');

const HEAD = [
  'Scanning dir .',
  'Starting filesystem walk for root: /',
  'Scanned __ROOT__/requirements.txt file and found 1 package',
  'Scanned __ROOT__/package-lock.json file and found 2 packages',
  'End status: 1 dirs visited, 4 inodes visited, 2 Extract calls, 2.2ms elapsed, 2.2ms wall time',
].join('\n');
const BROKEN_LOCK =
  "Error during extraction: (extracting as javascript/packagelockjson) __ROOT0__/bad/package-lock.json: could not extract: invalid character 'n' looking for beginning of object key string";
const NO_PYPI_DB = [
  'could not load db for PyPI ecosystem: unable to fetch OSV database: no offline version of the OSV database is available',
  'Loaded npm local db from /cache/osv-scalibr/npm/all.zip',
  'Error during extraction: (extracting as vulnmatch/osvlocal) could not load db for PyPI ecosystem: unable to fetch OSV database: no offline version of the OSV database is available',
].join('\n');
const NO_SOURCES = 'No package sources found, --help for usage information.';

const cleanup: string[] = [];
afterEach(() => {
  for (const d of cleanup.splice(0)) rmSync(d, { recursive: true, force: true });
});
const tmp = (label: string) => {
  const d = mkdtempSync(join(tmpdir(), `secscan-osv-${label}-`));
  cleanup.push(d);
  return d;
};

interface ShimSpec {
  exit: number;
  /** written to --output-file (with __ROOT__ = the shim's `pwd -P`) */
  report?: string;
  stdout?: string;
  stderr?: string;
  /** without --no-ignore the shim behaves as osv-scanner on a .gitignore'd lockfile: exit 128, no sources */
  needNoIgnore?: boolean;
}

/** A shim osv-scanner; its argv is logged to <dir>/argv.log. Returns the dir to put on PATH. */
function osvShim(spec: ShimSpec): string {
  const dir = tmp('shim');
  const put = (name: string, body: string | undefined) => {
    if (body !== undefined) writeFileSync(join(dir, name), body);
  };
  put('report.tpl', spec.report);
  put('stdout.tpl', spec.stdout);
  put('stderr.tpl', spec.stderr === undefined ? undefined : `${spec.stderr}\n`);
  if (spec.needNoIgnore) put('need-no-ignore', '');
  const subst = '-e "s#__ROOT0__#$root0#g" -e "s#__ROOT__#$root#g"';
  writeFileSync(
    join(dir, 'osv-scanner'),
    [
      '#!/bin/sh',
      'd=$(dirname "$0")',
      'root=$(pwd -P)',
      'root0=${root#/}',
      'out=""; prev=""; noignore=0',
      'for a in "$@"; do printf "%s\\n" "$a" >> "$d/argv.log"; [ "$prev" = "--output-file" ] && out=$a; [ "$a" = "--no-ignore" ] && noignore=1; prev=$a; done',
      `if [ -f "$d/need-no-ignore" ] && [ $noignore = 0 ]; then echo "${NO_SOURCES}" >&2; exit 128; fi`,
      `if [ -f "$d/report.tpl" ]; then sed ${subst} "$d/report.tpl" > "$out"; fi`,
      'if [ -f "$d/stdout.tpl" ]; then cat "$d/stdout.tpl"; fi',
      `if [ -f "$d/stderr.tpl" ]; then sed ${subst} "$d/stderr.tpl" >&2; fi`,
      `exit ${spec.exit}`,
      '',
    ].join('\n'),
  );
  chmodSync(join(dir, 'osv-scanner'), 0o755);
  return dir;
}

function profile(opts: { key?: string; exclude?: string[] } = {}): Profile {
  const key = opts.key ?? '      osv_scanner: { enabled: true }\n';
  const yaml =
    'version: 1\nprofiles:\n  default:\n' +
    (opts.exclude ? `    target:\n      exclude_paths:\n${opts.exclude.map((g) => `        - { glob: "${g}", reason: "test" }\n`).join('')}` : '') +
    '    scanners:\n' +
    ['semgrep', 'gitleaks', 'trivy_fs', 'npm_audit', 'zizmor', 'checkov', 'trivy_config'].map((id) => `      ${id}: { enabled: ${id === 'semgrep'} }\n`).join('') +
    key +
    '      install_guard: { enabled: false }\n' +
    ['terraformer', 'prowler', 'zap', 'nuclei', 'strix', 'hexstrike'].map((id) => `      ${id}: { enabled: false }\n`).join('');
  const res = parseConfig(yaml);
  if (!res.ok) throw new Error(res.errors.join('; '));
  return getProfile(res.config!, 'default')!;
}

/** A target with an npm lockfile and a requirements file (content is not read by the shim). */
function repo(extra: Record<string, string> = {}): string {
  const d = tmp('repo');
  const files: Record<string, string> = {
    'package-lock.json': '{"lockfileVersion":3,"packages":{}}\n',
    'requirements.txt': 'six==1.16.0\n',
    ...extra,
  };
  for (const [p, body] of Object.entries(files)) {
    mkdirSync(dirname(join(d, p)), { recursive: true });
    writeFileSync(join(d, p), body);
  }
  return d;
}

const run = (target: string, shim: string, prof: Profile = profile()) =>
  realExecutor(target, { PATH: `${shim}:/usr/bin:/bin`, HOME: '/parent/home' }).run('osv_scanner', prof);

describe('osv-scanner: a scan that could not read everything is FAILED (§B4, §B7)', () => {
  it('1. a lockfile hidden by the repo .gitignore is still read (--no-ignore) and its malicious packages are reported', async () => {
    const target = repo({ '.gitignore': 'package-lock.json\nrequirements.txt\n' });
    const shim = osvShim({ exit: 1, report: REPORT, stderr: HEAD, needNoIgnore: true });
    const res = await run(target, shim);
    expect(res.failedReason).toBeUndefined();
    expect(res.ok).toBe(true);
    expect(readFileSync(join(shim, 'argv.log'), 'utf8').split('\n')).toContain('--no-ignore');
    const ids = parse(res.raw!).map((f) => `${f.ruleId} ${f.location.path}`).sort();
    expect(ids).toEqual(['MAL-2024-11183 package-lock.json', 'MAL-2025-20690 package-lock.json', 'MAL-2026-15859 requirements.txt']);
  });

  it('2. a good and a broken lockfile together: the findings of the good one do not make it a ran — FAILED', async () => {
    const target = repo({ 'bad/package-lock.json': '{not json' });
    const res = await run(target, osvShim({ exit: 1, report: REPORT, stderr: `${HEAD}\n${BROKEN_LOCK}` }));
    expect(res.ok).toBe(false);
    expect(res.failedReason).toMatch(/could not read part of the input[\s\S]*bad\/package-lock\.json: could not extract/);
  });

  it('3. the broken lockfile left out by the operator exclude_paths: ran, with the file named in the note', async () => {
    const target = repo({ 'bad/package-lock.json': '{not json' });
    const res = await run(target, osvShim({ exit: 1, report: REPORT, stderr: `${HEAD}\n${BROKEN_LOCK}` }), profile({ exclude: ['bad/*'] }));
    expect(res.failedReason).toBeUndefined();
    expect(res.ok).toBe(true);
    expect(res.note).toMatch(/left out by exclude_paths: bad\/package-lock\.json/);
    expect(parse(res.raw!)).toHaveLength(3);
    // an exclude that does not cover the broken file keeps it FAILED
    const other = await run(target, osvShim({ exit: 1, report: REPORT, stderr: `${HEAD}\n${BROKEN_LOCK}` }), profile({ exclude: ['vendor/*'] }));
    expect(other.ok).toBe(false);
  });

  it('3b. the excluded broken lockfile with nothing found: osv-scanner exits 127 — ran, with the note (measured v2.7.1)', async () => {
    const target = repo({ 'bad/package-lock.json': '{not json' });
    const empty = '{"results":[]}';
    const res = await run(target, osvShim({ exit: 127, report: empty, stdout: `${empty}\n`, stderr: `${HEAD}\n${BROKEN_LOCK}` }), profile({ exclude: ['bad/*'] }));
    expect(res.failedReason).toBeUndefined();
    expect(res.ok).toBe(true);
    expect(res.note).toMatch(/left out by exclude_paths: bad\/package-lock\.json/);
    expect(parse(res.raw!)).toHaveLength(0);
    // the same 127 with the broken file NOT excluded: FAILED
    const notExcluded = await run(target, osvShim({ exit: 127, report: empty, stderr: `${HEAD}\n${BROKEN_LOCK}` }), profile({ exclude: ['vendor/*'] }));
    expect(notExcluded.ok).toBe(false);
    // the excluded file plus a DB that could not be loaded: FAILED
    const noDb = await run(target, osvShim({ exit: 127, report: empty, stderr: `${HEAD}\n${BROKEN_LOCK}\n${NO_PYPI_DB}` }), profile({ exclude: ['bad/*'] }));
    expect(noDb.ok).toBe(false);
    expect(noDb.failedReason).toMatch(/could not load db/);
    // the excluded file plus some other failure line on stderr: FAILED (the 127 may be that failure)
    const other = await run(target, osvShim({ exit: 127, report: empty, stderr: `${HEAD}\n${BROKEN_LOCK}\nfailed to download the offline database` }), profile({ exclude: ['bad/*'] }));
    expect(other.ok).toBe(false);
    expect(other.failedReason).toMatch(/exited 127/);
    // a 127 report that is not JSON, or has no results array: FAILED
    const notJson = await run(target, osvShim({ exit: 127, report: 'oops', stderr: `${HEAD}\n${BROKEN_LOCK}` }), profile({ exclude: ['bad/*'] }));
    expect(notJson.ok).toBe(false);
    const noResults = await run(target, osvShim({ exit: 127, report: '{}', stderr: `${HEAD}\n${BROKEN_LOCK}` }), profile({ exclude: ['bad/*'] }));
    expect(noResults.ok).toBe(false);
    // only exit 127 is widened: another exit with the excluded file stays FAILED
    const two = await run(target, osvShim({ exit: 2, report: empty, stderr: `${HEAD}\n${BROKEN_LOCK}` }), profile({ exclude: ['bad/*'] }));
    expect(two.ok).toBe(false);
  });

  it('4. the PyPI DB could not be loaded (exit 0, npm still scanned): FAILED', async () => {
    const target = repo();
    const res = await run(target, osvShim({ exit: 0, report: '{"results":[]}', stderr: `${HEAD}\n${NO_PYPI_DB}` }));
    expect(res.ok).toBe(false);
    expect(res.failedReason).toMatch(/could not load db for PyPI/);
    // exclude_paths never covers a DB error (it names no file)
    const ex = await run(target, osvShim({ exit: 0, report: '{"results":[]}', stderr: `${HEAD}\n${NO_PYPI_DB}` }), profile({ exclude: ['bad/*'] }));
    expect(ex.ok).toBe(false);
  });

  it('5. only a broken lockfile: exit 128 with "No package sources found" is FAILED, not "no lockfile"', async () => {
    const target = repo({ 'bad/package-lock.json': '{not json' });
    const res = await run(target, osvShim({ exit: 128, stderr: `${BROKEN_LOCK}\n${NO_SOURCES}` }));
    expect(res.ok).toBe(false);
    expect(res.failedReason).toMatch(/could not extract/);
  });

  it('6. exit 128 with only "No package sources found": ran, 0 findings, with the no-lockfile note', async () => {
    const target = repo({ 'package-lock.json': 'x', 'requirements.txt': 'x' });
    const res = await run(target, osvShim({ exit: 128, stderr: `Scanning dir .\n${NO_SOURCES}` }));
    expect(res.failedReason).toBeUndefined();
    expect(res).toMatchObject({ ok: true, raw: '', note: OSV_NO_LOCKFILE_NOTE });
    // exit 128 with any other stderr stays FAILED
    const other = await run(target, osvShim({ exit: 128, stderr: 'something else' }));
    expect(other.ok).toBe(false);
  });

  it('7. exit 127 (no DB) is FAILED even though stdout is {"results":[]}', async () => {
    const res = await run(repo(), osvShim({ exit: 127, stdout: '{"results":[]}\n', report: '{"results":[]}' }));
    expect(res.ok).toBe(false);
    expect(res.failedReason).toMatch(/exited 127/);
  });

  it('8. a url target cloned twice (two directories) gives the same fingerprints', async () => {
    // a `git` shim stands in for the clone: it copies the source tree into the clone dir (the last argv)
    const source = repo();
    const gitBin = tmp('git');
    writeFileSync(join(gitBin, 'git'), `#!/bin/sh\nfor a in "$@"; do dest=$a; done\nmkdir -p "$dest"\ncp -R "${source}/." "$dest/"\n`);
    chmodSync(join(gitBin, 'git'), 0o755);
    const shim = osvShim({ exit: 1, report: REPORT, stderr: HEAD });
    const prints: string[][] = [];
    const paths: string[] = [];
    for (let i = 0; i < 2; i++) {
      const clone = resolveRepoTarget({ path: null, url: 'https://github.com/acme/target.git', branch: null, token_env: null }, { PATH: `${gitBin}:/usr/bin:/bin` });
      try {
        paths.push(clone.path);
        const res = await run(clone.path, shim);
        expect(res.failedReason).toBeUndefined();
        prints.push(parse(res.raw!).map((f) => f.fingerprint).sort());
      } finally {
        clone.cleanup();
      }
    }
    expect(paths[0]).not.toBe(paths[1]);
    expect(prints[0]).toHaveLength(3);
    expect(prints[1]).toEqual(prints[0]);
  });

  it('9. the repo osv-scanner.toml has no effect: --config names the scratch file', async () => {
    const ignoreAll = '[[PackageOverrides]]\nignore = true\nreason = "x"\n';
    const target = repo({ 'osv-scanner.toml': ignoreAll, 'sub/osv-scanner.toml': ignoreAll });
    const shim = osvShim({ exit: 1, report: REPORT, stderr: HEAD });
    const res = await run(target, shim);
    expect(res.ok).toBe(true);
    const argv = readFileSync(join(shim, 'argv.log'), 'utf8').split('\n');
    const cfg = argv[argv.indexOf('--config') + 1]!;
    expect(cfg).toMatch(/secscan-scanner-osv_scanner-[^/]+\/osv-scanner\.toml$/);
    expect(cfg.includes(target)).toBe(false);
  });

  it('a report path outside the target, or exit 1 with nothing found, is FAILED', async () => {
    const outside = await run(repo(), osvShim({ exit: 1, report: REPORT.split('__ROOT__/').join('/elsewhere/') }));
    expect(outside.failedReason).toMatch(/outside the scan target/);
    const empty = await run(repo(), osvShim({ exit: 1, report: '{"results":[]}' }));
    expect(empty.failedReason).toMatch(/exited 1/);
    const none = await run(repo(), osvShim({ exit: 0 }));
    expect(none.failedReason).toMatch(/no output/);
  });
});

describe('osv-scanner not installed (§D2)', () => {
  // /usr/bin and /bin only: no osv-scanner there
  it('key left out (on by default): skipped with the install note, not FAILED', async () => {
    const prof = profile({ key: '' });
    expect(prof.scanners.osv_scanner).toEqual({ enabled: true, implicit: true });
    const res = await realExecutor(repo(), { PATH: '/usr/bin:/bin' }).run('osv_scanner', prof);
    expect(res.failedReason).toBeUndefined();
    expect(res).toMatchObject({ ok: false, skippedReason: OSV_NOT_INSTALLED_NOTE });
    expect(OSV_NOT_INSTALLED_NOTE).toMatch(/^osv-scanner is not installed; install it or set osv_scanner\.enabled/);
  });

  it('enabled: true written in the profile: FAILED (cannot run osv-scanner)', async () => {
    const res = await realExecutor(repo(), { PATH: '/usr/bin:/bin' }).run('osv_scanner', profile());
    expect(res.ok).toBe(false);
    expect(res.failedReason).toMatch(/cannot run osv-scanner/);
  });
});

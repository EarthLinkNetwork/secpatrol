// tier: A — osv-scanner adapter (docs/review/2026-12-09-supply-chain-guard-scope.md §B5).
// The fixture is the real `osv-scanner scan source --format json` output of v2.7.1 (offline DBs) over a
// lockfile pair holding two malicious npm packages (each also with GHSA advisories) and one malicious PyPI
// package; only the paths were rewritten to /work/clone-a.
import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { OSV_FIX, parse } from '../../src/adapters/osv-scanner.js';
import { relativizeOsvReport, relativeToTarget, extractionErrorFile } from '../../src/core/osv-run.js';
import { computeFingerprint } from '../../src/core/fingerprint.js';

const here = dirname(fileURLToPath(import.meta.url));
const RAW = readFileSync(join(here, '..', 'fixtures', 'osv-scanner', 'scan-source.json'), 'utf8');
const ROOT = '/work/clone-a';

/** The fixture as osv-scanner would print it for a clone at `root`. */
const at = (root: string) => RAW.split(`${ROOT}/`).join(`${root}/`);

describe('osv-scanner adapter', () => {
  const findings = parse(relativizeOsvReport(RAW, ROOT, 1));

  it('the fixture carries GHSA advisories too, but only the MAL- ids become findings', () => {
    expect(RAW).toContain('GHSA-9x64-5r7x-2q53');
    expect(findings.map((f) => f.ruleId).sort()).toEqual(['MAL-2024-11183', 'MAL-2025-20690', 'MAL-2026-15859']);
    expect(findings.every((f) => f.scanner === 'osv-scanner' && f.severity === 'critical')).toBe(true);
  });

  it('path is the lockfile relative to the target; stableId is <MAL id>:<ecosystem>/<name>@<version>', () => {
    const flat = findings.find((f) => f.ruleId === 'MAL-2025-20690')!;
    expect(flat.location).toEqual({ path: 'package-lock.json' });
    expect(flat.package).toEqual({ name: 'flatmap-stream', version: '0.1.1', vulnId: 'MAL-2025-20690' });
    expect(flat.fingerprint).toBe(
      computeFingerprint({ scanner: 'osv-scanner', ruleId: 'MAL-2025-20690', path: 'package-lock.json', stableId: 'MAL-2025-20690:npm/flatmap-stream@0.1.1' }),
    );
    const py = findings.find((f) => f.ruleId === 'MAL-2026-15859')!;
    expect(py.location.path).toBe('requirements.txt');
    expect(py.fingerprint).toBe(
      computeFingerprint({ scanner: 'osv-scanner', ruleId: 'MAL-2026-15859', path: 'requirements.txt', stableId: 'MAL-2026-15859:PyPI/0requests@0.0.1' }),
    );
  });

  it('the message names the package, the advisory summary and what to do', () => {
    const flat = findings.find((f) => f.ruleId === 'MAL-2025-20690')!;
    expect(flat.message).toContain('flatmap-stream@0.1.1 (npm)');
    expect(flat.message).toContain('Malicious code in flatmap-stream (npm)');
    expect(flat.message).toContain(OSV_FIX);
    expect(OSV_FIX).toMatch(/safe version or remove the dependency/);
    expect(OSV_FIX).toMatch(/rotate the secrets/);
  });

  it('a clone in another directory (also behind a symlinked tmp) gives the same fingerprints', () => {
    for (const root of ['/tmp/secscan-clone-xyz', '/private/var/folders/ab/T/secscan-clone-123']) {
      const again = parse(relativizeOsvReport(at(root), root, 1));
      expect(again.map((f) => f.fingerprint).sort()).toEqual(findings.map((f) => f.fingerprint).sort());
    }
  });

  it('an absolute or ../ path reaching the adapter is refused (a run must relativize first)', () => {
    expect(() => parse(RAW)).toThrow(/not relative to the scan target/);
    const up = JSON.stringify({ results: [{ source: { path: '../x/package-lock.json' }, packages: [] }] });
    expect(() => parse(up)).toThrow(/not relative/);
    expect(() => parse('{}')).toThrow(/no results array/);
  });
});

describe('relativizeOsvReport (the run side of §B5)', () => {
  it('a path outside the scan target fails the run', () => {
    expect(() => relativizeOsvReport(at('/elsewhere'), ROOT, 1)).toThrow(/outside the scan target/);
    expect(() => relativizeOsvReport(at('/work/clone-ab'), ROOT, 1)).toThrow(/outside the scan target/);
  });

  it('exit 1 with nothing found, a report without results, or non-JSON fails', () => {
    expect(() => relativizeOsvReport('{"results":[]}', ROOT, 1)).toThrow(/exited 1/);
    expect(relativizeOsvReport('{"results":[]}', ROOT, 0)).toBe('{"results":[]}');
    expect(() => relativizeOsvReport('{}', ROOT, 0)).toThrow(/no results array/);
    expect(() => relativizeOsvReport('not json', ROOT, 0)).toThrow(/not JSON/);
  });

  it('relativeToTarget and extractionErrorFile', () => {
    expect(relativeToTarget('/work/clone-a/sub/yarn.lock', ROOT)).toBe('sub/yarn.lock');
    expect(relativeToTarget('/work/clone-a', ROOT)).toBeNull();
    expect(relativeToTarget('/work/clone-a/../x', ROOT)).toBeNull();
    expect(
      extractionErrorFile(
        "Error during extraction: (extracting as javascript/packagelockjson) work/clone-a/bad/package-lock.json: could not extract: invalid character 'n' looking for beginning of object key string",
      ),
    ).toBe('/work/clone-a/bad/package-lock.json');
    expect(
      extractionErrorFile(
        'Error during extraction: (extracting as vulnmatch/osvlocal) could not load db for PyPI ecosystem: unable to fetch OSV database: no offline version of the OSV database is available',
      ),
    ).toBeNull();
  });
});

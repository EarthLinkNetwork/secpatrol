// tier: A — osv-scanner is pinned by version and sha256, the same in every file that installs it
// (docs/review/2026-12-09-supply-chain-guard-scope.md §B1; ADR-0002), like gitleaks/trivy in admin-ci.test.ts.
import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parse } from 'yaml';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
const read = (...p: string[]) => readFileSync(join(root, ...p), 'utf8');

const VERSION = '2.7.1';
const SHA256 = 'fb7dab19a8bd9bbe5c3189f09d4b7ee1820c9553a23bac202648a56efd2f6ee8';

interface Step {
  name?: string;
  run?: string;
  env?: Record<string, string>;
}

describe('osv-scanner pin (§B1)', () => {
  it('the image downloads the pinned release and verifies it against checksums.txt', () => {
    const dockerfile = read('docker', 'Dockerfile');
    expect(dockerfile).toMatch(new RegExp(`^ARG OSV_SCANNER_VERSION=${VERSION.replace(/\./g, '\\.')}$`, 'm'));
    expect(dockerfile).toContain('https://github.com/google/osv-scanner/releases/download/v${OSV_SCANNER_VERSION}/osv-scanner_linux_amd64');
    expect(dockerfile).toContain('mv osv-scanner_linux_amd64 /out/bin/osv-scanner');
    // the download is in the same RUN as `sha256sum -c checksums.txt`, before the move
    const run = dockerfile.slice(dockerfile.indexOf('osv-scanner_linux_amd64'));
    expect(run.indexOf('sha256sum -c checksums.txt')).toBeLessThan(run.indexOf('mv osv-scanner_linux_amd64'));
    const sums = read('docker', 'checksums.txt').split('\n').filter((l) => /osv-scanner/.test(l));
    expect(sums).toEqual([`${SHA256}  osv-scanner_linux_amd64`]);
  });

  it('the scan action (install-scanners) installs the same version and sha256, checked before install', () => {
    const action = parse(read('.github', 'actions', 'scan', 'action.yml')) as { runs: { steps: Step[] } };
    const step = action.runs.steps.find((s) => s.env?.OSV_SCANNER_VERSION !== undefined);
    expect(step).toBeDefined();
    expect(step!.env!.OSV_SCANNER_VERSION).toBe(VERSION);
    expect(step!.env!.OSV_SCANNER_SHA256).toBe(SHA256);
    // the same step pins gitleaks and trivy to the image's versions
    const dockerfile = read('docker', 'Dockerfile');
    expect(dockerfile).toContain(`ARG GITLEAKS_VERSION=${step!.env!.GITLEAKS_VERSION}`);
    expect(dockerfile).toContain(`ARG TRIVY_VERSION=${step!.env!.TRIVY_VERSION}`);
    const run = step!.run ?? '';
    const check = run.indexOf('echo "${OSV_SCANNER_SHA256}  osv-scanner" | sha256sum -c -');
    expect(check).toBeGreaterThan(run.indexOf('osv-scanner_linux_amd64'));
    expect(run.search(/install -m 0755 [^\n]*osv-scanner/)).toBeGreaterThan(check);
  });

  it('action-ci checks the installed osv-scanner comes from the action install', () => {
    expect(read('.github', 'workflows', 'action-ci.yml')).toContain("command -v osv-scanner | grep -q 'scanners-bin'");
  });
});

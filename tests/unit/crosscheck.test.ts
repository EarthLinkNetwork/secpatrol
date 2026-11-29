// tier: A — dependency-advisory counts from npm/pnpm/yarn audit are
// cross-checked against trivy_fs lockfile findings, so an audit false negative
// (e.g. an audit command that does not match the lockfile) is surfaced. Values are made up.
import { describe, it, expect } from 'vitest';
import { buildFinding, type Finding } from '../../src/core/finding.js';
import { auditCrossCheckNotes } from '../../src/core/crosscheck.js';

function auditFinding(pkg: string, vulnId: string): Finding {
  return buildFinding({
    scanner: 'npm-audit',
    ruleId: vulnId,
    title: `${pkg} advisory`,
    severity: 'high',
    message: `${pkg}: ${vulnId}`,
    fpPath: 'package.json',
    stableId: `${pkg}@${vulnId}`,
    location: { path: 'package.json' },
    package: { name: pkg, version: '<1.0.0', vulnId },
    raw: {},
  });
}

function trivyFinding(target: string, pkg: string, cve: string): Finding {
  return buildFinding({
    scanner: 'trivy-fs',
    ruleId: cve,
    title: `${pkg}: ${cve}`,
    severity: 'high',
    message: `${pkg} — ${cve}`,
    fpPath: target,
    stableId: `${pkg}@${cve}`,
    location: { path: target },
    package: { name: pkg, version: '1.0.0', vulnId: cve },
    raw: {},
  });
}

describe('auditCrossCheckNotes', () => {
  it('emits a count comparison when both npm_audit and trivy_fs ran', () => {
    const findings = [
      auditFinding('lodash', 'GHSA-p6mc-m468-83gw'),
      trivyFinding('pnpm-lock.yaml', 'lodash', 'CVE-2020-8203'),
      trivyFinding('packages/example/pnpm-lock.yaml', 'example-pkg', 'CVE-2099-0001'),
    ];
    const notes = auditCrossCheckNotes(findings, ['npm_audit', 'trivy_fs']);
    expect(notes).toHaveLength(1);
    expect(notes[0]).toContain('npm-audit=1');
    expect(notes[0]).toContain('trivy-fs(lockfiles)=2');
  });

  it('warns about a likely false negative when audit=0 but trivy found lockfile vulns', () => {
    const findings = [trivyFinding('pnpm-lock.yaml', 'lodash', 'CVE-2020-8203')];
    const notes = auditCrossCheckNotes(findings, ['npm_audit', 'trivy_fs']);
    expect(notes.length).toBeGreaterThanOrEqual(2);
    expect(notes.join('\n')).toMatch(/false negative|偽陰性/);
  });

  it('counts only Node lockfile targets on the trivy side (OS packages are not comparable)', () => {
    const findings = [
      auditFinding('lodash', 'GHSA-p6mc-m468-83gw'),
      trivyFinding('usr/lib/apk/db/installed', 'openssl', 'CVE-2024-0001'),
    ];
    const notes = auditCrossCheckNotes(findings, ['npm_audit', 'trivy_fs']);
    expect(notes[0]).toContain('trivy-fs(lockfiles)=0');
  });

  it('stays silent unless both scanners actually ran this run', () => {
    const findings = [auditFinding('lodash', 'GHSA-p6mc-m468-83gw')];
    expect(auditCrossCheckNotes(findings, ['npm_audit'])).toEqual([]);
    expect(auditCrossCheckNotes(findings, ['trivy_fs'])).toEqual([]);
    expect(auditCrossCheckNotes([], [])).toEqual([]);
  });
});

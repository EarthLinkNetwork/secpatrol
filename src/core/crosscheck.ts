// Audit-vs-Trivy cross-check. npm/pnpm/yarn audit can silently fail or under-report (for
// example `npm audit` fails with ENOLOCK on a pnpm workspace, and a disabled scanner is a pure
// false negative). trivy fs scans the same
// Node lockfiles independently, so when both scanners ran we compare counts and flag
// audit=0 while trivy>0 as a likely false negative instead of trusting the zero.
import type { Finding } from './finding.js';

const NODE_LOCKFILE = /(^|\/)(package-lock\.json|pnpm-lock\.yaml|yarn\.lock)$/;

/**
 * Returns human-readable notes comparing the npm-audit finding count with trivy-fs
 * findings located in Node lockfiles. Empty unless BOTH scanners ran this run — with
 * only one side there is nothing to cross-check.
 */
export function auditCrossCheckNotes(findings: Finding[], scannersRun: string[]): string[] {
  if (!scannersRun.includes('npm_audit') || !scannersRun.includes('trivy_fs')) return [];

  const auditCount = findings.filter((f) => f.scanner === 'npm-audit').length;
  const trivyLockCount = findings.filter(
    (f) => f.scanner === 'trivy-fs' && NODE_LOCKFILE.test(f.location?.path ?? ''),
  ).length;

  const notes = [
    `Dependency-advisory cross-check: npm-audit=${auditCount}, trivy-fs(lockfiles)=${trivyLockCount}. ` +
      `依存脆弱性クロスチェック: npm-audit=${auditCount} 件 / trivy-fs(lockfile)=${trivyLockCount} 件。`,
  ];
  if (auditCount === 0 && trivyLockCount > 0) {
    notes.push(
      '⚠️ Likely false negative: the package-manager audit reported 0 advisories while trivy found ' +
        'vulnerabilities in Node lockfiles. Verify the audit command matches the lockfile ' +
        '(pnpm workspace → `pnpm audit`). ' +
        '⚠️ 偽陰性の疑い: audit が 0 件なのに trivy は lockfile に脆弱性を検出しています。' +
        'lockfile に合った audit コマンドが選ばれているか確認してください。',
    );
  }
  return notes;
}

// osv-scanner adapter (docs/review/2026-12-09-supply-chain-guard-scope.md §B5). Reads the JSON of
// `osv-scanner scan source --format json` after core/osv-run.ts relativizeOsvReport made every
// `results[].source.path` relative to the scan target. Only known malicious packages (`MAL-` ids) become
// findings; GHSA / CVE advisories are left to trivy_fs and npm_audit. stableId is
// `<MAL id>:<ecosystem>/<name>@<version>` and the fingerprint path is the lockfile's relative path, so
// the fingerprint is the same wherever the repo was cloned.
import { buildFinding, type Finding } from '../core/finding.js';

interface OsvVuln {
  id?: unknown;
  summary?: unknown;
}

interface OsvPackage {
  package?: { name?: unknown; version?: unknown; ecosystem?: unknown };
  vulnerabilities?: OsvVuln[];
}

interface OsvResult {
  source?: { path?: unknown };
  packages?: OsvPackage[];
}

export const OSV_FIX =
  'Replace it with a safe version or remove the dependency, and rotate the secrets of every environment where it was installed (CI runners, developer machines, servers).';

function str(v: unknown): string {
  return typeof v === 'string' ? v : '';
}

/** A lockfile path relative to the scan target: not absolute, no `..` segment. */
function relativePath(p: unknown): string {
  if (typeof p !== 'string' || p === '') throw new Error('osv-scanner result has no source path');
  if (p.startsWith('/') || p.split('/').includes('..')) {
    throw new Error(`osv-scanner source path is not relative to the scan target: ${p.slice(0, 200)}`);
  }
  return p;
}

export function parse(raw: string): Finding[] {
  const data = JSON.parse(raw) as { results?: unknown };
  if (data === null || typeof data !== 'object' || !Array.isArray(data.results)) {
    throw new Error('osv-scanner output has no results array');
  }
  const findings: Finding[] = [];
  for (const r of data.results as OsvResult[]) {
    const path = relativePath(r?.source?.path);
    for (const pkg of r.packages ?? []) {
      const name = str(pkg?.package?.name);
      const version = str(pkg?.package?.version);
      const ecosystem = str(pkg?.package?.ecosystem);
      for (const v of pkg?.vulnerabilities ?? []) {
        const id = str(v?.id);
        if (!id.startsWith('MAL-')) continue;
        if (name === '') throw new Error(`osv-scanner reported ${id} for a package without a name`);
        const summary = str(v.summary).trim();
        const what = `${name}@${version} (${ecosystem})`;
        findings.push(
          buildFinding({
            scanner: 'osv-scanner',
            ruleId: id,
            title: `Known malicious package: ${what}`,
            severity: 'critical',
            message: `${what} in ${path} is a known malicious package (${id})${summary ? `: ${summary}` : ''}. ${OSV_FIX}`,
            fpPath: path,
            stableId: `${id}:${ecosystem}/${name}@${version}`,
            location: { path },
            package: { name, version, vulnId: id },
            raw: { id, summary, package: { name, version, ecosystem }, path },
          }),
        );
      }
    }
  }
  return findings;
}

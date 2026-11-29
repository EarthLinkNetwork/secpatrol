// Trivy filesystem (SCA) adapter. ADR-0004 rule (b): CVE as vulnId, lockfile as path.
import { buildFinding, normalizeSeverity, type Finding } from '../core/finding.js';

interface TrivyVuln {
  VulnerabilityID: string;
  PkgName: string;
  InstalledVersion?: string;
  Severity?: string;
  Title?: string;
}

interface TrivyResult {
  Target: string;
  Vulnerabilities?: TrivyVuln[];
}

interface TrivyReport {
  Results?: TrivyResult[];
}

export function parse(raw: string): Finding[] {
  const report = JSON.parse(raw) as TrivyReport;
  const findings: Finding[] = [];
  for (const result of report.Results ?? []) {
    for (const v of result.Vulnerabilities ?? []) {
      findings.push(
        buildFinding({
          scanner: 'trivy-fs',
          ruleId: v.VulnerabilityID,
          title: v.Title?.trim() || `${v.PkgName}: ${v.VulnerabilityID}`,
          severity: normalizeSeverity(v.Severity, 'info'),
          message: v.Title?.trim() || `${v.PkgName} ${v.InstalledVersion ?? ''} — ${v.VulnerabilityID}`,
          fpPath: result.Target,
          stableId: `${v.PkgName}@${v.VulnerabilityID}`,
          location: { path: result.Target },
          package: { name: v.PkgName, version: v.InstalledVersion ?? '', vulnId: v.VulnerabilityID },
          raw: v,
        }),
      );
    }
  }
  return findings;
}

// Trivy config (IaC misconfiguration) adapter. ID as ruleId; skip Results without misconfigs.
import { buildFinding, normalizeSeverity, type Finding } from '../core/finding.js';

interface TrivyMisconfig {
  ID: string;
  Title?: string;
  Severity?: string;
  // Runtime JSON also carries CauseMetadata.Code.Lines[].Content — the raw source of the
  // failing resource, which for a hardcoded-credential misconfig IS the plaintext secret
  // (e.g. `password = "SuperSecret123!"`). The field is intentionally NOT declared here and
  // never copied into the stored raw (see rawSafe below). ADR-0006.
  CauseMetadata?: { Resource?: string; StartLine?: number };
}

interface TrivyConfigResult {
  Target: string;
  Misconfigurations?: TrivyMisconfig[];
}

interface TrivyConfigReport {
  Results?: TrivyConfigResult[];
}

export function parse(raw: string): Finding[] {
  const report = JSON.parse(raw) as TrivyConfigReport;
  const findings: Finding[] = [];
  for (const result of report.Results ?? []) {
    for (const m of result.Misconfigurations ?? []) {
      const resource = m.CauseMetadata?.Resource ?? '';
      const line = m.CauseMetadata?.StartLine;
      // ADR-0006: trivy's config report embeds the failing resource's raw source in
      // CauseMetadata.Code.Lines[].Content, which for a hardcoded-credential misconfig is the
      // plaintext secret. Allowlist only known-safe identifying fields into the stored raw —
      // never store the parsed misconfig object `m`, so Code (and any future source-bearing
      // field) can never leak into an artifact. Mirrors semgrep.ts / checkov.ts.
      const rawSafe = {
        ID: m.ID,
        Title: m.Title,
        Severity: m.Severity,
        CauseMetadata: { Resource: m.CauseMetadata?.Resource, StartLine: m.CauseMetadata?.StartLine },
      };
      findings.push(
        buildFinding({
          scanner: 'trivy-config',
          ruleId: m.ID,
          title: m.Title?.trim() || m.ID,
          severity: normalizeSeverity(m.Severity, 'info'),
          message: m.Title?.trim() || m.ID,
          fpPath: result.Target,
          stableId: `${m.ID}:${resource}`,
          location: { path: result.Target, line: typeof line === 'number' ? line : undefined },
          raw: rawSafe,
        }),
      );
    }
  }
  return findings;
}

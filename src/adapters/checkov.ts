// Checkov (IaC) adapter. results.failed_checks[]; CE emits severity: null → default medium.
import { buildFinding, normalizeSeverity, type Finding } from '../core/finding.js';
import { stripLeadingSlash } from './util.js';

interface CheckovCheck {
  check_id: string;
  check_name?: string;
  severity?: string | null;
  file_path: string;
  file_line_range?: number[];
  resource?: string;
  /** Raw source snippet of the failing resource — may contain plaintext secrets (ADR-0006). */
  code_block?: unknown;
}

interface CheckovReport {
  results?: { failed_checks?: CheckovCheck[] };
}

export function parse(raw: string): Finding[] {
  const report = JSON.parse(raw) as CheckovReport;
  const checks = report.results?.failed_checks ?? [];
  return checks.map((c) => {
    const path = stripLeadingSlash(c.file_path);
    const line = c.file_line_range?.[0];
    const resource = c.resource ?? '';
    // ADR-0006: checkov output carries raw source/config of the failing resource in several
    // places (code_block, check_result.evaluated_conf, fixed_definition, ...), any of which
    // can contain plaintext secrets. Allowlist only known-safe identifying fields into the
    // stored raw — never spread the check object.
    const rawSafe = {
      check_id: c.check_id,
      check_name: c.check_name,
      severity: c.severity,
      file_path: c.file_path,
      file_line_range: c.file_line_range,
      resource: c.resource,
    };
    return buildFinding({
      scanner: 'checkov',
      ruleId: c.check_id,
      title: c.check_name?.trim() || c.check_id,
      severity: normalizeSeverity(c.severity ?? undefined, 'medium'),
      message: c.check_name?.trim() || c.check_id,
      fpPath: path,
      stableId: `${c.check_id}:${resource}`,
      location: { path, line: typeof line === 'number' ? line : undefined },
      raw: rawSafe,
    });
  });
}

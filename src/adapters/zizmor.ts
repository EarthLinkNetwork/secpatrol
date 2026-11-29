// Zizmor (GitHub Actions workflow audit) adapter. ident as ruleId; location from first symbolic key.
import { buildFinding, normalizeSeverity, type Finding } from '../core/finding.js';

interface ZizmorLocation {
  symbolic?: {
    key?: { Local?: { verbatim_path?: string } };
  };
  concrete?: {
    location?: { start_point?: { row?: number } };
  };
}

interface ZizmorFinding {
  ident: string;
  desc?: string;
  determinations?: { severity?: string };
  locations?: ZizmorLocation[];
}

export function parse(raw: string): Finding[] {
  const findings = JSON.parse(raw) as ZizmorFinding[];
  return findings.map((f) => {
    const loc = f.locations?.[0];
    const path = loc?.symbolic?.key?.Local?.verbatim_path ?? '';
    const row = loc?.concrete?.location?.start_point?.row;
    const line = typeof row === 'number' ? row : undefined;
    return buildFinding({
      scanner: 'zizmor',
      ruleId: f.ident,
      title: f.desc?.trim() || f.ident,
      severity: normalizeSeverity(f.determinations?.severity, 'info'),
      message: f.desc?.trim() || f.ident,
      fpPath: path,
      stableId: `${f.ident}:${path}:${line ?? ''}`,
      location: { path, line },
      raw: f,
    });
  });
}

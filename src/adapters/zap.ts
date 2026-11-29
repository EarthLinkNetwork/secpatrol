// OWASP ZAP baseline (DAST) adapter. One finding per alert instance; riskcode→severity.
import { buildFinding, type Finding, type Severity } from '../core/finding.js';
import { normalizeUrlForKey } from '../core/fingerprint.js';

interface ZapInstance {
  uri?: string;
  method?: string;
  evidence?: string;
}

interface ZapAlert {
  pluginid: string;
  alert?: string;
  name?: string;
  riskcode?: string;
  desc?: string;
  instances?: ZapInstance[];
}

interface ZapReport {
  site?: { alerts?: ZapAlert[] }[];
}

// ZAP riskcode is a numeric string: 3=High, 2=Medium, 1=Low, 0=Informational.
function riskToSeverity(riskcode?: string): Severity {
  switch (riskcode) {
    case '3':
      return 'high';
    case '2':
      return 'medium';
    case '1':
      return 'low';
    default:
      return 'info';
  }
}

export function parse(raw: string): Finding[] {
  const report = JSON.parse(raw) as ZapReport;
  const findings: Finding[] = [];
  for (const site of report.site ?? []) {
    for (const alert of site.alerts ?? []) {
      const title = alert.alert?.trim() || alert.name?.trim() || alert.pluginid;
      const severity = riskToSeverity(alert.riskcode);
      for (const inst of alert.instances ?? []) {
        const uri = inst.uri ?? '';
        const fpPath = uri ? normalizeUrlForKey(uri) : alert.pluginid;
        findings.push(
          buildFinding({
            scanner: 'zap',
            ruleId: alert.pluginid,
            title,
            severity,
            message: alert.desc?.trim() || title,
            fpPath,
            stableId: alert.pluginid,
            location: { url: uri },
            externallyReachable: true,
            raw: { ...alert, instances: undefined, instance: inst },
          }),
        );
      }
    }
  }
  return findings;
}

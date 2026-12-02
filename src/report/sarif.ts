// SARIF 2.1.0 report (SDD §7). partialFingerprints carry the ADR-0004 fingerprint so
// GitHub code-scanning (and other SARIF consumers) can track findings across runs.
import type { Finding, Severity } from '../core/finding.js';
import { isOpenHole } from '../core/diff.js';
import { type ReportInput, sortForReport } from './model.js';

const SARIF_VERSION = '2.1.0';
const SCHEMA =
  'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json';

type SarifLevel = 'error' | 'warning' | 'note';

function levelFor(sev: Severity): SarifLevel {
  switch (sev) {
    case 'critical':
    case 'high':
      return 'error';
    case 'medium':
      return 'warning';
    default:
      return 'note';
  }
}

function physicalLocation(f: Finding): Record<string, unknown> | undefined {
  if (f.location.path) {
    const region = f.location.line ? { region: { startLine: f.location.line } } : {};
    return { artifactLocation: { uri: f.location.path }, ...region };
  }
  if (f.location.url) {
    return { artifactLocation: { uri: f.location.url } };
  }
  return undefined;
}

export function renderSarif(input: ReportInput): string {
  const findings = sortForReport(input.findings).filter((f) => isOpenHole(f.diffState));

  // One rule object per distinct ruleId, in first-seen order.
  const ruleIndex = new Map<string, number>();
  const rules: Record<string, unknown>[] = [];
  for (const f of findings) {
    if (!ruleIndex.has(f.ruleId)) {
      ruleIndex.set(f.ruleId, rules.length);
      rules.push({
        id: f.ruleId,
        name: f.ruleId,
        shortDescription: { text: f.title },
        properties: { scanner: f.scanner },
      });
    }
  }

  const results = findings.map((f) => {
    const phys = physicalLocation(f);
    return {
      ruleId: f.ruleId,
      ruleIndex: ruleIndex.get(f.ruleId),
      level: levelFor(f.severity),
      message: { text: f.message },
      ...(phys ? { locations: [{ physicalLocation: phys }] } : {}),
      partialFingerprints: { 'secscanFingerprint/v1': f.fingerprint },
      properties: {
        scanner: f.scanner,
        severity: f.severity,
        priority: f.priority,
        diffState: f.diffState ?? null,
      },
    };
  });

  const sarif = {
    $schema: SCHEMA,
    version: SARIF_VERSION,
    runs: [
      {
        tool: {
          driver: {
            name: 'secscan',
            informationUri: 'https://github.com/EarthLinkNetwork/secpatrol',
            rules,
          },
        },
        results,
        properties: {
          profile: input.profile,
          generatedAt: input.generatedAt,
          scannersRun: input.scannersRun,
          scannersSkipped: input.scannersSkipped,
          // Scanners that errored this run; their area was not inspected and the prior baseline
          // was carried forward. Surfaced so SARIF consumers never read a carried-forward area
          // as a clean "0 findings" result.
          scannersFailed: input.scannersFailed,
        },
      },
    ],
  };
  return JSON.stringify(sarif, null, 2) + '\n';
}

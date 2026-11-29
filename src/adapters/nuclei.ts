// Nuclei JSONL (DAST) adapter. One finding per line; matched-at as url; externallyReachable.
import { buildFinding, normalizeSeverity, type Finding } from '../core/finding.js';
import { normalizeUrlForKey } from '../core/fingerprint.js';

interface NucleiLine {
  'template-id': string;
  info?: { name?: string; severity?: string; description?: string };
  host?: string;
  'matched-at'?: string;
  url?: string;
}

export function parse(raw: string): Finding[] {
  const findings: Finding[] = [];
  for (const line of raw.split('\n')) {
    const trimmed = line.trim();
    if (trimmed === '') continue;
    const r = JSON.parse(trimmed) as NucleiLine;
    const templateId = r['template-id'];
    const matchedAt = r['matched-at'] ?? r.url ?? r.host ?? '';
    const fpPath = matchedAt ? normalizeUrlForKey(matchedAt) : templateId;
    findings.push(
      buildFinding({
        scanner: 'nuclei',
        ruleId: templateId,
        title: r.info?.name?.trim() || templateId,
        severity: normalizeSeverity(r.info?.severity, 'info'),
        message: r.info?.description?.trim() || r.info?.name?.trim() || templateId,
        fpPath,
        stableId: templateId,
        location: { url: matchedAt },
        externallyReachable: true,
        raw: r,
      }),
    );
  }
  return findings;
}

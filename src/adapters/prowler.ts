// Prowler AWS CSPM adapter (per-scope partial-failure handling). Input is the `-M json-ocsf` report
// file: a JSON array of OCSF Detection Finding objects. Only `status_code === 'FAIL'` items
// become findings — PASS/MANUAL are "check ran and is fine" signals, not findings. One finding
// is emitted PER RESOURCE so that fixing one of two offending resources resolves exactly one
// fingerprint (ADR-0004: stableId = check:region:resource-uid, line-independent).
//
// ADR-0006: `resources[].data` is Prowler's full resource dump (bucket policies, SG rule sets,
// credential report rows) and must never leave the runner. `raw` is therefore a hand-picked
// sanitized subset, never the OCSF item itself.
import { buildFinding, normalizeSeverity, type Finding } from '../core/finding.js';

interface OcsfResource {
  uid?: string;
  type?: string;
  region?: string;
  group?: { name?: string };
}

export interface OcsfItem {
  metadata?: { event_code?: string };
  cloud?: { region?: string };
  severity?: string;
  status_code?: string;
  status_detail?: string;
  finding_info?: { uid?: string; title?: string; desc?: string };
  resources?: OcsfResource[];
}

/** Parse the raw OCSF report into items; throws on non-array bodies (pipeline treats as FAILED). */
export function parseOcsfItems(raw: string): OcsfItem[] {
  const doc: unknown = JSON.parse(raw);
  if (!Array.isArray(doc)) throw new Error('prowler OCSF report is not a JSON array');
  return doc as OcsfItem[];
}

/**
 * AWS service a check belongs to. OCSF has no dedicated service field; Prowler puts it in
 * `resources[].group.name`, with the `event_code` prefix (`s3_...` -> `s3`) as fallback for
 * account-level checks whose resource carries no group (e.g. iam root checks).
 */
export function serviceOf(item: OcsfItem): string {
  for (const r of item.resources ?? []) {
    const g = r.group?.name;
    if (g) return g;
  }
  const prefix = (item.metadata?.event_code ?? '').split('_')[0];
  return prefix !== undefined && prefix.length > 0 ? prefix : 'unknown';
}

/** Partial-scan carry-forward unit: `<service>:<region>`. */
export function scopeOf(item: OcsfItem): string {
  return `${serviceOf(item)}:${item.cloud?.region ?? 'unknown'}`;
}

/** Distinct checks that produced any result (PASS or FAIL) — the partial-scan check-count safety net. */
export function executedCheckCount(items: OcsfItem[]): number {
  const codes = new Set<string>();
  for (const item of items) {
    const code = item.metadata?.event_code;
    if (code) codes.add(code);
  }
  return codes.size;
}

export function parse(raw: string): Finding[] {
  const items = parseOcsfItems(raw);
  const findings: Finding[] = [];
  for (const item of items) {
    if (item.status_code !== 'FAIL') continue;
    const checkId = item.metadata?.event_code ?? 'unknown';
    const region = item.cloud?.region ?? 'unknown';
    const scope = scopeOf(item);
    const resources: OcsfResource[] =
      item.resources !== undefined && item.resources.length > 0
        ? item.resources
        : [{ uid: item.finding_info?.uid ?? checkId }];
    for (const res of resources) {
      const uid = res.uid ?? item.finding_info?.uid ?? checkId;
      findings.push(
        buildFinding({
          scanner: 'prowler',
          ruleId: checkId,
          title: item.finding_info?.title ?? checkId,
          severity: normalizeSeverity(item.severity),
          message: item.status_detail ?? item.finding_info?.desc ?? '',
          fpPath: uid,
          stableId: `${checkId}:${region}:${uid}`,
          location: { path: uid },
          scope,
          raw: {
            checkId,
            severity: item.severity ?? null,
            region,
            resourceUid: uid,
            resourceType: res.type ?? null,
            statusDetail: item.status_detail ?? null,
          },
        }),
      );
    }
  }
  return findings;
}

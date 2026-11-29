// npm/pnpm/yarn audit --json adapter. One finding per advisory, ADR-0004 rule (b).
// Three wire formats share one normalization (pnpm workspaces make `npm audit` ENOLOCK,
// so the pipeline may run pnpm/yarn instead):
//   - npm v7+:        { vulnerabilities: { <pkg>: { via: [advisory|string] } } }
//   - pnpm / npm v6:  { advisories: { <id>: { module_name, severity, url, ... } } }
//   - yarn classic:   ndjson lines { type: "auditAdvisory", data: { advisory: {...} } }
// All paths derive vulnId from the GHSA id so stableId (`pkg@GHSA-…`) and fingerprints
// stay identical across package managers — baselines survive an npm→pnpm migration.
import { buildFinding, normalizeSeverity, type Finding } from '../core/finding.js';
import { lastUrlSegment } from './util.js';

interface NpmVia {
  source?: number;
  name?: string;
  title?: string;
  url?: string;
  severity?: string;
  range?: string;
}

interface NpmVuln {
  name?: string;
  range?: string;
  via?: (NpmVia | string)[];
}

interface V6Advisory {
  id?: number;
  title?: string;
  url?: string;
  severity?: string;
  module_name?: string;
  vulnerable_versions?: string;
  github_advisory_id?: string;
}

interface NpmAuditError {
  code?: string;
  summary?: string;
  detail?: string;
}

interface NpmAuditReport {
  vulnerabilities?: Record<string, NpmVuln>;
  advisories?: Record<string, V6Advisory>;
  // npm/pnpm emit `{"error":{"code":"ENOLOCK",...}}` (parseable JSON, exit code
  // inside okExit's accepted set) when audit cannot run — no lockfile, registry unreachable, etc.
  // Treated as a failed run below, not as "zero advisories", so the baseline is kept.
  error?: NpmAuditError;
}

function advisoryFinding(adv: V6Advisory): Finding {
  const vulnId =
    adv.github_advisory_id ??
    (adv.url ? lastUrlSegment(adv.url) : undefined) ??
    (adv.id != null ? String(adv.id) : 'unknown');
  const pkgName = adv.module_name ?? 'unknown';
  return buildFinding({
    scanner: 'npm-audit',
    ruleId: vulnId,
    title: adv.title ?? `${pkgName} advisory`,
    severity: normalizeSeverity(adv.severity, 'medium'),
    message: adv.title ?? `${pkgName}: ${vulnId}`,
    fpPath: 'package.json',
    stableId: `${pkgName}@${vulnId}`,
    location: { path: 'package.json' },
    package: { name: pkgName, version: adv.vulnerable_versions ?? '', vulnId },
    raw: adv,
  });
}

/**
 * yarn classic emits ndjson: zero or more auditAdvisory lines plus a terminal auditSummary line
 * that a completed run ALWAYS prints. Skipping unrecognized lines alone cannot tell a clean run
 * from a crashed run or pure garbage (error lines, a truncated stream, an unrelated process's
 * stdout) — all would read as "zero advisories" and overwrite the baseline. So the terminal
 * auditSummary marker is required: without it the stream did not complete and parse() throws
 * (baseline kept).
 */
function parseYarnNdjson(raw: string): Finding[] {
  const findings: Finding[] = [];
  let sawSummary = false;
  let sawAnyJson = false;
  for (const line of raw.split('\n')) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    let obj: { type?: string; data?: { advisory?: V6Advisory } };
    try {
      obj = JSON.parse(trimmed) as typeof obj;
    } catch {
      continue;
    }
    sawAnyJson = true;
    if (obj.type === 'auditSummary') sawSummary = true;
    if (obj.type !== 'auditAdvisory' || !obj.data?.advisory) continue;
    findings.push(advisoryFinding(obj.data.advisory));
  }
  if (!sawSummary) {
    throw new Error(
      sawAnyJson
        ? 'npm/yarn audit output incomplete: no terminal auditSummary line (scan did not finish)'
        : 'npm/yarn audit output unrecognized: not JSON and no yarn ndjson records (broken run)',
    );
  }
  return findings;
}

export function parse(raw: string): Finding[] {
  let report: NpmAuditReport;
  try {
    report = JSON.parse(raw) as NpmAuditReport;
  } catch {
    // Not a single JSON document — a yarn-classic ndjson stream (validated for completion there).
    return parseYarnNdjson(raw);
  }
  // Audit could not run (ENOLOCK, registry failure, ...). Throwing here makes the
  // pipeline mark the scanner failed (baseline kept, exit 2) instead of reporting zero advisories.
  if (report.error) {
    const { code, summary } = report.error;
    throw new Error(`npm audit error${code ? ` [${code}]` : ''}${summary ? `: ${summary}` : ''}`);
  }
  // A completed npm/pnpm audit ALWAYS carries a `vulnerabilities` (npm v7+) or
  // `advisories` (pnpm / npm v6) map — even a clean scan emits the key with an empty object. A
  // parseable JSON document with neither key is not an audit report: `{}`, `null`, a progress
  // blob, or some other tool's JSON on stdout. Treat it as a broken run (throw → baseline kept)
  // rather than silently reporting zero advisories.
  const hasVulnMap = Object.prototype.hasOwnProperty.call(report ?? {}, 'vulnerabilities');
  const hasAdvisoryMap = Object.prototype.hasOwnProperty.call(report ?? {}, 'advisories');
  if (report == null || typeof report !== 'object' || (!hasVulnMap && !hasAdvisoryMap)) {
    throw new Error(
      'npm audit output unrecognized: no vulnerabilities/advisories map (not a completed audit report)',
    );
  }
  const findings: Finding[] = [];

  // pnpm and npm v6 report a flat advisories map.
  for (const adv of Object.values(report.advisories ?? {})) {
    findings.push(advisoryFinding(adv));
  }
  if (findings.length > 0 || report.advisories) return findings;

  const vulns = report.vulnerabilities ?? {};
  for (const entry of Object.values(vulns)) {
    for (const via of entry.via ?? []) {
      // String `via` entries are references to other vulnerable packages, not advisories.
      if (typeof via === 'string') continue;
      const url = via.url ?? '';
      const vulnId = url ? lastUrlSegment(url) : (via.title ?? 'unknown');
      const pkgName = via.name ?? entry.name ?? 'unknown';
      findings.push(
        buildFinding({
          scanner: 'npm-audit',
          ruleId: vulnId,
          title: via.title ?? `${pkgName} advisory`,
          severity: normalizeSeverity(via.severity, 'medium'),
          message: via.title ?? `${pkgName}: ${vulnId}`,
          fpPath: 'package.json',
          stableId: `${pkgName}@${vulnId}`,
          location: { path: 'package.json' },
          package: { name: pkgName, version: via.range ?? entry.range ?? '', vulnId },
          raw: via,
        }),
      );
    }
  }
  return findings;
}

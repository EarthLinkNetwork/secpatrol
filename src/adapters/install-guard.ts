// install_guard adapter (docs/review/2026-12-09-supply-chain-guard-scope.md §C5): the JSON written by
// core/install-guard.ts runInstallGuard → one Finding per job (a standalone composite: per file).
// stableId is `<path>:<job id>` (`<path>:composite`), never a line, so adding / reordering steps or
// moving lines keeps the fingerprint.
import { buildFinding, type Finding } from '../core/finding.js';
import { INSTALL_GUARD_FIX, INSTALL_GUARD_RULE, type InstallGuardHit } from '../core/install-guard.js';

function isHit(v: unknown): v is InstallGuardHit {
  if (v === null || typeof v !== 'object') return false;
  const h = v as Record<string, unknown>;
  const at = h.at as Record<string, unknown> | null | undefined;
  return (
    typeof h.path === 'string' &&
    h.path !== '' &&
    (h.job === null || typeof h.job === 'string') &&
    typeof h.line === 'number' &&
    typeof h.command === 'string' &&
    at !== null &&
    typeof at === 'object' &&
    typeof at.path === 'string' &&
    typeof at.line === 'number'
  );
}

export function parse(raw: string): Finding[] {
  const data = JSON.parse(raw) as { findings?: unknown };
  if (data === null || typeof data !== 'object' || !Array.isArray(data.findings)) {
    throw new Error('install_guard output has no findings array');
  }
  return data.findings.map((h) => {
    if (!isHit(h)) throw new Error('install_guard output has a malformed finding');
    const where = h.job === null ? `The composite action ${h.path}` : `Job "${h.job}" in ${h.path}`;
    const inside = h.at.path === h.path ? '' : ` (inside ${h.at.path}:${h.at.line})`;
    const approx = h.approximate === true ? ' (line is approximate)' : '';
    return buildFinding({
      scanner: 'install-guard',
      ruleId: INSTALL_GUARD_RULE,
      title: 'Dependency install without the safe-chain guard',
      severity: 'medium',
      message: `${where} installs dependencies without the safe-chain guard: \`${h.command}\`${inside}${approx}. ${INSTALL_GUARD_FIX}`,
      fpPath: h.path,
      stableId: `${h.path}:${h.job ?? 'composite'}`,
      location: { path: h.path, line: h.line },
      raw: h,
    });
  });
}

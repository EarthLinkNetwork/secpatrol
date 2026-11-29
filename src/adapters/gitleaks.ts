// Gitleaks JSON adapter. ADR-0006: secrets masked before storage. stableId is a sha256 of the
// secret VALUE (never the value itself): gitleaks's native Fingerprint embeds the attributed
// commit SHA and line number, which change with clone shape (full vs shallow vs worktree), so
// using it made fingerprints environment-dependent — the same leak got a new identity per clone
// form.
import { createHash } from 'node:crypto';
import { buildFinding, type Finding } from '../core/finding.js';
import { redactSecret, redactGitleaksRaw } from '../core/redact.js';

interface GitleaksLeak {
  RuleID: string;
  Description?: string;
  File: string;
  StartLine: number;
  Secret: string;
  Match?: string;
  Fingerprint: string;
}

export function parse(raw: string): Finding[] {
  const leaks = JSON.parse(raw) as GitleaksLeak[];
  return leaks.map((leak) => {
    const masked = redactSecret(leak.Secret);
    // stableId basis: Secret, else Match, else rule+file — NEVER the native Fingerprint, which
    // embeds commit SHA + line and would silently reintroduce clone-shape-dependent identity
    // for the rare leak where gitleaks emits an empty Secret.
    const stableIdBasis =
      leak.Secret !== '' ? leak.Secret : (leak.Match ?? '') !== '' ? leak.Match! : `${leak.RuleID}:${leak.File}`;
    return buildFinding({
      scanner: 'gitleaks',
      ruleId: leak.RuleID,
      title: leak.Description?.trim() || leak.RuleID,
      // Secrets are always high: a leaked live credential is exploitable immediately.
      severity: 'high',
      message: `${leak.RuleID} secret detected (masked: ${masked})`,
      fpPath: leak.File,
      // Clone-shape independent identity: hash of the secret value (one-way; the Finding never
      // serializes stableId, it only feeds the ADR-0004 fingerprint). Rule + file are separate
      // fingerprint components via buildFinding, so distinct contexts stay distinct.
      stableId: `gitleaks:secret-sha256:${createHash('sha256')
        .update(stableIdBasis)
        .digest('hex')
        .slice(0, 32)}`,
      location: { path: leak.File, line: leak.StartLine },
      raw: redactGitleaksRaw(leak as unknown as Record<string, unknown>),
    });
  });
}

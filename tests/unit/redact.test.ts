// tier: A — ADR-0006 secret redaction. Dummy secrets only (see tests/fixtures/README.md).
import { describe, it, expect } from 'vitest';
import { createHash } from 'node:crypto';
import { redactSecret, redactGitleaksRaw, REDACTED_SCANNERS } from '../../src/core/redact.js';
import { loadFixture, DUMMY_SECRETS } from '../helpers/fixtures.js';

const AKIA = DUMMY_SECRETS[0]; // AKIAQ3EGPMZ7TBWOQ5JD

function sha8(s: string): string {
  return createHash('sha256').update(s).digest('hex').slice(0, 8);
}

describe('redactSecret (ADR-0006)', () => {
  it('masks as first-4-chars + … + sha256-first-8-hex', () => {
    expect(redactSecret(AKIA)).toBe(`AKIA…${sha8(AKIA)}`);
  });

  it('never returns the plaintext secret', () => {
    for (const s of DUMMY_SECRETS) {
      expect(redactSecret(s)).not.toContain(s);
    }
  });

  it('same secret always masks to the same value (correlatable across runs)', () => {
    expect(redactSecret(AKIA)).toBe(redactSecret(AKIA));
  });

  it('different secrets mask to different values', () => {
    expect(redactSecret(DUMMY_SECRETS[0])).not.toBe(redactSecret(DUMMY_SECRETS[1]));
  });
});

describe('redactGitleaksRaw (ADR-0006: raw storage masking)', () => {
  const raw = JSON.parse(loadFixture('gitleaks/gitleaks.json')) as Record<string, unknown>[];

  it('masks Secret, Match and Line fields; no plaintext dummy secret survives', () => {
    const masked = raw.map((leak) => redactGitleaksRaw(leak));
    const serialized = JSON.stringify(masked);
    for (const s of DUMMY_SECRETS) {
      expect(serialized).not.toContain(s);
    }
    expect(serialized).toMatch(/AKIA…[0-9a-f]{8}/);
  });

  it('preserves non-secret fields (RuleID, File, StartLine) for traceability', () => {
    const masked = raw.map((leak) => redactGitleaksRaw(leak));
    const serialized = JSON.stringify(masked);
    expect(serialized).toContain('github-pat');
    expect(serialized).toContain('app.js');
  });
});

describe('REDACTED_SCANNERS registry (redact.ts is the source of truth)', () => {
  it('lists at least the secret-bearing scanners', () => {
    expect(REDACTED_SCANNERS).toContain('gitleaks');
  });
});

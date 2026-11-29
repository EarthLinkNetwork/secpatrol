import { readFileSync } from 'node:fs';
import { resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const fixturesDir = resolve(dirname(fileURLToPath(import.meta.url)), '../fixtures');

export function loadFixture(relPath: string): string {
  return readFileSync(resolve(fixturesDir, relPath), 'utf8');
}

// Dummy secrets present in fixtures (see tests/fixtures/README.md).
// ADR-0006: these must never appear in plaintext in any secscan output.
export const DUMMY_SECRETS = [
  'AKIAQ3EGPMZ7TBWOQ5JD',
  'ghp_wLkXyZ4tQ9rA2bC7dE1fG8hJ3kM6nP0sT5uV',
] as const;

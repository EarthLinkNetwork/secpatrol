// tier: A — ADR-0004 fingerprint and URL normalization rules.
import { describe, it, expect } from 'vitest';
import { computeFingerprint, normalizeUrlForKey } from '../../src/core/fingerprint.js';

describe('computeFingerprint (ADR-0004)', () => {
  const base = {
    scanner: 'semgrep',
    ruleId: 'js.eval-detected',
    path: 'app.js',
    stableId: 'normhash:abc123',
  };

  it('returns sha256 first 16 bytes as 32 lowercase hex chars', () => {
    expect(computeFingerprint(base)).toMatch(/^[0-9a-f]{32}$/);
  });

  it('is deterministic', () => {
    expect(computeFingerprint(base)).toBe(computeFingerprint({ ...base }));
  });

  it('changes when any input component changes', () => {
    const fp = computeFingerprint(base);
    expect(computeFingerprint({ ...base, scanner: 'gitleaks' })).not.toBe(fp);
    expect(computeFingerprint({ ...base, ruleId: 'other' })).not.toBe(fp);
    expect(computeFingerprint({ ...base, path: 'other.js' })).not.toBe(fp);
    expect(computeFingerprint({ ...base, stableId: 'normhash:zzz' })).not.toBe(fp);
  });

  it('does NOT take a line number: no line key exists in the input shape', () => {
    // compile-time contract: the parameter type has no `line` field.
    // runtime check: identical inputs are identical regardless of where the finding sits.
    const a = computeFingerprint(base);
    const b = computeFingerprint(base);
    expect(a).toBe(b);
  });

  it('avoids ambiguity between components (no naive concatenation collisions)', () => {
    const x = computeFingerprint({ scanner: 'a', ruleId: 'bc', path: 'd', stableId: 'e' });
    const y = computeFingerprint({ scanner: 'ab', ruleId: 'c', path: 'd', stableId: 'e' });
    expect(x).not.toBe(y);
  });
});

describe('normalizeUrlForKey (ADR-0004 URL rule)', () => {
  it('keeps scheme, host, port and path', () => {
    const key = normalizeUrlForKey('http://127.0.0.1:3000/greet');
    expect(key).toContain('http');
    expect(key).toContain('127.0.0.1:3000');
    expect(key).toContain('/greet');
  });

  it('is invariant under query VALUE changes (keeps key names only)', () => {
    const a = normalizeUrlForKey('http://127.0.0.1:3000/greet?name=alice');
    const b = normalizeUrlForKey('http://127.0.0.1:3000/greet?name=%3Cscript%3E');
    expect(a).toBe(b);
  });

  it('is invariant under fragment changes', () => {
    const a = normalizeUrlForKey('http://127.0.0.1:3000/greet?name=world#frag');
    const b = normalizeUrlForKey('http://127.0.0.1:3000/greet?name=world');
    expect(a).toBe(b);
  });

  it('changes when the query KEY set changes', () => {
    const a = normalizeUrlForKey('http://127.0.0.1:3000/greet?name=x');
    const b = normalizeUrlForKey('http://127.0.0.1:3000/greet?user=x');
    expect(a).not.toBe(b);
  });

  it('sorts query key names: key order does not matter', () => {
    const a = normalizeUrlForKey('http://127.0.0.1:3000/p?b=2&a=1');
    const b = normalizeUrlForKey('http://127.0.0.1:3000/p?a=9&b=8');
    expect(a).toBe(b);
  });

  it('distinguishes paths and ports', () => {
    expect(normalizeUrlForKey('http://127.0.0.1:3000/')).not.toBe(
      normalizeUrlForKey('http://127.0.0.1:3000/greet'),
    );
    expect(normalizeUrlForKey('http://127.0.0.1:3000/')).not.toBe(
      normalizeUrlForKey('http://127.0.0.1:3001/'),
    );
  });
});

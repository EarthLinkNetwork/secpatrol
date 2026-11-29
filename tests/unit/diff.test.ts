// tier: A — SDD §1 / ADR-0004 dedup/state/ignore/diff. DoD: `secscan diff` new-vs-resolved classification.
import { describe, it, expect } from 'vitest';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildFinding, type Finding } from '../../src/core/finding.js';
import { dedup } from '../../src/core/dedup.js';
import { parseIgnores, activeIgnoreMatcher } from '../../src/core/ignore.js';
import { emptyState, readState, writeState, stateFromFindings } from '../../src/core/state.js';
import { diffFindings } from '../../src/core/diff.js';

function mk(ruleId: string, stableId: string): Finding {
  return buildFinding({
    scanner: 'semgrep',
    ruleId,
    title: ruleId,
    severity: 'high',
    message: ruleId,
    fpPath: 'app.js',
    stableId,
    location: { path: 'app.js' },
    raw: {},
  });
}

const NOW = new Date('2026-11-02T12:00:00Z');

describe('dedup (ADR-0004)', () => {
  it('collapses identical fingerprints and unions notes', () => {
    const a = mk('r1', 's1');
    const b = mk('r1', 's1');
    a.notes = ['x'];
    b.notes = ['y'];
    const out = dedup([a, b, mk('r2', 's2')]);
    expect(out).toHaveLength(2);
    expect(new Set(out[0]!.notes)).toEqual(new Set(['x', 'y']));
  });
});

/** A finding carrying an explicit fingerprint — for matcher tests keyed by fingerprint string. */
function fp(fingerprint: string, ruleId = 'r', path = 'app.js'): Finding {
  return { ...mk(ruleId, 's'), fingerprint, location: { path } };
}

describe('parseIgnores / activeIgnoreMatcher (ADR-0004 §3)', () => {
  const doc = `
version: 1
ignores:
  - fingerprint: aaaa
    reason: accepted risk
    expires: 2099-01-01
  - fingerprint: bbbb
    reason: expired long ago
    expires: 2020-01-01
  - fingerprint: cccc
    reason: permanent
    expires: null
`;
  it('parses rules and drops expired ones from the active matcher', () => {
    const res = parseIgnores(doc);
    expect(res.ok).toBe(true);
    expect(res.rules).toHaveLength(3);
    const active = activeIgnoreMatcher(res.rules, NOW);
    expect(active(fp('aaaa'))).toBe(true);
    expect(active(fp('bbbb'))).toBe(false);
    expect(active(fp('cccc'))).toBe(true);
  });
  it('rejects a rule missing a reason', () => {
    const res = parseIgnores('ignores:\n  - fingerprint: zz\n');
    expect(res.ok).toBe(false);
  });
  it('treats empty content as zero rules', () => {
    expect(parseIgnores('').rules).toEqual([]);
  });

  // ADR-0004 §3 (ii): wide `match: {ruleId, path}` — survives fingerprint churn.
  it('parses a wide match rule and suppresses every finding of that rule+path', () => {
    const res = parseIgnores(
      'ignores:\n  - match:\n      ruleId: js.xss\n      path: app.js\n    reason: triaged\n    expires: 2099-01-01\n',
    );
    expect(res.ok).toBe(true);
    expect(res.rules[0]?.match).toEqual({ ruleId: 'js.xss', path: 'app.js' });
    const active = activeIgnoreMatcher(res.rules, NOW);
    // Two distinct fingerprints (different stableId) but same ruleId+path -> both suppressed.
    expect(active(fp('ff01', 'js.xss', 'app.js'))).toBe(true);
    expect(active(fp('ff02', 'js.xss', 'app.js'))).toBe(true);
    // Different path or different rule -> not suppressed.
    expect(active(fp('ff03', 'js.xss', 'other.js'))).toBe(false);
    expect(active(fp('ff04', 'js.sqli', 'app.js'))).toBe(false);
  });
  it('drops an expired wide match rule (fail-closed)', () => {
    const res = parseIgnores(
      'ignores:\n  - match:\n      ruleId: js.xss\n      path: app.js\n    reason: triaged\n    expires: 2020-01-01\n',
    );
    expect(res.ok).toBe(true);
    const active = activeIgnoreMatcher(res.rules, NOW);
    expect(active(fp('ff01', 'js.xss', 'app.js'))).toBe(false);
  });
  it('rejects a rule that sets both fingerprint and match', () => {
    const res = parseIgnores(
      'ignores:\n  - fingerprint: aaaa\n    match:\n      ruleId: r\n      path: p\n    reason: x\n    expires: null\n',
    );
    expect(res.ok).toBe(false);
    expect(res.errors[0]).toContain('exactly one of fingerprint or match');
  });
  it('rejects a rule that sets neither fingerprint nor match', () => {
    const res = parseIgnores('ignores:\n  - reason: x\n    expires: null\n');
    expect(res.ok).toBe(false);
  });
  it('rejects a wide match missing ruleId or path', () => {
    expect(parseIgnores('ignores:\n  - match:\n      path: app.js\n    reason: x\n    expires: null\n').ok).toBe(
      false,
    );
    expect(parseIgnores('ignores:\n  - match:\n      ruleId: r\n    reason: x\n    expires: null\n').ok).toBe(false);
  });
  it('returns a clean error (does not throw) on a null list item', () => {
    const res = parseIgnores('ignores:\n  -\n  - fingerprint: aaaa\n    reason: x\n    expires: null\n');
    expect(res.ok).toBe(false);
    expect(res.errors[0]).toContain('must be a mapping');
  });
  it('rejects a rule that omits expires (absent != explicit null)', () => {
    const res = parseIgnores('ignores:\n  - fingerprint: aaaa\n    reason: x\n');
    expect(res.ok).toBe(false);
    expect(res.errors[0]).toContain('expires is required');
  });
});

describe('state round-trip (ADR-0004 §4)', () => {
  it('writes and reads latest.json, carrying firstSeen forward', () => {
    const dir = mkdtempSync(join(tmpdir(), 'secscan-state-'));
    try {
      expect(readState(dir, 'default').findings).toEqual({});
      const f = mk('r1', 's1');
      const earlier = new Date('2026-10-01T00:00:00Z');
      const s1 = stateFromFindings('default', [f], emptyState('default'), earlier);
      writeState(dir, 'default', s1);
      const reloaded = readState(dir, 'default');
      expect(reloaded.findings[f.fingerprint]?.firstSeen).toBe(earlier.toISOString());
      // Second scan: same finding keeps original firstSeen, updates lastSeen.
      const s2 = stateFromFindings('default', [f], reloaded, NOW);
      expect(s2.findings[f.fingerprint]?.firstSeen).toBe(earlier.toISOString());
      expect(s2.findings[f.fingerprint]?.lastSeen).toBe(NOW.toISOString());
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('diffFindings (ADR-0004 §3)', () => {
  it('classifies new / continuing / ignored and computes resolved', () => {
    const kept = mk('r1', 's1'); // was present before -> continuing
    const fresh = mk('r2', 's2'); // not before -> new
    const muted = mk('r3', 's3'); // ignored
    const prev = stateFromFindings(
      'default',
      [kept, mk('r9', 's9') /* will be resolved */],
      emptyState('default'),
      new Date('2026-10-01T00:00:00Z'),
    );
    const ignores = activeIgnoreMatcher(
      [{ fingerprint: muted.fingerprint, reason: 'x', expires: null }],
      NOW,
    );
    const res = diffFindings([kept, fresh, muted], prev, ignores, NOW);
    expect(res.counts.new).toBe(1);
    expect(res.counts.continuing).toBe(1);
    expect(res.counts.ignored).toBe(1);
    expect(res.resolved).toHaveLength(1);
    expect(res.hasNew).toBe(true);
    const states = Object.fromEntries(res.findings.map((f) => [f.ruleId, f.diffState]));
    expect(states).toEqual({ r1: 'continuing', r2: 'new', r3: 'ignored' });
  });

  it('hasNew is false when every finding is continuing or ignored', () => {
    const kept = mk('r1', 's1');
    const prev = stateFromFindings('default', [kept], emptyState('default'), NOW);
    const res = diffFindings([kept], prev, () => false, NOW);
    expect(res.hasNew).toBe(false);
  });
});

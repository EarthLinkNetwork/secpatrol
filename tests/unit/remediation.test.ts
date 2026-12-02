// ADR-0007: remediation file parsing, linking, stall detection, counting, cumulative totals,
// the two-axis headline, and that records never carry task URLs / notes / finding details.
import { describe, expect, it } from 'vitest';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  findRemediation,
  isStalled,
  parseRemediations,
  summarizeRemediation,
  STALL_AFTER_MS,
  type RemediationRule,
  type SummaryInput,
} from '../../src/core/remediation.js';
import { activeIgnoreEntryMatcher, parseIgnores } from '../../src/core/ignore.js';
import { emptyState, matchKeyOf, readState, writeState } from '../../src/core/state.js';
import { buildHeadline, buildRunRecord, isRunRecord, renderHistoryMarkdown, type RunRecordInput } from '../../src/core/history.js';

const NOW = new Date('2026-11-07T12:00:00.000Z');

function yaml(entries: string): string {
  return `version: 1\nremediations:\n${entries}`;
}

describe('parseRemediations', () => {
  it('accepts fingerprint and match entries with a date-time since and optional due', () => {
    const res = parseRemediations(
      yaml(`  - profile: p
    fingerprint: fp1
    task: https://github.com/o/r/pull/1
    since: 2026-11-07T09:00:00Z
  - profile: p
    match: { ruleId: generic-api-key, path: src/a.ts }
    task: https://example.com/card/2
    since: "2026-11-07T08:00:00+09:00"
    due: 2026-11-07T15:00:00Z
    note: "secret-ish note https://internal.example/should-not-leak"
`),
      NOW,
    );
    expect(res.ok).toBe(true);
    expect(res.rules).toHaveLength(2);
    // ADR-0008: the task URL is kept (shown on the dashboard); the note is still dropped.
    expect(res.rules[0]).toEqual({ profile: 'p', fingerprint: 'fp1', task: 'https://github.com/o/r/pull/1', since: Date.parse('2026-11-07T09:00:00Z') });
    expect(JSON.stringify(res.rules)).not.toContain('should-not-leak');
    expect(res.rules[1]!.matchKey).toBe(matchKeyOf('generic-api-key', 'src/a.ts'));
    expect(res.rules[1]!.due).toBe(Date.parse('2026-11-07T15:00:00Z'));
  });

  it.each([
    ['missing profile', `  - fingerprint: f\n    task: https://x/1\n    since: 2026-11-07T09:00:00Z\n`, 'profile is required'],
    ['both fingerprint and match', `  - profile: p\n    fingerprint: f\n    match: { ruleId: r, path: a }\n    task: https://x/1\n    since: 2026-11-07T09:00:00Z\n`, 'exactly one'],
    ['http task', `  - profile: p\n    fingerprint: f\n    task: http://x/1\n    since: 2026-11-07T09:00:00Z\n`, 'https://'],
    ['date-only since', `  - profile: p\n    fingerprint: f\n    task: https://x/1\n    since: 2026-11-07\n`, 'date-time'],
    ['future since', `  - profile: p\n    fingerprint: f\n    task: https://x/1\n    since: 2026-11-08T00:00:00Z\n`, 'future'],
    ['date-only due', `  - profile: p\n    fingerprint: f\n    task: https://x/1\n    since: 2026-11-07T09:00:00Z\n    due: 2026-11-08\n`, 'due must be'],
  ])('rejects %s, naming the field but never the value', (_name, body, msg) => {
    const res = parseRemediations(yaml(body), NOW);
    expect(res.ok).toBe(false);
    expect(res.rules).toEqual([]);
    expect(res.errors.join(' ')).toContain(msg);
    expect(res.errors.join(' ')).not.toContain('https://x/1');
  });

  it('does not echo the YAML text on a parse error', () => {
    const res = parseRemediations('remediations: [\n  - task: https://leak.example/1\n', NOW);
    expect(res.ok).toBe(false);
    expect(res.errors).toEqual(['YAML parse error']);
  });

  it('treats empty content as zero rules', () => {
    expect(parseRemediations('', NOW)).toEqual({ ok: true, rules: [], errors: [] });
  });
});

describe('findRemediation / isStalled', () => {
  const rules: RemediationRule[] = [
    { profile: 'p', fingerprint: 'fp1', since: Date.parse('2026-11-07T10:00:00Z') },
    { profile: 'p', matchKey: matchKeyOf('r', 'a.ts'), since: Date.parse('2026-11-07T11:00:00Z'), due: Date.parse('2026-11-07T13:00:00Z') },
  ];

  it('links by fingerprint or matchKey, only within the same profile', () => {
    expect(findRemediation(rules, 'p', { fingerprint: 'fp1', firstSeen: '2026-11-06T00:00:00Z' })).toBe(rules[0]);
    expect(findRemediation(rules, 'p', { fingerprint: 'x', matchKey: matchKeyOf('r', 'a.ts'), firstSeen: '2026-11-06T00:00:00Z' })).toBe(rules[1]);
    expect(findRemediation(rules, 'other', { fingerprint: 'fp1', firstSeen: '2026-11-06T00:00:00Z' })).toBeNull();
  });

  it('never links a finding first seen after the rule was registered', () => {
    expect(findRemediation(rules, 'p', { fingerprint: 'fp1', firstSeen: '2026-11-07T10:30:00Z' })).toBeNull();
  });

  it('is stalled 3 hours after since, or after due when given', () => {
    const r0 = rules[0]!;
    expect(isStalled(r0, new Date(r0.since + STALL_AFTER_MS))).toBe(false);
    expect(isStalled(r0, new Date(r0.since + STALL_AFTER_MS + 1))).toBe(true);
    expect(isStalled(rules[1]!, new Date('2026-11-07T12:59:00Z'))).toBe(false);
    expect(isStalled(rules[1]!, new Date('2026-11-07T13:01:00Z'))).toBe(true);
  });
});

function summaryInput(over: Partial<SummaryInput> = {}): SummaryInput {
  const ignores = parseIgnores(
    'ignores:\n  - fingerprint: ign\n    reason: fixture\n    expires: null\n  - match: { ruleId: rw, path: w.ts }\n    reason: wide\n    expires: 2027-01-01\n',
  );
  return {
    profile: 'p',
    now: NOW,
    prev: {
      findings: { gone1: {}, gone2: {}, goneIgn: {} },
      totals: { fixedTotal: 10, ignoredGoneTotal: 1 },
    },
    next: {
      findings: {
        hole1: { firstSeen: '2026-11-01T00:00:00Z' },
        hole2: { firstSeen: '2026-11-01T00:00:00Z' },
        // carried forward from a failed scanner: no ruleId/path, only its matchKey
        carried: { firstSeen: '2026-11-01T00:00:00Z', matchKey: matchKeyOf('r', 'a.ts') },
        ign: { firstSeen: '2026-11-01T00:00:00Z' },
        wide: { firstSeen: '2026-11-01T00:00:00Z', matchKey: matchKeyOf('rw', 'w.ts') },
      },
    },
    resolvedFingerprints: ['gone1', 'gone2', 'goneIgn'],
    isIgnored: (fp, mk) => (fp === 'goneIgn' ? { noExpiry: true } : activeIgnoreEntryMatcher(ignores.rules, NOW)(fp, mk)),
    rules: [
      { profile: 'p', fingerprint: 'hole1', since: Date.parse('2026-11-07T11:00:00Z') },
      { profile: 'p', matchKey: matchKeyOf('r', 'a.ts'), since: Date.parse('2026-11-07T05:00:00Z') },
    ],
    remediationFileLoaded: true,
    uninspected: 0,
    ...over,
  };
}

describe('summarizeRemediation', () => {
  it('counts holes over the baseline, links carried entries by matchKey, and accumulates totals', () => {
    const { summary, totals } = summarizeRemediation(summaryInput());
    expect(summary.holes).toBe(3); // hole1, hole2, carried (ign and wide are ignored)
    expect(summary.tasked).toBe(2); // hole1 (fingerprint) + carried (matchKey)
    expect(summary.untriaged).toBe(1); // hole2
    expect(summary.stalled).toBe(1); // carried: since 05:00, now 12:00 > 3h
    expect(summary.ignored).toBe(2);
    expect(summary.ignoredNoExpiry).toBe(1);
    expect(summary.fixedThisRun).toBe(2); // gone1, gone2 (goneIgn disappeared while ignored)
    expect(totals).toEqual({ fixedTotal: 12, ignoredGoneTotal: 2, excludedGoneTotal: 0 });
    expect(summary.foundTotal).toBe(12 + 2 + 3 + 2);
  });

  it('counts every hole as untriaged when the remediation file is missing/invalid', () => {
    const { summary } = summarizeRemediation(summaryInput({ rules: [], remediationFileLoaded: false }));
    expect(summary.tasked).toBe(0);
    expect(summary.untriaged).toBe(summary.holes);
    expect(summary.remediationFileLoaded).toBe(false);
  });

  it('starts totals from zero for a state written before ADR-0007', () => {
    const { totals } = summarizeRemediation(summaryInput({ prev: { findings: {} }, resolvedFingerprints: [] }));
    expect(totals).toEqual({ fixedTotal: 0, ignoredGoneTotal: 0, excludedGoneTotal: 0 });
  });
});

describe('state keeps the ADR-0007 totals and matchKey across a write/read', () => {
  it('round-trips totals and matchKey', () => {
    const dir = mkdtempSync(join(tmpdir(), 'secscan-rem-state-'));
    const s = emptyState('p');
    s.totals = { fixedTotal: 7, ignoredGoneTotal: 2 };
    s.findings.fp = { firstSeen: 'a', lastSeen: 'b', severity: 'high', matchKey: matchKeyOf('r', 'x') };
    writeState(dir, 'p', s);
    const back = readState(dir, 'p');
    expect(back.totals).toEqual({ fixedTotal: 7, ignoredGoneTotal: 2 });
    expect(back.findings.fp!.matchKey).toBe(matchKeyOf('r', 'x'));
  });
});

function rec(over: Partial<RunRecordInput> = {}) {
  return buildRunRecord({
    runAt: new Date('2026-11-07T12:00:00.000Z'),
    profile: 'p',
    findings: [],
    counts: { new: 0, continuing: 0, ignored: 0, resolved: 0 },
    baselineEntries: [],
    scannersRun: ['gitleaks'],
    scannersSkipped: [],
    scannersFailed: [],
    ...over,
  });
}

const zeroRem = summarizeRemediation(
  summaryInput({ next: { findings: {} }, resolvedFingerprints: [], prev: { findings: {} } }),
).summary;

describe('buildHeadline (two axes; zero only when health is ok)', () => {
  it('zero when no holes and every scanner ran', () => {
    const h = buildHeadline([rec({ remediation: zeroRem })])!;
    expect(h).toMatchObject({ health: 'ok', progress: 'zero', holes: 0 });
  });

  it('never zero when a scanner failed or was skipped', () => {
    const failed = buildHeadline([rec({ remediation: zeroRem, scannersFailed: [{ scanner: 'gitleaks', reason: 'gitleaks exited 2' }] })])!;
    expect(failed.health).toBe('failed');
    expect(failed.progress).toBe('unverified');
    const skipped = buildHeadline([rec({ remediation: zeroRem, scannersSkipped: [{ scanner: 'semgrep', reason: 'cannot run semgrep' }] })])!;
    expect(skipped.health).toBe('partial');
    expect(skipped.progress).toBe('unverified');
  });

  it('never zero when some scopes could not be inspected', () => {
    const h = buildHeadline([rec({ remediation: { ...zeroRem, uninspected: 2 } })])!;
    expect(h.health).toBe('partial');
    expect(h.progress).toBe('unverified');
  });

  it('puts the health line before the progress line when health is not ok', () => {
    const md = renderHistoryMarkdown('p', [
      rec({ remediation: zeroRem, scannersFailed: [{ scanner: 'gitleaks', reason: 'gitleaks exited 2' }] }),
    ]);
    expect(md.indexOf('failed —')).toBeGreaterThan(-1);
    expect(md.indexOf('failed —')).toBeLessThan(md.indexOf('**現在:'));
    expect(md).toContain('確かめられない');
    expect(md).not.toContain('止まっていない');
  });

  it('untriaged beats stalled beats tasked, and reports the change in holes', () => {
    const { summary } = summarizeRemediation(summaryInput());
    const prev = rec({ runAt: new Date('2026-11-06T12:00:00.000Z'), remediation: { ...summary, holes: 5 } });
    const h = buildHeadline([rec({ remediation: summary }), prev])!;
    expect(h.progress).toBe('untriaged');
    expect(h.holesDelta).toBe(-2);
    expect(buildHeadline([rec({ remediation: { ...summary, untriaged: 0 } })])!.progress).toBe('stalled');
    expect(buildHeadline([rec({ remediation: { ...summary, untriaged: 0, stalled: 0 } })])!.progress).toBe('tasked');
  });

  it('unknown for records written before ADR-0007, and old records still validate', () => {
    const old = rec();
    expect(isRunRecord(old)).toBe(true);
    expect(buildHeadline([old])!.progress).toBe('unknown');
  });
});

describe('stateFromFindings carries the cumulative totals', () => {
  it('copies prev.totals into the next state', async () => {
    const { stateFromFindings } = await import('../../src/core/state.js');
    const prev = { ...emptyState('p'), totals: { fixedTotal: 4, ignoredGoneTotal: 1 } };
    const next = stateFromFindings('p', [], prev, NOW);
    expect(next.totals).toEqual({ fixedTotal: 4, ignoredGoneTotal: 1 });
    next.totals!.fixedTotal += 1;
    expect(prev.totals.fixedTotal).toBe(4); // a copy, not the same object
  });
});

describe('history output carries counts only', () => {
  it('a parsed remediation file with URLs and notes never leaks them into the record or history.md', () => {
    const parsed = parseRemediations(
      yaml(`  - profile: p
    fingerprint: hole1
    task: https://leak.example/pull/1
    since: 2026-11-07T11:00:00Z
    note: "NOTE-SHOULD-NOT-LEAK"
`),
      NOW,
    );
    expect(parsed.ok).toBe(true);
    const { summary } = summarizeRemediation(summaryInput({ rules: parsed.rules }));
    const r = rec({ remediation: { ...summary, extra: 'https://leak.example/x' } as never });
    const out = JSON.stringify(r) + renderHistoryMarkdown('p', [r]);
    for (const s of ['leak.example', 'NOTE-SHOULD-NOT-LEAK', 'extra']) expect(out).not.toContain(s);
  });

  it('renders the headline with asOf and never a task URL, note or finding detail', () => {
    const { summary } = summarizeRemediation(summaryInput());
    const r = rec({ remediation: summary });
    expect(isRunRecord(r)).toBe(true);
    const md = renderHistoryMarkdown('p', [r]);
    expect(md).toContain('**現在: 未着手あり');
    expect(md).toContain('時点: 2026-11-07T12:00:00.000Z');
    expect(md).toContain('| 3 | 2 | 1 | 1 | 12 |');
    const json = JSON.stringify(r);
    for (const s of ['https://', 'hole1', 'carried', 'note']) expect(json).not.toContain(s);
  });
});

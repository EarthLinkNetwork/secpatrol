// tier: A — ADR-0004 Amendment 5 / ADR-0007 Amendment 1: the `match: {ruleId, pathGlob}` ignore
// rule. Covers the `*`-only matcher, parse errors (expiry cap, NUL, empty, path+pathGlob), the
// glob keys kept in the baseline (carry-forward with one of two rules expired), no collision with
// matchKey, the diff/summary agreement, the new counts, old run records, and the remediation file
// rejecting `pathGlob`. All ARNs are fictitious (account 000000000000).
import { describe, expect, it } from 'vitest';
import { mkdtempSync, writeFileSync, mkdirSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { parseConfig, type Profile } from '../../src/config/schema.js';
import {
  activeIgnoreEntryMatcher,
  activeIgnoreMatcher,
  buildIgnoreIndex,
  globKeyOf,
  globMatch,
  parseIgnores,
  GLOB_MAX_EXPIRY_DAYS,
} from '../../src/core/ignore.js';
import { emptyState, matchKeyOf, stateFromFindings } from '../../src/core/state.js';
import { runScan, type ScanExecutor } from '../../src/core/pipeline.js';
import { parseRemediations, summarizeRemediation } from '../../src/core/remediation.js';
import { buildHeadline, buildRunRecord, isRunRecord, renderHistoryMarkdown, writeHistory } from '../../src/core/history.js';
import type { Finding } from '../../src/core/finding.js';

const NOW = new Date('2026-11-10T00:00:00.000Z');
const DAY = 24 * 60 * 60 * 1000;
const iso = (t: number): string => new Date(t).toISOString();

function finding(ruleId: string, path: string | undefined, fp = `${ruleId}|${path}`): Finding {
  return {
    fingerprint: fp,
    scanner: 'semgrep',
    ruleId,
    title: 't',
    severity: 'high',
    location: path === undefined ? {} : { path },
  } as Finding;
}

function globRule(ruleId: string, pathGlob: string, expires: string | null = iso(NOW.getTime() + 30 * DAY)): string {
  return `  - match: { ruleId: ${JSON.stringify(ruleId)}, pathGlob: ${JSON.stringify(pathGlob)} }\n    reason: accepted\n    expires: ${expires === null ? 'null' : expires}\n`;
}

describe('globMatch: `*` is the only wildcard; everything else is a literal character', () => {
  it('treats . ? [ ( + as literal characters', () => {
    const pat = 'arn:aws:s3:::a.b?c[d](e)+f';
    expect(globMatch(pat, 'arn:aws:s3:::a.b?c[d](e)+f')).toBe(true);
    expect(globMatch(pat, 'arn:aws:s3:::aXbYc[d](e)+f')).toBe(false); // . and ? are not wildcards
    expect(globMatch('a[bc]d', 'abd')).toBe(false); // no character classes
    expect(globMatch('a(b)+', 'abbb')).toBe(false); // no groups / repetition
    expect(globMatch('a+', 'aa')).toBe(false);
  });

  it('`*` matches zero or more of any character, including / and :', () => {
    expect(globMatch('arn:aws:lambda:*:000000000000:function:*-dev', 'arn:aws:lambda:us-east-1:000000000000:function:x-dev')).toBe(true);
    expect(globMatch('role/*-dev', 'role/prod/x-dev')).toBe(true);
    expect(globMatch('a*b', 'ab')).toBe(true);
    expect(globMatch('*', '')).toBe(true);
    expect(globMatch('a**b*c', 'aXXbYYc')).toBe(true);
  });

  it('only a whole-string match counts (no partial / substring match)', () => {
    expect(globMatch('abc', 'xabc')).toBe(false);
    expect(globMatch('abc', 'abcx')).toBe(false);
    expect(globMatch('*-dev', 'a-dev-x')).toBe(false);
    expect(globMatch('arn:*:function:x', 'arn:aws:lambda:function:x:1')).toBe(false);
  });

  it('gives the same answer when the same matcher is called twice (no hidden state)', () => {
    const rules = parseIgnores(`ignores:\n${globRule('r', 'p-*')}`, NOW).rules;
    const pred = activeIgnoreMatcher(rules, NOW);
    const f = finding('r', 'p-1');
    expect([pred(f), pred(f), pred(f)]).toEqual([true, true, true]);
    expect([globMatch('a*', 'ab'), globMatch('a*', 'ab')]).toEqual([true, true]);
  });

  it('stays fast on a pathological pattern (no exponential backtracking)', () => {
    const pat = `${'*a'.repeat(30)}b`;
    const s = 'a'.repeat(5000);
    const t0 = Date.now();
    expect(globMatch(pat, s)).toBe(false);
    expect(Date.now() - t0).toBeLessThan(2000);
  });
});

describe('parseIgnores: the pathGlob rule form', () => {
  it('accepts a pathGlob rule with an expiry within the cap', () => {
    const res = parseIgnores(`ignores:\n${globRule('r', 'arn:*')}`, NOW);
    expect(res.errors).toEqual([]);
    expect(res.rules[0]!.match).toEqual({ ruleId: 'r', pathGlob: 'arn:*' });
  });

  it('rejects expires: null, a missing expires, and an expiry beyond 180 days', () => {
    expect(GLOB_MAX_EXPIRY_DAYS).toBe(180);
    expect(parseIgnores(`ignores:\n${globRule('r', 'a*', null)}`, NOW).ok).toBe(false);
    expect(parseIgnores('ignores:\n  - match: { ruleId: r, pathGlob: "a*" }\n    reason: x\n', NOW).ok).toBe(false);
    expect(parseIgnores(`ignores:\n${globRule('r', 'a*', iso(NOW.getTime() + 181 * DAY))}`, NOW).ok).toBe(false);
    expect(parseIgnores(`ignores:\n${globRule('r', 'a*', iso(NOW.getTime() + 180 * DAY))}`, NOW).ok).toBe(true);
    // A path rule may still say null (unchanged).
    expect(parseIgnores('ignores:\n  - match: { ruleId: r, path: a }\n    reason: x\n    expires: null\n', NOW).ok).toBe(true);
  });

  it('rejects a non-date expires (a number) instead of reading it as no expiry', () => {
    const res = parseIgnores(`ignores:\n${globRule('r', 'a*', '20270101')}`, NOW);
    expect(res.ok).toBe(false);
    expect(res.errors.join('\n')).toContain('expires must be a date or null');
    expect(parseIgnores('ignores:\n  - match: { ruleId: r, path: a }\n    reason: x\n    expires: 20270101\n', NOW).ok).toBe(false);
  });

  it('a table accepted once is never rejected later (the gap only shrinks)', () => {
    const raw = `ignores:\n${globRule('r', 'a*', iso(NOW.getTime() + 180 * DAY))}`;
    expect(parseIgnores(raw, new Date(NOW.getTime() + 100 * DAY)).ok).toBe(true);
    expect(parseIgnores(raw, new Date(NOW.getTime() + 200 * DAY)).ok).toBe(true); // expired: inactive, not invalid
  });

  it('rejects path and pathGlob together, neither, an empty pathGlob, and NUL characters', () => {
    const exp = iso(NOW.getTime() + DAY);
    expect(parseIgnores(`ignores:\n  - match: { ruleId: r, path: a, pathGlob: "a*" }\n    reason: x\n    expires: ${exp}\n`, NOW).ok).toBe(false);
    expect(parseIgnores(`ignores:\n  - match: { ruleId: r }\n    reason: x\n    expires: ${exp}\n`, NOW).ok).toBe(false);
    expect(parseIgnores(`ignores:\n  - match: { ruleId: r, pathGlob: "" }\n    reason: x\n    expires: ${exp}\n`, NOW).ok).toBe(false);
    expect(parseIgnores(`ignores:\n  - match: { ruleId: "a\\0b", pathGlob: "c" }\n    reason: x\n    expires: ${exp}\n`, NOW).ok).toBe(false);
    expect(parseIgnores(`ignores:\n  - match: { ruleId: a, pathGlob: "b\\0c" }\n    reason: x\n    expires: ${exp}\n`, NOW).ok).toBe(false);
    expect(parseIgnores(`ignores:\n  - match: { ruleId: a, path: "b\\0c" }\n    reason: x\n    expires: null\n`, NOW).ok).toBe(false);
  });
});

describe('glob keys never collide with matchKey', () => {
  it('a `*` in a path rule is a literal path, not a glob', () => {
    const rules = parseIgnores('ignores:\n  - match: { ruleId: r, path: "*" }\n    reason: x\n    expires: null\n', NOW).rules;
    expect(activeIgnoreMatcher(rules, NOW)(finding('r', 'anything'))).toBe(false);
    expect(activeIgnoreMatcher(rules, NOW)(finding('r', '*'))).toBe(true);
  });

  it('glob keys and matchKeys are different values matched through different tables', () => {
    expect(globKeyOf('r', 'g')).not.toBe(matchKeyOf('r', 'g'));
    const globOnly = parseIgnores(`ignores:\n${globRule('r', 'g')}`, NOW).rules;
    // An entry whose matchKey equals the path-form key of (r, g) is not hit by the glob rule (r, g).
    expect(activeIgnoreEntryMatcher(globOnly, NOW)('fp', matchKeyOf('r', 'g'))).toBeNull();
    // ...and a path rule (r, g) does not accept an entry that only carries the glob key of (r, g).
    const pathOnly = parseIgnores('ignores:\n  - match: { ruleId: r, path: g }\n    reason: x\n    expires: null\n', NOW).rules;
    expect(activeIgnoreEntryMatcher(pathOnly, NOW)('fp', undefined, [globKeyOf('r', 'g')])).toBeNull();
    expect(activeIgnoreEntryMatcher(globOnly, NOW)('fp', undefined, [globKeyOf('r', 'g')])).toEqual({ noExpiry: false, byGlob: true });
  });
});

describe('globKeysOf: one place decides', () => {
  it('returns the sorted keys of every ACTIVE glob rule that hits, and the predicate agrees', () => {
    const raw =
      'ignores:\n' +
      globRule('r', 'arn:x:*') +
      globRule('r', '*:prod-*') +
      globRule('r', 'arn:*', iso(NOW.getTime() - DAY)) + // expired: not a key
      globRule('other', '*');
    const idx = buildIgnoreIndex(parseIgnores(raw, NOW).rules, NOW);
    const keys = idx.globKeysOf(finding('r', 'arn:x:prod-1'));
    expect(keys).toEqual([globKeyOf('r', 'arn:x:*'), globKeyOf('r', '*:prod-*')].sort());
    expect(idx.predicate(finding('r', 'arn:x:prod-1'))).toBe(true);
    expect(idx.globKeysOf(finding('r', 'arn:y:dev'))).toEqual([]); // only the expired rule would hit
    expect(idx.predicate(finding('r', 'arn:y:dev'))).toBe(false);
    expect(idx.globKeysOf(finding('r', undefined))).toEqual([]); // no path: globs never apply
  });

  it('stateFromFindings stores globKeys only for findings that hit an active glob rule', () => {
    const idx = buildIgnoreIndex(parseIgnores(`ignores:\n${globRule('r', 'a*')}`, NOW).rules, NOW);
    const s = stateFromFindings('p', [finding('r', 'ab'), finding('r', 'zz')], emptyState('p'), NOW, {}, undefined, idx.globKeysOf);
    expect(s.findings['r|ab']!.globKeys).toEqual([globKeyOf('r', 'a*')]);
    expect(s.findings['r|zz']!.globKeys).toBeUndefined();
    expect(JSON.stringify(s)).not.toContain('"ab"'); // the path itself is not stored
  });
});

function profile(): Profile {
  const off = ['gitleaks', 'trivy_fs', 'npm_audit', 'zizmor', 'checkov', 'trivy_config', 'osv_scanner', 'install_guard', 'terraformer', 'prowler', 'zap', 'nuclei', 'strix', 'hexstrike'];
  const body = `    scanners:\n      semgrep: { enabled: true }\n${off.map((s) => `      ${s}: { enabled: false }`).join('\n')}`;
  const r = parseConfig(`version: 1\nprofiles:\n  default:\n${body}`);
  if (!r.ok) throw new Error(r.errors.join('; '));
  return r.config!.profiles.default!;
}

function semgrepOut(paths: string[]): string {
  return JSON.stringify({
    results: paths.map((p) => ({
      check_id: 'rules.glob-target',
      path: p,
      start: { line: 1 },
      end: { line: 1 },
      extra: { message: 'm', severity: 'ERROR', metadata: {} },
    })),
  });
}

const ok = (raw: string): ScanExecutor => ({ run: async (scanner) => ({ scanner, ok: true, raw }) });
const failing: ScanExecutor = { run: async (scanner) => ({ scanner, ok: false, failedReason: 'semgrep exited 2' }) };

describe('end to end: diff, baseline and summary agree', () => {
  it('two rules hit one finding; after one expires, a carried-forward entry stays accepted', async () => {
    const prof = profile();
    const first = await runScan({ profile: prof, profileName: 'default', prev: emptyState('default'), ignores: () => false, now: NOW, executor: ok(semgrepOut(['infra/dev/a.tf'])) });
    const ruleId = first.diff.findings[0]!.ruleId;
    const t1 = new Date(NOW.getTime() + DAY);
    const raw =
      'ignores:\n' +
      globRule(ruleId, 'infra/*', iso(t1.getTime() + DAY)) + // expires at t1 + 1 day
      globRule(ruleId, '*/dev/*', iso(t1.getTime() + 60 * DAY));
    const idx1 = buildIgnoreIndex(parseIgnores(raw, t1).rules, t1);
    const run1 = await runScan({ profile: prof, profileName: 'default', prev: first.nextState, ignores: idx1.predicate, globKeysOf: idx1.globKeysOf, now: t1, executor: ok(semgrepOut(['infra/dev/a.tf'])) });
    expect(run1.diff.counts.ignored).toBe(1);
    const fp = run1.diff.findings[0]!.fingerprint;
    expect(run1.nextState.findings[fp]!.globKeys).toHaveLength(2);

    // Run 2: the first rule has expired and the scanner fails (the entry is carried forward).
    const t2 = new Date(t1.getTime() + 2 * DAY);
    const idx2 = buildIgnoreIndex(parseIgnores(raw, t2).rules, t2);
    const run2 = await runScan({ profile: prof, profileName: 'default', prev: run1.nextState, ignores: idx2.predicate, globKeysOf: idx2.globKeysOf, now: t2, executor: failing });
    expect(run2.nextState.findings[fp]!.globKeys).toHaveLength(2); // carried verbatim
    const { summary } = summarizeRemediation({
      profile: 'default', now: t2, prev: run1.nextState, next: run2.nextState, resolvedFingerprints: [],
      isIgnored: idx2.entry, rules: [], remediationFileLoaded: true, uninspected: 0,
    });
    expect(summary.ignored).toBe(1);
    expect(summary.holes).toBe(0);
    expect(summary.ignoredByGlob).toBe(1);

    // Both rules gone: back to a hole (fail-safe).
    const t3 = new Date(t1.getTime() + 61 * DAY);
    const idx3 = buildIgnoreIndex(parseIgnores(raw, t3).rules, t3);
    const s3 = summarizeRemediation({
      profile: 'default', now: t3, prev: run1.nextState, next: run2.nextState, resolvedFingerprints: [],
      isIgnored: idx3.entry, rules: [], remediationFileLoaded: true, uninspected: 0,
    }).summary;
    expect(s3.ignored).toBe(0);
    expect(s3.holes).toBe(1);
  });

  it('the ignored count shown in the diff equals the ignored count in the summary', async () => {
    const prof = profile();
    const paths = ['arn:aws:lambda:us-east-1:000000000000:function:a-dev', 'arn:aws:lambda:us-east-1:000000000000:function:b-prod', 'x/y.ts'];
    const first = await runScan({ profile: prof, profileName: 'default', prev: emptyState('default'), ignores: () => false, now: NOW, executor: ok(semgrepOut(paths)) });
    const ruleId = first.diff.findings[0]!.ruleId;
    const raw = `ignores:\n${globRule(ruleId, 'arn:aws:lambda:*:000000000000:function:*-dev')}${globRule(ruleId, 'x/*')}`;
    const idx = buildIgnoreIndex(parseIgnores(raw, NOW).rules, NOW);
    const res = await runScan({ profile: prof, profileName: 'default', prev: emptyState('default'), ignores: idx.predicate, globKeysOf: idx.globKeysOf, now: NOW, executor: ok(semgrepOut(paths)) });
    const { summary } = summarizeRemediation({
      profile: 'default', now: NOW, prev: emptyState('default'), next: res.nextState, resolvedFingerprints: [],
      isIgnored: idx.entry, rules: [], remediationFileLoaded: true, uninspected: 0,
    });
    expect(res.diff.counts.ignored).toBe(2);
    expect(summary.ignored).toBe(res.diff.counts.ignored);
    expect(summary.holes).toBe(res.diff.counts.new + res.diff.counts.continuing);
  });
});

describe('new counts: ignoredByGlob, ignoredButTasked, globRulesExpiringSoon', () => {
  it('counts glob-accepted entries (including ones a fingerprint rule also hits) and tasked ignores', () => {
    const raw =
      'ignores:\n' +
      globRule('r', 'a*', iso(NOW.getTime() + 10 * DAY)) + // expiring soon
      globRule('r', 'b*', iso(NOW.getTime() + 20 * DAY)) +
      globRule('r', 'c*', iso(NOW.getTime() - DAY)) + // expired: not counted
      '  - fingerprint: both\n    reason: x\n    expires: null\n';
    const idx = buildIgnoreIndex(parseIgnores(raw, NOW).rules, NOW);
    expect(idx.globRulesExpiringSoon).toBe(1);
    const k = globKeyOf('r', 'a*');
    const next = {
      findings: {
        g1: { firstSeen: '2026-11-01T00:00:00Z', globKeys: [k] },
        both: { firstSeen: '2026-11-01T00:00:00Z', globKeys: [k] },
        fpOnly: { firstSeen: '2026-11-01T00:00:00Z' },
        hole: { firstSeen: '2026-11-01T00:00:00Z' },
      },
    };
    // fpOnly is ignored via a second fingerprint rule supplied through a wrapping matcher.
    const isIgnored = (fp: string, mk: string | undefined, gk?: readonly string[]) =>
      fp === 'fpOnly' ? { noExpiry: true, byGlob: false } : idx.entry(fp, mk, gk);
    const { summary } = summarizeRemediation({
      profile: 'p', now: NOW, prev: { findings: {} }, next, resolvedFingerprints: [], isIgnored,
      rules: [{ profile: 'p', fingerprint: 'g1', since: Date.parse('2026-11-09T00:00:00Z') }],
      remediationFileLoaded: true, uninspected: 0, globRulesExpiringSoon: idx.globRulesExpiringSoon,
    });
    expect(summary.ignored).toBe(3);
    expect(summary.ignoredByGlob).toBe(2); // g1 and both (both is also hit by a fingerprint rule)
    expect(summary.ignoredButTasked).toBe(1); // g1
    expect(summary.globRulesExpiringSoon).toBe(1);
    expect(summary.holes).toBe(1);
  });
});

describe('glob-accepted entries that go away, and duplicate rule lines', () => {
  it('a resolved entry whose stored glob key is still active counts as accepted-then-gone, not fixed', () => {
    const raw = 'ignores:\n' + globRule('r', 'arn:aws:s3:::*-dev');
    const idx = buildIgnoreIndex(parseIgnores(raw, NOW).rules, NOW);
    const k = globKeyOf('r', 'arn:aws:s3:::*-dev');
    const prev = { findings: { gone: { firstSeen: '2026-11-01T00:00:00Z', globKeys: [k] }, plain: { firstSeen: '2026-11-01T00:00:00Z' } } };
    const { summary } = summarizeRemediation({
      profile: 'p', now: NOW, prev, next: { findings: {} }, resolvedFingerprints: ['gone', 'plain'],
      isIgnored: idx.entry, rules: [], remediationFileLoaded: true, uninspected: 0,
    });
    expect(summary.ignoredGoneTotal).toBe(1); // gone: accepted by the glob rule, then went away
    expect(summary.fixedThisRun).toBe(1); // plain: a real fix
  });

  it('two lines of the same ruleId + pathGlob count once in globRulesExpiringSoon, by the later expiry', () => {
    const soonTwice =
      'ignores:\n' + globRule('r', 'a*', iso(NOW.getTime() + 5 * DAY)) + globRule('r', 'a*', iso(NOW.getTime() + 10 * DAY));
    expect(buildIgnoreIndex(parseIgnores(soonTwice, NOW).rules, NOW).globRulesExpiringSoon).toBe(1);
    const renewed =
      'ignores:\n' + globRule('r', 'a*', iso(NOW.getTime() + 5 * DAY)) + globRule('r', 'a*', iso(NOW.getTime() + 90 * DAY));
    expect(buildIgnoreIndex(parseIgnores(renewed, NOW).rules, NOW).globRulesExpiringSoon).toBe(0);
  });
});

describe('run records: the new counts are optional, old records still read', () => {
  const base = {
    runAt: new Date('2026-11-10T00:00:00.000Z'),
    profile: 'p',
    findings: [],
    counts: { new: 0, continuing: 0, ignored: 0, resolved: 0 },
    baselineEntries: [],
    scannersRun: ['semgrep'],
    scannersSkipped: [],
    scannersFailed: [],
  };
  const oldRem = {
    holes: 2, tasked: 0, untriaged: 2, stalled: 0, ignored: 1, ignoredNoExpiry: 0, fixedThisRun: 0,
    fixedTotal: 0, ignoredGoneTotal: 0, foundTotal: 3, uninspected: 0, remediationFileLoaded: true,
  };

  it('a record without the three new counts validates and stays in the history', () => {
    const dir = mkdtempSync(join(tmpdir(), 'secscan-glob-hist-'));
    const old = buildRunRecord({ ...base, runAt: new Date('2026-11-09T00:00:00.000Z'), remediation: oldRem });
    expect(isRunRecord(old)).toBe(true);
    expect('ignoredByGlob' in old.remediation!).toBe(false);
    mkdirSync(join(dir, 'p', 'runs'), { recursive: true });
    writeFileSync(join(dir, 'p', 'runs', '2026-11-09T00-00-00.000Z.json'), JSON.stringify(old));
    const now = buildRunRecord({ ...base, remediation: { ...oldRem, holes: 1, untriaged: 1, ignoredByGlob: 4, ignoredButTasked: 1, globRulesExpiringSoon: 2 } });
    writeHistory(dir, now);
    const index = JSON.parse(readFileSync(join(dir, 'p', 'runs', 'index.json'), 'utf8'));
    expect(index.runs).toHaveLength(2);
    expect(index.headline.holesDelta).toBe(-1);
    expect(index.headline).toMatchObject({ ignoredByGlob: 4, ignoredButTasked: 1, globRulesExpiringSoon: 2 });
  });

  it('rejects a negative or non-integer new count, and the headline is null for old records', () => {
    expect(isRunRecord(buildRunRecord({ ...base, remediation: { ...oldRem, ignoredByGlob: -1 } }))).toBe(false);
    expect(isRunRecord(buildRunRecord({ ...base, remediation: { ...oldRem, globRulesExpiringSoon: 1.5 } }))).toBe(false);
    const h = buildHeadline([buildRunRecord({ ...base, remediation: oldRem })])!;
    expect(h.ignoredByGlob).toBeNull();
    const md = renderHistoryMarkdown('p', [buildRunRecord({ ...base, remediation: { ...oldRem, ignoredByGlob: 4, ignoredButTasked: 1, globRulesExpiringSoon: 2 } })]);
    expect(md).toContain('型で受け入れ 4');
    expect(md).toContain('task があるのに受け入れ 1');
    expect(md).toContain('14 日以内に期限が切れる型の規則 2');
  });
});

describe('remediation file: pathGlob is not supported', () => {
  it('rejects a match with pathGlob, even when path is also given', () => {
    const head = 'version: 1\nremediations:\n  - profile: p\n';
    const tail = '    task: https://x.example/1\n    since: 2026-11-09T00:00:00Z\n';
    expect(parseRemediations(`${head}    match: { ruleId: r, pathGlob: "a*" }\n${tail}`, NOW).ok).toBe(false);
    const both = parseRemediations(`${head}    match: { ruleId: r, path: a, pathGlob: "a*" }\n${tail}`, NOW);
    expect(both.ok).toBe(false);
    expect(both.errors.join('\n')).toContain('pathGlob');
    expect(parseRemediations(`${head}    match: { ruleId: r, path: a }\n${tail}`, NOW).ok).toBe(true);
  });
});

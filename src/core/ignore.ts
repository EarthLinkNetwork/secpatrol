// .secscan-ignore.yaml handling (ADR-0004 §3). Suppress known/accepted findings.
// Three rule kinds (ADR-0004 §3 (ii), Amendment 5):
//   - `fingerprint:` — pinpoint; suppresses exactly one finding identity.
//   - `match: {ruleId, path}` — wide; suppresses every finding of that rule at that path,
//     surviving fingerprint changes across tool versions (ADR-0004 stableId churn).
//   - `match: {ruleId, pathGlob}` — per-kind; `*` is the only wildcard (any characters, `/` and
//     `:` included). Must expire within GLOB_MAX_EXPIRY_DAYS.
// All require a reason and an expiry. An expired ignore is treated as absent
// (fail-closed: the finding re-surfaces as new/continuing).
import { createHash } from 'node:crypto';
import { parse as parseYaml } from 'yaml';
import type { Finding } from './finding.js';
import { matchKeyOf } from './state.js';

/** A pathGlob rule may not expire later than this many days after the table is read. */
export const GLOB_MAX_EXPIRY_DAYS = 180;
/** A pathGlob rule expiring within this many days counts in `globRulesExpiringSoon`. */
export const GLOB_EXPIRING_SOON_DAYS = 14;
const DAY_MS = 24 * 60 * 60 * 1000;

/**
 * Wide-match key (ADR-0004 §3 (ii)): a rule id scoped to a path. Exactly one of `path` (exact)
 * or `pathGlob` (`*` wildcard, Amendment 5) is set.
 */
export interface IgnoreMatch {
  ruleId: string;
  path?: string;
  pathGlob?: string;
}

/**
 * Whole-string match where `*` is zero or more of any character and every other character is
 * literal. No regex: two cursors, backtracking only to the last `*` — O(len(pattern) × len(s)).
 * Stateless, so calling it twice gives the same answer.
 */
export function globMatch(pattern: string, s: string): boolean {
  let p = 0;
  let i = 0;
  let starP = -1;
  let starI = 0;
  while (i < s.length) {
    if (p < pattern.length && pattern[p] === '*') {
      starP = p;
      p += 1;
      starI = i;
    } else if (p < pattern.length && pattern[p] === s[i]) {
      p += 1;
      i += 1;
    } else if (starP >= 0) {
      p = starP + 1;
      starI += 1;
      i = starI;
    } else {
      return false;
    }
  }
  while (p < pattern.length && pattern[p] === '*') p += 1;
  return p === pattern.length;
}

/**
 * Baseline key of a pathGlob rule: sha256("glob\0" ruleId \0 pathGlob) prefix. The `glob\0`
 * marker keeps it apart from matchKeyOf (path rules), and the two are looked up in separate tables.
 */
export function globKeyOf(ruleId: string, pathGlob: string): string {
  return createHash('sha256').update(`glob\0${ruleId}\0${pathGlob}`).digest('hex').slice(0, 16);
}

/**
 * A suppression rule. Exactly one of `fingerprint` (pinpoint) or `match` (wide) is set.
 */
export interface IgnoreRule {
  fingerprint?: string;
  match?: IgnoreMatch;
  reason: string;
  /** ISO date; null = never expires. */
  expires: string | null;
}

export interface IgnoreParseResult {
  ok: boolean;
  rules: IgnoreRule[];
  errors: string[];
}

/** Predicate: true iff the finding is suppressed by an active ignore rule. */
export type IgnorePredicate = (f: Finding) => boolean;

interface RawIgnoreDoc {
  version?: unknown;
  ignores?: unknown;
}

/** Parse the ignore file. Empty/absent content is valid (zero rules). */
export function parseIgnores(raw: string, now: Date = new Date()): IgnoreParseResult {
  const errors: string[] = [];
  let doc: RawIgnoreDoc | null;
  try {
    doc = parseYaml(raw) as RawIgnoreDoc | null;
  } catch (e) {
    return { ok: false, rules: [], errors: [`YAML parse error: ${(e as Error).message}`] };
  }
  if (doc === null || doc === undefined) return { ok: true, rules: [], errors: [] };
  const rawList = Array.isArray(doc.ignores) ? doc.ignores : [];
  if (!Array.isArray(doc.ignores) && doc.ignores !== undefined) {
    errors.push('ignores: must be a list');
  }
  const rules: IgnoreRule[] = [];
  rawList.forEach((item, i) => {
    if (item === null || typeof item !== 'object' || Array.isArray(item)) {
      errors.push(`ignores[${i}]: must be a mapping`);
      return;
    }
    const r = item as Record<string, unknown>;
    const fingerprint = typeof r['fingerprint'] === 'string' ? r['fingerprint'] : '';
    const reason = typeof r['reason'] === 'string' ? r['reason'] : '';
    const expiresRaw = r['expires'];
    const expires =
      typeof expiresRaw === 'string'
        ? expiresRaw
        : expiresRaw instanceof Date
          ? expiresRaw.toISOString()
          : null;

    // Exactly one of fingerprint / match must be present (ADR-0004 §3 (ii)).
    const hasFingerprint = fingerprint !== '';
    const hasMatchKey = r['match'] !== undefined;
    if (hasFingerprint === hasMatchKey) {
      errors.push(`ignores[${i}]: exactly one of fingerprint or match is required`);
      return;
    }

    let match: IgnoreMatch | undefined;
    if (hasMatchKey) {
      const m = (typeof r['match'] === 'object' && r['match'] !== null ? r['match'] : {}) as Record<
        string,
        unknown
      >;
      const ruleId = typeof m['ruleId'] === 'string' ? m['ruleId'] : '';
      const hasPath = m['path'] !== undefined;
      const hasGlob = m['pathGlob'] !== undefined;
      if (ruleId === '') {
        errors.push(`ignores[${i}]: match.ruleId is required`);
        return;
      }
      if (hasPath && hasGlob) {
        errors.push(`ignores[${i}]: match takes path or pathGlob, not both`);
        return;
      }
      const key = hasGlob ? 'pathGlob' : 'path';
      const value = typeof m[key] === 'string' ? (m[key] as string) : '';
      if (value === '') {
        errors.push(`ignores[${i}]: match.path or match.pathGlob is required (non-empty)`);
        return;
      }
      // NUL is the key separator (matchKeyOf / globKeyOf): reject it so keys stay unambiguous.
      if (ruleId.includes('\0') || value.includes('\0')) {
        errors.push(`ignores[${i}]: match values must not contain NUL characters`);
        return;
      }
      match = hasGlob ? { ruleId, pathGlob: value } : { ruleId, path: value };
    }

    if (reason === '') {
      errors.push(`ignores[${i}]: reason is required`);
      return;
    }
    // `expires` is mandatory for both rule forms (ADR-0004 §3 (ii)). An explicit
    // `expires: null` means "never expires"; an absent key is an operator error
    // (would otherwise be a silent permanent suppression).
    if (expiresRaw === undefined) {
      errors.push(`ignores[${i}]: expires is required (use null for no expiry)`);
      return;
    }
    // A number (e.g. `expires: 20270101`) or any other non-date value must not silently read as
    // "never expires".
    if (expiresRaw !== null && typeof expiresRaw !== 'string' && !(expiresRaw instanceof Date)) {
      errors.push(`ignores[${i}]: expires must be a date or null`);
      return;
    }
    if (expires !== null && Number.isNaN(Date.parse(expires))) {
      errors.push(`ignores[${i}]: expires is not a valid date`);
      return;
    }
    // Amendment 5: a pathGlob rule must expire, within GLOB_MAX_EXPIRY_DAYS of reading the table.
    // The gap only shrinks over time, so a table accepted once is never rejected later.
    if (match?.pathGlob !== undefined) {
      if (expires === null) {
        errors.push(`ignores[${i}]: a pathGlob rule needs an expiry date (null is not allowed)`);
        return;
      }
      if (Date.parse(expires) - now.getTime() > GLOB_MAX_EXPIRY_DAYS * DAY_MS) {
        errors.push(`ignores[${i}]: a pathGlob rule may expire at most ${GLOB_MAX_EXPIRY_DAYS} days ahead`);
        return;
      }
    }
    rules.push(hasFingerprint ? { fingerprint, reason, expires } : { match: match!, reason, expires });
  });
  return { ok: errors.length === 0, rules, errors };
}

/** True iff the rule has not expired at `now`. */
function isActive(r: IgnoreRule, now: Date): boolean {
  return r.expires === null || Date.parse(r.expires) > now.getTime();
}

/** Result of an entry match: whether the matching rule never expires, and whether a glob rule hit. */
export interface IgnoreEntryHit {
  noExpiry: boolean;
  byGlob: boolean;
}

/**
 * The same active rules, applied to a baseline entry (ADR-0007 §2, Amendment 1): fingerprint
 * rules match the entry's fingerprint, path rules its matchKey, glob rules its globKeys. Entries
 * without a matchKey / globKeys (older state, no path) are matched by fingerprint only.
 */
export type IgnoreEntryMatcher = (
  fingerprint: string,
  matchKey: string | undefined,
  globKeys?: readonly string[] | undefined,
) => IgnoreEntryHit | null;

export interface IgnoreIndex {
  /** Diff predicate: an active fingerprint, path or glob rule hits the finding. */
  predicate: IgnorePredicate;
  /** Baseline-entry matcher (carried-forward entries included). */
  entry: IgnoreEntryMatcher;
  /** Sorted keys of every active glob rule that hits the finding (empty without a path). */
  globKeysOf: (f: Finding) => string[];
  /**
   * Distinct active glob rules (ruleId + pathGlob) whose latest expiry falls within
   * GLOB_EXPIRING_SOON_DAYS. Duplicate lines of one rule count once, by their latest expiry.
   */
  globRulesExpiringSoon: number;
  /**
   * ADR-0008: the indexes (file order) of the active rules that hit a baseline entry — the same
   * rules and keys as `entry`, so it is non-empty exactly when `entry` returns a hit.
   */
  rulesOf: (fingerprint: string, matchKey: string | undefined, globKeys?: readonly string[] | undefined) => number[];
  /** Every rule read (expired ones included), in file order, for the dashboard's acceptance list. */
  rules: AcceptanceRuleInfo[];
}

/** One ignore rule as listed on the dashboard (ADR-0008). `index` is its position in the file. */
export interface AcceptanceRuleInfo {
  index: number;
  kind: 'fingerprint' | 'path' | 'pathGlob';
  ruleId?: string;
  /** The fingerprint, path or pathGlob the rule names. */
  target: string;
  reason: string;
  /** ISO date as written; null = never expires. */
  expires: string | null;
  active: boolean;
}

/**
 * The single place that decides (Amendment 5): built from one rule list and one `now`, so the
 * diff predicate, the keys stored in the baseline and the entry matcher always agree.
 */
export function buildIgnoreIndex(rules: IgnoreRule[], now: Date): IgnoreIndex {
  const fps = new Map<string, boolean>();
  const pathRules: { ruleId: string; path: string }[] = [];
  const pathKeys = new Map<string, boolean>();
  const globsByRule = new Map<string, { pattern: string; key: string }[]>();
  const globKeys = new Set<string>();
  const globLatestExpiry = new Map<string, number>();
  for (const r of rules) {
    if (!isActive(r, now)) continue;
    const noExpiry = r.expires === null;
    if (r.fingerprint !== undefined) {
      fps.set(r.fingerprint, (fps.get(r.fingerprint) ?? false) || noExpiry);
    } else if (r.match?.pathGlob !== undefined) {
      const key = globKeyOf(r.match.ruleId, r.match.pathGlob);
      const list = globsByRule.get(r.match.ruleId) ?? [];
      list.push({ pattern: r.match.pathGlob, key });
      globsByRule.set(r.match.ruleId, list);
      globKeys.add(key);
      const exp = r.expires === null ? Number.POSITIVE_INFINITY : Date.parse(r.expires);
      globLatestExpiry.set(key, Math.max(globLatestExpiry.get(key) ?? Number.NEGATIVE_INFINITY, exp));
    } else if (r.match?.path !== undefined) {
      pathRules.push({ ruleId: r.match.ruleId, path: r.match.path });
      const k = matchKeyOf(r.match.ruleId, r.match.path);
      pathKeys.set(k, (pathKeys.get(k) ?? false) || noExpiry);
    }
  }
  const globKeysOf = (f: Finding): string[] => {
    const path = f.location.path;
    if (path === undefined) return [];
    const globs = globsByRule.get(f.ruleId);
    if (globs === undefined) return [];
    const hit = new Set<string>();
    for (const g of globs) if (globMatch(g.pattern, path)) hit.add(g.key);
    return [...hit].sort();
  };
  const predicate: IgnorePredicate = (f) => {
    if (fps.has(f.fingerprint)) return true;
    const path = f.location.path;
    if (path === undefined) return false;
    if (pathRules.some((m) => m.ruleId === f.ruleId && m.path === path)) return true;
    return globKeysOf(f).length > 0;
  };
  const entry: IgnoreEntryMatcher = (fingerprint, matchKey, keys) => {
    const byGlob = Array.isArray(keys) && keys.some((k) => globKeys.has(k));
    if (fps.has(fingerprint)) return { noExpiry: fps.get(fingerprint)!, byGlob };
    if (matchKey !== undefined && pathKeys.has(matchKey)) return { noExpiry: pathKeys.get(matchKey)!, byGlob };
    // Glob rules always expire (Amendment 5), so a glob-only hit is never noExpiry.
    if (byGlob) return { noExpiry: false, byGlob: true };
    return null;
  };
  let expiringSoon = 0;
  for (const exp of globLatestExpiry.values()) {
    if (exp - now.getTime() <= GLOB_EXPIRING_SOON_DAYS * DAY_MS) expiringSoon += 1;
  }
  // Per-rule keys for rulesOf: the same keys the maps above are built from.
  const ruleKeys: { index: number; kind: 'fingerprint' | 'path' | 'pathGlob'; key: string }[] = [];
  const infos: AcceptanceRuleInfo[] = rules.map((r, index) => {
    const active = isActive(r, now);
    let kind: AcceptanceRuleInfo['kind'];
    let target: string;
    let key: string;
    if (r.fingerprint !== undefined) {
      kind = 'fingerprint';
      target = r.fingerprint;
      key = r.fingerprint;
    } else if (r.match?.pathGlob !== undefined) {
      kind = 'pathGlob';
      target = r.match.pathGlob;
      key = globKeyOf(r.match.ruleId, r.match.pathGlob);
    } else {
      kind = 'path';
      target = r.match?.path ?? '';
      key = matchKeyOf(r.match?.ruleId ?? '', target);
    }
    if (active) ruleKeys.push({ index, kind, key });
    return {
      index,
      kind,
      ...(r.match !== undefined ? { ruleId: r.match.ruleId } : {}),
      target,
      reason: r.reason,
      expires: r.expires,
      active,
    };
  });
  const rulesOf = (fingerprint: string, matchKey: string | undefined, keys?: readonly string[] | undefined): number[] => {
    const out: number[] = [];
    for (const k of ruleKeys) {
      const hit =
        k.kind === 'fingerprint'
          ? k.key === fingerprint
          : k.kind === 'path'
            ? matchKey !== undefined && k.key === matchKey
            : Array.isArray(keys) && keys.includes(k.key);
      if (hit) out.push(k.index);
    }
    return out;
  };
  return { predicate, entry, globKeysOf, globRulesExpiringSoon: expiringSoon, rulesOf, rules: infos };
}

/** Diff predicate over the active rules (see buildIgnoreIndex). */
export function activeIgnoreMatcher(rules: IgnoreRule[], now: Date): IgnorePredicate {
  return buildIgnoreIndex(rules, now).predicate;
}

/** Baseline-entry matcher over the active rules (see buildIgnoreIndex). */
export function activeIgnoreEntryMatcher(rules: IgnoreRule[], now: Date): IgnoreEntryMatcher {
  return buildIgnoreIndex(rules, now).entry;
}

// The full shape of a report.json as the dashboard uses it (ADR-0008 §1). Checked once when a
// profile is read: a profile with any value of the wrong type is left out as unreadable, so a
// broken value never reaches the page builder or the page script. Only the place (key names and
// array indexes) is returned — never a value, which can quote the file's content.

type Check = (v: unknown, at: string) => string | null;

const isObj = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);

const str: Check = (v, at) => (typeof v === 'string' ? null : at);
const num: Check = (v, at) => (typeof v === 'number' && Number.isFinite(v) ? null : at);
const int: Check = (v, at) => (Number.isInteger(v) ? null : at);
const bool: Check = (v, at) => (typeof v === 'boolean' ? null : at);
const oneOf =
  (...xs: readonly string[]): Check =>
  (v, at) =>
    typeof v === 'string' && xs.includes(v) ? null : at;
const opt =
  (c: Check): Check =>
  (v, at) =>
    v === undefined ? null : c(v, at);
const nullable =
  (c: Check): Check =>
  (v, at) =>
    v === null ? null : c(v, at);
const arr =
  (c: Check): Check =>
  (v, at) => {
    if (!Array.isArray(v)) return at;
    for (let i = 0; i < v.length; i++) {
      const p = c(v[i], `${at}[${i}]`);
      if (p !== null) return p;
    }
    return null;
  };
const obj =
  (fields: Record<string, Check>): Check =>
  (v, at) => {
    if (!isObj(v)) return at;
    for (const [k, c] of Object.entries(fields)) {
      const p = c(v[k], `${at}.${k}`);
      if (p !== null) return p;
    }
    return null;
  };
const record =
  (c: Check): Check =>
  (v, at) => {
    if (!isObj(v)) return at;
    for (const [k, x] of Object.entries(v)) {
      const p = c(x, `${at}.${k}`);
      if (p !== null) return p;
    }
    return null;
  };

const SEVERITY = oneOf('critical', 'high', 'medium', 'low', 'info');

const FINDING = obj({
  fingerprint: str,
  scanner: str,
  ruleId: str,
  title: str,
  severity: SEVERITY,
  priority: num,
  location: obj({ path: opt(str), line: opt(int), url: opt(str) }),
  package: opt(obj({ name: str, version: str, vulnId: str })),
  kev: opt(bool),
  epss: opt(num),
  message: opt(str),
  scope: opt(str),
  diffState: opt(oneOf('new', 'resolved', 'continuing', 'ignored', 'excluded')),
  notes: opt(arr(str)),
  firstSeen: opt(str),
  acceptedBy: opt(arr(int)),
  remediation: opt(obj({ task: str, since: str, due: opt(str), stalled: opt(bool) })),
});

const SKIPPED = obj({ scanner: str, reason: str });

const REPORT = obj({
  profile: str,
  generatedAt: str,
  findings: arr(FINDING),
  counts: obj({ new: int, continuing: int, ignored: int, resolved: int, excluded: opt(int) }),
  scannersRun: arr(str),
  scannersSkipped: arr(SKIPPED),
  scannersFailed: arr(SKIPPED),
  uninspectedScopes: opt(
    arr(
      obj({
        scanner: str,
        scope: str,
        reason: opt(
          obj({ kind: str, actions: opt(arr(str)), operations: opt(arr(str)), code: opt(str), sample: opt(str), errors: opt(num) }),
        ),
      }),
    ),
  ),
  excludedByDesign: opt(arr(obj({ scanner: str, kind: str, name: str, reason: str, scopes: opt(arr(str)) }))),
  crossCheckNotes: opt(arr(str)),
  scannerNotes: opt(arr(obj({ scanner: str, note: str }))),
  scannersDisabled: opt(arr(str)),
  executedChecks: opt(record(num)),
  acceptance: opt(
    obj({
      rules: arr(
        obj({ index: int, kind: str, ruleId: opt(str), target: str, reason: str, expires: nullable(str), active: bool, hits: num, hitsExcluded: opt(num) }),
      ),
    }),
  ),
  carriedForward: opt(
    arr(obj({ scanner: str, scope: opt(str), severity: str, holes: num, ignored: num, tasked: num, stalled: num, excluded: opt(num) })),
  ),
  excludedPaths: opt(
    arr(obj({ glob: str, reason: str, total: num, newCount: num, bySeverity: record(num), byScanner: record(num) })),
  ),
  excludedPathsSummary: opt(obj({ excluded: num, repoFindings: num, overHalf: bool, returned: num })),
});

/** null when every value the dashboard uses has its type; otherwise the first wrong place (e.g. `findings[3].ruleId`). */
export function reportShapeProblem(v: unknown): string | null {
  const p = REPORT(v, '');
  return p === null ? null : p.replace(/^\./, '') || '(全体)';
}

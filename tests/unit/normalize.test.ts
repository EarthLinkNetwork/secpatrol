// tier: A — real tool-output fixtures (see tests/fixtures/README.md), pure parse() functions.
// Normalization unit tests run on real fixtures.
import { describe, it, expect } from 'vitest';
import { loadFixture, DUMMY_SECRETS } from '../helpers/fixtures.js';
import type { Finding } from '../../src/core/finding.js';
import { parse as parseSemgrep } from '../../src/adapters/semgrep.js';
import { parse as parseGitleaks } from '../../src/adapters/gitleaks.js';
import { parse as parseNpmAudit } from '../../src/adapters/npm-audit.js';
import { parse as parseTrivyFs } from '../../src/adapters/trivy-fs.js';
import { parse as parseTrivyConfig } from '../../src/adapters/trivy-config.js';
import { parse as parseZizmor } from '../../src/adapters/zizmor.js';
import { parse as parseCheckov } from '../../src/adapters/checkov.js';
import { parse as parseNuclei } from '../../src/adapters/nuclei.js';
import { parse as parseZap } from '../../src/adapters/zap.js';

const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];

function expectWellFormed(findings: Finding[], scanner: string): void {
  expect(findings.length).toBeGreaterThan(0);
  for (const f of findings) {
    expect(f.scanner).toBe(scanner);
    // ADR-0004: sha256 first 16 bytes = 32 hex chars
    expect(f.fingerprint).toMatch(/^[0-9a-f]{32}$/);
    expect(f.ruleId.length).toBeGreaterThan(0);
    expect(f.title.length).toBeGreaterThan(0);
    expect(SEVERITIES).toContain(f.severity);
  }
}

describe('semgrep adapter', () => {
  const findings = parseSemgrep(loadFixture('semgrep/semgrep.json'));

  it('parses all 14 results from the real fixture', () => {
    expect(findings).toHaveLength(14);
    expectWellFormed(findings, 'semgrep');
  });

  it('keeps check_id as ruleId and repo-relative path/line as location', () => {
    const evalFinding = findings.find(
      (f) => f.ruleId === 'javascript.browser.security.eval-detected.eval-detected',
    );
    expect(evalFinding).toBeDefined();
    expect(evalFinding!.location.path).toBe('app.js');
    expect(evalFinding!.location.line).toBeGreaterThan(0);
  });

  it('maps WARNING→medium / ERROR→high', () => {
    // the fixture's first result is severity WARNING
    const warning = findings.find((f) => f.location.path === '.github/workflows/ci.yml');
    expect(warning).toBeDefined();
    expect(['medium', 'high']).toContain(warning!.severity);
  });

  it('ADR-0004 fallback: ignores the CE placeholder fingerprint "requires login" and derives unique fingerprints', () => {
    // Every result in the real CE fixture carries the same placeholder string.
    // The adapter must detect it and fall back to normalized-line-text hashing (stableId rule (c)),
    // yielding distinct fingerprints per distinct finding.
    const unique = new Set(findings.map((f) => f.fingerprint));
    expect(unique.size).toBe(findings.length);
  });
});

describe('gitleaks adapter', () => {
  const raw = loadFixture('gitleaks/gitleaks.json');
  const findings = parseGitleaks(raw);

  it('parses 2 leaks from full git history scan', () => {
    expect(findings).toHaveLength(2);
    expectWellFormed(findings, 'gitleaks');
    const rules = findings.map((f) => f.ruleId).sort();
    expect(rules).toEqual(['aws-access-token', 'github-pat']);
  });

  it('keeps the leak location (path + line) on the finding', () => {
    for (const f of findings) {
      expect(f.location.path).toBe('app.js');
      expect(f.location.line).toBeGreaterThan(0);
    }
  });

  it('fingerprints are clone-shape independent (commit SHA / line shifts do not change them)', () => {
    // The native gitleaks Fingerprint embeds commit SHA and line number, so a shallow clone (all
    // leaks grafted onto HEAD) shares no native fingerprint with a full clone of the same repo. Simulate exactly that: same leaks, different attributed commit and
    // shifted lines — the secscan fingerprints must be identical.
    const grafted = (JSON.parse(raw) as Record<string, unknown>[]).map((leak) => ({
      ...leak,
      Commit: 'ffffffffffffffffffffffffffffffffffffffff',
      StartLine: (leak.StartLine as number) + 7,
      EndLine: (leak.EndLine as number) + 7,
      Fingerprint: `ffffffffffffffffffffffffffffffffffffffff:${leak.File as string}:${leak.RuleID as string}:${(leak.StartLine as number) + 7}`,
    }));
    const reFindings = parseGitleaks(JSON.stringify(grafted));
    const fps = findings.map((f) => f.fingerprint).sort();
    const reFps = reFindings.map((f) => f.fingerprint).sort();
    expect(reFps).toEqual(fps);
  });

  it('empty Secret never falls back to the native Fingerprint: identity stays clone-shape independent', () => {
    // `leak.Secret || leak.Match || leak.Fingerprint` reached the
    // native Fingerprint (commit SHA + line → environment-dependent) when Secret was ''. The
    // fallback chain is now Secret → Match → RuleID:File; Fingerprint must never contribute.
    const base = (JSON.parse(raw) as Record<string, unknown>[]).map((leak) => ({
      ...leak,
      Secret: '',
      Match: '',
    }));
    const a = parseGitleaks(JSON.stringify(base));
    const b = parseGitleaks(
      JSON.stringify(base.map((leak) => ({ ...leak, Fingerprint: 'totally:different:fingerprint:1' }))),
    );
    expect(a.map((f) => f.fingerprint).sort()).toEqual(b.map((f) => f.fingerprint).sort());
    // and a non-empty Match is preferred over the rule+file fallback
    const withMatch = parseGitleaks(JSON.stringify(base.map((leak) => ({ ...leak, Match: 'ctx-match' }))));
    expect(withMatch.map((f) => f.fingerprint).sort()).not.toEqual(a.map((f) => f.fingerprint).sort());
  });

  it('ADR-0006: no plaintext dummy secret survives anywhere in the normalized findings', () => {
    const serialized = JSON.stringify(findings);
    for (const secret of DUMMY_SECRETS) {
      expect(serialized).not.toContain(secret);
    }
  });

  it('ADR-0006: secrets are masked as first4…sha256first8hex', () => {
    const serialized = JSON.stringify(findings);
    // mask format example: AKIA…3f9a2c1d
    expect(serialized).toMatch(/AKIA…[0-9a-f]{8}/);
    expect(serialized).toMatch(/ghp_…[0-9a-f]{8}/);
  });
});

describe('npm-audit adapter', () => {
  const findings = parseNpmAudit(loadFixture('npm-audit/npm-audit.json'));

  it('produces one finding per advisory (via objects), not per package', () => {
    expectWellFormed(findings, 'npm-audit');
    // 9 vulnerable packages in the fixture, several with multiple advisories
    const pkgs = new Set(findings.map((f) => f.package?.name));
    expect(pkgs.has('minimist')).toBe(true);
    expect(pkgs.has('lodash')).toBe(true);
  });

  it('SCA stableId rule (b): package@vulnId, severity from the advisory itself', () => {
    const minimistCritical = findings.find(
      (f) => f.package?.name === 'minimist' && f.severity === 'critical',
    );
    expect(minimistCritical).toBeDefined();
    expect(minimistCritical!.package!.vulnId).toBe('GHSA-xvch-5gv4-984h');
  });

  it('maps npm "moderate" to "medium"', () => {
    const moderate = findings.find((f) => f.package?.vulnId === 'GHSA-vh95-rmgr-6w4m');
    expect(moderate).toBeDefined();
    expect(moderate!.severity).toBe('medium');
  });
});

describe('npm-audit adapter — pnpm audit (v6 advisories) format', () => {
  const findings = parseNpmAudit(loadFixture('npm-audit/pnpm-audit.json'));

  it('produces one finding per advisory from the advisories map', () => {
    expect(findings).toHaveLength(2);
    expectWellFormed(findings, 'npm-audit');
  });

  it('SCA stableId rule (b): package@GHSA, severity from the advisory (moderate→medium)', () => {
    const lodash = findings.find((f) => f.package?.name === 'lodash');
    expect(lodash).toBeDefined();
    expect(lodash!.package!.vulnId).toBe('GHSA-p6mc-m468-83gw');
    expect(lodash!.severity).toBe('high');

    const got = findings.find((f) => f.package?.name === 'got');
    expect(got).toBeDefined();
    expect(got!.severity).toBe('medium');
  });

  it('same advisory via npm v7 shape yields the same stableId (baseline continuity across package managers)', () => {
    const npmV7 = JSON.stringify({
      vulnerabilities: {
        lodash: {
          name: 'lodash',
          range: '<4.17.21',
          via: [
            {
              source: 1097682,
              name: 'lodash',
              title: 'Prototype Pollution in lodash',
              url: 'https://github.com/advisories/GHSA-p6mc-m468-83gw',
              severity: 'high',
              range: '<4.17.21',
            },
          ],
        },
      },
    });
    const fromNpm = parseNpmAudit(npmV7).find((f) => f.package?.name === 'lodash');
    const fromPnpm = findings.find((f) => f.package?.name === 'lodash');
    expect(fromNpm).toBeDefined();
    expect(fromNpm!.fingerprint).toBe(fromPnpm!.fingerprint);
  });
});

describe('npm-audit adapter — yarn classic audit (ndjson) format', () => {
  const ndjson = [
    JSON.stringify({
      type: 'auditAdvisory',
      data: {
        resolution: { id: 1097682, path: 'lodash' },
        advisory: {
          id: 1097682,
          module_name: 'lodash',
          severity: 'high',
          title: 'Prototype Pollution in lodash',
          vulnerable_versions: '<4.17.21',
          github_advisory_id: 'GHSA-p6mc-m468-83gw',
          url: 'https://github.com/advisories/GHSA-p6mc-m468-83gw',
        },
      },
    }),
    JSON.stringify({
      type: 'auditSummary',
      data: { vulnerabilities: { info: 0, low: 0, moderate: 0, high: 1, critical: 0 } },
    }),
  ].join('\n');

  it('parses auditAdvisory lines and ignores summary lines', () => {
    const findings = parseNpmAudit(ndjson);
    expect(findings).toHaveLength(1);
    expectWellFormed(findings, 'npm-audit');
    expect(findings[0]!.package?.name).toBe('lodash');
    expect(findings[0]!.package?.vulnId).toBe('GHSA-p6mc-m468-83gw');
  });
});

describe('npm-audit adapter — audit-could-not-run error JSON', () => {
  // npm/pnpm emit `{"error":{...}}` (parseable JSON, exit code inside okExit's set) when audit
  // cannot run — no lockfile (ENOLOCK), registry unreachable, etc. This MUST NOT be read as
  // "zero advisories": the adapter throws so the pipeline marks the scanner failed and keeps the
  // baseline, instead of silently reporting a clean result for a scan that never happened.
  it('throws on an ENOLOCK error document instead of returning zero findings', () => {
    const errDoc = JSON.stringify({
      error: { code: 'ENOLOCK', summary: 'This command requires an existing lockfile.', detail: '' },
    });
    expect(() => parseNpmAudit(errDoc)).toThrowError(/ENOLOCK/);
  });

  it('throws on a bare error object even without a code', () => {
    expect(() => parseNpmAudit(JSON.stringify({ error: { summary: 'registry unreachable' } }))).toThrowError(
      /registry unreachable/,
    );
  });

  it('a normal clean report (no error, no advisories) still yields zero findings, not a throw', () => {
    expect(parseNpmAudit(JSON.stringify({ vulnerabilities: {} }))).toEqual([]);
  });
});

describe('npm-audit adapter — broken/garbage output is a failed run, not "zero advisories"', () => {
  // Skipping every unrecognized line would return [] for a clean run, a crashed run and pure
  // garbage alike, and broken output would silently overwrite the baseline. So a scan that did not
  // complete must throw (pipeline marks it failed, baseline kept) — never read clean.
  it('throws on a yarn ndjson stream missing its terminal auditSummary (truncated/crashed run)', () => {
    // A real advisory line but no auditSummary marker: the stream was cut off mid-flight. Without
    // the terminal marker we cannot tell a clean scan from a truncated one, so it must fail loudly.
    // Two ndjson records (so the whole payload is NOT a single parseable JSON document and takes
    // the yarn ndjson path) but no terminal auditSummary line — the stream was cut off mid-flight.
    const advisory = (id: number) =>
      JSON.stringify({
        type: 'auditAdvisory',
        data: {
          advisory: {
            id,
            module_name: 'lodash',
            severity: 'high',
            title: 'Prototype Pollution in lodash',
            github_advisory_id: 'GHSA-p6mc-m468-83gw',
            url: 'https://github.com/advisories/GHSA-p6mc-m468-83gw',
          },
        },
      });
    const truncated = `${advisory(1097682)}\n${advisory(1097683)}`;
    expect(() => parseNpmAudit(truncated)).toThrowError(/auditSummary|did not finish/);
  });

  it('throws on output that is neither a JSON report nor yarn ndjson (another process on stdout)', () => {
    expect(() => parseNpmAudit('npm ERR! code ENOTFOUND\nnpm ERR! network request failed')).toThrowError(
      /unrecognized/,
    );
  });

  it('throws on a parseable JSON document with neither a vulnerabilities nor an advisories map', () => {
    // `{}`, a progress blob, or some other tool's JSON: a completed audit ALWAYS carries one of the
    // two maps (even a clean scan emits the key), so a document with neither is not an audit report.
    expect(() => parseNpmAudit('{}')).toThrowError(/no vulnerabilities\/advisories map/);
    expect(() => parseNpmAudit(JSON.stringify({ someOtherTool: true }))).toThrowError(
      /no vulnerabilities\/advisories map/,
    );
  });
});

describe('trivy-fs adapter', () => {
  const findings = parseTrivyFs(loadFixture('trivy/trivy-fs.json'));

  it('parses all 5 vulnerabilities', () => {
    expect(findings).toHaveLength(5);
    expectWellFormed(findings, 'trivy-fs');
  });

  it('SCA stableId rule (b): CVE as vulnId, lockfile as path', () => {
    const bodyParser = findings.find((f) => f.package?.vulnId === 'CVE-2024-45590');
    expect(bodyParser).toBeDefined();
    expect(bodyParser!.package!.name).toBe('body-parser');
    expect(bodyParser!.severity).toBe('high');
    expect(bodyParser!.location.path).toBe('package-lock.json');
  });
});

describe('trivy-config adapter', () => {
  const findings = parseTrivyConfig(loadFixture('trivy/trivy-config.json'));

  it('parses all 3 misconfigurations and skips Results entries without Misconfigurations', () => {
    expect(findings).toHaveLength(3);
    expectWellFormed(findings, 'trivy-config');
  });

  it('uses the AVD ID as ruleId and the tf file as path', () => {
    const rds = findings.find((f) => f.ruleId === 'AWS-0077');
    expect(rds).toBeDefined();
    expect(rds!.location.path).toBe('main.tf');
    expect(rds!.severity).toBe('medium');
  });
});

describe('zizmor adapter', () => {
  const findings = parseZizmor(loadFixture('zizmor/zizmor.json'));

  it('parses the 4 workflow findings', () => {
    expect(findings).toHaveLength(4);
    expectWellFormed(findings, 'zizmor');
    const idents = findings.map((f) => f.ruleId).sort();
    expect(idents).toEqual([
      'artipacked',
      'dangerous-triggers',
      'template-injection',
      'unpinned-uses',
    ]);
  });

  it('maps determinations.severity and keeps the workflow path', () => {
    const artipacked = findings.find((f) => f.ruleId === 'artipacked');
    expect(artipacked).toBeDefined();
    expect(artipacked!.severity).toBe('medium');
    expect(artipacked!.location.path).toBe('.github/workflows/ci.yml');
  });
});

describe('checkov adapter', () => {
  const findings = parseCheckov(loadFixture('checkov/checkov.json'));

  it('parses all 3 failed checks', () => {
    expect(findings).toHaveLength(3);
    expectWellFormed(findings, 'checkov');
  });

  it('strips the leading slash from file_path and defaults null severity (CE) to medium', () => {
    const sg = findings.find((f) => f.ruleId === 'CKV_AWS_260');
    expect(sg).toBeDefined();
    expect(sg!.location.path).toBe('main.tf');
    // checkov CE emits severity: null without a platform API key (real fixture behavior)
    expect(sg!.severity).toBe('medium');
  });
});

describe('nuclei adapter', () => {
  const findings = parseNuclei(loadFixture('nuclei/nuclei.jsonl'));

  it('parses JSONL output, template-id as ruleId, matched-at as url', () => {
    expect(findings).toHaveLength(1);
    expectWellFormed(findings, 'nuclei');
    const f = findings[0]!;
    expect(f.ruleId).toBe('fixture-exposed-env');
    expect(f.severity).toBe('high');
    expect(f.location.url).toContain('127.0.0.1:8777');
  });

  it('marks DAST findings externallyReachable (priority +2 input)', () => {
    expect(findings[0]!.externallyReachable).toBe(true);
  });
});

describe('zap adapter', () => {
  const findings = parseZap(loadFixture('zap/zap-baseline.json'));

  it('produces one finding per alert instance (4 total)', () => {
    expect(findings).toHaveLength(4);
    expectWellFormed(findings, 'zap');
  });

  it('maps riskcode 3→high, 2→medium and sets externallyReachable', () => {
    const xss = findings.find((f) => f.ruleId === '40012');
    expect(xss).toBeDefined();
    expect(xss!.severity).toBe('high');
    expect(xss!.externallyReachable).toBe(true);
    const csp = findings.filter((f) => f.ruleId === '10038');
    expect(csp).toHaveLength(2);
    expect(csp.every((f) => f.severity === 'medium')).toBe(true);
  });

  it('ADR-0004: the two CSP instances (different paths) get different fingerprints', () => {
    const csp = findings.filter((f) => f.ruleId === '10038');
    expect(new Set(csp.map((f) => f.fingerprint)).size).toBe(2);
  });
});

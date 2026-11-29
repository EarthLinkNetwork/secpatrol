// tier: A — ADR-0006 applied to the dashboard (ADR-0008 §9, §10). (1) The planted secrets of
// the fixtures, run through the real pipeline into a store, never reach the page — including a
// broken gitleaks output whose JSON.parse error and an exec stderr tail quote a secret: the
// report.json reason carries it, the page does not. (2) --mask-ids leaves no account id, ARN,
// task URL, acceptance reason or AI note, and the counts and filters stay the same.
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildDashboardData } from '../../src/dashboard/data.js';
import { loadStore } from '../../src/dashboard/load.js';
import { createMasker, maskNet } from '../../src/dashboard/mask.js';
import { renderDashboardHtml } from '../../src/dashboard/render.js';
import type { ScanExecutor } from '../../src/core/pipeline.js';
import { loadFixture, DUMMY_SECRETS } from '../helpers/fixtures.js';
import {
  awsItems,
  FAKE_ACCOUNT,
  FAKE_BUCKET_ARN,
  FAKE_FN_ARN,
  FAKE_ROLE_ARN,
  profileWith,
  prowlerExecutor,
  runInto,
} from '../helpers/dashboard-store.js';

const T1 = new Date('2026-11-10T09:00:00.000Z');
const T2 = new Date('2026-11-11T08:00:00.000Z');
const NOW = new Date('2026-11-11T09:00:00.000Z');
const SEMGREP_SECRET = 'SemgrepLeak_s3cr3t_9f8e7d6c5b4a';
const PLANTED = [...DUMMY_SECRETS, 'SuperSecret123!', SEMGREP_SECRET, 'fixturepass123'];
const STDERR_SECRET = 'ghp_FICTIONALstderrTOKEN0000000000000000';

let root: string;
let stateDir: string;

const secretsExecutor: ScanExecutor = {
  async run(scanner) {
    if (scanner === 'semgrep') return { scanner, ok: true, raw: loadFixture('semgrep/semgrep-secret.json') };
    if (scanner === 'gitleaks') return { scanner, ok: true, raw: loadFixture('gitleaks/gitleaks.json') };
    if (scanner === 'checkov') return { scanner, ok: true, raw: loadFixture('checkov/checkov.json') };
    if (scanner === 'trivy_config') return { scanner, ok: true, raw: loadFixture('trivy/trivy-config.json') };
    return { scanner, ok: false, skippedReason: 'not under test' };
  },
};

// gitleaks prints a secret where JSON was expected: the adapter's JSON.parse error quotes it.
const brokenExecutor: ScanExecutor = {
  async run(scanner) {
    if (scanner === 'gitleaks') return { scanner, ok: true, raw: `${DUMMY_SECRETS[0]} is not json` };
    if (scanner === 'semgrep') return { scanner, ok: false, failedReason: `semgrep exited 2: token=${STDERR_SECRET}` };
    return { scanner, ok: false, skippedReason: 'not under test' };
  },
};

beforeAll(async () => {
  root = mkdtempSync(join(tmpdir(), 'secscan-dash-sec-'));
  stateDir = join(root, 'state');
  await runInto({ stateDir, outDir: join(root, 'o1'), name: 'planted', profile: profileWith(['semgrep', 'gitleaks', 'checkov', 'trivy_config']), executor: secretsExecutor, now: T2 });
  await runInto({ stateDir, outDir: join(root, 'o2'), name: 'broken', profile: profileWith(['semgrep', 'gitleaks']), executor: brokenExecutor, now: T2 });

  const aws = profileWith(['prowler']);
  await runInto({ stateDir, outDir: join(root, 'o3'), name: 'aws', profile: aws, executor: prowlerExecutor({ items: awsItems() }), now: T1 });
  const items = awsItems().filter((i) => i.service !== 'lambda');
  await runInto({
    stateDir,
    outDir: join(root, 'o3'),
    name: 'aws',
    profile: aws,
    executor: prowlerExecutor({ items, carryForwardScopes: ['lambda:us-east-1'] }),
    now: T2,
    ignoreYaml: `ignores:\n  - match: { ruleId: iam_role_admin, path: "${FAKE_ROLE_ARN}" }\n    reason: "fictional ACCEPT-REASON-MARKER for ${FAKE_ACCOUNT}"\n    expires: 2026-11-15T00:00:00Z\n`,
    remediationYaml: `remediations:\n  - profile: aws\n    match: { ruleId: s3_bucket_public_access, path: "${FAKE_BUCKET_ARN}" }\n    task: https://tasks.example.invalid/fictional/TASK-URL-MARKER\n    since: 2026-11-10T09:00:00Z\n`,
  });
});

afterAll(() => rmSync(root, { recursive: true, force: true }));

describe('no planted secret reaches the dashboard (ADR-0006 on the page)', () => {
  it('the broken outputs really carry the secret in report.json (guards the test itself)', () => {
    const report = readFileSync(join(stateDir, 'broken', 'reports', 'report.json'), 'utf8');
    expect(report).toContain(DUMMY_SECRETS[0]!.slice(0, 10));
    expect(report).toContain(STDERR_SECRET);
  });

  it('the page has none of them, masked or not', () => {
    for (const mask of [false, true]) {
      const html = renderDashboardHtml(
        buildDashboardData(loadStore(stateDir), { now: NOW, ...(mask ? { masker: createMasker() } : {}) }),
      );
      for (const s of [...PLANTED, STDERR_SECRET, DUMMY_SECRETS[0]!.slice(0, 10)]) {
        expect(html, `${mask ? 'masked' : 'plain'}: ${s.slice(0, 4)}…`).not.toContain(s);
      }
      // The reasons are still shown by category and head.
      expect(html).toContain('output parse failed');
      expect(html).toContain('semgrep exited 2');
    }
  });

  it('never embeds raw', () => {
    const d = buildDashboardData(loadStore(stateDir), { now: NOW });
    for (const f of d.findings) expect(Object.keys(f)).not.toContain('raw');
  });
});

describe('--mask-ids (ADR-0008 §10)', () => {
  function withNote() {
    const loaded = loadStore(stateDir);
    const aws = loaded.find((l) => l.name === 'aws')!.report!;
    aws.findings[0]!.notes = [`ai-reverify (fictional/model): looks real — AI-NOTE-MARKER ${FAKE_ACCOUNT}`];
    return loaded;
  }

  it('the unmasked page does contain the identifiers (guards the test itself)', () => {
    const html = renderDashboardHtml(buildDashboardData(withNote(), { now: NOW }));
    for (const s of [FAKE_ACCOUNT, FAKE_BUCKET_ARN, 'TASK-URL-MARKER', 'ACCEPT-REASON-MARKER', 'AI-NOTE-MARKER']) expect(html).toContain(s);
  });

  it('leaves no account id, ARN, task URL, acceptance reason or AI note', () => {
    const html = renderDashboardHtml(buildDashboardData(withNote(), { now: NOW, masker: createMasker() }));
    for (const s of [FAKE_ACCOUNT, FAKE_BUCKET_ARN, FAKE_ROLE_ARN, FAKE_FN_ARN, 'fictional-bucket-alpha', 'fictional-role', 'fictional-fn', 'TASK-URL-MARKER', 'tasks.example.invalid', 'ACCEPT-REASON-MARKER', 'AI-NOTE-MARKER']) {
      expect(html, s).not.toContain(s);
    }
    expect(html).toContain('--mask-ids で作った画面です');
  });

  it('keeps the counts, groups and filters identical to the unmasked page', () => {
    const plain = buildDashboardData(withNote(), { now: NOW });
    const masked = buildDashboardData(withNote(), { now: NOW, masker: createMasker() });
    expect(masked.groups.map((g) => [g.profile, g.scanner, g.ruleId, g.total, g.cells])).toEqual(plain.groups.map((g) => [g.profile, g.scanner, g.ruleId, g.total, g.cells]));
    expect(masked.verdicts).toEqual(plain.verdicts);
    expect(masked.profiles.map((p) => [p.headline, p.counts, p.reconcile])).toEqual(plain.profiles.map((p) => [p.headline, p.counts, p.reconcile]));
    expect(masked.findings.map((f) => [f.g, f.sev, f.st, f.pr, f.acc])).toEqual(plain.findings.map((f) => [f.g, f.sev, f.st, f.pr, f.acc]));
    // The same value gets the same mark within one page (distinct locations stay distinct).
    expect(new Set(masked.findings.map((f) => f.fp)).size).toBe(new Set(plain.findings.map((f) => f.fp)).size);
    const awsMasked = masked.findings.filter((f) => masked.groups[f.g]!.profile === 'aws').map((f) => f.loc);
    for (const loc of awsMasked) expect(loc).toMatch(/^arn:aws:[a-z0-9-]+:[a-z0-9-]*:(\*{12})?:id:[0-9a-f]{8}$/);
    expect(masked.findings.every((f) => f.msg === null && f.notes.length === 0)).toBe(true);
  });

  it('the final net touches string values only, and marks change with the key', () => {
    const m = createMasker(Buffer.alloc(32, 1));
    expect(maskNet({ n: 123456789012, s: `acct ${FAKE_ACCOUNT} and ${FAKE_ROLE_ARN} end`, fp: 'a1b2c3d4e5f6a7b8c9d0', id: 'x210987654321' }, m)).toEqual({
      n: 123456789012,
      s: `acct ************ and ${m.id(FAKE_ROLE_ARN)} end`,
      fp: 'a1b2c3d4e5f6a7b8c9d0',
      id: 'x210987654321',
    });
    expect(m.id(FAKE_ROLE_ARN)).toMatch(/^arn:aws:iam::\*{12}:id:[0-9a-f]{8}$/);
    expect(m.id(m.id(FAKE_ROLE_ARN))).toBe(m.id(FAKE_ROLE_ARN));
    expect(createMasker(Buffer.alloc(32, 2)).id('x')).not.toBe(m.id('x'));
  });
});

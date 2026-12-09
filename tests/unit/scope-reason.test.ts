// tier: A — why an AWS scope was not inspected: the ERROR message is classified into a kind,
// the IAM actions / operations / error code are pulled out, and the sample has identifiers
// masked. Every ARN, account ID and resource name below is fictional.
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { parseProwlerErrorLog } from '../../src/cspm/prowler-runner.js';
import { classifyKind, maskSample, reasonFromMessage, REASON_SAMPLE_MAX } from '../../src/cspm/scope-reason.js';
import { runScan, type ScanExecResult, type ScanExecutor } from '../../src/core/pipeline.js';
import { emptyState } from '../../src/core/state.js';
import { parseConfig } from '../../src/config/schema.js';
import { renderMarkdown } from '../../src/report/markdown.js';

const FAKE_ACCOUNT = '111122223333';
const FAKE_ROLE_ARN = `arn:aws:sts::${FAKE_ACCOUNT}:assumed-role/example-audit/ExampleSession`;

function errLine(module: string, message: string): string {
  return JSON.stringify({ timestamp: '2026-11-10 03:49:00,000', level: 'ERROR', module, message });
}

const LAMBDA_DENIED = errLine(
  'awslambda_service',
  `us-east-1 -- ClientError[123]: An error occurred (AccessDeniedException) when calling the ListFunctions operation: User: ${FAKE_ROLE_ARN} is not authorized to perform: lambda:ListFunctions on resource: arn:aws:lambda:us-east-1:${FAKE_ACCOUNT}:function:ExampleSecretFn because no identity-based policy allows the lambda:ListFunctions action`,
);
const MACIE_OFF = errLine(
  'macie_service',
  'ap-northeast-1 -- ClientError[77]: An error occurred (AccessDeniedException) when calling the GetMacieSession operation: Macie is not enabled.',
);
const TA_SUBSCRIPTION = errLine(
  'trustedadvisor_service',
  'us-east-1 -- ClientError[41]: An error occurred (SubscriptionRequiredException) when calling the DescribeTrustedAdvisorChecks operation: AWS Premium Support Subscription is required to use this service.',
);
const ENDPOINT = errLine(
  'appstream_service',
  'us-west-2 -- EndpointConnectionError[55]: Could not connect to the endpoint URL: "https://appstream2.us-west-2.amazonaws.com/"',
);
const THROTTLED = errLine(
  'cloudwatch_service',
  'ap-northeast-1 -- ClientError[90]: An error occurred (ThrottlingException) when calling the DescribeAlarms operation (reached max retries: 4): Rate exceeded',
);
const PY_ERROR = errLine('glue_service', "us-east-1 -- KeyError[12]: 'DatabaseList'");

describe('classifyKind', () => {
  it('classifies the typical Prowler ERROR messages', () => {
    expect(classifyKind(JSON.parse(LAMBDA_DENIED).message)).toBe('access-denied');
    // Macie answers with AccessDeniedException but the cause is "not enabled" -> opt-in.
    expect(classifyKind(JSON.parse(MACIE_OFF).message)).toBe('opt-in-required');
    expect(classifyKind(JSON.parse(TA_SUBSCRIPTION).message)).toBe('opt-in-required');
    expect(classifyKind(JSON.parse(ENDPOINT).message)).toBe('endpoint-unavailable');
    expect(classifyKind(JSON.parse(THROTTLED).message)).toBe('throttling');
    expect(classifyKind(JSON.parse(PY_ERROR).message)).toBe('other');
  });
});

describe('reasonFromMessage', () => {
  it('pulls out the IAM action, the operation and the error code, and masks the sample', () => {
    const r = reasonFromMessage(JSON.parse(LAMBDA_DENIED).message);
    expect(r.kind).toBe('access-denied');
    expect(r.actions).toEqual(['lambda:ListFunctions']);
    expect(r.operations).toEqual(['ListFunctions']);
    expect(r.code).toBe('AccessDeniedException');
    expect(r.errors).toBe(1);
    expect(r.sample).toBeDefined();
    expect(r.sample!).not.toContain(FAKE_ACCOUNT);
    expect(r.sample!).not.toContain('arn:aws');
    expect(r.sample!).not.toContain('ExampleSecretFn');
    expect(r.sample!).not.toContain('example-audit');
    expect(r.sample!.length).toBeLessThanOrEqual(REASON_SAMPLE_MAX);
    expect(r.sample!).toContain('<arn>');
    expect(r.sample!).toContain('lambda:ListFunctions');
  });

  it('masks quoted names, ids with digits/dashes, CamelCase names and bare account ids', () => {
    const s = maskSample(
      `Repository 'example-repo' in registry ${FAKE_ACCOUNT} not found for ExampleCluster db-0a1b2c3d`,
    );
    expect(s).not.toContain('example-repo');
    expect(s).not.toContain(FAKE_ACCOUNT);
    expect(s).not.toContain('ExampleCluster');
    expect(s).not.toContain('db-0a1b2c3d');
    expect(s).toContain('Repository');
    expect(s).toContain('not found');
  });

  it('caps the sample length', () => {
    const r = reasonFromMessage(`us-east-1 -- ClientError[1]: ${'word '.repeat(200)}`);
    expect(r.sample!.length).toBeLessThanOrEqual(REASON_SAMPLE_MAX);
  });
});

describe('parseProwlerErrorLog reasons', () => {
  it('gives every errored scope a reason, merging several errors of one scope', () => {
    const second = errLine(
      'awslambda_service',
      `us-east-1 -- ClientError[124]: An error occurred (AccessDeniedException) when calling the GetPolicy operation: User: ${FAKE_ROLE_ARN} is not authorized to perform: lambda:GetPolicy`,
    );
    const log = [LAMBDA_DENIED, second, MACIE_OFF, TA_SUBSCRIPTION, ENDPOINT, THROTTLED, PY_ERROR].join('\n');
    const parsed = parseProwlerErrorLog(log, ['us-east-1', 'ap-northeast-1', 'us-west-2']);
    expect(parsed.unattributable).toEqual([]);
    expect(Object.keys(parsed.reasons)).toEqual(parsed.scopes);
    expect(parsed.reasons['awslambda:us-east-1']).toMatchObject({
      kind: 'access-denied',
      actions: ['lambda:GetPolicy', 'lambda:ListFunctions'],
      operations: ['GetPolicy', 'ListFunctions'],
      errors: 2,
    });
    expect(parsed.reasons['macie:ap-northeast-1']?.kind).toBe('opt-in-required');
    expect(parsed.reasons['trustedadvisor:us-east-1']?.kind).toBe('opt-in-required');
    expect(parsed.reasons['appstream:us-west-2']?.kind).toBe('endpoint-unavailable');
    expect(parsed.reasons['cloudwatch:ap-northeast-1']?.kind).toBe('throttling');
    expect(parsed.reasons['glue:us-east-1']?.kind).toBe('other');
    const all = JSON.stringify(parsed.reasons);
    expect(all).not.toContain(FAKE_ACCOUNT);
    expect(all).not.toContain('ExampleSecretFn');
    expect(all).not.toContain('appstream2.us-west-2.amazonaws.com');
  });

  it('keeps the scope set and unattributable handling unchanged (region-less ERROR -> all regions)', () => {
    const fixture = readFileSync(new URL('../fixtures/prowler/prowler-error.log', import.meta.url), 'utf8');
    const parsed = parseProwlerErrorLog(fixture, ['us-east-1', 'ap-northeast-1']);
    expect(parsed.scopes).toEqual(['ec2:ap-northeast-1', 'ec2:us-east-1', 'iam:us-east-1', 's3:us-east-1']);
    expect(parsed.unattributable).toEqual([]);
    expect(parsed.reasons['ec2:ap-northeast-1']).toMatchObject({ kind: 'other', code: 'ExpiredToken' });
    expect(parsed.reasons['ec2:us-east-1']).toMatchObject({ kind: 'other', code: 'ExpiredToken' });
    expect(parsed.reasons['s3:us-east-1']).toMatchObject({ kind: 'access-denied', actions: ['s3:ListBuckets'] });
    // The salvaged (non-JSON) iam line: the quoted policy name is masked.
    expect(parsed.reasons['iam:us-east-1']?.kind).toBe('access-denied');
    expect(parsed.reasons['iam:us-east-1']?.sample).not.toContain('fixture-scp-guardrail');
    // Lines with no module stay unattributable and get no reason.
    const noModule = JSON.stringify({ level: 'ERROR', message: 'us-east-1 -- boom' });
    const p2 = parseProwlerErrorLog(noModule, ['us-east-1']);
    expect(p2.unattributable).toEqual([noModule]);
    expect(p2.reasons).toEqual({});
  });
});

describe('report carries the reasons', () => {
  const cfg = parseConfig(`version: 1
profiles:
  default:
    target:
      aws:
        regions: [us-east-1]
        expected_role_name: example-audit
    scanners:
${['semgrep', 'gitleaks', 'trivy_fs', 'npm_audit', 'zizmor', 'checkov', 'trivy_config', 'osv_scanner', 'install_guard', 'terraformer', 'zap', 'nuclei', 'strix', 'hexstrike']
  .map((s) => `      ${s}: { enabled: false }`)
  .join('\n')}
      prowler: { enabled: true }
`);
  if (!cfg.ok) throw new Error(JSON.stringify(cfg.errors));
  const profile = cfg.config.profiles.default!;

  function executor(result: Partial<ScanExecResult>): ScanExecutor {
    return { run: async (scanner) => ({ scanner, ok: true, raw: '[]', executedChecks: 1, ...result }) };
  }

  it('puts each scope reason into uninspectedScopes and the Markdown reasons table (no sample text)', async () => {
    const parsed = parseProwlerErrorLog([LAMBDA_DENIED, MACIE_OFF].join('\n'), ['us-east-1', 'ap-northeast-1']);
    const res = await runScan({
      profile,
      profileName: 'default',
      prev: emptyState('default'),
      ignores: () => false,
      now: new Date('2026-11-10T00:00:00Z'),
      executor: executor({ carryForwardScopes: parsed.scopes, scopeReasons: parsed.reasons }),
    });
    const u = res.reportInput.uninspectedScopes;
    expect(u.map((x) => x.scope)).toEqual(['awslambda:us-east-1', 'macie:ap-northeast-1']);
    expect(u[0]!.reason?.kind).toBe('access-denied');
    expect(u[1]!.reason?.kind).toBe('opt-in-required');
    const md = renderMarkdown(res.reportInput);
    expect(md).toContain('## 見られていない範囲と理由 / Uninspected scopes and reasons');
    expect(md).toContain('access-denied 1, opt-in-required 1');
    expect(md).toContain('| `awslambda:us-east-1` | access-denied | `AccessDeniedException` | lambda:ListFunctions, ListFunctions | 1 |');
    expect(md).not.toContain('<arn>');
    expect(md).not.toContain('Macie is not enabled');
  });

  it('a scope without a reason (older report.json / other scanners) still renders as unknown', async () => {
    const res = await runScan({
      profile,
      profileName: 'default',
      prev: emptyState('default'),
      ignores: () => false,
      now: new Date('2026-11-10T00:00:00Z'),
      executor: executor({ carryForwardScopes: ['s3:us-east-1'] }),
    });
    expect(res.reportInput.uninspectedScopes).toEqual([{ scanner: 'prowler', scope: 's3:us-east-1' }]);
    const md = renderMarkdown(res.reportInput);
    expect(md).toContain('| prowler | `s3:us-east-1` | unknown | - | - | - |');
  });
});

// tier: A — excluded by design reaches report.json and the Markdown report, separate from the
// uninspected scopes (nothing may be left out silently).
describe('excluded by design in the report', () => {
  const cfg = parseConfig(`version: 1
profiles:
  default:
    target:
      aws:
        regions: [us-east-1]
        expected_role_name: example-audit
    scanners:
${['semgrep', 'gitleaks', 'trivy_fs', 'npm_audit', 'zizmor', 'checkov', 'trivy_config', 'osv_scanner', 'install_guard', 'terraformer', 'zap', 'nuclei', 'strix', 'hexstrike']
  .map((s) => `      ${s}: { enabled: false }`)
  .join('\n')}
      prowler: { enabled: true }
`);
  if (!cfg.ok) throw new Error(JSON.stringify(cfg.errors));
  const profile = cfg.config.profiles.default!;

  it('lists each excluded check / action with its reason and is empty when nothing was excluded', async () => {
    const res = await runScan({
      profile,
      profileName: 'default',
      prev: emptyState('default'),
      ignores: () => false,
      now: new Date('2026-11-10T00:00:00Z'),
      executor: {
        run: async (scanner) => ({
          scanner,
          ok: true,
          raw: '[]',
          executedChecks: 1,
          excludedByDesign: [
            { kind: 'check', name: 'zz_check_reads_code', reason: 'reads function code' },
            { kind: 'action', name: 'glue:GetConnections', reason: 'returns passwords', scopes: ['glue:us-east-1'] },
          ],
        }),
      },
    });
    expect(res.reportInput.uninspectedScopes).toEqual([]);
    expect(res.reportInput.excludedByDesign).toEqual([
      { scanner: 'prowler', kind: 'action', name: 'glue:GetConnections', reason: 'returns passwords', scopes: ['glue:us-east-1'] },
      { scanner: 'prowler', kind: 'check', name: 'zz_check_reads_code', reason: 'reads function code' },
    ]);
    const md = renderMarkdown(res.reportInput);
    expect(md).toContain('## 対象外とした範囲と理由 / Excluded by design');
    expect(md).toContain('| prowler | check | `zz_check_reads_code` | reads function code | - |');
    expect(md).toContain('| prowler | action | `glue:GetConnections` | returns passwords | `glue:us-east-1` |');
    expect(md).not.toContain('## 見られていない範囲と理由');
  });

  it('a scanner that failed lists nothing as excluded (its run did not happen)', async () => {
    const res = await runScan({
      profile,
      profileName: 'default',
      prev: emptyState('default'),
      ignores: () => false,
      now: new Date('2026-11-10T00:00:00Z'),
      executor: {
        run: async (scanner) => ({ scanner, ok: false, failedReason: 'boom', excludedByDesign: [{ kind: 'check', name: 'x', reason: 'y' }] }),
      },
    });
    expect(res.reportInput.excludedByDesign).toEqual([]);
    expect(renderMarkdown(res.reportInput)).not.toContain('Excluded by design');
  });
});

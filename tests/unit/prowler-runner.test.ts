// tier: A — Prowler runner (per-scope partial-failure handling): credential discipline, child-env
// sanitization, error-log scope extraction, and the error-ratio safety net. The subprocess
// runner is injected, so neither prowler nor python3 is ever actually spawned; the fake
// writes the OCSF report / error log into the `-o` dir the runner chose, like prowler would.
import { describe, it, expect } from 'vitest';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { parseConfig, type Profile } from '../../src/config/schema.js';
import {
  buildProwlerChildEnv,
  parseCheckServiceMap,
  parseProwlerErrorLog,
  PROWLER_EXCLUDED_CHECKS,
  PROWLER_RETIRED_OPERATIONS,
  PROWLER_RETRIES_MAX_ATTEMPTS,
  PROWLER_UNGRANTED_ACTIONS,
  roleNameFromArn,
  summarizeUnattributable,
  runProwlerScan,
  type CommandRunner,
  type ExecOutcome,
} from '../../src/cspm/prowler-runner.js';

const FIXTURE_REPORT = readFileSync(new URL('../fixtures/prowler/prowler-output.ocsf.json', import.meta.url), 'utf8');
const FIXTURE_LOG = readFileSync(new URL('../fixtures/prowler/prowler-error.log', import.meta.url), 'utf8');

function awsProfile(awsBody: string): Profile {
  const r = parseConfig(`version: 1
profiles:
  aws:
    target:
      aws:
${awsBody}
    scanners:
      semgrep: { enabled: false }
      gitleaks: { enabled: false }
      trivy_fs: { enabled: false }
      npm_audit: { enabled: false }
      zizmor: { enabled: false }
      checkov: { enabled: false }
      trivy_config: { enabled: false }
      terraformer: { enabled: false }
      prowler: { enabled: true }
      zap: { enabled: false }
      nuclei: { enabled: false }
      strix: { enabled: false }
      hexstrike: { enabled: false }`);
  if (!r.ok) throw new Error('bad test config: ' + r.errors.join('; '));
  return r.config!.profiles.aws!;
}

const THREE_REGIONS = `        regions: [us-east-1, ap-northeast-1, us-west-2]
        expected_role_name: secpatrol-audit`;

const SESSION_ENV: NodeJS.ProcessEnv = {
  PATH: '/usr/bin',
  AWS_ACCESS_KEY_ID: 'ASIAFIXTURE',
  AWS_SECRET_ACCESS_KEY: 'fixture-secret',
  AWS_SESSION_TOKEN: 'fixture-session-token',
};

interface Call {
  bin: string;
  args: string[];
  env: NodeJS.ProcessEnv;
}

/** Fake subprocess runner: answers sts via python3 and "writes" prowler's output files. */
function fakeRunner(opts: {
  stsArn?: string;
  prowlerStatus?: number;
  report?: string;
  errorLog?: string;
  /** stdout of the check→service map script; a number makes it exit with that status. */
  checkMap?: string | number;
}): { run: CommandRunner; calls: Call[] } {
  const calls: Call[] = [];
  const run: CommandRunner = (bin, args, { env }) => {
    calls.push({ bin, args, env });
    const ok: ExecOutcome = { status: 0, signal: null, stdout: '', stderr: '' };
    if (bin === 'python3' && args.join(' ').includes('find_spec')) {
      if (typeof opts.checkMap === 'number') return { ...ok, status: opts.checkMap, stderr: 'ModuleNotFoundError' };
      return { ...ok, stdout: `${opts.checkMap ?? '{}'}\n` };
    }
    if (bin === 'python3') {
      return { ...ok, stdout: `${opts.stsArn ?? ''}\n` };
    }
    const outDir = args[args.indexOf('-o') + 1]!;
    const name = args[args.indexOf('-F') + 1]!;
    if (opts.report !== undefined) writeFileSync(join(outDir, `${name}.ocsf.json`), opts.report);
    if (opts.errorLog !== undefined) writeFileSync(args[args.indexOf('--log-file') + 1]!, opts.errorLog);
    return { ...ok, status: opts.prowlerStatus ?? 3 };
  };
  return { run, calls };
}

const SCRATCH = { home: '/scratch/home', tmp: '/scratch/tmp' };

describe('buildProwlerChildEnv (credential confinement)', () => {
  it('drops every parent AWS_* var, re-adds only the three cred vars, pins files+IMDS off', () => {
    const child = buildProwlerChildEnv(
      {
        ...SESSION_ENV,
        AWS_PROFILE: 'my-local-admin',
        AWS_DEFAULT_REGION: 'eu-west-1',
        HOME: '/home/u',
      },
      SCRATCH,
    );
    expect(child.AWS_PROFILE).toBeUndefined();
    expect(child.AWS_DEFAULT_REGION).toBeUndefined();
    expect(child.PATH).toBe('/usr/bin');
    // ADR-0010: HOME is the per-scanner scratch home, never the parent's (no ~/.aws, no rc files).
    expect(child.HOME).toBe('/scratch/home');
    expect(child.AWS_ACCESS_KEY_ID).toBe('ASIAFIXTURE');
    expect(child.AWS_SESSION_TOKEN).toBe('fixture-session-token');
    expect(child.AWS_CONFIG_FILE).toBe('/dev/null');
    expect(child.AWS_SHARED_CREDENTIALS_FILE).toBe('/dev/null');
    expect(child.AWS_EC2_METADATA_DISABLED).toBe('true');
  });

  it('does not re-add empty-string credential vars', () => {
    const child = buildProwlerChildEnv({ AWS_ACCESS_KEY_ID: '', AWS_SECRET_ACCESS_KEY: 'x' }, SCRATCH);
    expect(child.AWS_ACCESS_KEY_ID).toBeUndefined();
    expect(child.AWS_SECRET_ACCESS_KEY).toBe('x');
  });

  // tier: A — ADR-0010. Fails on the pre-ADR-0010 builder, which copied every non-AWS_ parent
  // variable (so the job's clone/issue/reports tokens reached prowler and its python3 helpers).
  it('passes none of the job tokens or other non-allowlisted parent variables (ADR-0010)', () => {
    const child = buildProwlerChildEnv(
      {
        ...SESSION_ENV,
        SECPATROL_TEST_CANARY: 'canary-value',
        GITHUB_TOKEN: 'canary-gh',
        SECPATROL_TARGET_TOKEN: 'canary-target',
        SECPATROL_REPORTS_TOKEN: 'canary-reports',
        DOTVAULT_TOKEN: 'canary-dv',
      },
      SCRATCH,
    );
    for (const v of Object.values(child)) expect(String(v)).not.toContain('canary');
    expect(child.SECPATROL_TEST_CANARY).toBeUndefined();
    expect(child.GITHUB_TOKEN).toBeUndefined();
  });
});

describe('roleNameFromArn', () => {
  it('extracts the role name and rejects unparseable ARNs', () => {
    expect(roleNameFromArn('arn:aws:iam::123456789012:role/secpatrol-audit')).toBe('secpatrol-audit');
    expect(roleNameFromArn('nonsense')).toBeNull();
    expect(roleNameFromArn('arn:aws:iam::123456789012:role/')).toBeNull();
  });
});

describe('parseProwlerErrorLog (scope extraction)', () => {
  it('maps region-prefixed ERRORs to one scope, expands region-less ERRORs to all regions, salvages unescaped-quote lines', () => {
    const parsed = parseProwlerErrorLog(FIXTURE_LOG, ['us-east-1', 'ap-northeast-1']);
    // s3 error carries the "us-east-1 -- " prefix; the ec2 ExpiredToken error has no region
    // prefix and is fail-safe expanded; the iam line has unescaped quotes in its message (the
    // pinned Prowler 5.47.0 logger does not JSON-escape messages, so JSON.parse rejects it)
    // and must be salvaged into a scope, never silently dropped.
    expect(parsed.scopes).toEqual(['ec2:ap-northeast-1', 'ec2:us-east-1', 'iam:us-east-1', 's3:us-east-1']);
    expect(parsed.unattributable).toEqual([]);
  });

  it('ignores non-ERROR lines, even ones that fail JSON.parse', () => {
    const warnJson = JSON.stringify({ level: 'WARNING', module: 's3_service', message: 'us-east-1 -- slow' });
    const warnBroken = '{"timestamp": "2026-11-03 03:21:17,001", "level": "WARNING", "module": "s3_service", "message": "quota "soft" reached"}';
    const parsed = parseProwlerErrorLog(`${warnJson}\n${warnBroken}`, ['us-east-1']);
    expect(parsed.scopes).toEqual([]);
    expect(parsed.unattributable).toEqual([]);
  });

  it('lists lines whose level or service cannot be determined as unattributable', () => {
    const plain = 'Traceback (most recent call last):';
    const errNoModule = JSON.stringify({ level: 'ERROR', message: 'us-east-1 -- broke' });
    const parsed = parseProwlerErrorLog(`${plain}\n${errNoModule}`, ['us-east-1']);
    expect(parsed.scopes).toEqual([]);
    expect(parsed.unattributable).toEqual([plain, errNoModule]);
  });

  it('treats an ERROR whose module is not "<service>_service" as unattributable, never a fabricated service', () => {
    // Prowler logs provider-level failures (AssumeRole, credential refresh...) under modules
    // like "provider" that do not name a service. Converting them blindly would fabricate a
    // "provider:us-east-1" scope, keep unattributable empty, and let prior findings of the
    // actually-failed services be resolved. Both the JSON path and the unescaped-quote
    // salvage path must refuse the attribution.
    const providerJson = JSON.stringify({ level: 'ERROR', module: 'provider', message: 'us-east-1 -- AssumeRole failed' });
    const providerBroken =
      '{"timestamp": "2026-11-03 03:21:18,900", "level": "ERROR", "module": "aws_provider", "message": "credential "refresh" failed"}';
    const emptyPrefix = JSON.stringify({ level: 'ERROR', module: '_service', message: 'us-east-1 -- broke' });
    const parsed = parseProwlerErrorLog(`${providerJson}\n${providerBroken}\n${emptyPrefix}`, ['us-east-1']);
    expect(parsed.scopes).toEqual([]);
    expect(parsed.unattributable).toEqual([providerJson, providerBroken, emptyPrefix]);
  });
});

describe('check-module ERRORs (a check logs under its own module name)', () => {
  const MAP = new Map([['ec2_instance_imdsv2_enabled', 'ec2'], ['opensearch_service_domains_encryption_at_rest_enabled', 'opensearch']]);

  it('attributes a listed check to its ServiceName and keeps an unlisted one unattributable', () => {
    const listed = JSON.stringify({ level: 'ERROR', module: 'ec2_instance_imdsv2_enabled', message: 'us-west-2 -- ClientError: AccessDenied' });
    const listedNoRegion = JSON.stringify({ level: 'ERROR', module: 'opensearch_service_domains_encryption_at_rest_enabled', message: 'KeyError' });
    const unlisted = JSON.stringify({ level: 'ERROR', module: 'ec2_made_up_check', message: 'us-east-1 -- boom' });
    const parsed = parseProwlerErrorLog([listed, listedNoRegion, unlisted].join('\n'), ['us-east-1', 'us-west-2'], MAP);
    expect(parsed.scopes).toEqual(['ec2:us-west-2', 'opensearch:us-east-1', 'opensearch:us-west-2']);
    expect(parsed.unattributable).toEqual([unlisted]);
  });

  it('attributes a helper module the map places under one service (iam/lib/privilege_escalation)', () => {
    const map = new Map([['privilege_escalation', 'iam'], ['image_inspection', 'ecr']]);
    const pe = JSON.stringify({ level: 'ERROR', module: 'privilege_escalation', message: 'Error checking privilege escalation for policy: KeyError[1]: x' });
    const ii = JSON.stringify({ level: 'ERROR', module: 'image_inspection', message: 'ap-northeast-1 -- ClientError[2]: x' });
    const parsed = parseProwlerErrorLog([pe, ii].join('\n'), ['us-east-1', 'ap-northeast-1'], map);
    expect(parsed.scopes).toEqual(['ecr:ap-northeast-1', 'iam:ap-northeast-1', 'iam:us-east-1']);
    expect(parsed.unattributable).toEqual([]);
  });

  it('the map wins over the "<service>_service" name when both apply', () => {
    const line = JSON.stringify({ level: 'ERROR', module: 'awslambda_service', message: 'us-east-1 -- x' });
    expect(parseProwlerErrorLog(line, ['us-east-1'], new Map([['awslambda_service', 'lambda']])).scopes).toEqual(['lambda:us-east-1']);
    expect(parseProwlerErrorLog(line, ['us-east-1']).scopes).toEqual(['awslambda:us-east-1']);
  });

  it('without a map, a check module stays unattributable (the old fail-safe)', () => {
    const listed = JSON.stringify({ level: 'ERROR', module: 'ec2_instance_imdsv2_enabled', message: 'us-west-2 -- x' });
    expect(parseProwlerErrorLog(listed, ['us-west-2']).unattributable).toEqual([listed]);
  });

  it('parseCheckServiceMap accepts only a non-empty object of non-empty strings', () => {
    expect(parseCheckServiceMap('{"a_b":"a"}').get('a_b')).toBe('a');
    expect(() => parseCheckServiceMap('{}')).toThrow('empty');
    expect(() => parseCheckServiceMap('[]')).toThrow('not a JSON object');
    expect(() => parseCheckServiceMap('{"a_b":""}')).toThrow('no ServiceName');
    expect(() => parseCheckServiceMap('{"a_b":1}')).toThrow('no ServiceName');
    expect(() => parseCheckServiceMap('not json')).toThrow();
  });

  it('summarizeUnattributable counts by module name only, never the message', () => {
    const line = (module: string) => JSON.stringify({ level: 'ERROR', module, message: 'arn:aws:secret-resource' });
    const out = summarizeUnattributable([line('b'), line('a'), line('b'), 'Traceback'], 2);
    expect(out).toBe('b×2, (no module)×1, …1 more module(s)');
    expect(out).not.toContain('arn:aws');
  });
});

describe('runProwlerScan credential discipline', () => {
  it('fails when target.aws.regions is empty', async () => {
    const { run } = fakeRunner({});
    const res = await runProwlerScan(awsProfile('        expected_role_name: secpatrol-audit'), SESSION_ENV, { run });
    expect(res.failedReason).toContain('regions');
  });

  it('skips without AWS credentials ("AWS の資格が無い")', async () => {
    const { run, calls } = fakeRunner({});
    const res = await runProwlerScan(awsProfile(THREE_REGIONS), { PATH: '/usr/bin' }, { run });
    expect(res.skippedReason).toContain('AWS の資格が無い');
    expect(calls).toHaveLength(0);
  });

  it('skips long-term keys without role_arn_env (never scan the original principal)', async () => {
    const { run, calls } = fakeRunner({});
    const env = { ...SESSION_ENV };
    delete env.AWS_SESSION_TOKEN;
    const res = await runProwlerScan(awsProfile(THREE_REGIONS), env, { run });
    expect(res.skippedReason).toContain('AWS の資格が無い');
    expect(calls).toHaveLength(0);
  });

  it('fails closed when scan credentials are present but expected_role_name is unset, without spawning anything', async () => {
    // A null expected_role_name would silently skip the caller-identity assertion and let the
    // run proceed with whatever session credentials happen to be in the env. With scan
    // credentials in hand the runner must refuse, never fall back to an unverified scan.
    const { run, calls } = fakeRunner({ stsArn: 'arn:aws:sts::123456789012:assumed-role/secpatrol-audit/GitHubActions' });
    const res = await runProwlerScan(awsProfile('        regions: [us-east-1]'), SESSION_ENV, { run });
    expect(res.ok).toBe(false);
    expect(res.failedReason).toContain('expected_role_name');
    expect(calls).toHaveLength(0);
  });

  it('fails when the sts caller identity is not the expected assumed role', async () => {
    const { run, calls } = fakeRunner({ stsArn: 'arn:aws:iam::123456789012:user/local-dev' });
    const res = await runProwlerScan(awsProfile(THREE_REGIONS), SESSION_ENV, { run });
    expect(res.failedReason).toContain('not assumed-role');
    expect(calls.map((c) => c.bin)).toEqual(['python3']); // prowler never launched
  });

  it('fails when role_arn_env names a different role, without spawning anything', async () => {
    const { run, calls } = fakeRunner({});
    const res = await runProwlerScan(
      awsProfile(`${THREE_REGIONS}\n        role_arn_env: SECPATROL_AWS_ROLE_ARN`),
      { ...SESSION_ENV, SECPATROL_AWS_ROLE_ARN: 'arn:aws:iam::123456789012:role/other-role' },
      { run },
    );
    expect(res.failedReason).toContain("expected 'secpatrol-audit'");
    expect(calls).toHaveLength(0);
  });

  it('role_arn_env: passes -R to prowler and skips the sts pre-check', async () => {
    const { run, calls } = fakeRunner({ report: FIXTURE_REPORT });
    const res = await runProwlerScan(
      awsProfile(`${THREE_REGIONS}\n        role_arn_env: SECPATROL_AWS_ROLE_ARN`),
      { ...SESSION_ENV, SECPATROL_AWS_ROLE_ARN: 'arn:aws:iam::123456789012:role/secpatrol-audit' },
      { run },
    );
    expect(res.ok).toBe(true);
    expect(calls.map((c) => c.bin)).toEqual(['prowler']);
    const args = calls[0]!.args;
    expect(args.slice(args.indexOf('-R'), args.indexOf('-R') + 2)).toEqual([
      '-R',
      'arn:aws:iam::123456789012:role/secpatrol-audit',
    ]);
  });

  it('external_id_env: passes --external-id alongside -R', async () => {
    const { run, calls } = fakeRunner({ report: FIXTURE_REPORT });
    const res = await runProwlerScan(
      awsProfile(
        `${THREE_REGIONS}\n        role_arn_env: SECPATROL_AWS_ROLE_ARN\n        external_id_env: SECPATROL_AWS_EXTERNAL_ID`,
      ),
      {
        ...SESSION_ENV,
        SECPATROL_AWS_ROLE_ARN: 'arn:aws:iam::123456789012:role/secpatrol-audit',
        SECPATROL_AWS_EXTERNAL_ID: 'fixture-external-id',
      },
      { run },
    );
    expect(res.ok).toBe(true);
    const args = calls[0]!.args;
    const r = args.indexOf('-R');
    expect(args.slice(r, r + 4)).toEqual([
      '-R',
      'arn:aws:iam::123456789012:role/secpatrol-audit',
      '--external-id',
      'fixture-external-id',
    ]);
  });

  it('external_id_env configured but the env var is empty => failed, nothing spawned', async () => {
    const { run, calls } = fakeRunner({});
    const res = await runProwlerScan(
      awsProfile(
        `${THREE_REGIONS}\n        role_arn_env: SECPATROL_AWS_ROLE_ARN\n        external_id_env: SECPATROL_AWS_EXTERNAL_ID`,
      ),
      { ...SESSION_ENV, SECPATROL_AWS_ROLE_ARN: 'arn:aws:iam::123456789012:role/secpatrol-audit' },
      { run },
    );
    expect(res.failedReason).toContain('SECPATROL_AWS_EXTERNAL_ID');
    expect(calls).toHaveLength(0);
  });
});

describe('runProwlerScan execution', () => {
  const STS_OK = 'arn:aws:sts::123456789012:assumed-role/secpatrol-audit/GitHubActions';

  it('exit 3 + report => ok, with sanitized child env and the designed argv', async () => {
    const { run, calls } = fakeRunner({ stsArn: STS_OK, prowlerStatus: 3, report: FIXTURE_REPORT });
    const res = await runProwlerScan(awsProfile(THREE_REGIONS), { ...SESSION_ENV, AWS_PROFILE: 'local' }, { run });
    expect(res.ok).toBe(true);
    expect(res.raw).toBe(FIXTURE_REPORT);
    expect(res.executedChecks).toBe(4);
    expect(res.carryForwardScopes).toBeUndefined();
    const prowlerCall = calls.find((c) => c.bin === 'prowler')!;
    expect(prowlerCall.args.slice(0, 3)).toEqual(['aws', '-M', 'json-ocsf']);
    expect(prowlerCall.args).toContain('--log-level');
    const regionIdx = prowlerCall.args.indexOf('--region');
    expect(prowlerCall.args.slice(regionIdx + 1, regionIdx + 4)).toEqual(['us-east-1', 'ap-northeast-1', 'us-west-2']);
    for (const call of calls) {
      expect(call.env.AWS_PROFILE).toBeUndefined();
      expect(call.env.AWS_CONFIG_FILE).toBe('/dev/null');
      expect(call.env.AWS_EC2_METADATA_DISABLED).toBe('true');
    }
  });

  it('never runs the Shodan check (it would send Elastic IPs to shodan.io)', async () => {
    const { run, calls } = fakeRunner({ stsArn: STS_OK, report: FIXTURE_REPORT });
    await runProwlerScan(awsProfile(THREE_REGIONS), SESSION_ENV, { run });
    const args = calls.find((c) => c.bin === 'prowler')!.args;
    const i = args.indexOf('--excluded-check');
    expect(args[i + 1]).toBe('ec2_elastic_ip_shodan');
    expect(i).toBeLessThan(args.indexOf('--region'));
    // no error log => the check map is not read
    expect(calls.some((c) => c.bin === 'python3' && c.args.join(' ').includes('find_spec'))).toBe(false);
  });

  it('a check-module ERROR becomes a carry-forward scope via the installed check map', async () => {
    const log = JSON.stringify({ level: 'ERROR', module: 's3_bucket_public_access', message: 'us-east-1 -- ClientError: AccessDenied' });
    const { run } = fakeRunner({ stsArn: STS_OK, report: FIXTURE_REPORT, errorLog: log, checkMap: '{"s3_bucket_public_access":"s3"}' });
    const res = await runProwlerScan(awsProfile(THREE_REGIONS), SESSION_ENV, { run });
    expect(res.ok).toBe(true);
    expect(res.carryForwardScopes).toEqual(['s3:us-east-1']);
  });

  it('fails, naming the modules and the map problem, when the check map cannot be read', async () => {
    const log = JSON.stringify({ level: 'ERROR', module: 's3_bucket_public_access', message: 'us-east-1 -- x' });
    const { run } = fakeRunner({ stsArn: STS_OK, report: FIXTURE_REPORT, errorLog: log, checkMap: 1 });
    const res = await runProwlerScan(awsProfile(THREE_REGIONS), SESSION_ENV, { run });
    expect(res.ok).toBe(false);
    expect(res.failedReason).toContain('by module: s3_bucket_public_access×1');
    expect(res.failedReason).toContain('check→service map unavailable');
    expect(res.failedReason).toContain('keeping the whole baseline');
    // a module line's message never reaches the failure text
    expect(res.failedReason).not.toContain('us-east-1 -- x');
  });

  it('reads the check map in isolated mode without AWS credentials', async () => {
    const log = JSON.stringify({ level: 'ERROR', module: 's3_bucket_public_access', message: 'us-east-1 -- x' });
    const { run, calls } = fakeRunner({ stsArn: STS_OK, report: FIXTURE_REPORT, errorLog: log, checkMap: '{"s3_bucket_public_access":"s3"}' });
    await runProwlerScan(awsProfile(THREE_REGIONS), SESSION_ENV, { run });
    const mapCall = calls.find((c) => c.bin === 'python3' && c.args.join(' ').includes('find_spec'))!;
    expect(mapCall.args[0]).toBe('-I');
    expect(Object.keys(mapCall.env).filter((k) => k.startsWith('AWS_'))).toEqual([]);
    const stsCall = calls.find((c) => c.bin === 'python3' && c.args.join(' ').includes('boto3'))!;
    expect(stsCall.args[0]).toBe('-I');
  });

  it('a minority errored scope becomes carryForwardScopes (run still ok)', async () => {
    const log = JSON.stringify({
      level: 'ERROR',
      module: 's3_service',
      message: 'us-east-1 -- ClientError[ListBuckets]: AccessDenied',
    });
    const { run } = fakeRunner({ stsArn: STS_OK, report: FIXTURE_REPORT, errorLog: log });
    const res = await runProwlerScan(awsProfile(THREE_REGIONS), SESSION_ENV, { run });
    // report scopes: s3:us-east-1, iam:us-east-1, ec2:ap-northeast-1 -> ratio 1/3 <= 0.5
    expect(res.ok).toBe(true);
    expect(res.carryForwardScopes).toEqual(['s3:us-east-1']);
  });

  it('fails when most touched scopes errored (error-ratio safety net)', async () => {
    const { run } = fakeRunner({ stsArn: STS_OK, prowlerStatus: 0, errorLog: FIXTURE_LOG });
    const res = await runProwlerScan(awsProfile(THREE_REGIONS), SESSION_ENV, { run });
    expect(res.failedReason).toContain('keeping the whole baseline');
  });

  it('fails the whole run when an ERROR module does not map to a service ("provider"), keeping the baseline', async () => {
    const log = JSON.stringify({ level: 'ERROR', module: 'provider', message: 'us-east-1 -- AssumeRole refresh failed' });
    const { run } = fakeRunner({ stsArn: STS_OK, report: FIXTURE_REPORT, errorLog: log });
    const res = await runProwlerScan(awsProfile(THREE_REGIONS), SESSION_ENV, { run });
    expect(res.ok).toBe(false);
    expect(res.failedReason).toContain('cannot be attributed');
    expect(res.failedReason).toContain('keeping the whole baseline');
  });

  it('fails when the error log has a line that cannot be attributed to a service', async () => {
    const { run } = fakeRunner({
      stsArn: STS_OK,
      report: FIXTURE_REPORT,
      errorLog: 'Traceback (most recent call last):\n',
    });
    const res = await runProwlerScan(awsProfile(THREE_REGIONS), SESSION_ENV, { run });
    expect(res.failedReason).toContain('cannot be attributed');
    expect(res.failedReason).toContain('keeping the whole baseline');
  });

  it('exit 0 with no report file stays ok but reports executedChecks 0', async () => {
    // A silently-empty run must feed 0 into the pipeline's check-count drop net instead of
    // leaving executedChecks unset — otherwise the whole baseline would be mass-"resolved".
    const { run } = fakeRunner({ stsArn: STS_OK, prowlerStatus: 0 });
    const res = await runProwlerScan(awsProfile(THREE_REGIONS), SESSION_ENV, { run });
    expect(res.ok).toBe(true);
    expect(res.raw).toBe('');
    expect(res.executedChecks).toBe(0);
  });

  it('fails when prowler exits 3 but wrote no OCSF report', async () => {
    const { run } = fakeRunner({ stsArn: STS_OK, prowlerStatus: 3 });
    const res = await runProwlerScan(awsProfile(THREE_REGIONS), SESSION_ENV, { run });
    expect(res.failedReason).toContain('no OCSF report');
  });

  it('fails on any exit code other than 0 and 3', async () => {
    const { run } = fakeRunner({ stsArn: STS_OK, prowlerStatus: 2, report: FIXTURE_REPORT });
    const res = await runProwlerScan(awsProfile(THREE_REGIONS), SESSION_ENV, { run });
    expect(res.failedReason).toContain('prowler exited 2');
  });
});

// tier: A — excluded by design: checks that only work by reading data
// (code, log events, image layers, stored credentials) are never run, and an AccessDenied for an
// API call the role is deliberately not granted is reported as excluded, not as an uninspected
// scope. Every ARN and account ID below is fictional.
describe('excluded by design (checks that read data / ungranted API calls)', () => {
  const STS_OK = 'arn:aws:sts::123456789012:assumed-role/secpatrol-audit/GitHubActions';
  const FAKE_ACCOUNT = '111122223333';
  const FAKE_ROLE = `arn:aws:sts::${FAKE_ACCOUNT}:assumed-role/example-audit/ExampleSession`;
  const deny = (module: string, region: string, op: string, action: string): string =>
    JSON.stringify({
      level: 'ERROR',
      module,
      message: `${region} -- ClientError[45]: An error occurred (AccessDeniedException) when calling the ${op} operation: User: ${FAKE_ROLE} is not authorized to perform: ${action} on resource: arn:aws:glue:${region}:${FAKE_ACCOUNT}:catalog because no identity-based policy allows the ${action} action`,
    });

  it('passes every content-reading check to --excluded-check before --region', async () => {
    const { run, calls } = fakeRunner({ stsArn: STS_OK, report: FIXTURE_REPORT });
    await runProwlerScan(awsProfile(THREE_REGIONS), SESSION_ENV, { run });
    const args = calls.find((c) => c.bin === 'prowler')!.args;
    const start = args.indexOf('--excluded-check') + 1;
    const excluded = args.slice(start, args.indexOf('--region'));
    expect(excluded).toEqual([
      'ec2_elastic_ip_shodan',
      'awslambda_function_no_secrets_in_code',
      'awslambda_layer_no_secrets_in_content',
      'cloudwatch_log_group_no_secrets_in_logs',
      'ecr_repository_image_no_secrets',
      'amplify_app_no_secrets_in_environment',
      'glue_catalog_connection_no_secrets',
      'glue_database_connections_ssl_enabled',
    ]);
  });

  it('an AccessDenied naming only an ungranted action is not an uninspected scope', () => {
    const log = [
      deny('glue_service', 'us-east-1', 'GetConnections', 'glue:GetConnections'),
      deny('glue_service', 'ap-northeast-1', 'GetConnections', 'glue:GetConnections'),
    ].join('\n');
    const parsed = parseProwlerErrorLog(log, ['us-east-1', 'ap-northeast-1']);
    expect(parsed.scopes).toEqual([]);
    expect(parsed.unattributable).toEqual([]);
    expect(parsed.ungranted).toEqual({ 'glue:GetConnections': ['glue:ap-northeast-1', 'glue:us-east-1'] });
  });

  it('any other denied action in the same service still makes the scope uninspected (fail-safe)', () => {
    const log = [
      deny('glue_service', 'us-east-1', 'GetConnections', 'glue:GetConnections'),
      deny('glue_service', 'us-east-1', 'SearchTables', 'glue:SearchTables'),
    ].join('\n');
    const parsed = parseProwlerErrorLog(log, ['us-east-1']);
    expect(parsed.scopes).toEqual(['glue:us-east-1']);
    expect(parsed.reasons['glue:us-east-1']!.actions).toEqual(['glue:SearchTables']);
  });

  it('a line naming an ungranted action together with another action is not excused', () => {
    const log = JSON.stringify({
      level: 'ERROR',
      module: 'glue_service',
      message: `us-east-1 -- ClientError[45]: An error occurred (AccessDeniedException) when calling the GetConnections operation: User: ${FAKE_ROLE} is not authorized to perform: glue:GetConnections on resource: arn:aws:glue:us-east-1:${FAKE_ACCOUNT}:catalog because no identity-based policy allows the glue:SearchTables action`,
    });
    const parsed = parseProwlerErrorLog(log, ['us-east-1']);
    expect(parsed.scopes).toEqual(['glue:us-east-1']);
    expect(parsed.ungranted).toEqual({});
  });

  it('an ungranted AccessDenied without a region prefix is not excused (fail-safe: spread to every region)', () => {
    const log = JSON.stringify({
      level: 'ERROR',
      module: 'glue_service',
      message: `ClientError[45]: An error occurred (AccessDeniedException) when calling the GetConnections operation: User: ${FAKE_ROLE} is not authorized to perform: glue:GetConnections`,
    });
    const parsed = parseProwlerErrorLog(log, ['us-east-1', 'us-west-2']);
    expect(parsed.scopes).toEqual(['glue:us-east-1', 'glue:us-west-2']);
    expect(parsed.ungranted).toEqual({});
  });

  it('the error of a call AWS has disabled (Glue dev endpoints) is excluded, not an uninspected scope', () => {
    const line = (region: string): string =>
      JSON.stringify({
        level: 'ERROR',
        module: 'glue_service',
        message: `${region} -- ClientError[85]: An error occurred (AccessDeniedException) when calling the GetDevEndpoints operation: GetDevEndpoints operation is currently disabled.`,
      });
    const parsed = parseProwlerErrorLog([line('us-east-1'), line('us-west-2')].join('\n'), ['us-east-1', 'us-west-2']);
    expect(parsed.scopes).toEqual([]);
    expect(parsed.retired).toEqual({ 'glue:GetDevEndpoints': ['glue:us-east-1', 'glue:us-west-2'] });
  });

  it("Prowler's actual log line uses the botocore class name AccessDeniedException, and is excluded the same way", () => {
    const line = (region: string): string =>
      JSON.stringify({
        level: 'ERROR',
        module: 'glue_service',
        message: `${region} -- AccessDeniedException[85]: An error occurred (AccessDeniedException) when calling the GetDevEndpoints operation: GetDevEndpoints operation is currently disabled.`,
      });
    const parsed = parseProwlerErrorLog([line('ap-northeast-1'), line('us-east-1')].join('\n'), ['ap-northeast-1', 'us-east-1']);
    expect(parsed.scopes).toEqual([]);
    expect(parsed.retired).toEqual({ 'glue:GetDevEndpoints': ['glue:ap-northeast-1', 'glue:us-east-1'] });
    // another class name in front of the same answer is not excused
    const other = JSON.stringify({ level: 'ERROR', module: 'glue_service', message: 'us-east-1 -- ThrottlingException[85]: An error occurred (AccessDeniedException) when calling the GetDevEndpoints operation: GetDevEndpoints operation is currently disabled.' });
    expect(parseProwlerErrorLog(other, ['us-east-1']).scopes).toEqual(['glue:us-east-1']);
  });

  it('a denied GetDevEndpoints for any other reason, or from another service, still counts', () => {
    const denied = deny('glue_service', 'us-east-1', 'GetDevEndpoints', 'glue:GetDevEndpoints');
    const otherService = JSON.stringify({
      level: 'ERROR',
      module: 'sagemaker_service',
      message: 'us-east-1 -- ClientError[85]: An error occurred (AccessDeniedException) when calling the GetDevEndpoints operation: GetDevEndpoints operation is currently disabled.',
    });
    const parsed = parseProwlerErrorLog([denied, otherService].join('\n'), ['us-east-1']);
    expect(parsed.scopes).toEqual(['glue:us-east-1', 'sagemaker:us-east-1']);
    expect(parsed.retired).toEqual({});
  });

  it('the disabled-call answer is excused only as the whole message, with a region prefix', () => {
    const tail = 'An error occurred (AccessDeniedException) when calling the GetDevEndpoints operation: GetDevEndpoints operation is currently disabled.';
    const noRegion = JSON.stringify({ level: 'ERROR', module: 'glue_service', message: `ClientError[85]: ${tail}` });
    const prefixed = JSON.stringify({ level: 'ERROR', module: 'glue_service', message: `us-east-1 -- Whatever: another problem. ${tail}` });
    const parsed = parseProwlerErrorLog([noRegion, prefixed].join('\n'), ['us-east-1', 'us-west-2']);
    expect(parsed.scopes).toEqual(['glue:us-east-1', 'glue:us-west-2']);
    expect(parsed.retired).toEqual({});
  });

  it('a raw (non-JSON) log line of the disabled call is still recognised', () => {
    // Prowler's logger does not JSON-escape its fields, so a real line can fail JSON.parse (here an
    // unescaped quote in another field); level/module/message are then salvaged by regex.
    const raw = '{"timestamp": "2026-11-10 "15:00", "level": "ERROR", "module": "glue_service", "message": "us-west-2 -- ClientError[85]: An error occurred (AccessDeniedException) when calling the GetDevEndpoints operation: GetDevEndpoints operation is currently disabled."}';
    expect(() => JSON.parse(raw)).toThrow();
    const parsed = parseProwlerErrorLog(raw, ['us-west-2']);
    expect(parsed.unattributable).toEqual([]);
    expect(parsed.scopes).toEqual([]);
    expect(parsed.retired).toEqual({ 'glue:GetDevEndpoints': ['glue:us-west-2'] });
  });

  it('passes a higher boto3 retry count so a brief throttle is retried', async () => {
    const { run, calls } = fakeRunner({ stsArn: STS_OK, report: FIXTURE_REPORT });
    await runProwlerScan(awsProfile(THREE_REGIONS), SESSION_ENV, { run });
    const args = calls.find((c) => c.bin === 'prowler')!.args;
    const i = args.indexOf('--aws-retries-max-attempts');
    expect(i).toBeGreaterThan(-1);
    expect(args[i + 1]).toBe(String(PROWLER_RETRIES_MAX_ATTEMPTS));
    expect(PROWLER_RETRIES_MAX_ATTEMPTS).toBeGreaterThan(3);
  });

  it('docs/aws-audit-role.md lists exactly the excluded checks and ungranted actions', () => {
    const doc = readFileSync(new URL('../../docs/aws-audit-role.md', import.meta.url), 'utf8');
    const rows = [...doc.matchAll(/^\| `([a-z0-9_]+)` \|/gm)].map((m) => m[1]);
    expect(rows).toEqual(PROWLER_EXCLUDED_CHECKS.map((c) => c.check));
    for (const u of [...PROWLER_UNGRANTED_ACTIONS, ...PROWLER_RETIRED_OPERATIONS]) expect(doc).toContain(`\`${u.action}\``);
    expect(doc).toContain(`--aws-retries-max-attempts ${PROWLER_RETRIES_MAX_ATTEMPTS}`);
  });

  it('a non-AccessDenied error for an ungranted action is still counted (only the expected denial is excused)', () => {
    const log = JSON.stringify({
      level: 'ERROR',
      module: 'glue_service',
      message: 'us-east-1 -- ClientError[45]: An error occurred (ThrottlingException) when calling the GetConnections operation: Rate exceeded',
    });
    expect(parseProwlerErrorLog(log, ['us-east-1']).scopes).toEqual(['glue:us-east-1']);
  });

  it('the scan result lists every excluded check and ungranted action with its reason and where it was seen', async () => {
    const log = deny('glue_service', 'us-west-2', 'GetConnections', 'glue:GetConnections');
    const { run } = fakeRunner({ stsArn: STS_OK, report: FIXTURE_REPORT, errorLog: log, checkMap: '{"glue_etl_jobs_logging_enabled":"glue"}' });
    const res = await runProwlerScan(awsProfile(THREE_REGIONS), SESSION_ENV, { run });
    expect(res.ok).toBe(true);
    expect(res.carryForwardScopes).toBeUndefined();
    const items = res.excludedByDesign!;
    expect(items.filter((e) => e.kind === 'check')).toHaveLength(8);
    expect(items.filter((e) => e.kind === 'action').map((e) => e.name)).toEqual(['glue:GetConnections', 'glue:GetDevEndpoints']);
    for (const e of items) expect(e.reason.length).toBeGreaterThan(10);
    expect(items.find((e) => e.kind === 'action')).toMatchObject({
      name: 'glue:GetConnections',
      scopes: ['glue:us-west-2'],
    });
    expect(JSON.stringify(items)).not.toContain(FAKE_ACCOUNT);
  });
});

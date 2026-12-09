// Builds a made-up store the way `secscan run` does (scan → finalizeRun → report.json → store
// commit), for the dashboard tests. Every value here is fictional (public repo).
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { parseConfig, type Profile } from '../../src/config/schema.js';
import { buildIgnoreIndex, parseIgnores } from '../../src/core/ignore.js';
import { parseRemediations } from '../../src/core/remediation.js';
import { runScan, type ScanExecutor, type ScannerId, type RunScanResult } from '../../src/core/pipeline.js';
import { finalizeRun } from '../../src/core/annotate.js';
import { createStore } from '../../src/core/store.js';
import { ALL_SCANNERS } from '../../src/init/wizard.js';
import { loadFixture } from './fixtures.js';

const ALL: ScannerId[] = [
  'semgrep', 'gitleaks', 'trivy_fs', 'npm_audit', 'zizmor', 'checkov', 'trivy_config',
  'osv_scanner',
  'install_guard',
  'terraformer', 'prowler', 'zap', 'nuclei', 'strix', 'hexstrike',
];

export function profileWith(enabled: readonly ScannerId[]): Profile {
  const lines = ALL.map((id) => `      ${id}: { enabled: ${enabled.includes(id)} }`).join('\n');
  const r = parseConfig(`version: 1\nprofiles:\n  p:\n    target:\n      aws:\n        regions: [us-east-1]\n    scanners:\n${lines}\n`);
  if (!r.ok) throw new Error(r.errors.join('; '));
  return r.config!.profiles.p!;
}

export interface OcsfSpec {
  check: string;
  service: string;
  region: string;
  uid: string;
  status?: 'FAIL' | 'PASS';
  severity?: string;
  title?: string;
  detail?: string;
}

export function ocsf(items: readonly OcsfSpec[]): string {
  return JSON.stringify(
    items.map((i) => ({
      metadata: { event_code: i.check },
      cloud: { region: i.region },
      severity: i.severity ?? 'High',
      status_code: i.status ?? 'FAIL',
      status_detail: i.detail ?? `${i.check} failed for ${i.uid}`,
      finding_info: { uid: `${i.check}-${i.uid}`, title: i.title ?? `${i.check} title` },
      resources: [{ uid: i.uid, region: i.region, group: { name: i.service } }],
    })),
  );
}

export interface RunIntoOptions {
  stateDir: string;
  outDir: string;
  name: string;
  profile: Profile;
  executor: ScanExecutor;
  now: Date;
  ignoreYaml?: string;
  remediationYaml?: string;
}

/** One `secscan run` against a folder store (the same steps and order as cli.ts `run`). */
export async function runInto(o: RunIntoOptions): Promise<RunScanResult> {
  const store = createStore({ kind: 'local', git: { repo: null, branch: 'main', token_env: null, path_prefix: 'secpatrol' } }, { stateDir: o.stateDir, env: {} });
  const prev = store.readBaseline(o.name);
  const parsed = parseIgnores(o.ignoreYaml ?? '', o.now);
  if (!parsed.ok) throw new Error(parsed.errors.join('; '));
  const ignores = buildIgnoreIndex(parsed.rules, o.now);
  const rem = o.remediationYaml !== undefined ? parseRemediations(o.remediationYaml, o.now) : { ok: true, rules: [], errors: [] };
  if (!rem.ok) throw new Error(rem.errors.join('; '));
  const res = await runScan({
    profile: o.profile,
    profileName: o.name,
    prev,
    ignores: ignores.predicate,
    globKeysOf: ignores.globKeysOf,
    now: o.now,
    executor: o.executor,
  });
  const { runRecord } = finalizeRun({
    profile: o.name,
    now: o.now,
    prev,
    res,
    ignores,
    remediation: { rules: rem.rules, loaded: o.remediationYaml !== undefined },
  });
  mkdirSync(o.outDir, { recursive: true });
  const reportPath = join(o.outDir, 'report.json');
  writeFileSync(reportPath, JSON.stringify(res.reportInput, null, 2) + '\n', 'utf8');
  await store.commit(o.name, res.nextState, [reportPath], runRecord);
  return res;
}

export const REPO_SCANNERS: ScannerId[] = ['semgrep', 'gitleaks', 'trivy_fs', 'npm_audit', 'zizmor', 'checkov', 'trivy_config'];

/**
 * Every scanner an admin project can choose (the wizard's list): a project made with all four scope rows lists
 * them all, so a report meant as "every check of that project ran" must have them all on. Taken from the
 * product's list, so a new scanner added there shows up here (and is skipped by repoExecutor until it is given
 * an output below, which keeps such a report from reading "complete").
 */
export const ADMIN_SCANNERS: ScannerId[] = [...ALL_SCANNERS];

/** Repo-scanner executor from the real fixtures; `fail` / `skip` turn scanners off for one run. */
export function repoExecutor(opts: { fail?: ScannerId[]; skip?: ScannerId[]; failReason?: string } = {}): ScanExecutor {
  const raw: Partial<Record<ScannerId, string>> = {
    semgrep: loadFixture('semgrep/semgrep.json'),
    gitleaks: loadFixture('gitleaks/gitleaks.json'),
    trivy_fs: loadFixture('trivy/trivy-fs.json'),
    npm_audit: loadFixture('npm-audit/npm-audit.json'),
    zizmor: loadFixture('zizmor/zizmor.json'),
    checkov: loadFixture('checkov/checkov.json'),
    trivy_config: loadFixture('trivy/trivy-config.json'),
    // Clean runs (no known malicious package, every install guarded): the outputs those checks write then.
    osv_scanner: '{"results":[]}',
    install_guard: '{"findings":[]}',
  };
  return {
    async run(scanner) {
      if (opts.fail?.includes(scanner)) return { scanner, ok: false, failedReason: opts.failReason ?? `${scanner} exited 2: fictional stderr tail` };
      if (opts.skip?.includes(scanner)) return { scanner, ok: false, skippedReason: 'no target configured' };
      const r = raw[scanner];
      return r === undefined ? { scanner, ok: false, skippedReason: 'not under test' } : { scanner, ok: true, raw: r };
    },
  };
}

// Fictional AWS account and resources (documentation-style values).
export const FAKE_ACCOUNT = '210987654321';
export const FAKE_BUCKET_ARN = `arn:aws:s3:::fictional-bucket-alpha`;
export const FAKE_ROLE_ARN = `arn:aws:iam::${FAKE_ACCOUNT}:role/fictional-role`;
export const FAKE_FN_ARN = `arn:aws:lambda:us-east-1:${FAKE_ACCOUNT}:function:fictional-fn`;

export function awsItems(): OcsfSpec[] {
  return [
    { check: 's3_bucket_public_access', service: 's3', region: 'us-east-1', uid: FAKE_BUCKET_ARN, detail: `Bucket in account ${FAKE_ACCOUNT} is public` },
    { check: 'iam_role_admin', service: 'iam', region: 'us-east-1', uid: FAKE_ROLE_ARN, severity: 'Critical' },
    { check: 'awslambda_function_url_public', service: 'lambda', region: 'us-east-1', uid: FAKE_FN_ARN, severity: 'Medium' },
    { check: 'ec2_ok', service: 'ec2', region: 'us-east-1', uid: 'i-0fictional', status: 'PASS' },
  ];
}

export function prowlerExecutor(opts: { items: OcsfSpec[]; executedChecks?: number; carryForwardScopes?: string[] }): ScanExecutor {
  return {
    async run(scanner) {
      if (scanner !== 'prowler') return { scanner, ok: false, skippedReason: 'not under test' };
      return {
        scanner,
        ok: true,
        raw: ocsf(opts.items),
        executedChecks: opts.executedChecks ?? new Set(opts.items.map((i) => i.check)).size,
        ...(opts.carryForwardScopes !== undefined
          ? {
              carryForwardScopes: opts.carryForwardScopes,
              scopeReasons: Object.fromEntries(
                opts.carryForwardScopes.map((s) => [s, { kind: 'access-denied' as const, actions: ['lambda:ListFunctions'], code: 'AccessDeniedException', sample: 'User arn:aws:sts::************:assumed-role/x is not authorized', errors: 3 }]),
              ),
            }
          : {}),
        excludedByDesign: [{ kind: 'check' as const, name: 'awslambda_function_no_secrets_in_code', reason: 'Downloads each function code; not read (fictional test entry)' }],
      };
    },
  };
}

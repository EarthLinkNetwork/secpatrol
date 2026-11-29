// Prowler AWS CSPM runner (per-scope partial-failure handling). Orchestrates one `prowler aws` run:
// credential discipline (skip without session credentials, assumed-role identity assertion),
// child-env sanitization, OCSF report pickup, and the per-service×region error-scope
// accounting that feeds the pipeline's partial-scan carry-forward.
//
// Credential discipline:
//   - no AWS access keys at all            -> SKIP ("AWS の資格が無い")
//   - long-term keys without role_arn_env  -> SKIP (never scan with the original principal)
//   - scan credentials but no expected_role_name -> FAILED: the identity assertion is mandatory,
//     so an unset role name must never let the run proceed with arbitrary credentials.
//   - session creds + expected_role_name   -> sts caller identity MUST be the assumed role,
//     otherwise FAILED — a local AWS profile must never be scanned by accident.
//   - role_arn_env set                     -> Prowler assumes the role itself (-R); the ARN's
//     role name is asserted against expected_role_name (no sts call with the pre-assume
//     principal needed).
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { Profile } from '../config/schema.js';
import type { ScanExecResult } from '../core/pipeline.js';
import { executedCheckCount, parseOcsfItems, scopeOf } from '../adapters/prowler.js';
import type { ExcludedByDesign, UninspectedReason } from '../report/model.js';
import { mergeReasons, reasonFromMessage } from './scope-reason.js';
import { buildScannerEnv, createScannerScratch, type ScannerScratch } from '../core/scanner-env.js';

// Local copy of exec.ts's MAX_SCANNER_OUTPUT: importing it would create an exec->runner->exec
// import cycle (exec.ts dispatches to this runner).
const MAX_OUTPUT = 64 * 1024 * 1024;

// Partial-scan safety net: when more than this ratio of touched service×region scopes errored, the
// run is too broken to trust — FAIL the whole run and keep the entire baseline instead of
// carrying forward scope by scope. A conservative default: more than half the scopes must error.
const ERROR_SCOPE_RATIO_LIMIT = 0.5;

// Checks that are never run, each with the reason the report shows (never left out silently).
// secpatrol audits configuration with a read-only role (SecurityAudit + ViewOnlyAccess) and does
// not read the data an account holds: function and layer code, log events, container image
// contents, or stored credentials. The checks below can only work by reading such data, so they
// are left out on purpose and the role is never granted the calls they need.
export const PROWLER_EXCLUDED_CHECKS: readonly { check: string; reason: string }[] = [
  {
    check: 'ec2_elastic_ip_shodan',
    reason: 'Sends the Elastic IPs to shodan.io, a host outside the allowlist (外部へ送るため実行しない)',
  },
  {
    check: 'awslambda_function_no_secrets_in_code',
    reason: 'Downloads each function\'s code (lambda:GetFunction); secpatrol does not read code (コードを読むため対象外)',
  },
  {
    check: 'awslambda_layer_no_secrets_in_content',
    reason: 'Downloads each layer\'s content (lambda:GetLayerVersion); secpatrol does not read code (コードを読むため対象外)',
  },
  {
    check: 'cloudwatch_log_group_no_secrets_in_logs',
    reason: 'Reads log events (logs:FilterLogEvents); secpatrol does not read log contents (ログの中身を読むため対象外)',
  },
  {
    check: 'ecr_repository_image_no_secrets',
    reason: 'Downloads image layers (ecr:BatchGetImage); secpatrol does not read image contents (イメージの中身を読むため対象外)',
  },
  {
    check: 'amplify_app_no_secrets_in_environment',
    reason: 'Needs amplify:ListApps, which returns app environment variables and basic-auth credentials (資格情報が返るため対象外)',
  },
  {
    check: 'glue_catalog_connection_no_secrets',
    reason: 'Needs glue:GetConnections, which returns connection passwords (パスワードが返るため対象外)',
  },
  {
    check: 'glue_database_connections_ssl_enabled',
    reason: 'Needs glue:GetConnections, which returns connection passwords (パスワードが返るため対象外)',
  },
];

// API calls the audit role is deliberately not granted although Prowler makes them while loading
// a service that other, still-run checks need (so excluding checks alone cannot avoid the call).
// An AccessDenied ERROR naming only these actions is expected: it is reported as excluded by
// design, not as an uninspected scope, because every check that uses the result is in
// PROWLER_EXCLUDED_CHECKS above.
export const PROWLER_UNGRANTED_ACTIONS: readonly { action: string; reason: string }[] = [
  {
    action: 'glue:GetConnections',
    reason: 'Returns connection passwords, so the role is not granted it; the checks that use it are excluded (パスワードが返るため権限を付けない)',
  },
];

/** Boto3 standard-retrier attempts passed to Prowler (`--aws-retries-max-attempts`; Prowler's default is 3). */
export const PROWLER_RETRIES_MAX_ATTEMPTS = 10;

// API calls AWS itself has switched off, so there is nothing to inspect behind them. Prowler still
// makes the call and logs an ERROR; a line that matches `message` exactly (and has a region
// prefix) is reported as excluded by design, not as an uninspected scope.
export const PROWLER_RETIRED_OPERATIONS: readonly { action: string; service: string; message: RegExp; reason: string }[] = [
  {
    action: 'glue:GetDevEndpoints',
    service: 'glue',
    // The whole message as Prowler logs it: `<region> -- <Class>[<line>]: <the AWS answer>`. <Class> is
    // the exception's class name; botocore names its modeled ClientError subclasses after the AWS
    // error code, so the line can say `AccessDeniedException[..]` as well as
    // `ClientError[..]`. Both are accepted; the AWS answer after the colon must still match exactly.
    message: /^[a-z]{2}(?:-[a-z]+)+-\d+ -- (?:ClientError|AccessDeniedException)\[\d+\]: An error occurred \(AccessDeniedException\) when calling the GetDevEndpoints operation: GetDevEndpoints operation is currently disabled\.?\s*$/,
    reason: 'AWS has disabled Glue development endpoints (retired), so there is nothing to inspect (AWS が提供を止めたため対象外)',
  },
];

// Reads module -> ServiceName from the installed Prowler package
// (providers/aws/services/<dir>/...). find_spec locates the package without importing it.
//   - a check (<dir>/<check>/<check>.metadata.json) maps to its ServiceName — what the OCSF report
//     puts in resources[].group.name, so a check's ERROR lands in the same scope as its findings;
//   - any other module under <dir> (the <service>_service module, lib/ helpers such as
//     iam/lib/privilege_escalation, ecr/image_inspection) maps to the ServiceName that every check
//     in <dir> shares. A module name is left out (its ERRORs stay unattributable) when any file of
//     that name that an AWS scan can load — anywhere outside providers/, or under providers/aws/ or
//     providers/common/ —
//     is outside services/, under a <dir> with no checks or with checks that disagree, or under
//     another service. Other providers' modules (providers/azure, providers/gcp, ...) are never
//     imported by `prowler aws`, so their same-named files (e.g. azure's iam_service) do not count.
export const CHECK_SERVICE_MAP_SCRIPT = [
  'import glob, importlib.util, json, os',
  'spec = importlib.util.find_spec("prowler")',
  'base = os.path.join(os.path.dirname(spec.origin), "providers", "aws", "services")',
  'checks = {}',
  'dir_services = {}',
  'for p in sorted(glob.glob(os.path.join(base, "*", "*", "*.metadata.json"))):',
  '    with open(p, encoding="utf-8") as f:',
  '        d = json.load(f)',
  '    checks[d["CheckID"]] = d["ServiceName"]',
  '    dir_services.setdefault(os.path.relpath(p, base).split(os.sep)[0], set()).add(d["ServiceName"])',
  'pkg = os.path.dirname(spec.origin)',
  'seen = {}',
  'for p in sorted(glob.glob(os.path.join(pkg, "**", "*.py"), recursive=True)):',
  '    mod = os.path.splitext(os.path.basename(p))[0]',
  '    parts = os.path.relpath(p, pkg).split(os.sep)',
  '    if mod == "__init__" or (parts[0] == "providers" and len(parts) > 1 and parts[1] not in ("aws", "common")):',
  '        continue',
  '    rel = os.path.relpath(p, base)',
  '    names = dir_services.get(rel.split(os.sep)[0], set()) if not rel.startswith("..") else set()',
  '    seen.setdefault(mod, []).append(next(iter(names)) if len(names) == 1 else None)',
  'modules = {mod: svcs[0] for mod, svcs in seen.items() if None not in svcs and len(set(svcs)) == 1}',
  'modules.update(checks)',
  'print(json.dumps(modules))',
].join('\n');

export interface ExecOutcome {
  status: number | null;
  signal: string | null;
  stdout: string;
  stderr: string;
  error?: Error;
}

/** Injectable subprocess runner so unit tests never spawn prowler/python3. */
export type CommandRunner = (bin: string, args: string[], opts: { env: NodeJS.ProcessEnv }) => ExecOutcome;

const spawnRunner: CommandRunner = (bin, args, opts) => {
  const proc = spawnSync(bin, args, { encoding: 'utf8', maxBuffer: MAX_OUTPUT, env: opts.env });
  return {
    status: proc.status,
    signal: proc.signal,
    stdout: proc.stdout ?? '',
    stderr: proc.stderr ?? '',
    ...(proc.error !== undefined ? { error: proc.error } : {}),
  };
};

/**
 * Sanitized child environment for prowler/sts. ADR-0010: it starts from the shared scanner
 * allowlist (buildScannerEnv — PATH/locale/proxy, HOME/TMPDIR in the scratch dir), never from
 * the parent env, so the job's other tokens (clone/issue/reports tokens and any other job secrets) are absent.
 * On top of that, exactly the three standard AWS credential vars are added (when non-empty);
 * every other `AWS_*` stays out. Config/credentials files and IMDS are pinned off so prowler can
 * never silently fall back to a local profile or an instance role (local AWS profiles must
 * never be scanned).
 */
export function buildProwlerChildEnv(
  parent: NodeJS.ProcessEnv,
  scratch: Pick<ScannerScratch, 'home' | 'tmp'>,
): NodeJS.ProcessEnv {
  const child = buildScannerEnv(parent, scratch, {
    AWS_ACCESS_KEY_ID: parent.AWS_ACCESS_KEY_ID,
    AWS_SECRET_ACCESS_KEY: parent.AWS_SECRET_ACCESS_KEY,
    AWS_SESSION_TOKEN: parent.AWS_SESSION_TOKEN,
  });
  child.AWS_CONFIG_FILE = '/dev/null';
  child.AWS_SHARED_CREDENTIALS_FILE = '/dev/null';
  child.AWS_EC2_METADATA_DISABLED = 'true';
  return child;
}

/** Role name from a role ARN (`arn:aws:iam::123:role/name` -> `name`); null when unparseable. */
export function roleNameFromArn(arn: string): string | null {
  const idx = arn.lastIndexOf('/');
  if (idx === -1) return null;
  const name = arn.slice(idx + 1);
  return name.length > 0 ? name : null;
}

export interface ErrorLogParse {
  /** Errored service×region scopes, sorted. */
  scopes: string[];
  /** Lines that may be errors but could not be attributed to a service. Non-empty => the
   *  caller must treat the run as failed — dropping them could falsely "resolve" findings. */
  unattributable: string[];
  /** Why each scope errored (classified from the ERROR message; identifiers masked). */
  reasons: Record<string, UninspectedReason>;
  /** PROWLER_UNGRANTED_ACTIONS action -> scopes where its expected AccessDenied was seen (sorted). */
  ungranted: Record<string, string[]>;
  /** PROWLER_RETIRED_OPERATIONS action -> scopes where the retired call's error was seen (sorted). */
  retired: Record<string, string[]>;
}

/**
 * Extract errored service×region scopes from Prowler's `--log-file` (JSON-lines). Only
 * `level: ERROR` lines count. The service comes from `module`, and only confirmed service
 * modules (`<service>_service` -> `<service>`) qualify — provider-level modules such as
 * `provider` would otherwise fabricate a scope for a service that does not exist and let
 * the actually-failed services' prior findings be resolved. The region
 * comes from the conventional `"<region> -- "` message prefix. An ERROR without a region
 * prefix is fail-safe expanded to every configured region — we cannot tell which regions
 * the service broke in, so all of its prior findings are carried forward. A line whose
 * level or service cannot be determined is reported as unattributable, never dropped.
 */
function serviceFromModule(module: string, checkServices: ReadonlyMap<string, string>): string | null {
  // Checks log under their own module name (e.g. `ec2_instance_imdsv2_enabled`) and helpers under
  // theirs (e.g. `privilege_escalation`). Only a module the installed package places under one
  // service qualifies.
  const mapped = checkServices.get(module);
  if (mapped !== undefined) return mapped;
  const m = /^([a-z0-9_]+)_service$/.exec(module);
  if (m) return m[1]!;
  return null;
}

function sortedSeen(seen: Map<string, Set<string>>): Record<string, string[]> {
  return Object.fromEntries([...seen.entries()].sort(([a], [b]) => a.localeCompare(b)).map(([a, sc]) => [a, [...sc].sort()]));
}

export function parseProwlerErrorLog(
  text: string,
  regions: string[],
  checkServices: ReadonlyMap<string, string> = new Map(),
  ungrantedActions: ReadonlySet<string> = new Set(PROWLER_UNGRANTED_ACTIONS.map((u) => u.action)),
): ErrorLogParse {
  const scopes = new Set<string>();
  const ungranted = new Map<string, Set<string>>();
  const retired = new Map<string, Set<string>>();
  const record = (into: Map<string, Set<string>>, key: string, scopesSeen: string[]): void => {
    const seen = into.get(key) ?? new Set<string>();
    for (const sc of scopesSeen) seen.add(sc);
    into.set(key, seen);
  };
  const unattributable: string[] = [];
  const reasons = new Map<string, UninspectedReason>();
  const addScope = (scope: string, reason: UninspectedReason): void => {
    scopes.add(scope);
    const prev = reasons.get(scope);
    reasons.set(scope, prev === undefined ? reason : mergeReasons(prev, reason));
  };
  for (const line of text.split('\n')) {
    if (line.trim() === '') continue;
    let level: string | null = null;
    let service: string | null = null;
    let message = '';
    let parsed: unknown;
    let jsonOk = true;
    try {
      parsed = JSON.parse(line);
    } catch {
      jsonOk = false;
    }
    if (jsonOk && typeof parsed === 'object' && parsed !== null) {
      const rec = parsed as { level?: unknown; module?: unknown; message?: unknown };
      if (typeof rec.level === 'string') level = rec.level;
      if (typeof rec.module === 'string') service = serviceFromModule(rec.module, checkServices);
      if (typeof rec.message === 'string') message = rec.message;
    } else {
      // Prowler's pinned logger does not JSON-escape the message field, so real error lines
      // frequently fail JSON.parse. Salvage level/module/region by regex before giving up.
      const lm = /"level":\s*"([A-Za-z]+)"/.exec(line);
      if (lm) level = lm[1]!;
      const mm = /"module":\s*"([^"]+)"/.exec(line);
      if (mm) service = serviceFromModule(mm[1]!, checkServices);
      const msgm = /"message":\s*"(.*)$/.exec(line);
      if (msgm) message = msgm[1]!;
    }
    if (level !== null && level !== 'ERROR') continue;
    if (level === null || service === null) {
      unattributable.push(line);
      continue;
    }
    const reason = reasonFromMessage(message);
    const m = /^([a-z]{2}(?:-[a-z]+)+-\d+)\s+--\s/.exec(message);
    const lineScopes = m ? [`${service}:${m[1]}`] : regions.map((region) => `${service}:${region}`);
    // An AccessDenied for only deliberately ungranted actions is expected, not a gap: record where
    // it was seen and leave the scope inspected. Any other action or kind on the line, or a line
    // without a region prefix (we cannot tell which region it was), keeps the normal accounting
    // (fail-safe).
    const actions = reason.actions ?? [];
    if (m && reason.kind === 'access-denied' && actions.length > 0 && actions.every((a) => ungrantedActions.has(a))) {
      for (const a of actions) record(ungranted, a, lineScopes);
      continue;
    }
    // A call AWS has switched off: only the exact known message for that service counts.
    const off = m ? PROWLER_RETIRED_OPERATIONS.find((r) => r.service === service && r.message.test(message.replace(/"\s*}\s*$/, ''))) : undefined;
    if (off !== undefined) {
      record(retired, off.action, lineScopes);
      continue;
    }
    for (const sc of lineScopes) addScope(sc, reason);
  }
  const sorted = [...scopes].sort();
  return {
    scopes: sorted,
    unattributable,
    reasons: Object.fromEntries(sorted.map((s) => [s, reasons.get(s)!])),
    ungranted: sortedSeen(ungranted),
    retired: sortedSeen(retired),
  };
}

/** Parse the CheckID -> ServiceName JSON printed by CHECK_SERVICE_MAP_SCRIPT. Throws on any other shape. */
export function parseCheckServiceMap(stdout: string): Map<string, string> {
  const doc: unknown = JSON.parse(stdout);
  if (typeof doc !== 'object' || doc === null || Array.isArray(doc)) {
    throw new Error('check map is not a JSON object');
  }
  const out = new Map<string, string>();
  for (const [check, service] of Object.entries(doc)) {
    if (typeof service !== 'string' || service === '') throw new Error(`check ${check} has no ServiceName`);
    out.set(check, service);
  }
  if (out.size === 0) throw new Error('check map is empty');
  return out;
}

/**
 * Count unattributable lines by their `module` (names only — never the message, which can carry
 * resource identifiers), so a failed run says which checks or modules to look at.
 */
export function summarizeUnattributable(lines: string[], limit = 10): string {
  const counts = new Map<string, number>();
  for (const line of lines) {
    const mm = /"module":\s*"([^"]+)"/.exec(line);
    const key = mm ? mm[1]! : '(no module)';
    counts.set(key, (counts.get(key) ?? 0) + 1);
  }
  const sorted = [...counts.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
  const shown = sorted.slice(0, limit).map(([k, n]) => `${k}×${n}`);
  if (sorted.length > limit) shown.push(`…${sorted.length - limit} more module(s)`);
  return shown.join(', ');
}

const SCANNER = 'prowler' as const;

function failed(reason: string): ScanExecResult {
  return { scanner: SCANNER, ok: false, failedReason: reason };
}

function skipped(reason: string): ScanExecResult {
  return { scanner: SCANNER, ok: false, skippedReason: reason };
}

export async function runProwlerScan(
  profile: Profile,
  env: NodeJS.ProcessEnv = process.env,
  deps: { run?: CommandRunner } = {},
): Promise<ScanExecResult> {
  // ADR-0010: HOME/TMPDIR of every prowler/python3 child is this scratch dir, removed after.
  const scratch = createScannerScratch('prowler');
  try {
    return await runProwlerScanIn(profile, env, deps, scratch);
  } finally {
    scratch.cleanup();
  }
}

async function runProwlerScanIn(
  profile: Profile,
  env: NodeJS.ProcessEnv,
  deps: { run?: CommandRunner },
  scratch: ScannerScratch,
): Promise<ScanExecResult> {
  const run = deps.run ?? spawnRunner;
  const aws = profile.target.aws;

  // An explicit region list is mandatory — the service×region accounting (partial-scan)
  // and the "no region prefix -> all regions" fail-safe both need the full region set.
  if (aws.regions.length === 0) {
    return failed('target.aws.regions is empty; an explicit region list is required for per-service×region partial-scan accounting');
  }

  const childEnv = buildProwlerChildEnv(env, scratch);
  const roleArn = aws.role_arn_env !== null ? env[aws.role_arn_env] : undefined;

  // Credential discipline: no credentials is a benign skip (理由「AWS の資格が無い」), but
  // long-term keys without an explicit role to assume must never be used to scan.
  if (!childEnv.AWS_ACCESS_KEY_ID || !childEnv.AWS_SECRET_ACCESS_KEY) {
    return skipped('AWS の資格が無い (no AWS credentials in the environment)');
  }
  if (!childEnv.AWS_SESSION_TOKEN && !roleArn) {
    return skipped('AWS の資格が無い (long-term keys without target.aws.role_arn_env; refusing to scan with the original principal)');
  }

  // Before any scan runs, the credentials' identity MUST be asserted against a
  // known role name — both the role_arn_env path (assert the ARN's role name) and the session-
  // credentials path (sts caller-identity must be that assumed role) depend on it. A null
  // expected_role_name would silently skip that assertion and let the run proceed with arbitrary
  // credentials. We have scan credentials at this point, so fail closed.
  if (aws.expected_role_name === null) {
    return failed('target.aws.expected_role_name is required to scan: without it the caller-identity assertion is skipped and the run could use arbitrary credentials');
  }

  const extraArgs: string[] = [];
  if (roleArn) {
    // Prowler assumes the role itself; assert the configured role name against the ARN so a
    // mis-wired secret cannot point the scan at an unexpected role.
    const roleName = roleNameFromArn(roleArn);
    if (roleName !== aws.expected_role_name) {
      return failed(`role ARN from ${aws.role_arn_env} names role '${roleName ?? '(unparseable)'}', expected '${aws.expected_role_name}'`);
    }
    extraArgs.push('-R', roleArn);
    // A trust policy that demands an ExternalId denies the AssumeRole
    // without it. Configured-but-missing is a wiring error — fail closed before spawning
    // rather than let prowler attempt an assume the trust will reject.
    if (aws.external_id_env !== null) {
      const externalId = env[aws.external_id_env];
      if (externalId === undefined || externalId === '') {
        return failed(`target.aws.external_id_env is set but ${aws.external_id_env} is empty; the role trust requires an ExternalId for AssumeRole`);
      }
      extraArgs.push('--external-id', externalId);
    }
  } else {
    // Session credentials in the env: assert they belong to the expected assumed role before
    // scanning, so a developer's local session can never be scanned by accident.
    const sts = run(
      'python3',
      // -I: isolated mode, so a prowler/ or boto3/ in the cwd is never imported instead.
      ['-I', '-c', 'import boto3; print(boto3.client("sts").get_caller_identity()["Arn"])'],
      { env: childEnv },
    );
    if (sts.error !== undefined || sts.status !== 0) {
      const detail = sts.error !== undefined ? sts.error.message : sts.stderr.trim().slice(0, 400);
      return failed(`caller identity check failed: ${detail}`);
    }
    const arn = sts.stdout.trim();
    if (!arn.includes(`:assumed-role/${aws.expected_role_name}/`)) {
      return failed(`caller identity '${arn}' is not assumed-role '${aws.expected_role_name}' (local AWS profiles must not be scanned)`);
    }
  }

  const outDir = mkdtempSync(join(tmpdir(), 'secscan-prowler-'));
  const logPath = join(outDir, 'prowler-error.log');
  const reportName = 'prowler-output';
  try {
    const args = [
      'aws',
      '-M', 'json-ocsf',
      '-o', outDir,
      '-F', reportName,
      '--log-level', 'ERROR',
      '--log-file', logPath,
      // Boto3 standard retrier: more attempts than Prowler's default 3 so a brief API throttle
      // (e.g. on IAM list calls) is retried instead of leaving the scope uninspected.
      '--aws-retries-max-attempts', String(PROWLER_RETRIES_MAX_ATTEMPTS),
      '--excluded-check', ...PROWLER_EXCLUDED_CHECKS.map((c) => c.check),
      '--region', ...aws.regions,
      ...extraArgs,
    ];
    const proc = run('prowler', args, { env: childEnv });
    if (proc.error !== undefined) {
      return failed(`cannot run prowler: ${proc.error.message}`);
    }
    if (proc.signal != null || proc.status == null) {
      const how = proc.signal != null ? `killed by ${proc.signal}` : 'exited with no status';
      return failed(`prowler ${how}`);
    }
    // prowler: 0 = clean scan, 3 = scan completed with FAIL findings; anything else is an error.
    if (proc.status !== 0 && proc.status !== 3) {
      const stderrSnippet = proc.stderr.trim().slice(0, 400);
      return failed(`prowler exited ${proc.status}${stderrSnippet ? `: ${stderrSnippet}` : ''}`);
    }

    const reportPath = join(outDir, `${reportName}.ocsf.json`);
    const reportExists = existsSync(reportPath);
    if (!reportExists && proc.status === 3) {
      return failed('prowler exited 3 (findings) but wrote no OCSF report');
    }
    const raw = reportExists ? readFileSync(reportPath, 'utf8') : '';

    const logText = existsSync(logPath) ? readFileSync(logPath, 'utf8') : '';
    let checkServices = new Map<string, string>();
    let mapProblem = '';
    if (logText.trim() !== '') {
      // Reading package files needs no AWS credentials, so none are passed.
      const mapEnv = Object.fromEntries(Object.entries(childEnv).filter(([k]) => !k.startsWith('AWS_')));
      const mapProc = run('python3', ['-I', '-c', CHECK_SERVICE_MAP_SCRIPT], { env: mapEnv });
      if (mapProc.error !== undefined || mapProc.status !== 0) {
        const detail = mapProc.error !== undefined ? mapProc.error.message : mapProc.stderr.trim().slice(0, 200);
        mapProblem = `; check→service map unavailable: ${detail}`;
      } else {
        try {
          checkServices = parseCheckServiceMap(mapProc.stdout);
        } catch (e) {
          mapProblem = `; check→service map unreadable: ${e instanceof Error ? e.message : String(e)}`;
        }
      }
    }
    const logParse = parseProwlerErrorLog(logText, aws.regions, checkServices);
    if (logParse.unattributable.length > 0) {
      // Quote a line only when it carries no module: a module line's message can hold resource
      // identifiers, and its module name is already in the summary.
      const plain = logParse.unattributable.find((l) => !/"module":\s*"/.test(l));
      const first = plain !== undefined ? `; first line without a module: "${plain.slice(0, 200)}"` : '';
      return failed(
        `prowler error log has ${logParse.unattributable.length} line(s) that cannot be attributed to a service (by module: ${summarizeUnattributable(logParse.unattributable)}${first})${mapProblem}; treating as a failed run and keeping the whole baseline`,
      );
    }
    const errored = logParse.scopes;

    let executedChecks: number | undefined;
    const okScopes = new Set<string>();
    if (raw.trim() !== '') {
      let items;
      try {
        items = parseOcsfItems(raw);
      } catch (e) {
        const detail = e instanceof Error ? e.message : String(e);
        return failed(`OCSF report unreadable: ${detail}`);
      }
      executedChecks = executedCheckCount(items);
      for (const item of items) okScopes.add(scopeOf(item));
    } else {
      // Exit 0 with no report (or an empty one) must not leave executedChecks
      // unset — report 0 so the pipeline's check-count drop net fails the run whenever a
      // baseline exists, instead of mass-"resolving" every prior finding.
      executedChecks = 0;
    }

    // Partial-scan error-ratio safety net: scope-wise carry-forward only makes sense when most of the
    // run succeeded. Count errored scopes against every scope the run touched (ok ∪ errored).
    if (errored.length > 0) {
      const touched = new Set([...okScopes, ...errored]);
      const ratio = errored.length / touched.size;
      if (ratio > ERROR_SCOPE_RATIO_LIMIT) {
        return failed(
          `${errored.length} of ${touched.size} service×region scopes errored (ratio ${ratio.toFixed(2)} > ${ERROR_SCOPE_RATIO_LIMIT}); treating as a failed run and keeping the whole baseline`,
        );
      }
    }

    const excludedByDesign: Omit<ExcludedByDesign, 'scanner'>[] = [
      ...PROWLER_EXCLUDED_CHECKS.map((c) => ({ kind: 'check' as const, name: c.check, reason: c.reason })),
      ...PROWLER_UNGRANTED_ACTIONS.map((u) => {
        const seen = logParse.ungranted[u.action];
        return { kind: 'action' as const, name: u.action, reason: u.reason, ...(seen !== undefined ? { scopes: seen } : {}) };
      }),
      ...PROWLER_RETIRED_OPERATIONS.map((r) => {
        const seen = logParse.retired[r.action];
        return { kind: 'action' as const, name: r.action, reason: r.reason, ...(seen !== undefined ? { scopes: seen } : {}) };
      }),
    ];

    return {
      scanner: SCANNER,
      ok: true,
      raw,
      excludedByDesign,
      ...(executedChecks !== undefined ? { executedChecks } : {}),
      ...(errored.length > 0 ? { carryForwardScopes: errored, scopeReasons: logParse.reasons } : {}),
    };
  } finally {
    rmSync(outDir, { recursive: true, force: true });
  }
}

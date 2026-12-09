// secscan.yaml schema (SDD §3). zod strict parse — unknown keys are errors.
// No secret values are ever stored; `*_env` fields hold environment-variable NAMES only.
import { z } from 'zod';
import { parse as parseYaml } from 'yaml';

const scannerToggle = z
  .object({
    enabled: z.boolean(),
  })
  .passthrough(); // scanner-specific extra keys (e.g. rulesets) validated per-scanner below

const semgrepScanner = z
  .object({
    enabled: z.boolean(),
    rulesets: z.array(z.string()).default(['p/security-audit', 'p/default']),
  })
  .strict();

// ADR-0010: gitleaks never reads the scanned repository's own `.gitleaks.toml` /
// `.gitleaksignore` unless the operator opts in here (default off). Those files are written by
// whoever can push to the scanned repo, so honouring them lets that person silence findings.
const gitleaksScanner = z
  .object({
    enabled: z.boolean(),
    use_repo_config: z.boolean().default(false),
  })
  .strict();

// The supply-chain checks added after the first 13 keys (docs/review/2026-12-09-supply-chain-guard-scope.md §D1).
// `implicit: true` is set only by secpatrol, when the key is not written in the profile: the toggle then
// follows the repo-reading scanners, and osv_scanner without its binary is skipped instead of failed (§D2).
const defaultedToggle = z
  .object({
    enabled: z.boolean(),
    implicit: z.literal(true).optional(),
  })
  .strict();

/** The scanners that read the repository: when one of them is on, a key-less install_guard / osv_scanner is on (§D1). */
export const REPO_READING_SCANNERS = ['semgrep', 'gitleaks', 'trivy_fs', 'npm_audit', 'zizmor', 'checkov', 'trivy_config'] as const;
/** Keys that may be left out of a profile; their value then follows REPO_READING_SCANNERS (§D1). */
export const DEFAULTED_SCANNERS = ['osv_scanner', 'install_guard'] as const;

const scannersShape = z
  .object({
    semgrep: semgrepScanner,
    gitleaks: gitleaksScanner,
    trivy_fs: scannerToggle,
    npm_audit: scannerToggle,
    zizmor: scannerToggle,
    checkov: scannerToggle,
    trivy_config: scannerToggle,
    osv_scanner: defaultedToggle,
    install_guard: defaultedToggle,
    terraformer: scannerToggle,
    prowler: scannerToggle,
    zap: scannerToggle,
    nuclei: scannerToggle,
    strix: scannerToggle,
    hexstrike: scannerToggle,
  })
  .strict();

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

const scannersSchema = z.preprocess((val, ctx) => {
  if (!isPlainObject(val)) return val;
  const out: Record<string, unknown> = { ...val };
  const repoOn = REPO_READING_SCANNERS.some((id) => {
    const t = val[id];
    return isPlainObject(t) && t.enabled === true;
  });
  for (const id of DEFAULTED_SCANNERS) {
    const cur = val[id];
    if (cur === undefined) {
      out[id] = { enabled: repoOn, implicit: true };
    } else if (isPlainObject(cur) && 'implicit' in cur) {
      ctx.addIssue({ code: 'custom', message: '`implicit` is set by secpatrol when the key is left out; write only `enabled`', path: [id, 'implicit'] });
    }
  }
  return out;
}, scannersShape);

/** Every scanner id the config schema knows, in schema order (dashboard rows, ADR-0008). */
export const SCANNER_IDS: readonly string[] = Object.keys(scannersShape.shape);

const repoTarget = z
  .object({
    path: z.string().nullable().default('.'),
    url: z.string().nullable().default(null),
    branch: z.string().nullable().default(null),
    token_env: z.string().nullable().default(null),
  })
  .strict();

const awsTargetShape = z
  .object({
    role_arn_env: z.string().nullable().default(null),
    external_id_env: z.string().nullable().default(null),
    // Regions Prowler scans (`--region` list). Empty = let the runner refuse to scan:
    // an explicit region list is required so partial-scan accounting is per service×region.
    regions: z.array(z.string()).default([]),
    // IAM role name the scan credentials must belong to (sts caller identity check). Defaults
    // to null for profiles that never run prowler; the prowler runner fails closed when it has
    // scan credentials but this is unset, so the identity assertion can never be skipped.
    expected_role_name: z.string().nullable().default(null),
  })
  .strict();

// Backward-compat: the old `region_env` key (a single region env-var NAME) was
// removed in favor of the explicit `regions` list. Configs written for older versions may still carry it
// (often `region_env: null`), and a bare `.strict()` parse would reject them — even for
// prowler-disabled profiles that never used the field. Strip the retired key before strict
// parsing so old configs keep validating, while still catching genuine typos on every other key.
const awsTarget = z.preprocess((val) => {
  if (val !== null && typeof val === 'object' && !Array.isArray(val) && 'region_env' in val) {
    const { region_env: _retired, ...rest } = val as Record<string, unknown>;
    return rest;
  }
  return val;
}, awsTargetShape);

// ADR-0011: places whose findings are kept out of the open count (test fixtures, teaching
// targets, vendored code). The shape of `glob` and `reason` is checked by the two functions below,
// which the admin UI calls too, so the CLI and the UI refuse the same inputs.
export const MAX_EXCLUDE_PATHS = 50;
export const MAX_EXCLUDE_TEXT = 200;

/** Why `glob` is not allowed as an exclude_paths glob, or null when it is. Never echoes the value. */
export function excludeGlobProblem(glob: unknown): string | null {
  if (typeof glob !== 'string' || glob === '') return 'glob must be a non-empty string';
  if (glob.length > MAX_EXCLUDE_TEXT) return `glob is longer than ${MAX_EXCLUDE_TEXT} characters`;
  if (/[\0\r\n\\]/.test(glob)) return 'glob must not contain a backslash, NUL or a line break';
  if (glob.startsWith('/') || glob.startsWith('./')) return 'glob must not start with / or ./';
  if (glob.split('/').includes('..')) return 'glob must not contain a .. segment';
  const slash = glob.indexOf('/');
  if (slash < 0) return 'glob must name a directory first: dir/* (a glob without / is not allowed)';
  if (glob.slice(0, slash).includes('*')) return 'glob must not have * before the first / (the first directory is written out)';
  return null;
}

/** Why `reason` is not allowed, or null. */
export function excludeReasonProblem(reason: unknown): string | null {
  if (typeof reason !== 'string' || reason.trim() === '') return 'reason is required';
  if (reason.length > MAX_EXCLUDE_TEXT) return `reason is longer than ${MAX_EXCLUDE_TEXT} characters`;
  if (/[\0\r\n]/.test(reason)) return 'reason must not contain NUL or a line break';
  return null;
}

const excludePathSchema = z
  .object({ glob: z.string(), reason: z.string() })
  .strict()
  .superRefine((v, ctx) => {
    const g = excludeGlobProblem(v.glob);
    if (g !== null) ctx.addIssue({ code: 'custom', message: g, path: ['glob'] });
    const r = excludeReasonProblem(v.reason);
    if (r !== null) ctx.addIssue({ code: 'custom', message: r, path: ['reason'] });
  });

const targetSchema = z
  .object({
    repo: repoTarget.prefault({}),
    aws: awsTarget.prefault({}),
    urls: z.array(z.string()).default([]),
    exclude_paths: z.array(excludePathSchema).max(MAX_EXCLUDE_PATHS).default([]),
  })
  .strict();

export type ExcludePath = z.infer<typeof excludePathSchema>;

// ADR-0003: non-local allow requires allow_non_local + reason + future expires.
const allowlistSchema = z
  .object({
    hosts: z.array(z.string()).default([]),
    allow_non_local: z.boolean().default(false),
    reason: z.string().nullable().default(null),
    expires: z.string().nullable().default(null),
  })
  .strict();

// ADR-0005: AI provider switching. Default OFF / $0. api_key_env is an env-var NAME.
// budget / limits: per-run / per-month USD caps and step/time limits.
const aiBudgetSchema = z
  .object({
    per_run_usd: z.number().nonnegative().default(0.5),
    per_month_usd: z.number().nonnegative().default(5),
  })
  .strict();

const aiLimitsSchema = z
  .object({
    max_steps: z.number().int().positive().default(300),
    max_minutes: z.number().positive().default(60),
  })
  .strict();

const aiSchema = z
  .object({
    enabled: z.boolean().default(false),
    provider: z
      .enum(['deepseek', 'openai', 'anthropic', 'gemini', 'openai-compatible'])
      .default('deepseek'),
    model: z.string().nullable().default(null),
    api_key_env: z.string().nullable().default(null),
    base_url: z.string().nullable().default(null),
    // openai-compatible only: the operator declares base_url a self-hosted endpoint ($0, keyless,
    // exempt from the USD budget; steps/minutes still cap it). Never inferred from a host name.
    local: z.boolean().default(false),
    reverify: z.boolean().default(true),
    budget: aiBudgetSchema.prefault({}),
    limits: aiLimitsSchema.prefault({}),
  })
  .strict()
  // `local` waives the key and the USD budget; refuse it where it would be silently ignored.
  .refine((a) => !a.local || a.provider === 'openai-compatible', {
    message: 'ai.local applies only to provider openai-compatible',
    path: ['local'],
  });

const reportSchema = z
  .object({
    formats: z.array(z.enum(['markdown', 'html', 'sarif'])).default(['markdown', 'sarif']),
    out_dir: z.string().default('./secscan-out'),
  })
  .strict();

// Report/baseline store. `local` (default) keeps the current folder-based
// behavior; `git` commits reports + state to a private git repo and reads the previous
// baseline from there. token_env holds an env-var NAME only (never a secret value).
const storeGitSchema = z
  .object({
    repo: z.string().nullable().default(null),
    branch: z.string().default('main'),
    token_env: z.string().nullable().default('SECPATROL_REPORTS_TOKEN'),
    // Subdirectory inside the store repo under which per-profile state/reports live.
    path_prefix: z.string().default('secpatrol'),
  })
  .strict();

const storeSchema = z
  .object({
    kind: z.enum(['local', 'git']).default('local'),
    git: storeGitSchema.prefault({}),
  })
  .strict();

const notifySchema = z
  .object({
    github_issue: z
      .object({
        enabled: z.boolean().default(true),
        repo: z.string().nullable().default(null),
        token_env: z.string().nullable().default('SECPATROL_ISSUE_TOKEN'),
      })
      .strict()
      .prefault({}),
    slack: z
      .object({
        enabled: z.boolean().default(false),
        webhook_env: z.string().nullable().default(null),
      })
      .strict()
      .prefault({}),
    email: z.object({ enabled: z.boolean().default(false) }).strict().prefault({}),
    defectdojo: z
      .object({
        enabled: z.boolean().default(false),
        url: z.string().nullable().default(null),
        token_env: z.string().nullable().default(null),
      })
      .strict()
      .prefault({}),
  })
  .strict();

const profileSchema = z
  .object({
    target: targetSchema.prefault({}),
    scanners: scannersSchema,
    allowlist: allowlistSchema.prefault({}),
    ai: aiSchema.prefault({}),
    report: reportSchema.prefault({}),
    notify: notifySchema.prefault({}),
    store: storeSchema.prefault({}),
    state_dir: z.string().nullable().default(null),
  })
  .strict();

export const configSchema = z
  .object({
    version: z.literal(1),
    profiles: z.record(z.string(), profileSchema),
  })
  .strict();

export type Config = z.infer<typeof configSchema>;
export type Profile = z.infer<typeof profileSchema>;
export type NotifyConfig = z.infer<typeof notifySchema>;
export type StoreConfig = z.infer<typeof storeSchema>;
export type AiConfig = z.infer<typeof aiSchema>;
export type AllowlistConfigShape = z.infer<typeof allowlistSchema>;

export interface ParseResult {
  ok: boolean;
  config?: Config;
  errors: string[];
}

/** Parse + validate a secscan.yaml string. Returns structured errors (never throws on bad config). */
export function parseConfig(raw: string): ParseResult {
  let doc: unknown;
  try {
    doc = parseYaml(raw);
  } catch (e) {
    return { ok: false, errors: [`YAML parse error: ${(e as Error).message}`] };
  }
  const result = configSchema.safeParse(doc);
  if (!result.success) {
    const errors = result.error.issues.map((i) => `${i.path.join('.') || '(root)'}: ${i.message}`);
    return { ok: false, errors };
  }
  return { ok: true, config: result.data, errors: [] };
}

/** Resolve a profile by name; returns undefined if absent. */
export function getProfile(config: Config, name: string): Profile | undefined {
  return config.profiles[name];
}

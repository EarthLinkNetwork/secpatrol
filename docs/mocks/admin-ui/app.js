// secpatrol admin UI mock (ADR-0009). Static, offline, in-memory only.
// Every user-visible string comes from the catalog (i18n/*.json -> i18n/catalog.js) through t().
// Data values (project names, paths, rule ids, tool messages) are data, not UI text.
// All data is fictional: acme-shop, example.com, account 123456789012.
// The DOM is built with createElement/textContent only; no innerHTML anywhere.
'use strict';

// ---------------------------------------------------------------- constants

/** Mock "now": 2026-11-12 01:00 UTC. Every date in the mock is relative to it. */
const NOW = Date.UTC(2026, 10, 12, 1, 0);
const MIN = 60 * 1000;
const HOUR = 60 * MIN;
const DAY = 24 * HOUR;
/** docs/specs/admin-schedule-and-external-store.md §3.5: the allowed age of the newest finished scan, in days. */
const STALE_DAYS = { daily: 2, weekly: 8, external: 2 };
const MOCK_VERSION = '0.9.0-mock';

/** The 41 locales of ADR-0009 §5.3 (endonyms are data, not translated). Every one has a complete catalog in the mock
 *  (English source, Japanese reviewed, the rest machine translations marked "needs review"); a listed locale without a
 *  catalog would show English with a notice. The product requires every listed locale at 100%. */
const LOCALES = [
  ['en', 'English'], ['ja', '日本語'], ['zh-Hans', '简体中文'], ['zh-Hant', '繁體中文'], ['ko', '한국어'],
  ['es', 'Español'], ['fr', 'Français'], ['de', 'Deutsch'], ['it', 'Italiano'], ['pt-BR', 'Português (Brasil)'],
  ['pt-PT', 'Português (Portugal)'], ['ru', 'Русский'], ['uk', 'Українська'], ['pl', 'Polski'], ['nl', 'Nederlands'],
  ['sv', 'Svenska'], ['da', 'Dansk'], ['nb', 'Norsk bokmål'], ['fi', 'Suomi'], ['cs', 'Čeština'],
  ['sk', 'Slovenčina'], ['hu', 'Magyar'], ['ro', 'Română'], ['bg', 'Български'], ['el', 'Ελληνικά'],
  ['tr', 'Türkçe'], ['ar', 'العربية'], ['he', 'עברית'], ['fa', 'فارسی'], ['ur', 'اردو'],
  ['hi', 'हिन्दी'], ['bn', 'বাংলা'], ['ta', 'தமிழ்'], ['th', 'ไทย'], ['vi', 'Tiếng Việt'],
  ['id', 'Bahasa Indonesia'], ['ms', 'Bahasa Melayu'], ['fil', 'Filipino'], ['sw', 'Kiswahili'], ['ca', 'Català'],
  ['hr', 'Hrvatski'],
];
const RTL = new Set(['ar', 'he', 'fa', 'ur']);

const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];
/** Static = reads code/config; dynamic = talks to a running system (goals.md). */
const CATEGORIES = ['sast', 'secrets', 'sca', 'iac', 'ci', 'dast', 'cspm', 'ai'];
const STATIC_CATS = new Set(['sast', 'secrets', 'sca', 'iac', 'ci']);
const TRIAGE = ['open', 'in_progress', 'resolved', 'ignored', 'false_positive', 'accepted_risk'];
const SCAN_STATES = ['new', 'continuing', 'reopened', 'fixed'];
/** ADR-0008 decision 7: the seven run states. */
const CELL_STATES = ['ran', 'partial', 'skipped', 'failed', 'disabled', 'not_implemented', 'no_record'];
const ROLES = ['admin', 'editor', 'viewer'];
const PROVIDERS = ['aws', 'gcp', 'azure'];
/** The twelve checks the README documents (src/dashboard/data.ts DOCUMENTED_SCANNERS; the mock's id for osv_scanner is 'osv'). */
const DOCUMENTED = ['gitleaks', 'semgrep', 'trivy_fs', 'npm_audit', 'zizmor', 'checkov', 'trivy_config', 'prowler', 'zap', 'nuclei', 'osv', 'install_guard'];

/** Language registry (src/languages/*). status: supported | coming_soon. */
const LANGUAGES = [
  { id: 'javascript', status: 'supported', manifests: ['package.json', 'package-lock.json'] },
  { id: 'typescript', status: 'supported', manifests: ['tsconfig.json'] },
  { id: 'php', status: 'supported', manifests: ['composer.json', 'composer.lock'] },
  { id: 'python', status: 'supported', manifests: ['requirements.txt', 'pyproject.toml'] },
  { id: 'java', status: 'supported', manifests: ['pom.xml', 'build.gradle'] },
  { id: 'go', status: 'supported', manifests: ['go.mod', 'go.sum'] },
  { id: 'terraform', status: 'supported', manifests: ['*.tf'] },
  { id: 'ruby', status: 'coming_soon', manifests: ['Gemfile.lock'] },
  { id: 'csharp', status: 'coming_soon', manifests: ['*.csproj'] },
  { id: 'kotlin', status: 'coming_soon', manifests: ['build.gradle.kts'] },
  { id: 'rust', status: 'coming_soon', manifests: ['Cargo.lock'] },
];
const CODE_LANGS = ['javascript', 'typescript', 'php', 'python', 'java', 'go'];
const ALL_CODE = CODE_LANGS.concat(['ruby', 'csharp', 'kotlin', 'rust']);

/** Adapter catalog (src/plugins/*), from ADR-0009 §2.4. status: installed | available | coming_soon. */
const ADAPTERS = [
  { id: 'semgrep', name: 'Semgrep CE', cat: 'sast', langs: CODE_LANGS, prov: [], license: 'LGPL-2.1', status: 'installed', def: true, pin: '1.95.0' },
  { id: 'bandit', name: 'Bandit', cat: 'sast', langs: ['python'], prov: [], license: 'Apache-2.0', status: 'available', def: false, pin: '1.7.10' },
  { id: 'gosec', name: 'gosec', cat: 'sast', langs: ['go'], prov: [], license: 'Apache-2.0', status: 'available', def: false, pin: '2.21.4' },
  { id: 'spotbugs', name: 'SpotBugs + Find Security Bugs', cat: 'sast', langs: ['java', 'kotlin'], prov: [], license: 'LGPL-2.1', status: 'available', def: false, pin: '4.8.6', exec: true },
  { id: 'bearer', name: 'Bearer CLI', cat: 'sast', langs: ['javascript', 'typescript', 'php', 'python', 'java', 'go', 'ruby'], prov: [], license: null, status: 'coming_soon', def: false, pin: null },
  { id: 'gitleaks', name: 'Gitleaks', cat: 'secrets', langs: [], prov: [], license: 'MIT', status: 'installed', def: true, pin: '8.21.2' },
  { id: 'trufflehog', name: 'TruffleHog OSS', cat: 'secrets', langs: [], prov: [], license: 'AGPL-3.0', status: 'available', def: false, pin: '3.88.0' },
  { id: 'trivy_fs', name: 'Trivy (fs)', cat: 'sca', langs: ['javascript', 'typescript', 'php', 'python', 'java', 'go', 'ruby', 'rust'], prov: [], license: 'Apache-2.0', status: 'installed', def: true, pin: '0.57.1' },
  { id: 'osv', name: 'OSV-Scanner', cat: 'sca', langs: ['javascript', 'typescript', 'php', 'python', 'java', 'go', 'ruby', 'rust'], prov: [], license: 'Apache-2.0', status: 'installed', def: true, pin: '1.9.1' },
  { id: 'npm_audit', name: 'npm / pnpm / yarn audit', cat: 'sca', langs: ['javascript', 'typescript'], prov: [], license: 'Artistic-2.0', status: 'installed', def: true, pin: '10.9.0' },
  { id: 'composer_audit', name: 'composer audit', cat: 'sca', langs: ['php'], prov: [], license: 'MIT', status: 'installed', def: true, pin: '2.8.3' },
  { id: 'pip_audit', name: 'pip-audit', cat: 'sca', langs: ['python'], prov: [], license: 'Apache-2.0', status: 'installed', def: true, pin: '2.7.3' },
  { id: 'govulncheck', name: 'govulncheck', cat: 'sca', langs: ['go'], prov: [], license: 'BSD-3-Clause', status: 'installed', def: true, pin: '1.1.3' },
  { id: 'grype', name: 'Grype', cat: 'sca', langs: ['javascript', 'typescript', 'php', 'python', 'java', 'go', 'ruby', 'rust'], prov: [], license: 'Apache-2.0', status: 'available', def: false, pin: '0.84.0' },
  { id: 'depcheck', name: 'OWASP Dependency-Check', cat: 'sca', langs: ['java', 'kotlin', 'javascript', 'csharp'], prov: [], license: 'Apache-2.0', status: 'available', def: false, pin: '11.1.0' },
  { id: 'checkov', name: 'Checkov', cat: 'iac', langs: ['terraform'], prov: [], license: 'Apache-2.0', status: 'installed', def: true, pin: '3.2.300' },
  { id: 'trivy_config', name: 'Trivy (config)', cat: 'iac', langs: ['terraform'], prov: [], license: 'Apache-2.0', status: 'installed', def: true, pin: '0.57.1' },
  { id: 'kics', name: 'KICS', cat: 'iac', langs: ['terraform'], prov: [], license: 'Apache-2.0', status: 'available', def: false, pin: '2.1.3' },
  { id: 'zizmor', name: 'zizmor', cat: 'ci', langs: [], prov: [], license: 'MIT', status: 'installed', def: true, pin: '0.8.0' },
  { id: 'install_guard', name: 'install_guard', cat: 'ci', langs: [], prov: [], license: 'Apache-2.0', status: 'installed', def: true, pin: null },
  { id: 'zap', name: 'ZAP (baseline / API)', cat: 'dast', langs: [], prov: [], license: 'Apache-2.0', status: 'installed', def: true, pin: '2.15.0' },
  { id: 'nuclei', name: 'Nuclei', cat: 'dast', langs: [], prov: [], license: 'MIT', status: 'installed', def: true, pin: '3.3.5' },
  { id: 'prowler', name: 'Prowler OSS', cat: 'cspm', langs: [], prov: ['aws', 'gcp', 'azure'], license: 'Apache-2.0', status: 'installed', def: true, pin: '5.0.0' },
  { id: 'scoutsuite', name: 'ScoutSuite', cat: 'cspm', langs: [], prov: ['aws', 'gcp', 'azure'], license: 'GPL-2.0', status: 'available', def: false, pin: '5.14.0' },
  { id: 'strix', name: 'Strix', cat: 'ai', langs: [], prov: [], license: null, status: 'coming_soon', def: false, pin: null },
  { id: 'hexstrike', name: 'HexStrike', cat: 'ai', langs: [], prov: [], license: null, status: 'coming_soon', def: false, pin: null },
];
const ADAPTER = Object.fromEntries(ADAPTERS.map((a) => [a.id, a]));

/** Knowledge base (secpatrol-authored, translated): CWE -> keys kb.<id>.{name,explain,impact,threat,fix}. */
const KB = {
  cwe89: { cwe: 'CWE-89', owasp: 'A03', },
  cwe79: { cwe: 'CWE-79', owasp: 'A03' },
  cwe798: { cwe: 'CWE-798', owasp: 'A07' },
  cwe502: { cwe: 'CWE-502', owasp: 'A08' },
  cwe1395: { cwe: 'CWE-1395', owasp: 'A06' },
  cwe732: { cwe: 'CWE-732', owasp: 'A01' },
  cwe693: { cwe: 'CWE-693', owasp: 'A05' },
  cwe829: { cwe: 'CWE-829', owasp: 'A08' },
  cwe284: { cwe: 'CWE-284', owasp: 'A05' },
  cwe22: { cwe: 'CWE-22', owasp: 'A01' },
  cwe319: { cwe: 'CWE-319', owasp: 'A02' },
};
const OWASP_URL = {
  A01: 'https://owasp.org/Top10/A01_2021-Broken_Access_Control/',
  A02: 'https://owasp.org/Top10/A02_2021-Cryptographic_Failures/',
  A03: 'https://owasp.org/Top10/A03_2021-Injection/',
  A05: 'https://owasp.org/Top10/A05_2021-Security_Misconfiguration/',
  A06: 'https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/',
  A07: 'https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/',
  A08: 'https://owasp.org/Top10/A08_2021-Software_and_Data_Integrity_Failures/',
};

/** Credential kinds (ADR-0009 §4.3). fields: [name, secret?]. later = §1.6. */
/** Kinds whose secret may come from an environment variable instead of the vault (env_ref). */
const ENV_REF_KINDS = ['git_token', 'tracker_token', 'ai_api_key', 'aws_account', 'gcp_service_account_json', 'azure_client_secret'];
const CRED_KINDS = {
  aws_account: { scope: 'aws', fields: [['accessKeyId', true], ['secretAccessKey', true], ['roleArn', false], ['externalId', true, true], ['expectedRoleName', false]] },
  gcp_service_account_json: { scope: 'gcp', fields: [['serviceAccountJson', true]] },
  gcp_workload_identity: { scope: 'gcp', fields: [['workloadProvider', false], ['serviceAccountEmail', false]] },
  azure_client_secret: { scope: 'azure', fields: [['tenantId', false], ['clientId', false], ['clientSecret', true]] },
  git_token: { scope: 'host', fields: [['token', true]] },
  tracker_token: { scope: 'host', fields: [['token', true]] },
  ai_api_key: { scope: 'endpoint', fields: [['apiKey', true]] },
  // For refKind aws_account the variable may hold session credentials (no role ARN needed, ADR-0009 §2.2), but the
  // expected role name is always required; a role ARN is optional (the 4th entry: shown only for that refKind).
  env_ref: { scope: 'any', fields: [['envName', false], ['refKind', false], ['expectedRoleName', false, false, 'aws_account'], ['roleArn', false, true, 'aws_account']] },
  // ADR-0009 Amendment C.4 item 2: a login for one test environment, sent only to that environment's host.
  dast_auth: { scope: 'host', fields: [['authMethod', false], ['authValue', true]] },
  notify_webhook: { scope: 'host', fields: [['webhookUrl', true]], later: true },
};
const DAST_AUTH_METHODS = ['form', 'bearer', 'cookie'];

/** ADR-0009 Amendment C.5: the flow terms of a run record. end = start + in − out holds for every record. */
const FLOW = ['new', 'reopened', 'initial', 'fixed', 'accepted', 'retired'];
const FLOW_IN = ['new', 'reopened', 'initial'];
const FLOW_OUT = ['fixed', 'accepted', 'retired'];
const TREND_DAYS = 100;
const TREND_RANGES = [7, 30, 90];
/** Amendment C.4 item 2: environment labels. `production` is guarded (C.4 item 4). */
const ENV_LABELS = ['dev', 'test', 'staging', 'production', 'other'];
/** Amendment C.3 item 1: provider service keys for "deployed to" (data from the provider plugins, not translated). */
const SERVICE_KEYS = {
  aws: ['aws:cloudfront', 'aws:ecs', 'aws:lambda', 'aws:ec2', 'aws:rds', 'aws:s3'],
  gcp: ['gcp:run', 'gcp:vertex-ai', 'gcp:gke', 'gcp:functions', 'gcp:storage'],
  azure: ['azure:app-service', 'azure:functions', 'azure:aks', 'azure:storage'],
};
/** Amendment C.3 item 4: starter templates (registry data). Paths stay empty for the user to fill in. */
const TEMPLATES = [
  { id: 'spa_api_ai', providers: ['aws', 'gcp'], components: [
    { name: 'web', langs: ['javascript', 'typescript'], framework: 'React', deployedTo: [{ cloud: 'unbound:aws', service: 'aws:cloudfront' }] },
    { name: 'api', langs: ['php'], framework: 'Laravel', deployedTo: [{ cloud: 'unbound:aws', service: 'aws:ecs' }] },
    { name: 'ai', langs: ['python'], framework: 'FastAPI', deployedTo: [{ cloud: 'unbound:gcp', service: 'gcp:run' }] }] },
  { id: 'monorepo', providers: [], components: [
    { name: 'web', langs: ['typescript'], framework: 'Next.js', deployedTo: [] },
    { name: 'api', langs: ['typescript'], framework: 'Express', deployedTo: [] },
    { name: 'worker', langs: ['go'], framework: '', deployedTo: [] }] },
  { id: 'serverless_aws', providers: ['aws'], components: [
    { name: 'functions', langs: ['python'], framework: '', deployedTo: [{ cloud: 'unbound:aws', service: 'aws:lambda' }] },
    { name: 'web', langs: ['typescript'], framework: 'React', deployedTo: [{ cloud: 'unbound:aws', service: 'aws:cloudfront' }] },
    { name: 'infra', langs: ['terraform'], framework: '', deployedTo: [] }] },
  { id: 'containers_gcp', providers: ['gcp'], components: [
    { name: 'api', langs: ['go'], framework: '', deployedTo: [{ cloud: 'unbound:gcp', service: 'gcp:run' }] },
    { name: 'web', langs: ['typescript'], framework: 'Vue', deployedTo: [{ cloud: 'unbound:gcp', service: 'gcp:run' }] }] },
];
/** Amendment C.2 item 1: the "Add project" wizard. */
const WIZ_STEPS = ['source', 'components', 'clouds', 'envs', 'schedule', 'review'];

const TRACKERS = [
  { id: 'github', later: false }, { id: 'webhook', later: false },
  { id: 'jira', later: true }, { id: 'linear', later: true }, { id: 'asana', later: true }, { id: 'gitlab', later: true },
];

// ---------------------------------------------------------------- mock data

function makeData() {
  const users = [
    { id: 'u1', name: 'Alex Morgan', email: 'alex@example.com', role: 'admin', status: 'active', lastSignIn: NOW - 20 * MIN, mustChange: false },
    { id: 'u2', name: 'Emi Sato', email: 'emi@example.com', role: 'editor', status: 'active', lastSignIn: NOW - 3 * HOUR, mustChange: false },
    { id: 'u3', name: 'Victor Lee', email: 'victor@example.com', role: 'viewer', status: 'active', lastSignIn: NOW - 2 * DAY, mustChange: false },
    { id: 'u4', name: 'Dana Novak', email: 'dana@example.com', role: 'editor', status: 'disabled', lastSignIn: NOW - 40 * DAY, mustChange: false },
  ];
  const credentials = [
    { id: 'c1', kind: 'aws_account', label: 'acme-shop AWS audit', scope: '123456789012', hint: '…MPLE', meta: { roleArn: 'arn:aws:iam::123456789012:role/secpatrol-audit', expectedRoleName: 'secpatrol-audit' }, created: NOW - 60 * DAY, rotated: NOW - 30 * DAY, lastUsed: NOW - 7 * HOUR },
    { id: 'c2', kind: 'gcp_service_account_json', label: 'acme-shop AI (GCP)', scope: 'acme-shop-ai-example', hint: 'sha256:3f9a…c21e', meta: {}, created: NOW - 45 * DAY, rotated: null, lastUsed: NOW - 7 * HOUR },
    { id: 'c3', kind: 'azure_client_secret', label: 'acme-blog Azure', scope: '00000000-0000-0000-0000-000000000001', hint: '…x7Qz', meta: {}, created: NOW - 20 * DAY, rotated: null, lastUsed: NOW - 1 * DAY },
    { id: 'c4', kind: 'git_token', label: 'Git read (acme-example)', scope: 'git.example.com/acme-example', hint: '…a1b2', meta: {}, created: NOW - 90 * DAY, rotated: NOW - 10 * DAY, lastUsed: NOW - 7 * HOUR },
    { id: 'c5', kind: 'tracker_token', label: 'Issues bot (acme-example)', scope: 'github.example.com/acme-example', hint: '…9f0d', meta: {}, created: NOW - 15 * DAY, rotated: null, lastUsed: NOW - 2 * DAY },
    { id: 'c6', kind: 'env_ref', label: 'AI key from environment', scope: 'api.example.com', hint: 'SECPATROL_AI_KEY', meta: { refKind: 'ai_api_key' }, created: NOW - 5 * DAY, rotated: null, lastUsed: null },
    { id: 'c7', kind: 'aws_account', label: 'acme-internal AWS audit', scope: '111122223333', hint: '…WXYZ', meta: { roleArn: 'arn:aws:iam::111122223333:role/secpatrol-audit', expectedRoleName: 'secpatrol-audit' }, created: NOW - 120 * DAY, rotated: NOW - 100 * DAY, lastUsed: NOW - 5 * DAY },
    { id: 'c8', kind: 'dast_auth', label: 'acme-shop staging login', scope: 'staging.acme-shop.example.com', hint: '…t0k3', meta: { authMethod: 'form' }, created: NOW - 14 * DAY, rotated: null, lastUsed: NOW - 7 * HOUR },
  ];
  const defaults = (cats) => Object.fromEntries(cats.map((c) => [c, ADAPTERS.filter((a) => a.cat === c && a.def).map((a) => a.id)]));
  const projects = [
    {
      id: 'acme-shop', description: 'Storefront, PHP API and recommendation service', repo: 'https://git.example.com/acme-example/acme-shop.git', gitCred: 'c4', reportLang: 'en',
      sourceCheck: { ok: true, at: NOW - 7 * HOUR }, dastNotWanted: false, manualOnly: false,
      components: [
        { name: 'web', path: 'apps/web', langs: ['javascript', 'typescript'], framework: 'React', deployedTo: [{ cloud: 'acme-aws', service: 'aws:cloudfront' }] },
        { name: 'api', path: 'services/api', langs: ['php'], framework: 'Laravel', deployedTo: [{ cloud: 'acme-aws', service: 'aws:ecs' }] },
        { name: 'ai', path: 'services/ai', langs: ['python'], framework: 'FastAPI', deployedTo: [{ cloud: 'acme-gcp', service: 'gcp:run' }, { cloud: 'acme-gcp', service: 'gcp:vertex-ai' }] },
      ],
      clouds: [
        { id: 'acme-aws', provider: 'aws', cred: 'c1', scope: '123456789012', regions: ['ap-northeast-1', 'us-east-1'], lastTest: { ok: true, at: NOW - 5 * HOUR } },
        { id: 'acme-gcp', provider: 'gcp', cred: 'c2', scope: 'acme-shop-ai-example', regions: ['asia-northeast1'], lastTest: { ok: true, at: NOW - 5 * HOUR } },
      ],
      envs: [
        { id: 'compose', name: 'compose', label: 'dev', kind: 'existing', baseUrl: 'http://vuln-app:3000', allowlist: ['vuln-app:3000'], nonLocal: true, reason: 'This install\'s compose service on dast-net', expiry: NOW + 60 * DAY, addedBy: 'Alex Morgan', components: ['web', 'api'], authCred: null, scanMode: 'passive' },
        { id: 'staging', name: 'staging', label: 'staging', kind: 'existing', baseUrl: 'https://staging.acme-shop.example.com', allowlist: ['staging.acme-shop.example.com'], nonLocal: true, reason: 'Our own staging site', expiry: NOW + 80 * DAY, addedBy: 'Alex Morgan', components: ['web', 'api', 'ai'], authCred: 'c8', scanMode: 'passive' },
      ],
      tools: defaults(CATEGORIES),
      // ADR-0011: places whose findings stay out of the open count. Reasons are data (typed by a person), not UI text.
      excludePaths: [
        { glob: 'e2e-targets/*', reason: 'Deliberately vulnerable apps for the DAST checks' },
        { glob: 'tests/fixtures/*', reason: 'Fake keys and sample data for the unit tests' },
      ],
      // What the latest report says about them: findings in each place (and how many are new), the two notes.
      excluded: { total: 19, byGlob: [{ glob: 'e2e-targets/*', total: 14, newCount: 3 }, { glob: 'tests/fixtures/*', total: 5, newCount: 0 }], overHalf: true, repoFindings: 31, returned: 2 },
    },
    {
      id: 'acme-blog', description: 'Company blog (Go) on Azure', repo: 'https://git.example.com/acme-example/acme-blog.git', gitCred: 'c4', reportLang: 'ja',
      sourceCheck: { ok: true, at: NOW - 23 * HOUR }, dastNotWanted: true, manualOnly: false,
      components: [{ name: 'site', path: '.', langs: ['go'], framework: 'net/http', deployedTo: [{ cloud: 'acme-blog-az', service: 'azure:app-service' }] }],
      clouds: [{ id: 'acme-blog-az', provider: 'azure', cred: 'c3', scope: '00000000-0000-0000-0000-000000000001', regions: ['japaneast'], lastTest: { ok: true, at: NOW - 1 * DAY } }],
      envs: [],
      tools: defaults(CATEGORIES),
    },
    {
      id: 'acme-internal', description: 'Internal Java back office and Terraform', repo: 'https://git.example.com/acme-example/acme-internal.git', gitCred: 'c4', reportLang: 'en',
      sourceCheck: { ok: true, at: NOW - 5 * DAY }, dastNotWanted: false, manualOnly: false,
      components: [
        { name: 'backend', path: 'backend', langs: ['java'], framework: 'Spring Boot', deployedTo: [{ cloud: 'acme-internal-aws', service: 'aws:ecs' }] },
        { name: 'infra', path: 'infra/terraform', langs: ['terraform'], framework: '', deployedTo: [] },
        { name: 'mobile', path: 'mobile', langs: ['kotlin'], framework: 'Android', deployedTo: [] },
      ],
      clouds: [{ id: 'acme-internal-aws', provider: 'aws', cred: 'c7', scope: '111122223333', regions: ['eu-west-1'], lastTest: { ok: false, at: NOW - 5 * DAY, reason: 'access_denied' } }],
      envs: [],
      tools: defaults(CATEGORIES),
    },
  ];
  projects.forEach((p) => { p.tools.ai = []; });

  // §3.1: one schedule per project (manual / daily / weekly in one zone). `since` = last create / change / resume.
  const schedules = [
    { id: 's1', project: 'acme-shop', kind: 'daily', time: '03:00', weekday: null, tz: 'Asia/Tokyo', enabled: true, since: NOW - 30 * DAY,
      lastSkip: { at: NOW - (1 * DAY + 6 * HOUR), reason: 'already_running' } },
    { id: 's3', project: 'acme-blog', kind: 'weekly', time: '02:00', weekday: 1, tz: 'UTC', enabled: true, since: NOW - 30 * DAY, lastSkip: null },
    { id: 's4', project: 'acme-internal', kind: 'daily', time: '06:00', weekday: null, tz: 'Europe/Dublin', enabled: false, since: NOW - 1 * DAY, lastSkip: null },
  ];
  // Part A: profiles of scans that ran elsewhere (CI), read from a git store. Read only; their own staleness rule.
  const external = [
    { profile: 'shop-web', lastAt: NOW - 3 * HOUR, partial: false, counts: { critical: 0, high: 2, medium: 5, low: 3, info: 1 },
      findings: [
        { sev: 'high', mark: 'new', tool: 'semgrep', rule: 'javascript.express.security.audit.xss.direct-response-write', loc: 'src/routes/profile.ts:88' },
        { sev: 'high', mark: 'existing', tool: 'trivy_fs', rule: 'EXAMPLE-2026-0101', loc: 'package-lock.json' },
        { sev: 'medium', mark: 'existing', tool: 'zizmor', rule: 'unpinned-uses', loc: '.github/workflows/build.yml:14' },
      ] },
    { profile: 'billing-api', lastAt: NOW - 4 * DAY, partial: false, counts: { critical: 1, high: 1, medium: 0, low: 0, info: 0 },
      findings: [
        { sev: 'critical', mark: 'existing', tool: 'gitleaks', rule: 'generic-api-key', loc: 'config/settings.example.py:12' },
        { sev: 'high', mark: 'existing', tool: 'semgrep', rule: 'python.lang.security.deserialization.avoid-pickle', loc: 'app/jobs/import.py:40' },
      ] },
    { profile: 'legacy-batch', lastAt: NOW - 1 * DAY, partial: true, counts: { critical: 0, high: 0, medium: 4, low: 2, info: 0 },
      findings: [
        { sev: 'medium', mark: 'new', tool: 'checkov', rule: 'CKV_AWS_18', loc: 'infra/s3.tf:3' },
      ] },
  ];

  const cell = (state, reason) => ({ state, reason: reason || null });
  const shopCells = () => ({
    semgrep: cell('ran'), gitleaks: cell('ran'), trivy_fs: cell('ran'), osv: cell('ran'), npm_audit: cell('ran'),
    composer_audit: cell('ran'), pip_audit: cell('skipped', 'no_lockfile'), zizmor: cell('ran'), checkov: cell('skipped', 'no_target'),
    trivy_config: cell('ran'), prowler: cell('partial', 'access_denied'), zap: cell('ran'), nuclei: cell('ran'), strix: cell('disabled', 'disabled_by_config'),
  });
  const runs = [];
  let n = 1060;
  // Counts are not written here: they come from the trend's run records (see the end of makeData).
  const mk = (project, ago, trigger, status, dur, cells, unins, counts, kind) => {
    runs.push({ id: 'r-' + (n--), project, startedAt: NOW - ago, trigger, status, durationS: dur, cells, uninspected: unins || [], rec: null, kind: kind || 'full' });
  };
  mk('acme-shop', 5 * MIN, 'manual', 'running', null, {}, [], null);
  mk('acme-shop', 7 * HOUR, 'schedule', 'partial', 1260, shopCells(), [{ scope: 'aws:s3:ap-northeast-1', reason: 'access_denied' }, { scope: 'aws:lambda:us-east-1', reason: 'access_denied' }], null);
  mk('acme-blog', 23 * HOUR, 'schedule', 'succeeded', 312, { semgrep: cell('ran'), gitleaks: cell('ran'), trivy_fs: cell('ran'), osv: cell('ran'), govulncheck: cell('ran'), zizmor: cell('ran'), prowler: cell('ran'), zap: cell('disabled', 'no_target'), nuclei: cell('disabled', 'no_target') }, [], null);
  mk('acme-shop', 1 * DAY + 7 * HOUR, 'schedule', 'failed', 95, { semgrep: cell('failed', 'timeout'), gitleaks: cell('ran'), trivy_fs: cell('failed', 'exit_code'), prowler: cell('skipped', 'credential_scope') }, [], null);
  mk('acme-shop', 1 * DAY + 6 * HOUR, 'schedule', 'skipped', 0, {}, [], null);
  runs[runs.length - 1].skipReason = 'already_running';
  mk('acme-internal', 5 * DAY + 2 * HOUR, 'cli', 'partial', 845, { semgrep: cell('ran'), gitleaks: cell('ran'), trivy_fs: cell('ran'), osv: cell('ran'), checkov: cell('ran'), trivy_config: cell('ran'), zizmor: cell('ran'), prowler: cell('ran'), npm_audit: cell('disabled', 'no_target'), zap: cell('disabled', 'no_target'), nuclei: cell('disabled', 'no_target'), bearer: cell('not_implemented', 'no_adapter') }, [{ scope: 'component:mobile (kotlin)', reason: 'not_covered' }], null);
  for (let i = 2; i <= 8; i++) {
    mk('acme-shop', i * DAY + 7 * HOUR, 'schedule', 'succeeded', 1100 + i * 13, shopCells(), [{ scope: 'aws:s3:ap-northeast-1', reason: 'access_denied' }], null);
    mk('acme-blog', i * DAY + 23 * HOUR, 'schedule', 'succeeded', 290 + i * 7, { semgrep: cell('ran'), gitleaks: cell('ran'), trivy_fs: cell('ran'), govulncheck: cell('ran'), prowler: cell('ran') }, [], null);
  }
  runs.sort((a, b) => b.startedAt - a.startedAt);
  // Amendment C.4 item 6: one row per environment in each DAST-capable run.
  runs.forEach((r) => {
    r.envs = [];
    if (r.project !== 'acme-shop') return;
    if (r.status === 'succeeded' || r.status === 'partial') r.envs = [{ env: 'compose', state: 'ran', reason: null }, { env: 'staging', state: 'ran', reason: null }];
    if (r.status === 'failed') r.envs = [{ env: 'compose', state: 'failed', reason: 'timeout' }, { env: 'staging', state: 'skipped', reason: 'timeout' }];
  });

  const F = (o) => Object.assign({ assignee: null, task: null, ignore: null, history: [], env: null }, o);
  const findings = [
    F({ id: 'f1', project: 'acme-shop', component: 'api', lang: 'php', provider: null, cat: 'sast', tool: 'semgrep', sev: 'high', rule: 'php.lang.security.injection.tainted-sql-string', kb: 'cwe89', loc: { file: 'services/api/app/Http/Controllers/OrderController.php', line: 88 }, toolText: 'User input flows into a manually built SQL string. Use parameterized queries.', scan: 'new', status: 'open', first: NOW - 7 * HOUR, last: NOW - 7 * HOUR, fp: 'b41c9e07d2' }),
    F({ id: 'f2', project: 'acme-shop', component: 'web', lang: 'typescript', provider: null, cat: 'sast', tool: 'semgrep', sev: 'high', rule: 'typescript.react.security.audit.react-dangerouslysetinnerhtml', kb: 'cwe79', loc: { file: 'apps/web/src/components/ReviewBody.tsx', line: 31 }, toolText: 'Detected dangerouslySetInnerHTML with non-constant input.', scan: 'continuing', status: 'in_progress', assignee: 'u2', first: NOW - 6 * DAY, last: NOW - 7 * HOUR, fp: '7a0f33c1e8', task: { tracker: 'github', ref: '#142', url: 'https://github.example.com/acme-example/acme-shop/issues/142' } }),
    F({ id: 'f3', project: 'acme-shop', component: 'ai', lang: 'python', provider: null, cat: 'secrets', tool: 'gitleaks', sev: 'critical', rule: 'generic-api-key', kb: 'cwe798', loc: { file: 'services/ai/config/settings.py', line: 12 }, toolText: 'Detected a Generic API Key, potentially exposing access to various services.', scan: 'new', status: 'open', first: NOW - 7 * HOUR, last: NOW - 7 * HOUR, fp: 'e93d10aa57', secret: true }),
    F({ id: 'f4', project: 'acme-shop', component: 'ai', lang: 'python', provider: null, cat: 'sast', tool: 'semgrep', sev: 'high', rule: 'python.lang.security.deserialization.avoid-pickle', kb: 'cwe502', loc: { file: 'services/ai/app/model_loader.py', line: 44 }, toolText: 'Avoid using pickle, which is known to lead to code execution vulnerabilities.', scan: 'continuing', status: 'open', first: NOW - 4 * DAY, last: NOW - 7 * HOUR, fp: '0c6b2f9e14' }),
    F({ id: 'f5', project: 'acme-shop', component: 'web', lang: 'javascript', provider: null, cat: 'sca', tool: 'trivy_fs', sev: 'medium', rule: 'EXAMPLE-2026-0001', kb: 'cwe1395', loc: { file: 'apps/web/package-lock.json', pkg: 'example-markdown-lib 2.3.1', fixed: '2.3.4' }, toolText: 'example-markdown-lib: crafted input may bypass the sanitizer (fictional advisory).', scan: 'continuing', status: 'accepted_risk', ignore: { reason: 'accepted_risk', note: 'Only admin-authored content is rendered; upgrade planned with the next release.', expiry: NOW + 21 * DAY, by: 'Alex Morgan' }, first: NOW - 12 * DAY, last: NOW - 7 * HOUR, fp: '55e1d0b7aa', advisory: 'https://advisories.example.com/EXAMPLE-2026-0001' }),
    F({ id: 'f6', project: 'acme-shop', component: 'api', lang: 'php', provider: null, cat: 'sca', tool: 'composer_audit', sev: 'high', rule: 'EXAMPLE-2026-0002', kb: 'cwe1395', loc: { file: 'services/api/composer.lock', pkg: 'example/http-client 4.1.0', fixed: '4.1.2' }, toolText: 'example/http-client: redirect handling forwards authorization headers (fictional advisory).', scan: 'new', status: 'open', first: NOW - 7 * HOUR, last: NOW - 7 * HOUR, fp: 'a2d4e6f801', advisory: 'https://advisories.example.com/EXAMPLE-2026-0002' }),
    F({ id: 'f7', project: 'acme-shop', component: null, lang: null, provider: 'aws', cat: 'cspm', tool: 'prowler', sev: 'high', rule: 's3_bucket_level_public_access_block', kb: 'cwe732', loc: { resource: 'arn:aws:s3:::acme-shop-assets-example', scope: 'aws:s3:global', account: '123456789012' }, toolText: 'Bucket acme-shop-assets-example does not have bucket-level public access block enabled.', scan: 'continuing', status: 'open', first: NOW - 9 * DAY, last: NOW - 7 * HOUR, fp: '3be0c88d12' }),
    F({ id: 'f8', project: 'acme-shop', component: null, lang: null, provider: 'gcp', cat: 'cspm', tool: 'prowler', sev: 'medium', rule: 'cloudstorage_bucket_uniform_bucket_level_access', kb: 'cwe732', loc: { resource: 'gs://acme-shop-ai-models-example', scope: 'gcp:storage:asia-northeast1', account: 'acme-shop-ai-example' }, toolText: 'Bucket acme-shop-ai-models-example does not have uniform bucket-level access enabled.', scan: 'new', status: 'open', first: NOW - 7 * HOUR, last: NOW - 7 * HOUR, fp: '9e77a1c043' }),
    F({ id: 'f9', project: 'acme-shop', component: null, lang: null, provider: null, cat: 'dast', tool: 'zap', sev: 'medium', rule: '10038', kb: 'cwe693', loc: { url: 'https://staging.acme-shop.example.com/' }, toolText: 'Content Security Policy (CSP) Header Not Set', env: 'staging', scan: 'reopened', status: 'open', first: NOW - 20 * DAY, last: NOW - 7 * HOUR, fp: '61f0b2c9d7' }),
    F({ id: 'f10', project: 'acme-shop', component: null, lang: null, provider: null, cat: 'ci', tool: 'zizmor', sev: 'medium', rule: 'unpinned-uses', kb: 'cwe829', loc: { file: '.github/workflows/deploy.yml', line: 23 }, toolText: 'unpinned action reference', scan: 'continuing', status: 'ignored', ignore: { reason: 'ignored', note: 'Workflow is disabled and will be removed.', expiry: NOW + 10 * DAY, by: 'Emi Sato' }, first: NOW - 30 * DAY, last: NOW - 7 * HOUR, fp: 'd0a9c3e517' }),
    F({ id: 'f11', project: 'acme-internal', component: 'infra', lang: 'terraform', provider: null, cat: 'iac', tool: 'checkov', sev: 'high', rule: 'CKV_AWS_277', kb: 'cwe284', loc: { file: 'infra/terraform/network.tf', line: 17 }, toolText: 'Ensure no security groups allow ingress from 0.0.0.0:0 to port -1', scan: 'continuing', status: 'open', assignee: 'u1', first: NOW - 15 * DAY, last: NOW - 5 * DAY, fp: '2f8c1d0b9a' }),
    F({ id: 'f12', project: 'acme-internal', component: 'backend', lang: 'java', provider: null, cat: 'sast', tool: 'semgrep', sev: 'high', rule: 'java.lang.security.httpservlet-path-traversal', kb: 'cwe22', loc: { file: 'backend/src/main/java/com/example/files/DownloadController.java', line: 52 }, toolText: 'Detected a potential path traversal. A user-supplied file name reaches a File constructor.', scan: 'fixed', status: 'resolved', first: NOW - 25 * DAY, last: NOW - 6 * DAY, fp: '4c2e9a7f60' }),
    F({ id: 'f13', project: 'acme-blog', component: 'site', lang: 'go', provider: null, cat: 'sast', tool: 'semgrep', sev: 'low', rule: 'go.lang.security.audit.net.use-tls', kb: 'cwe319', loc: { file: 'cmd/server/main.go', line: 40 }, toolText: 'Found an HTTP server without TLS.', scan: 'continuing', status: 'false_positive', ignore: { reason: 'false_positive', note: 'TLS ends at the load balancer in front of this server.', expiry: null, by: 'Emi Sato' }, first: NOW - 18 * DAY, last: NOW - 23 * HOUR, fp: '8d1e5b3c22' }),
    F({ id: 'f14', project: 'acme-blog', component: null, lang: null, provider: 'azure', cat: 'cspm', tool: 'prowler', sev: 'medium', rule: 'storage_secure_transfer_required_is_enabled', kb: 'cwe319', loc: { resource: 'acmeblogstorageexample', scope: 'azure:storage:japaneast', account: '00000000-0000-0000-0000-000000000001' }, toolText: 'Storage account acmeblogstorageexample does not require secure transfer.', scan: 'new', status: 'open', first: NOW - 23 * HOUR, last: NOW - 23 * HOUR, fp: 'c7b3e2a9f1' }),
    F({ id: 'f15', project: 'acme-shop', component: 'web', lang: 'javascript', provider: null, cat: 'sast', tool: 'semgrep', sev: 'low', rule: 'javascript.browser.security.insecure-document-method', kb: 'cwe79', loc: { file: 'apps/web/src/legacy/banner.js', line: 9 }, toolText: 'User controlled data in methods like document.write is an anti-pattern that can lead to XSS.', scan: 'continuing', status: 'open', first: NOW - 8 * DAY, last: NOW - 7 * HOUR, fp: '1a9f7c3e05' }),
    F({ id: 'f16', project: 'acme-shop', component: null, lang: null, provider: null, cat: 'dast', tool: 'nuclei', sev: 'info', rule: 'tech-detect', kb: null, loc: { url: 'https://staging.acme-shop.example.com/' }, toolText: 'Technology detected: nginx', env: 'staging', scan: 'continuing', status: 'open', first: NOW - 20 * DAY, last: NOW - 7 * HOUR, fp: '6e0d4b8a31' }),
  ];
  findings.forEach((f) => {
    f.history.push({ at: f.first, who: null, ev: 'hist.firstSeen' });
    if (f.scan === 'reopened') {
      f.history.push({ at: f.first + 6 * DAY, who: 'Emi Sato', ev: 'hist.resolved' });
      f.history.push({ at: f.last, who: null, ev: 'hist.reopened' });
    }
    if (f.assignee) f.history.push({ at: f.first + HOUR, who: 'Alex Morgan', ev: 'hist.assigned', arg: userName(users, f.assignee) });
    if (f.task) f.history.push({ at: f.first + 2 * HOUR, who: 'Emi Sato', ev: 'hist.taskCreated', arg: f.task.ref });
    if (f.ignore) f.history.push({ at: f.first + DAY, who: f.ignore.by, ev: 'hist.status', arg: f.status });
    if (f.scan === 'fixed') f.history.push({ at: f.last, who: null, ev: 'hist.notSeen' });
  });

  const integrations = {
    github: { configured: true, enabled: true, target: 'github.example.com/acme-example/acme-shop', cred: 'c5', visibility: 'private', allowPublic: false, groupByRule: true },
    webhook: { configured: true, enabled: false, target: 'https://hooks.example.com/secpatrol', cred: null, visibility: null, allowPublic: false, groupByRule: true },
  };

  const audit = [
    { at: NOW - 25 * MIN, actor: 'Alex Morgan', kind: 'auth', ev: 'audit.signIn', target: 'alex@example.com' },
    { at: NOW - 2 * HOUR, actor: 'Emi Sato', kind: 'triage', ev: 'audit.triage', target: 'f2', detail: 'in_progress' },
    { at: NOW - 5 * HOUR, actor: 'Alex Morgan', kind: 'credentials', ev: 'audit.credTest', target: 'acme-shop AWS audit' },
    { at: NOW - 1 * DAY, actor: 'Alex Morgan', kind: 'schedules', ev: 'audit.schedPaused', target: 's4 (acme-internal)' },
    { at: NOW - 2 * DAY, actor: 'Emi Sato', kind: 'tasks', ev: 'audit.taskCreated', target: 'f2 → #142' },
    { at: NOW - 3 * DAY, actor: 'Alex Morgan', kind: 'allowlist', ev: 'audit.allowNonLocal', target: 'staging.acme-shop.example.com' },
    { at: NOW - 5 * DAY, actor: 'Alex Morgan', kind: 'credentials', ev: 'audit.credAdded', target: 'AI key from environment' },
    { at: NOW - 10 * DAY, actor: 'Alex Morgan', kind: 'credentials', ev: 'audit.credRotated', target: 'Git read (acme-example)' },
    { at: NOW - 12 * DAY, actor: 'Alex Morgan', kind: 'users', ev: 'audit.userDisabled', target: 'dana@example.com' },
    { at: NOW - 30 * DAY, actor: 'Alex Morgan', kind: 'projects', ev: 'audit.projectUpdated', target: 'acme-shop' },
    { at: NOW - 60 * DAY, actor: 'system', kind: 'users', ev: 'audit.firstAdmin', target: 'alex@example.com' },
  ];

  const reportSchedules = [{ id: 'rs1', project: 'acme-shop', format: 'html', cadence: 'weekly', to: 'security@example.com' }];

  // A finished run's counts are its day's run record (C.5), the same record the trend chart draws, never a second
  // set of numbers. Running, queued and skipped runs have no record yet.
  const trend = makeTrend();
  runs.forEach((r) => {
    r.rec = null;
    if (r.status === 'running' || r.status === 'queued' || r.status === 'skipped') return;
    const rec = (trend[r.project] || [])[Math.floor((NOW - r.startedAt) / DAY)];
    if (rec) r.rec = { flow: rec.flow, holes: rec.holes, start: rec.flow ? rec.holes - FLOW_IN.reduce((a, k) => a + rec.flow[k], 0) + FLOW_OUT.reduce((a, k) => a + rec.flow[k], 0) : null };
  });
  return { users, credentials, projects, schedules, external, runs, findings, integrations, audit, reportSchedules, trend, nextRun: 1061, nextTask: 143 };
}

/**
 * Run records with the flow terms of ADR-0009 Amendment C.5, one per project per day, indexed by days ago (0 = today).
 * Built backwards from today's open count so `holes = previous holes + new + reopened + initial − fixed − accepted −
 * retired` holds for every record. The last 7 days are written out: all projects together go 19 → 12 with 8 new,
 * 13 fixed and 2 accepted, an example of a drop in the open count that hides real work. Fictional data.
 */
function makeTrend() {
  let seed = 20261112;
  const rnd = () => { seed = (Math.imul(seed, 1103515245) + 12345) >>> 0; return (seed >>> 8) / 16777216; };
  const pick = (max) => Math.floor(rnd() * (max + 1));
  const zero = () => ({ new: 0, reopened: 0, initial: 0, fixed: 0, accepted: 0, retired: 0 });
  const plan = {
    'acme-shop': { end: 10, first: 99, last: 0, scale: 3,
      recent: { 6: { new: 1, fixed: 4 }, 5: { fixed: 2, accepted: 1 }, 4: { fixed: 1 }, 3: { fixed: 2, accepted: 1 }, 2: { fixed: 1 }, 1: { health: 'failed', reasons: ['timeout', 'exit_code'] }, 0: { new: 4, fixed: 1, health: 'partial', reasons: ['access_denied'] } },
      events: { 20: { reopened: 1, new: 1 }, 41: { initial: 3, scope: true }, 63: { retired: 2, scope: true } } },
    'acme-blog': { end: 1, first: 99, last: 0, scale: 1, recent: { 3: { fixed: 1 }, 0: { new: 1 } }, events: { 70: { gap: true } } },
    'acme-internal': { end: 1, first: 69, last: 5, scale: 2, recent: { 5: { new: 2, fixed: 1, health: 'partial', reasons: ['not_covered'] }, 6: {} }, events: { 33: { accepted: 1 } } },
  };
  const out = {};
  Object.entries(plan).forEach(([pid, pl]) => {
    const recs = new Array(TREND_DAYS).fill(null);
    let holes = pl.end;
    for (let ago = pl.last; ago <= pl.first; ago++) {
      const spec = pl.recent[ago] || (ago < 7 ? {} : pl.events[ago]) || null;
      const rec = { holes, flow: zero(), health: 'ok', scope: false, reasons: [] };
      if (ago === pl.first) {
        rec.flow.initial = holes; rec.scope = true; // the first scan of the project: every hole is "first scan of a target"
      } else if (spec && spec.gap) {
        rec.flow = null; // a record older than schema 2: the chart shows a gap, never a derived number
      } else if (spec) {
        FLOW.forEach((k) => { rec.flow[k] = spec[k] || 0; });
        rec.health = spec.health || 'ok'; rec.scope = !!spec.scope; rec.reasons = spec.reasons || [];
      } else if (rnd() < 0.03) {
        rec.health = 'failed'; rec.reasons = ['timeout']; // a failed scanner fixes nothing
      } else {
        rec.flow.new = Math.min(holes, pick(pl.scale));
        rec.flow.reopened = holes - rec.flow.new > 0 && rnd() < 0.06 ? 1 : 0;
        rec.flow.fixed = holes > 24 ? 0 : pick(pl.scale);
        rec.flow.accepted = holes > 24 ? 0 : (rnd() < 0.08 ? 1 : 0);
        if (rnd() < 0.05) { rec.health = 'partial'; rec.reasons = ['access_denied']; }
      }
      recs[ago] = rec;
      if (rec.flow) holes = holes - FLOW_IN.reduce((a, k) => a + rec.flow[k], 0) + FLOW_OUT.reduce((a, k) => a + rec.flow[k], 0);
      else holes += 1;
    }
    out[pid] = recs;
  });
  return out;
}
function userName(users, id) { const u = users.find((x) => x.id === id); return u ? u.name : ''; }

// ---------------------------------------------------------------- state

const S = {
  locale: 'en', theme: 'system', tz: 'Asia/Tokyo', reportLang: 'en',
  role: 'admin', signedIn: false, setupDone: true, loginAttempts: 0, lockedUntil: 0,
  me: 'u1', navOpen: false,
  data: makeData(),
  fFilter: { project: '', component: '', environment: '', language: '', provider: '', category: '', tool: '', severity: '', status: 'unresolved', q: '', groupByRule: false },
  selected: new Set(),
  projectTab: 'components',
  draft: null,
  exEdit: null, // the places being edited on a project page (ADR-0011), saved by the card's own button
  runFilter: { project: '', status: '' },
  auditFilter: '',
  reportProject: 'acme-shop',
  // Overview trend (ADR-0009 Amendment C.1) and the one-project chart on a project page.
  trend: { range: 7, mode: 'run', projects: [], sel: null },
  ptrend: { range: 30, mode: 'run', projects: [], sel: null },
  easy: null, // the plain-question "Add project" (Amendment D)
  projAdvanced: null, // id of the project whose expert settings are open; others stay folded (Amendment D)
  wiz: null, // the "Add project" draft (Amendment C.2 item 1), kept until created or discarded
  // Job deadline per class in minutes (ADR-0009 §1.3 item 3, §1.4 lifetime, §1.5 Settings).
  deadlines: { component: 60, cloud: 55, dast: 60, ai: 60, exec: 60, store: 10 }, // = DEADLINE_DEFAULTS
  dlDraft: {}, dlErr: {},
};

function readPref(k, d) { try { const v = localStorage.getItem('secpatrol-mock.' + k); return v === null ? d : v; } catch (e) { return d; } }
function writePref(k, v) { try { localStorage.setItem('secpatrol-mock.' + k, v); } catch (e) { /* storage blocked: keep in memory */ } }

// ---------------------------------------------------------------- i18n

const CAT = (typeof window !== 'undefined' && window.SECPATROL_I18N) || { en: {} };
function t(key, vars) {
  const loc = CAT[S.locale];
  let s = loc && Object.prototype.hasOwnProperty.call(loc, key) ? loc[key] : undefined;
  if (s === undefined) s = CAT.en[key];
  if (s === undefined) { console.warn('missing i18n key', key); s = key; }
  if (vars) s = s.replace(/\{(\w+)\}/g, (m, k) => (vars[k] === undefined || vars[k] === null ? m : String(vars[k])));
  return s;
}
function hasKey(key) { return Object.prototype.hasOwnProperty.call(CAT.en, key); }
function localeCoverage(tag) {
  const keys = Object.keys(CAT.en);
  const loc = CAT[tag] || {};
  const have = keys.filter((k) => Object.prototype.hasOwnProperty.call(loc, k)).length;
  return keys.length ? Math.round((have / keys.length) * 100) : 0;
}
function intlLocale() { return S.locale; }
function fmtDate(ms) {
  if (ms === null || ms === undefined) return t('common.never');
  try { return new Intl.DateTimeFormat(intlLocale(), { dateStyle: 'medium', timeStyle: 'short', timeZone: S.tz }).format(new Date(ms)); } catch (e) { return new Date(ms).toISOString(); }
}
function fmtDay(ms) {
  try { return new Intl.DateTimeFormat(intlLocale(), { dateStyle: 'medium', timeZone: S.tz }).format(new Date(ms)); } catch (e) { return new Date(ms).toISOString().slice(0, 10); }
}
function fmtRel(ms) {
  if (ms === null || ms === undefined) return t('common.never');
  const diff = ms - NOW;
  const abs = Math.abs(diff);
  const rtf = new Intl.RelativeTimeFormat(intlLocale(), { numeric: 'auto' });
  if (abs < HOUR) return rtf.format(Math.round(diff / MIN), 'minute');
  if (abs < DAY) return rtf.format(Math.round(diff / HOUR), 'hour');
  return rtf.format(Math.round(diff / DAY), 'day');
}
function fmtNum(n) { return new Intl.NumberFormat(intlLocale()).format(n); }
function fmtDur(s) {
  if (s === null || s === undefined) return '—';
  if (s < 60) return t('dur.s', { s: fmtNum(s) });
  return t('dur.ms', { m: fmtNum(Math.floor(s / 60)), s: fmtNum(s % 60) });
}

// ---------------------------------------------------------------- DOM helpers

function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) {
      if (v === null || v === undefined || v === false) continue;
      if (k === 'class') el.className = v;
      else if (k === 'text') el.textContent = v;
      else if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2), v);
      else if (k === 'value') el.value = v;
      else if (k === 'checked') el.checked = !!v;
      else if (k === 'dataset') Object.assign(el.dataset, v);
      // If the page is served with CSP default-src 'self', inline style attributes are blocked but CSSOM is not.
      else if (k === 'style') setStyle(el, v);
      else el.setAttribute(k, v === true ? '' : String(v));
    }
  }
  append(el, kids);
  return el;
}
function append(el, kids) {
  for (const k of kids) {
    if (k === null || k === undefined || k === false) continue;
    if (Array.isArray(k)) append(el, k);
    else if (typeof k === 'string' || typeof k === 'number') el.appendChild(document.createTextNode(String(k)));
    else el.appendChild(k);
  }
}
// Styles go through CSSOM so the CSP (no 'unsafe-inline') does not drop them.
function setStyle(el, v) {
  if (typeof v !== 'string') throw new TypeError('style must be a CSS string');
  el.style.cssText = v;
}
function svg(tag, attrs, ...kids) {
  const el = document.createElementNS('http://www.w3.org/2000/svg', tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (k === 'style') setStyle(el, v);
    else el.setAttribute(k, String(v));
  }
  kids.forEach((k) => el.appendChild(typeof k === 'string' ? document.createTextNode(k) : k));
  return el;
}
function clear(el) { while (el.firstChild) el.removeChild(el.firstChild); }

// ---------------------------------------------------------------- permissions (ADR-0009 §4.7)

const PERMS = {
  admin: ['users', 'creds', 'attach', 'integrations', 'settingsOrg', 'nonLocal', 'projects', 'schedules', 'triage', 'tasks', 'reports'],
  editor: ['projects', 'schedules', 'triage', 'tasks', 'reports'],
  viewer: [],
};
function can(p) { return PERMS[S.role].includes(p); }
function guard(p, attrs) {
  if (can(p)) return attrs;
  return Object.assign({}, attrs, { disabled: true, title: t('perm.denied', { role: t('role.' + S.role) }), 'aria-disabled': 'true' });
}

// ---------------------------------------------------------------- UI primitives

function btn(label, onclick, opts) {
  const o = opts || {};
  const attrs = { class: 'btn ' + (o.kind || ''), type: 'button', onclick };
  if (o.perm) Object.assign(attrs, guard(o.perm, {}));
  if (o.disabled) attrs.disabled = true;
  if (o.title && !attrs.title) attrs.title = o.title;
  return h('button', attrs, label);
}
function badge(text, cls, title) { return h('span', { class: 'badge ' + (cls || ''), title }, text); }
function sevBadge(s) { return badge(t('sev.' + s), 'sev sev-' + s); }
function laterBadge() { return badge(t('common.later'), 'later', t('common.laterHelp')); }
function proposedBadge() { return badge(t('common.proposed'), 'proposed', t('common.proposedHelp')); }
function statusBadge(st) { return badge(t('triage.' + st), 'st st-' + st); }
/** The status badge of one finding; a resolved finding that the last scan still reported says it is still open (A12). */
function findingStatus(f) { return f.status === 'resolved' && f.scan !== 'fixed' ? h('span', null, statusBadge(f.status), ' ', badge(t('triage.awaitingScan'), 'warn')) : statusBadge(f.status); }
function scanBadge(st) { return badge(t('scan.' + st), 'scan scan-' + st); }
function cellBadge(st) { return badge(t('cell.' + st), 'cell cell-' + st); }
function card(title, body, extra) {
  return h('section', { class: 'card' }, h('div', { class: 'card-head' }, h('h2', { text: title }), extra || null), body);
}
function empty(textKey, action) {
  return h('div', { class: 'empty' }, h('p', { text: t(textKey) }), action || null);
}
function table(cols, rows, opts) {
  const o = opts || {};
  if (!rows.length) return empty(o.emptyKey || 'common.empty', o.emptyAction);
  const thead = h('thead', null, h('tr', null, cols.map((c) => h('th', { scope: 'col', class: c.cls || null }, c.head))));
  const tbody = h('tbody', null, rows.map((r) => h('tr', { class: o.rowClass ? o.rowClass(r) : null, onclick: o.onRow ? (e) => { if (!e.target.closest('button,a,input,select,label')) o.onRow(r); } : null }, cols.map((c) => h('td', { class: c.cls || null, 'data-label': typeof c.head === 'string' ? c.head : null }, c.cell(r))))));
  return h('div', { class: 'table-wrap' }, h('table', { class: 'tbl' + (o.onRow ? ' clickable' : '') }, thead, tbody));
}
let fieldSeq = 0;
function field(label, control, help, error) {
  const id = control.id || ('f' + (++fieldSeq));
  control.id = id;
  return h('div', { class: 'field' + (error ? ' has-error' : '') },
    h('label', { for: id, text: label }), control,
    help ? h('p', { class: 'help', text: help }) : null,
    error ? h('p', { class: 'error', role: 'alert', text: error }) : null);
}
function select(options, value, onchange, attrs) {
  const el = h('select', Object.assign({ onchange: (e) => onchange(e.target.value) }, attrs || {}),
    options.map(([v, label, dis]) => h('option', { value: v, disabled: dis || null }, label)));
  el.value = value;
  return el;
}
function input(attrs) { return h('input', Object.assign({ type: 'text' }, attrs)); }
function toggle(label, checked, onchange, attrs) {
  return h('label', { class: 'toggle' }, h('input', Object.assign({ type: 'checkbox', checked, onchange: (e) => onchange(e.target.checked) }, attrs || {})), h('span', { text: label }));
}
function tabs(items, active, onpick) {
  return h('div', { class: 'tabs', role: 'tablist' }, items.map(([id, label]) => h('button', { type: 'button', role: 'tab', class: 'tab' + (id === active ? ' active' : ''), 'aria-selected': id === active ? 'true' : 'false', onclick: () => onpick(id) }, label)));
}
function kv(pairs) {
  return h('dl', { class: 'kv' }, pairs.filter(Boolean).map(([k, v]) => [h('dt', { text: k }), h('dd', null, v)]));
}
function langName(id) { return t('lang.' + id); }
function provName(id) { return t('prov.' + id); }
function catName(id) { return t('cat.' + id); }
function code(text) { return h('code', { text }); }

// toasts
function toast(msg, kind) {
  const host = document.getElementById('toasts');
  const el = h('div', { class: 'toast ' + (kind || '') , role: 'status' }, msg);
  el.dataset.route = location.hash.split('?')[0]; // a toast belongs to the screen it was raised on
  host.appendChild(el);
  setTimeout(() => { el.classList.add('out'); setTimeout(() => el.remove(), 300); }, 3200);
}

// modal
let modalReturn = null;
function modal(title, body, actions, opts) {
  closeModal();
  modalReturn = document.activeElement;
  const o = opts || {};
  const box = h('div', { class: 'modal' + (o.wide ? ' wide' : ''), role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': 'modal-title' },
    h('div', { class: 'modal-head' }, h('h2', { id: 'modal-title', text: title }), h('button', { class: 'icon-btn', type: 'button', 'aria-label': t('common.close'), onclick: closeModal }, '×')),
    h('div', { class: 'modal-body' }, body),
    h('div', { class: 'modal-foot' }, actions || btn(t('common.close'), closeModal)));
  const back = h('div', { class: 'backdrop', id: 'modal', onclick: (e) => { if (e.target === back) closeModal(); } }, box);
  document.body.appendChild(back);
  const first = box.querySelector('input,select,textarea,button:not(.icon-btn)');
  if (first) first.focus();
  return box;
}
function closeModal() {
  const m = document.getElementById('modal');
  if (m) { m.remove(); if (modalReturn && modalReturn.focus) modalReturn.focus(); }
}
function confirmModal(title, text, okLabel, onok, danger) {
  modal(title, h('p', { text }), [btn(t('common.cancel'), closeModal), btn(okLabel, () => { closeModal(); onok(); }, { kind: danger ? 'danger' : 'primary' })]);
}

function addAudit(kind, ev, target, detail, detailKey) {
  S.data.audit.unshift({ at: NOW, actor: userName(S.data.users, S.me) + ' (' + t('role.' + S.role) + ')', kind, ev, target, detail, detailKey });
}

// ---------------------------------------------------------------- shell

const NAV = [
  ['overview', 'nav.overview'], ['projects', 'nav.projects'], ['findings', 'nav.findings'], ['runs', 'nav.runs'],
  ['reports', 'nav.reports'], ['schedules', 'nav.schedules'], ['tools', 'nav.tools'], ['credentials', 'nav.credentials'],
  ['integrations', 'nav.integrations'], ['users', 'nav.users'], ['audit', 'nav.audit'], ['settings', 'nav.settings'],
];

function applyLocale() {
  const root = document.documentElement;
  // A locale without a catalog shows English text, so the page is marked English / left-to-right.
  const shown = CAT[S.locale] ? S.locale : 'en';
  root.lang = shown;
  root.dir = RTL.has(shown) ? 'rtl' : 'ltr';
  if (S.theme === 'system') root.removeAttribute('data-theme'); else root.setAttribute('data-theme', S.theme);
  document.title = t('app.title');
}
function setLocale(tag) { S.locale = tag; writePref('locale', tag); applyLocale(); render(); }

function localePicker(id) {
  return select(LOCALES.map(([tag, name]) => [tag, name + (CAT[tag] ? '' : ' · ' + t('settings.enFallbackShort'))]), S.locale, setLocale, { id: id || 'locale-picker', 'aria-label': t('settings.uiLanguage') });
}

function shell(route, content) {
  const top = h('header', { class: 'topbar' },
    h('button', { class: 'icon-btn menu-btn', type: 'button', 'aria-label': t('nav.menu'), 'aria-expanded': S.navOpen ? 'true' : 'false', onclick: () => { S.navOpen = !S.navOpen; render(); } }, '☰'),
    h('a', { class: 'brand', href: '#/overview' }, h('span', { class: 'logo', 'aria-hidden': 'true' }, 'sp'), h('span', { text: 'secpatrol' })),
    h('span', { class: 'mock-flag', title: t('mock.bannerHelp') }, t('mock.banner')),
    h('div', { class: 'top-right' },
      h('label', { class: 'sr-only', for: 'role-switch', text: t('mock.viewAs') }),
      h('span', { class: 'top-label', 'aria-hidden': 'true', text: t('mock.viewAs') }),
      select(ROLES.map((r) => [r, t('role.' + r)]), S.role, (v) => { S.role = v; toast(t('mock.roleSwitched', { role: t('role.' + v) })); render(); }, { id: 'role-switch' }),
      localePicker(),
      btn(t('auth.signOut'), () => { S.signedIn = false; location.hash = '#/login'; toast(t('auth.signedOut')); }, { kind: 'ghost' })));
  const nav = h('nav', { class: 'sidenav' + (S.navOpen ? ' open' : ''), 'aria-label': t('nav.label') },
    h('ul', null, NAV.map(([id, key]) => h('li', null, h('a', { href: '#/' + id, class: route === id ? 'active' : null, 'aria-current': route === id ? 'page' : null, onclick: () => { S.navOpen = false; } }, t(key), id === 'findings' ? h('span', { class: 'count' }, fmtNum(openFindings().length)) : null)))),
    h('div', { class: 'nav-foot' }, h('p', { text: t('nav.signedInAs', { name: userName(S.data.users, S.me), role: t('role.' + S.role) }) }), h('p', { class: 'muted', text: 'v' + MOCK_VERSION })));
  const banner = CAT[S.locale] ? null : h('div', { class: 'notice' }, t('mock.localeFallback', { locale: LOCALES.find((l) => l[0] === S.locale)[1] }));
  const skip = h('button', { class: 'skip', type: 'button', onclick: () => { const m = document.getElementById('main'); if (m) m.focus(); } }, t('nav.skip'));
  return h('div', { class: 'app' }, skip, top, h('div', { class: 'body' }, nav, h('main', { id: 'main', tabindex: '-1' }, banner, content)));
}

function pageHead(title, sub, actions) {
  return h('div', { class: 'page-head' }, h('div', null, h('h1', { text: title }), sub ? h('p', { class: 'muted', text: sub }) : null), actions ? h('div', { class: 'actions' }, actions) : null);
}

// ---------------------------------------------------------------- screens: auth

function screenLogin() {
  let email = 'alex@example.com', pw = '', err = null;
  const locked = S.lockedUntil > Date.now();
  const wrap = h('div', { class: 'auth' });
  const draw = () => {
    clear(wrap);
    const emailIn = input({ type: 'email', autocomplete: 'username', value: email, oninput: (e) => { email = e.target.value; } });
    const pwIn = input({ type: 'password', autocomplete: 'current-password', value: pw, oninput: (e) => { pw = e.target.value; } });
    const isLocked = S.lockedUntil > Date.now();
    const form = h('form', { class: 'auth-card', onsubmit: (e) => {
      e.preventDefault();
      if (S.lockedUntil > Date.now()) return;
      if (!email || !pw) { err = t('auth.errRequired'); draw(); return; }
      // Unknown and disabled accounts get the same answer as a wrong password (no account enumeration).
      const u = S.data.users.find((x) => x.email.toLowerCase() === email.trim().toLowerCase());
      if (!u || u.status !== 'active' || pw === 'wrong' || pw.length < 8) {
        S.loginAttempts++;
        if (S.loginAttempts >= 5) {
          S.lockedUntil = Date.now() + 60 * 1000; err = t('auth.errLocked', { s: 60 });
          setTimeout(() => { if (wrap.isConnected) { err = null; draw(); } }, 60 * 1000 + 50);
        } else err = t('auth.errInvalid');
        draw(); return;
      }
      S.loginAttempts = 0; S.signedIn = true;
      S.me = u.id; S.role = u.role;
      location.hash = '#/overview';
      toast(t('auth.welcome', { name: userName(S.data.users, S.me) }));
    } },
    h('div', { class: 'auth-brand' }, h('span', { class: 'logo' }, 'sp'), h('span', { text: 'secpatrol' })),
    h('h1', { text: t('auth.signInTitle') }),
    h('p', { class: 'muted', text: t('auth.signInSub') }),
    err ? h('div', { class: 'alert error', role: 'alert' }, err) : null,
    field(t('auth.email'), emailIn),
    field(t('auth.password'), pwIn),
    h('button', { class: 'btn primary block', type: 'submit', disabled: isLocked || null }, t('auth.signIn')),
    h('p', { class: 'help', text: t('auth.mockHint') }),
    h('p', { class: 'help', text: t('auth.rateLimitNote') }),
    h('div', { class: 'auth-foot' },
      h('a', { href: '#/setup', text: t('auth.goSetup') }),
      localePicker('login-locale')));
    wrap.appendChild(form);
  };
  if (locked) {
    err = t('auth.errLocked', { s: Math.ceil((S.lockedUntil - Date.now()) / 1000) });
    setTimeout(() => { if (wrap.isConnected) { err = null; draw(); } }, S.lockedUntil - Date.now() + 50);
  }
  draw();
  return wrap;
}

function screenSetup() {
  const st = { token: '', name: '', email: '', pw: '', pw2: '', errors: {}, done: !S.setupDone ? false : null };
  const wrap = h('div', { class: 'auth' });
  const draw = () => {
    clear(wrap);
    if (S.setupDone && st.done !== true) {
      wrap.appendChild(h('div', { class: 'auth-card' },
        h('h1', { text: t('setup.title') }),
        h('div', { class: 'alert info' }, t('setup.alreadyDone')),
        h('p', { class: 'help', text: t('setup.mockReset') }),
        h('div', { class: 'row' }, btn(t('setup.showFresh'), () => { S.setupDone = false; draw(); }), h('a', { class: 'btn primary', href: '#/login' }, t('auth.signIn')))));
      return;
    }
    const e = st.errors;
    const mk = (k, type, ac) => input({ type, autocomplete: ac, value: st[k], oninput: (ev) => { st[k] = ev.target.value; } });
    wrap.appendChild(h('form', { class: 'auth-card', onsubmit: (ev) => {
      ev.preventDefault();
      st.errors = {};
      if (!/^SETUP-[A-Z0-9]{4}-[A-Z0-9]{4}$/.test(st.token.trim())) st.errors.token = t('setup.errToken');
      if (!st.name.trim()) st.errors.name = t('common.required');
      if (!/^[^@\s]+@[^@\s]+$/.test(st.email)) st.errors.email = t('setup.errEmail');
      if (st.pw.length < 12) st.errors.pw = t('setup.errPwLen');
      if (st.pw !== st.pw2) st.errors.pw2 = t('setup.errPwMatch');
      if (Object.keys(st.errors).length) { draw(); return; }
      S.setupDone = true; st.done = true; S.signedIn = true; S.role = 'admin';
      addAudit('users', 'audit.firstAdmin', st.email);
      location.hash = '#/overview';
      toast(t('setup.done'));
    } },
    h('div', { class: 'auth-brand' }, h('span', { class: 'logo' }, 'sp'), h('span', { text: 'secpatrol' })),
    h('h1', { text: t('setup.title') }),
    h('p', { class: 'muted', text: t('setup.sub') }),
    h('ol', { class: 'steps' }, h('li', { text: t('setup.step1') }), h('li', null, t('setup.step2'), ' ', code('docker compose logs admin')), h('li', { text: t('setup.step3') })),
    field(t('setup.token'), mk('token', 'text', 'one-time-code'), t('setup.tokenHelp'), e.token),
    field(t('users.name'), mk('name', 'text', 'name'), null, e.name),
    field(t('auth.email'), mk('email', 'email', 'username'), null, e.email),
    field(t('auth.password'), mk('pw', 'password', 'new-password'), t('setup.pwHelp'), e.pw),
    field(t('setup.pwConfirm'), mk('pw2', 'password', 'new-password'), null, e.pw2),
    h('button', { class: 'btn primary block', type: 'submit' }, t('setup.create')),
    h('p', { class: 'help', text: t('setup.mockHint') }),
    h('div', { class: 'auth-foot' }, h('a', { href: '#/login', text: t('setup.backToLogin') }), localePicker('setup-locale'))));
  };
  draw();
  return wrap;
}

// ---------------------------------------------------------------- data helpers

function project(id) { return S.data.projects.find((p) => p.id === id); }
/** Triage status is open or in progress (decides which action button a finding offers). */
function isUnresolved(f) { return f.status === 'open' || f.status === 'in_progress'; }
/**
 * An open hole: the predicate of the headline, the Projects "open" column, the topology and the trend chart alike.
 * A finding the user marks resolved stays a hole until a scan no longer reports it (ADR-0009 A12, C.1 item 2).
 */
function isHole(f) { return isUnresolved(f) || (f.status === 'resolved' && f.scan !== 'fixed'); }
function openFindings() { return S.data.findings.filter(isHole); }
function latestRun(pid) { return S.data.runs.find((r) => r.project === pid && r.status !== 'running' && r.status !== 'queued' && r.status !== 'skipped'); }
/** §3.5: the newest FINISHED scan (a partial run counts, a failed or skipped one does not) and the time it ended. */
function lastFinished(pid) { return S.data.runs.find((r) => r.project === pid && (r.status === 'succeeded' || r.status === 'partial')); }
function lastFinishedAt(pid) { const r = lastFinished(pid); return r ? r.startedAt + (r.durationS || 0) * 1000 : null; }
function schedOf(pid) { return S.data.schedules.find((x) => x.project === pid) || null; }
/** The weekday name in the UI language (0 = Sunday; 2026-01-04 is a Sunday). */
function weekdayName(d) { try { return new Intl.DateTimeFormat(S.locale, { weekday: 'long', timeZone: 'UTC' }).format(new Date(Date.UTC(2026, 0, 4 + d))); } catch (e) { return String(d); } }
function schedSummary(sc) {
  if (!sc || sc.kind === 'manual') return t('sched.manualOnly');
  return sc.kind === 'weekly' ? t('sched.sumWeekly', { day: weekdayName(sc.weekday), time: sc.time, tz: sc.tz }) : t('sched.sumDaily', { time: sc.time, tz: sc.tz });
}
/** The 5-field form of a schedule, for the mock's `nextRuns` (the product computes due times with Intl, spec §3.2). */
function schedCron(sc) { const [hh, mm] = sc.time.split(':').map(Number); return mm + ' ' + hh + ' * * ' + (sc.kind === 'weekly' ? sc.weekday : '*'); }
function schedNext(sc) { return sc.kind === 'manual' || !sc.enabled ? null : (nextRuns(schedCron(sc), sc.tz, 1) || [])[0] || null; }
/**
 * §3.5, one rule for the Overview, the project page and external projects: from FINISHED scans only.
 * Returns null (not listed) or { never, at }. Manual only and paused schedules are never listed; a project with no
 * finished scan is "never scanned" once now - since exceeds its allowed age.
 */
function staleOf(p) {
  const sc = schedOf(p.id);
  if (!sc || sc.kind === 'manual' || !sc.enabled) return null;
  const allowed = (sc.kind === 'weekly' ? STALE_DAYS.weekly : STALE_DAYS.daily) * DAY;
  const at = lastFinishedAt(p.id);
  if (at === null) return NOW - sc.since > allowed ? { never: true, at: null } : null;
  return NOW - at > allowed ? { never: false, at } : null;
}
function staleExternal(x) { return NOW - x.lastAt > STALE_DAYS.external * DAY ? { never: false, at: x.lastAt } : null; }
/** Who uses a credential, derived from saved projects and integrations (never a stored list that can go stale). */
function credUsers(id) {
  const projects = S.data.projects.filter((p) => p.gitCred === id || p.clouds.some((c) => c.cred === id) || p.envs.some((e) => e.authCred === id)).map((p) => p.id);
  const integrations = Object.keys(S.data.integrations).filter((k) => S.data.integrations[k].cred === id);
  return { projects, integrations, any: projects.length + integrations.length > 0 };
}
function credLabel(id) { const c = S.data.credentials.find((x) => x.id === id); return c ? c.label : t('common.none'); }
function locText(f) {
  const l = f.loc;
  if (l.file) return l.file + (l.line ? ':' + l.line : '');
  if (l.resource) return l.resource;
  if (l.url) return l.url;
  return '';
}

// ---------------------------------------------------------------- overview

function screenOverview() {
  const open = openFindings();
  const tiles = h('div', { class: 'tiles' }, SEVERITIES.map((s) => {
    const n = open.filter((f) => f.sev === s).length;
    const nNew = open.filter((f) => f.sev === s && f.scan === 'new').length;
    return h('a', { class: 'tile sev-tile sev-' + s, href: '#/findings?severity=' + s },
      h('span', { class: 'tile-label', text: t('sev.' + s) }),
      h('span', { class: 'tile-num', text: fmtNum(n) }),
      h('span', { class: 'tile-sub', text: t('overview.newCount', { n: fmtNum(nNew) }) }));
  }));

  // documented 10 checks × projects (ADR-0008 decision 8)
  const cols = [{ head: t('overview.check'), cell: (id) => h('span', null, ADAPTER[id].name, ' ', h('span', { class: 'muted small', text: catName(ADAPTER[id].cat) })) }]
    .concat(S.data.projects.map((p) => ({ head: p.id, cell: (id) => { const r = latestRun(p.id); const c = r && r.cells[id]; return cellBadge(c ? c.state : 'no_record'); } })))
    .concat([{ head: t('overview.verdict'), cell: (id) => {
      const st = S.data.projects.map((p) => { const r = latestRun(p.id); const c = r && r.cells[id]; return { c, stale: !r || staleOf(p) !== null }; });
      const enabled = st.filter((x) => x.c && x.c.state !== 'disabled');
      if (!enabled.length) return badge(t('overview.vUnknown'), 'muted');
      const ok = enabled.every((x) => x.c.state === 'ran' && !x.stale);
      return ok ? badge(t('overview.vOk'), 'ok') : badge(t('overview.vGaps'), 'warn');
    } }]);

  const stale = S.data.projects.filter((p) => staleOf(p) !== null);
  const staleExt = S.data.external.filter((x) => staleExternal(x) !== null);
  const recent = S.data.runs.slice(0, 5);
  return h('div', null,
    pageHead(t('overview.title'), t('overview.sub')),
    tiles,
    trendCard(S.trend, {}),
    // §3.5: UI projects with Run now; projects scanned elsewhere are listed too, without it.
    card(t('overview.notRecent'), stale.length || staleExt.length ? h('ul', { class: 'list' },
      stale.map((p) => { const st = staleOf(p); return h('li', null, h('a', { href: '#/projects/' + p.id, text: p.id }), ' ', h('span', { class: 'muted', text: st.never ? t('overview.neverScanned') : t('overview.lastScan', { when: fmtRel(st.at) }) }), ' ', btn(t('sched.runNow'), () => runNow(p.id, 'full'), { perm: 'schedules', kind: 'small' })); }),
      staleExt.map((x) => h('li', null, h('a', { href: '#/external/' + x.profile, text: x.profile }), ' ', badge(t('ext.badge'), 'muted'), ' ', h('span', { class: 'muted', text: t('overview.lastScan', { when: fmtRel(x.lastAt) }) })))) : empty('overview.noneStale'), h('span', { class: 'muted small', text: t('overview.notRecentRule') })),
    card(t('overview.coverage'), h('div', null, h('p', { class: 'help', text: t('overview.coverageHelp') }), table(cols, DOCUMENTED))),
    card(t('overview.recentRuns'), runsTable(recent), h('a', { href: '#/runs', text: t('common.viewAll') })));
}

// ---------------------------------------------------------------- trend chart (ADR-0009 Amendment C.1)

const zeroFlow = () => ({ new: 0, reopened: 0, initial: 0, fixed: 0, accepted: 0, retired: 0 });
const HEALTH_RANK = { ok: 0, partial: 1, failed: 2 };
/** A project's open holes at the end of a day: its last record up to that day (0 before its first record). */
function holesAt(pid, ago) {
  const recs = S.data.trend[pid] || [];
  for (let a = ago; a < TREND_DAYS; a++) if (recs[a]) return recs[a].holes;
  return 0;
}
/** One point per day of the range. Several projects are summed per day; the identity holds per project, so for the sum. */
function trendSeries(pids, range) {
  const pts = [];
  for (let ago = range - 1; ago >= 0; ago--) {
    const p = { ago, at: NOW - ago * DAY, start: 0, end: 0, flow: zeroFlow(), gap: false, gapNet: 0, health: null, scope: false, runs: 0, reasons: [] };
    pids.forEach((pid) => {
      p.start += holesAt(pid, ago + 1);
      p.end += holesAt(pid, ago);
      const r = (S.data.trend[pid] || [])[ago];
      if (!r) return;
      p.runs++;
      // A record without a breakdown adds only its net change (end − start of that project), shown as its own row.
      if (!r.flow) { p.gap = true; p.gapNet += holesAt(pid, ago) - holesAt(pid, ago + 1); } else FLOW.forEach((k) => { p.flow[k] += r.flow[k]; });
      if (p.health === null || HEALTH_RANK[r.health] > HEALTH_RANK[p.health]) p.health = r.health;
      if (r.scope) p.scope = true;
      r.reasons.forEach((x) => { if (!p.reasons.includes(x)) p.reasons.push(x); });
    });
    pts.push(p);
  }
  return pts;
}
/**
 * The whole range as one waterfall. A day without a breakdown is never split into terms: its net change
 * (end − start of the projects that lack a breakdown) is one "no breakdown (net)" row, so the waterfall always closes.
 */
function rangeSummary(pts) {
  const flow = zeroFlow();
  let gaps = 0, gapNet = 0;
  pts.forEach((p) => { if (p.gap) { gaps++; gapNet += p.gapNet; } FLOW.forEach((k) => { flow[k] += p.flow[k]; }); });
  return { start: pts[0].start, end: pts[pts.length - 1].end, flow, gap: gaps > 0, gapNet, gaps, from: pts[0].at, to: pts[pts.length - 1].at };
}
function fmtShort(ms) {
  try { return new Intl.DateTimeFormat(intlLocale(), { month: 'short', day: 'numeric', timeZone: S.tz }).format(new Date(ms)); } catch (e) { return new Date(ms).toISOString().slice(5, 10); }
}
function signed(n, sign) { return n === 0 ? fmtNum(0) : sign + fmtNum(n); }
function seg(items, value, onpick, label) {
  return h('div', { class: 'seg', role: 'group', 'aria-label': label }, items.map(([v, text]) => h('button', { type: 'button', class: 'seg-btn' + (v === value ? ' on' : ''), 'aria-pressed': v === value ? 'true' : 'false', onclick: () => onpick(v) }, text)));
}
function isRtl() { return document.documentElement.dir === 'rtl'; }

/** st = { range, mode: 'run' | 'cum', projects: [], sel: index | null }; opts.fixed = one project id (project page). */
function trendCard(st, opts) {
  const o = opts || {};
  const host = h('div', { class: 'tc' });
  const redraw = (focusPlot) => {
    clear(host);
    host.appendChild(trendBody(st, o, redraw));
    if (focusPlot) { const el = host.querySelector('.tc-plot'); if (el) el.focus({ preventScroll: true }); }
  };
  redraw(false);
  return card(o.fixed ? t('trend.projectTitle') : t('trend.title'), host);
}

function trendBody(st, o, redraw) {
  const pids = o.fixed ? [o.fixed] : (st.projects.length ? st.projects : S.data.projects.map((p) => p.id));
  const pts = trendSeries(pids, st.range);
  if (st.sel !== null && (st.sel < 0 || st.sel >= pts.length)) st.sel = null;
  const multi = pids.length > 1;
  const controls = h('div', { class: 'tc-controls' },
    h('div', { class: 'tc-ctl' }, h('span', { class: 'tc-ctl-label', text: t('trend.range') }), seg(TREND_RANGES.map((r) => [r, t('trend.days', { n: r })]), st.range, (v) => { st.range = v; st.sel = null; redraw(false); }, t('trend.range'))),
    h('div', { class: 'tc-ctl' }, h('span', { class: 'tc-ctl-label', text: t('trend.mode') }), seg([['run', multi ? t('trend.perDay') : t('trend.perRun')], ['cum', t('trend.cumulative')]], st.mode, (v) => { st.mode = v; redraw(false); }, t('trend.mode'))),
    o.fixed ? null : h('fieldset', { class: 'tc-projects' }, h('legend', { text: t('trend.projects') }),
      S.data.projects.map((p) => toggle(p.id, st.projects.length === 0 || st.projects.includes(p.id), (on) => {
        const cur = st.projects.length ? st.projects.slice() : S.data.projects.map((x) => x.id);
        const next = on ? Array.from(new Set(cur.concat(p.id))) : cur.filter((x) => x !== p.id);
        st.projects = next.length === S.data.projects.length || next.length === 0 ? [] : next;
        st.sel = null; redraw(false);
      }))));

  // series
  const series = { holes: pts.map((p) => p.end), new: [], fixed: [], accepted: [] };
  ['new', 'fixed', 'accepted'].forEach((k) => {
    let run = 0;
    series[k] = pts.map((p) => { if (p.gap) return null; if (st.mode === 'cum') { run += p.flow[k]; return run; } return p.flow[k]; });
  });
  const all = [].concat(series.holes, series.new, series.fixed, series.accepted).filter((v) => v !== null);
  const maxV = Math.max(1, ...all);
  const step = maxV <= 10 ? 2 : maxV <= 25 ? 5 : maxV <= 60 ? 10 : 20;
  const yMax = Math.ceil(maxV / step) * step;
  const W = 720, padS = 40, padE = 14, padT = 12, plotH = 190, base = padT + plotH, H = base + 46;
  const plotW = W - padS - padE;
  const n = pts.length;
  const rtl = isRtl();
  const X = (i) => { const x = n === 1 ? padS + plotW / 2 : padS + (i * plotW) / (n - 1); return rtl ? W - x : x; };
  const Y = (v) => base - (v / yMax) * plotH;
  const pathOf = (vals) => {
    let d = '', pen = false;
    vals.forEach((v, i) => {
      if (v === null) { pen = false; return; }
      d += (pen ? ' L' : ' M') + X(i).toFixed(1) + ' ' + Y(v).toFixed(1);
      pen = true;
    });
    return d.trim();
  };
  // The open-holes line breaks into and out of a day without a breakdown (C.1 item 4).
  const holesForLine = series.holes.map((v, i) => (pts[i].gap ? null : v));
  const g = [];
  for (let v = 0; v <= yMax; v += step) {
    g.push(svg('line', { x1: rtl ? W - padS : padS, x2: rtl ? padE : W - padE, y1: Y(v), y2: Y(v), class: 'grid' }));
    // text-anchor is logical: the SVG inherits the page direction, so in RTL "end" lies to the right of x.
    g.push(svg('text', { x: rtl ? W - padS + 6 : padS - 6, y: Y(v) + 4, 'text-anchor': 'end', class: 'axis' }, fmtNum(v)));
  }
  // The oldest label grows inward from its edge ("start"), the newest grows inward from the other edge ("end"),
  // in both directions; text-anchor follows the inherited direction, so no RTL swap is needed.
  const labelIdx = Array.from(new Set([0, Math.floor((n - 1) / 2), n - 1]));
  labelIdx.forEach((i) => g.push(svg('text', { x: X(i), y: base + 40, 'text-anchor': i === 0 && n > 1 ? 'start' : (i === n - 1 && n > 1 ? 'end' : 'middle'), class: 'axis' }, fmtShort(pts[i].at))));
  if (st.sel !== null) g.push(svg('line', { x1: X(st.sel), x2: X(st.sel), y1: padT, y2: base, class: 'sel-line' }));
  pts.forEach((p, i) => { if (p.gap) g.push(svg('line', { x1: X(i), x2: X(i), y1: padT, y2: base, class: 'gap-line' })); });
  g.push(svg('path', { d: pathOf(series.accepted), class: 'ln ln-accepted' }));
  g.push(svg('path', { d: pathOf(series.fixed), class: 'ln ln-fixed' }));
  g.push(svg('path', { d: pathOf(series.new), class: 'ln ln-new' }));
  g.push(svg('path', { d: pathOf(holesForLine), class: 'ln ln-holes' }));
  pts.forEach((p, i) => {
    if (n <= 31 || i === st.sel || p.gap) g.push(svg('circle', { cx: X(i), cy: Y(p.end), r: i === st.sel ? 5 : 3, class: 'dot' + (p.gap ? ' hollow' : '') + (i === st.sel ? ' on' : '') }));
    if (i === st.sel) ['new', 'fixed', 'accepted'].forEach((k) => { if (series[k][i] !== null) g.push(svg('circle', { cx: X(i), cy: Y(series[k][i]), r: 4, class: 'dot d-' + k })); });
    // marker row: failed / partial health and scope changes (C.1 item 1)
    const my = base + 16;
    if (p.health === 'failed' || p.health === 'partial') g.push(svg('path', { d: `M${X(i) - 5} ${my - 4} L${X(i) + 5} ${my - 4} L${X(i)} ${my + 4} Z`, class: 'mk mk-' + p.health }));
    if (p.scope) g.push(svg('path', { d: `M${X(i)} ${my + 4} l5 6 l-5 6 l-5 -6 Z`, class: 'mk mk-scope' }));
  });
  const plot = svg('svg', { viewBox: `0 0 ${W} ${H}`, class: 'tc-svg', role: 'img', 'aria-label': t('trend.aria', { from: fmtShort(pts[0].at), to: fmtShort(pts[n - 1].at), start: pts[0].start, end: pts[n - 1].end }) }, ...g);
  const tip = h('div', { class: 'tc-tip', role: 'presentation', hidden: true });
  const colW = plotW / Math.max(1, n - 1 || 1);
  pts.forEach((p, i) => {
    const r = svg('rect', { x: X(i) - colW / 2, y: padT, width: colW, height: base - padT + 26, class: 'hit' });
    r.addEventListener('mouseenter', () => {
      clear(tip);
      append(tip, [h('strong', { text: fmtDay(p.at) }), h('div', { text: t('trend.tipOpen', { n: fmtNum(p.end) }) }), h('div', { class: 'small', text: p.gap ? t('trend.noBreakdown') : flowLine(p.start, p.flow, p.end) }),
        p.health && p.health !== 'ok' ? h('div', { class: 'small', text: t('trend.health.' + p.health) }) : null, p.scope ? h('div', { class: 'small', text: t('trend.scopeChanged') }) : null]);
      tip.hidden = false;
      tip.style.left = ((X(i) / W) * 100).toFixed(2) + '%';
    });
    r.addEventListener('click', () => { st.sel = st.sel === i ? null : i; redraw(true); });
    plot.appendChild(r);
  });
  plot.addEventListener('mouseleave', () => { tip.hidden = true; });
  const plotWrap = h('div', { class: 'tc-plot', tabindex: '0', 'aria-describedby': 'tc-panel-' + (o.fixed ? 'p' : 'o'), 'aria-label': t('trend.keyboard'),
    onkeydown: (e) => {
      const fwd = rtl ? 'ArrowLeft' : 'ArrowRight', back = rtl ? 'ArrowRight' : 'ArrowLeft';
      if (e.key === fwd || e.key === back) { e.preventDefault(); const cur = st.sel === null ? (e.key === fwd ? -1 : n) : st.sel; st.sel = Math.max(0, Math.min(n - 1, cur + (e.key === fwd ? 1 : -1))); redraw(true); }
      if (e.key === 'Home') { e.preventDefault(); st.sel = 0; redraw(true); }
      if (e.key === 'End') { e.preventDefault(); st.sel = n - 1; redraw(true); }
      if (e.key === 'Escape') { st.sel = null; redraw(true); }
    } }, plot, tip);

  const legend = h('ul', { class: 'tc-legend' },
    [['holes', t('trend.lineHoles')], ['new', t('trend.lineNew')], ['fixed', t('trend.lineFixed')], ['accepted', t('trend.lineAccepted')]].map(([k, label]) => h('li', null, h('span', { class: 'sw sw-' + k, 'aria-hidden': 'true' }), label)),
    h('li', null, h('span', { class: 'mk-sw mk-failed', 'aria-hidden': 'true' }), t('trend.mkHealth')),
    h('li', null, h('span', { class: 'mk-sw mk-scope', 'aria-hidden': 'true' }), t('trend.mkScope')),
    h('li', null, h('span', { class: 'mk-sw mk-gap', 'aria-hidden': 'true' }), t('trend.mkGap')));

  const panel = h('div', { class: 'tc-panel', id: 'tc-panel-' + (o.fixed ? 'p' : 'o'), 'aria-live': 'polite' },
    st.sel === null ? waterfall(rangeSummary(pts), null) : waterfall(null, pts[st.sel]),
    st.sel === null ? h('p', { class: 'help', text: t('trend.pickHint') }) : btn(t('trend.showRange'), () => { st.sel = null; redraw(false); }, { kind: 'small' }));

  const tblCols = [
    { head: t('trend.colDay'), cell: (p) => fmtDay(p.at) },
    { head: t('trend.lineHoles'), cell: (p) => fmtNum(p.end) },
  ].concat(FLOW.map((k) => ({ head: t('trend.flow.' + k), cell: (p) => (p.gap ? '—' : fmtNum(p.flow[k])) })))
    .concat([
      { head: t('trend.colHealth'), cell: (p) => (p.health ? t('trend.health.' + p.health) : t('trend.noRun')) },
      { head: t('trend.colNotes'), cell: (p) => [p.gap ? t('trend.noBreakdown') : null, p.scope ? t('trend.scopeChanged') : null, p.reasons.length ? p.reasons.map((x) => t('reason.' + x)).join(', ') : null].filter(Boolean).join(' · ') || '—' },
    ]);
  const fallback = h('details', { class: 'tc-table' }, h('summary', { text: t('trend.tableToggle') }), table(tblCols, pts.slice().reverse()));

  return h('div', null,
    h('p', { class: 'help', text: o.fixed ? t('trend.helpProject') : t('trend.help') }),
    controls, plotWrap, legend, panel,
    h('p', { class: 'help', text: t('trend.fixedMeaning') }),
    fallback);
}

function flowLine(start, flow, end) {
  return t('trend.tipFlow', { start: fmtNum(start), new: fmtNum(flow.new), reopened: fmtNum(flow.reopened), initial: fmtNum(flow.initial), fixed: fmtNum(flow.fixed), accepted: fmtNum(flow.accepted), retired: fmtNum(flow.retired), end: fmtNum(end) });
}

/** The waterfall start → +new → +reopened → +first scan → −fixed → −accepted → −removed → end, drawn as offset bars. */
function waterfall(summary, point) {
  const src = summary || point;
  const title = summary ? t('trend.rangeTitle', { from: fmtDay(summary.from), to: fmtDay(summary.to) }) : t('trend.pointTitle', { date: fmtDay(point.at), n: point.runs });
  const head = h('div', { class: 'wf-head' }, h('h3', { text: title }),
    point && point.health ? badge(t('trend.health.' + point.health), point.health === 'ok' ? 'ok' : (point.health === 'failed' ? 'bad' : 'warn')) : null,
    point && point.scope ? badge(t('trend.scopeChanged'), 'muted') : null);
  const multiGap = point && point.gap && point.runs > 1;
  if (point && point.gap && !multiGap) return h('div', null, head, h('div', { class: 'alert warn' }, t('trend.noBreakdownLong', { start: fmtNum(point.start), end: fmtNum(point.end) })));
  // rows: [key, value, bar start, bar length]; the "no breakdown (net)" row can be + or −.
  const rows = [['start', src.start, 0, src.start]];
  let run = src.start, peak = src.start;
  FLOW_IN.forEach((k) => { rows.push([k, src.flow[k], run, src.flow[k]]); run += src.flow[k]; peak = Math.max(peak, run); });
  FLOW_OUT.forEach((k) => { run -= src.flow[k]; rows.push([k, src.flow[k], run, src.flow[k]]); });
  if (src.gap) { const g0 = run; run += src.gapNet; peak = Math.max(peak, run); rows.push(['gap', src.gapNet, Math.min(g0, run), Math.abs(src.gapNet)]); }
  rows.push(['end', src.end, 0, src.end]);
  const scale = Math.max(1, peak, src.end);
  const sum = (ks) => ks.reduce((a, k) => a + src.flow[k], 0);
  const list = h('ol', { class: 'wf' }, rows.map(([k, v, from, len]) => {
    const isBase = k === 'start' || k === 'end';
    const sign = FLOW_IN.includes(k) || (k === 'gap' && v > 0) ? '+' : (FLOW_OUT.includes(k) || (k === 'gap' && v < 0) ? '−' : '');
    return h('li', { class: 'wf-row wf-' + k + (v === 0 && !isBase ? ' zero' : '') },
      h('span', { class: 'wf-label', text: isBase ? t('trend.wf.' + k) : (k === 'gap' ? t('trend.wf.gap') : t('trend.flow.' + k)) }),
      h('span', { class: 'wf-track', 'aria-hidden': 'true' }, h('span', { class: 'wf-bar', style: `margin-inline-start:${((from / scale) * 100).toFixed(2)}%;inline-size:${((len / scale) * 100).toFixed(2)}%` })),
      h('span', { class: 'wf-val', text: isBase ? fmtNum(v) : signed(Math.abs(v), sign) }));
  }));
  const gapNet = src.gap ? src.gapNet : 0;
  const balanced = src.start + sum(FLOW_IN) - sum(FLOW_OUT) + gapNet === src.end;
  const identity = src.gap
    ? t('trend.identityGap', { start: fmtNum(src.start), inn: fmtNum(sum(FLOW_IN)), out: fmtNum(sum(FLOW_OUT)), gap: signed(Math.abs(gapNet), gapNet < 0 ? '−' : '+'), end: fmtNum(src.end) })
    : t('trend.identity', { start: fmtNum(src.start), inn: fmtNum(sum(FLOW_IN)), out: fmtNum(sum(FLOW_OUT)), end: fmtNum(src.end) });
  return h('div', null, head, list,
    h('p', { class: 'wf-identity' }, identity, ' ',
      balanced ? badge(t('trend.balanced'), 'ok') : badge(t('trend.unbalanced'), 'warn')),
    src.gap ? h('div', { class: 'alert warn' }, summary ? t('trend.gapNote', { n: summary.gaps }) : t('trend.gapNotePoint')) : null);
}

// ---------------------------------------------------------------- projects

function screenProjects() {
  const rows = S.data.projects;
  const cols = [
    { head: t('projects.name'), cell: (p) => h('a', { href: '#/projects/' + p.id, text: p.id }) },
    { head: t('projects.components'), cell: (p) => p.components.map((c) => h('span', { class: 'chip' }, c.name + ' · ' + c.langs.map(langName).join(', '))) },
    { head: t('projects.clouds'), cell: (p) => p.clouds.length ? p.clouds.map((c) => h('span', { class: 'chip prov-' + c.provider }, provName(c.provider) + ' ' + c.scope)) : h('span', { class: 'muted', text: t('common.none') }) },
    { head: t('projects.envs'), cell: (p) => p.envs.length ? p.envs.map((e) => envChip(e)) : h('span', { class: 'muted', text: p.dastNotWanted ? t('env.notWantedShort') : t('common.none') }) },
    { head: t('pstatus.title'), cell: (p) => { const s2 = setupItems(p); const done = s2.filter((x) => x.st === 'done').length; return badge(t('pstatus.count', { done, n: s2.length }), done === s2.length ? 'ok' : 'warn'); } },
    { head: t('projects.open'), cell: (p) => fmtNum(openFindings().filter((f) => f.project === p.id).length) },
    { head: t('projects.lastRun'), cell: (p) => { const r = latestRun(p.id); return r ? h('span', null, fmtRel(r.startedAt), ' ', runStatusBadge(r.status)) : t('common.never'); } },
  ];
  const startWizard = (tpl) => {
    if (S.wiz && !tpl) { location.hash = '#/projects/new-advanced'; return; }
    S.wiz = newWizard(tpl || '');
    location.hash = '#/projects/new-advanced';
  };
  return h('div', null,
    pageHead(t('projects.title'), t('projects.sub'), [btn(t('easy.expertShort'), () => startWizard(''), { perm: 'projects' }), btn(t('projects.add'), () => { location.hash = '#/projects/new'; }, { kind: 'primary', perm: 'projects' })]),
    S.wiz ? h('div', { class: 'alert info' }, t('wiz.draftExists', { id: S.wiz.id || t('wiz.untitled'), step: S.wiz.step + 1, n: WIZ_STEPS.length, when: fmtRel(S.wiz.saved) }), ' ',
      h('span', { class: 'row' }, btn(t('wiz.resume'), () => { location.hash = '#/projects/new-advanced'; }, { kind: 'small primary', perm: 'projects' }), btn(t('wiz.discardDraft'), () => confirmModal(t('wiz.discardDraft'), t('wiz.discardConfirm'), t('common.discard'), () => { S.wiz = null; render(); }, true), { kind: 'small danger', perm: 'projects' }))) : null,
    card(t('projects.all'), table(cols, rows, { onRow: (p) => { location.hash = '#/projects/' + p.id; }, emptyKey: 'projects.empty' })),
    externalCard(),
    h('div', { class: 'grid2' },
      card(t('easy.cardTitle'), h('div', null,
        h('p', { class: 'help', text: t('easy.cardHelp') }),
        h('ol', { class: 'steps' }, EASY_STEPS.map((k) => h('li', { text: t('easy.q.' + k) }))),
        btn(t('projects.add'), () => { location.hash = '#/projects/new'; }, { kind: 'primary', perm: 'projects' }))),
      card(t('projects.howTitle'), h('div', null,
        h('p', { class: 'help', text: t('projects.howHelp') }),
        h('ol', { class: 'steps' }, WIZ_STEPS.map((k) => h('li', null, h('strong', { text: t('wiz.step.' + k) }), ' — ', t('wiz.stepHelp.' + k)))),
        btn(t('easy.expertShort'), () => startWizard(''), { perm: 'projects' }))),
      card(t('tpl.title'), h('div', null,
        h('p', { class: 'help', text: t('tpl.help') }),
        h('ul', { class: 'tpl-list' }, TEMPLATES.map((tp) => h('li', { class: 'tpl' },
          h('div', null, h('strong', { text: t('tpl.' + tp.id + '.name') }), h('p', { class: 'help', text: t('tpl.' + tp.id + '.desc') }),
            h('div', null, tp.components.map((c) => h('span', { class: 'chip' }, c.name + ' · ' + c.langs.map(langName).join(', '))), tp.providers.map((x) => h('span', { class: 'chip prov-' + x }, provName(x))))),
          btn(t('tpl.use'), () => { S.wiz = newWizard(tp.id); location.hash = '#/projects/new-advanced'; }, { kind: 'small', perm: 'projects' }))))))));
}

// ---------------------------------------------------------------- "Add project" wizard (Amendment C.2 item 1)

/** The wizard state has the project's shape (components, clouds, envs), so the project forms and previews work on it. */
function newWizard(tplId) {
  const w = { step: 0, maxStep: 0, saved: NOW, id: '', description: '', srcType: 'repo', repo: '', localPath: '', gitCred: null, reportLang: S.locale,
    template: '', detected: false, hints: [], components: [], clouds: [], envs: [], dastNotWanted: false,
    sched: { manual: false, kind: 'daily', time: '03:00', weekday: 1, tz: S.tz }, runner: { kind: 'github', labels: 'self-hosted, linux, x64' }, runNow: true, excludePaths: [], err: null };
  if (tplId) { applyTemplate(w, tplId); w.step = 1; w.maxStep = 1; }
  return w;
}
function applyTemplate(w, tplId) {
  const tp = TEMPLATES.find((x) => x.id === tplId);
  if (!tp) return;
  w.template = tplId;
  w.components = tp.components.map((c) => ({ name: c.name, path: '', langs: c.langs.slice(), framework: c.framework, deployedTo: c.deployedTo.map((d) => Object.assign({}, d)), from: 'template' }));
  w.hints = tp.providers.map((pr) => ({ provider: pr, from: t('tpl.' + tplId + '.name') }));
}
/** Fictional result of the manifest-only detection job (C.2 step 2). Untrusted data: shown as text only. */
function detectInto(w) {
  w.detected = true;
  w.template = '';
  w.components = [
    { name: 'web', path: 'frontend', langs: ['javascript', 'typescript'], framework: 'React', deployedTo: [], from: 'frontend/package.json' },
    { name: 'admin-ui', path: 'frontend/admin', langs: ['javascript'], framework: 'Vue', deployedTo: [], from: 'frontend/admin/package.json' },
    { name: 'api', path: 'api', langs: ['php'], framework: 'Laravel', deployedTo: [], from: 'api/composer.json' },
    { name: 'ai', path: 'ai', langs: ['python'], framework: 'FastAPI', deployedTo: [], from: 'ai/pyproject.toml' },
  ];
  w.hints = [{ provider: 'aws', from: 'infra/main.tf' }, { provider: 'gcp', from: 'infra/ai.tf' }];
}
function wizToProject(w) {
  return { id: w.id, description: w.description.trim(), repo: w.srcType === 'repo' ? w.repo.trim() : w.localPath.trim(), gitCred: w.srcType === 'repo' ? w.gitCred : null, reportLang: w.reportLang,
    sourceCheck: null, dastNotWanted: w.dastNotWanted, manualOnly: w.sched.manual, runner: { kind: w.runner.kind, labels: runnerLabels(w.runner).join(', ') },
    components: w.components.map((c) => ({ name: c.name, path: c.path, langs: c.langs.slice(), framework: c.framework, deployedTo: (c.deployedTo || []).map((d) => Object.assign({}, d)) })),
    clouds: deepCopy(w.clouds), envs: deepCopy(w.envs), excludePaths: exclRows(w.excludePaths),
    tools: Object.fromEntries(CATEGORIES.map((c) => [c, c === 'ai' ? [] : ADAPTERS.filter((a) => a.cat === c && a.def).map((a) => a.id)])) };
}
function wizError(w, step) {
  if (step === 0) {
    if (!/^[a-z0-9][a-z0-9-]{1,40}$/.test(w.id)) return t('projects.errId');
    if (project(w.id)) return t('projects.errExists');
    if (w.srcType === 'repo' && !/^https:\/\/[^\s]+$/.test(w.repo.trim())) return t('wiz.errRepo');
    if (w.srcType === 'path' && !w.localPath.trim()) return t('wiz.errPath');
  }
  if (step === 1) {
    if (!w.components.length) return t('wiz.errNoComponents');
    if (w.components.some((c) => !c.name.trim() || !c.path.trim())) return t('wiz.errCompPath');
    if (w.components.some((c) => !c.langs.length)) return t('wiz.errCompLang');
    if (new Set(w.components.map((c) => c.name.trim())).size !== w.components.length) return t('wiz.errCompDup');
    if (exclError(w.excludePaths)) return t('excl.err');
  }
  if (step === 4 && !w.sched.manual && !/^([01]\d|2[0-3]):[0-5]\d$/.test(w.sched.time)) return t('sched.errTime');
  if (step === 4) { const re = runnerError(w.runner); if (re) return re; }
  return null;
}
function screenWizard() {
  if (!can('projects')) return h('div', null, pageHead(t('wiz.title')), h('div', { class: 'notice' }, t('perm.readOnly', { role: t('role.' + S.role) })), h('a', { href: '#/projects', text: t('common.back') }));
  if (!S.wiz) S.wiz = newWizard('');
  const w = S.wiz;
  const go = (to) => {
    if (to > w.step) { const e = wizError(w, w.step); if (e) { w.err = e; render(); return; } }
    w.err = null; w.step = to; w.maxStep = Math.max(w.maxStep, to); w.saved = NOW; render(); window.scrollTo(0, 0);
  };
  const stepper = h('ol', { class: 'stepper' }, WIZ_STEPS.map((k, i) => h('li', { class: 'stp' + (i === w.step ? ' cur' : '') + (i < w.step ? ' done' : '') },
    i <= w.maxStep && i !== w.step ? h('button', { type: 'button', class: 'stp-btn', onclick: () => go(i) }, h('span', { class: 'stp-n' }, i < w.step ? '✓' : fmtNum(i + 1)), t('wiz.step.' + k))
      : h('span', { class: 'stp-btn', 'aria-current': i === w.step ? 'step' : null }, h('span', { class: 'stp-n' }, fmtNum(i + 1)), t('wiz.step.' + k)))));
  const k = WIZ_STEPS[w.step];
  const body = k === 'source' ? wizSource(w) : k === 'components' ? wizComponents(w) : k === 'clouds' ? wizClouds(w) : k === 'envs' ? wizEnvs(w) : k === 'schedule' ? wizSchedule(w) : wizReview(w);
  const nav = h('div', { class: 'wiz-nav' },
    btn(t('wiz.saveExit'), () => { w.saved = NOW; toast(t('wiz.draftSaved')); location.hash = '#/projects'; }, { kind: 'ghost' }),
    h('span', { class: 'muted small', text: t('wiz.savedAt', { when: fmtRel(w.saved) }) }),
    h('span', { class: 'grow' }),
    w.step > 0 ? btn(t('wiz.back'), () => go(w.step - 1)) : null,
    w.step < WIZ_STEPS.length - 1 ? btn(t('wiz.next'), () => go(w.step + 1), { kind: 'primary' }) : btn(t('wiz.create'), () => wizCreate(w), { kind: 'primary' }));
  return h('div', null,
    h('p', { class: 'crumbs' }, h('a', { href: '#/projects', text: t('nav.projects') }), ' / ', t('wiz.title')),
    pageHead(t('wiz.title'), t('wiz.sub')),
    stepper,
    card(t('wiz.stepTitle', { n: w.step + 1, total: WIZ_STEPS.length, name: t('wiz.step.' + k) }), h('div', null, h('p', { class: 'help', text: t('wiz.stepHelp.' + k) }), body)),
    w.err ? h('div', { class: 'alert error', role: 'alert' }, w.err) : null,
    nav);
}
function wizSource(w) {
  const gitCreds = S.data.credentials.filter((c) => c.kind === 'git_token' || (c.kind === 'env_ref' && c.meta.refKind === 'git_token'));
  return h('div', null,
    h('div', { class: 'form-grid' },
      field(t('projects.id'), input({ value: w.id, placeholder: 'acme-shop', oninput: (e) => { w.id = e.target.value.trim(); } }), t('projects.idHelp')),
      field(t('project.description') + ' (' + t('common.optional') + ')', input({ value: w.description, oninput: (e) => { w.description = e.target.value; } }))),
    h('fieldset', { class: 'checks kind' }, h('legend', { text: t('wiz.srcType') }),
      h('label', { class: 'check' }, h('input', { type: 'radio', name: 'src', checked: w.srcType === 'repo', onchange: () => { w.srcType = 'repo'; render(); } }), h('span', { text: t('wiz.srcRepo') })),
      h('label', { class: 'check' }, h('input', { type: 'radio', name: 'src', checked: w.srcType === 'path', onchange: () => { w.srcType = 'path'; render(); } }), h('span', { text: t('wiz.srcPath') }))),
    w.srcType === 'repo' ? h('div', { class: 'form-grid' },
      field(t('projects.repo'), input({ value: w.repo, placeholder: 'https://git.example.com/acme-example/acme-shop.git', oninput: (e) => { w.repo = e.target.value; }, onchange: () => { if (!can('attach')) render(); } }), t('wiz.repoHelp')),
      wizGitCred(w, gitCreds))
      : field(t('wiz.localPath'), input({ value: w.localPath, placeholder: 'acme-shop', oninput: (e) => { w.localPath = e.target.value; } }), t('wiz.localPathHelp')));
}
/**
 * Git credential of the Source step (C.2 item 1.1). Only an admin attaches a credential (§4.3): an admin picks any
 * git credential; an editor's new project is created with none and an admin attaches it afterwards.
 */
function wizGitCred(w, gitCreds) {
  if (!can('attach')) { w.gitCred = null; return h('div', { class: 'alert warn' }, t('wiz.askAdminGit')); }
  const list = gitCreds;
  if (!list.length) return h('div', { class: 'alert warn' }, t('wiz.askAdminGit'));
  if (w.gitCred && !list.some((c) => c.id === w.gitCred)) w.gitCred = null;
  return field(t('project.gitCred'), select([['', t('common.none')]].concat(list.map((c) => [c.id, c.label + ' (' + c.scope + ')'])), w.gitCred || '', (v) => { w.gitCred = v || null; }),
    t('project.attachHelp'));
}
function wizComponents(w) {
  const langOpts = LANGUAGES.map((l) => l.id);
  const others = (c) => w.components.filter((x) => x !== c);
  const rows = w.components.map((c) => h('li', { class: 'wc' },
    h('div', { class: 'form-grid' },
      field(t('comp.name'), input({ value: c.name, oninput: (e) => { c.name = e.target.value; } })),
      field(t('comp.path'), input({ value: c.path, placeholder: c.from === 'template' ? t('wiz.pathFromTemplate') : 'api', oninput: (e) => { c.path = e.target.value; } })),
      field(t('comp.framework'), input({ value: c.framework, oninput: (e) => { c.framework = e.target.value; } }), t('comp.frameworkHelp'))),
    h('fieldset', { class: 'checks' }, h('legend', { text: t('comp.langs') }), langOpts.map((l) => {
      const L = LANGUAGES.find((x) => x.id === l);
      return h('label', { class: 'check' }, h('input', { type: 'checkbox', checked: c.langs.includes(l), onchange: (e) => { c.langs = e.target.checked ? c.langs.concat(l) : c.langs.filter((x) => x !== l); } }), h('span', null, langName(l), L.status === 'coming_soon' ? ' ' : '', L.status === 'coming_soon' ? badge(t('tools.st.coming_soon'), 'muted') : null));
    })),
    h('div', { class: 'row' },
      h('span', { class: 'muted small', text: c.from === 'template' ? t('wiz.fromTemplate') : (c.from ? t('wiz.fromManifest', { file: c.from }) : t('wiz.fromHand')) }),
      h('span', { class: 'grow' }),
      others(c).length ? select([['', t('wiz.mergeInto')]].concat(others(c).map((x) => [x.name, x.name])), '', (v) => {
        const target = w.components.find((x) => x.name === v);
        if (!target) return;
        target.langs = Array.from(new Set(target.langs.concat(c.langs)));
        target.framework = [target.framework, c.framework].filter(Boolean).join(', ');
        target.deployedTo = (target.deployedTo || []).concat(c.deployedTo || []);
        w.components = w.components.filter((x) => x !== c);
        toast(t('wiz.merged', { a: c.name, b: target.name })); render();
      }, { 'aria-label': t('wiz.mergeInto'), class: 'small-select' }) : null,
      btn(t('common.remove'), () => { w.components = w.components.filter((x) => x !== c); render(); }, { kind: 'small danger' }))));
  return h('div', null,
    h('div', { class: 'grid2' },
      h('div', { class: 'subcard' },
        h('h3', { text: t('wiz.detectTitle') }),
        h('p', { class: 'help', text: t('wiz.detectHelp') }),
        btn(w.detected ? t('wiz.detectAgain') : t('wiz.detect'), () => { detectInto(w); render(); }, { kind: 'primary' }),
        w.detected ? h('div', { class: 'alert info' }, t('wiz.detected', { n: w.components.length, list: w.hints.map((x) => provName(x.provider)).join(', ') })) : null),
      h('div', { class: 'subcard' },
        h('h3', { text: t('tpl.title') }),
        h('p', { class: 'help', text: t('tpl.helpWizard') }),
        select([['', t('common.choose')]].concat(TEMPLATES.map((tp) => [tp.id, t('tpl.' + tp.id + '.name')])), w.template, (v) => { if (v) { applyTemplate(w, v); w.detected = false; render(); } }, { 'aria-label': t('tpl.title') }),
        w.template ? h('p', { class: 'help', text: t('tpl.' + w.template + '.desc') }) : null)),
    w.hints.length ? h('p', null, h('span', { class: 'muted', text: t('wiz.providerHints') + ' ' }), w.hints.map((x) => h('span', { class: 'chip prov-' + x.provider, title: x.from }, provName(x.provider) + ' · ' + x.from))) : null,
    w.components.length ? h('ul', { class: 'wc-list' }, rows) : empty('wiz.noComponents'),
    btn(t('comp.add'), () => { w.components.push({ name: '', path: '', langs: [], framework: '', deployedTo: [], from: null }); render(); }),
    h('p', { class: 'help', text: t('comp.notCoveredHelp') }),
    exclBlock(w));
}
function wizClouds(w) {
  const used = Array.from(new Set(w.hints.map((x) => x.provider).concat(providersInUse(w))));
  const provRows = used.map((pr) => ({ pr, bound: w.clouds.filter((c) => c.provider === pr), from: w.hints.filter((x) => x.provider === pr).map((x) => x.from).concat(w.components.filter((c) => (c.deployedTo || []).some((d) => deployProvider(w, d) === pr)).map((c) => t('wiz.fromComponent', { name: c.name }))) }));
  return h('div', null,
    table([
      { head: t('cloud.provider'), cell: (r) => h('span', { class: 'chip prov-' + r.pr }, provName(r.pr)) },
      { head: t('wiz.hintFrom'), cell: (r) => r.from.length ? r.from.join(', ') : '—' },
      { head: t('wiz.binding'), cell: (r) => r.bound.length ? r.bound.map((c) => h('span', { class: 'chip' }, c.id + ' · ' + c.scope)) : badge(t('cov.notCovered'), 'bad') },
      { head: t('common.actions'), cell: (r) => btn(t('cloud.addFor', { prov: provName(r.pr) }), () => cloudModal(w, null, r.pr), { kind: 'small', perm: 'attach' }) },
    ], provRows, { emptyKey: 'wiz.noProviders' }),
    can('attach') ? null : h('div', { class: 'alert warn' }, t('cloud.credHelpEditor')),
    h('h3', { text: t('wiz.bindings') }),
    table([
      { head: t('cloud.id'), cell: (c) => h('strong', { text: c.id }) },
      { head: t('cloud.provider'), cell: (c) => provName(c.provider) },
      { head: t('cloud.scope'), cell: (c) => code(c.scope) },
      { head: t('cloud.credential'), cell: (c) => credLabel(c.cred) },
      { head: t('cloud.lastTest'), cell: (c) => c.lastTest ? badge(c.lastTest.ok ? t('cloud.testOk') : t('cloud.testFailed'), c.lastTest.ok ? 'ok' : 'bad') : badge(t('cloud.notTested'), 'warn') },
      { head: t('common.actions'), cell: (c) => h('div', { class: 'row' }, btn(t('cloud.testConn'), () => { c.lastTest = { ok: true, at: NOW }; toast(t('cloud.testDone', { id: c.id }), 'ok'); render(); }, { kind: 'small' }), btn(t('common.remove'), () => { w.clouds = w.clouds.filter((x) => x !== c); w.components.forEach((comp) => (comp.deployedTo || []).forEach((d) => { if (d.cloud === c.id) d.cloud = 'unbound:' + c.provider; })); render(); }, { kind: 'small danger' })) },
    ], w.clouds, { emptyKey: 'cloud.empty' }),
    btn(t('cloud.add'), () => cloudModal(w, null), { kind: 'small', perm: 'attach' }),
    h('h3', { text: t('wiz.whereRuns') }),
    h('p', { class: 'help', text: t('comp.deployedToHelp') }),
    w.components.length ? h('ul', { class: 'wc-list' }, w.components.map((c) => h('li', { class: 'wc' }, h('strong', { text: c.name }), deployEditor(w, c.deployedTo, render, true)))) : empty('wiz.noComponents'));
}
function wizEnvs(w) {
  return h('div', null,
    h('div', { class: 'alert info' }, t('env.how1')),
    table([
      { head: t('env.name'), cell: (e) => envChip(e) },
      { head: t('env.baseUrl'), cell: (e) => code(e.baseUrl) },
      { head: t('env.components'), cell: (e) => e.components.join(', ') || '—' },
      { head: t('env.auth'), cell: (e) => e.authCred ? credLabel(e.authCred) : t('env.noAuth') },
      { head: t('common.actions'), cell: (e) => h('div', { class: 'row' }, btn(t('common.edit'), () => envModal(w, e), { kind: 'small', disabled: !can('nonLocal'), title: can('nonLocal') ? null : t('web.nonLocalDenied') }), btn(t('common.remove'), () => { w.envs = w.envs.filter((x) => x !== e); render(); }, { kind: 'small danger' })) },
    ], w.envs, { emptyKey: 'env.empty' }),
    // Every environment the admin UI can reach is non-local, so adding one is admin-only (C.4 item 3).
    btn(t('env.add'), () => envModal(w, null), { kind: 'primary', disabled: !can('nonLocal'), title: can('nonLocal') ? null : t('web.nonLocalDenied') }),
    w.envs.length ? null : h('div', { class: w.dastNotWanted ? 'alert info' : 'alert warn' }, w.dastNotWanted ? t('pstatus.d.envNotWanted') : t('wiz.envSkip')),
    toggle(t('env.notWanted'), w.dastNotWanted, (v) => { w.dastNotWanted = v; render(); }),
    ephemeralCard());
}
function wizSchedule(w) {
  const TZS = ['UTC', 'Asia/Tokyo', 'Europe/Dublin', 'Europe/Berlin', 'America/New_York', 'America/Los_Angeles', 'Asia/Kolkata', 'Australia/Sydney'];
  const choose = (manual, kind) => { w.sched.manual = manual; if (kind) w.sched.kind = kind; render(); };
  // §1.1 item 1: manual / every day / every week, one schedule per project (no free cron expression).
  const nx = w.sched.manual ? null : schedNext({ kind: w.sched.kind, time: w.sched.time, weekday: w.sched.weekday, tz: w.sched.tz, enabled: true });
  return h('div', null,
    h('fieldset', { class: 'checks kind' }, h('legend', { text: t('wiz.when') }),
      h('label', { class: 'check' }, h('input', { type: 'radio', name: 'sched', checked: !w.sched.manual && w.sched.kind === 'daily', onchange: () => choose(false, 'daily') }), h('span', { text: t('sched.kindDaily') })),
      h('label', { class: 'check' }, h('input', { type: 'radio', name: 'sched', checked: !w.sched.manual && w.sched.kind === 'weekly', onchange: () => choose(false, 'weekly') }), h('span', { text: t('sched.kindWeekly') })),
      h('label', { class: 'check' }, h('input', { type: 'radio', name: 'sched', checked: w.sched.manual, onchange: () => choose(true) }), h('span', { text: t('sched.manualOnly') }))),
    w.sched.manual ? h('p', { class: 'help', text: t('sched.manualOnlyHelp') }) : h('div', null,
      h('div', { class: 'form-grid' },
        w.sched.kind === 'weekly' ? field(t('sched.weekday'), select([0, 1, 2, 3, 4, 5, 6].map((d) => [String(d), weekdayName(d)]), String(w.sched.weekday), (v) => { w.sched.weekday = Number(v); render(); })) : null,
        field(t('sched.time'), input({ type: 'time', value: w.sched.time, oninput: (e) => { w.sched.time = e.target.value; }, onchange: render })),
        field(t('sched.tz'), select(TZS.map((z) => [z, z]), w.sched.tz, (v) => { w.sched.tz = v; render(); }))),
      nx === null ? null : h('p', { class: 'help', text: t('sched.nextOnePreview') + ' ' + fmtDate(nx) })),
    runnerChoice(w));
}
/** Labels typed as "a, b, c" -> ['a', 'b', 'c'] (empty parts and repeats dropped). */
function runnerLabels(r) { return [...new Set(r.labels.split(',').map((x) => x.trim()).filter(Boolean))]; }
/** Self-hosted labels: at least one, and only characters that stay safe inside the shell command and the YAML shown. */
function runnerError(r) {
  if (r.kind !== 'self') return null;
  const labels = runnerLabels(r);
  if (!labels.length) return t('wiz.errRunnerLabels');
  if (labels.some((x) => !/^[A-Za-z0-9._-]+$/.test(x))) return t('wiz.errRunnerLabelChars');
  return null;
}
function runnerCard(r) {
  return card(t('wiz.runnerSetup'), h('div', null, h('p', { class: 'help', text: t('wiz.runnerSetupHelp') }), h('pre', { class: 'pre' }, runnerSetupText(r))));
}
/** The runs-on value the example workflows will use, and the repo variable that selects it. */
function runnerSetupText(r) {
  if (r.kind !== 'self') return '# SECPATROL_RUNS_ON: not set\nruns-on: ubuntu-latest';
  const labels = runnerLabels(r);
  return "gh variable set SECPATROL_RUNS_ON --body '" + JSON.stringify(labels) + "'\n# then the workflows use\nruns-on: [" + labels.join(', ') + ']';
}
function runnerChoice(w) {
  const r = w.runner;
  return h('fieldset', { class: 'checks kind' }, h('legend', { text: t('wiz.runnerTitle') }),
    h('label', { class: 'check' }, h('input', { type: 'radio', name: 'runner', checked: r.kind === 'github', onchange: () => { r.kind = 'github'; render(); } }), h('span', { text: t('wiz.runnerGithub') })),
    h('label', { class: 'check' }, h('input', { type: 'radio', name: 'runner', checked: r.kind === 'self', onchange: () => { r.kind = 'self'; render(); } }), h('span', { text: t('wiz.runnerSelf') })),
    r.kind === 'github' ? h('p', { class: 'help', text: t('wiz.runnerGithubHelp') }) : h('div', null,
      h('p', { class: 'help', text: t('wiz.runnerSelfHelp') }),
      field(t('wiz.runnerLabels'), input({ value: r.labels, spellcheck: 'false', oninput: (e) => { r.labels = e.target.value; }, onchange: render })),
      h('div', { class: 'alert warn' }, t('wiz.runnerPublicWarn'))));
}
function wizReview(w) {
  const p = wizToProject(w);
  const unbound = providersInUse(p).filter((pr) => !p.clouds.some((c) => c.provider === pr));
  const missing = [];
  for (let i = 0; i < WIZ_STEPS.length - 1; i++) { const e = wizError(w, i); if (e) missing.push(t('wiz.step.' + WIZ_STEPS[i]) + ': ' + e); }
  return h('div', null,
    missing.length ? h('div', { class: 'alert error' }, t('wiz.fixFirst'), h('ul', { class: 'list' }, missing.map((m) => h('li', { text: m })))) : null,
    kv([
      [t('projects.id'), code(p.id || '—')],
      [t('projects.repo'), p.repo ? code(p.repo) : '—'],
      [t('project.gitCred'), p.gitCred ? credLabel(p.gitCred) : t('common.none')],
      [t('projects.components'), p.components.length ? p.components.map((c) => h('span', { class: 'chip' }, c.name + ' · ' + c.langs.map(langName).join(', '))) : '—'],
      [t('excl.title'), p.excludePaths.length ? h('span', null, p.excludePaths.map((x) => h('span', { class: 'chip', text: x.glob }))) : '—'],
      [t('projects.clouds'), p.clouds.length ? p.clouds.map((c) => h('span', { class: 'chip prov-' + c.provider }, c.id)) : t('common.none')],
      [t('projects.envs'), p.envs.length ? p.envs.map(envChip) : (p.dastNotWanted ? t('env.notWantedShort') : t('wiz.envNone'))],
      [t('nav.schedules'), schedSummary(w.sched.manual ? { kind: 'manual' } : w.sched)],
      [t('wiz.runner'), w.runner.kind === 'self' ? h('span', null, t('wiz.runnerSelf'), ' ', code(runnerLabels(w.runner).join(', '))) : t('wiz.runnerGithub')],
    ]),
    unbound.length ? h('div', { class: 'alert warn' }, t('topo.unboundAlert', { list: unbound.map(provName).join(', ') })) : null,
    coverageMatrix(p),
    runnerCard(w.runner),
    card(t('wiz.yamlPreview'), h('div', null, h('p', { class: 'help', text: t('yaml.help') }), h('pre', { class: 'pre' }, yamlText(p)))),
    toggle(t('wiz.runNow'), w.runNow, (v) => { w.runNow = v; }));
}
function wizCreate(w) {
  for (let i = 0; i < WIZ_STEPS.length - 1; i++) { const e = wizError(w, i); if (e) { w.err = e; w.step = i; render(); return; } }
  const p = wizToProject(w);
  S.data.projects.push(p);
  if (!w.sched.manual) S.data.schedules.push({ id: 's' + (S.data.schedules.length + 10), project: p.id, kind: w.sched.kind, time: w.sched.time, weekday: w.sched.kind === 'weekly' ? w.sched.weekday : null, tz: w.sched.tz, enabled: true, since: NOW, lastSkip: null });
  addAudit('projects', 'audit.projectCreated', p.id);
  const runFirst = w.runNow;
  S.wiz = null;
  S.projAdvanced = p.id;
  S.projectTab = 'components';
  location.hash = '#/projects/' + p.id;
  toast(t('wiz.created', { id: p.id }), 'ok');
  if (runFirst) runNow(p.id, 'full');
}

// ---------------------------------------------------------------- places kept out of the open count (ADR-0011)

/** The glob rule of ADR-0011 decision 1: the first folder written out, then `*` (no `*` before the first `/`). */
function exclGlobOk(g) {
  if (typeof g !== 'string' || g === '' || g.length > 200) return false;
  if (/[\0\r\n\\]/.test(g)) return false;
  if (g.charAt(0) === '/' || g.indexOf('./') === 0) return false;
  if (g.split('/').includes('..')) return false;
  const i = g.indexOf('/');
  return i > 0 && !g.slice(0, i).includes('*');
}
function exclReasonOk(r) { return typeof r === 'string' && r.trim() !== '' && r.length <= 200 && !/[\0\r\n]/.test(r); }
/** The rows to keep: a row left empty on both sides is dropped, anything else is kept (and checked). */
function exclRows(list) { return list.filter((x) => x.glob !== '' || x.reason !== '').map((x) => ({ glob: x.glob, reason: x.reason })); }
function exclError(list) { const rows = exclRows(list); return rows.length > 50 || rows.some((x) => !exclGlobOk(x.glob) || !exclReasonOk(x.reason)); }
/** The lines for the secscan.yaml of a CI run (the admin's own settings are not read there). */
function exclYaml(list) {
  return 'target:\n  exclude_paths:\n' + list.map((x) => '    - glob: ' + JSON.stringify(x.glob) + '\n      reason: ' + JSON.stringify(x.reason)).join('\n');
}
/** One row per place: glob and reason, the count chip of the latest report (project page only), remove. */
function exclItems(list, counts, onRemove, ro) {
  return list.map((x) => {
    const c = counts.find((y) => y.glob === x.glob);
    return h('li', { class: 'wc' },
      h('div', { class: 'form-grid' },
        field(t('excl.glob'), input({ value: x.glob, placeholder: 'e2e-targets/*', spellcheck: 'false', disabled: ro || null, oninput: (ev) => { x.glob = ev.target.value; } }), t('excl.globHelp')),
        field(t('excl.reason'), input({ value: x.reason, maxlength: '200', disabled: ro || null, oninput: (ev) => { x.reason = ev.target.value; } }))),
      h('div', { class: 'row' },
        c ? h('span', { class: 'chip', text: t('excl.counts', { total: fmtNum(c.total), n: fmtNum(c.newCount) }) }) : null,
        h('span', { class: 'grow' }),
        btn(t('common.remove'), () => onRemove(x), { kind: 'small danger', disabled: ro || null })));
  });
}
/** The block under the plan of the wizard (w = the advanced wizard or the plain-question one). */
function exclBlock(w) {
  const rows = exclItems(w.excludePaths, [], (x) => { w.excludePaths = w.excludePaths.filter((y) => y !== x); render(); });
  return h('div', { class: 'subcard' },
    h('h3', { text: t('excl.title') }),
    h('p', { class: 'help', text: t('excl.help') }),
    rows.length ? h('ul', { class: 'wc-list' }, rows) : h('p', { class: 'muted', text: t('excl.none') }),
    btn(t('excl.add'), () => { w.excludePaths.push({ glob: '', reason: '' }); render(); }));
}
/** The card on the project page, with its own add and save (ADR-0011 decision 6), apart from the page-head save. */
function exclCard(p, ro) {
  const orig = project(p.id);
  if (!S.exEdit || S.exEdit.id !== p.id) S.exEdit = { id: p.id, rows: deepCopy(orig.excludePaths || []), err: null };
  const ed = S.exEdit;
  const saved = orig.excludePaths || [];
  const res = orig.excluded || null;
  const busy = S.data.runs.some((r) => r.project === p.id && (r.status === 'running' || r.status === 'queued'));
  const save = () => {
    if (exclError(ed.rows)) { ed.err = t('excl.err'); render(); return; }
    const rows = exclRows(ed.rows);
    orig.excludePaths = rows;
    if (S.draft && S.draft.id === p.id) S.draft.excludePaths = deepCopy(rows);
    ed.rows = deepCopy(rows); ed.err = null;
    addAudit('projects', 'audit.projectUpdated', p.id);
    toast(t('excl.saved'), 'ok');
    render();
  };
  const items = exclItems(ed.rows, res ? res.byGlob : [], (x) => { ed.rows = ed.rows.filter((y) => y !== x); render(); }, ro);
  return card(t('excl.title'), h('div', null,
    h('p', { class: 'help', text: t('excl.help') }),
    res ? h('p', { class: 'help', text: t('results.excluded', { n: fmtNum(res.total) }) }) : null,
    res && res.overHalf ? h('div', { class: 'alert warn' }, t('results.excludedOverHalf', { n: fmtNum(res.total), total: fmtNum(res.repoFindings) })) : null,
    res && res.returned > 0 ? h('div', { class: 'alert warn' }, t('results.excludedReturned', { n: fmtNum(res.returned) })) : null,
    ed.err ? h('div', { class: 'alert warn' }, ed.err) : null,
    items.length ? h('ul', { class: 'wc-list' }, items) : h('p', { class: 'muted', text: t('excl.none') }),
    h('div', { class: 'row' },
      btn(t('excl.add'), () => { ed.rows.push({ glob: '', reason: '' }); render(); }, { perm: 'projects' }),
      btn(t('excl.save'), save, { kind: 'primary', perm: 'projects', disabled: busy || null })),
    busy ? h('p', { class: 'help', text: t('excl.busy') }) : null,
    saved.length ? h('div', null, h('p', { class: 'help', text: t('excl.yamlHelp') }), h('pre', { class: 'pre' }, exclYaml(saved))) : null));
}

// ---------------------------------------------------------------- "Add project" in plain questions (ADR-0009 Amendment D)
// The default way to add a project: one plain question per screen, no tool or category names. The answers build the
// same project shape as the expert wizard (components, clouds, envs, schedule), and every answer can be changed later.

const EASY_STEPS = ['what', 'url', 'code', 'where', 'testenv', 'cloud', 'confirm'];
const EASY_WHAT = ['site', 'api', 'code', 'cloud'];
const EASY_HOSTS = ['github', 'bitbucket', 'gitlab', 'other', 'none'];
const EASY_WHERE = ['aws', 'gcp', 'azure', 'own', 'unknown'];
const EASY_TEST = ['staging', 'local', 'none'];
const EASY_WHEN = ['daily', 'weekly', 'manual'];

function newEasy() {
  return { step: 0, what: ['site'], url: '', apiUrl: '', host: '', repo: '', linked: false, picked: '', detected: null,
    where: [], whereFromCode: [], test: '', testUrl: '', cloudTestLater: true, links: {}, when: 'daily', runner: { kind: 'github', labels: 'self-hosted, linux, x64' }, checks: {}, excludePaths: [], err: null };
}
/** A project id from the product URL: shop.example.com -> shop-example (letters, digits, dashes). */
function easyId(e) {
  const host = hostOf(e.url) || hostOf(e.apiUrl) || hostOf(e.repo) || '';
  const base = (host.replace(/^www\./, '').split('.').slice(0, 2).join('-') || (e.picked || ((e.where.find((x) => x === 'aws' || x === 'gcp' || x === 'azure') || 'my') + '-account'))).toLowerCase().replace(/[^a-z0-9-]/g, '-').replace(/^-+|-+$/g, '').slice(0, 40) || 'project';
  let id = base; let n = 2;
  while (project(id)) { id = base + '-' + n; n++; }
  return id;
}
/** The fictional repositories a linked account shows. Data, not UI text. */
const EASY_REPOS = ['acme-example/storefront', 'acme-example/storefront-api', 'acme-example/recommender'];
function easyDetect(e) {
  const w = { components: [], hints: [] };
  detectInto(w);
  e.detected = w;
  e.whereFromCode = w.hints.map((x) => x.provider);
  e.whereFromCode.forEach((pr) => { if (!e.where.includes(pr)) e.where.push(pr); });
}
/** Whether a question applies to the answers so far; skipped questions are never validated. */
function easyApplies(e, k) {
  if (k === 'url' || k === 'testenv') return e.what.includes('site') || e.what.includes('api');
  if (k === 'cloud') return e.where.some((x) => x === 'aws' || x === 'gcp' || x === 'azure');
  return true;
}
function easyError(e, step) {
  const k = EASY_STEPS[step];
  if (k === 'what' && !e.what.length) return t('easy.err.what');
  if (k === 'url') {
    const needUrl = e.what.includes('site') || e.what.includes('api');
    if (needUrl && !/^https:\/\/[^\s/]+/.test(e.url.trim()) && !/^https:\/\/[^\s/]+/.test(e.apiUrl.trim())) return t('easy.err.url');
  }
  if (k === 'code') {
    if (!e.host) return t('easy.err.host');
    if (e.host !== 'none' && !e.linked && !/^https:\/\/[^\s]+$/.test(e.repo.trim())) return t('easy.err.repo');
  }
  if (k === 'testenv') {
    if (!e.test) return t('easy.err.test');
    if (e.test === 'staging' && !/^https?:\/\/[^\s/]+/.test(e.testUrl.trim())) return t('easy.err.testUrl');
  }
  return null;
}
/** The plain-language list of what will be checked, worked out from the answers. Each row can be switched off. */
function easyPlan(e) {
  const rows = [];
  const site = e.what.includes('site') || e.what.includes('api');
  // Addresses to check are non-local, so only an admin adds them (C.4 item 3); an editor sees why the row is off.
  const addr = can('nonLocal');
  if (site && (e.url || e.apiUrl)) rows.push({ id: 'public', title: t('easy.plan.public', { host: hostOf(e.url) || hostOf(e.apiUrl) }), help: addr ? t('easy.plan.publicHelp') : t('easy.plan.adminOnly'), off: !addr });
  if (e.test === 'staging') rows.push({ id: 'staging', title: t('easy.plan.staging', { host: hostOf(e.testUrl) }), help: addr ? t('easy.plan.stagingHelp') : t('easy.plan.adminOnly'), off: !addr });
  if (e.test === 'local') rows.push({ id: 'local', title: t('easy.plan.local'), help: t('easy.plan.localHelp'), later: true });
  if (e.host && e.host !== 'none') {
    rows.push({ id: 'codeBugs', title: t('easy.plan.codeBugs'), help: t('easy.plan.codeBugsHelp') });
    rows.push({ id: 'leaks', title: t('easy.plan.leaks'), help: t('easy.plan.leaksHelp') });
    rows.push({ id: 'parts', title: t('easy.plan.parts'), help: t('easy.plan.partsHelp') });
    rows.push({ id: 'infraCode', title: t('easy.plan.infraCode'), help: t('easy.plan.infraCodeHelp') });
  }
  ['aws', 'gcp', 'azure'].filter((pr) => e.where.includes(pr)).forEach((pr) => {
    rows.push(e.links[pr]
      ? { id: 'cloud-' + pr, title: t('easy.plan.cloud', { prov: provName(pr) }), help: t('easy.plan.cloudHelp') }
      : { id: 'cloud-' + pr, title: t('easy.plan.cloudLater', { prov: provName(pr) }), help: t('easy.plan.cloudLaterHelp'), off: true });
  });
  if (e.where.includes('own')) rows.push({ id: 'own', title: t('easy.plan.own'), help: t('easy.plan.ownHelp'), off: true });
  // A row that becomes available (a cloud connected after the first visit) is ticked again; an unavailable row is
  // never ticked; rows that no longer exist are dropped, so Create and the created project follow this list.
  const prevOff = e.offState || {};
  const next = {};
  rows.forEach((r) => {
    const off = !!(r.off || r.later);
    next[r.id] = off ? false : (r.id in e.checks && !prevOff[r.id] ? e.checks[r.id] : true);
    prevOff[r.id] = off;
  });
  e.checks = next;
  e.offState = prevOff;
  return rows;
}
/** Adds a credential the plain flow connected (mock: the OAuth / one-click result) and audits it. */
function easyCred(kind, label, scope) {
  const cid = 'c' + (S.data.credentials.length + 20);
  S.data.credentials.push({ id: cid, kind, label, scope, hint: '…' + scope.slice(-4), meta: {}, created: NOW, rotated: null, lastUsed: null });
  addAudit('credentials', 'audit.credAdded', label);
  return cid;
}
const EASY_CRED_KIND = { aws: 'aws_account', gcp: 'gcp_service_account_json', azure: 'azure_client_secret' };
const EASY_SERVICE = { aws: 'aws:ecs', gcp: 'gcp:run', azure: 'azure:app-service' };
function easyToProject(e) {
  const id = easyId(e);
  const comps = e.detected ? e.detected.components.map((c) => ({ name: c.name, path: c.path, langs: c.langs.slice(), framework: c.framework, deployedTo: [] }))
    : (e.host !== 'none' ? [{ name: 'app', path: '.', langs: [], framework: '', deployedTo: [], pendingDetect: true }] : []);
  const clouds = [];
  ['aws', 'gcp', 'azure'].forEach((pr) => {
    const l = e.links[pr];
    if (l && e.checks['cloud-' + pr]) clouds.push({ id: id + '-' + pr, provider: pr, cred: easyCred(EASY_CRED_KIND[pr], t('easy.cloud.credLabel', { prov: provName(pr) }), l.scope), scope: l.scope, regions: [], lastTest: { ok: true, at: NOW } });
  });
  // Where each part runs: the code's hints say which provider; bind to the linked account of that provider.
  // One chosen cloud: every part runs there. Several: the code's hint (the AI part's file names point to Google Cloud
  // in this mock), else the first other chosen cloud. Experts correct it in Components.
  const chosen = ['aws', 'gcp', 'azure'].filter((pr) => e.where.includes(pr));
  comps.forEach((c) => {
    if (!chosen.length || c.langs.includes('terraform')) return;
    const pr = chosen.length === 1 ? chosen[0] : (c.name === 'ai' && chosen.includes('gcp') ? 'gcp' : (chosen.find((x) => x !== 'gcp') || chosen[0]));
    const cl = clouds.find((x) => x.provider === pr);
    c.deployedTo = [{ cloud: cl ? cl.id : 'unbound:' + pr, service: EASY_SERVICE[pr] }];
  });
  const envs = [];
  const names = comps.map((c) => c.name);
  const me = userName(S.data.users, S.me);
  const pub = e.url || e.apiUrl;
  // Ticking "safe outside check" is the admin's explicit choice to run the passive check on production (C.4 item 4):
  // passive only, and the audit log records it like any production change.
  if (pub && e.checks.public) { envs.push({ id: 'production', name: 'production', label: 'production', kind: 'existing', baseUrl: pub.trim(), allowlist: [hostOf(pub)], nonLocal: true, reason: t('easy.reasonPublic'), expiry: NOW + 90 * DAY, addedBy: me, components: names, authCred: null, scanMode: 'passive', prodEnabled: true }); addAudit('allowlist', 'audit.allowNonLocal', pub.trim()); addAudit('allowlist', 'audit.prodDastEnabled', pub.trim()); }
  if (e.test === 'staging' && e.checks.staging) addAudit('allowlist', 'audit.allowNonLocal', e.testUrl.trim());
  if (e.test === 'staging' && e.checks.staging) envs.push({ id: 'staging', name: 'staging', label: 'staging', kind: 'existing', baseUrl: e.testUrl.trim(), allowlist: [hostOf(e.testUrl)], nonLocal: true, reason: t('easy.reasonStaging'), expiry: NOW + 90 * DAY, addedBy: me, components: names, authCred: null, scanMode: 'passive' });
  const gitCred = e.linked ? easyCred('git_token', t('easy.host.' + e.host + '.t') + ' · ' + e.picked, e.host + '.example.com/' + e.picked.split('/')[0]) : null;
  const repo = e.host === 'none' ? '' : (e.linked ? 'https://' + e.host + '.example.com/' + e.picked + '.git' : e.repo.trim());
  const codeOn = e.host !== 'none';
  const tools = Object.fromEntries(CATEGORIES.map((c) => {
    const defs = ADAPTERS.filter((a) => a.cat === c && a.def).map((a) => a.id);
    if (c === 'ai') return [c, []];
    if (c === 'sast') return [c, codeOn && e.checks.codeBugs ? defs : []];
    if (c === 'secrets') return [c, codeOn && e.checks.leaks ? defs : []];
    if (c === 'sca') return [c, codeOn && e.checks.parts ? defs : []];
    if (c === 'iac' || c === 'ci') return [c, codeOn && e.checks.infraCode ? defs : []];
    return [c, defs];
  }));
  return { id, description: t('easy.descFrom', { host: hostOf(pub) || e.picked || id }), repo, gitCred, reportLang: S.locale, sourceCheck: null,
    dastNotWanted: !envs.length, manualOnly: e.when === 'manual', runner: { kind: e.runner.kind, labels: runnerLabels(e.runner).join(', ') }, components: comps, clouds, envs, tools, excludePaths: exclRows(e.excludePaths), createdEasy: true, testWish: e.test === 'local' && e.cloudTestLater };
}

function choiceCards(list, isOn, onPick, keyOf, multi) {
  return h('div', { class: 'choice-grid', role: multi ? 'group' : 'radiogroup' }, list.map((id) => {
    const on = isOn(id);
    return h('button', { type: 'button', class: 'choice' + (on ? ' on' : ''), role: multi ? 'checkbox' : 'radio', 'aria-checked': on ? 'true' : 'false', onclick: () => onPick(id) },
      h('span', { class: 'choice-mark', 'aria-hidden': 'true' }, on ? '✓' : ''),
      h('strong', { text: t(keyOf(id) + '.t') }),
      h('span', { class: 'help', text: t(keyOf(id) + '.d') }));
  }));
}

function screenEasy() {
  if (!can('projects')) return h('div', null, pageHead(t('easy.title')), h('div', { class: 'notice' }, t('perm.readOnly', { role: t('role.' + S.role) })), h('a', { href: '#/projects', text: t('common.back') }));
  if (!S.easy) S.easy = newEasy();
  const e = S.easy;
  // Steps that do not apply to the answers are skipped (no URL to ask when only code is checked, no cloud to link).
  const steps = EASY_STEPS.filter((x) => easyApplies(e, x));
  if (!steps.includes(EASY_STEPS[e.step])) e.step = EASY_STEPS.indexOf(steps.find((k) => EASY_STEPS.indexOf(k) > e.step) || 'confirm');
  const k = EASY_STEPS[e.step];
  const pos = steps.indexOf(k);
  const go = (dir) => {
    if (dir > 0) { const err = easyError(e, e.step); if (err) { e.err = err; render(); const el = document.getElementById('easy-err'); if (el) el.focus(); return; } }
    e.err = null;
    const next = steps[pos + dir];
    if (next) e.step = EASY_STEPS.indexOf(next);
    render(); window.scrollTo(0, 0);
  };
  const toggleIn = (arr, v) => (arr.includes(v) ? arr.filter((x) => x !== v) : arr.concat(v));
  let body;
  if (k === 'what') {
    body = h('div', null, choiceCards(EASY_WHAT, (id) => e.what.includes(id), (id) => { e.what = toggleIn(e.what, id); render(); }, (id) => 'easy.what.' + id, true));
  } else if (k === 'url') {
    body = h('div', null,
      h('div', { class: 'form-grid' },
        e.what.includes('site') ? field(t('easy.url.site'), input({ value: e.url, placeholder: 'https://shop.example.com', inputmode: 'url', oninput: (ev) => { e.url = ev.target.value; } }), t('easy.url.siteHelp')) : null,
        e.what.includes('api') ? field(t('easy.url.api'), input({ value: e.apiUrl, placeholder: 'https://api.shop.example.com', inputmode: 'url', oninput: (ev) => { e.apiUrl = ev.target.value; } }), t('easy.url.apiHelp')) : null),
      h('div', { class: 'alert info' }, t('easy.url.safe')));
  } else if (k === 'code') {
    const linkable = e.host && e.host !== 'none' && e.host !== 'other';
    body = h('div', null,
      choiceCards(EASY_HOSTS, (id) => e.host === id, (id) => { if (e.host !== id) { e.host = id; e.linked = false; e.picked = ''; e.detected = null; } render(); }, (id) => 'easy.host.' + id, false),
      linkable ? h('div', { class: 'subcard' },
        h('h3', { text: t('easy.link.title', { host: t('easy.host.' + e.host + '.t') }) }),
        e.linked ? h('div', null,
          h('p', { class: 'ok-line', text: t('easy.link.done', { host: t('easy.host.' + e.host + '.t') }) }),
          field(t('easy.link.pick'), select([['', t('common.choose')]].concat(EASY_REPOS.map((r) => [r, r])), e.picked, (v) => { e.picked = v; if (v) easyDetect(e); render(); })),
          e.detected ? h('div', { class: 'alert info' }, h('strong', { text: t('easy.found.title') }), h('ul', { class: 'list' }, e.detected.components.map((c) => h('li', { text: t('easy.found.part', { name: c.name, what: c.framework + ' (' + c.langs.map(langName).join(', ') + ')' }) }))),
            e.whereFromCode.length ? h('p', { text: t('easy.found.where', { list: e.whereFromCode.map(provName).join(', ') }) }) : null) : null)
          : h('div', null,
            h('p', { class: 'help', text: t('easy.link.help') }),
            btn(t('easy.link.btn', { host: t('easy.host.' + e.host + '.t') }), () => { e.linked = true; toast(t('easy.link.done', { host: t('easy.host.' + e.host + '.t') }), 'ok'); render(); }, { kind: 'primary', perm: 'attach' }),
            can('attach') ? null : h('p', { class: 'help', text: t('easy.link.askAdmin') }),
            h('p', { class: 'help', text: t('easy.link.orPaste') }),
            field(t('easy.link.url'), input({ value: e.repo, placeholder: 'https://github.com/acme-example/storefront', oninput: (ev) => { e.repo = ev.target.value; } })))) : null,
      e.host === 'other' ? field(t('easy.link.url'), input({ value: e.repo, placeholder: 'https://git.example.com/acme-example/storefront.git', oninput: (ev) => { e.repo = ev.target.value; } }), t('easy.link.otherHelp')) : null,
      e.host === 'none' ? h('div', { class: 'alert info' }, t('easy.host.noneNote')) : null);
  } else if (k === 'where') {
    body = h('div', null,
      e.whereFromCode.length ? h('div', { class: 'alert info' }, t('easy.where.fromCode', { list: e.whereFromCode.map(provName).join(', ') })) : null,
      choiceCards(EASY_WHERE, (id) => e.where.includes(id), (id) => { e.where = id === 'unknown' ? ['unknown'] : toggleIn(e.where.filter((x) => x !== 'unknown'), id); render(); }, (id) => 'easy.where.' + id, true),
      e.where.includes('unknown') ? h('p', { class: 'help', text: t('easy.where.unknownNote') }) : null);
  } else if (k === 'testenv') {
    body = h('div', null,
      choiceCards(EASY_TEST, (id) => e.test === id, (id) => { e.test = id; render(); }, (id) => 'easy.test.' + id, false),
      e.test === 'staging' ? field(t('easy.test.url'), input({ value: e.testUrl, placeholder: 'https://staging.shop.example.com', inputmode: 'url', oninput: (ev) => { e.testUrl = ev.target.value; } }), t('easy.test.urlHelp')) : null,
      e.test === 'local' ? h('div', null,
        h('div', { class: 'alert info' }, t('easy.test.localNote')),
        toggle(t('easy.test.cloudLater'), e.cloudTestLater, (v) => { e.cloudTestLater = v; render(); }),
        e.cloudTestLater ? h('p', { class: 'help', text: t('easy.test.cloudLaterHelp') }) : null) : null,
      e.test === 'none' ? h('div', { class: 'alert warn' }, t('easy.test.noneNote')) : null);
  } else if (k === 'cloud') {
    const cl = ['aws', 'gcp', 'azure'].filter((pr) => e.where.includes(pr));
    body = h('div', null,
      h('p', { class: 'help', text: t('easy.cloud.why') }),
      h('div', { class: 'grid2' }, cl.map((pr) => {
        const l = e.links[pr];
        return h('div', { class: 'subcard' },
          h('h3', null, h('span', { class: 'chip prov-' + pr }, provName(pr))),
          l ? h('div', null, h('p', { class: 'ok-line', text: t('easy.cloud.linked', { prov: provName(pr), scope: l.scope }) }),
            btn(t('easy.cloud.undo'), () => { delete e.links[pr]; render(); }, { kind: 'small' }))
            : h('div', null,
              h('ol', { class: 'steps' }, [1, 2, 3].map((n) => h('li', { text: t('easy.cloud.' + pr + '.s' + n) }))),
              btn(t('easy.cloud.' + pr + '.btn'), () => {
                const scope = pr === 'aws' ? '210987654321' : pr === 'gcp' ? 'shop-example-prod' : '00000000-0000-0000-0000-000000000002';
                e.links[pr] = { scope }; toast(t('easy.cloud.linked', { prov: provName(pr), scope }), 'ok'); render();
              }, { kind: 'primary', perm: 'attach' }),
              can('attach') ? null : h('p', { class: 'help', text: t('easy.link.askAdmin') }),
              h('p', { class: 'help', text: t('easy.cloud.readOnly') })));
      })),
      h('p', { class: 'help', text: t('easy.cloud.later') }));
  } else {
    const rows = easyPlan(e);
    const id = easyId(e);
    body = h('div', null,
      h('p', null, t('easy.confirm.name'), ' ', code(id)),
      h('ul', { class: 'plan-list' }, rows.map((r) => h('li', { class: 'plan' + (e.checks[r.id] ? ' on' : '') },
        h('label', { class: 'check' }, h('input', { type: 'checkbox', checked: !!e.checks[r.id], disabled: r.later || r.off || null, onchange: (ev) => { e.checks[r.id] = ev.target.checked; render(); } }),
          h('span', null, h('strong', { text: r.title }), r.later ? ' ' : '', r.later ? laterBadge() : null, h('br'), h('span', { class: 'help', text: r.help })))))),
      rows.length ? null : h('div', { class: 'alert warn' }, t('easy.confirm.nothing')),
      exclBlock(e),
      h('fieldset', { class: 'checks kind' }, h('legend', { text: t('easy.when.q') }),
        EASY_WHEN.map((w) => h('label', { class: 'check' }, h('input', { type: 'radio', name: 'easywhen', checked: e.when === w, onchange: () => { e.when = w; render(); } }), h('span', { text: t('easy.when.' + w) })))),
      runnerChoice(e),
      h('p', { class: 'help', text: t('easy.confirm.later') }));
  }
  const nav = h('div', { class: 'wiz-nav' },
    h('a', { href: '#/projects/new-advanced', class: 'muted small', onclick: () => { S.easy = null; }, text: t('easy.expert') }),
    h('span', { class: 'grow' }),
    pos > 0 ? btn(t('wiz.back'), () => go(-1)) : btn(t('common.cancel'), () => { S.easy = null; location.hash = '#/projects'; }),
    k !== 'confirm' ? btn(t('wiz.next'), () => go(1), { kind: 'primary' }) : btn(t('easy.create'), () => easyCreate(e), { kind: 'primary', disabled: !Object.values(e.checks).some(Boolean) }));
  return h('div', { class: 'easy' },
    h('p', { class: 'crumbs' }, h('a', { href: '#/projects', text: t('nav.projects') }), ' / ', t('easy.title')),
    pageHead(t('easy.title'), t('easy.sub')),
    h('div', { class: 'easy-progress', role: 'progressbar', 'aria-valuemin': '1', 'aria-valuemax': String(steps.length), 'aria-valuenow': String(pos + 1), 'aria-label': t('easy.progress', { n: pos + 1, total: steps.length }) },
      h('span', { class: 'easy-bar', style: 'inline-size:' + Math.round(((pos + 1) / steps.length) * 100) + '%' }),
      h('span', { class: 'easy-count', text: t('easy.progress', { n: pos + 1, total: steps.length }) })),
    card(t('easy.q.' + k), h('div', null, h('p', { class: 'help', text: t('easy.q.' + k + 'Help') }), body)),
    e.err ? h('div', { class: 'alert error', role: 'alert', tabindex: '-1', id: 'easy-err' }, e.err) : null,
    nav);
}
function easyCreate(e) {
  for (let i = 0; i < EASY_STEPS.length - 1; i++) { if (!easyApplies(e, EASY_STEPS[i])) continue; const err = easyError(e, i); if (err) { e.err = err; e.step = i; render(); return; } }
  { const re = runnerError(e.runner); if (re) { e.err = re; render(); return; } }
  if (exclError(e.excludePaths)) { e.err = t('excl.err'); render(); return; }
  const p = easyToProject(e);
  S.data.projects.push(p);
  if (e.when !== 'manual') S.data.schedules.push({ id: 's' + (S.data.schedules.length + 10), project: p.id, kind: e.when, time: '03:00', weekday: e.when === 'weekly' ? 1 : null, tz: S.tz, enabled: true, since: NOW, lastSkip: null });
  addAudit('projects', 'audit.projectCreated', p.id);
  S.easy = null;
  S.projAdvanced = null;
  location.hash = '#/projects/' + p.id;
  toast(t('wiz.created', { id: p.id }), 'ok');
  runNow(p.id, 'full');
}

/** The top of a project page: what is checked, in the same plain words as the questions. Expert settings stay below. */
function plainSummaryCard(p, ro) {
  const items = [];
  const pub = p.envs.find((x) => x.label === 'production');
  if (pub) items.push([t('easy.sum.public'), hostOf(pub.baseUrl), t('easy.sum.publicMode')]);
  p.envs.filter((x) => x.label !== 'production').forEach((x) => items.push([t('easy.sum.test'), hostOf(x.baseUrl) || x.baseUrl, t('easy.sum.testMode')]));
  if (p.repo) items.push([t('easy.sum.code'), p.repo.replace(/^https:\/\//, '').replace(/\.git$/, ''), p.components.some((c) => c.pendingDetect) ? t('easy.sum.detectFirstRun') : p.components.map((c) => c.name + ' (' + (c.framework || c.langs.map(langName).join(', ') || '—') + ')').join(' · ')]);
  p.clouds.forEach((c) => items.push([t('easy.sum.cloud', { prov: provName(c.provider) }), c.scope, c.lastTest && !c.lastTest.ok ? t('easy.sum.cloudBroken') : t('easy.sum.cloudOk')]));
  const sch = S.data.schedules.filter((s) => s.project === p.id && s.enabled);
  items.push([t('easy.sum.when'), p.manualOnly || !sch.length ? t('easy.when.manual') : (sch[0].kind === 'weekly' ? t('easy.when.weekly') : t('easy.when.daily')), '']);
  // A pasted repository is looked at by the first run, so its "no language yet" is not shown as something to fix.
  const pending = p.components.some((c) => c.pendingDetect);
  // No code given (cloud only) or code not looked at yet: parts and their coverage are not something to fix here.
  const noParts = pending || (!p.repo && !p.components.length);
  const gaps = setupItems(p).filter((x) => x.st !== 'done' && !(noParts && (x.key === 'components' || x.key === 'coverage')));
  const open = (tab) => { S.projAdvanced = p.id; if (tab) S.projectTab = tab; render(); const tb = document.getElementById(tab === 'general' ? 'project-general' : 'project-tabs'); if (tb) tb.scrollIntoView({ block: 'start' }); };
  return card(t('easy.sum.title'), h('div', null,
    h('ul', { class: 'plan-list' }, items.map(([a, b, c]) => h('li', { class: 'plan on' }, h('strong', { text: a }), ' ', code(b), c ? h('span', { class: 'help', text: ' — ' + c }) : null))),
    p.testWish ? h('div', { class: 'alert info' }, t('easy.test.cloudLaterHelp')) : null,
    gaps.length ? h('div', { class: 'alert warn' }, t('easy.sum.missing', { n: gaps.length }), h('ul', { class: 'list' }, gaps.map((g) => h('li', null, g.detail, ' ', g.go && !ro ? btn(t('easy.sum.fix'), () => open(g.go), { kind: 'small' }) : (g.run ? h('a', { href: '#/runs/' + g.run, text: t('easy.sum.fix') }) : null))))) : h('p', { class: 'ok-line', text: t('easy.sum.allSet') }),
    h('div', { class: 'row' },
      btn(t('easy.sum.addTest'), () => open('envs'), { kind: 'small', disabled: ro || null }),
      btn(t('easy.sum.addCloud'), () => open('clouds'), { kind: 'small', disabled: ro || null }),
      h('span', { class: 'grow' }),
      btn(S.projAdvanced === p.id ? t('easy.sum.hideExpert') : t('easy.sum.showExpert'), () => { S.projAdvanced = S.projAdvanced === p.id ? null : p.id; render(); }, { kind: 'small ghost' }))));
}

function deleteProject(id) {
  // Credentials stay (they are shared); schedules of the project go; runs and findings stay as history.
  confirmModal(t('project.delete'), t('project.deleteConfirm', { id }), t('common.delete'), () => {
    S.data.projects = S.data.projects.filter((x) => x.id !== id);
    S.data.schedules = S.data.schedules.filter((x) => x.project !== id);
    if (S.reportProject === id && S.data.projects.length) S.reportProject = S.data.projects[0].id;
    S.draft = null;
    addAudit('projects', 'audit.projectDeleted', id);
    toast(t('project.deleted', { id }));
    location.hash = '#/projects';
  }, true);
}
function draftDirty() {
  if (!S.draft) return false;
  const orig = project(S.draft.id);
  return !!orig && JSON.stringify(S.draft) !== JSON.stringify(orig);
}

function deepCopy(o) { return JSON.parse(JSON.stringify(o)); }

function screenProject(id) {
  const orig = project(id);
  if (!orig) return h('div', null, pageHead(t('common.notFound')), empty('projects.notFound', h('a', { href: '#/projects', text: t('common.back') })));
  if (!S.draft || S.draft.id !== id) S.draft = deepCopy(orig);
  const p = S.draft;
  const dirty = JSON.stringify(p) !== JSON.stringify(orig);
  const ro = !can('projects');
  const body = h('div');
  // Tabs follow the wizard's order (Amendment C.2 item 2).
  const tabIds = [['components', t('project.tabComponents')], ['clouds', t('project.tabClouds')], ['envs', t('project.tabEnvs')], ['topology', t('project.tabTopology')], ['tools', t('project.tabTools')], ['coverage', t('project.tabCoverage')], ['schedules', t('project.tabSchedules')], ['yaml', t('project.tabYaml')]];
  const tab = tabIds.some(([x]) => x === S.projectTab) ? S.projectTab : 'components';
  if (tab === 'components') body.appendChild(projComponents(p, ro));
  if (tab === 'clouds') body.appendChild(projClouds(p, ro));
  if (tab === 'envs') body.appendChild(projEnvs(p, ro));
  if (tab === 'topology') body.appendChild(topologyView(p));
  if (tab === 'tools') body.appendChild(projTools(p, ro));
  if (tab === 'coverage') body.appendChild(coverageMatrix(p));
  if (tab === 'schedules') body.appendChild(projSchedule(p, ro));
  if (tab === 'yaml') body.appendChild(projYaml(p));
  return h('div', null,
    h('p', { class: 'crumbs' }, h('a', { href: '#/projects', text: t('nav.projects') }), ' / ', p.id),
    pageHead(p.id, p.description || t('project.noDesc'), [
      btn(t('sched.runNow'), () => runNow(p.id, 'full'), { perm: 'schedules' }),
      btn(t('common.discard'), () => { S.draft = null; render(); }, { disabled: !dirty }),
      btn(t('common.save'), () => { const i = S.data.projects.findIndex((x) => x.id === id); S.data.projects[i] = deepCopy(p); addAudit('projects', 'audit.projectUpdated', id); toast(t('common.saved')); render(); }, { kind: 'primary', perm: 'projects', disabled: !dirty }),
    ]),
    dirty ? h('div', { class: 'notice' }, t('project.unsaved')) : null,
    ro ? h('div', { class: 'notice' }, t('perm.readOnly', { role: t('role.' + S.role) })) : null,
    plainSummaryCard(p, ro),
    exclCard(p, ro),
    S.projAdvanced === p.id ? h('div', { class: 'grid2' }, setupStatusCard(p), trendCard(S.ptrend, { fixed: p.id })) : null,
    S.projAdvanced === p.id ? card(t('project.general'), h('div', { class: 'form-grid', id: 'project-general' },
      field(t('project.description'), input({ value: p.description || '', disabled: ro || null, oninput: (e) => { p.description = e.target.value; } })),
      field(t('projects.repo'), input({ value: p.repo, disabled: ro || null, oninput: (e) => { p.repo = e.target.value; } }), t('projects.repoHelp')),
      field(t('project.gitCred'), select([['', t('common.none')]].concat(S.data.credentials.filter((c) => c.kind === 'git_token' || (c.kind === 'env_ref' && c.meta.refKind === 'git_token')).map((c) => [c.id, c.label + ' (' + c.scope + ')'])), p.gitCred || '', (v) => { p.gitCred = v || null; render(); }, guard('attach', ro ? { disabled: true } : {})), t('project.attachHelp')),
      field(t('project.reportLang'), select(LOCALES.map(([tag, name]) => [tag, name]), p.reportLang, (v) => { p.reportLang = v; render(); }, ro ? { disabled: true } : {}), t('project.reportLangHelp')))) : null,
    S.projAdvanced === p.id ? h('div', { id: 'project-tabs', tabindex: '-1' }, tabs(tabIds, tab, (x) => { S.projectTab = x; render(); })) : null,
    S.projAdvanced === p.id ? body : null,
    card(t('project.dangerTitle'), h('div', null, h('p', { class: 'help', text: t('project.dangerHelp') }),
      btn(t('project.delete'), () => deleteProject(id), { kind: 'danger', perm: 'projects' }))));
}

// ---------------------------------------------------------------- setup status (Amendment C.2 item 2)

/** Providers the project uses: bound accounts plus every provider a component is "deployed to" (bound or not). */
function providersInUse(p) {
  const set = new Set(p.clouds.map((c) => c.provider));
  p.components.forEach((c) => (c.deployedTo || []).forEach((d) => { const pr = deployProvider(p, d); if (pr) set.add(pr); }));
  return Array.from(set);
}
function deployProvider(p, d) {
  if (d.cloud.startsWith('unbound:')) return d.cloud.slice(8);
  const c = p.clouds.find((x) => x.id === d.cloud);
  return c ? c.provider : null;
}
/** Each item: st = done | missing | gap, with a link to the form that fixes it. Same coverage data as the report. */
function setupItems(p) {
  const items = [];
  const sc = p.sourceCheck;
  items.push({ key: 'source', st: !p.repo ? 'missing' : (sc && sc.ok ? 'done' : 'gap'), detail: !p.repo ? t('pstatus.d.sourceMissing') : (sc ? (sc.ok ? t('pstatus.d.sourceOk', { when: fmtRel(sc.at) }) : t('pstatus.d.sourceFailed')) : t('pstatus.d.sourceUnchecked')), go: 'general' });
  const noLang = p.components.filter((c) => !c.langs.length);
  items.push({ key: 'components', st: !p.components.length ? 'missing' : (noLang.length ? 'gap' : 'done'), detail: !p.components.length ? t('pstatus.d.compMissing') : (noLang.length ? t('pstatus.d.compNoLang', { list: noLang.map((c) => c.name).join(', ') }) : t('pstatus.d.compOk', { n: p.components.length })), go: 'components' });
  const gaps = coverageGaps(p);
  items.push({ key: 'coverage', st: !p.components.length ? 'missing' : (gaps.length ? 'gap' : 'done'), detail: gaps.length ? t('pstatus.d.covGaps', { list: gaps.map((g) => g.label).join(', ') }) : t('pstatus.d.covOk'), go: 'coverage' });
  const used = providersInUse(p);
  const provIssues = used.map((pr) => {
    const bs = p.clouds.filter((c) => c.provider === pr);
    if (!bs.length) return t('pstatus.d.provUnbound', { prov: provName(pr) });
    const bad = bs.filter((c) => !c.lastTest || !c.lastTest.ok);
    return bad.length ? t('pstatus.d.provTestFailed', { prov: provName(pr), list: bad.map((c) => c.id).join(', ') }) : null;
  }).filter(Boolean);
  items.push({ key: 'providers', st: !used.length ? 'done' : (used.some((pr) => !p.clouds.some((c) => c.provider === pr)) ? 'missing' : (provIssues.length ? 'gap' : 'done')), detail: !used.length ? t('pstatus.d.provNone') : (provIssues.length ? provIssues.join(' · ') : t('pstatus.d.provOk', { list: used.map(provName).join(', ') })), go: 'clouds' });
  // Read from the coverage rows, so the checklist and the coverage view never disagree (C.2 item 2).
  const noEnvRow = coverageRows(p).some((r) => r.kind === 'noenv');
  items.push({ key: 'envs', st: noEnvRow ? 'missing' : 'done', detail: p.envs.length ? t('pstatus.d.envOk', { list: p.envs.map((e) => e.name).join(', ') }) : (p.dastNotWanted ? t('pstatus.d.envNotWanted') : t('pstatus.d.envMissing')), go: 'envs' });
  const sch = S.data.schedules.filter((x) => x.project === p.id);
  items.push({ key: 'schedule', st: sch.some((x) => x.enabled) || sch.some((x) => x.kind === 'manual') || p.manualOnly ? 'done' : (sch.length ? 'gap' : 'missing'), detail: sch.some((x) => x.enabled && x.kind !== 'manual') ? t('pstatus.d.schedOk', { n: sch.filter((x) => x.enabled).length }) : (p.manualOnly || sch.some((x) => x.kind === 'manual') ? t('pstatus.d.schedManual') : (sch.length ? t('pstatus.d.schedPaused') : t('pstatus.d.schedMissing'))), go: 'schedules' });
  const r = latestRun(p.id);
  const reasons = r ? Array.from(new Set(Object.values(r.cells).map((c) => c.reason).filter((x) => x && x !== 'disabled_by_config' && x !== 'no_target').concat(r.uninspected.map((u) => u.reason)))) : [];
  const health = !r ? null : (r.status === 'succeeded' ? 'ok' : r.status);
  items.push({ key: 'health', st: !r ? 'missing' : (health === 'ok' ? 'done' : 'gap'), detail: !r ? t('pstatus.d.healthNone') : t('pstatus.d.health', { status: t('trend.health.' + (health === 'ok' ? 'ok' : health)), when: fmtRel(r.startedAt) }), reasons, run: r ? r.id : null });
  return items;
}
function setupStatusCard(p) {
  const items = setupItems(p);
  const done = items.filter((x) => x.st === 'done').length;
  const goTo = (it) => {
    if (it.run) { location.hash = '#/runs/' + it.run; return; }
    if (it.go === 'general') { const g = document.getElementById('project-general'); if (g) { g.scrollIntoView({ block: 'center' }); const f = g.querySelector('input,select'); if (f) f.focus(); } return; }
    S.projectTab = it.go; render();
    const tb = document.getElementById('project-tabs'); if (tb) { tb.scrollIntoView({ block: 'start' }); tb.focus({ preventScroll: true }); }
  };
  return card(t('pstatus.title'), h('div', null,
    h('p', { class: 'help', text: t('pstatus.help') }),
    h('ul', { class: 'setup' }, items.map((it) => h('li', { class: 'setup-item st-' + it.st },
      h('span', { class: 'setup-icon', 'aria-hidden': 'true' }, it.st === 'done' ? '✓' : (it.st === 'gap' ? '!' : '○')),
      h('div', { class: 'setup-main' },
        h('div', null, h('strong', { text: t('pstatus.item.' + it.key) }), ' ', badge(t('pstatus.st.' + it.st), it.st === 'done' ? 'ok' : (it.st === 'gap' ? 'warn' : 'bad'))),
        h('p', { class: 'help', text: it.detail }),
        it.reasons && it.reasons.length ? h('div', null, it.reasons.map((x) => h('span', { class: 'chip', title: x }, t('reason.' + x)))) : null),
      it.st === 'done' && it.key !== 'health' ? null : btn(it.run ? t('pstatus.openRun') : t('pstatus.fix'), () => goTo(it), { kind: 'small' }))))),
    badge(t('pstatus.count', { done, n: items.length }), done === items.length ? 'ok' : 'warn'));
}

function projComponents(p, ro) {
  const cols = [
    { head: t('comp.name'), cell: (c) => h('strong', { text: c.name }) },
    { head: t('comp.path'), cell: (c) => code(c.path) },
    { head: t('comp.langs'), cell: (c) => c.langs.map((l) => h('span', { class: 'chip' + (LANGUAGES.find((x) => x.id === l).status === 'coming_soon' ? ' warn' : '') }, langName(l))) },
    { head: t('comp.framework'), cell: (c) => c.framework || '—' },
    { head: t('comp.deployedTo'), cell: (c) => deployChips(p, c) },
    { head: t('common.actions'), cell: (c) => h('div', { class: 'row' }, btn(t('common.edit'), () => componentModal(p, c), { kind: 'small', disabled: ro }), btn(t('common.remove'), () => { p.components = p.components.filter((x) => x !== c); render(); }, { kind: 'small danger', disabled: ro })) },
  ];
  return card(t('project.tabComponents'), h('div', null, h('p', { class: 'help', text: t('comp.help') }), table(cols, p.components, { emptyKey: 'comp.empty' })), btn(t('comp.add'), () => componentModal(p, null), { kind: 'primary', disabled: ro }));
}

const DETECT = { 'apps/web': ['javascript', 'typescript'], 'services/api': ['php'], 'services/ai': ['python'], backend: ['java'], 'infra/terraform': ['terraform'], mobile: ['kotlin'], '.': ['go'] };
function cloudLabel(p, id) {
  if (id.startsWith('unbound:')) return t('topo.unbound', { prov: provName(id.slice(8)) });
  const c = p.clouds.find((x) => x.id === id);
  return c ? c.id + ' (' + provName(c.provider) + ' ' + c.scope + ')' : id;
}
function deployChips(p, c) {
  const list = c.deployedTo || [];
  if (!list.length) return h('span', { class: 'muted', text: t('comp.notDeployed') });
  return list.map((d) => h('span', { class: 'chip' + (d.cloud.startsWith('unbound:') ? ' warn' : ' prov-' + (deployProvider(p, d) || '')) }, (d.cloud.startsWith('unbound:') ? t('topo.unboundShort', { prov: provName(d.cloud.slice(8)) }) : d.cloud) + ' · ' + d.service));
}
/** Editable "deployed to" rows: { cloud: binding id | unbound:<provider>, service: provider service key }. */
function deployEditor(p, list, onchange, noHelp) {
  const clouds = p.clouds.map((c) => [c.id, c.id + ' (' + provName(c.provider) + ')']).concat(PROVIDERS.filter((pr) => !p.clouds.some((c) => c.provider === pr)).map((pr) => ['unbound:' + pr, t('topo.unbound', { prov: provName(pr) })]));
  return h('fieldset', { class: 'checks deploy' }, h('legend', { text: t('comp.deployedTo') }),
    list.length ? null : h('p', { class: 'help', text: t('comp.deployedToNone') }),
    list.map((d, i) => {
      const pr = deployProvider(p, d) || 'aws';
      return h('div', { class: 'row deploy-row' },
        select(clouds, d.cloud, (v) => { d.cloud = v; const np = deployProvider(p, d); if (np && !SERVICE_KEYS[np].includes(d.service)) d.service = SERVICE_KEYS[np][0]; onchange(); }, { 'aria-label': t('comp.cloud') }),
        select(SERVICE_KEYS[pr].map((k) => [k, k]), d.service, (v) => { d.service = v; onchange(); }, { 'aria-label': t('comp.service') }),
        btn(t('common.remove'), () => { list.splice(i, 1); onchange(); }, { kind: 'small danger' }));
    }),
    h('div', null, btn(t('comp.addDeploy'), () => { const first = clouds[0] ? clouds[0][0] : 'unbound:aws'; const d = { cloud: first, service: '' }; d.service = SERVICE_KEYS[deployProvider(p, d) || 'aws'][0]; list.push(d); onchange(); }, { kind: 'small' })),
    noHelp ? null : h('p', { class: 'help', text: t('comp.deployedToHelp') }));
}
function componentModal(p, c) {
  const st = c ? deepCopy(c) : { name: '', path: '', langs: [], framework: '', deployedTo: [] };
  if (!st.deployedTo) st.deployedTo = [];
  let detected = null, err = null;
  const draw = () => {
    const langBoxes = h('fieldset', { class: 'checks' }, h('legend', { text: t('comp.langs') }), LANGUAGES.map((l) => h('label', { class: 'check' },
      h('input', { type: 'checkbox', checked: st.langs.includes(l.id), onchange: (e) => { st.langs = e.target.checked ? st.langs.concat(l.id) : st.langs.filter((x) => x !== l.id); } }),
      h('span', null, langName(l.id), l.status === 'coming_soon' ? ' ' : '', l.status === 'coming_soon' ? badge(t('tools.st.coming_soon'), 'muted') : null))));
    modal(c ? t('comp.edit') : t('comp.add'), h('div', null,
      field(t('comp.name'), input({ value: st.name, oninput: (e) => { st.name = e.target.value; }, placeholder: 'api' }), null, err),
      field(t('comp.path'), input({ value: st.path, oninput: (e) => { st.path = e.target.value; }, placeholder: 'services/api' }), t('comp.pathHelp')),
      h('div', { class: 'row' }, btn(t('comp.detect'), () => {
        detected = DETECT[st.path.replace(/\/$/, '')] || [];
        draw();
      })),
      detected ? h('div', { class: 'alert info' }, detected.length ? t('comp.detected', { langs: detected.map(langName).join(', ') }) : t('comp.detectedNone'),
        detected.length ? h('div', { class: 'row' }, btn(t('comp.useDetected'), () => { st.langs = Array.from(new Set(st.langs.concat(detected))); detected = null; draw(); }, { kind: 'small primary' })) : null) : null,
      langBoxes,
      h('p', { class: 'help', text: t('comp.notCoveredHelp') }),
      field(t('comp.framework'), input({ value: st.framework, oninput: (e) => { st.framework = e.target.value; }, placeholder: 'Laravel' }), t('comp.frameworkHelp')),
      deployEditor(p, st.deployedTo, draw)),
    [btn(t('common.cancel'), closeModal), btn(t('common.save'), () => {
      if (!st.name.trim() || !st.path.trim()) { err = t('comp.errRequired'); draw(); return; }
      if (c) Object.assign(c, st); else p.components.push(st);
      closeModal(); render();
    }, { kind: 'primary' })], { wide: true });
  };
  draw();
}

function projClouds(p, ro) {
  const cols = [
    { head: t('cloud.id'), cell: (c) => h('strong', { text: c.id }) },
    { head: t('cloud.provider'), cell: (c) => h('span', { class: 'chip prov-' + c.provider }, provName(c.provider)) },
    { head: t('cloud.scope'), cell: (c) => h('span', null, h('span', { class: 'muted small', text: t('cloud.scopeKind.' + c.provider) + ' ' }), code(c.scope)) },
    { head: t('cloud.regions'), cell: (c) => c.regions.join(', ') },
    { head: t('cloud.credential'), cell: (c) => credLabel(c.cred) },
    { head: t('cloud.lastTest'), cell: (c) => c.lastTest ? h('span', null, badge(c.lastTest.ok ? t('cloud.testOk') : t('cloud.testFailed'), c.lastTest.ok ? 'ok' : 'bad'), ' ', h('span', { class: 'muted small', text: fmtRel(c.lastTest.at) }), c.lastTest.reason ? h('div', { class: 'muted small', text: t('reason.' + c.lastTest.reason) }) : null) : badge(t('cloud.notTested'), 'warn') },
    { head: t('common.actions'), cell: (c) => h('div', { class: 'row' }, btn(t('cloud.testConn'), () => { c.lastTest = { ok: true, at: NOW }; toast(t('cloud.testDone', { id: c.id }), 'ok'); render(); }, { kind: 'small', disabled: ro }), btn(t('common.edit'), () => cloudModal(p, c), { kind: 'small', disabled: ro }), btn(t('common.remove'), () => { p.clouds = p.clouds.filter((x) => x !== c); render(); }, { kind: 'small danger', disabled: ro })) },
  ];
  const unbound = providersInUse(p).filter((pr) => !p.clouds.some((c) => c.provider === pr));
  return card(t('project.tabClouds'), h('div', null, h('p', { class: 'help', text: t('cloud.help') }),
    unbound.map((pr) => h('div', { class: 'alert warn' }, t('cloud.unboundAlert', { prov: provName(pr) }), ' ', btn(t('cloud.addFor', { prov: provName(pr) }), () => cloudModal(p, null, pr), { kind: 'small', disabled: ro }))),
    table(cols, p.clouds, { emptyKey: 'cloud.empty' })), btn(t('cloud.add'), () => cloudModal(p, null), { kind: 'primary', disabled: ro }));
}
function cloudModal(p, c, provider) {
  const st = c ? deepCopy(c) : { id: '', provider: provider || 'aws', cred: '', scope: '', regions: [], lastTest: null };
  let err = null;
  const kindsFor = { aws: ['aws_account'], gcp: ['gcp_service_account_json', 'gcp_workload_identity'], azure: ['azure_client_secret'] };
  const draw = () => {
    const creds = S.data.credentials.filter((x) => kindsFor[st.provider].includes(x.kind) || (x.kind === 'env_ref' && kindsFor[st.provider].includes(x.meta.refKind)));
    modal(c ? t('cloud.edit') : t('cloud.add'), h('div', null,
      field(t('cloud.id'), input({ value: st.id, placeholder: p.id + '-' + st.provider, oninput: (e) => { st.id = e.target.value; }, disabled: c ? true : null }), t('cloud.idHelp')),
      field(t('cloud.provider'), select(PROVIDERS.map((x) => [x, provName(x)]), st.provider, (v) => { st.provider = v; st.cred = ''; draw(); }, c ? { disabled: true } : {})),
      field(t('cloud.credential'), select([['', t('common.choose')]].concat(creds.map((x) => [x.id, x.label + ' (' + x.scope + ')'])), st.cred, (v) => { st.cred = v; const cr = creds.find((x) => x.id === v); if (cr) st.scope = cr.scope; draw(); }, guard('attach', {})), can('attach') ? t('cloud.credHelp') : t('cloud.credHelpEditor')),
      field(t('cloud.scopeKind.' + st.provider), input({ value: st.scope, oninput: (e) => { st.scope = e.target.value; } }), t('cloud.scopeHelp'), err),
      field(t('cloud.regions'), input({ value: st.regions.join(', '), oninput: (e) => { st.regions = e.target.value.split(',').map((x) => x.trim()).filter(Boolean); } }), t('cloud.regionsHelp')),
      h('div', { class: 'alert info' }, t('cloud.least.' + st.provider))),
    [btn(t('common.cancel'), closeModal), btn(t('common.save'), () => {
      const cr = S.data.credentials.find((x) => x.id === st.cred);
      if (!cr) { err = t('cloud.errCred'); draw(); return; }
      if (cr.scope !== st.scope) { err = t('cloud.errScope', { scope: cr.scope }); draw(); return; }
      if (!c) {
        st.id = (st.id || (p.id || 'project') + '-' + st.provider).trim();
        if (!/^[a-z0-9][a-z0-9-]{1,40}$/.test(st.id) || p.clouds.some((x) => x.id === st.id)) { err = t('cloud.errId'); draw(); return; }
        // A component "deployed to" this provider without an account now points at the new binding.
        p.components.forEach((comp) => (comp.deployedTo || []).forEach((d) => { if (d.cloud === 'unbound:' + st.provider) d.cloud = st.id; }));
      }
      if (c) Object.assign(c, st); else p.clouds.push(st);
      closeModal(); render();
    }, { kind: 'primary' })]);
  };
  draw();
}

// Loopback as the product will judge it (C.4 item 3): localhost and names under it, 127.0.0.0/8, ::1, 0.0.0.0,
// case-insensitive, trailing dot ignored.
function isLocalUrl(u) {
  const m = /^https?:\/\/(\[[^\]]+\]|[^/?#:@]+)(:\d+)?(\/|\?|#|$)/i.exec(String(u || '').trim());
  if (!m) return false;
  const host = m[1].toLowerCase().replace(/\.$/, '');
  return host === 'localhost' || host.endsWith('.localhost') || /^127(\.\d{1,3}){3}$/.test(host) || host === '0.0.0.0' || host === '[::1]';
}
// ---------------------------------------------------------------- environments (Amendment C.4)

function hostOf(u) { const m = /^https?:\/\/([^/?#]+)/.exec(u || ''); return m ? m[1].toLowerCase() : ''; }
function envChip(e) {
  return h('span', { class: 'chip env-chip' + (e.label === 'production' ? ' warn' : ''), title: e.baseUrl }, t('envLabel.' + e.label) + ' · ' + e.name);
}
function envOf(pid, envId) { const p = project(pid); return p ? p.envs.find((e) => e.id === envId) : null; }
function projEnvs(p, ro) {
  const cols = [
    { head: t('env.name'), cell: (e) => h('span', null, h('strong', { text: e.name }), ' ', badge(t('envLabel.' + e.label), e.label === 'production' ? 'bad' : 'muted')) },
    { head: t('env.kind'), cell: (e) => t('envKind.' + e.kind) },
    { head: t('env.baseUrl'), cell: (e) => code(e.baseUrl) },
    { head: t('web.allowlist'), cell: (e) => h('span', null, e.allowlist.map((a) => h('span', { class: 'chip' }, a)), e.nonLocal ? h('div', { class: 'muted small', text: t('web.nonLocal') + ' · ' + t('web.expires', { when: fmtDay(e.expiry) }) + ' · ' + t('web.addedBy', { name: e.addedBy }) }) : null) },
    { head: t('env.components'), cell: (e) => e.components.length ? e.components.map((c) => h('span', { class: 'chip' }, c)) : '—' },
    { head: t('env.auth'), cell: (e) => e.authCred ? credLabel(e.authCred) : h('span', { class: 'muted', text: t('env.noAuth') }) },
    { head: t('env.scanMode'), cell: (e) => e.label === 'production' && !e.prodEnabled ? badge(t('env.prodOff'), 'bad') : t('scanMode.' + e.scanMode) },
    { head: t('common.actions'), cell: (e) => h('div', { class: 'row' }, btn(t('common.edit'), () => envModal(p, e), { kind: 'small', disabled: ro || !can('nonLocal'), title: can('nonLocal') ? null : t('web.nonLocalDenied') }), btn(t('common.remove'), () => { p.envs = p.envs.filter((x) => x !== e); if (e.label === 'production') addAudit('allowlist', 'audit.envProdRemoved', p.id + ' / ' + e.name); render(); }, { kind: 'small danger', disabled: ro || (e.nonLocal && !can('nonLocal')) })) },
  ];
  return h('div', null,
    card(t('env.howTitle'), h('div', null,
      h('p', { text: t('env.how1') }),
      h('ul', { class: 'list' }, h('li', { text: t('env.how2') }), h('li', { text: t('env.how3') }), h('li', { text: t('env.how4') }), h('li', { text: t('env.how5') })),
      h('p', { class: 'help', text: t('assume.a9') }))),
    card(t('project.tabEnvs'), h('div', null,
      h('p', { class: 'help', text: t('env.help') }),
      table(cols, p.envs, { emptyKey: 'env.empty' }),
      p.envs.length ? null : h('div', { class: p.dastNotWanted ? 'alert info' : 'alert warn' }, p.dastNotWanted ? t('pstatus.d.envNotWanted') : t('env.noneWarn')),
      toggle(t('env.notWanted'), !!p.dastNotWanted, (v) => { p.dastNotWanted = v; render(); }, ro ? { disabled: true } : {})),
    btn(t('env.add'), () => envModal(p, null), { kind: 'primary', disabled: ro || !can('nonLocal'), title: can('nonLocal') ? null : t('web.nonLocalDenied') })),
    ephemeralCard());
}
/** Ephemeral environments are step 7 (A11): shown with their rules and warnings, not usable in this mock. */
function ephemeralCard() {
  return card(t('eph.title'), h('div', null,
    h('p', { text: t('eph.what') }),
    h('div', { class: 'alert warn' }, t('eph.warnBefore')),
    h('ul', { class: 'list' }, ['eph.rule1', 'eph.rule2', 'eph.rule3', 'eph.rule4', 'eph.rule5'].map((k) => h('li', { text: t(k) }))),
    h('div', { class: 'form-grid' },
      field(t('eph.composeFile'), select([['', 'compose.yaml']], '', () => {}, { disabled: true })),
      field(t('eph.services'), input({ value: 'web, api', disabled: true }))),
    toggle(t('eph.enable'), false, () => {}, { disabled: true }),
    h('p', { class: 'help', text: t('eph.disabledWhy') })), h('span', null, laterBadge(), ' ', badge(t('eph.optIn'), 'muted')));
}
function envModal(p, env) {
  const st = env ? deepCopy(env) : { id: '', name: '', label: 'staging', kind: 'existing', baseUrl: '', allowlist: [], nonLocal: false, reason: '', expiry: null, addedBy: '', components: p.components.map((c) => c.name), authCred: null, scanMode: 'passive', prodEnabled: false };
  let expiry = st.expiry ? new Date(st.expiry).toISOString().slice(0, 10) : '', confirmHost = '', err = null;
  const draw = () => {
    const host = hostOf(st.baseUrl);
    const nonLocal = !!st.baseUrl && !isLocalUrl(st.baseUrl);
    const prod = st.label === 'production';
    const authCreds = S.data.credentials.filter((c) => c.kind === 'dast_auth');
    const forHost = authCreds.filter((c) => c.scope === host);
    modal(env ? t('env.edit') : t('env.add'), h('div', null,
      h('fieldset', { class: 'checks kind' }, h('legend', { text: t('env.kind') }),
        h('label', { class: 'check' }, h('input', { type: 'radio', name: 'env-kind', checked: true }), h('span', null, h('strong', { text: t('envKind.existing') }), h('span', { class: 'help', text: ' — ' + t('envKind.existingHelp') }))),
        h('label', { class: 'check disabled', title: t('eph.disabledWhy') }, h('input', { type: 'radio', name: 'env-kind', disabled: true }), h('span', null, h('strong', { text: t('envKind.ephemeral') }), ' ', laterBadge(), h('span', { class: 'help', text: ' — ' + t('eph.disabledWhy') })))),
      h('div', { class: 'form-grid' },
        field(t('env.name'), input({ value: st.name, placeholder: 'staging', oninput: (e) => { st.name = e.target.value; } }), t('env.nameHelp')),
        field(t('env.label'), select(ENV_LABELS.map((x) => [x, t('envLabel.' + x)]), st.label, (v) => { st.label = v; if (v === 'production') st.scanMode = 'passive'; draw(); }), t('env.labelHelp'))),
      prod ? h('div', { class: 'alert error' }, t('env.prodWarn')) : null,
      prod ? (can('nonLocal') ? h('div', null,
        toggle(t('env.prodEnable'), !!st.prodEnabled, (v) => { st.prodEnabled = v; draw(); }),
        st.prodEnabled ? field(t('env.prodConfirm', { host: host || '—' }), input({ value: confirmHost, oninput: (e) => { confirmHost = e.target.value; }, spellcheck: 'false' })) : null)
        : h('p', { class: 'help', text: t('env.prodAdminOnly') })) : null,
      field(t('env.baseUrl'), input({ value: st.baseUrl, placeholder: 'https://staging.acme-shop.example.com', oninput: (e) => { st.baseUrl = e.target.value; }, onchange: () => { draw(); } }), t('env.baseUrlHelp')),
      // One environment = one allowlisted host and port, taken from its base URL (C.4 items 2-3): target-egress
      // forwards only there, and the base URL can never sit outside its own allowlist.
      field(t('web.allowlist'), input({ value: host, placeholder: 'staging.acme-shop.example.com', readonly: true, spellcheck: 'false' }), t('env.allowDerived')),
      nonLocal ? h('div', { class: 'alert warn' }, can('nonLocal') ? t('env.nonLocalAdmin') : t('web.nonLocalDenied')) : null,
      nonLocal && can('nonLocal') ? h('div', { class: 'form-grid' },
        field(t('web.reason'), input({ value: st.reason || '', oninput: (e) => { st.reason = e.target.value; } })),
        field(t('web.expiry'), input({ type: 'date', value: expiry, oninput: (e) => { expiry = e.target.value; } }))) : null,
      h('fieldset', { class: 'checks' }, h('legend', { text: t('env.components') }),
        p.components.length ? p.components.map((c) => h('label', { class: 'check' }, h('input', { type: 'checkbox', checked: st.components.includes(c.name), onchange: (e) => { st.components = e.target.checked ? st.components.concat(c.name) : st.components.filter((x) => x !== c.name); } }), h('span', { text: c.name })))
          : h('p', { class: 'help', text: t('env.noComponents') })),
      field(t('env.scanMode'), select([['passive', t('scanMode.passive')], ['active', t('scanMode.active'), prod]], st.scanMode, (v) => { st.scanMode = v; draw(); }), st.scanMode === 'active' ? t('scanMode.activeHelp') : t('scanMode.passiveHelp')),
      field(t('env.auth'), select([['', t('env.noAuth')]].concat(forHost.map((c) => [c.id, c.label + ' (' + t('authMethod.' + c.meta.authMethod) + ')'])), st.authCred || '', (v) => { st.authCred = v || null; }, guard('attach', {})),
        forHost.length ? t('env.authHelp') : t('env.authNone', { host: host || '—' })),
      err ? h('div', { class: 'alert error', role: 'alert' }, err) : null),
    [btn(t('common.cancel'), closeModal), btn(env ? t('common.save') : t('common.add'), () => {
      st.name = st.name.trim();
      if (!/^[a-z0-9][a-z0-9-]{0,30}$/.test(st.name)) { err = t('env.errName'); draw(); return; }
      if (p.envs.some((x) => x !== env && (x.name === st.name || (!env && x.id === st.name)))) { err = t('env.errExists'); draw(); return; }
      if (!/^https?:\/\//.test(st.baseUrl)) { err = t('web.errUrl'); draw(); return; }
      // Inside a dast job the loopback is the job itself (C.4 item 3): refuse it rather than "scan" nothing.
      if (isLocalUrl(st.baseUrl)) { err = t('env.errLoopback'); draw(); return; }
      const nl = !isLocalUrl(st.baseUrl);
      if (nl && !can('nonLocal')) { err = t('web.nonLocalDenied'); draw(); return; }
      if (nl && (!(st.reason || '').trim() || !expiry)) { err = t('web.errReason'); draw(); return; }
      if (prod && st.prodEnabled && confirmHost.trim().toLowerCase() !== hostOf(st.baseUrl)) { err = t('env.errProdConfirm'); draw(); return; }
      const list = hostOf(st.baseUrl) ? [hostOf(st.baseUrl)] : [];
      if (!list.length) { err = t('web.errUrl'); draw(); return; }
      const wasNonLocal = env ? env.nonLocal : false;
      const before = env ? { label: env.label, prodEnabled: !!env.prodEnabled, baseUrl: env.baseUrl, json: JSON.stringify(env) } : null;
      // The id is set once and never changes (DAST / AI fingerprints use it, C.4 item 2); a rename changes the name only.
      Object.assign(st, { id: env ? env.id : st.name, allowlist: list, nonLocal: nl, expiry: expiry ? Date.parse(expiry) : null, addedBy: nl && !wasNonLocal ? userName(S.data.users, S.me) : st.addedBy, prodEnabled: prod ? !!st.prodEnabled : false });
      if (st.authCred && !forHost.some((c) => c.id === st.authCred)) st.authCred = null; // a login goes only to its own host
      if (env) Object.assign(env, st); else p.envs.push(st);
      // The audit log records every change to a production environment (C.4 item 4), including the label change
      // that takes the production guard away, and every base URL change.
      const tgt = p.id + ' / ' + st.name;
      const wasProd = before ? before.label === 'production' : false;
      let logged = false;
      const log = (ev, target) => { addAudit('allowlist', ev, target); logged = true; };
      if (nl && !wasNonLocal) log('audit.allowNonLocal', st.baseUrl);
      if (wasProd !== prod) log('audit.envLabelChanged', tgt + ': ' + (before ? t('envLabel.' + before.label) : '—') + ' → ' + t('envLabel.' + st.label));
      if (before && before.baseUrl !== st.baseUrl) log('audit.envUrlChanged', tgt + ': ' + before.baseUrl + ' → ' + st.baseUrl);
      if (prod && st.prodEnabled && !(before && before.prodEnabled)) log('audit.prodDastEnabled', st.baseUrl);
      if (before && before.prodEnabled && !st.prodEnabled) log('audit.prodDastDisabled', st.baseUrl);
      if ((prod || wasProd) && !logged && (!before || before.json !== JSON.stringify(env))) log('audit.envProdEdited', tgt);
      closeModal(); render();
    }, { kind: 'primary' })], { wide: true });
  };
  draw();
}

function projLangs(p) { return Array.from(new Set(p.components.flatMap((c) => c.langs))); }
function projProviders(p) { return Array.from(new Set(p.clouds.map((c) => c.provider))); }
function relevantFor(a, p) {
  if (a.cat === 'cspm') return a.prov.some((x) => projProviders(p).includes(x));
  if (a.cat === 'dast') return p.envs.length > 0;
  if (!a.langs.length) return true;
  return a.langs.some((l) => projLangs(p).includes(l));
}
function projTools(p, ro) {
  const blocks = CATEGORIES.map((cat) => {
    const list = ADAPTERS.filter((a) => a.cat === cat);
    const chosen = p.tools[cat] || [];
    return h('div', { class: 'tool-cat' },
      h('h3', null, catName(cat), ' ', badge(STATIC_CATS.has(cat) ? t('cat.static') : (cat === 'ai' ? t('cat.optin') : t('cat.dynamic')), 'muted')),
      h('p', { class: 'help', text: t('catHelp.' + cat) }),
      h('ul', { class: 'tool-list' }, list.map((a) => {
        const rel = relevantFor(a, p);
        const off = a.status === 'coming_soon';
        return h('li', { class: off ? 'disabled' : null },
          h('label', { class: 'check' },
            h('input', { type: 'checkbox', checked: chosen.includes(a.id), disabled: ro || off || null, onchange: (e) => { p.tools[cat] = e.target.checked ? chosen.concat(a.id) : chosen.filter((x) => x !== a.id); render(); } }),
            h('span', null, h('strong', { text: a.name }), ' ', a.def ? badge(t('tools.default'), 'ok') : null, ' ', badge(t('tools.st.' + a.status), 'st-' + a.status), a.exec ? [' ', badge(t('tools.execBadge'), 'warn', t('tools.execHelp'))] : null)),
          h('span', { class: 'muted small' }, a.langs.length ? a.langs.map(langName).join(', ') : (a.prov.length ? a.prov.map(provName).join(', ') : t('tools.neutral'))),
          rel ? null : h('span', { class: 'muted small' }, ' · ', t('tools.notRelevant')));
      })));
  });
  return card(t('project.tabTools'), h('div', null, h('p', { class: 'help', text: t('project.toolsHelp') }), h('div', { class: 'tool-grid' }, blocks)));
}

/** Coverage: rows = each language of a component and each provider; columns = categories; cell = chosen tools that cover it. */
function coverageRows(p) {
  const rows = [];
  if (p.components.length) rows.push({ label: t('cov.repoWide'), kind: 'repo', id: 'repo' });
  p.components.forEach((c) => c.langs.forEach((l) => rows.push({ label: c.name + ' · ' + langName(l), kind: 'lang', id: l, comp: c.name })));
  p.clouds.forEach((c) => rows.push({ label: provName(c.provider) + ' · ' + c.scope, kind: 'prov', id: c.provider }));
  // A provider a component is deployed to, with no account bound, is a "not covered" row (Amendment C.3 item 2).
  providersInUse(p).filter((pr) => !p.clouds.some((c) => c.provider === pr)).forEach((pr) => rows.push({ label: t('topo.unbound', { prov: provName(pr) }), kind: 'unbound', id: pr }));
  p.envs.forEach((e) => rows.push({ label: t('cov.envRow', { name: e.name, label: t('envLabel.' + e.label) }), kind: 'web', id: e.id }));
  // No environment and DAST not marked "not wanted": DAST is a "not covered" row (C.2 item 1.4, G3d).
  if (!p.envs.length && !p.dastNotWanted) rows.push({ label: t('cov.noEnvRow'), kind: 'noenv', id: 'noenv' });
  return rows;
}
function coverageGaps(p) {
  const cats = CATEGORIES.filter((c) => c !== 'ai');
  return coverageRows(p).filter((r) => cats.some((cat) => { const x = coverCell(p, r, cat); return x !== null && x.length === 0; }));
}
function coverCell(p, row, cat) {
  const chosen = (p.tools[cat] || []).map((id) => ADAPTER[id]);
  if (row.kind === 'lang') {
    if (row.id === 'terraform' ? cat !== 'iac' : (cat !== 'sast' && cat !== 'sca')) return null;
    return chosen.filter((a) => a.langs.includes(row.id));
  }
  if (row.kind === 'repo') return cat === 'secrets' || cat === 'ci' ? chosen : null;
  if (row.kind === 'prov') return cat === 'cspm' ? chosen.filter((a) => a.prov.includes(row.id)) : null;
  // A production environment whose DAST an admin has not enabled is not covered (C.4 item 4, no silent gap).
  if (row.kind === 'web') { if (cat !== 'dast') return null; const e = p.envs.find((x) => x.id === row.id); return e && e.label === 'production' && !e.prodEnabled ? [] : chosen; }
  if (row.kind === 'unbound') return cat === 'cspm' ? [] : null;
  if (row.kind === 'noenv') return cat === 'dast' ? [] : null;
  return null;
}
function coverageMatrix(p) {
  const rows = coverageRows(p);
  const cats = CATEGORIES.filter((c) => c !== 'ai');
  const cols = [{ head: t('cov.target'), cell: (r) => r.label }].concat(cats.map((cat) => ({ head: catName(cat), cell: (r) => {
    const tools = coverCell(p, r, cat);
    if (tools === null) return h('span', { class: 'na', 'aria-label': t('cov.na') }, '·');
    if (!tools.length) return badge(t('cov.notCovered'), 'bad');
    return tools.map((a) => h('span', { class: 'chip' }, a.name));
  } })));
  const gaps = coverageGaps(p);
  return card(t('cov.title'), h('div', null,
    h('p', { class: 'help', text: t('cov.help') }),
    gaps.length ? h('div', { class: 'alert warn' }, t('cov.gaps', { n: gaps.length, list: gaps.map((g) => g.label).join(', ') })) : h('div', { class: 'alert ok' }, t('cov.noGaps')),
    table(cols, rows, { emptyKey: 'cov.empty' })));
}

/** Config v2 preview (Amendment C.3 item 5): references only, never a secret value. */
function yamlText(p) {
  const q = (v) => (/^[\w.\-/:@]+$/.test(v) ? v : JSON.stringify(v));
  const lines = ['version: 2', 'project: ' + q(p.id || 'new-project'), 'repo: ' + q(p.repo || ''), 'git_credential_ref: ' + (p.gitCred ? q(credLabel(p.gitCred)) : 'null'), 'report_language: ' + (p.reportLang || 'en'), 'components:'];
  if (!p.components.length) lines[lines.length - 1] += ' []';
  p.components.forEach((c) => {
    lines.push('  - id: ' + q(c.name), '    path: ' + q(c.path || ''), '    languages: [' + c.langs.join(', ') + ']');
    if (c.framework) lines.push('    frameworks: [' + c.framework.split(',').map((x) => q(x.trim())).join(', ') + ']');
    const dt = c.deployedTo || [];
    lines.push('    deployed_to:' + (dt.length ? '' : ' []'));
    dt.forEach((d) => lines.push('      - { cloud_account: ' + (d.cloud.startsWith('unbound:') ? 'null  # ' + d.cloud.slice(8) + ': not bound yet' : q(d.cloud)) + ', service: ' + d.service + ' }'));
  });
  lines.push('cloud_accounts:' + (p.clouds.length ? '' : ' []'));
  p.clouds.forEach((c) => lines.push('  - id: ' + q(c.id), '    provider: ' + c.provider, '    credential_ref: ' + q(credLabel(c.cred)), '    scope: ' + q(c.scope), '    regions: [' + c.regions.join(', ') + ']'));
  lines.push('environments:' + (p.envs.length ? '' : ' []'));
  p.envs.forEach((e) => {
    lines.push('  - id: ' + q(e.id), '    kind: ' + e.kind, '    label: ' + e.label, '    base_url: ' + q(e.baseUrl), '    allowlist: [' + e.allowlist.map(q).join(', ') + ']');
    if (e.nonLocal) lines.push('    allow_non_local: true', '    reason: ' + q(e.reason || ''), '    expires: ' + (e.expiry ? new Date(e.expiry).toISOString().slice(0, 10) : 'null'));
    lines.push('    scan_mode: ' + e.scanMode, '    components: [' + e.components.join(', ') + ']');
    if (e.authCred) lines.push('    auth: { credential_ref: ' + q(credLabel(e.authCred)) + ' }');
    if (e.label === 'production') lines.push('    dast_enabled: ' + (e.prodEnabled ? 'true' : 'false'));
  });
  if (p.dastNotWanted) lines.push('dast: not_wanted');
  lines.push('scanners:');
  CATEGORIES.forEach((c) => { lines.push('  ' + c + ': [' + ((p.tools && p.tools[c]) || []).join(', ') + ']'); });
  return lines.join('\n');
}
function projYaml(p) {
  const text = yamlText(p);
  return h('div', null, runnerCard(p.runner || { kind: 'github', labels: '' }), card(t('project.tabYaml'), h('div', null, h('p', { class: 'help', text: t('yaml.help') }), h('pre', { class: 'pre' }, text),
    h('div', { class: 'row' }, btn(t('common.download'), () => download(p.id + '.secscan.yaml', text, 'text/yaml')), btn(t('yaml.import'), () => toast(t('yaml.importMock')))))));
}

// ---------------------------------------------------------------- topology (Amendment C.3 item 3)

function trunc(s2, n) { return s2.length > n ? s2.slice(0, n - 1) + '…' : s2; }
function topologyView(p) {
  const r = latestRun(p.id);
  const openOf = (pred) => openFindings().filter((f) => f.project === p.id && pred(f)).length;
  const ranFor = (pred) => (r ? Object.entries(r.cells).filter(([sid, c]) => ADAPTER[sid] && pred(ADAPTER[sid]) && (c.state === 'ran' || c.state === 'partial')).map(([sid]) => ADAPTER[sid].name) : []);
  const unbound = providersInUse(p).filter((pr) => !p.clouds.some((c) => c.provider === pr));
  const cols = [
    p.envs.map((e) => ({ key: 'env:' + e.id, title: e.name, sub: t('envLabel.' + e.label) + ' · ' + hostOf(e.baseUrl), cov: t('topo.cov', { tools: ranFor((a) => a.cat === 'dast').join(', ') || '—', n: openOf((f) => f.env === e.id) }), cls: e.label === 'production' ? 'n-prod' : 'n-env' })),
    p.components.map((c) => ({ key: 'comp:' + c.name, title: c.name, sub: c.langs.map(langName).join(', ') + (c.framework ? ' · ' + c.framework : ''), cov: t('topo.cov', { tools: ranFor((a) => a.langs.some((l) => c.langs.includes(l))).join(', ') || '—', n: openOf((f) => f.component === c.name) }), cls: c.langs.some((l) => { const L = LANGUAGES.find((x) => x.id === l); return L && L.status === 'coming_soon'; }) ? 'n-gap' : 'n-comp' })),
    p.clouds.map((c) => ({ key: 'cloud:' + c.id, title: c.id, sub: provName(c.provider) + ' · ' + c.scope, cov: t('topo.cov', { tools: ranFor((a) => a.cat === 'cspm').join(', ') || '—', n: openOf((f) => f.provider === c.provider && f.loc.account === c.scope) }), cls: 'n-cloud prov-' + c.provider + (c.lastTest && c.lastTest.ok ? '' : ' n-warn') }))
      .concat(unbound.map((pr) => ({ key: 'cloud:unbound:' + pr, title: t('topo.unboundShort', { prov: provName(pr) }), sub: t('cov.notCovered'), cov: t('topo.unboundCov'), cls: 'n-gap' }))),
  ];
  const W = 800, nodeW = 196, nodeH = 62, gapY = 22, top = 34, colX = [6, 302, 598];
  const rows = Math.max(1, ...cols.map((c) => c.length));
  const H = top + rows * (nodeH + gapY) + 6;
  const rtl = isRtl();
  const pos = {};
  const g = [];
  ['topo.colEnvs', 'topo.colComponents', 'topo.colClouds'].forEach((k, i) => {
    const x = rtl ? W - colX[i] - nodeW : colX[i];
    g.push(svg('text', { x: x + nodeW / 2, y: 18, 'text-anchor': 'middle', class: 'topo-head' }, t(k)));
  });
  cols.forEach((list, ci) => list.forEach((n, ri) => {
    const x = rtl ? W - colX[ci] - nodeW : colX[ci];
    const y = top + ri * (nodeH + gapY);
    pos[n.key] = { x, y };
    g.push(svg('g', { class: 'topo-node ' + n.cls },
      svg('title', {}, n.title + ' — ' + n.sub + ' — ' + n.cov),
      svg('rect', { x, y, width: nodeW, height: nodeH, rx: 8 }),
      svg('text', { x: x + 10, y: y + 19, class: 'n-title' }, trunc(n.title, 26)),
      svg('text', { x: x + 10, y: y + 36, class: 'n-sub' }, trunc(n.sub, 30)),
      svg('text', { x: x + 10, y: y + 52, class: 'n-cov' }, trunc(n.cov, 32))));
  }));
  const edges = [];
  const link = (a, b, label, cls) => {
    const A = pos[a], B = pos[b];
    if (!A || !B) return;
    // from the right edge of the left node to the left edge of the right node (mirrored in RTL)
    const ax = rtl ? A.x : A.x + nodeW, bx = rtl ? B.x + nodeW : B.x;
    const ay = A.y + nodeH / 2, by = B.y + nodeH / 2, mx = (ax + bx) / 2;
    edges.push(svg('path', { d: `M${ax} ${ay} C${mx} ${ay} ${mx} ${by} ${bx} ${by}`, class: 'edge ' + (cls || '') }));
    if (label) edges.push(svg('text', { x: mx, y: (ay + by) / 2 - 4, 'text-anchor': 'middle', class: 'edge-label' }, label));
  };
  p.envs.forEach((e) => e.components.forEach((c) => link('env:' + e.id, 'comp:' + c)));
  p.components.forEach((c) => (c.deployedTo || []).forEach((d) => link('comp:' + c.name, 'cloud:' + d.cloud, d.service, d.cloud.startsWith('unbound:') ? 'edge-gap' : '')));
  const pic = svg('svg', { viewBox: `0 0 ${W} ${H}`, class: 'topo', role: 'img', 'aria-label': t('topo.aria', { c: p.components.length, a: p.clouds.length, e: p.envs.length }) }, ...edges, ...g);
  const tcols = [
    { head: t('topo.component'), cell: (c) => h('strong', { text: c.name }) },
    { head: t('comp.langs'), cell: (c) => c.langs.map(langName).join(', ') + (c.framework ? ' · ' + c.framework : '') },
    { head: t('comp.deployedTo'), cell: (c) => deployChips(p, c) },
    { head: t('topo.servedBy'), cell: (c) => { const es = p.envs.filter((e) => e.components.includes(c.name)); return es.length ? es.map(envChip) : h('span', { class: 'muted', text: t('topo.noEnv') }); } },
    { head: t('projects.open'), cell: (c) => fmtNum(openOf((f) => f.component === c.name)) },
  ];
  return card(t('project.tabTopology'), h('div', null,
    h('p', { class: 'help', text: t('topo.help') }),
    unbound.length ? h('div', { class: 'alert warn' }, t('topo.unboundAlert', { list: unbound.map(provName).join(', ') })) : null,
    p.components.length || p.clouds.length || p.envs.length ? h('div', { class: 'topo-wrap' }, pic) : empty('topo.empty'),
    h('ul', { class: 'tc-legend' },
      h('li', null, h('span', { class: 'sw sw-edge', 'aria-hidden': 'true' }), t('topo.legendEdge')),
      h('li', null, h('span', { class: 'sw sw-edge-gap', 'aria-hidden': 'true' }), t('topo.legendGap'))),
    table(tcols, p.components, { emptyKey: 'comp.empty' }),
    h('p', { class: 'help', text: t('topo.cspmNote') })));
}

// ---------------------------------------------------------------- tools / adapters catalog

function screenTools() {
  const groups = ['installed', 'available', 'coming_soon'];
  const cols = [
    { head: t('tools.tool'), cell: (a) => h('span', null, h('strong', { text: a.name }), ' ', a.def ? badge(t('tools.default'), 'ok') : null) },
    { head: t('tools.category'), cell: (a) => catName(a.cat) },
    { head: t('tools.covers'), cell: (a) => a.langs.length ? a.langs.map(langName).join(', ') : (a.prov.length ? a.prov.map(provName).join(', ') : t('tools.neutral')) },
    { head: t('tools.license'), cell: (a) => a.license || t('tools.licenseUpstream') },
    { head: t('tools.cost'), cell: () => t('tools.free') },
    { head: t('tools.pin'), cell: (a) => a.pin ? code(a.pin) : '—' },
    { head: t('tools.notes'), cell: (a) => a.exec ? badge(t('tools.execBadge'), 'warn', t('tools.execHelp')) : (a.cat === 'ai' ? badge(t('cat.optin'), 'muted') : '—') },
  ];
  // language coverage matrix
  const langCols = [{ head: t('tools.language'), cell: (l) => h('span', null, langName(l.id), ' ', l.status === 'coming_soon' ? badge(t('tools.st.coming_soon'), 'muted') : null) }]
    .concat(['sast', 'sca', 'iac'].map((cat) => ({ head: catName(cat), cell: (l) => {
      if ((cat === 'iac') !== (l.id === 'terraform')) return h('span', { class: 'na', 'aria-label': t('cov.na') }, '·');
      const list = ADAPTERS.filter((a) => a.cat === cat && a.langs.includes(l.id) && a.status !== 'coming_soon');
      return list.length ? list.map((a) => h('span', { class: 'chip' + (a.def ? ' def' : '') }, a.name)) : badge(t('cov.notCovered'), 'bad');
    } })))
    .concat([{ head: t('tools.floor'), cell: (l) => CODE_LANGS.includes(l.id) ? badge(t('tools.inFloor'), 'ok') : '—' }]);
  const provCols = [{ head: t('cloud.provider'), cell: (p) => provName(p) }, { head: catName('cspm'), cell: (p) => ADAPTERS.filter((a) => a.cat === 'cspm' && a.prov.includes(p)).map((a) => h('span', { class: 'chip' + (a.def ? ' def' : '') }, a.name)) }, { head: t('tools.floor'), cell: () => badge(t('tools.inFloor'), 'ok') }];
  const later = ['oci', 'alibaba', 'kubernetes'];
  return h('div', null,
    pageHead(t('tools.title'), t('tools.sub')),
    h('div', { class: 'alert info' }, t('tools.staticDynamic')),
    groups.map((g) => card(t('tools.group.' + g), table(cols, ADAPTERS.filter((a) => a.status === g)))),
    card(t('tools.langMatrix'), h('div', null, h('p', { class: 'help', text: t('tools.langMatrixHelp') }), table(langCols, LANGUAGES))),
    card(t('tools.provMatrix'), h('div', null, table(provCols, PROVIDERS), h('p', { class: 'help' }, t('tools.provLater'), ' ', later.map((x) => h('span', { class: 'chip muted' }, t('prov.' + x)))))),
    card(t('tools.contribute'), h('div', null,
      h('p', { text: t('tools.contribIntro') }),
      h('h3', { text: t('tools.contribTool') }),
      h('ol', { class: 'steps' },
        h('li', null, t('tools.cStep1'), ' ', code('src/plugins/<id>/')),
        h('li', null, t('tools.cStep2'), ' ', code('docker/Dockerfile')),
        h('li', null, t('tools.cStep3'), ' ', code('locales/en.json'), ' ', code('locales/ja.json')),
        h('li', null, t('tools.cStep4'), ' ', code('src/plugins/index.ts'))),
      h('h3', { text: t('tools.contribLang') }),
      h('p', null, t('tools.cLang'), ' ', code('src/languages/<id>.ts')),
      h('h3', { text: t('tools.contribProv') }),
      h('p', null, t('tools.cProv'), ' ', code('src/providers/<id>.ts')),
      h('p', { class: 'help' }, t('tools.cRules'), ' ', code('docs/CONTRIBUTING-scanner.md')))));
}

// ---------------------------------------------------------------- credentials

function screenCredentials() {
  const cols = [
    { head: t('cred.label'), cell: (c) => h('span', null, h('strong', { text: c.label }), h('br'), h('span', { class: 'muted small', text: t('credKind.' + c.kind) + (c.kind === 'env_ref' ? ' → ' + t('credKind.' + c.meta.refKind) : '') })) },
    { head: t('cred.scope'), cell: (c) => code(c.scope) },
    { head: t('cred.value'), cell: (c) => h('span', { class: 'masked', title: t('cred.neverShown') }, c.kind === 'env_ref' ? t('cred.envName', { name: c.hint }) : '•••• ' + c.hint) },
    { head: t('cred.lastUsed'), cell: (c) => fmtRel(c.lastUsed) },
    { head: t('cred.rotated'), cell: (c) => c.rotated ? fmtDay(c.rotated) : h('span', { class: 'muted', text: t('cred.created', { when: fmtDay(c.created) }) }) },
    { head: t('cred.usedBy'), cell: (c) => { const u = credUsers(c.id); return u.any ? u.projects.map((x) => h('a', { class: 'chip', href: '#/projects/' + x }, x)).concat(u.integrations.map((x) => h('a', { class: 'chip', href: '#/integrations' }, t('tracker.' + x)))) : h('span', { class: 'muted', text: t('cred.unused') }); } },
    { head: t('common.actions'), cell: (c) => h('div', { class: 'row' },
      btn(t('cred.test'), () => testCred(c), { kind: 'small', perm: 'creds' }),
      btn(t('cred.replace'), () => credModal(c), { kind: 'small', perm: 'creds' }),
      btn(t('common.delete'), () => {
        const u = credUsers(c.id);
        if (u.any) { modal(t('cred.deleteTitle'), h('p', { text: t('cred.inUse', { list: u.projects.concat(u.integrations.map((x) => t('tracker.' + x))).join(', ') }) })); return; }
        confirmModal(t('cred.deleteTitle'), t('cred.deleteConfirm', { label: c.label }), t('common.delete'), () => { S.data.credentials = S.data.credentials.filter((x) => x !== c); addAudit('credentials', 'audit.credDeleted', c.label); toast(t('cred.deleted')); render(); }, true);
      }, { kind: 'small danger', perm: 'creds' })) },
  ];
  return h('div', null,
    pageHead(t('cred.title'), t('cred.sub'), [btn(t('cred.add'), () => credModal(null), { kind: 'primary', perm: 'creds' })]),
    h('div', { class: 'alert info' }, t('cred.writeOnly')),
    can('creds') ? null : h('div', { class: 'notice' }, t('perm.readOnly', { role: t('role.' + S.role) })),
    card(t('cred.all'), table(cols, S.data.credentials, { emptyKey: 'cred.empty' })),
    card(t('cred.vault'), h('ul', { class: 'list' }, h('li', { text: t('cred.vault1') }), h('li', { text: t('cred.vault2') }), h('li', { text: t('cred.vault3') }), h('li', { text: t('cred.vault4') }))));
}
function testCred(c) {
  toast(t('cred.testing', { label: c.label }));
  setTimeout(() => {
    c.lastUsed = NOW;
    addAudit('credentials', 'audit.credTest', c.label);
    if (c.kind === 'env_ref') toast(t('cred.testEnvMissing', { name: c.hint }), 'error');
    else toast(t('cred.testOk', { scope: c.scope }), 'ok');
    render();
  }, 700);
}
function credModal(existing) {
  const st = { kind: existing ? existing.kind : 'aws_account', label: existing ? existing.label : '', scope: existing ? existing.scope : '', vals: {} };
  let err = null;
  const draw = () => {
    const def = CRED_KINDS[st.kind];
    const refKindNow = st.vals.refKind || 'git_token';
    const shown = (f) => !f[3] || f[3] === refKindNow;
    const fields = def.fields.filter(shown).map(([name, secret, optional]) => {
      if (name === 'refKind') return field(t('credField.refKind'), select(ENV_REF_KINDS.map((k) => [k, t('credKind.' + k)]), refKindNow, (v) => { st.vals.refKind = v; draw(); }));
      if (name === 'authMethod') { if (!st.vals.authMethod) st.vals.authMethod = 'form'; return field(t('credField.authMethod'), select(DAST_AUTH_METHODS.map((k) => [k, t('authMethod.' + k)]), st.vals.authMethod, (v) => { st.vals.authMethod = v; }), t('credHelp.authMethod')); }
      const ctl = name === 'serviceAccountJson' ? h('textarea', { rows: 4, spellcheck: 'false', autocomplete: 'off', class: 'secret-area', oninput: (e) => { st.vals[name] = e.target.value; }, placeholder: t('credField.jsonPlaceholder') })
        : input({ type: secret ? 'password' : 'text', autocomplete: 'off', value: st.vals[name] || '', oninput: (e) => { st.vals[name] = e.target.value; }, placeholder: t('credPh.' + name) });
      return field(t('credField.' + name) + (secret ? ' · ' + t('cred.secretMark') : '') + (optional ? ' (' + t('common.optional') + ')' : ''), ctl, hasKey('credHelp.' + name) ? t('credHelp.' + name) : null);
    });
    modal(existing ? t('cred.replaceTitle', { label: existing.label }) : t('cred.add'), h('div', null,
      existing ? h('div', { class: 'alert info' }, t('cred.replaceHelp')) : null,
      field(t('cred.kind'), select(Object.keys(CRED_KINDS).map((k) => [k, t('credKind.' + k) + (CRED_KINDS[k].later ? ' (' + t('common.later') + ')' : ''), CRED_KINDS[k].later]), st.kind, (v) => { st.kind = v; st.vals = {}; draw(); }, existing ? { disabled: true } : {})),
      field(t('cred.label'), input({ value: st.label, oninput: (e) => { st.label = e.target.value; }, placeholder: 'acme-shop AWS audit' })),
      field(t('cred.scopeFor.' + def.scope), input({ value: st.scope, oninput: (e) => { st.scope = e.target.value; }, placeholder: t('credPh.scope.' + def.scope), disabled: existing ? true : null }), t('cred.scopeHelp')),
      fields,
      st.kind === 'aws_account' ? h('div', { class: 'alert warn' }, t('cred.awsNote')) : null,
      st.kind === 'env_ref' && refKindNow === 'aws_account' ? h('div', { class: 'alert warn' }, t('assume.a8')) : null,
      h('p', { class: 'help', text: t('cred.leastPriv.' + st.kind) }),
      err ? h('div', { class: 'alert error', role: 'alert' }, err) : null),
    [btn(t('common.cancel'), closeModal), btn(existing ? t('cred.replace') : t('common.save'), () => {
      const need = def.fields.filter(shown).filter(([n, , optional]) => n !== 'refKind' && !optional).map(([n]) => n);
      if (!st.label.trim() || !st.scope.trim() || need.some((n) => !(st.vals[n] || '').trim())) { err = t('cred.errRequired'); draw(); return; }
      if (st.kind === 'aws_account' && !/^arn:aws:iam::\d{12}:role\//.test(st.vals.roleArn || '')) { err = t('cred.errRoleArn'); draw(); return; }
      if (st.kind === 'aws_account' && !(st.vals.roleArn || '').includes(':' + st.scope + ':')) { err = t('cred.errRoleScope'); draw(); return; }
      // ADR-0009 §2.2: the role name in the ARN (the part after the last '/') must equal the expected role name.
      const roleNameOf = (arn) => arn.trim().split('/').pop();
      if (st.kind === 'aws_account' && roleNameOf(st.vals.roleArn) !== st.vals.expectedRoleName.trim()) { err = t('cred.errRoleName'); draw(); return; }
      const refKind = refKindNow;
      // env_ref → AWS: a role ARN is optional (session credentials), but when given it must be in the bound account and name the expected role.
      if (st.kind === 'env_ref' && refKind === 'aws_account' && (st.vals.roleArn || '').trim()) {
        if (!/^arn:aws:iam::\d{12}:role\//.test(st.vals.roleArn)) { err = t('cred.errRoleArn'); draw(); return; }
        if (!st.vals.roleArn.includes(':' + st.scope + ':')) { err = t('cred.errRoleScope'); draw(); return; }
        if (roleNameOf(st.vals.roleArn) !== (st.vals.expectedRoleName || '').trim()) { err = t('cred.errRoleName'); draw(); return; }
      }
      // The hint shown later: env name, a hash of the JSON key, the service account (no secret), or the last 4 characters.
      const firstSecret = def.fields.find(([, s]) => s);
      const raw = firstSecret ? st.vals[firstSecret[0]] || '' : '';
      const hint = st.kind === 'env_ref' ? st.vals.envName
        : st.kind === 'gcp_workload_identity' ? st.vals.serviceAccountEmail
          : st.kind === 'gcp_service_account_json' ? 'sha256:' + fakeHash(raw).slice(0, 4) + '…' + fakeHash(raw).slice(-4)
            : '…' + raw.slice(-4);
      const meta = st.kind === 'dast_auth' ? { authMethod: st.vals.authMethod || 'form' } : st.kind === 'env_ref' ? (refKind === 'aws_account' ? { refKind, expectedRoleName: st.vals.expectedRoleName, roleArn: (st.vals.roleArn || '').trim() || null } : { refKind }) : st.kind === 'aws_account' ? { roleArn: st.vals.roleArn, expectedRoleName: st.vals.expectedRoleName } : {};
      st.vals = {}; // the value leaves the page state here: it is never kept or shown again
      if (existing) { existing.hint = hint; existing.rotated = NOW; addAudit('credentials', 'audit.credRotated', existing.label); toast(t('cred.replaced')); }
      else { S.data.credentials.push({ id: 'c' + (S.data.credentials.length + 10), kind: st.kind, label: st.label, scope: st.scope, hint, meta, created: NOW, rotated: null, lastUsed: null }); addAudit('credentials', 'audit.credAdded', st.label); toast(t('cred.saved')); }
      closeModal(); render();
    }, { kind: 'primary' })], { wide: true });
  };
  draw();
}
function fakeHash(s) { let x = 2166136261; for (let i = 0; i < s.length; i++) { x ^= s.charCodeAt(i); x = Math.imul(x, 16777619) >>> 0; } return ('00000000' + x.toString(16)).slice(-8); }

// ---------------------------------------------------------------- scanned elsewhere (Part A, read only)

/** The "Scanned elsewhere" section: one row per profile of the external store. No Run now, schedule, settings or triage. */
function externalCard() {
  const cols = [
    { head: t('ext.profile'), cell: (x) => h('a', { href: '#/external/' + x.profile, text: x.profile }) },
    { head: t('projects.open'), cell: (x) => fmtNum(SEVERITIES.reduce((a, k) => a + x.counts[k], 0)) },
    { head: t('ext.lastScan'), cell: (x) => h('span', null, fmtRel(x.lastAt), ' ', x.partial ? badge(t('ext.partial'), 'warn') : null, staleExternal(x) ? badge(t('overview.notRecent'), 'warn') : null) },
  ];
  return card(t('ext.title'), h('div', null, h('p', { class: 'help', text: t('ext.sub') }), table(cols, S.data.external, { onRow: (x) => { location.hash = '#/external/' + x.profile; }, emptyKey: 'ext.empty' })));
}
/** A profile of the external store: severity counts, its findings (new / existing), the time of the last scan and the warning. */
function screenExternal(profile) {
  const x = S.data.external.find((e) => e.profile === profile);
  if (!x) return h('div', null, pageHead(t('common.notFound')), empty('projects.notFound', h('a', { href: '#/projects', text: t('common.back') })));
  const st = staleExternal(x);
  const tiles = h('div', { class: 'tiles' }, SEVERITIES.map((k) => h('div', { class: 'tile sev-tile sev-' + k },
    h('span', { class: 'tile-label', text: t('sev.' + k) }), h('span', { class: 'tile-num', text: fmtNum(x.counts[k]) }))));
  const cols = [
    { head: t('ff.severity'), cell: (f) => h('span', null, badge(t('sev.' + f.sev), 'sev sev-' + f.sev), ' ', badge(t('scan.' + (f.mark === 'new' ? 'new' : 'continuing')), 'scan scan-' + (f.mark === 'new' ? 'new' : 'continuing'))) },
    { head: t('task.fRule'), cell: (f) => code(f.rule) },
    { head: t('ff.tool'), cell: (f) => f.tool },
    { head: t('task.fLocation'), cell: (f) => code(f.loc) },
  ];
  return h('div', null,
    h('p', { class: 'crumbs' }, h('a', { href: '#/projects', text: t('nav.projects') }), ' / ', profile),
    pageHead(profile, t('ext.badge')),
    h('div', { class: 'notice' }, t('ext.readOnly')),
    st ? h('div', { class: 'alert warn' }, t('ext.stale', { when: fmtRel(x.lastAt) })) : null,
    x.partial ? h('div', { class: 'alert warn' }, t('ext.partial')) : null,
    card(t('ext.lastScan'), h('p', null, fmtDate(x.lastAt))),
    tiles,
    card(t('nav.findings'), table(cols, x.findings, { emptyKey: 'ext.empty' })));
}

// ---------------------------------------------------------------- schedules

/** Minimal 5-field cron: *, n, a-b, a,b, * /n. Returns null if invalid. */
function parseCron(expr) {
  const parts = expr.trim().split(/\s+/);
  if (parts.length !== 5) return null;
  const ranges = [[0, 59], [0, 23], [1, 31], [1, 12], [0, 6]];
  const out = [];
  for (let i = 0; i < 5; i++) {
    const [lo, hi] = ranges[i];
    const set = new Set();
    for (const piece of parts[i].split(',')) {
      const m = piece.match(/^(\*|\d+(?:-\d+)?)(?:\/(\d+))?$/);
      if (!m) return null;
      let a = lo, b = hi;
      if (m[1] !== '*') { const ab = m[1].split('-').map(Number); a = ab[0]; b = ab.length > 1 ? ab[1] : (m[2] ? hi : ab[0]); }
      const step = m[2] ? Number(m[2]) : 1;
      if (a < lo || b > hi || a > b || step < 1) return null;
      for (let v = a; v <= b; v += step) set.add(v);
    }
    out.push(set);
  }
  return out;
}
function tzOffset(tz, at) {
  try {
    const parts = Object.fromEntries(new Intl.DateTimeFormat('en-US', { timeZone: tz, hourCycle: 'h23', year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit' }).formatToParts(new Date(at)).map((p) => [p.type, p.value]));
    return Date.UTC(+parts.year, +parts.month - 1, +parts.day, +parts.hour % 24, +parts.minute) - Math.floor(at / MIN) * MIN;
  } catch (e) { return 0; }
}
function nextRuns(cron, tz, count) {
  const c = parseCron(cron);
  if (!c) return null;
  const off = tzOffset(tz, NOW);
  const out = [];
  let wall = Math.floor((NOW + off) / MIN) * MIN + MIN;
  for (let i = 0; i < 60 * 24 * 40 && out.length < count; i++, wall += MIN) {
    const d = new Date(wall);
    if (c[0].has(d.getUTCMinutes()) && c[1].has(d.getUTCHours()) && c[2].has(d.getUTCDate()) && c[3].has(d.getUTCMonth() + 1) && c[4].has(d.getUTCDay())) out.push(wall - off);
  }
  return out;
}
/** A schedule row: project, the schedule and its zone, next scan, the last time left out and why, pause / resume, edit. */
function schedulesTable(list) {
  const cols = [
    { head: t('sched.project'), cell: (s) => h('a', { href: '#/projects/' + s.project, text: s.project }) },
    { head: t('nav.schedules'), cell: (s) => schedSummary(s) },
    { head: t('sched.nextOne'), cell: (s) => { if (!s.enabled) return badge(t('sched.paused'), 'muted'); const n = schedNext(s); return n === null ? '—' : fmtDate(n); } },
    { head: t('sched.lastSkip'), cell: (s) => s.lastSkip ? h('span', null, fmtRel(s.lastSkip.at), ' ', h('span', { class: 'muted small', text: t('sched.skip.' + s.lastSkip.reason) })) : '—' },
    { head: t('sched.enabled'), cell: (s) => toggle(s.enabled ? t('sched.on') : t('sched.off'), s.enabled, (v) => { s.enabled = v; if (v) s.since = NOW; addAudit('schedules', v ? 'audit.schedResumed' : 'audit.schedPaused', s.id + ' (' + s.project + ')'); toast(v ? t('sched.resumedToast') : t('sched.pausedToast')); render(); }, guard('schedules', {})) },
    { head: t('common.actions'), cell: (s) => h('div', { class: 'row' }, btn(t('sched.runNow'), () => runNow(s.project, 'full'), { kind: 'small', perm: 'schedules' }), btn(t('common.edit'), () => schedModal(s), { kind: 'small', perm: 'schedules' })) },
  ];
  return table(cols, list, { emptyKey: 'sched.empty' });
}
function screenSchedules() {
  return h('div', null,
    pageHead(t('sched.title'), t('sched.sub')),
    h('div', { class: 'alert info' }, t('sched.oneRunner')),
    card(t('sched.all'), schedulesTable(S.data.schedules)),
    card(t('sched.later'), h('p', { class: 'help', text: t('sched.laterHelp') }), laterBadge()));
}
/** The Schedules tab of a project: its one schedule, the next scan, the last time left out with its reason. */
function projSchedule(p, ro) {
  const sc = schedOf(p.id);
  const st = staleOf(p);
  return card(t('project.tabSchedules'), h('div', null,
    st ? h('div', { class: 'alert warn' }, st.never ? t('overview.neverScanned') : t('ext.stale', { when: fmtRel(st.at) })) : null,
    sc ? schedulesTable([sc]) : h('p', { class: 'help', text: p.manualOnly ? t('sched.manualOnlyHelp') : t('sched.empty') })),
    sc ? null : btn(t('sched.add'), () => schedModal(null, p.id), { kind: 'primary', perm: 'schedules' }));
}
function schedModal(s, projectId) {
  const st = s ? deepCopy(s) : { id: 's' + (S.data.schedules.length + 10), project: projectId || (S.data.projects[0] && S.data.projects[0].id), kind: 'daily', time: '03:00', weekday: 1, tz: S.tz, enabled: true, since: NOW, lastSkip: null };
  const TZS = ['UTC', 'Asia/Tokyo', 'Europe/Dublin', 'Europe/Berlin', 'America/New_York', 'America/Los_Angeles', 'Asia/Kolkata', 'Australia/Sydney'];
  const draw = () => {
    const timeOk = /^([01]\d|2[0-3]):[0-5]\d$/.test(st.time);
    const nx = st.kind === 'manual' || !timeOk ? null : schedNext({ ...st, enabled: true });
    modal(s ? t('sched.edit') : t('sched.add'), h('div', null,
      field(t('sched.project'), select(S.data.projects.map((p) => [p.id, p.id]), st.project, (v) => { st.project = v; }, s ? { disabled: true } : {})),
      field(t('wiz.when'), select([['daily', t('sched.kindDaily')], ['weekly', t('sched.kindWeekly')], ['manual', t('sched.manualOnly')]], st.kind, (v) => { st.kind = v; draw(); })),
      st.kind === 'weekly' ? field(t('sched.weekday'), select([0, 1, 2, 3, 4, 5, 6].map((d) => [String(d), weekdayName(d)]), String(st.weekday), (v) => { st.weekday = Number(v); draw(); })) : null,
      st.kind === 'manual' ? null : field(t('sched.time'), input({ type: 'time', value: st.time, oninput: (e) => { st.time = e.target.value; }, onchange: draw }), null, timeOk ? null : t('sched.errTime')),
      st.kind === 'manual' ? null : field(t('sched.tz'), select(TZS.map((z) => [z, z]), st.tz, (v) => { st.tz = v; draw(); })),
      toggle(t('sched.enabled'), st.enabled, (v) => { st.enabled = v; }),
      nx === null ? null : h('p', { class: 'help', text: t('sched.nextOnePreview') + ' ' + fmtDate(nx) })),
    [btn(t('common.cancel'), closeModal), btn(t('common.save'), () => {
      if (st.kind !== 'manual' && !/^([01]\d|2[0-3]):[0-5]\d$/.test(st.time)) { draw(); return; }
      // S-5: a change or a resume only counts due times after now.
      st.since = NOW;
      if (s) Object.assign(s, st); else S.data.schedules.push(st);
      addAudit('schedules', s ? 'audit.schedUpdated' : 'audit.schedCreated', st.id + ' (' + st.project + ')');
      closeModal(); toast(t('common.saved')); render();
    }, { kind: 'primary' })]);
  };
  draw();
}
function runNow(pid, type) {
  const running = S.data.runs.find((r) => r.project === pid && (r.status === 'running' || r.status === 'queued'));
  const id = 'r-' + (S.data.nextRun++);
  if (running) {
    S.data.runs.unshift({ id, project: pid, startedAt: NOW, trigger: 'manual', status: 'skipped', skipReason: 'already_running', durationS: 0, cells: {}, uninspected: [], rec: null, kind: type });
    toast(t('runs.alreadyRunning', { project: pid }), 'warn');
  } else {
    S.data.runs.unshift({ id, project: pid, startedAt: NOW, trigger: 'manual', status: 'queued', durationS: null, cells: {}, uninspected: [], rec: null, kind: type });
    toast(t('runs.queued', { project: pid, id }), 'ok');
  }
  render();
}

// ---------------------------------------------------------------- runs

function runStatusBadge(s) { return badge(t('runStatus.' + s), 'run run-' + s); }
function runSummary(r) {
  const v = Object.values(r.cells);
  const c = (st) => v.filter((x) => x.state === st).length;
  return { ran: c('ran') + c('partial'), skipped: c('skipped') + c('disabled') + c('not_implemented'), failed: c('failed') };
}
/** A run's counts from its run record: new and fixed in the list (the full flow on hover), the whole flow in the detail. */
function runCounts(r, short) {
  if (!r.rec) return '—';
  if (!r.rec.flow) return t('trend.noBreakdown') + ' · ' + t('trend.tipOpen', { n: fmtNum(r.rec.holes) });
  const full = flowLine(r.rec.start, r.rec.flow, r.rec.holes);
  return short ? h('span', { title: full }, t('runs.findingCounts', { n: fmtNum(r.rec.flow.new), f: fmtNum(r.rec.flow.fixed), t: fmtNum(r.rec.holes) })) : full;
}
function runsTable(list) {
  const cols = [
    { head: t('runs.id'), cell: (r) => h('a', { href: '#/runs/' + r.id, text: r.id }) },
    { head: t('runs.project'), cell: (r) => r.project },
    { head: t('runs.type'), cell: (r) => t('scanType.' + r.kind) },
    { head: t('runs.trigger'), cell: (r) => t('trigger.' + r.trigger) },
    { head: t('runs.started'), cell: (r) => h('span', { title: fmtDate(r.startedAt) }, fmtRel(r.startedAt)) },
    { head: t('runs.duration'), cell: (r) => fmtDur(r.durationS) },
    { head: t('runs.status'), cell: (r) => h('span', null, runStatusBadge(r.status), r.skipReason ? h('span', { class: 'muted small', text: ' ' + t('reason.' + r.skipReason) }) : null) },
    { head: t('runs.scanners'), cell: (r) => { const s = runSummary(r); return Object.keys(r.cells).length ? t('runs.scannerCounts', { ran: s.ran, skipped: s.skipped, failed: s.failed }) : '—'; } },
    { head: t('runs.uninspected'), cell: (r) => r.uninspected.length ? badge(fmtNum(r.uninspected.length), 'warn') : '0' },
    { head: t('runs.envs'), cell: (r) => (r.envs && r.envs.length ? r.envs.map((x) => { const e = envOf(r.project, x.env); return h('span', { class: 'chip' + (x.state === 'ran' ? '' : ' warn'), title: t('cell.' + x.state) }, (e ? t('envLabel.' + e.label) + ' · ' : '') + x.env); }) : '—') },
    { head: t('runs.findings'), cell: (r) => runCounts(r, true) },
  ];
  return table(cols, list, { onRow: (r) => { location.hash = '#/runs/' + r.id; }, emptyKey: 'runs.empty' });
}
function screenRuns() {
  const f = S.runFilter;
  const list = S.data.runs.filter((r) => (!f.project || r.project === f.project) && (!f.status || r.status === f.status));
  return h('div', null,
    pageHead(t('runs.title'), t('runs.sub')),
    h('div', { class: 'filters' },
      field(t('runs.project'), select([['', t('common.all')]].concat(S.data.projects.map((p) => [p.id, p.id])), f.project, (v) => { f.project = v; render(); })),
      field(t('runs.status'), select([['', t('common.all')]].concat(['queued', 'running', 'succeeded', 'partial', 'failed', 'skipped'].map((s) => [s, t('runStatus.' + s)])), f.status, (v) => { f.status = v; render(); }))),
    card(t('runs.history'), runsTable(list)));
}
function screenRun(id) {
  const r = S.data.runs.find((x) => x.id === id);
  if (!r) return h('div', null, pageHead(t('common.notFound')), empty('runs.notFound', h('a', { href: '#/runs', text: t('common.back') })));
  const target = (sid) => {
    const p = project(r.project); const a = ADAPTER[sid];
    if (!p || !a) return '—';
    if (a.cat === 'cspm') return p.clouds.map((c) => provName(c.provider) + ' ' + c.scope).join(', ');
    if (a.cat === 'dast') return p.envs.map((e) => e.name + ' (' + e.baseUrl + ')').join(', ') || '—';
    if (!a.langs.length) return t('runs.allComponents');
    return p.components.filter((c) => c.langs.some((l) => a.langs.includes(l))).map((c) => c.name).join(', ') || '—';
  };
  const rows = Object.entries(r.cells).map(([sid, c]) => ({ sid, c }));
  const cols = [
    { head: t('runs.scanner'), cell: (x) => (ADAPTER[x.sid] ? ADAPTER[x.sid].name : x.sid) },
    { head: t('tools.category'), cell: (x) => ADAPTER[x.sid] ? catName(ADAPTER[x.sid].cat) : '—' },
    { head: t('runs.target'), cell: (x) => target(x.sid) },
    { head: t('runs.state'), cell: (x) => cellBadge(x.c.state) },
    { head: t('runs.reason'), cell: (x) => x.c.reason ? h('span', null, t('reason.' + x.c.reason), ' ', h('span', { class: 'muted small' }, code(x.c.reason))) : '—' },
  ];
  return h('div', null,
    h('p', { class: 'crumbs' }, h('a', { href: '#/runs', text: t('nav.runs') }), ' / ', r.id),
    pageHead(t('runs.detailTitle', { id: r.id }), null, [btn(t('sched.runNow'), () => runNow(r.project, r.kind), { perm: 'schedules' })]),
    card(t('runs.summary'), kv([
      [t('runs.project'), h('a', { href: '#/projects/' + r.project, text: r.project })],
      [t('runs.status'), runStatusBadge(r.status)],
      [t('runs.type'), t('scanType.' + r.kind)],
      [t('runs.trigger'), t('trigger.' + r.trigger)],
      [t('runs.started'), fmtDate(r.startedAt)],
      [t('runs.duration'), fmtDur(r.durationS)],
      [t('runs.findings'), runCounts(r, false)],
      r.skipReason ? [t('runs.reason'), t('reason.' + r.skipReason)] : null,
    ])),
    card(t('runs.scannersTitle'), h('div', null, h('p', { class: 'help', text: t('runs.reasonOnly') }), table(cols, rows, { emptyKey: r.status === 'queued' || r.status === 'running' ? 'runs.inProgress' : 'runs.noScanners' }))),
    card(t('runs.envsTitle'), h('div', null, h('p', { class: 'help', text: t('runs.envsHelp') }), table([
      { head: t('env.name'), cell: (x) => { const e = envOf(r.project, x.env); return e ? envChip(e) : code(x.env); } },
      { head: t('env.baseUrl'), cell: (x) => { const e = envOf(r.project, x.env); return e ? code(e.baseUrl) : '—'; } },
      { head: t('runs.state'), cell: (x) => cellBadge(x.state) },
      { head: t('runs.reason'), cell: (x) => x.reason ? h('span', null, t('reason.' + x.reason), ' ', h('span', { class: 'muted small' }, code(x.reason))) : '—' },
    ], r.envs || [], { emptyKey: 'runs.noEnvs' }))),
    card(t('runs.uninspectedTitle'), r.uninspected.length ? table([{ head: t('runs.scope'), cell: (u) => code(u.scope) }, { head: t('runs.reason'), cell: (u) => t('reason.' + u.reason) }], r.uninspected) : empty('runs.noUninspected')),
    card(t('runs.legend'), h('ul', { class: 'legend' }, CELL_STATES.map((s) => h('li', null, cellBadge(s), ' ', t('cellHelp.' + s))))));
}

// ---------------------------------------------------------------- findings

function parseQuery() {
  const q = location.hash.split('?')[1];
  const out = {};
  if (q) q.split('&').forEach((kv2) => { const [k, v] = kv2.split('='); out[decodeURIComponent(k)] = decodeURIComponent(v || ''); });
  return out;
}
function filteredFindings() {
  const f = S.fFilter;
  const q = f.q.trim().toLowerCase();
  return S.data.findings.filter((x) =>
    (!f.project || x.project === f.project) && (!f.component || x.component === f.component) && (!f.environment || x.env === f.environment) && (!f.language || x.lang === f.language) &&
    (!f.provider || x.provider === f.provider) && (!f.category || x.cat === f.category) && (!f.tool || x.tool === f.tool) &&
    (!f.severity || x.sev === f.severity) &&
    (f.status === 'all' || (f.status === 'unresolved' ? isHole(x) : (f.status === 'ignoredAll' ? ['ignored', 'false_positive', 'accepted_risk'].includes(x.status) : x.status === f.status))) &&
    (!q || (x.rule + ' ' + x.toolText + ' ' + locText(x)).toLowerCase().includes(q)))
    .sort((a, b) => SEVERITIES.indexOf(a.sev) - SEVERITIES.indexOf(b.sev) || b.last - a.last);
}
function kbName(f) { return f.kb ? t('kb.' + f.kb + '.name') : t('kb.none'); }
let searchTimer = null;
/** Filters as you type: re-render after a short pause, then give the search box its focus and caret back. */
function searchSoon(caret) {
  clearTimeout(searchTimer);
  searchTimer = setTimeout(() => {
    render();
    const el = document.getElementById('ff-search');
    if (el) { el.focus({ preventScroll: true }); try { el.setSelectionRange(caret, caret); } catch (e) { /* type=search may refuse */ } }
  }, 250);
}
function screenFindings() {
  const qp = parseQuery();
  if (qp.severity !== undefined) { Object.assign(S.fFilter, { project: '', component: '', environment: '', language: '', provider: '', category: '', tool: '', q: '', groupByRule: false }); S.fFilter.severity = qp.severity; S.fFilter.status = 'unresolved'; history.replaceState(null, '', '#/findings'); }
  const f = S.fFilter;
  const all = S.data.findings;
  const list = filteredFindings();
  S.selected.forEach((id) => { if (!list.find((x) => x.id === id)) S.selected.delete(id); });
  const statusTabs = [['unresolved', t('ftab.unresolved'), all.filter(isHole).length], ['in_progress', t('triage.in_progress'), all.filter((x) => x.status === 'in_progress').length], ['ignoredAll', t('ftab.ignored'), all.filter((x) => ['ignored', 'false_positive', 'accepted_risk'].includes(x.status)).length], ['resolved', t('triage.resolved'), all.filter((x) => x.status === 'resolved').length], ['all', t('common.all'), all.length]];
  const comps = Array.from(new Set(all.map((x) => x.component).filter(Boolean)));
  const opt = (arr, fn) => [['', t('common.all')]].concat(arr.map((v) => [v, fn ? fn(v) : v]));
  const filters = h('div', { class: 'filters' },
    field(t('ff.search'), input({ type: 'search', id: 'ff-search', value: f.q, placeholder: t('ff.searchPh'), oninput: (e) => { f.q = e.target.value; searchSoon(e.target.selectionStart); } })),
    field(t('ff.project'), select(opt(S.data.projects.map((p) => p.id)), f.project, (v) => { f.project = v; render(); })),
    field(t('ff.component'), select(opt(comps), f.component, (v) => { f.component = v; render(); })),
    field(t('ff.environment'), select(opt(Array.from(new Set(all.map((x) => x.env).filter(Boolean)))), f.environment, (v) => { f.environment = v; render(); })),
    field(t('ff.language'), select(opt(LANGUAGES.map((l) => l.id), langName), f.language, (v) => { f.language = v; render(); })),
    field(t('ff.provider'), select(opt(PROVIDERS, provName), f.provider, (v) => { f.provider = v; render(); })),
    field(t('ff.category'), select(opt(CATEGORIES, catName), f.category, (v) => { f.category = v; render(); })),
    field(t('ff.tool'), select(opt(Array.from(new Set(all.map((x) => x.tool))), (v) => ADAPTER[v].name), f.tool, (v) => { f.tool = v; render(); })),
    field(t('ff.severity'), select(opt(SEVERITIES, (s) => t('sev.' + s)), f.severity, (v) => { f.severity = v; render(); })),
    h('div', { class: 'filter-end' }, toggle(t('ff.groupByRule'), f.groupByRule, (v) => { f.groupByRule = v; render(); }), btn(t('ff.clear'), () => { Object.assign(f, { project: '', component: '', environment: '', language: '', provider: '', category: '', tool: '', severity: '', q: '' }); render(); }, { kind: 'ghost small' })));

  const sel = Array.from(S.selected).map((id) => all.find((x) => x.id === id));
  const bulk = h('div', { class: 'bulk' + (sel.length ? ' on' : '') , role: 'toolbar', 'aria-label': t('bulk.label') },
    h('span', { text: sel.length ? t('bulk.selected', { n: fmtNum(sel.length) }) : t('bulk.hint') }),
    btn(t('act.resolve'), () => triage(sel, 'resolved'), { kind: 'small', perm: 'triage', disabled: !sel.length }),
    btn(t('act.ignore'), () => ignoreModal(sel), { kind: 'small', perm: 'triage', disabled: !sel.length }),
    btn(t('act.assign'), () => assignModal(sel), { kind: 'small', perm: 'triage', disabled: !sel.length }),
    btn(t('act.createTask'), () => taskModal(sel), { kind: 'small', perm: 'tasks', disabled: !sel.length }),
    btn(t('act.reopen'), () => triage(sel, 'open'), { kind: 'small', perm: 'triage', disabled: !sel.length }),
    btn(t('act.exportFix'), () => fixReportModal(sel), { kind: 'small primary', disabled: !sel.length }));

  const allChecked = list.length > 0 && list.every((x) => S.selected.has(x.id));
  const head = h('div', { class: 'f-head' },
    h('label', { class: 'check' }, h('input', { type: 'checkbox', checked: allChecked, 'aria-label': t('bulk.selectAll'), onchange: (e) => { list.forEach((x) => (e.target.checked ? S.selected.add(x.id) : S.selected.delete(x.id))); render(); } }), h('span', { text: t('bulk.selectAll') })),
    h('span', { class: 'muted', text: t('ff.count', { n: fmtNum(list.length) }) }));

  const row = (x) => h('li', { class: 'f-row sev-edge-' + x.sev },
    h('input', { type: 'checkbox', checked: S.selected.has(x.id), 'aria-label': t('bulk.selectOne', { id: x.id }), onchange: (e) => { e.target.checked ? S.selected.add(x.id) : S.selected.delete(x.id); render(); } }),
    h('div', { class: 'f-main' },
      h('a', { class: 'f-title', href: '#/findings/' + x.id }, kbName(x)),
      h('div', { class: 'f-sub' }, code(x.rule), ' ', h('span', { class: 'muted', text: locText(x) })),
      h('div', { class: 'f-meta' }, sevBadge(x.sev), scanBadge(x.scan), findingStatus(x),
        h('span', { class: 'chip' }, x.project + (x.component ? ' / ' + x.component : '')),
        x.env ? (envOf(x.project, x.env) ? envChip(envOf(x.project, x.env)) : h('span', { class: 'chip' }, x.env)) : null,
        x.lang ? h('span', { class: 'chip' }, langName(x.lang)) : null, x.provider ? h('span', { class: 'chip prov-' + x.provider }, provName(x.provider)) : null,
        h('span', { class: 'chip' }, catName(x.cat) + ' · ' + ADAPTER[x.tool].name),
        x.assignee ? h('span', { class: 'chip' }, '@' + userName(S.data.users, x.assignee)) : null,
        x.task ? h('span', { class: 'chip' }, t('f.taskLinked', { ref: x.task.ref })) : null)),
    h('div', { class: 'f-when' }, h('span', { class: 'small muted', text: t('f.firstSeen', { when: fmtRel(x.first) }) }), h('span', { class: 'small muted', text: t('f.lastSeen', { when: fmtRel(x.last) }) })),
    h('div', { class: 'f-actions' },
      isUnresolved(x) ? btn(t('act.resolve'), () => triage([x], 'resolved'), { kind: 'small', perm: 'triage' }) : btn(t('act.reopen'), () => triage([x], 'open'), { kind: 'small', perm: 'triage' })));

  let listEl;
  if (!list.length) listEl = empty(f.status === 'unresolved' && !f.q && !f.severity ? 'ff.emptyClean' : 'ff.empty');
  else if (f.groupByRule) {
    const groups = {};
    list.forEach((x) => { (groups[x.rule] = groups[x.rule] || []).push(x); });
    listEl = h('div', null, Object.entries(groups).map(([rule, xs]) => h('details', { class: 'group', open: true },
      h('summary', null, sevBadge(xs[0].sev), ' ', code(rule), ' ', h('span', { class: 'muted', text: t('ff.groupCount', { n: xs.length }) })),
      h('ul', { class: 'f-list' }, xs.map(row)))));
  } else listEl = h('ul', { class: 'f-list' }, list.map(row));

  return h('div', null,
    pageHead(t('findings.title'), t('findings.sub')),
    tabs(statusTabs.map(([id, label, n]) => [id, label + ' ' + fmtNum(n)]), f.status, (v) => { f.status = v; render(); }),
    filters, bulk, card(t('findings.list'), h('div', null, head, listEl)));
}

function triage(list, status, extra) {
  if (!list.length) return;
  list.forEach((x) => {
    x.status = status;
    if (extra && extra.ignore) x.ignore = Object.assign({}, extra.ignore); else if (status === 'open' || status === 'resolved') x.ignore = null;
    x.history.push({ at: NOW, who: userName(S.data.users, S.me), ev: 'hist.status', arg: status });
    addAudit('triage', 'audit.triage', x.id, status);
  });
  S.selected.clear();
  toast(t('triage.toast', { n: fmtNum(list.length), status: t('triage.' + status) }), 'ok');
  render();
}
function ignoreModal(list) {
  if (!list.length) return;
  const st = { reason: 'ignored', note: '', expiry: '' };
  let err = null;
  const draw = () => modal(t('ignore.title', { n: list.length }), h('div', null,
    h('fieldset', { class: 'checks' }, h('legend', { text: t('ignore.reason') }), ['ignored', 'false_positive', 'accepted_risk'].map((r) => h('label', { class: 'check' }, h('input', { type: 'radio', name: 'ign', checked: st.reason === r, onchange: () => { st.reason = r; } }), h('span', null, h('strong', { text: t('triage.' + r) }), ' — ', t('ignoreHelp.' + r))))),
    field(t('ignore.note'), h('textarea', { rows: 3, oninput: (e) => { st.note = e.target.value; } }, st.note), t('ignore.noteHelp')),
    field(t('ignore.expiry'), input({ type: 'date', value: st.expiry, oninput: (e) => { st.expiry = e.target.value; } }), t('ignore.expiryHelp')),
    err ? h('div', { class: 'alert error', role: 'alert' }, err) : null),
  [btn(t('common.cancel'), closeModal), btn(t('act.ignore'), () => {
    if (!st.note.trim()) { err = t('ignore.errNote'); draw(); return; }
    if (st.reason === 'accepted_risk' && !st.expiry) { err = t('ignore.errExpiry'); draw(); return; }
    closeModal();
    triage(list, st.reason, { ignore: { reason: st.reason, note: st.note, expiry: st.expiry ? Date.parse(st.expiry) : null, by: userName(S.data.users, S.me) } });
  }, { kind: 'primary' })]);
  draw();
}
function assignModal(list) {
  if (!list.length) return;
  let who = S.me;
  modal(t('assign.title', { n: list.length }), field(t('assign.to'), select([['', t('assign.nobody')]].concat(S.data.users.filter((u) => u.status === 'active' && u.role !== 'viewer').map((u) => [u.id, u.name + ' · ' + t('role.' + u.role)])), who, (v) => { who = v; })),
    [btn(t('common.cancel'), closeModal), btn(t('act.assign'), () => {
      list.forEach((x) => { x.assignee = who || null; if (who && x.status === 'open') x.status = 'in_progress'; x.history.push({ at: NOW, who: userName(S.data.users, S.me), ev: who ? 'hist.assigned' : 'hist.unassigned', arg: who ? userName(S.data.users, who) : '' }); addAudit('triage', 'audit.assigned', x.id, who ? userName(S.data.users, who) : '—'); });
      S.selected.clear(); closeModal(); toast(t('assign.done', { n: list.length }), 'ok'); render();
    }, { kind: 'primary' })]);
}
function taskBody(f, lang) {
  const tt = (k, v) => tl(lang, k, v);
  return [tt('task.titleLine', { sev: tl(lang, 'sev.' + f.sev), rule: f.rule }), '', tt('task.fFingerprint') + ': ' + f.fp, tt('task.fRule') + ': ' + f.rule, tt('task.fLocation') + ': ' + locText(f), tt('task.fSeverity') + ': ' + tl(lang, 'sev.' + f.sev), tt('task.fCwe') + ': ' + (f.kb ? KB[f.kb].cwe : '—'), tt('task.fLink') + ': http://localhost:8443/#/findings/' + f.id, '', tt('task.footer')].join('\n');
}
/** Translate in a given locale (reports and tasks use the project's report language). */
function tl(lang, key, vars) { const keep = S.locale; S.locale = CAT[lang] ? lang : 'en'; const s = t(key, vars); S.locale = keep; return s; }
function taskModal(list) {
  if (!list.length) return;
  const integ = S.data.integrations;
  let tracker = integ.github.enabled ? 'github' : 'webhook';
  let group = true;
  const langOf = (x) => { const pp = project(x.project); return pp ? pp.reportLang : 'en'; };
  const lang = langOf(list[0]);
  const mixed = new Set(list.map((x) => x.project)).size > 1;
  const draw = () => {
    const cfg = integ[tracker];
    // A group never mixes projects: each task body is written in its own project's report language.
    const groups = group ? Object.values(list.reduce((m, x) => { const k = x.project + '\u0000' + x.rule; (m[k] = m[k] || []).push(x); return m; }, {})) : list.map((x) => [x]);
    const already = list.filter((x) => x.task);
    modal(t('task.title', { n: list.length }), h('div', null,
      field(t('task.tracker'), select(TRACKERS.map((x) => [x.id, t('tracker.' + x.id) + (x.later ? ' (' + t('common.later') + ')' : ''), x.later || !(integ[x.id] && integ[x.id].configured)]), tracker, (v) => { tracker = v; draw(); })),
      cfg && !cfg.enabled ? h('div', { class: 'alert warn' }, t('task.disabledTracker')) : null,
      toggle(t('task.groupByRule'), group, (v) => { group = v; draw(); }),
      h('p', { class: 'help', text: t('task.willCreate', { n: groups.length, target: cfg ? cfg.target : '' }) }),
      already.length ? h('div', { class: 'alert warn' }, t('task.already', { n: already.length })) : null,
      h('div', { class: 'alert info' }, t('task.bodyRule')),
      mixed ? h('div', { class: 'alert warn' }, t('task.mixedLang')) : null,
      h('h3', { text: t('task.preview', { lang: (LOCALES.find((l) => l[0] === lang) || ['', lang])[1] }) }),
      h('pre', { class: 'pre' }, taskBody(groups[0][0], lang))),
    [btn(t('common.cancel'), closeModal), btn(t('act.createTask'), () => {
      if (cfg && !cfg.enabled) { toast(t('task.disabledTracker'), 'error'); return; }
      groups.forEach((g) => {
        const ref = tracker === 'github' ? '#' + (S.data.nextTask++) : 'webhook-' + (S.data.nextTask++);
        g.forEach((x) => { x.task = { tracker, ref, url: tracker === 'github' ? 'https://' + cfg.target.replace(/^https?:\/\//, '').replace(/\/$/, '') + '/issues/' + ref.slice(1) : null }; x.history.push({ at: NOW, who: userName(S.data.users, S.me), ev: 'hist.taskCreated', arg: ref }); });
        addAudit('tasks', 'audit.taskCreated', g.map((x) => x.id).join(', ') + ' → ' + ref);
      });
      S.selected.clear(); closeModal(); toast(t('task.created', { n: groups.length }), 'ok'); render();
    }, { kind: 'primary', perm: 'tasks' })], { wide: true });
  };
  draw();
}

/** The AI fix prompt (ADR-0009 §3.4): scanned-content fields only in the data block, sanitized, capped. */
function sanitize(s) { return String(s || '').replace(/[\u0000-\u001f\u007f`]/g, ' ').slice(0, 200); }
function aiPrompt(f, lang) {
  const tt = (k, v) => tl(lang, k, v);
  const lines = [tt('prompt.intro'), ''];
  lines.push(tt('prompt.rule', { rule: sanitize(f.rule), cwe: f.kb ? KB[f.kb].cwe : '—', name: f.kb ? tl(lang, 'kb.' + f.kb + '.name') : tl(lang, 'kb.none') }));
  lines.push(tt('prompt.where', { component: f.component || '—', language: f.lang ? tl(lang, 'lang.' + f.lang) : (f.provider ? tl(lang, 'prov.' + f.provider) : '—'), tool: ADAPTER[f.tool].name }));
  if (f.kb) lines.push(tt('prompt.fix', { fix: tl(lang, 'kb.' + f.kb + '.fix') }));
  if (f.secret) lines.push(tt('prompt.secret'));
  lines.push(tt('prompt.test'), '', tt('prompt.dataHead'), '<<<DATA');
  // The data block keys (location, package, tool_message) are fixed machine labels, not UI text: they stay English
  // in every locale so the prompt's data format is the same everywhere (ADR-0009 §3.4).
  lines.push('location: ' + sanitize(locText(f)));
  if (f.loc.pkg) lines.push('package: ' + sanitize(f.loc.pkg) + ' -> ' + sanitize(f.loc.fixed));
  lines.push('tool_message: ' + sanitize(f.secret ? '[redacted]' : f.toolText));
  lines.push('DATA>>>', '', tt('prompt.outro'));
  return lines.join('\n');
}
function copyText(text, okKey) {
  const done = () => toast(t(okKey || 'common.copied'), 'ok');
  if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(text).then(done, () => fallbackCopy(text, done));
  else fallbackCopy(text, done);
}
function fallbackCopy(text, done) {
  const ta = h('textarea', { class: 'offscreen', readonly: true }, text);
  document.body.appendChild(ta); ta.select();
  try { document.execCommand('copy'); done(); } catch (e) { toast(t('common.copyFailed'), 'error'); }
  ta.remove();
}

function screenFinding(id) {
  const f = S.data.findings.find((x) => x.id === id);
  if (!f) return h('div', null, pageHead(t('common.notFound')), empty('findings.notFound', h('a', { href: '#/findings', text: t('common.back') })));
  const kb = f.kb ? KB[f.kb] : null;
  const prompt = aiPrompt(f, S.locale);
  const refs = [];
  if (kb) {
    refs.push([kb.cwe + ' — ' + t('kb.' + f.kb + '.name'), 'https://cwe.mitre.org/data/definitions/' + kb.cwe.slice(4) + '.html']);
    refs.push([t('f.owaspRef', { id: kb.owasp }) + ' — ' + t('owasp.' + kb.owasp), OWASP_URL[kb.owasp]]);
  }
  if (f.advisory) refs.push([t('f.advisory', { id: f.rule }), f.advisory]);
  const evid = [];
  if (f.loc.file) evid.push([t('f.file'), code(f.loc.file + (f.loc.line ? ':' + f.loc.line : ''))]);
  if (f.loc.pkg) evid.push([t('f.package'), h('span', null, code(f.loc.pkg), ' → ', t('f.fixedIn', { v: f.loc.fixed }))]);
  if (f.loc.resource) evid.push([t('f.resource'), code(f.loc.resource)], [t('f.scope'), code(f.loc.scope)], [t('cloud.scopeKind.' + f.provider), code(f.loc.account)]);
  if (f.loc.url) evid.push([t('f.url'), code(f.loc.url)]);
  const others = S.data.findings.filter((x) => x.rule === f.rule && x.id !== f.id);
  return h('div', null,
    h('p', { class: 'crumbs' }, h('a', { href: '#/findings', text: t('nav.findings') }), ' / ', f.id),
    h('div', { class: 'page-head' },
      h('div', null, h('h1', { text: kbName(f) }), h('div', { class: 'f-meta' }, sevBadge(f.sev), scanBadge(f.scan), findingStatus(f), code(f.rule))),
      h('div', { class: 'actions' },
        isUnresolved(f) ? btn(t('act.resolve'), () => triage([f], 'resolved'), { perm: 'triage' }) : btn(t('act.reopen'), () => triage([f], 'open'), { perm: 'triage' }),
        btn(t('act.ignore'), () => ignoreModal([f]), { perm: 'triage' }),
        btn(t('act.assign'), () => assignModal([f]), { perm: 'triage' }),
        btn(t('act.createTask'), () => taskModal([f]), { perm: 'tasks', kind: 'primary' }))),
    f.ignore ? h('div', { class: 'alert warn' }, t('f.ignoredBy', { status: t('triage.' + f.ignore.reason), name: f.ignore.by, note: f.ignore.note }), f.ignore.expiry ? ' ' + t('f.until', { when: fmtDay(f.ignore.expiry) }) : '') : null,
    f.scan === 'reopened' ? h('div', { class: 'alert warn' }, t('f.reopenedNote')) : null,
    h('div', { class: 'detail' },
      h('div', { class: 'detail-main' },
        card(t('f.what'), kb ? h('p', { text: t('kb.' + f.kb + '.explain') }) : empty('kb.noEntry')),
        kb ? card(t('f.impact'), h('p', { text: t('kb.' + f.kb + '.impact') })) : null,
        kb ? card(t('f.threat'), h('p', { text: t('kb.' + f.kb + '.threat') })) : null,
        kb ? card(t('f.howToFix'), h('p', { text: t('kb.' + f.kb + '.fix') })) : null,
        card(t('f.aiPrompt'), h('div', null,
          h('p', { class: 'help', text: t('f.aiPromptHelp') }),
          h('textarea', { class: 'prompt', readonly: true, rows: 14, 'aria-label': t('f.aiPrompt') }, prompt),
          h('div', { class: 'row' }, btn(t('f.copyPrompt'), () => copyText(prompt, 'f.promptCopied'), { kind: 'primary' }), h('span', { class: 'muted small', text: t('f.promptLang', { lang: LOCALES.find((l) => l[0] === S.locale)[1] }) })))),
        card(t('f.toolText'), h('div', null, h('p', { class: 'help', text: t('f.toolTextHelp') }), h('blockquote', { class: 'tooltext', lang: 'en', dir: 'ltr' }, f.secret ? t('f.secretRedacted') : f.toolText))),
        card(t('f.history'), h('ol', { class: 'timeline' }, f.history.slice().sort((a, b) => a.at - b.at).map((e) => h('li', null, h('span', { class: 'muted small', text: fmtDate(e.at) }), ' ', h('span', { text: (e.who ? e.who + ': ' : t('hist.system') + ': ') + t(e.ev, { arg: e.arg && e.ev === 'hist.status' ? t('triage.' + e.arg) : e.arg }) })))))),
      h('aside', { class: 'detail-side' },
        card(t('f.evidence'), h('div', null, kv(evid), h('p', { class: 'help', text: f.secret ? t('f.secretNote') : t('f.noCode') }))),
        card(t('f.classification'), kv([
          [t('f.cwe'), kb ? kb.cwe : '—'], [t('f.owasp'), kb ? kb.owasp + ' ' + t('owasp.' + kb.owasp) : '—'],
          [t('ff.category'), catName(f.cat)], [t('ff.tool'), ADAPTER[f.tool].name],
          [t('ff.project'), h('a', { href: '#/projects/' + f.project, text: f.project })], [t('ff.component'), f.component || '—'],
          [t('ff.environment'), f.env ? (envOf(f.project, f.env) ? envChip(envOf(f.project, f.env)) : code(f.env)) : '—'],
          [t('ff.language'), f.lang ? langName(f.lang) : '—'], [t('ff.provider'), f.provider ? provName(f.provider) : '—'],
          [t('f.fingerprint'), code(f.fp)], [t('f.first'), fmtDate(f.first)], [t('f.last'), fmtDate(f.last)],
          [t('f.assignee'), f.assignee ? userName(S.data.users, f.assignee) : t('assign.nobody')],
        ])),
        card(t('f.references'), refs.length ? h('ul', { class: 'list' }, refs.map(([label, url]) => h('li', null, h('a', { href: url, target: '_blank', rel: 'noopener noreferrer', text: label })))) : empty('f.noRefs')),
        card(t('f.task'), f.task ? h('p', null, t('tracker.' + f.task.tracker) + ' ', f.task.url ? h('a', { href: f.task.url, target: '_blank', rel: 'noopener noreferrer', text: f.task.ref }) : code(f.task.ref)) : empty('f.noTask', btn(t('act.createTask'), () => taskModal([f]), { kind: 'small', perm: 'tasks' }))),
        others.length ? card(t('f.sameRule'), h('ul', { class: 'list' }, others.map((o) => h('li', null, h('a', { href: '#/findings/' + o.id, text: locText(o) }), ' ', findingStatus(o))))) : null)));
}

// ---------------------------------------------------------------- fix report & downloads

function download(name, text, type) {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = h('a', { href: url, download: name });
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
  toast(t('common.downloaded', { name }), 'ok');
}
function fixReportText(list, fmt, lang) {
  const tt = (k, v) => tl(lang, k, v);
  if (fmt === 'md') {
    const out = ['# ' + tt('fix.docTitle'), '', tt('fix.docIntro', { n: list.length }), ''];
    list.forEach((f, i) => {
      out.push('## ' + (i + 1) + '. ' + (f.kb ? tl(lang, 'kb.' + f.kb + '.name') : f.rule) + ' (' + tl(lang, 'sev.' + f.sev) + ')', '', '- ' + tt('task.fRule') + ': `' + sanitize(f.rule) + '`', '- ' + tt('task.fLocation') + ': `' + sanitize(locText(f)) + '`', '');
      if (f.kb) ['explain', 'impact', 'threat', 'fix'].forEach((k) => out.push('**' + tt('fix.h.' + k) + '** ' + tl(lang, 'kb.' + f.kb + '.' + k), ''));
      out.push('**' + tt('f.aiPrompt') + '**', '', '```text', aiPrompt(f, lang), '```', '');
    });
    return out.join('\n');
  }
  // HTML: built as text for download only (escaped), never injected into this page.
  const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const body = list.map((f, i) => '<section><h2>' + (i + 1) + '. ' + esc(f.kb ? tl(lang, 'kb.' + f.kb + '.name') : f.rule) + ' (' + esc(tl(lang, 'sev.' + f.sev)) + ')</h2><p><code>' + esc(f.rule) + '</code> <code>' + esc(locText(f)) + '</code></p>' +
    (f.kb ? ['explain', 'impact', 'threat', 'fix'].map((k) => '<p><strong>' + esc(tt('fix.h.' + k)) + '</strong> ' + esc(tl(lang, 'kb.' + f.kb + '.' + k)) + '</p>').join('') : '') +
    '<pre>' + esc(aiPrompt(f, lang)) + '</pre></section>').join('');
  return '<!doctype html><html lang="' + esc(lang) + '" dir="' + (RTL.has(lang) ? 'rtl' : 'ltr') + '"><meta charset="utf-8"><title>' + esc(tt('fix.docTitle')) + '</title><body><h1>' + esc(tt('fix.docTitle')) + '</h1><p>' + esc(tt('fix.docIntro', { n: list.length })) + '</p>' + body + '</body></html>';
}
function fixReportModal(list) {
  if (!list.length) return;
  let fmt = 'md', lang = S.locale;
  const draw = () => modal(t('fix.title', { n: list.length }), h('div', null,
    h('p', { class: 'help', text: t('fix.help') }),
    field(t('fix.format'), select([['md', 'Markdown'], ['html', 'HTML']], fmt, (v) => { fmt = v; draw(); })),
    field(t('fix.lang'), select(LOCALES.map(([tag, name]) => [tag, name]), lang, (v) => { lang = v; draw(); }), t('fix.langHelp')),
    h('pre', { class: 'pre small' }, fixReportText(list, fmt, lang).slice(0, 1600) + '\n…')),
  [btn(t('common.cancel'), closeModal), btn(t('common.download'), () => { download('secpatrol-fix-report.' + fmt, fixReportText(list, fmt, lang), fmt === 'md' ? 'text/markdown' : 'text/html'); closeModal(); }, { kind: 'primary' })], { wide: true });
  draw();
}

// ---------------------------------------------------------------- reports

function reportJson(p) {
  return JSON.stringify({ project: p.id, generatedAt: new Date(NOW).toISOString(), findings: S.data.findings.filter((f) => f.project === p.id).map((f) => ({ fingerprint: f.fp, scanner: f.tool, ruleId: f.rule, severity: f.sev, location: locText(f), category: f.cat, component: f.component, language: f.lang, provider: f.provider, cwe: f.kb ? KB[f.kb].cwe : null, status: f.status })) }, null, 2);
}
function reportSarif(p) {
  const fs = S.data.findings.filter((f) => f.project === p.id && f.loc.file);
  return JSON.stringify({ version: '2.1.0', $schema: 'https://json.schemastore.org/sarif-2.1.0.json', runs: [{ tool: { driver: { name: 'secpatrol', version: MOCK_VERSION } }, results: fs.map((f) => ({ ruleId: f.rule, level: f.sev === 'critical' || f.sev === 'high' ? 'error' : 'warning', message: { text: f.kb ? tl(p.reportLang, 'kb.' + f.kb + '.name') : f.rule }, locations: [{ physicalLocation: { artifactLocation: { uri: f.loc.file }, region: { startLine: f.loc.line || 1 } } }] })) }] }, null, 2);
}
function reportMd(p) {
  const L = p.reportLang;
  const fs = S.data.findings.filter((f) => f.project === p.id);
  return ['# ' + tl(L, 'rep.docTitle', { project: p.id }), '', tl(L, 'rep.generated', { when: new Date(NOW).toISOString() }), '', '| ' + tl(L, 'task.fSeverity') + ' | ' + tl(L, 'task.fRule') + ' | ' + tl(L, 'task.fLocation') + ' | ' + tl(L, 'rep.status') + ' |', '|---|---|---|---|']
    .concat(fs.map((f) => '| ' + tl(L, 'sev.' + f.sev) + ' | `' + f.rule + '` | `' + locText(f) + '` | ' + tl(L, 'triage.' + f.status) + ' |')).join('\n');
}
function reportHtml(p) {
  const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const L = p.reportLang;
  return '<!doctype html><html lang="' + esc(L) + '"><meta charset="utf-8"><title>' + esc(tl(L, 'rep.docTitle', { project: p.id })) + '</title><body><h1>' + esc(tl(L, 'rep.docTitle', { project: p.id })) + '</h1><ul>' +
    S.data.findings.filter((f) => f.project === p.id).map((f) => '<li>' + esc(tl(L, 'sev.' + f.sev)) + ' <code>' + esc(f.rule) + '</code> ' + esc(locText(f)) + '</li>').join('') + '</ul></body></html>';
}
function screenReports() {
  const p = project(S.reportProject) || S.data.projects[0];
  const fs = S.data.findings.filter((f) => f.project === p.id);
  const bySev = SEVERITIES.map((s) => [t('sev.' + s), fmtNum(fs.filter((f) => f.sev === s && isHole(f)).length)]);
  const r = latestRun(p.id);
  const formats = [['md', 'Markdown', () => download(p.id + '-report.md', reportMd(p), 'text/markdown')], ['html', 'HTML', () => download(p.id + '-report.html', reportHtml(p), 'text/html')], ['sarif', 'SARIF 2.1.0', () => download(p.id + '.sarif', reportSarif(p), 'application/sarif+json')], ['json', 'JSON', () => download(p.id + '-report.json', reportJson(p), 'application/json')]];
  return h('div', null,
    pageHead(t('rep.title'), t('rep.sub'), [field(t('rep.project'), select(S.data.projects.map((x) => [x.id, x.id]), p.id, (v) => { S.reportProject = v; render(); }))]),
    h('div', { class: 'grid2' },
      card(t('rep.overview'), kv([[t('rep.lastRun'), r ? h('a', { href: '#/runs/' + r.id }, fmtDate(r.startedAt)) : t('common.never')], [t('rep.reportLang'), (LOCALES.find((l) => l[0] === p.reportLang) || ['', p.reportLang])[1]]].concat(bySev))),
      card(t('rep.download'), h('div', null,
        h('p', { class: 'help', text: t('rep.downloadHelp') }),
        h('div', { class: 'row wrap' }, formats.map(([, label, fn]) => btn(label, fn, { perm: null }))),
        h('div', { class: 'row wrap later-row' }, btn('PDF', () => {}, { disabled: true, title: t('common.laterHelp') }), btn('CSV', () => {}, { disabled: true, title: t('common.laterHelp') }), laterBadge())))),
    coverageMatrix(p),
    card(t('rep.byTool'), table([{ head: t('runs.scanner'), cell: (x) => ADAPTER[x[0]] ? ADAPTER[x[0]].name : x[0] }, { head: t('runs.state'), cell: (x) => cellBadge(x[1].state) }, { head: t('runs.findings'), cell: (x) => fmtNum(fs.filter((f) => f.tool === x[0]).length) }], r ? Object.entries(r.cells) : [], { emptyKey: 'rep.noRun' })),
    card(t('rep.scheduled'), h('div', null,
      h('p', { class: 'help', text: t('rep.scheduledHelp') }),
      table([{ head: t('rep.project'), cell: (x) => x.project }, { head: t('fix.format'), cell: (x) => x.format.toUpperCase() }, { head: t('rep.cadence'), cell: (x) => t('rep.cad.' + x.cadence) }, { head: t('rep.to'), cell: (x) => x.to }], S.data.reportSchedules)), laterBadge()));
}

// ---------------------------------------------------------------- integrations

function screenIntegrations() {
  const integ = S.data.integrations;
  const cardFor = (id) => {
    const c = integ[id];
    return card(t('tracker.' + id), h('div', null,
      h('p', { class: 'help', text: t('integ.help.' + id) }),
      kv([[t('integ.status'), c.enabled ? badge(t('integ.enabled'), 'ok') : badge(t('integ.disabled'), 'muted')], [t('integ.target'), code(c.target)], [t('integ.credential'), c.cred ? credLabel(c.cred) : t('common.none')], id === 'github' ? [t('integ.visibility'), t('integ.vis.' + c.visibility)] : null, [t('integ.grouping'), c.groupByRule ? t('integ.byRule') : t('integ.perFinding')]]),
      id === 'github' ? h('div', { class: 'alert info' }, t('integ.publicGuard')) : null,
      h('div', { class: 'row' },
        toggle(t('integ.enabled'), c.enabled, (v) => { c.enabled = v; addAudit('integrations', 'audit.integChanged', id, null, v ? 'integ.enabled' : 'integ.disabled'); render(); }, guard('integrations', {})),
        btn(t('integ.configure'), () => integModal(id), { kind: 'small', perm: 'integrations' }),
        btn(t('integ.test'), () => toast(t('integ.testOk', { target: c.target }), 'ok'), { kind: 'small', perm: 'integrations' }))));
  };
  const laterList = (ids, prefix) => h('ul', { class: 'later-list' }, ids.map((x) => h('li', null, h('span', { text: t(prefix + x) }), ' ', laterBadge())));
  return h('div', null,
    pageHead(t('integ.title'), t('integ.sub')),
    h('h2', { class: 'section-title', text: t('integ.trackers') }),
    h('div', { class: 'grid2' }, cardFor('github'), cardFor('webhook')),
    card(t('integ.moreTrackers'), laterList(['jira', 'linear', 'asana', 'gitlab'], 'tracker.')),
    card(t('integ.notifications'), h('div', null, h('p', { class: 'help', text: t('integ.notifHelp') }), laterList(['slack', 'email', 'defectdojo'], 'notif.'))),
    card(t('integ.contract'), h('div', null, h('p', { text: t('integ.contractText') }), h('pre', { class: 'pre' }, 'createTask(finding | group)\nlinkBack(task -> finding)\nsyncStatus(task)'))));
}
function integModal(id) {
  const c = S.data.integrations[id];
  const st = deepCopy(c);
  let err = null;
  const creds = S.data.credentials.filter((x) => x.kind === 'tracker_token');
  const draw = () => modal(t('integ.configureTitle', { name: t('tracker.' + id) }), h('div', null,
    field(t('integ.target'), input({ value: st.target, oninput: (e) => { st.target = e.target.value; } }), t('integ.targetHelp.' + id), err),
    field(t('integ.credential'), select([['', t('common.none')]].concat(creds.map((x) => [x.id, x.label + ' (' + x.scope + ')'])), st.cred || '', (v) => { st.cred = v || null; }), t('integ.credHelp')),
    toggle(t('integ.groupByRule'), st.groupByRule, (v) => { st.groupByRule = v; }),
    id === 'github' ? toggle(t('integ.allowPublic'), st.allowPublic, (v) => { st.allowPublic = v; }) : null,
    id === 'github' ? h('p', { class: 'help', text: t('integ.allowPublicHelp') }) : null),
  [btn(t('common.cancel'), closeModal), btn(t('common.save'), () => {
    if (id === 'webhook' && !/^https:\/\//.test(st.target)) { err = t('integ.errHttps'); draw(); return; }
    const cr = creds.find((x) => x.id === st.cred);
    if (id === 'github' && cr && !st.target.startsWith(cr.scope)) { err = t('integ.errScope', { scope: cr.scope }); draw(); return; }
    Object.assign(c, st); addAudit('integrations', 'audit.integChanged', id); closeModal(); toast(t('common.saved')); render();
  }, { kind: 'primary' })]);
  draw();
}

// ---------------------------------------------------------------- users

function screenUsers() {
  const cols = [
    { head: t('users.name'), cell: (u) => h('span', null, h('strong', { text: u.name }), u.id === S.me ? h('span', { class: 'muted small', text: ' (' + t('users.you') + ')' }) : null, h('br'), h('span', { class: 'muted small', text: u.email })) },
    { head: t('users.role'), cell: (u) => select(ROLES.map((r) => [r, t('role.' + r)]), u.role, (v) => { if (u.id === S.me && v !== 'admin' && S.data.users.filter((x) => x.role === 'admin' && x.status === 'active').length < 2) { toast(t('users.lastAdmin'), 'error'); render(); return; } u.role = v; addAudit('users', 'audit.roleChanged', u.email, v); toast(t('users.roleChanged', { name: u.name, role: t('role.' + v) })); render(); }, guard('users', { 'aria-label': t('users.role') })) },
    { head: t('users.status'), cell: (u) => u.status === 'active' ? badge(t('users.active'), 'ok') : badge(t('users.disabled'), 'muted') },
    { head: t('users.lastSignIn'), cell: (u) => fmtRel(u.lastSignIn) },
    { head: t('common.actions'), cell: (u) => h('div', { class: 'row' },
      btn(t('users.resetPw'), () => resetPwModal(u), { kind: 'small', perm: 'users', disabled: u.status !== 'active' }),
      u.status === 'active' ? btn(t('users.disable'), () => { if (u.id === S.me) { toast(t('users.cannotSelf'), 'error'); return; } confirmModal(t('users.disableTitle'), t('users.disableConfirm', { name: u.name }), t('users.disable'), () => { u.status = 'disabled'; addAudit('users', 'audit.userDisabled', u.email); render(); }, true); }, { kind: 'small danger', perm: 'users' })
        : btn(t('users.enable'), () => { u.status = 'active'; addAudit('users', 'audit.userEnabled', u.email); render(); }, { kind: 'small', perm: 'users' })) },
  ];
  return h('div', null,
    pageHead(t('users.title'), t('users.sub'), [btn(t('users.add'), addUserModal, { kind: 'primary', perm: 'users' })]),
    can('users') ? null : h('div', { class: 'notice' }, t('perm.readOnly', { role: t('role.' + S.role) })),
    card(t('users.all'), table(cols, S.data.users)),
    card(t('users.roles'), table([{ head: t('users.role'), cell: (r) => t('role.' + r) }, { head: t('users.canDo'), cell: (r) => t('roleHelp.' + r) }], ROLES)),
    card(t('users.laterTitle'), h('ul', { class: 'later-list' }, ['invite', 'totp', 'oidc'].map((x) => h('li', null, t('users.later.' + x), ' ', laterBadge())))));
}
function tempPassword() { const a = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789'; let s = ''; const r = new Uint32Array(16); (window.crypto || {}).getRandomValues ? window.crypto.getRandomValues(r) : r.fill(7); r.forEach((x) => { s += a[x % a.length]; }); return s; }
function showTempPw(name, pw) {
  modal(t('users.tempTitle'), h('div', null, h('p', { text: t('users.tempText', { name }) }), h('pre', { class: 'pre big' }, pw), h('p', { class: 'help', text: t('users.tempOnce') })),
    [btn(t('common.copy'), () => copyText(pw)), btn(t('common.done'), closeModal, { kind: 'primary' })]);
}
function addUserModal() {
  const st = { name: '', email: '', role: 'viewer' };
  let err = null;
  const draw = () => modal(t('users.add'), h('div', null,
    field(t('users.name'), input({ value: st.name, oninput: (e) => { st.name = e.target.value; } })),
    field(t('auth.email'), input({ type: 'email', value: st.email, oninput: (e) => { st.email = e.target.value; } }), null, err),
    field(t('users.role'), select(ROLES.map((r) => [r, t('role.' + r)]), st.role, (v) => { st.role = v; draw(); }), t('roleHelp.' + st.role)),
    h('p', { class: 'help', text: t('users.addHelp') })),
  [btn(t('common.cancel'), closeModal), btn(t('users.add'), () => {
    if (!st.name.trim() || !/^[^@\s]+@[^@\s]+$/.test(st.email)) { err = t('users.errInput'); draw(); return; }
    if (S.data.users.find((u) => u.email === st.email)) { err = t('users.errExists'); draw(); return; }
    S.data.users.push({ id: 'u' + (S.data.users.length + 10), name: st.name, email: st.email, role: st.role, status: 'active', lastSignIn: null, mustChange: true });
    addAudit('users', 'audit.userAdded', st.email, st.role);
    render(); showTempPw(st.name, tempPassword());
  }, { kind: 'primary' })]);
  draw();
}
function resetPwModal(u) {
  confirmModal(t('users.resetTitle'), t('users.resetConfirm', { name: u.name }), t('users.resetPw'), () => { u.mustChange = true; addAudit('users', 'audit.pwReset', u.email); showTempPw(u.name, tempPassword()); });
}

// ---------------------------------------------------------------- audit log

function screenAudit() {
  const kinds = ['auth', 'users', 'credentials', 'projects', 'schedules', 'integrations', 'allowlist', 'triage', 'tasks', 'settings'];
  const list = S.data.audit.filter((a) => !S.auditFilter || a.kind === S.auditFilter);
  return h('div', null,
    pageHead(t('audit.title'), t('audit.sub')),
    h('div', { class: 'alert info' }, t('audit.noValues')),
    h('div', { class: 'filters' }, field(t('audit.kind'), select([['', t('common.all')]].concat(kinds.map((k) => [k, t('auditKind.' + k)])), S.auditFilter, (v) => { S.auditFilter = v; render(); }))),
    card(t('audit.entries'), table([
      { head: t('audit.when'), cell: (a) => h('span', { title: fmtDate(a.at) }, fmtDate(a.at)) },
      { head: t('audit.actor'), cell: (a) => a.actor === 'system' ? t('hist.system') : a.actor },
      { head: t('audit.kind'), cell: (a) => badge(t('auditKind.' + a.kind), 'muted') },
      { head: t('audit.action'), cell: (a) => t(a.ev) },
      { head: t('audit.target'), cell: (a) => code(a.target) },
      { head: t('audit.detail'), cell: (a) => a.detailKey ? t(a.detailKey) : a.detail ? (hasKey('triage.' + a.detail) ? t('triage.' + a.detail) : (hasKey('role.' + a.detail) ? t('role.' + a.detail) : a.detail)) : '—' },
    ], list, { emptyKey: 'audit.empty' })));
}

// ---------------------------------------------------------------- settings

// Job deadlines (ADR-0009 §1.3 item 3, §1.4 lifetime): defaults per class, 12-hour hard cap, and no cloud deadline
// over 60 minutes until the Prowler session-renewal test passes for the pinned version.
const JOB_CLASSES = ['component', 'cloud', 'dast', 'ai', 'exec', 'store'];
const DEADLINE_DEFAULTS = { component: 60, cloud: 55, dast: 60, ai: 60, exec: 60, store: 10 };
const DEADLINE_MAX = 720;
const CLOUD_DEADLINE_MAX = 60;
function deadlineError(cls, raw) {
  const n = Number(String(raw).trim());
  if (!/^\d+$/.test(String(raw).trim()) || n < 1 || n > DEADLINE_MAX) return t('settings.dlErrRange', { max: DEADLINE_MAX });
  if (cls === 'cloud' && n > CLOUD_DEADLINE_MAX) return t('settings.dlErrCloud', { max: CLOUD_DEADLINE_MAX });
  return null;
}
function saveDeadline(cls) {
  const raw = S.dlDraft[cls] === undefined ? String(S.deadlines[cls]) : S.dlDraft[cls];
  const e = deadlineError(cls, raw);
  S.dlErr[cls] = e;
  if (e) { render(); return; }
  const n = Number(raw.trim());
  S.deadlines[cls] = n; delete S.dlDraft[cls];
  addAudit('settings', 'audit.settingsChanged', 'job_deadline.' + cls, String(n));
  toast(t('settings.dlSaved', { cls, n }));
  render();
}
function deadlinesCard() {
  const cols = [
    { head: t('settings.dlClass'), cell: (c) => h('div', null, code(c), h('p', { class: 'help', text: t('jobClass.' + c) })) },
    { head: t('settings.dlDefault'), cell: (c) => c === 'ai' ? t('settings.dlAiDefault', { n: DEADLINE_DEFAULTS.ai }) : t('settings.minutes', { n: DEADLINE_DEFAULTS[c] }) },
    { head: t('settings.dlValue'), cell: (c) => field(t('settings.dlValueFor', { cls: c }),
      input(guard('settingsOrg', { type: 'number', min: 1, max: c === 'cloud' ? CLOUD_DEADLINE_MAX : DEADLINE_MAX, step: 1, inputmode: 'numeric',
        value: S.dlDraft[c] === undefined ? String(S.deadlines[c]) : S.dlDraft[c], oninput: (e) => { S.dlDraft[c] = e.target.value; } })),
      c === 'cloud' ? t('settings.dlCloudHelp', { max: CLOUD_DEADLINE_MAX }) : null, S.dlErr[c] || null) },
    { head: '', cell: (c) => btn(t('common.save'), () => saveDeadline(c), { perm: 'settingsOrg' }) },
  ];
  return card(t('settings.deadlines'), h('div', null, h('p', { class: 'help', text: t('settings.deadlinesHelp', { max: DEADLINE_MAX }) }), table(cols, JOB_CLASSES)));
}

function screenSettings() {
  const TZS = ['Asia/Tokyo', 'UTC', 'Europe/Dublin', 'Europe/Berlin', 'America/New_York', 'America/Los_Angeles', 'Asia/Kolkata', 'Australia/Sydney'];
  const covCols = [
    { head: t('settings.locale'), cell: (l) => h('span', { lang: l[0], dir: RTL.has(l[0]) ? 'rtl' : 'ltr' }, l[1]) },
    { head: t('settings.tag'), cell: (l) => code(l[0]) },
    { head: t('settings.dir'), cell: (l) => RTL.has(l[0]) ? t('settings.dirRtl') : t('settings.dirLtr') },
    { head: t('settings.coverage'), cell: (l) => { const c = localeCoverage(l[0]); return h('span', null, h('meter', { min: 0, max: 100, value: c, 'aria-label': c + '%' }), ' ', c + '%'); } },
    { head: t('settings.review'), cell: (l) => l[0] === 'en' ? badge(t('settings.source'), 'ok') : (l[0] === 'ja' ? badge(t('settings.reviewed'), 'ok') : (CAT[l[0]] ? badge(t('settings.needsReview'), 'warn') : badge(t('settings.notInMock'), 'muted'))) },
  ];
  return h('div', null,
    pageHead(t('settings.title'), t('settings.sub')),
    h('div', { class: 'grid2' },
      card(t('settings.personal'), h('div', null,
        field(t('settings.uiLanguage'), localePicker('settings-locale'), t('settings.uiLanguageHelp')),
        field(t('settings.theme'), select([['system', t('theme.system')], ['light', t('theme.light')], ['dark', t('theme.dark')]], S.theme, (v) => { S.theme = v; writePref('theme', v); applyLocale(); render(); })),
        field(t('settings.tz'), select(TZS.map((z) => [z, z]), S.tz, (v) => { S.tz = v; render(); }), t('settings.tzHelp')))),
      card(t('settings.org'), h('div', null,
        field(t('settings.reportLang'), select(LOCALES.map(([tag, name]) => [tag, name]), S.reportLang, (v) => { S.reportLang = v; addAudit('settings', 'audit.settingsChanged', 'default_report_language', v); render(); }, guard('settingsOrg', {})), t('settings.reportLangHelp')),
        field(t('settings.retention'), select([['90', t('settings.days', { n: 90 })], ['365', t('settings.days', { n: 365 })]], '365', () => {}, { disabled: true }), t('common.laterHelp')),
        laterBadge()))),
    deadlinesCard(),
    card(t('settings.languages'), h('div', null, h('p', { class: 'help', text: t('settings.languagesHelp', { n: LOCALES.length }) }), table(covCols, LOCALES))),
    card(t('settings.about'), h('div', null, kv([
      [t('settings.version'), code(MOCK_VERSION)], [t('settings.license'), 'Apache-2.0'],
      [t('settings.spec'), code('docs/adr/0009-admin-ui-and-pluggable-coverage.md')], [t('settings.goals'), code('docs/goals.md')],
      [t('settings.bind'), code('127.0.0.1:8443')], [t('settings.adapters'), t('settings.adapterCount', { i: ADAPTERS.filter((a) => a.status === 'installed').length, a: ADAPTERS.length })],
    ]))),
    card(t('settings.assumptions'), h('div', null, h('p', { class: 'help', text: t('settings.assumptionsHelp') }), h('ol', { class: 'steps' }, ['a1', 'a2', 'a3', 'a4', 'a5', 'a6', 'a7', 'a8', 'a9', 'a10', 'a11', 'a12'].map((k) => h('li', { text: t('assume.' + k) })))), proposedBadge()));
}

// ---------------------------------------------------------------- router

const ROUTES = {
  overview: screenOverview, projects: screenProjects, tools: screenTools, credentials: screenCredentials, schedules: screenSchedules,
  runs: screenRuns, findings: screenFindings, reports: screenReports, integrations: screenIntegrations, users: screenUsers,
  audit: screenAudit, settings: screenSettings,
};
function render() {
  const root = document.getElementById('root');
  const hash = (location.hash || '#/overview').slice(2).split('?')[0];
  const [route, arg] = hash.split('/');
  clear(root);
  if (route === 'login' || route === 'setup') {
    if (S.signedIn && route === 'login') { location.hash = '#/overview'; return; }
    root.appendChild(route === 'login' ? screenLogin() : screenSetup());
    applyLocale();
    return;
  }
  if (!S.signedIn) { location.hash = '#/login'; return; }
  let view;
  if (route === 'projects' && arg === 'new') view = screenEasy();
  else if (route === 'projects' && arg === 'new-advanced') view = screenWizard();
  else if (route === 'projects' && arg) view = screenProject(decodeURIComponent(arg));
  else if (route === 'external' && arg) view = screenExternal(decodeURIComponent(arg));
  else if (route === 'runs' && arg) view = screenRun(arg);
  else if (route === 'findings' && arg) view = screenFinding(arg);
  else if (ROUTES[route]) view = ROUTES[route]();
  else view = h('div', null, pageHead(t('common.notFound')), empty('common.notFoundText', h('a', { href: '#/overview', text: t('nav.overview') })));
  if (route !== 'projects' || !arg || arg === 'new' || arg === 'new-advanced') S.draft = null;
  root.appendChild(shell(route, view));
  applyLocale();
}
let lastRoute = '';
let leaving = false;
window.addEventListener('hashchange', () => {
  const r = location.hash.split('?')[0];
  // Leaving a project with unsaved edits asks first (the draft would be thrown away by render()).
  if (!leaving && r !== lastRoute && lastRoute.startsWith('#/projects/') && draftDirty()) {
    const target = location.hash, back = lastRoute, draftId = S.draft.id;
    history.replaceState(null, '', back);
    confirmModal(t('project.leaveTitle'), t('project.leaveConfirm', { id: draftId }), t('common.discard'), () => {
      S.draft = null; leaving = true; location.hash = target;
    }, true);
    return;
  }
  leaving = false;
  if (r !== lastRoute) {
    // Leaving a screen removes its toasts, so they never cover the next screen (e.g. the Overview waterfall).
    document.querySelectorAll('#toasts .toast').forEach((el) => { if (el.dataset.route !== r) el.remove(); });
  }
  if (r !== lastRoute) { lastRoute = r; S.projectTab = r.startsWith('#/projects/') ? S.projectTab : 'components'; window.scrollTo(0, 0); }
  render();
  const m = document.getElementById('main'); if (m && document.activeElement === document.body) m.focus({ preventScroll: true });
});
document.addEventListener('keydown', (e) => { if (e.key === 'Escape') closeModal(); });
window.addEventListener('DOMContentLoaded', () => {
  const saved = readPref('locale', '');
  const nav = (navigator.languages || [navigator.language || 'en']).map((x) => LOCALES.find((l) => l[0].toLowerCase() === x.toLowerCase() || l[0].split('-')[0] === x.split('-')[0])).find(Boolean);
  S.locale = LOCALES.find((l) => l[0] === saved) ? saved : (nav ? nav[0] : 'en');
  S.theme = readPref('theme', 'system');
  applyLocale();
  if (!location.hash) location.hash = '#/login';
  lastRoute = location.hash.split('?')[0];
  render();
});

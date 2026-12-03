// `secscan init` — the setup wizard (docs/goals.md G1: anyone can start in a few minutes).
// It looks at the repository, proposes the free scanner set that fits it, and writes a valid
// secscan.yaml (and, when asked, a daily GitHub Actions workflow). Everything here is pure
// except `detectProject`, which only reads the file tree; the CLI asks the questions.
import { existsSync, lstatSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { gitRepoProblem } from '../core/git-repo.js';

export type ScannerChoice = 'npm_audit' | 'semgrep' | 'gitleaks' | 'trivy_fs' | 'zizmor' | 'checkov' | 'trivy_config';

export interface ProjectFacts {
  /** a package-lock.json / npm-shrinkwrap.json (npm audit needs a lockfile) */
  npmLockfile: boolean;
  /** .github/workflows/*.yml or *.yaml */
  githubWorkflows: boolean;
  /** *.tf, Dockerfile, k8s/helm manifests, CloudFormation */
  infraAsCode: boolean;
  /** a git history gitleaks can read: a .git directory, or a .git file whose gitdir exists (core/git-repo.ts) */
  gitRepo: boolean;
}

export interface InitAnswers {
  /** the repository to scan, relative to the current directory (where `secscan run` resolves it too) */
  targetPath: string;
  scanners: ScannerChoice[];
  /** open GitHub issues for new findings */
  issues: boolean;
  /** also write .github/workflows/secpatrol.yml (runs daily on GitHub Actions) */
  actions: boolean;
}

const SKIP_DIRS = new Set(['node_modules', '.git', 'dist', 'build', 'vendor', '.venv', 'venv', '.secscan-state', 'secscan-out']);
const IAC_FILE = /(\.tf|\.tf\.json|Dockerfile|\.dockerfile|Chart\.yaml|kustomization\.ya?ml|\.template\.(json|ya?ml))$/i;

/** Walks at most `maxEntries` entries (a huge monorepo still answers quickly). */
export function detectProject(dir: string, maxEntries = 20000): ProjectFacts {
  const facts: ProjectFacts = {
    npmLockfile: existsSync(join(dir, 'package-lock.json')) || existsSync(join(dir, 'npm-shrinkwrap.json')),
    githubWorkflows: false,
    infraAsCode: false,
    gitRepo: gitRepoProblem(dir) === null,
  };
  const wf = join(dir, '.github', 'workflows');
  try {
    facts.githubWorkflows = readdirSync(wf).some((f) => /\.ya?ml$/.test(f));
  } catch {
    // no .github/workflows, or it is not a directory
  }
  let seen = 0;
  const walk = (d: string) => {
    if (facts.infraAsCode || seen > maxEntries) return;
    let names: string[];
    try {
      names = readdirSync(d);
    } catch {
      return;
    }
    for (const name of names) {
      if (++seen > maxEntries || facts.infraAsCode) return;
      const p = join(d, name);
      let st;
      try {
        st = lstatSync(p); // symlinks are not followed (no walking out of the repository, no loops)
      } catch {
        continue;
      }
      if (st.isDirectory()) {
        if (!SKIP_DIRS.has(name)) walk(p);
      } else if (IAC_FILE.test(name)) facts.infraAsCode = true;
    }
  };
  walk(dir);
  return facts;
}

/** The free ($0) scanners that fit the project, in the order the config lists them. */
export function recommendScanners(f: ProjectFacts): ScannerChoice[] {
  const out: ScannerChoice[] = [];
  if (f.npmLockfile) out.push('npm_audit');
  out.push('semgrep');
  if (f.gitRepo) out.push('gitleaks');
  out.push('trivy_fs');
  if (f.githubWorkflows) out.push('zizmor');
  if (f.infraAsCode) out.push('checkov', 'trivy_config');
  return out;
}

export const ALL_SCANNERS: ScannerChoice[] = [
  'npm_audit', 'semgrep', 'gitleaks', 'trivy_fs', 'zizmor', 'checkov', 'trivy_config',
];
const ALL = ALL_SCANNERS;
const COMMENT: Record<ScannerChoice, string> = {
  npm_audit: 'Node dependency advisories',
  semgrep: 'static analysis',
  gitleaks: 'committed secrets',
  trivy_fs: 'vulnerable packages and secrets in files',
  zizmor: 'GitHub Actions workflow audit',
  checkov: 'IaC misconfiguration',
  trivy_config: 'IaC / Dockerfile misconfiguration',
};

function scannerLines(chosen: ScannerChoice[]): string {
  const lines = ALL.map((id) => {
    const extra = id === 'semgrep' ? ', rulesets: [p/security-audit, p/default]' : '';
    return `      ${`${id}:`.padEnd(14)}{ enabled: ${chosen.includes(id)}${extra} }  # ${COMMENT[id]}`;
  });
  for (const id of ['terraformer', 'prowler', 'zap', 'nuclei', 'strix', 'hexstrike']) {
    lines.push(`      ${`${id}:`.padEnd(14)}{ enabled: false }`);
  }
  return lines.join('\n');
}

/** What one profile needs: the answers of `secscan init`, plus a clone URL for a URL source (admin UI). */
export type ProfileAnswers = Pick<InitAnswers, 'targetPath' | 'scanners' | 'issues'> & {
  /** `target.repo.url`: an https clone URL, or null for a local path (the default). */
  repoUrl?: string | null;
  /**
   * `target.exclude_paths` (ADR-0011), written as JSON (valid YAML, every string quoted by
   * JSON.stringify). Omitted or empty => no line is written, so `secscan init` output is unchanged.
   */
  excludePaths?: ReadonlyArray<{ glob: string; reason: string }>;
};

/**
 * One profile block of the config, indented under `profiles:`. `actions` builds the GitHub Actions
 * profile (path `.`, git store, zizmor on, issues as answered); otherwise a local profile with the
 * folder store and issues off. Used by `renderConfig` and by the admin UI (docs/specs/admin-ui-min.md §3.4).
 */
export function renderProfile(name: string, a: ProfileAnswers, actions = false): string {
  return `  ${name}:
    target:
      repo:
        path: ${JSON.stringify(actions ? '.' : a.targetPath)}
        url: ${a.repoUrl ? JSON.stringify(a.repoUrl) : 'null'}
        branch: null
        token_env: null
      aws: { role_arn_env: null, external_id_env: null }
      urls: []
${a.excludePaths !== undefined && a.excludePaths.length > 0 ? `      exclude_paths: ${JSON.stringify(a.excludePaths.map((e) => ({ glob: e.glob, reason: e.reason })))}\n` : ''}    scanners:
${scannerLines(actions && !a.scanners.includes('zizmor') ? [...a.scanners, 'zizmor'] : a.scanners)}
    allowlist: { hosts: [], allow_non_local: false, reason: null, expires: null }
    ai:
      enabled: false        # AI re-check is off: $0. See the README to turn it on.
      provider: deepseek
      model: null
      api_key_env: null
      base_url: null
      reverify: true
    report:
      formats: [markdown, sarif]
      out_dir: ./secscan-out
    store:
${
  actions
    ? `      kind: git             # the baseline lives on the branch \`state\` of this repository
      git: { repo: null, branch: state, token_env: SECPATROL_REPORTS_TOKEN, path_prefix: secpatrol }`
    : `      kind: local           # reports in ./secscan-out, the baseline in ./.secscan-state
      git: { repo: null, branch: state, token_env: null, path_prefix: secpatrol }`
}
    notify:
      github_issue:
        enabled: ${actions ? a.issues : false}
        repo: null          # null = the scanned repository
        token_env: SECPATROL_ISSUE_TOKEN
      slack: { enabled: false, webhook_env: null }
      email: { enabled: false }
      defectdojo: { enabled: false, url: null, token_env: null }
    state_dir: null
`;
}

/** A complete config: the local profile `default`, and `actions` when the workflow is wanted. */
export function renderConfig(a: InitAnswers): string {
  const profile = (name: string, actions: boolean): string => renderProfile(name, a, actions);
  return `# secscan.yaml — written by \`secscan init\`. Check it any time with: secscan validate
# Secrets are never written here: fields ending in _env hold the NAME of an environment variable.
# Everything below costs $0 (free scanners only, AI off, no DAST).
version: 1

profiles:
${profile('default', false)}${a.actions ? `\n  # Used by .github/workflows/secpatrol.yml (runs daily on GitHub Actions).\n${profile('actions', true)}` : ''}`;
}

/** The daily workflow. `ref` is the commit of EarthLinkNetwork/secpatrol to pin (40 hex). */
export function renderWorkflow(ref: string, configPath: string): string {
  return `# Daily security scan by secpatrol — written by \`secscan init\`.
# Results: the run summary, the artifact "secscan-reports", and (when enabled) GitHub issues.
name: secpatrol

on:
  schedule:
    - cron: '20 21 * * *' # daily at 21:20 UTC; change to suit your time zone
  workflow_dispatch: {}

concurrency:
  group: secpatrol-scan
  cancel-in-progress: false

permissions: {}

jobs:
  build:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    permissions:
      contents: read
    steps:
      - uses: EarthLinkNetwork/secpatrol/.github/actions/build@${ref}

  scan:
    needs: build
    runs-on: ubuntu-latest
    timeout-minutes: 30
    permissions:
      contents: write # the baseline is pushed to the branch \`state\` of this repository
      issues: write # new findings are opened as issues (when enabled in the config)
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
        with:
          persist-credentials: false # the scan never needs the checkout's token
          fetch-depth: 0 # the whole history, so gitleaks also sees secrets in older commits
      - uses: actions/download-artifact@d3f86a106a0bac45b974a628896c90dbdf5c8093 # v4.3.0
        with:
          name: secscan-dist
          path: \${{ runner.temp }}/secscan-dist
      - uses: EarthLinkNetwork/secpatrol/.github/actions/scan@${ref}
        with:
          profile: actions
          config: ${JSON.stringify(configPath)}
          artifact-path: \${{ runner.temp }}/secscan-dist
          install-scanners: 'true'
          require-target-token: 'false'
          issue-token: \${{ github.token }}
          reports-token: \${{ github.token }}
          notify-repo: \${{ github.repository }}
          exit-zero-on-findings: 'true'
`;
}

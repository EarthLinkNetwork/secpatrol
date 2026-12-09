// Scanner subprocess execution (SDD §1). Lives outside cli.ts so argv construction and
// the skip-vs-failure taxonomy are unit-testable without commander's import-time side effects.
//
// Failure taxonomy:
//   - binary missing / unspawnable  -> FAILED (reason names the binary) — a configured scanner
//       that cannot run is a scan gap, not a benign degraded-env skip. The
//       baseline is kept and the run exits 2 so the gap is visible, not silently absorbed.
//   - no target configured          -> SKIP   (nothing to scan; not an error)
//   - exit code NOT in the tool's acceptable set -> FAILED, even with partial stdout
//   - path target empty / fails its preflight -> FAILED (a scan that saw nothing is a
//       scan gap, not a clean result)
//   - findings-asserting exit, empty report -> FAILED (contradiction)
//   - acceptable exit, empty stdout  -> OK with raw='' ("ran, 0 findings")
//   - acceptable exit, stdout        -> OK
//
// Output alone is not proof of success: a scanner that crashes mid-run can still flush a
// partial/garbage buffer to stdout. So each scanner declares which exit codes mean "ran correctly" (findings-vs-clean codes
// included); anything else is a FAILED run that keeps the baseline and exits 2. The exit codes
// below are the documented tool semantics, not guesses — see each `okExit` comment.
import { spawnSync, type SpawnSyncReturns } from 'node:child_process';
import {
  copyFileSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  realpathSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import type { Profile } from '../config/schema.js';
import { gitRepoProblem } from './git-repo.js';
import type { ScanExecResult, ScanExecutor, ScannerId } from './pipeline.js';
import { runZapScan, type ZapFetch } from '../dast/zap-runner.js';
import { runProwlerScan } from '../cspm/prowler-runner.js';
import { runInstallGuard } from './install-guard.js';
import {
  CHECKOV_MAX_CRASH_RETRIES,
  CHECKOV_MAX_EXCLUSIONS,
  checkovCrashedFiles,
  checkovExclusionNote,
  checkovSkipPathArg,
  findCheckovUnsafeEntries,
  type CheckovExclusion,
} from './checkov-run.js';
import { buildScannerEnv, createScannerScratch, pickEnv, removeBestEffort, writeSafeDirectories, type ScannerScratch } from './scanner-env.js';
import {
  OSV_NOT_INSTALLED_NOTE,
  OSV_OWN_CONFIG,
  osvEnv,
  osvNothingScannedExit,
  osvStderrVerdict,
  relativizeOsvReport,
} from './osv-run.js';

export interface ScannerCmd {
  kind: 'path' | 'url';
  /**
   * `cwd` is the resolved repo directory path-kind scanners run in (target stays `'.'` so
   * finding paths remain repo-relative); scanners that need to inspect the repo to build
   * their argv (npm_audit's lockfile detection) read it from here.
   */
  argv: (
    target: string,
    profile: Profile,
    env: NodeJS.ProcessEnv,
    cwd?: string,
    scratch?: string,
    /** Absolute paths under `cwd` the tool must skip (from `excludeBeforeRun` / `crashedOn`). */
    exclude?: readonly string[],
  ) => string[];
  /**
   * ADR-0010: parent variables (beyond the shared BASE_ENV_PASSTHROUGH) this scanner documents
   * it needs. The executor NEVER hands a scanner the parent env; the child env is built by
   * buildScannerEnv from the allowlist plus exactly what this returns.
   */
  env?: (parent: NodeJS.ProcessEnv) => Record<string, string | undefined>;
  /**
   * ADR-0010: write secpatrol-owned config files the argv references (gitleaks config) into
   * the per-scanner scratch dir before the argv is built. Never writes into the scanned tree.
   */
  setup?: (scratch: string, profile: Profile) => void;
  /**
   * ADR-0010: the tool discovers its own config in its working directory (checkov reads
   * `.checkov.yaml` from cwd and from a `-d` directory). Run it from the scratch dir and hand
   * it the absolute repo path instead of `'.'`.
   */
  runOutsideTarget?: boolean;
  /**
   * ADR-0010: copy only the files the tool scans (manifest + lockfile) from the repo into
   * `stageDir`; the tool then runs in `stageDir` and never sees the repo's rc files
   * (`.npmrc`, `.yarnrc`, `.yarnrc.yml`, `.pnpmfile.cjs`, ...). Returns false when nothing was
   * staged and the tool should run in the repo itself (an operator opt-in). `childEnv` is the
   * allowlisted env for any helper process the staging runs (git).
   */
  stage?: (repoDir: string, stageDir: string, profile: Profile, childEnv: NodeJS.ProcessEnv) => boolean;
  /**
   * Returns true when `status` is an exit code the tool uses for a successful run (both
   * "clean" and "found issues" codes). A code outside this set means the scanner crashed and
   * its output cannot be trusted. Defaults to "0 only".
   */
  okExit?: (status: number) => boolean;
  /**
   * Whether an acceptable-exit run that produced NO stdout is a legitimate "zero findings"
   * result. Only streaming matchers that emit one line per hit (nuclei -jsonl) go silent on a
   * clean scan; every other tool here always prints a JSON envelope, so empty stdout from them
   * means the process died before writing its report and must be FAILED, not read as clean.
   * Defaults to false (empty output is a failure).
   */
  allowEmpty?: boolean;
  /**
   * The tool writes its report to a FILE named by REPORT_PATH in argv instead of stdout. The
   * executor substitutes a fresh temp file, reads the report from it, and removes it. gitleaks
   * needs this: `--report-path /dev/stdout` fails with ENXIO inside a container whose stdout is
   * not a tty/pipe gitleaks can reopen.
   */
  reportFile?: boolean;
  /**
   * Returns true when `status` is an exit code by which the tool ASSERTS it found something
   * (gitleaks: 1 = leaks found). Such an exit with an empty report is a contradiction — gitleaks
   * also exits 1 on a partial/aborted scan (observed: unreadable-git target -> exit 1 + `[]`)
   * — and must be FAILED, never "ran, 0 findings".
   */
  findingsExit?: (status: number) => boolean;
  /**
   * Pre-spawn sanity check for path-kind scanners: returns a failure reason when the target
   * directory is one the tool would silently scan as empty, or null when it looks scannable.
   * Deliberately pure filesystem checks — no `git` subprocess here. (The scanners themselves get
   * the target as `safe.directory` through their scratch HOME — ADR-0010 Amendment 2 — because
   * gitleaks 8.24 runs `git log` and is refused on a checkout owned by another uid.)
   */
  preflight?: (cwd: string) => string | null;
  /**
   * The scanner inspects git HISTORY rather than the working tree (gitleaks).
   * The executor's "no scannable files in the working tree -> FAILED" guard must NOT apply to
   * these — a commit that deleted every tracked file leaves an empty working tree while the
   * secrets still live in history, so refusing to scan it would miss real findings and FAIL a
   * scan that can and must run. For history scanners, scannability is "is this a resolvable git
   * repo", which `preflight` (gitRepoPreflight) already enforces; the working-tree file check is
   * skipped. Defaults to false (working-tree scanner).
   */
  scansHistory?: boolean;
  /**
   * Hard wall-clock cap (ms) on the scanner subprocess. `npm audit` contacts the registry, and on
   * a slow/unreachable network its default fetch-retries back off for up to ~minutes with no
   * internal deadline — enough to hang a scan past a 120s test budget.
   * spawnSync kills the process with SIGKILL at the cap and the scanner is reported FAILED
   * (baseline kept, run exits 2) rather than letting it stall the whole pipeline. Unset = a path
   * scanner gets DEFAULT_PATH_SCANNER_TIMEOUT_MS; a url scanner has no cap.
   */
  timeoutMs?: number;
  /**
   * Pre-spawn check: returns a note when the target holds nothing this tool audits (zizmor on a
   * repo with no workflow / action / dependabot file). The scanner then counts as ran with 0
   * findings and the note, without being spawned. Returns null when the tool should run. Must be
   * a SUPERSET test of the tool's own input collection: when in doubt, return null and run it.
   */
  nothingToScan?: (cwd: string) => string | null;
  /**
   * Called for a non-acceptable exit: returns a note when that exact exit + stderr is the tool
   * saying "there was nothing to audit" (zizmor exit 3 "no inputs collected" with no input it
   * failed to read). That target then counts as ran with 0 findings; anything else stays FAILED.
   */
  nothingScannedExit?: (status: number, stderr: string) => string | null;
  /**
   * Pre-spawn: repo entries the tool must not open (checkov: dangling / out-of-repo symlinks and
   * special files). Handed to argv as `exclude` and named in the run's note. Decided by secpatrol
   * from the file tree, never from repo config (ADR-0010).
   */
  excludeBeforeRun?: (cwd: string) => CheckovExclusion[];
  /**
   * Called for a non-acceptable exit: the repo files the tool says it crashed on. When it names
   * files not yet excluded, the tool is run again with them excluded (at most
   * CHECKOV_MAX_CRASH_RETRIES times, inside the same wall-clock cap); the files are named in the
   * run's note. Anything else stays FAILED.
   */
  crashedOn?: (stderr: string, cwd: string) => CheckovExclusion[];
  /**
   * Judged before the exit code and the report: the tool's stderr says part of the input was not read
   * although the exit looks fine (osv-scanner: "Error during extraction" with exit 0/1/128). `failed` FAILS
   * the run; `note` lets it go on and names what was left out (files the operator's exclude_paths
   * leaves out); `acceptExit` lists exit codes the note also accepts (osv-scanner exits 127 when an
   * excluded lockfile is its only error and nothing was found). null = nothing in stderr to judge.
   */
  stderrVerdict?: (stderr: string, cwd: string, profile: Profile) => { failed: string } | { note: string; acceptExit?: number[] } | null;
  /**
   * Rewrites the report after an accepted exit, before the adapter (osv-scanner: absolute paths made
   * relative to the target). A throw FAILS the run with its message (a path outside the target, a
   * report that is not the tool's shape, a findings exit with nothing found).
   */
  report?: (text: string, cwd: string, status: number) => string;
  /**
   * When the binary is not installed: a skip reason instead of the FAILED "cannot run" (osv_scanner
   * turned on by default with its key left out — spec 2026-12-09 §D2). null = FAILED as usual.
   */
  missingBinarySkip?: (profile: Profile) => string | null;
}

/**
 * gitleaks scans git HISTORY; the check that its history can be read lives in core/git-repo.ts, so
 * the admin wizard (detectProject) leaves gitleaks out exactly when this pre-check would fail it.
 */
const gitRepoPreflight = gitRepoProblem;

/** The note a zizmor run carries when the target has nothing for zizmor to audit. */
export const ZIZMOR_NOTHING_NOTE = 'no GitHub Actions workflows to audit';

const YAML_EXT = /\.ya?ml$/i;
const ACTION_FILE = /^action\.ya?ml$/i;

/**
 * True when `dir` may hold something zizmor 1.31.1 collects: a workflow (`.github/workflows/*.yml`),
 * a composite/JS action (`action.yml` anywhere) or a dependabot config (`.github/dependabot.yml`).
 * Deliberately a SUPERSET of zizmor's own collection, so a "no" here never hides an input: any
 * YAML file under any `.github` directory, any `action.y(a)ml` at any depth (case-insensitive),
 * and any symlink to a directory or named like a candidate (not followed — zizmor decides) count.
 * `.git` is skipped. Real subdirectories are walked; nothing is opened or parsed.
 */
export function hasZizmorCandidate(dir: string): boolean {
  const stack: { path: string; inGithub: boolean }[] = [{ path: dir, inGithub: false }];
  while (stack.length > 0) {
    const { path: d, inGithub } = stack.pop()!;
    let entries;
    try {
      entries = readdirSync(d, { withFileTypes: true });
    } catch {
      // an unreadable directory cannot prove there is no input: let zizmor run and decide
      return true;
    }
    for (const e of entries) {
      if (e.name === '.git') continue;
      const p = join(d, e.name);
      const candidateName = ACTION_FILE.test(e.name) || (inGithub && YAML_EXT.test(e.name));
      if (e.isDirectory()) {
        stack.push({ path: p, inGithub: inGithub || e.name === '.github' });
      } else if (e.isSymbolicLink()) {
        if (candidateName || e.name === '.github') return true;
        try {
          if (statSync(p).isDirectory()) return true;
        } catch {
          continue; // dangling link: nothing zizmor could read
        }
      } else if (candidateName) {
        return true;
      }
    }
  }
  return false;
}

/**
 * zizmor 1.31.1 exits 3 with "error: no inputs collected" when collection found nothing to audit.
 * The same exit + message also follows a WARN for a workflow it failed to parse (the only
 * workflow is broken YAML) — that is a real problem with the repo, so any WARN/ERROR line other
 * than the final error keeps it FAILED. Only the bare "nothing collected" shape is mapped.
 */
export function zizmorNothingScannedExit(status: number, stderr: string): string | null {
  if (status !== 3) return null;
  if (!/^error: no inputs collected$/m.test(stderr)) return null;
  if (/^\s*(WARN|ERROR)\b/m.test(stderr)) return null;
  return ZIZMOR_NOTHING_NOTE;
}

/**
 * True when `dir` contains at least one entry a scanner could actually open, searching
 * subdirectories too. A top-level `readdirSync(cwd).length` check passes a target made
 * of ONLY empty subdirectories, and a scanner pointed at it exits clean with 0 findings — the
 * same false-"resolved" mechanism as a fully empty dir. `.git` plumbing and
 * dangling symlinks are not scanner input either — a checkout reduced to git metadata or
 * unmounted link targets must FAIL, not report clean. A symlink that merely
 * RESOLVES is not enough — a link to an empty directory opens to zero files, so links to
 * directories are walked like directories (visited set on realpath breaks link cycles) and only
 * a link whose target is an actual file counts. "not a directory" is not
 * "a file" — FIFOs, sockets, and device nodes (direct or behind a symlink, e.g. /dev/null)
 * are zero-byte or unreadable to scanners, so only isFile() entries count on either branch.
 * Stops at the first scannable entry, so real repos pay one readdir.
 */
function hasScannableFile(dir: string): boolean {
  const stack = [dir];
  const visited = new Set<string>(); // realpaths of directories already walked (symlink cycles)
  while (stack.length > 0) {
    const d = stack.pop()!;
    try {
      const real = realpathSync(d);
      if (visited.has(real)) continue;
      visited.add(real);
    } catch {
      continue; // unresolvable dir can't prove the target scannable; keep looking
    }
    let entries;
    try {
      entries = readdirSync(d, { withFileTypes: true });
    } catch {
      continue; // an unreadable subdir can't prove the target scannable; keep looking
    }
    for (const e of entries) {
      if (e.name === '.git') continue; // git plumbing (dir or worktree gitfile), not scanner input
      const p = join(d, e.name);
      if (e.isDirectory()) {
        stack.push(p);
      } else if (e.isSymbolicLink()) {
        try {
          // dangling throws; a link to a dir is only a place to keep looking, not content.
          // A link resolving to a FIFO/device/socket is not content either
          const st = statSync(p);
          if (st.isDirectory()) stack.push(p);
          else if (st.isFile()) return true;
        } catch {
          continue;
        }
      } else if (e.isFile()) {
        return true; // FIFOs, sockets, device nodes don't count
      }
    }
  }
  return false;
}

/**
 * True when a report that an exit code claims contains findings is actually empty.
 * A literal comparison against '[]' would let `[ ]`, `[\n]`, or any whitespace variant pass as
 * a non-empty report. Parse it instead: an empty JSON array is empty however it is formatted. Non-array / unparseable text is NOT empty — it may be
 * a real (non-array-envelope) report, and garbage is caught later by the adapter.
 */
function isEmptyReport(trimmed: string): boolean {
  if (trimmed === '') return true;
  if (!trimmed.startsWith('[')) return false;
  try {
    const parsed: unknown = JSON.parse(trimmed);
    return Array.isArray(parsed) && parsed.length === 0;
  } catch {
    return false;
  }
}

/** argv placeholder replaced with the temp report path when ScannerCmd.reportFile is set. */
export const REPORT_PATH = '{report-path}';

/** secpatrol-owned gitleaks config / ignore dir written into the per-scanner scratch dir. */
const GITLEAKS_CONFIG_NAME = 'secpatrol-gitleaks.toml';
const GITLEAKS_IGNORE_DIR = 'gitleaks-ignore';
/**
 * secpatrol's own gitleaks config: the built-in rules, plus one allowlist for character-set
 * constants. A secret value made only of whole runs `A-Z`, `a-z` and `0-9` (optionally ending in
 * the base64 `+/` or base64url `-_` pair) is an alphabet such as a token generator's, never a
 * credential, but its entropy trips `generic-api-key`. The match is on the whole secret
 * (anchored), so a real key that merely contains such a run is still reported. gitleaks scans
 * history, so an inline `gitleaks:allow` cannot clear a value already committed; this can.
 */
export const SECPATROL_GITLEAKS_CONFIG = [
  '[extend]',
  'useDefault = true',
  '',
  '[allowlist]',
  'description = "character-set constants (whole A-Z / a-z / 0-9 runs) are alphabets, not secrets"',
  'regexTarget = "secret"',
  "regexes = ['''^(?:ABCDEFGHIJKLMNOPQRSTUVWXYZ|abcdefghijklmnopqrstuvwxyz|0123456789)+(?:\\+/|-_)?$''']",
  '',
].join('\n');

/**
 * trivy flags that stop it reading `trivy.yaml`, `.trivyignore` and `trivy-secret.yaml` from
 * the scanned tree (ADR-0010): each points at a secpatrol-owned path in the scratch dir — an
 * empty config `{}`, an empty ignore file, and a secret-config path that does not exist (trivy
 * then uses its built-in secret rules). Explicit files rather than `""` because trivy 0.74
 * rejects `--config ""`; these forms were verified on 0.74.0 and the pinned 0.76.1.
 */
const TRIVY_OWN_CONFIG = 'secpatrol-trivy.yaml';
const TRIVY_OWN_IGNORE = 'secpatrol-trivyignore';
const TRIVY_OWN_SECRET_CONFIG = 'secpatrol-trivy-secret-absent.yaml';

function trivySetup(scratch: string): void {
  writeFileSync(join(scratch, TRIVY_OWN_CONFIG), '{}\n');
  writeFileSync(join(scratch, TRIVY_OWN_IGNORE), '');
}

function trivyOwnConfig(scratch: string | undefined): string {
  // fail closed: without the scratch dir trivy would fall back to the repo's trivy.yaml.
  if (scratch === undefined) throw new Error('trivy argv needs the scanner scratch dir (ADR-0010)');
  return scratch;
}

/**
 * trivy's documented operator settings: DB/check mirrors and offline switches, plus the cache
 * dir. The cache dir is pinned to the operator's cache (TRIVY_CACHE_DIR, else
 * $XDG_CACHE_HOME/trivy, else $HOME/.cache/trivy) so moving HOME into the scratch dir does not
 * re-download the vulnerability DB on every run. None of these is a credential
 * (TRIVY_USERNAME/TRIVY_PASSWORD/TRIVY_REGISTRY_TOKEN are deliberately not passed).
 */
function trivyEnv(parent: NodeJS.ProcessEnv): Record<string, string | undefined> {
  const out = pickEnv(parent, [
    'TRIVY_DB_REPOSITORY',
    'TRIVY_JAVA_DB_REPOSITORY',
    'TRIVY_CHECKS_BUNDLE_REPOSITORY',
    'TRIVY_SKIP_DB_UPDATE',
    'TRIVY_SKIP_JAVA_DB_UPDATE',
    'TRIVY_SKIP_CHECK_UPDATE',
    'TRIVY_OFFLINE_SCAN',
  ]);
  const cache =
    parent.TRIVY_CACHE_DIR ||
    (parent.XDG_CACHE_HOME ? join(parent.XDG_CACHE_HOME, 'trivy') : undefined) ||
    (parent.HOME ? join(parent.HOME, '.cache', 'trivy') : undefined);
  out.TRIVY_CACHE_DIR = cache;
  return out;
}

/** Lockfiles the npm_audit family reads, copied into the stage dir when present. */
const AUDIT_LOCKFILES = ['package-lock.json', 'npm-shrinkwrap.json', 'pnpm-lock.yaml', 'yarn.lock'] as const;

/**
 * Stage the npm_audit inputs (ADR-0010): package.json with its `packageManager` field removed,
 * plus whichever lockfiles exist — regular files only (a symlinked lockfile could point outside
 * the repo). Nothing else from the repo is copied, so no rc file is visible to the tool.
 */
function stageAuditInputs(repoDir: string, stageDir: string): boolean {
  const manifest = join(repoDir, 'package.json');
  if (isRegularFile(manifest)) {
    const text = readFileSync(manifest, 'utf8');
    let out = text;
    try {
      const parsed: unknown = JSON.parse(text);
      if (parsed !== null && typeof parsed === 'object' && !Array.isArray(parsed)) {
        const obj = parsed as Record<string, unknown>;
        delete obj.packageManager;
        // pnpm.auditConfig.ignoreCves/ignoreGhsas would let the repo hide advisories.
        const pnpmField = obj.pnpm;
        if (pnpmField !== null && typeof pnpmField === 'object' && !Array.isArray(pnpmField)) {
          delete (pnpmField as Record<string, unknown>).auditConfig;
        }
        out = JSON.stringify(obj, null, 2) + '\n';
      }
    } catch {
      // unparseable manifest: copy verbatim; the package manager reports the parse error.
    }
    writeFileSync(join(stageDir, 'package.json'), out);
  }
  for (const name of AUDIT_LOCKFILES) {
    const src = join(repoDir, name);
    if (isRegularFile(src)) copyFileSync(src, join(stageDir, name));
  }
  return true;
}

/**
 * The git directory gitleaks reads history from (ADR-0010): `<repo>/.git` when it is a
 * directory, else the `gitdir:` target of a worktree/submodule gitfile. gitleaks is pointed at
 * THIS with `--source`, not at the working tree: it looks for `.gitleaks.toml` and
 * `.gitleaksignore` in `<source>` (8.24.3 reads `<source>/.gitleaksignore` even when
 * `--gitleaks-ignore-path` names another dir), and nobody who
 * pushes to the scanned repo can place files inside its git dir. History, and therefore the
 * findings and their repo-relative paths, are the same. gitRepoPreflight has already rejected
 * targets whose git dir does not resolve.
 */
export function resolveGitDir(repoDir: string): string {
  const gitPath = join(repoDir, '.git');
  try {
    if (statSync(gitPath).isDirectory()) return gitPath;
    const m = /^gitdir:\s*(.+?)\s*$/m.exec(readFileSync(gitPath, 'utf8'));
    if (m) return resolve(repoDir, m[1]!);
  } catch {
    // fall through: preflight reports the unresolvable repo before argv is built
  }
  throw new Error(`cannot resolve the git directory of ${repoDir} (ADR-0010)`);
}

/**
 * The directories git checks the owner of when a scanner runs it on `repoDir` (ADR-0010
 * Amendment 2): the working tree, its git dir, a worktree's common dir, and their real paths.
 * A git dir that does not resolve is left out (preflight reports it).
 */
export function targetGitDirs(repoDir: string): string[] {
  const out = [repoDir];
  try {
    const gitDir = resolveGitDir(repoDir);
    out.push(gitDir);
    try {
      const common = readFileSync(join(gitDir, 'commondir'), 'utf8').trim();
      if (common) out.push(resolve(gitDir, common));
    } catch {
      // not a linked worktree
    }
  } catch {
    // not a git repo: only the working tree
  }
  const real: string[] = [];
  for (const d of out) {
    try {
      real.push(realpathSync(d));
    } catch {
      // a path that does not exist adds nothing
    }
  }
  return [...new Set([...out, ...real])];
}

function isRegularFile(p: string): boolean {
  try {
    return lstatSync(p).isFile();
  } catch {
    return false;
  }
}

export const SCANNER_CMDS: Partial<Record<ScannerId, ScannerCmd>> = {
  semgrep: {
    kind: 'path',
    argv: (p, profile) => [
      'semgrep',
      'scan',
      '--json',
      '--quiet',
      ...profile.scanners.semgrep.rulesets.flatMap((r) => ['--config', r]),
      p,
    ],
    // `semgrep scan` (no --error) exits 0 whether or not it finds issues; 1 is reserved for
    // blocking findings in --error mode (not used here), ≥2 is a fatal internal error.
    okExit: (s) => s <= 1,
  },
  gitleaks: {
    kind: 'path',
    // ADR-0010: gitleaks runs outside the repo with `--source <git dir>` (resolveGitDir: the git
    // dir holds the full history but no file a pusher controls, so no `.gitleaks.toml` /
    // `.gitleaksignore` where gitleaks looks), with a secpatrol-owned config
    // (gitleaks' built-in rules) and an ignore dir with no .gitleaksignore in it. gitleaks'
    // precedence is --config > GITLEAKS_CONFIG > GITLEAKS_CONFIG_TOML > <source>/.gitleaks.toml
    // (8.24.3 --help); the env forms never reach the child (allowlist).
    // `scanners.gitleaks.use_repo_config: true` is the operator opt-in back to the repo files.
    setup: (scratch, profile) => {
      if (profile.scanners.gitleaks.use_repo_config) return;
      writeFileSync(join(scratch, GITLEAKS_CONFIG_NAME), SECPATROL_GITLEAKS_CONFIG);
      mkdirSync(join(scratch, GITLEAKS_IGNORE_DIR));
    },
    runOutsideTarget: true,
    argv: (p, profile, _env, cwd, scratch) => {
      const own: string[] = [];
      let source = p;
      if (!profile.scanners.gitleaks.use_repo_config) {
        source = resolveGitDir(cwd ?? p);
        // fail closed: without the scratch dir there is no secpatrol config to point at, and
        // omitting --config would silently fall back to <source>/.gitleaks.toml.
        if (scratch === undefined) throw new Error('gitleaks argv needs the scanner scratch dir (ADR-0010)');
        own.push('--config', join(scratch, GITLEAKS_CONFIG_NAME), '--gitleaks-ignore-path', join(scratch, GITLEAKS_IGNORE_DIR));
      }
      return [
        'gitleaks',
        'detect',
        '--no-banner',
        ...own,
        '--report-format',
        'json',
        '--report-path',
        REPORT_PATH,
        '--source',
        source,
      ];
    },
    // gitleaks: 0 = no leaks, 1 = leaks found, 2 = execution error. BUT exit 1 is also returned
    // for a partial scan that saw nothing, so exit 1 + empty report is contradictory —
    // findingsExit turns that into FAILED.
    okExit: (s) => s <= 1,
    findingsExit: (s) => s === 1,
    preflight: gitRepoPreflight,
    reportFile: true,
    // gitleaks scans git history, not the working tree: an empty working tree (e.g. a commit that
    // deleted every file) still has secrets in history, so the working-tree "no scannable files"
    // guard must not FAIL it. gitRepoPreflight is its scannability gate instead.
    scansHistory: true,
  },
  npm_audit: {
    kind: 'path',
    // Lockfile-aware package-manager selection: `npm audit` ENOLOCKs on pnpm
    // workspaces, silently losing dependency advisories. Pick the audit command
    // from the lockfile actually present; pnpm/yarn take priority over a stray npm lockfile.
    argv: (target, _profile, _env, cwd) => {
      const dir = cwd ?? target;
      if (existsSync(join(dir, 'pnpm-lock.yaml'))) return ['pnpm', 'audit', '--json'];
      if (existsSync(join(dir, 'yarn.lock'))) return ['yarn', 'audit', '--json'];
      return ['npm', 'audit', '--json'];
    },
    // ADR-0010: the package manager runs in a staged copy holding only package.json (minus
    // `packageManager`) and the lockfile. The repo's `.npmrc` (registry redirect), `.yarnrc`
    // `yarn-path` / `.yarnrc.yml` `yarnPath` (run a repo-supplied JS file), `.pnpmfile.cjs`
    // (hooks) and `packageManager` (switch to another manager build) are never seen.
    stage: stageAuditInputs,
    // npm/pnpm exit 1 when advisories exist; yarn encodes found severities as a bitmask
    // (1..31). None of these are crashes, so the exit code cannot distinguish findings from a
    // failure here — the adapter's JSON-shape validation is the integrity gate (pipeline wraps
    // it). We still reject signal kills (>128: OOM, SIGSEGV) which never produce valid output.
    okExit: (s) => s < 128,
    // The only network-bound repo scanner: cap it so a slow/unreachable registry can't stall the
    // pipeline past the e2e budget. A reachable audit finishes in seconds; 60s is
    // far above that yet well under the 120s test budget, so the kill only fires on a real hang.
    timeoutMs: 60_000,
  },
  // trivy is invoked without --exit-code, so it always exits 0 on a successful scan regardless
  // of findings; any non-zero is an error.
  //
  // ADR-0010: trivy loads `trivy.yaml` (which can add Rego checks via rego.check — custom code
  // that can read the env with opa.runtime() and call http.send), `.trivyignore` and
  // `trivy-secret.yaml` from its cwd by default. Each is pointed at a secpatrol-owned path in
  // the scratch dir instead, so none of the scanned repo's trivy files is read.
  trivy_fs: {
    kind: 'path',
    setup: trivySetup,
    argv: (p, _profile, _env, _cwd, scratch) => {
      const own = trivyOwnConfig(scratch);
      return [
        'trivy', 'fs', '--quiet', '--format', 'json', '--cache-backend', 'memory',
        '--config', join(own, TRIVY_OWN_CONFIG),
        '--ignorefile', join(own, TRIVY_OWN_IGNORE),
        '--secret-config', join(own, TRIVY_OWN_SECRET_CONFIG),
        p,
      ];
    },
    env: trivyEnv,
    okExit: (s) => s === 0,
  },
  trivy_config: {
    kind: 'path',
    setup: trivySetup,
    argv: (p, _profile, _env, _cwd, scratch) => {
      const own = trivyOwnConfig(scratch);
      return [
        'trivy', 'config', '--quiet', '--format', 'json', '--cache-backend', 'memory',
        '--config', join(own, TRIVY_OWN_CONFIG),
        '--ignorefile', join(own, TRIVY_OWN_IGNORE),
        p,
      ];
    },
    env: trivyEnv,
    okExit: (s) => s === 0,
  },
  // checkov: 0 = all passed, 1 = failed checks (findings); hard errors exit with other codes.
  // ADR-0010: checkov merges `.checkov.yaml`/`.checkov.yml` found in (a) every directory named
  // by a literal `-d`/`--directory` argv token, (b) its cwd and (c) HOME (3.4.1
  // checkov/common/util/config_utils.py get_default_config_paths). That file can set
  // external-checks-dir, i.e. make checkov import repo-supplied Python. So: cwd and HOME are the
  // scratch dir, and the target goes in the single-token `--directory=<abs path>` form, which
  // that lookup does not match. No --external-checks-dir/--external-checks-git is ever passed.
  //
  // On Linux checkov runs each framework in a forked
  // worker, and when one check raises (a malformed manifest) or a runner raises (a dangling
  // symlink), the parent dies waiting for the other workers and the scan hangs until the time cap.
  // So: thread mode (a crash exits 2 in seconds; same findings), the
  // entries checkov cannot open are skipped before it runs, and a file it crashes on is skipped
  // and the scan re-run. Every skipped file is named in the run's note.
  checkov: {
    kind: 'path',
    runOutsideTarget: true,
    argv: (p, _profile, _env, _cwd, _scratch, exclude = []) => [
      'checkov',
      `--directory=${p}`,
      '-o',
      'json',
      '--compact',
      ...exclude.flatMap((x) => ['--skip-path', checkovSkipPathArg(x)]),
    ],
    env: () => ({ CHECKOV_PARALLELIZATION_TYPE: 'thread' }),
    okExit: (s) => s <= 1,
    excludeBeforeRun: findCheckovUnsafeEntries,
    crashedOn: checkovCrashedFiles,
  },
  // zizmor: 0 = no findings, 1 = internal ERROR (NOT findings!), 10/11/12/13/14 = findings by
  // highest severity. Exit 1 must therefore be treated as a failure, not an empty-but-ok run.
  // ADR-0010: --no-config so the scanned repo's zizmor.yml / .github/zizmor.yml is not read.
  //
  // zizmor exits 3 ("fatal: no audit was performed / error: no inputs collected") on a repo with
  // no workflow, composite action or dependabot file — most repos.
  // That is "nothing to audit", not a failed scan: nothingToScan decides it before
  // spawning, and nothingScannedExit maps the exact exit-3 message as a second line of defence.
  zizmor: {
    kind: 'path',
    argv: (p) => ['zizmor', '--no-config', '--format', 'json', p],
    okExit: (s) => s === 0 || (s >= 10 && s <= 14),
    nothingToScan: (cwd) => (hasZizmorCandidate(cwd) ? null : ZIZMOR_NOTHING_NOTE),
    nothingScannedExit: zizmorNothingScannedExit,
  },
  // osv-scanner v2.7.1 (spec 2026-12-09 §B): known malicious packages (MAL-) in the lockfiles.
  // --offline: the dependency list never leaves the machine; --download-offline-databases fetches
  // only the DBs of the ecosystems the lockfiles use into OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY.
  // --no-resolve: no registry lookups. ADR-0010: --no-ignore so the repo's .gitignore cannot hide a
  // lockfile, and --config <empty scratch file> so the repo's osv-scanner.toml (any directory) cannot
  // filter packages or vulnerabilities out.
  // Exits: 0 nothing found, 1 found, 128 no package sources (ran with a note only when stderr says
  // exactly that), 127 and others FAILED (127 also prints {"results":[]} when the DB is missing).
  // stderr extraction errors FAIL the run whatever the exit (§B4). No own timeoutMs: the DB download
  // is bounded by the default path cap, like trivy's.
  osv_scanner: {
    kind: 'path',
    setup: (scratch) => writeFileSync(join(scratch, OSV_OWN_CONFIG), ''),
    argv: (p, _profile, _env, _cwd, scratch) => {
      // fail closed: without the scratch dir osv-scanner would read the repo's osv-scanner.toml.
      if (scratch === undefined) throw new Error('osv-scanner argv needs the scanner scratch dir (ADR-0010)');
      return [
        'osv-scanner', 'scan', 'source', '-r', '--offline', '--download-offline-databases', '--no-resolve', '--no-ignore',
        '--config', join(scratch, OSV_OWN_CONFIG),
        '--format', 'json', '--output-file', REPORT_PATH,
        p,
      ];
    },
    env: osvEnv,
    reportFile: true,
    okExit: (s) => s === 0 || s === 1,
    nothingScannedExit: osvNothingScannedExit,
    stderrVerdict: osvStderrVerdict,
    report: relativizeOsvReport,
    missingBinarySkip: (profile) => (profile.scanners.osv_scanner.implicit === true ? OSV_NOT_INSTALLED_NOTE : null),
  },
  nuclei: {
    kind: 'url',
    env: (parent) => pickEnv(parent, ['NUCLEI_TEMPLATES_DIR']),
    argv: (u, _profile, env) => {
      // ADR-0003 §7: out-of-band interactsh callbacks are ALWAYS disabled (-ni). There is
      // deliberately no config switch to re-enable them. -duc skips template auto-update at
      // scan time; templates are pinned into the image (ADR-0002) at NUCLEI_TEMPLATES_DIR.
      const argv = ['nuclei', '-silent', '-jsonl', '-ni', '-duc'];
      const templatesDir = env.NUCLEI_TEMPLATES_DIR;
      if (templatesDir) argv.push('-t', templatesDir);
      argv.push('-u', u);
      return argv;
    },
    // nuclei exits 0 on a completed scan whether or not templates matched; non-zero is an error.
    okExit: (s) => s === 0,
    // nuclei streams one JSON line per match and prints nothing on a clean scan, so empty
    // stdout here is a real zero-findings result, not a crashed run.
    allowEmpty: true,
  },
};

/**
 * Build a git env that carries an Authorization header when `tokenEnvName` names a non-empty
 * env var. The token is injected via GIT_CONFIG_* as an `http.extraHeader`, so it never appears
 * in argv, the remote URL, or error output. Also disables the terminal auth prompt.
 * Shared by the repo-clone path and the git-backed store so both handle tokens identically.
 */
export function gitAuthEnv(
  baseEnv: NodeJS.ProcessEnv,
  tokenEnvName: string | null | undefined,
): NodeJS.ProcessEnv {
  const gitEnv: NodeJS.ProcessEnv = { ...baseEnv, GIT_TERMINAL_PROMPT: '0' };
  const token = tokenEnvName ? baseEnv[tokenEnvName] : undefined;
  if (token) {
    const basic = Buffer.from(`x-access-token:${token}`).toString('base64');
    gitEnv.GIT_CONFIG_COUNT = '1';
    gitEnv.GIT_CONFIG_KEY_0 = 'http.extraHeader';
    gitEnv.GIT_CONFIG_VALUE_0 = `Authorization: Basic ${basic}`;
  }
  return gitEnv;
}

export interface ResolvedRepo {
  /** Absolute path scanners run in. */
  path: string;
  /** Removes the clone temp dir; no-op for local paths. */
  cleanup: () => void;
}

/** What `git clone` of the scan target is run with (ADR-0010 Amendment 1). */
export interface CloneInvocation {
  /** argv for `git` (no credential in it). */
  args: string[];
  /** The full child env: allowlist + git isolation + (optionally) the host-scoped auth header. */
  env: NodeJS.ProcessEnv;
}

/**
 * Parse `target.repo.url` and return its origin as git's `http.<url>.*` key prefix
 * (`https://host[:port]/`). Only https is accepted: the clone token must never travel over
 * cleartext http, and other transports (ssh, file, ext, git) are refused by the protocol allowlist.
 */
export function cloneOrigin(url: string): string {
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    throw new Error('target.repo.url is not a valid URL (ADR-0010: only https:// clone URLs are supported)');
  }
  if (u.protocol !== 'https:') {
    throw new Error(`target.repo.url must use https (ADR-0010 Amendment 1): got ${u.protocol}`);
  }
  return 'https://' + u.host + '/';
}

/**
 * Build the `git clone` of the scan target (ADR-0010 Amendment 1). The scanned repository is
 * untrusted, and the clone carries the target token, so:
 * - the env is the scanner allowlist (`buildScannerEnv`) with HOME in a scratch dir, plus
 *   GIT_CONFIG_NOSYSTEM / GIT_CONFIG_GLOBAL=/dev/null: no system/global/user config — no
 *   globally installed git-lfs filter, credential helper, `url.<x>.insteadOf` or init template;
 * - git-lfs is off (GIT_LFS_SKIP_SMUDGE and empty `filter.lfs.*`), so a `.lfsconfig` in the
 *   target cannot point an LFS download (with the header) at another host;
 * - submodules are not cloned, only the https transport is allowed, redirects are not followed;
 * - the token goes in as `http.<target origin>.extraHeader` through GIT_CONFIG_* env vars (not
 *   argv), so git attaches it only to requests whose URL is on the target's scheme+host+port.
 */
export function buildCloneInvocation(
  repo: Profile['target']['repo'] & { url: string },
  dir: string,
  parentEnv: NodeJS.ProcessEnv,
  scratch: Pick<ScannerScratch, 'home' | 'tmp'>,
): CloneInvocation {
  const origin = cloneOrigin(repo.url);
  const args = [
    '-c', 'protocol.allow=never',
    '-c', 'protocol.https.allow=always',
    '-c', 'http.followRedirects=false',
    '-c', 'credential.helper=',
    '-c', 'core.hooksPath=/dev/null',
    '-c', 'filter.lfs.smudge=',
    '-c', 'filter.lfs.process=',
    '-c', 'filter.lfs.required=false',
    'clone', '--depth', '1', '--no-recurse-submodules',
  ];
  if (repo.branch) args.push('--branch', repo.branch);
  args.push('--', repo.url, dir);

  const env = buildScannerEnv(parentEnv, scratch, {
    ...pickEnv(parentEnv, ['GIT_SSL_CAINFO', 'GIT_SSL_CAPATH']),
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_TERMINAL_PROMPT: '0',
    GIT_LFS_SKIP_SMUDGE: '1',
  });
  const token = repo.token_env ? parentEnv[repo.token_env] : undefined;
  if (token) {
    const basic = Buffer.from(`x-access-token:${token}`).toString('base64');
    env.GIT_CONFIG_COUNT = '1';
    env.GIT_CONFIG_KEY_0 = `http.${origin}.extraHeader`;
    env.GIT_CONFIG_VALUE_0 = `Authorization: Basic ${basic}`;
  }
  return { args, env };
}

/**
 * git stderr of a clone that failed before reaching the server or mid-transfer — the network, not
 * the repo, auth or branch. A runner that cannot reach
 * github.com for a while ("Failed to connect to github.com port 443 ... Couldn't connect to server")
 * would fail the whole scan job. Only these are retried (store clone and scan-target clone); auth/404/branch errors fail at once.
 */
const TRANSIENT_GIT_NETWORK =
  /Failed to connect to|Couldn't connect to server|Could not resolve host|Connection timed out|Operation timed out|Connection reset by peer|The requested URL returned error: (?:5\d\d|429)|RPC failed;(?! HTTP 4\d\d)|early EOF|unexpected disconnect/i;

/** Waits before the 2nd and 3rd clone attempt (3 attempts in all) — store clone and target clone. */
export const CLONE_RETRY_DELAYS_MS: readonly number[] = [15_000, 45_000];

/** An HTTP 4xx other than 429 anywhere in the stderr: auth / not found — never retried, whatever follows. */
const GIT_HTTP_CLIENT_ERROR = /RPC failed; HTTP 4(?!29)\d\d|returned error: 4(?!29)\d\d/;

export function isTransientGitNetworkError(stderr: string): boolean {
  if (GIT_HTTP_CLIENT_ERROR.test(stderr)) return false;
  return TRANSIENT_GIT_NETWORK.test(stderr);
}

export const blockingSleep = (ms: number): void => {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
};

/** The URL without `user:password@` (a credential an operator may have written into it). */
function redactUrlUserinfo(url: string): string {
  try {
    const u = new URL(url);
    if (!u.username && !u.password) return url;
    u.username = '';
    u.password = '';
    return u.toString();
  } catch {
    return '(unparseable url)';
  }
}

/**
 * Resolve the repo target to a local directory. When `repo.url` is set, performs a shallow
 * clone (honouring `branch`) built by `buildCloneInvocation`: isolated env, no LFS, no
 * submodules, https only, and the token from `token_env` sent only to the target URL's host —
 * never in argv, the clone URL, or error output.
 */
export function resolveRepoTarget(
  repo: Profile['target']['repo'],
  env: NodeJS.ProcessEnv = process.env,
  sleep: (ms: number) => void = blockingSleep,
): ResolvedRepo {
  if (!repo.url) {
    return { path: resolve(repo.path ?? '.'), cleanup: () => {} };
  }
  // A clone that failed on the network (not auth/404) is retried in a fresh dir (3 attempts).
  for (let attempt = 0; ; attempt++) {
    const res = cloneRepoTargetOnce(repo, repo.url, env);
    if ('path' in res) return res;
    const delay = CLONE_RETRY_DELAYS_MS[attempt];
    if (!res.transient || delay === undefined) throw new Error(res.message);
    process.stderr.write(`warning: ${res.message} — retrying in ${delay / 1000}s (attempt ${attempt + 2} of ${CLONE_RETRY_DELAYS_MS.length + 1})\n`);
    sleep(delay);
  }
}

function cloneRepoTargetOnce(
  repo: Profile['target']['repo'],
  url: string,
  env: NodeJS.ProcessEnv,
): ResolvedRepo | { transient: boolean; message: string } {
  const dir = mkdtempSync(join(tmpdir(), 'secscan-clone-'));
  const scratch = createScannerScratch('git-clone');
  let proc: SpawnSyncReturns<string>;
  try {
    const inv = buildCloneInvocation({ ...repo, url }, dir, env, scratch);
    proc = spawnSync('git', inv.args, { encoding: 'utf8', env: inv.env, cwd: scratch.tmp });
  } catch (e) {
    rmSync(dir, { recursive: true, force: true });
    throw e;
  } finally {
    scratch.cleanup();
  }
  if (proc.error || proc.status !== 0) {
    rmSync(dir, { recursive: true, force: true });
    const detail = proc.error ? proc.error.message : (proc.stderr ?? '').trim().slice(0, 400);
    return {
      transient: !proc.error && isTransientGitNetworkError(proc.stderr ?? ''),
      message: `git clone failed for ${redactUrlUserinfo(url)}: ${detail}`,
    };
  }
  return { path: dir, cleanup: () => rmSync(dir, { recursive: true, force: true }) };
}

const MAX_SCANNER_OUTPUT = 64 * 1024 * 1024;

/**
 * Real subprocess executor. `repoPath` is the already-resolved absolute repo directory;
 * path-kind scanners run with cwd=repoPath and are handed `'.'` as the target argument,
 * so finding paths stay repo-relative and relative config paths are never doubled.
 */
/**
 * Wall-clock cap for a path scanner that declares none. Without it a hung
 * scanner can sit in `secscan run` with no output until the CI job timeout kills the whole job,
 * losing every scanner's result. A scanner past this cap is killed (SIGKILL) and reported FAILED
 * with the reason, and the other scanners' results are kept. 15 minutes for one scanner is far
 * above a typical full repo scan with every scanner together.
 */
export const DEFAULT_PATH_SCANNER_TIMEOUT_MS = 15 * 60_000;

export interface RealExecutorOptions {
  /** Override DEFAULT_PATH_SCANNER_TIMEOUT_MS (tests). */
  pathScannerTimeoutMs?: number;
}

export function realExecutor(
  repoPath: string,
  env: NodeJS.ProcessEnv = process.env,
  options: RealExecutorOptions = {},
): ScanExecutor {
  const pathCap = options.pathScannerTimeoutMs ?? DEFAULT_PATH_SCANNER_TIMEOUT_MS;
  return {
    async run(scanner, profile): Promise<ScanExecResult> {
      // ZAP is a daemon, not a CLI binary, so it has no SCANNER_CMDS entry; the generic
      // "no runner wired" skip would silently drop DAST even when configured.
      // Drive the daemon over its REST API instead; the context is generated from the allowlist
      // (ADR-0003 §7). When no daemon endpoint is wired (unit/E2E tier, no compose), skip with a
      // reason that names ZAP and the deferral, not the misleading generic message.
      if (scanner === 'zap') {
        return runZapExecutor(profile, env);
      }
      // Prowler scans an AWS account, not the repo or a URL, so it bypasses the generic
      // argv/exit-code machinery: its runner owns credential discipline, the OCSF report
      // file pickup, and the per-scope partial-failure accounting.
      if (scanner === 'prowler') {
        return runProwlerScan(profile, env);
      }
      // install_guard reads the repo's workflow files in-process (no binary, no child process), so it is
      // not in SCANNER_CMDS. It gets the same refusal of an unreadable or empty target as the path
      // scanners below, before anything is read (spec 2026-12-09 §C1).
      if (scanner === 'install_guard') {
        const cwd = repoPath;
        try {
          readdirSync(cwd);
        } catch (e) {
          const detail = e instanceof Error ? e.message : String(e);
          return { scanner, ok: false, failedReason: `scan target ${cwd} is unreadable (treating as an empty scan): ${detail}` };
        }
        if (!hasScannableFile(cwd)) {
          return { scanner, ok: false, failedReason: `scan target ${cwd} is empty (no scannable files); refusing to report a clean scan` };
        }
        return runInstallGuard(cwd);
      }
      const cmd = SCANNER_CMDS[scanner];
      if (!cmd) {
        return { scanner, ok: false, skippedReason: 'no runner wired for this scanner' };
      }
      const urlTargets = profile.target.urls;
      if (cmd.kind === 'url' && urlTargets.length === 0) {
        return { scanner, ok: false, skippedReason: 'no target configured' };
      }
      // `cwd` here is the directory the pre-spawn checks inspect (the repo for path scanners).
      const cwd = cmd.kind === 'path' ? repoPath : process.cwd();
      // A scanner pointed at a directory with nothing to see must FAIL, not
      // report a clean scan — a false "0 findings" diffs the baseline and marks everything
      // "resolved". Checked per scanner (path-kind only; url-kind scanners have no directory).
      if (cmd.kind === 'path') {
        try {
          readdirSync(cwd);
        } catch (e) {
          const detail = e instanceof Error ? e.message : String(e);
          return { scanner, ok: false, failedReason: `scan target ${cwd} is unreadable (treating as an empty scan): ${detail}` };
        }
        // The working-tree "no scannable files" check applies only to scanners
        // that read the working tree. gitleaks scans git HISTORY, where a commit that deleted every
        // file leaves an empty working tree but keeps secrets in history — FAILing it on an empty
        // tree would skip a scan that must run. For history scanners, the git-repo validity check
        // (preflight) below is the scannability gate instead.
        if (!cmd.scansHistory && !hasScannableFile(cwd)) {
          return { scanner, ok: false, failedReason: `scan target ${cwd} is empty (no scannable files); refusing to report a clean scan` };
        }
        const preflightReason = cmd.preflight?.(cwd);
        if (preflightReason) {
          return { scanner, ok: false, failedReason: preflightReason };
        }
        const nothingNote = cmd.nothingToScan?.(cwd);
        if (nothingNote) {
          return { scanner, ok: true, raw: '', note: nothingNote };
        }
      }
      // ADR-0010: every scanner child runs with a per-scanner scratch dir as HOME/TMPDIR and an
      // allowlisted env — never `env` itself, which holds the job's tokens.
      const scratch = createScannerScratch(scanner);
      try {
        // ADR-0010 Amendment 2: the target (and only it) is a safe.directory for the git the
        // scanner runs, so a checkout owned by another uid (a Linux bind mount) is not refused.
        if (cmd.kind === 'path') writeSafeDirectories(scratch.home, targetGitDirs(cwd));
        const timeoutMs = cmd.timeoutMs ?? (cmd.kind === 'path' ? pathCap : undefined);
        return runInScratch(scanner, cmd, profile, env, cwd, urlTargets, scratch.dir, buildScannerEnv(env, scratch, cmd.env?.(env) ?? {}), timeoutMs);
      } finally {
        scratch.cleanup();
      }
    },
  };
}

/**
 * One scanner run inside its scratch dir (ADR-0010). `childEnv` is the only env the spawned
 * process sees. Path scanners normally run with cwd = repo and target '.'; `runOutsideTarget`
 * scanners run in the scratch dir with the absolute repo path; `stage` scanners run in a staged
 * copy of only their input files.
 */
function runInScratch(
  scanner: ScannerId,
  cmd: ScannerCmd,
  profile: Profile,
  env: NodeJS.ProcessEnv,
  cwd: string,
  urlTargets: string[],
  scratchDir: string,
  childEnv: NodeJS.ProcessEnv,
  timeoutMs: number | undefined,
): ScanExecResult {
  let spawnCwd = cwd;
  let targets = cmd.kind === 'path' ? ['.'] : urlTargets;
  if (cmd.kind === 'path' && cmd.runOutsideTarget) {
    spawnCwd = join(scratchDir, 'work');
    mkdirSync(spawnCwd);
    targets = [cwd];
  }
  try {
    if (cmd.kind === 'path' && cmd.stage) {
      const stageDir = join(scratchDir, 'stage');
      mkdirSync(stageDir);
      if (cmd.stage(cwd, stageDir, profile, childEnv)) spawnCwd = stageDir;
    }
    cmd.setup?.(scratchDir, profile);
  } catch (e) {
    const detail = e instanceof Error ? e.message : String(e);
    return { scanner, ok: false, failedReason: `cannot prepare the isolated scanner input (ADR-0010): ${detail}` };
  }
  const okExit = cmd.okExit ?? ((s: number) => s === 0);
  const chunks: string[] = [];
  let nothingScannedNote: string | null = null;
  // Notes from stderrVerdict (files the operator's exclude_paths leaves out), added to the ran result.
  const stderrNotes: string[] = [];
  // Entries the tool must skip (checkov): found before the run, plus files it crashes on.
  const excluded: CheckovExclusion[] = cmd.kind === 'path' && cmd.excludeBeforeRun ? cmd.excludeBeforeRun(cwd) : [];
  if (excluded.length > CHECKOV_MAX_EXCLUSIONS) {
    return {
      scanner,
      ok: false,
      failedReason: `too many files the scanner cannot open (dangling or out-of-repo symlinks, special files), not running it: ${excluded.length} > ${CHECKOV_MAX_EXCLUSIONS}`,
    };
  }
  // One wall-clock cap for the scanner, re-runs included.
  const deadline = timeoutMs !== undefined ? Date.now() + timeoutMs : undefined;
  for (const target of targets) {
    let proc: SpawnSyncReturns<string>;
    let bin: string | undefined;
    let fileReport: string | null = null;
    for (let attempt = 0; ; attempt++) {
      // argv first: a throw here must not leave a temp dir behind.
      const argv = cmd.argv(target, profile, env, cwd, scratchDir, excluded.map((x) => join(cwd, x.path)));
      bin = argv[0];
      const remaining = deadline !== undefined ? deadline - Date.now() : undefined;
      if (remaining !== undefined && remaining <= 0) {
        return { scanner, ok: false, failedReason: `${bin} exceeded the ${timeoutMs}ms timeout and was killed` };
      }
      const rawArgs = argv.slice(1);
      const reportDir = cmd.reportFile ? mkdtempSync(join(tmpdir(), 'secscan-report-')) : null;
      // Read and remove the temp report right away, so every return path below leaves no file
      // behind — including a throw from spawn or the read itself (try/finally).
      fileReport = null;
      try {
        const reportPath = reportDir ? join(reportDir, 'report.json') : null;
        const args = reportPath ? rawArgs.map((a) => (a === REPORT_PATH ? reportPath : a)) : rawArgs;
        proc = spawnSync(bin!, args, {
          cwd: spawnCwd,
          encoding: 'utf8',
          maxBuffer: MAX_SCANNER_OUTPUT,
          // ADR-0010: the allowlisted child env, never the parent's.
          env: childEnv,
          // Every path scanner is bounded (its own cap, else DEFAULT_PATH_SCANNER_TIMEOUT_MS); url
          // scanners only when they declare one. SIGKILL: a hung tool may ignore SIGTERM, and
          // spawnSync would then block past the cap. Grandchildren are not waited for.
          timeout: remaining,
          killSignal: 'SIGKILL',
        });
        if (reportPath) fileReport = existsSync(reportPath) ? readFileSync(reportPath, 'utf8') : '';
      } finally {
        if (reportDir) removeBestEffort(reportDir);
      }
      // The tool crashed on files it names (checkov): skip them and run it again.
      if (
        cmd.crashedOn &&
        attempt < CHECKOV_MAX_CRASH_RETRIES &&
        !proc.error &&
        proc.signal == null &&
        proc.status != null &&
        !okExit(proc.status)
      ) {
        const fresh = cmd.crashedOn(proc.stderr ?? '', cwd).filter((x) => !excluded.some((e) => e.path === x.path));
        if (fresh.length > 0) {
          excluded.push(...fresh);
          continue;
        }
      }
      break;
    }
    if (proc.error) {
      // spawnSync sets error.code === 'ETIMEDOUT' (and SIGKILLs the child) when timeoutMs
      // elapses. Name the deadline so the scan gap reads as "hung scanner" not "missing binary".
      if ((proc.error as NodeJS.ErrnoException).code === 'ETIMEDOUT') {
        return { scanner, ok: false, failedReason: `${bin} exceeded the ${timeoutMs}ms timeout and was killed` };
      }
      // A scanner the operator did not ask for by name (osv_scanner on by default with its key left
      // out, §D2) is skipped with a note when its binary is not installed.
      const skip = (proc.error as NodeJS.ErrnoException).code === 'ENOENT' ? cmd.missingBinarySkip?.(profile) : null;
      if (skip) return { scanner, ok: false, skippedReason: skip };
      // A configured scanner whose binary is missing/unspawnable is a scan gap,
      // not a benign skip. Report FAILED (reason names the binary) so the baseline is kept and
      // the run exits 2 — a disappeared scanner must not read as "clean".
      return { scanner, ok: false, failedReason: `cannot run ${bin}: ${proc.error.message}` };
    }
    // A signal kill leaves proc.status === null. Coercing that to 0 (`status ?? 0`) would pass
    // most okExit sets and report an OOM/SIGSEGV/SIGTERM mid-scan as a clean run. Treat any signal termination as FAILED before touching stdout —
    // a process that died by signal never wrote a trustworthy report.
    if (proc.signal != null || proc.status == null) {
      const stderrSnippet = (proc.stderr ?? '').trim().slice(0, 400);
      const how = proc.signal != null ? `killed by ${proc.signal}` : 'exited with no status';
      return {
        scanner,
        ok: false,
        failedReason: `${bin} ${how}${stderrSnippet ? `: ${stderrSnippet}` : ''}`,
      };
    }
    // Validate the exit code BEFORE trusting stdout. A code outside the tool's
    // acceptable set means it crashed; any bytes it flushed are partial/garbage and must
    // not reach the adapter. Report FAILED (baseline kept, run exits 2).
    const status = proc.status;
    // stderr that says part of the input was not read outranks the exit code (osv-scanner keeps 0/1/128).
    const verdict = cmd.stderrVerdict?.(proc.stderr ?? '', cwd, profile);
    if (verdict && 'failed' in verdict) return { scanner, ok: false, failedReason: verdict.failed };
    if (verdict) stderrNotes.push(verdict.note);
    if (!okExit(status) && !(verdict?.acceptExit?.includes(status) ?? false)) {
      const nothing = cmd.nothingScannedExit?.(status, proc.stderr ?? '');
      if (nothing) {
        nothingScannedNote = nothing;
        continue;
      }
      const stderrSnippet = (proc.stderr ?? '').trim().slice(0, 400);
      return {
        scanner,
        ok: false,
        failedReason: `${bin} exited ${status}${stderrSnippet ? `: ${stderrSnippet}` : ''}`,
      };
    }
    // An exit code that ASSERTS findings (gitleaks 1) paired with an empty report is
    // a contradiction — the same code is returned for a partial scan that saw nothing. Trust
    // neither side; FAIL so the baseline is kept instead of diffed against a phantom clean run.
    let reportText = fileReport !== null ? fileReport : (proc.stdout ?? '');
    const trimmedReport = reportText.trim();
    if (cmd.findingsExit?.(status) && isEmptyReport(trimmedReport)) {
      return {
        scanner,
        ok: false,
        failedReason: `${bin} exited ${status} (a findings exit code) but the report is empty — partial or unreadable scan, output untrustworthy`,
      };
    }
    if (trimmedReport.length > 0 && cmd.report) {
      try {
        reportText = cmd.report(reportText, cwd, status);
      } catch (e) {
        return { scanner, ok: false, failedReason: e instanceof Error ? e.message : String(e) };
      }
    }
    if (trimmedReport.length > 0) chunks.push(reportText);
  }
  const withNotes = (note: string | null): string | undefined => {
    const all = [...(note === null ? [] : [note]), ...stderrNotes];
    return all.length > 0 ? all.join('; ') : undefined;
  };
  // Empty stdout is only a legitimate "zero findings" result for streaming
  // matchers that go silent on a clean scan (allowEmpty, e.g. nuclei). For every other tool an
  // empty report after an acceptable exit means the process died before writing — FAIL so the
  // baseline is kept instead of being overwritten with a false "0 findings".
  if (chunks.length === 0 && nothingScannedNote !== null) {
    return { scanner, ok: true, raw: '', note: withNotes(nothingScannedNote)! };
  }
  if (chunks.length === 0 && !cmd.allowEmpty) {
    const bin = cmd.argv(targets[0]!, profile, env, cwd, scratchDir)[0];
    return {
      scanner,
      ok: false,
      failedReason: `${bin} produced no output on an accepted exit (expected a report; treating as a crashed run)`,
    };
  }
  // The scanner ran correctly (acceptable exit for every target). For allowEmpty
  // tools empty output is a real zero-findings result — return ok with raw='' so the baseline
  // is diffed, not carried forward as if the scan never ran.
  if (excluded.length > 0) {
    return { scanner, ok: true, raw: chunks.join('\n'), note: withNotes(checkovExclusionNote(excluded))!, partial: true };
  }
  const note = withNotes(null);
  return note === undefined ? { scanner, ok: true, raw: chunks.join('\n') } : { scanner, ok: true, raw: chunks.join('\n'), note };
}

/**
 * Drive the OWASP ZAP daemon for a `zap` scan. Reachability of the daemon is signalled
 * by `ZAP_API_URL` (set only on the `secscan-dast` compose service). Without it — this job's
 * unit/E2E tier, which has no Java daemon — report an honest ZAP-specific skip so the run keeps
 * the baseline rather than falsely claiming DAST ran. Actual execution is exercised by the
 * integration compose run (docker/compose.yaml).
 */
async function runZapExecutor(profile: Profile, env: NodeJS.ProcessEnv): Promise<ScanExecResult> {
  const targets = profile.target.urls;
  if (targets.length === 0) {
    return { scanner: 'zap', ok: false, skippedReason: 'no target configured' };
  }
  const apiBase = env.ZAP_API_URL;
  if (!apiBase) {
    return {
      scanner: 'zap',
      ok: false,
      skippedReason: 'ZAP daemon unavailable (ZAP_API_URL unset); DAST deferred to the integration compose run',
    };
  }
  const fetchImpl: ZapFetch = (url) => (globalThis.fetch as unknown as ZapFetch)(url);
  try {
    const raw = await runZapScan(targets, profile.allowlist.hosts, { apiBase, fetchImpl });
    return { scanner: 'zap', ok: true, raw };
  } catch (e) {
    const detail = e instanceof Error ? e.message : String(e);
    return { scanner: 'zap', ok: false, failedReason: `ZAP daemon run failed: ${detail}` };
  }
}

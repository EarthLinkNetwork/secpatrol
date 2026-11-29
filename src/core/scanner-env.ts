// Scanner child-process environment and scratch space (ADR-0010).
//
// Every scanner subprocess secscan spawns (semgrep, gitleaks, trivy, checkov, zizmor, the npm
// audit family, nuclei, prowler and its python3 helpers) gets its environment from
// `buildScannerEnv` — never the parent's. The parent (the secscan CLI) holds the clone token,
// the issue/reports tokens and anything else the job injected; a scanner reads config and
// content that the scanned repository controls, so whatever it can see, a person who can push
// to that repository can try to read. The child env is therefore an ALLOWLIST: a few variables
// a process needs to run at all, HOME/TMPDIR/XDG dirs pointing into a per-scanner scratch dir,
// plus only the variables a scanner declares it needs (`extra`). Nothing else passes.
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, join } from 'node:path';

/**
 * Parent variables every scanner may see. None of them carries a credential by convention:
 * PATH to find the binary, locale/TZ, proxy settings (needed to reach advisory DBs and rule
 * registries from behind a proxy) and CA bundle paths. Anything not listed here or in a
 * scanner's own `extra` is dropped.
 */
export const BASE_ENV_PASSTHROUGH: readonly string[] = [
  'PATH',
  'LANG',
  'LC_ALL',
  'LC_CTYPE',
  'TZ',
  'HTTP_PROXY',
  'HTTPS_PROXY',
  'NO_PROXY',
  'http_proxy',
  'https_proxy',
  'no_proxy',
  'SSL_CERT_FILE',
  'SSL_CERT_DIR',
  'NODE_EXTRA_CA_CERTS',
  'REQUESTS_CA_BUNDLE',
  'CURL_CA_BUNDLE',
];

export interface ScannerScratch {
  /** Root of the per-scanner scratch dir (removed by cleanup). */
  dir: string;
  /** HOME for the child: empty, so no user-level tool config (~/.checkov.yaml, ~/.npmrc, ...) is read. */
  home: string;
  /** TMPDIR for the child. */
  tmp: string;
  /** Removes the whole scratch dir. Idempotent. */
  cleanup: () => void;
}

/** Create a fresh per-scanner scratch dir with empty home/ and tmp/ inside it. */
export function createScannerScratch(label: string): ScannerScratch {
  const safe = label.replace(/[^A-Za-z0-9_-]/g, '_');
  const dir = mkdtempSync(join(tmpdir(), `secscan-scanner-${safe}-`));
  const home = join(dir, 'home');
  const tmp = join(dir, 'tmp');
  mkdirSync(home);
  mkdirSync(tmp);
  return { dir, home, tmp, cleanup: () => removeBestEffort(dir) };
}

/**
 * ADR-0010 Amendment 2: write `<home>/.gitconfig` listing exactly `dirs` as `safe.directory`, so the
 * git a scanner runs (gitleaks' `git log`, semgrep's `git ls-files`) reads a target owned by another
 * uid. Only absolute paths without a newline or `*` are written. Nothing is written when no
 * path qualifies. `home` is the scanner's own scratch HOME, so no other setting is in that file.
 */
export function writeSafeDirectories(home: string, dirs: readonly string[]): void {
  // `*` is refused anywhere: git reads `*` as "every repo" and a trailing `/*` as "everything below".
  const ok = [...new Set(dirs)].filter((d) => d.startsWith('/') && !/[\r\n\0*]/.test(d));
  if (!ok.length) return;
  const quote = (d: string): string => `"${d.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;
  writeFileSync(join(home, '.gitconfig'), `[safe]\n${ok.map((d) => `\tdirectory = ${quote(d)}\n`).join('')}`, { mode: 0o600 });
}

/**
 * Remove a temp dir without ever throwing. A scanner killed at its time cap can leave a grandchild
 * still writing into its scratch dir, and rmSync then fails with ENOTEMPTY; that must not replace
 * the scanner's FAILED result with an exception that ends the whole run. Retries a few times, then leaves the dir behind with a warning (the runner's temp
 * space is per job).
 */
export function removeBestEffort(dir: string): void {
  try {
    rmSync(dir, { recursive: true, force: true, maxRetries: 3, retryDelay: 100 });
  } catch (e) {
    const code = (e as NodeJS.ErrnoException).code ?? 'error';
    process.stderr.write(`warning: could not remove the temp dir ${basename(dir)} (${code}); leaving it\n`);
  }
}

/**
 * The child environment for a scanner: BASE_ENV_PASSTHROUGH copied from `parent` (when set),
 * HOME/TMPDIR/XDG_* pointing into `scratch`, then `extra` (the scanner's declared needs).
 * `extra` entries with an undefined or empty value are omitted.
 */
export function buildScannerEnv(
  parent: NodeJS.ProcessEnv,
  scratch: Pick<ScannerScratch, 'home' | 'tmp'>,
  extra: Record<string, string | undefined> = {},
): NodeJS.ProcessEnv {
  const child: NodeJS.ProcessEnv = {};
  for (const k of BASE_ENV_PASSTHROUGH) {
    const v = parent[k];
    if (v !== undefined && v !== '') child[k] = v;
  }
  child.HOME = scratch.home;
  child.TMPDIR = scratch.tmp;
  child.TMP = scratch.tmp;
  child.TEMP = scratch.tmp;
  child.XDG_CONFIG_HOME = join(scratch.home, '.config');
  child.XDG_CACHE_HOME = join(scratch.home, '.cache');
  child.XDG_DATA_HOME = join(scratch.home, '.local', 'share');
  for (const [k, v] of Object.entries(extra)) {
    if (v !== undefined && v !== '') child[k] = v;
  }
  return child;
}

/** Copy the named parent variables (operator settings a scanner documents it needs). */
export function pickEnv(parent: NodeJS.ProcessEnv, names: readonly string[]): Record<string, string | undefined> {
  const out: Record<string, string | undefined> = {};
  for (const k of names) out[k] = parent[k];
  return out;
}

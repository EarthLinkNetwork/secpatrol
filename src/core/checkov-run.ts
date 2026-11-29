// checkov run helpers: the files secpatrol keeps checkov away from, and how they are named on
// the checkov command line. checkov 3.4.1 can crash within seconds — (a) a k8s check raises on
// a malformed manifest, (b) the openapi runner raises FileNotFoundError on a dangling symlink —
// and on Linux, where checkov runs its frameworks in forked workers, the crashed parent then
// waits forever for the other workers, so the scan sits until the 15-minute cap kills it: the
// crash is logged a few seconds in, then every process sleeps with no CPU. With the offending
// files skipped the scan finishes normally, with identical findings in fork and thread mode.
//
// Everything here is decided by secpatrol from the file tree and checkov's own error lines —
// never from a config file in the scanned repo (ADR-0010).
import { lstatSync, readdirSync, realpathSync, statSync } from 'node:fs';
import { join, relative, sep } from 'node:path';

/** A repo file checkov is told to skip, with the reason shown in the report note. */
export interface CheckovExclusion {
  /** Repo-relative path ('/'-separated). */
  path: string;
  reason: string;
}

/** Retries after checkov crashes on a file (each retry skips the files it crashed on). */
export const CHECKOV_MAX_CRASH_RETRIES = 3;

/** Directory entries walked looking for unsafe links before giving up (bounds the walk). */
const MAX_WALK_ENTRIES = 200_000;

/**
 * Most files secpatrol hands checkov as --skip-path values. checkov tests every pattern against
 * every walked entry, and each value is an argv token, so beyond this the run is FAILED with the
 * count instead of risking E2BIG or a run that crawls.
 */
export const CHECKOV_MAX_EXCLUSIONS = 1_000;

/**
 * Directory names checkov 3.4.1 never walks (base_runner.py: CKV_IGNORED_DIRECTORIES default,
 * which the scanner env does not override). Not walked here either.
 */
const CHECKOV_IGNORED_DIRS = new Set(['node_modules', '.terraform', '.serverless']);

/** Characters Python's `re.escape` escapes (3.7+); escaping exactly these is always valid. */
const PY_REGEX_SPECIAL = new Set('()[]{}?*+-|^$\\.&~# \t\n\r\v\f'.split(''));

/** Python-`re` escape of a literal string (checkov compiles each --skip-path with `re`). */
export function pythonRegexEscape(s: string): string {
  let out = '';
  for (const ch of s) out += PY_REGEX_SPECIAL.has(ch) ? `\\${ch}` : ch;
  return out;
}

/**
 * The `--skip-path` value that matches exactly one absolute path. checkov 3.4.1
 * (common/runners/base_runner.py filter_ignored_paths) tests `re.search(pattern, join(root, name))`
 * for every walked entry, where root is under the `--directory` value as given, so the anchored
 * absolute path matches that entry only. It also tests the raw value as a substring; an anchored
 * escaped value (leading `^`) never occurs inside a real path.
 */
export function checkovSkipPathArg(absPath: string): string {
  return `^${pythonRegexEscape(absPath)}$`;
}

function toRepoRel(repoDir: string, p: string): string {
  return relative(repoDir, p).split(sep).join('/');
}

function isInside(root: string, p: string): boolean {
  return p === root || p.startsWith(root.endsWith(sep) ? root : root + sep);
}

/**
 * Entries checkov must not open: dangling symlinks (checkov's openapi runner raises on them and
 * the run crashes), symlinks that resolve outside the repo (checkov would read a host file),
 * symlinks to anything that is not a regular file or a directory, and FIFOs / sockets / device
 * nodes (reading one can block forever). `.git` and the dirs checkov never walks are not walked;
 * symlinked directories are not descended (checkov's os.walk does not follow them either).
 * Bounded to MAX_WALK_ENTRIES entries.
 */
export function findCheckovUnsafeEntries(repoDir: string): CheckovExclusion[] {
  let realRoot: string;
  try {
    realRoot = realpathSync(repoDir);
  } catch {
    return [];
  }
  const out: CheckovExclusion[] = [];
  const stack = [repoDir];
  let seen = 0;
  while (stack.length > 0) {
    const d = stack.pop()!;
    let entries;
    try {
      entries = readdirSync(d, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const e of entries) {
      if (++seen > MAX_WALK_ENTRIES) return out;
      if (e.name === '.git') continue;
      const p = join(d, e.name);
      if (e.isDirectory()) {
        if (!CHECKOV_IGNORED_DIRS.has(e.name)) stack.push(p);
      } else if (e.isSymbolicLink()) {
        let target: string;
        try {
          target = realpathSync(p);
        } catch {
          out.push({ path: toRepoRel(repoDir, p), reason: 'dangling symlink' });
          continue;
        }
        if (!isInside(realRoot, target)) {
          out.push({ path: toRepoRel(repoDir, p), reason: 'symlink to outside the repo' });
          continue;
        }
        try {
          const st = statSync(target);
          if (!st.isFile() && !st.isDirectory()) {
            out.push({ path: toRepoRel(repoDir, p), reason: 'symlink to a special file' });
          }
        } catch {
          out.push({ path: toRepoRel(repoDir, p), reason: 'dangling symlink' });
        }
      } else if (!e.isFile()) {
        // FIFO, socket, character/block device
        try {
          if (!lstatSync(p).isFile()) out.push({ path: toRepoRel(repoDir, p), reason: 'special file' });
        } catch {
          // vanished while walking: nothing for checkov to open
        }
      }
    }
  }
  return out;
}

/**
 * Files checkov 3.4.1 says it crashed on: the log line
 * `<yyyy-mm-dd hh:mm:ss,ms> [<thread>] [ERROR]  Failed to run check <ID> on <file>:<entity>` that
 * base_check.py writes right before re-raising the check's exception (which aborts the whole run).
 * Only whole lines of that exact shape count. `<file>` is the absolute path under `repoDir` for
 * most runners (checkov was given `--directory=<repoDir>`); the terraform runner writes it
 * repo-relative with a leading `/`, so that form is resolved under `repoDir`. The entity name can
 * itself contain `:` (a k8s `system:` role), so the file is the longest `:`-prefix that is an
 * existing entry under `repoDir`; a line naming nothing under it is ignored. One entry per
 * distinct file, with the first check id named for it.
 */
export function checkovCrashedFiles(stderr: string, repoDir: string): CheckovExclusion[] {
  const out: CheckovExclusion[] = [];
  const seen = new Set<string>();
  const re = /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2},\d{3} \[[^\]\r\n]*\] \[ERROR\] {2}Failed to run check (\S+) on (.+?)\r?$/gm;
  for (const m of stderr.matchAll(re)) {
    const checkId = m[1]!;
    const rest = m[2]!;
    let rel: string | null = null;
    for (let i = rest.lastIndexOf(':'); i > 0 && rel === null; i = rest.lastIndexOf(':', i - 1)) {
      const candidate = rest.slice(0, i);
      const forms = isInside(repoDir, candidate) ? [candidate] : candidate.startsWith('/') ? [join(repoDir, candidate)] : [];
      for (const abs of forms) {
        const r = toRepoRel(repoDir, abs);
        if (r === '' || r === '..' || r.startsWith('../')) continue;
        try {
          lstatSync(abs);
          rel = r;
          break;
        } catch {
          // not an entry under the repo: try a shorter prefix
        }
      }
    }
    if (rel === null || seen.has(rel)) continue;
    seen.add(rel);
    out.push({ path: rel, reason: `checkov crashed on it (${checkId})` });
  }
  return out;
}

/** Report note listing the files checkov was told to skip (at most `max` named). */
export function checkovExclusionNote(exclusions: readonly CheckovExclusion[], max = 20): string {
  const shown = exclusions.slice(0, max).map((x) => `${x.path} (${x.reason})`);
  const more = exclusions.length > max ? `; and ${exclusions.length - max} more` : '';
  const n = exclusions.length;
  return `skipped ${n} file${n === 1 ? '' : 's'} checkov cannot scan: ${shown.join('; ')}${more}`;
}

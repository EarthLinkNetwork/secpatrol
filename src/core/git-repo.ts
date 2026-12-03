// Whether gitleaks can read a folder's git history (docs/specs/admin-ui-min.md §10.7). One check, used both
// before gitleaks runs (src/core/exec.ts) and when a project is detected (src/init/wizard.ts detectProject),
// so the admin leaves gitleaks out exactly when a run would fail it.
import { existsSync, readFileSync, statSync } from 'node:fs';
import { join, resolve } from 'node:path';

/**
 * gitleaks scans git HISTORY: handed a directory it cannot resolve as a git repo (no `.git`, or
 * a worktree gitfile whose `gitdir:` target is outside the container mount), it performs a
 * ~0-byte partial scan and reports `[]` — which reads as a false "0 findings"
 * and marks the whole baseline resolved. Returns why the history cannot be read, or null.
 */
export function gitRepoProblem(cwd: string): string | null {
  const gitPath = join(cwd, '.git');
  let st;
  try {
    st = statSync(gitPath);
  } catch {
    return `target ${cwd} is not a git repository (no .git); gitleaks would report an empty partial scan`;
  }
  if (st.isDirectory()) return null;
  // `.git` is a worktree/submodule gitfile — verify its gitdir pointer resolves.
  // Only a regular file is safe to read. A FIFO/socket/device named `.git` lets statSync return
  // (so we reach here) but blocks readFileSync forever waiting for a writer — the preflight would
  // hang and never return FAILED. Anything that is neither a directory nor a regular file cannot be
  // a valid gitfile, so treat it as an unresolvable git repo without ever opening it.
  if (!st.isFile()) {
    return `target ${cwd} has a .git that is neither a directory nor a regular file; gitleaks cannot resolve it as a git repository`;
  }
  let content: string;
  try {
    content = readFileSync(gitPath, 'utf8');
  } catch {
    return `target ${cwd} has an unreadable .git gitfile (cannot verify its gitdir pointer)`;
  }
  const m = /^gitdir:\s*(.+?)\s*$/m.exec(content);
  if (!m) {
    return `target ${cwd} has a .git gitfile without a gitdir pointer`;
  }
  const gitdir = resolve(cwd, m[1]!);
  if (!existsSync(gitdir)) {
    return `target ${cwd} points at gitdir ${gitdir}, which does not exist (worktree checkout whose repository is not mounted)`;
  }
  return null;
}

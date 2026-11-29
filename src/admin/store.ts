// Where the admin keeps its own data (docs/specs/admin-ui-min.md §3.3): <state>/admin/ on the existing
// state volume. Every directory is 0700 and every file 0600; writes are a temp file + rename so a reader
// never sees a half-written file. The CLI's own store layout (<state>/<profile>/) is not touched here.
import { chmodSync, mkdirSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { randomBytes } from 'node:crypto';

export const DIR_MODE = 0o700;
export const FILE_MODE = 0o600;

export function adminStateDir(stateDir: string): string {
  return join(stateDir, 'admin');
}

/** Creates <state>/admin/ (and <state> itself) and forces mode 0700 on the admin folder. */
export function ensureAdminStateDir(stateDir: string): string {
  const dir = adminStateDir(stateDir);
  mkdirSync(dir, { recursive: true, mode: DIR_MODE });
  // mkdir's mode is masked by the umask and ignored for an existing folder; chmod makes it exact.
  chmodSync(dir, DIR_MODE);
  return dir;
}

/** Writes a file atomically with mode 0600: temp file in the same folder, then rename over the target. */
export function writeFileAtomic(path: string, data: string): void {
  const tmp = `${path}.${process.pid}.${randomBytes(6).toString('hex')}.tmp`;
  try {
    writeFileSync(tmp, data, { encoding: 'utf8', mode: FILE_MODE, flag: 'wx' });
    chmodSync(tmp, FILE_MODE);
    renameSync(tmp, path);
  } catch (e) {
    rmSync(tmp, { force: true });
    throw e;
  }
}

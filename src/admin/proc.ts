import type { ChildProcess } from 'node:child_process';

/** SIGKILL to the child's whole process group; the child alone when there is no group (Windows, a stub). */
export function killGroup(child: ChildProcess): void {
  if (process.platform !== 'win32' && typeof child.pid === 'number') {
    try {
      process.kill(-child.pid, 'SIGKILL');
      return;
    } catch {
      // No such group (already gone, or the child was not started detached): fall through.
    }
  }
  child.kill('SIGKILL');
}

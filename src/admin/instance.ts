// One admin service per state dir (docs/specs/admin-ui-min.md §3.5, G-9 and G-12). At start the service
// clears every run lock of a stopped service, which is only safe when no other admin uses the same
// state dir. So the service holds <state>/admin/service.lock while it runs and refreshes its time
// (heartbeat). A second start finds a fresh lock and refuses; a lock nobody refreshes any more is from a
// stopped service and is taken over. Container PIDs repeat (pid 1 in every container), so liveness is
// judged by the heartbeat, not by the pid.
import { existsSync, readFileSync, rmSync, statSync, utimesSync } from 'node:fs';
import { hostname } from 'node:os';
import { join } from 'node:path';
import { randomBytes } from 'node:crypto';
import { adminStateDir, writeFileAtomic } from './store.js';

export const SERVICE_LOCK_BEAT_MS = 5_000;
export const SERVICE_LOCK_STALE_MS = 15_000;

export function serviceLockFile(stateDir: string): string {
  return join(adminStateDir(stateDir), 'service.lock');
}

interface LockBody {
  pid: number;
  host: string;
  startId: string;
}

export interface ServiceLock {
  readonly startId: string;
  release: () => void;
}

export interface ServiceLockOptions {
  beatMs?: number;
  staleMs?: number;
  /** Waits this long for a fresh lock to go stale before refusing (a service that just stopped). */
  waitMs?: number;
}

/** Start ids this process holds; a lock with our pid and host but another id is a previous start's. */
const held = new Set<string>();

function readBody(path: string): LockBody | null {
  try {
    return JSON.parse(readFileSync(path, 'utf8')) as LockBody;
  } catch {
    return null;
  }
}

function ageMs(path: string): number {
  try {
    return Date.now() - statSync(path).mtimeMs;
  } catch {
    return Number.POSITIVE_INFINITY;
  }
}

/** Is the lock at `path` held by a service that is running now? */
function isLive(path: string, staleMs: number): boolean {
  if (!existsSync(path)) return false;
  const body = readBody(path);
  if (body && held.has(body.startId)) return true;
  // Only the heartbeat decides: two containers can share a hostname and pid 1 (for example both on
  // --network host), so the same pid and host do not prove the other start is gone. A restarted
  // container waits until the old heartbeat is stale (at most staleMs).
  return ageMs(path) < staleMs;
}

/**
 * Takes the service lock of `stateDir` or throws when another admin service uses it. The caller
 * releases it at shutdown.
 */
export async function acquireServiceLock(stateDir: string, opts: ServiceLockOptions = {}): Promise<ServiceLock> {
  const beatMs = opts.beatMs ?? SERVICE_LOCK_BEAT_MS;
  const staleMs = opts.staleMs ?? SERVICE_LOCK_STALE_MS;
  const waitMs = opts.waitMs ?? staleMs;
  const path = serviceLockFile(stateDir);
  const current = readBody(path);
  if (current && held.has(current.startId)) throw new Error('another admin service in this process uses this state dir');
  if (isLive(path, staleMs)) {
    const until = Date.now() + waitMs;
    while (Date.now() < until && isLive(path, staleMs)) await new Promise((r) => setTimeout(r, Math.min(250, waitMs)));
    if (isLive(path, staleMs)) {
      const b = readBody(path);
      throw new Error(
        `another admin service uses this state dir${b ? ` (pid ${b.pid} on ${b.host})` : ''}; stop it before starting a second one`,
      );
    }
  }
  const startId = randomBytes(12).toString('hex');
  const body: LockBody = { pid: process.pid, host: hostname(), startId };
  writeFileAtomic(path, JSON.stringify(body) + '\n');
  // Two starts that both found a stale lock: the last rename wins and the other one stops here.
  if (readBody(path)?.startId !== startId) throw new Error('another admin service took this state dir at the same time');
  held.add(startId);
  const timer = setInterval(() => {
    try {
      if (readBody(path)?.startId === startId) {
        const t = new Date();
        utimesSync(path, t, t);
      }
    } catch {
      // A missed beat only makes the lock look older; the next one fixes it.
    }
  }, beatMs);
  timer.unref();
  let released = false;
  return {
    startId,
    release: () => {
      if (released) return;
      released = true;
      clearInterval(timer);
      held.delete(startId);
      if (readBody(path)?.startId === startId) rmSync(path, { force: true });
    },
  };
}

// docs/specs/admin-ui-min.md §3.5, G-9 and G-12: one admin service per state dir. The startup cleanup
// removes run locks, so a second service on the same state dir must be refused, not allowed to clear
// the locks of scans the first one is running.
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { existsSync, mkdirSync, mkdtempSync, rmSync, statSync, utimesSync, writeFileSync } from 'node:fs';
import { hostname, tmpdir } from 'node:os';
import { join } from 'node:path';
import { acquireServiceLock, serviceLockFile } from '../../src/admin/instance.js';
import { lockFile, runsDir } from '../../src/admin/launch.js';
import { startAdmin } from '../../src/admin/server.js';
import { ensureAdminStateDir } from '../../src/admin/store.js';
import type { ScryptParams } from '../../src/admin/auth.js';

const FAST: ScryptParams = { N: 1024, r: 8, p: 1, keylen: 64, maxmem: 32 * 1024 * 1024 };
let dir: string;

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'secpatrol-instance-'));
  ensureAdminStateDir(dir);
});
afterEach(() => {
  rmSync(dir, { recursive: true, force: true });
});

function foreignLock(ageMs: number): void {
  const p = serviceLockFile(dir);
  writeFileSync(p, JSON.stringify({ pid: 999_999, host: 'other-host', startId: 'feedface' }));
  const t = new Date(Date.now() - ageMs);
  utimesSync(p, t, t);
}

describe('service lock', () => {
  it('a second start in the same process is refused until the first releases', async () => {
    const a = await acquireServiceLock(dir);
    await expect(acquireServiceLock(dir)).rejects.toThrow(/another admin service/);
    a.release();
    expect(existsSync(serviceLockFile(dir))).toBe(false);
    const b = await acquireServiceLock(dir);
    b.release();
  });

  it('a fresh lock of another host is refused; a stale one is taken over', async () => {
    foreignLock(0);
    await expect(acquireServiceLock(dir, { staleMs: 60_000, waitMs: 50 })).rejects.toThrow(/pid 999999 on other-host/);
    foreignLock(120_000);
    const l = await acquireServiceLock(dir, { staleMs: 60_000, waitMs: 50 });
    l.release();
  });

  it('a fresh lock with our pid and host (two containers can share both) is not taken over at once', async () => {
    writeFileSync(serviceLockFile(dir), JSON.stringify({ pid: process.pid, host: hostname(), startId: 'other-start' }));
    await expect(acquireServiceLock(dir, { staleMs: 60_000, waitMs: 0 })).rejects.toThrow(/another admin service/);
  });

  it('a restarted container takes over its old lock once the heartbeat is stale', async () => {
    writeFileSync(serviceLockFile(dir), JSON.stringify({ pid: process.pid, host: hostname(), startId: 'old-start' }));
    const t0 = Date.now();
    const l = await acquireServiceLock(dir, { staleMs: 150, waitMs: 2_000 });
    expect(Date.now() - t0).toBeGreaterThanOrEqual(100);
    l.release();
  });

  it('the heartbeat keeps the lock fresh', async () => {
    const l = await acquireServiceLock(dir, { beatMs: 20 });
    const p = serviceLockFile(dir);
    const old = new Date(Date.now() - 600_000);
    utimesSync(p, old, old);
    await new Promise((r) => setTimeout(r, 120));
    expect(Date.now() - statSync(p).mtimeMs).toBeLessThan(10_000);
    l.release();
  });

  it('a second admin service on the same state dir does not start and does not clear a running scan lock', async () => {
    const common = { host: '127.0.0.1', port: 0, stateDir: dir, cliConfigPath: join(dir, 'none.yaml'), log: () => undefined, scryptParams: FAST };
    const first = await startAdmin(common);
    try {
      mkdirSync(runsDir(dir), { recursive: true });
      writeFileSync(lockFile(dir, 'shop'), '{}');
      await expect(startAdmin(common)).rejects.toThrow(/another admin service/);
      expect(existsSync(lockFile(dir, 'shop'))).toBe(true);
    } finally {
      await first.close();
    }
    expect(existsSync(serviceLockFile(dir))).toBe(false);
    const again = await startAdmin(common);
    expect(existsSync(lockFile(dir, 'shop'))).toBe(false);
    await again.close();
  });
});

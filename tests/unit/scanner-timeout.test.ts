// tier: A — a scanner that hangs would otherwise keep `secscan run` silent until the CI job
// timeout killed the job, losing every scanner's result. Every path scanner
// now has a wall-clock cap (SIGKILL, reported FAILED with the reason), and the pipeline logs each
// scanner's start and end so a stall names the scanner. Fake scanners first on PATH.
import { describe, it, expect } from 'vitest';
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { parseConfig, getProfile, type Profile } from '../../src/config/schema.js';
import { DEFAULT_PATH_SCANNER_TIMEOUT_MS, realExecutor } from '../../src/core/exec.js';
import { emptyState } from '../../src/core/state.js';
import { runScan, type ScanExecutor } from '../../src/core/pipeline.js';

const OFF = ['gitleaks', 'trivy_fs', 'npm_audit', 'zizmor', 'checkov', 'trivy_config', 'osv_scanner', 'install_guard', 'terraformer', 'prowler', 'zap', 'nuclei', 'strix', 'hexstrike'];

function semgrepProfile(): Profile {
  const yaml =
    'version: 1\nprofiles:\n  default:\n    scanners:\n      semgrep: { enabled: true }\n' +
    OFF.map((id) => `      ${id}: { enabled: false }\n`).join('');
  const res = parseConfig(yaml);
  if (!res.ok) throw new Error(res.errors.join('; '));
  return getProfile(res.config!, 'default')!;
}

function withFakeSemgrep(script: string, fn: (pathDir: string, repo: string) => Promise<void>): Promise<void> {
  const bin = mkdtempSync(join(tmpdir(), 'secscan-timeout-shim-'));
  writeFileSync(join(bin, 'semgrep'), script);
  chmodSync(join(bin, 'semgrep'), 0o755);
  const repo = mkdtempSync(join(tmpdir(), 'secscan-timeout-repo-'));
  mkdirSync(join(repo, '.git'));
  writeFileSync(join(repo, 'app.js'), 'x\n');
  return fn(bin, repo).finally(() => {
    rmSync(bin, { recursive: true, force: true });
    rmSync(repo, { recursive: true, force: true });
  });
}

describe('path scanner wall-clock cap', () => {
  it('the default cap is 15 minutes', () => {
    expect(DEFAULT_PATH_SCANNER_TIMEOUT_MS).toBe(15 * 60_000);
  });

  it('a hung scanner is killed at the cap and reported FAILED with the reason', async () => {
    await withFakeSemgrep('#!/bin/sh\nsleep 30\necho \'{"results":[]}\'\n', async (bin, repo) => {
      const started = Date.now();
      const res = await realExecutor(repo, { PATH: `${bin}:/usr/bin:/bin` }, { pathScannerTimeoutMs: 500 }).run('semgrep', semgrepProfile());
      expect(Date.now() - started).toBeLessThan(10_000);
      expect(res.ok).toBe(false);
      expect(res.failedReason).toBe('semgrep exceeded the 500ms timeout and was killed');
    });
  });

  it('a scanner that ignores SIGTERM is still stopped (SIGKILL)', async () => {
    await withFakeSemgrep("#!/bin/sh\ntrap '' TERM\nsleep 30\n", async (bin, repo) => {
      const started = Date.now();
      const res = await realExecutor(repo, { PATH: `${bin}:/usr/bin:/bin` }, { pathScannerTimeoutMs: 500 }).run('semgrep', semgrepProfile());
      expect(Date.now() - started).toBeLessThan(10_000);
      expect(res.failedReason).toMatch(/exceeded the 500ms timeout/);
    });
  });

  it('a killed scanner whose grandchild keeps writing into its scratch HOME is still just FAILED (no exception)', async () => {
    const script = '#!/bin/sh\n( i=0; while [ $i -lt 400 ]; do mkdir -p "$HOME/c/$i" && echo x > "$HOME/c/$i/f"; i=$((i+1)); sleep 0.01; done ) &\nsleep 30\n';
    await withFakeSemgrep(script, async (bin, repo) => {
      for (let n = 0; n < 3; n++) {
        const res = await realExecutor(repo, { PATH: `${bin}:/usr/bin:/bin` }, { pathScannerTimeoutMs: 800 }).run('semgrep', semgrepProfile());
        expect(res.failedReason).toMatch(/exceeded the 800ms timeout/);
      }
    });
  });

  it('a scanner that finishes inside the cap is unaffected', async () => {
    await withFakeSemgrep('#!/bin/sh\necho \'{"results":[]}\'\n', async (bin, repo) => {
      const res = await realExecutor(repo, { PATH: `${bin}:/usr/bin:/bin` }, { pathScannerTimeoutMs: 5_000 }).run('semgrep', semgrepProfile());
      expect(res).toEqual({ scanner: 'semgrep', ok: true, raw: '{"results":[]}\n' });
    });
  });
});

describe('pipeline progress lines', () => {
  it('logs each scanner start and its outcome with seconds; a failed scanner still lets the run finish', async () => {
    const lines: string[] = [];
    const exec: ScanExecutor = {
      async run(scanner) {
        return { scanner, ok: false, failedReason: 'semgrep exceeded the 900000ms timeout and was killed' };
      },
    };
    const res = await runScan({
      profile: semgrepProfile(),
      profileName: 'default',
      prev: emptyState(),
      ignores: () => false,
      executor: exec,
      now: new Date('2026-11-12T00:00:00.000Z'),
      progress: (l) => lines.push(l),
    });
    expect(lines).toEqual(['scanner semgrep: started', 'scanner semgrep: failed in 0s']);
    expect(res.scannersFailed).toEqual([{ scanner: 'semgrep', reason: 'semgrep exceeded the 900000ms timeout and was killed' }]);
  });
});

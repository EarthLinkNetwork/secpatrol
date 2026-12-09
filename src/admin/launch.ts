// Starting a scan from the admin UI (docs/specs/admin-ui-min.md §3.5, ADR-0009 Amendment E, option B).
// The rest of the admin uses only the ScanLauncher interface, so option A (a runner with single-use job
// containers) can replace ChildProcessLauncher without changes elsewhere. Both run the CLI itself
// (`secscan run`), so the CLI path stays the single scan implementation (G-8).
import { spawn, type ChildProcess } from 'node:child_process';
import { closeSync, existsSync, mkdirSync, openSync, readFileSync, readdirSync, realpathSync, rmSync, writeSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import { join, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildScannerEnv, createScannerScratch, type ScannerScratch } from '../core/scanner-env.js';
import { appendAudit } from './audit.js';
import { DIR_MODE, FILE_MODE, adminStateDir, writeFileAtomic } from './store.js';
import { PROJECT_ID_RE, profileName, projectFiles, type ProjectRecord } from './projects.js';
import { checkUrlSource, systemResolver, type Resolver } from './source.js';
import { killGroup } from './proc.js';

export type RunState = 'queued' | 'running' | 'done' | 'failed';
export type RunReason =
  | 'ok'
  | 'scan_failed'
  | 'clone_failed'
  | 'source_moved'
  | 'source_address_refused'
  | 'timeout'
  | 'admin_restarted'
  | 'internal_error';

export const RUN_REASONS: readonly RunReason[] = [
  'ok', 'scan_failed', 'clone_failed', 'source_moved', 'source_address_refused', 'timeout', 'admin_restarted', 'internal_error',
];

export type RunStatus = { runId: string; state: RunState; reason: RunReason; startedAt: string; endedAt: string | null } | { state: 'idle' };
export type StartResult = { runId: string } | { skipped: 'already_running' | 'stopping' };
/** Why a run started (docs/specs/admin-schedule-and-external-store.md §3.3). A record without it reads as 'manual'. */
export type RunTrigger = 'manual' | 'schedule' | 'catch_up';
export interface StartOptions {
  actor?: string;
  trigger?: RunTrigger;
}

export interface ScanLauncher {
  start(projectId: string, opts?: StartOptions): Promise<StartResult>;
  status(projectId: string): Promise<RunStatus>;
  /** Stops every running scan (whole process groups) and waits until their records are written. */
  stopAll?(): Promise<void>;
  /** Resolves when the project's current run (if any) has finished; the scheduler uses it to free a slot at once. */
  settled?(projectId: string): Promise<void>;
}

/** runs/<id>/<runId>.json (fixed codes only, G-10). */
export interface RunRecord {
  runId: string;
  state: RunState;
  reason: RunReason;
  startedAt: string;
  endedAt: string | null;
  /** Absent in records made before schedules: read as 'manual' (see runTrigger). */
  trigger?: RunTrigger;
}

/** D-9: a record without `trigger` was started by hand. */
export function runTrigger(rec: Pick<RunRecord, 'trigger'>): RunTrigger {
  return rec.trigger ?? 'manual';
}

/** §2.4: run records (with their report folders) kept per project when SECPATROL_ADMIN_KEEP_RUNS is not set. */
export const DEFAULT_KEEP_RUNS = 30;

/** The newest run record in state `done` (a partial run is `done`), or null. */
export function lastDoneRun(stateDir: string, id: string): RunRecord | null {
  const dir = join(runsDir(stateDir), id);
  let files: string[];
  try {
    files = readdirSync(dir).filter((f) => f.endsWith('.json') && RUN_ID_RE.test(f.slice(0, -5)));
  } catch {
    return null;
  }
  files.sort();
  for (let i = files.length - 1; i >= 0; i--) {
    const rec = readJson<RunRecord>(join(dir, files[i]!));
    if (rec && rec.state === 'done') return rec;
  }
  return null;
}

/** S-1: a finished scan started by the scheduler at or after `dueMs` (any record kept, not only the newest), or null. */
export function finishedScheduledRunSince(stateDir: string, id: string, dueMs: number): RunRecord | null {
  const dir = join(runsDir(stateDir), id);
  let files: string[];
  try {
    files = readdirSync(dir).filter((f) => f.endsWith('.json') && RUN_ID_RE.test(f.slice(0, -5)));
  } catch {
    return null;
  }
  for (const f of files) {
    const rec = readJson<RunRecord>(join(dir, f));
    if (rec && rec.state === 'done' && runTrigger(rec) !== 'manual' && Date.parse(rec.startedAt) >= dueMs) return rec;
  }
  return null;
}

/**
 * §2.4: keeps the newest `keep` run records of a project and removes the older ones with their report folders.
 * Never removed: the newest record (shown as the latest), the newest `done` record (the staleness rule reads it),
 * and any record still `queued` or `running`. Returns the run ids removed.
 */
export function pruneRuns(stateDir: string, outRoot: string, id: string, keep: number): string[] {
  const dir = join(runsDir(stateDir), id);
  let files: string[];
  try {
    files = readdirSync(dir).filter((f) => f.endsWith('.json') && RUN_ID_RE.test(f.slice(0, -5)));
  } catch {
    return [];
  }
  files.sort();
  const protect = new Set<string>();
  const newest = files[files.length - 1];
  if (newest) protect.add(newest.slice(0, -5));
  const done = lastDoneRun(stateDir, id);
  if (done) protect.add(done.runId);
  const removed: string[] = [];
  const excess = files.length - Math.max(1, keep);
  for (let i = 0; i < excess; i++) {
    const runId = files[i]!.slice(0, -5);
    if (protect.has(runId)) continue;
    const rec = readJson<RunRecord>(join(dir, files[i]!));
    if (rec && (rec.state === 'queued' || rec.state === 'running')) continue;
    rmSync(join(dir, files[i]!), { force: true });
    rmSync(runOutDir(outRoot, id, runId), { recursive: true, force: true });
    removed.push(runId);
  }
  return removed;
}

export const RUN_DEADLINE_MS = 60 * 60 * 1000;
/** stderr is kept in memory only, and only its last part, to pick a reason (G-10). */
export const STDERR_TAIL_BYTES = 64 * 1024;
/** UTC time to the millisecond, then 8 random hex digits: names sort in start order (one run per project at a time). */
export const RUN_ID_RE = /^\d{8}T\d{9}Z-[0-9a-f]{8}$/;

export function runsDir(stateDir: string): string {
  return join(adminStateDir(stateDir), 'runs');
}
export function lockFile(stateDir: string, id: string): string {
  return join(runsDir(stateDir), `${id}.lock`);
}
export function runRecordFile(stateDir: string, id: string, runId: string): string {
  return join(runsDir(stateDir), id, `${runId}.json`);
}
/** Reports of one run: <out>/admin/<id>/<runId>/ (G-9). */
export function runOutDir(outRoot: string, id: string, runId: string): string {
  return join(outRoot, 'admin', id, runId);
}

export function newRunId(now: number): string {
  const iso = new Date(now).toISOString(); // 2026-11-29T12:00:00.000Z
  return `${iso.slice(0, 4)}${iso.slice(5, 7)}${iso.slice(8, 10)}T${iso.slice(11, 13)}${iso.slice(14, 16)}${iso.slice(17, 19)}${iso.slice(20, 23)}Z-${randomBytes(4).toString('hex')}`;
}

/**
 * The run-level reason table (§3.5 step 4). Exit 0 or 1 → done/ok. Exit 2 → failed with the reason a
 * stderr line names (a failed clone → clone_failed), else scan_failed. A kill at the deadline → timeout.
 * The stderr text itself is never returned, stored or shown.
 */
export function classifyExit(code: number | null, timedOut: boolean, stderr: string): { state: RunState; reason: RunReason } {
  if (timedOut) return { state: 'failed', reason: 'timeout' };
  if (code === 0 || code === 1) return { state: 'done', reason: 'ok' };
  if (code === 2 && /git clone failed/.test(stderr)) return { state: 'failed', reason: 'clone_failed' };
  return { state: 'failed', reason: 'scan_failed' };
}

function readJson<T>(path: string): T | null {
  try {
    return JSON.parse(readFileSync(path, 'utf8')) as T;
  } catch {
    return null;
  }
}

/**
 * G-12, run once at start before listening: removes every runs/*.lock and marks every run still
 * `queued` or `running` as `failed` / `admin_restarted`. Returns how many runs it changed.
 */
export function cleanupStaleRuns(stateDir: string, now: number = Date.now()): number {
  const dir = runsDir(stateDir);
  if (!existsSync(dir)) return 0;
  let changed = 0;
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (name.endsWith('.lock')) {
      rmSync(p, { force: true });
      continue;
    }
    if (!PROJECT_ID_RE.test(name)) continue;
    let files: string[];
    try {
      files = readdirSync(p);
    } catch {
      continue;
    }
    for (const f of files) {
      if (!f.endsWith('.json')) continue;
      const rec = readJson<RunRecord>(join(p, f));
      if (!rec || (rec.state !== 'queued' && rec.state !== 'running')) continue;
      writeFileAtomic(join(p, f), JSON.stringify({ ...rec, state: 'failed', reason: 'admin_restarted', endedAt: new Date(now).toISOString() } satisfies RunRecord, null, 2) + '\n');
      changed++;
    }
  }
  return changed;
}

export { killGroup } from './proc.js';

/** The newest run record of a project, or null. */
export function latestRun(stateDir: string, id: string): RunRecord | null {
  const dir = join(runsDir(stateDir), id);
  let files: string[];
  try {
    files = readdirSync(dir).filter((f) => f.endsWith('.json') && RUN_ID_RE.test(f.slice(0, -5)));
  } catch {
    return null;
  }
  files.sort();
  for (let i = files.length - 1; i >= 0; i--) {
    const rec = readJson<RunRecord>(join(dir, files[i]!));
    if (rec) return rec;
  }
  return null;
}

export type LauncherSpawn = (
  cmd: string,
  args: string[],
  opts: { env: NodeJS.ProcessEnv; cwd: string; stdio: ['ignore', 'ignore', 'pipe']; detached: boolean },
) => ChildProcess;

export interface ChildProcessLauncherOptions {
  stateDir: string;
  /** Root of the report folders; each run writes to <outRoot>/admin/<id>/<runId>/. */
  outRoot: string;
  /** The scan-target root that path sources must stay inside. */
  scanRoot: string;
  /** Looks up a project record. */
  getProject: (id: string) => ProjectRecord | null;
  /** The CLI entry run with `node`; defaults to dist/cli.js next to this module. */
  cliPath?: string;
  nodePath?: string;
  /** The admin's own environment; only the allowlist of buildScannerEnv reaches the child (G-11). */
  parentEnv?: NodeJS.ProcessEnv;
  resolver?: Resolver;
  deadlineMs?: number;
  now?: () => number;
  spawnFn?: LauncherSpawn;
  /** Run records kept per project (§2.4; default DEFAULT_KEEP_RUNS). */
  keepRuns?: number;
}

/** dist/cli.js beside dist/admin/launch.js (in the image: /app/dist/cli.js). */
export function defaultCliPath(): string {
  return fileURLToPath(new URL('../cli.js', import.meta.url));
}

/** Option B (Amendment E): the CLI runs as a child process of the admin service. */
export class ChildProcessLauncher implements ScanLauncher {
  private readonly o: Required<Omit<ChildProcessLauncherOptions, 'getProject'>> & Pick<ChildProcessLauncherOptions, 'getProject'>;
  private readonly running = new Map<string, Promise<void>>();
  private readonly children = new Set<ChildProcess>();
  /** Set by stopAll: no new run starts and a run that has not spawned yet ends without spawning. */
  private stopping = false;

  constructor(opts: ChildProcessLauncherOptions) {
    this.o = {
      stateDir: resolve(opts.stateDir),
      outRoot: resolve(opts.outRoot),
      scanRoot: opts.scanRoot,
      getProject: opts.getProject,
      cliPath: opts.cliPath ?? defaultCliPath(),
      nodePath: opts.nodePath ?? process.execPath,
      parentEnv: opts.parentEnv ?? process.env,
      resolver: opts.resolver ?? systemResolver,
      deadlineMs: opts.deadlineMs ?? RUN_DEADLINE_MS,
      now: opts.now ?? (() => Date.now()),
      spawnFn: opts.spawnFn ?? ((cmd, args, so) => spawn(cmd, args, so)),
      keepRuns: opts.keepRuns ?? DEFAULT_KEEP_RUNS,
    };
  }

  /** Kills the process group of every running scan, then waits for their runs to settle (lock removed, record written). */
  async stopAll(): Promise<void> {
    this.stopping = true;
    for (const child of this.children) killGroup(child);
    await Promise.all([...this.running.values()]);
  }

  /** Resolves when the project's current run (if any) has finished and its record is written. */
  async settled(projectId: string): Promise<void> {
    await this.running.get(projectId);
  }

  async start(projectId: string, opts: StartOptions = {}): Promise<StartResult> {
    const actor = opts.actor ?? 'admin';
    const trigger = opts.trigger ?? 'manual';
    if (this.stopping) return { skipped: 'stopping' };
    const project = this.o.getProject(projectId);
    if (!project) throw new Error('unknown project');
    const { stateDir } = this.o;
    mkdirSync(join(runsDir(stateDir), projectId), { recursive: true, mode: DIR_MODE });
    const runId = newRunId(this.o.now());
    // §3.5 step 1: the per-project lock, by exclusive create (G-9).
    let fd: number;
    try {
      fd = openSync(lockFile(stateDir, projectId), 'wx', FILE_MODE);
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code === 'EEXIST') return { skipped: 'already_running' };
      throw e;
    }
    try {
      writeSync(fd, JSON.stringify({ runId, startedAt: new Date(this.o.now()).toISOString() }) + '\n');
    } finally {
      closeSync(fd);
    }
    const rec: RunRecord = { runId, state: 'queued', reason: 'ok', startedAt: new Date(this.o.now()).toISOString(), endedAt: null, trigger };
    try {
      this.writeRecord(projectId, rec);
      appendAudit(stateDir, actor, 'run.started', `${projectId} (${trigger})`, this.o.now());
    } catch (e) {
      rmSync(lockFile(stateDir, projectId), { force: true });
      throw e;
    }
    const job = this.execute(project, rec).catch(() => undefined);
    this.running.set(projectId, job);
    void job.finally(() => {
      if (this.running.get(projectId) === job) this.running.delete(projectId);
    });
    return { runId };
  }

  async status(projectId: string): Promise<RunStatus> {
    const rec = latestRun(this.o.stateDir, projectId);
    if (!rec) return { state: 'idle' };
    return { runId: rec.runId, state: rec.state, reason: rec.reason, startedAt: rec.startedAt, endedAt: rec.endedAt };
  }

  private writeRecord(id: string, rec: RunRecord): void {
    writeFileAtomic(runRecordFile(this.o.stateDir, id, rec.runId), JSON.stringify(rec, null, 2) + '\n');
  }

  /** §3.5 step 2: the source must still be what was checked when the project was made. */
  private async recheckSource(p: ProjectRecord): Promise<RunReason | null> {
    if (p.source.kind === 'path') {
      try {
        const root = realpathSync(this.o.scanRoot);
        const real = realpathSync(join(root, ...p.source.path.split('/').filter((x) => x && x !== '.')));
        const inside = real === root || real.startsWith(root.endsWith(sep) ? root : root + sep);
        if (!inside || real !== p.source.realPath) return 'source_moved';
      } catch {
        return 'source_moved';
      }
      return null;
    }
    const c = await checkUrlSource(p.source.url, this.o.resolver);
    return c.ok && c.url === p.source.url ? null : 'source_address_refused';
  }

  private async execute(p: ProjectRecord, rec: RunRecord): Promise<void> {
    const { stateDir } = this.o;
    let scratch: ScannerScratch | null = null;
    let final: RunRecord = rec;
    try {
      const refused = await this.recheckSource(p);
      if (refused) {
        final = { ...rec, state: 'failed', reason: refused, endedAt: new Date(this.o.now()).toISOString() };
        return;
      }
      const outDir = runOutDir(this.o.outRoot, p.id, rec.runId);
      mkdirSync(outDir, { recursive: true, mode: DIR_MODE });
      scratch = createScannerScratch('admin-run');
      // The trivy DB (about 1.8 GB unpacked) lives outside the scratch dir: the scratch dir sits on the
      // admin's tmpfs (2g by default), where the DB does not fit, and it is deleted after every run.
      // The admin's own TRIVY_CACHE_DIR (compose: a volume of its own) wins; else a dir of the admin's
      // namespace, so it never meets a CLI profile's /state/<profile>/.
      const trivyCache = this.o.parentEnv.TRIVY_CACHE_DIR || join(adminStateDir(stateDir), 'trivy-cache');
      mkdirSync(trivyCache, { recursive: true, mode: DIR_MODE });
      // osv-scanner's offline DBs (npm+PyPI about 250 MB) the same way (spec 2026-12-09 §B3).
      const osvCache = this.o.parentEnv.OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY || join(adminStateDir(stateDir), 'osv-cache');
      mkdirSync(osvCache, { recursive: true, mode: DIR_MODE });
      // G-11: the scanner allowlist plus exactly these five variables. None is a credential.
      const env = buildScannerEnv(this.o.parentEnv, scratch, {
        SECSCAN_STATE_DIR: stateDir,
        SECSCAN_OUT_DIR: outDir,
        NO_COLOR: '1',
        TRIVY_CACHE_DIR: trivyCache,
        OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY: osvCache,
      });
      const args = [this.o.cliPath, 'run', '--config', projectFiles(stateDir, p.id).yaml, '--profile', profileName(p.id), '--exit-zero-on-findings'];
      this.writeRecord(p.id, (final = { ...rec, state: 'running' }));
      const result = await this.runChild(args, env, scratch.tmp);
      final = { ...final, ...result, endedAt: new Date(this.o.now()).toISOString() };
    } catch {
      final = { ...final, state: 'failed', reason: 'internal_error', endedAt: new Date(this.o.now()).toISOString() };
    } finally {
      // §3.5 step 5: the record, then the lock, then the scratch dir.
      try {
        this.writeRecord(p.id, final);
      } finally {
        rmSync(lockFile(stateDir, p.id), { force: true });
        scratch?.cleanup();
        // §2.4: after each finished run, only the newest records of the project stay.
        try {
          pruneRuns(stateDir, this.o.outRoot, p.id, this.o.keepRuns);
        } catch {
          /* a failed clean-up never changes the run's result */
        }
      }
    }
  }

  private runChild(args: string[], env: NodeJS.ProcessEnv, cwd: string): Promise<{ state: RunState; reason: RunReason }> {
    // stopAll ran while this run was still checking its source: end it here instead of spawning.
    if (this.stopping) return Promise.resolve({ state: 'failed', reason: 'admin_restarted' });
    return new Promise((resolveRun) => {
      let child: ChildProcess;
      try {
        // Its own process group (detached): the deadline kills the CLI and every scanner it started, so
        // no grandchild keeps using CPU and /tmp after the lock is released.
        child = this.o.spawnFn(this.o.nodePath, args, { env, cwd, stdio: ['ignore', 'ignore', 'pipe'], detached: true });
        this.children.add(child);
      } catch {
        resolveRun({ state: 'failed', reason: 'internal_error' });
        return;
      }
      let tail = '';
      let timedOut = false;
      child.stderr?.setEncoding('utf8');
      child.stderr?.on('data', (chunk: string) => {
        tail = (tail + chunk).slice(-STDERR_TAIL_BYTES);
      });
      const timer = setTimeout(() => {
        timedOut = true;
        killGroup(child);
      }, this.o.deadlineMs);
      let finished = false;
      const finish = (r: { state: RunState; reason: RunReason }): void => {
        if (finished) return;
        finished = true;
        clearTimeout(timer);
        this.children.delete(child);
        tail = ''; // discarded: nothing of it is kept (G-10)
        resolveRun(r);
      };
      child.once('error', () => finish(timedOut ? { state: 'failed', reason: 'timeout' } : { state: 'failed', reason: 'internal_error' }));
      child.once('close', (code) => finish(classifyExit(code, timedOut, tail)));
    });
  }
}

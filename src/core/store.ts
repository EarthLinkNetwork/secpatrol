// Report/baseline store. Abstracts WHERE the prior baseline is read from and
// WHERE the new state + rendered reports are persisted, so the scan pipeline is agnostic to it.
//
//   - local (default): folder-based, the pre-0.2 behavior. Baseline under <state_dir>, reports
//     stay in <report.out_dir>. No git, no network.
//   - git: the baseline + reports live in a private git repo. Each run clones the repo, reads the
//     previous baseline from it, then commits the new state + reports back and pushes. This is how
//     a second run picks up the first run's baseline without any shared local folder.
//
// Secrets: the push token comes from the env var NAMED by store.git.token_env; it is injected via
// a git Authorization header (gitAuthEnv), never placed in argv, the remote URL, or error text.
import { spawnSync } from 'node:child_process';
import { copyFileSync, mkdirSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, join, resolve } from 'node:path';
import type { StoreConfig } from '../config/schema.js';
import { fileOutboxIO, loadOutbox, saveOutbox, outboxFileName, type OutboxIO } from '../notify/outbox.js';
import { blockingSleep, CLONE_RETRY_DELAYS_MS, gitAuthEnv, isTransientGitNetworkError } from './exec.js';
import { readState, writeState, type ScanState } from './state.js';
import { tryWriteHistory, type RunRecord } from './history.js';

export interface CommitResult {
  /** Human-readable one-liner for the CLI run summary (no secrets). */
  detail: string;
  /** True when the run produced a git commit (git store), false for the folder store. */
  committed: boolean;
  /** Set when the run history could not be updated (the baseline was still saved). */
  historyError?: string;
}

export interface Store {
  /** Prior baseline for the profile; an empty state when none exists yet. */
  readBaseline(profile: string): ScanState;
  /**
   * Persist the new state and the already-rendered report files (absolute paths). When `run`
   * is given, its record is appended to the profile's run history (runs/ + history.md) in the
   * same place as the baseline, so the git store commits it in the same commit.
   */
  commit(profile: string, state: ScanState, reportFiles: readonly string[], run?: RunRecord): Promise<CommitResult>;
  /**
   * Notification queue living in the SAME persistence domain as the baseline: a plain state-dir file for the folder store, a committed file in
   * the private repo for the git store — so a throwaway workdir never loses queued events.
   */
  outbox(profile: string): OutboxIO;
  /**
   * Persist queue changes made AFTER commit() (delivered events removed, attempts++). The git
   * store pushes them in one commit; the folder store already wrote them (no-op).
   * The queue is never pushed on its own BEFORE the baseline — a due
   * event is enqueued before commit(), so baseline + queue land in the same commit/push.
   */
  persistOutbox(): Promise<void>;
  /** Release any temporary resources (git clone dir). No-op for the folder store. */
  cleanup(): void;
}

export interface StoreDeps {
  /** Folder-store state dir (also the fallback the CLI already computed). */
  stateDir: string;
  env: NodeJS.ProcessEnv;
  /** Injectable git runner (tests); defaults to spawnSync('git', ...). */
  runner?: GitRunner;
  /** Injectable wait between clone retries (tests); defaults to a blocking sleep. */
  sleep?: (ms: number) => void;
}

export interface GitRunResult {
  status: number | null;
  stdout: string;
  stderr: string;
  error?: Error;
}

export type GitRunner = (args: readonly string[], opts: { cwd?: string; env?: NodeJS.ProcessEnv }) => GitRunResult;

const MAX_GIT_OUTPUT = 16 * 1024 * 1024;

const defaultRunner: GitRunner = (args, opts) => {
  const proc = spawnSync('git', args as string[], {
    cwd: opts.cwd,
    env: opts.env,
    encoding: 'utf8',
    maxBuffer: MAX_GIT_OUTPUT,
  });
  return {
    status: proc.status,
    stdout: proc.stdout ?? '',
    stderr: proc.stderr ?? '',
    ...(proc.error ? { error: proc.error } : {}),
  };
};

/**
 * Turn a store.git.repo value into a clone URL. A bare `owner/name` slug becomes a GitHub HTTPS
 * URL; anything already carrying a scheme (https://, git@, file://) or an absolute/relative path
 * is used verbatim — the latter lets tests point at a local bare repo with no network.
 */
export function resolveStoreUrl(repo: string): string {
  if (/^[\w.-]+\/[\w.-]+$/.test(repo)) return `https://github.com/${repo}.git`;
  return repo;
}

/** Copy rendered report files into a profile's reports dir (a file already there is skipped). */
function copyReports(reportFiles: readonly string[], reportsDir: string): void {
  if (reportFiles.length === 0) return;
  mkdirSync(reportsDir, { recursive: true });
  for (const file of reportFiles) {
    const dest = join(reportsDir, basename(file));
    if (resolve(file) === resolve(dest)) continue;
    copyFileSync(file, dest);
  }
}

class LocalStore implements Store {
  constructor(private readonly stateDir: string) {}

  readBaseline(profile: string): ScanState {
    return readState(this.stateDir, profile);
  }

  async commit(profile: string, state: ScanState, reportFiles: readonly string[] = [], run?: RunRecord): Promise<CommitResult> {
    writeState(this.stateDir, profile, state);
    const historyErr = run ? tryWriteHistory(this.stateDir, run) : null;
    // ADR-0008 §6: the folder store also keeps the reports under <state_dir>/<profile>/reports/
    // (as the git store does), so `secscan dashboard --store <state_dir>` works for both. The
    // copies in report.out_dir are left as they were.
    copyReports(reportFiles, join(this.stateDir, profile, 'reports'));
    return {
      detail: `state written under ${this.stateDir}${historyErr ? ` (${historyErr})` : ''}`,
      committed: false,
      ...(historyErr ? { historyError: historyErr } : {}),
    };
  }

  outbox(profile: string): OutboxIO {
    return fileOutboxIO(this.stateDir, profile);
  }

  async persistOutbox(): Promise<void> {
    /* the folder store writes the queue file directly on every save */
  }

  cleanup(): void {
    /* folder store owns no temp resources */
  }
}

class TransientCloneError extends Error {}

class GitStore implements Store {
  private cloneDir: string | null = null;
  private outboxDirty = false;
  /** Effective store repo: cfg.repo, else the executing repo (GITHUB_REPOSITORY). */
  private readonly repo: string;

  constructor(
    private readonly cfg: StoreConfig['git'],
    private readonly env: NodeJS.ProcessEnv,
    private readonly runner: GitRunner,
    private readonly sleep: (ms: number) => void = blockingSleep,
  ) {
    // Mirrors the notify-repo precedence (src/notify/dispatch.ts): a null store.git.repo falls
    // back to the repo the workflow runs in, so an Actions job can persist baseline/outbox to
    // its OWN `state` branch with github.token — no cross-repo PAT and no per-repo
    // config edit. An explicit repo always wins (e.g. a profile that keeps its reports in a dedicated repo).
    const repo = cfg.repo ?? env.GITHUB_REPOSITORY ?? null;
    if (!repo) {
      throw new Error(
        'store.kind=git requires store.git.repo (e.g. your-org/secscan-reports) or GITHUB_REPOSITORY in the environment',
      );
    }
    this.repo = repo;
  }

  private run(args: readonly string[], cwd?: string): GitRunResult {
    const opts = cwd ? { cwd, env: gitAuthEnv(this.env, this.cfg.token_env) } : { env: gitAuthEnv(this.env, this.cfg.token_env) };
    return this.runner(args, opts);
  }

  private ensureClone(): string {
    if (this.cloneDir) return this.cloneDir;
    for (let attempt = 0; ; attempt++) {
      try {
        return this.cloneOnce();
      } catch (e) {
        const delay = CLONE_RETRY_DELAYS_MS[attempt];
        if (!(e instanceof TransientCloneError) || delay === undefined) throw e;
        process.stderr.write(`warning: ${e.message} — retrying in ${delay / 1000}s (attempt ${attempt + 2} of ${CLONE_RETRY_DELAYS_MS.length + 1})\n`);
        this.sleep(delay);
      }
    }
  }

  private cloneOnce(): string {
    const dir = mkdtempSync(join(tmpdir(), 'secscan-store-'));
    // Restore from the CONFIGURED branch, not the remote default —
    // otherwise a store on a non-default branch never sees its own baseline/queue and the push
    // diverges. Fall back to a plain clone only when that branch does not exist yet (first run).
    let res = this.run(['clone', '--depth', '1', '--branch', this.cfg.branch, resolveStoreUrl(this.repo), dir]);
    if (!res.error && res.status !== 0 && /Remote branch .* not found|could not find remote branch/i.test(res.stderr)) {
      rmSync(dir, { recursive: true, force: true });
      mkdirSync(dir, { recursive: true });
      res = this.run(['clone', '--depth', '1', resolveStoreUrl(this.repo), dir]);
    }
    if (res.error || res.status !== 0) {
      rmSync(dir, { recursive: true, force: true });
      const detail = res.error ? res.error.message : res.stderr.trim().slice(0, 400);
      const msg = `store git clone failed for ${this.repo}: ${detail}`;
      throw !res.error && isTransientGitNetworkError(res.stderr) ? new TransientCloneError(msg) : new Error(msg);
    }
    this.cloneDir = dir;
    return dir;
  }

  /** State dir inside the clone: <clone>/<path_prefix>. */
  private stateDirIn(dir: string): string {
    return join(dir, this.cfg.path_prefix);
  }

  readBaseline(profile: string): ScanState {
    const dir = this.ensureClone();
    return readState(this.stateDirIn(dir), profile);
  }

  async commit(profile: string, state: ScanState, reportFiles: readonly string[], run?: RunRecord): Promise<CommitResult> {
    const dir = this.ensureClone();
    const stateDir = this.stateDirIn(dir);
    writeState(stateDir, profile, state);
    // A history problem must never block the baseline/report/queue commit (Amendment 4).
    const historyErr = run ? tryWriteHistory(stateDir, run) : null;

    copyReports(reportFiles, join(stateDir, profile, 'reports'));

    // The queue file (written by enqueue before this commit) is staged by `add -A` together with
    // the baseline, so both are saved by this single commit/push or neither is.
    const pushed = this.commitAndPush(dir, `secscan(${profile}): ${state.generatedAt}`);
    this.outboxDirty = false;
    if (!pushed) {
      return {
        detail: `${this.repo}@${this.cfg.branch}: no changes to commit${historyErr ? ` (${historyErr})` : ''}`,
        committed: false,
        ...(historyErr ? { historyError: historyErr } : {}),
      };
    }
    return {
      detail: `committed + pushed to ${this.repo}@${this.cfg.branch}${historyErr ? ` (${historyErr})` : ''}`,
      committed: true,
      ...(historyErr ? { historyError: historyErr } : {}),
    };
  }

  /**
   * Stage everything in the clone, commit, and push to the configured branch. Returns false
   * when there was nothing to commit (an identical run changes nothing — not an error).
   * Shared by baseline commits and outbox saves so both land in the same persistent repo.
   */
  private commitAndPush(dir: string, msg: string): boolean {
    // Work on the configured branch even when cloning an empty repo (HEAD unborn).
    this.mustRun(['checkout', '-B', this.cfg.branch], dir, 'checkout branch');
    this.mustRun(['add', '-A'], dir, 'stage changes');

    const commit = this.run(
      ['-c', 'user.name=secpatrol', '-c', 'user.email=secpatrol@users.noreply.github.com', 'commit', '-m', msg],
      dir,
    );
    const commitOut = `${commit.stdout}\n${commit.stderr}`;
    if (commit.status !== 0 && !/nothing to commit/i.test(commitOut)) {
      throw new Error(`store git commit failed: ${commit.stderr.trim().slice(0, 400)}`);
    }
    if (commit.status !== 0) return false;

    this.mustRun(['push', 'origin', `HEAD:${this.cfg.branch}`], dir, 'push');
    return true;
  }

  outbox(profile: string): OutboxIO {
    // The git store's state dir is a throwaway clone, so the queue file lives in the SAME
    // private repo as the baseline. Saves only write the file;
    // they are pushed by commit() (same commit as the baseline) or by persistOutbox() after
    // delivery — never as a separate push before the baseline.
    return {
      load: () => loadOutbox(this.stateDirIn(this.ensureClone()), profile),
      save: (entries) => {
        saveOutbox(this.stateDirIn(this.ensureClone()), entries, profile);
        this.outboxDirty = true;
      },
      describe: () => `${this.repo}@${this.cfg.branch}:${this.cfg.path_prefix}/${outboxFileName(profile)}`,
    };
  }

  async persistOutbox(): Promise<void> {
    if (!this.outboxDirty || !this.cloneDir) return;
    this.commitAndPush(this.cloneDir, 'secscan: notify outbox update');
    this.outboxDirty = false;
  }

  private mustRun(args: readonly string[], cwd: string, what: string): void {
    const res = this.run(args, cwd);
    if (res.error || res.status !== 0) {
      const detail = res.error ? res.error.message : res.stderr.trim().slice(0, 400);
      throw new Error(`store git ${what} failed: ${detail}`);
    }
  }

  cleanup(): void {
    if (this.cloneDir) {
      rmSync(this.cloneDir, { recursive: true, force: true });
      this.cloneDir = null;
    }
  }
}

/** Build the store selected by config.store.kind. */
export function createStore(cfg: StoreConfig, deps: StoreDeps): Store {
  if (cfg.kind === 'git') {
    return new GitStore(cfg.git, deps.env, deps.runner ?? defaultRunner, deps.sleep);
  }
  return new LocalStore(deps.stateDir);
}

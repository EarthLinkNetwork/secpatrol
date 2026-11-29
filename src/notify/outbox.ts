// Notification outbox.
//
// The run command commits the baseline BEFORE notifying — intentionally, so a crash
// never re-announces findings it already persisted. With that ordering alone, a FAILED
// send would lose the event forever: the next run diffs against the committed baseline,
// classifies the findings as "continuing", and never notifies again.
//
// So every due event is persisted to <state_dir>/notify-outbox.json BEFORE the send
// attempt. A successful send removes it; a failure leaves it queued (attempts++), and
// the next run retries everything still pending — even a run with no new findings.
// The file lives in the state dir, which already survives across runs (local dir,
// docker volume, or the CI actions/cache saved with `if: always()`).
// Residual (accepted): a crash in the milliseconds between
// store.commit and the enqueue below still loses the event. Queueing BEFORE the commit
// would instead duplicate-notify whenever the commit itself fails (the next run re-diffs
// and re-queues the same findings under a new generatedAt), which trades a millisecond
// loss window for a new false-alarm mode. An API send failure never loses the event: it stays
// queued and is retried.
//
// "The state dir survives across runs" is false for the GIT
// store — its state dir is a throwaway clone, so a queued event would vanish with the workdir.
// The queue therefore goes through the OutboxIO port below: the file store keeps the local
// file behavior, and the git store persists the outbox file into the same private repo as
// the baseline (see Store.outbox in core/store.ts).
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import type { NotifyEvent } from './model.js';

export const OUTBOX_FILE = 'notify-outbox.json';

/**
 * One queue per profile. A queue shared across profiles was
 * flushed with whichever profile ran next, so profile A's undelivered event went to B's repo
 * and was dropped. With a profile the queue is `notify-outbox.<profile>.json`; without one the
 * legacy single file is used (tests and pre-0.3 state dirs).
 */
export function outboxFileName(profile?: string): string {
  if (profile === undefined) return OUTBOX_FILE;
  // No lossy rewriting (`a b` and `a_b` would share one file and drop each other's
  // events). A profile name that is not a safe file-name segment is rejected instead.
  if (!/^[\w.-]+$/.test(profile) || profile === '.' || profile === '..') {
    throw new Error(`profile name ${JSON.stringify(profile)} must match [A-Za-z0-9_.-]+ to name its notify queue`);
  }
  return `notify-outbox.${profile}.json`;
}

export interface OutboxEntry {
  /** ISO timestamp of when the event was first queued. */
  queuedAt: string;
  /** Failed delivery attempts so far. */
  attempts: number;
  event: NotifyEvent;
}

export interface FlushResult {
  /** Entries delivered (and removed from the outbox) in this flush. */
  sent: number;
  /** Entries still queued after this flush. */
  pending: number;
  /** One message per failed send attempt. */
  errors: string[];
}

// Entries come from a file anything may have written; a
// structurally invalid entry ([null], [{}], …) must be skipped, not crash every later run.
function isOutboxEntry(v: unknown): v is OutboxEntry {
  if (typeof v !== 'object' || v === null) return false;
  const e = v as Record<string, unknown>;
  if (typeof e.queuedAt !== 'string' || typeof e.attempts !== 'number') return false;
  if (typeof e.event !== 'object' || e.event === null) return false;
  const ev = e.event as Record<string, unknown>;
  return typeof ev.profile === 'string' && typeof ev.generatedAt === 'string';
}

export function loadOutbox(stateDir: string, profile?: string): OutboxEntry[] {
  const file = join(stateDir, outboxFileName(profile));
  if (!existsSync(file)) return [];
  let parsed: unknown;
  try {
    parsed = JSON.parse(readFileSync(file, 'utf8'));
  } catch {
    // A corrupt outbox must not take the scan down, but silently
    // treating it as empty let the next save OVERWRITE it — losing every queued event. Move
    // it aside instead, so the queue stays recoverable by hand, and start fresh.
    renameSync(file, `${file}.corrupt-${Date.now()}`);
    return [];
  }
  if (!Array.isArray(parsed)) return [];
  const entries = parsed.filter(isOutboxEntry);
  // A per-profile queue only ever holds that profile's events (defense in depth for hand-edited files).
  return profile === undefined ? entries : entries.filter((e) => e.event.profile === profile);
}

export function saveOutbox(stateDir: string, entries: OutboxEntry[], profile?: string): void {
  mkdirSync(stateDir, { recursive: true });
  const file = join(stateDir, outboxFileName(profile));
  // Write-then-rename so a crash mid-write can never leave a
  // truncated file in place of the queue (rename within a directory is atomic on POSIX).
  const tmp = `${file}.tmp`;
  writeFileSync(tmp, JSON.stringify(entries, null, 2) + '\n', 'utf8');
  renameSync(tmp, file);
}

/**
 * Where the queue lives. The local store backs this with a
 * plain file in the state dir; the git store backs it with the same private repo that holds
 * the baseline, so a throwaway workdir does not lose queued events.
 */
export interface OutboxIO {
  load(): OutboxEntry[];
  save(entries: OutboxEntry[]): void;
  /** Human-readable queue location for operator messages (no secrets). */
  describe(): string;
}

/** The legacy single-file behavior (no profile): the queue is <stateDir>/notify-outbox.json. */
export function fileOutboxIO(stateDir: string, profile?: string): OutboxIO {
  return {
    load: () => loadOutbox(stateDir, profile),
    save: (entries) => saveOutbox(stateDir, entries, profile),
    describe: () => join(stateDir, outboxFileName(profile)),
  };
}

/**
 * Persist `event` into the queue (deduped on profile+generatedAt) WITHOUT attempting
 * delivery. A due event is saved even when the
 * channel cannot deliver right now (missing token/repo), so restoring the configuration
 * re-notifies instead of silently dropping the event behind an updated baseline.
 */
export function enqueueOutbox(io: OutboxIO, event: NotifyEvent, now: () => Date = () => new Date()): OutboxEntry[] {
  const queue = io.load();
  if (queue.some((q) => q.event.profile === event.profile && q.event.generatedAt === event.generatedAt)) {
    return queue;
  }
  const next = [...queue, { queuedAt: now().toISOString(), attempts: 0, event }];
  io.save(next);
  return next;
}

/**
 * Queue `newEvent` (if any), then attempt delivery of every pending entry, oldest first.
 * The queue is rewritten after EVERY state change — queue, success, failure — so a crash
 * at any point in the loop never loses an event.
 */
export async function flushOutbox(
  io: OutboxIO,
  newEvent: NotifyEvent | null,
  send: (event: NotifyEvent) => Promise<void>,
  now: () => Date = () => new Date(),
): Promise<FlushResult> {
  let queue = newEvent !== null ? enqueueOutbox(io, newEvent, now) : io.load();

  const result: FlushResult = { sent: 0, pending: 0, errors: [] };
  for (const entry of [...queue]) {
    try {
      await send(entry.event);
      queue = queue.filter((q) => q !== entry);
      result.sent += 1;
    } catch (e) {
      entry.attempts += 1;
      result.errors.push(
        `notify event ${entry.event.generatedAt} (attempt ${entry.attempts}): ${e instanceof Error ? e.message : String(e)}`,
      );
    }
    io.save(queue);
  }
  result.pending = queue.length;
  return result;
}

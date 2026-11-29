// Notification dispatch for `secscan run` (extracted from cli.ts so it is unit-testable —
// cli.ts parses argv at import time and cannot be imported from tests).
//
// The baseline is committed before notification on purpose
// (a crash must never re-announce persisted findings); on its own that would make a FAILED send
// unrecoverable — the next run sees the findings as "continuing" and never notifies.
// Delivery therefore goes through a persistent outbox: the event is queued before the send
// attempt, removed only on success, and every run retries what is still pending.
//
// The queue-before-send rule must also hold when the channel
// cannot send AT ALL this run (missing token / repo). The due event is persisted FIRST, and
// only then is deliverability decided — so restoring the token later re-delivers the event
// instead of losing it behind the already-updated baseline.
//
// Returns false when events remain undelivered so the run exits 2.
import type { Profile } from '../config/schema.js';
import { planNotifications, resolveGithubIssueRepo } from './dispatch.js';
import type { NotifyEvent } from './model.js';
import { enqueueOutbox, flushOutbox, type OutboxIO } from './outbox.js';

export interface DispatchDeps {
  env: NodeJS.ProcessEnv;
  send: (repo: string, token: string, event: NotifyEvent) => Promise<void>;
  out: (line: string) => void;
  err: (line: string) => void;
}

export async function dispatchNotifications(
  notify: Profile['notify'],
  event: NotifyEvent,
  outbox: OutboxIO,
  deps: DispatchDeps,
): Promise<boolean> {
  const plan = planNotifications(notify, event, deps.env);
  for (const item of plan) {
    deps.out(`notify ${item.channel}: ${item.status} (${item.detail})`);
  }
  const gh = notify.github_issue;
  // An event is due whenever the channel is enabled and there is something to announce —
  // independent of whether it is deliverable right now. A deliberately DISABLED channel
  // queues nothing (its queue could never drain).
  const due = gh.enabled && event.newFindings.length > 0 ? event : null;
  const repo = resolveGithubIssueRepo(gh, deps.env);
  const token = deps.env[gh.token_env ?? ''] ?? '';

  if (!gh.enabled || token.length === 0 || repo === null) {
    // Channel not deliverable this run (disabled / no token / no repo): the plan above already
    // reported why. Persist the due event anyway and hold the queue.
    if (due !== null) enqueueOutbox(outbox, due);
    const left = outbox.load().length;
    if (left > 0) {
      deps.err(`notify github_issue: ${left} queued event(s) held in ${outbox.describe()} — channel not deliverable this run`);
      // An ENABLED channel that cannot deliver queued events is a
      // misconfiguration (token/repo vanished from the deployment) — surface it as a red run
      // instead of holding the queue invisibly forever. A deliberately disabled channel stays
      // green: its queue can never drain, and red-forever would punish turning notify off.
      if (gh.enabled) return false;
    }
    return true;
  }

  // Deliverable: queue the due event (same dedupe) and flush everything pending, oldest first.
  const result = await flushOutbox(outbox, due, (e) => deps.send(repo, token, e));
  if (result.sent > 0) deps.out(`notify github_issue: delivered ${result.sent} event(s) to ${repo}`);
  for (const err of result.errors) deps.err(`notify github_issue: ${err}`);
  if (result.pending > 0) {
    deps.err(`notify github_issue: ${result.pending} event(s) remain queued in ${outbox.describe()}; the next run retries them`);
    return false;
  }
  return true;
}

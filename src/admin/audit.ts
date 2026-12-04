// Append-only audit record of the admin service (docs/specs/admin-ui-min.md §3.3, §2.5). One JSON line
// per event with the time, the actor (a user id, "cli" or "-"), the event name and the target id. It never
// carries values: no email, password, token, session id or request body.
import { appendFileSync, chmodSync } from 'node:fs';
import { join } from 'node:path';
import { FILE_MODE, adminStateDir } from './store.js';

export type AuditEvent =
  | 'admin.created'
  | 'login.success'
  | 'login.failure'
  | 'logout'
  | 'password.reset'
  | 'project.created'
  | 'project.excludes_changed'
  | 'run.started'
  | 'schedule.changed'
  | 'schedule.paused'
  | 'schedule.resumed'
  | 'schedule.skipped';

export interface AuditEntry {
  at: string;
  actor: string;
  event: AuditEvent;
  target: string | null;
}

export function auditFile(stateDir: string): string {
  return join(adminStateDir(stateDir), 'audit.jsonl');
}

export function appendAudit(stateDir: string, actor: string, event: AuditEvent, target: string | null, now: number = Date.now()): void {
  const entry: AuditEntry = { at: new Date(now).toISOString(), actor, event, target };
  const file = auditFile(stateDir);
  appendFileSync(file, JSON.stringify(entry) + '\n', { encoding: 'utf8', mode: FILE_MODE });
  chmodSync(file, FILE_MODE);
}

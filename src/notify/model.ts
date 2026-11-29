// Shared notify input (SDD §8). A notification is a pure function of this event.
import type { Finding } from '../core/finding.js';
import type { DiffState } from '../core/diff.js';

export interface NotifyEvent {
  profile: string;
  /** ISO timestamp of the scan. */
  generatedAt: string;
  counts: Record<DiffState, number>;
  /** Findings with diffState === 'new' — the only ones a notification announces. */
  newFindings: Finding[];
}

/** Human location string, never carrying raw match text. */
export function locationOf(f: Finding): string {
  if (f.location.url) return f.location.url;
  if (f.location.path) return f.location.line ? `${f.location.path}:${f.location.line}` : f.location.path;
  return '(n/a)';
}

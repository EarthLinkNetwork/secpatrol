// Admin mode and remote access (docs/specs/admin-schedule-and-external-store.md §5, S-9; ADR-0009 Amendment F).
//
// - `SECPATROL_ADMIN_MODE=view`: the admin makes no ScanLauncher and no scheduler; routes that start or
//   change scans answer 409 `view_only`.
// - `SECPATROL_ADMIN_ALLOWED_HOSTS`: host names added to localhost / 127.0.0.1 in the Host and Origin checks.
//   Accepted only with SECURE_COOKIE=1 and (until option A is built) MODE=view. `remoteAccessError` is the
//   single place that decides this, so option A can lift the mode condition in one line.
// - `SECPATROL_ADMIN_TRUSTED_PROXY`: one fixed IP; only from it is X-Forwarded-For used as the client key.
import { isIP } from 'node:net';
import { latestRun, type RunStatus, type ScanLauncher, type StartResult } from './launch.js';

export type AdminMode = 'view' | 'full';

/** Until option A (ADR-0009 E.5) replaces option B, remote hosts need a scanner-free admin. Option A sets this false. */
export const REMOTE_ACCESS_NEEDS_VIEW_MODE = true;

/** null for a value that is neither empty, `view` nor `full` (the service then refuses to start). */
export function parseAdminMode(value: string | undefined): AdminMode | null {
  const v = (value ?? '').trim().toLowerCase();
  if (v === '' || v === 'full') return 'full';
  if (v === 'view') return 'view';
  return null;
}

const HOST_NAME_RE = /^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/;

/** Comma-separated host names: no ports, no wildcards, no schemes, no paths. null when any entry is not a plain name. */
export function parseAllowedHosts(value: string | undefined): string[] | null {
  const raw = (value ?? '').trim();
  if (raw === '') return [];
  const out: string[] = [];
  for (const part of raw.split(',')) {
    const h = part.trim().toLowerCase();
    if (!HOST_NAME_RE.test(h)) return null;
    if (!out.includes(h)) out.push(h);
  }
  return out;
}

export interface RemoteAccessConfig {
  mode: AdminMode;
  allowedHosts: readonly string[];
  secureCookie: boolean;
}

/**
 * The one start-up check of S-9. Returns a fixed message when the configuration must be refused, or null.
 * Without `ALLOWED_HOSTS` nothing is checked: the default admin is unchanged (admin-ui-min G-1).
 */
export function remoteAccessError(cfg: RemoteAccessConfig): string | null {
  if (cfg.allowedHosts.length === 0) return null;
  const problems: string[] = [];
  if (!cfg.secureCookie) problems.push('SECPATROL_ADMIN_ALLOWED_HOSTS needs SECPATROL_ADMIN_SECURE_COOKIE=1 (remote access is TLS only)');
  if (REMOTE_ACCESS_NEEDS_VIEW_MODE && cfg.mode !== 'view') {
    problems.push('SECPATROL_ADMIN_ALLOWED_HOSTS is accepted only with SECPATROL_ADMIN_MODE=view (the admin then runs no scanner)');
  }
  return problems.length > 0 ? problems.join('; ') : null;
}

/** One fixed IP address; null when the value is not one (ranges and names are refused). */
export function parseTrustedProxy(value: string | undefined): string | null | undefined {
  const v = (value ?? '').trim();
  if (v === '') return undefined;
  return isIP(v) !== 0 ? normalizeAddress(v) : null;
}

/** `::ffff:172.30.0.2` and `172.30.0.2` are the same peer. */
export function normalizeAddress(addr: string): string {
  const a = addr.trim().toLowerCase();
  return a.startsWith('::ffff:') && isIP(a.slice(7)) === 4 ? a.slice(7) : a;
}

/**
 * The key of the per-address rate limit. The socket address, except when it equals the trusted proxy's
 * address: then the last address of X-Forwarded-For (the one the proxy itself appended), if it is an IP.
 */
export function clientAddress(socketAddress: string | undefined, forwardedFor: string | string[] | undefined, trustedProxy: string | null): string {
  const socket = socketAddress === undefined ? '-' : normalizeAddress(socketAddress);
  if (trustedProxy === null || socket !== trustedProxy) return socket;
  const header = Array.isArray(forwardedFor) ? forwardedFor.join(',') : forwardedFor;
  if (!header) return socket;
  const last = header.split(',').pop()?.trim() ?? '';
  return isIP(last) !== 0 ? normalizeAddress(last) : socket;
}

/** Routes a view-only admin refuses with 409 `view_only` (wizard, Run now, schedules, project settings). */
export const VIEW_MODE_BLOCKED: ReadonlySet<string> = new Set([
  'POST /api/detect',
  'POST /api/projects',
  'PATCH /api/projects/:id',
  'POST /api/projects/:id/runs',
  'GET /api/projects/:id/schedule',
  'PUT /api/projects/:id/schedule',
]);

/**
 * The launcher of a view-only admin: it can say what the last run of a project was (from the run records
 * already in the state dir) and can start nothing.
 */
export class ViewOnlyLauncher implements ScanLauncher {
  constructor(private readonly stateDir: string) {}

  start(): Promise<StartResult> {
    return Promise.reject(new Error('view_only'));
  }

  status(projectId: string): Promise<RunStatus> {
    const rec = latestRun(this.stateDir, projectId);
    if (!rec) return Promise.resolve({ state: 'idle' });
    return Promise.resolve({ runId: rec.runId, state: rec.state, reason: rec.reason, startedAt: rec.startedAt, endedAt: rec.endedAt });
  }
}

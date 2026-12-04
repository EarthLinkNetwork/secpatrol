// The admin service's HTTP server (docs/specs/admin-ui-min.md §3.1, §4, §6). node:http only, no
// framework. This module owns routing, the Host check, the security headers, the static UI and
// /healthz. Sign-in and the API routes are added behind the same route table in later steps.
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import { existsSync, readFileSync } from 'node:fs';
import { parse as parseYaml } from 'yaml';
import { APP_JS, I18N_JS, INDEX_HTML, STYLES_CSS } from './ui/assets.js';
import { projectResultsFor } from './results.js';
import { resolve } from 'node:path';
import { ensureAdminStateDir } from './store.js';
import { AdminAuth, SESSION_ABSOLUTE_MS, Semaphore, randomToken, safeEqual, type ScryptParams, type SessionView } from './auth.js';
import { appendAudit } from './audit.js';
import { detectLanguages } from './detect.js';
import { detectProject, recommendScanners, type ProjectFacts } from '../init/wizard.js';
import {
  DetectionCache,
  ProjectStore,
  UI_PROFILE_PREFIX,
  sameSource,
  scopeFromScanners,
  validateExcludePaths,
  validateProjectInput,
  type ProjectRecord,
  type ProjectSource,
} from './projects.js';
import { ChildProcessLauncher, DEFAULT_KEEP_RUNS, cleanupStaleRuns, type RunStatus, type ScanLauncher } from './launch.js';
import { validateScheduleInput } from './schedule.js';
import { DEFAULT_MAX_PARALLEL, Scheduler } from './scheduler.js';
import { healthResponse, scheduleView, stalenessOf } from './schedule-view.js';
import { acquireServiceLock, type ServiceLockOptions } from './instance.js';
import { DEFAULT_EXTERNAL_PREFIX, ExternalStore } from './external.js';
import {
  VIEW_MODE_BLOCKED,
  ViewOnlyLauncher,
  clientAddress,
  parseAdminMode,
  parseAllowedHosts,
  parseTrustedProxy,
  remoteAccessError,
  type AdminMode,
} from './mode.js';
import {
  DEFAULT_SCAN_ROOT,
  checkPathSource,
  checkUrlSource,
  parseSourceInput,
  systemResolver,
  withDetectionClone,
  type DetectCloneOptions,
  type Resolver,
  type SourceReason,
} from './source.js';

export { UI_PROFILE_PREFIX };
export const DEFAULT_LISTEN_PORT = 8787;
export const REQUEST_TIMEOUT_MS = 30_000;
/** The CLI config the shipped image would read; only used to warn about reserved profile names. */
export const DEFAULT_CLI_CONFIG = '/app/secscan.yaml';
/** At most this many detection clones at a time. */
export const MAX_CONCURRENT_DETECTIONS = 2;

/** What the project routes use (projects, detection, scans). */
export interface AdminApp {
  projects: ProjectStore;
  launcher: ScanLauncher;
  detections: DetectionCache;
  scanRoot: string;
  resolver: Resolver;
  cloneOptions?: DetectCloneOptions;
  detectLimiter: Semaphore;
  /** The timer that starts scheduled scans (docs/specs/admin-schedule-and-external-store.md §3.2). */
  scheduler?: Scheduler;
  /** Part A: results of scans that ran elsewhere; absent unless SECPATROL_ADMIN_EXTERNAL_STORE is set. */
  external?: ExternalStore;
}

/** Sent on every response (§4 Headers). */
export const SECURITY_HEADERS: Readonly<Record<string, string>> = {
  'Content-Security-Policy':
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; " +
    "form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'X-Frame-Options': 'DENY',
  'Cross-Origin-Opener-Policy': 'same-origin',
  'Cross-Origin-Resource-Policy': 'same-origin',
};

const ALLOWED_HOSTNAMES = new Set(['localhost', '127.0.0.1']);

/**
 * Host header check (§4): only `localhost` and `127.0.0.1`, with any port or none. Anything else,
 * including a missing header, is refused, which stops DNS rebinding from reaching the service.
 */
export function isAllowedHost(host: string | undefined, extraHosts: readonly string[] = []): boolean {
  if (typeof host !== 'string' || host.length === 0 || host.length > 255) return false;
  const m = /^([^:]+)(?::(\d{1,5}))?$/.exec(host.toLowerCase());
  if (!m || !m[1]) return false;
  if (m[2] !== undefined) {
    const port = Number(m[2]);
    if (port < 1 || port > 65535) return false;
  }
  return ALLOWED_HOSTNAMES.has(m[1]) || extraHosts.includes(m[1]);
}

/**
 * Who may call a route (§6):
 * - `none`: anyone (static files, /healthz, GET /api/setup).
 * - `login`: no session yet (setup, login); a non-GET needs the double-submit cookie `sp_csrf`.
 * - `session`: a valid session; a non-GET also needs the session's CSRF token.
 * Every non-GET request also needs an `Origin` (or `Referer`) of an allowed host (G-5).
 */
export type RouteAuth = 'none' | 'login' | 'session';

export interface RouteContext {
  req: IncomingMessage;
  res: ServerResponse;
  auth: AdminAuth;
  /** The client address, the key of the per-address rate limit. */
  client: string;
  /** Set for `session` routes (the guard has already refused a request without one). */
  session: SessionView | null;
  cookies: Record<string, string>;
  secureCookie: boolean;
  version: string;
  /** Values of the `:name` segments of the route template. */
  params: Record<string, string>;
  /** Null only for a handler built without one (tests of the auth routes). */
  app: AdminApp | null;
  /** SECPATROL_ADMIN_MODE: `view` runs no scanner (Part R). */
  mode: AdminMode;
}

export interface Route {
  method: 'GET' | 'POST' | 'PATCH' | 'PUT';
  /** Path template (`/api/projects/:id`); also what the access log writes. A `:name` segment matches one segment. */
  path: string;
  auth: RouteAuth;
  handle: (ctx: RouteContext) => void | Promise<void>;
}

export const SESSION_COOKIE = 'sp_session';
export const CSRF_COOKIE = 'sp_csrf';
export const CSRF_HEADER = 'x-csrf-token';
export const MAX_JSON_BODY = 64 * 1024;
export const ADMIN_VERSION = '0.2.0';

function send(res: ServerResponse, status: number, type: string, body: string, extra: Record<string, string> = {}): void {
  res.writeHead(status, { 'Content-Type': type, 'Content-Length': Buffer.byteLength(body), ...extra });
  res.end(body);
}

function sendJson(res: ServerResponse, status: number, value: unknown): void {
  send(res, status, 'application/json; charset=utf-8', JSON.stringify(value), { 'Cache-Control': 'no-store' });
}

function staticFile(type: string, body: string) {
  return ({ res }: RouteContext): void => send(res, 200, type, body, { 'Cache-Control': 'no-cache' });
}

export function parseCookies(header: string | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  if (!header || header.length > 8192) return out;
  for (const part of header.split(';')) {
    const eq = part.indexOf('=');
    if (eq <= 0) continue;
    const k = part.slice(0, eq).trim();
    const v = part.slice(eq + 1).trim();
    if (k && !(k in out) && /^[A-Za-z0-9_-]{1,256}$/.test(v)) out[k] = v;
  }
  return out;
}

/** §4 Session: HttpOnly, SameSite=Strict, Path=/, plus Secure when asked for. */
export function cookieHeader(name: string, value: string, opts: { secure: boolean; maxAgeSec: number }): string {
  return `${name}=${value}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${opts.maxAgeSec}${opts.secure ? '; Secure' : ''}`;
}

/** G-5: the `Origin`, or without it the `Referer`, must name an allowed host. Neither → refused. */
export function isAllowedOrigin(headers: IncomingMessage['headers'], extraHosts: readonly string[] = []): boolean {
  const origin = typeof headers.origin === 'string' ? headers.origin : undefined;
  const referer = typeof headers.referer === 'string' ? headers.referer : undefined;
  const value = origin ?? referer;
  if (!value) return false;
  try {
    const u = new URL(value);
    return (u.protocol === 'http:' || u.protocol === 'https:') && u.username === '' && u.password === '' && isAllowedHost(u.host, extraHosts);
  } catch {
    return false;
  }
}

class HttpError extends Error {
  constructor(readonly status: number, readonly code: string) {
    super(code);
  }
}

/** Reads a JSON object body of at most 64 KiB (§4 Request limits). */
export async function readJsonBody(req: IncomingMessage): Promise<Record<string, unknown>> {
  const type = String(req.headers['content-type'] ?? '').split(';')[0]!.trim().toLowerCase();
  if (type !== 'application/json') throw new HttpError(415, 'unsupported_media_type');
  const declared = Number(req.headers['content-length'] ?? '0');
  if (declared > MAX_JSON_BODY) throw new HttpError(413, 'body_too_large');
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req) {
    const b = chunk as Buffer;
    size += b.length;
    if (size > MAX_JSON_BODY) throw new HttpError(413, 'body_too_large');
    chunks.push(b);
  }
  let v: unknown;
  try {
    v = JSON.parse(Buffer.concat(chunks).toString('utf8'));
  } catch {
    throw new HttpError(400, 'bad_json');
  }
  if (!v || typeof v !== 'object' || Array.isArray(v)) throw new HttpError(400, 'bad_json');
  return v as Record<string, unknown>;
}

function setSessionCookie(ctx: RouteContext, id: string): void {
  ctx.res.setHeader('Set-Cookie', [
    cookieHeader(SESSION_COOKIE, id, { secure: ctx.secureCookie, maxAgeSec: Math.floor(SESSION_ABSOLUTE_MS / 1000) }),
    cookieHeader(CSRF_COOKIE, '', { secure: ctx.secureCookie, maxAgeSec: 0 }),
  ]);
}

async function handleGetSetup(ctx: RouteContext): Promise<void> {
  // The double-submit token for setup and login (§4 CSRF). It is HttpOnly; the UI takes it from this body.
  let csrf = ctx.cookies[CSRF_COOKIE];
  if (!csrf || csrf.length < 32) {
    csrf = randomToken(32);
    ctx.res.setHeader('Set-Cookie', cookieHeader(CSRF_COOKIE, csrf, { secure: ctx.secureCookie, maxAgeSec: 3600 }));
  }
  sendJson(ctx.res, 200, { needed: ctx.auth.setupNeeded(), csrf });
}

async function handlePostSetup(ctx: RouteContext): Promise<void> {
  const body = await readJsonBody(ctx.req);
  const r = await ctx.auth.completeSetup(
    { token: body.token, name: body.name, email: body.email, password: body.password },
    ctx.client,
  );
  if (r.ok) {
    setSessionCookie(ctx, r.session.id);
    sendJson(ctx.res, 201, { ok: true });
    return;
  }
  switch (r.error) {
    case 'invalid_input':
      sendJson(ctx.res, 400, { error: r.error, fields: r.fields });
      return;
    case 'invalid_token':
      sendJson(ctx.res, 403, { error: r.error });
      return;
    case 'already_done':
      sendJson(ctx.res, 409, { error: r.error });
      return;
    case 'locked':
      ctx.res.setHeader('Retry-After', String(r.retryAfter));
      sendJson(ctx.res, 429, { error: r.error, retryAfter: r.retryAfter });
      return;
  }
}

async function handleLogin(ctx: RouteContext): Promise<void> {
  const body = await readJsonBody(ctx.req);
  const r = await ctx.auth.login(body.email, body.password, ctx.client, ctx.cookies[SESSION_COOKIE]);
  if (r.ok) {
    setSessionCookie(ctx, r.session.id);
    sendJson(ctx.res, 200, { ok: true });
    return;
  }
  switch (r.error) {
    case 'invalid_input':
      sendJson(ctx.res, 400, { error: r.error });
      return;
    case 'invalid_credentials':
      sendJson(ctx.res, 401, { error: r.error });
      return;
    case 'locked':
      ctx.res.setHeader('Retry-After', String(r.retryAfter));
      sendJson(ctx.res, 429, { error: r.error, retryAfter: r.retryAfter });
      return;
  }
}

async function handleLogout(ctx: RouteContext): Promise<void> {
  const id = ctx.cookies[SESSION_COOKIE];
  if (id) await ctx.auth.logout(id);
  ctx.res.setHeader('Set-Cookie', cookieHeader(SESSION_COOKIE, '', { secure: ctx.secureCookie, maxAgeSec: 0 }));
  sendJson(ctx.res, 200, { ok: true });
}

function handleSession(ctx: RouteContext): void {
  const s = ctx.session!;
  sendJson(ctx.res, 200, { user: s.user, csrf: s.csrf, version: ctx.version, mode: ctx.mode, external: ctx.app?.external !== undefined });
}

// ---------------------------------------------------------------- projects, detection, runs (m21, m22)

function appOf(ctx: RouteContext): AdminApp {
  if (!ctx.app) throw new HttpError(503, 'unavailable');
  return ctx.app;
}

type CheckedSource = { ok: true; source: ProjectSource } | { ok: false; reason: SourceReason };

/** G-6: the source is checked before any file access or clone. */
async function checkSource(app: AdminApp, raw: unknown): Promise<CheckedSource> {
  const input = parseSourceInput(raw);
  if (!input) return { ok: false, reason: 'source_invalid' };
  if (input.kind === 'path') {
    const c = checkPathSource(app.scanRoot, input.path);
    return c.ok ? { ok: true, source: { kind: 'path', path: c.path, realPath: c.realPath } } : c;
  }
  const c = await checkUrlSource(input.url, app.resolver);
  return c.ok ? { ok: true, source: { kind: 'url', url: c.url } } : c;
}

/** The project as the API shows it: the scan-target path is relative; the resolved path stays inside. */
function projectView(p: ProjectRecord): Record<string, unknown> {
  const source = p.source.kind === 'path' ? { kind: 'path', path: p.source.path } : { kind: 'url', url: p.source.url };
  return { id: p.id, description: p.description, source, components: p.components, scope: p.scope, scanners: p.scanners, excludePaths: p.excludePaths ?? [], createdAt: p.createdAt };
}

/** Schedule and staleness of a project (§3.4, §3.5) for the list and the project page. */
function scheduleParts(ctx: RouteContext, app: AdminApp, p: ProjectRecord): Record<string, unknown> {
  const now = ctx.auth.now();
  return { schedule: scheduleView(p, app.scheduler ?? null, now), staleness: stalenessOf(ctx.auth.stateDir, p, now) };
}

async function handleDetect(ctx: RouteContext): Promise<void> {
  const app = appOf(ctx);
  const body = await readJsonBody(ctx.req);
  const checked = await checkSource(app, body.source);
  if (!checked.ok) {
    sendJson(ctx.res, 400, { error: 'invalid_source', reason: checked.reason });
    return;
  }
  const source = checked.source;
  let found: { det: ReturnType<typeof detectLanguages>; facts: ProjectFacts };
  if (source.kind === 'path') {
    found = { det: detectLanguages(source.realPath), facts: detectProject(source.realPath) };
  } else {
    const r = await app.detectLimiter.run(() =>
      withDetectionClone(source.url, (dir) => ({ det: detectLanguages(dir), facts: detectProject(dir) }), app.cloneOptions),
    );
    if (!r.ok) {
      sendJson(ctx.res, 422, { error: r.reason });
      return;
    }
    // §10.7: the server made the clone itself, so a url source always has a git history.
    found = { det: r.value.det, facts: { ...r.value.facts, gitRepo: true } };
  }
  const detectionId = app.detections.put(source, found.facts);
  sendJson(ctx.res, 200, {
    detectionId,
    components: found.det.components,
    truncated: found.det.truncated,
    scope: scopeFromScanners(recommendScanners(found.facts)),
    facts: { gitRepo: found.facts.gitRepo, npmLockfile: found.facts.npmLockfile },
  });
}

/** §10.1: summary (with coverage) and findings of a project, built once for every handler that shows them. */
function resultsOf(ctx: RouteContext, p: ProjectRecord, run: RunStatus): ReturnType<typeof projectResultsFor> {
  return projectResultsFor(ctx.auth.stateDir, p, run, new Date(ctx.auth.now()));
}

async function handleListProjects(ctx: RouteContext): Promise<void> {
  const app = appOf(ctx);
  const out = [];
  for (const p of app.projects.list()) {
    const run = await app.launcher.status(p.id);
    const r = resultsOf(ctx, p, run);
    const cov = r.summary.coverage;
    // null = no report yet (shown as "—"), so "0 open" always means a scan found nothing open.
    // outcome: the same value as the project page, or null when the report is not the latest run's.
    out.push({ ...projectView(p), ...scheduleParts(ctx, app, p), run, open: r.summary.reportAt === null ? null : r.summary.open, outcome: cov.ofRun === null ? null : cov.outcome });
  }
  sendJson(ctx.res, 200, { projects: out });
}

async function handleCreateProject(ctx: RouteContext): Promise<void> {
  const app = appOf(ctx);
  const body = await readJsonBody(ctx.req);
  const v = validateProjectInput(body);
  if (!v.ok) {
    sendJson(ctx.res, 400, { error: 'invalid_input', fields: v.fields });
    return;
  }
  const checked = await checkSource(app, body.source);
  if (!checked.ok) {
    sendJson(ctx.res, 400, { error: 'invalid_source', reason: checked.reason });
    return;
  }
  const source = checked.source;
  const det = app.detections.get(body.detectionId);
  // §10.7: the scanners follow the server's own detection and never unknown facts. Without a matching one,
  // a path source is looked at again (cheap); a url source (cache expired, restart) is refused, so the wizard
  // detects again and shows the admin the rows that will really be used.
  let facts: ProjectFacts | null = det && sameSource(det.source, source) ? det.facts : null;
  if (facts === null && source.kind === 'path') facts = detectProject(source.realPath);
  if (facts === null) {
    sendJson(ctx.res, 409, { error: 'detection_expired' });
    return;
  }
  // Absent `schedule`: manual only (the API of before schedules). The wizard sends its step's choice.
  let schedule: ReturnType<typeof validateScheduleInput> | null = null;
  if (body.schedule !== undefined && body.schedule !== null) {
    schedule = validateScheduleInput(body.schedule);
    if (!schedule.ok) {
      sendJson(ctx.res, 400, { error: 'invalid_schedule', fields: schedule.fields });
      return;
    }
  }
  const r = await app.projects.create(v.value, source, facts, schedule && schedule.ok ? schedule.value : undefined);
  if (!r.ok) {
    if (r.error === 'exists') sendJson(ctx.res, 409, { error: 'exists' });
    else sendJson(ctx.res, 500, { error: r.error });
    return;
  }
  const actor = ctx.session!.userId;
  appendAudit(ctx.auth.stateDir, actor, 'project.created', r.project.id, ctx.auth.now());
  const run = body.runNow === true ? await app.launcher.start(r.project.id, { actor }) : null;
  sendJson(ctx.res, 201, { id: r.project.id, run });
}

/**
 * ADR-0011 決定 6: change the exclude_paths of an existing project (the usual order is: scan once, look
 * at the fixtures' findings, then leave those places out). Same session, CSRF and origin checks as every
 * write; the rows are checked by the same function as at creation; a project with a scan queued or
 * running answers 409 (its run reads the YAML).
 */
async function handlePatchProject(ctx: RouteContext): Promise<void> {
  const app = appOf(ctx);
  const p = projectParam(ctx, app);
  const body = await readJsonBody(ctx.req);
  const rows = validateExcludePaths(body.excludePaths);
  if (body.excludePaths === undefined || rows === null) {
    sendJson(ctx.res, 400, { error: 'invalid_input', fields: ['excludePaths'] });
    return;
  }
  // The 409 is a courtesy, not a lock: POST /runs does not go through this queue, so a run can still
  // start right after the check. That is harmless: the YAML is replaced atomically and the CLI reads it
  // once at start, so a run uses either the old or the new list, never a mix.
  const r = await app.projects.setExcludePaths(p.id, rows, async () => {
    const st = await app.launcher.status(p.id);
    return st.state === 'queued' || st.state === 'running';
  });
  if (!r.ok) {
    if (r.error === 'not_found') sendJson(ctx.res, 404, { error: 'not_found' });
    else if (r.error === 'busy') sendJson(ctx.res, 409, { error: 'already_running' });
    else sendJson(ctx.res, 500, { error: r.error });
    return;
  }
  appendAudit(ctx.auth.stateDir, ctx.session!.userId, 'project.excludes_changed', p.id, ctx.auth.now());
  sendJson(ctx.res, 200, { project: projectView(r.project) });
}

function projectParam(ctx: RouteContext, app: AdminApp): ProjectRecord {
  const p = app.projects.get(ctx.params.id ?? '');
  if (!p) throw new HttpError(404, 'not_found');
  return p;
}

async function handleGetProject(ctx: RouteContext): Promise<void> {
  const app = appOf(ctx);
  const p = projectParam(ctx, app);
  const run = await app.launcher.status(p.id);
  sendJson(ctx.res, 200, { project: projectView(p), ...scheduleParts(ctx, app, p), run, results: resultsOf(ctx, p, run).summary });
}

/** §3.4: the schedule and its state (next run, last scheduled run or skip). */
async function handleGetSchedule(ctx: RouteContext): Promise<void> {
  const app = appOf(ctx);
  const p = projectParam(ctx, app);
  sendJson(ctx.res, 200, scheduleParts(ctx, app, p));
}

/**
 * §3.4: replaces the schedule of a project. Bad values answer 400 `invalid_schedule` with the field names. The
 * handler writes the settings only; the scheduler's own loop owns the state file (§3.1) and is told about the change.
 */
async function handlePutSchedule(ctx: RouteContext): Promise<void> {
  const app = appOf(ctx);
  const p = projectParam(ctx, app);
  const body = await readJsonBody(ctx.req);
  const v = validateScheduleInput(body);
  if (!v.ok) {
    sendJson(ctx.res, 400, { error: 'invalid_schedule', fields: v.fields });
    return;
  }
  const r = await app.projects.setSchedule(p.id, v.value);
  if (!r.ok) {
    sendJson(ctx.res, 404, { error: 'not_found' });
    return;
  }
  if (r.change !== 'none') {
    app.scheduler?.settingsChanged(p.id);
    appendAudit(ctx.auth.stateDir, ctx.session!.userId, `schedule.${r.change}` as const, p.id, ctx.auth.now());
  }
  sendJson(ctx.res, 200, scheduleParts(ctx, app, r.project));
}

/** The project's findings, each with its new/existing mark (§6; no filters in this version). */
async function handleGetFindings(ctx: RouteContext): Promise<void> {
  const app = appOf(ctx);
  const p = projectParam(ctx, app);
  const r = resultsOf(ctx, p, await app.launcher.status(p.id));
  sendJson(ctx.res, 200, { project: p.id, summary: r.summary, findings: r.findings });
}

async function handleStartRun(ctx: RouteContext): Promise<void> {
  const app = appOf(ctx);
  const p = projectParam(ctx, app);
  const r = await app.launcher.start(p.id, { actor: ctx.session!.userId });
  if ('skipped' in r) sendJson(ctx.res, 409, { error: r.skipped });
  else sendJson(ctx.res, 202, { runId: r.runId });
}

// ---------------------------------------------------------------- results of scans that ran elsewhere (Part A, §4.3)

function externalOf(ctx: RouteContext): ExternalStore {
  const ext = appOf(ctx).external;
  if (!ext) throw new HttpError(404, 'not_found');
  return ext;
}

/** The list of external profiles. They live in their own id space: nothing here touches a UI project. */
function handleListExternal(ctx: RouteContext): void {
  const ext = externalOf(ctx);
  const profiles = ext.list();
  sendJson(ctx.res, 200, { available: ext.available, profiles });
}

function handleGetExternal(ctx: RouteContext): void {
  const ext = externalOf(ctx);
  const d = ext.get(ctx.params.profile ?? '');
  if (!d) throw new HttpError(404, 'not_found');
  sendJson(ctx.res, 200, { profile: d.profile, summary: d.summary, findings: d.findings });
}

/** Every route the server answers. Static assets need no session and carry no data (§6). */
export const ROUTES: readonly Route[] = [
  { method: 'GET', path: '/', auth: 'none', handle: staticFile('text/html; charset=utf-8', INDEX_HTML) },
  { method: 'GET', path: '/assets/app.js', auth: 'none', handle: staticFile('text/javascript; charset=utf-8', APP_JS) },
  { method: 'GET', path: '/assets/i18n.js', auth: 'none', handle: staticFile('text/javascript; charset=utf-8', I18N_JS) },
  { method: 'GET', path: '/assets/styles.css', auth: 'none', handle: staticFile('text/css; charset=utf-8', STYLES_CSS) },
  {
    method: 'GET',
    path: '/healthz',
    auth: 'none',
    // §3.6: JSON. A view-only admin has no scheduler and answers a fixed body; in full mode 200 while the
    // scheduler timer is alive, 503 when it stalled or a schedule state write keeps failing.
    handle: ({ res, app, mode }) => {
      if (mode === 'view') {
        sendJson(res, 200, { ok: true, mode: 'view' });
        return;
      }
      const h = healthResponse(app?.scheduler ?? null);
      sendJson(res, h.status, h.body);
    },
  },
  { method: 'GET', path: '/api/setup', auth: 'none', handle: handleGetSetup },
  { method: 'POST', path: '/api/setup', auth: 'login', handle: handlePostSetup },
  { method: 'POST', path: '/api/login', auth: 'login', handle: handleLogin },
  { method: 'POST', path: '/api/logout', auth: 'session', handle: handleLogout },
  { method: 'GET', path: '/api/session', auth: 'session', handle: handleSession },
  { method: 'POST', path: '/api/detect', auth: 'session', handle: handleDetect },
  { method: 'GET', path: '/api/projects', auth: 'session', handle: handleListProjects },
  { method: 'POST', path: '/api/projects', auth: 'session', handle: handleCreateProject },
  { method: 'GET', path: '/api/projects/:id', auth: 'session', handle: handleGetProject },
  { method: 'PATCH', path: '/api/projects/:id', auth: 'session', handle: handlePatchProject },
  { method: 'GET', path: '/api/projects/:id/findings', auth: 'session', handle: handleGetFindings },
  { method: 'POST', path: '/api/projects/:id/runs', auth: 'session', handle: handleStartRun },
  { method: 'GET', path: '/api/projects/:id/schedule', auth: 'session', handle: handleGetSchedule },
  { method: 'PUT', path: '/api/projects/:id/schedule', auth: 'session', handle: handlePutSchedule },
  { method: 'GET', path: '/api/external', auth: 'session', handle: handleListExternal },
  { method: 'GET', path: '/api/external/:profile', auth: 'session', handle: handleGetExternal },
];

/** Matches a route template against a path; returns the `:name` values, or null. */
export function matchRoute(template: string, pathname: string): Record<string, string> | null {
  const t = template.split('/');
  const p = pathname.split('/');
  if (t.length !== p.length) return null;
  const params: Record<string, string> = {};
  for (let i = 0; i < t.length; i++) {
    const seg = t[i]!;
    if (seg.startsWith(':')) {
      if (p[i] === '') return null;
      params[seg.slice(1)] = p[i]!;
    } else if (seg !== p[i]) return null;
  }
  return params;
}

/** The API routes that answer without a session (§6); the auth-guard test checks every other one. */
export const PUBLIC_API_ROUTES: ReadonlySet<string> = new Set(['GET /api/setup', 'POST /api/setup', 'POST /api/login']);

export interface AdminHandlerOptions {
  auth: AdminAuth;
  /** Projects, detection and scans; without it those routes answer 503. */
  app?: AdminApp;
  routes?: readonly Route[];
  /** Access log sink: one line per request with method, route template, status and duration only. */
  log?: (line: string) => void;
  now?: () => number;
  /** Adds `Secure` to the cookies (SECPATROL_ADMIN_SECURE_COOKIE=1). */
  secureCookie?: boolean;
  /** `view`: routes that start or change scans answer 409 `view_only` (default `full`). */
  mode?: AdminMode;
  /** SECPATROL_ADMIN_ALLOWED_HOSTS: host names accepted besides localhost and 127.0.0.1. */
  allowedHosts?: readonly string[];
  /** SECPATROL_ADMIN_TRUSTED_PROXY: the one address whose X-Forwarded-For is used as the rate-limit key. */
  trustedProxy?: string | null;
}

function notFound(res: ServerResponse, isApi: boolean): void {
  if (isApi) sendJson(res, 404, { error: 'not_found' });
  else send(res, 404, 'text/plain; charset=utf-8', 'not found', { 'Cache-Control': 'no-store' });
}

export function createAdminHandler(opts: AdminHandlerOptions): (req: IncomingMessage, res: ServerResponse) => Promise<void> {
  const routes = opts.routes ?? ROUTES;
  const secureCookie = opts.secureCookie ?? false;
  const log = opts.log ?? ((line: string) => process.stdout.write(line + '\n'));
  const now = opts.now ?? (() => Date.now());
  const mode = opts.mode ?? 'full';
  const extraHosts = opts.allowedHosts ?? [];
  const trustedProxy = opts.trustedProxy ?? null;

  return async (req, res) => {
    const started = now();
    let template = '*';
    for (const [k, v] of Object.entries(SECURITY_HEADERS)) res.setHeader(k, v);
    res.on('finish', () => {
      // Never the raw URL, query, cookies or body: only what §4 Logs allows.
      log(`${req.method ?? '-'} ${template} ${res.statusCode} ${Math.max(0, now() - started)}ms`);
    });
    try {
      if (!isAllowedHost(req.headers.host, extraHosts)) {
        send(res, 421, 'text/plain; charset=utf-8', 'misdirected request', { 'Cache-Control': 'no-store' });
        return;
      }
      const rawUrl = req.url ?? '/';
      let pathname: string;
      try {
        pathname = new URL(rawUrl, 'http://localhost').pathname;
      } catch {
        send(res, 400, 'text/plain; charset=utf-8', 'bad request', { 'Cache-Control': 'no-store' });
        return;
      }
      const isApi = pathname === '/api' || pathname.startsWith('/api/');
      const matches = routes.filter((r) => matchRoute(r.path, pathname) !== null);
      if (matches.length === 0) {
        notFound(res, isApi);
        return;
      }
      const method = req.method === 'HEAD' ? 'GET' : req.method;
      const route = matches.find((r) => r.method === method);
      if (!route) {
        template = matches[0]!.path;
        const allow = [...new Set(matches.map((r) => r.method))].join(', ');
        if (isApi) {
          res.setHeader('Allow', allow);
          sendJson(res, 405, { error: 'method_not_allowed' });
        } else {
          send(res, 405, 'text/plain; charset=utf-8', 'method not allowed', { Allow: allow, 'Cache-Control': 'no-store' });
        }
        return;
      }
      template = route.path;
      const ctx: RouteContext = {
        req,
        res,
        auth: opts.auth,
        client: clientAddress(req.socket.remoteAddress, req.headers['x-forwarded-for'], trustedProxy),
        session: null,
        cookies: parseCookies(req.headers.cookie),
        secureCookie,
        version: ADMIN_VERSION,
        params: matchRoute(route.path, pathname) ?? {},
        app: opts.app ?? null,
        mode,
      };
      const changes = route.method !== 'GET';
      if (changes && !isAllowedOrigin(req.headers, extraHosts)) {
        sendJson(res, 403, { error: 'csrf' });
        return;
      }
      if (route.auth === 'session') {
        ctx.session = opts.auth.getSession(ctx.cookies[SESSION_COOKIE]);
        if (!ctx.session) {
          sendJson(res, 401, { error: 'unauthenticated' });
          return;
        }
      }
      if (changes) {
        const sent = req.headers[CSRF_HEADER];
        const expected = route.auth === 'session' ? ctx.session?.csrf : route.auth === 'login' ? ctx.cookies[CSRF_COOKIE] : undefined;
        if (typeof sent !== 'string' || !expected || !safeEqual(sent, expected)) {
          sendJson(res, 403, { error: 'csrf' });
          return;
        }
      }
      // Part R: a view-only admin starts and changes no scan (the check stands after the session and CSRF checks).
      if (mode === 'view' && VIEW_MODE_BLOCKED.has(`${route.method} ${route.path}`)) {
        sendJson(res, 409, { error: 'view_only' });
        return;
      }
      await route.handle(ctx);
    } catch (e) {
      if (!res.headersSent) {
        if (e instanceof HttpError) sendJson(res, e.status, { error: e.code });
        else sendJson(res, 500, { error: 'internal_error' });
      } else res.destroy();
    }
  };
}

/**
 * Names of profiles in the CLI config that use the prefix reserved for UI projects (§3.3). A missing or
 * unreadable file gives an empty list: the warning is advice only and never stops the service.
 */
export function reservedProfileNames(configPath: string): string[] {
  if (!existsSync(configPath)) return [];
  try {
    const doc: unknown = parseYaml(readFileSync(configPath, 'utf8'));
    if (!doc || typeof doc !== 'object') return [];
    const profiles = (doc as { profiles?: unknown }).profiles;
    if (!profiles || typeof profiles !== 'object' || Array.isArray(profiles)) return [];
    return Object.keys(profiles).filter((n) => n.startsWith(UI_PROFILE_PREFIX));
  } catch {
    return [];
  }
}

export interface StartAdminOptions {
  host: string;
  port: number;
  stateDir: string;
  cliConfigPath?: string;
  log?: (line: string) => void;
  /** Tests only: smaller scrypt parameters. The service uses SCRYPT_PARAMS. */
  scryptParams?: ScryptParams;
  now?: () => number;
  secureCookie?: boolean;
  /** The scan-target root of path sources (default /scan/target). */
  scanRoot?: string;
  /** Root of the report folders (default SECSCAN_OUT_DIR or ./secscan-out); runs write to <out>/admin/<id>/<runId>/. */
  outRoot?: string;
  /** The CLI entry the launcher runs (default dist/cli.js). */
  cliPath?: string;
  /** Tests: a stub name lookup, a launcher, clone options and the environment the scans get. */
  resolver?: Resolver;
  launcher?: ScanLauncher;
  cloneOptions?: DetectCloneOptions;
  parentEnv?: NodeJS.ProcessEnv;
  /** Tests: shorter heartbeat and stale times of the service lock. */
  serviceLock?: ServiceLockOptions;
  /** The scheduler (§3.2): tick length and parallel scans; defaults 30 s and SECPATROL_ADMIN_MAX_PARALLEL (2). */
  scheduler?: { tickMs?: number; maxParallel?: number };
  /** Run records kept per project (default SECPATROL_ADMIN_KEEP_RUNS, 30). */
  keepRuns?: number;
  /** Part R / Part A: each defaults to its environment variable (the service reads them; tests pass them). */
  mode?: AdminMode;
  allowedHosts?: readonly string[];
  trustedProxy?: string | null;
  externalStore?: string;
  externalPrefix?: string;
}

/** A positive integer from an environment variable, or the default. */
function envCount(name: string, fallback: number): number {
  const n = Number(process.env[name]);
  return Number.isInteger(n) && n > 0 ? n : fallback;
}

export interface StartedAdmin {
  server: Server;
  port: number;
  auth: AdminAuth;
  app: AdminApp;
  close: () => Promise<void>;
}

export function createAdminServer(opts: AdminHandlerOptions): Server {
  const handler = createAdminHandler(opts);
  const server = createServer((req, res) => {
    void handler(req, res);
  });
  server.requestTimeout = REQUEST_TIMEOUT_MS;
  server.headersTimeout = Math.min(server.headersTimeout, REQUEST_TIMEOUT_MS);
  return server;
}

/** Prepares <state>/admin/, then listens. Resolves once the port is bound. */
export async function startAdmin(opts: StartAdminOptions): Promise<StartedAdmin> {
  const log = opts.log ?? ((line: string) => process.stdout.write(line + '\n'));
  // Part R: the configuration is checked first; a refused one writes nothing and takes no lock.
  const conf = resolveRemoteConfig(opts);
  ensureAdminStateDir(opts.stateDir);
  // One service per state dir: the startup cleanup below removes run locks, which is only safe when no
  // other admin is using the same state dir (G-9, G-12).
  const lock = await acquireServiceLock(opts.stateDir, opts.serviceLock);
  try {
    return await startLocked(opts, log, lock.release, conf);
  } catch (e) {
    lock.release();
    throw e;
  }
}

/** Mode, allowed hosts, trusted proxy and cookie flag, from the options or the environment; throws a fixed message when refused (S-9). */
export function resolveRemoteConfig(opts: StartAdminOptions): { mode: AdminMode; allowedHosts: string[]; trustedProxy: string | null; secureCookie: boolean } {
  const env = opts.parentEnv ?? process.env;
  const mode = opts.mode ?? parseAdminMode(env.SECPATROL_ADMIN_MODE);
  if (mode === null) throw new Error('SECPATROL_ADMIN_MODE must be "full" or "view"');
  const hosts = opts.allowedHosts !== undefined ? [...opts.allowedHosts] : parseAllowedHosts(env.SECPATROL_ADMIN_ALLOWED_HOSTS);
  if (hosts === null) throw new Error('SECPATROL_ADMIN_ALLOWED_HOSTS must be comma-separated host names (no ports, no wildcards)');
  let trustedProxy: string | null;
  if (opts.trustedProxy !== undefined) trustedProxy = opts.trustedProxy;
  else {
    const t = parseTrustedProxy(env.SECPATROL_ADMIN_TRUSTED_PROXY);
    if (t === null) throw new Error('SECPATROL_ADMIN_TRUSTED_PROXY must be one IP address');
    trustedProxy = t ?? null;
  }
  const secureCookie = opts.secureCookie ?? env.SECPATROL_ADMIN_SECURE_COOKIE === '1';
  const refused = remoteAccessError({ mode, allowedHosts: hosts, secureCookie });
  if (refused !== null) throw new Error(refused);
  return { mode, allowedHosts: hosts, trustedProxy, secureCookie };
}

async function startLocked(
  opts: StartAdminOptions,
  log: (line: string) => void,
  releaseLock: () => void,
  conf: ReturnType<typeof resolveRemoteConfig>,
): Promise<StartedAdmin> {
  const reserved = reservedProfileNames(opts.cliConfigPath ?? DEFAULT_CLI_CONFIG);
  if (reserved.length > 0) {
    log(
      `warning: the CLI config has profile(s) starting with "${UI_PROFILE_PREFIX}" (${reserved.join(', ')}); ` +
        `that prefix is reserved for projects made in the admin UI`,
    );
  }
  const auth = new AdminAuth({
    stateDir: opts.stateDir,
    ...(opts.scryptParams ? { scryptParams: opts.scryptParams } : {}),
    ...(opts.now ? { now: opts.now } : {}),
  });
  await auth.prepare();
  // Every start without an admin issues a new token, which invalidates the one of the previous start
  // (G-3). It is printed here once and never again; the access log never carries it.
  const token = await auth.issueSetupToken();
  if (token) {
    log(`first-run setup: open the admin UI and enter the setup token ${token} (single use, valid for 30 minutes)`);
  }
  // G-12: locks and unfinished runs of a stopped service are cleared before the first request.
  const restarted = cleanupStaleRuns(opts.stateDir, (opts.now ?? Date.now)());
  if (restarted > 0) log(`marked ${restarted} unfinished run(s) of the previous start as failed (admin_restarted)`);
  const projects = new ProjectStore(opts.stateDir, opts.now);
  const penv = opts.parentEnv ?? process.env;
  const externalDir = opts.externalStore ?? ((penv.SECPATROL_ADMIN_EXTERNAL_STORE ?? '') || undefined);
  const externalPrefix = opts.externalPrefix ?? ((penv.SECPATROL_ADMIN_EXTERNAL_PREFIX ?? '') || DEFAULT_EXTERNAL_PREFIX);
  if (conf.mode === 'view') log('view mode: no scanner and no scheduler run in this admin');
  const resolver = opts.resolver ?? systemResolver;
  const scanRoot = opts.scanRoot ?? DEFAULT_SCAN_ROOT;
  const app: AdminApp = {
    projects,
    detections: new DetectionCache(opts.now),
    scanRoot,
    resolver,
    detectLimiter: new Semaphore(MAX_CONCURRENT_DETECTIONS),
    ...(opts.cloneOptions ? { cloneOptions: opts.cloneOptions } : {}),
    ...(externalDir ? { external: new ExternalStore({ dir: externalDir, prefix: externalPrefix, ...(opts.now ? { now: opts.now } : {}) }) } : {}),
    launcher:
      opts.launcher ??
      (conf.mode === 'view' ? new ViewOnlyLauncher(opts.stateDir) : new ChildProcessLauncher({
        stateDir: opts.stateDir,
        outRoot: resolve(opts.outRoot ?? process.env.SECSCAN_OUT_DIR ?? './secscan-out'),
        scanRoot,
        getProject: (id) => projects.get(id),
        resolver,
        ...(opts.cliPath ? { cliPath: opts.cliPath } : {}),
        ...(opts.parentEnv ? { parentEnv: opts.parentEnv } : {}),
        ...(opts.now ? { now: opts.now } : {}),
        keepRuns: opts.keepRuns ?? envCount('SECPATROL_ADMIN_KEEP_RUNS', DEFAULT_KEEP_RUNS),
      })),
  };
  // §3.2: after the G-12 clean-up above. The timer is unref'd and stopped in close(). A view-only admin (§5) has none.
  const scheduler = conf.mode === 'view' ? null : new Scheduler({
    stateDir: opts.stateDir,
    launcher: app.launcher,
    projects,
    log,
    maxParallel: opts.scheduler?.maxParallel ?? envCount('SECPATROL_ADMIN_MAX_PARALLEL', DEFAULT_MAX_PARALLEL),
    ...(opts.scheduler?.tickMs ? { tickMs: opts.scheduler.tickMs } : {}),
    ...(opts.now ? { now: opts.now } : {}),
  });
  if (scheduler) app.scheduler = scheduler;
  const server = createAdminServer({
    auth,
    app,
    log,
    ...(opts.now ? { now: opts.now } : {}),
    secureCookie: conf.secureCookie,
    mode: conf.mode,
    allowedHosts: conf.allowedHosts,
    trustedProxy: conf.trustedProxy,
  });
  await new Promise<void>((resolveListen, rejectListen) => {
    server.once('error', rejectListen);
    server.listen(opts.port, opts.host, () => {
      server.off('error', rejectListen);
      resolveListen();
    });
  });
  // The scheduler starts only once the port is bound: a start that fails to listen has started no scan, so
  // releasing the service lock cannot leave a scan running behind the next start's clean-up (G-9, G-12).
  try {
    scheduler?.start();
  } catch (e) {
    // A failed start leaves no open port behind the released service lock.
    scheduler?.stop();
    await new Promise<void>((done) => server.close(() => done()));
    throw e;
  }
  const addr = server.address();
  const port = typeof addr === 'object' && addr ? addr.port : opts.port;
  log(`secscan admin listening on ${opts.host}:${port}`);
  return {
    server,
    port,
    auth,
    app,
    close: async () => {
      // Scans first: a run left alive after the service lock is released would lose its lock to the
      // next start's cleanup and let the same project run twice (G-9, G-12).
      scheduler?.stop();
      await app.launcher.stopAll?.();
      await new Promise<void>((resolveClose) => {
        server.close(() => resolveClose());
        server.closeAllConnections();
      });
      releaseLock();
    },
  };
}

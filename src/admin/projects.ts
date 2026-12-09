// Projects made in the admin UI (docs/specs/admin-ui-min.md §3.3, §3.4): the project record
// projects/<id>.json and the generated secscan config projects/<id>.yaml with the one profile p-<id>.
// The YAML comes from renderProfile (the same builder as `secscan init`) and is checked with
// parseConfig before anything is written.
import { existsSync, mkdirSync, readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { randomBytes } from 'node:crypto';
import { parse as parseYaml } from 'yaml';
import { DEFAULTED_SCANNERS, MAX_EXCLUDE_PATHS, excludeGlobProblem, excludeReasonProblem, getProfile, parseConfig, type ExcludePath } from '../config/schema.js';
import { ALL_SCANNERS, renderProfile, type ProjectFacts, type ScannerChoice } from '../init/wizard.js';
import { LANGUAGE_IDS, type LanguageId } from './detect.js';
import { DIR_MODE, adminStateDir, writeFileAtomic } from './store.js';
import { sameSchedule, scheduleOf, type ScheduleInput, type ScheduleSettings } from './schedule.js';

export const PROJECT_ID_RE = /^[a-z0-9][a-z0-9-]{1,40}$/;
export const RESERVED_PROJECT_IDS: ReadonlySet<string> = new Set(['admin']);
export const UI_PROFILE_PREFIX = 'p-';
export const MAX_COMPONENTS = 50;
export const MAX_DESCRIPTION = 500;
export const MAX_COMPONENT_NAME = 64;

/** The four scope rows of wizard step 3 (§5.1), in display order. */
export const SCOPE_IDS = ['codeBugs', 'leaks', 'parts', 'infraCode'] as const;
export type ScopeId = (typeof SCOPE_IDS)[number];

/** §3.4: scope row → scanners. */
export const SCOPE_SCANNERS: Readonly<Record<ScopeId, readonly ScannerChoice[]>> = {
  codeBugs: ['semgrep'],
  leaks: ['gitleaks'],
  parts: ['npm_audit', 'trivy_fs', 'osv_scanner'],
  infraCode: ['checkov', 'trivy_config', 'zizmor', 'install_guard'],
};

export function profileName(id: string): string {
  return UI_PROFILE_PREFIX + id;
}

export type ProjectSource = { kind: 'path'; path: string; realPath: string } | { kind: 'url'; url: string };

export interface ProjectComponent {
  name: string;
  path: string;
  languages: LanguageId[];
}

export interface ProjectRecord {
  id: string;
  description: string;
  source: ProjectSource;
  components: ProjectComponent[];
  scope: ScopeId[];
  scanners: ScannerChoice[];
  /** `target.exclude_paths` of the generated profile (ADR-0011). Absent in records made before it. */
  excludePaths?: ExcludePath[];
  /** The facts used at create (§10.7). Absent in records made before it: their left-out scanners read not_checked. */
  facts?: SavedFacts;
  /** The schedule (docs/specs/admin-schedule-and-external-store.md §3.1). Absent in records made before it: read as manual only. */
  schedule?: ScheduleSettings;
  /**
   * 2 = made by the version that writes the osv_scanner and install_guard keys (spec 2026-12-09 §D3). Absent in
   * records made before it: when their YAML cannot be read, the two keys are left out (see keysLeftOut).
   */
  scannerKeysV?: typeof SCANNER_KEYS_VERSION;
  createdAt: string;
}

/** The mark of a record made with both defaulted scanner keys written (ProjectRecord.scannerKeysV). */
export const SCANNER_KEYS_VERSION = 2;

/** The scope rows that are on by default: a row is on when recommendScanners picked one of its scanners. */
export function scopeFromScanners(recommended: readonly ScannerChoice[]): ScopeId[] {
  return SCOPE_IDS.filter((s) => SCOPE_SCANNERS[s].some((x) => recommended.includes(x)));
}

/**
 * Scanners of the chosen rows, in config order. `npm_audit` needs a lockfile (it fails without one), and
 * `gitleaks` needs a git history it can read (§10.7: the same check as its pre-check), so each is kept only
 * when the facts say so. The facts are always known here: the server never decides on unknown facts.
 */
export function scannersForScope(scope: readonly ScopeId[], facts: ProjectFacts): ScannerChoice[] {
  const set = new Set<ScannerChoice>();
  for (const s of scope) for (const x of SCOPE_SCANNERS[s]) set.add(x);
  if (facts.npmLockfile !== true) set.delete('npm_audit');
  if (facts.gitRepo !== true) set.delete('gitleaks');
  return ALL_SCANNERS.filter((x) => set.has(x));
}

/** The facts saved with a project (§10.7); the project page's reason for a scanner that is off reads them. */
export interface SavedFacts {
  gitRepo: boolean;
  npmLockfile: boolean;
}

export function projectsDir(stateDir: string): string {
  return join(adminStateDir(stateDir), 'projects');
}

export function projectFiles(stateDir: string, id: string): { json: string; yaml: string } {
  const dir = projectsDir(stateDir);
  return { json: join(dir, `${id}.json`), yaml: join(dir, `${id}.yaml`) };
}

/** The generated config: one local profile p-<id>, issues off, state and reports from the environment. */
export function renderProjectConfig(
  rec: Pick<ProjectRecord, 'id' | 'source' | 'scanners' | 'excludePaths'>,
  leaveOut: readonly ScannerChoice[] = [],
): string {
  const answers = {
    targetPath: rec.source.kind === 'path' ? rec.source.realPath : '.',
    scanners: rec.scanners,
    issues: false,
    repoUrl: rec.source.kind === 'url' ? rec.source.url : null,
    excludePaths: rec.excludePaths ?? [],
    leaveOut,
  };
  return (
    `# Written by the secpatrol admin UI for project ${rec.id}. Do not edit; the admin writes it again.\n` +
    `# The state dir and the report dir come from SECSCAN_STATE_DIR and SECSCAN_OUT_DIR of each run.\n` +
    `version: 1\n\nprofiles:\n` +
    renderProfile(profileName(rec.id), answers)
  );
}

/**
 * The defaulted scanner keys (install_guard, osv_scanner) the project's current YAML leaves out. A project
 * made before those keys existed has none: writing its YAML again (a new exclude_paths) must leave them out
 * too, or the keys would be written as off and turn off checks that run today (spec 2026-12-09 §D1, §D3).
 * When the YAML is missing, unreadable or invalid (or has no such profile), the record's mark decides: a record
 * with `scannerKeysV: 2` was made by the version that writes both keys, so they are written from the record
 * (off when its scope did not choose them); a record without it is an old project, so both keys are left out
 * (on by the default) rather than written as off (review r2 P3).
 */
export function keysLeftOut(yamlPath: string, profile: string, rec: Pick<ProjectRecord, 'scannerKeysV'>): ScannerChoice[] {
  const fromRecord = (): ScannerChoice[] => (rec.scannerKeysV === SCANNER_KEYS_VERSION ? [] : [...DEFAULTED_SCANNERS]);
  let doc: unknown;
  try {
    doc = parseYaml(readFileSync(yamlPath, 'utf8'));
  } catch {
    return fromRecord();
  }
  const scanners = (doc as { profiles?: Record<string, { scanners?: unknown }> } | null)?.profiles?.[profile]?.scanners;
  if (scanners === null || typeof scanners !== 'object' || Array.isArray(scanners)) return fromRecord();
  return DEFAULTED_SCANNERS.filter((id) => !(id in scanners));
}

export type ConfigCheck ={ ok: true; yaml: string } | { ok: false; reason: 'config_invalid' };

/** Renders and validates the config with parseConfig (§3.4); the profile must be p-<id> with issues off. */
export function buildProjectConfig(
  rec: Pick<ProjectRecord, 'id' | 'source' | 'scanners' | 'excludePaths'>,
  leaveOut: readonly ScannerChoice[] = [],
): ConfigCheck {
  const yaml = renderProjectConfig(rec, leaveOut);
  const parsed = parseConfig(yaml);
  if (!parsed.ok || !parsed.config) return { ok: false, reason: 'config_invalid' };
  const names = Object.keys(parsed.config.profiles);
  const profile = getProfile(parsed.config, profileName(rec.id));
  if (names.length !== 1 || !profile || profile.notify.github_issue.enabled !== false) return { ok: false, reason: 'config_invalid' };
  return { ok: true, yaml };
}

// ---------------------------------------------------------------- input validation

export type ProjectField = 'id' | 'description' | 'components' | 'scope' | 'excludePaths';

export interface ProjectInput {
  id: string;
  description: string;
  components: ProjectComponent[];
  scope: ScopeId[];
  excludePaths: ExcludePath[];
}

export type SetScheduleResult =
  | { ok: true; project: ProjectRecord; change: 'none' | 'changed' | 'paused' | 'resumed' }
  | { ok: false; error: 'not_found' };

export type SetExcludeResult = { ok: true; project: ProjectRecord } | { ok: false; error: 'not_found' | 'busy' | 'config_invalid' };

/** The exclude_paths rows of an untrusted body (create and change share this). null = a bad row or too many. */
export function validateExcludePaths(raw: unknown): ExcludePath[] | null {
  const rows = raw === undefined || raw === null ? [] : raw;
  if (!Array.isArray(rows) || rows.length > MAX_EXCLUDE_PATHS) return null;
  const out: ExcludePath[] = [];
  for (const e of rows) {
    const o = e && typeof e === 'object' && !Array.isArray(e) ? (e as Record<string, unknown>) : null;
    if (o === null || Object.keys(o).some((k) => k !== 'glob' && k !== 'reason') || excludeGlobProblem(o.glob) !== null || excludeReasonProblem(o.reason) !== null) return null;
    out.push({ glob: o.glob as string, reason: o.reason as string });
  }
  return out;
}

/** Checks the untrusted wizard fields; returns the clean values or the names of the bad fields. */
export function validateProjectInput(body: Record<string, unknown>): { ok: true; value: ProjectInput } | { ok: false; fields: ProjectField[] } {
  const bad: ProjectField[] = [];
  const id = typeof body.id === 'string' ? body.id : '';
  if (!PROJECT_ID_RE.test(id) || RESERVED_PROJECT_IDS.has(id)) bad.push('id');
  const description = body.description === undefined || body.description === null ? '' : body.description;
  if (typeof description !== 'string' || description.length > MAX_DESCRIPTION || /[\0\r\n]/.test(description)) bad.push('description');

  const comps: ProjectComponent[] = [];
  const rawComps = body.components;
  if (!Array.isArray(rawComps) || rawComps.length === 0 || rawComps.length > MAX_COMPONENTS) bad.push('components');
  else {
    const names = new Set<string>();
    let ok = true;
    for (const c of rawComps) {
      if (!c || typeof c !== 'object') { ok = false; break; }
      const o = c as Record<string, unknown>;
      const name = typeof o.name === 'string' ? o.name.trim() : '';
      const path = typeof o.path === 'string' ? o.path.trim() : '';
      const langs = Array.isArray(o.languages) ? o.languages : [];
      const langOk = langs.length > 0 && langs.every((l) => typeof l === 'string' && (LANGUAGE_IDS as readonly string[]).includes(l));
      const pathOk = path.length > 0 && path.length <= 512 && !path.startsWith('/') && !/[\0\\]/.test(path) && !path.split('/').includes('..');
      const nameOk = name.length > 0 && name.length <= MAX_COMPONENT_NAME && !/[\0\r\n]/.test(name);
      if (!nameOk || !pathOk || !langOk || names.has(name)) { ok = false; break; }
      names.add(name);
      comps.push({ name, path, languages: LANGUAGE_IDS.filter((l) => (langs as string[]).includes(l)) });
    }
    if (!ok) bad.push('components');
  }
  const rawScope = body.scope;
  const scope: ScopeId[] = [];
  if (!Array.isArray(rawScope) || rawScope.length === 0 || !rawScope.every((s) => typeof s === 'string' && (SCOPE_IDS as readonly string[]).includes(s))) bad.push('scope');
  else scope.push(...SCOPE_IDS.filter((s) => (rawScope as string[]).includes(s)));
  // ADR-0011: the same two checks as the config schema (one place), so the UI and `secscan validate` refuse alike.
  const excludePaths = validateExcludePaths(body.excludePaths);
  if (excludePaths === null) bad.push('excludePaths');
  if (bad.length) return { ok: false, fields: bad };
  return { ok: true, value: { id, description: description as string, components: comps, scope, excludePaths: excludePaths ?? [] } };
}

// ---------------------------------------------------------------- store

export type CreateResult = { ok: true; project: ProjectRecord } | { ok: false; error: 'exists' | 'config_invalid' };

/** Project files of one state dir. Creates run one at a time, so two creates of one id cannot both win. */
export class ProjectStore {
  private tail: Promise<unknown> = Promise.resolve();

  constructor(readonly stateDir: string, private readonly now: () => number = () => Date.now()) {}

  /** §3.3: an id is taken when its record exists, or when /state/p-<id>/ exists without a record. */
  isTaken(id: string): boolean {
    return existsSync(projectFiles(this.stateDir, id).json) || existsSync(join(this.stateDir, profileName(id)));
  }

  create(input: ProjectInput, source: ProjectSource, facts: ProjectFacts, schedule?: ScheduleInput): Promise<CreateResult> {
    const run = async (): Promise<CreateResult> => {
      if (this.isTaken(input.id)) return { ok: false, error: 'exists' };
      const rec: ProjectRecord = {
        id: input.id,
        description: input.description,
        source,
        components: input.components,
        scope: input.scope,
        scanners: scannersForScope(input.scope, facts),
        excludePaths: input.excludePaths,
        facts: { gitRepo: facts.gitRepo, npmLockfile: facts.npmLockfile },
        scannerKeysV: SCANNER_KEYS_VERSION,
        createdAt: new Date(this.now()).toISOString(),
      };
      // S-5: only due times after the creation start. Without a schedule in the request: manual only.
      if (schedule) rec.schedule = { ...schedule, since: rec.createdAt };
      if (rec.scanners.length === 0) return { ok: false, error: 'config_invalid' };
      const cfg = buildProjectConfig(rec);
      if (!cfg.ok) return { ok: false, error: 'config_invalid' };
      const dir = projectsDir(this.stateDir);
      mkdirSync(dir, { recursive: true, mode: DIR_MODE });
      const files = projectFiles(this.stateDir, rec.id);
      // The YAML first, the record last: a project exists only once both are on disk.
      writeFileAtomic(files.yaml, cfg.yaml);
      writeFileAtomic(files.json, JSON.stringify(rec, null, 2) + '\n');
      return { ok: true, project: rec };
    };
    const next = this.tail.then(run, run);
    this.tail = next.catch(() => undefined);
    return next;
  }

  /**
   * ADR-0011 決定 6: change only the exclude_paths of an existing project. The YAML is built and checked
   * with the same functions as at creation and written first, then the record (a failed check writes
   * nothing). Runs through the same queue as create. `isBusy` is asked inside the queue: a project with a
   * scan queued or running is left alone, as its run reads the YAML.
   */
  setExcludePaths(id: string, excludePaths: ExcludePath[], isBusy: () => Promise<boolean>): Promise<SetExcludeResult> {
    const run = async (): Promise<SetExcludeResult> => {
      const cur = this.get(id);
      if (!cur) return { ok: false, error: 'not_found' };
      if (await isBusy()) return { ok: false, error: 'busy' };
      const rec: ProjectRecord = { ...cur, excludePaths };
      const cfg = buildProjectConfig(rec, keysLeftOut(projectFiles(this.stateDir, id).yaml, profileName(id), cur));
      if (!cfg.ok) return { ok: false, error: 'config_invalid' };
      const files = projectFiles(this.stateDir, id);
      // The record first, the YAML second. If we stop in between: when adding a path, the screen shows a
      // path that is not excluded yet (the safe side); when removing one, the screen no longer shows a path
      // the YAML still excludes, until the next change writes the YAML again. Both need a stop between two
      // atomic writes, so they are rare.
      writeFileAtomic(files.json, JSON.stringify(rec, null, 2) + '\n');
      writeFileAtomic(files.yaml, cfg.yaml);
      return { ok: true, project: rec };
    };
    const next = this.tail.then(run, run);
    this.tail = next.catch(() => undefined);
    return next;
  }

  /**
   * §3.1: change the schedule settings of a project through the same write queue as every other change to its
   * record. `since` moves to now only when something changed (S-5), so a repeated identical PUT starts nothing
   * and skips nothing. Returns what changed, for the audit log.
   */
  setSchedule(id: string, input: ScheduleInput): Promise<SetScheduleResult> {
    const run = async (): Promise<SetScheduleResult> => {
      const cur = this.get(id);
      if (!cur) return { ok: false, error: 'not_found' };
      const old = scheduleOf(cur);
      if (cur.schedule && sameSchedule(old, input)) return { ok: true, project: cur, change: 'none' };
      const next: ScheduleSettings = { ...input, since: new Date(this.now()).toISOString() };
      const rec: ProjectRecord = { ...cur, schedule: next };
      writeFileAtomic(projectFiles(this.stateDir, id).json, JSON.stringify(rec, null, 2) + '\n');
      const change = cur.schedule && old.enabled && !next.enabled && sameSchedule({ ...old, enabled: false }, input)
        ? 'paused'
        : cur.schedule && !old.enabled && next.enabled && sameSchedule({ ...old, enabled: true }, input)
          ? 'resumed'
          : 'changed';
      return { ok: true, project: rec, change };
    };
    const next = this.tail.then(run, run);
    this.tail = next.catch(() => undefined);
    return next;
  }

  get(id: string): ProjectRecord | null {
    if (!PROJECT_ID_RE.test(id)) return null;
    const f = projectFiles(this.stateDir, id).json;
    if (!existsSync(f)) return null;
    try {
      const v = JSON.parse(readFileSync(f, 'utf8')) as ProjectRecord;
      return v && v.id === id ? v : null;
    } catch {
      return null;
    }
  }

  list(): ProjectRecord[] {
    const dir = projectsDir(this.stateDir);
    let names: string[];
    try {
      names = readdirSync(dir);
    } catch {
      return [];
    }
    return names
      .filter((n) => n.endsWith('.json'))
      .map((n) => this.get(n.slice(0, -5)))
      .filter((p): p is ProjectRecord => p !== null)
      .sort((a, b) => a.id.localeCompare(b.id));
  }
}

// ---------------------------------------------------------------- detection results kept for the create step

export interface Detection {
  source: ProjectSource;
  facts: ProjectFacts;
  expiresAt: number;
}

export const DETECTION_TTL_MS = 30 * 60 * 1000;
export const MAX_DETECTIONS = 100;

/**
 * What /api/detect found, kept in memory for the create step under a random id, so the scanners of a
 * project come from the server's own detection, not from values the browser sends back.
 */
export class DetectionCache {
  private readonly items = new Map<string, Detection>();
  constructor(private readonly now: () => number = () => Date.now()) {}

  put(source: ProjectSource, facts: ProjectFacts): string {
    const t = this.now();
    for (const [k, v] of this.items) if (v.expiresAt <= t) this.items.delete(k);
    while (this.items.size >= MAX_DETECTIONS) this.items.delete(this.items.keys().next().value as string);
    const id = randomBytes(16).toString('hex');
    this.items.set(id, { source, facts, expiresAt: t + DETECTION_TTL_MS });
    return id;
  }

  get(id: unknown): Detection | null {
    if (typeof id !== 'string') return null;
    const d = this.items.get(id);
    if (!d || d.expiresAt <= this.now()) return null;
    return d;
  }
}

export function sameSource(a: ProjectSource, b: ProjectSource): boolean {
  if (a.kind === 'path' && b.kind === 'path') return a.realPath === b.realPath;
  if (a.kind === 'url' && b.kind === 'url') return a.url === b.url;
  return false;
}

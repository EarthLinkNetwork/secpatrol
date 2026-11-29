// Sign-in of the admin service (docs/specs/admin-ui-min.md §3.2, §3.3, §4, G-2 to G-5): the setup token,
// password hashes (scrypt, at most 2 at a time), sessions, CSRF tokens, the login rate limit and
// `reset-password`. Only hashes of the setup token, passwords and session ids are stored. Nothing here
// logs a value; the one exception is the setup token, which the caller prints once to the container log.
import { createHash, randomBytes, randomInt, scrypt as scryptCb, timingSafeEqual } from 'node:crypto';
import { existsSync, readFileSync, rmSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { appendAudit } from './audit.js';
import { adminStateDir, ensureAdminStateDir, writeFileAtomic } from './store.js';

// ---------------------------------------------------------------- scrypt

export interface ScryptParams {
  N: number;
  r: number;
  p: number;
  keylen: number;
  maxmem: number;
}

/** §4 Password: N=2^17, r=8, p=1, 64-byte key; maxmem 256 MiB is above the 128 MiB these need. */
export const SCRYPT_PARAMS: Readonly<ScryptParams> = Object.freeze({
  N: 2 ** 17,
  r: 8,
  p: 1,
  keylen: 64,
  maxmem: 256 * 1024 * 1024,
});
export const SALT_BYTES = 16;
export const MAX_CONCURRENT_HASHES = 2;
export const PASSWORD_MIN = 12;
export const PASSWORD_MAX = 1024;

/** Runs at most `limit` tasks at a time; the rest wait in arrival order. */
export class Semaphore {
  private active = 0;
  private readonly waiting: Array<() => void> = [];
  constructor(readonly limit: number) {}

  get running(): number {
    return this.active;
  }
  get queued(): number {
    return this.waiting.length;
  }

  async run<T>(task: () => Promise<T>): Promise<T> {
    if (this.active >= this.limit) await new Promise<void>((go) => this.waiting.push(go));
    else this.active++;
    try {
      return await task();
    } finally {
      const next = this.waiting.shift();
      if (next) next();
      else this.active--;
    }
  }
}

/** Shared by setup, login and reset in one process (§4: at most 2 scrypt calls at a time). */
export const scryptLimiter = new Semaphore(MAX_CONCURRENT_HASHES);

export function scryptHash(secret: string, salt: Buffer, params: ScryptParams, limiter: Semaphore = scryptLimiter): Promise<Buffer> {
  return limiter.run(
    () =>
      new Promise<Buffer>((done, fail) => {
        scryptCb(secret.normalize('NFC'), salt, params.keylen, { N: params.N, r: params.r, p: params.p, maxmem: params.maxmem }, (err, key) => {
          if (err) fail(err);
          else done(key);
        });
      }),
  );
}

export interface PasswordHash {
  pwHash: string;
  pwSalt: string;
  scryptParams: ScryptParams;
}

export async function hashPassword(password: string, params: ScryptParams = SCRYPT_PARAMS, limiter?: Semaphore): Promise<PasswordHash> {
  const salt = randomBytes(SALT_BYTES);
  const key = await scryptHash(password, salt, params, limiter);
  return { pwHash: key.toString('base64'), pwSalt: salt.toString('base64'), scryptParams: { ...params } };
}

export async function verifyPassword(password: string, rec: PasswordHash, limiter?: Semaphore): Promise<boolean> {
  const expected = Buffer.from(rec.pwHash, 'base64');
  const key = await scryptHash(password, Buffer.from(rec.pwSalt, 'base64'), rec.scryptParams, limiter);
  return key.length === expected.length && timingSafeEqual(key, expected);
}

// ---------------------------------------------------------------- setup token

export const SETUP_TOKEN_RE = /^SETUP-[A-Z0-9]{4}-[A-Z0-9]{4}$/;
export const SETUP_TOKEN_TTL_MS = 30 * 60 * 1000;
const TOKEN_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';

/** `SETUP-XXXX-XXXX` from the CSPRNG (randomInt draws without modulo bias). */
export function generateSetupToken(): string {
  const pick = (): string => {
    let s = '';
    for (let i = 0; i < 4; i++) s += TOKEN_ALPHABET[randomInt(TOKEN_ALPHABET.length)];
    return s;
  };
  return `SETUP-${pick()}-${pick()}`;
}

interface SetupRecord {
  tokenHash: string;
  salt: string;
  scryptParams: ScryptParams;
  expiresAt: number;
  usedAt: number | null;
}

// ---------------------------------------------------------------- records

export interface UserRecord extends PasswordHash {
  id: string;
  name: string;
  email: string;
  role: 'admin';
  createdAt: number;
  /** Sessions created before this time are invalid (set by reset-password). */
  pwChangedAt: number;
}

interface SessionRecord {
  idHash: string;
  userId: string;
  csrf: string;
  createdAt: number;
  lastSeenAt: number;
  expiresAt: number;
}

export const SESSION_IDLE_MS = 12 * 60 * 60 * 1000;
export const SESSION_ABSOLUTE_MS = 7 * 24 * 60 * 60 * 1000;
/** lastSeenAt is written back at most this often; idle expiry is exact to within this. */
const LAST_SEEN_WRITE_MS = 60 * 1000;

export function sha256(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex');
}

export function randomToken(bytes = 32): string {
  return randomBytes(bytes).toString('base64url');
}

/** Constant-time string equality (length leaks, content does not). */
export function safeEqual(a: string, b: string): boolean {
  const x = Buffer.from(a, 'utf8');
  const y = Buffer.from(b, 'utf8');
  return x.length === y.length && timingSafeEqual(x, y);
}

const EMAIL_RE = /^[^@\s]{1,64}@[^@\s]{1,189}$/;
export function normalizeEmail(email: string): string {
  return email.trim().toLowerCase();
}

// ---------------------------------------------------------------- files

/** Runs tasks one after another (one write queue per file, §3.3). */
export class SerialQueue {
  private tail: Promise<unknown> = Promise.resolve();
  run<T>(task: () => T | Promise<T>): Promise<T> {
    const next = this.tail.then(task, task);
    this.tail = next.catch(() => undefined);
    return next;
  }
}

function fileSig(path: string): string {
  try {
    const s = statSync(path);
    return `${s.ino}:${s.mtimeMs}:${s.size}`;
  } catch {
    return 'missing';
  }
}

function readJsonArray<T>(path: string): T[] {
  if (!existsSync(path)) return [];
  const v: unknown = JSON.parse(readFileSync(path, 'utf8'));
  if (!Array.isArray(v)) throw new Error(`not a JSON array: ${path}`);
  return v as T[];
}

export function adminFiles(stateDir: string): { setup: string; users: string; sessions: string } {
  const dir = adminStateDir(stateDir);
  return { setup: join(dir, 'setup.json'), users: join(dir, 'users.json'), sessions: join(dir, 'sessions.json') };
}

// ---------------------------------------------------------------- rate limit

export const RATE_LIMIT_FAILURES = 5;
export const RATE_LIMIT_LOCK_MS = 60 * 1000;

/** Per key: 5 failures → locked for 60 s (§4 Login rate limit). A success clears the key. */
export class RateLimiter {
  private readonly entries = new Map<string, { failures: number; lockedUntil: number }>();
  constructor(
    private readonly now: () => number,
    readonly maxFailures = RATE_LIMIT_FAILURES,
    readonly lockMs = RATE_LIMIT_LOCK_MS,
  ) {}

  /** Seconds left on the longest lock among `keys`, or 0 when none is locked. */
  lockedFor(keys: readonly string[]): number {
    const t = this.now();
    let left = 0;
    for (const k of keys) {
      const e = this.entries.get(k);
      if (!e) continue;
      if (e.lockedUntil > t) left = Math.max(left, e.lockedUntil - t);
      else if (e.lockedUntil !== 0) this.entries.delete(k);
    }
    return left === 0 ? 0 : Math.ceil(left / 1000);
  }

  fail(keys: readonly string[]): void {
    const t = this.now();
    for (const k of keys) {
      const e = this.entries.get(k) ?? { failures: 0, lockedUntil: 0 };
      e.failures++;
      if (e.failures >= this.maxFailures) {
        e.lockedUntil = t + this.lockMs;
        e.failures = 0;
      }
      this.entries.set(k, e);
    }
    if (this.entries.size > 10_000) {
      for (const [k, e] of this.entries) if (e.lockedUntil <= t) this.entries.delete(k);
    }
  }

  succeed(keys: readonly string[]): void {
    for (const k of keys) this.entries.delete(k);
  }

  private readonly tails = new Map<string, Promise<void>>();

  /**
   * Runs `attempt` after every earlier attempt that shares one of `keys` has finished, so the lock check,
   * the scrypt call and the count of one attempt happen before the next one starts. Without this,
   * attempts sent at the same time all pass the check before any failure is counted (§4).
   */
  async serialize<T>(keys: readonly string[], attempt: () => Promise<T>): Promise<T> {
    const before = keys.map((k) => this.tails.get(k)).filter((x): x is Promise<void> => x !== undefined);
    let done!: () => void;
    const mine = new Promise<void>((r) => (done = r));
    for (const k of keys) this.tails.set(k, mine);
    try {
      await Promise.all(before);
      return await attempt();
    } finally {
      done();
      for (const k of keys) if (this.tails.get(k) === mine) this.tails.delete(k);
    }
  }

  /** Keys that have attempts queued or running (tests). */
  get busyKeys(): number {
    return this.tails.size;
  }
}

// ---------------------------------------------------------------- the service

export interface AdminAuthOptions {
  stateDir: string;
  now?: () => number;
  /** Tests use small parameters; the service always uses SCRYPT_PARAMS. */
  scryptParams?: ScryptParams;
  limiter?: Semaphore;
}

export interface NewSession {
  /** Raw id for the cookie; only its SHA-256 is stored. */
  id: string;
  csrf: string;
  userId: string;
}

export interface SessionView {
  userId: string;
  csrf: string;
  user: { id: string; name: string; email: string; role: 'admin' };
}

export type SetupResult =
  | { ok: true; session: NewSession }
  | { ok: false; error: 'invalid_input'; fields: string[] }
  | { ok: false; error: 'invalid_token' }
  | { ok: false; error: 'already_done' }
  | { ok: false; error: 'locked'; retryAfter: number };

export type LoginResult =
  | { ok: true; session: NewSession }
  | { ok: false; error: 'invalid_input' }
  | { ok: false; error: 'invalid_credentials' }
  | { ok: false; error: 'locked'; retryAfter: number };

export interface SetupInput {
  token: unknown;
  name: unknown;
  email: unknown;
  password: unknown;
}

function str(v: unknown, max: number): string | null {
  return typeof v === 'string' && v.length <= max ? v : null;
}

export class AdminAuth {
  readonly stateDir: string;
  readonly now: () => number;
  readonly params: ScryptParams;
  readonly rateLimiter: RateLimiter;
  private readonly limiter: Semaphore;
  private readonly files: ReturnType<typeof adminFiles>;
  private readonly usersQueue = new SerialQueue();
  private readonly sessionsQueue = new SerialQueue();
  private readonly setupMutex = new SerialQueue();
  private users: UserRecord[] = [];
  private usersSig = '';
  private sessions: SessionRecord[] = [];
  private sessionsSig = '';
  private dummy: Promise<PasswordHash> | null = null;

  constructor(opts: AdminAuthOptions) {
    this.stateDir = opts.stateDir;
    this.now = opts.now ?? (() => Date.now());
    this.params = opts.scryptParams ?? SCRYPT_PARAMS;
    this.limiter = opts.limiter ?? scryptLimiter;
    this.rateLimiter = new RateLimiter(this.now);
    ensureAdminStateDir(this.stateDir);
    this.files = adminFiles(this.stateDir);
    this.syncUsers();
    this.syncSessions();
  }

  // ---- disk sync: reset-password runs in another process, so changed files are read again.

  private syncUsers(): void {
    const sig = fileSig(this.files.users);
    if (sig === this.usersSig) return;
    this.users = readJsonArray<UserRecord>(this.files.users);
    this.usersSig = sig;
  }

  private syncSessions(): void {
    const sig = fileSig(this.files.sessions);
    if (sig === this.sessionsSig) return;
    this.sessions = readJsonArray<SessionRecord>(this.files.sessions);
    this.sessionsSig = sig;
  }

  private writeUsers(mutate: (users: UserRecord[]) => UserRecord[]): Promise<void> {
    return this.usersQueue.run(() => {
      this.syncUsers();
      const next = mutate(this.users.slice());
      writeFileAtomic(this.files.users, JSON.stringify(next, null, 2) + '\n');
      this.users = next;
      this.usersSig = fileSig(this.files.users);
    });
  }

  private writeSessions(mutate: (sessions: SessionRecord[]) => SessionRecord[]): Promise<void> {
    return this.sessionsQueue.run(() => {
      this.syncSessions();
      const t = this.now();
      const next = mutate(this.sessions.slice()).filter((s) => this.isLive(s, t));
      writeFileAtomic(this.files.sessions, JSON.stringify(next, null, 2) + '\n');
      this.sessions = next;
      this.sessionsSig = fileSig(this.files.sessions);
    });
  }

  private isLive(s: SessionRecord, t: number): boolean {
    return s.expiresAt > t && t - s.lastSeenAt < SESSION_IDLE_MS;
  }

  hasAdmin(): boolean {
    this.syncUsers();
    return this.users.length > 0;
  }

  /** True while no admin exists and the current setup token is still usable. */
  setupNeeded(): boolean {
    return !this.hasAdmin();
  }

  /**
   * Called at every start (§4 Setup token). Without an admin it writes a new setup.json, which
   * invalidates the token of any earlier start, and returns the token for the caller to print once.
   * With an admin it removes any leftover setup.json and returns null.
   */
  async issueSetupToken(): Promise<string | null> {
    return this.setupMutex.run(async () => {
      if (this.hasAdmin()) {
        rmSync(this.files.setup, { force: true });
        return null;
      }
      const token = generateSetupToken();
      const salt = randomBytes(SALT_BYTES);
      const key = await scryptHash(token, salt, this.params, this.limiter);
      const rec: SetupRecord = {
        tokenHash: key.toString('base64'),
        salt: salt.toString('base64'),
        scryptParams: { ...this.params },
        expiresAt: this.now() + SETUP_TOKEN_TTL_MS,
        usedAt: null,
      };
      writeFileAtomic(this.files.setup, JSON.stringify(rec, null, 2) + '\n');
      return token;
    });
  }

  private readSetup(): SetupRecord | null {
    if (!existsSync(this.files.setup)) return null;
    try {
      return JSON.parse(readFileSync(this.files.setup, 'utf8')) as SetupRecord;
    } catch {
      return null;
    }
  }

  /** Creates the first admin with the setup token and signs them in. Of concurrent calls at most one succeeds. */
  completeSetup(input: SetupInput, client: string): Promise<SetupResult> {
    return this.setupMutex.run(async (): Promise<SetupResult> => {
      const keys = [`setup:${client}`];
      const locked = this.rateLimiter.lockedFor(keys);
      if (locked > 0) return { ok: false, error: 'locked', retryAfter: locked };
      if (this.hasAdmin()) return { ok: false, error: 'already_done' };

      const token = str(input.token, 64)?.trim() ?? '';
      const name = str(input.name, 200)?.trim() ?? '';
      const email = normalizeEmail(str(input.email, 254) ?? '');
      const password = str(input.password, PASSWORD_MAX) ?? '';
      const fields: string[] = [];
      if (!name) fields.push('name');
      if (!EMAIL_RE.test(email)) fields.push('email');
      if (password.length < PASSWORD_MIN) fields.push('password');
      if (fields.length > 0) return { ok: false, error: 'invalid_input', fields };

      const rec = this.readSetup();
      const t = this.now();
      let valid = false;
      if (rec && rec.usedAt === null && rec.expiresAt > t && SETUP_TOKEN_RE.test(token)) {
        const key = await scryptHash(token, Buffer.from(rec.salt, 'base64'), rec.scryptParams, this.limiter);
        const expected = Buffer.from(rec.tokenHash, 'base64');
        valid = key.length === expected.length && timingSafeEqual(key, expected);
      }
      if (!valid) {
        this.rateLimiter.fail(keys);
        return { ok: false, error: 'invalid_token' };
      }
      this.rateLimiter.succeed(keys);

      const pw = await hashPassword(password, this.params, this.limiter);
      const created = this.now();
      const user: UserRecord = { id: `u-${randomToken(9)}`, name, email, role: 'admin', createdAt: created, pwChangedAt: created, ...pw };
      // Mark the token used before the user is written, then remove it: a crash between the steps
      // leaves either a used token or an admin, and both close setup.
      writeFileAtomic(this.files.setup, JSON.stringify({ ...rec, usedAt: created }, null, 2) + '\n');
      await this.writeUsers((users) => [...users, user]);
      rmSync(this.files.setup, { force: true });
      appendAudit(this.stateDir, user.id, 'admin.created', user.id, created);
      const session = await this.createSession(user.id);
      appendAudit(this.stateDir, user.id, 'login.success', user.id, created);
      return { ok: true, session };
    });
  }

  private dummyHash(): Promise<PasswordHash> {
    if (!this.dummy) {
      const p = hashPassword(randomToken(16), this.params, this.limiter);
      this.dummy = p;
      p.catch(() => {
        if (this.dummy === p) this.dummy = null;
      });
    }
    return this.dummy;
  }

  /**
   * Makes the hash an unknown email is checked against before the first request, so even the first
   * login with an unknown email costs one scrypt call like a wrong password (§4 same time).
   */
  async prepare(): Promise<void> {
    await this.dummyHash();
  }

  /** True once prepare() has made the dummy hash (tests). */
  get prepared(): boolean {
    return this.dummy !== null;
  }

  /** Unknown user and wrong password take the same path (one scrypt call) and give the same answer. */
  async login(emailIn: unknown, passwordIn: unknown, client: string, previousSessionId?: string): Promise<LoginResult> {
    const email = normalizeEmail(str(emailIn, 254) ?? '');
    const password = str(passwordIn, PASSWORD_MAX) ?? '';
    if (!email || !password) return { ok: false, error: 'invalid_input' };
    const keys = [`email:${email}`, `addr:${client}`];
    let checkedAt = 0;
    // One attempt per key at a time: the check, scrypt and the count of one attempt end before the next
    // attempt's check, so attempts sent at the same time cannot all pass the check.
    const checked = await this.rateLimiter.serialize(keys, async (): Promise<LoginResult | UserRecord> => {
      const locked = this.rateLimiter.lockedFor(keys);
      if (locked > 0) return { ok: false, error: 'locked', retryAfter: locked };
      this.syncUsers();
      const found = this.users.find((u) => u.email === email);
      // The session counts from here: a reset during the check (pwChangedAt later) makes it invalid.
      checkedAt = this.now();
      const verified = await verifyPassword(password, found ?? (await this.dummyHash()), this.limiter);
      // A reset that landed during the check (another process) makes the checked hash stale: read
      // the user again and refuse unless it is still the same hash.
      this.syncUsers();
      const current = found ? this.users.find((u) => u.id === found.id) : undefined;
      const ok = verified && !!current && current.pwHash === found!.pwHash && current.pwChangedAt === found!.pwChangedAt;
      if (!found || !ok) {
        this.rateLimiter.fail(keys);
        appendAudit(this.stateDir, '-', 'login.failure', null, this.now());
        return { ok: false, error: 'invalid_credentials' };
      }
      this.rateLimiter.succeed(keys);
      return found;
    });
    if ('ok' in checked) return checked;
    const user = checked;
    // A new id at every login (no fixation); the session the browser had before is ended.
    if (previousSessionId) await this.logout(previousSessionId, false);
    const session = await this.createSession(user.id, checkedAt);
    appendAudit(this.stateDir, user.id, 'login.success', user.id, this.now());
    return { ok: true, session };
  }

  /** `authAt`: when the credentials were checked; sessions older than the user's pwChangedAt are invalid. */
  private async createSession(userId: string, authAt?: number): Promise<NewSession> {
    const id = randomToken(32);
    const csrf = randomToken(32);
    const t = this.now();
    const rec: SessionRecord = { idHash: sha256(id), userId, csrf, createdAt: authAt ?? t, lastSeenAt: t, expiresAt: t + SESSION_ABSOLUTE_MS };
    await this.writeSessions((all) => [...all, rec]);
    return { id, csrf, userId };
  }

  /** The signed-in user of a raw session id, or null (expired, unknown, or ended by a password reset). */
  getSession(rawId: string | undefined): SessionView | null {
    if (!rawId || rawId.length > 128) return null;
    this.syncSessions();
    this.syncUsers();
    const idHash = sha256(rawId);
    const t = this.now();
    const s = this.sessions.find((x) => safeEqual(x.idHash, idHash));
    if (!s || !this.isLive(s, t)) return null;
    const user = this.users.find((u) => u.id === s.userId);
    if (!user || s.createdAt < user.pwChangedAt) return null;
    if (t - s.lastSeenAt >= LAST_SEEN_WRITE_MS) {
      s.lastSeenAt = t;
      void this.writeSessions((all) => all.map((x) => (x.idHash === idHash ? { ...x, lastSeenAt: t } : x))).catch(() => undefined);
    }
    return { userId: user.id, csrf: s.csrf, user: { id: user.id, name: user.name, email: user.email, role: user.role } };
  }

  async logout(rawId: string, audit = true): Promise<void> {
    const idHash = sha256(rawId);
    this.syncSessions();
    const s = this.sessions.find((x) => x.idHash === idHash);
    if (!s) return;
    await this.writeSessions((all) => all.filter((x) => x.idHash !== idHash));
    if (audit) appendAudit(this.stateDir, s.userId, 'logout', s.userId, this.now());
  }

  /** Waits for queued writes (tests, shutdown). */
  async flush(): Promise<void> {
    await this.usersQueue.run(() => undefined);
    await this.sessionsQueue.run(() => undefined);
  }
}

// ---------------------------------------------------------------- reset-password

export type ResetResult = 'ok' | 'no_user' | 'too_short' | 'too_long';

/**
 * `secscan admin reset-password` (§4 Password reset): replaces the user's hash, ends every session of
 * that user and records `password.reset`. Runs in its own process next to the service; the service
 * reads the changed files again on its next request, and `pwChangedAt` invalidates older sessions even
 * if a write of the service races with this one.
 */
export async function resetPassword(
  stateDir: string,
  emailIn: string,
  password: string,
  opts: { now?: () => number; scryptParams?: ScryptParams; limiter?: Semaphore } = {},
): Promise<ResetResult> {
  if (password.length < PASSWORD_MIN) return 'too_short';
  if (password.length > PASSWORD_MAX) return 'too_long';
  const now = opts.now ?? (() => Date.now());
  ensureAdminStateDir(stateDir);
  const files = adminFiles(stateDir);
  const email = normalizeEmail(emailIn);
  const users = readJsonArray<UserRecord>(files.users);
  const idx = users.findIndex((u) => u.email === email);
  const user = users[idx];
  if (!user) return 'no_user';
  const pw = await hashPassword(password, opts.scryptParams ?? SCRYPT_PARAMS, opts.limiter);
  const t = now();
  users[idx] = { ...user, ...pw, pwChangedAt: t };
  writeFileAtomic(files.users, JSON.stringify(users, null, 2) + '\n');
  const sessions = readJsonArray<SessionRecord>(files.sessions).filter((s) => s.userId !== user.id);
  writeFileAtomic(files.sessions, JSON.stringify(sessions, null, 2) + '\n');
  appendAudit(stateDir, 'cli', 'password.reset', user.id, t);
  return 'ok';
}

/**
 * Reads `count` lines from `input`, writing each prompt to `output`. On a terminal the typed text is
 * not echoed. The password never comes from an argument or the environment (§4).
 */
export async function readSecretLines(
  prompts: readonly string[],
  input: NodeJS.ReadableStream & { isTTY?: boolean; setRawMode?: (on: boolean) => unknown },
  output: NodeJS.WritableStream,
): Promise<string[]> {
  const answers: string[] = [];
  const tty = input.isTTY === true && typeof input.setRawMode === 'function';
  let buf = '';
  let idx = 0;
  let prevCR = false;
  if (prompts.length === 0) return answers;
  output.write(prompts[0]!);
  return new Promise<string[]>((done, fail) => {
    const finish = (err?: Error): void => {
      input.removeListener('data', onData);
      input.removeListener('end', onEnd);
      if (tty) input.setRawMode!(false);
      input.pause();
      if (err) fail(err);
      else done(answers);
    };
    const pushLine = (line: string): boolean => {
      answers.push(line);
      if (tty) output.write('\n');
      idx++;
      if (idx >= prompts.length) {
        finish();
        return true;
      }
      output.write(prompts[idx]!);
      return false;
    };
    const onData = (chunk: Buffer | string): void => {
      const text = typeof chunk === 'string' ? chunk : chunk.toString('utf8');
      for (const ch of text) {
        const afterCR = prevCR;
        prevCR = ch === '\r';
        if (ch === '\u0003' || ch === '\u0004') {
          if (tty) output.write('\n');
          finish(new Error('cancelled'));
          return;
        }
        if (ch === '\r' || ch === '\n') {
          if (ch === '\n' && afterCR) continue;
          const line = buf;
          buf = '';
          if (pushLine(line)) return;
          continue;
        }
        if (tty && (ch === '\u007f' || ch === '\b')) {
          buf = [...buf].slice(0, -1).join('');
          continue;
        }
        buf += ch;
      }
    };
    const onEnd = (): void => {
      if (buf !== '' && pushLine(buf)) return;
      finish(new Error('input ended'));
    };
    if (tty) input.setRawMode!(true);
    input.on('data', onData);
    input.on('end', onEnd);
    input.resume();
  });
}

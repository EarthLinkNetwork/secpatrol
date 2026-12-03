// docs/specs/admin-ui-min.md §4 and §8.1 (setup token, password, sessions, CSRF, rate limit, auth guard,
// reset-password) for the m19 sign-in of the admin service.
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { request } from 'node:http';
import { createHash } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { PassThrough } from 'node:stream';
import {
  AdminAuth,
  SCRYPT_PARAMS,
  SESSION_ABSOLUTE_MS,
  SESSION_IDLE_MS,
  SETUP_TOKEN_RE,
  SETUP_TOKEN_TTL_MS,
  Semaphore,
  adminFiles,
  generateSetupToken,
  hashPassword,
  readSecretLines,
  resetPassword,
  scryptHash,
  verifyPassword,
  type ScryptParams,
} from '../../src/admin/auth.js';
import { PUBLIC_API_ROUTES, ROUTES, startAdmin, type StartedAdmin } from '../../src/admin/server.js';

/** Small parameters so the tests run fast; one test below uses the real SCRYPT_PARAMS. */
const FAST: ScryptParams = { N: 1024, r: 8, p: 1, keylen: 64, maxmem: 32 * 1024 * 1024 };
const PW = 'correct horse battery';
const EMAIL = 'admin@example.com';

let dir: string;
let clock: number;
const now = (): number => clock;

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'secpatrol-auth-'));
  clock = Date.UTC(2026, 10, 29, 12, 0, 0);
});
afterEach(() => {
  rmSync(dir, { recursive: true, force: true });
});

function newAuth(): AdminAuth {
  return new AdminAuth({ stateDir: dir, now, scryptParams: FAST });
}

async function setupAdmin(auth: AdminAuth): Promise<string> {
  const token = await auth.issueSetupToken();
  const r = await auth.completeSetup({ token, name: 'Alex', email: EMAIL, password: PW }, '127.0.0.1');
  expect(r.ok).toBe(true);
  return r.ok ? r.session.id : '';
}

function readJson(path: string): unknown {
  return JSON.parse(readFileSync(path, 'utf8'));
}

describe('setup token', () => {
  it('has the format SETUP-XXXX-XXXX', () => {
    const seen = new Set<string>();
    for (let i = 0; i < 200; i++) {
      const tk = generateSetupToken();
      expect(tk).toMatch(SETUP_TOKEN_RE);
      seen.add(tk);
    }
    expect(seen.size).toBe(200);
  });

  it('stores only its hash, with mode 0600', async () => {
    const auth = newAuth();
    const token = await auth.issueSetupToken();
    expect(token).toMatch(SETUP_TOKEN_RE);
    const file = adminFiles(dir).setup;
    const raw = readFileSync(file, 'utf8');
    expect(raw).not.toContain(token!);
    expect(raw).not.toContain(token!.replace(/-/g, ''));
    expect(Object.keys(readJson(file) as object).sort()).toEqual(['expiresAt', 'salt', 'scryptParams', 'tokenHash', 'usedAt']);
    expect(statSync(file).mode & 0o777).toBe(0o600);
  });

  it('expires after 30 minutes', async () => {
    const auth = newAuth();
    const token = await auth.issueSetupToken();
    clock += SETUP_TOKEN_TTL_MS;
    const r = await auth.completeSetup({ token, name: 'Alex', email: EMAIL, password: PW }, 'a');
    expect(r).toEqual({ ok: false, error: 'invalid_token' });
    expect(auth.hasAdmin()).toBe(false);
  });

  it('works once: setup.json is gone and a second use is refused', async () => {
    const auth = newAuth();
    const token = await auth.issueSetupToken();
    const first = await auth.completeSetup({ token, name: 'Alex', email: EMAIL, password: PW }, 'a');
    expect(first.ok).toBe(true);
    expect(existsSync(adminFiles(dir).setup)).toBe(false);
    const again = await auth.completeSetup({ token, name: 'Eve', email: 'eve@example.com', password: PW }, 'a');
    expect(again).toEqual({ ok: false, error: 'already_done' });
    expect((readJson(adminFiles(dir).users) as unknown[]).length).toBe(1);
  });

  it('is never issued again once an admin exists', async () => {
    const auth = newAuth();
    await setupAdmin(auth);
    expect(await newAuth().issueSetupToken()).toBeNull();
    expect(existsSync(adminFiles(dir).setup)).toBe(false);
    expect(auth.setupNeeded()).toBe(false);
  });

  it('every start without an admin issues a new token and the old one stops working', async () => {
    const old = await newAuth().issueSetupToken();
    const restarted = newAuth();
    const fresh = await restarted.issueSetupToken();
    expect(fresh).not.toBe(old);
    expect(await restarted.completeSetup({ token: old, name: 'A', email: EMAIL, password: PW }, 'a')).toEqual({ ok: false, error: 'invalid_token' });
    expect((await restarted.completeSetup({ token: fresh, name: 'A', email: EMAIL, password: PW }, 'a')).ok).toBe(true);
  });

  it('of two concurrent setups exactly one creates an admin', async () => {
    const auth = newAuth();
    const token = await auth.issueSetupToken();
    const rs = await Promise.all([
      auth.completeSetup({ token, name: 'A', email: 'a@example.com', password: PW }, 'x'),
      auth.completeSetup({ token, name: 'B', email: 'b@example.com', password: PW }, 'y'),
    ]);
    expect(rs.filter((r) => r.ok)).toHaveLength(1);
    expect((readJson(adminFiles(dir).users) as unknown[]).length).toBe(1);
  });

  it('refuses a malformed request before touching the token', async () => {
    const auth = newAuth();
    const token = await auth.issueSetupToken();
    const r = await auth.completeSetup({ token, name: ' ', email: 'nope', password: 'short' }, 'a');
    expect(r).toEqual({ ok: false, error: 'invalid_input', fields: ['name', 'email', 'password'] });
    expect((await auth.completeSetup({ token, name: 'A', email: EMAIL, password: PW }, 'a')).ok).toBe(true);
  });
});

describe('password hashing', () => {
  it('round-trips with the stated scrypt parameters and maxmem, stores them, and refuses a wrong password', async () => {
    expect(SCRYPT_PARAMS).toEqual({ N: 2 ** 17, r: 8, p: 1, keylen: 64, maxmem: 256 * 1024 * 1024 });
    // 128 * N * r bytes are needed; maxmem must be above that or scrypt refuses.
    expect(SCRYPT_PARAMS.maxmem).toBeGreaterThan(128 * SCRYPT_PARAMS.N * SCRYPT_PARAMS.r);
    const rec = await hashPassword(PW);
    expect(rec.scryptParams).toEqual(SCRYPT_PARAMS);
    expect(Buffer.from(rec.pwSalt, 'base64')).toHaveLength(16);
    expect(Buffer.from(rec.pwHash, 'base64')).toHaveLength(64);
    expect(await verifyPassword(PW, rec)).toBe(true);
    expect(await verifyPassword(PW + 'x', rec)).toBe(false);
  }, 30_000);

  it('runs at most 2 hashes at a time; a third waits until one ends', async () => {
    const sem = new Semaphore(2);
    const salt = Buffer.alloc(16, 1);
    const order: number[] = [];
    const ps = [1, 2, 3].map((i) => scryptHash('x', salt, FAST, sem).then(() => order.push(i)));
    expect(sem.running).toBe(2);
    expect(sem.queued).toBe(1);
    await Promise.all(ps);
    // The third starts only after one of the first two ends, so it can not end first. It may end
    // before the slower of the two (scrypt runs on the thread pool), so the finish order is not fixed.
    expect(order.indexOf(3)).toBeGreaterThan(0);
    expect(order.slice().sort()).toEqual([1, 2, 3]);
    expect(sem.running).toBe(0);
  });

  it('starts the third task only after one of the first two has ended', async () => {
    const sem = new Semaphore(2);
    const ends: Array<() => void> = [];
    const started: number[] = [];
    const task = (i: number) => () =>
      new Promise<void>((done) => {
        started.push(i);
        ends.push(done);
      });
    const ps = [1, 2, 3].map((i) => sem.run(task(i)));
    await Promise.resolve();
    expect(started).toEqual([1, 2]);
    ends[1]();
    await ps[1];
    await new Promise((go) => setImmediate(go));
    expect(started).toEqual([1, 2, 3]);
    ends[0]();
    ends[2]();
    await Promise.all(ps);
    expect(sem.running).toBe(0);
  });

  it('users.json holds only salted hashes', async () => {
    await setupAdmin(newAuth());
    const raw = readFileSync(adminFiles(dir).users, 'utf8');
    expect(raw).not.toContain(PW);
    const [u] = readJson(adminFiles(dir).users) as Array<Record<string, unknown>>;
    expect(u).toMatchObject({ name: 'Alex', email: EMAIL, role: 'admin', scryptParams: FAST });
    expect(statSync(adminFiles(dir).users).mode & 0o777).toBe(0o600);
  });
});

describe('sessions', () => {
  it('stores only the SHA-256 of the id', async () => {
    const id = await setupAdmin(newAuth());
    const raw = readFileSync(adminFiles(dir).sessions, 'utf8');
    expect(raw).not.toContain(id);
    expect(raw).toContain(createHashHex(id));
  });

  it('ends after 12 h idle', async () => {
    const auth = newAuth();
    const id = await setupAdmin(auth);
    clock += SESSION_IDLE_MS - 1000;
    expect(auth.getSession(id)).not.toBeNull();
    clock += SESSION_IDLE_MS - 1000;
    expect(auth.getSession(id)).not.toBeNull();
    clock += SESSION_IDLE_MS;
    expect(auth.getSession(id)).toBeNull();
  });

  it('ends 7 days after login even when used all the time', async () => {
    const auth = newAuth();
    const id = await setupAdmin(auth);
    const end = clock + SESSION_ABSOLUTE_MS;
    while (clock + 6 * 3600_000 < end) {
      clock += 6 * 3600_000;
      expect(auth.getSession(id)).not.toBeNull();
    }
    clock = end;
    expect(auth.getSession(id)).toBeNull();
  });

  it('gets a new id at every login, ends the previous one, and logout removes the record', async () => {
    const auth = newAuth();
    const first = await setupAdmin(auth);
    const r = await auth.login(EMAIL, PW, 'a', first);
    expect(r.ok).toBe(true);
    const second = r.ok ? r.session.id : '';
    expect(second).not.toBe(first);
    expect(auth.getSession(first)).toBeNull();
    expect(auth.getSession(second)?.user.email).toBe(EMAIL);
    await auth.logout(second);
    expect(auth.getSession(second)).toBeNull();
    expect(readJson(adminFiles(dir).sessions)).toEqual([]);
  });

  it('many concurrent logins leave sessions.json valid JSON with every session in it', async () => {
    const auth = newAuth();
    await setupAdmin(auth);
    const rs = await Promise.all(Array.from({ length: 12 }, (_, i) => auth.login(EMAIL, PW, `c${i}`)));
    const ids = rs.map((r) => (r.ok ? r.session.id : ''));
    expect(ids.every((x) => x.length > 0)).toBe(true);
    const stored = readJson(adminFiles(dir).sessions) as Array<{ idHash: string }>;
    for (const id of ids) expect(stored.some((s) => s.idHash === createHashHex(id))).toBe(true);
  });
});

describe('rate limit', () => {
  it('locks for 60 s after 5 failures, even for the right password, then lets the user in', async () => {
    const auth = newAuth();
    await setupAdmin(auth);
    for (let i = 0; i < 5; i++) expect(await auth.login(EMAIL, 'wrong password!', 'a')).toEqual({ ok: false, error: 'invalid_credentials' });
    expect(await auth.login(EMAIL, PW, 'a')).toEqual({ ok: false, error: 'locked', retryAfter: 60 });
    // The per-email key locks a second address too.
    expect((await auth.login(EMAIL, PW, 'b')).ok).toBe(false);
    clock += 60_000;
    expect((await auth.login(EMAIL, PW, 'a')).ok).toBe(true);
  });

  it('gives the same answer for an unknown user and a wrong password', async () => {
    const auth = newAuth();
    await setupAdmin(auth);
    const wrong = await auth.login(EMAIL, 'wrong password!', 'a');
    const unknown = await auth.login('nobody@example.com', 'wrong password!', 'b');
    expect(unknown).toEqual(wrong);
  });

  it('counts concurrent wrong logins while scrypt still runs: of 30 sent at once at most 5 reach scrypt', async () => {
    const auth = newAuth();
    await setupAdmin(auth);
    const results = await Promise.all(Array.from({ length: 30 }, () => auth.login(EMAIL, 'wrong password!', 'a')));
    const failed = results.filter((r) => !r.ok && r.error === 'invalid_credentials').length;
    const locked = results.filter((r) => !r.ok && r.error === 'locked').length;
    expect(failed).toBe(5);
    expect(locked).toBe(25);
    expect(auth.rateLimiter.busyKeys).toBe(0);
    // The five failures lock the key: even the right password waits the full 60 s.
    expect(await auth.login(EMAIL, PW, 'a')).toEqual({ ok: false, error: 'locked', retryAfter: 60 });
    clock += 60_000;
    expect((await auth.login(EMAIL, PW, 'a')).ok).toBe(true);
  });

  it('lets the queue go on when an attempt throws, and leaves no key behind', async () => {
    const auth = newAuth();
    const keys = ['email:x', 'addr:a'];
    const order: string[] = [];
    const first = auth.rateLimiter.serialize(keys, async () => {
      order.push('first');
      throw new Error('boom');
    });
    const second = auth.rateLimiter.serialize(['addr:a'], async () => {
      order.push('second');
      return 2;
    });
    await expect(first).rejects.toThrow('boom');
    expect(await second).toBe(2);
    expect(order).toEqual(['first', 'second']);
    expect(auth.rateLimiter.busyKeys).toBe(0);
  });

  it('makes the dummy hash before the first login, so an unknown email costs one scrypt call like a wrong password', async () => {
    let calls = 0;
    class Counting extends Semaphore {
      override run<T>(task: () => Promise<T>): Promise<T> {
        calls++;
        return super.run(task);
      }
    }
    const auth = new AdminAuth({ stateDir: dir, now, scryptParams: FAST, limiter: new Counting(2) });
    await setupAdmin(auth);
    await auth.prepare();
    expect(auth.prepared).toBe(true);
    calls = 0;
    await auth.login('nobody@example.com', 'wrong password!', 'b');
    expect(calls).toBe(1);
    calls = 0;
    await auth.login(EMAIL, 'wrong password!', 'c');
    expect(calls).toBe(1);
  });

  it('counts setup token failures with the same limiter', async () => {
    const auth = newAuth();
    const token = await auth.issueSetupToken();
    for (let i = 0; i < 5; i++) {
      expect(await auth.completeSetup({ token: 'SETUP-AAAA-AAAA', name: 'A', email: EMAIL, password: PW }, 'a')).toEqual({ ok: false, error: 'invalid_token' });
    }
    expect(await auth.completeSetup({ token, name: 'A', email: EMAIL, password: PW }, 'a')).toEqual({ ok: false, error: 'locked', retryAfter: 60 });
  });
});

describe('reset-password', () => {
  it('replaces the hash, ends the sessions of that user, and records password.reset', async () => {
    const auth = newAuth();
    const id = await setupAdmin(auth);
    const before = readFileSync(adminFiles(dir).users, 'utf8');
    clock += 1000;
    expect(await resetPassword(dir, 'ADMIN@example.com ', 'a brand new password', { now, scryptParams: FAST })).toBe('ok');
    expect(readFileSync(adminFiles(dir).users, 'utf8')).not.toBe(before);
    // The running service sees the change on its next request.
    expect(auth.getSession(id)).toBeNull();
    expect(readJson(adminFiles(dir).sessions)).toEqual([]);
    expect((await auth.login(EMAIL, PW, 'a')).ok).toBe(false);
    expect((await auth.login(EMAIL, 'a brand new password', 'b')).ok).toBe(true);
    const audit = readFileSync(join(dir, 'admin', 'audit.jsonl'), 'utf8');
    expect(audit).toContain('"event":"password.reset"');
    expect(audit).not.toContain('brand new');
    expect(audit).not.toContain(EMAIL);
  });

  /** Starts a login of the old password that waits for the scrypt slot, resets meanwhile, then lets it finish. */
  async function loginAcrossReset(tick: number) {
    const limiter = new Semaphore(1);
    const auth = new AdminAuth({ stateDir: dir, now, scryptParams: FAST, limiter });
    await setupAdmin(auth);
    // Hold the only scrypt slot: the login below checks the old password only after the reset.
    let release!: () => void;
    const hold = limiter.run(() => new Promise<void>((go) => (release = go)));
    clock += tick;
    const pending = auth.login(EMAIL, PW, 'c');
    // Wait until the login has read the user and is waiting for the scrypt slot.
    while (limiter.queued === 0) await new Promise((go) => setImmediate(go));
    clock += tick;
    expect(await resetPassword(dir, EMAIL, 'a brand new password', { now, scryptParams: FAST })).toBe('ok');
    clock += tick;
    release();
    await hold;
    return { auth, result: await pending };
  }

  it('refuses a login whose password check started before a reset', async () => {
    const { result } = await loginAcrossReset(1000);
    expect(result).toEqual({ ok: false, error: 'invalid_credentials' });
  });

  it('refuses it also when the check and the reset fall in the same millisecond', async () => {
    const { auth, result } = await loginAcrossReset(0);
    expect(result).toEqual({ ok: false, error: 'invalid_credentials' });
    // The new password still works afterwards.
    expect((await auth.login(EMAIL, 'a brand new password', 'd')).ok).toBe(true);
  });

  it('refuses an unknown email and a short password', async () => {
    await setupAdmin(newAuth());
    expect(await resetPassword(dir, 'nobody@example.com', 'a brand new password', { scryptParams: FAST })).toBe('no_user');
    expect(await resetPassword(dir, EMAIL, 'short', { scryptParams: FAST })).toBe('too_short');
  });

  it('reads the password twice from the input stream, not from arguments', async () => {
    const input = new PassThrough();
    const output = new PassThrough();
    let shown = '';
    output.on('data', (d: Buffer) => (shown += d.toString('utf8')));
    const p = readSecretLines(['New password: ', 'Repeat: '], input, output);
    input.write('first secret\r\n');
    input.write('second secret\n');
    expect(await p).toEqual(['first secret', 'second secret']);
    expect(shown).toBe('New password: Repeat: ');
    const short = new PassThrough();
    const q = readSecretLines(['a', 'b'], short, new PassThrough());
    short.end('only one\n');
    await expect(q).rejects.toThrow('input ended');
  });
});

// ---------------------------------------------------------------- over HTTP

function createHashHex(v: string): string {
  return createHash('sha256').update(v, 'utf8').digest('hex');
}

interface Res {
  status: number;
  headers: Record<string, string | string[] | undefined>;
  body: string;
  json: Record<string, unknown>;
  cookies: string[];
}

function call(port: number, method: string, path: string, opts: { headers?: Record<string, string>; body?: unknown } = {}): Promise<Res> {
  return new Promise((done, fail) => {
    const payload = opts.body === undefined ? undefined : JSON.stringify(opts.body);
    const headers: Record<string, string> = { ...(opts.headers ?? {}) };
    if (payload !== undefined) {
      headers['Content-Type'] ??= 'application/json';
      headers['Content-Length'] = String(Buffer.byteLength(payload));
    }
    const req = request({ host: '127.0.0.1', port, path, method, headers }, (res) => {
      let body = '';
      res.setEncoding('utf8');
      res.on('data', (c: string) => (body += c));
      res.on('end', () => {
        let json: Record<string, unknown> = {};
        try {
          json = JSON.parse(body) as Record<string, unknown>;
        } catch {
          /* not JSON */
        }
        const sc = res.headers['set-cookie'];
        done({ status: res.statusCode ?? 0, headers: res.headers, body, json, cookies: Array.isArray(sc) ? sc : sc ? [sc] : [] });
      });
    });
    req.on('error', fail);
    if (payload !== undefined) req.write(payload);
    req.end();
  });
}

function cookieValue(cookies: string[], name: string): string | undefined {
  for (const c of cookies) {
    const m = new RegExp(`^${name}=([^;]*)`).exec(c);
    if (m) return m[1];
  }
  return undefined;
}

describe('admin API sign-in over HTTP', () => {
  let admin: StartedAdmin;
  let lines: string[];
  let origin: string;

  beforeEach(async () => {
    lines = [];
    admin = await startAdmin({
      host: '127.0.0.1',
      port: 0,
      stateDir: dir,
      cliConfigPath: join(dir, 'none.yaml'),
      log: (l) => lines.push(l),
      scryptParams: FAST,
      now,
    });
    origin = `http://localhost:${admin.port}`;
  });
  afterEach(async () => {
    await admin.close();
  });

  function tokenFromLog(): string {
    const hits = lines.map((l) => /SETUP-[A-Z0-9]{4}-[A-Z0-9]{4}/.exec(l)?.[0]).filter(Boolean);
    expect(hits).toHaveLength(1);
    return hits[0]!;
  }

  async function preCsrf(): Promise<string> {
    const r = await call(admin.port, 'GET', '/api/setup');
    expect(r.status).toBe(200);
    const c = r.json.csrf as string;
    expect(cookieValue(r.cookies, 'sp_csrf')).toBe(c);
    expect(r.cookies[0]).toMatch(/; HttpOnly; SameSite=Strict; Path=\//);
    return c;
  }

  async function doSetup(): Promise<{ sid: string; csrf: string }> {
    const pre = await preCsrf();
    const r = await call(admin.port, 'POST', '/api/setup', {
      headers: { Origin: origin, 'X-CSRF-Token': pre, Cookie: `sp_csrf=${pre}` },
      body: { token: tokenFromLog(), name: 'Alex', email: EMAIL, password: PW },
    });
    expect(r.status).toBe(201);
    const sid = cookieValue(r.cookies, 'sp_session')!;
    const s = await call(admin.port, 'GET', '/api/session', { headers: { Cookie: `sp_session=${sid}` } });
    expect(s.status).toBe(200);
    return { sid, csrf: s.json.csrf as string };
  }

  it('prints the setup token once and only in that line', async () => {
    const token = tokenFromLog();
    await doSetup();
    expect(lines.filter((l) => l.includes(token))).toHaveLength(1);
    expect(lines.join('\n')).not.toContain(PW);
  });

  it('setup → session → logout, with HttpOnly SameSite=Strict cookies', async () => {
    expect((await call(admin.port, 'GET', '/api/setup')).json.needed).toBe(true);
    const pre = await preCsrf();
    const r = await call(admin.port, 'POST', '/api/setup', {
      headers: { Origin: origin, 'X-CSRF-Token': pre, Cookie: `sp_csrf=${pre}` },
      body: { token: tokenFromLog(), name: 'Alex', email: EMAIL, password: PW },
    });
    expect(r.status).toBe(201);
    const sessionCookie = r.cookies.find((c) => c.startsWith('sp_session='))!;
    expect(sessionCookie).toMatch(/^sp_session=[A-Za-z0-9_-]{43}; HttpOnly; SameSite=Strict; Path=\/; Max-Age=604800$/);
    expect(r.body).not.toContain(cookieValue(r.cookies, 'sp_session')!);
    const sid = cookieValue(r.cookies, 'sp_session')!;
    const s = await call(admin.port, 'GET', '/api/session', { headers: { Cookie: `sp_session=${sid}` } });
    expect(s.json).toMatchObject({ user: { name: 'Alex', email: EMAIL, role: 'admin' }, version: expect.any(String) });
    expect(JSON.stringify(s.json)).not.toMatch(/pwHash|pwSalt|idHash/);
    expect((await call(admin.port, 'GET', '/api/setup')).json.needed).toBe(false);

    const out = await call(admin.port, 'POST', '/api/logout', { headers: { Origin: origin, 'X-CSRF-Token': s.json.csrf as string, Cookie: `sp_session=${sid}` }, body: {} });
    expect(out.status).toBe(200);
    expect(out.cookies[0]).toMatch(/^sp_session=; .*Max-Age=0/);
    expect((await call(admin.port, 'GET', '/api/session', { headers: { Cookie: `sp_session=${sid}` } })).status).toBe(401);
  });

  it('login with the double-submit cookie; wrong password and unknown user get the same 401', async () => {
    await doSetup();
    const pre = await preCsrf();
    const h = { Origin: origin, 'X-CSRF-Token': pre, Cookie: `sp_csrf=${pre}` };
    const wrong = await call(admin.port, 'POST', '/api/login', { headers: h, body: { email: EMAIL, password: 'nope nope nope' } });
    const unknown = await call(admin.port, 'POST', '/api/login', { headers: h, body: { email: 'x@example.com', password: 'nope nope nope' } });
    expect(wrong.status).toBe(401);
    expect(unknown.status).toBe(401);
    expect(unknown.body).toBe(wrong.body);
    const ok = await call(admin.port, 'POST', '/api/login', { headers: h, body: { email: EMAIL, password: PW } });
    expect(ok.status).toBe(200);
    expect(cookieValue(ok.cookies, 'sp_session')).toBeTruthy();
  });

  it('answers 429 with Retry-After after 5 failed logins', async () => {
    await doSetup();
    const pre = await preCsrf();
    const h = { Origin: origin, 'X-CSRF-Token': pre, Cookie: `sp_csrf=${pre}` };
    for (let i = 0; i < 5; i++) expect((await call(admin.port, 'POST', '/api/login', { headers: h, body: { email: EMAIL, password: 'nope nope nope' } })).status).toBe(401);
    const locked = await call(admin.port, 'POST', '/api/login', { headers: h, body: { email: EMAIL, password: PW } });
    expect(locked.status).toBe(429);
    expect(locked.json).toEqual({ error: 'locked', retryAfter: 60 });
    expect(locked.headers['retry-after']).toBe('60');
  });

  it('answers 429 to concurrent wrong logins past the fifth and keeps 5 login.failure entries', async () => {
    expect(admin.auth.prepared).toBe(true);
    await doSetup();
    const pre = await preCsrf();
    const h = { Origin: origin, 'X-CSRF-Token': pre, Cookie: `sp_csrf=${pre}` };
    const rs = await Promise.all(
      Array.from({ length: 30 }, () => call(admin.port, 'POST', '/api/login', { headers: h, body: { email: EMAIL, password: 'nope nope nope' } })),
    );
    expect(rs.filter((r) => r.status === 401)).toHaveLength(5);
    expect(rs.filter((r) => r.status === 429)).toHaveLength(25);
    const audit = readFileSync(join(dir, 'admin', 'audit.jsonl'), 'utf8');
    expect(audit.split('\n').filter((l) => l.includes('login.failure'))).toHaveLength(5);
  });

  describe('CSRF', () => {
    it('refuses a missing or wrong token with 403 (session routes)', async () => {
      const { sid, csrf } = await doSetup();
      const base = { Origin: origin, Cookie: `sp_session=${sid}` };
      expect((await call(admin.port, 'POST', '/api/logout', { headers: base, body: {} })).status).toBe(403);
      expect((await call(admin.port, 'POST', '/api/logout', { headers: { ...base, 'X-CSRF-Token': csrf + 'x' }, body: {} })).status).toBe(403);
      // The session is still there: nothing was changed by the refused requests.
      expect((await call(admin.port, 'GET', '/api/session', { headers: { Cookie: `sp_session=${sid}` } })).status).toBe(200);
    });

    it('refuses a missing or mismatched double-submit cookie with 403 (setup and login)', async () => {
      const pre = await preCsrf();
      const body = { email: EMAIL, password: PW };
      expect((await call(admin.port, 'POST', '/api/login', { headers: { Origin: origin, 'X-CSRF-Token': pre }, body })).status).toBe(403);
      expect((await call(admin.port, 'POST', '/api/login', { headers: { Origin: origin, Cookie: `sp_csrf=${pre}` }, body })).status).toBe(403);
      const other = 'A'.repeat(43);
      expect((await call(admin.port, 'POST', '/api/login', { headers: { Origin: origin, 'X-CSRF-Token': other, Cookie: `sp_csrf=${pre}` }, body })).status).toBe(403);
      expect((await call(admin.port, 'POST', '/api/setup', { headers: { Origin: origin }, body: { token: tokenFromLog() } })).status).toBe(403);
    });

    it('refuses a wrong Origin, and a non-GET with neither Origin nor Referer, with 403', async () => {
      const { sid, csrf } = await doSetup();
      const good = { 'X-CSRF-Token': csrf, Cookie: `sp_session=${sid}` };
      for (const o of ['http://evil.example', 'null', `http://localhost.evil.example:${admin.port}`, 'file://', 'http://user@localhost']) {
        expect((await call(admin.port, 'POST', '/api/logout', { headers: { ...good, Origin: o }, body: {} })).status, o).toBe(403);
      }
      expect((await call(admin.port, 'POST', '/api/logout', { headers: { ...good, Referer: 'http://evil.example/x' }, body: {} })).status).toBe(403);
      expect((await call(admin.port, 'POST', '/api/logout', { headers: good, body: {} })).status).toBe(403);
      // A Referer of an allowed host is accepted when there is no Origin.
      expect((await call(admin.port, 'POST', '/api/logout', { headers: { ...good, Referer: `http://127.0.0.1:${admin.port}/` }, body: {} })).status).toBe(200);
    });
  });

  it('auth guard: every /api route except setup and login answers 401 without a session', async () => {
    const guarded = ROUTES.filter((r) => r.path.startsWith('/api/') && !PUBLIC_API_ROUTES.has(`${r.method} ${r.path}`));
    expect(guarded.length).toBeGreaterThan(0);
    // Every route is either public (listed) or behind the session guard; a new route cannot skip both.
    for (const r of ROUTES.filter((x) => x.path.startsWith('/api/'))) {
      if (!PUBLIC_API_ROUTES.has(`${r.method} ${r.path}`)) expect(r.auth, `${r.method} ${r.path}`).toBe('session');
    }
    for (const r of guarded) {
      for (const cookie of [undefined, 'sp_session=not-a-session']) {
        const headers: Record<string, string> = { Origin: origin, 'X-CSRF-Token': 'x'.repeat(43) };
        if (cookie) headers.Cookie = cookie;
        const res = await call(admin.port, r.method, r.path, { headers, ...(r.method === 'GET' ? {} : { body: {} }) });
        expect(res.status, `${r.method} ${r.path}`).toBe(401);
        expect(res.json).toEqual({ error: 'unauthenticated' });
      }
    }
  });

  it('refuses non-JSON and over-large bodies', async () => {
    const pre = await preCsrf();
    const h = { Origin: origin, 'X-CSRF-Token': pre, Cookie: `sp_csrf=${pre}` };
    expect((await call(admin.port, 'POST', '/api/login', { headers: { ...h, 'Content-Type': 'text/plain' }, body: {} })).status).toBe(415);
    expect((await call(admin.port, 'POST', '/api/login', { headers: h, body: { email: 'x'.repeat(70 * 1024) } })).status).toBe(413);
  });

  it('a password reset from the CLI signs the browser out', async () => {
    const { sid } = await doSetup();
    clock += 1000;
    expect(await resetPassword(dir, EMAIL, 'a brand new password', { now, scryptParams: FAST })).toBe('ok');
    expect((await call(admin.port, 'GET', '/api/session', { headers: { Cookie: `sp_session=${sid}` } })).status).toBe(401);
  });
});

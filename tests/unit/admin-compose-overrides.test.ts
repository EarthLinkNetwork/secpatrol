// CI check of the two compose overrides (docs/specs/admin-schedule-and-external-store.md §4.2, §5, §7):
//  - compose.external-store.yaml: the git token is in `store-sync` only; the admin's mount of the store is `:ro`;
//    the admin's SECPATROL_ADMIN_EXTERNAL_PREFIX comes from SECPATROL_REPORTS_PATH_PREFIX.
//  - compose.proxy.yaml: only `proxy` joins admin-net besides the admin; the admin publishes on 127.0.0.1 only;
//    the proxy has a fixed address that the admin is told is its trusted proxy.
// Two layers, as in admin-compose.test.ts: the files parsed and merged here (always), and `docker compose config`
// (when docker compose is installed; required when SECPATROL_REQUIRE_COMPOSE=1).
import { describe, expect, it } from 'vitest';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parse } from 'yaml';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
const base = join(root, 'docker', 'compose.yaml');
const storeFile = join(root, 'docker', 'compose.external-store.yaml');
const proxyFile = join(root, 'docker', 'compose.proxy.yaml');

type Obj = Record<string, unknown>;
type Svc = Obj;
interface Doc {
  services: Record<string, Svc>;
  networks?: Record<string, Obj>;
  volumes?: Record<string, unknown>;
}

/** ${VAR}, ${VAR:-d}, ${VAR-d} for an empty environment. */
function interpolate(value: unknown): unknown {
  if (typeof value === 'string') return value.replace(/\$\{([A-Za-z_][A-Za-z0-9_]*)(?::?-([^}]*))?\}/g, (_m, _n: string, d?: string) => d ?? '');
  if (Array.isArray(value)) return value.map(interpolate);
  if (value && typeof value === 'object') return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, interpolate(v)]));
  return value;
}
const load = (p: string): Doc => interpolate(parse(readFileSync(p, 'utf8'), { merge: true })) as Doc;
const raw = (p: string): string => readFileSync(p, 'utf8');

/** Compose's merge for what these files use: maps merge, lists append, scalars are replaced. */
function merge(a: unknown, b: unknown): unknown {
  if (Array.isArray(a) && Array.isArray(b)) return [...a, ...b];
  if (a && b && typeof a === 'object' && typeof b === 'object' && !Array.isArray(a) && !Array.isArray(b)) {
    const out: Obj = { ...(a as Obj) };
    for (const [k, v] of Object.entries(b as Obj)) out[k] = k in out ? merge(out[k], v) : v;
    return out;
  }
  return b;
}
const mergeDocs = (...docs: Doc[]): Doc => docs.reduce((acc, d) => merge(acc, d) as Doc);

function networksOf(svc: Svc): string[] {
  const n = svc.networks;
  if (Array.isArray(n)) return n.map(String);
  if (n && typeof n === 'object') return Object.keys(n);
  return [];
}
function volumeStrings(svc: Svc): string[] {
  const v = svc.volumes;
  if (!Array.isArray(v)) return [];
  return v.map((x) => (typeof x === 'string' ? x : `${(x as { source?: string }).source ?? ''}:${(x as { target?: string }).target ?? ''}${(x as { read_only?: boolean }).read_only ? ':ro' : ''}`));
}
function hostIps(ports: unknown[]): string[] {
  return ports.map((p) => {
    if (typeof p === 'string') {
      const parts = p.split(':');
      return parts.length === 3 ? (parts[0] ?? '') : '';
    }
    return (p as { host_ip?: string }).host_ip ?? '';
  });
}
function envOf(svc: Svc): Record<string, string> {
  const e = svc.environment;
  if (Array.isArray(e)) return Object.fromEntries(e.map((x) => String(x).split(/=(.*)/s).slice(0, 2) as [string, string]));
  return (e ?? {}) as Record<string, string>;
}

/** The token may be named anywhere inside a service, in any key (env, command, labels...). */
function mentionsToken(svc: Svc): boolean {
  return JSON.stringify(svc).includes('SECPATROL_REPORTS_TOKEN');
}

function checkStore(services: Record<string, Svc>, text: { base: string; store: string }): void {
  const sync = services['store-sync'];
  expect(sync, 'store-sync exists').toBeDefined();
  expect(Object.keys(envOf(sync!)), 'store-sync gets the token').toContain('SECPATROL_REPORTS_TOKEN');
  for (const [name, svc] of Object.entries(services)) {
    if (name === 'store-sync') continue;
    expect(mentionsToken(svc), `${name} must not receive SECPATROL_REPORTS_TOKEN`).toBe(false);
  }
  expect(text.base, 'the base compose file never names the token').not.toContain('SECPATROL_REPORTS_TOKEN');
  const admin = services.admin!;
  const mount = volumeStrings(admin).find((v) => v.includes('/external-store'));
  expect(mount, 'the admin mounts the external store').toBeDefined();
  expect(mount!.endsWith(':ro'), `the admin's mount is read-only (${mount})`).toBe(true);
  expect(volumeStrings(admin).filter((v) => v.includes('external-store') && !v.endsWith(':ro'))).toEqual([]);
  expect(volumeStrings(sync!)).toContain('external-store:/external-store');
  expect(networksOf(sync!), 'store-sync is not on admin-net').not.toContain('admin-net');
  expect(sync!.read_only).toBe(true);
  expect(String(sync!.user)).toBe('10001:10001');
  expect(sync!.cap_drop).toEqual(['ALL']);
  expect(sync!.security_opt).toContain('no-new-privileges:true');
  for (const src of volumeStrings(sync!)) expect(src).not.toMatch(/\.sock/);
  expect((Array.isArray(sync!.tmpfs) ? sync!.tmpfs : []).some((t) => String(t).startsWith('/tmp'))).toBe(true);
  expect(envOf(admin).SECPATROL_ADMIN_EXTERNAL_STORE).toBe('/external-store/current');
  // the prefix is taken from the same variable store-sync pulls with, so the two sides always agree
  expect(text.store).toMatch(/SECPATROL_ADMIN_EXTERNAL_PREFIX: \$\{SECPATROL_REPORTS_PATH_PREFIX:-secpatrol\}/);
  expect(text.store).toMatch(/SECPATROL_REPORTS_PATH_PREFIX: \$\{SECPATROL_REPORTS_PATH_PREFIX:-secpatrol\}/);
  expect(envOf(admin).SECPATROL_ADMIN_EXTERNAL_PREFIX).toBe(envOf(sync!).SECPATROL_REPORTS_PATH_PREFIX);
  // the token never reaches the admin even through the shared prefix variable name
  expect(Object.keys(envOf(admin))).not.toContain('SECPATROL_REPORTS_TOKEN');
}

function checkProxy(services: Record<string, Svc>, networks: Record<string, Obj> | undefined): void {
  const admin = services.admin!;
  const proxy = services.proxy;
  expect(proxy, 'proxy exists').toBeDefined();
  const ports = admin.ports as unknown[];
  expect(Array.isArray(ports) && ports.length, 'admin still has exactly one ports entry').toBe(1);
  expect(hostIps(ports), 'the admin publishes on 127.0.0.1 only').toEqual(['127.0.0.1']);
  expect(networksOf(admin)).toEqual(['admin-net']);
  for (const [name, svc] of Object.entries(services)) {
    if (name === 'admin' || name === 'proxy') continue;
    expect(networksOf(svc), `${name} does not join admin-net`).not.toContain('admin-net');
    expect(String(svc.network_mode ?? ''), `${name} does not share the admin's network`).not.toMatch(/admin/);
  }
  expect(networksOf(proxy!)).toEqual(['admin-net']);
  expect(proxy!.network_mode).toBeUndefined();
  const addr = ((proxy!.networks as Record<string, { ipv4_address?: string }>)['admin-net'] ?? {}).ipv4_address;
  expect(addr, 'the proxy has a fixed address').toMatch(/^\d+\.\d+\.\d+\.\d+$/);
  expect(envOf(admin).SECPATROL_ADMIN_TRUSTED_PROXY, 'the admin is told the proxy address').toBe(addr);
  const subnet = ((networks?.['admin-net']?.ipam as { config?: { subnet?: string }[] } | undefined)?.config ?? [])[0]?.subnet ?? '';
  expect(subnet, 'admin-net has a fixed subnet').toMatch(/^\d+\.\d+\.\d+\.\d+\/\d+$/);
  expect(subnet.split('.').slice(0, 3).join('.')).toBe(String(addr).split('.').slice(0, 3).join('.'));
  // docker hands the admin an address from ip_range only, so the proxy's fixed address (outside it) is never taken
  const ipRange = ((networks?.['admin-net']?.ipam as { config?: { ip_range?: string }[] } | undefined)?.config ?? [])[0]?.ip_range ?? '';
  const m = /^(\d+)\.(\d+)\.(\d+)\.(\d+)\/(\d+)$/.exec(ipRange);
  expect(m, 'admin-net has an ip_range for the other containers').not.toBeNull();
  const toInt = (ip: string): number => ip.split('.').reduce((n, o) => n * 256 + Number(o), 0);
  const start = toInt(m!.slice(1, 5).join('.'));
  const size = 2 ** (32 - Number(m![5]));
  const a = toInt(String(addr));
  expect(a >= start && a < start + size, 'the proxy address is outside ip_range').toBe(false);
  const sm = /^(\d+\.\d+\.\d+\.\d+)\/(\d+)$/.exec(subnet)!;
  const sStart = toInt(sm[1]!);
  const sSize = 2 ** (32 - Number(sm[2]));
  expect(start >= sStart && start + size <= sStart + sSize, 'ip_range lies inside the subnet').toBe(true);
  expect(envOf(admin).SECPATROL_ADMIN_MODE).toBe('view');
  expect(envOf(admin).SECPATROL_ADMIN_SECURE_COOKIE).toBe('1');
  expect(proxy!.cap_drop).toEqual(['ALL']);
  expect(proxy!.read_only).toBe(true);
  expect(proxy!.security_opt).toContain('no-new-privileges:true');
  expect(String(proxy!.image)).toMatch(/@sha256:[0-9a-f]{64}$/);
  for (const src of volumeStrings(proxy!)) expect(src).not.toMatch(/\.sock/);
  expect(JSON.stringify(proxy)).not.toContain('SECPATROL_REPORTS_TOKEN');
}

describe('compose.external-store.yaml (§4.2)', () => {
  const doc = (): Doc => mergeDocs(load(base), load(storeFile));

  it('the token is in store-sync only; the admin mount is read-only; the prefix comes from SECPATROL_REPORTS_PATH_PREFIX', () => {
    checkStore(doc().services, { base: raw(base), store: raw(storeFile) });
  });

  it('the base rules of the admin still hold with the override (127.0.0.1 only, admin-net only, no engine socket)', () => {
    const s = doc().services;
    expect(hostIps(s.admin!.ports as unknown[])).toEqual(['127.0.0.1']);
    expect(networksOf(s.admin!)).toEqual(['admin-net']);
    for (const [name, svc] of Object.entries(s)) if (name !== 'admin') expect(networksOf(svc)).not.toContain('admin-net');
    expect(JSON.stringify(s)).not.toMatch(/docker\.sock|podman\.sock/);
  });

  it('a token on the admin, a writable mount, or another prefix source is caught', () => {
    const t = doc();
    (t.services.admin!.environment as Obj).SECPATROL_REPORTS_TOKEN = 'x';
    expect(() => checkStore(t.services, { base: raw(base), store: raw(storeFile) })).toThrow();
    const w = doc();
    w.services.admin!.volumes = (w.services.admin!.volumes as string[]).map((v) => v.replace(/:ro$/, ''));
    expect(() => checkStore(w.services, { base: raw(base), store: raw(storeFile) })).toThrow();
    const p = doc();
    (p.services.admin!.environment as Obj).SECPATROL_ADMIN_EXTERNAL_PREFIX = 'other';
    expect(() => checkStore(p.services, { base: raw(base), store: raw(storeFile) })).toThrow();
    const n = doc();
    n.services['store-sync']!.networks = ['admin-net'];
    expect(() => checkStore(n.services, { base: raw(base), store: raw(storeFile) })).toThrow();
  });

  it('the image makes /external-store owned by 10001', () => {
    const dockerfile = raw(join(root, 'docker', 'Dockerfile'));
    expect(dockerfile).toMatch(/mkdir -p [^\n]*\/external-store/);
    expect(dockerfile).toMatch(/chown -R 10001:10001 [^\n]*\/external-store/);
  });

  it('store-sync runs `store pull` in a loop with the documented variables', () => {
    const sync = doc().services['store-sync']!;
    const script = (sync.command as string[]).join('\n');
    expect(script).toContain('store pull');
    expect(script).toContain('--out /external-store');
    for (const v of ['SECPATROL_REPORTS_REPO', 'SECPATROL_REPORTS_BRANCH', 'SECPATROL_REPORTS_BRANCHES', 'SECPATROL_REPORTS_PATH_PREFIX', 'SECPATROL_STORE_SYNC_MINUTES']) {
      expect(Object.keys(envOf(sync))).toContain(v);
    }
    expect(envOf(sync).SECPATROL_STORE_SYNC_MINUTES).toBe('30');
    expect(envOf(sync).SECPATROL_REPORTS_PATH_PREFIX).toBe('secpatrol');
    // the token is read by `store pull` from the environment, never written into the script
    expect(script).not.toContain('SECPATROL_REPORTS_TOKEN');
  });
});

describe('compose.proxy.yaml (§5)', () => {
  const doc = (): Doc => mergeDocs(load(base), load(proxyFile));

  it('only proxy joins admin-net besides the admin; the admin publishes on 127.0.0.1 only; the proxy address is the trusted proxy', () => {
    const d = doc();
    checkProxy(d.services, d.networks);
  });

  it('both overrides together keep every rule', () => {
    const d = mergeDocs(load(base), load(storeFile), load(proxyFile));
    checkProxy(d.services, d.networks);
    checkStore(d.services, { base: raw(base), store: raw(storeFile) });
  });

  it('another service on admin-net, a wider published port, or a proxy without a fixed address is caught', () => {
    const a = doc();
    a.services.secscan!.networks = ['secscan-net', 'admin-net'];
    expect(() => checkProxy(a.services, a.networks)).toThrow();
    const b = doc();
    b.services.admin!.ports = ['127.0.0.1:8787:8787', '0.0.0.0:8788:8787'];
    expect(() => checkProxy(b.services, b.networks)).toThrow();
    const c = doc();
    c.services.proxy!.networks = ['admin-net'];
    expect(() => checkProxy(c.services, c.networks)).toThrow();
    const d = doc();
    (d.services.admin!.environment as Obj).SECPATROL_ADMIN_TRUSTED_PROXY = '172.30.87.99';
    expect(() => checkProxy(d.services, d.networks)).toThrow();
    const e = doc();
    e.services.extra = { image: 'x', networks: ['admin-net'] };
    expect(() => checkProxy(e.services, e.networks)).toThrow();
    const ipamOf = (x: Doc): { ip_range?: string }[] => (x.networks!['admin-net']!.ipam as { config: { ip_range?: string }[] }).config;
    const f = doc();
    ipamOf(f)[0]!.ip_range = '172.30.87.0/25'; // holds the proxy's .2
    expect(() => checkProxy(f.services, f.networks)).toThrow();
    const g = doc();
    delete ipamOf(g)[0]!.ip_range;
    expect(() => checkProxy(g.services, g.networks)).toThrow();
    const h = doc();
    ipamOf(h)[0]!.ip_range = '172.31.0.128/25'; // outside the subnet
    expect(() => checkProxy(h.services, h.networks)).toThrow();
  });

  it('the Caddyfile forwards to admin:8787 and has no other upstream', () => {
    const caddy = raw(join(root, 'docker', 'proxy', 'Caddyfile'));
    expect(caddy.match(/reverse_proxy\s+(\S+)/g)).toEqual(['reverse_proxy admin:8787']);
    expect(caddy).toMatch(/admin off/);
    // a site named by an IP address gets no SNI from browsers; the default SNI picks its certificate
    expect(caddy).toMatch(/default_sni \{\$SECPATROL_PROXY_SITE:localhost\}/);
    // any other Host is refused by the proxy itself (Caddy's default for an unknown host is an empty 200)
    expect(caddy).toMatch(/https:\/\/:8443 \{[^}]*respond "misdirected request" 421/);
  });
});

function composeAvailable(): boolean {
  try {
    execFileSync('docker', ['compose', 'version'], { stdio: 'ignore', timeout: 20_000 });
    return true;
  } catch {
    return false;
  }
}

describe('docker compose config with the overrides', () => {
  const have = composeAvailable();
  if (!have && process.env.SECPATROL_REQUIRE_COMPOSE === '1') {
    it('docker compose is required here', () => {
      throw new Error('SECPATROL_REQUIRE_COMPOSE=1 but `docker compose` is not available');
    });
  }

  it.skipIf(!have)('the merged files (empty env) keep the rules', () => {
    const dir = mkdtempSync(join(tmpdir(), 'secpatrol-compose-ov-'));
    try {
      const emptyEnv = join(dir, 'empty.env');
      writeFileSync(emptyEnv, '');
      const run = (...files: string[]): Doc => {
        const args = ['compose', ...files.flatMap((f) => ['-f', f]), '--env-file', emptyEnv, 'config', '--format', 'json'];
        const out = execFileSync('env', ['-i', `PATH=${process.env.PATH ?? ''}`, `HOME=${process.env.HOME ?? dir}`, 'docker', ...args], { cwd: dir, encoding: 'utf8', timeout: 60_000 });
        return JSON.parse(out) as Doc;
      };
      const store = run(base, storeFile);
      checkStore(store.services, { base: raw(base), store: raw(storeFile) });
      const proxy = run(base, proxyFile);
      checkProxy(proxy.services, proxy.networks);
      const both = run(base, storeFile, proxyFile);
      checkProxy(both.services, both.networks);
      checkStore(both.services, { base: raw(base), store: raw(storeFile) });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it.skipIf(!have)('the token given in the environment lands in store-sync only', () => {
    const dir = mkdtempSync(join(tmpdir(), 'secpatrol-compose-tok-'));
    try {
      const emptyEnv = join(dir, 'empty.env');
      writeFileSync(emptyEnv, '');
      const out = execFileSync(
        'env',
        ['-i', `PATH=${process.env.PATH ?? ''}`, `HOME=${process.env.HOME ?? dir}`, 'SECPATROL_REPORTS_TOKEN=tok-test-123', 'SECPATROL_REPORTS_PATH_PREFIX=ci-store', 'docker', 'compose', '-f', base, '-f', storeFile, '--env-file', emptyEnv, 'config', '--format', 'json'],
        { cwd: dir, encoding: 'utf8', timeout: 60_000 },
      );
      const d = JSON.parse(out) as Doc;
      for (const [name, svc] of Object.entries(d.services)) {
        expect(JSON.stringify(svc).includes('tok-test-123'), name).toBe(name === 'store-sync');
      }
      expect(envOf(d.services.admin!).SECPATROL_ADMIN_EXTERNAL_PREFIX).toBe('ci-store');
      expect(envOf(d.services['store-sync']!).SECPATROL_REPORTS_PATH_PREFIX).toBe('ci-store');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

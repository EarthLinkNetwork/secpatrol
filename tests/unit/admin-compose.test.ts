// CI check of docs/specs/admin-ui-min.md §7 (G-1, §4 Container / Network): in the shipped compose file
// the admin service publishes exactly one port, on 127.0.0.1 only, is on admin-net only, mounts no
// container engine socket, runs hardened, and no other service joins admin-net.
//
// Two layers: (1) the compose file itself, parsed with YAML merge keys and ${VAR:-default} filled from
// an empty environment — always runs; (2) `docker compose config --format json` under `env -i`, no .env
// and no override file — runs when docker compose is installed (required when SECPATROL_REQUIRE_COMPOSE=1).
import { describe, expect, it } from 'vitest';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parse } from 'yaml';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
const composePath = join(root, 'docker', 'compose.yaml');

type Svc = Record<string, unknown>;

/** Fills ${VAR}, ${VAR:-d}, ${VAR-d} as compose does for an empty environment. */
function interpolate(value: unknown): unknown {
  if (typeof value === 'string') {
    return value.replace(/\$\{([A-Za-z_][A-Za-z0-9_]*)(?::?-([^}]*))?\}/g, (_m, _n: string, d?: string) => d ?? '');
  }
  if (Array.isArray(value)) return value.map(interpolate);
  if (value && typeof value === 'object') {
    return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, interpolate(v)]));
  }
  return value;
}

function staticServices(): Record<string, Svc> {
  const doc = interpolate(parse(readFileSync(composePath, 'utf8'), { merge: true })) as { services: Record<string, Svc> };
  return doc.services;
}

function networksOf(svc: Svc): string[] {
  const n = svc.networks;
  if (Array.isArray(n)) return n.map(String);
  if (n && typeof n === 'object') return Object.keys(n);
  return [];
}

/** Host addresses of each short-syntax (`ip:host:container`) or long-syntax ports entry. */
function hostIps(ports: unknown[]): string[] {
  return ports.map((p) => {
    if (typeof p === 'string') {
      const parts = p.split(':');
      return parts.length === 3 ? (parts[0] ?? '') : '';
    }
    const o = p as { host_ip?: string };
    return o.host_ip ?? '';
  });
}

function volumeSources(svc: Svc): string[] {
  const v = svc.volumes;
  if (!Array.isArray(v)) return [];
  return v.map((x) => (typeof x === 'string' ? x : `${(x as { source?: string }).source ?? ''}:${(x as { target?: string }).target ?? ''}`));
}

const ENGINE_SOCKET = /(docker|podman|containerd)[^:]*\.sock|\/var\/run\/docker|\/run\/podman/;

function checkServices(services: Record<string, Svc>): void {
  const admin = services.admin;
  expect(admin, 'admin service exists').toBeDefined();
  if (!admin) return;
  const ports = admin.ports as unknown[];
  expect(Array.isArray(ports) && ports.length, 'admin has exactly one ports entry').toBe(1);
  expect(hostIps(ports), 'admin publishes on 127.0.0.1 only').toEqual(['127.0.0.1']);
  expect(networksOf(admin), 'admin is on admin-net only').toEqual(['admin-net']);
  expect(admin.network_mode, 'admin has no network_mode').toBeUndefined();
  for (const src of volumeSources(admin)) expect(src, 'admin mounts no engine socket').not.toMatch(ENGINE_SOCKET);
  expect(admin.read_only).toBe(true);
  expect(String(admin.user)).toBe('10001:10001');
  expect(admin.cap_drop).toEqual(['ALL']);
  expect(admin.security_opt).toContain('no-new-privileges:true');
  expect(admin.privileged ?? false).toBe(false);
  expect(admin.healthcheck, 'admin has a healthcheck').toBeDefined();
  // /tmp is a tmpfs with a size cap: clones of URL sources cannot fill the host's RAM (§2.5).
  const tmpfs = (Array.isArray(admin.tmpfs) ? admin.tmpfs : [admin.tmpfs]).map(String);
  const tmp = tmpfs.find((t) => t === '/tmp' || t.startsWith('/tmp:'));
  expect(tmp, 'admin has a /tmp tmpfs').toBeDefined();
  expect(tmp, 'the admin /tmp tmpfs has a size').toMatch(/^\/tmp:(.*,)?size=\d+[kmg]?(,|$)/);
  // The CLI config is mounted read-only, so the start-up warning about "p-" profiles can fire (§3.3).
  const cfg = (admin.volumes as unknown[]).find((v) =>
    typeof v === 'string' ? v.split(':')[1] === '/app/secscan.yaml' : (v as { target?: string }).target === '/app/secscan.yaml',
  );
  expect(cfg, 'admin mounts the CLI config at /app/secscan.yaml').toBeDefined();
  expect(typeof cfg === 'string' ? cfg.endsWith(':ro') : (cfg as { read_only?: boolean }).read_only, 'the CLI config is read-only').toBe(true);
  for (const [name, svc] of Object.entries(services)) {
    if (name === 'admin') continue;
    expect(networksOf(svc), `${name} does not join admin-net`).not.toContain('admin-net');
    expect(String(svc.network_mode ?? ''), `${name} does not share the admin's network namespace`).not.toMatch(/admin/);
  }
}

/** The image-wide OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY the Dockerfile sets (every service built from it inherits it). */
function imageOsvCache(): string | undefined {
  const m = /^ENV OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=(\S+)$/m.exec(readFileSync(join(root, 'docker', 'Dockerfile'), 'utf8'));
  return m?.[1];
}

function usesSecscanImage(svc: Svc): boolean {
  return /(^|\/)docker\/Dockerfile$/.test((svc.build as { dockerfile?: string } | undefined)?.dockerfile ?? '');
}

/** Mount targets with their source and whether they are read-only (short syntax `src:target[:ro]`). */
function mounts(svc: Svc): { source: string; target: string; ro: boolean }[] {
  const v = svc.volumes;
  if (!Array.isArray(v)) return [];
  return v.map((x) => {
    if (typeof x !== 'string') {
      const o = x as { source?: string; target?: string; read_only?: boolean };
      return { source: o.source ?? '', target: o.target ?? '', ro: o.read_only === true };
    }
    const parts = x.split(':');
    return { source: parts[0] ?? '', target: parts[1] ?? '', ro: parts.slice(2).some((p) => p.split(',').includes('ro')) };
  });
}

function tmpfsTargets(svc: Svc): string[] {
  const t = svc.tmpfs;
  return (Array.isArray(t) ? t : t === undefined ? [] : [t]).map((x) => String(x).split(':')[0] ?? '');
}

/**
 * §B3 invariant: a read_only service that has OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY (its own environment, or
 * the image ENV when built from docker/Dockerfile) can write that path — a rw volume at the path or above it,
 * or a tmpfs above it. A named volume at the path belongs to one service only, so two never write one DB.
 */
function checkOsvCache(services: Record<string, Svc>): void {
  const image = imageOsvCache();
  expect(image, 'the Dockerfile sets an image-wide OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY').toBeDefined();
  const owner = new Map<string, string>();
  const under = (path: string, dir: string): boolean => dir !== '' && (path === dir || path.startsWith(dir.endsWith('/') ? dir : `${dir}/`));
  let checked = 0;
  for (const [name, svc] of Object.entries(services)) {
    const env = (svc.environment ?? {}) as Record<string, string>;
    const path = env.OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY ?? (usesSecscanImage(svc) ? image : undefined);
    if (!path || svc.read_only !== true) continue;
    checked += 1;
    const vol = mounts(svc).find((m) => under(path, m.target));
    const tmp = tmpfsTargets(svc).some((t) => under(path, t));
    expect(Boolean((vol && !vol.ro) || (!vol && tmp)), `${name} can write its osv cache ${path}`).toBe(true);
    if (vol && !vol.source.startsWith('/') && !vol.source.startsWith('.')) {
      expect(owner.get(vol.source), `${name} does not share the osv volume ${vol.source}`).toBeUndefined();
      owner.set(vol.source, name);
    }
  }
  expect(checked, 'the services built from the image are checked').toBeGreaterThanOrEqual(4);
}

function composeAvailable(): boolean {
  try {
    execFileSync('docker', ['compose', 'version'], { stdio: 'ignore', timeout: 20_000 });
    return true;
  } catch {
    return false;
  }
}

describe('compose: admin service (admin-ui-min §7)', () => {
  it('the compose file: admin on 127.0.0.1 only, own network, hardened, no engine socket', () => {
    checkServices(staticServices());
  });

  it('the trivy DB has a volume of its own on the admin only, and the image is the published one', () => {
    const services = staticServices();
    const admin = services.admin!;
    expect(volumeSources(admin)).toContain('trivy-cache:/trivy-cache');
    expect((admin.environment as Record<string, string>).TRIVY_CACHE_DIR).toBe('/trivy-cache');
    for (const [name, svc] of Object.entries(services)) {
      if (name === 'admin') continue;
      expect(volumeSources(svc).some((v) => v.startsWith('trivy-cache:')), `${name} does not mount trivy-cache`).toBe(false);
    }
    const raw = parse(readFileSync(composePath, 'utf8'), { merge: true }) as { volumes: Record<string, unknown> };
    expect(Object.keys(raw.volumes)).toContain('trivy-cache');
    // x-image: the published amd64 image by default, still buildable with --build.
    expect(admin.image).toBe('ghcr.io/earthlinknetwork/secpatrol:main');
    expect(admin.platform).toBe('linux/amd64');
    expect((admin.build as { dockerfile?: string }).dockerfile).toBe('docker/Dockerfile');
    // A new named volume copies the image's dir, owner included: the admin (uid 10001, read-only
    // root) can write /trivy-cache only if the image makes it 10001's.
    const dockerfile = readFileSync(join(root, 'docker', 'Dockerfile'), 'utf8');
    expect(dockerfile).toMatch(/mkdir -p [^\n]*\/trivy-cache/);
    expect(dockerfile).toMatch(/chown -R 10001:10001 [^\n]*\/trivy-cache/);
  });

  it('the osv-scanner DB: the admin keeps it in its own volume, owned by 10001 in the image (spec 2026-12-09 §B3)', () => {
    const services = staticServices();
    const admin = services.admin!;
    expect(volumeSources(admin)).toContain('osv-cache:/osv-cache');
    expect((admin.environment as Record<string, string>).OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY).toBe('/osv-cache');
    const raw = parse(readFileSync(composePath, 'utf8'), { merge: true }) as { volumes: Record<string, unknown> };
    expect(Object.keys(raw.volumes)).toContain('osv-cache');
    const dockerfile = readFileSync(join(root, 'docker', 'Dockerfile'), 'utf8');
    expect(dockerfile).toMatch(/mkdir -p [^\n]*\/osv-cache/);
    expect(dockerfile).toMatch(/chown -R 10001:10001 [^\n]*\/osv-cache/);
    expect(dockerfile).toMatch(/^ENV OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=\/osv-cache$/m);
  });

  it('every read_only service with an OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY (its own or the image ENV) can write that path, and no two share a volume there (§B3)', () => {
    checkOsvCache(staticServices());
  });

  it('a read_only service left on the read-only image /osv-cache, or two services sharing one osv volume, is caught', () => {
    const s = staticServices();
    s.secscan = { ...s.secscan, volumes: (s.secscan!.volumes as string[]).filter((v) => !v.endsWith(':/osv-cache')) };
    expect(() => checkOsvCache(s)).toThrow();
    const t = staticServices();
    t.dashboard = { ...t.dashboard, environment: {} };
    expect(() => checkOsvCache(t)).toThrow();
    const u = staticServices();
    u.scheduler = {
      ...u.scheduler,
      volumes: (u.scheduler!.volumes as string[]).map((v) => (v.endsWith(':/osv-cache') ? 'osv-cache-secscan:/osv-cache' : v)),
    };
    expect(() => checkOsvCache(u)).toThrow();
    const w = staticServices();
    w.scheduler = {
      ...w.scheduler,
      volumes: (w.scheduler!.volumes as string[]).map((v) => (v.endsWith(':/osv-cache') ? 'osv-cache-scheduler:/osv-cache:ro' : v)),
    };
    expect(() => checkOsvCache(w)).toThrow();
  });

  it('an admin /tmp without a size, or without the CLI config, is caught', () => {
    const s = staticServices();
    s.admin = { ...s.admin, tmpfs: ['/tmp'] };
    expect(() => checkServices(s)).toThrow();
    const t = staticServices();
    t.admin = { ...t.admin, volumes: (t.admin!.volumes as string[]).filter((v) => !v.includes('/app/secscan.yaml')) };
    expect(() => checkServices(t)).toThrow();
  });

  it('a port line with another host address is caught', () => {
    const s = staticServices();
    s.admin = { ...s.admin, ports: ['8787:8787'] };
    expect(() => checkServices(s)).toThrow();
    const t = staticServices();
    t.admin = { ...t.admin, ports: ['127.0.0.1:8787:8787', '0.0.0.0:8788:8787'] };
    expect(() => checkServices(t)).toThrow();
    const u = staticServices();
    u.secscan = { ...u.secscan, networks: ['secscan-net', 'admin-net'] };
    expect(() => checkServices(u)).toThrow();
  });

  const have = composeAvailable();
  if (!have && process.env.SECPATROL_REQUIRE_COMPOSE === '1') {
    it('docker compose is required here', () => {
      throw new Error('SECPATROL_REQUIRE_COMPOSE=1 but `docker compose` is not available');
    });
  }

  it.skipIf(!have)('docker compose config (empty env, every profile): same rules', () => {
    // Empty environment (env -i), no .env (--env-file pointing at an empty file), and no override file
    // (an explicit -f never loads compose.override.yaml). Every profile is enabled so the
    // profile-gated services are checked too.
    const dir = mkdtempSync(join(tmpdir(), 'secpatrol-compose-'));
    try {
      const emptyEnv = join(dir, 'empty.env');
      writeFileSync(emptyEnv, '');
      const profiles = new Set<string>();
      for (const svc of Object.values(staticServices())) for (const p of (svc.profiles as string[] | undefined) ?? []) profiles.add(p);
      const args = ['compose', '-f', composePath, '--env-file', emptyEnv];
      for (const p of profiles) args.push('--profile', p);
      args.push('config', '--format', 'json');
      const out = execFileSync('env', ['-i', `PATH=${process.env.PATH ?? ''}`, `HOME=${process.env.HOME ?? dir}`, 'docker', ...args], {
        cwd: dir,
        encoding: 'utf8',
        timeout: 60_000,
      });
      const cfg = JSON.parse(out) as { services: Record<string, Svc> };
      expect(Object.keys(cfg.services)).toEqual(expect.arrayContaining(['admin', 'secscan', 'scheduler', 'zap']));
      checkServices(cfg.services);
      checkOsvCache(cfg.services);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

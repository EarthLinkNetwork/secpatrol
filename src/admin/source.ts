// Wizard sources (docs/specs/admin-ui-min.md §4 Path source / URL source, G-6, §3.5 detection clone).
// A source is either a path under the scan-target root or a public https URL. Both are checked before
// any file access or clone, and again right before each run (launch.ts).
import { spawn, type ChildProcess } from 'node:child_process';
import { lookup } from 'node:dns/promises';
import { lstatSync, readdirSync, realpathSync, statSync } from 'node:fs';
import { isIP } from 'node:net';
import { join, sep } from 'node:path';
import { buildCloneInvocation } from '../core/exec.js';
import { createScannerScratch } from '../core/scanner-env.js';
import { killGroup } from './proc.js';

/** The scan-target root inside the container (compose mounts SCAN_TARGET here read-only). */
export const DEFAULT_SCAN_ROOT = '/scan/target';
export const URL_MAX_LENGTH = 2048;
export const PATH_MAX_LENGTH = 1024;
export const DETECT_CLONE_TIMEOUT_MS = 60_000;
export const DETECT_CLONE_MAX_BYTES = 200 * 1024 * 1024;

export type SourceInput = { kind: 'path'; path: string } | { kind: 'url'; url: string };

/** Fixed reason codes of a refused source (the UI translates them; no value is echoed back). */
export type SourceReason =
  | 'source_invalid'
  | 'path_invalid'
  | 'path_not_found'
  | 'path_outside'
  | 'path_not_dir'
  | 'url_invalid'
  | 'address_refused'
  | 'resolve_failed';

export type PathCheck = { ok: true; path: string; realPath: string } | { ok: false; reason: SourceReason };

/** Reads `{ kind, path }` / `{ kind, url }` from an untrusted body value. */
export function parseSourceInput(v: unknown): SourceInput | null {
  if (!v || typeof v !== 'object' || Array.isArray(v)) return null;
  const o = v as Record<string, unknown>;
  if (o.kind === 'path' && typeof o.path === 'string') return { kind: 'path', path: o.path };
  if (o.kind === 'url' && typeof o.url === 'string') return { kind: 'url', url: o.url };
  return null;
}

function isInside(root: string, p: string): boolean {
  return p === root || p.startsWith(root.endsWith(sep) ? root : root + sep);
}

/**
 * A path source relative to the scan-target root (§4): no absolute path, no `..` segment, no NUL or
 * backslash; symlinks are resolved with `realpath` and the result must be a folder inside
 * `realpath(root)`. `.` (or an empty path) is the root itself.
 */
export function checkPathSource(root: string, input: string): PathCheck {
  if (typeof input !== 'string' || input.length > PATH_MAX_LENGTH) return { ok: false, reason: 'path_invalid' };
  if (input.includes('\0') || input.includes('\\')) return { ok: false, reason: 'path_invalid' };
  const trimmed = input.trim();
  if (trimmed !== input) return { ok: false, reason: 'path_invalid' };
  if (input.startsWith('/') || /^[A-Za-z]:/.test(input)) return { ok: false, reason: 'path_invalid' };
  const parts = input.split('/').filter((x) => x !== '' && x !== '.');
  if (parts.some((x) => x === '..')) return { ok: false, reason: 'path_invalid' };
  const rel = parts.join('/') || '.';
  let rootReal: string;
  try {
    rootReal = realpathSync(root);
  } catch {
    return { ok: false, reason: 'path_not_found' };
  }
  let real: string;
  try {
    real = realpathSync(join(rootReal, ...parts));
  } catch {
    return { ok: false, reason: 'path_not_found' };
  }
  if (!isInside(rootReal, real)) return { ok: false, reason: 'path_outside' };
  try {
    if (!statSync(real).isDirectory()) return { ok: false, reason: 'path_not_dir' };
  } catch {
    return { ok: false, reason: 'path_not_found' };
  }
  return { ok: true, path: rel, realPath: real };
}

// ---------------------------------------------------------------- URL rules

export type UrlParse = { ok: true; url: string; host: string } | { ok: false; reason: SourceReason };

/**
 * §4 URL source: `https:` only, no user info, no query, no fragment, port 443 or none, at most 2048
 * characters. Returns the normalised URL and the bare host (IPv6 without brackets).
 */
export function parseUrlSource(input: string): UrlParse {
  if (typeof input !== 'string' || input.length === 0 || input.length > URL_MAX_LENGTH) return { ok: false, reason: 'url_invalid' };
  if (/[\s\0]/.test(input)) return { ok: false, reason: 'url_invalid' };
  // Only a literal "https://" prefix: no scp-style git@host:path, no scheme-relative or odd forms.
  if (!/^https:\/\/[^/?#\\]/i.test(input)) return { ok: false, reason: 'url_invalid' };
  let u: URL;
  try {
    u = new URL(input);
  } catch {
    return { ok: false, reason: 'url_invalid' };
  }
  if (u.protocol !== 'https:') return { ok: false, reason: 'url_invalid' };
  if (u.username !== '' || u.password !== '' || input.slice(8).split(/[/?#]/)[0]!.includes('@')) return { ok: false, reason: 'url_invalid' };
  if (u.search !== '' || u.hash !== '' || input.includes('?') || input.includes('#')) return { ok: false, reason: 'url_invalid' };
  if (u.port !== '' && u.port !== '443') return { ok: false, reason: 'url_invalid' };
  if (u.pathname === '/' || u.pathname === '') return { ok: false, reason: 'url_invalid' };
  const host = u.hostname.startsWith('[') ? u.hostname.slice(1, -1) : u.hostname;
  if (!host) return { ok: false, reason: 'url_invalid' };
  return { ok: true, url: u.href, host };
}

function parseV4(s: string): number[] | null {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s);
  if (!m) return null;
  const b = m.slice(1).map(Number);
  return b.every((x) => x <= 255) ? b : null;
}

/** 16 bytes of an IPv6 address (with an embedded dotted IPv4 tail), or null. */
export function parseV6(input: string): number[] | null {
  let s = input.toLowerCase();
  const zone = s.indexOf('%');
  if (zone >= 0) s = s.slice(0, zone);
  let tail: number[] = [];
  const lastColon = s.lastIndexOf(':');
  if (s.includes('.')) {
    const v4 = parseV4(s.slice(lastColon + 1));
    if (!v4) return null;
    tail = v4;
    s = s.slice(0, lastColon + 1) + '0:0';
  }
  const halves = s.split('::');
  if (halves.length > 2) return null;
  const toGroups = (h: string): number[] | null => {
    if (h === '') return [];
    const g = h.split(':');
    const out: number[] = [];
    for (const x of g) {
      if (!/^[0-9a-f]{1,4}$/.test(x)) return null;
      out.push(parseInt(x, 16));
    }
    return out;
  };
  const left = toGroups(halves[0]!);
  const right = halves.length === 2 ? toGroups(halves[1]!) : [];
  if (!left || !right) return null;
  let groups: number[];
  if (halves.length === 2) {
    const fill = 8 - left.length - right.length;
    if (fill < 1) return null;
    groups = [...left, ...new Array<number>(fill).fill(0), ...right];
  } else {
    if (left.length !== 8) return null;
    groups = left;
  }
  const bytes: number[] = [];
  for (const g of groups) bytes.push(g >> 8, g & 0xff);
  if (tail.length) bytes.splice(12, 4, ...tail);
  return bytes;
}

function inV4(b: number[], net: [number, number, number, number], bits: number): boolean {
  const ip = ((b[0]! << 24) | (b[1]! << 16) | (b[2]! << 8) | b[3]!) >>> 0;
  const n = ((net[0] << 24) | (net[1] << 16) | (net[2] << 8) | net[3]) >>> 0;
  const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
  return (ip & mask) === (n & mask);
}

/** IPv4 ranges that are never a public clone host. */
const V4_REFUSED: ReadonlyArray<[[number, number, number, number], number]> = [
  [[0, 0, 0, 0], 8], // "this network", unspecified
  [[10, 0, 0, 0], 8], // private
  [[100, 64, 0, 0], 10], // CGNAT
  [[127, 0, 0, 0], 8], // loopback
  [[169, 254, 0, 0], 16], // link-local, incl. 169.254.169.254 (metadata)
  [[172, 16, 0, 0], 12], // private
  [[192, 0, 0, 0], 24], // IETF protocol assignments
  [[192, 0, 2, 0], 24], // documentation
  [[192, 88, 99, 0], 24], // 6to4 relay anycast
  [[192, 168, 0, 0], 16], // private
  [[198, 18, 0, 0], 15], // benchmarking
  [[198, 51, 100, 0], 24], // documentation
  [[203, 0, 113, 0], 24], // documentation
  [[224, 0, 0, 0], 4], // multicast
  [[240, 0, 0, 0], 4], // reserved, broadcast
];

function isPublicV4(b: number[]): boolean {
  return !V4_REFUSED.some(([net, bits]) => inV4(b, net, bits));
}

function prefixEq(b: number[], prefix: number[], bits: number): boolean {
  for (let i = 0; i < bits; i++) {
    const byte = i >> 3;
    const bit = 7 - (i & 7);
    if (((b[byte]! >> bit) & 1) !== ((prefix[byte] ?? 0) >> bit & 1)) return false;
  }
  return true;
}

function isPublicV6(b: number[]): boolean {
  // IPv4-mapped (::ffff:a.b.c.d), IPv4-compatible (::a.b.c.d) and NAT64 (64:ff9b::/96): judge the IPv4 inside.
  if (prefixEq(b, [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff], 96)) return isPublicV4(b.slice(12));
  if (prefixEq(b, [0x00, 0x64, 0xff, 0x9b], 96)) return isPublicV4(b.slice(12));
  if (prefixEq(b, [], 96)) return false; // ::, ::1 and the deprecated IPv4-compatible form
  // 6to4 (2002::/16): the IPv4 in bits 16..48.
  if (prefixEq(b, [0x20, 0x02], 16)) return isPublicV4(b.slice(2, 6));
  // Only global unicast 2000::/3 may be public; inside it, refuse the special blocks.
  if (!prefixEq(b, [0x20], 3)) return false; // fc00::/7, fe80::/10, ff00::/8, fec0::/10 and the rest
  if (prefixEq(b, [0x20, 0x01, 0x0d, 0xb8], 32)) return false; // documentation
  if (prefixEq(b, [0x20, 0x01, 0x00, 0x00], 32)) return false; // Teredo
  if (prefixEq(b, [0x20, 0x01, 0x00, 0x10], 28)) return false; // ORCHID
  if (prefixEq(b, [0x20, 0x01, 0x00, 0x20], 28)) return false; // ORCHIDv2
  if (prefixEq(b, [0x20, 0x01, 0x00, 0x00], 23)) return false; // IETF protocol assignments
  return true;
}

/**
 * True only for a public unicast address (§4): no loopback, private, link-local, metadata, CGNAT,
 * unspecified, multicast, documentation or reserved address, and no IPv4-mapped form of one.
 */
export function isPublicAddress(addr: string): boolean {
  const fam = isIP(addr);
  if (fam === 4) {
    const b = parseV4(addr);
    return b !== null && isPublicV4(b);
  }
  if (fam === 6) {
    const b = parseV6(addr);
    return b !== null && isPublicV6(b);
  }
  return false;
}

/** Resolves a name to every address it has (dns.lookup with all: true). Replaced in tests. */
export type Resolver = (host: string) => Promise<string[]>;

export const systemResolver: Resolver = async (host) => {
  const r = await lookup(host, { all: true, verbatim: true });
  return r.map((x) => x.address);
};

export type UrlCheck =
  | { ok: true; url: string; host: string; addresses: string[] }
  | { ok: false; reason: SourceReason };

/**
 * The URL rules, then the address check: an IP literal is judged as it is; a name is resolved and
 * refused unless every address is public (a name with one public and one private address is refused).
 */
export async function checkUrlSource(input: string, resolver: Resolver = systemResolver): Promise<UrlCheck> {
  const p = parseUrlSource(input);
  if (!p.ok) return p;
  if (isIP(p.host)) {
    return isPublicAddress(p.host) ? { ok: true, url: p.url, host: p.host, addresses: [p.host] } : { ok: false, reason: 'address_refused' };
  }
  if (p.host === 'localhost' || p.host.endsWith('.localhost')) return { ok: false, reason: 'address_refused' };
  let addrs: string[];
  try {
    addrs = await resolver(p.host);
  } catch {
    return { ok: false, reason: 'resolve_failed' };
  }
  if (addrs.length === 0) return { ok: false, reason: 'resolve_failed' };
  if (!addrs.every(isPublicAddress)) return { ok: false, reason: 'address_refused' };
  return { ok: true, url: p.url, host: p.host, addresses: addrs };
}

// ---------------------------------------------------------------- detection clone

export type CloneReason = 'clone_failed' | 'clone_timeout' | 'clone_too_large';

export type SpawnFn = (cmd: string, args: string[], opts: { env: NodeJS.ProcessEnv; cwd: string }) => ChildProcess;

const defaultSpawn: SpawnFn = (cmd, args, opts) =>
  // Its own process group: a limit kills git and its helpers (git-remote-https, index-pack) together.
  spawn(cmd, args, { env: opts.env, cwd: opts.cwd, stdio: ['ignore', 'ignore', 'ignore'], detached: true });

export interface DetectCloneOptions {
  parentEnv?: NodeJS.ProcessEnv;
  timeoutMs?: number;
  maxBytes?: number;
  /** How often the clone size is measured. */
  pollMs?: number;
  spawnFn?: SpawnFn;
  /** Tests: sees the argv and the clone dir. */
  onSpawn?: (args: string[], dir: string) => void;
}

/** Size of a tree in bytes, without following symlinks; stops counting past `limit`. */
export function treeSize(dir: string, limit: number): number {
  let total = 0;
  const walk = (d: string): void => {
    let names: string[];
    try {
      names = readdirSync(d);
    } catch {
      return;
    }
    for (const n of names) {
      if (total > limit) return;
      const p = join(d, n);
      let st;
      try {
        st = lstatSync(p);
      } catch {
        continue;
      }
      if (st.isDirectory()) walk(p);
      else total += st.size;
    }
  };
  walk(dir);
  return total;
}

/**
 * Clones `url` (already checked with checkUrlSource) with the argv and env of buildCloneInvocation
 * into a temp dir of createScannerScratch, runs `use` on the clone, and removes the dir afterwards,
 * on success and on failure. A time limit and a size limit kill the clone. git's output is ignored.
 */
export async function withDetectionClone<T>(
  url: string,
  use: (dir: string) => T | Promise<T>,
  opts: DetectCloneOptions = {},
): Promise<{ ok: true; value: T } | { ok: false; reason: CloneReason }> {
  const scratch = createScannerScratch('admin-detect');
  const dir = join(scratch.dir, 'repo');
  try {
    const inv = buildCloneInvocation({ path: null, url, branch: null, token_env: null }, dir, opts.parentEnv ?? process.env, scratch);
    opts.onSpawn?.(inv.args, dir);
    const timeoutMs = opts.timeoutMs ?? DETECT_CLONE_TIMEOUT_MS;
    const maxBytes = opts.maxBytes ?? DETECT_CLONE_MAX_BYTES;
    const outcome = await new Promise<'ok' | CloneReason>((resolveClone) => {
      let child: ChildProcess;
      try {
        child = (opts.spawnFn ?? defaultSpawn)('git', inv.args, { env: inv.env, cwd: scratch.tmp });
      } catch {
        resolveClone('clone_failed');
        return;
      }
      let killed: CloneReason | null = null;
      const kill = (why: CloneReason): void => {
        if (killed) return;
        killed = why;
        killGroup(child);
      };
      const timer = setTimeout(() => kill('clone_timeout'), timeoutMs);
      const poll = setInterval(() => {
        if (treeSize(dir, maxBytes) > maxBytes) kill('clone_too_large');
      }, opts.pollMs ?? 500);
      const done = (r: 'ok' | CloneReason): void => {
        clearTimeout(timer);
        clearInterval(poll);
        resolveClone(r);
      };
      child.once('error', () => done(killed ?? 'clone_failed'));
      child.once('close', (code) => {
        if (killed) done(killed);
        else if (code === 0 && treeSize(dir, maxBytes) > maxBytes) done('clone_too_large');
        else done(code === 0 ? 'ok' : 'clone_failed');
      });
    });
    if (outcome !== 'ok') return { ok: false, reason: outcome };
    return { ok: true, value: await use(dir) };
  } finally {
    scratch.cleanup();
  }
}

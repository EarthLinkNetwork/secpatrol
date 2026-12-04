// `secscan store pull` (docs/specs/admin-schedule-and-external-store.md §4.1): copies the profiles of a git
// store (written by `secscan run` with `store.kind: git`) into a local directory in the layout `loadStore`
// reads, so the admin UI can show them read-only (Part A).
//
// What it guarantees (S-8): only regular files and directories are written (a branch with a symlink or a
// submodule is refused whole), every output path stays inside the output directory, a size cap applies, the
// token goes only to https://github.com and only through GIT_CONFIG_* env vars (never argv, URL, .git/config,
// log or manifest), and readers see the old or the new generation, never a mix (`current` is a symlink that
// is replaced by a rename).
import { spawnSync } from 'node:child_process';
import {
  cpSync,
  existsSync,
  linkSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  realpathSync,
  renameSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { randomBytes } from 'node:crypto';
import { tmpdir } from 'node:os';
import { basename, dirname, join, resolve, sep } from 'node:path';
import { gitAuthEnv } from '../core/exec.js';

/** Profile (and `state-<x>` suffix) names: the same pattern the admin reads with (S-7). */
export const PROFILE_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
export const DEFAULT_PATH_PREFIX = 'secpatrol';
export const DEFAULT_TOKEN_ENV = 'SECPATROL_REPORTS_TOKEN';
export const MAX_FILE_BYTES = 50 * 1024 * 1024;
export const MAX_BRANCH_BYTES = 1024 * 1024 * 1024;
/** Waits before the 2nd and 3rd try of `ls-remote` / `fetch`. */
export const RETRY_DELAYS_MS: readonly number[] = [15_000, 45_000];
const GEN_RE = /^gen-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{6}$/;
/** An unfinished generation (no manifest) younger than this is left alone: another pull may be writing it. */
const UNFINISHED_KEEP_MS = 6 * 60 * 60 * 1000;
const PREFIX_SEGMENT_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const OWNER_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]*\/[A-Za-z0-9._-]+$/;

export type GitResult = { status: number | null; stdout: Buffer; stderr: string };
export type GitRun = (args: readonly string[], opts: { cwd?: string; env: NodeJS.ProcessEnv; input?: Buffer | string }) => GitResult;

export const defaultGit: GitRun = (args, opts) => {
  const r = spawnSync('git', args as string[], {
    cwd: opts.cwd,
    env: opts.env,
    ...(opts.input !== undefined ? { input: opts.input } : {}),
    maxBuffer: 256 * 1024 * 1024,
  });
  return { status: r.status, stdout: r.stdout ?? Buffer.alloc(0), stderr: r.stderr ? r.stderr.toString('utf8') : r.error ? String(r.error.message) : '' };
};

export interface StorePullOptions {
  repo: string;
  out: string;
  /** `--branch` values, in the order given. */
  branches: readonly string[];
  /** `--branches` globs. */
  branchGlobs: readonly string[];
  pathPrefix?: string;
  tokenEnv?: string;
  /** The environment the token is read from (default process.env). */
  env?: NodeJS.ProcessEnv;
  log?: (line: string) => void;
  /** Tests: a git runner, a no-op sleep, a clock. */
  git?: GitRun;
  sleep?: (ms: number) => Promise<void>;
  now?: () => number;
}

export type BranchKind = 'state' | 'full';

export interface ManifestProfile {
  branch: string;
  commit: string;
  carriedOver: boolean;
}

export interface Manifest {
  version: 1;
  createdAt: string;
  pathPrefix: string;
  profiles: Record<string, ManifestProfile>;
  /** Per targeted branch: how this pull ended for it. */
  branches: Record<string, { status: 'ok' | 'failed' | 'refused' | 'missing'; commit: string | null }>;
}

export interface StorePullResult {
  /** 0 = every branch copied, 1 = some kept their previous copy, 2 = none could be read (`current` unchanged). */
  exit: 0 | 1 | 2;
  generation: string | null;
  manifest: Manifest | null;
}

// ---------------------------------------------------------------- pure helpers (exported for tests)

/** The clone URL of `--repo`: an `owner/name` slug always means https://github.com; `file://` only without a token. */
export function repoUrl(repo: string, hasToken: boolean): { ok: true; url: string; protocols: string } | { ok: false; error: string } {
  if (OWNER_NAME_RE.test(repo) && !repo.endsWith('.git') && !repo.includes('..')) {
    return { ok: true, url: `https://github.com/${repo}.git`, protocols: 'https' };
  }
  if (repo.startsWith('file:///') && !hasToken) return { ok: true, url: repo, protocols: 'file' };
  if (repo.startsWith('file://')) return { ok: false, error: '--repo with a file:// URL is not accepted when a token is set' };
  return { ok: false, error: '--repo must be an owner/name slug of github.com (no other URL form is accepted)' };
}

/** `a/b` of `--path-prefix`: relative segments of safe characters, no `.` or `..`. */
export function checkPathPrefix(prefix: string): string | null {
  const parts = prefix.split('/');
  if (parts.length === 0 || parts.length > 4) return null;
  for (const p of parts) if (p === '.' || p === '..' || !PREFIX_SEGMENT_RE.test(p)) return null;
  return parts.join('/');
}

export function globToRegExp(glob: string): RegExp {
  let re = '';
  for (let i = 0; i < glob.length; i++) {
    const c = glob[i]!;
    if (c === '*') {
      if (glob[i + 1] === '*') {
        re += '.*';
        i++;
      } else re += '[^/]*';
    } else if (c === '?') re += '[^/]';
    else re += c.replace(/[.+^${}()|[\]\\]/g, '\\$&');
  }
  return new RegExp(`^${re}$`);
}

/** Valid branch names for what we fetch: no option-looking or odd names reach git. */
export function branchNameOk(b: string): boolean {
  return /^[A-Za-z0-9][A-Za-z0-9._/-]{0,200}$/.test(b) && !b.includes('..') && !b.includes('//') && !b.endsWith('/') && !b.endsWith('.lock');
}

/** The profile a `state-<x>` branch carries; null for any other branch name. */
export function stateProfileOf(branch: string): string | null {
  return branch.startsWith('state-') ? branch.slice('state-'.length) : null;
}

/** True when `target` is `root` or below it (both absolute, already resolved lexically). */
export function insideDir(root: string, target: string): boolean {
  const r = resolve(root);
  const t = resolve(target);
  return t === r || t.startsWith(r.endsWith(sep) ? r : r + sep);
}

/** A path inside the repository tree is safe to write when every segment is an ordinary name. */
export function safeTreePath(p: string): boolean {
  if (p === '' || p.includes('\0') || p.includes('\\') || p.startsWith('/')) return false;
  return p.split('/').every((s) => s !== '' && s !== '.' && s !== '..');
}

interface TreeEntry {
  mode: string;
  sha: string;
  size: number;
  path: string;
}

/** Parses `git ls-tree -r -l -z`. */
export function parseLsTree(out: Buffer): TreeEntry[] {
  const entries: TreeEntry[] = [];
  for (const rec of out.toString('utf8').split('\0')) {
    if (rec === '') continue;
    const tab = rec.indexOf('\t');
    if (tab < 0) continue;
    const m = /^(\d{6}) (\w+) ([0-9a-f]{40,64})\s+(-|\d+)$/.exec(rec.slice(0, tab));
    if (!m) continue;
    entries.push({ mode: m[1]!, sha: m[3]!, size: m[4] === '-' ? 0 : Number(m[4]), path: rec.slice(tab + 1) });
  }
  return entries;
}

// ---------------------------------------------------------------- the pull

interface Copy {
  profile: string;
  branch: string;
  commit: string;
  carriedOver: boolean;
  kind: BranchKind;
  /** Directory holding the profile's files (a staging dir). */
  dir: string;
}

function redactor(secrets: readonly string[]): (s: string) => string {
  const list = secrets.filter((s) => s.length > 0);
  return (s) => {
    let out = s;
    for (const x of list) out = out.split(x).join('***');
    return out;
  };
}

function genStamp(ms: number): string {
  const d = new Date(ms).toISOString(); // 2026-12-04T12:00:00.000Z
  return `gen-${d.slice(0, 4)}${d.slice(5, 7)}${d.slice(8, 10)}T${d.slice(11, 13)}${d.slice(14, 16)}${d.slice(17, 19)}Z-${randomBytes(3).toString('hex')}`;
}

function readManifest(genDir: string): Manifest | null {
  try {
    const v = JSON.parse(readFileSync(join(genDir, 'manifest.json'), 'utf8')) as Partial<Manifest> | null;
    if (!v || v.version !== 1 || typeof v.pathPrefix !== 'string' || !v.profiles || typeof v.profiles !== 'object') return null;
    const profiles: Record<string, ManifestProfile> = {};
    for (const [name, p] of Object.entries(v.profiles)) {
      const q = p as Partial<ManifestProfile> | null;
      if (!PROFILE_NAME_RE.test(name) || !q || typeof q.branch !== 'string' || typeof q.commit !== 'string') continue;
      profiles[name] = { branch: q.branch, commit: q.commit, carriedOver: q.carriedOver === true };
    }
    return { version: 1, createdAt: String(v.createdAt ?? ''), pathPrefix: v.pathPrefix, profiles, branches: {} };
  } catch {
    return null;
  }
}

/** The directory `<out>/current` points to, or null. */
function currentGen(out: string): string | null {
  try {
    const link = join(out, 'current');
    if (!lstatSync(link).isSymbolicLink()) return null;
    const real = realpathSync(link);
    return insideDir(realpathSync(out), real) && GEN_RE.test(basename(real)) ? real : null;
  } catch {
    return null;
  }
}

/** Removes `gen-*` directories except the one `current` names; an unfinished young one is left alone. */
function cleanOldGenerations(out: string, now: number, log: (l: string) => void): void {
  const keep = currentGen(out);
  let names: string[];
  let base: string;
  try {
    base = realpathSync(out);
    names = readdirSync(base);
  } catch {
    return;
  }
  for (const name of names) {
    const p = join(base, name);
    if (name.startsWith('.stage-')) {
      rmSync(p, { recursive: true, force: true });
      continue;
    }
    if (!GEN_RE.test(name)) continue;
    let st;
    try {
      st = lstatSync(p);
    } catch {
      continue;
    }
    if (!st.isDirectory()) continue;
    if (keep !== null && resolve(p) === keep) continue;
    const finished = existsSync(join(p, 'manifest.json'));
    if (!finished && now - st.mtimeMs < UNFINISHED_KEEP_MS) continue;
    rmSync(p, { recursive: true, force: true });
    log(`store pull: removed old generation ${name}`);
  }
}

/** Copies `src` to `dst` with every entry checked by lstat: a regular file or a directory, nothing else. */
function copyCheckedTree(src: string, dst: string): { ok: true } | { ok: false; reason: string } {
  let st;
  try {
    st = lstatSync(src);
  } catch {
    return { ok: false, reason: 'missing' };
  }
  if (!st.isDirectory()) return { ok: false, reason: 'not a directory' };
  mkdirSync(dst, { recursive: true });
  for (const name of readdirSync(src)) {
    const s = join(src, name);
    const d = join(dst, name);
    const e = lstatSync(s);
    if (e.isDirectory()) {
      const r = copyCheckedTree(s, d);
      if (!r.ok) return r;
    } else if (e.isFile()) {
      if (e.size > MAX_FILE_BYTES) return { ok: false, reason: 'file too large' };
      cpSync(s, d);
    } else return { ok: false, reason: 'not a regular file' };
  }
  return { ok: true };
}

export async function storePull(opts: StorePullOptions): Promise<StorePullResult> {
  const log = opts.log ?? ((l: string) => process.stderr.write(l + '\n'));
  const env0 = opts.env ?? process.env;
  const tokenEnv = opts.tokenEnv ?? DEFAULT_TOKEN_ENV;
  const token = env0[tokenEnv] ?? '';
  const redact = redactor([token, token ? Buffer.from(`x-access-token:${token}`).toString('base64') : '']);
  const say = (l: string): void => log(redact(l));
  const git = opts.git ?? defaultGit;
  const sleep = opts.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)));
  const nowMs = opts.now ?? Date.now;
  const fail = (msg: string): StorePullResult => {
    say(`store pull: ${msg}`);
    return { exit: 2, generation: null, manifest: null };
  };

  if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(tokenEnv) || /^(PATH|HOME|LANG|GIT_.*)$/.test(tokenEnv)) return fail(`invalid --token-env ${JSON.stringify(tokenEnv)}`);
  const repo = repoUrl(opts.repo, token !== '');
  if (!repo.ok) return fail(repo.error);
  const prefix = checkPathPrefix(opts.pathPrefix ?? DEFAULT_PATH_PREFIX);
  if (prefix === null) return fail('--path-prefix must be a relative directory of plain names');
  for (const b of opts.branches) if (!branchNameOk(b)) return fail(`invalid --branch ${JSON.stringify(b)}`);
  for (const g of opts.branchGlobs) if (!/^[A-Za-z0-9._/*?-]{1,200}$/.test(g)) return fail(`invalid --branches glob ${JSON.stringify(g)}`);
  if (opts.branches.length === 0 && opts.branchGlobs.length === 0) return fail('give at least one --branch or --branches');

  const out = resolve(opts.out);
  try {
    mkdirSync(out, { recursive: true });
  } catch {
    return fail('cannot create the output directory');
  }
  const realOut = realpathSync(out);

  const work = mkdtempSync(join(tmpdir(), 'secpatrol-store-pull-'));
  const gitDir = join(work, 'repo.git');
  const stage = join(realOut, `.stage-${randomBytes(4).toString('hex')}`);
  // An isolated git environment: no user or system config, the token only as GIT_CONFIG_* (gitAuthEnv).
  const gitEnv = gitAuthEnv(
    {
      PATH: env0.PATH ?? '/usr/bin:/bin',
      HOME: work,
      LANG: 'C',
      GIT_CONFIG_NOSYSTEM: '1',
      GIT_CONFIG_GLOBAL: '/dev/null',
      GIT_ALLOW_PROTOCOL: repo.protocols,
      ...(token ? { [tokenEnv]: token } : {}),
    },
    token ? tokenEnv : null,
  );
  delete gitEnv[tokenEnv];
  if (token) {
    // S-8: the header goes to https://github.com/ only, and git follows no redirect that could carry it elsewhere.
    gitEnv.GIT_CONFIG_KEY_0 = 'http.https://github.com/.extraHeader';
    gitEnv.GIT_CONFIG_COUNT = '2';
    gitEnv.GIT_CONFIG_KEY_1 = 'http.followRedirects';
    gitEnv.GIT_CONFIG_VALUE_1 = 'false';
  }

  const retry = async <T extends { status: number | null }>(what: string, run: () => T): Promise<T> => {
    let r = run();
    for (let i = 0; i < RETRY_DELAYS_MS.length && r.status !== 0; i++) {
      say(`store pull: ${what} failed, retrying`);
      await sleep(RETRY_DELAYS_MS[i]!);
      r = run();
    }
    return r;
  };

  // One pull per output at a time: a second pull would remove this one's stage and share current.tmp.
  const lockPath = join(realOut, '.pull.lock');
  if (!takeLock(lockPath, nowMs())) {
    rmSync(work, { recursive: true, force: true });
    return fail('another store pull is running on this output');
  }
  try {
    cleanOldGenerations(out, nowMs(), say);
    mkdirSync(stage, { recursive: true });
    const prevGen = currentGen(out);
    const prevRaw = prevGen !== null ? readManifest(prevGen) : null;
    const prev = prevRaw !== null && prevRaw.pathPrefix === prefix ? prevRaw : null;
    if (prevRaw !== null && prev === null) say('store pull: the previous generation used another --path-prefix; nothing is carried over');

    const init = git(['init', '--bare', '--quiet', gitDir], { env: gitEnv });
    if (init.status !== 0) return fail('git init failed');

    // ---- which branches
    const ls = await retry('ls-remote', () => git(['ls-remote', '--heads', repo.url], { cwd: work, env: gitEnv }));
    const lsOk = ls.status === 0;
    const remoteHeads = new Map<string, string>();
    if (lsOk) {
      for (const line of ls.stdout.toString('utf8').split('\n')) {
        const m = /^([0-9a-f]{40,64})\trefs\/heads\/(.+)$/.exec(line);
        if (m) remoteHeads.set(m[2]!, m[1]!);
      }
    } else say('store pull: cannot list the branches of the repository');

    const globs = opts.branchGlobs.map((g) => globToRegExp(g));
    const explicit = new Set(opts.branches);
    const targets: string[] = [];
    const addTarget = (b: string): void => {
      if (!targets.includes(b)) targets.push(b);
    };
    for (const b of opts.branches) addTarget(b);
    if (lsOk) {
      for (const b of [...remoteHeads.keys()].sort()) if (globs.some((g) => g.test(b)) && branchNameOk(b)) addTarget(b);
    } else if (prev !== null) {
      // Cannot expand the globs: the branches the previous generation took from them are the targets.
      for (const p of Object.values(prev.profiles)) if (globs.some((g) => g.test(p.branch)) && branchNameOk(p.branch)) addTarget(p.branch);
    }
    if (targets.length === 0) return fail(lsOk ? 'no branch matched --branch / --branches' : 'nothing to read');
    const kindOf = (b: string): BranchKind => (!explicit.has(b) && stateProfileOf(b) !== null ? 'state' : 'full');

    // ---- fetch and copy every branch into the staging area
    const copies: Copy[] = [];
    const branchStatus: Manifest['branches'] = {};
    let okBranches = 0;
    let n = 0;
    for (const branch of targets) {
      n++;
      const fetchedSha = remoteHeads.get(branch) ?? null;
      if (lsOk && fetchedSha === null) {
        // Explicit and gone: keep the old copy (a typo or a deleted branch is a problem to look at).
        branchStatus[branch] = { status: 'missing', commit: null };
        say(`store pull: branch ${branch} does not exist in the repository`);
        continue;
      }
      const ref = `refs/secpatrol/${n}`;
      const f = await retry(`fetch ${branch}`, () =>
        git(['fetch', '--quiet', '--depth', '1', '--no-tags', repo.url, `+refs/heads/${branch}:${ref}`], { cwd: gitDir, env: gitEnv }),
      );
      if (f.status !== 0) {
        branchStatus[branch] = { status: 'failed', commit: null };
        say(`store pull: cannot fetch branch ${branch}`);
        continue;
      }
      const rev = git(['rev-parse', '--verify', `${ref}^{commit}`], { cwd: gitDir, env: gitEnv });
      const commit = rev.status === 0 ? rev.stdout.toString('utf8').trim() : '';
      // The whole tree is checked (S-8: a branch with a link or a submodule anywhere is refused); only the
      // files under the prefix are copied.
      const tree = git(['ls-tree', '-r', '-l', '-z', ref], { cwd: gitDir, env: gitEnv });
      if (rev.status !== 0 || !/^[0-9a-f]{40,64}$/.test(commit) || tree.status !== 0) {
        branchStatus[branch] = { status: 'failed', commit: null };
        say(`store pull: cannot read branch ${branch}`);
        continue;
      }
      const all = parseLsTree(tree.stdout);
      const entries = all.filter((e) => e.path.startsWith(prefix + '/'));
      // Modes over the whole tree; sizes only over what is copied.
      const refused = refusal(all.map((e) => (e.path.startsWith(prefix + '/') ? e : { ...e, size: 0 })));
      if (refused !== null) {
        branchStatus[branch] = { status: 'refused', commit };
        say(`store pull: branch ${branch} is refused (${refused}); its previous copy is kept`);
        continue;
      }
      const kind = kindOf(branch);
      const onlyProfile = kind === 'state' ? stateProfileOf(branch) : null;
      if (onlyProfile !== null && !PROFILE_NAME_RE.test(onlyProfile)) {
        branchStatus[branch] = { status: 'ok', commit };
        okBranches++;
        say(`store pull: branch ${branch} skipped (its profile name is not valid)`);
        continue;
      }
      const wanted = new Map<string, TreeEntry[]>();
      for (const e of entries) {
        const rest = e.path.slice(prefix.length + 1);
        const slash = rest.indexOf('/');
        if (slash < 0) continue;
        const profile = rest.slice(0, slash);
        if (!PROFILE_NAME_RE.test(profile)) {
          say(`store pull: skipped a profile with an invalid name in branch ${branch}`);
          continue;
        }
        if (onlyProfile !== null && profile !== onlyProfile) continue;
        const list = wanted.get(profile) ?? [];
        list.push(e);
        wanted.set(profile, list);
      }
      let badPath = false;
      const branchStage = join(stage, String(n));
      for (const [profile, list] of wanted) {
        const pdir = join(branchStage, profile);
        for (const e of list) {
          const rel = e.path.slice(prefix.length + 1 + profile.length + 1);
          const dest = join(pdir, ...rel.split('/'));
          if (!safeTreePath(e.path) || !insideDir(pdir, dest) || dest === pdir) {
            badPath = true;
            break;
          }
        }
        if (badPath) break;
      }
      if (badPath) {
        branchStatus[branch] = { status: 'refused', commit };
        say(`store pull: branch ${branch} is refused (a path leaves the output directory); its previous copy is kept`);
        continue;
      }
      // Read the blobs (git cat-file --batch, in chunks) and write them, every path checked once more.
      let wrote = true;
      for (const [profile, list] of wanted) {
        const pdir = join(branchStage, profile);
        for (let i = 0; i < list.length && wrote; ) {
          const chunk: TreeEntry[] = [];
          let bytes = 0;
          while (i < list.length && (chunk.length === 0 || bytes + list[i]!.size <= 64 * 1024 * 1024)) {
            chunk.push(list[i]!);
            bytes += list[i]!.size;
            i++;
          }
          const blobs = readBlobs(git, gitDir, gitEnv, chunk.map((c) => c.sha));
          if (blobs === null || blobs.length !== chunk.length) {
            wrote = false;
            break;
          }
          for (let k = 0; k < chunk.length; k++) {
            const e = chunk[k]!;
            const dest = join(pdir, ...e.path.slice(prefix.length + 1 + profile.length + 1).split('/'));
            if (!insideDir(pdir, dest)) {
              wrote = false;
              break;
            }
            try {
              mkdirSync(dirname(dest), { recursive: true });
              writeFileSync(dest, blobs[k]!, { flag: 'wx', mode: 0o644 });
            } catch {
              // e.g. two paths that differ only in case on a case-insensitive disk: this branch fails alone.
              wrote = false;
              break;
            }
          }
        }
        if (!wrote) break;
      }
      if (!wrote) {
        branchStatus[branch] = { status: 'failed', commit: null };
        say(`store pull: cannot read the files of branch ${branch}`);
        continue;
      }
      branchStatus[branch] = { status: 'ok', commit };
      okBranches++;
      for (const profile of wanted.keys()) {
        copies.push({ profile, branch, commit, carriedOver: false, kind, dir: join(branchStage, profile) });
      }
    }
    if (okBranches === 0) return fail('no branch could be read; the current copy is unchanged');

    // ---- carry over what a failed branch had in the previous generation
    if (prev !== null && prevGen !== null) {
      for (const branch of targets) {
        const st = branchStatus[branch]!.status;
        if (st === 'ok') continue;
        for (const [profile, p] of Object.entries(prev.profiles)) {
          if (p.branch !== branch) continue;
          const src = join(prevGen, prefix, profile);
          const dst = join(stage, `carry-${profile}`);
          const r = copyCheckedTree(src, dst);
          if (!r.ok) {
            say(`store pull: cannot carry over profile ${profile} of branch ${branch} (${r.reason})`);
            continue;
          }
          copies.push({ profile, branch, commit: p.commit, carriedOver: true, kind: kindOf(branch), dir: dst });
          say(`store pull: profile ${profile} of branch ${branch} is carried over from the previous generation`);
        }
      }
    }

    // ---- who wins: state-<x> over a --branch copy; otherwise the first in the order given
    const order = (c: Copy): number => (c.kind === 'state' ? 0 : 1) * 1000 + targets.indexOf(c.branch);
    const winners = new Map<string, Copy>();
    for (const c of [...copies].sort((a, b) => order(a) - order(b))) {
      const w = winners.get(c.profile);
      if (w === undefined) winners.set(c.profile, c);
      else say(`store pull: profile ${c.profile} is in branch ${c.branch} and branch ${w.branch}; ${w.branch} is used`);
    }

    // ---- write the generation: profiles first, the manifest last, then switch `current`
    const gen = genStamp(nowMs());
    const genDir = join(realOut, gen);
    mkdirSync(join(genDir, prefix), { recursive: true });
    const manifest: Manifest = { version: 1, createdAt: new Date(nowMs()).toISOString(), pathPrefix: prefix, profiles: {}, branches: branchStatus };
    for (const [profile, c] of [...winners].sort(([a], [b]) => a.localeCompare(b))) {
      renameSync(c.dir, join(genDir, prefix, profile));
      manifest.profiles[profile] = { branch: c.branch, commit: c.commit, carriedOver: c.carriedOver };
    }
    writeFileSync(join(genDir, 'manifest.json'), JSON.stringify(manifest, null, 2) + '\n', { mode: 0o644 });
    const tmpLink = join(realOut, 'current.tmp');
    rmSync(tmpLink, { force: true });
    symlinkSync(gen, tmpLink);
    renameSync(tmpLink, join(realOut, 'current'));

    const failed = Object.values(branchStatus).filter((b) => b.status !== 'ok').length;
    say(`store pull: ${gen}: ${Object.keys(manifest.profiles).length} profile(s) from ${okBranches} branch(es)${failed > 0 ? `, ${failed} branch(es) kept their previous copy` : ''}`);
    return { exit: failed > 0 ? 1 : 0, generation: gen, manifest };
  } catch (e) {
    return fail(`error: ${redact((e as NodeJS.ErrnoException).code ?? (e as Error).message)}`);
  } finally {
    rmSync(work, { recursive: true, force: true });
    rmSync(stage, { recursive: true, force: true });
    rmSync(join(realOut, 'current.tmp'), { force: true });
    rmSync(lockPath, { force: true });
  }
}

/**
 * A lock older than this is from a pull that died (a killed process never runs `finally`); it is taken over.
 * A pid is not used: a restarted container reuses the same pids. 40 minutes is longer than one pull and keeps
 * a dead lock from holding results back much past the 30-minute refresh of §2.4.
 */
const LOCK_STALE_MS = 40 * 60 * 1000;

function takeLock(lockPath: string, now: number): boolean {
  const mine = `${now} ${randomBytes(8).toString('hex')}`;
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      writeFileSync(lockPath, mine, { flag: 'wx', mode: 0o600 });
      return true;
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== 'EEXIST') return false;
      let st;
      let seen: string;
      try {
        st = lstatSync(lockPath);
        seen = readFileSync(lockPath, 'utf8');
      } catch {
        continue;
      }
      if (!st.isFile() || now - st.mtimeMs < LOCK_STALE_MS) return false;
      // Take the stale lock over by moving it aside (atomic) and checking that the moved one is the stale one: when
      // two pulls take over at once, the second moves the first one's new lock, sees other contents and puts it back.
      const aside = `${lockPath}.stale-${randomBytes(4).toString('hex')}`;
      try {
        renameSync(lockPath, aside);
      } catch {
        continue;
      }
      let moved = '';
      try {
        moved = readFileSync(aside, 'utf8');
      } catch {
        /* unreadable: treated as not the stale one */
      }
      if (moved !== seen) {
        // Put it back only where no lock exists now (link fails on an existing name; a rename would overwrite
        // a lock that a third pull made in the meantime).
        try {
          linkSync(aside, lockPath);
        } catch {
          /* a newer lock is in place: it stays */
        }
        rmSync(aside, { force: true });
        return false;
      }
      rmSync(aside, { force: true });
    }
  }
  return false;
}

/** Why a branch's tree is refused whole, or null. */
function refusal(entries: readonly TreeEntry[]): string | null {
  let total = 0;
  for (const e of entries) {
    if (e.mode === '120000') return 'it has a symlink';
    if (e.mode === '160000') return 'it has a submodule';
    if (e.mode !== '100644' && e.mode !== '100755') return 'it has an entry that is not a regular file';
    if (e.size > MAX_FILE_BYTES) return 'a file is over 50 MiB';
    total += e.size;
  }
  if (total > MAX_BRANCH_BYTES) return 'it is over 1 GiB';
  return null;
}

/** Contents of blobs in order (`git cat-file --batch`), or null when git does not answer as expected. */
function readBlobs(git: GitRun, gitDir: string, env: NodeJS.ProcessEnv, shas: readonly string[]): Buffer[] | null {
  const r = git(['cat-file', '--batch'], { cwd: gitDir, env, input: shas.join('\n') + '\n' });
  if (r.status !== 0) return null;
  const buf = r.stdout;
  const out: Buffer[] = [];
  let pos = 0;
  for (let i = 0; i < shas.length; i++) {
    const nl = buf.indexOf(0x0a, pos);
    if (nl < 0) return null;
    const m = /^[0-9a-f]+ blob (\d+)$/.exec(buf.subarray(pos, nl).toString('utf8'));
    if (!m) return null;
    const size = Number(m[1]);
    const start = nl + 1;
    if (start + size > buf.length) return null;
    out.push(Buffer.from(buf.subarray(start, start + size)));
    pos = start + size + 1;
  }
  return out;
}

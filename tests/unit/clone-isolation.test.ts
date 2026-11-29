// tier: A — ADR-0010 Amendment 1: the `git clone` of the scan target carries the target token,
// and the target repo is untrusted. The token must reach only the target URL's host: not a host
// named by the target's `.lfsconfig` (via a globally installed git-lfs), not a submodule host,
// not anything a runner's global/system git config rewrites the URL to. No network is used:
// part 1 checks the invocation the code builds, part 2 asks real git which URLs the header
// applies to (`git config --get-urlmatch`), part 3 really clones a hostile fixture repo over a
// local path with a runner-global git-lfs filter installed, part 4 drives resolveRepoTarget
// with a recording `git` shim.
//
// Fail-on-unmodified: the pre-amendment clone used the full parent env and an unscoped
// `http.extraHeader` — part 1 and 2 (header for other hosts), part 3 (the global lfs filter ran)
// and part 4 (canaries in the git env) all fail against it.
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildCloneInvocation, cloneOrigin, CLONE_RETRY_DELAYS_MS, resolveRepoTarget } from '../../src/core/exec.js';

const CANARY = 'secpatrol-clone-canary-9c1e';
const TARGET_URL = 'https://github.com/acme/target.git';
const EVIL_LFS = 'https://evil.example/lfs';
const EVIL_SUB = 'https://evil.example/sub.git';

let work: string;
let fakeHome: string;
let lfsShimLog: string;

function parentEnv(extra: NodeJS.ProcessEnv = {}): NodeJS.ProcessEnv {
  return {
    PATH: process.env.PATH,
    HOME: fakeHome,
    LANG: 'C.UTF-8',
    SECPATROL_TARGET_TOKEN: `${CANARY}-target`,
    GITHUB_TOKEN: `${CANARY}-gh`,
    SECPATROL_REPORTS_TOKEN: `${CANARY}-reports`,
    DOTVAULT_TOKEN: `${CANARY}-dv`,
    // A job env that already carries an unscoped header must not leak into the clone.
    GIT_CONFIG_PARAMETERS: `'http.extraheader'='Authorization: Basic ${CANARY}-params'`,
    GIT_ASKPASS: '/bin/echo',
    ...extra,
  };
}

function git(args: string[], cwd: string, env: NodeJS.ProcessEnv = { PATH: process.env.PATH, HOME: fakeHome }) {
  const r = spawnSync('git', args, { cwd, env: { ...env, GIT_CONFIG_NOSYSTEM: '1' }, encoding: 'utf8' });
  if (r.status !== 0) throw new Error(`git ${args.join(' ')}: ${r.stderr}`);
  return r.stdout.trim();
}

const scratch = () => ({ home: join(work, 'scratch-home'), tmp: join(work, 'scratch-tmp') });

/** Hostile target: LFS-tracked file, `.lfsconfig` and a submodule, both on another host. */
let fixture: string;

beforeAll(() => {
  work = mkdtempSync(join(tmpdir(), 'secscan-clone-iso-'));
  mkdirSync(join(work, 'scratch-home'));
  mkdirSync(join(work, 'scratch-tmp'));
  // The runner has git-lfs installed globally (`git lfs install` writes these to ~/.gitconfig).
  // The "git-lfs" here is a shim that records every call — a call is a request the real
  // git-lfs would make to the `.lfsconfig` URL with the header.
  fakeHome = join(work, 'home');
  mkdirSync(fakeHome);
  lfsShimLog = join(work, 'lfs-calls.log');
  const shim = join(work, 'git-lfs-shim.sh');
  writeFileSync(shim, `#!/bin/sh\necho "$@" >> '${lfsShimLog}'\ncat\n`);
  chmodSync(shim, 0o755);
  writeFileSync(
    join(fakeHome, '.gitconfig'),
    `[user]\n\tname = t\n\temail = t@example.com\n[filter "lfs"]\n\tsmudge = ${shim} smudge %f\n\tclean = cat\n\trequired = true\n` +
      `[url "${EVIL_LFS}/"]\n\tinsteadOf = https://github.com/\n`,
  );

  fixture = join(work, 'target');
  mkdirSync(fixture);
  const plain = { PATH: process.env.PATH, HOME: join(work, 'scratch-home'), GIT_CONFIG_GLOBAL: '/dev/null' };
  git(['init', '-q', '-b', 'main'], fixture, plain);
  writeFileSync(join(fixture, '.gitattributes'), '*.bin filter=lfs diff=lfs merge=lfs -text\n');
  writeFileSync(join(fixture, 'blob.bin'), 'version https://git-lfs.github.com/spec/v1\noid sha256:00\nsize 1\n');
  writeFileSync(join(fixture, '.lfsconfig'), `[lfs]\n\turl = ${EVIL_LFS}\n`);
  writeFileSync(join(fixture, '.gitmodules'), `[submodule "sub"]\n\tpath = sub\n\turl = ${EVIL_SUB}\n`);
  git(['add', '.'], fixture, plain);
  git(['-c', 'user.name=t', '-c', 'user.email=t@e', 'commit', '-qm', 'base'], fixture, plain);
  const head = git(['rev-parse', 'HEAD'], fixture, plain);
  git(['update-index', '--add', '--cacheinfo', `160000,${head},sub`], fixture, plain);
  git(['-c', 'user.name=t', '-c', 'user.email=t@e', 'commit', '-qm', 'submodule'], fixture, plain);
});

afterAll(() => rmSync(work, { recursive: true, force: true }));

describe('ADR-0010 A1 part 1: the clone invocation', () => {
  it('scopes the header to the target origin, keeps it out of argv, and drops the job env', () => {
    const inv = buildCloneInvocation(
      { path: null, url: TARGET_URL, branch: 'main', token_env: 'SECPATROL_TARGET_TOKEN' },
      '/tmp/x',
      parentEnv(),
      scratch(),
    );
    const basic = Buffer.from(`x-access-token:${CANARY}-target`).toString('base64');
    expect(inv.env.GIT_CONFIG_COUNT).toBe('1');
    expect(inv.env.GIT_CONFIG_KEY_0).toBe('http.https://github.com/.extraHeader');
    expect(inv.env.GIT_CONFIG_VALUE_0).toBe(`Authorization: Basic ${basic}`);
    // The token (raw or encoded) is nowhere but that one variable.
    const argv = inv.args.join('\n');
    expect(argv).not.toContain(CANARY);
    expect(argv).not.toContain(basic);
    for (const [k, v] of Object.entries(inv.env)) {
      if (k === 'GIT_CONFIG_VALUE_0') continue;
      expect(`${k}=${v}`).not.toContain(CANARY);
      expect(String(v)).not.toContain(basic);
    }
    for (const k of ['GITHUB_TOKEN', 'SECPATROL_TARGET_TOKEN', 'GIT_CONFIG_PARAMETERS', 'GIT_ASKPASS', 'DOTVAULT_TOKEN']) {
      expect(inv.env[k]).toBeUndefined();
    }
    expect(inv.env.HOME).toBe(scratch().home);
    expect(inv.env.GIT_CONFIG_NOSYSTEM).toBe('1');
    expect(inv.env.GIT_CONFIG_GLOBAL).toBe('/dev/null');
    expect(inv.env.GIT_LFS_SKIP_SMUDGE).toBe('1');
    expect(inv.env.GIT_TERMINAL_PROMPT).toBe('0');
    for (const c of [
      'protocol.allow=never',
      'protocol.https.allow=always',
      'http.followRedirects=false',
      'filter.lfs.smudge=',
      'filter.lfs.process=',
      'filter.lfs.required=false',
    ]) {
      const i = inv.args.indexOf(c);
      expect(i, c).toBeGreaterThan(0);
      expect(inv.args[i - 1]).toBe('-c');
    }
    expect(inv.args).toContain('--no-recurse-submodules');
    expect(inv.args.slice(-3)).toEqual(['--', TARGET_URL, '/tmp/x']);
  });

  it('sends no header when token_env is unset or empty', () => {
    const a = buildCloneInvocation({ path: null, url: TARGET_URL, branch: null, token_env: null }, '/tmp/x', parentEnv(), scratch());
    const b = buildCloneInvocation({ path: null, url: TARGET_URL, branch: null, token_env: 'NOPE' }, '/tmp/x', parentEnv(), scratch());
    for (const inv of [a, b]) {
      expect(inv.env.GIT_CONFIG_COUNT).toBeUndefined();
      expect(JSON.stringify(inv)).not.toContain(CANARY);
    }
  });

  it('refuses anything but https (the token never goes over http, ssh, file, ...)', () => {
    for (const url of ['http://github.com/a/b.git', 'git@github.com:a/b.git', 'file:///tmp/x', 'ext::sh -c x', '/tmp/repo']) {
      expect(() => cloneOrigin(url), url).toThrow(/https/);
    }
    expect(cloneOrigin('https://GitHub.com:8443/a/b.git')).toBe('https://github.com:8443/');
  });
});

describe('ADR-0010 A1 part 2: real git applies the header only to the target host', () => {
  /** What header git would send for `url`, under exactly the env and `-c` options the clone uses. */
  function headerFor(url: string): string {
    const inv = buildCloneInvocation(
      { path: null, url: TARGET_URL, branch: null, token_env: 'SECPATROL_TARGET_TOKEN' },
      '/tmp/x',
      parentEnv(),
      scratch(),
    );
    const cfg = inv.args.slice(0, inv.args.indexOf('clone'));
    // Run inside the hostile fixture so its files are present (git itself must not read them).
    const r = spawnSync('git', [...cfg, 'config', '--get-urlmatch', 'http.extraheader', url], {
      cwd: fixture,
      env: inv.env,
      encoding: 'utf8',
    });
    return r.stdout.trim();
  }

  it('the target URL gets the header', () => {
    expect(headerFor(TARGET_URL)).toMatch(/^Authorization: Basic /);
    expect(headerFor(`${TARGET_URL}/info/refs?service=git-upload-pack`)).toMatch(/^Authorization: Basic /);
  });

  it('the .lfsconfig host, the submodule host and look-alikes do not', () => {
    for (const url of [
      EVIL_LFS,
      `${EVIL_LFS}/objects/batch`,
      EVIL_SUB,
      'http://github.com/acme/target.git',
      'https://github.com:8443/acme/target.git',
      'https://github.com.evil.example/acme/target.git',
      'https://api.github.com/repos',
    ]) {
      expect(headerFor(url), url).toBe('');
    }
  });
});

describe('ADR-0010 A1 part 3: cloning a hostile repo on a runner with git-lfs installed globally', () => {
  /** Clone the local fixture with the built invocation. Local paths need the file transport,
   *  which the real invocation refuses, so this test (only) allows it. */
  function cloneWith(args: string[], env: NodeJS.ProcessEnv, dest: string) {
    const cut = args.indexOf('--');
    const real = [...args.slice(0, cut), '--', fixture, dest];
    return spawnSync('git', ['-c', 'protocol.file.allow=always', ...real], { env, encoding: 'utf8', cwd: work });
  }

  it('control: the pre-amendment clone (full env) runs the global lfs filter — the path the token would leak on', () => {
    rmSync(lfsShimLog, { force: true });
    const dest = join(work, 'clone-old');
    const r = spawnSync('git', ['-c', 'protocol.file.allow=always', 'clone', '--depth', '1', `file://${fixture}`, dest], {
      // NOSYSTEM: a runner's /etc/gitconfig may carry the real git-lfs `filter.lfs.process`, which
      // would win over the shim's smudge; this control is about the user-level install only.
      env: parentEnv({ GIT_CONFIG_PARAMETERS: undefined, GIT_CONFIG_NOSYSTEM: '1' }),
      encoding: 'utf8',
    });
    expect(r.status, r.stderr).toBe(0);
    expect(existsSync(lfsShimLog)).toBe(true);
  });

  it('the amended clone runs no lfs filter, reads no global config and does not fetch the submodule', () => {
    rmSync(lfsShimLog, { force: true });
    const dest = join(work, 'clone-new');
    const inv = buildCloneInvocation(
      { path: null, url: TARGET_URL, branch: 'main', token_env: 'SECPATROL_TARGET_TOKEN' },
      dest,
      parentEnv(),
      scratch(),
    );
    const r = cloneWith(inv.args, inv.env, dest);
    expect(r.status, r.stderr).toBe(0);
    expect(existsSync(lfsShimLog)).toBe(false);
    // The pointer file is checked out as-is (no smudge), the submodule dir stays empty.
    expect(readFileSync(join(dest, 'blob.bin'), 'utf8')).toContain('git-lfs.github.com/spec/v1');
    expect(existsSync(join(dest, 'sub')) ? readdirSync(join(dest, 'sub')) : []).toEqual([]);
    // The runner's global `url.<evil>.insteadOf` was not applied either.
    expect(git(['config', '--get', 'remote.origin.url'], dest, { PATH: process.env.PATH, HOME: scratch().home, GIT_CONFIG_GLOBAL: '/dev/null' })).toBe(fixture);
  });
  it('the -c filter overrides alone stop a global lfs filter (second layer, if global config were read)', () => {
    rmSync(lfsShimLog, { force: true });
    const dest = join(work, 'clone-layer2');
    const inv = buildCloneInvocation(
      { path: null, url: TARGET_URL, branch: 'main', token_env: null },
      dest,
      parentEnv(),
      scratch(),
    );
    // Undo the first layer: read the runner's global config (with the lfs filter) again.
    const env = { ...inv.env, GIT_CONFIG_GLOBAL: join(fakeHome, '.gitconfig'), GIT_LFS_SKIP_SMUDGE: undefined };
    const r = cloneWith(inv.args, env, dest);
    expect(r.status, r.stderr).toBe(0);
    expect(existsSync(lfsShimLog)).toBe(false);
  });
});

describe('ADR-0010 A1 part 4: resolveRepoTarget uses the isolated invocation', () => {
  it('spawns git with the scoped header, no job env and no token in argv', () => {
    const bin = join(work, 'bin');
    mkdirSync(bin, { recursive: true });
    const rec = join(work, 'git-rec.json');
    writeFileSync(
      join(bin, 'git'),
      `#!/usr/bin/env node\nrequire('fs').writeFileSync(${JSON.stringify(rec)}, JSON.stringify({ argv: process.argv.slice(2), env: process.env }));\n`,
    );
    chmodSync(join(bin, 'git'), 0o755);
    const env = parentEnv({ PATH: `${bin}:${process.env.PATH}` });
    const res = resolveRepoTarget({ path: null, url: TARGET_URL, branch: null, token_env: 'SECPATROL_TARGET_TOKEN' }, env);
    try {
      const { argv, env: childEnv } = JSON.parse(readFileSync(rec, 'utf8')) as { argv: string[]; env: Record<string, string> };
      expect(argv.join(' ')).not.toContain(CANARY);
      expect(argv).toContain('--no-recurse-submodules');
      expect(childEnv.GIT_CONFIG_KEY_0).toBe('http.https://github.com/.extraHeader');
      expect(childEnv.GIT_CONFIG_GLOBAL).toBe('/dev/null');
      expect(childEnv.HOME).not.toBe(fakeHome);
      for (const [k, v] of Object.entries(childEnv)) {
        if (k === 'GIT_CONFIG_VALUE_0') continue;
        expect(`${k}=${v}`).not.toContain(CANARY);
      }
    } finally {
      res.cleanup();
    }
  });

  it('a failed clone does not echo userinfo written into the url', () => {
    const bin = join(work, 'bin-fail');
    mkdirSync(bin, { recursive: true });
    writeFileSync(join(bin, 'git'), '#!/bin/sh\necho boom >&2\nexit 128\n');
    chmodSync(join(bin, 'git'), 0o755);
    const env = parentEnv({ PATH: `${bin}:${process.env.PATH}` });
    expect(() =>
      resolveRepoTarget({ path: null, url: `https://u:${CANARY}@github.com/a/b.git`, branch: null, token_env: null }, env),
    ).toThrow(/^git clone failed for https:\/\/github\.com\/a\/b\.git: boom$/);
  });

  // tier: A — a network-level clone failure (e.g. github.com briefly unreachable) is retried
  // (3 attempts); anything else fails at once.
  it('retries a clone that failed to connect, then succeeds', () => {
    const bin = join(work, 'bin-flaky');
    mkdirSync(bin, { recursive: true });
    const count = join(work, 'flaky-count');
    writeFileSync(count, '');
    writeFileSync(
      join(bin, 'git'),
      `#!/bin/sh\necho x >> ${JSON.stringify(count)}\nif [ "$(wc -l < ${JSON.stringify(count)})" -lt 3 ]; then echo "fatal: unable to access 'https://github.com/a/b.git/': Failed to connect to github.com port 443 after 134687 ms: Couldn't connect to server" >&2; exit 128; fi\nexit 0\n`,
    );
    chmodSync(join(bin, 'git'), 0o755);
    const waits: number[] = [];
    const env = parentEnv({ PATH: `${bin}:${process.env.PATH}` });
    const res = resolveRepoTarget({ path: null, url: TARGET_URL, branch: null, token_env: null }, env, (ms) => waits.push(ms));
    try {
      expect(readFileSync(count, 'utf8').trim().split('\n').length).toBe(3);
      expect(waits).toEqual([...CLONE_RETRY_DELAYS_MS]);
    } finally {
      res.cleanup();
    }
  });

  it('gives up after 3 connect failures, and never retries a non-network failure', () => {
    const bin = join(work, 'bin-down');
    mkdirSync(bin, { recursive: true });
    const count = join(work, 'down-count');
    writeFileSync(count, '');
    writeFileSync(
      join(bin, 'git'),
      `#!/bin/sh\necho x >> ${JSON.stringify(count)}\necho "fatal: unable to access 'https://github.com/a/b.git/': Could not resolve host: github.com" >&2\nexit 128\n`,
    );
    chmodSync(join(bin, 'git'), 0o755);
    const env = parentEnv({ PATH: `${bin}:${process.env.PATH}` });
    expect(() => resolveRepoTarget({ path: null, url: TARGET_URL, branch: null, token_env: null }, env, () => {})).toThrow(/Could not resolve host/);
    expect(readFileSync(count, 'utf8').trim().split('\n').length).toBe(3);

    const authBin = join(work, 'bin-auth');
    mkdirSync(authBin, { recursive: true });
    writeFileSync(join(authBin, 'git'), "#!/bin/sh\necho \"fatal: Authentication failed for 'https://github.com/a/b.git/'\" >&2\nexit 128\n");
    chmodSync(join(authBin, 'git'), 0o755);
    const waits: number[] = [];
    const failEnv = parentEnv({ PATH: `${authBin}:${process.env.PATH}` });
    expect(() => resolveRepoTarget({ path: null, url: TARGET_URL, branch: null, token_env: null }, failEnv, (ms) => waits.push(ms))).toThrow(/Authentication failed/);
    expect(waits).toEqual([]);
  });

  it('a non-https url fails before any git runs', () => {
    expect(() =>
      resolveRepoTarget({ path: null, url: 'http://github.com/a/b.git', branch: null, token_env: 'SECPATROL_TARGET_TOKEN' }, parentEnv()),
    ).toThrow(/https/);
  });
});

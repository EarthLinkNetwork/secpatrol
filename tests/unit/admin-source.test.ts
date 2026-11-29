// docs/specs/admin-ui-min.md §4 (Path source, URL source), G-6, §3.5 (detection clone) and §8.1
// "Path source" / "URL source".
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { spawn } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  checkPathSource,
  checkUrlSource,
  isPublicAddress,
  parseUrlSource,
  withDetectionClone,
  type Resolver,
  type SpawnFn,
} from '../../src/admin/source.js';
import { buildCloneInvocation } from '../../src/core/exec.js';

let root: string;
let outside: string;
beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), 'secpatrol-root-'));
  outside = mkdtempSync(join(tmpdir(), 'secpatrol-outside-'));
  mkdirSync(join(root, 'apps', 'shop'), { recursive: true });
  writeFileSync(join(root, 'file.txt'), 'x');
});
afterEach(() => {
  rmSync(root, { recursive: true, force: true });
  rmSync(outside, { recursive: true, force: true });
});

describe('checkPathSource', () => {
  it('accepts a nested folder and the root itself, giving the realpath', () => {
    const real = realpathSync(root);
    expect(checkPathSource(root, 'apps/shop')).toEqual({ ok: true, path: 'apps/shop', realPath: join(real, 'apps', 'shop') });
    expect(checkPathSource(root, './apps//shop/')).toEqual({ ok: true, path: 'apps/shop', realPath: join(real, 'apps', 'shop') });
    expect(checkPathSource(root, '.')).toEqual({ ok: true, path: '.', realPath: real });
  });

  it('refuses "..", absolute paths, NUL, backslashes and surrounding spaces before touching the disk', () => {
    for (const p of ['..', '../x', 'apps/../..', 'apps/../shop', '/etc', '/', 'C:/x', 'apps\0', 'apps\\shop', ' apps', 'x'.repeat(2000)]) {
      expect(checkPathSource(root, p), JSON.stringify(p.slice(0, 20))).toEqual({ ok: false, reason: 'path_invalid' });
    }
  });

  it('refuses a symlink that points outside the root, a missing path and a file', () => {
    symlinkSync(outside, join(root, 'escape'));
    symlinkSync(join(root, 'apps'), join(root, 'inner'));
    expect(checkPathSource(root, 'escape')).toEqual({ ok: false, reason: 'path_outside' });
    expect(checkPathSource(root, 'inner/shop').ok).toBe(true);
    expect(checkPathSource(root, 'missing')).toEqual({ ok: false, reason: 'path_not_found' });
    expect(checkPathSource(root, 'file.txt')).toEqual({ ok: false, reason: 'path_not_dir' });
    expect(checkPathSource(join(root, 'nope'), '.')).toEqual({ ok: false, reason: 'path_not_found' });
  });
});

describe('URL source rules', () => {
  it('refuses other schemes, scp style, user info, ports, query, fragment and over-long URLs', () => {
    for (const u of [
      'http://github.com/a/b.git',
      'git://github.com/a/b.git',
      'file:///etc/passwd',
      's' + 'sh://git@github.com/a/b.git',
      'git@github.com:a/b.git',
      'https://user@github.com/a/b.git',
      'https://user:pass@github.com/a/b.git',
      'https://github.com:8443/a/b.git',
      'https://github.com/a/b.git?x=1',
      'https://github.com/a/b.git#main',
      'https://github.com/',
      'https:github.com/a/b',
      '//github.com/a/b',
      ' https://github.com/a/b.git',
      'https://github.com/a b',
      'https://github.com/' + 'a'.repeat(2048),
      '',
    ]) {
      expect(parseUrlSource(u), u.slice(0, 60)).toEqual({ ok: false, reason: 'url_invalid' });
    }
  });

  it('accepts a public https URL, with or without :443', () => {
    expect(parseUrlSource('https://github.com/a/b.git')).toEqual({ ok: true, url: 'https://github.com/a/b.git', host: 'github.com' });
    expect(parseUrlSource('https://github.com:443/a/b.git')).toEqual({ ok: true, url: 'https://github.com/a/b.git', host: 'github.com' });
  });
});

describe('address check', () => {
  it('refuses loopback, private, link-local, metadata, CGNAT, unspecified, multicast and IPv4-mapped forms', () => {
    for (const a of [
      '127.0.0.1', '127.1.2.3', '10.0.0.1', '172.16.0.1', '172.31.255.255', '192.168.1.1', '169.254.1.1', '169.254.169.254',
      '100.64.0.1', '100.127.255.255', '0.0.0.0', '224.0.0.1', '255.255.255.255', '192.0.2.1',
      '::', '::1', 'fc00::1', 'fd00:ec2::254', 'fe80::1', 'ff02::1', '::ffff:127.0.0.1', '::ffff:7f00:1', '::ffff:10.0.0.1',
      '::ffff:169.254.169.254', '64:ff9b::a9fe:a9fe', '2002:7f00:1::1', '2001:db8::1', '::127.0.0.1', 'not-an-ip',
    ]) {
      expect(isPublicAddress(a), a).toBe(false);
    }
  });

  it('accepts public IPv4 and IPv6 addresses', () => {
    for (const a of ['140.82.112.3', '8.8.8.8', '172.32.0.1', '100.128.0.1', '2606:4700::1111', '::ffff:8.8.8.8', '2a00:1450:4001::1']) {
      expect(isPublicAddress(a), a).toBe(true);
    }
  });

  const stub = (map: Record<string, string[]>): Resolver => async (host) => {
    const r = map[host];
    if (!r) throw new Error('ENOTFOUND');
    return r;
  };

  it('judges IP literals without a lookup', async () => {
    const never: Resolver = async () => {
      throw new Error('must not resolve');
    };
    for (const u of ['https://127.0.0.1/a.git', 'https://10.1.2.3/a.git', 'https://169.254.169.254/a.git', 'https://[::1]/a.git', 'https://[::ffff:127.0.0.1]/a.git', 'https://0x7f.1/a.git', 'https://2130706433/a.git']) {
      expect(await checkUrlSource(u, never), u).toEqual({ ok: false, reason: 'address_refused' });
    }
    expect(await checkUrlSource('https://140.82.112.3/a.git', never)).toMatchObject({ ok: true, addresses: ['140.82.112.3'] });
  });

  it('refuses a name with a private address, or with one public and one private address', async () => {
    const r = stub({
      'priv.example': ['10.0.0.5'],
      'mixed.example': ['140.82.112.3', '192.168.1.1'],
      'mapped.example': ['::ffff:127.0.0.1'],
      'good.example': ['140.82.112.3', '2606:4700::1111'],
      'empty.example': [],
    });
    expect(await checkUrlSource('https://priv.example/a.git', r)).toEqual({ ok: false, reason: 'address_refused' });
    expect(await checkUrlSource('https://mixed.example/a.git', r)).toEqual({ ok: false, reason: 'address_refused' });
    expect(await checkUrlSource('https://mapped.example/a.git', r)).toEqual({ ok: false, reason: 'address_refused' });
    expect(await checkUrlSource('https://localhost/a.git', r)).toEqual({ ok: false, reason: 'address_refused' });
    expect(await checkUrlSource('https://missing.example/a.git', r)).toEqual({ ok: false, reason: 'resolve_failed' });
    expect(await checkUrlSource('https://empty.example/a.git', r)).toEqual({ ok: false, reason: 'resolve_failed' });
    expect(await checkUrlSource('https://good.example/a/b.git', r)).toEqual({
      ok: true,
      url: 'https://good.example/a/b.git',
      host: 'good.example',
      addresses: ['140.82.112.3', '2606:4700::1111'],
    });
  });
});

describe('detection clone', () => {
  /** Runs node instead of git; the script gets the clone dir as its last argument. */
  function fakeGit(script: string, seen: { args?: string[] }): SpawnFn {
    return (_cmd, args, opts) => {
      seen.args = args;
      return spawn(process.execPath, ['-e', script, args[args.length - 1]!], { env: opts.env, cwd: opts.cwd, stdio: 'ignore' });
    };
  }
  const makeRepo = "const fs=require('fs');const d=process.argv[1];fs.mkdirSync(d+'/web',{recursive:true});fs.writeFileSync(d+'/web/package.json','{}');fs.mkdirSync(d+'/.git');";

  it('uses the argv of buildCloneInvocation with -- before the URL, and removes the temp dir after success', async () => {
    const seen: { args?: string[] } = {};
    let cloneDir = '';
    const url = 'https://good.example/a/b.git';
    const r = await withDetectionClone(url, (d) => {
      cloneDir = d;
      expect(existsSync(join(d, 'web', 'package.json'))).toBe(true);
      return 'found';
    }, { spawnFn: fakeGit(makeRepo, seen) });
    expect(r).toEqual({ ok: true, value: 'found' });
    const expected = buildCloneInvocation({ path: null, url, branch: null, token_env: null }, cloneDir, process.env, { home: '/h', tmp: '/t' }).args;
    expect(seen.args).toEqual(expected);
    const dash = seen.args!.indexOf('--');
    expect(seen.args!.slice(dash)).toEqual(['--', url, cloneDir]);
    expect(seen.args).toContain('http.followRedirects=false');
    expect(existsSync(cloneDir)).toBe(false);
  });

  it('removes the temp dir after a failed clone, a timeout and an over-size clone', async () => {
    let dirOf = (): string => '';
    const capture = (): { onSpawn: (a: string[], d: string) => void } => {
      let d = '';
      dirOf = () => d;
      return { onSpawn: (_a, x) => (d = x) };
    };
    const failed = await withDetectionClone('https://good.example/a.git', () => 'x', { ...capture(), spawnFn: fakeGit(makeRepo + 'process.exit(128)', {}) });
    expect(failed).toEqual({ ok: false, reason: 'clone_failed' });
    expect(existsSync(dirOf())).toBe(false);

    const slow = await withDetectionClone('https://good.example/a.git', () => 'x', { ...capture(), timeoutMs: 200, spawnFn: fakeGit('setTimeout(()=>{},60000)', {}) });
    expect(slow).toEqual({ ok: false, reason: 'clone_timeout' });
    expect(existsSync(dirOf())).toBe(false);

    const big = await withDetectionClone('https://good.example/a.git', () => 'x', {
      ...capture(),
      maxBytes: 1024,
      pollMs: 20,
      spawnFn: fakeGit("const fs=require('fs');const d=process.argv[1];fs.mkdirSync(d,{recursive:true});fs.writeFileSync(d+'/big',Buffer.alloc(4096));setTimeout(()=>{},60000)", {}),
    });
    expect(big).toEqual({ ok: false, reason: 'clone_too_large' });
    expect(existsSync(dirOf())).toBe(false);
  });

  it('removes the temp dir when the detection itself throws', async () => {
    let d = '';
    await expect(
      withDetectionClone('https://good.example/a.git', () => {
        throw new Error('boom');
      }, { onSpawn: (_a, x) => (d = x), spawnFn: fakeGit(makeRepo, {}) }),
    ).rejects.toThrow('boom');
    expect(existsSync(d)).toBe(false);
  });
});

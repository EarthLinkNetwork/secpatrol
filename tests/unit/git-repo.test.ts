// docs/specs/admin-ui-min.md §10.7 (P2-6): one check says whether gitleaks can read a folder's git history.
// gitRepoProblem is the gitleaks pre-check and detectProject's `gitRepo` fact, so the wizard leaves the
// check out exactly when a run would fail it.
import { afterEach, describe, expect, it } from 'vitest';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { gitRepoProblem } from '../../src/core/git-repo.js';
import { detectProject } from '../../src/init/wizard.js';

const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});
function folder(): string {
  const d = mkdtempSync(join(tmpdir(), 'git-repo-'));
  dirs.push(d);
  return d;
}

describe('gitRepoProblem', () => {
  it('a folder without .git has a problem; detectProject says gitRepo false', () => {
    const d = folder();
    expect(gitRepoProblem(d)).toMatch(/not a git repository/);
    expect(detectProject(d).gitRepo).toBe(false);
  });

  it('a folder with a .git directory has none; detectProject says gitRepo true', () => {
    const d = folder();
    mkdirSync(join(d, '.git'));
    expect(gitRepoProblem(d)).toBeNull();
    expect(detectProject(d).gitRepo).toBe(true);
  });

  it('a .git file pointing to a missing gitdir (a worktree whose repository is not mounted) has a problem', () => {
    const d = folder();
    writeFileSync(join(d, '.git'), 'gitdir: /nowhere/.git/worktrees/x\n');
    expect(gitRepoProblem(d)).toMatch(/does not exist/);
    expect(detectProject(d).gitRepo).toBe(false);
  });

  it('a .git file pointing to an existing gitdir has none', () => {
    const d = folder();
    mkdirSync(join(d, 'real-git'));
    writeFileSync(join(d, '.git'), 'gitdir: real-git\n');
    expect(gitRepoProblem(d)).toBeNull();
    expect(detectProject(d).gitRepo).toBe(true);
  });
});

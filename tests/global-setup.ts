// Builds dist/ once before any test file runs. The e2e files run the built CLI (dist/cli.js) in
// parallel; when each of them ran `npm run build` in its own beforeAll, one file's tsc rewrote dist/
// while another file's CLI was running from it, and those runs failed in random places.
//
// In watch mode (`npx vitest`) dist/ is built again before every rerun, so e2e never runs a stale
// build. Accepted limit: a run of unit tests only also builds first, so a type error in src/ stops
// the unit tests too (fix the type error, or run tsc to see it).
import { spawnSync } from 'node:child_process';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { TestProject } from 'vitest/node';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');

function build(): void {
  const r = spawnSync('npm', ['run', 'build'], { cwd: ROOT, encoding: 'utf8' });
  if ((r.status ?? -1) !== 0) {
    throw new Error(`global setup: npm run build failed (status ${r.status})\nstdout:\n${r.stdout}\nstderr:\n${r.stderr}`);
  }
}

export default function setup(project: TestProject): void {
  build();
  project.onTestsRerun(() => build());
}

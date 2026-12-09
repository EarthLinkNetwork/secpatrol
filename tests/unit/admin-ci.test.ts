// docs/specs/admin-ui-min.md §8.2: the admin e2e scans (two projects at once; CLI run + dashboard on the same
// store) need gitleaks. The CI test job must install it and make a missing binary fail, not skip.
import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parse } from 'yaml';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');

interface Step {
  name?: string;
  run?: string;
  env?: Record<string, string>;
}

const workflow = parse(readFileSync(join(root, '.github', 'workflows', 'action-ci.yml'), 'utf8')) as {
  jobs: { test: { steps: Step[] } };
};
const scanAction = parse(readFileSync(join(root, '.github', 'actions', 'scan', 'action.yml'), 'utf8')) as {
  runs: { steps: Step[] };
};

describe('CI runs the admin e2e with gitleaks (§8.2)', () => {
  const steps = workflow.jobs.test.steps;
  const install = steps.findIndex((s) => /install gitleaks/.test(s.name ?? ''));
  const tests = steps.findIndex((s) => /npx (--no-install )?vitest run(\s|$)/m.test(s.run ?? '') && !/vitest\.browser/.test(s.run ?? ''));

  it('installs gitleaks before the vitest step, with the version and checksum of the scan action', () => {
    expect(install).toBeGreaterThanOrEqual(0);
    expect(tests).toBeGreaterThan(install);
    const pinned = scanAction.runs.steps.find((s) => s.env?.GITLEAKS_VERSION);
    expect(pinned).toBeDefined();
    expect(steps[install]!.env?.GITLEAKS_VERSION).toBe(pinned!.env!.GITLEAKS_VERSION);
    expect(steps[install]!.env?.GITLEAKS_SHA256).toBe(pinned!.env!.GITLEAKS_SHA256);
    expect(steps[install]!.run).toMatch(/sha256sum -c -/);
  });

  it('sets SECPATROL_REQUIRE_GITLEAKS=1 for the vitest run, so the scans fail instead of skipping', () => {
    const run = steps[tests]!.run ?? '';
    const set = run.indexOf('export SECPATROL_REQUIRE_GITLEAKS=1');
    expect(set).toBeGreaterThanOrEqual(0);
    expect(set).toBeLessThan(run.search(/npx (--no-install )?vitest run/));
  });

  it('the e2e turns a missing gitleaks into a failure when SECPATROL_REQUIRE_GITLEAKS=1', () => {
    const e2e = readFileSync(join(root, 'tests', 'e2e', 'admin.e2e.test.ts'), 'utf8');
    expect(e2e).toMatch(/!HAS_GITLEAKS && process\.env\.SECPATROL_REQUIRE_GITLEAKS === '1'[\s\S]*throw new Error/);
  });
});

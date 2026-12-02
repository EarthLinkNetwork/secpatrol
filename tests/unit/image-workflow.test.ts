// The image publish workflow (.github/workflows/image.yml): the shape that keeps the registry write
// narrow. The action SHA pins are checked by actions-supply-chain.test.ts.
import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parse } from 'yaml';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');

interface Step { uses?: string; with?: Record<string, unknown>; run?: string }
interface Job { permissions?: Record<string, string>; steps?: Step[]; needs?: string }
interface Workflow { on: Record<string, unknown>; permissions?: Record<string, string>; concurrency?: { 'cancel-in-progress'?: boolean }; jobs: Record<string, Job> }

const text = readFileSync(join(root, '.github', 'workflows', 'image.yml'), 'utf8');
const wf = parse(text) as Workflow;

describe('image workflow', () => {
  it('has no pull_request trigger and an empty top-level permissions block', () => {
    expect(Object.keys(wf.on).sort()).toEqual(['push', 'workflow_dispatch']);
    expect(wf.permissions).toEqual({});
  });

  it('only the publish job can write packages; the verify job has no permissions', () => {
    expect(wf.jobs.publish!.permissions).toEqual({ contents: 'read', packages: 'write', 'id-token': 'write', attestations: 'write' });
    expect(wf.jobs.verify!.permissions).toEqual({});
    expect(wf.jobs.verify!.needs).toBe('publish');
  });

  it('never cancels a run in progress, so an older run cannot move main back', () => {
    expect(wf.concurrency?.['cancel-in-progress']).toBe(false);
  });

  it('checks out without persisting credentials and builds amd64 without a build cache', () => {
    const steps = wf.jobs.publish!.steps!;
    const checkout = steps.find((s) => s.uses?.startsWith('actions/checkout@'))!;
    expect(checkout.with?.['persist-credentials']).toBe(false);
    const build = steps.find((s) => s.uses?.startsWith('docker/build-push-action@'))!;
    expect(build.with?.platforms).toBe('linux/amd64');
    expect(build.with?.file).toBe('docker/Dockerfile');
    expect(text).not.toMatch(/cache-(from|to)/);
    expect(text).not.toMatch(/type=gha/);
  });

  it('the verify job pulls the digest anonymously', () => {
    const run = wf.jobs.verify!.steps!.map((s) => s.run ?? '').join('\n');
    expect(run).toContain('docker logout ghcr.io');
    expect(run).toContain('ghcr.io/earthlinknetwork/secpatrol@${DIGEST}');
    // the digest comes in through env, never pasted into the script by the expression engine
    expect(run).not.toContain('${{');
  });
});

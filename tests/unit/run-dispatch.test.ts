// tier: A — a due notification must be PERSISTED before the
// channel's deliverability is decided. Previously a missing token/repo returned before the
// enqueue, the baseline was already committed, and restoring the configuration never
// re-notified. These tests drive dispatchNotifications with an injected sender (the real
// GitHub sender is exercised in notify.test.ts / e2e) through the missing → restored cycle.
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { parseConfig, type Profile } from '../../src/config/schema.js';
import { buildFinding, type Finding } from '../../src/core/finding.js';
import type { NotifyEvent } from '../../src/notify/model.js';
import { fileOutboxIO, loadOutbox, type OutboxIO } from '../../src/notify/outbox.js';
import { dispatchNotifications, type DispatchDeps } from '../../src/notify/run-dispatch.js';

const MINIMAL = `
version: 1
profiles:
  default:
    scanners:
      semgrep: { enabled: true }
      gitleaks: { enabled: true }
      trivy_fs: { enabled: false }
      npm_audit: { enabled: false }
      zizmor: { enabled: false }
      checkov: { enabled: false }
      trivy_config: { enabled: false }
      terraformer: { enabled: false }
      prowler: { enabled: false }
      zap: { enabled: false }
      nuclei: { enabled: false }
      strix: { enabled: false }
      hexstrike: { enabled: false }
`;

const newFinding: Finding = {
  ...buildFinding({
    scanner: 'semgrep',
    ruleId: 'sql-injection',
    title: 'SQL injection',
    severity: 'high',
    message: 'tainted input reaches query',
    fpPath: 'app.js',
    stableId: 'sql',
    location: { path: 'app.js', line: 42 },
    raw: {},
  }),
  diffState: 'new',
};

function event(generatedAt: string, findings: Finding[] = [newFinding]): NotifyEvent {
  return {
    profile: 'default',
    generatedAt,
    counts: { new: findings.length, continuing: 0, ignored: 0, resolved: 0 },
    newFindings: findings,
  };
}

function notifyConfig(): Profile['notify'] {
  const r = parseConfig(MINIMAL);
  expect(r.ok).toBe(true);
  return r.config!.profiles.default!.notify;
}

interface Harness {
  deps: DispatchDeps;
  delivered: { repo: string; token: string; generatedAt: string }[];
  out: string[];
  err: string[];
}

function harness(env: NodeJS.ProcessEnv, failSend = false): Harness {
  const h: Harness = { delivered: [], out: [], err: [], deps: undefined as never };
  h.deps = {
    env,
    send: async (repo, token, e) => {
      if (failSend) throw new Error('HTTP 502');
      h.delivered.push({ repo, token, generatedAt: e.generatedAt });
    },
    out: (line) => h.out.push(line),
    err: (line) => h.err.push(line),
  };
  return h;
}

describe('run dispatch', () => {
  let dir: string;
  let io: OutboxIO;
  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'secscan-dispatch-'));
    io = fileOutboxIO(dir);
  });
  afterEach(() => {
    rmSync(dir, { recursive: true, force: true });
  });

  it('missing token: the due event is persisted BEFORE the deliverability decision, and the run goes red', async () => {
    const h = harness({}); // github_issue is enabled by default, but no token anywhere
    const ok = await dispatchNotifications(notifyConfig(), event('2026-11-02T12:00:00.000Z'), io, h.deps);
    expect(ok).toBe(false); // enabled channel holding events = misconfiguration = exit 2
    expect(h.delivered).toHaveLength(0);
    const queued = loadOutbox(dir);
    expect(queued).toHaveLength(1);
    expect(queued[0]!.event.generatedAt).toBe('2026-11-02T12:00:00.000Z');
    expect(h.err.some((l) => l.includes('held'))).toBe(true);
    // The skip reason still reaches the operator via the plan line.
    expect(h.out.some((l) => l.includes('github_issue') && l.includes('skip-no-token'))).toBe(true);
  });

  it('missing → restored: the queued event is delivered on the next run, oldest first', async () => {
    // Run N: token missing, event queued, baseline (elsewhere) already updated.
    await dispatchNotifications(notifyConfig(), event('2026-11-02T12:00:00.000Z'), io, harness({}).deps);
    // Run N+1: token restored; a new event is also due.
    const h = harness({ SECPATROL_ISSUE_TOKEN: 'ghp_x', GITHUB_REPOSITORY: 'o/r' });
    const ok = await dispatchNotifications(notifyConfig(), event('2026-11-03T12:00:00.000Z'), io, h.deps);
    expect(ok).toBe(true);
    expect(h.delivered.map((d) => d.generatedAt)).toEqual(['2026-11-02T12:00:00.000Z', '2026-11-03T12:00:00.000Z']);
    expect(h.delivered.every((d) => d.repo === 'o/r' && d.token === 'ghp_x')).toBe(true);
    expect(loadOutbox(dir)).toHaveLength(0);
  });

  it('missing repo (token present) also queues the event and goes red', async () => {
    const h = harness({ SECPATROL_ISSUE_TOKEN: 'ghp_x' }); // no repo from env/config
    const ok = await dispatchNotifications(notifyConfig(), event('2026-11-02T12:00:00.000Z'), io, h.deps);
    expect(ok).toBe(false);
    expect(loadOutbox(dir)).toHaveLength(1);
  });

  it('a disabled channel queues nothing and stays green', async () => {
    const notify = notifyConfig();
    const disabled = { ...notify, github_issue: { ...notify.github_issue, enabled: false } };
    const h = harness({});
    const ok = await dispatchNotifications(disabled, event('2026-11-02T12:00:00.000Z'), io, h.deps);
    expect(ok).toBe(true);
    expect(loadOutbox(dir)).toHaveLength(0);
  });

  it('a disabled channel with a leftover queue stays green but reports the held events', async () => {
    // Queue while enabled-but-missing, then the operator deliberately disables the channel.
    await dispatchNotifications(notifyConfig(), event('2026-11-02T12:00:00.000Z'), io, harness({}).deps);
    const notify = notifyConfig();
    const disabled = { ...notify, github_issue: { ...notify.github_issue, enabled: false } };
    const h = harness({});
    const ok = await dispatchNotifications(disabled, event('2026-11-03T12:00:00.000Z'), io, h.deps);
    expect(ok).toBe(true); // red-forever would punish turning notify off
    expect(loadOutbox(dir)).toHaveLength(1); // the old event is held, the new one is not queued
    expect(h.err.some((l) => l.includes('held'))).toBe(true);
  });

  it('no new findings: nothing is queued when the channel cannot deliver', async () => {
    const h = harness({});
    const ok = await dispatchNotifications(notifyConfig(), event('2026-11-02T12:00:00.000Z', []), io, h.deps);
    expect(ok).toBe(true);
    expect(loadOutbox(dir)).toHaveLength(0);
  });

  it('send failure with a deliverable channel keeps the event queued and goes red', async () => {
    const h = harness({ SECPATROL_ISSUE_TOKEN: 'ghp_x', GITHUB_REPOSITORY: 'o/r' }, true);
    const ok = await dispatchNotifications(notifyConfig(), event('2026-11-02T12:00:00.000Z'), io, h.deps);
    expect(ok).toBe(false);
    const queued = loadOutbox(dir);
    expect(queued).toHaveLength(1);
    expect(queued[0]!.attempts).toBe(1);
    expect(h.err.some((l) => l.includes('remain queued'))).toBe(true);
  });

  it('dedupe: dispatching the same event twice while undeliverable queues it once', async () => {
    const e = event('2026-11-02T12:00:00.000Z');
    await dispatchNotifications(notifyConfig(), e, io, harness({}).deps);
    await dispatchNotifications(notifyConfig(), e, io, harness({}).deps);
    expect(loadOutbox(dir)).toHaveLength(1);
  });
});

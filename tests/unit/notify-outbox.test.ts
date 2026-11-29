// tier: A — a failed notification send must NOT be lost.
// The outbox persists every due event in the state dir BEFORE the send attempt; a send
// failure leaves the event queued, and the next run retries it alongside any new event.
import { mkdtempSync, rmSync, readFileSync, writeFileSync, existsSync, readdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import type { NotifyEvent } from '../../src/notify/model.js';
import { loadOutbox, flushOutbox, enqueueOutbox, fileOutboxIO, OUTBOX_FILE, type OutboxIO } from '../../src/notify/outbox.js';

function event(generatedAt: string): NotifyEvent {
  return {
    profile: 'default',
    generatedAt,
    counts: { new: 1, continuing: 0, ignored: 0, resolved: 0 },
    newFindings: [],
  };
}

describe('notify outbox', () => {
  let dir: string;
  let io: OutboxIO;
  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'secscan-outbox-'));
    io = fileOutboxIO(dir);
  });
  afterEach(() => {
    rmSync(dir, { recursive: true, force: true });
  });

  it('send failure keeps the event queued on disk (not lost after baseline commit)', async () => {
    const res = await flushOutbox(io, event('2026-11-02T12:00:00.000Z'), async () => {
      throw new Error('GitHub issue creation failed: HTTP 404');
    });
    expect(res.sent).toBe(0);
    expect(res.pending).toBe(1);
    expect(res.errors).toHaveLength(1);
    const queued = loadOutbox(dir);
    expect(queued).toHaveLength(1);
    expect(queued[0]!.event.generatedAt).toBe('2026-11-02T12:00:00.000Z');
    expect(queued[0]!.attempts).toBe(1);
  });

  it('next run resends the queued event together with the new one, oldest first, and empties the outbox', async () => {
    // Run N: send fails → event stays queued.
    await flushOutbox(io, event('2026-11-02T12:00:00.000Z'), async () => {
      throw new Error('HTTP 502');
    });
    // Run N+1: sender works again; a new event is also due.
    const delivered: string[] = [];
    const res = await flushOutbox(io, event('2026-11-03T12:00:00.000Z'), async (e) => {
      delivered.push(e.generatedAt);
    });
    expect(delivered).toEqual(['2026-11-02T12:00:00.000Z', '2026-11-03T12:00:00.000Z']);
    expect(res.sent).toBe(2);
    expect(res.pending).toBe(0);
    expect(loadOutbox(dir)).toHaveLength(0);
  });

  it('retries pending events even when the current run has nothing new (newEvent = null)', async () => {
    await flushOutbox(io, event('2026-11-02T12:00:00.000Z'), async () => {
      throw new Error('HTTP 502');
    });
    const delivered: string[] = [];
    const res = await flushOutbox(io, null, async (e) => {
      delivered.push(e.generatedAt);
    });
    expect(delivered).toEqual(['2026-11-02T12:00:00.000Z']);
    expect(res.sent).toBe(1);
    expect(loadOutbox(dir)).toHaveLength(0);
  });

  it('persists the event BEFORE the send attempt (crash mid-send cannot lose it)', async () => {
    let seenOnDiskDuringSend = 0;
    await flushOutbox(io, event('2026-11-02T12:00:00.000Z'), async () => {
      seenOnDiskDuringSend = loadOutbox(dir).length;
      throw new Error('simulated crash');
    });
    expect(seenOnDiskDuringSend).toBe(1);
  });

  it('a partial failure delivers what it can and keeps only the failed event', async () => {
    await flushOutbox(io, event('2026-11-01T12:00:00.000Z'), async () => {
      throw new Error('HTTP 502');
    });
    await flushOutbox(io, event('2026-11-02T12:00:00.000Z'), async (e) => {
      if (e.generatedAt === '2026-11-02T12:00:00.000Z') throw new Error('HTTP 502');
    });
    const left = loadOutbox(dir);
    expect(left.map((q) => q.event.generatedAt)).toEqual(['2026-11-02T12:00:00.000Z']);
  });

  it('does not queue the same (profile, generatedAt) event twice', async () => {
    const e = event('2026-11-02T12:00:00.000Z');
    await flushOutbox(io, e, async () => {
      throw new Error('HTTP 502');
    });
    await flushOutbox(io, e, async () => {
      throw new Error('HTTP 502');
    });
    expect(loadOutbox(dir)).toHaveLength(1);
  });

  it('a corrupt outbox file is quarantined (kept recoverable), then treated as empty', async () => {
    writeFileSync(join(dir, OUTBOX_FILE), '{not json', 'utf8');
    const res = await flushOutbox(io, event('2026-11-02T12:00:00.000Z'), async () => {
      throw new Error('HTTP 502');
    });
    expect(res.pending).toBe(1);
    const file = join(dir, OUTBOX_FILE);
    expect(existsSync(file)).toBe(true);
    expect(() => JSON.parse(readFileSync(file, 'utf8'))).not.toThrow();
    // The unparseable content must survive on disk for manual
    // recovery — moved aside as <file>.corrupt-<ts>, never silently overwritten.
    const quarantined = readdirSync(dir).filter((f) => f.startsWith(`${OUTBOX_FILE}.corrupt-`));
    expect(quarantined).toHaveLength(1);
    expect(readFileSync(join(dir, quarantined[0]!), 'utf8')).toBe('{not json');
  });

  it('enqueueOutbox persists the event WITHOUT a send attempt', () => {
    const queue = enqueueOutbox(io, event('2026-11-02T12:00:00.000Z'));
    expect(queue).toHaveLength(1);
    expect(queue[0]!.attempts).toBe(0);
    const onDisk = loadOutbox(dir);
    expect(onDisk).toHaveLength(1);
    expect(onDisk[0]!.event.generatedAt).toBe('2026-11-02T12:00:00.000Z');
  });

  it('enqueueOutbox dedupes on (profile, generatedAt) and does not rewrite the file', () => {
    enqueueOutbox(io, event('2026-11-02T12:00:00.000Z'));
    let saves = 0;
    const counting: OutboxIO = {
      load: io.load,
      save: (entries) => {
        saves += 1;
        io.save(entries);
      },
      describe: io.describe,
    };
    const queue = enqueueOutbox(counting, event('2026-11-02T12:00:00.000Z'));
    expect(queue).toHaveLength(1);
    expect(saves).toBe(0);
    expect(loadOutbox(dir)).toHaveLength(1);
  });

  it('structurally invalid entries are filtered out, valid ones kept', async () => {
    const valid = {
      queuedAt: '2026-11-01T12:00:00.000Z',
      attempts: 1,
      event: event('2026-11-01T12:00:00.000Z'),
    };
    writeFileSync(
      join(dir, OUTBOX_FILE),
      JSON.stringify([null, {}, { queuedAt: 42 }, { queuedAt: 'x', attempts: 0, event: null }, valid]),
      'utf8',
    );
    const loaded = loadOutbox(dir);
    expect(loaded).toHaveLength(1);
    expect(loaded[0]!.event.generatedAt).toBe('2026-11-01T12:00:00.000Z');
    // And a flush over that file must not crash — the junk entries are simply gone.
    const delivered: string[] = [];
    const res = await flushOutbox(io, null, async (e) => {
      delivered.push(e.generatedAt);
    });
    expect(res.sent).toBe(1);
    expect(delivered).toEqual(['2026-11-01T12:00:00.000Z']);
    expect(loadOutbox(dir)).toHaveLength(0);
  });
});

describe('outboxFileName', () => {
  it('names a per-profile queue and rejects names that would collide after rewriting', async () => {
    const { outboxFileName } = await import('../../src/notify/outbox.js');
    expect(outboxFileName('default')).toBe('notify-outbox.default.json');
    expect(outboxFileName()).toBe('notify-outbox.json');
    expect(() => outboxFileName('a b')).toThrow(/must match/);
    expect(() => outboxFileName('../x')).toThrow(/must match/);
    expect(() => outboxFileName('..')).toThrow(/must match/);
  });
});

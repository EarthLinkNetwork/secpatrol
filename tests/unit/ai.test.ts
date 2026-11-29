// tier: A — ADR-0005 AI reverify. Default OFF/$0. Providers switchable; ai-local (a self-hosted OpenAI-compatible inference server, e.g. Ollama) is local ($0).
// No real network: all chat completions are injected fakes.
import { describe, it, expect } from 'vitest';
import { buildFinding, type Finding } from '../../src/core/finding.js';
import { parse as parseGitleaks } from '../../src/adapters/gitleaks.js';
import { resolveProvider, isLocalBaseUrl } from '../../src/ai/providers.js';
import { createChatClient, type FetchLike } from '../../src/ai/client.js';
import { buildReverifyPrompt, reverifyFinding, type ChatClient } from '../../src/ai/reverify.js';
import type { AiConfig } from '../../src/config/schema.js';
import { loadFixture, DUMMY_SECRETS } from '../helpers/fixtures.js';

function ai(overrides: Partial<AiConfig>): AiConfig {
  return {
    enabled: true,
    provider: 'deepseek',
    model: null,
    api_key_env: null,
    base_url: null,
    local: false,
    reverify: true,
    ...overrides,
  };
}

const finding: Finding = buildFinding({
  scanner: 'semgrep',
  ruleId: 'sql-injection',
  title: 'SQL injection',
  severity: 'high',
  message: 'tainted input reaches query',
  fpPath: 'app.js',
  stableId: 'sql',
  location: { path: 'app.js', line: 42 },
  raw: {},
});

describe('ai providers (ADR-0005)', () => {
  it('resolves deepseek defaults and requires an API key (cloud, costs money)', () => {
    const r = resolveProvider(ai({ provider: 'deepseek', api_key_env: 'DEEPSEEK_API_KEY' }), {
      DEEPSEEK_API_KEY: 'sk-x',
    });
    expect(r.ok).toBe(true);
    expect(r.provider!.model).toBe('deepseek-chat');
    expect(r.provider!.baseUrl).toContain('deepseek.com');
    expect(r.provider!.local).toBe(false);
    expect(r.provider!.apiKey).toBe('sk-x');
  });

  it('cloud provider without the API key env present is an error', () => {
    const r = resolveProvider(ai({ provider: 'openai', api_key_env: 'OPENAI_API_KEY' }), {});
    expect(r.ok).toBe(false);
    expect(r.errors.join(' ')).toContain('OPENAI_API_KEY');
  });

  it('ai-local profile: openai-compatible declared `local: true` on a self-hosted inference server is local and needs no key ($0)', () => {
    const r = resolveProvider(
      ai({ provider: 'openai-compatible', base_url: 'http://inference-host:8000/v1', model: 'qwen2.5-coder', local: true }),
      {},
    );
    expect(r.ok).toBe(true);
    expect(r.provider!.local).toBe(true);
    expect(r.provider!.model).toBe('qwen2.5-coder');
  });

  it('a bare LAN / compose service name is NOT assumed local: it needs a key and stays under the USD budget', () => {
    // tier: A — `http://litellm:4000` may proxy a paid API, so a
    // host name alone must never waive the key or the budget; only `ai.local: true` does.
    const r = resolveProvider(
      ai({ provider: 'openai-compatible', base_url: 'http://litellm:4000/v1', api_key_env: 'PROXY_KEY' }),
      {},
    );
    expect(r.ok).toBe(false);
    expect(r.errors.join(' ')).toContain('PROXY_KEY');
    const withKey = resolveProvider(
      ai({ provider: 'openai-compatible', base_url: 'http://litellm:4000/v1', api_key_env: 'PROXY_KEY' }),
      { PROXY_KEY: 'k' },
    );
    expect(withKey.provider!.local).toBe(false);
  });

  it('openai-compatible without a base_url is an error', () => {
    const r = resolveProvider(ai({ provider: 'openai-compatible' }), {});
    expect(r.ok).toBe(false);
    expect(r.errors.join(' ')).toContain('base_url');
  });

  it('disabled AI config does not resolve a provider', () => {
    const r = resolveProvider(ai({ enabled: false }), {});
    expect(r.ok).toBe(false);
  });

  it('isLocalBaseUrl matches the hostname exactly, not substrings', () => {
    expect(isLocalBaseUrl('http://localhost:8000/v1')).toBe(true);
    expect(isLocalBaseUrl('http://127.0.0.1:8000/v1')).toBe(true);
    expect(isLocalBaseUrl('http://inference-host.local:8000/v1')).toBe(true); // mDNS
    // A bare LAN name is not inferred local (opt in with ai.local: true).
    expect(isLocalBaseUrl('http://inference-host:8000/v1')).toBe(false);
    // A local-looking token in the path or as a subdomain must NOT count as local.
    expect(isLocalBaseUrl('https://evil.com/localhost')).toBe(false);
    expect(isLocalBaseUrl('https://localhost.evil.com/v1')).toBe(false);
    expect(isLocalBaseUrl('https://api.deepseek.com/v1')).toBe(false);
    expect(isLocalBaseUrl('not a url')).toBe(false);
  });
});

describe('ai reverify (ADR-0005 / ADR-0006)', () => {
  it('the reverify prompt never contains raw secret text', () => {
    const leak = parseGitleaks(loadFixture('gitleaks/gitleaks.json'))[0]!;
    const prompt = buildReverifyPrompt(leak);
    for (const secret of DUMMY_SECRETS) expect(prompt).not.toContain(secret);
    expect(prompt).toContain(leak.ruleId);
  });

  it('parses the model verdict and passes through cost (local = $0)', async () => {
    const localClient: ChatClient = {
      complete: async () => ({ text: 'VERDICT: CONFIRMED\nThe sink is reachable.', costUsd: 0 }),
    };
    const res = await reverifyFinding(finding, localClient);
    expect(res.verdict).toBe('confirmed');
    expect(res.costUsd).toBe(0);
    expect(res.fingerprint).toBe(finding.fingerprint);
  });

  it('maps a false-positive verdict and accumulates cloud cost', async () => {
    const cloudClient: ChatClient = {
      complete: async () => ({ text: 'VERDICT: FALSE_POSITIVE because the input is a constant', costUsd: 0.0003 }),
    };
    const res = await reverifyFinding(finding, cloudClient);
    expect(res.verdict).toBe('likely-false-positive');
    expect(res.costUsd).toBeCloseTo(0.0003);
  });
});

describe('ai client deadline', () => {
  const provider = (() => {
    const r = resolveProvider(
      ai({ provider: 'openai-compatible', base_url: 'http://inference-host:8000/v1', model: 'qwen2.5-coder', local: true }),
      {},
    );
    return r.provider!;
  })();

  it('aborts an in-flight request when the deadline elapses', async () => {
    // Provider never responds; it only settles if its AbortSignal fires. Without the deadline
    // this fetch would hang forever — exactly the unbounded in-flight case.
    const hangingFetch: FetchLike = (_url, init) =>
      new Promise((_resolve, reject) => {
        const signal = (init as { signal?: AbortSignal }).signal;
        signal?.addEventListener('abort', () => reject(new Error('aborted by signal')));
      });
    const client = createChatClient(provider, hangingFetch, { deadlineEpochMs: Date.now() + 20 });
    await expect(client.complete('hi')).rejects.toThrow(/time limit reached/);
  });

  it('aborts when the response headers arrive (200 OK) but the body read stalls past the deadline', async () => {
    // fetch() resolves as soon as HEADERS arrive, so a provider can return 200 then stall
    // the body forever. The deadline timer must stay armed across res.json(); here json() only
    // settles if the shared AbortSignal fires, proving the body read is itself bounded, not a hang.
    const stallingBodyFetch: FetchLike = async (_url, init) => {
      const signal = (init as { signal?: AbortSignal }).signal;
      return {
        ok: true,
        status: 200,
        json: () =>
          new Promise((_resolve, reject) => {
            signal?.addEventListener('abort', () => reject(new Error('aborted by signal')));
          }),
      };
    };
    const client = createChatClient(provider, stallingBodyFetch, { deadlineEpochMs: Date.now() + 20 });
    await expect(client.complete('hi')).rejects.toThrow(/time limit reached/);
  });

  it('refuses to start a request once the deadline has already passed', async () => {
    let called = false;
    const fetchImpl: FetchLike = async () => {
      called = true;
      return { ok: true, status: 200, json: async () => ({}) };
    };
    const client = createChatClient(provider, fetchImpl, { deadlineEpochMs: Date.now() - 1 });
    await expect(client.complete('hi')).rejects.toThrow(/time limit reached/);
    expect(called).toBe(false);
  });

  it('completes normally with time to spare', async () => {
    const fetchImpl: FetchLike = async () => ({
      ok: true,
      status: 200,
      json: async () => ({ choices: [{ message: { content: 'ok' } }], usage: { prompt_tokens: 1, completion_tokens: 1 } }),
    });
    const client = createChatClient(provider, fetchImpl, { deadlineEpochMs: Date.now() + 60_000 });
    const out = await client.complete('hi');
    expect(out.text).toBe('ok');
    expect(out.costUsd).toBe(0); // local provider = $0
  });
});

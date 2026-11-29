// OpenAI-compatible chat client (ADR-0005). Every supported provider (deepseek, openai,
// openai-compatible such as a self-hosted server; anthropic and gemini via their compat endpoints) speaks the
// /chat/completions shape. Local providers cost $0; cloud cost is a conservative
// per-token ESTIMATE used only to enforce the budget caps — never for billing.
import type { ChatClient, ChatCompletion } from './reverify.js';
import type { ResolvedProvider } from './providers.js';

interface ChatResponse {
  choices?: { message?: { content?: string } }[];
  usage?: { prompt_tokens?: number; completion_tokens?: number };
}

/** Deliberately conservative (rounded-up) USD per 1K tokens, in/out combined ceiling. */
const EST_USD_PER_1K: Record<string, number> = {
  deepseek: 0.002,
  openai: 0.002,
  anthropic: 0.005,
  gemini: 0.002,
  'openai-compatible': 0.002, // only applies when the endpoint is non-local
};

export type FetchLike = (url: string, init: Record<string, unknown>) => Promise<{
  ok: boolean;
  status: number;
  json(): Promise<unknown>;
}>;

export interface ChatClientOptions {
  /**
   * Absolute wall-clock deadline (epoch ms) for the whole re-verify pass. Without it
   * a hung or slow provider leaves the fetch pending forever and the caller's max_minutes guard
   * — which only runs BETWEEN findings — can never fire. Each request aborts at the deadline so
   * in-flight communication is actually stopped, not just prevented from starting.
   */
  deadlineEpochMs?: number;
}

/** Build a ChatClient for a resolved provider. `fetchImpl` is injectable for tests. */
export function createChatClient(
  provider: ResolvedProvider,
  fetchImpl: FetchLike = globalThis.fetch as unknown as FetchLike,
  opts: ChatClientOptions = {},
): ChatClient {
  const base = provider.baseUrl.replace(/\/+$/, '');
  const url = `${base}/chat/completions`;
  return {
    async complete(prompt: string): Promise<ChatCompletion> {
      const headers: Record<string, string> = { 'content-type': 'application/json' };
      if (provider.apiKey) headers.authorization = `Bearer ${provider.apiKey}`;

      const controller = new AbortController();
      let timer: ReturnType<typeof setTimeout> | undefined;
      if (opts.deadlineEpochMs !== undefined) {
        const remaining = opts.deadlineEpochMs - Date.now();
        if (remaining <= 0) throw new Error('AI time limit reached before request started');
        timer = setTimeout(() => controller.abort(), remaining);
      }
      try {
        const res = await fetchImpl(url, {
          method: 'POST',
          headers,
          signal: controller.signal,
          body: JSON.stringify({
            model: provider.model,
            messages: [{ role: 'user', content: prompt }],
            temperature: 0,
          }),
        });
        if (!res.ok) throw new Error(`AI provider returned HTTP ${res.status}`);
        // fetch() resolves as soon as the response HEADERS arrive, so clearing
        // the deadline timer here would leave res.json() — the BODY read — with no
        // timeout. A provider that sends 200 headers then stalls the body would hang forever and the
        // caller's between-findings max_minutes guard could never fire. Keep the timer armed and
        // the same controller.signal in scope across res.json(); only clear it once the body is
        // fully read (the finally below), so a body stall aborts the stream and surfaces as the
        // time-limit error, not a hang.
        const data = (await res.json()) as ChatResponse;
        const text = data.choices?.[0]?.message?.content ?? '';
        const tokens = (data.usage?.prompt_tokens ?? 0) + (data.usage?.completion_tokens ?? 0);
        const rate = provider.local ? 0 : (EST_USD_PER_1K[provider.provider] ?? 0.005);
        return { text, costUsd: (tokens / 1000) * rate };
      } catch (e) {
        if (controller.signal.aborted) throw new Error('AI request aborted: time limit reached');
        throw e;
      } finally {
        if (timer !== undefined) clearTimeout(timer);
      }
    },
  };
}

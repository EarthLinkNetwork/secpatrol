// AI provider resolution (ADR-0005). AI is OFF by default; when enabled, the provider is
// switchable. api_key_env holds an environment-variable NAME only — never a key value.
// Local providers cost $0 and need no API key: a loopback / `.local` base URL, or an
// openai-compatible endpoint the operator explicitly declares self-hosted with `ai.local: true`
// (the shipped "ai-local" profile does this for a self-hosted OpenAI-compatible inference
// server, e.g. Ollama).
import type { AiConfig } from '../config/schema.js';

export type ProviderName = 'deepseek' | 'openai' | 'anthropic' | 'gemini' | 'openai-compatible';

export interface ResolvedProvider {
  provider: ProviderName;
  model: string;
  baseUrl: string;
  apiKeyEnv: string | null;
  /** Resolved key value if the env var is present; null for keyless local providers. */
  apiKey: string | null;
  /** true => runs on local/self-hosted inference, $0 external cost. */
  local: boolean;
}

export interface ResolveResult {
  ok: boolean;
  provider?: ResolvedProvider;
  errors: string[];
}

interface Defaults {
  model: string;
  baseUrl: string;
}

const CLOUD_DEFAULTS: Record<Exclude<ProviderName, 'openai-compatible'>, Defaults> = {
  deepseek: { model: 'deepseek-chat', baseUrl: 'https://api.deepseek.com/v1' },
  openai: { model: 'gpt-4o-mini', baseUrl: 'https://api.openai.com/v1' },
  anthropic: { model: 'claude-haiku-4-5-20251001', baseUrl: 'https://api.anthropic.com' },
  gemini: { model: 'gemini-1.5-flash', baseUrl: 'https://generativelanguage.googleapis.com/v1beta' },
};

const LOCAL_HOSTNAMES = new Set(['localhost', '127.0.0.1', '::1', '[::1]', '0.0.0.0']);

/**
 * A base URL is "local" when its PARSED hostname is loopback or a `.local` mDNS name. Parsing
 * (not substring matching) means `https://evil.com/localhost` or `https://localhost.evil.com`
 * can never pass as local. Any other host — including a bare LAN
 * name such as `inference-host` or a compose service name that may proxy a paid API — is NOT assumed
 * local; the operator opts in with `ai.local: true` (keyless + exempt from the USD budget).
 */
export function isLocalBaseUrl(url: string): boolean {
  let hostname: string;
  try {
    hostname = new URL(url.includes('://') ? url : `http://${url}`).hostname.toLowerCase();
  } catch {
    return false;
  }
  return LOCAL_HOSTNAMES.has(hostname) || hostname.endsWith('.local');
}

export function resolveProvider(ai: AiConfig, env: Record<string, string | undefined>): ResolveResult {
  const errors: string[] = [];
  if (!ai.enabled) {
    return { ok: false, errors: ['AI is disabled (ai.enabled=false)'] };
  }

  if (ai.provider === 'openai-compatible') {
    if (!ai.base_url) {
      return { ok: false, errors: ['openai-compatible requires ai.base_url'] };
    }
    const local = ai.local || isLocalBaseUrl(ai.base_url);
    const apiKey = ai.api_key_env ? (env[ai.api_key_env] ?? null) : null;
    if (!local && !apiKey) {
      errors.push(
        `openai-compatible against a non-local base_url requires an API key (env ${ai.api_key_env ?? '(unset)'})`,
      );
    }
    if (errors.length > 0) return { ok: false, errors };
    return {
      ok: true,
      errors,
      provider: {
        provider: 'openai-compatible',
        model: ai.model ?? 'local-model',
        baseUrl: ai.base_url,
        apiKeyEnv: ai.api_key_env,
        apiKey,
        local,
      },
    };
  }

  const defaults = CLOUD_DEFAULTS[ai.provider];
  if (!ai.api_key_env) {
    errors.push(`provider ${ai.provider} requires ai.api_key_env (environment-variable name)`);
    return { ok: false, errors };
  }
  const apiKey = env[ai.api_key_env] ?? null;
  if (!apiKey) {
    errors.push(`API key env ${ai.api_key_env} is not set in the environment`);
    return { ok: false, errors };
  }
  return {
    ok: true,
    errors,
    provider: {
      provider: ai.provider,
      model: ai.model ?? defaults.model,
      baseUrl: ai.base_url ?? defaults.baseUrl,
      apiKeyEnv: ai.api_key_env,
      apiKey,
      local: false,
    },
  };
}

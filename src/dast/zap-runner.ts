// OWASP ZAP daemon driver (ADR-0003 §7). Talks to a running ZAP daemon over its REST API
// and returns the JSON report body for src/adapters/zap.ts to parse. `fetchImpl` is injectable
// so the orchestration is unit-testable without a live daemon; actual daemon execution happens
// only in the integration compose run (docker/compose.yaml), never in the unit/E2E test tier.
import { deriveZapContext } from './zap-context.js';

export interface ZapResponse {
  ok: boolean;
  status: number;
  text(): Promise<string>;
}

export type ZapFetch = (url: string) => Promise<ZapResponse>;

export interface ZapRunnerOptions {
  /** ZAP daemon REST base, e.g. http://zap:8090 (no trailing slash required). */
  apiBase: string;
  fetchImpl: ZapFetch;
  contextName?: string;
  /** Poll spacing while waiting for spider/active-scan completion. */
  pollIntervalMs?: number;
  /** Max polls per phase before giving up (guards against a wedged daemon). */
  maxPolls?: number;
  sleep?: (ms: number) => Promise<void>;
}

const defaultSleep = (ms: number): Promise<void> => new Promise((r) => setTimeout(r, ms));

async function apiGet(base: string, path: string, params: Record<string, string>, fetchImpl: ZapFetch): Promise<string> {
  const qs = new URLSearchParams(params).toString();
  const url = `${base.replace(/\/+$/, '')}${path}${qs ? `?${qs}` : ''}`;
  const res = await fetchImpl(url);
  if (!res.ok) throw new Error(`ZAP API ${path} returned HTTP ${res.status}`);
  return res.text();
}

async function apiJson(base: string, path: string, params: Record<string, string>, fetchImpl: ZapFetch): Promise<Record<string, unknown>> {
  const body = await apiGet(base, path, params, fetchImpl);
  try {
    return JSON.parse(body) as Record<string, unknown>;
  } catch {
    throw new Error(`ZAP API ${path} returned non-JSON body`);
  }
}

async function pollUntilComplete(
  base: string,
  path: string,
  scanId: string,
  opts: Required<Pick<ZapRunnerOptions, 'pollIntervalMs' | 'maxPolls'>> & { fetchImpl: ZapFetch; sleep: (ms: number) => Promise<void> },
): Promise<void> {
  for (let i = 0; i < opts.maxPolls; i++) {
    const data = await apiJson(base, path, { scanId }, opts.fetchImpl);
    if (String(data.status ?? '') === '100') return;
    await opts.sleep(opts.pollIntervalMs);
  }
  throw new Error(`ZAP ${path} did not reach 100% after ${opts.maxPolls} polls`);
}

/**
 * Run a full ZAP session (spider + active scan) over the authorized targets and return the
 * daemon's JSON report body. The context include/exclude are machine-generated from the
 * allowlist host:port entries (ADR-0003 §7), so the session cannot reach a non-allowlisted host.
 */
export async function runZapScan(targets: string[], allowlistHosts: string[], options: ZapRunnerOptions): Promise<string> {
  const { apiBase, fetchImpl } = options;
  const pollIntervalMs = options.pollIntervalMs ?? 2000;
  const maxPolls = options.maxPolls ?? 150;
  const sleep = options.sleep ?? defaultSleep;
  const ctx = deriveZapContext(allowlistHosts, options.contextName);

  const created = await apiJson(apiBase, '/JSON/context/action/newContext/', { contextName: ctx.contextName }, fetchImpl);
  const contextId = String(created.contextId ?? '');

  for (const regex of ctx.include) {
    await apiJson(apiBase, '/JSON/context/action/includeInContext/', { contextName: ctx.contextName, regex }, fetchImpl);
  }
  for (const regex of ctx.exclude) {
    await apiJson(apiBase, '/JSON/context/action/excludeFromContext/', { contextName: ctx.contextName, regex }, fetchImpl);
  }

  for (const target of targets) {
    const spider = await apiJson(apiBase, '/JSON/spider/action/scan/', { url: target, contextName: ctx.contextName }, fetchImpl);
    await pollUntilComplete(apiBase, '/JSON/spider/view/status/', String(spider.scan ?? '0'), { pollIntervalMs, maxPolls, fetchImpl, sleep });

    const ascan = await apiJson(apiBase, '/JSON/ascan/action/scan/', { url: target, contextId }, fetchImpl);
    await pollUntilComplete(apiBase, '/JSON/ascan/view/status/', String(ascan.scan ?? '0'), { pollIntervalMs, maxPolls, fetchImpl, sleep });
  }

  // One report covers every site scanned in the session; its body is the raw parseZap consumes.
  return apiGet(apiBase, '/OTHER/core/other/jsonreport/', {}, fetchImpl);
}

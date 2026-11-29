// tier: A — ADR-0003 §7 (ZAP): the ZAP daemon driver is wired into execution and its
// context include/exclude are machine-generated from the allowlist so a session can only reach
// allowlisted hosts. No live daemon: the REST calls are served by an injected fake fetch.
import { describe, it, expect } from 'vitest';
import { deriveZapContext } from '../../src/dast/zap-context.js';
import { runZapScan, type ZapFetch, type ZapResponse } from '../../src/dast/zap-runner.js';
import { parse as parseZap } from '../../src/adapters/zap.js';

describe('deriveZapContext (ADR-0003 §7)', () => {
  it('includes each allowlisted host and excludes everything else (fail-closed)', () => {
    const ctx = deriveZapContext(['vuln-app:3000']);
    expect(ctx.contextName).toBe('secscan');
    expect(ctx.include).toEqual(['^https?://vuln-app:3000(/.*)?$']);
    const inc = new RegExp(ctx.include[0]!);
    expect(inc.test('http://vuln-app:3000/')).toBe(true);
    expect(inc.test('http://vuln-app:3000/login?x=1')).toBe(true);
    // A different host must NOT match the include...
    expect(inc.test('http://evil.example/')).toBe(false);
    // ...and must be caught by the exclude catch-all, while the allowed host is not.
    const exc = new RegExp(ctx.exclude[0]!);
    expect(exc.test('http://evil.example/')).toBe(true);
    expect(exc.test('http://vuln-app:3000/login')).toBe(false);
  });

  it('with an empty allowlist excludes every URL', () => {
    const ctx = deriveZapContext([]);
    expect(ctx.include).toEqual([]);
    expect(new RegExp(ctx.exclude[0]!).test('http://localhost:3000/')).toBe(true);
  });
});

/** A fake ZAP daemon: records every path hit and answers the REST contract deterministically. */
function fakeZap(reportBody: string): { fetchImpl: ZapFetch; calls: string[] } {
  const calls: string[] = [];
  const fetchImpl: ZapFetch = (url) => {
    const path = new URL(url).pathname;
    calls.push(path);
    const body = ((): string => {
      if (path === '/JSON/context/action/newContext/') return JSON.stringify({ contextId: '2' });
      if (path.startsWith('/JSON/context/action/')) return JSON.stringify({ Result: 'OK' });
      if (path === '/JSON/spider/action/scan/') return JSON.stringify({ scan: '0' });
      if (path === '/JSON/ascan/action/scan/') return JSON.stringify({ scan: '0' });
      if (path === '/JSON/spider/view/status/' || path === '/JSON/ascan/view/status/') return JSON.stringify({ status: '100' });
      if (path === '/OTHER/core/other/jsonreport/') return reportBody;
      throw new Error(`unexpected ZAP path ${path}`);
    })();
    const res: ZapResponse = { ok: true, status: 200, text: async () => body };
    return Promise.resolve(res);
  };
  return { fetchImpl, calls };
}

const REPORT = JSON.stringify({
  site: [
    {
      '@name': 'http://vuln-app:3000',
      alerts: [
        { name: 'X-Frame-Options Header Not Set', riskcode: '2', desc: 'missing header', instances: [{ uri: 'http://vuln-app:3000/' }] },
      ],
    },
  ],
});

describe('runZapScan orchestration', () => {
  it('drives newContext→include→exclude→spider→ascan→report and returns the parseable report body', async () => {
    const { fetchImpl, calls } = fakeZap(REPORT);
    const raw = await runZapScan(['http://vuln-app:3000'], ['vuln-app:3000'], {
      apiBase: 'http://zap:8090',
      fetchImpl,
      pollIntervalMs: 0,
      sleep: async () => {},
    });

    // The full daemon workflow was exercised, in order.
    expect(calls).toEqual([
      '/JSON/context/action/newContext/',
      '/JSON/context/action/includeInContext/',
      '/JSON/context/action/excludeFromContext/',
      '/JSON/spider/action/scan/',
      '/JSON/spider/view/status/',
      '/JSON/ascan/action/scan/',
      '/JSON/ascan/view/status/',
      '/OTHER/core/other/jsonreport/',
    ]);

    // The returned body is exactly what the ZAP adapter consumes.
    const findings = parseZap(raw);
    expect(findings).toHaveLength(1);
    expect(findings[0]!.severity).toBe('medium');
    expect(findings[0]!.externallyReachable).toBe(true);
  });

  it('polls spider/ascan status until it reaches 100%', async () => {
    let spiderPolls = 0;
    const fetchImpl: ZapFetch = (url) => {
      const path = new URL(url).pathname;
      const body = ((): string => {
        if (path === '/JSON/context/action/newContext/') return JSON.stringify({ contextId: '2' });
        if (path.startsWith('/JSON/context/action/')) return JSON.stringify({ Result: 'OK' });
        if (path === '/JSON/spider/action/scan/') return JSON.stringify({ scan: '0' });
        if (path === '/JSON/ascan/action/scan/') return JSON.stringify({ scan: '0' });
        if (path === '/JSON/spider/view/status/') return JSON.stringify({ status: ++spiderPolls >= 3 ? '100' : '45' });
        if (path === '/JSON/ascan/view/status/') return JSON.stringify({ status: '100' });
        if (path === '/OTHER/core/other/jsonreport/') return REPORT;
        throw new Error(`unexpected ZAP path ${path}`);
      })();
      return Promise.resolve({ ok: true, status: 200, text: async () => body });
    };
    const raw = await runZapScan(['http://vuln-app:3000'], ['vuln-app:3000'], {
      apiBase: 'http://zap:8090',
      fetchImpl,
      pollIntervalMs: 0,
      sleep: async () => {},
    });
    expect(spiderPolls).toBe(3);
    expect(parseZap(raw)).toHaveLength(1);
  });

  it('gives up with an error if a scan never completes', async () => {
    const stuck: ZapFetch = (url) => {
      const path = new URL(url).pathname;
      const body = ((): string => {
        if (path === '/JSON/context/action/newContext/') return JSON.stringify({ contextId: '2' });
        if (path.startsWith('/JSON/context/action/')) return JSON.stringify({ Result: 'OK' });
        if (path === '/JSON/spider/action/scan/') return JSON.stringify({ scan: '0' });
        if (path === '/JSON/spider/view/status/') return JSON.stringify({ status: '10' });
        throw new Error(`unexpected ZAP path ${path}`);
      })();
      return Promise.resolve({ ok: true, status: 200, text: async () => body });
    };
    await expect(
      runZapScan(['http://vuln-app:3000'], ['vuln-app:3000'], {
        apiBase: 'http://zap:8090',
        fetchImpl: stuck,
        pollIntervalMs: 0,
        maxPolls: 3,
        sleep: async () => {},
      }),
    ).rejects.toThrow(/did not reach 100%/);
  });
});

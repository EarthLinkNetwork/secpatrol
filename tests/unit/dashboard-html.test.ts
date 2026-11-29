// tier: A — ADR-0008 §2/§3: the dashboard HTML loads nothing from outside, its CSP hash matches
// the one script, and hostile values (</script>, javascript:, U+2028) in profile names, rule ids,
// paths, titles and acceptance reasons can neither close the data block nor become a link.
import { describe, expect, it } from 'vitest';
import { createHash } from 'node:crypto';
import { buildDashboardData } from '../../src/dashboard/data.js';
import { embedJson, renderDashboardHtml } from '../../src/dashboard/render.js';
import { CLIENT_JS } from '../../src/dashboard/client.js';
import type { LoadedProfile } from '../../src/dashboard/load.js';
import type { ReportInput } from '../../src/report/model.js';

const NOW = new Date('2026-11-11T09:00:00.000Z');
const EVIL = '</script><script>alert(1)</script><!--';
const JS_URL = 'javascript:alert(document.domain)';

function hostileStore(): LoadedProfile[] {
  const report: ReportInput = {
    profile: EVIL,
    generatedAt: '2026-11-11T08:00:00.000Z',
    findings: [
      {
        fingerprint: 'abc123',
        scanner: 'semgrep',
        ruleId: `rule${EVIL}`,
        title: `title ${EVIL} \u2028 \u2029 & < >`,
        severity: 'high',
        priority: 70,
        location: { url: JS_URL },
        kev: false,
        message: `msg ${EVIL}`,
        raw: {},
        diffState: 'ignored',
        acceptedBy: [0],
        remediation: { task: JS_URL, since: '2026-11-10T00:00:00.000Z', stalled: false },
      },
      {
        fingerprint: 'def456',
        scanner: 'semgrep',
        ruleId: 'rule.b',
        title: 'plain',
        severity: 'low',
        priority: 10,
        location: { path: `src/${EVIL}.ts`, line: 1 },
        kev: false,
        message: '',
        raw: {},
        diffState: 'new',
      },
    ],
    resolved: [],
    counts: { new: 1, continuing: 0, ignored: 1, resolved: 0 },
    scannersRun: ['semgrep'],
    scannersSkipped: [],
    scannersFailed: [],
    uninspectedScopes: [],
    excludedByDesign: [],
    acceptance: { rules: [{ index: 0, kind: 'path', ruleId: 'r', target: `p${EVIL}`, reason: `because ${EVIL} ${JS_URL}`, expires: null, active: true, hits: 1 }] },
  };
  return [{ name: EVIL, report, index: null, problems: [] }];
}

/** The HTML without the embedded data block (what the browser parses as markup / code). */
function withoutData(html: string): string {
  return html.replace(/<script type="application\/json" id="data">[\s\S]*?<\/script>/, '');
}

describe('dashboard HTML (ADR-0008 §2, §3)', () => {
  const data = buildDashboardData(hostileStore(), { now: NOW });
  const html = renderDashboardHtml(data);

  it('has exactly one data block and one script, and no value closes either', () => {
    expect(html.match(/<script/g)).toHaveLength(2);
    expect(html.match(/<\/script>/g)).toHaveLength(2);
    expect(html).not.toContain('<script>alert');
    expect(html).not.toContain('\u2028');
    expect(html).not.toContain('\u2029');
    const block = /<script type="application\/json" id="data">([\s\S]*?)<\/script>/.exec(html)![1]!;
    expect(block).not.toMatch(/[<>&]/);
    expect(JSON.parse(block)).toEqual(JSON.parse(JSON.stringify(data)));
  });

  it('embedJson escapes <, >, &, U+2028 and U+2029 as JSON unicode escapes', () => {
    const s = embedJson({ a: '</script>&\u2028\u2029' });
    expect(s).toBe('{"a":"\\u003c/script\\u003e\\u0026\\u2028\\u2029"}');
    expect(JSON.parse(s)).toEqual({ a: '</script>&\u2028\u2029' });
  });

  it('loads nothing from outside and has no network API in the page', () => {
    const page = withoutData(html);
    for (const bad of ['src=', '@import', 'url(', '<link', '<img', '<iframe', '<object', '<embed', '<base', '<form']) {
      expect(page, bad).not.toContain(bad);
    }
    expect(page).not.toMatch(/href=/i);
    for (const api of ['fetch(', 'XMLHttpRequest', 'WebSocket', 'EventSource', 'sendBeacon', 'import(', 'innerHTML', 'outerHTML', 'insertAdjacentHTML', 'document.write', 'eval(', 'new Function']) {
      expect(page, api).not.toContain(api);
    }
    expect(page).not.toMatch(/https?:\/\/(?!www\.w3\.org\/2000\/svg)/);
  });

  it('pins the script with a CSP sha256 hash and blocks every other source', () => {
    const csp = /<meta http-equiv="Content-Security-Policy" content="([^"]+)">/.exec(html)![1]!;
    const hash = createHash('sha256').update(CLIENT_JS, 'utf8').digest('base64');
    expect(csp).toContain(`script-src 'sha256-${hash}'`);
    expect(csp).toContain("default-src 'none'");
    expect(csp).toContain("base-uri 'none'");
    expect(csp).toContain("form-action 'none'");
    expect(html).toContain(`<script>${CLIENT_JS}</script>`);
    expect(html).toContain('<meta name="robots" content="noindex,nofollow">');
    expect(html).toContain('<meta name="referrer" content="no-referrer">');
    expect(html).toContain('<meta http-equiv="x-dns-prefetch-control" content="off">');
  });

  it('always shows the "do not put this in a public place" warning', () => {
    expect(withoutData(html)).toContain('公開の場所（public の repo・公開の Pages・誰でも見られる bucket）に置かないでください');
  });

  it('the page script links only https:// values and never parses data as HTML', () => {
    expect(CLIENT_JS).toContain("/^https:\\/\\/[^\\s]+$/.test(u)");
    expect(CLIENT_JS.match(/setAttribute\('href'/g)).toHaveLength(1);
    expect(CLIENT_JS).not.toContain('${');
    expect(CLIENT_JS).not.toContain('</script');
  });
});

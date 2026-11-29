// tier: A — SDD §7 reports: markdown/html/sarif render; ADR-0006 no plaintext secrets.
import { describe, it, expect } from 'vitest';
import { buildFinding, type Finding } from '../../src/core/finding.js';
import { parse as parseGitleaks } from '../../src/adapters/gitleaks.js';
import { renderMarkdown } from '../../src/report/markdown.js';
import { renderHtml } from '../../src/report/html.js';
import { renderSarif } from '../../src/report/sarif.js';
import type { ReportInput } from '../../src/report/model.js';
import { loadFixture, DUMMY_SECRETS } from '../helpers/fixtures.js';

function annotate(f: Finding, s: Finding['diffState']): Finding {
  return { ...f, diffState: s };
}

function sampleInput(findings: Finding[]): ReportInput {
  return {
    profile: 'default',
    generatedAt: '2026-11-02T12:00:00.000Z',
    findings,
    resolved: [
      { fingerprint: 'deadbeef', severity: 'high', firstSeen: '2026-10-01T00:00:00Z', lastSeen: '2026-10-15T00:00:00Z' },
    ],
    counts: { new: 1, continuing: 0, ignored: 1, resolved: 1 },
    scannersRun: ['semgrep', 'gitleaks'],
    scannersSkipped: [{ scanner: 'zap', reason: 'no URL targets configured' }],
    scannersFailed: [{ scanner: 'trivy_fs', reason: 'binary not found on PATH (exit 2)' }],
    uninspectedScopes: [],
    excludedByDesign: [],
  };
}

const dast = annotate(
  buildFinding({
    scanner: 'nuclei',
    ruleId: 'exposed-env',
    title: 'Exposed .env',
    severity: 'high',
    message: 'env exposed',
    fpPath: 'http://127.0.0.1:8777/.env',
    stableId: 'exposed-env',
    location: { url: 'http://127.0.0.1:8777/.env' },
    externallyReachable: true,
    raw: {},
  }),
  'new',
);
const muted = annotate(
  buildFinding({
    scanner: 'semgrep',
    ruleId: 'muted-rule',
    title: 'Muted',
    severity: 'low',
    message: 'muted',
    fpPath: 'x.js',
    stableId: 's',
    location: { path: 'x.js' },
    raw: {},
  }),
  'ignored',
);

describe('reports (SDD §7)', () => {
  it('markdown includes summary, standing notes, skipped scanners, and hides ignored', () => {
    const md = renderMarkdown(sampleInput([dast, muted]));
    expect(md).toContain('# secscan report');
    expect(md).toContain('0 件は安全の証明ではない');
    expect(md).toContain('zap');
    expect(md).toContain('exposed-env');
    expect(md).not.toContain('muted-rule'); // ignored findings are not listed
    expect(md).toContain('Resolved since last scan');
  });

  it('html is a single self-contained document with no external resource references', () => {
    const html = renderHtml(sampleInput([dast]));
    expect(html.startsWith('<!doctype html>')).toBe(true);
    expect(html).toContain('<style>');
    // No CDN / external fetches.
    expect(html).not.toMatch(/https?:\/\/[^"']*\.(css|js)/);
    expect(html).not.toContain('<script');
    expect(html).toContain('exposed-env');
  });

  it('sarif is valid 2.1.0 with partialFingerprints', () => {
    const sarif = JSON.parse(renderSarif(sampleInput([dast])));
    expect(sarif.version).toBe('2.1.0');
    expect(sarif.runs[0].tool.driver.name).toBe('secscan');
    const result = sarif.runs[0].results[0];
    expect(result.partialFingerprints['secscanFingerprint/v1']).toBe(dast.fingerprint);
    expect(result.level).toBe('error'); // high -> error
  });

  it('failed scanners are rendered as failed in every format, not silently dropped', () => {
    const input = sampleInput([dast]);
    // A failed scanner did not inspect its area; omitting it would read as a clean result.
    const md = renderMarkdown(input);
    expect(md).toContain('Failed');
    expect(md).toContain('trivy_fs');
    expect(md).toContain('binary not found on PATH (exit 2)');

    const html = renderHtml(input);
    expect(html).toContain('Failed');
    expect(html).toContain('trivy_fs');
    expect(html).toContain('binary not found on PATH (exit 2)');

    const sarif = JSON.parse(renderSarif(input));
    expect(sarif.runs[0].properties.scannersFailed).toEqual([
      { scanner: 'trivy_fs', reason: 'binary not found on PATH (exit 2)' },
    ]);
  });

  it('ADR-0006: real gitleaks findings never leak plaintext secrets into any report', () => {
    const leaks = parseGitleaks(loadFixture('gitleaks/gitleaks.json')).map((f) => annotate(f, 'new'));
    const input = sampleInput(leaks);
    const md = renderMarkdown(input);
    const html = renderHtml(input);
    const sarif = renderSarif(input);
    for (const secret of DUMMY_SECRETS) {
      expect(md).not.toContain(secret);
      expect(html).not.toContain(secret);
      expect(sarif).not.toContain(secret);
    }
  });
});

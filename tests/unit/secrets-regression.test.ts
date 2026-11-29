// tier: A — ADR-0006 / SDD §7 regression: secret material found by scanners must
// never reach ANY artifact. Runs the real pipeline over real gitleaks + checkov fixture output
// and asserts the plaintext secrets are absent from every report format and from the state file.
import { describe, it, expect } from 'vitest';
import { parseConfig, type Profile } from '../../src/config/schema.js';
import { emptyState } from '../../src/core/state.js';
import { runScan, type ScanExecutor } from '../../src/core/pipeline.js';
import { renderMarkdown } from '../../src/report/markdown.js';
import { renderHtml } from '../../src/report/html.js';
import { renderSarif } from '../../src/report/sarif.js';
import { loadFixture, DUMMY_SECRETS } from '../helpers/fixtures.js';

const NOW = new Date('2026-11-02T12:00:00.000Z');

// Every secret planted in the fixtures (tests/fixtures/README.md). The checkov fixture
// carries its secret inside code_block, the semgrep fixture inside extra.lines,
// and the trivy-config fixture inside CauseMetadata.Code.Lines[].Content; every one of these
// source-bearing adapters must drop the secret-carrying field at ingest.
const SEMGREP_SECRET = 'SemgrepLeak_s3cr3t_9f8e7d6c5b4a';
const PLANTED_SECRETS = [...DUMMY_SECRETS, 'SuperSecret123!', SEMGREP_SECRET];

function profile(): Profile {
  const r = parseConfig(`version: 1
profiles:
  default:
    scanners:
      semgrep: { enabled: true }
      gitleaks: { enabled: true }
      trivy_fs: { enabled: false }
      npm_audit: { enabled: false }
      zizmor: { enabled: false }
      checkov: { enabled: true }
      trivy_config: { enabled: true }
      terraformer: { enabled: false }
      prowler: { enabled: false }
      zap: { enabled: false }
      nuclei: { enabled: false }
      strix: { enabled: false }
      hexstrike: { enabled: false }
`);
  if (!r.ok) throw new Error('bad test config: ' + r.errors.join('; '));
  return r.config!.profiles.default!;
}

const executor: ScanExecutor = {
  async run(scanner) {
    if (scanner === 'semgrep') return { scanner, ok: true, raw: loadFixture('semgrep/semgrep-secret.json') };
    if (scanner === 'gitleaks') return { scanner, ok: true, raw: loadFixture('gitleaks/gitleaks.json') };
    if (scanner === 'checkov') return { scanner, ok: true, raw: loadFixture('checkov/checkov.json') };
    if (scanner === 'trivy_config') return { scanner, ok: true, raw: loadFixture('trivy/trivy-config.json') };
    return { scanner, ok: false, skippedReason: 'not under test' };
  },
};

describe('secret redaction end-to-end (ADR-0006)', () => {
  it('fixtures actually contain the planted secrets (guard against a silently rotated fixture)', () => {
    expect(loadFixture('checkov/checkov.json')).toContain('SuperSecret123!');
    // The trivy-config fixture carries the same secret inside CauseMetadata.Code.Lines.Content.
    expect(loadFixture('trivy/trivy-config.json')).toContain('SuperSecret123!');
    // The semgrep fixture plants the secret in extra.lines (raw matched source).
    expect(loadFixture('semgrep/semgrep-secret.json')).toContain(SEMGREP_SECRET);
    const gitleaks = loadFixture('gitleaks/gitleaks.json');
    for (const s of DUMMY_SECRETS) expect(gitleaks).toContain(s);
  });

  it('no planted secret appears in report.json, markdown, html, sarif, or the state file', async () => {
    const res = await runScan({
      profile: profile(),
      profileName: 'default',
      prev: emptyState('default'),
      ignores: () => false,
      now: NOW,
      executor,
    });
    expect(res.scannersRun).toEqual(expect.arrayContaining(['semgrep', 'gitleaks', 'checkov', 'trivy_config']));
    expect(res.reportInput.findings.length).toBeGreaterThan(0);

    const artifacts: Record<string, string> = {
      'report.json': JSON.stringify(res.reportInput),
      'report.md': renderMarkdown(res.reportInput),
      'report.html': renderHtml(res.reportInput),
      'report.sarif': renderSarif(res.reportInput),
      'latest.json (state)': JSON.stringify(res.nextState),
    };
    for (const [name, text] of Object.entries(artifacts)) {
      for (const secret of PLANTED_SECRETS) {
        expect(text, `${name} must not contain ${secret.slice(0, 4)}…`).not.toContain(secret);
      }
    }
  });
});

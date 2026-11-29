// tier: A — SDD §8 notify. github_issue default ON; body = structured fields only (ADR-0006).
import { describe, it, expect } from 'vitest';
import { buildFinding, type Finding } from '../../src/core/finding.js';
import { parse as parseGitleaks } from '../../src/adapters/gitleaks.js';
import { buildIssueTitle, buildIssueBody, ISSUE_MAX_CHARS, ISSUE_MAX_ROWS } from '../../src/notify/github.js';
import { buildSlackPayload } from '../../src/notify/slack.js';
import { planNotifications, resolveGithubIssueRepo, type NotifyEvent } from '../../src/notify/dispatch.js';
import { parseConfig } from '../../src/config/schema.js';
import { loadFixture, DUMMY_SECRETS } from '../helpers/fixtures.js';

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

function annotate(f: Finding, s: Finding['diffState']): Finding {
  return { ...f, diffState: s };
}

const newFinding = annotate(
  buildFinding({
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
  'new',
);

function event(findings: Finding[]): NotifyEvent {
  return {
    profile: 'default',
    generatedAt: '2026-11-02T12:00:00.000Z',
    counts: { new: findings.length, continuing: 0, ignored: 0, resolved: 0 },
    newFindings: findings,
  };
}

describe('notify (SDD §8)', () => {
  it('github issue body carries fingerprint/ruleId/location but never match text', () => {
    const title = buildIssueTitle(event([newFinding]));
    const body = buildIssueBody(event([newFinding]));
    expect(title).toContain('1');
    expect(title).toContain('default');
    expect(body).toContain('sql-injection');
    expect(body).toContain(newFinding.fingerprint);
    expect(body).toContain('app.js:42');
    // No raw match text / message payload.
    expect(body).not.toContain('tainted input reaches query');
  });

  it('caps a huge first-scan issue under the GitHub body limit and names the rest by count', () => {
    // e.g. every Prowler FAIL is "new" on an empty baseline; long ARNs as locations.
    const many = Array.from({ length: 1500 }, (_, i) =>
      annotate(
        buildFinding({
          scanner: 'prowler',
          ruleId: `prowler_check_with_a_rather_long_identifier_${i}`,
          title: 't',
          severity: 'medium',
          message: 'm',
          fpPath: `arn:aws:iam::123456789012:role/some-really-long-role-name-number-${i}`,
          stableId: `s${i}`,
          location: { path: `arn:aws:iam::123456789012:role/some-really-long-role-name-number-${i}` },
          raw: {},
        }),
        'new',
      ),
    );
    const body = buildIssueBody(event(many));
    expect(body.length).toBeLessThanOrEqual(ISSUE_MAX_CHARS);
    expect(body.length).toBeLessThan(65_536);
    const rows = body.split('\n').filter((l) => l.startsWith('| ') && l.includes('prowler_check'));
    expect(rows.length).toBeLessThanOrEqual(ISSUE_MAX_ROWS);
    expect(body).toContain(`**${1500 - rows.length}** more new finding(s)`);
  });

  it('stays within the character cap when long rows hit it before the row cap', () => {
    // ~400-char rows: the character cap (not the 200-row cap) is what stops the table.
    const long = 'x'.repeat(300);
    const many = Array.from({ length: 400 }, (_, i) =>
      annotate(
        buildFinding({
          scanner: 'prowler',
          ruleId: `check_${i}`,
          title: 't',
          severity: 'medium',
          message: 'm',
          fpPath: `${long}-${i}`,
          stableId: `s${i}`,
          location: { path: `${long}-${i}` },
          raw: {},
        }),
        'new',
      ),
    );
    for (const n of [150, 151, 152, 153, 154, 155, 160, 400]) {
      const body = buildIssueBody(event(many.slice(0, n)));
      expect(body.length).toBeLessThanOrEqual(ISSUE_MAX_CHARS);
    }
    const body = buildIssueBody(event(many));
    const rows = body.split('\n').filter((l) => l.startsWith('| ') && l.includes('check_'));
    expect(rows.length).toBeLessThan(ISSUE_MAX_ROWS);
    expect(body).toContain(`**${400 - rows.length}** more new finding(s)`);
  });

  it('lists every finding when it fits (no "more" line)', () => {
    const body = buildIssueBody(event([newFinding]));
    expect(body).not.toContain('more new finding(s)');
  });

  it('ADR-0006: gitleaks findings never leak secrets into github/slack payloads', () => {
    const leaks = parseGitleaks(loadFixture('gitleaks/gitleaks.json')).map((f) => annotate(f, 'new'));
    const body = buildIssueBody(event(leaks));
    const slack = JSON.stringify(buildSlackPayload(event(leaks)));
    for (const secret of DUMMY_SECRETS) {
      expect(body).not.toContain(secret);
      expect(slack).not.toContain(secret);
    }
  });

  it('default config: only github_issue fires, and only when a token is present', () => {
    const r = parseConfig(MINIMAL);
    expect(r.ok).toBe(true);
    const notify = r.config!.profiles.default!.notify;

    const withToken = planNotifications(notify, event([newFinding]), { SECPATROL_ISSUE_TOKEN: 'ghp_x', GITHUB_REPOSITORY: 'o/r' });
    const gh = withToken.find((p) => p.channel === 'github_issue')!;
    expect(gh.status).toBe('send');
    // slack / email / defectdojo are disabled by default.
    for (const ch of ['slack', 'email', 'defectdojo'] as const) {
      expect(withToken.find((p) => p.channel === ch)!.status).toBe('skip-disabled');
    }

    const noToken = planNotifications(notify, event([newFinding]), {});
    expect(noToken.find((p) => p.channel === 'github_issue')!.status).toBe('skip-no-token');
  });

  it('enabled+configured slack/email/defectdojo report skip-unconfigured, never a false send', () => {
    // These channels have no wired sender in this build. A plan item of 'send' would make the CLI
    // print "notify <ch>: send" while nothing is delivered — a false success.
    const CONFIGURED = `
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
    notify:
      slack: { enabled: true, webhook_env: SLACK_WEBHOOK }
      email: { enabled: true }
      defectdojo: { enabled: true, url: "https://dd.example", token_env: DD_TOKEN }
`;
    const r = parseConfig(CONFIGURED);
    expect(r.ok).toBe(true);
    const notify = r.config!.profiles.default!.notify;
    // Every delivery prerequisite satisfied: webhook/url/token all present.
    const plan = planNotifications(notify, event([newFinding]), {
      SECPATROL_ISSUE_TOKEN: 'ghp_x',
      GITHUB_REPOSITORY: 'o/r',
      SLACK_WEBHOOK: 'https://hooks.example/x',
      DD_TOKEN: 'dd-secret',
    });
    for (const ch of ['slack', 'email', 'defectdojo'] as const) {
      const item = plan.find((p) => p.channel === ch)!;
      expect(item.status, `${ch} must not claim a delivery it cannot perform`).toBe('skip-unconfigured');
      expect(item.status).not.toBe('send');
    }
    // github_issue remains the one channel with a real sender.
    expect(plan.find((p) => p.channel === 'github_issue')!.status).toBe('send');
  });

  it('SECSCAN_NOTIFY_REPO overrides config.repo so CI can notify the executing repo without a PAT', () => {
    // A scheduled workflow running with github.token can only open issues in the repo the
    // workflow executes in — never in a different repo named as the config default.
    // The workflow therefore remaps the target via env, mirroring SECSCAN_STATE_DIR/SECSCAN_OUT_DIR.
    const cfg = parseConfig(MINIMAL).config!.profiles.default!.notify;
    expect(resolveGithubIssueRepo(cfg.github_issue, { SECSCAN_NOTIFY_REPO: 'acme/secpatrol', GITHUB_REPOSITORY: 'acme/secpatrol' })).toBe('acme/secpatrol');
    // Precedence: env override > config.repo > GITHUB_REPOSITORY.
    const withRepo = { ...cfg.github_issue, repo: 'example-org/secscan-reports' };
    expect(resolveGithubIssueRepo(withRepo, { SECSCAN_NOTIFY_REPO: 'acme/secpatrol' })).toBe('acme/secpatrol');
    expect(resolveGithubIssueRepo(withRepo, {})).toBe('example-org/secscan-reports');
    expect(resolveGithubIssueRepo(cfg.github_issue, { GITHUB_REPOSITORY: 'o/r' })).toBe('o/r');
    expect(resolveGithubIssueRepo(cfg.github_issue, {})).toBeNull();

    // planNotifications uses the same resolution: the override makes an otherwise
    // repo-less (or wrongly-targeted) run sendable, and the plan detail names the target.
    const plan = planNotifications(
      { ...cfg, github_issue: withRepo },
      event([newFinding]),
      { SECPATROL_ISSUE_TOKEN: 'ghp_x', SECSCAN_NOTIFY_REPO: 'acme/secpatrol' },
    );
    const gh = plan.find((p) => p.channel === 'github_issue')!;
    expect(gh.status).toBe('send');
    expect(gh.detail).toContain('acme/secpatrol');
  });

  it('nothing is dispatched when there are no new findings', () => {
    const r = parseConfig(MINIMAL);
    const plan = planNotifications(r.config!.profiles.default!.notify, event([]), { SECPATROL_ISSUE_TOKEN: 'ghp_x' });
    // Nothing is sent, and the enabled github_issue channel skips specifically because it is empty.
    expect(plan.some((p) => p.status === 'send')).toBe(false);
    expect(plan.find((p) => p.channel === 'github_issue')!.status).toBe('skip-empty');
  });
});

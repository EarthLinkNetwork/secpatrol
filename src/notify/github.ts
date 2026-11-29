// GitHub issue notifier (SDD §8). Default channel. Issue body carries only structured
// fields (fingerprint / ruleId / severity / priority / location) — never match text (ADR-0006).
import { priorityBand } from '../core/priority.js';
import { type NotifyEvent, locationOf } from './model.js';

export function buildIssueTitle(e: NotifyEvent): string {
  return `secscan: ${e.counts.new} new finding(s) — profile ${e.profile} (${e.generatedAt})`;
}

/**
 * GitHub rejects an issue body over 65,536 characters (422). A first scan of a large target (e.g.
 * every Prowler FAIL on a fresh baseline) can exceed it, and an undeliverable event would then be
 * retried forever and keep every run red. Cap the rows and the total length; the rest are named
 * by count with a pointer to the stored report (full details never go in the issue anyway).
 */
export const ISSUE_MAX_ROWS = 200;
export const ISSUE_MAX_CHARS = 60_000;

export function buildIssueBody(e: NotifyEvent): string {
  const head = [
    `secscan detected **${e.counts.new}** new finding(s) in profile \`${e.profile}\`.`,
    '',
    `Scan: ${e.generatedAt}`,
    '',
    '| Band | Prio | Severity | Scanner | Rule | Location | Fingerprint |',
    '|---|---|---|---|---|---|---|',
  ];
  const footer =
    '_Match text and secret values are intentionally omitted (ADR-0006). Investigate locally by fingerprint._';
  const rows = e.newFindings.map(
    (f) =>
      `| ${priorityBand(f.priority)} | ${f.priority} | ${f.severity} | ${f.scanner} | \`${f.ruleId}\` | \`${locationOf(f)}\` | \`${f.fingerprint}\` |`,
  );
  // Assemble with exactly the strings that will be joined, so the length check is exact.
  const assemble = (shown: number): string => {
    const lines = [...head, ...rows.slice(0, shown)];
    const rest = rows.length - shown;
    if (rest > 0) {
      lines.push('');
      lines.push(
        `…and **${rest}** more new finding(s) not listed here (issue size limit). See the stored report (\`<path_prefix>/<profile>/reports/report.md\` in the store; the git history of that file keeps this run's full list).`,
      );
    }
    lines.push('');
    lines.push(footer);
    return lines.join('\n');
  };
  let shown = Math.min(rows.length, ISSUE_MAX_ROWS);
  let body = assemble(shown);
  // Drop table rows until the whole body (head + rows + "N more" + footer) fits.
  while (body.length > ISSUE_MAX_CHARS && shown > 0) {
    shown -= 1;
    body = assemble(shown);
  }
  return body;
}

/** Minimal dependency surface so delivery is injectable and unit-testable. */
export interface FetchLike {
  (url: string, init: { method: string; headers: Record<string, string>; body: string }): Promise<{
    ok: boolean;
    status: number;
    text(): Promise<string>;
  }>;
}

export interface GithubIssueParams {
  repo: string;
  token: string;
  event: NotifyEvent;
}

// The product POSTs a GitHub issue itself. This is the product's
// intended notification feature, not an undocumented side channel:
//   - Filing a GitHub issue in a config-chosen reports repo is the default notification
//     channel.
//   - Delegation is already enforced structurally: planNotifications() (dispatch.ts) is the pure
//     router that decides whether this channel fires, and this sender holds no credentials of its
//     own — repo+token+fetchImpl are resolved and injected by the CLI. The product never embeds a
//     token and the issue body carries only structured fields, never match text (ADR-0006).
/** Create a GitHub issue via the REST API. The caller must have resolved repo+token already. */
export async function createGithubIssue(params: GithubIssueParams, fetchImpl: FetchLike): Promise<void> {
  const res = await fetchImpl(`https://api.github.com/repos/${params.repo}/issues`, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${params.token}`,
      Accept: 'application/vnd.github+json',
      'X-GitHub-Api-Version': '2022-11-28',
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({
      title: buildIssueTitle(params.event),
      body: buildIssueBody(params.event),
      labels: ['secscan'],
    }),
  });
  if (!res.ok) {
    throw new Error(`GitHub issue creation failed: HTTP ${res.status} ${await res.text()}`);
  }
}

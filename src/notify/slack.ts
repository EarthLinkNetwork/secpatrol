// Slack webhook notifier (SDD §8). OFF by default. Payload carries only a summary and
// structured per-finding lines — never match text (ADR-0006).
import { priorityBand } from '../core/priority.js';
import { type NotifyEvent, locationOf } from './model.js';

export interface SlackPayload {
  text: string;
  blocks: { type: string; text: { type: string; text: string } }[];
}

export function buildSlackPayload(e: NotifyEvent): SlackPayload {
  const header = `:rotating_light: secscan — ${e.counts.new} new finding(s) in \`${e.profile}\` (${e.generatedAt})`;
  const items = e.newFindings
    .map((f) => `• [${priorityBand(f.priority)}/${f.severity}] ${f.scanner} \`${f.ruleId}\` — ${locationOf(f)} (\`${f.fingerprint}\`)`)
    .join('\n');
  const body = items.length > 0 ? items : '(no detail)';
  return {
    text: header,
    blocks: [
      { type: 'section', text: { type: 'mrkdwn', text: header } },
      { type: 'section', text: { type: 'mrkdwn', text: body } },
    ],
  };
}

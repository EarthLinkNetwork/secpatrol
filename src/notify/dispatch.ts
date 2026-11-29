// Notify routing (SDD §8). Pure: given the notify config, the scan event, and an env
// snapshot, decide which channels fire. Side-effecting delivery lives in the channel modules
// and is invoked by the CLI only for channels this plan marks 'send'.
import type { NotifyConfig } from '../config/schema.js';
import type { NotifyEvent } from './model.js';

export type { NotifyEvent } from './model.js';

export type NotifyChannel = 'github_issue' | 'slack' | 'email' | 'defectdojo';

export type NotifyStatus =
  | 'send'
  | 'skip-disabled'
  | 'skip-empty'
  | 'skip-no-token'
  | 'skip-no-repo'
  | 'skip-unconfigured';

export interface NotifyPlanItem {
  channel: NotifyChannel;
  status: NotifyStatus;
  detail: string;
}

type Env = Record<string, string | undefined>;

function has(env: Env, name: string | null): boolean {
  return name !== null && typeof env[name] === 'string' && env[name]!.length > 0;
}

// A workflow running with github.token can only open issues in the executing repo — not in a
// config-default central reports repo. An operator can remap the target via SECSCAN_NOTIFY_REPO,
// mirroring the SECSCAN_STATE_DIR / SECSCAN_OUT_DIR precedent. Precedence:
// SECSCAN_NOTIFY_REPO (operator remap) > config.repo (config default) > GITHUB_REPOSITORY (CI fallback).
export function resolveGithubIssueRepo(cfg: NotifyConfig['github_issue'], env: Env): string | null {
  const repo = env.SECSCAN_NOTIFY_REPO ?? cfg.repo ?? env.GITHUB_REPOSITORY ?? null;
  return repo !== null && repo.length > 0 ? repo : null;
}

export function planNotifications(cfg: NotifyConfig, event: NotifyEvent, env: Env): NotifyPlanItem[] {
  const empty = event.newFindings.length === 0;

  const github = ((): NotifyPlanItem => {
    if (!cfg.github_issue.enabled) return { channel: 'github_issue', status: 'skip-disabled', detail: 'disabled' };
    if (empty) return { channel: 'github_issue', status: 'skip-empty', detail: 'no new findings' };
    if (!has(env, cfg.github_issue.token_env))
      return { channel: 'github_issue', status: 'skip-no-token', detail: `env ${cfg.github_issue.token_env ?? '(unset)'} missing` };
    const repo = resolveGithubIssueRepo(cfg.github_issue, env);
    if (repo === null)
      return { channel: 'github_issue', status: 'skip-no-repo', detail: 'repo not set (SECSCAN_NOTIFY_REPO, config.repo or GITHUB_REPOSITORY)' };
    return { channel: 'github_issue', status: 'send', detail: `repo ${repo}` };
  })();

  const slack = ((): NotifyPlanItem => {
    if (!cfg.slack.enabled) return { channel: 'slack', status: 'skip-disabled', detail: 'disabled' };
    if (empty) return { channel: 'slack', status: 'skip-empty', detail: 'no new findings' };
    if (!has(env, cfg.slack.webhook_env))
      return { channel: 'slack', status: 'skip-no-token', detail: `env ${cfg.slack.webhook_env ?? '(unset)'} missing` };
    // This build has no wired Slack sender. Returning 'send' would make the CLI
    // print "notify slack: send" while nothing is delivered. Report it
    // as configured-but-not-delivered so the status line never claims a delivery that did not
    // happen. (github_issue is the only channel with a real sender; see cli.ts dispatch.)
    return { channel: 'slack', status: 'skip-unconfigured', detail: 'slack sender not wired in this build (webhook configured but unused)' };
  })();

  const email = ((): NotifyPlanItem => {
    if (!cfg.email.enabled) return { channel: 'email', status: 'skip-disabled', detail: 'disabled' };
    if (empty) return { channel: 'email', status: 'skip-empty', detail: 'no new findings' };
    return { channel: 'email', status: 'skip-unconfigured', detail: 'email transport not configured in this build' };
  })();

  const defectdojo = ((): NotifyPlanItem => {
    if (!cfg.defectdojo.enabled) return { channel: 'defectdojo', status: 'skip-disabled', detail: 'disabled' };
    if (empty) return { channel: 'defectdojo', status: 'skip-empty', detail: 'no new findings' };
    if (!cfg.defectdojo.url || !has(env, cfg.defectdojo.token_env))
      return { channel: 'defectdojo', status: 'skip-no-token', detail: 'url or token env missing' };
    // Like slack/email, this build has no wired DefectDojo uploader. Returning
    // 'send' would print "notify defectdojo: send" while nothing is delivered.
    // Report configured-but-not-delivered so the status line never claims a delivery that did not
    // happen. (github_issue is the only channel with a real sender; see cli.ts dispatch.)
    return { channel: 'defectdojo', status: 'skip-unconfigured', detail: 'defectdojo uploader not wired in this build (url configured but unused)' };
  })();

  return [github, slack, email, defectdojo];
}

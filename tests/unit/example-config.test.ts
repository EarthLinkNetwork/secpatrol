// tier: A — the shipped example configs must stay valid:
// the `ai-local` profile targets a self-hosted OpenAI-compatible inference server
// (e.g. Ollama), keyless and $0 (local => budget-exempt), with AI off in the default profile.
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, it, expect } from 'vitest';
import { parseConfig, getProfile } from '../../src/config/schema.js';
import { resolveProvider } from '../../src/ai/providers.js';

const ROOT = join(__dirname, '..', '..');

function load(path: string) {
  const parsed = parseConfig(readFileSync(join(ROOT, path), 'utf8'));
  expect(parsed.errors).toEqual([]);
  expect(parsed.ok).toBe(true);
  return parsed.config!;
}

describe.each(['secscan.yaml', 'docker/secscan.yaml'])('%s (shipped example config)', (path) => {
  it('parses against the strict schema', () => {
    load(path);
  });

  it('default profile keeps AI off ($0 default)', () => {
    const def = getProfile(load(path), 'default')!;
    expect(def).toBeDefined();
    expect(def.ai.enabled).toBe(false);
  });

  it('ai-local profile is openai-compatible against a self-hosted inference server, keyless and local', () => {
    const localAi = getProfile(load(path), 'ai-local')!;
    expect(localAi).toBeDefined();
    expect(localAi.ai.enabled).toBe(true);
    expect(localAi.ai.provider).toBe('openai-compatible');
    expect(localAi.ai.api_key_env).toBeNull(); // local endpoint: no key, and never a key VALUE in config

    // Resolves without any API key in the environment, and is classified local ($0).
    const r = resolveProvider(localAi.ai, {});
    expect(r.ok).toBe(true);
    expect(r.provider!.local).toBe(true);
    expect(r.provider!.apiKey).toBeNull();
    expect(r.provider!.model).toMatch(/\S/);

    // Runaway guards stay at the ADR-0005 defaults (local => USD budget not the stop; steps/time are).
    expect(localAi.ai.limits.max_steps).toBe(300);
    expect(localAi.ai.limits.max_minutes).toBe(60);
  });

  it('ai-local keeps DAST off and the allowlist default-deny (ADR-0003)', () => {
    const localAi = getProfile(load(path), 'ai-local')!;
    expect(localAi.scanners.nuclei.enabled).toBe(false);
    expect(localAi.scanners.zap.enabled).toBe(false);
    expect(localAi.target.urls).toEqual([]);
    expect(localAi.allowlist.allow_non_local).toBe(false);
  });
});

describe('secscan.yaml aws profile', () => {
  it('runs Prowler only, with the configured regions and expected role name', () => {
    const aws = getProfile(load('secscan.yaml'), 'aws')!;
    expect(aws).toBeDefined();
    expect(aws.scanners.prowler.enabled).toBe(true);
    const others = Object.entries(aws.scanners).filter(([id]) => id !== 'prowler');
    expect(others.every(([, s]) => s.enabled === false)).toBe(true);
    expect(aws.target.aws.regions).toEqual(['us-east-1', 'ap-northeast-1', 'us-west-2']);
    expect(aws.target.aws.expected_role_name).toBe('secpatrol-audit');
    // Actions path: OIDC credentials come from the environment, not a role assumption.
    expect(aws.target.aws.role_arn_env).toBeNull();
  });

  it('stores baseline/reports on the reports repo state branch with the SECPATROL_* token names', () => {
    const aws = getProfile(load('secscan.yaml'), 'aws')!;
    expect(aws.store.kind).toBe('git');
    expect(aws.store.git.repo).toMatch(/^[\w.-]+\/[\w.-]+$/); // owner/name of a store repo
    expect(aws.store.git.branch).toBe('state');
    expect(aws.store.git.token_env).toBe('SECPATROL_REPORTS_TOKEN');
    expect(aws.notify.github_issue.token_env).toBe('SECPATROL_ISSUE_TOKEN');
  });

  it('profiles in the root config use the SECPATROL_* token env names and state branch', () => {
    const config = load('secscan.yaml');
    const def = getProfile(config, 'default')!;
    expect(def.target.repo.token_env).toBe('SECPATROL_TARGET_TOKEN');
    expect(def.store.git.branch).toBe('state');
    for (const name of ['default', 'ai-local', 'dast'] as const) {
      expect(getProfile(config, name)!.notify.github_issue.token_env).toBe('SECPATROL_ISSUE_TOKEN');
    }
  });
});

describe('secscan.yaml actions profile (Actions self-scan persistence)', () => {
  it('enables the same free scanner set as the default profile, with AI off', () => {
    const config = load('secscan.yaml');
    const actions = getProfile(config, 'actions')!;
    expect(actions).toBeDefined();
    const def = getProfile(config, 'default')!;
    for (const id of Object.keys(def.scanners) as (keyof typeof def.scanners)[]) {
      expect(actions.scanners[id].enabled).toBe(def.scanners[id].enabled);
    }
    expect(actions.ai.enabled).toBe(false);
  });

  it('persists baseline/outbox to the EXECUTING repo state branch (repo null → GITHUB_REPOSITORY)', () => {
    const actions = getProfile(load('secscan.yaml'), 'actions')!;
    expect(actions.store.kind).toBe('git');
    expect(actions.store.git.repo).toBeNull(); // GitStore falls back to GITHUB_REPOSITORY
    expect(actions.store.git.branch).toBe('state');
    expect(actions.store.git.token_env).toBe('SECPATROL_REPORTS_TOKEN');
    expect(actions.store.git.path_prefix).toBe('secpatrol');
  });

  it('notifies via issues in the scanned repo itself (github.token scope) with the SECPATROL_* token name', () => {
    const actions = getProfile(load('secscan.yaml'), 'actions')!;
    expect(actions.notify.github_issue.enabled).toBe(true);
    expect(actions.notify.github_issue.repo).toBeNull(); // github.token cannot reach the central repo
    expect(actions.notify.github_issue.token_env).toBe('SECPATROL_ISSUE_TOKEN');
    expect(actions.target.repo.token_env).toBe('SECPATROL_TARGET_TOKEN');
  });
});

describe('docker/secscan.yaml dast profile stays intact next to the ai-local profile', () => {
  it('still has its own notify disabled + DAST-only scanner set', () => {
    const dast = getProfile(load('docker/secscan.yaml'), 'dast')!;
    expect(dast).toBeDefined();
    expect(dast.scanners.nuclei.enabled).toBe(true);
    expect(dast.notify.github_issue.enabled).toBe(false);
    expect(dast.ai.enabled).toBe(false);
  });
});

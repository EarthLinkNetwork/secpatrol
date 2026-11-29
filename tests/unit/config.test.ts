// tier: A — SDD §3 config schema. DoD: validate command relies on strict parse + defaults.
import { describe, it, expect } from 'vitest';
import { parseConfig, getProfile } from '../../src/config/schema.js';

const MINIMAL = `
version: 1
profiles:
  default:
    scanners:
      semgrep: { enabled: true }
      gitleaks: { enabled: true }
      trivy_fs: { enabled: true }
      npm_audit: { enabled: true }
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

describe('parseConfig (SDD §3)', () => {
  it('accepts a minimal valid config and applies defaults', () => {
    const res = parseConfig(MINIMAL);
    expect(res.ok).toBe(true);
    const p = getProfile(res.config!, 'default')!;
    // AI defaults OFF / $0 (ADR-0005).
    expect(p.ai.enabled).toBe(false);
    expect(p.ai.provider).toBe('deepseek');
    // GitHub issue notify ON by default (SDD §8); slack/email OFF.
    expect(p.notify.github_issue.enabled).toBe(true);
    expect(p.notify.slack.enabled).toBe(false);
    expect(p.notify.email.enabled).toBe(false);
    // Allowlist default-deny (ADR-0003).
    expect(p.allowlist.allow_non_local).toBe(false);
    expect(p.allowlist.hosts).toEqual([]);
    // Report defaults.
    expect(p.report.formats).toEqual(['markdown', 'sarif']);
  });

  it('rejects unknown top-level keys (strict)', () => {
    const res = parseConfig(MINIMAL + '\nsecret_token: abc123\n');
    expect(res.ok).toBe(false);
    expect(res.errors.length).toBeGreaterThan(0);
  });

  it('rejects an unknown version', () => {
    const res = parseConfig(MINIMAL.replace('version: 1', 'version: 2'));
    expect(res.ok).toBe(false);
  });

  it('rejects an invalid AI provider', () => {
    const bad = MINIMAL + '    ai: { enabled: true, provider: not-a-provider }\n';
    const res = parseConfig(bad);
    expect(res.ok).toBe(false);
  });

  it('reports a structured error for malformed YAML without throwing', () => {
    const res = parseConfig('version: 1\n  : : :\nprofiles:');
    expect(res.ok).toBe(false);
    expect(res.errors.length).toBeGreaterThan(0);
  });

  it('applies AI budget/limit defaults (ADR-0005)', () => {
    const res = parseConfig(MINIMAL);
    expect(res.ok).toBe(true);
    const p = getProfile(res.config!, 'default')!;
    expect(p.ai.budget.per_run_usd).toBe(0.5);
    expect(p.ai.budget.per_month_usd).toBe(5);
    expect(p.ai.limits.max_steps).toBe(300);
    expect(p.ai.limits.max_minutes).toBe(60);
  });

  it('accepts explicit AI budget/limit overrides and rejects negative budgets', () => {
    const ok = parseConfig(
      MINIMAL +
        '    ai:\n      enabled: false\n      budget: { per_run_usd: 0.1, per_month_usd: 2 }\n      limits: { max_steps: 50, max_minutes: 10 }\n',
    );
    expect(ok.ok).toBe(true);
    const p = getProfile(ok.config!, 'default')!;
    expect(p.ai.budget.per_run_usd).toBe(0.1);
    expect(p.ai.limits.max_steps).toBe(50);

    const bad = parseConfig(MINIMAL + '    ai:\n      budget: { per_run_usd: -1 }\n');
    expect(bad.ok).toBe(false);
  });

  it('defaults target.aws regions to [] and expected_role_name to null', () => {
    const res = parseConfig(MINIMAL);
    expect(res.ok).toBe(true);
    const p = getProfile(res.config!, 'default')!;
    expect(p.target.aws.regions).toEqual([]);
    expect(p.target.aws.expected_role_name).toBeNull();
  });

  it('accepts explicit target.aws regions + expected_role_name', () => {
    const res = parseConfig(
      MINIMAL +
        '    target:\n      aws:\n        regions: [us-east-1, ap-northeast-1, us-west-2]\n        expected_role_name: secpatrol-audit\n',
    );
    expect(res.ok).toBe(true);
    const p = getProfile(res.config!, 'default')!;
    expect(p.target.aws.regions).toEqual(['us-east-1', 'ap-northeast-1', 'us-west-2']);
    expect(p.target.aws.expected_role_name).toBe('secpatrol-audit');
  });

  it('rejects unknown target.aws keys (strict)', () => {
    const res = parseConfig(MINIMAL + '    target:\n      aws:\n        access_key: AKIA123\n');
    expect(res.ok).toBe(false);
    expect(res.errors.some((e) => e.includes('target.aws'))).toBe(true);
  });

  // The `region_env` key was retired in favor of the explicit `regions` list.
  // Old distributed configs still carry it; strict parse must not break them (backward-compat).
  it('accepts an old config carrying the retired target.aws.region_env: null', () => {
    const res = parseConfig(MINIMAL + '    target:\n      aws:\n        region_env: null\n');
    expect(res.ok).toBe(true);
    expect(res.errors).toEqual([]);
    const p = getProfile(res.config!, 'default')!;
    // Retired key is stripped, not surfaced; the new defaults still apply.
    expect((p.target.aws as Record<string, unknown>).region_env).toBeUndefined();
    expect(p.target.aws.regions).toEqual([]);
    expect(p.target.aws.expected_role_name).toBeNull();
  });

  it('accepts an old config carrying a string target.aws.region_env value', () => {
    const res = parseConfig(
      MINIMAL + '    target:\n      aws:\n        region_env: AWS_REGION\n        regions: [us-east-1]\n',
    );
    expect(res.ok).toBe(true);
    expect(res.errors).toEqual([]);
    const p = getProfile(res.config!, 'default')!;
    expect((p.target.aws as Record<string, unknown>).region_env).toBeUndefined();
    expect(p.target.aws.regions).toEqual(['us-east-1']);
  });

  it('parses an ai-local openai-compatible profile (ADR-0005)', () => {
    const localAi =
      MINIMAL +
      '    ai: { enabled: true, provider: openai-compatible, model: deepseek-r1, api_key_env: LOCAL_AI_API_KEY, base_url: "http://inference-host:8000/v1" }\n';
    const res = parseConfig(localAi);
    expect(res.ok).toBe(true);
    const p = getProfile(res.config!, 'default')!;
    expect(p.ai.provider).toBe('openai-compatible');
    expect(p.ai.api_key_env).toBe('LOCAL_AI_API_KEY');
    expect(p.ai.base_url).toBe('http://inference-host:8000/v1');
    expect(p.ai.local).toBe(false); // never inferred from the host name
  });

  it('rejects ai.local on a provider other than openai-compatible (it would be silently ignored)', () => {
    // tier: A — `local` waives the key and the USD budget, so a misplaced flag must fail loudly.
    const bad = MINIMAL + '    ai: { enabled: true, provider: deepseek, api_key_env: DEEPSEEK_API_KEY, local: true }\n';
    const res = parseConfig(bad);
    expect(res.ok).toBe(false);
    expect(res.errors.join(' ')).toContain('ai.local applies only to provider openai-compatible');
  });
});

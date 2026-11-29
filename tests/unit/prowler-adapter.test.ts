// tier: A — Prowler OCSF adapter. Fixture is a captured-shape
// `-M json-ocsf` report: 3 FAIL checks (one with two resources) + 1 PASS check. Every
// resource's `data.details` carries the NEVER-IN-REPORTS sentinel so the ADR-0006 guarantee
// (full resource dumps never reach reports) is asserted mechanically.
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { parse, parseOcsfItems, executedCheckCount, serviceOf, scopeOf } from '../../src/adapters/prowler.js';

const FIXTURE = readFileSync(new URL('../fixtures/prowler/prowler-output.ocsf.json', import.meta.url), 'utf8');

describe('prowler adapter (OCSF json)', () => {
  it('emits one finding per FAIL resource; PASS checks are not findings', () => {
    const findings = parse(FIXTURE);
    // 1 s3 resource + 1 iam resource + 2 ec2 resources = 4; the PASS s3 logging check is absent.
    expect(findings).toHaveLength(4);
    expect(findings.map((f) => f.ruleId)).not.toContain('s3_bucket_server_access_logging_enabled');
    const ec2 = findings.filter((f) => f.ruleId === 'ec2_securitygroup_allow_ingress_from_internet_to_any_port');
    expect(ec2).toHaveLength(2);
    // Per-resource stableIds: fixing one of two offending SGs resolves exactly one fingerprint.
    expect(new Set(ec2.map((f) => f.fingerprint)).size).toBe(2);
  });

  it('normalizes severities and fills title/message/location from the OCSF item', () => {
    const findings = parse(FIXTURE);
    const s3 = findings.find((f) => f.ruleId === 's3_bucket_public_access_block')!;
    expect(s3.severity).toBe('high');
    expect(s3.title).toBe('S3 buckets should block public access');
    expect(s3.message).toContain('public access block');
    expect(s3.location.path).toBe('arn:aws:s3:::fixture-logs-bucket');
    const iam = findings.find((f) => f.ruleId === 'iam_root_hardware_mfa_enabled')!;
    expect(iam.severity).toBe('critical');
    expect(findings.filter((f) => f.severity === 'medium')).toHaveLength(2);
  });

  it('scope is <service>:<region>, with event_code prefix fallback for group-less resources', () => {
    const findings = parse(FIXTURE);
    const scopes = new Set(findings.map((f) => f.scope));
    // iam root check's resource has no group -> service falls back to the event_code prefix.
    expect(scopes).toEqual(new Set(['s3:us-east-1', 'iam:us-east-1', 'ec2:ap-northeast-1']));
  });

  it('ADR-0006: resources[].data never reaches the sanitized raw subset', () => {
    expect(FIXTURE).toContain('NEVER-IN-REPORTS'); // the fixture carries the sentinel
    expect(JSON.stringify(parse(FIXTURE))).not.toContain('NEVER-IN-REPORTS');
  });

  it('throws on a non-array body (pipeline records it as a failed scanner)', () => {
    expect(() => parse('{"not":"an array"}')).toThrow('not a JSON array');
    expect(() => parseOcsfItems('{}')).toThrow('not a JSON array');
  });

  it('executedCheckCount counts distinct checks across PASS and FAIL (input to the per-scope partial-failure handling)', () => {
    expect(executedCheckCount(parseOcsfItems(FIXTURE))).toBe(4);
  });

  it('serviceOf/scopeOf fall back to "unknown" when nothing identifies the service/region', () => {
    expect(serviceOf({})).toBe('unknown');
    expect(scopeOf({})).toBe('unknown:unknown');
  });
});

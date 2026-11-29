// tier: A — ADR-0003 single choke point. Non-allowlisted target is rejected.
import { describe, it, expect } from 'vitest';
import {
  assertAllowedTarget,
  AllowlistViolationError,
  type AllowlistConfig,
} from '../../src/core/allowlist.js';

const NOW = new Date('2026-11-02T12:00:00Z');

const localOnly: AllowlistConfig = {
  hosts: ['localhost:3000'],
  allow_non_local: false,
  reason: null,
  expires: null,
};

describe('assertAllowedTarget (ADR-0003)', () => {
  it('default deny: empty hosts rejects every URL', () => {
    const empty: AllowlistConfig = { hosts: [], allow_non_local: false, reason: null, expires: null };
    expect(() => assertAllowedTarget('http://localhost:3000/', empty, NOW)).toThrow(
      AllowlistViolationError,
    );
  });

  it('allows an exact host:port match and returns a branded AllowedUrl', () => {
    const allowed = assertAllowedTarget('http://localhost:3000/greet?x=1', localOnly, NOW);
    expect(String(allowed)).toBe('http://localhost:3000/greet?x=1');
  });

  it('rejects a port mismatch', () => {
    expect(() => assertAllowedTarget('http://localhost:3001/', localOnly, NOW)).toThrow(
      AllowlistViolationError,
    );
  });

  it('rejects a different host even on the same port', () => {
    expect(() => assertAllowedTarget('http://example.com:3000/', localOnly, NOW)).toThrow(
      AllowlistViolationError,
    );
  });

  it('no wildcard/subdomain matching: sub.localhost is rejected', () => {
    expect(() => assertAllowedTarget('http://sub.localhost:3000/', localOnly, NOW)).toThrow(
      AllowlistViolationError,
    );
  });

  it('rejects non-http(s) schemes', () => {
    const ftpList: AllowlistConfig = {
      hosts: ['localhost:21'],
      allow_non_local: false,
      reason: null,
      expires: null,
    };
    expect(() => assertAllowedTarget('ftp://localhost:21/', ftpList, NOW)).toThrow(
      AllowlistViolationError,
    );
  });

  it('treats 127.0.0.1 and ::1 as local hosts', () => {
    const list: AllowlistConfig = {
      hosts: ['127.0.0.1:8777', '[::1]:8080'],
      allow_non_local: false,
      reason: null,
      expires: null,
    };
    expect(() => assertAllowedTarget('http://127.0.0.1:8777/.env', list, NOW)).not.toThrow();
    expect(() => assertAllowedTarget('http://[::1]:8080/', list, NOW)).not.toThrow();
  });

  it('rejects a listed non-local host when allow_non_local is false', () => {
    const list: AllowlistConfig = {
      hosts: ['staging.example.com:443'],
      allow_non_local: false,
      reason: null,
      expires: null,
    };
    expect(() =>
      assertAllowedTarget('https://staging.example.com:443/', list, NOW),
    ).toThrow(AllowlistViolationError);
  });

  it('rejects non-local even with allow_non_local when reason or expires is missing', () => {
    const noReason: AllowlistConfig = {
      hosts: ['staging.example.com:443'],
      allow_non_local: true,
      reason: null,
      expires: '2027-01-01',
    };
    const noExpires: AllowlistConfig = {
      hosts: ['staging.example.com:443'],
      allow_non_local: true,
      reason: 'authorized pentest',
      expires: null,
    };
    expect(() =>
      assertAllowedTarget('https://staging.example.com:443/', noReason, NOW),
    ).toThrow(AllowlistViolationError);
    expect(() =>
      assertAllowedTarget('https://staging.example.com:443/', noExpires, NOW),
    ).toThrow(AllowlistViolationError);
  });

  it('allows non-local only with allow_non_local + reason + future expires', () => {
    const full: AllowlistConfig = {
      hosts: ['staging.example.com:443'],
      allow_non_local: true,
      reason: 'authorized pentest of our own staging',
      expires: '2027-01-01',
    };
    expect(() =>
      assertAllowedTarget('https://staging.example.com:443/', full, NOW),
    ).not.toThrow();
  });

  it('a past expires invalidates the non-local allowance (fail closed)', () => {
    const expired: AllowlistConfig = {
      hosts: ['staging.example.com:443'],
      allow_non_local: true,
      reason: 'authorized pentest of our own staging',
      expires: '2026-10-01',
    };
    expect(() =>
      assertAllowedTarget('https://staging.example.com:443/', expired, NOW),
    ).toThrow(AllowlistViolationError);
  });

  it('expires never loosens local entries: local hosts stay allowed regardless of expires', () => {
    const list: AllowlistConfig = {
      hosts: ['localhost:3000'],
      allow_non_local: true,
      reason: 'left over config',
      expires: '2020-01-01',
    };
    expect(() => assertAllowedTarget('http://localhost:3000/', list, NOW)).not.toThrow();
  });
});

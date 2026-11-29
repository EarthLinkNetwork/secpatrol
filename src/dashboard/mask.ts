// `secscan dashboard --mask-ids` (ADR-0008 §10). Identifiers become marks keyed by a random
// HMAC key made for this one output and then dropped, so the same value gets the same mark on
// one page (groups and filters still work) but cannot be looked up by dictionary, and the marks
// change every time the page is made. ARNs keep their shape with the account blanked. A final
// pass over STRING values only blanks 12-digit numbers and `arn:` words that slipped through.
import { createHmac, randomBytes } from 'node:crypto';

export interface Masker {
  readonly enabled: boolean;
  /** An identifier (path, URL, fingerprint, rule target, task URL, acceptance reason). */
  id(v: string): string;
}

export const IDENTITY_MASKER: Masker = { enabled: false, id: (v) => v };

const MARK_RE = /^id:[0-9a-f]{8}$/;
const ACCOUNT_MASK = '************';
// Delimited 12-digit run (an AWS account id): not part of a longer hex/number token.
const ACCOUNT_RE = /(?<![0-9A-Za-z])\d{12}(?![0-9A-Za-z])/g;
// An ARN word: up to whitespace or a quote/bracket/comma.
const ARN_WORD_RE = /arn:[^\s"'<>,()[\]{}]+/g;

export function createMasker(key: Buffer = randomBytes(32)): Masker {
  const mark = (v: string): string => (MARK_RE.test(v) ? v : `id:${createHmac('sha256', key).update(v).digest('hex').slice(0, 8)}`);
  const arn = (v: string): string => {
    const parts = v.split(':');
    if (parts.length < 6) return mark(v);
    const [, partition, service, region, account] = parts;
    const resource = parts.slice(5).join(':');
    const acct = account === '' ? '' : ACCOUNT_MASK;
    return `arn:${partition}:${service}:${region}:${acct}:${MARK_RE.test(resource) ? resource : mark(resource)}`;
  };
  return {
    enabled: true,
    id: (v) => (v.startsWith('arn:') ? arn(v) : mark(v)),
  };
}

/** Mask one ARN word in free text (shape kept, account blanked, resource marked). */
function maskArnWords(s: string, m: Masker): string {
  return s.replace(ARN_WORD_RE, (w) => m.id(w));
}

/**
 * The final net (§10): every string value in `data` — never keys, numbers or booleans — gets its
 * ARN words masked and its delimited 12-digit numbers blanked. Returns a new value.
 */
export function maskNet<T>(data: T, m: Masker): T {
  const walk = (v: unknown): unknown => {
    if (typeof v === 'string') return maskArnWords(v, m).replace(ACCOUNT_RE, ACCOUNT_MASK);
    if (Array.isArray(v)) return v.map(walk);
    if (v !== null && typeof v === 'object') {
      const out: Record<string, unknown> = {};
      for (const [k, x] of Object.entries(v as Record<string, unknown>)) out[k] = walk(x);
      return out;
    }
    return v;
  };
  return walk(data) as T;
}

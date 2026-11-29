// Why a service×region scope could not be inspected (per-scope partial-failure handling). Prowler logs one ERROR
// line per failed API call; this module turns such a message into a coarse, shareable reason:
// a kind, the IAM actions / API operations involved, the AWS error code, and a short sample with
// identifiers masked. Nothing here reads more than the message text already in the error log.
import type { UninspectedReason, UninspectedReasonKind } from '../report/model.js';

/** Upper bound on `sample` length (characters), so a report never carries a long raw message. */
export const REASON_SAMPLE_MAX = 160;
/** Upper bound on how many actions / operations a single scope keeps. */
export const REASON_LIST_MAX = 10;

// Order matters: Macie answers an un-enabled account with AccessDeniedException "Macie is not
// enabled", so opt-in wording is checked before the generic access-denied codes.
const OPT_IN_PATTERNS: readonly RegExp[] = [
  /\bOptInRequired\b/,
  /\bSubscriptionRequired(?:Exception)?\b/,
  /\bUninitializedAccountException\b/,
  /\bnot subscribed\b/i,
  /\b(?:is|are) not enabled\b/i,
  /\bmust (?:be )?(?:enabled|subscribe|opt[- ]in)\b/i,
  /\bnot (?:been )?(?:onboarded|opted[- ]in|initialized)\b/i,
];
const ACCESS_DENIED_PATTERNS: readonly RegExp[] = [
  /\bAccessDenied(?:Exception)?\b/,
  /\bUnauthorizedOperation\b/,
  /\bUnauthorized(?:Access)?Exception\b/,
  /\bAuthorizationError\b/,
  /\bnot authorized to perform\b/i,
];
const ENDPOINT_PATTERNS: readonly RegExp[] = [
  /\bEndpointConnectionError\b/,
  /\bCould not connect to the endpoint URL\b/i,
  /\bUnknownEndpoint\b/,
  /\bInvalidAction\b/,
  /\bUnrecognizedClientException\b/,
  /\bnot (?:supported|available) in (?:this|the) region\b/i,
  /\bConnectTimeoutError\b/,
];
const THROTTLING_PATTERNS: readonly RegExp[] = [
  /\bThrottl(?:ing|ed)(?:Exception)?\b/,
  /\bTooManyRequests(?:Exception)?\b/,
  /\bRequestLimitExceeded\b/,
  /\bRate exceeded\b/i,
  /\bSlowDown\b/,
];

/** Priority when one scope logged several kinds: the most actionable one is shown. This differs
 *  from the per-line test order in classifyKind on purpose — there opt-in wording must win over the
 *  AccessDenied code of the same line; here a real denial elsewhere in the scope is the thing to fix. */
const KIND_PRIORITY: readonly UninspectedReasonKind[] = [
  'access-denied',
  'opt-in-required',
  'endpoint-unavailable',
  'throttling',
  'other',
];

function matchesAny(text: string, patterns: readonly RegExp[]): boolean {
  return patterns.some((p) => p.test(text));
}

export function classifyKind(message: string): UninspectedReasonKind {
  if (matchesAny(message, OPT_IN_PATTERNS)) return 'opt-in-required';
  if (matchesAny(message, ACCESS_DENIED_PATTERNS)) return 'access-denied';
  if (matchesAny(message, ENDPOINT_PATTERNS)) return 'endpoint-unavailable';
  if (matchesAny(message, THROTTLING_PATTERNS)) return 'throttling';
  return 'other';
}

// IAM actions are taken only from the phrases AWS uses to name them, and only after ARNs are
// masked, so a resource ARN segment such as `function:<name>` is never mistaken for an action.
const IAM_ACTION_CONTEXTS: readonly RegExp[] = [
  /\bauthorized to perform:?\s+([a-z0-9][a-z0-9-]*:[A-Z][A-Za-z0-9*]*)/g,
  /\ballows the ([a-z0-9][a-z0-9-]*:[A-Z][A-Za-z0-9*]*) action\b/g,
];
const ARN = /arn:aws[a-z-]*:[^\s"',)]*/gi;
const OPERATION = /\bwhen calling the ([A-Z][A-Za-z0-9]*) operation\b/g;
const AWS_CODE = /An error occurred \(([A-Za-z0-9.]+)\)/;

/** Mask identifiers so the sample can be shared: ARNs, account IDs, quoted strings, ids and names. */
export function maskSample(text: string, keep: ReadonlySet<string> = new Set()): string {
  let s = text
    .replace(ARN, '<arn>')
    .replace(/"[^"]*"|'[^']*'|`[^`]*`/g, '<name>')
    // Token by token: plain words, region codes and the values already reported separately
    // (`keep`: IAM actions, operations, the error code) stay; everything else becomes `<id>`.
    .split(/(\s+)/)
    .map((tok) => {
      if (/^\s+$/.test(tok) || tok === '') return tok;
      const core = tok.replace(/^[([{<]+|[)\]}>.,:;!?]+$/g, '');
      if (core === '' || core === '<arn>' || core === '<name>') return tok;
      if (/^[a-z]{2}(?:-[a-z]+)+-\d+$/.test(core)) return tok; // region
      if (keep.has(core)) return tok; // the operation / error code already reported separately
      // Plain words are kept; CamelCase and mixed tokens are masked, since resource names are
      // often written that way. A resource name that is a plain lowercase word is not detectable
      // and is the accepted residual (the sample is length-capped and lives in the private report).
      if (/^[A-Z]?[a-z]+$|^[A-Z]{2,5}$/.test(core)) return tok;
      return tok.replace(core, '<id>');
    })
    .join('');
  s = s.replace(/\b\d{12}\b/g, '<account>');
  if (s.length > REASON_SAMPLE_MAX) s = `${s.slice(0, REASON_SAMPLE_MAX - 1)}…`;
  return s;
}

/** Remove the conventional `"<region> -- <Class>[<n>]: "` prefix Prowler puts on service errors. */
function stripPrefix(message: string): string {
  return message.replace(/^[a-z]{2}(?:-[a-z]+)+-\d+\s+--\s+/, '').replace(/^[A-Za-z]+\[[^\]]*\]:\s*/, '');
}

/** Reason for one error message. `message` may be the salvaged tail of a non-JSON line. */
export function reasonFromMessage(message: string): UninspectedReason {
  const kind = classifyKind(message);
  const unArned = message.replace(ARN, '<arn>');
  const actions = [
    ...new Set(IAM_ACTION_CONTEXTS.flatMap((re) => [...unArned.matchAll(re)].map((m) => m[1]!))),
  ]
    .sort()
    .slice(0, REASON_LIST_MAX);
  const operations = [...new Set([...unArned.matchAll(OPERATION)].map((m) => m[1]!))].sort().slice(0, REASON_LIST_MAX);
  const code = AWS_CODE.exec(message)?.[1];
  const keep = new Set<string>([...actions, ...operations, ...(code !== undefined ? [code] : [])]);
  const sample = maskSample(stripPrefix(message.replace(/"\s*}\s*$/, '')).trim(), keep);
  return {
    kind,
    ...(actions.length > 0 ? { actions } : {}),
    ...(operations.length > 0 ? { operations } : {}),
    ...(code !== undefined ? { code } : {}),
    ...(sample !== '' ? { sample } : {}),
    errors: 1,
  };
}

/** Combine two reasons for the same scope: the higher-priority kind's sample/code wins. */
export function mergeReasons(a: UninspectedReason, b: UninspectedReason): UninspectedReason {
  const primary = KIND_PRIORITY.indexOf(b.kind) < KIND_PRIORITY.indexOf(a.kind) ? b : a;
  const actions = [...new Set([...(a.actions ?? []), ...(b.actions ?? [])])].sort().slice(0, REASON_LIST_MAX);
  const operations = [...new Set([...(a.operations ?? []), ...(b.operations ?? [])])].sort().slice(0, REASON_LIST_MAX);
  return {
    kind: primary.kind,
    ...(actions.length > 0 ? { actions } : {}),
    ...(operations.length > 0 ? { operations } : {}),
    ...(primary.code !== undefined ? { code: primary.code } : {}),
    ...(primary.sample !== undefined ? { sample: primary.sample } : {}),
    errors: (a.errors ?? 1) + (b.errors ?? 1),
  };
}

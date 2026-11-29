// AI reverification (ADR-0005). Optional second-opinion pass that asks an LLM whether a
// finding is a true positive. ADR-0006: the prompt carries structured fields only — never
// raw match text or secret values (gitleaks masks those on ingest, but we still never forward
// the `raw` blob). Cost is reported by the injected client; local self-hosted inference is $0.
import { locationOf } from '../notify/model.js';
import type { Finding } from '../core/finding.js';

export type Verdict = 'confirmed' | 'likely-false-positive' | 'uncertain';

export interface ChatCompletion {
  text: string;
  costUsd: number;
}

export interface ChatClient {
  complete(prompt: string): Promise<ChatCompletion>;
}

export interface ReverifyResult {
  fingerprint: string;
  verdict: Verdict;
  costUsd: number;
  rationale: string;
}

/** Build the reverify prompt from structured finding fields only (ADR-0006). */
export function buildReverifyPrompt(finding: Finding): string {
  return [
    'You are a security triage assistant. Decide whether the following static-analysis',
    'finding is a true positive. Reply on the first line with exactly one of:',
    'VERDICT: CONFIRMED | VERDICT: FALSE_POSITIVE | VERDICT: UNCERTAIN',
    'then a one-line rationale. You are given structured metadata only; do not request or',
    'assume access to raw secret values or match text.',
    '',
    `Scanner: ${finding.scanner}`,
    `Rule: ${finding.ruleId}`,
    `Title: ${finding.title}`,
    `Severity: ${finding.severity}`,
    `Location: ${locationOf(finding)}`,
    `Summary: ${finding.message}`,
  ].join('\n');
}

/** Parse the first VERDICT line of a model reply into a Verdict. */
export function parseVerdict(text: string): Verdict {
  const m = /VERDICT:\s*([A-Z_]+)/i.exec(text);
  const token = (m?.[1] ?? '').toUpperCase();
  if (token === 'CONFIRMED') return 'confirmed';
  if (token === 'FALSE_POSITIVE') return 'likely-false-positive';
  return 'uncertain';
}

/** Run one reverify round-trip through an injected client. No network here. */
export async function reverifyFinding(finding: Finding, client: ChatClient): Promise<ReverifyResult> {
  const prompt = buildReverifyPrompt(finding);
  const { text, costUsd } = await client.complete(prompt);
  return {
    fingerprint: finding.fingerprint,
    verdict: parseVerdict(text),
    costUsd,
    rationale: text.split('\n').slice(1).join(' ').trim(),
  };
}

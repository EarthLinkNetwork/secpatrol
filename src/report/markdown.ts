// Markdown report (SDD §7). Structured fields only — no raw match text, so no secret leaks.
import { priorityBand } from '../core/priority.js';
import { type ReportInput, STANDING_NOTES, sortForReport } from './model.js';

function loc(f: { location: { path?: string; line?: number; url?: string } }): string {
  if (f.location.url) return f.location.url;
  if (f.location.path) return f.location.line ? `${f.location.path}:${f.location.line}` : f.location.path;
  return '-';
}

export function renderMarkdown(input: ReportInput): string {
  const lines: string[] = [];
  lines.push(`# secscan report — profile \`${input.profile}\``);
  lines.push('');
  lines.push(`Generated: ${input.generatedAt}`);
  lines.push('');
  lines.push('## Summary');
  lines.push('');
  lines.push(`- New: ${input.counts.new}`);
  lines.push(`- Continuing: ${input.counts.continuing}`);
  lines.push(`- Ignored: ${input.counts.ignored}`);
  lines.push(`- Resolved: ${input.counts.resolved}`);
  // Per-scope partial-failure handling: surface scopes that could not be inspected this run — shown even on a run
  // that otherwise completed normally within the safety-net threshold. 0 件 => none missed.
  const uninspected = input.uninspectedScopes;
  const uninspectedList = uninspected.map((u) => `${u.scope} (${u.scanner})`).join(', ');
  lines.push(
    `- 検査できなかった範囲 / Uninspected scopes: ${uninspected.length} 件` +
      (uninspected.length > 0 ? `（${uninspectedList}）` : ''),
  );
  lines.push('');

  if (uninspected.length > 0) {
    // Why each scope was not inspected: kind, error code and the actions/operations named —
    // never the free-text sample (that stays in report.json).
    lines.push('## 見られていない範囲と理由 / Uninspected scopes and reasons');
    lines.push('');
    const byKind = new Map<string, number>();
    for (const u of uninspected) {
      const k = u.reason?.kind ?? 'unknown';
      byKind.set(k, (byKind.get(k) ?? 0) + 1);
    }
    lines.push(
      `理由の内訳 / By reason: ${[...byKind.entries()]
        .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
        .map(([k, n]) => `${k} ${n}`)
        .join(', ')}`,
    );
    lines.push('');
    lines.push('| Scanner | Scope | Reason | Code | Actions / Operations | Errors (this scope) |');
    lines.push('|---|---|---|---|---|---|');
    for (const u of uninspected) {
      const r = u.reason;
      const named = [...(r?.actions ?? []), ...(r?.operations ?? [])].join(', ');
      lines.push(
        `| ${escapePipes(u.scanner)} | \`${u.scope}\` | ${r?.kind ?? 'unknown'} | ${r?.code !== undefined ? `\`${escapePipes(r.code)}\`` : '-'} | ${named !== '' ? escapePipes(named) : '-'} | ${r?.errors ?? '-'} |`,
      );
    }
    lines.push('');
  }

  // Left out on purpose (not failures): always listed with the reason, so a reader can see what
  // the scan does not cover. Older report.json files have no such field.
  const excluded = input.excludedByDesign ?? [];
  if (excluded.length > 0) {
    lines.push('## 対象外とした範囲と理由 / Excluded by design');
    lines.push('');
    lines.push(
      'これらは失敗ではなく、方針として見ていない範囲です / Not failures: left out on purpose, the same on every run.',
    );
    lines.push('');
    lines.push('| Scanner | Kind | Name | Reason | Seen in (this run) |');
    lines.push('|---|---|---|---|---|');
    for (const e of excluded) {
      const seen = e.scopes !== undefined && e.scopes.length > 0 ? e.scopes.map((s) => `\`${s}\``).join(', ') : '-';
      lines.push(
        `| ${escapePipes(e.scanner)} | ${e.kind} | \`${escapePipes(e.name)}\` | ${escapePipes(e.reason)} | ${seen} |`,
      );
    }
    lines.push('');
  }

  lines.push('## Findings');
  lines.push('');
  const shown = sortForReport(input.findings).filter((f) => f.diffState !== 'ignored');
  if (shown.length === 0) {
    lines.push('_No active findings._');
  } else {
    lines.push('| Band | Prio | Severity | State | Scanner | Rule | Location | Title |');
    lines.push('|---|---|---|---|---|---|---|---|');
    for (const f of shown) {
      lines.push(
        `| ${priorityBand(f.priority)} | ${f.priority} | ${f.severity} | ${f.diffState ?? '-'} | ${f.scanner} | \`${f.ruleId}\` | \`${loc(f)}\` | ${escapePipes(f.title)} |`,
      );
    }
  }
  lines.push('');

  if (input.resolved.length > 0) {
    lines.push('## Resolved since last scan');
    lines.push('');
    for (const r of input.resolved) {
      lines.push(`- \`${r.fingerprint}\` (${r.severity}, first seen ${r.firstSeen})`);
    }
    lines.push('');
  }

  lines.push('## Scanners');
  lines.push('');
  lines.push(`Run: ${input.scannersRun.length > 0 ? input.scannersRun.join(', ') : '(none)'}`);
  lines.push('');
  if ((input.scannerNotes ?? []).length > 0) {
    lines.push('Ran, with a note:');
    for (const n of input.scannerNotes ?? []) lines.push(`- \`${n.scanner}\`: ${n.note}`);
    lines.push('');
  }
  if (input.scannersSkipped.length > 0) {
    lines.push('Skipped:');
    for (const s of input.scannersSkipped) lines.push(`- \`${s.scanner}\`: ${s.reason}`);
    lines.push('');
  }
  // A failed scanner did NOT inspect its area (prior baseline carried forward); render it as
  // failed so the report never reads as "0 findings" for an area that was never checked.
  if (input.scannersFailed.length > 0) {
    lines.push('Failed (area not inspected; prior baseline carried forward):');
    for (const s of input.scannersFailed) lines.push(`- \`${s.scanner}\`: ${s.reason}`);
    lines.push('');
  }

  lines.push('## Notes');
  lines.push('');
  for (const n of input.crossCheckNotes ?? []) lines.push(`- ${n}`);
  for (const n of STANDING_NOTES) lines.push(`- ${n}`);
  lines.push('');

  return lines.join('\n');
}

function escapePipes(s: string): string {
  return s.replace(/\|/g, '\\|').replace(/\n/g, ' ');
}

// Single-file HTML report (SDD §7). No external resources (inline CSS, no CDN/fonts/scripts).
import { priorityBand } from '../core/priority.js';
import { isOpenHole } from '../core/diff.js';
import { type ReportInput, STANDING_NOTES, sortForReport } from './model.js';

function esc(s: string): string {
  return s
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function loc(f: { location: { path?: string; line?: number; url?: string } }): string {
  if (f.location.url) return f.location.url;
  if (f.location.path) return f.location.line ? `${f.location.path}:${f.location.line}` : f.location.path;
  return '-';
}

const CSS = `
:root{color-scheme:light dark}
body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;margin:2rem;line-height:1.5}
table{border-collapse:collapse;width:100%;margin:1rem 0;font-size:.9rem}
th,td{border:1px solid #8884;padding:.35rem .5rem;text-align:left}
th{background:#8882}
code{font-family:ui-monospace,SFMono-Regular,Menlo,monospace}
.sev-critical{color:#b00020;font-weight:600}.sev-high{color:#d35400;font-weight:600}
.sev-medium{color:#b7950b}.sev-low{color:#2e86c1}.sev-info{color:#7f8c8d}
.notes{background:#8881;padding:.5rem 1rem;border-radius:6px}
`;

export function renderHtml(input: ReportInput): string {
  const shown = sortForReport(input.findings).filter((f) => isOpenHole(f.diffState));
  const rows = shown
    .map(
      (f) =>
        `<tr><td>${esc(priorityBand(f.priority))}</td><td>${f.priority}</td>` +
        `<td class="sev-${esc(f.severity)}">${esc(f.severity)}</td><td>${esc(f.diffState ?? '-')}</td>` +
        `<td>${esc(f.scanner)}</td><td><code>${esc(f.ruleId)}</code></td>` +
        `<td><code>${esc(loc(f))}</code></td><td>${esc(f.title)}</td></tr>`,
    )
    .join('\n');
  const skipped =
    input.scannersSkipped.length > 0
      ? `<ul>${input.scannersSkipped.map((s) => `<li><code>${esc(s.scanner)}</code>: ${esc(s.reason)}</li>`).join('')}</ul>`
      : '<p>(none)</p>';
  // A failed scanner did NOT inspect its area and its prior baseline was carried forward —
  // it must be rendered as failed, never silently omitted (which would read as "0 findings").
  const failed =
    input.scannersFailed.length > 0
      ? `<ul>${input.scannersFailed.map((s) => `<li><code>${esc(s.scanner)}</code>: ${esc(s.reason)}</li>`).join('')}</ul>`
      : '<p>(none)</p>';
  const notes = [...(input.crossCheckNotes ?? []), ...STANDING_NOTES]
    .map((n) => `<li>${esc(n)}</li>`)
    .join('');

  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>secscan report — ${esc(input.profile)}</title>
<style>${CSS}</style></head>
<body>
<h1>secscan report — <code>${esc(input.profile)}</code></h1>
<p>Generated: ${esc(input.generatedAt)}</p>
<h2>Summary</h2>
<ul>
<li>New: ${input.counts.new}</li>
<li>Continuing: ${input.counts.continuing}</li>
<li>Ignored: ${input.counts.ignored}</li>
<li>Excluded (exclude_paths): ${input.counts.excluded ?? 0}</li>
<li>Resolved: ${input.counts.resolved}</li>
</ul>
<h2>Findings</h2>
${
  shown.length === 0
    ? '<p><em>No active findings.</em></p>'
    : `<table><thead><tr><th>Band</th><th>Prio</th><th>Severity</th><th>State</th><th>Scanner</th><th>Rule</th><th>Location</th><th>Title</th></tr></thead><tbody>
${rows}
</tbody></table>`
}
<h2>Scanners</h2>
<p>Run: ${input.scannersRun.length > 0 ? esc(input.scannersRun.join(', ')) : '(none)'}</p>
${
  (input.scannerNotes ?? []).length > 0
    ? `<p>Ran, with a note:</p><ul>${(input.scannerNotes ?? []).map((n) => `<li><code>${esc(n.scanner)}</code>: ${esc(n.note)}</li>`).join('')}</ul>`
    : ''
}
<p>Skipped:</p>
${skipped}
<p>Failed (area not inspected; prior baseline carried forward):</p>
${failed}
<h2>Notes</h2>
<div class="notes"><ul>${notes}</ul></div>
</body></html>
`;
}

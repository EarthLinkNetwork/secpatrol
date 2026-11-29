// One static HTML file for the dashboard (ADR-0008 §2, §3). CSS and JS are inline; nothing is
// loaded from outside. A CSP meta allows only the page's own script (by its sha256), so the
// browser too refuses network access and never runs the embedded data as a script. The data
// sits in one application/json block whose `<`, `>`, `&`, U+2028 and U+2029 are written as JSON
// unicode escapes, so no value can close the block. The script draws with DOM calls only.
import { createHash } from 'node:crypto';
import type { DashboardData } from './data.js';
import { CLIENT_JS } from './client.js';

/** JSON for the data block: no `<`, `>`, `&`, U+2028, U+2029 left as raw characters. */
export function embedJson(data: unknown): string {
  return JSON.stringify(data)
    .replace(/</g, '\\u003c')
    .replace(/>/g, '\\u003e')
    .replace(/&/g, '\\u0026')
    .replace(/\u2028/g, '\\u2028')
    .replace(/\u2029/g, '\\u2029');
}

export function scriptHash(js: string): string {
  return `sha256-${createHash('sha256').update(js, 'utf8').digest('base64')}`;
}

const CSS = `
:root{color-scheme:light;--bg:#ffffff;--fg:#1f2328;--muted:#59636e;--line:#d1d9e0;--panel:#f6f8fa;--warnbg:#fff8c5;--warnfg:#4d2d00;
--bad:#cf222e;--badbg:#ffebe9;--ok:#1a7f37;--okbg:#dafbe1;--mid:#9a6700;--midbg:#fff8c5;--unk:#59636e;--unkbg:#eef1f4;--link:#0969da;
--s1:#cf222e;--s2:#0969da;--s3:#9a6700;--s4:#1a7f37}
@media (prefers-color-scheme:dark){:root:not([data-theme="light"]){color-scheme:dark;--bg:#0d1117;--fg:#e6edf3;--muted:#9198a1;--line:#3d444d;--panel:#151b23;
--warnbg:#3b2e00;--warnfg:#f2cc60;--bad:#ff7b72;--badbg:#3c1618;--ok:#3fb950;--okbg:#12261e;--mid:#d29922;--midbg:#3b2e00;--unk:#9198a1;--unkbg:#212830;--link:#4493f8;
--s1:#ff7b72;--s2:#4493f8;--s3:#d29922;--s4:#3fb950}}
:root[data-theme="dark"]{color-scheme:dark;--bg:#0d1117;--fg:#e6edf3;--muted:#9198a1;--line:#3d444d;--panel:#151b23;
--warnbg:#3b2e00;--warnfg:#f2cc60;--bad:#ff7b72;--badbg:#3c1618;--ok:#3fb950;--okbg:#12261e;--mid:#d29922;--midbg:#3b2e00;--unk:#9198a1;--unkbg:#212830;--link:#4493f8;
--s1:#ff7b72;--s2:#4493f8;--s3:#d29922;--s4:#3fb950}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,"Hiragino Sans","Noto Sans JP",sans-serif}
main{max-width:1280px;margin:0 auto;padding:16px}
h1{font-size:1.4rem;margin:.2rem 0}
h2{font-size:1.1rem;margin:1.6rem 0 .5rem;padding-bottom:.25rem;border-bottom:1px solid var(--line)}
h3{font-size:1rem;margin:1rem 0 .4rem}
.muted{color:var(--muted)}
.warn{background:var(--warnbg);color:var(--warnfg);border:1px solid var(--line);border-radius:6px;padding:.6rem .8rem;margin:.6rem 0}
.big{font-size:1.15rem;font-weight:600}
.scroll{overflow-x:auto;max-width:100%}
table{border-collapse:collapse;width:100%;margin:.4rem 0;font-size:.85rem}
th,td{border:1px solid var(--line);padding:.3rem .45rem;text-align:left;vertical-align:top}
th{background:var(--panel);font-weight:600}
td.num,th.num{text-align:right;font-variant-numeric:tabular-nums}
code,.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:.82rem;word-break:break-all}
a{color:var(--link)}
.nowrap{white-space:nowrap;word-break:normal}
.tag{display:inline-block;border-radius:4px;padding:0 .35rem;font-size:.78rem;font-weight:600;white-space:nowrap}
.bad{color:var(--bad);background:var(--badbg)}.ok{color:var(--ok);background:var(--okbg)}
.mid{color:var(--mid);background:var(--midbg)}.unk{color:var(--unk);background:var(--unkbg)}
.sev-critical{color:var(--bad);font-weight:700}.sev-high{color:var(--bad)}.sev-medium{color:var(--mid)}.sev-low{color:var(--link)}.sev-info{color:var(--muted)}
.filters{display:flex;flex-wrap:wrap;gap:.5rem;align-items:end;margin:.5rem 0}
.filters label{display:flex;flex-direction:column;font-size:.78rem;color:var(--muted)}
select,input,button{font:inherit;color:var(--fg);background:var(--bg);border:1px solid var(--line);border-radius:6px;padding:.25rem .4rem}
button{cursor:pointer;background:var(--panel)}
button:disabled{opacity:.5;cursor:default}
tr.grp{cursor:pointer}tr.grp:hover td{background:var(--panel)}
tr.open td{background:var(--panel)}
.pager{display:flex;gap:.5rem;align-items:center;margin:.4rem 0}
details{margin:.3rem 0}summary{cursor:pointer}
.legend{display:flex;flex-wrap:wrap;gap:1rem;font-size:.8rem;margin:.3rem 0}
.legend span::before{content:"";display:inline-block;width:14px;height:3px;margin-right:4px;vertical-align:middle;background:currentColor}
svg.chart{width:100%;height:220px;border:1px solid var(--line);border-radius:6px;background:var(--panel)}
svg.chart text{fill:var(--muted);font-size:10px}
svg.chart line.grid{stroke:var(--line)}
.c1{color:var(--s1);stroke:var(--s1)}.c2{color:var(--s2);stroke:var(--s2)}.c3{color:var(--s3);stroke:var(--s3)}.c4{color:var(--s4);stroke:var(--s4)}
svg.chart path{fill:none;stroke-width:2}
@media (max-width:640px){main{padding:12px}th,td{padding:.25rem .3rem}}
`;

export function renderDashboardHtml(data: DashboardData): string {
  const js = CLIENT_JS;
  const csp = [
    "default-src 'none'",
    `script-src '${scriptHash(js)}'`,
    "style-src 'unsafe-inline'",
    'img-src data:',
    "base-uri 'none'",
    "form-action 'none'",
  ].join('; ');
  return [
    '<!doctype html>',
    '<html lang="ja">',
    '<head>',
    '<meta charset="utf-8">',
    `<meta http-equiv="Content-Security-Policy" content="${csp}">`,
    '<meta name="viewport" content="width=device-width, initial-scale=1">',
    '<meta name="robots" content="noindex,nofollow">',
    '<meta name="referrer" content="no-referrer">',
    '<meta http-equiv="x-dns-prefetch-control" content="off">',
    '<title>secpatrol dashboard</title>',
    `<style>${CSS}</style>`,
    '</head>',
    '<body>',
    '<main id="app"><h1>secpatrol dashboard</h1>',
    '<p class="warn">この画面には脆弱性の詳細（場所・種類・受け入れの理由）が入っています。公開の場所（public の repo・公開の Pages・誰でも見られる bucket）に置かないでください。</p>',
    '<noscript><p class="warn">この画面は JavaScript で描きます（外部への通信はしません）。</p></noscript>',
    '</main>',
    `<script type="application/json" id="data">${embedJson(data)}</script>`,
    `<script>${js}</script>`,
    '</body>',
    '</html>',
    '',
  ].join('\n');
}

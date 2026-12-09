// The dashboard's page script (ADR-0008 §3). Plain ES2020, no template literals (this file is a
// String.raw). It reads the embedded JSON block and draws with createElement / textContent /
// setAttribute only — never innerHTML — and links only https:// values. It makes no requests.
export const CLIENT_JS = String.raw`(function () {
'use strict';
var D = JSON.parse(document.getElementById('data').textContent);
var app = document.getElementById('app');
var SEVS = ['critical', 'high', 'medium', 'low', 'info'];
var STATES = ['new', 'continuing', 'ignored', 'excluded'];
var STATE_JA = { 'new': '新規', continuing: '継続', ignored: '受け入れ', excluded: '外した置き場' };
var CELL_JA = {
  ran: '回った', partial: '回った（一部の範囲を見られなかった）', skipped: '飛ばした', failed: '失敗した',
  disabled: '設定で止めている', 'not-implemented': 'この版に実装が無い', 'no-record': '記録が無い（報告の版が古い）', unreadable: '読めない'
};
var CELL_CLS = { ran: 'ok', partial: 'mid', skipped: 'bad', failed: 'bad', disabled: 'unk', 'not-implemented': 'unk', 'no-record': 'unk', unreadable: 'bad' };
var VERDICT_JA = { ok: '報告された抜け無しで回った', 'not-ran': '回っていない', unknown: '不明' };
var VERDICT_CLS = { ok: 'ok', 'not-ran': 'bad', unknown: 'unk' };
var HEALTH_JA = { ok: 'ok', partial: 'partial（飛ばした検査器か見られなかった範囲がある）', failed: 'failed（検査器が失敗した）' };
var PROGRESS_JA = {
  zero: '0 件', tasked: '0 に向けて対応中', stalled: '停滞あり', untriaged: '未着手あり',
  unknown: '不明（対応の件数を持つ記録が無い）', unverified: '確かめられない（0 件だが検査が完全でない）'
};
var PAGE = 100;

function el(tag, cls, kids) {
  var e = document.createElement(tag);
  if (cls) e.className = cls;
  if (kids !== undefined && kids !== null) add(e, kids);
  return e;
}
function add(parent, kids) {
  if (!Array.isArray(kids)) kids = [kids];
  for (var i = 0; i < kids.length; i++) {
    var k = kids[i];
    if (k === null || k === undefined) continue;
    // Only nodes this script made are appended; any other value from the data (an object where a
    // string was expected in a broken report) is drawn as text, never handed to the DOM as a node.
    if (typeof k === 'object' && typeof k.nodeType === 'number') parent.appendChild(k);
    else parent.appendChild(document.createTextNode(typeof k === 'object' ? JSON.stringify(k) : String(k)));
  }
  return parent;
}
function tag(text, cls) { return el('span', 'tag ' + cls, text); }
function num(v) { return v === null || v === undefined ? '-' : String(v); }
function td(v, cls) { return el('td', cls || null, v); }
function th(v, cls) { return el('th', cls || null, v); }
function tr(cells) { return el('tr', null, cells); }
function table(head, rows) {
  var t = el('table');
  var h = el('thead', null, tr(head.map(function (x) { return typeof x === 'string' ? th(x) : x; })));
  var b = el('tbody', null, rows);
  add(t, [h, b]);
  return el('div', 'scroll', t);
}
function linkOrText(u, text) {
  if (typeof u === 'string' && /^https:\/\/[^\s]+$/.test(u)) {
    var a = el('a', null, text || u);
    a.setAttribute('href', u);
    a.setAttribute('rel', 'noopener noreferrer');
    a.setAttribute('target', '_blank');
    return a;
  }
  return el('span', 'mono', u === null || u === undefined ? '-' : String(u));
}
// §1: a section that cannot be drawn (a broken report) shows one line and the next section still runs.
function guarded(name, fn) {
  try { fn(); } catch (e) {
    // console.error keeps a broken page visible to the browser test (it fails on any console error).
    console.error('secscan dashboard: section "' + name + '" could not be drawn');
    add(app, el('p', 'warn', '「' + name + '」の節は描けませんでした（報告の中身の形が違う profile があります）。'));
  }
}
function section(title) {
  var s = el('section');
  add(s, el('h2', null, title));
  app.appendChild(s);
  return s;
}
function opt(sel, value, label) {
  var o = el('option', null, label);
  o.value = value;
  sel.appendChild(o);
}
function labelled(text, control) { return el('label', null, [text, control]); }

// ---- header ----
add(app, el('p', 'muted', '作った時刻: ' + D.generatedAt + '（「' + D.staleDays + ' 日より古い」の判定はこの時刻で行う）'));
if (D.masked) add(app, el('p', 'warn', '--mask-ids で作った画面です。伏せたのは識別子（場所・URL・fingerprint・受け入れの理由・task の URL・ARN の account）だけで、どの種類の穴が何件あるかは分かります。'));
if (D.profileFilter) add(app, el('p', 'warn', '--profile で絞った画面です（' + D.profileFilter.join(', ') + '）。他の profile は判定に入っていません。'));

// ---- 1. documented checks ----
// The count is the documented list's length (data.ts DOCUMENTED_SCANNERS), never a number written here.
guarded('資料の検査', function () {
  var docName = '資料の ' + D.verdictSummary.total + ' 検査';
  var s = section(docName);
  add(s, el('p', 'big', docName + 'のうち ' + D.verdictSummary.ok + ' 個が、報告された抜け無しで回った'));
  var bad = D.verdicts.filter(function (v) { return v.status !== 'ok'; });
  if (bad.length > 0) {
    var ul = el('ul');
    bad.forEach(function (v) { add(ul, el('li', null, [el('b', null, v.scanner), ' — ', VERDICT_JA[v.status], v.reasons.length ? '：' + v.reasons.join(' / ') : ''])); });
    add(s, ul);
  }
  add(s, el('p', 'muted', '「全範囲」ではなく「報告された抜け無し」です（region・URL・path の設定が十分かは確かめていません）。判定に使った profile: ' +
    (D.profiles.map(function (p) { return p.name; }).join(', ') || '-') + (D.profileFilter ? '（一部の profile だけで判定）' : '')));
  add(s, table(['検査器', '判定', '抜け無しの profile', '対象外（設計で外したもの）', '理由'], D.verdicts.map(function (v) {
    return tr([td(el('b', null, v.scanner)), td(tag(VERDICT_JA[v.status], VERDICT_CLS[v.status])), td(v.okProfiles + ' / ' + v.enabledProfiles + ' profile', 'num'), td(String(v.excluded), 'num'), td(v.reasons.join(' / ') || '-')]);
  })));
});

// ---- 2. headline ----
guarded('見出し', function () {
  var s = section('見出し（profile ごと）');
  add(s, el('p', 'muted', '値は runs/index.json の見出しをそのまま出しています。「受け入れ（baseline）」は引き継いだ記録を含む数、「この回に見た受け入れ」はこの回の報告の数です。'));
  var rows = D.profiles.map(function (p) {
    var h = p.headline || {};
    var notes = [];
    if (!p.readable) notes.push(tag('読めない', 'bad'));
    if (p.stale) notes.push(tag('検査が止まっている（' + D.staleDays + ' 日より古い）', 'bad'));
    if (p.sameRun === false) notes.push(tag('報告と記録の回が違う（報告 ' + p.reportAt + '・記録 ' + p.recordAt + '）', 'mid'));
    p.problems.forEach(function (x) { notes.push(el('div', 'muted', x)); });
    if (p.missingFields.length) notes.push(el('div', 'muted', 'この回の報告には無い（版が古い）: ' + p.missingFields.join(', ')));
    return tr([
      td(el('b', null, p.name)), td(el('span', 'mono nowrap', num(h.asOf || p.reportAt))),
      td(h.health ? tag(HEALTH_JA[h.health] || h.health, h.health === 'ok' ? 'ok' : 'bad') : '-'),
      td(h.progress ? (PROGRESS_JA[h.progress] || h.progress) : '-'),
      td(num(h.holes), 'num'), td(num(h.tasked), 'num'), td(num(h.untriaged), 'num'), td(num(h.stalled), 'num'),
      td(num(h.ignored), 'num'), td(p.counts ? String(p.counts.ignored) : '-', 'num'), td(p.counts ? String(p.counts.excluded) : '-', 'num'),
      td(num(h.fixedTotal), 'num'), td(num(h.foundTotal), 'num'), td(p.counts ? String(p.counts['new']) : '-', 'num'),
      td(notes.length ? notes : '-')
    ]);
  });
  add(s, table(['profile', '最新の回', 'health', '状況', th('穴', 'num'), th('対応中', 'num'), th('未着手', 'num'), th('停滞', 'num'),
    th('受け入れ（baseline）', 'num'), th('この回に見た受け入れ', 'num'), th('この回に外した置き場', 'num'), th('修正できた累計', 'num'), th('見つかった累計', 'num'), th('この回の新規', 'num'), '注意'], rows));
  D.profiles.forEach(function (p) {
    var hasCarried = !!(p.carried && p.carried.length);
    if (!p.reconcile && !hasCarried) return;
    var d = el('details');
    if (p.reconcile) {
      var allOk = p.reconcile.every(function (r) { return r.ok; });
      add(d, el('summary', null, [p.name + ' の照合（この回の一覧 + 引き継ぎ = 見出し）: ', allOk ? tag('合っている', 'ok') : tag('数が合わない', 'bad')]));
      var NAMES = { holes: '穴', ignored: '受け入れ', tasked: 'task あり', stalled: '停滞' };
      add(d, table(['', th('この回の一覧', 'num'), th('引き継ぎ', 'num'), th('見出し', 'num'), ''], p.reconcile.map(function (r) {
        return tr([td(NAMES[r.name]), td(String(r.list), 'num'), td(String(r.carried), 'num'), td(num(r.headline), 'num'), td(r.ok ? tag('一致', 'ok') : tag('数が合わない', 'bad'))]);
      })));
    } else {
      // §5 stops only the reconcile when the report and the record are from different runs; the carried breakdown is the report's own.
      add(d, el('summary', null, [p.name + ' の引き継ぎ（報告 ' + p.reportAt + ' の時点）: ', tag('照合しない（報告と記録の回が違う・記録が読めない）', 'mid')]));
    }
    if (hasCarried) {
      add(d, el('p', 'muted', '引き継いだ指摘（報告 ' + p.reportAt + ' の時点・中身は前の回の報告にあります。題名・場所は baseline に無いので出せません）'));
      add(d, table(['検査器', '範囲', '重大度', th('穴', 'num'), th('受け入れ', 'num'), th('外した置き場', 'num'), th('task あり', 'num'), th('停滞', 'num')], p.carried.map(function (g) {
        return tr([td(g.scanner), td(el('span', 'mono', g.scope || '-')), td(g.severity), td(String(g.holes), 'num'), td(String(g.ignored), 'num'), td(String(g.excluded || 0), 'num'), td(String(g.tasked), 'num'), td(String(g.stalled), 'num')]);
      })));
    }
    add(s, d);
  });
});

// ---- 3. trend ----
guarded('日ごとの推移', function () {
  var s = section('日ごとの推移');
  var withTrend = D.profiles.filter(function (p) { return p.trend.length > 0; });
  if (withTrend.length === 0) { add(s, el('p', 'muted', '記録（runs/index.json）がありません。')); return; }
  var sel = el('select');
  withTrend.forEach(function (p) { opt(sel, p.name, p.name); });
  add(s, el('div', 'filters', labelled('profile', sel)));
  var box = el('div');
  add(s, box);
  var SERIES = [['holes', '穴', 'c1'], ['ignored', '受け入れ', 'c2'], ['stalled', '停滞', 'c3'], ['fixedTotal', '修正できた累計', 'c4']];
  function draw() {
    while (box.firstChild) box.removeChild(box.firstChild);
    var p = withTrend.filter(function (x) { return x.name === sel.value; })[0];
    var days = p.trend;
    var NS = 'http://www.w3.org/2000/svg';
    var W = 800, H = 220, L = 40, R = 10, T = 10, B = 24;
    var max = 1;
    days.forEach(function (d) { SERIES.forEach(function (sr) { if (d[sr[0]] !== null && d[sr[0]] > max) max = d[sr[0]]; }); });
    var svg = document.createElementNS(NS, 'svg');
    svg.setAttribute('class', 'chart');
    svg.setAttribute('viewBox', '0 0 ' + W + ' ' + H);
    svg.setAttribute('preserveAspectRatio', 'none');
    svg.setAttribute('role', 'img');
    svg.setAttribute('aria-label', p.name + ' の日ごとの推移');
    function x(i) { return days.length === 1 ? (L + W - R) / 2 : L + (W - L - R) * i / (days.length - 1); }
    function y(v) { return T + (H - T - B) * (1 - v / max); }
    [0, 0.5, 1].forEach(function (f) {
      var ln = document.createElementNS(NS, 'line');
      ln.setAttribute('class', 'grid');
      ln.setAttribute('x1', String(L)); ln.setAttribute('x2', String(W - R));
      ln.setAttribute('y1', String(y(max * f))); ln.setAttribute('y2', String(y(max * f)));
      svg.appendChild(ln);
      var t = document.createElementNS(NS, 'text');
      t.setAttribute('x', '2'); t.setAttribute('y', String(y(max * f) + 3));
      t.textContent = String(Math.round(max * f));
      svg.appendChild(t);
    });
    SERIES.forEach(function (sr) {
      var d = '', pen = false;
      days.forEach(function (day, i) {
        var v = day[sr[0]];
        if (v === null) { pen = false; return; }
        d += (pen ? ' L' : ' M') + x(i).toFixed(1) + ' ' + y(v).toFixed(1);
        pen = true;
      });
      if (!d) return;
      var path = document.createElementNS(NS, 'path');
      path.setAttribute('d', d.trim());
      path.setAttribute('class', sr[2]);
      svg.appendChild(path);
    });
    if (days.length > 0) {
      [0, days.length - 1].forEach(function (i) {
        var t = document.createElementNS(NS, 'text');
        t.setAttribute('x', String(Math.max(L, x(i) - 30))); t.setAttribute('y', String(H - 6));
        t.textContent = days[i].day;
        svg.appendChild(t);
      });
    }
    add(box, svg);
    add(box, el('div', 'legend', SERIES.map(function (sr) { return el('span', sr[2], sr[1]); })));
    add(box, el('p', 'muted', '対応の件数を持たない古い記録の日は線を切っています（0 としては描きません）。新規はその日の全部の回の合計です。'));
    add(box, table(['日（UTC）', th('回', 'num'), th('穴', 'num'), th('受け入れ', 'num'), th('停滞', 'num'), th('修正できた累計', 'num'), th('新規（日の合計）', 'num')],
      days.slice().reverse().map(function (d) {
        return tr([td(d.day), td(String(d.runs), 'num'), td(num(d.holes), 'num'), td(num(d.ignored), 'num'), td(num(d.stalled), 'num'), td(num(d.fixedTotal), 'num'), td(String(d['new']), 'num')]);
      })));
  }
  sel.addEventListener('change', draw);
  draw();
});

// ---- 4. scanners ----
guarded('検査器', function () {
  var s = section('検査器ごとの状態（最新の回）');
  add(s, el('p', 'muted', '止めている・回っていない検査器も全部出しています。失敗・飛ばしの理由は secpatrol が書いた前半（最初の「: 」より前）と種類だけです。検査器の出力（stderr）の中身は CI の log か report.json を見てください。'));
  var head = ['検査器'].concat(D.profiles.map(function (p) { return p.name; }));
  add(s, table(head, D.scanners.map(function (sc) {
    var cells = [td([el('b', null, sc.id), sc.documented ? '' : el('div', 'muted', '資料の ' + D.verdictSummary.total + ' 検査の外')])];
    D.profiles.forEach(function (p) {
      var c = p.cells[sc.id];
      var kids = [tag(CELL_JA[c.state] || c.state, CELL_CLS[c.state] || 'unk')];
      if (c.state === 'partial') kids.push(el('div', null, '見られなかった範囲 ' + c.uninspected + ' 件'));
      if (c.executedChecks !== undefined) kids.push(el('div', 'muted', '検査の数 ' + c.executedChecks));
      if (c.note) kids.push(el('div', 'muted', c.note));
      if (c.category) kids.push(el('div', 'muted', c.category + ': ' + c.head));
      cells.push(td(kids));
    });
    return tr(cells);
  })));
  D.profiles.forEach(function (p) {
    if (!p.uninspected.length && !p.excluded.length && !p.crossCheckNotes.length) return;
    var d = el('details');
    add(d, el('summary', null, p.name + ': 見られなかった範囲 ' + p.uninspected.length + ' 件・対象外 ' + p.excluded.length + ' 件'));
    if (p.uninspected.length) {
      add(d, el('h3', null, '見られなかった範囲（この回は前の回の記録を引き継いだ）'));
      add(d, table(['検査器', '範囲', '理由の種類', 'IAM の action', 'API', 'code', th('error', 'num'), '例（伏せ字済み）'], p.uninspected.map(function (u) {
        return tr([td(u.scanner), td(el('span', 'mono', u.scope)), td(u.kind || '-'), td(el('span', 'mono', u.actions.join(', ') || '-')), td(el('span', 'mono', u.operations.join(', ') || '-')), td(u.code || '-'), td(num(u.errors), 'num'), td(el('span', 'mono', u.sample || '-'))]);
      })));
    }
    if (p.excluded.length) {
      add(d, el('h3', null, '対象外（設計で外したもの・毎回同じ）'));
      add(d, table(['検査器', '種類', '名前', '理由', '見えた範囲'], p.excluded.map(function (e) {
        return tr([td(e.scanner), td(e.kind), td(el('span', 'mono', e.name)), td(e.reason), td(el('span', 'mono', e.scopes.join(', ') || '-'))]);
      })));
    }
    if (p.crossCheckNotes.length) {
      add(d, el('h3', null, '突き合わせの注記'));
      add(d, el('ul', null, p.crossCheckNotes.map(function (n) { return el('li', null, n); })));
    }
    add(s, d);
  });
});

// ---- 4b. excluded paths (ADR-0011) ----
guarded('外した置き場', function () {
  var s = section('外した置き場（exclude_paths）');
  add(s, el('p', 'muted', 'この置き場の指摘は「穴」の数にも通知にも入りません。「新しい」の列は、この回に初めて見えた指摘です（外した置き場でも見てください）。'));
  D.profiles.forEach(function (p) {
    if (!p.excludedPaths) { add(s, el('p', 'muted', p.name + ': この版の報告には無い（古い版の報告）。')); return; }
    var sm = p.excludedPathsSummary;
    if (sm && sm.overHalf) add(s, el('p', 'warn', p.name + ': 外した件数 ' + sm.excluded + ' が、repo を見る検査器の指摘 ' + sm.repoFindings + ' 件の半分を超えています。わざと脆弱にした試験用のコードなどを外しているなら、このままで構いません。そうでなければ、外した置き場を見直してください。'));
    if (sm && sm.returned > 0) add(s, el('p', 'warn', p.name + ': 外しを解いて穴に戻った件数 ' + sm.returned + '（「新しい」とは知らされていません）。'));
    if (!p.excludedPaths.length) { add(s, el('p', 'muted', p.name + ': 外す置き場の設定はありません。')); return; }
    add(s, el('h3', null, p.name));
    add(s, table(['glob', '理由', th('件数', 'num'), th('新しい', 'num'), th('critical', 'num'), th('high', 'num'), th('medium', 'num'), th('low', 'num'), th('info', 'num'), '検査器ごと'], p.excludedPaths.map(function (r) {
      var by = Object.keys(r.byScanner).sort().map(function (k) { return k + ' ' + r.byScanner[k]; }).join(', ');
      return tr([td(el('span', 'mono', r.glob)), td(r.reason), td(String(r.total), 'num'), td(String(r.newCount), 'num'),
        td(String(r.bySeverity.critical || 0), 'num'), td(String(r.bySeverity.high || 0), 'num'), td(String(r.bySeverity.medium || 0), 'num'),
        td(String(r.bySeverity.low || 0), 'num'), td(String(r.bySeverity.info || 0), 'num'), td(by || '-')]);
    })));
  });
});

// ---- 5. findings ----
guarded('指摘', function () {
  var s = section('指摘');
  var limited = D.profiles.filter(function (p) { return p.findingsShown < p.findingsTotal; });
  limited.forEach(function (p) { add(s, el('p', 'warn', p.name + ': ' + p.findingsTotal + ' 件中 ' + p.findingsShown + ' 件だけ載せた（--max-findings ' + D.maxFindings + '）。まとめの件数は全件で数えています。')); });
  var byGroup = D.groups.map(function () { return []; });
  D.findings.forEach(function (f, i) { byGroup[f.g].push(i); });

  function mkSelect(label, values, labels) {
    var sel = el('select');
    opt(sel, '', 'すべて');
    values.forEach(function (v, i) { opt(sel, v, labels ? labels[i] : v); });
    return { sel: sel, node: labelled(label, sel) };
  }
  function uniq(a) { var m = {}; var out = []; a.forEach(function (x) { if (!m[x]) { m[x] = 1; out.push(x); } }); return out.sort(); }
  var fSev = mkSelect('重大度', SEVS);
  var fProf = mkSelect('profile', D.profiles.map(function (p) { return p.name; }));
  var fScan = mkSelect('検査器', uniq(D.groups.map(function (g) { return g.scanner; })));
  var fState = mkSelect('状態', STATES, STATES.map(function (x) { return STATE_JA[x]; }));
  var fTask = mkSelect('修正の作業（穴だけ）', ['has', 'none', 'stalled'], ['task あり', 'task なし', '停滞']);
  var fRule = el('input'); fRule.setAttribute('type', 'search'); fRule.setAttribute('placeholder', 'ruleId に含む');
  var fText = el('input'); fText.setAttribute('type', 'search'); fText.setAttribute('placeholder', '題名・ruleId・場所');
  add(s, el('div', 'filters', [fSev.node, fProf.node, fScan.node, fState.node, fTask.node, labelled('ruleId', fRule), labelled('文字で探す', fText)]));
  var info = el('p', 'muted');
  var box = el('div');
  add(s, [info, box]);
  var page = 0, open = -1, openPage = 0;

  function cellCount(c, st) {
    var t = fTask.sel.value;
    if (!t) return c[0];
    if (st === 'ignored' || st === 'excluded') return 0;
    if (t === 'has') return c[1];
    if (t === 'none') return c[0] - c[1];
    return c[2];
  }
  function groupCount(g) {
    if (fProf.sel.value && g.profile !== fProf.sel.value) return 0;
    if (fScan.sel.value && g.scanner !== fScan.sel.value) return 0;
    if (fRule.value && g.ruleId.indexOf(fRule.value) < 0) return 0;
    var n = 0;
    for (var k in g.cells) {
      var parts = k.split('|');
      if (fState.sel.value && parts[0] !== fState.sel.value) continue;
      if (fSev.sel.value && parts[1] !== fSev.sel.value) continue;
      n += cellCount(g.cells[k], parts[0]);
    }
    return n;
  }
  function findingOk(f) {
    var g = D.groups[f.g];
    if (fProf.sel.value && g.profile !== fProf.sel.value) return false;
    if (fScan.sel.value && g.scanner !== fScan.sel.value) return false;
    if (fRule.value && g.ruleId.indexOf(fRule.value) < 0) return false;
    if (fState.sel.value && f.st !== fState.sel.value) return false;
    if (fSev.sel.value && f.sev !== fSev.sel.value) return false;
    var t = fTask.sel.value;
    if (t) {
      if (f.st === 'ignored' || f.st === 'excluded') return false;
      if (t === 'has' && !f.task) return false;
      if (t === 'none' && f.task) return false;
      if (t === 'stalled' && !(f.task && f.task.stalled)) return false;
    }
    var q = fText.value.toLowerCase();
    if (q && (f.title + ' ' + g.ruleId + ' ' + f.loc).toLowerCase().indexOf(q) < 0) return false;
    return true;
  }
  function pager(cur, total, onGo) {
    var pages = Math.max(1, Math.ceil(total / PAGE));
    var prev = el('button', null, '前へ'); prev.disabled = cur <= 0;
    var next = el('button', null, '次へ'); next.disabled = cur >= pages - 1;
    prev.addEventListener('click', function (e) { e.stopPropagation(); onGo(cur - 1); });
    next.addEventListener('click', function (e) { e.stopPropagation(); onGo(cur + 1); });
    return el('div', 'pager', [prev, (cur + 1) + ' / ' + pages + ' ページ（' + total + ' 件）', next]);
  }
  function findingTable(idx) {
    return table(['重大度', th('priority', 'num'), '状態', 'ruleId', '題名', '場所', '範囲・package', '初めて見た', '修正の作業', '受け入れ', '注記'], idx.map(function (i) {
      var f = D.findings[i];
      var g = D.groups[f.g];
      var task = '-';
      if (f.task) task = el('div', null, [linkOrText(f.task.url, 'task'), el('div', 'muted', '開始 ' + f.task.since + (f.task.due ? '・期限 ' + f.task.due : '')), f.task.stalled ? tag('停滞', 'bad') : null]);
      var acc = f.acc.length ? f.acc.map(function (x) { return '#' + x; }).join(', ') : '-';
      var extra = [];
      if (f.kev) extra.push(tag('KEV', 'bad'));
      if (f.epss !== null) extra.push(el('div', 'muted', 'EPSS ' + f.epss));
      if (f.msg) extra.push(el('div', null, f.msg));
      f.notes.forEach(function (n) { extra.push(el('div', 'muted', n)); });
      return tr([
        td(el('span', 'sev-' + f.sev, f.sev)), td(String(f.pr), 'num'), td(STATE_JA[f.st] || f.st),
        td(el('span', 'mono', g.ruleId)), td(f.title), td(f.url ? linkOrText(f.url) : el('span', 'mono', f.loc || '-')),
        td([f.scope ? el('div', 'mono', f.scope) : null, f.pkg ? el('div', 'mono', f.pkg) : null]),
        td(el('span', 'mono', f.firstSeen || '-')), td(task), td(acc), td(extra.length ? extra : '-')
      ]);
    }));
  }
  // Redraws after a filter change or a click run outside guarded(); a broken value shows one line instead of an empty list.
  function render() {
    try { renderList(); } catch (e) {
      console.error('secscan dashboard: the findings list could not be drawn');
      while (box.firstChild) box.removeChild(box.firstChild);
      add(box, el('p', 'warn', '指摘の一覧は描けませんでした（報告の中身の形が違う profile があります）。'));
    }
  }
  function renderList() {
    while (box.firstChild) box.removeChild(box.firstChild);
    if (fText.value) {
      var hits = [];
      for (var i = 0; i < D.findings.length; i++) if (findingOk(D.findings[i])) hits.push(i);
      info.textContent = '文字で探す時は、画面に載せた指摘だけを探します（' + hits.length + ' 件）。';
      if (page * PAGE >= hits.length) page = 0;
      add(box, pager(page, hits.length, function (p) { page = p; render(); }));
      add(box, findingTable(hits.slice(page * PAGE, page * PAGE + PAGE)));
      return;
    }
    var rows = [];
    var total = 0;
    D.groups.forEach(function (g, gi) { var n = groupCount(g); if (n > 0) { rows.push([gi, n]); total += n; } });
    info.textContent = '種類ごとのまとめ: ' + rows.length + ' 種類・' + total + ' 件（行を押すと個々の指摘を ' + PAGE + ' 件ずつ出します）。';
    if (page * PAGE >= rows.length) page = 0;
    add(box, pager(page, rows.length, function (p) { page = p; render(); }));
    var trs = [];
    rows.slice(page * PAGE, page * PAGE + PAGE).forEach(function (r) {
      var g = D.groups[r[0]];
      var bySev = SEVS.map(function (sv) { var n = 0; STATES.forEach(function (st) { var c = g.cells[st + '|' + sv]; if (c) n += c[0]; }); return n; });
      var byState = STATES.map(function (st) { var n = 0; SEVS.forEach(function (sv) { var c = g.cells[st + '|' + sv]; if (c) n += c[0]; }); return n; });
      var stalled = 0, tasked = 0, holes = 0;
      for (var k in g.cells) { if (k.indexOf('ignored|') === 0) continue; holes += g.cells[k][0]; tasked += g.cells[k][1]; stalled += g.cells[k][2]; }
      var row = tr([td(g.profile), td(g.scanner), td(el('span', 'mono', g.ruleId)), td(String(r[1]), 'num'),
        td(SEVS.map(function (sv, i) { return bySev[i] ? el('div', 'sev-' + sv, sv + ' ' + bySev[i]) : null; })),
        td(STATES.map(function (st, i) { return byState[i] ? el('div', null, STATE_JA[st] + ' ' + byState[i]) : null; })),
        td(String(holes - tasked), 'num'), td(stalled ? tag(String(stalled), 'bad') : '0', 'num'), td(String(g.maxPriority), 'num'),
        td(g.shown < g.total ? g.shown + ' / ' + g.total : String(g.total), 'num')]);
      row.className = 'grp' + (open === r[0] ? ' open' : '');
      row.addEventListener('click', function () { open = open === r[0] ? -1 : r[0]; openPage = 0; render(); });
      trs.push(row);
      if (open === r[0]) {
        var idx = byGroup[r[0]].filter(function (i) { return findingOk(D.findings[i]); });
        if (openPage * PAGE >= idx.length) openPage = 0;
        var cell = el('td');
        cell.setAttribute('colspan', '10');
        add(cell, [pager(openPage, idx.length, function (p) { openPage = p; render(); }), findingTable(idx.slice(openPage * PAGE, openPage * PAGE + PAGE))]);
        trs.push(tr([cell]));
      }
    });
    add(box, table(['profile', '検査器', 'ruleId', th('件数', 'num'), '重大度', '状態', th('task なし', 'num'), th('停滞', 'num'), th('最大 priority', 'num'), th('載せた / 全部', 'num')], trs));
  }
  [fSev.sel, fProf.sel, fScan.sel, fState.sel, fTask.sel].forEach(function (x) { x.addEventListener('change', function () { page = 0; open = -1; render(); }); });
  [fRule, fText].forEach(function (x) { x.addEventListener('input', function () { page = 0; open = -1; render(); }); });
  render();
});

// ---- 6. acceptance ----
guarded('受け入れ', function () {
  var s = section('受け入れの規則と期限');
  if (D.acceptance.length === 0) { add(s, el('p', 'muted', '受け入れの規則はありません（または報告の版が古い）。')); return; }
  add(s, el('p', 'muted', '期限の近い順。当たり = この回に保存した baseline（引き継ぎを含む）で、この規則に当たった件数。期限切れの規則はもう効いていません。'));
  var MARK = { expired: ['期限切れ（もう効いていない）', 'bad'], within7: ['7 日以内', 'bad'], within14: ['14 日以内', 'mid'], none: ['期限なし', 'unk'], ok: ['', ''] };
  add(s, table(['profile', '#', '書き方', 'ruleId', '対象', '理由', '期限', '', th('当たり', 'num')], D.acceptance.map(function (r) {
    var m = MARK[r.mark];
    return tr([td(r.profile), td('#' + r.index, 'num'), td(r.kind), td(el('span', 'mono', r.ruleId || '-')), td(el('span', 'mono', r.target)), td(r.reason),
      td(el('span', 'mono', r.expires === null ? '-' : r.expires + (r.daysLeft !== null && r.daysLeft >= 0 ? '（あと ' + r.daysLeft + ' 日）' : ''))),
      td(m[0] ? tag(m[0], m[1]) : ''),
      td(r.hits === 0 && r.hitsExcluded > 0 ? [String(r.hits), el('div', 'muted', '0 件の理由: 置き場ごと外した指摘に ' + r.hitsExcluded + ' 件当たっていた（外す方が先）')] : String(r.hits), 'num')]);
  })));
});

// ---- notes ----
guarded('注記', function () {
  var s = section('いつも出す注記');
  add(s, el('ul', null, D.standingNotes.map(function (n) { return el('li', null, n); })));
});
})();
`;

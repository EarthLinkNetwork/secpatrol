// secpatrol admin UI (docs/specs/admin-ui-min.md §3.1). A small hash-routed single page that builds the
// same DOM and class names as the mock (docs/mocks/admin-ui/app.js), so the mock's styles.css applies.
// Data is set with textContent only, never parsed as HTML (G-7).
(function () {
  'use strict';

  // Catalogs from /assets/i18n.js (admin-ui/i18n/*.json): the mock's en/ja text for the kept elements, plus
  // the admin-only keys (`admin.*`) in both (§5.2).
  var CAT = window.SECPATROL_ADMIN_I18N || { en: {} };
  var LOCALES = [['en', 'English'], ['ja', '日本語']];
  var LOCALE_KEY = 'secpatrol-admin.locale';
  function readLocale() {
    try { var v = localStorage.getItem(LOCALE_KEY); if (v && CAT[v]) return v; } catch (e) { /* storage blocked */ }
    var langs = (navigator.languages && navigator.languages.length ? navigator.languages : [navigator.language || 'en']);
    for (var i = 0; i < langs.length; i++) { var base = String(langs[i] || '').toLowerCase().split('-')[0]; if (CAT[base]) return base; }
    return 'en';
  }
  var locale = readLocale();
  var LANGUAGE_IDS = ['javascript', 'typescript', 'php', 'python', 'java', 'go', 'terraform', 'ruby', 'csharp', 'kotlin', 'rust'];
  var SCOPE_IDS = ['codeBugs', 'leaks', 'parts', 'infraCode'];
  var WIZ_STEPS = ['source', 'components', 'scope', 'review'];

  var SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];

  function has(cat, key) { return !!cat && Object.prototype.hasOwnProperty.call(cat, key); }
  function t(key, vars) {
    var s = has(CAT[locale], key) ? CAT[locale][key] : has(CAT.en, key) ? CAT.en[key] : key;
    if (vars) s = s.replace(/\{(\w+)\}/g, function (m, k) { return vars[k] === undefined || vars[k] === null ? m : String(vars[k]); });
    return s;
  }
  function fmtNum(n) { return new Intl.NumberFormat(locale).format(n); }
  /** Sets <html lang> and the page title (§5.2). */
  function applyLocale() {
    document.documentElement.lang = locale;
    document.documentElement.dir = 'ltr';
    document.title = t('app.title');
  }
  function setLocale(tag) {
    if (!CAT[tag]) return;
    locale = tag;
    try { localStorage.setItem(LOCALE_KEY, tag); } catch (e) { /* storage blocked: keep in memory */ }
    applyLocale();
    render();
  }

  function h(tag, attrs) {
    var el = document.createElement(tag);
    if (attrs) {
      Object.keys(attrs).forEach(function (k) {
        var v = attrs[k];
        if (v === null || v === undefined || v === false) return;
        if (k === 'class') el.className = v;
        else if (k === 'text') el.textContent = v;
        else if (k.indexOf('on') === 0 && typeof v === 'function') el.addEventListener(k.slice(2), v);
        else el.setAttribute(k, v === true ? '' : String(v));
      });
    }
    function add(kid) {
      if (kid === null || kid === undefined || kid === false) return;
      if (Array.isArray(kid)) { kid.forEach(add); return; }
      el.appendChild(typeof kid === 'object' && typeof kid.nodeType === 'number' ? kid : document.createTextNode(String(kid)));
    }
    for (var i = 2; i < arguments.length; i++) add(arguments[i]);
    return el;
  }
  function clear(el) { while (el.firstChild) el.removeChild(el.firstChild); }
  var fieldSeq = 0;
  function field(label, control, help, error) {
    var id = control.id || ('f' + (++fieldSeq));
    control.id = id;
    return h('div', { class: 'field' + (error ? ' has-error' : '') },
      h('label', { for: id, text: label }), control,
      help ? h('p', { class: 'help', text: help }) : null,
      error ? h('p', { class: 'error', role: 'alert', text: error }) : null);
  }
  function code(text) { return h('code', { text: text }); }
  function toast(msg, kind) {
    var host = document.getElementById('toasts');
    var el = h('div', { class: 'toast ' + (kind || ''), role: 'status' }, msg);
    host.appendChild(el);
    setTimeout(function () { el.classList.add('out'); setTimeout(function () { el.remove(); }, 300); }, 3200);
  }
  function brand() {
    return h('div', { class: 'auth-brand' }, h('span', { class: 'logo' }, 'sp'), h('span', { text: 'secpatrol' }));
  }
  function select(options, value, onchange, attrs) {
    var a = { onchange: function (e) { onchange(e.target.value); } };
    Object.keys(attrs || {}).forEach(function (k) { a[k] = attrs[k]; });
    var el = h('select', a, options.map(function (o) { return h('option', { value: o[0] }, o[1]); }));
    el.value = value;
    return el;
  }
  /** The locale picker of the mock (`localePicker()`), with the two shipped locales only. */
  function localePicker(id) {
    return select(LOCALES, locale, setLocale, { id: id || 'locale-picker', 'aria-label': t('settings.uiLanguage') });
  }

  // ---------------------------------------------------------------- API

  var S = { session: null, loginCsrf: null, setupNeeded: false, lockedUntil: 0 };

  function api(method, path, body, csrf) {
    var init = { method: method, credentials: 'same-origin', headers: {} };
    if (body !== undefined) { init.headers['Content-Type'] = 'application/json'; init.body = JSON.stringify(body); }
    if (csrf) init.headers['X-CSRF-Token'] = csrf;
    return fetch(path, init).then(function (r) {
      return r.json().catch(function () { return {}; }).then(function (data) { return { status: r.status, data: data }; });
    });
  }
  function loadSetup() {
    return api('GET', '/api/setup').then(function (r) {
      S.setupNeeded = r.status === 200 && r.data.needed === true;
      S.loginCsrf = r.status === 200 ? r.data.csrf : null;
    });
  }
  function loadSession() {
    return api('GET', '/api/session').then(function (r) { S.session = r.status === 200 ? r.data : null; });
  }

  // ---------------------------------------------------------------- screens: auth

  function screenLogin() {
    var email = '', pw = '', err = null;
    var wrap = h('div', { class: 'auth' });
    function draw() {
      clear(wrap);
      var locked = S.lockedUntil > Date.now();
      var form = h('form', { class: 'auth-card', onsubmit: function (e) {
        e.preventDefault();
        if (S.lockedUntil > Date.now()) return;
        if (!email || !pw) { err = t('auth.errRequired'); draw(); return; }
        api('POST', '/api/login', { email: email, password: pw }, S.loginCsrf).then(function (r) {
          if (r.status === 200) {
            pw = '';
            return loadSession().then(function () {
              location.hash = '#/projects';
              if (S.session) toast(t('auth.welcome', { name: S.session.user.name }));
            });
          }
          if (r.status === 429) {
            var s = Number(r.data.retryAfter) || 60;
            S.lockedUntil = Date.now() + s * 1000;
            err = t('auth.errLocked', { s: s });
            setTimeout(function () { if (wrap.isConnected) { err = null; draw(); } }, s * 1000 + 50);
          } else if (r.status === 401) err = t('auth.errInvalid');
          else if (r.status === 403) { err = t('admin.errInternal'); return loadSetup().then(draw); }
          else err = t('admin.errInternal');
          draw();
        });
      } },
      brand(),
      h('h1', { text: t('auth.signInTitle') }),
      h('p', { class: 'muted', text: t('auth.signInSub') }),
      err ? h('div', { class: 'alert error', role: 'alert' }, err) : null,
      field(t('auth.email'), h('input', { type: 'email', autocomplete: 'username', value: email, oninput: function (e) { email = e.target.value; } })),
      field(t('auth.password'), h('input', { type: 'password', autocomplete: 'current-password', value: pw, oninput: function (e) { pw = e.target.value; } })),
      h('button', { class: 'btn primary block', type: 'submit', disabled: locked || null }, t('auth.signIn')),
      h('p', { class: 'help', text: t('auth.rateLimitNote') }),
      h('div', { class: 'auth-foot' }, S.setupNeeded ? h('a', { href: '#/setup', text: t('auth.goSetup') }) : null, localePicker('login-locale')));
      wrap.appendChild(form);
    }
    draw();
    return wrap;
  }

  function screenSetup() {
    var st = { token: '', name: '', email: '', pw: '', pw2: '', errors: {} };
    var wrap = h('div', { class: 'auth' });
    function draw() {
      clear(wrap);
      if (!S.setupNeeded) {
        wrap.appendChild(h('div', { class: 'auth-card' },
          h('h1', { text: t('setup.title') }),
          h('div', { class: 'alert info' }, t('setup.alreadyDone')),
          h('div', { class: 'row' }, h('a', { class: 'btn primary', href: '#/login' }, t('auth.signIn')))));
        return;
      }
      var e = st.errors;
      function mk(k, type, ac) { return h('input', { type: type, autocomplete: ac, value: st[k], oninput: function (ev) { st[k] = ev.target.value; } }); }
      wrap.appendChild(h('form', { class: 'auth-card', onsubmit: function (ev) {
        ev.preventDefault();
        st.errors = {};
        if (!/^SETUP-[A-Z0-9]{4}-[A-Z0-9]{4}$/.test(st.token.trim())) st.errors.token = t('setup.errToken');
        if (!st.name.trim()) st.errors.name = t('common.required');
        if (!/^[^@\s]+@[^@\s]+$/.test(st.email.trim())) st.errors.email = t('setup.errEmail');
        if (st.pw.length < 12) st.errors.pw = t('setup.errPwLen');
        if (st.pw !== st.pw2) st.errors.pw2 = t('setup.errPwMatch');
        if (Object.keys(st.errors).length) { draw(); return; }
        api('POST', '/api/setup', { token: st.token.trim(), name: st.name.trim(), email: st.email.trim(), password: st.pw }, S.loginCsrf).then(function (r) {
          if (r.status === 201) {
            st.pw = ''; st.pw2 = ''; S.setupNeeded = false;
            return loadSession().then(function () { location.hash = '#/projects'; toast(t('setup.done')); });
          }
          if (r.status === 409) { S.setupNeeded = false; draw(); return; }
          if (r.status === 400) {
            (r.data.fields || []).forEach(function (f) {
              if (f === 'name') st.errors.name = t('common.required');
              if (f === 'email') st.errors.email = t('setup.errEmail');
              if (f === 'password') st.errors.pw = t('setup.errPwLen');
            });
          } else if (r.status === 429) st.errors.token = t('auth.errLocked', { s: Number(r.data.retryAfter) || 60 });
          else if (r.status === 403 && r.data.error === 'invalid_token') st.errors.token = t('setup.errToken');
          else { st.errors.token = t('admin.errInternal'); return loadSetup().then(draw); }
          draw();
        });
      } },
      brand(),
      h('h1', { text: t('setup.title') }),
      h('p', { class: 'muted', text: t('setup.sub') }),
      h('ol', { class: 'steps' }, h('li', { text: t('setup.step1') }), h('li', null, t('setup.step2'), ' ', code('docker compose logs admin')), h('li', { text: t('setup.step3') })),
      field(t('setup.token'), mk('token', 'text', 'one-time-code'), t('setup.tokenHelp'), e.token),
      field(t('users.name'), mk('name', 'text', 'name'), null, e.name),
      field(t('auth.email'), mk('email', 'email', 'username'), null, e.email),
      field(t('auth.password'), mk('pw', 'password', 'new-password'), t('setup.pwHelp'), e.pw),
      field(t('setup.pwConfirm'), mk('pw2', 'password', 'new-password'), null, e.pw2),
      h('button', { class: 'btn primary block', type: 'submit' }, t('setup.create')),
      h('div', { class: 'auth-foot' }, h('a', { href: '#/login', text: t('setup.backToLogin') }), localePicker('setup-locale'))));
    }
    draw();
    return wrap;
  }

  // ---------------------------------------------------------------- shell and signed-in screens

  function signOut() {
    api('POST', '/api/logout', {}, S.session && S.session.csrf).then(function () {
      S.session = null;
      return loadSetup();
    }).then(function () { location.hash = '#/login'; toast(t('auth.signedOut')); });
  }

  function shell(route, content) {
    var top = h('header', { class: 'topbar' },
      h('a', { class: 'brand', href: '#/projects' }, h('span', { class: 'logo', 'aria-hidden': 'true' }, 'sp'), h('span', { text: 'secpatrol' })),
      h('div', { class: 'top-right' }, localePicker(), h('button', { class: 'btn ghost', type: 'button', onclick: signOut }, t('auth.signOut'))));
    var nav = h('nav', { class: 'sidenav', 'aria-label': t('nav.label') },
      h('ul', null, h('li', null, h('a', { href: '#/projects', class: route === 'projects' ? 'active' : null, 'aria-current': route === 'projects' ? 'page' : null }, t('nav.projects')))),
      h('div', { class: 'nav-foot' },
        h('p', { text: t('nav.signedInAs', { name: S.session.user.name, role: t('role.' + S.session.user.role) }) }),
        h('p', { class: 'muted', text: 'v' + S.session.version })));
    var skip = h('button', { class: 'skip', type: 'button', onclick: function () { var m = document.getElementById('main'); if (m) m.focus(); } }, t('nav.skip'));
    return h('div', { class: 'app' }, skip, top, h('div', { class: 'body' }, nav, h('main', { id: 'main', tabindex: '-1' }, content)));
  }

  // Helpers with the class names of the design (docs/mocks/admin-ui/app.js:523-580).
  function btn(label, onclick, opts) {
    var o = opts || {};
    return h('button', { class: 'btn ' + (o.kind || ''), type: 'button', onclick: onclick, disabled: o.disabled || null }, label);
  }
  function badge(text, cls) { return h('span', { class: 'badge ' + (cls || '') }, text); }
  function card(title, body, extra) {
    return h('section', { class: 'card' }, h('div', { class: 'card-head' }, h('h2', { text: title }), extra || null), body);
  }
  function empty(textKey, action) { return h('div', { class: 'empty' }, h('p', { text: t(textKey) }), action || null); }
  function input(attrs) { var a = { type: 'text' }; Object.keys(attrs).forEach(function (k) { a[k] = attrs[k]; }); return h('input', a); }
  function toggle(label, checked, onchange) {
    return h('label', { class: 'toggle' }, h('input', { type: 'checkbox', checked: checked || null, onchange: function (e) { onchange(e.target.checked); } }), h('span', { text: label }));
  }
  function kv(pairs) {
    var dl = h('dl', { class: 'kv' });
    pairs.forEach(function (p) { dl.appendChild(h('dt', { text: p[0] })); dl.appendChild(h('dd', null, p[1])); });
    return dl;
  }
  function pageHead(title, sub, actions) {
    return h('div', { class: 'page-head' }, h('div', null, h('h1', { text: title }), sub ? h('p', { class: 'muted', text: sub }) : null),
      actions ? h('div', { class: 'actions' }, actions) : null);
  }
  function table(cols, rows, emptyKey) {
    if (!rows.length) return empty(emptyKey);
    var thead = h('thead', null, h('tr', null, cols.map(function (c) { return h('th', { scope: 'col' }, c.head); })));
    var tbody = h('tbody', null, rows.map(function (r) {
      return h('tr', null, cols.map(function (c) { return h('td', { 'data-label': c.head }, c.cell(r)); }));
    }));
    return h('div', { class: 'table-wrap' }, h('table', { class: 'tbl' }, thead, tbody));
  }
  function langName(id) { return t('lang.' + id); }
  function compChip(c) { return h('span', { class: 'chip' }, c.name + ' · ' + c.languages.map(langName).join(', ')); }
  function reasonText(code) { return t('admin.reason.' + code); }
  function fmtDate(iso) { var d = new Date(iso); return isNaN(d.getTime()) ? '—' : d.toLocaleString(document.documentElement.lang || 'en'); }
  function stepName(k) { return k === 'scope' ? t('admin.wiz.step.scope') : t('wiz.step.' + k); }
  function stepHelp(k) { return k === 'scope' || k === 'review' ? t('admin.wiz.stepHelp.' + k) : t('wiz.stepHelp.' + k); }
  var RUN_STATUS = { queued: 'queued', running: 'running', done: 'succeeded', failed: 'failed' };
  function runBadge(run) {
    if (!run || run.state === 'idle') return h('span', { class: 'muted', text: t('common.never') });
    var st = RUN_STATUS[run.state] || 'failed';
    return badge(t('runStatus.' + st), 'run run-' + st);
  }

  function apiS(method, path, body) { return api(method, path, body, S.session && S.session.csrf); }
  /** A 401 means the session ended: go back to sign-in. */
  function guard401(r) {
    if (r.status === 401) { S.session = null; loadSetup().then(render); return true; }
    return false;
  }

  // ---------------------------------------------------------------- projects list

  function screenProjects() {
    var wrap = h('div', null,
      pageHead(t('projects.title'), t('admin.projects.sub'), [btn(t('projects.add'), function () { S.wiz = null; location.hash = '#/projects/new'; }, { kind: 'primary' })]));
    var body = h('div');
    wrap.appendChild(body);
    apiS('GET', '/api/projects').then(function (r) {
      if (guard401(r)) return;
      if (r.status !== 200) { body.appendChild(h('div', { class: 'alert error', role: 'alert' }, t('admin.errInternal'))); return; }
      var cols = [
        { head: t('projects.name'), cell: function (p) { return h('a', { href: '#/projects/' + encodeURIComponent(p.id), text: p.id }); } },
        { head: t('projects.components'), cell: function (p) { return h('span', null, p.components.map(compChip)); } },
        { head: t('projects.open'), cell: function (p) { return p.open === null || p.open === undefined ? '—' : fmtNum(p.open); } },
        { head: t('projects.lastRun'), cell: function (p) { return runBadge(p.run); } },
      ];
      body.appendChild(card(t('projects.all'), table(cols, r.data.projects || [], 'projects.empty')));
    });
    return wrap;
  }

  // ---------------------------------------------------------------- "Add project" wizard (§5.1)

  function newWizard() {
    return { step: 0, maxStep: 0, id: '', description: '', srcType: 'path', repo: '', localPath: '.', components: [], detected: false,
      detectionId: null, truncated: false, scope: [], scopeSet: false, excludePaths: [], runNow: true, err: null, busy: false };
  }
  // ADR-0011: the same rules as the server (src/config/schema.ts excludeGlobProblem / excludeReasonProblem).
  function exclGlobOk(g) {
    if (typeof g !== 'string' || g === '' || g.length > 200) return false;
    if (/[\0\r\n\\]/.test(g)) return false;
    if (g.charAt(0) === '/' || g.indexOf('./') === 0) return false;
    if (g.split('/').indexOf('..') >= 0) return false;
    var i = g.indexOf('/');
    return i > 0 && g.slice(0, i).indexOf('*') < 0;
  }
  function exclReasonOk(r) { return typeof r === 'string' && r.trim() !== '' && r.length <= 200 && !/[\0\r\n]/.test(r); }
  /** The rows to send: a row left empty on both sides is dropped, anything else is kept (and checked). */
  function exclRows(w) { return w.excludePaths.filter(function (e) { return e.glob !== '' || e.reason !== ''; }); }
  /** The lines for the secscan.yaml of a CI run (the admin's own config is not read there). */
  function exclYaml(list) {
    return 'target:\n  exclude_paths:\n' + list.map(function (e) { return '    - glob: ' + JSON.stringify(e.glob) + '\n      reason: ' + JSON.stringify(e.reason); }).join('\n');
  }
  function wizSource(w) {
    return w.srcType === 'repo' ? { kind: 'url', url: w.repo.trim() } : { kind: 'path', path: w.localPath.trim() };
  }
  function wizError(w, step) {
    if (step === 0) {
      if (!/^[a-z0-9][a-z0-9-]{1,40}$/.test(w.id) || w.id === 'admin') return t('projects.errId');
      if (w.srcType === 'repo' && !/^https:\/\/[^\s]+$/.test(w.repo.trim())) return t('wiz.errRepo');
      if (w.srcType === 'path' && !w.localPath.trim()) return t('wiz.errPath');
    }
    if (step === 1) {
      if (!w.components.length) return t('wiz.errNoComponents');
      if (w.components.some(function (c) { return !c.name.trim() || !c.path.trim(); })) return t('wiz.errCompPath');
      if (w.components.some(function (c) { return !c.languages.length; })) return t('wiz.errCompLang');
      var names = w.components.map(function (c) { return c.name.trim(); });
      if (names.some(function (n, i) { return names.indexOf(n) !== i; })) return t('wiz.errCompDup');
    }
    if (step === 2 && !w.scope.length) return t('easy.confirm.nothing');
    if (step === 2) {
      var rows = exclRows(w);
      if (rows.length > 50 || rows.some(function (e) { return !exclGlobOk(e.glob) || !exclReasonOk(e.reason); })) return t('admin.excl.err');
    }
    return null;
  }
  /** A refused source or a failed create, as the user should read it. */
  function apiError(r) {
    if (r.data && r.data.error === 'invalid_source') return reasonText(r.data.reason);
    if (r.data && r.data.error === 'exists') return t('projects.errExists');
    if (r.data && /^clone_|^config_invalid$/.test(String(r.data.error))) return reasonText(r.data.error);
    if (r.data && r.data.error === 'invalid_input') {
      var f = r.data.fields || [];
      if (f.indexOf('id') >= 0) return t('projects.errId');
      if (f.indexOf('components') >= 0) return t('wiz.errCompPath');
      if (f.indexOf('scope') >= 0) return t('easy.confirm.nothing');
      if (f.indexOf('excludePaths') >= 0) return t('admin.excl.err');
    }
    return t('admin.errInternal');
  }

  function screenWizard() {
    if (!S.wiz) S.wiz = newWizard();
    var w = S.wiz;
    var wrap = h('div');
    function go(to) {
      if (to > w.step) { var e = wizError(w, w.step); if (e) { w.err = e; draw(); return; } }
      w.err = null; w.step = to; w.maxStep = Math.max(w.maxStep, to); draw(); window.scrollTo(0, 0);
    }
    function detect() {
      w.busy = true; w.err = null; draw();
      apiS('POST', '/api/detect', { source: wizSource(w) }).then(function (r) {
        w.busy = false;
        if (guard401(r)) return;
        if (r.status !== 200) { w.err = apiError(r); draw(); return; }
        w.detected = true;
        w.detectionId = r.data.detectionId;
        w.truncated = r.data.truncated === true;
        w.components = (r.data.components || []).map(function (c) { return { name: c.name, path: c.path, languages: c.languages.slice(), from: c.fromManifest }; });
        if (!w.scopeSet) w.scope = (r.data.scope || []).slice();
        draw();
      });
    }
    function create() {
      for (var i = 0; i < WIZ_STEPS.length - 1; i++) { var e = wizError(w, i); if (e) { w.err = e; w.step = i; draw(); return; } }
      w.busy = true; draw();
      var body = { id: w.id, description: w.description, source: wizSource(w), detectionId: w.detectionId, runNow: w.runNow,
        components: w.components.map(function (c) { return { name: c.name.trim(), path: c.path.trim(), languages: c.languages }; }), scope: w.scope,
        excludePaths: exclRows(w).map(function (e) { return { glob: e.glob, reason: e.reason }; }) };
      apiS('POST', '/api/projects', body).then(function (r) {
        w.busy = false;
        if (guard401(r)) return;
        if (r.status !== 201) { w.err = apiError(r); if (r.data && (r.data.error === 'exists' || r.data.error === 'invalid_source')) w.step = 0; draw(); return; }
        S.wiz = null;
        location.hash = '#/projects/' + encodeURIComponent(r.data.id);
        toast(t('wiz.created', { id: r.data.id }), 'ok');
        if (r.data.run && r.data.run.runId) toast(t('runs.queued', { project: r.data.id, id: r.data.run.runId }), 'ok');
      });
    }
    function sourceStep() {
      return h('div', null,
        h('div', { class: 'form-grid' },
          field(t('projects.id'), input({ value: w.id, placeholder: 'acme-shop', oninput: function (e) { w.id = e.target.value.trim(); } }), t('projects.idHelp')),
          field(t('project.description') + ' (' + t('common.optional') + ')', input({ value: w.description, maxlength: '500', oninput: function (e) { w.description = e.target.value; } }))),
        h('fieldset', { class: 'checks kind' }, h('legend', { text: t('wiz.srcType') }),
          h('label', { class: 'check' }, h('input', { type: 'radio', name: 'src', checked: w.srcType === 'repo' || null, onchange: function () { w.srcType = 'repo'; w.detected = false; w.detectionId = null; draw(); } }), h('span', { text: t('wiz.srcRepo') })),
          h('label', { class: 'check' }, h('input', { type: 'radio', name: 'src', checked: w.srcType === 'path' || null, onchange: function () { w.srcType = 'path'; w.detected = false; w.detectionId = null; draw(); } }), h('span', { text: t('wiz.srcPath') }))),
        w.srcType === 'repo'
          ? field(t('projects.repo'), input({ value: w.repo, placeholder: 'https://git.example.com/acme-example/acme-shop.git', spellcheck: 'false', oninput: function (e) { w.repo = e.target.value; w.detectionId = null; } }), t('wiz.repoHelp'))
          : field(t('wiz.localPath'), input({ value: w.localPath, placeholder: 'acme-shop', spellcheck: 'false', oninput: function (e) { w.localPath = e.target.value; w.detectionId = null; } }), t('wiz.localPathHelp')));
    }
    function componentsStep() {
      var rows = w.components.map(function (c) {
        return h('li', { class: 'wc' },
          h('div', { class: 'form-grid' },
            field(t('comp.name'), input({ value: c.name, oninput: function (e) { c.name = e.target.value; } })),
            field(t('comp.path'), input({ value: c.path, placeholder: 'api', oninput: function (e) { c.path = e.target.value; } }))),
          h('fieldset', { class: 'checks' }, h('legend', { text: t('comp.langs') }), LANGUAGE_IDS.map(function (l) {
            return h('label', { class: 'check' }, h('input', { type: 'checkbox', checked: c.languages.indexOf(l) >= 0 || null, onchange: function (e) {
              c.languages = e.target.checked ? c.languages.concat(l) : c.languages.filter(function (x) { return x !== l; });
            } }), h('span', { text: langName(l) }));
          })),
          h('div', { class: 'row' },
            h('span', { class: 'muted small', text: c.from ? t('wiz.fromManifest', { file: c.from }) : t('wiz.fromHand') }),
            h('span', { class: 'grow' }),
            btn(t('common.remove'), function () { w.components = w.components.filter(function (x) { return x !== c; }); draw(); }, { kind: 'small danger' })));
      });
      return h('div', null,
        h('div', { class: 'subcard' },
          h('h3', { text: t('wiz.detectTitle') }),
          h('p', { class: 'help', text: t('wiz.detectHelp') }),
          btn(w.detected ? t('wiz.detectAgain') : t('wiz.detect'), detect, { kind: 'primary', disabled: w.busy }),
          w.detected ? h('div', { class: 'alert info' }, t('admin.wiz.detectedN', { n: w.components.length })) : null,
          w.truncated ? h('div', { class: 'alert warn' }, t('admin.wiz.truncated')) : null),
        w.components.length ? h('ul', { class: 'wc-list' }, rows) : empty('wiz.noComponents'),
        btn(t('comp.add'), function () { w.components.push({ name: '', path: '', languages: [], from: null }); draw(); }));
    }
    function scopeStep() {
      return h('div', null,
        h('ul', { class: 'plan-list' }, SCOPE_IDS.map(function (id) {
          var on = w.scope.indexOf(id) >= 0;
          return h('li', { class: 'plan' + (on ? ' on' : '') },
            h('label', { class: 'check' }, h('input', { type: 'checkbox', checked: on || null, onchange: function (e) {
              w.scopeSet = true;
              w.scope = e.target.checked ? SCOPE_IDS.filter(function (x) { return x === id || w.scope.indexOf(x) >= 0; }) : w.scope.filter(function (x) { return x !== id; });
              draw();
            } }),
              h('span', null, h('strong', { text: t('easy.plan.' + id) }), h('br'), h('span', { class: 'help', text: t('easy.plan.' + id + 'Help') }))));
        })),
        w.scope.length ? null : h('div', { class: 'alert warn' }, t('easy.confirm.nothing')),
        exclBlock());
    }
    /** ADR-0011: places whose findings are left out of the open count (glob + reason per row). */
    function exclBlock() {
      var rows = w.excludePaths.map(function (e) {
        return h('li', { class: 'wc' },
          h('div', { class: 'form-grid' },
            field(t('admin.excl.glob'), input({ value: e.glob, placeholder: 'e2e-targets/*', spellcheck: 'false', oninput: function (ev) { e.glob = ev.target.value; } }), t('admin.excl.globHelp')),
            field(t('admin.excl.reason'), input({ value: e.reason, maxlength: '200', oninput: function (ev) { e.reason = ev.target.value; } }))),
          h('div', { class: 'row' }, h('span', { class: 'grow' }),
            btn(t('common.remove'), function () { w.excludePaths = w.excludePaths.filter(function (x) { return x !== e; }); draw(); }, { kind: 'small danger' })));
      });
      return h('div', { class: 'subcard' },
        h('h3', { text: t('admin.excl.title') }),
        h('p', { class: 'help', text: t('admin.excl.help') }),
        rows.length ? h('ul', { class: 'wc-list' }, rows) : h('p', { class: 'muted', text: t('admin.excl.none') }),
        btn(t('admin.excl.add'), function () { w.excludePaths.push({ glob: '', reason: '' }); draw(); }));
    }
    function reviewStep() {
      var missing = [];
      for (var i = 0; i < WIZ_STEPS.length - 1; i++) { var e = wizError(w, i); if (e) missing.push(stepName(WIZ_STEPS[i]) + ': ' + e); }
      var src = wizSource(w);
      return h('div', null,
        missing.length ? h('div', { class: 'alert error' }, t('wiz.fixFirst'), h('ul', { class: 'list' }, missing.map(function (m) { return h('li', { text: m }); }))) : null,
        kv([
          [t('projects.id'), code(w.id || '—')],
          [t('admin.wiz.source'), code(src.kind === 'url' ? src.url : src.path)],
          [t('projects.components'), w.components.length ? h('span', null, w.components.map(compChip)) : '—'],
          [t('admin.wiz.scope'), w.scope.length ? h('span', null, w.scope.map(function (id) { return h('span', { class: 'chip' }, t('easy.plan.' + id)); })) : '—'],
          [t('admin.excl.title'), exclRows(w).length ? h('span', null, exclRows(w).map(function (e) { return h('span', { class: 'chip', text: e.glob }); })) : '—'],
        ]),
        h('div', { class: 'alert info' }, t('admin.wiz.notCovered')),
        toggle(t('wiz.runNow'), w.runNow, function (v) { w.runNow = v; }));
    }
    function draw() {
      clear(wrap);
      var k = WIZ_STEPS[w.step];
      var stepper = h('ol', { class: 'stepper' }, WIZ_STEPS.map(function (key, i) {
        var label = [h('span', { class: 'stp-n' }, i < w.step ? '✓' : String(i + 1)), stepName(key)];
        return h('li', { class: 'stp' + (i === w.step ? ' cur' : '') + (i < w.step ? ' done' : '') },
          i <= w.maxStep && i !== w.step
            ? h.apply(null, ['button', { type: 'button', class: 'stp-btn', onclick: function () { go(i); } }].concat(label))
            : h.apply(null, ['span', { class: 'stp-btn', 'aria-current': i === w.step ? 'step' : null }].concat(label)));
      }));
      var body = k === 'source' ? sourceStep() : k === 'components' ? componentsStep() : k === 'scope' ? scopeStep() : reviewStep();
      var nav = h('div', { class: 'wiz-nav' },
        h('span', { class: 'grow' }),
        w.step > 0 ? btn(t('wiz.back'), function () { go(w.step - 1); }) : null,
        w.step < WIZ_STEPS.length - 1 ? btn(t('wiz.next'), function () { go(w.step + 1); }, { kind: 'primary' }) : btn(t('wiz.create'), create, { kind: 'primary', disabled: w.busy }));
      wrap.appendChild(h('p', { class: 'crumbs' }, h('a', { href: '#/projects', text: t('nav.projects') }), ' / ', t('wiz.title')));
      wrap.appendChild(pageHead(t('wiz.title')));
      wrap.appendChild(stepper);
      wrap.appendChild(card(t('wiz.stepTitle', { n: w.step + 1, total: WIZ_STEPS.length, name: stepName(k) }), h('div', null, h('p', { class: 'help', text: stepHelp(k) }), body)));
      if (w.err) wrap.appendChild(h('div', { class: 'alert error', role: 'alert' }, w.err));
      wrap.appendChild(nav);
    }
    draw();
    return wrap;
  }

  // ---------------------------------------------------------------- project page (§5.1)

  function sevBadge(s) { return badge(t('sev.' + s), 'sev sev-' + s); }
  /** The new/existing mark; "existing" uses the mock's "continuing" scan state. */
  function scanBadge(mark) { var st = mark === 'new' ? 'new' : 'continuing'; return badge(t('scan.' + st), 'scan scan-' + st); }

  /** Severity tiles of the mock overview (screenOverview), counted for this project only. */
  function sevTiles(summary) {
    return h('div', { class: 'tiles' }, SEVERITIES.map(function (s) {
      var c = summary.bySeverity[s] || { total: 0, new: 0 };
      return h('div', { class: 'tile sev-tile sev-' + s },
        h('span', { class: 'tile-label', text: t('sev.' + s) }),
        h('span', { class: 'tile-num', text: fmtNum(c.total) }),
        h('span', { class: 'tile-sub', text: t('overview.newCount', { n: fmtNum(c.new) }) }));
    }));
  }
  /** One row as in the mock findings list (screenFindings), without selection and actions. */
  function findingRow(x) {
    return h('li', { class: 'f-row sev-edge-' + x.severity },
      h('div', { class: 'f-main' },
        h('span', { class: 'f-title', text: x.title }),
        h('div', { class: 'f-sub' }, code(x.rule), ' ', h('span', { class: 'muted', text: x.location })),
        h('div', { class: 'f-meta' }, sevBadge(x.severity), scanBadge(x.mark), h('span', { class: 'chip', text: x.scanner }))),
      h('div', { class: 'f-when' }, x.firstSeen ? h('span', { class: 'small muted', text: t('f.firstSeen', { when: fmtDate(x.firstSeen) }) }) : null));
  }
  function resultsCard(summary, findings) {
    if (summary.reportAt === null) {
      var notes = summary.problems.filter(function (p) { return p !== 'report_missing' && p !== 'index_missing'; });
      return card(t('findings.list'), h('div', null,
        notes.map(function (p) { return h('div', { class: 'alert warn' }, t('admin.results.problem.' + p)); }),
        empty('admin.results.none')));
    }
    var head = findings === null ? null : h('div', { class: 'f-head' }, h('span', { class: 'muted', text: t('ff.count', { n: fmtNum(findings.length) }) }));
    var listEl = findings === null ? null : findings.length ? h('ul', { class: 'f-list' }, findings.map(findingRow)) : empty('ff.emptyClean');
    return card(t('findings.list'), h('div', null,
      h('p', { class: 'help', text: t('admin.results.reportAt', { when: fmtDate(summary.reportAt) }) }),
      summary.problems.map(function (p) { return h('div', { class: 'alert warn' }, t('admin.results.problem.' + p)); }),
      summary.excludedNotes && summary.excludedNotes.overHalf ? h('div', { class: 'alert warn' }, t('admin.results.excludedOverHalf')) : null,
      summary.excludedNotes && summary.excludedNotes.returned > 0 ? h('div', { class: 'alert warn' }, t('admin.results.excludedReturned', { n: fmtNum(summary.excludedNotes.returned) })) : null,
      summary.shown < summary.total ? h('div', { class: 'alert warn' }, t('admin.results.truncated', { shown: fmtNum(summary.shown), total: fmtNum(summary.total) })) : null,
      head, listEl,
      summary.ignored > 0 ? h('p', { class: 'help', text: t('admin.results.ignored', { n: fmtNum(summary.ignored) }) }) : null));
  }

  var pollTimer = null;
  function screenProject(id) {
    var wrap = h('div');
    var data = null, notFound = false, findings = null, findingsAt = null;
    var exEdit = null, exBusy = false, exErr = null;
    /** ADR-0011: save the edited places of an existing project (PATCH; the server checks them again). */
    function exSave() {
      var rows = exEdit.filter(function (e) { return e.glob !== '' || e.reason !== ''; });
      if (rows.length > 50 || rows.some(function (e) { return !exclGlobOk(e.glob) || !exclReasonOk(e.reason); })) { exErr = t('admin.excl.err'); draw(); return; }
      exBusy = true; exErr = null; draw();
      apiS('PATCH', '/api/projects/' + encodeURIComponent(id), { excludePaths: rows }).then(function (r) {
        exBusy = false;
        if (guard401(r)) return;
        if (r.status === 200) { data.project = r.data.project; exEdit = null; toast(t('admin.excl.saved'), 'ok'); load(); return; }
        exErr = r.status === 409 ? t('admin.excl.busy') : r.status === 400 ? t('admin.excl.err') : t('admin.errInternal');
        draw();
      });
    }
    function loadFindings() {
      apiS('GET', '/api/projects/' + encodeURIComponent(id) + '/findings').then(function (r) {
        if (guard401(r)) return;
        if (r.status !== 200) return;
        findings = r.data.findings || [];
        findingsAt = r.data.summary ? r.data.summary.reportAt : null;
        if (data) data.results = r.data.summary;
        if (wrap.isConnected !== false) draw();
      });
    }
    function load() {
      apiS('GET', '/api/projects/' + encodeURIComponent(id)).then(function (r) {
        if (guard401(r)) return;
        if (r.status === 404) { notFound = true; draw(); return; }
        if (r.status !== 200) { draw(); return; }
        data = r.data;
        draw();
        // The list is read again only when a newer report exists.
        if (data.results && data.results.reportAt !== null && (findings === null || data.results.reportAt !== findingsAt)) loadFindings();
        clearTimeout(pollTimer);
        var st = data.run && data.run.state;
        if ((st === 'queued' || st === 'running') && wrap.isConnected !== false) pollTimer = setTimeout(function () { if (wrap.isConnected) load(); }, 3000);
      });
    }
    function runNow() {
      apiS('POST', '/api/projects/' + encodeURIComponent(id) + '/runs', {}).then(function (r) {
        if (guard401(r)) return;
        if (r.status === 202) toast(t('runs.queued', { project: id, id: r.data.runId }), 'ok');
        else if (r.status === 409 && r.data && r.data.error === 'stopping') toast(t('admin.runStopping'), 'warn');
        else if (r.status === 409) toast(t('admin.runAlready', { project: id }), 'warn');
        else toast(t('admin.errInternal'), 'error');
        load();
      });
    }
    function draw() {
      clear(wrap);
      if (notFound) {
        wrap.appendChild(pageHead(t('common.notFound')));
        wrap.appendChild(empty('projects.notFound', h('a', { href: '#/projects', text: t('common.back') })));
        return;
      }
      wrap.appendChild(h('p', { class: 'crumbs' }, h('a', { href: '#/projects', text: t('nav.projects') }), ' / ', id));
      if (!data) { wrap.appendChild(pageHead(id)); return; }
      var p = data.project, run = data.run;
      var busy = run && (run.state === 'queued' || run.state === 'running');
      wrap.appendChild(pageHead(p.id, p.description || t('project.noDesc'), [btn(t('sched.runNow'), runNow, { kind: 'primary', disabled: busy })]));
      var rows = [[t('runs.state'), runBadge(run)]];
      if (run && run.state !== 'idle') {
        rows.push([t('runs.started'), fmtDate(run.startedAt)]);
        if (run.state === 'done' || run.state === 'failed') rows.push([t('runs.reason'), reasonText(run.reason)]);
      }
      wrap.appendChild(card(t('projects.lastRun'), kv(rows)));
      if (data.results) {
        wrap.appendChild(sevTiles(data.results));
        wrap.appendChild(resultsCard(data.results, data.results.reportAt === findingsAt ? findings : null));
      }
      wrap.appendChild(card(t('projects.components'), h('div', null,
        kv([[t('admin.wiz.source'), code(p.source.kind === 'url' ? p.source.url : p.source.path)],
          [t('projects.components'), h('span', null, p.components.map(compChip))],
          [t('admin.wiz.scope'), h('span', null, p.scope.map(function (s) { return h('span', { class: 'chip' }, t('easy.plan.' + s)); }))]]))));
      var ex = p.excludePaths || [];
      var exCounts = data.results && data.results.excludedPaths ? data.results.excludedPaths : [];
      if (exEdit === null) exEdit = ex.map(function (e) { return { glob: e.glob, reason: e.reason }; });
      var exRows = exEdit.map(function (e) {
        var c = exCounts.filter(function (x) { return x.glob === e.glob; })[0];
        return h('li', { class: 'wc' },
          h('div', { class: 'form-grid' },
            field(t('admin.excl.glob'), input({ value: e.glob, placeholder: 'e2e-targets/*', spellcheck: 'false', oninput: function (ev) { e.glob = ev.target.value; } }), t('admin.excl.globHelp')),
            field(t('admin.excl.reason'), input({ value: e.reason, maxlength: '200', oninput: function (ev) { e.reason = ev.target.value; } }))),
          h('div', { class: 'row' },
            c ? h('span', { class: 'chip', text: t('admin.excl.counts', { total: fmtNum(c.total), n: fmtNum(c.newCount) }) }) : null,
            h('span', { class: 'grow' }),
            btn(t('common.remove'), function () { exEdit = exEdit.filter(function (x) { return x !== e; }); draw(); }, { kind: 'small danger' })));
      });
      wrap.appendChild(card(t('admin.excl.title'), h('div', null,
        h('p', { class: 'help', text: t('admin.excl.help') }),
        data.results && data.results.reportAt !== null ? h('p', { class: 'help', text: t('admin.results.excluded', { n: fmtNum(data.results.excluded) }) }) : null,
        exErr ? h('div', { class: 'alert warn' }, exErr) : null,
        exRows.length ? h('ul', { class: 'wc-list' }, exRows) : h('p', { class: 'muted', text: t('admin.excl.none') }),
        h('div', { class: 'row' },
          btn(t('admin.excl.add'), function () { exEdit.push({ glob: '', reason: '' }); draw(); }),
          btn(t('admin.excl.save'), exSave, { kind: 'primary', disabled: exBusy || busy })),
        busy ? h('p', { class: 'help', text: t('admin.excl.busy') }) : null,
        ex.length ? h('div', null, h('p', { class: 'help', text: t('admin.excl.yamlHelp') }), h('pre', { class: 'mono', text: exclYaml(ex) })) : null)));
    }
    draw();
    load();
    return wrap;
  }

  // ---------------------------------------------------------------- router

  function route() {
    var r = (location.hash || '').replace(/^#\/?/, '').split('?')[0];
    return r || '';
  }

  function render() {
    var root = document.getElementById('root');
    applyLocale();
    var r = route();
    if (!S.session) {
      // Not signed in: only the setup and login screens exist (§1.1 item 2).
      if (r === 'setup') { root.replaceChildren(screenSetup()); return; }
      if (r !== 'login') { location.hash = S.setupNeeded ? '#/setup' : '#/login'; return; }
      root.replaceChildren(screenLogin());
      return;
    }
    clearTimeout(pollTimer);
    if (r === 'projects') { root.replaceChildren(shell('projects', screenProjects())); return; }
    if (r === 'projects/new') { root.replaceChildren(shell('projects', screenWizard())); return; }
    var m = /^projects\/([a-z0-9][a-z0-9-]{1,40})$/.exec(r);
    if (m) { root.replaceChildren(shell('projects', screenProject(m[1]))); return; }
    location.hash = '#/projects';
  }

  window.addEventListener('hashchange', render);
  Promise.all([loadSession(), loadSetup()]).then(render, render);
})();

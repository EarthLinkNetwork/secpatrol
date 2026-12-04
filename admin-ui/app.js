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
  var WIZ_STEPS = ['source', 'components', 'scope', 'schedule', 'review'];

  var SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];

  function has(cat, key) { return !!cat && Object.prototype.hasOwnProperty.call(cat, key); }
  function t(key, vars) {
    var s = has(CAT[locale], key) ? CAT[locale][key] : has(CAT.en, key) ? CAT.en[key] : key;
    if (vars) s = s.replace(/\{(\w+)\}/g, function (m, k) { return vars[k] === undefined || vars[k] === null ? m : String(vars[k]); });
    return s;
  }
  /** Review of 2026-12-03: the gap between two sentences; Japanese puts none after 「。」. */
  function sentenceGap() { return locale === 'ja' ? '' : ' '; }
  function fmtNum(n) { return new Intl.NumberFormat(locale).format(n); }
  /** Sets <html lang> and the app's title; render() then names the screen (§5.2, §10.5). */
  function applyLocale() {
    document.documentElement.lang = locale;
    document.documentElement.dir = 'ltr';
    document.title = t('app.title');
  }
  /** §10.5: `{screen} - {app}`, so a screen change is read out. */
  function setTitle(screen) { document.title = t('admin.docTitle', { screen: screen, app: t('app.title') }); }
  function setLocale(tag) {
    if (!CAT[tag]) return;
    locale = tag;
    try { localStorage.setItem(LOCALE_KEY, tag); } catch (e) { /* storage blocked: keep in memory */ }
    applyLocale();
    // §10.5: the picker keeps focus (render() alone would move it to the h1).
    redraw(render);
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
  /** The selection of a text input, or null for a control without one (checkbox, button, email …). */
  function caretOf(el) {
    try { return typeof el.selectionStart === 'number' ? [el.selectionStart, el.selectionEnd] : null; } catch (e) { return null; }
  }
  function setCaret(el, c) {
    try { el.setSelectionRange(c[0], c[1]); } catch (e) { /* a type without a caret */ }
  }
  /**
   * §10.5: runs `fn` (which rebuilds the screen) and puts focus back: on the element with the same id, else on
   * the id the lost element named in `data-focus-fallback`, else on `page-h1`. Nothing moves when focus was not
   * in the screen, or when `fn` left the focused element in place.
   */
  function redraw(fn) {
    var a = document.activeElement;
    var root = document.getElementById('root');
    var inside = !!a && a !== document.body && !!root && root.contains(a);
    var id = inside && a.id ? a.id : null;
    var fallback = inside ? a.getAttribute('data-focus-fallback') : null;
    var caret = inside ? caretOf(a) : null;
    fn();
    if (!inside) return;
    if (a.isConnected && document.activeElement === a) return;
    var ids = [id, fallback, 'page-h1'];
    for (var i = 0; i < ids.length; i++) {
      if (ids[i] === null) continue;
      var el = document.getElementById(ids[i]);
      if (!el) continue;
      el.focus();
      if (document.activeElement !== el) continue;
      if (i === 0 && caret !== null) setCaret(el, caret);
      return;
    }
  }
  /** §10.5: after a route change the page's h1 has focus. */
  function focusHead() {
    var el = document.getElementById('page-h1');
    if (el) el.focus();
  }
  /** §10.2: the busy content of a submit button (a spinner the reader skips, then the text). */
  function busyLabel(text) { return [h('span', { class: 'spinner', 'aria-hidden': 'true' }), text]; }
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

  // authBusy (§10.2): 'login' or 'setup' while that screen's request is out, else null. Kept here so a language
  // change redraws it busy; one value per screen, so the other screen never shows a request it did not send.
  // setupCarry: the first-admin form (typed values and errors) carried to the screen a language change rebuilt.
  var S = { session: null, loginCsrf: null, setupNeeded: false, lockedUntil: 0, authBusy: null, authErr: null, setupCarry: null, setupDraft: null };

  function api(method, path, body, csrf) {
    var init = { method: method, credentials: 'same-origin', headers: {} };
    if (body !== undefined) { init.headers['Content-Type'] = 'application/json'; init.body = JSON.stringify(body); }
    if (csrf) init.headers['X-CSRF-Token'] = csrf;
    // §10.2: a fetch that fails (the admin is down, the network dropped) answers status 0, never rejects.
    return fetch(path, init).then(function (r) {
      return r.json().catch(function () { return {}; }).then(function (data) { return { status: r.status, data: data }; });
    }, function () { return { status: 0, data: {} }; });
  }
  // Review of 2026-12-03: status 0 (no answer) tells nothing, so what is known stays.
  function loadSetup() {
    return api('GET', '/api/setup').then(function (r) {
      if (r.status === 0) return;
      S.setupNeeded = r.status === 200 && r.data.needed === true;
      S.loginCsrf = r.status === 200 ? r.data.csrf : null;
    });
  }
  function loadSession() {
    return api('GET', '/api/session').then(function (r) { if (r.status !== 0) S.session = r.status === 200 ? r.data : null; });
  }

  // ---------------------------------------------------------------- screens: auth

  function screenLogin() {
    // S.authErr: the error of an answer that came after a language change rebuilt the screen (§10.2).
    var email = '', pw = '', err = S.authErr;
    S.authErr = null;
    var wrap = h('div', { class: 'auth' });
    /** An answer that comes after a language change rebuilt this screen goes to the screen now shown. */
    function redrawLogin() {
      if (wrap.isConnected) { draw(); return; }
      if (!S.session && route() === 'login') { S.authErr = err; render(); }
    }
    function draw() { redraw(drawNow); }
    function drawNow() {
      clear(wrap);
      var locked = S.lockedUntil > Date.now();
      var busy = S.authBusy === 'login';
      var form = h('form', { class: 'auth-card', 'aria-busy': busy ? 'true' : null, onsubmit: function (e) {
        e.preventDefault();
        // §10.2: one request at a time (Enter, a click, or a new form after a language change).
        if (S.authBusy === 'login') return;
        if (S.lockedUntil > Date.now()) return;
        if (!email || !pw) { err = t('auth.errRequired'); draw(); return; }
        err = null; S.authBusy = 'login'; draw();
        api('POST', '/api/login', { email: email, password: pw }, S.loginCsrf).then(function (r) {
          // Only this screen's own mark is cleared: a setup sent meanwhile keeps its busy mark.
          if (S.authBusy === 'login') S.authBusy = null;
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
          }
          if (r.status === 401) err = t('auth.errInvalid');
          if (r.status === 0) err = t('admin.errNetwork');
          if (r.status === 403) { err = t('admin.errInternal'); return loadSetup().then(redrawLogin); }
          if (r.status !== 429 && r.status !== 401 && r.status !== 0) err = t('admin.errInternal');
          redrawLogin();
        });
      } },
      brand(),
      h('h1', { id: 'page-h1', tabindex: '-1', text: t('auth.signInTitle') }),
      h('p', { class: 'muted', text: t('auth.signInSub') }),
      err ? h('div', { class: 'alert error', role: 'alert' }, err) : null,
      field(t('auth.email'), h('input', { id: 'login-email', type: 'email', autocomplete: 'username', value: email, oninput: function (e) { email = e.target.value; } })),
      field(t('auth.password'), h('input', { id: 'login-password', type: 'password', autocomplete: 'current-password', value: pw, oninput: function (e) { pw = e.target.value; } })),
      h('button', { id: 'login-submit', class: 'btn primary block', type: 'submit', disabled: locked || null, 'aria-disabled': busy ? 'true' : null },
        busy ? busyLabel(t('admin.auth.signingIn')) : t('auth.signIn')),
      h('p', { class: 'help', text: t('auth.rateLimitNote') }),
      // §10.2: the reset command of §4 is the only way back.
      h('p', { class: 'help' }, t('admin.auth.forgot'), ' ', code('docker compose -f docker/compose.yaml exec admin secscan admin reset-password --email <email>')),
      h('div', { class: 'auth-foot' }, S.setupNeeded ? h('a', { href: '#/setup', text: t('auth.goSetup') }) : null, localePicker('login-locale')));
      wrap.appendChild(form);
    }
    draw();
    return wrap;
  }

  var SETUP_LOGS_CMD = 'docker compose -f docker/compose.yaml logs admin';
  /** §10.8: copy the logs command (127.0.0.1 and localhost are secure contexts, so the clipboard API exists). */
  function copyLogsCmd() {
    var done = function () { toast(t('common.copied'), 'ok'); };
    var failed = function () { toast(t('common.copyFailed'), 'error'); };
    if (!navigator.clipboard || typeof navigator.clipboard.writeText !== 'function') { failed(); return; }
    navigator.clipboard.writeText(SETUP_LOGS_CMD).then(done, failed);
  }

  function screenSetup() {
    // S.setupCarry: the form of the screen a language change replaced, with the errors of its answer (§10.2).
    // S.setupDraft: what was typed on this screen before a language change with no request out. The
    // passwords are not kept in it (they stay only in the form that was shown).
    var draft = S.setupDraft;
    var st = S.setupCarry || (draft ? { token: draft.token, name: draft.name, email: draft.email, pw: '', pw2: '', errors: {} } : null) || { token: '', name: '', email: '', pw: '', pw2: '', errors: {} };
    S.setupCarry = null;
    S.setupDraft = st;
    var wrap = h('div', { class: 'auth' });
    /** An answer that comes after a language change rebuilt this screen goes to the screen now shown. */
    function redrawSetup() {
      if (wrap.isConnected) { draw(); return; }
      if (!S.session && route() === 'setup') { S.setupCarry = st; render(); }
    }
    function draw() { redraw(drawNow); }
    function drawNow() {
      clear(wrap);
      if (!S.setupNeeded) {
        wrap.appendChild(h('div', { class: 'auth-card' },
          h('h1', { id: 'page-h1', tabindex: '-1', text: t('setup.title') }),
          h('div', { class: 'alert info' }, t('setup.alreadyDone')),
          h('div', { class: 'row' }, h('a', { class: 'btn primary', href: '#/login' }, t('auth.signIn')))));
        return;
      }
      var e = st.errors;
      function mk(k, type, ac) { return h('input', { id: 'setup-' + k, type: type, autocomplete: ac, value: st[k], oninput: function (ev) { st[k] = ev.target.value; } }); }
      var busy = S.authBusy === 'setup';
      wrap.appendChild(h('form', { class: 'auth-card', 'aria-busy': busy ? 'true' : null, onsubmit: function (ev) {
        ev.preventDefault();
        // §10.2: one request at a time (Enter, a click, or a new form after a language change).
        if (S.authBusy === 'setup') return;
        st.errors = {};
        if (!/^SETUP-[A-Z0-9]{4}-[A-Z0-9]{4}$/.test(st.token.trim())) st.errors.token = t('setup.errToken');
        if (!st.name.trim()) st.errors.name = t('common.required');
        if (!/^[^@\s]+@[^@\s]+$/.test(st.email.trim())) st.errors.email = t('setup.errEmail');
        if (st.pw.length < 12) st.errors.pw = t('setup.errPwLen');
        if (st.pw !== st.pw2) st.errors.pw2 = t('setup.errPwMatch');
        if (Object.keys(st.errors).length) { draw(); return; }
        S.authBusy = 'setup'; draw();
        api('POST', '/api/setup', { token: st.token.trim(), name: st.name.trim(), email: st.email.trim(), password: st.pw }, S.loginCsrf).then(function (r) {
          if (S.authBusy === 'setup') S.authBusy = null;
          if (r.status === 201) {
            st.pw = ''; st.pw2 = ''; S.setupNeeded = false; S.setupDraft = null;
            return loadSession().then(function () { location.hash = '#/projects'; toast(t('setup.done')); });
          }
          if (r.status === 409) { S.setupNeeded = false; redrawSetup(); return; }
          var tokenRefused = r.status === 403 && r.data.error === 'invalid_token';
          if (r.status === 400) {
            (r.data.fields || []).forEach(function (f) {
              if (f === 'name') st.errors.name = t('common.required');
              if (f === 'email') st.errors.email = t('setup.errEmail');
              if (f === 'password') st.errors.pw = t('setup.errPwLen');
            });
          }
          if (r.status === 429) st.errors.token = t('auth.errLocked', { s: Number(r.data.retryAfter) || 60 });
          if (tokenRefused) st.errors.token = t('setup.errToken');
          if (r.status === 0) st.errors.token = t('admin.errNetwork');
          if (r.status !== 400 && r.status !== 429 && r.status !== 0 && !tokenRefused) { st.errors.token = t('admin.errInternal'); return loadSetup().then(redrawSetup); }
          redrawSetup();
        });
      } },
      brand(),
      h('h1', { id: 'page-h1', tabindex: '-1', text: t('setup.title') }),
      h('p', { class: 'muted', text: t('setup.sub') }),
      // §10.8: no start command (the admin is already running); the logs command works from the clone's root.
      h('ol', { class: 'steps' },
        h('li', null, t('admin.setup.step1'), ' ', code(SETUP_LOGS_CMD), ' ', h('button', { id: 'setup-copy', class: 'btn small', type: 'button', onclick: copyLogsCmd }, t('common.copy'))),
        h('li', { text: t('admin.setup.step2') }),
        h('li', { text: t('setup.step3') })),
      field(t('setup.token'), mk('token', 'text', 'one-time-code'), t('setup.tokenHelp'), e.token),
      field(t('users.name'), mk('name', 'text', 'name'), null, e.name),
      field(t('auth.email'), mk('email', 'email', 'username'), null, e.email),
      field(t('auth.password'), mk('pw', 'password', 'new-password'), t('setup.pwHelp'), e.pw),
      field(t('setup.pwConfirm'), mk('pw2', 'password', 'new-password'), null, e.pw2),
      h('button', { id: 'setup-submit', class: 'btn primary block', type: 'submit', 'aria-disabled': busy ? 'true' : null },
        busy ? busyLabel(t('admin.setup.creating')) : t('setup.create')),
      h('div', { class: 'auth-foot' }, h('a', { href: '#/login', text: t('setup.backToLogin') }), localePicker('setup-locale'))));
    }
    draw();
    return wrap;
  }

  // ---------------------------------------------------------------- shell and signed-in screens

  /**
   * Review of 2026-12-03: signed out only when the server says so (200), or when the session was already gone
   * (401). With no answer (0) or another error the session stays and the screen says the sign-out failed.
   */
  function signOut() {
    api('POST', '/api/logout', {}, S.session && S.session.csrf).then(function (r) {
      if (r.status === 0) { toast(t('admin.errNetwork'), 'error'); return; }
      if (r.status !== 200 && r.status !== 401) { toast(t('admin.errInternal'), 'error'); return; }
      S.session = null;
      return loadSetup().then(function () { location.hash = '#/login'; toast(t('auth.signedOut')); });
    });
  }

  /** §10.10: whether the side menu is open on a narrow screen. render() sets it back to false. */
  var navOpen = false;
  /**
   * §10.10: opens or closes the side menu by changing the class and aria-expanded of the elements already on
   * the page. It never rebuilds the screen, so unsaved edits (the exclusion rows) stay. Opening moves focus to
   * the first link; closing with `back` returns focus to the menu button.
   */
  function setNav(open, back) {
    navOpen = open;
    var nav = document.querySelector('.sidenav');
    var b = document.querySelector('.menu-btn');
    if (nav) nav.classList.toggle('open', open);
    if (b) b.setAttribute('aria-expanded', open ? 'true' : 'false');
    if (open) {
      // The topbar stays above the open menu (styles.css), so its button can close it; the menu's links start
      // below the topbar, whose height grows when it wraps on a narrow screen.
      var bar = document.querySelector('.topbar');
      if (nav && bar) nav.style.paddingBlockStart = Math.ceil(bar.getBoundingClientRect().bottom) + 'px';
      var first = nav ? nav.querySelector('a') : null;
      if (first) first.focus();
      return;
    }
    if (back && b) b.focus();
  }
  document.addEventListener('keydown', function (e) { if (e.key === 'Escape' && navOpen) setNav(false, true); });

  function shell(route, content) {
    var top = h('header', { class: 'topbar' },
      h('button', { class: 'icon-btn menu-btn', type: 'button', 'aria-label': t('nav.menu'), 'aria-expanded': navOpen ? 'true' : 'false', onclick: function () { setNav(!navOpen, true); } }, '☰'),
      h('a', { class: 'brand', href: '#/projects' },h('span', { class: 'logo', 'aria-hidden': 'true' }, 'sp'), h('span', { text: 'secpatrol' })),
      h('div', { class: 'top-right' }, localePicker(), h('button', { class: 'btn ghost', type: 'button', onclick: signOut }, t('auth.signOut'))));
    // §10.10: a link click closes the menu, also a link to the current route (no hashchange then).
    // Review of 2026-12-03: focus that leaves the open menu (Tab past its last link) closes it, so the focused
    // element is never hidden behind the menu. Focus to the menu button keeps it open (the button toggles it);
    // no relatedTarget (the window lost focus) keeps it open too.
    function navFocusOut(e) {
      var to = e.relatedTarget;
      if (!navOpen || !to || e.currentTarget.contains(to) || to.closest('.menu-btn')) return;
      setNav(false, false);
    }
    var nav = h('nav', { class: 'sidenav' + (navOpen ? ' open' : ''), 'aria-label': t('nav.label'), onfocusout: navFocusOut },
      h('ul', null, h('li', null, h('a', { href: '#/projects', onclick: function () { setNav(false, false); }, class:route === 'projects' ? 'active' : null, 'aria-current': route === 'projects' ? 'page' : null }, t('nav.projects')))),
      h('div', { class: 'nav-foot' },
        h('p', { text: t('nav.signedInAs', { name: S.session.user.name, role: t('role.' + S.session.user.role) }) }),
        h('p', { class: 'muted', text: 'v' + S.session.version })));
    var skip = h('button', { class: 'skip', type: 'button', onclick: function () { var m = document.getElementById('main'); if (m) m.focus(); } }, t('nav.skip'));
    return h('div', { class: 'app' }, skip, top, h('div', { class: 'body' }, nav, h('main', { id: 'main', tabindex: '-1' }, content)));
  }

  // Helpers with the class names of the design (docs/mocks/admin-ui/app.js:523-580).
  function btn(label, onclick, opts) {
    var o = opts || {};
    // §10.5: `id` keeps focus over a redraw; `fallback` is where focus goes when this button is gone.
    return h('button', { id: o.id || null, 'data-focus-fallback': o.fallback || null, class: 'btn ' + (o.kind || ''), type: 'button', onclick: onclick, disabled: o.disabled || null }, label);
  }
  function badge(text, cls) { return h('span', { class: 'badge ' + (cls || '') }, text); }
  function card(title, body, extra) {
    return h('section', { class: 'card' }, h('div', { class: 'card-head' }, h('h2', { text: title }), extra || null), body);
  }
  function empty(textKey, action) { return h('div', { class: 'empty' }, h('p', { text: t(textKey) }), action || null); }
  function input(attrs) { var a = { type: 'text' }; Object.keys(attrs).forEach(function (k) { a[k] = attrs[k]; }); return h('input', a); }
  function toggle(label, checked, onchange, id) {
    return h('label', { class: 'toggle' }, h('input', { id: id || null, type: 'checkbox', checked: checked || null, onchange: function (e) { onchange(e.target.checked); } }), h('span', { text: label }));
  }
  function kv(pairs) {
    var dl = h('dl', { class: 'kv' });
    pairs.forEach(function (p) { dl.appendChild(h('dt', { text: p[0] })); dl.appendChild(h('dd', null, p[1])); });
    return dl;
  }
  function pageHead(title, sub, actions) {
    // §10.5: one id for every page's h1 (also the placeholder drawn before the data), so focus stays on it.
    return h('div', { class: 'page-head' }, h('div', null, h('h1', { id: 'page-h1', tabindex: '-1', text: title }), sub ? h('p', { class: 'muted', text: sub }) : null),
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
  /** §10.6 P2-1: only the source step keeps the mock's help; the others say what this version does. */
  function stepHelp(k) { return k === 'source' ? t('wiz.stepHelp.' + k) : t('admin.wiz.stepHelp.' + k); }

  // ---------------------------------------------------------------- schedules (docs/specs/admin-schedule-and-external-store.md §3.4)

  var SCHED_KINDS = ['manual', 'daily', 'weekly'];
  var TIME_RE = /^([01]\d|2[0-3]):[0-5]\d$/;
  function browserZone() {
    try { return Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC'; } catch (e) { return 'UTC'; }
  }
  /** The default of the wizard: every day at 03:00 in the zone of this browser. */
  function defaultSchedule() { return { kind: 'daily', time: '03:00', weekday: 1, tz: browserZone(), enabled: true }; }
  /** The schedule of the API (`project.schedule`) as an editable draft. */
  function draftOf(s) { return { kind: s.kind, time: s.time || '03:00', weekday: s.weekday === null || s.weekday === undefined ? 1 : s.weekday, tz: s.tz || browserZone(), enabled: s.enabled !== false }; }
  /** The request body of a draft: weekday only for weekly, time and zone not for manual. */
  function schedBody(s) {
    if (s.kind === 'manual') return { kind: 'manual', enabled: s.enabled };
    var b = { kind: s.kind, time: s.time, tz: s.tz, enabled: s.enabled };
    if (s.kind === 'weekly') b.weekday = s.weekday;
    return b;
  }
  /** The first problem of a draft as an error text, or null. The server checks again. */
  function schedError(s) {
    if (s.kind === 'manual') return null;
    if (!TIME_RE.test(s.time)) return t('admin.sched.errTime');
    if (!s.tz) return t('admin.sched.errSave');
    return null;
  }
  /** Day names of the language in use (0 = Sunday); 2026-01-04 is a Sunday. */
  function weekdayName(d) {
    try { return new Intl.DateTimeFormat(locale, { weekday: 'long', timeZone: 'UTC' }).format(new Date(Date.UTC(2026, 0, 4 + d))); } catch (e) { return String(d); }
  }
  function schedSummary(s) {
    if (s.kind === 'manual') return t('admin.sched.sum.manual');
    if (s.kind === 'weekly') return t('admin.sched.sum.weekly', { day: weekdayName(s.weekday), time: s.time, tz: s.tz });
    return t('admin.sched.sum.daily', { time: s.time, tz: s.tz });
  }
  function zoneOptions(current) {
    var zs = [];
    try { zs = Intl.supportedValuesOf('timeZone').slice(); } catch (e) { zs = []; }
    if (zs.indexOf('UTC') < 0) zs.unshift('UTC');
    if (current && zs.indexOf(current) < 0) zs.unshift(current);
    return zs.map(function (z) { return [z, z]; });
  }
  /** The schedule form (wizard step and project page): kind, weekday, time, zone. `idp` makes the ids unique; `onchange` redraws. */
  function scheduleForm(s, idp, onchange) {
    var kinds = h('fieldset', { class: 'checks kind' }, h('legend', { text: t('admin.sched.when') }), SCHED_KINDS.map(function (k) {
      return h('label', { class: 'check' }, h('input', { id: idp + '-kind-' + k, type: 'radio', name: idp + '-kind', checked: s.kind === k || null, onchange: function () { s.kind = k; onchange(); } }), h('span', { text: t('admin.sched.kind.' + k) }));
    }));
    if (s.kind === 'manual') return h('div', null, kinds, h('p', { class: 'help', text: t('admin.sched.manualHelp') }));
    var days = [0, 1, 2, 3, 4, 5, 6].map(function (d) { return [String(d), weekdayName(d)]; });
    return h('div', null, kinds,
      h('div', { class: 'form-grid' },
        s.kind === 'weekly' ? field(t('admin.sched.weekday'), select(days, String(s.weekday), function (v) { s.weekday = Number(v); }, { id: idp + '-weekday' })) : null,
        field(t('admin.sched.time'), input({ id: idp + '-time', type: 'time', value: s.time, oninput: function (e) { s.time = e.target.value; } })),
        field(t('sched.tz'), select(zoneOptions(s.tz), s.tz, function (v) { s.tz = v; }, { id: idp + '-tz' }), t('admin.sched.tzHelp'))));
  }
  function staleText(st) {
    return st.reason === 'never' ? t('admin.stale.never') : t('admin.stale.old', { when: fmtDate(st.lastScanned) });
  }
  var RUN_STATUS = { queued: 'queued', running: 'running', done: 'succeeded', failed: 'failed' };
  /**
   * §10.1: the run badge and the reason lines (catalog keys) from the run, `coverage.ofRun` and
   * `coverage.outcome`. "Partial" is derived from the report, not a run state. One explicit condition per
   * row of the spec's table; anything else keeps the state as before and is logged.
   */
  function runView(run, ofRun, outcome) {
    if (!run || run.state === 'idle') return { badge: null, lines: [] };
    if (run.state === 'queued' || run.state === 'running') return { badge: RUN_STATUS[run.state], lines: [] };
    var ended = run.state === 'done' || run.state === 'failed';
    var reasonLine = { key: 'admin.reason.' + run.reason };
    var extra = run.reason !== 'ok' && run.reason !== 'scan_failed' ? [reasonLine] : [];
    if (ended && ofRun === null) return { badge: RUN_STATUS[run.state], lines: [reasonLine] };
    if (run.state === 'done' && outcome === 'complete') return { badge: 'succeeded', lines: [{ key: 'admin.reason.ok' }] };
    if (run.state === 'failed' && outcome === 'complete') return { badge: 'failed', lines: [reasonLine] };
    if (ended && outcome === 'partial') return { badge: 'partial', lines: [{ key: 'admin.run.partial' }].concat(extra) };
    if (ended && outcome === 'none') return { badge: 'failed', lines: [{ key: 'admin.run.noneRan' }].concat(extra) };
    console.error('secpatrol admin: unexpected run view', run.state, ofRun, outcome);
    return { badge: RUN_STATUS[run.state] || 'failed', lines: [reasonLine] };
  }
  /** §10.3: the one message written to the status region when a run ends during this page view. */
  function endMessage(ofRun, outcome, open) {
    if (ofRun === null) return { key: 'admin.run.endedNoResults' };
    if (outcome === 'complete') return { key: 'admin.run.ended', vars: { n: open } };
    if (outcome === 'partial') return { key: 'admin.run.endedPartial', vars: { n: open } };
    if (outcome === 'none') return { key: 'admin.run.endedNone' };
    console.error('secpatrol admin: unexpected end of run', ofRun, outcome);
    return { key: 'admin.run.endedNoResults' };
  }
  /** §10.6 P2-2: the one toast after create, by the `run` of the answer; it never names the run id. */
  function createdToast(run) {
    if (run === null) return { key: 'wiz.created', kind: 'ok' };
    if (run && typeof run.runId === 'string') return { key: 'admin.runs.createdStarted', kind: 'ok' };
    if (run && run.skipped === 'stopping') return { key: 'admin.runs.createdNotStarted', kind: 'warn' };
    if (run && run.skipped === 'already_running') return { key: 'admin.runs.createdStarted', kind: 'ok' };
    console.error('secpatrol admin: unexpected run of a new project', run);
    return { key: 'wiz.created', kind: 'ok' };
  }
  /** Whole minutes since `startedAt`; a clock skew or a bad value reads as 0. */
  function elapsedMin(startedAt, now) {
    var ms = now - Date.parse(startedAt);
    if (!(ms > 0)) return 0;
    return Math.floor(ms / 60000);
  }
  /** True when the report was written after the run started (it is that run's report). */
  function reportOfRun(reportAt, run) {
    return !!run && !!run.startedAt && Date.parse(reportAt) >= Date.parse(run.startedAt);
  }
  function runBadge(view) {
    if (view.badge === null) return h('span', { class: 'muted', text: t('common.never') });
    return badge(t('runStatus.' + view.badge), 'run run-' + view.badge);
  }

  function apiS(method, path, body) { return api(method, path, body, S.session && S.session.csrf); }
  /** A 401 means the session ended: go back to sign-in. */
  function guard401(r) {
    if (r.status === 401) { S.session = null; loadSetup().then(render); return true; }
    return false;
  }

  // ---------------------------------------------------------------- projects list

  /** SECPATROL_ADMIN_MODE=view (Part R): no wizard, no Run now, no settings. */
  function isView() { return !!S.session && S.session.mode === 'view'; }

  function screenProjects() {
    var wrap = h('div', null,
      pageHead(t('projects.title'), isView() ? t('admin.viewOnly.sub') : t('admin.projects.sub'),
        isView() ? null : [btn(t('projects.add'), function () { S.wiz = null; location.hash = '#/projects/new'; }, { kind: 'primary' })]));
    var body = h('div');
    wrap.appendChild(body);
    var extBody = h('div');
    wrap.appendChild(extBody);
    if (S.session && S.session.external) loadExternalList(extBody);
    apiS('GET', '/api/projects').then(function (r) {
      if (guard401(r)) return;
      if (r.status !== 200) { body.appendChild(h('div', { class: 'alert error', role: 'alert' }, t('admin.errInternal'))); return; }
      var cols = [
        { head: t('projects.name'), cell: function (p) { return h('a', { href: '#/projects/' + encodeURIComponent(p.id), text: p.id }); } },
        { head: t('projects.components'), cell: function (p) { return h('span', null, p.components.map(compChip)); } },
        { head: t('projects.open'), cell: function (p) { return p.open === null || p.open === undefined ? '—' : fmtNum(p.open); } },
        { head: t('projects.lastRun'), cell: function (p) {
          // `outcome` is null when the report is not the latest run's (ofRun === null, §10.1).
          var outcome = p.outcome === undefined ? null : p.outcome;
          return runBadge(runView(p.run, outcome === null ? null : (p.run && p.run.runId) || '', outcome));
        } },
      ];
      var list = r.data.projects || [];
      var stale = list.filter(function (p) { return p.staleness && p.staleness.stale; });
      if (stale.length && !isView()) body.appendChild(staleCard(stale));
      body.appendChild(card(t('projects.all'), table(cols, list, isView() ? 'admin.viewOnly.noProjects' : 'projects.empty')));
    });
    return wrap;
  }

  // ---------------------------------------------------------------- "Scanned elsewhere" (Part A, read only)

  /** The staleness and coverage marks of one external profile (§3.5): never Run now, no settings. */
  function extMarks(p) {
    var marks = [];
    if (p.neverScanned) marks.push(badge(t('admin.ext.never'), 'warn'));
    else if (p.stale) marks.push(badge(t('admin.ext.stale'), 'warn'));
    if (p.partial) marks.push(badge(t('admin.ext.partial'), 'warn'));
    return marks.length ? h('span', null, marks.map(function (m, i) { return [i ? ' ' : null, m]; })) : '—';
  }

  function loadExternalList(into) {
    apiS('GET', '/api/external').then(function (r) {
      if (guard401(r)) return;
      if (r.status !== 200) { into.appendChild(h('div', { class: 'alert error', role: 'alert' }, t('admin.errInternal'))); return; }
      var cols = [
        { head: t('admin.ext.profile'), cell: function (p) { return h('a', { href: '#/external/' + encodeURIComponent(p.profile), text: p.profile }); } },
        { head: t('projects.open'), cell: function (p) { return p.open === null || p.open === undefined ? '—' : fmtNum(p.open); } },
        { head: t('admin.ext.lastScan'), cell: function (p) { return p.lastScannedAt ? fmtDate(p.lastScannedAt) : t('admin.ext.never'); } },
        { head: t('admin.ext.checks'), cell: extMarks },
      ];
      var profiles = r.data.profiles || [];
      var emptyKey = r.data.available === false ? 'admin.ext.unavailable' : 'admin.ext.empty';
      into.appendChild(card(t('admin.ext.title'), h('div', null, h('p', { class: 'help', text: t('admin.ext.sub') }), table(cols, profiles, emptyKey))));
    });
  }

  function screenExternal(profile) {
    var wrap = h('div');
    var titles = { open: {}, toggle: function (fp) { if (titles.open[fp] === true) delete titles.open[fp]; else titles.open[fp] = true; draw(); } };
    var data = null, notFound = false;
    function draw() { redraw(drawNow); }
    function drawNow() {
      clear(wrap);
      wrap.appendChild(h('p', { class: 'crumbs' }, h('a', { href: '#/projects', text: t('nav.projects') }), ' / ', t('admin.ext.title'), ' / ', profile));
      if (notFound) {
        wrap.appendChild(pageHead(t('common.notFound')));
        wrap.appendChild(empty('admin.ext.notFound', h('a', { href: '#/projects', text: t('common.back') })));
        return;
      }
      if (!data) { wrap.appendChild(pageHead(profile)); return; }
      var p = data.profile, summary = data.summary;
      wrap.appendChild(pageHead(profile, t('admin.ext.readOnly')));
      // §3.5: one rule for staleness; the warning stands above the numbers.
      if (p.neverScanned) wrap.appendChild(h('div', { class: 'alert warn' }, t('admin.ext.neverAlert')));
      else if (p.stale) wrap.appendChild(h('div', { class: 'alert warn' }, t('admin.ext.staleAlert', { when: fmtDate(p.lastScannedAt) })));
      if (p.partial) wrap.appendChild(h('div', { class: 'alert warn' }, t('admin.ext.partialAlert')));
      wrap.appendChild(card(t('admin.ext.lastScan'), kv([[t('admin.ext.lastScan'), p.lastScannedAt ? fmtDate(p.lastScannedAt) : t('admin.ext.never')], [t('admin.ext.checks'), extMarks(p)]])));
      var none = p.neverScanned || summary.reportAt === null;
      if (!none) wrap.appendChild(sevTiles(summary));
      // resultsCard reads `coverage.outcome` to word an empty list; an external profile has only complete / partial / none.
      summary.coverage = { ofRun: null, outcome: p.neverScanned ? 'none' : p.partial ? 'partial' : 'complete', scanners: [] };
      wrap.appendChild(resultsCard(summary, data.findings || [], null, titles));
    }
    draw();
    apiS('GET', '/api/external/' + encodeURIComponent(profile)).then(function (r) {
      if (guard401(r)) return;
      if (r.status === 404) { notFound = true; draw(); return; }
      if (r.status !== 200) { draw(); return; }
      data = r.data;
      draw();
    });
    return wrap;
  }

  /** §3.5: the projects whose last finished scan is older than their schedule allows, with Run now. */
  function staleCard(list) {
    function runNow(p) {
      apiS('POST', '/api/projects/' + encodeURIComponent(p.id) + '/runs', {}).then(function (r) {
        if (guard401(r)) return;
        if (r.status === 202) toast(t('admin.runs.started'), 'ok');
        else if (r.status === 409 && r.data && r.data.error === 'stopping') toast(t('admin.runStopping'), 'warn');
        else if (r.status === 409) toast(t('admin.runAlready', { project: p.id }), 'warn');
        else toast(t('admin.errInternal'), 'error');
        redraw(render);
      });
    }
    var cols = [
      { head: t('projects.name'), cell: function (p) { return h('a', { href: '#/projects/' + encodeURIComponent(p.id), text: p.id }); } },
      { head: t('admin.stale.last'), cell: function (p) { return p.staleness.reason === 'never' ? t('admin.stale.neverShort') : fmtDate(p.staleness.lastScanned); } },
      { head: t('common.actions'), cell: function (p) {
        var busy = p.run && (p.run.state === 'queued' || p.run.state === 'running');
        return btn(t('sched.runNow'), function () { runNow(p); }, { kind: 'small', disabled: busy, id: 'stale-run-' + p.id });
      } },
    ];
    var c = card(t('admin.stale.title'), h('div', null, h('p', { class: 'help', text: t('admin.stale.help') }), table(cols, list, 'projects.empty')));
    c.id = 'stale-card';
    return c;
  }

  // ---------------------------------------------------------------- "Add project" wizard (§5.1)

  function newWizard() {
    return { step: 0, maxStep: 0, id: '', description: '', srcType: 'path', repo: '', localPath: '.', components: [], detected: false,
      detectionId: null, truncated: false, scope: [], scopeSet: false, excludePaths: [], schedule: defaultSchedule(), runNow: true, err: null, busy: false,
      facts: null, factsBusy: false, factsErr: null, redetected: false, exErr: null, detectSeq: 0, factsSeq: 0 };
  }
  /**
   * §10.7: the facts of the current source (from POST /api/detect). A folder whose git history cannot be read
   * takes "leaks" out of the scope, also when it was ticked, so the review never lists it.
   */
  function applyFacts(w, facts) {
    w.facts = facts;
    if (facts && facts.gitRepo === false) w.scope = w.scope.filter(function (x) { return x !== 'leaks'; });
  }
  /** The scope step can go on only with facts of the current source (a new source clears the detection). */
  function factsReady(w) { return w.detectionId !== null && w.facts !== null && !w.factsBusy; }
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
  var EXCL_MAX_ROWS = 50;
  var EXCL_MAX_LEN = 200;
  /**
   * §10.4: the first rule the rows break, as { key, row, field } (`row` 1-based as the screen shows the rows,
   * blank rows included; `field` 'glob' | 'reason' | null), or null. Order: too many filled rows; then row by
   * row: too long (glob first), a glob not of the shape folder/*, an empty reason.
   */
  function checkExcludeRows(rows) {
    var filled = rows.filter(function (e) { return e.glob !== '' || e.reason !== ''; });
    if (filled.length > EXCL_MAX_ROWS) return { key: 'admin.excl.err.tooMany', row: null, field: null };
    for (var i = 0; i < rows.length; i++) {
      var e = rows[i];
      if (e.glob === '' && e.reason === '') continue;
      if (e.glob.length > EXCL_MAX_LEN) return { key: 'admin.excl.err.long', row: i + 1, field: 'glob' };
      if (e.reason.length > EXCL_MAX_LEN) return { key: 'admin.excl.err.long', row: i + 1, field: 'reason' };
      if (!exclGlobOk(e.glob)) return { key: 'admin.excl.err.glob', row: i + 1, field: 'glob' };
      if (!exclReasonOk(e.reason)) return { key: 'admin.excl.err.reason', row: i + 1, field: 'reason' };
    }
    return null;
  }
  function exclErrText(c) { return t(c.key, { row: c.row }); }
  /** aria-invalid for the input `field` of the 0-based row `i` (both inputs when the check names no field). */
  function invalid(c, i, field) { return c !== null && c.row === i + 1 && (c.field === field || c.field === null) ? 'true' : null; }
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
      if (!w.components.length) return t('admin.wiz.errNoComponents');
      if (w.components.some(function (c) { return !c.name.trim() || !c.path.trim(); })) return t('wiz.errCompPath');
      if (w.components.some(function (c) { return !c.languages.length; })) return t('wiz.errCompLang');
      var names = w.components.map(function (c) { return c.name.trim(); });
      if (names.some(function (n, i) { return names.indexOf(n) !== i; })) return t('wiz.errCompDup');
    }
    if (step === 2) {
      // §10.4: the row check is stored for draw (aria-invalid on that row) and cleared by the next check that passes.
      w.exErr = checkExcludeRows(w.excludePaths);
      // §10.7: the scope is chosen only with the facts of the current source.
      if (!factsReady(w)) return t('admin.wiz.checkingSource');
      if (!w.scope.length) return t('easy.confirm.nothing');
      if (w.exErr !== null) return exclErrText(w.exErr);
    }
    if (step === 3) return schedError(w.schedule);
    return null;
  }
  /** A refused source or a failed create, as the user should read it. */
  function apiError(r) {
    if (r.data && r.data.error === 'invalid_source') return reasonText(r.data.reason);
    if (r.data && r.data.error === 'exists') return t('projects.errExists');
    if (r.data && r.data.error === 'invalid_schedule') return t('admin.sched.errSave');
    if (r.data && /^clone_|^config_invalid$/.test(String(r.data.error))) return reasonText(r.data.error);
    if (r.data && r.data.error === 'invalid_input') {
      var f = r.data.fields || [];
      if (f.indexOf('id') >= 0) return t('projects.errId');
      if (f.indexOf('components') >= 0) return t('wiz.errCompPath');
      if (f.indexOf('scope') >= 0) return t('easy.confirm.nothing');
      if (f.indexOf('excludePaths') >= 0) return t('excl.err');
    }
    return t('admin.errInternal');
  }

  function screenWizard() {
    if (!S.wiz) S.wiz = newWizard();
    var w = S.wiz;
    var wrap = h('div');
    /** Draws this wizard again, also when a language change rebuilt the screen while a request was out. */
    function redrawWiz() {
      if (wrap.isConnected) { draw(); return; }
      if (S.wiz === w && route() === 'projects/new') render();
    }
    function draw() { redraw(drawNow); }
    function go(to) {
      if (to > w.step) { var e = wizError(w, w.step); if (e) { w.err = e; draw(); return; } }
      w.err = null; w.redetected = false; w.step = to; w.maxStep = Math.max(w.maxStep, to); draw(); window.scrollTo(0, 0);
      needFacts();
    }
    /** A new source: the detection and its facts belong to the old one. */
    function sourceChanged() { w.detected = false; w.detectionId = null; w.facts = null; w.factsErr = null; w.factsBusy = false; w.detectSeq++; }
    /**
     * §10.7: each detect request takes a number; sourceChanged() and a newer request move it on, so an answer
     * for an older source (or an older request) is dropped instead of being stored as the facts of this one.
     */
    function detect() {
      var seq = ++w.detectSeq;
      w.busy = true; w.err = null; draw();
      apiS('POST', '/api/detect', { source: wizSource(w) }).then(function (r) {
        w.busy = false;
        if (seq !== w.detectSeq) { redrawWiz(); return; }
        if (guard401(r)) return;
        if (r.status !== 200) { w.err = apiError(r); redrawWiz(); return; }
        w.detected = true;
        w.detectionId = r.data.detectionId;
        w.truncated = r.data.truncated === true;
        w.components = (r.data.components || []).map(function (c) { return { name: c.name, path: c.path, languages: c.languages.slice(), from: c.fromManifest }; });
        if (!w.scopeSet) w.scope = (r.data.scope || []).slice();
        applyFacts(w, r.data.facts || null);
        redrawWiz();
      });
    }
    /**
     * §10.7: the scope step asks for the facts of the current source by itself (the same call as Detect). It
     * stores only detectionId and facts: the components the admin added or edited stay as they are.
     */
    function checkFacts() {
      var seq = ++w.detectSeq;
      w.factsBusy = true; w.factsErr = null; draw();
      w.factsSeq = seq;
      apiS('POST', '/api/detect', { source: wizSource(w) }).then(function (r) {
        // Only the newest facts request clears factsBusy; an answer older than the source or a newer request is dropped.
        if (seq === w.factsSeq) w.factsBusy = false;
        if (seq !== w.detectSeq) { redrawWiz(); return; }
        if (guard401(r)) return;
        if (r.status !== 200) { w.factsErr = apiError(r); redrawWiz(); return; }
        w.detectionId = r.data.detectionId;
        applyFacts(w, r.data.facts || null);
        redrawWiz();
      });
    }
    function needFacts() {
      if (WIZ_STEPS[w.step] === 'scope' && !w.factsBusy && w.factsErr === null && (w.detectionId === null || w.facts === null)) checkFacts();
    }
    function create() {
      for (var i = 0; i < WIZ_STEPS.length - 1; i++) { var e = wizError(w, i); if (e) { w.err = e; w.step = i; draw(); needFacts(); return; } }
      w.busy = true; draw();
      var body = { id: w.id, description: w.description, source: wizSource(w), detectionId: w.detectionId, runNow: w.runNow,
        components: w.components.map(function (c) { return { name: c.name.trim(), path: c.path.trim(), languages: c.languages }; }), scope: w.scope,
        excludePaths: exclRows(w).map(function (e) { return { glob: e.glob, reason: e.reason }; }), schedule: schedBody(w.schedule) };
      apiS('POST', '/api/projects', body).then(function (r) {
        w.busy = false;
        if (guard401(r)) return;
        if (r.status === 409 && r.data && r.data.error === 'detection_expired') {
          // §10.7: the server no longer knows the detection of this url source: look again, then let the
          // admin check the rows that will really be used before creating.
          w.detectionId = null; w.facts = null; w.factsErr = null; w.err = null; w.step = 2; w.redetected = true;
          if (wrap.isConnected) checkFacts(); else redrawWiz();
          return;
        }
        if (r.status !== 201) { w.err = apiError(r); if (r.data && (r.data.error === 'exists' || r.data.error === 'invalid_source')) w.step = 0; redrawWiz(); return; }
        S.wiz = null;
        location.hash = '#/projects/' + encodeURIComponent(r.data.id);
        var ct = createdToast(r.data.run === undefined ? null : r.data.run);
        toast(t(ct.key, { id: r.data.id }), ct.kind);
      });
    }
    function sourceStep() {
      return h('div', null,
        h('div', { class: 'form-grid' },
          field(t('projects.id'), input({ id: 'wiz-id', value: w.id, placeholder: 'acme-shop', oninput: function (e) { w.id = e.target.value.trim(); } }), t('projects.idHelp')),
          field(t('project.description') + ' (' + t('common.optional') + ')', input({ id: 'wiz-desc', value: w.description, maxlength: '500', oninput: function (e) { w.description = e.target.value; } }))),
        h('fieldset', { class: 'checks kind' }, h('legend', { text: t('wiz.srcType') }),
          h('label', { class: 'check' }, h('input', { id: 'wiz-src-kind-repo', type: 'radio', name: 'src', checked: w.srcType === 'repo' || null, onchange: function () { w.srcType = 'repo'; sourceChanged(); draw(); } }), h('span', { text: t('wiz.srcRepo') })),
          h('label', { class: 'check' }, h('input', { id: 'wiz-src-kind-path', type: 'radio', name: 'src', checked: w.srcType === 'path' || null, onchange: function () { w.srcType = 'path'; sourceChanged(); draw(); } }), h('span', { text: t('wiz.srcPath') }))),
        w.srcType === 'repo'
          ? field(t('projects.repo'), input({ id: 'wiz-src-repo', value: w.repo, placeholder: 'https://git.example.com/acme-example/acme-shop.git', spellcheck: 'false', oninput: function (e) { w.repo = e.target.value; sourceChanged(); } }), t('wiz.repoHelp'))
          : field(t('wiz.localPath'), input({ id: 'wiz-src-path', value: w.localPath, placeholder: 'acme-shop', spellcheck: 'false', oninput: function (e) { w.localPath = e.target.value; sourceChanged(); } }), t('wiz.localPathHelp')));
    }
    function componentsStep() {
      var rows = w.components.map(function (c, i) {
        return h('li', { class: 'wc' },
          h('div', { class: 'form-grid' },
            field(t('comp.name'), input({ id: 'comp-' + i + '-name', value: c.name, oninput: function (e) { c.name = e.target.value; } })),
            field(t('admin.comp.path'), input({ id: 'comp-' + i + '-path', value: c.path, placeholder: 'api', oninput: function (e) { c.path = e.target.value; } }))),
          h('fieldset', { class: 'checks' }, h('legend', { text: t('comp.langs') }), LANGUAGE_IDS.map(function (l) {
            return h('label', { class: 'check' }, h('input', { id: 'comp-' + i + '-lang-' + l, type: 'checkbox', checked: c.languages.indexOf(l) >= 0 || null, onchange: function (e) {
              c.languages = e.target.checked ? c.languages.concat(l) : c.languages.filter(function (x) { return x !== l; });
            } }), h('span', { text: langName(l) }));
          })),
          h('div', { class: 'row' },
            h('span', { class: 'muted small', text: c.from ? t('wiz.fromManifest', { file: c.from }) : t('wiz.fromHand') }),
            h('span', { class: 'grow' }),
            btn(t('common.remove'), function () { w.components = w.components.filter(function (x) { return x !== c; }); draw(); }, { kind: 'small danger', id: 'comp-' + i + '-remove', fallback: 'comp-add' })));
      });
      return h('div', null,
        h('div', { class: 'subcard' },
          h('h3', { text: t('admin.wiz.detectTitle') }),
          h('p', { class: 'help', text: t('admin.wiz.detectHelp') }),
          btn(w.detected ? t('wiz.detectAgain') : t('wiz.detect'), detect, { kind: 'primary', disabled: w.busy, id: 'wiz-detect' }),
          w.detected ? h('div', { class: 'alert info' }, t('admin.wiz.detectedN', { n: w.components.length })) : null,
          w.truncated ? h('div', { class: 'alert warn' }, t('admin.wiz.truncated')) : null),
        w.components.length ? h('ul', { class: 'wc-list' }, rows) : empty('wiz.noComponents'),
        btn(t('comp.add'), function () { w.components.push({ name: '', path: '', languages: [], from: null }); draw(); }, { id: 'comp-add' }));
    }
    function scopeStep() {
      // §10.7: the rows are shown only with facts of the current source.
      if (w.factsBusy) return h('div', null, h('p', { class: 'help', role: 'status', text: t('admin.wiz.checkingSource') }));
      if (w.factsErr !== null) {
        return h('div', null, h('div', { class: 'alert error', role: 'alert' }, w.factsErr),
          btn(t('admin.wiz.retry'), checkFacts, { kind: 'primary', id: 'wiz-retry' }));
      }
      if (!factsReady(w)) return h('div', null, h('p', { class: 'help', role: 'status', text: t('admin.wiz.checkingSource') }));
      var noGit = w.facts.gitRepo === false;
      return h('div', null,
        w.redetected ? h('div', { class: 'alert info' }, t('admin.wiz.redetected')) : null,
        h('ul', { class: 'plan-list' }, SCOPE_IDS.map(function (id) {
          var on = w.scope.indexOf(id) >= 0;
          var off = id === 'leaks' && noGit;
          return h('li', { class: 'plan' + (on ? ' on' : '') },
            h('label', { class: 'check' }, h('input', { id: 'wiz-scope-' + id, type: 'checkbox', checked: on || null, disabled: off || null, onchange: function (e) {
              w.scopeSet = true;
              w.scope = e.target.checked ? SCOPE_IDS.filter(function (x) { return x === id || w.scope.indexOf(x) >= 0; }) : w.scope.filter(function (x) { return x !== id; });
              draw();
            } }),
              h('span', null, h('strong', { text: t('easy.plan.' + id) }), h('br'), h('span', { class: 'help', text: t('easy.plan.' + id + 'Help') }))),
            off ? h('p', { class: 'help', text: t('admin.wiz.leaksNoGit') }) : null);
        })),
        w.scope.length ? null : h('div', { class: 'alert warn' }, t('easy.confirm.nothing')),
        exclBlock());
    }
    /** ADR-0011: places whose findings are left out of the open count (glob + reason per row). */
    function exclBlock() {
      var rows = w.excludePaths.map(function (e, i) {
        return h('li', { class: 'wc' },
          h('div', { class: 'form-grid' },
            field(t('excl.glob'), input({ id: 'excl-' + i + '-glob', value: e.glob, placeholder: 'e2e-targets/*', spellcheck: 'false', 'aria-invalid': invalid(w.exErr, i, 'glob'), oninput: function (ev) { e.glob = ev.target.value; } }), t('excl.globHelp')),
            field(t('excl.reason'), input({ id: 'excl-' + i + '-reason', value: e.reason, maxlength: '200', 'aria-invalid': invalid(w.exErr, i, 'reason'), oninput: function (ev) { e.reason = ev.target.value; } }))),
          h('div', { class: 'row' }, h('span', { class: 'grow' }),
            btn(t('common.remove'), function () { w.excludePaths = w.excludePaths.filter(function (x) { return x !== e; }); draw(); }, { kind: 'small danger', id: 'excl-' + i + '-remove', fallback: 'excl-add' })));
      });
      return h('div', { class: 'subcard' },
        h('h3', { text: t('excl.title') }),
        h('p', { class: 'help', text: t('excl.help') }),
        rows.length ? h('ul', { class: 'wc-list' }, rows) : h('p', { class: 'muted', text: t('excl.none') }),
        btn(t('excl.add'), function () { w.excludePaths.push({ glob: '', reason: '' }); draw(); }, { id: 'excl-add' }));
    }
    function scheduleStep() { return scheduleForm(w.schedule, 'wiz-sched', draw); }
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
          [t('excl.title'), exclRows(w).length ? h('span', null, exclRows(w).map(function (e) { return h('span', { class: 'chip', text: e.glob }); })) : '—'],
          [t('wiz.step.schedule'), schedSummary(w.schedule)],
        ]),
        h('div', { class: 'alert info' }, t('admin.wiz.notCovered')),
        toggle(t('wiz.runNow'), w.runNow, function (v) { w.runNow = v; }, 'wiz-run-now'));
    }
    function drawNow() {
      clear(wrap);
      var k = WIZ_STEPS[w.step];
      var stepper = h('ol', { class: 'stepper' }, WIZ_STEPS.map(function (key, i) {
        var label = [h('span', { class: 'stp-n' }, i < w.step ? '✓' : String(i + 1)), stepName(key)];
        return h('li', { class: 'stp' + (i === w.step ? ' cur' : '') + (i < w.step ? ' done' : '') },
          i <= w.maxStep && i !== w.step
            ? h.apply(null, ['button', { id: 'wiz-step-' + i, 'data-focus-fallback': 'wiz-next', type: 'button', class: 'stp-btn', onclick: function () { go(i); } }].concat(label))
            : h.apply(null, ['span', { class: 'stp-btn', 'aria-current': i === w.step ? 'step' : null }].concat(label)));
      }));
      var body = k === 'source' ? sourceStep() : k === 'components' ? componentsStep() : k === 'scope' ? scopeStep() : k === 'schedule' ? scheduleStep() : reviewStep();
      var nav = h('div', { class: 'wiz-nav' },
        h('span', { class: 'grow' }),
        w.step > 0 ? btn(t('wiz.back'), function () { go(w.step - 1); }, { id: 'wiz-back', fallback: 'wiz-next' }) : null,
        w.step < WIZ_STEPS.length - 1
          ? btn(t('wiz.next'), function () { go(w.step + 1); }, { kind: 'primary', disabled: k === 'scope' && !factsReady(w), id: 'wiz-next', fallback: 'wiz-create' })
          : btn(t('wiz.create'), create, { kind: 'primary', disabled: w.busy, id: 'wiz-create' }));
      wrap.appendChild(h('p', { class: 'crumbs' }, h('a', { href: '#/projects', text: t('nav.projects') }), ' / ', t('wiz.title')));
      wrap.appendChild(pageHead(t('wiz.title')));
      wrap.appendChild(stepper);
      wrap.appendChild(card(t('wiz.stepTitle', { n: w.step + 1, total: WIZ_STEPS.length, name: stepName(k) }), h('div', null, h('p', { class: 'help', text: stepHelp(k) }), body)));
      if (w.err) wrap.appendChild(h('div', { class: 'alert error', role: 'alert' }, w.err));
      wrap.appendChild(nav);
    }
    draw();
    needFacts();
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
  var TITLE_MAX = 140;
  /** §10.9: a title longer than 140 characters is cut there with "…" (by characters, not rendered lines). */
  function cutTitle(s) {
    if (s.length > TITLE_MAX) return { text: s.slice(0, TITLE_MAX) + '…', cut: true };
    return { text: s, cut: false };
  }
  /**
   * One row as in the mock findings list (screenFindings), without selection and actions. `titles.open` holds
   * the fingerprints of the rows whose whole title is shown; `titles.toggle(fp)` opens or closes one (§10.9).
   */
  function findingRow(x, i, titles) {
    var c = cutTitle(x.title);
    var open = c.cut && titles.open[x.fingerprint] === true;
    var more = c.cut
      ? h('button', { id: 'f-' + i + '-more', class: 'btn small ghost', type: 'button', 'aria-expanded': open ? 'true' : 'false', onclick: function () { titles.toggle(x.fingerprint); } }, t(open ? 'admin.results.less' : 'admin.results.more'))
      : null;
    var chip = x.scannerId !== null && x.scannerId !== undefined ? t('admin.scanner.' + x.scannerId) : x.scanner;
    return h('li', { class: 'f-row plain sev-edge-' + x.severity },
      h('div', { class: 'f-main' },
        h('span', { class: 'f-title', text: open ? x.title : c.text }), more ? ' ' : null, more,
        h('div', { class: 'f-sub' }, code(x.rule), ' ', h('span', { class: 'muted', text: x.location })),
        h('div', { class: 'f-meta' }, sevBadge(x.severity), scanBadge(x.mark), h('span', { class: 'chip', text: chip }))),
      h('div', { class: 'f-when' }, x.firstSeen ? h('span', { class: 'small muted', text: t('f.firstSeen', { when: fmtDate(x.firstSeen) }) }) : null));
  }
  /**
   * The results card. §10.3: without a report it never tells the reader to run a scan (a scan may be
   * running); while a run is going, the line says whether the results are the earlier ones or already this
   * run's. §10.1: the empty list says "well done" only when every chosen check ran.
   */
  function resultsCard(summary, findings, run, titles) {
    var busy = !!run && (run.state === 'queued' || run.state === 'running');
    var ended = !!run && (run.state === 'done' || run.state === 'failed');
    if (summary.reportAt === null) {
      var notes = summary.problems.filter(function (p) { return p !== 'report_missing' && p !== 'index_missing'; });
      return card(t('findings.list'), h('div', null,
        notes.map(function (p) { return h('div', { class: 'alert warn' }, t('admin.results.problem.' + p)); }),
        busy ? empty('admin.results.running') : empty('admin.results.none')));
    }
    var when = fmtDate(summary.reportAt);
    var own = reportOfRun(summary.reportAt, run);
    var atLine = null;
    if (busy && !own) atLine = t('admin.results.earlier', { when: when });
    if (busy && own) atLine = t('admin.results.finishing');
    if (ended && own) atLine = t('admin.results.reportAt', { when: when });
    // ended && !own: the older-report line above the tiles says it (§10.1).
    if (!busy && !ended) atLine = t('admin.results.reportAt', { when: when });
    var outcome = summary.coverage ? summary.coverage.outcome : null;
    var head = findings === null ? null : h('div', { class: 'f-head' }, h('span', { class: 'muted', text: t('ff.count', { n: fmtNum(findings.length) }) }));
    var listEl = null;
    // §10.9: above the list, the text is the tool's own (English) and the order is most urgent first.
    var notes = null;
    if (findings !== null && findings.length) {
      notes = [h('p', { class: 'help', text: t('admin.results.toolText') }), h('p', { class: 'help', text: t('admin.results.order') })];
      listEl = h('ul', { class: 'f-list' }, findings.map(function (x, i) { return findingRow(x, i, titles); }));
    }
    // Review of 2026-12-03: with no check finished, the empty list does not speak of "the checks that ran".
    if (findings !== null && !findings.length && outcome === 'complete') listEl = empty('ff.emptyClean');
    if (findings !== null && !findings.length && outcome === 'partial') listEl = empty('admin.results.emptyPartial');
    // 'unknown': a report is there but its checks could not be read, so nothing is called clean.
    if (findings !== null && !findings.length && outcome === 'unknown') listEl = empty('admin.results.emptyPartial');
    if (findings !== null && !findings.length && outcome === 'none') listEl = empty('admin.results.emptyNone');
    return card(t('findings.list'), h('div', null,
      atLine ? h('p', { class: 'help', text: atLine }) : null,
      summary.problems.map(function (p) { return h('div', { class: 'alert warn' }, t('admin.results.problem.' + p)); }),
      summary.excludedNotes && summary.excludedNotes.overHalf ? h('div', { class: 'alert warn' }, t('results.excludedOverHalf', { n: fmtNum(summary.excludedNotes.excluded), total: fmtNum(summary.excludedNotes.repoFindings) })) : null,
      summary.excludedNotes && summary.excludedNotes.returned > 0 ? h('div', { class: 'alert warn' }, t('results.excludedReturned', { n: fmtNum(summary.excludedNotes.returned) })) : null,
      summary.shown < summary.total ? h('div', { class: 'alert warn' }, t('admin.results.truncated', { shown: fmtNum(summary.shown), total: fmtNum(summary.total) })) : null,
      head, notes, listEl,
      summary.ignored > 0 ? h('p', { class: 'help', text: t('admin.results.ignored', { n: fmtNum(summary.ignored) }) }) : null));
  }

  var pollTimer = null;
  /** §10.1: one row per scanner of the chosen scope, with its result and the reason when it did not run. */
  function scanReasonText(r) {
    var parts = [];
    if (r.reason !== null) parts.push(t('admin.scanReason.' + r.reason));
    if (r.state === 'failed' && r.id === 'trivy_fs') parts.push(t('admin.scanHint.trivy_fs'));
    if (r.state === 'failed' && r.id !== 'trivy_fs') parts.push(t('admin.scanHint.retry'));
    return parts.length ? parts.join(sentenceGap()) : '—';
  }
  function checksTable(rows) {
    return h('div', null,
      h('h3', { text: t('admin.run.checks') }),
      table([
        { head: t('admin.run.check'), cell: function (r) { return t('admin.scanner.' + r.id); } },
        { head: t('admin.run.scopeCol'), cell: function (r) { return t('easy.plan.' + r.scope); } },
        // The mock's cell.disabled says 'Off in config', but the server also turns a check off for a missing lockfile or
        // git history; a plain 'Off' leaves the cause to the reason column.
        { head: t('admin.run.result'), cell: function (r) { return badge(r.state === 'disabled' ? t('admin.run.off') : t('cell.' + r.state), 'cell cell-' + r.state); } },
        { head: t('runs.reason'), cell: scanReasonText },
      ], rows, 'admin.run.noneRan'));
  }

  function screenProject(id) {
    var wrap = h('div');
    // §10.3: the status region is made once, outside what draw() rebuilds, and only load() writes it.
    var statusEl = h('p', { class: 'help', id: 'run-status', role: 'status', 'aria-live': 'polite' });
    var screen = h('div', null, statusEl, wrap);
    var prevState = null;
    var data = null, notFound = false, findings = null, findingsAt = null;
    var exEdit = null, exBusy = false, exErr = null, exCheck = null;
    // The schedule card (§3.4): a draft while the form is open, and the state of the request.
    var schedEdit = null, schedBusy = false, schedErr = null;
    /** PUT the schedule (the server checks the values again); on success the page is read again. */
    function schedPut(draft, toastKey) {
      schedBusy = true; schedErr = null; draw();
      apiS('PUT', '/api/projects/' + encodeURIComponent(id) + '/schedule', schedBody(draft)).then(function (r) {
        schedBusy = false;
        if (guard401(r)) return;
        if (r.status === 200) { schedEdit = null; toast(t(toastKey), 'ok'); load(); return; }
        schedErr = r.status === 400 ? t('admin.sched.errSave') : t('admin.errInternal');
        draw();
      });
    }
    function schedSave() {
      var e = schedError(schedEdit);
      if (e) { schedErr = e; draw(); return; }
      schedPut(schedEdit, 'admin.sched.saved');
    }
    function schedToggle() {
      var d = draftOf(data.schedule);
      d.enabled = !d.enabled;
      schedPut(d, d.enabled ? 'sched.resumedToast' : 'sched.pausedToast');
    }
    /** The schedule, its next scan, the last scheduled scan or the last time left out and why. */
    function scheduleCard(sc) {
      var d = draftOf(sc);
      var manual = sc.kind === 'manual';
      var rows = [[t('wiz.step.schedule'), h('span', null, schedSummary(d), !manual && !sc.enabled ? [' ', badge(t('sched.paused'), '')] : null)]];
      if (!manual) {
        rows.push([t('admin.sched.next'), sc.enabled && sc.nextRun ? fmtDate(sc.nextRun) : '—']);
        rows.push([t('admin.sched.lastStarted'), sc.lastStarted ? fmtDate(sc.lastStarted) : '—']);
        if (sc.lastSkipped) rows.push([t('admin.sched.lastSkipped'), t('admin.sched.skipLine', { when: fmtDate(sc.lastSkipped.due), reason: t('admin.sched.skip.' + sc.lastSkipped.reason) })]);
      }
      var body = schedEdit && !isView()
        ? h('div', null, scheduleForm(schedEdit, 'sched-edit', draw),
            schedErr ? h('div', { class: 'alert warn', role: 'alert' }, schedErr) : null,
            h('div', { class: 'row' },
              btn(t('admin.sched.save'), schedSave, { kind: 'primary', disabled: schedBusy, id: 'sched-save' }),
              btn(t('common.cancel'), function () { schedEdit = null; schedErr = null; draw(); }, { id: 'sched-cancel', fallback: 'sched-edit' })))
        : h('div', null, kv(rows),
            !manual && !sc.enabled ? h('p', { class: 'help', text: t('admin.sched.pausedHelp') }) : null,
            schedErr ? h('div', { class: 'alert warn', role: 'alert' }, schedErr) : null,
            // A view-only admin changes nothing (§5): the schedule is shown, never edited.
            isView() ? null : h('div', { class: 'row' },
              btn(t('sched.edit'), function () { schedEdit = draftOf(sc); schedErr = null; draw(); }, { id: 'sched-edit', disabled: schedBusy }),
              manual ? null : btn(sc.enabled ? t('admin.sched.pause') : t('admin.sched.resume'), schedToggle, { id: 'sched-toggle', disabled: schedBusy })));
      return card(t('wiz.step.schedule'), body);
    }
    // §10.9: fingerprints of the findings whose whole title is shown; kept across polls and draws.
    var openTitles = {};
    var titles = {
      open: openTitles,
      toggle: function (fp) {
        var wasOpen = titles.open[fp] === true;
        if (wasOpen) delete titles.open[fp];
        if (!wasOpen) titles.open[fp] = true;
        draw();
      },
    };
    /** ADR-0011: save the edited places of an existing project (PATCH; the server checks them again). */
    function exSave() {
      var rows = exEdit.filter(function (e) { return e.glob !== '' || e.reason !== ''; });
      // §10.4: name the row and the one rule it breaks; the server's 400 names the field only.
      exCheck = checkExcludeRows(exEdit);
      if (exCheck !== null) { exErr = exclErrText(exCheck); draw(); return; }
      exBusy = true; exErr = null; draw();
      apiS('PATCH', '/api/projects/' + encodeURIComponent(id), { excludePaths: rows }).then(function (r) {
        exBusy = false;
        if (guard401(r)) return;
        if (r.status === 200) { data.project = r.data.project; exEdit = null; toast(t('excl.saved'), 'ok'); load(); return; }
        exErr = r.status === 409 ? t('admin.excl.busy') : r.status === 400 ? t('excl.err') : t('admin.errInternal');
        draw();
      });
    }
    function loadFindings() {
      apiS('GET', '/api/projects/' + encodeURIComponent(id) + '/findings').then(function (r) {
        if (guard401(r)) return;
        if (r.status !== 200) return;
        var at = r.data.summary ? r.data.summary.reportAt : null;
        // §10.9: the open titles are cleared only when the findings of a newer report arrive.
        var newer = findingsAt !== null && at !== findingsAt;
        if (newer) openTitles = {};
        titles.open = openTitles;
        findings = r.data.findings || [];
        findingsAt = at;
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
        var now = data.run && data.run.state;
        var wasBusy = prevState === 'queued' || prevState === 'running';
        var isBusy = now === 'queued' || now === 'running';
        if (wasBusy && (now === 'done' || now === 'failed')) {
          var cov = data.results && data.results.coverage;
          var m = endMessage(cov ? cov.ofRun : null, cov ? cov.outcome : 'unknown', data.results ? data.results.open : 0);
          statusEl.textContent = t(m.key, m.vars ? { n: fmtNum(m.vars.n) } : undefined);
        }
        if (isBusy && !wasBusy) statusEl.textContent = '';
        prevState = now || null;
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
        if (r.status === 202) toast(t('admin.runs.started'), 'ok');
        else if (r.status === 409 && r.data && r.data.error === 'stopping') toast(t('admin.runStopping'), 'warn');
        else if (r.status === 409) toast(t('admin.runAlready', { project: id }), 'warn');
        else toast(t('admin.errInternal'), 'error');
        load();
      });
    }
    function draw() { redraw(drawNow); }
    function drawNow() {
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
      wrap.appendChild(pageHead(p.id, p.description || t('project.noDesc'), isView() ? null : [btn(t('sched.runNow'), runNow, { kind: 'primary', disabled: busy, id: 'proj-run' })]));
      // §3.5: the same staleness rule as the list of projects; it stands above everything else on the page.
      if (data.staleness && data.staleness.stale) wrap.appendChild(h('div', { class: 'alert warn', id: 'stale-alert' }, staleText(data.staleness)));
      var res = data.results;
      var cov = res && res.coverage ? res.coverage : null;
      var ofRun = cov ? cov.ofRun : null;
      var view = runView(run, ofRun, cov ? cov.outcome : null);
      var rows = [[t('runs.state'), runBadge(view)]];
      if (run && run.state !== 'idle') {
        rows.push([t('runs.started'), fmtDate(run.startedAt)]);
        if (view.lines.length) rows.push([t('runs.reason'), h('span', null, view.lines.map(function (l, i) { return [i ? h('br') : null, t(l.key)]; }))]);
      }
      var noReport = !res || res.reportAt === null;
      wrap.appendChild(card(t('projects.lastRun'), h('div', null,
        kv(rows),
        busy ? h('p', { class: 'help', text: t('admin.run.elapsed', { min: fmtNum(elapsedMin(run.startedAt, Date.now())) }) + (noReport ? sentenceGap() + t('admin.run.firstEstimate') : '') }) : null,
        cov && ofRun !== null && cov.scanners.length ? checksTable(cov.scanners) : null)));
      // §10.1: the warning and the older-report line stand above the tiles.
      if (cov && ofRun !== null && cov.outcome === 'partial') wrap.appendChild(h('div', { class: 'alert warn' }, t('admin.results.partialNote')));
      // Review of 2026-12-03: no check finished; the warning says so and no tiles of zeros are drawn below.
      if (cov && ofRun !== null && cov.outcome === 'none') wrap.appendChild(h('div', { class: 'alert warn' }, t('admin.results.noneNote')));
      if (res && res.reportAt !== null && run && (run.state === 'done' || run.state === 'failed') && !reportOfRun(res.reportAt, run)) {
        wrap.appendChild(h('p', { class: 'help', text: t('admin.results.olderReport', { when: fmtDate(res.reportAt) }) }));
      }
      // §10.3: no tiles until a report exists (they would read as "0 found").
      // Review of 2026-12-03: a report where no check finished has no numbers to show (all zeros read as "clean").
      if (data.results && data.results.reportAt !== null && !(cov && cov.outcome === 'none')) wrap.appendChild(sevTiles(data.results));
      if (data.results) wrap.appendChild(resultsCard(data.results, data.results.reportAt === findingsAt ? findings : null, run, titles));
      if (data.schedule) wrap.appendChild(scheduleCard(data.schedule));
      // §10.6 P2-5: source, components and checks under one title.
      wrap.appendChild(card(t('admin.project.what'), h('div', null,
        kv([[t('admin.wiz.source'), code(p.source.kind === 'url' ? p.source.url : p.source.path)],
          [t('projects.components'), h('span', null, p.components.map(compChip))],
          [t('admin.wiz.scope'), h('span', null, p.scope.map(function (s) { return h('span', { class: 'chip' }, t('easy.plan.' + s)); }))]]))));
      var ex = p.excludePaths || [];
      var exCounts = data.results && data.results.excludedPaths ? data.results.excludedPaths : [];
      if (exEdit === null) exEdit = ex.map(function (e) { return { glob: e.glob, reason: e.reason }; });
      var exRows = exEdit.map(function (e, i) {
        var c = exCounts.filter(function (x) { return x.glob === e.glob; })[0];
        return h('li', { class: 'wc' },
          h('div', { class: 'form-grid' },
            field(t('excl.glob'), input({ id: 'excl-' + i + '-glob', value: e.glob, placeholder: 'e2e-targets/*', spellcheck: 'false', 'aria-invalid': invalid(exCheck, i, 'glob'), oninput: function (ev) { e.glob = ev.target.value; } }), t('excl.globHelp')),
            field(t('excl.reason'), input({ id: 'excl-' + i + '-reason', value: e.reason, maxlength: '200', 'aria-invalid': invalid(exCheck, i, 'reason'), oninput: function (ev) { e.reason = ev.target.value; } }))),
          h('div', { class: 'row' },
            c ? h('span', { class: 'chip', text: t('excl.counts', { total: fmtNum(c.total), n: fmtNum(c.newCount) }) }) : null,
            h('span', { class: 'grow' }),
            btn(t('common.remove'), function () { exEdit = exEdit.filter(function (x) { return x !== e; }); draw(); }, { kind: 'small danger', id: 'excl-' + i + '-remove', fallback: 'excl-add' })));
      });
      // A view-only admin changes no project setting (the server answers 409 view_only), so the card is not drawn.
      if (!isView()) wrap.appendChild(card(t('excl.title'), h('div', null,
        h('p', { class: 'help', text: t('excl.help') }),
        // §10.6 P2-3: only when something was left out.
        data.results && data.results.reportAt !== null && data.results.excluded > 0 ? h('p', { class: 'help', text: t('results.excluded', { n: fmtNum(data.results.excluded) }) }) : null,
        exErr ? h('div', { class: 'alert warn' }, exErr) : null,
        exRows.length ? h('ul', { class: 'wc-list' }, exRows) : h('p', { class: 'muted', text: t('excl.none') }),
        h('div', { class: 'row' },
          btn(t('excl.add'), function () { exEdit.push({ glob: '', reason: '' }); draw(); }, { id: 'excl-add' }),
          btn(t('excl.save'), exSave, { kind: 'primary', disabled: exBusy || busy, id: 'excl-save' })),
        busy ? h('p', { class: 'help', text: t('admin.excl.busy') }) : null,
        ex.length ? h('div', null, h('p', { class: 'help', text: t('excl.yamlHelp') }), h('pre', { class: 'pre', text: exclYaml(ex) })) : null)));
    }
    draw();
    load();
    return screen;
  }

  // ---------------------------------------------------------------- router

  function route() {
    var r = (location.hash || '').replace(/^#\/?/, '').split('?')[0];
    return r || '';
  }

  /** §10.5: each screen sets its title, then its h1 takes focus. */
  function render() {
    var root = document.getElementById('root');
    applyLocale();
    var r = route();
    if (!S.session) {
      // Not signed in: only the setup and login screens exist (§1.1 item 2).
      if (r === 'setup') { setTitle(t('setup.title')); root.replaceChildren(screenSetup()); focusHead(); return; }
      if (r !== 'login') { location.hash = S.setupNeeded ? '#/setup' : '#/login'; return; }
      setTitle(t('auth.signInTitle'));
      root.replaceChildren(screenLogin());
      focusHead();
      return;
    }
    clearTimeout(pollTimer);
    navOpen = false;
    if (r === 'projects') { setTitle(t('projects.title')); root.replaceChildren(shell('projects', screenProjects())); focusHead(); return; }
    if (r === 'projects/new' && isView()) { location.hash = '#/projects'; return; }
    if (r === 'projects/new') { setTitle(t('wiz.title')); root.replaceChildren(shell('projects', screenWizard())); focusHead(); return; }
    var ex = /^external\/([A-Za-z0-9][A-Za-z0-9._-]{0,63})$/.exec(r);
    if (ex && S.session.external) { setTitle(ex[1]); root.replaceChildren(shell('projects', screenExternal(ex[1]))); focusHead(); return; }
    var m = /^projects\/([a-z0-9][a-z0-9-]{1,40})$/.exec(r);
    if (m) { setTitle(m[1]); root.replaceChildren(shell('projects', screenProject(m[1]))); focusHead(); return; }
    location.hash = '#/projects';
  }

  window.addEventListener('hashchange', render);
  Promise.all([loadSession(), loadSetup()]).then(render, render);
})();

# secpatrol admin UI mock

A clickable, static mock of the admin UI described in
[ADR-0009](../../adr/0009-admin-ui-and-pluggable-coverage.md) and [docs/goals.md](../../goals.md) (G5).
Once the maintainers approve it (the ADR-0009 "Settle step"), these screens are the acceptance target.

- No build step, no network, no external CDN. Plain HTML, CSS and ES2020.
- All state is in memory. Reloading the page resets it. Nothing is saved or sent.
- All data is fictional: projects `acme-shop`, `acme-blog`, `acme-internal`, hosts under `example.com`, AWS accounts
  `123456789012` / `111122223333` / `210987654321` (the last one is the account in the "connect AWS" flow). Advisory IDs such as `EXAMPLE-2026-0001` do not exist.
- The DOM is built with `createElement` / `textContent` only (no `innerHTML`).

## How to open it

Open `docs/mocks/admin-ui/index.html` in a browser straight from disk (double-click, or `open index.html`).
It works over `file://` because the text catalogs are bundled into `i18n/catalog.js`.

Sign in as one of the active users (`alex@example.com` admin, `emi@example.com` editor, `victor@example.com`
viewer) with any password of 8 or more characters (`alex@example.com` is pre-filled). `dana@example.com` is
disabled and an unknown address is refused, with the same message as a wrong password. Type `wrong` as the
password to see the error, and fail 5 times to see the rate limit (the button comes back after 60 seconds). The
first-run admin setup accepts the token `SETUP-AB12-CD34`.

The top bar has mock-only controls:

- **View as** switches between the roles admin / editor / viewer. Controls a role may not use are disabled with a
  tooltip, so the permission split of ADR-0009 §4.7 can be reviewed.
- The language picker lists all 41 locales of ADR-0009 §5.3, and every locale has every key, including the
  screens of ADR-0009 Amendment C (trend, wizard, setup status, environments, topology): English (source),
  Japanese (reviewed) and 39 machine translations marked "needs review" (ar, bg, bn, ca, cs, da, de, el, es, fa,
  fi, fil, fr, he, hi, hr, hu, id, it, ko, ms, nb, nl, pl, pt-BR, pt-PT, ro, ru, sk, sv, sw, ta, th, tr, uk, ur,
  vi, zh-Hans, zh-Hant). `build-catalog.mjs` fails if any locale lacks a key of en. The product needs all 41 at
  100% (ADR-0009 §5.4).
- Arabic, Hebrew, Persian and Urdu switch the page to right-to-left.

## Screens

| Route | Screen | ADR-0009 §1.5 row |
|---|---|---|
| `#/login` | Sign in (error, rate limit) | First-run setup / Login |
| `#/setup` | First-run admin setup (one-time token, validation) | First-run setup / Login |
| `#/overview` | Overview: open holes by severity; trend line chart (open holes, new, fixed, accepted as a lighter dashed line; per run or per day / cumulative; 7 / 30 / 90 days; project filter; markers for failed or partial runs, scope changes and days without a breakdown; hover tooltip; a selected-day or whole-range waterfall start → +new → +reopened → +first scan → −fixed → −accepted → −removed → end; arrow keys; the data as a table), stopped scans, the 10 documented checks, recent runs (with environments) | Runs / Reports (Amendment C.1) |
| `#/projects` | Projects list (environments, setup status), a read-only "Scanned elsewhere" section, "Add project", resume or discard a wizard draft, how to add a project, starter templates | Projects (Amendment C.2, C.3) |
| `#/external/<profile>` | A profile scanned elsewhere (CI, read from a git store): severity counts, findings with new / existing marks, time of the last scan, the "not scanned recently" warning. Read only: no Run now, schedule, settings or triage | Projects (schedule and external-store spec §4, §6) |
| `#/projects/new` | "Add project" in plain questions (Amendment D): what to check → URL → source code (GitHub / Bitbucket / GitLab: connect and pick a repository, parts found from file names) → where it runs (pre-selected from the code) → test copy (own address / in the office / none) → connect each cloud read-only → the plain list of checks with tick boxes and how often → create and run. No tool or category names | Projects (Amendment D) |
| `#/projects/new-advanced` | Expert form, the "Add project" wizard: Source → Components (manifest-only detection that you edit, merge or remove; or a starter template) → Cloud accounts (provider hints, bindings with test connection, "deployed to" per component) → Test environments (skippable) → Schedule (cron or manual only) → Review (coverage with every "not covered" row, YAML preview, run the first scan). A draft is kept after each step | Projects (Amendment C.2 item 1) |
| `#/projects/<id>` | Project detail and edit (Amendment C): setup status checklist (done / missing / gap, each linking to the form that fixes it), this project's trend, then tabs in the wizard's order: components with "deployed to", cloud accounts with last connection test, test environments (existing environment form: name, label, base URL, the one allowlist entry derived from it (host and port), components, scan mode, DAST login; production guard with an audit entry for every change to a production environment; ephemeral compose environments shown greyed as later / opt-in), topology (environments ↔ components ↔ cloud accounts as SVG plus a table), and a separate delete area. Earlier content: description, repository, git credential, report language, delete (asks first; unsaved edits ask before you leave), components (path, languages with detection, framework), cloud accounts (AWS / GCP / Azure, credential, scope, regions), tools per category, coverage matrix, schedules of this project (add one here), YAML export | Projects, Tools |
| `#/tools` | Tools & plugins: installed / available / coming soon, coverage by language and by provider, coverage floor, how to contribute a tool, language or provider | Tools |
| `#/credentials` | Credentials vault: typed kinds, write-only values, bound scope, last used, replace, test connection, delete (refused while a project or integration uses it), used by (worked out from the projects and integrations, so it is always current); an env-var reference can stand for a git, tracker, AI, AWS, GCP JSON or Azure credential | Credentials |
| `#/schedules` | Schedules (docs/specs/admin-schedule-and-external-store.md §6): one per project, every day / every week / manual only in a time zone, next scan, the last time left out and why, pause / resume, run now, edit | Schedules |
| `#/runs` | Run history with filters; each finished run's new / fixed / open come from the same run record as the Overview trend (the full flow on hover) | Runs |
| `#/runs/<id>` | Run detail: the run's flow (start → +new → +reopened → +first scan → −fixed → −accepted → −removed → end, the trend's record), scanners ran / skipped / failed with reason codes, one row per test environment, uninspected scopes, state legend | Runs |
| `#/findings` | Findings list (Sentry-style): status tabs, filters (project, component, language, provider, category, tool, severity, search), group by rule, bulk resolve / ignore with reason and expiry / assign / create task / reopen, export fix report | Findings |
| `#/findings/<id>` | Finding detail: what it is, impact, threat, how to fix, references (CWE, OWASP, advisory), location, tool text, history, AI fix prompt with copy, create task | Finding detail |
| `#/reports` | Reports: overview, coverage matrix, latest run by tool, download Markdown / HTML / SARIF / JSON, scheduled delivery (later) | Reports |
| `#/integrations` | Integrations: GitHub Issues and generic webhook (configure, test, public-repo guard), more trackers and notifications (later), tracker plugin interface | Integrations |
| `#/users` | Users & roles: add user (one-time password), change role, disable / enable, reset password, role table | Users |
| `#/audit` | Audit log with area filter (never values) | Audit log |
| `#/settings` | Settings: language, theme, time zone, default report language, retention (later), locale coverage table, about, assumptions A1-A12 | Settings |

Items marked **Later** are in ADR-0009 §1.6 (not requested, not in the acceptance). Items marked **Proposed** are
not in the original requirements. Both are first candidates to cut at the settle step.

## Files

| File | What it is |
|---|---|
| `index.html` | Page shell. Loads `i18n/catalog.js`, then `app.js`. |
| `app.js` | Hash router, mock data, every screen, modals and toasts. |
| `styles.css` | Light and dark themes (system or forced in Settings), logical CSS properties for RTL, layout down to 360px. |
| `i18n/en.json` | English catalog: the source for every user-visible string, including the knowledge-base text (explanation, impact, threat, fix) and the AI fix prompt template. |
| `i18n/ja.json` | Japanese catalog, complete and reviewed. |
| `i18n/<tag>.json` (39 more) | ar, bg, bn, ca, cs, da, de, el, es, fa, fi, fil, fr, he, hi, hr, hu, id, it, ko, ms, nb, nl, pl, pt-BR, pt-PT, ro, ru, sk, sv, sw, ta, th, tr, uk, ur, vi, zh-Hans, zh-Hant. Machine translations, complete (every key of `en.json`), shown as "needs review" in Settings until a person checks them. |
| `i18n/catalog.js` | Generated from the JSON files. Do not edit by hand. |
| `build-catalog.mjs` | Rebuilds `i18n/catalog.js` and checks the catalogs. |

Data values are not translated: project names, paths, rule IDs and the scanner's own message ("tool text", shown
in its source language and labeled as such, ADR-0009 §5.7).

## How to add or change text

1. Add the key to `i18n/en.json` (English is the source).
2. Add the same key to **every** other `i18n/<tag>.json`: a reviewed translation in `ja.json`, and a translation
   (machine translation is fine, it stays "needs review") in each of the other 39 files. When you change the
   meaning of an English string, update its translations too; do not leave the old meaning in other locales.
3. Use it in `app.js` through `t('your.key', { name: value })`. Placeholders are `{name}`.
4. Run `node docs/mocks/admin-ui/build-catalog.mjs`.

The build fails if a value is not a string or is empty, if any locale file misses a key of `en.json` or has a key
that `en.json` does not have, if a translation's placeholders differ from English, or if a file's tag is not in
`LOCALES` in `app.js`. It also prints which listed locales have no file yet.

## How to add a locale

1. Copy `i18n/en.json` to `i18n/<tag>.json` (for example `i18n/fr.json`) and translate the values. Keep the keys
   and the `{placeholders}` unchanged.
2. If the tag is not yet in the list, add it to `LOCALES` in `app.js` with its own name for itself (endonym). If it
   is written right to left, add it to `RTL` as well.
3. Run `node docs/mocks/admin-ui/build-catalog.mjs`. A new file must have every key of `en.json`, or the build
   fails.

In the mock, a listed locale without a file shows English, and a notice says so. Today every listed locale has a file.
In the product (ADR-0009 §5.4) every listed locale must have 100% of the keys; machine translations are allowed
and stay marked "needs review" until a person checks them.

// docs/specs/admin-ui-min.md §5.2 and the pass line of §8.2 (part 1 and the static half of part 2): the
// shipped en/ja catalogs have the same keys; every key the UI uses is in them; every key that is not an
// admin-only key (`admin.*`) has the same text as the mock catalogs; no mock-only key ships; the elements
// of the "Kept" column of §5.1 are built with the mock's class names and those of "Removed" are absent.
import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { APP_JS, I18N_JS, INDEX_HTML } from '../../src/admin/ui/assets.js';
import { RUN_REASONS } from '../../src/admin/launch.js';
import { RESULTS_PROBLEMS, SEVERITIES } from '../../src/admin/results.js';
import { SCOPE_IDS } from '../../src/admin/projects.js';
import { REASON_CATEGORIES } from '../../src/core/history.js';
import { ALL_SCANNERS } from '../../src/init/wizard.js';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
type Catalog = Record<string, string>;
const read = (p: string): Catalog => JSON.parse(readFileSync(join(root, p), 'utf8')) as Catalog;
const shipped = { en: read('admin-ui/i18n/en.json'), ja: read('admin-ui/i18n/ja.json') };
const mock = { en: read('docs/mocks/admin-ui/i18n/en.json'), ja: read('docs/mocks/admin-ui/i18n/ja.json') };

const LANGUAGE_IDS = ['javascript', 'typescript', 'php', 'python', 'java', 'go', 'terraform', 'ruby', 'csharp', 'kotlin', 'rust'];
const SOURCE_REASONS = ['source_invalid', 'path_invalid', 'path_not_found', 'path_outside', 'path_not_dir', 'url_invalid', 'address_refused', 'resolve_failed'];
const CREATE_ERRORS = ['clone_failed', 'clone_timeout', 'clone_too_large', 'config_invalid'];

/** Keys the UI builds from a prefix and a fixed list (`t('sev.' + s)` and so on). */
const DYNAMIC: Record<string, readonly string[]> = {
  'lang.': LANGUAGE_IDS,
  'role.': ['admin'],
  'sev.': SEVERITIES,
  'scan.': ['new', 'continuing'],
  'runStatus.': ['queued', 'running', 'succeeded', 'partial', 'failed'],
  // §10.1: the checks of the run (state badge, reason, hint, plain scanner name).
  // cell.disabled is not shipped: a disabled check reads admin.run.off (the mock's text says 'Off in config').
  'cell.': ['ran', 'partial', 'skipped', 'failed', 'not_implemented', 'no_record'],
  'admin.scanReason.': [...REASON_CATEGORIES, 'no_lockfile', 'no_git', 'not_checked'],
  'admin.scanHint.': ['trivy_fs', 'retry'],
  'admin.scanner.': ALL_SCANNERS,
  'easy.plan.': SCOPE_IDS.flatMap((id) => [id, id + 'Help']),
  'wiz.step.': ['source', 'components', 'schedule', 'review'],
  // docs/specs/admin-schedule-and-external-store.md §3.4: the schedule form and the reasons a due time was left out.
  'admin.sched.kind.': ['manual', 'daily', 'weekly'],
  'admin.sched.skip.': ['already_running', 'too_old', 'start_failed'],
  // §10.6 P2-1: the components step help moved to an admin key (no templates, no merging in this version).
  'wiz.stepHelp.': ['source'],
  'admin.wiz.stepHelp.': ['components', 'scope', 'review'],
  'admin.reason.': [...new Set([...RUN_REASONS, ...SOURCE_REASONS, ...CREATE_ERRORS])],
  'admin.results.problem.': RESULTS_PROBLEMS,
};

function usedKeys(): Set<string> {
  const out = new Set<string>();
  for (const m of APP_JS.matchAll(/\b(?:t|empty)\('([a-zA-Z][\w.]*)'(?=[,)])/g)) out.add(m[1]!);
  for (const m of APP_JS.matchAll(/\bt\('([a-zA-Z][\w.]*\.)' \+/g)) {
    const list = DYNAMIC[m[1]!];
    expect(list, `dynamic prefix ${m[1]} has a list in this test`).toBeDefined();
  }
  for (const [prefix, list] of Object.entries(DYNAMIC)) for (const id of list) out.add(prefix + id);
  return out;
}

describe('admin i18n catalogs', () => {
  it('en and ja have the same key set', () => {
    expect(Object.keys(shipped.ja).sort()).toEqual(Object.keys(shipped.en).sort());
    for (const loc of ['en', 'ja'] as const) for (const [k, v] of Object.entries(shipped[loc])) expect(v.trim(), `${loc} ${k}`).not.toBe('');
  });

  it('every key the UI uses is in both catalogs', () => {
    const used = usedKeys();
    expect(used.size).toBeGreaterThan(100);
    for (const k of used) {
      expect(shipped.en, `en lacks ${k}`).toHaveProperty([k]);
      expect(shipped.ja, `ja lacks ${k}`).toHaveProperty([k]);
    }
  });

  it('every key that is not admin-only is in the mock catalogs with the same text', () => {
    for (const loc of ['en', 'ja'] as const) {
      for (const [k, v] of Object.entries(shipped[loc])) {
        if (k.startsWith('admin.')) {
          // Checked against both mock catalogs: a key only the ja mock has would be shadowed too.
          expect(mock.en, `admin-only key ${k} must not shadow an en mock key`).not.toHaveProperty([k]);
          expect(mock.ja, `admin-only key ${k} must not shadow a ja mock key`).not.toHaveProperty([k]);
          continue;
        }
        expect(mock[loc][k], `${loc} ${k}`).toBe(v);
      }
    }
  });

  it('keeps the interpolation names of the English text in Japanese', () => {
    const names = (s: string) => [...s.matchAll(/\{(\w+)\}/g)].map((m) => m[1]).sort();
    for (const k of Object.keys(shipped.en)) expect(names(shipped.ja[k]!), k).toEqual(names(shipped.en[k]!));
  });

  it('ships no mock-only key or string', () => {
    for (const loc of ['en', 'ja'] as const) {
      for (const k of Object.keys(shipped[loc])) {
        expect(k).not.toMatch(/^mock\.|^auth\.mockHint$|^setup\.(mockHint|mockReset|showFresh)$/);
      }
    }
    expect(I18N_JS).not.toMatch(/mock\.|mockHint|mockReset|showFresh/);
  });

  it('/assets/i18n.js carries exactly the two catalogs and loads before app.js', () => {
    const m = /^window\.SECPATROL_ADMIN_I18N = (.*);$/m.exec(I18N_JS);
    expect(JSON.parse(m![1]!)).toEqual(shipped);
    expect(INDEX_HTML.indexOf('/assets/i18n.js')).toBeGreaterThan(0);
    expect(INDEX_HTML.indexOf('/assets/i18n.js')).toBeLessThan(INDEX_HTML.indexOf('/assets/app.js'));
  });

  // §10.4 P1-3: plain Japanese. Only placeholders are stripped; commands with these words are shown with code().
  it('no shipped Japanese string has a packed word or a stray English word', () => {
    const bad = /検査器|置き場|書き切り|開いている数|\b(repository|repo|project|service|commit|workflow|SQL injection)\b/i;
    for (const [k, v] of Object.entries(shipped.ja)) expect(v.replace(/\{[^}]*\}/g, ''), k).not.toMatch(bad);
  });

  it('§10.4: keys the UI stopped using leave both shipped catalogs and app.js (the mock keeps them)', () => {
    const gone = [
      'runs.queued', 'setup.step1', 'setup.step2',
      // §10.6: replaced by admin.* keys that do not name templates, merging or a repository.
      'wiz.stepHelp.components', 'wiz.detectTitle', 'wiz.detectHelp', 'comp.path', 'wiz.errNoComponents', 'excl.busy',
    ];
    for (const k of gone) {
      expect(shipped.en, k).not.toHaveProperty([k]);
      expect(shipped.ja, k).not.toHaveProperty([k]);
      expect(APP_JS, k).not.toMatch(new RegExp(`['"]${k.replace(/\./g, '\\.')}['"]`));
      expect(mock.en, k).toHaveProperty([k]);
    }
  });

  it('§10.6 P2-3: "{n} finding(s) are not counted" is shown only when n > 0', () => {
    expect(APP_JS).toMatch(/\.excluded > 0 \? h\('p', \{ class: 'help', text: t\('results\.excluded'/);
    expect(APP_JS.match(/t\('results\.excluded'/g)).toHaveLength(1);
  });

  it('§10.8 P2-8: the setup screen shows the logs command that works from the clone, and no start command', () => {
    expect(APP_JS).toContain("var SETUP_LOGS_CMD = 'docker compose -f docker/compose.yaml logs admin';");
    expect(APP_JS).toContain('code(SETUP_LOGS_CMD)');
    expect(APP_JS).not.toMatch(/up -d admin/);
    expect(APP_JS).not.toContain("code('docker compose logs admin')");
    expect(APP_JS).toMatch(/navigator\.clipboard\.writeText\(SETUP_LOGS_CMD\)/);
    expect(APP_JS).toMatch(/t\('common\.copyFailed'\)/);
  });
});

describe('screens against the mock (§5.1)', () => {
  const kept: [string, RegExp][] = [
    ['shell topbar and nav', /class: 'topbar'[\s\S]*class: 'sidenav'[\s\S]*class: 'nav-foot'/],
    ['locale picker in the shell topbar', /class: 'top-right' }, localePicker\(\)/],
    ['login locale picker', /localePicker\('login-locale'\)/],
    ['setup locale picker', /localePicker\('setup-locale'\)/],
    ['setup steps naming the log command', /var SETUP_LOGS_CMD = 'docker compose -f docker\/compose\.yaml logs admin';[\s\S]*class: 'steps'[\s\S]*code\(SETUP_LOGS_CMD\)/],
    ['projects table columns', /t\('projects\.name'\)[\s\S]*t\('projects\.components'\)[\s\S]*t\('projects\.open'\)[\s\S]*t\('projects\.lastRun'\)/],
    ['wizard stepper and nav', /class: 'stepper'[\s\S]*class: 'wiz-nav'/],
    ['scope plan list', /class: 'plan-list'/],
    ['project run now', /t\('sched\.runNow'\)/],
    ['severity tiles', /class: 'tiles'[\s\S]*'tile sev-tile sev-' \+ s[\s\S]*class: 'tile-label'[\s\S]*class: 'tile-num'[\s\S]*class: 'tile-sub'/],
    // §10.9: the row also gets the open "Show all" titles of the page.
    ['findings list', /h\('ul', \{ class: 'f-list' \}, findings\.map\(function \(x, i\) \{ return findingRow\(x, i, titles\); \}\)\)/],
    // §10.10: the product's rows add the class plain (text and date, no checkbox or actions).
    ['findings row', /class: 'f-row plain sev-edge-' \+ x\.severity/],
    ['finding row parts', /class: 'f-main'[\s\S]*class: 'f-title'[\s\S]*class: 'f-sub' }, code\(x\.rule\)[\s\S]*class: 'f-meta' }, sevBadge\(x\.severity\), scanBadge\(x\.mark\)/],
  ];
  for (const [name, re] of kept) it(`keeps: ${name}`, () => expect(APP_JS).toMatch(re));

  const removed: [string, RegExp][] = [
    ['role switch and mock flag', /role-switch|mock-flag|mock\./],
    ['nav Findings and Runs', /nav\.(findings|runs|reports|tools|integrations|audit|settings|schedules|credentials|users)/],
    ['project tabs, save and discard, danger zone', /project\.tab|common\.save|common\.discard|project\.danger/],
    ['findings filters, chips, bulk and row actions', /ff\.search|class: 'filters'|class: 'bulk|act\.(resolve|ignore|assign)/],
    // The schedule step is built since docs/specs/admin-schedule-and-external-store.md (it is no longer removed).
    ['wizard clouds, envs and drafts', /wiz\.step\.(clouds|envs)|wiz\.draft|tpl\./],
  ];
  for (const [name, re] of removed) it(`removes: ${name}`, () => expect(APP_JS).not.toMatch(re));
});

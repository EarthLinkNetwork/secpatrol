// docs/specs/admin-ui-min.md §10.4 (P1-3), §10.6 (P2-1, P2-3, P2-5), §10.7 (P2-6, UI half), §10.8 (P2-8) and
// §10.9 (P2-4, UI half). The small decisions (the exclusion row check, the title cut, the facts of the scope
// step) are pure functions of admin-ui/app.js; their source is taken out of the shipped APP_JS and run, so
// the spec's tables are checked against the code that ships. The texts are checked against the spec's
// tables in both shipped catalogs and, for mock keys, in the mock's ja.json too.
import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { APP_JS } from '../../src/admin/ui/assets.js';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
const read = (p: string): Record<string, string> => JSON.parse(readFileSync(join(root, p), 'utf8')) as Record<string, string>;
const shipped = { en: read('admin-ui/i18n/en.json'), ja: read('admin-ui/i18n/ja.json') };
const mock = { en: read('docs/mocks/admin-ui/i18n/en.json'), ja: read('docs/mocks/admin-ui/i18n/ja.json') };

/** The source of `function name(...) { ... }` in `src` (braces matched; these helpers hold no brace in a string). */
function fnSource(src: string, name: string): string {
  const start = src.indexOf(`function ${name}(`);
  expect(start, `function ${name} in app.js`).toBeGreaterThanOrEqual(0);
  const open = src.indexOf('{', start);
  let depth = 0;
  for (let i = open; i < src.length; i++) {
    if (src[i] === '{') depth += 1;
    if (src[i] === '}') depth -= 1;
    if (depth === 0) return src.slice(start, i + 1);
  }
  throw new Error(`unbalanced ${name}`);
}
function varLine(name: string): string {
  const m = new RegExp(`var ${name} = [^;]*;`).exec(APP_JS);
  expect(m, `var ${name} in app.js`).not.toBeNull();
  return m![0];
}
// eslint-disable-next-line @typescript-eslint/no-implied-eval
const load = <T>(names: string[], vars: string[], ret: string): T => new Function(`${vars.map(varLine).join('\n')}\n${names.map((n) => fnSource(APP_JS, n)).join('\n')}\nreturn ${ret};`)() as T;

type Check = { key: string; row: number | null; field: 'glob' | 'reason' | null } | null;
type Row = { glob: string; reason: string };
const checkExcludeRows = load<(rows: Row[]) => Check>(['exclGlobOk', 'exclReasonOk', 'checkExcludeRows'], ['EXCL_MAX_ROWS', 'EXCL_MAX_LEN'], 'checkExcludeRows');
const cutTitle = load<(s: string) => { text: string; cut: boolean }>(['cutTitle'], ['TITLE_MAX'], 'cutTitle');
type Wiz = { scope: string[]; facts: unknown };
const applyFacts = load<(w: Wiz, facts: unknown) => void>(['applyFacts'], [], 'applyFacts');

describe('§10.4 the exclusion row check names the row and the one rule it breaks', () => {
  const ok = { glob: 'tests/fixtures/*', reason: 'test data' };
  const empty = { glob: '', reason: '' };
  const cases: [string, Row[], Check][] = [
    ['no rows', [], null],
    ['good rows and blank rows', [ok, empty, { glob: 'docs/*', reason: 'x' }], null],
    ['glob not folder/*', [ok, { glob: '*/x', reason: 'r' }], { key: 'admin.excl.err.glob', row: 2, field: 'glob' }],
    ['glob without a folder', [{ glob: 'x', reason: 'r' }], { key: 'admin.excl.err.glob', row: 1, field: 'glob' }],
    ['glob with ..', [{ glob: 'a/../b', reason: 'r' }], { key: 'admin.excl.err.glob', row: 1, field: 'glob' }],
    ['empty reason', [{ glob: 'a/*', reason: '  ' }], { key: 'admin.excl.err.reason', row: 1, field: 'reason' }],
    ['glob filled, reason empty', [{ glob: 'a/*', reason: '' }], { key: 'admin.excl.err.reason', row: 1, field: 'reason' }],
    ['reason filled, glob empty', [{ glob: '', reason: 'r' }], { key: 'admin.excl.err.glob', row: 1, field: 'glob' }],
    ['row numbers count the blank rows the screen shows', [empty, empty, { glob: '', reason: 'r' }], { key: 'admin.excl.err.glob', row: 3, field: 'glob' }],
    ['201-character glob is long, not glob', [{ glob: 'a/' + 'x'.repeat(199), reason: 'r' }], { key: 'admin.excl.err.long', row: 1, field: 'glob' }],
    ['201-character bad glob is still long', [{ glob: '*'.repeat(201), reason: 'r' }], { key: 'admin.excl.err.long', row: 1, field: 'glob' }],
    ['201-character reason', [{ glob: 'a/*', reason: 'r'.repeat(201) }], { key: 'admin.excl.err.long', row: 1, field: 'reason' }],
    ['both long: glob first', [{ glob: 'a/' + 'x'.repeat(199), reason: 'r'.repeat(201) }], { key: 'admin.excl.err.long', row: 1, field: 'glob' }],
    ['the first bad row wins', [ok, { glob: 'a/*', reason: '' }, { glob: 'x', reason: 'r' }], { key: 'admin.excl.err.reason', row: 2, field: 'reason' }],
    ['50 filled rows', Array.from({ length: 50 }, () => ok), null],
    ['51 filled rows', Array.from({ length: 51 }, () => ok), { key: 'admin.excl.err.tooMany', row: null, field: null }],
    ['51 rows of which one blank', [...Array.from({ length: 50 }, () => ok), empty], null],
    ['too many comes before a bad row', [{ glob: 'x', reason: '' }, ...Array.from({ length: 50 }, () => ok)], { key: 'admin.excl.err.tooMany', row: null, field: null }],
  ];
  for (const [name, rows, want] of cases) it(name, () => expect(checkExcludeRows(rows)).toEqual(want));

  it('the wizard and the project page both use it and mark the row\'s input aria-invalid', () => {
    expect(APP_JS).toMatch(/w\.exErr = checkExcludeRows\(w\.excludePaths\)/);
    expect(APP_JS).toMatch(/exCheck = checkExcludeRows\(exEdit\)/);
    expect(APP_JS.match(/'aria-invalid': invalid\(/g)?.length).toBe(4);
    // A 400 of the server still names the field only: the UI falls back to the general text.
    expect(APP_JS).toMatch(/r\.status === 400 \? t\('excl\.err'\)/);
    expect(APP_JS).not.toMatch(/exclGlobOk\(e\.glob\) \|\| !exclReasonOk/);
  });
});

describe('§10.9 finding titles', () => {
  it('cuts a title longer than 140 characters there with "…"', () => {
    expect(cutTitle('a'.repeat(140))).toEqual({ text: 'a'.repeat(140), cut: false });
    expect(cutTitle('a'.repeat(141))).toEqual({ text: 'a'.repeat(140) + '…', cut: true });
    expect(cutTitle('b'.repeat(300)).text).toHaveLength(141);
  });

  it('the open rows live in the page closure, survive draw() and are cleared only for a newer report', () => {
    const page = fnSource(APP_JS, 'screenProject');
    const draw = fnSource(page, 'drawNow');
    expect(page).toMatch(/var openTitles = \{\};/);
    expect(draw).not.toMatch(/openTitles = \{\}/);
    expect(fnSource(page, 'loadFindings')).toMatch(/if \(newer\) openTitles = \{\};/);
    const row = fnSource(APP_JS, 'findingRow');
    expect(row).toMatch(/'aria-expanded': open \? 'true' : 'false'/);
    expect(row).toMatch(/t\(open \? 'admin\.results\.less' : 'admin\.results\.more'\)/);
    // The chip: a plain name with the tool in brackets; the raw scanner name when the id is unknown.
    expect(row).toMatch(/x\.scannerId !== null && x\.scannerId !== undefined \? t\('admin\.scanner\.' \+ x\.scannerId\) : x\.scanner/);
  });

  it('two lines stand above the list: the text is the tool\'s own English, and the most urgent come first', () => {
    const card = fnSource(APP_JS, 'resultsCard');
    const a = card.indexOf("t('admin.results.toolText')");
    const b = card.indexOf("t('admin.results.order')");
    const list = card.indexOf("class: 'f-list'");
    expect(a).toBeGreaterThan(0);
    expect(b).toBeGreaterThan(a);
    expect(list).toBeGreaterThan(b);
  });
});

describe('§10.7 the scope step uses facts of the current source', () => {
  it('a folder without readable git history takes "leaks" out of the scope, also when it was ticked', () => {
    const w: Wiz = { scope: ['codeBugs', 'leaks', 'parts'], facts: null };
    applyFacts(w, { gitRepo: false, npmLockfile: true });
    expect(w).toEqual({ scope: ['codeBugs', 'parts'], facts: { gitRepo: false, npmLockfile: true } });
    const g: Wiz = { scope: ['leaks'], facts: null };
    applyFacts(g, { gitRepo: true, npmLockfile: false });
    expect(g.scope).toEqual(['leaks']);
  });

  it('the step detects by itself, waits, offers a retry, disables the row and says why', () => {
    const wiz = fnSource(APP_JS, 'screenWizard');
    const scope = fnSource(wiz, 'scopeStep');
    expect(scope).toMatch(/t\('admin\.wiz\.checkingSource'\)/);
    expect(scope).toMatch(/t\('admin\.wiz\.retry'\)/);
    expect(scope).toMatch(/t\('admin\.wiz\.leaksNoGit'\)/);
    expect(scope).toMatch(/var off = id === 'leaks' && noGit;[\s\S]*disabled: off \|\| null/);
    expect(fnSource(wiz, 'checkFacts')).toMatch(/apiS\('POST', '\/api\/detect'/);
    // The facts call stores only detectionId and facts: never the components.
    expect(fnSource(wiz, 'checkFacts')).not.toMatch(/w\.components/);
    // Next is not usable until the facts of this source are in.
    expect(wiz).toMatch(/factsReady\(w\)/);
    // A create refused with 409 detection_expired detects again and goes back to the scope step.
    expect(fnSource(wiz, 'create')).toMatch(/r\.data\.error === 'detection_expired'[\s\S]*w\.redetected = true/);
    expect(scope).toMatch(/t\('admin\.wiz\.redetected'\)/);
  });
});

describe('§10.6 wording of the wizard and the project page', () => {
  it('uses the admin keys that do not name templates, merging or a repository', () => {
    expect(fnSource(APP_JS, 'stepHelp')).toMatch(/k === 'source' \? t\('wiz\.stepHelp\.' \+ k\) : t\('admin\.wiz\.stepHelp\.' \+ k\)/);
    const comp = fnSource(fnSource(APP_JS, 'screenWizard'), 'componentsStep');
    for (const k of ['admin.wiz.detectTitle', 'admin.wiz.detectHelp', 'admin.comp.path']) expect(comp).toContain(`t('${k}')`);
    expect(fnSource(APP_JS, 'wizError')).toContain("t('admin.wiz.errNoComponents')");
    const draw = fnSource(fnSource(APP_JS, 'screenProject'), 'drawNow');
    expect(draw).toContain("card(t('admin.project.what')");
    expect(draw).toContain("t('admin.excl.busy')");
  });
});

describe('texts of §10.4, §10.6, §10.7, §10.8 and §10.9', () => {
  // §10.4: Japanese of mock keys, the same in the mock's and the shipped ja.json (the English stays).
  const mockJa: Record<string, string> = {
    'easy.plan.codeBugsHelp': 'SQL インジェクションや危ないファイルの扱いなど。',
    'easy.plan.leaksHelp': '過去のコミットも含めて探します。',
    'easy.plan.infraCodeHelp': 'Terraform・Docker・CI のワークフローがあれば検査します。CI が部品を safe-chain を通して入れているかも見ます。',
    'excl.title': '検査結果から除外するフォルダ',
    'excl.help': 'ここに書いたフォルダの検出結果は、未解決の数にも通知にも入りません。報告には件数つきで残ります。試験用のデータ・教材・ほかの人のコードを取り込んだフォルダに使います。',
    'excl.glob': 'フォルダの指定（glob）',
    'excl.globHelp': '先頭のフォルダ名はそのまま書き、その下を * で指定します。例: tests/fixtures/*。先頭のフォルダ名には * を使えません。',
    'excl.add': 'フォルダを追加',
    'excl.none': '除外するフォルダはありません。',
    'excl.saved': '保存しました。次の検査から新しい設定で除外します。',
    'excl.err': '除外の設定に誤りがあります。各行に folder/* の形の指定（先頭のフォルダ名はそのまま・200 字まで）と理由（200 字まで）を書いてください。50 行までです。',
    'excl.counts': '{total} 件・うち新規 {n} 件',
    'excl.yamlHelp': 'CI の検査は、このプロジェクトではなく、そのリポジトリの secscan.yaml を読みます。CI でも同じフォルダを除外するには、次の行を secscan.yaml に足してください。',
    'results.excluded': '除外したフォルダの検出結果 {n} 件は数えていません。',
    'results.excludedReturned': '除外の設定から外れたため、数に戻った検出結果が {n} 件あります。',
    'results.excludedOverHalf': 'リポジトリを調べる検査ツールの検出結果 {total} 件のうち {n} 件が、除外したフォルダにあります。わざと脆弱にした試験用のコードなどを外しているなら、このままで構いません。そうでなければ、除外したフォルダを見直してください。',
  };
  it('mock keys: the new Japanese in both ja.json files', () => {
    for (const [k, v] of Object.entries(mockJa)) {
      expect(shipped.ja[k], `shipped ${k}`).toBe(v);
      expect(mock.ja[k], `mock ${k}`).toBe(v);
      expect(shipped.en[k], `en ${k}`).toBe(mock.en[k]);
    }
  });

  const admin: Record<string, [string | null, string]> = {
    'admin.projects.sub': [null, 'プロジェクトは検査するコードです。起動の時に SCAN_TARGET で渡したフォルダの中のフォルダか、公開のリポジトリを指定します。ウィザードで追加し、プロジェクトのページから検査を実行します。'],
    'admin.runStopping': [null, '管理画面のサービスが止まるところです。戻ってから、もう一度検査を始めてください。'],
    'admin.excl.err.glob': ['Row {row}: write the folder as folder/* — the first folder name in full, with no * in it.', '{row} 行目：指定は folder/* の形にしてください（先頭のフォルダ名はそのまま書き、* は使えません）。'],
    'admin.excl.err.reason': ['Row {row}: write a reason.', '{row} 行目：理由を書いてください。'],
    'admin.excl.err.long': ['Row {row}: keep the folder and the reason to 200 characters each.', '{row} 行目：指定と理由は、それぞれ 200 字までにしてください。'],
    'admin.excl.err.tooMany': ['Up to 50 folders can be left out.', '除外するフォルダは 50 件までです。'],
    'admin.wiz.stepHelp.components': ['Detect the parts of your code, then check, edit or remove them.', 'コードの各部分を検出し、確かめて、必要なら直すか削除します。'],
    'admin.wiz.detectTitle': ['Detect from the code', 'コードから検出'],
    'admin.wiz.detectHelp': ['Reads file names and manifest files only (package.json, composer.json, pyproject.toml, go.mod, *.tf …). No code is run. The result is a suggestion: edit or remove it.', 'ファイル名とマニフェストのファイル（package.json、composer.json、pyproject.toml、go.mod、*.tf など）だけを読みます。コードは実行しません。結果は提案なので、直すか削除してください。'],
    'admin.comp.path': ['Path in the code', 'コード内のパス'],
    'admin.wiz.errNoComponents': ['Add at least one component, or detect them from the code.', 'コンポーネントを 1 つ以上追加するか、コードから検出してください。'],
    'admin.excl.busy': ['You can save after the scan ends.', '検査が終わると保存できます。'],
    'admin.project.what': ['What is scanned', '検査する内容'],
    'admin.wiz.leaksNoGit': ['Off: the git history of this folder cannot be read (no .git, or a .git that points outside the scanned folder), and this check reads the git history. To use it, add the project from a git repository.', 'オフにしました。このフォルダの git の履歴を読めないためです（.git がないか、.git が検査するフォルダの外を指しています）。この検査は git の履歴を調べます。使うには、git のリポジトリからプロジェクトを追加してください。'],
    'admin.wiz.checkingSource': ['Looking at the code to see which checks can run…', 'どの検査を使えるか、コードを確かめています…'],
    'admin.wiz.redetected': ['The code was looked at again because the earlier look was too old. Check the rows below, then create the project.', '前回の確認から時間がたったため、コードを確かめ直しました。下の内容を見直してから、プロジェクトを作成してください。'],
    'admin.setup.step1': ['In the folder of your secpatrol clone, show the admin\'s log:', 'secpatrol を取得したフォルダで、管理画面のログを表示します：'],
    'admin.setup.step2': ['Copy the one-time setup token from the line that starts with "first-run setup:".', '「first-run setup:」で始まる行から、一度だけ使えるセットアップトークンをコピーします。'],
    'admin.results.toolText': ['The finding text is the tool\'s own message, in English.', '検出結果の文は、検査ツールが出した原文（英語）です。'],
    'admin.results.order': ['Start from the top: the most urgent come first (severity, raised for flaws that are known or likely to be exploited).', '上から順に見てください。急いで直すべきものから並んでいます（重大度に加えて、実際に悪用されている、または悪用されやすい脆弱性を上にしています）。'],
    'admin.results.more': ['Show all', '全文を表示'],
    'admin.results.less': ['Show less', '短く表示'],
  };
  it('admin keys: en and ja as in the spec', () => {
    for (const [k, [en, ja]] of Object.entries(admin)) {
      if (en !== null) expect(shipped.en[k], `en ${k}`).toBe(en);
      expect(shipped.ja[k], `ja ${k}`).toBe(ja);
    }
  });

  it('the copy keys of the setup screen come from the mock', () => {
    for (const k of ['common.copy', 'common.copied', 'common.copyFailed']) {
      expect(shipped.en[k], k).toBe(mock.en[k]);
      expect(shipped.ja[k], k).toBe(mock.ja[k]);
    }
  });
});

// Review of 2026-12-03: a late facts answer for the old source was stored as the facts of the new one.
describe('§10.7 the scope step keeps only facts of the current source', () => {
  type Answer = { status: number; data: Record<string, unknown> };
  type W = Record<string, unknown> & { step: number; facts: unknown; detectionId: unknown; factsBusy: boolean };
  const make = () => {
    const wiz = fnSource(APP_JS, 'screenWizard');
    const pending: Array<(a: Answer) => void> = [];
    const w: W = { step: 0, srcType: 'path', localPath: 'a', repo: '', detected: false, detectionId: null, facts: null,
      factsBusy: false, factsErr: null, busy: false, err: null, scope: ['leaks'], scopeSet: true, components: [], detectSeq: 0, factsSeq: 0 };
    const apiS = () => new Promise<Answer>((res) => pending.push(res));
    const applyFacts = (x: W, f: unknown) => { x.facts = f; };
    // eslint-disable-next-line @typescript-eslint/no-implied-eval
    const fns = new Function('w', 'apiS', 'applyFacts', 'WIZ_STEPS',
      `function draw() {}\nfunction redrawWiz() {}\nfunction guard401() { return false; }\nfunction apiError() { return 'x'; }\n` +
      `function wizSource(w) { return { type: w.srcType, path: w.localPath }; }\n` +
      `${['sourceChanged', 'detect', 'checkFacts', 'needFacts'].map((n) => fnSource(wiz, n)).join('\n')}\n` +
      'return { sourceChanged: sourceChanged, detect: detect, checkFacts: checkFacts, needFacts: needFacts };',
    )(w, apiS, applyFacts, ['source', 'components', 'scope', 'review']) as Record<'sourceChanged' | 'detect' | 'checkFacts' | 'needFacts', () => void>;
    return { w, pending, ...fns };
  };
  const tick = () => new Promise((r) => setTimeout(r, 0));

  it('an answer that comes after the source changed is dropped, and the new source gets its own check', async () => {
    const m = make();
    m.w.step = 2;
    m.needFacts();
    expect(m.pending).toHaveLength(1);
    // Back to the source step, a new folder, back to the scope step while the first answer is still out.
    m.sourceChanged();
    expect(m.w.factsBusy).toBe(false);
    m.needFacts();
    expect(m.pending).toHaveLength(2);
    m.pending[0]!({ status: 200, data: { detectionId: 'old', facts: { gitRepo: true, npmLockfile: true } } });
    await tick();
    expect(m.w.detectionId).toBeNull();
    expect(m.w.facts).toBeNull();
    expect(m.w.factsBusy).toBe(true);
    m.pending[1]!({ status: 200, data: { detectionId: 'new', facts: { gitRepo: false, npmLockfile: false } } });
    await tick();
    expect(m.w.detectionId).toBe('new');
    expect(m.w.facts).toEqual({ gitRepo: false, npmLockfile: false });
    expect(m.w.factsBusy).toBe(false);
  });

  it('an old answer that comes after the source changed and nothing new was asked leaves the facts empty', async () => {
    const m = make();
    m.w.step = 2;
    m.needFacts();
    m.sourceChanged();
    m.pending[0]!({ status: 200, data: { detectionId: 'old', facts: { gitRepo: true, npmLockfile: true } } });
    await tick();
    expect(m.w.facts).toBeNull();
    expect(m.w.factsBusy).toBe(false);
    // Coming back to the scope step asks again for the new source.
    m.needFacts();
    expect(m.pending).toHaveLength(2);
  });

  it('a Detect answer for an old source is dropped as well', async () => {
    const m = make();
    m.detect();
    m.sourceChanged();
    m.pending[0]!({ status: 200, data: { detectionId: 'old', facts: { gitRepo: true }, components: [], scope: [] } });
    await tick();
    expect(m.w.detected).toBe(false);
    expect(m.w.detectionId).toBeNull();
    expect(m.w.busy).toBe(false);
  });
});

# ADR-0011: 置き場ごと検査の数から外す（exclude_paths）

- Status: Accepted（着手前の独立レビュー 3 回・2026-12-03 に approve）
- Date: 2026-12-03
- Related: ADR-0004（ignore の表・Amendment 5 の pathGlob）、ADR-0007（baseline に path を保存しない）、
  ADR-0008（dashboard の optional field）、ADR-0009（admin UI・triage store の計画）、ADR-0010（検査対象の設定を読まない）

## 背景

secpatrol の公開の repo を secpatrol 自身で検査すると、124 件の指摘のうち約 100 件は、試験のためにわざと弱点を入れた置き場
（`e2e-targets/`、`tests/fixtures/`、試験の中の偽の鍵）から出る。利用者の repo にも同じ種類の置き場（試験の fixture・
脆弱性の教材・vendored の第三者コード）がよくある。

今の手段は `.secscan-ignore.yaml`（ADR-0004）だけで、次の理由で合わない。

- 規則ごとに `ruleId` が要る。fixture の置き場は道具をまたいで 40 種類ほどの規則を出す。
- `pathGlob` の規則は 180 日以内に期限を切る決まり（Amendment 5）。ずっと置いておく置き場には合わない。
- 管理画面の検査（`src/admin/launch.ts`）は一時 dir で `run` を走らせ、`--ignore-file` を渡さないので、ignore の表も読まれない。

## 決定

1. **設定の profile の `target.exclude_paths` に、外す置き場を書く。** 形は `[{ glob, reason }]`。
   - 照合は ADR-0004 Amendment 5 と同じ `*` だけの照合（`*` は `/` も含む任意の文字）。大文字小文字は区別する（外しすぎる向きに倒れない）。
   - **glob の形の決まり**（どれも設定の誤り・`secscan validate` と管理画面の入力の検査で同じ schema の 1 か所で断る）:
     - 最初の `/` より前に `*` を置けない（頭は文字そのものの dir 名）。`/` を含まない glob も誤り。例: `e2e-targets/*`・`tests/fixtures/*` は可、
       `*.ts`・`src*`・`*test*`・`*/x` は不可。
     - 頭の `/`・`./`、`..` の区切り、`\`、NUL、改行は誤り。長さは 200 字まで、1 profile に 50 行まで。
   - `reason` は必須（空・改行は誤り・200 字まで）。期限は持たない（置き場の性質で外すもので、指摘ごとの受け入れではない。
     Amendment 5 は広い型を止めずにレビューで判断するが、この規則は期限もレビューも無いので、広い型を形で禁止する）。
   - 照合の前に指摘の path の頭の `./` を外す。adapter は `\` の path を出さない（前提・出たら照合しない）。
2. **当てるのは repo を見る scanner だけ**（`cmd.kind === 'path'` の scanner: gitleaks・semgrep・trivy-fs・trivy-config・zizmor・checkov・
   npm-audit など）。prowler（path に ARN が入る）・zap・nuclei の指摘には当てない。
3. **検査対象の repo の中の file からは読まない。** ADR-0010 と同じ理由で、「検査される repo に push できる人」が自分の弱点を外せては
   いけない。外す置き場は検査を運用する人の設定（CLI の `secscan.yaml`・管理画面の project の設定）だけに持たせる。
4. **diff に新しい状態 `excluded` を足す（diff の前に捨てない）。**
   - 優先は `excluded > ignored > continuing > new`。外した指摘も baseline に残し、記録に `excludeKeys`（当たった glob の hash・
     `globKeys` と同じ形・path は保存しない ADR-0007 のまま）を付ける。
   - 走らなかった scanner から持ち越す記録は、`excludeKeys` のどれかの glob が今の設定にあれば `excluded` のまま。
   - 外した記録が消えた時（file を消した時）は `fixedTotal` にも `ignoredGoneTotal` にも入れず、新しい累計 `excludedGoneTotal` に数える。
     外した途端に「直った」と数える経路を作らない。
   - 設定から glob を消すと、外していた指摘は baseline にあるので `continuing`（元の firstSeen のまま）で戻る。「新しい弱点」の通知は出ない。
   - `excluded` は exit 1 の合図（新しい指摘）にも、issue の通知にも入らない。
5. **報告**: `excludedByDesign` には混ぜず、任意の field `excludedPaths` を足す（ADR-0008 の optional field の流儀・古い報告では
   「この版には無い」と出す）。行は glob ごとに `{ glob, reason, total, newCount, bySeverity, byScanner }`。
   - 0 件の glob も行を出す（もう何にも当たらない古い glob に気づける）。
   - `newCount` と `bySeverity` で、外した置き場に**新しく**入った指摘（特に critical・high）を見える数で出す。外した置き場の中の
     新しい指摘は exit code も通知も変えないので、これが気づく唯一の経路になる（受け入れる限界・下記）。
   - 外した件数が repo を見る scanner の全指摘の 50% を超えたら、報告と dashboard に注意を 1 行出す。
   - markdown の報告・dashboard（`src/dashboard/data.ts`・`client.ts`）・管理画面の結果に、件数の列つきで出す。headline の数（開いている穴）は
     `excluded` を含めない。
6. **管理画面**: 外す置き場は作成の時と、既存の project の設定の変更の両方で書き換えられる（既存の project は `PATCH /api/projects/:id` で
   `exclude_paths` だけを変える。認証・CSRF・入力の検査は作成と同じで、その project の検査が待ちか実行中なら 409）。
   project の設定に「外す置き場」（glob と理由の行）を足し、生成する設定（`renderProjectConfig`）の `target.exclude_paths` に
   `JSON.stringify` で埋める。入力の検査は決定 1 の schema と同じ規則を `validateProjectInput` で行う。文言は今出荷している en・ja の 2 つの
   catalog に足す（40 言語は ADR-0009 §5 の i18n の段で catalog ごと広げる時に入れる）。
7. **公開の repo の例**: `secscan.yaml` の例と README に、`e2e-targets/*` と `tests/fixtures/*` を外す書き方を載せる。

## 作業範囲（`DiffState` に `excluded` を足す波及）

今の作りは「`ignored` 以外は開いた穴」という否定の判定で書かれているので、新しい状態は黙って穴の側に入る。次を同じ PR で直す。

1. **「開いた穴か」を 1 つの関数に集める**（例: `isOpenHole(diffState)` を `src/core/diff.ts` に置く）。`diffState` や `!== 'ignored'` で分岐する所は
   全部これを呼ぶ。作業の初めに `grep -rnE "diffState|DiffState|'ignored'|counts\.|\?\? 'new'" src` の一覧を取り、PR に全部の処遇を書く
   （`Record<DiffState, number>` で数を並べる所・通知の本文（`src/notify/model.ts`）・既定値で倒す所も入る）。少なくとも次の所:
   - `src/report/markdown.ts`（Findings の表の絞り込み）
   - `src/dashboard/data.ts`（穴の一覧・`reconcile` の「一覧 + 持ち越し = headline」）
   - `src/core/remediation.ts` の `classifyEntries`・`summarizeRemediation`（baseline の記録の分け方・`excludedGoneTotal` を数える所）
   - `src/report/model.ts` の `CarriedForwardGroup`（`excluded` の列）
2. **dashboard の形の検査**: `src/dashboard/shape.ts` の `diffState` の `oneOf` に `excluded` を足し、`counts.excluded` は `opt(int)`
   （古い報告には無い）。新しい CLI の報告を古い dashboard で読むと形の誤りで読めない（受け入れる限界・dashboard は CLI と同じ版で配る）。
3. **state**: `StateEntry.excludeKeys` と `StateTotals.excludedGoneTotal` は任意の field にし、`readState` の検査と history の列
   （`src/core/history.ts`）は無い時に 0 として読む。
4. **当てる scanner の集合を 1 つの定数にする**: pipeline の指摘は adapter の scanner 名（`SCANNER_FINDING_NAMES`）で来るので、
   「repo を見る scanner の finding 名」の集合を 1 つの定数に置き、prowler・zap・nuclei の名前が入らないことを試験で確かめる。
5. **ignore の規則の hits**: 優先が `excluded > ignored` なので、外した置き場に当たる ignore の規則は hits が 0 になる。dashboard の受け入れの
   一覧では、0 件の理由が置き場ごと外したためだと分かる注記を出す（外した指摘にも当たっていた規則の数を別に数える）。
6. **glob を消して戻った件数**: 外している間に入った指摘は、glob を消すと `continuing` で戻り「新しい」と知らされない。報告に
   「外しを解いて戻った件数」（前の回に `excluded`・今回に開いた穴）を出す。

## ADR-0009 の triage store との関係（store はまだ無い）

- exclude_paths は triage ではなく profile の設定なので、store の「唯一の正本・yaml を書き出す」の対象外。
- store ができた時: `excluded` の指摘は store の記録を消さず、閉じた扱い（resolved）にもしない。assign や task の結び付きはそのまま残り、
  glob を消すと元の状態で戻る。
- 管理画面の project の設定に書いた exclude_paths は、同じ repo を CI の CLI で回す時の `secscan.yaml` には届かない（受け入れる限界）。
  管理画面の設定の画面に、CI の `secscan.yaml` に写す YAML の行を出す。

## 保証すること・しないこと

- 保証する: 外した指摘は `excludedPaths` に glob ごとの件数・新しい件数・重さ別の数で必ず出る。外した最初の回に「直った」は増えない。
  glob を消すと元の firstSeen で戻る。設定の無い profile は今と同じ結果になる。
- 保証しない（受け入れる限界）: 外した置き場に push できる人が本物の秘密や弱点を置いても、exit code・通知では知らせない。報告の
  `newCount`・`bySeverity` と dashboard でしか気づけない（ADR-0010 の脅威の想定のうち、運用者が自分で外すと決めた置き場の分だけ残る）。
  外している間に入った指摘は、glob を消した時も「新しい」とは知らせない（報告の「外しを解いて戻った件数」でだけ分かる）。
  glob を消した回にその scanner が走らず、古い `excludeKeys` のまま持ち越した記録が後で消えると、`fixedTotal` でなく `excludedGoneTotal` に数える（まれで、数がずれるだけ）。
- 検査の時間は今と同じだけかかる（道具には置き場を渡さない）。

## 却下した案

- 検査対象の repo の `.secscan-exclude.yaml` を読む: ADR-0010 の脅威の想定に反する（決定 3）。
- `.secscan-ignore.yaml` に ruleId なしの期限なしの規則を足す: ignore は「指摘ごとの受け入れ」で期限で見直す決まり。置き場の性質で
  外す物と混ぜると、期限で見直す決まりが崩れる。
- diff の前に捨てる: baseline は path を持たないので前の記録に glob を当てられず、外した最初の回に全部が「直った」と数えられる。
- `ignored` と同じ扱いにする: 「指摘ごとに受け入れた」と「置き場の性質で外した」が同じ数に混ざり、期限の見直しの対象と区別できない。
- 道具自身に置き場を渡して検査させない（gitleaks の allowlist・semgrep の --exclude など）: 道具ごとに書き方が違い、漏れた道具の分だけ
  黙って数が変わる。外した置き場の新しい指摘も数えられなくなる。
- `excludedByDesign` に `kind: 'path'` で混ぜる: 「毎回同じ・失敗ではない」という定義から外れ、dashboard の verdict の `excluded` が行数で
  数えるので意味が混ざる。

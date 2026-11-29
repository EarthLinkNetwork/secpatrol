# ADR-0004: diff 照合キーと状態の置き場所

- Status: Accepted
- Date: 2026-11-02

## 問題

run 間で「新規 / 解消 / 継続 / 誤報印」を判定するには、同一 finding を run を跨いで同定するキーが要る。行番号はコード編集で簡単にずれるため、キーに使うと「1 行追加しただけで全部『新規』」になる。

## 決定

1. **fingerprint**: `sha256(scanner + ruleId + path + stableId)` の先頭 16 バイト hex。
   - `scanner`: 正規化後のスキャナ名（例 `semgrep`）
   - `ruleId`: スキャナのルール ID（例 `javascript.express.security.audit.xss`）
   - `path`: repo 相対パス。URL 対象は正規化 URL + メソッド。**URL 正規化規則**: `scheme + host + port + path` を保持し、クエリは**キー名のみ**をソートして残す（値は捨てる — run ごとに変わる token/id で偽「新規」が洪水するのを防ぐ）。フラグメントは捨てる
   - `stableId`: スキャナごとの行番号に依らない識別子。優先順: (a) スキャナ自身の fingerprint（Semgrep の `fingerprint`, Gitleaks の `Fingerprint` 等）→ (b) SCA は `パッケージ名@脆弱性ID`（バージョンはキーに入れない: 同一 CVE の残存を「継続」と扱うため）→ (c) どちらも無ければ該当行テキストの正規化ハッシュ（trim + 連続空白圧縮）。**例外**: Semgrep CE は未ログイン時に fingerprint を秘匿プレースホルダ（全 finding 同一値）へ差し替える版があるため、プレースホルダ（既知の固定文字列 or 全件同一値）を検出したら (a) を捨てて (c) へフォールバックする（unit test 対象）
   - 行番号・列番号は **キーに入れない**（表示用メタデータとしては保持する）
2. **同一 fingerprint が同一 run 内に複数出た場合**: dedup して 1 件に集約し、出現箇所リストを保持する。
3. **diff 状態**:
   - 新規: 今回あり、前回なし
   - 解消: 前回あり、今回なし
   - 継続: 両方あり
   - 誤報印: `.secscan-ignore.yaml` に有効なエントリ（reason + expiry 必須）があるもの。**expiry を過ぎたエントリは無効化され、finding は diff に戻る**
   - **ignore エントリの照合キー**は二段構え: (i) `fingerprint:` 指定（基本。ピンポイント）、(ii) `match: {ruleId, path}` のワイド指定（ツール版上げで fingerprint が変わっても印が外れない用途）。どちらの形式でも reason + expiry は必須
4. **状態の置き場所**: `.secscan/state/<profile>/latest.json`（スキャン対象リポジトリ側ではなく、secscan 実行ディレクトリ基準。`--state-dir` で上書き可、環境変数 `SECSCAN_STATE_DIR` でも可）。**ガード**: 解決後の state_dir がスキャン対象リポジトリ（`target.repo`）配下になる場合はエラーで拒否する（対象 read-only / 対象無変更の制約と衝突するため）。コンテナ運用では volume にマウントして永続化する。中身は正規化済み findings の全量 + 実行メタ（日時、ツール版、設定ハッシュ）。
5. **履歴**: `latest.json` に加えて `runs/<ISO8601>.json` を残す（既定で直近 30 run、設定で変更可）。AI 検査の月次支出台帳 `spend/<YYYY-MM>.json`（run ごとの推計コスト累積）も state に置く（ADR-0005）。

## 却下した選択肢

- **行番号をキーに含める**: 前述のとおりノイズ源。
- **スキャン対象リポジトリ内に state を書く**: 「対象リポジトリを書き換えない」制約に抵触。対象は read-only マウントが前提。
- **DB (SQLite 等)**: JSON で十分な規模。diff は全量ロードで成立する。

## 保証すること / しないこと

- 保証する: 行番号のみの移動では状態が変わらないこと。ignore エントリの期限切れで diff に再出現すること（unit test 対象）。
- 保証しない: ルール ID 改名やファイル移動を跨いだ同定（その場合は 解消+新規 のペアになる。レポートに注記）。

## Amendment 1 (2026-11-02, 実装時の追補)

1. **スキャナ失敗と「解消」の分離（決定 3 の追補）**: state の各エントリに
   `scanner` フィールドを持たせる。今回 run で実行されなかったスキャナ
   （バイナリ欠如等の SKIP / 実行失敗の FAILED）の前回エントリは**そのまま carry-forward**
   し、diff（新規/解消判定）の対象から除外する — スキャナが落ちただけで findings が
   「解消」に化けることを防ぐ。FAILED が 1 つでもあれば run はレポート・state 書き込み後に
   exit 2 で終了する（unit test: `tests/unit/pipeline.test.ts`）。
2. **state 既定パスの訂正（決定 4）**: 実装の解決順は `profile の state_dir` →
   環境変数 `SECSCAN_STATE_DIR` → 既定 `./.secscan-state/<profile>/latest.json`。
   本文の `.secscan/state/` は `./.secscan-state/` に読み替える（dotdir だと
   スキャン対象 repo のドットファイル検査と紛らわしいため平名ディレクトリにした）。
3. **未実装の明示（決定 3 (ii)・決定 5）**: ignore のワイド指定 `match: {ruleId, path}` と、
   `runs/<ISO8601>.json` の run 履歴は**未実装（deferred）**。現実装は fingerprint 指定の
   ignore（reason + expiry 必須）と `latest.json` のみ。AI 支出台帳は独立ファイルではなく
   `latest.json` 内の `spend`（totalUsd + entries）として実装済み（ADR-0005 の予算制御は
   これを参照する）。

## Amendment 2 (2026-11-03, ワイド ignore 実装)

1. **ignore ワイド指定 `match: {ruleId, path}` の実装（決定 3 (ii)、Amendment 1 (3) の解消）**:
   ignore エントリは `fingerprint:`（ピンポイント）**または** `match: {ruleId, path}`（ワイド）
   のいずれか一方を持つ（両方指定・どちらも無しは `validate`／`run` で拒否・exit 2）。
   どちらの形式でも `reason` + `expires` は必須で、期限切れは従来どおり fail-closed
   （印が外れ、finding は新規/継続として再浮上）。ワイド指定は finding の `ruleId` と
   `location.path` の完全一致で照合するため、ツール版上げで stableId（したがって fingerprint）が
   変わっても印が外れない。`location.path` を持たない finding（DAST の URL 等）はワイド指定の
   対象外。実装は `src/core/ignore.ts`（`parseIgnores` が両形式を受理、`activeIgnoreMatcher` が
   有効な fingerprint 集合＋ワイド規則から `(Finding) => boolean` の述語を生成）と
   `src/core/diff.ts`（`diffFindings` の ignore 引数を `Set<string>` から述語に変更）。
   unit test: `tests/unit/diff.test.ts`。
2. **`expires` 必須の厳格化（決定 3）**: `expires` キーの欠落は
   「恒久的な無印」へ fail-open させず **validate／run で拒否・exit 2** する
   （`ignores[i]: expires is required`）。明示的な `expires: null` は従来どおり
   「無期限」として受理する（キー欠落 ≠ 明示 null）。あわせて ignore エントリが
   mapping でない（空要素＝ null / スカラ / 配列）場合も `parseIgnores` が throw せず
   クリーンなエラー（`ignores[i]: must be a mapping`）を返す。
3. `runs/<ISO8601>.json` の run 履歴は引き続き**未実装（deferred）**。現実装は `latest.json` のみ。

## Amendment 3 (2026-11-04, false-zero 対応 — gitleaks stableId と carry-forward 照合)

1. **gitleaks の stableId 変更（決定 1 の優先順 (a) の上書き）**: gitleaks については、
   スキャナ native の `Fingerprint` を **stableId に使わない**。native Fingerprint は
   帰属 commit SHA + 行番号を含み、clone 形状（full / shallow / worktree）で値が変わる
   — 同一リポジトリの full clone と shallow clone で fingerprint が一致しないことを
   確認した。代わりに
   `stableId = "gitleaks:secret-sha256:" + sha256(secret値) の先頭 32 hex` を使う
   （一方向ハッシュ。secret 値そのものは Finding に直列化しない — ADR-0006）。
   secret 値が空の場合のフォールバックは `Secret` → `Match` → `ruleId:path` で、
   native `Fingerprint` には**決して**落ちない（環境依存 identity の再導入になるため）。
   実装: `src/adapters/gitleaks.ts`、unit test: `tests/unit/normalize.test.ts`。
   決定 1 (a) の「Gitleaks の `Fingerprint`」はこの Amendment で廃止。Semgrep 等
   他スキャナの (a) は従来どおり。
2. **legacy エントリ（`scanner` フィールド無し）の解消規則（Amendment 1 (1) の追補）**:
   pre-0.2 の state エントリはスキャナへ帰属できないため、Amendment 1 の
   carry-forward では保護されず、スキャナが落ちた run でも「解消」と誤判定された。legacy エントリは**有効な全スキャナが実行された run
   （FAILED も SKIP も 0）でのみ解消可能**とし、それ以外の run では帰属付き
   エントリと同様に carry-forward する。帰結として、恒久的に SKIP されるスキャナが
   1 つでも有効なままだと legacy エントリは永久に解消されない（既知の制約・
   stale 蓄積は運用で該当スキャナを disable するか state を手動整理して解消する）。
3. **carry-forward は「解消の抑制」であって「照合の除外」ではない（Amendment 1 (1) の訂正）**:
   従来実装は carry-forward エントリを diff のベースラインから**除外**していたため、
   当該エントリが今回 run で再検出されると「継続」ではなく**「新規」**と誤判定され、
   偽の exit 1 を発生させ得た。diff は**前回 state 全量**を
   ベースラインに行い（再検出は常に「継続」）、carry-forward 対象は
   「解消」判定からのみ除外する（`diffFindings` の `resolvable` 述語）。
   実装: `src/core/diff.ts` / `src/core/pipeline.ts`、
   unit test: `tests/unit/pipeline.test.ts`（再検出が継続になるケースを含む）。
4. **空の検査を FAILED にする判定の範囲（範囲を決めて打ち止めにする）**:
   - **保証すること**: (a) 対象に `.git` が無い・壊れた gitfile・`.git` が通常ファイルでも
     ディレクトリでもない時は FAILED。(b) 作業ツリーを見る検査器は、作業ツリーに通常ファイルが
     1 件も無い時は FAILED。(c) 履歴を見る検査器（gitleaks）は、git の repo として有効なら
     作業ツリーが空でも回す。(d) findings を示す exit code で、report が JSON の空配列なら
     FAILED（`JSON.parse` で判定）。どれかに当たれば baseline を解消しない。
   - **保証しないこと（受け入れる限界）**: 通常ファイルはあるのに、検査器が中身を読まずに
     0 件を返した場合（binary・除外設定・検査器の内部の判断）。この時の 0 件は「解消」になる。
     検査器の内部は secpatrol から見えないため。
   - **前提**: 対象は secpatrol が git で clone したもの。
   - **範囲の外**: 検査器が出す走査の実績（Semgrep の `paths.scanned` など）で未検査を FAILED にする
     方式は採らない。上の (a)〜(d) に当たらないファイルシステムの形は、この判定の範囲の外とする。

## Amendment 4 (2026-11-06, run の履歴 — 決定 5 の実装)

1. **run の履歴を実装する（決定 5・Amendment 1 (3)・Amendment 2 (3) の deferred を解消）**:
   store の `commit` に run の記録を渡し、`latest.json` と同じ場所に次を書く
   （git の保存先では baseline と同じ commit に入る）。実装: `src/core/history.ts`、
   unit test: `tests/unit/history.test.ts`（git の保存先で 2 回の clone をまたいで積み上がることも確かめる）。
   - `<profile>/runs/<runAt>.json`: 1 回の run の記録（`:` を `-` にした ISO 時刻の file 名）。
   - `<profile>/runs/index.json`: 残っている記録の全部（新しい順）。dashboard が読む入口。
   - `<profile>/history.md`: 同じものの Markdown の表（GitHub の画面でそのまま読める）。
   - 既定で直近 90 run を残す（決定 5 の「直近 30」を、毎日の run で約 3 か月見られるよう 90 に変える）。
     古い記録は**実際の file 名で**消す（記録の中身から path を作らない）。
2. **記録に入れるもの**: run の時刻・profile・status・`new`/`continuing`/`ignored`/`resolved` の件数・
   この run で見えた開いている指摘（new + continuing）と新規の重大度別の件数・**保存した baseline の
   重大度別の件数**（失敗・skip した検査器から引き継いだ指摘と、無視した指摘も入る。失敗した検査器の分が
   「直った」ように見えないため。無視した指摘は、期限が切れた時に戻るよう baseline に残っている）・検査器の ran/skipped/failed と、skip・失敗の**決まった分類**（`timeout`・`parse-failed`・
   `exit-code` など `REASON_CATEGORIES` の 12 種）。
3. **理由の文は残さない**: skip・失敗の理由の文には、検査器の stderr の一部・対象の path・report の
   JSON.parse の断片（秘密の値の一部を含みうる）が入るので、分類に置き換えて文そのものは記録に入れない。
   詳細は各回の `reports/` と run の log で見る。分類に使うのは secpatrol が書いた頭の部分（最初の `: ` より
   前）だけで、その後ろの stderr などは見ない（中身に限りが無く、規則を足して塞ぐと終わらないため）。
   secpatrol が作る理由の文はすべて test の表で固定し、当たらないものは `other` にする。
4. **履歴は baseline を止めない**: 記録の形はすべて確かめ（`isRunRecord`）、形の合わない file・読めない
   file は index と表から外すだけにする。履歴の書き込みが失敗しても、baseline・報告・通知の queue の
   保存はそのまま進め、CLI の store の行に `history not updated: ...` と出し（`CommitResult.historyError` にも入れる）、stderr に `::warning::` を出す
   （Actions の画面で気づけるように）。
5. **status の意味**: `failed` は「検査器が 1 つでも失敗した」だけを表す。通知の配送の失敗など、検査器
   以外の理由で exit 2 になった run は `ok` のまま。baseline を読めない・allowlist の違反などで store の
   保存の前に終わる run は、記録が残らない（この時は Actions の run の失敗で見る）。
6. **保証すること / しないこと**:
   - 保証する: 記録には件数・重大度・検査器の名前・決まった分類だけが入り、指摘の題・path・rule id・
     理由の文・秘密の値は入らない（unit test で確認）。
   - 保証しない: secpatrol が今は作っていない理由の文の分類（新しい文は test の表に足すまで `other` か
     近い分類になる）。
   - 受け入れる限界: 理由の文の頭に入る対象の path（`scan target <path> ...`）に分類の語（`timeout` など）が
     入っていると、分類がずれる。path は記録に残らないので漏れは無い。直すなら理由の文を作る場所で分類を
     返す（今回は見送り）。

## Amendment 5 (2026-11-10, 種類ごとの受け入れ — `match: {ruleId, pathGlob}`)

決定: secpatrol に種類ごとの印を足す。

1. **決定 3 (ii) に 3 つ目の書き方を足す**: `match: {ruleId, pathGlob}`。`ruleId` は完全一致。`pathGlob` は
   path（AWS では resource の ARN）にだけ使う型で、`*` は 0 文字以上の任意の文字（`/` `:` を含む）、それ以外の
   文字（`.` `?` `[` `(` `+` など）は文字そのもの。全体の一致だけを当たりとする。照合は正規表現を使わない
   自前の照合（`globMatch`・後戻りは最後の `*` まで）。
2. **書ける形**: `match` には `path` と `pathGlob` のどちらか一方だけ。空の `pathGlob`・`ruleId`/`path`/`pathGlob`
   の NUL 文字は誤り。`pathGlob` の規則は `expires` が必須で、`null` は不可、表を読んだ時点から 180 日を超える
   期限も不可（読み込みを失敗させる・`run` も `validate` も exit 2）。
   あわせて、どの書き方でも `expires` は日付か `null` だけとし、数値など日付でない値は誤りにする（今までは黙って
   「期限なし」と読んでいた・Amendment 2 の「恒久的な無印を黙って作らない」と同じ向き）。この版に上げる前に、
   既存の表に `validate` をかけて確かめる。
3. **判定は 1 か所**: `buildIgnoreIndex(rules, now)` が、差分の判定（`predicate`）・baseline に付ける key
   （`globKeysOf`）・baseline の記録の照合（`entry`）を、同じ規則の一覧と同じ時刻から作る。CLI はこれを
   1 回だけ作り、`runScan` の `globKeysOf` → `stateFromFindings` に渡す。
4. **baseline の記録**: 型の規則に当たった指摘は、当たった有効な型の規則の key の並び `globKeys`
   （`sha256("glob\0" + ruleId + "\0" + pathGlob)` の先頭 16 hex・並べ替え済み）を持つ（path は持たない）。
   `matchKey` とは別の表で照合する。引き継いだ記録は `globKeys` も一緒に残り、そのどれか 1 つが有効なら受け入れ。
   詳細は ADR-0007 Amendment 1。
5. **保証しないこと / 受け入れる限界**: 広すぎる型（`pathGlob: "*"`）は止めない（表の PR のレビューで判断・
   判断の材料に `ignoredByGlob`・`ignoredButTasked` を出す）。型の規則を足した直後・書き換えた直後の回の
   引き継いだ記録、失敗が続く範囲（service×region）は穴のまま数える（key が無いので・安全側）。path の無い指摘
   には当たらない。remediation の表では使えない（書けば誤り）。型は全 profile に当たる。
6. 実装: `src/core/ignore.ts`・`src/core/state.ts`・`src/core/pipeline.ts`・`src/cli.ts`。unit test:
   `tests/unit/ignore-path-glob.test.ts`。

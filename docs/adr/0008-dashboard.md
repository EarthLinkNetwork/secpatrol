# ADR-0008: 全 profile の結果を 1 つの静的な画面（dashboard）で見る

- Status: Accepted
- Date: 2026-11-11
- 関連: ADR-0004（state の形・run の履歴）、ADR-0006（秘密の伏せ字）、ADR-0007（受け入れと停滞の数え方）

## 問題

目標: 利用者が、資料に書いた 10 種の検査が全部回ったかと、その報告の全部を、1 つの画面で見られること。
DefectDojo などの別の製品を入れなくても使えること。費用は $0。
今の報告は profile ごとの `report.md` / `report.html` / SARIF と `history.md` で、全 profile を並べて
「どの検査が回っていないか」「穴が 0 に向かっているか」を一目で見る場所が無い。

## 決定

1. **`secscan dashboard --store <dir> --out <file> [--profile ...] [--mask-ids] [--max-findings n]`**。
   store の `<profile>/reports/report.json` と `<profile>/runs/index.json` だけを読み、1 つの HTML の file を書く。
   git の操作・通信はしない。読めない profile は全体を止めず「読めない（どの file・どの種類）」と出す
   （parser の文は出さない: file の中身を引用し得るため）。profile が 1 つも無い・書けない時は exit 2。
2. **静的な 1 file・外へ通信しない**: CSS・JS は inline。CSP の meta `default-src 'none'; script-src 'sha256-…'`
   （script は hash で 1 つだけ許す）・`img-src data:`・`base-uri 'none'`・`form-action 'none'`、
   `robots noindex`・`referrer no-referrer`・`x-dns-prefetch-control off`。
3. **埋め込みは 1 つの JSON**（`<script type="application/json">`）。`<`・`>`・`&`・U+2028・U+2029 を
   JSON の unicode escape にする。描画は DOM の API だけ（`innerHTML` を使わない）。link は `https://` の値だけ。
4. **`report.json` に足すもの（全部 optional・既存の field は変えない）**: `scannersDisabled`、`executedChecks`、
   `acceptance.rules`（index・書き方・対象・理由・期限・有効か・当たり数）、`carriedForward`
   （引き継いだ baseline の記録を検査器 × 範囲 × 重大度でまとめた穴・受け入れ・task あり・停滞）、
   指摘ごとの `firstSeen`・`acceptedBy`・`remediation`（task・since・due・stalled）。`RemediationRule` に `task` を足す。
5. **数え方は 1 か所**: `classifyEntries`（`src/core/remediation.ts`）が保存する baseline の記録ごとに
   受け入れ・穴・task・停滞を決め、見出しの件数（`summarizeRemediation`）・指摘ごとの注記・`carriedForward` を
   全部それから作る。run の中で報告を書く**前**に動かす（`finalizeRun`、`src/core/annotate.ts`）。
   受け入れの規則の当たりは `buildIgnoreIndex` の `rulesOf`（同じ規則・同じ `now`）。画面は判定をし直さない。
   不変条件: 同じ回の profile では「この回の一覧 + carriedForward = 見出し」（穴・受け入れ・task あり・停滞）。
   画面はこれを照合して、合わない時は「数が合わない」と出す。`report.json` と `runs/index.json` の回が違う
   profile では照合を出さず、「報告と記録の回が違う」と出す。
6. **folder store も報告を `<state_dir>/<profile>/reports/` に写す**（git store と同じ形）。
7. **検査器の表は隠さない**: schema の全検査器 × profile で 7 つの状態（回った・一部の範囲を見られなかった・
   飛ばした・失敗・設定で止めている・この版に実装が無い（`NO_ADAPTER_REASON` との一致）・記録が無い）。
8. **資料の 10 検査の判定**（`DOCUMENTED_SCANNERS`、README の一覧と test で突き合わせる）: 「報告された抜け無しで
   回った」は、その検査器を有効にした全部の profile で最新の回が 2 日以内・失敗も飛ばしも無い・見られなかった
   範囲が 0・検査の数が 0 でない時だけ。古い形の報告・検査の数 0 は「不明」、読めない profile・回の違う profile が
   あれば全部「不明」、どの profile でも止めていれば「回っていない」。「全範囲」とは言わない。
9. **画面に入る文字は 1 か所の関数（`buildDashboardData`）で field ごとに選ぶ**。`raw` は入れない。
   `message` は 500 文字・AI の note は 300 文字で切る。飛ばし・失敗の理由は `classifyReason` の種類と、最初の `: `
   より前（secpatrol が書いた部分）だけ。`: ` より前に来る値は test（`tests/unit/history.test.ts`）で source から
   固定する（stderr・error 文・parser の切れ端が前に来る理由は足せない）。
10. **`--mask-ids`**（任意・既定は off）: 識別子（path・URL・fingerprint・受け入れの対象と理由・task の URL）を、
    出力ごとに作って捨てる鍵の HMAC-SHA256 の先頭 8 hex（`id:xxxxxxxx`）に置き換える。ARN は形を残して account を
    `************`、resource を印に。message と AI の note は落とす。最後に、埋め込む JSON の文字列の値だけに
    区切りつきの 12 桁の数字と `arn:` の語の網をかける。画面の一番上には「公開の場所に置かない」注意を常に出す。
11. **件数が多い時**: 既定は (profile, 検査器, ruleId) のまとめ（件数は全件で数える）、開くと 100 件ずつ。
    `--max-findings`（既定 50,000）を超える分は profile ごとに均等に枠を配り、priority の高い順に入れ、
    「n 件中 m 件だけ載せた」と出す。
12. docker compose に one-shot の `dashboard` service（state の volume を読むだけ・`network_mode: none`・read_only・非 root）。

## 測った値

- 架空の 5,000 件（prowler 形）: 最初の描画・絞り込み・文字検索がそれぞれ 1 秒以内（CI の browser test で固定）。
- 架空の 50,000 件: chromium（開発者のノート PC・2026-11-11）で、開いて最初の描画まで 147 ms、`JSON.parse` 19 ms。
  CI の browser test は毎回この 2 つを log に出す。

## 保証しないこと

- 画面を公開の場所に置いた時の機密（注意を出すだけ。`--mask-ids` でも、どの種類の穴が何件あるかは残る）。
- 今の `report.md`・`report.html`・`report.json` が失敗の理由の全文（stderr を含み得る）を持つこと（画面には出さない。この ADR の範囲外）。
- 検査の対象（region・URL・path）の設定が十分か。過去の回の個々の指摘（推移は件数だけ）。引き継いだ指摘の題名・場所。
- 複数の store を 1 つの `--store` 以外の方法でまとめること。ES2020 と CSP の meta を解さない古い browser。

## 影響

- ADR-0004（state の形）・ADR-0007（数え方）は変えない。`report`・`diff` の command と既存の報告の形も変えない
  （足した field の無い古い `report.json` も読める。画面はその欄に「版が古い」と出す）。
- devDependency に `playwright`（browser test だけ。product の実行時には使わない）。

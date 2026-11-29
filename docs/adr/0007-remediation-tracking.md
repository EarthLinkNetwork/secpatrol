# ADR-0007: 指摘の対応の状態を数え、0 に向かっているかを見えるようにする

- Status: Accepted
- Date: 2026-11-07
- 関連: ADR-0004（差分・状態・run の履歴 Amendment 4）

## 問題

run の履歴（ADR-0004 Amendment 4）で、回ごとの新規・継続・解消と重大度別の件数は見えるようになった。
しかし「見つかった指摘に、修正の作業が付いて動いているか」は見えない。例えば（架空の例）、ある対象の
gitleaks の指摘の仕分けの作業が 2 日前から止まっていても、履歴の上では「継続」としか
見えず、0 に向かっているのか、誰も手を付けていないのかが分からない。

目標: 見つかった件数・修正に入っている件数・修正できた件数・今の穴の件数と、
その推移が見え、「見つかっても今 0 に向けて動いている」か「今は 0 件」かを確かめられること。

## 決定

1. **修正の task との結び付け（remediation の file）**: ignore の file と同じ場所（検査を回す repo の
   作業場所・既定 `.secscan-remediation.yaml`・CLI の `--remediation-file` で変えられる。scan action は
   呼び出し側の作業場所の既定の file を読むので、新しい入力は足さない）に、指摘ごとの修正の task を登録する。
   ```yaml
   version: 1
   remediations:
     - profile: org-target                 # 必須（他の profile に当たらない）
       fingerprint: 2fe4bd877f84...       # または match: { ruleId: ..., path: ... }
       task: https://github.com/org/repo/pull/400   # 必須・https://
       since: 2026-11-07T09:00:00Z         # 必須・対応を始めた時刻（ISO 8601 の時刻まで・日付だけは拒否・未来は不可）
       due: 2026-11-07T12:00:00Z           # 任意・期限（時刻まで）
       note: 1 行の説明                     # 任意・file の側にだけ置き、記録には入れない
   ```
   - 照合は ignore と同じく `fingerprint:`（1 件）か `match: {ruleId, path}`（広い）。`match` は、baseline の
     指摘が持つ照合用の hash（下の 2）で、検査器が落ちて引き継いだ指摘にも当たる。
   - 指摘の `firstSeen` が `since` より後なら結び付けない（解消した後に残した行が、別の新しい指摘に当たらないため）。
   - file が不正な時: `validate` は拒否する（exit 2）。`run` は file を無いものとして扱い（全部 `untriaged`）、
     検査と保存を済ませた後に exit 2 と `::warning::` を出す（task の file の誤りで検査を止めない）。
     エラーの文には行の番号と field の名前だけを出し、値（URL・note）は出さない。
   - 対象の repo には書かない（secpatrol は対象を書き換えない）。
2. **照合用の hash を baseline に持つ**: StateEntry に `matchKey = sha256(ruleId + "\0" + path)` の先頭 16 hex を
   持たせる（path そのものは state に入れない）。ignore の `match:` も、引き継いだ指摘に `matchKey` で当てる。
   `matchKey` の無い古い entry は `match:` では照合しない。
3. **数えるもの**（run の記録に `remediation` として足す・件数だけ・baseline 基準）:
   - `holes`: 今の穴 = 保存した baseline のうち、ignore に当たらないもの（期限切れの ignore は当たらない）。
   - `tasked`: `holes` のうち、修正の task が登録されているもの。
   - `untriaged`: `holes` のうち、task が無いもの（未着手）。
   - `stalled`: `tasked` のうち、`due` を過ぎた、または `due` が無く `since` から **3 時間**を超えたもの。
   - `ignored`: baseline のうち ignore に当たったもの。うち `ignoredNoExpiry`（期限なしの ignore）も別に数える。
   - `fixedThisRun`: この回の解消のうち、解消の時点で ignore されていなかったもの。
   - `fixedTotal`: 累計の解消（ScanState に持つ・baseline と同じ書き込みに入るので、履歴が欠けてもずれない）。
   - `ignoredGoneTotal`: 累計の「ignore したまま消えた」指摘（ScanState に持つ）。
   - `foundTotal`: `fixedTotal + ignoredGoneTotal + holes + ignored` として導く（別に足していかない・恒等式が作りとして
     成り立ち、ignore した指摘が消えても減らない）。
   - `uninspected`: この回に検査できなかった範囲の数（prowler の service×region など）。
   - 数えているのは「指摘の発生と解消の回数」で、同じ指摘が再発すれば 2 回数える。
4. **見出しは 2 軸**（`history.md` の先頭と `runs/index.json` の `headline`・最新の記録から決める）:
   - `health`（検査の健全さ）: `failed`（検査器の失敗あり）> `partial`（skip・検査できなかった範囲あり）>
     `ok`。記録を書く時点では最新の記録は今の回なので、「記録が古い（`stale-data`）」は**書く側では判定しない**。
     読む側（dashboard など）が `asOf` から決め、2 日より古ければ `stale-data` として扱う。`history.md` の先頭には
     「`asOf` が 2 日より古い時は、この見出しを信用しない（検査が止まっている）」と固定の文で添える。
   - `progress`（対応の進み）: `unknown`（`remediation` を持つ記録が無い）> `untriaged` > `stalled` >
     `tasked`（全部に task があり止まっていない）> `zero`（`holes == 0`）。
   - **`zero` と言えるのは `health == ok` の時だけ**。`health` が `ok` でない時は、`progress` に関わらず
     見出しの先頭に `health` を出す（例: 「failed — 検査器が失敗・穴 3（未着手 3）」）。
   - 見出しには必ず `asOf`（最新の記録の時刻）と `holes` の前の回との差を並べる（経過時間は書く時点では常に 0
     なので書かず、読む側が `asOf` から出す）。
   - 穴が 0 件でも `health` が `ok` でない時は、`progress` を `unverified`（確かめられない）にする。`tasked`
     （全部に task がある）と書かない。
   - 名前の衝突を避けるため、今の `open`（この回に見えた件数）は変えず、新しい数は `holes` と呼ぶ。
5. **推移**: `history.md` の表に `holes`・`tasked`・`untriaged`・`stalled`・`fixedTotal` の列を足す。
   `runs/index.json` の各記録にも同じ値が入るので、dashboard はそこから折れ線を作れる。

## 保証すること / 保証しないこと / 前提 / 受け入れる限界 / 決定

- 保証すること:
  - 記録と見出しに入るのは件数と決まった値だけで、指摘の題・path・rule id・task の URL・note は入らない
    （unit test で確認）。
  - 検査器が失敗・skip した回、記録が古い時は、`zero` を出さない。
  - `holes` は baseline 基準なので、検査器が落ちた回でも引き継いだ指摘を穴として数える。
  - remediation の file が無い・不正な時は、全部 `untriaged` として数える（task が無いことを隠さない）。
  - 旧い記録（`remediation` が無い）は今までどおり読む。
  - `fixedTotal`・`ignoredGoneTotal` は state の読み書きをまたいで残る（`readState` と `stateFromFindings` で持ち越す・unit test で確認）。
- 保証しないこと:
  - task が本当に動いているか（PR・issue の状態は読まない）。止まっているかは `since`・`due` からの時間で見る。
  - 「修正できた」は検査器から消えたことであり、**秘密の値の失効（取り替え）は含まない**。depth 1 の clone では
    値を file から消すだけで解消になり、履歴に値が残っていても、鍵が生きていても数える。本物の鍵が漏れた時は、
    利用者が自分の秘密の管理ツールでその鍵を失効させて取り替える（secpatrol は失効を追わない）。ADR-0004 Amendment 3 の限界（検査器が中身を
    読まずに 0 件を返すと解消になる）もそのまま引き継ぐ。
  - 検査器の版上げで fingerprint が変わると、解消と新規が組で出て `fixedTotal` が増える（ADR-0004 の既知の限界）。
  - 全部の profile をまとめた「全体で 0 件か」は、この ADR の外（profile ごとに見る）。
  - ignore の `match:` は今も profile を見ない（全 profile に当たる）。remediation と違い、ignore に `profile` を
    足すのはこの ADR の外。`matchKey` によって、引き継いだ指摘にも当たる範囲が広がることは受け入れる。
- 前提:
  - remediation の file は、修正の task を作った時に PR で足す（検査を回す repo の main）。
  - **修正の task は小さく保つことを勧める**: secpatrol は 3 時間（`due` があればその時刻）を過ぎた task を
    `stalled` と出す。3 時間で終わらない時は task を分ける。
  - 検査は 1 日 1 回なので、`stalled` の判定が変わるのは次の検査の時。
- 受け入れる限界:
  - 3 時間・2 日の閾値は固定（設定にしない）。
  - 判定は検査の時にしか更新されないので、3 時間で止まった task が `stalled` と出るのは、最大で翌日の検査の時。
- 決定:
  - 停滞の判定は 3 時間（`due` があればその時刻）。
  - gitleaks の「修正できた」は鍵の失効を含まないことを、限界として書くだけにする（失効を別に数えない）。

## 却下した選択肢

- **GitHub の issue・PR の状態を API で読んで「対応中」を決める**: 対象の repo ごとに読み取りの権限が要り、
  task の置き場所（PR・issue・task 管理ツールの card）も一つではない。結び付けの file の方が決定論で、どこでも動く。
- **secscan が issue を指摘ごとに作り、その issue を task とみなす**: 指摘が多い対象で issue が溢れる。
  今の通知（新規があった回に 1 件）は変えない。
- **累計を前の回の記録に足していく**: 記録の書き込みは best-effort なので、欠けると戻らない形で数を失う。

## Amendment 1 (2026-11-10, 種類ごとの受け入れ — `pathGlob` の規則)

ADR-0004 Amendment 5（`match: {ruleId, pathGlob}`）に合わせて、決定 2 と 3 を次のように更新する。
設計は ADR-0004 Amendment 5 と同じ。

1. **決定 2 の更新**: `StateEntry` に `globKeys`（その回に当たった有効な型の規則の key の並び・path は持たない）を
   足す。ignore の型の規則は、引き継いだ記録にも `globKeys` で当てる（`matchKey` とは別の表）。記録の `globKeys` の
   どれか 1 つの規則が今も有効なら受け入れとして数え、全部が無効になれば穴に戻る。今回見つかった指摘は、その回に
   有効な規則だけで key を作り直す。`globKeys` の無い記録（古い記録・型に当たらなかった指摘）は型の規則では照合しない。
2. **決定 3 の追補（件数・どれも `ignored` の内数・件数だけ）**:
   - `ignoredByGlob`: 保存した baseline のうち `ignored` として数えた記録で、`globKeys` に有効な型の規則の key を
     持つもの（`fingerprint`・`path` の規則にも同時に当たる記録も含む）。
   - `ignoredButTasked`: `ignored` として数えた記録で、修正の task（remediation）が登録されているもの。
   - `globRulesExpiringSoon`: 有効な型の規則のうち、期限が 14 日以内のもの（同じ `ruleId` と `pathGlob` の行は 1 つと数え、遅い方の期限で見る）。
   - 3 つは run の記録の `remediation` と見出しに入る。記録の形の確認では「無くてもよい（あれば 0 以上の整数）」と
     するので、前からある記録は今までどおり履歴に残る。どの規則か・ARN は出さない。
3. **remediation の表は `pathGlob` に対応しない**: `match` の中に `pathGlob` の key があれば（`path` があっても）
   誤りにする。
4. 「穴」「受け入れ」「受け入れが消えた累計」と `foundTotal` の恒等式は、型の規則にもそのまま効く。型の規則を足した
   回にその指摘が消えた時は、前回の記録に key が無いので「修正できた」と数える（受け入れる限界）。

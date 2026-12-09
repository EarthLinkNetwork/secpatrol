# secpatrol を GitHub Actions で回す（利用例）

secpatrol（secscan）の検査を GitHub Actions で動かすための composite action と、呼び出し側
workflow の例です。自分の repo を検査する使い方と、中央の reports repo から別 repo をまとめて検査する
使い方の両方を同じ形で書けます。

## 提供する 2 つの action

どちらも secpatrol リポジトリに同梱の action です。secpatrol 自身からは `uses: ./.github/actions/<name>`、
別 repo からは `uses: EarthLinkNetwork/secpatrol/.github/actions/<name>@<SHA>` で呼びます（下記「2 つの呼び方」）。

- `./.github/actions/build` — 版と sha256 で固定した safe-chain を通した `npm ci --ignore-scripts` の後に `npm run build` を行い、`dist/` ＋ `package.json` ＋
  `package-lock.json` だけを artifact に載せる。secret も `id-token` も持たない job で呼ぶ。
- `./.github/actions/scan` — artifact を展開した場所を `artifact-path` で受け取り、`dist/cli.js` を
  **`env -i` で絞った環境**だけで実行する。`action_path` 側のコードは動かさない。

build job と scan job は **同じ runner label・同じ `node-version`** で呼ぶこと（`dist/` は pure JS だが
`npm ci --omit=dev` を artifact 側で行うため。これも safe-chain を通した `--ignore-scripts` の install）。

## 2 つの呼び方 — 同梱 (`./`) と外部 SHA 固定 (`@<SHA>`)

| | 同梱 | 外部 (別 repo から) |
|---|---|---|
| `uses:` | `./.github/actions/build` | `EarthLinkNetwork/secpatrol/.github/actions/build@<SHA>` |
| 使う repo | secpatrol リポジトリ自身 | 任意の repo（secpatrol を同梱しない） |
| 例 | `secpatrol-repo-scan.yml` | `external-user-repo-scan.yml` / `external-central-scan.yml` |

外部から呼ぶとき、build は **呼び出し側の workspace ではなく action 自身の source ツリー**
（`$GITHUB_ACTION_PATH`、GitHub が `@<SHA>` を展開した secpatrol のチェックアウト）を safe-chain を通した `npm ci --ignore-scripts` の後に `npm run build`
します。だから呼び出し側に secpatrol の `package.json` は不要です（`source-path` 入力で build 対象を上書き可）。
scan は config を **呼び出し側 workspace** から、scanner の lockfile を **action 側（`@<SHA>`）** から読むので、
両方が正しく解決されます。この別 repo から呼ぶ経路は `.github/workflows/action-ci.yml` の `caller-sim` job が、
workspace に secpatrol の `package.json` も `docker/` の lockfile も無い状態から CI 検証しています —
既定の build（action 自身のツリーを build）、`source-path` の明示上書き（marker 入りコピーを build し
artifact の中身で検証）、`source-path` 不正時の fail-fast、そして `install-scanners` / `install-prowler`
の両 install 経路（lock は action 側からのみ解決可能・導入先が `$RUNNER_TEMP` の venv/bin であることを
assert）→ scan までを通します。

**`@<SHA>` は必ず secpatrol の release commit の 40 桁 SHA に固定**してください（ADR-0002。`@v1` などの
tag/branch 参照は不可）。pin した版と build/scan の `node-version` は一致させます。例ファイルの
`REPLACE_WITH_OWNER` / `REPLACE_WITH_TARGET_REPO` は実値に置き換えてください。 action の `@<SHA>` は 2026-12-02 の公開の main を 40 桁で固定してあります。新しい版を使う時は `git ls-remote https://github.com/EarthLinkNetwork/secpatrol.git main` の SHA に替えてください (tag や branch の名前では固定にならず、semgrep の github-actions-mutable-action-tag が指摘します)。

外部から呼ぶときも **config は呼び出し側 repo に置き**、`config:` に workspace 相対パスで渡します
（例の `.secpatrol/secscan.yaml`）。用途別に 2 つの設定例を同梱しています。

- **自分の repo を検査**（一般利用者）: `external-user-repo-scan.yml` ＋ `external-user.secscan.yaml`。
  scan job で自 repo を checkout し、`target.repo.path: .` でその checkout を検査します。対象 repo の読み取り
  PAT は不要（`require-target-token: 'false'`）。baseline/state と issue は自 repo へ `github.token` で書きます。
  **public の repo では使わない**: `state` の branch に入る baseline と報告の全文、issue が誰にでも見えます
  （`secscan init --actions` が書く workflow もこの形です）。public の repo は次の中央の形で検査します。
- **別 repo を集約スキャン**（中央の reports repo・public の repo はこちら）: `external-central-scan.yml` ＋
  `external-central.secscan.yaml`。config の `target.repo.url` で対象 repo を clone して検査し、対象 repo の
  読み取り PAT は Actions secret から渡します（`SECPATROL_TARGET_TOKEN`、下記 direct モード。対象が public の repo なら
  PAT は要らず、workflow の scan の step に `require-target-token: 'false'` を足して省けます）。baseline/outbox は
  `store.git.repo: null` で **実行 repo（中央の reports repo）自身の `state` ブランチ**へ `github.token` で永続化し、
  対象 repo には書きません。**中央の reports repo は必ず private にします**（報告と issue はここに入ります）。public の
  repo は `target.repo.url` で clone して読むだけです。issue の通知先は `notify-repo: ${{ github.repository }}` で実行 repo に固定します
  （`SECSCAN_NOTIFY_REPO > config.repo > GITHUB_REPOSITORY` の優先順。`github.token` は対象 repo に届かないため）。

## secret を渡す 2 モード

| | direct モード | 外部の秘密の管理ツールのモード |
|---|---|---|
| Actions secret | 対象 repo を読む PAT を直接置く | 秘密の管理ツールの token（`DOTVAULT_TOKEN`）の 1 つだけ |
| 対象 repo の読み取り PAT | `target-token` に渡す | 秘密の管理ツール（`dotvault-project` で指定する project / `dotvault-env` で指定する env）が注入 |
| scan action の入力 | `target-token: ${{ secrets.SECPATROL_TARGET_TOKEN }}` | `dotvault-token: ${{ secrets.DOTVAULT_TOKEN }}` |

どちらのモードでも、issue 通知と state ブランチ（baseline/outbox）への書き込みは **PAT ではなく job の
`github.token`** で行います（`issue-token` / `reports-token` に `${{ github.token }}` を渡す）。

### direct モード

`secpatrol-repo-scan.yml` がそのまま direct モードの例です。対象 repo を読む **読み取り専用 PAT** を
Actions secret（例: `SECPATROL_TARGET_TOKEN`）に置き、scan step で `target-token` に渡します。
`dotvault-token` は空のままにします（空だと direct モードになります）。

```yaml
      - uses: ./.github/actions/scan
        with:
          profile: actions
          artifact-path: ${{ runner.temp }}/secscan-dist
          install-scanners: 'true'
          # direct モード: 対象 repo を読む PAT を Actions secret から直接渡す。
          target-token: ${{ secrets.SECPATROL_TARGET_TOKEN }}
          # 書き込みは PAT ではなく github.token。
          issue-token: ${{ github.token }}
          reports-token: ${{ github.token }}
          notify-repo: ${{ github.repository }}
          exit-zero-on-findings: 'true'
```

### 外部の秘密の管理ツールのモード

PAT を外部の秘密の管理ツール（例: dotvault）に置き、scan の実行時に注入させることもできます。
Actions secret にはそのツールの token（`DOTVAULT_TOKEN`）だけを置き、対象 repo を読む PAT
（`SECPATROL_TARGET_TOKEN`）はツールの project / env に入れておきます。scan step では `target-token:` の
代わりに次を渡します。`dotvault-project` には project 名を必ず渡し（既定値はありません）、`dotvault-env` には
自分の env 名を渡します。

```yaml
          dotvault-token: ${{ secrets.DOTVAULT_TOKEN }}
          dotvault-project: REPLACE_WITH_PROJECT
          dotvault-env: REPLACE_WITH_ENV
```

build job と `on:` / `permissions:` はどちらのモードでも同じです。

PAT は対象 repo の **読み取り（contents: read）だけ** に絞ること。issue と state ブランチの書き込みに
PAT は使いません。

## profile `actions` — scanner の導入と state の永続化

Actions から repo を回すときは profile **`actions`** を使います（`secpatrol-repo-scan.yml` の例）。
`default` profile との違いは 2 点だけで、有効な scanner の集合は同じです。

- **scanner の導入**: profile が有効にする semgrep / zizmor（hash 固定 lockfile
  `docker/requirements.lock.txt`）と gitleaks / trivy（checksum 検証済み release tarball）は runner に
  入っていないため、scan step で `install-scanners: 'true'` を渡して導入します（sudo 不要・
  `$RUNNER_TEMP` 配下の venv と bin に入る）。導入しないと検査が失敗し、
  `exit-zero-on-findings: 'true'` でも job は exit code 2 で落ちます。
- **state の永続化**: `default` は `store.kind: local` なので Actions の使い捨て runner では
  baseline/outbox が実行間で消えます。`actions` は `store.kind: git` ＋ `store.git.repo: null` で、
  **実行 repo 自身（`GITHUB_REPOSITORY`）の `state` ブランチ**に `github.token`
  （`reports-token` 経由、`contents: write`）で保存します。run N は run N-1 の baseline と diff され、
  新規 finding だけが通知されます。

この 2 点は CI（`.github/workflows/action-ci.yml` の `scan-live` job）で、scanner を実際に実行し
state ブランチが 2 回の実行で 2 commit 進むことまで検証しています。

## AWS（Prowler）を回す場合

AWS の検査（profile `aws`、Prowler のみ）は、呼び出し側 workflow で
`aws-actions/configure-aws-credentials` を `output-credentials: true` ・
`output-env-credentials: false` で呼び、その outputs を scan action の `aws-access-key-id` 等に渡します
（資格情報は最後の実行 step の env にだけ入る）。scan action は

- build action と scan action は**同じ secpatrol の SHA** で呼ぶ。build の job で build action を **`prowler-wheels: 'true'`** で呼ぶ（wheel の無い依存（hash 固定の sdist 例外）を、
  secret も id-token も持たない build の job で wheel にして artifact に入れる。scan の job は OIDC の token を持つので、
  そこでは sdist の build のコードを動かさない）。
- `install-prowler: 'true'` で hash 固定の `docker/prowler.lock.txt` から venv に Prowler を入れ（sdist 例外は artifact の
  wheel を sha256 で確かめてから wheel だけで入れる。wheel が無ければ止まる）、
- 対象 repo を読まない profile では `require-target-token: 'false'` を渡す（`target-token` を要求しない）

とします。AWS 資格は「秘密を読める資格」として扱い、scanner へは 3 つの資格変数
（`AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` / `AWS_SESSION_TOKEN`）だけを渡します。

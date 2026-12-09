# ADR-0010: scanner の子プロセスの隔離（環境変数の allowlist・検査対象の設定を読まない）

- Status: Accepted
- Date: 2026-11-12
- Related: ADR-0001（scanner の選定）、ADR-0002（版の固定）、ADR-0006（秘密の redaction）
- 背景（脅威の想定）: 1 つの job で多数の repo を検査する構成では、隔離が無いと次の穴が生じる。
  - checkov は検査対象の `.checkov.yaml` を読み、その `external-checks-dir` で対象 repo の Python を import する。
    その Python は scanner の環境変数（clone の token・issue/reports の token・秘密の管理ツールの token）を読める。
  - trivy は検査対象の `trivy.yaml` を読み、その `rego.check` で対象 repo の Rego を読み込む。Rego は
    `opa.runtime().env` で環境変数を読み、`http.send` で外へ送れる。
  - つまり隔離が無ければ、「検査される repo に push できる人」が検査の job の token を持ち出せる。

## 決定

scanner ごとの継ぎ当てではなく、次の 2 つを scanner 起動の 1 箇所（`src/core/exec.ts` の executor と
`src/cspm/prowler-runner.ts`、どちらも `src/core/scanner-env.ts` を通す）で強制する。

1. **子プロセスの環境は allowlist から作る**（親の環境を渡さない）。
   - 渡すのは `BASE_ENV_PASSTHROUGH`（PATH・LANG/LC_*・TZ・proxy の変数・CA の path）だけ。
   - `HOME`・`TMPDIR`・`XDG_*` は scanner ごとの使い捨ての scratch dir を指す（実行後に消す）。
     user の `~/.checkov.yaml`・`~/.npmrc` なども読まれない。
   - それ以外は scanner が必要と宣言したものだけ足す: trivy は DB/check の mirror と offline の設定、
     cache dir（運用者の cache を指す・毎回 DB を落とし直さないため）。nuclei は `NUCLEI_TEMPLATES_DIR`。
     prowler は AWS の資格 3 つ（`AWS_ACCESS_KEY_ID`・`AWS_SECRET_ACCESS_KEY`・`AWS_SESSION_TOKEN`）と、
     既存の設定ファイル/IMDS の無効化だけ。
   - `GITHUB_TOKEN`・`GH_TOKEN`・`SECPATROL_*`・秘密の管理ツールの token の変数・`GIT_CONFIG_*`・`NODE_OPTIONS`・
     tool の設定を指す変数（`GITLEAKS_CONFIG`・`TRIVY_CONFIG`・`BC_API_KEY` など）は子に届かない。
2. **scanner は検査対象の tree から tool の設定を読まない**。版は ADR-0002 の固定版で `--help`・source を見て確かめた。

   | scanner | 対象 repo の設定 | 塞ぎ方 |
   |---|---|---|
   | checkov 3.4.1 | `.checkov.yaml`/`.checkov.yml`（`-d` の dir・cwd・HOME から探す。`external-checks-dir` で Python を実行できる） | cwd と HOME を scratch dir にし、対象は 1 token の `--directory=<絶対 path>` で渡す（探索は `-d`/`--directory` の単独 token しか見ない: `checkov/common/util/config_utils.py`）。`--external-checks-*` は渡さない |
   | trivy 0.76.1（`fs`・`config`） | `trivy.yaml`（`rego.check` で Rego を読む）・`.trivyignore`・`trivy-secret.yaml` | `--config` に secpatrol の空の設定 `{}`、`--ignorefile` に空のファイル、`--secret-config` に存在しない path（組み込みの規則を使う）を scratch dir に置いて渡す |
   | gitleaks 8.24.3 | `.gitleaks.toml`・`.gitleaksignore`（検査結果を隠せる） | scratch dir から起動し、`--source` に repo の git dir（`.git`・worktree なら gitfile の `gitdir:` の先）を渡す。gitleaks は `<source>/.gitleaksignore` を `--gitleaks-ignore-path` と関係なく読むため、working tree ではなく push で中身を置けない git dir を指す（履歴は同じなので検出と path は変わらない）。加えて `--config` に secpatrol の設定（`[extend] useDefault = true`＝組み込みの規則と、値の全体が A〜Z・a〜z・0〜9 の並びを丸ごとつないだだけの文字列（token を作る文字の一覧など・末尾に base64 の `+/` か base64url の `-_` を許す）を外す allowlist 1 つ。秘密になり得ない文字の一覧が `generic-api-key` に当たるのを外す。gitleaks は履歴を調べるので、行に `gitleaks:allow` を足しても過去の commit の当たりは消えない — 2026-12-04 追記）、`--gitleaks-ignore-path` に空の dir。運用者の opt-in（下記）が無い限り |
   | zizmor 1.31.1 | `zizmor.yml`・`.github/zizmor.yml`（audit を止められる） | `--no-config` |
   | semgrep 1.183.0 | `.semgrep.yml` 等 | 既に `--config <profile の ruleset>` を明示しており、tree の規則は読まない（変更なし） |
   | npm/pnpm/yarn audit | `.npmrc`（registry の差し替え）・`.yarnrc` の `yarn-path`/`.yarnrc.yml` の `yarnPath`（repo の JS を実行）・`.pnpmfile.cjs`・`package.json` の `packageManager`・`pnpm.auditConfig`（ignoreCves 等） | scratch dir に `package.json`（`packageManager` と `pnpm.auditConfig` を除く）と lockfile だけを写し、そこで実行する。symlink の lockfile は写さない |

3. **運用者の opt-in**: `scanners.gitleaks.use_repo_config: true`（既定 `false`）の時だけ、gitleaks は対象 repo の
   `.gitleaks.toml`/`.gitleaksignore` を読む。どちらも正規表現と path の一覧で code を実行しないため、opt-in を残す。
   checkov・trivy の repo 側の設定は code（Python・Rego）を動かせるため、opt-in を用意しない。
4. **テスト**: `tests/unit/scanner-isolation.test.ts`。
   - 全 scanner（`SCANNER_CMDS` の全件）を shim で起動し、植えた `SECPATROL_TEST_CANARY`・`GITHUB_TOKEN` などが
     子の環境に無いこと、HOME が scratch であること、各 tool の設定を無効にする引数が付くことを確かめる。
     新しい scanner を足すと網羅の確認が落ちる。
   - 実 tool が PATH にある時は、悪意のある設定を置いた repo で実際に走らせ、checkov の external check が動かない・
     trivy の Rego が評価されない・gitleaks/zizmor の repo の設定で結果が消えないことを確かめる
     （unit の CI には scanner が無いので skip される。固定版を PATH に置いて手元で回す）。

## 保証すること

- secscan が起動する scanner の子プロセス（上の表の全部・nuclei・prowler とその python3 の補助）の環境に、
  allowlist と scanner の宣言以外の親の変数が入らないこと。
- 上の表の tool が、検査対象の tree にある自分の設定ファイルを読まないこと（gitleaks の opt-in を除く）。

## 保証しないこと

- **これは sandbox ではない**。scanner は今も信用できない内容（Terraform・YAML・lockfile・source）を parse する。
  parser の bug などで scanner の中で code が動けば、同じ user で動いている以上、親の secscan の環境
  （Linux の `/proc/<親の pid>/environ` など）や、その user が読めるファイルに手が届きうる。
  防いでいるのは「設定ファイルを置くだけで token を読める」経路で、任意の code の実行の封じ込めではない。
  封じ込めが要る時は、scanner を別の user・container・network の制限の下で動かす（範囲外）。
- 内容に書く抑止（`# checkov:skip=`・`gitleaks:allow`・`# nosemgrep`・`.semgrepignore`・`.gitignore`）は、
  tool の仕様として今も効く。repo に push できる人は、自分の書いた行の検出を抑えられる。
- semgrep の ruleset に相対 path を書くと、対象 repo の中を指す（cwd が repo のため）。profile は運用者のもの
  なので、その指定は運用者の判断として扱う。
- 運用者の `~/.gitconfig`（`safe.directory` など）は scanner が呼ぶ git に効かない（HOME が scratch のため）。
  別の uid が持つ checkout を手元で検査して git が拒めば、その scanner は FAILED になる（黙って通らない）。
  → Amendment 2（2026-11-30）で、検査の対象とその git dir だけは scratch の HOME の `safe.directory` に入れるようにした。
  今もこの行が当てはまるのは、対象の外（運用者の他の設定）だけである。
- monorepo の npm/pnpm workspace は、写すのが root の manifest と lockfile だけのため、tool によっては
  audit できず FAILED になりうる（隠れて「0 件」にはならない）。
- 結果の保存の git（`src/core/store.ts`）は scanner ではなく、この ADR の範囲外（運用者の private repo を相手にし、
  token は argv にも URL にも出さない既存の扱いのまま）。検査対象の `git clone` は Amendment 1 で範囲に入れた。
- 固定版以外の tool の版での挙動（版を上げる時は ADR-0002 の手順で、この表の flag を `--help`/source で確かめ直す）。

## 受け入れる限界

- checkov の `.checkov.yaml` の探索を避ける方法は「`--directory=` の 1 token 形式」という実装の詳細に依る。
  版を上げた時に崩れたら、part 2 の実 tool のテストが落ちる（その版を PATH に置いて回すこと）。
- trivy の cache は scratch ではなく運用者の cache dir を使う（毎回の DB の取得を避ける）。cache を書き換えられる
  のは scanner の中で code が動いた時だけで、それは上の「保証しないこと」に含まれる。
- zizmor の online audit は token が渡らないため動かない（今までも scan の step の環境に GitHub の token は無かった）。
- nuclei を container の外で `NUCLEI_TEMPLATES_DIR` 無しに動かすと、HOME の `~/nuclei-templates` は見えない
  （container は `NUCLEI_TEMPLATES_DIR` を設定済み）。
- proxy の URL に資格を埋めている環境では、その URL は scanner に見える（proxy を使うのに必要なため）。

## Amendment 1（2026-11-12）: 検査対象の `git clone` の隔離

- 背景: `resolveRepoTarget` は対象 repo を clone する git を親の環境のまま、
  host を限らない `http.extraHeader`（clone の token）で動かしていた。runner に git-lfs が global に入っていれば、
  対象 repo の `.lfsconfig` の URL へ LFS の取得が token つきで飛ぶ。runner の global/system の git 設定
  （`url.<x>.insteadOf`・credential helper）や、親の環境の `GIT_CONFIG_PARAMETERS` も clone に効いていた。
- 決定: clone を 1 箇所（`src/core/exec.ts` の `buildCloneInvocation`・`resolveRepoTarget` が使う）で次の形にする。
  - 環境は scanner と同じ allowlist（`buildScannerEnv`・HOME は使い捨ての scratch）に、`GIT_CONFIG_NOSYSTEM=1`・
    `GIT_CONFIG_GLOBAL=/dev/null`・`GIT_LFS_SKIP_SMUDGE=1`・`GIT_TERMINAL_PROMPT=0` を足したもの。
    CA の path（`GIT_SSL_CAINFO`/`GIT_SSL_CAPATH`）と proxy の変数は通す。
  - `-c protocol.allow=never -c protocol.https.allow=always`（https 以外の transport を使わない）・
    `-c http.followRedirects=false`・`-c credential.helper=`・`-c filter.lfs.smudge= -c filter.lfs.process=
    -c filter.lfs.required=false`・`--no-recurse-submodules`。URL の前に `--`。
  - token は `http.https://<target の host[:port]>/.extraHeader` として `GIT_CONFIG_*` の環境変数で渡す
    （argv・URL・エラー文に出さない扱いは保つ）。git は URL がその scheme・host・port に一致する要求にだけ付ける。
  - `target.repo.url` は `https://` だけを受け付ける（それ以外は git を起動する前に失敗）。
- 保証すること: clone の token は `target.repo.url` の host（scheme が https で host と port が同じ URL）にだけ送られる。
  対象 repo の `.lfsconfig`・`.gitmodules`、runner の global/system の git 設定、親の環境の git 変数は、
  token の送り先を変えられない。
- 保証しないこと: 同じ host の別の path（例: github.com の別 repo）への要求には header が付きうる
  （clone が自分から行うのは target の URL への要求だけで、submodule と redirect は辿らない）。
  結果の保存の git（`store.ts`）は対象外のまま。git 自体の bug。
- 受け入れる限界: redirect を辿らないため、名前を変えた repo の古い URL は clone に失敗する（黙って通らず、
  `git clone failed` で止まる。URL を直す）。`http://`・ssh 形式・local path を `url` に書いていた設定は失敗する
  （local の検査は `target.repo.path` を使う）。
- テスト: `tests/unit/clone-isolation.test.ts` — 組み立てた argv/env の検査、実 git の `config --get-urlmatch` で
  header が target の host にだけ付くこと（`.lfsconfig`・submodule の host・port 違い・look-alike には付かない）、
  global に git-lfs の filter を入れた runner で悪意のある fixture を実際に clone して filter が動かず submodule も
  取らないこと（旧来の clone では filter が動くことを対照として確かめる）、`resolveRepoTarget` が記録用の
  `git` shim をこの形で起動すること。network は使わない。

## Amendment 2（2026-11-30）: 検査の対象の git dir を `safe.directory` として渡す

- 背景: gitleaks 8.24.3 は `detect --source <git dir>` で中の `git log` を呼ぶ（go-git ではない）。scanner の HOME は
  scratch なので、運用者の `safe.directory` は効かない。そのため、検査の対象を持つ uid と scanner の uid が違うと、
  git が `detected dubious ownership` で断る。すると gitleaks は「exit 1 で report が空」になり、FAILED になる。
  - 公開の標準の使い方（Linux の docker compose で checkout を bind mount し、container は uid 10001 で動く）では、
    これが毎回起きる。公開の repo の CI（GitHub-hosted の Linux）の admin-browser で、管理画面から始めた検査が
    gitleaks の FAILED で失敗したことで見つかった。
  - macOS の Docker Desktop は bind mount の持ち主を container の user に見せるので、起きない。
  - semgrep も、対象が git の repo なら `git ls-files` を使う。
- 決定: executor の 1 か所（`src/core/exec.ts`・path の検査をする scanner の全部）で、scanner ごとの scratch の HOME に
  `.gitconfig` を書き、`[safe] directory` に次だけを並べる（`writeSafeDirectories`・`src/core/scanner-env.ts`）。
  - 検査の対象の作業木
  - その git dir（`resolveGitDir`）
  - worktree の gitfile なら、その `commondir`
  - それぞれの realpath
- 渡し方: `GIT_CONFIG_*` の環境変数は使わない。子の環境の allowlist（part 1）は変えない。
  `safe.directory` は git が global の設定から読むので、scratch の HOME の `.gitconfig` で効く。
  `*` を含む path は書かない（git は `*` を全部、末尾の `/*` をその下の全部と読む）。改行を含む path も書かない。
- 信じてよい理由: `safe.directory` が防ぐのは、別の user が書いた `.git/config`（`core.fsmonitor` など）で
  git が命令を動かすことである。検査の対象の `.git/config` を書けるのは次の 2 者だけで、push した人は書けない
  （`.git/config` は push・fetch・clone で運ばれない）。
  - 運用者（`target.repo.path` を設定した checkout）
  - secpatrol 自身（`target.repo.url` を clone したもの・Amendment 1）
- 前提: 検査の対象は repo の根（`.git` のある dir）である。monorepo の下の dir を `target.repo.path` にすると、
  git が持ち主を確かめる親の作業木は `safe.directory` に入らない。gitleaks は preflight で FAILED になり、
  semgrep の `git ls-files` は断られる。
- 保証すること: 検査の対象の持ち主の uid が scanner と違っても、git を使う scanner は断られずに対象を読む。
  上の dir 以外は `safe.directory` に入らない。子の環境は part 1 の allowlist のまま。
- 保証しないこと: 運用者が検査の対象に設定した dir の `.git/config` は、運用者のものとして信じる。
  そこへ別の user が書ける checkout を対象にした時の害は、範囲の外とする。
- 受け入れる限界: 上の「保証しないこと」の `safe.directory` の行（運用者の設定は効かず、FAILED になる）は、
  この Amendment で検査の対象については当てはまらなくなる。
- テスト: `tests/unit/scanner-isolation.test.ts`
  - shim で、path の検査をする全 scanner の HOME の `.gitconfig` に、対象の作業木と git dir だけが並ぶことを確かめる。
  - 実 git（`GIT_TEST_ASSUME_DIFFERENT_OWNER=1` で持ち主の違いを作る）を gitleaks の shim の中で走らせ、
    `rev-parse` と `log` が通ることを確かめる。
  - 対照として、`.gitconfig` が無い HOME では同じ命令が `dubious ownership` で断られることも確かめる。
  - 作業木での `git ls-files`（semgrep の形）と、linked worktree の対象（gitfile と commondir）も実 git で通す。
  - `*` を含む path が書かれないことを確かめる。
  - 公開の repo の CI の admin-browser（Linux の docker compose）で、管理画面から始めた検査が成功することを確かめる。

## Amendment 3（2026-12-09）: osv-scanner と install_guard

- 背景: 検査 `osv_scanner`（osv-scanner 2.7.1）と `install_guard` を足した（ADR-0001 Amendment 1）。osv-scanner は既定で
  対象 repo の `.gitignore` に従い（lockfile を隠すと読まない）、対象 repo の `osv-scanner.toml` の `PackageOverrides` で
  package を検査から外せる。どちらも「repo に push できる人」が検査の結果を消せる経路になる。
- 決定 1 の追加の env: osv-scanner には `OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY` だけを足す（`osvEnv`・`src/core/osv-run.ts`）。
  値は運用者の同名の変数、無ければ `$XDG_CACHE_HOME/osv-scanner`、無ければ `$HOME/.cache/osv-scanner`（trivy の cache と同じ順。
  HOME を scratch にしても DB を毎回落とし直さないため）。秘密ではない。それ以外の親の変数は渡さない。
  管理画面が起動する子の env にも同じ変数を足す（`docs/specs/admin-ui-min.md` の G-11 は 5 つの変数）。
- 決定 2 の表に足す行:

  | scanner | 対象 repo の設定 | 塞ぎ方 |
  |---|---|---|
  | osv-scanner 2.7.1 | `osv-scanner.toml`（`PackageOverrides` で package を外せる。対象の dir ごとに探す）・`.gitignore`（lockfile を隠せる） | `--config` に scratch dir の空の toml を渡す（どの dir の `osv-scanner.toml` も読まない）・`--no-ignore`。argv は `scan source -r --offline --download-offline-databases --no-resolve --no-ignore --config <空> --format json --output-file <report> .`（cwd = 対象）。`--offline` と `--no-resolve` で依存の一覧を外へ送らない |

- `install_guard` は外部 tool の子プロセスを起動しない in-process の検査（`src/core/install-guard.ts`）。
  読むのは対象の `.github/workflows/*.yml|yaml` と composite action の `action.yml|yaml` だけで、対象 repo の設定ファイル
  （tool の設定・ignore の file）は読まない。ファイルは lstat で通常のファイルだけを読み、symlink・device は辿らない。
  env の allowlist（決定 1）は子プロセスの話なので、`install_guard` には当てはまらない（何も起動しない）。
- 保証すること: 対象 repo の `osv-scanner.toml`・`.gitignore` は osv_scanner の結果を変えない。
- 保証しないこと: osv-scanner の DB の cache は運用者の dir（trivy の cache と同じ扱い・上の「受け入れる限界」）。
  symlink の lockfile は osv-scanner が読まない（note に出す）。
- テスト: `tests/unit/scanner-isolation.test.ts`（shim の osv-scanner の argv に `--no-ignore` と scratch の `--config` があり、
  root と下の dir に置いた `osv-scanner.toml` が効かない。env の網羅は `SCANNER_CMDS` の全件の確認に入る）。

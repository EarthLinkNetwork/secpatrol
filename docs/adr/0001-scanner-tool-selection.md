# ADR-0001: スキャナツールの選定

- Status: Accepted
- Date: 2026-11-02
- 参照: README の検査器の一覧

## 決定

カテゴリごとに以下の OSS ツールを採用する。すべて無償利用可能な範囲で使う（既定費用 $0）。

| カテゴリ | ツール | 理由・備考 |
|---|---|---|
| SAST | Semgrep CE | 複数 ruleset を既定で併用（`p/security-audit` 等 + 言語別）。CE は cross-file 解析が無いため「0 件 = 安全」とレポートに書かない。レポートに CE の限界注記を必ず出す |
| Secrets | Gitleaks | git 全履歴を対象（`gitleaks git`）。現 HEAD に無い過去の漏洩も検出する |
| SCA | Trivy fs + npm audit | 同じ対象でも検出集合が食い違うことがある。どちらかに寄せず両方残してクロスチェック |
| SCA（悪性パッケージ） | osv-scanner（`osv_scanner`・Amendment 1） | lockfile の依存を OSV の `MAL-` の記録（既知の悪性パッケージ）と照合する。GHSA・CVE は上の行に任せる |
| CI 設定 | zizmor | GitHub Actions workflow の監査。表示件数が多く出やすく、本物の問題はその一部になりがちなため優先度付けで吸収 |
| CI 設定（install の守り） | 自前実装 `install_guard`（Amendment 1） | GitHub Actions の `run:` で依存を install するのに safe-chain の守りが無い job を、直し方つきで指摘する。外部 tool を起動しない in-process の検査 |
| IaC | Checkov + Trivy config | IaC が無いプロジェクトは Terraformer で書き起こして検査可能（書き起こし起因の誤報が多くなりやすいため注記を付ける） |
| Cloud | Prowler OSS | 権限は SecurityAudit + ViewOnlyAccess のみ（ReadOnlyAccess は S3 中身が読めるため不可）。AWS role 未設定の間は理由「role 未設定」で skip。AWS Config / Security Hub / Inspector は有効化しない |
| DAST | ZAP (baseline/API) + Nuclei | allowlist をコードで強制（ADR-0003）。既定の許可先は repo 内 localhost テストアプリのみ |
| AI 検査 | Strix（既定候補）+ HexStrike（opt-in） | Strix は Apache-2.0、内部で LiteLLM を使う。provider 設定は公式ドキュメントで検証してから書く。HexStrike は再検証ステージを通過した場合のみ有効化可。既定 OFF（$0）。有料 API では実行しない |
| 集約 | 自前実装（secscan） | SARIF/JSON へ正規化、dedup、優先度付け、diff |

## 却下した選択肢

- **DefectDojo を集約基盤にする**: 要件どおり任意 profile として実装のみ。常時運用はサーバ維持コストと運用負荷が既定 $0 方針に合わない。
- **Snyk / 商用 SaaS**: 無償枠の規約変動リスクと、ソース送信（外部送信）が secpatrol の秘密管理方針（ソースを外に出さない）に合わない。
- **npm audit を捨てて Trivy に一本化**: 検出集合が一致しないことがあるため両方保持。

## Amendment 1（2026-12-09）: 悪性パッケージと CI の install の守り

- 背景: 既存の SCA（Trivy fs・npm audit）は既知の脆弱性（GHSA・CVE）を見る。lockfile に入った悪性パッケージ（OSV の `MAL-`）と、
  CI の install が悪性パッケージを止める守り（safe-chain）を通っているかは見ていなかった。
- 決定: 上の表の 2 行を足す。どちらも既定 ON（scanner の key が無い profile では、repo を読む検査が 1 つでも ON の時だけ ON）。
  - `osv_scanner`: osv-scanner 2.7.1（ADR-0002 Amendment 3 で版と sha256 を固定）を `--offline --download-offline-databases` で走らせ、
    依存の一覧を外へ送らない（取るのは ecosystem 単位の公開 DB）。指摘にするのは `MAL-` の id だけ。対象 repo の設定は読まない（ADR-0010 Amendment 3）。
    binary が無く key も書いていない時は skipped（note つき）。`enabled: true` と書いて binary が無ければ failed。
  - `install_guard`: 対象の `.github/workflows/*.yml|yaml` と、そこから `uses: ./<dir>` で呼ぶ composite action（と `.github/actions/**`・root の `action.yml`）の `run:` を字句で読み、
    npm・pnpm・yarn・bun・pip・uv・poetry・pipx・pdm の install が `safe-chain <pm> ...` で包まれているか、同じ job の前の step の `safe-chain setup-ci` に守られているかを見る。
    1 job に 1 件の指摘（severity medium・ruleId `install-without-safe-chain`）。binary は要らない。
- 保証しないこと: `install_guard` は GitHub Actions の `run:` の字句だけを見る（別の script の中・変数で組み立てた命令・`uses:` の action の中の install・外の repo の composite は見ない）。
  `osv_scanner` は lockfile にある依存だけを見て、`MAL-` の DB に載る前の悪性パッケージは見つけない（それを止めるのが safe-chain）。
  詳しくは README の節「install のときの供給網の攻撃」。
- 移行: 既存の利用者の最初の run では、2 つの検査の指摘が new として出る（黙って baseline に入れない）。

## 保証すること / しないこと

- 保証する: 上記ツールを固定版（ADR-0002）で実行し、生出力を保存した上で正規化・集約すること。
- 保証しない: 検出 0 件が安全を意味すること（特に Semgrep CE の cross-file 制限、DAST の到達範囲）。この限界はレポート本文に常時表示する。

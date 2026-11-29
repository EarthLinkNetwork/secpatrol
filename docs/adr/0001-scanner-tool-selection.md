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
| CI 設定 | zizmor | GitHub Actions workflow の監査。表示件数が多く出やすく、本物の問題はその一部になりがちなため優先度付けで吸収 |
| IaC | Checkov + Trivy config | IaC が無いプロジェクトは Terraformer で書き起こして検査可能（書き起こし起因の誤報が多くなりやすいため注記を付ける） |
| Cloud | Prowler OSS | 権限は SecurityAudit + ViewOnlyAccess のみ（ReadOnlyAccess は S3 中身が読めるため不可）。AWS role 未設定の間は理由「role 未設定」で skip。AWS Config / Security Hub / Inspector は有効化しない |
| DAST | ZAP (baseline/API) + Nuclei | allowlist をコードで強制（ADR-0003）。既定の許可先は repo 内 localhost テストアプリのみ |
| AI 検査 | Strix（既定候補）+ HexStrike（opt-in） | Strix は Apache-2.0、内部で LiteLLM を使う。provider 設定は公式ドキュメントで検証してから書く。HexStrike は再検証ステージを通過した場合のみ有効化可。既定 OFF（$0）。有料 API では実行しない |
| 集約 | 自前実装（secscan） | SARIF/JSON へ正規化、dedup、優先度付け、diff |

## 却下した選択肢

- **DefectDojo を集約基盤にする**: 要件どおり任意 profile として実装のみ。常時運用はサーバ維持コストと運用負荷が既定 $0 方針に合わない。
- **Snyk / 商用 SaaS**: 無償枠の規約変動リスクと、ソース送信（外部送信）が secpatrol の秘密管理方針（ソースを外に出さない）に合わない。
- **npm audit を捨てて Trivy に一本化**: 検出集合が一致しないことがあるため両方保持。

## 保証すること / しないこと

- 保証する: 上記ツールを固定版（ADR-0002）で実行し、生出力を保存した上で正規化・集約すること。
- 保証しない: 検出 0 件が安全を意味すること（特に Semgrep CE の cross-file 制限、DAST の到達範囲）。この限界はレポート本文に常時表示する。

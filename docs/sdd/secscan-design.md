# SDD: secscan 設計書

- Date: 2026-11-02
- 対応 ADR: 0001〜0006
- 技術スタック: Node.js 22 / TypeScript / zod（設定スキーマ）/ vitest（テスト）/ yaml

## 1. 全体像

```
secscan.yaml ──validate──▶ Config (zod)
                             │
secscan run [--profile p] ───┤
  ├─ scanner adapters（semgrep / gitleaks / trivy-fs / npm-audit /
  │   zizmor / checkov / trivy-config / prowler / zap / nuclei / strix / hexstrike /
  │   osv-scanner / install-guard）
  │     install-guard は外部 tool を起動しない in-process の検査（2026-12-09 追加）
  │     各 adapter: 実行 → 生出力保存 → Finding[] へ正規化
  ├─ aggregate: dedup（fingerprint, ADR-0004）→ priority 付け
  ├─ diff: state/<profile>/latest.json と照合 → 新規/解消/継続/誤報印
  ├─ report: Markdown / HTML / SARIF 出力
  ├─ notify: GitHub issue（既定）/ Slack / email（既定 OFF）
  └─ state 更新
```

## 2. ディレクトリ構成

```
src/
  cli.ts                  # commander ベースの CLI エントリ
  config/schema.ts        # zod スキーマ + loadConfig/validate
  core/allowlist.ts       # ADR-0003 の単一チョークポイント（AllowedUrl brand 型）
  core/finding.ts         # Finding 型・fingerprint
  core/dedup.ts
  core/priority.ts
  core/diff.ts            # 状態照合 + ignore(expiry) 適用
  core/state.ts           # state の読み書き（spend 台帳含む）
  core/ignore.ts          # .secscan-ignore.yaml
  core/redact.ts          # ADR-0006 秘密値 redaction（マスク対象スキャナの一覧もここ）
  adapters/<tool>.ts      # ツールごと: run() + parse() を分離（parse は純関数で fixture test 可能）
                          # terraformer は前処理 adapter（IaC 書き起こし → checkov/trivy-config が検査、既定 OFF）
  report/{markdown,html,sarif}.ts
  notify/{github,slack,email,defectdojo}.ts   # defectdojo は任意 profile 用 exporter（import API へ SARIF 送信、既定 OFF）
  ai/providers.ts         # ADR-0005 provider マッピング
  ai/reverify.ts          # AI 由来 finding の再検証ステージ（ADR-0005 §5b）
tests/
  unit/                   # parse/dedup/priority/diff/allowlist/ignore/providers
  fixtures/<tool>/        # ツールの実出力の形（形は本物のバイナリの出力に合わせ、account ID・path・名前などの識別子は架空）
  e2e/
e2e-targets/
  vuln-repo/              # 意図的脆弱コードの小型リポジトリ（SAST/secrets/SCA/IaC 用）
  vuln-app/               # localhost 起動の脆弱テストアプリ（DAST 用）
docker/
  Dockerfile  checksums.txt  compose.yaml  crontab
.github/workflows/        # SHA ピン留め + missed-run 検出
```

## 3. 設定スキーマ（secscan.yaml）

```yaml
version: 1
profiles:
  default:
    target:
      repo:
        path: .                    # ローカルパス（read-only 前提）。url 指定と排他
        url: null                  # remote repo URL（clone して検査する場合）
        branch: null
        token_env: null            # private repo 用 token の環境変数名
      aws:                         # AWS 検査の枠。資格が解決できなければ prowler は自動 skip（理由: "role 未設定"）
        role_arn_env: SECPATROL_AWS_ROLE_ARN
        external_id_env: SECPATROL_AWS_EXTERNAL_ID
        regions: []                # prowler が検査する region の明示リスト（空 = runner が検査を拒否。partial-scan 計上は service×region 単位）
        expected_role_name: null   # scan 資格が属すべき IAM role 名（sts caller identity 照合）。prowler 実行時に未設定なら fail-closed
        # 注: 旧 `region_env`（単一 region 環境変数名）は廃止。古い版の config との互換のためパース時に無視される。
      urls: []                     # DAST 対象。allowlist 通過必須
    scanners:
      semgrep:   { enabled: true, rulesets: [p/security-audit, p/default] }
      gitleaks:  { enabled: true }               # 常に全履歴
      trivy_fs:  { enabled: true }
      npm_audit: { enabled: true }
      zizmor:    { enabled: true }
      checkov:   { enabled: true }
      trivy_config: { enabled: true }
      osv_scanner: { enabled: true }             # lockfile の既知の悪性パッケージ（MAL-）。key 無しでも repo を読む検査が 1 つでも ON なら ON
      install_guard: { enabled: true }           # safe-chain を通らない CI の install（in-process）。既定の条件は osv_scanner と同じ
      terraformer: { enabled: false }            # IaC 無し project 用の書き起こし前処理
      prowler:   { enabled: true }               # aws 資格未解決なら自動 skip（skip 理由はコードが生成、手書きさせない）
      zap:       { enabled: false }
      nuclei:    { enabled: false }              # adapter が常に interactsh 無効で起動（ADR-0003 §7）
      strix:     { enabled: false }
      hexstrike: { enabled: false }              # opt-in。findings は ai/reverify 通過まで確定欄に出ない
    allowlist:
      hosts: []                    # 例: ["localhost:3000"]
      allow_non_local: false       # true + reason + expires が無い限り localhost 系のみ
      reason: null
      expires: null                # 非 local 許可の期限（必須・過ぎたら無効）
      # 注: reason/expires は allowlist 全体で単一 = 非 local 許可は同時 1 系統のみ（意図した制限）。
      # 複数系統の非 local を期限個別に許可したくなったら、エントリ単位 {host, reason, expires} 配列へ
      # スキーマ拡張する（後続 ADR 要）。
    ai: { ... }                    # ADR-0005
    report:
      formats: [markdown, sarif]
      out_dir: ./secscan-out
    notify:
      github_issue: { enabled: true, repo: null, token_env: SECPATROL_ISSUE_TOKEN }
        # 既定 ON（GitHub issue が既定の通知先）。repo 未指定/token 未解決なら警告付き skip
      slack: { enabled: false, webhook_env: null }
      email: { enabled: false }
      defectdojo: { enabled: false, url: null, token_env: null }   # 任意 profile。既定不使用
    state_dir: null                # 未指定なら SECSCAN_STATE_DIR → ./.secscan-state（ADR-0004 Amendment 1）
```

- zod で strict パース（未知キーはエラー）。
- 秘密値フィールドは存在しない。`*_env` は環境変数名のみ。
- `validate` コマンドはスキーマ検証に加えて意味検証を行う（`src/cli.ts` の `validateSemantics`）:
  1. DAST 系スキャナ有効時に `target.urls` が空ならエラー
  2. 全対象 URL を `assertAllowedTarget`（ADR-0003 の単一チョークポイント）に通す
  3. allowlist の非 local 許可は `expires` の期限切れを検査
  4. `--ignore-file` 指定時は ignore ファイルの構文・必須フィールドを検査。各エントリは
     `fingerprint:`（ピンポイント）または `match: {ruleId, path}`（ワイド・ADR-0004 §3 (ii)）または
     `match: {ruleId, pathGlob}`（種類ごと・`*` だけの型・ADR-0004 Amendment 5）の
     いずれか一方＋ `reason` + `expires` を必須とする（両方指定・どちらも無しは拒否）。`pathGlob` の規則は
     `expires: null` 不可・180 日以内

## 4. CLI

| コマンド | 動作 | exit code |
|---|---|---|
| `secscan run [--profile p] [--config f] [--out d] [--exit-zero-on-findings]` | スキャン実行 → 正規化 → diff → レポート → 通知 → state 更新 | 0=成功(新規なし), 1=新規 finding あり, 2=実行エラー（設定/allowlist 違反に加え、**有効なスキャナの実行失敗を含む** — レポート・state は書き込んだうえで 2 を返す）。`--exit-zero-on-findings` は 1→0 に変える（scheduler/cron 用。crontab の既定はこれを付ける）。実行されなかったスキャナ（skip/failed）の前回 findings は carry-forward され「解消」扱いにならない（ADR-0004 Amendment 1） |
| `secscan report [--format md\|html\|sarif]` | 最新 state からレポート再生成 | 0/2 |
| `secscan diff` | 直近 2 run の差分表示 | 0=差分なし, 1=新規あり, 2=エラー |
| `secscan validate [--config f]` | 設定・allowlist・ignore の検証のみ（スキャン実行なし） | 0/2 |

## 5. 正規化 Finding モデル

```ts
interface Finding {
  fingerprint: string;        // ADR-0004
  scanner: string;            // "semgrep" | "gitleaks" | ...
  ruleId: string;
  title: string;
  severity: "critical"|"high"|"medium"|"low"|"info";
  priority: number;           // §6
  location: { path?: string; line?: number; url?: string };
  package?: { name: string; version: string; vulnId: string };  // SCA
  kev: boolean;               // CISA KEV 掲載
  epss?: number;              // 0..1
  externallyReachable?: boolean;
  message: string;
  raw: unknown;               // 元出力の該当部分
  diffState?: "new"|"resolved"|"continuing"|"ignored";
  notes?: string[];           // 例: Semgrep CE 限界注記、Terraformer 書き起こし注記
}
```

- severity 正規化表はスキャナ別に adapter 内で定義（例: npm audit `moderate`→`medium`、ZAP risk code 等）。
- `npm_audit` は対象の lockfile で実行コマンドを選ぶ（`pnpm-lock.yaml`→`pnpm audit --json`、`yarn.lock`→`yarn audit --json`、それ以外→`npm audit --json`）。adapter は npm v7 / pnpm・npm v6 advisories / yarn ndjson の 3 形式を GHSA ベースの同一 stableId（`pkg@GHSA-…`）へ正規化し、package manager を跨いでも fingerprint が一致する（ADR-0004 規則 b）。`npm_audit` と `trivy_fs` の両方が走った run では、audit 件数と Trivy の Node lockfile 検出件数をレポート Notes で突き合わせ、audit=0 かつ Trivy>0 を偽陰性の疑いとして警告する（`core/crosscheck.ts`）。
- `osv_scanner` と `install_guard`（2026-12-09）の役割は ADR-0001 Amendment 1、osv-scanner の隔離（argv・env）は ADR-0010 Amendment 3、案内は README の節「install のときの供給網の攻撃」に従う。`osv_scanner` が指摘にするのは `MAL-` の id だけ（GHSA・CVE は trivy_fs・npm_audit に任せる）。
- KEV は CISA KEV カタログ JSON（実行時取得 or 同梱スナップショット、オフライン時はスナップショット）。EPSS は FIRST API（オフライン時は省略し `epss: undefined`）。KEV/EPSS は純データとして実行時更新可（ADR-0002 §5）。
- `externallyReachable` の初期版の判定規則: DAST/URL 由来の finding（zap / nuclei / strix / hexstrike）のみ `true`、それ以外は `undefined`（加点なし）。将来の到達性解析はスコープ外。
- 正規化の最終段で `core/redact.ts`（ADR-0006）を全 Finding に適用。秘密値はマスク形式 `先頭4文字…sha256先頭8hex` に置換。

## 6. 優先度

`priority = base(severity) + kev(+3) + epss(≥0.5: +2, ≥0.1: +1) + externallyReachable(+2)`、base: critical=8/high=6/medium=4/low=2/info=0。降順で P1(≥10)/P2(≥7)/P3(≥4)/P4(それ未満) にバンド分け。レポートはバンド順。

## 7. レポート

- **Markdown**: サマリ表（スキャナ別件数・diff 状態別件数）→ P1 から詳細。常設注記: Semgrep CE cross-file 制限、「0 件は安全の証明ではない」、skip されたスキャナと理由（例: prowler "role 未設定"）。
- **HTML**: Markdown と同内容を単一ファイル（外部 CSS/JS 読み込みなし）。
- **SARIF 2.1.0**: 集約結果。`partialFingerprints` に secscan fingerprint を入れる。
- 生出力は `out_dir/raw/<scanner>.<ext>` に全保存（監査可能性）。ただし秘密値を含み得るスキャナは保存前にマスク（ADR-0006 §2。gitleaks は必須対象、マスク対象スキャナの一覧は `src/core/redact.ts` が正）。
- AI 由来 finding は再検証（ai/reverify）通過分のみ確定欄、未通過は「未確認（AI 検出・再検証待ち）」欄に隔離。
- 言語方針: README・レポートテンプレート・CLI ヘルプは英語を先、日本語を併記。license は Apache-2.0（LICENSE ファイルを repo root に置く）。

## 8. 通知

- 既定: GitHub issue（既定 ON。repo/token 未解決なら警告付き skip）。新規 P1/P2 があれば issue 作成 or 既存 issue にコメント。token は `token_env` の環境変数から。issue 本文は fingerprint・ruleId・パス・行番号のみ（ADR-0006 §3 — マッチ行テキストは載せない）。
- Slack / email は既定 OFF。実装はするが example では無効。
- DefectDojo: 任意 profile の exporter（import-scan API へ SARIF 送信）。既定不使用。

## 9. Docker / compose / スケジューラ

- イメージ: `FROM node:22-bookworm-slim@sha256:...`（digest 固定）。ツールは ADR-0002 の checksum 検証付きで導入。`USER secscan`（非 root, uid 10001）。
- compose: `secscan` サービス（対象を `:ro` でマウント、state volume は rw）、`scheduler` サービス（supercronic、crontab で `secscan run --exit-zero-on-findings` を定期実行）、任意 profile: `zap`（公式 stable digest・アドオン更新無効）、`vuln-app`（E2E 用）、`defectdojo`（実装のみ・既定不使用）。DAST/AI 系サービスは egress 制限付き専用 network（`internal: true`）に置く（ADR-0003 §7）。
- GitHub Actions: すべて commit SHA ピン留め。missed-run 検出は**外部（スケジューラ側からの経過時間監視）を主**、Actions 内 job（前回成功 run の経過時間確認・閾値超過で failure）を従とする — schedule 基盤自体が止まると Actions 内検出も共倒れするため。

## 10. E2E

- `e2e-targets/vuln-repo`: 意図的な SQLi/XSS コード、ダミー秘密（gitleaks 検出用・実在キーではない形式準拠文字列）、脆弱な依存（lockfile 固定）、不備のある Terraform/Dockerfile、不備のある workflow（zizmor 用）。
- `e2e-targets/vuln-app`: Express 製 localhost アプリ（reflected XSS、security header 欠如等）。DAST E2E はこれのみ対象。
- E2E テスト: (1) vuln-repo に対して run → 期待カテゴリの finding が最低 1 件ずつ (2) 2 回目 run で全件「継続」 (3) ignore 追加 → 「誤報印」、expiry 過去日付 → diff 復帰 (4) allowlist 外 URL 設定で DAST が未実行記録になること + nuclei 起動引数に interactsh 無効が常在すること (5) fixture のダミー秘密が全出力物（md/html/sarif/raw/state）に平文で現れないこと（ADR-0006）。

## 11. Known limitations（既知の限界）

- **Docker のイメージと compose**: unit / E2E の試験はイメージの build と compose の実行をしない。Dockerfile は静的な確認と checksum の実在の確認まで。
- **ZAP**: E2E（`tests/e2e/dast.e2e.test.ts`）は、ビルド済みの `dist/cli.js` が ZAP の executor → `src/dast/zap-runner.ts` を HTTP で駆動し、ZAP の REST の契約を話す stand-in の daemon 経由で、生きたローカルの vuln-app に実際に到達して reflected-XSS を検出することを確かめる（到達できなければ alert は出ない）。実 ZAP による脆弱性の解析そのものは試験に含まない。`tests/fixtures/zap/zap-baseline.json` は ZAP の report 形式に合わせて手で書いたもの。
- **Prowler**: parse は実出力の形の fixture（`tests/fixtures/prowler/`・account ID や resource の名前などの識別子は架空）で試験する。実の AWS への検査は試験に含まない（role と資格が要る。`docs/aws-audit-role.md`）。
- **Strix / HexStrike**: 試験では実行しない（有料 API が要り、重い）。provider のマッピングと再検証の段（ADR-0005 決定 4・5b）を unit test で固定する。
- **AI の検出の品質**: LLM（自前の OpenAI 互換の推論サーバーを含む）の検出の品質は保証しない（ADR-0005）。モデルの比較は、同じ入力を固定し、既知の正解との照合表で各自が行う。

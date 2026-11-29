# ADR-0006: 検出した秘密値の redaction（レポート・通知・生出力）

- Status: Accepted
- Date: 2026-11-02
- 背景: Gitleaks の出力は検出した秘密文字列そのものを含む。secpatrol repo は public であり、通知先の GitHub issue も公開されうる。機微な repo を検査した結果の秘密がレポート・issue・raw 保存物へ流出する経路を設計で塞ぐ。

## 決定

1. **正規化時に必ず redact する**: Gitleaks（および秘密値を含み得る全スキャナ出力）の正規化では、秘密値を `先頭 4 文字 + "…" + sha256 先頭 8 hex`（例: `AKIA…3f9a2c1d`）へ置換する。Finding の `message` / `title` / `raw` のどこにも平文の秘密値を残さない。
2. **raw 保存のマスク**: `out_dir/raw/gitleaks.json` は保存前に `Secret` / `Match` / `Line` フィールドを同形式でマスクする。他スキャナの raw は原文保存（秘密値を含まないため）だが、マスク対象スキャナのリストは 1 箇所（`src/core/redact.ts`）で管理する。
3. **通知は最小情報**: GitHub issue / Slack 本文には fingerprint・ruleId・ファイルパス・行番号のみを載せ、秘密値（マスク済みであっても）の断片やマッチ行テキストは載せない。
4. **照合可能性の担保**: マスクに含める sha256 は秘密値全体のハッシュであり、ローカルで原文（git 履歴）に当たれる運用者だけが同定できる。レポート閲覧者には復元不能。
5. **テスト**: 「fixture 中の既知ダミー秘密が、Markdown/HTML/SARIF/issue 本文/raw 保存物のいずれにも平文で現れない」ことを unit + E2E で検査する。
6. **運用**: 通知先の repo を public にする運用者は、その前に既存の issue に秘密の断片が無いかを見直す。

## 保証すること / しないこと

- 保証する: secscan が生成する全出力物（レポート 3 形式・通知・raw 保存・state）に秘密値の平文が含まれないこと。
- 保証しない: スキャナ自体の stdout/stderr をユーザーが直接リダイレクトして保存した場合（secscan 経由の保存物のみが対象）。

## Amendment 1 (2026-11-02, 実装時の追補 — checkov は allowlist 方式)

checkov の出力は失敗リソースの生ソース/設定値を複数箇所
（`code_block`、`check_result.evaluated_conf`、`fixed_definition` 等）に含み、
そこに平文の秘密が乗る。初回修正（`code_block` のみ除外 = denylist）は不十分で、
新設の回帰テストが `evaluated_conf` 経由のリークを検出した。

決定の追補: **秘密を含み得る構造化出力の raw 保存は、既知安全フィールドの
allowlist 方式に限定する**（出力オブジェクトの spread 禁止）。checkov では
`check_id / check_name / severity / file_path / file_line_range / resource` のみを保存する
（`src/adapters/checkov.ts`）。denylist は上流の出力形状変化に追随できないため採らない。
ガード: `tests/unit/secrets-regression.test.ts` が実 fixture を実パイプラインに通し、
report.json / md / html / sarif / state の全成果物に植え込み秘密が無いことを検査する。

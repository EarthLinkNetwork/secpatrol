# ADR-0005: AI 検査の provider 切替

- Status: Accepted
- Date: 2026-11-02

## 決定

1. **既定 OFF（$0）**。`ai.enabled: false` が既定。有効化は設定で明示し、かつ対象 URL は ADR-0003 の allowlist を通る。
2. **設定スキーマ**（`secscan.yaml` の `ai` セクション）:

   ```yaml
   ai:
     enabled: false
     provider: deepseek   # deepseek | openai | anthropic | gemini | openai-compatible
     model: deepseek-chat
     base_url: null        # openai-compatible では必須（例: 自前の OpenAI 互換の推論サーバーの http://inference-host:.../v1）
     api_key_env: DEEPSEEK_API_KEY   # キー本体は書かない。環境変数名のみ
     budget:
       per_run_usd: 0.5
       per_month_usd: 5.0
     limits:
       max_steps: 300
       max_minutes: 60
   ```

   （既定値は per_run 0.5 USD・per_month 5 USD・300 手・60 分）

3. **秘密は config に書かない**。`api_key_env` は環境変数「名」であり、値の解決は実行時のみ。外部の秘密の管理ツールを使う運用では、そのツールが環境変数を注入して `secscan run` を起動する（例: `<秘密の管理ツール> run -- secscan run`）。それ以外は環境変数 / `.env`。設定ファイルに `api_key:` のような値フィールドは **スキーマ自体に存在させない**。
4. **provider → Strix(LiteLLM) へのマッピング**は 1 モジュール（`src/ai/providers.ts`）に集約し、provider ごとに unit test を置く。LiteLLM のモデル文字列・環境変数名は実装時に Strix / LiteLLM 公式ドキュメントで検証してから確定する。
5. **ローカル LLM（openai-compatible）はコスト上限が効かない**ため、`limits.max_steps` / `max_minutes` を停止条件として必ず適用する。budget はトークン単価が取れる provider のみ強制。**月次上限の強制**: run ごとの推計コストを state の `spend/<YYYY-MM>.json`（ADR-0004）に累積し、`per_month_usd` 超過時は AI 検査を fail-closed で skip（理由をレポートに記録）。
5b. **AI 由来 finding の再検証ステージ**: Strix / HexStrike を含むすべての AI provider の findings は `src/ai/reverify.ts` の再検証段を通過するまでレポートの確定欄に出さない（未通過分は「未確認（AI 検出・再検証待ち）」欄に隔離）。HexStrike は設定フラグによる自己申告（`reverified: true` と書けば通る形）を**採用しない**: opt-in（enabled）+ 再検証段の通過がパイプライン上の条件であり、設定だけでは確定欄に出せない。
6. **ローカル推論の profile**: `ai-local` profile で `provider: openai-compatible` + 自前の OpenAI 互換の推論サーバー（例: Ollama）の endpoint。
7. **有料 API は既定で呼ばない**: AI 検査は既定 OFF で、利用者が有効にしない限り有料 API への呼び出しは起きない。

## 保証すること / しないこと

- 保証する: enabled=false で AI 系アダプタが一切呼ばれないこと。api キーが設定ファイル・レポート・ログに出ないこと。provider ごとのマッピングが unit test で固定されること。
- 保証しない: LLM の検出品質（比較は既知の正解 3 件に対して実測する）。

# ADR-0003: DAST allowlist のコードレベル強制

- Status: Accepted
- Date: 2026-11-02

## 問題

DAST（ZAP / Nuclei）と AI 検査（Strix / HexStrike）は対象 URL へ実際に攻撃的リクエストを送る。設定ミスで第三者のホストに向くと加害行為になる。「設定で注意する」では不十分で、**設定が間違っていても送信されない**仕組みが要る。

## 決定

1. **単一のチョークポイント**: 対象 URL の検証関数 `assertAllowedTarget(url, allowlist)` を 1 箇所（`src/core/allowlist.ts`）に置き、DAST / AI 系アダプタはすべてこの関数を通過した URL しか受け取れない型にする（検証済み URL を brand 型 `AllowedUrl` で表し、アダプタの引数型を `AllowedUrl` にする）。
2. **既定 deny**: allowlist が空・未定義なら DAST / AI 検査は対象なしとして skip（エラーではなく「対象なし」レポート）。
3. **許可条件**: URL のホストが allowlist のエントリと完全一致（ホスト名 + ポート）。ワイルドカード・CIDR・サブドメイン一致は実装しない（広がる事故を防ぐ）。スキームは http/https のみ。
4. **組み込み上限**: allowlist に書けるのは `localhost` / `127.0.0.1` / `::1` と、明示的な opt-in フラグ `allow_non_local: true` + `reason`（理由文字列）+ `expires`（期限日、必須）を伴う場合のみ非 local ホスト。期限切れの非 local エントリは無効（validate がエラーにする）。本リポジトリの既定設定・example・E2E は localhost テストアプリのみで、非 local エントリを一切含まない（E2E でこれを検査する）。
5. **二重検証**: `secscan validate`（設定検証）と `secscan run`（実行直前）の両方で同じ関数を通す。validate が通っても run 側の検証は省略しない。
6. **違反時の挙動**: 検証失敗は該当スキャナの実行自体を中止し、レポートに「allowlist 違反で未実行」を記録する。部分的に送ってから止めることはしない（送信前に全対象を検証）。
7. **スキャナ内部が組み立てる送信の封じ込め**（対象 URL 検証だけでは足りない経路への対処）:
   - **Nuclei**: adapter が常に interactsh 無効フラグ（`-ni` / `-no-interactsh`）を付けて起動する。利用者設定でこのフラグを外す手段は提供しない。OOB（out-of-band）検出はスコープ外と明記する。
   - **ZAP**: context の include/exclude を allowlist から機械生成し、allowlist 外ホストは spider/scan 対象から除外する。
   - **ネットワーク層（必須・従ではなく併用必須）**: compose では DAST / AI 検査サービスを egress 制限付き専用 network（`internal: true` + 対象アプリのみ到達可）に置く。レスポンス中のリンク・リダイレクト追跡で allowlist 外へ出る経路をネットワークで遮断する。
   - E2E に「allowlist 外ホストへの送信が発生しない」ことの検証（allowlist 外 URL 設定時にスキャナが未実行記録になる + nuclei 起動引数に `-ni` が常在する）を含める。

## 却下した選択肢

- **設定スキーマ（zod）での検証のみ**: スキーマ検証はアダプタが設定を直接読んだ場合に迂回できる。型による強制（brand 型）を併用する。
- **ネットワーク層（iptables 等）での強制**: コンテナ外の実行（CLI 直接利用）で効かない。コード強制を主、コンテナの network 設定を従とする。

## 保証すること / しないこと

- 保証する: secscan のコードパス経由では allowlist 外ホストへ DAST/AI のリクエストが組み立てられないこと（unit test あり）。
- 保証しない: 利用者が ZAP / Nuclei を secscan を介さず直接実行した場合の抑止。OOB（interactsh 等）に依存する脆弱性クラスの検出（意図的に無効化するため）。

## Amendment 1 (2026-11-02, 実装時の追補)

§7 の Nuclei 封じ込めを実装で足した:

- `src/core/exec.ts` の nuclei argv 組み立てが**常に** `-ni` に加えて `-duc`（テンプレート自動更新無効）を付与する。設定・プロファイルからこれらを外す経路は存在しない。テンプレートは ADR-0002 で v10.5.1 に固定しイメージ同梱（`NUCLEI_TEMPLATES_DIR`）。
- opt-out 不能であることを unit test（`tests/unit/exec.test.ts`）で担保。allowlist 外 URL での未実行 + exit 2 は E2E（`tests/e2e/cli.e2e.test.ts`）で担保。
- compose のネットワーク層封じ込め（§7）は `docker/compose.yaml` の `internal: true` な `dast-net` で実装。

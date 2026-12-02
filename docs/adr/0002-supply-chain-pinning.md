# ADR-0002: サプライチェーン固定（digest ピン留めと checksum 検証）

- Status: Accepted
- Date: 2026-11-02
- 背景: 2026-03-19 の Trivy 配布元乗っ取り事例（tag 77 個中 76 個が差し替えられた）。tag/「latest」参照は改竄に弱い。

## 決定

1. **ツールはすべて version + sha256 checksum で固定する。**
   Docker イメージ内にインストールする各ツールは、リリースアーカイブの sha256 を `docker/checksums.txt` に記録し、Dockerfile 内で `sha256sum -c` に失敗したら build を落とす。
2. **ベースイメージは digest（`@sha256:`）で固定する。** tag のみの `FROM` は禁止。
3. **GitHub Actions は commit SHA でピン留めする。** `uses: owner/action@<40桁SHA> # vX.Y.Z` 形式。tag 参照は禁止（zizmor でも検査される）。
4. **pip / npm 由来のツール（semgrep, checkov, zizmor）は `--require-hashes` 相当で固定する。** pip は hash 付き requirements、npm はコミット済み lockfile + `npm ci`。
5. **更新手順**: 版上げは「新 checksum を公式リリースから取得 → checksums.txt 更新 → CI green」の PR 経由のみ。イメージ内での自動自己更新は行わない。実行時更新を許すのは**純データのみ**（trivy-db、CISA KEV カタログ、EPSS スコア）。**nuclei-templates は送信リクエストを定義する実行ロジックであるためデータ扱いにしない**: release アーカイブを checksum 固定で同梱し、更新は PR 経由のみ。ZAP のアドオン自動更新も無効化し、必要アドオンはイメージ digest に含まれるもののみ使う。

## 固定する版（初期値）

| ツール | 版 | 配布形態 |
|---|---|---|
| semgrep | 1.183.0 | pip (hash 固定) |
| gitleaks | 8.24.3 | GitHub release tar.gz + sha256 |
| trivy | 0.76.1 | GitHub release tar.gz + sha256 |
| nuclei | 3.4.10 | GitHub release zip + sha256 |
| zizmor | 1.31.1 | pip (hash 固定) |
| checkov | 3.4.1 | pip (hash 固定) |
| nuclei-templates | 10.5.1 | GitHub release + sha256 `00184ad496302cd1dd3cf4b0b1c3aa45d6b35057f7bdf17e932318185ba0ac50`（イメージへ `/opt/nuclei-templates` として同梱。実行時更新なし — nuclei は常に `-duc` 起動） |
| supercronic | 0.2.51 | GitHub release + sha256 |
| ZAP | 公式 stable イメージ digest | 別コンテナ（compose の任意 profile）。アドオン自動更新は無効化 |
| prowler | 実装時の最新安定版 | pip (hash 固定)。role 未設定の間は skip のため導入は任意 profile |
| terraformer | 実装時の最新 release | GitHub release + sha256（任意 profile） |
| Strix | 実装時の最新版 | pip (hash 固定)。既定 OFF |
| HexStrike | 実装時に確認 | opt-in のみ。再検証ステージ（ADR-0005）通過が前提 |

この表は ADR-0001 の採用ツール表と 1:1 対応させる。

## Amendment 1 (2026-11-02, 実装時の追補)

- 決定 4 の pip hash 固定を実装: `docker/requirements.lock.txt` を `pip-compile --generate-hashes` で生成し、Dockerfile は `pip install --require-hashes -r requirements.lock.txt` でのみ導入する。
- nuclei-templates は上表どおり v10.5.1 の release アーカイブを sha256 検証のうえイメージに同梱し、`ENV NUCLEI_TEMPLATES_DIR=/opt/nuclei-templates` + 常時 `-duc` で実行時取得・更新を遮断した（証跡: `docker/checksums.txt`, `tests/unit/exec.test.ts`）。

## Amendment 2 (2026-12-02, 配布するイメージ)

- secpatrol 自身のイメージを `.github/workflows/image.yml` が `ghcr.io/earthlinknetwork/secpatrol` に出す（linux/amd64）。tag は `main`（main の branch と一緒に動く）と `sha-<12 桁>`（1 つの commit）。
- `docker/compose.yaml` の既定は `main`。これは決定の「digest で固定」の例外で、README の手順を短くするため（手元の build は 40 分を超えることがある）。固定したい人は `SECPATROL_IMAGE` に `sha-<12 桁>` か digest を書く。
- イメージには build の出どころの証明（provenance の attestation）を付ける。`gh attestation verify oci://ghcr.io/earthlinknetwork/secpatrol@<digest> --repo EarthLinkNetwork/secpatrol` で、この repo の workflow が作った物か確かめられる。
- workflow は pull request では走らず、build の cache を使わず、registry に書けるのは publish の job だけ（`tests/unit/image-workflow.test.ts`）。

## 保証すること / しないこと

- 保証する: build 時点で取得物が記録済み checksum と一致すること。一致しなければ build 失敗。
- 保証しない: 上流リリース自体が最初から悪意ある場合の検出（版固定は「差し替え」への防御であって「初版から悪意」には無力）。緩和として版上げ時に公式リリースノートと署名（ある場合）を確認する運用とする。

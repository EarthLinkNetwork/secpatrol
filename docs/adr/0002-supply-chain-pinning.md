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

## Amendment 3 (2026-12-09, install のときの供給網の守り)

- 背景: 版と hash の固定 (決定 1・4) は「差し替え」を防ぐが、lockfile に入った時点で悪意のある package (初版から悪意・乗っ取られた版) は止めない。
  install script も lockfile の hash どおりに動く。
- 決定: secpatrol 自身の依存の install は全て、版と sha256 で固定した safe-chain (Aikido) の binary を通す。
  1. safe-chain の binary を `$RUNNER_TEMP/safe-chain/safe-chain` (Dockerfile は build の stage の `/opt/safe-chain/safe-chain`) に落とし、sha256 で照合する。
     install の行には変数ではなく literal の path を書き、`"$RUNNER_TEMP/safe-chain/safe-chain" npm ci ...`・
     `PATH="<venv>/bin:$PATH" "$RUNNER_TEMP/safe-chain/safe-chain" pip install ...` の形で明示して包む。
     `safe-chain setup-ci` の shim は使わず、PATH・GITHUB_PATH・image の ENV に safe-chain を残さない
     (shim は PATH の順・絶対 path の呼び出しで抜けるため)。
  2. install の前に `safe-chain npm safe-chain-verify` (pip の所は `safe-chain pip safe-chain-verify`) を走らせ、失敗したら止める。
  3. `npm ci` は全て `--ignore-scripts` (install script を動かさない)。
  4. cache を使わない: CI の `npm ci` は `--cache "$RUNNER_TEMP/npm-cache"` (job ごとの空の cache)、pip は `--no-cache-dir`、
     setup-node の `cache: npm` は使わない。cache に残った tarball は safe-chain を通らないため。
  5. install が proxy の一時的な失敗 (502・timeout) で落ちた時は、3 回まで (間に 10 秒) やり直す。
     悪性の判定は何度やっても止まるので、やり直しで守りは弱まらない。
  6. **fail-closed**: Aikido の feed に届かない時、safe-chain は悪性も普通の package も通さない。その時は build と CI が落ちる (黙って通さない)。
  7. Dockerfile は venv を別の stage で safe-chain を通して作り、`/opt/venv` を COPY する。runtime の stage には safe-chain・`~/.safe-chain`・`~/.aikido` を残さない。
  8. 対象: `docker/Dockerfile`・`docker/compose.yaml` の DAST の的 (vuln-app の npm install)・`.github/actions/build`・`.github/actions/scan`・`.github/workflows/action-ci.yml` と、
     公開する元の repo の CI。`npx playwright install` は npm registry から package を取らないので対象外。
- 新しく固定する版 (決定 1 の表に足す):

  | ツール | 版 | 配布形態 |
  |---|---|---|
  | osv-scanner | 2.7.1 | GitHub release `osv-scanner_linux_amd64` + sha256 `fb7dab19a8bd9bbe5c3189f09d4b7ee1820c9553a23bac202648a56efd2f6ee8` (image・scan action の install-scanners) |
  | safe-chain | 1.5.30 | GitHub release `safe-chain-linuxstatic-x64` + sha256 `ad551abb1d6450150a2687f3e8f72c1d584a7d6f436c911956cba9a2005fdc42` (build の時だけ使う。image の runtime には入れない) |

  safe-chain は公開から 1 日の 1.5.31 ではなく、13 日経った 1.5.30 に固定した。版と sha256 は全てのファイルで同じであることを試験で確かめる。
- 保証すること: secpatrol 自身の install は safe-chain の feed と最低公開期間 (既定 48 時間) の判定を通り、install script を動かさない。
  Amendment 1 の「`pip install --require-hashes` でのみ導入」は、safe-chain で包んだ `pip install --require-hashes` に読み替える (hash の固定は今も効く)。
- 保証しないこと: feed に載っていない悪性 package。cache を戻した job (この repo では使わない)。safe-chain 自身の更新は手で版と sha256 を上げる。
- 受け入れる限界: lockfile の版を上げた直後は、48 時間の待ちで CI が落ちることがある (待てば通る)。feed に届かない時も落ちる。
  self-hosted runner の HOME に `~/.safe-chain`・`~/.aikido` (log と feed の写し) が残る。
- 試験: `tests/unit/self-supply-chain.test.ts` (全ての install の行が literal の safe-chain の path を通り、`--ignore-scripts` を持ち、verify が install より前にあり、
  版と sha256 が全ファイルで同じで、Dockerfile の最後の stage に safe-chain が無い)・`tests/unit/osv-scanner-pins.test.ts` (osv-scanner の版と sha256)。
  利用者の repo の CI の install に safe-chain の守りが無いことは、検査 `install_guard` (ADR-0001 Amendment 1) が指摘する。

## 保証すること / しないこと

- 保証する: build 時点で取得物が記録済み checksum と一致すること。一致しなければ build 失敗。
- 保証しない: 上流リリース自体が最初から悪意ある場合の検出（版固定は「差し替え」への防御であって「初版から悪意」には無力）。緩和として版上げ時に公式リリースノートと署名（ある場合）を確認する運用とする。
  → Amendment 3（2026-12-09）で、依存の package については safe-chain の feed と最低公開期間の判定を足した（feed に載った物だけを止める）。

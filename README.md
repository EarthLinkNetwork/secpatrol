# secpatrol

secpatrol checks your code for security problems and tells you only about the problems that are
**new** since the last check. Problems that were already there are not reported again every time.
The default setup costs **$0** and runs on your own computer.

secpatrol は、自分のコードのセキュリティの問題をチェックし、前のチェックから**新しく見つかった問題だけ**を
知らせる道具です。既定の構成なら費用はかかりません。（日本語の説明は[下](#日本語)にあります。）

![The project page of the admin screen: the last run, the checks it ran, and the number of problems by severity](docs/images/admin-en-project.png)

> **secpatrol is open source.** Requests, bug reports and questions are welcome as
> [issues](https://github.com/EarthLinkNetwork/secpatrol/issues), and fixes as [pull requests](https://github.com/EarthLinkNetwork/secpatrol/pulls). See [Contributing](#contributing).

## Start here (about 5 minutes)

This is all you need for the first scan. You only need Docker (Engine 28 or later) and about 5 GB of
free disk (the image is about 1.4 GB; the vulnerability database the first scan downloads takes 2–3 GB,
more for repositories with Java archives).

**1. Start the admin screen.** Replace `/path/to/your/repos` with the folder that holds your code:

```bash
git clone https://github.com/EarthLinkNetwork/secpatrol.git
cd secpatrol
docker compose -f docker/compose.yaml pull admin    # the ready-made image from ghcr.io, no local build
SCAN_TARGET=/path/to/your/repos docker compose -f docker/compose.yaml up -d admin
docker compose -f docker/compose.yaml logs admin    # prints a one-time setup token: SETUP-XXXX-XXXX
```

The image is `ghcr.io/earthlinknetwork/secpatrol:main` (linux/amd64; on Apple silicon Docker runs it
through emulation). To update later, run the same `pull` and `up -d admin` again.
On Apple silicon, signing in and creating the admin can take about a minute, because the password check runs through emulation of the Intel image.

**2. Make your admin account.** Open <http://127.0.0.1:8787>, enter the setup token, your name, email and
password, and press **Create admin and sign in**.

**3. Add your project.** Press **Add project**. Enter a **Project ID** (lowercase letters, digits and hyphens, for example `my-app`), choose **A local path
inside the scan-target directory**, and type the name of a folder under `SCAN_TARGET` (for example `my-app`).
Press **Next**. On the next step press **Detect components**: secpatrol finds the languages in the code and
chooses what to check for you. Press **Next** until the **Schedule** step, and **keep Every day** (03:00 in
the time zone of your browser; you can change it any time on the project page). Press **Next** to the last step.

<p>
<img src="docs/images/admin-en-wizard-source.png" width="49%" alt="Step 1 of Add project: the project ID and the folder">
<img src="docs/images/admin-en-wizard-scope.png" width="49%" alt="Step 3 of Add project: what to check, chosen from the code">
</p>

**4. See the result.** Keep **Run the first scan right after creating** on and press **Create project**. When
the scan ends, the project page shows the number of problems by severity and the list of problems (the picture
at the top). Press **Run now** later: only the problems found since the last scan are marked **New**.

That is all: **daily scans are running.** As long as the admin service is up (`docker compose -f
docker/compose.yaml up -d admin`), it starts the scan of every project by itself at the time set on the
**Schedule** step, with no crontab line and no other container. If the computer was off at that time, one missed
scan starts when the service is back (if it is less than 24 hours late). The screen warns when a project has
not been scanned for more than 2 days (8 days for a weekly schedule): the **Not scanned recently** card and
the warning at the top of the project page.

The admin service has to be running for this: when it is down nothing on the screen can warn you. Point an
outside monitor at `GET /healthz` (see [Admin UI](#admin-ui)); secpatrol does not ship one.

Everything else is optional, and each is **another way to run the same checks**, not a step you owe: the command
line, the crontab `scheduler` (it runs `/app/secscan.yaml`, not the projects made in the admin screen), GitHub
Actions, notifications and the settings. See [Other ways to use it](#other-ways-to-use-it-optional).


## What it does

- **Many scanners, one normalized result.** Static analysis (Semgrep), secret
  detection (gitleaks), dependency advisories (npm / pnpm / yarn audit — picked by
  lockfile — cross-checked against Trivy's lockfile findings, with a false-negative
  warning when audit reports 0 but Trivy does not), IaC misconfig
  (Checkov, Trivy config), GitHub Actions audit (zizmor), known malicious packages
  in lockfiles (osv-scanner), CI installs without the safe-chain guard
  (install_guard, see [Supply-chain attacks at install time](#supply-chain-attacks-at-install-time)),
  and optional DAST (ZAP, nuclei). Every tool's output is normalized into one finding model and
  deduplicated.
- **Diff, not noise.** Each run is compared against the previous baseline, so you
  see `new` / `continuing` / `resolved` instead of the same thousand findings
  every day.
- **Notify where you work.** New findings open/update a **GitHub issue** by
  default — the only channel with a working sender today. Slack, email and
  DefectDojo have config keys, but this build has no sender wired for them: a
  run reports them as `skip-unconfigured` instead of pretending to send.
- **Optional AI reverify.** An AI layer can re-check findings to cut false
  positives (ADR-0005). It is **off by default ($0)** and supports switchable
  providers, including a local LLM endpoint.
- **Supply-chain pinned.** Every scanner is pinned by version **and** verified by
  sha256 checksum; the base image is pinned by digest; GitHub Actions are pinned
  by commit SHA (ADR-0002). The container runs as a **non-root** user.

## Contributing

secpatrol is open source. If you want something added, find a bug, or something is hard to understand,
please open an [issue](https://github.com/EarthLinkNetwork/secpatrol/issues). Pull requests that fix things are very welcome too, small ones included.
Before you send one, run `npm ci && npm run typecheck && npx --no-install vitest run` (see
[Development & verification](#development--verification)). Report a security hole in secpatrol itself
privately, as written in [SECURITY.md](SECURITY.md), not in a public issue.

## Support and disclaimer

If you get stuck with the settings or would like paid support, please [contact us](https://www.eln.ne.jp/en/contact).
When a scan finds problems that need fixing, we also take on the work of fixing the code.

secpatrol is provided under the Apache License 2.0 ([LICENSE](LICENSE)). EarthLink, the author, is not
responsible for problems caused by using secpatrol.
Scan only the code, sites and cloud accounts that you own or have permission to test.

## Other ways to use it (optional)

You do not need this section for the first scan. It covers the command line, scans with Docker without the
admin screen, and daily runs.

### The command line, with the `secscan init` wizard


**1. Install** (Node.js 22 or later):

```bash
git clone https://github.com/EarthLinkNetwork/secpatrol.git
cd secpatrol && npm ci && npm run build && npm link   # puts `secscan` on your PATH
```

**2. Set up your repository with the wizard.** It looks at the repository, proposes the
free scanners that fit it, and writes a valid `secscan.yaml`:

```bash
cd /path/to/your/repo
secscan init          # a few questions; press Enter for the recommended answers
```

It does not ask about osv_scanner and install_guard: it leaves their keys out of `secscan.yaml`, so
both are on by default (also after the repository gets its first workflow or lockfile). Without the
`osv-scanner` program, osv_scanner is skipped with a note. To turn one off, add
`osv_scanner: { enabled: false }` or `install_guard: { enabled: false }` under `scanners:`.

**3. Scan, then look at the result:**

```bash
secscan run                                                              # reports in ./secscan-out
secscan dashboard --store .secscan-state --out secscan-out/dashboard.html  # open it in a browser
```

Run `secscan run` again later: it reports only what is **new** since the last run.

The scanners themselves (Semgrep, gitleaks, Trivy, zizmor, Checkov, osv-scanner) are separate programs
(install_guard runs inside secpatrol). `secscan init` tells you which ones are not installed, and how to
put safe-chain in your CI and on your own machine ([Supply-chain attacks at install time](#supply-chain-attacks-at-install-time)). To skip installing them, use the Docker
image, which has them all pinned and checksum-verified. Run these **from the secpatrol clone**
(not from your repository). The image uses its own config, `docker/secscan.yaml` (it scans the
mounted `/scan/target`), not the `secscan.yaml` the wizard wrote:

```bash
cd /path/to/secpatrol
SCAN_TARGET=/path/to/your/repo docker compose -f docker/compose.yaml run --rm secscan       # one scan
SCAN_TARGET=/path/to/your/repo docker compose -f docker/compose.yaml up -d scheduler        # daily
docker compose -f docker/compose.yaml run --rm dashboard                                    # the dashboard
# the results live in the Docker volume `secscan-out`; copy the page out to open it:
docker compose -f docker/compose.yaml run --rm --entrypoint cat dashboard /scan-out/dashboard.html > dashboard.html
```

The image comes ready-made from `ghcr.io/earthlinknetwork/secpatrol:main` (`docker compose -f docker/compose.yaml pull`
fetches or updates it). To build it yourself from this clone instead, add `--build` to `up` or `run`; that takes
much longer (over 40 minutes on a busy Mac, slower still on Apple silicon). To pin one version, set
`SECPATROL_IMAGE=ghcr.io/earthlinknetwork/secpatrol:sha-<12 hex>` or a digest.

In Docker, issues go to the placeholder repository in `docker/secscan.yaml` only when
`SECPATROL_ISSUE_TOKEN` is set; without it they are skipped. Edit that file before you set the token.

**Run it every day on GitHub Actions instead:** `secscan init --actions` also writes
`.github/workflows/secpatrol.yml` (pinned to the latest secpatrol commit). Commit `secscan.yaml`,
the workflow and `.gitignore`, and push. New findings can open GitHub issues: the wizard asks
(default no; with `--yes`, pass `--issues`). Issues and the `state` branch are visible to everyone who can
read the repository. **On a public repository**, the baseline and the full reports on the branch `state` are
public too, so do not use `--actions` there. Instead, create a **private** reports repository and run
`external-central-scan.yml` from [examples/github-actions](examples/github-actions/README.md) in it: it clones
the public repository through `target.repo.url` (read only) and keeps the baseline, the reports and the issues
in the private repository (the wizard prints the same note). Files that already exist are never overwritten without `--force`. See [examples/github-actions](examples/github-actions/README.md)
for scanning many repositories from one place.

## CLI

| Command | What it does |
| --- | --- |
| `secscan init [-c <cfg>] [--target <dir>] [--actions [--issues] [--action-ref <sha>]] [--yes] [--force]` | The setup wizard: writes `secscan.yaml` (and a daily GitHub Actions workflow with `--actions`). Never overwrites without `--force`. |
| `secscan validate -c <cfg>` | Parse and validate a config. Exit `0` valid, `2` invalid/missing. |
| `secscan run -c <cfg> [-p <profile>]` | Run enabled scanners, diff against prior state, write reports, notify. |
| `secscan report -i <report.json> -f markdown\|html\|sarif` | Re-render a stored report. |
| `secscan diff -i <report.json>` | Show the new/continuing/resolved summary. |
| `secscan dashboard --store <dir> --out <file>` | Write one static HTML page over every profile in a store ([Dashboard](#dashboard)). |

**Exit codes:** `0` = no new findings · `1` = new findings · `2` = error —
including when any enabled scanner failed to run (reports and state are still
written; the previous findings of a failed scanner are carried forward instead
of being marked resolved, ADR-0004). zizmor on a repo with no workflow,
action or dependabot file is not a failure: it counts as ran with 0 findings and
the note "no GitHub Actions workflows to audit" (report and dashboard). The same goes for
install_guard with no workflow or composite action ("no GitHub Actions workflows or composite actions
to check") and osv_scanner with no lockfile it reads ("no lockfile osv-scanner reads").
A store or target `git clone` that fails on the network is retried twice (15s, 45s).
Each path scanner (semgrep, gitleaks, trivy, checkov, zizmor, npm audit, osv-scanner — its database
download included) is capped at its own limit or else 15 minutes (killed and reported failed with the reason; the other scanners'
results are kept; url scanners, ZAP and Prowler are unchanged; install_guard runs inside secpatrol and is
capped at 200 files of 1 MB), and `secscan run` logs each scanner's start and
end on stderr.
checkov runs its frameworks in threads (in its default Linux fork mode a crash hung the run
until the cap). Before it runs, secpatrol tells it to skip dangling symlinks, symlinks that
leave the repo and special files; a file checkov crashes on is skipped and checkov is run
again (at most 3 times, inside the same cap). Every skipped file is named in the scanner's note,
and while files are skipped checkov's earlier findings are carried forward, never resolved.
Add `--exit-zero-on-findings` to map `1`→`0` (used by the scheduler so a finding
does not kill the cron loop; gating is the notify layer's job).

## Configuration

See [`secscan.yaml`](secscan.yaml) for a fully-commented example. Key points:

- **Secrets are never stored in the file.** Fields ending in `_env` hold the
  **name** of an environment variable; the value is read from the environment at
  run time.
- **Targets are allow-listed (ADR-0003, default-deny).** Scanning any non-local
  target requires `allow_non_local: true` with a `reason` and a future `expires`,
  and the host on the `hosts` list. This fail-closed check runs before any DAST
  traffic.
- **Scanners are isolated from the job and from the scanned repo (ADR-0010).**
  Every scanner process starts from an allow-listed environment (PATH, locale,
  proxy, a throw-away HOME/TMPDIR) — the clone/issue/reports tokens never reach
  it — and never reads tool config from the scanned tree (`.checkov.yaml`,
  `trivy.yaml`, `.trivyignore`, `.gitleaks.toml`, `zizmor.yml`, `.npmrc`/`.yarnrc`,
  and for osv-scanner `osv-scanner.toml` and `.gitignore`).
  `scanners.gitleaks.use_repo_config: true` (default `false`) is the one opt-in.
  This is not a sandbox: scanners still parse untrusted content.
  The `git clone` of `target.repo.url` (https only) runs the same way: no
  system/global git config, no git-lfs, no submodules, no redirects, and the
  clone token is scoped to the target URL's host (ADR-0010 Amendment 1).
- **Profiles.** `profiles:` maps a name to a scanner/target set; `run -p <name>`
  selects one (`default` if omitted).
- **Report & baseline store (`store.kind`).** Where reports and the diff
  baseline live between runs. `local` (default) keeps them on the filesystem
  (`report.out_dir` / `state_dir`) — nothing leaves the host. `git` clones a
  private repo, reads the previous baseline from it, and commits + pushes this
  run's reports and state; that is what lets a fresh containerised/CI checkout
  diff **run 2 against run 1**. The token is read from the env var **named** by
  `store.git.token_env` (default `SECPATROL_REPORTS_TOKEN`) and is sent only as
  an auth header — never written to the config, the repo URL, argv, or logs.
- **AI guard rails (ADR-0005).** When `ai.enabled: true`, spend and runaway
  limits apply with defaults `budget.per_run_usd: 0.5`, `budget.per_month_usd: 5`,
  `limits.max_steps: 300`, `limits.max_minutes: 60`. Local endpoints
  (`localhost` / `127.0.0.1` / `::1` / `*.local`, or an openai-compatible endpoint
  you declare self-hosted with `ai.local: true`) cost $0 and are exempt from
  the USD budget. A bare host name is never assumed local.

### AI providers

`api_key_env` always holds the **name** of an environment variable — never a key
value. Rough cost figures are per reverify run over a typical finding set
(a small run, such as a few authenticated endpoints, is typically under $1).

| Provider | Example | Rough cost / run |
| --- | --- | --- |
| `deepseek` (default) | `provider: deepseek`, `api_key_env: DEEPSEEK_API_KEY` | ~$0.05–0.5 |
| `openai` | `provider: openai`, `model: gpt-4o-mini`, `api_key_env: OPENAI_API_KEY` | ~$0.1–1 |
| `anthropic` | `provider: anthropic`, `model: claude-haiku-4-5-20251001`, `api_key_env: ANTHROPIC_API_KEY` | ~$0.1–1 |
| `gemini` | `provider: gemini`, `model: gemini-1.5-flash`, `api_key_env: GEMINI_API_KEY` | ~$0.05–0.5 |
| `openai-compatible` (local LLM) | see the `ai-local` profile in [`secscan.yaml`](secscan.yaml): `base_url: http://inference-host:11434/v1`, `local: true`, `api_key_env: null` | **$0** |

The shipped `ai-local` profile (`secscan run --profile ai-local`) targets your
own OpenAI-compatible inference server (for example, Ollama): keyless, $0, and
code never leaves your network. The USD budget does not stop a local run, so the step/time
limits are the runaway guard there.

## Cost

The default configuration is **$0** — it uses only free, locally-run scanners and
free public advisory data. Paid pieces are opt-in.

| Component | Default | Cost | Notes |
| --- | --- | --- | --- |
| Static / dependency scanners (Semgrep, gitleaks, Trivy, npm audit, zizmor) | **on** | **$0** | Open-source, run in-container |
| Install-time supply chain (osv-scanner, install_guard; safe-chain in your CI) | **on** | **$0** | Open-source; the OSV database (per ecosystem, about 250 MB for npm + PyPI) is downloaded from public storage: only network traffic |
| IaC scanners (Checkov, Trivy config) | off | $0 | Open-source |
| DAST (ZAP, nuclei) | off | $0 | Open-source; needs a running target + allowlist |
| Cloud posture (Prowler, terraformer) | off | $0 tooling | Needs cloud credentials you provide |
| AI reverify | off | **$0 unless enabled** | Pay-per-token only when `ai.enabled: true`; a local LLM endpoint keeps it $0 |
| Notifications (GitHub issue) | on | $0 | Uses your existing GitHub token |
| Advisory data (Trivy DB, CISA KEV, EPSS) | on | $0 | Public feeds; the only runtime data that auto-updates |

### Where the jobs run (GitHub-hosted or your own runners)

The GitHub Actions examples in [`examples/github-actions/`](examples/github-actions/) read the
runner from the repo variable `SECPATROL_RUNS_ON`:

| `SECPATROL_RUNS_ON` | Runs on | Cost |
| --- | --- | --- |
| not set (default) | GitHub-hosted `ubuntu-latest` | $0 for public repos; private repos use the account's free Actions minutes |
| `["self-hosted","linux","x64"]` (your labels, as JSON) | your own runners | does not use the included GitHub-hosted minutes; you run the machine |

```bash
gh variable set SECPATROL_RUNS_ON --body '["self-hosted","linux","x64"]'   # your own runners
gh variable delete SECPATROL_RUNS_ON                                          # back to GitHub-hosted
```

A self-hosted runner for these workflows should be:

- **Ephemeral** (`--ephemeral` or just-in-time runners: a fresh runner for every job). The
  examples keep `build` (no secrets, runs `npm ci --ignore-scripts` through safe-chain, then `npm run build`) and `scan` (holds the
  secrets manager's token, if you use one, and cloud credentials) in separate jobs, and that split only protects the secrets
  when the two jobs never share a runner. On a reused runner, `build` could leave a modified
  toolchain (`_work/_tool`, `~`) that `scan` then runs with the secrets, so a reused runner gives
  up this protection. A runner group used only for these repos is a good addition, not a substitute.
- **Ubuntu 22.04 or 24.04 on x64**, with `git`, `curl`, `jq`, `tar` and `sha256sum`, and a
  writable tool cache: `setup-node` installs Node 22, `setup-python` installs a Python 3.12 build
  made for Ubuntu, and the scanners install into `$RUNNER_TEMP` (no sudo).
- **Allowed to reach** github.com (and its release and artifact downloads), the npm registry,
  PyPI, semgrep.dev (rules), the Trivy database (ghcr.io or mirror.gcr.io), the OSV database
  (osv-vulnerabilities.storage.googleapis.com), safe-chain's malware feed (malware-list.aikido.dev; the
  safe-chain and osv-scanner binaries come from github.com releases), the CISA KEV and EPSS
  feeds, and, when you use them, your secrets manager and cloud APIs. Your own runner keeps the
  job on your machine; it does not make the scan offline.

Do not point a **public** repo at self-hosted runners: anyone can open a pull request from a fork
that adds a workflow targeting your runner labels, and run code on your machine. Use them for
private repos only.

GitHub's included minutes and self-hosted runner pricing change over time; check GitHub's
[billing for Actions](https://docs.github.com/en/billing/managing-billing-for-your-products/managing-billing-for-github-actions/about-billing-for-github-actions)
for the current terms. On a private repo, minutes beyond the included amount are billed, or the
jobs stop if your spending limit is $0.

## Run history

Every run also leaves a small record next to the baseline (`latest.json`), so you can see how a
profile changes over time — in the local state dir, or in the private git store (same commit as
the baseline):

- `<profile>/history.md` — one table row per run (newest first): status, new / continuing /
  resolved / ignored, open / new / baseline findings by severity (baseline also counts findings
  kept from scanners that failed or were skipped), scanners ran / skipped / failed with a fixed
  reason category. GitHub renders it as-is.
- `<profile>/runs/index.json` — the same data for dashboards (`{ schema, profile, runs: [...] }`).
- `<profile>/runs/<time>.json` — one record per run. The last 90 runs are kept.

Records hold counts, scanner names and a fixed reason category only — no finding titles,
paths, rule ids, free-text reasons (which can contain scanner stderr) or secrets. Full details
stay in each run's `reports/` and the run log. A history problem never blocks saving the baseline.

### Remediation tracking (is it heading to zero?)

Register the task that fixes each open finding in `.secscan-remediation.yaml` (next to the ignore
file; `--remediation-file` to change it). Each run then counts, over the saved baseline:
**holes** (open, not ignored), **tasked** (a fix task is registered), **untriaged** (no task),
**stalled** (the task is past `due`, or more than 3 hours past `since`), **ignored**, and the
cumulative **fixed** / **found** totals. `history.md` starts with a one-line headline —
`0 件` (zero) / heading to zero / stalled / untriaged — that never says zero when a scanner failed or was
skipped, and always shows the time it was computed (distrust it if older than 2 days). See ADR-0007.

```yaml
version: 1
remediations:
  - profile: org-target
    fingerprint: 2fe4bd877f84...        # or match: { ruleId: ..., path: ... }
    task: https://github.com/org/repo/pull/400
    since: 2026-11-07T09:00:00Z         # date-time; a date alone is rejected
    due: 2026-11-07T12:00:00Z           # optional
```

### Accepting findings (ignore file)

`.secscan-ignore.yaml` (`--ignore-file` to change it) marks findings you accept. Each rule needs a
`reason` and an `expires` date, and takes one of three forms:

- `fingerprint:` — exactly one finding.
- `match: { ruleId, path }` — that rule at that exact path.
- `match: { ruleId, pathGlob }` — that rule at every path matching the pattern (for AWS, the
  resource ARN). `*` matches any characters, `/` and `:` included; every other character is
  literal. `expires` is required, cannot be `null` and must be within 180 days. Write the account
  ID literally. Not supported in the remediation file. Findings without a resource (account-level
  checks) have a non-ARN path, so ARN patterns do not match them.

Accepted findings stay in the baseline, so an expired rule brings them back as holes. The history
headline also shows how many findings a pattern accepted, how many accepted findings still have a
fix task, and how many pattern rules expire within 14 days. See `examples/ignore/` and ADR-0004
Amendment 5.

### Leaving out whole places (`exclude_paths`)

Test fixtures, teaching targets and vendored code are weak on purpose or not yours to fix. List
them in the profile of `secscan.yaml` instead of accepting each finding:

```yaml
profiles:
  default:
    target:
      exclude_paths:
        - glob: e2e-targets/*
          reason: intentionally vulnerable targets used by the end-to-end tests
        - glob: tests/fixtures/*
          reason: fake secrets and sample tool output used as test data
```

- Write the first directory out, then `*` (any characters, `/` included; case-sensitive). `e2e-targets/*`
  is fine; `*.ts`, `src*`, `*test*`, `*/x`, a leading `/` or `./`, `..`, `\` and a glob without `/` are
  refused by `secscan validate`. Up to 50 rows; `reason` is required (one line, 200 characters).
- Only scanners that read the repository (semgrep, gitleaks, trivy, checkov, zizmor, npm audit,
  osv-scanner, install_guard) are affected. prowler, ZAP and nuclei findings are never excluded.
- The list is read only from your own `secscan.yaml` (or the admin UI project), never from a file in
  the scanned repository: whoever can push there must not be able to hide a finding.
- Excluded findings stay in the baseline and in the report (`Excluded paths`: count, new count and
  severity per glob, a glob with 0 findings included). They are not holes, send no notification and do
  not set exit code 1. Removing a glob brings the findings back with their original first-seen date.
  Look at the `New` column: a new finding in an excluded place is not announced anywhere else.

If more than half of the repository scanners' findings are excluded, the report says so.

## Supply-chain attacks at install time

A malicious package does its damage when it is installed: an install script runs on the machine
that installs it, CI runners included. Two checks look at this, and [safe-chain](https://github.com/AikidoSec/safe-chain)
(open source, $0) is what stops it. Both checks are on by default (see [Moving to this version](#moving-to-this-version)).

### `install_guard`: CI installs without safe-chain

It reads `.github/workflows/*.yml|yaml`, the composite actions they call with `uses: ./<dir>`, every
`.github/actions/**/action.yml|yaml` and the root `action.yml|yaml` (GitHub Actions only), and reports
each job (or composite action) that installs dependencies without the safe-chain guard: one finding
per job, `install-without-safe-chain`, severity medium, at the first unguarded install line, with the
fix in the message. It runs inside secpatrol (no program to install).

- **Counted as an install:** `npm ci|install|i|add` and npm's other names for them (`install-test`, `it`,
  `install-ci-test`, `cit`, `clean-install`, and the short and misspelled forms npm accepts such as `in`,
  `inst`, `isntall`), `pnpm install|i|add`, `yarn` (no subcommand, `install`, `add`), `bun install|i|add`,
  `pip`/`pip3`/`python -m pip` `install|wheel|download`, `uv pip install|sync`, `uv sync|add`,
  `poetry install|add`, `pipx install`, `pdm install|add`.
- **Counted as guarded (recommended):** the install line itself starts with `safe-chain` (or
  `aikido-<pm>`), e.g. `"$RUNNER_TEMP/safe-chain/safe-chain" npm ci`. Nothing is left on `PATH`.
- **Also counted, with care:** `safe-chain setup-ci` (or the official `install-safe-chain.sh --ci`, or a
  `uses: aikidosec/safe-chain` step) earlier in the same job, in its own step with no `if:` and no
  `continue-on-error: true`, and no step between it and the install that can change `PATH` — any
  `uses:` other than actions/checkout, upload-artifact, download-artifact and github-script (a
  `uses: ./<dir>` composite action is judged by the steps inside it), or a `run:` whose text contains
  `GITHUB_PATH` or `GITHUB_ENV` (even one that only reads it). So put it after every `setup-*` step,
  right before the install. A tool called by path (`/opt/venv/bin/pip`, `./node_modules/.bin/…`) is
  guarded only in the explicit form. This form is only a rough sign: there are endless ways to get
  around the setup-ci shim (`sudo`, `poetry run` / `uv run` / `conda run`, aliases, shell functions,
  `hash -p`, …) and install_guard does not find them. Only the explicit form above is reliable, so
  prefer it.
- **Where the finding points:** an install inside a composite action called with `uses: ./<dir>` is
  reported at the caller's `uses:` line, and the message adds where it is inside
  (`(inside <file>:<line>)`).
- **When the check is `partial` or `failed`:** a workflow or action file that is not valid YAML is not
  checked; it is named in the note and the check is `partial`. A file larger than 1 MB, or more than 200
  workflow and action files, makes the check `failed` (it does not report a scan it could not finish as
  clean). A symbolic link is not read; it is named in the note. Under `.github/workflows`, and under
  `.github/actions` for a link named `action.yml|yaml` or one that points to a directory, the check is
  also `partial`; other links under `.github/actions` (such as a JS action's `node_modules/.bin`) are
  only named.

The fix, as secpatrol does it for its own installs: fetch the safe-chain binary pinned by version and
sha256, check it works, then wrap the install.

```yaml
      - name: fetch safe-chain (pinned, sha256-checked)
        shell: bash
        env:
          SAFE_CHAIN_VERSION: '1.5.30'
          SAFE_CHAIN_SHA256: ad551abb1d6450150a2687f3e8f72c1d584a7d6f436c911956cba9a2005fdc42
        run: |
          set -euo pipefail
          mkdir -p "$RUNNER_TEMP/safe-chain" && cd "$RUNNER_TEMP/safe-chain"
          curl -fsSL -o safe-chain \
            "https://github.com/AikidoSec/safe-chain/releases/download/${SAFE_CHAIN_VERSION}/safe-chain-linuxstatic-x64"
          echo "${SAFE_CHAIN_SHA256}  safe-chain" | sha256sum -c -
          chmod 0755 safe-chain
      - name: install dependencies through safe-chain
        shell: bash
        run: |
          set -euo pipefail
          "$RUNNER_TEMP/safe-chain/safe-chain" npm safe-chain-verify   # stop here if safe-chain does not work
          "$RUNNER_TEMP/safe-chain/safe-chain" npm ci --ignore-scripts
          # pip in a venv: put the venv first on PATH for this command only
          PATH="$PWD/.venv/bin:$PATH" "$RUNNER_TEMP/safe-chain/safe-chain" pip install -r requirements.txt
```

The example is for an x64 Linux runner (`safe-chain-linuxstatic-x64` and `sha256sum`). On other runners,
take the release's file for that platform (for example `safe-chain-linuxstatic-arm64` or
`safe-chain-macos-arm64`) and its sha256, written as `SHA256_*` in the same release's
`install-safe-chain.sh`. `npm ci --ignore-scripts` also stops the packages' install scripts; if a
package needs its `postinstall` (esbuild, sharp and the like), drop `--ignore-scripts`.

Keep the binary's file name `safe-chain` and write the path literally on the install line (the check
matches the command name). safe-chain refuses versions published less than 48 hours ago, so a CI run
right after a lockfile bump can fail until 48 hours have passed; a patch release for an urgent CVE is
exempt from this wait once Aikido has confirmed it is free of malware (see the safe-chain README). When
it cannot reach its malware feed it fails closed (nothing is installed).

### `osv_scanner`: known malicious packages in the lockfiles

[osv-scanner](https://github.com/google/osv-scanner) v2.7.1 reads the lockfiles of the repository
(`package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `poetry.lock`, `requirements.txt`, `go.mod`,
`Cargo.lock`, …) and reports only the packages listed as **known malicious** (`MAL-` ids, severity
critical). Known vulnerabilities (GHSA, CVE) are left to trivy_fs and npm audit; the same malicious npm
package can also show up there as a GHSA.

- **Offline.** It runs with `--offline --no-resolve`: the list of your dependencies never leaves the
  machine. It downloads the OSV database of each ecosystem your lockfiles use (npm + PyPI is about
  250 MB) from `osv-vulnerabilities.storage.googleapis.com`, and checks for a newer one on every run,
  so where that host cannot be reached the check is **failed** (never 0 findings).
- **The database cache** is `OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY` if you set it, else
  `$XDG_CACHE_HOME/osv-scanner`, else `~/.cache/osv-scanner`. The Docker image keeps it in `/osv-cache`
  (a volume in `docker/compose.yaml`).
- **It cannot be told what to skip by the repository:** the repository's `.gitignore` and
  `osv-scanner.toml` are not read (ADR-0010).
- **A lockfile it cannot read fails the check**, because that part would silently be missing. If the
  file is broken on purpose (test data), leave its place out with [`exclude_paths`](#leaving-out-whole-places-exclude_paths);
  the file is then named in the note instead. In a repository with no lockfile it can read, the check is
  `ran`, with a note (a symlinked lockfile is not read).
- **Install it:** it is in the Docker image, and the scan action installs it with `install-scanners: 'true'`.
  Elsewhere, download `osv-scanner_linux_amd64` (or the file for your platform) from the
  [v2.7.1 release](https://github.com/google/osv-scanner/releases/tag/v2.7.1), check it against the
  release's checksums, and put it on `PATH` as `osv-scanner`. When the key is not written in your
  config and osv-scanner is not installed, the check is skipped with a note; with
  `osv_scanner: { enabled: true }` a missing osv-scanner is a failure.

### On your own machine

The checks above only see the repository. Developers install packages on their own machines too, and
no scan can tell whether safe-chain is there, so install it yourself (macOS or Linux; for Windows see
the safe-chain README). Use the install script of a fixed version: it first removes a safe-chain you
installed earlier with npm, Volta or nvm, checks the binary's sha256 and runs `safe-chain setup`, which
makes the package managers in your shell (npm, yarn, pnpm, pip, …) go through safe-chain.

```bash
curl -fsSL -o install-safe-chain.sh \
  https://github.com/AikidoSec/safe-chain/releases/download/1.5.30/install-safe-chain.sh
less install-safe-chain.sh        # read it first
sh install-safe-chain.sh          # installs to ~/.safe-chain/bin and runs `safe-chain setup`
# open a new terminal, then:
npm safe-chain-verify             # says safe-chain is active
npm install safe-chain-test       # a harmless test package: safe-chain must block it
```

If `npm install safe-chain-test` is not blocked, the shell is not using safe-chain yet (open a new
terminal, or run `safe-chain setup` again).

### Moving to this version

`osv_scanner` and `install_guard` are on by default. When a profile does not mention them, they are on
only if a check that reads the repository (semgrep, gitleaks, trivy_fs, npm_audit, zizmor, checkov,
trivy_config) is on, so AWS-only or DAST-only profiles do not start reading a repository.

- The **first run after the update** reports what they find as `new`, and exits `1`. secpatrol does not
  put them into the baseline quietly.
- To not run them, write `osv_scanner: { enabled: false }` / `install_guard: { enabled: false }` in the
  profile's `scanners`. To keep them but accept a finding, use the
  [ignore file](#accepting-findings-ignore-file) or [`exclude_paths`](#leaving-out-whole-places-exclude_paths).
- Where osv-scanner is not installed and you did not write the key, `osv_scanner` is `skipped` with a
  note, not failed.

### What these checks do not promise

- `install_guard` reads GitHub Actions only: not GitLab CI or other CI, Dockerfiles, Makefiles or shell
  scripts. It matches the `run:` text, so an install inside a script (`run: ./install.sh`) or built from
  variables is not seen, and an install word that is not run (inside `echo`) can be reported (accept it).
- It does not look inside `uses:` actions that install on their own (for example cypress-io/github-action,
  pnpm/action-setup's `run_install`), inside other repositories' actions or reusable workflows, or at
  one-off runs (`npx`, `pnpm dlx`, `yarn dlx`, `bunx`, `uvx`, `pipx run`).
- The `safe-chain setup-ci` form is counted as guarded only as a rough sign. Commands that get around
  its shim are not found, for example after setup-ci: `sudo pip install x`, `sudo -E npm ci`,
  `su runner -c "npm ci"`, `poetry run pip install x`, `uv run pip install x`,
  `conda run -n e pip install x`, `pipenv run …`, `hatch run …`, `alias npm=…`, a shell function named
  `npm`, `hash -p /usr/bin/npm npm`, writing a venv's `bin` to `$GITHUB_PATH` in the same step as
  setup-ci, or `PATH=/opt/x:$PATH bash -c "npm ci"`. Only wrapping the install itself
  (`safe-chain npm ci`) is reliable.
- Packages restored from a cache (`setup-*`'s `cache:`, `actions/cache`) do not pass through
  safe-chain, even in a guarded job.
- `osv_scanner` sees only the dependencies in lockfiles, and only malicious packages already in the
  OSV database; a brand-new one is what safe-chain is for. safe-chain itself relies on Aikido's feed
  and does not stop what the feed does not list.
- Whether safe-chain is installed on a developer's machine cannot be checked from the repository.

## Dashboard

`secscan dashboard` writes **one static HTML file** that shows every profile in a store on one
page: the headline per profile (holes, accepted, fixed, stalled, new) with the daily trend, the
state of every scanner (ran / ran with uninspected scopes / skipped / failed / disabled in the
config / not implemented / no record — nothing is hidden), the findings (grouped by profile,
scanner and rule, with filters and paging), and the acceptance rules sorted by expiry. No server,
no database, no network: the page loads nothing from outside (a CSP blocks it in the browser too),
so you can open the file directly or put it in any private static location. Cost: **$0**.

At the top it judges the twelve documented checks:
<!-- documented-checks:en -->
`gitleaks`, `semgrep`, `trivy_fs`, `npm_audit`, `zizmor`, `checkov`, `trivy_config`, `prowler`, `zap`, `nuclei`, `osv_scanner`, `install_guard`.
A check counts as "ran without a reported gap" only when every profile that enables it ran it in
the last 2 days with no failure, no skip, no uninspected scope and a non-zero check count.
Anything else is shown as "not run" or "unknown" with the reason. It does not claim full coverage:
whether your regions, URLs and paths are enough is not checked.

```bash
# Folder store: the state dir (reports are copied to <state_dir>/<profile>/reports/).
secscan dashboard --store ./.secscan-state --out dashboard.html

# Git store: check out the state branch, then point at <path_prefix>.
git clone --depth 1 --branch state https://github.com/<you>/<reports-repo>.git store
secscan dashboard --store store/secpatrol --out dashboard.html

# Docker Compose: reads the state volume, writes dashboard.html into the volume secscan-out (no network);
# copy it out with: docker compose -f docker/compose.yaml run --rm --entrypoint cat dashboard /scan-out/dashboard.html > dashboard.html
docker compose -f docker/compose.yaml run --rm dashboard
```

Options: `--profile <name...>` (only some profiles; the page says the verdict used some profiles
only), `--max-findings <n>` (default 50,000 embedded; above it each profile gets an equal share and
the page says "m of n shown" — counts always use every finding), `--mask-ids` (see below).
Several repos' state can be combined by placing their `<profile>` dirs side by side in one dir.
In GitHub Actions, upload the file as a workflow artifact of a private repo.

> **Do not put the page anywhere public.** It contains vulnerability details (locations, kinds,
> acceptance reasons). Keep it in a private repo, a private artifact or a private bucket.
> `--mask-ids` replaces identifiers (paths, URLs, fingerprints, ARN accounts and resources, task
> URLs, acceptance reasons) with marks made from a throwaway key and drops messages and AI notes,
> but how many holes of which kind still shows.

Secrets: the page applies the same rule as the reports (ADR-0006): `raw` scanner output is never
included, and a skip / failure reason shows only its category and the part secpatrol wrote (the
scanner's stderr is not shown — read it in the CI log). See ADR-0008.

## Admin UI

A web admin for people who do not use the command line ([spec](docs/specs/admin-ui-min.md)). This version
has the first-admin setup, sign-in and sign-out, the **Add project** wizard (source → detected languages →
what to scan → schedule → review → create), scans started from the screen **or on a schedule**, and a project
page with the counts by severity and the findings marked new or existing. It does not have more users, stored
credentials, free cron expressions, triage or reports yet. The scans run as child processes of the admin
service for now (ADR-0009 Amendment E). Run it **from the secpatrol clone**:

```bash
cd /path/to/secpatrol
SCAN_TARGET=/path/to/your/repo docker compose -f docker/compose.yaml up -d admin   # the admin only
# open http://127.0.0.1:8787  (another host port: SECPATROL_ADMIN_PORT=9000)
docker compose -f docker/compose.yaml logs admin                                   # its log
```

- First start: the log shows a one-time setup token (`SETUP-XXXX-XXXX`). Open the page, enter it and
  create the first admin. The token works once, expires after 30 minutes, and every start without an
  admin prints a new one (the old one stops working).
- Forgotten password: `docker compose -f docker/compose.yaml exec admin secscan admin reset-password --email
  <email>` asks for the new password twice and signs that admin out everywhere. This is an interim
  way: a reset from the sign-in page and a reset link sent by mail are planned.
- After 5 failed sign-ins (per email and per address) sign-in waits 60 seconds. Sessions end after 12 hours
  without use and 7 days after sign-in.
- Name the service: a bare `docker compose up` also starts the one-shot `secscan` scan and the
  `scheduler`, as before. They never scan the same profile as the admin: the crontab `scheduler` runs
  `/app/secscan.yaml`, the admin runs its own `p-*` profiles.
- Schedules (docs/specs/admin-schedule-and-external-store.md): each project has one schedule: **every day**,
  **every week** on a chosen weekday, or **manual only**, at a time in one time zone (default: that of the browser
  that makes it; summer time is followed). Set it in the wizard (default every day at 03:00) and change, pause
  or resume it on the project page. A due time that meets a running scan of the same project is left out and
  shown with its reason; a missed due time starts once after downtime if it is less than 24 hours old; scheduled
  scans due together run `SECPATROL_ADMIN_MAX_PARALLEL` (default 2) at a time. Each run keeps its report folder;
  the newest `SECPATROL_ADMIN_KEEP_RUNS` (default 30) runs of a project are kept and older ones are deleted.
  With many repositories (a queue longer than a night), scan them from CI instead.
- `GET /healthz` (no sign-in, no project data) answers JSON: `200 {"ok":true,"schedulerTickAgeSeconds":n}`,
  or `503` with `"reason":"scheduler_stalled"` (the timer has not ticked for 120 s) or
  `"state_write_failing"` (a schedule state file cannot be written). The compose healthcheck turns `unhealthy`
  on a `503`. Nothing restarts the admin; an operator or an outside monitor acts on it.
- The port is published on `127.0.0.1` only, and the service answers only requests whose `Host` is
  `localhost` or `127.0.0.1`. There is no TLS and no remote access in this version.
- The admin keeps its data under `/state/admin/` in the `secscan-state` volume, and runs on its own
  network `admin-net` that no other service joins. CI checks both rules on `docker/compose.yaml`.
- Profile names starting with `p-` are reserved for projects made in the admin UI; the admin warns in its
  log if your CLI config uses one.

### Show scans that ran elsewhere ("Scanned elsewhere", read only)

If CI already scans your repositories with `store.kind: git`, the admin can show those results next to its own
projects ([spec](docs/specs/admin-schedule-and-external-store.md)). `store-sync` copies the git store every 30
minutes with `secscan store pull`; the admin mounts the copy read-only. The git token goes to `store-sync` only.

```bash
export SECPATROL_REPORTS_REPO=acme/scan-results   # owner/name on github.com
export SECPATROL_REPORTS_TOKEN=...                     # read-only token (private repositories)
docker compose -f docker/compose.yaml -f docker/compose.external-store.yaml up -d admin store-sync
```

Optional: `SECPATROL_REPORTS_BRANCH` (default `main`), `SECPATROL_REPORTS_BRANCHES` (comma-separated globs such as
`state-*`), `SECPATROL_REPORTS_PATH_PREFIX` (default `secpatrol`), `SECPATROL_STORE_SYNC_MINUTES` (default 30).
A branch with a symlink or a submodule is refused; a branch that cannot be fetched keeps its previous copy, so its
results turn "not scanned recently" (2 days) instead of vanishing. The reason is in `docker compose logs store-sync`.

### Open the admin from other machines (view only, TLS only)

Opt-in, and only for an admin that runs no scanner (`SECPATROL_ADMIN_MODE=view`; ADR-0009 Amendment F). In view
mode the admin starts no scan and no scheduler; the wizard, Run now and schedule routes answer `409 view_only`.

```bash
export SECPATROL_ADMIN_ALLOWED_HOSTS=secpatrol.example.com   # set by you: the name people type
export SECPATROL_PROXY_SITE=secpatrol.example.com
docker compose -f docker/compose.yaml -f docker/compose.proxy.yaml up -d admin proxy   # add -f docker/compose.external-store.yaml for Scanned elsewhere
```

- `SECPATROL_ADMIN_ALLOWED_HOSTS` (host names, no ports or wildcards) and `SECPATROL_ADMIN_SECURE_COOKIE=1` are set
  by you (the override defaults the cookie to 1 and the mode to `view`); the admin refuses to start with the first
  unless the cookie is `1` and the mode is `view`. `SECPATROL_ADMIN_TRUSTED_PROXY` is set by the override to the
  proxy's fixed address; only requests from it may carry `X-Forwarded-For` (used as the sign-in rate-limit key).
- `proxy` (Caddy, TLS on host port 8443 by default, `SECPATROL_PROXY_PORT`) is the only other service on
  `admin-net`. Its certificate is Caddy's internal CA, or yours: files in `docker/proxy/certs/` and
  `SECPATROL_PROXY_TLS="/certs/fullchain.pem /certs/key.pem"`.
- The admin's own port stays on `127.0.0.1`. When the admin service itself is down nothing on screen can warn:
  watch `GET /healthz` from outside (view mode answers `{"ok":true,"mode":"view"}`).

## Supply chain & hardening

- Scanner binaries are downloaded at build time and verified against
  [`docker/checksums.txt`](docker/checksums.txt) with `sha256sum -c`; a mismatch
  fails the build. Python tools are pinned in
  [`docker/requirements.lock.txt`](docker/requirements.lock.txt), generated with
  `pip-compile --generate-hashes` and installed with `pip install
  --require-hashes`, so a tampered wheel fails the build.
- osv-scanner (v2.7.1) and safe-chain (1.5.30) are pinned by version and sha256 in the image, the scan
  action and the workflows.
- secpatrol's own dependency installs (`npm ci`, `pip install`, `pip wheel`) in the Dockerfile, the
  composite actions and the workflows run through that safe-chain binary, written out on each install
  line (`safe-chain npm ci --ignore-scripts`) after a `safe-chain-verify` check; nothing is left on
  `PATH` or in the runtime image. `install_guard` checks secpatrol's own workflows the same way, with 0
  findings.
- The base image is pinned by `@sha256` digest; the ZAP image is digest-pinned
  with add-on auto-update disabled.
- GitHub Actions in [`.github/workflows/`](.github/workflows/) are pinned by
  40-char commit SHA, and the scheduled workflow includes a **missed-run
  detector** (secondary to an external monitor; SDD §9).
- The runtime container runs as a non-root user (uid/gid `10001`) with a
  read-only root filesystem, dropped capabilities, and `no-new-privileges`. Scan
  targets are mounted read-only.

## Development & verification

Requires Node.js 22. To reproduce the test evidence from a fresh checkout:

```bash
npm ci                 # install pinned devDependencies (includes vitest)
npm run typecheck      # tsc --noEmit
npx --no-install vitest run   # unit + e2e suites (--no-install: never fetch a package from the registry)
```

If you set up safe-chain as in [On your own machine](#on-your-own-machine), this `npm ci` goes through safe-chain.

All tests run against built/compiled sources; the e2e suite executes
`dist/cli.js` (via `npm run build`) against the fixture repo in
`e2e-targets/vuln-repo`. Scanners missing from the host (e.g. semgrep outside
the container) are recorded as skipped, not failures.

## Documentation

- Design (SDD): [`docs/sdd/secscan-design.md`](docs/sdd/secscan-design.md)
- Architecture decisions: [`docs/adr/`](docs/adr/) (0001–0010)
- AWS audit role (permissions, and the checks left out on purpose): [`docs/aws-audit-role.md`](docs/aws-audit-role.md)

## License

[Apache License 2.0](LICENSE).

---

<a name="日本語"></a>

## 日本語

**secpatrol** は、自分のコードのセキュリティの問題をチェックし、前のチェックから**新しく見つかった問題だけ**を
知らせる道具です。前からある問題は、毎回は知らせません。既定の構成なら費用はかからず、自分の機械で動きます。

![管理画面のプロジェクトのページ。最後の実行と、その回に動いた検査と、重大度ごとの問題の数](docs/images/admin-ja-project.png)

> **secpatrol はオープンソースです。** ほしい機能・不具合・質問は [issue](https://github.com/EarthLinkNetwork/secpatrol/issues) で、直しは
> [pull request](https://github.com/EarthLinkNetwork/secpatrol/pulls) で、どんどん送ってください。[参加のしかた](#参加のしかた) も見てください。

### まずはここだけ（5 分ほど）

最初の検査に必要なのはここだけです。要るのは Docker（Engine 28 以上）と、5 GB ほどの空き容量です
（イメージが約 1.4 GB、最初の検査で取ってくる脆弱性の一覧が 2〜3 GB。Java の jar を含む repo ではさらに増えます）。

**1. 管理画面を起動する。** `/path/to/your/repos` を、自分のコードが入っているフォルダに替えて打ちます:

```bash
git clone https://github.com/EarthLinkNetwork/secpatrol.git
cd secpatrol
docker compose -f docker/compose.yaml pull admin    # ghcr.io の出来上がったイメージを取る（手元で作らない）
SCAN_TARGET=/path/to/your/repos docker compose -f docker/compose.yaml up -d admin
docker compose -f docker/compose.yaml logs admin    # 一度だけ使えるセットアップトークン SETUP-XXXX-XXXX が出る
```

イメージは `ghcr.io/earthlinknetwork/secpatrol:main` です（linux/amd64。Apple silicon の Mac では Docker が
x86 のまねで動かします）。新しい版にするときは、同じ `pull` と `up -d admin` をもう一度打ちます。
Apple silicon の Mac では、Intel 向けの image を変換しながら動かすため、サインインと管理者の作成に 1 分ほどかかることがあります。

**2. 管理者を作る。** <http://127.0.0.1:8787> を開き、セットアップトークン・名前・メールアドレス・パスワードを入れて、
**管理者を作成してサインイン** を押します。

**3. プロジェクトを追加する。** **プロジェクトを追加** を押します。**プロジェクト ID**（英小文字・数字・ハイフン。たとえば `my-app`）を入れ、
**検査対象ディレクトリ内のローカルのパス** を選び、`SCAN_TARGET` の中のフォルダの名前（たとえば `my-app`）を入れて
**次へ** を押します。次の画面で **コンポーネントを検出** を押すと、コードの言語を見つけて、何を検査するかを選んでくれます。
**スケジュール** の画面まで **次へ** を押し、**毎日** のまま進めます（ブラウザのタイムゾーンの 03:00。あとでプロジェクトの
ページからいつでも変えられます）。最後の画面まで **次へ** を押します。

<p>
<img src="docs/images/admin-ja-wizard-source.png" width="49%" alt="プロジェクトを追加の手順 1。プロジェクト ID とフォルダ">
<img src="docs/images/admin-ja-wizard-scope.png" width="49%" alt="プロジェクトを追加の手順 3。コードに合わせて選ばれた検査の範囲">
</p>

**4. 結果を見る。** **作成したらすぐに最初の検査を実行する** を入れたまま **プロジェクトを作成** を押します。検査が終わると、
プロジェクトのページに重大度ごとの問題の数と、問題の一覧が出ます（上の画像）。あとで **今すぐ実行** を押すと、前の検査から
新しく見つかった問題にだけ **新規** の印が付きます。

これで終わりです。**毎日の検査が動いています。** 管理画面の service が動いている間（`docker compose -f
docker/compose.yaml up -d admin`）、**スケジュール** の画面で決めた時刻に、すべてのプロジェクトの検査を管理画面が自分で始めます。
crontab の行も、ほかのコンテナも要りません。その時刻にコンピューターが止まっていたら、service が戻った時に、見逃した検査を
1 回だけ始めます（遅れが 24 時間より短い時）。プロジェクトが 2 日より長く（毎週のスケジュールなら 8 日より長く）検査されていないと、
画面が知らせます（**最近検査していないもの** のカードと、プロジェクトのページの上の警告）。

これは管理画面の service が動いていることが前提です。止まっている間は、画面は何も知らせられません。外の監視から
`GET /healthz` を見てください（[管理画面](#管理画面)）。secpatrol にその監視は付いていません。

ほかはすべて任意で、どれも**同じ検査を動かす別の方法**です（やらなければならない手順ではありません）。命令での使い方、
crontab の `scheduler`（`/app/secscan.yaml` を回します。管理画面で作ったプロジェクトは回しません）、GitHub Actions、通知、設定。
[ほかの使い方](#ほかの使い方任意) を見てください。


### できること

- **多数のスキャナを一つの正規化結果に。** 静的解析（Semgrep）、秘密情報検出
  （gitleaks）、依存関係の脆弱性（lockfile に応じて npm / pnpm / yarn audit を自動選択し、
  Trivy の lockfile 検出件数と突き合わせ。audit が 0 件で Trivy が検出した場合は偽陰性の
  警告をレポートに出力）、IaC の設定ミス（Checkov /
  Trivy config）、GitHub Actions 監査（zizmor）、lockfile の中の悪いと知られている部品（osv-scanner）、
  safe-chain の守りが無い CI の install（install_guard。[install のときの供給網の攻撃](#install-のときの供給網の攻撃) を参照）、
  任意で DAST（ZAP / nuclei）。全ツール
  の出力を一つの finding モデルに正規化し、重複排除します。
- **ノイズではなく差分。** 毎回前回のベースラインと比較し、`new` / `continuing` /
  `resolved` を提示します。
- **使っている場所へ通知。** 新規指摘は既定で **GitHub issue** を起票・更新します。
  今送れるのは GitHub issue だけです。Slack・email・DefectDojo は設定の項目だけで、送る処理は
  まだ無く、実行すると `skip-unconfigured` と出ます。
- **任意の AI 再検証。** 誤検知を減らすための AI レイヤ（ADR-0005）。**既定は OFF
  ($0)**。プロバイダ切替に対応し、ローカル LLM エンドポイントも使えます。
- **サプライチェーン固定。** 各スキャナは版 **かつ** sha256 チェックサムで固定、ベース
  イメージは digest 固定、GitHub Actions は commit SHA 固定（ADR-0002）。コンテナは
  **非 root** で動作します。

### 参加のしかた

secpatrol はオープンソースです。ほしい機能、見つけた不具合、分かりにくい所があれば、遠慮なく [issue](https://github.com/EarthLinkNetwork/secpatrol/issues) で
知らせてください。直す pull request も大歓迎です（小さな直しでも構いません）。送る前に
`npm ci && npm run typecheck && npx --no-install vitest run` を流してください（[自分の機械でも](#自分の機械でも)の手順で safe-chain を入れていれば、`npm ci` は safe-chain を通ります）。secpatrol そのもののセキュリティの穴は、公開の issue
ではなく [SECURITY.md](SECURITY.md) の方法で知らせてください。

### サポートと免責

設定が分からない時や、有償のサポートを受けたい時は、[お問い合わせのフォーム](https://www.eln.ne.jp/contact)からご連絡ください。
チェックで見つかった問題を直す必要がある時は、プログラムの修正のご依頼も受け付けています。

secpatrol は Apache License 2.0（[LICENSE](LICENSE)）で提供しています。secpatrol を使ったことで起きた問題について、
作者の EarthLink は責任を負いません。
検査してよいのは、自分の物か、検査の許可をもらったコード・サイト・クラウドのアカウントだけです。

### ほかの使い方（任意）

最初の検査には、この節は要りません。命令での使い方、管理画面を使わない Docker での検査、毎日の検査を書いています。

#### 命令で使う（`secscan init` の wizard）


**1. 入れる**（Node.js 22 以上）:

```bash
git clone https://github.com/EarthLinkNetwork/secpatrol.git
cd secpatrol && npm ci && npm run build && npm link   # `secscan` の命令が使えるようになる
```

**2. wizard で設定を作る。** リポジトリを見て、合う無料の検査の道具を選び、そのまま使える `secscan.yaml` を書きます:

```bash
cd /path/to/your/repo
secscan init          # いくつかの質問に答える（Enter で推奨の答え）
```

osv_scanner と install_guard は聞きません。`secscan.yaml` にその key を書かないので、どちらも既定で動きます（init の後で repo に初めて workflow や lockfile ができた時も動きます）。`osv-scanner` のプログラムが無ければ、osv_scanner は注記を付けて飛ばします。止める時は `scanners:` の下に `osv_scanner: { enabled: false }` か `install_guard: { enabled: false }` を書きます。

**3. 検査して、結果を見る:**

```bash
secscan run                                                              # 結果は ./secscan-out
secscan dashboard --store .secscan-state --out secscan-out/dashboard.html  # ブラウザで開く
```

次に `secscan run` を流すと、前回から**新しく出たもの**だけを知らせます。

検査の道具（Semgrep・gitleaks・Trivy・zizmor・Checkov・osv-scanner）は別のプログラムです（install_guard は secpatrol の中で動きます）。入っていない物と、CI と自分の機械に safe-chain を入れる案内は `secscan init` が出します（[install のときの供給網の攻撃](#install-のときの供給網の攻撃)）。入れずに使うなら、全部を版と checksum で固定して入れた Docker の image を使います。次の命令は、自分の repo ではなく **secpatrol を clone した dir で**打ちます。image は wizard が書いた `secscan.yaml` ではなく、自分の設定 `docker/secscan.yaml`（mount した `/scan/target` を検査する）を使います:

```bash
cd /path/to/secpatrol
SCAN_TARGET=/path/to/your/repo docker compose -f docker/compose.yaml run --rm secscan       # 1 回だけ
SCAN_TARGET=/path/to/your/repo docker compose -f docker/compose.yaml up -d scheduler        # 毎日
docker compose -f docker/compose.yaml run --rm dashboard                                    # dashboard
# 結果は Docker の volume `secscan-out` の中にあるので、ページを取り出して開く:
docker compose -f docker/compose.yaml run --rm --entrypoint cat dashboard /scan-out/dashboard.html > dashboard.html
```

image は `ghcr.io/earthlinknetwork/secpatrol:main` の出来上がった物を使います（`docker compose -f docker/compose.yaml pull` で取る・新しくする）。
この clone から自分で作りたいときは、`up` や `run` に `--build` を付けます。ただし時間がかかります（重い Mac で 40 分以上。Apple silicon ではさらに遅い）。
版を 1 つに固定したいときは、`SECPATROL_IMAGE=ghcr.io/earthlinknetwork/secpatrol:sha-<12 桁>` か digest を指定します。

Docker では、`SECPATROL_ISSUE_TOKEN` がある時だけ、`docker/secscan.yaml` の仮の repo に issue を送ります（無ければ送らない）。token を入れる前にその file を直します。

**GitHub Actions で毎日回す:** `secscan init --actions` で `.github/workflows/secpatrol.yml`（secpatrol の最新の commit に固定）も書きます。`secscan.yaml`・workflow・`.gitignore` を commit して push すると、毎日検査します。新しい指摘を GitHub の issue にもできます（wizard が聞きます。既定は no で、`--yes` の時は `--issues` を付けます。issue は repo を読める人全員に見えます）。**public の repo では** `state` の branch に入る baseline と報告の全文も公開されるので、`--actions` は使わず、**private** の reports repo を作り、そこで [examples/github-actions](examples/github-actions/README.md) の `external-central-scan.yml` を回します。public の repo は `target.repo.url` で読むだけで、baseline・報告・issue は private の repo に入ります（wizard も同じ注意を出します）。既にある file は `--force` が無いと上書きしません。たくさんの repo を 1 か所から検査する形は [examples/github-actions](examples/github-actions/README.md) にあります。

### 終了コード

`0` = 新規指摘なし / `1` = 新規指摘あり / `2` = エラー。`--exit-zero-on-findings` を
付けると `1`→`0` になります（スケジューラが指摘で停止しないため。ゲートは通知層の役割）。

### 実行の履歴

毎回の実行は、baseline（`latest.json`）の隣に小さな記録を残します（手元の state の
folder か、private な git の保存先。git では baseline と同じ commit に入ります）。

- `<profile>/history.md` — 1 回 1 行の表（新しい順）。status、新規・継続・解消・無視の件数、
  開いている指摘・新規・baseline の重大度別の件数（baseline は、失敗・skip した検査器から引き継いだ
  指摘も数える）、検査器の実行・skip・失敗と、その決まった分類。GitHub の画面でそのまま読めます。
- `<profile>/runs/index.json` — 同じものを dashboard 向けに（`{ schema, profile, runs: [...] }`）。
- `<profile>/runs/<時刻>.json` — 1 回分の記録。直近 90 回を残します。

記録には件数・検査器の名前・決まった分類だけが入り、指摘の題・path・rule id・理由の文（検査器の
stderr を含みうる）・秘密の値は入りません。詳細は各回の `reports/` と run の log にあります。
履歴の書き込みに失敗しても、baseline の保存は止めません。

### 対応の状態（0 に向かっているか）

穴になっている指摘ごとに、直す task を `.secscan-remediation.yaml`（ignore の file の隣・`--remediation-file`
で変えられる）に登録します。毎回の検査が、保存した baseline について次を数えます: **穴**（無視していない
もの）・**対応中**（task あり）・**未着手**（task なし）・**停滞**（`due` を過ぎた、または `since` から 3 時間を
超えて解消していない）・**受け入れ**（ignored）・**修正できた累計**・**見つかった累計**。`history.md` の先頭に 1 行の見出し
（0 件 / 0 に向けて対応中 / 停滞 / 未着手あり）が出ます。検査器が失敗・skip した回は 0 件と言わず、見出しには
いつの時点かが必ず出ます（2 日より古ければ信用しない）。詳しくは ADR-0007。

### 受け入れ（ignore の file）

`.secscan-ignore.yaml`（`--ignore-file` で変えられる）に、受け入れる指摘を書きます。どの規則も `reason`
と `expires` が必須で、書き方は 3 つです。

- `fingerprint:` — 1 件だけ。
- `match: { ruleId, path }` — その種類の、その path（完全一致）。
- `match: { ruleId, pathGlob }` — その種類の、型に当たる全部の path（AWS では resource の ARN）。`*` は
  `/` と `:` を含む任意の文字で、ほかの文字はそのまま一致します。`expires` は必須で `null` は不可、
  180 日以内に限ります。account ID は型にせずそのまま書きます。remediation の file では使えません。
  resource を持たない指摘（account 単位の確認）の path は ARN ではないので、ARN の型には当たりません。

受け入れた指摘も baseline に残るので、期限が切れると穴に戻ります。`history.md` の見出しには、型で受け入れた
件数・修正の task があるのに受け入れた件数・14 日以内に期限が切れる型の規則の数も出ます。例は
`examples/ignore/`、詳しくは ADR-0004 Amendment 5。

### 置き場ごと外す（`exclude_paths`）

試験用のデータ・脆弱性の教材・取り込んだ他者のコードは、わざと弱いか、自分では直さない物です。指摘を 1 件ずつ受け入れる代わりに、
`secscan.yaml` の profile に置き場を書きます。

```yaml
profiles:
  default:
    target:
      exclude_paths:
        - glob: e2e-targets/*
          reason: end-to-end 試験用のわざと弱い対象
        - glob: tests/fixtures/*
          reason: 試験データの偽の秘密と道具の出力例
```

- 最初のディレクトリは書き切り、あとは `*`（`/` を含む任意の文字・大文字小文字は区別）で書きます。`e2e-targets/*` は可。
  `*.ts`・`src*`・`*test*`・`*/x`・頭の `/` や `./`・`..`・`\`・`/` の無い glob は `secscan validate` が断ります。50 行まで。
  `reason` は必須（1 行・200 字まで）。
- 当たるのは repo を読む検査器（semgrep・gitleaks・trivy・checkov・zizmor・npm audit・osv-scanner・install_guard）だけです。prowler・ZAP・nuclei の指摘は外しません。
- 一覧は自分の `secscan.yaml`（か管理画面の project）からだけ読みます。検査される repo の中の file は読みません
  （そこに push できる人が指摘を隠せてはいけないため）。
- 外した指摘も baseline と報告に残ります（報告の `Excluded paths`: glob ごとの件数・新しい件数・重さ別の数。0 件の glob も出ます）。
  穴にも通知にも入らず、exit code 1 にもなりません。glob を消すと、元の初見の日付のまま戻ります。
  外した置き場の中の新しい指摘は、ほかでは知らされません。報告の `New` の列を見てください。

外した件数が、repo を読む検査器の指摘の半分を超えると、報告がそう知らせます。

### install のときの供給網の攻撃

悪い部品（パッケージ）は、入れた時に害をなします。入れる時に install script がその機械の上で動くからで、CI の runner も同じです。
これを見る検査が 2 つあり、実際に止めるのは [safe-chain](https://github.com/AikidoSec/safe-chain)（オープンソース・$0）です。
2 つの検査は既定で ON です（[この版に上げる時](#この版に上げる時) を見てください）。

#### `install_guard`: safe-chain を通さない CI の install

`.github/workflows/*.yml|yaml`、そこから `uses: ./<dir>` で呼ぶ composite action、`.github/actions/**/action.yml|yaml`
と root の `action.yml|yaml` を読みます（GitHub Actions だけ）。safe-chain の守りが無いまま部品を入れている job
（か composite action）があれば、1 job に 1 件、`install-without-safe-chain`・重さ medium で指摘します。指摘は最初の
守られていない install の行を指し、直し方を文に入れます。secpatrol の中で動くので、別に入れるプログラムはありません。

- **install と数える命令:** `npm ci|install|i|add` と、npm での同じ命令の別名（`install-test`・`it`・`install-ci-test`・
  `cit`・`clean-install`、npm が受け付ける略し方や綴り違いの `in`・`inst`・`isntall` など）・`pnpm install|i|add`・
  `yarn`（subcommand 無し・`install`・`add`）・`bun install|i|add`・`pip`/`pip3`/`python -m pip` の
  `install|wheel|download`・`uv pip install|sync`・`uv sync|add`・`poetry install|add`・`pipx install`・`pdm install|add`。
- **守りと数える形（推奨）:** install の行そのものが `safe-chain`（か `aikido-<pm>`）で始まる形。例:
  `"$RUNNER_TEMP/safe-chain/safe-chain" npm ci`。`PATH` には何も残しません。
- **注意して使う形:** 同じ job の前の step で `safe-chain setup-ci`（か公式の `install-safe-chain.sh --ci`・
  `uses: aikidosec/safe-chain`）を走らせる形。その step が別の step に分けてあり、`if:` も `continue-on-error: true` も無く、
  install との間に `PATH` を変えうる step が無い時だけ数えます。`PATH` を変えうる step は、actions/checkout・
  upload-artifact・download-artifact・github-script 以外の `uses:` 全部（`uses: ./<dir>` の composite action は、その中の
  step で判断します）と、文字に `GITHUB_PATH` か `GITHUB_ENV` を含む `run:`（読むだけでも）です。
  なので setup-ci は全部の `setup-*` の後、install の直前に置きます。path で呼ぶ道具（`/opt/venv/bin/pip`・
  `./node_modules/.bin/…`）は、推奨の形の時だけ守られていると数えます。この形は目安として数えるだけです。
  setup-ci の shim を抜ける書き方（`sudo`・`poetry run`／`uv run`／`conda run`・alias・shell の関数・`hash -p` など）は
  限りなくあり、install_guard はそれを見つけません。確実なのは上の推奨の形（明示して包む形）だけなので、そちらを使います。
- **指摘が指す行:** `uses: ./<dir>` で呼んだ composite action の中の install は、呼んだ側の `uses:` の行を指し、
  文に中の場所（`(inside <file>:<line>)`）を添えます。
- **`partial`・`failed` になる時:** YAML として壊れた workflow・action の file は検査せず、注記に名前を出して
  `partial` にします。1 MB を超える file があるか、workflow と action の file が 200 を超えると `failed` にします
  （最後まで見られなかった検査を、指摘 0 とは言いません）。symlink は読まず、注記に名前を出します。
  `.github/workflows` の下の symlink と、`.github/actions` の下の名前が `action.yml|yaml` の symlink・dir を指す symlink は
  `partial` にもします。`.github/actions` の下のそれ以外の symlink（JS action の `node_modules/.bin` など）は名前を出すだけです。

直し方は、secpatrol が自分の install でしているのと同じです。safe-chain の binary を版と sha256 で固定して取り、
動くことを先に確かめてから、install を包みます。

```yaml
      - name: fetch safe-chain (pinned, sha256-checked)
        shell: bash
        env:
          SAFE_CHAIN_VERSION: '1.5.30'
          SAFE_CHAIN_SHA256: ad551abb1d6450150a2687f3e8f72c1d584a7d6f436c911956cba9a2005fdc42
        run: |
          set -euo pipefail
          mkdir -p "$RUNNER_TEMP/safe-chain" && cd "$RUNNER_TEMP/safe-chain"
          curl -fsSL -o safe-chain \
            "https://github.com/AikidoSec/safe-chain/releases/download/${SAFE_CHAIN_VERSION}/safe-chain-linuxstatic-x64"
          echo "${SAFE_CHAIN_SHA256}  safe-chain" | sha256sum -c -
          chmod 0755 safe-chain
      - name: install dependencies through safe-chain
        shell: bash
        run: |
          set -euo pipefail
          "$RUNNER_TEMP/safe-chain/safe-chain" npm safe-chain-verify   # 動かなければここで止まる
          "$RUNNER_TEMP/safe-chain/safe-chain" npm ci --ignore-scripts
          # venv の pip は、この命令の間だけ venv を PATH の先頭に
          PATH="$PWD/.venv/bin:$PATH" "$RUNNER_TEMP/safe-chain/safe-chain" pip install -r requirements.txt
```

この例は x64 の Linux の runner 用です（`safe-chain-linuxstatic-x64` と `sha256sum`）。ほかの runner では、release に
ある別の file（`safe-chain-linuxstatic-arm64`・`safe-chain-macos-arm64` など）と、その sha256（同じ版の
`install-safe-chain.sh` の `SHA256_*`）を使います。例の `npm ci --ignore-scripts` は部品の install script も止める形です。
`postinstall` が要る部品（esbuild・sharp など）があるなら、`--ignore-scripts` を外します。

binary の file の名前は `safe-chain` のままにし、install の行には path をそのまま書きます（検査は命令の名前で見るため）。
safe-chain は公開から 48 時間たっていない版を止めるので、lockfile の版を上げた直後の CI は、48 時間たつまで落ちることがあります。
ただし急ぎの CVE を直す版は、Aikido が悪い物でないと確かめたうえで、この待ちを免除されます（safe-chain の README）。
悪い部品の一覧（feed）に届かない時は、何も入れずに落ちます（入れないほうを選ぶ）。

#### `osv_scanner`: lockfile の中の、悪いと知られている部品

[osv-scanner](https://github.com/google/osv-scanner) v2.7.1 が repo の lockfile（`package-lock.json`・`yarn.lock`・
`pnpm-lock.yaml`・`poetry.lock`・`requirements.txt`・`go.mod`・`Cargo.lock` など）を読み、**悪いと知られている**部品
（`MAL-` の id・重さ critical）だけを指摘します。穴が知られている部品（GHSA・CVE）は trivy_fs と npm audit に任せます。
同じ悪い npm の部品が、そちらにも GHSA として出ることがあります。

- **外に出さない。** `--offline --no-resolve` で動くので、依存の一覧は機械の外に出ません。lockfile が使う言語の種類
  （ecosystem）ごとに OSV の DB（npm と PyPI で約 250 MB）を `osv-vulnerabilities.storage.googleapis.com` から取り、
  毎回新しい版が無いかを確かめます。なので、そこに届かない所では検査は**失敗**になります（0 件とは言いません）。
- **DB の置き場**は、`OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY` を設定していればそこ、無ければ `$XDG_CACHE_HOME/osv-scanner`、
  それも無ければ `~/.cache/osv-scanner` です。Docker の image は `/osv-cache`（`docker/compose.yaml` の volume）に置きます。
- **repo の側では外す物を決められない:** repo の `.gitignore` と `osv-scanner.toml` は読みません（ADR-0010）。
- **読めない lockfile があると失敗にします。** その分が黙って抜けるためです。わざと壊れた file（試験のデータ）なら、
  [`exclude_paths`](#置き場ごと外すexclude_paths) でその置き場を外すと、失敗にせず file の名前を注記に出します。
  読める lockfile が無い repo は、注記つきで「回った（ran）」になります（symlink の lockfile は読みません）。
- **入れ方:** Docker の image には入っています。scan action は `install-scanners: 'true'` で入れます。ほかの所では
  [v2.7.1 の release](https://github.com/google/osv-scanner/releases/tag/v2.7.1) から `osv-scanner_linux_amd64`
  （か自分の機械に合う file）を取り、release の checksum と照らしてから、`osv-scanner` の名前で `PATH` に置きます。
  設定に key を書いておらず osv-scanner も入っていない時は、注記つきで飛ばします。`osv_scanner: { enabled: true }` と
  書いた時に入っていなければ失敗です。

#### 自分の機械でも

上の検査が見るのは repo だけです。開発する人は自分の機械でも部品を入れますが、そこに safe-chain があるかは検査では
分かりません。自分で入れてください（macOS か Linux。Windows は safe-chain の README を見てください）。版を固定した
install script を使います。script は、先に npm・Volta・nvm で入れた safe-chain があればそれを消してから、binary の
sha256 を確かめ、`safe-chain setup` を走らせて、shell の
package manager（npm・yarn・pnpm・pip など）が safe-chain を通るようにします。

```bash
curl -fsSL -o install-safe-chain.sh \
  https://github.com/AikidoSec/safe-chain/releases/download/1.5.30/install-safe-chain.sh
less install-safe-chain.sh        # 先に中身を読む
sh install-safe-chain.sh          # ~/.safe-chain/bin に入れて `safe-chain setup` を走らせる
# 新しい terminal を開いてから:
npm safe-chain-verify             # safe-chain が効いていると出る
npm install safe-chain-test       # 無害な試験用の部品。safe-chain が止めれば正しい
```

`npm install safe-chain-test` が止まらない時は、shell がまだ safe-chain を使っていません（新しい terminal を開くか、
`safe-chain setup` をもう一度走らせます）。

#### この版に上げる時

`osv_scanner` と `install_guard` は既定で ON です。profile に書いていない時は、repo を読む検査（semgrep・gitleaks・
trivy_fs・npm_audit・zizmor・checkov・trivy_config）が 1 つでも ON の時だけ ON になります。AWS だけ・DAST だけの
profile が勝手に repo を読み始めることはありません。

- **上げた後の最初の回**は、2 つの検査が見つけた物を `new` として出し、exit `1` で終わります。secpatrol が黙って
  baseline に入れることはしません。
- 回したくない時は、profile の `scanners` に `osv_scanner: { enabled: false }`・`install_guard: { enabled: false }` と
  書きます。回したまま個々の指摘を認める時は、[受け入れ](#受け入れignore-の-file) か
  [`exclude_paths`](#置き場ごと外すexclude_paths) を使います。
- osv-scanner が入っておらず key も書いていない所では、`osv_scanner` は失敗ではなく注記つきの「飛ばした（skipped）」になります。

#### この 2 つの検査が約束しないこと

- `install_guard` が見るのは GitHub Actions だけです。GitLab CI などほかの CI・Dockerfile・Makefile・shell script は
  見ません。`run:` の文字を照らすだけなので、script の中の install（`run: ./install.sh`）や変数で組み立てた命令は
  見つけられません。逆に、動かない install の語（`echo` の中など）を指摘することがあります（受け入れで外します）。
- 自分で install する `uses:` の action（cypress-io/github-action・pnpm/action-setup の `run_install` など）の中、
  ほかの repo の action や reusable workflow の中、その場で取って動かす命令（`npx`・`pnpm dlx`・`yarn dlx`・`bunx`・`uvx`・
  `pipx run`）は見ません。
- `safe-chain setup-ci` の形は目安として守りと数えるだけで、その shim を抜ける書き方は見つけません。例: setup-ci の後の
  `sudo pip install x`・`sudo -E npm ci`・`su runner -c "npm ci"`・`poetry run pip install x`・`uv run pip install x`・
  `conda run -n e pip install x`・`pipenv run …`・`hatch run …`・`alias npm=…`・`npm` という名の shell の関数・
  `hash -p /usr/bin/npm npm`・setup-ci と同じ step で venv の `bin` を `$GITHUB_PATH` に書く形・`PATH=/opt/x:$PATH bash -c "npm ci"`。
  確実なのは install そのものを `safe-chain npm ci` のように明示して包む形だけです。
- cache から戻した部品（`setup-*` の `cache:`・`actions/cache`）は、守りのある job でも safe-chain を通りません。
- `osv_scanner` が見るのは lockfile にある依存だけで、OSV の DB に載った悪い部品だけです。出たばかりの物を止めるのが
  safe-chain の役目です。その safe-chain も Aikido の一覧に頼っていて、一覧に無い物は止めません。
- 開発する人の機械に safe-chain が入っているかは、repo からは確かめられません。

### 画面（dashboard）

`secscan dashboard` は、store の全 profile を 1 つの**静的な HTML の file** にまとめます。
profile ごとの見出し（穴・受け入れ・直った・停滞・新規）と日ごとの推移、全検査器の状態（回った・
一部の範囲を見られなかった・飛ばした・失敗・設定で止めている・実装が無い・記録が無い。隠さない）、
指摘の一覧（profile・検査器・種類ごとのまとめ、絞り込み、ページ分け）、受け入れの規則と期限を出します。
サーバも DB も要らず、画面は外へ通信しません（CSP で browser の側でも止めます）。file を開くだけで
見られ、費用は **$0** です。

一番上で、資料の 12 検査を判定します:
<!-- documented-checks:ja -->
`gitleaks`・`semgrep`・`trivy_fs`・`npm_audit`・`zizmor`・`checkov`・`trivy_config`・`prowler`・`zap`・`nuclei`・`osv_scanner`・`install_guard`。
「報告された抜け無しで回った」と出すのは、その検査器を有効にした全部の profile で、最新の回が 2 日
以内・失敗も飛ばしも無い・見られなかった範囲が 0・検査の数が 0 でない時だけです。それ以外は理由を
付けて「回っていない」か「不明」と出します。region・URL・path の設定が十分か（全範囲か）は確かめません。

```bash
secscan dashboard --store ./.secscan-state --out dashboard.html      # folder store（state_dir）
git clone --depth 1 --branch state https://github.com/<you>/<reports-repo>.git store
secscan dashboard --store store/secpatrol --out dashboard.html       # git store（<path_prefix>）
docker compose -f docker/compose.yaml run --rm dashboard             # volume secscan-out の中の dashboard.html へ（通信なし。取り出しは上の始め方の cat の行）
```

`--profile <名前...>`（一部の profile だけ。画面に「一部の profile だけで判定」と出る）、
`--max-findings <n>`（埋め込む指摘の上限・既定 50,000。超えると profile ごとに均等に配り「n 件中 m 件」
と出す。件数は常に全件で数える）、`--mask-ids`（下）。複数の repo の state は、`<profile>` の dir を
1 つの dir に並べれば 1 つの画面になります。GitHub Actions では private な repo の artifact に上げてください。

> **この画面を公開の場所に置かないでください。** 脆弱性の詳細（場所・種類・受け入れの理由）が
> 入っています。`--mask-ids` は識別子（path・URL・fingerprint・ARN の account と resource・task の URL・
> 受け入れの理由）を使い捨ての鍵の印に置き換え、message と AI の note を落としますが、どの種類の
> 穴が何件あるかは分かります。

秘密: 画面にも報告と同じ決まり（ADR-0006）を効かせます。検査器の `raw` は入れず、飛ばし・失敗の理由は
種類と secpatrol が書いた前半だけを出します（検査器の stderr は CI の log で見てください）。ADR-0008。

### 管理画面

命令行を使わない人のための web の管理画面です（[仕様](docs/specs/admin-ui-min.md)）。この版にあるのは、最初の
管理者の作成・sign-in と sign-out・**プロジェクトを追加** の wizard（source → 見つけた言語 → 何を検査するか →
確認 → 作成）・画面からの検査、**決めた時刻の自動の検査**・重大度ごとの件数と新規/既存の印の付いた指摘の一覧の
ページです。利用者の追加・資格情報の保存・自由な cron 式・指摘の消し込み・報告書はまだありません。検査は当面、管理画面の
service の子 process で走ります（ADR-0009 Amendment E）。**secpatrol を clone した dir で**打ちます:

```bash
cd /path/to/secpatrol
SCAN_TARGET=/path/to/your/repo docker compose -f docker/compose.yaml up -d admin   # 管理画面だけ
# http://127.0.0.1:8787 を開く（host の port を変えるなら SECPATROL_ADMIN_PORT=9000）
docker compose -f docker/compose.yaml logs admin                                   # log
```

- 初めて起動すると、log に一度だけ使えるセットアップトークン（`SETUP-XXXX-XXXX`）が出ます。画面を開いて入力し、
  最初の管理者を作ります。トークンは 1 回だけ使え、30 分で切れます。管理者がいないまま起動するたびに新しいものが
  出て、前のものは使えなくなります。
- パスワードを忘れたら `docker compose -f docker/compose.yaml exec admin secscan admin reset-password --email
  <email>` で、新しいパスワードを 2 回聞かれます。その管理者の session は全部切れます。これは暫定の
  方法で、sign-in の画面からのリセットと、mail で送るリセットの link を予定しています。
- sign-in に 5 回失敗すると（メールアドレスごと・接続元ごと）60 秒待ちになります。session は 12 時間使わないか、
  sign-in から 7 日で切れます。
- service の名前を付けて起動します。名前を付けない `docker compose up` は、今まで通り 1 回だけの検査 `secscan` と
  `scheduler` も起動します。両者が同じ profile を検査することはありません。crontab の `scheduler` は
  `/app/secscan.yaml` を、管理画面は自分の `p-*` の profile を回します。
- スケジュール（docs/specs/admin-schedule-and-external-store.md）：プロジェクトごとに 1 つ。**毎日**・曜日を選ぶ**毎週**・
  **手動のみ**のどれかを、1 つのタイムゾーンの時刻で決めます（既定は作ったブラウザのタイムゾーン。夏時間に合わせます）。
  wizard で決め（既定は毎日 03:00）、プロジェクトのページで変更・一時停止・再開します。同じプロジェクトの検査が動いている
  最中に来た時刻は見送り、理由つきで画面に出ます。止まっていた間に過ぎた時刻は、24 時間より古くなければ 1 回だけ始めます。
  同じ時刻に重なった検査は `SECPATROL_ADMIN_MAX_PARALLEL`（既定 2）ずつ走ります。各回の報告のフォルダは残り、プロジェクトごとに
  新しい `SECPATROL_ADMIN_KEEP_RUNS`（既定 30）回分だけ残して古いものは消します。repo が多くて一晩で終わらない時は、CI で検査してください。
- `GET /healthz`（sign-in 不要・プロジェクトのデータなし）は JSON で答えます：`200 {"ok":true,"schedulerTickAgeSeconds":n}`、
  または `503` と `"reason":"scheduler_stalled"`（timer が 120 秒 tick していない）か `"state_write_failing"`
  （schedule の状態の file を書けない）。compose の healthcheck は `503` で `unhealthy` になります。管理画面を再起動する
  仕組みはありません。運用する人か外の監視が対応します。
- port は `127.0.0.1` にだけ公開し、`Host` が `localhost` か `127.0.0.1` の要求にだけ答えます。この版には TLS も
  外からの接続もありません。
- 管理画面のデータは volume `secscan-state` の `/state/admin/` に置き、他の service が入らない専用の network
  `admin-net` で動きます。この 2 つは CI が `docker/compose.yaml` で確かめます。
- `p-` で始まる profile の名前は管理画面で作った project のために取ってあります。CLI の設定が使っていると、
  管理画面が log で注意します。

#### ほかの場所で検査した結果を見る（「ほかの場所で検査したもの」・見るだけ）

CI がすでに `store.kind: git` で検査しているなら、管理画面の自分の project の隣にその結果を出せます
（[仕様](docs/specs/admin-schedule-and-external-store.md)）。`store-sync` が 30 分ごとに `secscan store pull` で
git store を写し、管理画面はその写しを読み取り専用で見ます。git の token は `store-sync` にだけ渡します。

```bash
export SECPATROL_REPORTS_REPO=acme/scan-results   # github.com の owner/name
export SECPATROL_REPORTS_TOKEN=...                     # 読み取り専用の token（非公開の repository 用）
docker compose -f docker/compose.yaml -f docker/compose.external-store.yaml up -d admin store-sync
```

symlink や submodule を含む branch は受け取りません。取れなかった branch は前の写しを残すので、結果は消えずに
「しばらく検査されていません」（2 日）になります。理由は `docker compose logs store-sync` に出ます。

#### 別のパソコンから管理画面を開く（見るだけ・TLS のみ）

任意の設定で、検査を動かさない管理画面（`SECPATROL_ADMIN_MODE=view`）にだけ使えます（ADR-0009 Amendment F）。
view mode では検査も定期実行も始めず、wizard・「今すぐ実行」・スケジュールの route は `409 view_only` を返します。

```bash
export SECPATROL_ADMIN_ALLOWED_HOSTS=secpatrol.example.com   # あなたが決める: 人が打つ名前
export SECPATROL_PROXY_SITE=secpatrol.example.com
docker compose -f docker/compose.yaml -f docker/compose.proxy.yaml up -d admin proxy
```

- `SECPATROL_ADMIN_ALLOWED_HOSTS` は host 名（port や `*` なし）で、`SECPATROL_ADMIN_SECURE_COOKIE=1` と
  `SECPATROL_ADMIN_MODE=view` が揃わないと管理画面は起動を断ります（override は cookie を 1、mode を `view` に既定）。
  `SECPATROL_ADMIN_TRUSTED_PROXY` は override が proxy の固定の address に設定し、その address からの要求だけが
  `X-Forwarded-For` を使えます（sign-in の回数制限の key になります）。
- `proxy`（Caddy・host の port は既定 8443）だけが `admin-net` に入ります。証明書は Caddy の内部 CA か、
  `docker/proxy/certs/` に置いたあなたの file（`SECPATROL_PROXY_TLS="/certs/fullchain.pem /certs/key.pem"`）です。
- 管理画面そのものが止まっている時は画面では知らせられません。外から `GET /healthz` を見てください。

### 設定と秘密情報

- **秘密情報はファイルに保存しません。** `_env` で終わる項目は環境変数の **名前** を
  保持し、値は実行時に環境から読みます。
- **対象は allowlist 方式（ADR-0003・既定拒否）。** ローカル以外を検査するには
  `allow_non_local: true` と `reason`、未来の `expires`、`hosts` への登録が必要です。
  この fail-closed チェックは DAST 通信の前に実行されます。
- **レポート／ベースラインの保存先（`store.kind`）。** 実行間でレポートと差分の
  ベースラインをどこに置くか。`local`（既定）はローカルのファイルシステム
  （`report.out_dir` / `state_dir`）に置き、ホストの外に何も出しません。`git` は
  非公開リポジトリを clone して前回のベースラインを読み、今回のレポートと状態を
  commit + push します。これにより、使い捨てのコンテナや CI の checkout でも
  **2 回目を 1 回目と差分**できます。トークンは `store.git.token_env`（既定
  `SECPATROL_REPORTS_TOKEN`）が **指す名前** の環境変数から読み、認証ヘッダとして
  だけ送ります（config・リポジトリ URL・argv・ログには書きません）。
- **通知先 issue リポジトリの実行時上書き（`SECSCAN_NOTIFY_REPO`）。** 優先順位は
  `SECSCAN_NOTIFY_REPO` > `notify.github_issue.repo` > `GITHUB_REPOSITORY`。
  config 既定の通知先に届かないトークンしか持たない
  デプロイ（例: GitHub Actions の `github.token`）は、この env で実行元リポジトリ等へ
  通知先を付け替えます（新規 PAT の配線は不要）。
- **通知の送信失敗は失われません（outbox）。** 送信対象イベントは **送信可否の判定より
  前に** `notify-outbox.<profile>.json` へ永続化され、成功時に削除・失敗時は次回実行で再送され
  ます。トークンや通知先が欠けている間に発生したイベントも保持され、設定を復旧した
  次の実行で配送されます。outbox はベースラインと同じ保存域に置かれます（`store.kind:
  local` は `<state_dir>/notify-outbox.<profile>.json`、`git` は非公開リポジトリに commit + push —
  使い捨ての作業ディレクトリでも消えません）。通知チャネルが有効なのに未配送が残った
  実行は終了コード `2` で知らせます。
- 完全にコメント付きの例は [`secscan.yaml`](secscan.yaml) を参照してください。
- **AI provider の切り替え**: `ai.provider` で deepseek / openai / anthropic /
  gemini / openai-compatible を選べます（設定例と費用の目安は上の英語の
  「AI providers」表を参照）。自前の OpenAI 互換の推論サーバー（例: Ollama）を使う `ai-local` profile
  （`secscan run --profile ai-local`）は鍵不要・$0 で、コードは自分のネットワークの外に出ません。
  $0 でも暴走は `limits`（手数 300・60 分）で止めます。

### 費用

既定構成は **$0**（無料・ローカル実行のスキャナと無料の公開脆弱性データのみ）。有料
要素はすべてオプトインです。詳細は上の [Cost](#cost) 表を参照してください。
osv-scanner・install_guard・safe-chain も $0 です。OSV の DB（ecosystem ごと・npm と PyPI で約 250 MB）は公開の置き場から
取るので、かかるのは通信量だけです。

### job を動かす runner（GitHub の runner か自前の runner か）

[`examples/github-actions/`](examples/github-actions/) の GitHub Actions の例は、repo の変数
`SECPATROL_RUNS_ON` で動かす runner を選びます。

| `SECPATROL_RUNS_ON` | 動く場所 | 費用 |
| --- | --- | --- |
| 設定しない（既定） | GitHub の `ubuntu-latest` | public の repo は $0。private の repo はアカウントの Actions の無料枠を使う |
| `["self-hosted","linux","x64"]`（自分の label を JSON で） | 自前の runner | GitHub の runner の無料枠を使わない。機械は自分で用意する |

```bash
gh variable set SECPATROL_RUNS_ON --body '["self-hosted","linux","x64"]'   # 自前の runner
gh variable delete SECPATROL_RUNS_ON                                          # GitHub の runner に戻す
```

この例の workflow を自前の runner で動かす時は、次を満たしてください。

- **使い捨ての runner**（`--ephemeral` か just-in-time の runner で、job ごとに新しい runner）にする。例では、
  `build`（秘密を持たず、safe-chain を通した `npm ci --ignore-scripts` の後に `npm run build` を実行）と `scan`（使う時は秘密の管理ツールの token と、クラウドの認証情報を持つ）
  を別の job に分けていますが、この分け方が秘密を守れるのは、2 つの job が同じ runner を使わない時だけです。runner が
  使い回されると、`build` が書き換えた道具（`_work/_tool`・`~`）を `scan` が秘密を持ったまま動かせてしまい、この守りは
  効きません。この用途だけの runner group に入れるのは、使い捨てに加えてするもので、代わりにはなりません。
- **x64 の Ubuntu 22.04 か 24.04** で、`git`・`curl`・`jq`・`tar`・`sha256sum` があり、tool cache に書き込めること。
  `setup-node` は Node 22 を、`setup-python` は Ubuntu 向けに作られた Python 3.12 を入れ、スキャナは `$RUNNER_TEMP`
  に入ります（sudo は不要）。
- **次の通信先に届くこと**: github.com（release と artifact の取得を含む）・npm の registry・PyPI・semgrep.dev
  （ルール）・Trivy の DB（ghcr.io か mirror.gcr.io）・OSV の DB（osv-vulnerabilities.storage.googleapis.com）・
  safe-chain の悪い部品の一覧（malware-list.aikido.dev。safe-chain と osv-scanner の binary は github.com の release から）・
  CISA KEV と EPSS、使う時は秘密の管理ツールとクラウドの API。
  自前の runner にしても、job が自分の機械で動くだけで、検査が外と通信しなくなるわけではありません。

**public の repo** は自前の runner に向けないでください。誰でも fork から、あなたの runner の label を指定した
workflow を足した pull request を出して、あなたの機械でコードを動かせてしまいます。自前の runner は private の repo
だけで使ってください。

GitHub の無料枠と自前の runner の料金は変わることがあります。今の条件は GitHub の
[Actions の課金](https://docs.github.com/en/billing/managing-billing-for-your-products/managing-billing-for-github-actions/about-billing-for-github-actions)
で確かめてください。private の repo では、無料枠を超えた分は課金されます（使用上限が $0 なら job が止まります）。

### AWS の検査の権限と対象外

AWS の検査の role に要る権限（SecurityAudit・ViewOnlyAccess と、設定だけを読む小さな追加の policy）と、
データを読むため方針として実行しない検査の一覧は [`docs/aws-audit-role.md`](docs/aws-audit-role.md) を
参照してください。対象外の検査は毎回の報告の「対象外とした範囲と理由」に理由つきで出ます。

### ライセンス

[Apache License 2.0](LICENSE)。

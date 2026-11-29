# Test fixtures — provenance / fixture の由来

All fixtures except `zap/` are **real tool output**, captured on 2026-11-02 by running the
pinned tool versions (ADR-0002) against `e2e-targets/vuln-repo` copied to a temporary git
repository (two commits: secrets added then removed, so gitleaks detects them from history).

| Fixture | Tool & version | Command (essence) | Notes |
|---|---|---|---|
| `semgrep/semgrep.json` | semgrep 1.183.0 (CE, not logged in) | `semgrep scan --config auto --json` | 14 results. `extra.fingerprint` is the literal string `"requires login"` for every finding — real CE behavior, exercises the ADR-0004 stableId (c) fallback |
| `gitleaks/gitleaks.json` | gitleaks 8.24.3 | `gitleaks git --report-format json` | 2 leaks (github-pat, aws-access-token). Secrets are **fake, format-valid** strings |
| `npm-audit/npm-audit.json` | npm 10.x `npm audit --json` | run in vuln-repo | 9 vulnerable packages |
| `trivy/trivy-fs.json` | trivy 0.76.1 | `trivy fs --format json` | 5 vulns on package-lock.json (trimmed from the real 23-vuln output; Packages kept only for those 5) |
| `trivy/trivy-config.json` | trivy 0.76.1 | `trivy config --format json` | 3 misconfigs on main.tf (trimmed from 18: AWS-0077 + 2 carrying the planted secret); first Results entry has no Misconfigurations key |
| `zizmor/zizmor.json` | zizmor 1.31.1 | `zizmor --format json .github/workflows/ci.yml` | 4 findings (artipacked, dangerous-triggers, template-injection, unpinned-uses) |
| `checkov/checkov.json` | checkov 3.4.1 | `checkov -d . -o json` | 3 failed checks (trimmed from 24: CKV_AWS_260 + 2 carrying the planted secret); `severity` is `null` without a Prisma API key — real CE behavior |
| `nuclei/nuclei.jsonl` | nuclei 3.4.10 | `nuclei -duc -ni -u http://127.0.0.1:8777 -t exposed-env.yaml -jsonl` | real output against a local `python -m http.server` serving a dummy `.env`. Template embedded in output (`template-encoded`). `-ni` per ADR-0003 §7 |
| `zap/zap-baseline.json` | — (constructed) | — | **Not captured from a real run** (no Docker in the build environment). Hand-written to match the ZAP 2.16 traditional-json report format as documented at https://www.zaproxy.org/docs/docker/baseline-scan/ and the `traditional-json` report template (site[] / alerts[] / riskcode / instances[] fields). See SDD §11 (Known limitations); replace with a real capture when available. The `#frag` fragment and query values in instance URIs are deliberate, to exercise ADR-0004 URL normalization |

Identifiers in the fixtures are fictional: in `prowler/` the AWS account ID is `123456789012`, the
bucket, account, policy and security-group names are made up (`fixture-*`, `sg-fixture-*`), and the
role is the example default `secpatrol-audit` from `secscan.yaml`; and the
workspace paths in `npm-audit/pnpm-audit.json` are `packages/example-*`. No fixture carries a
real account, host or resource name.

Dummy secrets contained in fixtures (never real credentials):
`AKIAQ3EGPMZ7TBWOQ5JD`, `ghp_wLkXyZ4tQ9rA2bC7dE1fG8hJ3kM6nP0sT5uV`, `DB_PASSWORD=fixturepass123`.
Tests assert these never appear in plaintext in any secscan output (ADR-0006).

`init/render-config-*.yaml` are not tool output: they are what `renderConfig` (`src/init/wizard.ts`) wrote
before `renderProfile` was split out of it (docs/specs/admin-ui-min.md §3.4), kept so a test can show the
output did not change.

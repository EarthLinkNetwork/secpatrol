# Spec: Admin UI, minimal version

- Status: Draft
- Date: 2026-11-29
- Parent decision: [ADR-0009](../adr/0009-admin-ui-and-pluggable-coverage.md) (Status: Proposed)
- Goals: [`docs/goals.md`](../goals.md) G1a, G1b, part of G1 (wizard, dashboard), S1 (record only), S2, S4
- Visual target: [`docs/mocks/admin-ui/`](../mocks/admin-ui/)

This spec describes the smallest admin UI that lets a person who does not use the command line add a project,
scan it and read the result. It is a subset of ADR-0009, not a replacement. Where it differs from ADR-0009 the
difference is listed in §2.4 with how it is resolved. D-1 (where scanners run) is decided by
[ADR-0009 Amendment E](../adr/0009-admin-ui-and-pluggable-coverage.md#amendment-e-2026-11-29-scans-started-by-the-admin-ui-run-as-a-child-process-interim).

## 1. Scope

### 1.1 Built in this version

1. **Service.** `docker compose up -d admin` in a clone of this repository starts the `admin` service only. Its
   port is published on `127.0.0.1` only. The existing CLI scan (`secscan` service, `secscan run`, `secscan
   dashboard`) keeps working unchanged, with or without the admin service. A bare `docker compose up` also starts
   the one-shot `secscan` scan and the `scheduler`, as today; the README says so next to the admin command.
2. **Sign-in.** Every request from a visitor who is not signed in is sent to the login screen (pages) or refused
   with `401` (API). The first admin is created with a setup token that is single-use and expires. Sign in and
   sign out work.
3. **Add project wizard.** Source → detected languages (confirm) → scan scope → review → create. The scan of the
   created project can be started from the UI.
4. **Project page.** Per project: counts by severity, and the list of findings, each marked new or existing. No
   separate runs, findings or finding-detail pages in this version.
5. **Languages and acceptance.** All screens in English and Japanese. Each screen is checked against the matching
   mock screen by the pass line of §8.2. One Playwright test goes from a fresh clone: `docker compose up -d admin`
   → setup → login → wizard → scan → project page.
6. **Recovery.** A forgotten password is reset with `docker compose exec admin secscan admin reset-password`.

### 1.2 Not built in this version

- G1c user management (invite, roles editor and viewer). Only the `admin` role exists.
- G1d credentials (git credentials, cloud accounts, vault, OAuth "connect repository"). Sources are public https
  repositories without credentials, or a folder under the scan target.
- G1e schedules. Scans start by hand from the UI only. The crontab `scheduler` keeps running `/app/secscan.yaml`
  only; projects made in the UI are not scheduled.
- From ADR-0009, also not built: test environments and DAST from the UI; `cloud`, `dast`, `ai` and `exec` job
  kinds; wizard drafts; the Amendment D plain-question flow; triage (resolve, ignore, assign, tasks, "fix with
  AI"); reports, tools, integrations, settings and audit screens; trend and coverage matrix; the TLS `proxy`
  profile; moving `scheduler` to profile `headless`; languages other than `en` and `ja`.
- Moved to the next version: the runs pages (`#/runs`, `#/runs/:id`), the findings page with its filters
  (`#/findings`) and the finding detail page (`#/findings/:id`), with their APIs.

## 2. Guarantees, non-guarantees, assumptions, accepted limits

### 2.1 Guarantees

- G-1. Only `127.0.0.1:<port>` on the host reaches the admin service in the shipped compose file. CI fails if the
  `admin` service has any other `ports:` entry or host address.
- G-2. No screen or API returns project, run or finding data to a request without a valid session.
- G-3. The setup token can create at most one admin. It is invalid after use, after the first admin exists, after
  30 minutes, and as soon as the service starts again (every start without an admin issues a new token and
  invalidates the previous one). Only its hash is stored.
- G-4. Passwords are stored only as salted hashes. No password, token or session id appears in logs, the audit
  record or API responses (the one exception: the setup token is printed once to the container log).
- G-5. Every state-changing request needs a valid CSRF token, an allowed `Host` header, and an `Origin` or
  `Referer` of an allowed host; a non-GET request with neither `Origin` nor `Referer` is refused with `403`.
- G-6. A wizard source is either a path that resolves (after `realpath`) inside the scan-target root, or an
  `https://` URL without user info whose host resolves only to public addresses. Anything else is refused before
  any file access or clone. A path source is checked again with `realpath` right before each run; a URL source's
  name is resolved and checked again right before each run.
- G-7. Text that comes from scanned repositories, reports or users is rendered as text only (no HTML injection).
- G-8. The admin service does not change how the CLI reads `/app/secscan.yaml` or the existing store layout. A
  profile scanned from the UI produces the same `report.json` / `runs/index.json` / `latest.json` as a CLI run.
  UI projects use profile names with the prefix `p-` (`/state/p-<id>/`), so they never share a state directory
  with a CLI profile.
- G-9. At most one scan runs per project at a time (lock). A second start shows "already running". Scans of two
  projects may run at the same time; each run writes its reports to its own `/scan-out/admin/<id>/<runId>/`, so
  reports of different runs never mix.
- G-10. A run's state and reason are fixed codes only (§3.5): per-scanner reason codes of ADR-0008 from the report,
  and a run-level code from a fixed table. Scanner and CLI stdout/stderr is never stored or shown.
- G-11. The child process that runs a scan gets only the scanner allowlist environment of `buildScannerEnv`
  (`src/core/scanner-env.ts`) plus the five variables of §3.5; nothing else of the admin's environment passes.
- G-12. A lock or a run left `queued` / `running` by a stopped service is cleared at the next start, and the run is
  marked `failed` with reason `admin_restarted`.

### 2.2 Non-guarantees

- The service cannot see which host address Docker publishes it on; G-1 holds for the shipped compose file only.
- No TLS. Remote access is not supported in this version.
- No protection against a person who already has shell access to the host or to the container engine.
- Language detection is a best-effort count of file extensions and manifests; the user confirms it.

### 2.3 Assumptions

- Docker Engine 28 or later (or a Docker Desktop that ships it) with Compose v2. Node 22 (image base,
  `engines: node >=22`).
- One host, a small number of projects (tens), one or few admins.
- Repositories given by URL are public and reachable over https from the container.

### 2.4 Differences from ADR-0009 (must be resolved before release)

| # | ADR-0009 says | This version | Resolution |
|---|---|---|---|
| D-1 | The admin service never runs scanners and never talks to the container engine (§1.1 item 3; Rejected options "Run scanners inside the admin container"; Guarantees; goals S3) | **Decided: option B for now.** The admin container runs `secscan run` as a child process behind the `ScanLauncher` interface (§3.5). It still never talks to the container engine | ADR-0009 Amendment E records the decision, the accepted risk, the mitigations and the target of replacing it with option A (a minimal `runner` with single-use job containers) behind the same interface |
| D-2 | Password hashes use argon2id (§4.7) | `scrypt` from `node:crypto` (no new dependency) | Needs an amendment line, or argon2id if the runtime provides it without a dependency |
| D-3 | Forced password change after first sign-in (§4.7) | Not forced: the admin chooses the password on the setup screen | Needs an amendment line |
| D-4 | App data in an embedded database (SQLite by default) | JSON files under `/state/admin/` (§3.3), mode 0600 | Accepted for this version; storage is behind one module so a database can replace it |
| D-5 | "Add project" opens the Amendment D question flow; the C.2 wizard is the expert form | "Add project" opens a reduced C.2 wizard | Needs an amendment line |
| D-6 | Roles admin / editor / viewer | admin only | Listed limit (G1c) |

The accepted risk of option B (Amendment E): a scanner compromised by a scanned repository runs in the same
container as the password hashes, sessions and audit record, and can take over the admin UI. No external secret
leaks, because this version stores no credentials, and the default scanners do not execute the scanned code. The
mitigations are listed in Amendment E and in §3.5, §4 and §7.

### 2.5 Accepted limits

- Only the job kinds needed for code scanning exist; cloud, DAST, AI and exec are absent.
- No wizard drafts, no schedules, no test environments, no triage.
- Audit events are recorded (admin created, login success and failure, logout, project created, run started)
  but there is no audit screen.
- The project page reads at most `DEFAULT_MAX_FINDINGS` rows per project (`src/dashboard/data.ts:28`).
- Option B (D-1): scanners run in the admin container (Amendment E).
- DNS rebinding between the admin's address check and git's own name lookup (time of check to time of use) is not
  prevented: a name that answers with a public address to the check and a private one to git is cloned from the
  private address. The admin's own network (§7) shares nothing with the other services, which limits what such a
  clone can reach; redirects are never followed.
- Scrypt hashing is limited to 2 at a time; further login or setup attempts wait (§4), so a burst of logins is
  slow rather than using more memory.
- Clone size: the detection clone is checked every 500 ms, so it is stopped a little past 200 MiB, and the clone of a
  run (the CLI's own clone) has no size limit of its own. Both land in the admin's `/tmp`, a tmpfs capped by
  `SECPATROL_ADMIN_TMP_SIZE` (default `2g`, §7): a huge repository fails with "no space" instead of filling the
  host's RAM. Two runs at once share that cap.
- One admin service per state dir: a second one started on the same state volume refuses to start (§3.5). The
  check is a heartbeat file; two starts racing within the same moment on a stale file are not fully excluded.

## 3. Architecture

### 3.1 Process

- New subcommand `secscan admin` in `src/cli.ts`, entry module `src/admin/server.ts`.
- `node:http` server, no framework. No new runtime dependency: `node:crypto`, `node:fs`, `node:child_process`,
  `node:path` only. The runtime dependencies in `package.json` stay the same three (the CLI parser, `yaml`, `zod`).
- Listens on `0.0.0.0:${SECPATROL_ADMIN_LISTEN_PORT:-8787}` inside the container.
- The static UI (HTML, CSS, JS, i18n JSON) is kept as TypeScript string modules under `src/admin/ui/`, as the
  existing dashboard does, so `tsconfig.json` (`rootDir: src`) and `docker/Dockerfile` need no extra copy step. A
  script generates these modules from the source files; a test checks they are up to date.
- The UI is a small hash-routed single page that builds the same DOM and class names as the mock (`h()` and the
  helpers in `docs/mocks/admin-ui/app.js:473-670`), so the mock's `styles.css` applies unchanged (minus
  `.mock-banner` and `.mock-flag`).

### 3.2 Modules

| Module | Responsibility |
|---|---|
| `src/admin/server.ts` | HTTP server, routing, Host check, security headers, static files |
| `src/admin/auth.ts` | setup token, password hash (scrypt, at most 2 at a time), sessions, CSRF, login rate limit, `reset-password` |
| `src/admin/store.ts` | read/write of `/state/admin/*` (atomic write: temp file + rename, mode 0600) |
| `src/admin/source.ts` | source validation (path containment, URL rules, address check of the resolved host), the temporary detection clone via `buildCloneInvocation` (`src/core/exec.ts`) |
| `src/admin/detect.ts` | language detection |
| `src/admin/projects.ts` | project create, config generation |
| `src/admin/launch.ts` | `ScanLauncher` interface, `ChildProcessLauncher` (option B), per-project lock, startup cleanup, reason table |
| `src/admin/results.ts` | severity counts and the findings list per project |
| `src/admin/audit.ts` | append-only audit record (no values) |
| `src/admin/i18n.ts` | `en` / `ja` catalogs extracted from the mock |

### 3.3 State

All admin data lives under `/state/admin/` on the existing `secscan-state` volume (mounted read-write). Every
file is written with mode 0600 and every directory with 0700. `/state` is never inside a scan target: scans read
`/scan/target` (path sources) or a clone under `/tmp` (URL sources), never `/state`.

```
/state/admin/
  setup.json                 # { tokenHash, salt, expiresAt, usedAt|null }  (replaced at every start without an admin; removed once an admin exists)
  users.json                 # [{ id, name, email, pwHash, pwSalt, scryptParams, createdAt }]
  sessions.json              # [{ idHash, userId, csrf, createdAt, lastSeenAt, expiresAt }]
  projects/<id>.json         # { id, description, source, components, scope, createdAt }
  projects/<id>.yaml         # generated secscan config, one profile named p-<id>
  runs/<id>.lock             # per-project lock (runId, startedAt)
  runs/<id>/<runId>.json     # { runId, state, reason, startedAt, endedAt }  (fixed codes only)
  audit.jsonl                # { at, actor, event, target }
```

- Writes of `sessions.json` (and of `users.json`) go through one in-process queue per file, so two requests never
  write the file at the same time; each write is a temp file + rename.
- Scan results stay where the CLI writes them: `/state/p-<id>/` with `reports/report.json`, `runs/index.json` and
  `latest.json` (`src/core/store.ts:120-127`, `src/core/state.ts:79`). The profile name is `p-` + project id, so a
  UI project never shares a state directory with a CLI profile. At start the admin warns in its log if
  `/app/secscan.yaml` has a profile whose name starts with `p-`, and the README says that prefix is reserved for UI
  projects. A project id is refused if `/state/p-<id>/` already exists without a matching `projects/<id>.json`.
- Reports of a run go to `/scan-out/admin/<id>/<runId>/` (§3.5).

### 3.4 Config generation

- Reuse `renderConfig` (`src/init/wizard.ts:113`) by extracting its inner profile builder into an exported
  `renderProfile(name, answers)` (today a closure at `src/init/wizard.ts:114`, with the profile name fixed to
  `default`). `renderConfig` keeps its current output (a unit test asserts identical output before and after).
  The admin calls it with the name `p-<id>`.
- Add a `repo.url` value for URL sources (today fixed to `null`, `src/init/wizard.ts:118`). The run then clones
  the URL through the CLI's own `resolveRepoTarget` / `buildCloneInvocation` (`src/core/exec.ts`); the admin has
  no clone code of its own. For a path source, `repo.path` is the `realpath` checked in the wizard.
- Scope (§5.1, step 3) maps to scanners: code bugs → `semgrep`; leaked secrets → `gitleaks`; used packages →
  `npm_audit`, `trivy_fs`, `osv_scanner` (malicious packages in lockfiles); infrastructure code → `checkov`,
  `trivy_config`, `zizmor`, `install_guard` (CI installs without safe-chain) (`SCOPE_SCANNERS`,
  `src/admin/projects.ts`; `ALL_SCANNERS`, `src/init/wizard.ts`; mock mapping `docs/mocks/admin-ui/app.js:1575-1581`,
  which still shows the first seven). `osv_scanner` and `install_guard` were added on 2026-12-09
  (ADR-0001 Amendment 1); a project yaml without their keys runs them whenever one of its repo-reading scanners is
  on. Defaults come from
  `recommendScanners` (`src/init/wizard.ts:76`) over `detectProject` (`src/init/wizard.ts:35`).
- `notify.github_issue.enabled: false` is always written explicitly (the schema default is `true`,
  `src/config/schema.ts:174`).
- The generated YAML is validated with `parseConfig` (`src/config/schema.ts:233`) before it is written. A failure
  is a `500` with a reason code, never a partly written project. `loadConfig` in `src/cli.ts:44-51` is not used
  because it calls `process.exit`.

### 3.5 Starting a scan

```ts
type RunState = 'queued' | 'running' | 'done' | 'failed';
type RunReason = 'ok' | 'scan_failed' | 'clone_failed' | 'source_moved' | 'source_address_refused'
  | 'timeout' | 'admin_restarted' | 'internal_error';

interface ScanLauncher {
  start(projectId: string): Promise<{ runId: string } | { skipped: 'already_running' }>;
  status(projectId: string): Promise<{ runId: string; state: RunState; reason: RunReason } | { state: 'idle' }>;
}
```

The rest of the admin uses only this interface, so option A can replace option B without changes elsewhere.
Whether every scanner of a run ran ("partial") is not a `RunState`; it is derived from the report at read time
(§10.1).

**Option B, used in this version (`ChildProcessLauncher`, ADR-0009 Amendment E):**

1. Take the per-project lock `runs/<id>.lock` (exclusive create). If it exists → `already_running`.
2. Re-check the source: a path source's `realpath` must still be inside `realpath('/scan/target')` and equal the
   stored path, else the run fails with `source_moved`; a URL source's host is resolved again and checked as in §4,
   else `source_address_refused`.
3. Spawn with a scratch dir from `createScannerScratch('admin-run')`:
   `spawn('node', ['/app/dist/cli.js', 'run', '--config', '/state/admin/projects/<id>.yaml', '--profile',
   'p-<id>', '--exit-zero-on-findings'], { env, stdio: ['ignore', 'ignore', 'pipe'] })` where
   `env = buildScannerEnv(process.env, scratch, { SECSCAN_STATE_DIR: '/state', SECSCAN_OUT_DIR:
   '/scan-out/admin/<id>/<runId>', NO_COLOR: '1', TRIVY_CACHE_DIR, OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY })`
   (`src/core/scanner-env.ts`). The child gets the
   allowlist (`PATH`, locale, proxy and CA variables) and nothing else of the admin's environment (G-11).
   `TRIVY_CACHE_DIR` is the admin's own value (compose: `/trivy-cache`, a volume of the admin only) or else
   `/state/admin/trivy-cache`; the dir is created and kept after the run, so trivy's DB (about 1.8 GB) never lands on
   the 2g `/tmp` tmpfs and is not downloaded again by the next run.
   `OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY` is the admin's own value (compose: `/osv-cache`, a volume) or else
   `/state/admin/osv-cache`; the dir is created and kept after the run, so osv-scanner's offline DBs (one per
   ecosystem the lockfiles use; npm+PyPI about 250 MB) never land on the 2g `/tmp` tmpfs and are not downloaded
   again by the next run (ADR-0010 Amendment 3). None of the five variables is a credential.
4. stderr is read in memory only to pick a reason from the fixed table (for example a line from the clone step →
   `clone_failed`) and is then discarded; no line of it is written to disk, the audit record or the API (G-10).
   Exit code `0` or `1` = `done` / `ok`; `2` = `failed` (`src/cli.ts:37-39`) with the reason from the table, or
   `scan_failed`. A deadline (60 minutes) kills the child (`timeout`). The child runs in its own process group,
   and the deadline sends SIGKILL to the whole group, so the scanners the CLI started end with it.
5. Write `runs/<id>/<runId>.json`, remove the lock, remove the scratch dir.

At start, the admin first takes `/state/admin/service.lock` (pid, host, a start id; its time is refreshed every 5 s).
A fresh lock of another start means another admin uses the same state dir (for example `docker compose run admin`
next to the service): the start waits up to 15 s for it to go stale and otherwise refuses, so it never clears the
locks of scans the other service is running (G-9). A lock not refreshed for 15 s, or one with this process's pid
and host (a restarted container), is taken over. Then, before listening, the admin removes every `runs/*.lock` and marks every run still `queued` or
`running` as `failed` with `admin_restarted` (G-12). With `init: true` the container's child processes end with the
service, so no scan from before the restart is still running.

**Option A, the replacement target (ADR-0009 §1.1 item 3):** the admin writes a job spec to the runner queue; the
runner starts a single-use container of kind `component` (detection and path scanners) and then `store`: no
network for the scan job, an empty credential bundle, a deadline, startup cleanup, a per-job volume, and a compose
check that only `runner` mounts the engine socket.

The full CLI run flow (`src/cli.ts:254-384`) is not re-implemented in the admin; both options run the CLI, so the
CLI path stays the single implementation (G-8). Both use the lock file (G-9) and record `run.started`.

**Detection clone of a URL source (wizard step 2).** The admin resolves the host (`dns.lookup` with `all: true`)
and refuses it unless every address is public (§4). It then runs `git` with the argv and env from
`buildCloneInvocation` (`src/core/exec.ts`, already exported) into a temporary dir under `/tmp` made by
`createScannerScratch`: https only, `http.followRedirects=false`, no prompts, no credential helper, no hooks, no
LFS, no submodules, `--` before the URL, depth 1. A time limit (60 s) and a size limit (200 MiB; the clone is
killed past it) apply. The dir is removed when detection ends, on success and on failure. No clone is kept
between detection and run.

### 3.6 Reading results

- `loadStore(storeDir, ['p-' + projectId])` (`src/dashboard/load.ts:129`) → `LoadedProfile[]`
  (`src/dashboard/load.ts:17`).
- `buildDashboardData(loaded, { now, masker, maxFindings, profileFilter })` (`src/dashboard/data.ts:417`) →
  `DashboardData` (`src/dashboard/data.ts:151`): `profiles[].counts {new, continuing, ignored, resolved}`
  (`src/dashboard/data.ts:90`) and `findings: FindingRow[]` (`src/dashboard/data.ts:116`). Raw counts are also in
  `ReportInput.counts` (`src/report/model.ts:74`).
- Severity counts are computed from `findings[].sev`. "New" = scan state `new`; "existing" = `continuing` (plus
  `reopened` where present). Each finding row is marked new or existing.
- A finding is always addressed by the pair (project id, finding id), never by the finding id alone; finding ids of
  two projects may be equal.
- `LoadedProfile.problems` contains fixed Japanese text (`src/dashboard/load.ts:82,101-123`). The admin API does
  not pass these strings through; it maps each problem to a reason code that the UI translates.
  `renderDashboardHtml` (`src/dashboard/render.ts`) is not embedded.

### 3.7 Language detection

New `detectLanguages(dir, maxEntries = 20000)` in `src/admin/detect.ts`, in the same style as `detectProject`
(`src/init/wizard.ts:35`): does not follow symlinks, stops at `maxEntries`, skips `.git`, `node_modules`,
`vendor`, `dist`, `build`. It counts file extensions and manifests (`package.json`, `go.mod`, `pyproject.toml`,
`requirements.txt`, `Gemfile`, `pom.xml`, `build.gradle`, `Cargo.toml`, `composer.json`, `*.csproj`, `*.tf`,
`Dockerfile`, `.github/workflows/*`). Language ids follow the mock list (`docs/mocks/admin-ui/app.js:48-58`). It
returns `{ components: [{ name, path, languages[], fromManifest }] }`. It reads names and manifests only and
never executes repository content.

## 4. Security

| Topic | Rule |
|---|---|
| Bind | `0.0.0.0` inside the container; compose publishes `127.0.0.1:${SECPATROL_ADMIN_PORT:-8787}` only (CI check, G-1) |
| Host header | Allowed: `localhost`, `127.0.0.1` (any port). Other hosts → `421`. Protects against DNS rebinding |
| Setup token | Issued at every start while no admin exists: each start writes a new `setup.json`, which invalidates the token of the previous start. Format `SETUP-XXXX-XXXX` (`[A-Z0-9]`, from `randomBytes`). Stored as a `scrypt` hash with salt and `expiresAt = now + 30 min`. Printed to stdout once per issue. Once an admin exists, none is ever issued again. Compared with `timingSafeEqual`. Success creates the admin and removes `setup.json` in one atomic step; of concurrent attempts exactly one succeeds |
| Password | At least 12 characters. `scrypt` (N=2^17, r=8, p=1, 64-byte key, 16-byte salt, `maxmem` = 256 MiB, above the 128 MiB that N=2^17 with r=8 needs; parameters stored with each hash). At most 2 scrypt calls run at a time (setup, login, reset); further calls wait in a queue. Compared with `timingSafeEqual`. See D-2 |
| Password reset | `docker compose exec admin secscan admin reset-password --email <email>` asks for the new password twice on the terminal (never as an argument or environment variable), stores the new hash, deletes every session of that user and records `password.reset` in the audit record. Shell access to the host is the authority for this (§2.2). Interim (decided 2026-11-30): this command is the only way back for now; a reset from the sign-in page and a reset link sent by mail are planned for a later version |
| Session | 32 random bytes, base64url, cookie `sp_session`: `HttpOnly; SameSite=Strict; Path=/`, plus `Secure` when `SECPATROL_ADMIN_SECURE_COOKIE=1`. Only the SHA-256 of the id is stored. Idle expiry 12 h, absolute 7 days. A new id at every login (no fixation). Logout deletes the server record and clears the cookie |
| CSRF | Per-session token returned by `GET /api/session`; required as header `X-CSRF-Token` on every non-GET request; `Origin` (or, without it, `Referer`) must match an allowed host, and a non-GET request with neither is `403`. Setup and login (no session yet) use a double-submit cookie `sp_csrf` |
| Login rate limit | Per email and per client address: 5 failures → locked for 60 s (`auth.errLocked`). Attempts on the same email or address run one after another (the check, scrypt and the count of one attempt end before the next one is checked), so attempts sent at the same time are counted too: of 30 sent at once, 5 are checked and 25 get 429. Unknown user and wrong password get the same message (`auth.errInvalid`) and the same timing, so accounts cannot be enumerated. Setup token attempts use the same limiter |
| Path source | Relative to the scan-target root `/scan/target`. Reject absolute paths, `..` segments, NUL, and anything whose `realpath` is not inside `realpath('/scan/target')`. Symlinks are resolved before the check. Checked again right before each run (§3.5) |
| URL source | `https:` only; no user info (`user@`, `user:pass@`), no query, no fragment; port 443 or none; at most 2048 characters. The host, whether an IP literal or a name, is refused unless every address it resolves to is public: no loopback, private (10/8, 172.16/12, 192.168/16, fc00::/7), link-local (169.254/16, fe80::/10), metadata (169.254.169.254, fd00:ec2::254), CGNAT (100.64/10), unspecified, multicast, or IPv4-mapped forms of these. Checked before the detection clone and before each run. Redirects are not followed. Cloned only through `buildCloneInvocation` (§3.5). DNS rebinding after the check is an accepted limit (§2.5) |
| Project id | `/^[a-z0-9][a-z0-9-]{1,40}$/` (mock `wizSource`, `app.js:1178`), not `admin`; its profile `p-<id>` must not exist (§3.3) |
| Output | The UI sets data with `textContent` only, never `innerHTML`. API responses are `application/json; charset=utf-8` |
| Headers | `Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'` (same intent as ADR-0008). `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store` on API responses |
| Request limits | JSON bodies up to 64 KiB; requests time out after 30 s |
| Logs | Access log has method, route template, status and duration; never cookies, tokens, passwords or bodies |
| Container | Non-root `10001`, `read_only`, `cap_drop: ALL`, `no-new-privileges`, `tmpfs /tmp`, healthcheck. The admin service never mounts the engine socket (with option A only `runner` does) |
| Network | The admin is on its own network `admin-net`, which no other service joins (CI check, §7). It needs outbound https only to clone URL sources |

## 5. Screens

### 5.1 Mapping to the mock

| Mock screen (`docs/mocks/admin-ui/app.js`) | Route | Kept | Removed |
|---|---|---|---|
| Shell `shell()` :651-668, `localePicker()` :647 | every signed-in route | topbar, brand, locale picker (en/ja), Sign out; nav Projects; signed-in-as, version | role switch and `.mock-flag`; nav Findings and Runs (next version), reports, tools, integrations, audit, settings, schedules, credentials, users |
| First-run setup `screenSetup()` :726-770 | `#/setup` | all fields and checks, steps naming `docker compose -f docker/compose.yaml logs admin` (§10.8), `setup.alreadyDone` | `setup.mockHint`, `setup.mockReset`, `setup.showFresh` |
| Login `screenLogin()` :676-724 | `#/login` | all fields, rate-limit note, link to setup | `auth.mockHint` |
| Projects `screenProjects()` :1059-1096 | `#/projects` (landing page after login) | columns Project, Components, Open findings, Last run; `projects.add` | Cloud accounts, Test environments, drafts, templates, easy-wizard button |
| Wizard `screenWizard()` :1151-1177, `WIZ_STEPS` :170 | `#/projects/new` | stepper, `.wiz-nav`; steps source (`wizSource` :1178), components (`wizComponents` :1204), scope (from `easyPlan` :1502, shown at :1676-1690) with the places kept out of the open count (ADR-0011, mock `exclBlock` :1405), review (`wizReview` :1332), create (`wizCreate` :1356) with `wiz.runNow` | steps clouds, envs, schedule; git credential; templates; provider hints; save-and-exit; YAML preview is optional |
| Project `screenProject()` :1769-1815 | `#/projects/:id` | header with `sched.runNow` and the state of the latest run (fixed codes of §3.5), severity tiles (from `screenOverview` :801-832, counted for this project only), findings list of the project with rows as in `screenFindings()` :2638-2710 (severity, title, location, new/existing mark); the card of the places kept out of the open count with its own add and save (ADR-0011 decision 6, mock `exclCard` :1414; the mock has no results list on this page, so it shows the two notes `results.excludedOverHalf` and `results.excludedReturned` in this card, while the product shows them in the results card as ADR-0011 places them with the results) | tabs, the page-head save/discard of the whole project, setup status, trend, danger zone, recent runs table, status tabs, filters, chips, bulk and row actions |
| Runs, Findings, Finding (`runsTable()` :2539, `screenRun()` :2565, `screenFindings()`, `screenFinding()` :2817) | none | — | whole screens (next version) |

Wizard steps in this version:

1. **Source** — project id, description, kind `wiz.srcRepo` (https URL) or `wiz.srcPath` (path under the scan
   target); errors `wiz.errRepo`, `wiz.errPath`, `projects.errExists`.
2. **Languages** — `wiz.detect` calls `POST /api/detect`; the user confirms or edits components (name, path,
   languages); errors `wiz.errNoComponents`, `wiz.errCompPath`, `wiz.errCompLang`, `wiz.errCompDup`.
3. **Scope** — `ul.plan-list` with `easy.plan.codeBugs`, `easy.plan.leaks`, `easy.plan.parts`,
   `easy.plan.infraCode`; defaults from `recommendScanners`; `easy.confirm.nothing` when none is selected. Below
   the plan, the places kept out of the open count (ADR-0011): rows of glob and reason, `excl.add`.
4. **Review** — `kv` of id, source, components, scope, places kept out (`—` when none, ADR-0011); "not covered in this version" notes for cloud, DAST and
   schedule; `wiz.runNow` toggle.
5. **Create** — `POST /api/projects`, then go to `#/projects/:id`, show `wiz.created`, and start the scan if
   chosen.

### 5.2 Internationalisation

- Locales `en` and `ja` only. The catalogs are the subsets of `docs/mocks/admin-ui/i18n/en.json` and `ja.json`
  for the keys used by the kept elements above, copied verbatim (the same text as the mock). Keys the mock does
  not have (admin API reason codes, "not covered in this version") are added to both catalogs. A test fails if a
  key exists in one catalog only.
- Interpolation `{name}` as in the mock `t(key, vars)` (`app.js:432`).
- The first locale comes from `navigator.languages` and is stored in `localStorage` key
  `secpatrol-admin.locale`; it sets `<html lang>` and `document.title` (one title per screen, §10.5).
- Mock-only strings (`mock.*`, `auth.mockHint`, `setup.mockHint`, `setup.mockReset`, `setup.showFresh`,
  `.mock-banner`) are not shipped; a test checks they are absent.

## 6. Routes and API

Pages: `GET /` serves the single page; hash routes `#/setup`, `#/login`, `#/projects`, `#/projects/new`,
`#/projects/:id`. Static assets under `/assets/*` need no session and contain no data. `GET /healthz` returns
`200 ok` with no data.

| Method | Path | Auth | Purpose |
|---|---|---|---|
| GET | `/api/setup` | none | `{ needed: boolean }` |
| POST | `/api/setup` | setup token, CSRF cookie | create the first admin and sign in |
| POST | `/api/login` | CSRF cookie | sign in |
| POST | `/api/logout` | session, CSRF | sign out |
| GET | `/api/session` | session | `{ user, csrf, version }` |
| POST | `/api/detect` | session, CSRF | `{ source }` → detected components and recommended scope |
| GET | `/api/projects` | session | list with components, open findings, last run |
| POST | `/api/projects` | session, CSRF | create a project (and optionally start a scan) |
| GET | `/api/projects/:id` | session | project, counts by severity, latest run state and reason codes |
| GET | `/api/projects/:id/findings` | session | the project's findings, each with its new/existing mark (no filters) |
| POST | `/api/projects/:id/runs` | session, CSRF | start a scan → `202 {runId}` or `409 already_running` |

Any `/api/*` request without a valid session → `401 {"error":"unauthenticated"}`; the UI then routes to `#/login`
(or `#/setup` when `GET /api/setup` says `needed`). Unknown routes → `404`; wrong method → `405`.

## 7. Compose service

Added to `docker/compose.yaml`; the existing `secscan` and `scheduler` services stay as they are.

```yaml
  admin:
    <<: *secscan-image
    init: true
    read_only: true
    user: "10001:10001"
    security_opt:
      - no-new-privileges:true
    cap_drop:
      - ALL
    command: ["admin"]
    environment:
      SECSCAN_STATE_DIR: /state
      SECSCAN_OUT_DIR: /scan-out
      SECPATROL_ADMIN_LISTEN_PORT: "8787"
      SECPATROL_ADMIN_SECURE_COOKIE: ${SECPATROL_ADMIN_SECURE_COOKIE:-0}
    ports:
      - "127.0.0.1:${SECPATROL_ADMIN_PORT:-8787}:8787"
    volumes:
      - ${SCAN_TARGET:-..}:/scan/target:ro
      - secscan-state:/state
      - secscan-out:/scan-out
      - ${SECSCAN_CONFIG_FILE:-./secscan.yaml}:/app/secscan.yaml:ro   # only for the "p-" profile warning (§3.3)
    tmpfs:
      - /tmp:size=${SECPATROL_ADMIN_TMP_SIZE:-2g}   # clones land here; the cap protects the host's RAM (§2.5)
    healthcheck:
      test: ["CMD", "node", "-e", "fetch('http://127.0.0.1:8787/healthz').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"]
      interval: 30s
      timeout: 5s
      retries: 3
    networks:
      - admin-net   # its own network, shared with no other service; outbound https only to clone URL sources

networks:
  admin-net:
    driver: bridge
```

- Scans started from the UI write reports to `/scan-out/admin/<id>/<runId>/` on the `secscan-out` volume.
- `docker compose up` keeps running the one-shot `secscan` scan and the `scheduler` as today. The README documents
  `docker compose up -d admin` (the admin only), says that a bare `docker compose up` also starts `secscan` and
  `scheduler`, and documents `docker compose logs admin` (for the setup token) and
  `docker compose exec admin secscan admin reset-password`.
- CI check (m18): `docker compose -f docker/compose.yaml config --format json`, run with an empty environment
  (`env -i PATH="$PATH"`, no `.env`, no override file), must show for `admin` exactly one `ports:` entry with host
  address `127.0.0.1`, exactly the network `admin-net` and no engine socket mount, and no other service on
  `admin-net`.
- With option A a `runner` service is added as described in ADR-0009 §1.1 item 3, and it is the only service that
  mounts the engine socket.

## 8. Tests

### 8.1 Unit (`tests/unit/admin-*.test.ts`, vitest)

- Setup token: format; only the hash on disk; expiry at 30 min; single use; invalid once an admin exists; every
  start without an admin issues a new one and the old one stops working; two concurrent setups → exactly one admin.
- Password: scrypt round trip with the stated `maxmem`; parameters stored; wrong password fails; minimum length;
  a third concurrent hash waits until one of the two running ones ends; `reset-password` replaces the hash and
  deletes the user's sessions.
- Sessions: cookie attributes; only the hash stored; idle and absolute expiry; logout removes; new id at login;
  many concurrent logins leave `sessions.json` valid JSON with every session in it (single write queue).
- CSRF: missing or wrong token → `403`; wrong `Origin` → `403`; neither `Origin` nor `Referer` on a non-GET → `403`.
- Rate limit: 5 failures → locked 60 s; same message for unknown user and wrong password; 30 wrong logins sent at
  once give 5 × 401 and 25 × 429; the first login with an unknown email costs one scrypt call.
- Host header: `localhost` and `127.0.0.1` allowed; others → `421`.
- Auth guard: every `/api/*` route except setup, login and `healthz` returns `401` without a session
  (table-driven over the route list, so a new route without a guard fails the test).
- Path source: `..`, absolute, NUL, a symlink pointing outside, the root itself, a nested valid path.
- URL source: `http:`, `git:`, `file:`, scp-style `git@host:path`, user info, IP literals (loopback, private, link-local,
  `169.254.169.254`, IPv4-mapped IPv6), non-443 port, query, fragment, over-long URL; a name that resolves to a
  private address, and a name with one public and one private address (stubbed resolver); a valid public https URL.
  The detection clone uses the argv of `buildCloneInvocation` (with `--` before the URL) and its temp dir is gone
  afterwards, on success and on failure.
- Language detection: fixtures for JS/TS, Python, Go, Java, Terraform and workflows; symlinks not followed;
  `maxEntries` stop; skipped folders.
- Config generation: `renderProfile` output passes `parseConfig`; `renderConfig` output unchanged;
  `notify.github_issue.enabled: false`; profile name `p-<id>`; scope → scanners mapping; an id whose
  `/state/p-<id>/` exists is refused.
- Results: severity and new/existing counts from a fixture store; the Japanese `problems` text never reaches the
  API; two projects with the same finding id stay apart.
- Launcher (with a stub CLI): the lock prevents a second run; exit codes 0/1/2 map to done/done/failed; the child
  env is exactly the allowlist of `buildScannerEnv` plus the five variables (a variable set in the admin's env,
  such as `SECPATROL_TEST_SECRET`, is absent); `SECSCAN_OUT_DIR` is `/scan-out/admin/<id>/<runId>`; two projects
  started at the same time each write only their own out dir and `/state/p-<id>/`; no stderr text appears in any
  file under `/state/admin/` or in the API; a path source moved outside the root after creation fails with
  `source_moved`; after a simulated crash (lock and `running` record left behind) the next start removes the lock
  and marks the run `failed` / `admin_restarted`.
- i18n: same key set in `en` and `ja`; kept strings equal to the mock catalogs; no `mock.*` keys.

### 8.2 End-to-end

Both end-to-end tests use only scanners that are in the image and run with no network (`gitleaks`); the wizard's
scope is set to "leaked secrets" only, so no advisory database or rule registry is downloaded.

- `tests/e2e/admin.e2e.test.ts`: build, start `node dist/cli.js admin` against a temporary state dir and a copy of
  `e2e-targets/vuln-repo`, then drive the API: setup → login → detect → create two projects → start both runs at
  once → each project's findings come from its own report. Afterwards the CLI `run` and `dashboard` still pass on
  the same store.
- `tests/browser/admin.browser.ts` (Playwright, `vitest.browser.config.ts`): `git clone` of this repository into a
  temporary dir → `docker compose -f docker/compose.yaml up -d admin` with `SCAN_TARGET` set to a copy of
  `e2e-targets/vuln-repo` → read the setup token from `docker compose logs admin` → setup screen → login →
  wizard (path source, detected languages, scope "leaked secrets", review, create with "run now") → wait for the
  run → the project page shows severity counts and the findings list with new/existing marks → sign out returns
  to login → an API call without the cookie gets `401`. It runs once in `en` and once in `ja`. It also checks that
  the port answers on `127.0.0.1` and that `docker compose config` publishes no other address for `admin`.
- **Pass line of the check against the mock:** (1) every i18n key the shipped UI uses exists in the mock catalogs
  `docs/mocks/admin-ui/i18n/en.json` and `ja.json` with the same text, or is one of the admin-only keys added under
  §5.2; (2) on each screen, the elements of the "Kept" column of §5.1 are present (found by their key and the
  mock's class names) and the elements of the "Removed" column are absent. Screenshots of each screen are kept
  next to the mock's for human review but are not part of the pass line.

## 9. Micro tasks

| Micro | Content | Done when |
|---|---|---|
| m18 | `secscan admin` subcommand, `node:http` server, Host check, headers, static UI modules, `/healthz`, compose `admin` service on `admin-net`, CI check of §7, README | `docker compose up -d admin` answers on `127.0.0.1:8787`; the CLI scan is unchanged |
| m19 | Setup token, users store, scrypt, sessions, CSRF, rate limit, login/logout API and screens, auth guard, `reset-password` | setup → login → logout works in the container |
| m20 | Unit tests for m19 (§8.1 auth items) and the route-table auth-guard test | tests green in CI |
| m21 | `detectLanguages`, source validation and address check, detection clone via `buildCloneInvocation`, `renderProfile`, wizard screens, `POST /api/detect`, `POST /api/projects` | a project created from the UI has a valid `projects/<id>.yaml` with profile `p-<id>` |
| m22 | `ScanLauncher` with `ChildProcessLauncher` (option B), lock, startup cleanup, reason table, run state on the project page | "Run now" produces `/state/p-<id>/reports/report.json` and reports in `/scan-out/admin/<id>/<runId>/`; two projects at once stay apart |
| m23 | Results API, project page tiles, findings list with new/existing marks | counts and list match the report of the run |
| m24 | `en`/`ja` catalogs from the mock, locale picker, check against the mock screens | the pass line of §8.2 holds; no mock-only strings |
| m25 | Playwright test from a fresh clone (§8.2) in CI | green on CI (Linux engine) |

## 10. Pre-blog polish (2026-12-03)

The first public article shows this UI in screenshots. An audit of the running UI (first run, Japanese text,
looks, states, fit with the article, gaps) found the items below. This section is the spec for the ones taken
into this round. Out of this round: the arm64 image (P1-1 step 4), retaking the README and article images (P2-13)
and the article text (P2-14); P2-7, P2-9 to P2-12 and P2-18 to P2-29 stay open for a later round.

Common rules for every item:

- **Which catalog a string goes to (§5.2, pass line of §8.2).** The mock's `i18n/en.json` is the source of 40
  locales; its README says a change of an English meaning must update the 38 machine translations too. So:
  - a fix of the Japanese wording only (the English stays right) edits the key in **both**
    `docs/mocks/admin-ui/i18n/ja.json` and `admin-ui/i18n/ja.json`, with the same text;
  - a new meaning, or text that is true of the shipped UI only (for example it names a feature the mock has and
    this version does not), goes to a **new `admin.*` key** in `admin-ui/i18n/en.json` and `ja.json`, and the UI
    stops using the mock key. Mock keys are reused where the mock already has the right text (`cell.*`,
    `runStatus.partial`, `nav.menu`, `common.copy`, `common.copied`, `common.copyFailed`).
- **Stylesheet.** `tests/unit/admin-ui-assets.test.ts` requires the shipped `styles.css` to equal the mock's (minus
  the `mock` lines). A CSS change is made in both files, so the mock keeps showing what ships.
- **Code rules.** No `switch`; each branch states its condition, and an unknown code is shown with an explicit
  fallback (the raw code or `admin.errInternal`), not by an `else` that guesses. Data is set with `textContent`
  only (G-7). No scanner or CLI stderr text reaches disk, the API or the screen (G-10).
- **Plain Japanese.** No packed or stiff words (「検査器」「置き場」「書き切り」「束ねる」); English words that have a
  usual Japanese form are written in it (リポジトリ・プロジェクト・サービス・コミット・ワークフロー・SQL インジェクション).
  Tool names (semgrep, trivy …) and commands stay as they are.
- **Browser tests.** "Browser" in the test lines below means the new in-process harness of §10.11
  (`tests/browser/admin-ui.browser.ts`: a stub launcher, a fixture store, no docker, never the real CLI). The
  docker test from a fresh clone (`tests/browser/admin.browser.ts`, §8.2) keeps its flow; its expectations follow
  this section (per-screen titles of §10.5, the setup commands of §10.8, the step 2 heading of §10.6, the state
  marker and the checks table of §10.1, one toast without the run id of §10.6, the `f-row plain` rows of §10.10).
  It runs only in the CI job `admin-browser` of the public repository (it needs docker), so a change of this
  section is checked against it locally before the public sync.
- **Redraws.** Every screen of this section calls `draw()` only through `redraw()` (§10.5). State that must outlive
  a redraw (busy flags, the open "Show all" rows, the open menu, the row of an exclusion error) lives in the
  screen's closure or in `S`, never in the DOM that `draw()` rebuilds.

### 10.1 P0-1 Show which checks did not run

Today a run whose scanner failed shows a red "Failed / The scan failed." and, on the same page, severity tiles
and the findings list as if everything was checked. In the audit, `trivy_fs` failed (its first download of the
vulnerability database timed out) and the page read as "0 critical, 0 high". `report.json` already has
`scannersRun`, `scannersFailed`, `scannersSkipped` and `scannersDisabled`; neither the server nor the UI reads
them.

**Decision: `RunState` stays `queued | running | done | failed`; "partial" is a derived outcome, not a run
state.** Reasons:

1. `RunState` and `RunReason` are the outcome of the process (§3.5): exit code, deadline, clone, restart. They are
   written to `runs/<id>/<runId>.json` and are the contract of `ScanLauncher`, which option A must also meet.
   Whether every check ran is a property of the report, which the launcher does not read. Putting it in
   `RunState` would make the launcher parse reports, and option A would have to do the same.
2. It can be computed at read time from the report and the run record ("API" below), so no stored run record
   changes and no migration is needed; runs recorded before this change get the same answer.
3. The mock already has the look: `runStatus.partial` ("Partial" / 「一部」) with the class `run-partial` (yellow,
   `docs/mocks/admin-ui/styles.css:225`), used for runs that finished but did not inspect everything
   (`docs/mocks/admin-ui/app.js:266,271`). The UI shows that badge for the derived outcome, so the screen matches
   the mock without a new run state.
4. G-10 already allows "per-scanner reason codes of ADR-0008 from the report" next to the run-level code.

**Guarantees.**

- The project page lists every scanner of the project's chosen scope with its state in the report of the latest
  run: ran, partly inspected, skipped, failed, off, not in this version, or no record.
- A skipped or failed scanner shows only its ADR-0008 reason category (`classifyReason`, `src/core/history.ts:45`);
  a scanner the admin left out at creation shows an admin code (`no_lockfile`, `no_git`) only when the facts saved
  with the project say so, and `not_checked` when the project has no saved facts (§10.7). No `head` text, no
  `note`, no stderr.
- When at least one chosen scanner did not run fully, a warning stands **above the severity tiles** (it is drawn
  before them), the run badge is "Partial" (some ran) or "Failed" (none ran), never "Succeeded", the empty list
  never says 「お疲れさまでした」 / "Well done", and the end-of-run message does not read as a clean result.
- The rows are shown only for a report that belongs to the latest run (`reportAt >= run.startedAt`). A report of an
  earlier run is labelled as such, so a run that failed before writing a report (for example `clone_failed`)
  does not borrow the rows of an older one.

**Non-guarantees.**

- The cause inside the tool (for example "database download timed out") is not shown: it exists only in stderr,
  which G-10 keeps out. The next-step hint is chosen by scanner and category, not read from the tool's text, so it
  says what usually helps, not what happened.
- Findings that a failed scanner would have found are not estimated; the note only says the numbers may be low.

**Assumptions.**

- The report's `generatedAt` and the run record's `startedAt` come from the same container clock.
- `scannersDisabled` is present in reports made by this version (ADR-0008 item 4); in an older report without it,
  a scanner the admin left out shows as "no record".

**Accepted limits.**

- The hint for `trivy_fs` names the first download of the vulnerability list (2–3 GB) because that is the common
  first-run failure; it is shown for any `trivy_fs` failure or timeout, also when the real cause is another one.
- A `skipped` scanner turns the outcome to partial even when the skip is harmless. In a UI project skips are rare,
  because the admin already leaves out `npm_audit` without a lockfile and `gitleaks` when the git history cannot
  be read — no `.git`, or a worktree / submodule `.git` file that points outside the mount, checked by the same
  function as the gitleaks pre-check (§10.7). A folder whose `.git` breaks after the project was made still
  turns every run partial (`unreadable-target`); the row says why.
- A failed run whose report is complete (for example `timeout` or `admin_restarted` after the report was written)
  shows "Failed" with the run's reason next to complete results. Both are true: the process failed, the report
  is whole.

**API.** `GET /api/projects/:id` keeps `project`, `run` and `results`; `results` gains `coverage`.
`GET /api/projects/:id/findings` returns the **same** object as its `summary` (one function builds it for both
handlers, with `coverage`), because the UI replaces `data.results` with the findings' `summary`
(`admin-ui/app.js` `loadFindings`); without this the badge and the warnings would vanish once the list loads.
A unit test asserts that both answers carry equal `coverage` for the same store.

```ts
type ScannerRowState = 'ran' | 'partial' | 'skipped' | 'failed' | 'disabled' | 'not_implemented' | 'no_record';
type ScannerRowReason = ReasonCategory /* ADR-0008, src/core/history.ts:22 */ | 'no_lockfile' | 'no_git' | 'not_checked';
interface ScannerRow {
  id: ScannerChoice;          // npm_audit, semgrep, gitleaks, trivy_fs, zizmor, checkov, trivy_config,
                              // osv_scanner, install_guard (2026-12-09)
  scope: ScopeId;             // the scope row it belongs to (SCOPE_SCANNERS, src/admin/projects.ts:25)
  state: ScannerRowState;
  reason: ScannerRowReason | null;   // set for skipped, failed and disabled; null otherwise
}
interface Coverage {
  ofRun: string | null;       // runId of the latest run when the report is readable and is its report (run done
                              // or failed and reportAt >= run.startedAt); null otherwise (always null for 'unknown')
  outcome: 'complete' | 'partial' | 'none' | 'unknown';
  scanners: ScannerRow[];     // [] when outcome is 'unknown'
}
```

- Built in `src/admin/results.ts` from `cellFor` (`src/dashboard/data.ts:199`). From each cell **only `state` and
  `category` are copied**; `head`, `note`, `uninspected` and `executedChecks` are dropped (an allow-list, so a new
  field of `Cell` does not leak). States map one to one, with `not-implemented` → `not_implemented` and
  `no-record` → `no_record`.
- Coverage depends on `report.json` only. `outcome` is `unknown` when the results problem is `report_missing` or
  `report_unreadable`. With a readable report and a missing or unreadable index (`index_missing`,
  `index_unreadable`), coverage is computed from the report as usual; the index problem is shown as today.
- Rows: for each scope row of `project.scope`, each scanner of `SCOPE_SCANNERS[scope]`. A scanner of the scope that
  is not in `project.scanners` is `disabled`, with the reason taken from the facts saved with the project
  (§10.7): `npm_audit` with `facts.npmLockfile === false` → `no_lockfile`; `gitleaks` with `facts.gitRepo === false`
  → `no_git`; a project without saved facts (made before this change) → `not_checked`.
- `outcome`: `unknown` when there is no readable report; `complete` when every scanner of `project.scanners` is
  `ran`; `none` when none of them is `ran` or `partial`; `partial` in every other case.
- `GET /api/projects` adds `outcome` to each item (the same value, or `null` when `ofRun` is null), so the list
  shows the same badge.
- The run record, `RunState`, `RunReason` and `ScanLauncher` do not change.

**Screen.** The full table of the run badge and the reason line. Every row is an explicit condition; there is no
`else`. "Today" means the code before this change (`runBadge`, `admin.reason.<reason>`). The list page uses the
badge column with the item's `outcome` (`null` reads as `ofRun === null`).

| `run.state` | `ofRun` | `outcome` | Badge | Reason line (last-run card) |
|---|---|---|---|---|
| idle (no run) | null | any | today (none) | today |
| `queued`, `running` | any | any | today | today |
| `done`, `failed` | null | any | `run.state` as today (`succeeded` / `failed`) | `admin.reason.<reason>` as today |
| `done` | set | `complete` | `runStatus.succeeded` | `admin.reason.ok` |
| `failed` | set | `complete` | `runStatus.failed` | `admin.reason.<reason>` (the process failed after a complete report) |
| `done`, `failed` | set | `partial` | `runStatus.partial` / `run-partial` | `admin.run.partial`; when `reason` is neither `ok` nor `scan_failed`, also `admin.reason.<reason>` on the next line |
| `done`, `failed` | set | `none` | `runStatus.failed` | `admin.run.noneRan`; when `reason` is neither `ok` nor `scan_failed`, also `admin.reason.<reason>` |
| any other combination | — | — | `run.state` as today, and `console.error` with the three values | `admin.reason.<reason>` as today |

`ofRun` is never set with `outcome === 'unknown'` (see API), so that pair has no row. A `state` value that is not
in the table falls to the last row.

- Last-run card: below the reason line, a table (`tbl`) `admin.run.checks` with columns: check
  (`admin.scanner.<id>`, §10.9), scope (head `admin.run.scopeCol`, cell `easy.plan.<scope>`), result (a `disabled` row
  reads `admin.run.off` "Off", not the mock's `cell.disabled` "Off in config", since the server also turns a check off
  for a missing lockfile or git history; other rows read `cell.<state>`; each is a badge with the mock's
  `cell-<state>` class), and reason (`admin.scanReason.<reason>`, plus `admin.scanHint.trivy_fs` for a failed
  `trivy_fs` row or `admin.scanHint.retry` for another failed row).
- Above the severity tiles (in `screenProject.draw`, appended **before** `sevTiles`, not inside `resultsCard`):
  when `ofRun !== null` and the outcome is `partial`, an `alert warn` with `admin.results.partialNote`; when
  `ofRun !== null` and the outcome is `none`, an `alert warn` with `admin.results.noneNote` (review of 2026-12-03:
  「一部」 was false when no check finished); when the report is older than the latest run's start and that run is done or failed, a `help` line
  `admin.results.olderReport` (it replaces `admin.results.reportAt`).
- Severity tiles: not drawn when the outcome is `none` (all zeros would read as "nothing found").
- Empty findings list: `ff.emptyClean` only when the outcome is `complete`. With the outcome `partial` the empty
  list shows `admin.results.emptyPartial`; with `none`, `admin.results.emptyNone` (it does not speak of "the checks
  that ran"). With `unknown` the list is not loaded (no report).
- Sentences joined on one line (the reason and hint of a check, the elapsed time and the first-run estimate) are
  separated by a space in `en` and by nothing in `ja` (no space after 「。」).
- End-of-run message (§10.3): picked by the outcome of the run that just ended, see §10.3.

**Text (en / ja).**

| Key | en | ja |
|---|---|---|
| `runStatus.partial` (mock) | Partial | 一部 |
| `cell.*` (mock, 7 keys) | as in the mock | new ja in both `ja.json` files (the English stays): `cell.ran` 実行済み, `cell.partial` 一部だけ調べた, `cell.skipped` 実行せず, `cell.failed` 失敗, `cell.disabled` オフ (mock only; the shipped catalogs use `admin.run.off`), `cell.not_implemented` この版では未対応, `cell.no_record` 記録なし |
| `admin.run.checks` | Checks of this run | この回の検査 |
| `admin.run.check` | Check | 検査 |
| `admin.run.result` | Result | 結果 |
| `admin.run.scopeCol` | What it looks for | 調べる内容 |
| `admin.run.off` | Off | オフ |
| `admin.run.partial` | Some checks did not run. The results of the others are below. | 一部の検査が動きませんでした。動いた検査の結果を下に出しています。 |
| `admin.run.noneRan` | No check finished. See the list of checks. | 終わった検査がありません。検査の一覧を見てください。 |
| `admin.results.partialNote` | Not every check ran in this scan, so the numbers may be lower than they really are. See "Checks of this run" above. | この回は一部の検査が動いていません。数は実際より少なく出ている可能性があります。上の「この回の検査」を見てください。 |
| `admin.results.olderReport` | These are the results of an earlier scan ({when}). The latest scan did not write new results. | これは前の検査（{when}）の結果です。最新の検査では新しい結果が出ませんでした。 |
| `admin.results.emptyPartial` | No open findings from the checks that ran. The checks that did not run are not included. | 動いた検査では、未解決のものはありません。動かなかった検査の分は入っていません。 |
| `admin.results.noneNote` | No check finished in this scan, so there are no numbers to show. See "Checks of this run" above. | この回はどの検査も終わっていないため、出せる数はありません。上の「この回の検査」を見てください。 |
| `admin.results.emptyNone` | No check finished, so this list is empty. It does not mean that nothing was found. | 終わった検査がないため、一覧は空です。問題が見つからなかったという意味ではありません。 |
| `admin.scanReason.not_checked` | Off: this was not looked at when the project was made. | オフ：プロジェクトを作った時に、この点を確かめていません。 |
| `admin.scanReason.not-configured` | Nothing is set for this check to look at. | この検査で調べる対象が設定されていません。 |
| `admin.scanReason.unavailable` | The tool could not be started. | ツールを起動できませんでした。 |
| `admin.scanReason.credential` | The sign-in details for this check were refused. | この検査に使う認証情報が通りませんでした。 |
| `admin.scanReason.unreadable-target` | The folder could not be read, is empty, or has no git history. | フォルダを読めないか、空か、git の履歴がありません。 |
| `admin.scanReason.timeout` | The tool took too long and was stopped. | 時間がかかりすぎたため止めました。 |
| `admin.scanReason.parse-failed` | The tool's output could not be read. | ツールの出力を読めませんでした。 |
| `admin.scanReason.empty-report` | The tool said it found problems but wrote no list, so its result is not used. | ツールは問題があると答えましたが一覧が空だったため、結果を使っていません。 |
| `admin.scanReason.check-count-drop` | The tool checked far fewer rules than last time, so its result is not used. | 前回より調べた規則の数が大きく減ったため、結果を使っていません。 |
| `admin.scanReason.partial-scan` | Some parts could not be checked. | 一部を調べられませんでした。 |
| `admin.scanReason.exit-code` | The tool ended with an error. | ツールがエラーで終わりました。 |
| `admin.scanReason.no-output` | The tool ended without a result. | ツールが結果を出さずに終わりました。 |
| `admin.scanReason.other` | The tool did not finish for another reason. | ほかの理由で終わりませんでした。 |
| `admin.scanReason.no_lockfile` | Off: no package-lock.json was found. | オフ：package-lock.json が見つからなかったためです。 |
| `admin.scanReason.no_git` | Off: the git history of this folder cannot be read (no .git, or a .git that points outside the scanned folder). | オフ：このフォルダの git の履歴を読めないためです（.git がないか、.git が検査するフォルダの外を指しています）。 |
| `admin.scanHint.trivy_fs` | The first scan downloads the vulnerability list (2–3 GB). Check the network, then press Run now. | 初回は脆弱性の情報（2〜3 GB）を取り込みます。通信を確かめてから「今すぐ実行」を押してください。 |
| `admin.scanHint.retry` | Press Run now to try again. | 「今すぐ実行」でもう一度試してください。 |

**Tests.**

- Unit (`tests/unit/admin-results.test.ts`), table-driven over fixture reports: all ran → `complete`; `trivy_fs`
  failed with a reason whose stderr part holds a marker string (`SECRET-STDERR-1`) → row `failed` / `exit-code`,
  outcome `partial`, and the marker appears nowhere in the JSON of `GET /api/projects/:id`; all failed → `none`;
  a skip → `partial`; scope `parts` with saved facts `npmLockfile: false` → `npm_audit` row `disabled` /
  `no_lockfile`; the same project without saved facts → `not_checked`; a report older than `run.startedAt` →
  `ofRun: null`; no report → `unknown`, `ofRun: null` and `scanners: []`; a readable report with no index →
  coverage as usual; a cell with `head` and `note` → neither appears in the JSON; `GET /api/projects/:id` and
  `GET /api/projects/:id/findings` carry equal `coverage`.
- Unit for the badge and reason table: one case per row of the table above, plus an unknown `state`.
- Unit (`admin-i18n.test.ts`): the `DYNAMIC` table gains `cell.` (7 states), `admin.scanReason.` (every
  `REASON_CATEGORIES` entry plus `no_lockfile`, `no_git`, `not_checked`), `admin.scanHint.` (`trivy_fs`, `retry`),
  and `runStatus.` gains `partial`.
- Browser (harness of §10.11): a project whose report has `trivy_fs` failed shows the "Partial" badge, the row
  "Outdated library check (trivy) — Failed — The tool ended with an error" with the hint, and the warning whose
  top edge is above the top edge of `.tiles`, in `en` and `ja`, **also after the findings request has answered**
  (the test waits for it); the same project with no open findings shows `admin.results.emptyPartial`, not
  `ff.emptyClean`.
- Real UI, once before the blog: the docker image on a Mac, a first scan with the network cut during the trivy
  download; the screenshot is kept as evidence.

### 10.2 P1-1 Show that sign-in is working (without the arm64 image)

On Apple silicon the amd64 image runs scrypt (N=2^17) under emulation: 14–38 s for one user, minutes under load.
The button stays enabled with the same label, so people press it again and the attempts queue (§4: at most 2
scrypt calls at a time; attempts on one email run one after another).

**Guarantees.** While a sign-in or first-admin request is in flight: the submit button has `aria-disabled="true"`
(not the `disabled` attribute, so keyboard focus stays on it) and shows a spinner and `admin.auth.signingIn` /
`admin.setup.creating`; the form has `aria-busy="true"`; a second submit (Enter or click) sends nothing; the
language picker cannot start a second send (the busy flag lives in `S.authBusy`, which `render()` keeps, so a
language change during the wait redraws the busy form). The busy state ends on every answer, including errors
and a failed `fetch`; a failed `fetch` shows `admin.errNetwork`. The login screen shows one line on how to reset
a forgotten password. The README says that sign-in can take about a minute on Apple silicon.

**Non-guarantees.** The wait itself does not get shorter; that needs the arm64 image (out of this round). No
progress percentage (scrypt reports none).

**Assumptions.** The reset command of §4 is the only way back (decided 2026-11-30).

**Accepted limits.** The "about a minute" figure comes from one Mac with one user; under load it can be longer.

**API.** None.

**Screen.** `screenLogin` and `screenSetup` read the busy flag from `S.authBusy` (set before the request, cleared
in both the answer and the failure path); `api()` turns a rejected `fetch` into `{ status: 0, data: {} }`, and
`status === 0` shows `admin.errNetwork`. Every caller of `api()` treats `0` as "no answer" (review of 2026-12-03):
sign-out counts as done only on `200` (or `401`, the session was already gone); on `0` it shows
`admin.errNetwork` as an error toast, on another status `admin.errInternal`, and in both cases the session and the
screen stay as they were. `loadSession()` and `loadSetup()` keep what they knew on `0`. The button gets `aria-disabled="true"`, an inner `span.spinner`
(`aria-hidden="true"`) and the busy text; `onsubmit` returns early while `S.authBusy`; the form gets `aria-busy`. Under
the rate-limit note: `admin.auth.forgot` followed by
`code('docker compose -f docker/compose.yaml exec admin secscan admin reset-password --email <email>')`. CSS (mock
and shipped): `.spinner`, a 12 px ring turning with `animation: spin 1s linear infinite`, without the animation
under `prefers-reduced-motion`.

**Text.**

| Key | en | ja |
|---|---|---|
| `admin.auth.signingIn` | Signing in… On a Mac with Apple silicon this can take about a minute. | サインインしています…（Apple silicon の Mac では 1 分ほどかかることがあります） |
| `admin.setup.creating` | Creating the admin… On a Mac with Apple silicon this can take about a minute. | 管理者を作成しています…（Apple silicon の Mac では 1 分ほどかかることがあります） |
| `admin.auth.forgot` | Forgot the password? Run this on the computer where secpatrol runs: | パスワードを忘れた時は、secpatrol を動かしているパソコンで次を実行します： |
| `admin.errNetwork` | Could not reach the admin. Check that it is running, then try again. | 管理画面に接続できませんでした。動いているか確かめてから、もう一度試してください。 |

README (en next to the image note, line 31; ja next to line 541): "On Apple silicon, signing in and creating the
admin can take about a minute, because the password check runs through emulation of the Intel image." /
「Apple silicon の Mac では、Intel 向けの image を変換しながら動かすため、サインインと管理者の作成に 1 分ほどかかることがあります。」

**Tests.** Unit (static, `admin-ui-assets.test.ts`): both forms set `aria-busy` and `aria-disabled` while busy,
read `S.authBusy`, and `onsubmit` returns early when busy. Browser (harness of §10.11, `/api/login` delayed 2 s
with `page.route`): the button has `aria-disabled="true"` and the busy text and stays `document.activeElement`; a
second Enter sends no second request (request count); a language change during the wait sends none either; the
button is usable again after a `401`; with `page.route` aborting the request, `admin.errNetwork` shows and the
button is usable again. With `/api/logout` aborted, Sign out shows `admin.errNetwork`, the screen stays signed in,
and a reload is still signed in.

### 10.3 P1-2 Show progress while the first scan runs

**Guarantees.**

- While no report exists (`reportAt === null`), the severity tiles are not shown, and the results card does not
  tell the reader to run a scan: it shows `admin.results.running` while a run is queued or running, and
  `admin.results.none` when idle.
- While a run is queued or running, a progress line (`p.help`, **not** a live region) in the last-run card shows
  the elapsed time since `run.startedAt`, updated at every poll (3 s), and, when the project has no report yet,
  the first-run estimate.
- While a new run runs and the report is from an earlier run, the results card says these are the earlier results.
  When this run's report is already written but the run has not ended, it says the results are in and the run is
  finishing.
- When a run ends during this page view (state goes from queued or running to done or failed), one end message is
  written to a status region (`role="status"`, polite). The message follows the outcome of that run, so a broken
  run never reads as clean:

  | Ended run | Message |
  |---|---|
  | `ofRun` set, `outcome === 'complete'` | `admin.run.ended` with the open count |
  | `ofRun` set, `outcome === 'partial'` | `admin.run.endedPartial` with the open count |
  | `ofRun` set, `outcome === 'none'` | `admin.run.endedNone` |
  | `ofRun === null` (no report of this run) | `admin.run.endedNoResults` |

  The status region holds only this message: it is written once per transition and is not rewritten by polls,
  so a screen reader is given one change.

**Non-guarantees.** No per-scanner progress and no "now running: trivy": the CLI reports none while it runs. The
estimate is a range, not a countdown. When the run ends while the page is not open, no end message is given (the
badge and the last-run card show the result).

**Assumptions.** The browser clock is close to the container clock (elapsed = `Date.now() - startedAt`; a negative
value shows as 0).

**Accepted limits.** The estimate "10–20 minutes for the first scan" comes from the audit's runs on one Mac. It is
shown when the project has no report yet, but the long part (the vulnerability database download) depends on the
container's cache, which the UI cannot see: a second project in the same container is shown the estimate though
its first scan is faster, and a container whose cache was removed is not shown it for a project that already has a
report.

**API.** None (`run.startedAt` is already returned).

**Screen.** In `screenProject`:

- The status region is one `p.help` element with the id `run-status` (`role="status"`, `aria-live="polite"`;
  empty, it takes no space) created **once** when the screen is built, placed before the `wrap` that `draw()` rebuilds, and never removed or
  rebuilt by `draw()`. The screen keeps `prevState` (the run state seen by the previous load) in its closure;
  `load()` writes the end message into the region with `textContent` only when `prevState` was `queued` or
  `running` and the new state is `done` or `failed`, and clears it when a new run starts.
- In `draw`: the partial warning and the older-report line first (§10.1), then `sevTiles` only when
  `reportAt !== null`; the progress line is a plain `p.help` inside the last-run card; the results card picks its
  text by explicit conditions on `run.state`, `reportAt` and `run.startedAt`.

**Text.**

| Key | en | ja |
|---|---|---|
| `admin.results.none` | No scan results yet. | 検査の結果はまだありません。 |
| `admin.results.running` | Scanning. The results appear here when it ends. | 検査中です。終わるとここに結果が出ます。 |
| `admin.run.elapsed` | Scanning… {min} min so far. | 検査中です（{min} 分経過）。 |
| `admin.run.firstEstimate` | The first scan downloads the vulnerability list and can take 10–20 minutes. | 初回は脆弱性の情報を取り込むため、10〜20 分かかることがあります。 |
| `admin.results.earlier` | Results of the previous scan ({when}). They are replaced when the current scan ends. | 前の検査（{when}）の結果です。今の検査が終わると入れ替わります。 |
| `admin.results.finishing` | The results of this scan are in. The scan is finishing. | この回の結果が出ました。検査の後片付けをしています。 |
| `admin.run.ended` | The scan has ended: {n} open finding(s). | 検査が終わりました：未解決 {n} 件。 |
| `admin.run.endedPartial` | The scan has ended, but some checks did not run: {n} open finding(s) from the checks that ran. | 検査が終わりましたが、一部の検査が動いていません。動いた検査での未解決は {n} 件です。 |
| `admin.run.endedNone` | The scan has ended, but no check finished. See the list of checks. | 検査が終わりましたが、終わった検査がありません。検査の一覧を見てください。 |
| `admin.run.endedNoResults` | The scan has ended without results. See "Last run". | 検査が終わりましたが、結果が出ませんでした。「最終実行」の欄を見てください。 |

`admin.results.none` is an existing admin key whose English text changes; it stays an `admin.*` key.

**Tests.** Unit (static): `sevTiles(` is reached only under `reportAt !== null`; the element with `role: 'status'`
is created outside `draw` and `draw` does not reference it; the progress line has no `role`. Unit for the end
message: one case per row of the table above. Browser (harness of §10.11, the stub launcher answers `running`):
no `.tiles`, the text `admin.results.running` and the elapsed line; the status element is the same node (a
JS handle compares equal) across three polls and a `MutationObserver` on it sees no change; then the stub answers
`done` with a fixture report whose `trivy_fs` failed, and the observer sees exactly one change, to
`admin.run.endedPartial`.

### 10.4 P1-3 Plain Japanese, no 「検査器」, no stray English

**Guarantees.** No shipped Japanese string contains 「検査器」「置き場」「書き切り」「開いている数」 or the English
words repository / repo / project / service / commit / workflow / SQL injection. The exclusion error names the row
and the one rule that row breaks. The mock's `ja.json` has the same new text for every mock key changed here.

**Non-guarantees.** The 38 machine-translated locales of the mock are not touched (their English source does not
change). Tool names and commands stay in English.

**Assumptions.** The English text of these keys is right; only the Japanese is reworded.

**Accepted limits.** P2-9 (one word per thing on every screen) and P2-11 (「外す」 for two meanings) are a later
round; this round fixes only the words listed here.

**API.** None. The server's `400` for `excludePaths` keeps naming the field only; the UI checks the rows before
sending, so the per-row message comes from the UI, and a `400` from the server falls back to `excl.err`.

**Screen.** One function `checkExcludeRows(rows)` returns `null` or `{ key, row, field }` (`row` 1-based, `field`
`glob` | `reason` | `null`). It checks, in this order: more than 50 filled rows → `admin.excl.err.tooMany`
(`row: null`); then row by row, top to bottom, and in each row: glob or reason longer than 200 characters →
`admin.excl.err.long` (field: the long one, glob first); glob not of the shape `folder/*` →
`admin.excl.err.glob`; empty reason → `admin.excl.err.reason`. A 201-character glob therefore gets `long`, not
`glob`. `wizError` (scope step) keeps returning a string (the message) and also stores the result in `w.exErr`;
the project page stores it in its closure as `exErr`. `draw` reads `w.exErr` / `exErr` and sets
`aria-invalid="true"` on that row's `field` input (both inputs when `field` is null), and clears it on the next
check that passes.

**Text, Japanese only (mock and shipped `ja.json`; English unchanged).**

| Key | ja (new) |
|---|---|
| `easy.plan.codeBugsHelp` | SQL インジェクションや危ないファイルの扱いなど。 |
| `easy.plan.leaksHelp` | 過去のコミットも含めて探します。 |
| `easy.plan.infraCodeHelp` | Terraform・Docker・CI のワークフローがあれば検査します。CI が部品を safe-chain を通して入れているかも見ます。 |
| `excl.title` | 検査結果から除外するフォルダ |
| `excl.help` | ここに書いたフォルダの検出結果は、未解決の数にも通知にも入りません。報告には件数つきで残ります。試験用のデータ・教材・ほかの人のコードを取り込んだフォルダに使います。 |
| `excl.glob` | フォルダの指定（glob） |
| `excl.globHelp` | 先頭のフォルダ名はそのまま書き、その下を * で指定します。例: tests/fixtures/*。先頭のフォルダ名には * を使えません。 |
| `excl.add` | フォルダを追加 |
| `excl.none` | 除外するフォルダはありません。 |
| `excl.saved` | 保存しました。次の検査から新しい設定で除外します。 |
| `excl.err` | 除外の設定に誤りがあります。各行に folder/* の形の指定（先頭のフォルダ名はそのまま・200 字まで）と理由（200 字まで）を書いてください。50 行までです。 |
| `excl.counts` | {total} 件・うち新規 {n} 件 |
| `excl.yamlHelp` | CI の検査は、このプロジェクトではなく、そのリポジトリの secscan.yaml を読みます。CI でも同じフォルダを除外するには、次の行を secscan.yaml に足してください。 |
| `results.excluded` | 除外したフォルダの検出結果 {n} 件は数えていません。 |
| `results.excludedReturned` | 除外の設定から外れたため、数に戻った検出結果が {n} 件あります。 |
| `results.excludedOverHalf` | リポジトリを調べる検査ツールの検出結果 {total} 件のうち {n} 件が、除外したフォルダにあります。わざと脆弱にした試験用のコードなどを外しているなら、このままで構いません。そうでなければ、除外したフォルダを見直してください。 |

**Text, admin keys (Japanese of two existing keys; new keys in both).**

| Key | en | ja |
|---|---|---|
| `admin.projects.sub` | (unchanged) | プロジェクトは検査するコードです。起動の時に SCAN_TARGET で渡したフォルダの中のフォルダか、公開のリポジトリを指定します。ウィザードで追加し、プロジェクトのページから検査を実行します。 |
| `admin.runStopping` | (unchanged) | 管理画面のサービスが止まるところです。戻ってから、もう一度検査を始めてください。 |
| `admin.excl.err.glob` | Row {row}: write the folder as folder/* — the first folder name in full, with no * in it. | {row} 行目：指定は folder/* の形にしてください（先頭のフォルダ名はそのまま書き、* は使えません）。 |
| `admin.excl.err.reason` | Row {row}: write a reason. | {row} 行目：理由を書いてください。 |
| `admin.excl.err.long` | Row {row}: keep the folder and the reason to 200 characters each. | {row} 行目：指定と理由は、それぞれ 200 字までにしてください。 |
| `admin.excl.err.tooMany` | Up to 50 folders can be left out. | 除外するフォルダは 50 件までです。 |

**Unused keys.** Keys the shipped UI stops using in this round are removed from the shipped `en.json` and
`ja.json` (the mock keeps them): `runs.queued` (§10.6), `setup.step1` and `setup.step2` (§10.8). A unit test
asserts that these three keys are in neither shipped catalog nor in `app.js`. (A general "no unused shipped key"
test is not part of this round.)

**Tests.** Unit (`admin-i18n.test.ts`): a new test strips placeholders (`/\{[^}]*\}/g`) from each shipped `ja`
value and then fails if it matches
`/検査器|置き場|書き切り|開いている数|\b(repository|repo|project|service|commit|workflow|SQL injection)\b/i`. Only
placeholders are stripped; a command that contains one of these words is shown with `code()` outside the catalog
(as §10.2 and §10.8 do). `admin.runAlready` (「{project} はすでに実行中です」) passes after the strip. The existing
mock-equality test keeps both `ja.json` files in step. Unit for the row check: a table of rows → the expected
key, row and field, including a 201-character glob (`long`) and 51 rows (`tooMany`).

### 10.5 P1-4 Keep keyboard focus; a title per screen

`draw()` rebuilds the DOM, so focus falls back to `<body>` after toggling a scope checkbox, pressing Remove,
submitting an empty sign-in, or opening a list link.

**Guarantees.**

- Every input, checkbox, radio, select and button that a `draw()` builds has a stable `id` (for example
  `wiz-src-path`, `wiz-scope-leaks`, `excl-3-glob`, `comp-2-lang-go`, `login-submit`), and every page's `h1` has
  the id `page-h1` and `tabindex="-1"`, also the placeholder `h1` drawn before the data has loaded
  (`pageHead(id)`), so the loaded one keeps the same id.
- A helper `redraw(fn)` keeps the focused element's `id` (and the caret of a text input), runs `fn`, and focuses
  an element again: the one with that `id` when it still exists; else the id in the lost element's
  `data-focus-fallback` attribute (read before `fn` runs) when that exists — a Remove button names its list's add
  button, the wizard's Back button names the step's Next button; else `page-h1`. Focus never stays on `<body>`
  after a redraw that started with focus inside the screen.
- **Every** call that rebuilds a screen goes through `redraw`: each screen defines `draw` as
  `function () { redraw(drawNow); }`, so the poll, `load()`, `loadFindings()`, event handlers and answers of
  requests all keep focus. A unit test (static) fails when a screen calls `drawNow` other than through `redraw`.
- After a route change (`render`), `page-h1` gets focus. Because the loaded `h1` has the same id, a later draw
  keeps it there.
- `document.title` is `{screen} - {app}`, where the screen is sign-in, first-run setup, Projects, Add project or
  the project id.

**Non-guarantees.** Focus does not move to a toast (toasts are read by their `aria-live` region).

**Assumptions.** `id`s are unique within one screen; row `id`s use the row index, which is stable within one draw.

**Accepted limits.** The caret of a text input is kept; its scroll position inside the input is not.

**API.** None.

**Screen.** As above. §5.2's sentence "it sets `<html lang>` and `document.title`" now means the per-screen title.

**Text.** `admin.docTitle`: en `{screen} - {app}`, ja `{screen} - {app}`. Screen names are the existing
`auth.signInTitle`, `setup.title`, `projects.title`, `wiz.title`; `{app}` is `app.title`.

**Tests.** Browser (harness of §10.11): Space on a scope checkbox, Enter on Remove of an exclusion row, an empty
sign-in submit, following a project link, and Enter on Back at the wizard's last step back to step 1 each leave
`document.activeElement` on the expected element (not `BODY`); with the stub launcher answering `running`, focus
in an exclusion input (caret in the middle) is still there, with the same caret, after three polls, and focus on
`page-h1` after a project link is still on `page-h1` after the project's data has loaded; `document.title`
matches each screen in `en` and `ja`.

### 10.6 P2-1, P2-2, P2-3, P2-5: wording of the wizard and the project page

**Guarantees.**

- P2-1: step 2 no longer mentions templates or merging (this version has neither), and a folder source is not
  called a repository: the title, help, path label and the "no components" error say "the code".
- P2-2: no toast shows a run id. Creating a project with "run now" shows one toast; Run now shows one toast.
- P2-3: the line "{n} finding(s) … are not counted" is shown only when `n > 0`; the note while a scan runs says when
  saving becomes possible, not "save again".
- P2-5: the card holding source, components and checks is titled "What is scanned".

**Non-guarantees.** The help of the source step (`wiz.repoHelp`, `wiz.localPathHelp`, P2-7) is not changed in this
round.

**Assumptions / accepted limits.** None beyond the common rules.

**API.** None.

**Screen.** `stepHelp('components')` reads `admin.wiz.stepHelp.components`; the components step reads
`admin.wiz.detectTitle`, `admin.wiz.detectHelp`, `admin.comp.path`, and `wizError` returns
`admin.wiz.errNoComponents`. The create handler picks one toast by explicit conditions on the answer:
`run.runId` set → `admin.runs.createdStarted`; `runNow` was false (`run === null`) → `wiz.created`;
`run.skipped === 'stopping'` → `admin.runs.createdNotStarted` (warn); `run.skipped === 'already_running'` →
`admin.runs.createdStarted` (a run of this id is running); any other answer → `wiz.created` and `console.error`
with the value. `runNow` shows `admin.runs.started`. The page's busy note reads `admin.excl.busy`. The card title is
`admin.project.what`.

**Text.**

| Key | en | ja |
|---|---|---|
| `admin.wiz.stepHelp.components` | Detect the parts of your code, then check, edit or remove them. | コードの各部分を検出し、確かめて、必要なら直すか削除します。 |
| `admin.wiz.detectTitle` | Detect from the code | コードから検出 |
| `admin.wiz.detectHelp` | Reads file names and manifest files only (package.json, composer.json, pyproject.toml, go.mod, *.tf …). No code is run. The result is a suggestion: edit or remove it. | ファイル名とマニフェストのファイル（package.json、composer.json、pyproject.toml、go.mod、*.tf など）だけを読みます。コードは実行しません。結果は提案なので、直すか削除してください。 |
| `admin.comp.path` | Path in the code | コード内のパス |
| `admin.wiz.errNoComponents` | Add at least one component, or detect them from the code. | コンポーネントを 1 つ以上追加するか、コードから検出してください。 |
| `admin.runs.createdStarted` | Project {id} created. The first scan has started; its results appear on this page when it ends. | プロジェクト {id} を作成しました。最初の検査を始めました。終わるとこのページに結果が出ます。 |
| `admin.runs.started` | The scan has started. Its results appear on this page when it ends. | 検査を始めました。終わるとこのページに結果が出ます。 |
| `admin.runs.createdNotStarted` | Project {id} created. The scan did not start because the admin is stopping. Start it from this page when the admin is back. | プロジェクト {id} を作成しました。管理画面が止まるところだったため、検査は始まっていません。管理画面が戻ってから、このページで検査を始めてください。 |
| `admin.excl.busy` | You can save after the scan ends. | 検査が終わると保存できます。 |
| `admin.project.what` | What is scanned | 検査する内容 |

**Tests.** Unit (`admin-i18n.test.ts`): `DYNAMIC['wiz.stepHelp.']` becomes `['source']` and
`DYNAMIC['admin.wiz.stepHelp.']` gains `components`; `runs.queued` is no longer used. A static check that
`results.excluded` is guarded by `> 0`. Browser (harness of §10.11): after create with run now there is exactly
one toast, and no toast text contains the run id; with the stub launcher answering `{ skipped: 'stopping' }` the
one toast is `admin.runs.createdNotStarted`.

### 10.7 P2-6 Say why "Passwords and keys" starts off

**Correction to the audit.** The audit proposed 「今のファイルだけを調べるにはオンにしてください」. That is not true:
gitleaks reads the git history, and secpatrol refuses to run it on a folder whose git history it cannot resolve
(`gitRepoPreflight`, `src/core/exec.ts:182`: no `.git`, or a worktree / submodule `.git` file whose `gitdir:` is
outside the mount). Turning it on for such a folder would make every run partial (§10.1).

**Problem found in review (2026-12-03).** The first version of this section dropped gitleaks whenever
`facts?.gitRepo` was not `true`. But the server has no facts when Detect was never pressed (Detect is optional),
when the 30-minute detection cache has expired, or after a restart (`src/admin/server.ts` `handleCreateProject`:
`facts = null` for a url source). Every such url project would lose its secret scan while the wizard showed the row
on, and the project page would give the false reason `no_git`. `npm_audit` has the same flaw today. This section
is written to close that.

**Guarantees.**

- The scope step is shown only with facts of the current source. When it opens and the wizard has no detection
  of the current source (`w.detectionId` null, or the source changed since), it calls `POST /api/detect` itself
  (the same call as the Detect button; it stores only `detectionId` and `facts`, and does not touch the components
  the admin added or edited). Until the answer comes, the step shows `admin.wiz.checkingSource` and Next is not
  usable; when the call fails, the step shows the detect error and a Retry button, and Next stays not usable.
- With `facts.gitRepo === false` the "Passwords and keys" row is off, its checkbox is disabled, the row says why
  (`admin.wiz.leaksNoGit`), and `leaks` is removed from `w.scope` (also when `w.scopeSet` is true), so the review
  step never lists it. When that leaves the scope empty, the existing "choose at least one" error of the scope
  step applies.
- A url source always counts as a git repository: the server sets `gitRepo: true` for a url source whatever the
  detection says (the server made the clone itself).
- The server never decides on unknown facts. At create, it takes the facts of the request's `detectionId` when that
  detection is of the same source; for a path source without one, it detects again (cheap, as today); for a url
  source without one (cache expired, restart), it answers `409 { error: 'detection_expired' }` and creates
  nothing. The wizard then detects again, goes back to the scope step and shows `admin.wiz.redetected`, so the
  admin sees the rows that will really be used before creating.
- The facts used are saved with the project (`ProjectRecord.facts: { gitRepo: boolean; npmLockfile: boolean }`),
  and the project page's reason for a scanner that is off comes from them (§10.1): `no_git` / `no_lockfile` only
  when the saved fact says so; a project made before this change has no saved facts and shows `not_checked`.
- `facts.gitRepo` is computed with the same check that runs before gitleaks: `gitRepoPreflight` moves to a small
  shared module (`src/core/git-repo.ts`, exported as `gitRepoProblem(dir): string | null`), and both
  `src/core/exec.ts` and `detectProject` (`src/init/wizard.ts`) call it; `gitRepo` is
  `gitRepoProblem(dir) === null`. A worktree folder whose `.git` points outside the mount is therefore
  `gitRepo: false`, and its project leaves gitleaks out with `no_git` instead of failing every run.

**Non-guarantees.** No secret scan of the current files without git history in this version.

**Assumptions.** A url source is cloned by the server, so it has a `.git` directory.

**Accepted limits.**

- A folder that gets a usable `.git` later needs a new project (projects cannot be edited, §1.2).
- For a path source, the facts are taken at create time. If the folder changes between the scope step and create
  (a `.git` or a lockfile added or removed within those minutes), the project uses the facts at create time, which
  can differ from the rows the wizard showed; the project page then shows the real rows and reasons.
- `gitRepoProblem` looks at the folder when the project is made; a `.git` that breaks later is found by the
  pre-check at each run (§10.1 accepted limits).

**API.**

- `POST /api/detect` adds `facts: { gitRepo: boolean, npmLockfile: boolean }` (`gitRepo` always `true` for a url
  source).
- `POST /api/projects`: `409 { error: 'detection_expired' }` for a url source without a matching detection (new
  code; the wizard detects again as above and shows `admin.wiz.redetected`).
- `ProjectStore.create` takes the facts (never `null` any more) and saves them in the record. `scannersForScope`
  (`src/admin/projects.ts:65`) takes `ProjectFacts` (not `| null`) and drops `gitleaks` when `facts.gitRepo` is
  `false`, as it drops `npm_audit` when `facts.npmLockfile` is `false`.

**Screen.** In `scopeStep`: the facts call and its states as above; the `leaks` row gets `disabled` on its checkbox
and a `p.help` with `admin.wiz.leaksNoGit` when `w.facts.gitRepo === false`; the `parts` row keeps its existing
lockfile note.

**Text.**

| Key | en | ja |
|---|---|---|
| `admin.wiz.leaksNoGit` | Off: the git history of this folder cannot be read (no .git, or a .git that points outside the scanned folder), and this check reads the git history. To use it, add the project from a git repository. | オフにしました。このフォルダの git の履歴を読めないためです（.git がないか、.git が検査するフォルダの外を指しています）。この検査は git の履歴を調べます。使うには、git のリポジトリからプロジェクトを追加してください。 |
| `admin.wiz.checkingSource` | Looking at the code to see which checks can run… | どの検査を使えるか、コードを確かめています… |
| `admin.wiz.redetected` | The code was looked at again because the earlier look was too old. Check the rows below, then create the project. | 前回の確認から時間がたったため、コードを確かめ直しました。下の内容を見直してから、プロジェクトを作成してください。 |

**Tests.**

- Unit (`admin-projects.test.ts`): `scannersForScope(['leaks'], { gitRepo: false, … })` has no `gitleaks`; with
  `gitRepo: true` it has. `create` saves `facts` in the record.
- Unit (`git-repo.test.ts`): `gitRepoProblem` on a folder without `.git` → a problem; with a `.git` directory →
  `null`; with a `.git` file pointing to a missing `gitdir` → a problem; `detectProject` agrees with it in all
  three cases.
- API: `/api/detect` on a fixture folder without `.git` returns `facts.gitRepo: false`; on a url source it returns
  `gitRepo: true`; `POST /api/projects` with a url source and an unknown `detectionId` answers
  `409 detection_expired` and writes nothing; with a path source and no `detectionId` it detects and saves the
  facts.
- Unit (coverage): a project record without `facts` and without `gitleaks` → row `disabled` / `not_checked`.
- Browser (harness of §10.11): a path source without `.git` — the wizard detects by itself on the scope step, the
  row is disabled and shows the text, and the review does not list `leaks` even after `leaks` was ticked on a
  source that had `.git`.

### 10.8 P2-8 Setup commands that work as shown

**Guarantees.** The first-run setup screen shows **no start command**: whoever sees this screen has already started
the admin, and the README's start command without `SCAN_TARGET=` would fall back to the default
`${SCAN_TARGET:-..}` of `docker/compose.yaml` and, on a running container, rebuild it with the secpatrol clone as
the scan target. The screen shows one command, `docker compose -f docker/compose.yaml logs admin`, run in the root
of the clone, with a Copy button, and says which log line holds the token. Copy uses
`navigator.clipboard.writeText`; a failure shows `common.copyFailed`.

**Non-guarantees.** How to start the admin is in the README only (with `SCAN_TARGET=/path/to/your/repos`, README
line 27 and line 537).

**Assumptions.** `http://127.0.0.1` and `http://localhost` are secure contexts, so the clipboard API exists. The
token line of the log starts with `first-run setup:` (`src/admin/server.ts`, `startLocked`).

**Accepted limits.** None.

**API.** None.

**Screen.** The steps become: (1) `admin.setup.step1` + `code('docker compose -f docker/compose.yaml logs admin')` +
a `btn small` with `common.copy` (toast `common.copied`); (2) `admin.setup.step2`; (3) `setup.step3` (kept). The
mock keys `setup.step1` and `setup.step2` are no longer used and leave the shipped catalogs (§10.4). The §5.1
setup row and the "Kept" regex in `admin-i18n.test.ts` name `docker compose -f docker/compose.yaml logs admin`.

**Text.**

| Key | en | ja |
|---|---|---|
| `admin.setup.step1` | In the folder of your secpatrol clone, show the admin's log: | secpatrol を取得したフォルダで、管理画面のログを表示します： |
| `admin.setup.step2` | Copy the one-time setup token from the line that starts with "first-run setup:". | 「first-run setup:」で始まる行から、一度だけ使えるセットアップトークンをコピーします。 |
| `common.copy`, `common.copied`, `common.copyFailed` (mock) | as in the mock | as in the mock |

**Tests.** Unit (static): APP_JS has the full logs command, no `up -d admin` and no bare
`code('docker compose logs admin')`. Browser (harness of §10.11): the Copy button puts the exact logs command on the
clipboard (Playwright with clipboard permission).

### 10.9 P2-4 Say the finding text is the tool's own English

**Guarantees.** Above the findings list: one line saying the finding text is the tool's original (English), and one
line saying to start from the top (most urgent first: by priority, which is severity raised for flaws known or
likely to be exploited and for reachable code). A finding title longer than 140 characters is cut there with "…"
and a "Show all" button (`aria-expanded`) that shows the whole text; a row stays open across polls and redraws
until it is closed. The scanner chip shows a plain name with the tool name in brackets.

**Non-guarantees.** Finding texts are not translated. The list is not sorted by severity alone: a medium finding
that is known to be exploited can stand above a critical one, and the line says "most urgent", not "most severe".

**Assumptions.** The list is already in the report's order, which is `sortForReport` (`src/report/model.ts`):
priority (`src/core/priority.ts`: severity with KEV, EPSS and reachability) first, then severity. The UI does not
sort again.

**Accepted limits.** The cut is by characters, not by rendered lines.

**API.** `ResultFinding` gains `scannerId` (the `ScannerChoice` of `scanner`, the reverse of
`SCANNER_FINDING_NAMES`, `src/core/pipeline.ts:67`; `null` when unknown).

**Screen.** In `resultsCard`, two `p.help` lines before the list; in `findingRow`, the cut title and the button. The
open rows are kept in `screenProject`'s closure as a `Set` of finding fingerprints (`openTitles`), outside `draw`;
the button toggles the fingerprint and redraws, and `findingRow` reads the set. The set is cleared only when the
findings are loaded for a newer report. The chip text is `admin.scanner.<scannerId>` when `scannerId` is not null, and the raw `scanner` when it is null.

**Text.**

| Key | en | ja |
|---|---|---|
| `admin.results.toolText` | The finding text is the tool's own message, in English. | 検出結果の文は、検査ツールが出した原文（英語）です。 |
| `admin.results.order` | Start from the top: the most urgent come first (severity, raised for flaws that are known or likely to be exploited). | 上から順に見てください。急いで直すべきものから並んでいます（重大度に加えて、実際に悪用されている、または悪用されやすい脆弱性を上にしています）。 |
| `admin.results.more` | Show all | 全文を表示 |
| `admin.results.less` | Show less | 短く表示 |
| `admin.scanner.semgrep` | Code pattern check (semgrep) | 危ないコードの検査（semgrep） |
| `admin.scanner.gitleaks` | Passwords and keys check (gitleaks) | パスワードや鍵の検査（gitleaks） |
| `admin.scanner.npm_audit` | npm package check (npm audit) | npm の部品の検査（npm audit） |
| `admin.scanner.trivy_fs` | Outdated library check (trivy) | 古い部品の検査（trivy） |
| `admin.scanner.trivy_config` | Config file check (trivy) | 設定ファイルの検査（trivy） |
| `admin.scanner.checkov` | Infrastructure code check (checkov) | インフラのコードの検査（checkov） |
| `admin.scanner.zizmor` | GitHub Actions check (zizmor) | GitHub Actions の設定の検査（zizmor） |
| `admin.scanner.osv_scanner` | Malicious package check (osv-scanner) | 悪性の部品の検査（osv-scanner） |
| `admin.scanner.install_guard` | CI install guard check (install_guard) | CI の install の守りの検査（install_guard） |

The same names are used in the checks table of §10.1.

**Tests.** Unit (`admin-results.test.ts`): `scannerId` for each finding name, `null` for an unknown one.
`admin-i18n.test.ts`: `DYNAMIC['admin.scanner.']` is `ALL_SCANNERS`. Browser (harness of §10.11): a 300-character
title is cut and the button shows it whole; with the stub launcher answering `running`, the row is still open
after three polls.

### 10.10 P2-15, P2-16, P2-17: narrow screens

**Guarantees.**

- P2-15: at 800 px and below, the topbar has the mock's menu button (`icon-btn menu-btn`, `aria-label` from
  `nav.menu`, `aria-expanded`), which opens and closes `.sidenav.open`, so the nav (with "signed in as" and the
  version) is reachable at 390 px. A route change, a click on any nav link (also a link to the current route, which
  fires no `hashchange`) or Escape closes it. Opening the menu moves focus to its first link; closing it with Escape
  or the button returns focus to the menu button (a link click leaves focus to the route change, §10.5). Focus that
  leaves the open menu for anything other than the menu button (Tab past its last link, Shift+Tab into the topbar)
  closes it, so a focused element is never hidden behind the menu (WCAG 2.4.11; review of 2026-12-03). Opening
  and closing never rebuild the screen: unsaved edits on the page (for example the exclusion rows) stay.
- P2-16: a findings row is `1fr auto` (text, date) on wide screens and one column at 560 px and below, with the date
  under the text; a title never wraps in a narrow column.
- P2-17: in the stacked table at 560 px and below, a badge keeps its own width.

**Non-guarantees.** Japanese line breaking (P2-18) is a later round.

**Assumptions.** The mock's CSS for `.menu-btn` and `.sidenav.open` (`styles.css:114,437-440`) applies as is.

**Accepted limits.** None.

**API.** None.

**Screen.** `shell()` puts the button first in the topbar and keeps a module-level `navOpen` flag. The toggle only
sets `navOpen`, the class `open` of the existing `.sidenav` element and `aria-expanded` of the existing button; it
does **not** call `render()` or `draw()` (the mock re-renders on each toggle; the product must not, because
`render()` rebuilds `screenProject` and drops the unsaved `exEdit`). `render()` sets `navOpen = false` before it
builds the next screen. **Found by the harness (2026-12-03):** with the mock's CSS the open `.sidenav` (fixed,
`z-index: 30`) covers the menu button in the topbar (`z-index: 10`), so the button could not close the menu. The
topbar is therefore put above the menu at 800 px and below (`.topbar { z-index: 40; }`), and because a wrapped
topbar at 390 px is taller than the menu's 64 px top padding, opening the menu also sets the menu's
`padding-block-start` to the topbar's bottom (CSSOM `style`, allowed by `style-src 'self'`), so its first link is
not covered. `findingRow` adds
the class `plain` (`'f-row plain sev-edge-' + x.severity`), because the mock's `.f-row` has four columns for a
checkbox and actions that the product does not have; the §5.1 regex in `admin-i18n.test.ts` follows it. CSS added
to both stylesheets:

```css
.f-row.plain { grid-template-columns: 1fr auto; }
.tbl td > .badge { justify-self: start; }
@media (max-width: 560px) {
  .f-row.plain { grid-template-columns: 1fr; }
  .f-row.plain .f-when { grid-column: 1; }
}
/* inside the existing @media (max-width: 800px) block */
.topbar { z-index: 40; }
```

**Text.** `nav.menu` (mock): Menu / メニュー.

**Tests.** Unit (static): `menu-btn` with `aria-expanded` in `shell`; the toggle handler calls neither `render(`
nor `draw(`. Browser (harness of §10.11) at 390 px: the menu button is visible and opens the nav, focus is on the
first link, and the version text is then visible; Escape closes it and focus is on the menu button; a click on
the link of the current route closes it; a text typed into an exclusion row is still there after opening and
closing the menu; a finding row's title box is wider than 200 px; a badge in the projects table is narrower than
its cell.

### 10.11 Browser harness, order of work and done-when

**Browser harness (new, `tests/browser/admin-ui.browser.ts`).** The only admin browser test so far is the docker
test from a fresh clone (§8.2, CI job `admin-browser`); it cannot hold a run in a given state or serve a chosen
report. The checks named "Browser" in §10.1 to §10.10 run in a new harness:

- **Server.** In-process `startAdmin` imported from `src/admin/server.ts` (vitest compiles it; the UI is the
  generated `src/admin/ui/assets.ts`, so `npm run gen:admin-ui` must be current, which the unit test already
  enforces). Options: a fresh temp `stateDir` and `scanRoot`, port `0` on `127.0.0.1`, low `scryptParams` (the
  same ones the unit tests use), and `launcher`: a **stub `ScanLauncher`** written in the test. The stub's
  `status(id)` returns what the test set for that project (`idle`, `queued`, `running` with a `startedAt`,
  `done` / `failed` with a reason); `start(id)` records the call and returns what the test set (a `runId`, or
  `{ skipped: 'stopping' }`). It never spawns a process, so the real CLI never runs, and `cleanupStaleRuns` has
  nothing to change because the stub keeps run states in memory, not in run records.
- **Fixture store.** Before the browser opens: the first admin is created through the API (setup token from the
  `log` callback, as `admin-auth.test.ts` does); projects are created through `ProjectStore` with explicit facts;
  each project's `<stateDir>/p-<id>/reports/report.json` and `runs/index.json` are copied from
  `tests/fixtures/admin-ui/` (all-ran, `trivy_fs`-failed, all-failed, no-open-findings-partial, 300-character
  title). The `scanRoot` holds two folders: one with a `.git` directory and a `package-lock.json`, one with
  neither. No network: url sources are not used in the harness (the url cases of §10.7 are API tests).
- **Changing a run during a test.** The test changes what the stub answers and, for an ended run, copies the
  fixture report into place, then waits for the next 3-second poll. No file under `runs/` is written.
- **Delays and failures** of single requests (§10.2) use Playwright's `page.route`.
- **Where it runs.** Locally:
  `npx playwright install chromium && npx vitest run -c vitest.browser.config.ts tests/browser/admin-ui.browser.ts`
  (no docker). In CI: the `dashboard browser test` step of `.github/workflows/action-ci.yml` runs it after the
  dashboard test (`npx vitest run -c vitest.browser.config.ts tests/browser/dashboard.browser.ts
  tests/browser/admin-ui.browser.ts`); that step already has chromium and no docker. Each check runs in `en` and
  `ja` where the item names both.
- **Accepted limit.** The harness proves the page against a stub; it does not prove the real launcher or the
  docker image. Those stay covered by the docker test of §8.2 (its expectations updated to this section) and by
  the real-UI check below.
- **Reports.** The harness writes each project's report with the real run steps (`tests/helpers/dashboard-store.ts`,
  the same as `admin-results.test.ts`) when it starts, instead of copying files from `tests/fixtures/admin-ui/`,
  so the reports always have the current format.
- **What the harness checks (2026-12-03).** Every check runs in `en` and `ja` unless named otherwise.
  - Sign-in smoke (`en`).
  - §10.1: Partial badge, the `trivy_fs` row with its hint, the warning above `.tiles` after the findings answer,
    distinct column heads; a partial report with no open findings shows `admin.results.emptyPartial`, not
    `ff.emptyClean`; a report where no check finished shows `admin.results.noneNote` and `admin.results.emptyNone`,
    no tiles, and neither the partial texts nor 「一部」; in `ja` no reason cell has a space after 「。」.
  - §10.2 sign-out: with `/api/logout` aborted, `admin.errNetwork` shows and the page is still signed in after a
    reload.
  - §10.2: busy text, `aria-disabled`, focus kept, one request across a second Enter and a language change, usable
    after `401`, `admin.errNetwork` on an aborted request; a waiting sign-in leaves the setup screen not busy
    (`en`); a refused setup answer after a language change keeps its error and the typed values.
  - §10.3 + §10.5 while running: no tiles, `admin.results.running`, the progress line (elapsed minutes and the
    first-run estimate, no `role` or `aria-live`), the status node kept and unchanged over three polls, focus and
    caret of an exclusion input kept; at the end one write, `admin.run.endedPartial` with the open count, not
    written again by the next draws.
  - §10.3 end messages, one case per other row of its table: `admin.run.ended` with the open count (and, before
    the end, `admin.results.earlier` for a new run over an earlier report), `admin.run.endedNone` (every check
    failed), `admin.run.endedNoResults` (no report of the run).
  - §10.5: Space on a scope checkbox keeps focus on it; Enter on Remove of the last exclusion row moves focus to
    `excl-add`; Enter on Back from the last step keeps focus on Back and, on step 1, on Next; an empty sign-in keeps
    focus on the button with `auth.errRequired`; a project link followed with Enter leaves focus on `page-h1`, also
    after the project's data and findings have loaded; `document.title` of sign-in, setup, Projects, the project
    and Add project.
  - §10.6 + §10.7: on a folder with `.git` "Passwords and keys" is ticked by hand, then the source is changed to a
    folder without `.git`; the scope step looks again by itself, the row is off and disabled with
    `admin.wiz.leaksNoGit`, the review does not list it; create with run now shows exactly one toast,
    `admin.runs.createdStarted`, without the run id.
  - §10.6 with the stub answering `{ skipped: 'stopping' }`: the one toast after create is
    `admin.runs.createdNotStarted` (warn) and Run now says `admin.runStopping`; a started Run now shows exactly one
    toast, `admin.runs.started`, without the run id.
  - §10.8: the Copy button puts the exact logs command on the clipboard (`en`).
  - §10.9: the two lines above the list; a 300-character title is cut at 140 with "…" and Show all
    (`aria-expanded="false"`); Show all shows it whole, and it stays open over three polls while the run is
    running; Show less cuts it again.
  - §10.10 at 390 px: the menu button is visible and opens the menu with focus on its first link and the version
    visible; with the menu open, nothing covers the menu button or the first link; Escape and the button close it
    and return focus to the button; Tab from the last link of the open menu closes it and the focused element is
    not covered; a closed menu takes no focus; a text typed into an exclusion row stays across
    opening and closing; a click on the link of the current route closes it; a finding row's title box is wider
    than 200 px with the date under it; a badge in the projects table is narrower than its cell.
- **Not yet in the harness.** Nothing.

**Order of work.**

1. Catalog work in one pass (§10.4, §10.6, and the text of §10.1, §10.3, §10.7, §10.8 and §10.9): both `ja.json`
   files, the new `admin.*` keys, the removed keys, the `DYNAMIC` table of the i18n test.
2. The harness of this section with one smoke check (sign in, open the projects list), so the later items can add
   their checks.
3. §10.5 `redraw` (every later item relies on it), then §10.1 and §10.3 together (both change the project page's
   last-run card and results card) and §10.7 (the saved facts are read by §10.1's reasons).
4. §10.2, §10.6, §10.8, §10.9, §10.10.

Done when: `npm run -s build && npm run -s typecheck && npx vitest run tests/unit` is green; the harness command
above is green locally and in the CI step named above; the docker test of §8.2 is still green in its CI job; and
the real UI (the docker image on a Mac, `ja` and `en`, 1280 px and 390 px) shows each item, with screenshots kept
as evidence for P2-13.

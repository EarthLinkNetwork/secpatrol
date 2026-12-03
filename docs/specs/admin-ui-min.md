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
  (`src/core/scanner-env.ts`) plus the four variables of §3.5; nothing else of the admin's environment passes.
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
  `npm_audit`, `trivy_fs`; infrastructure code → `checkov`, `trivy_config`, `zizmor` (`ALL_SCANNERS`,
  `src/init/wizard.ts:87`; mock mapping `docs/mocks/admin-ui/app.js:1575-1581`). Defaults come from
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

**Option B, used in this version (`ChildProcessLauncher`, ADR-0009 Amendment E):**

1. Take the per-project lock `runs/<id>.lock` (exclusive create). If it exists → `already_running`.
2. Re-check the source: a path source's `realpath` must still be inside `realpath('/scan/target')` and equal the
   stored path, else the run fails with `source_moved`; a URL source's host is resolved again and checked as in §4,
   else `source_address_refused`.
3. Spawn with a scratch dir from `createScannerScratch('admin-run')`:
   `spawn('node', ['/app/dist/cli.js', 'run', '--config', '/state/admin/projects/<id>.yaml', '--profile',
   'p-<id>', '--exit-zero-on-findings'], { env, stdio: ['ignore', 'ignore', 'pipe'] })` where
   `env = buildScannerEnv(process.env, scratch, { SECSCAN_STATE_DIR: '/state', SECSCAN_OUT_DIR:
   '/scan-out/admin/<id>/<runId>', NO_COLOR: '1', TRIVY_CACHE_DIR })` (`src/core/scanner-env.ts`). The child gets the
   allowlist (`PATH`, locale, proxy and CA variables) and nothing else of the admin's environment (G-11).
   `TRIVY_CACHE_DIR` is the admin's own value (compose: `/trivy-cache`, a volume of the admin only) or else
   `/state/admin/trivy-cache`; the dir is created and kept after the run, so trivy's DB (about 1.8 GB) never lands on
   the 2g `/tmp` tmpfs and is not downloaded again by the next run.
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
| First-run setup `screenSetup()` :726-770 | `#/setup` | all fields and checks, steps naming `docker compose logs admin`, `setup.alreadyDone` | `setup.mockHint`, `setup.mockReset`, `setup.showFresh` |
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
  `secpatrol-admin.locale`; it sets `<html lang>` and `document.title`.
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
  env is exactly the allowlist of `buildScannerEnv` plus the four variables (a variable set in the admin's env,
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

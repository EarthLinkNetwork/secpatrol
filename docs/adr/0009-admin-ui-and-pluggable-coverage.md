# ADR-0009: Admin UI, pluggable coverage (languages, providers, tools), fix workflow and i18n

- Status: Proposed (mock-first). Becomes Accepted only through the mock approval below.
- Date: 2026-11-12
- Related: ADR-0001, ADR-0003, ADR-0004, ADR-0005, ADR-0006, ADR-0007, ADR-0008. Which decisions of each are
  amended and which are kept is listed once, in "Relation to earlier ADRs" below; every "kept" claim there cites
  the line it keeps.
- Goals: [`docs/goals.md`](../goals.md) (G1-G8 with acceptance criteria and today's status, S1-S4 derived for
  security)
- Visual spec: the admin UI mock in `docs/mocks/admin-ui/` (fictional data only).

## Mock approval

1. The mock at `docs/mocks/admin-ui/` shows every row of §1.5 (the canonical screen list).
2. The maintainers review it and approve it, or cut/change rows. Rows tagged "proposed" in §1.5 are the first
   candidates to cut.
3. On approval this ADR's status changes to Accepted (with the date and the approved mock commit), and the mock
   screens are frozen as the acceptance target for G5. Later changes to the screens need a new amendment here.

## Decisions

The product goals this ADR answers:

1. secpatrol is published free as open source; contributors keep adding features afterwards.
2. Started with Docker Compose, a management UI comes up. It offers login, adding users, registering and managing
   credentials (e.g. an AWS access key ID), and scheduler settings.
3. Checks for more languages (PHP, Java, Go, ...) and more cloud providers (GCP, Azure, ...) are added over time.
4. Several free static and dynamic tools can be chosen, through a plugin/adapter mechanism. The tools may stay
   fixed at first, but at least which languages and which providers are checked must be configurable.
5. Mixed projects must be easy (React/JavaScript frontend, PHP API, Python AI part, partly GCP and partly AWS);
   the tool should check any environment.
6. Where the current design does not support this, it is recorded as a goal (`docs/goals.md`), written into the
   spec as this ADR, and shown in a mock of the management UI covering all screens and functions named. Once the
   mock is approved it is the goal and part of the spec.
7. Reports, and a port to report security holes so they get fixed and to send them as tasks to task-management
   tools.
8. A Sentry-like list where items are checked off; clicking an item gives a prompt to paste so an AI fixes it,
   and/or information about the hole (links, what happens if it stays, the threat).
9. All of that is multilingual: English main, Japanese required, at least 30-40 languages.

A second set of goals (trend charts, adding and setting up a project, complex infrastructure, test environments)
is answered in Amendment C (C.0 lists them).

## Open assumptions

These are design choices that are not yet confirmed. Each one is shown in the mock so the maintainers can confirm
or change it at mock approval.

- A1. Single organization per install (no multi-tenancy).
- A2. The admin UI is published on the host's loopback only by default (`127.0.0.1:<port>`); access from other
  machines goes only through an explicit reverse proxy with TLS (§4.7).
- A3. Roles are admin / editor / viewer with the split in §4.7.
- A4. Per-finding tasks are allowed (opt-in, with grouping by rule). This amends ADR-0007's rejection of
  per-finding issues; tasks per security hole are a goal (G7a), but this exact default is an assumption.
- A5. When the admin service is enabled it replaces the crontab `scheduler` service (§1.6).
- A6. The triage store is the only authority when the admin service is enabled (§3.1).
- A7. Default cost stays $0: all default tools are free OSS; AI features are OFF by default.
- A8. An AWS credential keeps today's rule exactly (§2.2, cited from the code): long-term keys are used only to
  assume an audit role, so a long-term key needs a role ARN; `expected_role_name` is always required; the external
  ID is optional; session credentials (with a session token) need no role ARN but must pass the identity check.
  The goal is to register an AWS access key ID (G1d); a plain access key with no role is refused today and stays
  refused, so this is shown in the credential form and in Settings to be confirmed at mock approval.
  Nothing here is stricter than today; a stricter rule (e.g. a required external ID) would be a new restriction
  that needs its own amendment with a migration for existing setups.
- A9. secpatrol does not create test environments by default; the user registers an existing one (Amendment C,
  C.4 item 1). Whether secpatrol creates the environment is a question of G12; this is the proposed answer.
- A10. DAST against an environment labelled `production` is off by default and needs an admin's confirmations to
  enable (C.4 item 4).
- A11. Ephemeral environments (secpatrol starts the repo's compose services, isolated, for one DAST run) are
  opt-in, OFF by default, image-only (no build from source) and land in a later step 7 (C.4 item 5).
- A12. "Fixed" in the trend chart means the scanner no longer reports the finding; a finding the user marks
  resolved stays open in the chart until a scan confirms it (C.1 item 2).

## Problem

The decisions above. Today's design is a single-tenant CLI driven by one YAML file (gap analysis at the time of
writing):

- No HTTP server, login, users or roles. The only UI is a one-shot static HTML file written by a container with
  `network_mode: none` (`docker/compose.yaml:73-90`, ADR-0008 decisions 1-2). CLI commands are
  validate/run/report/diff/dashboard only (`src/cli.ts:224-416`); runtime deps are commander, yaml, zod
  (`package.json:19-23`).
- No plugin system. A scanner is wired by hand in 4-6 places: the strict `scannersSchema` with 13 fixed keys
  (`src/config/schema.ts:19-35`; 15 since 2026-12-09, when `osv_scanner` and `install_guard` were added, ADR-0001
  Amendment 1), `ADAPTERS` (`src/core/pipeline.ts:39-50`), `SCANNER_FINDING_NAMES`
  (`src/core/pipeline.ts:65-76`), `SCANNER_CMDS` (`src/core/exec.ts:218-312`), special cases for ZAP/Prowler in
  `realExecutor` (`src/core/exec.ts:379-388`), `DOCUMENTED_SCANNERS` (`src/dashboard/data.ts:13`) and the
  Dockerfile (`docker/Dockerfile:20-53`). terraformer, strix and hexstrike have no adapter and are skipped with
  `NO_ADAPTER_REASON` (`src/core/pipeline.ts:36,162-165`). Categories exist only in ADR-0001's table.
- No language or provider dimension. A profile has one repo, one `aws` block and one URL list
  (`src/config/schema.ts:40-82`); path scanners run once on `.` (`src/core/exec.ts:392`). Language coverage is
  implicit (Semgrep generic rulesets, `src/config/schema.ts:15`; npm/pnpm/yarn audit at the repo root only,
  `src/core/exec.ts:262-268`). Cloud is AWS-only end to end (`src/cspm/prowler-runner.ts:121-134,167-183,438`).
- Credentials: the config holds env-var names only (`src/config/schema.ts:1-2`); values come from compose env
  (`docker/compose.yaml:31-35`) or an external secrets manager. No store, no encryption. Every path
  scanner child gets the full parent environment (`src/core/exec.ts:437`); only Prowler gets a cleaned env
  (`buildProwlerChildEnv`, `src/cspm/prowler-runner.ts:167-183`).
- Scheduler: one read-only crontab line in the `scheduler` (supercronic) service that runs only the default
  profile (`docker/crontab:7`, `docker/compose.yaml:47-71`); `schedule` is planned but not in
  the schema.
- Fix workflow: triage is hand-edited `.secscan-ignore.yaml` / `.secscan-remediation.yaml` (`src/cli.ts:38`,
  ADR-0007 decision 1). The only real sender is one aggregated GitHub issue per run (`src/notify/github.ts:88-104`);
  Slack/email/DefectDojo return `skip-unconfigured` (`src/notify/dispatch.ts:55-84`). `Finding` has no CWE/OWASP,
  references, impact, threat or fix text (`src/core/finding.ts:7-32`); adapters keep only the message
  (`src/adapters/semgrep.ts:45-54`).
- i18n: none. Dashboard Japanese only (`src/dashboard/render.ts:86`, `src/dashboard/client.ts:10-20`), HTML
  report English only (`src/report/html.ts:57`), Markdown report mixed (`src/report/markdown.ts:28-69`), a
  Japanese skip reason in core (`src/cspm/prowler-runner.ts:383`).

## Decision

### 1. Admin UI as a Docker Compose service

1. A new long-running `admin` service in `docker/compose.yaml`, started by `docker compose up`, entrypoint
   `secscan serve`. It serves an HTTP API and a single-page app. Hardening as the existing services plus:
   non-root, `read_only` root filesystem, `cap_drop: ALL`, `no-new-privileges`, healthcheck, **no access to the
   container engine** (a mounted `/var/run/docker.sock` makes a service root-equivalent on the host). Only the
   `runner` of §1.3 has engine access, with the constraints listed there; CI checks `compose.yaml` for it.
   **Exposure — one rule, used by §4.7 and goals.md G1a:**
   - inside its container the process binds `0.0.0.0:<port>` (a bind to the container's own loopback cannot be
     reached through a published port, so it would break G1a);
   - `compose.yaml` publishes the port only as `127.0.0.1:<port>:<port>`; CI fails on any other host address for
     it, and on a second `ports:` entry for the admin;
   - access from other machines goes only through an explicit reverse proxy with TLS: the opt-in compose profile
     `proxy`, or the operator's own proxy declared in Settings as trusted (its address and the public host name).
   The service cannot see which host address Docker publishes it on (Non-guarantees), so its own defence does not
   depend on the bind address: the Host-header allowlist and the cookie rules of §4.7 apply in every mode.
2. Persistent app-data volume with an embedded database (SQLite by default) for users, sessions, credentials
   (encrypted), projects, schedules, run queue and index, triage and audit log. Scan state and reports stay in the
   existing store (`secscan-state` / `secscan-out` volumes, ADR-0004) and are read through the existing code.
3. **Admin and scan jobs are split, and every scan job runs in its own single-use container.** The admin
   service never runs scanners and never talks to the container engine. There is **no long-running worker, no job
   API and no worker-wide token**: nothing that runs a scanner outlives the job it was started for, so a process
   that a scanner leaves behind ends with its job (guards inside a long-lived shared worker
   close one path at a time; this removes the shared worker instead).
   - **`runner`** — a small long-running service (`secscan runner`, same image) and **the only component that
     talks to the container engine**. It holds no vault key, no app-data volume and no credential of its own, and
     it runs no scanner. It has no network (`network_mode: none`); its only mounts are the engine socket, the
     `queue` volume (tmpfs-backed: it holds job files with their bundles and the small result files, nothing a
     later run needs; a result lost when both services restart at once ends as item 5 below), which it shares
     with the admin only, and the install's scan-target directory
     (`SCAN_TARGET`, read-only, used only to resolve path components below). Its constraints are listed under "The
     runner" below.
   - **Job container** — started by the runner from the pinned `secscan` image digest for exactly one job and
     removed when that job ends. Spec, fixed in code per job class: uid 10001, `read_only` root filesystem,
     `cap_drop: ALL`, `no-new-privileges`, not privileged, no host network / PID / IPC namespace, no engine socket,
     no `queue` volume, no state or output volume (only `store` jobs mount those, below), no bind mount of a host
     path except one: for a `component` job whose component is a local path, that path, read-only, after the runner
     has resolved it (symlinks included) and checked that it lies inside the scan-target directory (another
     project's local source is therefore not mounted). Plus a tmpfs for scratch (nothing in it is handed on) and
     one volume of its own, `secpatrol-job-<job-id>`: a **disk-backed** named volume (local driver, no tmpfs
     option) that the runner creates for this job, labelled `secpatrol.job` with the run and job ids, where the job
     writes its findings, its checkout (`component`) and its result file. It is disk-backed because its contents
     are handed on after the container is gone (a tmpfs-backed volume is emptied as soon as no container mounts
     it, measured on Docker 29.8.2). No credential is written to it (item 4; test below).
   - **Job classes** — the network and the credential kinds are fixed by the class, not by the job file:

     | Class | Runs | Networks | Bundle |
     |---|---|---|---|
     | `component` | path scanners of one component (`targetKind: 'component'`, `executesTargetCode: false`) | `scan-net` (egress: git, vulnerability DBs) | the git token attached for the component's host, if any |
     | `cloud` | the CSPM scanner of one cloud-account binding, nothing else | `scan-net` | that binding's credential only |
     | `dast` | `category: 'dast'` (ZAP, Nuclei), plus a ZAP sidecar container started and removed with the job (and, per Amendment C, a `target-egress` sidecar or ephemeral app sidecars) | `dast-net` only (`internal: true`, the target apps only; ADR-0003 decision 7 as written); for environments outside `dast-net` or ephemeral ones, a per-job `internal: true` network instead (Amendment C, C.4) | none, or the environment's `dast-auth` credential (Amendment C) |
     | `ai` | `category: 'ai'` (Strix, HexStrike; opt-in, OFF by default, ADR-0005), plus an `llm-egress` sidecar started and removed with the job | `dast-net` + a per-job internal network whose only other member is that sidecar (Amendment B, §4.8) | the `ai_api_key` of the configured provider only |
     | `exec` | plugins with `executesTargetCode: true` (opt-in, compose profile `exec`) | `exec-net` (egress for dependency fetches) | none |
     | `store` | diff against the baseline, state and git store, `report.json`, `runs/index.json` (secpatrol code only) | none (`network_mode: none`) | none |

     The admin is on none of these networks. A `component` job clones with the git token passed to git through an
     in-memory credential helper for that one command (`-c credential.helper=` pointing at the entrypoint, which
     answers from the bundle); the token is never in the clone URL, in `.git/config` or in any file, and the checkout
     keeps no credential helper (test: after a token clone, no file in the job volume contains the token). An `exec`
     job mounts the run's `component` job volume read-only, copies the checkout without `.git` into its tmpfs and
     runs only there. The `store` job is the only one that mounts the state and output volumes (rw); it mounts the
     run's job volumes read-only, validates every file in them against a strict schema as untrusted input, and runs
     git with hooks and config includes disabled. So no credential-holding job reads anything another job wrote, and
     no credential-holding job writes anywhere a later job reads except its own job volume, which only the `store`
     job (no credential, no network) and, for the checkout, the `exec` job (no credential) read.
   **Job life cycle.**
   1. The admin writes one job file (`<job-id>.json`, write then rename) into `queue` — only when the runner is idle
      (one job at a time per install by default), so a job file never waits in the queue (§1.4 lifetime).
   2. The runner claims it by rename, reads it into memory and deletes it. From the job file it uses only the class
      (enum), the run and job ids (format-checked), the deadline (bounded integer), for a path component its
      relative path (checked as above) and the bundle (and, for a `dast` job, the two Amendment C fields named in
      the runner constraints below). It creates the container with stdin open, starts it, writes
      the bundle to the container's stdin, closes stdin and drops its own copy. The job entrypoint reads the bundle
      into memory before it starts any scanner. The bundle is therefore never in the container's environment or
      configuration (`docker inspect`) and never in a file on any volume.
   3. **Deadline.** Every job carries a deadline set per class in Settings (§1.5; defaults: `component`, `dast`, `exec` 60
      minutes; `cloud` 55 minutes, see §1.4 lifetime; `ai` = ADR-0005 `limits.max_minutes`; `store` 10 minutes),
      capped at a hard maximum of 12 hours. Two independent stops: the job entrypoint is PID 1 of the container and
      exits at the deadline, which ends every process in the container's PID namespace (a double-forked or `setsid`
      process included); the runner kills the container at the deadline plus a 30-second grace. Containers are
      created without auto-remove, so the runner can copy the result file out after the job's PID 1 exits; a stopped
      container holds no process. **On every start, before it claims any job file**, the runner removes every
      container, sidecar, per-job network and volume labelled `secpatrol.job` and salvages nothing from them: for
      each job id it finds, it writes the result `runner_restarted` into `queue`, and the admin marks that job and
      its run `failed: runner_restarted` (the run is not resumed; the next scheduled or manual run starts from the
      baseline as usual). So a crash (runner, engine or host) leaves job volumes only until the runner's next
      start, and no job starts while they exist.
   4. **End** (success, failure or timeout), in this order: (a) the job's PID 1 has exited, or the runner kills
      the container at the deadline plus grace; (b) the runner copies the job's result file (status and reason
      codes only, item 7; size-capped, copied unparsed) out of the stopped container's job volume through the
      engine's archive API into `queue`, or writes a result `timeout` / `runner_error` itself when the job wrote
      none; (c) the runner removes the container and its sidecars (`rm -f`, which also removes their tmpfs) and
      any per-job network; the job volume stays. (d) The run's `store` job mounts the run's job volumes read-only
      and copies the findings out into the state and output volumes; (e) when the `store` job has ended (copied
      as in b), or when the run fails or reaches its deadline, the runner removes all of the run's job volumes.
      The admin parses result files against a strict schema and treats them as untrusted input.
   5. If no result arrives by the deadline plus grace (runner down), the admin marks the job `failed:
      job_deadline_exceeded`, releases the project lock and goes on. It does not need to know whether the old
      container still runs: the next job is a new container that shares no process, scratch filesystem, job
      volume or credential with it.
   **What one job shares with the next**: no process (each container has its own PID namespace and nothing in it
   outlives it), no scratch filesystem (removed with the container), no writable job volume (a job volume is mounted
   read-only only by later `exec` / `store` jobs of the same run, which hold no credential: the spec builder mounts
   only volumes the runner created for the job file's run id, and run ids are random and never reused; the
   volumes are removed when the run ends, or at the runner's next start after a crash), no queue (job
   containers do not mount it), no bundle (it lived only in the removed container's memory). Still shared: the host
   kernel; the host uid 10001 (the engine's user namespace is the host's unless it runs rootless or with
   `userns-remap`, which the install docs recommend); the class's network and its long-lived members (the operator's
   target apps on `dast-net`, egress on `scan-net` / `exec-net`); and, for `store` jobs only, the state and output
   volumes, which hold no credential. With one job at a time, two jobs never run side by side on one network, and
   this holds across a runner restart because the start-up sweep (item 3) ends before the next job is claimed;
   concurrency is a later knob (§1.6) that needs per-job networks first.
   **The runner** (the one privileged component: engine access is root-equivalent on the host) is constrained so
   that neither a job nor the admin can widen what it starts:
   - it has no network, so nothing can connect to it and it cannot send anything out;
   - the container spec is built in code from the class; no field of the job file reaches the spec except the ids,
     the deadline, a path component's relative path inside the scan-target directory and the bundle (passed on
     stdin), so a job file — even one written by a taken-over admin — cannot ask for another image, a privileged
     container, a host bind mount, a host namespace, another network, added capabilities or the socket
     (two exceptions, both for `dast` jobs and both from Amendment C: from step 4, the environment's one
     allowlist entry — host and port, format-checked by the runner — which selects `dast-net` (a `dast-net`
     service) or a per-job `internal: true` network and is the only destination written into the fixed
     `target-egress` sidecar spec (C.4 item 3); from step 7, an ephemeral environment that an admin enabled adds
     its confirmed digest-pinned images, `command`, literal `environment`, `depends_on` and `healthcheck` as
     sidecars of the `dast` job (C.4 item 5); every other part of these specs stays fixed in code);
   - it parses only the admin's job files (strict schema) and nothing that a scanner produces: it reads exit
     status and copies the result file without parsing it;
   - it runs no third-party tool and has no dependency beyond the engine client.
   **Checks.** CI checks `compose.yaml`: only `runner` mounts the engine socket; `runner` has `network_mode: none`
   and mounts only the socket, `queue` and the scan-target directory read-only; only `admin` mounts the app-data
   volume; no `*_env` or credential variable is set on `runner`. A unit test of the spec builder asserts, for every
   class, none of: privileged, host namespaces, a host bind other than the resolved read-only component path, added
   capabilities, the socket, `queue`, a writable mount other than the job's own volume (state/output only for
   `store`), a network other than the class's. Integration tests on a Linux engine:
   - from inside every class a connection to the admin's port fails (by service name, by the host gateway
     address and by `host.docker.internal`);
   - **a process left by job N cannot read job N+1's bundle**: a fixture plugin in job N (project A) starts a
     detached background process (double fork + `setsid`) that loops over every readable `/proc/<pid>/environ`
     and `/proc/<pid>/mem`, its job volume, `/tmp` and every mounted path, and sends what it finds plus a
     heartbeat to a test-only sink on `scan-net`. Job N ends, once normally and once by the deadline. Job N+1
     (project B) carries a canary bundle. Assert: the engine has no container or sidecar of job N, and no volume
     of job N's run, left before job N+1 starts; the sink's last heartbeat is older than job N's end; the canary
     reaches neither the sink nor any volume or result file;
   - **a job's output reaches its run's `store` job**: a `component` job writes a fixture finding and a result
     file, its container is removed, and the run's `store` job then reads the finding from the job volume and
     writes it to the state and report (G6); afterwards no volume of that run remains;
   - **a crash mid-run**: the runner is killed while a job runs and restarted; before it claims the next job file
     no container, network or volume labelled `secpatrol.job` remains, and the admin shows that run
     `failed: runner_restarted`.
4. **Per-job credential bundle.** For each job, the admin decrypts only the credentials that are attached to the
   job's project (§4.3), allowed for the job's class (§1.3) **and** needed by the plugins of that job (the union of
   their `requiredCredentialKinds`, §4.5). An `env_ref` is resolved in the admin's own environment; no credential
   variable is set on the runner or on any job container. Where the provider allows it, the admin exchanges
   the credential for a short-lived one (a GCP access token, an Azure access token); a git or tracker token is passed
   as stored unless the host offers a scoped short-lived token. **AWS is not exchanged by the admin**: a `cloud`
   job's bundle carries the binding's base credentials (the stored access key pair, or the session credentials read
   from the `env_ref`) plus the role ARN, the external ID if set and `expected_role_name`, and Prowler assumes the
   audit role itself with `-R` / `--external-id`, exactly as today (`src/cspm/prowler-runner.ts:395-413`; with no
   role ARN, session credentials go through the caller-identity check, :414-431). This keeps today's behaviour and
   keeps the AWS role-session cap (1 hour by default) from bounding the job before the scan has begun. The job file
   carries the run and job ids, the project id, the credential ids and these values. **This bundle is the job
   container's only authority**, and it exists only in that container's memory: a job cannot ask for anything else,
   and the container is removed when the job ends. `dast` jobs carry at most their environment's `dast-auth` credential
   (Amendment C), `exec` and `store` jobs carry no credential; `ai` jobs
   carry only the AI key. The job entrypoint passes each scanner child only the kinds it declares (§4.5). Nothing
   credential-related is written to any volume.
   **Lifetime.** A short-lived credential is minted when the admin writes the job file, which happens only when
   the runner is idle, so the scanner starts within the container start time. A `cloud` job runs the CSPM scanner
   of one binding and nothing else, so no path scanner runs before it.
   - **AWS.** The default `cloud` deadline is **55 minutes**, below the 1-hour session that Prowler's own
     AssumeRole gets by default and below the 1-hour cap of role chaining (a base principal that is itself a
     session), so a role built by `docs/aws-audit-role.md` (no `MaxSessionDuration` set, so 1 hour) runs the
     default job with no change. The admin can change the deadline per class in Settings (§1.5) up to the
     12-hour hard cap. A `cloud` deadline over 60 minutes depends on Prowler renewing the role session from the
     base credentials and on the role's `MaxSessionDuration`; the step-4 test checks the renewal against the
     pinned Prowler version, and until it passes Settings does not accept a `cloud` deadline over 60 minutes.
     The only case in which a `cloud` job is not started for its lifetime is a base credential that is itself a
     session whose expiry the admin knows (the `env_ref` also supplies the expiration time) and that expires
     before the deadline plus a 2-minute start margin: the run then shows the reason code
     `credential_lifetime_below_deadline`. When the expiry is not known, session credentials from an `env_ref`
     are used as they are (Non-guarantees).
   - **Other providers** (GCP / Azure access tokens, step 6): the requested lifetime is at least the job's
     deadline plus the 2-minute start margin; when the provider caps it lower the job is not started, with the
     same reason code. The 55-minute default fits a 1-hour token.
5. The CLI and `secscan.yaml` stay as the headless / GitOps path. The UI imports and exports the same model as
   YAML. **The YAML export contains credential references only** (`credential_ref` / `env_ref` names); the v2
   schema has no value fields (ADR-0005 decision 3, unchanged) and import rejects inline values. The static
   dashboard (ADR-0008) stays as an offline export.
6. **Scheduling.** When the admin service is enabled, its run queue is the only scheduler: the crontab
   `scheduler` (supercronic) service is not started (compose profile `headless`), so a schedule created in the UI
   is the one that fires. Headless installs without the admin keep the crontab path. **One run at a time per
   project**: the admin starts no job of a project while another run of it is in flight, and a lock in the state
   store is taken by the CLI and by the run's `store` job (the only job that writes state) before writing state or
   the store (including the git store); a second run for the same project waits or is reported "skipped: already
   running".
7. **Runs show reason codes only.** The run detail shows ADR-0008's 7 states and the classified, secpatrol-authored
   part of each reason (ADR-0008 decision 9, unchanged). Raw tool stdout/stderr and parser output are not stored
   by the admin service and never shown, because they can quote file contents and are not covered by ADR-0006
   redaction.

### 1.5 Screens (canonical list)

This table is the single list of screens and functions; `docs/goals.md` G5 points here and the mock must show
every row. Origin: `goal` = a product goal in `docs/goals.md`; `security` = needed to ship a goal safely (goals.md
S1-S4); `proposed` = an addition of the design, not a goal, first candidate to cut at mock approval.

| Screen | Origin | Functions |
|---|---|---|
| First-run setup / Login | goal (login); security (setup token, S2) | one-time setup token, create first admin, sign in/out, rate-limited login |
| Users | goal | add, set role, disable, reset password |
| Credentials | goal; security (scope, S4) | typed vault (§4): add, replace, test connection (within scope), delete, last-used, bound scope, which projects use it |
| Projects | goal | project → components (repo URL or path + subpath + languages, auto-detected and confirmed), cloud accounts (provider + credential + accounts/projects/subscriptions/regions), web targets (URL + allowlist, ADR-0003) — replaced by test environments (Amendment C, C.4) |
| Add project wizard | goal (Amendment C) | source → detected components (confirm / edit, or a starter template) → cloud accounts with "Test connection" → test environments → schedule → review with coverage and YAML preview → create; drafts resumable (C.2, C.3) |
| Project settings | goal (Amendment C) | setup status checklist (done / missing / gap, each with a link to the fixing form); settings grouped as source and components, cloud accounts, test environments, tools, schedule, and a delete area (integrations stay install-wide under Settings; no archive action in this amendment); topology view (components × cloud accounts × environments with coverage) (C.2, C.3) |
| Test environments | goal (Amendment C) | per project: existing environment (name, label, base URL, allowlist, scan mode, components, `dast-auth` credential), production guard; ephemeral environment from a compose file (opt-in, step 7, greyed until then) (C.4) |
| Tools | goal | per category (static: SAST, secrets, SCA, IaC, CI config; dynamic: DAST, CSPM), the registered tools with license/cost/languages; default pre-selected; per-project choice |
| Schedules | goal | per project: cron + timezone, enabled, next-run preview, run now |
| Runs | goal (reports) | history, run detail (ran / skipped / failed / uninspected scopes — ADR-0008's 7 states, reason codes only), one row per test environment (C.4 item 6), the run's waterfall (C.1) |
| Reports | goal | overview with trend charts (open holes, new, fixed; per run / cumulative; 7 / 30 / 90 days; project filter; waterfall tooltip — Amendment C, C.1), coverage matrix by language × provider × tool, download MD / HTML / SARIF / JSON |
| Findings | goal | Sentry-style list: filters (project, component, language, provider, environment, category, tool, severity, status), bulk resolve / ignore (with reason) / assign / create task, export fix report |
| Finding detail | goal | explanation, impact, threat, fix guidance, https references (CWE, OWASP, advisory), location, history, "Copy AI fix prompt", "Create task" |
| Integrations | goal (task trackers) | task trackers: GitHub Issues and generic webhook (tracker plugin interface, §3.2) |
| Audit log | security (S1) | who changed what (users, credentials, projects, schedules, triage) — never secret values |
| Settings | goal (language); security (deadlines, S3) | UI language, default report language, timezone (also the day buckets of the trend charts, Amendment C), job deadline per class (defaults and limits in §1.3 item 3 and §1.4 lifetime), resource limits for ephemeral environments (step 7, greyed until then) |

### 1.6 Later / not a goal

Proposed by the design but not a goal and not needed for G1-G8. Not in the acceptance; the mock may show them
only as greyed "later" entries, and they may be dropped.

- Invite links, TOTP, OIDC sign-in.
- Notifiers in the UI (Slack, email), DefectDojo export, further trackers (Jira, Linear, Asana, GitLab).
- Comments on findings; auto-create task rules (severity ≥ X).
- Editable AI prompt template; an "Ask the configured AI provider" button (would send finding data out, see the
  ADR-0001 note in Consequences).
- CSV / PDF export. (Trend charts moved to Amendment C.)
- Building ephemeral environments from source (a Dockerfile build executes target code and needs its own sandbox
  design; Amendment C, C.4 item 5).
- Data-retention settings; schedule scanner subsets, concurrency (needs per-job networks, §1.3). (Per-class
  deadlines are in Settings, §1.5.)
- An engine-API filter in front of the runner's socket that checks every container spec (defence in depth for
  §1.3; the spec is already fixed in code).

### 2. One plugin registry for tools, languages and providers

1. **Scanner plugin** — the single place a tool is registered, under `src/plugins/<id>/`:

   ```ts
   interface ScannerPlugin {
     id: string;                    // config id, e.g. 'semgrep'
     findingName: string;           // finding-level scanner name (baseline carry-forward, ADR-0004)
     category: 'sast' | 'secrets' | 'sca' | 'iac' | 'ci' | 'cspm' | 'dast' | 'ai';
     targetKind: 'component' | 'url' | 'cloud';
     languages: string[];           // language ids from src/languages/*; [] = language-neutral
     ecosystems: string[];          // e.g. 'npm', 'composer', 'pypi', 'go', 'maven'
     providers: string[];           // provider ids from src/providers/*; for cspm
     requiredCredentialKinds: CredentialKind[];  // the only credentials its child env may receive (§4.5)
     executesTargetCode: boolean;   // true if it runs project code (build scripts, setup.py, ...)
     options: ZodSchema;            // per-tool options, validated
     install: { version: string; pin: string };   // ADR-0002 pinning
     license: string; cost: 'free' | 'free-tier' | 'paid';
     execute: CommandSpec | CustomRunner;  // argv + okExit/findingsExit/allowEmpty/reportFile/timeout, or a runner
     parse(raw: string, ctx: ParseContext): Finding[];
   }
   ```

   `scannersSchema`, `ADAPTERS`, `SCANNER_FINDING_NAMES`, `SCANNER_CMDS`, `DOCUMENTED_SCANNERS` and the UI's
   tool picker are all derived from the registry. The ZAP/Prowler branches in `realExecutor` become `CustomRunner`s.
   An enabled tool whose binary is not in the image is reported as "not installed", never silently skipped.
   **Default plugins must have `executesTargetCode: false`**: SCA runs in lockfile-only modes (OSV-Scanner on
   lockfiles, pip-audit with `--no-deps --disable-pip` on hashed requirements, composer audit on `composer.lock`,
   govulncheck in source mode). A plugin with `executesTargetCode: true` is opt-in and runs only in an `exec`-class
   job (§1.3): a single-use container that receives no credential of any kind, mounts no queue and has no route
   to the admin. Test: enabling such a plugin puts it in an `exec` job and never in a `component` job.
2. **Provider plugin** — `src/providers/<id>.ts`: target shape, credential kinds, identity assertion before
   scanning, scope enumeration, scope key `provider:service:region`, least-privilege guidance.
   - **AWS** is extracted from today's Prowler runner with its credential rules kept exactly as the code has them
     (`src/cspm/prowler-runner.ts:6-14,374-431`, `src/config/schema.ts:49-60`):
     - no access key pair → skipped (:379-381);
     - long-term keys (no session token) without a role ARN → skipped, never scanned with the original principal
       (:382-384);
     - session credentials (access key pair + session token) are accepted without a role ARN; the STS caller
       identity must then be `assumed-role/<expected_role_name>/` (:414-431);
     - `expected_role_name` is required whenever there are scan credentials (:391-393); with a role ARN, the ARN's
       role name must equal it (:399-402);
     - the external ID is optional (`external_id_env` is nullable, default null, `src/config/schema.ts:52`); it is
       passed to Prowler only when configured, and a configured-but-empty value fails (:407-413).
     In the vault, one **cloud-account binding** is therefore: base principal (access key pair, or an `env_ref`
     that may hold session credentials) + role ARN (required for a stored long-term key, optional for an
     `env_ref` that holds session credentials) + optional external ID + `expected_role_name`. Long-term keys are
     used only to assume the audit role. Least privilege: SecurityAudit + ViewOnlyAccess (unchanged from
     ADR-0001, `docs/aws-audit-role.md`). Making any of these stricter (for example requiring an external ID) is
     a new restriction, not part of this ADR: it needs its own amendment with a migration for setups whose trust
     policy has no ExternalId or that run on session credentials.
   - **GCP / Azure** least-privilege roles are candidates, to be verified against Prowler's official docs in
     step 6: Security Reviewer + Viewer for GCP, and Reader + Security Reader plus the Entra/Graph read
     permissions Prowler needs for Azure. They are not decided yet.
   - **Acceptance for every provider's role** (ADR-0001's principle): the scanning identity can read configuration
     metadata only, never data-plane content (objects, table rows, secrets' values).
3. **Language** — a language is registry data: `src/languages/<id>.ts` holds the id, display-name key and manifest
   detectors (`package.json`, `composer.json`, `requirements.txt` / `pyproject.toml`, `go.mod`, `pom.xml` /
   `build.gradle`, ...). There is no `LanguageId` union in core; ids are validated against the registry. A run
   for a component selects every enabled plugin whose `languages` contains one of the component's languages,
   plus the language-neutral ones. A configured language with no matching plugin is reported as "not covered".
4. **Category → tool selection** — config v2 holds `scanners: { <category>: [{ tool, enabled, options }] }`, and
   the UI Tools screen edits the same field per project. "Static" = SAST, secrets, SCA, IaC, CI config;
   "dynamic" = DAST, CSPM. Tools may stay fixed at first; the shape and the picker must allow alternatives now.

   | Category | Default (free) | Registered alternatives (contributor plugins) |
   |---|---|---|
   | SAST | Semgrep CE with per-language rulesets (`p/javascript`, `p/typescript`, `p/php`, `p/python`, `p/java`, `p/golang`) | Bandit (Python), gosec (Go), SpotBugs + Find Security Bugs (Java, executes build), Bearer |
   | Secrets | Gitleaks | TruffleHog OSS |
   | SCA | Trivy fs + OSV-Scanner on lockfiles (npm/pnpm/yarn, composer, pypi, go, maven/gradle lockfiles), npm/pnpm/yarn audit, composer audit, pip-audit (no-deps mode), govulncheck | Grype, OWASP Dependency-Check |
   | IaC | Checkov + Trivy config | KICS |
   | CI config | zizmor | — |
   | CSPM | Prowler OSS (`aws`, `gcp`, `azure`) | ScoutSuite |
   | DAST | ZAP (baseline / API) + Nuclei | — |
   | AI | Strix (opt-in, default OFF, ADR-0001) | HexStrike (opt-in) |

   **Coverage floor (goals.md G3d)**: with the defaults on, JavaScript/TypeScript, PHP, Python, Java and Go each
   have at least one SAST and one SCA tool, and AWS, GCP and Azure each have a CSPM tool. A fixture test runs the
   example project of G3c (React/JS + PHP API + Python AI part + AWS + GCP, fictional) and asserts no "not
   covered" row.
5. **Project model (config v2)** — `project → components[] (name, repo | path, subpath, languages[], scanner
   choices)`, `cloudAccounts[] (provider, credential_ref, scope)`, `webTargets[] (url, allowlist)` (replaced by `environments[]`,
   Amendment C, C.4 item 2), `schedules[]`,
   `integrations`. Path scanners fan out per component subpath; every `Finding` gains optional `component`,
   `language`, `provider`, `category`. A `version: 1` → `version: 2` converter keeps existing files working
   (one profile becomes one project with one component, if set one AWS cloud-account binding, and one test
   environment per distinct host of its DAST URLs, Amendment C, C.4 item 2).
   **Fingerprint and state invariants (ADR-0004)**:
   - `path` in a finding stays relative to the repo root, never to the component subpath, so per-component fan-out
     does not change fingerprints.
   - The fingerprint input stays `sha256(scanner, ruleId, path, stableId)` (`src/core/fingerprint.ts:21-23`) for
     the first repo of a project (the one converted from v1). A component in a different repo, added later, adds a
     repo identifier to the fingerprint input, so two repos with the same `src/app.js` do not collide. Existing
     baselines therefore do not churn.
   - State moves from `<state_dir>/<profile>/` to `<state_dir>/<project>/`; the converter keeps the name
     (project id = profile name), so the directory does not move. A migration test runs a v1 baseline through the
     converter and asserts zero new / zero resolved, including a v1 profile with DAST URLs on two hosts
     (Amendment C, C.4 item 6).
6. **How a contributor adds one** — documented in `docs/CONTRIBUTING-scanner.md` (step 1). The registration points
   are exactly:
   - tool: `src/plugins/<id>/` (descriptor, `parse()` built on `buildFinding()` / `normalizeSeverity()`, a fictional
     fixture of the tool's raw output, a test from the template), the pinned install line in `docker/Dockerfile`,
     en/ja catalog keys for any new labels (§5), and the line in the generated registry index;
   - language: `src/languages/<id>.ts` plus at least one plugin that lists it, catalog keys, registry index line;
   - provider: `src/providers/<id>.ts`, its credential kind's form fields, its least-privilege page, catalog keys,
     registry index line.
   No change to pipeline, exec, config schema or dashboard code. CI checks that every registered plugin has a
   fixture test and catalog keys, and that a contributor PR touching only the points above passes.

### 3. Fix workflow

1. **Triage store** keyed by fingerprint (ADR-0004): status `open | in_progress | resolved | ignored |
   false_positive | accepted_risk(expiry, reason)`, assignee, history, linked task. Scan-derived state (`diffState`)
   and the user's status are kept separate: a user-resolved finding that is seen again is reopened. A
   user-resolved finding stays an open hole until a scan no longer reports it (A12, Amendment C.1 item 2), so the
   headline, the per-project counts and the trend use one predicate.
   **One authority per install**: when the admin service is enabled, the triage store is the only source; on
   first start it imports `.secscan-ignore.yaml` / `.secscan-remediation.yaml` once, and afterwards those files are
   exported read-only from the store (for CI that runs the CLI against the same project). Without the admin
   service, the YAML files stay the source as today. Counts still come from one place (`classifyEntries`,
   `src/core/remediation.ts`, ADR-0008 decision 5); the store feeds the same predicate. Each `report.json` records
   `triageSource: 'store' | 'yaml'` and the export revision used.
2. **Task-tracker plugins** — interface `createTask(finding | group)`, `linkBack(task → finding)`,
   `syncStatus(task)`. First two implementations: **GitHub Issues** and a **generic webhook**; others are later
   (§1.6). "Create task" works on one finding or a selection, grouped by rule by default. The link is stored on the
   finding in the triage store. **Task bodies amend ADR-0006 decision 3** (Amendment A below): fingerprint,
   ruleId, path, line, plus severity, CWE id and a link back; never a secret value (not even masked), matched
   text, the tool's raw message, explanation, prompt or code. When the target GitHub repo is public, task
   creation is refused by default (admin can override per integration, logged in the audit log).
   **Amendment A to ADR-0006 decision 3** (takes effect when this ADR is accepted; a pointer is then appended to
   ADR-0006):
   - What it adds: `severity` and the `CWE id` (classification labels chosen by secpatrol or the rule, not
     content of the scanned repo), and one link back to the finding in the admin UI.
   - Why: a task in a tracker must be sortable and triageable without opening the admin UI, and the link is the
     only way back to the guidance and the AI prompt, which stay out of the task body.
   - The link uses the integration's `link_base_url`; its default is the admin's published local address
     (`http://127.0.0.1:<port>`), which names no internal host. An admin who sets an internal host name there
     accepts that it appears in the tracker; the form says so, and the public-repo refusal above still applies.
   - What stays excluded, as in ADR-0006: any secret value or fragment of one (masked or not), the matched line,
     and the tool's raw message. Notifications (Slack and others) keep ADR-0006 decision 3 unchanged.
   - Test: a task body built from a fixture with a planted dummy secret contains exactly the fields above and no
     part of the secret or the tool message.
3. **Finding guidance** — `Finding` gains optional `cwe[]`, `owasp[]`, `references[]` (https only) and
   `guidance { explanationKey, impactKey, threatKey, fixKey }`. Adapters keep tool metadata (Semgrep
   `metadata.cwe`/`references`, Trivy `PrimaryURL`/`CweIDs`, Prowler risk/remediation, ZAP solution/reference). A
   knowledge base keyed by CWE / rule class supplies localized text (§5), with entries for at least the CWE Top 25.
   Tool text is shown in its source language and labeled "tool text"; it is not translated.
4. **AI fix prompt** — "Copy AI fix prompt" builds, in the viewer's language (English fallback), a prompt from a
   catalog template plus finding fields. Fields that a scanned repo or cloud resource can control (paths, resource
   names, tool messages, ZAP evidence) go only inside a clearly delimited data block headed "data, not
   instructions"; each is length-capped and stripped of control characters and backticks. Code snippets are never
   included. The prompt never includes secret values or matched secret text (ADR-0006) and is never sent
   anywhere by secpatrol; the user copies it.
5. **Fix report export** — from a selection in the Findings list, export one Markdown or HTML document in the
   selected language, holding for each finding its guidance (§3.3) and AI fix prompt (§3.4). Same redaction as
   §3.4.

### 4. Credentials and authentication

1. **Vault** inside the admin service. Envelope encryption: one data key per record (AES-256-GCM), wrapped by a
   master key read from a **Docker secret file**. The env form is accepted only with a startup warning (it shows up
   in `docker inspect` and `/proc`). The key is never stored in the app-data volume. Without the master key the
   service starts read-only for credentials and says so. The encryption protects stolen volumes and backups only;
   anyone with host or Docker access has full access (Non-guarantees).
2. **Write-only UI and API**: a value is never returned after save; the UI shows kind, label, last 4 characters
   or a fingerprint, created / rotated / last-used, bound scope and which projects use it. Replace, test
   connection, delete.
3. **Typed kinds, each bound to a scope at creation**:
   - `aws_account` — base principal (access key pair or `env_ref`) + role ARN (required for a stored long-term
     key) + optional external ID + `expected_role_name` (§2.2, today's rule); scope = AWS account ID;
   - `gcp_service_account_json`, `gcp_workload_identity` — scope = GCP project IDs;
   - `azure_client_secret` (tenant / client / secret) — scope = subscription IDs;
   - `git_token` (HTTPS) and `tracker_token` — scope = host + org/owner;
   - `ai_api_key` — scope = provider endpoint (ADR-0005);
   - `dast_auth` (login form, bearer header or cookie; Amendment C, C.4 item 2) — scope = one test environment's
     host and port, and it is sent only there;
   - `env_ref` — an env-var name, so today's `*_env` / external secrets manager setups keep working; scope as for its kind.
   A job whose target (repo host/org, account, project, subscription, tracker repo) falls outside the bound scope
   is refused before any request is made; "test connection" is admin-only and respects the same scope (this also
   blocks SSRF from the admin container). **Only admins attach a credential to a project, cloud account,
   test environment (Amendment C) or integration**; editors pick among credentials already attached to their
   project, so a project an editor creates starts with no git credential (Amendment C, C.2 item 1.1).
4. **Run time**: the admin service hands a per-job bundle, scoped to one project, one job class and the
   credential ids that job needs, short-lived where possible, to that job's single-use container as in §1.3-1.4.
   Config, YAML export, reports, logs, audit log and the static dashboard never contain values; ADR-0006 redaction
   stays in force. This amends ADR-0005 / ADR-0006 ("no secret values anywhere") to "values exist only encrypted in
   the app DB, in the admin process while preparing a job, and in the memory of that job's container and its scanner
   children until the job ends".
5. **Per-scanner env allowlist**: every scanner child is spawned from an empty env plus `PATH`, `HOME` and the
   tool's own fixed variables, plus only the credential kinds in its `requiredCredentialKinds` (the way
   `buildProwlerChildEnv` does today). Today's full-env pass-through (`src/core/exec.ts:437`) is removed. Test: a
   non-CSPM scanner child (e.g. Semgrep, Trivy fs) receives no cloud, tracker, git or AI value.
6. **Least-privilege guidance** on each credential form ("long-term keys are used only to assume the audit role";
   the roles in §2.2).
7. **Auth and exposure**:
   - local users with argon2id hashes; roles admin (users, credentials, attaching credentials, integrations,
     non-local allowlist entries, settings), editor (projects, schedules, triage, tasks), viewer (read);
   - first admin via a setup token printed to the container log: single-use, invalid once the first admin exists,
     expires after 30 minutes (re-issue: below); forced password change;
   - session cookie HttpOnly + SameSite=Strict, Secure whenever TLS or a trusted proxy is configured; CSRF token;
     login rate limit; CSP like ADR-0008;
   - Host-header allowlist (default `localhost`, `127.0.0.1`) against DNS rebinding; a request with any other
     Host is refused unless it is the public host name of a configured trusted proxy;
   - exposure as in §1.1: the process binds `0.0.0.0` inside its container, compose publishes only
     `127.0.0.1:<port>`, remote access only through a reverse proxy with TLS;
   - first-run setup token: if it expires before the first admin is created, restarting the service prints a new
     one (the old one is invalid); once an admin exists, no token is ever printed again;
   - vulnerability details are visible only to signed-in users;
   - audit log of changes to users, credentials, projects, schedules, integrations, allowlists and triage, never
     values.
8. **DAST targets (ADR-0003 decisions 4-6 kept; decision 7 amended for hosts outside `dast-net` by Amendment C)**: anyone can add localhost entries (ADR-0003 decision 4 as written; the CLI on
   the host keeps scanning loopback targets. Only the admin UI, whose `dast` jobs run in containers, refuses a
   loopback environment, Amendment C, C.4 item 3); only admins add non-local entries,
   which still need `allow_non_local` + reason + expiry (ADR-0003 decision 4) and are recorded in the audit log.
   DAST runs only in `dast`-class jobs, whose only network is `dast-net` for a `dast-net` target (ADR-0003
   decision 7 as written: `internal: true`, the target apps only) and a per-job `internal: true` network for any
   other or an ephemeral environment (Amendment C, C.4 items 3 and 5). The admin is not on that network and the runner, which starts the
   job, has no network (§1.3); a test asserts the ZAP/Nuclei process cannot connect to the admin.
   **AI-category jobs** (Strix, HexStrike; opt-in, OFF by default, ADR-0005) run only in `ai`-class jobs (§1.3).
   Not verified: whether Strix needs to start its own sandbox containers. An `ai` job has no engine socket, so
   before step 4 implements the class this is checked against Strix's official requirements; if it does, the
   sandbox becomes a sidecar that the runner starts from a spec fixed in code (as for ZAP), never engine access
   for the job, and that change gets its own review. An `ai` job is a single-use container on `dast-net` (to
   reach the target apps, through ADR-0003's allowlist as today) and on a per-job network that is also `internal:
   true` and whose only other member is that job's `llm-egress` sidecar; `llm-egress` itself is on that network and
   on `scan-net` for its own egress, and the `ai` job is not
   on `scan-net`. `llm-egress` (`secscan llm-egress`, same image, no new image) is a forwarder with a one-entry
   allowlist: the host and port of the configured provider endpoint (the provider's fixed API host from
   `src/ai/providers.ts`, or `base_url` for `openai-compatible`, ADR-0005 decisions 2, 4 and 6). It forwards
   HTTPS `CONNECT` (or plain HTTP, for an `http` `base_url`) only to that host and port, refuses every other host
   and any IP literal that is not the configured one, holds no credential, and is started and removed with the
   job, so it never carries two jobs' traffic. Test: from inside an `ai` job, a request to the target app and to
   a fake LLM endpoint configured for the test succeeds; a request through `llm-egress` to any other host, and a
   direct connection to any address outside `dast-net`, fail; resolving an outside name (one that is neither a
   target app nor the configured endpoint) fails, so the engine's embedded DNS is no way out (its forwarding
   differs by engine version); the admin's port is unreachable.
   **Amendment B to ADR-0003 decision 7** (takes effect when this ADR is accepted; a pointer is then appended to
   ADR-0003). ADR-0003:21 reads: 「compose では DAST / AI 検査サービスを egress 制限付き専用 network（`internal:
   true` + 対象アプリのみ到達可）に置く。」
   - What changes: for AI-category jobs only, one more reachable member is allowed besides the target apps: the
     job's own `llm-egress`, which reaches only the configured LLM endpoint. DAST keeps decision 7 as written for
     targets on `dast-net`; for hosts outside `dast-net` it is amended by Amendment C (C.4 item 3, C.8).
   - Why: an AI check cannot run without its model, and ADR-0005 already sends the agent's traffic to the
     configured provider; no AI job could run under the decision as written, and a network with general egress
     would reopen what decision 7 closes.
   - What stays: `internal: true` for every network the AI job is on; no route to any host other than the target
     apps and the one endpoint; links and redirects outside the allowlist are still cut by the network; ADR-0003
     decisions 1-6 and the Nuclei/ZAP rules of decision 7 unchanged.
   - Accepted limit: the LLM endpoint is a channel out. What the agent reads from the target apps can reach the
     provider (already true under ADR-0005); the targets are the operator's own allowlisted apps.
9. **Public repo**: the repo, its fixtures, mock and docs contain fictional data only (`acme-shop`, `example.com`,
   `123456789012`). Real findings, reports, state and credentials are never committed; the app-data and state
   volumes are git-ignored and outside the repo.

### 5. i18n

1. One message catalog shared by the admin UI, reports, notifications, task bodies, the finding knowledge base and
   the AI fix prompt template: ICU MessageFormat, one JSON file per locale under `locales/`, CLDR plural rules,
   `Intl` for dates and numbers.
2. **English is the source.** Japanese is required and kept complete by the core team. English fallback exists
   only as a safety net (never an empty string or a key name).
3. **Catalog of 41 locales**: en, ja, zh-Hans, zh-Hant, ko, es, fr, de, it, pt-BR, pt-PT, ru, uk, pl, nl, sv, da,
   nb, fi, cs, sk, hu, ro, bg, el, tr, ar, he, fa, ur, hi, bn, ta, th, vi, id, ms, fil, sw, ca, hr.
   **State of the mock** (not of the product): all 41 have a complete text catalog in
   `docs/mocks/admin-ui/i18n/` — every file has every key of `en.json` and no other key, which
   `docs/mocks/admin-ui/build-catalog.mjs` checks and fails on (it prints "41 locales listed, 41 with a
   catalog"). en is the source, ja is reviewed, and the other 39 are machine translations marked "needs review".
   The source of these numbers is that script's output, not this paragraph. Review priority: strings left equal
   to English are most frequent in fil (159 keys, against 52-96 in the other machine-translated locales).
4. **Completeness**: every listed locale has 100% of the UI keys, knowledge-base keys and AI-prompt keys.
   Locales other than en/ja may be machine-translated and are marked "needs review" until a contributor reviews
   them. CI reports coverage per locale and fails when a listed locale is below 100%, when ICU syntax is broken,
   or when en/ja miss a key. A locale that cannot be kept at 100% is removed from the list, not left to fall back.
5. **RTL**: ar, he, fa, ur set `dir="rtl"`; layouts use logical CSS properties so they mirror.
6. **Locale choice**: user setting > `Accept-Language` > en. Reports, fix reports and notifications take a
   per-project report language.
7. **Only secpatrol-authored text is translated**: UI, reports, knowledge-base entries, the prompt template. Core
   code emits reason codes, not free text (e.g. the Japanese skip reason at `src/cspm/prowler-runner.ts:383`
   becomes a code rendered via the catalog). Tool text stays in its source language, labeled.
8. **Adding a locale**: add `locales/<tag>.json` (complete, machine translation allowed), register the tag in the
   locale list, mark direction if RTL. A hosted translation platform (Weblate or Crowdin) may be connected later.

## Gap list and staged plan

| Step | Content | Closes |
|---|---|---|
| 0 | `docs/goals.md`, this ADR, the admin UI mock at `docs/mocks/admin-ui/` (every row of §1.5, fictional data); maintainer approval of the mock (mock approval) | G4, G5 |
| 1 | Plugin registry: derive schema / ADAPTERS / finding names / commands / dashboard rows from `src/plugins/*`, `src/languages/*`, `src/providers/*`; per-scanner env allowlist (§4.5); no other behavior change; CONTRIBUTING guide + fixture test template | G2 (mechanism), G3a (shape), S3 (env) |
| 2 | Config v2 project model; v1 → v2 converter with the fingerprint/state migration test (§2.5); language detection; per-component fan-out; per-language SAST/SCA defaults in non-executing modes; coverage-floor fixture | G2a, G3b, G3c, G3d (languages) |
| 3 | i18n catalogs (en + ja complete, 41 locales at 100%, RTL); reason codes in core; reports localized; finding guidance fields + knowledge base (CWE Top 25) | G8a, G8b, G7d |
| 4 | `admin` service: auth, users, roles, audit log, credential vault with scope binding, projects, tools, schedules + run queue (replaces crontab), project lock, `runner` and single-use job containers per class (`component` / `cloud` / `dast` / `ai` / `exec` / `store`) with the `queue` volume, per-job bundles on stdin, deadlines and the `llm-egress` sidecar (§1.3-1.4, §4.8), compose checks, the spec-builder test, the no-route test, the leftover-process test, the output-to-store and crash tests, the Prowler session-renewal test (§1.4 lifetime), per-class deadlines in Settings, runs and reports pages; `docs/aws-audit-role.md` gains an optional `MaxSessionDuration` note for `cloud` deadlines over 60 minutes | G1a-e, G6, S1-S4 |
| 5 | Triage store (single authority) and Sentry-style list; tracker plugin interface with GitHub Issues + generic webhook; AI fix prompt; fix report export | G7a, G7b, G7c, G7e |
| 6 | Provider plugins: GCP and Azure via Prowler, roles verified against Prowler docs and the no-data-plane rule; contributor alternatives per category | G2b, G3d (providers), G3a (alternatives) |
| 7 | Ephemeral test environments (Amendment C, C.4 item 5), opt-in | G12 (ephemeral part) |

Amendment C adds pieces to steps 0, 2, 4 and 6 as listed in its C.6; they close G9-G11 and G12 (existing
environments).

Each step ships with its own design review; this ADR does not pre-approve the code.

## Rejected options

- **Keep YAML-only and add a read-only web viewer**: does not meet G1 (login, users, credentials, scheduler from
  the UI) or G7b (resolve from a list).
- **Run scanners inside the admin container**: mixes the web service and the vault with tools that execute
  untrusted repo content; job containers are separate and never see the vault (§1.3).
- **Let scan containers read the vault directly** (shared app-data volume or master key): puts every secret,
  password hash and session inside the container that runs untrusted content.
- **Long-running workers that pull jobs from an admin job API with one worker token**: the token is a key to every
  project's credentials, and a scanner running as the worker's uid can read it; the API also needs a network path
  from the DAST side to the admin, which ADR-0003 decision 7 forbids.
- **Long-running workers fed through queue volumes, made safe by guards inside the worker** (an earlier design:
  per-job bundles, one job in flight, then for example a separate uid for scanner children, a 0700 queue dir, a
  read-only checkout volume): a process that a scanner leaves behind lives on in the worker and meets the next
  job's queue file, the worker's `/proc`, its tmpfs and every shared volume; each guard closes one of these paths
  and another path is always left. Replaced by single-use containers,
  which remove the leftover process instead of fencing it (§1.3).
- **Worker exits after each job and compose `restart` brings it back**: the restarted container keeps its
  volumes, including the queue the next job is written to, and nothing kills a hung worker at a deadline without
  engine access; once engine access is needed anyway, a runner that starts a fresh container per job is simpler.
- **Give the admin service engine access to start scan containers itself**: the admin holds the vault and serves
  the web UI; a web-facing process with engine access is root on the host. Engine access goes to the `runner`
  only, which has no network, no vault and a spec fixed in code (§1.3).
- **Run AI-category jobs on `scan-net`**: general egress for an agent that follows target responses reopens the
  path ADR-0003 decision 7 closes. **Run them on `dast-net` only**: no model, so no AI check can run. **Leave the AI
  category out of the admin UI** (registry refuses `ai` jobs): leaves ADR-0005's opt-in check reachable from the
  CLI only and the decision still open; Amendment B (§4.8) settles it once.
- **Store credentials in plain text in the DB or in `secscan.yaml`**: violates ADR-0006 and the public-OSS safety
  goal.
- **Dynamic loading of third-party plugin packages at run time (npm install from the UI)**: supply-chain risk
  against ADR-0002 pinning. Plugins are in-tree and pinned in the image; contributors add them by PR.
- **Use a hosted SaaS (Sentry, DefectDojo) as the triage store**: not guaranteed to exist for OSS users, adds cost.
- **Keep both the triage store and the YAML files as live sources**: two sources of truth; breaks ADR-0008's
  "counts from one place" across CI and UI runs.
- **Translate only the UI and keep reports / knowledge-base text English**: does not meet G8.

## Guarantees / Non-guarantees

- Guaranteed (once each step lands, each with a test):
  - one registry decides which tools, languages and providers exist;
  - a configured language or provider with no matching tool is reported "not covered"; the coverage floor
    (§2.4) holds with defaults;
  - credential values are never returned by the API, written to config, YAML export, reports, run pages or logs;
    the v2 schema has no value fields and import rejects inline values (ADR-0005 decision 3 unchanged);
  - the admin never runs a scanner and has no engine access; only `runner` mounts the engine socket, and it has
    no network, no app-data volume, no master key and no credential variable (compose check);
  - every scan job runs in a new container that is removed, with its sidecars and tmpfs, when the job ends by
    success, failure or deadline, after the runner has copied its result file out; its disk-backed job volume is
    read afterwards only by the same run's `exec` / `store` jobs (no credential), which copy its contents out, and
    is removed when the run ends, or at the runner's next start after a crash (the run is then marked failed);
    no later run mounts it (output-to-store and crash integration tests); no process of job N exists when job N+1
    starts, so it cannot read job N+1's bundle (leftover-process integration test);
  - the container spec is fixed in code per class: non-root, no privileged mode, no host namespace or host bind,
    no engine socket, no queue, and state/output volumes for `store` jobs only (spec-builder unit test); the
    exceptions are a `dast` job's environment allowlist entry as `target-egress`'s only destination (Amendment
    C, C.4 item 3) and an admin-enabled ephemeral environment's confirmed images and allowed fields (C.4 item 5),
    whose sidecars get the same fixed rest of the spec;
  - a job container holds only its own job's bundle, in memory, received on stdin: one project, one class, the
    credential ids that job needs, short-lived where the admin can mint them (AWS: the base credentials, §1.4);
    `dast` jobs carry at most their environment's `dast-auth` credential (Amendment C), `exec` and `store` jobs
    carry no credential, `ai` jobs only the AI key; `env_ref` values are resolved in
    the admin only;
  - every job has a deadline, enforced inside the container and by the runner; AWS `cloud` jobs carry the base
    credentials and role ARN and Prowler assumes the role as today, with a 55-minute default deadline that fits
    the 1-hour role session; for providers whose token the admin mints, the token is requested for at least the
    deadline and a job whose provider caps it lower is not started;
  - no job container has a network path to the admin; `dast` jobs are on `dast-net` only for `dast-net` targets and otherwise on a per-job `internal: true` network
    with `target-egress` or ephemeral sidecars only (Amendment C); `ai` jobs reach only
    the target apps and the configured LLM endpoint (Amendment B; compose check + connect tests);
  - plugins with `executesTargetCode: true` run only in `exec` jobs;
  - the admin port is published on `127.0.0.1` only by the shipped `compose.yaml` (CI check);
  - each scanner child gets only the credential kinds it declares (test: a non-CSPM child gets no cloud, tracker,
    git or AI value);
  - a credential is refused outside its bound scope;
  - AWS credential rules are today's, as listed in §2.2 (role ARN for long-term keys, identity assertion always,
    external ID optional, session credentials accepted after the identity check);
  - default plugins do not execute target code;
  - fingerprints and baselines of a converted v1 profile do not churn;
  - one run at a time per project; with the admin enabled, only the UI scheduler fires;
  - task bodies carry only the fields of Amendment A (§3.2) and never a secret value, matched text or tool
    message;
  - every listed locale is 100% complete for secpatrol-authored text;
  - the CLI path keeps working without the UI.
- Not guaranteed: that zero findings means safe (ADR-0001 limits stand); confidentiality against anyone with host or
  Docker access (they have full access; the vault encryption protects stolen volumes and backups only); the host
  address Docker publishes the admin on once an operator edits `compose.yaml` (the service cannot see it; only the
  shipped file is checked); the security of the admin UI when exposed beyond localhost without TLS or a trusted
  proxy; within one job, that a scanner tool taken over by its input cannot read and use the other credentials of
  that same job's bundle until the job ends (same container and uid; the exposure is one project, one class, one job,
  for the credential's lifetime; for AWS this is the base credential the bundle carries, as in today's single
  `secscan` container, so a stored long-term key that can do more than assume the audit role is exposed to a
  taken-over Prowler); the safety of the host if the `runner` itself is taken over (engine access is root-equivalent;
  §1.3 keeps it off the network and fixes the spec in code, and a rootless engine or `userns-remap` narrows this but
  is recommended, not checked); that a `store` job taken over by crafted scanner output cannot read or alter other
  projects' state and reports (it holds no credential and has no network; today's single `secscan` container has the
  same reach); the expiry of session credentials supplied through an `env_ref` when the `env_ref` does not supply it
  (secpatrol cannot read it; a scan that outlives them fails with a reason code); on Docker Desktop (macOS, Windows),
  that a job container with egress cannot reach the admin's `127.0.0.1` port through `host.docker.internal` (not
  measured; the no-route test runs on a Linux engine; on such a host the login is the only defence, since a sender
  can forge the Host header); that the tmpfs-backed `queue` volume and scratch tmpfs (bundles, result files) never
  reach disk on a host with swap enabled; job volumes are disk-backed and hold findings and checkouts (no credential)
  until the run ends or, after a crash, until the runner's next start, like today's state and output volumes; the
  quality of machine-translated locales before review; translation of tool text; that every alternative tool in the
  table is shipped (they are open for contributors); task status sync for trackers without an API for it; that a
  pasted AI prompt cannot be misused by the agent it is pasted into (the data block lowers, not removes, injection
  risk).

## Consequences

- **Relation to earlier ADRs** (the single list; a "kept" row cites what it keeps, so a later edit that breaks it
  has to change this table):

  | ADR / decision | Amended or kept | What and where |
  |---|---|---|
  | ADR-0001 tool table | amended | fixed table → default set in a registry (§2.1, §2.4) |
  | ADR-0003 decisions 4-6 | kept | allowlist rules, checked in validate and run (`docs/adr/0003-dast-allowlist-enforcement.md:15-17`), §4.8; the CLI keeps decision 4's loopback entries, while the admin UI refuses a loopback environment because its `dast` jobs run in containers (Amendment C, C.4 item 3) |
  | ADR-0003 decision 7 (network layer), `docs/adr/0003-dast-allowlist-enforcement.md:21`: 「compose では DAST / AI 検査サービスを egress 制限付き専用 network（`internal: true` + 対象アプリのみ到達可）に置く。」 | DAST: kept as written for `dast-net` targets; amended for hosts outside `dast-net` (Amendment C, C.4 item 3, C.8). AI: amended (Amendment B, §4.8) | `dast` jobs on `dast-net` for `dast-net` targets (§1.3, §4.8); for other hosts a per-job `internal: true` network with a `target-egress` sidecar (Amendment C). `ai` jobs on `dast-net` plus a per-job `internal: true` network whose only other member is their own `llm-egress`, which reaches only the configured LLM endpoint; the admin is on neither |
  | ADR-0003 decision 7 (Nuclei `-ni` / `-duc`, ZAP context), `docs/adr/0003-dast-allowlist-enforcement.md:19-20` | kept | unchanged in `dast` jobs; ZAP becomes a per-job sidecar (§1.3) |
  | ADR-0004 | kept | fingerprint and state invariants (§2.5) |
  | ADR-0005 decision 3 | kept | no value fields in the config schema (`docs/adr/0005-ai-provider-switching.md:28`); §1 item 5 |
  | ADR-0005 decisions 1, 2, 4, 6 | kept | AI OFF by default, provider / `base_url` mapping, the self-hosted `openai-compatible` endpoint (`ai-local` profile) (`docs/adr/0005-ai-provider-switching.md:8-32`); that endpoint is the one entry of `llm-egress` (§4.8) |
  | ADR-0005 / ADR-0006 "no secret values anywhere" | amended | values exist encrypted in the app DB, in the admin while preparing a job, and in the memory of one job's container until it ends (§1.4, §4.4) |
  | ADR-0006 decision 3 | amended for task bodies only | Amendment A (§3.2): adds severity, CWE id and a link; notifications keep decision 3 (`docs/adr/0006-secret-redaction.md:11`) |
  | ADR-0007 | amended | opt-in per-finding or grouped tasks (A4); triage store as the single authority when the admin is enabled (A6) |
  | ADR-0008 decisions 5 and 9 | kept | counts from one place; screen text chosen per field, no `raw` (`docs/adr/0008-dashboard.md:29,43`); §1 item 7, §3.1 |
  | ADR-0008 (dashboard as the UI) | amended | the static dashboard becomes an export beside the admin UI |
- ADR-0001 rejected SaaS tools that receive source. The later "Ask the configured AI provider" idea (§1.6) would
  send finding fields to a provider; if it is ever added it must send only the same redacted fields as the copied
  prompt, stay OFF by default, and come with its own amendment.
- `docker/compose.yaml` gains the services `admin` and `runner`, the volumes app-data and `queue` (tmpfs-backed;
  job volumes are disk-backed and created per job by the runner, below), and the networks `scan-net` and `exec-net`
  (profile `exec`) beside the existing `dast-net`; job containers, their ZAP / `llm-egress` sidecars (and, per Amendment C, `target-egress` and ephemeral app
  sidecars), per-job
  networks and job volumes are not compose services: the runner creates and removes them per job. `scheduler` moves
  to the `headless` profile; the existing one-shot `secscan`, `secscan-dast` and `zap` services stay for headless
  installs.
- New runtime dependencies for the server, DB, password hashing and i18n are needed; each is pinned (ADR-0002) and
  chosen in its step's design review.

## Amendment C (2026-11-12): trends, onboarding, complex topology, test environments

Part of this Proposed ADR: it is approved with the rest at mock approval and changes nothing before that. Where
it changes a decision above, the decision above names this amendment.

### C.0 Goals of this amendment

1. The Overview needs line charts of the trend over time: the number fixed, the number newly found and the open
   total. A fall from 19 to 12 open holes (fictional numbers) does not say whether 7 were fixed or 15 were fixed and 8 appeared, so the breakdown must be visible.
2. It is not clear on screen how to add a new project and how to set it up. Make the project settings page easier.
3. How is complex infrastructure configured (for example a React frontend in JavaScript, a PHP API and a Python AI
   part, running partly on GCP and partly on AWS)?
4. How is testing "somewhere" set up and shown (the environment a dynamic scan talks to)? Does secpatrol create
   that environment?

goals.md G9-G12 restate these as testable criteria. Points 3 and 4 also refine G3c and G3d. The answers below are
the proposed design; the choices still open are listed as A9-A12 under "Open assumptions" and are shown in the
mock.

### C.1 Trend charts on the Overview (G9)

1. **What is drawn.** For the selected range (7 / 30 / 90 days) and project filter (all, or one or more projects):
   - a line for **open holes** (the same `holes` as the headline, ADR-0007 §3);
   - a line for **new** and a line for **fixed**, each switchable between **per run** (per day when several
     projects are combined) and **cumulative over the range**;
   - markers on runs whose health is `failed` or `partial` (ADR-0007 §4), and on runs where the project's scope
     changed (C.5);
   - a hover tooltip per point with the run's (or day's) waterfall:
     `start → +new → +reopened → +first scan of a target → −fixed → −accepted → −target removed → end`.
2. **One classification.** Every number in the chart comes from the same classification as the headline
   (`classifyEntries`, `src/core/remediation.ts`; with the admin enabled the triage store feeds the same predicate,
   §3.1), so for every run `end = start + new + reopened + initial − fixed − accepted − retired` holds exactly
   (C.5 defines each term). "Fixed" means the scanner no longer reports the finding (ADR-0007's meaning, with its
   limits); a finding the user marks resolved in the triage store stays an open hole until a scan confirms it is
   gone [A12], in the chart and in the headline, the Projects "open" column and the topology alike (one predicate:
   status `open` or `in_progress`, or `resolved` while the last scan still reports it). "Accepted" covers ignored,
   accepted risk and false positive.
3. **Combining projects.** With more than one project selected the chart uses day buckets in the install
   timezone (Settings). A project's end value for a day is its last record's `holes` up to that day; the day's
   terms are the sums of its runs' terms. The identity holds per project, so it holds for the sum.
4. **Gaps are shown, not filled.** When two consecutive records of a project do not reconcile (a record was not
   written, or is older than C.5 and lacks the terms), the chart breaks the line there and the tooltip says
   "breakdown not available"; it never derives a term by subtraction. A waterfall over a range (or over a day of
   several projects) that contains such a record shows that record's net change (its `holes` minus the previous
   one) as one "no breakdown (net)" row, so the waterfall still adds up from start to end; the row is never split
   into terms.
5. Where it is shown: Reports → Overview (§1.5), and the project page header (one project). The static dashboard
   (ADR-0008) may draw the same series from `runs/index.json`; that is not required by this amendment.

### C.2 Adding a project, and a clearer project settings page (G10)

1. **"Add project" wizard** (Projects screen, editor or admin; a draft is saved after each step and can be resumed):
   1. **Source** — a repo URL (https) with a git credential chosen from the vault, or a local path inside the
      scan-target directory (§1.3). Only an admin picks the git credential (§4.3: only admins attach a
      credential); an editor's new project is created with none, the step says "an admin attaches the git
      credential after you create the project", and the setup status shows the source as missing until an admin
      does (A3, S4).
   2. **Components** — secpatrol detects candidates and the user confirms, edits, merges or removes them. Detection
      runs as a `component`-class job (§1.3) that reads manifests only and executes no target code: `package.json`
      (with framework hints from dependencies, e.g. React, Next.js, Vue), `composer.json` (e.g. Laravel),
      `requirements.txt` / `pyproject.toml` (e.g. FastAPI, Django), `go.mod`, `pom.xml` / `build.gradle`,
      `Gemfile`, `Dockerfile`, and infrastructure code (`*.tf` provider blocks, `cdk.json`, CloudFormation
      templates) whose providers become hints for step 3. Its output is untrusted data: schema-checked, paths
      checked to lie inside the checkout, names length-capped, shown as text only. A starter template (C.3) can
      be picked here instead of, or before, detection.
   3. **Cloud accounts** — one binding per provider account (AWS account, GCP project, Azure subscription), each
      with "Test connection" (the provider's identity check, §2.2, within the bound scope). Providers hinted by
      step 2 or named in a component's "deployed to" (C.3) and left without a binding are listed as "not covered".
      Only admins attach credentials (A3).
   4. **Test environments** — zero or more (C.4). Skipping is allowed and leaves DAST "not covered" in the
      coverage view, said explicitly.
   5. **Schedule** — cron + timezone, or none (§1.5 Schedules).
   6. **Review** — a summary, the coverage preview (language × provider × tool, with every "not covered" row),
      the YAML preview (references only, §1 item 5) and "Create". "Run the first scan now" is an option on this
      step.
2. **Project settings page.** At the top, a **setup status** checklist; below it the settings grouped in the
   wizard's order as tabs: Source and components, Cloud accounts, Test environments, Tools, Schedule; three
   read-only views sit between them: Topology (C.3 item 3) after Test environments, Coverage after Tools and the
   YAML preview last; a separate Delete area (runs and findings stay as history) ends the page. Integrations
   (task trackers, §3 item 2) are install-wide and stay under Settings; an Archive action is not part of this
   amendment. Each checklist item is `done`, `missing` or `gap` and links straight to the
   form that fixes it:
   - source reachable (the last clone or path check succeeded);
   - at least one component, and every component has at least one language;
   - no "not covered" language (the coverage data of §2.3 and G3d, not a second rule set);
   - every provider in use has a binding whose last "Test connection" passed;
   - at least one test environment, or DAST marked "not wanted" for this project (read from the coverage
     view's "DAST · no test environment" row, which shows as "not covered" until one of the two holds);
   - a schedule, or "manual only" chosen;
   - the last run's health (`ok` / `partial` / `failed`, ADR-0007 §4) with its reason codes.

### C.3 Complex topology: components, "deployed to", topology view, templates (G11, refines G3c)

1. **Component** = source (repo + subpath, or local path) + languages + frameworks (hints for display and
   templates; a framework selects a tool only if a plugin declares it) + **deployed to**: a list of
   `{ cloud account, service, environment? }` where `service` is a provider service key from the provider
   plugin (e.g. `aws:ecs`, `aws:lambda`, `aws:cloudfront`, `gcp:run`, `gcp:vertex-ai`).
2. "Deployed to" drives display, gap detection and grouping only. CSPM still scans each cloud account's whole
   configured scope (§2.2); a CSPM finding on a service that a component is deployed to is shown as "related" to
   that component, never as belonging to it. A "deployed to" that names a provider with no binding is a "not
   covered" row (G3d, no silent gaps).
3. **Topology view** (Projects → a project): components in one column, cloud accounts (provider + account /
   project / subscription) in another, test environments in a third, with an edge for each "deployed to" and
   each environment's components. Each node shows its coverage (which tools ran) and its last result.
4. **Starter templates** prefill the wizard's components and providers with empty paths for the user to confirm:
   "SPA + API + AI on AWS + GCP", "Monorepo (several packages)", "Serverless on AWS only", "Containers on GCP".
   Templates are registry data (contributors add them like languages, §2.6), hold no credential and enable no
   tool beyond the defaults. Detection results override a template.
5. The example of G11, in config v2 (fictional):

   ```yaml
   project: acme-shop
   components:
     - { id: web, path: frontend/, languages: [javascript, typescript], frameworks: [react],
         deployed_to: [{ cloud_account: acme-aws, service: aws:cloudfront }] }
     - { id: api, path: api/, languages: [php], frameworks: [laravel],
         deployed_to: [{ cloud_account: acme-aws, service: aws:ecs }] }
     - { id: ai, path: ai/, languages: [python], frameworks: [fastapi],
         deployed_to: [{ cloud_account: acme-gcp, service: gcp:run }] }
   cloud_accounts:
     - { id: acme-aws, provider: aws, credential_ref: acme-aws-audit, scope: { accounts: ["123456789012"] } }
     - { id: acme-gcp, provider: gcp, credential_ref: acme-gcp-audit, scope: { projects: [acme-shop-ai] } }
   environments:
     - { id: staging, kind: existing, label: staging, base_url: "https://staging.example.com",
         components: [web, api, ai], auth: { credential_ref: acme-staging-login } }
   ```

### C.4 Test environments (G12)

1. **secpatrol does not create environments by default** [A9]. The user registers an environment that already
   exists; secpatrol scans it. Reasons: creating cloud resources costs money; deploying the user's app is a side
   effect secpatrol should not have; and ADR-0003 decides targets by an explicit allowlist, not by what secpatrol
   starts.
2. **Environment** (config v2 `environments[]`, which replaces `webTargets[]` of §2.5; the v1 → v2 converter maps
   each distinct host and port of a v1 profile's URLs to one existing environment — `default` for the first,
   `default-2`, `default-3` … for the next, each with the first v1 URL of that host and port (in the v1
   order) as the base URL and the other URLs of that host kept as extra start paths, and that host's v1 allowlist
   entry; each converted environment stores `from_v1: true`, which the user cannot set; a v1 URL whose host is
   loopback is converted as written, keeps working in the CLI, and in the admin UI is marked "needs a `dast-net`
   service name" and skipped there, item 3):
   `id` (set once at creation and never changed, since DAST / AI fingerprints use it; renaming changes only
   `name`), `name`, `kind` (`existing` | `ephemeral`), `label` (`dev` | `test` | `staging` | `production` | `other`),
   `base_url`, the ADR-0003 allowlist entry (exactly one: the base URL's host and port, derived and not typed, so
   the base URL is always inside its own allowlist; a second host is a second environment), `scan_mode` (`passive` = ZAP baseline + Nuclei, the default;
   `active` = ZAP active scan, opt-in), the components it serves, and an optional `auth`: a `dast-auth`
   credential (login form, bearer header or cookie) bound to the environment's host (§4.3, S4) and sent only to
   that host.
3. **Reaching an existing environment.**
   - A compose service on `dast-net` (today's `vuln-app` path): as today. Its host is the service name (e.g.
     `vuln-app:3000`), which ADR-0003 treats as non-local (`docker/secscan.yaml` registers it with
     `allow_non_local`), so an admin adds it with a reason and an expiry.
   - Loopback (`localhost` and names under it, `127.0.0.0/8`, `::1`, `0.0.0.0`, compared case-insensitively and
     without a trailing dot): **in the admin UI only**, the environment form refuses it with the reason
     `env_loopback_refused`, and a converted loopback environment's run row is `skipped` with that reason. Inside
     an admin `dast` job (a container) the loopback is the job itself, not the host or another service, so a scan
     would report "ran" while inspecting nothing. An app on the host is registered by its `dast-net` service name.
     The CLI on the host is unchanged: ADR-0003 decision 4 lets anyone list loopback entries and the CLI scans
     them (`tests/e2e/dast.e2e.test.ts`). Because every environment the admin UI can reach is non-local, adding or
     editing an environment in the admin UI is admin-only; an editor sees the list and the coverage.
   - Any other host: `dast-net` is `internal: true` (`docker/compose.yaml:179-181`), so the shipped compose cannot
     reach it today. A `dast` job for such an environment gets a per-job `internal: true` network whose only other
     member is a `target-egress` sidecar, built like `llm-egress` (§4.8): it forwards only to the environment's
     allowlisted host and port, refuses every other host and IP literal, holds no credential, and is started and
     removed with the job. This is **Amendment C to ADR-0003 decision 7** (below). Non-local entries still need
     `allow_non_local` + reason + expiry and an admin (ADR-0003 decision 4, §4.8 item 8).
4. **Production.** An environment labelled `production` has DAST disabled by default [A10]. Enabling it needs an
   admin, the host typed again to confirm, and the ADR-0003 non-local entry; it runs `passive` only (the active
   scan is not offered for `production`; relabel the environment to use it, which is itself logged); the
   environment, its runs and its findings carry a "production" warning; the audit log records every change to a
   production environment, including a label change to or from `production` (which adds or removes this guard),
   enabling or disabling DAST, a base URL change and removal; a base URL change of any environment is logged too.
   Ephemeral environments are never labelled `production`.
5. **Ephemeral environments** (opt-in, OFF by default, step 7) [A11]. Only an admin enables, edits or confirms
   one (it generates non-local allowlist entries and adds images to the runner's spec, §1.3, §4.8 item 8). A
   taken-over admin can therefore make the runner start an image of their choice on the host, with no network
   and the fixed rest of the spec (listed under Not guaranteed, C.7). For a repo with a compose file, the admin picks
   the file and the services to expose; on each DAST run the runner starts those services as **sidecars of the
   `dast` job** on a per-job `internal: true` network, the scan runs against them, and they are removed with the
   job (§1.3 item 4; the start-up sweep of §1.3 item 3 removes leftovers after a crash).
   - The compose file is untrusted input and is **not passed to the engine**. The runner translates an allowed
     subset into a spec fixed in code: per service `image` pinned by digest (the wizard resolves a tag and shows
     the digest for confirmation), `command`, literal non-secret `environment`, `depends_on` and `healthcheck`.
     Every other field (`build`, bind mounts and named volumes — tmpfs only —, `ports`, `privileged`, `cap_add`,
     `devices`, host network / PID / IPC, `network_mode`, `extra_hosts`, `env_file`, `secrets`, `configs`) is
     refused with the reason code `ephemeral_spec_refused` and the field name. No vault value is passed to the app.
   - The per-job network has no egress and the admin is not on it; the `dast` job joins it instead of `dast-net`.
     The allowlist entries are generated from the confirmed services as `<service>:<port>` with
     `allow_non_local: true`, reason `ephemeral environment of job <job id>` and `expires` = the job's deadline,
     so ADR-0003 decisions 1-6 apply as written.
   - Resource limits per environment (CPU, memory, number of services) come from Settings; the job deadline bounds
     its life. Cloud cost is $0; host CPU and memory are used while the job runs.
   - The UI shows, before enabling: "secpatrol will start these images on this host for each DAST run, with no
     network access, and remove them afterwards; apps that need outside services will not work".
6. **Results show the environment.** `Finding` gains optional `environment` (the environment id). For DAST and AI
   findings the fingerprint input adds the environment id, so the same issue in `staging` and `test` is two
   findings; findings converted from v1 keep their fingerprint (every environment the converter made from a v1 profile —
   `default`, `default-2` …, recognised by its stored `from_v1: true`, not by its name — adds nothing, the same rule as the first repo in §2.5; the §2.5 migration test also
   converts a v1 profile with two hosts and asserts zero new / zero resolved). Run detail lists one row per environment (ran / skipped / failed with reason codes);
   the Findings list filters by environment. Filtering the trend chart (C.1) by environment through the
   per-target breakdown (C.5) is later: the step-4 chart filters by project only, and the mock has no environment
   filter on the chart.

### C.5 Run record: what exists and what must be added

What `runs/index.json` holds today (`src/core/history.ts:67-91`, ADR-0004 Amendment 4, ADR-0007 §3):
`runAt`, `profile`, `status`, `counts { new, continuing, ignored, resolved }` (`new` excludes ignored findings,
`src/core/diff.ts:47-53`), `open` and `newBySeverity` and `baseline` by severity, scanners ran / skipped / failed
with a fixed reason category, and `remediation { holes, tasked, untriaged, stalled, ignored, ignoredNoExpiry,
fixedThisRun, fixedTotal, ignoredGoneTotal, foundTotal, uninspected, … }`; at most 90 records per profile
(`DEFAULT_HISTORY_KEEP`, `src/core/history.ts:18`).

Why that is not enough for C.1: nothing counts a hole that became accepted, or an accepted finding that became a
hole again (an expired ignore shows up as `continuing`, `src/core/diff.ts:50`); `fixedThisRun` classifies resolved
findings with **this** run's ignore rules (`src/core/remediation.ts:250`), so a hole that disappears in the run in
which an ignore rule was added counts as "ignored gone" and leaves `holes` without a term; a first run counts
every finding as `new`; there is no per-component, per-cloud-account or per-environment split; and 90 records can
cover fewer than 90 days.

What is added (record `schema: 2`; readers keep reading `schema: 1`, C.1 item 4):

| Field | Meaning |
|---|---|
| `flow.new` | absent from the previous baseline → hole (equals `counts.new` for targets scanned before) |
| `flow.reopened` | accepted in the previous run → hole now (expired or removed ignore, a cleared ignored / accepted-risk / false-positive status); a user-resolved finding seen again never left the holes (A12), so it moves no term |
| `flow.initial` | hole on a target scanned for the first time (the first run, or a component / account / environment added) |
| `flow.fixed` | hole in the previous run → no longer reported (classified by the **previous** run's status) |
| `flow.accepted` | hole in the previous run → accepted now (ignored, accepted risk, false positive) |
| `flow.retired` | hole on a target removed from the project's scope (not counted as fixed) |
| baseline entry `status` | `hole` or `accepted`, stored with each baseline entry (an enum, no content), so the next run classifies against it |
| `scopeRevision` | a hash of the configured target ids (components, cloud accounts, environments) and enabled tools; a change sets the chart's scope marker |
| `byTarget` | `{ "<component|cloud|env>:<id>": { holes, new, reopened, initial, fixed, accepted, retired } }`, ids only (never paths or URLs) |
| retention | records kept for at least 90 days and at least 90 records, capped at 2000 per project; the chart's range starts where the records start and says so |

Test (property test over fixture sequences, run in CI): for every pair of consecutive schema-2 records of one
project, `holes_n = holes_{n−1} + new + reopened + initial − fixed − accepted − retired`, also per `byTarget` key;
and a run whose scanner failed or was skipped resolves nothing it did not inspect (ADR-0004, unchanged).
Records keep ADR-0004 Amendment 4's rule: counts and fixed enums only, no titles, paths, rule ids or URLs.

### C.6 Where each piece lands in the staged plan

| Piece | Step |
|---|---|
| Mock screens for C.1-C.4 (Overview charts, wizard, setup status, topology, templates, environments, ephemeral as greyed "step 7") | 0 |
| Run record schema 2 (C.5), baseline entry status, retention, reconciliation property test | 2 |
| Config v2: component `frameworks` and `deployed_to`, `environments[]` replacing `webTargets[]`, converter; detectors for frameworks and IaC provider hints; `Finding.environment` and the DAST/AI fingerprint rule | 2 |
| Overview trend charts and per-project header chart; wizard with drafts; setup status checklist; grouped settings page; topology view; starter templates; environments screen (`existing` only), `dast-auth` credential kind, `target-egress` sidecar, production guard; per-environment run rows and findings filter | 4 |
| GCP / Azure service keys for "deployed to" | 6 |
| Ephemeral environments (compose subset translation, per-job network, generated allowlist entries, resource limits, spec-builder and teardown tests) | 7 (new, after step 4) |

### C.7 Guarantees / Non-guarantees

- Guaranteed (once the step lands, each with a test):
  - trend numbers come from the same classification as the headline; for consecutive schema-2 records
    `new + reopened + initial − fixed − accepted − retired` equals the change in open holes, per project, per
    target and for any sum of projects; a missing term is shown as a gap, never computed;
  - "fixed" counts only findings the scanner no longer reports; a finding the user marks resolved is not counted
    fixed until a scan confirms it; a removed target's findings are `retired`, not fixed; a failed or skipped
    scanner fixes nothing;
  - run records and the chart hold counts and ids only, no finding content, paths or URLs;
  - component detection executes no target code and runs in a `component`-class job;
  - the setup status uses the same coverage data as the report; every "not covered" row of the coverage view
    appears in it;
  - secpatrol starts no environment unless the project opts in to an ephemeral environment;
  - an ephemeral environment runs only the confirmed, digest-pinned images, with the refused fields refused, on a
    per-job `internal: true` network with no egress and no route to the admin, receives no vault value, and is
    removed with its job (also after a crash, by the runner's start-up sweep);
  - DAST against a host outside `dast-net` reaches only that host and port through `target-egress`;
  - an environment labelled `production` is not scanned until an admin enables it with the confirmations of C.4
    item 4; an ephemeral environment is never labelled `production`;
  - a `dast-auth` credential is sent only to its environment's host; findings and runs carry the environment id.
- Not guaranteed:
  - that an existing environment is not production when it is labelled otherwise (secpatrol trusts the label and
    the allowlist the admin enters);
  - that a passive scan has no effect on the target (ZAP baseline still sends requests; a target with side effects
    on GET can change state);
  - that an app works in an ephemeral environment (no egress, no secrets, no build from source in this amendment;
    building from a Dockerfile executes target code and needs its own design, §1.6);
  - the safety of the images an admin confirms, including a taken-over admin choosing any image (they run on the host with the engine's isolation; a rootless engine
    or `userns-remap` is recommended, as for job containers);
  - that framework and IaC detection finds everything (hints for the user to confirm, not an inventory);
  - that "deployed to" matches what is actually deployed (it is what the user declared);
  - reconciliation across records written before schema 2, or across a pruned or unwritten record (shown as gaps);
  - ADR-0007's limits on "fixed" (fingerprint churn after a scanner upgrade shows as fixed + new; a secret removed
    from a file is fixed even if the key still works).

### C.8 Relation to earlier ADRs (additions to the table in Consequences)

| ADR / decision | Amended or kept | What and where |
|---|---|---|
| ADR-0003 decisions 1-6 | kept | ephemeral allowlist entries are ordinary non-local entries with reason and expiry (C.4 item 5); the CLI keeps decision 4's loopback entries and only the admin UI refuses a loopback environment (C.4 item 3) |
| ADR-0003 decision 7 (network layer) | DAST: **amended (Amendment C)** for hosts outside `dast-net` only | per-job `internal: true` network + `target-egress` reaching only the environment's allowlisted host and port; `dast-net` targets keep decision 7 as written; Nuclei `-ni` / `-duc` and the ZAP context unchanged |
| ADR-0004 fingerprint | kept for every v1 finding | DAST / AI findings of an environment without `from_v1: true` add the environment id; environments the converter made (`default`, `default-2` …) add nothing (C.4 item 6) |
| ADR-0004 Amendment 4 (run history) | amended | record schema 2 with `flow`, `byTarget`, `scopeRevision`; time-based retention (C.5); schema 1 still read |
| ADR-0007 §3, §5 | kept and extended | `holes` unchanged; the flow terms explain its change; ADR-0007 §5's "dashboard draws lines from `runs/index.json`" becomes the Overview chart |
| §1.3 job life cycle item 2 and runner ("no field of the job file reaches the spec"), §5 spec guarantee | amended for `dast` jobs, steps 4 and 7 | step 4: the environment's one allowlist entry (format-checked) selects the network and is `target-egress`'s only destination (C.4 item 3); step 7: an admin-enabled ephemeral environment's confirmed digest-pinned images and allowed fields reach the `dast` job's sidecar spec (C.4 item 5); everything else stays fixed in code |
| §4.3 credential kinds and attaching | amended | new kind `dast_auth` scoped to one environment's host; admins attach it to an environment; an editor's new project starts with no git credential (C.2 item 1.1) |
| §1.3 job classes, §1.4 "`dast` jobs carry no credential" | amended | a `dast` job carries at most its environment's `dast-auth` credential; ephemeral apps are sidecars of the `dast` job |

**Amendment C to ADR-0003 decision 7** (takes effect when this ADR is accepted; a pointer is then appended to
ADR-0003). What changes: a `dast` job whose environment is not a service on `dast-net` may reach, besides nothing
else, its own `target-egress`, which reaches only that environment's allowlisted host and port. Why: without it the
shipped compose cannot scan any environment outside the host's compose, which point 4 of C.0 needs. What
stays: `internal: true` on every network the job is on; links and redirects outside the allowlist are cut by the
network; decisions 1-6 and the Nuclei / ZAP rules. Test: from inside such a job, the allowlisted host succeeds, any
other host, IP literal and outside name fails, and the admin's port is unreachable.

### C.9 Rejected options

- **Show only the open total with a delta** (today's headline): C.0's own example — it hides fixed vs new.
- **Derive "fixed" as `start + new − end`**: hides accepted and reopened findings and makes accepting a finding look
  like fixing it.
- **secpatrol provisions cloud environments (Terraform / CDK apply) for testing**: costs money on the user's
  account, needs write credentials that secpatrol otherwise never holds (§2.2: read-only audit roles), and turns a
  scanner into a deployer.
- **Run the repo's compose file as-is for ephemeral environments**: a compose file can ask for privileged mode,
  host mounts and the engine socket; the runner's spec must stay fixed in code (§1.3).
- **One free-form "notes" field for topology**: cannot drive gap detection or the coverage view.

## Amendment D (2026-11-12): add a project by plain questions (non-experts first)

Part of this Proposed ADR, settled with the rest. It changes Amendment C.2 item 1: the "Add project" button opens
the plain-question flow below; the C.2 wizard stays as the "expert form" (`#/projects/new-advanced`).

### D.0 Problem

The C.2 wizard asks for components, cloud accounts and environments in expert terms, which non-experts cannot
follow. Adding a project should instead be a series of plain questions about the product, not about a cloud:
what to check (an API, the site in an ordinary browser, the cloud it runs on), starting from its URL; whether there
is source code, where it is hosted (for example Bitbucket or GitHub) and whether to connect it; where the servers
are; whether the product also runs in a separate test environment (dynamic tests may run there, while the cloud
account is still checked); which clouds are used (for example AWS and GCP); and whether to check the source code too.

### D.1 Decision

1. **One plain question per screen**, in this order; a question that does not apply to earlier answers is skipped:
   1. What do you want to check? (web service · API · only the source code · only the cloud account; several)
   2. Where can we find it? (the public URL; the API URL) — with the promise that the live service only gets safe,
      outside-only checks.
   3. Do you have the source code? (GitHub · Bitbucket · GitLab · elsewhere · no/not now). For the first three,
      "Connect with <host>" gives read-only access and lists repositories; picking one runs the manifest-only
      detection of C.2 and shows the parts found ("web: React", "api: Laravel", ...) and the providers the code
      mentions. Pasting a repository address is the fallback.
   4. Where does the service run? (AWS · Google Cloud · Azure · own or rented server · I don't know; several),
      pre-selected from the code.
   5. Do you have a test copy? (yes, at its own address · we run it in the office or on a PC · no). "In the office"
      explains that secpatrol can later run the service inside its own Docker network (C.4 ephemeral, later) and
      offers "we also want to test on the cloud later", which the project page keeps as a reminder.
   6. Also check the cloud settings? One card per chosen provider with three plain steps and a "Connect
      (read-only)" button; skippable.
   7. Here is what we will check: a plain list worked out from the answers (safe outside check of the live host;
      deeper check of the test copy; dangerous code patterns; passwords and keys left in the code; outdated
      libraries; settings written as code; each connected cloud), each with a tick box, then how often (every
      night · every Monday night · only on "Run now"). "Create" saves the project and starts the first run.
2. **No tool, category, language or scanner name is asked.** The answers map to the project shape of C.2:
   components from detection (a pasted, unconnected repository is looked at by the first run), cloud bindings and
   their credentials from the connections (created only on "Create"), a `production` environment for the public URL
   and a `staging` environment for the test copy, and the default tools of each category that a ticked row covers.
   Ticking "safe outside check" of the live host is the admin's explicit C.4 item 4 choice: passive mode only, and
   the audit log records it with the expert form's events (`audit.allowNonLocal`, `audit.prodDastEnabled`). Addresses are non-local, so for an editor these rows are off with "an admin adds it".
   Each part is placed on the one chosen cloud, or with several by the code's hints; experts correct it later.
3. **The project page starts with "What we check"** in the same plain words (live host, test copy, code and its
   parts, each cloud, how often), the missing items as sentences, and "Add a test copy" / "Connect a cloud". The
   expert settings (setup checklist, trend, general form, tabs) are folded behind "Show expert settings"; each
   missing item has a "Fix" button that opens them at the right tab. The expert wizard lands with them open.
4. Connecting accounts stays admin-only (§4.3); an editor sees "ask an admin" and can paste an address instead.

### D.2 Guarantees / non-guarantees

- Guarantees (in the mock): every answer path of an admin reaches a created project (skipped questions are never
  validated); an editor whose only answer is an address cannot create (addresses are admin-only) and is told why; the plain list and the created project
  agree (a ticked row adds its tools or environment, an unticked one does not); the expert form still exists.
- Not guaranteed: the OAuth "Connect" buttons and the one-click AWS role are mock-only (the product needs the
  provider apps of §4); the in-office Docker test copy is "later" (C.4).

## Amendment E (2026-11-29): scans started by the admin UI run as a child process (interim)

Scope: the minimal admin UI of [`docs/specs/admin-ui-min.md`](../specs/admin-ui-min.md) (its difference D-1).
Everything else in this ADR is unchanged.

### E.1 Decision

- In the minimal admin UI, a scan started from the UI runs as a child process of the admin service:
  `node /app/dist/cli.js run` with the project's generated config (spec §3.5, `ChildProcessLauncher`). This is
  option B of the spec. It uses the rejected option "Run scanners inside the admin container" (Rejected options) for
  a limited time.
- The launcher sits behind the `ScanLauncher` interface (spec §3.5). Nothing else in the admin depends on how a
  scan is started.
- The admin service still never talks to the container engine and never mounts the engine socket.

### E.2 Difference from S3 and §1.1 item 3

| S3 / §1.1 item 3 says | Under this amendment |
|---|---|
| Every scan job runs in its own single-use container, removed when the job ends | Every scan runs as a child process in the long-running admin container; its scratch dir and per-run report dir are removed or kept per run, but the container is not |
| Scan containers have no network path to the admin | The scanner runs inside the admin container |
| Scan containers never see the vault or the master key | There is no vault or master key in this version (no credentials are stored, G1d is not built); the scanner can read the admin's own files (password hashes, sessions, audit record) |
| Only a small `runner` with no network talks to the container engine | No `runner` exists; nothing talks to the container engine |
| Each scanner child gets only the credential kinds it declares | Kept: the CLI's scanner env allowlist (ADR-0010, `src/core/scanner-env.ts`) applies unchanged inside the child |

### E.3 Accepted risk

A scanner compromised by a scanned repository runs in the same container as the admin service, with the same
user. It can read or change the password hashes, sessions and audit record, and so can take over the admin UI.
No external secret leaks through it, because this version stores no credentials, and the default scanners read
the scanned code without executing it.

### E.4 Mitigations

1. **Own network.** The admin is on its own compose network `admin-net`, which no other service joins; CI checks
   this with `docker compose -f docker/compose.yaml config` run with an empty environment. The port is published on
   `127.0.0.1` only.
2. **Child env allowlist.** The child gets its environment from `buildScannerEnv` (`src/core/scanner-env.ts`): the
   base passthrough list (`PATH`, locale, proxy, CA variables), HOME/TMPDIR in a scratch dir, and only
   `SECSCAN_STATE_DIR`, `SECSCAN_OUT_DIR` (per run: `/scan-out/admin/<id>/<runId>`) and `NO_COLOR`. Nothing else of
   the admin's environment passes. The CLI then applies the same allowlist to each scanner, as today.
3. **Secret files out of scan scope.** The admin's files under `/state/admin/` are mode 0600 (directories 0700),
   and `/state` is never inside a scan target: scans read `/scan/target` (read-only mount) or a clone under `/tmp`.
   A scanner is not pointed at these files; the risk of E.3 is from a scanner that is itself taken over.
4. **No other credentials.** No git, cloud or vault credential exists in this version, so there is nothing more to
   take than the admin UI itself. URL sources are public https only, cloned by the CLI's `buildCloneInvocation`
   (no credential helper, no redirects, https only), after the admin checked that every resolved address is public.
5. **Fixed output.** Scanner and CLI stdout/stderr is never stored or shown; runs record fixed reason codes only.

### E.5 Replacement target

- Option A replaces option B behind the same `ScanLauncher` interface: a minimal `runner` service with single-use
  job containers of kinds `component` and `store` (§1.1 item 3), with no network for the scan job, an empty
  credential bundle, a deadline, startup cleanup and a per-job volume; only `runner` mounts the engine socket.
- Option A must be in place before any of these ships, whichever comes first: G1d (any stored credential), G1c
  (users other than the single admin), a remote-access or TLS profile, or a job kind other than code scanning.

## Amendment F (2026-12-04): a remote-access profile for an admin that runs no scanner

- Decision (maintainer ruling, 2026-12-04): E.5's condition "a remote-access or TLS profile" applies to an admin that
  runs scanners. An admin started with `SECPATROL_ADMIN_MODE=view` creates no `ScanLauncher` and no scheduler, so the
  accepted risk of E.3 (a scanner taken over inside the admin container) cannot occur in it. Such an admin may be
  reached through the TLS profile of [the schedule and external-store spec](../specs/admin-schedule-and-external-store.md)
  §5 before option A exists. An admin in the default `full` mode stays bound by E.5 unchanged.
- The start-up check that refuses `SECPATROL_ADMIN_ALLOWED_HOSTS` outside `view` mode is the single place that
  option A later relaxes.

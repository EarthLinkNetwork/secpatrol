# Spec: Schedules in the admin UI, and showing results of scans that ran elsewhere

- Status: Draft (revision 5, after five rounds of independent review)
- Date: 2026-12-04
- Parent decision: [ADR-0009](../adr/0009-admin-ui-and-pluggable-coverage.md) (§1 item 6 "Scheduling", §1.5
  "Schedules", §4.7, A2, A5), building on [the minimal admin spec](admin-ui-min.md)
- Goals: [`docs/goals.md`](../goals.md) G1e (schedules), partly (§2.5)
- Visual target: [`docs/mocks/admin-ui/`](../mocks/admin-ui/) — the schedule step of the wizard, the Schedules tab
  of a project and the Overview's "Not scanned recently" card already exist there. §6 lists what this version
  builds of them and the one new element ("Scanned elsewhere").

This spec adds three things to the admin UI:

- **Part B — schedules.** A project made in the admin UI is scanned on its own at the times set on screen, and
  the screen warns when a project has not been scanned for too long. `docker compose up -d admin` is then the whole
  setup for daily scans, and it becomes the first way to start in the README.
- **Part A — results from elsewhere.** The admin UI can also show, read-only, the results of scans that ran
  somewhere else and were written to a git store (`store.kind: git`), for organisations that already scan many
  repositories from CI.
- **Part R — reaching the admin from other machines.** An opt-in, TLS-only way to open the admin from other
  machines, so that an always-on admin is useful to a team (needed by Part A in practice, useful for Part B).

## 1. Scope

### 1.1 Built in this version

1. **Schedule per project.** Each UI project has one schedule: *manual only*, *every day at HH:MM* or *every week
   on <weekday> at HH:MM*, in one IANA time zone (default: the zone of the browser that creates it). Set in the
   wizard (new step "Schedule", default *every day at 03:00*) and changed on the project's Schedules tab: edit,
   pause, resume, or switch to manual only. The tab shows the next run time and the last scheduled run.
2. **Scheduler in the admin process.** A timer starts due scans through `ScanLauncher.start` (§3.3). No new
   container and no crontab line.
3. **Catch-up after downtime.** A due time missed while the service was down, or still waiting in the queue when
   it stopped, starts once when the service is back, if it is less than 24 hours old (§3.2).
4. **"Not scanned recently".** The Overview lists every project whose last finished scan is older than its allowed
   age (§3.5), with "Run now" for UI projects; the project page shows the same warning at the top.
5. **Health for outside monitoring.** The existing `GET /healthz` (no session) also reports whether the scheduler
   timer is alive (§3.6). It returns no project data.
6. **External store, read-only (Part A, opt-in).** With `SECPATROL_ADMIN_EXTERNAL_STORE` set, every valid profile
   of that directory is listed under its own section "Scanned elsewhere", with severity counts, the findings list
   (new / existing), the time of its last scan and the same "not scanned recently" warning. No Run now, schedule,
   settings or triage.
7. **`secscan store pull` (Part A).** A CLI command that copies the profiles of a git store into a local directory
   in the layout `loadStore` reads, with the checks of §4.1. A compose override file
   `docker/compose.external-store.yaml` adds a `store-sync` service that runs it every 30 minutes and gives the admin
   a read-only mount of the result. The git token is given to `store-sync` only.
8. **Remote access (Part R, opt-in, view-only admin only).** `SECPATROL_ADMIN_ALLOWED_HOSTS` adds host names the
   admin accepts. Until option A (ADR-0009 E.5) is built, it is accepted only together with
   `SECPATROL_ADMIN_MODE=view` (§5), in which the admin runs no scanner at all. The admin refuses to start with it
   unless `SECPATROL_ADMIN_SECURE_COOKIE=1`, and the README gives one TLS reverse-proxy
   recipe (a compose override with Caddy). Without the variable nothing changes (admin-ui-min G-1).
9. **README.** "Getting started" becomes: start the admin, create a project, keep *every day* — daily scans are
   running. CLI, crontab `scheduler`, GitHub Actions and the external store follow as other ways to run it.

### 1.2 Not built in this version

- Free cron expressions, several schedules per project, schedules of a subset of scanners (ADR-0009 §1.6).
- Alerts sent out of the admin (mail, Slack). Warnings are on screen and in `/healthz` only.
- Writing to an external store; starting, scheduling or triaging its scans.
- Roles other than admin (unchanged from admin-ui-min).

## 2. Guarantees, non-guarantees, assumptions, limits, differences

### 2.1 Guarantees

- S-1. **Each due time leads to at most one finished scan.** Before the launcher is called, the due time is stored
  as `pending` (§3.1); it becomes `lastStarted` in the write that follows `start()` returning a run id. A restart
  between the two leaves it `pending`: if a run had already started, admin-ui-min G-12 marks it `failed`
  (`admin_restarted`) and the start-up catch-up (§3.2) starts the due time once more. A due time is never started
  again once it is `lastStarted` or older.
- S-2. **At most one scan per project at a time** (admin-ui-min G-9, unchanged). A due time that meets a running
  scan of the same project is not started; it is stored as `lastSkipped: { due, reason: "already_running" }` in the
  schedule state and written to the audit log. No run record is written for it, so `RunState`, `latestRun` and the
  busy check are unchanged.
- S-3. **A scheduled scan is an ordinary run.** Same launcher, lock, report files and results as "Run now". Its run
  record carries `trigger: "schedule"` or `"catch_up"` (§3.3).
- S-4. **Due times follow the schedule's zone.** A daily 03:00 stays 03:00 local across summer time. A local time
  that does not exist that day runs at the first minute after the gap; a time that exists twice runs once, at the
  first occurrence.
- S-5. **No surprise runs.** Creating a schedule, changing its kind, time or zone, and resuming it set the schedule
  state so that only due times after that moment start. The 24-hour catch-up limit applies on every tick, not only
  after a restart, so a host that slept for days starts at most one catch-up per project.
- S-6. **One staleness rule** (§3.5) for the Overview, the project page and external projects, computed from
  finished scans only, never from the schedule alone.
- S-7. **The external store cannot reach UI data.** The admin reads it through a `:ro` mount and has no write path
  for it; it reads only regular files whose real path stays inside the external directory (§4.3). External
  projects live in their own id space (`/api/external/:profile`, profile names matching
  `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`), so they can never be confused with UI projects, and every UI-project route
  answers `404` for them. The admin process never receives the git token.
- S-8. **`store pull` copies only safe data** (§4.1): regular files and directories, no symlink, submodule, device
  or FIFO, every output path inside the output directory, a size cap, and the token only to `https://github.com`.
- S-9. **Remote access is TLS-only, opt-in, and only for an admin that runs no scanner.** The admin refuses to start
  when `SECPATROL_ADMIN_ALLOWED_HOSTS` is set without `SECPATROL_ADMIN_SECURE_COOKIE=1`, or (until option A is built)
  without `SECPATROL_ADMIN_MODE=view`. In view mode the launcher is never created, so the risk of ADR-0009 E.3 (a
  scanner taken over inside the admin container) does not exist in a remotely reachable admin. Host, Origin and CSRF checks (admin-ui-min G-5) apply to the added
  hosts exactly as to `localhost`.
- S-10. CLI behaviour, the store layout and `/app/secscan.yaml` are unchanged (admin-ui-min G-8).

### 2.2 Non-guarantees

- When the admin service itself is down, nothing on screen can warn. `/healthz` is for an outside monitor; the
  README says so. secpatrol does not ship such a monitor.
- A run that is late because the host slept or was overloaded starts within 30 s of the timer running again, not
  at the exact minute.
- Part A shows the external store as of the last successful `store pull`. When `store-sync` fails, the data gets
  older and the staleness warning shows it; the reason is in the `store-sync` log only.
- Part R: the admin cannot check that a TLS proxy is really in front of it; `SECURE_COOKIE=1` only makes plain-HTTP
  sign-in fail (the browser drops `Secure` cookies), which is the intended signal.
- Text from external stores is rendered as text only (admin-ui-min G-7). Secrets in finding text are not masked;
  the admin shows what the scanners wrote, as for UI projects.

### 2.3 Assumptions

- admin-ui-min is built. One admin service per state directory (admin-ui-min §2.5), hence one scheduler.
- The host clock is correct (NTP).
- Part A: the external store was written by `secscan run` with `store.kind: git`, possibly by many jobs that each
  push their own branch.

### 2.4 Accepted limits

- Run retention. A daily schedule adds one run record and one report directory per project per day. After each
  finished run the admin keeps the newest `SECPATROL_ADMIN_KEEP_RUNS` (default 30) run records of that project and
  deletes older ones with their `/scan-out/admin/<id>/<runId>/` directories; the run shown as the latest and any run
  still `running` are never deleted. Tests: the 31st finished run removes the oldest record and its directory.

- Scheduled scans due at the same minute queue and run `SECPATROL_ADMIN_MAX_PARALLEL` (default 2) at a time; with
  many projects the queue can outlast the night. The README points organisations with many repositories to CI plus
  Part A.
- Up to 30 minutes between a CI run finishing and its result in the admin (`store-sync` interval).
- Schedules are stored in JSON files (admin-ui-min D-4).

### 2.5 Differences from ADR-0009 and goals (resolved by an amendment line in ADR-0009 with this spec)

| # | ADR-0009 / goals say | This spec | Resolution |
|---|---|---|---|
| D-7 | G1e: a schedule is "cron + timezone" | daily / weekly presets + zone | G1e stays "partly met"; free cron is listed in §1.2 |
| D-8 | A5 / §1 item 6: with the admin, the crontab `scheduler` is not started (profile `headless`) | `docker compose up -d admin` does not start `scheduler` (it names one service); a bare `docker compose up` still starts both, as today. They never scan the same profile: the crontab runs `/app/secscan.yaml`, the admin runs `p-*` profiles | Amendment line: A5 is met for the documented start command; moving `scheduler` to `headless` is deferred, so existing CLI users are not broken |
| D-9 | admin-ui-min §3.5 / §10.1: `ScanLauncher` does not change | `start(projectId, { actor, trigger })`; `RunRecord.trigger` (read as `"manual"` when missing) | Amendment line in admin-ui-min §3.5; option A must meet the same signature |
| D-11 | ADR-0009 E.5: option A must be in place before "a remote-access or TLS profile" ships | Part R ships before option A, but only for `SECPATROL_ADMIN_MODE=view` (no scanner in the admin) | Decided by the maintainers on 2026-12-04: ADR-0009 Amendment F (the condition's reason, E.3, does not apply to an admin that runs no scanner) |
| D-10 | admin-ui-min §2.2: remote access not supported; G-1: only `127.0.0.1` reaches the admin; §7: no other service joins `admin-net` | Part R, TLS-only, opt-in, through the `proxy` override | ADR-0009 §4.7 already plans a TLS proxy. Amendment lines in admin-ui-min: G-1 and the `admin-net` rule hold for the base compose file; with `compose.proxy.yaml`, only `proxy` may join `admin-net` and reach the admin |

## 3. Part B — design

### 3.1 State

```
/state/admin/
  projects/<id>.json        # + "schedule": { "kind": "manual" | "daily" | "weekly", "time": "HH:MM",
                            #                 "weekday": 0-6 | null, "tz": "<IANA>", "enabled": bool,
                            #                 "since": ISO }      (since = last create / change / resume)
  schedules/<id>.json       # { "pending": ISO | null, "lastStarted": ISO | null,
                            #   "lastSkipped": { "due": ISO, "reason": "already_running" | "too_old"
                            #                    | "start_failed" } | null }
  runs/<id>/<runId>.json    # + "trigger": "manual" | "schedule" | "catch_up"
```

- The schedule *settings* are part of the project and are written through the project store's single write queue
  (the same queue as every other change to `projects/<id>.json`).
- The schedule *state* is a separate file with one writer: the scheduler's own serial work loop. The HTTP handler
  that changes a schedule never writes it; it writes the settings (with a new `since`) and posts a "settings
  changed" message to the loop. So no two writers race on either file (a lost update cannot bring back an old due
  time).
- Projects made before this version read as `{ kind: "manual" }`; nothing starts on its own after an upgrade.

### 3.2 Scheduler

Every 30 s (one `setInterval`, unref'd), for each enabled, non-manual schedule (each schedule in its own `try`, so an
error in one never stops the others; the error is logged and counted in `/healthz`):

1. `due` = the latest due time `≤ now` in the schedule's zone (computed with `Intl.DateTimeFormat`; no new
   dependency). If `due ≤ max(since, lastStarted, lastSkipped.due)` or `pending` is set → nothing to do.
2. If `now − due ≥ 24 h` → write `lastSkipped: { due, reason: "too_old" }` and stop (the staleness warning shows it).
3. Write `pending = due`, then put `{ projectId, due, settingsSince: since }` in the in-process queue.

The queue starts items at most `SECPATROL_ADMIN_MAX_PARALLEL` at a time. Right before calling the launcher it reads
the settings and the state again and drops the item (clearing `pending` if it still equals the item's `due`) when
the schedule is disabled or manual, `since` differs from the item's `settingsSince`, or `pending` differs from the
item's `due`. If `now − due ≥ 24 h` at that moment (the host slept or the queue waited that long), it writes
`lastSkipped: { due, reason: "too_old" }` and `pending = null` instead of starting, so step 2's limit holds for
queued items too. Otherwise it calls `ScanLauncher.start(id, { actor: "scheduler", trigger })` and handles every answer.

Every state write of the loop (setting or clearing `pending`, `lastStarted`, `lastSkipped`) that fails is kept in
memory and retried on each tick until it succeeds; while any is waiting, `/healthz` answers `503`
`{ "ok": false, "reason": "state_write_failing" }`, so a schedule never stops silently behind a stale `pending`.



| Answer | State write |
|---|---|
| a run id | `lastStarted = due, pending = null`; if this write fails, the loop keeps `{ due, runId }` in memory, retries the write every tick and reports `stateWriteFailing` in `/healthz`. A crash before the write succeeds follows S-1 (G-12 marks the run `failed`, catch-up starts the due time once more) |
| `already_running` | `lastSkipped = { due, reason: "already_running" }, pending = null` |
| `stopping` (service shutting down) | none: `pending` stays and the start-up catch-up handles it |
| an exception (unknown project, record write failed) | `lastSkipped = { due, reason: "start_failed" }, pending = null`, error logged |

At start-up (after admin-ui-min G-12 clean-up), a `pending` is first cleared when its schedule is disabled or manual
or `due ≤ since` (a settings change written before the stop but not yet handled by the loop). Every remaining
`pending` less than 24 h old is queued again with trigger `catch_up` and the `since` current at start-up, and older
ones become `lastSkipped` with `too_old`. Step 1 then also covers due times missed while the
service was down (trigger `catch_up` when `due` is older than the previous tick).

Changing a schedule (create, kind, time, zone, pause, resume) sets `since = now` in the settings. On the "settings
changed" message the loop clears a `pending` whose item has not started; a queued item is dropped by the check
above. So only due times after the change start (S-5); a scan already running is not stopped.

Audit: `schedule.changed`, `schedule.paused`, `schedule.resumed`, `schedule.skipped` (target: project id and
reason), and `run.started` with the target `"<projectId> (<trigger>)"`.

### 3.3 Launcher change (D-9)

```ts
start(projectId: string, opts?: { actor?: string; trigger?: 'manual' | 'schedule' | 'catch_up' }): Promise<StartResult>;
interface RunRecord { /* existing fields */ trigger?: 'manual' | 'schedule' | 'catch_up' }  // missing = 'manual'
```

### 3.4 Screens and API

| Route / API | Change |
|---|---|
| Wizard step "Schedule" | new step before Review (manual / daily / weekly, time, zone) |
| Project page, tab "Schedules" | schedule, next run, last scheduled run or skip with its reason, pause / resume, edit |
| Overview, card "Not scanned recently" | §3.5, UI projects with Run now, external projects without |
| `GET`/`PUT /api/projects/:id/schedule` | read / change (session and CSRF as every write). `PUT` checks the values and answers `400` with a reason code: `kind` one of three, `time` `HH:MM` (00:00-23:59), `weekday` 0-6 only for weekly, `tz` accepted by `Intl.DateTimeFormat` (`invalid_schedule`) |
| `GET /healthz` | §3.6 |

### 3.5 "Not scanned recently"

*Last scanned* is the time of the newest finished scan, whether or not every scanner ran: the `endedAt` of the newest
run record in state `done` (UI projects; a partial run is `done`), or the `runAt` of the newest `runs/index.json`
entry in which at least one scanner finished (`scanners.ran` is not empty, whatever the run's status), for external
projects. `report.generatedAt` is used only when `runs/index.json` is missing or unreadable; when the index exists but
has no such entry, the profile is "never scanned". A run in which no scanner finished does not count (UI: state `failed`).
Partial runs are shown by coverage, not by staleness: for UI projects by admin-ui-min §10.1, for external projects by
a "some checks did not run" mark on the "Scanned elsewhere" row, taken from the same per-scanner outcomes.

| Project | Allowed age |
|---|---|
| UI, daily | 2 days (the mock's `STALE_DAYS`) |
| UI, weekly | 8 days |
| UI, manual only or paused | never listed |
| external | 2 days |

A UI project with no finished scan is listed as "never scanned" once `now − schedule.since` exceeds its allowed age.

### 3.6 `/healthz`

Today `/healthz` answers `200` with the plain-text body `ok`, and the compose healthcheck checks only the status.
It becomes `application/json`. In view mode (§5), which has no scheduler, it always answers `200`
`{ "ok": true, "mode": "view" }` and checks nothing else. In full mode: `200` `{ "ok": true, "schedulerTickAgeSeconds": n }`, or `503`
`{ "ok": false, "reason": "scheduler_stalled" }` when the scheduler's last tick is older than 120 s. The compose
healthcheck therefore turns
`unhealthy` when the scheduler stops; the shipped compose file has no restart policy for the admin, so this only
shows the state (an operator or an outside monitor acts on it).

## 4. Part A — design

### 4.1 `secscan store pull`

```
secscan store pull --repo <owner/name> --out <dir>
                   [--branch <name>]... [--branches <glob>]... [--path-prefix <dir> (default `secpatrol`)] [--token-env <NAME>]
```

- `--repo` is an `owner/name` slug, always expanded to `https://github.com/<owner>/<name>.git`. No other URL form is
  accepted, so the token goes only to `github.com` over https (`--repo` with `file://` is allowed in tests, and only
  without a token). The token comes from the env var `--token-env` (default `SECPATROL_REPORTS_TOKEN`) and is passed
  to git through `GIT_CONFIG_*` env vars, never in argv, URL or `.git/config`.
- `--branch` and `--branches` may be repeated and combined. A branch named by `--branch` contributes every profile
  under `<path-prefix>`. A branch named `state-<x>` matched by `--branches` contributes only profile `<x>`. When both
  hold a profile, the `state-<x>` branch wins and the profile directory is replaced, never overlaid; the collision
  is logged.
- Before copying a branch, its whole tree is listed (`git ls-tree -r`; not only the copied paths, while sizes count only what is copied). A branch that has any
  symlink (mode `120000`) or submodule (`160000`) there is refused whole and logged. Only regular files and
  directories are written; every output path is checked to stay inside the output directory; files over 50 MiB and
  a branch over 1 GiB are refused. Profile names (and `<x>`) must match `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`; others
  are skipped and logged.
- Output layout: `<out>/gen-<timestamp>/` is written in full, then a symlink `<out>/current` is replaced
  atomically (create `current.tmp`, rename it over `current`). Older `gen-*` directories except the previous one
  and any unfinished ones are removed at the start of the next pull. Readers use `<out>/current`.
- Each `gen-*` holds `manifest.json`: for every profile, the branch and commit it came from and whether it was
  carried over. It is written last, before the switch of `current`.
- `ls-remote` and `fetch` are retried twice (15 s, 45 s). A branch that still fails, or is refused, keeps the
  profiles that the previous generation's manifest lists for that branch (copied into the new `gen-*`, marked
  carried over, logged), so they stay visible and turn stale instead of disappearing. Precedence is the same as for
  fresh copies: a `state-<x>` copy (fresh or carried over) wins over a `--branch` copy of `<x>`. Exit `0` when every
  branch was copied, `1` when some kept their previous copy, `2` when none could be read (then `current` is not
  switched).

### 4.2 Compose override `docker/compose.external-store.yaml`

Used with `docker compose -f docker/compose.yaml -f docker/compose.external-store.yaml up -d admin store-sync`.

- `store-sync`: same image and hardening as the other services (non-root uid 10001, read-only root, `cap_drop:
  ALL`, `no-new-privileges`, a tmpfs `/tmp` for the clone). Entrypoint: a loop that runs `secscan store pull` every
  `SECPATROL_STORE_SYNC_MINUTES` (default 30). Env: `SECPATROL_REPORTS_REPO`, `SECPATROL_REPORTS_BRANCH`,
  `SECPATROL_REPORTS_BRANCHES`, `SECPATROL_REPORTS_PATH_PREFIX` (default `secpatrol`), `SECPATROL_REPORTS_TOKEN`.
  The output keeps the prefix level (`gen-*/<prefix>/<profile>/`). Volume `external-store:/external-store` (the Dockerfile
  creates `/external-store` owned by 10001). Network: the default network (full outbound access, as the `secscan`
  service has today).
- `admin`: adds `external-store:/external-store:ro`, `SECPATROL_ADMIN_EXTERNAL_STORE=/external-store/current` and
  `SECPATROL_ADMIN_EXTERNAL_PREFIX: ${SECPATROL_REPORTS_PATH_PREFIX:-secpatrol}`, so the two sides always use one value.
- The compose check (tests) asserts that `SECPATROL_REPORTS_TOKEN` appears only in `store-sync` and that the admin's
  mount is `:ro`, and that the admin's `SECPATROL_ADMIN_EXTERNAL_PREFIX` is taken from `SECPATROL_REPORTS_PATH_PREFIX`.

### 4.3 Reading in the admin

- Each load first resolves `realpath(<external>)` once (the `gen-*` directory `current` points to) and reads every
  file of that load under that resolved directory, so one load never mixes two generations.
- The prefix comes from `SECPATROL_ADMIN_EXTERNAL_PREFIX` (default `secpatrol`, the same default as `store pull`).
- External profiles: the subdirectories of `<resolved>/<path-prefix>` whose names match the profile pattern. Each
  file is opened only after `realpath` shows it inside `<resolved>` and `lstat` shows a regular file (a link swapped
  in after `store pull` is still refused). Then `loadStore` / `buildDashboardData` as for UI projects.
- API: `GET /api/external` (list) and `GET /api/external/:profile` (results). They are read-only routes behind the
  session.
- The directory is re-read when the target of `current` changes, checked at most once a minute.

## 5. Part R — design

- `SECPATROL_ADMIN_MODE=view`: the admin creates no `ScanLauncher` and no scheduler; the wizard, Run now and the
  schedule routes answer `409` (`view_only`) and are hidden; only external projects (Part A) and the results of UI
  projects already in the state dir are shown. Default mode is `full` (today's behaviour).
- Start-up refuses `SECPATROL_ADMIN_ALLOWED_HOSTS` unless the mode is `view`, until option A replaces option B; the
  check is one function with a test, so option A can lift it in one place.

- `SECPATROL_ADMIN_ALLOWED_HOSTS` = comma-separated host names (no ports, no wildcards) added to `localhost` and
  `127.0.0.1` in the Host / Origin check.
- Start-up refuses (exit with a fixed message) when it is set and `SECPATROL_ADMIN_SECURE_COOKIE` is not `1`.
- `docker/compose.proxy.yaml`: a `proxy` service (Caddy) that terminates TLS (certificate from the operator, or
  Caddy's internal CA for a private network) and forwards to `admin:8787`. It is the only service besides the admin
  on `admin-net`; the admin's own port stays on `127.0.0.1`. The compose check is extended to this override: only
  `proxy` joins `admin-net`, and the admin publishes on `127.0.0.1` only.
- `SECPATROL_ADMIN_TRUSTED_PROXY` is one fixed IP address (no network ranges). The override gives `admin-net` a fixed
  subnet and the `proxy` service a fixed `ipv4_address`, and sets the variable to that address. Only a request whose
  socket address equals it may carry `X-Forwarded-For`, and the login rate limit then keys on the last address in
  that header. From any other address (including the gateway address that requests through the published
  `127.0.0.1` port arrive from) the header is ignored and the socket address is the key. Without it, every request
  through the proxy would share one rate-limit key and five bad logins would lock out every remote user.
- The README section "Open the admin from other machines" names the three variables (`ALLOWED_HOSTS` and
  `SECURE_COOKIE` set by the operator, `TRUSTED_PROXY` set by the override) and the override.

## 6. Mock

The mock already has the wizard's schedule step (`wizSchedule`, `docs/mocks/admin-ui/app.js:1288`), the
Schedules tab (`app.js:1786`), its table (`schedulesTable`, `app.js:2468`) and the Overview's card
(`app.js:823`-`829`). They are updated to show:

1. manual / daily / weekly with time and zone instead of a free cron field; one schedule per project;
2. the last skip with its reason on the Schedules tab;
3. the "Scanned elsewhere" section in the project list and on the Overview card (no Run now);
4. the staleness rule of §3.5 (weekly = 8 days, "never scanned").

## 7. Tests

- Unit: due times across zones and summer-time changes (S-4); a schedule created, changed or resumed after
  today's time does not start today (S-5); a restart between `pending` and `lastStarted` starts the due time once
  (S-1); `already_running` writes `lastSkipped` and no run record (S-2); the 24-hour rule on a normal tick (S-5);
  `trigger` in run records and old records read as `manual` (D-9); staleness for each row of §3.5, with a partial
  run counting as scanned for both UI and external projects; a queued item is dropped when the schedule is paused or
  changed before it starts; every launcher answer of §3.2 (run id, `already_running`, `stopping`, exception) leaves
  the state as the table says, and an exception never blocks later due times.
- `store pull`: a branch with a symlinked `report.json` or a submodule is refused; a path that escapes the output
  is refused; a profile name with `/` is skipped; `state-<x>` wins over the main branch and replaces the folder;
  `--repo` with a URL other than an `owner/name` slug is refused when a token is set; `current` switches atomically
  (a reader during a pull sees the old or the new tree, never a mix); a branch that fails to fetch keeps its
  profiles listed for it in the previous manifest, a carried-over `state-<x>` still wins over a fresh `--branch`
  copy, and the exit code is `1`; an external run in which no scanner finished does not reset staleness; a pending
  due time older than a settings change is cleared at start-up; a queued item whose due time passes 24 h before a
  slot frees (fake clock) is recorded as `too_old` and not started.
- Admin: an external profile named like a UI project id does not change that project's page; a symlink placed in
  the external directory after a pull is not followed; UI-project routes answer `404` for external profiles.
- `/healthz`: the existing unit test (`tests/unit/admin-server.test.ts`) moves to the JSON body; a stalled scheduler
  gives `503`; in view mode the scheduler fields are absent and the answer is `200`.
- Schedule input: each invalid `kind`, `time`, `weekday` and `tz` gives `400`; a stored schedule whose zone later
  fails in `Intl` does not stop the other schedules' ticks.
- Part R: start-up refuses `ALLOWED_HOSTS` without `SECURE_COOKIE=1`, and without `MODE=view`; view mode answers
  `409` on the wizard, Run now and schedule routes; an added host passes the Host check, others
  still get `421` (admin-ui-min §4); `X-Forwarded-For` is used for the rate-limit key only from `SECPATROL_ADMIN_TRUSTED_PROXY`, and a
  request from the network's gateway address with that header is keyed on its socket address; the
  compose check of `compose.proxy.yaml` allows only `proxy` on `admin-net`.
- Compose check: the token only in `store-sync`; the admin's external mount is `:ro`.
- End to end (Playwright, compose): a project with a daily schedule one minute ahead shows a new run without any
  click; with the clock moved past 2 days (test hook) the Overview lists it; `store-sync` against a fixture git
  store makes the external profile appear with its counts.

## 8. Micro tasks

| # | Task |
|---|---|
| 1 | schedule model and due-time computation, with unit tests |
| 2 | scheduler state file, queue, catch-up, launcher `trigger` |
| 3 | wizard step and Schedules tab (en, ja) |
| 4 | Overview card, project warning, `/healthz` |
| 5 | `secscan store pull` with its checks and tests |
| 6 | compose override, external read path, external API and screens |
| 7 | Part R: allowed hosts, start-up check, proxy override, README section |
| 8 | mock updates (§6), README "Getting started", ADR-0009 amendment lines (D-7 to D-10) |
| 9 | end-to-end tests |

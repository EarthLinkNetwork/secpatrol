#!/usr/bin/env node
// secscan CLI (SDD §4). Subcommands: run / report / diff / validate / dashboard (ADR-0008).
// Exit codes: 0 = clean (no new findings), 1 = new findings, 2 = error (including any
// scanner that executed but failed — its baseline is preserved, never "resolved").
import { mkdirSync, readFileSync, writeFileSync, existsSync } from 'node:fs';
import { delimiter, dirname, join, relative, resolve } from 'node:path';
import { execFileSync } from 'node:child_process';
import { createInterface } from 'node:readline/promises';
import { Command } from 'commander';

import { parseConfig, getProfile, type Config, type Profile } from './config/schema.js';
import { parseIgnores, buildIgnoreIndex, type IgnoreIndex } from './core/ignore.js';
import { parseRemediations, type RemediationRule } from './core/remediation.js';
import { finalizeRun } from './core/annotate.js';
import type { ScanState } from './core/state.js';
import { createStore } from './core/store.js';
import { AllowlistViolationError, assertAllowedTarget } from './core/allowlist.js';
import { runScan, DAST_SCANNERS, type ScannerId, type RunScanResult } from './core/pipeline.js';
import { realExecutor, resolveRepoTarget } from './core/exec.js';
import { OSV_INSTALL_HINT } from './core/osv-run.js';
import { resolveProvider } from './ai/providers.js';
import { createChatClient } from './ai/client.js';
import { reverifyFinding } from './ai/reverify.js';
import { renderMarkdown } from './report/markdown.js';
import { renderHtml } from './report/html.js';
import { renderSarif } from './report/sarif.js';
import type { ReportInput } from './report/model.js';
import { createGithubIssue } from './notify/github.js';
import { dispatchNotifications } from './notify/run-dispatch.js';
import { enqueueOutbox } from './notify/outbox.js';
import type { NotifyEvent } from './notify/model.js';
import { loadStore } from './dashboard/load.js';
import { buildDashboardData, DEFAULT_MAX_FINDINGS } from './dashboard/data.js';
import { createMasker, IDENTITY_MASKER } from './dashboard/mask.js';
import { renderDashboardHtml } from './dashboard/render.js';
import { DEFAULT_LISTEN_PORT as DEFAULT_ADMIN_PORT, startAdmin } from './admin/server.js';
import { PASSWORD_MIN, readSecretLines, resetPassword } from './admin/auth.js';
import { storePull } from './cli/store-pull.js';
import { ALL_SCANNERS, INIT_DEFAULTED, detectProject, recommendScanners, renderConfig, renderWorkflow, supplyChainAdvice, type InitAnswers, type ScannerChoice } from './init/wizard.js';

const EXIT_OK = 0;
const EXIT_NEW = 1;
const EXIT_ERR = 2;

const DEFAULT_IGNORE_FILE = '.secscan-ignore.yaml';
const DEFAULT_REMEDIATION_FILE = '.secscan-remediation.yaml';

function loadConfig(path: string): Config {
  if (!existsSync(path)) fail(`config not found: ${path}`);
  const res = parseConfig(readFileSync(path, 'utf8'));
  if (!res.ok || !res.config) {
    process.stderr.write(`Invalid config ${path}:\n${res.errors.map((e) => `  - ${e}`).join('\n')}\n`);
    process.exit(EXIT_ERR);
  }
  return res.config;
}

function resolveProfile(config: Config, name: string): Profile {
  const p = getProfile(config, name);
  if (!p) fail(`profile not found: ${name}`);
  return p;
}

function fail(msg: string): never {
  process.stderr.write(`error: ${msg}\n`);
  process.exit(EXIT_ERR);
}

/**
 * One ignore index per run (ADR-0004 Amendment 5): the diff predicate, the glob keys stored in
 * the baseline and the entry matcher used for counting all come from the same rules and `now`.
 */
function loadIgnores(path: string, now: Date): IgnoreIndex {
  if (!existsSync(path)) return buildIgnoreIndex([], now);
  const res = parseIgnores(readFileSync(path, 'utf8'), now);
  if (!res.ok) fail(`invalid ignore file ${path}:\n${res.errors.map((e) => `  - ${e}`).join('\n')}`);
  return buildIgnoreIndex(res.rules, now);
}

/**
 * ADR-0007: an invalid remediation file never stops the scan. It is treated as absent (every hole
 * counts as untriaged) and reported after the baseline is saved. Errors carry no values.
 */
function loadRemediations(path: string, now: Date): { rules: RemediationRule[]; loaded: boolean; errors: string[] } {
  if (!existsSync(path)) return { rules: [], loaded: false, errors: [] };
  let raw: string;
  try {
    raw = readFileSync(path, 'utf8');
  } catch {
    // An unreadable file (directory, permissions) is treated like an invalid one: never stop the scan.
    return { rules: [], loaded: false, errors: ['file could not be read'] };
  }
  const res = parseRemediations(raw, now);
  return res.ok ? { rules: res.rules, loaded: true, errors: [] } : { rules: [], loaded: false, errors: res.errors };
}

function writeReports(input: ReportInput, outDir: string, formats: readonly string[]): string[] {
  mkdirSync(outDir, { recursive: true });
  const written: string[] = [];
  const emit = (name: string, body: string): void => {
    const file = join(outDir, name);
    writeFileSync(file, body, 'utf8');
    written.push(file);
  };
  // report.json is the canonical artifact `report` and `diff` re-read.
  emit('report.json', JSON.stringify(input, null, 2) + '\n');
  if (formats.includes('markdown')) emit('report.md', renderMarkdown(input));
  if (formats.includes('html')) emit('report.html', renderHtml(input));
  if (formats.includes('sarif')) emit('report.sarif', renderSarif(input));
  return written;
}

function toNotifyEvent(input: ReportInput): NotifyEvent {
  return {
    profile: input.profile,
    generatedAt: input.generatedAt,
    counts: input.counts,
    newFindings: input.findings.filter((f) => f.diffState === 'new'),
  };
}

/**
 * Optional AI re-verification pass (ADR-0005). Runs only when ai.enabled + ai.reverify.
 * Annotates NEW findings with a verdict note, enforcing budget (per-run / per-month via the
 * state spend ledger) and limits (max_steps / max_minutes). Failures here never break the
 * scan: they are reported as notes/stderr and the run continues.
 */
async function runReverify(profile: Profile, res: RunScanResult, now: Date): Promise<void> {
  const resolved = resolveProvider(profile.ai, process.env);
  if (!resolved.ok || !resolved.provider) {
    fail(`ai provider: ${resolved.errors.join('; ')}`);
  }
  const provider = resolved.provider;
  const { per_run_usd, per_month_usd } = profile.ai.budget;
  const { max_steps, max_minutes } = profile.ai.limits;
  const startedAt = Date.now();
  // The per-finding loop only checks max_minutes between iterations, so a single hung
  // provider request could run unbounded. Give the client an absolute deadline so an in-flight
  // fetch is aborted the moment the time budget elapses.
  const client = createChatClient(provider, undefined, {
    deadlineEpochMs: startedAt + max_minutes * 60_000,
  });
  const monthSpent = res.nextState.spend.totalUsd;

  let runSpent = 0;
  let steps = 0;
  const newFindings = res.reportInput.findings.filter((f) => f.diffState === 'new');
  for (const f of newFindings) {
    if (steps >= max_steps) {
      process.stderr.write(`ai: step limit reached (${max_steps}); remaining findings not re-verified\n`);
      break;
    }
    if ((Date.now() - startedAt) / 60_000 >= max_minutes) {
      process.stderr.write(`ai: time limit reached (${max_minutes}m); remaining findings not re-verified\n`);
      break;
    }
    if (!provider.local && (runSpent >= per_run_usd || monthSpent + runSpent >= per_month_usd)) {
      process.stderr.write('ai: budget cap reached; remaining findings not re-verified\n');
      break;
    }
    try {
      const r = await reverifyFinding(f, client);
      runSpent += r.costUsd;
      steps += 1;
      const note = `ai-reverify (${provider.provider}/${provider.model}): ${r.verdict}${r.rationale ? ` — ${r.rationale}` : ''}`;
      f.notes = [...(f.notes ?? []), note];
    } catch (e) {
      process.stderr.write(`ai: reverify failed for ${f.fingerprint}: ${(e as Error).message}\n`);
      break;
    }
  }
  if (steps > 0) {
    res.nextState.spend = {
      totalUsd: res.nextState.spend.totalUsd + runSpent,
      entries: [
        ...res.nextState.spend.entries,
        { at: now.toISOString(), usd: runSpent, note: `reverify x${steps} via ${provider.provider}` },
      ],
    };
  }
}

function printSummary(res: RunScanResult): void {
  const c = res.diff.counts;
  process.stdout.write(
    `scanners: ran ${res.scannersRun.length}, skipped ${res.scannersSkipped.length}, failed ${res.scannersFailed.length}\n` +
      `findings: ${c.new} new, ${c.continuing} continuing, ${c.ignored} ignored, ${c.resolved} resolved\n`,
  );
}

/**
 * `validate` beyond schema checks: for every profile with a DAST scanner enabled,
 * every target URL must pass the ADR-0003 allowlist (including non-local expiry), and the
 * ignore file (when present) must parse. Errors collect; any error => exit 2.
 */
function validateSemantics(config: Config, ignoreFile: string, now: Date, remediationFile = DEFAULT_REMEDIATION_FILE): string[] {
  const errors: string[] = [];
  for (const [name, profile] of Object.entries(config.profiles)) {
    const dastEnabled = [...DAST_SCANNERS].some((id) => profile.scanners[id as ScannerId].enabled);
    if (dastEnabled) {
      if (profile.target.urls.length === 0) {
        errors.push(`profile ${name}: DAST scanner enabled but target.urls is empty`);
      }
      for (const url of profile.target.urls) {
        try {
          assertAllowedTarget(url, profile.allowlist, now);
        } catch (e) {
          errors.push(`profile ${name}: allowlist (ADR-0003): ${(e as Error).message}`);
        }
      }
    }
    if (profile.allowlist.expires !== null && Number.isNaN(Date.parse(profile.allowlist.expires))) {
      errors.push(`profile ${name}: allowlist.expires is not a valid date: ${profile.allowlist.expires}`);
    }
  }
  if (existsSync(ignoreFile)) {
    const res = parseIgnores(readFileSync(ignoreFile, 'utf8'), now);
    if (!res.ok) {
      errors.push(...res.errors.map((e) => `ignore file ${ignoreFile}: ${e}`));
    }
  }
  // ADR-0007: validate rejects an invalid remediation file (run only warns, so a scan is never lost).
  if (existsSync(remediationFile)) {
    const res = parseRemediations(readFileSync(remediationFile, 'utf8'), now);
    if (!res.ok) errors.push(...res.errors.map((e) => `remediation file ${remediationFile}: ${e}`));
  }
  return errors;
}

const program = new Command();
program.name('secscan').description('Periodic security scanning CLI').version('0.2.0');

program
  .command('validate')
  .description('Validate a secscan config: schema, DAST allowlist (ADR-0003), and ignore file')
  .option('-c, --config <path>', 'config file', 'secscan.yaml')
  .option('--ignore-file <path>', 'ignore file to check', DEFAULT_IGNORE_FILE)
  .option('--remediation-file <path>', 'remediation file to check (ADR-0007)', DEFAULT_REMEDIATION_FILE)
  .action((opts: { config: string; ignoreFile: string; remediationFile: string }) => {
    const config = loadConfig(opts.config);
    const errors = validateSemantics(config, opts.ignoreFile, new Date(), opts.remediationFile);
    if (errors.length > 0) {
      process.stderr.write(`Invalid config ${opts.config}:\n${errors.map((e) => `  - ${e}`).join('\n')}\n`);
      process.exit(EXIT_ERR);
    }
    process.stdout.write(`ok: ${opts.config} is valid\n`);
    process.exit(EXIT_OK);
  });

program
  .command('run')
  .description('Run enabled scanners, diff against prior state, write reports and notify')
  .option('-c, --config <path>', 'config file', 'secscan.yaml')
  .option('-p, --profile <name>', 'profile to run', 'default')
  .option('--ignore-file <path>', 'ignore file', DEFAULT_IGNORE_FILE)
  .option('--remediation-file <path>', 'remediation (finding → fix task) file (ADR-0007)', DEFAULT_REMEDIATION_FILE)
  .option('--exit-zero-on-findings', 'exit 0 even when new findings are present', false)
  .action(async (opts: { config: string; profile: string; ignoreFile: string; remediationFile: string; exitZeroOnFindings: boolean }) => {
    const now = new Date();
    const config = loadConfig(opts.config);
    const profile = resolveProfile(config, opts.profile);
    // state_dir resolution: profile > SECSCAN_STATE_DIR env (container deployments) > default.
    const stateDir = profile.state_dir ?? process.env.SECSCAN_STATE_DIR ?? './.secscan-state';
    // out_dir resolution mirrors state_dir — SECSCAN_OUT_DIR lets a read-only container
    // (where /app is immutable) redirect reports to its writable rw volume (/scan-out) without
    // editing the mounted config. Without this override the config's relative ./secscan-out resolved
    // under the read-only /app, so report writes failed and the upload volume stayed empty.
    const outDir = process.env.SECSCAN_OUT_DIR ?? profile.report.out_dir;
    const ignoreRules = loadIgnores(opts.ignoreFile, now);
    const ignores = ignoreRules.predicate;
    const remediation = loadRemediations(opts.remediationFile, now);
    // The store decides where the prior baseline is read from and where state + reports are
    // persisted (local folder vs. a private git repo). It may hold a temp git clone, so it is
    // cleaned up in the outer finally.
    const store = createStore(profile.store, { stateDir, env: process.env });

    let res: RunScanResult;
    let written: string[];
    let notified: boolean;
    try {
      let prev: ScanState;
      const progress = (line: string): void => {
        process.stderr.write(`secscan: ${line}\n`);
      };
      progress('reading the baseline');
      try {
        prev = store.readBaseline(opts.profile);
      } catch (e) {
        fail((e as Error).message);
      }

      let repo;
      progress('preparing the scan target');
      try {
        repo = resolveRepoTarget(profile.target.repo, process.env);
      } catch (e) {
        fail((e as Error).message);
      }

      try {
        res = await runScan({
          profile,
          profileName: opts.profile,
          prev,
          ignores,
          globKeysOf: ignoreRules.globKeysOf,
          now,
          executor: realExecutor(repo.path),
          progress,
        });
      } catch (e) {
        if (e instanceof AllowlistViolationError) fail(`allowlist (ADR-0003): ${e.message}`);
        throw e;
      } finally {
        repo.cleanup();
      }

      if (profile.ai.enabled && profile.ai.reverify) {
        await runReverify(profile, res, now);
      }

      // ADR-0008 §5: classify the baseline to save ONCE, before any report is written. The
      // headline counts (ADR-0007), the per-finding notes and the carried-forward summary in
      // report.json all come from this one classification.
      const { runRecord } = finalizeRun({ profile: opts.profile, now, prev, res, ignores: ignoreRules, remediation });

      // Local report artifacts are always rendered; the store then persists state (and, for the
      // git store, commits state + these report files to the private repo).
      written = writeReports(res.reportInput, outDir, profile.report.formats);

      // The due event is queued BEFORE the baseline is saved, so
      // baseline + queue are persisted together (one commit/push for the git store). If that save
      // fails the run fails and the next run re-diffs against the old baseline (no loss).
      // Accepted limit: delivery is at-least-once — a failure after a send but before the queue
      // update is persisted can re-send the same event once.
      const outbox = store.outbox(opts.profile);
      const event = toNotifyEvent(res.reportInput);
      if (profile.notify.github_issue.enabled && event.newFindings.length > 0) enqueueOutbox(outbox, event);

      const commitRes = await store.commit(opts.profile, res.nextState, written, runRecord);
      process.stdout.write(`store(${profile.store.kind}): ${commitRes.detail}\n`);
      // A history failure never blocks the baseline, but it must not go unnoticed.
      if (commitRes.historyError) {
        process.stderr.write(`::warning::secscan run history was not updated (${profile.store.kind} store); see the store line above\n`);
      }

      notified = await dispatchNotifications(profile.notify, event, outbox, {
        env: process.env,
        send: (repo, token, e) => createGithubIssue({ repo, token, event: e }, globalThis.fetch as never),
        out: (line) => process.stdout.write(`${line}\n`),
        err: (line) => process.stderr.write(`${line}\n`),
      });
      await store.persistOutbox();
    } finally {
      store.cleanup();
    }

    printSummary(res);
    for (const f of written) process.stdout.write(`report: ${f}\n`);

    // ADR-0007: report an invalid remediation file BEFORE the scanner/delivery exits below, so its
    // lines and theirs all reach the log (none hides another). Index and field only; never values.
    if (remediation.errors.length > 0) {
      process.stderr.write(`::warning::invalid remediation file ${opts.remediationFile}; every hole was counted as untriaged\n`);
      for (const e of remediation.errors) process.stderr.write(`remediation file: ${e}\n`);
    }

    // A scanner that ran and errored is a hard failure. Reports/state are already
    // written (baseline preserved via carry-forward); surface the errors and exit 2.
    if (res.scannersFailed.length > 0) {
      for (const f of res.scannersFailed) {
        process.stderr.write(`scanner failed: ${f.scanner}: ${f.reason}\n`);
      }
      process.exit(EXIT_ERR);
    }

    // An undelivered notification is a hard failure too — the event is
    // safely queued in the outbox, but the run must go red so the operator sees it.
    if (!notified) {
      process.stderr.write('notification delivery failed; queued events will be retried next run\n');
      process.exit(EXIT_ERR);
    }

    // ADR-0007: an invalid remediation file still fails the run (exit 2), after every other check.
    if (remediation.errors.length > 0) process.exit(EXIT_ERR);

    process.exit(res.diff.hasNew && !opts.exitZeroOnFindings ? EXIT_NEW : EXIT_OK);
  });

program
  .command('report')
  .description('Re-render a stored report.json in the requested format')
  .requiredOption('-i, --input <path>', 'report.json produced by `run`')
  .option('-f, --format <fmt>', 'markdown | html | sarif', 'markdown')
  .action((opts: { input: string; format: string }) => {
    if (!existsSync(opts.input)) fail(`report input not found: ${opts.input}`);
    const input = JSON.parse(readFileSync(opts.input, 'utf8')) as ReportInput;
    const render =
      opts.format === 'html' ? renderHtml : opts.format === 'sarif' ? renderSarif : renderMarkdown;
    process.stdout.write(render(input));
    process.exit(EXIT_OK);
  });

program
  .command('diff')
  .description('Show the new/continuing/resolved summary from a stored report.json')
  .requiredOption('-i, --input <path>', 'report.json produced by `run`')
  .action((opts: { input: string }) => {
    if (!existsSync(opts.input)) fail(`report input not found: ${opts.input}`);
    const input = JSON.parse(readFileSync(opts.input, 'utf8')) as ReportInput;
    const c = input.counts;
    process.stdout.write(
      `profile ${input.profile} @ ${input.generatedAt}\n` +
        `${c.new} new, ${c.continuing} continuing, ${c.ignored} ignored, ${c.resolved} resolved\n`,
    );
    for (const f of input.findings.filter((x) => x.diffState === 'new')) {
      process.stdout.write(`  NEW  ${f.severity.padEnd(8)} ${f.scanner} ${f.ruleId} ${f.fingerprint}\n`);
    }
    process.exit(c.new > 0 ? EXIT_NEW : EXIT_OK);
  });

/** The binary each scanner needs on PATH; null = runs in-process (install_guard), never listed as missing. */
const SCANNER_BIN: Record<ScannerChoice, string | null> = {
  npm_audit: 'npm', semgrep: 'semgrep', gitleaks: 'gitleaks', trivy_fs: 'trivy', zizmor: 'zizmor', checkov: 'checkov', trivy_config: 'trivy',
  osv_scanner: 'osv-scanner', install_guard: null,
};
const onPath = (bin: string) => (process.env.PATH ?? '').split(delimiter).some((d) => d !== '' && existsSync(join(d, bin)));

/** The latest commit of the public secpatrol main, to pin the workflow's actions (ADR-0002). */
function latestActionRef(): string {
  try {
    const out = execFileSync('git', ['ls-remote', 'https://github.com/EarthLinkNetwork/secpatrol.git', 'refs/heads/main'], {
      encoding: 'utf8',
      timeout: 20_000,
      stdio: ['ignore', 'pipe', 'pipe'],
      env: { ...process.env, GIT_TERMINAL_PROMPT: '0' }, // never stop to ask for a password
    });
    const sha = out.split(/\s/)[0] ?? '';
    if (/^[0-9a-f]{40}$/.test(sha)) return sha;
  } catch {
    // fall through
  }
  return fail('could not read the latest secpatrol commit to pin the workflow; pass --action-ref <40-hex commit>');
}

program
  .command('init')
  .description('Set up secpatrol in a few questions: writes a valid secscan.yaml (and, if you want, a daily GitHub Actions workflow)')
  .option('-c, --config <path>', 'config file to write', 'secscan.yaml')
  .option('--target <path>', 'repository to scan', '.')
  .option('-y, --yes', 'accept the recommended answers without asking', false)
  .option('--actions', 'also write .github/workflows/secpatrol.yml (daily scan on GitHub Actions)', false)
  .option('--issues', 'with --actions: open a GitHub issue for each new finding', false)
  .option('--action-ref <sha>', 'commit of EarthLinkNetwork/secpatrol to pin in the workflow (default: the latest main)')
  .option('--force', 'overwrite files that already exist', false)
  .action(async (opts: { config: string; target: string; yes: boolean; actions: boolean; issues: boolean; actionRef?: string; force: boolean }) => {
    const answers: InitAnswers = { targetPath: opts.target, scanners: [], issues: opts.issues, actions: opts.actions };
    const interactive = !opts.yes && process.stdin.isTTY === true;
    const rl = interactive ? createInterface({ input: process.stdin, output: process.stdout }) : null;
    const ask = async (q: string, def: string) => (rl ? (await rl.question(`${q} [${def}] `)).trim() || def : def);
    const yes = async (q: string, def: boolean) => /^y/i.test(await ask(`${q} (y/n)`, def ? 'y' : 'n'));
    let advice: string[] = [];
    try {
      if (rl) process.stdout.write('secpatrol setup — press Enter to take the answer in [brackets].\n\n');
      answers.targetPath = await ask('Which repository should be scanned?', opts.target);
      // Resolved from the current directory, as `secscan run` resolves repo.path.
      const targetDir = resolve(answers.targetPath);
      if (!existsSync(targetDir)) fail(`not found: ${targetDir}`);
      if (rl) {
        answers.actions = await yes('Also run it every day on GitHub Actions?', opts.actions);
        // Off unless asked: on a public repository the issues (and the state branch) are public.
        if (answers.actions) answers.issues = await yes('Open a GitHub issue for each new finding? (visible to everyone who can read the repo)', opts.issues);
      }
      const facts = detectProject(targetDir);
      advice = supplyChainAdvice(facts);
      // (the `actions` profile always adds zizmor: it scans this repository, which gets the workflow)
      // osv_scanner and install_guard are not asked: their keys are left out of the config, so they are on by
      // default (spec 2026-12-09 §D1) — also after the repository gets its first workflow or lockfile.
      const recommended = recommendScanners(facts).filter((id) => !INIT_DEFAULTED.includes(id));
      if (rl) {
        process.stdout.write(`\nFor this repository the free scanners are: ${recommended.join(', ')}\n`);
        process.stdout.write(`(${INIT_DEFAULTED.join(' and ')} are always on by default; the config leaves their keys out)\n`);
      }
      if (await yes('Use these scanners?', true)) answers.scanners = recommended;
      else for (const id of ALL_SCANNERS.filter((x) => !INIT_DEFAULTED.includes(x))) if (await yes(`  enable ${id}?`, recommended.includes(id))) answers.scanners.push(id);
    } finally {
      rl?.close();
    }

    const files: [string, string][] = [];
    const config = renderConfig(answers);
    const parsed = parseConfig(config);
    if (!parsed.ok) fail(`internal error: the generated config is invalid:\n${parsed.errors.join('\n')}`);
    files.push([opts.config, config]);
    if (answers.actions) {
      const ref = opts.actionRef ?? latestActionRef();
      if (!/^[0-9a-f]{40}$/.test(ref)) fail('--action-ref must be a 40-hex commit');
      files.push([join('.github', 'workflows', 'secpatrol.yml'), renderWorkflow(ref, relative(process.cwd(), resolve(opts.config)) || opts.config)]);
    }
    for (const [path] of files) {
      if (existsSync(path) && !opts.force) fail(`${path} already exists (pass --force to overwrite)`);
    }
    for (const [path, body] of files) {
      mkdirSync(dirname(resolve(path)), { recursive: true });
      writeFileSync(path, body, 'utf8');
      process.stdout.write(`wrote ${path}\n`);
    }
    // The reports and the baseline stay out of git, and out of the next scan (semgrep follows .gitignore).
    // Both dirs are made in the current directory (out_dir / state_dir), so the .gitignore is there too.
    const ignorePath = resolve('.gitignore');
    const ignoreText = existsSync(ignorePath) ? readFileSync(ignorePath, 'utf8') : '';
    const norm = (l: string) => l.trim().replace(/^\//, '').replace(/\/\*\*$/, '').replace(/\/$/, '');
    const have = new Set(ignoreText.split(/\r?\n/).map(norm));
    const add = ['secscan-out/', '.secscan-state/'].filter((l) => !have.has(norm(l)));
    if (add.length > 0) {
      const eol = ignoreText.includes('\r\n') ? '\r\n' : '\n';
      const sep = ignoreText === '' || ignoreText.endsWith('\n') ? '' : eol;
      writeFileSync(ignorePath, `${ignoreText}${sep}# secpatrol reports and baseline (secscan init)${eol}${add.join(eol)}${eol}`, 'utf8');
      process.stdout.write(`added ${add.join(' ')} to ${relative(process.cwd(), ignorePath) || '.gitignore'}\n`);
    }
    if (answers.actions) {
      process.stdout.write(
        '\nNote: the daily workflow keeps the baseline and the full reports on the branch `state` of this repository.\n' +
          'On a public repository everyone can read them (and the issues). For a public repository, keep the reports in a\n' +
          'private repository instead: see examples/github-actions in the secpatrol repository.\n',
      );
    }
    const missing = [...new Set([...answers.scanners, ...INIT_DEFAULTED].map((s) => SCANNER_BIN[s]))].filter((b): b is string => b !== null && !onPath(b));
    process.stdout.write(`\nscanners: ${answers.scanners.join(', ') || '(none)'}\n`);
    process.stdout.write(`on by default (keys left out of the config): ${INIT_DEFAULTED.join(', ')}\n`);
    if (answers.actions && !answers.scanners.includes('zizmor')) process.stdout.write('the `actions` profile also runs zizmor (it audits the workflow written here)\n');
    if (missing.length > 0) {
      process.stdout.write(`not installed here: ${missing.join(', ')} — install them, or use the Docker image that has them all (README "Quick start").\n`);
      if (missing.includes('osv-scanner')) {
        // spec 2026-12-09 §D2/§E2: the written config leaves osv_scanner out, so a scan without the binary skips it with a note.
        process.stdout.write(
          `  osv-scanner: until it is installed, osv_scanner is skipped with a note. Install the pinned release (${OSV_INSTALL_HINT}), or the scan action with install-scanners: 'true' installs it.\n`,
        );
      }
    }
    // spec 2026-12-09 §E3: safe-chain in CI (when the repository has workflows) and on the developers' machines.
    if (advice.length > 0) process.stdout.write(`\nsupply chain:\n${advice.map((l) => `  ${l}`).join('\n')}\n`);
    process.stdout.write(
      `\nNext:\n  secscan validate -c ${opts.config}\n  secscan run -c ${opts.config}          # reports in ./secscan-out\n` +
        `  secscan dashboard --store .secscan-state --out secscan-out/dashboard.html\n` +
        (answers.actions ? `\nCommit ${[...files.map(([p]) => p), '.gitignore'].join(', ')} and push: the scan runs daily (or now, from the Actions tab).\n` : ''),
    );
    process.exit(EXIT_OK);
  });

program
  .command('dashboard')
  .description('Write one static HTML page over every profile in a store (ADR-0008). No git, no network.')
  .requiredOption('--store <dir>', 'store state dir (folder store: state_dir; git store: <checkout>/<path_prefix>)')
  .requiredOption('--out <file>', 'HTML file to write')
  .option('--profile <name...>', 'only these profiles (the page says it was judged on some profiles only)')
  .option('--mask-ids', 'replace identifiers (paths, URLs, fingerprints, ARN accounts, task URLs, acceptance reasons) with marks', false)
  .option('--max-findings <n>', 'most findings embedded in the page (all profiles together)', String(DEFAULT_MAX_FINDINGS))
  .action((opts: { store: string; out: string; profile?: string[]; maskIds: boolean; maxFindings: string }) => {
    const max = Number(opts.maxFindings);
    if (!Number.isInteger(max) || max < 0) fail('--max-findings must be a non-negative integer');
    const only = opts.profile ?? [];
    for (const name of only) {
      if (!/^[A-Za-z0-9_.-]+$/.test(name) || name === '.' || name === '..') fail(`invalid profile name: ${JSON.stringify(name)}`);
    }
    const loaded = loadStore(opts.store, only);
    if (loaded.length === 0) fail(`no profile found under ${opts.store} (expected <profile>/reports/report.json or <profile>/runs/index.json)`);
    const data = buildDashboardData(loaded, {
      now: new Date(),
      masker: opts.maskIds ? createMasker() : IDENTITY_MASKER,
      maxFindings: max,
      profileFilter: only.length > 0 ? only : null,
    });
    try {
      writeFileSync(opts.out, renderDashboardHtml(data), 'utf8');
    } catch (e) {
      fail(`cannot write ${opts.out}: ${(e as NodeJS.ErrnoException).code ?? 'error'}`);
    }
    const unreadable = data.profiles.filter((p) => !p.readable).map((p) => p.name);
    process.stdout.write(
      `dashboard: ${opts.out} (${data.profiles.length} profile(s), ${data.findings.length} finding(s) embedded; ` +
        `documented checks ran without a reported gap: ${data.verdictSummary.ok}/${data.verdictSummary.total})\n`,
    );
    if (unreadable.length > 0) process.stderr.write(`::warning::dashboard: unreadable profile(s): ${unreadable.join(', ')}\n`);
    process.exit(EXIT_OK);
  });

const storeCmd = program.command('store').description('Work with a git store written by `secscan run` (store.kind: git)');

storeCmd
  .command('pull')
  .description(
    'Copy the profiles of a git store into a local directory (<out>/current -> gen-*/) so the admin UI can show them read-only ' +
      '(docs/specs/admin-schedule-and-external-store.md §4.1). Exit 0: every branch copied, 1: some kept their previous copy, 2: none could be read.',
  )
  .requiredOption('--repo <owner/name>', 'GitHub repository of the store (always https://github.com/<owner>/<name>.git)')
  .requiredOption('--out <dir>', 'output directory; readers use <dir>/current')
  .option('--branch <name>', 'a branch holding profiles (repeatable)', (v: string, all: string[]) => [...all, v], [] as string[])
  .option('--branches <glob>', 'branches by glob, e.g. "state-*" (repeatable)', (v: string, all: string[]) => [...all, v], [] as string[])
  .option('--path-prefix <dir>', 'directory of the profiles inside the repository', 'secpatrol')
  .option('--token-env <NAME>', 'env var holding the git token', 'SECPATROL_REPORTS_TOKEN')
  .action(async (opts: { repo: string; out: string; branch: string[]; branches: string[]; pathPrefix: string; tokenEnv: string }) => {
    const r = await storePull({
      repo: opts.repo,
      out: opts.out,
      branches: opts.branch,
      branchGlobs: opts.branches,
      pathPrefix: opts.pathPrefix,
      tokenEnv: opts.tokenEnv,
    });
    process.exit(r.exit);
  });

const adminCmd = program
  .command('admin')
  .description('Run the admin UI service (docs/specs/admin-ui-min.md). Publish its port on 127.0.0.1 only.');

adminCmd
  .command('reset-password')
  .description('Set a new password for an admin; asks for it twice on the terminal and signs that admin out everywhere')
  .requiredOption('--email <email>', 'email of the admin')
  .option('--state-dir <dir>', 'state dir (default: SECSCAN_STATE_DIR or ./.secscan-state)')
  .action(async (opts: { email: string; stateDir?: string }) => {
    const stateDir = opts.stateDir ?? process.env.SECSCAN_STATE_DIR ?? './.secscan-state';
    let pw: string[];
    try {
      pw = await readSecretLines(['New password: ', 'Repeat the new password: '], process.stdin, process.stderr);
    } catch {
      fail('reset-password: no password was entered');
    }
    if (pw[0] !== pw[1]) fail('reset-password: the passwords do not match');
    const r = await resetPassword(stateDir, opts.email, pw[0]!);
    switch (r) {
      case 'ok':
        process.stdout.write('reset-password: the password is changed and every session of that admin has ended\n');
        process.exit(EXIT_OK);
        break;
      case 'no_user':
        fail('reset-password: no admin has that email');
        break;
      case 'too_short':
        fail(`reset-password: use at least ${PASSWORD_MIN} characters`);
        break;
      case 'too_long':
        fail('reset-password: the password is too long');
        break;
    }
  });

adminCmd
  .command('serve', { isDefault: true })
  .description('Run the admin UI service (the default)')
  .option('--host <addr>', 'address to listen on inside the container', '0.0.0.0')
  .option('--port <n>', 'port to listen on (default: SECPATROL_ADMIN_LISTEN_PORT or 8787)')
  .option('--state-dir <dir>', 'state dir; admin data goes to <dir>/admin (default: SECSCAN_STATE_DIR or ./.secscan-state)')
  .option('--scan-root <dir>', 'folder that path sources must stay inside (default: /scan/target)')
  .option('--out-dir <dir>', 'root of the report folders of UI scans (default: SECSCAN_OUT_DIR or ./secscan-out)')
  .action(async (opts: { host: string; port?: string; stateDir?: string; scanRoot?: string; outDir?: string }) => {
    const portText = opts.port ?? process.env.SECPATROL_ADMIN_LISTEN_PORT ?? String(DEFAULT_ADMIN_PORT);
    const port = Number(portText);
    if (!/^\d{1,5}$/.test(portText) || port < 1 || port > 65535) fail(`invalid admin port: ${JSON.stringify(portText)}`);
    const stateDir = resolve(opts.stateDir ?? process.env.SECSCAN_STATE_DIR ?? './.secscan-state');
    let admin;
    try {
      admin = await startAdmin({
        host: opts.host,
        port,
        stateDir,
        ...(opts.scanRoot ? { scanRoot: resolve(opts.scanRoot) } : {}),
        ...(opts.outDir ? { outRoot: resolve(opts.outDir) } : {}),
      });
    } catch (e) {
      fail(`admin: cannot start: ${(e as NodeJS.ErrnoException).code ?? (e as Error).message}`);
    }
    const stop = (): void => {
      void admin.close().then(() => process.exit(EXIT_OK));
    };
    process.once('SIGTERM', stop);
    process.once('SIGINT', stop);
  });

program.parseAsync(process.argv).catch((e: unknown) => {
  process.stderr.write(`error: ${(e as Error).message}\n`);
  process.exit(EXIT_ERR);
});
